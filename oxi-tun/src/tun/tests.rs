use super::*;
use crate::{DeviceIdProblem, TcpAction, TcpStream, TunHandler, UdpSocket};
use anyhow::Context;
use std::{
    future::{Ready, pending},
    time::Duration,
};
use tokio::{sync::mpsc, time::timeout};

#[derive(Clone)]
struct Host;

impl TunHost for Host {
    type Network = Self;
    type Registration = ();

    fn register(&self, _: u32) {}

    fn network_changes(&self) -> Self {
        self.clone()
    }
}

impl NetworkBindings for Host {
    type Source = Self;

    async fn open(&mut self) -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }

    async fn affects_outbound(&self, _: u32) -> bool {
        false
    }

    async fn refresh(&mut self, _: bool) -> crate::BindingChange {
        crate::BindingChange::Unchanged
    }
}

impl crate::LinkEvents for Host {
    async fn next(&mut self) -> io::Result<u32> {
        pending().await
    }
}

impl HandlerFactory for Host {
    type Handler = Self;

    async fn handler(&self) -> Self {
        self.clone()
    }
}

impl TunHandler for Host {
    fn binding_changed(&self) -> bool {
        false
    }

    fn on_tcp(
        self,
        _: TcpStream,
    ) -> TcpAction<
        impl Future<Output = ()> + Send + 'static,
        impl Future<Output = ()> + Send + 'static,
    > {
        TcpAction::<Ready<()>, Ready<()>>::Drop
    }

    async fn run_udp(self, _: UdpSocket) {
        pending().await
    }
}

fn runner() -> Tun<Host> {
    Tun::new(
        TunOptions {
            enable: true,
            route_all: true,
            device_id: "invalid://test".into(),
            #[cfg(windows)]
            strict_route: true,
            ..Default::default()
        },
        Host,
    )
}

const LIMIT: Duration = Duration::from_secs(5);
type Events = mpsc::UnboundedSender<&'static str>;

struct Release(Events, &'static str);

impl Drop for Release {
    fn drop(&mut self) {
        let _ = self.0.send(self.1);
    }
}

struct Routes(Events, Option<oneshot::Receiver<()>>);

impl Drop for Routes {
    fn drop(&mut self) {
        let _ = self.0.send("routes");
        if let Some(wait) = self.1.take() {
            let _ = wait.blocking_recv();
        }
    }
}

struct Probe {
    events: Events,
    created: bool,
    external: bool,
    index: Option<u32>,
    opening: Option<oneshot::Receiver<()>>,
    fail: Option<&'static str>,
    installing: Option<oneshot::Receiver<()>>,
    exit: Option<oneshot::Receiver<()>>,
    cleanup: Option<oneshot::Receiver<()>>,
}

struct Log(mpsc::UnboundedReceiver<&'static str>);

impl Log {
    async fn check(&mut self, sequence: &[&str]) -> anyhow::Result<()> {
        for event in sequence {
            assert_eq!(timeout(LIMIT, self.0.recv()).await?, Some(*event));
        }
        Ok(())
    }

    async fn active(&mut self) -> anyhow::Result<()> {
        self.configured(true).await?;
        self.check(&["forward"]).await
    }

    async fn configured(&mut self, created: bool) -> anyhow::Result<()> {
        self.check(&["register"]).await?;
        if created {
            self.check(&["add"]).await?;
            #[cfg(windows)]
            self.check(&["dns"]).await?;
        }
        #[cfg(windows)]
        self.check(&["install"]).await?;
        Ok(())
    }

    async fn released(&mut self, created: bool) -> anyhow::Result<()> {
        #[cfg(windows)]
        self.check(&["policy", "close"]).await?;
        self.check(&["device"]).await?;
        if created {
            self.check(&["routes"]).await?;
            #[cfg(windows)]
            self.check(&["wait"]).await?;
        }
        self.done().await
    }

    async fn done(&mut self) -> anyhow::Result<()> {
        self.check(&["unregister"]).await?;
        assert_eq!(timeout(LIMIT, self.0.recv()).await?, None);
        Ok(())
    }
}

fn probe() -> (Probe, Log) {
    let (events, log) = mpsc::unbounded_channel();
    (
        Probe {
            events,
            created: true,
            external: false,
            index: Some(17),
            opening: None,
            fail: None,
            installing: None,
            exit: None,
            cleanup: None,
        },
        Log(log),
    )
}

impl Probe {
    fn installing(&mut self) -> io::Result<()> {
        #[cfg(windows)]
        let _ = self.events.send("install");
        if let Some(wait) = self.installing.take() {
            wait.blocking_recv().map_err(io::Error::other)?;
        }
        Ok(())
    }
}

impl PolicyDriver for Probe {
    type Routes = Routes;
    #[cfg(windows)]
    type StrictRoute = Release;

    fn interface(&self, name: &str) -> io::Result<NetworkInterface> {
        assert_eq!(name, "probe");
        if self.fail == Some("lookup") {
            return Err(io::Error::other("lookup"));
        }
        Ok(NetworkInterface {
            index: 17,
            name: name.into(),
            addr: Vec::new(),
            mac_addr: None,
            internal: false,
        })
    }

    fn routes(
        &mut self,
        _: &Arc<TunOptions>,
        iface: Option<&NetworkInterface>,
    ) -> io::Result<Option<Routes>> {
        let Some(iface) = iface else { return Ok(None) };
        assert_eq!(iface.index, 17);
        let _ = self.events.send("add");
        #[cfg(not(windows))]
        self.installing()?;
        if self.fail == Some("add") {
            return Err(io::Error::other("add"));
        }
        Ok(Some(Routes(self.events.clone(), self.cleanup.take())))
    }

    #[cfg(windows)]
    fn set_dns(
        &self,
        _: &TunOptions,
        iface: &NetworkInterface,
        created: bool,
    ) -> io::Result<Option<SystemDns>> {
        assert_eq!(iface.index, 17);
        assert_eq!(created, self.created);
        let _ = self.events.send("dns");
        if self.fail == Some("dns") {
            return Err(io::Error::other("dns"));
        }
        Ok((!created).then(|| SystemDns {
            guid: Default::default(),
            v4: String::new(),
            v6: Some("fd00::1".into()),
        }))
    }

    #[cfg(windows)]
    fn restore_dns(&self, previous: SystemDns) {
        previous.restore(|_, flags, names| {
            use windows::Win32::NetworkManagement::IpHelper::DNS_SETTING_IPV6;
            let v6 = flags & DNS_SETTING_IPV6 != 0;
            assert_eq!(names, if v6 { "fd00::1" } else { "" });
            let _ = self
                .events
                .send(if v6 { "restore v6" } else { "restore v4" });
            Err(io::Error::other("restore failed"))
        });
    }

    #[cfg(windows)]
    fn install_strict_route(
        &mut self,
        _: &TunOptions,
        index: u32,
    ) -> io::Result<Release> {
        assert_eq!(index, 17);
        self.installing()?;
        if self.fail == Some("strict") {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "policy denied",
            ));
        }
        Ok(Release(self.events.clone(), "policy"))
    }
}

impl Driver for Probe {
    type Device = Release;
    type Registration = Release;

    fn open(&mut self, _: &TunOptions) -> Result<Opened<Release>, Error> {
        if let Some(wait) = self.opening.take() {
            let _ = self.events.send("opening");
            wait.blocking_recv().map_err(io::Error::other)?;
        }
        Ok(Opened {
            device: Release(self.events.clone(), "device"),
            created: self.created,
            name: (!self.external).then(|| "probe".into()),
            index: self.index,
            #[cfg(target_os = "freebsd")]
            creation: None,
        })
    }

    fn register(&self, index: u32) -> Release {
        assert_eq!(index, 17);
        let _ = self.events.send("register");
        Release(self.events.clone(), "unregister")
    }

    fn forward(
        &mut self,
        _: &Release,
        cancel: CancellationToken,
    ) -> impl Future<Output = Result<(), Error>> + Send + 'static {
        let events = self.events.clone();
        let exit = self.exit.take();
        async move {
            let _ = events.send("forward");
            if let Some(exit) = exit {
                exit.await.map_err(io::Error::other)?;
                return Err(Error::Stopped("forwarding"));
            }
            cancel.cancelled().await;
            Ok(())
        }
    }

    #[cfg(windows)]
    fn close(&self, _: &Release) -> io::Result<()> {
        let _ = self.events.send("close");
        Err(io::Error::other("close failed"))
    }

    #[cfg(windows)]
    fn wait_until_removed(&self, _: &TunOptions) -> bool {
        let _ = self.events.send("wait");
        true
    }
}

#[tokio::test]
async fn disabled_tun_never_opens_a_device() -> anyhow::Result<()> {
    let mut runner = runner();
    runner.cfg.enable = false;
    runner.start().await?;
    runner.stop().await;
    assert!(runner.state.lock().await.is_none());
    runner.start().await?;
    Ok(())
}

async fn assert_reopens(
    runner: &Tun<Host>,
    release: Option<oneshot::Sender<()>>,
) -> anyhow::Result<()> {
    if release.is_some() {
        let task_id = async || -> anyhow::Result<_> {
            let state = runner.state.lock().await;
            Ok(state.as_ref().context("missing owner")?.task.id())
        };
        let previous = task_id().await?;
        assert!(futures::poll!(std::pin::pin!(runner.start())).is_pending());
        assert_eq!(task_id().await?, previous);
    }
    let mut restart = std::pin::pin!(runner.start());
    if let Some(release) = release {
        assert!(futures::poll!(&mut restart).is_pending());
        assert!(release.send(()).is_ok());
    }
    assert!(matches!(
        timeout(LIMIT, restart).await?,
        Err(Error::InvalidDeviceId { id, problem: DeviceIdProblem::Scheme })
            if id == "invalid://test"
    ));
    assert!(runner.state.lock().await.is_none());
    Ok(())
}

#[tokio::test]
async fn finished_tun_task_is_reopened() -> anyhow::Result<()> {
    let runner = runner();
    let (mut driver, mut log) = probe();
    let (release, wait) = oneshot::channel();
    // The named interface must supply the missing device index before routing.
    driver.index = None;
    driver.exit = Some(wait);
    runner.start_driver(driver).await?;
    log.active().await?;
    assert!(release.send(()).is_ok());
    log.released(true).await?;
    assert_reopens(&runner, None).await
}

#[tokio::test]
async fn interrupted_tun_stop_is_completed_before_reopening() -> anyhow::Result<()> {
    let runner = runner();
    let (mut driver, mut log) = probe();
    let (release, wait) = oneshot::channel();
    driver.exit = Some(wait);
    runner.start_driver(driver).await?;
    log.active().await?;
    runner.start().await?;
    let cancel = runner
        .state
        .lock()
        .await
        .as_ref()
        .context("missing task")?
        .cancel
        .clone();
    assert!(!cancel.is_cancelled());
    assert!(futures::poll!(std::pin::pin!(runner.stop())).is_pending());
    assert!(cancel.is_cancelled());
    assert!(log.0.is_empty());
    assert_reopens(&runner, Some(release)).await?;
    log.released(true).await
}

#[tokio::test]
async fn interrupted_tun_cleanup_is_completed_before_reopening() -> anyhow::Result<()>
{
    let runner = runner();
    let (mut driver, mut log) = probe();
    let (release, wait) = oneshot::channel();
    driver.cleanup = Some(wait);
    runner.start_driver(driver).await?;
    log.active().await?;
    {
        let mut stop = std::pin::pin!(runner.stop());
        assert!(futures::poll!(&mut stop).is_pending());
        #[cfg(windows)]
        log.check(&["policy", "close"]).await?;
        log.check(&["device", "routes"]).await?;
        assert!(log.0.is_empty());
    }
    assert_reopens(&runner, Some(release)).await?;
    #[cfg(windows)]
    log.check(&["wait"]).await?;
    log.done().await
}

#[tokio::test]
async fn interrupted_tun_install_is_reaped_before_reopening() -> anyhow::Result<()> {
    let runner = runner();
    let (mut driver, mut log) = probe();
    let (release, wait) = oneshot::channel();
    driver.installing = Some(wait);
    {
        let mut start = std::pin::pin!(runner.start_driver(driver));
        assert!(futures::poll!(&mut start).is_pending());
        log.configured(true).await?;
        assert!(futures::poll!(&mut start).is_pending());
    }
    assert!(log.0.is_empty());
    assert_reopens(&runner, Some(release)).await?;
    #[cfg(windows)]
    log.check(&["policy"]).await?;
    log.check(&["device", "routes"]).await?;
    #[cfg(windows)]
    log.check(&["wait"]).await?;
    log.done().await
}

#[tokio::test]
async fn cancelling_before_owner_runs_skips_open() -> anyhow::Result<()> {
    let runner = runner();
    let (driver, mut log) = probe();
    assert!(
        futures::poll!(std::pin::pin!(runner.start_driver(driver))).is_pending()
    );
    assert!(timeout(LIMIT, log.0.recv()).await?.is_none());
    Ok(())
}

#[tokio::test]
async fn cancelling_start_after_ready_still_stops_the_owner() -> anyhow::Result<()> {
    let runner = runner();
    let (driver, mut log) = probe();
    {
        let mut start = std::pin::pin!(runner.start_driver(driver));
        assert!(futures::poll!(&mut start).is_pending());
        // Readiness has been sent but the caller has not consumed it yet.
        log.active().await?;
    }
    log.released(true).await
}

#[tokio::test]
async fn forwarding_error_cleans_up_without_another_call() -> anyhow::Result<()> {
    let runner = runner();
    let (mut driver, mut log) = probe();
    let (release, wait) = oneshot::channel();
    driver.exit = Some(wait);
    runner.start_driver(driver).await?;
    log.active().await?;
    assert!(release.send(()).is_ok());
    log.released(true).await?;
    let mut state = runner.state.lock().await;
    let owner = state.as_mut().context("missing task")?;
    assert!(owner.cancel.is_cancelled());
    assert!(matches!(
        timeout(LIMIT, &mut owner.task).await??,
        Err(Error::Stopped("forwarding"))
    ));
    Ok(())
}

#[tokio::test]
async fn dropping_instance_signals_stop_and_only_cleans_owned_routes()
-> anyhow::Result<()> {
    for created in [true, false] {
        let runner = runner();
        let (mut driver, mut log) = probe();
        driver.created = created;
        runner.start_driver(driver).await?;
        log.configured(created).await?;
        log.check(&["forward"]).await?;
        drop(runner);
        log.released(created).await?;
    }
    Ok(())
}

#[cfg(windows)]
#[tokio::test]
async fn install_failure_reports_original_error_after_rollback() -> anyhow::Result<()>
{
    let runner = runner();
    let (mut driver, mut log) = probe();
    driver.fail = Some("strict");
    let (release, wait) = oneshot::channel();
    driver.cleanup = Some(wait);
    let mut start = std::pin::pin!(runner.start_driver(driver));
    assert!(futures::poll!(&mut start).is_pending());
    log.configured(true).await?;
    log.check(&["device", "routes"]).await?;
    assert!(futures::poll!(&mut start).is_pending());
    assert!(release.send(()).is_ok());
    assert!(matches!(timeout(LIMIT, start).await?,
        Err(Error::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied && e.to_string() == "policy denied"));
    log.check(&["wait"]).await?;
    log.done().await
}

#[cfg(windows)]
#[tokio::test]
async fn autonomous_cleanup_guards_the_name_and_preserves_a_newer_marker()
-> anyhow::Result<()> {
    let mut runner = runner();
    runner.cfg.device_id = "dev://lifecycle-test".into();
    let (mut driver, mut log) = probe();
    let (release, wait) = oneshot::channel();
    driver.cleanup = Some(wait);
    let (fail, exit) = oneshot::channel();
    driver.exit = Some(exit);
    runner.start_driver(driver).await?;
    log.active().await?;
    assert!(fail.send(()).is_ok());
    log.check(&["policy", "close", "device", "routes"]).await?;
    // Even a spontaneous exit must stop a concurrent start from reporting
    // success before the old cleanup task has been joined.
    let (next, mut next_log) = probe();
    assert!(futures::poll!(std::pin::pin!(runner.start_driver(next))).is_pending());
    assert!(timeout(LIMIT, next_log.0.recv()).await?.is_none());
    let name = "LIFECYCLE-TEST";
    assert!(matches!(
        device::wait_for_pending_removal(name, |_| false),
        Err(e) if e.kind() == io::ErrorKind::TimedOut
    ));
    let newer =
        device::mark_pending_removal(&runner.cfg).context("missing marker")?;
    assert!(release.send(()).is_ok());
    log.check(&["wait"]).await?;
    log.done().await?;
    assert_eq!(Arc::strong_count(&newer), 2);
    device::wait_for_pending_removal(name, |_| true)?;
    assert_eq!(Arc::strong_count(&newer), 1);
    Ok(())
}

#[tokio::test]
async fn failed_device_policies_release_only_committed_resources()
-> anyhow::Result<()> {
    for (step, installed) in [
        ("lookup", &["device"][..]),
        ("add", &["register", "add", "device"]),
        #[cfg(windows)]
        ("dns", &["register", "add", "dns", "device", "routes"]),
    ] {
        let (mut driver, mut log) = probe();
        driver.fail = Some(step);
        driver.index = None;
        let result = runner().start_driver(driver).await;
        assert!(matches!(result, Err(Error::Io(e)) if e.to_string() == step));
        log.check(installed).await?;
        #[cfg(windows)]
        log.check(&["wait"]).await?;
        if step != "lookup" {
            log.check(&["unregister"]).await?;
        }
        assert_eq!(timeout(LIMIT, log.0.recv()).await?, None);
    }
    Ok(())
}

#[cfg(windows)]
#[tokio::test]
async fn explicit_dns_precedes_reused_registration_and_never_installs_routes()
-> anyhow::Result<()> {
    for fail in [Some("dns"), Some("strict"), None] {
        let mut runner = runner();
        runner.cfg.dns_mode = Some(crate::AdapterDns::Disabled);
        let (mut driver, mut log) = probe();
        driver.created = false;
        driver.fail = fail;
        let result = runner.start_driver(driver).await;
        log.check(&["dns"]).await?;
        if fail == Some("strict") {
            assert!(
                matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied)
            );
            log.configured(false).await?;
            log.check(&["restore v6", "restore v4", "device"]).await?;
            log.done().await?;
        } else if fail.is_some() {
            assert!(matches!(result, Err(Error::Io(e)) if e.to_string() == "dns"));
            log.check(&["device"]).await?;
            assert_eq!(timeout(LIMIT, log.0.recv()).await?, None);
        } else {
            result?;
            log.configured(false).await?;
            log.check(&["forward"]).await?;
            runner.stop().await;
            log.released(false).await?;
        }
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn external_descriptor_skips_platform_configuration() -> anyhow::Result<()> {
    for index in [None, Some(17)] {
        let mut runner = runner();
        runner.cfg.device_id = "fd://7".into();
        let (mut driver, mut log) = probe();
        driver.created = false;
        driver.external = true;
        driver.index = index;
        runner.start_driver(driver).await?;
        if index.is_some() {
            log.check(&["register"]).await?;
        }
        log.check(&["forward"]).await?;
        runner.stop().await;
        log.check(&["device"]).await?;
        if index.is_some() {
            log.check(&["unregister"]).await?;
        }
        assert_eq!(timeout(LIMIT, log.0.recv()).await?, None);
    }
    Ok(())
}

#[cfg(windows)]
#[tokio::test]
async fn new_adapter_without_routes_only_configures_explicit_dns()
-> anyhow::Result<()> {
    for explicit in [false, true] {
        let mut runner = runner();
        runner.cfg.route_all = false;
        runner.cfg.dns_mode = explicit.then_some(crate::AdapterDns::Disabled);
        runner.cfg.strict_route = false;
        let (mut driver, mut log) = probe();
        if !explicit {
            driver.fail = Some("lookup");
        }
        runner.start_driver(driver).await?;
        log.check(&["register"]).await?;
        if explicit {
            log.check(&["dns"]).await?;
        }
        log.check(&["forward"]).await?;
        runner.stop().await;
        log.check(&["close", "device", "wait"]).await?;
        log.done().await?;
    }
    Ok(())
}

#[tokio::test]
async fn cancellation_during_open_skips_platform_changes() -> anyhow::Result<()> {
    let (mut driver, mut log) = probe();
    let (release, wait) = oneshot::channel();
    driver.opening = Some(wait);
    let runner = runner();
    {
        let mut start = std::pin::pin!(runner.start_driver(driver));
        assert!(futures::poll!(&mut start).is_pending());
        log.check(&["opening"]).await?;
    }
    assert!(release.send(()).is_ok());
    runner.stop().await;
    log.check(&["device"]).await?;
    #[cfg(windows)]
    log.check(&["wait"]).await?;
    assert_eq!(timeout(LIMIT, log.0.recv()).await?, None);
    Ok(())
}
