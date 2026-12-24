//! Refresh the shared outbound binding and upstream DNS connections.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use oxi_tun::{BindingChange, LinkEvents, NetworkBindings};
use tokio::{sync::Mutex, task::JoinHandle};
use tokio_util::task::TaskTracker;
use tracing::{debug, info, warn};

use crate::app::{
    dns::ThreadSafeDNSResolver,
    net::{InterfaceSelection, OutboundInterface, SharedOutboundInterface, sys},
};

impl LinkEvents for sys::EventSource {
    async fn next(&mut self) -> io::Result<u32> {
        let event = sys::EventSource::next(self).await?;
        debug!(
            "network change: {:?} on interface {}",
            event.kind, event.index
        );
        Ok(event.index)
    }
}

pub(crate) trait ResetDns: Clone + Send + Sync + 'static {
    fn reset_connections(&self) -> impl Future<Output = ()> + Send;
}

impl ResetDns for ThreadSafeDNSResolver {
    async fn reset_connections(&self) {
        self.as_ref().reset_connections().await;
    }
}

pub(super) struct BindingSnapshot {
    pub(super) interface: Option<OutboundInterface>,
    revision: usize,
    published: Arc<AtomicUsize>,
}

impl BindingSnapshot {
    pub(super) fn changed(&self) -> bool {
        self.published.load(Ordering::Acquire) != self.revision
    }
}

#[derive(Clone)]
pub(crate) struct Bindings<R = ThreadSafeDNSResolver> {
    iface: SharedOutboundInterface,
    revision: Arc<AtomicUsize>,
    /// What the dispatcher uses, published with `iface`.
    dispatch_iface: SharedOutboundInterface,
    selection: InterfaceSelection,
    pub(super) resolver: R,
    resets: Arc<Mutex<Vec<JoinHandle<()>>>>,
    dispatch_active: Arc<AtomicBool>,
    platform: TaskTracker,
}

impl<R: ResetDns> Bindings<R> {
    pub(crate) fn new(
        iface: SharedOutboundInterface,
        dispatch_iface: SharedOutboundInterface,
        selection: InterfaceSelection,
        resolver: R,
        dispatch_active: bool,
    ) -> Self {
        Self {
            iface,
            revision: Default::default(),
            dispatch_iface,
            selection,
            resolver,
            resets: Default::default(),
            dispatch_active: Arc::new(AtomicBool::new(dispatch_active)),
            platform: TaskTracker::new(),
        }
    }

    async fn platform_call<T: Send + 'static>(
        &self,
        call: impl FnOnce() -> T + Send + 'static,
    ) -> io::Result<T> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.platform.spawn_blocking(move || {
            // Drop a late subscription on the worker before the tracker drains.
            if !tx.is_closed() {
                let _ = tx.send(call());
            }
        });
        rx.await.map_err(io::Error::other)
    }

    pub(super) async fn snapshot(&self) -> BindingSnapshot {
        // Publication holds the write lock across both updates.
        let iface = self.iface.read().await;
        BindingSnapshot {
            interface: iface.clone(),
            revision: self.revision.load(Ordering::Acquire),
            published: self.revision.clone(),
        }
    }

    pub(crate) async fn activate_dispatch(&self) {
        let iface = self.iface.read().await;
        let mut dispatch_iface = self.dispatch_iface.write().await;
        *dispatch_iface = iface.clone();
        self.dispatch_active.store(true, Ordering::Release);
    }

    async fn publish_binding(&self, next: OutboundInterface) {
        let mut iface = self.iface.write().await;
        let dispatch = if self.dispatch_active.load(Ordering::Acquire) {
            Some(self.dispatch_iface.write().await)
        } else {
            None
        };
        // Invalidate old admissions before either snapshot becomes visible.
        self.revision.fetch_add(1, Ordering::Release);
        *iface = Some(next);
        if let Some(mut dispatch) = dispatch {
            *dispatch = iface.clone();
        }
    }
}

impl<R: ResetDns> NetworkBindings for Bindings<R> {
    type Source = sys::EventSource;

    async fn open(&mut self) -> io::Result<Self::Source> {
        if matches!(self.selection, InterfaceSelection::Disabled) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        #[cfg(target_os = "linux")]
        return sys::EventSource::open().await;
        #[cfg(not(target_os = "linux"))]
        self.platform_call(sys::EventSource::open).await?
    }

    async fn shutdown(&mut self) {
        self.platform.close();
        self.platform.wait().await;
    }

    async fn affects_outbound(&self, index: u32) -> bool {
        // Index 0: the interface is unknown, e.g. a `route change` request.
        index == 0
            || self
                .iface
                .read()
                .await
                .as_ref()
                .is_none_or(|iface| iface.index == index)
    }

    async fn refresh(&mut self, affected: bool) -> BindingChange {
        let selection = self.selection.clone();
        let next = match self.platform_call(move || selection.resolve()).await {
            Ok(Some(next)) => next,
            Ok(None) => return BindingChange::Missing,
            Err(e) => {
                warn!("outbound interface lookup failed: {e}");
                return BindingChange::Missing;
            }
        };
        self.apply(next, affected).await
    }
}

impl<R: ResetDns> Bindings<R> {
    async fn apply(&self, next: OutboundInterface, affected: bool) -> BindingChange {
        let rebound = !self
            .iface
            .read()
            .await
            .as_ref()
            .is_some_and(|current| current.same_binding(&next));
        if !rebound && !affected {
            return BindingChange::Unchanged;
        }

        let mut resets = self.resets.lock().await;
        resets.retain(|reset| !reset.is_finished());
        if rebound {
            info!("network changed, outbound interface is now {next}");
            self.publish_binding(next).await;
        } else {
            info!("network changed on outbound interface {}", next.name);
        }

        // Accepted requests can still use this resolver after the host retires.
        let resolver = self.resolver.clone();
        resets.push(tokio::spawn(async move {
            resolver.reset_connections().await;
        }));

        if rebound {
            BindingChange::Rebound
        } else {
            BindingChange::Reset
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use anyhow::Context;
    use oxi_tun::{HandlerFactory, TunHandler, TunHost, UdpSocket};
    use tokio::{
        sync::{RwLock, mpsc, oneshot},
        time::timeout,
    };
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::{app::net::OutboundInterface, config::internal::config::Interface};

    fn local_interface() -> anyhow::Result<OutboundInterface> {
        use network_interface::NetworkInterfaceConfig;
        Ok(network_interface::NetworkInterface::show()?
            .into_iter()
            .next()
            .context("no local interface")?
            .into())
    }

    fn stale(local: &OutboundInterface) -> OutboundInterface {
        OutboundInterface::Explicit(crate::app::net::InterfaceInfo {
            index: local.index + 100,
            ..crate::app::net::InterfaceInfo::clone(local)
        })
    }

    #[cfg(not(target_os = "freebsd"))]
    #[tokio::test]
    async fn disabled_hijacking_still_resets_the_runtime_resolver()
    -> anyhow::Result<()> {
        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir()?;
        let mut cfg = crate::Config::Str(
            "dns: {enable: true, nameserver: [192.0.2.53]}\ntun: {enable: true, \
             dns-hijack: false}"
                .into(),
        )
        .try_parse()?;
        let local = local_interface()?;
        cfg.general.interface = Some(Interface::Name(local.name.clone()));
        assert!(!cfg.tun.dns_interception.is_enabled());
        let runtime =
            crate::create_components(cwd.path().into(), "cache.db", cfg, None)
                .await?;
        let host = &runtime.tun_runner.host;
        let mut watch = host.network_changes();
        let original = host.handler().await;
        assert!(matches!(watch.selection, InterfaceSelection::Explicit(_)));
        assert!(Arc::ptr_eq(&watch.resolver, &runtime.dns_resolver));
        assert_eq!(watch.refresh(false).await, BindingChange::Unchanged);
        assert!(watch.resets.lock().await.is_empty());
        assert_eq!(watch.refresh(true).await, BindingChange::Reset);
        // Suspend the watch before the reset gets a chance to run.
        drop(watch);
        let restored = host.network_changes();
        assert!(!original.binding_changed());
        assert!(Arc::ptr_eq(&restored.resolver, &runtime.dns_resolver));
        let resets = std::mem::take(&mut *restored.resets.lock().await);
        for reset in resets {
            timeout(Duration::from_secs(3), reset)
                .await?
                .context("DNS reset task panicked")?;
        }

        restored.publish_binding(stale(&local)).await;
        assert!(original.binding_changed());
        let successor = host.handler().await;
        assert!(!successor.binding_changed());
        restored.publish_binding(local).await;
        assert!(original.binding_changed());
        assert!(successor.binding_changed());
        Ok(())
    }

    #[tokio::test]
    async fn retired_generation_stops_before_dispatching_another_datagram()
    -> anyhow::Result<()> {
        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir()?;
        let cfg =
            crate::Config::Str("tun: {dns-hijack: false}".into()).try_parse()?;
        let runtime =
            crate::create_components(cwd.path().into(), "cache.db", cfg, None)
                .await?;
        let host = &runtime.tun_runner.host;
        let generation = host.handler().await;
        let (input, incoming) = mpsc::unbounded_channel();
        let (output, _replies) = mpsc::channel(1);
        let mut udp =
            std::pin::pin!(generation.run_udp(UdpSocket::new(incoming, output)));
        assert!(futures::poll!(&mut udp).is_pending());

        let (tx, mut packets) = mpsc::channel(1);
        let (_, mut client) =
            UdpSocket::new(mpsc::unbounded_channel().1, tx).split();
        let src: std::net::SocketAddr = "192.0.2.1:1234".parse()?;
        let dst: std::net::SocketAddr = "192.0.2.2:1234".parse()?;
        client.send((vec![1], src, dst).into()).await?;
        host.network_changes()
            .publish_binding(local_interface()?)
            .await;
        input.send(packets.try_recv()?)?;
        assert!(futures::poll!(&mut udp).is_ready());
        Ok(())
    }

    #[derive(Clone)]
    struct NoopResolver;

    impl ResetDns for NoopResolver {
        async fn reset_connections(&self) {}
    }

    #[tokio::test]
    async fn shutdown_waits_for_cancelled_platform_call_to_release_result()
    -> anyhow::Result<()> {
        let mut bindings = Bindings::new(
            Default::default(),
            Default::default(),
            InterfaceSelection::Disabled,
            NoopResolver,
            false,
        );
        let (started, ready) = oneshot::channel();
        let (finish, wait) = oneshot::channel();
        let result = Arc::new(());
        {
            let resource = result.clone();
            let mut opening = std::pin::pin!(bindings.platform_call(move || {
                let _ = started.send(());
                let _ = wait.blocking_recv();
                resource
            }));
            assert!(futures::poll!(&mut opening).is_pending());
            timeout(Duration::from_secs(3), ready).await??;
        }
        let mut shutdown = std::pin::pin!(bindings.shutdown());
        assert!(futures::poll!(&mut shutdown).is_pending());
        let _ = finish.send(());
        timeout(Duration::from_secs(3), shutdown).await?;
        assert_eq!(Arc::strong_count(&result), 1);
        Ok(())
    }

    #[tokio::test]
    async fn staged_binding_is_published_only_on_activation() -> anyhow::Result<()> {
        let initial = local_interface()?;
        let dispatch_iface = Arc::new(RwLock::new(Some(initial.clone())));
        let bindings = Bindings::new(
            Arc::new(RwLock::new(Some(initial.clone()))),
            dispatch_iface.clone(),
            InterfaceSelection::Disabled,
            NoopResolver,
            false,
        );
        let next = stale(&initial);

        bindings.publish_binding(next.clone()).await;
        assert!(
            dispatch_iface
                .read()
                .await
                .as_ref()
                .is_some_and(|current| current.same_binding(&initial))
        );
        assert!(
            bindings
                .iface
                .read()
                .await
                .as_ref()
                .is_some_and(|current| current.same_binding(&next))
        );

        bindings.activate_dispatch().await;
        assert!(
            dispatch_iface
                .read()
                .await
                .as_ref()
                .is_some_and(|current| current.same_binding(&next))
        );
        Ok(())
    }

    #[derive(Clone)]
    struct SlowReset {
        started: mpsc::UnboundedSender<oneshot::Receiver<()>>,
        resume: CancellationToken,
    }

    impl ResetDns for SlowReset {
        async fn reset_connections(&self) {
            let (done, completed) = oneshot::channel();
            let _ = self.started.send(completed);
            self.resume.cancelled().await;
            let _ = done.send(());
        }
    }

    #[tokio::test]
    async fn slow_dns_resets_do_not_block_publication_and_survive_host_drop()
    -> anyhow::Result<()> {
        let local = local_interface()?;
        let previous = stale(&local);
        let (started, mut rx) = mpsc::unbounded_channel();
        let resume = CancellationToken::new();
        let iface = Arc::new(RwLock::new(Some(previous.clone())));
        let dispatch = Arc::new(RwLock::new(Some(previous.clone())));
        let mut watch = Bindings::new(
            iface.clone(),
            dispatch.clone(),
            InterfaceSelection::Disabled,
            SlowReset {
                started,
                resume: resume.clone(),
            },
            true,
        );
        let check = async {
            assert!(
                matches!(watch.open().await, Err(e) if e.kind() == io::ErrorKind::Unsupported)
            );
            assert!(watch.affects_outbound(0).await);
            assert!(watch.affects_outbound(previous.index).await);
            assert!(!watch.affects_outbound(local.index).await);
            watch.selection = InterfaceSelection::Explicit(Interface::Name(
                "nonexistent-tun-outbound".into(),
            ));
            assert_eq!(watch.refresh(true).await, BindingChange::Missing);
            for binding in [&iface, &dispatch] {
                assert!(
                    binding
                        .read()
                        .await
                        .as_ref()
                        .is_some_and(|i| i.same_binding(&previous))
                );
            }

            watch.selection =
                InterfaceSelection::Explicit(Interface::Name(local.name.clone()));
            // A cancelled refresh waiting for the second lock must leave
            // both snapshots intact.
            let guard = dispatch.read().await;
            assert!(
                futures::poll!(Box::pin(watch.apply(local.clone(), false)))
                    .is_pending()
            );
            assert_eq!(watch.revision.load(Ordering::Acquire), 0);
            assert!(
                iface
                    .read()
                    .await
                    .as_ref()
                    .is_some_and(|i| i.same_binding(&previous))
            );
            drop(guard);
            assert_eq!(watch.refresh(false).await, BindingChange::Rebound);
            for binding in [&iface, &dispatch] {
                assert!(
                    matches!(&*binding.read().await, Some(OutboundInterface::Explicit(i)) if i.same_binding(&local))
                );
            }
            assert_eq!(watch.revision.load(Ordering::Acquire), 1);
            let first = rx.recv().await.context("missing rebind reset")?;
            assert_eq!(watch.refresh(false).await, BindingChange::Unchanged);
            assert_eq!(watch.refresh(true).await, BindingChange::Reset);
            assert_eq!(watch.revision.load(Ordering::Acquire), 1);
            let second = rx.recv().await.context("missing flap reset")?;
            *iface.write().await = Some(previous);
            assert_eq!(watch.refresh(false).await, BindingChange::Rebound);
            // Retire the host with two blocked resets and one not yet polled.
            drop(watch);
            let third = rx.recv().await.context("missing second rebind reset")?;
            resume.cancel();
            first.await?;
            second.await?;
            third.await?;
            assert!(rx.recv().await.is_none());
            anyhow::Ok(())
        };
        timeout(Duration::from_secs(3), check).await?
    }
}
