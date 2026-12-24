#![feature(ip)]
#![feature(duration_millis_float)]

#[cfg(feature = "tun")]
use crate::proxy::tun;
use crate::{
    app::{dispatcher::Dispatcher, dns, logging},
    config::{InternalConfig, def},
    runner::Runner,
};

use std::{
    io,
    path::PathBuf,
    sync::{Arc, LazyLock, OnceLock, RwLock},
};
use thiserror::Error;
use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::{error, info, warn};

mod app;
mod common;
mod components;
mod config;
mod proxy;
mod runner;
mod session;

pub use app::logging::{EventCollector, LogEvent, setup_logging};
pub use components::RuntimeComponents;
use components::create_components;
pub use config::{
    DNSListen as ClashDNSListen, RuntimeConfig as ClashRuntimeConfig,
    def::{Config as ClashConfigDef, DNS as ClashDNSConfigDef, LogLevel},
    listener::InboundOpts,
    safe_paths::SafePaths,
};

#[derive(Error, Debug)]
pub enum Error {
    #[error(transparent)]
    IpNet(#[from] ipnet::AddrParseError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("invalid config: {0}")]
    InvalidConfig(String),
    #[error("profile error: {0}")]
    ProfileError(String),
    #[error("dns error: {0}")]
    Dns(#[from] app::dns::DnsError),
    #[error(transparent)]
    DNSServerError(#[from] watfaq_dns::DNSError),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("config applied, but listeners failed to start: {}", .0.join("; "))]
    ListenersFailed(Vec<String>),
    #[error("shutdown did not finish in {0:?}")]
    ShutdownTimeout(std::time::Duration),
    #[error("failed to get network interfaces: {0}")]
    Interfaces(#[source] network_interface::Error),
    #[error("proxy {0} not found")]
    ProxyNotFound(String),
    #[cfg(feature = "tun")]
    #[error(transparent)]
    Tun(oxi_tun::Error),
    #[error(transparent)]
    ApiServer(#[from] app::api::ApiServerError),
    #[error(transparent)]
    Logging(#[from] app::logging::LoggingError),
    #[error(transparent)]
    Mmdb(#[from] app::mmdb::MmdbError),
    #[error("geosite download failed: {0}")]
    GeoSiteDownload(#[source] app::geodata::GeoDataError),
    #[error("dashboard download failed: {0}")]
    DashboardDownload(#[source] app::http_client::HttpError),
    #[error("geosite database released")]
    GeoSiteReleased,
    #[error("{0} timed out")]
    Timeout(&'static str, #[source] tokio::time::error::Elapsed),
    #[error("shutting down")]
    ShuttingDown,
    #[error(transparent)]
    ProviderParse(#[from] app::remote_content_manager::providers::ParseError),
}
pub type Result<T> = std::result::Result<T, Error>;

type ArcRunner = Arc<dyn Runner>;

pub struct Options {
    pub config: Config,
    pub cwd: Option<String>,
    pub rt: Option<TokioRuntime>,
    pub log_file: Option<String>,
    /// The original config file path, used to support "reload current config"
    /// from the dashboard. Set this when starting from a file; leave `None`
    /// for string/inline configs (e.g. FFI).
    pub config_path: Option<String>,
}

pub enum TokioRuntime {
    MultiThread,
    SingleThread,
}

/// Process-level settings that also apply to replacement configurations.
#[derive(Default)]
pub struct StartupOverrides {
    pub controller_ipc: Option<String>,
    #[cfg(windows)]
    pub controller_pipe_sddl: Option<String>,
    pub compatibility: bool,
    /// The process is the clash-rs binary itself rather than an application
    /// that embeds the library. Only then may `/restart` and `/upgrade`
    /// re-run or replace the executable.
    pub standalone: bool,
    /// Directory the process was launched from, when it has since changed its
    /// working directory. A restart returns there, as relative command-line
    /// arguments refer to it.
    pub launch_dir: Option<PathBuf>,
}

impl StartupOverrides {
    const COMPAT_CACHE: &str = "clash-rs-cache.db";
    const COMPAT_GEOSITE: &str = "geosite.dat";
    const COMPAT_MMDB: &str = "Country.mmdb";

    fn profile_cache_name(&self) -> &'static str {
        if self.compatibility {
            Self::COMPAT_CACHE
        } else {
            "cache.db"
        }
    }

    fn apply(&self, config: &mut InternalConfig) {
        let general = &mut config.general;
        if let Some(ipc) = &self.controller_ipc {
            general.controller.external_controller_ipc = Some(ipc.clone());
        }
        #[cfg(windows)]
        general
            .controller
            .pipe_sddl
            .clone_from(&self.controller_pipe_sddl);
        if self.compatibility {
            general.mmdb.get_or_insert_with(|| Self::COMPAT_MMDB.into());
            general
                .geosite
                .get_or_insert_with(|| Self::COMPAT_GEOSITE.into());
        }
    }
}

#[allow(clippy::large_enum_variant)]
pub enum Config {
    Def(ClashConfigDef),
    Internal(InternalConfig),
    File(String),
    Str(String),
}

impl Config {
    fn checked(mut config: InternalConfig) -> Result<InternalConfig> {
        #[cfg(feature = "tun")]
        if config.tun.enable {
            tun::validate_device_id(&config.tun.device_id)?;
        }
        if let Some(root) = config::safe_paths::SafePaths::current() {
            root.validate(&mut config)?;
        }
        Ok(config)
    }

    pub fn try_parse(self) -> Result<InternalConfig> {
        let config = match self {
            Config::Def(c) => c.try_into(),
            Config::Internal(c) => Ok(c),
            Config::File(file) => {
                TryInto::<def::Config>::try_into(PathBuf::from(file))?.try_into()
            }
            Config::Str(s) => s.parse::<def::Config>()?.try_into(),
        }?;
        Self::checked(config)
    }

    /// Like [`try_parse`] but additionally validates that the YAML source
    /// contains no unknown top-level or `dns`-section fields, returning an
    /// error when any unrecognised key is found.
    ///
    /// Enable this via the `--strict-config` CLI flag.
    pub fn try_parse_strict(self) -> Result<InternalConfig> {
        let yaml = match self {
            Config::File(file) => std::fs::read_to_string(file)?,
            Config::Str(s) => s,
            // Def/Internal are already structured Rust values — no YAML to
            // check for unknown fields.
            other => return other.try_parse(),
        };
        Self::checked(def::check_unknown_fields(&yaml)?.try_into()?)
    }
}

enum ConfigCommand {
    Reload(Box<Config>, oneshot::Sender<Result<()>>),
    /// Answers whether any GeoData source is configured (and so updated).
    UpdateGeo(
        oneshot::Sender<std::result::Result<bool, app::geo_update::GeoUpdateError>>,
    ),
}

pub struct GlobalState {
    reload_tx: mpsc::Sender<ConfigCommand>,
    cwd: String,
    /// Path to the config file used at startup. Used by the dashboard "Reload"
    /// button which sends an empty path to mean "reload current config".
    config_path: Option<String>,
}

pub fn start_scaffold(opts: Options) -> Result<()> {
    start_scaffold_with_overrides(opts, StartupOverrides::default())
}

pub fn start_scaffold_with_overrides(
    opts: Options,
    overrides: StartupOverrides,
) -> Result<()> {
    #[cfg(windows)]
    if overrides.standalone {
        app::process::wait_for_previous_process();
    }

    let rt = match opts.rt.as_ref().unwrap_or(&TokioRuntime::MultiThread) {
        TokioRuntime::MultiThread => tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?,
        TokioRuntime::SingleThread => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?,
    };
    let config_path = opts.config_path.or_else(|| {
        if let Config::File(ref p) = opts.config {
            Some(p.clone())
        } else {
            None
        }
    });
    let config: InternalConfig = opts.config.try_parse()?;
    let cwd = opts.cwd.unwrap_or_else(|| ".".to_string());
    let log_collector = app::logging::EventCollector::new(vec![LOG_TX.clone()]);

    app::logging::setup_logging(
        config.general.log_level,
        log_collector,
        &cwd,
        opts.log_file,
    );

    let shutdown_token = tokio_util::sync::CancellationToken::new();
    {
        let mut token_guard = SHUTDOWN_TOKEN.lock().unwrap();
        token_guard.push(shutdown_token.clone());
    }
    let result = rt.block_on(async {
        match start(
            config,
            cwd,
            config_path,
            LOG_TX.clone(),
            shutdown_token,
            overrides,
        )
        .await
        {
            Err(e) => {
                eprintln!("start error: {e}");
                Err(e)
            }
            Ok(_) => Ok(()),
        }
    });
    // Dropping the runtime would wait for any blocking task, such as a route
    // command that hangs, without limit.
    rt.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
    result
}

/// Log events for the API of `start_scaffold`. Kept across restarts, as the
/// subscriber that feeds it is installed once per process.
static LOG_TX: LazyLock<broadcast::Sender<LogEvent>> =
    LazyLock::new(|| broadcast::channel(100).0);

/// How long to wait for leftover tasks once an instance has stopped.
const RUNTIME_SHUTDOWN_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(1);

/// Start a Clash instance in a background thread with independent lifecycle.
/// Returns the thread handle and a CancellationToken to shut it down.
/// Unlike `start_scaffold`, this does NOT register in the global
/// SHUTDOWN_TOKEN.
pub fn start_scaffold_instance(
    opts: Options,
) -> Result<(
    std::thread::JoinHandle<()>,
    tokio_util::sync::CancellationToken,
)> {
    let config_path = opts.config_path.or_else(|| {
        if let Config::File(ref p) = opts.config {
            Some(p.clone())
        } else {
            None
        }
    });
    let config: InternalConfig = opts.config.try_parse()?;
    let cwd = opts.cwd.unwrap_or_else(|| ".".to_string());
    let rt_kind = opts.rt.unwrap_or(TokioRuntime::MultiThread);

    let token = tokio_util::sync::CancellationToken::new();
    let token_clone = token.clone();

    let handle = std::thread::spawn(move || {
        let rt = match rt_kind {
            TokioRuntime::MultiThread => tokio::runtime::Builder::new_multi_thread(),
            TokioRuntime::SingleThread => {
                tokio::runtime::Builder::new_current_thread()
            }
        }
        .enable_all()
        .build()
        .expect("Failed to build runtime");

        let (log_tx, _) = tokio::sync::broadcast::channel(100);

        if let Err(e) = rt.block_on(start(
            config,
            cwd,
            config_path,
            log_tx,
            token_clone,
            StartupOverrides::default(),
        )) {
            eprintln!("Clash instance error: {}", e);
        }
        rt.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
    });

    Ok((handle, token))
}

static SHUTDOWN_TOKEN: std::sync::Mutex<Vec<tokio_util::sync::CancellationToken>> =
    std::sync::Mutex::new(Vec::new());

pub fn shutdown() -> bool {
    let mut token_guard = SHUTDOWN_TOKEN.lock().unwrap();
    if !token_guard.is_empty() {
        for token in token_guard.drain(..) {
            token.cancel();
        }
        warn!("Shutdown signal sent, waiting for shutdown to complete...");
        true
    } else {
        warn!("Shutdown token not initialized, cannot shutdown");
        false
    }
}

static CRYPTO_PROVIDER_LOCK: OnceLock<()> = OnceLock::new();

pub fn setup_default_crypto_provider() {
    CRYPTO_PROVIDER_LOCK.get_or_init(|| {
        _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

pub async fn start(
    mut config: InternalConfig,
    cwd: String,
    config_path: Option<String>,
    log_tx: broadcast::Sender<LogEvent>,
    shutdown_token: tokio_util::sync::CancellationToken,
    overrides: StartupOverrides,
) -> Result<()> {
    setup_default_crypto_provider();

    let cwd = PathBuf::from(cwd);

    #[cfg(windows)]
    let overrides = StartupOverrides {
        controller_pipe_sddl: overrides
            .controller_pipe_sddl
            .or_else(|| config.general.controller.pipe_sddl.take()),
        ..overrides
    };
    overrides.apply(&mut config);
    // things we need to clone before consuming config
    let controller_cfg = config.general.controller.clone();

    let cache_name = overrides.profile_cache_name();
    let components =
        create_components(cwd.clone(), cache_name, config, None).await?;

    let (reload_tx, mut reload_rx) = mpsc::channel(1);
    let process = app::process::ProcessControl::new(
        overrides.standalone,
        overrides.launch_dir.clone(),
    );

    let global_state = Arc::new(GlobalState {
        reload_tx,
        cwd: cwd.to_string_lossy().to_string(),
        config_path,
    });

    let shared_components = Arc::new(RwLock::new(Arc::new(components)));

    // Stops the API server and the reload loop, on shutdown and on restart.
    // `shutdown_token` itself is only cancelled from outside.
    let stop_token = shutdown_token.child_token();

    let api_cwd = cwd.to_string_lossy().to_string();
    let new_api_runner = {
        let components = shared_components.clone();
        let token = stop_token.clone();
        let api_process = process.clone();
        move |controller_cfg| {
            app::api::ApiRunner::new(
                controller_cfg,
                log_tx.clone(),
                components.clone(),
                global_state.clone(),
                api_process.clone(),
                api_cwd.clone(),
                Some(token.child_token()),
            )
        }
    };
    let mut api_runner = new_api_runner(controller_cfg.clone());

    // Keep reloads queued until the initial activation finishes. If some API
    // servers failed to start, the next reload tries again.
    let mut controller_incomplete = {
        let components = shared_components.read().unwrap().clone();
        !start_controller_and_activate(&api_runner, &components)
            .await?
            .is_empty()
    };

    let cwd_clone = cwd.clone();
    let final_components = shared_components.clone();

    let reload_token = stop_token.child_token();
    let reload_task = tokio::spawn(async move {
        let mut current_controller_cfg = controller_cfg;
        // Listen for config reload signal and reload config. A reload under
        // way is finished before shutting down, so that the components
        // left running are the ones stopped.
        loop {
            let command = tokio::select! {
                biased;
                () = reload_token.cancelled() => break,
                command = reload_rx.recv() => match command {
                    Some(command) => command,
                    None => break,
                },
            };
            let (config, done) = match command {
                ConfigCommand::Reload(config, done) => (*config, done),
                ConfigCommand::UpdateGeo(done) => {
                    let components = shared_components.read().unwrap().clone();
                    // May download for a while: do not hold up shutting down.
                    tokio::select! {
                        biased;
                        () = reload_token.cancelled() => break,
                        result = components.update_geo() => {
                            let _ = done.send(result);
                        }
                    }
                    continue;
                }
            };
            info!("reloading config");
            let mut config = match config.try_parse() {
                Ok(c) => c,
                Err(e) => {
                    error!("failed to reload config: {}", e);
                    let _ = done.send(Err(e));
                    continue;
                }
            };

            overrides.apply(&mut config);
            let new_controller_cfg = config.general.controller.clone();
            let log_level = config.general.log_level;

            let old_components = shared_components.read().unwrap().clone();
            // The new components read the file.
            old_components.cache_store.flush().await;
            #[cfg(feature = "tun")]
            let tun_reload = tun::TunReload::before_bootstrap(
                &old_components.tun_runner,
                config.tun.enable,
            )
            .await;
            // Finished even when shutting down: it may already have started
            // background tasks, which only stopping the components ends.
            let new_components = match create_components(
                cwd_clone.clone(),
                cache_name,
                config,
                Some(&old_components),
            )
            .await
            {
                Ok(c) => Arc::new(c),
                Err(e) => {
                    // Shutting down meanwhile: no TUN to bring back.
                    #[cfg(feature = "tun")]
                    if !reload_token.is_cancelled() {
                        tun_reload.bootstrap_failed().await;
                    }
                    error!("failed to reload config: {}", e);
                    let _ = done.send(Err(e));
                    continue;
                }
            };
            #[cfg(feature = "tun")]
            let previous_tun = tun_reload.suspend().await;
            // Shutting down meanwhile (stopping the previous TUN may take a
            // while): activate nothing. Shutdown stops the previous
            // components, whose TUN is suspended.
            if reload_token.is_cancelled() {
                new_components.stop_listeners().await;
                let _ = done.send(Err(Error::ShuttingDown));
                break;
            }
            let activation = async {
                #[cfg(feature = "tun")]
                previous_tun
                    .start_replacement(&new_components.tun_runner)
                    .await?;
                if logging::manages_log_level() {
                    logging::set_log_level(log_level)?;
                }
                Ok::<(), Error>(())
            }
            .await;
            if let Err(e) =
                new_components.stop_on_failed_activation(activation).await
            {
                #[cfg(feature = "tun")]
                if reload_token.is_cancelled() {
                    new_components.tun_runner.stop().await;
                } else {
                    previous_tun
                        .activation_failed(&new_components.tun_runner)
                        .await;
                }
                error!("failed to activate reloaded config: {e}");
                let _ = done.send(Err(e));
                continue;
            }
            // Shutting down while the new TUN started: stop it rather than
            // switch over.
            if reload_token.is_cancelled() {
                #[cfg(feature = "tun")]
                new_components.tun_runner.stop().await;
                new_components.stop_listeners().await;
                let _ = done.send(Err(Error::ShuttingDown));
                break;
            }
            old_components.stop_listeners().await;
            new_components.apply_runtime_settings().await;
            let mut failures = new_components.start_listeners().await;
            new_components.events.clear_history();
            let restart_controller = controller_incomplete
                || new_controller_cfg != current_controller_cfg;
            if restart_controller {
                // Drain requests authorized by the old controller policy
                // before exposing the replacement runtime through shared state.
                info!("controller config changed, restarting API server");
                api_runner.shutdown();
                api_runner.join().await;
            }
            *shared_components.write().unwrap() = new_components.clone();
            new_components
                .statistics_manager
                .set_event_publisher(new_components.events.clone());
            old_components.events.revoke();

            if restart_controller {
                api_runner = new_api_runner(new_controller_cfg.clone());
                let api_failures = api_runner.start().await;
                controller_incomplete = !api_failures.is_empty();
                if !controller_incomplete || api_runner.is_serving() {
                    // Not restored if only one server failed: the previous
                    // settings may hold a secret that this config replaced.
                    current_controller_cfg = new_controller_cfg;
                    failures.extend(api_failures);
                } else {
                    // Without an API nothing could correct the config. Only
                    // the addresses are restored: who has access follows the
                    // new config, and is never wider than before if unset.
                    warn!("restoring the previous controller addresses");
                    let old = current_controller_cfg;
                    current_controller_cfg = config::internal::config::Controller {
                        external_controller: old.external_controller,
                        external_controller_ipc: old.external_controller_ipc,
                        secret: new_controller_cfg
                            .secret
                            .filter(|s| !s.is_empty())
                            .or(old.secret),
                        cors_allow_origins: new_controller_cfg
                            .cors_allow_origins
                            .or(old.cors_allow_origins.map(|_| Vec::new())),
                        ..new_controller_cfg
                    };
                    failures.extend(api_failures);
                    api_runner.shutdown();
                    api_runner.join().await;
                    api_runner = new_api_runner(current_controller_cfg.clone());
                    failures.extend(api_runner.start().await);
                }
            }

            let _ = done.send(if failures.is_empty() {
                Ok(())
            } else {
                Err(Error::ListenersFailed(failures))
            });
        }
        // Release the API listener before the process restarts or `start`
        // returns.
        api_runner.shutdown();
        api_runner.join().await;
        Ok::<(), Error>(())
    });

    // Signals are the host's to handle: clash-bin cancels the token on
    // Ctrl-C and SIGTERM.
    let restarting = tokio::select! {
        () = shutdown_token.cancelled() => false,
        () = process.restart_requested() => true,
    };

    info!("shutting down");
    stop_token.cancel();
    // Owns all that is left to stop: a reload under way stops what it built
    // once it sees the shutdown, then the components in use are stopped.
    let mut stop = Box::pin(async move {
        let _ = reload_task.await;
        let components = final_components.read().unwrap().clone();
        #[cfg(feature = "tun")]
        components.tun_runner.stop().await;
        components.stop_listeners().await;
        components.statistics_manager.stop().await;
        components.cache_store.flush().await;
    });
    if tokio::time::timeout(SHUTDOWN_TIMEOUT, &mut stop)
        .await
        .is_err()
    {
        let err = Error::ShutdownTimeout(SHUTDOWN_TIMEOUT);
        error!("{err}, exiting anyway");
        // Clean-up goes on for as long as the runtime runs: a host process
        // that keeps it gets everything stopped once the stuck call returns.
        // Do not start another instance on top of it.
        tokio::spawn(stop);
        return Err(err);
    }
    // A shutdown asked for while cleaning up for a restart wins over it.
    if restarting && !shutdown_token.is_cancelled() {
        let e = process.exec_self();
        error!("failed to restart: {e}");
        return Err(Error::Io(e));
    }
    Ok(())
}

async fn start_controller_and_activate(
    api: &app::api::ApiRunner,
    components: &RuntimeComponents,
) -> Result<Vec<String>> {
    // Recreating a Wintun adapter can exceed the service manager's
    // deadline for opening the controller pipe.
    // Failures are logged. The core works without an API.
    let failures = api.start().await;
    if let Err(e) = components.activate().await {
        api.shutdown();
        api.join().await;
        return Err(e);
    }
    Ok(failures)
}

/// How long shutting down may take before the process exits regardless. Only
/// a stuck route command, device or download could take this long.
const SHUTDOWN_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(if cfg!(test) { 2 } else { 30 });

#[cfg(test)]
mod tests;
