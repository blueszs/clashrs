#[cfg(feature = "tun")]
use crate::proxy::tun;
use crate::{
    ArcRunner, Error, Result,
    app::{
        dashboard,
        dispatcher::{Dispatcher, DispatcherOptions, StatisticsManager},
        dns,
        dns::{SystemResolver, ThreadSafeDNSResolver, config::DNSListenAddr},
        events::EventPublisher,
        geo_update::{Database, GeoDatabases},
        http_client::HttpClient,
        inbound::manager::InboundManager,
        net::{InterfaceSelection, OutboundInterface, SharedOutboundInterface},
        outbound::manager::{OutboundManager, OutboundManagerOptions},
        profile,
        remote_content_manager::ProxyHealth,
        router::Router,
    },
    common::auth,
    config,
    config::{
        InternalConfig, internal::proxy::OutboundProxy, listener::InboundProviderDef,
    },
    proxy,
    runner::Runner,
};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, OnceLock},
};
use tracing::{debug, info, warn};

enum Activation {
    // Providers must wait for the static listeners to start.
    Starting {
        cwd: String,
        providers: HashMap<String, InboundProviderDef>,
    },
    Ready,
    Stopped,
}

pub struct RuntimeComponents {
    pub(crate) events: EventPublisher,
    geo_databases: GeoDatabases,
    pub(crate) geo_client: HttpClient,
    pub cache_store: profile::ThreadSafeCacheFile,
    pub dns_resolver: ThreadSafeDNSResolver,
    pub outbound_manager: Arc<OutboundManager>,
    pub router: Arc<Router>,
    pub dispatcher: Arc<Dispatcher>,
    pub statistics_manager: Arc<StatisticsManager>,

    #[cfg(feature = "tun")]
    pub(crate) tun_runner: tun::TunRunner,
    pub(crate) default_interface: SharedOutboundInterface,
    disable_keep_alive: bool,
    experimental: config::def::Experimental,
    pub dns_listener: ArcRunner,
    pub inbound_manager: Arc<InboundManager>,
    activation: std::sync::Mutex<Activation>,
    pub dns_listen: DNSListenAddr,
    pub dns_enabled: bool,
    /// Summary of the loaded config, for config and leak checks.
    pub config_facts: Arc<config::internal::facts::ConfigFacts>,
}

impl RuntimeComponents {
    pub(crate) fn is_ready(&self) -> bool {
        self.activation
            .lock()
            .is_ok_and(|state| matches!(*state, Activation::Ready))
    }

    pub(crate) async fn activate(&self) -> Result<()> {
        #[cfg(feature = "tun")]
        {
            let activation = self.tun_runner.start().await;
            self.stop_on_failed_activation(activation).await?;
        }
        self.apply_runtime_settings().await;
        // Each failure is logged. The other listeners work without it.
        self.start_listeners().await;
        Ok(())
    }

    pub(crate) async fn stop_on_failed_activation(
        &self,
        activation: Result<()>,
    ) -> Result<()> {
        if activation.is_err() {
            self.stop_listeners().await;
        }
        activation
    }

    /// Returns `false` when no GeoData source is configured, so nothing was
    /// updated.
    pub(crate) async fn update_geo(
        &self,
    ) -> std::result::Result<bool, crate::app::geo_update::GeoUpdateError> {
        if !self.geo_databases.is_configured() {
            return Ok(false);
        }
        self.geo_databases.update(&self.geo_client).await?;
        self.dns_resolver.clear_cache().await;
        Ok(true)
    }

    pub(crate) async fn replace_listeners(&self, previous: &Self) -> Vec<String> {
        // Stop accepting under the old policy before publishing the shared
        // interface.
        previous.stop_listeners().await;
        self.apply_runtime_settings().await;
        self.start_listeners().await
    }

    pub(crate) async fn apply_runtime_settings(&self) {
        use crate::proxy::anytls;
        proxy::utils::set_tcp_keepalive_disabled(self.disable_keep_alive);
        let settings = &self.experimental;
        self.statistics_manager
            .activate(
                &self.dns_resolver,
                settings.closed_flows_cap,
                settings.connection_diagnostics_retention_secs,
            )
            .await;
        anytls::set_buffer_config(
            settings
                .anytls_duplex_buffer_size
                .unwrap_or(anytls::DEFAULT_DUPLEX_BUFFER_SIZE),
            settings
                .anytls_relay_buffer_size
                .unwrap_or(anytls::DEFAULT_RELAY_BUFFER_SIZE),
        );
        #[cfg(feature = "tun")]
        self.tun_runner.activate_bindings().await;
        #[cfg(not(feature = "tun"))]
        {
            let interface = self.default_interface.read().await;
            *self.dispatcher.default_interface().write().await = interface.clone();
        }
    }

    /// Starts everything that listens, once. Returns what could not be bound.
    pub(crate) async fn start_listeners(&self) -> Vec<String> {
        let pending = {
            let Ok(mut state) = self.activation.lock() else {
                return Vec::new();
            };
            if !matches!(*state, Activation::Starting { .. }) {
                return Vec::new();
            }
            std::mem::replace(&mut *state, Activation::Ready)
        };
        let mut failures = self.dns_listener.start().await;
        // Listeners in the config come before the ones of providers.
        failures.extend(self.inbound_manager.start().await);
        if let Activation::Starting { cwd, providers } = pending {
            let manager = self.inbound_manager.clone();
            let resolver = self.dns_resolver.clone();
            tokio::spawn(async move {
                manager
                    .load_inbound_providers(cwd, providers, resolver)
                    .await;
            });
        }
        failures
    }

    pub(crate) async fn stop_listeners(&self) {
        if let Ok(mut state) = self.activation.lock() {
            *state = Activation::Stopped;
        }
        self.dns_listener.shutdown();
        self.dns_listener.join().await;
        self.inbound_manager.shutdown();
        self.inbound_manager.join().await;
        // Health checks, provider refreshes and group persistence of a
        // replaced configuration would otherwise keep running.
        self.outbound_manager.stop();
        self.router.stop();
    }
}

fn tun_interface_selection(config: &InternalConfig) -> Result<InterfaceSelection> {
    Ok(match &config.general.interface {
        Some(interface) if cfg!(target_os = "freebsd") => {
            return Err(Error::InvalidConfig(format!(
                "explicit TUN outbound interface {interface} is unsupported on \
                 FreeBSD"
            )));
        }
        Some(interface) => InterfaceSelection::Explicit(interface.clone()),
        // A Network Extension's own traffic never enters its tunnel, and
        // guessing the interface there can pick cellular over Wi-Fi. An
        // OpenHarmony app keeps its process out with `protectProcessNet`.
        None if config.tun.auto_detect_interface == Some(false)
            || cfg!(any(
                target_os = "ios",
                target_os = "tvos",
                target_env = "ohos"
            )) =>
        {
            InterfaceSelection::Disabled
        }
        None => InterfaceSelection::Detect,
    })
}

fn resolve_interface_selection(
    selection: &InterfaceSelection,
) -> Result<Option<OutboundInterface>> {
    match selection {
        InterfaceSelection::Explicit(interface) => {
            Ok(Some(interface.resolve().ok_or_else(|| {
                Error::InvalidConfig(format!(
                    "outbound interface {interface} not found"
                ))
            })?))
        }
        selection => Ok(selection.resolve()),
    }
}

#[cfg(test)]
pub(crate) fn tun_outbound_interface(
    config: &InternalConfig,
) -> Result<Option<OutboundInterface>> {
    resolve_interface_selection(&tun_interface_selection(config)?)
}

pub(crate) async fn create_components(
    cwd: PathBuf,
    cache_name: &str,
    config: InternalConfig,
    active: Option<&RuntimeComponents>,
) -> Result<RuntimeComponents> {
    let events = EventPublisher::default();
    let config_facts = Arc::new(config::internal::facts::ConfigFacts::from(&config));
    let (selection, default_interface) = if config.tun.enable {
        let selection = tun_interface_selection(&config)?;
        let interface = resolve_interface_selection(&selection)?;
        (selection, interface)
    } else {
        // Without TUN, only a configured `interface-name` binds outbound
        // sockets; one that is missing leaves them unbound, as before.
        let interface = config.general.interface.as_ref().and_then(|interface| {
            let resolved = interface.resolve();
            if resolved.is_none() {
                warn!("outbound interface {interface} not found");
            }
            resolved
        });
        (InterfaceSelection::Disabled, interface)
    };
    #[cfg(not(feature = "tun"))]
    let _ = selection;
    let default_interface: SharedOutboundInterface =
        Arc::new(tokio::sync::RwLock::new(default_interface));

    let cancellation_token = tokio_util::sync::CancellationToken::new();

    debug!("initializing cache store");
    let cache_store = profile::ThreadSafeCacheFile::with_persistence(
        cwd.join(cache_name).as_path().to_str().unwrap(),
        profile::Persistence {
            selected: config.profile.store_selected,
            fake_ip: config.dns.store_fake_ip,
            smart_stats: config.profile.store_smart_stats,
        },
    );

    let system_resolver = Arc::new(SystemResolver::new(config.dns.ipv6)?);

    #[cfg(feature = "plugin")]
    let plugins = proxy::plugin::load(&config.plugins, &cwd).await?;
    #[cfg(not(feature = "plugin"))]
    let plugins = {
        if !config.plugins.is_empty() {
            warn!("plugins are configured but this build has no `plugin` feature");
        }
        proxy::Plugins::default()
    };

    debug!("initializing bootstrap outbounds");

    let plain_outbounds = OutboundManager::load_plain_outbounds(
        config
            .proxies
            .into_values()
            .filter_map(|x| match x {
                OutboundProxy::ProxyServer(s) => Some(s),
                _ => None,
            })
            .collect(),
        &cwd,
        &plugins,
    );

    // Create a shared outbound registry seeded with plain outbounds.
    // After OutboundManager is initialized it will be extended with all
    // handlers (plain + proxy groups + provider proxies), so DNS clients
    // and the HTTP client can use any of them for bootstrap traffic.
    let outbound_registry = Arc::new(tokio::sync::RwLock::new(
        plain_outbounds
            .iter()
            .map(|x| (x.name().to_string(), x.clone()))
            .collect(),
    ));

    let client = HttpClient::new(
        system_resolver.clone(),
        Some(outbound_registry.clone()),
        None,
    )?;

    // Download the dashboard if both `external-ui` and `external-ui-url` are
    // configured and the directory is absent or empty. This is done here so
    // it can use the proxy-aware HTTP client (plain outbound handlers are
    // already loaded into the registry at this point).
    if let (Some(ui_path), Some(download_url)) = (
        &config.general.controller.external_ui,
        &config.general.controller.external_ui_download_url,
    ) {
        let dir = cwd.join(ui_path);
        let url = download_url.clone();
        dashboard::download_dashboard(dir, &url, &client)
            .await
            .unwrap_or_else(|e| warn!("dashboard download failed: {}", e));
    }

    debug!("initializing dns resolver");
    // Clone the dns.listen for the DNS Server later before we consume the
    // config TODO: we should separate the DNS resolver and DNS server
    // config here
    let dns_listen = config.dns.listen.clone();
    let dns_enable = config.dns.enable;
    let dns_rule_sets = config.dns.rule_sets.clone();

    let pending_country_mmdb: Option<dns::PendingMmdb> = config
        .general
        .mmdb
        .as_ref()
        .map(|_| Arc::new(OnceLock::new()));

    // When `dns.respect-rules` is true, share a `RuleDispatch` between the
    // resolver and the (later-built) router + outbound manager. The DNS
    // runtime provider consults the OnceLocks at dial time and falls back to
    // DIRECT until they are populated.
    let rule_dispatch: Option<Arc<dns::RuleDispatch>> = if config.dns.respect_rules {
        Some(dns::RuleDispatch::new())
    } else {
        None
    };

    let dns_resolver = dns::resolver::new(
        config.dns,
        Some(cache_store.clone()),
        pending_country_mmdb.clone(),
        &outbound_registry,
        rule_dispatch.clone(),
        Some(default_interface.clone()),
        events.clone(),
    )
    .await;

    debug!("initializing outbound manager");
    let groups = config
        .proxy_groups
        .into_values()
        .filter_map(|x| match x {
            OutboundProxy::ProxyGroup(g) => Some(g),
            _ => None,
        })
        .collect();
    let proxy_health = ProxyHealth::new(
        dns_resolver.clone(),
        config.general.routing_mark,
        config.general.unified_delay,
        default_interface.clone(),
        events.clone(),
    );
    // An error from here on ends the background tasks that already run.
    let stop_on_error = proxy_health.shutdown_token().clone().drop_guard();
    let outbound_manager = Arc::new(
        OutboundManager::new(OutboundManagerOptions {
            plain_outbounds,
            groups,
            proxy_providers: config.proxy_providers,
            proxy_names: config.proxy_names,
            dns_resolver: dns_resolver.clone(),
            cache_store: cache_store.clone(),
            cwd: cwd.to_string_lossy().to_string(),
            proxy_health,
            outbound_registry,
            plugins,
        })
        .await?,
    );

    if let Some(rd) = &rule_dispatch
        && rd
            .outbound_manager
            .set(Arc::downgrade(&outbound_manager))
            .is_err()
    {
        warn!(
            "RuleDispatch outbound_manager OnceLock was already set — this is \
             unexpected and indicates a double-initialization bug"
        );
    }

    // The new router needs the databases to compile its rules. During a
    // reload the current dispatcher remains available for these downloads.
    let geo_client =
        |dispatcher| client.for_geodata(outbound_manager.clone(), dispatcher);
    let geo_databases = GeoDatabases::load(
        &cwd,
        &config.general,
        &geo_client(active.map(|x| x.dispatcher.clone())),
    )
    .await?;
    let country_mmdb = geo_databases.mmdb(Database::Country);
    if let (Some(pending), Some(mmdb)) = (pending_country_mmdb, &country_mmdb) {
        let _ = pending.set(mmdb.clone());
        // Earlier answers were accepted without GEOIP.
        dns_resolver.clear_cache().await;
    }

    debug!("initializing router");
    // Rule providers compile GeoSite groups whenever they refresh.
    let keep_sites = !config.rule_providers.is_empty();
    let router = Router::new(
        config.rules,
        config.rule_providers,
        dns_resolver.clone(),
        country_mmdb,
        geo_databases.mmdb(Database::Asn),
        geo_databases.sites(),
        cwd.to_string_lossy().to_string(),
    )?;
    let router = Arc::new(router);
    dns_rule_sets.bind(router.get_rule_providers());
    // Some providers may have loaded before they were bound.
    for name in router.get_rule_providers().keys() {
        dns_resolver.rule_set_loaded(name).await;
    }
    if !keep_sites {
        geo_databases.release_sites();
    }

    if let Some(rd) = &rule_dispatch
        && rd.router.set(Arc::downgrade(&router)).is_err()
    {
        warn!(
            "RuleDispatch router OnceLock was already set — this is unexpected and \
             indicates a double-initialization bug"
        );
    }

    // Connections outlive a reload, so their statistics and the interface they
    // dial from must too.
    let (statistics_manager, dispatch_interface) = match active {
        Some(active) => (
            active.statistics_manager.clone(),
            active.dispatcher.default_interface().clone(),
        ),
        None => {
            // The API can dial before activation.
            let interface = default_interface.read().await.clone();
            (
                StatisticsManager::new(),
                Arc::new(tokio::sync::RwLock::new(interface)),
            )
        }
    };

    debug!("initializing dispatcher");
    if active.is_none() {
        statistics_manager.set_event_publisher(events.clone());
    }
    let dispatcher = Arc::new(Dispatcher::new(DispatcherOptions {
        outbound_manager: outbound_manager.clone(),
        router: router.clone(),
        resolver: dns_resolver.clone(),
        mode: config.general.mode,
        statistics_manager: statistics_manager.clone(),
        tcp_buffer_size: config
            .experimental
            .as_ref()
            .and_then(|e| e.tcp_buffer_size),
        default_interface: dispatch_interface,
    }));

    debug!("initializing authenticator");
    let authenticator = Arc::new(auth::PlainAuthenticator::new(config.users));

    debug!("initializing inbound manager");
    let inbound_manager = Arc::new(
        InboundManager::new(
            dispatcher.clone(),
            authenticator,
            config.listeners,
            config.general.allow_lan,
            Some(cancellation_token.child_token()),
            Some(dns_resolver.clone()),
        )
        .await,
    );

    #[cfg(feature = "tun")]
    debug!("initializing tun runner");
    #[cfg(feature = "tun")]
    let tun_runner = tun::TunRunner::new(
        config.tun,
        default_interface.clone(),
        selection,
        dispatcher.clone(),
        dns_resolver.clone(),
        active.is_none(),
    );

    debug!("initializing dns listener");
    let dns_listener: ArcRunner = Arc::new(dns::DnsRunner::new(
        dns_enable,
        dns_listen.clone(),
        dns_resolver.clone(),
        &cwd,
        Some(cancellation_token.child_token()),
    ));

    stop_on_error.disarm();
    info!("all components initialized");
    Ok(RuntimeComponents {
        events,
        default_interface,
        disable_keep_alive: config.general.disable_keep_alive,
        geo_databases,
        geo_client: geo_client(Some(dispatcher.clone())),
        cache_store,
        dns_resolver,
        outbound_manager,
        router,
        dispatcher,
        statistics_manager,
        inbound_manager,
        activation: std::sync::Mutex::new(Activation::Starting {
            cwd: cwd.to_string_lossy().to_string(),
            providers: config.inbound_providers,
        }),
        #[cfg(feature = "tun")]
        tun_runner,
        experimental: config.experimental.unwrap_or_default(),
        dns_listener,
        dns_listen,
        dns_enabled: dns_enable,
        config_facts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::SocksAddr;
    use bytes::BytesMut;
    use std::{io, net::SocketAddr, time::Duration};
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
        net::{TcpStream, UdpSocket},
    };

    /// Reloads into `new` and waits until nothing holds the old config.
    async fn replace_and_wait_for_drop(
        new: &RuntimeComponents,
        old: Arc<RuntimeComponents>,
    ) -> anyhow::Result<()> {
        let components = Arc::downgrade(&old);
        let outbounds = Arc::downgrade(&old.outbound_manager);
        let resolver = Arc::downgrade(&old.dns_resolver);
        let router = Arc::downgrade(&old.router);
        let dispatcher = Arc::downgrade(&old.dispatcher);
        let inbounds = Arc::downgrade(&old.inbound_manager);

        anyhow::ensure!(new.replace_listeners(&old).await.is_empty());
        old.events.revoke();
        drop(old);

        tokio::time::timeout(Duration::from_secs(10), async {
            while components.strong_count() > 0
                || outbounds.strong_count() > 0
                || resolver.strong_count() > 0
                || router.strong_count() > 0
                || dispatcher.strong_count() > 0
                || inbounds.strong_count() > 0
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        Ok(())
    }

    #[tokio::test]
    async fn replaced_runtime_components_drop_without_reference_cycles()
    -> anyhow::Result<()> {
        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir()?;
        let yaml = r#"
mixed-port: 0
dns:
  enable: true
  enhanced-mode: fake-ip
  respect-rules: true
  nameserver:
    - 192.0.2.53
  fallback:
    - 198.51.100.53
  nameserver-policy:
    "example.test": 203.0.113.53
proxies:
  - name: node-a
    type: anytls
    server: 192.0.2.10
    port: 443
    password: secret
proxy-groups:
  - name: Auto
    type: url-test
    url: http://192.0.2.1/generate_204
    interval: 300
    proxies:
      - node-a
  - name: Fallback
    type: fallback
    url: http://192.0.2.1/generate_204
    interval: 300
    proxies:
      - node-a
  - name: Proxy
    type: select
    proxies:
      - Auto
      - Fallback
      - DIRECT
rules:
  - MATCH,Proxy
"#;
        let cfg1 = crate::Config::Str(yaml.to_owned()).try_parse()?;
        let old = Arc::new(
            create_components(cwd.path().into(), "cache.db", cfg1, None).await?,
        );

        let cfg2 = crate::Config::Str(yaml.to_owned()).try_parse()?;
        let replacement = Arc::new(
            create_components(cwd.path().into(), "cache.db", cfg2, Some(&old))
                .await?,
        );
        replace_and_wait_for_drop(&replacement, old).await?;

        replacement.stop_listeners().await;
        replacement.statistics_manager.stop().await;
        Ok(())
    }

    async fn ping(
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    ) -> io::Result<()> {
        stream.write_all(b"hello").await?;
        let mut reply = [0; 5];
        stream.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"world");
        Ok(())
    }

    /// TCP tunnels outlive a reload and UDP associations end with their
    /// listener; neither keeps the old config.
    #[tokio::test]
    async fn open_connections_do_not_keep_the_replaced_config() -> anyhow::Result<()>
    {
        use crate::proxy::{
            OutboundHandler,
            socks::inbound::{decode_datagram, encode_datagram},
            utils::test_utils::echo::TcpEchoServer,
        };

        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir()?;
        let mixed = crate::tests::bind_tcp_and_udp().await?.0.local_addr()?;
        let anytls = crate::tests::bind_tcp_and_udp().await?.0.local_addr()?;
        let create = async |active| {
            let config = crate::Config::Str(format!(
                "mixed-port: {}
listeners:
  - {{name: a, type: anytls, listen: 127.0.0.1, port: {}, password: p}}
proxy-groups:
  - {{name: Proxy, type: select, proxies: [DIRECT]}}
rules: ['MATCH,Proxy']",
                mixed.port(),
                anytls.port()
            ))
            .try_parse()?;
            create_components(cwd.path().into(), "cache.db", config, active).await
        };
        let old = Arc::new(create(None).await?);
        assert_eq!(old.start_listeners().await, [""; 0]);

        let echo = TcpEchoServer::start().await?;
        let target = format!("127.0.0.1:{}", echo.port());
        let mut http = TcpStream::connect(mixed).await?;
        http.write_all(format!("CONNECT {target} HTTP/1.1\r\n\r\n").as_bytes())
            .await?;
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\n") {
            response.push(http.read_u8().await?);
        }
        assert!(response.starts_with(b"HTTP/1.1 200"));
        ping(&mut http).await?;

        // Greets without authentication, then sends `command` for `target`.
        let socks5 = async |command, target: SocketAddr| {
            let mut stream = TcpStream::connect(mixed).await?;
            let mut request = BytesMut::from(&[5, 1, 0, 5, command, 0][..]);
            SocksAddr::from(target).write_buf(&mut request);
            stream.write_all(&request).await?;
            let mut reply = [0; 5];
            stream.read_exact(&mut reply).await?;
            assert_eq!(reply, [5, 0, 5, 0, 0]);
            let bound = SocksAddr::read_from(&mut stream).await?;
            anyhow::Ok((stream, bound.must_into_socket_addr()))
        };
        let socks_echo = TcpEchoServer::start().await?;
        let (mut socks, _) =
            socks5(1, ([127, 0, 0, 1], socks_echo.port()).into()).await?;
        ping(&mut socks).await?;

        let (mut udp_control, relay) = socks5(3, ([0, 0, 0, 0], 0).into()).await?;
        let server = UdpSocket::bind("127.0.0.1:0").await?;
        let client = UdpSocket::bind("127.0.0.1:0").await?;
        let request = encode_datagram(b"hello", &server.local_addr()?.into());
        client.send_to(&request, relay).await?;
        let mut buf = [0; 64];
        let (len, from) = server.recv_from(&mut buf).await?;
        server.send_to(&buf[..len], from).await?;
        let len = client.recv(&mut buf).await?;
        assert_eq!(decode_datagram(&buf[..len])?.1, b"hello");

        let anytls_echo = TcpEchoServer::start().await?;
        let config: crate::config::internal::proxy::OutboundAnytls =
            serde_yaml::from_str(&format!(
                "{{name: c, server: 127.0.0.1, port: {}, password: p, \
                 skip-cert-verify: true}}",
                anytls.port()
            ))?;
        let session = crate::session::Session {
            destination: SocketAddr::from(([127, 0, 0, 1], anytls_echo.port()))
                .into(),
            ..Default::default()
        };
        let mut anytls = crate::proxy::anytls::Handler::try_from(config)?
            .connect_stream(&session, old.dns_resolver.clone())
            .await?
            .io;
        ping(&mut anytls).await?;

        let new = create(Some(&old)).await?;
        replace_and_wait_for_drop(&new, old).await?;

        assert_eq!(udp_control.read(&mut buf).await?, 0);
        ping(&mut http).await?;
        ping(&mut socks).await?;
        ping(&mut anytls).await?;

        new.stop_listeners().await;
        new.statistics_manager.stop().await;
        Ok(())
    }

    async fn read_http_headers(
        s: &mut tokio::net::TcpStream,
    ) -> std::io::Result<Vec<u8>> {
        use tokio::io::AsyncReadExt;

        let mut buf = Vec::new();
        while !buf.ends_with(b"\r\n\r\n") {
            buf.push(s.read_u8().await?);
        }
        Ok(buf)
    }

    async fn assert_socket_closed(
        s: &mut tokio::net::TcpStream,
    ) -> anyhow::Result<()> {
        use std::io;
        use tokio::io::AsyncReadExt;

        let mut buf = [0u8; 16];
        match tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf)).await? {
            Ok(0) => Ok(()),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                ) =>
            {
                Ok(())
            }
            other => anyhow::bail!("expected closed socket, got {other:?}"),
        }
    }

    /// Idle HTTP/1.1 keep-alive connections (on both `port:` and
    /// `mixed-port:`), stalled partial first-request headers, and silent
    /// preconnect sockets must close on listener stop so they do not pin a
    /// replaced configuration.
    #[tokio::test]
    async fn http_keepalive_and_preconnect_connections_do_not_pin_replaced_config()
    -> anyhow::Result<()> {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, TcpStream},
        };

        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir()?;
        let http_port = crate::tests::bind_tcp_and_udp().await?.0.local_addr()?;
        let mixed_port = crate::tests::bind_tcp_and_udp().await?.0.local_addr()?;
        let create = async |active| {
            let config = crate::Config::Str(format!(
                "port: {}
mixed-port: {}
proxy-groups:
  - {{name: Proxy, type: select, proxies: [DIRECT]}}
rules: ['MATCH,Proxy']",
                http_port.port(),
                mixed_port.port(),
            ))
            .try_parse()?;
            create_components(cwd.path().into(), "cache.db", config, active).await
        };
        let old = Arc::new(create(None).await?);
        assert_eq!(old.start_listeners().await, [""; 0]);

        let spawn_keepalive_origin = async || -> anyhow::Result<(
            std::net::SocketAddr,
            tokio::task::JoinHandle<()>,
        )> {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let task = tokio::spawn(async move {
                let Ok((mut s, _)) = listener.accept().await else {
                    return;
                };
                let mut req_buf = [0u8; 512];
                let _ = s.read(&mut req_buf).await;
                let resp = concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Content-Length: 2\r\n",
                    "Connection: keep-alive\r\n\r\n",
                    "ok",
                );
                let _ = s.write_all(resp.as_bytes()).await;
                // Stay open until the proxy drops its pooled upstream socket.
                let _ = s.read(&mut req_buf).await;
            });
            Ok((addr, task))
        };

        let (http_origin, http_origin_task) = spawn_keepalive_origin().await?;
        let (mixed_origin, mixed_origin_task) = spawn_keepalive_origin().await?;

        // 1) Idle HTTP/1.1 keep-alive clients on both `port:` and
        //    `mixed-port:`.
        let mut http_ka = TcpStream::connect(http_port).await?;
        http_ka
            .write_all(
                format!(
                    "GET http://{http_origin}/ HTTP/1.1\r\nHost: \
                     {http_origin}\r\nConnection: keep-alive\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
        assert!(
            read_http_headers(&mut http_ka)
                .await?
                .starts_with(b"HTTP/1.1 200")
        );
        let mut body = [0u8; 2];
        http_ka.read_exact(&mut body).await?;
        assert_eq!(&body, b"ok");

        let mut mixed_ka = TcpStream::connect(mixed_port).await?;
        mixed_ka
            .write_all(
                format!(
                    "GET http://{mixed_origin}/ HTTP/1.1\r\nHost: \
                     {mixed_origin}\r\nConnection: keep-alive\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
        assert!(
            read_http_headers(&mut mixed_ka)
                .await?
                .starts_with(b"HTTP/1.1 200")
        );
        mixed_ka.read_exact(&mut body).await?;
        assert_eq!(&body, b"ok");

        // 2) Stalled partial HTTP first-request header on `port:`.
        let mut partial_http = TcpStream::connect(http_port).await?;
        partial_http.write_all(b"GET http://example.com/").await?;

        // 3) Silent preconnect sockets (0 bytes sent) on `port:` &
        //    `mixed-port:`.
        let mut silent_http = TcpStream::connect(http_port).await?;
        let mut silent_mixed = TcpStream::connect(mixed_port).await?;

        let new = Arc::new(create(Some(&old)).await?);
        replace_and_wait_for_drop(&new, old).await?;

        assert_socket_closed(&mut http_ka).await?;
        assert_socket_closed(&mut mixed_ka).await?;
        assert_socket_closed(&mut partial_http).await?;
        assert_socket_closed(&mut silent_http).await?;
        assert_socket_closed(&mut silent_mixed).await?;
        tokio::time::timeout(Duration::from_secs(3), http_origin_task).await??;
        tokio::time::timeout(Duration::from_secs(3), mixed_origin_task).await??;

        new.stop_listeners().await;
        new.statistics_manager.stop().await;
        Ok(())
    }

    /// Graceful HTTP shutdown on reload must let in-flight requests, streaming
    /// or still waiting for response headers, finish cleanly before closing
    /// their connections, without holding the replaced configuration.
    #[tokio::test]
    async fn in_flight_http_requests_finish_across_reload_then_close()
    -> anyhow::Result<()> {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, TcpStream},
            sync::oneshot,
        };

        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir()?;
        let mixed_port = crate::tests::bind_tcp_and_udp().await?.0.local_addr()?;
        let create = async |active| {
            let config = crate::Config::Str(format!(
                "mixed-port: {}
proxy-groups:
  - {{name: Proxy, type: select, proxies: [DIRECT]}}
rules: ['MATCH,Proxy']",
                mixed_port.port(),
            ))
            .try_parse()?;
            create_components(cwd.path().into(), "cache.db", config, active).await
        };
        let old = Arc::new(create(None).await?);
        assert_eq!(old.start_listeners().await, [""; 0]);

        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let origin_addr = origin.local_addr()?;
        let (resume_tx, resume_rx) = oneshot::channel::<()>();
        let origin_task = tokio::spawn(async move {
            let Ok((mut s, _)) = origin.accept().await else {
                return;
            };
            let mut req_buf = [0u8; 512];
            let _ = s.read(&mut req_buf).await;
            let resp = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Length: 10\r\n",
                "Connection: keep-alive\r\n\r\n",
                "hello",
            );
            let _ = s.write_all(resp.as_bytes()).await;
            let _ = resume_rx.await;
            let _ = s.write_all(b"world").await;
        });

        let mut streaming = TcpStream::connect(mixed_port).await?;
        streaming
            .write_all(
                format!(
                    "GET http://{origin_addr}/ HTTP/1.1\r\nHost: \
                     {origin_addr}\r\nConnection: keep-alive\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
        assert!(
            read_http_headers(&mut streaming)
                .await?
                .starts_with(b"HTTP/1.1 200")
        );
        let mut first_half = [0u8; 5];
        streaming.read_exact(&mut first_half).await?;
        assert_eq!(&first_half, b"hello");

        let slow_origin = TcpListener::bind("127.0.0.1:0").await?;
        let slow_addr = slow_origin.local_addr()?;
        let mut waiting = TcpStream::connect(mixed_port).await?;
        waiting
            .write_all(
                format!(
                    "GET http://{slow_addr}/ HTTP/1.1\r\nHost: {slow_addr}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
        let (mut slow_upstream, _) =
            tokio::time::timeout(Duration::from_secs(3), slow_origin.accept())
                .await??;
        read_http_headers(&mut slow_upstream).await?;

        let new = Arc::new(create(Some(&old)).await?);
        replace_and_wait_for_drop(&new, old).await?;

        let _ = resume_tx.send(());
        let mut second_half = [0u8; 5];
        tokio::time::timeout(
            Duration::from_secs(3),
            streaming.read_exact(&mut second_half),
        )
        .await??;
        assert_eq!(&second_half, b"world");
        assert_socket_closed(&mut streaming).await?;

        slow_upstream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await?;
        let headers = tokio::time::timeout(
            Duration::from_secs(3),
            read_http_headers(&mut waiting),
        )
        .await??;
        assert!(headers.starts_with(b"HTTP/1.1 200"));
        assert_socket_closed(&mut waiting).await?;
        tokio::time::timeout(Duration::from_secs(3), origin_task).await??;

        new.stop_listeners().await;
        new.statistics_manager.stop().await;
        Ok(())
    }
}
