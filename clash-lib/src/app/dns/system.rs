use super::{
    ClashResolver, Client, DnsError, EnhancedResolver, ThreadSafeDNSClient,
    Upstream,
    config::NameServer,
    dns_client::DNSNetMode,
    helper::{ClientOptions, make_clients},
};
use crate::{app::net::OutboundInterface, config::config::Interface};
use async_trait::async_trait;
use hickory_proto::op::Message;
use std::{
    fmt::{Debug, Formatter},
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use tracing::{debug, warn};

const SERVERS_TTL: Duration = Duration::from_secs(30);

struct Discovered {
    at: Instant,
    servers: Vec<SocketAddr>,
    clients: Vec<ThreadSafeDNSClient>,
}

/// Asks the DNS servers the operating system is configured with.
pub struct SystemClient {
    /// Interface the nameserver config pins the discovered servers to.
    interface: Option<OutboundInterface>,
    /// Answers while the system has no usable server.
    fallback: Option<Arc<dyn ClashResolver>>,
    options: ClientOptions,
    discovered: Mutex<Option<Discovered>>,
}

impl Debug for SystemClient {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemClient").finish_non_exhaustive()
    }
}

#[async_trait]
impl Client for SystemClient {
    fn id(&self) -> String {
        "system".to_owned()
    }

    fn upstream(&self) -> Upstream {
        Upstream {
            id: self.id(),
            interface: self.interface.as_ref().map(|x| x.name.clone()),
            ..Default::default()
        }
    }

    async fn exchange(&self, msg: &Message) -> Result<Message, DnsError> {
        let clients = self.clients().await;
        if !clients.is_empty() {
            return EnhancedResolver::batch_exchange(&clients, msg).await;
        }
        match &self.fallback {
            Some(resolver) => resolver.exchange(msg).await,
            None => Err(DnsError::NoNameserver),
        }
    }

    /// Forget the discovered servers: the network may have changed.
    async fn reset(&self) {
        self.discovered.lock().await.take();
    }
}

impl SystemClient {
    pub fn new(
        interface: Option<OutboundInterface>,
        fallback: Option<Arc<dyn ClashResolver>>,
        options: ClientOptions,
    ) -> Self {
        Self {
            interface,
            fallback,
            options,
            discovered: Default::default(),
        }
    }

    async fn clients(&self) -> Vec<ThreadSafeDNSClient> {
        let mut discovered = self.discovered.lock().await;
        if let Some(d) = &*discovered
            && d.at.elapsed() < SERVERS_TTL
        {
            return d.clients.clone();
        }

        let mut servers = self.system_servers().await.unwrap_or_else(|e| {
            warn!("failed to read the system DNS servers: {e}");
            vec![]
        });
        servers.retain(|server| is_usable(*server, &self.options.own_dns));
        debug!("system DNS servers: {servers:?}");

        // Unchanged servers keep their connections.
        let clients = match discovered.take() {
            Some(d) if d.servers == servers => d.clients,
            _ => {
                let servers = servers.iter().map(|server| NameServer {
                    net: DNSNetMode::Udp,
                    host: match server.ip() {
                        IpAddr::V4(ip) => url::Host::Ipv4(ip),
                        IpAddr::V6(ip) => url::Host::Ipv6(ip),
                    },
                    port: server.port(),
                    path: None,
                    interface: self.interface.clone(),
                    proxy: None,
                });
                make_clients(
                    servers.collect(),
                    None,
                    Default::default(),
                    None,
                    &self.options,
                )
                .await
            }
        };
        if !clients.is_empty() {
            *discovered = Some(Discovered {
                at: Instant::now(),
                servers,
                clients: clients.clone(),
            });
        }
        clients
    }

    /// Only the outbound adapter's servers: the first answer wins, and those of
    /// another adapter may deny names that only this network knows.
    #[cfg(windows)]
    async fn system_servers(&self) -> io::Result<Vec<SocketAddr>> {
        let mut iface = self.interface.clone();
        if let (None, Some(default)) = (&iface, &self.options.default_iface) {
            iface = default.read().await.clone();
        }
        let Some(iface) = iface.or_else(crate::app::net::get_outbound_interface)
        else {
            return Ok(vec![]);
        };
        Ok(ipconfig::get_adapters()
            .map_err(io::Error::other)?
            .iter()
            .filter(|adapter| adapter.friendly_name() == iface.name)
            .flat_map(|adapter| adapter.dns_servers())
            .map(|ip| SocketAddr::new(*ip, 53))
            .collect())
    }

    #[cfg(not(any(windows, target_os = "ios", target_os = "android")))]
    async fn system_servers(&self) -> io::Result<Vec<SocketAddr>> {
        use hickory_resolver::system_conf;

        let (config, _) =
            system_conf::read_system_conf().map_err(io::Error::other)?;
        // The systemd-resolved stub sends its own queries, which a TUN would
        // hijack back to us: ask its upstreams instead.
        #[cfg(target_os = "linux")]
        let config = if config.name_servers().iter().any(|s| is_resolved_stub(s.ip))
            && let Ok(data) = std::fs::read("/run/systemd/resolve/resolv.conf")
        {
            system_conf::parse_resolv_conf(data)
                .map_err(io::Error::other)?
                .0
        } else {
            config
        };
        Ok(config
            .name_servers()
            .iter()
            .map(|s| {
                let port = s.connections.first().map_or(53, |c| c.port);
                SocketAddr::new(s.ip, port)
            })
            .collect())
    }

    /// Config parsing skips `system` here.
    #[cfg(any(target_os = "ios", target_os = "android"))]
    async fn system_servers(&self) -> io::Result<Vec<SocketAddr>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(target_os = "linux")]
fn is_resolved_stub(ip: IpAddr) -> bool {
    ip == IpAddr::from([127, 0, 0, 53]) || ip == IpAddr::from([127, 0, 0, 54])
}

fn is_usable(server: SocketAddr, own_dns: &[SocketAddr]) -> bool {
    let ip = server.ip();
    let reachable = match ip {
        IpAddr::V4(ip) => !ip.is_unspecified(),
        // Link-local servers come without their zone, and Windows lists
        // site-local ones (fec0::/10) that do not exist.
        IpAddr::V6(ip) => {
            !ip.is_unspecified() && ip.segments()[0] & 0xff80 != 0xfe80
        }
    };
    reachable
        && !own_dns.iter().any(|own| {
            own.port() == server.port()
                && (own.ip() == ip
                    || own.ip().is_unspecified()
                        // `[::]` also takes IPv4 queries.
                        && (own.is_ipv6() || server.is_ipv4())
                        && (ip.is_loopback()
                            || Interface::IpAddr(ip).resolve().is_some()))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::dns::MockClashResolver;

    #[test]
    fn unusable_servers_are_dropped() -> anyhow::Result<()> {
        for (server, own, usable) in [
            ("192.0.2.1:53", "198.18.0.2:53", true),
            ("198.18.0.2:53", "198.18.0.2:53", false),
            // Another local resolver, then our own listener.
            ("127.0.0.1:53", "0.0.0.0:1053", true),
            ("127.0.0.1:53", "0.0.0.0:53", false),
            ("127.0.0.1:53", "[::]:53", false),
            ("[::1]:53", "0.0.0.0:53", true),
            ("192.0.2.1:53", "0.0.0.0:53", true),
            ("0.0.0.0:53", "198.18.0.2:53", false),
            ("[2001:db8::1]:53", "198.18.0.2:53", true),
            ("[fe80::1]:53", "198.18.0.2:53", false),
            ("[fec0:0:0:ffff::1]:53", "198.18.0.2:53", false),
        ] {
            assert_eq!(
                is_usable(server.parse()?, &[own.parse()?]),
                usable,
                "{server} with {own}"
            );
        }
        Ok(())
    }

    fn client(
        fallback: Option<Arc<dyn ClashResolver>>,
        age: Duration,
    ) -> anyhow::Result<SystemClient> {
        #[derive(Debug)]
        struct Upstream;

        #[async_trait]
        impl Client for Upstream {
            fn id(&self) -> String {
                "upstream".into()
            }

            async fn exchange(&self, _: &Message) -> Result<Message, DnsError> {
                Err(DnsError::NoQuery)
            }
        }

        let mut client = SystemClient::new(None, fallback, Default::default());
        let at = Instant::now()
            .checked_sub(age)
            .ok_or_else(|| anyhow::anyhow!("clock too young"))?;
        client.discovered = Mutex::new(Some(Discovered {
            at,
            // Never what the system has.
            servers: vec!["192.0.2.1:53".parse()?],
            clients: vec![Arc::new(Upstream)],
        }));
        Ok(client)
    }

    #[tokio::test]
    async fn servers_are_kept_until_they_expire_or_a_reset() -> anyhow::Result<()> {
        let is_kept = |clients: Vec<ThreadSafeDNSClient>| {
            clients.iter().any(|c| c.id() == "upstream")
        };
        let fresh = client(None, Duration::ZERO)?;
        assert!(is_kept(fresh.clients().await));
        fresh.reset().await;
        assert!(!is_kept(fresh.clients().await));
        let expired = client(None, SERVERS_TTL)?;
        assert!(!is_kept(expired.clients().await));
        Ok(())
    }

    #[tokio::test]
    async fn without_servers_the_fallback_answers() -> anyhow::Result<()> {
        let empty = |fallback| -> anyhow::Result<SystemClient> {
            let mut client = client(fallback, Duration::ZERO)?;
            if let Some(d) = client.discovered.get_mut() {
                d.clients.clear();
            }
            Ok(client)
        };
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_exchange()
            .once()
            .returning(|msg| Ok(msg.clone()));
        let msg = Message::query();
        assert!(
            empty(Some(Arc::new(resolver)))?
                .exchange(&msg)
                .await
                .is_ok()
        );
        assert!(matches!(
            empty(None)?.exchange(&msg).await,
            Err(DnsError::NoNameserver)
        ));
        Ok(())
    }
}
