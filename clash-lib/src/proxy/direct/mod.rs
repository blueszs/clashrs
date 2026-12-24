use std::{
    fmt::Debug,
    io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

pub(crate) mod datagram;

use crate::{
    app::dns::ThreadSafeDNSResolver,
    common::errors::{ProxyError, map_io_error},
    proxy::{
        Connected, ConnectedDatagram, ConnectedStream, OutboundHandler,
        datagram::PacketDatagram,
        direct::datagram::DirectUdpIo,
        utils::{new_tcp_stream_happy_eyeballs, new_udp_socket},
    },
    session::{ConnectStageName, ProxyName, Session, Type},
};

use super::{
    ConnectorType, DialWithConnector, OutboundType, PlainProxyAPIResponse,
    utils::RemoteConnector,
};
use async_trait::async_trait;
use futures::{
    FutureExt, Stream, StreamExt, TryFutureExt,
    stream::{self, FuturesUnordered},
};

/// The addresses of the first family that has any. IPv4 waits briefly for IPv6
/// (RFC 8305 section 3).
async fn first_addresses(
    lookups: &mut (impl Stream<Item = anyhow::Result<Vec<IpAddr>>> + Unpin),
) -> io::Result<Vec<IpAddr>> {
    const RESOLUTION_DELAY: Duration = Duration::from_millis(50);

    let mut failure = None;
    while let Some(result) = lookups.next().await {
        match result {
            Ok(mut ips) if !ips.is_empty() => {
                if ips.iter().all(IpAddr::is_ipv4)
                    && let Ok(Some(Ok(v6))) =
                        tokio::time::timeout(RESOLUTION_DELAY, lookups.next()).await
                {
                    ips.extend(v6);
                }
                return Ok(ips);
            }
            Ok(_) => {}
            Err(err) => failure = Some(err),
        }
    }
    Err(failure.map_or_else(|| ProxyError::TargetResolution.into(), map_io_error))
}

#[derive(Clone)]
pub struct Handler {
    pub name: ProxyName,
}

impl Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Direct").field("name", &self.name).finish()
    }
}

impl Handler {
    pub fn new(name: impl Into<ProxyName>) -> Self {
        Self { name: name.into() }
    }
}

impl DialWithConnector for Handler {}

#[async_trait]
impl OutboundHandler for Handler {
    fn identity(&self) -> &ProxyName {
        &self.name
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Direct
    }

    async fn support_udp(&self) -> bool {
        true
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<ConnectedStream> {
        let host = sess.destination.host();
        let mut lookups = FuturesUnordered::new();
        let ips = if let Some(ip) = sess.destination.ip() {
            vec![ip]
        } else {
            if resolver.ipv6() {
                lookups.push(
                    resolver
                        .resolve_v6(&host, false)
                        .map_ok(|ips| ips.into_iter().map(IpAddr::from).collect())
                        .boxed(),
                );
            }
            lookups.push(
                resolver
                    .resolve_v4(&host, false)
                    .map_ok(|ips| ips.into_iter().map(IpAddr::from).collect())
                    .boxed(),
            );
            let dns_started = std::time::Instant::now();
            let first = first_addresses(&mut lookups).await;
            sess.connect_diagnostics.record(
                ConnectStageName::DestinationDns,
                dns_started,
                &first,
            );
            first?
        };
        // A lookup that is still running joins the race when it answers, and is
        // dropped with it.
        let port = sess.destination.port();
        let addrs = stream::iter(ips)
            .chain(lookups.flat_map(|ips| stream::iter(ips.unwrap_or_default())))
            .map(|ip| SocketAddr::new(ip, port));

        let tcp_started = std::time::Instant::now();
        let tcp_result =
            new_tcp_stream_happy_eyeballs(addrs, sess.iface.as_ref(), sess.so_mark)
                .await;
        sess.connect_diagnostics.record(
            ConnectStageName::TcpConnect,
            tcp_started,
            &tcp_result,
        );
        let s = tcp_result?;

        Ok(Connected::new(Box::new(s), self))
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<ConnectedDatagram> {
        // The outbound socket is shared across ALL destinations from the same
        // client (keyed by src_addr only in the dispatcher). Use a dual-stack
        // socket so one socket can send to both IPv4 and IPv6 destinations
        // without EAFNOSUPPORT.
        // Our own dials, like DNS, have one destination. A loopback one is
        // unreachable through a physical interface.
        let to_loopback = sess.typ == Type::Ignore
            && sess.destination.ip().is_some_and(|ip| ip.is_loopback());
        let iface = sess.iface.as_ref().filter(|_| !to_loopback);
        let udp = new_udp_socket(None, iface, sess.so_mark, None).await?;
        Ok(Connected::new(
            Box::new(PacketDatagram::new(DirectUdpIo::with_diagnostics(
                udp,
                resolver,
                sess.connect_diagnostics.clone(),
            ))),
            self,
        ))
    }

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::All
    }

    async fn connect_stream_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> std::io::Result<ConnectedStream> {
        let Connected { io: s, chain, .. } = connector
            .connect_stream(
                resolver,
                sess.destination.host().as_str(),
                sess.destination.port(),
                sess.iface.as_ref(),
                sess.so_mark,
            )
            .await?;
        Ok(Connected::via(s, self, chain))
    }

    async fn connect_datagram_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> std::io::Result<ConnectedDatagram> {
        let Connected { io: d, chain, .. } = connector
            .connect_datagram(
                resolver,
                sess.destination.clone(),
                sess.iface.as_ref(),
                sess.so_mark,
            )
            .await?;
        Ok(Connected::via(d, self, chain))
    }

    fn try_as_plain_handler(&self) -> Option<&dyn PlainProxyAPIResponse> {
        Some(self as _)
    }
}

impl PlainProxyAPIResponse for Handler {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        app::dns::MockClashResolver,
        proxy::datagram::UdpPacket,
        session::{Network, Session, SocksAddr, Type},
    };
    use futures::SinkExt;
    use std::{net::Ipv4Addr, sync::Arc};
    use tokio::net::UdpSocket;

    #[tokio::test(start_paused = true)]
    async fn first_addresses_waits_only_for_what_it_needs() -> anyhow::Result<()> {
        let v4 = "192.0.2.1".parse::<IpAddr>()?;
        let v6 = "2001:db8::1".parse::<IpAddr>()?;
        let some = |ip| Some(vec![ip]);
        // (AAAA answer, after ms), (A answer, after ms), result, after ms.
        // `None` is a failed lookup.
        for (aaaa, a, expected, elapsed) in [
            ((some(v6), 5), (some(v4), 1400), some(v6), 5),
            ((some(v6), 1400), (some(v4), 5), some(v4), 55),
            ((some(v6), 30), (some(v4), 5), Some(vec![v4, v6]), 30),
            ((Some(vec![]), 30), (some(v4), 5), some(v4), 30),
            ((None, 5), (some(v4), 80), some(v4), 80),
            ((some(v6), 80), (None, 5), some(v6), 80),
            ((None, 5), (None, 80), None, 80),
            ((Some(vec![]), 5), (Some(vec![]), 80), None, 80),
        ] {
            let start = tokio::time::Instant::now();
            let mut lookups: FuturesUnordered<_> = [aaaa, a]
                .into_iter()
                .map(|(answer, ms)| async move {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    answer.ok_or_else(|| anyhow::anyhow!("no record"))
                })
                .collect();
            assert_eq!(first_addresses(&mut lookups).await.ok(), expected);
            assert_eq!(start.elapsed(), Duration::from_millis(elapsed));
        }
        Ok(())
    }

    #[tokio::test]
    async fn failed_lookups_are_reported_once_without_dialing() {
        let mut resolver = MockClashResolver::new();
        resolver.expect_ipv6().return_const(true);
        resolver
            .expect_resolve_v6()
            .times(1)
            .returning(|_, _| anyhow::bail!("no record"));
        resolver
            .expect_resolve_v4()
            .times(1)
            .returning(|_, _| anyhow::bail!("no record"));
        let sess = Session {
            destination: SocksAddr::Domain("images.test".into(), 443),
            ..Session::default()
        };
        let result = Handler::new("DIRECT")
            .connect_stream(&sess, Arc::new(resolver))
            .await;
        assert!(result.is_err());
        let stages = sess.connect_diagnostics.snapshot();
        assert_eq!(stages.len(), 1);
        assert_eq!(stages[0].name, ConnectStageName::DestinationDns);
    }

    async fn spawn_udp_echo(bind: &str) -> SocketAddr {
        let sock = UdpSocket::bind(bind).await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let _ = sock.send_to(&buf[..n], peer).await;
            }
        });
        addr
    }

    fn make_resolver() -> ThreadSafeDNSResolver {
        // IP destinations never touch the resolver; an empty mock is enough.
        Arc::new(MockClashResolver::new())
    }

    /// Full round-trip through Handler::connect_datagram →
    /// new_udp_socket → IPv4 echo server.  This exercises the
    /// real socket-creation path (the source of the Windows WSAEINVAL
    /// regression in #1399).
    #[tokio::test]
    async fn test_connect_datagram_ipv4_roundtrip() {
        let echo = spawn_udp_echo("127.0.0.1:0").await;
        let handler = Handler::new("DIRECT");
        let sess = Session {
            network: Network::Udp,
            typ: Type::Socks5,
            destination: SocksAddr::Ip(echo),
            ..Default::default()
        };

        let mut d = handler
            .connect_datagram(&sess, make_resolver())
            .await
            .expect("connect_datagram failed")
            .io;

        d.send(UdpPacket {
            data: b"hello-v4".to_vec(),
            dst_addr: SocksAddr::Ip(echo),
            ..Default::default()
        })
        .await
        .expect("send failed");

        let pkt = tokio::time::timeout(Duration::from_secs(2), d.next())
            .await
            .expect("timed out")
            .expect("stream ended");
        assert_eq!(pkt.data, b"hello-v4");
    }

    /// Same path but sending to two different IPv4 destinations via the same
    /// socket — validates the 1→N multiplexing that requires a dual-stack
    /// socket in the first place.
    #[tokio::test]
    async fn test_connect_datagram_ipv4_multi_dest() {
        let echo_a = spawn_udp_echo("127.0.0.1:0").await;
        let echo_b = spawn_udp_echo("127.0.0.1:0").await;
        let handler = Handler::new("DIRECT");
        let sess = Session {
            network: Network::Udp,
            typ: Type::Socks5,
            destination: SocksAddr::Ip(echo_a),
            ..Default::default()
        };

        let mut d = handler
            .connect_datagram(&sess, make_resolver())
            .await
            .expect("connect_datagram failed")
            .io;

        for (dst, payload) in [(echo_a, b"to-a" as &[u8]), (echo_b, b"to-b")] {
            d.send(UdpPacket {
                data: payload.to_vec(),
                dst_addr: SocksAddr::Ip(dst),
                ..Default::default()
            })
            .await
            .expect("send failed");
        }

        let mut received = std::collections::HashSet::new();
        for _ in 0..2 {
            let pkt = tokio::time::timeout(Duration::from_secs(2), d.next())
                .await
                .expect("timed out")
                .expect("stream ended");
            received.insert(pkt.data);
        }
        assert!(received.contains(b"to-a".as_ref()));
        assert!(received.contains(b"to-b".as_ref()));
    }

    /// IPv6 round-trip — skipped when the host has no IPv6 loopback.
    #[tokio::test]
    async fn test_connect_datagram_ipv6_roundtrip() {
        // Probe for IPv6 loopback availability.
        if UdpSocket::bind("[::1]:0").await.is_err() {
            eprintln!("skipping: no IPv6 loopback");
            return;
        }
        let echo = spawn_udp_echo("[::1]:0").await;
        let handler = Handler::new("DIRECT");
        let sess = Session {
            network: Network::Udp,
            typ: Type::Socks5,
            destination: SocksAddr::Ip(echo),
            source: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            ..Default::default()
        };

        let mut d = handler
            .connect_datagram(&sess, make_resolver())
            .await
            .expect("connect_datagram failed")
            .io;

        d.send(UdpPacket {
            data: b"hello-v6".to_vec(),
            dst_addr: SocksAddr::Ip(echo),
            ..Default::default()
        })
        .await
        .expect("send failed");

        let pkt = tokio::time::timeout(Duration::from_secs(2), d.next())
            .await
            .expect("timed out")
            .expect("stream ended");
        assert_eq!(pkt.data, b"hello-v6");
    }
}
