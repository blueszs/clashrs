use super::platform::must_bind_socket_on_interface;
use crate::{app::net::OutboundInterface, common::socket_mark::SocketMark};

use futures::{Stream, StreamExt, io};
use socket2::TcpKeepalive;
use std::{
    collections::VecDeque,
    future::poll_fn,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::{Pin, pin},
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    time::{Instant, timeout},
};
use tracing::{debug, error, instrument, trace};

static TCP_KEEPALIVE_DISABLED: AtomicBool =
    AtomicBool::new(crate::config::def::DEFAULT_DISABLE_KEEP_ALIVE);

pub(crate) fn set_tcp_keepalive_disabled(disabled: bool) {
    TCP_KEEPALIVE_DISABLED.store(disabled, Ordering::Relaxed);
}

enum TcpSide {
    Inbound,
    Outbound,
}

impl TcpSide {
    fn apply_keepalive(
        &self,
        socket: &socket2::Socket,
        disabled: bool,
    ) -> io::Result<()> {
        if disabled {
            // Accepted sockets may inherit SO_KEEPALIVE from their listener.
            return socket.set_keepalive(false);
        }

        let (idle, interval, retries) = match self {
            Self::Inbound => (10, 1, 3),
            Self::Outbound => (30, 10, 6),
        };
        let keepalive = TcpKeepalive::new()
            .with_time(Duration::from_secs(idle))
            .with_interval(Duration::from_secs(interval));
        #[cfg(not(target_os = "windows"))]
        let keepalive = keepalive.with_retries(retries);
        #[cfg(target_os = "windows")]
        let _ = retries;

        match self {
            Self::Inbound => socket.set_tcp_keepalive(&keepalive),
            Self::Outbound => {
                // Keep OS defaults if tuning individual parameters fails.
                socket.set_keepalive(true)?;
                if let Err(err) = socket.set_tcp_keepalive(&keepalive) {
                    debug!("failed to configure outbound tcp keepalive: {err}");
                }
                Ok(())
            }
        }
    }
}

pub fn apply_tcp_options(s: &TcpStream) -> std::io::Result<()> {
    TcpSide::Inbound.apply_keepalive(
        &socket2::SockRef::from(s),
        TCP_KEEPALIVE_DISABLED.load(Ordering::Relaxed),
    )?;
    // Disable Nagle's algorithm so that small writes (e.g. HTTP response
    // headers arriving from the proxy side) are forwarded to the client
    // immediately without waiting for a full TCP segment.
    s.set_nodelay(true)
}

/// Only Linux routes by socket marks.
fn mark_value(so_mark: Option<SocketMark>) -> Option<u32> {
    #[cfg(target_os = "linux")]
    return so_mark.map(u32::from);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = so_mark;
        None
    }
}

/// The interface a socket sending to `dst` must be bound to, if any.
///
/// A detected interface only keeps our traffic out of the TUN: it is bound
/// only where the TUN would capture `dst`, so destinations routed elsewhere
/// (LAN, other VPNs) keep their route. Android routes for us, and loopback
/// is unreachable through a physical interface.
fn binding_for(
    iface: Option<&OutboundInterface>,
    dst: Option<SocketAddr>,
    protocol: socket2::Protocol,
    so_mark: Option<SocketMark>,
) -> Option<&OutboundInterface> {
    let iface = iface.filter(|_| !cfg!(target_os = "android"))?;
    match dst {
        Some(dst) if dst.ip().is_loopback() => None,
        Some(dst)
            if matches!(iface, OutboundInterface::Detected(_))
                && !crate::app::net::sys::routes_into_tun(
                    dst,
                    protocol,
                    mark_value(so_mark),
                ) =>
        {
            None
        }
        _ => Some(iface),
    }
}

const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[instrument(skip(so_mark))]
pub async fn new_tcp_stream(
    endpoint: SocketAddr,
    iface: Option<&OutboundInterface>,
    so_mark: Option<SocketMark>,
) -> std::io::Result<TcpStream> {
    let family = socket2::Domain::for_address(endpoint);
    let socket = socket2::Socket::new(family, socket2::Type::STREAM, None)?;
    debug!("created tcp socket");

    if let Some(iface) =
        binding_for(iface, Some(endpoint), socket2::Protocol::TCP, so_mark)
    {
        must_bind_socket_on_interface(&socket, iface, family)?;
        trace!("tcp socket bound to interface: {socket:?}");
    }

    if let Some(mark) = so_mark {
        mark.apply_to(&socket)?;
    }

    TcpSide::Outbound
        .apply_keepalive(&socket, TCP_KEEPALIVE_DISABLED.load(Ordering::Relaxed))?;
    socket.set_tcp_nodelay(true)?;
    socket.set_nonblocking(true)?;

    timeout(
        TCP_CONNECT_TIMEOUT,
        TcpSocket::from_std_stream(socket.into()).connect(endpoint),
    )
    .await?
}

/// Default connection attempt delay for Happy Eyeballs v2 (RFC 8305 Section
/// 5.2).
pub const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(200);

/// Connects to one of the candidate endpoints using Happy Eyeballs v2 (RFC
/// 8305).
///
/// The first address is dialed immediately, and later ones join the race as
/// they arrive. Families alternate, IPv6 first. If the first attempt does not
/// connect within [`HAPPY_EYEBALLS_DELAY`], subsequent candidates are dialed in
/// parallel. Whichever TCP connection succeeds first is returned immediately,
/// and the remaining in-flight attempts are aborted. Large answers share
/// the same time budget as a two-address race.
#[instrument(skip(addrs, so_mark))]
pub async fn new_tcp_stream_happy_eyeballs(
    addrs: impl Stream<Item = SocketAddr>,
    iface: Option<&OutboundInterface>,
    so_mark: Option<SocketMark>,
) -> std::io::Result<TcpStream> {
    race_tcp(addrs, |addr| new_tcp_stream(addr, iface, so_mark)).await
}

async fn race_tcp<F>(
    addrs: impl Stream<Item = SocketAddr>,
    connect: impl Fn(SocketAddr) -> F,
) -> io::Result<TcpStream>
where
    F: Future<Output = io::Result<TcpStream>>,
{
    // Enough for two choices per family.
    const MAX_IN_FLIGHT: usize = 4;
    // RFC 8305 section 5: the minimum gap, after a quick refusal.
    const MIN_DELAY: Duration = Duration::from_millis(10);

    let mut addrs = pin!(addrs.fuse());
    let (mut v6, mut v4) = (VecDeque::new(), VecDeque::new());
    let mut prefer_v6 = true;
    let mut total = 0usize;
    let mut in_flight: Vec<(Instant, SocketAddr, Pin<Box<F>>)> =
        Vec::with_capacity(MAX_IN_FLIGHT);
    let mut launched: Option<Instant> = None;
    let mut last_error = None;
    let deadline = tokio::time::sleep(TCP_CONNECT_TIMEOUT + HAPPY_EYEBALLS_DELAY);
    tokio::pin!(deadline);

    loop {
        let has_candidate = !(v6.is_empty() && v4.is_empty());
        if in_flight.is_empty() && !has_candidate && addrs.is_done() {
            return Err(last_error.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "no destination address provided",
                )
            }));
        }
        let gap = if in_flight.is_empty() {
            MIN_DELAY
        } else {
            HAPPY_EYEBALLS_DELAY
        };
        let mut next_dial = launched.map(|at| at + gap);
        // With every slot taken, the oldest attempt gives way once it had its
        // share of the time: at least a second.
        if in_flight.len() == MAX_IN_FLIGHT
            && let Some((started, ..)) = in_flight.first()
        {
            let windows = total.div_ceil(MAX_IN_FLIGHT).min(10) as u32;
            next_dial =
                next_dial.max(Some(*started + TCP_CONNECT_TIMEOUT / windows));
        }
        tokio::select! {
            biased;
            (index, res) = poll_fn(|cx| {
                for (i, (_, _, attempt)) in in_flight.iter_mut().enumerate() {
                    if let Poll::Ready(res) = attempt.as_mut().poll(cx) {
                        return Poll::Ready((i, res));
                    }
                }
                Poll::Pending
            }) => {
                let (_, addr, _) = in_flight.remove(index);
                match res {
                    Ok(stream) => {
                        trace!(%addr, "happy eyeballs: connection established");
                        return Ok(stream);
                    }
                    Err(err) => {
                        trace!(%addr, error = %err, "happy eyeballs: connection attempt failed");
                        last_error = Some(err);
                    }
                }
            }
            () = &mut deadline => return Err(io::ErrorKind::TimedOut.into()),
            // Before the timer, so that addresses known by now are in order.
            next = addrs.next(), if !addrs.is_done() => {
                if let Some(addr) = next {
                    total += 1;
                    if addr.is_ipv6() { &mut v6 } else { &mut v4 }.push_back(addr);
                }
            }
            () = async {
                if let Some(at) = next_dial {
                    tokio::time::sleep_until(at).await;
                }
            }, if has_candidate => {
                let (first, second) = if prefer_v6 {
                    (&mut v6, &mut v4)
                } else {
                    (&mut v4, &mut v6)
                };
                if let Some(addr) = first.pop_front().or_else(|| second.pop_front()) {
                    prefer_v6 = addr.is_ipv4();
                    if in_flight.len() == MAX_IN_FLIGHT {
                        in_flight.remove(0);
                    }
                    let now = Instant::now();
                    launched = Some(now);
                    in_flight.push((now, addr, Box::pin(connect(addr))));
                }
            }
        }
    }
}

/// Synchronous core of [`new_udp_socket`], for callers that need a std
/// socket.
///
/// The family follows `family_hint`, then `src`. With neither, the socket is
/// dual-stack so one socket can send to both families (e.g. DIRECT, where
/// one socket serves every destination of a client).
pub fn new_udp_socket_blocking(
    src: Option<SocketAddr>,
    iface: Option<&OutboundInterface>,
    so_mark: Option<SocketMark>,
    family_hint: Option<std::net::SocketAddr>,
) -> std::io::Result<std::net::UdpSocket> {
    let bind_iface =
        binding_for(iface, family_hint, socket2::Protocol::UDP, so_mark);
    let want_v6 = !cfg!(any(windows, target_vendor = "apple"))
        || bind_iface.is_none_or(|i| i.addr_v6.is_some() || i.addr_v4.is_none());
    let (socket, family) = match (family_hint, src) {
        (Some(hint), _) => {
            let domain = socket2::Domain::for_address(hint);
            (
                socket2::Socket::new(domain, socket2::Type::DGRAM, None)?,
                domain,
            )
        }
        (None, Some(src)) => (
            try_create_dualstack_socket(src, socket2::Type::DGRAM)?.0,
            socket2::Domain::for_address(src),
        ),
        // The destination is unknown: go dual-stack, unless the interface
        // has only IPv4 and binding is per family (Windows rejects IPv6 on
        // it). Linux binds by device, keeping link-local IPv6 reachable.
        (None, None) => match want_v6.then(|| {
            try_create_dualstack_socket(
                (Ipv6Addr::UNSPECIFIED, 0).into(),
                socket2::Type::DGRAM,
            )
        }) {
            Some(Ok((socket, true))) => (socket, socket2::Domain::IPV6),
            _ => (
                socket2::Socket::new(
                    socket2::Domain::IPV4,
                    socket2::Type::DGRAM,
                    None,
                )?,
                socket2::Domain::IPV4,
            ),
        },
    };
    debug!("created udp socket");

    if let Some(iface) = bind_iface {
        must_bind_socket_on_interface(&socket, iface, family).inspect_err(
            |error| {
                error!("failed to bind socket to interface: {error}");
            },
        )?;
    }

    // Interface options do not assign a local port; Windows sendto and QUIC
    // need one.
    let addr = src.unwrap_or_else(|| {
        if family == socket2::Domain::IPV6 {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        }
    });
    socket.bind(&addr.into())?;
    trace!(?addr, "udp socket bound: {socket:?}");

    if let Some(mark) = so_mark {
        mark.apply_to(&socket)?;
    }

    socket.set_broadcast(true)?;
    socket.set_nonblocking(true)?;

    Ok(socket.into())
}

#[instrument(skip(so_mark))]
pub async fn new_udp_socket(
    src: Option<SocketAddr>,
    iface: Option<&OutboundInterface>,
    so_mark: Option<SocketMark>,
    // The destination, if known: it picks the family and the interface.
    family_hint: Option<std::net::SocketAddr>,
) -> std::io::Result<UdpSocket> {
    let std_socket = new_udp_socket_blocking(src, iface, so_mark, family_hint)?;
    UdpSocket::from_std(std_socket)
}

/// Convert ipv6 mapped ipv4 address back to ipv4. Other address remain
/// unchanged. e.g. ::ffff:127.0.0.1 -> 127.0.0.1
pub trait ToCanonical {
    fn to_canonical(self) -> SocketAddr;
}

impl ToCanonical for SocketAddr {
    fn to_canonical(mut self) -> SocketAddr {
        self.set_ip(self.ip().to_canonical());
        self
    }
}

/// Create dualstack socket if it can
/// If failed, fallback to single stack silently
pub fn try_create_dualstack_socket(
    addr: SocketAddr,
    tcp_or_udp: socket2::Type,
) -> std::io::Result<(socket2::Socket, bool)> {
    let domain = socket2::Domain::for_address(addr);
    let mut dualstack = false;
    let socket = socket2::Socket::new(domain, tcp_or_udp, None)?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        if let Err(e) = socket.set_only_v6(false) {
            // If setting dualstack fails, fallback to single stack
            tracing::warn!(
                "dualstack not supported, falling back to ipv6 only: {e}"
            );
        } else {
            dualstack = true;
        }
    };
    Ok((socket, dualstack))
}

pub fn try_create_dualstack_tcplistener(
    addr: SocketAddr,
) -> io::Result<TcpListener> {
    let (socket, _dualstack) =
        try_create_dualstack_socket(addr, socket2::Type::STREAM)?;

    socket.set_nonblocking(true)?;
    // For fast restart avoid Address In Use Error
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;

    let listener = TcpListener::from_std(socket.into())?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::stream;
    use std::{net::SocketAddrV6, time::Duration};

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_udp_interface_gets_local_port_before_io() -> io::Result<()> {
        let iface = find_loopback_iface().expect("missing loopback interface");
        for (hint, loopback) in [
            ("192.0.2.1:443", SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            (
                "[2001:db8::1]:443",
                SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
            ),
        ] {
            // A non-loopback hint selects the interface-binding path.
            let socket = new_udp_socket(
                None,
                Some(&iface),
                None,
                Some(hint.parse().unwrap()),
            )
            .await?;
            let local = socket.local_addr()?;
            assert_eq!(local.is_ipv4(), loopback.is_ipv4());
            assert!(local.ip().is_unspecified());
            assert_ne!(local.port(), 0);

            let peer = UdpSocket::bind(loopback).await?;
            peer.send_to(b"ping", SocketAddr::new(loopback.ip(), local.port()))
                .await?;
            let mut buf = [0; 4];
            let (n, from) =
                timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
                    .await??;
            assert_eq!(&buf[..n], b"ping");
            assert_eq!(from, peer.local_addr()?);
        }
        Ok(())
    }

    #[cfg(target_os = "android")]
    #[tokio::test]
    async fn android_udp_binds_explicit_source() -> io::Result<()> {
        let iface = find_loopback_iface().expect("missing loopback interface");
        for src in [
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        ] {
            for iface in [None, Some(&iface)] {
                let socket = new_udp_socket(Some(src), iface, None, None).await?;
                let local = socket.local_addr()?;
                assert_eq!(local.ip(), src.ip());
                assert_ne!(local.port(), 0);

                let peer = UdpSocket::bind(src).await?;
                peer.send_to(b"ping", local).await?;
                let mut buf = [0; 4];
                let (n, from) =
                    timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
                        .await??;
                assert_eq!(&buf[..n], b"ping");
                assert_eq!(from, peer.local_addr()?);
                let err = new_udp_socket_blocking(Some(local), iface, None, None)
                    .unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
            }
        }
        Ok(())
    }

    #[cfg(all(target_os = "android", socket_mark))]
    #[tokio::test]
    #[ignore = "requires SO_MARK, an active Android network and an available bit 29"]
    async fn android_mark_preserves_netd_selection() {
        const MARK: u32 = 1 << 29;
        // Check the pre-connect merge on a socket that already has a netId.
        let socket =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
                .unwrap();
        socket.set_mark(100).unwrap();
        let reserved_bit = 1 << 28;
        SocketMark::from(reserved_bit).apply_to(&socket).unwrap();
        SocketMark::from(MARK).apply_to(&socket).unwrap();
        assert_eq!(socket.mark().unwrap(), 100 | reserved_bit | MARK);

        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let listener = TcpListener::bind(addr).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let control = new_tcp_stream(addr, None, None).await.unwrap();
            let expected = socket2::SockRef::from(&control).mark().unwrap();
            assert_ne!(expected & 0xffff, 0, "netd must select a network");
            assert_eq!(expected & MARK, 0);

            let marked =
                new_tcp_stream(addr, None, Some(MARK.into())).await.unwrap();
            assert_eq!(
                socket2::SockRef::from(&marked).mark().unwrap(),
                expected | MARK
            );

            let err = new_tcp_stream(addr, None, Some(256.into()))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    #[cfg(feature = "tun")]
    fn detected_interfaces_are_bound_only_where_the_tun_would_capture() {
        let dst: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let tcp = socket2::Protocol::TCP;
        let Ok(index) = crate::app::net::sys::route_interface(dst, tcp, None) else {
            return; // no route lookup or no route here
        };
        let uplink = OutboundInterface::Explicit(crate::app::net::InterfaceInfo {
            name: "uplink".into(),
            addr_v4: Some("192.0.2.1".parse().unwrap()),
            addr_v6: None,
            netmask_v4: None,
            broadcast_v4: None,
            netmask_v6: None,
            broadcast_v6: None,
            index: 9999,
            mac_addr: None,
        });
        let detected = uplink.clone().detected();
        let android = cfg!(target_os = "android");

        // Chosen explicitly: always bound.
        assert_eq!(
            binding_for(Some(&uplink), Some(dst), tcp, None).is_some(),
            !android
        );
        // Detected, and no TUN of ours on the route: the system routes it.
        assert!(binding_for(Some(&detected), Some(dst), tcp, None).is_none());
        // Unknown destination: bound, to be safe.
        assert_eq!(
            binding_for(Some(&detected), None, tcp, None).is_some(),
            !android
        );
        assert!(
            binding_for(
                Some(&uplink),
                Some("127.0.0.1:443".parse().unwrap()),
                tcp,
                None
            )
            .is_none()
        );

        // Pretend the route's interface is our TUN.
        let _tun = crate::app::net::ReceivingTun::register(index);
        assert_eq!(
            binding_for(Some(&detected), Some(dst), tcp, None).is_some(),
            !android
        );
    }

    /// Locate the loopback network interface on the current host.
    /// Returns `None` if the interface cannot be found or enumeration fails.
    fn find_loopback_iface() -> Option<OutboundInterface> {
        use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
        let ifaces = NetworkInterface::show().ok()?;
        let lo = ifaces.into_iter().find(|iface| {
            iface.addr.iter().any(|a| match a {
                Addr::V4(v4) => v4.ip.is_loopback(),
                _ => false,
            })
        })?;
        Some(OutboundInterface::Explicit(
            crate::app::net::InterfaceInfo {
                name: lo.name,
                addr_v4: Some(Ipv4Addr::LOCALHOST),
                addr_v6: Some(Ipv6Addr::LOCALHOST),
                index: lo.index,
                netmask_v4: None,
                broadcast_v4: None,
                netmask_v6: None,
                broadcast_v6: None,
                mac_addr: None,
            },
        ))
    }

    /// Sends to an IPv4 peer through an IPv4-mapped address.
    async fn reaches_ipv4_mapped(socket: &UdpSocket) -> io::Result<()> {
        let peer = UdpSocket::bind("127.0.0.1:0").await?;
        let mapped = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
            peer.local_addr()?.port(),
            0,
            0,
        ));
        socket.send_to(b"ping", mapped).await?;
        let mut buf = [0; 4];
        let (n, _) =
            timeout(Duration::from_secs(2), peer.recv_from(&mut buf)).await??;
        assert_eq!(&buf[..n], b"ping");
        Ok(())
    }

    /// Without a source or family hint the socket is dual-stack and bound
    /// (https://github.com/oxi-proxy/clash-rs/issues/1399: Windows sendto
    /// fails with WSAEINVAL on an unbound socket).
    #[tokio::test]
    async fn unhinted_udp_socket_is_bound_and_dual_stack() -> io::Result<()> {
        let socket = new_udp_socket(None, None, None, None).await?;
        let local = socket.local_addr()?;
        assert_ne!(local.port(), 0);
        // Hosts without IPv6 fall back to IPv4.
        if local.is_ipv6() {
            reaches_ipv4_mapped(&socket).await?;
        }
        Ok(())
    }

    /// Without a family hint, a socket for an interface with IPv6 is bound
    /// and still reaches IPv4 destinations.
    #[tokio::test]
    async fn unhinted_udp_socket_on_dual_stack_interface_reaches_ipv4()
    -> io::Result<()> {
        let Some(iface) = find_loopback_iface() else {
            return Ok(());
        };
        let result = new_udp_socket(None, Some(&iface), None, None).await;
        // SO_BINDTODEVICE needs CAP_NET_RAW.
        #[cfg(target_os = "linux")]
        if result.is_err() {
            return Ok(());
        }
        let socket = result?;
        assert_ne!(socket.local_addr()?.port(), 0);
        reaches_ipv4_mapped(&socket).await
    }

    /// An IPv4-only interface gets an IPv4 socket: binding IPv6 to it fails
    /// with WSAEINVAL on Windows adapters with TCP/IPv6 disabled.
    #[cfg(any(windows, target_vendor = "apple"))]
    #[tokio::test]
    async fn unhinted_udp_socket_on_ipv4_only_interface_is_ipv4() -> io::Result<()> {
        let Some(OutboundInterface::Explicit(mut info)) = find_loopback_iface()
        else {
            return Ok(());
        };
        info.addr_v6 = None;
        let iface = OutboundInterface::Explicit(info);
        let socket = new_udp_socket(None, Some(&iface), None, None).await?;
        assert!(socket.local_addr()?.is_ipv4());
        Ok(())
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn explicit_ipv4_udp_source_on_dual_stack_interface() -> io::Result<()> {
        let iface = find_loopback_iface().expect("missing loopback interface");
        let src = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let socket = new_udp_socket(Some(src), Some(&iface), None, None).await?;
        let local = socket.local_addr()?;
        assert_eq!(local.ip(), src.ip());
        assert_ne!(local.port(), 0);

        let peer = UdpSocket::bind(src).await?;
        socket.send_to(b"ping", peer.local_addr()?).await?;
        let mut buf = [0; 4];
        let (n, from) =
            timeout(Duration::from_secs(2), peer.recv_from(&mut buf)).await??;
        assert_eq!(from, local);
        assert_eq!(&buf[..n], b"ping");
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn late_addresses_join_the_same_schedule() -> anyhow::Result<()> {
        let a: SocketAddr = "192.0.2.1:443".parse()?;
        let b: SocketAddr = "192.0.2.2:443".parse()?;
        let c: SocketAddr = "[2001:db8::1]:443".parse()?;
        let d: SocketAddr = "[2001:db8::2]:443".parse()?;
        for (late_ms, expected) in [
            (0, vec![(0, c), (200, a), (400, d), (600, b)]),
            (50, vec![(0, a), (200, c), (400, b), (600, d)]),
            (200, vec![(0, a), (200, c), (400, b), (600, d)]),
            (210, vec![(0, a), (200, b), (400, c), (600, d)]),
            (1400, vec![(0, a), (200, b)]),
        ] {
            let start = Instant::now();
            let late = stream::once(async move {
                if late_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(late_ms)).await;
                }
                stream::iter([c, d])
            })
            .flatten();
            let calls = std::cell::RefCell::new(Vec::new());
            let race = race_tcp(stream::iter([a, b]).chain(late), |addr| {
                calls.borrow_mut().push((start.elapsed().as_millis(), addr));
                std::future::pending()
            });
            assert!(timeout(Duration::from_millis(700), race).await.is_err());
            assert_eq!(calls.into_inner(), expected, "late by {late_ms} ms");
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn late_address_gets_a_slot_when_the_first_window_stalls()
    -> anyhow::Result<()> {
        let first = (1..=4).map(|n| SocketAddr::from(([192, 0, 2, n], 443)));
        let late: SocketAddr = "[2001:db8::1]:443".parse()?;
        let addrs = stream::iter(first).chain(stream::once(async move {
            tokio::time::sleep(Duration::from_millis(900)).await;
            late
        }));
        let calls = std::cell::RefCell::new(Vec::new());
        let race = race_tcp(addrs, |addr| {
            calls.borrow_mut().push(addr);
            std::future::pending()
        });
        assert!(timeout(Duration::from_secs(6), race).await.is_err());
        assert_eq!(calls.borrow().len(), 5);
        assert_eq!(calls.borrow().last(), Some(&late));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn refused_dials_wait_for_late_addresses() -> anyhow::Result<()> {
        let first: SocketAddr = "[2001:db8::1]:443".parse()?;
        let late: SocketAddr = "192.0.2.1:443".parse()?;
        let addrs =
            stream::once(async move { first }).chain(stream::once(async move {
                tokio::time::sleep(Duration::from_millis(80)).await;
                late
            }));
        let start = Instant::now();
        let calls = std::cell::RefCell::new(Vec::new());
        let result = race_tcp(addrs, |addr| {
            calls.borrow_mut().push((start.elapsed().as_millis(), addr));
            std::future::ready(Err(io::ErrorKind::ConnectionRefused.into()))
        })
        .await;
        assert!(
            matches!(result, Err(err) if err.kind() == io::ErrorKind::ConnectionRefused)
        );
        assert_eq!(calls.into_inner(), [(0, first), (80, late)]);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn large_answer_bounds_pending_dials_and_total_time() -> io::Result<()> {
        let endpoints: Vec<_> = (1..=64)
            .map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
            .collect();
        let live = std::rc::Rc::new(());
        let peak = std::cell::Cell::new(0);
        let start = Instant::now();
        let result = timeout(
            Duration::from_secs(15),
            race_tcp(stream::iter(endpoints), |_| {
                let ticket = live.clone();
                peak.set(peak.get().max(std::rc::Rc::strong_count(&live) - 1));
                async move {
                    let _keep_alive = ticket;
                    std::future::pending().await
                }
            }),
        )
        .await;
        assert_eq!(peak.get(), 4);
        assert_eq!(std::rc::Rc::strong_count(&live), 1);
        assert!(
            matches!(result?, Err(err) if err.kind() == io::ErrorKind::TimedOut)
        );
        assert_eq!(start.elapsed(), TCP_CONNECT_TIMEOUT + HAPPY_EYEBALLS_DELAY);
        Ok(())
    }

    #[tokio::test]
    async fn fallback_gets_time_when_the_first_window_stalls() -> io::Result<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let working = listener.local_addr()?;
        let stream = std::cell::Cell::new(Some(TcpStream::connect(working).await?));
        let mut endpoints: Vec<_> = (1..=4)
            .map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
            .collect();
        endpoints.push(working);

        tokio::time::pause();
        let start = Instant::now();
        let connected = race_tcp(stream::iter(endpoints), |addr| {
            let stream = &stream;
            async move {
                if addr != working {
                    tokio::time::sleep(TCP_CONNECT_TIMEOUT).await;
                    return Err(io::ErrorKind::TimedOut.into());
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
                stream
                    .take()
                    .ok_or_else(|| io::Error::other("duplicate dial"))
            }
        })
        .await?;
        assert_eq!(connected.peer_addr()?, working);
        assert!(start.elapsed() < TCP_CONNECT_TIMEOUT);
        Ok(())
    }

    #[tokio::test]
    async fn failed_attempts_do_not_hide_later_addresses() -> io::Result<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let working = listener.local_addr()?;
        let mut endpoints: Vec<_> = (1..=8)
            .map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
            .collect();
        endpoints.push(working);
        let start = Instant::now();
        let stream = race_tcp(stream::iter(endpoints), |addr| async move {
            if addr != working {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            TcpStream::connect(addr).await
        })
        .await?;
        assert_eq!(stream.peer_addr()?, working);
        assert!(start.elapsed() >= Duration::from_millis(80));
        Ok(())
    }

    #[tokio::test]
    async fn test_happy_eyeballs_races_and_connects_to_working_address() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let working_addr = listener.local_addr().unwrap();

        // First address is a port on localhost that is not listening
        let non_listening_port = working_addr.port().wrapping_add(100);
        let dummy_addr: SocketAddr =
            format!("127.0.0.1:{non_listening_port}").parse().unwrap();

        let stream = super::new_tcp_stream_happy_eyeballs(
            stream::iter([dummy_addr, working_addr]),
            None,
            None,
        )
        .await;

        assert!(
            stream.is_ok(),
            "Happy Eyeballs should connect to the working address"
        );
    }

    #[tokio::test]
    async fn tcp_keepalive_on_inbound_and_outbound_sockets() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let accept = tokio::spawn(async move { listener.accept().await });
        let stream = super::new_tcp_stream(addr, None, None).await.unwrap();
        let (peer, _) = accept.await.unwrap().unwrap();
        apply_tcp_options(&peer).unwrap();

        for (stream, side) in
            [(&stream, TcpSide::Outbound), (&peer, TcpSide::Inbound)]
        {
            let socket = socket2::SockRef::from(stream);
            assert!(stream.nodelay().unwrap());
            assert_eq!(
                socket.keepalive().unwrap(),
                !crate::config::def::DEFAULT_DISABLE_KEEP_ALIVE
            );

            // Exercise both overrides without mutating process-wide settings.
            side.apply_keepalive(&socket, false).unwrap();
            assert!(socket.keepalive().unwrap());
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                target_os = "android",
                target_os = "ios"
            ))]
            {
                let idle = match side {
                    TcpSide::Inbound => 10,
                    TcpSide::Outbound => 30,
                };
                assert_eq!(
                    socket.tcp_keepalive_time().unwrap(),
                    Duration::from_secs(idle)
                );
            }
            side.apply_keepalive(&socket, true).unwrap();
            assert!(!socket.keepalive().unwrap());
        }
    }
}
