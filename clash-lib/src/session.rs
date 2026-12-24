use crate::{
    app::net::OutboundInterface,
    common::{
        errors::{FailureReason, ProxyError},
        socket_mark::SocketMark,
    },
};
use bytes::{Buf, BufMut};
use serde::{Deserialize, Serialize};
use std::{
    fmt::{Debug, Display, Formatter},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub enum SocksAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl FromStr for SocksAddr {
    type Err = io::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut s = s.to_string();
        if !s.contains(':') {
            s = format!("{s}:80");
        }
        match SocketAddr::from_str(&s) {
            Ok(v) => Ok(Self::Ip(v)),
            Err(_) => {
                let invalid = || {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid address: {s}"),
                    )
                };
                let tokens: Vec<_> = s.split(':').collect();
                if tokens.len() == 2 {
                    let port = tokens[1].parse().map_err(|_| invalid())?;
                    Ok(Self::Domain(tokens[0].to_owned(), port))
                } else {
                    Err(invalid())
                }
            }
        }
    }
}
#[test]
fn test_from_str() {
    assert_eq!(
        SocksAddr::from_str("127.0.0.1").unwrap(),
        SocksAddr::Ip(SocketAddr::V4("127.0.0.1:80".parse().unwrap()))
    );
    assert!(SocksAddr::from_str("127.0.0.1:80").is_ok());
    assert!(SocksAddr::from_str("hosta.com").is_ok());
    assert!(SocksAddr::from_str("hosta.com:443").is_ok());
    assert!(SocksAddr::from_str("hosta.:com:443").is_err());
}

impl Default for SocksAddr {
    fn default() -> Self {
        Self::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 0))
    }
}

impl Display for SocksAddr {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                SocksAddr::Ip(ip) => ip.to_string(),
                SocksAddr::Domain(host, port) => format!("{host}:{port}"),
            }
        )
    }
}

pub struct SocksAddrType;

impl SocksAddrType {
    pub const DOMAIN: u8 = 0x3;
    pub const V4: u8 = 0x1;
    pub const V6: u8 = 0x4;
}

impl SocksAddr {
    pub fn any_ipv4() -> Self {
        Self::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 0))
    }

    pub fn any_ipv6() -> Self {
        Self::Ip(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0)),
            0,
        ))
    }

    pub fn write_buf<T: BufMut>(&self, buf: &mut T) {
        match self {
            Self::Ip(addr) => match addr {
                SocketAddr::V4(addr) => {
                    buf.put_u8(SocksAddrType::V4);
                    buf.put_slice(&addr.ip().octets());
                    buf.put_u16(addr.port());
                }
                SocketAddr::V6(addr) => {
                    buf.put_u8(SocksAddrType::V6);
                    buf.put_slice(&addr.ip().octets());
                    buf.put_u16(addr.port());
                }
            },
            Self::Domain(domain, port) => {
                buf.put_u8(SocksAddrType::DOMAIN);
                let dlen = domain.floor_char_boundary(255);
                buf.put_u8(dlen as u8);
                buf.put_slice(&domain.as_bytes()[..dlen]);
                buf.put_u16(*port);
            }
        }
    }

    pub fn is_domain(&self) -> bool {
        match self {
            SocksAddr::Ip(_) => false,
            SocksAddr::Domain(..) => true,
        }
    }

    pub fn domain(&self) -> Option<&str> {
        match self {
            SocksAddr::Ip(_) => None,
            SocksAddr::Domain(domain, _) => Some(domain.as_str()),
        }
    }

    pub fn must_into_socket_addr(self) -> SocketAddr {
        self.try_into_socket_addr().unwrap_or_else(|| {
            tracing::warn!(
                "must_into_socket_addr: domain address, falling back to 0.0.0.0:0"
            );
            SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
        })
    }

    pub fn try_into_socket_addr(self) -> Option<SocketAddr> {
        match self {
            SocksAddr::Ip(addr) => Some(addr),
            SocksAddr::Domain(..) => None,
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            SocksAddr::Ip(addr) => Some(addr.ip()),
            SocksAddr::Domain(host, _) => host.parse().ok(),
        }
    }

    pub fn host(&self) -> String {
        match self {
            SocksAddr::Ip(ip) => ip.ip().to_string(),
            SocksAddr::Domain(domain, _) => domain.to_string(),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            SocksAddr::Ip(ip) => ip.port(),
            SocksAddr::Domain(_, port) => *port,
        }
    }

    pub fn size(&self) -> usize {
        match self {
            // SOCKS5 ATYP
            SocksAddr::Ip(ip) => match ip {
                SocketAddr::V4(_) => 1 + 4 + 2, // ATYP + IPv4 len + port len
                SocketAddr::V6(_) => 1 + 16 + 2,
            },
            SocksAddr::Domain(domain, _) => 1 + 1 + domain.len() + 2,
        }
    }

    /// The encoded size of the address of type `atyp` at the start of `buf`.
    /// `None` until enough is buffered to tell.
    pub(crate) fn encoded_len(atyp: u8, buf: &[u8]) -> io::Result<Option<usize>> {
        Ok(match atyp {
            SocksAddrType::V4 => Some(1 + 4 + 2),
            SocksAddrType::V6 => Some(1 + 16 + 2),
            SocksAddrType::DOMAIN => buf
                .get(1)
                .map(|&domain_len| 1 + 1 + domain_len as usize + 2),
            _ => return Err(invalid_atyp()),
        })
    }

    pub fn peek_read(buf: &[u8]) -> io::Result<Self> {
        let mut cur = io::Cursor::new(buf);
        Self::peek_cursor(&mut cur)
    }

    #[inline]
    fn peek_cursor<T: AsRef<[u8]>>(cur: &mut io::Cursor<T>) -> io::Result<Self> {
        if cur.remaining() < 2 {
            return Err(insuff_bytes());
        }

        let atyp = cur.get_u8();
        match atyp {
            SocksAddrType::V4 => {
                if cur.remaining() < 4 + 2 {
                    return Err(insuff_bytes());
                }
                let addr = Ipv4Addr::from(cur.get_u32());
                let port = cur.get_u16();
                Ok(Self::Ip((addr, port).into()))
            }
            SocksAddrType::V6 => {
                if cur.remaining() < 16 + 2 {
                    return Err(insuff_bytes());
                }
                let addr = Ipv6Addr::from(cur.get_u128());
                let port = cur.get_u16();
                Ok(Self::Ip((addr, port).into()))
            }
            SocksAddrType::DOMAIN => {
                let domain_len = cur.get_u8() as usize;
                if cur.remaining() < domain_len + 2 {
                    return Err(insuff_bytes());
                }
                let mut buf = vec![0u8; domain_len];
                cur.copy_to_slice(&mut buf);
                let port = cur.get_u16();
                let domain_name =
                    String::from_utf8(buf).map_err(|_x| invalid_domain())?;
                Ok(Self::Domain(domain_name, port))
            }
            _ => Err(invalid_atyp()),
        }
    }

    pub async fn read_from<T: AsyncRead + Unpin>(r: &mut T) -> io::Result<Self> {
        match r.read_u8().await? {
            SocksAddrType::V4 => {
                let ip = Ipv4Addr::from(r.read_u32().await?);
                let port = r.read_u16().await?;
                Ok(Self::Ip((ip, port).into()))
            }
            SocksAddrType::V6 => {
                let ip = Ipv6Addr::from(r.read_u128().await?);
                let port = r.read_u16().await?;
                Ok(Self::Ip((ip, port).into()))
            }
            SocksAddrType::DOMAIN => {
                let domain_len = r.read_u8().await? as usize;
                let mut buf = vec![0u8; domain_len];
                let n = r.read_exact(&mut buf).await?;
                if n != domain_len {
                    return Err(io::Error::other("invalid domain length"));
                }
                let domain = String::from_utf8(buf).map_err(|_| invalid_domain())?;
                let port = r.read_u16().await?;
                Ok(Self::Domain(domain, port))
            }
            _ => Err(invalid_atyp()),
        }
    }
}

impl From<(IpAddr, u16)> for SocksAddr {
    fn from(value: (IpAddr, u16)) -> Self {
        Self::Ip(value.into())
    }
}

impl From<(Ipv4Addr, u16)> for SocksAddr {
    fn from(value: (Ipv4Addr, u16)) -> Self {
        Self::Ip(value.into())
    }
}

impl From<(Ipv6Addr, u16)> for SocksAddr {
    fn from(value: (Ipv6Addr, u16)) -> Self {
        Self::Ip(value.into())
    }
}

impl From<SocketAddr> for SocksAddr {
    fn from(value: SocketAddr) -> Self {
        Self::Ip(value)
    }
}

impl TryFrom<(String, u16)> for SocksAddr {
    type Error = io::Error;

    fn try_from(value: (String, u16)) -> Result<Self, Self::Error> {
        if let Ok(ip) = value.0.parse::<IpAddr>() {
            return Ok(Self::from((ip, value.1)));
        }
        if value.0.len() > 0xff {
            return Err(io::Error::other("domain too long"));
        }
        Ok(Self::Domain(value.0, value.1))
    }
}

impl TryFrom<&[u8]> for SocksAddr {
    type Error = io::Error;

    fn try_from(buf: &[u8]) -> Result<Self, Self::Error> {
        if buf.is_empty() {
            return Err(insuff_bytes());
        }

        match buf[0] {
            SocksAddrType::V4 => {
                if buf.len() < 1 + 4 + 2 {
                    // ATYP + DST.ADDR + DST.PORT
                    return Err(insuff_bytes());
                }

                let mut ip_bytes = [0u8; 4];
                ip_bytes.copy_from_slice(&buf[1..5]);
                let ip = Ipv4Addr::from(ip_bytes);
                let mut port_bytes = [0u8; 2];
                port_bytes.copy_from_slice(&buf[5..7]);
                let port = u16::from_be_bytes(port_bytes);
                Ok(Self::Ip((ip, port).into()))
            }

            SocksAddrType::V6 => {
                if buf.len() < 1 + 16 + 2 {
                    // ATYP + DST.ADDR + DST.PORT
                    return Err(insuff_bytes());
                }

                let mut ip_bytes = [0u8; 16];
                ip_bytes.copy_from_slice(&buf[1..17]);
                let ip = Ipv6Addr::from(ip_bytes);
                let mut port_bytes = [0u8; 2];
                port_bytes.copy_from_slice(&buf[17..19]);
                let port = u16::from_be_bytes(port_bytes);
                Ok(Self::Ip((ip, port).into()))
            }

            SocksAddrType::DOMAIN => {
                if buf.len() < 2 {
                    return Err(insuff_bytes());
                }
                let domain_len = buf[1] as usize;
                // ATYP + LEN + DST.ADDR + DST.PORT
                if buf.len() < 1 + 1 + domain_len + 2 {
                    return Err(insuff_bytes());
                }
                let domain = String::from_utf8((buf[2..domain_len + 2]).to_vec())
                    .map_err(|e| io::Error::other(format!("invalid domain: {e}")))?;
                let mut port_bytes = [0u8; 2];
                (port_bytes).copy_from_slice(&buf[domain_len + 2..domain_len + 4]);
                let port = u16::from_be_bytes(port_bytes);
                Ok(Self::Domain(domain, port))
            }

            _ => Err(io::Error::other("invalid ATYP")),
        }
    }
}

impl TryFrom<SocksAddr> for SocketAddr {
    type Error = io::Error;

    fn try_from(s: SocksAddr) -> Result<Self, Self::Error> {
        match s {
            SocksAddr::Ip(ip) => Ok(ip),
            SocksAddr::Domain(..) => Err(io::Error::other("cannot convert")),
        }
    }
}

#[derive(
    PartialEq, Eq, Hash, Clone, Copy, Debug, Default, Serialize, serde::Deserialize,
)]
#[serde(rename_all(deserialize = "lowercase"))]
pub enum Network {
    #[default]
    Tcp,
    Udp,
}

#[derive(PartialEq, Eq, Hash, Clone, Copy, Debug, Serialize)]
pub enum Type {
    Http,
    HttpConnect,
    Socks5,
    Tun,
    Tproxy,
    Redir,
    Tunnel,
    Shadowsocks,
    Anytls,
    Hysteria2,
    Ignore,
}

impl Display for Type {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Http => "HTTP",
            Self::HttpConnect => "HTTP-CONNECT",
            Self::Socks5 => "SOCKS5",
            Self::Tun => "TUN",
            Self::Tproxy => "TPROXY",
            Self::Redir => "REDIR",
            Self::Tunnel => "TUNNEL",
            Self::Shadowsocks => "SHADOWSOCKS",
            Self::Anytls => "ANYTLS",
            Self::Hysteria2 => "HYSTERIA2",
            Self::Ignore => "IGNORE",
        })
    }
}

impl std::str::FromStr for Type {
    type Err = crate::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.eq_ignore_ascii_case("HTTP") {
            Ok(Self::Http)
        } else if s.eq_ignore_ascii_case("HTTPCONNECT")
            || s.eq_ignore_ascii_case("HTTP-CONNECT")
        {
            Ok(Self::HttpConnect)
        } else if s.eq_ignore_ascii_case("SOCKS") || s.eq_ignore_ascii_case("SOCKS5")
        {
            Ok(Self::Socks5)
        } else if s.eq_ignore_ascii_case("TUN") {
            Ok(Self::Tun)
        } else if s.eq_ignore_ascii_case("TPROXY") {
            Ok(Self::Tproxy)
        } else if s.eq_ignore_ascii_case("REDIR") {
            Ok(Self::Redir)
        } else if s.eq_ignore_ascii_case("TUNNEL") {
            Ok(Self::Tunnel)
        } else if s.eq_ignore_ascii_case("SHADOWSOCKS")
            || s.eq_ignore_ascii_case("SS")
        {
            Ok(Self::Shadowsocks)
        } else if s.eq_ignore_ascii_case("ANYTLS") {
            Ok(Self::Anytls)
        } else if s.eq_ignore_ascii_case("HYSTERIA2")
            || s.eq_ignore_ascii_case("HY2")
        {
            Ok(Self::Hysteria2)
        } else if s.eq_ignore_ascii_case("IGNORE") || s.eq_ignore_ascii_case("INNER")
        {
            Ok(Self::Ignore)
        } else {
            Err(crate::Error::InvalidConfig(format!("unknown in-type: {s}")))
        }
    }
}

impl Display for Network {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Network::Tcp => "TCP",
            Network::Udp => "UDP",
        })
    }
}

pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub path: String,
}

#[derive(Clone, Serialize)]
pub struct Session {
    /// The network type, representing either TCP or UDP.
    pub network: Network,
    /// The type of the inbound connection.
    pub typ: Type,
    /// The socket address of the remote peer of an inbound connection.
    pub source: SocketAddr,
    /// The proxy target address of a proxy connection.
    pub destination: SocksAddr,
    /// The locally resolved IP address of the destination domain.
    pub resolved_ip: Option<IpAddr>,
    /// The packet mark SO_MARK
    pub so_mark: Option<SocketMark>,
    /// The bind interface
    pub iface: Option<OutboundInterface>,
    /// ISO 3166-1 alpha-2 country code from country mmdb. Only for display.
    pub country: Option<String>,
    /// ASN org name from ASN mmdb. Only for display.
    pub asn: Option<String>,
    /// AS number from ASN mmdb, matched by `IP-ASN` rules.
    #[serde(skip)]
    pub asn_number: Option<u32>,
    /// Authenticated user name from SS2022 EIH (FAC user_id as string).
    /// Set by the Shadowsocks inbound before dispatch; used for per-user
    /// traffic attribution.
    pub inbound_user: Option<String>,
    /// Set by the router when a rule needs it.
    #[serde(skip)]
    pub process: Option<std::sync::Arc<ProcessInfo>>,
    /// Shared timing data for one proxied connection.
    #[serde(skip)]
    pub connect_diagnostics: ConnectDiagnostics,
    /// Proxy handlers actually entered while dialing this session.
    #[serde(skip)]
    pub(crate) attempted_proxies: AttemptedProxies,
    /// The quality statistics run current when the dial started.
    #[serde(skip)]
    pub(crate) quality_run: u64,
}

pub(crate) type AttemptedProxies =
    Arc<Mutex<Vec<(ProxyName, crate::proxy::OutboundType)>>>;

/// Names a proxy or group. Two proxy providers can each have a proxy named
/// "hk", so a name alone can't tell them apart. A plain string in the config.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub struct ProxyName {
    pub name: String,
    /// `None` for the config's own proxies and groups.
    pub provider: Option<String>,
}

impl ProxyName {
    pub fn new(name: &str, provider: Option<&str>) -> Self {
        Self {
            name: name.to_owned(),
            provider: provider.map(str::to_owned),
        }
    }
}

impl std::ops::Deref for ProxyName {
    type Target = str;

    fn deref(&self) -> &str {
        &self.name
    }
}

impl Display for ProxyName {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self)
    }
}

impl From<ProxyName> for String {
    fn from(proxy: ProxyName) -> Self {
        proxy.name
    }
}

impl PartialEq<&str> for ProxyName {
    fn eq(&self, name: &&str) -> bool {
        **self == **name
    }
}

impl From<&str> for ProxyName {
    fn from(name: &str) -> Self {
        Self::new(name, None)
    }
}

impl From<String> for ProxyName {
    fn from(name: String) -> Self {
        Self {
            name,
            provider: None,
        }
    }
}

impl<T: crate::proxy::OutboundHandler + ?Sized> From<&T> for ProxyName {
    fn from(proxy: &T) -> Self {
        proxy.identity().clone()
    }
}

impl Session {
    pub(crate) fn record_proxy_attempt(
        &self,
        proxy: &dyn crate::proxy::OutboundHandler,
    ) {
        self.connect_diagnostics.start_attempt();
        let attempt = (proxy.identity().clone(), proxy.proto());
        let mut attempted = self
            .attempted_proxies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !attempted.contains(&attempt) {
            attempted.push(attempt);
        }
    }

    pub(crate) fn attempted_proxies(
        &self,
    ) -> Vec<(ProxyName, crate::proxy::OutboundType)> {
        self.attempted_proxies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectStage {
    pub name: ConnectStageName,
    pub offset_ms: f64,
    pub duration_ms: f64,
    pub outcome: ConnectStageOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<FailureReason>,
    /// How many proxies had been tried when it was recorded.
    #[serde(skip)]
    pub attempt: usize,
}

impl ConnectStage {
    fn new(
        name: ConnectStageName,
        offset: Duration,
        duration: Duration,
        outcome: ConnectStageOutcome,
        error: Option<&(dyn std::error::Error + 'static)>,
    ) -> Self {
        Self {
            name,
            offset_ms: offset.as_secs_f64() * 1_000.0,
            duration_ms: duration.as_secs_f64() * 1_000.0,
            outcome,
            error: error.map(ToString::to_string),
            failure_reason: error.map(FailureReason::of),
            attempt: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectStageName {
    InboundAccepted,
    InboundHandshake,
    InboundReceived,
    TargetResolution,
    RouteSelection,
    OutboundConnect,
    DestinationDns,
    TcpConnect,
    ProxyHandshake,
    ProxyTransport,
    InboundDatagramReceived,
    DestinationResolution,
    UdpAssociation,
    FirstPacketSent,
    FirstResponseReceived,
    ConnectionFailed,
    ConnectionClosed,
    ConnectionEnded,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnectStageOutcome {
    Success,
    Failure,
    Closed,
}

#[derive(Debug, Clone)]
pub struct ConnectDiagnostics(Arc<Mutex<DiagnosticState>>);

#[derive(Debug)]
struct DiagnosticState {
    started: Instant,
    stages: Vec<ConnectStage>,
    attempt: usize,
}

impl DiagnosticState {
    const MAX_STAGES: usize = 64;

    fn push_stage(&mut self, mut stage: ConnectStage) {
        stage.attempt = self.attempt;
        if self.stages.len() == Self::MAX_STAGES {
            let index = self
                .stages
                .iter()
                .position(|stage| {
                    !matches!(
                        stage.name,
                        ConnectStageName::InboundReceived
                            | ConnectStageName::InboundDatagramReceived
                            | ConnectStageName::InboundAccepted
                            | ConnectStageName::RouteSelection
                            | ConnectStageName::FirstPacketSent
                            | ConnectStageName::FirstResponseReceived
                    )
                })
                .unwrap_or(0);
            self.stages.remove(index);
        }
        self.stages.push(stage);
    }
}

impl Default for ConnectDiagnostics {
    fn default() -> Self {
        Self::with_start(Instant::now())
    }
}

impl ConnectDiagnostics {
    pub fn with_start(started: Instant) -> Self {
        Self(Arc::new(Mutex::new(DiagnosticState {
            started,
            stages: Vec::new(),
            attempt: 0,
        })))
    }

    fn start_attempt(&self) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .attempt += 1;
    }

    pub fn record<T, E: std::error::Error + 'static>(
        &self,
        name: ConnectStageName,
        started: Instant,
        result: &Result<T, E>,
    ) {
        match result {
            Ok(_) => self.record_success(name, started),
            Err(err) => self.record_failure(name, started, err),
        }
    }

    pub fn record_success(&self, name: ConnectStageName, started: Instant) {
        self.push_timed(name, started, ConnectStageOutcome::Success, None);
    }

    pub fn record_failure(
        &self,
        name: ConnectStageName,
        started: Instant,
        error: &(dyn std::error::Error + 'static),
    ) {
        self.push_timed(name, started, ConnectStageOutcome::Failure, Some(error));
    }

    fn push_timed(
        &self,
        name: ConnectStageName,
        started: Instant,
        outcome: ConnectStageOutcome,
        error: Option<&(dyn std::error::Error + 'static)>,
    ) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let duration = started.elapsed();
        let offset = state.started.elapsed().saturating_sub(duration);
        state.push_stage(ConnectStage::new(name, offset, duration, outcome, error));
    }

    pub fn snapshot(&self) -> Vec<ConnectStage> {
        self.with_stages(<[ConnectStage]>::to_vec)
    }

    /// Reads the stages without copying them.
    pub fn with_stages<R>(&self, read: impl FnOnce(&[ConnectStage]) -> R) -> R {
        read(
            &self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .stages,
        )
    }

    pub fn fork(&self) -> Self {
        let state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self(Arc::new(Mutex::new(DiagnosticState {
            started: state.started,
            stages: state.stages.clone(),
            attempt: state.attempt,
        })))
    }

    pub fn record_event(
        &self,
        name: ConnectStageName,
        outcome: ConnectStageOutcome,
        error: Option<&(dyn std::error::Error + 'static)>,
    ) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let offset = state.started.elapsed();
        state.push_stage(ConnectStage::new(
            name,
            offset,
            Duration::ZERO,
            outcome,
            error,
        ));
    }

    pub fn record_event_at(
        &self,
        name: ConnectStageName,
        at: Instant,
        outcome: ConnectStageOutcome,
        error: Option<&(dyn std::error::Error + 'static)>,
    ) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let offset = at.saturating_duration_since(state.started);
        state.push_stage(ConnectStage::new(
            name,
            offset,
            Duration::ZERO,
            outcome,
            error,
        ));
    }

    /// Returns the offset in ms when this recorded the event, `None` when it
    /// was already there.
    pub fn record_event_once(
        &self,
        name: ConnectStageName,
        outcome: ConnectStageOutcome,
        error: Option<&(dyn std::error::Error + 'static)>,
    ) -> Option<f64> {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.stages.iter().any(|stage| stage.name == name) {
            return None;
        }
        let stage = ConnectStage::new(
            name,
            state.started.elapsed(),
            Duration::ZERO,
            outcome,
            error,
        );
        let offset_ms = stage.offset_ms;
        state.push_stage(stage);
        Some(offset_ms)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionMetadata {
    network: Network,
    #[serde(rename = "type")]
    typ: Type,
    #[serde(rename = "sourceIP")]
    source_ip: IpAddr,
    source_port: u16,
    /// Followed by the ASN in parentheses, if known.
    #[serde(rename = "destinationIP")]
    destination_ip: String,
    destination_port: u16,
    host: String,
    asn: Option<String>,
    country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    inbound_user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    process: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    process_path: Option<String>,
}

impl Session {
    /// Describes the session in API responses.
    pub fn metadata(&self) -> SessionMetadata {
        let ip = self.resolved_ip.or(self.destination.ip());
        SessionMetadata {
            network: self.network,
            typ: self.typ,
            source_ip: self.source.ip(),
            source_port: self.source.port(),
            destination_ip: match (ip, &self.asn) {
                (Some(ip), Some(asn)) => format!("{ip}({asn})"),
                (Some(ip), None) => ip.to_string(),
                (None, _) => String::new(),
            },
            destination_port: self.destination.port(),
            host: self.destination.host(),
            asn: self.asn.clone(),
            country: self.country.clone(),
            inbound_user: self.inbound_user.clone(),
            process: self.process.as_ref().map(|x| x.name.clone()),
            process_path: self.process.as_ref().map(|x| x.path.clone()),
        }
    }
}

impl Default for Session {
    fn default() -> Self {
        Self {
            network: Network::Tcp,
            typ: Type::Http,
            source: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 0),
            destination: SocksAddr::any_ipv4(),
            resolved_ip: None,
            so_mark: None,
            iface: None,
            country: None,
            asn: None,
            asn_number: None,
            inbound_user: None,
            process: None,
            connect_diagnostics: ConnectDiagnostics::default(),
            attempted_proxies: Default::default(),
            quality_run: 0,
        }
    }
}

impl Display for Session {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.resolved_ip {
            Some(ip) => write!(
                f,
                "[{}] {} -> {}[{}]",
                self.network, self.source, self.destination, ip
            ),
            None => write!(
                f,
                "[{}] {} -> {}",
                self.network, self.source, self.destination,
            ),
        }
    }
}

impl Debug for Session {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_struct("Session");
        debug
            .field("network", &self.network)
            .field("source", &self.source)
            .field("destination", &self.destination)
            .field("packet_mark", &self.so_mark)
            .field("iface", &self.iface)
            .field("country", &self.country)
            .field("asn", &self.asn);
        if let Some(process) = &self.process {
            debug
                .field("pid", &process.pid)
                .field("process", &process.name)
                .field("processPath", &process.path);
        }
        debug.finish()
    }
}

fn invalid_domain() -> io::Error {
    ProxyError::Protocol("invalid domain".into()).into()
}

fn invalid_atyp() -> io::Error {
    ProxyError::Protocol("invalid address type".into()).into()
}

fn insuff_bytes() -> io::Error {
    ProxyError::Protocol("insufficient bytes".into()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_json_keeps_its_fields() -> anyhow::Result<()> {
        let mut json = serde_json::to_value(Session::default().metadata())?;
        let expected = serde_json::json!({
            "network": "Tcp",
            "type": "Http",
            "sourceIP": "0.0.0.0",
            "sourcePort": 0,
            "destinationIP": "0.0.0.0",
            "destinationPort": 0,
            "host": "0.0.0.0",
            "asn": null,
            "country": null,
        });
        assert_eq!(json, expected);

        json = serde_json::to_value(
            Session {
                network: Network::Udp,
                destination: SocksAddr::Domain("a.test".into(), 53),
                resolved_ip: Some("192.0.2.1".parse()?),
                asn: Some("TEST".into()),
                country: Some("ZZ".into()),
                inbound_user: Some("user".into()),
                process: Some(
                    ProcessInfo {
                        pid: 1,
                        name: "curl".into(),
                        path: "/usr/bin/curl".into(),
                    }
                    .into(),
                ),
                ..Default::default()
            }
            .metadata(),
        )?;
        assert_eq!(
            json,
            serde_json::json!({
                "network": "Udp",
                "type": "Http",
                "sourceIP": "0.0.0.0",
                "sourcePort": 0,
                "destinationIP": "192.0.2.1(TEST)",
                "destinationPort": 53,
                "host": "a.test",
                "asn": "TEST",
                "country": "ZZ",
                "inboundUser": "user",
                "process": "curl",
                "processPath": "/usr/bin/curl",
            })
        );
        Ok(())
    }

    #[test]
    fn stage_cap_keeps_the_first_packet_and_response() {
        let diagnostics = ConnectDiagnostics::default();
        for name in [
            ConnectStageName::FirstPacketSent,
            ConnectStageName::FirstResponseReceived,
        ] {
            diagnostics.record_event(name, ConnectStageOutcome::Success, None);
        }
        for _ in 0..DiagnosticState::MAX_STAGES {
            diagnostics.record_event(
                ConnectStageName::DestinationDns,
                ConnectStageOutcome::Success,
                None,
            );
        }
        let stages = diagnostics.snapshot();
        assert_eq!(stages.len(), DiagnosticState::MAX_STAGES);
        assert_eq!(stages[0].name, ConnectStageName::FirstPacketSent);
        assert_eq!(stages[1].name, ConnectStageName::FirstResponseReceived);
    }

    #[test]
    fn peek_read_domain_missing_port_is_err() {
        // ATYP=DOMAIN, LEN=3, "abc", no port
        assert!(SocksAddr::peek_read(&[0x03, 3, b'a', b'b', b'c']).is_err());
        // only one byte of port
        assert!(SocksAddr::peek_read(&[0x03, 3, b'a', b'b', b'c', 0]).is_err());
    }

    #[test]
    fn peek_read_domain_ok() {
        let addr =
            SocksAddr::peek_read(&[0x03, 3, b'a', b'b', b'c', 0, 80, 0xff]).unwrap();
        assert_eq!(addr, SocksAddr::Domain("abc".to_owned(), 80));
    }

    #[test]
    fn try_from_slice_domain_truncated_is_err() {
        assert!(SocksAddr::try_from(&[0x03u8][..]).is_err());
        assert!(SocksAddr::try_from(&[0x03u8, 3, b'a', b'b', b'c'][..]).is_err());
        assert!(SocksAddr::try_from(&[0x03u8, 3, b'a', b'b', b'c', 0][..]).is_err());
        let addr =
            SocksAddr::try_from(&[0x03u8, 3, b'a', b'b', b'c', 0, 80][..]).unwrap();
        assert_eq!(addr, SocksAddr::Domain("abc".to_owned(), 80));
    }

    #[test]
    fn clone_long_domain_does_not_panic() {
        // Clone used to re-validate through `try_from` and unwrap, which
        // panicked for domains over 255 bytes.
        let addr = SocksAddr::Domain("a".repeat(300), 443);
        assert_eq!(addr.clone(), addr);
    }
}
