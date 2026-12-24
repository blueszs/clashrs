use crate::{
    app::dns::ThreadSafeDNSResolver,
    proxy::datagram::UdpPacket,
    session::{ProxyName, Session},
};
use async_trait::async_trait;
use futures::{Sink, Stream};
use serde::{Deserialize, Serialize};
use tracing::error;

use std::{
    fmt::{Debug, Display},
    io,
    sync::Arc,
};

use tokio::io::{AsyncRead, AsyncWrite};

use self::utils::{DirectConnector, RemoteConnector};

pub mod direct;
pub mod reject;

pub mod http;
pub mod mixed;
#[cfg(feature = "naive")]
pub mod naive;
#[cfg(feature = "plugin")]
pub mod plugin;

/// The plugins one configuration declares, by the proxy type they provide.
/// Always empty without the `plugin` feature.
#[derive(Clone, Default)]
pub struct Plugins {
    #[cfg(feature = "plugin")]
    by_type: Arc<std::collections::HashMap<String, Arc<plugin::LoadedPlugin>>>,
}
#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "tproxy"))]
pub mod tproxy;

#[cfg(all(target_os = "linux", feature = "redir"))]
pub mod redir;

pub(crate) mod datagram;
#[cfg(any(
    feature = "tun",
    all(feature = "tproxy", any(target_os = "linux", target_os = "android"))
))]
mod dns_hijack;

pub mod anytls;
pub mod converters;
pub mod hysteria2;
mod quic_offload;
#[cfg(feature = "shadowquic")]
pub mod shadowquic;
#[cfg(feature = "shadowsocks")]
pub mod shadowsocks;
pub mod socks;
#[cfg(feature = "ssh")]
pub mod ssh;
#[cfg(feature = "tailscale")]
pub mod tailscale;
#[cfg(feature = "onion")]
pub mod tor;
pub mod trojan;
#[cfg(feature = "tuic")]
pub mod tuic;
#[cfg(feature = "tun")]
pub mod tun;
pub mod utils;
pub mod vless;
pub mod vmess;
#[cfg(feature = "wireguard")]
pub mod wg;
#[cfg(any(feature = "naive", feature = "tuic"))]
mod wind;

pub mod group;
pub use group::{fallback, loadbalance, relay, selector, urltest};

mod common;
pub mod inbound;
mod options;
pub(crate) mod transport;
pub mod tunnel;

use crate::proxy::group::GroupProxyAPIResponse;
pub use options::HandlerCommonOptions;

#[cfg(test)]
pub mod mocks;

pub use crate::common::errors::ProxyError;

/// A proxy stream: `AsyncRead + AsyncWrite`, plus an optional
/// `underlying_socket()` capability.
///
/// A stream that is a direct, single-hop passthrough to an OS socket returns
/// its raw fd (used by the splice/zero-copy path); everything with a transform
/// above the socket (TLS, framing, muxing) inherits the `None` default —
/// correct, since the fd would not carry the stream's payload bytes.
///
/// This trait is intentionally NOT blanket-implemented: the `underlying_socket`
/// capability requires `TcpStream` to override the default, which coherence
/// forbids under a blanket impl. Each concrete stream type impls it explicitly
/// (the impl is empty for everything except `TcpStream` and the box).
pub trait ProxyStream: AsyncRead + AsyncWrite + Send + Sync + Unpin {
    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    fn underlying_socket(&mut self) -> Option<&mut tokio::net::TcpStream> {
        None
    }
}
/// Any stream: from a client, to a server, or one layer on top of another.
pub type AnyStream = Box<dyn ProxyStream>;

/// The one stream that IS a raw OS socket: overrides the capability to yield
/// its fd for the splice fast path.
impl ProxyStream for tokio::net::TcpStream {
    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    fn underlying_socket(&mut self) -> Option<&mut tokio::net::TcpStream> {
        Some(self)
    }
}

impl ProxyStream for AnyStream {
    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    fn underlying_socket(&mut self) -> Option<&mut tokio::net::TcpStream> {
        (**self).underlying_socket()
    }
}

/// Streams with a transform/mux above the socket: inherit `None`.
impl ProxyStream for tokio::io::DuplexStream {}
#[cfg(feature = "tun")]
impl ProxyStream for oxi_tun::TcpStream {}
impl<R, W> ProxyStream for tokio::io::Join<R, W>
where
    R: AsyncRead + Send + Sync + Unpin,
    W: AsyncWrite + Send + Sync + Unpin,
{
}

/// Test helper: tokio_test::io::Mock used in unit tests.
#[cfg(test)]
impl ProxyStream for tokio_test::io::Mock {}

/// Test helper: holds what is written until it is flushed, like WebSocket.
#[cfg(test)]
impl ProxyStream for tokio::io::BufWriter<tokio::io::DuplexStream> {}

/// Sends and receives UDP packets.
pub trait ProxyDatagram:
    Stream<Item = UdpPacket> + Sink<UdpPacket, Error = io::Error> + Send + Sync + Unpin
{
}
impl<T> ProxyDatagram for T where
    T: Stream<Item = UdpPacket>
        + Sink<UdpPacket, Error = io::Error>
        + Send
        + Sync
        + Unpin
{
}
/// Any datagram: from a client or to a server.
pub type AnyDatagram = Box<dyn ProxyDatagram>;

/// An opened stream or datagram, and the proxies it goes through: the one that
/// reaches the destination first, then each hop and group back to the client.
pub struct Connected<T> {
    pub io: T,
    pub chain: Vec<ProxyName>,
    /// How many names at the end of `chain` belong to the connection that
    /// carries this one.
    carrier_len: usize,
}

impl<T> Connected<T> {
    pub fn new(io: T, proxy: impl Into<ProxyName>) -> Self {
        Self::via(io, proxy, Vec::new())
    }

    /// Goes through no proxy.
    fn direct(io: T) -> Self {
        Self {
            io,
            chain: Vec::new(),
            carrier_len: 0,
        }
    }

    /// Opened by `proxy` over a connection that goes through `chain`.
    pub fn via(
        io: T,
        proxy: impl Into<ProxyName>,
        mut chain: Vec<ProxyName>,
    ) -> Self {
        let carrier_len = chain.len();
        chain.insert(0, proxy.into());
        Self {
            io,
            chain,
            carrier_len,
        }
    }

    /// Adds the group that chose this connection.
    pub fn through(mut self, group: impl Into<ProxyName>) -> Self {
        self.chain.push(group.into());
        self
    }

    /// Adds the group that chose this hop of a relay. The hops that carry it
    /// stay behind it.
    pub fn through_hop(mut self, group: impl Into<ProxyName>) -> Self {
        let carrier = self.chain.len() - self.carrier_len;
        self.chain.insert(carrier, group.into());
        self
    }

    /// The names of `chain`, for display.
    pub fn names(&self) -> Vec<String> {
        self.chain.iter().map(ToString::to_string).collect()
    }
}

pub type ConnectedStream = Connected<AnyStream>;
pub type ConnectedDatagram = Connected<AnyDatagram>;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboundType {
    Shadowsocks,
    Vmess,
    Vless,
    Trojan,
    Anytls,
    WireGuard,
    Tor,
    Tuic,
    Naive,
    Socks5,
    Hysteria2,
    Ssh,
    Tailscale,
    ShadowQuic,
    Plugin,

    #[serde(rename = "URLTest")]
    UrlTest,
    Selector,
    Relay,
    LoadBalance,
    Smart,
    Fallback,

    Direct,
    Reject,
}

impl OutboundType {
    pub fn is_group(self) -> bool {
        matches!(
            self,
            Self::UrlTest
                | Self::Selector
                | Self::Relay
                | Self::LoadBalance
                | Self::Smart
                | Self::Fallback
        )
    }
}

impl Display for OutboundType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OutboundType::Shadowsocks => write!(f, "Shadowsocks"),
            OutboundType::Vmess => write!(f, "Vmess"),
            OutboundType::Vless => write!(f, "Vless"),
            OutboundType::Trojan => write!(f, "Trojan"),
            OutboundType::Anytls => write!(f, "AnyTLS"),
            OutboundType::WireGuard => write!(f, "WireGuard"),
            OutboundType::Tor => write!(f, "Tor"),
            OutboundType::Tuic => write!(f, "Tuic"),
            OutboundType::Naive => write!(f, "Naive"),
            OutboundType::Socks5 => write!(f, "Socks5"),
            OutboundType::Hysteria2 => write!(f, "Hysteria2"),
            OutboundType::Ssh => write!(f, "ssh"),
            OutboundType::Tailscale => write!(f, "Tailscale"),
            OutboundType::ShadowQuic => write!(f, "ShadowQuic"),
            OutboundType::Plugin => write!(f, "Plugin"),

            OutboundType::UrlTest => write!(f, "URLTest"),
            OutboundType::Selector => write!(f, "Selector"),
            OutboundType::Relay => write!(f, "Relay"),
            OutboundType::LoadBalance => write!(f, "LoadBalance"),
            OutboundType::Smart => write!(f, "Smart"),
            OutboundType::Fallback => write!(f, "Fallback"),

            OutboundType::Direct => write!(f, "Direct"),
            OutboundType::Reject => write!(f, "Reject"),
        }
    }
}

pub enum ConnectorType {
    Tcp,
    All,
    None,
}

#[async_trait]
pub trait OutboundHandler: Sync + Send + Unpin + DialWithConnector + Debug {
    /// Its name, and the proxy provider that loaded it
    fn identity(&self) -> &ProxyName;

    /// The name of the outbound handler
    fn name(&self) -> &str {
        self.identity()
    }

    /// The server name of the outbound handler, used for
    /// proxy-server-nameserver resolution
    fn server_name(&self) -> Option<&str> {
        None
    }

    /// The protocol of the outbound handler
    /// only contains Type information, do not rely on the underlying value
    fn proto(&self) -> OutboundType;

    /// whether the outbound handler support UDP
    async fn support_udp(&self) -> bool;

    /// Whether a datagram from `connect_datagram` can only reach the session's
    /// destination, because the protocol does not address each packet.
    fn single_udp_destination(&self) -> bool {
        false
    }

    /// connect to remote target via TCP
    ///
    /// By default through its dialer, or directly. A handler without
    /// `connect_stream_with_connector` must implement this.
    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedStream> {
        let connector = self.dialer().unwrap_or(&DirectConnector);
        self.connect_stream_with_connector(sess, resolver, connector)
            .await
    }

    /// connect to remote target via UDP, like `connect_stream`
    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedDatagram> {
        let connector = self.dialer().unwrap_or(&DirectConnector);
        self.connect_datagram_with_connector(sess, resolver, connector)
            .await
    }

    /// relay related
    async fn support_connector(&self) -> ConnectorType;

    async fn connect_stream_with_connector(
        &self,
        _sess: &Session,
        _resolver: ThreadSafeDNSResolver,
        _connector: &dyn RemoteConnector,
    ) -> io::Result<ConnectedStream> {
        error!("tcp relay not supported for {}", self.proto());
        Err(
            ProxyError::Unsupported(format!("tcp relay for {}", self.proto()))
                .into(),
        )
    }

    async fn connect_datagram_with_connector(
        &self,
        _sess: &Session,
        _resolver: ThreadSafeDNSResolver,
        _connector: &dyn RemoteConnector,
    ) -> io::Result<ConnectedDatagram> {
        Err(
            ProxyError::Unsupported(format!("udp relay for {}", self.proto()))
                .into(),
        )
    }

    fn try_as_group_handler(&self) -> Option<&dyn GroupProxyAPIResponse> {
        None
    }

    fn try_as_plain_handler(&self) -> Option<&dyn PlainProxyAPIResponse> {
        None
    }
}
pub type AnyOutboundHandler = Arc<dyn OutboundHandler>;

#[async_trait]
pub trait DialWithConnector {
    fn support_dialer(&self) -> Option<&str> {
        None
    }

    /// The connector of its `dialer-proxy`, once registered.
    fn dialer(&self) -> Option<&dyn RemoteConnector> {
        None
    }

    /// register a dialer for the outbound handler
    /// this must be called before the outbound handler is used
    async fn register_connector(&self, _: Arc<dyn RemoteConnector>) {}
}

/// The fields a proxy adds to its API entry, depending on its type. Must not
/// contain passwords, UUIDs or keys: `password` and `private_key` only tell
/// that there is one.
#[derive(Default, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ProxyInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_cert_verify: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_sni: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alter_id: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub obfs: Option<&'static str>,
    /// `true` for Shadowsocks, else the name of the plugin.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugin: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_relay_mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quic: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ephemeral: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_key_set: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<serde_json::Value>,
}

/// Plain outbound implements this trait to describe itself in the REST API.
pub trait PlainProxyAPIResponse: OutboundHandler {
    fn info(&self) -> ProxyInfo {
        ProxyInfo::default()
    }
}
