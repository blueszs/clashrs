//! TUN devices, platform routing policies and packet forwarding.

mod device;
mod forward;
mod network_watch;
mod options;
mod routes;
#[cfg(windows)]
mod strict_route;
mod tun;

#[cfg(unix)]
pub use device::ExternalDevice;
pub use device::validate_device_id;
pub use forward::{HandlerFactory, TcpAction, TunHandler};
pub use network_watch::{BindingChange, LinkEvents, NetworkBindings};
#[cfg(windows)]
pub use options::AdapterDns;
#[cfg(any(windows, target_os = "linux"))]
pub use options::DnsRoutes;
pub use options::TunOptions;
#[cfg(windows)]
pub use routes::windows::dns_server_v4;
#[cfg(target_os = "linux")]
pub use routes::{maybe_add_routes, maybe_routes_clean_up};
pub use tun::{Tun, TunHost};
#[cfg(target_os = "linux")]
pub use tun_rs::DeviceBuilder;
pub use watfaq_netstack::{NetStack, Packet, TcpStream, UdpPacket, UdpSocket};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("invalid device id: {id}. {problem}")]
    InvalidDeviceId {
        id: String,
        problem: DeviceIdProblem,
    },
    #[error("tun fd({0}) is only supported on Unix-like systems")]
    FdUnsupported(u32),
    #[error("only fd is supported on mobile platforms")]
    FdRequired,
    #[error(
        "tun device {name} not visible after waiting {waited_ms}ms{}",
        last_error.as_ref().map(|e| format!(" (last error: {e})")).unwrap_or_default()
    )]
    NotVisible {
        name: String,
        waited_ms: u128,
        last_error: Option<network_interface::Error>,
    },
    #[error("tun stopped unexpectedly: {0} ended")]
    Stopped(&'static str),
    #[error("TUN forwarding panicked")]
    ForwardingPanicked,
}

/// What is wrong with a `device-id`.
#[derive(Debug, thiserror::Error)]
pub enum DeviceIdProblem {
    #[error("missing fd or device name")]
    MissingDevice,
    #[error("bad tun fd: {0}")]
    Fd(std::num::ParseIntError),
    #[error("unknown scheme")]
    Scheme,
    #[error("tun name must be utunX")]
    NotUtun,
    #[cfg(windows)]
    #[error("invalid guid: {0}")]
    Guid(uuid::Error),
}

/// A host networking condition that fails a step. Crosses `io::Result`
/// APIs inside an `io::Error` of the matching kind.
#[derive(Debug, thiserror::Error)]
pub(crate) enum HostError {
    #[error("tun interface {0} not found")]
    InterfaceNotFound(String),
    #[cfg(windows)]
    #[error("cannot confirm removal of TUN device {0}")]
    RemovalUnconfirmed(String),
    #[cfg(windows)]
    #[error("TUN subnet has no address available for DNS")]
    NoDnsAddress,
    #[cfg(target_os = "freebsd")]
    #[error("unsupported default route, without a gateway, through {0}")]
    DefaultWithoutGateway(String),
    #[cfg(target_os = "freebsd")]
    #[error("invalid tun name: {0:?}")]
    InvalidTunName(String),
    #[cfg(target_os = "freebsd")]
    #[error("route-table {0} is not a FreeBSD bypass FIB (1-65534)")]
    InvalidRouteTable(u32),
    #[cfg(target_os = "freebsd")]
    #[error(
        "freebsd tun requires an existing IPv4 default route to back up into the \
         bypass FIB"
    )]
    NoIpv4Default,
}

impl From<HostError> for std::io::Error {
    fn from(err: HostError) -> Self {
        use std::io::ErrorKind;
        let kind = match &err {
            HostError::InterfaceNotFound(_) => ErrorKind::NotFound,
            #[cfg(windows)]
            HostError::RemovalUnconfirmed(_) => ErrorKind::TimedOut,
            #[cfg(windows)]
            HostError::NoDnsAddress => ErrorKind::InvalidInput,
            #[cfg(target_os = "freebsd")]
            HostError::DefaultWithoutGateway(_) => ErrorKind::Unsupported,
            #[cfg(target_os = "freebsd")]
            HostError::InvalidTunName(_) | HostError::InvalidRouteTable(_) => {
                ErrorKind::InvalidInput
            }
            #[cfg(target_os = "freebsd")]
            HostError::NoIpv4Default => ErrorKind::NotFound,
        };
        Self::new(kind, err)
    }
}

/// A failed system step, named by what was being done. Keeps the OS error
/// as its source and its kind.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
#[derive(Debug, thiserror::Error)]
#[error("{action}: {source}")]
pub(crate) struct StepFailed {
    action: String,
    source: std::io::Error,
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub(crate) fn step_failed(
    action: impl Into<String>,
    source: std::io::Error,
) -> std::io::Error {
    std::io::Error::new(
        source.kind(),
        StepFailed {
            action: action.into(),
            source,
        },
    )
}
