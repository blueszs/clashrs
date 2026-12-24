#[cfg(test)]
pub mod test_utils;

mod acceptor;
#[cfg(any(
    all(feature = "tproxy", any(target_os = "linux", target_os = "android")),
    all(feature = "redir", target_os = "linux")
))]
pub use acceptor::is_own_listener;
pub use acceptor::{AllowLan, SourceFilter, TcpAcceptor};

mod dial_cache;
pub use dial_cache::DialCache;

mod outbound_registry;
mod platform;
pub(crate) use platform::must_bind_socket_on_interface;

pub mod provider_helper;
mod proxy_connector;
mod socket_helpers;

pub(crate) use outbound_registry::DIRECT;
pub use outbound_registry::{
    OutboundHandlerRegistry, WeakOutboundHandlerRegistry, find_outbound,
};
pub use proxy_connector::*;
pub use socket_helpers::*;
