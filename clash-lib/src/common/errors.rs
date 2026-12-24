use std::{error::Error, io};

use serde::Serialize;

/// Why an operation failed. Read from error types only, never from text.
#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FailureReason {
    Timeout,
    ConnectionRefused,
    NetworkUnreachable,
    AuthenticationFailed,
    TlsFailed,
    DnsNoAnswer,
    ProtocolError,
    Cancelled,
    Other,
}

impl FailureReason {
    /// The first error in the chain whose type tells why, else `Other`.
    pub fn of(err: &(dyn Error + 'static)) -> Self {
        let mut next = Some(err);
        while let Some(err) = next {
            if let Some(reason) = reason_of(err) {
                return reason;
            }
            next = if let Some(err) = err.downcast_ref::<io::Error>() {
                // `io::Error::source` skips the wrapped error itself.
                err.get_ref().map(|inner| inner as _)
            } else if let Some(err) = err.downcast_ref::<std::sync::Arc<io::Error>>()
            {
                // A dial error shared by every waiter of one dial.
                Some(err.as_ref())
            } else {
                err.source()
            };
        }
        Self::Other
    }

    fn io_kind(self) -> io::ErrorKind {
        match self {
            Self::Timeout => io::ErrorKind::TimedOut,
            Self::ConnectionRefused => io::ErrorKind::ConnectionRefused,
            Self::NetworkUnreachable => io::ErrorKind::NetworkUnreachable,
            Self::AuthenticationFailed => io::ErrorKind::PermissionDenied,
            Self::TlsFailed | Self::ProtocolError => io::ErrorKind::InvalidData,
            Self::DnsNoAnswer => io::ErrorKind::NotFound,
            Self::Cancelled => io::ErrorKind::Interrupted,
            Self::Other => io::ErrorKind::Other,
        }
    }
}

/// TUIC's forked quinn has the same error types under another crate.
macro_rules! quic_reason {
    ($quinn:ident, $err:expr) => {{
        use $quinn::ConnectionError;
        // TLS alerts travel as QUIC CRYPTO_ERROR codes 0x100..=0x1ff.
        let is_crypto = |code: $quinn::TransportErrorCode| {
            (0x100..=0x1ff).contains(&u64::from(code))
        };
        match $err {
            ConnectionError::TimedOut => Some(FailureReason::Timeout),
            ConnectionError::TransportError(err) if is_crypto(err.code) => {
                Some(FailureReason::TlsFailed)
            }
            ConnectionError::ConnectionClosed(close)
                if is_crypto(close.error_code) =>
            {
                Some(FailureReason::TlsFailed)
            }
            _ => None,
        }
    }};
}

fn reason_of(err: &(dyn Error + 'static)) -> Option<FailureReason> {
    if let Some(err) = err.downcast_ref::<ProxyError>() {
        return err.reason();
    }
    if let Some(err) = err.downcast_ref::<io::Error>() {
        return match err.kind() {
            io::ErrorKind::TimedOut => Some(FailureReason::Timeout),
            io::ErrorKind::ConnectionRefused => {
                Some(FailureReason::ConnectionRefused)
            }
            io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkDown => Some(FailureReason::NetworkUnreachable),
            _ => None,
        };
    }
    if err.is::<tokio::time::error::Elapsed>() {
        return Some(FailureReason::Timeout);
    }
    if err.is::<rustls::Error>() {
        return Some(FailureReason::TlsFailed);
    }
    if let Some(err) = err.downcast_ref::<quinn::ConnectionError>() {
        return quic_reason!(quinn, err);
    }
    #[cfg(feature = "tuic")]
    if let Some(err) = err.downcast_ref::<wind_quinn::ConnectionError>() {
        return quic_reason!(wind_quinn, err);
    }
    if let Some(err) = err.downcast_ref::<hickory_net::NetError>() {
        return dns_reason(err);
    }
    #[cfg(feature = "ssh")]
    if let Some(err) = err.downcast_ref::<russh::Error>() {
        return ssh_reason(err);
    }
    None
}

fn dns_reason(err: &hickory_net::NetError) -> Option<FailureReason> {
    use hickory_net::{DnsError, NetError, proto::op::ResponseCode};
    match err {
        NetError::Timeout => Some(FailureReason::Timeout),
        NetError::Dns(DnsError::NoRecordsFound(_))
        | NetError::Dns(DnsError::ResponseCode(ResponseCode::NXDomain)) => {
            Some(FailureReason::DnsNoAnswer)
        }
        // Has no `source`; the `#[from]` variants are reached through it.
        NetError::Io(err) => Some(FailureReason::of(err.as_ref())),
        _ => None,
    }
}

#[cfg(feature = "ssh")]
fn ssh_reason(err: &russh::Error) -> Option<FailureReason> {
    use russh::Error;
    match err {
        Error::NotAuthenticated
        | Error::NoAuthMethod
        | Error::UnknownKey
        | Error::WrongServerSig => Some(FailureReason::AuthenticationFailed),
        Error::ConnectionTimeout
        | Error::KeepaliveTimeout
        | Error::InactivityTimeout
        | Error::Elapsed(_) => Some(FailureReason::Timeout),
        Error::IO(err) => Some(FailureReason::of(err)),
        _ => None,
    }
}

/// A proxy failure whose kind callers can tell apart. Crosses the
/// `io::Result` proxy APIs wrapped in an `io::Error` of the matching kind.
#[derive(thiserror::Error, Debug)]
pub enum ProxyError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("proxy error: {0}")]
    General(String),
    #[error("invalid url: {0}")]
    InvalidUrl(String),
    #[error("authentication failed: {0}")]
    AuthenticationFailed(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    /// A TLS-layer failure that is not a `rustls::Error`, e.g. a REALITY or
    /// ShadowTLS check.
    #[error("tls handshake failed: {0}")]
    Tls(String),
    /// A malformed message reported by a library, e.g. a WebSocket or gRPC
    /// decoding error.
    #[error(transparent)]
    MalformedData(Box<dyn Error + Send + Sync>),
    #[error("{0} timed out")]
    Timeout(&'static str),
    #[error("target resolution failed")]
    TargetResolution,
    #[error("failed to resolve {0}")]
    Resolve(String),
    #[error("{0} is not supported")]
    Unsupported(String),
    /// Options that cannot work, found when a proxy is set up or dialed.
    #[error("invalid config: {0}")]
    InvalidConfig(String),
    #[error("{0} cancelled")]
    Cancelled(&'static str),
    #[error("no outbound selected")]
    NoOutbound,
    /// A group with no member to use.
    #[error("no proxy available in {0}")]
    NoProxy(String),
    #[error("REJECT")]
    Rejected,
}

impl ProxyError {
    fn reason(&self) -> Option<FailureReason> {
        match self {
            // `transparent` hides the wrapped error from the source chain.
            Self::Io(err) => Some(FailureReason::of(err)),
            Self::General(_)
            | Self::InvalidUrl(_)
            | Self::NoOutbound
            | Self::NoProxy(_)
            | Self::Unsupported(_)
            | Self::InvalidConfig(_)
            | Self::Rejected => None,
            Self::AuthenticationFailed(_) => {
                Some(FailureReason::AuthenticationFailed)
            }
            Self::Protocol(_) | Self::MalformedData(_) => {
                Some(FailureReason::ProtocolError)
            }
            Self::Tls(_) => Some(FailureReason::TlsFailed),
            Self::Timeout(_) => Some(FailureReason::Timeout),
            Self::Cancelled(_) => Some(FailureReason::Cancelled),
            Self::TargetResolution | Self::Resolve(_) => {
                Some(FailureReason::DnsNoAnswer)
            }
        }
    }

    fn io_kind(&self) -> io::ErrorKind {
        match self {
            Self::Unsupported(_) => io::ErrorKind::Unsupported,
            Self::InvalidConfig(_) | Self::InvalidUrl(_) => {
                io::ErrorKind::InvalidInput
            }
            err => err
                .reason()
                .map_or(io::ErrorKind::Other, FailureReason::io_kind),
        }
    }
}

impl From<ProxyError> for io::Error {
    fn from(err: ProxyError) -> Self {
        match err {
            ProxyError::Io(err) => err,
            err => io::Error::new(err.io_kind(), err),
        }
    }
}

pub fn new_io_error<T>(msg: T) -> io::Error
where
    T: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    io::Error::other(msg.into())
}

pub fn map_io_error<T>(err: T) -> io::Error
where
    T: Into<anyhow::Error> + Send,
{
    io::Error::other(AnyhowError(err.into()))
}

/// Keeps an `anyhow::Error` chain reachable through `source`; anyhow's own
/// boxed form hides the original error type.
#[derive(Debug)]
struct AnyhowError(anyhow::Error);

impl std::fmt::Display for AnyhowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.0)
    }
}

impl Error for AnyhowError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.0.as_ref())
    }
}

#[macro_export]
macro_rules! print_and_exit {
    ($($arg:tt)*) => {{
        eprintln!($($arg)*);
        std::process::exit(1);
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reason(err: impl Error + 'static) -> FailureReason {
        FailureReason::of(&err)
    }

    #[test]
    fn io_kinds_name_the_reason() {
        let cases = [
            (io::ErrorKind::TimedOut, FailureReason::Timeout),
            (
                io::ErrorKind::ConnectionRefused,
                FailureReason::ConnectionRefused,
            ),
            (
                io::ErrorKind::HostUnreachable,
                FailureReason::NetworkUnreachable,
            ),
            (io::ErrorKind::ConnectionReset, FailureReason::Other),
        ];
        for (kind, expected) in cases {
            assert_eq!(reason(io::Error::from(kind)), expected, "{kind:?}");
        }
    }

    #[test]
    fn wrapped_errors_are_found_through_the_chain() {
        let tls = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::General("bad record".into()),
        );
        assert_eq!(reason(tls), FailureReason::TlsFailed);

        let auth: io::Error = ProxyError::AuthenticationFailed("user".into()).into();
        assert_eq!(auth.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            reason(io::Error::other(auth)),
            FailureReason::AuthenticationFailed
        );

        let refused = io::Error::from(io::ErrorKind::ConnectionRefused);
        assert_eq!(
            reason(ProxyError::Io(refused)),
            FailureReason::ConnectionRefused
        );

        let context = anyhow::Error::new(io::Error::from(io::ErrorKind::TimedOut))
            .context("dialing");
        assert_eq!(
            reason(map_io_error(anyhow::Error::new(io::Error::from(
                io::ErrorKind::TimedOut
            )))),
            FailureReason::Timeout
        );
        assert_eq!(FailureReason::of(context.as_ref()), FailureReason::Timeout);
    }

    #[test]
    fn library_errors_name_the_reason() {
        use hickory_net::{DnsError, NetError, proto::op::ResponseCode};
        assert_eq!(reason(NetError::Timeout), FailureReason::Timeout);
        assert_eq!(
            reason(NetError::Dns(DnsError::ResponseCode(
                ResponseCode::NXDomain
            ))),
            FailureReason::DnsNoAnswer
        );
        assert_eq!(
            reason(quinn::ConnectionError::TimedOut),
            FailureReason::Timeout
        );
        assert_eq!(
            reason(quinn::ConnectionError::TransportError(
                quinn_proto::TransportError {
                    code: quinn::TransportErrorCode::crypto(42),
                    frame: None,
                    reason: String::new(),
                }
            )),
            FailureReason::TlsFailed
        );
    }

    #[tokio::test]
    async fn an_elapsed_timer_is_a_timeout() -> anyhow::Result<()> {
        let elapsed = tokio::time::timeout(
            std::time::Duration::ZERO,
            std::future::pending::<()>(),
        )
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("pending future finished"))?;
        assert_eq!(reason(elapsed), FailureReason::Timeout);
        Ok(())
    }
}
