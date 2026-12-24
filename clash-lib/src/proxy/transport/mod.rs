mod grpc;
mod h2;
pub(crate) mod message_io;
mod reality;
#[cfg(feature = "shadowsocks")]
mod shadow_tls;
#[cfg(feature = "shadowsocks")]
mod simple_obfs;
pub mod splice_tls;
mod tls;
#[cfg(feature = "shadowsocks")]
mod v2ray;
mod ws;
mod xhttp;

pub use grpc::Client as GrpcClient;
pub use h2::Client as H2Client;
pub use reality::Client as RealityClient;
#[cfg(feature = "shadowsocks")]
pub use shadow_tls::Client as Shadowtls;
#[cfg(feature = "shadowsocks")]
pub use simple_obfs::{
    SimpleOBFSMode, SimpleOBFSOption, SimpleObfsHttp, SimpleObfsTLS,
};
pub use splice_tls::VisionOptions;
pub use tls::{Client as TlsClient, TLSOptions};
#[cfg(feature = "shadowsocks")]
pub use v2ray::{V2RayOBFSOption, V2rayWsClient};
pub use ws::Client as WsClient;
pub use xhttp::Client as XhttpClient;

use std::time::Duration;

use crate::common::errors::ProxyError;

/// An h2 failure as an `io::Error`: a socket error keeps its kind, an error
/// h2 found in the peer's data is a protocol error, and a reset or GOAWAY
/// from the peer is a reset.
pub(crate) fn h2_io_error(e: ::h2::Error) -> std::io::Error {
    use std::io::{Error, ErrorKind};
    match e.get_io().map(Error::kind) {
        Some(kind) => Error::new(kind, e),
        None if e.is_library() => ProxyError::MalformedData(e.into()).into(),
        None if e.is_reset() || e.is_go_away() => {
            Error::new(ErrorKind::ConnectionReset, e)
        }
        None => Error::other(e),
    }
}

/// A transport handshake answered with an HTTP status other than the one
/// it needs.
pub(crate) fn http_status_error(
    what: &str,
    status: http::StatusCode,
) -> std::io::Error {
    use http::StatusCode;
    let message = format!("{what}: {status}");
    match status {
        StatusCode::UNAUTHORIZED
        | StatusCode::FORBIDDEN
        | StatusCode::PROXY_AUTHENTICATION_REQUIRED => {
            ProxyError::AuthenticationFailed(message).into()
        }
        _ => ProxyError::Protocol(message).into(),
    }
}

#[async_trait::async_trait]
pub trait Transport: Send + Sync {
    async fn proxy_stream(
        &self,
        stream: super::AnyStream,
    ) -> std::io::Result<super::AnyStream>;

    /// Like `proxy_stream`, but additionally returns a `VisionOptions` for
    /// transports that support XTLS-splice (TLS and Reality).  The default
    /// implementation delegates to `proxy_stream` and returns `None`,
    /// meaning no splice is available.
    async fn proxy_stream_spliced(
        &self,
        stream: super::AnyStream,
    ) -> std::io::Result<(super::AnyStream, Option<VisionOptions>)> {
        Ok((self.proxy_stream(stream).await?, None))
    }
}

/// A closed set of transport layers.
///
/// Replaces `Box<dyn Transport>` storage: the transport set is small and
/// stable, so a closed enum gives static dispatch with no per-layer heap
/// allocation while keeping the same runtime, config-driven composition
/// (a handler holds an ordered stack of these and applies them in turn).
#[allow(clippy::large_enum_variant)]
pub enum TransportLayer {
    Tls(TlsClient),
    Reality(RealityClient),
    Grpc(GrpcClient),
    H2(H2Client),
    Ws(WsClient),
    Xhttp(XhttpClient),
    #[cfg(feature = "shadowsocks")]
    ShadowTls(Shadowtls),
    #[cfg(feature = "shadowsocks")]
    SimpleObfsHttp(SimpleObfsHttp),
    #[cfg(feature = "shadowsocks")]
    SimpleObfsTls(SimpleObfsTLS),
    #[cfg(feature = "shadowsocks")]
    V2rayWs(V2rayWsClient),
}

/// How long a proxy server may take to answer a handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Fails `handshake` if the server accepts the connection but never answers.
pub async fn handshake_deadline<T>(
    handshake: impl Future<Output = std::io::Result<T>>,
) -> std::io::Result<T> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake)
        .await
        .unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "proxy handshake timed out",
            ))
        })
}

impl TransportLayer {
    pub async fn wrap(
        &self,
        stream: super::AnyStream,
    ) -> std::io::Result<super::AnyStream> {
        handshake_deadline(self.handshake(stream)).await
    }

    async fn handshake(
        &self,
        stream: super::AnyStream,
    ) -> std::io::Result<super::AnyStream> {
        match self {
            Self::Tls(t) => Transport::proxy_stream(t, stream).await,
            Self::Reality(t) => Transport::proxy_stream(t, stream).await,
            Self::Grpc(t) => Transport::proxy_stream(t, stream).await,
            Self::H2(t) => Transport::proxy_stream(t, stream).await,
            Self::Ws(t) => Transport::proxy_stream(t, stream).await,
            Self::Xhttp(t) => Transport::proxy_stream(t, stream).await,
            #[cfg(feature = "shadowsocks")]
            Self::ShadowTls(t) => Transport::proxy_stream(t, stream).await,
            #[cfg(feature = "shadowsocks")]
            Self::SimpleObfsHttp(t) => Transport::proxy_stream(t, stream).await,
            #[cfg(feature = "shadowsocks")]
            Self::SimpleObfsTls(t) => Transport::proxy_stream(t, stream).await,
            #[cfg(feature = "shadowsocks")]
            Self::V2rayWs(t) => Transport::proxy_stream(t, stream).await,
        }
    }

    pub async fn wrap_spliced(
        &self,
        stream: super::AnyStream,
    ) -> std::io::Result<(super::AnyStream, Option<VisionOptions>)> {
        match self {
            Self::Tls(t) => {
                handshake_deadline(Transport::proxy_stream_spliced(t, stream)).await
            }
            Self::Reality(t) => {
                handshake_deadline(Transport::proxy_stream_spliced(t, stream)).await
            }
            other => Ok((other.wrap(stream).await?, None)),
        }
    }
}

#[cfg(test)]
mod tests {
    use http::StatusCode;
    use tokio::io::AsyncWriteExt;

    use super::*;
    use crate::common::errors::FailureReason;

    #[test]
    fn handshake_status_classifies() {
        let refused =
            http_status_error("grpc handshake failed", StatusCode::FORBIDDEN);
        assert_eq!(
            FailureReason::of(&refused),
            FailureReason::AuthenticationFailed
        );

        let bad = http_status_error("xhttp", StatusCode::BAD_GATEWAY);
        assert_eq!(FailureReason::of(&bad), FailureReason::ProtocolError);
    }

    #[tokio::test]
    async fn a_peer_not_speaking_h2_is_a_protocol_error() -> anyhow::Result<()> {
        let (client, mut server) = tokio::io::duplex(1024);
        server
            .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            .await?;
        let (_send, conn) = ::h2::client::handshake(client).await?;
        let Err(err) = conn.await else {
            anyhow::bail!("h2 accepted an HTTP/1.1 response");
        };
        assert_eq!(
            FailureReason::of(&h2_io_error(err)),
            FailureReason::ProtocolError
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_server_fails_the_handshake() -> anyhow::Result<()> {
        let tls = TransportLayer::Tls(TlsClient::new(TLSOptions {
            skip_cert_verify: true,
            sni: "example.org".to_owned(),
            alpn: vec![],
            tls_cert: None,
            tls_key: None,
            client_fingerprint: None,
            fingerprint: None,
        })?);
        let (client, _server) = tokio::io::duplex(64 * 1024);
        let result =
            tokio::time::timeout(2 * HANDSHAKE_TIMEOUT, tls.wrap(Box::new(client)))
                .await?;
        assert_eq!(
            result.err().map(|e| e.kind()),
            Some(std::io::ErrorKind::TimedOut)
        );
        Ok(())
    }
}
