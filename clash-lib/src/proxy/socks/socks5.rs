use std::{fmt, io, net::SocketAddr};

use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{common::errors::ProxyError, proxy::AnyStream, session::SocksAddr};

pub const SOCKS5_VERSION: u8 = 0x05;

const MAX_ADDR_LEN: usize = 1 + 1 + 255 + 2;
const MAX_AUTH_LEN: usize = 255;

pub(crate) mod auth_methods {
    pub const NO_AUTH: u8 = 0x00;
    pub const USER_PASS: u8 = 0x02;
    pub const NO_METHODS: u8 = 0xff;
}

pub(crate) mod socks_command {
    pub const CONNECT: u8 = 0x01;
    // pub const BIND: u8 = 0x02;
    pub const UDP_ASSOCIATE: u8 = 0x3;
}

pub(crate) mod response_code {
    pub const SUCCEEDED: u8 = 0x00;
    pub const FAILURE: u8 = 0x01;
    // pub const RULE_FAILURE: u8 = 0x02;
    // pub const NETWORK_UNREACHABLE: u8 = 0x03;
    // pub const HOST_UNREACHABLE: u8 = 0x04;
    // pub const CONNECTION_REFUSED: u8 = 0x05;
    // pub const TTL_EXPIRED: u8 = 0x06;
    pub const COMMAND_NOT_SUPPORTED: u8 = 0x07;
    // pub const ADDR_TYPE_NOT_SUPPORTED: u8 = 0x08;
}

const ERROR_CODE_LOOKUP: &[&str] = &[
    "succeeded",
    "general SOCKS server failure",
    "connection not allowed by ruleset",
    "network unreachable",
    "host unreachable",
    "connection refused",
    "TTL expired",
    "command not supported",
    "address type not supported",
];

/// A failure reply from a SOCKS5 server. Its code sets the error kind.
#[derive(Debug)]
pub(crate) struct ReplyError(pub u8);

impl fmt::Display for ReplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = ERROR_CODE_LOOKUP
            .get(usize::from(self.0))
            .copied()
            .unwrap_or("unknown error");
        write!(f, "SOCKS5 request failed with {reason}")
    }
}

impl std::error::Error for ReplyError {}

impl From<ReplyError> for io::Error {
    fn from(err: ReplyError) -> Self {
        let kind = match err.0 {
            0x03 => io::ErrorKind::NetworkUnreachable,
            0x04 => io::ErrorKind::HostUnreachable,
            0x05 => io::ErrorKind::ConnectionRefused,
            0x06 => io::ErrorKind::TimedOut,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, err)
    }
}

fn unsupported_version() -> io::Error {
    ProxyError::Protocol("unsupported SOCKS version".into()).into()
}

pub(crate) async fn client_handshake(
    s: &mut AnyStream,
    addr: &SocksAddr,
    command: u8,
    username: Option<String>,
    password: Option<String>,
) -> std::io::Result<SocksAddr> {
    let mut buf = BytesMut::with_capacity(MAX_AUTH_LEN);
    buf.put_u8(SOCKS5_VERSION);

    if username.is_some() && password.is_some() {
        buf.put_u8(1);
        buf.put_u8(auth_methods::USER_PASS);
    } else {
        buf.put_u8(1);
        buf.put_u8(auth_methods::NO_AUTH);
    }
    s.write_all(&buf).await?;
    s.flush().await?;

    s.read_exact(&mut buf[..2]).await?;
    if buf[0] != SOCKS5_VERSION {
        return Err(unsupported_version());
    }

    let method = buf[1];
    if method == auth_methods::USER_PASS {
        let username = username.as_ref().ok_or_else(|| {
            ProxyError::AuthenticationFailed("missing username".into())
        })?;
        let password = password.as_ref().ok_or_else(|| {
            ProxyError::AuthenticationFailed("missing password".into())
        })?;

        let mut buf = BytesMut::with_capacity(MAX_AUTH_LEN);
        buf.put_u8(1);
        for field in [username, password] {
            let len = u8::try_from(field.len()).map_err(|_| {
                ProxyError::InvalidConfig(
                    "SOCKS5 username or password exceeds 255 bytes".into(),
                )
            })?;
            buf.put_u8(len);
            buf.put_slice(field.as_bytes());
        }
        s.write_all(&buf).await?;
        s.flush().await?;

        s.read_exact(&mut buf[..2]).await?;

        if buf[1] != response_code::SUCCEEDED {
            return Err(ProxyError::AuthenticationFailed(
                "SOCKS5 server rejected the credentials".into(),
            )
            .into());
        }
    } else if method == auth_methods::NO_METHODS {
        return Err(ProxyError::AuthenticationFailed(
            "no SOCKS5 authentication method accepted".into(),
        )
        .into());
    } else if method != auth_methods::NO_AUTH {
        return Err(ProxyError::Protocol(
            "unsupported SOCKS5 authentication method".into(),
        )
        .into());
    }

    let mut buf = BytesMut::with_capacity(MAX_ADDR_LEN);
    buf.put_u8(SOCKS5_VERSION);
    buf.put_u8(command);
    buf.put_u8(0x00);
    if command == socks_command::UDP_ASSOCIATE {
        let addr = match addr.clone() {
            SocksAddr::Domain(..) => SocksAddr::any_ipv6(),
            SocksAddr::Ip(SocketAddr::V4(_)) => SocksAddr::any_ipv4(),
            SocksAddr::Ip(SocketAddr::V6(_)) => SocksAddr::any_ipv6(),
        };
        addr.write_buf(&mut buf);
    } else {
        addr.write_buf(&mut buf);
    }
    s.write_all(&buf).await?;
    s.flush().await?;

    buf.resize(3, 0);
    s.read_exact(&mut buf).await?;

    if buf[0] != SOCKS5_VERSION {
        return Err(unsupported_version());
    }

    if buf[1] != response_code::SUCCEEDED {
        return Err(ReplyError(buf[1]).into());
    }

    SocksAddr::read_from(s).await
}

#[cfg(test)]
mod tests {
    use tokio::io::BufWriter;

    use super::*;
    use crate::common::errors::FailureReason;

    /// Runs the client handshake against a server that answers `reply`.
    async fn handshake_against(
        reply: &'static [u8],
        user: Option<&str>,
    ) -> anyhow::Result<io::Error> {
        let (client, mut server) = tokio::io::duplex(1024);
        let server = tokio::spawn(async move {
            let mut buf = [0; 64];
            let _ = server.read(&mut buf).await;
            // Returned so the pipe stays open until the client is done.
            server.write_all(reply).await.map(|()| server)
        });
        let mut client: AnyStream = Box::new(client);
        let addr = SocksAddr::Domain("example.com".to_owned(), 443);
        let user = user.map(str::to_owned);
        let result = client_handshake(
            &mut client,
            &addr,
            socks_command::CONNECT,
            user.clone(),
            user,
        )
        .await;
        server.await??;
        result
            .err()
            .ok_or_else(|| anyhow::anyhow!("handshake succeeded"))
    }

    #[tokio::test]
    async fn rejected_credentials_are_an_auth_failure() -> anyhow::Result<()> {
        for (reply, user) in [
            (&[SOCKS5_VERSION, auth_methods::NO_METHODS][..], None),
            (&[SOCKS5_VERSION, auth_methods::USER_PASS][..], None),
            (
                &[SOCKS5_VERSION, auth_methods::USER_PASS, 1, 1][..],
                Some("user"),
            ),
        ] {
            let err = handshake_against(reply, user).await?;
            assert_eq!(
                FailureReason::of(&err),
                FailureReason::AuthenticationFailed,
                "{err}"
            );
        }
        Ok(())
    }

    #[test]
    fn reply_codes_set_the_reason() {
        let cases = [
            (0x03, FailureReason::NetworkUnreachable),
            (0x04, FailureReason::NetworkUnreachable),
            (0x05, FailureReason::ConnectionRefused),
            (0x06, FailureReason::Timeout),
            (0x01, FailureReason::Other),
        ];
        for (code, reason) in cases {
            let err = io::Error::from(ReplyError(code));
            assert_eq!(FailureReason::of(&err), reason, "{err}");
        }
        assert_eq!(
            ReplyError(0x05).to_string(),
            "SOCKS5 request failed with connection refused"
        );
    }

    #[tokio::test]
    async fn client_handshake_flushes_every_message() -> anyhow::Result<()> {
        let (client, mut server) = tokio::io::duplex(1024);
        let mut client: AnyStream = Box::new(BufWriter::new(client));
        let serve = async {
            let mut hello = [0; 3];
            server.read_exact(&mut hello).await?;
            server
                .write_all(&[SOCKS5_VERSION, auth_methods::USER_PASS])
                .await?;
            let mut auth = [0; 5];
            server.read_exact(&mut auth).await?;
            server.write_all(&[1, response_code::SUCCEEDED]).await?;
            let mut request = [0; 10];
            server.read_exact(&mut request).await?;
            server
                .write_all(&[SOCKS5_VERSION, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await?;
            anyhow::Ok(auth)
        };
        let destination = SocksAddr::any_ipv4();
        let connect = async {
            let bound = client_handshake(
                &mut client,
                &destination,
                socks_command::CONNECT,
                Some("u".to_owned()),
                Some("p".to_owned()),
            );
            anyhow::Ok(bound.await?)
        };
        let (auth, _) =
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::try_join!(serve, connect)
            })
            .await??;
        assert_eq!(&auth, b"\x01\x01u\x01p");
        Ok(())
    }
}
