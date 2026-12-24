use std::net::SocketAddr;

use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    common::errors::{ProxyError, new_io_error},
    proxy::AnyStream,
    session::SocksAddr,
};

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
        return Err(new_io_error("unsupported SOCKS version"));
    }

    let method = buf[1];
    if method == auth_methods::USER_PASS {
        let username = username
            .as_ref()
            .ok_or_else(|| new_io_error("missing username"))?;
        let password = password
            .as_ref()
            .ok_or_else(|| new_io_error("missing password"))?;

        let mut buf = BytesMut::with_capacity(MAX_AUTH_LEN);
        buf.put_u8(1);
        buf.put_u8(username.len() as u8);
        buf.put_slice(username.as_bytes());
        buf.put_u8(password.len() as u8);
        buf.put_slice(password.as_bytes());
        s.write_all(&buf).await?;
        s.flush().await?;

        s.read_exact(&mut buf[..2]).await?;

        if buf[1] != response_code::SUCCEEDED {
            return Err(ProxyError::AuthenticationFailed("SOCKS5".into()).into());
        }
    } else if method != auth_methods::NO_AUTH {
        return Err(new_io_error("unsupported SOCKS5 authentication method"));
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
        return Err(new_io_error("unsupported SOCKS version"));
    }

    if buf[1] != response_code::SUCCEEDED {
        return Err(new_io_error(
            format!(
                "SOCKS5 request failed with {}",
                if buf[1] < ERROR_CODE_LOOKUP.len() as u8 {
                    ERROR_CODE_LOOKUP[buf[1] as usize]
                } else {
                    "unknown error"
                }
            )
            .as_str(),
        ));
    }

    SocksAddr::read_from(s).await
}

#[cfg(test)]
mod tests {
    use tokio::io::BufWriter;

    use super::*;
    use crate::common::errors::FailureReason;

    #[tokio::test]
    async fn rejected_credentials_are_an_authentication_failure()
    -> std::io::Result<()> {
        let (client, mut server) = tokio::io::duplex(1024);
        server
            .write_all(&[
                SOCKS5_VERSION,
                auth_methods::USER_PASS,
                1,
                response_code::FAILURE,
            ])
            .await?;
        let mut client: AnyStream = Box::new(client);
        let result = client_handshake(
            &mut client,
            &SocksAddr::any_ipv4(),
            socks_command::CONNECT,
            Some("user".into()),
            Some("wrong".into()),
        )
        .await;
        assert_eq!(
            result.err().map(|err| FailureReason::of(&err)),
            Some(FailureReason::AuthenticationFailed)
        );
        Ok(())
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
