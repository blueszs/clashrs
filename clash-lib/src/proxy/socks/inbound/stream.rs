use crate::{
    Dispatcher,
    common::{auth::ThreadSafeAuthenticator, errors::ProxyError},
    proxy::{
        datagram::PacketDatagram,
        socks::{
            SOCKS5_VERSION,
            inbound::datagram::Socks5InboundIo,
            socks5::{auth_methods, response_code, socks_command},
        },
        utils::new_udp_socket,
    },
    session::{ConnectStageName, Network, Session, SocksAddr, Type},
};

use bytes::{BufMut, BytesMut};

use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_util::sync::CancellationToken;
use tracing::{instrument, trace, warn};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

fn protocol_error(msg: &str) -> io::Error {
    ProxyError::Protocol(msg.to_owned()).into()
}

fn auth_error(msg: &str) -> io::Error {
    ProxyError::AuthenticationFailed(msg.to_owned()).into()
}

async fn handshake(
    s: &mut TcpStream,
    buf: &mut BytesMut,
    authenticator: &ThreadSafeAuthenticator,
) -> io::Result<(u8, SocksAddr)> {
    {
        buf.resize(2, 0);
        s.read_exact(&mut buf[..]).await?;

        if buf[0] != SOCKS5_VERSION {
            return Err(protocol_error("unsupported SOCKS version"));
        }

        let n_methods = buf[1] as usize;
        if n_methods == 0 {
            return Err(protocol_error("malformed SOCKS data"));
        }

        buf.resize(n_methods, 0);
        s.read_exact(&mut buf[..]).await?;

        let mut response = [SOCKS5_VERSION, auth_methods::NO_METHODS];
        let methods = &buf[..];

        if authenticator.enabled() {
            if !methods.contains(&auth_methods::USER_PASS) {
                s.write_all(&response).await?;
                s.shutdown().await?;
                return Err(auth_error("auth required"));
            }

            response[1] = auth_methods::USER_PASS;
            s.write_all(&response).await?;

            // +----+------+----------+------+----------+
            // |VER | ULEN |  UNAME   | PLEN |  PASSWD  |
            // +----+------+----------+------+----------+
            // | 1  |  1   | 1 to 255 |  1   | 1 to 255 |
            // +----+------+----------+------+----------+
            buf.resize(2, 0);
            s.read_exact(&mut buf[..]).await?;
            let ulen = buf[1] as usize;
            buf.resize(ulen, 0);
            s.read_exact(&mut buf[..]).await?;
            let user = match str::from_utf8(buf) {
                Ok(u) => u.to_owned(),
                Err(_) => {
                    response = [0x1, response_code::FAILURE];
                    s.write_all(&response).await?;
                    s.shutdown().await?;
                    return Err(auth_error("invalid UTF-8 in SOCKS5 username"));
                }
            };

            s.read_exact(&mut buf[..1]).await?;
            let plen = buf[0] as usize;
            buf.resize(plen, 0);
            s.read_exact(&mut buf[..]).await?;
            let pass = match str::from_utf8(buf) {
                Ok(p) => p,
                Err(_) => {
                    response = [0x1, response_code::FAILURE];
                    s.write_all(&response).await?;
                    s.shutdown().await?;
                    return Err(auth_error("invalid UTF-8 in SOCKS5 password"));
                }
            };

            match authenticator.authenticate(&user, pass) {
                // +----+--------+
                // |VER | STATUS |
                // +----+--------+
                // | 1  |   1    |
                // +----+--------+
                true => {
                    response = [0x1, response_code::SUCCEEDED];
                    s.write_all(&response).await?;
                }
                false => {
                    response = [0x1, response_code::FAILURE];
                    s.write_all(&response).await?;
                    s.shutdown().await?;
                    return Err(auth_error("auth failure"));
                }
            }
        } else if methods.contains(&auth_methods::NO_AUTH) {
            response[1] = auth_methods::NO_AUTH;
            s.write_all(&response).await?;
        } else {
            s.write_all(&response).await?;
            s.shutdown().await?;
            return Err(auth_error("auth failure"));
        }
    }

    buf.resize(3, 0);
    s.read_exact(&mut buf[..]).await?;
    if buf[0] != SOCKS5_VERSION {
        return Err(protocol_error("unsupported SOCKS version"));
    }

    let dst = SocksAddr::read_from(s).await?;
    Ok((buf[1], dst))
}

/// Records the connection as failed if it ends with an error. `stopped` is
/// cancelled with the listener and ends UDP associations.
#[instrument(skip(sess, s, dispatcher, authenticator, stopped))]
pub async fn handle_tcp(
    sess: &mut Session,
    s: TcpStream,
    dispatcher: Arc<Dispatcher>,
    authenticator: ThreadSafeAuthenticator,
    stopped: CancellationToken,
) -> io::Result<()> {
    let stats = dispatcher.statistics_manager();
    let result = serve(sess, s, dispatcher, authenticator, stopped).await;
    if let Err(err) = &result {
        stats.record_failed_connection(sess, err);
    }
    result
}

async fn serve(
    sess: &mut Session,
    mut s: TcpStream,
    dispatcher: Arc<Dispatcher>,
    authenticator: ThreadSafeAuthenticator,
    stopped: CancellationToken,
) -> io::Result<()> {
    let mut buf = BytesMut::new();
    let accepted = std::time::Instant::now();
    sess.connect_diagnostics
        .record_success(ConnectStageName::InboundAccepted, accepted);
    let handshake = async {
        tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            handshake(&mut s, &mut buf, &authenticator),
        )
        .await
        .map_err(|_| io::Error::from(ProxyError::Timeout("SOCKS5 handshake")))?
    };
    let (cmd, dst) = sess
        .connect_diagnostics
        .timed(ConnectStageName::InboundHandshake, handshake)
        .await?;

    match cmd {
        socks_command::CONNECT => {
            trace!("Got a CONNECT request from {}", s.peer_addr()?);

            buf.clear();
            buf.put_u8(SOCKS5_VERSION);
            buf.put_u8(response_code::SUCCEEDED);
            buf.put_u8(0x0);
            let bnd = SocksAddr::from(s.local_addr()?);
            bnd.write_buf(&mut buf);
            s.write_all(&buf[..]).await?;
            sess.destination = dst;

            dispatcher
                .dispatch_stream(sess.to_owned(), Box::new(s))
                .await;

            Ok(())
        }
        socks_command::UDP_ASSOCIATE => {
            let udp_addr = SocketAddr::new(s.local_addr()?.ip(), 0);
            let udp_inbound =
                new_udp_socket(Some(udp_addr), None, None, None).await?;

            trace!(
                "Got a UDP_ASSOCIATE request from {}, UDP assigned at {}",
                s.peer_addr()?,
                udp_inbound.local_addr()?
            );

            buf.clear();
            buf.put_u8(SOCKS5_VERSION);
            buf.put_u8(response_code::SUCCEEDED);
            buf.put_u8(0x0);
            let bnd = SocksAddr::from(udp_inbound.local_addr()?);
            bnd.write_buf(&mut buf);

            let (close_handle, close_listener) = tokio::sync::oneshot::channel();

            let so_mark = sess.so_mark;
            let iface = sess.iface.clone();
            let sess = Session {
                network: Network::Udp,
                typ: Type::Socks5,
                so_mark,
                iface,
                ..Default::default()
            };

            let udp = PacketDatagram::new(Socks5InboundIo::new(
                udp_inbound,
                s.peer_addr()?.ip(),
            ));

            let dispatcher_cloned = dispatcher.clone();

            tokio::spawn(async move {
                let handle = dispatcher_cloned
                    .dispatch_datagram(sess, Box::new(udp))
                    .await;
                close_listener.await.ok();
                handle.send(0).ok();
            });

            s.write_all(&buf[..]).await?;

            buf.resize(1, 0);
            tokio::select! {
                result = s.read(&mut buf[..]) => match result {
                    Ok(_) => {
                        trace!("UDP association finished, closing");
                    }
                    Err(e) => {
                        warn!("SOCKS client closed connection: {}", e);
                    }
                },
                // Its packets may go to new destinations, so it must not
                // outlive the config.
                () = stopped.cancelled() => {
                    trace!("listener stopped, closing UDP association");
                }
            }

            let _ = close_handle.send(1);

            Ok(())
        }
        _ => {
            buf.clear();
            buf.put_u8(SOCKS5_VERSION);
            buf.put_u8(response_code::COMMAND_NOT_SUPPORTED);
            buf.put_u8(0x0);
            SocksAddr::any_ipv4().write_buf(&mut buf);
            s.write_all(&buf).await?;
            Err(protocol_error("unsupported SOCKS command"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{
        auth::{PlainAuthenticator, User},
        errors::FailureReason,
    };

    #[tokio::test]
    async fn no_acceptable_method_is_reported_as_such() -> anyhow::Result<()> {
        let user = || User::new("u".to_owned(), "p".to_owned());
        for (users, offered) in [
            (vec![user()], auth_methods::NO_AUTH),
            (vec![], auth_methods::USER_PASS),
        ] {
            let listener =
                tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                    .await?;
            let mut client = TcpStream::connect(listener.local_addr()?).await?;
            let (mut server, _) = listener.accept().await?;
            client.write_all(&[SOCKS5_VERSION, 1, offered]).await?;

            let auth: ThreadSafeAuthenticator =
                Arc::new(PlainAuthenticator::new(users));
            let result = handshake(&mut server, &mut BytesMut::new(), &auth).await;
            let err = result
                .err()
                .ok_or_else(|| anyhow::anyhow!("handshake passed"))?;
            assert_eq!(FailureReason::of(&err), FailureReason::AuthenticationFailed);
            let mut reply = [0; 2];
            client.read_exact(&mut reply).await?;
            assert_eq!(reply, [SOCKS5_VERSION, auth_methods::NO_METHODS]);
        }
        Ok(())
    }
}
