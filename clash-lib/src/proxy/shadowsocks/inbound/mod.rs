use crate::common::socket_mark::SocketMark;
mod datagram;

use crate::{
    Dispatcher,
    common::auth::ThreadSafeAuthenticator,
    config::internal::listener::InboundUser,
    proxy::{
        datagram::PacketDatagram,
        inbound::{InboundHandlerTrait, Serving},
        shadowsocks::{inbound::datagram::ShadowsocksInboundIo, map_cipher},
        utils::{AllowLan, SourceFilter, TcpAcceptor, new_udp_socket},
    },
    session::{Network, Session, SocksAddr, Type},
};
use async_trait::async_trait;
use futures::future::BoxFuture;
use shadowsocks::{
    ProxySocket,
    config::{ServerConfig, ServerUser, ServerUserManager},
    context::Context,
    relay::{Address, tcprelay::proxy_stream::server::ProxyServerStream},
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

// Lenient: some clients send the header only with the first payload.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

// Shadowsocks-encrypted server stream, not a raw socket: inherits the `None`
// capability default.
impl crate::proxy::ProxyStream for ProxyServerStream<tokio::net::TcpStream> {}

#[derive(Clone)]
pub struct ShadowsocksInbound {
    addr: SocketAddr,
    password: String,
    udp: bool,
    cipher: String,
    allow_lan: AllowLan,
    dispatcher: Arc<Dispatcher>,
    #[allow(unused)]
    authenticator: ThreadSafeAuthenticator,
    fw_mark: Option<SocketMark>,
    /// Watch receiver for the user list. The manager pushes updated user lists
    /// here without restarting the listener; TCP picks them up between accepts
    /// and UDP restarts its socket gracefully.
    users_rx: tokio::sync::watch::Receiver<Vec<InboundUser>>,
}

impl Drop for ShadowsocksInbound {
    fn drop(&mut self) {
        info!("Shadowsocks inbound listener on {} stopped", self.addr);
    }
}

pub struct InboundOptions {
    pub addr: SocketAddr,
    pub password: String,
    pub udp: bool,
    pub cipher: String,
    pub allow_lan: AllowLan,
    pub dispatcher: Arc<Dispatcher>,
    pub authenticator: ThreadSafeAuthenticator,
    pub fw_mark: Option<SocketMark>,
    /// Watch receiver for the live user list. Pass the receiver half of a
    /// `tokio::sync::watch::channel(initial_users)` created by the caller.
    pub users_rx: tokio::sync::watch::Receiver<Vec<InboundUser>>,
}

impl ShadowsocksInbound {
    pub fn new(opts: InboundOptions) -> Self {
        Self {
            addr: opts.addr,
            password: opts.password,
            udp: opts.udp,
            cipher: opts.cipher,
            allow_lan: opts.allow_lan,
            dispatcher: opts.dispatcher,
            authenticator: opts.authenticator,
            fw_mark: opts.fw_mark,
            users_rx: opts.users_rx,
        }
    }

    fn build_server_config(&self) -> std::io::Result<ServerConfig> {
        ServerConfig::new(self.addr, &self.password, map_cipher(&self.cipher)?)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))
    }
}

/// Build a `ServerUserManager` from a slice of `InboundUser` entries.
/// Returns `None` when the slice is empty (single-user mode).
fn build_user_manager(
    users: &[InboundUser],
    addr: SocketAddr,
) -> Option<Arc<ServerUserManager>> {
    if users.is_empty() {
        return None;
    }
    let mut mgr = ServerUserManager::new();
    let mut loaded = 0usize;
    for u in users {
        match ServerUser::with_encoded_key(&u.name, &u.password) {
            Ok(user) => {
                mgr.add_user(user);
                loaded += 1;
            }
            Err(e) => warn!("Skipping invalid SS user '{}': {}", u.name, e),
        }
    }
    info!(
        "shadowsocks inbound {addr}: loaded {loaded}/{} users",
        users.len()
    );
    Some(Arc::new(mgr))
}

#[async_trait]
impl InboundHandlerTrait for ShadowsocksInbound {
    fn handle_tcp(&self) -> bool {
        true
    }

    fn handle_udp(&self) -> bool {
        self.udp
    }

    async fn listen_tcp(&self) -> std::io::Result<Serving<'_>> {
        let context = Context::new_shared(shadowsocks::config::ServerType::Server);
        let config = self.build_server_config()?;
        let method = map_cipher(&self.cipher)?;
        let server_key_bytes: Arc<Vec<u8>> = Arc::new(config.key().to_vec());

        let acceptor =
            TcpAcceptor::bind(self.addr, self.allow_lan.clone(), "shadowsocks")?;

        let mut users_rx = self.users_rx.clone();
        let mut user_manager =
            build_user_manager(&users_rx.borrow_and_update(), self.addr);

        Ok(Box::pin(async move {
            let stopped = CancellationToken::new();
            let _stop = stopped.clone().drop_guard();
            loop {
                tokio::select! {
                    (stream, src_addr) = acceptor.accept() => {
                        // Spawn immediately so the accept loop is never blocked by
                        // per-connection I/O (handshake). A stalling client
                        // only affects its own task.
                        let dispatcher = Arc::downgrade(&self.dispatcher);
                        let stopped = stopped.clone();
                        let context = context.clone();
                        let key_bytes = Arc::clone(&server_key_bytes);
                        let mgr = user_manager.clone();
                        let fw_mark = self.fw_mark;

                        tokio::spawn(async move {
                            let mut socket =
                                ProxyServerStream::from_stream_with_user_manager(
                                    context,
                                    stream,
                                    method,
                                    &key_bytes,
                                    mgr.clone(),
                                );

                            let target = tokio::select! {
                                biased;
                                () = stopped.cancelled() => return,
                                res = tokio::time::timeout(
                                    HANDSHAKE_TIMEOUT,
                                    socket.handshake(),
                                ) => match res {
                                    Ok(Ok(target)) => target,
                                    Ok(Err(e)) => {
                                        warn!(
                                            "Shadowsocks handshake from \
                                             {src_addr} failed: {e}"
                                        );
                                        return;
                                    }
                                    Err(_) => {
                                        debug!(
                                            "Shadowsocks handshake from \
                                             {src_addr} timed out"
                                        );
                                        return;
                                    }
                                },
                            };

                            let Some(dispatcher) = dispatcher.upgrade() else {
                                return;
                            };

                            // Resolve the authenticated user name from the key
                            // exposed by the handshake — no manual peek needed.
                            let inbound_user = socket.user_key().and_then(|key| {
                                mgr.as_ref()?.users_iter()
                                    .find(|u| u.key() == key)
                                    .map(|u| u.name().to_owned())
                            });

                            debug!("Shadowsocks TCP connection target: {:?}", target);

                            let sess = Session {
                                network: Network::Tcp,
                                typ: Type::Shadowsocks,
                                source: src_addr,
                                so_mark: fw_mark,
                                destination: match target {
                                    Address::SocketAddress(addr) => SocksAddr::Ip(addr),
                                    Address::DomainNameAddress(domain, port) => {
                                        SocksAddr::Domain(domain, port)
                                    }
                                },
                                inbound_user,
                                ..Default::default()
                            };

                            dispatcher.dispatch_stream(sess, Box::new(socket)).await;
                        });
                    }

                    Ok(()) = users_rx.changed() => {
                        let users = users_rx.borrow_and_update().clone();
                        info!(
                            "shadowsocks inbound {}: TCP user list updated ({} users)",
                            self.addr,
                            users.len()
                        );
                        user_manager = build_user_manager(&users, self.addr);
                    }
                }
            }
        }))
    }

    async fn listen_udp(&self) -> std::io::Result<Serving<'_>> {
        let mut users_rx = self.users_rx.clone();
        let users = users_rx.borrow_and_update().clone();
        let session = self.bind_udp(users).await?;
        Ok(Box::pin(supervise_udp(
            users_rx,
            self.addr,
            session,
            |users| self.bind_udp(users),
        )))
    }
}

impl ShadowsocksInbound {
    /// Binds the UDP socket for `users`. The returned session owns it.
    async fn bind_udp(
        &self,
        users: Vec<InboundUser>,
    ) -> std::io::Result<BoxFuture<'static, ()>> {
        let context = Context::new_shared(shadowsocks::config::ServerType::Server);
        let mut config = self.build_server_config()?;
        if let Some(mgr) = build_user_manager(&users, self.addr) {
            config.set_user_manager(
                Arc::try_unwrap(mgr).unwrap_or_else(|arc| (*arc).clone()),
            );
        }

        let socket =
            new_udp_socket(Some(self.addr), None, self.fw_mark, None).await?;
        info!(
            "Shadowsocks UDP listening at: {}",
            socket.local_addr().unwrap_or(self.addr)
        );

        let proxy_socket: ProxySocket<shadowsocks::net::UdpSocket> =
            ProxySocket::from_socket(
                shadowsocks::relay::udprelay::proxy_socket::UdpSocketType::Server,
                context,
                &config,
                socket.into(),
            );
        let wrapped_socket =
            Box::new(PacketDatagram::new(ShadowsocksInboundIo::new(
                proxy_socket,
                SourceFilter::new(self.allow_lan.clone()),
            )));
        let sess = Session {
            network: Network::Udp,
            typ: Type::Shadowsocks,
            source: self.addr,
            so_mark: self.fw_mark,
            iface: None,
            ..Default::default()
        };
        Ok(Box::pin(self.dispatcher.datagram_session(
            sess,
            wrapped_socket,
            None,
        )))
    }
}

/// Delay before rebinding a UDP listener whose session ended on its own.
const UDP_RESTART_DELAY: std::time::Duration = std::time::Duration::from_secs(1);

/// Keeps one UDP session running: restarts it with the new users when the
/// list changes, and rebinds when it ends on its own (a socket error), since
/// every client shares it. Dropping this ends the session.
async fn supervise_udp<F, Fut>(
    mut users_rx: tokio::sync::watch::Receiver<Vec<InboundUser>>,
    addr: SocketAddr,
    mut session: BoxFuture<'static, ()>,
    mut bind: F,
) -> std::io::Result<()>
where
    F: FnMut(Vec<InboundUser>) -> Fut,
    Fut: Future<Output = std::io::Result<BoxFuture<'static, ()>>>,
{
    loop {
        tokio::select! {
            changed = users_rx.changed() => {
                if changed.is_err() {
                    // Sender dropped: the listener is shutting down.
                    return Ok(());
                }
                info!(
                    "shadowsocks inbound {addr}: user list changed, restarting UDP \
                     socket"
                );
            }
            () = &mut session => {
                warn!("shadowsocks inbound {addr}: UDP session ended, rebinding");
                if !restart_delay(&users_rx).await {
                    return Ok(());
                }
            }
        }
        // Closes its socket, to bind the address again.
        drop(session);
        session = loop {
            let users = users_rx.borrow_and_update().clone();
            match bind(users).await {
                Ok(session) => break session,
                Err(e) => {
                    warn!("shadowsocks inbound {addr}: UDP rebind failed: {e}");
                    if !restart_delay(&users_rx).await {
                        return Ok(());
                    }
                }
            }
        };
    }
}

/// Waits out the rebind delay. False once the user-list sender is dropped,
/// i.e. the listener is shutting down.
async fn restart_delay(
    users_rx: &tokio::sync::watch::Receiver<Vec<InboundUser>>,
) -> bool {
    // A clone, so changes seen here are still picked up by the rebind.
    let mut rx = users_rx.clone();
    let closed = async { while rx.changed().await.is_ok() {} };
    tokio::select! {
        () = tokio::time::sleep(UDP_RESTART_DELAY) => true,
        () = closed => false,
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;

    use super::*;

    // A valid 32-byte base64 key (same value used in the test server config).
    const VALID_KEY: &str = "3SYJ/f8nmVuzKvKglykRQDSgg10e/ADilkdRWrrY9HU=";

    fn addr() -> std::net::SocketAddr {
        "127.0.0.1:8080".parse().unwrap()
    }

    #[test]
    fn test_build_user_manager_empty_returns_none() {
        assert!(
            build_user_manager(&[], addr()).is_none(),
            "empty user list should yield single-user mode (None)"
        );
    }

    #[test]
    fn test_build_user_manager_valid_user_returns_some() {
        let users = vec![InboundUser {
            name: "user1".to_string(),
            password: VALID_KEY.to_string(),
        }];
        assert!(
            build_user_manager(&users, addr()).is_some(),
            "valid user should produce a ServerUserManager"
        );
    }

    #[test]
    fn test_build_user_manager_invalid_password_does_not_panic() {
        // Invalid base64 — should be skipped with a warning, not panic.
        let users = vec![InboundUser {
            name: "bad".to_string(),
            password: "not-valid-base64!!!".to_string(),
        }];
        // Returns Some because the users slice is non-empty, even though
        // the single entry failed to load.
        let _mgr = build_user_manager(&users, addr());
    }

    #[test]
    fn test_build_user_manager_mixes_valid_and_invalid() {
        let users = vec![
            InboundUser {
                name: "good".to_string(),
                password: VALID_KEY.to_string(),
            },
            InboundUser {
                name: "bad".to_string(),
                password: "!!!".to_string(),
            },
        ];
        // Invalid entry is skipped; valid entry is loaded — must not panic.
        assert!(build_user_manager(&users, addr()).is_some());
    }

    /// A session that runs until its sender is used, and tells when it is gone.
    fn session() -> (
        tokio::sync::oneshot::Sender<()>,
        Arc<()>,
        BoxFuture<'static, ()>,
    ) {
        let (end, ended) = tokio::sync::oneshot::channel();
        let alive = Arc::new(());
        let held = alive.clone();
        let session = Box::pin(async move {
            let _held = held;
            let _ = ended.await;
        });
        (end, alive, session)
    }

    /// A shared UDP listener whose session ends (e.g. on a dead socket) must
    /// rebind rather than stay down.
    #[tokio::test(start_paused = true)]
    async fn udp_session_end_rebinds() -> anyhow::Result<()> {
        let (users_tx, users_rx) = tokio::sync::watch::channel(Vec::new());
        let (binds_tx, mut binds_rx) = tokio::sync::mpsc::unbounded_channel();
        let (end, _, first) = session();
        let mut binds = 0;
        let task = tokio::spawn(supervise_udp(users_rx, addr(), first, move |_| {
            binds += 1;
            let bound = if binds == 1 {
                // The first rebind fails, to exercise the retry.
                Err(std::io::Error::other("bind failed"))
            } else {
                let (end, alive, session) = session();
                let _ = binds_tx.send((end, alive));
                Ok(session)
            };
            async move { bound }
        }));

        // Session ends on its own: the supervisor rebinds.
        let _ = end.send(());
        let (_end, alive) = binds_rx.recv().await.context("no rebind")?;
        assert_eq!(Arc::strong_count(&alive), 2);

        // A user list change ends the running session and starts another.
        users_tx.send(Vec::new())?;
        let (_end, next) = binds_rx.recv().await.context("no restart")?;
        assert_eq!(Arc::strong_count(&alive), 1);

        // Stopping the listener ends the session too.
        task.abort();
        assert!(task.await.is_err_and(|e| e.is_cancelled()));
        assert_eq!(Arc::strong_count(&next), 1);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn udp_rebind_retries_stop_on_shutdown() -> anyhow::Result<()> {
        let (users_tx, users_rx) = tokio::sync::watch::channel(Vec::new());
        let (end, _, first) = session();
        let task = tokio::spawn(supervise_udp(users_rx, addr(), first, |_| async {
            Err(std::io::Error::other("bind failed"))
        }));

        // The session ends and every rebind then fails.
        let _ = end.send(());
        tokio::time::sleep(UDP_RESTART_DELAY * 5).await;
        assert!(!task.is_finished());

        drop(users_tx);
        // Must not wait out the rebind delay.
        tokio::time::timeout(UDP_RESTART_DELAY / 10, task).await???;
        Ok(())
    }
}
