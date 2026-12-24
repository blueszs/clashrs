use crate::common::socket_mark::SocketMark;
mod datagram;
mod stream;

use crate::{
    Dispatcher,
    common::auth::ThreadSafeAuthenticator,
    proxy::{
        inbound::{InboundHandlerTrait, Serving},
        utils::{AllowLan, TcpAcceptor},
    },
    session::{Network, Session, Type},
};

use async_trait::async_trait;
use std::{net::SocketAddr, sync::Arc};
pub use stream::handle_tcp;
use tokio_util::sync::CancellationToken;
use tracing::info;

use crate::common::errors::ProxyError;
pub use datagram::{decode_datagram, encode_datagram};

pub struct SocksInbound {
    addr: SocketAddr,
    allow_lan: AllowLan,
    dispatcher: Arc<Dispatcher>,
    authenticator: ThreadSafeAuthenticator,
    fw_mark: Option<SocketMark>,
}

impl Drop for SocksInbound {
    fn drop(&mut self) {
        info!("SOCKS5 inbound listener on {} stopped", self.addr);
    }
}

impl SocksInbound {
    pub fn new(
        addr: SocketAddr,
        allow_lan: AllowLan,
        dispatcher: Arc<Dispatcher>,
        authenticator: ThreadSafeAuthenticator,
        fw_mark: Option<SocketMark>,
    ) -> Self {
        Self {
            addr,
            allow_lan,
            dispatcher,
            authenticator,
            fw_mark,
        }
    }
}

#[async_trait]
impl InboundHandlerTrait for SocksInbound {
    fn handle_tcp(&self) -> bool {
        true
    }

    fn handle_udp(&self) -> bool {
        false
    }

    async fn listen_tcp(&self) -> std::io::Result<Serving<'_>> {
        let acceptor =
            TcpAcceptor::bind(self.addr, self.allow_lan.clone(), "socks")?;

        Ok(Box::pin(async move {
            let stopped = CancellationToken::new();
            let _stop = stopped.clone().drop_guard();
            loop {
                let (socket, src_addr) = acceptor.accept().await;

                let mut sess = Session {
                    network: Network::Tcp,
                    typ: Type::Socks5,
                    source: src_addr,
                    so_mark: self.fw_mark,

                    ..Default::default()
                };

                let dispatcher = self.dispatcher.clone();
                let authenticator = self.authenticator.clone();
                let stopped = stopped.clone();

                tokio::spawn(async move {
                    handle_tcp(&mut sess, socket, dispatcher, authenticator, stopped)
                        .await
                });
            }
        }))
    }

    async fn listen_udp(&self) -> std::io::Result<Serving<'_>> {
        Err(ProxyError::Unsupported("UDP".into()).into())
    }
}
