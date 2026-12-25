use crate::common::socket_mark::SocketMark;
mod auth;
mod connector;
mod proxy;

use crate::{
    Dispatcher,
    common::{auth::ThreadSafeAuthenticator, errors::ProxyError},
    proxy::{
        inbound::{InboundHandlerTrait, Serving},
        utils::{AllowLan, TcpAcceptor},
    },
};
use async_trait::async_trait;
use hyper_util::rt::TokioIo;
pub use proxy::handle as handle_http;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};

/// How long a new connection may stay silent before its first request.
const FIRST_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct HttpInbound {
    addr: SocketAddr,
    allow_lan: AllowLan,
    dispatcher: Arc<Dispatcher>,
    authenticator: ThreadSafeAuthenticator,
    fw_mark: Option<SocketMark>,
}

impl Drop for HttpInbound {
    fn drop(&mut self) {
        info!("HTTP inbound listener on {} stopped", self.addr);
    }
}

impl HttpInbound {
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
impl InboundHandlerTrait for HttpInbound {
    fn handle_tcp(&self) -> bool {
        true
    }

    fn handle_udp(&self) -> bool {
        false
    }

    async fn listen_tcp(&self) -> std::io::Result<Serving<'_>> {
        let acceptor = TcpAcceptor::bind(self.addr, self.allow_lan.clone(), "http")?;

        Ok(Box::pin(async move {
            let stopped = CancellationToken::new();
            let _stop = stopped.clone().drop_guard();
            loop {
                let (socket, src_addr) = acceptor.accept().await;

                let dispatcher = Arc::downgrade(&self.dispatcher);
                let author = self.authenticator.clone();
                let stopped = stopped.clone();
                let fw_mark = self.fw_mark;
                tokio::spawn(async move {
                    // Only the wait for the first request is bounded; idle
                    // keep-alive connections end when `stopped` fires.
                    let mut first = [0u8; 1];
                    let peeked = tokio::select! {
                        biased;
                        () = stopped.cancelled() => return,
                        res = tokio::time::timeout(
                            FIRST_REQUEST_TIMEOUT,
                            socket.peek(&mut first),
                        ) => res,
                    };
                    match peeked {
                        Ok(Ok(n)) if n > 0 => {}
                        Ok(Ok(_)) => return,
                        Ok(Err(e)) => {
                            debug!("http peek from {src_addr} failed: {e}");
                            return;
                        }
                        Err(_) => {
                            debug!("http client {src_addr} sent nothing, closing");
                            return;
                        }
                    }
                    proxy::handle(
                        TokioIo::new(Box::new(socket)),
                        src_addr,
                        dispatcher,
                        author,
                        fw_mark,
                        stopped,
                    )
                    .await
                });
            }
        }))
    }

    async fn listen_udp(&self) -> std::io::Result<Serving<'_>> {
        Err(ProxyError::Unsupported("UDP for HTTP inbound".into()).into())
    }
}
