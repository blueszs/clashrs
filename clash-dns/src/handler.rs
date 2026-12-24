use crate::{
    DNSListenAddr, DnsMessageExchanger,
    utils::{load_cert_chain, load_priv_key, self_signed_cert},
};
use async_trait::async_trait;
use hickory_net::NetError;
use hickory_proto::{
    op::{
        Header, HeaderCounts, Message, MessageType, Metadata, OpCode, ResponseCode,
    },
    rr::RecordType,
};
use hickory_server::{
    Server,
    net::runtime::Time,
    server::{Request, RequestHandler, ResponseHandler, ResponseInfo},
    zone_handler::MessageResponseBuilder,
};
use rustls::{
    crypto::CryptoProvider,
    server::ResolvesServerCert,
    sign::{CertifiedKey, SingleCertAndKey},
};
use std::{io, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use thiserror::Error;
use tokio::net::{TcpListener, UdpSocket};
use tracing::{debug, error, info, warn};

/// The certificate of an encrypted DNS server: the configured one, or a new
/// self-signed one.
fn server_cert(
    cwd: &Path,
    cert: Option<String>,
    key: Option<String>,
) -> io::Result<Arc<dyn ResolvesServerCert>> {
    let (certs, key) = match (cert, key) {
        (Some(cert), Some(key)) => (
            load_cert_chain(&cwd.join(cert))?,
            load_priv_key(&cwd.join(key))?,
        ),
        (None, None) => self_signed_cert()?,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ca-cert and ca-key must be set together",
            ));
        }
    };
    let provider = CryptoProvider::get_default().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "no default crypto provider installed",
        )
    })?;
    let key =
        CertifiedKey::from_der(certs, key, provider).map_err(io::Error::other)?;
    Ok(Arc::new(SingleCertAndKey::from(key)))
}

struct DnsHandler<X> {
    exchanger: X,
}

#[derive(Error, Debug)]
pub enum DNSError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("invalid OP code: {0}")]
    InvalidOpQuery(String),
    #[error("query failed: {0}")]
    QueryFailed(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("dns server error: {0}")]
    Server(#[from] NetError),
}

impl<X> DnsHandler<X>
where
    X: DnsMessageExchanger,
{
    async fn handle<H: ResponseHandler>(
        &self,
        request: &Request,
        mut response_handle: H,
    ) -> Result<ResponseInfo, DNSError> {
        if request.metadata.op_code != OpCode::Query {
            return Err(DNSError::InvalidOpQuery(format!(
                "invalid OP code: {}",
                request.metadata.op_code
            )));
        }

        if request.metadata.message_type != MessageType::Query {
            return Err(DNSError::InvalidOpQuery(format!(
                "invalid message type: {}",
                request.metadata.message_type
            )));
        }

        let mut metadata = Metadata::response_from_request(&request.metadata);

        let query = request
            .queries
            .queries()
            .first()
            .ok_or(DNSError::InvalidOpQuery("no query".into()))?;

        if query.query_type() == RecordType::AAAA && !self.exchanger.ipv6() {
            metadata.authoritative = true;

            let resp = MessageResponseBuilder::from_message_request(request)
                .build_no_records(metadata);
            return response_handle
                .send_response(resp)
                .await
                .map_err(DNSError::Server);
        }

        let mut m = Message::new(
            request.metadata.id,
            request.metadata.message_type,
            request.metadata.op_code,
        );
        m.metadata.recursion_desired = request.metadata.recursion_desired;
        m.metadata.checking_disabled = request.metadata.checking_disabled;
        m.add_query(query.original().clone());
        m.add_additionals(request.additionals.iter().cloned());
        m.add_authorities(request.authorities.iter().cloned());
        if let Some(edns) = &request.edns {
            m.set_edns(edns.clone());
        }

        match self.exchanger.exchange(&m).await {
            Ok(m) => {
                metadata.recursion_available = m.metadata.recursion_available;
                metadata.response_code = m.metadata.response_code;
                metadata.authoritative = m.metadata.authoritative;
                metadata.truncation = m.metadata.truncation;
                metadata.authentic_data = m.metadata.authentic_data;
                metadata.checking_disabled = m.metadata.checking_disabled;

                let resp_edns = if request.edns.is_some() {
                    m.edns.clone()
                } else {
                    None
                };

                let rv = MessageResponseBuilder::new(
                    &request.queries,
                    resp_edns.as_ref(),
                )
                .build(
                    metadata,
                    m.answers.iter(),
                    m.authorities.iter(),
                    std::iter::empty(),
                    m.additionals.iter(),
                );

                debug!(
                    "answering dns query {} with answer {:?}",
                    query.name(),
                    &m.answers,
                );

                Ok(response_handle.send_response(rv).await?)
            }
            Err(e) => {
                debug!("dns resolve error: {}", e);
                Err(e)
            }
        }
    }
}

#[async_trait]
impl<X> RequestHandler for DnsHandler<X>
where
    X: DnsMessageExchanger + Unpin + Send + Sync + 'static,
{
    async fn handle_request<R: ResponseHandler, T: Time>(
        &self,
        request: &Request,
        response_handle: R,
    ) -> ResponseInfo {
        debug!(
            "got dns request [{}][{:?}][{:?}] from {}",
            request.protocol(),
            request.queries.queries().first().map(|x| x.query_type()),
            request.queries.queries().first().map(|x| x.name()),
            request.src()
        );

        self.handle(request, response_handle)
            .await
            .unwrap_or_else(|e| {
                debug!("dns request error: {}", e);
                let mut metadata =
                    Metadata::response_from_request(&request.metadata);
                metadata.response_code = ResponseCode::ServFail;
                Header {
                    metadata,
                    counts: HeaderCounts::default(),
                }
                .into()
            })
    }
}

pub const DEFAULT_DNS_SERVER_TIMEOUT: Duration = Duration::from_secs(5);

/// The DNS servers that were bound.
pub struct DnsServers {
    /// Serves until the shutdown. `None` if nothing was bound.
    pub serve: Option<futures::future::BoxFuture<'static, Result<(), DNSError>>>,
    /// What could not be bound.
    pub failures: Vec<String>,
}

/// How long queries in progress may hold up the shutdown.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Binds the servers. They serve until `shutdown` completes, and have closed
/// their sockets once `serve` returns.
pub async fn bind_dns_servers<X>(
    listen: DNSListenAddr,
    exchanger: X,
    cwd: &Path,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> DnsServers
where
    X: DnsMessageExchanger + Sync + Send + Unpin + 'static,
{
    let handler = DnsHandler { exchanger };
    let mut s = Server::new(handler);

    let mut has_server = false;
    let mut failures = Vec::new();
    let mut bound =
        |kind: &str, addr: SocketAddr, result: io::Result<()>| match result {
            Ok(()) => {
                has_server = true;
                info!("{kind} DNS server listening on: {addr}");
            }
            Err(e) => {
                error!("failed to listen {kind} DNS server on {addr}: {e}");
                failures.push(format!("{kind} DNS on {addr}: {e}"));
            }
        };

    if let Some(addr) = listen.udp {
        let socket = UdpSocket::bind(addr).await;
        bound("UDP", addr, socket.map(|x| s.register_socket(x)));
    }
    if let Some(addr) = listen.tcp {
        let listener = TcpListener::bind(addr).await;
        let result = listener
            .map(|x| s.register_listener(x, DEFAULT_DNS_SERVER_TIMEOUT, 4096));
        bound("TCP", addr, result);
    }
    if let Some(c) = listen.doh {
        let result = TcpListener::bind(c.addr).await.and_then(|x| {
            s.register_https_listener(
                x,
                DEFAULT_DNS_SERVER_TIMEOUT,
                server_cert(cwd, c.ca_cert, c.ca_key)?,
                c.hostname,
                "/dns-query".to_string(),
            )
        });
        bound("DoH", c.addr, result);
    }
    if let Some(c) = listen.dot {
        let result = TcpListener::bind(c.addr).await.and_then(|x| {
            s.register_tls_listener(
                x,
                DEFAULT_DNS_SERVER_TIMEOUT,
                server_cert(cwd, c.ca_cert, c.ca_key)?,
            )
        });
        bound("DoT", c.addr, result);
    }
    if let Some(c) = listen.doh3 {
        let result = UdpSocket::bind(c.addr).await.and_then(|x| {
            s.register_h3_listener(
                x,
                DEFAULT_DNS_SERVER_TIMEOUT,
                server_cert(cwd, c.ca_cert, c.ca_key)?,
                c.hostname,
            )
        });
        bound("DoH3", c.addr, result);
    }

    let serve = has_server.then(|| {
        Box::pin(async move {
            let result = tokio::select! {
                result = s.block_until_done() => result,
                () = shutdown => {
                    let stop = s.shutdown_gracefully();
                    tokio::time::timeout(SHUTDOWN_TIMEOUT, stop)
                        .await
                        .unwrap_or(Ok(()))
                }
            };
            result.map_err(|x| {
                warn!("dns server error: {}", x);
                x.into()
            })
        }) as _
    });
    DnsServers { serve, failures }
}

#[cfg(test)]
mod tests {
    use crate::{
        DNSListenAddr, DoH3Config, DoHConfig, DoTConfig, MockDnsMessageExchanger,
        tests::setup_default_crypto_provider,
        tls::{self, global_root_store},
    };
    use futures::FutureExt;
    use hickory_net::{
        client::{Client, ClientHandle},
        h2::HttpsClientStream,
        h3::H3ClientStream,
        runtime::TokioRuntimeProvider,
        tcp::TcpClientStream,
        tls::tls_client_connect,
        udp::UdpClientStream,
    };
    use hickory_proto::rr::{DNSClass, Name, RData, RecordType};
    use rustls::{ClientConfig, pki_types::ServerName};
    use std::{sync::Arc, time::Duration};
    use tokio::{
        net::{TcpListener, UdpSocket},
        task::JoinHandle,
    };

    async fn send_query(
        client: &mut Client<TokioRuntimeProvider>,
    ) -> anyhow::Result<()> {
        let name = Name::from_ascii("www.example.com.").unwrap();

        let mut retries = 3;
        let response = loop {
            match client
                .query(name.clone(), DNSClass::IN, RecordType::A)
                .await
            {
                Ok(v) => {
                    break v;
                }
                Err(e) => {
                    retries -= 1;
                    if retries == 0 {
                        anyhow::bail!(e)
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        };

        let answers = &response.answers;

        if let RData::A(ip) = &answers[0].data {
            assert_eq!(ip.0, std::net::Ipv4Addr::new(93, 184, 215, 14))
        } else {
            unreachable!("unexpected result")
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_multiple_dns_server() -> anyhow::Result<()> {
        setup_default_crypto_provider();
        env_logger::init();

        let mut mock_exchanger = MockDnsMessageExchanger::new();
        mock_exchanger.expect_ipv6().returning(|| false);
        mock_exchanger.expect_exchange().returning(|_| {
            async {
                let mut m = hickory_proto::op::Message::response(
                    0,
                    hickory_proto::op::OpCode::Query,
                );
                m.add_answer(hickory_proto::rr::Record::from_rdata(
                    "www.example.com".parse().unwrap(),
                    60,
                    hickory_proto::rr::RData::A(hickory_proto::rr::rdata::A(
                        std::net::Ipv4Addr::new(93, 184, 215, 14),
                    )),
                ));
                Ok(m)
            }
            .boxed()
        });

        // Bind to port 0 to get OS-assigned available ports. Keep every
        // socket open until all ports are chosen: one closed early can hand
        // its port to the next bind, and two listeners would then collide.
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await?;
        let tcp_sock = TcpListener::bind("127.0.0.1:0").await?;
        let dot_sock = TcpListener::bind("127.0.0.1:0").await?;
        let doh_sock = TcpListener::bind("127.0.0.1:0").await?;
        let doh3_sock = UdpSocket::bind("127.0.0.1:0").await?;
        let udp_addr = udp_sock.local_addr()?;
        let tcp_addr = tcp_sock.local_addr()?;
        let dot_addr = dot_sock.local_addr()?;
        let doh_addr = doh_sock.local_addr()?;
        let doh3_addr = doh3_sock.local_addr()?;
        drop((udp_sock, tcp_sock, dot_sock, doh_sock, doh3_sock));

        eprintln!(
            "Test using ports - UDP:{}, TCP:{}, DoT:{}, DoH:{}, DoH3:{}",
            udp_addr.port(),
            tcp_addr.port(),
            dot_addr.port(),
            doh_addr.port(),
            doh3_addr.port()
        );

        let cfg = DNSListenAddr {
            udp: Some(udp_addr),
            tcp: Some(tcp_addr),
            dot: Some(DoTConfig {
                addr: dot_addr,
                ca_key: None,
                ca_cert: None,
            }),
            doh: Some(DoHConfig {
                addr: doh_addr,
                hostname: Some("dns.example.com".to_string()),
                ca_key: None,
                ca_cert: None,
            }),
            doh3: Some(DoH3Config {
                addr: doh3_addr,
                hostname: Some("dns.example.com".to_string()),
                ca_key: None,
                ca_cert: None,
            }),
        };

        let servers = super::bind_dns_servers(
            cfg,
            mock_exchanger,
            std::path::Path::new("."),
            std::future::pending(),
        )
        .await;

        assert!(servers.failures.is_empty(), "{:?}", servers.failures);
        let serve = servers.serve.ok_or_else(|| anyhow::anyhow!("no server"))?;
        let _handle: JoinHandle<anyhow::Result<()>> = tokio::spawn(async move {
            serve.await?;
            Ok(())
        });

        // Wait for servers to start
        tokio::time::sleep(Duration::from_millis(100)).await;

        let stream =
            UdpClientStream::builder(udp_addr, TokioRuntimeProvider::new()).build();

        let (mut client, bg) = Client::<TokioRuntimeProvider>::from_sender(stream);
        tokio::spawn(bg);

        send_query(&mut client).await?;

        let (stream_future, sender) =
            TcpClientStream::new(tcp_addr, None, None, TokioRuntimeProvider::new());
        let stream = stream_future.await?;
        let (mut client, bg) = Client::<TokioRuntimeProvider>::new(stream, sender);
        tokio::spawn(bg);

        send_query(&mut client).await?;

        let mut tls_config = ClientConfig::builder()
            .with_root_certificates(global_root_store().clone())
            .with_no_client_auth();
        tls_config.alpn_protocols = vec!["dot".into()];
        tls_config
            .dangerous()
            .set_certificate_verifier(Arc::new(tls::DummyTlsVerifier::new()));

        let server_name = ServerName::try_from("dns.example.com").unwrap();
        let (stream_future, sender) = tls_client_connect(
            dot_addr,
            server_name,
            Arc::new(tls_config),
            TokioRuntimeProvider::new(),
        );

        let stream = stream_future.await.inspect_err(|e| {
            panic!("Failed to connect to DoT server: {}", e);
        })?;
        let (mut client, bg) = Client::<TokioRuntimeProvider>::with_timeout(
            stream,
            sender,
            Duration::from_secs(5),
        );
        tokio::spawn(bg);

        send_query(&mut client).await?;

        let mut tls_config = ClientConfig::builder()
            .with_root_certificates(global_root_store().clone())
            .with_no_client_auth();
        tls_config.alpn_protocols = vec!["h2".into()];

        tls_config
            .dangerous()
            .set_certificate_verifier(Arc::new(tls::DummyTlsVerifier::new()));

        let stream = HttpsClientStream::builder(
            Arc::new(tls_config),
            TokioRuntimeProvider::new(),
        )
        .build(doh_addr, "dns.example.com".into(), "/dns-query".into())
        .await?;

        let (mut client, bg) = Client::<TokioRuntimeProvider>::from_sender(stream);
        tokio::spawn(bg);

        send_query(&mut client).await?;

        let mut tls_config = ClientConfig::builder()
            .with_root_certificates(global_root_store().clone())
            .with_no_client_auth();
        tls_config.alpn_protocols = vec!["h3".into()];

        tls_config
            .dangerous()
            .set_certificate_verifier(Arc::new(tls::DummyTlsVerifier::new()));

        let stream = H3ClientStream::builder()
            .crypto_config(tls_config)
            .build(doh3_addr, "dns.example.com".into(), "/dns-query".into())
            .await?;

        let (mut client, bg) = Client::<TokioRuntimeProvider>::from_sender(stream);
        tokio::spawn(bg);

        send_query(&mut client).await?;
        Ok(())
    }
}
