use crate::{
    app::{
        dispatcher::Dispatcher, dns::ThreadSafeDNSResolver,
        outbound::manager::ThreadSafeOutboundManager,
    },
    common::{
        domain_name::normalize_domain, http::DEFAULT_USER_AGENT,
        tls::GLOBAL_ROOT_STORE,
    },
    config::internal::proxy::PROXY_DIRECT,
    proxy::{AnyOutboundHandler, AnyStream, direct, utils::OutboundHandlerRegistry},
    session::{Session, SocksAddr},
};
use bytes::Bytes;
use futures::{Stream, StreamExt};
use http::{HeaderMap, HeaderValue, header};
use http_body_util::{BodyDataStream, Empty};
use hyper_util::rt::TokioIo;
use std::{
    collections::HashMap,
    io,
    path::Path,
    pin::pin,
    sync::{Arc, Weak},
};
use tokio::sync::RwLock;
use tracing::{debug, trace, warn};

const MAX_REDIRECTS: usize = 10;

/// Why a download failed.
#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Timeout(#[from] tokio::time::error::Elapsed),
    #[error(transparent)]
    Url(#[from] url::ParseError),
    #[error(transparent)]
    Request(#[from] http::Error),
    #[error("uri must have a host: {0}")]
    MissingHost(Box<http::Uri>),
    #[error("unsupported scheme: {0}")]
    UnsupportedScheme(String),
    #[error(transparent)]
    InvalidHost(#[from] http::header::InvalidHeaderValue),
    #[error(transparent)]
    InvalidServerName(#[from] rustls::pki_types::InvalidDnsNameError),
    #[error("outbound '{0}' not found")]
    OutboundNotFound(String),
    #[error("HTTP handshake failed: {}", with_causes(.0))]
    Handshake(#[source] hyper::Error),
    #[error("HTTP request failed: {}", with_causes(.0))]
    Send(#[source] hyper::Error),
    #[error("{}", with_causes(.0))]
    Body(#[source] hyper::Error),
    #[error("{0} without a location")]
    MissingLocation(http::StatusCode),
    #[error(transparent)]
    InvalidLocation(#[from] http::header::ToStrError),
    #[error("too many redirects")]
    TooManyRedirects,
    #[error("redirected from HTTPS to {0}")]
    InsecureRedirect(String),
    #[error("unexpected status {0}")]
    Status(http::StatusCode),
}

/// `hyper::Error` leaves its cause, such as a refused connection, out of its
/// message.
fn with_causes(err: &hyper::Error) -> String {
    std::iter::successors(Some(err as &dyn std::error::Error), |err| err.source())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(": ")
}

impl From<HttpError> for io::Error {
    fn from(err: HttpError) -> Self {
        let kind = match &err {
            HttpError::Io(e) => e.kind(),
            HttpError::Timeout(_) => io::ErrorKind::TimedOut,
            HttpError::Url(_)
            | HttpError::Request(_)
            | HttpError::MissingHost(_)
            | HttpError::UnsupportedScheme(_)
            | HttpError::InvalidHost(_)
            | HttpError::InvalidServerName(_) => io::ErrorKind::InvalidInput,
            HttpError::OutboundNotFound(_) => io::ErrorKind::NotFound,
            _ => io::ErrorKind::Other,
        };
        match err {
            HttpError::Io(e) => e,
            err => io::Error::new(kind, err),
        }
    }
}

/// Largest body of a download. Some callers keep it in memory.
const MAX_DOWNLOAD: usize = 256 << 20;

#[derive(Clone, Debug)]
struct ClashHTTPClientExt {
    outbound: Option<String>,
}

#[derive(Clone)]
enum HttpRouting {
    /// Weak: provider vehicles hold the client, and the registry holds them.
    Bootstrap(Option<Weak<RwLock<HashMap<String, AnyOutboundHandler>>>>),
    GeoData {
        outbounds: ThreadSafeOutboundManager,
        dispatcher: Option<Arc<Dispatcher>>,
    },
}

/// A simple HTTP client that can be used to make HTTP requests.
/// Not performant for lack of connection pooling, but useful for simple tasks.
#[derive(Clone)]
pub struct HttpClient {
    dns_resolver: ThreadSafeDNSResolver,
    routing: HttpRouting,
    tls_config: Arc<rustls::ClientConfig>,
    timeout: tokio::time::Duration,
}

impl HttpClient {
    pub fn new(
        dns_resolver: ThreadSafeDNSResolver,
        bootstrap_outbounds: Option<OutboundHandlerRegistry>,
        timeout: Option<tokio::time::Duration>,
    ) -> std::io::Result<HttpClient> {
        let mut tls_config = rustls::ClientConfig::builder()
            .with_root_certificates(GLOBAL_ROOT_STORE.clone())
            .with_no_client_auth();
        if std::env::var("SSLKEYLOGFILE").is_ok() {
            tls_config.key_log = Arc::new(rustls::KeyLogFile::new());
        }

        Ok(HttpClient {
            dns_resolver,
            routing: HttpRouting::Bootstrap(
                bootstrap_outbounds.as_ref().map(Arc::downgrade),
            ),
            tls_config: Arc::new(tls_config),
            timeout: timeout.unwrap_or(tokio::time::Duration::from_secs(10)),
        })
    }

    pub(crate) fn for_geodata(
        &self,
        outbounds: ThreadSafeOutboundManager,
        dispatcher: Option<Arc<Dispatcher>>,
    ) -> Self {
        Self {
            routing: HttpRouting::GeoData {
                outbounds,
                dispatcher,
            },
            ..self.clone()
        }
    }

    async fn connect(
        &self,
        sess: Session,
        outbound_name: Option<&str>,
    ) -> Result<AnyStream, HttpError> {
        let outbound = match &self.routing {
            HttpRouting::GeoData {
                outbounds,
                dispatcher,
            } => {
                if outbound_name.is_none()
                    && let Some(dispatcher) = dispatcher
                {
                    return Ok(dispatcher.connect_internal(sess).await?.io);
                }
                let name = outbound_name.unwrap_or(PROXY_DIRECT);
                outbounds
                    .get_outbound(name)
                    .await
                    .ok_or_else(|| HttpError::OutboundNotFound(name.to_owned()))?
            }
            HttpRouting::Bootstrap(registry) => match (registry, outbound_name) {
                (_, None) | (_, Some(PROXY_DIRECT)) => {
                    Arc::new(direct::Handler::new(PROXY_DIRECT))
                }
                (registry, Some(name)) => {
                    let found = match registry.as_ref().and_then(Weak::upgrade) {
                        Some(registry) => registry.read().await.get(name).cloned(),
                        None => None,
                    };
                    found.ok_or_else(|| {
                        HttpError::OutboundNotFound(name.to_owned())
                    })?
                }
            },
        };
        trace!(outbound = %outbound.name(), "using outbound");
        outbound
            .connect_stream(&sess, self.dns_resolver.clone())
            .await
            .inspect_err(|e| {
                warn!(outbound = outbound.name(), err = ?e, "download via proxy");
            })
            .map(|stream| stream.io)
            .map_err(HttpError::from)
    }

    pub async fn request<T>(
        &self,
        mut req: http::Request<T>,
    ) -> Result<http::Response<hyper::body::Incoming>, HttpError>
    where
        T: hyper::body::Body + Send + 'static,
        <T as hyper::body::Body>::Data: Send,
        <T as hyper::body::Body>::Error: std::error::Error + Send + Sync,
    {
        let uri = req.uri().clone();

        let host = uri
            .host()
            .ok_or_else(|| HttpError::MissingHost(Box::new(uri.clone())))?;
        let tls = match uri.scheme_str() {
            None | Some("http") => false,
            Some("https") => true,
            Some(s) => return Err(HttpError::UnsupportedScheme(s.to_owned())),
        };
        let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });

        if req.headers_mut().get(http::header::HOST).is_none() {
            let value = match uri.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_owned(),
            };
            req.headers_mut().insert(http::header::HOST, value.parse()?);
        }
        // Only a request to a proxy names the whole URL.
        if let Some(target) = uri.path_and_query() {
            *req.uri_mut() = target.clone().into();
        }

        let outbound_name = req
            .extensions()
            .get::<ClashHTTPClientExt>()
            .and_then(|ext| ext.outbound.as_deref());
        // URI hosts keep the square brackets around IPv6 literals.
        let host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        let sess = Session {
            network: crate::session::Network::Tcp,
            typ: crate::session::Type::Ignore,
            destination: SocksAddr::try_from((normalize_domain(host), port))?,
            ..Default::default()
        };
        let stream =
            tokio::time::timeout(self.timeout, self.connect(sess, outbound_name))
                .await??;

        let stream: AnyStream = if tls {
            let server_name = host.to_owned().try_into()?;
            let connector =
                tokio_rustls::TlsConnector::from(self.tls_config.clone());
            Box::new(
                tokio::time::timeout(
                    self.timeout,
                    connector.connect(server_name, stream),
                )
                .await??,
            )
        } else {
            stream
        };

        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(HttpError::Handshake)?;
        tokio::task::spawn(async move {
            if let Err(err) = conn.await {
                warn!("HTTP connection error: {}", err);
            }
        });

        sender.send_request(req).await.map_err(HttpError::Send)
    }

    /// Downloads `url`, following redirects. `#_clash_outbound=<name>` in the
    /// URL picks the outbound. `headers` are sent to the origin of `url` only,
    /// as they may hold credentials.
    ///
    /// Fails on an error status and on a body that stalls or is too large.
    pub async fn get(
        &self,
        url: &str,
        headers: HeaderMap,
    ) -> Result<impl Stream<Item = io::Result<Bytes>> + use<>, HttpError> {
        self.get_via(url, headers, fragment_param(url, "_clash_outbound"))
            .await
    }

    /// [`Self::get`] through `outbound`, DIRECT if `None`.
    pub async fn get_via(
        &self,
        url: &str,
        mut headers: HeaderMap,
        outbound: Option<&str>,
    ) -> Result<impl Stream<Item = io::Result<Bytes>> + use<>, HttpError> {
        headers
            .entry(header::USER_AGENT)
            .or_insert(HeaderValue::from_static(DEFAULT_USER_AGENT));
        let ext = ClashHTTPClientExt {
            outbound: outbound.map(str::to_owned),
        };
        let mut url = url::Url::parse(url)?;
        let mut redirects = 0;
        let body = loop {
            // A fragment is not part of an HTTP request.
            url.set_fragment(None);
            // The rest of a subscription URL may hold a token.
            debug!(host = url.host_str(), "downloading data");
            let mut req = http::Request::get(url.as_str())
                .extension(ext.clone())
                .body(Empty::<Bytes>::new())?;
            *req.headers_mut() = headers.clone();
            let res = self.request(req).await?;

            let status = res.status();
            if status.is_redirection() {
                let location = res
                    .headers()
                    .get(header::LOCATION)
                    .ok_or(HttpError::MissingLocation(status))?
                    .to_str()?;
                if redirects >= MAX_REDIRECTS {
                    return Err(HttpError::TooManyRedirects);
                }
                redirects += 1;
                let next = url.join(location)?;
                if url.scheme() == "https" && next.scheme() != "https" {
                    return Err(HttpError::InsecureRedirect(
                        next.scheme().to_owned(),
                    ));
                }
                if next.origin() != url.origin() {
                    let agent = headers.remove(header::USER_AGENT);
                    headers =
                        agent.map(|a| (header::USER_AGENT, a)).into_iter().collect();
                }
                url = next;
                continue;
            }
            if !status.is_success() {
                return Err(HttpError::Status(status));
            }
            break BodyDataStream::new(res.into_body());
        };

        let timeout = self.timeout;
        Ok(futures::stream::try_unfold(
            (body, MAX_DOWNLOAD),
            move |(mut body, left)| async move {
                let chunk = tokio::time::timeout(timeout, body.next())
                    .await
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::TimedOut,
                            "response body timed out",
                        )
                    })?;
                let Some(chunk) = chunk.transpose().map_err(HttpError::Body)? else {
                    return Ok(None);
                };
                let left = left.checked_sub(chunk.len()).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::FileTooLarge,
                        "response body is too large",
                    )
                })?;
                Ok(Some((chunk, (body, left))))
            },
        ))
    }
}

/// Last value of `key` in the `#key=value&...` options of a download URL.
pub(crate) fn fragment_param<'a>(url: &'a str, key: &str) -> Option<&'a str> {
    let (_, fragment) = url.rsplit_once('#')?;
    fragment
        .rsplit('&')
        .filter_map(|kv| kv.split_once('='))
        .find_map(|(k, v)| (k == key).then_some(v))
}

/// Whether a download URL asks for `#force=true`.
pub(crate) fn forces_download(url: &str) -> bool {
    fragment_param(url, "force") == Some("true")
}

pub async fn download<P>(
    url: &str,
    path: P,
    http_client: &HttpClient,
) -> Result<(), HttpError>
where
    P: AsRef<Path> + std::marker::Send,
{
    let parent = path.as_ref().parent().unwrap_or(Path::new("."));
    let tmp = download_to_temp(url, parent, http_client).await?;
    if let Err(e) = tmp.persist(path.as_ref()) {
        std::fs::copy(e.file.path(), path.as_ref())?;
    }
    Ok(())
}

/// Keep the candidate in the destination directory until the caller validates
/// it.
pub async fn download_to_temp(
    url: &str,
    parent: &Path,
    http_client: &HttpClient,
) -> Result<tempfile::NamedTempFile, HttpError> {
    let mut stream = pin!(http_client.get(url, Default::default()).await?);
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    while let Some(chunk) = stream.next().await {
        std::io::Write::write_all(&mut tmp, &chunk?)?;
    }
    Ok(tmp)
}
