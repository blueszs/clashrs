use axum::Router;
#[cfg(any(unix, windows))]
use futures::TryFutureExt;
use futures::future::BoxFuture;
use tokio_util::sync::CancellationToken;

use super::ApiServerError;

/// Pipes of this process. The listener and each connection of a pipe hold its
/// entry alive.
#[cfg(windows)]
static OPEN_PIPES: std::sync::Mutex<
    std::collections::BTreeMap<String, std::sync::Weak<()>>,
> = std::sync::Mutex::new(std::collections::BTreeMap::new());

/// Creates the first instance of the pipe, or none if this process still has
/// the pipe open. Also returns its entry in `OPEN_PIPES`.
#[cfg(windows)]
fn claim_pipe(
    path: &str,
    sddl: &std::ffi::CStr,
) -> crate::Result<(Option<NamedPipeServer>, std::sync::Arc<()>)> {
    use std::sync::{Arc, PoisonError, Weak};

    // Windows ignores the case of the name.
    let name = path.to_lowercase();
    let mut pipes = OPEN_PIPES.lock().unwrap_or_else(PoisonError::into_inner);
    let open = pipes.get(&name).and_then(Weak::upgrade);
    let first = match create_named_pipe_with_security(path, true, sddl) {
        Ok(server) => Some(server),
        // The client asking for this restart may still hold the pipe.
        Err(crate::Error::ApiServer(e @ ApiServerError::CreatePipe(_)))
            if open.is_some() =>
        {
            tracing::warn!("{path} is still in use, retrying: {e}");
            None
        }
        Err(e) => return Err(e),
    };
    let open = open.unwrap_or_default();
    pipes.retain(|_, entry| entry.strong_count() > 0);
    pipes.insert(name, Arc::downgrade(&open));
    Ok((first, open))
}

/// Creates the pipe. The result serves it until `closing` or an error.
#[cfg(windows)]
pub async fn serve_ipc(
    router: Router,
    path: &str,
    sddl: Option<&str>,
    closing: CancellationToken,
) -> crate::Result<BoxFuture<'static, crate::Result<()>>> {
    use axum::ServiceExt;
    use tower::{Layer, util::MapRequestLayer};
    use tracing::info;

    use crate::app::api::middlewares::websocket_uri_rewrite::rewrite_websocket_uri;
    let sddl = match sddl {
        Some(sddl) => sddl.to_owned(),
        None => default_pipe_sddl()?,
    };
    let sddl = std::ffi::CString::new(sddl).map_err(|_| {
        crate::Error::InvalidConfig("invalid NUL in pipe SDDL".into())
    })?;

    info!("Starting API server on NamedPipe {path}");
    // Later instances are retried, but the first one shows whether the pipe can
    // be created at all. The name of a closed pipe takes a moment to be free.
    let mut retries = 0..10;
    let (next, open) = loop {
        match claim_pipe(path, &sddl) {
            Ok(claimed) => break claimed,
            Err(crate::Error::ApiServer(ApiServerError::CreatePipe(_)))
                if retries.next().is_some() =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            Err(e) => return Err(e),
        }
    };
    let listener = NamedPipeListener {
        path: path.to_string(),
        sddl,
        first_instance: next.is_none(),
        next,
        open,
    };
    let app = MapRequestLayer::new(rewrite_websocket_uri).layer(router);

    let server = axum::serve(listener, app.into_make_service())
        .with_graceful_shutdown(closing.cancelled_owned());
    Ok(Box::pin(
        server
            .into_future()
            .map_err(|e| ApiServerError::Serve(e).into()),
    ))
}

/// Binds the socket. The result serves it until `closing` or an error.
#[cfg(unix)]
pub async fn serve_ipc(
    router: Router,
    path: &str,
    closing: CancellationToken,
) -> crate::Result<BoxFuture<'static, crate::Result<()>>> {
    use axum::ServiceExt;
    use std::path::PathBuf;
    use tower::{Layer, util::MapRequestLayer};
    use tracing::info;

    use crate::app::api::middlewares::websocket_uri_rewrite::rewrite_websocket_uri;
    let path = PathBuf::from(path);

    info!("Start API server on IPC address {:?}", path);

    if let Err(e) = tokio::fs::remove_file(&path).await
        && e.kind() != std::io::ErrorKind::NotFound
    {
        return Err(ApiServerError::RemoveIpcFile(e).into());
    }

    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(ApiServerError::CreateIpcDir)?;
    }

    let uds =
        tokio::net::UnixListener::bind(&path).map_err(ApiServerError::BindIpc)?;

    let app = MapRequestLayer::new(rewrite_websocket_uri).layer(router);

    let server = axum::serve(uds, app.into_make_service())
        .with_graceful_shutdown(closing.cancelled_owned());
    Ok(Box::pin(
        server
            .into_future()
            .map_err(|e| ApiServerError::Serve(e).into()),
    ))
}

#[cfg(all(not(unix), not(windows)))]
pub async fn serve_ipc(
    _router: Router,
    _path: &str,
    _closing: CancellationToken,
) -> crate::Result<BoxFuture<'static, crate::Result<()>>> {
    tracing::error!("IPC only get supported on Unix and Windows");
    Err(ApiServerError::IpcUnsupported.into())
}

/// Access for the user running this process. A service has clients of any user.
#[cfg(windows)]
fn default_pipe_sddl() -> std::io::Result<String> {
    use windows::{
        Win32::{
            Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree},
            Security::{
                Authorization::ConvertSidToStringSidW, GetTokenInformation,
                TOKEN_QUERY, TOKEN_USER, TokenUser,
            },
            System::Threading::{GetCurrentProcess, OpenProcessToken},
        },
        core::PWSTR,
    };

    const LOCAL_SYSTEM: &str = "S-1-5-18";
    // TOKEN_USER holds pointers and is followed by a SID of up to 68 bytes.
    let mut user = [0u64; 16];
    let mut len = 0;
    let mut sid = PWSTR::null();
    // SAFETY: `user` is aligned for TOKEN_USER and its size is passed. The SID
    // that it points to is within it. The string is freed after it is copied.
    let sid = unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
        let result = GetTokenInformation(
            token,
            TokenUser,
            Some(user.as_mut_ptr().cast()),
            size_of_val(&user) as u32,
            &mut len,
        );
        let _ = CloseHandle(token);
        result?;
        let user = &*user.as_ptr().cast::<TOKEN_USER>();
        ConvertSidToStringSidW(user.User.Sid, &mut sid)?;
        let copy = sid.to_string();
        let _ = LocalFree(Some(HLOCAL(sid.0.cast())));
        copy.map_err(std::io::Error::other)?
    };
    let client = if sid == LOCAL_SYSTEM { "BU" } else { &sid };
    Ok(format!("D:(A;;GRGW;;;{client})(A;;GRGW;;;SY)"))
}

#[cfg(windows)]
struct SecurityAttributesGuard {
    sa: windows::Win32::Security::SECURITY_ATTRIBUTES,
}

#[cfg(windows)]
impl SecurityAttributesGuard {
    fn new(sddl: &std::ffi::CStr) -> crate::Result<Self> {
        use windows::{
            Win32::Security::{
                Authorization::{
                    ConvertStringSecurityDescriptorToSecurityDescriptorA,
                    SDDL_REVISION_1,
                },
                PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
            },
            core::PCSTR,
        };

        unsafe {
            let mut sd = PSECURITY_DESCRIPTOR::default();
            let mut sd_size = 0u32;

            ConvertStringSecurityDescriptorToSecurityDescriptorA(
                PCSTR::from_raw(sddl.as_ptr().cast()),
                SDDL_REVISION_1,
                &mut sd,
                Some(&mut sd_size),
            )
            .map_err(|e| {
                crate::Error::InvalidConfig(format!("invalid pipe SDDL: {e}"))
            })?;

            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.0,
                bInheritHandle: windows::Win32::Foundation::FALSE,
            };

            Ok(Self { sa })
        }
    }

    fn as_mut_ptr(&mut self) -> *mut std::ffi::c_void {
        &mut self.sa as *mut _ as *mut std::ffi::c_void
    }
}

#[cfg(windows)]
impl Drop for SecurityAttributesGuard {
    fn drop(&mut self) {
        use windows::Win32::Foundation::LocalFree;
        unsafe {
            // Free the security descriptor allocated by
            // ConvertStringSecurityDescriptorToSecurityDescriptorA
            let _ = LocalFree(Some(windows::Win32::Foundation::HLOCAL(
                self.sa.lpSecurityDescriptor,
            )));
        }
    }
}

#[cfg(windows)]
fn create_named_pipe_with_security(
    path: &str,
    first_instance: bool,
    sddl: &std::ffi::CStr,
) -> crate::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use tokio::net::windows::named_pipe;

    let mut guard = SecurityAttributesGuard::new(sddl)?;

    unsafe {
        let mut options = named_pipe::ServerOptions::new();
        options.access_inbound(true).access_outbound(true);

        if first_instance {
            options.first_pipe_instance(true);
        }

        #[allow(clippy::let_and_return)]
        let result = options
            .create_with_security_attributes_raw(path, guard.as_mut_ptr())
            .map_err(|e| crate::Error::from(ApiServerError::CreatePipe(e)));

        // SecurityAttributesGuard::drop will automatically free the security
        // descriptor here
        result
    }
}
#[cfg(windows)]
use tokio::net::windows::named_pipe::NamedPipeServer;

#[cfg(windows)]
struct NamedPipeListener {
    path: String,
    sddl: std::ffi::CString,
    first_instance: bool,
    /// Instance already listening for the next client.
    next: Option<NamedPipeServer>,
    /// Its entry in `OPEN_PIPES`.
    open: std::sync::Arc<()>,
}

#[cfg(windows)]
impl NamedPipeListener {
    fn try_create(&mut self) -> crate::Result<NamedPipeServer> {
        let server = create_named_pipe_with_security(
            &self.path,
            self.first_instance,
            &self.sddl,
        )?;
        self.first_instance = false;
        Ok(server)
    }

    async fn create(&mut self) -> NamedPipeServer {
        use tokio::time::{Duration, sleep};
        use tracing::{error, warn};

        let mut retry_count = 0u32;
        loop {
            match self.try_create() {
                Ok(server) => return server,
                Err(e) => {
                    retry_count += 1;
                    // Use exponential backoff capped at 30 seconds
                    let delay = Duration::from_millis(200)
                        .saturating_mul(retry_count)
                        .min(Duration::from_secs(30));

                    if retry_count.is_multiple_of(10) {
                        error!(
                            "Failed to create named pipe after {} attempts: {}. \
                             Continuing to retry...",
                            retry_count, e
                        );
                    } else {
                        warn!(
                            "Failed to create named pipe (attempt {}): {}. \
                             Retrying in {:?}...",
                            retry_count, e, delay
                        );
                    }
                    sleep(delay).await;
                }
            }
        }
    }
}

#[cfg(windows)]
impl axum::serve::Listener for NamedPipeListener {
    type Addr = ();
    /// The closure does nothing, but holds the entry in `OPEN_PIPES`.
    type Io =
        tokio_util::io::InspectReader<NamedPipeServer, Box<dyn FnMut(&[u8]) + Send>>;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        use tokio::time::{Duration, sleep};
        use tracing::{info, warn};

        loop {
            let server = match self.next.take() {
                Some(server) => server,
                None => self.create().await,
            };
            match server.connect().await {
                Ok(()) => {
                    info!("Client connected to NamedPipe {}", self.path);
                    // Keep an instance listening while this client is served;
                    // otherwise clients connecting meanwhile find no pipe.
                    match self.try_create() {
                        Ok(next) => self.next = Some(next),
                        Err(e) => warn!("Failed to create next named pipe: {e}"),
                    }
                    let open = self.open.clone();
                    let hold = Box::new(move |_: &[u8]| {
                        let _ = &open;
                    });
                    return (Self::Io::new(server, hold), ());
                }
                Err(e) => {
                    warn!("Failed to connect named pipe: {}. Retrying...", e);
                    // Replace the instance before dropping it so the pipe never
                    // has zero instances.
                    if let Ok(next) = self.try_create() {
                        self.next = Some(next);
                    }
                    drop(server);
                    sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> tokio::io::Result<Self::Addr> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use axum::{Json, Router, routing::get};
    use serde::{Deserialize, Serialize};
    use tracing_test::traced_test;

    /// A pipe name unique to this test process.
    #[cfg(windows)]
    fn test_pipe_path(name: &str) -> &'static str {
        let path = format!(r"\\.\pipe\{name}_{}", std::process::id());
        Box::leak(path.into_boxed_str())
    }

    /// Opens a pipe client, retrying while every server instance is busy.
    #[cfg(windows)]
    async fn open_pipe(
        path: &str,
    ) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
        use std::time::Duration;
        use tokio::{net::windows::named_pipe::ClientOptions, time::Instant};
        const ERROR_PIPE_BUSY: i32 = 231;

        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match ClientOptions::new().open(path) {
                Err(e)
                    if e.raw_os_error() == Some(ERROR_PIPE_BUSY)
                        && Instant::now() < deadline =>
                {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                r => return r,
            }
        }
    }

    /// Waits until the server has created the pipe, then disconnects.
    #[cfg(windows)]
    async fn wait_for_pipe(path: &str) -> std::io::Result<()> {
        use std::time::Duration;
        use tokio::{net::windows::named_pipe::ClientOptions, time::Instant};
        const ERROR_FILE_NOT_FOUND: i32 = 2;
        const ERROR_PIPE_BUSY: i32 = 231;

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match ClientOptions::new().open(path) {
                Ok(_) => return Ok(()),
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(ERROR_FILE_NOT_FOUND | ERROR_PIPE_BUSY)
                    ) && Instant::now() < deadline =>
                {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Waits until the server accepts connections.
    #[cfg(unix)]
    async fn wait_for_socket(path: &std::path::Path) -> anyhow::Result<()> {
        use std::time::Duration;

        tokio::time::timeout(Duration::from_secs(5), async {
            while tokio::net::UnixStream::connect(path).await.is_err() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await?;
        Ok(())
    }

    fn test_router() -> Router {
        Router::new().route(
            "/test",
            get(|| async {
                Json(TestResponse {
                    message: "Hello, World!".to_string(),
                })
            }),
        )
    }

    #[cfg(windows)]
    fn test_router_with_websocket() -> Router {
        use axum::{
            extract::ws::{WebSocket, WebSocketUpgrade},
            response::Response,
        };

        async fn ws_handler(ws: WebSocketUpgrade) -> Response {
            ws.on_upgrade(handle_socket)
        }

        async fn handle_socket(mut socket: WebSocket) {
            use axum::extract::ws::Message;
            while let Some(msg) = socket.recv().await {
                if let Ok(msg) = msg {
                    match msg {
                        Message::Text(text) => {
                            let response = format!("Echo: {}", text);
                            if socket
                                .send(Message::Text(response.into()))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            }
        }

        Router::new()
            .route(
                "/test",
                get(|| async {
                    Json(TestResponse {
                        message: "Hello, World!".to_string(),
                    })
                }),
            )
            .route("/ws", get(ws_handler))
    }

    #[derive(Serialize, Deserialize, Debug)]
    struct TestResponse {
        message: String,
    }

    #[tokio::test]
    #[traced_test]
    #[cfg(all(not(unix), not(windows)))]
    async fn test_serve_ipc_unsupported_platform() {
        let router = test_router();
        let result = serve_ipc(router, "test_path", Default::default()).await;
        assert!(result.is_err());
        assert!(logs_contain("IPC only get supported on Unix and Windows"));
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn restarts_while_a_client_holds_the_pipe() -> anyhow::Result<()> {
        use std::time::Duration;

        let path = test_pipe_path("clash_test_restart");
        let foreign =
            create_named_pipe_with_security(path, true, c"D:(A;;GA;;;WD)")?;
        let serve = async |path: &str| {
            let closing = CancellationToken::new();
            let server =
                serve_ipc(test_router(), path, None, closing.clone()).await?;
            anyhow::Ok((closing, tokio::spawn(server)))
        };
        assert!(serve(path).await.is_err(), "taken by someone else");
        drop(foreign);

        let (closing, first) = serve(path).await?;
        let client = open_pipe(path).await?;
        closing.cancel();
        // The case of the name does not matter.
        let (_closing, second) = serve(&path.replace("clash", "CLASH")).await?;
        drop(client);
        first.await??;
        wait_for_pipe(path).await?;

        // Taken by someone else once this process no longer has it open.
        second.abort();
        let _ = second.await;
        let _foreign = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let sddl = c"D:(A;;GA;;;WD)";
                match create_named_pipe_with_security(path, true, sddl) {
                    Ok(server) => break server,
                    Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                }
            }
        })
        .await?;
        assert!(serve(path).await.is_err(), "taken by someone else again");
        Ok(())
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_serve_ipc_windows_rejects_invalid_sddl() {
        use tokio::time::{Duration, timeout};

        let path = test_pipe_path("test_named_pipe_invalid_sddl");
        for sddl in ["D:(A;;GRGW;;;BU", "D:\0"] {
            let result = timeout(
                Duration::from_secs(1),
                serve_ipc(test_router(), path, Some(sddl), Default::default()),
            )
            .await
            .expect("invalid SDDL should fail during setup");
            assert!(matches!(result, Err(crate::Error::InvalidConfig(_))));
        }
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_named_pipe_listener_keeps_instance_after_accept()
    -> anyhow::Result<()> {
        use axum::serve::Listener;
        use tokio::{
            net::windows::named_pipe::ClientOptions,
            time::{Duration, timeout},
        };

        let path = test_pipe_path("test_named_pipe_listener_next");
        let sddl = std::ffi::CString::new("D:(A;;GRGW;;;BU)(A;;GRGW;;;SY)")?;
        let mut listener = NamedPipeListener {
            path: path.to_string(),
            first_instance: false,
            open: Default::default(),
            next: Some(create_named_pipe_with_security(path, true, &sddl)?),
            sddl,
        };

        let client1 = ClientOptions::new().open(path)?;
        let (server1, ()) =
            timeout(Duration::from_secs(5), listener.accept()).await?;
        drop(server1);
        drop(client1);

        // No retry: an instance must already be listening.
        let _client2 = ClientOptions::new().open(path)?;
        let _ = timeout(Duration::from_secs(5), listener.accept()).await?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    #[cfg(windows)]
    async fn test_serve_ipc_windows_with_client() -> anyhow::Result<()> {
        use hyper::client::conn;
        use hyper_util::rt::TokioIo;
        use tokio::time::{Duration, timeout};

        let router = test_router();
        let path = test_pipe_path("test_named_pipe_win_client");

        let server_handle = tokio::spawn({
            let router = router.clone();
            async move {
                serve_ipc(router, path, None, Default::default())
                    .await?
                    .await
            }
        });

        wait_for_pipe(path).await?;

        let client_result = timeout(Duration::from_secs(5), async {
            use anyhow::Context;
            use bytes::Bytes;
            use futures::StreamExt;
            use http_body_util::{BodyExt, Empty};

            let client = open_pipe(path)
                .await
                .context("Failed to connect to named pipe")?;

            let io = TokioIo::new(client);
            let (mut request_sender, connection) = conn::http1::handshake(io)
                .await
                .context("Failed to handshake")?;

            tokio::spawn(async move {
                if let Err(e) = connection.await {
                    eprintln!("Connection error: {}", e);
                }
            });

            let request = hyper::Request::builder()
                .uri("http://localhost/test")
                .header("Host", "localhost")
                .body(Empty::<Bytes>::new())
                .context("Failed to build request")?;

            let response = request_sender
                .send_request(request)
                .await
                .context("Failed to send request")?;

            let body = response
                .into_body()
                .into_data_stream()
                .next()
                .await
                .context("Failed to read response body")??;

            let response: TestResponse = serde_json::from_slice(&body)
                .context("Failed to parse response JSON")?;

            assert_eq!(response.message, "Hello, World!");
            anyhow::Ok(())
        })
        .await;

        server_handle.abort();
        let _ = server_handle.await;

        client_result.map_err(|_| anyhow::anyhow!("client test timed out"))??;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    #[cfg(unix)]
    async fn test_serve_ipc_unix_with_client() -> anyhow::Result<()> {
        use hyper::client::conn;
        use hyperlocal::Uri;
        use tokio::{
            net::UnixStream,
            time::{Duration, timeout},
        };

        let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
        let socket_path = temp_dir.path().join("test_socket_unix_client");
        let router = test_router();

        let server_handle = tokio::spawn({
            let socket_path = socket_path.clone();
            async move {
                let path = socket_path.to_string_lossy();
                serve_ipc(router, &path, Default::default()).await?.await
            }
        });

        wait_for_socket(&socket_path).await?;

        let client_result = timeout(Duration::from_secs(5), async {
            use anyhow::Context as _;
            use bytes::Bytes;
            use futures::StreamExt;
            use http_body_util::{BodyExt, Empty};
            use hyper_util::rt::TokioIo;

            let stream = UnixStream::connect(&socket_path)
                .await
                .expect("Failed to connect to Unix socket");

            let io = TokioIo::new(stream);
            let (mut request_sender, connection) = conn::http1::handshake(io)
                .await
                .expect("Failed to handshake");

            tokio::spawn(async move {
                if let Err(e) = connection.await {
                    eprintln!("Connection error: {}", e);
                }
            });

            let url = Uri::new(&socket_path, "/test");

            let request = hyper::Request::builder()
                .uri(url)
                .header("Host", "localhost")
                .body(Empty::<Bytes>::new())
                .context("Failed to build request")?;

            let response_body = request_sender
                .send_request(request)
                .await
                .context("Failed to send request")?
                .into_body()
                .into_data_stream()
                .next()
                .await
                .context("Failed to read response body")??;

            let response: TestResponse = serde_json::from_slice(&response_body)
                .context("Failed to parse response JSON")?;

            assert_eq!(response.message, "Hello, World!");
            anyhow::Ok(())
        })
        .await;

        server_handle.abort();
        let _ = server_handle.await;

        client_result.map_err(|_| anyhow::anyhow!("client test timed out"))??;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    #[cfg(unix)]
    async fn test_serve_ipc_unix_multiple_clients() -> anyhow::Result<()> {
        use hyper::client::conn;
        use hyperlocal::Uri;
        use tokio::{
            net::UnixStream,
            time::{Duration, timeout},
        };

        let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
        let socket_path = temp_dir.path().join("test_socket_multi_clients");
        let router = test_router();

        let server_handle = tokio::spawn({
            let socket_path = socket_path.clone();
            async move {
                let path = socket_path.to_string_lossy();
                serve_ipc(router, &path, Default::default()).await?.await
            }
        });

        wait_for_socket(&socket_path).await?;

        let mut handles = vec![];
        for i in 0..3 {
            let socket_path = socket_path.clone();
            handles.push(tokio::spawn(async move {
                timeout(Duration::from_secs(5), async {
                    use anyhow::Context;
                    use bytes::Bytes;
                    use futures::StreamExt;
                    use http_body_util::{BodyExt, Empty};
                    use hyper_util::rt::TokioIo;

                    let stream = UnixStream::connect(&socket_path)
                        .await
                        .expect("Failed to connect to Unix socket");

                    let io = TokioIo::new(stream);
                    let (mut request_sender, connection) =
                        conn::http1::handshake(io)
                            .await
                            .expect("Failed to handshake");

                    tokio::spawn(async move {
                        if let Err(e) = connection.await {
                            eprintln!("Connection error: {}", e);
                        }
                    });

                    let url = Uri::new(&socket_path, "/test");

                    let request = hyper::Request::builder()
                        .uri(url)
                        .header("Host", "localhost")
                        .body(Empty::<Bytes>::new())
                        .context("Failed to build request")?;

                    let response_body = request_sender
                        .send_request(request)
                        .await
                        .context("Failed to send request")?
                        .into_body()
                        .into_data_stream()
                        .next()
                        .await
                        .context("Failed to read response body")??;

                    let response: TestResponse =
                        serde_json::from_slice(&response_body)
                            .context("Failed to parse response JSON")?;

                    assert_eq!(response.message, "Hello, World!");
                    println!("Client {} received response: {}", i, response.message);
                    anyhow::Ok(())
                })
                .await
                .expect("Client test timed out")
            }));
        }

        for handle in handles {
            handle.await??;
        }

        server_handle.abort();
        let _ = server_handle.await;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    #[cfg(windows)]
    async fn test_serve_ipc_windows_multiple_clients() -> anyhow::Result<()> {
        use hyper::client::conn;
        use hyper_util::rt::TokioIo;
        use tokio::time::{Duration, timeout};

        let router = test_router();
        let path = test_pipe_path("test_named_pipe_win_multi_client");

        let server_handle = tokio::spawn({
            let router = router.clone();
            async move {
                serve_ipc(router, path, None, Default::default())
                    .await?
                    .await
            }
        });

        wait_for_pipe(path).await?;

        let mut handles = vec![];
        for i in 0..3 {
            handles.push(tokio::spawn(async move {
                timeout(Duration::from_secs(5), async {
                    use anyhow::Context;
                    use bytes::Bytes;
                    use futures::StreamExt;
                    use http_body_util::{BodyExt, Empty};
                    let client = open_pipe(path)
                        .await
                        .context("Failed to connect to named pipe")?;

                    let io = TokioIo::new(client);
                    let (mut request_sender, connection) =
                        conn::http1::handshake(io)
                            .await
                            .context("Failed to handshake")?;

                    tokio::spawn(async move {
                        if let Err(e) = connection.await {
                            eprintln!("Connection error: {}", e);
                        }
                    });

                    let request = hyper::Request::builder()
                        .uri("http://localhost/test")
                        .header("Host", "localhost")
                        .body(Empty::<Bytes>::new())
                        .context("Failed to build request")?;

                    let response = request_sender
                        .send_request(request)
                        .await
                        .context("Failed to send request")?;

                    let body = response
                        .into_body()
                        .into_data_stream()
                        .next()
                        .await
                        .context("Failed to read response body")??;

                    let response: TestResponse = serde_json::from_slice(&body)
                        .context("Failed to parse response JSON")?;

                    assert_eq!(response.message, "Hello, World!");
                    println!("Client {} received response: {}", i, response.message);
                    anyhow::Ok(())
                })
                .await
                .expect("Client test timed out")
            }));
        }

        let mut results = vec![];
        for handle in handles {
            results.push(handle.await.unwrap());
        }

        server_handle.abort();
        let _ = server_handle.await;
        results.into_iter().collect()
    }

    #[tokio::test]
    #[traced_test]
    #[cfg(windows)]
    async fn test_serve_ipc_windows_websocket() -> anyhow::Result<()> {
        use futures::SinkExt;
        use tokio_tungstenite::tungstenite::{
            client::IntoClientRequest, protocol::Message,
        };

        let router = test_router_with_websocket();
        let path = test_pipe_path("test_named_pipe_ws");

        let server_handle = tokio::spawn({
            let router = router.clone();
            async move {
                serve_ipc(router, path, None, Default::default())
                    .await?
                    .await
            }
        });

        wait_for_pipe(path).await?;

        let client = match open_pipe(path).await {
            Ok(client) => client,
            Err(e) => {
                server_handle.abort();
                let _ = server_handle.await;
                return Err(e.into());
            }
        };

        let mut request = "ws://localhost/ws".into_client_request()?;
        request
            .headers_mut()
            .insert("Host", "localhost".parse().unwrap());

        let (mut ws_stream, _) =
            tokio_tungstenite::client_async(request, client).await?;

        ws_stream
            .send(Message::Text("Hello WebSocket".into()))
            .await?;

        use futures::StreamExt;
        if let Some(msg) = ws_stream.next().await {
            let msg = msg.expect("Failed to receive message");
            if let Message::Text(text) = msg {
                assert_eq!(text, "Echo: Hello WebSocket");
                println!("Received: {}", text);
            } else {
                panic!("Expected text message");
            }
        }

        ws_stream.send(Message::Close(None)).await?;

        server_handle.abort();
        let _ = server_handle.await;
        Ok(())
    }
}
