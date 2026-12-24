use std::{
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock},
};

use axum::{
    Router, middleware,
    response::Redirect,
    routing::{get, post},
};
use futures::future::BoxFuture;
use http::{Method, header};
use tokio::sync::broadcast::Sender;
use tower_http::{cors::CorsLayer, services::ServeDir, trace::TraceLayer};
use tracing::{error, info};

use crate::{
    GlobalState, RuntimeComponents,
    app::{
        api::{AppState, handlers, ipc, middlewares, websocket},
        logging::LogEvent,
        process::ProcessControl,
    },
    config::config::Controller,
    runner::Runner,
};

pub struct ApiRunner {
    controller_cfg: Controller,
    log_source: Sender<LogEvent>,
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
    global_state: Arc<GlobalState>,
    process: Arc<ProcessControl>,
    cwd: String,

    cancellation_token: tokio_util::sync::CancellationToken,
    task_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl ApiRunner {
    pub(crate) fn new(
        controller_cfg: Controller,
        log_source: Sender<LogEvent>,
        components: Arc<RwLock<Arc<RuntimeComponents>>>,
        global_state: Arc<GlobalState>,
        process: Arc<ProcessControl>,
        cwd: String,
        cancellation_token: Option<tokio_util::sync::CancellationToken>,
    ) -> Self {
        Self {
            controller_cfg,
            log_source,
            components,
            global_state,
            process,
            cwd,
            cancellation_token: cancellation_token.unwrap_or_default(),
            task_handle: Mutex::new(None),
        }
    }
}

impl Drop for ApiRunner {
    fn drop(&mut self) {
        // An embedding host can drop the startup future before it can join us.
        self.cancellation_token.cancel();
    }
}

impl ApiRunner {
    async fn serve(&self) -> Vec<String> {
        let components = self.components.clone();
        let global_state = self.global_state.clone();
        let controller_cfg = self.controller_cfg.clone();
        let cwd = self.cwd.clone();

        let ipc_addr = controller_cfg.external_controller_ipc;
        let tcp_addr = controller_cfg.external_controller;

        let has_secret = controller_cfg
            .secret
            .as_deref()
            .is_some_and(|s| !s.is_empty());
        let origin_policy = Arc::new(middlewares::origin::OriginPolicy::new(
            controller_cfg.cors_allow_origins.as_deref(),
            has_secret,
        ));

        #[cfg(feature = "mcp")]
        let mcp_cors = CorsLayer::new()
            .allow_methods([Method::GET, Method::POST, Method::DELETE])
            .allow_headers([
                header::AUTHORIZATION,
                header::CONTENT_TYPE,
                header::HeaderName::from_static("mcp-protocol-version"),
                header::HeaderName::from_static("mcp-method"),
                header::HeaderName::from_static("mcp-name"),
            ])
            .allow_private_network(controller_cfg.cors_allow_private_network)
            .allow_origin(origin_policy.cors_allow_origin());
        let cors = CorsLayer::new()
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
            ])
            .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE])
            .allow_private_network(controller_cfg.cors_allow_private_network)
            .allow_origin(origin_policy.cors_allow_origin());

        let app_state = Arc::new(AppState {
            log_source_tx: self.log_source.clone(),
            components: components.clone(),
            process: self.process.clone(),
            closing: self.cancellation_token.clone(),
        });
        let cancellation_token = self.cancellation_token.clone();
        #[cfg(feature = "mcp")]
        let mcp_state = controller_cfg.mcp.then(|| {
            super::mcp::McpShared::new(
                &cwd,
                controller_cfg.secret.clone(),
                components.clone(),
            )
            .inspect_err(|e| {
                error!("MCP OAuth disabled, cannot open its state: {e}")
            })
            .ok()
        });
        #[cfg(feature = "mcp")]
        let (mcp_components, log_source) =
            (components.clone(), self.log_source.clone());
        let router = Router::new()
            .route("/", get(handlers::hello::handle))
            .route("/user-stats", get(handlers::user_stats::handle))
            .route("/version", get(handlers::version::handle))
            .route("/memory", get(handlers::memory::handle))
            .route("/restart", post(handlers::restart::handle))
            .route("/upgrade", post(handlers::upgrade::handle))
            .merge(handlers::config::geo_routes(global_state.clone()))
            .nest("/ws", websocket::routes(app_state.clone()))
            .nest(
                "/configs",
                handlers::config::routes(components.clone(), global_state),
            )
            .nest("/rules", handlers::rule::routes())
            .nest("/group", handlers::group::routes(components.clone()))
            .nest("/proxies", handlers::proxy::routes(components.clone()))
            .nest(
                "/providers/proxies",
                handlers::provider::routes(components.clone()),
            )
            .nest(
                "/providers/rules",
                handlers::provider::rule_routes(components.clone()),
            )
            .nest(
                "/connections",
                handlers::connection::routes(components.clone()),
            )
            .nest("/flows", handlers::flows::routes(components.clone()))
            .nest("/cache", handlers::cache::routes(components.clone()))
            .nest("/dns", handlers::dns::routes(components.clone()))
            .nest("/diagnostics", handlers::diagnostic::routes());
        let mut router = router
            .layer(middleware::from_fn(
                middlewares::fix_json_content_type::fix_content_type,
            ))
            .route_layer(cors)
            .with_state(app_state)
            .layer(TraceLayer::new_for_http().make_span_with(
                // No query: it may hold the secret as `token`.
                |req: &axum::extract::Request| {
                    tracing::debug_span!(
                        target: "tower_http::trace::make_span",
                        "request",
                        method = %req.method(),
                        path = req.uri().path(),
                    )
                },
            ));

        #[cfg(feature = "mcp")]
        if let Some(shared) = mcp_state {
            let cancel = cancellation_token.child_token();
            let tools = super::mcp::ClashMcp::new(
                mcp_components,
                router.clone(),
                super::mcp::LogBuffer::spawn(&log_source, cancel.clone()),
            );
            router = router.merge(
                super::mcp::routes(
                    tools,
                    shared,
                    controller_cfg.secret.clone(),
                    cancel,
                )
                .route_layer(mcp_cors),
            );
        }

        if let Some(external_ui) = controller_cfg
            .external_ui
            .filter(|path| !path.trim().is_empty())
        {
            let ui_path = PathBuf::from(&cwd).join(&external_ui);
            // Check if the external-ui directory exists and contains files.
            // If the directory is empty or missing, fall back to the
            // embedded dashboard (when the `dashboard` feature is enabled)
            // so the web UI is always available even on fresh deployments.
            let has_files = ui_path.is_dir()
                && std::fs::read_dir(&ui_path)
                    .map(|mut d| d.next().is_some())
                    .unwrap_or(false);

            if has_files {
                info!("serving external UI from {}", ui_path.display());
                router = router
                    .route("/ui", get(|| async { Redirect::to("/ui/") }))
                    .nest_service("/ui/", ServeDir::new(ui_path));
            } else {
                #[cfg(feature = "dashboard")]
                {
                    info!(
                        "external-ui directory '{}' is empty or missing, falling \
                         back to embedded dashboard",
                        ui_path.display()
                    );
                    use super::embedded_dashboard;
                    router = router
                        .route("/ui", get(|| async { Redirect::to("/ui/") }))
                        .route("/ui/", get(embedded_dashboard::serve_index))
                        .route("/ui/{*path}", get(embedded_dashboard::serve_asset));
                }
                #[cfg(not(feature = "dashboard"))]
                {
                    tracing::warn!(
                        "external-ui directory '{}' is empty or missing and \
                         dashboard feature is not compiled in; UI will not be \
                         available",
                        ui_path.display()
                    );
                }
            }
        } else {
            #[cfg(feature = "dashboard")]
            {
                use super::embedded_dashboard;
                router = router
                    .route("/ui", get(|| async { Redirect::to("/ui/") }))
                    .route("/ui/", get(embedded_dashboard::serve_index))
                    .route("/ui/{*path}", get(embedded_dashboard::serve_asset));
            }
        }

        let mut failures = Vec::new();
        let mut servers = Vec::new();
        let mut bound =
            |kind: &str, addr: &str, result: crate::Result<_>| match result {
                Ok(server) => servers.push(server),
                Err(e) => {
                    error!("{kind} API server on {addr} failed: {e}");
                    failures.push(format!("{kind} API server on {addr}: {e}"));
                }
            };
        if let Some(addr) = tcp_addr {
            let addr = if addr.starts_with(':') {
                info!(
                    "TCP API Server address not supplied, listening on `127.0.0.1`"
                );
                format!("127.0.0.1{addr}")
            } else {
                addr
            };
            let server = super::tcp::serve_tcp(
                addr.clone(),
                router.clone(),
                controller_cfg.secret.clone().unwrap_or_default(),
                controller_cfg.cors_allow_origins.clone(),
                origin_policy,
                cancellation_token.clone(),
            );
            bound("TCP", &addr, server.await);
        }
        if let Some(path) = ipc_addr {
            let server = ipc::serve_ipc(
                router,
                &path,
                #[cfg(windows)]
                controller_cfg.pipe_sddl.as_deref(),
                cancellation_token.clone(),
            );
            bound("IPC", &path, server.await);
        }
        if servers.is_empty() {
            info!("API server: nothing to listen on");
            return failures;
        }

        let handle = tokio::spawn(async move {
            // One server failing leaves the other running.
            let servers =
                futures::future::join_all(servers.into_iter().map(async |server| {
                    if let Err(e) = server.await {
                        error!("{e}");
                    }
                }));
            // Does not wait for open connections: one of them may be
            // asking for the reload that restarts this server.
            tokio::select! {
                _ = servers => {}
                () = cancellation_token.cancelled() => {
                    info!("API server closed");
                }
            }
        });
        *self.lock_task() = Some(handle);
        failures
    }

    /// Whether any server could be started.
    pub(crate) fn is_serving(&self) -> bool {
        self.lock_task().is_some()
    }

    fn lock_task(&self) -> MutexGuard<'_, Option<tokio::task::JoinHandle<()>>> {
        self.task_handle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl Runner for ApiRunner {
    fn start(&self) -> BoxFuture<'_, Vec<String>> {
        Box::pin(self.serve())
    }

    fn shutdown(&self) {
        info!("Shutting down API server");
        self.cancellation_token.cancel();
    }

    fn join(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let handle = self.lock_task().take();
            if let Some(h) = handle {
                let _ = h.await;
            }
        })
    }
}
