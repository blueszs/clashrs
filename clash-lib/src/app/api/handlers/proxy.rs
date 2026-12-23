use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{Extension, Path, Query, State},
    http::Request,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};

use http::{StatusCode, header};
use serde::{Deserialize, Serialize};

use crate::{
    RuntimeComponents,
    app::{
        api::{
            AppState,
            handlers::{
                ApiError, Message,
                utils::{DelayRequest, group_url_test},
            },
        },
        outbound::manager::ThreadSafeOutboundManager,
    },
    proxy::AnyOutboundHandler,
};

#[derive(Clone)]
pub struct ProxyState {
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
}

impl ProxyState {
    fn components(&self) -> Arc<RuntimeComponents> {
        self.components.read().unwrap().clone()
    }

    fn outbound_manager(&self) -> ThreadSafeOutboundManager {
        self.components().outbound_manager.clone()
    }
}

pub fn routes(
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
) -> Router<Arc<AppState>> {
    let state = ProxyState { components };
    Router::new()
        .route("/", get(get_proxies))
        .nest(
            "/{name}",
            Router::new()
                .route("/", get(get_proxy).put(update_proxy))
                .route("/delay", get(get_proxy_delay))
                .route_layer(middleware::from_fn_with_state(
                    state.clone(),
                    find_proxy_by_name,
                ))
                .with_state(state.clone()),
        )
        .with_state(state)
}

async fn get_proxies(State(state): State<ProxyState>) -> impl IntoResponse {
    let outbound_manager = state.outbound_manager();
    let mut res = HashMap::new();
    let proxies = outbound_manager.get_proxies().await;
    res.insert("proxies".to_owned(), proxies);
    axum::response::Json(res)
}

async fn find_proxy_by_name(
    State(state): State<ProxyState>,
    Path(name): Path<String>,
    mut req: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, ApiError> {
    let components = state.components();
    let outbound_manager = components.outbound_manager.clone();
    let proxy = outbound_manager.get_outbound(&name).await.ok_or_else(|| {
        ApiError::new(StatusCode::NOT_FOUND, format!("proxy {name} not found"))
    })?;
    req.extensions_mut().insert(components);
    req.extensions_mut().insert(outbound_manager);
    req.extensions_mut().insert(proxy);
    Ok(next.run(req).await)
}

pub(super) async fn get_proxy(
    Extension(outbound_manager): Extension<ThreadSafeOutboundManager>,
    Extension(proxy): Extension<AnyOutboundHandler>,
) -> impl IntoResponse {
    axum::response::Json(outbound_manager.get_proxy(&proxy).await)
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct UpdateProxyRequest {
    name: String,
}

async fn update_proxy(
    Extension(components): Extension<Arc<RuntimeComponents>>,
    Extension(proxy): Extension<AnyOutboundHandler>,
    Json(payload): Json<UpdateProxyRequest>,
) -> Result<(StatusCode, Json<Message>), ApiError> {
    let group = proxy.name();
    let ctrl = components
        .outbound_manager
        .get_selector_control(group)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                format!("proxy {group} is not a Select"),
            )
        })?;
    ctrl.select(&payload.name).await.map_err(|err| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            format!(
                "select {} for {group} failed with error: {err}",
                payload.name
            ),
        )
    })?;
    components
        .cache_store
        .set_selected(group, &payload.name)
        .await;
    Ok((
        StatusCode::ACCEPTED,
        Json(Message::new(format!(
            "selected proxy {} for {group}",
            payload.name
        ))),
    ))
}

async fn get_proxy_delay(
    Extension(outbound_manager): Extension<ThreadSafeOutboundManager>,
    Extension(proxy): Extension<AnyOutboundHandler>,
    Query(q): Query<DelayRequest>,
) -> impl IntoResponse {
    if proxy.try_as_group_handler().is_none() {
        return test_delay(&outbound_manager, proxy, &q).await;
    }
    let timeout = Duration::from_millis(q.timeout.into());
    let name = proxy.name().to_owned();
    let result = group_url_test(&outbound_manager, proxy, &q.url, timeout).await;
    delay_response(&name, result)
}

/// Tests one proxy against the requested URL. A group is tested as a whole.
pub(super) async fn test_delay(
    outbound_manager: &ThreadSafeOutboundManager,
    proxy: AnyOutboundHandler,
    q: &DelayRequest,
) -> Response {
    let timeout = Duration::from_millis(q.timeout.into());
    let name = proxy.name().to_owned();
    let result = outbound_manager
        .url_test(&vec![proxy], &q.url, timeout, true)
        .await
        .pop()
        .unwrap_or_else(|| Err(std::io::Error::other("no result")));
    delay_response(&name, result)
}

#[derive(Serialize)]
struct DelayResponse {
    delay: u128,
    overall: u128,
}

fn delay_response(
    name: &str,
    result: std::io::Result<(Duration, Duration)>,
) -> Response {
    let result = result
        .map(|(actual, overall)| {
            Json(DelayResponse {
                delay: actual.as_millis(),
                overall: overall.as_millis(),
            })
        })
        .map_err(|err| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("get delay for {name} failed with error: {err}"),
            )
        });
    ([(header::CONNECTION, "close")], result).into_response()
}
