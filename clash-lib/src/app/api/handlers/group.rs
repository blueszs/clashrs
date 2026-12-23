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

use http::StatusCode;
use tracing::instrument;

use crate::{
    RuntimeComponents,
    app::{
        api::{
            AppState,
            handlers::{
                ApiError,
                proxy::ProxiesResponse,
                utils::{DelayRequest, TargetQuery, group_url_test},
            },
        },
        outbound::manager::ThreadSafeOutboundManager,
    },
    proxy::{AnyOutboundHandler, group::smart::SmartDecision},
};

#[derive(Clone)]
pub struct GroupState {
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
}

impl GroupState {
    fn outbound_manager(&self) -> ThreadSafeOutboundManager {
        self.components.read().unwrap().outbound_manager.clone()
    }
}

pub fn routes(
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
) -> Router<Arc<AppState>> {
    let state = GroupState { components };
    Router::new()
        .route("/", get(get_groups))
        .nest(
            "/{name}",
            Router::new()
                .route("/", get(super::proxy::get_proxy))
                .route("/delay", get(get_group_delay))
                .route("/decision", get(get_smart_decision))
                .route_layer(middleware::from_fn_with_state(
                    state.clone(),
                    find_group_by_name,
                ))
                .with_state(state.clone()),
        )
        .with_state(state)
}

async fn get_groups(State(state): State<GroupState>) -> impl IntoResponse {
    let manager = state.outbound_manager();
    let mut proxies = Vec::new();
    for group in manager.get_groups().await {
        proxies.push(manager.get_proxy(&group).await);
    }
    Json(ProxiesResponse { proxies })
}

async fn find_group_by_name(
    State(state): State<GroupState>,
    Path(name): Path<String>,
    mut req: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, ApiError> {
    let outbound_manager = state.outbound_manager();
    match outbound_manager.get_outbound(&name).await {
        Some(proxy) if proxy.try_as_group_handler().is_some() => {
            req.extensions_mut().insert(outbound_manager);
            req.extensions_mut().insert(proxy);
            Ok(next.run(req).await)
        }
        Some(_) => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("proxy {name} is not a group"),
        )),
        None => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("group {name} not found"),
        )),
    }
}

#[instrument(skip_all, fields(name = %proxy.name()))]
async fn get_group_delay(
    Extension(outbound_manager): Extension<ThreadSafeOutboundManager>,
    Extension(proxy): Extension<AnyOutboundHandler>,
    Query(q): Query<DelayRequest>,
) -> Result<Json<HashMap<String, u128>>, ApiError> {
    let timeout = Duration::from_millis(q.timeout.into());
    let name = proxy.name().to_owned();

    let (actual, _) = group_url_test(&outbound_manager, proxy, &q.url, timeout)
        .await
        .map_err(|err| ApiError::new(StatusCode::BAD_REQUEST, err.to_string()))?;
    Ok(Json(HashMap::from([(name, actual.as_millis())])))
}

/// Why a smart group picks the proxy it picks for a destination, when a rule
/// sends the connection to the group itself. Behind another hop of a relay,
/// a group only considers members that can connect through that hop.
async fn get_smart_decision(
    Extension(proxy): Extension<AnyOutboundHandler>,
    Query(target): Query<TargetQuery>,
) -> Result<Json<SmartDecision>, ApiError> {
    let sess = target.session()?;
    let group = proxy
        .try_as_group_handler()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not a group"))?;
    group.smart_decision(&sess).await.map(Json).ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("group {} is not a smart group", proxy.name()),
        )
    })
}
