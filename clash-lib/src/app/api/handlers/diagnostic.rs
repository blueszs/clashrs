use std::{sync::Arc, time::Instant};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    response::IntoResponse,
    routing::get,
};
use serde_json::json;

use crate::app::{
    api::{AppState, handlers::utils::TargetQuery},
    dispatcher::{outbound_handler, proxy_quality::parse_proxy_id, route_session},
};

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/network", get(network_diagnostic))
        .route("/proxies/quality", get(proxy_quality))
        .route("/proxies/quality/{id}", get(proxy_quality_history))
}

async fn proxy_quality(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.statistics_manager().proxy_quality_report())
}

async fn proxy_quality_history(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match parse_proxy_id(&id)
        .and_then(|proxy| state.statistics_manager().proxy_quality_history(&proxy))
    {
        Some(history) => Json(history).into_response(),
        None => axum::http::StatusCode::NOT_FOUND.into_response(),
    }
}

async fn network_diagnostic(
    State(state): State<Arc<AppState>>,
    Query(query): Query<TargetQuery>,
) -> impl IntoResponse {
    let mut session = match query.session() {
        Ok(session) => session,
        Err(error) => return error.into_response(),
    };
    let components = state.components();

    let host = session.destination.host();
    let dns_started = Instant::now();
    let dns_result = components.dns_resolver.resolve(&host, false).await;
    let dns_duration_ms = dns_started.elapsed().as_secs_f64() * 1_000.0;
    let dns_stage = match dns_result {
        Ok(Some(ip)) => json!({
            "name": "dns",
            "status": "success",
            "durationMs": dns_duration_ms,
            "address": ip.to_string(),
        }),
        Ok(None) => json!({
            "name": "dns",
            "status": "no_answer",
            "durationMs": dns_duration_ms,
        }),
        Err(error) => json!({
            "name": "dns",
            "status": "failure",
            "durationMs": dns_duration_ms,
            "error": error.to_string(),
        }),
    };

    let route_started = Instant::now();
    let (target, rule) = route_session(
        &mut session,
        components.dispatcher.get_mode(),
        &components.router,
        &components.default_interface,
        None,
    )
    .await;
    let route_duration_ms = route_started.elapsed().as_secs_f64() * 1_000.0;

    let outbound_started = Instant::now();
    let outbound =
        outbound_handler(&components.outbound_manager, &target, false).await;
    let effective_target = outbound
        .as_ref()
        .map_or_else(|| target.clone(), |proxy| proxy.name().to_owned());
    let status = match &outbound {
        Some(proxy) => {
            match components.outbound_manager.proxy_health_status(proxy).await {
                Some(true) => "healthy",
                Some(false) => "unhealthy",
                None => "unknown",
            }
        }
        None => "not_found",
    };

    Json(json!({
        "host": host,
        "network": session.network.to_string(),
        "stages": [
            dns_stage,
            {
                "name": "route_selection",
                "status": "success",
                "durationMs": route_duration_ms,
                "target": effective_target,
                "rule": rule.map(|entry| entry.as_map()),
            },
            {
                "name": "outbound_health",
                "status": status,
                "durationMs": outbound_started.elapsed().as_secs_f64() * 1_000.0,
                "outbound": effective_target,
                "requestedOutbound": target,
            },
        ],
    }))
    .into_response()
}
