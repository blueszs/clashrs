use std::{collections::HashMap, net::IpAddr, sync::Arc, time::Instant};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    response::IntoResponse,
    routing::get,
};
use serde::Serialize;

use crate::app::{
    api::{
        AppState,
        handlers::{ApiError, utils::TargetQuery},
    },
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

/// Unlike `ConnectStage`, reports what each check found.
#[derive(Serialize)]
#[serde(
    tag = "name",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
enum DiagnosticStage {
    Dns {
        status: &'static str,
        duration_ms: f64,
        #[serde(skip_serializing_if = "Option::is_none")]
        address: Option<IpAddr>,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    RouteSelection {
        status: &'static str,
        duration_ms: f64,
        target: String,
        rule: Option<HashMap<String, Box<dyn erased_serde::Serialize + Send>>>,
    },
    OutboundHealth {
        status: &'static str,
        duration_ms: f64,
        outbound: String,
        requested_outbound: String,
    },
}

#[derive(Serialize)]
struct NetworkDiagnostic {
    host: String,
    network: String,
    stages: [DiagnosticStage; 3],
}

async fn network_diagnostic(
    State(state): State<Arc<AppState>>,
    Query(query): Query<TargetQuery>,
) -> Result<Json<NetworkDiagnostic>, ApiError> {
    let mut session = query.session()?;
    let components = state.components();

    let host = session.destination.host();
    let dns_started = Instant::now();
    let dns_result = components.dns_resolver.resolve(&host, false).await;
    let dns_duration_ms = dns_started.elapsed().as_secs_f64() * 1_000.0;
    let (status, address, error) = match dns_result {
        Ok(Some(ip)) => ("success", Some(ip), None),
        Ok(None) => ("no_answer", None, None),
        Err(error) => ("failure", None, Some(error.to_string())),
    };
    let dns_stage = DiagnosticStage::Dns {
        status,
        duration_ms: dns_duration_ms,
        address,
        error,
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

    Ok(Json(NetworkDiagnostic {
        host,
        network: session.network.to_string(),
        stages: [
            dns_stage,
            DiagnosticStage::RouteSelection {
                status: "success",
                duration_ms: route_duration_ms,
                target: effective_target.clone(),
                rule: rule.map(|entry| entry.as_map()),
            },
            DiagnosticStage::OutboundHealth {
                status,
                duration_ms: outbound_started.elapsed().as_secs_f64() * 1_000.0,
                outbound: effective_target,
                requested_outbound: target,
            },
        ],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stages_keep_their_field_names() -> anyhow::Result<()> {
        assert_eq!(
            serde_json::to_value([
                DiagnosticStage::Dns {
                    status: "no_answer",
                    duration_ms: 1.5,
                    address: None,
                    error: None,
                },
                DiagnosticStage::RouteSelection {
                    status: "success",
                    duration_ms: 1.5,
                    target: "DIRECT".into(),
                    rule: None,
                },
                DiagnosticStage::OutboundHealth {
                    status: "unknown",
                    duration_ms: 1.5,
                    outbound: "DIRECT".into(),
                    requested_outbound: "DIRECT".into(),
                },
            ])?,
            serde_json::json!([
                { "name": "dns", "status": "no_answer", "durationMs": 1.5 },
                {
                    "name": "route_selection",
                    "status": "success",
                    "durationMs": 1.5,
                    "target": "DIRECT",
                    "rule": null,
                },
                {
                    "name": "outbound_health",
                    "status": "unknown",
                    "durationMs": 1.5,
                    "outbound": "DIRECT",
                    "requestedOutbound": "DIRECT",
                },
            ])
        );
        Ok(())
    }
}
