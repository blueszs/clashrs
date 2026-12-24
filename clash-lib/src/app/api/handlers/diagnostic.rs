use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::get,
};
use futures::{FutureExt, TryFutureExt};
use serde::Serialize;
use tokio::io::AsyncWriteExt;

use crate::{
    app::{
        api::{
            AppState,
            handlers::{ApiError, utils::TargetQuery},
        },
        dispatcher::{
            outbound_handler, proxy_quality::parse_proxy_id, reverse_lookup,
            route_session,
        },
        router::RuleInfo,
    },
    session::{ConnectStage, ConnectStageName, Network, ProxyName},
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
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// How long the network diagnostic waits for the outbound to connect.
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Serialize)]
struct NetworkDiagnostic {
    host: String,
    network: String,
    /// The outbound that the rules select.
    target: String,
    rule: Option<RuleInfo>,
    /// The proxies connected through, as in `/connections`.
    chains: Vec<ProxyName>,
    stages: Vec<ConnectStage>,
}

/// Connects to the target as a client's connection would. Proxies that do not
/// report whether they reached it count as connected once they are.
async fn network_diagnostic(
    State(state): State<Arc<AppState>>,
    Query(query): Query<TargetQuery>,
) -> Result<Json<NetworkDiagnostic>, ApiError> {
    let mut session = query.session()?;
    let components = state.components();
    let diagnostics = session.connect_diagnostics.clone();
    let Some(destination) =
        reverse_lookup(&components.dns_resolver, &session.destination).await
    else {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("no domain for fake IP {}", session.destination),
        ));
    };
    // IP rules see the original address of UDP, but never a fake one.
    if session.network == Network::Udp && !components.dns_resolver.fake_ip_enabled()
    {
        session.resolved_ip = session.destination.ip();
    }
    session.destination = destination;
    session.so_mark = components.outbound_manager.routing_mark();

    let routing_started = Instant::now();
    let (target, rule) = route_session(
        &mut session,
        components.dispatcher.get_mode(),
        &components.router,
        &components.default_interface,
        None,
    )
    .await;
    let outbound =
        outbound_handler(&components.outbound_manager, &target, false).await;
    diagnostics.record(
        ConnectStageName::RouteSelection,
        routing_started,
        &outbound
            .as_ref()
            .map(drop)
            .ok_or_else(|| io::Error::other("no outbound selected")),
    );

    let mut chains = vec![];
    if let Some(outbound) = outbound {
        let resolver = components.dns_resolver.clone();
        let dial_started = Instant::now();
        let (stage, dial) = match session.network {
            Network::Tcp => (
                ConnectStageName::OutboundConnect,
                outbound
                    .connect_stream(&session, resolver)
                    .and_then(async |mut connected| {
                        // Some protocols send their request with the first
                        // write.
                        let _none = connected.io.write(&[]).await?;
                        connected.io.flush().await?;
                        Ok(connected.chain)
                    })
                    .boxed(),
            ),
            Network::Udp => (
                ConnectStageName::UdpAssociation,
                outbound
                    .connect_datagram(&session, resolver)
                    .map_ok(|connected| connected.chain)
                    .boxed(),
            ),
        };
        let result = tokio::time::timeout(DIAL_TIMEOUT, dial)
            .await
            .unwrap_or_else(|_| {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("timed out after {} s", DIAL_TIMEOUT.as_secs()),
                ))
            });
        diagnostics.record(stage, dial_started, &result.map(|chain| chains = chain));
    }

    Ok(Json(NetworkDiagnostic {
        host: session.destination.host(),
        network: session.network.to_string(),
        target,
        rule: rule.map(|entry| entry.info()),
        chains,
        stages: diagnostics.snapshot(),
    }))
}
