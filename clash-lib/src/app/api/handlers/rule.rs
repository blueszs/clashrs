use std::{collections::HashMap, sync::Arc};

use axum::{
    Json, Router,
    extract::{Json as JsonBody, Query, State},
    response::IntoResponse,
    routing::get,
};
use serde::Deserialize;
use serde_json::json;

use crate::app::api::{AppState, handlers::utils::TargetQuery};

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(get_rules))
        .route("/preview", get(preview_rule).post(preview_candidate_rules))
}

#[derive(Deserialize)]
struct PreviewRequest {
    #[serde(flatten)]
    target: TargetQuery,
    /// Complete candidate rule list in the same comma-separated format as
    /// configuration rules.
    rules: Vec<String>,
}

async fn preview_candidate_rules(
    State(state): State<Arc<AppState>>,
    JsonBody(request): JsonBody<PreviewRequest>,
) -> impl IntoResponse {
    let rules = match request
        .rules
        .iter()
        .map(|rule| rule.parse::<crate::config::internal::rule::RuleType>())
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(rules) => rules,
        Err(error) => {
            return (axum::http::StatusCode::BAD_REQUEST, error.to_string())
                .into_response();
        }
    };
    let mut session = match request.target.session() {
        Ok(session) => session,
        Err(error) => return error.into_response(),
    };
    match state
        .components()
        .router
        .preview_rules(&mut session, rules)
        .await
    {
        Ok((target, rule)) => Json(json!({
            "target": target,
            "rule": rule.map(|entry| entry.as_map()),
            "source": "candidate",
        }))
        .into_response(),
        Err(error) => {
            (axum::http::StatusCode::BAD_REQUEST, error.to_string()).into_response()
        }
    }
}

async fn preview_rule(
    State(state): State<Arc<AppState>>,
    Query(query): Query<TargetQuery>,
) -> impl IntoResponse {
    let mut session = match query.session() {
        Ok(session) => session,
        Err(error) => return error.into_response(),
    };
    let components = state.components();
    let (target, rule) = components.router.match_route(&mut session).await;
    Json(json!({
        "target": target,
        "rule": rule.map(|entry| entry.as_map()),
    }))
    .into_response()
}

async fn get_rules(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let components = state.components();
    let rules = components.router.get_all_rules();
    let mut r = HashMap::new();
    r.insert(
        "rules",
        rules.iter().map(|r| r.as_map()).collect::<Vec<_>>(),
    );
    axum::response::Json(r)
}
