use std::{collections::HashMap, sync::Arc};

use axum::{
    Json, Router,
    extract::{Json as JsonBody, Query, State},
    response::IntoResponse,
    routing::get,
};
use http::StatusCode;
use serde::{Deserialize, Serialize};

use crate::app::api::{
    AppState,
    handlers::{ApiError, utils::TargetQuery},
};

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

#[derive(Serialize)]
struct PreviewResponse {
    target: String,
    rule: Option<HashMap<String, Box<dyn erased_serde::Serialize + Send>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<&'static str>,
}

async fn preview_candidate_rules(
    State(state): State<Arc<AppState>>,
    JsonBody(request): JsonBody<PreviewRequest>,
) -> Result<Json<PreviewResponse>, ApiError> {
    let rules = request
        .rules
        .iter()
        .map(|rule| rule.parse::<crate::config::internal::rule::RuleType>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| ApiError::new(StatusCode::BAD_REQUEST, err.to_string()))?;
    let mut session = request.target.session()?;
    let (target, rule) = state
        .components()
        .router
        .preview_rules(&mut session, rules)
        .await
        .map_err(|err| ApiError::new(StatusCode::BAD_REQUEST, err.to_string()))?;
    Ok(Json(PreviewResponse {
        target,
        rule: rule.map(|entry| entry.as_map()),
        source: Some("candidate"),
    }))
}

async fn preview_rule(
    State(state): State<Arc<AppState>>,
    Query(query): Query<TargetQuery>,
) -> Result<Json<PreviewResponse>, ApiError> {
    let mut session = query.session()?;
    let components = state.components();
    let (target, rule) = components.router.match_route(&mut session).await;
    Ok(Json(PreviewResponse {
        target: target.to_owned(),
        rule: rule.map(|entry| entry.as_map()),
        source: None,
    }))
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
