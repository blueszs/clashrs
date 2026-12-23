use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Json as JsonBody, Query, State},
    routing::get,
};
use http::StatusCode;
use serde::{Deserialize, Serialize};

use crate::app::{
    api::{
        AppState,
        handlers::{ApiError, utils::TargetQuery},
    },
    router::RuleInfo,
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
    rule: Option<RuleInfo>,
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
        rule: rule.map(|entry| entry.info()),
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
        rule: rule.map(|entry| entry.info()),
        source: None,
    }))
}

#[derive(Serialize)]
pub(super) struct RulesResponse<T> {
    pub rules: Vec<T>,
}

async fn get_rules(
    State(state): State<Arc<AppState>>,
) -> Json<RulesResponse<RuleInfo>> {
    let components = state.components();
    let rules = components.router.get_all_rules();
    Json(RulesResponse {
        rules: rules.iter().map(|rule| rule.info()).collect(),
    })
}
