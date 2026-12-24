use std::sync::Arc;

use axum::{
    Router, extract::State, http::StatusCode, response::IntoResponse, routing::post,
};

use super::ApiError;
use crate::app::api::AppState;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/fakeip/flush", post(flush_fakeip))
        .route("/dns/flush", post(flush_dns))
}

async fn flush_fakeip(
    State(state): State<Arc<AppState>>,
) -> Result<StatusCode, ApiError> {
    let resolver = state.components().dns_resolver.clone();
    if !resolver.fake_ip_enabled() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "fakeip is not enabled",
        ));
    }
    resolver.flush_fakeip().await;
    Ok(StatusCode::NO_CONTENT)
}

async fn flush_dns(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let resolver = state.components().dns_resolver.clone();
    resolver.clear_cache().await;
    StatusCode::NO_CONTENT.into_response()
}
