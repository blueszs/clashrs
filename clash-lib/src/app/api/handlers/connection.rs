use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    response::IntoResponse,
    routing::get,
};

use crate::app::api::AppState;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(get_connections).delete(close_all_connection))
        .route(
            "/{id}",
            get(get_connection_diagnostic).delete(close_connection),
        )
}

async fn get_connections(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.statistics_manager().snapshot())
}

async fn close_connection(
    State(state): State<Arc<AppState>>,
    Path(id): Path<uuid::Uuid>,
) -> impl IntoResponse {
    let mgr = state.statistics_manager();
    mgr.close(id);
    format!("connection {id} closed").into_response()
}

async fn get_connection_diagnostic(
    State(state): State<Arc<AppState>>,
    Path(id): Path<uuid::Uuid>,
) -> impl IntoResponse {
    match state.statistics_manager().connection_diagnostic(id) {
        Some(diagnostic) => Json(diagnostic).into_response(),
        None => axum::http::StatusCode::NOT_FOUND.into_response(),
    }
}

async fn close_all_connection(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let mgr = state.statistics_manager();
    mgr.close_all();
    "all connections closed".into_response()
}
