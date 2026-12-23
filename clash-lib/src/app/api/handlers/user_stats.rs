use std::{collections::HashMap, sync::Arc};

use axum::{Json, extract::State};

use crate::app::{api::AppState, dispatcher::UserTraffic};

/// `GET /user-stats`
///
/// Returns per-`inboundUser` traffic accumulated since the last call, then
/// resets all counters.  Intended for FAC to poll periodically (≤ every 60 s).
///
/// Response: `{ "<user_id>": { "upload": <bytes>, "download": <bytes> }, … }`
pub async fn handle(
    State(state): State<Arc<AppState>>,
) -> Json<HashMap<String, UserTraffic>> {
    Json(state.statistics_manager().drain_user_stats())
}
