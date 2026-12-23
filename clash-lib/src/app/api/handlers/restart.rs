use std::sync::Arc;

use axum::{Json, extract::State};
use http::StatusCode;
use serde::Serialize;

use super::ApiError;
use crate::app::{api::AppState, process};

#[derive(Serialize)]
pub struct RestartResponse {
    status: &'static str,
}

/// Neither endpoint may change an embedding host or promise a restart
/// before the main loop can take responsibility for it.
pub(super) fn refuse_process_change(state: &AppState) -> Result<(), ApiError> {
    if !state.process.standalone() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not available when clash-rs is embedded",
        ));
    }
    let ready = state
        .components
        .read()
        .is_ok_and(|components| components.is_ready());
    if ready {
        Ok(())
    } else {
        Err(super::not_ready())
    }
}

pub async fn handle(
    State(state): State<Arc<AppState>>,
) -> Result<Json<RestartResponse>, ApiError> {
    refuse_process_change(&state)?;
    let control = &state.process;
    // Held until the restart is scheduled, so that no upgrade starts in
    // between.
    let Some(_executable) = control.try_lock_executable() else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "an upgrade is in progress",
        ));
    };
    // Everything is stopped before starting it again, so refuse up front what
    // would fail then.
    let exe = process::executable().map_err(|e| {
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
    })?;
    if !exe.is_file() {
        return Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("cannot restart: {} not found", exe.display()),
        ));
    }
    control.schedule_restart();
    Ok(Json(RestartResponse { status: "ok" }))
}
