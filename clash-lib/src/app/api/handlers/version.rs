use axum::Json;
use serde::Serialize;

#[derive(Serialize)]
pub struct Version {
    version: &'static str,
    meta: bool,
    #[serde(skip_serializing_if = "str::is_empty")]
    commit: &'static str,
}

pub async fn handle() -> Json<Version> {
    Json(Version {
        version: env!("CLASH_VERSION_OVERRIDE"),
        meta: false,
        commit: env!("CLASH_GIT_SHA_SHORT"),
    })
}
