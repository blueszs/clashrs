use axum::Json;
use serde::Serialize;

#[derive(Serialize)]
pub struct Hello {
    hello: &'static str,
}

pub async fn handle() -> Json<Hello> {
    Json(Hello { hello: "clash-rs" })
}
