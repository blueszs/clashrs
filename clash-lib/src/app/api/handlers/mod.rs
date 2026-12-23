use axum::{
    Json,
    response::{IntoResponse, Response},
};
use http::StatusCode;
use serde::Serialize;

pub mod cache;
pub mod config;
pub mod connection;
pub mod diagnostic;
pub mod dns;
pub mod flows;
pub mod group;
pub mod hello;
pub mod memory;
pub mod provider;
pub mod proxy;
pub mod restart;
pub mod rule;
pub mod upgrade;
pub mod user_stats;
pub mod utils;
pub mod version;

/// The `{"message": ...}` body of errors and simple confirmations.
#[derive(Serialize)]
struct Message {
    message: String,
}

impl Message {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// An error answer of the REST API.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(Message::new(self.message))).into_response()
    }
}

fn not_ready() -> ApiError {
    ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "core is not ready")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn errors_are_json_messages() -> anyhow::Result<()> {
        let response = not_ready().into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response.headers().get(http::header::CONTENT_TYPE),
            Some(&http::HeaderValue::from_static("application/json"))
        );
        let body = axum::body::to_bytes(response.into_body(), 1024).await?;
        assert_eq!(&body[..], br#"{"message":"core is not ready"}"#);
        Ok(())
    }
}
