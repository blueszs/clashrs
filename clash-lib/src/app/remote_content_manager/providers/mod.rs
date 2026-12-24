use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{
    fmt::{Display, Formatter},
    io,
    sync::Arc,
};

pub mod fetcher;
pub mod file_vehicle;
pub mod http_vehicle;
pub mod inbound_provider;
pub mod proxy_provider;
pub mod rule_provider;

#[cfg(test)]
use mockall::automock;

/// Provider content that is not valid YAML of the expected shape.
#[derive(Debug, thiserror::Error)]
#[error("{kind} provider {name} parse error: {source}")]
pub struct ParseError {
    kind: &'static str,
    name: String,
    #[source]
    source: Box<dyn std::error::Error + Send + Sync>,
}

impl ParseError {
    pub fn new(
        kind: &'static str,
        name: &str,
        source: impl Into<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Self {
        Self {
            kind,
            name: name.to_owned(),
            source: source.into(),
        }
    }
}

#[derive(Deserialize, PartialEq, Clone, Copy, Debug)]
pub enum ProviderVehicleType {
    File,
    Http,
    Compatible,
    Inline, /* InlineRuleProvider doesn't have a vehicle type, but we use it for
             * compatibility */
}

impl Display for ProviderVehicleType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            ProviderVehicleType::File => write!(f, "File"),
            ProviderVehicleType::Http => write!(f, "HTTP"),
            ProviderVehicleType::Compatible => write!(f, "Compatible"),
            ProviderVehicleType::Inline => write!(f, "Inline"),
        }
    }
}

pub type ThreadSafeProviderVehicle = Arc<dyn ProviderVehicle + Send + Sync>;

#[cfg_attr(test, automock)]
#[async_trait]
pub trait ProviderVehicle {
    async fn read(&self) -> io::Result<Vec<u8>>;
    fn path(&self) -> &str;
    fn typ(&self) -> ProviderVehicleType;
}

pub enum ProviderType {
    Proxy,
    Rule,
}
impl Display for ProviderType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            ProviderType::Proxy => write!(f, "Proxy"),
            ProviderType::Rule => write!(f, "Rule"),
        }
    }
}

/// either Proxy or Rule provider
#[async_trait]
pub trait Provider {
    fn name(&self) -> &str;
    fn vehicle_type(&self) -> ProviderVehicleType;
    fn typ(&self) -> ProviderType;
    async fn initialize(&self) -> io::Result<()>;
    async fn update(&self) -> io::Result<()>;

    /// Describes the provider in API responses.
    async fn info(&self) -> ProviderInfo;
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub typ: String,
    pub vehicle_type: String,
    /// Not set for providers that load nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
    /// Rule providers only, like the fields below.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub behavior: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_count: Option<u64>,
}

impl ProviderInfo {
    fn new(provider: &(impl Provider + ?Sized)) -> Self {
        Self {
            name: provider.name().to_owned(),
            typ: provider.typ().to_string(),
            vehicle_type: provider.vehicle_type().to_string(),
            updated_at: None,
            behavior: None,
            format: None,
            rule_count: None,
        }
    }
}
