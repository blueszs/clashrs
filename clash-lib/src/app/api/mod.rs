use std::sync::{Arc, RwLock};

use tokio::sync::broadcast::Sender;
use tokio_util::sync::CancellationToken;

use super::{dispatcher::StatisticsManager, logging::LogEvent};
use crate::{RuntimeComponents, app::process::ProcessControl};

#[cfg(feature = "dashboard")]
mod embedded_dashboard;
pub(crate) mod handlers;
mod ipc;
#[cfg(feature = "mcp")]
mod mcp;
mod middlewares;
mod runner;
mod tcp;
mod websocket;

pub use runner::ApiRunner;

pub struct AppState {
    pub log_source_tx: Sender<LogEvent>,
    pub components: Arc<RwLock<Arc<RuntimeComponents>>>,
    pub(crate) process: Arc<ProcessControl>,
    /// Cancelled when this API server stops.
    pub(crate) closing: CancellationToken,
}

impl AppState {
    pub fn statistics_manager(&self) -> Arc<StatisticsManager> {
        self.components.read().unwrap().statistics_manager.clone()
    }

    pub(crate) fn components(&self) -> Arc<RuntimeComponents> {
        self.components
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}
