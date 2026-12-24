use std::sync::{Arc, RwLock};

use tokio::sync::broadcast::Sender;
use tokio_util::sync::CancellationToken;

use super::{
    dispatcher::StatisticsManager, logging::LogEvent,
    outbound::manager::ThreadSafeOutboundManager,
};
use crate::{GlobalState, RuntimeComponents, app::process::ProcessControl};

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

#[derive(Debug, thiserror::Error)]
pub enum ApiServerError {
    #[error(
        "API server is listening on a non-loopback address without a secret. This \
         is insecure!"
    )]
    NoSecret,
    #[error(
        "API server is listening on a non-loopback address without CORS origins \
         configured. This is insecure!"
    )]
    NoCorsOrigins,
    #[error("Cannot remove existing IPC file: {0}")]
    RemoveIpcFile(#[source] std::io::Error),
    #[error("Cannot create IPC dir: {0}")]
    CreateIpcDir(#[source] std::io::Error),
    #[error("Cannot bind on IPC address: {0}")]
    BindIpc(#[source] std::io::Error),
    #[error("Cannot create pipe {0}")]
    CreatePipe(#[source] std::io::Error),
    #[error("IPC only get supported on Unix and Windows")]
    IpcUnsupported,
    #[error("API server error: {0}")]
    Serve(#[source] std::io::Error),
}

pub struct AppState {
    pub log_source_tx: Sender<LogEvent>,
    pub components: Arc<RwLock<Arc<RuntimeComponents>>>,
    pub(crate) global: Arc<GlobalState>,
    pub(crate) process: Arc<ProcessControl>,
    /// Cancelled when this API server stops.
    pub(crate) closing: CancellationToken,
}

impl AppState {
    pub fn statistics_manager(&self) -> Arc<StatisticsManager> {
        self.components().statistics_manager.clone()
    }

    fn outbound_manager(&self) -> ThreadSafeOutboundManager {
        self.components().outbound_manager.clone()
    }

    pub(crate) fn components(&self) -> Arc<RuntimeComponents> {
        self.components
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}
