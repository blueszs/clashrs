use std::{collections::HashMap, io, sync::Arc};

use tokio::sync::RwLock;

use crate::{
    config::internal::proxy::PROXY_DIRECT,
    proxy::{AnyOutboundHandler, direct},
};

pub type OutboundHandlerRegistry = Arc<RwLock<HashMap<String, AnyOutboundHandler>>>;

/// The one handler for the built-in DIRECT.
pub(crate) static DIRECT: std::sync::LazyLock<AnyOutboundHandler> =
    std::sync::LazyLock::new(|| {
        Arc::new(direct::Handler::new(PROXY_DIRECT)) as AnyOutboundHandler
    });

/// DIRECT works even if the registry is empty. Any other name passed config
/// validation, so a miss means its group is not loaded yet: fail rather than
/// dial around it.
pub async fn find_outbound(
    registry: &OutboundHandlerRegistry,
    name: &str,
) -> io::Result<AnyOutboundHandler> {
    if let Some(h) = registry.read().await.get(name).cloned() {
        return Ok(h);
    }
    if name == PROXY_DIRECT {
        return Ok(DIRECT.clone());
    }
    Err(io::Error::new(
        io::ErrorKind::NotConnected,
        format!("proxy {name} is not loaded yet"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_unloaded_proxy_fails_instead_of_dialing_direct() {
        let err = find_outbound(&Default::default(), "auto").await.err();
        assert_eq!(err.map(|e| e.kind()), Some(io::ErrorKind::NotConnected));
    }
}
