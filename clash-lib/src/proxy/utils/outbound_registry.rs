use std::{
    collections::HashMap,
    io,
    sync::{Arc, Weak},
};

use tokio::sync::RwLock;

use crate::{
    config::internal::proxy::PROXY_DIRECT,
    proxy::{AnyOutboundHandler, direct},
};

pub type OutboundHandlerRegistry = Arc<RwLock<HashMap<String, AnyOutboundHandler>>>;
pub type WeakOutboundHandlerRegistry =
    Weak<RwLock<HashMap<String, AnyOutboundHandler>>>;

/// The one handler for the built-in DIRECT.
pub(crate) static DIRECT: std::sync::LazyLock<AnyOutboundHandler> =
    std::sync::LazyLock::new(|| {
        Arc::new(direct::Handler::new(PROXY_DIRECT)) as AnyOutboundHandler
    });

/// DIRECT works even if the registry is empty or dropped. Any other name passed
/// config validation, so a miss means its group is not loaded yet (or the
/// configuration was replaced): fail rather than dial around it.
pub async fn find_outbound(
    registry: &WeakOutboundHandlerRegistry,
    name: &str,
) -> io::Result<AnyOutboundHandler> {
    if let Some(registry) = registry.upgrade()
        && let Some(h) = registry.read().await.get(name).cloned()
    {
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
        let err = find_outbound(&Weak::new(), "auto").await.err();
        assert_eq!(err.map(|e| e.kind()), Some(io::ErrorKind::NotConnected));
    }

    #[tokio::test]
    async fn dropped_registry_resolves_direct_and_rejects_named_proxy()
    -> io::Result<()> {
        let registry: OutboundHandlerRegistry = Default::default();
        registry
            .write()
            .await
            .insert("proxy".to_owned(), DIRECT.clone());
        let weak = Arc::downgrade(&registry);
        assert!(find_outbound(&weak, "proxy").await.is_ok());

        drop(registry);
        assert_eq!(
            find_outbound(&weak, PROXY_DIRECT).await?.name(),
            PROXY_DIRECT
        );
        let err = find_outbound(&weak, "proxy").await.err();
        assert_eq!(err.map(|e| e.kind()), Some(io::ErrorKind::NotConnected));
        Ok(())
    }
}
