use async_trait::async_trait;
use std::{
    fmt::Debug,
    sync::{Mutex, PoisonError},
    time::Instant,
};

use crate::{
    app::remote_content_manager::ProxyHealth,
    proxy::{
        AnyOutboundHandler, OutboundType,
        group::{Group, GroupProxyAPIResponse, SelectingGroup},
    },
    session::Session,
};

pub struct Handler {
    group: Group,
    proxy_health: ProxyHealth,
    /// Set while connections go to a member other than the first.
    degraded: Mutex<Option<Degraded>>,
}

struct Degraded {
    /// The member connections went to last.
    node: String,
    since: Instant,
}

impl Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fallback")
            .field("name", &self.group.name)
            .finish()
    }
}

impl Handler {
    pub fn new(group: Group, proxy_health: ProxyHealth) -> Self {
        Self {
            group,
            proxy_health,
            degraded: Mutex::new(None),
        }
    }

    async fn find_alive_proxy(
        &self,
        touch: bool,
        publish_event: bool,
    ) -> Option<AnyOutboundHandler> {
        let proxies = self.group.proxies(touch).await;
        for (index, proxy) in proxies.iter().enumerate() {
            if self.proxy_health.alive(proxy).await {
                if publish_event {
                    self.track_selection(index, proxy.name());
                }
                return Some(proxy.clone());
            }
        }
        if publish_event && let Some(proxy) = proxies.first() {
            self.proxy_health.publish_event_rate_limited(
                format!("proxy.fallback:{}", self.group.name),
                "proxy.fallback_selected",
                crate::app::events::EventSeverity::Error,
                serde_json::json!({
                    "group": self.group.name,
                    "selected": proxy.name(),
                    "reason": "all_candidates_unhealthy",
                }),
            );
        }
        proxies.first().cloned()
    }

    /// Publishes `proxy.fallback_selected` for a healthy member other than the
    /// first, and `proxy.fallback_recovered` when connections return to the
    /// first. Both under the lock, so events keep the order of the changes.
    fn track_selection(&self, index: usize, selected: &str) {
        let mut degraded =
            self.degraded.lock().unwrap_or_else(PoisonError::into_inner);
        if index > 0 {
            match degraded.as_mut() {
                Some(degraded) => selected.clone_into(&mut degraded.node),
                None => {
                    *degraded = Some(Degraded {
                        node: selected.to_owned(),
                        since: Instant::now(),
                    });
                }
            }
            self.proxy_health.publish_event_rate_limited(
                format!("proxy.fallback:{}", self.group.name),
                "proxy.fallback_selected",
                crate::app::events::EventSeverity::Warning,
                serde_json::json!({
                    "group": self.group.name,
                    "selected": selected,
                    "skippedUnhealthy": index,
                }),
            );
            return;
        }
        let Some(recovered) = degraded.take() else {
            return;
        };
        self.proxy_health.publish_event_rate_limited(
            format!("proxy.fallback_recovered:{}", self.group.name),
            "proxy.fallback_recovered",
            crate::app::events::EventSeverity::Info,
            serde_json::json!({
                "group": self.group.name,
                "from": recovered.node,
                "to": selected,
                "reason": "primary_healthy",
                "degradedMs": u64::try_from(recovered.since.elapsed().as_millis())
                    .unwrap_or(u64::MAX),
            }),
        );
    }
}

impl SelectingGroup for Handler {
    const PROTO: OutboundType = OutboundType::Fallback;

    async fn pick(&self, _: &Session, _udp: bool) -> Option<AnyOutboundHandler> {
        self.find_alive_proxy(true, true).await
    }
}

#[async_trait]
impl GroupProxyAPIResponse for Handler {
    fn group(&self) -> &Group {
        &self.group
    }

    async fn get_active_proxy(&self) -> Option<AnyOutboundHandler> {
        self.find_alive_proxy(false, false).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::{
        app::{
            events::EventPublisher,
            remote_content_manager::providers::ProviderVehicleType,
        },
        proxy::{
            mocks::{MockDummyOutboundHandler, MockDummyProxyProvider},
            utils::test_utils::noop::NoopResolver,
        },
    };

    fn member(name: &'static str) -> AnyOutboundHandler {
        let mut proxy = MockDummyOutboundHandler::new();
        proxy.expect_name().return_const(name.to_owned());
        Arc::new(proxy)
    }

    #[tokio::test]
    async fn returning_to_the_first_member_is_published_once() -> anyhow::Result<()>
    {
        let events = EventPublisher::default();
        let health = ProxyHealth::new(
            Arc::new(NoopResolver),
            None,
            false,
            Default::default(),
            events.clone(),
        );
        let proxies = [member("primary"), member("backup")];
        let mut provider = MockDummyProxyProvider::new();
        provider.expect_touch().returning(|| ());
        provider
            .expect_vehicle_type()
            .return_const(ProviderVehicleType::Compatible);
        provider.expect_proxies().return_const(proxies.to_vec());
        let group = Handler::new(
            Group {
                name: "fallback".to_owned(),
                providers: vec![Arc::new(provider)],
                ..Default::default()
            },
            health.clone(),
        );
        let recovered = || {
            events
                .reader()
                .replay_after(0)
                .0
                .into_iter()
                .filter(|e| e.event_type == "proxy.fallback_recovered")
                .collect::<Vec<_>>()
        };

        // With every member down, connections stay on the first one.
        for alive in [false, true] {
            for proxy in &proxies {
                health.report_alive(proxy, alive, None).await;
            }
            group.pick(&Session::default(), false).await;
        }
        assert!(recovered().is_empty());

        health.report_alive(&proxies[0], false, None).await;
        group.pick(&Session::default(), false).await;
        assert!(recovered().is_empty());

        health.report_alive(&proxies[0], true, None).await;
        for _ in 0..2 {
            group.pick(&Session::default(), false).await;
        }
        let recovered = recovered();
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].data["from"], "backup");
        assert_eq!(recovered[0].data["to"], "primary");
        Ok(())
    }
}
