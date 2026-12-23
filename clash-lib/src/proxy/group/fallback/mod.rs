use async_trait::async_trait;
use std::fmt::Debug;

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
                if publish_event && index > 0 {
                    self.proxy_health.publish_event_rate_limited(
                        format!("proxy.fallback:{}", self.group.name),
                        "proxy.fallback_selected",
                        crate::app::events::EventSeverity::Warning,
                        serde_json::json!({
                            "group": self.group.name,
                            "selected": proxy.name(),
                            "skippedUnhealthy": index,
                        }),
                    );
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
