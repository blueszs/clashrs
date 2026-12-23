use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use tokio::sync::oneshot::{Receiver, channel};
use tracing::debug;

use crate::{
    app::router::RuleMatcher,
    session::{ConnectStageName, ConnectStageOutcome, Session},
};

use super::statistics_manager::{Manager, TrackerInfo};

/// Counts one connection's traffic and lists it in the manager until dropped.
pub struct Tracker {
    manager: Arc<Manager>,
    info: Arc<TrackerInfo>,
    terminal_recorded: AtomicBool,
    first_response_recorded: AtomicBool,
}

impl Tracker {
    /// The receiver resolves when the manager closes the connection.
    pub fn new(
        proxy_chain: Vec<String>,
        manager: Arc<Manager>,
        sess: Session,
        rule: Option<&dyn RuleMatcher>,
    ) -> (Self, Receiver<()>) {
        let (close, closed) = channel();
        let mut quality_proxies = sess.proxies_in_chain(&proxy_chain);
        // A relay can use a proxy twice; it is still one connection for it.
        let mut seen = HashSet::new();
        quality_proxies.retain(|proxy| seen.insert(proxy.id));
        let info = Arc::new(TrackerInfo {
            uuid: uuid::Uuid::new_v4(),
            session_holder: sess,
            start_time: chrono::Utc::now(),
            rule: rule.map(|x| x.type_name().to_owned()).unwrap_or_default(),
            rule_payload: rule.map(|x| x.payload()).unwrap_or_default(),
            proxy_chain,
            quality_proxies,
            ..Default::default()
        });
        manager.track(info.clone(), close);
        (
            Self {
                manager,
                info,
                terminal_recorded: AtomicBool::new(false),
                first_response_recorded: AtomicBool::new(false),
            },
            closed,
        )
    }

    #[cfg(test)]
    pub fn info(&self) -> &Arc<TrackerInfo> {
        &self.info
    }

    /// Bytes the outbound accepted.
    pub fn upload(&self, n: usize) {
        self.info.account_upload(&self.manager, n);
    }

    /// Bytes received from the outbound.
    pub fn download(&self, n: usize) {
        if n > 0 {
            self.response_received();
        }
        self.info.account_download(&self.manager, n);
    }

    /// A reply arrived, even one with no payload such as an empty datagram.
    pub(crate) fn response_received(&self) {
        if self.first_response_recorded.load(Ordering::Relaxed)
            || self.first_response_recorded.swap(true, Ordering::AcqRel)
        {
            return;
        }
        if let Some(offset_ms) = self
            .info
            .session_holder
            .connect_diagnostics
            .record_event_once(
                ConnectStageName::FirstResponseReceived,
                ConnectStageOutcome::Success,
                None,
            )
        {
            self.manager.proxy_quality().record_first_response(
                self.info.session_holder.quality_run,
                &self.info.quality_proxies,
                self.info.uuid,
                offset_ms,
            );
        }
    }

    pub(crate) fn record_terminal(
        &self,
        name: ConnectStageName,
        outcome: ConnectStageOutcome,
        error: Option<String>,
    ) {
        if !self.terminal_recorded.swap(true, Ordering::AcqRel) {
            self.info
                .session_holder
                .connect_diagnostics
                .record_event(name, outcome, error);
        }
    }
}

impl Drop for Tracker {
    fn drop(&mut self) {
        self.record_terminal(
            ConnectStageName::ConnectionClosed,
            ConnectStageOutcome::Closed,
            None,
        );
        debug!("untrack connection: {}", self.info.uuid);
        self.manager.untrack(self.info.uuid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{proxy::OutboundType, session::ProxyRef};

    #[tokio::test]
    async fn a_proxy_twice_in_the_chain_counts_the_connection_once() {
        let manager = Manager::new();
        let [a, b] =
            ["a", "b"].map(|name| ProxyRef::new(name, None, OutboundType::Socks5));
        let sess = Session {
            quality_run: manager.proxy_quality().run(),
            ..Default::default()
        };
        sess.attempted_proxies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend([a.clone(), b.clone(), a.clone()]);
        let chain = ["a", "b", "a"].map(str::to_owned).to_vec();
        let (tracker, _closed) = Tracker::new(chain, manager.clone(), sess, None);
        tracker.download(10);

        let counts = |proxy: &ProxyRef| {
            manager.proxy_quality_history(proxy.id).map(|h| {
                (
                    h.proxy.successes,
                    h.proxy.active_connections,
                    h.proxy.download_total,
                )
            })
        };
        assert_eq!(counts(&a), Some((1, 1, 10)));
        assert_eq!(counts(&b), Some((1, 1, 10)));
        drop(tracker);
        assert_eq!(counts(&a), Some((1, 0, 10)));
    }
}
