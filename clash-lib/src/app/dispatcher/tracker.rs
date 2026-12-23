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
    session::{ConnectStageName, ConnectStageOutcome, ProxyName, Session},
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
        chain: Vec<ProxyName>,
        manager: Arc<Manager>,
        sess: Session,
        rule: Option<&dyn RuleMatcher>,
    ) -> (Self, Receiver<()>) {
        let (close, closed) = channel();
        let attempted = sess.attempted_proxies();
        // A relay can use a proxy twice; it is still one connection for it.
        let mut seen = HashSet::new();
        let quality_proxies = chain
            .iter()
            .filter(|p| seen.insert(*p))
            .filter_map(|p| attempted.iter().find(|(tried, _)| tried == p))
            .cloned()
            .collect();
        let info = Arc::new(TrackerInfo {
            uuid: uuid::Uuid::new_v4(),
            session_holder: sess,
            start_time: chrono::Utc::now(),
            rule: rule.map(|x| x.type_name().to_owned()).unwrap_or_default(),
            rule_payload: rule.map(|x| x.payload()).unwrap_or_default(),
            proxy_chain: chain.iter().map(ToString::to_string).collect(),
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
        error: Option<&(dyn std::error::Error + 'static)>,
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
    use crate::proxy::{Connected, OutboundType};

    /// The successes of each attempt, after one of them led to `chain`.
    fn successes(
        attempts: &[&ProxyName],
        chain: Vec<ProxyName>,
    ) -> Vec<Option<u64>> {
        let manager = Manager::new();
        let sess = Session::default();
        sess.attempted_proxies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(
                attempts
                    .iter()
                    .map(|p| ((*p).clone(), OutboundType::Direct)),
            );
        drop(Tracker::new(chain, manager.clone(), sess, None));
        attempts
            .iter()
            .map(|p| manager.proxy_quality_history(p))
            .map(|h| h.map(|h| h.proxy.successes))
            .collect()
    }

    #[tokio::test]
    async fn a_relay_through_same_named_hops_credits_each_provider() {
        let (a, b) = (
            ProxyName::new("hk", Some("a")),
            ProxyName::new("hk", Some("b")),
        );
        let relay = ProxyName::from("relay");
        let chain =
            Connected::via((), b.clone(), Connected::new((), a.clone()).chain)
                .through(relay.clone())
                .chain;
        assert_eq!(successes(&[&relay, &b, &a], chain), [Some(1); 3]);
    }

    #[tokio::test]
    async fn a_relay_and_its_same_named_hop_are_credited_apart() {
        let hop = ProxyName::new("x", Some("p"));
        let (last, relay) = (ProxyName::from("y"), ProxyName::from("x"));
        let chain =
            Connected::via((), last.clone(), Connected::new((), hop.clone()).chain)
                .through(relay.clone())
                .chain;
        assert_eq!(successes(&[&relay, &last, &hop], chain), [Some(1); 3]);
    }

    #[tokio::test]
    async fn a_failed_retry_of_the_same_name_is_not_credited() {
        let failed = ProxyName::new("hk", Some("a"));
        let connected = ProxyName::new("hk", Some("b"));
        assert_eq!(
            successes(&[&failed, &connected], vec![connected.clone()]),
            [None, Some(1)]
        );
    }

    #[tokio::test]
    async fn a_proxy_twice_in_the_chain_counts_the_connection_once() {
        let manager = Manager::new();
        let [a, b] = ["a", "b"].map(ProxyName::from);
        let sess = Session {
            quality_run: manager.proxy_quality().run(),
            ..Default::default()
        };
        sess.attempted_proxies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend([&a, &b, &a].map(|p| (p.clone(), OutboundType::Socks5)));
        let chain = vec![a.clone(), b.clone(), a.clone()];
        let (tracker, _closed) = Tracker::new(chain, manager.clone(), sess, None);
        tracker.download(10);

        let counts = |proxy: &ProxyName| {
            manager.proxy_quality_history(proxy).map(|h| {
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
