//! Smart proxy group implementation
//!
//! This module provides an intelligent proxy group that automatically selects
//! the best proxy based on performance metrics, site preferences and
//! adaptive learning algorithms.
//!
//! - [`penalty`] - Proxy penalty system for performance tracking
//! - [`stats`] - Statistics collection and performance metrics
//! - [`state`] - Centralized state management

use async_trait::async_trait;
use std::{collections::HashSet, io, sync::Arc, time::Instant};
use tracing::{debug, info};

use crate::{
    app::{
        dns::ThreadSafeDNSResolver, events::EventSeverity,
        remote_content_manager::ProxyHealth,
    },
    proxy::{
        AnyOutboundHandler, ConnectedStream, ConnectorType, OutboundHandler,
        OutboundType,
        group::{Group, GroupProxyAPIResponse, SelectingGroup},
    },
    session::{Network, Session},
};

pub mod penalty;
pub mod state;
pub mod stats;

pub use state::SmartState;

/// Error type for smart group failures
#[derive(Debug)]
enum SmartError {
    /// No proxy available in the smart group
    NoProxy,
    /// All proxies in the group failed to connect
    AllProxiesFailed(Vec<String>),
}

impl std::fmt::Display for SmartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoProxy => write!(f, "no available proxy in smart group"),
            Self::AllProxiesFailed(names) => {
                write!(f, "all proxies failed: {names:?}")
            }
        }
    }
}

impl std::error::Error for SmartError {}

impl SmartError {
    /// Log the error using the tracing framework
    fn log_error(&self) {
        match self {
            Self::NoProxy => debug!("no available proxy in smart group"),
            Self::AllProxiesFailed(names) => {
                debug!("all proxies failed: {:?}", names)
            }
        }
    }
}

/// Why a smart group picks the proxy it picks for a destination.
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartDecision {
    pub group: String,
    pub site: String,
    pub selected: Option<String>,
    /// `lowest_score`, `site_preference` (the proxy that last connected to
    /// the site, with its stickiness discount), `no_healthy_candidate` or
    /// `no_candidates`.
    pub reason: &'static str,
    /// Best first.
    pub candidates: Vec<SmartCandidate>,
}

/// A member as the smart group scores it. Lower scores are better.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartCandidate {
    pub name: String,
    pub score: f64,
    pub alive: bool,
    /// Grows with each failure and decays over time.
    pub penalty: f64,
    /// Whether the site's stickiness discount applied.
    pub sticky: bool,
    pub site_history: Option<SiteHistory>,
    pub ip_history: Option<SiteHistory>,
}

/// Recent results of one member for one site or IP.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteHistory {
    pub samples: usize,
    pub success_rate: f64,
    pub last_success_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl From<&stats::SiteStats> for SiteHistory {
    fn from(stats: &stats::SiteStats) -> Self {
        Self {
            samples: stats.success_history.len(),
            success_rate: stats.success_rate(),
            last_success_at: stats
                .last_success_secs
                .and_then(|secs| i64::try_from(secs).ok())
                .and_then(|secs| chrono::DateTime::from_timestamp(secs, 0)),
        }
    }
}

#[derive(Default, Clone)]
pub struct HandlerOptions {
    /// Whether UDP is supported
    pub udp: bool,
    /// Maximum retries for failed connections
    pub max_retries: Option<u32>,
    /// How strongly a site keeps its proxy, from 0 to 1
    pub site_stickiness: Option<f64>,
    /// Bandwidth consideration weight
    pub bandwidth_weight: Option<f64>,
}

/// Smart proxy group handler
pub struct Handler {
    group: Group,
    /// Configuration options
    opts: HandlerOptions,
    /// Health checks and metrics
    proxy_health: ProxyHealth,
    /// Centralized state management
    smart_state: Arc<tokio::sync::Mutex<SmartState>>,
}

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmartHandler")
            .field("name", &self.group.name)
            .field("udp", &self.opts.udp)
            .field("max_retries", &self.opts.max_retries)
            .finish()
    }
}

impl Handler {
    /// Create a new smart proxy group handler with persistence support
    pub async fn new(
        group: Group,
        opts: HandlerOptions,
        proxy_health: ProxyHealth,
        cache_store: crate::app::profile::ThreadSafeCacheFile,
    ) -> Self {
        let group_name = group.name.clone();

        info!("{} attempting to load smart stats from cache", group_name);
        let stored_data: Option<state::SmartStateData> =
            cache_store.get_smart_stats(&group_name).await;

        if stored_data.is_some() {
            info!("{} successfully loaded smart stats from cache", group_name);
        } else {
            info!(
                "{} no smart stats found in cache, initializing new state",
                group_name
            );
        }

        let smart_state = SmartState::new_with_imported_data(stored_data);

        let handler = Self {
            group,
            opts,
            proxy_health,
            smart_state: Arc::new(tokio::sync::Mutex::new(smart_state)),
        };

        // Set up periodic persistence for smart_stats
        let cache_store_clone = cache_store;
        let group_name_clone = group_name;
        // Weak + cancellation: stop when the handler is dropped or when a
        // reload stops this configuration. Otherwise the old group's loop
        // would keep running and overwrite the new group's stats under the
        // same name.
        let state_weak = Arc::downgrade(&handler.smart_state);
        let cancel = handler.proxy_health.shutdown_token().child_token();

        tokio::spawn(async move {
            let mut interval =
                tokio::time::interval(tokio::time::Duration::from_secs(30));
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = interval.tick() => {}
                }
                let Some(state) = state_weak.upgrade() else {
                    break;
                };
                let data_to_save = state.lock().await.export_data();
                drop(state);

                if cancel.is_cancelled() {
                    break;
                }
                cache_store_clone
                    .set_smart_stats(&group_name_clone, data_to_save)
                    .await;
            }
        });

        handler
    }

    /// [`Self::best_of`] the members that were not `tried` yet
    async fn pick_smart(
        &self,
        sess: &Session,
        tried: &HashSet<String>,
    ) -> Option<AnyOutboundHandler> {
        let mut proxies = self.group.proxies(true).await;
        proxies.retain(|proxy| !tried.contains(proxy.name()));
        self.best_of(sess, proxies).await
    }

    /// The members that carry UDP, or that can connect through another proxy
    async fn capable(&self, udp: bool, touch: bool) -> Vec<AnyOutboundHandler> {
        let mut proxies = Vec::new();
        for proxy in self.group.proxies(touch).await {
            let capable = if udp {
                proxy.support_udp().await
            } else {
                !matches!(proxy.support_connector().await, ConnectorType::None)
            };
            if capable {
                proxies.push(proxy);
            }
        }
        proxies
    }

    /// The lowest-scored of `proxies`
    async fn best_of(
        &self,
        sess: &Session,
        proxies: Vec<AnyOutboundHandler>,
    ) -> Option<AnyOutboundHandler> {
        let selected = self.scored(sess, proxies).await.into_iter().next()?;
        debug!("{} selected proxy: {}", self.name(), selected.1.name);
        Some(selected.0)
    }

    /// Scores `proxies` for the session's site, best (lowest) first.
    ///
    /// Considers site stickiness, the site's and IP's history (delay,
    /// success rate, trend, stability), penalties and health.
    async fn scored(
        &self,
        sess: &Session,
        proxies: Vec<AnyOutboundHandler>,
    ) -> Vec<(AnyOutboundHandler, SmartCandidate)> {
        let site = sess.destination.host();
        let dest_ip = sess.destination.ip().map(|ip| ip.to_string());

        // Phase 1: fetch health without holding the smart_state lock, so
        // other tasks that need smart_state are not blocked on these awaits.
        let mut metrics_list = Vec::with_capacity(proxies.len());
        for proxy in proxies {
            let health = self.proxy_health.health_metrics(&proxy).await;
            metrics_list.push((proxy, health));
        }

        let site_tuning = self.proxy_health.get_site_tuning(sess);
        let delay_weight = site_tuning.delay_weight.unwrap_or(1.0);
        let packet_loss_weight = site_tuning.packet_loss_weight.unwrap_or(1000.0);
        let rtt_weight = site_tuning.rtt_weight.unwrap_or(1.0);
        let alive_penalty = site_tuning.alive_penalty.unwrap_or(5000.0);
        let bandwidth_weight = self.opts.bandwidth_weight.unwrap_or(0.0);

        // Phase 2: lock smart_state for pure in-memory scoring.
        let mut state_guard = self.smart_state.lock().await;
        state_guard.cleanup_stale_if_due();
        let stickiness = self.opts.site_stickiness.unwrap_or(0.8).clamp(0.0, 1.0);
        let last_used = state_guard.last_used_for(&site);

        let mut candidates = Vec::with_capacity(metrics_list.len());
        for (proxy, health) in metrics_list {
            let name = proxy.name();
            let delay = health
                .last_delay
                .map(|d| d.as_millis_f64())
                .unwrap_or(9999.0);
            let packet_loss = health.packet_loss.unwrap_or(1.0);
            let rtt = health.rtt.unwrap_or(9999.0);
            let alive = health.alive;

            let site_stats = state_guard.get_site_stats(name, &site);
            let ip_stats = dest_ip
                .as_ref()
                .and_then(|ip| state_guard.get_site_stats(name, ip));
            let penalty = state_guard
                .get_penalty(name)
                .map(|p| p.value())
                .unwrap_or(0.0);

            // Trend: improving gets a 10% bonus, degrading a 10% penalty.
            let history_delay = |stats: Option<&stats::SiteStats>| {
                stats
                    .map(|s| {
                        let trend_multiplier = match s.get_trend() {
                            1 => 0.9,
                            -1 => 1.1,
                            _ => 1.0,
                        };
                        s.get_delay_score()
                            * (2.0 - s.success_rate())
                            * trend_multiplier
                    })
                    .unwrap_or(delay)
            };
            // Each point of instability adds 0.5 to the score.
            let stability_penalty = |stats: Option<&stats::SiteStats>| {
                stats.map(|s| s.latency_stability() * 0.5).unwrap_or(0.0)
            };

            let mut score = ((history_delay(site_stats) + history_delay(ip_stats))
                / 2.0)
                * delay_weight
                + packet_loss * packet_loss_weight
                + rtt * rtt_weight
                + stability_penalty(site_stats)
                + stability_penalty(ip_stats)
                + if alive { 0.0 } else { alive_penalty }
                + penalty;

            // Simple heuristic: lower delay suggests better bandwidth
            if bandwidth_weight > 0.0 {
                score += delay * 0.1 * bandwidth_weight;
            }

            let sticky = alive && stickiness > 0.0 && last_used == Some(name);
            if sticky {
                score *= 1.0 - stickiness;
            }

            debug!("{} proxy {} score: {:.1}", self.name(), name, score);
            let candidate = SmartCandidate {
                name: name.to_owned(),
                score,
                alive,
                penalty,
                sticky,
                site_history: site_stats.map(SiteHistory::from),
                ip_history: ip_stats.map(SiteHistory::from),
            };
            candidates.push((proxy, candidate));
        }

        candidates.sort_by(|a, b| a.1.score.total_cmp(&b.1.score));
        candidates
    }

    /// Why the group would pick what it picks for `sess`, from the same
    /// candidates and scores a connection uses.
    pub async fn decision(&self, sess: &Session) -> SmartDecision {
        let proxies = match sess.network {
            Network::Tcp => self.group.proxies(false).await,
            Network::Udp => self.capable(true, false).await,
        };
        let candidates: Vec<_> = self
            .scored(sess, proxies)
            .await
            .into_iter()
            .map(|(_, candidate)| candidate)
            .collect();
        let reason = match candidates.first() {
            None => "no_candidates",
            Some(_) if candidates.iter().all(|c| !c.alive) => "no_healthy_candidate",
            Some(best) if best.sticky => "site_preference",
            Some(_) => "lowest_score",
        };
        SmartDecision {
            group: self.name().to_owned(),
            site: sess.destination.host(),
            selected: candidates.first().map(|c| c.name.clone()),
            reason,
            candidates,
        }
    }

    /// Adaptive retry mechanism with exponential backoff and state updates
    ///
    /// Implements intelligent retry logic that:
    /// - Calculates optimal retry count based on site history
    /// - Uses exponential backoff for retry delays
    /// - Updates performance metrics and penalties
    /// - Tracks site preferences
    /// - Avoids trying the same failed proxy repeatedly
    ///
    /// # Arguments
    /// * `sess` - Session information
    /// * `resolver` - DNS resolver for name resolution
    ///
    /// # Returns
    /// Successful connection stream or error
    async fn adaptive_retry(
        &self,
        sess: &Session,
        resolver: &ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedStream> {
        let site = sess.destination.host();
        let dest_ip = sess.destination.ip().map(|ip| ip.to_string());
        let mut tried = HashSet::new();
        let mut retry_delay = 100; // Initial retry delay in ms
        let started = Instant::now();
        let elapsed_ms =
            || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        // The first and the latest failed member, with the error.
        let mut first_failure: Option<(String, String)> = None;
        let mut last_failure: Option<(String, String)> = None;

        // Calculate adaptive retry configuration
        let max_retries = self.calculate_max_retries(&site).await;
        let mut retries = 0;

        debug!(
            "{} starting adaptive retry for {}, max_retries: {}",
            self.name(),
            site,
            max_retries
        );

        while retries < max_retries {
            match self.pick_smart(sess, &tried).await {
                Some(proxy) => {
                    let name = proxy.name().to_string();
                    // pick_smart already excludes tried proxies, so this
                    // proxy is guaranteed to be new.  Record it now so the
                    // next iteration skips it even if scoring changes.
                    tried.insert(name.clone());
                    if retries == 1
                        && let Some((from, reason)) = &first_failure
                    {
                        self.publish_retry(
                            "proxy.retry_started",
                            EventSeverity::Warning,
                            serde_json::json!({
                                "group": self.name(),
                                "from": from,
                                "to": name,
                                "reason": reason,
                                "attempt": retries + 1,
                                "elapsedMs": elapsed_ms(),
                            }),
                        );
                    }
                    sess.record_proxy_attempt(
                        proxy.as_ref(),
                        self.group.provider_of(&proxy).await,
                    );

                    let start = Instant::now();
                    match proxy.connect_stream(sess, resolver.clone()).await {
                        Ok(stream) => {
                            let delay = start.elapsed().as_secs_f64() * 1000.0;

                            // Update success metrics
                            self.record_success(
                                &name,
                                &site,
                                dest_ip.as_deref(),
                                delay,
                            )
                            .await;

                            debug!(
                                "{} successfully connected to {} via {}, delay: \
                                 {:.2}ms, attempts: {}",
                                self.name(),
                                site,
                                &name,
                                delay,
                                retries + 1
                            );

                            if let Some((from, reason)) = &first_failure {
                                self.publish_retry(
                                    "proxy.retry_succeeded",
                                    EventSeverity::Info,
                                    serde_json::json!({
                                        "group": self.name(),
                                        "from": from,
                                        "to": name,
                                        "reason": reason,
                                        "attempts": retries + 1,
                                        "elapsedMs": elapsed_ms(),
                                    }),
                                );
                            }
                            return Ok(stream);
                        }
                        Err(e) => {
                            debug!(
                                "{} proxy {} connection failed: {}",
                                self.name(),
                                name,
                                e
                            );

                            // Update failure metrics
                            self.record_failure(&name, &site, dest_ip.as_deref())
                                .await;
                            let failure = (name, e.to_string());
                            first_failure.get_or_insert_with(|| failure.clone());
                            last_failure = Some(failure);

                            // Exponential backoff with jitter
                            tokio::time::sleep(std::time::Duration::from_millis(
                                retry_delay,
                            ))
                            .await;
                            retry_delay = (retry_delay * 2).min(5000); // Cap at 5 seconds
                            retries += 1;

                            debug!(
                                "{} retry {} of {} for {}, next delay: {}ms",
                                self.name(),
                                retries,
                                max_retries,
                                site,
                                if retries < max_retries {
                                    retry_delay
                                } else {
                                    0
                                }
                            );
                            continue;
                        }
                    }
                }
                None => {
                    break; // No untried proxy available
                }
            }
        }

        // Only after a retry started: a lone failure is not a retry.
        if tried.len() > 1
            && let (Some((from, _)), Some((to, reason))) =
                (&first_failure, &last_failure)
        {
            self.publish_retry(
                "proxy.retry_exhausted",
                EventSeverity::Error,
                serde_json::json!({
                    "group": self.name(),
                    "from": from,
                    "to": to,
                    "reason": reason,
                    "attempts": retries,
                    "elapsedMs": elapsed_ms(),
                }),
            );
        }

        if tried.is_empty() {
            let error = SmartError::NoProxy;
            error.log_error();
            Err(io::Error::other("no available proxy in smart group"))
        } else {
            let error = SmartError::AllProxiesFailed(tried.into_iter().collect());
            error.log_error();
            Err(io::Error::other(format!(
                "smart proxy selection failed after {retries} retries"
            )))
        }
    }

    /// At most one event of each type per group every few seconds, so a
    /// failing member cannot flood the event stream. Events are dropped by
    /// type, so a start may appear without its end, or an end without its
    /// start.
    fn publish_retry(
        &self,
        event_type: &'static str,
        severity: EventSeverity,
        data: serde_json::Value,
    ) {
        self.proxy_health.publish_event_rate_limited(
            format!("{event_type}:{}", self.name()),
            event_type,
            severity,
            data,
        );
    }

    /// Calculate optimal retry count based on site history
    async fn calculate_max_retries(&self, site: &str) -> u32 {
        let state_guard = self.smart_state.lock().await;

        // Collect site success rate data, filtering out proxies with no
        // history for this site (their success_rate defaults to 1.0 which
        // would skew the average optimistically without real evidence).
        let site_stats: Vec<_> = state_guard
            .site_stats
            .values()
            .filter_map(|stats| stats.get(site))
            .filter(|s| !s.success_history.is_empty())
            .collect();

        let avg_success_rate = if !site_stats.is_empty() {
            site_stats.iter().map(|s| s.success_rate()).sum::<f64>()
                / site_stats.len() as f64
        } else {
            1.0 // Optimistic default for new sites
        };

        drop(state_guard);

        // Use configured max retries or calculate based on site history
        let configured_max = self.opts.max_retries.unwrap_or(0);
        let calculated_max = (3.0 * (2.0 - avg_success_rate)).round() as u32;

        if configured_max > 0 {
            configured_max
        } else {
            calculated_max.clamp(2, 6) // Reasonable bounds
        }
    }

    /// Record successful connection metrics
    async fn record_success(
        &self,
        proxy_name: &str,
        site: &str,
        dest_ip: Option<&str>,
        delay: f64,
    ) {
        let mut state_guard = self.smart_state.lock().await;

        // Record connection result
        state_guard.record_connection_result(proxy_name, site, dest_ip, delay, true);
    }

    /// Record failed connection metrics
    async fn record_failure(
        &self,
        proxy_name: &str,
        site: &str,
        dest_ip: Option<&str>,
    ) {
        let mut state_guard = self.smart_state.lock().await;

        // Record connection result - this will apply penalty and update stats
        state_guard
            .record_connection_result(proxy_name, site, dest_ip, 9999.0, false);
    }
}

impl SelectingGroup for Handler {
    const PROTO: OutboundType = OutboundType::Smart;

    async fn pick(&self, sess: &Session, udp: bool) -> Option<AnyOutboundHandler> {
        let proxies = self.capable(udp, true).await;
        self.best_of(sess, proxies).await
    }

    async fn carries_udp(&self) -> bool {
        self.opts.udp
    }

    /// For the paths without retries and statistics: the next pick must not
    /// prefer a proxy that just failed.
    async fn report(&self, proxy: &str, sess: &Session, connected: bool) {
        if !connected {
            self.smart_state
                .lock()
                .await
                .forget_last_used(proxy, &sess.destination.host());
        }
    }

    async fn open_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedStream> {
        self.adaptive_retry(sess, &resolver).await
    }
}

#[async_trait]
impl GroupProxyAPIResponse for Handler {
    fn group(&self) -> &Group {
        &self.group
    }

    async fn get_active_proxy(&self) -> Option<AnyOutboundHandler> {
        None
    }

    async fn smart_decision(&self, sess: &Session) -> Option<SmartDecision> {
        Some(self.decision(sess).await)
    }
}

#[cfg(test)]
mod selection_tests {
    use std::time::Duration;

    use super::*;
    use crate::{
        app::{
            events::EventPublisher, profile::ThreadSafeCacheFile,
            remote_content_manager::providers::ProviderVehicleType,
        },
        proxy::{
            mocks::{MockDummyOutboundHandler, MockDummyProxyProvider},
            utils::test_utils::noop::NoopResolver,
        },
        session::SocksAddr,
    };

    const SITE: &str = "site.test";

    /// A member that carries UDP and connects through other proxies, or
    /// neither of them.
    fn member(name: &'static str, capable: bool) -> AnyOutboundHandler {
        let mut proxy = MockDummyOutboundHandler::new();
        proxy.expect_name().return_const(name.to_owned());
        proxy.expect_proto().return_const(OutboundType::Shadowsocks);
        proxy.expect_support_udp().return_const(capable);
        proxy.expect_support_connector().returning(move || {
            if capable {
                ConnectorType::All
            } else {
                ConnectorType::None
            }
        });
        proxy
            .expect_connect_datagram()
            .returning(|_, _| Err(io::Error::other("refused")));
        proxy
            .expect_connect_stream()
            .returning(|_, _| Err(io::Error::other("refused")));
        Arc::new(proxy)
    }

    async fn group(site_stickiness: Option<f64>) -> Handler {
        group_of(site_stickiness, true, EventPublisher::default()).await
    }

    async fn group_of(
        site_stickiness: Option<f64>,
        slow_capable: bool,
        events: EventPublisher,
    ) -> Handler {
        let mut provider = MockDummyProxyProvider::new();
        provider.expect_touch().returning(|| ());
        provider
            .expect_vehicle_type()
            .return_const(ProviderVehicleType::Compatible);
        let proxies = [member("slow", slow_capable), member("fast", true)];
        provider.expect_proxies().return_const(proxies.to_vec());
        let health = ProxyHealth::new(
            Arc::new(NoopResolver),
            None,
            false,
            Default::default(),
            events,
        );
        for (proxy, delay) in proxies.iter().zip([100, 50]) {
            health
                .report_delay(proxy, true, Duration::from_millis(delay))
                .await;
        }
        let group = Group {
            name: "smart".to_owned(),
            providers: vec![Arc::new(provider)],
            ..Default::default()
        };
        let opts = HandlerOptions {
            site_stickiness,
            ..Default::default()
        };
        let cache = ThreadSafeCacheFile::new("", false);
        Handler::new(group, opts, health, cache).await
    }

    fn session() -> Session {
        Session {
            destination: SocksAddr::Domain(SITE.to_owned(), 443),
            ..Default::default()
        }
    }

    async fn pick(group: &Handler) -> anyhow::Result<String> {
        let proxy = group.pick_smart(&session(), &HashSet::new()).await;
        let proxy = proxy.ok_or_else(|| anyhow::anyhow!("no proxy"))?;
        Ok(proxy.name().to_owned())
    }

    #[tokio::test]
    async fn a_site_keeps_its_proxy() -> anyhow::Result<()> {
        for (stickiness, expected) in
            [(Some(0.0), "fast"), (None, "slow"), (Some(1.0), "slow")]
        {
            let group = group(stickiness).await;
            assert_eq!(pick(&group).await?, "fast");
            group.record_success("slow", SITE, None, 100.0).await;
            assert_eq!(pick(&group).await?, expected, "{stickiness:?}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_failing_or_dead_proxy_is_not_kept() -> anyhow::Result<()> {
        let failing = group(Some(1.0)).await;
        failing.record_success("slow", SITE, None, 100.0).await;
        failing.record_failure("slow", SITE, None).await;
        assert_eq!(pick(&failing).await?, "fast");

        let dead = group(Some(1.0)).await;
        dead.record_success("slow", SITE, None, 100.0).await;
        let slow = &dead.get_proxies().await[0];
        dead.proxy_health.report_alive(slow, false, None).await;
        assert_eq!(pick(&dead).await?, "fast");
        Ok(())
    }

    /// "slow" sorts after "fast", and all this is within one second.
    #[tokio::test]
    async fn only_the_last_proxy_of_a_site_is_kept() -> anyhow::Result<()> {
        let group = group(None).await;
        let last = async || {
            let state = group.smart_state.lock().await;
            state.last_used_for(SITE).map(str::to_owned)
        };
        group.record_success("slow", SITE, None, 100.0).await;
        group.record_success("fast", SITE, None, 50.0).await;
        assert_eq!(last().await.as_deref(), Some("fast"));
        // A late failure of another proxy changes nothing.
        group.record_failure("slow", SITE, None).await;
        assert_eq!(last().await.as_deref(), Some("fast"));
        // The one before it is not used again when it fails.
        group.record_failure("fast", SITE, None).await;
        assert_eq!(last().await, None);
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_udp_session_ends_the_preference() -> anyhow::Result<()> {
        let group = group(Some(1.0)).await;
        group.record_success("slow", SITE, None, 100.0).await;
        let res = group
            .connect_datagram(&session(), Arc::new(NoopResolver))
            .await;
        assert!(res.is_err());
        assert_eq!(pick(&group).await?, "fast");
        Ok(())
    }

    #[tokio::test]
    async fn members_that_cannot_carry_the_session_are_skipped() -> anyhow::Result<()>
    {
        for (slow_capable, expected) in [(true, "slow"), (false, "fast")] {
            let group =
                group_of(Some(1.0), slow_capable, EventPublisher::default()).await;
            group.record_success("slow", SITE, None, 100.0).await;
            assert_eq!(pick(&group).await?, "slow");
            for udp in [true, false] {
                let proxy = group.pick(&session(), udp).await;
                let name = proxy.as_ref().map(|proxy| proxy.name());
                assert_eq!(name, Some(expected), "udp: {udp}");
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn the_decision_explains_the_pick() -> anyhow::Result<()> {
        let group = group(None).await;
        let decision = group.decision(&session()).await;
        assert_eq!(
            decision.selected.as_deref(),
            Some(pick(&group).await?.as_str())
        );
        assert_eq!(decision.reason, "lowest_score");
        let names: Vec<_> = decision
            .candidates
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(names, ["fast", "slow"]);

        group.record_success("slow", SITE, None, 100.0).await;
        let decision = group.decision(&session()).await;
        assert_eq!(
            decision.selected.as_deref(),
            Some(pick(&group).await?.as_str())
        );
        assert_eq!(decision.reason, "site_preference");
        let slow = decision
            .candidates
            .first()
            .ok_or_else(|| anyhow::anyhow!("no candidates"))?;
        assert!(slow.sticky);
        let history = slow
            .site_history
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no site history"))?;
        assert_eq!(history.samples, 1);
        assert!(history.last_success_at.is_some());

        let udp_only = group_of(None, false, EventPublisher::default()).await;
        let udp = Session {
            network: Network::Udp,
            ..session()
        };
        let decision = udp_only.decision(&udp).await;
        let names: Vec<_> = decision
            .candidates
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(names, ["fast"]);
        Ok(())
    }

    #[tokio::test]
    async fn the_reason_reflects_stickiness_and_health() -> anyhow::Result<()> {
        let unsticky = group(Some(0.0)).await;
        unsticky.record_success("fast", SITE, None, 50.0).await;
        let decision = unsticky.decision(&session()).await;
        assert_eq!(decision.selected.as_deref(), Some("fast"));
        assert_eq!(decision.reason, "lowest_score");

        // Penalties make the dead member win over the healthy one.
        let group = group(None).await;
        let members = group.get_proxies().await;
        group
            .proxy_health
            .report_alive(&members[1], false, None)
            .await;
        for _ in 0..16 {
            group.record_failure("slow", "other.test", None).await;
        }
        let decision = group.decision(&session()).await;
        assert_eq!(decision.selected.as_deref(), Some("fast"));
        assert_eq!(decision.reason, "lowest_score");

        group
            .proxy_health
            .report_alive(&members[0], false, None)
            .await;
        let decision = group.decision(&session()).await;
        assert_eq!(decision.reason, "no_healthy_candidate");
        Ok(())
    }

    #[tokio::test]
    async fn failed_retries_are_published_once_per_interval() -> anyhow::Result<()> {
        let events = EventPublisher::default();
        let group = group_of(None, true, events.clone()).await;
        for _ in 0..2 {
            let res = group
                .adaptive_retry(&session(), &(Arc::new(NoopResolver) as _))
                .await;
            assert!(res.is_err());
        }
        let published = events.reader().replay_after(0).0;
        let types: Vec<_> =
            published.iter().map(|e| e.event_type.as_str()).collect();
        assert_eq!(types, ["proxy.retry_started", "proxy.retry_exhausted"]);
        let exhausted = &published[1].data;
        assert_eq!(exhausted["from"], "fast");
        assert_eq!(exhausted["to"], "slow");
        assert_eq!(exhausted["attempts"], 2);
        Ok(())
    }
}

#[cfg(feature = "shadowsocks")]
#[cfg(all(test, docker_test))]
mod tests {
    use super::*;
    use crate::{
        app::{
            dns::SystemResolver, profile::ThreadSafeCacheFile,
            remote_content_manager::providers::ProviderVehicleType,
        },
        proxy::{
            mocks::MockDummyProxyProvider,
            utils::test_utils::{
                Suite,
                consts::*,
                docker_runner::{
                    DockerTestRunner, DockerTestRunnerBuilder, alloc_docker_port,
                },
                run_test_suites_and_cleanup,
            },
        },
        tests::initialize,
    };
    use tempfile::tempdir;

    // Constants for the mock Shadowsocks server
    const PASSWORD: &str = "FzcLbKs2dY9mhL_smart";
    const CIPHER: &str = "aes-256-gcm";

    // Helper function to get a Shadowsocks Docker runner
    async fn get_ss_runner(port: u16) -> anyhow::Result<DockerTestRunner> {
        let host = format!("0.0.0.0:{}", port);
        DockerTestRunnerBuilder::new()
            .image(IMAGE_SS_RUST)
            .port(port)
            .entrypoint(&["ssserver"])
            .cmd(&["-s", &host, "-m", CIPHER, "-k", PASSWORD, "-U"])
            .build()
            .await
    }

    #[tokio::test]
    async fn test_smart_group_smoke() -> anyhow::Result<()> {
        initialize();
        let ss_port = alloc_docker_port();

        let docker_runner = get_ss_runner(ss_port).await?;

        let ss_opts = crate::proxy::shadowsocks::outbound::HandlerOptions {
            name: "test-ss-for-smart".to_owned(),
            common_opts: Default::default(),
            server: docker_runner
                .container_ip()
                .unwrap_or(LOCAL_ADDR.to_owned()),
            port: ss_port,
            password: PASSWORD.to_owned(),
            cipher: CIPHER.to_owned(),
            plugin: Default::default(),
            udp: true,
        };
        let ss_handler: AnyOutboundHandler =
            Arc::new(crate::proxy::shadowsocks::outbound::Handler::new(ss_opts))
                as _;

        let mut provider = MockDummyProxyProvider::new();
        provider.expect_touch().returning(|| ());
        provider.expect_healthcheck().returning(|| ());
        provider
            .expect_vehicle_type()
            .return_const(ProviderVehicleType::Compatible);
        provider
            .expect_proxies()
            .returning(move || vec![ss_handler.clone()]);
        let group = Group {
            name: "test-smart-group".to_string(),
            providers: vec![Arc::new(provider)],
            ..Default::default()
        };

        // Setup HandlerOptions for Smart group
        let smart_opts = super::HandlerOptions {
            udp: true,
            max_retries: Some(3),
            site_stickiness: None,
            bandwidth_weight: Some(0.1),
        };

        let temp_dir_hdl = tempdir()?;
        let cache_path = temp_dir_hdl.path().join("smart_test_cache.db");
        let cache_store = ThreadSafeCacheFile::new(
            cache_path.to_str().expect("Cache path is not valid UTF-8"),
            false,
        );

        let resolver = SystemResolver::new(false).map_err(|e| {
            anyhow::anyhow!("Failed to create system resolver: {}", e)
        })?;
        let thread_safe_resolver = Arc::new(resolver);

        let proxy_health = ProxyHealth::for_test(thread_safe_resolver.clone());

        let smart_handler_instance =
            super::Handler::new(group, smart_opts, proxy_health, cache_store).await;
        let any_smart_handler: AnyOutboundHandler = Arc::new(smart_handler_instance);

        run_test_suites_and_cleanup(any_smart_handler, docker_runner, Suite::all())
            .await
    }
}
