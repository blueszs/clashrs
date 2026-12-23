use std::{
    io,
    sync::{Arc, atomic::Ordering::Relaxed},
    time::Duration,
};

use hickory_net::NetError;
use hickory_proto::{op, rr};
use portable_atomic::AtomicU64;

use crate::app::dns::{
    QueryTypeCounts, ResolverStats, ThreadSafeDNSClient, Upstream, UpstreamStats,
    helper::is_server_failure,
};

#[derive(Default)]
pub(super) struct ResolverCounters {
    a_queries: AtomicU64,
    aaaa_queries: AtomicU64,
    other_queries: AtomicU64,
    pub cache_hits: AtomicU64,
    upstream_queries: AtomicU64,
    failures: AtomicU64,
    timeouts: AtomicU64,
    nxdomain: AtomicU64,
    servfail: AtomicU64,
    pub fallback_queries: AtomicU64,
    upstream_duration_us_total: AtomicU64,
    upstream_durations: LatencyHistogram,
    /// One per distinct nameserver this resolver was built with.
    upstreams: Vec<UpstreamCounters>,
}

impl ResolverCounters {
    /// Counts exchanges with `clients`. Clients with the same configuration,
    /// such as one nameserver listed in several policies, share a row.
    pub fn track(&mut self, clients: &[ThreadSafeDNSClient]) {
        for client in clients {
            let upstream = client.upstream();
            if let Some(same) =
                self.upstreams.iter_mut().find(|u| u.upstream == upstream)
            {
                same.clients.push(client.clone());
                continue;
            }
            let id = &upstream.id;
            let namesakes = self
                .upstreams
                .iter()
                .filter(|u| u.upstream.id == *id)
                .count();
            // The path that tells two DoH nameservers apart may be a secret.
            let name = match namesakes {
                0 => id.clone(),
                n => format!("{id} ({})", n + 1),
            };
            self.upstreams.push(UpstreamCounters {
                name,
                upstream,
                clients: vec![client.clone()],
                successes: Default::default(),
                failures: Default::default(),
                timeouts: Default::default(),
                duration_us_total: Default::default(),
            });
        }
    }

    pub fn note_attempt(
        &self,
        client: &ThreadSafeDNSClient,
        result: &anyhow::Result<op::Message>,
        elapsed: Duration,
    ) {
        if let Some(upstream) = self
            .upstreams
            .iter()
            .find(|u| u.clients.iter().any(|c| Arc::ptr_eq(c, client)))
        {
            upstream.record(result, elapsed);
        }
    }

    pub fn note_query(&self, query: &op::Query) {
        let counter = match query.query_type() {
            rr::RecordType::A => &self.a_queries,
            rr::RecordType::AAAA => &self.aaaa_queries,
            _ => &self.other_queries,
        };
        counter.fetch_add(1, Relaxed);
    }

    /// Returns whether the resolution failed.
    pub fn note_resolution(
        &self,
        result: &anyhow::Result<op::Message>,
        elapsed: Duration,
    ) -> bool {
        self.upstream_queries.fetch_add(1, Relaxed);
        self.upstream_duration_us_total
            .fetch_add(micros(elapsed), Relaxed);
        self.upstream_durations.record(elapsed);
        if let Ok(msg) = result {
            match msg.metadata.response_code {
                op::ResponseCode::NXDomain => self.nxdomain.fetch_add(1, Relaxed),
                op::ResponseCode::ServFail => self.servfail.fetch_add(1, Relaxed),
                _ => 0,
            };
        }
        let outcome = Outcome::of(result);
        if outcome == Outcome::TimedOut {
            self.timeouts.fetch_add(1, Relaxed);
        }
        let failed = outcome != Outcome::Answered;
        if failed {
            self.failures.fetch_add(1, Relaxed);
        }
        failed
    }

    pub fn snapshot(&self) -> ResolverStats {
        let upstreams: Vec<UpstreamStats> = self
            .upstreams
            .iter()
            .map(UpstreamCounters::snapshot)
            .collect();
        let queries_by_type = QueryTypeCounts {
            a: self.a_queries.load(Relaxed),
            aaaa: self.aaaa_queries.load(Relaxed),
            other: self.other_queries.load(Relaxed),
        };
        let [p50, p95] = self.upstream_durations.percentiles([0.5, 0.95]);
        ResolverStats {
            queries: queries_by_type.a
                + queries_by_type.aaaa
                + queries_by_type.other,
            queries_by_type,
            cache_hits: self.cache_hits.load(Relaxed),
            upstream_queries: self.upstream_queries.load(Relaxed),
            failures: self.failures.load(Relaxed),
            upstream_attempt_failures: upstreams.iter().map(|u| u.failures).sum(),
            timeouts: self.timeouts.load(Relaxed),
            nxdomain: self.nxdomain.load(Relaxed),
            servfail: self.servfail.load(Relaxed),
            fallback_queries: self.fallback_queries.load(Relaxed),
            upstream_duration_us_total: self
                .upstream_duration_us_total
                .load(Relaxed),
            upstream_duration_ms_p50: p50,
            upstream_duration_ms_p95: p95,
            upstreams,
        }
    }
}

#[derive(PartialEq)]
enum Outcome {
    Answered,
    Failed,
    TimedOut,
}

impl Outcome {
    fn of(result: &anyhow::Result<op::Message>) -> Self {
        match result {
            Ok(msg) if !is_server_failure(msg) => Self::Answered,
            Ok(_) => Self::Failed,
            Err(err) if is_timeout(err) => Self::TimedOut,
            Err(_) => Self::Failed,
        }
    }
}

/// Whether a failed exchange timed out, from the error types in its chain.
pub(super) fn is_timeout(err: &anyhow::Error) -> bool {
    err.chain().any(|e| {
        e.downcast_ref::<NetError>().is_some_and(|e| match e {
            NetError::Timeout => true,
            NetError::Io(io) => io.kind() == io::ErrorKind::TimedOut,
            _ => false,
        }) || e
            .downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::TimedOut)
            || e.is::<tokio::time::error::Elapsed>()
    })
}

fn micros(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX)
}

struct UpstreamCounters {
    /// Unique among the resolver's rows.
    name: String,
    upstream: Upstream,
    clients: Vec<ThreadSafeDNSClient>,
    successes: AtomicU64,
    failures: AtomicU64,
    timeouts: AtomicU64,
    duration_us_total: AtomicU64,
}

impl UpstreamCounters {
    fn record(&self, result: &anyhow::Result<op::Message>, elapsed: Duration) {
        self.duration_us_total.fetch_add(micros(elapsed), Relaxed);
        let counter = match Outcome::of(result) {
            Outcome::Answered => &self.successes,
            Outcome::TimedOut => {
                self.timeouts.fetch_add(1, Relaxed);
                &self.failures
            }
            Outcome::Failed => &self.failures,
        };
        counter.fetch_add(1, Relaxed);
    }

    fn snapshot(&self) -> UpstreamStats {
        let successes = self.successes.load(Relaxed);
        let failures = self.failures.load(Relaxed);
        let exchanges = successes + failures;
        let per_exchange =
            |total: f64| (exchanges > 0).then(|| total / exchanges as f64);
        UpstreamStats {
            name: self.name.clone(),
            proxy: self.upstream.proxy.clone(),
            interface: self.upstream.interface.clone(),
            successes,
            failures,
            timeouts: self.timeouts.load(Relaxed),
            success_rate: per_exchange(successes as f64),
            duration_ms_average: per_exchange(
                self.duration_us_total.load(Relaxed) as f64 / 1_000.0,
            ),
        }
    }
}

/// Upper bounds in milliseconds; the last bucket holds everything slower.
const BUCKET_BOUNDS_MS: [f64; 15] = [
    1.0, 2.0, 5.0, 10.0, 20.0, 50.0, 100.0, 200.0, 500.0, 1_000.0, 2_000.0, 5_000.0,
    10_000.0, 20_000.0, 30_000.0,
];

/// Fixed-size latency histogram: percentiles without keeping samples.
#[derive(Default)]
struct LatencyHistogram {
    buckets: [AtomicU64; BUCKET_BOUNDS_MS.len() + 1],
}

impl LatencyHistogram {
    fn record(&self, elapsed: Duration) {
        let ms = elapsed.as_secs_f64() * 1_000.0;
        let index = BUCKET_BOUNDS_MS
            .iter()
            .position(|bound| ms <= *bound)
            .unwrap_or(BUCKET_BOUNDS_MS.len());
        self.buckets[index].fetch_add(1, Relaxed);
    }

    /// All from one read of the buckets, so they agree with each other.
    fn percentiles<const N: usize>(&self, quantiles: [f64; N]) -> [Option<f64>; N] {
        let counts = self.buckets.each_ref().map(|b| b.load(Relaxed));
        quantiles.map(|quantile| Self::percentile(&counts, quantile))
    }

    /// Interpolated within the bucket the percentile falls in.
    fn percentile(counts: &[u64], quantile: f64) -> Option<f64> {
        let total: u64 = counts.iter().sum();
        if total == 0 {
            return None;
        }
        let rank = quantile * total as f64;
        let mut below = 0;
        for (index, &count) in counts.iter().enumerate() {
            if count > 0 && (below + count) as f64 >= rank {
                let lower = index
                    .checked_sub(1)
                    .map_or(0.0, |prev| BUCKET_BOUNDS_MS[prev]);
                let Some(upper) = BUCKET_BOUNDS_MS.get(index) else {
                    return Some(lower);
                };
                let within = (rank - below as f64) / count as f64;
                return Some(lower + (upper - lower) * within.clamp(0.0, 1.0));
            }
            below += count;
        }
        BUCKET_BOUNDS_MS.last().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles_come_from_the_buckets() {
        let histogram = LatencyHistogram::default();
        assert_eq!(histogram.percentiles([0.5]), [None]);
        for ms in [3, 4, 4, 4, 4, 4, 4, 4, 4, 300] {
            histogram.record(Duration::from_millis(ms));
        }
        // Nine of ten samples are in the 2-5 ms bucket.
        let [p50, p95] = histogram.percentiles([0.5, 0.95]);
        assert!(p50.is_some_and(|p| (2.0..=5.0).contains(&p)), "{p50:?}");
        assert!(p95.is_some_and(|p| (200.0..=500.0).contains(&p)), "{p95:?}");

        histogram.record(Duration::from_secs(60));
        assert_eq!(histogram.percentiles([1.0]), [Some(30_000.0)]);
    }

    #[test]
    fn timeouts_are_found_by_type() {
        assert!(is_timeout(&anyhow::Error::new(NetError::Timeout)));
        assert!(is_timeout(
            &anyhow::Error::new(io::Error::from(io::ErrorKind::TimedOut))
                .context("query")
        ));
        assert!(!is_timeout(&anyhow::anyhow!("request timed out")));
        assert!(!is_timeout(&anyhow::Error::new(io::Error::from(
            io::ErrorKind::ConnectionRefused
        ))));
    }
}
