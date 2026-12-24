use std::sync::{PoisonError, atomic::Ordering};

use memory_stats::memory_stats;
use tokio::sync::oneshot::Sender;
use tracing::warn;

use super::Manager;

/// Memory limit mode for the manager.
/// When memory exceeds the limit, connections are closed to reduce memory
/// usage instead of crashing the process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MemLimitMode {
    /// No memory limit.
    #[default]
    None,
    /// Soft limit: rejects new connections when exceeded while keeping existing
    /// ones alive.
    Soft,
    /// Hard limit: rejects new connections and evicts up to 20% of existing
    /// connections when the hard ratio is exceeded.
    Hard,
}

impl MemLimitMode {
    fn from_u8(v: u8) -> Self {
        match v {
            v if v == Self::Soft as u8 => Self::Soft,
            v if v == Self::Hard as u8 => Self::Hard,
            _ => Self::None,
        }
    }
}

/// Default hard-mode trigger: 2x the soft limit.
const DEFAULT_HARD_RATIO_X100: u64 = 200;
/// When Hard mode fires, close this fraction of connections (20%).
const HARD_CLOSE_FRACTION_NUM: u64 = 20;
const HARD_CLOSE_FRACTION_DEN: u64 = 100;

pub(super) fn hard_threshold(limit: u64, ratio_x100: u64) -> u64 {
    (limit as u128 * ratio_x100 as u128 / 100).min(u64::MAX as u128) as u64
}

pub(super) fn rejected_sample(
    limit: u64,
    cached: u64,
    live_limit: Option<u64>,
    measure: impl FnOnce() -> u64,
) -> Option<(u64, u64)> {
    let (current, threshold) = match live_limit {
        Some(hard) => match measure() {
            0 => (cached, limit), // measurement unavailable
            current => (current, hard),
        },
        None => (cached, limit),
    };
    (current > threshold).then_some((current, threshold))
}

/// The limit in bytes, its mode, and the hard-mode ratio times 100.
pub(super) fn limits_from_env() -> (u64, MemLimitMode, u64) {
    // Read memory limit from environment variable.
    // Format: CLASH_RS_MEM_LIMIT_MB=40  (soft limit, close oldest conns)
    //         CLASH_RS_MEM_LIMIT_MB=40:hard  (close all conns when
    // exceeded)
    let (limit_bytes, mode) = match std::env::var("CLASH_RS_MEM_LIMIT_MB") {
        Ok(val) => {
            let val = val.trim();
            let (num_str, mode) = if let Some(rest) = val.strip_suffix(":hard") {
                (rest, MemLimitMode::Hard)
            } else if let Some(rest) = val.strip_suffix(":soft") {
                (rest, MemLimitMode::Soft)
            } else {
                (val, MemLimitMode::Soft)
            };
            match num_str.parse::<u64>() {
                // Fix(2026-08-04): saturating to avoid u64 overflow on
                // absurd values (mb * 1024 * 1024 overflows at mb >= 2^44).
                Ok(mb) if mb > 0 => {
                    (mb.saturating_mul(1024).saturating_mul(1024), mode)
                }
                _ => (0, MemLimitMode::None),
            }
        }
        Err(_) => (0, MemLimitMode::None),
    };

    // Read optional hard-mode trigger ratio.
    // Format: CLASH_RS_MEM_HARD_RATIO=1.5  (trigger Hard at 1.5x limit)
    //         CLASH_RS_MEM_HARD_RATIO=0    (disable Hard mode entirely)
    // Default: 2.0 (Hard triggers at 2x limit)
    let hard_ratio_x100 = match std::env::var("CLASH_RS_MEM_HARD_RATIO") {
        Ok(val) => {
            let val = val.trim();
            match val.parse::<f64>() {
                Ok(r) if r < 0.0 => DEFAULT_HARD_RATIO_X100,
                Ok(0.0) => 0, // user explicitly disables Hard
                // ratio < 1.0 is nonsensical: Hard mode (close existing
                // conns) would trigger BEFORE Soft mode (reject new conns
                // at 1x limit).  Clamp to default to avoid logic inversion.
                Ok(r) if r < 1.0 => DEFAULT_HARD_RATIO_X100,
                // Fix(2026-08-04): guard NaN/Inf (parse::<f64>("NaN") is
                // Ok(NaN); (NaN*100) as u64 == 0 silently disabled Hard).
                Ok(r) if r.is_finite() && r >= 1.0 => (r * 100.0).round() as u64,
                Ok(_) => DEFAULT_HARD_RATIO_X100,
                Err(_) => DEFAULT_HARD_RATIO_X100,
            }
        }
        Err(_) => DEFAULT_HARD_RATIO_X100,
    };

    (limit_bytes, mode, hard_ratio_x100)
}

impl Manager {
    /// Returns the configured memory limit in bytes (0 = unlimited).
    pub fn memory_limit(&self) -> u64 {
        self.mem_limit_bytes.load(Ordering::Relaxed)
    }

    pub fn memory_usage(&self) -> usize {
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            // Use phys_footprint instead of RSS. The OS enforces memory limits
            // (e.g. the iOS Network Extension 50 MB JetSam budget) based on
            // phys_footprint (dirty + compressed pages owned by this process).
            // RSS overstates usage by including shared read-only
            // framework/dylib mappings that don't count toward the JetSam
            // limit.
            use libc::{
                RUSAGE_INFO_V0, c_int, getpid, rusage_info_t, rusage_info_v0,
            };
            use std::mem::MaybeUninit;
            // libc (since 0.2.191) only declares proc_pid_rusage on macOS,
            // but libSystem exports it on iOS too.
            unsafe extern "C" {
                fn proc_pid_rusage(
                    pid: c_int,
                    flavor: c_int,
                    buffer: *mut rusage_info_t,
                ) -> c_int;
            }
            let mut info = MaybeUninit::<rusage_info_v0>::uninit();
            // SAFETY: proc_pid_rusage is safe to call with a valid pid and an
            // appropriately sized output buffer; we check the return value.
            let ret = unsafe {
                proc_pid_rusage(
                    getpid(),
                    RUSAGE_INFO_V0,
                    info.as_mut_ptr() as *mut rusage_info_t,
                )
            };
            if ret == 0 {
                // SAFETY: proc_pid_rusage succeeded (returned 0).
                return unsafe { info.assume_init() }.ri_phys_footprint as usize;
            }
            // fall through to memory_stats() if proc_pid_rusage failed
        }
        #[cfg(windows)]
        {
            if let Some(private) = windows_private_usage() {
                return private;
            }
        }
        memory_stats().map(|x| x.physical_mem).unwrap_or(0)
    }

    /// Check memory usage and take action if over the limit.
    ///
    /// Strategy (network stays up, just slower):
    /// - Live admission defers rejection until the hard threshold.
    /// - Soft mode: only reject new connections, keep all existing alive
    /// - Hard mode: also close existing connections when severely over limit
    ///   (default 2x) to prevent OOM.
    ///
    /// When memory drops below limit, all restrictions auto-clear.
    ///
    /// **Business-layer cache cleanup** (both modes, when over 1x limit):
    /// - Clear `closed_flows` ring buffer (frees TrackerInfo with Session
    ///   strings)
    /// - Clear DNS reverse_lookup_cache via injected resolver
    ///
    /// This releases references so jemalloc can reclaim pages (with short
    /// decay_ms configured in main.rs, pages return to OS within ~1
    /// second).
    pub(super) async fn check_memory_pressure(&self) {
        let limit = self.mem_limit_bytes.load(Ordering::Relaxed);
        if limit == 0 {
            return;
        }

        let current = self.memory_usage();
        self.mem_usage_cached
            .store(current as u64, Ordering::Relaxed);
        // Fix(2026-08-04): keep u64 on 32-bit targets (`as usize` truncates
        // limits >= 4GiB to 0).
        let limit_u64 = limit;

        let rejected = self.rejected_since_sample.swap(0, Ordering::Relaxed);
        if rejected > 1 {
            warn!(
                "memory pressure: rejected {rejected} connections in the last \
                 sample interval (including first)"
            );
        }

        // --- Business-layer cache cleanup (both modes, when over 1x limit) ---
        // Free references so jemalloc can reclaim pages.  This is the primary
        // mechanism for RSS reduction: without freeing the objects, no amount
        // of allocator tuning will help.
        if (current as u64) > limit_u64 {
            if self.live_admission_limit.is_some() {
                let (tcp, udp) = {
                    let connections = self
                        .connections
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let udp = connections
                        .values()
                        .filter(|(info, _)| {
                            info.session_holder.network
                                == crate::session::Network::Udp
                        })
                        .count();
                    (connections.len() - udp, udp)
                };
                warn!(
                    "memory pressure: {current} bytes, active TCP {tcp}, UDP {udp}"
                );
            }
            // 1. Clear closed_flows ring buffer (biggest business-layer cache)
            {
                let ring =
                    std::mem::take(&mut self.closed_flows.lock().unwrap().ring);
                let freed = ring.len();
                if freed > 0 {
                    self.publish_event(
                        "resource.closed_flows_cleared",
                        crate::app::events::EventSeverity::Warning,
                        serde_json::json!({ "entries": freed, "usageBytes": current, "limitBytes": limit_u64 }),
                    );
                    drop(ring);
                    warn!(
                        "memory pressure: cleared {} closed_flows entries ({} \
                         bytes > {} limit)",
                        freed, current, limit_u64
                    );
                }
            }

            // 2. Clear DNS caches (reverse_lookup_cache & lru_cache)
            // Fix(2026-08-04): upgrade Weak resolver ref before .await to avoid
            // holding the read lock across the async boundary, which can
            // deadlock activate().
            {
                let guard = self.dns_resolver.read().await;
                let resolver_opt = guard.as_ref().and_then(|w| w.upgrade());
                drop(guard);
                if let Some(r) = resolver_opt {
                    r.clear_cache().await;
                }
            }
            release_allocator_memory();
        }

        // --- Existing-connection closure (Hard mode only, at configurable
        // ratio) ---
        let mode =
            MemLimitMode::from_u8(self.mem_limit_mode.load(Ordering::Relaxed));
        let ratio_x100 = self.mem_hard_ratio_x100.load(Ordering::Relaxed);
        match mode {
            MemLimitMode::None | MemLimitMode::Soft => {
                // Soft mode: never close existing connections.
                // New connections are already rejected in track().
            }
            MemLimitMode::Hard if ratio_x100 == 0 => {
                // User explicitly disabled Hard mode
                // (CLASH_RS_MEM_HARD_RATIO=0). They prefer OOM
                // kill over forced connection drop.
            }
            MemLimitMode::Hard => {
                // Hard mode: close some existing connections when memory
                // exceeds the configured ratio (default 2x) of
                // the limit.
                //
                // Re-read memory AFTER cache cleanup above: clearing
                // closed_flows / DNS caches frees references, and while
                // jemalloc decay takes time, the dropped allocations themselves
                // are immediate.  Using the stale pre-cleanup value would risk
                // closing connections that are no longer necessary.
                let current = self.memory_usage();
                // Fix(2026-08-04): clamp u128 -> usize (32-bit safety).
                let threshold = hard_threshold(limit_u64, ratio_x100);
                if current as u64 <= threshold {
                    return;
                }

                // --- Phase 1: hold the lock only to collect candidates ---
                // We must NOT call close_notify.send() while holding the
                // connections lock: send() can block (if the receiver is slow
                // or dropped), which would stall the entire routing table and
                // freeze all new connections.  Read-decide-remove under the
                // lock, then drop the lock before signaling.
                let (count, to_close, mut pending_close) = {
                    let mut connections = self.connections.lock().unwrap();
                    let count = connections.len() as u64;
                    if count == 0 {
                        return;
                    }

                    // A new or recently used flow can have very few lifetime
                    // bytes. Rank idle connections first, before protocol and
                    // byte count.
                    let tick = self.activity_tick.load(Ordering::Relaxed);
                    let mut candidates: Vec<_> = connections
                        .iter()
                        .filter(|(_, (_, close))| close.is_some())
                        .map(|(id, (info, _))| (*id, info.eviction_key(tick)))
                        .collect();
                    candidates.sort_unstable_by_key(|(_, key)| *key);

                    // Close only the bottom 20% (not 50%) to keep network
                    // partially up — gives the system room to recover.
                    // .max(1) guarantees we always evict at least one
                    // connection when triggered (avoids the integer-division
                    // trap where 2 * 20 / 100 == 0).
                    let to_close = (count * HARD_CLOSE_FRACTION_NUM
                        / HARD_CLOSE_FRACTION_DEN)
                        .max(1) as usize;

                    // Take the close notifiers WITHOUT removing the connection
                    // entries from the map. When the connection tasks receive
                    // close_notify, they terminate and invoke `untrack(id)`
                    // naturally on drop, which finalizes their full byte counts
                    // in /flows and /user-stats after traffic has completely
                    // stopped.
                    let mut pending: Vec<Sender<()>> = Vec::with_capacity(to_close);
                    for (id, ..) in candidates {
                        if pending.len() >= to_close {
                            break;
                        }
                        if let Some((_, close_notify_opt)) = connections.get_mut(&id)
                            && let Some(close_notify) = close_notify_opt.take()
                        {
                            pending.push(close_notify);
                        }
                    }
                    (count, to_close, pending)
                };
                // --- Lock released ---

                // --- Phase 2: signal closure outside the lock ---
                let mut closed = 0u64;
                for close_notify in pending_close.drain(..) {
                    let _ = close_notify.send(());
                    closed += 1;
                }

                if closed > 0 {
                    self.publish_event(
                        "resource.connections_evicted",
                        crate::app::events::EventSeverity::Error,
                        serde_json::json!({ "connections": closed, "usageBytes": current, "limitBytes": threshold }),
                    );
                    warn!(
                        "memory pressure SEVERE: {} bytes > {} limit, \
                         smart-evicted {}/{} connections (target {}, idle then UDP \
                         first, hard mode)",
                        current, threshold, closed, count, to_close
                    );
                }
            }
        }
    }
}

/// Returns private committed memory (`PrivateUsage`) on Windows so `/memory`
/// and `CLASH_RS_MEM_LIMIT_MB` exclude shared DLL and executable mappings.
#[cfg(windows)]
fn windows_private_usage() -> Option<usize> {
    use windows::Win32::System::{
        ProcessStatus::{
            GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
            PROCESS_MEMORY_COUNTERS_EX,
        },
        Threading::GetCurrentProcess,
    };

    let mut counters = PROCESS_MEMORY_COUNTERS_EX::default();
    let size = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
    counters.cb = size;
    // SAFETY: `GetCurrentProcess()` returns a valid pseudo-handle, and
    // `PROCESS_MEMORY_COUNTERS_EX` begins with `PROCESS_MEMORY_COUNTERS` as
    // required by `GetProcessMemoryInfo` when `cb` is the extended size.
    let res = unsafe {
        GetProcessMemoryInfo(
            GetCurrentProcess(),
            (&raw mut counters).cast::<PROCESS_MEMORY_COUNTERS>(),
            size,
        )
    };
    (res.is_ok() && counters.PrivateUsage > 0).then_some(counters.PrivateUsage)
}

/// Prompts the system allocator to return idle freed pages to the OS.
fn release_allocator_memory() {
    #[cfg(target_vendor = "apple")]
    {
        unsafe extern "C" {
            fn malloc_zone_pressure_relief(
                zone: *mut libc::c_void,
                goal: libc::size_t,
            ) -> libc::size_t;
        }
        // SAFETY: Passing NULL requests pressure relief across all default
        // malloc zones; goal = 0 releases as much free memory as possible.
        unsafe {
            let _ = malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{super::TrackerInfo, *};

    #[test]
    fn admission_recovers_without_waiting_for_the_next_sample() {
        let limit = 32 << 20;
        let hard = hard_threshold(limit, 125);
        assert_eq!(hard, 40 << 20);
        let stale = 42_649_296;
        assert_eq!(
            rejected_sample(limit, stale, Some(hard), || 34_096_824),
            None
        );
        assert_eq!(
            rejected_sample(limit, 0, Some(hard), || stale),
            Some((stale, hard))
        );
        assert_eq!(
            rejected_sample(limit, stale, Some(hard), || 0),
            Some((stale, limit))
        );
        assert_eq!(
            rejected_sample(limit, stale, None, || 1),
            Some((stale, limit))
        );
        assert_eq!(hard_threshold(u64::MAX, 200), u64::MAX);
    }

    #[test]
    fn memory_limit_mode_round_trips() {
        for mode in [MemLimitMode::Hard, MemLimitMode::Soft, MemLimitMode::None] {
            assert_eq!(MemLimitMode::from_u8(mode as u8), mode);
        }
    }

    #[tokio::test]
    async fn check_memory_pressure_trims_closed_flows_and_updates_cache() {
        let mgr = Manager::new();
        // QEMU user mode reports every smaps Rss as 0.
        if mgr.memory_usage() == 0 {
            return;
        }
        let uuid = uuid::Uuid::from_u128(42);
        let info = TrackerInfo {
            uuid,
            ..Default::default()
        };
        let (close, _closed) = tokio::sync::oneshot::channel();
        mgr.track(Arc::new(info), close);
        mgr.untrack(uuid);
        assert_eq!(mgr.closed_flows_snapshot().len(), 1);

        // Any live test process exceeds 1 byte, exercising cleanup + trim.
        mgr.mem_limit_bytes.store(1, Ordering::Relaxed);
        mgr.check_memory_pressure().await;

        assert!(mgr.closed_flows_snapshot().is_empty());
        assert!(mgr.mem_usage_cached.load(Ordering::Relaxed) > 0);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_private_usage_is_nonzero() -> anyhow::Result<()> {
        let private = windows_private_usage()
            .ok_or_else(|| anyhow::anyhow!("GetProcessMemoryInfo failed"))?;
        assert!(private > 0);
        let mgr = Manager::new();
        assert!(mgr.memory_usage() > 0);
        mgr.stop().await;
        Ok(())
    }
}
