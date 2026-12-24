//! One event source follows the open device across stack generations.
//! Lost events force an inspection even if no more events arrive.

use std::{io, time::Duration};

use tokio::time::{Instant, sleep, sleep_until};
use tracing::warn;

/// How long the network must stay quiet before it is inspected.
const QUIET: Duration = Duration::from_secs(1);
/// The longest a burst of events can delay the inspection.
const SETTLE_LIMIT: Duration = Duration::from_secs(5);
/// Delays between attempts to open the event source again.
const REOPEN_FIRST: Duration = Duration::from_secs(1);
const REOPEN_MAX: Duration = Duration::from_secs(60);
/// Delays between inspections while no outbound interface is available.
const MISSING_FIRST: Duration = Duration::from_secs(1);
const MISSING_MAX: Duration = Duration::from_secs(30);

/// Cancel-safe notifications from the host's platform route monitor.
pub trait LinkEvents: Send + 'static {
    /// Return the affected interface index, or zero for an unknown index.
    fn next(&mut self) -> impl Future<Output = io::Result<u32>> + Send;
}

#[derive(Debug, PartialEq, Eq)]
pub enum BindingChange {
    /// Keep the current binding and retry even without another event.
    Missing,
    Unchanged,
    /// The host requested a DNS reset without replacing the binding.
    Reset,
    /// The new binding is visible to the next handler.
    Rebound,
}

/// The host selects and publishes the outbound binding before returning
/// `Rebound`. Slow side effects must run separately from the refresh.
pub trait NetworkBindings: Send + Sync + 'static {
    type Source: LinkEvents;

    /// Return Unsupported when monitoring is disabled or unavailable.
    fn open(&mut self) -> io::Result<Self::Source>;
    fn affects_outbound(&self, index: u32) -> impl Future<Output = bool> + Send;
    fn refresh(
        &mut self,
        affected: bool,
    ) -> impl Future<Output = BindingChange> + Send;
}

pub(crate) struct NetworkWatch<B: NetworkBindings> {
    bindings: B,
    source: Option<B::Source>,
    disabled: bool,
    /// Inspect once after the initial `open()` so changes between startup
    /// interface resolution and opening the event source are not missed.
    initial_inspect: bool,
}

impl<B: NetworkBindings> NetworkWatch<B> {
    pub(crate) fn new(mut bindings: B) -> Self {
        let (source, disabled, initial_inspect) = match bindings.open() {
            Ok(source) => (Some(source), false, true),
            Err(e) if e.kind() == io::ErrorKind::Unsupported => (None, true, false),
            Err(e) => {
                warn!("not following network changes yet: {e}");
                (None, false, false)
            }
        };
        Self {
            bindings,
            source,
            disabled,
            initial_inspect,
        }
    }

    pub(crate) async fn rebound(&mut self) {
        let mut initial = if std::mem::take(&mut self.initial_inspect) {
            InitialInspect::Verify
        } else {
            InitialInspect::None
        };
        loop {
            if self.source.is_none() {
                if self.disabled {
                    return std::future::pending().await;
                }

                let mut delay = REOPEN_FIRST;
                loop {
                    sleep(delay).await;
                    match self.bindings.open() {
                        Ok(source) => {
                            self.source = Some(source);
                            initial = InitialInspect::Force;
                            break;
                        }
                        Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                            self.disabled = true;
                            return std::future::pending().await;
                        }
                        Err(e) => {
                            warn!("failed to follow network changes again: {e}");
                            delay = (delay * 2).min(REOPEN_MAX);
                        }
                    }
                }
            }

            let Some(source) = &mut self.source else {
                continue;
            };
            let Err(e) = until_rebound(&mut self.bindings, source, initial).await
            else {
                return;
            };
            warn!("network change events lost: {e}; listening again");
            self.source = None;
            let mut delay = REOPEN_FIRST;
            loop {
                sleep(delay).await;
                match self.bindings.open() {
                    Ok(source) => {
                        self.source = Some(source);
                        break;
                    }
                    Err(e) => {
                        warn!("failed to follow network changes again: {e}");
                        delay = (delay * 2).min(REOPEN_MAX);
                    }
                }
            }
            initial = InitialInspect::Force;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InitialInspect {
    None,
    /// Re-check the startup binding after the event source opens, without
    /// forcing a DNS reset when the interface did not change.
    Verify,
    /// Events may have been lost while the source was closed; force a full
    /// refresh even if the same interface stayed up.
    Force,
}

/// Waits for network changes and handles them, until the outbound
/// interface was replaced.
async fn until_rebound<B: NetworkBindings>(
    watch: &mut B,
    events: &mut B::Source,
    initial: InitialInspect,
) -> io::Result<()> {
    let mut retry = match initial {
        InitialInspect::None => None,
        InitialInspect::Force => Some(Duration::ZERO),
        InitialInspect::Verify => match watch.refresh(false).await {
            BindingChange::Rebound => return Ok(()),
            BindingChange::Missing => {
                warn!(
                    "no outbound interface available, keeping the current binding"
                );
                Some(MISSING_FIRST)
            }
            BindingChange::Unchanged | BindingChange::Reset => None,
        },
    };
    loop {
        let event = match retry {
            Some(delay) => tokio::select! {
                event = events.next() => Some(event?),
                () = sleep(delay) => None,
            },
            None => Some(events.next().await?),
        };
        // A pending inspection is forced, whatever event comes first.
        let mut affected = retry.is_some();
        if let Some(event) = event {
            affected |= watch.affects_outbound(event).await;
            let limit = Instant::now() + SETTLE_LIMIT;
            let mut quiet = Instant::now() + QUIET;
            loop {
                tokio::select! {
                    biased;
                    () = sleep_until(quiet.min(limit)) => break,
                    event = events.next() => {
                        affected |= watch.affects_outbound(event?).await;
                        quiet = Instant::now() + QUIET;
                    }
                }
            }
        }
        retry = match watch.refresh(affected).await {
            BindingChange::Rebound => return Ok(()),
            BindingChange::Missing => {
                if retry.is_none_or(|d| d.is_zero()) {
                    warn!(
                        "no outbound interface available, keeping the current \
                         binding"
                    );
                }
                Some(retry.map_or(MISSING_FIRST, |d| {
                    (d * 2).clamp(MISSING_FIRST, MISSING_MAX)
                }))
            }
            BindingChange::Unchanged | BindingChange::Reset => None,
        };
    }
}

#[cfg(test)]
mod tests;
