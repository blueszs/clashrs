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
}

impl<B: NetworkBindings> NetworkWatch<B> {
    pub(crate) fn new(mut bindings: B) -> Self {
        let (source, disabled) = match bindings.open() {
            Ok(source) => (Some(source), false),
            Err(e) if e.kind() == io::ErrorKind::Unsupported => (None, true),
            Err(e) => {
                warn!("not following network changes yet: {e}");
                (None, false)
            }
        };
        Self {
            bindings,
            source,
            disabled,
        }
    }

    pub(crate) async fn rebound(&mut self) {
        let mut inspect_now = false;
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
                            inspect_now = true;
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
            let Err(e) =
                until_rebound(&mut self.bindings, source, inspect_now).await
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
            inspect_now = true;
        }
    }
}

/// Waits for network changes and handles them, until the outbound
/// interface was replaced. With `inspect_now`, the network is inspected
/// first, as though the outbound interface changed.
async fn until_rebound<B: NetworkBindings>(
    watch: &mut B,
    events: &mut B::Source,
    inspect_now: bool,
) -> io::Result<()> {
    let mut retry = inspect_now.then_some(Duration::ZERO);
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
