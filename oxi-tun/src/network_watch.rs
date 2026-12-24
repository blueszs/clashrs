//! One event source follows the open device across stack generations.
//! Lost events force an inspection even if no more events arrive.

use std::{io, task::Poll, time::Duration};

use futures::FutureExt;
use tokio::{
    sync::mpsc,
    time::{Instant, sleep, sleep_until},
};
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
    fn open(&mut self) -> impl Future<Output = io::Result<Self::Source>> + Send;
    fn affects_outbound(&self, index: u32) -> impl Future<Output = bool> + Send;
    fn refresh(
        &mut self,
        affected: bool,
    ) -> impl Future<Output = BindingChange> + Send;

    /// Drain any platform calls that outlive a cancelled open or refresh.
    fn shutdown(&mut self) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

pub(crate) struct NetworkWatch<B: NetworkBindings> {
    bindings: B,
    source: Option<B::Source>,
    disabled: bool,
}

impl<B: NetworkBindings> NetworkWatch<B> {
    pub(crate) fn new(bindings: B) -> Self {
        Self {
            bindings,
            source: None,
            disabled: false,
        }
    }

    pub(crate) async fn run<F: Future<Output = Result<(), crate::Error>>>(
        mut self,
        forward: impl FnOnce(mpsc::Receiver<()>) -> F,
    ) -> Result<(), crate::Error> {
        let (tx, rx) = mpsc::channel(1);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = tx.closed() => break,
                    () = self.rebound() => {},
                }
                if tx.send(()).await.is_err() {
                    break;
                }
            }
            self.bindings.shutdown().await;
        });

        // Dropping the receiver stops the watcher, including during unwinding.
        let result = std::panic::AssertUnwindSafe(async move { forward(rx).await })
            .catch_unwind()
            .await;
        if let Err(e) = task.await {
            warn!("network watcher failed: {e}");
        }
        result.unwrap_or_else(|payload| std::panic::resume_unwind(payload))
    }

    async fn rebound(&mut self) {
        if self.disabled {
            return std::future::pending().await;
        }
        let mut delay = Duration::ZERO;
        loop {
            let mut initial = InitialInspect::None;
            let source = match &mut self.source {
                Some(source) => source,
                None => loop {
                    if !delay.is_zero() {
                        sleep(delay).await;
                    }
                    // Forwarding can use DNS while subscription is pending.
                    // A reconnect on the same interface may leave no event.
                    let mut open = std::pin::pin!(self.bindings.open());
                    let (result, immediate) = match futures::poll!(&mut open) {
                        Poll::Ready(result) => (result, true),
                        Poll::Pending => (open.await, false),
                    };
                    match result {
                        Ok(source) => {
                            initial = if delay.is_zero() && immediate {
                                InitialInspect::Verify
                            } else {
                                InitialInspect::Force
                            };
                            break self.source.insert(source);
                        }
                        Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                            self.disabled = true;
                            return std::future::pending().await;
                        }
                        Err(e) => {
                            warn!("failed to follow network changes: {e}");
                            delay = (delay * 2).clamp(REOPEN_FIRST, REOPEN_MAX);
                        }
                    }
                },
            };
            // Changes before subscription may have produced no event.
            let Err(e) = until_rebound(&mut self.bindings, source, initial).await
            else {
                return;
            };
            warn!("network change events lost: {e}; listening again");
            self.source = None;
            delay = REOPEN_FIRST;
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
            Some(Duration::ZERO) => None,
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
