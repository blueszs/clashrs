use std::collections::VecDeque;

use super::*;
use tokio::{sync::mpsc, time::timeout};

struct Channel(mpsc::UnboundedReceiver<u32>);

impl LinkEvents for Channel {
    async fn next(&mut self) -> io::Result<u32> {
        self.0
            .recv()
            .await
            .ok_or(io::ErrorKind::UnexpectedEof.into())
    }
}

#[derive(Default)]
struct Script {
    sources: VecDeque<io::Result<Channel>>,
    open_delay: Duration,
    outcomes: VecDeque<BindingChange>,
    inspections: Vec<bool>,
    opens: Vec<Instant>,
}

impl NetworkBindings for Script {
    type Source = Channel;

    async fn open(&mut self) -> io::Result<Channel> {
        self.opens.push(Instant::now());
        if !self.open_delay.is_zero() {
            sleep(self.open_delay).await;
        }
        self.sources.pop_front().ok_or(io::ErrorKind::Unsupported)?
    }

    async fn affects_outbound(&self, index: u32) -> bool {
        index == 1
    }

    async fn refresh(&mut self, affected: bool) -> BindingChange {
        self.inspections.push(affected);
        self.outcomes.pop_front().unwrap_or(BindingChange::Rebound)
    }
}

#[tokio::test(start_paused = true)]
async fn unsupported_after_event_loss_disables_retries() {
    let mut watch = NetworkWatch::new(Script {
        sources: [
            Ok(Channel(mpsc::unbounded_channel().1)),
            Err(io::ErrorKind::Unsupported.into()),
        ]
        .into(),
        outcomes: [BindingChange::Unchanged].into(),
        ..Default::default()
    });
    for _ in 0..2 {
        assert!(timeout(REOPEN_MAX * 3, watch.rebound()).await.is_err());
        assert_eq!(watch.bindings.opens.len(), 2);
    }
}

#[tokio::test(start_paused = true)]
async fn bursts_keep_affected_events_and_the_same_source_across_rebinds()
-> anyhow::Result<()> {
    let (tx, rx) = mpsc::unbounded_channel();
    let mut watch = NetworkWatch::new(Script {
        sources: [Ok(Channel(rx))].into(),
        outcomes: [BindingChange::Unchanged, BindingChange::Unchanged].into(),
        ..Default::default()
    });
    tx.send(2)?;
    let started = Instant::now();
    assert!(timeout(QUIET * 2, watch.rebound()).await.is_err());
    assert_eq!(watch.bindings.inspections, [false, false]);

    for index in [2, 1, 2] {
        tx.send(index)?;
    }
    timeout(QUIET * 2, watch.rebound()).await?;
    assert_eq!(started.elapsed(), QUIET * 3);
    tx.send(2)?;
    timeout(QUIET * 2, watch.rebound()).await?;
    assert_eq!(watch.bindings.inspections, [false, false, true, false]);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn delayed_first_open_forces_one_reset_without_an_event() {
    let (_tx, rx) = mpsc::unbounded_channel();
    let mut watch = NetworkWatch::new(Script {
        sources: [Ok(Channel(rx))].into(),
        open_delay: QUIET,
        outcomes: [BindingChange::Reset].into(),
        ..Default::default()
    });
    assert!(timeout(QUIET * 3, watch.rebound()).await.is_err());
    assert_eq!(watch.bindings.opens.len(), 1);
    assert_eq!(watch.bindings.inspections, [true]);
}

#[tokio::test(start_paused = true)]
async fn initial_open_retries_after_transient_failure_and_follows_changes()
-> anyhow::Result<()> {
    let (tx, rx) = mpsc::unbounded_channel();
    let mut watch = NetworkWatch::new(Script {
        sources: [
            Err(io::Error::other("route socket temporarily unavailable")),
            Ok(Channel(rx)),
        ]
        .into(),
        outcomes: [BindingChange::Unchanged, BindingChange::Rebound].into(),
        ..Default::default()
    });
    let started = Instant::now();
    let change = async {
        sleep(REOPEN_FIRST + Duration::from_millis(1)).await;
        tx.send(1)
    };
    let (result, sent) =
        tokio::join!(timeout(REOPEN_FIRST + QUIET * 3, watch.rebound()), change);
    sent?;
    result?;
    assert_eq!(watch.bindings.inspections, [true, true]);
    assert_eq!(
        started.elapsed(),
        REOPEN_FIRST + Duration::from_millis(1) + QUIET
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn unsupported_initial_open_stays_disabled() -> anyhow::Result<()> {
    let mut watch = NetworkWatch::new(Script {
        sources: [Err(io::ErrorKind::Unsupported.into())].into(),
        ..Default::default()
    });
    assert!(timeout(REOPEN_FIRST * 2, watch.rebound()).await.is_err());
    assert_eq!(watch.bindings.opens.len(), 1);
    assert!(watch.bindings.sources.is_empty());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn initial_retry_delay_is_capped() -> anyhow::Result<()> {
    let mut watch = NetworkWatch::new(Script {
        sources: (0..7)
            .map(|_| Err(io::Error::other("transient")))
            .chain([Ok(Channel(mpsc::unbounded_channel().1))])
            .collect(),
        ..Default::default()
    });
    timeout(REOPEN_MAX * 3, watch.rebound()).await?;
    let delays = watch
        .bindings
        .opens
        .windows(2)
        .map(|pair| pair[1] - pair[0]);
    assert!(delays.eq([1, 2, 4, 8, 16, 32, 60].map(Duration::from_secs)));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn unsupported_after_transient_initial_failure_disables_retries()
-> anyhow::Result<()> {
    let mut watch = NetworkWatch::new(Script {
        sources: [
            Err(io::Error::other("transient")),
            Err(io::ErrorKind::Unsupported.into()),
        ]
        .into(),
        ..Default::default()
    });
    let started = Instant::now();
    let result = timeout(REOPEN_FIRST * 5, watch.rebound()).await;
    assert!(result.is_err());
    assert_eq!(watch.bindings.opens.len(), 2);
    assert_eq!(watch.bindings.opens[1] - started, REOPEN_FIRST);
    assert!(started.elapsed() >= REOPEN_FIRST * 5);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_burst_is_inspected_within_the_settle_limit() -> anyhow::Result<()> {
    let (tx, rx) = mpsc::unbounded_channel();
    let mut watch = NetworkWatch::new(Script {
        sources: [Ok(Channel(rx))].into(),
        outcomes: [BindingChange::Unchanged].into(),
        ..Default::default()
    });
    let started = Instant::now();
    let burst = async {
        while tx.send(1).is_ok() {
            sleep(QUIET / 2).await;
        }
    };
    tokio::select! {
        () = burst => anyhow::bail!("lost subscription"),
        result = timeout(SETTLE_LIMIT + QUIET, watch.rebound()) => result?,
    }
    assert_eq!(started.elapsed(), SETTLE_LIMIT);
    assert_eq!(watch.bindings.inspections, [false, true]);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn lost_events_force_inspection_and_reset_then_keep_listening()
-> anyhow::Result<()> {
    let (tx, rx) = mpsc::unbounded_channel();
    let mut watch = NetworkWatch::new(Script {
        sources: [
            Ok(Channel(mpsc::unbounded_channel().1)),
            Err(io::Error::other("no route socket")),
            Ok(Channel(rx)),
        ]
        .into(),
        outcomes: [BindingChange::Unchanged, BindingChange::Reset].into(),
        ..Default::default()
    });
    let started = Instant::now();
    let change = async {
        sleep(REOPEN_FIRST * 4).await;
        tx.send(2)
    };
    let (result, sent) =
        tokio::join!(timeout(REOPEN_FIRST * 6, watch.rebound()), change);
    sent?;
    result?;
    assert_eq!(started.elapsed(), REOPEN_FIRST * 4 + QUIET);
    assert_eq!(watch.bindings.inspections, [false, true, false]);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn reconnect_caps_backoff_and_rebinds_without_another_event()
-> anyhow::Result<()> {
    let (_tx, rx) = mpsc::unbounded_channel();
    let mut script = Script::default();
    script
        .sources
        .push_back(Ok(Channel(mpsc::unbounded_channel().1)));
    for _ in 0..7 {
        script
            .sources
            .push_back(Err(io::Error::other("route socket unavailable")));
    }
    script.sources.push_back(Ok(Channel(rx)));
    script.outcomes.push_back(BindingChange::Unchanged);
    let mut watch = NetworkWatch::new(script);
    let started = Instant::now();
    let delay = REOPEN_FIRST * 63 + REOPEN_MAX * 2;
    timeout(delay + QUIET, watch.rebound()).await?;
    assert_eq!(started.elapsed(), delay);
    assert_eq!(watch.bindings.inspections, [false, true]);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn missing_interface_retries_without_events_and_caps_backoff()
-> anyhow::Result<()> {
    let (tx, rx) = mpsc::unbounded_channel();
    let mut outcomes: VecDeque<_> = (0..7).map(|_| BindingChange::Missing).collect();
    outcomes.push_front(BindingChange::Unchanged);
    let mut watch = NetworkWatch::new(Script {
        sources: [Ok(Channel(rx))].into(),
        outcomes,
        ..Default::default()
    });
    tx.send(2)?;
    let started = Instant::now();
    let delay = QUIET + MISSING_FIRST * 31 + MISSING_MAX * 2;
    timeout(delay + QUIET, watch.rebound()).await?;
    assert_eq!(started.elapsed(), delay);
    assert_eq!(
        watch.bindings.inspections,
        [false, false, true, true, true, true, true, true, true]
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn initial_check_rebinds_immediately_without_waiting_for_events()
-> anyhow::Result<()> {
    let (_tx, rx) = mpsc::unbounded_channel();
    let mut watch = NetworkWatch::new(Script {
        sources: [Ok(Channel(rx))].into(),
        outcomes: [BindingChange::Rebound].into(),
        ..Default::default()
    });
    let started = Instant::now();
    timeout(QUIET, watch.rebound()).await?;
    assert_eq!(started.elapsed(), Duration::ZERO);
    assert_eq!(watch.bindings.inspections, [false]);
    // Subsequent generations wait for events rather than re-running the
    // initial check.
    assert!(timeout(QUIET * 2, watch.rebound()).await.is_err());
    assert_eq!(watch.bindings.inspections, [false]);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn initial_missing_interface_retries_without_events_and_caps_backoff()
-> anyhow::Result<()> {
    let (_tx, rx) = mpsc::unbounded_channel();
    let mut watch = NetworkWatch::new(Script {
        sources: [Ok(Channel(rx))].into(),
        outcomes: (0..7).map(|_| BindingChange::Missing).collect(),
        ..Default::default()
    });
    let started = Instant::now();
    let delay = MISSING_FIRST * 31 + MISSING_MAX * 2;
    timeout(delay + QUIET, watch.rebound()).await?;
    assert_eq!(started.elapsed(), delay);
    assert_eq!(
        watch.bindings.inspections,
        [false, true, true, true, true, true, true, true]
    );
    Ok(())
}
