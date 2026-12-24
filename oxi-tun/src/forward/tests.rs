use super::*;
use anyhow::Context as _;
use futures::{TryFutureExt, stream};
use std::{
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use tokio::sync::{Notify, mpsc};

struct MemoryTun {
    input: mpsc::UnboundedReceiver<io::Result<BytesMut>>,
    packets: Vec<Bytes>,
    flushes: Vec<usize>,
    ready_error: Option<io::ErrorKind>,
    flush_error: Option<io::ErrorKind>,
}

impl MemoryTun {
    fn new(input: mpsc::UnboundedReceiver<io::Result<BytesMut>>) -> Self {
        Self {
            input,
            packets: Vec::new(),
            flushes: Vec::new(),
            ready_error: None,
            flush_error: None,
        }
    }
}

impl Stream for MemoryTun {
    type Item = io::Result<BytesMut>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        self.input.poll_recv(cx)
    }
}

impl Sink<Bytes> for MemoryTun {
    type Error = io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(self.ready_error.take().map_or(Ok(()), |e| Err(e.into())))
    }

    fn start_send(mut self: Pin<&mut Self>, packet: Bytes) -> io::Result<()> {
        self.packets.push(packet);
        Ok(())
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(e) = self.flush_error.take() {
            return Poll::Ready(Err(e.into()));
        }
        let sent = self.packets.len();
        self.flushes.push(sent);
        Poll::Ready(Ok(()))
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

#[tokio::test]
async fn batches_retry_backpressure_and_flush_before_stack_error() {
    let mut device = MemoryTun::new(mpsc::unbounded_channel().1);
    device.ready_error = Some(io::ErrorKind::TimedOut);
    device.flush_error = Some(io::ErrorKind::WouldBlock);
    let packets = (0..129u8).map(|n| Ok(Packet::new(vec![n]))).chain([
        Ok(Packet::new(Bytes::new())),
        Err(io::Error::other("stack failed")),
        Ok(Packet::new(vec![255])),
    ]);
    stack_to_tun(stream::iter(packets), &mut device).await;
    assert_eq!(device.flushes, [128, 129]);
    assert!(
        device
            .packets
            .iter()
            .map(|p| p.as_ref())
            .eq((0..129u8).map(|n| [n]))
    );
}

#[tokio::test]
async fn persistent_write_failure_ends_forwarding() {
    let mut device = MemoryTun::new(mpsc::unbounded_channel().1);
    device.ready_error = Some(io::ErrorKind::BrokenPipe);
    let packets = stream::iter([Ok(Packet::new(vec![1]))]);
    stack_to_tun(packets, &mut device).await;
    assert!(device.packets.is_empty());
    assert!(device.flushes.is_empty());
}

#[tokio::test]
async fn only_consecutive_read_errors_stop_the_device() {
    let errors = |n| (0..n).map(|_| Err(io::Error::other("read failed")));
    let packet = || Ok(BytesMut::from(&b"test"[..]));
    let mut input = stream::iter(
        errors(63)
            .chain([packet()])
            .chain(errors(64))
            .chain([packet()]),
    );
    let mut received = Vec::new();
    let sink = (&mut received).sink_map_err(|never| match never {});
    tun_to_stack(&mut input, sink).await;
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].data(), b"test");
    assert!(matches!(input.next().await, Some(Ok(_))));
}

#[derive(Clone, Default)]
struct Rebind {
    change: Arc<Notify>,
    published: Arc<AtomicUsize>,
}

impl crate::LinkEvents for Rebind {
    async fn next(&mut self) -> io::Result<u32> {
        self.change.notified().await;
        Ok(1)
    }
}

impl NetworkBindings for Rebind {
    type Source = Self;

    async fn open(&mut self) -> io::Result<Self> {
        Ok(self.clone())
    }

    async fn affects_outbound(&self, _: u32) -> bool {
        true
    }

    async fn refresh(&mut self, affected: bool) -> crate::BindingChange {
        if !affected {
            return crate::BindingChange::Unchanged;
        }
        self.published.fetch_add(1, Ordering::SeqCst);
        crate::BindingChange::Rebound
    }
}

struct DelayedOpen(Arc<Notify>);

impl NetworkBindings for DelayedOpen {
    type Source = Rebind;

    async fn open(&mut self) -> io::Result<Self::Source> {
        self.0.notify_one();
        std::future::pending().await
    }

    async fn affects_outbound(&self, _: u32) -> bool {
        false
    }

    async fn refresh(&mut self, _: bool) -> crate::BindingChange {
        crate::BindingChange::Unchanged
    }
}

#[derive(Clone, Default)]
struct Session {
    started: CancellationToken,
    dropped: CancellationToken,
}

impl Session {
    async fn hold(self, _stream: TcpStream) {
        let _guard = self.dropped.drop_guard();
        self.started.cancel();
        std::future::pending::<()>().await;
    }
}

#[derive(Clone, Default)]
struct Probe {
    binding: usize,
    published: Arc<AtomicUsize>,
    local: Session,
    forwarded: Session,
    rejected: CancellationToken,
    udp: Session,
}

impl TunHandler for Probe {
    fn binding_changed(&self) -> bool {
        self.published.load(Ordering::SeqCst) != self.binding
    }

    fn on_tcp(
        self,
        stream: TcpStream,
    ) -> TcpAction<
        impl Future<Output = ()> + Send + 'static,
        impl Future<Output = ()> + Send + 'static,
    > {
        match stream.remote_addr().port() {
            53 => TcpAction::Local(self.local.hold(stream)),
            443 => TcpAction::Forward(self.forwarded.hold(stream)),
            _ => {
                self.rejected.cancel();
                TcpAction::Drop
            }
        }
    }

    async fn run_udp(self, socket: UdpSocket) {
        assert!(!self.udp.started.is_cancelled(), "duplicate UDP socket");
        let _guard = self.udp.dropped.drop_guard();
        let (mut reader, _writer) = socket.split();
        assert!(matches!(reader.recv().await, Some(p) if p.data() == b"start"));
        self.udp.started.cancel();
        let packet = reader.recv().await;
        if matches!(&packet, Some(p) if p.data() == b"rebind") {
            self.published.fetch_add(1, Ordering::SeqCst);
            return;
        }
        assert!(matches!(packet, Some(p) if p.data() == b"exit"));
    }
}

struct Host(mpsc::UnboundedSender<Probe>, Rebind);

impl HandlerFactory for Host {
    type Handler = Probe;

    async fn handler(&self) -> Probe {
        let probe = Probe {
            binding: self.1.published.load(Ordering::SeqCst),
            published: self.1.published.clone(),
            ..Probe::default()
        };
        let _ = self.0.send(probe.clone());
        probe
    }
}

fn syn(port: u16) -> anyhow::Result<BytesMut> {
    let mut packet = Vec::new();
    etherparse::PacketBuilder::ipv4([192, 0, 2, 1], [192, 0, 2, 2], 64)
        .tcp(40000, port, 1, 1024)
        .syn()
        .write(&mut packet, &[])?;
    Ok(BytesMut::from(packet.as_slice()))
}

fn datagram(payload: &[u8]) -> anyhow::Result<BytesMut> {
    let mut packet = Vec::new();
    etherparse::PacketBuilder::ipv4([192, 0, 2, 1], [192, 0, 2, 2], 64)
        .udp(40001, 1234)
        .write(&mut packet, payload)?;
    Ok(BytesMut::from(packet.as_slice()))
}

enum Exit {
    Stop,
    ReadError,
    Udp,
}

async fn exercise_generations(exit: Exit) -> anyhow::Result<()> {
    let (handlers, mut generations) = mpsc::unbounded_channel();
    let (devices, mut inputs) = mpsc::unbounded_channel();
    let rebind = Rebind::default();
    let stop = CancellationToken::new();
    let task = tokio::spawn(forward(
        move || {
            let (tx, rx) = mpsc::unbounded_channel();
            let _ = devices.send(tx);
            MemoryTun::new(rx)
        },
        Host(handlers, rebind.clone()),
        rebind.clone(),
        stop.clone(),
    ));

    for generation in 0..3 {
        let probe = generations.recv().await.context("missing handler")?;
        assert_eq!(probe.binding, generation);
        let input = inputs.recv().await.context("missing device")?;
        input.send(Ok(datagram(b"start")?))?;
        probe.udp.started.cancelled().await;
        // The local session must run without another accept, and must not
        // prevent the listener from rejecting or forwarding subsequent SYNs.
        input.send(Ok(syn(53)?))?;
        probe.local.started.cancelled().await;
        input.send(Ok(syn(80)?))?;
        probe.rejected.cancelled().await;
        input.send(Ok(syn(443)?))?;
        probe.forwarded.started.cancelled().await;
        assert!(!probe.local.dropped.is_cancelled());
        assert!(!probe.forwarded.dropped.is_cancelled());
        if generation == 0 {
            rebind.change.notify_one();
        } else if generation == 1 {
            // The UDP loop sees publication before the watcher can notify us.
            input.send(Ok(datagram(b"rebind")?))?;
        } else {
            match exit {
                Exit::Stop => stop.cancel(),
                Exit::ReadError => {
                    for _ in 0..64 {
                        input.send(Err(io::Error::other("device failed")))?;
                    }
                }
                Exit::Udp => input.send(Ok(datagram(b"exit")?))?,
            }
        }
        probe.local.dropped.cancelled().await;
        probe.forwarded.dropped.cancelled().await;
        probe.udp.dropped.cancelled().await;
        input.closed().await;
    }
    let result = task.await?;
    assert_eq!(Arc::strong_count(&rebind.change), 1);
    match exit {
        Exit::Stop => result?,
        Exit::ReadError => {
            assert!(matches!(result, Err(Error::Stopped("tun -> netstack"))))
        }
        Exit::Udp => assert!(matches!(result, Err(Error::Stopped("UDP handler")))),
    }
    assert!(generations.recv().await.is_none());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn rebind_and_exit_cancel_tcp_and_udp_sessions() -> anyhow::Result<()> {
    for exit in [Exit::Stop, Exit::ReadError, Exit::Udp] {
        tokio::time::timeout(Duration::from_secs(5), exercise_generations(exit))
            .await??;
    }
    Ok(())
}

#[tokio::test]
async fn admission_and_delayed_notifications_use_the_adopted_binding()
-> anyhow::Result<()> {
    let (handlers, mut generations) = mpsc::unbounded_channel();
    let (devices, mut inputs) = mpsc::unbounded_channel();
    let (updates, changes) = mpsc::channel(1);
    let stop = CancellationToken::new();
    let runner = forward_generations(
        || {
            let (tx, rx) = mpsc::unbounded_channel();
            let _ = devices.send(tx);
            MemoryTun::new(rx)
        },
        Host(handlers, Rebind::default()),
        changes,
        stop.clone(),
    );
    let exercise = async {
        let old = generations.recv().await.context("missing first handler")?;
        let input = inputs.recv().await.context("missing first device")?;
        // Publish before the watcher can send its wakeup.
        old.published.store(1, Ordering::SeqCst);
        input.send(Ok(syn(80)?))?;
        tokio::select! {
            () = old.rejected.cancelled() => anyhow::bail!("stale TCP admission"),
            () = input.closed() => {}
        }
        let current = generations.recv().await.context("missing successor")?;
        assert_eq!(current.binding, 1);
        let input = inputs.recv().await.context("missing successor device")?;
        input.send(Ok(syn(443)?))?;
        current.forwarded.started.cancelled().await;

        updates.send(()).await?;
        // Once consumed, the delayed wakeup must leave this same stack live.
        let _slot = updates.reserve().await?;
        input.send(Ok(syn(53)?))?;
        current.local.started.cancelled().await;
        assert!(!current.forwarded.dropped.is_cancelled());
        stop.cancel();
        input.closed().await;
        anyhow::Ok(())
    };
    tokio::time::timeout(Duration::from_secs(3), async {
        tokio::try_join!(runner.map_err(anyhow::Error::from), exercise)
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn pending_network_open_does_not_block_forwarding_or_stop()
-> anyhow::Result<()> {
    let (handlers, mut generations) = mpsc::unbounded_channel();
    let (devices, mut inputs) = mpsc::unbounded_channel();
    let open_started = Arc::new(Notify::new());
    let stop = CancellationToken::new();
    let task = tokio::spawn(forward(
        move || {
            let (tx, rx) = mpsc::unbounded_channel();
            let _ = devices.send(tx);
            MemoryTun::new(rx)
        },
        Host(handlers, Rebind::default()),
        DelayedOpen(open_started.clone()),
        stop.clone(),
    ));

    open_started.notified().await;
    let probe = generations.recv().await.context("missing handler")?;
    let input = inputs.recv().await.context("missing device")?;
    input.send(Ok(datagram(b"start")?))?;
    probe.udp.started.cancelled().await;

    stop.cancel();
    tokio::time::timeout(Duration::from_secs(2), task).await???;
    Ok(())
}

#[tokio::test]
async fn unexpected_watcher_exit_still_fails_forwarding() -> anyhow::Result<()> {
    let mut input = None;
    let (handlers, _generations) = mpsc::unbounded_channel();
    let (updates, changes) = mpsc::channel(1);
    drop(updates);
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        forward_generations(
            || {
                let (tx, rx) = mpsc::unbounded_channel();
                input = Some(tx);
                MemoryTun::new(rx)
            },
            Host(handlers, Rebind::default()),
            changes,
            CancellationToken::new(),
        ),
    )
    .await?;
    drop(input);
    assert!(matches!(result, Err(Error::Stopped("network watcher"))));
    Ok(())
}

#[tokio::test]
async fn forwarding_panic_joins_pending_watcher() -> anyhow::Result<()> {
    struct Panicking(Arc<Notify>);
    impl HandlerFactory for Panicking {
        type Handler = Probe;

        async fn handler(&self) -> Probe {
            self.0.notified().await;
            std::panic::resume_unwind(Box::new("handler failed"))
        }
    }

    let started = Arc::new(Notify::new());
    let task = tokio::spawn(forward(
        || MemoryTun::new(mpsc::unbounded_channel().1),
        Panicking(started.clone()),
        DelayedOpen(started.clone()),
        CancellationToken::new(),
    ));
    let result = tokio::time::timeout(Duration::from_secs(2), task).await?;
    assert!(matches!(result, Err(e) if e.is_panic()));
    assert_eq!(Arc::strong_count(&started), 1);
    Ok(())
}

#[tokio::test]
async fn stop_interrupts_pending_handler_creation() -> anyhow::Result<()> {
    struct Waiting(CancellationToken);
    impl HandlerFactory for Waiting {
        type Handler = Probe;

        async fn handler(&self) -> Probe {
            let _guard = self.0.clone().drop_guard();
            std::future::pending().await
        }
    }
    let dropped = CancellationToken::new();
    let stop = CancellationToken::new();
    let mut runner = std::pin::pin!(forward(
        || MemoryTun::new(mpsc::unbounded_channel().1),
        Waiting(dropped.clone()),
        Rebind::default(),
        stop.clone(),
    ));
    assert!(futures::poll!(&mut runner).is_pending());
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(2), runner).await??;
    assert!(dropped.is_cancelled());
    Ok(())
}
