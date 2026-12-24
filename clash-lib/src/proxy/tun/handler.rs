use super::{
    bindings::{BindingSnapshot, Bindings},
    datagram::handle_inbound_datagram,
    dns,
    runner::TunRunner,
    stream::handle_inbound_stream,
};
use crate::{
    app::{
        dispatcher::Dispatcher,
        dns::ThreadSafeDNSResolver,
        net::{InterfaceSelection, ReceivingTun, SharedOutboundInterface},
    },
    common::socket_mark::SocketMark,
    config::config::{TunConfig, TunDnsHijack},
    session::Network,
};
use oxi_tun::{
    HandlerFactory, TcpAction, TcpStream, TunHandler, TunHost, UdpSocket,
};
use std::sync::Arc;
use tokio::sync::Semaphore;
use tracing::debug;

#[derive(Clone)]
pub(crate) struct ClashHost {
    bindings: Bindings,
    dispatcher: Arc<Dispatcher>,
    hijack: TunDnsHijack,
    mark: Option<SocketMark>,
}

impl TunRunner {
    pub(crate) fn new(
        cfg: TunConfig,
        interface: SharedOutboundInterface,
        selection: InterfaceSelection,
        dispatcher: Arc<Dispatcher>,
        resolver: ThreadSafeDNSResolver,
        dispatch_active: bool,
    ) -> Self {
        let host = ClashHost {
            bindings: Bindings::new(
                interface,
                dispatcher.default_interface().clone(),
                selection,
                resolver,
                dispatch_active,
            ),
            dispatcher,
            hijack: cfg.dns_interception.clone(),
            mark: cfg.so_mark,
        };
        Self::with_host(cfg.into(), host)
    }
}

impl ClashHost {
    pub(super) async fn activate_bindings(&self) {
        self.bindings.activate_dispatch().await;
    }
}

impl TunHost for ClashHost {
    type Network = Bindings;
    type Registration = ReceivingTun;

    fn register(&self, index: u32) -> ReceivingTun {
        ReceivingTun::register(index)
    }

    fn network_changes(&self) -> Self::Network {
        self.bindings.clone()
    }
}

impl HandlerFactory for ClashHost {
    type Handler = Generation;

    async fn handler(&self) -> Generation {
        Generation {
            state: Arc::new(GenerationState {
                dispatcher: self.dispatcher.clone(),
                binding: self.bindings.snapshot().await,
                resolver: self.bindings.resolver.clone(),
                mark: self.mark,
                hijack: self.hijack.clone(),
                tcp_dns: Arc::new(Semaphore::new(dns::MAX_TCP_SESSIONS)),
            }),
        }
    }
}

#[derive(Clone)]
pub(crate) struct Generation {
    state: Arc<GenerationState>,
}

struct GenerationState {
    dispatcher: Arc<Dispatcher>,
    binding: BindingSnapshot,
    resolver: ThreadSafeDNSResolver,
    mark: Option<SocketMark>,
    hijack: TunDnsHijack,
    tcp_dns: Arc<Semaphore>,
}

impl TunHandler for Generation {
    fn binding_changed(&self) -> bool {
        self.state.binding.changed()
    }

    fn on_tcp(
        self,
        stream: TcpStream,
    ) -> TcpAction<
        impl Future<Output = ()> + Send + 'static,
        impl Future<Output = ()> + Send + 'static,
    > {
        if self
            .state
            .hijack
            .matches(stream.remote_addr(), Network::Tcp)
        {
            let Ok(permit) = self.state.tcp_dns.clone().try_acquire_owned() else {
                return TcpAction::Drop;
            };
            return TcpAction::Local(async move {
                let _permit = permit;
                if let Err(e) = dns::serve_tcp(stream, &self.state.resolver).await {
                    debug!("TUN TCP DNS session ended: {e}");
                }
            });
        }
        TcpAction::Forward(handle_inbound_stream(
            stream,
            self.state.dispatcher.clone(),
            self.state.binding.interface.clone(),
            self.state.mark,
        ))
    }

    async fn run_udp(self, socket: UdpSocket) {
        handle_inbound_datagram(
            socket,
            self.state.dispatcher.clone(),
            self.state.resolver.clone(),
            self.state.binding.interface.clone(),
            self.state.mark,
            self.state.hijack.clone(),
            || self.binding_changed(),
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context;
    use futures::{SinkExt, StreamExt};
    use oxi_tun::{NetStack, Packet};
    use std::time::Duration;

    async fn components(hijack: &str) -> anyhow::Result<crate::RuntimeComponents> {
        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir()?;
        let cfg = crate::Config::Str(format!(
            "dns: {{enable: true, enhanced-mode: fake-ip, nameserver: \
             [192.0.2.53]}}\ntun: {{dns-hijack: {hijack}}}"
        ))
        .try_parse()?;
        Ok(
            crate::create_components(cwd.path().into(), "cache.db", cfg, None)
                .await?,
        )
    }

    fn syn(port: u16) -> Packet {
        use smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket};
        let mut wire = vec![0; 40];
        let mut ip = Ipv4Packet::new_unchecked(&mut wire[..]);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(40);
        ip.set_hop_limit(64);
        ip.set_next_header(IpProtocol::Tcp);
        ip.set_src_addr([192, 0, 2, 1].into());
        ip.set_dst_addr([192, 0, 2, 53].into());
        ip.fill_checksum();
        let (src, dst) = (ip.src_addr().into(), ip.dst_addr().into());
        let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
        tcp.set_header_len(20);
        tcp.set_src_port(40000);
        tcp.set_dst_port(port);
        tcp.set_syn(true);
        tcp.set_window_len(1024);
        tcp.fill_checksum(&src, &dst);
        Packet::new(wire)
    }

    async fn stream(port: u16) -> anyhow::Result<TcpStream> {
        let (stack, mut listener, _udp) = NetStack::new();
        let (mut input, _output) = stack.split();
        input.send(syn(port)).await?;
        tokio::time::timeout(Duration::from_secs(3), listener.next())
            .await?
            .context("no TCP stream")
    }

    #[tokio::test]
    async fn tcp_dns_claims_capacity_before_scheduling_and_releases_on_cancel()
    -> anyhow::Result<()> {
        let runtime = components("['192.0.2.53:5353']").await?;
        let generation: Generation = runtime.tun_runner.host.handler().await;
        assert!(matches!(
            generation.clone().on_tcp(stream(53).await?),
            TcpAction::Forward(_)
        ));
        let _busy = generation
            .state
            .tcp_dns
            .try_acquire_many((dns::MAX_TCP_SESSIONS - 1).try_into()?)?;
        let (stack, mut listener, _udp) = NetStack::new();
        let (mut input, _output) = stack.split();
        input.send(syn(5353)).await?;
        let dns_stream =
            tokio::time::timeout(Duration::from_secs(3), listener.next())
                .await?
                .context("no TCP DNS stream")?;
        let TcpAction::Local(local) = generation.clone().on_tcp(dns_stream) else {
            anyhow::bail!("expected a local DNS session")
        };
        assert_eq!(generation.state.tcp_dns.available_permits(), 0);
        assert!(matches!(
            generation.clone().on_tcp(stream(5353).await?),
            TcpAction::Drop
        ));
        let mut sessions = futures::stream::FuturesUnordered::new();
        sessions.push(local);
        assert!(futures::poll!(sessions.next()).is_pending());
        assert_eq!(generation.state.tcp_dns.available_permits(), 0);
        drop(sessions);
        assert_eq!(generation.state.tcp_dns.available_permits(), 1);
        let legacy = components("true").await?;
        let generation = legacy.tun_runner.host.handler().await;
        assert!(matches!(
            generation.on_tcp(stream(53).await?),
            TcpAction::Forward(_)
        ));
        Ok(())
    }
}
