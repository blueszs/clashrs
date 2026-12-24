use crate::{
    app::{
        dispatcher::Dispatcher, dns::ThreadSafeDNSResolver, net::OutboundInterface,
    },
    common::socket_mark::SocketMark,
    config::config::TunDnsHijack,
    proxy::{
        datagram::{ChannelDatagram, UdpPacket},
        dns_hijack::DnsHijacker,
    },
    session::{Network, Session, Type},
};
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::{debug, trace, warn};

async fn enqueue(
    requests: &mpsc::Sender<UdpPacket>,
    packet: UdpPacket,
    binding_changed: impl FnOnce() -> bool,
) -> Option<()> {
    // The binding may change while the dispatcher queue is full.
    let slot = requests.reserve().await.ok()?;
    if binding_changed() {
        return None;
    }
    slot.send(packet);
    Some(())
}

pub(crate) async fn handle_inbound_datagram(
    socket: oxi_tun::UdpSocket,
    dispatcher: Arc<Dispatcher>,
    resolver: ThreadSafeDNSResolver,
    interface: Option<OutboundInterface>,
    so_mark: Option<SocketMark>,
    dns_hijack: TunDnsHijack,
    binding_changed: impl Fn() -> bool,
) {
    let (mut reader, mut writer) = socket.split();
    let dns_writer = writer.clone();
    let (udp_stream, requests, mut replies) = ChannelDatagram::channel(32);

    let sess = Session {
        network: Network::Udp,
        typ: Type::Tun,
        iface: interface.inspect(|x| {
            debug!("selecting outbound interface: {:?} for tun UDP traffic", x);
        }),
        so_mark,
        ..Default::default()
    };

    let session = dispatcher.datagram_session(sess, Box::new(udp_stream), None);

    // dispatcher -> tun
    let to_tun = async move {
        while let Some(pkt) = replies.recv().await {
            trace!("tun <- dispatcher: {:?}", pkt);
            if let Err(e) = writer
                .send(
                    (
                        pkt.data,
                        pkt.src_addr.must_into_socket_addr(),
                        pkt.dst_addr.must_into_socket_addr(),
                    )
                        .into(),
                )
                .await
            {
                warn!("failed to send udp packet to netstack: {}", e);
            }
        }
    };

    // tun -> dispatcher
    let from_tun = async move {
        let mut dns = DnsHijacker::new(resolver);
        while let Some(oxi_tun::UdpPacket {
            data,
            local_addr,
            remote_addr,
        }) = reader.recv().await
        {
            if remote_addr.ip().is_multicast() {
                continue;
            }

            if dns_hijack.matches(remote_addr, Network::Udp) {
                if binding_changed() {
                    break;
                }
                trace!("tun dns hijack: {local_addr} -> {remote_addr}");
                let mut dns_writer = dns_writer.clone();
                dns.spawn(data.data().to_vec(), move |reply| async move {
                    if let Err(e) = dns_writer
                        .send((reply, remote_addr, local_addr).into())
                        .await
                    {
                        warn!("failed to return TUN DNS response: {e}");
                    }
                });
                continue;
            }

            let pkt = UdpPacket {
                data: data.data().into(),
                src_addr: local_addr.into(),
                dst_addr: remote_addr.into(),
                inbound_user: None,
            };

            trace!("tun -> dispatcher: {:?}", pkt);

            if enqueue(&requests, pkt, &binding_changed).await.is_none() {
                break;
            }
        }
    };

    debug!("tun UDP ready");

    tokio::select! {
        () = session => {}
        () = to_tun => {}
        () = from_tun => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Config,
        app::{dns::EnhancedResolver, profile::ThreadSafeCacheFile},
    };
    use anyhow::Context;
    use futures::{SinkExt, StreamExt};
    use hickory_proto::{
        op::{Message, Query},
        rr::{Name, RecordType},
    };
    use std::time::Duration;
    use tokio::{sync::mpsc, time::timeout};

    #[tokio::test]
    async fn rebind_while_dispatch_queue_is_full_discards_waiting_packet()
    -> anyhow::Result<()> {
        let (tx, mut rx) = mpsc::channel(1);
        tx.send(UdpPacket::default()).await?;
        let stale = std::cell::Cell::new(false);
        let mut pending =
            std::pin::pin!(enqueue(&tx, UdpPacket::default(), || stale.get()));
        assert!(futures::poll!(&mut pending).is_pending());
        stale.set(true);
        rx.try_recv()?;
        assert!(pending.await.is_none());
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn dropping_udp_handler_releases_dns_worker_with_netstack_still_open()
    -> anyhow::Result<()> {
        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir()?;
        let config = Config::Str("{}".into()).try_parse()?;
        let components =
            crate::create_components(cwd.path().into(), "cache.db", config, None)
                .await?;

        // A separate resolver lets us observe the last query reference going
        // away independently of the dispatcher's own resolver.
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let config = Config::Str(format!(
            "dns: {{enable: true, nameserver: ['{}']}}",
            upstream.local_addr()?
        ))
        .try_parse()?;
        let cache = ThreadSafeCacheFile::new(
            cwd.path().join("dns.db").to_str().context("cache path")?,
            false,
        );
        let resolver = Arc::new(
            EnhancedResolver::new(
                config.dns,
                cache,
                None,
                &Default::default(),
                None,
                None,
                None,
            )
            .await,
        );
        let worker = Arc::downgrade(&resolver);
        let (stack, _tcp, udp) = oxi_tun::NetStack::new();
        let (mut input, mut output) = stack.split();
        let mut handler = Box::pin(handle_inbound_datagram(
            udp,
            components.dispatcher,
            resolver,
            None,
            None,
            TunDnsHijack::Udp53,
            || false,
        ));
        let (out, mut sent) = mpsc::channel(1);
        let (_, mut client) =
            oxi_tun::UdpSocket::new(mpsc::unbounded_channel().1, out).split();
        let mut query = Message::query();
        query.add_query(Query::query(
            Name::from_ascii("pending.example.")?,
            RecordType::A,
        ));
        let src: std::net::SocketAddr = "192.0.2.1:1234".parse()?;
        let dst: std::net::SocketAddr = "192.0.2.53:53".parse()?;
        client.send((query.to_vec()?, src, dst).into()).await?;
        input
            .send(sent.recv().await.context("missing query")?)
            .await?;

        let mut buf = [0; 2048];
        let (size, peer) = timeout(Duration::from_secs(3), async {
            tokio::select! {
                () = &mut handler => anyhow::bail!("UDP handler exited before DNS exchange"),
                result = upstream.recv_from(&mut buf) => Ok::<_, anyhow::Error>(result?),
            }
        }).await??;
        let received = Message::from_vec(&buf[..size])?;
        assert_eq!(received.queries, query.queries);
        drop(handler);
        // Aborted tasks can retain their resolver until Tokio next polls them.
        timeout(Duration::from_secs(1), async {
            while worker.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await?;

        let mut late =
            Message::response(received.metadata.id, received.metadata.op_code);
        late.add_queries(received.queries);
        upstream.send_to(&late.to_vec()?, peer).await?;
        assert!(
            timeout(Duration::from_millis(100), output.next())
                .await
                .is_err()
        );
        Ok(())
    }
}
