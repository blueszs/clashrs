use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

#[cfg(all(target_os = "linux", feature = "redir"))]
use crate::proxy::redir::RedirInbound;
#[cfg(feature = "shadowsocks")]
use crate::proxy::shadowsocks::inbound::{InboundOptions, ShadowsocksInbound};
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    feature = "tproxy"
))]
use crate::proxy::tproxy::TproxyInbound;
use crate::{
    app::dns::ThreadSafeDNSResolver,
    common::auth::ThreadSafeAuthenticator,
    config::{
        config::BindAddress,
        listener::{InboundOpts, InboundUser},
    },
    proxy::{
        anytls::inbound::{AnytlsInbound, InboundOptions as AnytlsInboundOptions},
        http::HttpInbound,
        hysteria2::inbound::{
            Hysteria2Inbound, InboundOptions as Hysteria2InboundOptions,
        },
        inbound::InboundHandlerTrait,
        mixed::MixedInbound,
        socks::inbound::SocksInbound,
        tunnel::TunnelInbound,
        utils::AllowLan,
    },
};

use crate::Dispatcher;
use network_interface::{Addr, NetworkInterfaceConfig};
use tokio::{sync::oneshot, task::JoinHandle};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, error, info, info_span, warn};

/// What every listener of the current config shares.
#[derive(Clone)]
pub(crate) struct ListenerContext {
    pub dispatcher: Arc<Dispatcher>,
    pub authenticator: ThreadSafeAuthenticator,
    pub dns_resolver: Option<ThreadSafeDNSResolver>,
    /// The top-level setting, followed by listeners without their own.
    pub allow_lan: AllowLan,
}

type UsersRx = Option<tokio::sync::watch::Receiver<Vec<InboundUser>>>;

/// The task that serves one inbound.
pub(crate) struct ListenerTask {
    stop: CancellationToken,
    task: JoinHandle<()>,
}

impl ListenerTask {
    /// Also returns a receiver of what could not be bound, sent once every
    /// address was tried.
    pub fn spawn(
        opts: &InboundOpts,
        ctx: &ListenerContext,
        users_rx: UsersRx,
        parent: &CancellationToken,
    ) -> (Self, oneshot::Receiver<Vec<String>>) {
        let stop = parent.child_token();
        let (bound_tx, bound_rx) = oneshot::channel();
        let task = tokio::spawn(serve(
            opts.common_opts().name.clone(),
            build_handlers(opts, ctx, users_rx),
            stop.clone(),
            bound_tx,
        ));
        (Self { stop, task }, bound_rx)
    }

    pub fn is_running(&self) -> bool {
        !self.task.is_finished()
    }

    pub fn stop(&self) {
        self.stop.cancel();
    }

    /// Waits until the listener is stopped and its ports can be bound again.
    pub async fn join(self) {
        if let Err(e) = self.task.await {
            error!("inbound listener task failed: {e}");
        }
    }
}

async fn serve(
    name: String,
    handlers: Result<Vec<Arc<dyn InboundHandlerTrait>>, crate::Error>,
    stop: CancellationToken,
    bound: oneshot::Sender<Vec<String>>,
) {
    let mut failures = Vec::new();
    let mut failed = |what: &str, e: &dyn std::fmt::Display| {
        error!("inbound {name}: {what}: {e}");
        failures.push(format!("{name}: {what}: {e}"));
    };
    let handlers = handlers.unwrap_or_else(|e| {
        failed("cannot be created", &e);
        Vec::new()
    });
    let mut serving = Vec::new();
    for handler in &handlers {
        if handler.handle_tcp() {
            match handler.listen_tcp().await {
                Ok(listener) => serving.push(listener),
                Err(e) => failed("TCP listen failed", &e),
            }
        }
        if handler.handle_udp() {
            let span = info_span!("udp_listener", inbound = %name);
            match handler.listen_udp().instrument(span.clone()).await {
                Ok(listener) => serving.push(Box::pin(listener.instrument(span))),
                Err(e) => failed("UDP listen failed", &e),
            }
        }
    }
    let _ = bound.send(failures);
    if serving.is_empty() {
        return;
    }
    let serving =
        futures::future::join_all(serving.into_iter().map(async |listener| {
            if let Err(e) = listener.await {
                error!("inbound {name} failed: {e}");
            }
        }));
    tokio::select! {
        _ = serving => warn!("inbound {name} has exited"),
        () = stop.cancelled() => info!("inbound {name} is closed"),
    }
    for handler in &handlers {
        handler.released().await;
    }
}

/// One handler for each address that the inbound listens on.
fn build_handlers(
    opts: &InboundOpts,
    ctx: &ListenerContext,
    users_rx: UsersRx,
) -> Result<Vec<Arc<dyn InboundHandlerTrait>>, crate::Error> {
    if cfg!(target_os = "ios") && is_ipv4_wildcard(opts.common_opts().listen.0) {
        return build_ios_unspecified_handlers(opts, ctx, users_rx);
    }
    Ok(build_handler(opts, ctx, users_rx)?.into_iter().collect())
}

/// Only `0.0.0.0` is expanded per interface on iOS; `[::]` binds as is.
fn is_ipv4_wildcard(addr: IpAddr) -> bool {
    matches!(addr, IpAddr::V4(v4) if v4.is_unspecified())
}

/// Takes every usable IPv4 once, since cellular interfaces can report the
/// same one.
fn ipv4_bind_addrs(
    addrs: impl IntoIterator<Item = Ipv4Addr>,
) -> impl Iterator<Item = Ipv4Addr> {
    let mut seen = HashSet::new();
    addrs.into_iter().filter(move |ip| {
        !ip.is_unspecified()
            && !ip.is_link_local()
            && !ip.is_multicast()
            && seen.insert(*ip)
    })
}

fn build_ios_unspecified_handlers(
    opts: &InboundOpts,
    ctx: &ListenerContext,
    users_rx: UsersRx,
) -> Result<Vec<Arc<dyn InboundHandlerTrait>>, crate::Error> {
    let ifaces = network_interface::NetworkInterface::show().map_err(|e| {
        crate::Error::Operation(format!("failed to get network interfaces: {e}"))
    })?;
    let iface_v4s = ifaces.into_iter().flat_map(|iface| iface.addr).filter_map(
        |addr| match addr {
            Addr::V4(v4) => Some(v4.ip),
            _ => None,
        },
    );

    let mut handlers = Vec::new();
    for iface_addr in ipv4_bind_addrs(iface_v4s) {
        let mut opts = opts.clone();
        opts.common_opts_mut().listen = BindAddress(IpAddr::V4(iface_addr));
        handlers.extend(build_handler(&opts, ctx, users_rx.clone())?);
    }
    if handlers.is_empty() {
        return Err(crate::Error::Operation(
            "no listener on any IPv4 interface".to_owned(),
        ));
    }
    Ok(handlers)
}

/// `None` for an inbound that this platform does not support.
fn build_handler(
    listener: &InboundOpts,
    ctx: &ListenerContext,
    users_rx: UsersRx,
) -> Result<Option<Arc<dyn InboundHandlerTrait>>, crate::Error> {
    let ListenerContext {
        dispatcher,
        authenticator,
        #[allow(unused)]
        dns_resolver,
        allow_lan,
    } = ctx.clone();
    let fw_mark = listener.common_opts().fw_mark;
    let allow_lan = match listener.common_opts().allow_lan {
        Some(own) => own.into(),
        None => allow_lan,
    };
    let users_rx = users_rx.unwrap_or_else(|| {
        // The users never change.
        let users = listener.users().cloned().unwrap_or_default();
        tokio::sync::watch::channel(users).1
    });
    let handler: Arc<dyn InboundHandlerTrait> = match listener {
        InboundOpts::Http { common_opts, .. } => Arc::new(HttpInbound::new(
            (common_opts.listen.0, common_opts.port).into(),
            allow_lan,
            dispatcher,
            authenticator,
            fw_mark,
        )),

        InboundOpts::Socks { common_opts, .. } => Arc::new(SocksInbound::new(
            (common_opts.listen.0, common_opts.port).into(),
            allow_lan,
            dispatcher,
            authenticator,
            fw_mark,
        )),
        InboundOpts::Mixed { common_opts, .. } => Arc::new(MixedInbound::new(
            (common_opts.listen.0, common_opts.port).into(),
            allow_lan,
            dispatcher,
            authenticator,
            fw_mark,
        )),
        #[cfg(feature = "tproxy")]
        InboundOpts::TProxy {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            common_opts,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            dns_hijack,
            ..
        } => {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                Arc::new(TproxyInbound::new(
                    (common_opts.listen.0, common_opts.port).into(),
                    allow_lan,
                    dispatcher,
                    fw_mark,
                    dns_resolver,
                    *dns_hijack,
                ))
            }

            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                warn!("tproxy is not supported on this platform");
                return Ok(None);
            }
        }
        #[cfg(feature = "redir")]
        InboundOpts::Redir {
            #[cfg(target_os = "linux")]
            common_opts,
            ..
        } => {
            #[cfg(target_os = "linux")]
            {
                Arc::new(RedirInbound::new(
                    (common_opts.listen.0, common_opts.port).into(),
                    allow_lan,
                    dispatcher,
                    fw_mark,
                ))
            }
            #[cfg(not(target_os = "linux"))]
            {
                warn!("redir is not supported on this platform");
                return Ok(None);
            }
        }
        InboundOpts::Tunnel {
            common_opts,
            network,
            target,
            proxy,
        } => Arc::new(
            TunnelInbound::new(
                (common_opts.listen.0, common_opts.port).into(),
                dispatcher,
                network.clone(),
                target.clone(),
                fw_mark,
            )?
            .with_proxy(proxy.clone()),
        ),
        #[cfg(feature = "shadowsocks")]
        InboundOpts::Shadowsocks {
            common_opts,
            udp,
            cipher,
            password,
            ..
        } => Arc::new(ShadowsocksInbound::new(InboundOptions {
            addr: (common_opts.listen.0, common_opts.port).into(),
            password: password.clone(),
            udp: *udp,
            cipher: cipher.clone(),
            allow_lan,
            dispatcher,
            authenticator,
            fw_mark,
            users_rx,
        })),
        InboundOpts::Anytls {
            common_opts,
            password,
            certificate,
            private_key,
            fallback,
            ..
        } => Arc::new(AnytlsInbound::new(AnytlsInboundOptions {
            addr: (common_opts.listen.0, common_opts.port).into(),
            password: password.clone(),
            certificate: certificate.clone(),
            private_key: private_key.clone(),
            fallback: fallback.clone(),
            allow_lan,
            dispatcher,
            fw_mark,
            users_rx,
        })?),
        InboundOpts::Hysteria2 {
            common_opts,
            password,
            certificate,
            private_key,
            ..
        } => Arc::new(Hysteria2Inbound::new(Hysteria2InboundOptions {
            addr: (common_opts.listen.0, common_opts.port).into(),
            password: password.clone(),
            certificate: certificate.clone(),
            private_key: private_key.clone(),
            allow_lan,
            dispatcher,
            fw_mark,
            users_rx,
        })?),
    };
    Ok(Some(handler))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{ipv4_bind_addrs, is_ipv4_wildcard};

    fn collect(ifaces: Vec<Vec<Ipv4Addr>>) -> Vec<Ipv4Addr> {
        ipv4_bind_addrs(ifaces.into_iter().flatten()).collect()
    }

    #[test]
    fn only_ipv4_wildcard_is_expanded() {
        assert!(is_ipv4_wildcard(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        assert!(!is_ipv4_wildcard(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
        assert!(!is_ipv4_wildcard(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!is_ipv4_wildcard(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn duplicate_addresses_bind_once() {
        let a = Ipv4Addr::new(10, 0, 0, 2);
        let b = Ipv4Addr::new(192, 168, 1, 5);
        assert_eq!(collect(vec![vec![a], vec![b], vec![a]]), vec![a, b]);
    }

    #[test]
    fn invalid_addresses_are_skipped() {
        let valid = Ipv4Addr::new(10, 0, 0, 2);
        let ifaces = vec![
            vec![Ipv4Addr::UNSPECIFIED],
            vec![Ipv4Addr::new(169, 254, 1, 1)],
            vec![Ipv4Addr::new(224, 0, 0, 1)],
            vec![],
            vec![Ipv4Addr::new(169, 254, 1, 1), valid],
        ];
        assert_eq!(collect(ifaces), vec![valid]);
    }

    #[test]
    fn loopback_is_kept() {
        assert_eq!(
            collect(vec![vec![Ipv4Addr::LOCALHOST]]),
            vec![Ipv4Addr::LOCALHOST]
        );
    }

    #[test]
    fn secondary_addresses_are_kept() {
        let first = Ipv4Addr::new(10, 0, 0, 2);
        let second = Ipv4Addr::new(10, 0, 0, 3);
        assert_eq!(collect(vec![vec![first, second]]), vec![first, second]);
    }
}
