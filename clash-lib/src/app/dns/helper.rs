use crate::{
    app::net::SharedOutboundInterface,
    common::socket_mark::SocketMark,
    config::internal::proxy::PROXY_DIRECT,
    dns::{
        ClashResolver, EdnsClientSubnet, RuleDispatch, ThreadSafeDNSClient,
        dns_client::{DNSNetMode, DnsClient, Opts},
    },
    proxy::utils::WeakOutboundHandlerRegistry,
};
use hickory_proto::rr::rdata::opt::EdnsCode;
use std::{net::SocketAddr, sync::Arc};
use tracing::{debug, warn};

use super::{config::NameServer, system::SystemClient};

/// What the nameservers of one DNS config share.
#[derive(Clone, Default)]
pub struct ClientOptions {
    pub edns_client_subnet: Option<EdnsClientSubnet>,
    pub fw_mark: Option<SocketMark>,
    pub default_iface: Option<SharedOutboundInterface>,
    /// Where we answer DNS ourselves; `system` must not ask there.
    pub own_dns: Vec<SocketAddr>,
}

pub async fn make_clients(
    servers: Vec<NameServer>,
    resolver: Option<Arc<dyn ClashResolver>>,
    outbounds: WeakOutboundHandlerRegistry,
    rule_dispatch: Option<Arc<RuleDispatch>>,
    options: &ClientOptions,
) -> Vec<ThreadSafeDNSClient> {
    let mut rv: Vec<ThreadSafeDNSClient> = Vec::new();

    for s in servers {
        debug!("building nameserver: {}", s);

        if s.net == DNSNetMode::System {
            rv.push(Arc::new(SystemClient::new(
                s.interface,
                resolver.clone(),
                // Like DHCP servers, these get no client subnet.
                ClientOptions {
                    edns_client_subnet: None,
                    ..options.clone()
                },
            )));
            continue;
        }

        // An explicit `#proxy=...` always wins — rule-engine routing is only
        // applied to nameservers that opted into the default DIRECT path.
        let rd = if s.proxy.is_none() {
            rule_dispatch.clone()
        } else {
            None
        };

        let port = if s.net == DNSNetMode::Dhcp { 0 } else { s.port };

        match DnsClient::new_client(Opts {
            father: resolver.as_ref().cloned(),
            host: s.host.clone(),
            port,
            net: s.net.to_owned(),
            path: s.path.clone(),
            iface: s
                .interface
                .clone()
                .inspect(|x| debug!("DNS client interface: {:?}", x)),
            default_iface: options.default_iface.clone(),
            proxy: s.proxy.clone().unwrap_or(PROXY_DIRECT.to_string()),
            outbounds: outbounds.clone(),
            ecs: options.edns_client_subnet.clone(),
            fw_mark: options.fw_mark,
            rule_dispatch: rd,
        })
        .await
        {
            Ok(c) => rv.push(c),
            Err(e) => warn!("initializing DNS client {} with error {}", &s, e),
        }
    }

    rv
}

pub fn build_dns_response_message(
    req: &hickory_proto::op::Message,
    recursive_available: bool,
) -> hickory_proto::op::Message {
    let mut res =
        hickory_proto::op::Message::response(req.metadata.id, req.metadata.op_code);

    res.metadata.recursion_available = recursive_available;
    res.metadata.recursion_desired = req.metadata.recursion_desired;
    res.metadata.checking_disabled = req.metadata.checking_disabled;

    res.add_queries(req.queries.iter().cloned());

    if let Some(edns) = req.edns.clone() {
        res.set_edns(edns);
    }

    if let Some(edns) = res.edns.as_mut() {
        // Remove only padding options, keep everything else
        edns.options_mut().remove(EdnsCode::Padding);
    }

    res
}

/// Upstream replies that mean "this server could not answer", as opposed to a
/// real answer such as NOERROR or NXDOMAIN.
pub fn is_server_failure(msg: &hickory_proto::op::Message) -> bool {
    use hickory_proto::op::ResponseCode;
    matches!(
        msg.metadata.response_code,
        ResponseCode::ServFail | ResponseCode::Refused
    )
}
