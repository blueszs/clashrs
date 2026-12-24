use std::io;

use async_trait::async_trait;
use hickory_proto::op;

use crate::{
    app::dns::{ClashResolver, DnsError, ResolverKind, ThreadSafeDNSResolver},
    proxy::{
        ConnectedDatagram, ConnectedStream, ConnectorType, DialWithConnector,
        OutboundHandler, OutboundType,
    },
    session::{ProxyName, Session},
};

pub struct NoopResolver;

#[async_trait]
impl ClashResolver for NoopResolver {
    async fn resolve(
        &self,
        _host: &str,
        _enhanced: bool,
    ) -> Result<Option<std::net::IpAddr>, DnsError> {
        Ok(None)
    }

    async fn resolve_v4(
        &self,
        _host: &str,
        _enhanced: bool,
    ) -> Result<Vec<std::net::Ipv4Addr>, DnsError> {
        Ok(vec![])
    }

    async fn resolve_v6(
        &self,
        _host: &str,
        _enhanced: bool,
    ) -> Result<Vec<std::net::Ipv6Addr>, DnsError> {
        Ok(vec![])
    }

    async fn cached_for(&self, _ip: std::net::IpAddr) -> Option<String> {
        None
    }

    /// Used for DNS Server
    async fn exchange(
        &self,
        _message: &op::Message,
    ) -> Result<op::Message, DnsError> {
        Err(DnsError::SystemResolver)
    }

    /// Only used for look up fake IP
    async fn reverse_lookup(&self, _ip: std::net::IpAddr) -> Option<String> {
        None
    }

    async fn is_fake_ip(&self, _ip: std::net::IpAddr) -> bool {
        false
    }

    fn fake_ip_enabled(&self) -> bool {
        false
    }

    fn ipv6(&self) -> bool {
        false
    }

    fn set_ipv6(&self, _enable: bool) {}

    fn kind(&self) -> ResolverKind {
        ResolverKind::Clash
    }
}

#[derive(Debug)]
pub struct NoopOutboundHandler {
    pub name: ProxyName,
}

#[async_trait]
impl DialWithConnector for NoopOutboundHandler {
    fn support_dialer(&self) -> Option<&str> {
        None
    }
}

#[async_trait]
impl OutboundHandler for NoopOutboundHandler {
    fn identity(&self) -> &ProxyName {
        &self.name
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Direct
    }

    async fn support_udp(&self) -> bool {
        false
    }

    async fn connect_stream(
        &self,
        _sess: &Session,
        _resolver: ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedStream> {
        Err(io::Error::other("noop"))
    }

    async fn connect_datagram(
        &self,
        _sess: &Session,
        _resolver: ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedDatagram> {
        Err(io::Error::other("noop"))
    }

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::None
    }
}
