use std::io;

use hickory_net::NetError;
use hickory_proto::op::ResponseCode;

use crate::common::errors::FailureReason;

/// `Clone` because concurrent lookups of a name share one result.
#[derive(thiserror::Error, Clone, Debug)]
pub enum DnsError {
    #[error(transparent)]
    Net(#[from] NetError),
    #[error("no record for hostname: {host} ({code})")]
    NoRecord { host: String, code: ResponseCode },
    #[error("invalid domain: {0}")]
    InvalidDomain(String),
    #[error("DNS message without a query")]
    NoQuery,
    #[error("ipv6 disabled")]
    Ipv6Disabled,
    #[error("no nameserver available for the query")]
    NoNameserver,
    #[error("unable to resolve DNS hostname {0} without a default resolver")]
    NoDefaultResolver(String),
    #[error(
        "system resolver does not support advanced dns features, please enable the \
         dns server in your config"
    )]
    SystemResolver,
    #[error("{0} has its own client")]
    OwnClient(super::dns_client::DNSNetMode),
}

impl DnsError {
    pub(crate) fn reason(&self) -> Option<FailureReason> {
        match self {
            // `transparent` hides the wrapped error from the source chain.
            Self::Net(err) => Some(FailureReason::of(err)),
            Self::NoRecord { .. } => Some(FailureReason::DnsNoAnswer),
            _ => None,
        }
    }
}

impl From<io::Error> for DnsError {
    fn from(err: io::Error) -> Self {
        Self::Net(err.into())
    }
}

impl From<DnsError> for io::Error {
    fn from(err: DnsError) -> Self {
        let kind = err
            .reason()
            .map_or(io::ErrorKind::Other, FailureReason::io_kind);
        Self::new(kind, err)
    }
}
