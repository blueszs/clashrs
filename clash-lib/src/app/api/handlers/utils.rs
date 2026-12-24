use std::{io, time::Duration};

use http::{HeaderMap, StatusCode, header};
use serde::Deserialize;

use super::ApiError;
use crate::{
    app::outbound::manager::ThreadSafeOutboundManager,
    proxy::AnyOutboundHandler,
    session::{Network, Session, SocksAddr},
};

/// A destination to route, as the diagnostic endpoints take it.
#[derive(Deserialize)]
pub struct TargetQuery {
    pub host: String,
    pub port: Option<u16>,
    #[serde(default)]
    pub network: Network,
}

impl TargetQuery {
    pub fn session(self) -> Result<Session, ApiError> {
        let destination = SocksAddr::try_from((self.host, self.port.unwrap_or(443)))
            .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
        Ok(Session {
            network: self.network,
            destination,
            ..Default::default()
        })
    }
}

/// Shared query-string parameters for all latency-test endpoints.
#[derive(Deserialize)]
pub struct DelayRequest {
    pub url: String,
    pub timeout: u16,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum GroupTestError {
    #[error("proxy is not a group")]
    NotAGroup,
    #[error("missing latency result for active proxy")]
    NoActiveResult,
    #[error("no proxies in group")]
    Empty,
    #[error("no result")]
    NoResult,
}

fn resolve_latency_test_url<'a>(
    group_url: Option<&'a str>,
    fallback_url: &'a str,
) -> &'a str {
    group_url
        .filter(|u| !u.trim().is_empty())
        .unwrap_or(fallback_url)
}

/// Run `url_test` over a group proxy and all its members, and if the group has
/// a non-empty latency test URL, use it as the test URL; otherwise, use the
/// provided fallback URL.
/// Returns the latency of the group active proxy if found, otherwise the
/// latency of the group itself.
pub async fn group_url_test(
    outbound_manager: &ThreadSafeOutboundManager,
    proxy: AnyOutboundHandler,
    fallback_url: &str,
    timeout: Duration,
) -> std::io::Result<(Duration, Duration)> {
    let group = proxy.try_as_group_handler().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, GroupTestError::NotAGroup)
    })?;
    let members = group.get_proxies().await;
    let active_proxy = group.get_active_proxy().await;
    let active_idx = active_proxy
        .as_ref()
        .and_then(|active| members.iter().position(|p| p.name() == active.name()));

    let proxy_for_test = proxy.clone();

    // Before `force_fastest`: a concurrent `connect_stream` uses up its flag,
    // and would switch to the fastest node of the old delays.
    let results = outbound_manager
        .url_test(
            &[vec![proxy_for_test], members].concat(),
            resolve_latency_test_url(
                group.group().test_url.as_deref(),
                fallback_url,
            ),
            timeout,
            true,
        )
        .await;

    // The next `fastest()` ignores the tolerance and takes the lowest delay.
    group.force_fastest();

    // if found active proxy, return the latency of the active proxy, otherwise
    // return the latency of the first proxy (which is the latency of the
    // group).
    let mut results = results.into_iter();
    let first = results.next();
    if let Some(idx) = active_idx {
        results
            .nth(idx)
            .or(first)
            .ok_or_else(|| io::Error::other(GroupTestError::NoActiveResult))?
    } else {
        first.ok_or_else(|| io::Error::other(GroupTestError::Empty))?
    }
}

pub fn is_request_websocket(header: &HeaderMap) -> bool {
    header
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|x| x.to_str().ok())
        // Firefox sends "Connection: keep-alive, Upgrade"
        .any(|x| x.to_ascii_lowercase().contains("upgrade"))
        && header
            .get(header::UPGRADE)
            .and_then(|x| x.to_str().ok().map(|x| x.to_ascii_lowercase()))
            == Some("websocket".to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::{
        Network, SocksAddr, StatusCode, TargetQuery, resolve_latency_test_url,
    };

    #[test]
    fn diagnostics_target_preserves_ip_literals_and_applies_defaults()
    -> anyhow::Result<()> {
        use serde_json::{from_value, json};

        let cases = [
            (
                json!({ "host": "example.test" }),
                Network::Tcp,
                SocksAddr::Domain("example.test".into(), 443),
            ),
            (
                json!({ "host": "192.0.2.1", "port": 53, "network": "udp" }),
                Network::Udp,
                SocksAddr::Ip("192.0.2.1:53".parse()?),
            ),
            (
                json!({ "host": "2001:db8::1" }),
                Network::Tcp,
                SocksAddr::Ip("[2001:db8::1]:443".parse()?),
            ),
        ];
        for (input, network, destination) in cases {
            let session = from_value::<TargetQuery>(input)?
                .session()
                .map_err(|err| anyhow::anyhow!(err.message))?;
            assert_eq!(session.network, network);
            assert_eq!(session.destination, destination);
        }
        Ok(())
    }

    #[test]
    fn diagnostics_target_checks_domain_size_and_rejects_invalid_network() {
        use serde_json::{from_value, json};

        let target = |size| TargetQuery {
            host: "a".repeat(size),
            port: None,
            network: Network::Tcp,
        };
        assert!(target(255).session().is_ok());
        assert_eq!(
            target(256).session().err().map(|err| err.status),
            Some(StatusCode::BAD_REQUEST)
        );
        assert!(
            from_value::<TargetQuery>(json!({
                "host": "example.test",
                "network": "icmp",
            }))
            .is_err()
        );
    }

    #[test]
    fn empty_or_whitespace_group_url_falls_back_to_request_url() {
        let fallback = "https://www.gstatic.com/generate_204";
        assert_eq!(resolve_latency_test_url(None, fallback), fallback);
        assert_eq!(resolve_latency_test_url(Some(""), fallback), fallback);
        assert_eq!(resolve_latency_test_url(Some("   "), fallback), fallback);
        assert_eq!(
            resolve_latency_test_url(
                Some("http://cp.cloudflare.com/generate_204"),
                fallback,
            ),
            "http://cp.cloudflare.com/generate_204"
        );
    }
}
