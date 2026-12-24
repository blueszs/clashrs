use tracing::warn;

use std::net::IpAddr;

use super::RuleMatcher;
use crate::{app::mmdb::MmdbLookup, session::Session};

#[derive(Clone)]
pub struct GeoIP {
    pub target: String,
    pub country_code: String,
    pub no_resolve: bool,
    pub mmdb: Option<MmdbLookup>,
}

impl std::fmt::Display for GeoIP {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GeoIP({} - {})", self.target, self.country_code)
    }
}

/// The addresses that `GEOIP,LAN` matches in mihomo.
fn is_lan(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_link_local()
        }
        IpAddr::V6(ip) => {
            ip.is_unique_local()
                || ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_unicast_link_local()
        }
    }
}

impl RuleMatcher for GeoIP {
    fn apply(&self, sess: &Session) -> bool {
        let ip = sess.resolved_ip.or(sess.destination.ip());

        if let Some(ip) = ip {
            if self.country_code.eq_ignore_ascii_case("LAN") {
                is_lan(ip)
            } else if let Some(mmdb) = &self.mmdb {
                mmdb.lookup_country(ip)
                    .is_ok_and(|country| country.matches(&self.country_code))
            } else {
                warn!(
                    "GeoIP lookup failed: MMDB not available. Maybe config.mmdb is \
                     not set?"
                );
                false
            }
        } else {
            false
        }
    }

    fn target(&self) -> &str {
        self.target.as_str()
    }

    fn payload(&self) -> String {
        self.country_code.clone()
    }

    fn type_name(&self) -> &str {
        "GeoIP"
    }

    fn should_resolve_ip(&self) -> bool {
        !self.no_resolve
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_needs_no_database() -> anyhow::Result<()> {
        let rule = GeoIP {
            target: "DIRECT".to_owned(),
            country_code: "LAN".to_owned(),
            no_resolve: false,
            mmdb: None,
        };
        for (destination, expected) in [
            ("192.168.1.1:80", true),
            ("127.0.0.1:80", true),
            ("[fd00::1]:80", true),
            ("[::ffff:10.0.0.1]:80", true),
            ("1.1.1.1:80", false),
            ("[2606:4700::1]:80", false),
        ] {
            let sess = Session {
                destination: destination.parse()?,
                ..Default::default()
            };
            assert_eq!(rule.apply(&sess), expected, "{destination}");
        }
        Ok(())
    }
}
