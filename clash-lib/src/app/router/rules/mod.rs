use std::fmt::Display;

use crate::session::Session;

pub mod composite;
pub mod domain;
pub mod domain_keyword;
pub mod domain_regex;
pub mod domain_suffix;
pub mod final_;
pub mod geodata;
pub mod geoip;
pub mod in_type;
pub mod in_user;
pub mod ip_asn;
pub mod ipcidr;
pub mod network;
pub mod port;
pub mod process;
pub mod ruleset;

pub trait RuleMatcher: Send + Sync + Unpin + Display {
    /// check if the rule should apply to the session
    fn apply(&self, sess: &Session) -> bool;

    /// the Proxy to use
    fn target(&self) -> &str;

    /// the actual content of the rule
    fn payload(&self) -> String;

    /// the type of the rule
    fn type_name(&self) -> &str;

    fn should_resolve_ip(&self) -> bool {
        false
    }

    /// Matches the source address rather than the destination.
    fn matches_source(&self) -> bool {
        false
    }

    fn should_find_process(&self) -> bool {
        false
    }

    fn size(&self) -> u16 {
        0
    }
}
