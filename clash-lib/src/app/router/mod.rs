use super::{
    dns::ThreadSafeDNSResolver,
    remote_content_manager::providers::{
        file_vehicle, http_vehicle,
        rule_provider::{
            RuleProviderImpl, RuleProviderOptions, ThreadSafeRuleProvider,
        },
    },
};
use crate::{
    Error,
    app::router::rules::{
        domain::Domain, domain_keyword::DomainKeyword, domain_suffix::DomainSuffix,
        final_::Final, ipcidr::IpCidr, ruleset::RuleSet,
    },
    config::internal::{
        config::RuleProviderDef,
        rule::{RuleKind, RuleType},
    },
    session::Session,
};

use std::{collections::HashMap, path::PathBuf, sync::Arc, time::Duration};

use hyper::Uri;
use rules::domain_regex::DomainRegex;
use tracing::{error, info, trace, warn};

pub(crate) mod rules;

use crate::app::{geodata::GeoDataLookup, mmdb::MmdbLookup};
pub use rules::RuleMatcher;

pub struct Router {
    rules: Vec<RuleEntry>,
    dns_resolver: ThreadSafeDNSResolver,

    country_mmdb: Option<MmdbLookup>,
    asn_mmdb: Option<MmdbLookup>,
    geodata: Option<GeoDataLookup>,
    rule_providers: HashMap<String, ThreadSafeRuleProvider>,
}

pub type ArcRouter = Arc<Router>;

const MATCH: &str = "MATCH";

impl Router {
    pub fn new(
        rules: Vec<RuleType>,
        rule_providers: HashMap<String, RuleProviderDef>,
        dns_resolver: ThreadSafeDNSResolver,
        country_mmdb: Option<MmdbLookup>,
        asn_mmdb: Option<MmdbLookup>,
        geodata: Option<GeoDataLookup>,
        cwd: String,
    ) -> Result<Self, Error> {
        if asn_mmdb.is_none()
            && rules.iter().any(|rule| match rule.kind() {
                RuleKind::IpAsn { .. } => true,
                RuleKind::Composite { expression, .. } => {
                    expression.contains("IP-ASN")
                }
                _ => false,
            })
        {
            warn!("IP-ASN rules never match because `asn-mmdb` is not set");
        }

        let rule_providers = Self::build_rule_providers(
            rule_providers,
            dns_resolver.clone(),
            country_mmdb.clone(),
            geodata.clone(),
            cwd,
        )?;

        let rules = rules
            .into_iter()
            .map(|r| {
                map_rule_entry(
                    r,
                    country_mmdb.clone(),
                    geodata.clone(),
                    Some(&rule_providers),
                )
            })
            .collect::<Result<Vec<_>, _>>()?;

        // Only a configuration that loaded may start background work.
        for provider in rule_providers.values() {
            Self::spawn_initialize(provider.clone());
        }

        Ok(Self {
            rules,
            dns_resolver,

            country_mmdb,
            asn_mmdb,
            geodata,
            rule_providers,
        })
    }

    pub fn get_rule_providers(&self) -> &HashMap<String, ThreadSafeRuleProvider> {
        &self.rule_providers
    }

    /// Stop refreshing the rule providers. With `dns.respect-rules` the
    /// resolver and the router reference each other, so dropping the router
    /// is not enough.
    pub fn stop(&self) {
        for provider in self.rule_providers.values() {
            provider.stop();
        }
    }

    /// Position of `rule` in this router, so a caller can refer to it
    /// without borrowing the router.
    pub(crate) fn rule_index(&self, rule: &RuleEntry) -> Option<usize> {
        self.rules.iter().position(|r| std::ptr::eq(r, rule))
    }

    pub(crate) fn rule_at(&self, index: usize) -> Option<&RuleEntry> {
        self.rules.get(index)
    }

    /// Attach IP, geo and process metadata as required by the rules.
    pub async fn match_route(
        &self,
        sess: &mut Session,
    ) -> (&str, Option<&RuleEntry>) {
        let Some(index) = self.match_entries(sess, &self.rules).await else {
            return (MATCH, None);
        };
        let rule = &self.rules[index];
        (rule.matcher.target(), Some(rule))
    }

    /// Preview a complete candidate rule list without changing the active
    /// router or starting outbound connections.
    pub async fn preview_rules(
        &self,
        sess: &mut Session,
        rules: Vec<RuleType>,
    ) -> Result<(String, Option<RuleEntry>), Error> {
        let mut entries = rules
            .into_iter()
            .map(|rule| {
                map_rule_entry(
                    rule,
                    self.country_mmdb.clone(),
                    self.geodata.clone(),
                    Some(&self.rule_providers),
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let Some(index) = self.match_entries(sess, &entries).await else {
            return Ok((MATCH.to_owned(), None));
        };
        let entry = entries.swap_remove(index);
        Ok((entry.matcher().target().to_owned(), Some(entry)))
    }

    async fn match_entries(
        &self,
        sess: &mut Session,
        rules: &[RuleEntry],
    ) -> Option<usize> {
        // Resolve at most once per call: after a failure, later IP rules
        // must not retry, or a DNS outage costs one timeout per rule.
        let mut resolve_attempted = false;
        let mut process_attempted = false;
        self.populate_geo(sess);

        for (index, r) in rules.iter().enumerate() {
            // Resolve IP when needed
            if !resolve_attempted
                && r.matcher.should_resolve_ip()
                && let Some(domain) = sess.destination.domain()
            {
                resolve_attempted = true;
                if let Ok(Some(ip)) = self.dns_resolver.resolve(domain, false).await
                    && sess.resolved_ip.replace(ip).is_some_and(|old| old != ip)
                {
                    // These describe the previous address.
                    sess.country = None;
                    sess.asn = None;
                    sess.asn_number = None;
                }
                self.populate_geo(sess);
            }

            if !process_attempted && r.matcher.should_find_process() {
                process_attempted = true;
                sess.process =
                    rules::process::find_process(sess.source, sess.network)
                        .await
                        .map(Arc::new);
            }

            if r.matcher.apply(sess) {
                info!(
                    "matched {} to target {}[{}]",
                    &sess,
                    r.matcher.target(),
                    r.matcher.type_name()
                );
                return Some(index);
            }
        }

        None
    }

    /// Attach the country and ASN of the session's IP, if it has one.
    pub(crate) fn populate_geo(&self, sess: &mut Session) {
        if let Some(ip) = sess.resolved_ip.or(sess.destination.ip()) {
            Self::populate_geo_for_ip(ip, &self.country_mmdb, &self.asn_mmdb, sess);
        }
    }

    /// Look up country code and ASN for an IP address.
    /// Uses `country_mmdb` for the ISO 3166-1 alpha-2 country code.
    /// For ASN, preserves the original strategy: try
    /// `asn_mmdb.lookup_country()` first (simplified/fast path, e.g.
    /// Country.mmdb), fall back to `asn_mmdb.lookup_asn()` for the org
    /// name.
    fn populate_geo_for_ip(
        ip: std::net::IpAddr,
        country_mmdb: &Option<MmdbLookup>,
        asn_mmdb: &Option<MmdbLookup>,
        sess: &mut Session,
    ) {
        // Preserve existing geo metadata — avoids overriding prior enrichment
        if sess.country.is_some() && sess.asn.is_some() {
            return;
        }

        if sess.country.is_none()
            && let Some(country_mmdb) = country_mmdb
        {
            match country_mmdb.lookup_country(ip) {
                Ok(country) => {
                    trace!("country for {} is {:?}", ip, country.codes);
                    sess.country = Some(country.display_code());
                }
                Err(e) => {
                    trace!("failed to lookup country for {}: {}", ip, e);
                }
            }
        }

        if sess.asn.is_none()
            && let Some(asn_mmdb) = asn_mmdb
        {
            let asn = asn_mmdb.lookup_asn(ip);
            sess.asn_number = asn.as_ref().ok().and_then(|asn| asn.number);
            // try simplified mmdb first (e.g. Country.mmdb doubles as a fast
            // country-code lookup on the asn_mmdb slot)
            if let Ok(country) = asn_mmdb.lookup_country(ip) {
                sess.asn = Some(country.display_code());
                return;
            }
            // fall back to full ASN lookup
            match asn {
                Ok(asn) => {
                    trace!("asn for {} is {:?}", ip, asn);
                    sess.asn = Some(asn.asn_name);
                }
                Err(e) => {
                    trace!("failed to lookup ASN for {}: {}", ip, e);
                }
            }
        }
    }

    fn build_rule_providers(
        rule_providers: HashMap<String, RuleProviderDef>,
        resolver: ThreadSafeDNSResolver,
        mmdb: Option<MmdbLookup>,
        geodata: Option<GeoDataLookup>,
        cwd: String,
    ) -> Result<HashMap<String, ThreadSafeRuleProvider>, Error> {
        let mut rule_provider_registry: HashMap<String, ThreadSafeRuleProvider> =
            HashMap::new();
        for (name, provider) in rule_providers.into_iter() {
            let base = |behavior| RuleProviderOptions {
                name: name.clone(),
                behavior,
                format: Default::default(),
                interval: None,
                vehicle: None,
                mmdb: mmdb.clone(),
                geodata: geodata.clone(),
                inline_rules: None,
                resolver: Some(resolver.clone()),
            };
            let opts = match provider {
                RuleProviderDef::Http(http) => {
                    let vehicle = http_vehicle::Vehicle::new(
                        http.url.parse::<Uri>().map_err(|e| {
                            Error::InvalidConfig(format!(
                                "rule provider {name}: invalid url {}: {e}",
                                http.url
                            ))
                        })?,
                        http.path,
                        Some(cwd.clone()),
                        http.header,
                        resolver.clone(),
                        None,
                    );
                    RuleProviderOptions {
                        format: http.format.unwrap_or_default(),
                        interval: Some(Duration::from_secs(http.interval)),
                        vehicle: Some(Arc::new(vehicle)),
                        inline_rules: http.inline_rules,
                        ..base(http.behavior)
                    }
                }
                RuleProviderDef::File(file) => {
                    let vehicle = file_vehicle::Vehicle::new(
                        PathBuf::from(cwd.clone())
                            .join(&file.path)
                            .to_str()
                            .unwrap(),
                    );
                    RuleProviderOptions {
                        format: file.format.unwrap_or_default(),
                        // Optional: the file is also watched for changes.
                        interval: file.interval.map(Duration::from_secs),
                        vehicle: Some(Arc::new(vehicle)),
                        inline_rules: file.inline_rules,
                        ..base(file.behavior)
                    }
                }
                RuleProviderDef::Inline(inline) => RuleProviderOptions {
                    inline_rules: Some(inline.inline_rules),
                    ..base(inline.behavior)
                },
            };
            rule_provider_registry
                .insert(name, Arc::new(RuleProviderImpl::new(opts)));
        }

        Ok(rule_provider_registry)
    }

    fn spawn_initialize(p: ThreadSafeRuleProvider) {
        tokio::spawn(async move {
            info!("initializing rule provider {}", p.name());
            match p.initialize().await {
                Ok(_) => {
                    info!("rule provider {} initialized", p.name());
                }
                Err(err) => {
                    error!(
                        "failed to initialize rule provider {}: {}",
                        p.name(),
                        err
                    );
                }
            }
        });
    }

    /// API handlers
    pub fn get_all_rules(&self) -> &Vec<RuleEntry> {
        &self.rules
    }
}

pub struct RuleEntry {
    matcher: Box<dyn RuleMatcher>,
    interface: Option<String>,
    preview_line: Option<String>,
}

#[derive(serde::Serialize)]
pub struct RuleInfo {
    #[serde(rename = "type")]
    typ: String,
    payload: String,
    proxy: String,
    size: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preview: Option<String>,
}

impl RuleEntry {
    pub fn matcher(&self) -> &dyn RuleMatcher {
        self.matcher.as_ref()
    }

    pub fn interface(&self) -> Option<&str> {
        self.interface.as_deref()
    }

    /// Describes the rule in API responses.
    pub fn info(&self) -> RuleInfo {
        RuleInfo {
            typ: self.matcher.type_name().to_owned(),
            payload: self.matcher.payload(),
            proxy: self.matcher.target().to_owned(),
            size: self.matcher.size(),
            interface: self.interface.clone(),
            preview: self.preview_line.clone(),
        }
    }
}

fn map_rule_entry(
    rule_type: RuleType,
    mmdb: Option<MmdbLookup>,
    geodata: Option<GeoDataLookup>,
    rule_provider_registry: Option<&HashMap<String, ThreadSafeRuleProvider>>,
) -> Result<RuleEntry, Error> {
    let interface = rule_type.interface().map(str::to_owned);
    let preview_line = (!rule_type.preview_line().is_empty())
        .then(|| rule_type.preview_line().to_owned());
    Ok(RuleEntry {
        matcher: map_rule_type(rule_type, mmdb, geodata, rule_provider_registry)?,
        interface,
        preview_line,
    })
}

/// `rule_provider_registry` is `None` for rules that come from a rule provider.
pub fn map_rule_type(
    rule_type: RuleType,
    mmdb: Option<MmdbLookup>,
    geodata: Option<GeoDataLookup>,
    rule_provider_registry: Option<&HashMap<String, ThreadSafeRuleProvider>>,
) -> Result<Box<dyn RuleMatcher>, Error> {
    let (rule_kind, options) = rule_type.into_parts();
    let matcher: Box<dyn RuleMatcher> = match rule_kind {
        RuleKind::Domain { domain, target, .. } => {
            Box::new(Domain { domain, target }) as Box<dyn RuleMatcher>
        }
        RuleKind::DomainRegex { regex, target, .. } => {
            Box::new(DomainRegex { regex, target })
        }
        RuleKind::DomainSuffix {
            domain_suffix,
            target,
            ..
        } => Box::new(DomainSuffix {
            suffix: domain_suffix,
            target,
        }),
        RuleKind::DomainKeyword {
            domain_keyword,
            target,
            ..
        } => Box::new(DomainKeyword {
            keyword: domain_keyword,
            target,
        }),
        RuleKind::IpCidr { ipnet, target, .. } => Box::new(IpCidr {
            ipnet,
            target,
            no_resolve: options.no_resolve,
            match_src: false,
        }),
        RuleKind::IpAsn { asn, target } => Box::new(rules::ip_asn::IpAsn {
            asn,
            target,
            no_resolve: options.no_resolve,
        }),
        RuleKind::SrcCidr { ipnet, target, .. } => Box::new(IpCidr {
            ipnet,
            target,
            no_resolve: options.no_resolve,
            match_src: true,
        }),

        RuleKind::GeoIP {
            target,
            country_code,
            ..
        } => Box::new(rules::geoip::GeoIP {
            target,
            country_code,
            no_resolve: options.no_resolve,
            mmdb: mmdb.clone(),
        }),
        RuleKind::GeoSite {
            target,
            country_code,
            ..
        } => {
            let res = rules::geodata::GeoSiteMatcher::new(
                country_code.clone(),
                target.clone(),
                geodata.as_ref(),
            )
            .unwrap_or_else(|e| {
                warn!(
                    "geosite matcher for `{country_code}` unavailable, disabling \
                     rule until config reload: {e}"
                );
                rules::geodata::GeoSiteMatcher::empty(country_code, target)
            });
            Box::new(res) as _
        }
        RuleKind::SRCPort {
            target,
            ports,
            raw_ports,
            ..
        } => Box::new(rules::port::Port {
            ports,
            raw: raw_ports,
            target,
            is_src: true,
        }),
        RuleKind::DSTPort {
            target,
            ports,
            raw_ports,
            ..
        } => Box::new(rules::port::Port {
            ports,
            raw: raw_ports,
            target,
            is_src: false,
        }),
        RuleKind::InType { in_type, target } => {
            Box::new(rules::in_type::InType { in_type, target })
        }
        RuleKind::InUser { user, target } => {
            Box::new(rules::in_user::InUser { user, target })
        }
        RuleKind::ProcessName {
            process_name,
            target,
            ..
        } => Box::new(rules::process::Process {
            name: process_name,
            target,
            name_only: true,
        }),
        RuleKind::ProcessPath {
            process_path,
            target,
            ..
        } => Box::new(rules::process::Process {
            name: process_path,
            target,
            name_only: false,
        }),
        RuleKind::RuleSet {
            rule_set, target, ..
        } => {
            let registry = rule_provider_registry.ok_or_else(|| {
                Error::InvalidConfig(format!(
                    "RULE-SET,{rule_set} cannot be used inside a rule provider"
                ))
            })?;
            let provider = registry.get(&rule_set).ok_or_else(|| {
                Error::InvalidConfig(format!("rule provider {rule_set} not found"))
            })?;
            Box::new(RuleSet::new(
                rule_set.clone(),
                target,
                provider.clone(),
                options.no_resolve,
            ))
        }
        RuleKind::Network {
            network, target, ..
        } => Box::new(rules::network::NetworkRule { network, target }),
        RuleKind::Composite {
            operator,
            expression,
            target,
            ..
        } => Box::new(rules::composite::CompositeRule::new(
            &operator,
            &expression,
            &target,
            mmdb,
            geodata,
            rule_provider_registry,
        )?),
        RuleKind::Match { target, .. } => Box::new(Final { target }),
    };

    Ok(matcher)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use anyhow::Ok;

    use crate::{
        app::{
            dns::{MockClashResolver, SystemResolver},
            geodata::{DEFAULT_GEOSITE_DOWNLOAD_URLS, GeoData},
            http_client::HttpClient,
            mmdb::{DEFAULT_COUNTRY_MMDB_DOWNLOAD_URL, Mmdb},
        },
        config::internal::rule::{RuleKind, RuleType},
        session::Session,
        tests::initialize,
    };

    #[tokio::test]
    async fn diagnostics_preview_matches_candidate_in_order_without_applying_it()
    -> anyhow::Result<()> {
        use crate::session::{Network, SocksAddr};

        let router = super::Router::new(
            vec!["MATCH,DIRECT".parse()?],
            Default::default(),
            Arc::new(MockClashResolver::new()),
            None,
            None,
            None,
            String::new(),
        )?;
        let make_session = |network| Session {
            network,
            destination: SocksAddr::Domain("example.test".into(), 443),
            ..Default::default()
        };
        let specific = "AND,((DOMAIN,example.test),(NETWORK,UDP)),REJECT";
        let candidates: Vec<RuleType> =
            vec![specific.parse()?, "MATCH,PROXY".parse()?];

        let (target, rule) = router
            .preview_rules(&mut make_session(Network::Udp), candidates.clone())
            .await?;
        assert_eq!(target, "REJECT");
        let rule = rule.ok_or_else(|| anyhow::anyhow!("missing matching rule"))?;
        let metadata = serde_json::to_value(rule.info())?;
        assert_eq!(metadata["preview"], specific);

        let mut tcp = make_session(Network::Tcp);
        assert_eq!(router.preview_rules(&mut tcp, candidates).await?.0, "PROXY");
        let (target, rule) = router
            .preview_rules(&mut tcp, vec![specific.parse()?])
            .await?;
        assert_eq!(target, "MATCH");
        assert!(rule.is_none());

        let missing_provider = vec!["RULE-SET,missing,REJECT".parse()?];
        assert!(
            router
                .preview_rules(&mut tcp, missing_provider)
                .await
                .is_err()
        );
        assert_eq!(router.match_route(&mut tcp).await.0, "DIRECT");
        Ok(())
    }

    #[test]
    fn test_interface_metadata_is_mapped() -> anyhow::Result<()> {
        let entry = super::map_rule_entry(
            RuleType::try_from("DOMAIN,example.com,PROXY,interface=en0".to_string())
                .unwrap(),
            None,
            None,
            None,
        )?;

        assert_eq!(entry.matcher().target(), "PROXY");
        assert_eq!(entry.interface(), Some("en0"));
        Ok(())
    }

    #[tokio::test]
    async fn test_rule_set_should_resolve_ip() -> anyhow::Result<()> {
        use crate::{
            app::remote_content_manager::providers::{
                Provider,
                rule_provider::{
                    RuleProviderImpl, RuleProviderOptions, ThreadSafeRuleProvider,
                },
            },
            config::def::{RuleSetBehavior, RuleSetFormat},
        };
        use std::collections::HashMap;

        let mut registry: HashMap<String, ThreadSafeRuleProvider> = HashMap::new();
        for (name, behavior, rules) in [
            ("cidr", RuleSetBehavior::Ipcidr, vec![]),
            (
                "classical",
                RuleSetBehavior::Classical,
                vec!["DOMAIN,a.test", "IP-CIDR,10.0.0.0/8"],
            ),
            (
                "classical-domains",
                RuleSetBehavior::Classical,
                vec!["DOMAIN,a.test", "IP-CIDR,10.0.0.0/8,no-resolve"],
            ),
            ("domains", RuleSetBehavior::Domain, vec![]),
        ] {
            let provider = RuleProviderImpl::new(RuleProviderOptions {
                format: RuleSetFormat::Text,
                inline_rules: Some(rules.into_iter().map(str::to_owned).collect()),
                ..RuleProviderOptions::for_test(name, behavior)
            });
            provider.initialize().await?;
            registry.insert(name.to_owned(), Arc::new(provider));
        }

        let should_resolve = |line: &str| {
            super::map_rule_type(
                RuleType::try_from(line.to_string()).unwrap(),
                None,
                None,
                Some(&registry),
            )
            .map(|m| m.should_resolve_ip())
        };

        assert!(should_resolve("RULE-SET,cidr,DIRECT")?);
        assert!(!should_resolve("RULE-SET,cidr,DIRECT,no-resolve")?);
        assert!(should_resolve("RULE-SET,classical,DIRECT")?);
        assert!(!should_resolve("RULE-SET,classical,DIRECT,no-resolve")?);
        assert!(!should_resolve("RULE-SET,classical-domains,DIRECT")?);
        assert!(!should_resolve("RULE-SET,domains,DIRECT")?);
        Ok(())
    }

    #[tokio::test]
    async fn test_ip_asn_in_match_route() -> anyhow::Result<()> {
        use crate::{
            app::mmdb::{MmdbLookup, MmdbLookupAsn, MockMmdbLookupTrait},
            session::SocksAddr,
        };
        use std::collections::HashMap;

        async fn route_from(
            resolved_ip: Option<std::net::IpAddr>,
            rule: &str,
            host: &str,
            has_mmdb: bool,
        ) -> anyhow::Result<String> {
            let mut resolver = MockClashResolver::new();
            resolver
                .expect_resolve()
                .returning(|_, _| Ok(Some("192.0.2.1".parse().unwrap())));
            let mut mmdb = MockMmdbLookupTrait::new();
            mmdb.expect_lookup_country()
                .returning(|_| Err(std::io::ErrorKind::NotFound.into()));
            mmdb.expect_lookup_asn().returning(|ip| {
                Result::Ok(MmdbLookupAsn {
                    number: (ip.to_string() == "192.0.2.1").then_some(62041),
                    asn_name: "test".to_owned(),
                })
            });
            let router = super::Router::new(
                vec![
                    "DOMAIN,other.test,OTHER".parse().unwrap(),
                    rule.parse().unwrap(),
                    "MATCH,DIRECT".parse().unwrap(),
                ],
                HashMap::new(),
                Arc::new(resolver),
                None,
                has_mmdb.then(|| Arc::new(mmdb) as MmdbLookup),
                None,
                String::new(),
            )?;
            let mut sess = Session {
                destination: SocksAddr::try_from((host.to_owned(), 443)).unwrap(),
                resolved_ip,
                ..Default::default()
            };
            Ok(router.match_route(&mut sess).await.0.to_owned())
        }
        async fn route(
            rule: &str,
            host: &str,
            has_mmdb: bool,
        ) -> anyhow::Result<String> {
            route_from(None, rule, host, has_mmdb).await
        }

        let rule = "IP-ASN,62041,PROXY";
        // The ASN follows the address when the domain resolves to another one.
        let packet_ip = "192.0.2.2".parse().ok();
        assert_eq!(route_from(packet_ip, rule, "a.test", true).await?, "PROXY");
        assert_eq!(route(rule, "192.0.2.1", true).await?, "PROXY");
        assert_eq!(route(rule, "192.0.2.2", true).await?, "DIRECT");
        assert_eq!(route(rule, "192.0.2.1", false).await?, "DIRECT");
        assert_eq!(route(rule, "a.test", true).await?, "PROXY");
        let rule = "IP-ASN,62041,PROXY,no-resolve";
        assert_eq!(route(rule, "a.test", true).await?, "DIRECT");
        let rule = "AND,((IP-ASN,62041),(NETWORK,TCP)),PROXY";
        assert_eq!(route(rule, "192.0.2.1", true).await?, "PROXY");
        assert_eq!(route(rule, "192.0.2.1", false).await?, "DIRECT");
        Ok(())
    }

    #[tokio::test]
    async fn test_rule_set_resolution_in_match_route() -> anyhow::Result<()> {
        use crate::config::{
            def::RuleSetBehavior,
            internal::config::{InlineRuleProvider, RuleProviderDef},
        };
        use std::collections::HashMap;

        async fn route(
            rule: &str,
            expected_resolves: usize,
        ) -> anyhow::Result<String> {
            let mut resolver = MockClashResolver::new();
            resolver
                .expect_resolve()
                .times(expected_resolves)
                .returning(|_, _| Ok(Some("10.1.2.3".parse().unwrap())));
            resolver.expect_rule_set_loaded().return_const(());

            let providers = HashMap::from([
                (
                    "cidr".to_owned(),
                    RuleProviderDef::Inline(InlineRuleProvider {
                        path: String::new(),
                        behavior: RuleSetBehavior::Ipcidr,
                        inline_rules: vec!["10.0.0.0/8".to_owned()],
                    }),
                ),
                (
                    "domains".to_owned(),
                    RuleProviderDef::Inline(InlineRuleProvider {
                        path: String::new(),
                        behavior: RuleSetBehavior::Domain,
                        inline_rules: vec!["+.other.example".to_owned()],
                    }),
                ),
            ]);

            let router = super::Router::new(
                vec![RuleType::try_from(rule.to_owned()).unwrap()],
                providers,
                Arc::new(resolver),
                None,
                None,
                None,
                String::new(),
            )?;
            // providers are initialized in the background; make sure they are
            // loaded before matching
            for p in router.get_rule_providers().values() {
                p.initialize().await.unwrap();
            }

            Ok(router
                .match_route(&mut Session {
                    destination: crate::session::SocksAddr::Domain(
                        "internal.example".to_owned(),
                        443,
                    ),
                    ..Default::default()
                })
                .await
                .0
                .to_owned())
        }

        // resolves the domain and matches the resolved IP
        assert_eq!(route("RULE-SET,cidr,PROXY", 1).await?, "PROXY");
        // no-resolve: no DNS lookup, so the domain cannot match
        assert_eq!(route("RULE-SET,cidr,PROXY,no-resolve", 0).await?, "MATCH");
        // domain rule-sets never trigger a lookup
        assert_eq!(route("RULE-SET,domains,PROXY", 0).await?, "MATCH");
        Ok(())
    }

    #[tokio::test]
    async fn test_should_find_process() -> anyhow::Result<()> {
        use crate::config::{
            def::RuleSetBehavior,
            internal::config::{InlineRuleProvider, RuleProviderDef},
        };
        use std::collections::HashMap;

        let provider = |rules: &[&str]| {
            RuleProviderDef::Inline(InlineRuleProvider {
                path: String::new(),
                behavior: RuleSetBehavior::Classical,
                inline_rules: rules.iter().map(|r| r.to_string()).collect(),
            })
        };
        let mut resolver = MockClashResolver::new();
        resolver.expect_rule_set_loaded().return_const(());
        let router = super::Router::new(
            [
                "DOMAIN,example.com,A",
                "AND,((NETWORK,TCP),(PROCESS-NAME,curl)),B",
                "RULE-SET,apps,C",
                "RULE-SET,sites,D",
            ]
            .into_iter()
            .map(|r| RuleType::try_from(r.to_owned()).unwrap())
            .collect(),
            HashMap::from([
                ("apps".to_owned(), provider(&["PROCESS-NAME,curl"])),
                ("sites".to_owned(), provider(&["DOMAIN,example.org"])),
            ]),
            Arc::new(resolver),
            None,
            None,
            None,
            String::new(),
        )?;
        for p in router.get_rule_providers().values() {
            p.initialize().await.unwrap();
        }

        let found: Vec<_> = router
            .rules
            .iter()
            .map(|r| r.matcher.should_find_process())
            .collect();
        assert_eq!(found, [false, true, true, false]);
        Ok(())
    }

    /// With DNS down, a connection must pay for one failed lookup, not one
    /// per IP rule.
    #[tokio::test]
    async fn failed_resolution_is_not_retried_per_ip_rule() -> anyhow::Result<()> {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve()
            .times(1)
            .returning(|_, _| Err(anyhow::anyhow!("dns down")));

        let router = super::Router::new(
            [
                "IP-CIDR,10.0.0.0/8,A",
                "IP-CIDR,172.16.0.0/12,B",
                "GEOIP,CN,C",
            ]
            .into_iter()
            .map(|r| RuleType::try_from(r.to_owned()).unwrap())
            .collect(),
            Default::default(),
            Arc::new(resolver),
            None,
            None,
            None,
            String::new(),
        )?;

        let mut sess = Session {
            destination: crate::session::SocksAddr::Domain(
                "internal.example".to_owned(),
                443,
            ),
            ..Default::default()
        };
        assert_eq!(router.match_route(&mut sess).await.0, "MATCH");
        assert_eq!(sess.resolved_ip, None);
        Ok(())
    }

    /// An IP with no country (e.g. a LAN address) is looked up once per match,
    /// not once per rule.
    #[tokio::test]
    async fn geo_lookup_runs_once_per_match() -> anyhow::Result<()> {
        let mut mmdb = crate::app::mmdb::MockMmdbLookupTrait::new();
        mmdb.expect_lookup_country()
            .times(1)
            .returning(|_| Err(std::io::Error::other("not found")));

        let router = super::Router::new(
            vec![
                RuleType::try_from("DOMAIN,a.example,A".to_owned()).unwrap(),
                RuleType::try_from("DOMAIN,b.example,B".to_owned()).unwrap(),
                RuleType::try_from("DOMAIN,c.example,C".to_owned()).unwrap(),
            ],
            Default::default(),
            Arc::new(MockClashResolver::new()),
            Some(Arc::new(mmdb)),
            None,
            None,
            String::new(),
        )?;

        let mut sess = Session {
            destination: crate::session::SocksAddr::Ip(
                "192.168.1.2:443".parse().unwrap(),
            ),
            ..Default::default()
        };
        router.match_route(&mut sess).await;
        Ok(())
    }

    #[tokio::test]
    async fn test_composite_resolution_in_match_route() -> anyhow::Result<()> {
        async fn route(
            rule: &str,
            expected_resolves: usize,
        ) -> anyhow::Result<String> {
            let mut resolver = MockClashResolver::new();
            resolver
                .expect_resolve()
                .times(expected_resolves)
                .returning(|_, _| Ok(Some("10.1.2.3".parse().unwrap())));

            let router = super::Router::new(
                vec![RuleType::try_from(rule.to_owned()).unwrap()],
                Default::default(),
                Arc::new(resolver),
                None,
                None,
                None,
                String::new(),
            )?;

            Ok(router
                .match_route(&mut Session {
                    destination: crate::session::SocksAddr::Domain(
                        "internal.example".to_owned(),
                        53,
                    ),
                    network: crate::session::Network::Udp,
                    ..Default::default()
                })
                .await
                .0
                .to_owned())
        }

        // resolves the domain and matches the IP sub-rule
        assert_eq!(
            route("AND,((IP-CIDR,10.0.0.0/8),(NETWORK,UDP)),PROXY", 1).await?,
            "PROXY"
        );
        // no-resolve: no DNS lookup, so the IP sub-rule cannot match
        assert_eq!(
            route(
                "AND,((IP-CIDR,10.0.0.0/8,no-resolve),(NETWORK,UDP)),PROXY",
                0
            )
            .await?,
            "MATCH"
        );
        // source-address sub-rules never trigger a lookup
        assert_eq!(
            route("AND,((SRC-IP-CIDR,10.0.0.0/8),(NETWORK,UDP)),PROXY", 0).await?,
            "MATCH"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_route_match() -> anyhow::Result<()> {
        initialize();

        let mut mock_resolver = MockClashResolver::new();
        mock_resolver.expect_resolve().returning(|host, _| {
            if host == "china.com" {
                Ok(Some("114.114.114.114".parse().unwrap()))
            } else if host == "t.me" {
                Ok(Some("149.154.0.1".parse().unwrap()))
            } else if host == "git.io" {
                Ok(Some("8.8.8.8".parse().unwrap()))
            } else {
                Ok(None)
            }
        });
        let mock_resolver = Arc::new(mock_resolver);

        let real_resolver = Arc::new(SystemResolver::new(false).unwrap());

        let client = HttpClient::new(real_resolver.clone(), None, None).unwrap();

        let temp_dir = tempfile::tempdir().unwrap();

        let mmdb = Mmdb::new(
            temp_dir.path().join("mmdb.mmdb"),
            DEFAULT_COUNTRY_MMDB_DOWNLOAD_URL.to_string(),
            client,
        )
        .await
        .unwrap();

        let client = HttpClient::new(real_resolver.clone(), None, None).unwrap();

        let geodata = GeoData::new(
            &temp_dir.path().join("geodata.geodata"),
            DEFAULT_GEOSITE_DOWNLOAD_URLS,
            &client,
        )
        .await
        .unwrap();

        let router = super::Router::new(
            vec![
                RuleKind::GeoIP {
                    target: "DIRECT".to_string(),
                    country_code: "CN".to_string(),
                }
                .into(),
                RuleKind::DomainRegex {
                    regex: regex::Regex::new(r"^regex").unwrap(),
                    target: "regex-match".to_string(),
                }
                .into(),
                RuleKind::DomainSuffix {
                    domain_suffix: "t.me".to_string(),
                    target: "DS".to_string(),
                }
                .into(),
                RuleKind::IpCidr {
                    ipnet: "149.154.0.0/16".parse().unwrap(),
                    target: "IC".to_string(),
                }
                .into(),
                RuleKind::DomainSuffix {
                    domain_suffix: "git.io".to_string(),
                    target: "DS2".to_string(),
                }
                .into(),
            ],
            Default::default(),
            mock_resolver,
            Some(Arc::new(mmdb)),
            None,
            Some(Arc::new(geodata)),
            temp_dir.path().to_str().unwrap().to_string(),
        )?;

        let cases = vec![
            ("china.com", "DIRECT", "should resolve and match IP"),
            ("regex", "regex-match", "should match regex"),
            ("t.me", "DS", "should match domain"),
            (
                "git.io",
                "DS2",
                "should still match domain after previous rule resolved IP and non \
                 match",
            ),
            (
                "no-match",
                "MATCH",
                "should fallback to MATCH when nothing matched",
            ),
            ("149.154.0.1", "IC", "should match CIDR"),
        ];

        for (domain, target, desc) in cases {
            assert_eq!(
                router
                    .match_route(&mut Session {
                        destination: crate::session::SocksAddr::Domain(
                            domain.to_string(),
                            1111
                        ),
                        ..Default::default()
                    })
                    .await
                    .0,
                target,
                "{}",
                desc
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_network_rule() -> anyhow::Result<()> {
        initialize();

        let mut mock_resolver = MockClashResolver::new();
        mock_resolver.expect_resolve().returning(|_, _| Ok(None));
        let mock_resolver = Arc::new(mock_resolver);

        let router = super::Router::new(
            vec![
                RuleKind::Network {
                    network: crate::session::Network::Tcp,
                    target: "TCP-PROXY".to_string(),
                }
                .into(),
                RuleKind::Network {
                    network: crate::session::Network::Udp,
                    target: "UDP-PROXY".to_string(),
                }
                .into(),
            ],
            Default::default(),
            mock_resolver,
            None,
            None,
            None,
            std::env::temp_dir().to_str().unwrap().to_string(),
        )?;

        // Test TCP network rule
        let mut tcp_session = Session {
            network: crate::session::Network::Tcp,
            destination: crate::session::SocksAddr::Domain(
                "example.com".to_string(),
                443,
            ),
            ..Default::default()
        };
        assert_eq!(
            router.match_route(&mut tcp_session).await.0,
            "TCP-PROXY",
            "should match TCP network rule"
        );

        // Test UDP network rule
        let mut udp_session = Session {
            network: crate::session::Network::Udp,
            destination: crate::session::SocksAddr::Domain(
                "example.com".to_string(),
                53,
            ),
            ..Default::default()
        };
        assert_eq!(
            router.match_route(&mut udp_session).await.0,
            "UDP-PROXY",
            "should match UDP network rule"
        );
        Ok(())
    }

    #[tokio::test]
    async fn missing_geosite_category_degrades_without_panicking()
    -> anyhow::Result<()> {
        use super::{Error, HashMap, Router, ThreadSafeDNSResolver};
        use crate::app::geodata::{GeoDataLookup, MockGeoDataLookupTrait};

        let mock_resolver: ThreadSafeDNSResolver =
            Arc::new(MockClashResolver::new());

        // Case 1: geodata database absent (`None`), including a negated
        // composite rule `NOT,((GEOSITE,missing)),PROXY` which must disable the
        // enclosing composite rule instead of inverting `false` into `true`.
        let router_no_db = Router::new(
            vec![
                "GEOSITE,google-play,PROXY".parse().unwrap(),
                "NOT,((GEOSITE,missing)),PROXY".parse().unwrap(),
                "OR,((NOT,((GEOSITE,missing))),(DOMAIN,other.example)),PROXY"
                    .parse()
                    .unwrap(),
                "MATCH,DIRECT".parse().unwrap(),
            ],
            HashMap::new(),
            mock_resolver.clone(),
            None,
            None,
            None,
            String::new(),
        )?;

        let mut sess = Session {
            destination: crate::session::SocksAddr::Domain(
                "play.googleapis.com".to_owned(),
                443,
            ),
            ..Default::default()
        };
        assert_eq!(router_no_db.match_route(&mut sess).await.0, "DIRECT");

        // Case 2: geodata present, but the referenced category does not exist.
        let mut mock_geo = MockGeoDataLookupTrait::new();
        mock_geo.expect_matcher().returning(|code| {
            Err(Error::InvalidConfig(format!(
                "geosite `{code}` not found in database"
            )))
        });
        let router_missing_cat = Router::new(
            vec![
                "GEOSITE,google-play,PROXY".parse().unwrap(),
                "NOT,((GEOSITE,google-play)),PROXY".parse().unwrap(),
                "DOMAIN-SUFFIX,googleapis.com,FALLBACK".parse().unwrap(),
                "MATCH,DIRECT".parse().unwrap(),
            ],
            HashMap::new(),
            mock_resolver,
            None,
            None,
            Some(Arc::new(mock_geo) as GeoDataLookup),
            String::new(),
        )?;

        assert_eq!(
            router_missing_cat.match_route(&mut sess).await.0,
            "FALLBACK"
        );
        Ok(())
    }

    #[tokio::test]
    async fn unknown_rule_set_and_bad_provider_url_are_errors() -> anyhow::Result<()>
    {
        use crate::config::{
            def::RuleSetBehavior,
            internal::config::{HttpRuleProvider, RuleProviderDef},
        };
        use std::collections::HashMap;

        let build_err = |rules, providers| {
            super::Router::new(
                rules,
                providers,
                Arc::new(MockClashResolver::new()),
                None,
                None,
                None,
                String::new(),
            )
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default()
        };

        let err =
            build_err(vec!["RULE-SET,missing,DIRECT".parse()?], HashMap::new());
        assert!(err.contains("missing not found"), "{err}");

        let provider = RuleProviderDef::Http(HttpRuleProvider {
            url: "not a url".to_owned(),
            interval: 0,
            behavior: RuleSetBehavior::Domain,
            path: String::new(),
            format: None,
            inline_rules: None,
            header: Default::default(),
        });
        let err = build_err(vec![], HashMap::from([("bad".to_owned(), provider)]));
        assert!(err.contains("rule provider bad: invalid url"), "{err}");
        Ok(())
    }
}
