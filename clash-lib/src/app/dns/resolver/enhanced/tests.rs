use hickory_net::{DnsHandle, client, udp::UdpClientStream, xfer::FirstAnswer};
use hickory_proto::{
    op::{self, DnsRequest, DnsRequestOptions},
    rr,
};
use std::{
    net::{self, Ipv4Addr},
    sync::Arc,
    time::Instant,
};

use crate::{
    app::{
        dns::{
            ClashResolver, DnsError, ThreadSafeDNSClient,
            config::{Config, NameServer},
            dns_client::{DNSNetMode, DnsClient, Opts},
            filters::{DomainFilter, FallbackFilter, FallbackMatcher, FallbackRule},
            resolver::enhanced::EnhancedResolver,
            runtime::DnsRuntimeProvider,
        },
        profile::ThreadSafeCacheFile,
    },
    common::errors::FailureReason,
    config::proxy::PROXY_DIRECT,
};

fn query(host: &str, ty: rr::RecordType) -> op::Message {
    let mut msg = op::Message::query();
    msg.add_query(op::Query::query(
        rr::Name::from_str_relaxed(host).unwrap(),
        ty,
    ));
    msg
}

#[tokio::test]
async fn concurrent_lookup_survives_leader_cancellation_and_shares_errors() {
    use std::{
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
        task::{Context, Wake, Waker},
    };
    use tokio::sync::Notify;

    #[derive(Debug, Default)]
    struct Upstream {
        calls: AtomicUsize,
        release: Notify,
    }

    #[async_trait::async_trait]
    impl crate::app::dns::Client for Upstream {
        fn id(&self) -> String {
            "test".into()
        }

        async fn exchange(&self, _: &op::Message) -> Result<op::Message, DnsError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.release.notified().await;
            return Err(DnsError::NoNameserver);
        }
    }

    let upstream = Arc::new(Upstream::default());
    let mut resolver = EnhancedResolver::new_default().await;
    resolver.main = vec![upstream.clone()];
    let resolver = Arc::new(resolver);
    let lookup = || Box::pin(resolver.resolve_v4("example.test", false));
    let mut first = lookup();
    let mut second = lookup();
    assert!(futures::poll!(&mut first).is_pending());
    assert!(futures::poll!(&mut second).is_pending());
    assert_eq!(upstream.calls.load(Ordering::Relaxed), 1);
    drop(first);
    assert!(futures::poll!(&mut second).is_pending());
    let mut third = lookup();
    // Inspect the table synchronously when the completed lookup wakes a
    // follower.
    struct OnCompletion {
        resolver: Arc<EnhancedResolver>,
        removed: AtomicBool,
    }
    impl Wake for OnCompletion {
        fn wake(self: Arc<Self>) {
            self.removed
                .store(self.resolver.pending_lookups.is_empty(), Ordering::Relaxed);
        }
    }
    let observed = Arc::new(OnCompletion {
        resolver: resolver.clone(),
        removed: AtomicBool::new(false),
    });
    let waker = Waker::from(observed.clone());
    assert!(
        third
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    assert_eq!(upstream.calls.load(Ordering::Relaxed), 2);
    upstream.release.notify_one();
    for result in [second.await, third.await] {
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("no nameserver available")
        );
    }
    assert!(resolver.pending_lookups.is_empty());
    assert!(observed.removed.load(Ordering::Relaxed));
    upstream.release.notify_one();
    assert!(lookup().await.is_err());
    assert_eq!(upstream.calls.load(Ordering::Relaxed), 3);
}

#[tokio::test]
async fn fake_ip_aaaa_uses_the_ipv4_pool_without_querying_upstream() {
    use crate::{
        app::dns::{fakeip, server::exchange_with_resolver},
        common::trie::StringTrie,
    };

    let mut resolver = EnhancedResolver::new_default().await;
    resolver.set_ipv6(true);
    let mut skipped = StringTrie::new();
    skipped.insert("+.lan", Arc::new(true));
    resolver.fake_dns = Some(fakeip::FakeDns {
        ipv4: Some(fakeip::Pool::new(
            "198.18.0.0/16".parse().unwrap(),
            Box::new(fakeip::InMemStore::new(8)),
        )),
        ipv6: None,
        skipped_hostnames: skipped,
        skipped_rule_sets: vec![],
        rule_sets: Default::default(),
    });
    let mut hosts = StringTrie::new();
    hosts.insert(
        "local.test",
        Arc::new(crate::app::dns::config::HostValue::Ips(vec![
            "2001:db8::7".parse().unwrap(),
        ])),
    );
    resolver.hosts = Some(Arc::new(hosts));
    let resolver: crate::app::dns::ThreadSafeDNSResolver = Arc::new(resolver);

    assert!(!resolver.answers_with_fake_ip("local.test").await);

    for ty in [
        rr::RecordType::AAAA,
        rr::RecordType::HTTPS,
        rr::RecordType::SVCB,
    ] {
        let req = query("youtubei.googleapis.com.", ty);
        let ans = exchange_with_resolver(&resolver, &req).await.unwrap();
        assert_eq!(ans.metadata.id, req.metadata.id);
        assert_eq!(ans.queries, req.queries);
        assert_eq!(ans.metadata.response_code, op::ResponseCode::NoError);
        assert!(ans.answers.is_empty());
    }

    let ans = exchange_with_resolver(
        &resolver,
        &query("youtubei.googleapis.com.", rr::RecordType::A),
    )
    .await
    .unwrap();
    let rr::RData::A(ip) = &ans.answers[0].data else {
        panic!("expected fake A")
    };
    assert_eq!(
        resolver.reverse_lookup(ip.0.into()).await.as_deref(),
        Some("youtubei.googleapis.com")
    );
    let ans = exchange_with_resolver(
        &resolver,
        &query("local.test.", rr::RecordType::AAAA),
    )
    .await
    .unwrap();
    assert_eq!(
        ans.answers[0].data,
        rr::RData::AAAA(rr::rdata::AAAA("2001:db8::7".parse().unwrap()))
    );
    assert!(
        resolver
            .local_response(&query("router.lan.", rr::RecordType::AAAA))
            .await
            .is_none()
    );
}

#[tokio::test]
async fn fake_ip_range6_dns_and_reverse_lookup() {
    use crate::app::{
        dns::server::exchange_with_resolver, profile::ThreadSafeCacheFile,
    };
    use rr::{RData, RecordType};

    let dir = tempfile::tempdir().unwrap();
    let cache = ThreadSafeCacheFile::new(
        dir.path().join("cache.yaml").to_str().unwrap(),
        false,
    );
    for ipv4_range in ["198.18.0.1/16", ""] {
        let yaml = format!(
            r#"
ipv6: true
profile: {{store-fake-ip: true}}
dns:
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: '{ipv4_range}'
  fake-ip-range6: 'fdfe:dcba:9876::1/64'
  fake-ip-filter: ['+.lan']
"#
        );
        let raw: crate::config::def::Config = serde_yaml::from_str(&yaml).unwrap();
        let resolver: crate::app::dns::ThreadSafeDNSResolver = Arc::new(
            EnhancedResolver::new(
                Config::try_from(raw).unwrap(),
                cache.clone(),
                None,
                &Default::default(),
                None,
                None,
                None,
            )
            .await,
        );
        let host = "video.example";
        let aaaa = query(host, RecordType::AAAA);
        let answer = exchange_with_resolver(&resolver, &aaaa).await.unwrap();
        let RData::AAAA(addr) = answer.answers[0].data else {
            panic!("expected AAAA");
        };
        let ip = std::net::IpAddr::V6(addr.0);
        assert_eq!(ip.to_string(), "fdfe:dcba:9876::4");
        assert!(resolver.is_fake_ip(ip).await);
        assert_eq!(resolver.reverse_lookup(ip).await.as_deref(), Some(host));
        assert_eq!(resolver.resolve_v6(host, true).await.unwrap(), [addr.0]);

        let a = exchange_with_resolver(&resolver, &query(host, RecordType::A))
            .await
            .unwrap();
        if ipv4_range.is_empty() {
            assert_eq!(a.metadata.response_code, op::ResponseCode::NoError);
            assert!(a.answers.is_empty());
        } else {
            let RData::A(v4) = a.answers[0].data else {
                panic!("expected A");
            };
            assert_eq!(
                resolver.reverse_lookup(v4.0.into()).await.as_deref(),
                Some(host)
            );
            assert_eq!(resolver.reverse_lookup(ip).await.as_deref(), Some(host));
        }
        for ty in [RecordType::HTTPS, RecordType::SVCB] {
            assert!(
                exchange_with_resolver(&resolver, &query(host, ty))
                    .await
                    .unwrap()
                    .answers
                    .is_empty()
            );
        }
        assert!(
            resolver
                .local_response(&query("router.lan", RecordType::AAAA))
                .await
                .is_none()
        );
        resolver.set_ipv6(false);
        assert!(!resolver.answers_with_fake_ip("Router.LAN").await);
        assert!(
            resolver
                .local_response(&query("Router.LAN", RecordType::AAAA))
                .await
                .is_none()
        );
        assert!(
            exchange_with_resolver(&resolver, &aaaa)
                .await
                .unwrap()
                .answers
                .is_empty()
        );
        resolver.flush_fakeip().await;
        assert!(!resolver.is_fake_ip(ip).await);
        assert!(resolver.reverse_lookup(ip).await.is_none());
    }
}

/// Regression test for https://github.com/oxi-proxy/clash-rs/issues/976
/// IPv6 literal addresses must be returned directly even when dns.ipv6 is
/// disabled, because they do not require DNS resolution.
#[tokio::test]
async fn test_resolve_ipv6_literal_when_ipv6_disabled() {
    let resolver = EnhancedResolver::new_default().await;
    // Ensure ipv6 is disabled, mirroring `dns.ipv6 = false`.
    resolver.set_ipv6(false);
    assert!(!resolver.ipv6(), "ipv6 should be disabled");

    // Resolving an IPv6 literal must succeed even with ipv6 disabled.
    let result = resolver
        .resolve("::1", false)
        .await
        .expect("resolve should not error for IPv6 literal");
    assert_eq!(
        result,
        Some(std::net::IpAddr::V6("::1".parse().unwrap())),
        "IPv6 literal should be returned as-is"
    );
}

/// Resolving a plain IPv4 literal must still work when ipv6 is disabled.
#[tokio::test]
async fn test_resolve_ipv4_literal_when_ipv6_disabled() {
    let resolver = EnhancedResolver::new_default().await;
    resolver.set_ipv6(false);

    let result = resolver
        .resolve("127.0.0.1", false)
        .await
        .expect("resolve should not error for IPv4 literal");
    assert_eq!(
        result,
        Some(std::net::IpAddr::V4("127.0.0.1".parse().unwrap())),
        "IPv4 literal should be returned as-is"
    );
}

/// resolve_v6 must return an IPv6 literal directly even when ipv6 is
/// disabled (no DNS lookup needed for a literal).
#[tokio::test]
async fn test_resolve_v6_literal_when_ipv6_disabled() {
    let resolver = EnhancedResolver::new_default().await;
    resolver.set_ipv6(false);

    let result = resolver
        .resolve_v6("::1", false)
        .await
        .expect("resolve_v6 should not error for IPv6 literal when ipv6 disabled");
    assert_eq!(
        result,
        ["::1".parse::<std::net::Ipv6Addr>().unwrap()],
        "IPv6 literal should be returned directly"
    );
}

#[tokio::test]
async fn test_lru_cache_hit_with_recursion_desired() {
    use hickory_proto::op;

    let mut resolver = EnhancedResolver::new_default().await;
    resolver.main.clear(); // ensure cache miss would fail deterministically
    resolver.lru_cache =
        Some(std::sync::RwLock::new(super::ResponseCacheState::new(16)));

    let mut request = op::Message::query();
    let mut query = op::Query::new();
    let name = rr::Name::from_str_relaxed("example.com")
        .unwrap()
        .append_domain(&rr::Name::root())
        .unwrap();
    query.set_name(name.clone());
    query.set_query_type(rr::RecordType::A);
    request.add_query(query);
    request.metadata.recursion_desired = true;

    let mut cached = op::Message::response(0, op::OpCode::Query);
    let ip = std::net::Ipv4Addr::new(127, 0, 0, 1);
    cached.add_answer(rr::Record::from_rdata(
        name,
        300,
        rr::RData::A(rr::rdata::A(ip)),
    ));

    let lru_lock = resolver.lru_cache.as_ref().unwrap();
    let q = request.queries.first().unwrap().clone();
    lru_lock
        .read()
        .unwrap()
        .entries
        .insert(q, Ok(cached), Instant::now());

    let response = resolver
        .exchange(&request)
        .await
        .expect("should be served from cache");
    assert_eq!(response.answers.len(), 1);
    match &response.answers[0].data {
        rr::RData::A(a) => assert_eq!(a.0, ip),
        other => panic!("expected A record, got {other:?}"),
    }
}

#[tokio::test]
async fn clear_cache_during_exchange_preserves_new_response() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    #[derive(Debug, Default)]
    struct Upstream {
        calls: AtomicUsize,
        release_first: Notify,
    }

    const OLD: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const NEW: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
    #[async_trait::async_trait]
    impl crate::dns::Client for Upstream {
        fn id(&self) -> String {
            "test".into()
        }

        async fn exchange(
            &self,
            msg: &op::Message,
        ) -> Result<op::Message, DnsError> {
            let ip = if self.calls.fetch_add(1, Ordering::Relaxed) == 0 {
                self.release_first.notified().await;
                OLD
            } else {
                NEW
            };
            let mut response =
                op::Message::response(msg.metadata.id, op::OpCode::Query);
            response.add_answer(rr::Record::from_rdata(
                msg.queries[0].name().clone(),
                60,
                rr::RData::A(rr::rdata::A(ip)),
            ));
            Ok(response)
        }
    }

    let mut resolver = EnhancedResolver::new_default().await;
    let upstream = Arc::new(Upstream::default());
    resolver.main = vec![upstream.clone()];
    resolver.lru_cache =
        Some(std::sync::RwLock::new(super::ResponseCacheState::new(16)));

    let lookup = || resolver.resolve_v4("cache.test.", false);
    let mut old_query = std::pin::pin!(lookup());
    assert!(futures::poll!(&mut old_query).is_pending());
    assert_eq!(upstream.calls.load(Ordering::Relaxed), 1);
    resolver.clear_cache().await;
    assert_eq!(lookup().await.unwrap(), [NEW]);
    upstream.release_first.notify_one();
    assert_eq!(old_query.await.unwrap(), [OLD]);
    assert_eq!(lookup().await.unwrap(), [NEW]);
    assert_eq!(upstream.calls.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn test_bad_labels_with_custom_resolver() {
    use hickory_net::proto::{op, rr};

    let name = rr::Name::from_str_relaxed("some_domain.understore")
        .unwrap()
        .append_domain(&rr::Name::root())
        .unwrap();
    assert_eq!(name.to_string(), "some_domain.understore.");

    let mut m = op::Message::query();
    let mut q = op::Query::new();

    q.set_name(name);
    q.set_query_type(rr::RecordType::A);
    m.add_query(q);
    m.metadata.recursion_desired = true;

    let stream = UdpClientStream::builder(
        "1.1.1.1:53".parse().unwrap(),
        DnsRuntimeProvider::new_direct(None, None),
    )
    .build();
    let (client, bg) = client::Client::<DnsRuntimeProvider>::from_sender(stream);
    tokio::spawn(bg);

    let mut req = DnsRequest::new(m, DnsRequestOptions::default());
    req.metadata.id = rand::random::<u16>();
    let res = client.send(req).first_answer().await;
    assert!(res.is_ok());
}

#[tokio::test]
#[ignore = "network unstable on CI"]
async fn test_udp_resolve() {
    let c = DnsClient::new_client(Opts {
        father: None,
        host: url::Host::Ipv4(Ipv4Addr::from([114, 114, 114, 114])),
        port: 53,
        net: DNSNetMode::Udp,
        path: None,
        iface: None,
        default_iface: None,
        proxy: PROXY_DIRECT.to_owned(),
        outbounds: Default::default(),
        ecs: None,
        fw_mark: None,
        rule_dispatch: None,
    })
    .await
    .expect("build client");

    test_client(c).await;
}

#[tokio::test]
#[ignore = "network unstable on CI"]
async fn test_tcp_resolve() {
    let c = DnsClient::new_client(Opts {
        father: None,
        host: url::Host::Ipv4(Ipv4Addr::from([1, 1, 1, 1])),
        port: 53,
        net: DNSNetMode::Tcp,
        path: None,
        iface: None,
        default_iface: None,
        proxy: PROXY_DIRECT.to_owned(),
        outbounds: Default::default(),
        ecs: None,
        fw_mark: None,
        rule_dispatch: None,
    })
    .await
    .expect("build client");

    test_client(c).await;
}

#[tokio::test]
#[ignore = "network unstable on CI"]
async fn test_dot_resolve() {
    let c = DnsClient::new_client(Opts {
        father: Some(Arc::new(EnhancedResolver::new_default().await)),
        host: url::Host::Domain("dns.google".to_string()),
        port: 853,
        net: DNSNetMode::DoT,
        path: None,
        iface: None,
        default_iface: None,
        proxy: PROXY_DIRECT.to_owned(),
        outbounds: Default::default(),
        ecs: None,
        fw_mark: None,
        rule_dispatch: None,
    })
    .await
    .expect("build client");

    test_client(c).await;
}

#[tokio::test]
#[ignore = "network unstable on CI"]
async fn test_doh_resolve() {
    let default_resolver = Arc::new(EnhancedResolver::new_default().await);

    let c = DnsClient::new_client(Opts {
        father: Some(default_resolver.clone()),
        host: url::Host::Domain("cloudflare-dns.com".to_string()),
        port: 443,
        net: DNSNetMode::DoH,
        path: None,
        iface: None,
        default_iface: None,
        proxy: PROXY_DIRECT.to_owned(),
        outbounds: Default::default(),
        ecs: None,
        fw_mark: None,
        rule_dispatch: None,
    })
    .await
    .expect("build client");

    test_client(c).await;
}

#[tokio::test]
#[ignore = "network unstable on CI"]
async fn test_dhcp_client() {
    let c = DnsClient::new_client(Opts {
        father: None,
        host: url::Host::Domain("en0".to_string()),
        port: 0,
        net: DNSNetMode::Dhcp,
        path: None,
        iface: None,
        default_iface: None,
        proxy: PROXY_DIRECT.to_owned(),
        outbounds: Default::default(),
        ecs: None,
        fw_mark: None,
        rule_dispatch: None,
    })
    .await
    .expect("build client");

    test_client(c).await;
}

async fn test_client(c: ThreadSafeDNSClient) {
    let mut m = op::Message::query();
    let mut q = op::Query::new();
    q.set_name(rr::Name::from_utf8("www.google.com").unwrap());
    q.set_query_type(rr::RecordType::A);
    m.add_query(q);

    let r = EnhancedResolver::batch_exchange(&vec![c.clone()], &m)
        .await
        .expect("should exchange");

    let ips = EnhancedResolver::ip_list_of_message(&r);

    assert!(!ips.is_empty());
    assert!(!ips[0].is_unspecified());
    assert!(ips[0].is_ipv4());

    let mut m = op::Message::query();
    let mut q = op::Query::new();
    q.set_name(rr::Name::from_utf8("www.google.com").unwrap());
    q.set_query_type(rr::RecordType::AAAA);
    m.add_query(q);

    let r = EnhancedResolver::batch_exchange(&vec![c.clone()], &m)
        .await
        .expect("should exchange");

    let ips = EnhancedResolver::ip_list_of_message(&r);

    assert!(!ips.is_empty());
    assert!(!ips[0].is_unspecified());
    assert!(ips[0].is_ipv6());
}

#[tokio::test]
async fn test_proxy_server_nameserver_initialization() {
    use crate::app::{
        dns::{
            config::{Config, NameServer},
            dns_client::DNSNetMode,
        },
        profile::ThreadSafeCacheFile,
    };
    use std::collections::HashMap;
    use tempfile::tempdir;

    let temp_dir = tempdir().unwrap();
    let cache_store = ThreadSafeCacheFile::new(
        temp_dir.path().join("cache.db").to_str().unwrap(),
        false,
    );

    let config = Config {
        enable: true,
        ipv6: false,
        proxy_server_nameserver: Some(vec![NameServer {
            net: DNSNetMode::Udp,
            host: url::Host::Ipv4("8.8.8.8".parse().unwrap()),
            port: 53,
            path: None,
            interface: None,
            proxy: None,
        }]),
        default_nameserver: vec![NameServer {
            net: DNSNetMode::Udp,
            host: url::Host::Ipv4("114.114.114.114".parse().unwrap()),
            port: 53,
            path: None,
            interface: None,
            proxy: None,
        }],
        nameserver: vec![NameServer {
            net: DNSNetMode::Udp,
            host: url::Host::Ipv4("223.5.5.5".parse().unwrap()),
            port: 53,
            path: None,
            interface: None,
            proxy: None,
        }],
        ..Default::default()
    };

    let resolver = EnhancedResolver::new(
        config,
        cache_store,
        None,
        &Arc::new(tokio::sync::RwLock::new(HashMap::new())),
        None,
        None,
        None,
    )
    .await;

    // proxy_resolver is set from config; proxy_server_domains is None
    // because no outbound handlers are registered (domains come
    // from server_name()).
    assert!(resolver.proxy_resolver.is_some());
    assert!(resolver.proxy_server_domains.is_none());
}

#[tokio::test]
async fn test_proxy_server_nameserver_without_config() {
    use crate::app::{
        dns::{
            config::{Config, NameServer},
            dns_client::DNSNetMode,
        },
        profile::ThreadSafeCacheFile,
    };
    use std::collections::HashMap;
    use tempfile::tempdir;

    let temp_dir = tempdir().unwrap();
    let cache_store = ThreadSafeCacheFile::new(
        temp_dir.path().join("cache.db").to_str().unwrap(),
        false,
    );

    let config = Config {
        enable: true,
        ipv6: false,
        proxy_server_nameserver: None,
        default_nameserver: vec![NameServer {
            net: DNSNetMode::Udp,
            host: url::Host::Ipv4("114.114.114.114".parse().unwrap()),
            port: 53,
            path: None,
            interface: None,
            proxy: None,
        }],
        nameserver: vec![NameServer {
            net: DNSNetMode::Udp,
            host: url::Host::Ipv4("223.5.5.5".parse().unwrap()),
            port: 53,
            path: None,
            interface: None,
            proxy: None,
        }],
        ..Default::default()
    };

    let resolver = EnhancedResolver::new(
        config,
        cache_store,
        None,
        &Arc::new(tokio::sync::RwLock::new(HashMap::new())),
        None,
        None,
        None,
    )
    .await;

    // Should not have proxy_resolver when proxy_server_nameserver is empty
    assert!(resolver.proxy_resolver.is_none());
    assert!(resolver.proxy_server_domains.is_none());
}

/// Build a test outbound registry containing socks5 handlers whose
/// server fields are the given (name, server) pairs.
fn make_outbound_registry(
    entries: &[(&str, &str)],
) -> Arc<
    tokio::sync::RwLock<
        std::collections::HashMap<String, Arc<dyn crate::proxy::OutboundHandler>>,
    >,
> {
    use crate::proxy::{
        HandlerCommonOptions,
        socks::outbound::{
            Handler as SocksHandler, HandlerOptions as SocksHandlerOptions,
        },
    };
    let mut map = std::collections::HashMap::new();
    for (name, server) in entries {
        let h: Arc<dyn crate::proxy::OutboundHandler> =
            Arc::new(SocksHandler::new(SocksHandlerOptions {
                name: (*name).into(),
                common_opts: HandlerCommonOptions::default(),
                server: server.to_string(),
                port: 1080,
                user: None,
                password: None,
                udp: false,
                tls_client: None,
            }));
        map.insert(name.to_string(), h);
    }
    Arc::new(tokio::sync::RwLock::new(map))
}

fn make_proxy_nameserver_config() -> (
    crate::app::dns::config::Config,
    crate::app::dns::config::NameServer,
) {
    let ns = NameServer {
        net: DNSNetMode::Udp,
        host: url::Host::Ipv4("8.8.8.8".parse().unwrap()),
        port: 53,
        path: None,
        interface: None,
        proxy: None,
    };
    let config = Config {
        enable: true,
        ipv6: false,
        proxy_server_nameserver: Some(vec![ns.clone()]),
        default_nameserver: vec![NameServer {
            net: DNSNetMode::Udp,
            host: url::Host::Ipv4("114.114.114.114".parse().unwrap()),
            port: 53,
            path: None,
            interface: None,
            proxy: None,
        }],
        nameserver: vec![NameServer {
            net: DNSNetMode::Udp,
            host: url::Host::Ipv4("223.5.5.5".parse().unwrap()),
            port: 53,
            path: None,
            interface: None,
            proxy: None,
        }],
        ..Default::default()
    };
    (config, ns)
}

#[tokio::test]
async fn test_proxy_server_domains_populated_from_outbounds() {
    use tempfile::tempdir;
    let temp_dir = tempdir().unwrap();
    let cache_store = crate::app::profile::ThreadSafeCacheFile::new(
        temp_dir.path().join("cache.db").to_str().unwrap(),
        false,
    );

    let (config, _) = make_proxy_nameserver_config();
    // Two domain-based proxies and one IP-based — IP should not appear in
    // trie.
    let outbounds = make_outbound_registry(&[
        ("proxy-a", "proxy.example.com"),
        ("proxy-b", "vpn.example.net"),
        ("proxy-ip", "1.2.3.4"),
    ]);

    let resolver = EnhancedResolver::new(
        config,
        cache_store,
        None,
        &outbounds,
        None,
        None,
        None,
    )
    .await;

    assert!(resolver.proxy_resolver.is_some());
    let domains = resolver.proxy_server_domains.as_ref().expect(
        "proxy_server_domains should be Some when domain-named outbounds exist",
    );
    assert!(domains.search("proxy.example.com").is_some());
    assert!(domains.search("vpn.example.net").is_some());
    // IP entries are inserted but DNS queries will never match them
    assert!(domains.search("1.2.3.4").is_some());
}

#[tokio::test]
async fn test_proxy_server_domain_resolved_via_proxy_nameserver() {
    use crate::dns::ClashResolver;
    use tempfile::tempdir;
    let temp_dir = tempdir().unwrap();
    let cache_store = crate::app::profile::ThreadSafeCacheFile::new(
        temp_dir.path().join("cache.db").to_str().unwrap(),
        false,
    );

    let (config, _) = make_proxy_nameserver_config();
    // Register "one.one.one.one" as a proxy server domain.
    let outbounds = make_outbound_registry(&[("cf-proxy", "one.one.one.one")]);

    let resolver = EnhancedResolver::new(
        config,
        cache_store,
        None,
        &outbounds,
        None,
        None,
        None,
    )
    .await;

    // Sanity: the trie was built
    assert!(resolver.proxy_server_domains.is_some());
    assert!(
        resolver
            .proxy_server_domains
            .as_ref()
            .unwrap()
            .search("one.one.one.one")
            .is_some()
    );

    // The domain should resolve successfully through the proxy nameserver
    // path.
    let ip = resolver
        .proxy_server_resolver()
        .expect("the proxy nameserver is set")
        .resolve("one.one.one.one", false)
        .await
        .expect("should resolve one.one.one.one")
        .expect("should return an IP for one.one.one.one");
    // one.one.one.one always resolves to 1.1.1.1 or 1.0.0.1
    assert!(
        ip.to_string() == "1.1.1.1" || ip.to_string() == "1.0.0.1",
        "unexpected IP: {}",
        ip
    );
}

#[tokio::test]
async fn test_proxy_server_domains_tracked_without_proxy_nameserver() {
    use tempfile::tempdir;
    let temp_dir = tempdir().unwrap();
    let cache_store = crate::app::profile::ThreadSafeCacheFile::new(
        temp_dir.path().join("cache.db").to_str().unwrap(),
        false,
    );

    let (mut config, _) = make_proxy_nameserver_config();
    config.proxy_server_nameserver = None;
    let outbounds = make_outbound_registry(&[("proxy", "proxy.example.com")]);

    let resolver = EnhancedResolver::new(
        config,
        cache_store,
        None,
        &outbounds,
        None,
        None,
        None,
    )
    .await;

    assert!(resolver.is_proxy_server_domain("proxy.example.com"));
    assert!(!resolver.is_proxy_server_domain("target.example.com"));
}

#[tokio::test]
async fn test_proxy_server_domain_never_uses_fake_ip() {
    use crate::config::def::DNSMode;
    use tempfile::tempdir;
    let temp_dir = tempdir().unwrap();
    let cache_store = crate::app::profile::ThreadSafeCacheFile::new(
        temp_dir.path().join("cache.db").to_str().unwrap(),
        false,
    );

    let (mut config, _) = make_proxy_nameserver_config();
    config.proxy_server_nameserver = None;
    config.enhance_mode = DNSMode::FakeIp;
    config.fake_ip_range = "198.18.0.1/16".parse().unwrap();
    config.fake_ip_range6 = "fd00::/64".parse().unwrap();
    config.ipv6 = true;
    let outbounds = make_outbound_registry(&[("proxy", "Proxy.Example.COM.")]);

    let resolver = EnhancedResolver::new(
        config,
        cache_store,
        None,
        &outbounds,
        None,
        None,
        None,
    )
    .await;

    assert!(resolver.fake_ip_enabled());
    assert!(resolver.fake_dns_for("proxy.example.com").is_none());
    assert!(resolver.fake_dns_for("PROXY.example.com.").is_none());
    assert!(resolver.fake_dns_for("target.example.com").is_some());
    for ty in [
        rr::RecordType::A,
        rr::RecordType::AAAA,
        rr::RecordType::HTTPS,
        rr::RecordType::SVCB,
    ] {
        assert!(
            resolver
                .local_response(&query("PROXY.example.com.", ty))
                .await
                .is_none()
        );
    }
}

#[tokio::test]
async fn test_fake_ip_lookup_skipped_for_proxy_server_domain() {
    use crate::config::def::DNSMode;
    use std::time::Duration;
    use tempfile::tempdir;
    let temp_dir = tempdir().unwrap();
    let cache_store = crate::app::profile::ThreadSafeCacheFile::new(
        temp_dir.path().join("cache.db").to_str().unwrap(),
        false,
    );

    // Port 1 on loopback rejects or drops the query, so an unfixed
    // resolver would return the fake IP immediately instead of reaching
    // the nameserver at all.
    let unreachable = NameServer {
        net: DNSNetMode::Udp,
        host: url::Host::Ipv4("127.0.0.1".parse().unwrap()),
        port: 1,
        path: None,
        interface: None,
        proxy: None,
    };
    let config = Config {
        enable: true,
        ipv6: false,
        enhance_mode: DNSMode::FakeIp,
        fake_ip_range: "198.18.0.1/16".parse().unwrap(),
        default_nameserver: vec![unreachable.clone()],
        nameserver: vec![unreachable],
        ..Default::default()
    };
    let outbounds = make_outbound_registry(&[("proxy", "proxy.example.com")]);

    let resolver = EnhancedResolver::new(
        config,
        cache_store,
        None,
        &outbounds,
        None,
        None,
        None,
    )
    .await;

    let result = tokio::time::timeout(
        Duration::from_millis(500),
        resolver.resolve_v4("proxy.example.com", true),
    )
    .await;

    // A real lookup may fail or still be in flight; what must never
    // happen is a fabricated address for a proxy server name.
    for ip in result.into_iter().flatten().flatten() {
        assert!(
            !resolver.is_fake_ip(std::net::IpAddr::V4(ip)).await,
            "proxy server domain must bypass the fake-IP pool"
        );
    }
}

#[tokio::test]
async fn test_hosts_entry_of_the_other_family_has_no_address() {
    use crate::app::dns::config::HostValue;
    let mut hosts = crate::common::trie::StringTrie::new();
    hosts.insert(
        "v4.test",
        Arc::new(HostValue::Ips(vec!["192.0.2.1".parse().unwrap()])),
    );
    hosts.insert(
        "v6.test",
        Arc::new(HostValue::Ips(vec!["2001:db8::1".parse().unwrap()])),
    );
    let mut resolver = EnhancedResolver::new_default().await;
    resolver.hosts = Some(Arc::new(hosts));
    resolver.set_ipv6(true);

    assert!(
        resolver
            .resolve_v4("v6.test", true)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        resolver
            .resolve_v6("v4.test", true)
            .await
            .unwrap()
            .is_empty()
    );
    for (host, ip) in [("v4.test", "192.0.2.1"), ("v6.test", "2001:db8::1")] {
        assert_eq!(
            resolver.resolve(host, true).await.unwrap(),
            Some(ip.parse().unwrap())
        );
    }
}

/// Outbounds look names up with `enhanced` off, which leaves out fake IPs
/// but not `hosts`. The nameservers are never reached.
#[tokio::test]
async fn internal_lookups_get_hosts_entries() -> anyhow::Result<()> {
    use crate::app::dns::config::HostValue;
    let mut hosts = crate::common::trie::StringTrie::new();
    hosts.insert(
        "+.lan.test",
        Arc::new(HostValue::Ips(vec![
            "192.0.2.1".parse()?,
            "2001:db8::1".parse()?,
        ])),
    );
    hosts.insert(
        "192.0.2.9",
        Arc::new(HostValue::Ips(vec!["192.0.2.1".parse()?])),
    );
    let nameserver = || NameServer {
        net: DNSNetMode::Udp,
        host: url::Host::Ipv4(net::Ipv4Addr::LOCALHOST),
        port: 9,
        path: None,
        interface: None,
        proxy: None,
    };
    let resolver = Arc::new(
        EnhancedResolver::new(
            Config {
                hosts: Some(hosts),
                nameserver: vec![nameserver()],
                proxy_server_nameserver: Some(vec![nameserver()]),
                ipv6: true,
                ..Default::default()
            },
            ThreadSafeCacheFile::new("", false),
            None,
            &Default::default(),
            None,
            None,
            None,
        )
        .await,
    );
    let (Some(for_proxies), Some(for_nameservers)) =
        (resolver.proxy_resolver.clone(), resolver.bootstrap.clone())
    else {
        anyhow::bail!("a resolver is missing");
    };
    for resolver in [resolver, for_proxies, for_nameservers] {
        let v4 = resolver.resolve_v4("a.LAN.test", false).await?;
        assert_eq!(v4, ["192.0.2.1".parse::<Ipv4Addr>()?]);
        if resolver.ipv6() {
            let v6 = resolver.resolve_v6("lan.test", false).await?;
            assert_eq!(v6, ["2001:db8::1".parse::<net::Ipv6Addr>()?]);
        }
        // An address is not a name.
        let literal = resolver.resolve_v4("192.0.2.9", false).await?;
        assert_eq!(literal, ["192.0.2.9".parse::<Ipv4Addr>()?]);
    }
    Ok(())
}

#[tokio::test]
async fn dns_clients_get_hosts_entries_without_fake_ip() -> anyhow::Result<()> {
    use crate::app::dns::config::HostValue;
    let mut hosts = crate::common::trie::StringTrie::new();
    hosts.insert(
        "v4.test",
        Arc::new(HostValue::Ips(vec!["192.0.2.1".parse()?])),
    );
    let mut resolver = EnhancedResolver::new_default().await;
    resolver.hosts = Some(Arc::new(hosts));
    resolver.reverse_lookup_cache = Some(Arc::new(tokio::sync::RwLock::new(
        lru_time_cache::LruCache::with_capacity(16),
    )));

    for (kind, expected) in [
        (rr::RecordType::A, vec![rr::RData::A("192.0.2.1".parse()?)]),
        (rr::RecordType::AAAA, vec![]),
    ] {
        let reply = resolver.local_response(&query("V4.test.", kind)).await;
        let answers =
            reply.map(|r| r.answers.into_iter().map(|x| x.data).collect::<Vec<_>>());
        assert_eq!(answers, Some(expected));
    }
    // A connection to the address must keep it as its destination.
    assert_eq!(resolver.cached_for("192.0.2.1".parse()?).await, None);
    let other = query("other.test.", rr::RecordType::A);
    assert!(resolver.local_response(&other).await.is_none());
    Ok(())
}

#[tokio::test]
async fn hosts_domain_mapping_resolves_target_and_guards_cycles()
-> anyhow::Result<()> {
    use crate::app::dns::{
        Client, config::HostValue, helper::build_dns_response_message,
        server::exchange_with_resolver,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug)]
    struct RecordingUpstream {
        expected_qname: &'static str,
        answer_ip: Ipv4Addr,
        calls: AtomicUsize,
        saw_edns_and_cd: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl Client for RecordingUpstream {
        fn id(&self) -> String {
            "recording".to_owned()
        }

        async fn exchange(
            &self,
            msg: &op::Message,
        ) -> Result<op::Message, DnsError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let q = msg.queries.first().unwrap();
            let got = q.name().to_ascii();
            if msg.edns.is_some() && msg.metadata.checking_disabled {
                self.saw_edns_and_cd.store(true, Ordering::SeqCst);
            }
            let mut reply = build_dns_response_message(msg, true);
            if got.eq_ignore_ascii_case("fail.target.example.") {
                reply.metadata.response_code = op::ResponseCode::ServFail;
                return Ok(reply);
            }
            if got.eq_ignore_ascii_case("missing.target.example.") {
                reply.metadata.response_code = op::ResponseCode::NXDomain;
                reply.authorities.push(rr::Record::from_rdata(
                    rr::Name::from_ascii("target.example.").unwrap(),
                    60,
                    rr::RData::NS(rr::rdata::NS(
                        rr::Name::from_ascii("ns1.target.example.").unwrap(),
                    )),
                ));
                return Ok(reply);
            }
            if q.query_type() == rr::RecordType::AAAA {
                let ip6 = if got.eq_ignore_ascii_case(self.expected_qname) {
                    "2001:db8::14".parse().unwrap()
                } else {
                    "2001:db8::99".parse().unwrap()
                };
                reply.add_answer(rr::Record::from_rdata(
                    q.name().clone(),
                    60,
                    rr::RData::AAAA(rr::rdata::AAAA(ip6)),
                ));
                return Ok(reply);
            }
            let ip = if got.eq_ignore_ascii_case(self.expected_qname) {
                self.answer_ip
            } else {
                Ipv4Addr::new(198, 51, 100, 99)
            };
            reply.add_answer(rr::Record::from_rdata(
                q.name().clone(),
                60,
                rr::RData::A(rr::rdata::A(ip)),
            ));
            Ok(reply)
        }
    }

    let upstream = Arc::new(RecordingUpstream {
        expected_qname: "relay.target.example.",
        answer_ip: Ipv4Addr::new(14, 23, 28, 67),
        calls: AtomicUsize::new(0),
        saw_edns_and_cd: std::sync::atomic::AtomicBool::new(false),
    });

    let mut hosts = crate::common::trie::StringTrie::new();
    hosts.insert(
        "proxy.example.com",
        Arc::new(HostValue::Domain("relay.target.example".to_owned())),
    );
    hosts.insert(
        "servfail.example.com",
        Arc::new(HostValue::Domain("fail.target.example".to_owned())),
    );
    hosts.insert(
        "nx.example.com",
        Arc::new(HostValue::Domain("missing.target.example".to_owned())),
    );
    hosts.insert(
        "hop1.example.com",
        Arc::new(HostValue::Domain("hop2.example.com".to_owned())),
    );
    hosts.insert(
        "hop2.example.com",
        Arc::new(HostValue::Ips(vec![net::IpAddr::V4(Ipv4Addr::new(
            10, 0, 0, 5,
        ))])),
    );
    hosts.insert(
        "self.example.com",
        Arc::new(HostValue::Domain("self.example.com".to_owned())),
    );
    hosts.insert(
        "loop-a.example.com",
        Arc::new(HostValue::Domain("loop-b.example.com".to_owned())),
    );
    hosts.insert(
        "loop-b.example.com",
        Arc::new(HostValue::Domain("loop-a.example.com".to_owned())),
    );
    for i in 0..9 {
        hosts.insert(
            &format!("d{i}.example.com"),
            Arc::new(HostValue::Domain(format!("d{}.example.com", i + 1))),
        );
    }
    hosts.insert(
        "d9.example.com",
        Arc::new(HostValue::Domain("relay.target.example".to_owned())),
    );

    let mut resolver = EnhancedResolver::with_main(vec![upstream.clone()]);
    resolver.set_ipv6(true);
    resolver.hosts = Some(Arc::new(hosts));
    resolver.reverse_lookup_cache = Some(Arc::new(tokio::sync::RwLock::new(
        lru_time_cache::LruCache::with_capacity(16),
    )));
    let resolver: crate::app::dns::ThreadSafeDNSResolver = Arc::new(resolver);

    // Domain -> external target domain queries upstream for the mapped target.
    assert_eq!(
        resolver.resolve_v4("proxy.example.com", false).await?,
        [Ipv4Addr::new(14, 23, 28, 67)]
    );
    assert_eq!(
        resolver.resolve_v6("proxy.example.com", false).await?,
        ["2001:db8::14".parse::<net::Ipv6Addr>()?]
    );
    // Domain -> domain -> static IP resolves without hitting upstream.
    let calls_before_chain = upstream.calls.load(Ordering::SeqCst);
    assert_eq!(
        resolver.resolve_v4("hop1.example.com", false).await?,
        [Ipv4Addr::new(10, 0, 0, 5)]
    );
    assert_eq!(upstream.calls.load(Ordering::SeqCst), calls_before_chain);

    // Populate a stale reverse-lookup entry for the relay IP first.
    let _ = exchange_with_resolver(
        &resolver,
        &query("relay.target.example.", rr::RecordType::A),
    )
    .await?;
    assert_eq!(
        resolver
            .cached_for(net::IpAddr::V4(Ipv4Addr::new(14, 23, 28, 67)))
            .await
            .as_deref(),
        Some("relay.target.example")
    );

    // DNS exchange preserves EDNS/CD, returns CNAME + A, and evicts stale
    // reverse lookup entries.
    let mut edns_req = query("proxy.example.com.", rr::RecordType::A);
    edns_req.metadata.checking_disabled = true;
    edns_req.set_edns(op::Edns::new());
    let ans = exchange_with_resolver(&resolver, &edns_req).await?;
    assert!(upstream.saw_edns_and_cd.load(Ordering::SeqCst));
    assert!(matches!(ans.answers[0].data, rr::RData::CNAME(_)));
    assert_eq!(
        EnhancedResolver::ip_list_of_message(&ans),
        vec![net::IpAddr::V4(Ipv4Addr::new(14, 23, 28, 67))]
    );
    assert_eq!(
        resolver
            .cached_for(net::IpAddr::V4(Ipv4Addr::new(14, 23, 28, 67)))
            .await,
        None
    );

    // Uncached exchange also honors hosts domain mappings.
    let uncached = resolver
        .exchange_uncached(&query("proxy.example.com.", rr::RecordType::A))
        .await?;
    assert!(matches!(uncached.answers[0].data, rr::RData::CNAME(_)));
    assert_eq!(
        EnhancedResolver::ip_list_of_message(&uncached),
        vec![net::IpAddr::V4(Ipv4Addr::new(14, 23, 28, 67))]
    );

    // HTTPS/SVCB queries for hosts aliases are suppressed without hitting
    // upstream so service-record hints cannot bypass the override.
    let calls_before_https = upstream.calls.load(Ordering::SeqCst);
    for qname in [
        "proxy.example.com.",
        "_443._https.proxy.example.com.",
        "hop1.example.com.",
    ] {
        let resp =
            exchange_with_resolver(&resolver, &query(qname, rr::RecordType::HTTPS))
                .await?;
        assert_eq!(resp.metadata.response_code, op::ResponseCode::NoError);
        assert!(resp.answers.is_empty());
    }
    assert_eq!(upstream.calls.load(Ordering::SeqCst), calls_before_https);

    // Mapped AAAA queries return empty NOERROR when IPv6 is disabled.
    resolver.set_ipv6(false);
    let calls_before_v6_off = upstream.calls.load(Ordering::SeqCst);
    let aaaa_off = exchange_with_resolver(
        &resolver,
        &query("proxy.example.com.", rr::RecordType::AAAA),
    )
    .await?;
    assert_eq!(aaaa_off.metadata.response_code, op::ResponseCode::NoError);
    assert!(aaaa_off.answers.is_empty());
    assert_eq!(upstream.calls.load(Ordering::SeqCst), calls_before_v6_off);
    resolver.set_ipv6(true);

    // Upstream SERVFAIL omits synthetic CNAME.
    let fail = exchange_with_resolver(
        &resolver,
        &query("servfail.example.com.", rr::RecordType::A),
    )
    .await?;
    assert_eq!(fail.metadata.response_code, op::ResponseCode::ServFail);
    assert!(fail.answers.is_empty());

    // Upstream NXDOMAIN preserves CNAME and authority records.
    let nx = exchange_with_resolver(
        &resolver,
        &query("nx.example.com.", rr::RecordType::A),
    )
    .await?;
    assert_eq!(nx.metadata.response_code, op::ResponseCode::NXDomain);
    assert!(matches!(nx.answers[0].data, rr::RData::CNAME(_)));
    assert_eq!(nx.authorities.len(), 1);

    // Self-cycle, multi-hop cycle, and excessive depth fall back cleanly.
    assert_eq!(
        resolver.resolve_v4("self.example.com", false).await?,
        [Ipv4Addr::new(198, 51, 100, 99)]
    );
    assert_eq!(
        resolver.resolve_v4("loop-a.example.com", false).await?,
        [Ipv4Addr::new(198, 51, 100, 99)]
    );
    assert_eq!(
        resolver.resolve_v4("d0.example.com", false).await?,
        [Ipv4Addr::new(198, 51, 100, 99)]
    );
    Ok(())
}

#[tokio::test]
async fn test_nameserver_policy_without_fallback_matches_policy() {
    use crate::app::dns::config::{
        Config, DNSNetMode, NameServer, NameServerPolicy, PolicyMatcher,
    };
    use std::collections::HashMap;
    use tempfile::tempdir;
    let temp_dir = tempdir().unwrap();
    let cache_store = crate::app::profile::ThreadSafeCacheFile::new(
        temp_dir.path().join("cache.db").to_str().unwrap(),
        false,
    );

    let ns_main = NameServer {
        net: DNSNetMode::Udp,
        host: url::Host::Ipv4("1.1.1.1".parse().unwrap()),
        port: 53,
        path: None,
        interface: None,
        proxy: None,
    };
    let ns_policy = NameServer {
        net: DNSNetMode::Udp,
        host: url::Host::Ipv4("8.8.8.8".parse().unwrap()),
        port: 53,
        path: None,
        interface: None,
        proxy: None,
    };

    let nameserver_policy = [
        PolicyMatcher::Domains(vec!["policy.example.com".to_string()]),
        PolicyMatcher::Domains(vec!["+.other.test".to_string()]),
        PolicyMatcher::RuleSets(vec!["set".to_string()]),
        PolicyMatcher::Domains(vec!["last.test".to_string()]),
    ]
    .map(|matcher| NameServerPolicy {
        matcher,
        nameservers: vec![ns_policy.clone()],
    })
    .to_vec();

    let config = Config {
        enable: true,
        default_nameserver: vec![ns_main.clone()],
        nameserver: vec![ns_main],
        fallback: vec![],
        nameserver_policy,
        ..Default::default()
    };

    let resolver = EnhancedResolver::new(
        config,
        cache_store,
        None,
        &Arc::new(tokio::sync::RwLock::new(HashMap::new())),
        None,
        None,
        None,
    )
    .await;

    assert!(resolver.fallback.is_none());
    assert!(matches!(
        resolver.policy.as_slice(),
        [
            super::Policy::Domains(_),
            super::Policy::RuleSets(..),
            super::Policy::Domains(_)
        ]
    ));
    for host in ["a.other.test.", "last.test."] {
        assert!(resolver.match_policy(&a_query(host)).is_some(), "{host}");
    }
    assert!(resolver.match_policy(&a_query("none.test.")).is_none());
    // Network changes reset every client, including those of rule sets.
    let clients = resolver.clients();
    let super::Policy::RuleSets(_, group) = &resolver.policy[1] else {
        unreachable!()
    };
    assert!(clients.iter().any(|c| Arc::ptr_eq(c, &group[0])));

    let mut req = hickory_proto::op::Message::query();
    let mut query = hickory_proto::op::Query::new();
    let name = rr::Name::from_str_relaxed("policy.example.com")
        .unwrap()
        .append_domain(&rr::Name::root())
        .unwrap();
    query.set_name(name);
    query.set_query_type(rr::RecordType::A);
    req.add_query(query);

    let matched = resolver.match_policy(&req);
    assert!(matched.is_some(), "should match policy nameserver");
}

#[test]
fn ip_list_of_message_skips_malformed_records() {
    // A record whose RDATA failed to decode (e.g. RDLENGTH 0) still
    // reports type A. It must be skipped, not hit `unreachable!`.
    let name = rr::Name::from_ascii("example.com.").unwrap();
    let mut m = op::Message::query();
    m.add_answer(rr::Record::from_rdata(
        name.clone(),
        60,
        rr::RData::Update0(rr::RecordType::A),
    ));
    m.add_answer(rr::Record::from_rdata(
        name.clone(),
        60,
        rr::RData::A(rr::rdata::A(Ipv4Addr::new(1, 2, 3, 4))),
    ));
    m.add_answer(rr::Record::from_rdata(
        name,
        60,
        rr::RData::AAAA(rr::rdata::AAAA(std::net::Ipv6Addr::LOCALHOST)),
    ));

    let ips = EnhancedResolver::ip_list_of_message(&m);
    assert_eq!(
        ips,
        vec![
            std::net::IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ]
    );
}

/// Scripted upstream for the tests below.
#[derive(Debug)]
struct FakeUpstream {
    /// `None` = transport error
    reply: Option<(op::ResponseCode, Option<Ipv4Addr>)>,
    extra_answers: Vec<rr::RData>,
    truncated: bool,
    delay: std::time::Duration,
    calls: std::sync::atomic::AtomicUsize,
    /// When set, the number of calls `watch` had received by the time
    /// this upstream finished is stored in `watched_calls`.
    watch: Option<Arc<FakeUpstream>>,
    watched_calls: std::sync::atomic::AtomicUsize,
}

impl FakeUpstream {
    fn new(
        reply: Option<(op::ResponseCode, Option<Ipv4Addr>)>,
        delay_ms: u64,
    ) -> Self {
        Self {
            reply,
            extra_answers: vec![],
            truncated: false,
            delay: std::time::Duration::from_millis(delay_ms),
            calls: Default::default(),
            watch: None,
            watched_calls: Default::default(),
        }
    }

    fn answer(ip: Ipv4Addr, delay_ms: u64) -> Arc<Self> {
        Arc::new(Self::new(
            Some((op::ResponseCode::NoError, Some(ip))),
            delay_ms,
        ))
    }

    fn rcode(rcode: op::ResponseCode, delay_ms: u64) -> Arc<Self> {
        Arc::new(Self::new(Some((rcode, None)), delay_ms))
    }
}

#[async_trait::async_trait]
impl crate::dns::Client for FakeUpstream {
    fn id(&self) -> String {
        "fake".into()
    }

    async fn exchange(&self, msg: &op::Message) -> Result<op::Message, DnsError> {
        use std::sync::atomic::Ordering;
        self.calls.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(self.delay).await;
        if let Some(w) = &self.watch {
            self.watched_calls
                .store(w.calls.load(Ordering::SeqCst), Ordering::SeqCst);
        }
        let Some((rcode, ip)) = self.reply else {
            return Err(hickory_net::NetError::Timeout.into());
        };
        let mut response = op::Message::response(msg.metadata.id, op::OpCode::Query);
        response.metadata.response_code = rcode;
        response.metadata.truncation = self.truncated;
        if let Some(ip) = ip {
            response.add_answer(rr::Record::from_rdata(
                msg.queries[0].name().clone(),
                60,
                rr::RData::A(rr::rdata::A(ip)),
            ));
        }
        for data in &self.extra_answers {
            response.add_answer(rr::Record::from_rdata(
                msg.queries[0].name().clone(),
                60,
                data.clone(),
            ));
        }
        Ok(response)
    }
}

#[tokio::test]
async fn resolve_all_keeps_same_family_alternatives() -> anyhow::Result<()> {
    use std::sync::atomic::Ordering;

    let first = Ipv4Addr::new(192, 0, 2, 1);
    let second = Ipv4Addr::new(192, 0, 2, 2);
    let upstream = Arc::new(FakeUpstream {
        extra_answers: vec![
            rr::RData::A(rr::rdata::A(second)),
            rr::RData::A(rr::rdata::A(first)),
        ],
        ..FakeUpstream::new(Some((op::ResponseCode::NoError, Some(first))), 0)
    });
    let mut resolver = EnhancedResolver::with_main(vec![upstream.clone()]);
    resolver.lru_cache =
        Some(std::sync::RwLock::new(super::ResponseCacheState::new(16)));
    for _ in 0..2 {
        let mut ips = resolver.resolve_all("images.test", false).await?;
        ips.sort_unstable();
        assert_eq!(ips, [net::IpAddr::V4(first), net::IpAddr::V4(second)]);
    }
    assert_eq!(upstream.calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn resolve_all_keeps_hosts_aliases_and_family_policy() -> anyhow::Result<()> {
    use crate::app::dns::config::HostValue;

    let v4: net::IpAddr = "192.0.2.1".parse()?;
    let a: net::IpAddr = "2001:db8::1".parse()?;
    let b: net::IpAddr = "2001:db8::2".parse()?;
    let mut hosts = crate::common::trie::StringTrie::new();
    hosts.insert("media.test", Arc::new(HostValue::Ips(vec![a, v4, b, a])));
    hosts.insert(
        "alias.test",
        Arc::new(HostValue::Domain("media.test".into())),
    );
    let mut resolver = EnhancedResolver::with_main(vec![]);
    resolver.hosts = Some(Arc::new(hosts));
    resolver.set_ipv6(false);
    assert_eq!(resolver.resolve_all("alias.test", false).await?, [v4]);
    resolver.set_ipv6(true);
    let mut ips = resolver.resolve_all("alias.test", false).await?;
    ips.sort_unstable();
    assert_eq!(ips, [v4, a, b]);
    Ok(())
}

#[tokio::test]
async fn resolve_all_uses_the_answering_family_and_reports_total_failure()
-> anyhow::Result<()> {
    let upstream = FakeUpstream::answer(Ipv4Addr::LOCALHOST, 0);
    let resolver = EnhancedResolver::with_main(vec![upstream]);
    resolver.set_ipv6(true);
    // The A record in the AAAA response is filtered out.
    assert_eq!(
        resolver.resolve_all("v4.test", false).await?,
        [net::IpAddr::V4(Ipv4Addr::LOCALHOST)]
    );

    let failed =
        EnhancedResolver::with_main(vec![Arc::new(FakeUpstream::new(None, 0))]);
    failed.set_ipv6(true);
    assert!(failed.resolve_all("failed.test", false).await.is_err());
    Ok(())
}

/// Answers A queries only; AAAA hangs.
#[derive(Debug)]
struct SilentAaaa(Arc<FakeUpstream>);

#[async_trait::async_trait]
impl crate::dns::Client for SilentAaaa {
    fn id(&self) -> String {
        "silent-aaaa".into()
    }

    async fn exchange(&self, msg: &op::Message) -> Result<op::Message, DnsError> {
        if msg.queries[0].query_type() == rr::RecordType::AAAA {
            std::future::pending::<()>().await;
        }
        self.0.exchange(msg).await
    }
}

#[tokio::test]
async fn direct_dials_without_waiting_for_a_silent_family() -> anyhow::Result<()> {
    use crate::{
        proxy::{OutboundHandler, direct::Handler},
        session::{Session, SocksAddr},
    };

    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let upstream = FakeUpstream::answer(Ipv4Addr::LOCALHOST, 0);
    let resolver = Arc::new(EnhancedResolver::with_main(vec![Arc::new(
        SilentAaaa(upstream),
    )]));
    resolver.set_ipv6(true);
    let sess = Session {
        destination: SocksAddr::Domain(
            "images.test".into(),
            listener.local_addr()?.port(),
        ),
        ..Session::default()
    };
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        Handler::new("DIRECT").connect_stream(&sess, resolver.clone()),
    )
    .await??;
    // The winner drops the lookup that is still running.
    assert!(resolver.pending_lookups.is_empty());
    Ok(())
}

fn a_query(name: &str) -> op::Message {
    let mut m = op::Message::query();
    let mut q = op::Query::new();
    q.set_name(rr::Name::from_ascii(name).unwrap());
    q.set_query_type(rr::RecordType::A);
    m.add_query(q);
    m
}

#[tokio::test]
async fn truncated_replies_are_not_cached() -> anyhow::Result<()> {
    use std::sync::atomic::Ordering;

    for (truncated, calls) in [(true, 2), (false, 1)] {
        let reply = (op::ResponseCode::NoError, Some(Ipv4Addr::LOCALHOST));
        let upstream = Arc::new(FakeUpstream {
            truncated,
            ..FakeUpstream::new(Some(reply), 0)
        });
        let mut resolver = EnhancedResolver::new_default().await;
        resolver.main = vec![upstream.clone()];
        resolver.lru_cache =
            Some(std::sync::RwLock::new(super::ResponseCacheState::new(16)));
        for _ in 0..2 {
            let reply = resolver.exchange(&a_query("big.test.")).await?;
            assert_eq!(reply.metadata.truncation, truncated);
        }
        assert_eq!(upstream.calls.load(Ordering::SeqCst), calls);
    }
    Ok(())
}

#[tokio::test]
async fn a_failed_lookup_keeps_its_reason() -> anyhow::Result<()> {
    use op::ResponseCode::{NXDomain, ServFail};

    for (reply, code, reason) in [
        (Some(NXDomain), Some(NXDomain), FailureReason::DnsNoAnswer),
        (Some(ServFail), Some(ServFail), FailureReason::DnsNoAnswer),
        (None, None, FailureReason::Timeout),
    ] {
        let mut resolver = EnhancedResolver::new_default().await;
        resolver.main = vec![Arc::new(FakeUpstream::new(
            reply.map(|code| (code, None)),
            0,
        ))];
        let Err(err) = resolver.resolve_v4("example.test", false).await else {
            anyhow::bail!("{reply:?}: resolved");
        };
        let found = match &err {
            DnsError::NoRecord { code, .. } => Some(*code),
            _ => None,
        };
        assert_eq!(found, code, "{err}");
        assert_eq!(FailureReason::of(&std::io::Error::from(err)), reason);
    }
    Ok(())
}

#[tokio::test]
async fn batch_exchange_skips_server_failure_replies() {
    const GOOD: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    let msg = a_query("example.com.");
    let ips = |m: &op::Message| EnhancedResolver::ip_list_of_message(m);

    // a fast SERVFAIL / REFUSED must not beat a slower good answer
    for rcode in [op::ResponseCode::ServFail, op::ResponseCode::Refused] {
        let clients: Vec<ThreadSafeDNSClient> = vec![
            FakeUpstream::rcode(rcode, 0),
            FakeUpstream::answer(GOOD, 50),
        ];
        let r = EnhancedResolver::batch_exchange(&clients, &msg)
            .await
            .unwrap();
        assert_eq!(r.metadata.response_code, op::ResponseCode::NoError);
        assert_eq!(ips(&r), vec![net::IpAddr::V4(GOOD)]);
    }

    // NXDOMAIN is a real answer and still wins the race
    let clients: Vec<ThreadSafeDNSClient> = vec![
        FakeUpstream::rcode(op::ResponseCode::NXDomain, 0),
        FakeUpstream::answer(GOOD, 50),
    ];
    let r = EnhancedResolver::batch_exchange(&clients, &msg)
        .await
        .unwrap();
    assert_eq!(r.metadata.response_code, op::ResponseCode::NXDomain);

    // all upstreams failed: the failure reply is passed through
    let clients: Vec<ThreadSafeDNSClient> = vec![
        FakeUpstream::rcode(op::ResponseCode::Refused, 0),
        Arc::new(FakeUpstream::new(None, 10)),
    ];
    let r = EnhancedResolver::batch_exchange(&clients, &msg)
        .await
        .unwrap();
    assert_eq!(r.metadata.response_code, op::ResponseCode::Refused);

    let clients: Vec<ThreadSafeDNSClient> =
        vec![Arc::new(FakeUpstream::new(None, 0))];
    assert!(
        EnhancedResolver::batch_exchange(&clients, &msg)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn main_and_fallback_are_queried_concurrently() {
    use std::sync::atomic::Ordering;
    const MAIN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const FALLBACK: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);

    for polluted in [false, true] {
        let fallback = FakeUpstream::answer(FALLBACK, 0);
        let main = Arc::new(FakeUpstream {
            watch: Some(fallback.clone()),
            ..FakeUpstream::new(Some((op::ResponseCode::NoError, Some(MAIN))), 100)
        });

        let mut resolver = EnhancedResolver::new_default().await;
        resolver.main = vec![main.clone()];
        resolver.fallback = Some(vec![fallback.clone()]);
        if polluted {
            resolver.fallback_filter = FallbackFilter(vec![FallbackRule {
                matcher: FallbackMatcher::IpCidr("192.0.2.0/24".parse().unwrap()),
                fallback: true,
            }]);
        }

        let r = resolver
            .ip_exchange(&a_query("example.com."))
            .await
            .unwrap();
        let expected = if polluted { FALLBACK } else { MAIN };
        assert_eq!(
            EnhancedResolver::ip_list_of_message(&r),
            vec![net::IpAddr::V4(expected)]
        );
        assert_eq!(
            main.watched_calls.load(Ordering::SeqCst),
            1,
            "fallback must be queried before main answers"
        );
        assert_eq!(fallback.calls.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn domain_matching_is_case_insensitive() {
    let mut resolver = EnhancedResolver::new_default().await;
    resolver.hosts = Some(Arc::new(crate::app::dns::config::Config::parse_hosts(
        &std::collections::HashMap::from([(
            "MyHost.LAN".to_owned(),
            crate::config::utils::OneOrMany::One("192.168.1.2".to_owned()),
        )]),
    )));
    assert_eq!(
        resolver.resolve_v4("myhost.LAN", true).await.unwrap(),
        [Ipv4Addr::new(192, 168, 1, 2)]
    );

    let mut policy = crate::common::trie::StringTrie::new();
    policy.insert(
        "policy.example.com",
        Arc::new(vec![
            FakeUpstream::answer(Ipv4Addr::LOCALHOST, 0) as ThreadSafeDNSClient
        ]),
    );
    resolver.policy = vec![super::Policy::Domains(policy)];
    assert!(
        resolver
            .match_policy(&a_query("Policy.EXAMPLE.com."))
            .is_some()
    );
}

/// Other lookups of the same name must not change nameservers.
#[tokio::test]
async fn only_proxies_ask_the_proxy_nameserver() -> anyhow::Result<()> {
    const MAIN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const PROXY: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

    let proxy = FakeUpstream::answer(PROXY, 0);
    let mut resolver = EnhancedResolver::new_default().await;
    resolver.main = vec![FakeUpstream::answer(MAIN, 0)];
    resolver.proxy_resolver = Some(Arc::new(EnhancedResolver {
        ipv6: resolver.ipv6.clone(),
        ..EnhancedResolver::with_main(vec![proxy])
    }));
    let resolver: crate::app::dns::ThreadSafeDNSResolver = Arc::new(resolver);

    let servers = crate::app::dns::proxy_server_resolver(&resolver);
    assert_eq!(servers.resolve("a.test", false).await?, Some(PROXY.into()));
    assert_eq!(resolver.resolve("a.test", false).await?, Some(MAIN.into()));
    let reply = resolver.exchange(&a_query("a.test.")).await?;
    assert_eq!(EnhancedResolver::ip_list_of_message(&reply), [MAIN]);

    resolver.set_ipv6(true);
    assert!(servers.ipv6());
    Ok(())
}

#[tokio::test]
async fn rule_sets_select_nameservers_and_skip_fake_ip() {
    use crate::{
        app::remote_content_manager::providers::{
            Provider,
            rule_provider::{
                RuleProviderImpl, RuleProviderOptions, ThreadSafeRuleProvider,
            },
        },
        config::def::RuleSetBehavior,
    };
    use std::collections::HashMap;

    let mut resolver = EnhancedResolver::new_default().await;
    let upstream = |last| {
        vec![FakeUpstream::answer(Ipv4Addr::new(192, 0, 2, last), 0)
            as ThreadSafeDNSClient]
    };
    let mut domains = crate::common::trie::StringTrie::new();
    domains.insert("+.example.com", Arc::new(upstream(2)));
    resolver.policy = vec![
        super::Policy::RuleSets(vec!["set".to_owned()], upstream(1)),
        super::Policy::Domains(domains),
    ];
    let fake_dns = crate::app::dns::fakeip::FakeDns {
        ipv4: None,
        ipv6: None,
        skipped_hostnames: Default::default(),
        skipped_rule_sets: vec!["set".to_owned()],
        rule_sets: resolver.rule_sets.clone(),
    };
    let answer = async |resolver: &EnhancedResolver, host: &str| {
        let query = a_query(host);
        let clients = resolver.match_policy(&query)?;
        let reply = clients[0].exchange(&query).await.unwrap();
        EnhancedResolver::ip_list_of_message(&reply)
            .first()
            .copied()
    };
    let ip = |last| Some(net::IpAddr::from([192, 0, 2, last]));

    resolver.lru_cache =
        Some(std::sync::RwLock::new(super::ResponseCacheState::new(16)));
    let cached = async |resolver: &EnhancedResolver| {
        let reply = resolver.exchange(&a_query("a.example.com.")).await.unwrap();
        EnhancedResolver::ip_list_of_message(&reply)
            .first()
            .copied()
    };

    assert_eq!(cached(&resolver).await, ip(2));
    assert_eq!(answer(&resolver, "a.example.com.").await, ip(2));
    assert!(!fake_dns.should_skip("a.example.com"));

    let provider = RuleProviderImpl::new(RuleProviderOptions {
        inline_rules: Some(vec!["a.example.com".to_owned()]),
        ..RuleProviderOptions::for_test("set", RuleSetBehavior::Domain)
    });
    provider.initialize().await.unwrap();
    let providers = HashMap::from([(
        "set".to_owned(),
        Arc::new(provider) as ThreadSafeRuleProvider,
    )]);
    resolver.rule_sets.bind(&providers);

    // Answers from before the rules were known must not outlive them.
    resolver.rule_set_loaded("unrelated").await;
    assert_eq!(cached(&resolver).await, ip(2));
    resolver.rule_set_loaded("set").await;
    assert_eq!(cached(&resolver).await, ip(1));

    assert_eq!(answer(&resolver, "A.example.com.").await, ip(1));
    assert_eq!(answer(&resolver, "b.example.com.").await, ip(2));
    assert_eq!(answer(&resolver, "other.test.").await, None);
    assert!(fake_dns.should_skip("a.example.com"));
    assert!(!fake_dns.should_skip("b.example.com"));
}

#[tokio::test]
async fn fallback_filter_rules_pick_the_servers() -> anyhow::Result<()> {
    use crate::{
        app::remote_content_manager::providers::rule_provider::{
            RuleProviderImpl, RuleProviderOptions, ThreadSafeRuleProvider,
        },
        config::def::RuleSetBehavior,
    };
    use std::sync::atomic::Ordering;

    const MAIN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const FALLBACK: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);

    let rule = |matcher, fallback| FallbackRule { matcher, fallback };
    let mut resolver = EnhancedResolver::new_default().await;
    let domains = |x| FallbackMatcher::Domains(DomainFilter::new(vec![x]));
    resolver.fallback_filter = FallbackFilter(vec![
        rule(domains("main.test"), false),
        rule(domains("fallback.test"), true),
        rule(FallbackMatcher::IpRuleSet("trusted".into()), false),
        rule(FallbackMatcher::Any, true),
    ]);
    // (answer, calls to main, calls to fallback)
    let ask = async |resolver: &mut EnhancedResolver, host: &str, main| {
        let main = Arc::new(FakeUpstream::new(main, 0));
        let fallback = FakeUpstream::answer(FALLBACK, 50);
        resolver.main = vec![main.clone()];
        resolver.fallback = Some(vec![fallback.clone()]);
        let reply = resolver.ip_exchange(&a_query(host)).await?;
        anyhow::Ok((
            EnhancedResolver::ip_list_of_message(&reply)
                .first()
                .copied(),
            main.calls.load(Ordering::SeqCst),
            fallback.calls.load(Ordering::SeqCst),
        ))
    };
    let ok = Some((op::ResponseCode::NoError, Some(MAIN)));
    let empty = Some((op::ResponseCode::NoError, None));
    let ip = |x| Some(net::IpAddr::V4(x));

    // An explicit domain rule never reaches the other servers.
    let r = &mut resolver;
    assert_eq!(ask(r, "main.test.", ok).await?, (ip(MAIN), 1, 0));
    assert_eq!(ask(r, "main.test.", empty).await?, (None, 1, 0));
    assert_eq!(ask(r, "fallback.test.", ok).await?, (ip(FALLBACK), 0, 1));

    // The rule set has not been loaded yet.
    assert_eq!(ask(r, "a.test.", ok).await?, (ip(FALLBACK), 1, 1));

    let provider: ThreadSafeRuleProvider =
        Arc::new(RuleProviderImpl::new(RuleProviderOptions {
            inline_rules: Some(vec!["192.0.2.0/24".to_owned()]),
            ..RuleProviderOptions::for_test("trusted", RuleSetBehavior::Ipcidr)
        }));
    provider.initialize().await?;
    let providers =
        std::collections::HashMap::from([("trusted".to_owned(), provider)]);
    r.rule_sets.bind(&providers);
    assert_eq!(ask(r, "a.test.", ok).await?, (ip(MAIN), 1, 1));
    assert_eq!(ask(r, "a.test.", empty).await?, (ip(FALLBACK), 1, 1));

    assert!(r.fallback_filter.uses_rule_set("trusted"));
    assert!(!r.fallback_filter.uses_rule_set("other"));
    Ok(())
}

#[tokio::test]
async fn bootstrap_resolves_outbounds_when_nameservers_use_a_proxy()
-> anyhow::Result<()> {
    let temp_dir = tempfile::tempdir()?;
    let cache_path = temp_dir.path().join("cache.db");
    let outbounds = Default::default();
    let build = |main_proxy: Option<&str>, net: DNSNetMode| {
        let (mut config, _) = make_proxy_nameserver_config();
        config.proxy_server_nameserver = None;
        config.nameserver_policy = vec![crate::app::dns::config::NameServerPolicy {
            matcher: crate::app::dns::config::PolicyMatcher::Domains(vec![
                "corp.example".to_owned(),
            ]),
            nameservers: config.default_nameserver.clone(),
        }];
        config.default_nameserver[0].proxy = Some("auto".to_owned());
        config.nameserver[0].proxy = main_proxy.map(str::to_owned);
        config.nameserver[0].net = net;
        EnhancedResolver::new(
            config,
            crate::app::profile::ThreadSafeCacheFile::new(
                &cache_path.to_string_lossy(),
                false,
            ),
            None,
            &outbounds,
            None,
            None,
            None,
        )
    };

    use crate::dns::ClashResolver;
    let direct = build(None, DNSNetMode::Udp).await;
    assert!(direct.provider_resolver().is_none());
    // DHCP clients ignore `#proxy`.
    let dhcp = build(Some("auto"), DNSNetMode::Dhcp).await;
    assert!(dhcp.provider_resolver().is_none());

    let proxied = build(Some("auto"), DNSNetMode::Udp).await;
    assert!(proxied.provider_resolver().is_some());
    assert!(proxied.proxy_resolver.is_none());
    let bootstrap = proxied
        .provider_resolver
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("no resolver for outbounds"))?;
    let clients = format!("{:?}", bootstrap.main);
    assert!(clients.contains("114.114.114.114"), "{clients}");
    assert!(clients.contains(r#"proxy: "DIRECT""#), "{clients}");
    assert_eq!(bootstrap.policy.len(), 1);
    Ok(())
}

#[tokio::test]
async fn providers_keep_the_main_resolver_without_proxied_nameservers()
-> anyhow::Result<()> {
    use crate::dns::ClashResolver;
    let temp_dir = tempfile::tempdir()?;
    let (config, _) = make_proxy_nameserver_config();
    let resolver = EnhancedResolver::new(
        config,
        crate::app::profile::ThreadSafeCacheFile::new(
            &temp_dir.path().join("cache.db").to_string_lossy(),
            false,
        ),
        None,
        &Default::default(),
        None,
        None,
        None,
    )
    .await;
    assert!(resolver.proxy_server_resolver().is_some());
    assert!(resolver.provider_resolver().is_none());
    Ok(())
}

#[tokio::test]
async fn diagnostics_dns_counts_cache_hits_and_fallback() -> anyhow::Result<()> {
    use crate::app::events::EventPublisher;
    use std::sync::atomic::Ordering;

    let main = FakeUpstream::answer(Ipv4Addr::new(192, 0, 2, 1), 0);
    let fallback_ip = Ipv4Addr::new(198, 51, 100, 1);
    let fallback = FakeUpstream::answer(fallback_ip, 0);
    let mut resolver = EnhancedResolver::with_main(vec![main.clone()]);
    resolver.lru_cache =
        Some(std::sync::RwLock::new(super::ResponseCacheState::new(16)));
    resolver.fallback = Some(vec![fallback.clone()]);
    resolver.fallback_filter = FallbackFilter(vec![FallbackRule {
        matcher: FallbackMatcher::Domains(DomainFilter::new(vec!["fallback.test"])),
        fallback: true,
    }]);
    let events = EventPublisher::default();
    resolver.events = Some(events.clone());

    let stats = || {
        resolver
            .statistics()
            .ok_or_else(|| anyhow::anyhow!("missing DNS statistics"))
    };
    assert_eq!(stats()?.cache_hit_rate(), 0.0);
    assert_eq!(stats()?.upstream_duration_ms_average(), None);
    let query = a_query("fallback.test.");
    for _ in 0..2 {
        let reply = resolver.exchange(&query).await?;
        assert_eq!(
            EnhancedResolver::ip_list_of_message(&reply),
            [net::IpAddr::V4(fallback_ip)]
        );
    }

    let stats = stats()?;
    assert_eq!(stats.queries, 2);
    assert_eq!(stats.cache_hits, 1);
    assert_eq!(stats.cache_hit_rate(), 0.5);
    assert_eq!(stats.upstream_queries, 1);
    assert!(stats.upstream_duration_ms_average().is_some());
    assert_eq!(stats.fallback_queries, 1);
    assert_eq!(stats.failures, 0);
    assert_eq!(main.calls.load(Ordering::SeqCst), 0);
    assert_eq!(fallback.calls.load(Ordering::SeqCst), 1);
    let (history, _) = events.reader().replay_after(0);
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].event_type, "dns.fallback_used");
    assert_eq!(history[0].data["reason"], "fallback_filter");
    Ok(())
}

#[tokio::test]
async fn diagnostics_dns_counts_both_failure_paths() -> anyhow::Result<()> {
    use crate::app::events::EventPublisher;

    let mut resolver = EnhancedResolver::with_main(vec![FakeUpstream::rcode(
        op::ResponseCode::ServFail,
        0,
    )]);
    let events = EventPublisher::default();
    resolver.events = Some(events.clone());
    let query = a_query("failed.test.");
    let reply = resolver.exchange(&query).await?;
    assert_eq!(reply.metadata.response_code, op::ResponseCode::ServFail);

    resolver.main = vec![Arc::new(FakeUpstream::new(None, 0))];
    assert!(resolver.exchange(&query).await.is_err());

    let stats = resolver
        .statistics()
        .ok_or_else(|| anyhow::anyhow!("missing DNS statistics"))?;
    assert_eq!(stats.queries, 2);
    assert_eq!(stats.upstream_queries, 2);
    assert_eq!(stats.failures, 2);
    assert_eq!(stats.cache_hits, 0);
    let (history, _) = events.reader().replay_after(0);
    assert_eq!(history.len(), 1, "repeated failures share a rate limit");
    assert_eq!(history[0].event_type, "dns.query_failed");
    assert_eq!(history[0].data["reason"], "server_failure");
    Ok(())
}

#[derive(Debug)]
struct TimedOutUpstream;

#[async_trait::async_trait]
impl crate::dns::Client for TimedOutUpstream {
    fn id(&self) -> String {
        "timed-out".into()
    }

    async fn exchange(&self, _: &op::Message) -> Result<op::Message, DnsError> {
        Err(hickory_net::NetError::Timeout.into())
    }
}

#[tokio::test]
async fn diagnostics_dns_breaks_down_types_codes_and_upstreams() -> anyhow::Result<()>
{
    let stats = |resolver: &EnhancedResolver| {
        resolver
            .statistics()
            .ok_or_else(|| anyhow::anyhow!("missing DNS statistics"))
    };

    // One nameserver times out, the other answers: the attempt failed, the
    // resolution did not.
    let resolver = EnhancedResolver::with_main(vec![
        Arc::new(TimedOutUpstream),
        FakeUpstream::answer(Ipv4Addr::new(192, 0, 2, 1), 20),
    ]);
    resolver.exchange(&a_query("ok.test.")).await?;
    let s = stats(&resolver)?;
    assert_eq!((s.queries_by_type.a, s.failures), (1, 0));
    assert_eq!((s.upstream_attempt_failures, s.timeouts), (1, 0));
    assert!(s.upstream_duration_ms_p50.is_some());
    assert!(s.upstream_duration_ms_p95.is_some());
    let upstream = |name: &str| {
        s.upstreams
            .iter()
            .find(|u| u.name == name)
            .map(|u| (u.successes, u.failures, u.timeouts, u.success_rate))
    };
    assert_eq!(upstream("timed-out"), Some((0, 1, 1, Some(0.0))));
    assert_eq!(upstream("fake"), Some((1, 0, 0, Some(1.0))));

    // Every nameserver timed out: a failed, timed-out resolution.
    let resolver = EnhancedResolver::with_main(vec![Arc::new(TimedOutUpstream)]);
    assert!(resolver.exchange(&a_query("slow.test.")).await.is_err());
    let s = stats(&resolver)?;
    assert_eq!(
        (s.failures, s.timeouts, s.upstream_attempt_failures),
        (1, 1, 1)
    );

    // NXDOMAIN is an answer, SERVFAIL a failure.
    let resolver = EnhancedResolver::with_main(vec![FakeUpstream::rcode(
        op::ResponseCode::NXDomain,
        0,
    )]);
    resolver
        .exchange(&query("missing.test.", rr::RecordType::AAAA))
        .await?;
    let s = stats(&resolver)?;
    assert_eq!((s.queries_by_type.aaaa, s.nxdomain, s.failures), (1, 1, 0));

    let resolver = EnhancedResolver::with_main(vec![FakeUpstream::rcode(
        op::ResponseCode::ServFail,
        0,
    )]);
    resolver
        .exchange(&query("broken.test.", rr::RecordType::MX))
        .await?;
    let s = stats(&resolver)?;
    assert_eq!((s.queries_by_type.other, s.servfail, s.failures), (1, 1, 1));
    assert_eq!(s.upstream_attempt_failures, 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn diagnostics_dns_counts_a_nameserver_cut_off_by_the_deadline()
-> anyhow::Result<()> {
    let resolver = EnhancedResolver::with_main(vec![FakeUpstream::answer(
        Ipv4Addr::new(192, 0, 2, 1),
        60_000,
    )]);
    assert!(resolver.exchange(&a_query("hung.test.")).await.is_err());
    let s = resolver
        .statistics()
        .ok_or_else(|| anyhow::anyhow!("missing DNS statistics"))?;
    assert_eq!((s.failures, s.timeouts), (1, 1));
    let upstream = s
        .upstreams
        .first()
        .map(|u| (u.successes, u.failures, u.timeouts));
    assert_eq!(upstream, Some((0, 1, 1)));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_failure_reply_is_kept_when_another_nameserver_times_out()
-> anyhow::Result<()> {
    let resolver = EnhancedResolver::with_main(vec![
        FakeUpstream::rcode(op::ResponseCode::ServFail, 0),
        FakeUpstream::answer(Ipv4Addr::new(192, 0, 2, 1), 60_000),
    ]);
    let reply = resolver.exchange(&a_query("broken.test.")).await?;
    assert_eq!(reply.metadata.response_code, op::ResponseCode::ServFail);
    let s = resolver
        .statistics()
        .ok_or_else(|| anyhow::anyhow!("missing DNS statistics"))?;
    assert_eq!((s.failures, s.servfail, s.timeouts), (1, 1, 0));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn diagnostics_dns_ignores_a_nameserver_dropped_for_a_late_winner()
-> anyhow::Result<()> {
    let ip = Ipv4Addr::new(192, 0, 2, 1);
    let resolver = EnhancedResolver::with_main(vec![
        FakeUpstream::answer(ip, 60_000),
        FakeUpstream::answer(ip, 9_950),
    ]);
    resolver.exchange(&a_query("late.test.")).await?;
    let s = resolver
        .statistics()
        .ok_or_else(|| anyhow::anyhow!("missing DNS statistics"))?;
    // Both share the id "fake", and so a row.
    let rows: Vec<_> = s
        .upstreams
        .iter()
        .map(|u| (u.successes, u.failures, u.timeouts))
        .collect();
    assert_eq!(rows, [(1, 0, 0)]);
    Ok(())
}

#[tokio::test]
async fn diagnostics_dns_counts_shared_policy_nameservers_per_resolver()
-> anyhow::Result<()> {
    let shared = FakeUpstream::answer(Ipv4Addr::new(192, 0, 2, 1), 0);
    let mut domains = crate::common::trie::StringTrie::new();
    domains.insert("corp.test", Arc::new(vec![shared.clone() as _]));
    let main = EnhancedResolver::with_main(vec![shared.clone()]);
    let mut provider = EnhancedResolver::with_main(vec![]);
    provider.policy = vec![super::Policy::Domains(domains)];

    provider.exchange(&a_query("corp.test.")).await?;
    assert_eq!(shared.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    let s = main
        .statistics()
        .ok_or_else(|| anyhow::anyhow!("missing DNS statistics"))?;
    assert_eq!(s.queries, 0);
    assert_eq!(s.upstreams.first().map(|u| u.successes), Some(0));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn nameserver_connect_timeouts_stay_typed() -> anyhow::Result<()> {
    for net in [DNSNetMode::Tcp, DNSNetMode::DoT, DNSNetMode::DoH] {
        let mut proxy = crate::proxy::mocks::MockDummyOutboundHandler::new();
        proxy
            .expect_connect_stream()
            .returning(|_, _| Err(std::io::ErrorKind::TimedOut.into()));
        let outbounds =
            Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::from([
                ("mock".to_owned(), Arc::new(proxy) as _),
            ])));
        let client = DnsClient::new_client(Opts {
            father: None,
            host: url::Host::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
            port: 53,
            net: net.clone(),
            path: None,
            iface: None,
            default_iface: None,
            proxy: "mock".to_owned(),
            outbounds: Arc::downgrade(&outbounds),
            ecs: None,
            fw_mark: None,
            rule_dispatch: None,
        })
        .await?;
        let Err(err) = client.exchange(&a_query("example.test.")).await else {
            anyhow::bail!("{net}: connected");
        };
        assert_eq!(
            FailureReason::of(&err),
            FailureReason::Timeout,
            "{net}: {err:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn diagnostics_dns_keeps_different_nameservers_apart() -> anyhow::Result<()> {
    use crate::app::dns::config::{NameServerPolicy, PolicyMatcher};

    let (mut config, _) = make_proxy_nameserver_config();
    let doh = |path: &str, proxy: Option<&str>| NameServer {
        net: DNSNetMode::DoH,
        host: url::Host::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
        port: 443,
        path: Some(path.to_owned()),
        interface: None,
        proxy: proxy.map(str::to_owned),
    };
    let first = doh("/first-secret", None);
    config.nameserver = vec![
        first.clone(),
        doh("/second-secret", None),
        doh("/first-secret", Some("auto")),
    ];
    // The same nameserver again: no row of its own.
    config.nameserver_policy = vec![NameServerPolicy {
        matcher: PolicyMatcher::Domains(vec!["corp.test".to_owned()]),
        nameservers: vec![first],
    }];
    let dir = tempfile::tempdir()?;
    let resolver = EnhancedResolver::new(
        config,
        ThreadSafeCacheFile::new(
            &dir.path().join("cache.db").to_string_lossy(),
            false,
        ),
        None,
        &Default::default(),
        None,
        None,
        None,
    )
    .await;
    let s = resolver
        .statistics()
        .ok_or_else(|| anyhow::anyhow!("missing DNS statistics"))?;
    let rows: Vec<_> = s
        .upstreams
        .iter()
        .map(|u| (u.name.as_str(), u.proxy.as_deref()))
        .collect();
    assert_eq!(
        rows,
        [
            ("DoH#192.0.2.1:443", None),
            ("DoH#192.0.2.1:443 (2)", None),
            ("DoH#192.0.2.1:443 (3)", Some("auto")),
        ]
    );
    let json = serde_json::to_string(&s)?;
    assert!(!json.contains("secret"), "{json}");
    Ok(())
}

#[tokio::test]
async fn proxied_nameservers_find_the_proxy_with_the_proxy_nameserver()
-> anyhow::Result<()> {
    let names = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let names_port = names.local_addr()?.port();
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let answer = async {
        let mut buf = [0; 512];
        loop {
            let (len, from) = names.recv_from(&mut buf).await?;
            let query = op::Message::from_vec(&buf[..len])?;
            let mut reply =
                crate::app::dns::helper::build_dns_response_message(&query, true);
            for query in &query.queries {
                reply.add_answer(rr::Record::from_rdata(
                    query.name().clone(),
                    60,
                    rr::RData::A(rr::rdata::A(Ipv4Addr::LOCALHOST)),
                ));
            }
            names.send_to(&reply.to_vec()?, from).await?;
        }
    };

    let outbound: crate::proxy::AnyOutboundHandler =
        Arc::new(crate::proxy::socks::outbound::Handler::new(
            crate::proxy::socks::outbound::HandlerOptions {
                name: "p".into(),
                server: "proxy.invalid".into(),
                port: proxy.local_addr()?.port(),
                ..Default::default()
            },
        ));
    let nameserver = |net, host: [u8; 4], port, proxy: Option<&str>| NameServer {
        net,
        host: url::Host::Ipv4(host.into()),
        port,
        path: None,
        interface: None,
        proxy: proxy.map(str::to_owned),
    };
    let udp = |port| nameserver(DNSNetMode::Udp, [127, 0, 0, 1], port, None);
    let outbounds = Arc::new(tokio::sync::RwLock::new(
        [("p".to_owned(), outbound)].into(),
    ));
    let resolver = EnhancedResolver::new(
        Config {
            default_nameserver: vec![udp(9)],
            proxy_server_nameserver: Some(vec![udp(names_port)]),
            nameserver: vec![nameserver(
                DNSNetMode::Tcp,
                [192, 0, 2, 53],
                53,
                Some("p"),
            )],
            ..Default::default()
        },
        ThreadSafeCacheFile::new("", false),
        None,
        &outbounds,
        None,
        None,
        None,
    )
    .await;

    tokio::select! {
        result = answer => return result,
        result = resolver.resolve("example.com", false) => {
            anyhow::bail!("ended before the proxy was dialed: {result:?}")
        }
        accepted = proxy.accept() => accepted?,
    };
    Ok(())
}
