use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    str::FromStr,
    sync::Arc,
};

use axum::{
    Extension, Router,
    extract::{Path, Query, State},
    http::{Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use std::sync::RwLock;

use crate::{
    RuntimeComponents,
    app::{
        api::{
            AppState,
            handlers::{proxy::test_delay, utils::DelayRequest},
        },
        outbound::manager::ThreadSafeOutboundManager,
        remote_content_manager::providers::proxy_provider::ArcProxyProvider,
        router::ArcRouter,
    },
    proxy::AnyOutboundHandler,
    session::{Network, Session, SocksAddr, Type},
};
#[derive(Clone)]
struct ProviderState {
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
}

impl ProviderState {
    fn outbound_manager(&self) -> ThreadSafeOutboundManager {
        self.components.read().unwrap().outbound_manager.clone()
    }
}

pub fn routes(
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
) -> Router<Arc<AppState>> {
    let state = ProviderState { components };
    Router::new()
        .route("/", get(get_providers))
        .nest(
            "/{provider_name}",
            Router::new()
                .route("/", get(get_provider).put(update_provider))
                .route("/healthcheck", get(provider_healthcheck))
                .nest(
                    "/{proxy_name}",
                    Router::new()
                        .route("/", get(get_proxy))
                        .route("/healthcheck", get(get_proxy_delay))
                        .layer(middleware::from_fn_with_state(
                            state.clone(),
                            find_proxy_provider_proxy_by_name,
                        ))
                        .with_state(state.clone()),
                )
                .layer(middleware::from_fn_with_state(
                    state.clone(),
                    find_proxy_provider_by_name,
                ))
                .with_state(state.clone()),
        )
        .with_state(state)
}

#[derive(Serialize)]
struct ProvidersBody<'a, V, P> {
    providers: HashMap<&'a str, ProviderBody<'a, V, P>>,
}

struct ProviderBody<'a, V, P> {
    meta: &'a HashMap<String, V>,
    proxies: Vec<&'a P>,
}

impl<V, P> Serialize for ProviderBody<'_, V, P>
where
    V: Serialize,
    P: Serialize,
{
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;

        let len = self.meta.len() + usize::from(!self.meta.contains_key("proxies"));
        let mut map = serializer.serialize_map(Some(len))?;
        for (k, v) in self.meta {
            if k != "proxies" {
                map.serialize_entry(k, v)?;
            }
        }
        map.serialize_entry("proxies", &self.proxies)?;
        map.end()
    }
}

struct UniqueHandlers {
    handlers: Vec<AnyOutboundHandler>,
    by_ptr: HashMap<usize, usize>,
}

impl UniqueHandlers {
    fn new() -> Self {
        Self {
            handlers: Vec::new(),
            by_ptr: HashMap::new(),
        }
    }

    fn intern(&mut self, proxy: AnyOutboundHandler) -> usize {
        let key = Arc::as_ptr(&proxy) as *const () as usize;
        *self.by_ptr.entry(key).or_insert_with(|| {
            let next = self.handlers.len();
            self.handlers.push(proxy);
            next
        })
    }
}

async fn get_providers(State(state): State<ProviderState>) -> impl IntoResponse {
    let outbound_manager = state.outbound_manager();
    let mut provider_rows = Vec::new();
    let mut unique = UniqueHandlers::new();

    for (name, p) in outbound_manager.get_proxy_providers() {
        let proxies = p.proxies().await;
        let indices: Vec<usize> = proxies
            .into_iter()
            .map(|proxy| unique.intern(proxy))
            .collect();
        let meta = p.as_map().await;
        provider_rows.push((name, meta, indices));
    }

    // Resolve each shared outbound handler once instead of once per provider.
    // `unique.handlers` stays alive across interning and lookups so pointer
    // keys cannot be reused.
    let unique_proxies = futures::future::join_all(
        unique
            .handlers
            .iter()
            .map(|x| outbound_manager.get_proxy(x)),
    )
    .await;
    drop(unique);

    let providers = provider_rows
        .iter()
        .map(|(name, meta, indices)| {
            let proxies = indices.iter().map(|&idx| &unique_proxies[idx]).collect();
            (name.as_str(), ProviderBody { meta, proxies })
        })
        .collect();

    axum::response::Json(ProvidersBody { providers }).into_response()
}

#[derive(Deserialize)]
struct ProviderNamePath {
    provider_name: String,
}
async fn find_proxy_provider_by_name(
    State(state): State<ProviderState>,
    Path(ProviderNamePath { provider_name }): Path<ProviderNamePath>,
    mut req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let outbound_manager = state.outbound_manager();
    match outbound_manager.get_proxy_provider(&provider_name) {
        Some(provider) => {
            req.extensions_mut().insert(provider);
            next.run(req).await
        }
        _ => (
            StatusCode::NOT_FOUND,
            format!("proxy provider {provider_name} not found"),
        )
            .into_response(),
    }
}

async fn get_provider(
    Extension(provider): Extension<ArcProxyProvider>,
) -> impl IntoResponse {
    axum::response::Json(provider.as_map().await)
}

async fn update_provider(
    Extension(provider): Extension<ArcProxyProvider>,
) -> impl IntoResponse {
    match provider.update().await {
        Ok(_) => (
            StatusCode::ACCEPTED,
            axum::response::Json(json!({"message": "provider update started"})),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!(
                "update proxy provider {} failed with error {}",
                provider.name(),
                err
            ),
        )
            .into_response(),
    }
}

async fn provider_healthcheck(
    Extension(provider): Extension<ArcProxyProvider>,
) -> impl IntoResponse {
    provider.healthcheck().await;

    (
        StatusCode::ACCEPTED,
        axum::response::Json(json!({"message": "provider healthcheck started"})),
    )
}

#[derive(Deserialize)]
struct ProviderProxyPath {
    proxy_name: String,
}
async fn find_proxy_provider_proxy_by_name(
    Extension(provider): Extension<ArcProxyProvider>,
    Path(ProviderProxyPath { proxy_name }): Path<ProviderProxyPath>,
    mut req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let proxies = provider.proxies().await;
    let proxy = proxies.iter().find(|x| x.name() == proxy_name);

    if let Some(proxy) = proxy {
        req.extensions_mut().insert(proxy.clone());
        next.run(req).await
    } else {
        (
            StatusCode::NOT_FOUND,
            format!(
                "proxy {} not found in provider {}",
                proxy_name,
                provider.name()
            ),
        )
            .into_response()
    }
}

async fn get_proxy(
    Extension(proxy): Extension<AnyOutboundHandler>,
    State(state): State<ProviderState>,
) -> impl IntoResponse {
    let outbound_manager = state.outbound_manager();
    axum::response::Json(outbound_manager.get_proxy(&proxy).await)
}

async fn get_proxy_delay(
    State(state): State<ProviderState>,
    Extension(proxy): Extension<AnyOutboundHandler>,
    Query(q): Query<DelayRequest>,
) -> impl IntoResponse {
    test_delay(&state.outbound_manager(), proxy, &q).await
}

// ── Rule provider routes ────────────────────────────────────────────────────

#[derive(Clone)]
struct RuleProviderState {
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
}

impl RuleProviderState {
    fn router(&self) -> ArcRouter {
        self.components.read().unwrap().router.clone()
    }
}

pub fn rule_routes(
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
) -> Router<Arc<AppState>> {
    let state = RuleProviderState { components };
    Router::new()
        .route("/", get(get_rule_providers))
        .route(
            "/{provider_name}",
            get(get_rule_provider).put(update_rule_provider),
        )
        .route("/{provider_name}/rules", get(get_rule_provider_rules))
        .route("/{provider_name}/match", get(match_rule_provider))
        .with_state(state)
}

async fn get_rule_providers(
    State(state): State<RuleProviderState>,
) -> impl IntoResponse {
    let mut providers = HashMap::new();
    for (name, p) in state.router().get_rule_providers() {
        providers.insert(name.clone(), p.as_map().await);
    }
    let mut res = HashMap::new();
    res.insert("providers", providers);
    axum::response::Json(res)
}

#[derive(Deserialize)]
struct RuleProviderNamePath {
    provider_name: String,
}

async fn get_rule_provider(
    State(state): State<RuleProviderState>,
    Path(RuleProviderNamePath { provider_name }): Path<RuleProviderNamePath>,
) -> impl IntoResponse {
    match state.router().get_rule_providers().get(&provider_name) {
        Some(p) => axum::response::Json(p.as_map().await).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            format!("rule provider {provider_name} not found"),
        )
            .into_response(),
    }
}

async fn update_rule_provider(
    State(state): State<RuleProviderState>,
    Path(RuleProviderNamePath { provider_name }): Path<RuleProviderNamePath>,
) -> impl IntoResponse {
    match state.router().get_rule_providers().get(&provider_name) {
        Some(p) => match p.update().await {
            Ok(_) => (
                StatusCode::ACCEPTED,
                axum::response::Json(
                    json!({"message": "rule provider update started"}),
                ),
            )
                .into_response(),
            Err(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("update rule provider {provider_name} failed: {err}"),
            )
                .into_response(),
        },
        None => (
            StatusCode::NOT_FOUND,
            format!("rule provider {provider_name} not found"),
        )
            .into_response(),
    }
}

async fn get_rule_provider_rules(
    State(state): State<RuleProviderState>,
    Path(RuleProviderNamePath { provider_name }): Path<RuleProviderNamePath>,
) -> impl IntoResponse {
    match state.router().get_rule_providers().get(&provider_name) {
        Some(p) => {
            let rules = p.list_rules(500).await;
            let mut res = HashMap::new();
            res.insert("rules", rules);
            axum::response::Json(res).into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            format!("rule provider {provider_name} not found"),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct MatchQuery {
    target: String,
}

#[derive(Serialize)]
struct MatchResponse {
    #[serde(rename = "match")]
    matched: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule: Option<String>,
}

async fn match_rule_provider(
    State(state): State<RuleProviderState>,
    Path(RuleProviderNamePath { provider_name }): Path<RuleProviderNamePath>,
    Query(q): Query<MatchQuery>,
) -> impl IntoResponse {
    let router = state.router();
    let Some(p) = router.get_rule_providers().get(&provider_name) else {
        return (
            StatusCode::NOT_FOUND,
            format!("rule provider {provider_name} not found"),
        )
            .into_response();
    };

    let destination = match SocksAddr::from_str(&q.target) {
        Ok(addr) => addr,
        Err(_) => {
            return (StatusCode::BAD_REQUEST, "invalid target").into_response();
        }
    };

    let mut sess = Session {
        network: Network::Tcp,
        typ: Type::Http,
        source: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        destination,
        ..Default::default()
    };
    router.populate_geo(&mut sess);

    let rule = p.find_rule(&sess);
    axum::response::Json(MatchResponse {
        matched: rule.is_some(),
        rule,
    })
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::direct;
    use http_body_util::BodyExt;

    #[test]
    fn unique_handlers_deduplicates_by_pointer_not_name() {
        let shared: AnyOutboundHandler = Arc::new(direct::Handler::new("same"));
        let distinct_same_name: AnyOutboundHandler =
            Arc::new(direct::Handler::new("same"));

        let mut unique = UniqueHandlers::new();
        let first = unique.intern(shared.clone());
        let second = unique.intern(shared);
        let third = unique.intern(distinct_same_name);

        assert_eq!(first, second);
        assert_ne!(first, third);
        assert_eq!(unique.handlers.len(), 2);
    }

    #[test]
    fn provider_body_replaces_existing_proxies_key_without_duplication()
    -> anyhow::Result<()> {
        let mut meta = HashMap::new();
        meta.insert("name".to_owned(), "GroupA");
        meta.insert("proxies".to_owned(), "stale");
        let proxy = json!({"name": "DIRECT"});

        let raw = serde_json::to_string(&ProviderBody {
            meta: &meta,
            proxies: vec![&proxy],
        })?;
        assert_eq!(raw.matches("\"proxies\":").count(), 1);
        let parsed: serde_json::Value = serde_json::from_str(&raw)?;
        assert_eq!(parsed["name"], "GroupA");
        assert_eq!(parsed["proxies"], json!([{"name": "DIRECT"}]));

        let empty = serde_json::to_value(ProviderBody::<&str, serde_json::Value> {
            meta: &HashMap::new(),
            proxies: Vec::new(),
        })?;
        assert_eq!(empty, json!({"proxies": []}));
        Ok(())
    }

    #[tokio::test]
    async fn get_providers_serializes_shared_proxies_across_groups()
    -> anyhow::Result<()> {
        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir()?;
        let cfg = crate::Config::Str(
            r#"
proxies:
  - name: SharedSocks
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: GroupA
    type: select
    proxies:
      - SharedSocks
      - DIRECT
  - name: GroupB
    type: select
    proxies:
      - SharedSocks
      - DIRECT
"#
            .into(),
        )
        .try_parse()?;

        let components = Arc::new(
            crate::create_components(cwd.path().into(), "cache.db", cfg, None)
                .await?,
        );
        let state = ProviderState {
            components: Arc::new(RwLock::new(components)),
        };

        let response = get_providers(State(state)).await.into_response();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(axum::http::header::CONTENT_TYPE),
            Some(&axum::http::HeaderValue::from_static("application/json"))
        );
        let body = response.into_body().collect().await?.to_bytes();
        let parsed: serde_json::Value = serde_json::from_slice(&body)?;

        let providers = parsed["providers"]
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("missing providers object"))?;
        let group_a = providers
            .get("GroupA")
            .ok_or_else(|| anyhow::anyhow!("missing GroupA provider"))?;
        let group_b = providers
            .get("GroupB")
            .ok_or_else(|| anyhow::anyhow!("missing GroupB provider"))?;

        assert_eq!(group_a["name"], "GroupA");
        assert_eq!(group_a["type"], "Proxy");
        assert_eq!(group_a["vehicleType"], "Compatible");
        assert_eq!(group_a["proxies"], group_b["proxies"]);

        let entries = group_a["proxies"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("missing proxies array"))?;
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["name"], "SharedSocks");
        assert_eq!(entries[0]["type"], "Socks5");
        assert_eq!(entries[1]["name"], "DIRECT");
        Ok(())
    }
}
