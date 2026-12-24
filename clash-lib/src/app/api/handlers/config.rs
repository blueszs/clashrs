use std::{
    path::Path,
    sync::{Arc, RwLock},
};

use axum::{
    Json, Router,
    extract::{Query, State},
    response::{IntoResponse, Response},
    routing::get,
};

use http::StatusCode;
use serde::{Deserialize, Serialize};

use super::{ApiError, Message};
use crate::{
    ConfigCommand, GlobalState, RuntimeComponents,
    app::{
        api::AppState,
        inbound::manager::{InboundEndpoint, Ports},
        logging,
    },
    config::{def, internal::config::BindAddress, safe_paths::SafePaths},
    runner::Runner,
};

#[derive(Serialize)]
struct DnsListenInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    udp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    doh: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dot: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    doh3: Option<String>,
}

#[derive(Clone)]
struct ConfigState {
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
    global_state: Arc<GlobalState>,
}

pub fn routes(
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
    global_state: Arc<GlobalState>,
) -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/",
            get(get_configs).put(update_configs).patch(patch_configs),
        )
        .with_state(ConfigState {
            components,
            global_state,
        })
}

pub fn geo_routes(global_state: Arc<GlobalState>) -> Router<Arc<AppState>> {
    Router::new()
        .route("/configs/geo", axum::routing::post(update_geo))
        .route("/upgrade/geo", axum::routing::post(update_geo))
        .with_state(global_state)
}

#[derive(Serialize)]
struct UpdateGeoResponse {
    updated: bool,
}

async fn update_geo(
    State(global): State<Arc<GlobalState>>,
) -> Result<Response, ApiError> {
    let (done, wait) = tokio::sync::oneshot::channel();
    let result = if global
        .reload_tx
        .send(ConfigCommand::UpdateGeo(done))
        .await
        .is_ok()
    {
        wait.await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("GeoData update interrupted")))
    } else {
        Err(anyhow::anyhow!("could not signal GeoData update"))
    };
    match result {
        Ok(true) => Ok(StatusCode::NO_CONTENT.into_response()),
        // Still a success for clients that only check the status code.
        Ok(false) => Ok(Json(UpdateGeoResponse { updated: false }).into_response()),
        Err(e) => Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("{e:#}"),
        )),
    }
}

async fn get_configs(State(state): State<ConfigState>) -> impl IntoResponse {
    let components = state.components.read().unwrap().clone();
    let run_mode = components.dispatcher.get_mode();
    let inbound_manager = components.inbound_manager.clone();

    let ports = inbound_manager.get_ports().await;
    let allow_lan = inbound_manager.get_allow_lan();
    let listeners = inbound_manager.get_listeners().await;
    let bind_address = inbound_manager.get_bind_address().await.0.to_string();

    let lan_ips = if allow_lan {
        use network_interface::{NetworkInterface, NetworkInterfaceConfig};
        Some({
            let mut ips = NetworkInterface::show()
                .unwrap_or_default()
                .into_iter()
                .flat_map(|iface| {
                    iface.addr.into_iter().filter_map(|addr| match addr {
                        network_interface::Addr::V4(v4)
                            if !v4.ip.is_loopback() && !v4.ip.is_link_local() =>
                        {
                            Some(v4.ip.to_string())
                        }
                        _ => None,
                    })
                })
                .collect::<Vec<_>>();
            ips.sort();
            ips.dedup();
            ips
        })
    } else {
        None
    };

    let dns_listen = if components.dns_enabled {
        let addr = &components.dns_listen;
        Some(DnsListenInfo {
            udp: addr.udp.map(|a| a.to_string()),
            tcp: addr.tcp.map(|a| a.to_string()),
            doh: addr.doh.as_ref().map(|c| c.addr.to_string()),
            dot: addr.dot.as_ref().map(|c| c.addr.to_string()),
            doh3: addr.doh3.as_ref().map(|c| c.addr.to_string()),
        })
    } else {
        None
    };

    axum::response::Json(GetConfigResponse {
        port: ports.port,
        socks_port: ports.socks_port,
        redir_port: ports.redir_port,
        tproxy_port: ports.tproxy_port,
        mixed_port: ports.mixed_port,
        bind_address: Some(bind_address),
        mode: Some(run_mode),
        log_level: Some(logging::effective_log_level()),
        ipv6: Some(components.dns_resolver.ipv6()),
        unified_delay: components
            .outbound_manager
            .unified_delay()
            .load(std::sync::atomic::Ordering::Relaxed),
        allow_lan: Some(allow_lan),
        listeners: Some(listeners),
        lan_ips,
        dns_listen,
    })
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct UpdateConfigRequest {
    path: Option<String>,
    payload: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct UploadConfigQuery {
    force: Option<bool>,
}

async fn update_configs(
    _q: Query<UploadConfigQuery>,
    State(state): State<ConfigState>,
    Json(req): Json<UpdateConfigRequest>,
) -> Result<StatusCode, ApiError> {
    let GlobalState {
        reload_tx,
        cwd,
        config_path,
    } = &*state.global_state;

    // Dashboards send both fields empty to reload the current config file.
    let payload = req.payload.filter(|p| !p.trim().is_empty());
    let cfg = match (req.path.as_deref(), payload) {
        (_, Some(payload)) => crate::Config::Str(payload),

        // Non-empty explicit path: validate and reload from that file.
        (Some(p), None) if !p.is_empty() => {
            let path = if let Some(root) = SafePaths::current() {
                root.asset_path(Path::new(p)).map_err(|err| {
                    ApiError::new(StatusCode::BAD_REQUEST, err.to_string())
                })?
            } else if Path::new(p).is_absolute() {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "config path must be relative",
                ));
            } else {
                Path::new(cwd).join(p)
            };
            if !path.exists() {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    format!("config file {} not found", path.display()),
                ));
            }
            if path.is_dir() {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    format!("config path {} is a directory", path.display()),
                ));
            }
            crate::Config::File(path.to_string_lossy().into_owned())
        }

        // Empty path or no path: reload from the startup config file.
        _ => match config_path {
            Some(p) => crate::Config::File(p.clone()),
            None => {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "no path or payload provided",
                ));
            }
        },
    };

    let (done, wait) = tokio::sync::oneshot::channel();
    let failed = |message| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, message);
    reload_tx
        .send(ConfigCommand::Reload(Box::new(cfg), done))
        .await
        .map_err(|_| failed("could not signal config reload".to_owned()))?;
    wait.await
        .map_err(|_| failed("config reload did not complete".to_owned()))?
        .map_err(|e| failed(e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct GetConfigResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    socks_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    redir_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tproxy_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mixed_port: Option<u16>,
    bind_address: Option<String>,
    mode: Option<def::RunMode>,
    log_level: Option<def::LogLevel>,
    ipv6: Option<bool>,
    unified_delay: bool,
    allow_lan: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    listeners: Option<Vec<InboundEndpoint>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lan_ips: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dns_listen: Option<DnsListenInfo>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct PatchConfigRequest {
    port: Option<u16>,
    socks_port: Option<u16>,
    redir_port: Option<u16>,
    tproxy_port: Option<u16>,
    mixed_port: Option<u16>,
    bind_address: Option<String>,
    mode: Option<def::RunMode>,
    log_level: Option<def::LogLevel>,
    ipv6: Option<bool>,
    unified_delay: Option<bool>,
    allow_lan: Option<bool>,
}

impl PatchConfigRequest {
    fn rebuild_listeners(&self) -> bool {
        self.port.is_some()
            || self.socks_port.is_some()
            || self.redir_port.is_some()
            || self.tproxy_port.is_some()
            || self.mixed_port.is_some()
            || self.bind_address.is_some()
    }
}

async fn patch_configs(
    State(state): State<ConfigState>,
    Json(payload): Json<PatchConfigRequest>,
) -> Result<(StatusCode, Json<Message>), ApiError> {
    let components = state.components.read().unwrap().clone();
    if payload.rebuild_listeners() && !components.is_ready() {
        return Err(super::not_ready());
    }
    let inbound_manager = components.inbound_manager.clone();
    let bind_address = if let Some(addr) = &payload.bind_address {
        let Ok(bind_address) = addr.parse::<BindAddress>() else {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("invalid bind address: {addr}"),
            ));
        };
        Some(bind_address)
    } else {
        None
    };
    if let Some(level) = payload.log_level
        && let Err(e) = logging::set_log_level(level)
    {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            e.to_string(),
        ));
    }
    if let Some(bind_address) = bind_address {
        inbound_manager.set_bind_address(bind_address).await;
    }

    if payload.rebuild_listeners() {
        let ports = Ports {
            port: payload.port,
            socks_port: payload.socks_port,
            redir_port: payload.redir_port,
            tproxy_port: payload.tproxy_port,
            mixed_port: payload.mixed_port,
        };
        inbound_manager.change_ports(ports).await;
    }

    if let Some(allow_lan) = payload.allow_lan {
        inbound_manager.set_allow_lan(allow_lan);
    }

    // Apply mode change before restarting listeners so that new connections
    // established after the restart immediately use the updated mode.
    if let Some(mode) = payload.mode {
        components.dispatcher.set_mode(mode);
    }

    // Also retries listeners that failed to start before.
    let failures = if payload.rebuild_listeners() {
        inbound_manager.start().await
    } else {
        Vec::new()
    };

    if let Some(unified) = payload.unified_delay {
        components
            .outbound_manager
            .unified_delay()
            .store(unified, std::sync::atomic::Ordering::Relaxed);
    }
    if let Some(ipv6) = payload.ipv6 {
        components.dns_resolver.set_ipv6(ipv6);
    }

    if !failures.is_empty() {
        return Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!(
                "settings applied, but listeners failed to start: {}",
                failures.join("; ")
            ),
        ));
    }
    Ok((StatusCode::ACCEPTED, Json(Message::new("configs updated"))))
}
