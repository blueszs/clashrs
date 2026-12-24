use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use tokio::sync::{RwLock, oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::{
    app::{
        dispatcher::Dispatcher,
        dns::ThreadSafeDNSResolver,
        inbound::network_listener::{ListenerContext, ListenerTask},
        remote_content_manager::providers::{
            file_vehicle, http_vehicle, inbound_provider::InboundSetProvider,
        },
    },
    common::auth::ThreadSafeAuthenticator,
    config::internal::{
        config::BindAddress,
        listener::{
            InboundFileProvider, InboundOpts, InboundProviderDef, InboundUser,
        },
    },
    runner::Runner,
};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

/// A configured listener and the task that serves it.
#[derive(Default)]
struct ListenerEntry {
    task: Option<ListenerTask>,
    /// Updates the users of a running listener, for protocols that have them.
    users_tx: Option<watch::Sender<Vec<InboundUser>>>,
}

impl ListenerEntry {
    fn is_running(&self) -> bool {
        self.task.as_ref().is_some_and(ListenerTask::is_running)
    }

    /// See [`ListenerTask::spawn`].
    fn spawn(
        &mut self,
        opts: &InboundOpts,
        ctx: &ListenerContext,
        token: &CancellationToken,
    ) -> oneshot::Receiver<Vec<String>> {
        let (users_tx, users_rx) = opts
            .users()
            .map(|users| watch::channel(users.clone()))
            .unzip();
        let (task, bound) = ListenerTask::spawn(opts, ctx, users_rx, token);
        self.task = Some(task);
        self.users_tx = users_tx;
        bound
    }
}

type ListenerEntries = HashMap<InboundOpts, ListenerEntry>;
type ProviderListeners = Arc<RwLock<HashMap<String, ListenerEntries>>>;
use tracing::{error, info, warn};

/// Legacy ports configuration for inbounds.
/// Newer inbounds have their own port configuration
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Ports {
    pub port: Option<u16>,
    #[serde(rename = "socks-port")]
    pub socks_port: Option<u16>,
    #[serde(rename = "redir-port")]
    pub redir_port: Option<u16>,
    #[serde(rename = "tproxy-port")]
    pub tproxy_port: Option<u16>,
    #[serde(rename = "mixed-port")]
    pub mixed_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboundEndpoint {
    pub name: String,
    #[serde(rename = "type")]
    pub inbound_type: String,
    pub port: u16,
    pub active: bool,
}

pub struct InboundManager {
    ctx: ListenerContext,

    /// Listeners from the config itself.
    static_listeners: RwLock<ListenerEntries>,

    /// Listeners from providers, by provider name.
    provider_listeners: ProviderListeners,

    /// provider name -> provider (kept alive for lifecycle management)
    inbound_providers: Arc<RwLock<HashMap<String, Arc<InboundSetProvider>>>>,

    cancellation_token: CancellationToken,

    /// Listeners whose options changed, stopped but not yet joined.
    stopping: std::sync::Mutex<Vec<(InboundOpts, ListenerTask)>>,
    /// Serializes restarts so concurrent ones do not abort each other.
    restart_lock: tokio::sync::Mutex<()>,
}

impl Runner for InboundManager {
    /// Starts the static listeners that are not running, such as those whose
    /// options changed.
    fn start(&self) -> BoxFuture<'_, Vec<String>> {
        Box::pin(self.start_static_listeners())
    }

    fn shutdown(&self) {
        self.cancellation_token.cancel();
    }

    fn join(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.join_all_listeners())
    }
}

impl InboundManager {
    pub async fn new(
        dispatcher: Arc<Dispatcher>,
        authenticator: ThreadSafeAuthenticator,
        inbounds_opt: HashSet<InboundOpts>,
        allow_lan: bool,
        cancellation_token: Option<CancellationToken>,
        dns_resolver: Option<ThreadSafeDNSResolver>,
    ) -> Self {
        Self {
            ctx: ListenerContext {
                dispatcher,
                authenticator,
                dns_resolver,
                allow_lan: allow_lan.into(),
            },
            static_listeners: RwLock::new(
                inbounds_opt
                    .into_iter()
                    .map(|opts| (opts, ListenerEntry::default()))
                    .collect(),
            ),
            provider_listeners: Default::default(),
            inbound_providers: Default::default(),
            cancellation_token: cancellation_token.unwrap_or_default(),
            stopping: Default::default(),
            restart_lock: Default::default(),
        }
    }

    /// Load and initialise inbound providers (http/file), analogous to
    /// `OutboundManager::load_proxy_providers`. Their listeners start at once,
    /// so this should be called once, when the configuration is in use.
    pub async fn load_inbound_providers(
        &self,
        cwd: String,
        providers: HashMap<String, InboundProviderDef>,
        dns_resolver: ThreadSafeDNSResolver,
    ) {
        for (name, def) in providers {
            if self.cancellation_token.is_cancelled() {
                return;
            }
            let (vehicle, interval): (
                Arc<dyn crate::app::remote_content_manager::providers::ProviderVehicle + Send + Sync>,
                Duration,
            ) = match def {
                InboundProviderDef::Http(mut http) => {
                    let uri = match http.url.parse::<hyper::Uri>() {
                        Ok(u) => u,
                        Err(e) => {
                            error!(provider = %name, "invalid inbound provider URL: {e}");
                            continue;
                        }
                    };
                    let header = std::mem::take(&mut http.header);
                    let v = http_vehicle::Vehicle::new(
                        uri,
                        http.cache_path().as_str(),
                        Some(cwd.as_str()),
                        header,
                        dns_resolver.clone(),
                        None,
                    );
                    (Arc::new(v), Duration::from_secs(http.interval.unwrap_or(86400)))
                }
                InboundProviderDef::File(InboundFileProvider { path, interval, .. }) => {
                    let v = file_vehicle::Vehicle::new(&path);
                    (Arc::new(v), Duration::from_secs(interval.unwrap_or(0)))
                }
            };

            let listeners = self.provider_listeners.clone();
            let ctx = self.ctx.clone();
            let token = self.cancellation_token.clone();
            let provider_name = name.clone();
            let on_update = move |new_opts: Vec<InboundOpts>| {
                Box::pin(update_provider_listeners(
                    provider_name.clone(),
                    new_opts,
                    listeners.clone(),
                    ctx.clone(),
                    token.clone(),
                )) as BoxFuture<'static, ()>
            };

            let provider = InboundSetProvider::new(
                name.clone(),
                interval,
                vehicle,
                on_update,
                &self.cancellation_token,
            );
            match provider.initialize().await {
                Ok(()) => info!("inbound provider '{name}' initialised"),
                // Kept without listeners: it retries in the background.
                Err(e) => {
                    error!(provider = %name, "inbound provider init failed: {e}")
                }
            }
            self.inbound_providers
                .write()
                .await
                .insert(name, Arc::new(provider));
        }
    }

    async fn start_static_listeners(&self) -> Vec<String> {
        let _restart = self.restart_lock.lock().await;
        // Wait for the stopped tasks to exit so their sockets are closed
        // before rebinding; they stay listed until then.
        let bound = loop {
            let mut listeners = self.static_listeners.write().await;
            // Checked under the lock: they may have been joined already.
            if self.cancellation_token.is_cancelled() {
                return Vec::new();
            }
            let stopped = {
                let mut stopping = self.stopping.lock().unwrap();
                stopping.retain(|(_, task)| task.is_running());
                stopping.is_empty()
            };
            if !stopped {
                drop(listeners);
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
            break listeners
                .iter_mut()
                .filter(|(_, entry)| !entry.is_running())
                .map(|(opts, entry)| {
                    entry.spawn(opts, &self.ctx, &self.cancellation_token)
                })
                .collect::<Vec<_>>();
        };
        let failures = futures::future::join_all(bound).await;
        failures.into_iter().flatten().flatten().collect()
    }

    async fn join_all_listeners(&self) {
        let mut tasks = Vec::new();
        for (opts, entry) in self.static_listeners.write().await.iter_mut() {
            tasks.extend(entry.task.take().map(|task| (opts.clone(), task)));
        }
        for entries in self.provider_listeners.write().await.values_mut() {
            for (opts, entry) in entries.iter_mut() {
                tasks.extend(entry.task.take().map(|task| (opts.clone(), task)));
            }
        }
        tasks.append(&mut self.stopping.lock().unwrap());
        // Side by side: some wait for their connections to end.
        futures::future::join_all(tasks.into_iter().map(async |(opts, task)| {
            info!("shutting down inbound {}", opts.common_opts().name);
            task.stop();
            task.join().await;
        }))
        .await;
    }

    // RESTFUL API handlers below
    pub async fn get_ports(&self) -> Ports {
        let mut ports = Ports::default();
        let guard = self.static_listeners.read().await;
        for opts in guard.keys() {
            if let Some(slot) = shortcut_slot(opts, &mut ports) {
                *slot = Some(opts.common_opts().port);
            }
        }
        ports
    }

    /// Options of every listener that is running or about to start, static
    /// and provider-owned, including replaced ones that have not exited yet.
    pub async fn listener_opts(&self) -> Vec<InboundOpts> {
        // No task yet means a restart is about to start it.
        let running =
            |entry: &ListenerEntry| entry.task.is_none() || entry.is_running();
        let mut out: Vec<_> = self
            .static_listeners
            .read()
            .await
            .iter()
            .filter(|(_, e)| running(e))
            .map(|(o, _)| o.clone())
            .collect();
        for handles in self.provider_listeners.read().await.values() {
            out.extend(
                handles
                    .iter()
                    .filter(|(_, e)| running(e))
                    .map(|(o, _)| o.clone()),
            );
        }
        out.extend(
            self.stopping
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, task)| task.is_running())
                .map(|(o, _)| o.clone()),
        );
        out
    }

    pub fn get_allow_lan(&self) -> bool {
        self.ctx.allow_lan.get()
    }

    /// Applies right away to every listener without its own setting.
    pub fn set_allow_lan(&self, allow_lan: bool) {
        self.ctx.allow_lan.set(allow_lan);
    }

    pub async fn get_bind_address(&self) -> BindAddress {
        let guard = self.static_listeners.read().await;
        if let Some((opts, _)) = guard.iter().next() {
            opts.common_opts().listen
        } else {
            BindAddress::default()
        }
    }

    pub async fn get_listeners(&self) -> Vec<InboundEndpoint> {
        let mut result: Vec<InboundEndpoint> = self
            .static_listeners
            .read()
            .await
            .iter()
            .map(|(opts, entry)| {
                let common = opts.common_opts();
                InboundEndpoint {
                    name: common.name.clone(),
                    inbound_type: opts.type_name().to_string(),
                    port: common.port,
                    active: entry.is_running(),
                }
            })
            .collect();

        for handles in self.provider_listeners.read().await.values() {
            for (opts, entry) in handles {
                let common = opts.common_opts();
                result.push(InboundEndpoint {
                    name: common.name.clone(),
                    inbound_type: opts.type_name().to_string(),
                    port: common.port,
                    active: entry.is_running(),
                });
            }
        }

        result
    }

    pub async fn set_bind_address(&self, bind_address: BindAddress) {
        self.update_static(|opts| {
            let changed = opts.common_opts().listen != bind_address;
            opts.common_opts_mut().listen = bind_address;
            changed
        })
        .await;
    }

    /// Applies `f` to every static listener; ones it reports as changed are
    /// stopped, and `start` starts them again.
    async fn update_static(&self, mut f: impl FnMut(&mut InboundOpts) -> bool) {
        let mut guard = self.static_listeners.write().await;
        let mut stopping = self.stopping.lock().unwrap();
        for (mut opts, mut entry) in std::mem::take(&mut *guard) {
            let before = opts.clone();
            if f(&mut opts)
                && let Some(task) = entry.task.take()
            {
                task.stop();
                stopping.push((before, task));
            }
            // A named listener may collide with a changed one; stop it too.
            if let Some(task) =
                guard.insert(opts.clone(), entry).and_then(|e| e.task)
            {
                task.stop();
                stopping.push((opts, task));
            }
        }
    }

    pub async fn change_ports(&self, mut ports: Ports) {
        self.update_static(|opts| match shortcut_port(opts, &mut ports) {
            Some(port) if port != opts.common_opts().port => {
                opts.common_opts_mut().port = port;
                true
            }
            _ => false,
        })
        .await
    }
}

/// Replaces the listeners of a provider. Ones that are still listed keep
/// running and only get the new users.
async fn update_provider_listeners(
    provider: String,
    new_opts: Vec<InboundOpts>,
    listeners: ProviderListeners,
    ctx: ListenerContext,
    token: CancellationToken,
) {
    let mut listeners = listeners.write().await;
    if token.is_cancelled() {
        return;
    }
    let mut old = listeners.remove(&provider).unwrap_or_default();
    let mut new = ListenerEntries::new();
    for opts in new_opts {
        if new.contains_key(&opts) {
            warn!(
                "inbound provider {provider}: duplicate listener '{}' ignored",
                opts.common_opts().name
            );
            continue;
        }
        let entry = old.remove(&opts).unwrap_or_default();
        if let (Some(users), Some(tx)) = (opts.users(), &entry.users_tx)
            && tx.send(users.clone()).is_ok()
        {
            info!(
                "inbound provider {provider}: users of '{}' updated in place ({} \
                 users)",
                opts.common_opts().name,
                users.len()
            );
        }
        new.insert(opts, entry);
    }

    // Stopped before the new ones start, which may use the same ports.
    let removed = old.into_iter().filter_map(|(opts, entry)| {
        info!(
            "inbound provider {provider}: removing listener '{}'",
            opts.common_opts().name
        );
        entry.task
    });
    futures::future::join_all(removed.map(async |task| {
        task.stop();
        task.join().await;
    }))
    .await;

    for (opts, entry) in new.iter_mut().filter(|(_, entry)| entry.task.is_none()) {
        info!(
            "inbound provider {provider}: starting listener '{}'",
            opts.common_opts().name
        );
        // Failures are logged by the task.
        drop(entry.spawn(opts, &ctx, &token));
    }
    listeners.insert(provider, new);
}

// The top-level port field of a shortcut listener; named listeners have none.
fn shortcut_slot<'a>(
    opts: &InboundOpts,
    ports: &'a mut Ports,
) -> Option<&'a mut Option<u16>> {
    let (name, slot) = match opts {
        InboundOpts::Http { .. } => ("HTTP-IN", &mut ports.port),
        InboundOpts::Socks { .. } => ("SOCKS-IN", &mut ports.socks_port),
        InboundOpts::Mixed { .. } => ("MIXED-IN", &mut ports.mixed_port),
        #[cfg(feature = "tproxy")]
        InboundOpts::TProxy { .. } => ("TPROXY-IN", &mut ports.tproxy_port),
        #[cfg(feature = "redir")]
        InboundOpts::Redir { .. } => ("REDIR-IN", &mut ports.redir_port),
        _ => return None,
    };
    (opts.common_opts().name == name).then_some(slot)
}

// New port for a top-level shortcut listener; named listeners keep theirs.
fn shortcut_port(opts: &InboundOpts, ports: &mut Ports) -> Option<u16> {
    shortcut_slot(opts, ports).and_then(|p| *p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::internal::listener::CommonInboundOpts;

    fn http(name: &str, port: u16) -> InboundOpts {
        InboundOpts::Http {
            common_opts: CommonInboundOpts {
                name: name.into(),
                listen: BindAddress::default(),
                allow_lan: None,
                port,
                fw_mark: None,
            },
        }
    }

    #[test]
    fn shortcut_port_skips_named_listeners() {
        let mut ports = Ports {
            port: Some(7892),
            ..Default::default()
        };
        assert_eq!(
            shortcut_port(&http("HTTP-IN", 7890), &mut ports),
            Some(7892)
        );
        assert_eq!(shortcut_port(&http("extra", 7891), &mut ports), None);
        assert_eq!(
            shortcut_port(&http("HTTP-IN", 7890), &mut Ports::default()),
            None
        );
    }
}
