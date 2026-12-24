use std::sync::{Mutex, MutexGuard, PoisonError};

use futures::future::BoxFuture;
use hickory_proto::op::Message;
use tokio::task::JoinHandle;

use tracing::{error, info, instrument};
use watfaq_dns::DNSListenAddr;

use crate::runner::Runner;

use super::ThreadSafeDNSResolver;

mod handler;
pub use handler::exchange_with_resolver;

pub(super) const DEFAULT_DNS_SERVER_TTL: u32 = 60;

struct DnsMessageExchanger {
    resolver: ThreadSafeDNSResolver,
}

impl watfaq_dns::DnsMessageExchanger for DnsMessageExchanger {
    fn ipv6(&self) -> bool {
        // Fake-IP mode handles AAAA per domain, including filter exclusions.
        self.resolver.ipv6() || self.resolver.fake_ip_enabled()
    }

    #[instrument(skip(self))]
    async fn exchange(
        &self,
        message: &Message,
    ) -> Result<Message, watfaq_dns::DNSError> {
        exchange_with_resolver(&self.resolver, message).await
    }
}

pub struct DnsRunner {
    enable: bool,
    listener: DNSListenAddr,
    resolver: ThreadSafeDNSResolver,
    cwd: std::path::PathBuf,

    cancellation_token: tokio_util::sync::CancellationToken,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl DnsRunner {
    pub fn new(
        enable: bool,
        listen: DNSListenAddr,
        resolver: ThreadSafeDNSResolver,
        cwd: &std::path::Path,
        cancellation_token: Option<tokio_util::sync::CancellationToken>,
    ) -> Self {
        Self {
            enable,
            listener: listen,
            resolver,
            cwd: cwd.to_path_buf(),
            cancellation_token: cancellation_token.unwrap_or_default(),
            task: Default::default(),
        }
    }
}

impl DnsRunner {
    async fn serve(&self) -> Vec<String> {
        if !self.enable {
            info!("dns listener is disabled, skipping");
            return Vec::new();
        }

        let servers = watfaq_dns::bind_dns_servers(
            self.listener.clone(),
            DnsMessageExchanger {
                resolver: self.resolver.clone(),
            },
            &self.cwd,
            self.cancellation_token.clone().cancelled_owned(),
        )
        .await;
        if let Some(serve) = servers.serve {
            *self.lock_task() = Some(tokio::spawn(async move {
                match serve.await {
                    Ok(()) => info!("dns listener is closed"),
                    Err(err) => error!("dns listener error: {}", err),
                }
            }));
        }
        servers.failures
    }

    fn lock_task(&self) -> MutexGuard<'_, Option<JoinHandle<()>>> {
        self.task.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Runner for DnsRunner {
    fn start(&self) -> BoxFuture<'_, Vec<String>> {
        Box::pin(self.serve())
    }

    fn shutdown(&self) {
        info!("Shutting down DNS server");
        self.cancellation_token.cancel();
    }

    fn join(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let task = self.lock_task().take();
            if let Some(task) = task
                && let Err(e) = task.await
            {
                error!("dns listener task failed: {e}");
            }
        })
    }
}
