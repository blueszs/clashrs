use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::broadcast::{Sender, error::RecvError};
use tokio_util::sync::CancellationToken;

use crate::app::logging::LogEvent;

const CAP: usize = 1000;

#[derive(Serialize, Clone)]
pub struct LogLine {
    pub time: DateTime<Utc>,
    pub level: String,
    pub message: String,
}

/// Whoever opens a login URL decides which account the node joins. It is logged
/// for the user, not for agents.
fn redact_login(message: String) -> String {
    match message.split_once("auth_url=") {
        Some((before, after)) => {
            let rest = after.find(' ').map_or("", |end| &after[end..]);
            format!("{before}auth_url=<redacted>{rest}")
        }
        None => message,
    }
}

/// Keeps the most recent log lines so agents can read them without a stream.
#[derive(Default)]
pub struct LogBuffer(Mutex<VecDeque<LogLine>>);

impl LogBuffer {
    pub fn spawn(source: &Sender<LogEvent>, cancel: CancellationToken) -> Arc<Self> {
        let buf = Arc::new(Self::default());
        let mut rx = source.subscribe();
        let weak = Arc::downgrade(&buf);
        tokio::spawn(async move {
            loop {
                let evt = tokio::select! {
                    _ = cancel.cancelled() => break,
                    evt = rx.recv() => evt,
                };
                let evt = match evt {
                    Ok(evt) => evt,
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => break,
                };
                let Some(buf) = weak.upgrade() else { break };
                let level = serde_json::to_value(evt.level)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default();
                let mut q = buf.0.lock().unwrap();
                if q.len() >= CAP {
                    q.pop_front();
                }
                q.push_back(LogLine {
                    time: Utc::now(),
                    level,
                    message: redact_login(evt.msg),
                });
            }
        });
        buf
    }

    pub fn snapshot(&self) -> Vec<LogLine> {
        self.0.lock().unwrap().iter().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn login_urls_are_redacted() {
        for (message, expected) in [
            (
                "needs login auth_url=https://x/a/1",
                "needs login auth_url=<redacted>",
            ),
            (
                "auth_url=https://x/a/1 not authorized",
                "auth_url=<redacted> not authorized",
            ),
            ("get https://x/", "get https://x/"),
        ] {
            assert_eq!(super::redact_login(message.to_owned()), expected);
        }
    }
}
