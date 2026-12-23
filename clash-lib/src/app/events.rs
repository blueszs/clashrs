use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use tokio::sync::{broadcast, watch};

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreEvent {
    pub run_id: String,
    pub id: u64,
    pub timestamp: DateTime<Utc>,
    #[serde(rename = "type")]
    pub event_type: String,
    pub severity: EventSeverity,
    pub source: String,
    pub data: Value,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EventSeverity {
    Info,
    Warning,
    Error,
}

#[derive(Clone)]
pub struct EventPublisher {
    tx: broadcast::Sender<CoreEvent>,
    run_id: Arc<String>,
    history: Arc<Mutex<EventHistory>>,
    history_capacity: usize,
    last_published: Arc<Mutex<HashMap<String, Instant>>>,
    revoked: watch::Sender<bool>,
}

#[derive(Clone)]
pub struct EventReader {
    history: Arc<Mutex<EventHistory>>,
}

struct EventHistory {
    next_id: u64,
    events: VecDeque<CoreEvent>,
}

impl Default for EventPublisher {
    fn default() -> Self {
        Self::new(256)
    }
}

impl EventPublisher {
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        let (tx, _) = broadcast::channel(capacity);
        let (revoked, _) = watch::channel(false);
        Self {
            tx,
            run_id: Arc::new(uuid::Uuid::new_v4().to_string()),
            history: Arc::new(Mutex::new(EventHistory {
                next_id: 1,
                events: VecDeque::new(),
            })),
            history_capacity: capacity,
            last_published: Arc::new(Mutex::new(HashMap::new())),
            revoked,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CoreEvent> {
        self.tx.subscribe()
    }

    pub fn reader(&self) -> EventReader {
        EventReader {
            history: self.history.clone(),
        }
    }

    pub fn subscribe_revocation(&self) -> watch::Receiver<bool> {
        self.revoked.subscribe()
    }

    pub fn revoke(&self) {
        self.revoked.send_replace(true);
    }

    pub fn clear_history(&self) {
        let mut history = self
            .history
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        history.events.clear();
        history.next_id = 1;
    }

    pub fn run_id(&self) -> &str {
        self.run_id.as_str()
    }

    pub fn publish(
        &self,
        event_type: impl Into<String>,
        severity: EventSeverity,
        source: impl Into<String>,
        data: Value,
    ) {
        let mut history = self
            .history
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let event = CoreEvent {
            run_id: self.run_id.to_string(),
            id: history.next_id,
            timestamp: Utc::now(),
            event_type: event_type.into(),
            severity,
            source: source.into(),
            data,
        };
        history.next_id = history.next_id.saturating_add(1);
        if history.events.len() == self.history_capacity {
            history.events.pop_front();
        }
        history.events.push_back(event.clone());
        let _ = self.tx.send(event);
    }

    pub fn publish_rate_limited(
        &self,
        key: impl Into<String>,
        interval: Duration,
        event_type: &'static str,
        severity: EventSeverity,
        source: &'static str,
        data: Value,
    ) {
        let now = Instant::now();
        let mut last_published = self
            .last_published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = key.into();
        if last_published
            .get(&key)
            .is_some_and(|last| now.duration_since(*last) < interval)
        {
            return;
        }
        last_published.insert(key, now);
        drop(last_published);
        self.publish(event_type, severity, source, data);
    }
}

impl EventReader {
    pub fn replay_after(&self, id: u64) -> (Vec<CoreEvent>, Option<u64>) {
        let history = self
            .history
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            history
                .events
                .iter()
                .filter(|event| event.id > id)
                .cloned()
                .collect(),
            history.events.front().map(|event| event.id),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn diagnostics_event_history_replays_in_order() -> anyhow::Result<()> {
        let publisher = EventPublisher::new(2);
        let reader = publisher.reader();
        assert_eq!(reader.replay_after(0).1, None);

        for value in 1..=3 {
            publisher.publish(
                "test.event",
                EventSeverity::Info,
                "test",
                json!(value),
            );
        }
        let mut live = publisher.subscribe();
        publisher.publish("test.event", EventSeverity::Warning, "test", json!(4));
        let live = live.try_recv()?;

        let (replay, oldest) = reader.replay_after(0);
        assert_eq!(oldest, Some(3));
        assert_eq!(replay.iter().map(|e| e.id).collect::<Vec<_>>(), [3, 4]);
        let (after_three, oldest) = reader.replay_after(3);
        assert_eq!(oldest, Some(3));
        assert_eq!(
            serde_json::to_value(&after_three)?,
            json!([serde_json::to_value(&live)?])
        );
        assert!(reader.replay_after(4).0.is_empty());
        Ok(())
    }

    #[test]
    fn diagnostics_event_rate_limit_is_per_key_and_revocation_is_sticky() {
        let publisher = EventPublisher::new(0);
        let watcher = publisher.subscribe_revocation();
        assert!(!*watcher.borrow());

        let publish = |key, data| {
            publisher.publish_rate_limited(
                key,
                Duration::from_secs(60),
                "test.event",
                EventSeverity::Info,
                "test",
                json!(data),
            );
        };
        publish("a", "first");
        publish("a", "suppressed");
        assert_eq!(
            publisher
                .reader()
                .replay_after(0)
                .0
                .first()
                .map(|e| &e.data),
            Some(&json!("first"))
        );
        publish("b", "independent");
        let (history, oldest) = publisher.reader().replay_after(0);
        assert_eq!(oldest, Some(2));
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].data, json!("independent"));

        publisher.revoke();
        assert!(*watcher.borrow());
        assert!(*publisher.subscribe_revocation().borrow());
        let next = EventPublisher::default();
        assert_ne!(next.run_id(), publisher.run_id());
        assert!(!*next.subscribe_revocation().borrow());
        assert!(next.reader().replay_after(0).0.is_empty());
    }
}
