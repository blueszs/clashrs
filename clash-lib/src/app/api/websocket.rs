use std::{sync::Arc, time::Duration};

use axum::{
    Router,
    extract::{
        Query, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    response::Response,
    routing::get,
};
use futures::{SinkExt, StreamExt, stream::SplitSink};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast::{Receiver, error::RecvError};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::{
    app::{
        api::{
            AppState,
            handlers::{flows::build_flow_records, memory::GetMemoryResponse},
        },
        events::CoreEvent,
        logging::LogEvent,
    },
    config::def::LogLevel,
};

#[derive(Deserialize)]
struct IntervalQuery {
    interval: Option<u64>,
}

#[derive(Deserialize)]
struct LogQuery {
    /// Lowest level to send, all by default.
    level: Option<LogLevel>,
}

#[derive(Deserialize)]
struct FlowsQuery {
    interval: Option<u64>,
    top: Option<usize>,
    include_closed: Option<bool>,
}

pub fn routes(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route("/connections", get(connections))
        .route("/traffic", get(traffic))
        .route("/memory", get(memory))
        .route("/logs", get(log))
        .route("/events", get(events))
        .route("/flows", get(flows))
        .with_state(state)
}

fn on_failed_upgrade(e: axum::Error) {
    warn!("ws upgrade error: {}", e);
}

/// Hands the socket to `handle`, until this API server closes: a new one may
/// have another secret.
fn upgrade<F, Fut>(
    ws: WebSocketUpgrade,
    closing: CancellationToken,
    handle: F,
) -> Response
where
    F: FnOnce(WebSocket) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    ws.on_failed_upgrade(on_failed_upgrade)
        .on_upgrade(async move |socket| {
            closing.run_until_cancelled(handle(socket)).await;
        })
}

/// Like [`upgrade`], for a handler that only sends. Also ends when the client
/// leaves, which sending alone does not notice while there is nothing to send.
fn upgrade_push<F, Fut>(
    ws: WebSocketUpgrade,
    closing: CancellationToken,
    push: F,
) -> Response
where
    F: FnOnce(SplitSink<WebSocket, Message>) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    upgrade(ws, closing, async move |socket| {
        let (tx, mut rx) = socket.split();
        let left = async { while let Some(Ok(_)) = rx.next().await {} };
        tokio::select! {
            () = push(tx) => {}
            () = left => {}
        }
    })
}

/// Send the JSON of `next()` now and every `interval_secs` (at least one)
/// seconds, until the client is gone.
fn stream_json<T, F, Fut>(
    ws: WebSocketUpgrade,
    closing: CancellationToken,
    interval_secs: u64,
    next: F,
) -> Response
where
    T: Serialize + Send,
    F: Fn() -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send,
{
    upgrade_push(ws, closing, move |mut socket| async move {
        // `interval` panics on a zero period.
        let mut ticker =
            tokio::time::interval(Duration::from_secs(interval_secs.max(1)));
        loop {
            ticker.tick().await;
            let body = match serde_json::to_string(&next().await) {
                Ok(body) => body,
                Err(e) => {
                    warn!("failed to serialize ws message: {}", e);
                    break;
                }
            };
            if let Err(e) = socket.send(Message::Text(body.into())).await {
                debug!("ws connection closed with error: {}", e);
                break;
            }
        }
    })
}

async fn connections(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    Query(query): Query<IntervalQuery>,
) -> Response {
    stream_json(
        ws,
        state.closing.clone(),
        query.interval.unwrap_or(1),
        move || {
            let mgr = state.statistics_manager();
            async move { mgr.snapshot() }
        },
    )
}

#[derive(Serialize)]
struct Traffic {
    up: u64,
    down: u64,
}

async fn traffic(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
) -> Response {
    stream_json(ws, state.closing.clone(), 1, move || {
        let (up, down) = state.statistics_manager().now();
        std::future::ready(Traffic { up, down })
    })
}

async fn memory(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    Query(query): Query<IntervalQuery>,
) -> Response {
    stream_json(
        ws,
        state.closing.clone(),
        query.interval.unwrap_or(1),
        move || {
            std::future::ready(GetMemoryResponse::new(&state.statistics_manager()))
        },
    )
}

async fn flows(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    Query(query): Query<FlowsQuery>,
) -> Response {
    let top = query.top.unwrap_or(20).clamp(1, 500);
    let include_closed = query.include_closed.unwrap_or(true);
    stream_json(
        ws,
        state.closing.clone(),
        query.interval.unwrap_or(5),
        move || {
            let mgr = state.statistics_manager();
            async move { build_flow_records(&mgr, top, include_closed).await }
        },
    )
}

async fn log(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    Query(query): Query<LogQuery>,
) -> Response {
    let rx = state.log_source_tx.subscribe();
    stream_logs(ws, state.closing.clone(), rx, query.level)
}

async fn events(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    Query(query): Query<EventQuery>,
) -> Response {
    let events = state.components().events.clone();
    let rx = events.subscribe();
    let reader = events.reader();
    let revoked = events.subscribe_revocation();
    let since = if query.run_id.as_deref() == Some(events.run_id()) {
        query.since.unwrap_or(0)
    } else {
        0
    };
    stream_core_events(ws, state.closing.clone(), rx, reader, revoked, since)
}

#[derive(Deserialize)]
struct EventQuery {
    since: Option<u64>,
    run_id: Option<String>,
}

fn stream_core_events(
    ws: WebSocketUpgrade,
    closing: CancellationToken,
    mut rx: Receiver<CoreEvent>,
    events: crate::app::events::EventReader,
    mut revoked: tokio::sync::watch::Receiver<bool>,
    since: u64,
) -> Response {
    upgrade(ws, closing, move |mut socket| async move {
        if *revoked.borrow() {
            return;
        }
        let mut last_id = since;
        let (history, oldest) = events.replay_after(last_id);
        if send_event_replay(
            &mut socket,
            history,
            oldest,
            &mut last_id,
            &mut revoked,
        )
        .await
        .is_err()
        {
            return;
        }
        if *revoked.borrow() {
            return;
        }
        loop {
            let incoming = tokio::select! {
                event = rx.recv() => (Some(event), None),
                message = socket.recv() => (None, Some(message)),
                _ = revoked.changed() => break,
            };
            if let Some(message) = incoming.1 {
                match message {
                    Some(Ok(Message::Ping(payload))) => {
                        if tokio::select! {
                            result = socket.send(Message::Pong(payload)) => result.is_err(),
                            _ = revoked.changed() => true,
                        } {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_)))
                    | Some(Ok(Message::Text(_)))
                    | Some(Ok(Message::Binary(_))) => continue,
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                }
            }
            let Some(event_result) = incoming.0 else {
                continue;
            };
            let event = match event_result {
                Ok(event) => event,
                Err(RecvError::Lagged(_)) => {
                    let (history, oldest) = events.replay_after(last_id);
                    if send_event_replay(
                        &mut socket,
                        history,
                        oldest,
                        &mut last_id,
                        &mut revoked,
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                    if *revoked.borrow() {
                        break;
                    }
                    continue;
                }
                Err(RecvError::Closed) => break,
            };
            if event.id <= last_id {
                continue;
            }
            last_id = event.id;
            let Ok(body) = serde_json::to_string(&event) else {
                continue;
            };
            if tokio::select! {
                result = socket.send(Message::Text(body.into())) => result.is_err(),
                _ = revoked.changed() => true,
            } {
                break;
            }
        }
    })
}

async fn send_event_replay(
    socket: &mut axum::extract::ws::WebSocket,
    history: Vec<CoreEvent>,
    oldest: Option<u64>,
    last_id: &mut u64,
    revoked: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<(), axum::Error> {
    if let Some(oldest) = oldest
        && oldest > last_id.saturating_add(1)
    {
        let gap = serde_json::json!({
            "runId": history.first().map(|event| event.run_id.as_str()),
            "id": oldest - 1,
            "timestamp": chrono::Utc::now(),
            "type": "events.gap",
            "severity": "warning",
            "source": "event_bus",
            "data": { "firstAvailableId": oldest },
        });
        tokio::select! {
            result = socket.send(Message::Text(gap.to_string().into())) => result?,
            _ = revoked.changed() => return Ok(()),
        }
        *last_id = oldest - 1;
    }
    for event in history {
        if event.id <= *last_id {
            continue;
        }
        let Ok(body) = serde_json::to_string(&event) else {
            continue;
        };
        tokio::select! {
            result = socket.send(Message::Text(body.into())) => result?,
            _ = revoked.changed() => return Ok(()),
        }
        *last_id = event.id;
    }
    Ok(())
}

fn stream_logs(
    ws: WebSocketUpgrade,
    closing: CancellationToken,
    mut rx: Receiver<LogEvent>,
    min_level: Option<LogLevel>,
) -> Response {
    upgrade_push(ws, closing, move |mut socket| async move {
        loop {
            let evt = match rx.recv().await {
                Ok(evt) => evt,
                // A slow client misses events but stays connected.
                Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => break,
            };
            if min_level.is_some_and(|min| evt.level < min) {
                continue;
            }
            let body = match serde_json::to_string(&evt) {
                Ok(body) => body,
                Err(e) => {
                    warn!("Failed to serialize log event: {}", e);
                    continue;
                }
            };
            if let Err(e) = socket.send(Message::Text(body.into())).await {
                warn!("ws send error: {}", e);
                break;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use futures::TryStreamExt;

    /// Serve `handler` and return its first `count` messages.
    async fn messages<F>(handler: F, count: usize) -> anyhow::Result<Vec<String>>
    where
        F: Fn(WebSocketUpgrade) -> Response + Clone + Send + Sync + 'static,
    {
        let app = Router::new().route(
            "/",
            get(move |ws: WebSocketUpgrade| std::future::ready(handler(ws))),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let (ws, _) =
            tokio_tungstenite::connect_async(format!("ws://{addr}/")).await?;
        let received = ws
            .take(count)
            .map(|message| anyhow::Ok(message?.to_text()?.to_owned()))
            .try_collect()
            .await;
        server.abort();
        received
    }

    #[tokio::test]
    async fn diagnostics_websocket_reports_gap_before_retained_history()
    -> anyhow::Result<()> {
        use crate::app::events::{EventPublisher, EventSeverity};

        let publisher = EventPublisher::new(3);
        for id in 1..=5 {
            publisher.publish("test.event", EventSeverity::Info, "test", json!(id));
        }
        let run_id = publisher.run_id().to_owned();
        let handler = move |ws| {
            stream_core_events(
                ws,
                Default::default(),
                publisher.subscribe(),
                publisher.reader(),
                publisher.subscribe_revocation(),
                1,
            )
        };
        let received =
            tokio::time::timeout(Duration::from_secs(3), messages(handler, 4))
                .await??;
        let frames = received
            .iter()
            .map(|body| serde_json::from_str::<serde_json::Value>(body))
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(frames.len(), 4);
        assert_eq!(frames[0]["type"], "events.gap");
        assert_eq!(frames[0]["id"], 2);
        assert_eq!(frames[0]["data"]["firstAvailableId"], 3);
        for (frame, id) in frames[1..].iter().zip(3..=5) {
            assert_eq!(frame["runId"], run_id.as_str());
            assert_eq!(frame["type"], "test.event");
            assert_eq!(frame["id"], id);
            assert_eq!(frame["data"], id);
        }
        assert_eq!(frames[0]["runId"], run_id.as_str());
        Ok(())
    }

    /// `interval=0` used to panic, which aborts a release build.
    #[tokio::test]
    async fn zero_interval_keeps_streaming() -> anyhow::Result<()> {
        let handler =
            |ws| stream_json(ws, Default::default(), 0, || std::future::ready(1));
        assert_eq!(messages(handler, 2).await?, ["1", "1"]);
        Ok(())
    }

    #[tokio::test]
    async fn log_stream_survives_missed_events() -> anyhow::Result<()> {
        let (tx, _) = tokio::sync::broadcast::channel(1);
        let handler = move |ws| {
            let rx = tx.subscribe();
            for msg in ["missed", "kept"] {
                _ = tx.send(LogEvent {
                    level: LogLevel::Info,
                    msg: msg.to_owned(),
                });
            }
            stream_logs(ws, Default::default(), rx, None)
        };
        let logs = messages(handler, 1).await?;
        assert!(logs.iter().any(|log| log.contains("kept")), "{logs:?}");
        Ok(())
    }

    #[tokio::test]
    async fn log_stream_leaves_out_lower_levels() -> anyhow::Result<()> {
        let (tx, _) = tokio::sync::broadcast::channel(4);
        let handler = move |ws| {
            let rx = tx.subscribe();
            for level in [LogLevel::Info, LogLevel::Warning, LogLevel::Error] {
                _ = tx.send(LogEvent {
                    level,
                    msg: String::new(),
                });
            }
            stream_logs(ws, Default::default(), rx, Some(LogLevel::Warning))
        };
        let logs = messages(handler, 2).await?;
        assert!(logs[0].contains("warning"), "{logs:?}");
        assert!(logs[1].contains("error"), "{logs:?}");
        Ok(())
    }
}
