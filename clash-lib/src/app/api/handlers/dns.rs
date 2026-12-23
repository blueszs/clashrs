use std::sync::{Arc, RwLock};

use axum::{
    Json, Router,
    extract::{Query, State},
    routing::get,
};
use hickory_proto::{
    op::{Message, MessageType, OpCode},
    rr::{Name, Record, RecordType},
};
use http::StatusCode;
use serde::{Deserialize, Serialize};

use super::ApiError;
use crate::{
    RuntimeComponents,
    app::{api::AppState, dns::ThreadSafeDNSResolver},
};

#[derive(Clone)]
struct DNSState {
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
}

impl DNSState {
    fn resolver(&self) -> ThreadSafeDNSResolver {
        self.components.read().unwrap().dns_resolver.clone()
    }
}

pub fn routes(
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
) -> Router<Arc<AppState>> {
    let state = DNSState { components };
    Router::new()
        .route("/query", get(query_dns))
        .route("/stats", get(dns_stats))
        .with_state(state)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DnsStats {
    #[serde(flatten)]
    stats: crate::app::dns::ResolverStats,
    cache_hit_rate: f64,
    upstream_duration_ms_average: Option<f64>,
}

async fn dns_stats(
    State(state): State<DNSState>,
) -> Result<Json<DnsStats>, ApiError> {
    let stats = state.resolver().statistics().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "DNS statistics are unavailable for the system resolver",
        )
    })?;
    Ok(Json(DnsStats {
        cache_hit_rate: stats.cache_hit_rate(),
        upstream_duration_ms_average: stats.upstream_duration_ms_average(),
        stats,
    }))
}

#[derive(Deserialize)]
struct DnsQuery {
    name: String,
    #[serde(rename = "type")]
    typ: String,
}

#[derive(Serialize)]
struct DnsQuestion {
    name: String,
    qtype: u16,
    qclass: u16,
}

#[derive(Serialize)]
struct DnsRecord {
    name: String,
    #[serde(rename = "type")]
    typ: u16,
    ttl: u32,
    data: String,
}

impl From<&Record> for DnsRecord {
    fn from(rr: &Record) -> Self {
        Self {
            name: rr.name.to_string(),
            typ: rr.record_type().into(),
            ttl: rr.ttl,
            data: rr.data.to_string(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct DnsQueryResponse {
    status: u8,
    question: Vec<DnsQuestion>,
    #[serde(rename = "TC")]
    truncated: bool,
    #[serde(rename = "RD")]
    recursion_desired: bool,
    #[serde(rename = "RA")]
    recursion_available: bool,
    #[serde(rename = "AD")]
    authentic_data: bool,
    #[serde(rename = "CD")]
    checking_disabled: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    answer: Vec<DnsRecord>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    authority: Vec<DnsRecord>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    additional: Vec<DnsRecord>,
}

impl From<Message> for DnsQueryResponse {
    fn from(message: Message) -> Self {
        let records = |section: &[Record]| section.iter().map(Into::into).collect();
        Self {
            status: message.metadata.response_code.low(),
            question: message
                .queries
                .iter()
                .map(|x| DnsQuestion {
                    name: x.name().to_string(),
                    qtype: x.query_type().into(),
                    qclass: x.query_class().into(),
                })
                .collect(),
            truncated: message.metadata.truncation,
            recursion_desired: message.metadata.recursion_desired,
            recursion_available: message.metadata.recursion_available,
            authentic_data: message.metadata.authentic_data,
            checking_disabled: message.metadata.checking_disabled,
            answer: records(&message.answers),
            authority: records(&message.authorities),
            additional: records(&message.additionals),
        }
    }
}

async fn query_dns(
    State(state): State<DNSState>,
    q: Query<DnsQuery>,
) -> Result<Json<DnsQueryResponse>, ApiError> {
    let resolver = state.resolver();
    if let crate::app::dns::ResolverKind::System = resolver.kind() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Clash resolver is not enabled.",
        ));
    }
    let typ: RecordType = q.typ.parse().unwrap_or(RecordType::A);
    let name = Name::from_str_relaxed(&q.name)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Invalid name"))?;
    let mut m = Message::new(0, MessageType::Query, OpCode::Query);
    m.add_query(hickory_proto::op::Query::query(name, typ));

    let response = resolver.exchange(&m).await.map_err(|e| {
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
    })?;
    Ok(Json(response.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{RData, rdata::A};

    #[test]
    fn dns_response_uses_doh_json_names() -> anyhow::Result<()> {
        let name = Name::from_ascii("example.test.")?;
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        message.metadata.recursion_desired = true;
        message
            .add_query(hickory_proto::op::Query::query(name.clone(), RecordType::A));
        message.answers.push(Record::from_rdata(
            name,
            60,
            RData::A(A::new(192, 0, 2, 1)),
        ));
        assert_eq!(
            serde_json::to_value(DnsQueryResponse::from(message))?,
            serde_json::json!({
                "Status": 0,
                "Question": [{ "name": "example.test.", "qtype": 1, "qclass": 1 }],
                "TC": false,
                "RD": true,
                "RA": false,
                "AD": false,
                "CD": false,
                "Answer": [{
                    "name": "example.test.",
                    "type": 1,
                    "ttl": 60,
                    "data": "192.0.2.1",
                }],
            })
        );
        Ok(())
    }
}
