//! Authenticated loopback HTTP API for Redline's metadata-only event store.

use axum::{
    body::Body,
    extract::{ConnectInfo, Query, State},
    http::{header::AUTHORIZATION, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use redline_events::{EventKind, SecurityEvent, Severity};
use redline_events_sqlite::{EventQuery, SqliteEventStore};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

const MAX_BATCH: usize = 100;
const MAX_REQUESTS: usize = 120;
const WINDOW: Duration = Duration::from_secs(60);

#[derive(Clone)]
struct ApiState {
    token: Arc<Vec<u8>>,
    store: Arc<Mutex<SqliteEventStore>>,
    requests: Arc<Mutex<HashMap<IpAddr, VecDeque<Instant>>>>,
}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
}

fn error(status: StatusCode, message: &'static str) -> Response {
    (status, Json(ErrorBody { error: message })).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IngestBody {
    events: Vec<SecurityEvent>,
}

#[derive(Serialize)]
struct IngestResult {
    received: usize,
    inserted: usize,
    duplicates: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EventFilters {
    integration_id: Option<String>,
    agent_id: Option<String>,
    session_id: Option<String>,
    kind: Option<String>,
    minimum_severity: Option<String>,
    since_unix_ms: Option<u64>,
    until_unix_ms: Option<u64>,
    limit: Option<u32>,
    offset: Option<u64>,
}

#[derive(Serialize)]
struct EventList {
    events: Vec<SecurityEvent>,
    limit: u32,
    offset: u64,
}

#[derive(Serialize)]
struct Statistics {
    total_events: u64,
    sampled_events: usize,
    recent_by_kind: HashMap<String, usize>,
    recent_by_severity: HashMap<String, usize>,
    note: &'static str,
}

/// Build an authenticated API router. Only /health is public.
pub fn build_router(store: SqliteEventStore, token: impl Into<Vec<u8>>) -> Router {
    let state = ApiState {
        token: Arc::new(token.into()),
        store: Arc::new(Mutex::new(store)),
        requests: Arc::new(Mutex::new(HashMap::new())),
    };
    Router::new()
        .route("/health", get(health))
        .route("/v1/events", post(ingest).get(list_events))
        .route("/v1/stats", get(statistics))
        .layer(axum::extract::DefaultBodyLimit::max(256 * 1024))
        .route_layer(middleware::from_fn_with_state(state.clone(), authorize))
        .with_state(state)
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({"status":"ok","service":"redline-api"}))
}

async fn authorize(State(state): State<ApiState>, request: Request<Body>, next: Next) -> Response {
    let supplied = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .unwrap_or("")
        .as_bytes();
    let expected = state.token.as_slice();
    if expected.is_empty()
        || supplied.len() != expected.len()
        || !bool::from(supplied.ct_eq(expected))
    {
        return error(StatusCode::UNAUTHORIZED, "unauthorized");
    }

    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|v| v.0.ip())
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    let now = Instant::now();
    let allowed = match state.requests.lock() {
        Ok(mut map) => {
            let queue = map.entry(peer).or_default();
            while queue
                .front()
                .is_some_and(|t| now.duration_since(*t) >= WINDOW)
            {
                queue.pop_front();
            }
            if queue.len() >= MAX_REQUESTS {
                false
            } else {
                queue.push_back(now);
                true
            }
        }
        Err(_) => return error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
    };
    if !allowed {
        return error(StatusCode::TOO_MANY_REQUESTS, "rate_limit_exceeded");
    }
    next.run(request).await
}

async fn ingest(
    State(state): State<ApiState>,
    Json(body): Json<IngestBody>,
) -> Result<Json<IngestResult>, Response> {
    if body.events.is_empty() || body.events.len() > MAX_BATCH {
        return Err(error(StatusCode::BAD_REQUEST, "invalid_batch_size"));
    }
    for event in &body.events {
        if event.validate().is_err() {
            return Err(error(StatusCode::BAD_REQUEST, "invalid_event"));
        }
    }
    let received = body.events.len();
    let mut store = state
        .store
        .lock()
        .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "store_unavailable"))?;
    let inserted = store
        .insert_batch(&body.events)
        .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "event_store_error"))?;
    Ok(Json(IngestResult {
        received,
        inserted,
        duplicates: received - inserted,
    }))
}

async fn list_events(
    State(state): State<ApiState>,
    Query(filters): Query<EventFilters>,
) -> Result<Json<EventList>, Response> {
    let kind = filters.kind.as_deref().map(parse_kind).transpose()?;
    let minimum_severity = filters
        .minimum_severity
        .as_deref()
        .map(parse_severity)
        .transpose()?;
    if filters
        .since_unix_ms
        .zip(filters.until_unix_ms)
        .is_some_and(|(a, b)| a > b)
    {
        return Err(error(StatusCode::BAD_REQUEST, "invalid_time_range"));
    }
    let query = EventQuery {
        integration_id: filters.integration_id,
        agent_id: filters.agent_id,
        session_id: filters.session_id,
        kind,
        minimum_severity,
        since_unix_ms: filters.since_unix_ms,
        until_unix_ms: filters.until_unix_ms,
        limit: filters.limit.unwrap_or(100).clamp(1, 500),
        offset: filters.offset.unwrap_or(0),
    };
    let store = state
        .store
        .lock()
        .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "store_unavailable"))?;
    let page = store
        .query(&query)
        .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "event_store_error"))?;
    Ok(Json(EventList {
        events: page.events,
        limit: page.limit,
        offset: page.offset,
    }))
}

async fn statistics(State(state): State<ApiState>) -> Result<Json<Statistics>, Response> {
    let store = state
        .store
        .lock()
        .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "store_unavailable"))?;
    let total_events = store
        .count()
        .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "event_store_error"))?;
    let page = store
        .query(&EventQuery {
            limit: 500,
            ..EventQuery::default()
        })
        .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "event_store_error"))?;
    let mut recent_by_kind = HashMap::new();
    let mut recent_by_severity = HashMap::new();
    for event in &page.events {
        *recent_by_kind
            .entry(kind_label(event.kind).to_owned())
            .or_insert(0) += 1;
        *recent_by_severity
            .entry(severity_label(event.severity).to_owned())
            .or_insert(0) += 1;
    }
    Ok(Json(Statistics {
        total_events,
        sampled_events: page.events.len(),
        recent_by_kind,
        recent_by_severity,
        note: "Breakdowns cover the latest 500 events; total_events covers the full store.",
    }))
}

fn parse_kind(s: &str) -> Result<EventKind, Response> {
    match s {
        "secret_detected" => Ok(EventKind::SecretDetected),
        "secret_observed" => Ok(EventKind::SecretObserved),
        "git_secret_changed" => Ok(EventKind::GitSecretChanged),
        "policy_decision" => Ok(EventKind::PolicyDecision),
        _ => Err(error(StatusCode::BAD_REQUEST, "invalid_event_kind")),
    }
}
fn parse_severity(s: &str) -> Result<Severity, Response> {
    match s {
        "info" => Ok(Severity::Info),
        "low" => Ok(Severity::Low),
        "medium" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        _ => Err(error(StatusCode::BAD_REQUEST, "invalid_severity")),
    }
}
fn kind_label(v: EventKind) -> &'static str {
    match v {
        EventKind::SecretDetected => "secret_detected",
        EventKind::SecretObserved => "secret_observed",
        EventKind::GitSecretChanged => "git_secret_changed",
        EventKind::PolicyDecision => "policy_decision",
    }
}
fn severity_label(v: Severity) -> &'static str {
    match v {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::to_bytes, http::Request};
    use redline_events::{
        EventData, EventOutcome, EventSource, CURRENT_SECURITY_EVENT_SCHEMA_VERSION,
    };
    use tower::ServiceExt;

    fn event(id: &str) -> SecurityEvent {
        SecurityEvent {
            schema_version: CURRENT_SECURITY_EVENT_SCHEMA_VERSION,
            event_id: id.into(),
            timestamp_unix_ms: 100,
            source: EventSource::Detection,
            kind: EventKind::SecretDetected,
            severity: Severity::High,
            outcome: EventOutcome::Observed,
            integration_id: "integration".into(),
            agent_id: Some("agent-a".into()),
            session_id: Some("session-a".into()),
            resource: "src/config.rs".into(),
            data: EventData::Detection {
                rule_id: "rule".into(),
                secret_kind: "credential".into(),
                confidence: "high".into(),
                fingerprint: "keyed-fingerprint".into(),
                line: 1,
                column: 1,
                catalogue_version: "test".into(),
            },
        }
    }

    #[tokio::test]
    async fn rejects_missing_token() {
        let app = build_router(
            SqliteEventStore::in_memory().unwrap(),
            b"test-token".to_vec(),
        );
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/v1/stats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn authenticated_client_can_ingest_and_filter() {
        let app = build_router(
            SqliteEventStore::in_memory().unwrap(),
            b"test-token".to_vec(),
        );
        let body = serde_json::json!({"events":[event("event-1")]}).to_string();
        let request = Request::builder()
            .method("POST")
            .uri("/v1/events")
            .header(AUTHORIZATION, "Bearer test-token")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(request).await.unwrap().status(),
            StatusCode::OK
        );
        let request = Request::builder()
            .uri("/v1/events?agent_id=agent-a&minimum_severity=high")
            .header(AUTHORIZATION, "Bearer test-token")
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 65536).await.unwrap();
        assert!(String::from_utf8(bytes.to_vec())
            .unwrap()
            .contains("event-1"));
    }

    #[tokio::test]
    async fn rejects_unknown_filter_values() {
        let app = build_router(
            SqliteEventStore::in_memory().unwrap(),
            b"test-token".to_vec(),
        );
        let request = Request::builder()
            .uri("/v1/events?minimum_severity=extreme")
            .header(AUTHORIZATION, "Bearer test-token")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.oneshot(request).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
    }
}
