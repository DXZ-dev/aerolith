//! Management REST API, version 1. All responses are JSON and contain only measured data.
//!
//! Security: this router has no authentication yet, so the server binary refuses to bind it to a
//! non-loopback address (see `apps/server`). Remote access arrives with token auth + TLS (phase 4).
use aerolith_core::journal::{ChangeStatus, NewChange};
use aerolith_core::storage::Storage;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use dns_engine::Resolver;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use std::time::Instant;

#[derive(Clone)]
pub struct AppState {
    pub resolver: Arc<Resolver>,
    pub storage: Storage,
    pub started: Instant,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/health", get(health))
        .route("/api/v1/dns/stats", get(dns_stats))
        .route("/api/v1/dns/upstreams", get(upstreams))
        .route("/api/v1/cache/stats", get(cache_stats))
        .route("/api/v1/cache/clear", post(cache_clear))
        .route("/api/v1/filter/summary", get(filter_summary))
        .route("/api/v1/filter/explain", get(filter_explain))
        .route("/api/v1/journal", get(journal))
        .with_state(state)
}

struct ApiError(StatusCode, String);
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}
impl From<aerolith_core::Error> for ApiError {
    fn from(e: aerolith_core::Error) -> Self {
        tracing::error!(error = %e, "api storage error");
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal storage error".into())
    }
}

#[derive(Serialize)]
struct Health {
    status: &'static str,
    version: &'static str,
    uptime_secs: u64,
    healthy_upstreams: usize,
    total_upstreams: usize,
}

async fn health(State(s): State<AppState>) -> Json<Health> {
    let ups = s.resolver.upstreams().status();
    let healthy = ups.iter().filter(|u| u.healthy).count();
    Json(Health {
        status: if healthy > 0 { "ok" } else { "degraded" },
        version: aerolith_core::VERSION,
        uptime_secs: s.started.elapsed().as_secs(),
        healthy_upstreams: healthy,
        total_upstreams: ups.len(),
    })
}

async fn dns_stats(State(s): State<AppState>) -> impl IntoResponse {
    Json(s.resolver.stats())
}

async fn upstreams(State(s): State<AppState>) -> impl IntoResponse {
    Json(s.resolver.upstreams().status())
}

async fn cache_stats(State(s): State<AppState>) -> Response {
    match s.resolver.cache_stats() {
        Some(st) => Json(json!({ "enabled": true, "stats": st })).into_response(),
        None => Json(json!({ "enabled": false })).into_response(),
    }
}

async fn cache_clear(State(s): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    let before = s.resolver.cache_stats().map(|c| c.entries).unwrap_or(0);
    s.resolver.clear_cache();
    let prev = format!("{{\"entries\":{before}}}");
    s.storage.record_change(
        NewChange {
            component: "cache",
            action: "clear",
            reason: "requested via API",
            previous_state: Some(&prev),
            new_state: Some("{\"entries\":0}"),
        },
        ChangeStatus::Applied,
    )?;
    Ok(Json(json!({ "cleared_entries": before })))
}

async fn filter_summary(State(s): State<AppState>) -> impl IntoResponse {
    let f = s.resolver.filter();
    Json(json!({ "blocked_domains": f.blocked_domains(), "lists": f.lists() }))
}

#[derive(Deserialize)]
struct ExplainQ {
    domain: String,
}

async fn filter_explain(State(s): State<AppState>, Query(q): Query<ExplainQ>) -> Result<Json<serde_json::Value>, ApiError> {
    let Some(d) = filter_engine::parse::normalize_domain(&q.domain) else {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid domain".into()));
    };
    Ok(Json(json!({ "domain": d, "result": s.resolver.filter().decide(&d) })))
}

#[derive(Deserialize)]
struct JournalQ {
    limit: Option<u32>,
}

async fn journal(State(s): State<AppState>, Query(q): Query<JournalQ>) -> Result<Json<serde_json::Value>, ApiError> {
    let limit = q.limit.unwrap_or(50).min(500);
    Ok(Json(json!(s.storage.recent_changes(limit)?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aerolith_core::Config;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn app() -> Router {
        let mut fb = filter_engine::FilterBuilder::new();
        fb.add_list("L", "0.0.0.0 ads.test\n");
        let r = Arc::new(Resolver::new(&Config::default(), fb.build()));
        router(AppState {
            resolver: r,
            storage: Storage::open_in_memory().unwrap(),
            started: Instant::now(),
        })
    }

    async fn call(app: &Router, method: &str, uri: &str) -> (StatusCode, serde_json::Value) {
        let res = app
            .clone()
            .oneshot(Request::builder().method(method).uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn health_and_stats() {
        let app = app();
        let (st, v) = call(&app, "GET", "/api/v1/health").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["total_upstreams"], 2);
        let (_, v) = call(&app, "GET", "/api/v1/dns/stats").await;
        assert_eq!(v["queries"], 0);
        let (_, v) = call(&app, "GET", "/api/v1/dns/upstreams").await;
        assert!(v[0]["avg_latency_ms"].is_null(), "no fabricated latency before measurements");
    }

    #[tokio::test]
    async fn explain_and_validation() {
        let app = app();
        let (_, v) = call(&app, "GET", "/api/v1/filter/explain?domain=www.ads.test").await;
        assert_eq!(v["result"]["decision"], "block");
        assert_eq!(v["result"]["because"]["origin"]["list"], "L");
        let (st, _) = call(&app, "GET", "/api/v1/filter/explain?domain=bad%20name").await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn cache_clear_is_journaled() {
        let app = app();
        let (st, _) = call(&app, "POST", "/api/v1/cache/clear").await;
        assert_eq!(st, StatusCode::OK);
        let (_, v) = call(&app, "GET", "/api/v1/journal").await;
        assert_eq!(v[0]["component"], "cache");
        assert_eq!(v[0]["status"], "applied");
    }
}
