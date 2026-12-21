//! Management REST API, version 1. All responses are JSON and contain only measured data.
//!
//! Security: every `/api/` route except health and the auth endpoints requires an administrator
//! session (see [`auth`]). TLS is not implemented yet, so the server binary still refuses to bind
//! the API to a non-loopback address.
pub mod account;
pub mod auth;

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
    pub auth: Arc<auth::Auth>,
    /// Static facts about this installation (listen addresses, TLS, hostname), set at startup.
    pub info: Arc<parking_lot::RwLock<serde_json::Value>>,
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
        .route("/api/v1/system", get(system))
        .route("/api/v1/auth/status", get(auth::status))
        .route("/api/v1/auth/login", post(auth::login))
        .route("/api/v1/auth/logout", post(auth::logout))
        .route("/api/v1/auth/setup", post(auth::setup))
        .route("/api/v1/auth/password", post(account::change_password))
        .route("/api/v1/auth/2fa", get(account::totp_status))
        .route("/api/v1/auth/2fa/begin", post(account::totp_begin))
        .route("/api/v1/auth/2fa/enable", post(account::totp_enable))
        .route("/api/v1/auth/2fa/disable", post(account::totp_disable))
        .route(
            "/api/v1/auth/viewer",
            get(account::viewer_status).post(account::viewer_set).delete(account::viewer_clear),
        )
        .route("/api/v1/tokens", get(account::tokens_list).post(account::token_create))
        .route("/api/v1/tokens/{id}", axum::routing::delete(account::token_delete))
        .route_layer(axum::middleware::from_fn_with_state(state.clone(), auth::guard))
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

async fn system(State(s): State<AppState>) -> Json<serde_json::Value> {
    let f = s.resolver.filter();
    let mut v = s.info.read().clone();
    if let Some(o) = v.as_object_mut() {
        o.insert("blocked_domains".into(), json!(f.blocked_domains()));
        o.insert("lists".into(), json!(f.lists().len()));
        o.insert("cache_enabled".into(), json!(s.resolver.cache_stats().is_some()));
    }
    Json(v)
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

    fn app_with(require_auth: bool) -> (Router, Storage) {
        let (r, s, _) = app_with_auth(require_auth);
        (r, s)
    }

    fn app_with_auth(require_auth: bool) -> (Router, Storage, Arc<auth::Auth>) {
        let mut fb = filter_engine::FilterBuilder::new();
        fb.add_list("L", "0.0.0.0 ads.test\n");
        let r = Arc::new(Resolver::new(&Config::default(), fb.build()));
        let storage = Storage::open_in_memory().unwrap();
        let a = Arc::new(auth::Auth::new(require_auth, 1, false));
        let state = AppState {
            resolver: r,
            storage: storage.clone(),
            started: Instant::now(),
            auth: a.clone(),
            info: Arc::new(parking_lot::RwLock::new(json!({}))),
        };
        (router(state), storage, a)
    }

    fn app() -> Router {
        app_with(false).0
    }

    async fn send(app: &Router, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
        let res = app.clone().oneshot(req).await.unwrap();
        let (status, headers) = (res.status(), res.headers().clone());
        let body = res.into_body().collect().await.unwrap().to_bytes();
        (status, headers, serde_json::from_slice(&body).unwrap())
    }

    async fn call(app: &Router, method: &str, uri: &str) -> (StatusCode, serde_json::Value) {
        let (s, _, v) = send(app, Request::builder().method(method).uri(uri).body(Body::empty()).unwrap()).await;
        (s, v)
    }

    fn login_req(pw: &str) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .body(Body::from(serde_json::to_vec(&json!({ "password": pw })).unwrap()))
            .unwrap()
    }

    #[tokio::test]
    async fn auth_flow() {
        let (app, storage) = app_with(true);
        // No password yet: protected routes say setup is required; health stays public.
        let (st, v) = call(&app, "GET", "/api/v1/dns/stats").await;
        assert_eq!((st, v["setup_required"].as_bool()), (StatusCode::UNAUTHORIZED, Some(true)));
        assert_eq!(call(&app, "GET", "/api/v1/health").await.0, StatusCode::OK);

        assert!(auth::hash_password("short").is_err());
        storage
            .set_admin_hash(&auth::hash_password("correct horse battery").unwrap(), 0)
            .unwrap();
        assert_eq!(send(&app, login_req("wrong password!")).await.0, StatusCode::UNAUTHORIZED);

        let (st, headers, v) = send(&app, login_req("correct horse battery")).await;
        assert_eq!(st, StatusCode::OK);
        let cookie = headers[axum::http::header::SET_COOKIE].to_str().unwrap();
        assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
        let token = v["token"].as_str().unwrap().to_string();

        let authed = |uri: &str, method: &str| {
            Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(send(&app, authed("/api/v1/dns/stats", "GET")).await.0, StatusCode::OK);
        let cookie_req = Request::builder()
            .uri("/api/v1/dns/stats")
            .header("cookie", format!("other=1; {}={token}", auth::COOKIE))
            .body(Body::empty())
            .unwrap();
        assert_eq!(send(&app, cookie_req).await.0, StatusCode::OK);

        // Cross-origin POST is rejected even with a valid session.
        let mut x = authed("/api/v1/cache/clear", "POST");
        x.headers_mut().insert("origin", "http://evil.example".parse().unwrap());
        x.headers_mut().insert("host", "127.0.0.1:8053".parse().unwrap());
        assert_eq!(send(&app, x).await.0, StatusCode::FORBIDDEN);

        // Changing the password invalidates existing sessions.
        storage
            .set_admin_hash(&auth::hash_password("another long secret").unwrap(), i64::MAX)
            .unwrap();
        assert_eq!(send(&app, authed("/api/v1/dns/stats", "GET")).await.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn the_read_only_login_can_look_but_not_touch() {
        let (app, storage) = app_with(true);
        storage
            .set_admin_hash(&auth::hash_password("correct horse battery").unwrap(), 0)
            .unwrap();
        let (_, _, v) = send(&app, login_req("correct horse battery")).await;
        let admin = v["token"].as_str().unwrap().to_string();
        let with = |tok: &str, uri: &str, method: &str, body: serde_json::Value| {
            Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        };
        // before it exists the password does nothing
        assert_eq!(send(&app, login_req("a viewer password")).await.0, StatusCode::UNAUTHORIZED);
        // the administrator creates it; it must differ from the administrator's
        let r = send(
            &app,
            with(
                &admin,
                "/api/v1/auth/viewer",
                "POST",
                json!({ "password": "correct horse battery" }),
            ),
        )
        .await;
        assert_eq!(r.0, StatusCode::BAD_REQUEST);
        assert_eq!(
            send(&app, with(&admin, "/api/v1/auth/viewer", "POST", json!({ "password": "short" })))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        let r = send(
            &app,
            with(&admin, "/api/v1/auth/viewer", "POST", json!({ "password": "a viewer password" })),
        )
        .await;
        assert_eq!(r.0, StatusCode::OK);

        let (st, _, v) = send(&app, login_req("a viewer password")).await;
        assert_eq!(st, StatusCode::OK);
        let viewer = v["token"].as_str().unwrap().to_string();
        let (_, _, status) = send(
            &app,
            Request::builder()
                .uri("/api/v1/auth/status")
                .header("authorization", format!("Bearer {viewer}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status["role"], "viewer");
        // it can look...
        assert_eq!(
            send(&app, with(&viewer, "/api/v1/dns/stats", "GET", json!({}))).await.0,
            StatusCode::OK
        );
        // ...but not change anything, not make tokens, and not read credentials or the other pages it is kept out of
        for (m, u) in [
            ("POST", "/api/v1/cache/clear"),
            ("POST", "/api/v1/auth/viewer"),
            ("DELETE", "/api/v1/auth/viewer"),
            ("GET", "/api/v1/tokens"),
            ("POST", "/api/v1/tokens"),
            ("GET", "/api/v1/auth/2fa"),
        ] {
            let (st, _, v) = send(&app, with(&viewer, u, m, json!({ "password": "another viewer pass" }))).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{m} {u}");
            assert_eq!(v["read_only"], true);
        }
        // the administrator still works, and the status says so
        assert_eq!(
            send(&app, with(&admin, "/api/v1/cache/clear", "POST", json!({}))).await.0,
            StatusCode::OK
        );
        // changing the read-only password signs the viewer out; removing it does too
        storage
            .set_viewer_hash(&auth::hash_password("changed viewer pass").unwrap(), i64::MAX)
            .unwrap();
        assert_eq!(
            send(&app, with(&viewer, "/api/v1/dns/stats", "GET", json!({}))).await.0,
            StatusCode::UNAUTHORIZED
        );
        let (_, _, v) = send(&app, login_req("changed viewer pass")).await;
        let viewer2 = v["token"].as_str().unwrap().to_string();
        // (i64::MAX in the future: a session made "now" is older, so the new login is refused as well)
        assert_eq!(
            send(&app, with(&viewer2, "/api/v1/dns/stats", "GET", json!({}))).await.0,
            StatusCode::UNAUTHORIZED
        );
        storage
            .set_viewer_hash(&auth::hash_password("changed viewer pass").unwrap(), 0)
            .unwrap();
        let (_, _, v) = send(&app, login_req("changed viewer pass")).await;
        let viewer3 = v["token"].as_str().unwrap().to_string();
        assert_eq!(
            send(&app, with(&viewer3, "/api/v1/dns/stats", "GET", json!({}))).await.0,
            StatusCode::OK
        );
        assert_eq!(
            send(&app, with(&admin, "/api/v1/auth/viewer", "DELETE", json!({}))).await.0,
            StatusCode::OK
        );
        assert_eq!(
            send(&app, with(&viewer3, "/api/v1/dns/stats", "GET", json!({}))).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(send(&app, login_req("changed viewer pass")).await.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn first_run_setup_with_code() {
        let (app, storage, a) = app_with_auth(true);
        let setup = |code: &str, pw: &str| {
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/setup")
                .body(Body::from(serde_json::to_vec(&json!({ "code": code, "password": pw })).unwrap()))
                .unwrap()
        };
        // Closed until the service opens it.
        assert_eq!(send(&app, setup("x", "long enough pw")).await.0, StatusCode::FORBIDDEN);
        let code = auth::generate_setup_code();
        assert_eq!(code.len(), 19);
        a.open_setup(code.clone(), None);
        assert_eq!(
            send(&app, setup("AAAA-BBBB-CCCC-DDDD", "long enough pw")).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(send(&app, setup(&code, "short")).await.0, StatusCode::BAD_REQUEST);
        // Code is accepted case-insensitively and without dashes.
        let (st, headers, _) = send(&app, setup(&code.replace('-', "").to_lowercase(), "long enough pw")).await;
        assert_eq!(st, StatusCode::OK);
        assert!(headers.contains_key(axum::http::header::SET_COOKIE));
        assert!(storage.admin_hash().unwrap().is_some());
        assert_eq!(send(&app, setup(&code, "another long pw")).await.0, StatusCode::CONFLICT);
        assert_eq!(send(&app, login_req("long enough pw")).await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn sessions_survive_a_restart() {
        let storage = Storage::open_in_memory().unwrap();
        storage.set_admin_hash(&auth::hash_password("long enough pw").unwrap(), 0).unwrap();
        let build = |st: &Storage| {
            let mut fb = filter_engine::FilterBuilder::new();
            fb.add_list("L", "0.0.0.0 ads.test\n");
            let r = Arc::new(Resolver::new(&Config::default(), fb.build()));
            let a = Arc::new(auth::Auth::new(true, 1, false).with_storage(st.clone()));
            router(AppState {
                resolver: r,
                storage: st.clone(),
                started: Instant::now(),
                auth: a,
                info: Arc::new(parking_lot::RwLock::new(json!({}))),
            })
        };
        let app = build(&storage);
        let (st, h, _) = send(&app, login_req("long enough pw")).await;
        assert_eq!(st, StatusCode::OK);
        let cookie = h
            .get(axum::http::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        // A new process (same database) accepts the same cookie.
        let app2 = build(&storage);
        let req = Request::builder()
            .uri("/api/v1/dns/stats")
            .header("cookie", &cookie)
            .body(Body::empty())
            .unwrap();
        assert_eq!(send(&app2, req).await.0, StatusCode::OK);
        // Logging out ends it everywhere.
        let out = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/logout")
            .header("cookie", &cookie)
            .body(Body::empty())
            .unwrap();
        send(&app2, out).await;
        let app3 = build(&storage);
        let req = Request::builder()
            .uri("/api/v1/dns/stats")
            .header("cookie", &cookie)
            .body(Body::empty())
            .unwrap();
        assert_eq!(send(&app3, req).await.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn login_is_throttled() {
        let (app, storage) = app_with(true);
        storage
            .set_admin_hash(&auth::hash_password("correct horse battery").unwrap(), 0)
            .unwrap();
        for _ in 0..5 {
            assert_eq!(send(&app, login_req("nope nope nope")).await.0, StatusCode::UNAUTHORIZED);
        }
        assert_eq!(
            send(&app, login_req("correct horse battery")).await.0,
            StatusCode::TOO_MANY_REQUESTS
        );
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

    #[tokio::test]
    async fn api_tokens_can_expire() {
        let (app, storage) = app_with(true);
        storage
            .set_admin_hash(&auth::hash_password("correct horse battery").unwrap(), 0)
            .unwrap();
        let (_, _, v) = send(&app, login_req("correct horse battery")).await;
        let admin = v["token"].as_str().unwrap().to_string();
        let call = |tok: &str, uri: &str, method: &str, body: serde_json::Value| {
            Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        };
        // out-of-range lifetimes are refused
        for d in [0, 3651] {
            let r = send(
                &app,
                call(
                    &admin,
                    "/api/v1/tokens",
                    "POST",
                    json!({ "name": "x", "scope": "read", "expires_days": d }),
                ),
            )
            .await;
            assert_eq!(r.0, StatusCode::BAD_REQUEST, "expires_days {d}");
        }
        // a token with a lifetime works and is listed with its end date
        let (st, _, v) = send(
            &app,
            call(
                &admin,
                "/api/v1/tokens",
                "POST",
                json!({ "name": "phone", "scope": "read", "expires_days": 30 }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let tok = v["token"].as_str().unwrap().to_string();
        assert_eq!(
            send(&app, call(&tok, "/api/v1/dns/stats", "GET", json!({}))).await.0,
            StatusCode::OK
        );
        let (_, _, list) = send(&app, call(&admin, "/api/v1/tokens", "GET", json!({}))).await;
        assert!(list.to_string().contains("expires_unix"));
        // once the end date has passed the same token is refused
        storage
            .token_add("old", &auth::token_hash("aer_oldoldold"), "read", 1, Some(2))
            .unwrap();
        let r = send(&app, call("aer_oldoldold", "/api/v1/dns/stats", "GET", json!({}))).await;
        assert_eq!(r.0, StatusCode::UNAUTHORIZED);
        assert!(r.2.to_string().contains("expired"));
    }
}
