//! Administrator authentication: argon2id password hash in SQLite, random session tokens kept
//! in memory (HttpOnly + SameSite=Strict cookie, or `Authorization: Bearer`), per-IP login
//! throttling, and an Origin check on state-changing requests.
use crate::AppState;
use aerolith_core::journal::now_unix;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

pub const COOKIE: &str = "aerolith_session";
pub const MIN_PASSWORD_LEN: usize = 10;
const MAX_FAILURES: u32 = 5;
const FAILURE_WINDOW: Duration = Duration::from_secs(300);
/// API paths reachable without a session.
const PUBLIC: &[&str] = &["/api/v1/health", "/api/v1/auth/status", "/api/v1/auth/login", "/api/v1/auth/logout"];

pub fn hash_password(password: &str) -> Result<String, String> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(format!("password must have at least {MIN_PASSWORD_LEN} characters"));
    }
    let salt = SaltString::encode_b64(&rand::random::<[u8; 16]>()).map_err(|e| e.to_string())?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| e.to_string())
}

fn verify_password(password: &str, phc: &str) -> bool {
    PasswordHash::new(phc).is_ok_and(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
}

struct Session {
    created_unix: i64,
    expires: Instant,
}

pub struct Auth {
    required: bool,
    /// Add the `Secure` cookie attribute (when served over HTTPS).
    secure_cookie: bool,
    ttl: Duration,
    sessions: Mutex<HashMap<String, Session>>,
    failures: Mutex<HashMap<IpAddr, (u32, Instant)>>,
}

impl Auth {
    pub fn new(required: bool, session_hours: u32, secure_cookie: bool) -> Self {
        Self {
            required,
            secure_cookie,
            ttl: Duration::from_secs(session_hours as u64 * 3600),
            sessions: Mutex::default(),
            failures: Mutex::default(),
        }
    }

    pub fn required(&self) -> bool {
        self.required
    }

    fn new_session(&self) -> String {
        let token: String = rand::random::<[u8; 32]>().iter().map(|b| format!("{b:02x}")).collect();
        let mut s = self.sessions.lock();
        let now = Instant::now();
        s.retain(|_, v| v.expires > now);
        s.insert(
            token.clone(),
            Session {
                created_unix: now_unix(),
                expires: now + self.ttl,
            },
        );
        token
    }

    /// Valid when it exists, has not expired and was issued after the last password change.
    fn valid(&self, token: &str, password_updated: i64) -> bool {
        let s = self.sessions.lock();
        s.get(token)
            .is_some_and(|v| v.expires > Instant::now() && v.created_unix >= password_updated)
    }

    fn throttled(&self, ip: IpAddr) -> bool {
        let f = self.failures.lock();
        f.get(&ip)
            .is_some_and(|(n, since)| *n >= MAX_FAILURES && since.elapsed() < FAILURE_WINDOW)
    }

    fn record_failure(&self, ip: IpAddr) {
        let mut f = self.failures.lock();
        let e = f.entry(ip).or_insert((0, Instant::now()));
        if e.1.elapsed() >= FAILURE_WINDOW {
            *e = (0, Instant::now());
        }
        e.0 += 1;
    }
}

fn token_from(headers: &HeaderMap) -> Option<String> {
    if let Some(v) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(t) = v.strip_prefix("Bearer ") {
            return Some(t.trim().to_string());
        }
    }
    let cookies = headers.get(header::COOKIE)?.to_str().ok()?;
    cookies
        .split(';')
        .find_map(|c| c.trim().strip_prefix(&format!("{COOKIE}=")).map(str::to_string))
}

fn err(status: StatusCode, msg: &str, extra: serde_json::Value) -> Response {
    let mut body = json!({ "error": msg });
    if let (Some(b), Some(e)) = (body.as_object_mut(), extra.as_object()) {
        b.extend(e.clone());
    }
    (status, Json(body)).into_response()
}

/// Rejects cross-origin state-changing requests (defence in depth on top of SameSite=Strict).
fn origin_ok(req: &Request) -> bool {
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return true;
    }
    let Some(origin) = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let host = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    origin.split_once("://").map(|(_, h)| h) == Some(host)
}

pub async fn guard(State(s): State<AppState>, req: Request, next: Next) -> Response {
    if !origin_ok(&req) {
        return err(StatusCode::FORBIDDEN, "cross-origin request rejected", json!({}));
    }
    let path = req.uri().path();
    if !s.auth.required() || !path.starts_with("/api/") || PUBLIC.contains(&path) {
        return next.run(req).await;
    }
    let Ok(cred) = s.storage.admin_hash() else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "storage error", json!({}));
    };
    let Some((_, updated)) = cred else {
        return err(
            StatusCode::UNAUTHORIZED,
            "no administrator password has been set",
            json!({ "setup_required": true }),
        );
    };
    match token_from(req.headers()) {
        Some(t) if s.auth.valid(&t, updated) => next.run(req).await,
        _ => err(StatusCode::UNAUTHORIZED, "login required", json!({ "login_required": true })),
    }
}

pub async fn status(State(s): State<AppState>, headers: HeaderMap) -> Response {
    let cred = s.storage.admin_hash().ok().flatten();
    let authenticated = match (&cred, token_from(&headers)) {
        (Some((_, upd)), Some(t)) => s.auth.valid(&t, *upd),
        _ => false,
    };
    Json(json!({ "required": s.auth.required(), "password_set": cred.is_some(), "authenticated": authenticated })).into_response()
}

#[derive(Deserialize)]
struct LoginBody {
    password: String,
}

pub async fn login(State(s): State<AppState>, req: Request) -> Response {
    let ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    if s.auth.throttled(ip) {
        return err(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed attempts; try again in 5 minutes",
            json!({}),
        );
    }
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), 4096).await else {
        return err(StatusCode::BAD_REQUEST, "request too large", json!({}));
    };
    let Ok(body) = serde_json::from_slice::<LoginBody>(&bytes) else {
        return err(StatusCode::BAD_REQUEST, "expected JSON {\"password\": \"...\"}", json!({}));
    };
    let Ok(Some((phc, _))) = s.storage.admin_hash() else {
        return err(
            StatusCode::UNAUTHORIZED,
            "no administrator password has been set",
            json!({ "setup_required": true }),
        );
    };
    let ok = tokio::task::spawn_blocking(move || verify_password(&body.password, &phc))
        .await
        .unwrap_or(false);
    if !ok {
        s.auth.record_failure(ip);
        tracing::warn!(%ip, "failed administrator login");
        return err(StatusCode::UNAUTHORIZED, "wrong password", json!({}));
    }
    let token = s.auth.new_session();
    tracing::info!(%ip, "administrator logged in");
    let secure = if s.auth.secure_cookie { "; Secure" } else { "" };
    let cookie = format!(
        "{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{secure}",
        s.auth.ttl.as_secs()
    );
    let mut res = Json(json!({ "ok": true, "token": token })).into_response();
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        res.headers_mut().insert(header::SET_COOKIE, v);
    }
    res
}

pub async fn logout(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(t) = token_from(&headers) {
        s.auth.sessions.lock().remove(&t);
    }
    let mut res = Json(json!({ "ok": true })).into_response();
    res.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("aerolith_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
    );
    res
}
