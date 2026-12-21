//! Account security: change the password, API tokens and two-step login (TOTP).
use crate::auth::{self, hash_password, session_response, token_from, verify_password};
use crate::AppState;
use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::json;
use sha1::Sha1;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    let (mut out, mut acc, mut bits) = (String::new(), 0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let (mut out, mut acc, mut bits) = (vec![], 0u32, 0u32);
    for c in s.trim_end_matches('=').bytes() {
        let v = B32.iter().position(|&x| x == c.to_ascii_uppercase())? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// RFC 6238 / RFC 4226 code for the 30-second step containing `unix`.
pub fn totp_code(secret: &[u8], unix: u64, digits: u32) -> u32 {
    let counter = (unix / 30).to_be_bytes();
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("any key length");
    mac.update(&counter);
    let h = mac.finalize().into_bytes();
    let o = (h[19] & 0xf) as usize;
    let n = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]);
    n % 10u32.pow(digits)
}

/// Accepts the current code and one step either side (clock drift).
pub fn verify_totp(secret_b32: &str, code: &str, unix: u64) -> bool {
    let Some(secret) = base32_decode(secret_b32) else { return false };
    let Ok(c) = code.trim().replace(' ', "").parse::<u32>() else {
        return false;
    };
    (-1i64..=1).any(|d| totp_code(&secret, (unix as i64 + d * 30).max(0) as u64, 6) == c)
}

fn client_ip(req: &Request) -> IpAddr {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

fn e(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "error": msg }))).into_response()
}

fn via_token(h: &HeaderMap) -> bool {
    token_from(h).is_some_and(|t| t.starts_with("aer_"))
}

#[derive(Deserialize)]
pub struct PasswordBody {
    current: String,
    new: String,
}

/// Change the password. Every other session ends; the caller gets a new one.
pub async fn change_password(State(s): State<AppState>, req: Request) -> Response {
    let ip = client_ip(&req);
    if via_token(req.headers()) {
        return e(StatusCode::FORBIDDEN, "the password cannot be changed with an API token");
    }
    if s.auth.throttled(ip) {
        return e(StatusCode::TOO_MANY_REQUESTS, "too many failed attempts; try again in 5 minutes");
    }
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), 4096).await else {
        return e(StatusCode::BAD_REQUEST, "request too large");
    };
    let Ok(b) = serde_json::from_slice::<PasswordBody>(&bytes) else {
        return e(StatusCode::BAD_REQUEST, "expected {current, new}");
    };
    let Ok(Some((phc, _))) = s.storage.admin_hash() else {
        return e(StatusCode::UNAUTHORIZED, "no administrator password");
    };
    let cur = b.current.clone();
    if !tokio::task::spawn_blocking(move || verify_password(&cur, &phc))
        .await
        .unwrap_or(false)
    {
        s.auth.record_failure(ip);
        return e(StatusCode::UNAUTHORIZED, "the current password is wrong");
    }
    let new = b.new;
    let phc = match tokio::task::spawn_blocking(move || hash_password(&new)).await {
        Ok(Ok(p)) => p,
        Ok(Err(m)) => return e(StatusCode::BAD_REQUEST, &m),
        Err(_) => return e(StatusCode::INTERNAL_SERVER_ERROR, "hashing failed"),
    };
    if s.storage.set_admin_hash(&phc, aerolith_core::journal::now_unix()).is_err() {
        return e(StatusCode::INTERNAL_SERVER_ERROR, "storage error");
    }
    journal(&s, "change_password", "changed in the web interface");
    session_response(&s, ip, false)
}

/// Whether a read-only login exists (never its password).
pub async fn viewer_status(State(s): State<AppState>) -> Response {
    Json(json!({ "set": matches!(s.storage.viewer_hash(), Ok(Some(_))) })).into_response()
}

/// Sets or replaces the password of the read-only login. Everyone signed in with the old one is signed out.
pub async fn viewer_set(State(s): State<AppState>, headers: HeaderMap, Json(b): Json<PwBody>) -> Response {
    if via_token(&headers) {
        return e(StatusCode::FORBIDDEN, "not available with an API token");
    }
    if let Ok(Some((admin, _))) = s.storage.admin_hash() {
        let pw = b.password.clone();
        if tokio::task::spawn_blocking(move || verify_password(&pw, &admin))
            .await
            .unwrap_or(false)
        {
            return e(StatusCode::BAD_REQUEST, "use a different password from the administrator's");
        }
    }
    let pw = b.password;
    let phc = match tokio::task::spawn_blocking(move || hash_password(&pw)).await {
        Ok(Ok(p)) => p,
        Ok(Err(m)) => return e(StatusCode::BAD_REQUEST, &m),
        Err(_) => return e(StatusCode::INTERNAL_SERVER_ERROR, "hashing failed"),
    };
    if s.storage.set_viewer_hash(&phc, aerolith_core::journal::now_unix()).is_err() {
        return e(StatusCode::INTERNAL_SERVER_ERROR, "storage error");
    }
    journal(&s, "set_viewer_password", "read-only login created or changed");
    Json(json!({ "ok": true })).into_response()
}

pub async fn viewer_clear(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if via_token(&headers) {
        return e(StatusCode::FORBIDDEN, "not available with an API token");
    }
    let _ = s.storage.clear_viewer();
    journal(&s, "clear_viewer_password", "read-only login removed");
    Json(json!({ "ok": true })).into_response()
}

fn journal(s: &AppState, action: &'static str, reason: &'static str) {
    let _ = s.storage.record_change(
        aerolith_core::journal::NewChange {
            component: "auth",
            action,
            reason,
            previous_state: None,
            new_state: None,
        },
        aerolith_core::journal::ChangeStatus::Applied,
    );
}

// ----- two-step login -----

pub async fn totp_status(State(s): State<AppState>) -> Response {
    let on = matches!(s.storage.totp_get(), Ok(Some((_, true))));
    Json(json!({ "enabled": on })).into_response()
}

/// Makes a new secret (not active until a code from the app is confirmed).
pub async fn totp_begin(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if via_token(&headers) {
        return e(StatusCode::FORBIDDEN, "not available with an API token");
    }
    if matches!(s.storage.totp_get(), Ok(Some((_, true)))) {
        return e(StatusCode::CONFLICT, "two-step login is already on; turn it off first");
    }
    let secret = base32_encode(&rand::random::<[u8; 20]>());
    if s.storage.totp_set(&secret, false).is_err() {
        return e(StatusCode::INTERNAL_SERVER_ERROR, "storage error");
    }
    let uri = format!("otpauth://totp/AEROLITH:admin?secret={secret}&issuer=AEROLITH&algorithm=SHA1&digits=6&period=30");
    Json(json!({ "secret": secret, "uri": uri })).into_response()
}

#[derive(Deserialize)]
pub struct CodeBody {
    pub code: String,
}

pub async fn totp_enable(State(s): State<AppState>, headers: HeaderMap, Json(b): Json<CodeBody>) -> Response {
    if via_token(&headers) {
        return e(StatusCode::FORBIDDEN, "not available with an API token");
    }
    let Ok(Some((secret, _))) = s.storage.totp_get() else {
        return e(StatusCode::BAD_REQUEST, "start the setup first");
    };
    if !verify_totp(&secret, &b.code, aerolith_core::journal::now_unix() as u64) {
        return e(StatusCode::UNAUTHORIZED, "that code is not right; check the time on your phone");
    }
    let _ = s.storage.totp_set(&secret, true);
    journal(&s, "enable_two_step", "turned on in the web interface");
    Json(json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
pub struct PwBody {
    pub password: String,
}

pub async fn totp_disable(State(s): State<AppState>, headers: HeaderMap, Json(b): Json<PwBody>) -> Response {
    if via_token(&headers) {
        return e(StatusCode::FORBIDDEN, "not available with an API token");
    }
    let Ok(Some((phc, _))) = s.storage.admin_hash() else {
        return e(StatusCode::UNAUTHORIZED, "no administrator password");
    };
    if !tokio::task::spawn_blocking(move || verify_password(&b.password, &phc))
        .await
        .unwrap_or(false)
    {
        return e(StatusCode::UNAUTHORIZED, "wrong password");
    }
    let _ = s.storage.totp_delete();
    journal(&s, "disable_two_step", "turned off in the web interface");
    Json(json!({ "ok": true })).into_response()
}

// ----- API tokens -----

pub async fn tokens_list(State(s): State<AppState>) -> Response {
    match s.storage.token_list() {
        Ok(t) => Json(json!({ "tokens": t })).into_response(),
        Err(_) => e(StatusCode::INTERNAL_SERVER_ERROR, "storage error"),
    }
}

#[derive(Deserialize)]
pub struct NewToken {
    name: String,
    scope: String,
    /// Days until the token stops working (1 to 3650). Omitted: it does not expire.
    #[serde(default)]
    expires_days: Option<u32>,
}

pub async fn token_create(State(s): State<AppState>, headers: HeaderMap, Json(b): Json<NewToken>) -> Response {
    if via_token(&headers) {
        return e(StatusCode::FORBIDDEN, "an API token cannot create tokens");
    }
    let name: String = b.name.trim().chars().take(60).collect();
    if name.is_empty() || !matches!(b.scope.as_str(), "read" | "admin") {
        return e(StatusCode::BAD_REQUEST, "give the token a name and a scope (read or admin)");
    }
    if b.expires_days.is_some_and(|d| !(1..=3650).contains(&d)) {
        return e(StatusCode::BAD_REQUEST, "expires_days must be between 1 and 3650");
    }
    if s.storage.token_list().map(|t| t.len()).unwrap_or(0) >= 20 {
        return e(StatusCode::BAD_REQUEST, "at most 20 tokens");
    }
    let token = format!(
        "aer_{}",
        rand::random::<[u8; 32]>().iter().map(|x| format!("{x:02x}")).collect::<String>()
    );
    let now = aerolith_core::journal::now_unix();
    let expires = b.expires_days.map(|d| now + i64::from(d) * 86_400);
    match s.storage.token_add(&name, &auth::token_hash(&token), &b.scope, now, expires) {
        Ok(id) => {
            journal(&s, "create_api_token", "created in the web interface");
            Json(json!({ "id": id, "token": token, "note": "Copy it now: it is not shown again." })).into_response()
        }
        Err(_) => e(StatusCode::INTERNAL_SERVER_ERROR, "storage error"),
    }
}

pub async fn token_delete(State(s): State<AppState>, Path(id): Path<i64>) -> Response {
    match s.storage.token_delete(id) {
        Ok(true) => {
            journal(&s, "revoke_api_token", "revoked in the web interface");
            Json(json!({ "ok": true })).into_response()
        }
        Ok(false) => e(StatusCode::NOT_FOUND, "no such token"),
        Err(_) => e(StatusCode::INTERNAL_SERVER_ERROR, "storage error"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_matches_the_rfc_6238_vectors() {
        let secret = b"12345678901234567890";
        assert_eq!(totp_code(secret, 59, 8), 94287082);
        assert_eq!(totp_code(secret, 1111111109, 8), 7081804);
        assert_eq!(totp_code(secret, 20000000000, 8), 65353130);
    }

    #[test]
    fn base32_round_trips_and_codes_verify_with_drift() {
        let raw = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20];
        let b = base32_encode(&raw);
        assert_eq!(base32_decode(&b).unwrap(), raw);
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        let now = 1_700_000_000u64;
        let c = totp_code(&raw, now, 6);
        let code = format!("{c:06}");
        assert!(verify_totp(&b, &code, now));
        assert!(verify_totp(&b, &code, now + 30), "one step later still accepted");
        assert!(!verify_totp(&b, &code, now + 120), "two minutes later is not");
        assert!(!verify_totp(&b, "000000", now) || c == 0);
    }
}
