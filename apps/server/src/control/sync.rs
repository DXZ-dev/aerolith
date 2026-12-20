//! Two servers, one set of rules: a second AEROLITH follows a main one, so blocklists, your rules,
//! device names, limits and profiles are set once. The follower pulls from the main server with a
//! read-only API token; the main server needs nothing extra.
//!
//! Only the shared part is copied (see `SyncExport`): never alert channels, tokens, listen
//! addresses, resolvers or the cache profile. The main server must be on a private address; its
//! certificate is usually self-signed, so it is accepted without a check, which is why the token
//! should be read-only and the link is limited to your own network.
use super::{bad, ApiError, Control, Ctl};
use aerolith_core::journal::now_unix;
use aerolith_core::settings::{SyncCfg, SyncExport};
use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::Duration;

#[derive(Default)]
struct State_ {
    last_try: i64,
    last_ok: i64,
    last_change: i64,
    last_hash: Option<u64>,
    last_error: Option<String>,
}

fn state() -> &'static parking_lot::Mutex<State_> {
    static S: OnceLock<parking_lot::Mutex<State_>> = OnceLock::new();
    S.get_or_init(Default::default)
}

fn hash(e: &SyncExport) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    serde_json::to_string(e).unwrap_or_default().hash(&mut h);
    h.finish()
}

/// The host of `https://host:port` when it is a private IP address (names are not accepted).
fn private_host(url: &str) -> Option<IpAddr> {
    let u = reqwest::Url::parse(url).ok()?;
    if u.scheme() != "https" {
        return None;
    }
    let ip: IpAddr = u.host_str()?.trim_matches(['[', ']']).parse().ok()?;
    crate::tls::is_private_client(ip).then_some(ip)
}

impl Control {
    fn sync_view(&self) -> serde_json::Value {
        let s = self.settings.lock();
        let st = state().lock();
        json!({
            "following": s.sync.as_ref().map(|c| json!({ "primary_url": c.primary_url, "every_min": c.every_min, "token_saved": !c.token.is_empty() })),
            "last_try_unix": (st.last_try > 0).then_some(st.last_try),
            "last_ok_unix": (st.last_ok > 0).then_some(st.last_ok),
            "last_change_unix": (st.last_change > 0).then_some(st.last_change),
            "last_error": st.last_error,
            "shares": "blocklists, your rules, local names, device names, limits and profiles, safe search, block answers",
            "never_shared": "alert channels, tokens, passwords, listen addresses, resolvers, cache profile",
        })
    }

    async fn set_sync(&self, b: SyncBody) -> Result<serde_json::Value, ApiError> {
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        if b.off.unwrap_or(false) {
            next.sync = None;
        } else {
            let url = b.primary_url.unwrap_or_default().trim().trim_end_matches('/').to_string();
            if private_host(&url).is_none() {
                return Err(bad("the main server must be given as https://<its private IP address>:8053"));
            }
            let token = match b.token.filter(|t| !t.is_empty()) {
                Some(t) => t,
                None => next
                    .sync
                    .as_ref()
                    .map(|c| c.token.clone())
                    .ok_or_else(|| bad("paste a read-only API token from the main server"))?,
            };
            next.sync = Some(SyncCfg {
                primary_url: url,
                token,
                every_min: b.every_min.unwrap_or(15),
            });
        }
        self.commit(next)?;
        *state().lock() = State_::default();
        self.journal(
            "sync",
            "set",
            if self.settings.lock().sync.is_some() {
                "following another AEROLITH server"
            } else {
                "stopped following another server"
            },
            None,
            None,
        );
        Ok(self.sync_view())
    }

    /// Fetches the main server's shared settings and applies them when they changed.
    pub(super) async fn sync_now(&self) -> Result<bool, String> {
        let cfg = self
            .settings
            .lock()
            .sync
            .clone()
            .ok_or("this server is not following another one")?;
        state().lock().last_try = now_unix();
        let result = self.sync_pull(&cfg).await;
        let mut st = state().lock();
        match &result {
            Ok(changed) => {
                st.last_ok = now_unix();
                st.last_error = None;
                if *changed {
                    st.last_change = now_unix();
                }
            }
            // The token must never end up in the message.
            Err(e) => st.last_error = Some(e.replace(&cfg.token, "***")),
        }
        result
    }

    async fn sync_pull(&self, cfg: &SyncCfg) -> Result<bool, String> {
        private_host(&cfg.primary_url).ok_or("the main server must have a private IP address")?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(true)
            .build()
            .map_err(|e| e.to_string())?;
        let resp = client
            .get(format!("{}/api/v1/sync/export", cfg.primary_url))
            .bearer_auth(&cfg.token)
            .send()
            .await
            .map_err(|e| format!("could not reach the main server: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("the main server answered {} (is the token valid?)", resp.status()));
        }
        let body = resp.bytes().await.map_err(|e| e.to_string())?;
        if body.len() > 8 << 20 {
            return Err("the main server's settings are too large".into());
        }
        let export: SyncExport = serde_json::from_slice(&body).map_err(|e| format!("not a valid export (different version?): {e}"))?;
        let h = hash(&export);
        if state().lock().last_hash == Some(h) {
            return Ok(false);
        }
        {
            let _op = self.ops.lock().await;
            let mut next = self.settings.lock().clone();
            next.import_shared(export);
            self.commit(next).map_err(|e| e.1)?;
        }
        state().lock().last_hash = Some(h);
        self.rebuild_filter().await;
        self.apply_local();
        self.apply_protect();
        self.apply_family();
        self.refresh_policies();
        self.evaluate_auto();
        self.refresh_lists(true).await;
        self.journal("sync", "applied", &format!("settings copied from {}", cfg.primary_url), None, None);
        Ok(true)
    }
}

#[derive(Deserialize)]
struct SyncBody {
    primary_url: Option<String>,
    token: Option<String>,
    every_min: Option<u32>,
    off: Option<bool>,
}

pub(super) fn routes() -> Router<Ctl> {
    Router::new()
        .route(
            "/api/v1/sync/export",
            get(|State(c): State<Ctl>| async move { Json(c.settings.lock().export_shared()) }),
        )
        .route(
            "/api/v1/sync",
            get(|State(c): State<Ctl>| async move { Json(c.sync_view()) })
                .put(|State(c): State<Ctl>, Json(b): Json<SyncBody>| async move { c.set_sync(b).await.map(Json) }),
        )
        .route(
            "/api/v1/sync/now",
            post(|State(c): State<Ctl>| async move {
                match c.sync_now().await {
                    Ok(changed) => Ok(Json(json!({ "ok": true, "changed": changed }))),
                    Err(e) => Err(bad(e)),
                }
            }),
        )
}

pub(super) fn spawn(ctl: Ctl) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(40)).await;
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        loop {
            tick.tick().await;
            let due = ctl
                .settings
                .lock()
                .sync
                .as_ref()
                .is_some_and(|c| now_unix() - state().lock().last_try >= i64::from(c.every_min) * 60);
            if due {
                if let Err(e) = ctl.sync_now().await {
                    tracing::warn!(error = %e, "sync with the main server failed");
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_private_https_addresses_are_followed() {
        assert!(private_host("https://192.168.1.10:8053").is_some());
        assert!(private_host("https://10.0.0.2").is_some());
        assert!(private_host("http://192.168.1.10:8053").is_none(), "https only");
        assert!(private_host("https://8.8.8.8:8053").is_none(), "public");
        assert!(private_host("https://example.com").is_none(), "names are not accepted");
    }

    #[test]
    fn export_round_trips_and_leaves_secrets_out() {
        let mut a = aerolith_core::settings::Settings {
            custom_rules: "||x.example^".into(),
            alerts: Some(aerolith_core::settings::Alerts {
                telegram_token: Some("SECRET".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        a.device_names.insert("aa:bb:cc:dd:ee:ff".into(), "TV".into());
        let json = serde_json::to_string(&a.export_shared()).unwrap();
        assert!(!json.contains("SECRET"));
        let mut b = aerolith_core::settings::Settings::default();
        b.import_shared(serde_json::from_str(&json).unwrap());
        assert_eq!((b.custom_rules.as_str(), b.device_names.len()), ("||x.example^", 1));
        assert!(b.alerts.is_none(), "alert channels stay local");
    }
}
