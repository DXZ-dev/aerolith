//! Quarantine for new devices. When it is on, a device that appears on the network after AEROLITH has
//! learned the existing ones cannot look up names until you approve it. It works through DNS only: names the
//! device already knows keep working until they expire, and an app with its own secure DNS is not stopped.
use super::{bad, ApiError, Control, Ctl};
use aerolith_core::settings::valid_device_key;
use axum::extract::{Path, State};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
struct Switch {
    enabled: bool,
}

impl Control {
    fn quarantine_view(&self) -> Value {
        let s = self.settings.lock();
        let hosts = crate::insight::arp_table();
        json!({
            "enabled": s.quarantine,
            "devices": s.quarantined.iter().map(|m| {
                let ip = hosts.iter().find(|n| &n.mac == m).map(|n| n.ip.to_string());
                let maker = crate::insight::vendor(m).map(|v| v.0);
                json!({ "mac": m, "ip": ip, "maker": maker, "name": s.device_names.get(m) })
            }).collect::<Vec<_>>(),
            "note": "Works through DNS: a device in quarantine cannot look up new names. Names it already resolved keep working until they expire, and an app that uses its own secure DNS is not stopped. Devices that were on the network before you turned this on are never quarantined; a phone that uses a private (randomised) address can show up as new on each network.",
        })
    }

    async fn set_quarantine(&self, enabled: bool) -> Result<Value, ApiError> {
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        if next.quarantine == enabled {
            return Ok(self.quarantine_view());
        }
        next.quarantine = enabled;
        self.commit(next)?;
        self.apply_family();
        self.journal(
            "quarantine",
            "set",
            if enabled {
                "quarantine for new devices turned on"
            } else {
                "quarantine for new devices turned off (devices already waiting stay until approved)"
            },
            None,
            None,
        );
        Ok(self.quarantine_view())
    }

    /// Puts a device that has just appeared in quarantine (when the feature is on).
    pub(super) async fn quarantine_new(&self, mac: &str) -> bool {
        if !self.settings.lock().quarantine {
            return false;
        }
        self.add_quarantine(mac, "new device").await.unwrap_or(false)
    }

    /// Puts any device in quarantine by hand (for example one you do not trust). Returns whether it was added.
    async fn add_quarantine(&self, key: &str, why: &str) -> Result<bool, ApiError> {
        let key = key.trim().to_lowercase();
        if !valid_device_key(&key) {
            return Err(bad("not a device address"));
        }
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        if next.quarantined.contains(&key) {
            return Ok(false);
        }
        if next.quarantined.len() >= 256 {
            return Err(bad("too many devices in quarantine"));
        }
        next.quarantined.push(key.clone());
        self.commit(next)?;
        self.apply_family();
        self.journal("quarantine", "add", &format!("{why} {key} placed in quarantine"), None, None);
        Ok(true)
    }

    async fn approve(&self, mac: &str) -> Result<Value, ApiError> {
        let mac = mac.trim().to_lowercase();
        if !valid_device_key(&mac) {
            return Err(bad("not a device address"));
        }
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        let before = next.quarantined.len();
        next.quarantined.retain(|m| *m != mac);
        if next.quarantined.len() == before {
            return Err(bad("that device is not in quarantine"));
        }
        self.commit(next)?;
        self.apply_family();
        self.journal("quarantine", "approve", &format!("device {mac} approved"), None, None);
        Ok(self.quarantine_view())
    }

    async fn approve_all(&self) -> Result<Value, ApiError> {
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        let n = next.quarantined.len();
        next.quarantined.clear();
        self.commit(next)?;
        self.apply_family();
        if n > 0 {
            self.journal("quarantine", "approve_all", &format!("{n} device(s) approved"), None, None);
        }
        Ok(self.quarantine_view())
    }
}

pub(super) fn routes() -> Router<Ctl> {
    Router::new()
        .route(
            "/api/v1/quarantine",
            get(|State(c): State<Ctl>| async move { Json(c.quarantine_view()) }),
        )
        .route(
            "/api/v1/quarantine/enabled",
            put(|State(c): State<Ctl>, Json(b): Json<Switch>| async move { c.set_quarantine(b.enabled).await.map(Json) }),
        )
        .route(
            "/api/v1/quarantine/approve-all",
            post(|State(c): State<Ctl>| async move { c.approve_all().await.map(Json) }),
        )
        .route(
            "/api/v1/quarantine/{mac}/add",
            post(|State(c): State<Ctl>, Path(m): Path<String>| async move {
                c.add_quarantine(&m, "device").await?;
                Ok::<_, ApiError>(Json(c.quarantine_view()))
            }),
        )
        .route(
            "/api/v1/quarantine/{mac}/approve",
            post(|State(c): State<Ctl>, Path(m): Path<String>| async move { c.approve(&m).await.map(Json) }),
        )
}
