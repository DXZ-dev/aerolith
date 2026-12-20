//! Device groups: name a set of devices once ("Kids", "Guests", "Cameras"), then pause them, give them a
//! profile or resume them in one step. A group is only a list of device keys; every action goes through the
//! same checks and the same change journal as acting on each device by hand.
use super::{bad, ApiError, Control, Ctl};
use aerolith_core::settings::valid_device_key;
use axum::extract::{Path, State};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
struct GroupBody {
    name: String,
    members: Vec<String>,
}
#[derive(Deserialize)]
struct PresetBody {
    preset: String,
}
#[derive(Deserialize)]
struct PauseBody {
    minutes: u32,
}

impl Control {
    fn groups_view(&self) -> Value {
        let s = self.settings.lock();
        json!({
            "groups": s.groups.iter().map(|(n, m)| json!({ "name": n, "members": m })).collect::<Vec<_>>(),
            "note": "A group only lists devices. Pause, profile and resume act on each member the same way as on a single device.",
        })
    }

    fn members(&self, name: &str) -> Result<Vec<String>, ApiError> {
        self.settings.lock().groups.get(name).cloned().ok_or_else(|| bad("no such group"))
    }

    async fn save_group(&self, b: GroupBody) -> Result<Value, ApiError> {
        let name = b.name.trim().to_string();
        let mut members: Vec<String> = b
            .members
            .iter()
            .map(|k| k.trim().to_lowercase())
            .filter(|k| !k.is_empty())
            .collect();
        members.sort();
        members.dedup();
        if let Some(k) = members.iter().find(|k| !valid_device_key(k)) {
            return Err(bad(format!("“{k}” is not a device (MAC or IP address)")));
        }
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        next.groups.insert(name.clone(), members.clone());
        self.commit(next)?;
        self.journal(
            "groups",
            "save",
            &format!("group “{name}” has {} device(s)", members.len()),
            None,
            None,
        );
        Ok(self.groups_view())
    }

    async fn delete_group(&self, name: &str) -> Result<Value, ApiError> {
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        if next.groups.remove(name).is_none() {
            return Err(bad("no such group"));
        }
        self.commit(next)?;
        self.journal("groups", "delete", &format!("group “{name}” removed"), None, None);
        Ok(self.groups_view())
    }

    async fn group_preset(&self, name: &str, preset: String) -> Result<Value, ApiError> {
        let members = self.members(name)?;
        for k in &members {
            self.apply_preset(k.clone(), preset.clone()).await?;
        }
        Ok(json!({ "ok": true, "devices": members.len() }))
    }

    async fn group_pause(&self, name: &str, minutes: u32) -> Result<Value, ApiError> {
        let members = self.members(name)?;
        for k in &members {
            self.pause(Some(k.clone()), minutes).await?;
        }
        Ok(json!({ "ok": true, "devices": members.len() }))
    }

    async fn group_resume(&self, name: &str) -> Result<Value, ApiError> {
        let members = self.members(name)?;
        for k in &members {
            self.resume(Some(k.clone())).await?;
        }
        Ok(json!({ "ok": true, "devices": members.len() }))
    }
}

pub(super) fn routes() -> Router<Ctl> {
    Router::new()
        .route(
            "/api/v1/groups",
            get(|State(c): State<Ctl>| async move { Json(c.groups_view()) })
                .put(|State(c): State<Ctl>, Json(b): Json<GroupBody>| async move { c.save_group(b).await.map(Json) }),
        )
        .route(
            "/api/v1/groups/{name}",
            delete(|State(c): State<Ctl>, Path(n): Path<String>| async move { c.delete_group(&n).await.map(Json) }),
        )
        .route(
            "/api/v1/groups/{name}/preset",
            post(
                |State(c): State<Ctl>, Path(n): Path<String>, Json(b): Json<PresetBody>| async move {
                    c.group_preset(&n, b.preset).await.map(Json)
                },
            ),
        )
        .route(
            "/api/v1/groups/{name}/pause",
            post(|State(c): State<Ctl>, Path(n): Path<String>, Json(b): Json<PauseBody>| async move {
                c.group_pause(&n, b.minutes).await.map(Json)
            }),
        )
        .route(
            "/api/v1/groups/{name}/resume",
            post(|State(c): State<Ctl>, Path(n): Path<String>| async move { c.group_resume(&n).await.map(Json) }),
        )
}
