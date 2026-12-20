//! Everyday controls for a household: pause the internet (one device or everyone), ready-made
//! profiles for a device (bedtime, school, work, guest) and turning the blocklists off for one
//! device that needs it.
//!
//! All of it works through DNS: a paused device cannot look up new names, but anything it already
//! resolved, or any app that uses its own secure DNS, keeps working until it expires.
use super::{bad, ApiError, Control, Ctl};
use aerolith_core::journal::now_unix;
use aerolith_core::settings::{valid_device_key, Schedule};
use axum::extract::State;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

struct Preset {
    id: &'static str,
    title: &'static str,
    text: &'static str,
    blocked: &'static [&'static str],
    /// (days 0=Monday.., from minute, to minute); `None` = always
    schedule: Option<(&'static [u8], u16, u16)>,
}

const ALL_DAYS: &[u8] = &[0, 1, 2, 3, 4, 5, 6];
const WEEKDAYS: &[u8] = &[0, 1, 2, 3, 4];

const PRESETS: &[Preset] = &[
    Preset {
        id: "bedtime",
        title: "Bedtime",
        text: "Games, social networks, videos and streaming are blocked every night from 21:00 to 07:00.",
        blocked: &["gaming", "social", "video", "streaming"],
        schedule: Some((ALL_DAYS, 21 * 60, 7 * 60)),
    },
    Preset {
        id: "school",
        title: "School hours",
        text: "Games, social networks, videos and streaming are blocked Monday to Friday from 08:00 to 15:00.",
        blocked: &["gaming", "social", "video", "streaming"],
        schedule: Some((WEEKDAYS, 8 * 60, 15 * 60)),
    },
    Preset {
        id: "work",
        title: "Work focus",
        text: "Games, social networks and streaming are blocked Monday to Friday from 09:00 to 18:00.",
        blocked: &["gaming", "social", "streaming"],
        schedule: Some((WEEKDAYS, 9 * 60, 18 * 60)),
    },
    Preset {
        id: "guest",
        title: "Guest",
        text: "No large downloads or updates, so a visitor cannot use up the line.",
        blocked: &["downloads"],
        schedule: None,
    },
];

/// Addresses of the devices behind `keys` (a MAC may have an IPv4 and several IPv6 addresses).
fn ips_for(keys: impl Iterator<Item = impl AsRef<str>>) -> HashSet<IpAddr> {
    let mut hosts = crate::insight::arp_table();
    hosts.extend(crate::insight::ndp_table());
    let mut out = HashSet::new();
    for k in keys {
        let k = k.as_ref();
        match k.parse::<IpAddr>() {
            Ok(ip) => {
                out.insert(ip);
            }
            Err(_) => out.extend(hosts.iter().filter(|n| n.mac == k).map(|n| n.ip)),
        }
    }
    out
}

fn clean_key(k: &str) -> Result<String, ApiError> {
    let k = k.trim().to_lowercase();
    if valid_device_key(&k) {
        Ok(k)
    } else {
        Err(bad("choose a device (MAC or IP address)"))
    }
}

impl Control {
    /// Pushes the pauses and the "no blocklists" devices to the resolver, and forgets pauses that ended.
    pub(super) fn apply_family(&self) {
        let now = now_unix();
        let (pauses, off) = {
            let s = self.settings.lock();
            (s.pauses.clone(), s.filter_off.clone())
        };
        if pauses.values().any(|u| *u <= now) {
            let mut next = self.settings.lock().clone();
            next.pauses.retain(|_, u| *u > now);
            let _ = self.commit(next);
        }
        let all_until = pauses.get("*").copied().filter(|u| *u > now).unwrap_or(0);
        let mut per_ip: HashMap<IpAddr, i64> = HashMap::new();
        for (k, u) in pauses.iter().filter(|(k, u)| k.as_str() != "*" && **u > now) {
            for ip in ips_for(std::iter::once(k)) {
                per_ip.insert(ip, *u);
            }
        }
        // quarantined devices stay blocked until approved (far in the future = no expiry)
        let quarantined = self.settings.lock().quarantined.clone();
        for ip in ips_for(quarantined.iter()) {
            per_ip.insert(ip, i64::MAX / 2);
        }
        self.resolver.set_paused(per_ip, all_until);
        self.resolver.set_filter_off(ips_for(off.iter()));
    }

    pub(super) async fn pause(&self, key: Option<String>, minutes: u32) -> Result<serde_json::Value, ApiError> {
        if !(1..=24 * 60).contains(&minutes) {
            return Err(bad("pause between 1 minute and 24 hours"));
        }
        let key = match key.as_deref().map(str::trim).filter(|k| !k.is_empty() && *k != "*") {
            Some(k) => clean_key(k)?,
            None => "*".to_string(),
        };
        let until = now_unix() + i64::from(minutes) * 60;
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        next.pauses.insert(key.clone(), until);
        self.commit(next)?;
        self.apply_family();
        let who = if key == "*" { "everyone".to_string() } else { key.clone() };
        self.journal(
            "family",
            "pause",
            &format!("internet paused for {who} for {minutes} minutes"),
            None,
            Some(&until.to_string()),
        );
        Ok(json!({ "ok": true, "until_unix": until }))
    }

    pub(super) async fn resume(&self, key: Option<String>) -> Result<serde_json::Value, ApiError> {
        let key = match key.as_deref().map(str::trim).filter(|k| !k.is_empty() && *k != "*") {
            Some(k) => Some(clean_key(k)?),
            None => None,
        };
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        let removed = match &key {
            Some(k) => next.pauses.remove(k).is_some(),
            None => {
                let any = !next.pauses.is_empty();
                next.pauses.clear();
                any
            }
        };
        if removed {
            self.commit(next)?;
            self.apply_family();
            self.journal(
                "family",
                "resume",
                &format!("internet resumed for {}", key.as_deref().unwrap_or("everyone")),
                None,
                None,
            );
        }
        Ok(json!({ "ok": true, "was_paused": removed }))
    }

    async fn set_filter(&self, key: String, off: bool) -> Result<serde_json::Value, ApiError> {
        let key = clean_key(&key)?;
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        let was = next.filter_off.contains(&key);
        next.filter_off.retain(|k| *k != key);
        if off {
            next.filter_off.push(key.clone());
        }
        self.commit(next)?;
        self.apply_family();
        if was != off {
            self.journal(
                "family",
                "device_filter",
                &format!("blocklists {} for device {key}", if off { "turned off" } else { "turned back on" }),
                Some(if was { "off" } else { "on" }),
                Some(if off { "off" } else { "on" }),
            );
        }
        Ok(json!({ "ok": true }))
    }

    pub(super) async fn apply_preset(&self, key: String, preset: String) -> Result<serde_json::Value, ApiError> {
        let key = clean_key(&key)?;
        if preset == "none" {
            return self.set_device_policy(key, vec![], None, None).await;
        }
        let p = PRESETS.iter().find(|p| p.id == preset).ok_or_else(|| bad("unknown profile"))?;
        let schedule = p.schedule.map(|(days, from, to)| Schedule {
            days: days.to_vec(),
            from_min: from,
            to_min: to,
        });
        self.set_device_policy(key, p.blocked.iter().map(|c| c.to_string()).collect(), None, schedule)
            .await
    }

    fn threat_status(&self) -> serde_json::Value {
        let s = self.settings.lock();
        let items: Vec<serde_json::Value> = super::THREAT_SET
            .iter()
            .filter_map(|n| super::CATALOG.iter().find(|c| c.0 == *n))
            .map(|(n, u, d, _, _)| json!({ "name": n, "description": d, "on": s.lists.iter().any(|l| l.url == *u && l.enabled) }))
            .collect();
        let on = items.iter().filter(|i| i["on"] == true).count();
        json!({ "lists": items, "all_on": on == items.len(), "on": on })
    }

    /// Adds the lists of the threat set that are not there yet; keeps going if one fails to download.
    async fn enable_threats(&self) -> serde_json::Value {
        let mut results = Vec::new();
        for n in super::THREAT_SET {
            let Some((name, url, ..)) = super::CATALOG.iter().find(|c| c.0 == *n) else {
                continue;
            };
            if self.settings.lock().lists.iter().any(|l| l.url == *url) {
                results.push(json!({ "name": name, "result": "already added" }));
                continue;
            }
            match self.add_list(name.to_string(), url.to_string()).await {
                Ok(_) => results.push(json!({ "name": name, "result": "added" })),
                Err(e) => results.push(json!({ "name": name, "result": "failed", "error": e.1 })),
            }
        }
        json!({ "results": results, "status": self.threat_status() })
    }

    fn family_view(&self) -> serde_json::Value {
        let now = now_unix();
        let s = self.settings.lock();
        json!({
            "presets": PRESETS.iter().map(|p| json!({
                "id": p.id, "title": p.title, "text": p.text, "blocked": p.blocked,
                "schedule": p.schedule.map(|(d, f, t)| json!({ "days": d, "from_min": f, "to_min": t })),
            })).collect::<Vec<_>>(),
            "pauses": s.pauses.iter().filter(|(_, u)| **u > now).collect::<std::collections::BTreeMap<_, _>>(),
            "filter_off": s.filter_off,
            "now_unix": now,
            "note": "Pausing works through DNS: new lookups fail, but connections that are already open and apps with their own secure DNS keep working until they finish.",
        })
    }
}

#[derive(Deserialize)]
struct PauseBody {
    key: Option<String>,
    minutes: u32,
}
#[derive(Deserialize)]
struct ResumeBody {
    key: Option<String>,
}
#[derive(Deserialize)]
struct FilterBody {
    key: String,
    off: bool,
}
#[derive(Deserialize)]
struct PresetBody {
    key: String,
    preset: String,
}

pub(super) fn routes() -> Router<Ctl> {
    Router::new()
        .route(
            "/api/v1/threat-protection",
            get(|State(c): State<Ctl>| async move { Json(c.threat_status()) })
                .post(|State(c): State<Ctl>| async move { Json(c.enable_threats().await) }),
        )
        .route("/api/v1/family", get(|State(c): State<Ctl>| async move { Json(c.family_view()) }))
        .route(
            "/api/v1/pause",
            post(|State(c): State<Ctl>, Json(b): Json<PauseBody>| async move { c.pause(b.key, b.minutes).await.map(Json) }),
        )
        .route(
            "/api/v1/resume",
            post(|State(c): State<Ctl>, Json(b): Json<ResumeBody>| async move { c.resume(b.key).await.map(Json) }),
        )
        .route(
            "/api/v1/devices/filter",
            put(|State(c): State<Ctl>, Json(b): Json<FilterBody>| async move { c.set_filter(b.key, b.off).await.map(Json) }),
        )
        .route(
            "/api/v1/devices/preset",
            post(|State(c): State<Ctl>, Json(b): Json<PresetBody>| async move { c.apply_preset(b.key, b.preset).await.map(Json) }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_are_valid_policies() {
        for p in PRESETS {
            assert!(
                p.blocked.iter().all(|c| aerolith_core::settings::POLICY_CATEGORIES.contains(c)),
                "{}",
                p.id
            );
            if let Some((d, f, t)) = p.schedule {
                assert!(
                    Schedule {
                        days: d.to_vec(),
                        from_min: f,
                        to_min: t
                    }
                    .valid(),
                    "{}",
                    p.id
                );
            }
        }
        // Bedtime runs past midnight and belongs to the day it started on.
        let b = Schedule {
            days: ALL_DAYS.to_vec(),
            from_min: 21 * 60,
            to_min: 7 * 60,
        };
        assert!(b.active(2, 23 * 60) && b.active(3, 6 * 60) && !b.active(3, 12 * 60));
    }

    #[test]
    fn keys_are_checked() {
        assert!(clean_key(" AA:BB:CC:DD:EE:FF ").is_ok());
        assert!(clean_key("192.168.1.9").is_ok());
        assert!(clean_key("my phone").is_err());
        assert!(clean_key("*").is_err());
    }
}
