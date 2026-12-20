//! Automatic profiles: what a device is doing right now, read from its DNS lookups of known
//! services, and rules that change what is blocked while it does it.
//!
//! Honest limits: this is inference. A device that looked up Steam a few minutes ago is very likely
//! gaming, but DNS cannot see traffic, and apps that cache answers or use their own secure DNS
//! may look quieter than they are. Blocking only affects new lookups; open connections go on.
use super::{bad, ApiError, Control, Ctl};
use aerolith_core::journal::now_unix;
use aerolith_core::settings::AutoProfile;
use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use dns_engine::clients::{Category, ClientStats};
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::Duration;

/// Minutes of lookups that count as "now".
pub const WINDOW_MIN: u32 = 10;
/// Lookups of one category in the window before it counts as an activity.
pub const MIN_LOOKUPS: u32 = 3;

struct Active {
    block: Vec<Category>,
    targets: HashSet<IpAddr>,
    triggered_by: Vec<String>,
    since: i64,
    last_trigger: i64,
    hold_secs: i64,
}

fn active() -> &'static Mutex<HashMap<String, Active>> {
    static A: OnceLock<Mutex<HashMap<String, Active>>> = OnceLock::new();
    A.get_or_init(Default::default)
}

/// Categories to block per address right now because of active profiles.
pub(super) fn overlay() -> HashMap<IpAddr, Vec<Category>> {
    let mut out: HashMap<IpAddr, Vec<Category>> = HashMap::new();
    for a in active().lock().values() {
        for ip in &a.targets {
            let e = out.entry(*ip).or_default();
            for c in &a.block {
                if !e.contains(c) {
                    e.push(*c);
                }
            }
        }
    }
    out
}

fn label(cat: Option<Category>, lookups: u32) -> (&'static str, &'static str) {
    match cat {
        Some(Category::Gaming) => ("gaming", "Gaming"),
        Some(Category::Streaming) => ("streaming", "Streaming"),
        Some(Category::Video) => ("video", "Watching videos"),
        Some(Category::Social) => ("social", "Social and messaging"),
        Some(Category::Downloads) => ("downloading", "Downloading or updating"),
        None if lookups > 0 => ("browsing", "Browsing or background"),
        None => ("idle", "Idle"),
    }
}

/// What a device is doing now, for the devices list. `None` stats: the device does not use this server.
pub(super) fn describe(stats: Option<&ClientStats>, now: i64) -> serde_json::Value {
    let Some(s) = stats else {
        return json!({ "profile": null, "label": "Not using AEROLITH as its DNS", "basis": "no lookups reach this server from it" });
    };
    let a = s.activity(now, WINDOW_MIN);
    let cat = a.dominant(MIN_LOOKUPS);
    let (profile, text) = label(cat, a.lookups);
    let service = cat.and_then(|c| {
        s.services
            .iter()
            .filter(|(_, u)| u.category == Some(c) && u.last_seen_unix > now - i64::from(WINDOW_MIN) * 60)
            .max_by_key(|(_, u)| u.last_seen_unix)
            .map(|(n, _)| *n)
    });
    json!({
        "profile": profile,
        "label": text,
        "service": service,
        "lookups": a.lookups,
        "category_lookups": cat.map(|c| a.count(c)),
        "window_min": WINDOW_MIN,
        "basis": format!("{} lookups in the last {} minutes", a.lookups, WINDOW_MIN),
    })
}

struct Group {
    key: String,
    ips: Vec<IpAddr>,
    stats: ClientStats,
}

/// Counters per device: addresses with the same MAC are one device.
fn groups(ctl: &Control) -> Vec<Group> {
    let mut hosts = crate::insight::arp_table();
    hosts.extend(crate::insight::ndp_table());
    let own: HashSet<IpAddr> = super::interfaces().into_iter().map(|(_, ip)| ip).collect();
    let snap = ctl.resolver.clients().snapshot();
    let mut by_key: HashMap<String, Vec<(IpAddr, ClientStats)>> = HashMap::new();
    for (ip, st) in snap {
        if ip.is_loopback() || own.contains(&ip) {
            continue;
        }
        let key = hosts
            .iter()
            .find(|n| n.ip == ip)
            .map(|n| n.mac.clone())
            .unwrap_or_else(|| ip.to_string());
        by_key.entry(key).or_default().push((ip, st));
    }
    by_key
        .into_iter()
        .map(|(key, v)| {
            let parts: Vec<&ClientStats> = v.iter().map(|(_, s)| s).collect();
            Group {
                key,
                ips: v.iter().map(|(ip, _)| *ip).collect(),
                stats: ClientStats::merged(&parts),
            }
        })
        .collect()
}

/// Replaces every `group:NAME` entry by the members of that group (an unknown group adds nothing).
pub(super) fn expand_groups(devices: &[String], groups: &std::collections::BTreeMap<String, Vec<String>>) -> Vec<String> {
    let mut out = vec![];
    for d in devices {
        match d.strip_prefix("group:") {
            Some(g) => out.extend(groups.get(g).into_iter().flatten().cloned()),
            None => out.push(d.clone()),
        }
    }
    out
}

impl Control {
    /// Looks at every device, starts or ends profiles, and refreshes the resolver when something changed.
    pub(super) fn evaluate_auto(&self) {
        let (profiles, group_members) = {
            let s = self.settings.lock();
            (s.auto_profiles.clone(), s.groups.clone())
        };
        let now = now_unix();
        let gs = if profiles.iter().any(|p| p.enabled) {
            groups(self)
        } else {
            Vec::new()
        };
        let mut changed = false;
        let mut act = active().lock();
        // Profiles that were removed or turned off end at once.
        let names: Vec<String> = act.keys().cloned().collect();
        for n in names {
            if !profiles.iter().any(|p| p.enabled && p.name == n) {
                act.remove(&n);
                self.journal(
                    "auto-profiles",
                    "end",
                    &format!("profile “{n}” ended (turned off or removed)"),
                    Some("active"),
                    None,
                );
                changed = true;
            }
        }
        for p in profiles.iter().filter(|p| p.enabled) {
            let Some(when) = Category::parse(&p.when) else { continue };
            let blocks: Vec<Category> = p.block.iter().filter_map(|c| Category::parse(c)).collect();
            let wanted = expand_groups(&p.devices, &group_members);
            let triggers: Vec<&Group> = gs
                .iter()
                .filter(|g| {
                    let a = g.stats.activity(now, WINDOW_MIN);
                    a.dominant(MIN_LOOKUPS) == Some(when)
                        && (p.devices.is_empty()
                            || wanted
                                .iter()
                                .any(|d| d.eq_ignore_ascii_case(&g.key) || g.ips.iter().any(|ip| ip.to_string() == d.trim())))
                })
                .collect();
            if !triggers.is_empty() {
                let trig_ips: HashSet<IpAddr> = triggers.iter().flat_map(|g| g.ips.iter().copied()).collect();
                let targets: HashSet<IpAddr> = if p.target == "same_device" {
                    trig_ips.clone()
                } else {
                    gs.iter()
                        .flat_map(|g| g.ips.iter().copied())
                        .filter(|ip| !trig_ips.contains(ip))
                        .collect()
                };
                let by: Vec<String> = triggers.iter().map(|g| g.key.clone()).collect();
                match act.get_mut(&p.name) {
                    Some(a) => {
                        a.last_trigger = now;
                        a.hold_secs = i64::from(p.hold_min) * 60;
                        if a.targets != targets || a.block != blocks {
                            a.targets = targets;
                            a.block = blocks;
                            a.triggered_by = by;
                            changed = true;
                        }
                    }
                    None => {
                        let desc = format!(
                            "profile “{}” started: {} doing {} → blocking {} on {} for at least {} min",
                            p.name,
                            by.join(", "),
                            p.when,
                            p.block.join(", "),
                            if p.target == "same_device" {
                                "the same device"
                            } else {
                                "the other devices"
                            },
                            p.hold_min
                        );
                        self.journal("auto-profiles", "start", &desc, None, Some("active"));
                        act.insert(
                            p.name.clone(),
                            Active {
                                block: blocks,
                                targets,
                                triggered_by: by,
                                since: now,
                                last_trigger: now,
                                hold_secs: i64::from(p.hold_min) * 60,
                            },
                        );
                        changed = true;
                    }
                }
            } else if act.get(&p.name).is_some_and(|a| now - a.last_trigger >= a.hold_secs) {
                act.remove(&p.name);
                self.journal(
                    "auto-profiles",
                    "end",
                    &format!("profile “{}” ended: the activity was not seen for {} minutes", p.name, p.hold_min),
                    Some("active"),
                    None,
                );
                changed = true;
            }
        }
        drop(act);
        if changed {
            self.refresh_policies();
        }
    }

    fn auto_view(&self) -> serde_json::Value {
        let now = now_unix();
        let s = self.settings.lock();
        let act: Vec<serde_json::Value> = active()
            .lock()
            .iter()
            .map(|(name, a)| {
                json!({
                    "name": name,
                    "since_unix": a.since,
                    "last_seen_unix": a.last_trigger,
                    "ends_unix": a.last_trigger + a.hold_secs,
                    "blocking": a.block.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
                    "targets": a.targets.len(),
                    "triggered_by": a.triggered_by,
                })
            })
            .collect();
        json!({
            "profiles": s.auto_profiles,
            "active": act,
            "window_min": WINDOW_MIN,
            "min_lookups": MIN_LOOKUPS,
            "now_unix": now,
            "templates": templates(),
            "note": "Activity is inferred from DNS lookups of known services. It cannot see traffic, and blocking only affects new lookups.",
        })
    }

    async fn set_auto_profiles(&self, profiles: Vec<AutoProfile>) -> Result<serde_json::Value, ApiError> {
        let mut clean = Vec::with_capacity(profiles.len());
        let mut seen = HashSet::new();
        for mut p in profiles {
            p.name = p.name.trim().to_string();
            // group names keep their capitals; device keys do not
            p.devices = p
                .devices
                .iter()
                .map(|d| {
                    if d.trim().starts_with("group:") {
                        d.trim().to_string()
                    } else {
                        d.trim().to_lowercase()
                    }
                })
                .collect();
            let known = self.settings.lock().groups.clone();
            if let Some(g) = p
                .devices
                .iter()
                .filter_map(|d| d.strip_prefix("group:"))
                .find(|g| !known.contains_key(*g))
            {
                return Err(bad(format!("there is no group called “{g}”")));
            }
            p.block.sort();
            p.block.dedup();
            p.validate().map_err(bad)?;
            if !seen.insert(p.name.to_lowercase()) {
                return Err(bad(format!("two profiles are called “{}”", p.name)));
            }
            clean.push(p);
        }
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        let before = serde_json::to_string(&next.auto_profiles).ok();
        next.auto_profiles = clean;
        let after = serde_json::to_string(&next.auto_profiles).ok();
        self.commit(next)?;
        self.journal(
            "auto-profiles",
            "set_profiles",
            "automatic profiles edited",
            before.as_deref(),
            after.as_deref(),
        );
        self.evaluate_auto();
        Ok(self.auto_view())
    }
}

fn templates() -> serde_json::Value {
    json!([
        {
            "id": "game_mode_others",
            "title": "Game mode: pause downloads elsewhere",
            "text": "While a device is gaming, other devices cannot start new downloads or updates, so they do not compete for the line.",
            "profile": { "name": "Game mode", "enabled": true, "when": "gaming", "devices": [], "block": ["downloads"], "target": "other_devices", "hold_min": 15 }
        },
        {
            "id": "game_mode_self",
            "title": "Keep the gaming device from updating",
            "text": "While a device is gaming, it cannot start new downloads or updates itself (game patches wait until it stops).",
            "profile": { "name": "No updates while gaming", "enabled": true, "when": "gaming", "devices": [], "block": ["downloads"], "target": "same_device", "hold_min": 15 }
        },
        {
            "id": "stream_priority",
            "title": "Streaming night: pause downloads elsewhere",
            "text": "While a device streams video or music, other devices cannot start new downloads.",
            "profile": { "name": "Streaming priority", "enabled": true, "when": "streaming", "devices": [], "block": ["downloads"], "target": "other_devices", "hold_min": 20 }
        }
    ])
}

#[derive(Deserialize)]
struct Body {
    profiles: Vec<AutoProfile>,
}

pub(super) fn routes() -> Router<Ctl> {
    Router::new().route(
        "/api/v1/auto-profiles",
        get(|State(c): State<Ctl>| async move { Json(c.auto_view()) })
            .put(|State(c): State<Ctl>, Json(b): Json<Body>| async move { c.set_auto_profiles(b.profiles).await.map(Json) }),
    )
}

pub(super) fn spawn(ctl: Ctl) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(20)).await;
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        loop {
            tick.tick().await;
            ctl.evaluate_auto();
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p() -> AutoProfile {
        AutoProfile {
            name: "Game mode".into(),
            enabled: true,
            when: "gaming".into(),
            devices: vec![],
            block: vec!["downloads".into()],
            target: "other_devices".into(),
            hold_min: 15,
        }
    }

    #[test]
    fn validates_profiles() {
        assert!(p().validate().is_ok());
        assert!(AutoProfile {
            when: "nonsense".into(),
            ..p()
        }
        .validate()
        .is_err());
        assert!(AutoProfile { block: vec![], ..p() }.validate().is_err());
        assert!(AutoProfile { hold_min: 0, ..p() }.validate().is_err());
        assert!(AutoProfile {
            devices: vec!["not a device".into()],
            ..p()
        }
        .validate()
        .is_err());
        assert!(AutoProfile {
            devices: vec!["aa:bb:cc:dd:ee:ff".into(), "192.168.1.5".into()],
            ..p()
        }
        .validate()
        .is_ok());
        let self_block = AutoProfile {
            block: vec!["gaming".into()],
            target: "same_device".into(),
            ..p()
        };
        assert!(self_block.validate().is_err(), "it would cancel its own trigger");
        // Blocking the same category on other devices is fine.
        assert!(AutoProfile {
            block: vec!["gaming".into()],
            ..p()
        }
        .validate()
        .is_ok());
    }

    #[test]
    fn describes_activity_honestly() {
        let c = dns_engine::clients::Clients::default();
        let ip: IpAddr = "192.168.1.40".parse().unwrap();
        let t = 3_000_000 * 60;
        assert_eq!(describe(None, t)["profile"], serde_json::Value::Null);
        c.record(ip, "example.org", false, false, t);
        let snap = c.snapshot();
        assert_eq!(describe(snap.get(&ip), t + 1)["profile"], "browsing");
        for i in 0..3 {
            c.record(ip, "store.steampowered.com", false, false, t + 2 + i);
        }
        let snap = c.snapshot();
        let d = describe(snap.get(&ip), t + 10);
        assert_eq!((d["profile"].as_str(), d["service"].as_str()), (Some("gaming"), Some("Steam")));
        // Long after, with no new lookups, it is idle again.
        assert_eq!(describe(snap.get(&ip), t + 3600)["profile"], "idle");
    }

    #[test]
    fn overlay_unions_active_profiles() {
        let ip: IpAddr = "10.0.0.9".parse().unwrap();
        {
            let mut a = active().lock();
            a.insert(
                "t1".into(),
                Active {
                    block: vec![Category::Downloads],
                    targets: [ip].into(),
                    triggered_by: vec![],
                    since: 0,
                    last_trigger: 0,
                    hold_secs: 60,
                },
            );
            a.insert(
                "t2".into(),
                Active {
                    block: vec![Category::Downloads, Category::Video],
                    targets: [ip].into(),
                    triggered_by: vec![],
                    since: 0,
                    last_trigger: 0,
                    hold_secs: 60,
                },
            );
        }
        let o = overlay();
        let mut got = o[&ip].clone();
        got.sort_by_key(|c| c.as_str());
        assert_eq!(got, vec![Category::Downloads, Category::Video]);
        active().lock().clear();
    }

    #[test]
    fn group_entries_expand_to_their_members() {
        let mut g = std::collections::BTreeMap::new();
        g.insert("Kids".to_string(), vec!["aa:bb:cc:dd:ee:01".to_string(), "10.0.0.7".to_string()]);
        let out = expand_groups(&["group:Kids".into(), "11:22:33:44:55:66".into(), "group:Nobody".into()], &g);
        assert_eq!(out, vec!["aa:bb:cc:dd:ee:01", "10.0.0.7", "11:22:33:44:55:66"]);
    }
}
