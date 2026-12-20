//! Alerts and watching: tells you when DNS stops working, a list fails to update, a new device
//! joins or a device behaves very differently from usual. Everything that happens is also kept in
//! a short in-memory timeline that the network doctor shows, whether or not a channel is set up.
use super::{bad, ApiError, Control, Ctl};
use aerolith_core::journal::now_unix;
use aerolith_core::settings::{Alerts, ALERT_EVENTS};
use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::Duration;

#[derive(Clone, Serialize)]
pub struct AlertRecord {
    pub ts: i64,
    pub kind: &'static str,
    pub title: String,
    pub text: String,
}

fn log() -> &'static parking_lot::Mutex<VecDeque<AlertRecord>> {
    static L: OnceLock<parking_lot::Mutex<VecDeque<AlertRecord>>> = OnceLock::new();
    L.get_or_init(Default::default)
}

fn cooldown() -> &'static parking_lot::Mutex<HashMap<String, i64>> {
    static C: OnceLock<parking_lot::Mutex<HashMap<String, i64>>> = OnceLock::new();
    C.get_or_init(Default::default)
}

pub fn recent(kind: Option<&str>, limit: usize) -> Vec<AlertRecord> {
    log()
        .lock()
        .iter()
        .rev()
        .filter(|a| kind.is_none_or(|k| a.kind == k))
        .take(limit)
        .cloned()
        .collect()
}

/// Hides the bot token if an error message happens to contain it.
fn scrub(msg: &str, secret: &str) -> String {
    if secret.is_empty() {
        msg.to_string()
    } else {
        msg.replace(secret, "***")
    }
}

/// `https://…`, or `http://` only to an address on a private network (for example a home automation hub).
pub fn valid_webhook(url: &str) -> bool {
    let Ok(u) = reqwest::Url::parse(url) else { return false };
    match u.scheme() {
        "https" => u.host_str().is_some(),
        "http" => u
            .host_str()
            .and_then(|h| h.trim_matches(['[', ']']).parse::<IpAddr>().ok())
            .is_some_and(crate::tls::is_private_client),
        _ => false,
    }
}

fn plain_client() -> Result<reqwest::Client, String> {
    // plain http is allowed (private addresses only), so this client is not https-only; no redirects
    reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())
}

/// `notify.mobile_app_pixel` or `mobile_app_pixel` -> `mobile_app_pixel`; None when it is not a service name.
pub fn ha_service_name(raw: &str) -> Option<String> {
    let n = raw.trim().strip_prefix("notify.").unwrap_or(raw.trim());
    (!n.is_empty() && n.len() <= 80 && n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')).then(|| n.to_string())
}

/// Sends the event `aerolith_alert` to Home Assistant (automations can listen to it) and, when a notify
/// service is set, also a notification through it.
#[allow(clippy::too_many_arguments)]
pub async fn send_home_assistant(
    c: &reqwest::Client,
    base: &str,
    token: &str,
    service: Option<&str>,
    host: &str,
    kind: &str,
    title: &str,
    text: &str,
) -> Result<(), String> {
    let base = base.trim_end_matches('/');
    let check = |r: Result<reqwest::Response, reqwest::Error>| match r {
        Ok(r) if r.status().is_success() => Ok(()),
        Ok(r) if r.status() == reqwest::StatusCode::UNAUTHORIZED => Err("Home Assistant did not accept the access token".to_string()),
        Ok(r) if r.status() == reqwest::StatusCode::NOT_FOUND => {
            Err("Home Assistant answered 404 (wrong address, or that notify service does not exist)".to_string())
        }
        Ok(r) => Err(format!("Home Assistant answered {}", r.status())),
        Err(e) => Err(scrub(&e.to_string(), token)),
    };
    check(
        c.post(format!("{base}/api/events/aerolith_alert"))
            .bearer_auth(token)
            .json(&json!({ "server": host, "kind": kind, "title": title, "text": text, "ts": now_unix() }))
            .send()
            .await,
    )?;
    if let Some(svc) = service {
        check(
            c.post(format!("{base}/api/services/notify/{svc}"))
                .bearer_auth(token)
                .json(&json!({ "title": format!("AEROLITH: {title}"), "message": text }))
                .send()
                .await,
        )?;
    }
    Ok(())
}

/// Publishes to an ntfy topic (`https://ntfy.sh/topic` or your own server) using its JSON form, so any
/// language works in the title and text.
pub async fn send_ntfy(c: &reqwest::Client, url: &str, kind: &str, title: &str, text: &str) -> Result<(), String> {
    let u = reqwest::Url::parse(url).map_err(|_| "the ntfy address is not valid".to_string())?;
    let topic = u
        .path_segments()
        .and_then(|mut p| p.next_back().map(str::to_string))
        .filter(|t| !t.is_empty())
        .ok_or_else(|| "the ntfy address must end with the topic name".to_string())?;
    let mut base = u.clone();
    base.set_path("/");
    base.set_query(None);
    let priority = match kind {
        "dns_down" | "backup_failed" => 4,
        "test" => 2,
        _ => 3,
    };
    match c
        .post(base)
        .json(&json!({ "topic": topic, "title": format!("AEROLITH: {title}"), "message": text, "priority": priority }))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => Ok(()),
        Ok(r) => Err(format!("ntfy answered {}", r.status())),
        Err(e) => Err(e.to_string()),
    }
}

impl Control {
    pub(super) fn label_for(&self, ip: IpAddr) -> String {
        let s = self.settings.lock();
        let mac = crate::insight::arp_table().into_iter().find(|n| n.ip == ip).map(|n| n.mac);
        mac.as_ref()
            .and_then(|m| s.device_names.get(m))
            .or_else(|| s.device_names.get(&ip.to_string()))
            .cloned()
            .unwrap_or_else(|| ip.to_string())
    }

    /// Records the event and, when this kind is turned on and a channel exists, sends it.
    pub(super) async fn alert(&self, kind: &'static str, key: &str, title: String, text: String) {
        let now = now_unix();
        {
            let mut c = cooldown().lock();
            let k = format!("{kind}:{key}");
            if c.get(&k).is_some_and(|t| now - t < 1800) {
                return;
            }
            c.insert(k, now);
        }
        {
            let mut l = log().lock();
            if l.len() >= 100 {
                l.pop_front();
            }
            l.push_back(AlertRecord {
                ts: now,
                kind,
                title: title.clone(),
                text: text.clone(),
            });
        }
        let a = self.settings.lock().alerts.clone().unwrap_or_default();
        if !a.events.iter().any(|e| e == kind) {
            return;
        }
        for (channel, r) in self.deliver(&a, kind, &title, &text).await {
            if let Err(e) = r {
                tracing::warn!(%channel, error = %e, "could not send an alert");
            }
        }
    }

    async fn deliver(&self, a: &Alerts, kind: &str, title: &str, text: &str) -> Vec<(&'static str, Result<(), String>)> {
        let mut out = vec![];
        let host = std::fs::read_to_string("/etc/hostname")
            .map(|h| h.trim().to_string())
            .unwrap_or_default();
        if let (Some(token), Some(chat)) = (
            a.telegram_token.as_deref().filter(|t| !t.is_empty()),
            a.telegram_chat.as_deref().filter(|c| !c.is_empty()),
        ) {
            let url = format!("https://api.telegram.org/bot{token}/sendMessage");
            let body = json!({ "chat_id": chat, "text": format!("AEROLITH {host}\n{title}\n{text}") });
            let r = match self.http.post(&url).json(&body).timeout(Duration::from_secs(15)).send().await {
                Ok(r) if r.status().is_success() => Ok(()),
                Ok(r) => Err(format!("Telegram answered {}", r.status())),
                Err(e) => Err(scrub(&e.to_string(), token)),
            };
            out.push(("telegram", r));
        }
        if let Some(url) = a.webhook_url.as_deref().filter(|u| !u.is_empty()) {
            if !valid_webhook(url) {
                out.push(("webhook", Err("the webhook address is not allowed".into())));
            } else {
                // plain http is allowed here (private addresses only), so this client is not https-only
                let client = reqwest::Client::builder()
                    .timeout(Duration::from_secs(15))
                    .redirect(reqwest::redirect::Policy::none())
                    .build();
                let r = match client {
                    Ok(c) => match c
                        .post(url)
                        .json(
                            // "content" is what Discord-style hooks read; "text" is what Slack-style ones read
                            &json!({ "source": "aerolith", "server": host, "kind": kind, "title": title, "text": text, "content": format!("{title}\n{text}"), "ts": now_unix() }),
                        )
                        .send()
                        .await
                    {
                        Ok(r) if r.status().is_success() => Ok(()),
                        Ok(r) => Err(format!("the webhook answered {}", r.status())),
                        Err(e) => Err(e.to_string()),
                    },
                    Err(e) => Err(e.to_string()),
                };
                out.push(("webhook", r));
            }
        }
        if let Some(url) = a.ntfy_url.as_deref().filter(|u| !u.is_empty()) {
            let r = if !valid_webhook(url) {
                Err("the ntfy address is not allowed".to_string())
            } else {
                match plain_client() {
                    Ok(c) => send_ntfy(&c, url, kind, title, text).await,
                    Err(e) => Err(e),
                }
            };
            out.push(("ntfy", r));
        }
        if let (Some(base), Some(token)) = (
            a.ha_url.as_deref().filter(|u| !u.is_empty()),
            a.ha_token.as_deref().filter(|t| !t.is_empty()),
        ) {
            let r = if !valid_webhook(base) {
                Err("the Home Assistant address is not allowed".to_string())
            } else {
                let svc = a.ha_service.as_deref().and_then(ha_service_name);
                match plain_client() {
                    Ok(c) => send_home_assistant(&c, base, token, svc.as_deref(), &host, kind, title, text).await,
                    Err(e) => Err(e),
                }
            };
            out.push(("home_assistant", r));
        }
        out
    }

    fn alerts_view(&self) -> serde_json::Value {
        let a = self.settings.lock().alerts.clone().unwrap_or_default();
        let hook_host = a
            .webhook_url
            .as_deref()
            .and_then(|u| reqwest::Url::parse(u).ok())
            .and_then(|u| u.host_str().map(str::to_string));
        json!({
            "telegram": { "configured": a.telegram_token.as_deref().is_some_and(|t| !t.is_empty()) && a.telegram_chat.as_deref().is_some_and(|c| !c.is_empty()), "chat": a.telegram_chat },
            "webhook": { "configured": hook_host.is_some(), "host": hook_host },
            "ntfy": { "configured": a.ntfy_url.as_deref().is_some_and(|u| !u.is_empty()), "url": a.ntfy_url },
            "home_assistant": {
                "configured": a.ha_url.as_deref().is_some_and(|u| !u.is_empty()) && a.ha_token.as_deref().is_some_and(|t| !t.is_empty()),
                "url": a.ha_url, "service": a.ha_service,
            },
            "events": a.events, "available_events": ALERT_EVENTS,
            "recent": recent(None, 50),
        })
    }

    async fn set_alerts(&self, b: AlertBody) -> Result<serde_json::Value, ApiError> {
        if let Some(u) = b.webhook_url.as_deref().filter(|u| !u.is_empty()) {
            if !valid_webhook(u) {
                return Err(bad(
                    "the webhook address must be https://… (or http:// to an address on your own network)",
                ));
            }
        }
        for (u, what) in [(&b.ntfy_url, "ntfy"), (&b.ha_url, "Home Assistant")] {
            if let Some(u) = u.as_deref().filter(|u| !u.is_empty()) {
                if !valid_webhook(u) {
                    return Err(bad(format!(
                        "the {what} address must be https://… (or http:// to an address on your own network)"
                    )));
                }
            }
        }
        if let Some(sv) = b.ha_service.as_deref().filter(|s| !s.trim().is_empty()) {
            if ha_service_name(sv).is_none() {
                return Err(bad("the Home Assistant notify service looks like notify.mobile_app_your_phone"));
            }
        }
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        let mut a = next.alerts.clone().unwrap_or_default();
        match b.ha_token.as_deref() {
            Some("") => a.ha_token = None,
            Some(t) => a.ha_token = Some(t.trim().to_string()),
            None => {}
        }
        if let Some(u) = b.ntfy_url {
            a.ntfy_url = Some(u.trim().to_string()).filter(|u| !u.is_empty());
        }
        if let Some(u) = b.ha_url {
            a.ha_url = Some(u.trim().trim_end_matches('/').to_string()).filter(|u| !u.is_empty());
        }
        if let Some(sv) = b.ha_service {
            a.ha_service = ha_service_name(&sv);
        }
        match b.telegram_token.as_deref() {
            Some("") => a.telegram_token = None,
            Some(t) => a.telegram_token = Some(t.trim().to_string()),
            None => {}
        }
        if let Some(c) = b.telegram_chat {
            a.telegram_chat = Some(c.trim().to_string()).filter(|c| !c.is_empty());
        }
        if let Some(u) = b.webhook_url {
            a.webhook_url = Some(u.trim().to_string()).filter(|u| !u.is_empty());
        }
        a.events = b.events;
        next.alerts = Some(a);
        self.commit(next)?;
        self.journal(
            "alerts",
            "set_alerts",
            "changed in the web interface (the token is not recorded)",
            None,
            None,
        );
        Ok(json!({ "ok": true }))
    }

    async fn test_alerts(&self) -> serde_json::Value {
        let a = self.settings.lock().alerts.clone().unwrap_or_default();
        let ha = a.ha_url.is_some() && a.ha_token.is_some();
        if a.telegram_token.is_none() && a.webhook_url.is_none() && a.ntfy_url.is_none() && !ha {
            return json!({ "results": [], "error": "set up a channel first (Telegram, ntfy, Home Assistant or a webhook)" });
        }
        let r = self
            .deliver(&a, "test", "Test alert", "This is a test from your AEROLITH server.")
            .await;
        json!({ "results": r.into_iter().map(|(c, r)| json!({ "channel": c, "ok": r.is_ok(), "error": r.err() })).collect::<Vec<_>>() })
    }

    /// Announces smart-home devices (cameras, plugs, speakers…) the first time they are recognised.
    /// The first pass after a start only learns them, so a restart does not repeat old news.
    async fn watch_smart(&self, seen: &mut Option<std::collections::HashSet<String>>) {
        let d = self.devices().await;
        let mut now_seen: Vec<(String, String, Vec<String>)> = vec![];
        for x in d["devices"].as_array().into_iter().flatten() {
            let kinds: Vec<String> = x["smart_home"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            if kinds.is_empty() {
                continue;
            }
            let key = x["mac"].as_str().or_else(|| x["key"].as_str()).unwrap_or_default().to_string();
            let name = x["name"]
                .as_str()
                .map_or_else(|| x["ip"].to_string().replace('"', ""), str::to_string);
            now_seen.push((key, name, kinds));
        }
        let first = seen.is_none();
        let set = seen.get_or_insert_with(Default::default);
        for (key, name, kinds) in now_seen {
            if key.is_empty() || !set.insert(key.clone()) || first {
                continue;
            }
            self.alert(
                "smart_device_new",
                &key,
                format!("New smart-home device: {name}"),
                format!(
                    "It looks like {}, judging by the services it contacts. Check that it is yours.",
                    kinds.join(", ")
                ),
            )
            .await;
        }
    }

    /// Learns which devices exist and announces new ones (the first run only learns).
    async fn watch_devices(&self) {
        let own: Vec<String> = if_addrs::get_if_addrs()
            .unwrap_or_default()
            .iter()
            .map(|i| i.ip().to_string())
            .collect();
        let seen: Vec<crate::insight::Neighbour> = crate::insight::arp_table()
            .into_iter()
            .filter(|n| !own.contains(&n.ip.to_string()))
            .collect();
        let known = self.settings.lock().known_devices.clone();
        let fresh: Vec<&crate::insight::Neighbour> = seen.iter().filter(|n| !known.contains(&n.mac)).collect();
        if fresh.is_empty() {
            return;
        }
        let first_run = known.is_empty();
        if !first_run {
            for n in &fresh {
                let vendor = crate::insight::vendor(&n.mac).map(|v| v.0).unwrap_or("unknown maker");
                let random = n.mac.get(1..2).is_some_and(|c| matches!(c, "2" | "6" | "a" | "e"));
                self.alert(
                    "new_device",
                    &n.mac,
                    format!("New device on the network: {}", n.ip),
                    format!(
                        "{} ({vendor}){}. If you do not recognise it, change your Wi-Fi password. Name it in Devices so it is easy to spot next time.",
                        n.mac,
                        if random {
                            "; it uses a private (randomised) address, which phones do per network"
                        } else {
                            ""
                        }
                    ),
                )
                .await;
                if self.quarantine_new(&n.mac).await {
                    self.alert(
                        "new_device",
                        &format!("q:{}", n.mac),
                        format!("{} is in quarantine", n.ip),
                        "It cannot look up new names until you approve it in Devices.".to_string(),
                    )
                    .await;
                }
            }
        }
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        for n in fresh {
            if !next.known_devices.contains(&n.mac) && next.known_devices.len() < 4096 {
                next.known_devices.push(n.mac.clone());
            }
        }
        if next.save(&self.data_dir).is_ok() {
            *self.settings.lock() = next;
        }
    }
}

#[derive(Deserialize)]
struct AlertBody {
    telegram_token: Option<String>,
    telegram_chat: Option<String>,
    webhook_url: Option<String>,
    ntfy_url: Option<String>,
    ha_url: Option<String>,
    ha_token: Option<String>,
    ha_service: Option<String>,
    events: Vec<String>,
}

// ----- unusual behaviour per device -----

#[derive(Clone, Serialize)]
pub struct Anomaly {
    pub ts: i64,
    pub device: String,
    pub what: String,
    pub detail: String,
}

fn anomalies() -> &'static parking_lot::Mutex<VecDeque<Anomaly>> {
    static A: OnceLock<parking_lot::Mutex<VecDeque<Anomaly>>> = OnceLock::new();
    A.get_or_init(Default::default)
}

pub fn recent_anomalies() -> Vec<Anomaly> {
    anomalies().lock().iter().rev().cloned().collect()
}

/// What one minute of a device's DNS looked like.
#[derive(Debug, Clone, Copy, Default)]
pub struct Minute {
    pub queries: u64,
    pub nxdomain: u64,
    pub new_names: u64,
    pub dga: u64,
}

/// Returns why this minute is unusual, if it is. `baseline` is the device's usual queries a minute.
pub fn judge(m: Minute, baseline: Option<f64>) -> Option<(&'static str, String)> {
    if let Some(b) = baseline {
        if m.queries >= 300 && m.queries as f64 >= 6.0 * b.max(20.0) {
            return Some((
                "burst of lookups",
                format!("{} lookups in a minute; this device usually makes about {:.0}", m.queries, b),
            ));
        }
    }
    if m.queries >= 50 && m.nxdomain * 2 >= m.queries {
        return Some((
            "many names that do not exist",
            format!(
                "{} of {} lookups in a minute got “does not exist”, which some malware does when searching for its server",
                m.nxdomain, m.queries
            ),
        ));
    }
    if m.dga >= 15 {
        return Some((
            "many machine-generated names",
            format!(
                "{} names that do not exist and look machine-generated in one minute, a pattern some malware uses to find its server",
                m.dga
            ),
        ));
    }
    if m.new_names >= 300 {
        return Some((
            "flood of new names",
            format!("{} names it had never asked for before, in one minute", m.new_names),
        ));
    }
    None
}

#[derive(Default)]
struct Prev {
    q: u64,
    nx: u64,
    newn: u64,
    dga: u64,
    baseline: Option<f64>,
    samples: u32,
}

impl Control {
    /// Sends the weekly report once, on Monday from 09:00 (the server's local time), if it is turned on.
    async fn maybe_weekly_report(&self) {
        let now = now_unix();
        let (wd, min) = super::local_weekday_minute(now);
        let week = (now / 86_400 + 3) / 7;
        let due = {
            let s = self.settings.lock();
            s.alerts.as_ref().is_some_and(|a| a.events.iter().any(|e| e == "weekly_report"))
                && wd == 0
                && min >= 9 * 60
                && s.last_report_week != Some(week)
        };
        if !due {
            return;
        }
        let text = self.report_text(7);
        self.alert("weekly_report", "week", "Your network this week".to_string(), text)
            .await;
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        next.last_report_week = Some(week);
        if next.save(&self.data_dir).is_ok() {
            *self.settings.lock() = next;
        }
    }

    async fn watch_behaviour(&self, prev: &mut HashMap<IpAddr, Prev>) {
        for (ip, c) in self.resolver.clients().snapshot() {
            let p = prev.entry(ip).or_default();
            let m = Minute {
                queries: c.queries.saturating_sub(p.q),
                nxdomain: c.nxdomain.saturating_sub(p.nx),
                new_names: c.new_names.saturating_sub(p.newn),
                dga: c.dga_like.saturating_sub(p.dga),
            };
            let had_baseline = p.samples >= 10;
            (p.q, p.nx, p.newn, p.dga) = (c.queries, c.nxdomain, c.new_names, c.dga_like);
            if p.samples > 0 || m.queries > 0 {
                if let Some((what, detail)) = judge(m, had_baseline.then_some(p.baseline).flatten()) {
                    let device = self.label_for(ip);
                    {
                        let mut a = anomalies().lock();
                        if a.len() >= 50 {
                            a.pop_front();
                        }
                        a.push_back(Anomaly {
                            ts: now_unix(),
                            device: device.clone(),
                            what: what.to_string(),
                            detail: detail.clone(),
                        });
                    }
                    self.alert(
                        "anomaly",
                        &format!("{ip}:{what}"),
                        format!("Unusual behaviour: {device}"),
                        format!("{what}: {detail}. This is unusual, not proof of a problem."),
                    )
                    .await;
                } else {
                    // only quiet or normal minutes shape the baseline, so an attack does not become normal
                    p.baseline = Some(p.baseline.map_or(m.queries as f64, |b| b * 0.9 + m.queries as f64 * 0.1));
                    p.samples += 1;
                }
            }
        }
    }
}

pub(super) fn spawn(ctl: Ctl) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        let (mut n, mut down_ticks, mut down_flag) = (0u64, 0u32, false);
        let mut smart_seen: Option<std::collections::HashSet<String>> = None;
        let mut prev: HashMap<IpAddr, Prev> = HashMap::new();
        let mut list_errors: HashMap<String, String> = HashMap::new();
        loop {
            tick.tick().await;
            n += 1;
            // 1. does any resolver answer?
            let ups = ctl.resolver.upstreams().status();
            let any = ups.iter().any(|u| u.healthy);
            if any {
                down_ticks = 0;
                if down_flag {
                    down_flag = false;
                    ctl.alert(
                        "dns_recovered",
                        "all",
                        "DNS is working again".into(),
                        "At least one resolver answers again.".into(),
                    )
                    .await;
                }
            } else {
                down_ticks += 1;
                if down_ticks >= 2 && !down_flag {
                    down_flag = true;
                    ctl.alert(
                        "dns_down",
                        "all",
                        "DNS stopped working".into(),
                        "No resolver answers, so devices cannot open websites. AEROLITH keeps trying and will say when it recovers.".into(),
                    )
                    .await;
                }
            }
            // 2. lists that failed to update
            let lists = ctl.settings.lock().lists.clone();
            for l in lists {
                if let Some(e) = l.last_error {
                    if list_errors.get(&l.id) != Some(&e) {
                        ctl.alert(
                            "list_failed",
                            &l.id,
                            format!("Blocklist “{}” did not update", l.name),
                            format!("{e}. The previous copy stays in use."),
                        )
                        .await;
                        list_errors.insert(l.id, e);
                    }
                } else {
                    list_errors.remove(&l.id);
                }
            }
            // 3. devices (every minute) and behaviour (every minute)
            if n % 2 == 0 {
                ctl.watch_devices().await;
                ctl.watch_behaviour(&mut prev).await;
                ctl.maybe_weekly_report().await;
                ctl.watch_smart(&mut smart_seen).await;
            }
        }
    })
}

pub(super) fn routes() -> Router<Ctl> {
    Router::new()
        .route(
            "/api/v1/alerts",
            get(|State(c): State<Ctl>| async move { Json(c.alerts_view()) })
                .put(|State(c): State<Ctl>, Json(b): Json<AlertBody>| async move { c.set_alerts(b).await.map(Json) }),
        )
        .route(
            "/api/v1/alerts/test",
            post(|State(c): State<Ctl>| async move { Ok::<_, ApiError>(Json(c.test_alerts().await)) }),
        )
        .route(
            "/api/v1/anomalies",
            get(|| async { Json(json!({ "anomalies": recent_anomalies() })) }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn judges_unusual_minutes() {
        let calm = Minute {
            queries: 40,
            nxdomain: 2,
            new_names: 10,
            dga: 0,
        };
        assert!(judge(calm, Some(35.0)).is_none());
        assert!(
            judge(Minute { queries: 900, ..calm }, Some(40.0)).is_some(),
            "far above its usual rate"
        );
        assert!(
            judge(Minute { queries: 900, ..calm }, None).is_none(),
            "no baseline yet: a busy start is not flagged"
        );
        assert!(
            judge(
                Minute {
                    queries: 120,
                    nxdomain: 90,
                    new_names: 20,
                    dga: 0,
                },
                None
            )
            .is_some(),
            "mostly names that do not exist"
        );
        assert!(
            judge(
                Minute {
                    queries: 30,
                    nxdomain: 25,
                    new_names: 5,
                    dga: 0,
                },
                None
            )
            .is_none(),
            "too few to say"
        );
        assert!(judge(
            Minute {
                queries: 400,
                nxdomain: 10,
                new_names: 350,
                dga: 0,
            },
            Some(300.0)
        )
        .is_some());
    }

    #[test]
    fn flags_bursts_of_generated_names() {
        let m = Minute {
            queries: 40,
            dga: 20,
            ..Default::default()
        };
        assert_eq!(judge(m, None).map(|j| j.0), Some("many machine-generated names"));
        assert!(judge(
            Minute {
                queries: 40,
                dga: 3,
                ..Default::default()
            },
            None
        )
        .is_none());
    }

    #[test]
    fn webhooks_are_https_or_private_http() {
        assert!(valid_webhook("https://example.com/hook"));
        assert!(valid_webhook("http://192.168.1.20:8123/api/webhook/x"));
        assert!(!valid_webhook("http://example.com/hook"));
        assert!(!valid_webhook("http://8.8.8.8/hook"));
        assert!(!valid_webhook("ftp://192.168.1.1/x"));
        assert!(!valid_webhook("nonsense"));
    }

    #[test]
    fn notify_service_names_are_checked() {
        assert_eq!(ha_service_name("notify.mobile_app_pixel").as_deref(), Some("mobile_app_pixel"));
        assert_eq!(ha_service_name(" mobile_app_pixel ").as_deref(), Some("mobile_app_pixel"));
        assert_eq!(ha_service_name("notify.a/../b"), None);
        assert_eq!(ha_service_name("Notify.X"), None);
        assert_eq!(ha_service_name(""), None);
    }

    async fn fake_hub() -> (
        String,
        std::sync::Arc<parking_lot::Mutex<Vec<(String, Option<String>, serde_json::Value)>>>,
    ) {
        use axum::http::HeaderMap;
        let seen = std::sync::Arc::new(parking_lot::Mutex::new(vec![]));
        let s2 = seen.clone();
        let app = Router::new().fallback(move |uri: axum::http::Uri, h: HeaderMap, body: axum::body::Bytes| {
            let s2 = s2.clone();
            async move {
                let auth = h.get("authorization").and_then(|v| v.to_str().ok()).map(str::to_string);
                if uri.path().ends_with("missing") {
                    return axum::http::StatusCode::NOT_FOUND;
                }
                if auth.as_deref() == Some("Bearer wrong") {
                    return axum::http::StatusCode::UNAUTHORIZED;
                }
                s2.lock()
                    .push((uri.path().to_string(), auth, serde_json::from_slice(&body).unwrap_or_default()));
                axum::http::StatusCode::OK
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (format!("http://{addr}"), seen)
    }

    #[tokio::test]
    async fn home_assistant_gets_an_event_and_a_notification() {
        let (base, seen) = fake_hub().await;
        let c = plain_client().unwrap();
        send_home_assistant(
            &c,
            &format!("{base}/"),
            "tok",
            Some("mobile_app_pixel"),
            "srv",
            "dns_down",
            "DNS is down",
            "details",
        )
        .await
        .unwrap();
        let s = seen.lock().clone();
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].0, "/api/events/aerolith_alert");
        assert_eq!(s[0].1.as_deref(), Some("Bearer tok"));
        assert_eq!(s[0].2["kind"], "dns_down");
        assert_eq!(s[1].0, "/api/services/notify/mobile_app_pixel");
        assert_eq!(s[1].2["message"], "details");
        let e = send_home_assistant(&c, &base, "wrong", None, "srv", "x", "t", "m")
            .await
            .unwrap_err();
        assert!(e.contains("access token"), "{e}");
        assert!(!e.contains("wrong"));
    }

    #[tokio::test]
    async fn ntfy_posts_json_to_the_server_root_with_the_topic() {
        let (base, seen) = fake_hub().await;
        let c = plain_client().unwrap();
        send_ntfy(&c, &format!("{base}/casa-aviso"), "dns_down", "Sin DNS", "ñandú")
            .await
            .unwrap();
        let s = seen.lock().clone();
        assert_eq!(s[0].0, "/");
        assert_eq!(s[0].2["topic"], "casa-aviso");
        assert_eq!(s[0].2["priority"], 4);
        assert_eq!(s[0].2["message"], "ñandú");
        assert!(send_ntfy(&c, &format!("{base}/"), "x", "t", "m").await.is_err());
    }

    #[test]
    fn the_token_never_appears_in_an_error() {
        assert_eq!(
            scrub(
                "error sending request for url (https://api.telegram.org/botSECRET123/sendMessage)",
                "SECRET123"
            ),
            "error sending request for url (https://api.telegram.org/bot***/sendMessage)"
        );
    }
}
