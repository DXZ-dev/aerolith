//! The network scan: a periodic look at everything AEROLITH can see (devices, the router, DNS use,
//! internet speed and services, this machine's own capacity) that turns what it finds into a short
//! list of things worth improving. It runs a couple of minutes after start, every six hours, and on
//! demand. It only reads; the only thing it opens connections to besides your internet services is
//! the router, on a few well-known ports, from this server.
use super::{Control, Ctl};
use aerolith_core::journal::now_unix;
use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use serde_json::json;
use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const ROUTER_PORTS: &[u16] = &[21, 22, 23, 53, 80, 443, 8080, 8443];

#[derive(Clone, Serialize, Debug, PartialEq)]
pub struct Suggestion {
    pub severity: &'static str,
    pub title: String,
    pub why: String,
    pub action: String,
}

#[derive(Clone, Serialize)]
pub struct Scan {
    pub ts: i64,
    pub took_ms: u64,
    pub devices: serde_json::Value,
    pub router: serde_json::Value,
    pub machine: serde_json::Value,
    pub suggestions: Vec<Suggestion>,
}

#[derive(Default)]
struct St {
    last: parking_lot::Mutex<Option<Scan>>,
    seen_macs: parking_lot::Mutex<Option<HashSet<String>>>,
    history: parking_lot::Mutex<VecDeque<(i64, usize)>>,
    running: AtomicBool,
}

fn st() -> &'static St {
    static S: OnceLock<St> = OnceLock::new();
    S.get_or_init(St::default)
}

/// Everything the rules below look at, already measured.
#[derive(Default, Debug, Clone)]
pub struct Facts {
    pub devices_total: usize,
    pub devices_using: usize,
    pub unnamed: usize,
    pub new_devices: Vec<String>,
    pub own_dns: Vec<String>,
    pub smart_devices: usize,
    pub cameras: usize,
    pub router_ip: Option<String>,
    pub router_ms: Option<f64>,
    pub router_open: Vec<u16>,
    pub healthy_resolvers: usize,
    pub resolvers: usize,
    pub down_mbps: Option<f64>,
    pub services_bad: usize,
    pub rules: u64,
    pub comfortable_rules: u64,
    pub mem_available: Option<u64>,
    pub disk_free: Option<u64>,
    pub tier: &'static str,
}

fn s(sev: &'static str, title: impl Into<String>, why: impl Into<String>, action: impl Into<String>) -> Suggestion {
    Suggestion {
        severity: sev,
        title: title.into(),
        why: why.into(),
        action: action.into(),
    }
}

/// Turns measurements into advice. Each line needs a measurement behind it.
pub fn suggest(f: &Facts) -> Vec<Suggestion> {
    let mut out = vec![];
    if f.resolvers > 0 && f.healthy_resolvers == 0 {
        out.push(s(
            "bad",
            "No DNS resolver is answering",
            "Every upstream resolver failed its last checks, so devices cannot look up names.",
            "Check this server's internet connection, then open DNS Intelligence and scan the resolvers.",
        ));
    } else if f.resolvers > 1 && f.healthy_resolvers == 1 {
        out.push(s(
            "warn",
            "Only one DNS resolver is answering",
            format!("{} of {} resolvers work, so there is no backup.", f.healthy_resolvers, f.resolvers),
            "Open DNS Intelligence and run a scan; add another resolver if the others stay down.",
        ));
    }
    if f.router_open.contains(&23) {
        out.push(s(
            "bad",
            "Your router accepts Telnet",
            "Port 23 answered on the router. Telnet is unencrypted and a common way into routers.",
            "Turn Telnet off in the router's administration page.",
        ));
    }
    if f.router_open.contains(&21) {
        out.push(s(
            "warn",
            "Your router has an FTP service open",
            "Port 21 answered on the router.",
            "Turn it off in the router unless you use it on purpose.",
        ));
    }
    if f.router_open.contains(&80) && !f.router_open.contains(&443) && !f.router_open.contains(&8443) {
        out.push(s(
            "info",
            "The router's admin page is only on plain HTTP",
            "Port 80 answered, but no HTTPS port did, so passwords typed there travel unencrypted on your network.",
            "Use HTTPS for the router if it offers it, and keep Wi-Fi access limited to people you trust.",
        ));
    }
    if let Some(ms) = f.router_ms.filter(|m| *m >= 15.0) {
        out.push(s(
            "warn",
            "The router answers slowly",
            format!("{ms:.1} ms from this server to the router; on a wired link it should be a few milliseconds."),
            "Check the cable or Wi-Fi link between this server and the router, and the router's load.",
        ));
    }
    if f.devices_total >= 3 && f.devices_using * 2 < f.devices_total {
        out.push(s(
            "info",
            "Most devices do not use AEROLITH for DNS",
            format!("{} of {} devices sent DNS queries here.", f.devices_using, f.devices_total),
            "Set this server as the DNS in the router's DHCP settings so every device uses it.",
        ));
    }
    if f.smart_devices >= 3 {
        out.push(s(
            "info",
            format!("{} smart-home devices share your network", f.smart_devices),
            format!("{} of them look like cameras. Cheap smart devices are rarely updated.", f.cameras),
            "If your router offers a guest or IoT network, put them there so they cannot reach your computers.",
        ));
    }
    if !f.own_dns.is_empty() {
        out.push(s(
            "warn",
            format!(
                "{} device{} use their own secure DNS",
                f.own_dns.len(),
                if f.own_dns.len() == 1 { "" } else { "s" }
            ),
            f.own_dns.join(", "),
            "Turn off Private DNS (Android) or secure DNS in the browser, so blocking and limits reach them.",
        ));
    }
    if !f.new_devices.is_empty() {
        out.push(s(
            "warn",
            format!(
                "{} new device{} since the last scan",
                f.new_devices.len(),
                if f.new_devices.len() == 1 { "" } else { "s" }
            ),
            f.new_devices.join(", "),
            "Name the ones you know in Devices. If you do not recognise one, change the Wi-Fi password.",
        ));
    }
    if f.unnamed >= 3 {
        out.push(s(
            "info",
            format!("{} devices have no name", f.unnamed),
            "Unnamed devices are hard to tell apart, and profiles and alerts mention them by address.",
            "Give them names in Devices (the suggested name is a good start).",
        ));
    }
    match f.down_mbps {
        Some(d) if d < 10.0 => out.push(s(
            "info",
            "Internet download speed is low",
            format!("The last measurement was {d:.1} Mbps (a light test, so a fast line may show more)."),
            "Run the full test in Diagnostics, and compare with what your plan promises.",
        )),
        None => out.push(s(
            "info",
            "Internet speed has not been measured yet",
            "There is no speed measurement from this server.",
            "Press Measure now in the Overview, or leave the automatic schedule on.",
        )),
        _ => {}
    }
    if f.services_bad > 0 {
        out.push(s(
            "info",
            format!(
                "{} service{} slow or unreachable right now",
                f.services_bad,
                if f.services_bad == 1 { " is" } else { "s are" }
            ),
            "Measured from this server's connection.",
            "See Services and sites in the Overview; if many fail together, look at the connection or its DNS.",
        ));
    }
    if f.rules > f.comfortable_rules && f.comfortable_rules > 0 {
        out.push(s(
            "warn",
            "More blocklist rules than this machine handles comfortably",
            format!(
                "{} rules loaded; this {} machine is sized for about {}.",
                f.rules, f.tier, f.comfortable_rules
            ),
            "Turn off the largest lists you do not need.",
        ));
    }
    if f.mem_available.is_some_and(|m| m < 150 << 20) {
        out.push(s(
            "warn",
            "This server is low on free memory",
            "Less than 150 MB of memory is available.",
            "Close other programs on this machine or give it more memory.",
        ));
    }
    if f.disk_free.is_some_and(|d| d < 1 << 30) {
        out.push(s(
            "warn",
            "This server is low on disk space",
            "Less than 1 GiB is free where AEROLITH keeps its data.",
            "Free some space; backups and the query log need room.",
        ));
    }
    let rank = |x: &str| match x {
        "bad" => 0,
        "warn" => 1,
        _ => 2,
    };
    out.sort_by_key(|x| rank(x.severity));
    out
}

async fn probe_router(ip: IpAddr) -> (Vec<u16>, Option<f64>) {
    let mut set = tokio::task::JoinSet::new();
    for p in ROUTER_PORTS {
        let p = *p;
        set.spawn(async move {
            let t = Instant::now();
            let ok = matches!(
                tokio::time::timeout(Duration::from_millis(800), tokio::net::TcpStream::connect(SocketAddr::new(ip, p))).await,
                Ok(Ok(_))
            );
            (p, ok, t.elapsed().as_secs_f64() * 1000.0)
        });
    }
    let (mut open, mut best): (Vec<u16>, Option<f64>) = (vec![], None);
    while let Some(Ok((p, ok, ms))) = set.join_next().await {
        if ok {
            open.push(p);
            best = Some(best.map_or(ms, |b: f64| b.min(ms)));
        }
    }
    open.sort_unstable();
    (open, best.map(|b| (b * 10.0).round() / 10.0))
}

fn mem_available() -> Option<u64> {
    std::fs::read_to_string("/proc/meminfo")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("MemAvailable:")?.split_whitespace().next()?.parse::<u64>().ok())
        .map(|k| k * 1024)
}

impl Control {
    pub(super) async fn run_scan(self: &Ctl) -> Option<Scan> {
        if st().running.swap(true, Ordering::SeqCst) {
            return None;
        }
        let t0 = Instant::now();
        let dev = self.devices().await;
        let list: Vec<&serde_json::Value> = dev["devices"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter(|x| x["is_router"] != true && x["category"] != "this server")
                    .collect()
            })
            .unwrap_or_default();
        let macs: HashSet<String> = list.iter().filter_map(|x| x["mac"].as_str().map(str::to_string)).collect();
        let new_devices: Vec<String> = {
            let prev = st().seen_macs.lock();
            match &*prev {
                // The first scan only learns what is there.
                None => vec![],
                Some(p) => list
                    .iter()
                    .filter(|x| x["mac"].as_str().is_some_and(|m| !p.contains(m)))
                    .map(|x| {
                        format!(
                            "{} ({})",
                            x["name"].as_str().or(x["suggested_name"].as_str()).unwrap_or("unnamed"),
                            x["ip"].as_str().unwrap_or("?")
                        )
                    })
                    .collect(),
            }
        };
        *st().seen_macs.lock() = Some(macs);
        let own_dns: Vec<String> = list
            .iter()
            .filter_map(|x| {
                let p: Vec<&str> = x["own_dns"]
                    .as_array()?
                    .iter()
                    .filter_map(|v| v.as_str())
                    .filter(|v| *v != "Firefox secure-DNS check")
                    .collect();
                (!p.is_empty()).then(|| {
                    format!(
                        "{} ({})",
                        x["name"].as_str().or(x["suggested_name"].as_str()).unwrap_or("unnamed"),
                        p.join(", ")
                    )
                })
            })
            .collect();
        let router_ip = crate::insight::default_gateway().map(|(g, _)| g);
        let (open, ms) = match router_ip {
            Some(g) => probe_router(IpAddr::V4(g)).await,
            None => (vec![], None),
        };
        let ups = self.resolver.upstreams().status();
        let net = self.internet_view();
        let (hw, tuning) = crate::hardware::current(&self.data_dir);
        let facts = Facts {
            devices_total: list.len(),
            devices_using: list.iter().filter(|x| x["uses_aerolith"] == true).count(),
            unnamed: list.iter().filter(|x| x["name"].is_null()).count(),
            new_devices,
            own_dns,
            smart_devices: list
                .iter()
                .filter(|x| x["smart_home"].as_array().is_some_and(|a| !a.is_empty()))
                .count(),
            cameras: list.iter().filter(|x| x["category"] == "camera").count(),
            router_ip: router_ip.map(|g| g.to_string()),
            router_ms: ms,
            router_open: open.clone(),
            healthy_resolvers: ups.iter().filter(|u| u.healthy).count(),
            resolvers: ups.len(),
            down_mbps: net["speed"]["last_good"]["down_mbps"].as_f64(),
            services_bad: net["services"]["problems_now"].as_u64().unwrap_or(0) as usize,
            rules: self.settings.lock().lists.iter().filter_map(|l| l.rules).map(|r| r as u64).sum(),
            comfortable_rules: tuning.comfortable_rules,
            mem_available: mem_available(),
            disk_free: hw.disk_free,
            tier: tuning.tier,
        };
        let suggestions = suggest(&facts);
        let scan = Scan {
            ts: now_unix(),
            took_ms: t0.elapsed().as_millis() as u64,
            devices: json!({ "total": facts.devices_total, "using_aerolith": facts.devices_using, "unnamed": facts.unnamed, "new_since_last_scan": facts.new_devices, "own_secure_dns": facts.own_dns }),
            router: json!({ "ip": facts.router_ip, "latency_ms": facts.router_ms, "open_ports": open, "checked_ports": ROUTER_PORTS }),
            machine: json!({ "hardware": hw, "tuning": tuning, "memory_available": facts.mem_available, "service_memory": crate::insight::self_rss(), "rules_loaded": facts.rules }),
            suggestions,
        };
        {
            let mut h = st().history.lock();
            if h.len() >= 20 {
                h.pop_front();
            }
            h.push_back((scan.ts, scan.suggestions.len()));
        }
        *st().last.lock() = Some(scan.clone());
        st().running.store(false, Ordering::SeqCst);
        Some(scan)
    }

    fn scan_view(&self) -> serde_json::Value {
        let (hw, tuning) = crate::hardware::current(&self.data_dir);
        json!({
            "last": *st().last.lock(),
            "running": st().running.load(Ordering::SeqCst),
            "history": st().history.lock().iter().map(|(t, n)| json!({ "ts": t, "suggestions": n })).collect::<Vec<_>>(),
            "hardware": hw,
            "tuning": tuning,
            "every_hours": 6,
            "note": "The scan only reads. It looks at the devices this server can see, a few common ports on your router, DNS use, internet speed and services, and this machine's own capacity.",
        })
    }
}

pub(super) fn routes() -> Router<Ctl> {
    Router::new()
        .route("/api/v1/scan", get(|State(c): State<Ctl>| async move { Json(c.scan_view()) }))
        .route(
            "/api/v1/scan/run",
            post(|State(c): State<Ctl>| async move {
                c.run_scan().await;
                Json(c.scan_view())
            }),
        )
        .route(
            "/api/v1/hardware",
            get(|State(c): State<Ctl>| async move {
                Json(json!({ "hardware": crate::hardware::current(&c.data_dir).0, "tuning": crate::hardware::current(&c.data_dir).1 }))
            }),
        )
}

pub(super) fn spawn(ctl: Ctl) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(120)).await;
        loop {
            ctl.run_scan().await;
            tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Facts {
        Facts {
            resolvers: 4,
            healthy_resolvers: 4,
            down_mbps: Some(200.0),
            comfortable_rules: 1_500_000,
            tier: "medium",
            ..Default::default()
        }
    }

    #[test]
    fn a_healthy_network_has_nothing_to_fix() {
        assert!(suggest(&base()).is_empty());
    }

    #[test]
    fn every_suggestion_comes_from_a_measurement() {
        let f = Facts {
            healthy_resolvers: 0,
            router_open: vec![23, 80],
            router_ms: Some(40.0),
            devices_total: 6,
            devices_using: 1,
            unnamed: 4,
            new_devices: vec!["Phone (192.168.1.9)".into()],
            own_dns: vec!["TV (Google)".into()],
            smart_devices: 4,
            cameras: 2,
            down_mbps: Some(4.0),
            services_bad: 2,
            rules: 3_000_000,
            mem_available: Some(50 << 20),
            disk_free: Some(100 << 20),
            ..base()
        };
        let titles: Vec<String> = suggest(&f).into_iter().map(|x| x.title).collect();
        for needle in [
            "No DNS resolver",
            "Telnet",
            "plain HTTP",
            "answers slowly",
            "do not use AEROLITH",
            "own secure DNS",
            "new device",
            "no name",
            "speed is low",
            "slow or unreachable",
            "blocklist rules",
            "free memory",
            "disk space",
        ] {
            assert!(titles.iter().any(|t| t.contains(needle)), "missing: {needle} in {titles:?}");
        }
        // The worst problems come first.
        assert_eq!(suggest(&f)[0].severity, "bad");
    }

    #[test]
    fn unmeasured_things_are_not_flagged() {
        // No router data, no devices: no router or device advice; only the missing speed is mentioned.
        let f = Facts { down_mbps: None, ..base() };
        let s = suggest(&f);
        assert_eq!(s.len(), 1);
        assert!(s[0].title.contains("not been measured"));
    }
}
