//! Routers and switches AEROLITH can read from. Today: MikroTik RouterOS 7 through its REST API.
//!
//! Read-only by design: only GET requests are ever sent, so a mistake here cannot change the
//! router. The account to give it is a read-only one (the setup lines are shown in the interface).
//! What is read: model and load, interface counters (turned into rates), and the DHCP leases and
//! ARP table, whose host names are offered as device names. The router must be on a private
//! address; its certificate is usually self-signed, so it is accepted without a check on that link.
mod openwrt;
mod snmp;

use super::{bad, ApiError, Control, Ctl};
use aerolith_core::journal::now_unix;
use aerolith_core::settings::{RouterCfg, ROUTER_KINDS};
use axum::extract::{Path, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::Duration;

#[derive(Clone, Serialize, Debug, PartialEq)]
pub struct Iface {
    pub name: String,
    pub kind: String,
    pub running: bool,
    pub disabled: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Bits per second since the previous reading; `None` until two readings exist.
    pub rx_bps: Option<f64>,
    pub tx_bps: Option<f64>,
}

#[derive(Clone, Serialize, Debug, PartialEq)]
pub struct Lease {
    pub ip: String,
    pub mac: String,
    pub host: Option<String>,
    pub active: bool,
}

#[derive(Clone, Serialize, Debug, Default)]
pub struct Snap {
    pub ts: i64,
    pub version: Option<String>,
    pub board: Option<String>,
    pub identity: Option<String>,
    pub uptime: Option<String>,
    pub cpu_load: Option<u32>,
    pub mem_free: Option<u64>,
    pub mem_total: Option<u64>,
    pub interfaces: Vec<Iface>,
    pub leases: Vec<Lease>,
    pub arp_entries: usize,
}

#[derive(Default)]
struct Entry {
    snap: Option<Snap>,
    error: Option<String>,
    last_try: i64,
    /// Consecutive failed reads (an alert goes out at three).
    fails: u32,
    counters: HashMap<String, (i64, u64, u64)>,
}

#[derive(Default)]
struct Store {
    entries: HashMap<String, Entry>,
    names: HashMap<String, String>,
}

fn store() -> &'static parking_lot::Mutex<Store> {
    static S: OnceLock<parking_lot::Mutex<Store>> = OnceLock::new();
    S.get_or_init(Default::default)
}

/// A device name taken from a router's DHCP leases (matched by MAC address first, then by IP).
pub fn lease_name(mac: Option<&str>, ip: &str) -> Option<String> {
    let st = store().lock();
    mac.and_then(|m| st.names.get(&m.to_lowercase()))
        .or_else(|| st.names.get(ip))
        .cloned()
}

// RouterOS sends every value as a string.
fn s_of(v: &Value, k: &str) -> Option<String> {
    match v.get(k)? {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}
fn u_of(v: &Value, k: &str) -> Option<u64> {
    s_of(v, k)?.parse().ok()
}
fn b_of(v: &Value, k: &str) -> bool {
    s_of(v, k).is_some_and(|s| s == "true" || s == "yes")
}

/// What the router returned, before the rates are worked out.
#[derive(Default, Debug)]
pub struct Raw {
    pub resource: Value,
    pub identity: Value,
    pub interfaces: Vec<Value>,
    pub leases: Vec<Value>,
    pub arp: Vec<Value>,
}

/// Bits per second since the previous reading of this interface (`None` without one).
fn rates(counters: &mut HashMap<String, (i64, u64, u64)>, name: &str, now: i64, rx: u64, tx: u64) -> (Option<f64>, Option<f64>) {
    let r = match counters.get(name) {
        // A counter that went down means the device restarted or the counter wrapped.
        Some((t, prx, ptx)) if now > *t && rx >= *prx && tx >= *ptx => {
            let dt = (now - *t) as f64;
            (Some(((rx - prx) * 8) as f64 / dt), Some(((tx - ptx) * 8) as f64 / dt))
        }
        _ => (None, None),
    };
    counters.insert(name.to_string(), (now, rx, tx));
    r
}

fn secs_text(s: u64) -> String {
    format!("{}d{}h", s / 86400, s % 86400 / 3600)
}

/// What a read of any supported device returned.
pub enum Reading {
    Ros(Raw),
    Snmp(snmp::Read),
    Owrt(openwrt::Read),
}

pub fn build_any(r: &Reading, now: i64, counters: &mut HashMap<String, (i64, u64, u64)>) -> Snap {
    match r {
        Reading::Ros(raw) => build(raw, now, counters),
        Reading::Snmp(x) => {
            let interfaces = x
                .ifaces
                .iter()
                .map(|i| {
                    let (rx_bps, tx_bps) = rates(counters, &i.name, now, i.rx, i.tx);
                    Iface {
                        name: i.name.clone(),
                        kind: "snmp".into(),
                        running: i.up,
                        disabled: i.admin_down,
                        rx_bytes: i.rx,
                        tx_bytes: i.tx,
                        rx_bps: rx_bps.map(f64::round),
                        tx_bps: tx_bps.map(f64::round),
                    }
                })
                .collect();
            Snap {
                ts: now,
                board: x.descr.clone(),
                identity: x.name.clone(),
                uptime: x.uptime_secs.map(secs_text),
                interfaces,
                arp_entries: x.arp,
                ..Default::default()
            }
        }
        Reading::Owrt(x) => {
            let mut interfaces = vec![];
            if let Some(m) = x.devices.as_object() {
                let mut names: Vec<&String> = m.keys().collect();
                names.sort();
                for n in names {
                    let d = &m[n];
                    let st = &d["statistics"];
                    let (rx, tx) = (st["rx_bytes"].as_u64().unwrap_or(0), st["tx_bytes"].as_u64().unwrap_or(0));
                    let (rx_bps, tx_bps) = rates(counters, n, now, rx, tx);
                    interfaces.push(Iface {
                        name: n.clone(),
                        kind: d["type"].as_str().unwrap_or("").to_string(),
                        running: d["up"].as_bool().unwrap_or(false),
                        disabled: false,
                        rx_bytes: rx,
                        tx_bytes: tx,
                        rx_bps: rx_bps.map(f64::round),
                        tx_bps: tx_bps.map(f64::round),
                    });
                }
            }
            let leases: Vec<Lease> = x
                .leases
                .iter()
                .filter(|(ip, _, _)| ip.parse::<IpAddr>().is_ok())
                .map(|(ip, mac, host)| Lease {
                    ip: ip.clone(),
                    mac: mac.clone(),
                    host: host.clone().map(|h| h.chars().take(60).collect()),
                    active: true,
                })
                .collect();
            let load = x.info["load"][0].as_f64().map(|l| l / 65536.0);
            Snap {
                ts: now,
                version: x.board["release"]["description"].as_str().map(str::to_string),
                board: x.board["model"].as_str().map(str::to_string),
                identity: x.board["hostname"].as_str().map(str::to_string),
                uptime: x.info["uptime"].as_u64().map(secs_text),
                // Load average over 1 minute, as a share of one core.
                cpu_load: load.map(|l| ((l * 100.0).round() as u32).min(100)),
                mem_free: x.info["memory"]["free"].as_u64(),
                mem_total: x.info["memory"]["total"].as_u64(),
                interfaces,
                arp_entries: leases.len(),
                leases,
            }
        }
    }
}

/// Turns a raw reading into a snapshot, using the previous counters for the rates.
pub fn build(raw: &Raw, now: i64, counters: &mut HashMap<String, (i64, u64, u64)>) -> Snap {
    let mut interfaces = vec![];
    for i in &raw.interfaces {
        let Some(name) = s_of(i, "name") else { continue };
        let (rx, tx) = (u_of(i, "rx-byte").unwrap_or(0), u_of(i, "tx-byte").unwrap_or(0));
        let (rx_bps, tx_bps) = rates(counters, &name, now, rx, tx);
        interfaces.push(Iface {
            kind: s_of(i, "type").unwrap_or_default(),
            running: b_of(i, "running"),
            disabled: b_of(i, "disabled"),
            name,
            rx_bytes: rx,
            tx_bytes: tx,
            rx_bps: rx_bps.map(|v| v.round()),
            tx_bps: tx_bps.map(|v| v.round()),
        });
    }
    let leases = raw
        .leases
        .iter()
        .filter_map(|l| {
            let ip = s_of(l, "active-address").or_else(|| s_of(l, "address"))?;
            ip.parse::<IpAddr>().ok()?;
            Some(Lease {
                ip,
                mac: s_of(l, "mac-address").or_else(|| s_of(l, "active-mac-address"))?.to_lowercase(),
                host: s_of(l, "host-name")
                    .or_else(|| s_of(l, "comment"))
                    .map(|h| h.chars().take(60).collect()),
                active: s_of(l, "status").is_some_and(|s| s == "bound"),
            })
        })
        .collect();
    Snap {
        ts: now,
        version: s_of(&raw.resource, "version"),
        board: s_of(&raw.resource, "board-name"),
        identity: s_of(&raw.identity, "name"),
        uptime: s_of(&raw.resource, "uptime"),
        cpu_load: u_of(&raw.resource, "cpu-load").map(|v| v.min(100) as u32),
        mem_free: u_of(&raw.resource, "free-memory"),
        mem_total: u_of(&raw.resource, "total-memory"),
        interfaces,
        leases,
        arp_entries: raw.arp.len(),
    }
}

async fn get_json(c: &reqwest::Client, base: &str, path: &str, user: &str, pass: &str) -> Result<Value, String> {
    let r = c
        .get(format!("{base}/rest/{path}"))
        .basic_auth(user, Some(pass))
        .send()
        .await
        .map_err(|e| format!("could not reach the router: {e}"))?;
    match r.status().as_u16() {
        200 => {}
        401 | 403 => return Err("the router refused the user name or password (or that user cannot read)".into()),
        404 => return Err("the router has no REST API at that address (RouterOS 7 with www-ssl enabled is needed)".into()),
        s => return Err(format!("the router answered {s}")),
    }
    let b = r.bytes().await.map_err(|e| e.to_string())?;
    if b.len() > 4 << 20 {
        return Err("the router's answer is too large".into());
    }
    serde_json::from_slice(&b).map_err(|e| format!("not a RouterOS answer: {e}"))
}

/// Reads a router. Only GET requests.
pub async fn fetch(base: &str, user: &str, pass: &str) -> Result<Raw, String> {
    let c = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
        .build()
        .map_err(|e| e.to_string())?;
    let list = |v: Value| match v {
        Value::Array(a) => a,
        _ => vec![],
    };
    Ok(Raw {
        resource: get_json(&c, base, "system/resource", user, pass).await?,
        identity: get_json(&c, base, "system/identity", user, pass).await.unwrap_or_default(),
        interfaces: list(get_json(&c, base, "interface", user, pass).await?),
        // Not every router runs a DHCP server; a missing list is not an error.
        leases: list(get_json(&c, base, "ip/dhcp-server/lease", user, pass).await.unwrap_or_default()),
        arp: list(get_json(&c, base, "ip/arp", user, pass).await.unwrap_or_default()),
    })
}

async fn read_device(cfg: &RouterCfg) -> Result<Reading, String> {
    match cfg.kind.as_str() {
        "snmp" => {
            let addr = snmp_addr(&cfg.url).ok_or("give the device as snmp://<its private IP address>")?;
            snmp::read(addr, &cfg.password).await.map(Reading::Snmp)
        }
        "openwrt" if private_url(&cfg.url) => openwrt::read(&cfg.url, &cfg.user, &cfg.password).await.map(Reading::Owrt),
        "mikrotik" if private_url(&cfg.url) => fetch(&cfg.url, &cfg.user, &cfg.password).await.map(Reading::Ros),
        _ => Err("the router must be given as https://<its private IP address>".into()),
    }
}

/// `snmp://192.168.1.2[:161]` as a socket address, when the host is a private IP address.
pub fn snmp_addr(url: &str) -> Option<std::net::SocketAddr> {
    let rest = url.strip_prefix("snmp://")?;
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => (h, p.parse::<u16>().ok()?),
        _ => (rest, 161),
    };
    let ip: IpAddr = host.trim_matches(['[', ']']).parse().ok()?;
    crate::tls::is_private_client(ip).then(|| std::net::SocketAddr::new(ip, port))
}

fn private_url(url: &str) -> bool {
    reqwest::Url::parse(url)
        .ok()
        .filter(|u| u.scheme() == "https")
        .and_then(|u| u.host_str().and_then(|h| h.trim_matches(['[', ']']).parse::<IpAddr>().ok()))
        .is_some_and(crate::tls::is_private_client)
}

impl Control {
    pub(super) async fn poll_router(&self, id: &str) -> Result<(), String> {
        let cfg = self
            .settings
            .lock()
            .routers
            .iter()
            .find(|r| r.id == id)
            .cloned()
            .ok_or("no such router")?;
        store().lock().entries.entry(id.to_string()).or_default().last_try = now_unix();
        let res = read_device(&cfg).await;
        // The lock is held only inside this block (no await while it is held).
        let outcome: Result<(), (String, bool)> = {
            let mut st = store().lock();
            match res {
                Ok(raw) => {
                    let e = st.entries.entry(id.to_string()).or_default();
                    e.fails = 0;
                    let snap = build_any(&raw, now_unix(), &mut e.counters);
                    e.snap = Some(snap.clone());
                    e.error = None;
                    // Names for the Devices screen: the host name each device told the router's DHCP server.
                    for l in snap.leases.iter().filter(|l| l.host.is_some()) {
                        let n = l.host.clone().unwrap_or_default();
                        st.names.insert(l.mac.clone(), n.clone());
                        st.names.entry(l.ip.clone()).or_insert(n);
                    }
                    Ok(())
                }
                Err(msg) => {
                    // The password must never end up in a message.
                    let msg = if cfg.password.is_empty() {
                        msg
                    } else {
                        msg.replace(&cfg.password, "***")
                    };
                    let e = st.entries.entry(id.to_string()).or_default();
                    e.error = Some(msg.clone());
                    e.fails += 1;
                    Err((msg, e.fails == 3))
                }
            }
        };
        match outcome {
            Ok(()) => Ok(()),
            Err((msg, third)) => {
                if third {
                    self.alert(
                        "router_down",
                        &cfg.id,
                        format!("{} is not answering", cfg.name),
                        format!("The last three reads failed: {msg}"),
                    )
                    .await;
                }
                Err(msg)
            }
        }
    }

    fn routers_view(&self) -> Value {
        let s = self.settings.lock();
        let st = store().lock();
        let list: Vec<Value> = s
            .routers
            .iter()
            .map(|r| {
                let e = st.entries.get(&r.id);
                json!({
                    "id": r.id, "name": r.name, "kind": r.kind, "url": r.url, "user": r.user,
                    "password_saved": !r.password.is_empty(), "every_min": r.every_min,
                    "last_try_unix": e.and_then(|e| (e.last_try > 0).then_some(e.last_try)),
                    "error": e.and_then(|e| e.error.clone()),
                    "status": e.and_then(|e| e.snap.clone()),
                })
            })
            .collect();
        json!({
            "routers": list,
            "kinds": ROUTER_KINDS,
            "setup_mikrotik": [
                "/ip service enable www-ssl",
                "/user group add name=aerolith-read policy=read,rest-api,api",
                "/user add name=aerolith group=aerolith-read password=<choose a password>",
                "/ip service set www-ssl address=<this server's address>/32"
            ],
            "setup_openwrt": [
                "opkg update && opkg install uhttpd-mod-ubus rpcd luci-mod-rpc",
                "passwd aerolith   (first create the system user, e.g. with: echo 'aerolith:x:1100:1100::/:/bin/false' >> /etc/passwd)",
                "echo '{\"aerolith-read\":{\"description\":\"AEROLITH read-only\",\"read\":{\"ubus\":{\"system\":[\"board\",\"info\"],\"network.device\":[\"status\"],\"luci-rpc\":[\"getDHCPLeases\",\"getHostHints\"]}}}}' > /usr/share/rpcd/acl.d/aerolith.json",
                "uci add rpcd login && uci set rpcd.@login[-1].username=aerolith && uci set rpcd.@login[-1].password='$p$aerolith' && uci add_list rpcd.@login[-1].read=aerolith-read && uci commit rpcd",
                "service rpcd restart && service uhttpd restart"
            ],
            "setup_snmp": [
                "Enable SNMP v2c on the switch or router and create a read-only community (not \"public\" if it can be avoided).",
                "Allow only this server's address to query it.",
                "Give the device here as snmp://<its IP address>, with the community in the password field."
            ],
            "note": "Read-only: AEROLITH only asks the router for status and never changes it. Tested against simulated RouterOS answers, not against a real router yet; if something looks wrong on yours, the error shown here says what the router answered.",
        })
    }

    async fn save_router(&self, b: RouterBody) -> Result<Value, ApiError> {
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        let id =
            b.id.clone()
                .filter(|i| !i.is_empty())
                .unwrap_or_else(|| format!("r{}", now_unix() % 100_000_000));
        let old = next.routers.iter().find(|r| r.id == id).cloned();
        let url = b
            .url
            .unwrap_or_else(|| old.as_ref().map(|o| o.url.clone()).unwrap_or_default())
            .trim()
            .trim_end_matches('/')
            .to_string();
        let kind = b
            .kind
            .clone()
            .or_else(|| old.as_ref().map(|o| o.kind.clone()))
            .unwrap_or_else(|| "mikrotik".into());
        if !ROUTER_KINDS.contains(&kind.as_str()) {
            return Err(bad("the kind must be mikrotik, openwrt or snmp"));
        }
        if kind == "snmp" {
            if snmp_addr(&url).is_none() {
                return Err(bad("give the device as snmp://<its private IP address>"));
            }
        } else if !private_url(&url) {
            return Err(bad("the router must be given as https://<its private IP address>"));
        }
        let password = match b.password.filter(|p| !p.is_empty()) {
            Some(p) => p,
            None => old.as_ref().map(|o| o.password.clone()).ok_or_else(|| {
                bad(if kind == "snmp" {
                    "enter the SNMP community (read-only)"
                } else {
                    "enter the password of the read-only user"
                })
            })?,
        };
        let cfg = RouterCfg {
            id: id.clone(),
            name: b
                .name
                .or_else(|| old.as_ref().map(|o| o.name.clone()))
                .unwrap_or_else(|| "Router".into()),
            kind: kind.clone(),
            url,
            // SNMP v2c has no user name: the community (stored as the password) is the credential.
            user: if kind == "snmp" {
                "snmp".into()
            } else {
                b.user.or_else(|| old.as_ref().map(|o| o.user.clone())).unwrap_or_default()
            },
            password,
            every_min: b.every_min.or(old.as_ref().map(|o| o.every_min)).unwrap_or(5),
        };
        match next.routers.iter_mut().find(|r| r.id == id) {
            Some(r) => *r = cfg.clone(),
            None => next.routers.push(cfg.clone()),
        }
        self.commit(next)?;
        self.journal("routers", "save", &format!("router “{}” ({})", cfg.name, cfg.url), None, None);
        let _ = self.poll_router(&id).await;
        Ok(self.routers_view())
    }

    async fn delete_router(&self, id: &str) -> Result<Value, ApiError> {
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        let before = next.routers.len();
        next.routers.retain(|r| r.id != id);
        if next.routers.len() == before {
            return Err(bad("no such router"));
        }
        self.commit(next)?;
        {
            let mut st = store().lock();
            st.entries.remove(id);
            st.names.clear();
        }
        self.journal("routers", "delete", &format!("router {id} removed"), None, None);
        Ok(self.routers_view())
    }
}

#[derive(Deserialize)]
struct RouterBody {
    id: Option<String>,
    name: Option<String>,
    kind: Option<String>,
    url: Option<String>,
    user: Option<String>,
    password: Option<String>,
    every_min: Option<u32>,
}

pub(super) fn routes() -> Router<Ctl> {
    Router::new()
        .route(
            "/api/v1/routers",
            get(|State(c): State<Ctl>| async move { Json(c.routers_view()) })
                .put(|State(c): State<Ctl>, Json(b): Json<RouterBody>| async move { c.save_router(b).await.map(Json) }),
        )
        .route(
            "/api/v1/routers/{id}",
            axum::routing::delete(|State(c): State<Ctl>, Path(id): Path<String>| async move { c.delete_router(&id).await.map(Json) }),
        )
        .route(
            "/api/v1/routers/{id}/poll",
            post(|State(c): State<Ctl>, Path(id): Path<String>| async move {
                match c.poll_router(&id).await {
                    Ok(()) => Ok(Json(c.routers_view())),
                    Err(e) => Err(bad(&e)),
                }
            }),
        )
}

pub(super) fn spawn(ctl: Ctl) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(20)).await;
        loop {
            let due: Vec<String> = {
                let now = now_unix();
                let s = ctl.settings.lock();
                let st = store().lock();
                s.routers
                    .iter()
                    .filter(|r| {
                        st.entries
                            .get(&r.id)
                            .is_none_or(|e| now - e.last_try >= i64::from(r.every_min) * 60)
                    })
                    .map(|r| r.id.clone())
                    .collect()
            };
            for id in due {
                let _ = ctl.poll_router(&id).await;
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::get as aget;

    fn auth_ok(h: &HeaderMap) -> bool {
        // "aerolith:s3cret" in Basic auth.
        h.get("authorization").and_then(|v| v.to_str().ok()) == Some("Basic YWVyb2xpdGg6czNjcmV0")
    }

    /// A stand-in for RouterOS' REST API (answers copy the shape and string-valued fields of RouterOS 7).
    async fn fake_router(counter: std::sync::Arc<std::sync::atomic::AtomicU64>) -> String {
        let c2 = counter.clone();
        let app: Router = Router::new()
            .route("/rest/system/resource", aget(|h: HeaderMap| async move {
                if !auth_ok(&h) { return Err(StatusCode::UNAUTHORIZED); }
                Ok(Json(json!({"version":"7.15 (stable)","board-name":"RB5009UG+S+","uptime":"3d4h","cpu-load":"7","free-memory":"900000000","total-memory":"1073741824"})))
            }))
            .route("/rest/system/identity", aget(|| async { Json(json!({"name":"core-router"})) }))
            .route("/rest/interface", aget(move || {
                let n = c2.fetch_add(1_000_000, std::sync::atomic::Ordering::SeqCst);
                async move {
                    Json(json!([
                        {"name":"ether1","type":"ether","running":"true","disabled":"false","rx-byte":(1_000_000 + n).to_string(),"tx-byte":(500_000 + n / 2).to_string()},
                        {"name":"ether2","type":"ether","running":"false","disabled":"true","rx-byte":"0","tx-byte":"0"}
                    ]))
                }
            }))
            .route("/rest/ip/dhcp-server/lease", aget(|| async {
                Json(json!([
                    {"address":"192.168.88.20","mac-address":"AA:BB:CC:00:11:22","host-name":"Maria-iPhone","status":"bound"},
                    {"address":"192.168.88.21","mac-address":"AA:BB:CC:00:11:23","status":"waiting"},
                    {"address":"not-an-ip","mac-address":"AA:BB:CC:00:11:24","host-name":"x"}
                ]))
            }))
            .route("/rest/ip/arp", aget(|| async { Json(json!([{"address":"192.168.88.20"},{"address":"192.168.88.21"}])) }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn reads_a_router_and_works_out_rates() {
        let counter = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let base = fake_router(counter).await;
        let mut counters = HashMap::new();
        let raw = fetch(&base, "aerolith", "s3cret").await.unwrap();
        let a = build(&raw, 1000, &mut counters);
        assert_eq!(a.board.as_deref(), Some("RB5009UG+S+"));
        assert_eq!(a.identity.as_deref(), Some("core-router"));
        assert_eq!((a.cpu_load, a.mem_total), (Some(7), Some(1_073_741_824)));
        assert_eq!(a.interfaces.len(), 2);
        assert!(a.interfaces[0].running && a.interfaces[1].disabled && !a.interfaces[1].running);
        assert_eq!(a.interfaces[0].rx_bps, None, "no rate from a single reading");
        // Only the lease with a valid address and MAC is kept; names only where the device gave one.
        assert_eq!(a.leases.len(), 2);
        assert_eq!(a.leases[0].host.as_deref(), Some("Maria-iPhone"));
        assert!(a.leases[0].active && !a.leases[1].active);
        assert_eq!(a.arp_entries, 2);

        // Second reading 10 s later: the fake adds 1 MB of received data per call.
        let raw = fetch(&base, "aerolith", "s3cret").await.unwrap();
        let b = build(&raw, 1010, &mut counters);
        assert_eq!(b.interfaces[0].rx_bps, Some(800_000.0)); // 1 MB in 10 s = 0.8 Mbit/s
        assert_eq!(b.interfaces[0].tx_bps, Some(400_000.0));
        assert_eq!(b.interfaces[1].rx_bps, Some(0.0));
    }

    #[tokio::test]
    async fn a_wrong_password_is_reported_plainly() {
        let base = fake_router(Default::default()).await;
        let e = fetch(&base, "aerolith", "wrong").await.unwrap_err();
        assert!(e.contains("refused"), "{e}");
        let e = fetch("http://127.0.0.1:9", "a", "b").await.unwrap_err();
        assert!(e.contains("could not reach"), "{e}");
    }

    #[test]
    fn a_counter_that_goes_down_gives_no_rate() {
        let mut counters = HashMap::new();
        counters.insert("ether1".to_string(), (100, 5_000, 5_000));
        let raw = Raw {
            interfaces: vec![json!({"name":"ether1","rx-byte":"10","tx-byte":"10"})],
            ..Default::default()
        };
        let s = build(&raw, 110, &mut counters);
        assert_eq!(s.interfaces[0].rx_bps, None);
    }

    #[test]
    fn snmp_addresses_must_be_private_ip_addresses() {
        assert_eq!(snmp_addr("snmp://192.168.1.2").unwrap().to_string(), "192.168.1.2:161");
        assert_eq!(snmp_addr("snmp://10.0.0.9:1161").unwrap().port(), 1161);
        assert!(snmp_addr("snmp://8.8.8.8").is_none());
        assert!(snmp_addr("snmp://switch.lan").is_none());
        assert!(snmp_addr("https://192.168.1.2").is_none());
    }

    #[test]
    fn only_private_https_addresses_are_accepted() {
        assert!(private_url("https://192.168.88.1"));
        assert!(private_url("https://10.0.0.1:8729"));
        assert!(!private_url("http://192.168.88.1"));
        assert!(!private_url("https://8.8.8.8"));
        assert!(!private_url("https://router.example.com"));
    }
}
