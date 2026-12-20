//! Read-only views of the machine and the network: devices, interface traffic, server health,
//! routing, diagnostics and available updates. Everything shown is measured; what the service
//! cannot measure from its sandbox (for example ICMP ping, which needs extra privileges) is said.
use crate::control::Control;
use aerolith_core::journal::now_unix;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

// ----- routing -----

/// Default IPv4 gateway and its interface, from the kernel routing table.
pub fn default_gateway() -> Option<(Ipv4Addr, String)> {
    let t = std::fs::read_to_string("/proc/net/route").ok()?;
    t.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (f.len() > 2 && f[1] == "00000000").then(|| {
            let g = u32::from_str_radix(f[2], 16).ok()?;
            Some((Ipv4Addr::from(g.to_le_bytes()), f[0].to_string()))
        })?
    })
}

#[derive(Serialize)]
pub struct Route {
    pub interface: String,
    pub destination: String,
    pub gateway: Option<Ipv4Addr>,
    pub metric: u32,
}

pub fn routes() -> Vec<Route> {
    let Ok(t) = std::fs::read_to_string("/proc/net/route") else {
        return vec![];
    };
    t.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 8 {
                return None;
            }
            let ip = |h: &str| u32::from_str_radix(h, 16).ok().map(|v| Ipv4Addr::from(v.to_le_bytes()));
            let dst = ip(f[1])?;
            let mask = ip(f[7])?;
            let gw = ip(f[2]).filter(|g| !g.is_unspecified());
            let prefix = u32::from(mask).count_ones();
            Some(Route {
                interface: f[0].into(),
                destination: if dst.is_unspecified() && prefix == 0 {
                    "default".into()
                } else {
                    format!("{dst}/{prefix}")
                },
                gateway: gw,
                metric: f[6].parse().unwrap_or(0),
            })
        })
        .collect()
}

// ----- neighbours (devices) -----

#[derive(Debug, Clone, Serialize)]
pub struct Neighbour {
    pub ip: IpAddr,
    pub mac: String,
    pub interface: String,
}

/// IPv4 neighbours the kernel currently knows (ARP cache). Entries without a MAC are skipped.
pub fn arp_table() -> Vec<Neighbour> {
    let Ok(t) = std::fs::read_to_string("/proc/net/arp") else {
        return vec![];
    };
    t.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 6 || f[3] == "00:00:00:00:00:00" || f[2] == "0x0" {
                return None;
            }
            Some(Neighbour {
                ip: f[0].parse().ok()?,
                mac: f[3].to_lowercase(),
                interface: f[5].into(),
            })
        })
        .collect()
}

/// A locally administered MAC (second-lowest bit of the first byte) is usually a phone's or
/// laptop's private, randomised Wi-Fi address.
pub fn randomized_mac(mac: &str) -> bool {
    u8::from_str_radix(mac.get(0..2).unwrap_or("00"), 16).is_ok_and(|b| b & 0x02 != 0)
}

/// Asks the router (default gateway, port 53) for the name of a LAN address: home routers
/// usually know the names devices give themselves when they get an address by DHCP.
pub async fn router_name(router: Ipv4Addr, ip: IpAddr) -> Option<String> {
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RData, RecordType};
    let IpAddr::V4(v4) = ip else { return None };
    let o = v4.octets();
    let name = Name::from_ascii(format!("{}.{}.{}.{}.in-addr.arpa.", o[3], o[2], o[1], o[0])).ok()?;
    let mut m = Message::new();
    m.set_id(rand::random())
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true)
        .add_query(Query::query(name, RecordType::PTR));
    let up = dns_engine::upstream::Upstream::new(aerolith_core::config::UpstreamConfig {
        name: "router".into(),
        address: SocketAddr::new(IpAddr::V4(router), 53),
        protocol: aerolith_core::config::UpstreamProtocol::Udp,
    });
    let r = up.exchange(&m, Duration::from_millis(600)).await.ok()?;
    r.answers().iter().find_map(|a| match a.data() {
        RData::PTR(p) => Some(p.0.to_ascii().trim_end_matches('.').to_string()),
        _ => None,
    })
}

// ----- this server -----

fn meminfo() -> HashMap<String, u64> {
    std::fs::read_to_string("/proc/meminfo")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((k.to_string(), v.split_whitespace().next()?.parse::<u64>().ok()? * 1024))
        })
        .collect()
}

fn self_rss() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|l| {
            l.strip_prefix("VmRSS:")
                .and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok())
        })
        .map(|k| k * 1024)
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)] // field widths differ between platforms
fn disk(path: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is a valid NUL-terminated path and `s` a properly sized out-parameter.
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return None;
    }
    let bs = s.f_frsize as u64;
    Some((s.f_blocks as u64 * bs, s.f_bavail as u64 * bs))
}
#[cfg(not(unix))]
fn disk(_: &std::path::Path) -> Option<(u64, u64)> {
    None
}

pub fn server_status(data_dir: &std::path::Path, started: Instant) -> Value {
    let load: Vec<f64> = std::fs::read_to_string("/proc/loadavg")
        .unwrap_or_default()
        .split_whitespace()
        .take(3)
        .filter_map(|v| v.parse().ok())
        .collect();
    let m = meminfo();
    let uptime = std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|u| u.split_whitespace().next()?.parse::<f64>().ok());
    let cpus = std::thread::available_parallelism().map(|n| n.get()).ok();
    let (dtotal, dfree) = disk(data_dir).map_or((None, None), |(t, f)| (Some(t), Some(f)));
    json!({
        "os": std::fs::read_to_string("/etc/os-release").ok().and_then(|t| t.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=").map(|v| v.trim_matches('"').to_string()))),
        "kernel": std::fs::read_to_string("/proc/sys/kernel/osrelease").ok().map(|s| s.trim().to_string()),
        "cpus": cpus,
        "load": load,
        "memory_total": m.get("MemTotal"),
        "memory_available": m.get("MemAvailable"),
        "service_memory": self_rss(),
        "system_uptime_secs": uptime.map(|u| u as u64),
        "service_uptime_secs": started.elapsed().as_secs(),
        "disk_total": dtotal,
        "disk_free": dfree,
        "data_dir": data_dir,
        "version": aerolith_core::VERSION,
    })
}

// ----- interface traffic -----

#[derive(Clone, Serialize)]
pub struct TrafficSample {
    pub t: i64,
    /// Bytes per second received / sent over the last interval, per interface.
    pub rx_bps: f64,
    pub tx_bps: f64,
}

fn read_netdev() -> HashMap<String, (u64, u64)> {
    std::fs::read_to_string("/proc/net/dev")
        .unwrap_or_default()
        .lines()
        .skip(2)
        .filter_map(|l| {
            let (name, rest) = l.split_once(':')?;
            let f: Vec<u64> = rest.split_whitespace().filter_map(|v| v.parse().ok()).collect();
            (f.len() >= 9).then(|| (name.trim().to_string(), (f[0], f[8])))
        })
        .filter(|(n, _)| n != "lo")
        .collect()
}

/// Samples /proc/net/dev every 5 s and keeps 10 minutes per interface.
#[derive(Default)]
pub struct Traffic {
    pub history: parking_lot::Mutex<BTreeMap<String, VecDeque<TrafficSample>>>,
    pub totals: parking_lot::Mutex<HashMap<String, (u64, u64)>>,
}

const TRAFFIC_EVERY: Duration = Duration::from_secs(5);
const TRAFFIC_KEEP: usize = 120;

impl Traffic {
    pub fn spawn(self: std::sync::Arc<Self>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut last = read_netdev();
            let mut last_t = Instant::now();
            let mut tick = tokio::time::interval(TRAFFIC_EVERY);
            loop {
                tick.tick().await;
                let now = read_netdev();
                let dt = last_t.elapsed().as_secs_f64().max(0.001);
                last_t = Instant::now();
                let mut h = self.history.lock();
                for (name, (rx, tx)) in &now {
                    if let Some((prx, ptx)) = last.get(name) {
                        let q = h.entry(name.clone()).or_default();
                        q.push_back(TrafficSample {
                            t: now_unix(),
                            rx_bps: rx.saturating_sub(*prx) as f64 / dt,
                            tx_bps: tx.saturating_sub(*ptx) as f64 / dt,
                        });
                        while q.len() > TRAFFIC_KEEP {
                            q.pop_front();
                        }
                    }
                }
                *self.totals.lock() = now.clone();
                last = now;
            }
        })
    }

    pub fn view(&self) -> Value {
        let h = self.history.lock();
        let t = self.totals.lock();
        let ifs: Vec<Value> = h
            .iter()
            .map(|(name, q)| {
                let (rx, tx) = t.get(name).copied().unwrap_or((0, 0));
                json!({ "name": name, "rx_total": rx, "tx_total": tx, "samples": q })
            })
            .collect();
        json!({ "interval_secs": TRAFFIC_EVERY.as_secs(), "interfaces": ifs })
    }
}

// ----- diagnostics -----

#[derive(Serialize)]
pub struct Check {
    pub id: &'static str,
    pub name: &'static str,
    /// ok, warn, fail, skip
    pub status: &'static str,
    pub detail: String,
    pub ms: Option<f64>,
}

async fn tcp_time(addr: SocketAddr, timeout: Duration) -> Result<f64, String> {
    let t = Instant::now();
    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await {
        Ok(Ok(_)) => Ok(t.elapsed().as_secs_f64() * 1000.0),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("no answer".into()),
    }
}

fn check(id: &'static str, name: &'static str, status: &'static str, detail: impl Into<String>, ms: Option<f64>) -> Check {
    Check {
        id,
        name,
        status,
        detail: detail.into(),
        ms,
    }
}

pub async fn diagnostics(ctl: &Control) -> Value {
    let mut out = vec![];
    let t2 = Duration::from_secs(2);

    // 1. Gateway
    let gw = default_gateway();
    match gw {
        None => out.push(check(
            "gateway",
            "Router (default gateway)",
            "fail",
            "No default route: this server has no way out of the local network.",
            None,
        )),
        Some((g, ifname)) => {
            let mut answered = None;
            for port in [53u16, 80, 443] {
                if let Ok(ms) = tcp_time(SocketAddr::new(IpAddr::V4(g), port), Duration::from_millis(800)).await {
                    answered = Some((port, ms));
                    break;
                }
            }
            out.push(match answered {
                Some((p, ms)) => check("gateway", "Router (default gateway)", "ok", format!("{g} via {ifname} answered on TCP port {p}"), Some(ms)),
                None => check("gateway", "Router (default gateway)", "warn", format!("{g} via {ifname} did not answer on TCP 53/80/443. Many routers ignore these ports; ping is not available to the service."), None),
            });
        }
    }

    // 2. Internet reachability (TCP to well-known anycast addresses)
    let mut best = None;
    for a in ["1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"] {
        if let Ok(ms) = tcp_time(a.parse().unwrap(), t2).await {
            best = Some((a, ms));
            break;
        }
    }
    out.push(match best {
        Some((a, ms)) => check(
            "internet",
            "Internet connection (IPv4)",
            "ok",
            format!("Connected to {a}"),
            Some(ms),
        ),
        None => check(
            "internet",
            "Internet connection (IPv4)",
            "fail",
            "Could not open a connection to 1.1.1.1, 8.8.8.8 or 9.9.9.9 on port 443.",
            None,
        ),
    });

    // 3. IPv6
    let v6 = crate::control::interfaces()
        .iter()
        .any(|(_, ip)| matches!(ip, IpAddr::V6(v) if (v.segments()[0] & 0xe000) == 0x2000));
    if !v6 {
        out.push(check(
            "ipv6",
            "Internet connection (IPv6)",
            "skip",
            "This server has no public IPv6 address.",
            None,
        ));
    } else {
        out.push(match tcp_time("[2606:4700:4700::1111]:443".parse().unwrap(), t2).await {
            Ok(ms) => check(
                "ipv6",
                "Internet connection (IPv6)",
                "ok",
                "Connected to 2606:4700:4700::1111",
                Some(ms),
            ),
            Err(e) => check(
                "ipv6",
                "Internet connection (IPv6)",
                "warn",
                format!("IPv6 address present but no connection: {e}"),
                None,
            ),
        });
    }

    // 4. Each upstream resolver
    for u in ctl.resolver.upstreams().status() {
        let cfg = aerolith_core::config::UpstreamConfig {
            name: u.name.clone(),
            address: u.address,
            protocol: u.protocol,
        };
        let r = dns_engine::bench::bench_one(cfg, 1, t2).await;
        let ok = r.successes > 0;
        out.push(Check {
            id: "upstream",
            name: "Upstream resolver",
            status: if r.success_rate >= 0.9 {
                "ok"
            } else if ok {
                "warn"
            } else {
                "fail"
            },
            detail: format!("{} ({}) answered {} of {} test queries", u.name, u.address, r.successes, r.samples),
            ms: r.median_ms,
        });
    }

    // 5. Resolution through AEROLITH (filter + cache + upstreams)
    let t = Instant::now();
    let addrs = crate::control::lookup(&ctl.resolver, "example.com", hickory_proto::rr::RecordType::A).await;
    let ms = t.elapsed().as_secs_f64() * 1000.0;
    out.push(if addrs.is_empty() {
        check(
            "aerolith",
            "Resolution through AEROLITH",
            "fail",
            "example.com could not be resolved.",
            None,
        )
    } else {
        check(
            "aerolith",
            "Resolution through AEROLITH",
            "ok",
            format!(
                "example.com → {}",
                addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ")
            ),
            Some(ms),
        )
    });

    // 6. HTTPS to the web
    let t = Instant::now();
    out.push(match ctl.http.get("https://www.google.com/generate_204").send().await {
        Ok(r) if r.status().as_u16() == 204 => check(
            "https",
            "Secure web access (HTTPS)",
            "ok",
            "www.google.com answered 204",
            Some(t.elapsed().as_secs_f64() * 1000.0),
        ),
        Ok(r) => check(
            "https",
            "Secure web access (HTTPS)",
            "warn",
            format!("Unexpected answer {} (a captive portal or proxy may be in the way)", r.status()),
            None,
        ),
        Err(e) => check(
            "https",
            "Secure web access (HTTPS)",
            "fail",
            format!("No HTTPS connection: {}", crate::control::root_cause(&e)),
            None,
        ),
    });

    let first_fail = out.iter().find(|c| c.status == "fail");
    let summary = match first_fail.map(|c| c.id) {
        None if out.iter().any(|c| c.status == "warn") => "Everything needed works; see the warnings below.".to_string(),
        None => "Everything works: router, internet, DNS and HTTPS.".to_string(),
        Some("gateway") => "This server has no route to the internet: check its network settings or cable/Wi-Fi.".to_string(),
        Some("internet") => {
            "The local network works but the internet does not answer: the problem is most likely the router or the internet provider."
                .to_string()
        }
        Some("upstream") => "One or more upstream resolvers do not answer; AEROLITH fails over to the next one automatically.".to_string(),
        Some("aerolith") => "Internet works but names cannot be resolved: check the upstream resolvers in DNS Intelligence.".to_string(),
        Some(_) => "Names resolve but HTTPS fails: a firewall, proxy or captive portal may be blocking web traffic.".to_string(),
    };
    json!({ "ran_unix": now_unix(), "summary": summary, "checks": out, "note": "Ping (ICMP) needs privileges the service does not have; reachability is measured with TCP connections and DNS queries." })
}

// ----- updates -----

pub async fn check_updates(ctl: &Control) -> Value {
    let u = &ctl.base.updates;
    let current = aerolith_core::VERSION;
    if u.github_owner.is_empty() {
        return json!({ "current": current, "configured": false });
    }
    let url = format!("https://api.github.com/repos/{}/{}/releases/latest", u.github_owner, u.github_repo);
    let resp = ctl.http.get(&url).header("Accept", "application/vnd.github+json").send().await;
    let base = json!({ "current": current, "configured": true, "repository": format!("{}/{}", u.github_owner, u.github_repo), "checked_unix": now_unix() });
    let mut v = base;
    match resp {
        Ok(r) if r.status().as_u16() == 404 => {
            v["latest"] = Value::Null;
            v["message"] = json!("No release has been published yet.");
        }
        Ok(r) if r.status().is_success() => match r.json::<Value>().await {
            Ok(rel) => {
                let tag = rel["tag_name"].as_str().unwrap_or("").trim_start_matches('v').to_string();
                v["latest"] = json!(tag);
                v["newer"] = json!(version_newer(&tag, current));
                v["published"] = rel["published_at"].clone();
                v["notes"] = rel["body"].clone();
                v["url"] = rel["html_url"].clone();
            }
            Err(e) => v["error"] = json!(format!("unreadable answer from GitHub: {e}")),
        },
        Ok(r) => v["error"] = json!(format!("GitHub answered {}", r.status())),
        Err(e) => v["error"] = json!(format!("could not reach GitHub: {}", crate::control::root_cause(&e))),
    }
    v
}

pub fn version_newer(candidate: &str, current: &str) -> bool {
    let p = |s: &str| {
        s.split(['.', '-'])
            .take(3)
            .map(|x| x.parse::<u64>().unwrap_or(0))
            .collect::<Vec<_>>()
    };
    p(candidate) > p(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_numerically() {
        assert!(version_newer("0.1.10", "0.1.9"));
        assert!(!version_newer("0.1.3", "0.1.3"));
        assert!(!version_newer("0.1.2", "0.1.3"));
        assert!(version_newer("1.0.0", "0.9.9"));
    }

    #[test]
    fn randomized_macs() {
        assert!(randomized_mac("da:a1:19:00:00:01"));
        assert!(!randomized_mac("00:1a:2b:3c:4d:5e"));
    }
}
