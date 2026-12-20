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

// ----- internet connections (WANs) -----

/// Every default route of the kernel: (interface, gateway, metric). The lowest metric is used.
pub fn default_routes() -> Vec<(String, Ipv4Addr, u32)> {
    let Ok(t) = std::fs::read_to_string("/proc/net/route") else {
        return vec![];
    };
    let mut v: Vec<(String, Ipv4Addr, u32)> = t
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() > 6 && f[1] == "00000000").then(|| {
                Some((
                    f[0].to_string(),
                    Ipv4Addr::from(u32::from_str_radix(f[2], 16).ok()?.to_le_bytes()),
                    f[6].parse().ok()?,
                ))
            })?
        })
        .collect();
    v.sort_by_key(|x| x.2);
    v
}

/// TCP connect time through one specific interface (the socket is bound to the device, so the
/// probe leaves through that connection whatever the routing table prefers).
#[cfg(target_os = "linux")]
async fn tcp_via(iface: &str, addr: SocketAddr) -> Result<f64, String> {
    let sock = tokio::net::TcpSocket::new_v4().map_err(|e| e.to_string())?;
    sock.bind_device(Some(iface.as_bytes()))
        .map_err(|e| format!("cannot use interface {iface}: {e}"))?;
    let t = Instant::now();
    match tokio::time::timeout(Duration::from_secs(2), sock.connect(addr)).await {
        Ok(Ok(_)) => Ok(t.elapsed().as_secs_f64() * 1000.0),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("no answer".into()),
    }
}
#[cfg(not(target_os = "linux"))]
async fn tcp_via(_: &str, _: SocketAddr) -> Result<f64, String> {
    Err("per-interface probes need Linux".into())
}

/// Status of each internet connection (default route). With one connection there is nothing to
/// fail over to; with several, the standby ones are measured so a switch could be justified.
pub async fn wans() -> Value {
    let routes = default_routes();
    let mut out = vec![];
    for (i, (iface, gw, metric)) in routes.iter().enumerate() {
        let mut best: Option<f64> = None;
        let mut err = None;
        for target in ["1.1.1.1:443", "8.8.8.8:443"] {
            match tcp_via(iface, target.parse().unwrap()).await {
                Ok(ms) => best = Some(best.map_or(ms, |b: f64| b.min(ms))),
                Err(e) => err = Some(e),
            }
        }
        out.push(json!({ "interface": iface, "gateway": gw, "metric": metric, "active": i == 0, "latency_ms": best, "reachable": best.is_some(), "error": if best.is_none() { err } else { None } }));
    }
    let active_down = out.first().is_some_and(|w| w["reachable"] == false);
    let standby_up = out.iter().skip(1).any(|w| w["reachable"] == true);
    let advice = match (out.len(), active_down, standby_up) {
        (0, _, _) => "No default route: this server has no internet connection configured.".to_string(),
        (1, _, _) => "One internet connection. Add a second (another interface with its own gateway) to make failover possible.".to_string(),
        (_, true, true) => "The active connection does not answer but a standby one does. Switching changes your gateway configuration, so AEROLITH only advises it: give the standby route a lower metric (ip route) or allow automatic failover once that feature is enabled.".to_string(),
        (_, true, false) => "No connection answers: the problem is outside this server (router, provider).".to_string(),
        _ => "The active connection works; standby connections are monitored.".to_string(),
    };
    json!({ "connections": out, "advice": advice, "automatic_failover": false, "failover_note": "Automatic failover edits routes. It is not enabled: it needs your explicit authorization because it changes gateway settings." })
}

// ----- gateway mode readiness (read-only) -----

pub(crate) fn which(bin: &str) -> Option<String> {
    ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
        .iter()
        .map(|d| format!("{d}/{bin}"))
        .find(|p| std::path::Path::new(p).exists())
}

/// What gateway mode (traffic shaping for the whole network) would need, and what is missing.
/// Nothing is changed: this only reads the system.
pub fn gateway_readiness() -> Value {
    let forwarding = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .ok()
        .map(|s| s.trim() == "1");
    let ifaces = crate::control::interfaces()
        .into_iter()
        .filter(|(_, ip)| ip.is_ipv4())
        .map(|(n, _)| n)
        .collect::<std::collections::BTreeSet<_>>();
    let tc = which("tc");
    let nft = which("nft");
    let cake = std::path::Path::new("/lib/modules").exists()
        && std::fs::read_to_string("/proc/modules")
            .map(|m| m.contains("sch_cake"))
            .unwrap_or(false)
        || std::fs::read_dir("/lib/modules")
            .ok()
            .and_then(|d| d.flatten().next())
            .is_some_and(|k| walk_has(&k.path().join("kernel/net/sched"), "sch_cake"));
    let checks = vec![
        json!({ "id": "linux", "name": "Linux", "ok": cfg!(target_os = "linux"), "detail": "Traffic control only exists on Linux." }),
        json!({ "id": "tc", "name": "tc (iproute2)", "ok": tc.is_some(), "detail": tc.unwrap_or_else(|| "not installed: apt install iproute2".into()) }),
        json!({ "id": "nft", "name": "nftables", "ok": nft.is_some(), "detail": nft.unwrap_or_else(|| "not installed: apt install nftables".into()) }),
        json!({ "id": "cake", "name": "CAKE queue discipline", "ok": cake, "detail": if cake { "available in the kernel" } else { "kernel module sch_cake not found (FQ-CoDel/HTB can be used instead)" } }),
        json!({ "id": "forwarding", "name": "IP forwarding", "ok": forwarding == Some(true), "detail": match forwarding { Some(true) => "on", Some(false) => "off: the server would not pass traffic between networks", None => "unknown" } }),
        json!({ "id": "interfaces", "name": "Two network interfaces (LAN and WAN)", "ok": ifaces.len() >= 2, "detail": format!("{} found: {}. Shaping the whole network needs one interface facing the router/internet and one facing your devices.", ifaces.len(), ifaces.iter().cloned().collect::<Vec<_>>().join(", ")) }),
    ];
    json!({
        "enabled": false,
        "checks": checks,
        "needs": [
            "Your devices must send their internet traffic through this server (it becomes their gateway, or sits as a bridge). A DNS-only installation cannot shape traffic.",
            "The service needs the CAP_NET_ADMIN permission (it only has CAP_NET_BIND_SERVICE today).",
            "Your router's DHCP must hand out this server as the gateway, or devices must be changed one by one. AEROLITH will not change your router or gateway on its own."
        ],
        "what_it_would_do": [
            "Measure your real upload and download speed and keep the queues just below it (CAKE or FQ-CoDel), which removes bufferbloat: the main cause of lag while someone downloads.",
            "Give games and calls low-latency priority automatically, based on the activities detected per device.",
            "Share bandwidth fairly between devices and slow background downloads only while something sensitive is running."
        ],
        "status": "Not enabled. Everything above is read-only: nothing has been changed on this system."
    })
}

fn walk_has(dir: &std::path::Path, name: &str) -> bool {
    std::fs::read_dir(dir).is_ok_and(|d| d.flatten().any(|e| e.file_name().to_string_lossy().starts_with(name)))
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

/// Parses `ip -6 neigh show` output: `fe80::1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE`.
/// Entries that failed or have no link-layer address are skipped.
pub fn parse_ndp(text: &str) -> Vec<Neighbour> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let ip: IpAddr = f.first()?.parse().ok()?;
            if !ip.is_ipv6() || l.contains("FAILED") || l.contains("INCOMPLETE") {
                return None;
            }
            let mac = f.iter().position(|x| *x == "lladdr").and_then(|i| f.get(i + 1))?.to_lowercase();
            let interface = f
                .iter()
                .position(|x| *x == "dev")
                .and_then(|i| f.get(i + 1))
                .unwrap_or(&"")
                .to_string();
            Some(Neighbour { ip, mac, interface })
        })
        .collect()
}

/// IPv6 neighbours (NDP cache), read with the system's own `ip` tool (read-only).
pub fn ndp_table() -> Vec<Neighbour> {
    match std::process::Command::new("ip").args(["-6", "neigh", "show"]).output() {
        Ok(o) if o.status.success() => parse_ndp(&String::from_utf8_lossy(&o.stdout)),
        _ => vec![],
    }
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
    let up = dns_engine::upstream::Upstream::new(aerolith_core::config::UpstreamConfig::plain(
        "router",
        SocketAddr::new(IpAddr::V4(router), 53),
        aerolith_core::config::UpstreamProtocol::Udp,
    ));
    let r = up.exchange(&m, Duration::from_millis(600)).await.ok()?;
    r.answers().iter().find_map(|a| match a.data() {
        RData::PTR(p) => Some(p.0.to_ascii().trim_end_matches('.').to_string()),
        _ => None,
    })
}

/// Name a device gives itself over multicast DNS (Apple, Android, Linux, printers, TVs…): a normal
/// reverse lookup sent straight to the device on port 5353. Reads only.
pub async fn mdns_name(ip: Ipv4Addr) -> Option<String> {
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RData, RecordType};
    let o = ip.octets();
    let name = Name::from_ascii(format!("{}.{}.{}.{}.in-addr.arpa.", o[3], o[2], o[1], o[0])).ok()?;
    let mut m = Message::new();
    m.set_id(rand::random::<u16>() | 1)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .add_query(Query::query(name, RecordType::PTR));
    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok()?;
    sock.send_to(&m.to_vec().ok()?, SocketAddr::new(IpAddr::V4(ip), 5353)).await.ok()?;
    let mut buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(Duration::from_millis(700), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    let r = Message::from_vec(&buf[..n]).ok()?;
    r.answers().iter().find_map(|a| match a.data() {
        RData::PTR(p) => Some(clean_host(&p.0.to_ascii())),
        _ => None,
    })
}

/// "Darlins-iPhone.local." → "Darlins-iPhone"
pub fn clean_host(raw: &str) -> String {
    let t = raw.trim_end_matches('.');
    t.strip_suffix(".local").unwrap_or(t).to_string()
}

/// NetBIOS node-status request (UDP 137): Windows PCs, many NAS boxes and printers answer with their name.
pub async fn netbios_name(ip: Ipv4Addr) -> Option<String> {
    let mut q = vec![0x4e, 0x42, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20];
    q.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    q.extend_from_slice(&[0, 0, 0x21, 0, 1]);
    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok()?;
    sock.send_to(&q, SocketAddr::new(IpAddr::V4(ip), 137)).await.ok()?;
    let mut buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(Duration::from_millis(700), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    parse_nbstat(&buf[..n])
}

pub fn parse_nbstat(r: &[u8]) -> Option<String> {
    // header 12 + name (1 + 32 + 1) + type/class 4 + ttl 4 + rdlength 2, then the name count
    let start = 12 + 34 + 4 + 4 + 2;
    let count = *r.get(start)? as usize;
    (0..count).find_map(|i| {
        let e = r.get(start + 1 + i * 18..start + 1 + (i + 1) * 18)?;
        let (suffix, flags) = (e[15], u16::from_be_bytes([e[16], e[17]]));
        // suffix 0x00 = workstation name; flag bit 0x8000 set = group (a workgroup, not the machine)
        (suffix == 0 && flags & 0x8000 == 0)
            .then(|| String::from_utf8_lossy(&e[..15]).trim().to_string())
            .filter(|n| !n.is_empty())
    })
}

// ----- vendor, category, DHCP leases -----

/// Manufacturers for a few address blocks that are certain; everything else is "unknown" (the
/// full registry is not bundled, so a missing vendor means "not identified", never a guess).
const OUI: &[(&str, &str, &str)] = &[
    ("b8:27:eb", "Raspberry Pi", "server"),
    ("dc:a6:32", "Raspberry Pi", "server"),
    ("e4:5f:01", "Raspberry Pi", "server"),
    ("00:0c:29", "VMware", "server"),
    ("00:50:56", "VMware", "server"),
    ("52:54:00", "QEMU/KVM", "server"),
    ("bc:24:11", "Proxmox", "server"),
    ("00:15:5d", "Microsoft Hyper-V", "server"),
    ("08:00:27", "VirtualBox", "server"),
    ("00:17:88", "Philips Hue", "iot"),
    ("fc:ec:da", "Ubiquiti", "network"),
    ("24:5a:4c", "Ubiquiti", "network"),
    ("78:8a:20", "Ubiquiti", "network"),
    ("50:c7:bf", "TP-Link", "network"),
    ("98:da:c4", "TP-Link", "network"),
    ("b0:be:76", "TP-Link", "network"),
    ("00:09:bf", "Nintendo", "console"),
    ("00:1f:32", "Nintendo", "console"),
    ("7c:bb:8a", "Nintendo", "console"),
];

pub fn vendor(mac: &str) -> Option<(&'static str, &'static str)> {
    let p = mac.get(0..8)?.to_lowercase();
    OUI.iter().find(|(o, _, _)| *o == p).map(|(_, v, c)| (*v, *c))
}

/// Best guess of the device type from what it says about itself and what it does. `None` when
/// nothing is conclusive; the second value says what the guess is based on.
pub fn category(
    name: Option<&str>,
    vendor_cat: Option<&str>,
    services: &[&str],
    smart: &[(&'static str, &'static str)],
    randomized: bool,
) -> Option<(&'static str, &'static str)> {
    let n = name.unwrap_or("").to_lowercase();
    let has = |k: &[&str]| k.iter().any(|x| n.contains(x));
    if has(&[
        "iphone", "ipad", "android", "galaxy", "pixel", "redmi", "xiaomi", "huawei", "oneplus",
    ]) {
        return Some(("phone or tablet", "device name"));
    }
    if has(&["macbook", "laptop", "desktop", "-pc", "windows", "imac", "thinkpad"]) {
        return Some(("computer", "device name"));
    }
    if has(&["playstation", "ps4", "ps5", "xbox", "nintendo", "switch"]) {
        return Some(("game console", "device name"));
    }
    if has(&["tv", "roku", "chromecast", "firetv", "appletv", "bravia"]) {
        return Some(("smart TV or streamer", "device name"));
    }
    if has(&["router", "gateway", "ap-", "unifi", "access-point"]) {
        return Some(("network equipment", "device name"));
    }
    // What it asks for is stronger evidence than the maker of its network card.
    // A phone also looks these names up when it runs the brand's app, and phones use private (random)
    // addresses, so those are not typed from this.
    if let Some((kind, _)) = smart.first().filter(|_| !randomized) {
        return Some((kind, "smart-home services it looks up"));
    }
    match vendor_cat {
        Some("server") => return Some(("server or single-board computer", "manufacturer")),
        Some("console") => return Some(("game console", "manufacturer")),
        Some("network") => return Some(("network equipment", "manufacturer")),
        Some("iot") => return Some(("smart-home device", "manufacturer")),
        _ => {}
    }
    if services
        .iter()
        .any(|s| ["Xbox network", "PlayStation Network", "Nintendo"].contains(s))
    {
        return Some(("game console", "services it uses"));
    }
    if randomized {
        return Some(("phone, tablet or laptop", "private Wi-Fi address"));
    }
    None
}

/// Names from a local DHCP server's lease file when one runs on this machine (dnsmasq or ISC dhcpd).
/// Returns (ip, mac, hostname).
pub fn dhcp_leases() -> Vec<(IpAddr, String, String)> {
    let mut out = vec![];
    for path in [
        "/var/lib/misc/dnsmasq.leases",
        "/var/lib/dnsmasq/dnsmasq.leases",
        "/tmp/dnsmasq.leases",
    ] {
        let Ok(t) = std::fs::read_to_string(path) else { continue };
        for l in t.lines() {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() >= 4 && f[3] != "*" {
                if let Ok(ip) = f[2].parse() {
                    out.push((ip, f[1].to_lowercase(), f[3].to_string()));
                }
            }
        }
    }
    if let Ok(t) = std::fs::read_to_string("/var/lib/dhcp/dhcpd.leases") {
        let (mut ip, mut mac, mut host): (Option<IpAddr>, Option<String>, Option<String>) = (None, None, None);
        for l in t.lines().map(str::trim) {
            if let Some(r) = l.strip_prefix("lease ") {
                ip = r.split_whitespace().next().and_then(|v| v.parse().ok());
                mac = None;
                host = None;
            } else if let Some(r) = l.strip_prefix("hardware ethernet ") {
                mac = Some(r.trim_end_matches(';').to_lowercase());
            } else if let Some(r) = l.strip_prefix("client-hostname ") {
                host = Some(r.trim_end_matches(';').trim_matches('"').to_string());
            } else if l == "}" {
                if let (Some(i), Some(m), Some(h)) = (ip, mac.take(), host.take()) {
                    out.push((i, m, h));
                }
            }
        }
    }
    out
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

pub fn self_rss() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|l| {
            l.strip_prefix("VmRSS:")
                .and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok())
        })
        .map(|k| k * 1024)
}

/// (total, free) bytes of the filesystem holding `path`.
pub fn disk_usage(path: &std::path::Path) -> Option<(u64, u64)> {
    disk(path)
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
    let pool = ctl.resolver.upstreams();
    for (u, cfg) in pool.status().into_iter().zip(pool.configs()) {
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
    fn host_names_are_cleaned_and_netbios_is_parsed() {
        assert_eq!(clean_host("Darlins-iPhone.local."), "Darlins-iPhone");
        assert_eq!(clean_host("printer.lan."), "printer.lan");
        let mut r = vec![0u8; 12];
        r.push(0x20);
        r.extend_from_slice(&[b'C'; 32]);
        r.push(0);
        r.extend_from_slice(&[0, 0x21, 0, 1, 0, 0, 0, 0, 0, 0]);
        r.push(2); // two names
        let mut grp = *b"WORKGROUP      ";
        grp[14] = b' ';
        r.extend_from_slice(&grp);
        r.push(0);
        r.extend_from_slice(&[0x84, 0x00]); // group
        r.extend_from_slice(b"DESKTOP-PC     ");
        r.push(0);
        r.extend_from_slice(&[0x04, 0x00]); // unique
        assert_eq!(parse_nbstat(&r).as_deref(), Some("DESKTOP-PC"));
    }

    #[test]
    fn parses_ndp_neighbours() {
        let t = "fe80::1 dev eth0 lladdr aa:bb:cc:dd:ee:ff router REACHABLE\n2a01::5 dev eth0 FAILED\n2a01::7 dev eth0 lladdr 11:22:33:44:55:66 STALE\n";
        let n = parse_ndp(t);
        assert_eq!(n.len(), 2);
        assert_eq!(n[1].mac, "11:22:33:44:55:66");
        assert_eq!(n[0].interface, "eth0");
    }

    #[test]
    fn vendor_and_category() {
        assert_eq!(vendor("B8:27:EB:12:34:56"), Some(("Raspberry Pi", "server")));
        assert_eq!(vendor("3c:22:fb:00:00:01"), None, "unlisted blocks are not guessed");
        assert_eq!(category(Some("Darlins-iPhone"), None, &[], &[], true).unwrap().0, "phone or tablet");
        assert_eq!(category(None, Some("console"), &[], &[], false).unwrap().0, "game console");
        assert_eq!(
            category(None, Some("server"), &[], &[("camera", "Reolink")], false),
            Some(("camera", "smart-home services it looks up"))
        );
        assert!(category(None, None, &[], &[], false).is_none());
    }

    #[test]
    fn randomized_macs() {
        assert!(randomized_mac("da:a1:19:00:00:01"));
        assert!(!randomized_mac("00:1a:2b:3c:4d:5e"));
    }
}
