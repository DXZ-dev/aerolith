//! Gateway mode, step by step. Every step is shown to the owner first (exact commands, why, how to
//! undo), is applied only when the owner presses Apply, is recorded in the change journal, and can
//! be undone with one click. Nothing here runs by itself and AEROLITH never touches the router.
//!
//! Implemented step: a smart queue (CAKE) on one network interface, with its bandwidth set just
//! below the measured line speed, which removes the lag that appears while the line is busy.
//! Commands are run directly (no shell) with validated arguments.

use serde_json::{json, Value};
use std::io::Write;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

pub const MIN_MBPS: u32 = 1;
pub const MAX_MBPS: u32 = 10_000;

/// Interface names the kernel accepts, and nothing that could be read as an option or a path.
pub fn valid_iface(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && !name.starts_with('-')
}

pub fn valid_mbps(m: u32) -> bool {
    (MIN_MBPS..=MAX_MBPS).contains(&m)
}

pub fn cake_args(iface: &str, mbps: u32) -> Vec<String> {
    [
        "qdisc",
        "replace",
        "dev",
        iface,
        "root",
        "cake",
        "bandwidth",
        &format!("{mbps}mbit"),
        "diffserv4",
        "nat",
        "wash",
    ]
    .map(String::from)
    .to_vec()
}

pub fn remove_args(iface: &str) -> Vec<String> {
    ["qdisc", "del", "dev", iface, "root"].map(String::from).to_vec()
}

/// Whether this process may change queues (CAP_NET_ADMIN is capability number 12).
pub fn has_net_admin() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find_map(|l| l.strip_prefix("CapEff:").map(|v| v.trim().to_string())))
        .and_then(|h| u64::from_str_radix(&h, 16).ok())
        .is_some_and(|m| m & (1 << 12) != 0)
}

fn tc() -> Option<String> {
    crate::insight::which("tc")
}

/// The root queue of an interface as `tc` prints it (e.g. `qdisc fq_codel 0: root refcnt 2 ...`).
pub fn root_qdisc(iface: &str) -> Option<String> {
    let out = Command::new(tc()?).args(["qdisc", "show", "dev", iface, "root"]).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn is_cake(qdisc: &str) -> bool {
    qdisc.split_whitespace().nth(1) == Some("cake")
}

fn run_tc(args: &[String]) -> Result<(), String> {
    let out = Command::new(tc().ok_or("tc is not installed (apt install iproute2)")?)
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Installs CAKE. Returns the queue that was there before (so it can be restored exactly).
pub fn apply_cake(iface: &str, mbps: u32) -> Result<String, String> {
    if !valid_iface(iface) || !valid_mbps(mbps) {
        return Err("invalid interface or speed".into());
    }
    let previous = root_qdisc(iface).unwrap_or_default();
    run_tc(&cake_args(iface, mbps))?;
    match root_qdisc(iface) {
        Some(q) if is_cake(&q) => Ok(previous),
        _ => {
            let _ = restore(iface, &previous);
            Err("CAKE did not show up on the interface after applying; the previous queue was restored".into())
        }
    }
}

/// Puts the interface back the way it was: the saved queue when it was a simple one, else the default.
pub fn restore(iface: &str, previous: &str) -> Result<(), String> {
    if !valid_iface(iface) {
        return Err("invalid interface".into());
    }
    let kind = previous.split_whitespace().nth(1).unwrap_or("");
    // Anything but a plain, parameterless queue is better left to the kernel default than guessed.
    if matches!(kind, "fq_codel" | "pfifo_fast" | "fq" | "pfifo" | "noqueue") && !previous.contains("limit") {
        run_tc(&["qdisc", "replace", "dev", iface, "root", kind].map(String::from))
    } else {
        run_tc(&remove_args(iface)).or_else(|e| {
            if e.contains("Cannot delete") || e.contains("No such") {
                Ok(())
            } else {
                Err(e)
            }
        })
    }
}

// ----- pilot: one device uses this server as its gateway -----

/// Only private LAN addresses can be a pilot.
pub fn valid_pilot(ip: Ipv4Addr) -> bool {
    ip.is_private() && !ip.is_loopback() && !ip.is_link_local()
}

/// The rules live in their own table, so they never mix with the system's firewall, and they match
/// the pilot device's address only: nobody else's traffic is forwarded, translated or dropped.
pub fn nft_script(pilot: Ipv4Addr, wan: &str) -> String {
    format!(
        "table ip aerolith {{\n  chain forward {{\n    type filter hook forward priority 0; policy accept;\n    ip saddr {pilot} counter accept comment \"aerolith pilot out\"\n    ip daddr {pilot} counter accept comment \"aerolith pilot in\"\n  }}\n  chain postrouting {{\n    type nat hook postrouting priority 100; policy accept;\n    ip saddr {pilot} oifname \"{wan}\" counter masquerade comment \"aerolith pilot nat\"\n  }}\n}}\n"
    )
}

fn bin(name: &str) -> Result<String, String> {
    crate::insight::which(name).ok_or_else(|| format!("{name} is not installed"))
}

fn run(cmd: &str, args: &[&str], stdin: Option<&str>) -> Result<(), String> {
    let mut c = Command::new(cmd);
    c.args(args).stdout(Stdio::null()).stderr(Stdio::piped());
    if stdin.is_some() {
        c.stdin(Stdio::piped());
    }
    let mut child = c.spawn().map_err(|e| e.to_string())?;
    if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(input.as_bytes()).map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub fn ip_forward() -> String {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "0".into())
}

/// Turns on forwarding and installs the pilot rules. Returns the previous `ip_forward` value.
pub fn apply_pilot(pilot: Ipv4Addr, wan: &str) -> Result<String, String> {
    if !valid_pilot(pilot) || !valid_iface(wan) {
        return Err("invalid device or interface".into());
    }
    let (nft, sysctl) = (bin("nft")?, bin("sysctl")?);
    let previous = ip_forward();
    let _ = run(&nft, &["delete", "table", "ip", "aerolith"], None); // clean slate if a stale table exists
    run(&nft, &["-f", "-"], Some(&nft_script(pilot, wan))).map_err(|e| format!("nft: {e}"))?;
    if let Err(e) = run(&sysctl, &["-w", "net.ipv4.ip_forward=1"], None) {
        let _ = run(&nft, &["delete", "table", "ip", "aerolith"], None);
        return Err(format!("could not turn on forwarding: {e}"));
    }
    Ok(previous)
}

/// Removes the pilot rules and puts forwarding back as it was.
pub fn remove_pilot(previous_forward: &str) -> Result<(), String> {
    let (nft, sysctl) = (bin("nft")?, bin("sysctl")?);
    let del = run(&nft, &["delete", "table", "ip", "aerolith"], None);
    let value = if previous_forward == "1" {
        "net.ipv4.ip_forward=1"
    } else {
        "net.ipv4.ip_forward=0"
    };
    let fwd = run(&sysctl, &["-w", value], None);
    match (del, fwd) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), _) if !(e.contains("No such file") || e.contains("does not exist")) => Err(format!("nft: {e}")),
        (_, Err(e)) => Err(format!("sysctl: {e}")),
        _ => Ok(()),
    }
}

/// Packets and bytes that went through the pilot rules (None when the table is not there).
pub fn pilot_counters() -> Option<Value> {
    let out = Command::new(crate::insight::which("nft")?)
        .args(["list", "table", "ip", "aerolith"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(parse_counters(&String::from_utf8_lossy(&out.stdout)))
}

pub fn parse_counters(text: &str) -> Value {
    let find = |tag: &str| -> (u64, u64) {
        text.lines()
            .find(|l| l.contains(tag))
            .map(|l| {
                let w: Vec<&str> = l.split_whitespace().collect();
                let n = |key: &str| {
                    w.iter()
                        .position(|x| *x == key)
                        .and_then(|i| w.get(i + 1))
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0)
                };
                (n("packets"), n("bytes"))
            })
            .unwrap_or((0, 0))
    };
    let (po, bo) = find("aerolith pilot out");
    let (pi, bi) = find("aerolith pilot in");
    json!({ "packets_out": po, "bytes_out": bo, "packets_in": pi, "bytes_in": bi })
}

/// The plan shown to the owner. `suggested_up` comes from the latest bufferbloat measurement.
pub fn plan(
    iface: &str,
    mbps: Option<u32>,
    suggested_up: Option<u32>,
    wan_ifaces: &[String],
    pilot: Option<Ipv4Addr>,
    server_ip: Option<String>,
) -> Value {
    let net_admin = has_net_admin();
    let tcp = tc();
    let current = root_qdisc(iface);
    let using = mbps.or(suggested_up);
    let mut blockers: Vec<String> = vec![];
    if cfg!(not(target_os = "linux")) {
        blockers.push("Traffic queues only exist on Linux.".into());
    }
    if tcp.is_none() {
        blockers.push("tc is not installed: apt install iproute2".into());
    }
    if !net_admin {
        blockers.push("AEROLITH does not have permission to manage queues yet (CAP_NET_ADMIN). See the permission step below.".into());
    }
    if using.is_none() {
        blockers.push(
            "Run the bufferbloat test in Diagnostics first, or type the speed of your upload by hand: the queue must be set just below it."
                .into(),
        );
    }
    let mut gw_blockers: Vec<String> = vec![];
    if !net_admin {
        gw_blockers.push("The permission step is not done yet (CAP_NET_ADMIN).".into());
    }
    if crate::insight::which("nft").is_none() {
        gw_blockers.push("nftables is not installed: apt install nftables".into());
    }
    if pilot.is_none() {
        gw_blockers.push("Choose the pilot device.".into());
    }
    json!({
        "interface": iface,
        "interfaces": wan_ifaces,
        "current_queue": current,
        "shaping_active": current.as_deref().is_some_and(is_cake),
        "suggested_up_mbps": suggested_up,
        "steps": [
            {
                "id": "permission",
                "title": "Allow AEROLITH to manage traffic queues",
                "why": "Changing queues needs the Linux permission CAP_NET_ADMIN. The service does not have it today, and AEROLITH will not grant it to itself.",
                "done": net_admin,
                "you_run": [
                    "sudo mkdir -p /etc/systemd/system/aerolith.service.d",
                    "printf '[Service]\\nAmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN\\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN\\n' | sudo tee /etc/systemd/system/aerolith.service.d/net-admin.conf",
                    "sudo systemctl daemon-reload && sudo systemctl restart aerolith"
                ],
                "undo": "sudo rm /etc/systemd/system/aerolith.service.d/net-admin.conf && sudo systemctl daemon-reload && sudo systemctl restart aerolith",
                "can_apply": false
            },
            {
                "id": "cake",
                "title": format!("Smart queue (CAKE) on {iface}"),
                "why": "Keeps the line from filling up: the router's buffer stops growing, so the ping stays low while someone downloads. The speed is set just below your measured upload.",
                "commands": using.filter(|m| valid_mbps(*m)).map(|m| vec![format!("tc {}", cake_args(iface, m).join(" "))]).unwrap_or_default(),
                "undo": format!("tc {}  (the previous queue is restored: {})", remove_args(iface).join(" "), current.clone().unwrap_or_else(|| "none".into())),
                "mbps": using,
                "done": current.as_deref().is_some_and(is_cake),
                "blockers": blockers,
                "can_apply": blockers.is_empty() && !current.as_deref().is_some_and(is_cake),
                "note": "Applies to what leaves this interface. It lasts until the server restarts. To shape the devices of your whole network, this server has to be their gateway (next step). A health check runs right after applying and undoes the change on its own if the connection stops working."
            },
            {
                "id": "gateway",
                "title": "Pilot: let one device use this server as its gateway",
                "why": "Per-device priority and limits only work for traffic that passes through this server. The pilot lets you try it with ONE device, for a limited time, without touching your router or any other device.",
                "commands": pilot.filter(|p| valid_pilot(*p)).map(|p| vec![
                    "sysctl -w net.ipv4.ip_forward=1".to_string(),
                    format!("nft -f -   (table ip aerolith: forward and masquerade for {p} only, going out through {iface})"),
                ]).unwrap_or_default(),
                "script": pilot.filter(|p| valid_pilot(*p)).map(|p| nft_script(p, iface)),
                "undo": "nft delete table ip aerolith && sysctl -w net.ipv4.ip_forward=<previous value>",
                "device_steps": [
                    format!("On the pilot device, set a manual network configuration: gateway = {}, DNS = {} (keep its own IP address, mask and so on).", server_ip.clone().unwrap_or_else(|| "<this server's IP>".into()), server_ip.unwrap_or_else(|| "<this server's IP>".into())),
                    "Open any website there: the counters below should start moving.",
                    "To finish: set the device back to automatic (DHCP) first, then press Undo here. If you undo here while the device still points to this server, that device has no internet until you set it back."
                ],
                "blockers": gw_blockers,
                "can_apply": net_admin && crate::insight::which("nft").is_some() && pilot.is_some_and(valid_pilot) && std::fs::metadata("/proc/sys/net/ipv4/ip_forward").is_ok(),
                "pilot_ip": pilot.map(|p| p.to_string()),
                "counters": pilot_counters(),
                "forwarding": ip_forward() == "1",
                "note": "Temporary by design: it ends by itself after the time you choose. It lasts until the server restarts at most. Traffic of the pilot device is not shaped yet unless the smart queue (step 2) is on the interface it leaves through."
            }
        ]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_names_are_validated() {
        assert!(valid_iface("eth0") && valid_iface("enp3s0") && valid_iface("br-lan.10"));
        assert!(
            !valid_iface("")
                && !valid_iface("-x")
                && !valid_iface("a b")
                && !valid_iface("eth0;reboot")
                && !valid_iface("averyveryverylongname")
        );
    }

    #[test]
    fn speed_is_bounded() {
        assert!(!valid_mbps(0) && valid_mbps(1) && valid_mbps(10_000) && !valid_mbps(10_001));
    }

    #[test]
    fn cake_command_is_exact() {
        assert_eq!(
            cake_args("eth0", 15).join(" "),
            "qdisc replace dev eth0 root cake bandwidth 15mbit diffserv4 nat wash"
        );
        assert_eq!(remove_args("eth0").join(" "), "qdisc del dev eth0 root");
    }

    #[test]
    fn detects_cake_in_tc_output() {
        assert!(is_cake("qdisc cake 8001: root refcnt 2 bandwidth 15Mbit diffserv4"));
        assert!(!is_cake("qdisc fq_codel 0: root refcnt 2 limit 10240p"));
    }

    #[test]
    fn plan_never_offers_the_permission_step_as_a_button() {
        let p = plan("eth0", Some(15), Some(15), &["eth0".into()], None, None);
        assert_eq!(p["steps"][0]["can_apply"], false);
        // Each line is a command that can be pasted as it is (no prose, no literal "\\n" for the user to expand).
        let lines: Vec<&str> = p["steps"][0]["you_run"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(lines.iter().all(|l| l.starts_with("sudo") || l.starts_with("printf")), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("CAP_NET_ADMIN") && l.contains("tee")));
        assert_eq!(p["steps"][2]["can_apply"], false); // no pilot chosen
    }

    #[test]
    fn only_private_addresses_can_be_a_pilot() {
        assert!(valid_pilot("192.168.18.50".parse().unwrap()) && valid_pilot("10.0.0.2".parse().unwrap()));
        assert!(
            !valid_pilot("8.8.8.8".parse().unwrap())
                && !valid_pilot("127.0.0.1".parse().unwrap())
                && !valid_pilot("169.254.1.1".parse().unwrap())
        );
    }

    #[test]
    fn pilot_rules_touch_only_the_pilot() {
        let s = nft_script("192.168.18.50".parse().unwrap(), "eth0");
        assert!(s.contains("table ip aerolith") && s.contains("policy accept"));
        assert!(!s.contains("drop"));
        for l in s.lines().filter(|l| l.contains("counter")) {
            assert!(l.contains("192.168.18.50"), "{l}");
        }
    }

    #[test]
    fn reads_counters_from_nft_output() {
        let t = "ip saddr 192.168.18.50 counter packets 12 bytes 900 accept comment \"aerolith pilot out\"\nip daddr 192.168.18.50 counter packets 30 bytes 4000 accept comment \"aerolith pilot in\"";
        let v = parse_counters(t);
        assert_eq!((v["packets_out"].as_u64(), v["bytes_in"].as_u64()), (Some(12), Some(4000)));
    }
}
