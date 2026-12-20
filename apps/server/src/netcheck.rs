//! What kind of internet connection is this? Read-only checks:
//! - NAT mapping, with STUN: the same local socket asks two different servers which public address
//!   and port they see. The same port means a "cone-like" NAT; a different port per destination
//!   means a symmetric (strict) NAT, which is hard for games and peer-to-peer.
//! - CGNAT (carrier-grade NAT), from the path: `tracepath` shows the first hops. An address from
//!   100.64.0.0/10 after your router is the provider's NAT; another private address is a second
//!   router (double NAT) or a provider NAT using private space.
//! - IPv6: a global address and a working connection. IPv6 does not go through CGNAT.
//!
//! Nothing is changed. Results say what was seen and what was not.

use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

const STUN_SERVERS: [&str; 2] = ["stun.l.google.com:19302", "stun.cloudflare.com:3478"];

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum HopKind {
    Private,
    CgnatSpace,
    Public,
}

pub fn classify(ip: Ipv4Addr) -> HopKind {
    let o = ip.octets();
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        HopKind::CgnatSpace
    } else if ip.is_private() || ip.is_link_local() || ip.is_loopback() {
        HopKind::Private
    } else {
        HopKind::Public
    }
}

/// Reads `tracepath -n` output: lines like ` 2:  100.64.0.1   12.3ms`. Hops with no reply are skipped.
pub fn parse_tracepath(text: &str) -> Vec<(u32, Ipv4Addr)> {
    let mut out: Vec<(u32, Ipv4Addr)> = vec![];
    for l in text.lines() {
        let mut it = l.split_whitespace();
        let (Some(first), Some(second)) = (it.next(), it.next()) else {
            continue;
        };
        let Some(ttl) = first.trim_end_matches(':').trim_end_matches('?').parse::<u32>().ok() else {
            continue;
        };
        if !first.ends_with(':') && !first.ends_with("?:") {
            continue;
        }
        if let Ok(ip) = second.parse::<Ipv4Addr>() {
            if out.last().is_none_or(|(t, i)| *t != ttl || *i != ip) {
                out.push((ttl, ip));
            }
        }
    }
    out
}

/// Verdict from the hops. `hops` are (ttl, address) in order; the first is normally the router.
/// Only 100.64.0.0/10 proves a provider NAT. Private addresses deeper in the path are common
/// inside provider networks (MPLS, internal routers) and are reported as inconclusive; a single
/// private hop right after the router followed by a public one points at a second router.
pub fn path_verdict(hops: &[(u32, Ipv4Addr)]) -> (&'static str, String) {
    // A router that answers twice (different TTL, same address) is still one device.
    let router = hops.first().map(|h| h.1);
    let after_router: Vec<(u32, Ipv4Addr)> = hops.iter().skip(1).filter(|(_, ip)| Some(*ip) != router).copied().collect();
    if let Some((ttl, ip)) = after_router.iter().find(|(_, ip)| classify(*ip) == HopKind::CgnatSpace) {
        return ("cgnat", format!("Hop {ttl} ({ip}) is in 100.64.0.0/10, the range providers use for carrier-grade NAT: your connection goes through a NAT of your internet provider."));
    }
    let private_run: Vec<&(u32, Ipv4Addr)> = after_router
        .iter()
        .take_while(|(_, ip)| classify(*ip) == HopKind::Private)
        .collect();
    let public_next = after_router.get(private_run.len());
    match (private_run.len(), public_next) {
        (0, Some((ttl, ip))) => ("no_sign", format!("The first public address (hop {ttl}, {ip}) comes right after your router: no sign of a NAT of your provider.")),
        (1, Some(_)) => {
            let (ttl, ip) = private_run[0];
            ("double_nat", format!("Hop {ttl} ({ip}) is a private address between your router and the internet: most likely a second router (double NAT) in front of yours."))
        }
        (n, _) if n >= 2 => ("inconclusive", format!("{n} private addresses follow your router before the first public one ({}). Providers often use private addresses inside their own network, so this does not prove CGNAT.", private_run.iter().map(|(_, ip)| ip.to_string()).collect::<Vec<_>>().join(", "))),
        _ => ("unknown", "The path did not show a public address in the first hops (providers can hide hops), so this cannot be decided from the path.".into()),
    }
}

/// STUN binding request and the XOR-MAPPED-ADDRESS in the answer.
pub fn stun_request(tx: [u8; 12]) -> Vec<u8> {
    let mut m = vec![0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42];
    m.extend_from_slice(&tx);
    m
}

pub fn parse_stun(resp: &[u8], tx: [u8; 12]) -> Option<SocketAddr> {
    if resp.len() < 20 || resp[0] != 0x01 || resp[1] != 0x01 || resp[8..20] != tx {
        return None;
    }
    let mut i = 20;
    while i + 4 <= resp.len() {
        let (t, len) = (
            u16::from_be_bytes([resp[i], resp[i + 1]]),
            u16::from_be_bytes([resp[i + 2], resp[i + 3]]) as usize,
        );
        let v = resp.get(i + 4..i + 4 + len)?;
        if (t == 0x0020 || t == 0x0001) && v.len() >= 8 && v[1] == 0x01 {
            let (port, ip) = if t == 0x0020 {
                (
                    u16::from_be_bytes([v[2], v[3]]) ^ 0x2112,
                    [v[4] ^ 0x21, v[5] ^ 0x12, v[6] ^ 0xA4, v[7] ^ 0x42],
                )
            } else {
                (u16::from_be_bytes([v[2], v[3]]), [v[4], v[5], v[6], v[7]])
            };
            return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port));
        }
        i += 4 + len.div_ceil(4) * 4;
    }
    None
}

async fn stun_pair() -> Vec<(String, Option<SocketAddr>)> {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
        return vec![];
    };
    let mut out = vec![];
    for name in STUN_SERVERS {
        let tx: [u8; 12] = std::array::from_fn(|i| (now_nanos() >> (i * 4)) as u8 ^ (i as u8).wrapping_mul(37));
        let addr = tokio::net::lookup_host(name).await.ok().and_then(|mut a| a.find(|x| x.is_ipv4()));
        let mapped = match addr {
            Some(a) => {
                let _ = sock.send_to(&stun_request(tx), a).await;
                let mut buf = [0u8; 512];
                match tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await {
                    Ok(Ok((n, _))) => parse_stun(&buf[..n], tx),
                    _ => None,
                }
            }
            None => None,
        };
        out.push((name.to_string(), mapped));
    }
    out
}

fn now_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

async fn trace() -> Vec<(u32, Ipv4Addr)> {
    let Some(bin) = crate::insight::which("tracepath") else {
        return vec![];
    };
    let mut cmd = tokio::process::Command::new(bin);
    cmd.args(["-n", "-m", "8", "1.1.1.1"])
        .kill_on_drop(true)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    match tokio::time::timeout(Duration::from_secs(30), cmd.output()).await {
        Ok(Ok(o)) => parse_tracepath(&String::from_utf8_lossy(&o.stdout)),
        _ => vec![],
    }
}

async fn ipv6_check() -> Value {
    let global = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|i| match i.ip() {
            IpAddr::V6(v6) if (v6.segments()[0] & 0xe000) == 0x2000 => Some(v6.to_string()),
            _ => None,
        });
    let global: Vec<String> = global.collect();
    let works = if global.is_empty() {
        false
    } else {
        let addr: SocketAddr = "[2606:4700:4700::1111]:443".parse().expect("addr");
        tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(addr))
            .await
            .is_ok_and(|r| r.is_ok())
    };
    json!({ "global_address": global.first(), "works": works })
}

pub async fn run() -> Value {
    let (stun, hops, v6) = tokio::join!(stun_pair(), trace(), ipv6_check());
    let (path_kind, path_text) = if hops.is_empty() {
        (
            "unknown",
            "The path could not be traced (tracepath is missing or the network does not answer).".to_string(),
        )
    } else {
        path_verdict(&hops)
    };
    let mapped: Vec<SocketAddr> = stun.iter().filter_map(|(_, m)| *m).collect();
    let nat = match mapped.as_slice() {
        [a, b] if a.ip() == b.ip() && a.port() == b.port() => ("consistent", "The same public port is used for different destinations (cone-like NAT): peer-to-peer and game lobbies usually work.".to_string()),
        [a, b] if a.ip() == b.ip() => ("per_destination", "Each destination sees a different public port (symmetric NAT): strict for consoles, voice chat and peer-to-peer, even with the right ports opened.".to_string()),
        [a, b] => ("changes", format!("The two servers saw different public addresses ({} and {}): the connection is shared or load-balanced, typical of carrier-grade NAT.", a.ip(), b.ip())),
        [_] => ("partial", "Only one STUN server answered, so the NAT mapping could not be compared.".into()),
        _ => ("unknown", "No STUN server answered (UDP may be blocked).".into()),
    };
    let public_ip = mapped.first().map(|a| a.ip().to_string());
    let cgnat = path_kind == "cgnat" || nat.0 == "changes";
    let double = path_kind == "double_nat";
    let verdict = if cgnat {
        "cgnat"
    } else if double {
        "double_nat"
    } else if path_kind == "no_sign" {
        "none_seen"
    } else if path_kind == "inconclusive" {
        "inconclusive"
    } else {
        "unknown"
    };
    let mut advice: Vec<&str> = vec![];
    match verdict {
        "cgnat" => {
            advice.push("Ask your internet provider for a public IPv4 address (often called \"IP pública\" or \"IP fija\"; some include it for free or charge a small fee). That removes CGNAT.");
            if !v6["works"].as_bool().unwrap_or(false) {
                advice.push("Turn on IPv6 in your router if your provider offers it. IPv6 does not go through CGNAT, and most game services and CDNs use it when it is there.");
            } else {
                advice.push("IPv6 works from this server. Make sure your router hands IPv6 to your devices too: the traffic that uses it avoids the CGNAT.");
            }
            advice.push("To host a game server or reach your network from outside, use an outbound tunnel (WireGuard to a cheap VPS with a public IP, or a service such as Tailscale) instead of opening ports, which do not work behind CGNAT.");
            advice.push("Consoles will report a strict or moderate NAT type here. Opening ports or UPnP in your router will not change that; IPv6 or a public IPv4 will.");
        }
        "double_nat" => {
            advice.push("There is a second private address after your router. If you have a modem and a router from the provider, put the provider's device in bridge mode (or use only one router): that removes the double NAT.");
            advice.push("If you only have one router, the extra private hop may be your provider's own NAT: then ask them for a public IPv4 or use IPv6.");
        }
        "inconclusive" => {
            advice.push("Open your router's status page and read its WAN / Internet IP address. If it is 100.64.x.x–100.127.x.x or any private address (10.x, 172.16–31.x, 192.168.x), your provider is doing CGNAT. If it equals the public address shown here, you do not have CGNAT.");
            advice.push("If you are behind CGNAT: ask the provider for a public IPv4, or use IPv6 and an outbound tunnel instead of opening ports.");
        }
        "none_seen" => advice.push("Nothing points to CGNAT. Port forwarding and UPnP can work. Check in your router that its WAN address matches the public address shown here."),
        _ => advice.push("Not enough information to tell. Compare the WAN address shown in your router's status page with the public address shown here: if they differ, there is a NAT of your provider in between."),
    }
    if nat.0 == "per_destination" && verdict != "cgnat" {
        advice.push("The NAT of your router assigns a different port per destination (symmetric). Look in the router for a NAT type setting (full cone / open NAT) or UPnP, or put a console in the router's DMZ for testing.");
    }
    json!({
        "ran_unix": aerolith_core::journal::now_unix(),
        "verdict": verdict,
        "public_ip": public_ip,
        "nat_mapping": { "kind": nat.0, "detail": nat.1, "servers": stun.iter().map(|(n, m)| json!({ "server": n, "seen_as": m.map(|a| a.to_string()) })).collect::<Vec<_>>() },
        "path": { "kind": path_kind, "detail": path_text, "hops": hops.iter().map(|(t, ip)| json!({ "ttl": t, "address": ip.to_string(), "kind": match classify(*ip) { HopKind::Private => "private", HopKind::CgnatSpace => "carrier_nat_range", HopKind::Public => "public" } })).collect::<Vec<_>>() },
        "ipv6": v6,
        "advice": advice,
        "limits": "These are indications from what the network answers, not proof: some providers hide hops, and only your router knows its own WAN address."
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn classifies_address_ranges() {
        assert_eq!(classify(ip("192.168.1.1")), HopKind::Private);
        assert_eq!(classify(ip("10.1.2.3")), HopKind::Private);
        assert_eq!(classify(ip("100.64.0.1")), HopKind::CgnatSpace);
        assert_eq!(classify(ip("100.127.255.254")), HopKind::CgnatSpace);
        assert_eq!(classify(ip("100.128.0.1")), HopKind::Public);
        assert_eq!(classify(ip("1.1.1.1")), HopKind::Public);
    }

    #[test]
    fn parses_tracepath_output() {
        let t = " 1?: [LOCALHOST]                      pmtu 1500\n 1:  192.168.18.1      0.5ms\n 1:  192.168.18.1      0.4ms\n 2:  no reply\n 3:  100.64.0.1   12.1ms\n 4:  203.0.113.9  15.0ms asymm 5\n";
        let h = parse_tracepath(t);
        assert_eq!(h, vec![(1, ip("192.168.18.1")), (3, ip("100.64.0.1")), (4, ip("203.0.113.9"))]);
    }

    #[test]
    fn verdicts_from_the_path() {
        let cg = path_verdict(&[(1, ip("192.168.1.1")), (2, ip("100.64.0.1")), (3, ip("203.0.113.9"))]);
        assert_eq!(cg.0, "cgnat");
        let dbl = path_verdict(&[(1, ip("192.168.1.1")), (2, ip("192.168.0.1")), (3, ip("203.0.113.9"))]);
        assert_eq!(dbl.0, "double_nat");
        let isp = path_verdict(&[
            (1, ip("192.168.18.1")),
            (2, ip("192.168.18.1")),
            (2, ip("10.8.0.4")),
            (3, ip("172.16.25.101")),
            (4, ip("200.1.1.1")),
        ]);
        assert_eq!(isp.0, "inconclusive");
        let ok = path_verdict(&[(1, ip("192.168.1.1")), (2, ip("203.0.113.9"))]);
        assert_eq!(ok.0, "no_sign");
        assert_eq!(path_verdict(&[(1, ip("192.168.1.1"))]).0, "unknown");
    }

    #[test]
    fn reads_stun_xor_mapped_address() {
        let tx = [7u8; 12];
        // 203.0.113.9:40000 XORed with the magic cookie
        let ipx = [203 ^ 0x21, 0x12, 113 ^ 0xA4, 9 ^ 0x42];
        let port = (40000u16 ^ 0x2112).to_be_bytes();
        let mut r = vec![0x01, 0x01, 0x00, 0x0C, 0x21, 0x12, 0xA4, 0x42];
        r.extend_from_slice(&tx);
        r.extend_from_slice(&[0x00, 0x20, 0x00, 0x08, 0x00, 0x01, port[0], port[1], ipx[0], ipx[1], ipx[2], ipx[3]]);
        assert_eq!(parse_stun(&r, tx), Some("203.0.113.9:40000".parse().unwrap()));
        assert_eq!(parse_stun(&r, [8u8; 12]), None);
    }
}
