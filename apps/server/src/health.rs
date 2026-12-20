//! Network health score (0–100) built only from real measurements.
//!
//! Every 30 s the server measures: a TCP connection to two well-known anycast addresses (internet
//! latency and reachability), a DNS query through the preferred resolver, and the router. From the
//! last hour of samples it derives latency, jitter, loss, DNS speed and availability. With fewer
//! than 10 samples the score is `null` ("insufficient data"); a factor without data is left out and
//! the remaining weights are rescaled. "Packet loss" here is the share of failed probes (TCP/DNS),
//! not ICMP loss — ICMP needs privileges the service deliberately does not have.
use crate::control::Control;
use aerolith_core::journal::now_unix;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

const EVERY: Duration = Duration::from_secs(30);
const KEEP: usize = 120;
const MIN_SAMPLES: usize = 10;

#[derive(Clone, Copy, Serialize)]
pub struct Sample {
    pub t: i64,
    /// Best TCP connect time to the probe targets (ms); `None` when all failed.
    pub net_ms: Option<f64>,
    pub net_ok: u8,
    pub net_total: u8,
    pub dns_ms: Option<f64>,
    pub dns_ok: bool,
    pub gateway_ms: Option<f64>,
}

/// Cumulative resolver counters at one moment; the view turns consecutive points into per-interval counts.
#[derive(Clone, Copy)]
struct Point {
    t: i64,
    queries: u64,
    blocked: u64,
    cache_hits: u64,
}

#[derive(Default)]
pub struct HealthState {
    samples: parking_lot::Mutex<VecDeque<Sample>>,
    points: parking_lot::Mutex<VecDeque<Point>>,
}

async fn tcp_ms(addr: SocketAddr) -> Option<f64> {
    let t = Instant::now();
    match tokio::time::timeout(Duration::from_secs(2), tokio::net::TcpStream::connect(addr)).await {
        Ok(Ok(_)) => Some(t.elapsed().as_secs_f64() * 1000.0),
        _ => None,
    }
}

async fn probe(ctl: &Control) -> Sample {
    let targets: [SocketAddr; 2] = ["1.1.1.1:443".parse().unwrap(), "8.8.8.8:443".parse().unwrap()];
    let (a, b) = tokio::join!(tcp_ms(targets[0]), tcp_ms(targets[1]));
    let oks: Vec<f64> = [a, b].into_iter().flatten().collect();
    let net_ms = oks.iter().copied().reduce(f64::min);

    let dns = dns_probe(u_addr(&ctl.resolver)).await;

    let gateway_ms = match crate::insight::default_gateway() {
        Some((g, _)) => {
            let mut best = None;
            for port in [53u16, 80, 443] {
                if let Some(ms) = tcp_ms(SocketAddr::new(IpAddr::V4(g), port)).await {
                    best = Some(ms);
                    break;
                }
            }
            best
        }
        None => None,
    };
    Sample {
        t: now_unix(),
        net_ms,
        net_ok: oks.len() as u8,
        net_total: 2,
        dns_ms: dns.1,
        dns_ok: dns.0,
        gateway_ms,
    }
}

fn u_addr(r: &dns_engine::Resolver) -> Option<aerolith_core::config::UpstreamConfig> {
    let pool = r.upstreams();
    let healthy = pool.status().into_iter().position(|u| u.healthy)?;
    pool.configs().into_iter().nth(healthy)
}

/// One real DNS query to the preferred upstream for a rotating popular name.
async fn dns_probe(cfg: Option<aerolith_core::config::UpstreamConfig>) -> (bool, Option<f64>) {
    let Some(cfg) = cfg else { return (false, None) };
    let r = dns_engine::bench::bench_one(cfg, 1, Duration::from_secs(2)).await;
    // `bench_one` asks every test name once; use its median as this sample's DNS time.
    (r.successes > 0, r.median_ms)
}

impl HealthState {
    pub fn spawn(ctl: std::sync::Arc<Control>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(EVERY);
            loop {
                tick.tick().await;
                let st = ctl.resolver.stats();
                {
                    let mut p = ctl.health.points.lock();
                    p.push_back(Point {
                        t: now_unix(),
                        queries: st.queries,
                        blocked: st.blocked,
                        cache_hits: st.cache_hits,
                    });
                    while p.len() > KEEP + 1 {
                        p.pop_front();
                    }
                }
                let s = probe(&ctl).await;
                let mut q = ctl.health.samples.lock();
                q.push_back(s);
                while q.len() > KEEP {
                    q.pop_front();
                }
            }
        })
    }
}

fn scale(v: f64, good: f64, bad: f64) -> f64 {
    (100.0 * (bad - v) / (bad - good)).clamp(0.0, 100.0)
}

fn median(v: &mut [f64]) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(f64::total_cmp);
    Some(v[v.len() / 2])
}

fn factor(id: &str, name: &str, weight: f64, value: Option<String>, score: Option<f64>, how: &str) -> Value {
    json!({ "id": id, "name": name, "weight": weight, "value": value, "score": score.map(|s| s.round()), "how": how })
}

/// Pure scoring from samples (testable).
pub fn score(samples: &[Sample]) -> Value {
    if samples.len() < MIN_SAMPLES {
        return json!({ "score": null, "samples": samples.len(), "needed": MIN_SAMPLES, "message": "Insufficient data: measuring every 30 seconds, a score needs at least 10 measurements." });
    }
    let net: Vec<f64> = samples.iter().filter_map(|s| s.net_ms).collect();
    let latency = median(&mut net.clone());
    let jitter = (net.len() > 1).then(|| net.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (net.len() - 1) as f64);
    let (ok, total) = samples
        .iter()
        .fold((0u32, 0u32), |a, s| (a.0 + u32::from(s.net_ok), a.1 + u32::from(s.net_total)));
    let dns_total = samples.len() as f64;
    let dns_fail = samples.iter().filter(|s| !s.dns_ok).count() as f64;
    let mut dns_ms: Vec<f64> = samples.iter().filter_map(|s| s.dns_ms).collect();
    let dns_med = median(&mut dns_ms);
    let avail = 100.0 * samples.iter().filter(|s| s.net_ok > 0).count() as f64 / dns_total;
    let probe_fail = 100.0 * (f64::from(total - ok) + dns_fail) / (f64::from(total) + dns_total);

    let factors = vec![
        factor(
            "latency",
            "Internet latency",
            20.0,
            latency.map(|v| format!("{v:.0} ms")),
            latency.map(|v| scale(v, 30.0, 200.0)),
            "100 at 30 ms or less, 0 at 200 ms or more (TCP connect time to 1.1.1.1 and 8.8.8.8)",
        ),
        factor(
            "jitter",
            "Jitter",
            20.0,
            jitter.map(|v| format!("{v:.1} ms")),
            jitter.map(|v| scale(v, 5.0, 50.0)),
            "100 at 5 ms or less, 0 at 50 ms or more (change between consecutive measurements)",
        ),
        factor(
            "loss",
            "Failed probes",
            25.0,
            Some(format!("{probe_fail:.1} %")),
            Some(scale(probe_fail, 0.0, 5.0)),
            "100 with none, 0 at 5 % or more (TCP and DNS probes that got no answer; not ICMP packet loss)",
        ),
        factor(
            "dns",
            "DNS speed",
            20.0,
            dns_med.map(|v| format!("{v:.0} ms")),
            dns_med.map(|v| scale(v, 30.0, 300.0)),
            "100 at 30 ms or less, 0 at 300 ms or more (median query time of the preferred resolver)",
        ),
        factor(
            "availability",
            "Availability",
            15.0,
            Some(format!("{avail:.1} %")),
            Some(scale(100.0 - avail, 0.0, 10.0)),
            "share of measurements with a working internet connection",
        ),
    ];
    let (mut num, mut den) = (0.0, 0.0);
    for f in &factors {
        if let (Some(s), Some(w)) = (f["score"].as_f64(), f["weight"].as_f64()) {
            num += s * w;
            den += w;
        }
    }
    let total_score = (den > 0.0).then(|| (num / den).round());
    let label = total_score.map(|s| match s as u32 {
        90..=100 => "Excellent",
        75..=89 => "Good",
        50..=74 => "Fair",
        _ => "Poor",
    });
    let gw: Vec<f64> = samples.iter().filter_map(|s| s.gateway_ms).collect();
    json!({
        "score": total_score,
        "label": label,
        "samples": samples.len(),
        "window_minutes": samples.len() as u64 * EVERY.as_secs() / 60,
        "factors": factors,
        "gateway_ms": median(&mut gw.clone()),
        "gateway_note": "Router response time is shown for diagnosis; routers often ignore these ports, so it is not part of the score.",
        "explanation": explain(latency, jitter, probe_fail, dns_med, avail),
    })
}

fn explain(latency: Option<f64>, jitter: Option<f64>, fail: f64, dns: Option<f64>, avail: f64) -> String {
    if avail < 99.0 {
        return "The connection dropped during the last hour: look at the router, the cable or Wi-Fi and the internet provider.".into();
    }
    if fail >= 2.0 {
        return "Some probes get no answer: this points to packet loss on the path to the internet (Wi-Fi, router or provider).".into();
    }
    if jitter.is_some_and(|j| j > 20.0) {
        return "Response times vary a lot (jitter): typical of congestion or a weak Wi-Fi link. Changing the DNS would not fix it.".into();
    }
    if latency.is_some_and(|l| l > 100.0) {
        return "The path to the internet is slow: the provider or a congested link, not DNS.".into();
    }
    if dns.is_some_and(|d| d > 100.0) && latency.is_none_or(|l| l < 60.0) {
        return "The internet is fast but DNS answers slowly: the resolver choice matters here; automatic selection will look for a better one.".into();
    }
    "No problem found in the measurements.".into()
}

/// Interface counters and MTU (read-only, from the kernel).
pub fn interfaces() -> Value {
    let mut out = vec![];
    let Ok(t) = std::fs::read_to_string("/proc/net/dev") else {
        return json!([]);
    };
    for l in t.lines().skip(2) {
        let Some((name, rest)) = l.split_once(':') else { continue };
        let name = name.trim();
        if name == "lo" {
            continue;
        }
        let f: Vec<u64> = rest.split_whitespace().filter_map(|v| v.parse().ok()).collect();
        if f.len() < 12 {
            continue;
        }
        let rd = |file: &str| {
            std::fs::read_to_string(format!("/sys/class/net/{name}/{file}"))
                .ok()
                .map(|s| s.trim().to_string())
        };
        let wireless = std::path::Path::new(&format!("/sys/class/net/{name}/wireless")).exists();
        let speed = rd("speed").and_then(|s| s.parse::<i64>().ok()).filter(|v| *v > 0);
        out.push(json!({
            "name": name, "mtu": rd("mtu").and_then(|s| s.parse::<u32>().ok()), "state": rd("operstate"),
            "kind": if wireless { "wifi" } else { "ethernet or virtual" }, "speed_mbps": speed,
            "rx_errors": f[2], "rx_dropped": f[3], "tx_errors": f[10], "tx_dropped": f[11],
            "rx_packets": f[1], "tx_packets": f[9],
        }));
    }
    json!(out)
}

impl HealthState {
    pub fn view(&self) -> Value {
        let s: Vec<Sample> = self.samples.lock().iter().cloned().collect();
        let mut v = score(&s);
        v["history"] = json!(s
            .iter()
            .rev()
            .take(60)
            .rev()
            .map(|x| json!({ "t": x.t, "net_ms": x.net_ms, "dns_ms": x.dns_ms, "gateway_ms": x.gateway_ms, "ok": x.net_ok > 0 }))
            .collect::<Vec<_>>());
        v["interfaces"] = interfaces();
        let pts: Vec<Point> = self.points.lock().iter().copied().collect();
        v["timeline"] = json!(pts
            .windows(2)
            .map(|w| json!({ "t": w[1].t, "queries": w[1].queries.saturating_sub(w[0].queries), "blocked": w[1].blocked.saturating_sub(w[0].blocked), "cache_hits": w[1].cache_hits.saturating_sub(w[0].cache_hits) }))
            .collect::<Vec<_>>());
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(net: Option<f64>, dns: Option<f64>) -> Sample {
        Sample {
            t: 0,
            net_ms: net,
            net_ok: if net.is_some() { 2 } else { 0 },
            net_total: 2,
            dns_ms: dns,
            dns_ok: dns.is_some(),
            gateway_ms: None,
        }
    }

    #[test]
    fn not_enough_samples_gives_no_score() {
        let v = score(&[s(Some(10.0), Some(10.0)); 5]);
        assert!(v["score"].is_null());
    }

    #[test]
    fn good_connection_scores_high_and_bad_scores_low() {
        let good = score(&vec![s(Some(12.0), Some(15.0)); 20]);
        assert!(good["score"].as_f64().unwrap() >= 95.0, "{good}");
        let mut bad_samples = vec![];
        for i in 0..20 {
            bad_samples.push(if i % 3 == 0 {
                s(None, None)
            } else {
                s(Some(150.0 + f64::from(i) * 7.0), Some(250.0))
            });
        }
        let bad = score(&bad_samples);
        assert!(bad["score"].as_f64().unwrap() < 50.0, "{bad}");
        assert!(bad["explanation"].as_str().unwrap().contains("dropped"));
    }
}
