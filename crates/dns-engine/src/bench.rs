//! Resolver benchmark: real queries for popular names sent to each candidate resolver.
//! Latency here is DNS resolution time only, not the network's ping.
use crate::upstream::Upstream;
use aerolith_core::config::UpstreamConfig;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use serde::Serialize;
use std::time::{Duration, Instant};

/// Names most households look up; answers are usually cached by public resolvers, which matches
/// what users experience.
pub const TEST_NAMES: &[&str] = &[
    "google.com",
    "youtube.com",
    "facebook.com",
    "wikipedia.org",
    "amazon.com",
    "microsoft.com",
    "apple.com",
    "netflix.com",
    "cloudflare.com",
    "github.com",
];

#[derive(Debug, Clone, Serialize)]
pub struct BenchResult {
    pub name: String,
    pub address: std::net::SocketAddr,
    pub protocol: aerolith_core::config::UpstreamProtocol,
    pub tls_name: Option<String>,
    /// Whether the resolver validates DNSSEC: `Some(true)` when it flags a signed domain as
    /// authentic (AD) and refuses a deliberately broken one; `None` when it was not tested.
    pub dnssec: Option<bool>,
    pub samples: usize,
    pub successes: usize,
    pub success_rate: f64,
    pub median_ms: Option<f64>,
    pub p90_ms: Option<f64>,
    /// Mean difference between consecutive response times.
    pub jitter_ms: Option<f64>,
    /// Lower is better: median + jitter, only for resolvers answering ≥ 90 % of queries.
    pub score: Option<f64>,
}

fn query(name: &str, id: u16) -> Option<Message> {
    let mut m = Message::new();
    m.set_id(id)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true)
        .add_query(Query::query(Name::from_ascii(format!("{name}.")).ok()?, RecordType::A));
    Some(m)
}

/// Benchmarks one resolver with `rounds` passes over [`TEST_NAMES`].
pub async fn bench_one(cfg: UpstreamConfig, rounds: usize, timeout: Duration) -> BenchResult {
    let up = Upstream::new(cfg.clone());
    let mut times = vec![];
    let mut samples = 0;
    for _ in 0..rounds {
        for n in TEST_NAMES {
            let Some(q) = query(n, rand::random()) else { continue };
            samples += 1;
            let t = Instant::now();
            if let Ok(r) = up.exchange(&q, timeout).await {
                if matches!(r.response_code(), ResponseCode::NoError | ResponseCode::NXDomain) {
                    times.push(t.elapsed().as_secs_f64() * 1000.0);
                }
            }
        }
    }
    summarize(cfg, samples, times)
}

fn summarize(cfg: UpstreamConfig, samples: usize, times: Vec<f64>) -> BenchResult {
    let successes = times.len();
    let success_rate = if samples == 0 { 0.0 } else { successes as f64 / samples as f64 };
    let jitter = (times.len() > 1).then(|| times.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (times.len() - 1) as f64);
    let mut sorted = times;
    sorted.sort_by(f64::total_cmp);
    let pct = |p: f64| (!sorted.is_empty()).then(|| sorted[((sorted.len() - 1) as f64 * p).round() as usize]);
    let median = pct(0.5);
    let score = match (median, success_rate >= 0.9) {
        (Some(m), true) => Some(m + jitter.unwrap_or(0.0)),
        _ => None,
    };
    BenchResult {
        name: cfg.name,
        address: cfg.address,
        protocol: cfg.protocol,
        tls_name: cfg.tls_name,
        dnssec: None,
        samples,
        successes,
        success_rate,
        median_ms: median,
        p90_ms: pct(0.9),
        jitter_ms: jitter,
        score,
    }
}

/// Does the resolver validate DNSSEC? Asks for a signed name with the DO bit (a validating
/// resolver sets AD) and for `dnssec-failed.org`, whose signatures are broken on purpose (a
/// validating resolver answers SERVFAIL). `None` if the resolver answered neither question.
pub async fn dnssec_support(cfg: UpstreamConfig, timeout: Duration) -> Option<bool> {
    use hickory_proto::op::Edns;
    let up = Upstream::new(cfg);
    let mk = |name: &str| {
        let mut m = query(name, rand::random())?;
        let mut e = Edns::new();
        e.set_dnssec_ok(true);
        e.set_max_payload(1232);
        m.set_edns(e);
        Some(m)
    };
    let signed = up.exchange(&mk("cloudflare.com")?, timeout).await.ok();
    let broken = up.exchange(&mk("dnssec-failed.org")?, timeout).await.ok();
    if signed.is_none() && broken.is_none() {
        return None;
    }
    let ad = signed.is_some_and(|m| m.authentic_data());
    let refuses = broken.is_some_and(|m| m.response_code() == ResponseCode::ServFail);
    Some(ad && refuses)
}

/// Benchmarks every resolver concurrently (each one sequentially, so they do not disturb their own
/// timings). Results are sorted best first; resolvers without a score come last.
pub async fn benchmark(targets: Vec<UpstreamConfig>, rounds: usize, timeout: Duration) -> Vec<BenchResult> {
    let tasks: Vec<_> = targets
        .into_iter()
        .map(|t| {
            tokio::spawn(async move {
                let mut r = bench_one(t.clone(), rounds, timeout).await;
                if r.score.is_some() {
                    r.dnssec = dnssec_support(t, timeout).await;
                }
                r
            })
        })
        .collect();
    let mut out = vec![];
    for t in tasks {
        if let Ok(r) = t.await {
            out.push(r);
        }
    }
    out.sort_by(|a, b| match (a.score, b.score) {
        (Some(x), Some(y)) => x.total_cmp(&y),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.name.cmp(&b.name),
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> UpstreamConfig {
        UpstreamConfig::plain("t", "127.0.0.1:53".parse().unwrap(), aerolith_core::config::UpstreamProtocol::Udp)
    }

    #[test]
    fn summary_math() {
        let r = summarize(cfg(), 10, vec![10.0, 20.0, 10.0, 20.0, 10.0, 20.0, 10.0, 20.0, 10.0, 20.0]);
        assert_eq!(r.success_rate, 1.0);
        assert_eq!(r.jitter_ms, Some(10.0));
        assert!(r.score.is_some());
        let bad = summarize(cfg(), 10, vec![5.0; 8]);
        assert_eq!(bad.score, None, "80 % success is not eligible");
        let none = summarize(cfg(), 10, vec![]);
        assert_eq!((none.median_ms, none.score), (None, None));
    }
}
