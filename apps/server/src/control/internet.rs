//! What the internet is doing right now, measured from this server: how fast the connection is,
//! and which popular services and sites are slow or unreachable today.
//!
//! Honest scope. Speed is a light test (a few megabytes down and up against Cloudflare's public
//! speed-test endpoints), repeated on a schedule you choose; short tests on a very fast line
//! understate it, and the full test in Diagnostics saturates the line to measure it properly.
//! Service status is reachability and response time from this server (DNS through AEROLITH, then a
//! TCP connection to port 443): it shows that a service is slow or cannot be reached from here, not
//! partial outages inside a service that still answers.
use super::{bad, ApiError, Control, Ctl};
use aerolith_core::journal::now_unix;
use axum::extract::State;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const DOWN_URL: &str = "https://speed.cloudflare.com/__down?bytes=5000000";
const UP_URL: &str = "https://speed.cloudflare.com/__up";
const UP_BYTES: usize = 1_000_000;

/// (id, name, host)
const SERVICES: &[(&str, &str, &str)] = &[
    ("google", "Google", "www.google.com"),
    ("youtube", "YouTube", "www.youtube.com"),
    ("whatsapp", "WhatsApp", "web.whatsapp.com"),
    ("telegram", "Telegram", "web.telegram.org"),
    ("instagram", "Instagram", "www.instagram.com"),
    ("facebook", "Facebook", "www.facebook.com"),
    ("tiktok", "TikTok", "www.tiktok.com"),
    ("x", "X", "x.com"),
    ("netflix", "Netflix", "www.netflix.com"),
    ("disney", "Disney+", "www.disneyplus.com"),
    ("prime", "Prime Video", "www.primevideo.com"),
    ("spotify", "Spotify", "open.spotify.com"),
    ("twitch", "Twitch", "www.twitch.tv"),
    ("discord", "Discord", "discord.com"),
    ("steam", "Steam", "store.steampowered.com"),
    ("epic", "Epic Games", "store.epicgames.com"),
    ("xbox", "Xbox", "www.xbox.com"),
    ("playstation", "PlayStation", "www.playstation.com"),
    ("microsoft", "Microsoft", "www.microsoft.com"),
    ("teams", "Microsoft Teams", "teams.microsoft.com"),
    ("zoom", "Zoom", "zoom.us"),
    ("apple", "Apple", "www.apple.com"),
    ("amazon", "Amazon", "www.amazon.com"),
    ("github", "GitHub", "github.com"),
    ("cloudflare", "Cloudflare", "www.cloudflare.com"),
    ("wikipedia", "Wikipedia", "www.wikipedia.org"),
];

const SAMPLES: usize = 3;
const TIMEOUT: Duration = Duration::from_millis(2500);

#[derive(Clone, Serialize)]
pub struct SpeedResult {
    pub ts: i64,
    pub down_mbps: Option<f64>,
    pub up_mbps: Option<f64>,
    pub first_byte_ms: Option<f64>,
    pub error: Option<String>,
}

#[derive(Clone, Default)]
struct Svc {
    state: &'static str,
    avg_ms: Option<f64>,
    dns_ms: Option<f64>,
    loss: u32,
    baseline_ms: Option<f64>,
    samples: u32,
    checked: i64,
    day: i64,
    checks_today: u32,
    bad_today: u32,
    last_problem: i64,
}

#[derive(Default)]
struct St {
    speed: parking_lot::Mutex<VecDeque<SpeedResult>>,
    services: parking_lot::Mutex<HashMap<&'static str, Svc>>,
    speed_running: AtomicBool,
    services_running: AtomicBool,
}

fn st() -> &'static St {
    static S: OnceLock<St> = OnceLock::new();
    S.get_or_init(St::default)
}

/// `Some((now, usual))` when `now` is under half of the median of at least four earlier results.
fn slow_against(history: &VecDeque<SpeedResult>, now: f64) -> Option<(f64, f64)> {
    let mut v: Vec<f64> = history.iter().filter_map(|r| r.down_mbps).collect();
    if v.len() < 4 {
        return None;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    let median = v[v.len() / 2];
    (median > 1.0 && now < median * 0.5).then_some((now, median))
}

/// Classifies one measurement against the service's own usual response time.
/// `avg` is `None` when nothing answered. Returns the state name.
pub fn classify(avg: Option<f64>, lost: usize, sent: usize, baseline: Option<f64>, samples: u32) -> &'static str {
    let Some(a) = avg else { return "down" };
    if lost * 2 >= sent {
        return "down";
    }
    // "slow" means far above what this service normally takes here, and noticeably slow in absolute terms.
    let usual = baseline.filter(|_| samples >= 3);
    match usual {
        Some(b) if a >= (b * 3.0).max(250.0) => "slow",
        None if a >= 800.0 => "slow",
        _ if lost > 0 => "unstable",
        _ => "ok",
    }
}

async fn probe(ctl: &Control, host: &str) -> (&'static str, Option<f64>, Option<f64>, usize) {
    let Ok(name) = Name::from_ascii(format!("{host}.")) else {
        return ("down", None, None, SAMPLES);
    };
    let mut q = Message::new();
    q.set_id(rand::random())
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true)
        .add_query(Query::query(name, RecordType::A));
    let t = Instant::now();
    let (resp, outcome) = ctl.resolver.handle(&q).await;
    let dns = t.elapsed().as_secs_f64() * 1000.0;
    if outcome == dns_engine::resolver::Outcome::Blocked {
        return ("blocked", Some(dns), None, 0);
    }
    let Some(ip) = resp.answers().iter().find_map(|a| match a.data() {
        RData::A(v) if !v.0.is_unspecified() => Some(IpAddr::V4(v.0)),
        _ => None,
    }) else {
        return ("down", Some(dns), None, SAMPLES);
    };
    let addr = SocketAddr::new(ip, 443);
    let mut ok = vec![];
    for _ in 0..SAMPLES {
        let t = Instant::now();
        if let Ok(Ok(s)) = tokio::time::timeout(TIMEOUT, tokio::net::TcpStream::connect(addr)).await {
            ok.push(t.elapsed().as_secs_f64() * 1000.0);
            drop(s);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let avg = (!ok.is_empty()).then(|| ok.iter().sum::<f64>() / ok.len() as f64);
    ("", Some(dns), avg, SAMPLES - ok.len())
}

impl Control {
    /// Checks every service in the list (a few at a time) and updates today's record.
    pub(super) async fn check_services(self: &Ctl) {
        if st().services_running.swap(true, Ordering::SeqCst) {
            return;
        }
        for chunk in SERVICES.chunks(5) {
            let mut set = tokio::task::JoinSet::new();
            for (id, _, host) in chunk {
                let (ctl, id, host) = (self.clone(), *id, *host);
                set.spawn(async move { (id, probe(&ctl, host).await) });
            }
            let mut went_down: Vec<&'static str> = vec![];
            while let Some(Ok((id, (tag, dns, avg, lost)))) = set.join_next().await {
                let now = now_unix();
                let mut m = st().services.lock();
                let s = m.entry(id).or_default();
                let day = now / 86_400;
                if s.day != day {
                    (s.day, s.checks_today, s.bad_today) = (day, 0, 0);
                }
                s.checked = now;
                s.dns_ms = dns.map(|d| (d * 10.0).round() / 10.0);
                s.avg_ms = avg.map(|d| (d * 10.0).round() / 10.0);
                s.loss = lost as u32;
                let state = if tag == "blocked" {
                    "blocked"
                } else {
                    classify(avg, lost, SAMPLES, s.baseline_ms, s.samples)
                };
                if state != "blocked" {
                    s.checks_today += 1;
                    if matches!(state, "down" | "slow") {
                        s.bad_today += 1;
                        s.last_problem = now;
                    }
                }
                // Only normal readings teach what "usual" is, so a bad hour does not become the norm.
                if state == "ok" {
                    if let Some(a) = avg {
                        s.baseline_ms = Some(s.baseline_ms.map_or(a, |b| b * 0.8 + a * 0.2));
                        s.samples += 1;
                    }
                }
                // Only a service that was answering a moment ago counts as "went down", and only
                // when it is down by its own readings (not blocked by you).
                if state == "down" && matches!(s.state, "ok" | "slow") {
                    went_down.push(id);
                }
                s.state = state;
            }
            for id in went_down {
                let name = SERVICES.iter().find(|x| x.0 == id).map_or(id, |x| x.1);
                self.alert(
                    "service_down",
                    id,
                    format!("{name} is not answering"),
                    format!("{name} answered normally a moment ago and now does not. If other sites work, the problem is on their side."),
                )
                .await;
            }
        }
        st().services_running.store(false, Ordering::SeqCst);
    }

    /// A light speed test: download a few megabytes, upload one, both timed.
    pub(super) async fn measure_speed(&self) -> SpeedResult {
        let mut r = SpeedResult {
            ts: now_unix(),
            down_mbps: None,
            up_mbps: None,
            first_byte_ms: None,
            error: None,
        };
        if st().speed_running.swap(true, Ordering::SeqCst) {
            r.error = Some("a speed test is already running".into());
            return r;
        }
        let res = async {
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(40))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| e.to_string())?;
            let t0 = Instant::now();
            let mut resp = client
                .get(DOWN_URL)
                .send()
                .await
                .map_err(|e| format!("could not reach the speed-test server: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("the speed-test server answered {}", resp.status()));
            }
            let mut first = None;
            let (mut bytes, mut t_first) = (0u64, t0);
            while let Some(c) = resp.chunk().await.map_err(|e| e.to_string())? {
                if first.is_none() {
                    first = Some(t0.elapsed().as_secs_f64() * 1000.0);
                    t_first = Instant::now();
                }
                bytes += c.len() as u64;
            }
            let secs = t_first.elapsed().as_secs_f64();
            // Bytes after the first chunk, over the time after it: the connection set-up is left out.
            if bytes > 100_000 && secs > 0.01 {
                r.down_mbps = Some(((bytes as f64 * 8.0 / secs / 1e6) * 10.0).round() / 10.0);
            }
            r.first_byte_ms = first.map(|f| (f * 10.0).round() / 10.0);
            let t = Instant::now();
            let up = client
                .post(UP_URL)
                .body(vec![0u8; UP_BYTES])
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if up.status().is_success() {
                let secs = t.elapsed().as_secs_f64();
                if secs > 0.01 {
                    r.up_mbps = Some(((UP_BYTES as f64 * 8.0 / secs / 1e6) * 10.0).round() / 10.0);
                }
            }
            Ok::<(), String>(())
        }
        .await;
        st().speed_running.store(false, Ordering::SeqCst);
        if let Err(e) = res {
            r.error = Some(e);
        }
        let low = {
            let mut h = st().speed.lock();
            let low = r.down_mbps.and_then(|d| slow_against(&h, d));
            if h.len() >= 48 {
                h.pop_front();
            }
            h.push_back(r.clone());
            low
        };
        if let (Some((d, usual)), true) = (low, r.error.is_none()) {
            self.alert(
                "speed_low",
                "speed",
                "Your internet is slower than usual".to_string(),
                format!("The last light test measured {d:.0} Mbit/s down; it usually measures about {usual:.0}. If it stays low, restart the modem or call your provider."),
            )
            .await;
        }
        r
    }

    pub(super) fn internet_view(&self) -> serde_json::Value {
        let now = now_unix();
        let every = self.settings.lock().speed_every();
        let hist: Vec<SpeedResult> = st().speed.lock().iter().cloned().collect();
        let last_ok = hist.iter().rev().find(|x| x.down_mbps.is_some()).cloned();
        let m = st().services.lock();
        let day = now / 86_400;
        let items: Vec<serde_json::Value> = SERVICES
            .iter()
            .map(|(id, name, host)| {
                let s = m.get(id).cloned().unwrap_or_default();
                let today = s.day == day;
                json!({
                    "id": id, "name": name, "host": host,
                    "state": if s.checked == 0 { "unknown" } else { s.state },
                    "avg_ms": s.avg_ms, "dns_ms": s.dns_ms, "usual_ms": s.baseline_ms.filter(|_| s.samples >= 3).map(|b| b.round()),
                    "checked_unix": (s.checked > 0).then_some(s.checked),
                    "checks_today": if today { s.checks_today } else { 0 },
                    "problems_today": if today { s.bad_today } else { 0 },
                    "last_problem_unix": (s.last_problem > 0 && today).then_some(s.last_problem),
                })
            })
            .collect();
        let measured = items.iter().filter(|i| i["state"] != "unknown" && i["state"] != "blocked").count();
        let now_bad = items
            .iter()
            .filter(|i| matches!(i["state"].as_str(), Some("down" | "slow")))
            .count();
        let hint = (measured >= 6 && now_bad * 2 >= measured).then_some(
            "Most services fail or slow down together, so the cause is probably this connection or its DNS, not the services themselves.",
        );
        json!({
            "speed": {
                "last": hist.last(),
                "last_good": last_ok,
                "history": hist,
                "every_min": every,
                "running": st().speed_running.load(Ordering::SeqCst),
                "note": "Light test from this server (about 5 MB down, 1 MB up each time). On very fast lines it shows less than the real speed; the full test in Diagnostics measures at full speed.",
                "data_per_day_mb": if every == 0 { 0 } else { (1440 / every.max(1)) * 6 },
            },
            "services": {
                "items": items,
                "measured": measured,
                "problems_now": now_bad,
                "hint": hint,
                "note": "Measured from this server: DNS through AEROLITH, then a connection to port 443. It shows what is slow or unreachable from your network, not partial outages inside a service that still answers.",
            },
            "now_unix": now,
        })
    }

    async fn set_speed_every(&self, every: u32) -> Result<serde_json::Value, ApiError> {
        if every != 0 && !(15..=1440).contains(&every) {
            return Err(bad("choose off, or between 15 minutes and 24 hours"));
        }
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        let before = next.speed_every();
        next.speed_every_min = Some(every);
        self.commit(next)?;
        self.journal(
            "internet",
            "set_speed_interval",
            "speed test schedule changed",
            Some(&before.to_string()),
            Some(&every.to_string()),
        );
        Ok(self.internet_view())
    }
}

#[derive(Deserialize)]
struct TestBody {
    what: String,
}
#[derive(Deserialize)]
struct EveryBody {
    speed_every_min: u32,
}

pub(super) fn routes() -> Router<Ctl> {
    Router::new()
        .route(
            "/api/v1/internet",
            get(|State(c): State<Ctl>| async move { Json(c.internet_view()) }),
        )
        .route(
            "/api/v1/internet/settings",
            put(|State(c): State<Ctl>, Json(b): Json<EveryBody>| async move { c.set_speed_every(b.speed_every_min).await.map(Json) }),
        )
        .route(
            "/api/v1/internet/test",
            post(|State(c): State<Ctl>, Json(b): Json<TestBody>| async move {
                match b.what.as_str() {
                    "speed" => {
                        c.measure_speed().await;
                    }
                    "services" => c.check_services().await,
                    _ => return Err(bad("test speed or services")),
                }
                Ok(Json(c.internet_view()))
            }),
        )
}

pub(super) fn spawn(ctl: Ctl) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(45)).await;
        let mut last_speed = 0i64;
        loop {
            ctl.check_services().await;
            let every = ctl.settings.lock().speed_every();
            if every > 0 && now_unix() - last_speed >= i64::from(every) * 60 {
                last_speed = now_unix();
                ctl.measure_speed().await;
            }
            tokio::time::sleep(Duration::from_secs(300)).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_slow_test_needs_history_and_a_clear_drop() {
        let mk = |d: f64| SpeedResult {
            ts: 0,
            down_mbps: Some(d),
            up_mbps: None,
            first_byte_ms: None,
            error: None,
        };
        let mut h: VecDeque<SpeedResult> = VecDeque::new();
        assert!(slow_against(&h, 1.0).is_none(), "no history, no verdict");
        for d in [90.0, 100.0, 95.0] {
            h.push_back(mk(d));
        }
        assert!(slow_against(&h, 5.0).is_none(), "three results are not enough");
        h.push_back(mk(105.0));
        assert!(slow_against(&h, 80.0).is_none(), "normal variation");
        let (n, usual) = slow_against(&h, 30.0).expect("a clear drop");
        assert_eq!(n, 30.0);
        assert!(usual > 90.0);
    }

    #[test]
    fn classifies_against_the_services_own_usual_time() {
        assert_eq!(classify(None, 3, 3, None, 0), "down");
        assert_eq!(classify(Some(40.0), 2, 3, Some(40.0), 10), "down", "most probes lost");
        assert_eq!(classify(Some(40.0), 0, 3, Some(35.0), 10), "ok");
        assert_eq!(classify(Some(300.0), 0, 3, Some(35.0), 10), "slow", "far above its usual");
        assert_eq!(
            classify(Some(150.0), 0, 3, Some(35.0), 10),
            "ok",
            "3x its usual but not slow in absolute terms"
        );
        assert_eq!(classify(Some(900.0), 0, 3, None, 0), "slow", "no history: only very slow counts");
        assert_eq!(classify(Some(300.0), 0, 3, None, 0), "ok");
        assert_eq!(classify(Some(40.0), 1, 3, Some(40.0), 10), "unstable");
        assert_eq!(
            classify(Some(900.0), 0, 3, Some(35.0), 2),
            "slow",
            "too few samples to trust the usual time"
        );
    }

    #[test]
    fn the_service_list_is_sane() {
        let mut ids: Vec<_> = SERVICES.iter().map(|s| s.0).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), SERVICES.len(), "unique ids");
        assert!(SERVICES.iter().all(|s| s.2.contains('.') && !s.2.contains('/')));
    }
}
