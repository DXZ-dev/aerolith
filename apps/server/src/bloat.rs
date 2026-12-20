//! Bufferbloat test: does the ping rise (or do packets get lost) when the connection is full?
//!
//! Method and grading adapted from the owner's Velkor project: 5 s idle, 10 s downloading at full
//! speed, 10 s uploading at full speed (Cloudflare's public speed-test endpoints), with a TCP
//! connect "ping" every 200 ms to 8.8.8.8 / 9.9.9.9 the whole time (never to the load provider).
//! It measures *this server's* internet connection. It is started by the owner only: it fills the
//! line for about 30 seconds. Nothing on the system is changed.

use parking_lot::Mutex;
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const TARGETS: [&str; 2] = ["8.8.8.8:443", "9.9.9.9:443"];
const DOWN_URL: &str = "https://speed.cloudflare.com/__down?bytes=50000000";
const UP_URL: &str = "https://speed.cloudflare.com/__up";
const IDLE: Duration = Duration::from_secs(5);
const LOAD: Duration = Duration::from_secs(10);
/// Share of the measured speed to suggest for the router's QoS/SQM limit.
const LIMIT_FACTOR: f64 = 0.9;
const LOSS_PROBLEM_PERCENT: f64 = 2.0;

pub struct Phase {
    pub pings: Vec<Option<u32>>,
    pub mbps: Option<f64>,
}

#[derive(Clone, Serialize, Debug, PartialEq)]
pub struct BloatResult {
    pub idle_ms: Option<u32>,
    pub down_ms: Option<u32>,
    pub up_ms: Option<u32>,
    pub down_added_ms: Option<u32>,
    pub up_added_ms: Option<u32>,
    pub down_loss_percent: f64,
    pub up_loss_percent: f64,
    pub down_mbps: Option<f64>,
    pub up_mbps: Option<f64>,
    pub grade: String,
    pub needs_fix: bool,
    pub suggested_down_mbps: Option<u32>,
    pub suggested_up_mbps: Option<u32>,
}

/// A+ under 5 ms added, A <30, B <60, C <200, D <400, F beyond.
pub fn grade(added_ms: u32) -> &'static str {
    match added_ms {
        0..=4 => "A+",
        5..=29 => "A",
        30..=59 => "B",
        60..=199 => "C",
        200..=399 => "D",
        _ => "F",
    }
}

/// Some providers do not delay packets, they drop them when the line fills: just as bad for games.
pub fn loss_grade(loss: f64) -> &'static str {
    if loss < 3.0 {
        "A+"
    } else if loss < 5.0 {
        "B"
    } else if loss < 10.0 {
        "C"
    } else if loss < 20.0 {
        "D"
    } else {
        "F"
    }
}

fn worse(a: &'static str, b: &'static str) -> &'static str {
    const ORDER: [&str; 6] = ["A+", "A", "B", "C", "D", "F"];
    let pos = |g: &str| ORDER.iter().position(|x| *x == g).unwrap_or(0);
    if pos(a) >= pos(b) {
        a
    } else {
        b
    }
}

fn median(s: &[Option<u32>]) -> Option<u32> {
    let mut ok: Vec<u32> = s.iter().flatten().copied().collect();
    ok.sort_unstable();
    ok.get(ok.len() / 2).copied()
}

fn loss(s: &[Option<u32>]) -> f64 {
    if s.is_empty() {
        0.0
    } else {
        (1000.0 * s.iter().filter(|x| x.is_none()).count() as f64 / s.len() as f64).round() / 10.0
    }
}

pub fn analyze(idle: &[Option<u32>], down: &Phase, up: &Phase) -> BloatResult {
    let (idle_ms, down_ms, up_ms) = (median(idle), median(&down.pings), median(&up.pings));
    let added = |l: Option<u32>| match (idle_ms, l) {
        (Some(i), Some(l)) => Some(l.saturating_sub(i)),
        _ => None,
    };
    let (down_added, up_added) = (added(down_ms), added(up_ms));
    let (dl, ul) = (loss(&down.pings), loss(&up.pings));
    let worst = match (down_added, up_added) {
        (None, None) => None,
        (a, b) => Some(a.unwrap_or(0).max(b.unwrap_or(0))),
    };
    let g = worst.map_or("—", |w| worse(grade(w), loss_grade(dl.max(ul))));
    let needs_fix = worst.is_some_and(|w| w >= 30 || dl >= LOSS_PROBLEM_PERCENT || ul >= LOSS_PROBLEM_PERCENT);
    BloatResult {
        idle_ms,
        down_ms,
        up_ms,
        down_added_ms: down_added,
        up_added_ms: up_added,
        down_loss_percent: dl,
        up_loss_percent: ul,
        down_mbps: down.mbps,
        up_mbps: up.mbps,
        grade: g.to_string(),
        needs_fix,
        suggested_down_mbps: down.mbps.map(|m| (m * LIMIT_FACTOR).floor() as u32),
        suggested_up_mbps: up.mbps.map(|m| (m * LIMIT_FACTOR).floor() as u32),
    }
}

#[derive(Clone, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum BloatState {
    Idle,
    Running {
        stage: &'static str,
        fraction: f64,
        last_ping_ms: Option<u32>,
        mbps: Option<f64>,
    },
    Done {
        ran_unix: i64,
        result: BloatResult,
    },
    Failed {
        ran_unix: i64,
        error: String,
    },
}

pub struct Bloat {
    state: Mutex<BloatState>,
}

impl Default for Bloat {
    fn default() -> Self {
        Self {
            state: Mutex::new(BloatState::Idle),
        }
    }
}

async fn ping(addr: SocketAddr) -> Option<u32> {
    let t = Instant::now();
    match tokio::time::timeout(Duration::from_secs(2), tokio::net::TcpStream::connect(addr)).await {
        Ok(Ok(_)) => Some((t.elapsed().as_millis() as u32).max(1)),
        _ => None,
    }
}

impl Bloat {
    pub fn view(&self) -> BloatState {
        self.state.lock().clone()
    }

    /// Starts the test in the background. Returns false when one is already running.
    pub fn start(self: &Arc<Self>) -> bool {
        {
            let mut s = self.state.lock();
            if matches!(*s, BloatState::Running { .. }) {
                return false;
            }
            *s = BloatState::Running {
                stage: "idle",
                fraction: 0.0,
                last_ping_ms: None,
                mbps: None,
            };
        }
        let me = self.clone();
        tokio::spawn(async move {
            let out = me.run().await;
            let ran_unix = aerolith_core::journal::now_unix();
            *me.state.lock() = match out {
                Ok(result) => BloatState::Done { ran_unix, result },
                Err(error) => BloatState::Failed { ran_unix, error },
            };
        });
        true
    }

    fn progress(&self, stage: &'static str, fraction: f64, last: Option<u32>, mbps: Option<f64>) {
        *self.state.lock() = BloatState::Running {
            stage,
            fraction,
            last_ping_ms: last,
            mbps,
        };
    }

    /// One ping every 200 ms without waiting for the previous one, so a lost ping leaves no gap.
    async fn ping_for(&self, time: Duration, stage: &'static str, mbps: impl Fn() -> Option<f64>) -> Vec<Option<u32>> {
        let addrs: Vec<SocketAddr> = TARGETS.iter().map(|t| t.parse().expect("target")).collect();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let start = Instant::now();
        let mut turn = 0usize;
        let mut got: Vec<Option<u32>> = Vec::new();
        let mut sent = 0usize;
        while start.elapsed() < time {
            let a = addrs[turn % addrs.len()];
            turn += 1;
            sent += 1;
            let tx = tx.clone();
            tokio::spawn(async move {
                let _ = tx.send(ping(a).await);
            });
            tokio::time::sleep(Duration::from_millis(200)).await;
            while let Ok(r) = rx.try_recv() {
                got.push(r);
                self.progress(stage, (start.elapsed().as_secs_f64() / time.as_secs_f64()).min(1.0), r, mbps());
            }
        }
        while got.len() < sent {
            match rx.recv().await {
                Some(r) => got.push(r),
                None => break,
            }
        }
        got
    }

    async fn run(&self) -> Result<BloatResult, String> {
        let client = reqwest::Client::builder()
            .user_agent("aerolith-bufferbloat/1")
            .pool_max_idle_per_host(0)
            .connect_timeout(Duration::from_secs(8))
            .build()
            .map_err(|e| e.to_string())?;
        let idle = self.ping_for(IDLE, "idle", || None).await;
        if idle.iter().all(Option::is_none) {
            return Err("No ping got an answer: the server has no internet connection right now.".into());
        }
        let down = self.loaded(&client, "download", true).await?;
        let up = self.loaded(&client, "upload", false).await?;
        Ok(analyze(&idle, &down, &up))
    }

    async fn loaded(&self, client: &reqwest::Client, stage: &'static str, download: bool) -> Result<Phase, String> {
        let bytes = Arc::new(AtomicU64::new(0));
        let errors = Arc::new(AtomicU64::new(0));
        let last_err = Arc::new(Mutex::new(String::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let chunk = bytes::Bytes::from(vec![0x5Au8; 1_000_000]);
        let mut workers = Vec::new();
        for _ in 0..(if download { 6 } else { 4 }) {
            let (c, b, e, le, s, ch) = (
                client.clone(),
                bytes.clone(),
                errors.clone(),
                last_err.clone(),
                stop.clone(),
                chunk.clone(),
            );
            workers.push(tokio::spawn(async move {
                while !s.load(Ordering::Relaxed) {
                    let r = if download {
                        async {
                            let mut resp = c.get(DOWN_URL).send().await?.error_for_status()?;
                            while let Some(part) = resp.chunk().await? {
                                b.fetch_add(part.len() as u64, Ordering::Relaxed);
                                if s.load(Ordering::Relaxed) {
                                    break;
                                }
                            }
                            Ok::<(), reqwest::Error>(())
                        }
                        .await
                    } else {
                        async {
                            c.post(UP_URL).body(ch.clone()).send().await?.error_for_status()?;
                            b.fetch_add(ch.len() as u64, Ordering::Relaxed);
                            Ok::<(), reqwest::Error>(())
                        }
                        .await
                    };
                    if let Err(err) = r {
                        e.fetch_add(1, Ordering::Relaxed);
                        *le.lock() = err.to_string();
                        tokio::time::sleep(Duration::from_millis(300)).await;
                    }
                }
            }));
        }
        // One second for the line to fill before counting.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let (b0, t0) = (bytes.load(Ordering::Relaxed), Instant::now());
        let rate = {
            let bytes = bytes.clone();
            move || {
                let s = t0.elapsed().as_secs_f64();
                (s > 0.5).then(|| (bytes.load(Ordering::Relaxed).saturating_sub(b0)) as f64 * 8.0 / s / 1e6)
            }
        };
        let pings = self.ping_for(LOAD, stage, &rate).await;
        let mbps = rate();
        stop.store(true, Ordering::Relaxed);
        for w in workers {
            let _ = tokio::time::timeout(Duration::from_secs(5), w).await;
        }
        if errors.load(Ordering::Relaxed) > 0 && bytes.load(Ordering::Relaxed) == 0 {
            return Err(format!(
                "Could not reach the test server (speed.cloudflare.com): {}",
                last_err.lock()
            ));
        }
        Ok(Phase {
            pings,
            mbps: mbps.filter(|m| *m > 0.0).map(|m| (m * 10.0).round() / 10.0),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn phase(p: &[Option<u32>], mbps: f64) -> Phase {
        Phase {
            pings: p.to_vec(),
            mbps: Some(mbps),
        }
    }

    #[test]
    fn grades_follow_added_latency() {
        assert_eq!(grade(0), "A+");
        assert_eq!(grade(12), "A");
        assert_eq!(grade(45), "B");
        assert_eq!(grade(150), "C");
        assert_eq!(grade(300), "D");
        assert_eq!(grade(900), "F");
    }

    #[test]
    fn healthy_line_needs_no_fix() {
        let idle = vec![Some(20); 10];
        let r = analyze(&idle, &phase(&[Some(22); 10], 90.0), &phase(&[Some(24); 10], 20.0));
        assert_eq!(r.grade, "A+");
        assert!(!r.needs_fix);
        assert_eq!(r.suggested_down_mbps, Some(81));
    }

    #[test]
    fn bloated_line_is_graded_and_flagged() {
        let idle = vec![Some(20); 10];
        let r = analyze(&idle, &phase(&[Some(260); 10], 90.0), &phase(&[Some(40); 10], 20.0));
        assert_eq!(r.down_added_ms, Some(240));
        assert_eq!(r.grade, "D");
        assert!(r.needs_fix);
    }

    #[test]
    fn packet_loss_counts_even_without_delay() {
        let idle = vec![Some(20); 10];
        let mut lossy = vec![Some(21); 8];
        lossy.extend([None, None]); // 20 % lost
        let r = analyze(&idle, &phase(&lossy, 50.0), &phase(&[Some(21); 10], 10.0));
        assert_eq!(r.grade, "F");
        assert!(r.needs_fix);
    }

    #[test]
    fn no_answers_means_no_grade() {
        let r = analyze(&[None, None], &phase(&[None], 1.0), &phase(&[None], 1.0));
        assert_eq!(r.grade, "—");
        assert!(!r.needs_fix);
    }
}
