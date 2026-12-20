//! Upstream resolvers (UDP/TCP) with health tracking and ordered failover.
use aerolith_core::config::{DnsConfig, UpstreamConfig, UpstreamProtocol};
use hickory_proto::op::Message;
use parking_lot::Mutex;
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

#[derive(Debug)]
pub enum UpstreamError {
    Timeout,
    Io(std::io::Error),
    BadResponse(&'static str),
}
impl std::fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => write!(f, "timeout"),
            Self::Io(e) => write!(f, "io: {e}"),
            Self::BadResponse(w) => write!(f, "bad response: {w}"),
        }
    }
}
impl From<std::io::Error> for UpstreamError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

#[derive(Default)]
struct Health {
    consecutive_failures: u32,
    down_since: Option<Instant>,
}

pub struct Upstream {
    pub cfg: UpstreamConfig,
    health: Mutex<Health>,
    queries: AtomicU64,
    failures: AtomicU64,
    latency_us_total: AtomicU64,
    successes: AtomicU64,
}

/// Measured state of one upstream. Latency is `None` until at least one successful query.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct UpstreamStatus {
    pub name: String,
    pub address: SocketAddr,
    pub protocol: UpstreamProtocol,
    pub healthy: bool,
    pub consecutive_failures: u32,
    pub queries: u64,
    pub failures: u64,
    pub avg_latency_ms: Option<f64>,
}

pub struct UpstreamPool {
    upstreams: Vec<Upstream>,
    timeout: Duration,
    failure_threshold: u32,
    recovery: Duration,
    failovers: AtomicU64,
}

/// Validate that `resp` answers `req` (same id and question) — guards against spoofed/misrouted packets.
fn matches(req: &Message, resp: &Message) -> bool {
    resp.id() == req.id() && resp.queries() == req.queries()
}

async fn query_udp(addr: SocketAddr, req: &Message, wire: &[u8], deadline: Duration) -> Result<Message, UpstreamError> {
    let bind: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind).await?;
    sock.connect(addr).await?;
    sock.send(wire).await?;
    let mut buf = vec![0u8; 4096];
    let end = tokio::time::Instant::now() + deadline;
    loop {
        let n = tokio::time::timeout_at(end, sock.recv(&mut buf))
            .await
            .map_err(|_| UpstreamError::Timeout)??;
        match Message::from_vec(&buf[..n]) {
            Ok(m) if matches(req, &m) => return Ok(m),
            _ => continue, // ignore unrelated or malformed datagrams until the deadline
        }
    }
}

async fn query_tcp(addr: SocketAddr, req: &Message, wire: &[u8], deadline: Duration) -> Result<Message, UpstreamError> {
    let fut = async {
        let mut s = TcpStream::connect(addr).await?;
        s.set_nodelay(true)?;
        let len = u16::try_from(wire.len()).map_err(|_| UpstreamError::BadResponse("query too large"))?;
        let mut out = Vec::with_capacity(wire.len() + 2);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(wire);
        s.write_all(&out).await?;
        let mut lb = [0u8; 2];
        s.read_exact(&mut lb).await?;
        let mut body = vec![0u8; u16::from_be_bytes(lb) as usize];
        s.read_exact(&mut body).await?;
        let m = Message::from_vec(&body).map_err(|_| UpstreamError::BadResponse("unparseable"))?;
        if !matches(req, &m) {
            return Err(UpstreamError::BadResponse("id/question mismatch"));
        }
        Ok(m)
    };
    timeout(deadline, fut).await.map_err(|_| UpstreamError::Timeout)?
}

impl Upstream {
    pub fn new(cfg: UpstreamConfig) -> Self {
        Self {
            cfg,
            health: Mutex::default(),
            queries: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            latency_us_total: AtomicU64::new(0),
            successes: AtomicU64::new(0),
        }
    }

    /// One exchange with this upstream; UDP answers with TC set are retried over TCP.
    pub async fn exchange(&self, req: &Message, deadline: Duration) -> Result<Message, UpstreamError> {
        let wire = req.to_vec().map_err(|_| UpstreamError::BadResponse("encode"))?;
        let start = Instant::now();
        let res = match self.cfg.protocol {
            UpstreamProtocol::Udp => match query_udp(self.cfg.address, req, &wire, deadline).await {
                Ok(m) if m.truncated() => query_tcp(self.cfg.address, req, &wire, deadline.saturating_sub(start.elapsed())).await,
                r => r,
            },
            UpstreamProtocol::Tcp => query_tcp(self.cfg.address, req, &wire, deadline).await,
        };
        if res.is_ok() {
            self.latency_us_total
                .fetch_add(start.elapsed().as_micros() as u64, Ordering::Relaxed);
            self.successes.fetch_add(1, Ordering::Relaxed);
        }
        res
    }
}

impl UpstreamPool {
    pub fn new(cfg: &DnsConfig) -> Self {
        Self {
            upstreams: cfg.upstreams.iter().cloned().map(Upstream::new).collect(),
            timeout: Duration::from_millis(cfg.upstream_timeout_ms),
            failure_threshold: cfg.failure_threshold,
            recovery: Duration::from_secs(cfg.recovery_secs),
            failovers: AtomicU64::new(0),
        }
    }

    /// Order of attempts: healthy upstreams (config order), then those due for a recovery probe,
    /// and — if nothing else is left — every upstream, so the pool never gives up without trying.
    fn attempt_order(&self, now: Instant) -> Vec<usize> {
        let mut healthy = Vec::new();
        let mut probe = Vec::new();
        let mut down = Vec::new();
        for (i, u) in self.upstreams.iter().enumerate() {
            let h = u.health.lock();
            match h.down_since {
                None => healthy.push(i),
                Some(t) if now.duration_since(t) >= self.recovery => probe.push(i),
                Some(_) => down.push(i),
            }
        }
        healthy.extend(probe);
        if healthy.is_empty() {
            healthy = down;
        }
        healthy
    }

    fn record(&self, u: &Upstream, ok: bool, now: Instant) {
        u.queries.fetch_add(1, Ordering::Relaxed);
        let mut h = u.health.lock();
        if ok {
            if h.down_since.is_some() {
                tracing::info!(upstream = %u.cfg.name, "upstream recovered");
            }
            *h = Health::default();
        } else {
            u.failures.fetch_add(1, Ordering::Relaxed);
            h.consecutive_failures += 1;
            if h.consecutive_failures >= self.failure_threshold {
                if h.down_since.is_none() {
                    tracing::warn!(upstream = %u.cfg.name, failures = h.consecutive_failures, "upstream marked unhealthy");
                }
                // Restart the recovery timer after every failed probe.
                h.down_since = Some(now);
            }
        }
    }

    /// Forward `req`, failing over in order. Returns the answer and the upstream index used.
    pub async fn resolve(&self, req: &Message) -> Result<(Message, usize), UpstreamError> {
        let order = self.attempt_order(Instant::now());
        let mut last = UpstreamError::BadResponse("no upstreams configured");
        for (attempt, &i) in order.iter().enumerate() {
            let u = &self.upstreams[i];
            let res = u.exchange(req, self.timeout).await;
            // SERVFAIL from an upstream counts as a failure and triggers failover.
            let res = match res {
                Ok(m) if m.response_code() == hickory_proto::op::ResponseCode::ServFail => Err(UpstreamError::BadResponse("SERVFAIL")),
                r => r,
            };
            self.record(u, res.is_ok(), Instant::now());
            match res {
                Ok(m) => {
                    if attempt > 0 {
                        self.failovers.fetch_add(1, Ordering::Relaxed);
                    }
                    return Ok((m, i));
                }
                Err(e) => {
                    tracing::debug!(upstream = %u.cfg.name, error = %e, "upstream attempt failed");
                    last = e;
                }
            }
        }
        Err(last)
    }

    pub fn failovers(&self) -> u64 {
        self.failovers.load(Ordering::Relaxed)
    }

    pub fn status(&self) -> Vec<UpstreamStatus> {
        self.upstreams
            .iter()
            .map(|u| {
                let h = u.health.lock();
                let ok = u.successes.load(Ordering::Relaxed);
                UpstreamStatus {
                    name: u.cfg.name.clone(),
                    address: u.cfg.address,
                    protocol: u.cfg.protocol,
                    healthy: h.down_since.is_none(),
                    consecutive_failures: h.consecutive_failures,
                    queries: u.queries.load(Ordering::Relaxed),
                    failures: u.failures.load(Ordering::Relaxed),
                    avg_latency_ms: (ok > 0).then(|| u.latency_us_total.load(Ordering::Relaxed) as f64 / ok as f64 / 1000.0),
                }
            })
            .collect()
    }
}
