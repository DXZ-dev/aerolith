//! Encrypted upstream transports: DNS over TLS (RFC 7858) and DNS over HTTPS (RFC 8484).
//!
//! The server's certificate is always verified against the public web roots and the configured
//! `tls_name`; there is no "skip verification" option. The upstream's IP address is configured, so
//! no plain DNS lookup is needed to reach it (no bootstrap leak). DoT keeps a few idle
//! connections so a query usually costs one round trip, like plain DNS.
use crate::upstream::UpstreamError;
use aerolith_core::config::{UpstreamConfig, UpstreamProtocol};
use hickory_proto::op::Message;
use parking_lot::Mutex;
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

fn tls_config() -> Arc<rustls::ClientConfig> {
    static C: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    C.get_or_init(|| {
        let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(cfg)
    })
    .clone()
}

/// Idle DoT connections are dropped after this long (servers close idle ones after ~10–30 s).
const IDLE_MAX: Duration = Duration::from_secs(8);
const IDLE_KEEP: usize = 4;

pub enum Encrypted {
    Dot(Dot),
    Doh(Doh),
}

impl Encrypted {
    /// `None` for plain protocols or a configuration that cannot be used.
    pub fn new(cfg: &UpstreamConfig) -> Option<Self> {
        let name = cfg.tls_name.clone()?;
        match cfg.protocol {
            UpstreamProtocol::Dot => Some(Self::Dot(Dot::new(cfg.address, name)?)),
            UpstreamProtocol::Doh => Some(Self::Doh(Doh::new(cfg.address, name, cfg.doh_path.clone())?)),
            _ => None,
        }
    }

    pub async fn exchange(&self, req: &Message, wire: &[u8], deadline: Duration) -> Result<Message, UpstreamError> {
        match self {
            Self::Dot(d) => d.exchange(req, wire, deadline).await,
            Self::Doh(d) => d.exchange(req, wire, deadline).await,
        }
    }
}

fn same_question(req: &Message, resp: &Message) -> bool {
    resp.metadata.id == req.metadata.id && resp.queries == req.queries
}

pub struct Dot {
    addr: SocketAddr,
    name: ServerName<'static>,
    idle: Mutex<Vec<(TlsStream<TcpStream>, Instant)>>,
}

impl Dot {
    fn new(addr: SocketAddr, name: String) -> Option<Self> {
        Some(Self {
            addr,
            name: ServerName::try_from(name).ok()?,
            idle: Mutex::new(vec![]),
        })
    }

    async fn connect(&self) -> Result<TlsStream<TcpStream>, UpstreamError> {
        let tcp = TcpStream::connect(self.addr).await?;
        tcp.set_nodelay(true)?;
        Ok(TlsConnector::from(tls_config()).connect(self.name.clone(), tcp).await?)
    }

    async fn roundtrip(s: &mut TlsStream<TcpStream>, req: &Message, wire: &[u8]) -> Result<Message, UpstreamError> {
        let len = u16::try_from(wire.len()).map_err(|_| UpstreamError::BadResponse("query too large"))?;
        let mut out = Vec::with_capacity(wire.len() + 2);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(wire);
        s.write_all(&out).await?;
        s.flush().await?;
        let mut lb = [0u8; 2];
        s.read_exact(&mut lb).await?;
        let mut body = vec![0u8; u16::from_be_bytes(lb) as usize];
        s.read_exact(&mut body).await?;
        let m = Message::from_vec(&body).map_err(|_| UpstreamError::BadResponse("unparseable"))?;
        if !same_question(req, &m) {
            return Err(UpstreamError::BadResponse("id/question mismatch"));
        }
        Ok(m)
    }

    async fn exchange(&self, req: &Message, wire: &[u8], deadline: Duration) -> Result<Message, UpstreamError> {
        let fut = async {
            // A reused connection may have been closed by the server: if it fails, retry once on a new one.
            let reused = {
                let mut idle = self.idle.lock();
                idle.retain(|(_, t)| t.elapsed() < IDLE_MAX);
                idle.pop()
            };
            if let Some((mut s, _)) = reused {
                if let Ok(m) = Self::roundtrip(&mut s, req, wire).await {
                    self.give_back(s);
                    return Ok(m);
                }
            }
            let mut s = self.connect().await?;
            let m = Self::roundtrip(&mut s, req, wire).await?;
            self.give_back(s);
            Ok(m)
        };
        tokio::time::timeout(deadline, fut).await.map_err(|_| UpstreamError::Timeout)?
    }

    fn give_back(&self, s: TlsStream<TcpStream>) {
        let mut idle = self.idle.lock();
        if idle.len() < IDLE_KEEP {
            idle.push((s, Instant::now()));
        }
    }
}

pub struct Doh {
    client: reqwest::Client,
    url: String,
}

impl Doh {
    fn new(addr: SocketAddr, name: String, path: Option<String>) -> Option<Self> {
        let path = path.unwrap_or_else(|| "/dns-query".into());
        if !path.starts_with('/') {
            return None;
        }
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(Arc::try_unwrap(tls_config()).unwrap_or_else(|a| (*a).clone()))
            .resolve(&name, addr)
            .https_only(true)
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(2)
            .tcp_nodelay(true)
            .build()
            .ok()?;
        let port = if addr.port() == 443 {
            String::new()
        } else {
            format!(":{}", addr.port())
        };
        Some(Self {
            client,
            url: format!("https://{name}{port}{path}"),
        })
    }

    async fn exchange(&self, req: &Message, wire: &[u8], deadline: Duration) -> Result<Message, UpstreamError> {
        let resp = self
            .client
            .post(&self.url)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .timeout(deadline)
            .body(wire.to_vec())
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    UpstreamError::Timeout
                } else {
                    UpstreamError::Io(std::io::Error::other(e.to_string()))
                }
            })?;
        if !resp.status().is_success() {
            return Err(UpstreamError::BadResponse("HTTP error"));
        }
        let body = resp.bytes().await.map_err(|e| {
            if e.is_timeout() {
                UpstreamError::Timeout
            } else {
                UpstreamError::BadResponse("body")
            }
        })?;
        let m = Message::from_vec(&body).map_err(|_| UpstreamError::BadResponse("unparseable"))?;
        if !same_question(req, &m) {
            return Err(UpstreamError::BadResponse("id/question mismatch"));
        }
        Ok(m)
    }
}
