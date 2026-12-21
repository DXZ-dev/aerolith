//! UDP and TCP DNS listeners.
use crate::message::{client_payload, encode_udp};
use crate::resolver::Resolver;
use hickory_proto::op::Message;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

const TCP_IDLE: Duration = Duration::from_secs(10);
const MAX_TCP_CONNECTIONS: usize = 512;

pub struct DnsServer {
    pub udp_addrs: Vec<SocketAddr>,
    pub tcp_addrs: Vec<SocketAddr>,
    tasks: Vec<JoinHandle<()>>,
}

impl DnsServer {
    /// Bind UDP and TCP on every address and start serving.
    pub async fn start(resolver: Arc<Resolver>, listen: &[SocketAddr]) -> std::io::Result<Self> {
        let mut s = Self {
            udp_addrs: vec![],
            tcp_addrs: vec![],
            tasks: vec![],
        };
        let conn_limit = Arc::new(tokio::sync::Semaphore::new(MAX_TCP_CONNECTIONS));
        for addr in listen {
            let udp = Arc::new(UdpSocket::bind(addr).await?);
            // Use the same port for TCP (important when the configured port is 0 in tests).
            let udp_addr = udp.local_addr()?;
            let tcp = TcpListener::bind(udp_addr).await?;
            s.udp_addrs.push(udp_addr);
            s.tcp_addrs.push(tcp.local_addr()?);
            tracing::info!(%udp_addr, "DNS listening (udp+tcp)");
            s.tasks.push(tokio::spawn(serve_udp(udp, resolver.clone())));
            s.tasks.push(tokio::spawn(serve_tcp(tcp, resolver.clone(), conn_limit.clone())));
        }
        Ok(s)
    }

    pub fn shutdown(&self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Drop for DnsServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn serve_udp(sock: Arc<UdpSocket>, resolver: Arc<Resolver>) {
    let mut buf = vec![0u8; 4096];
    // At most `Resolver::udp_inflight_limit` queries are being answered at once. Beyond it a datagram is
    // dropped (the client retries), so a flood from many spoofed sources cannot grow memory or tasks
    // without limit.
    let mut errors = 0u32;
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(v) => {
                errors = 0;
                v
            }
            Err(e) => {
                // On Windows an ICMP port-unreachable surfaces as ConnectionReset on the next recv.
                tracing::trace!(error = %e, "udp recv error");
                // A persistent error (for example out of file descriptors) must not spin a CPU core.
                errors = errors.saturating_add(1);
                if errors > 3 {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                continue;
            }
        };
        let Some(permit) = resolver.try_enter_udp() else {
            resolver.note_overload_drop();
            continue;
        };
        let wire = buf[..n].to_vec();
        let (sock, resolver) = (sock.clone(), resolver.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let payload = Message::from_vec(&wire).map(|m| client_payload(&m)).unwrap_or(512);
            if let Some((resp, _)) = resolver.handle_bytes_from(&wire, peer.ip()).await {
                if let Some(out) = encode_udp(&resp, payload) {
                    let _ = sock.send_to(&out, peer).await;
                }
            }
        });
    }
}

async fn serve_tcp(listener: TcpListener, resolver: Arc<Resolver>, limit: Arc<tokio::sync::Semaphore>) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else { continue };
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            drop(stream); // over the connection limit
            continue;
        };
        let resolver = resolver.clone();
        tokio::spawn(async move {
            let _ = tcp_conn(stream, resolver, peer.ip()).await;
            drop(permit);
        });
    }
}

async fn tcp_conn<S>(mut s: S, resolver: Arc<Resolver>, peer: std::net::IpAddr) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    loop {
        let mut lb = [0u8; 2];
        match tokio::time::timeout(TCP_IDLE, s.read_exact(&mut lb)).await {
            Ok(Ok(_)) => {}
            _ => return Ok(()), // idle timeout or closed
        }
        let len = u16::from_be_bytes(lb) as usize;
        let mut body = vec![0u8; len];
        tokio::time::timeout(TCP_IDLE, s.read_exact(&mut body))
            .await
            .map_err(|_| std::io::ErrorKind::TimedOut)??;
        let Some((resp, _)) = resolver.handle_bytes_from(&body, peer).await else {
            return Ok(());
        };
        let Ok(out) = resp.to_vec() else { return Ok(()) };
        let mut framed = Vec::with_capacity(out.len() + 2);
        framed.extend_from_slice(&(out.len() as u16).to_be_bytes());
        framed.extend_from_slice(&out);
        s.write_all(&framed).await?;
    }
}

/// DNS over TLS (RFC 7858) for your own devices: the same framing as DNS over TCP inside TLS.
/// `allow` decides which peers may use it (the server is not an open resolver).
pub struct DotServer {
    pub addrs: Vec<SocketAddr>,
    tasks: Vec<JoinHandle<()>>,
}

impl DotServer {
    pub async fn start(
        resolver: Arc<Resolver>,
        listen: &[SocketAddr],
        tls: Arc<rustls::ServerConfig>,
        allow: fn(std::net::IpAddr) -> bool,
    ) -> std::io::Result<Self> {
        let mut s = Self {
            addrs: vec![],
            tasks: vec![],
        };
        let limit = Arc::new(tokio::sync::Semaphore::new(MAX_TCP_CONNECTIONS));
        let acceptor = tokio_rustls::TlsAcceptor::from(tls);
        for addr in listen {
            let l = TcpListener::bind(addr).await?;
            s.addrs.push(l.local_addr()?);
            tracing::info!(addr = %l.local_addr()?, "DNS over TLS listening");
            s.tasks
                .push(tokio::spawn(serve_dot(l, resolver.clone(), acceptor.clone(), limit.clone(), allow)));
        }
        Ok(s)
    }
}

impl Drop for DotServer {
    fn drop(&mut self) {
        self.tasks.iter().for_each(|t| t.abort());
    }
}

async fn serve_dot(
    listener: TcpListener,
    resolver: Arc<Resolver>,
    acceptor: tokio_rustls::TlsAcceptor,
    limit: Arc<tokio::sync::Semaphore>,
    allow: fn(std::net::IpAddr) -> bool,
) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else { continue };
        if !allow(peer.ip()) {
            continue;
        }
        let Ok(permit) = limit.clone().try_acquire_owned() else { continue };
        let (resolver, acceptor) = (resolver.clone(), acceptor.clone());
        tokio::spawn(async move {
            // A client that does not finish the handshake quickly is dropped.
            if let Ok(Ok(tls)) = tokio::time::timeout(Duration::from_secs(5), acceptor.accept(stream)).await {
                let _ = tcp_conn(tls, resolver, peer.ip()).await;
            }
            drop(permit);
        });
    }
}
