//! UDP and TCP DNS listeners.
use crate::message::{client_payload, encode_udp};
use crate::resolver::Resolver;
use hickory_proto::op::Message;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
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
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                // On Windows an ICMP port-unreachable surfaces as ConnectionReset on the next recv.
                tracing::trace!(error = %e, "udp recv error");
                continue;
            }
        };
        let wire = buf[..n].to_vec();
        let (sock, resolver) = (sock.clone(), resolver.clone());
        tokio::spawn(async move {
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

async fn tcp_conn(mut s: TcpStream, resolver: Arc<Resolver>, peer: std::net::IpAddr) -> std::io::Result<()> {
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
