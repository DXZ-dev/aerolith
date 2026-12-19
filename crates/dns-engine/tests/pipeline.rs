//! End-to-end tests over real sockets on loopback, against local test upstreams.
use aerolith_core::config::{Config, UpstreamConfig, UpstreamProtocol};
use dns_engine::{DnsServer, Resolver};
use filter_engine::FilterBuilder;
use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, SOA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use std::net::{Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

#[derive(Clone, Copy)]
enum Mode {
    Answer,
    Silent,
    ServFail,
    Nxdomain,
    /// UDP answers have TC set; the full answer is only available over TCP.
    TruncateUdp,
}

fn answer(req: &Message, mode: Mode, tcp: bool) -> Message {
    let mut m = Message::new();
    m.set_id(req.id())
        .set_message_type(MessageType::Response)
        .set_recursion_available(true);
    for q in req.queries() {
        m.add_query(q.clone());
    }
    let q = &req.queries()[0];
    match mode {
        Mode::ServFail => {
            m.set_response_code(ResponseCode::ServFail);
        }
        Mode::Nxdomain => {
            m.set_response_code(ResponseCode::NXDomain);
            let soa = SOA::new(
                Name::from_str("ns.test.").unwrap(),
                Name::from_str("h.test.").unwrap(),
                1,
                60,
                60,
                60,
                30,
            );
            m.add_name_server(Record::from_rdata(Name::from_str("test.").unwrap(), 120, RData::SOA(soa)));
        }
        Mode::TruncateUdp if !tcp => {
            m.set_truncated(true);
        }
        _ => {
            m.add_answer(Record::from_rdata(q.name().clone(), 300, RData::A(A(Ipv4Addr::new(192, 0, 2, 7)))));
        }
    }
    m
}

/// Local test upstream on UDP and TCP (same port). Returns its address and a query counter.
async fn upstream(mode: Mode) -> (SocketAddr, Arc<AtomicUsize>) {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    let tcp = TcpListener::bind(addr).await.unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, peer)) = udp.recv_from(&mut buf).await else { continue };
            h.fetch_add(1, Ordering::SeqCst);
            if matches!(mode, Mode::Silent) {
                continue;
            }
            let req = Message::from_vec(&buf[..n]).unwrap();
            let _ = udp.send_to(&answer(&req, mode, false).to_vec().unwrap(), peer).await;
        }
    });
    let h = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = tcp.accept().await else { continue };
            h.fetch_add(1, Ordering::SeqCst);
            let mut lb = [0u8; 2];
            s.read_exact(&mut lb).await.unwrap();
            let mut body = vec![0u8; u16::from_be_bytes(lb) as usize];
            s.read_exact(&mut body).await.unwrap();
            let out = answer(&Message::from_vec(&body).unwrap(), mode, true).to_vec().unwrap();
            s.write_all(&(out.len() as u16).to_be_bytes()).await.unwrap();
            s.write_all(&out).await.unwrap();
        }
    });
    (addr, hits)
}

fn config(upstreams: &[SocketAddr]) -> Config {
    let mut c = Config::default();
    c.dns.listen = vec!["127.0.0.1:0".parse().unwrap()];
    c.dns.upstream_timeout_ms = 300;
    c.dns.failure_threshold = 1;
    c.dns.recovery_secs = 3600;
    c.dns.upstreams = upstreams
        .iter()
        .enumerate()
        .map(|(i, a)| UpstreamConfig {
            name: format!("u{i}"),
            address: *a,
            protocol: UpstreamProtocol::Udp,
        })
        .collect();
    c.filter.enabled = true;
    c
}

async fn start(cfg: &Config, filter_list: &str) -> (DnsServer, Arc<Resolver>) {
    let mut fb = FilterBuilder::new();
    fb.add_list("test-list", filter_list);
    let r = Arc::new(Resolver::new(cfg, fb.build()));
    let s = DnsServer::start(r.clone(), &cfg.dns.listen).await.unwrap();
    (s, r)
}

fn query(name: &str, t: RecordType) -> Message {
    let mut m = Message::new();
    m.set_id(4242).set_recursion_desired(true);
    m.add_query(Query::query(Name::from_str(name).unwrap(), t));
    m
}

async fn ask_udp(server: SocketAddr, q: &Message) -> Message {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(&q.to_vec().unwrap(), server).await.unwrap();
    let mut buf = [0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(3), s.recv(&mut buf))
        .await
        .expect("no reply")
        .unwrap();
    Message::from_vec(&buf[..n]).unwrap()
}

async fn ask_tcp(server: SocketAddr, q: &Message) -> Message {
    let mut s = TcpStream::connect(server).await.unwrap();
    let w = q.to_vec().unwrap();
    s.write_all(&(w.len() as u16).to_be_bytes()).await.unwrap();
    s.write_all(&w).await.unwrap();
    let mut lb = [0u8; 2];
    s.read_exact(&mut lb).await.unwrap();
    let mut body = vec![0u8; u16::from_be_bytes(lb) as usize];
    s.read_exact(&mut body).await.unwrap();
    Message::from_vec(&body).unwrap()
}

fn a_of(m: &Message) -> Vec<Ipv4Addr> {
    m.answers()
        .iter()
        .filter_map(|r| if let RData::A(a) = r.data() { Some(a.0) } else { None })
        .collect()
}

#[tokio::test]
async fn forwards_and_caches() {
    let (up, hits) = upstream(Mode::Answer).await;
    let (srv, r) = start(&config(&[up]), "").await;
    let a = ask_udp(srv.udp_addrs[0], &query("example.test.", RecordType::A)).await;
    assert_eq!(a.id(), 4242);
    assert_eq!(a_of(&a), vec![Ipv4Addr::new(192, 0, 2, 7)]);
    let b = ask_udp(srv.udp_addrs[0], &query("EXAMPLE.test.", RecordType::A)).await;
    assert_eq!(a_of(&b), vec![Ipv4Addr::new(192, 0, 2, 7)]);
    assert!(b.answers()[0].ttl() <= 300);
    assert_eq!(hits.load(Ordering::SeqCst), 1, "second query must be served from cache");
    let st = r.stats();
    assert_eq!((st.queries, st.cache_hits, st.forwarded), (2, 1, 1));
}

#[tokio::test]
async fn blocks_with_null_ip_and_never_contacts_upstream() {
    let (up, hits) = upstream(Mode::Answer).await;
    let (srv, r) = start(&config(&[up]), "0.0.0.0 ads.test\n").await;
    let a = ask_udp(srv.udp_addrs[0], &query("x.ads.test.", RecordType::A)).await;
    assert_eq!(a.response_code(), ResponseCode::NoError);
    assert_eq!(a_of(&a), vec![Ipv4Addr::UNSPECIFIED]);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert_eq!(r.stats().blocked, 1);
}

#[tokio::test]
async fn blocks_with_nxdomain_mode() {
    let (up, _) = upstream(Mode::Answer).await;
    let mut cfg = config(&[up]);
    cfg.dns.block_mode = aerolith_core::config::BlockMode::Nxdomain;
    let (srv, _) = start(&cfg, "||ads.test^\n").await;
    let a = ask_udp(srv.udp_addrs[0], &query("ads.test.", RecordType::AAAA)).await;
    assert_eq!(a.response_code(), ResponseCode::NXDomain);
}

#[tokio::test]
async fn fails_over_when_primary_silent_and_marks_it_unhealthy() {
    let (dead, _) = upstream(Mode::Silent).await;
    let (good, good_hits) = upstream(Mode::Answer).await;
    let (srv, r) = start(&config(&[dead, good]), "").await;
    let a = ask_udp(srv.udp_addrs[0], &query("one.test.", RecordType::A)).await;
    assert_eq!(a_of(&a).len(), 1);
    let status = r.upstreams().status();
    assert!(!status[0].healthy && status[1].healthy);
    assert_eq!(r.stats().failovers, 1);
    // Primary is now skipped: next query goes straight to the secondary.
    ask_udp(srv.udp_addrs[0], &query("two.test.", RecordType::A)).await;
    assert_eq!(good_hits.load(Ordering::SeqCst), 2);
    assert_eq!(r.stats().failovers, 1);
}

#[tokio::test]
async fn servfail_upstream_triggers_failover() {
    let (bad, _) = upstream(Mode::ServFail).await;
    let (good, _) = upstream(Mode::Answer).await;
    let (srv, _) = start(&config(&[bad, good]), "").await;
    let a = ask_udp(srv.udp_addrs[0], &query("x.test.", RecordType::A)).await;
    assert_eq!(a.response_code(), ResponseCode::NoError);
}

#[tokio::test]
async fn all_upstreams_down_returns_servfail() {
    let (dead, _) = upstream(Mode::Silent).await;
    let (srv, r) = start(&config(&[dead]), "").await;
    let a = ask_udp(srv.udp_addrs[0], &query("x.test.", RecordType::A)).await;
    assert_eq!(a.response_code(), ResponseCode::ServFail);
    assert_eq!(r.stats().upstream_failures, 1);
}

#[tokio::test]
async fn negative_answers_cached_with_soa_minimum() {
    let (up, hits) = upstream(Mode::Nxdomain).await;
    let (srv, r) = start(&config(&[up]), "").await;
    for _ in 0..2 {
        let a = ask_udp(srv.udp_addrs[0], &query("missing.test.", RecordType::A)).await;
        assert_eq!(a.response_code(), ResponseCode::NXDomain);
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(r.stats().cache_hits, 1);
}

#[tokio::test]
async fn truncated_udp_upstream_retried_over_tcp() {
    let (up, hits) = upstream(Mode::TruncateUdp).await;
    let (srv, _) = start(&config(&[up]), "").await;
    let a = ask_udp(srv.udp_addrs[0], &query("big.test.", RecordType::A)).await;
    assert!(!a.truncated());
    assert_eq!(a_of(&a).len(), 1);
    assert_eq!(hits.load(Ordering::SeqCst), 2, "one UDP + one TCP exchange");
}

#[tokio::test]
async fn tcp_listener_answers() {
    let (up, _) = upstream(Mode::Answer).await;
    let (srv, _) = start(&config(&[up]), "").await;
    let a = ask_tcp(srv.tcp_addrs[0], &query("tcp.test.", RecordType::A)).await;
    assert_eq!(a.id(), 4242);
    assert_eq!(a_of(&a).len(), 1);
}

#[tokio::test]
async fn malformed_packet_gets_formerr() {
    let (up, _) = upstream(Mode::Answer).await;
    let (srv, r) = start(&config(&[up]), "").await;
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut junk = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    junk.extend_from_slice(&[0xff; 5]);
    s.send_to(&junk, srv.udp_addrs[0]).await.unwrap();
    let mut buf = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(2), s.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let m = Message::from_vec(&buf[..n]).unwrap();
    assert_eq!((m.id(), m.response_code()), (0x1234, ResponseCode::FormErr));
    assert_eq!(r.stats().malformed, 1);
}
