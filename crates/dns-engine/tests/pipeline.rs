//! End-to-end tests over real sockets on loopback, against local test upstreams.
use aerolith_core::config::{Config, UpstreamConfig, UpstreamProtocol};
use dns_engine::{DnsServer, Resolver};
use filter_engine::FilterBuilder;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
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
    let mut m = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
    m.metadata.recursion_available = true;
    for q in &req.queries {
        m.add_query(q.clone());
    }
    let q = &req.queries[0];
    match mode {
        Mode::ServFail => {
            m.metadata.response_code = ResponseCode::ServFail;
        }
        Mode::Nxdomain => {
            m.metadata.response_code = ResponseCode::NXDomain;
            let soa = SOA::new(
                Name::from_str("ns.test.").unwrap(),
                Name::from_str("h.test.").unwrap(),
                1,
                60,
                60,
                60,
                30,
            );
            m.add_authority(Record::from_rdata(Name::from_str("test.").unwrap(), 120, RData::SOA(soa)));
        }
        Mode::TruncateUdp if !tcp => {
            m.metadata.truncation = true;
        }
        _ => {
            m.add_answer(Record::from_rdata(q.name().clone(), 300, RData::A(A(Ipv4Addr::new(192, 0, 2, 7)))));
        }
    }
    m
}

/// Local test upstream on UDP and TCP (same port). Returns its address and a query counter.
async fn upstream(mode: Mode) -> (SocketAddr, Arc<AtomicUsize>) {
    // A free UDP port is not always free for TCP too (other tests run at the same time): retry.
    let (udp, tcp, addr) = loop {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        if let Ok(tcp) = TcpListener::bind(addr).await {
            break (udp, tcp, addr);
        }
    };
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
        .map(|(i, a)| UpstreamConfig::plain(format!("u{i}"), *a, UpstreamProtocol::Udp))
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
    let mut m = Message::new(4242, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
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
    m.answers
        .iter()
        .filter_map(|r| if let RData::A(a) = r.data { Some(a.0) } else { None })
        .collect()
}

#[tokio::test]
async fn forwards_and_caches() {
    let (up, hits) = upstream(Mode::Answer).await;
    let (srv, r) = start(&config(&[up]), "").await;
    let a = ask_udp(srv.udp_addrs[0], &query("example.test.", RecordType::A)).await;
    assert_eq!(a.metadata.id, 4242);
    assert_eq!(a_of(&a), vec![Ipv4Addr::new(192, 0, 2, 7)]);
    let b = ask_udp(srv.udp_addrs[0], &query("EXAMPLE.test.", RecordType::A)).await;
    assert_eq!(a_of(&b), vec![Ipv4Addr::new(192, 0, 2, 7)]);
    assert!(b.answers[0].ttl <= 300);
    assert_eq!(hits.load(Ordering::SeqCst), 1, "second query must be served from cache");
    let st = r.stats();
    assert_eq!((st.queries, st.cache_hits, st.forwarded), (2, 1, 1));
}

#[tokio::test]
async fn blocks_with_null_ip_and_never_contacts_upstream() {
    let (up, hits) = upstream(Mode::Answer).await;
    let (srv, r) = start(&config(&[up]), "0.0.0.0 ads.test\n").await;
    let a = ask_udp(srv.udp_addrs[0], &query("x.ads.test.", RecordType::A)).await;
    assert_eq!(a.metadata.response_code, ResponseCode::NoError);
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
    assert_eq!(a.metadata.response_code, ResponseCode::NXDomain);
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
    assert_eq!(a.metadata.response_code, ResponseCode::NoError);
}

#[tokio::test]
async fn all_upstreams_down_returns_servfail() {
    let (dead, _) = upstream(Mode::Silent).await;
    let (srv, r) = start(&config(&[dead]), "").await;
    let a = ask_udp(srv.udp_addrs[0], &query("x.test.", RecordType::A)).await;
    assert_eq!(a.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(r.stats().upstream_failures, 1);
}

#[tokio::test]
async fn negative_answers_cached_with_soa_minimum() {
    let (up, hits) = upstream(Mode::Nxdomain).await;
    let (srv, r) = start(&config(&[up]), "").await;
    for _ in 0..2 {
        let a = ask_udp(srv.udp_addrs[0], &query("missing.test.", RecordType::A)).await;
        assert_eq!(a.metadata.response_code, ResponseCode::NXDomain);
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(r.stats().cache_hits, 1);
}

#[tokio::test]
async fn truncated_udp_upstream_retried_over_tcp() {
    let (up, hits) = upstream(Mode::TruncateUdp).await;
    let (srv, _) = start(&config(&[up]), "").await;
    let a = ask_udp(srv.udp_addrs[0], &query("big.test.", RecordType::A)).await;
    assert!(!a.metadata.truncation);
    assert_eq!(a_of(&a).len(), 1);
    assert_eq!(hits.load(Ordering::SeqCst), 2, "one UDP + one TCP exchange");
}

#[tokio::test]
async fn tcp_listener_answers() {
    let (up, _) = upstream(Mode::Answer).await;
    let (srv, _) = start(&config(&[up]), "").await;
    let a = ask_tcp(srv.tcp_addrs[0], &query("tcp.test.", RecordType::A)).await;
    assert_eq!(a.metadata.id, 4242);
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
    assert_eq!((m.metadata.id, m.metadata.response_code), (0x1234, ResponseCode::FormErr));
    assert_eq!(r.stats().malformed, 1);
}

#[tokio::test]
async fn blocks_a_category_only_for_the_device_with_a_policy() {
    use dns_engine::clients::Category;
    use dns_engine::resolver::ClientPolicy;
    let (up, hits) = upstream(Mode::Answer).await;
    let (srv, r) = start(&config(&[up]), "").await;
    // The test client is 127.0.0.1: give it a policy that blocks gaming (steampowered.com is a known gaming service).
    let mut m = std::collections::HashMap::new();
    m.insert(
        std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
        ClientPolicy {
            blocked: vec![Category::Gaming],
            until_unix: 0,
            also: vec![],
        },
    );
    r.set_policies(m);
    let blocked = ask_udp(srv.udp_addrs[0], &query("store.steampowered.com.", RecordType::A)).await;
    assert_eq!(a_of(&blocked), vec![Ipv4Addr::UNSPECIFIED]);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    // A name that is not a gaming service still resolves.
    let ok = ask_udp(srv.udp_addrs[0], &query("example.test.", RecordType::A)).await;
    assert_ne!(a_of(&ok), vec![Ipv4Addr::UNSPECIFIED]);
    // The policy ends at its deadline.
    let mut m = std::collections::HashMap::new();
    m.insert(
        std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
        ClientPolicy {
            blocked: vec![Category::Gaming],
            until_unix: 1,
            also: vec![],
        },
    );
    r.set_policies(m);
    let after = ask_udp(srv.udp_addrs[0], &query("store.steampowered.com.", RecordType::A)).await;
    assert_ne!(a_of(&after), vec![Ipv4Addr::UNSPECIFIED]);
    // Categories added by an automatic profile have no deadline of their own.
    let mut m = std::collections::HashMap::new();
    m.insert(
        std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
        ClientPolicy {
            blocked: vec![],
            until_unix: 0,
            also: vec![Category::Gaming],
        },
    );
    r.set_policies(m);
    let auto = ask_udp(srv.udp_addrs[0], &query("store.steampowered.com.", RecordType::A)).await;
    assert_eq!(a_of(&auto), vec![Ipv4Addr::UNSPECIFIED]);
}

#[tokio::test]
async fn local_names_forwarding_and_safe_search() {
    use dns_engine::local::{Forward, LocalDns, Rewrite, Target};
    let (up, hits) = upstream(Mode::Answer).await; // answers 192.0.2.7 for anything
    let (lan, lan_hits) = upstream(Mode::Answer).await; // stands in for the router
    let (srv, r) = start(&config(&[up]), "nas.home\n").await; // the blocklist even lists nas.home
    let mut l = LocalDns {
        rewrites: vec![
            Rewrite {
                name: "nas.home".into(),
                target: Target::Ip("192.168.1.50".parse().unwrap()),
            },
            Rewrite {
                name: "*.apps.home".into(),
                target: Target::Ip("192.168.1.60".parse().unwrap()),
            },
            Rewrite {
                name: "alias.home".into(),
                target: Target::Cname("real.example.test".into()),
            },
        ],
        forwards: vec![Forward {
            domain: "lan".into(),
            server: lan,
        }],
    };
    l = l.with_safe_search();
    r.set_local(l);
    let s = srv.udp_addrs[0];
    // an exact rewrite wins over the blocklist and never reaches an upstream
    assert_eq!(
        a_of(&ask_udp(s, &query("nas.home.", RecordType::A)).await),
        vec![Ipv4Addr::new(192, 168, 1, 50)]
    );
    assert_eq!(
        a_of(&ask_udp(s, &query("x.apps.home.", RecordType::A)).await),
        vec![Ipv4Addr::new(192, 168, 1, 60)]
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    // an IPv4 rewrite has no AAAA record: the name exists but the answer is empty
    let v6 = ask_udp(s, &query("nas.home.", RecordType::AAAA)).await;
    assert!(v6.answers.is_empty() && v6.metadata.response_code == hickory_proto::op::ResponseCode::NoError);
    // an alias returns the CNAME and the target's address
    let al = ask_udp(s, &query("alias.home.", RecordType::A)).await;
    assert!(matches!(al.answers[0].data, hickory_proto::rr::RData::CNAME(_)));
    assert_eq!(a_of(&al), vec![Ipv4Addr::new(192, 0, 2, 7)]);
    // a forwarded domain goes to its own server, not the upstream
    let before = hits.load(Ordering::SeqCst);
    assert_eq!(
        a_of(&ask_udp(s, &query("printer.lan.", RecordType::A)).await),
        vec![Ipv4Addr::new(192, 0, 2, 7)]
    );
    assert_eq!(lan_hits.load(Ordering::SeqCst), 1);
    assert_eq!(hits.load(Ordering::SeqCst), before);
    // safe search: www.google.com is an alias of forcesafesearch.google.com
    let g = ask_udp(s, &query("www.google.com.", RecordType::A)).await;
    match &g.answers[0].data {
        hickory_proto::rr::RData::CNAME(c) => assert_eq!(c.0.to_ascii(), "forcesafesearch.google.com."),
        d => panic!("{d:?}"),
    }
}

/// Garbage and mutated packets must never panic or hang the resolver, and the server must keep answering afterwards.
#[tokio::test]
async fn survives_random_and_mutated_packets() {
    let (up, _) = upstream(Mode::Answer).await;
    let (server, resolver) = start(&config(&[up]), "").await;
    let client = std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    // simple deterministic generator, no extra dependency
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let good = query("www.example.com.", RecordType::A).to_vec().unwrap();
    for i in 0..4000 {
        let mut pkt: Vec<u8> = if i % 2 == 0 {
            (0..(next() % 600) as usize).map(|_| next() as u8).collect()
        } else {
            good.clone()
        };
        if i % 2 == 1 {
            for _ in 0..=(next() % 6) {
                let at = (next() as usize) % pkt.len();
                pkt[at] = next() as u8;
            }
            if next() % 4 == 0 {
                pkt.truncate((next() as usize) % pkt.len());
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(3), resolver.handle_bytes_from(&pkt, client))
            .await
            .expect("no packet may hang the resolver");
    }
    let ok = ask_udp(server.udp_addrs[0], &query("still.example.com.", RecordType::A)).await;
    assert_eq!(
        ok.metadata.response_code,
        ResponseCode::NoError,
        "the server still answers after garbage"
    );
}

#[tokio::test]
async fn pause_and_per_device_filter() {
    let (up, _hits) = upstream(Mode::Answer).await;
    let (_srv, r) = start(&config(&[up]), "ads.example\n").await;
    let dev: std::net::IpAddr = "192.168.7.7".parse().unwrap();
    let other: std::net::IpAddr = "192.168.7.8".parse().unwrap();
    let ask = |ip: std::net::IpAddr, name: &str| {
        let wire = query(name, RecordType::A).to_vec().unwrap();
        let r = &r;
        async move { r.handle_bytes_from(&wire, ip).await.map(|(m, _)| a_of(&m)) }
    };
    // Blocked by the list for everyone…
    assert_eq!(ask(dev, "ads.example.").await.unwrap(), vec![Ipv4Addr::UNSPECIFIED]);
    // …except a device that skips the blocklists.
    r.set_filter_off([dev].into());
    assert_ne!(ask(dev, "ads.example.").await.unwrap(), vec![Ipv4Addr::UNSPECIFIED]);
    assert_eq!(ask(other, "ads.example.").await.unwrap(), vec![Ipv4Addr::UNSPECIFIED]);
    // A paused device cannot look anything up; another one can.
    let far = aerolith_core::journal::now_unix() + 600;
    r.set_paused([(dev, far)].into(), 0);
    assert_eq!(ask(dev, "example.test.").await.unwrap(), vec![Ipv4Addr::UNSPECIFIED]);
    assert_ne!(ask(other, "example.test.").await.unwrap(), vec![Ipv4Addr::UNSPECIFIED]);
    // Pausing everyone; the server itself (loopback) keeps working.
    r.set_paused(Default::default(), far);
    assert_eq!(ask(other, "example.test.").await.unwrap(), vec![Ipv4Addr::UNSPECIFIED]);
    assert_ne!(
        ask(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), "example.test.").await.unwrap(),
        vec![Ipv4Addr::UNSPECIFIED]
    );
    // A pause that already ended does nothing.
    r.set_paused([(dev, 1)].into(), 1);
    assert_ne!(ask(dev, "example.test.").await.unwrap(), vec![Ipv4Addr::UNSPECIFIED]);
}

#[tokio::test]
async fn browser_secure_dns_check_is_answered_with_nxdomain() {
    let (up, hits) = upstream(Mode::Answer).await;
    let (srv, r) = start(&config(&[up]), "").await;
    let m = ask_udp(srv.udp_addrs[0], &query("use-application-dns.net.", RecordType::A)).await;
    assert_eq!(m.metadata.response_code, hickory_proto::op::ResponseCode::NXDomain);
    assert_eq!(hits.load(Ordering::SeqCst), 0, "never forwarded");
    r.set_secure_dns_check(false);
    let m = ask_udp(srv.udp_addrs[0], &query("use-application-dns.net.", RecordType::A)).await;
    assert_ne!(m.metadata.response_code, hickory_proto::op::ResponseCode::NXDomain);
}

/// A flood of queries to an upstream that never answers must not grow tasks without limit: the
/// excess datagrams are dropped and counted, and the server keeps working once the load passes.
#[tokio::test]
async fn udp_flood_is_bounded_and_the_server_recovers() {
    let (dead, _) = upstream(Mode::Silent).await;
    let (srv, r) = start(&config(&[dead]), "0.0.0.0 ads.test\n").await;
    r.set_udp_inflight_limit(64);
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for i in 0..6000u32 {
        let q = query(&format!("flood{i}.test."), RecordType::A);
        let _ = sock.send_to(&q.to_vec().unwrap(), srv.udp_addrs[0]).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let s = r.stats();
    assert!(s.overload_dropped > 0, "nothing was dropped: {s:?}");
    assert!(s.overload_dropped < 6000, "everything was dropped: {s:?}");
    // blocked names are answered locally, so once the in-flight queries have timed out it answers again
    let mut ok = false;
    for _ in 0..40 {
        let ask = tokio::time::timeout(
            Duration::from_secs(1),
            ask_udp(srv.udp_addrs[0], &query("ads.test.", RecordType::A)),
        )
        .await;
        if ask.is_ok_and(|a| a.metadata.response_code == ResponseCode::NoError) {
            ok = true;
            break;
        }
    }
    assert!(ok, "the server did not recover after the flood");
}
