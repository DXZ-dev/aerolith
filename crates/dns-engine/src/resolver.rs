//! Resolution pipeline: validate → filter → cache → upstream → cache store.
use crate::message::{age_ttls, blocked_response, cacheable_ttl, error_for_id, response_for};
use crate::upstream::UpstreamPool;
use aerolith_core::config::{BlockMode, Config};
use cache_engine::{CacheKey, CacheStats, DnsCache};
use filter_engine::{Decision, Filter};
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use parking_lot::RwLock;
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct QueryKey {
    name: String,
    rtype: u16,
    class: u16,
    dnssec_ok: bool,
    checking_disabled: bool,
}
impl CacheKey for QueryKey {
    fn record_type(&self) -> u16 {
        self.rtype
    }
}

#[derive(Clone)]
struct Cached {
    msg: Message,
    ttl: u32,
}

#[derive(Debug, Default, Serialize, Clone, PartialEq)]
pub struct ResolverStats {
    pub queries: u64,
    pub blocked: u64,
    pub cache_hits: u64,
    pub forwarded: u64,
    pub upstream_failures: u64,
    pub failovers: u64,
    pub malformed: u64,
    /// Queries dropped because a device sent too many per second.
    pub rate_limited: u64,
    /// Datagrams dropped because too many queries were already being answered (overload protection).
    pub overload_dropped: u64,
}

#[derive(Default)]
struct Counters {
    queries: AtomicU64,
    blocked: AtomicU64,
    cache_hits: AtomicU64,
    forwarded: AtomicU64,
    upstream_failures: AtomicU64,
    malformed: AtomicU64,
    rate_limited: AtomicU64,
    overload_dropped: AtomicU64,
    udp_inflight: std::sync::atomic::AtomicUsize,
}

/// One reserved UDP query slot; released when dropped.
pub struct UdpSlot(Arc<Resolver>);

impl Drop for UdpSlot {
    fn drop(&mut self) {
        self.0.counters.udp_inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct Resolver {
    filter: RwLock<Arc<Filter>>,
    filter_enabled: bool,
    cache: Option<Arc<DnsCache<QueryKey, Cached>>>,
    prefetch: bool,
    upstreams: RwLock<Arc<UpstreamPool>>,
    clients: crate::clients::Clients,
    qlog: crate::querylog::QueryLog,
    local: RwLock<Arc<crate::local::LocalDns>>,
    /// Per-device blocking of service categories, by client address (refreshed by the server).
    policies: RwLock<std::collections::HashMap<std::net::IpAddr, ClientPolicy>>,
    /// Devices whose internet is paused until a Unix time, and the same for everyone (0 = not paused).
    paused: RwLock<std::collections::HashMap<std::net::IpAddr, i64>>,
    pause_all_until: std::sync::atomic::AtomicI64,
    /// Answer the browser secure-DNS check name with NXDOMAIN (see [`CANARY`]).
    canary: std::sync::atomic::AtomicBool,
    /// Devices that skip the blocklists (their own limits still apply).
    filter_off: RwLock<std::collections::HashSet<std::net::IpAddr>>,
    /// true = answer blocked names with NXDOMAIN, false = with 0.0.0.0 / ::
    nx_block: std::sync::atomic::AtomicBool,
    block_ttl: u32,
    counters: Counters,
    /// Queries per second one device may send (0 = no limit); loopback is exempt.
    rate_limit: std::sync::atomic::AtomicU32,
    udp_limit: std::sync::atomic::AtomicUsize,
    buckets: parking_lot::Mutex<std::collections::HashMap<std::net::IpAddr, (f64, Instant)>>,
}

/// Service categories one client may not reach, optionally until a time (unix seconds, 0 = no end).
#[derive(Debug, Clone, PartialEq)]
pub struct ClientPolicy {
    pub blocked: Vec<crate::clients::Category>,
    pub until_unix: i64,
    /// Categories blocked on top of `blocked`, with no deadline of their own (the server removes
    /// them itself, for example when an automatic profile ends).
    pub also: Vec<crate::clients::Category>,
}

/// The name browsers look up to learn whether the network wants them to leave secure DNS off.
pub const CANARY: &str = "use-application-dns.net";

/// Outcome of handling one request, for logging/statistics by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Blocked,
    Cached,
    Forwarded,
    Failed,
    Rejected,
}

impl Resolver {
    pub fn new(cfg: &Config, filter: Filter) -> Self {
        Self {
            filter: RwLock::new(Arc::new(filter)),
            filter_enabled: cfg.filter.enabled,
            cache: cfg.cache.enabled.then(|| Arc::new(DnsCache::from_config(&cfg.cache))),
            prefetch: cfg.cache.prefetch,
            upstreams: RwLock::new(Arc::new(UpstreamPool::new(&cfg.dns))),
            clients: Default::default(),
            qlog: Default::default(),
            local: Default::default(),
            policies: Default::default(),
            paused: Default::default(),
            pause_all_until: std::sync::atomic::AtomicI64::new(0),
            canary: std::sync::atomic::AtomicBool::new(true),
            filter_off: Default::default(),
            nx_block: std::sync::atomic::AtomicBool::new(cfg.dns.block_mode == BlockMode::Nxdomain),
            rate_limit: std::sync::atomic::AtomicU32::new(1000),
            udp_limit: std::sync::atomic::AtomicUsize::new(4096),
            buckets: Default::default(),
            block_ttl: cfg.dns.block_ttl,
            counters: Counters::default(),
        }
    }

    /// Atomically replace the active filter (e.g. after a validated list update).
    pub fn swap_filter(&self, f: Filter) {
        *self.filter.write() = Arc::new(f);
    }

    /// Replace the upstream resolvers (their health and counters start fresh).
    /// Background task: keeps encrypted resolver connections warm so lookups skip the TLS handshake.
    pub fn spawn_keep_warm(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let me = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(4));
            loop {
                tick.tick().await;
                let pool = me.upstreams.read().clone();
                pool.keep_warm().await;
            }
        })
    }

    pub fn swap_upstreams(&self, p: UpstreamPool) {
        *self.upstreams.write() = Arc::new(p);
    }

    /// Replaces your own names, forwarded domains and safe search.
    pub fn set_local(&self, l: crate::local::LocalDns) {
        *self.local.write() = Arc::new(l);
    }

    pub fn set_block_mode(&self, nxdomain: bool) {
        self.nx_block.store(nxdomain, Ordering::Relaxed);
    }

    /// Reserves a slot for one UDP query; `None` when `udp_inflight_limit` queries are already running.
    pub fn try_enter_udp(self: &Arc<Self>) -> Option<UdpSlot> {
        let limit = self.udp_limit.load(Ordering::Relaxed);
        if self.counters.udp_inflight.fetch_add(1, Ordering::AcqRel) >= limit {
            self.counters.udp_inflight.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(UdpSlot(self.clone()))
    }

    /// Sets how many UDP queries may be answered at once (default 4096).
    pub fn set_udp_inflight_limit(&self, n: usize) {
        self.udp_limit.store(n.max(1), Ordering::Relaxed);
    }

    /// Counts a datagram dropped because the server was already answering the maximum at once.
    pub fn note_overload_drop(&self) {
        self.counters.overload_dropped.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_rate_limit(&self, per_sec: u32) {
        self.rate_limit.store(per_sec, Ordering::Relaxed);
        self.buckets.lock().clear();
    }

    /// Token bucket per device: `rate` tokens a second, a burst of twice that.
    fn over_limit(&self, client: std::net::IpAddr) -> bool {
        let rate = self.rate_limit.load(Ordering::Relaxed);
        if rate == 0 || client.is_loopback() {
            return false;
        }
        let (rate, cap, now) = (f64::from(rate), f64::from(rate) * 2.0, Instant::now());
        let mut b = self.buckets.lock();
        if b.len() > 4096 {
            b.retain(|_, (_, t)| now.duration_since(*t).as_secs() < 60);
        }
        let e = b.entry(client).or_insert((cap, now));
        e.0 = (e.0 + now.duration_since(e.1).as_secs_f64() * rate).min(cap);
        e.1 = now;
        if e.0 >= 1.0 {
            e.0 -= 1.0;
            false
        } else {
            true
        }
    }

    pub fn query_log(&self) -> &crate::querylog::QueryLog {
        &self.qlog
    }

    pub fn clients(&self) -> &crate::clients::Clients {
        &self.clients
    }

    /// Like [`Self::handle_bytes`], also counting the query for `client` (see [`crate::clients`]).
    /// Replaces the per-device policies (the server rebuilds the map as devices change address).
    pub fn set_policies(&self, p: std::collections::HashMap<std::net::IpAddr, ClientPolicy>) {
        *self.policies.write() = p;
    }

    /// Pauses (per address, and for everyone when `all_until` is in the future). Loopback is never paused.
    pub fn set_paused(&self, per_ip: std::collections::HashMap<std::net::IpAddr, i64>, all_until: i64) {
        *self.paused.write() = per_ip;
        self.pause_all_until.store(all_until, Ordering::Relaxed);
    }

    pub fn set_secure_dns_check(&self, on: bool) {
        self.canary.store(on, Ordering::Relaxed);
    }

    /// Devices that do not go through the blocklists.
    pub fn set_filter_off(&self, ips: std::collections::HashSet<std::net::IpAddr>) {
        *self.filter_off.write() = ips;
    }

    fn is_paused(&self, client: std::net::IpAddr, now: i64) -> bool {
        if client.is_loopback() {
            return false;
        }
        self.pause_all_until.load(Ordering::Relaxed) > now || self.paused.read().get(&client).is_some_and(|u| *u > now)
    }

    /// Whether `client` is not allowed to look up `name` because of its policy.
    fn policy_blocks(&self, client: std::net::IpAddr, name: &str) -> bool {
        let pol = self.policies.read();
        let Some(p) = pol.get(&client) else {
            return false;
        };
        let Some((_, cat)) = crate::clients::detect(name) else {
            return false;
        };
        if p.also.contains(&cat) {
            return true;
        }
        if p.until_unix != 0 && p.until_unix <= aerolith_core::journal::now_unix() {
            return false;
        }
        p.blocked.contains(&cat)
    }

    pub async fn handle_bytes_from(&self, wire: &[u8], client: std::net::IpAddr) -> Option<(Message, Outcome)> {
        let started = Instant::now();
        if self.over_limit(client) {
            self.counters.rate_limited.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let paused = self.is_paused(client, aerolith_core::journal::now_unix());
        let policy_hit = if paused || self.policies.read().contains_key(&client) {
            Message::from_vec(wire).ok().and_then(|req| {
                if paused {
                    return Some(req);
                }
                let name = req.queries.first()?.name().to_ascii().trim_end_matches('.').to_ascii_lowercase();
                self.policy_blocks(client, &name).then_some(req)
            })
        } else {
            None
        };
        let r = match policy_hit {
            Some(req) => {
                self.counters.queries.fetch_add(1, Ordering::Relaxed);
                self.counters.blocked.fetch_add(1, Ordering::Relaxed);
                Some((
                    blocked_response(&req, self.nx_block.load(Ordering::Relaxed), self.block_ttl),
                    Outcome::Blocked,
                ))
            }
            None => {
                let skip = self.filter_off.read().contains(&client);
                self.handle_bytes_opts(wire, skip).await
            }
        };
        if let Some((resp, outcome)) = &r {
            if !matches!(outcome, Outcome::Rejected) {
                if let Some(q) = resp.queries.first() {
                    let name = q.name().to_ascii().trim_end_matches('.').to_ascii_lowercase();
                    let now = aerolith_core::journal::now_unix();
                    self.clients.record(
                        client,
                        &name,
                        *outcome == Outcome::Blocked,
                        resp.metadata.response_code == ResponseCode::NXDomain && *outcome != Outcome::Blocked,
                        now,
                    );
                    if self.qlog.enabled() {
                        let rule = (*outcome == Outcome::Blocked).then(|| self.block_reason(&name));
                        self.qlog.push(aerolith_core::querylog::QueryRow {
                            id: 0,
                            ts: now,
                            client: client.to_string(),
                            name,
                            qtype: q.query_type().to_string(),
                            outcome: match outcome {
                                Outcome::Blocked => "blocked",
                                Outcome::Cached => "cached",
                                Outcome::Forwarded => "forwarded",
                                Outcome::Failed => "failed",
                                Outcome::Rejected => "failed",
                            }
                            .into(),
                            ms: started.elapsed().as_millis().min(u32::MAX as u128) as u32,
                            rule,
                            answer: resp.answers.iter().find_map(|a| match &a.data {
                                hickory_proto::rr::RData::A(v) => Some(v.0.to_string()),
                                hickory_proto::rr::RData::AAAA(v) => Some(v.0.to_string()),
                                hickory_proto::rr::RData::CNAME(v) => Some(v.0.to_ascii().trim_end_matches('.').to_string()),
                                _ => None,
                            }),
                        });
                    }
                }
            }
        }
        r
    }

    /// Words for why `name` was blocked: the rule and where it came from.
    fn block_reason(&self, name: &str) -> String {
        match self.filter.read().decide(name) {
            Decision::Block { because } => match because.origin {
                filter_engine::RuleOrigin::List { list, .. } => format!("{}: {}", list, because.rule),
                _ => format!("your rule: {}", because.rule),
            },
            _ if name == CANARY => "secure-DNS check answered “does not exist”".to_string(),
            _ => "device limit".to_string(),
        }
    }

    pub fn filter(&self) -> Arc<Filter> {
        self.filter.read().clone()
    }

    /// Handle a raw request. Returns `None` when the packet must be dropped silently.
    pub async fn handle_bytes(&self, wire: &[u8]) -> Option<(Message, Outcome)> {
        self.handle_bytes_opts(wire, false).await
    }

    async fn handle_bytes_opts(&self, wire: &[u8], skip_filter: bool) -> Option<(Message, Outcome)> {
        match Message::from_vec(wire) {
            Ok(req) => Some(self.handle_d(&req, 0, skip_filter).await),
            Err(_) => {
                self.counters.malformed.fetch_add(1, Ordering::Relaxed);
                // Reply FORMERR only when a header is present (otherwise we cannot address the reply).
                (wire.len() >= 12).then(|| {
                    (
                        error_for_id(u16::from_be_bytes([wire[0], wire[1]]), ResponseCode::FormErr),
                        Outcome::Rejected,
                    )
                })
            }
        }
    }

    pub async fn handle(&self, req: &Message) -> (Message, Outcome) {
        self.handle_d(req, 0, false).await
    }

    /// `depth` counts aliases followed inside this request (a rewrite to a name that is rewritten...).
    async fn handle_d(&self, req: &Message, depth: u8, skip_filter: bool) -> (Message, Outcome) {
        if depth == 0 {
            self.counters.queries.fetch_add(1, Ordering::Relaxed);
        }
        if req.metadata.message_type != MessageType::Query {
            return (response_for(req, ResponseCode::FormErr), Outcome::Rejected);
        }
        if req.metadata.op_code != OpCode::Query {
            return (response_for(req, ResponseCode::NotImp), Outcome::Rejected);
        }
        let [q] = req.queries.as_slice() else {
            return (response_for(req, ResponseCode::FormErr), Outcome::Rejected);
        };
        let name = q.name().to_ascii().trim_end_matches('.').to_ascii_lowercase();

        // Firefox asks this name before turning on its own secure DNS; "does not exist" tells it not to.
        if name == CANARY && self.canary.load(Ordering::Relaxed) {
            return (response_for(req, ResponseCode::NXDomain), Outcome::Blocked);
        }

        let local = self.local.read().clone();
        if !local.is_empty() {
            if let Some(found) = local.lookup(&name) {
                match found {
                    crate::local::Local::Rewrite(t) => return self.answer_local(req, q, t, depth, skip_filter).await,
                    crate::local::Local::Forward(server) => {
                        let mut up = req.clone();
                        up.metadata.id = rand::random();
                        let u = crate::upstream::Upstream::new(aerolith_core::config::UpstreamConfig::plain(
                            "local forward",
                            server,
                            aerolith_core::config::UpstreamProtocol::Udp,
                        ));
                        return match u.exchange(&up, std::time::Duration::from_millis(1500)).await {
                            Ok(mut r) => {
                                r.metadata.id = req.metadata.id;
                                (r, Outcome::Forwarded)
                            }
                            Err(_) => (response_for(req, ResponseCode::ServFail), Outcome::Failed),
                        };
                    }
                }
            }
        }

        if self.filter_enabled && !skip_filter {
            if let Decision::Block { because } = self.filter.read().decide(&name) {
                self.counters.blocked.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(%name, rule = %because.rule, "blocked");
                return (
                    blocked_response(req, self.nx_block.load(Ordering::Relaxed), self.block_ttl),
                    Outcome::Blocked,
                );
            }
        }

        let key = QueryKey {
            name,
            rtype: u16::from(q.query_type()),
            class: u16::from(q.query_class()),
            dnssec_ok: req.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok),
            checking_disabled: req.metadata.checking_disabled,
        };
        let now = Instant::now();
        if let Some(cache) = &self.cache {
            if let Some((c, remaining, refresh)) = cache.get_prefetch(&key, now) {
                self.counters.cache_hits.fetch_add(1, Ordering::Relaxed);
                if refresh && self.prefetch {
                    // Popular name close to expiry: refresh it in the background.
                    let mut up = req.clone();
                    up.metadata.id = rand::random();
                    up.metadata.recursion_desired = true;
                    let (cache, pool, key) = (cache.clone(), self.upstreams.read().clone(), key.clone());
                    tokio::spawn(async move {
                        match pool.resolve(&up).await {
                            Ok((resp, _)) => match cacheable_ttl(&resp) {
                                Some(ttl) => {
                                    let size = resp.to_vec().map(|v| v.len()).unwrap_or(512) + key.name.len() + 64;
                                    cache.insert(key, Cached { msg: resp, ttl }, ttl, size, Instant::now());
                                    cache.note_prefetch();
                                }
                                None => cache.refresh_failed(&key),
                            },
                            Err(_) => cache.refresh_failed(&key),
                        }
                    });
                }
                let mut m = c.msg;
                age_ttls(&mut m, c.ttl.saturating_sub(remaining));
                m.metadata.id = req.metadata.id;
                return (m, Outcome::Cached);
            }
        }

        // Forward with a fresh random id; never reuse the client's id upstream.
        let mut up = req.clone();
        up.metadata.id = rand::random();
        up.metadata.recursion_desired = true;
        let pool = self.upstreams.read().clone();
        match pool.resolve(&up).await {
            Ok((mut resp, _)) => {
                self.counters.forwarded.fetch_add(1, Ordering::Relaxed);
                if let (Some(cache), Some(ttl)) = (&self.cache, cacheable_ttl(&resp)) {
                    let size = resp.to_vec().map(|v| v.len()).unwrap_or(512) + key.name.len() + 64;
                    cache.insert(key, Cached { msg: resp.clone(), ttl }, ttl, size, now);
                }
                resp.metadata.id = req.metadata.id;
                (resp, Outcome::Forwarded)
            }
            Err(e) => {
                // RFC 8767: better a recently expired answer (short TTL) than no answer.
                if let Some(c) = self.cache.as_ref().and_then(|c| c.get_stale(&key, now)) {
                    self.counters.cache_hits.fetch_add(1, Ordering::Relaxed);
                    let mut m = c.msg;
                    for r in &mut m.answers {
                        r.ttl = 30;
                    }
                    for r in &mut m.authorities {
                        r.ttl = 30;
                    }
                    m.metadata.id = req.metadata.id;
                    tracing::warn!(error = %e, name = %key.name, "all upstreams failed; served a stale answer");
                    return (m, Outcome::Cached);
                }
                self.counters.upstream_failures.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(error = %e, "all upstreams failed");
                (response_for(req, ResponseCode::ServFail), Outcome::Failed)
            }
        }
    }

    /// Answer from a rewrite: an address, or an alias whose target is resolved normally.
    async fn answer_local(
        &self,
        req: &Message,
        q: &hickory_proto::op::Query,
        t: &crate::local::Target,
        depth: u8,
        skip_filter: bool,
    ) -> (Message, Outcome) {
        use hickory_proto::rr::rdata::{A, AAAA, CNAME};
        use hickory_proto::rr::{Name, RData, Record, RecordType};
        const TTL: u32 = 60;
        let mut m = response_for(req, ResponseCode::NoError);
        let qt = q.query_type();
        match t {
            crate::local::Target::Ip(ip) => {
                match (ip, qt) {
                    (std::net::IpAddr::V4(v), RecordType::A) => {
                        m.add_answer(Record::from_rdata(q.name().clone(), TTL, RData::A(A(*v))));
                    }
                    (std::net::IpAddr::V6(v), RecordType::AAAA) => {
                        m.add_answer(Record::from_rdata(q.name().clone(), TTL, RData::AAAA(AAAA(*v))));
                    }
                    _ => {} // other type or other address family: the name exists, there is just no such record
                }
                (m, Outcome::Cached)
            }
            crate::local::Target::Cname(target) => {
                let Ok(tname) = Name::from_ascii(format!("{target}.")) else {
                    return (response_for(req, ResponseCode::ServFail), Outcome::Failed);
                };
                m.add_answer(Record::from_rdata(q.name().clone(), TTL, RData::CNAME(CNAME(tname.clone()))));
                if matches!(qt, RecordType::A | RecordType::AAAA) {
                    if depth >= 3 {
                        return (response_for(req, ResponseCode::ServFail), Outcome::Failed);
                    }
                    let mut r2 = Message::new(rand::random(), MessageType::Query, OpCode::Query);
                    r2.metadata.recursion_desired = true;
                    r2.add_query(hickory_proto::op::Query::query(tname, qt));
                    let (resp, _) = Box::pin(self.handle_d(&r2, depth + 1, skip_filter)).await;
                    if resp.metadata.response_code != ResponseCode::NoError {
                        return (response_for(req, resp.metadata.response_code), Outcome::Failed);
                    }
                    for a in resp.answers {
                        m.add_answer(a.clone());
                    }
                }
                (m, Outcome::Cached)
            }
        }
    }

    pub fn stats(&self) -> ResolverStats {
        let c = &self.counters;
        ResolverStats {
            queries: c.queries.load(Ordering::Relaxed),
            blocked: c.blocked.load(Ordering::Relaxed),
            cache_hits: c.cache_hits.load(Ordering::Relaxed),
            forwarded: c.forwarded.load(Ordering::Relaxed),
            upstream_failures: c.upstream_failures.load(Ordering::Relaxed),
            failovers: self.upstreams.read().failovers(),
            malformed: c.malformed.load(Ordering::Relaxed),
            rate_limited: c.rate_limited.load(Ordering::Relaxed),
            overload_dropped: c.overload_dropped.load(Ordering::Relaxed),
        }
    }

    pub fn cache_stats(&self) -> Option<CacheStats> {
        self.cache.as_ref().map(|c| c.stats())
    }

    pub fn clear_cache(&self) {
        if let Some(c) = &self.cache {
            c.clear();
        }
    }

    pub fn upstreams(&self) -> Arc<UpstreamPool> {
        self.upstreams.read().clone()
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;

    #[test]
    fn a_device_over_its_rate_is_limited_but_loopback_and_others_are_not() {
        let r = Resolver::new(&Config::default(), Filter::default());
        r.set_rate_limit(5); // burst of 10
        let busy: std::net::IpAddr = "10.9.9.9".parse().unwrap();
        let quiet: std::net::IpAddr = "10.9.9.10".parse().unwrap();
        let passed = (0..30).filter(|_| !r.over_limit(busy)).count();
        assert!((10..=12).contains(&passed), "burst of about 10 then limited, got {passed}");
        assert!(!r.over_limit(quiet), "another device is unaffected");
        assert!((0..100).all(|_| !r.over_limit("127.0.0.1".parse().unwrap())));
        r.set_rate_limit(0);
        assert!((0..100).all(|_| !r.over_limit(busy)), "0 means no limit");
    }
}
