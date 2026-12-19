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
}

#[derive(Default)]
struct Counters {
    queries: AtomicU64,
    blocked: AtomicU64,
    cache_hits: AtomicU64,
    forwarded: AtomicU64,
    upstream_failures: AtomicU64,
    malformed: AtomicU64,
}

pub struct Resolver {
    filter: RwLock<Arc<Filter>>,
    filter_enabled: bool,
    cache: Option<DnsCache<QueryKey, Cached>>,
    upstreams: UpstreamPool,
    block_mode: BlockMode,
    block_ttl: u32,
    counters: Counters,
}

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
            cache: cfg.cache.enabled.then(|| DnsCache::from_config(&cfg.cache)),
            upstreams: UpstreamPool::new(&cfg.dns),
            block_mode: cfg.dns.block_mode,
            block_ttl: cfg.dns.block_ttl,
            counters: Counters::default(),
        }
    }

    /// Atomically replace the active filter (e.g. after a validated list update).
    pub fn swap_filter(&self, f: Filter) {
        *self.filter.write() = Arc::new(f);
    }

    pub fn filter(&self) -> Arc<Filter> {
        self.filter.read().clone()
    }

    /// Handle a raw request. Returns `None` when the packet must be dropped silently.
    pub async fn handle_bytes(&self, wire: &[u8]) -> Option<(Message, Outcome)> {
        match Message::from_vec(wire) {
            Ok(req) => Some(self.handle(&req).await),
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
        self.counters.queries.fetch_add(1, Ordering::Relaxed);
        if req.message_type() != MessageType::Query {
            return (response_for(req, ResponseCode::FormErr), Outcome::Rejected);
        }
        if req.op_code() != OpCode::Query {
            return (response_for(req, ResponseCode::NotImp), Outcome::Rejected);
        }
        let [q] = req.queries() else {
            return (response_for(req, ResponseCode::FormErr), Outcome::Rejected);
        };
        let name = q.name().to_ascii().trim_end_matches('.').to_ascii_lowercase();

        if self.filter_enabled {
            if let Decision::Block { because } = self.filter.read().decide(&name) {
                self.counters.blocked.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(%name, rule = %because.rule, "blocked");
                return (
                    blocked_response(req, self.block_mode == BlockMode::Nxdomain, self.block_ttl),
                    Outcome::Blocked,
                );
            }
        }

        let key = QueryKey {
            name,
            rtype: u16::from(q.query_type()),
            class: u16::from(q.query_class()),
            dnssec_ok: req.extensions().as_ref().is_some_and(|e| e.flags().dnssec_ok),
            checking_disabled: req.checking_disabled(),
        };
        let now = Instant::now();
        if let Some(cache) = &self.cache {
            if let Some((c, remaining)) = cache.get(&key, now) {
                self.counters.cache_hits.fetch_add(1, Ordering::Relaxed);
                let mut m = c.msg;
                age_ttls(&mut m, c.ttl.saturating_sub(remaining));
                m.set_id(req.id());
                return (m, Outcome::Cached);
            }
        }

        // Forward with a fresh random id; never reuse the client's id upstream.
        let mut up = req.clone();
        up.set_id(rand::random());
        up.set_recursion_desired(true);
        match self.upstreams.resolve(&up).await {
            Ok((mut resp, _)) => {
                self.counters.forwarded.fetch_add(1, Ordering::Relaxed);
                if let (Some(cache), Some(ttl)) = (&self.cache, cacheable_ttl(&resp)) {
                    let size = resp.to_vec().map(|v| v.len()).unwrap_or(512) + key.name.len() + 64;
                    cache.insert(key, Cached { msg: resp.clone(), ttl }, ttl, size, now);
                }
                resp.set_id(req.id());
                (resp, Outcome::Forwarded)
            }
            Err(e) => {
                self.counters.upstream_failures.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(error = %e, "all upstreams failed");
                (response_for(req, ResponseCode::ServFail), Outcome::Failed)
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
            failovers: self.upstreams.failovers(),
            malformed: c.malformed.load(Ordering::Relaxed),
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

    pub fn upstreams(&self) -> &UpstreamPool {
        &self.upstreams
    }
}
