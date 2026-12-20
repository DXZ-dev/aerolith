//! TTL-aware LRU cache for DNS answers.
//!
//! * Entries expire exactly at their TTL; the cache never extends a TTL and never serves an
//!   expired entry.
//! * Utilisation thresholds (default 70/85/95 %) drive cleanup: purge expired, then evict
//!   least-recently-used entries. Every cleanup run is recorded.
use aerolith_core::config::{CacheConfig, CacheProfile};
use lru::LruCache;
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

/// Entry capacity per profile (overridden by `cache.max_entries`).
pub fn profile_capacity(p: CacheProfile) -> usize {
    match p {
        CacheProfile::LowMemory => 2_000,
        CacheProfile::Balanced => 10_000,
        CacheProfile::Gaming => 20_000,
        CacheProfile::MaximumPerformance => 100_000,
        CacheProfile::Server => 200_000,
    }
}

/// Cache keys report their DNS record type for per-type statistics.
pub trait CacheKey: Hash + Eq + Clone {
    fn record_type(&self) -> u16;
}

struct Entry<V> {
    value: V,
    expires: Instant,
    size: usize,
    /// TTL the entry was stored with (for the prefetch window).
    ttl: u32,
    /// Hits since it was stored (popularity survives refreshes).
    hits: u32,
    refreshing: bool,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct TypeStats {
    pub hits: u64,
    pub misses: u64,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct CacheStats {
    pub entries: usize,
    pub capacity: usize,
    pub utilization_pct: f64,
    pub approx_bytes: usize,
    pub hits: u64,
    pub misses: u64,
    pub hit_ratio: Option<f64>,
    pub inserts: u64,
    pub evictions: u64,
    pub expired_removed: u64,
    pub cleanups: u64,
    /// Popular entries refreshed in the background before they expired.
    pub prefetches: u64,
    /// Expired entries served because every upstream failed (RFC 8767).
    pub stale_served: u64,
    pub per_type: HashMap<u16, TypeStats>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct CleanupReport {
    pub level: CleanupLevel,
    pub utilization_before: f64,
    pub utilization_after: f64,
    pub expired_removed: usize,
    pub evicted: usize,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CleanupLevel {
    PurgeExpired,
    Evict,
    Intensive,
}

struct Inner<K: CacheKey, V> {
    lru: LruCache<K, Entry<V>>,
    stats: CacheStats,
    bytes: usize,
    last_purge: Option<Instant>,
    history: VecDeque<CleanupReport>,
}

pub struct DnsCache<K: CacheKey, V> {
    inner: Mutex<Inner<K, V>>,
    capacity: usize,
    max_ttl: u32,
    thresholds: [u8; 3],
    stale_window: Duration,
}

/// Hits needed before an entry is worth refreshing in the background.
const PREFETCH_MIN_HITS: u32 = 2;

const HISTORY: usize = 50;
const PURGE_INTERVAL: Duration = Duration::from_secs(1);

impl<K: CacheKey, V: Clone> DnsCache<K, V> {
    pub fn new(capacity: usize, max_ttl: u32, thresholds: [u8; 3]) -> Self {
        let capacity = capacity.max(1);
        Self {
            inner: Mutex::new(Inner {
                lru: LruCache::new(NonZeroUsize::new(capacity).unwrap()),
                stats: CacheStats {
                    capacity,
                    ..Default::default()
                },
                bytes: 0,
                last_purge: None,
                history: VecDeque::new(),
            }),
            capacity,
            max_ttl,
            thresholds,
            stale_window: Duration::ZERO,
        }
    }

    /// Keep expired entries up to `secs` for [`Self::get_stale`].
    pub fn with_stale_window(mut self, secs: u32) -> Self {
        self.stale_window = Duration::from_secs(u64::from(secs));
        self
    }

    pub fn from_config(cfg: &CacheConfig) -> Self {
        Self::new(
            cfg.max_entries.unwrap_or_else(|| profile_capacity(cfg.profile)),
            cfg.max_ttl,
            cfg.thresholds,
        )
        .with_stale_window(cfg.serve_stale_secs)
    }

    /// Returns the value and its remaining TTL in whole seconds (>= 1).
    pub fn get(&self, key: &K, now: Instant) -> Option<(V, u32)> {
        self.get_prefetch(key, now).map(|(v, r, _)| (v, r))
    }

    /// Like [`Self::get`], plus whether the caller should refresh the entry now: it is popular
    /// and in the last 10 % of its TTL. Only one caller is told to refresh each entry.
    pub fn get_prefetch(&self, key: &K, now: Instant) -> Option<(V, u32, bool)> {
        let mut g = self.inner.lock();
        let rt = key.record_type();
        let stale_window = self.stale_window;
        let found = match g.lru.get_mut(key) {
            Some(e) if e.expires > now => {
                let remaining = (e.expires - now).as_secs().max(1) as u32;
                e.hits = e.hits.saturating_add(1);
                let refresh = !e.refreshing && e.ttl >= 10 && e.hits >= PREFETCH_MIN_HITS && u64::from(remaining) * 10 <= u64::from(e.ttl);
                if refresh {
                    e.refreshing = true;
                }
                Some((e.value.clone(), remaining, refresh))
            }
            // Expired but still inside the serve-stale window: keep it, answer from upstream.
            Some(e) if !stale_window.is_zero() && now.duration_since(e.expires) <= stale_window => None,
            Some(_) => {
                if let Some(e) = g.lru.pop(key) {
                    g.bytes -= e.size;
                }
                g.stats.expired_removed += 1;
                None
            }
            None => None,
        };
        let t = g.stats.per_type.entry(rt).or_default();
        if found.is_some() {
            t.hits += 1;
            g.stats.hits += 1;
        } else {
            t.misses += 1;
            g.stats.misses += 1;
        }
        found
    }

    /// An expired entry that is still inside the serve-stale window (RFC 8767).
    pub fn get_stale(&self, key: &K, now: Instant) -> Option<V> {
        let mut g = self.inner.lock();
        let w = self.stale_window;
        let v = g
            .lru
            .peek(key)
            .filter(|e| e.expires <= now && now.duration_since(e.expires) <= w)
            .map(|e| e.value.clone());
        if v.is_some() {
            g.stats.stale_served += 1;
        }
        v
    }

    /// Lets a failed background refresh be tried again on a later hit.
    pub fn refresh_failed(&self, key: &K) {
        if let Some(e) = self.inner.lock().lru.peek_mut(key) {
            e.refreshing = false;
        }
    }

    pub fn note_prefetch(&self) {
        self.inner.lock().stats.prefetches += 1;
    }

    /// Insert with the upstream TTL (capped by `max_ttl`). A TTL of 0 is not cached.
    pub fn insert(&self, key: K, value: V, ttl: u32, size: usize, now: Instant) {
        let ttl = ttl.min(self.max_ttl);
        if ttl == 0 {
            return;
        }
        let mut g = self.inner.lock();
        let hits = g.lru.peek(&key).map_or(0, |e| e.hits);
        let entry = Entry {
            value,
            expires: now + Duration::from_secs(ttl as u64),
            size,
            ttl,
            hits,
            refreshing: false,
        };
        g.bytes += size;
        if let Some((old_key, old)) = g.lru.push(key.clone(), entry) {
            g.bytes -= old.size;
            if old_key != key {
                // Capacity was reached and the least-recently-used entry was dropped.
                g.stats.evictions += 1;
            }
        }
        g.stats.inserts += 1;
        drop(g);
        self.maintain(now);
    }

    fn utilization(&self, len: usize) -> f64 {
        len as f64 * 100.0 / self.capacity as f64
    }

    /// Apply threshold policy. Returns a report when any cleanup ran.
    pub fn maintain(&self, now: Instant) -> Option<CleanupReport> {
        let [t_purge, t_evict, t_intensive] = self.thresholds.map(f64::from);
        let mut g = self.inner.lock();
        let before = self.utilization(g.lru.len());
        if before < t_purge {
            return None;
        }
        let level = if before >= t_intensive {
            CleanupLevel::Intensive
        } else if before >= t_evict {
            CleanupLevel::Evict
        } else {
            CleanupLevel::PurgeExpired
        };
        // Rate-limit pure expiry scans; eviction levels always run.
        if level == CleanupLevel::PurgeExpired && g.last_purge.is_some_and(|t| now.duration_since(t) < PURGE_INTERVAL) {
            return None;
        }
        g.last_purge = Some(now);

        // Stale-window entries go first under memory pressure, but survive the plain expiry scan.
        let keep_stale = if level == CleanupLevel::PurgeExpired {
            self.stale_window
        } else {
            Duration::ZERO
        };
        let expired: Vec<K> = g
            .lru
            .iter()
            .filter(|(_, e)| e.expires <= now && now.duration_since(e.expires) >= keep_stale)
            .map(|(k, _)| k.clone())
            .collect();
        for k in &expired {
            if let Some(e) = g.lru.pop(k) {
                g.bytes -= e.size;
            }
        }
        g.stats.expired_removed += expired.len() as u64;

        // Eviction targets: below the evict threshold, or below the purge threshold when intensive.
        let target_pct = match level {
            CleanupLevel::PurgeExpired => 100.0,
            CleanupLevel::Evict => t_evict,
            CleanupLevel::Intensive => t_purge,
        };
        let target = ((target_pct / 100.0) * self.capacity as f64).floor() as usize;
        let mut evicted = 0;
        while level != CleanupLevel::PurgeExpired && g.lru.len() >= target.max(1) {
            match g.lru.pop_lru() {
                Some((_, e)) => {
                    g.bytes -= e.size;
                    evicted += 1;
                }
                None => break,
            }
        }
        g.stats.evictions += evicted as u64;
        g.stats.cleanups += 1;
        let report = CleanupReport {
            level,
            utilization_before: before,
            utilization_after: self.utilization(g.lru.len()),
            expired_removed: expired.len(),
            evicted,
        };
        g.history.push_back(report.clone());
        if g.history.len() > HISTORY {
            g.history.pop_front();
        }
        tracing::debug!(?report, "cache cleanup");
        Some(report)
    }

    pub fn clear(&self) {
        let mut g = self.inner.lock();
        g.lru.clear();
        g.bytes = 0;
    }

    pub fn stats(&self) -> CacheStats {
        let g = self.inner.lock();
        let mut s = g.stats.clone();
        s.entries = g.lru.len();
        s.approx_bytes = g.bytes;
        s.utilization_pct = self.utilization(s.entries);
        let total = s.hits + s.misses;
        s.hit_ratio = (total > 0).then(|| s.hits as f64 / total as f64);
        s
    }

    pub fn cleanup_history(&self) -> Vec<CleanupReport> {
        self.inner.lock().history.iter().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefetch_and_stale() {
        #[derive(Clone, PartialEq, Eq, Hash)]
        struct K;
        impl CacheKey for K {
            fn record_type(&self) -> u16 {
                1
            }
        }
        let c: DnsCache<K, u8> = DnsCache::new(10, 3600, [70, 85, 95]).with_stale_window(60);
        let t0 = Instant::now();
        c.insert(K, 1, 100, 10, t0);
        assert!(!c.get_prefetch(&K, t0).unwrap().2, "one hit and plenty of TTL");
        assert!(
            c.get_prefetch(&K, t0 + Duration::from_secs(95)).unwrap().2,
            "popular and in the last 10 %"
        );
        assert!(
            !c.get_prefetch(&K, t0 + Duration::from_secs(96)).unwrap().2,
            "only one refresh at a time"
        );
        // expired: not served normally, served as stale inside the window
        let t1 = t0 + Duration::from_secs(130);
        assert!(c.get(&K, t1).is_none());
        assert_eq!(c.get_stale(&K, t1), Some(1));
        assert_eq!(c.get_stale(&K, t0 + Duration::from_secs(200)), None, "outside the window");
        assert_eq!(c.stats().stale_served, 1);
    }

    #[derive(Hash, PartialEq, Eq, Clone, Debug)]
    struct K(u32);
    impl CacheKey for K {
        fn record_type(&self) -> u16 {
            1
        }
    }

    #[test]
    fn hit_then_expiry() {
        let c: DnsCache<K, &str> = DnsCache::new(100, 3600, [70, 85, 95]);
        let t0 = Instant::now();
        c.insert(K(1), "a", 10, 10, t0);
        assert_eq!(c.get(&K(1), t0 + Duration::from_secs(3)), Some(("a", 7)));
        assert_eq!(c.get(&K(1), t0 + Duration::from_secs(10)), None);
        let s = c.stats();
        assert_eq!((s.hits, s.misses, s.expired_removed, s.entries), (1, 1, 1, 0));
        assert_eq!(s.approx_bytes, 0);
    }

    #[test]
    fn ttl_is_capped_never_extended() {
        let c: DnsCache<K, u8> = DnsCache::new(100, 60, [70, 85, 95]);
        let t0 = Instant::now();
        c.insert(K(1), 1, 3600, 1, t0);
        assert_eq!(c.get(&K(1), t0).unwrap().1, 60);
        c.insert(K(2), 1, 0, 1, t0);
        assert!(c.get(&K(2), t0).is_none(), "ttl 0 must not be cached");
    }

    #[test]
    fn eviction_keeps_cache_below_threshold() {
        let c: DnsCache<K, u8> = DnsCache::new(100, 3600, [70, 85, 95]);
        let t0 = Instant::now();
        for i in 0..500 {
            c.insert(K(i), 0, 300, 1, t0);
        }
        let s = c.stats();
        assert!(s.utilization_pct < 85.0, "utilization {}", s.utilization_pct);
        assert!(s.evictions > 0);
        // Most recent entries survive LRU eviction.
        assert!(c.get(&K(499), t0).is_some());
        assert!(c.get(&K(0), t0).is_none());
    }

    #[test]
    fn expired_purged_before_evicting_valid() {
        let c: DnsCache<K, u8> = DnsCache::new(100, 3600, [70, 85, 95]);
        let t0 = Instant::now();
        for i in 0..60 {
            c.insert(K(i), 0, 5, 1, t0);
        }
        for i in 100..110 {
            c.insert(K(i), 0, 300, 1, t0);
        }
        let report = c.maintain(t0 + Duration::from_secs(6)).unwrap();
        assert_eq!(report.expired_removed, 60);
        assert_eq!(report.evicted, 0);
        assert_eq!(c.stats().entries, 10);
    }
}
