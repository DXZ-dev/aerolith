//! Recent queries in memory (a ring buffer). Off, or kept in RAM only, unless the server copies
//! them to the database because the owner chose to keep history.
use aerolith_core::querylog::{QueryFilter, QueryRow};
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};

pub const CAPACITY: usize = 20_000;

pub struct QueryLog {
    on: AtomicBool,
    next_id: AtomicI64,
    cap: AtomicUsize,
    ring: Mutex<VecDeque<QueryRow>>,
}

impl Default for QueryLog {
    fn default() -> Self {
        Self {
            on: AtomicBool::new(true),
            next_id: AtomicI64::new(1),
            cap: AtomicUsize::new(CAPACITY),
            ring: Mutex::new(VecDeque::with_capacity(1024)),
        }
    }
}

impl QueryLog {
    pub fn enabled(&self) -> bool {
        self.on.load(Ordering::Relaxed)
    }

    /// Turning it off also forgets what was recorded.
    pub fn set_enabled(&self, on: bool) {
        self.on.store(on, Ordering::Relaxed);
        if !on {
            self.ring.lock().clear();
        }
    }

    /// How many recent queries are kept (older ones are dropped at once if this shrinks).
    pub fn set_capacity(&self, n: usize) {
        let n = n.clamp(500, 200_000);
        self.cap.store(n, Ordering::Relaxed);
        let mut q = self.ring.lock();
        while q.len() > n {
            q.pop_front();
        }
    }

    pub fn clear(&self) {
        self.ring.lock().clear();
    }

    pub fn push(&self, mut r: QueryRow) {
        if !self.enabled() {
            return;
        }
        r.id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut q = self.ring.lock();
        let cap = self.cap.load(Ordering::Relaxed);
        while q.len() >= cap {
            q.pop_front();
        }
        q.push_back(r);
    }

    /// Newest first.
    pub fn search(&self, f: &QueryFilter, limit: usize) -> Vec<QueryRow> {
        self.ring
            .lock()
            .iter()
            .rev()
            .filter(|r| f.matches(r))
            .take(limit)
            .cloned()
            .collect()
    }

    /// Rows with an id above `after` (oldest first), for copying to the database.
    pub fn since(&self, after: i64, limit: usize) -> Vec<QueryRow> {
        self.ring.lock().iter().filter(|r| r.id > after).take(limit).cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.ring.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str) -> QueryRow {
        QueryRow {
            id: 0,
            ts: 1,
            client: "10.0.0.2".into(),
            name: name.into(),
            qtype: "A".into(),
            outcome: "cached".into(),
            ms: 1,
            rule: None,
            answer: None,
        }
    }

    #[test]
    fn keeps_newest_and_forgets_when_turned_off() {
        let l = QueryLog::default();
        for i in 0..(CAPACITY + 5) {
            l.push(row(&format!("n{i}.test")));
        }
        assert_eq!(l.len(), CAPACITY);
        assert_eq!(l.search(&QueryFilter::default(), 1)[0].name, format!("n{}.test", CAPACITY + 4));
        let tail = l.since((CAPACITY + 3) as i64, 10);
        assert_eq!(tail.len(), 2);
        l.set_enabled(false);
        assert!(l.is_empty());
        l.push(row("x.test"));
        assert!(l.is_empty(), "nothing is recorded while off");
    }
}
