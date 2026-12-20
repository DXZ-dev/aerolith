//! SQLite storage with forward-only, versioned migrations.
use crate::Result;
use parking_lot::Mutex;
use rusqlite::Connection;
use std::path::Path;
use std::sync::Arc;

/// Ordered migrations. Never edit an applied migration; append a new one.
const MIGRATIONS: &[&str] = &[
    // 1: change journal + key/value service state
    "CREATE TABLE change_journal (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts_unix INTEGER NOT NULL,
        component TEXT NOT NULL,
        action TEXT NOT NULL,
        reason TEXT NOT NULL,
        previous_state TEXT,
        new_state TEXT,
        status TEXT NOT NULL
     );
     CREATE TABLE service_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
    // 2: aggregated DNS statistics (no per-query personal data)
    "CREATE TABLE dns_stats_hourly (
        hour_unix INTEGER PRIMARY KEY,
        queries INTEGER NOT NULL DEFAULT 0,
        blocked INTEGER NOT NULL DEFAULT 0,
        cache_hits INTEGER NOT NULL DEFAULT 0,
        upstream_failures INTEGER NOT NULL DEFAULT 0
     );",
    // 3: single administrator credential (argon2id PHC string, never plaintext)
    "CREATE TABLE admin_credentials (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        password_hash TEXT NOT NULL,
        updated_unix INTEGER NOT NULL
     );",
    // 4: administrator sessions survive restarts and updates (only a SHA-256 of the token is stored)
    "CREATE TABLE admin_sessions (
        token_hash TEXT PRIMARY KEY,
        created_unix INTEGER NOT NULL,
        expires_unix INTEGER NOT NULL
     );",
];

#[derive(Clone)]
pub struct Storage {
    conn: Arc<Mutex<Connection>>,
}

impl Storage {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        Self::init(Connection::open(path)?)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let s = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        s.migrate()?;
        Ok(s)
    }

    fn migrate(&self) -> Result<()> {
        let mut conn = self.conn.lock();
        let current: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        for (i, sql) in MIGRATIONS.iter().enumerate().skip(current as usize) {
            let tx = conn.transaction()?;
            tx.execute_batch(sql)?;
            tx.pragma_update(None, "user_version", (i + 1) as i64)?;
            tx.commit()?;
            tracing::info!(version = i + 1, "applied database migration");
        }
        Ok(())
    }

    pub fn schema_version(&self) -> Result<i64> {
        Ok(self.conn.lock().pragma_query_value(None, "user_version", |r| r.get(0))?)
    }

    /// Run a closure with exclusive access to the connection.
    pub fn with<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> Result<T> {
        Ok(f(&self.conn.lock())?)
    }

    /// Add deltas to the hourly DNS counters.
    pub fn add_dns_stats(&self, hour_unix: i64, queries: u64, blocked: u64, cache_hits: u64, failures: u64) -> Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO dns_stats_hourly (hour_unix, queries, blocked, cache_hits, upstream_failures)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(hour_unix) DO UPDATE SET
                   queries = queries + excluded.queries, blocked = blocked + excluded.blocked,
                   cache_hits = cache_hits + excluded.cache_hits,
                   upstream_failures = upstream_failures + excluded.upstream_failures",
                (hour_unix, queries as i64, blocked as i64, cache_hits as i64, failures as i64),
            )
            .map(|_| ())
        })
    }
}

impl Storage {
    /// Store the administrator password hash (PHC string). Replaces any previous one.
    pub fn set_admin_hash(&self, phc: &str, now_unix: i64) -> Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO admin_credentials (id, password_hash, updated_unix) VALUES (1, ?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET password_hash = excluded.password_hash, updated_unix = excluded.updated_unix",
                (phc, now_unix),
            )
            .map(|_| ())
        })
    }

    /// Returns (hash, updated_unix) when a password has been set.
    pub fn admin_hash(&self) -> Result<Option<(String, i64)>> {
        self.with(|c| {
            let mut st = c.prepare("SELECT password_hash, updated_unix FROM admin_credentials WHERE id = 1")?;
            let mut rows = st.query([])?;
            Ok(match rows.next()? {
                Some(r) => Some((r.get(0)?, r.get(1)?)),
                None => None,
            })
        })
    }
}

/// Administrator sessions (token hashes only).
impl Storage {
    pub fn session_put(&self, token_hash: &str, created_unix: i64, expires_unix: i64) -> Result<()> {
        self.conn.lock().execute(
            "INSERT INTO admin_sessions (token_hash, created_unix, expires_unix) VALUES (?1, ?2, ?3)
             ON CONFLICT(token_hash) DO UPDATE SET expires_unix = excluded.expires_unix",
            rusqlite::params![token_hash, created_unix, expires_unix],
        )?;
        Ok(())
    }

    pub fn session_delete(&self, token_hash: &str) -> Result<()> {
        self.conn
            .lock()
            .execute("DELETE FROM admin_sessions WHERE token_hash = ?1", [token_hash])?;
        Ok(())
    }

    /// Removes expired sessions and returns the rest as (hash, created, expires).
    pub fn sessions_load(&self, now_unix: i64) -> Result<Vec<(String, i64, i64)>> {
        let c = self.conn.lock();
        c.execute("DELETE FROM admin_sessions WHERE expires_unix <= ?1", [now_unix])?;
        let mut st = c.prepare("SELECT token_hash, created_unix, expires_unix FROM admin_sessions")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrations_apply_and_are_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a.db");
        let s = Storage::open(&p).unwrap();
        assert_eq!(s.schema_version().unwrap(), MIGRATIONS.len() as i64);
        drop(s);
        let s = Storage::open(&p).unwrap();
        assert_eq!(s.schema_version().unwrap(), MIGRATIONS.len() as i64);
    }

    #[test]
    fn admin_hash_roundtrip() {
        let s = Storage::open_in_memory().unwrap();
        assert!(s.admin_hash().unwrap().is_none());
        s.set_admin_hash("$argon2id$x", 10).unwrap();
        s.set_admin_hash("$argon2id$y", 20).unwrap();
        assert_eq!(s.admin_hash().unwrap(), Some(("$argon2id$y".to_string(), 20)));
    }

    #[test]
    fn dns_stats_accumulate() {
        let s = Storage::open_in_memory().unwrap();
        s.add_dns_stats(3600, 10, 2, 5, 0).unwrap();
        s.add_dns_stats(3600, 1, 1, 0, 1).unwrap();
        let row: (i64, i64, i64, i64) = s
            .with(|c| {
                c.query_row(
                    "SELECT queries, blocked, cache_hits, upstream_failures FROM dns_stats_hourly WHERE hour_unix=3600",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
            })
            .unwrap();
        assert_eq!(row, (11, 3, 5, 1));
    }
}
