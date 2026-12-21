//! SQLite storage with forward-only, versioned migrations.
use crate::{Error, Result};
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
    // 5: optional query history (only written when the owner turns "keep history" on)
    "CREATE TABLE query_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER NOT NULL,
        client TEXT NOT NULL,
        name TEXT NOT NULL,
        qtype TEXT NOT NULL,
        outcome TEXT NOT NULL,
        ms INTEGER NOT NULL,
        rule TEXT,
        answer TEXT
     );
     CREATE INDEX query_log_ts ON query_log (ts);
     CREATE INDEX query_log_client ON query_log (client, id);",
    // 6: API tokens (only a SHA-256 of each token is kept) and optional two-step login
    "CREATE TABLE api_tokens (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        scope TEXT NOT NULL,
        created_unix INTEGER NOT NULL,
        last_used_unix INTEGER
     );
     CREATE TABLE totp (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        secret TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 0
     );",
    // 7: an optional second login that can only look (family members, a colleague)
    "CREATE TABLE viewer_credentials (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        password_hash TEXT NOT NULL,
        updated_unix INTEGER NOT NULL
     );",
    // 8: API tokens can expire (NULL keeps the old behaviour: no expiry)
    "ALTER TABLE api_tokens ADD COLUMN expires_unix INTEGER;",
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
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        Self::check_integrity(&conn)?;
        let s = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        s.migrate()?;
        Ok(s)
    }

    /// Refuses to run on a damaged database instead of silently making it worse. `quick_check` reads the
    /// whole file, so it stays cheap on the small databases AEROLITH keeps.
    fn check_integrity(conn: &Connection) -> Result<()> {
        let mut st = conn.prepare("PRAGMA quick_check")?;
        let problems: Vec<String> = st
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<_, _>>()?;
        if problems.len() == 1 && problems[0] == "ok" {
            return Ok(());
        }
        Err(Error::Config(format!(
            "the database failed its integrity check ({}). Nothing was changed: restore the last backup (docs/BACKUP_AND_RESTORE.md) or move the file away to start fresh",
            problems.iter().take(3).cloned().collect::<Vec<_>>().join("; ")
        )))
    }

    fn migrate(&self) -> Result<()> {
        let mut conn = self.conn.lock();
        let current: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if current > MIGRATIONS.len() as i64 {
            return Err(Error::Config(format!(
                "the database is at schema version {current} but this program only knows version {}; it was written by a newer AEROLITH. Install that version again or restore a backup made before the upgrade (nothing was changed)",
                MIGRATIONS.len()
            )));
        }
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

/// (hour, queries, blocked, cache hits, upstream failures)
pub type HourStats = (i64, i64, i64, i64, i64);

/// A looked-up token: (id, scope, last used, expires).
pub type TokenRow = (i64, String, Option<i64>, Option<i64>);

/// One API token as listed (never the token itself).
#[derive(Debug, Clone, serde::Serialize)]
pub struct TokenInfo {
    pub id: i64,
    pub name: String,
    pub scope: String,
    pub created_unix: i64,
    pub last_used_unix: Option<i64>,
    /// When the token stops working; `None` means it does not expire.
    pub expires_unix: Option<i64>,
}

impl Storage {
    /// Hourly DNS counters since `from_hour`: (hour, queries, blocked, cache hits, upstream failures).
    pub fn dns_stats_since(&self, from_hour: i64) -> Result<Vec<HourStats>> {
        self.with(|c| {
            let mut st = c.prepare("SELECT hour_unix, queries, blocked, cache_hits, upstream_failures FROM dns_stats_hourly WHERE hour_unix >= ?1 ORDER BY hour_unix")?;
            let rows = st.query_map([from_hour], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
            rows.collect()
        })
    }

    pub fn token_add(&self, name: &str, token_hash: &str, scope: &str, now: i64, expires_unix: Option<i64>) -> Result<i64> {
        self.with(|c| {
            c.execute(
                "INSERT INTO api_tokens (name, token_hash, scope, created_unix, expires_unix) VALUES (?1,?2,?3,?4,?5)",
                (name, token_hash, scope, now, expires_unix),
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    pub fn token_list(&self) -> Result<Vec<TokenInfo>> {
        self.with(|c| {
            let mut st = c.prepare("SELECT id, name, scope, created_unix, last_used_unix, expires_unix FROM api_tokens ORDER BY id")?;
            let rows = st.query_map([], |r| {
                Ok(TokenInfo {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    scope: r.get(2)?,
                    created_unix: r.get(3)?,
                    last_used_unix: r.get(4)?,
                    expires_unix: r.get(5)?,
                })
            })?;
            rows.collect()
        })
    }

    pub fn token_delete(&self, id: i64) -> Result<bool> {
        self.with(|c| c.execute("DELETE FROM api_tokens WHERE id = ?1", [id]).map(|n| n > 0))
    }

    /// (id, scope, last_used, expires) of the token with this hash.
    pub fn token_lookup(&self, token_hash: &str) -> Result<Option<TokenRow>> {
        self.with(|c| {
            let mut st = c.prepare("SELECT id, scope, last_used_unix, expires_unix FROM api_tokens WHERE token_hash = ?1")?;
            let mut rows = st.query([token_hash])?;
            Ok(match rows.next()? {
                Some(r) => Some((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                None => None,
            })
        })
    }

    pub fn token_touch(&self, id: i64, now: i64) -> Result<()> {
        self.with(|c| {
            c.execute("UPDATE api_tokens SET last_used_unix = ?2 WHERE id = ?1", (id, now))
                .map(|_| ())
        })
    }

    /// (secret in base32, enabled)
    pub fn totp_get(&self) -> Result<Option<(String, bool)>> {
        self.with(|c| {
            let mut st = c.prepare("SELECT secret, enabled FROM totp WHERE id = 1")?;
            let mut rows = st.query([])?;
            Ok(match rows.next()? {
                Some(r) => Some((r.get(0)?, r.get::<_, i64>(1)? != 0)),
                None => None,
            })
        })
    }

    pub fn totp_set(&self, secret: &str, enabled: bool) -> Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO totp (id, secret, enabled) VALUES (1, ?1, ?2) ON CONFLICT(id) DO UPDATE SET secret = excluded.secret, enabled = excluded.enabled",
                (secret, enabled as i64),
            )
            .map(|_| ())
        })
    }

    pub fn totp_delete(&self) -> Result<()> {
        self.with(|c| c.execute("DELETE FROM totp", []).map(|_| ()))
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

/// The read-only login.
impl Storage {
    pub fn set_viewer_hash(&self, phc: &str, now_unix: i64) -> Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO viewer_credentials (id, password_hash, updated_unix) VALUES (1, ?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET password_hash = excluded.password_hash, updated_unix = excluded.updated_unix",
                (phc, now_unix),
            )
            .map(|_| ())
        })
    }

    pub fn viewer_hash(&self) -> Result<Option<(String, i64)>> {
        self.with(|c| {
            let mut st = c.prepare("SELECT password_hash, updated_unix FROM viewer_credentials WHERE id = 1")?;
            let mut rows = st.query([])?;
            Ok(match rows.next()? {
                Some(r) => Some((r.get(0)?, r.get(1)?)),
                None => None,
            })
        })
    }

    pub fn clear_viewer(&self) -> Result<()> {
        self.with(|c| c.execute("DELETE FROM viewer_credentials", []).map(|_| ()))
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
    fn viewer_hash_roundtrip() {
        let s = Storage::open_in_memory().unwrap();
        assert!(s.viewer_hash().unwrap().is_none());
        s.set_viewer_hash("$argon2id$v", 5).unwrap();
        assert_eq!(s.viewer_hash().unwrap(), Some(("$argon2id$v".to_string(), 5)));
        s.clear_viewer().unwrap();
        assert!(s.viewer_hash().unwrap().is_none());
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

    #[test]
    fn token_expiry_is_stored_and_listed() {
        let s = Storage::open_in_memory().unwrap();
        let a = s.token_add("keeps", "h1", "read", 100, None).unwrap();
        let b = s.token_add("ends", "h2", "admin", 100, Some(500)).unwrap();
        assert_eq!(s.token_lookup("h1").unwrap().unwrap(), (a, "read".into(), None, None));
        assert_eq!(s.token_lookup("h2").unwrap().unwrap().3, Some(500));
        let list = s.token_list().unwrap();
        assert_eq!((list[0].expires_unix, list[1].expires_unix), (None, Some(500)));
        assert!(s.token_delete(b).unwrap());
    }

    #[test]
    fn a_database_from_a_newer_version_is_refused_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("n.db");
        drop(Storage::open(&p).unwrap());
        let c = Connection::open(&p).unwrap();
        c.pragma_update(None, "user_version", MIGRATIONS.len() as i64 + 5).unwrap();
        drop(c);
        let msg = Storage::open(&p).err().expect("must refuse").to_string();
        assert!(msg.contains("newer AEROLITH"), "{msg}");
        let c = Connection::open(&p).unwrap();
        let v: i64 = c.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        assert_eq!(v, MIGRATIONS.len() as i64 + 5, "the version must not be changed");
    }

    #[test]
    fn a_damaged_database_is_refused_with_guidance() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("d.db");
        let s = Storage::open(&p).unwrap();
        for i in 0..400 {
            s.token_add(&format!("t{i}"), &format!("hash{i}"), "read", 1, None).unwrap();
        }
        drop(s);
        let mut bytes = std::fs::read(&p).unwrap();
        assert!(bytes.len() > 8192);
        for b in bytes[4096..8192].iter_mut() {
            *b = 0xA5;
        }
        std::fs::write(&p, &bytes).unwrap();
        let _ = std::fs::remove_file(dir.path().join("d.db-wal"));
        let _ = std::fs::remove_file(dir.path().join("d.db-shm"));
        let msg = Storage::open(&p).err().map(|e| e.to_string()).unwrap_or_default();
        assert!(
            msg.contains("integrity check") || msg.contains("storage error"),
            "unexpected: {msg}"
        );
    }
}
