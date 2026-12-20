//! Query log rows shared by the DNS engine (memory ring) and the database (optional history).
use crate::storage::Storage;
use crate::Result;
use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct QueryRow {
    /// Sequence number (memory) or row id (database); newer is larger.
    pub id: i64,
    pub ts: i64,
    pub client: String,
    pub name: String,
    pub qtype: String,
    /// blocked | cached | forwarded | local | failed
    pub outcome: String,
    pub ms: u32,
    /// Why it was blocked or answered locally, in words.
    pub rule: Option<String>,
    /// First address or target of the answer, when there was one.
    pub answer: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct QueryFilter {
    pub client: Option<String>,
    /// Part of the domain name.
    pub text: Option<String>,
    pub outcome: Option<String>,
    /// Only rows older than this id (for "load older").
    pub before: Option<i64>,
}

impl QueryFilter {
    pub fn matches(&self, r: &QueryRow) -> bool {
        self.client.as_ref().is_none_or(|c| &r.client == c)
            && self.outcome.as_ref().is_none_or(|o| &r.outcome == o)
            && self.text.as_ref().is_none_or(|t| r.name.contains(&t.to_ascii_lowercase()))
            && self.before.is_none_or(|b| r.id < b)
    }
}

impl Storage {
    pub fn query_log_add(&self, rows: &[QueryRow]) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        self.with(|c| {
            let tx = c.unchecked_transaction()?;
            {
                let mut st = tx.prepare_cached(
                    "INSERT INTO query_log (ts, client, name, qtype, outcome, ms, rule, answer) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                )?;
                for r in rows {
                    st.execute((r.ts, &r.client, &r.name, &r.qtype, &r.outcome, r.ms, &r.rule, &r.answer))?;
                }
            }
            tx.commit()
        })
    }

    pub fn query_log_search(&self, f: &QueryFilter, limit: usize) -> Result<Vec<QueryRow>> {
        self.with(|c| {
            let mut sql = String::from("SELECT id, ts, client, name, qtype, outcome, ms, rule, answer FROM query_log WHERE 1=1");
            let mut args: Vec<rusqlite::types::Value> = vec![];
            if let Some(v) = &f.client {
                sql += " AND client = ?";
                args.push(v.clone().into());
            }
            if let Some(v) = &f.outcome {
                sql += " AND outcome = ?";
                args.push(v.clone().into());
            }
            if let Some(v) = &f.text {
                // LIKE with the user's text escaped, so % and _ are plain characters
                sql += " AND name LIKE ? ESCAPE '\\'";
                let esc = v.to_ascii_lowercase().replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
                args.push(format!("%{esc}%").into());
            }
            if let Some(v) = f.before {
                sql += " AND id < ?";
                args.push(v.into());
            }
            sql += " ORDER BY id DESC LIMIT ?";
            args.push((limit as i64).into());
            let mut st = c.prepare(&sql)?;
            let rows = st.query_map(rusqlite::params_from_iter(args), |r| {
                Ok(QueryRow {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    client: r.get(2)?,
                    name: r.get(3)?,
                    qtype: r.get(4)?,
                    outcome: r.get(5)?,
                    ms: r.get::<_, i64>(6)? as u32,
                    rule: r.get(7)?,
                    answer: r.get(8)?,
                })
            })?;
            rows.collect()
        })
    }

    /// Deletes rows older than `before_ts`; returns how many.
    pub fn query_log_prune(&self, before_ts: i64) -> Result<usize> {
        self.with(|c| c.execute("DELETE FROM query_log WHERE ts < ?1", [before_ts]))
    }

    pub fn query_log_clear(&self) -> Result<()> {
        self.with(|c| c.execute("DELETE FROM query_log", []).map(|_| ()))
    }

    pub fn query_log_count(&self) -> Result<i64> {
        self.with(|c| c.query_row("SELECT COUNT(*) FROM query_log", [], |r| r.get(0)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(ts: i64, client: &str, name: &str, outcome: &str) -> QueryRow {
        QueryRow {
            id: 0,
            ts,
            client: client.into(),
            name: name.into(),
            qtype: "A".into(),
            outcome: outcome.into(),
            ms: 3,
            rule: None,
            answer: None,
        }
    }

    #[test]
    fn stores_searches_and_prunes() {
        let s = Storage::open_in_memory().unwrap();
        s.query_log_add(&[
            row(100, "10.0.0.2", "ads.example.com", "blocked"),
            row(200, "10.0.0.3", "a_b.example.org", "cached"),
            row(300, "10.0.0.2", "example.net", "forwarded"),
        ])
        .unwrap();
        let all = s.query_log_search(&QueryFilter::default(), 10).unwrap();
        assert_eq!(all.iter().map(|r| r.ts).collect::<Vec<_>>(), vec![300, 200, 100], "newest first");
        let f = QueryFilter {
            client: Some("10.0.0.2".into()),
            ..Default::default()
        };
        assert_eq!(s.query_log_search(&f, 10).unwrap().len(), 2);
        let f = QueryFilter {
            text: Some("a_b".into()),
            ..Default::default()
        };
        assert_eq!(s.query_log_search(&f, 10).unwrap().len(), 1, "underscore is literal");
        let f = QueryFilter {
            text: Some("%".into()),
            ..Default::default()
        };
        assert_eq!(s.query_log_search(&f, 10).unwrap().len(), 0, "percent is literal");
        let f = QueryFilter {
            before: Some(all[0].id),
            outcome: Some("cached".into()),
            ..Default::default()
        };
        assert_eq!(s.query_log_search(&f, 10).unwrap().len(), 1);
        assert_eq!(s.query_log_prune(250).unwrap(), 2);
        assert_eq!(s.query_log_count().unwrap(), 1);
        s.query_log_clear().unwrap();
        assert_eq!(s.query_log_count().unwrap(), 0);
    }

    #[test]
    fn filter_matches_rows_in_memory() {
        let r = row(1, "10.0.0.2", "ads.example.com", "blocked");
        assert!(QueryFilter {
            text: Some("ADS".into()),
            ..Default::default()
        }
        .matches(&r));
        assert!(!QueryFilter {
            outcome: Some("cached".into()),
            ..Default::default()
        }
        .matches(&r));
    }
}
