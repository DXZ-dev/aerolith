//! Change journal: every configuration or system change is recorded with its reason,
//! previous state and outcome so it can be audited and rolled back.
use crate::storage::Storage;
use crate::Result;
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeStatus {
    Proposed,
    Applied,
    Failed,
    RolledBack,
}
impl ChangeStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Applied => "applied",
            Self::Failed => "failed",
            Self::RolledBack => "rolled_back",
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ChangeRecord {
    pub id: i64,
    pub ts_unix: i64,
    pub component: String,
    pub action: String,
    pub reason: String,
    pub previous_state: Option<String>,
    pub new_state: Option<String>,
    pub status: String,
}

pub struct NewChange<'a> {
    pub component: &'a str,
    pub action: &'a str,
    pub reason: &'a str,
    pub previous_state: Option<&'a str>,
    pub new_state: Option<&'a str>,
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl Storage {
    pub fn record_change(&self, c: NewChange<'_>, status: ChangeStatus) -> Result<i64> {
        self.with(|db| {
            db.execute(
                "INSERT INTO change_journal (ts_unix, component, action, reason, previous_state, new_state, status)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                (
                    now_unix(),
                    c.component,
                    c.action,
                    c.reason,
                    c.previous_state,
                    c.new_state,
                    status.as_str(),
                ),
            )?;
            Ok(db.last_insert_rowid())
        })
    }

    pub fn set_change_status(&self, id: i64, status: ChangeStatus) -> Result<bool> {
        self.with(|db| {
            db.execute("UPDATE change_journal SET status=?1 WHERE id=?2", (status.as_str(), id))
                .map(|n| n == 1)
        })
    }

    pub fn recent_changes(&self, limit: u32) -> Result<Vec<ChangeRecord>> {
        self.with(|db| {
            let mut st = db.prepare(
                "SELECT id, ts_unix, component, action, reason, previous_state, new_state, status
                 FROM change_journal ORDER BY id DESC LIMIT ?1",
            )?;
            let rows = st.query_map([limit], |r| {
                Ok(ChangeRecord {
                    id: r.get(0)?,
                    ts_unix: r.get(1)?,
                    component: r.get(2)?,
                    action: r.get(3)?,
                    reason: r.get(4)?,
                    previous_state: r.get(5)?,
                    new_state: r.get(6)?,
                    status: r.get(7)?,
                })
            })?;
            rows.collect()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_and_update_change() {
        let s = Storage::open_in_memory().unwrap();
        let id = s
            .record_change(
                NewChange {
                    component: "dns",
                    action: "set_upstream",
                    reason: "test",
                    previous_state: Some("a"),
                    new_state: Some("b"),
                },
                ChangeStatus::Applied,
            )
            .unwrap();
        assert!(s.set_change_status(id, ChangeStatus::RolledBack).unwrap());
        let rec = &s.recent_changes(10).unwrap()[0];
        assert_eq!(rec.status, "rolled_back");
        assert_eq!(rec.previous_state.as_deref(), Some("a"));
    }
}
