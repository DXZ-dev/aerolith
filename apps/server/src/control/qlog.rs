//! Query log: what each device asked and what AEROLITH did with it.
//!
//! Privacy: the default keeps the last queries in memory only (gone at restart). Writing to the
//! database ("disk") is a choice with a retention time; "off" records nothing.
use super::{bad, internal, ApiError, Control, Ctl};
use aerolith_core::querylog::QueryFilter;
use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

static PERSISTED: AtomicI64 = AtomicI64::new(0);

#[derive(Deserialize)]
struct Params {
    client: Option<String>,
    q: Option<String>,
    outcome: Option<String>,
    before: Option<i64>,
    limit: Option<usize>,
    #[serde(skip)]
    export: bool,
}

#[derive(Deserialize)]
struct Settings {
    mode: String,
    days: Option<u32>,
}

impl Control {
    pub(super) fn apply_query_log_mode(&self) {
        let mode = self.settings.lock().query_log_mode().to_string();
        self.resolver.query_log().set_enabled(mode != "off");
    }

    async fn query_log_view(&self, p: Params) -> Result<serde_json::Value, ApiError> {
        let (mode, days) = {
            let s = self.settings.lock();
            (s.query_log_mode().to_string(), s.query_log_days())
        };
        let f = QueryFilter {
            client: p.client.filter(|s| !s.is_empty()),
            text: p.q.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            outcome: p
                .outcome
                .filter(|s| matches!(s.as_str(), "blocked" | "cached" | "forwarded" | "failed")),
            before: p.before,
        };
        let limit = p.limit.unwrap_or(100).clamp(1, if p.export { 20_000 } else { 500 });
        let entries = if mode == "disk" {
            let st = self.storage.clone();
            tokio::task::spawn_blocking(move || st.query_log_search(&f, limit))
                .await
                .map_err(|e| internal(e.to_string()))?
                .map_err(internal)?
        } else {
            self.resolver.query_log().search(&f, limit)
        };
        let next = entries.last().map(|r| r.id);
        let stored = if mode == "disk" {
            self.storage.query_log_count().ok()
        } else {
            None
        };
        Ok(
            json!({ "mode": mode, "days": days, "entries": entries, "next_before": if entries.len() == limit { next } else { None }, "in_memory": self.resolver.query_log().len(), "stored": stored }),
        )
    }

    async fn set_query_log(&self, mode: String, days: Option<u32>) -> Result<serde_json::Value, ApiError> {
        if !matches!(mode.as_str(), "off" | "memory" | "disk") {
            return Err(bad("mode must be off, memory or disk"));
        }
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        let before = format!("{} / {} days", next.query_log_mode(), next.query_log_days());
        next.query_log_mode = Some(mode.clone());
        if let Some(d) = days {
            next.query_log_days = Some(d);
        }
        let after = format!("{} / {} days", next.query_log_mode(), next.query_log_days());
        self.commit(next)?;
        self.apply_query_log_mode();
        // From now on only newer rows go to the database.
        PERSISTED.store(
            self.resolver.query_log().since(0, usize::MAX).last().map_or(0, |r| r.id),
            Ordering::Relaxed,
        );
        self.journal(
            "privacy",
            "set_query_log",
            "changed in the web interface",
            Some(&before),
            Some(&after),
        );
        Ok(json!({ "ok": true }))
    }

    async fn clear_query_log(&self) -> Result<serde_json::Value, ApiError> {
        self.resolver.query_log().clear();
        let st = self.storage.clone();
        tokio::task::spawn_blocking(move || st.query_log_clear())
            .await
            .map_err(|e| internal(e.to_string()))?
            .map_err(internal)?;
        self.journal("privacy", "clear_query_log", "cleared in the web interface", None, None);
        Ok(json!({ "ok": true }))
    }

    /// Copies new rows to the database while history is on, and drops rows past the retention time.
    async fn persist_query_log(&self, prune: bool) {
        let (mode, days) = {
            let s = self.settings.lock();
            (s.query_log_mode().to_string(), s.query_log_days())
        };
        if mode != "disk" {
            return;
        }
        let rows = self.resolver.query_log().since(PERSISTED.load(Ordering::Relaxed), 5000);
        if let Some(last) = rows.last().map(|r| r.id) {
            let st = self.storage.clone();
            match tokio::task::spawn_blocking(move || st.query_log_add(&rows)).await {
                Ok(Ok(())) => PERSISTED.store(last, Ordering::Relaxed),
                Ok(Err(e)) => tracing::warn!(error = %e, "could not save the query log"),
                Err(e) => tracing::warn!(error = %e, "could not save the query log"),
            }
        }
        if !prune {
            return;
        }
        let st = self.storage.clone();
        let cutoff = aerolith_core::journal::now_unix() - i64::from(days) * 86_400;
        let _ = tokio::task::spawn_blocking(move || st.query_log_prune(cutoff)).await;
    }
}

pub(super) fn spawn(ctl: Ctl) -> tokio::task::JoinHandle<()> {
    ctl.apply_query_log_mode();
    PERSISTED.store(0, Ordering::Relaxed);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        let mut n = 0u32;
        loop {
            tick.tick().await;
            n += 1;
            // rows are copied every 5 s; old ones are dropped about once a minute
            ctl.persist_query_log(n.is_multiple_of(12)).await;
        }
    })
}

/// One CSV cell. Cells that a spreadsheet would run as a formula (`=`, `+`, `-`, `@`) get a leading quote,
/// since a domain name or a device name comes from the network and is not trusted.
fn csv_cell(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

pub(super) fn to_csv(rows: &[serde_json::Value]) -> String {
    let mut out = String::from("time_utc,device,domain,type,result,ms,rule,answer\n");
    for r in rows {
        let t = r["ts"].as_i64().and_then(chrono_like).unwrap_or_default();
        let cells = [
            t,
            r["client"].as_str().unwrap_or("").to_string(),
            r["name"].as_str().unwrap_or("").to_string(),
            r["qtype"].as_str().unwrap_or("").to_string(),
            r["outcome"].as_str().unwrap_or("").to_string(),
            r["ms"].as_u64().map(|v| v.to_string()).unwrap_or_default(),
            r["rule"].as_str().unwrap_or("").to_string(),
            r["answer"].as_str().unwrap_or("").to_string(),
        ];
        out.push_str(&cells.iter().map(|c| csv_cell(c)).collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    out
}

/// Unix seconds as `YYYY-MM-DDTHH:MM:SSZ` (days-from-civil, no date library needed).
pub(super) fn chrono_like(t: i64) -> Option<String> {
    let days = t.div_euclid(86400);
    let secs = t.rem_euclid(86400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    Some(format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    ))
}

#[derive(Deserialize)]
struct ExportParams {
    format: Option<String>,
    client: Option<String>,
    q: Option<String>,
    outcome: Option<String>,
    limit: Option<usize>,
}

pub(super) fn routes() -> Router<Ctl> {
    Router::new()
        .route(
            "/api/v1/querylog/export",
            get(|State(c): State<Ctl>, Query(e): Query<ExportParams>| async move {
                let p = Params {
                    client: e.client,
                    q: e.q,
                    outcome: e.outcome,
                    before: None,
                    limit: e.limit.or(Some(5000)),
                    export: true,
                };
                let v = c.query_log_view(p).await?;
                let rows = v["entries"].as_array().cloned().unwrap_or_default();
                let csv = e.format.as_deref() != Some("json");
                let (ctype, name, body) = if csv {
                    ("text/csv; charset=utf-8", "aerolith-query-log.csv", to_csv(&rows))
                } else {
                    (
                        "application/json",
                        "aerolith-query-log.json",
                        serde_json::to_string(&rows).unwrap_or_default(),
                    )
                };
                Ok::<_, ApiError>((
                    [
                        (axum::http::header::CONTENT_TYPE, ctype.to_string()),
                        (axum::http::header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
                        (axum::http::header::CACHE_CONTROL, "no-store".to_string()),
                    ],
                    body,
                ))
            }),
        )
        .route(
            "/api/v1/querylog",
            get(|State(c): State<Ctl>, Query(p): Query<Params>| async move { c.query_log_view(p).await.map(Json) })
                .put(|State(c): State<Ctl>, Json(b): Json<Settings>| async move { c.set_query_log(b.mode, b.days).await.map(Json) })
                .delete(|State(c): State<Ctl>| async move { c.clear_query_log().await.map(Json) }),
        )
}

#[cfg(test)]
mod export_tests {
    use super::*;

    #[test]
    fn dates_are_utc_iso() {
        assert_eq!(chrono_like(0).as_deref(), Some("1970-01-01T00:00:00Z"));
        assert_eq!(chrono_like(1_797_776_485).as_deref(), Some("2026-12-20T14:21:25Z"));
        assert_eq!(chrono_like(951_782_400).as_deref(), Some("2000-02-29T00:00:00Z"));
    }

    #[test]
    fn csv_cells_cannot_run_as_formulas_or_break_rows() {
        assert_eq!(csv_cell("example.com"), "example.com");
        assert_eq!(csv_cell("=HYPERLINK(\"http://x\")"), "\"'=HYPERLINK(\"\"http://x\"\")\"");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("-cmd"), "'-cmd");
        let rows = vec![
            serde_json::json!({"ts": 0, "client": "192.168.1.5", "name": "ads.example", "qtype": "A", "outcome": "blocked", "ms": 0, "rule": "list, ads", "answer": null}),
        ];
        let csv = to_csv(&rows);
        assert_eq!(csv.lines().count(), 2);
        assert!(csv
            .lines()
            .nth(1)
            .unwrap()
            .starts_with("1970-01-01T00:00:00Z,192.168.1.5,ads.example,A,blocked,0,\"list, ads\","));
    }
}
