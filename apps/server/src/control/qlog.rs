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
        let limit = p.limit.unwrap_or(100).clamp(1, 500);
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

pub(super) fn routes() -> Router<Ctl> {
    Router::new().route(
        "/api/v1/querylog",
        get(|State(c): State<Ctl>, Query(p): Query<Params>| async move { c.query_log_view(p).await.map(Json) })
            .put(|State(c): State<Ctl>, Json(b): Json<Settings>| async move { c.set_query_log(b.mode, b.days).await.map(Json) })
            .delete(|State(c): State<Ctl>| async move { c.clear_query_log().await.map(Json) }),
    )
}
