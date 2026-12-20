//! Protection options: how blocked names are answered, and the per-device query limit.
use super::{bad, ApiError, Control, Ctl};
use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct Body {
    block_mode: Option<String>,
    rate_limit_qps: Option<u32>,
    secure_dns_check: Option<bool>,
}

impl Control {
    pub(super) fn apply_protect(&self) {
        let s = self.settings.lock();
        self.resolver.set_block_mode(s.nx_block(&self.base));
        self.resolver.set_rate_limit(s.rate_limit());
        self.resolver.set_secure_dns_check(s.secure_dns_check_on());
        // Sized to this machine (CPUs, usable memory), detected at start.
        self.resolver
            .query_log()
            .set_capacity(crate::hardware::current(&self.data_dir).1.query_log_entries);
    }

    fn protect_view(&self) -> serde_json::Value {
        let s = self.settings.lock();
        json!({ "block_mode": if s.nx_block(&self.base) { "nxdomain" } else { "null_ip" }, "rate_limit_qps": s.rate_limit(), "secure_dns_check": s.secure_dns_check_on(), "rate_limited": self.resolver.stats().rate_limited })
    }

    async fn set_protect(&self, b: Body) -> Result<serde_json::Value, ApiError> {
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        let before = format!(
            "{} / {} qps",
            if next.nx_block(&self.base) { "nxdomain" } else { "null_ip" },
            next.rate_limit()
        );
        if let Some(m) = b.block_mode {
            if !matches!(m.as_str(), "null_ip" | "nxdomain") {
                return Err(bad("block mode must be null_ip or nxdomain"));
            }
            next.block_mode = Some(m);
        }
        if let Some(c) = b.secure_dns_check {
            next.secure_dns_check = Some(c);
        }
        if let Some(q) = b.rate_limit_qps {
            next.rate_limit_qps = Some(q);
        }
        let after = format!(
            "{} / {} qps",
            if next.nx_block(&self.base) { "nxdomain" } else { "null_ip" },
            next.rate_limit()
        );
        self.commit(next)?;
        self.apply_protect();
        // answers already cached are unaffected: blocked names are never cached
        self.journal(
            "dns",
            "set_protection_options",
            "changed in the web interface",
            Some(&before),
            Some(&after),
        );
        Ok(json!({ "ok": true }))
    }
}

pub(super) fn routes() -> Router<Ctl> {
    Router::new().route(
        "/api/v1/settings/protection",
        get(|State(c): State<Ctl>| async move { Json(c.protect_view()) })
            .put(|State(c): State<Ctl>, Json(b): Json<Body>| async move { c.set_protect(b).await.map(Json) }),
    )
}
