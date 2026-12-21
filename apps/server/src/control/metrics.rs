//! Prometheus text metrics at `/api/v1/metrics`. It sits behind the normal login guard, so a
//! monitoring system uses a read-only API token (Settings → Account → API tokens).
use super::{Control, Ctl};
use axum::extract::State;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use std::fmt::Write;

impl Control {
    fn metrics_text(&self) -> String {
        let s = self.resolver.stats();
        let mut o = String::new();
        let mut c = |name: &str, help: &str, kind: &str, v: f64| {
            let _ = writeln!(o, "# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {v}");
        };
        c("aerolith_queries_total", "DNS queries received", "counter", s.queries as f64);
        c("aerolith_blocked_total", "Queries blocked by filters", "counter", s.blocked as f64);
        c(
            "aerolith_cache_hits_total",
            "Queries answered from cache",
            "counter",
            s.cache_hits as f64,
        );
        c(
            "aerolith_forwarded_total",
            "Queries sent to a resolver",
            "counter",
            s.forwarded as f64,
        );
        c(
            "aerolith_upstream_failures_total",
            "Queries no resolver could answer",
            "counter",
            s.upstream_failures as f64,
        );
        c(
            "aerolith_overload_dropped_total",
            "Datagrams dropped because too many queries were being answered at once",
            "counter",
            s.overload_dropped as f64,
        );
        c(
            "aerolith_rate_limited_total",
            "Queries dropped by the per-device limit",
            "counter",
            s.rate_limited as f64,
        );
        c(
            "aerolith_blocked_domains",
            "Domains in the active blocklists",
            "gauge",
            self.resolver.filter().blocked_domains() as f64,
        );
        c(
            "aerolith_uptime_seconds",
            "Seconds since the service started",
            "gauge",
            self.started.elapsed().as_secs() as f64,
        );
        let ups = self.resolver.upstreams().status();
        let _ = writeln!(
            o,
            "# HELP aerolith_upstream_healthy 1 when the resolver is answering\n# TYPE aerolith_upstream_healthy gauge"
        );
        for u in &ups {
            let _ = writeln!(
                o,
                "aerolith_upstream_healthy{{name=\"{}\"}} {}",
                u.name.replace(['\\', '"', '\n'], "_"),
                u.healthy as u8
            );
        }
        let _ = writeln!(
            o,
            "# HELP aerolith_upstream_latency_ms Average answer time of the resolver\n# TYPE aerolith_upstream_latency_ms gauge"
        );
        for u in ups.iter().filter(|u| u.avg_latency_ms.is_some()) {
            let _ = writeln!(
                o,
                "aerolith_upstream_latency_ms{{name=\"{}\"}} {:.2}",
                u.name.replace(['\\', '"', '\n'], "_"),
                u.avg_latency_ms.unwrap_or(0.0)
            );
        }
        o
    }
}

pub(super) fn routes() -> Router<Ctl> {
    Router::new().route(
        "/api/v1/metrics",
        get(
            |State(c): State<Ctl>| async move { ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], c.metrics_text()).into_response() },
        ),
    )
}
