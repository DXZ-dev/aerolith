//! Local DNS: your own names, forwarded domains and safe search (see `dns_engine::local`).
use super::{bad, ApiError, Control, Ctl};
use aerolith_core::settings::{clean_domain, clean_rewrite_name, parse_server, Forward, Rewrite};
use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use dns_engine::local::{Forward as EngForward, LocalDns, Rewrite as EngRewrite, Target};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct Body {
    rewrites: Vec<Rewrite>,
    forwards: Vec<Forward>,
    safe_search: bool,
}

impl Control {
    /// Builds the engine's view from the saved settings and hands it to the resolver.
    pub(super) fn apply_local(&self) {
        let s = self.settings.lock();
        let mut l = LocalDns::default();
        for r in &s.rewrites {
            let (Some(name), target) = (clean_rewrite_name(&r.name), r.target.trim()) else {
                continue;
            };
            let target = match target.parse::<std::net::IpAddr>() {
                Ok(ip) => Target::Ip(ip),
                Err(_) => match clean_domain(target) {
                    Some(t) => Target::Cname(t),
                    None => continue,
                },
            };
            l.rewrites.push(EngRewrite { name, target });
        }
        for f in &s.forwards {
            if let (Some(domain), Some(server)) = (clean_domain(&f.domain), parse_server(&f.server)) {
                l.forwards.push(EngForward { domain, server });
            }
        }
        // Your own names come first, so they can override a safe-search name if you want to.
        if s.safe_search.unwrap_or(false) {
            l = l.with_safe_search();
        }
        drop(s);
        self.resolver.set_local(l);
    }

    fn local_view(&self) -> serde_json::Value {
        let s = self.settings.lock();
        json!({ "rewrites": s.rewrites, "forwards": s.forwards, "safe_search": s.safe_search.unwrap_or(false), "safe_search_engines": ["Google", "Bing", "YouTube", "DuckDuckGo"] })
    }

    async fn set_local(&self, b: Body) -> Result<serde_json::Value, ApiError> {
        let rewrites: Vec<Rewrite> = b
            .rewrites
            .into_iter()
            .map(|r| Rewrite {
                name: clean_rewrite_name(&r.name).unwrap_or(r.name),
                target: r.target.trim().to_ascii_lowercase(),
            })
            .collect();
        let forwards: Vec<Forward> = b
            .forwards
            .into_iter()
            .map(|f| Forward {
                domain: clean_domain(&f.domain).unwrap_or(f.domain),
                server: f.server.trim().to_string(),
            })
            .collect();
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        let before = format!(
            "{} names, {} forwards, safe search {}",
            next.rewrites.len(),
            next.forwards.len(),
            next.safe_search.unwrap_or(false)
        );
        next.rewrites = rewrites;
        next.forwards = forwards;
        next.safe_search = Some(b.safe_search);
        let after = format!(
            "{} names, {} forwards, safe search {}",
            next.rewrites.len(),
            next.forwards.len(),
            b.safe_search
        );
        self.commit(next).map_err(|e| bad(e.1))?;
        self.apply_local();
        self.journal(
            "local_dns",
            "set_local_dns",
            "edited in the web interface",
            Some(&before),
            Some(&after),
        );
        Ok(json!({ "ok": true }))
    }
}

pub(super) fn routes() -> Router<Ctl> {
    Router::new().route(
        "/api/v1/local-dns",
        get(|State(c): State<Ctl>| async move { Json(c.local_view()) })
            .put(|State(c): State<Ctl>, Json(b): Json<Body>| async move { c.set_local(b).await.map(Json) }),
    )
}
