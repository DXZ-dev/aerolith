//! Embedded web administration interface (static files compiled into the binary).
use axum::http::{header, HeaderValue, Request};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;

const INDEX: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const I18N_JS: &str = include_str!("../web/i18n.js");
const APP_CSS: &str = include_str!("../web/app.css");
const UX_JS: &str = include_str!("../web/ux.js");
const UX_CSS: &str = include_str!("../web/ux.css");
const LOGO: &str = include_str!("../web/logo.svg");

/// Developer aid: with AEROLITH_WEB_DIR set, the interface files are read from that folder on every
/// request, so a design change shows after a reload without rebuilding.
fn dev_file(name: &str) -> Option<String> {
    let dir = std::env::var_os("AEROLITH_WEB_DIR")?;
    std::fs::read_to_string(std::path::Path::new(&dir).join(name)).ok()
}

fn asset_named(name: &'static str, body: &'static str, ctype: &'static str) -> Response {
    match dev_file(name) {
        Some(text) => ([(header::CONTENT_TYPE, ctype), (header::CACHE_CONTROL, "no-store")], text).into_response(),
        None => asset(body, ctype),
    }
}

fn asset(body: &'static str, ctype: &'static str) -> Response {
    ([(header::CONTENT_TYPE, ctype), (header::CACHE_CONTROL, "no-cache")], body).into_response()
}

pub fn routes() -> Router {
    Router::new()
        .route("/", get(|| async { asset_named("index.html", INDEX, "text/html; charset=utf-8") }))
        .route(
            "/app.js",
            get(|| async { asset_named("app.js", APP_JS, "text/javascript; charset=utf-8") }),
        )
        .route(
            "/i18n.js",
            get(|| async { asset_named("i18n.js", I18N_JS, "text/javascript; charset=utf-8") }),
        )
        .route(
            "/ux.js",
            get(|| async { asset_named("ux.js", UX_JS, "text/javascript; charset=utf-8") }),
        )
        .route(
            "/ux.css",
            get(|| async { asset_named("ux.css", UX_CSS, "text/css; charset=utf-8") }),
        )
        .route("/logo.svg", get(|| async { asset(LOGO, "image/svg+xml") }))
        .route("/favicon.svg", get(|| async { asset(LOGO, "image/svg+xml") }))
        .route(
            "/app.css",
            get(|| async { asset_named("app.css", APP_CSS, "text/css; charset=utf-8") }),
        )
}

/// Security headers for every response (UI and API). The UI loads nothing from other origins.
pub async fn security_headers(req: Request<axum::body::Body>, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    let set = |h: &mut axum::http::HeaderMap, k: &'static str, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    set(
        h,
        "content-security-policy",
        "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    );
    set(h, "x-content-type-options", "nosniff");
    set(h, "x-frame-options", "DENY");
    set(h, "referrer-policy", "no-referrer");
    res
}

/// Rejects clients outside private networks (see `tls::is_private_client`).
pub async fn private_clients_only(req: Request<axum::body::Body>, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip());
    if let Some(ip) = peer {
        if !crate::tls::is_private_client(ip) {
            tracing::warn!(%ip, "rejected web/API client outside private networks");
            return (
                axum::http::StatusCode::FORBIDDEN,
                "AEROLITH accepts administration only from private networks (api.allow_public_clients = false)",
            )
                .into_response();
        }
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    #[test]
    fn ui_references_only_local_assets() {
        // Ways a page can load something from another host. (Plain text such as an example
        // address in a placeholder is fine; the CSP `default-src 'self'` enforces this as well.)
        let loaders = [
            "src=\"http",
            "href=\"http",
            "url(http",
            "url(\"http",
            "url('http",
            "@import",
            "fetch(\"http",
            "fetch('http",
            "fetch(`http",
            "import(\"http",
        ];
        for f in [super::INDEX, super::APP_JS, super::I18N_JS, super::APP_CSS] {
            for l in loaders {
                assert!(!f.contains(l), "web UI must not load external resources ({l})");
            }
        }
        assert!(super::APP_JS.contains("fetch(\"/api/v1\""), "API calls stay on this origin");
    }
}
