//! Changes made from the web interface: where DNS and the web interface listen, and blocklists
//! downloaded from the internet. Every change is validated before it is applied, stored in
//! `data_dir/settings.toml` and recorded in the change journal.
use aerolith_core::config::Config;
use aerolith_core::journal::{now_unix, ChangeStatus, NewChange};
use aerolith_core::settings::{RemoteList, Settings};
use aerolith_core::storage::Storage;
use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use dns_engine::{DnsServer, Resolver};
use filter_engine::FilterBuilder;
use serde::Deserialize;
use serde_json::json;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Exit status that asks systemd to start the service again (see `RestartForceExitStatus`).
pub const RESTART_EXIT_CODE: i32 = 75;
const MAX_LIST_BYTES: usize = 64 * 1024 * 1024;
const LIST_REFRESH_SECS: i64 = 24 * 3600;

/// Well-known public blocklists offered in the interface. Adding one downloads it on the spot.
pub const CATALOG: &[(&str, &str, &str, bool)] = &[
    (
        "AdGuard DNS filter",
        "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
        "Ads and trackers, made for DNS blocking",
        true,
    ),
    (
        "StevenBlack Unified hosts",
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        "Ads and malware, hosts format",
        false,
    ),
    (
        "HaGeZi Multi NORMAL",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt",
        "Ads, tracking, malware and scam, balanced",
        false,
    ),
    (
        "OISD small",
        "https://small.oisd.nl/",
        "Ads and trackers, very few false positives",
        false,
    ),
    (
        "HaGeZi Threat Intelligence",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt",
        "Malware, phishing and scam domains (large)",
        false,
    ),
];

pub struct Control {
    base: Config,
    data_dir: PathBuf,
    settings: parking_lot::Mutex<Settings>,
    /// Serialises changes so two browser tabs cannot interleave them.
    ops: tokio::sync::Mutex<()>,
    resolver: Arc<Resolver>,
    dns: tokio::sync::Mutex<(DnsServer, Vec<SocketAddr>)>,
    storage: Storage,
    info: Arc<parking_lot::RwLock<serde_json::Value>>,
    web_listen: SocketAddr,
    http: reqwest::Client,
}

#[derive(Debug)]
pub struct ApiError(StatusCode, String);
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}
fn bad(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, msg.into())
}
fn internal(e: impl std::fmt::Display) -> ApiError {
    ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

/// Builds the filter from the configuration's lists and the user's allow/deny entries.
pub fn build_filter(cfg: &Config) -> filter_engine::Filter {
    let mut b = FilterBuilder::new()
        .user_allow(cfg.filter.allow.iter().map(String::as_str))
        .user_deny(cfg.filter.deny.iter().map(String::as_str));
    for e in b.errors() {
        tracing::warn!("{e}");
    }
    for l in cfg.filter.lists.iter().filter(|l| l.enabled) {
        match std::fs::read_to_string(&l.path) {
            Ok(text) => {
                let r = b.add_list(&l.name, &text);
                tracing::info!(list = %l.name, rules = r.rules, duplicates = r.duplicates, malformed = r.malformed, unsupported = r.unsupported, "loaded blocklist");
            }
            Err(e) => tracing::warn!(list = %l.name, path = %l.path.display(), error = %e, "cannot read blocklist; skipped"),
        }
    }
    b.build()
}

/// Addresses of this machine's network interfaces (loopback and IPv6 link-local excluded).
pub fn interfaces() -> Vec<(String, IpAddr)> {
    let mut v: Vec<(String, IpAddr)> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| !i.is_loopback())
        .map(|i| (i.name.clone(), i.ip()))
        .filter(|(_, ip)| match ip {
            IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) != 0xfe80,
            IpAddr::V4(_) => true,
        })
        .collect();
    v.sort_by(|a, b| (a.1.is_ipv6(), &a.0, a.1).cmp(&(b.1.is_ipv6(), &b.0, b.1)));
    v.dedup();
    v
}

impl Control {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        base: Config,
        settings: Settings,
        resolver: Arc<Resolver>,
        dns: DnsServer,
        dns_listen: Vec<SocketAddr>,
        storage: Storage,
        info: Arc<parking_lot::RwLock<serde_json::Value>>,
        web_listen: SocketAddr,
    ) -> anyhow::Result<Arc<Self>> {
        let http = reqwest::Client::builder()
            .user_agent(concat!("AEROLITH/", env!("CARGO_PKG_VERSION"), " (blocklist updater)"))
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120))
            .https_only(true)
            .dns_resolver(Arc::new(OwnResolver(resolver.clone())))
            .build()?;
        Ok(Arc::new(Self {
            data_dir: base.storage.data_dir.clone(),
            base,
            settings: parking_lot::Mutex::new(settings),
            ops: tokio::sync::Mutex::new(()),
            resolver,
            dns: tokio::sync::Mutex::new((dns, dns_listen)),
            storage,
            info,
            web_listen,
            http,
        }))
    }

    pub async fn shutdown(&self) {
        self.dns.lock().await.0.shutdown();
    }

    fn journal(&self, component: &str, action: &str, reason: &str, prev: Option<&str>, new: Option<&str>) {
        if let Err(e) = self.storage.record_change(
            NewChange {
                component,
                action,
                reason,
                previous_state: prev,
                new_state: new,
            },
            ChangeStatus::Applied,
        ) {
            tracing::warn!(error = %e, "could not record change in the journal");
        }
    }

    /// Validates `next` against the configuration file and stores it.
    fn commit(&self, next: Settings) -> Result<Config, ApiError> {
        let cfg = next.apply(&self.base).map_err(|e| bad(e.to_string()))?;
        next.save(&self.data_dir).map_err(internal)?;
        *self.settings.lock() = next;
        Ok(cfg)
    }

    async fn rebuild_filter(&self) {
        let cfg = self.settings.lock().apply(&self.base).unwrap_or_else(|_| self.base.clone());
        match tokio::task::spawn_blocking(move || build_filter(&cfg)).await {
            Ok(f) => self.resolver.swap_filter(f),
            Err(e) => tracing::error!(error = %e, "rebuilding the filter failed"),
        }
    }

    // ----- DNS listen addresses (applied live) -----

    async fn set_dns_listen(&self, listen: Vec<SocketAddr>) -> Result<serde_json::Value, ApiError> {
        if listen.is_empty() {
            return Err(bad("choose at least one address"));
        }
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        next.dns_listen = Some(listen.clone());
        next.apply(&self.base).map_err(|e| bad(e.to_string()))?;

        let mut dns = self.dns.lock().await;
        let previous = dns.1.clone();
        if previous == listen {
            return Ok(json!({ "ok": true, "listen": listen }));
        }
        dns.0.shutdown();
        // Aborted tasks release their sockets asynchronously: retry the bind briefly.
        let started = start_with_retry(&self.resolver, &listen).await;
        let server = match started {
            Ok(s) => s,
            Err(e) => {
                let back = start_with_retry(&self.resolver, &previous).await.map_err(|e2| {
                    internal(format!(
                        "could not listen on the new addresses ({e}) nor go back to the previous ones ({e2})"
                    ))
                })?;
                dns.0 = back;
                return Err(bad(format!(
                    "could not listen on those addresses: {e}. The previous addresses are still in use."
                )));
            }
        };
        dns.0 = server;
        dns.1 = listen.clone();
        drop(dns);
        self.commit(next)?;
        self.info.write()["dns_listen"] = json!(listen);
        let (p, n) = (fmt_addrs(&previous), fmt_addrs(&listen));
        self.journal("settings", "set_dns_listen", "changed in the web interface", Some(&p), Some(&n));
        tracing::info!(from = %p, to = %n, "DNS listen addresses changed");
        Ok(json!({ "ok": true, "listen": listen }))
    }

    // ----- web interface address (applied by restarting the service) -----

    async fn set_web_listen(&self, addr: SocketAddr) -> Result<serde_json::Value, ApiError> {
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        next.web_listen = Some(addr);
        let cfg = next.apply(&self.base).map_err(|e| bad(e.to_string()))?;
        if addr != self.web_listen {
            if let Err(e) = std::net::TcpListener::bind(addr) {
                let ours = e.kind() == std::io::ErrorKind::AddrInUse && addr.port() == self.web_listen.port();
                if !ours {
                    return Err(bad(format!("cannot listen on {addr}: {e}")));
                }
            }
        }
        self.commit(next)?;
        self.journal(
            "settings",
            "set_web_listen",
            "changed in the web interface; the service restarts to apply it",
            Some(&self.web_listen.to_string()),
            Some(&addr.to_string()),
        );
        tracing::warn!(%addr, "web interface address changed: restarting the service");
        tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            std::process::exit(RESTART_EXIT_CODE);
        });
        let scheme = if cfg.api.tls == aerolith_core::config::TlsMode::Off {
            "http"
        } else {
            "https"
        };
        Ok(json!({ "ok": true, "restarting": true, "scheme": scheme, "listen": addr }))
    }

    // ----- blocklists -----

    async fn add_list(&self, name: String, url: String) -> Result<serde_json::Value, ApiError> {
        let url = url.trim().to_string();
        let parsed = reqwest::Url::parse(&url).map_err(|_| bad("enter a full address starting with https://"))?;
        if parsed.scheme() != "https" {
            return Err(bad(
                "only https:// addresses are accepted, so the list cannot be altered on the way",
            ));
        }
        let name = if name.trim().is_empty() {
            parsed.host_str().unwrap_or("list").to_string()
        } else {
            name.trim().chars().take(80).collect()
        };
        let _op = self.ops.lock().await;
        if self.settings.lock().lists.iter().any(|l| l.url == url) {
            return Err(bad("this list is already added"));
        }
        let mut list = RemoteList {
            id: format!("{:08x}", rand::random::<u32>()),
            name,
            url,
            enabled: true,
            updated_unix: None,
            last_attempt_unix: None,
            rules: None,
            last_error: None,
        };
        let report = self.download(&mut list).await.map_err(bad)?;
        let mut next = self.settings.lock().clone();
        next.lists.push(list.clone());
        self.commit(next)?;
        self.rebuild_filter().await;
        self.journal(
            "blocklists",
            "add_list",
            &format!("added “{}” in the web interface", list.name),
            None,
            Some(&list.url),
        );
        Ok(json!({ "ok": true, "list": list, "report": report }))
    }

    async fn set_list_enabled(&self, id: &str, enabled: bool) -> Result<serde_json::Value, ApiError> {
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        let l = next
            .lists
            .iter_mut()
            .find(|l| l.id == id)
            .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no such list".into()))?;
        l.enabled = enabled;
        let name = l.name.clone();
        self.commit(next)?;
        self.rebuild_filter().await;
        self.journal(
            "blocklists",
            if enabled { "enable_list" } else { "disable_list" },
            &format!("“{name}” in the web interface"),
            None,
            None,
        );
        Ok(json!({ "ok": true }))
    }

    async fn remove_list(&self, id: &str) -> Result<serde_json::Value, ApiError> {
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        let pos = next
            .lists
            .iter()
            .position(|l| l.id == id)
            .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no such list".into()))?;
        let l = next.lists.remove(pos);
        self.commit(next)?;
        let f = l.file(&self.data_dir);
        let _ = std::fs::remove_file(&f);
        let _ = std::fs::remove_file(f.with_extension("prev.txt"));
        self.rebuild_filter().await;
        self.journal(
            "blocklists",
            "remove_list",
            &format!("removed “{}” in the web interface", l.name),
            Some(&l.url),
            None,
        );
        Ok(json!({ "ok": true }))
    }

    /// Downloads every enabled list (or only stale ones). A failed download keeps the previous copy.
    pub async fn refresh_lists(&self, only_stale: bool) -> serde_json::Value {
        let _op = self.ops.lock().await;
        let now = now_unix();
        let mut lists = self.settings.lock().lists.clone();
        let mut results = vec![];
        let mut changed = false;
        for l in lists.iter_mut().filter(|l| l.enabled) {
            let stale = l.updated_unix.is_none_or(|t| now - t >= LIST_REFRESH_SECS) || !l.file(&self.data_dir).exists();
            if only_stale && !stale {
                continue;
            }
            changed = true;
            match self.download(l).await {
                Ok(r) => results.push(json!({ "id": l.id, "name": l.name, "ok": true, "rules": r.rules })),
                Err(e) => {
                    tracing::warn!(list = %l.name, error = %e, "blocklist update failed; keeping the previous copy");
                    results.push(json!({ "id": l.id, "name": l.name, "ok": false, "error": e }));
                }
            }
        }
        if changed {
            let mut next = self.settings.lock().clone();
            for l in &lists {
                if let Some(t) = next.lists.iter_mut().find(|x| x.id == l.id) {
                    *t = l.clone();
                }
            }
            if let Err(e) = self.commit(next) {
                tracing::error!(error = ?e, "could not save list status");
            }
            self.rebuild_filter().await;
        }
        json!({ "ok": true, "results": results })
    }

    /// Downloads and validates one list; on success replaces the file and keeps the previous good copy.
    async fn download(&self, l: &mut RemoteList) -> Result<filter_engine::parse::ParseReport, String> {
        l.last_attempt_unix = Some(now_unix());
        let res = self.fetch_and_validate(&l.url).await;
        match res {
            Ok((text, report)) => {
                let file = l.file(&self.data_dir);
                if let Err(e) = write_list(&file, &text) {
                    l.last_error = Some(format!("could not save the list: {e}"));
                    return Err(l.last_error.clone().unwrap_or_default());
                }
                l.updated_unix = Some(now_unix());
                l.rules = Some(report.rules);
                l.last_error = None;
                tracing::info!(list = %l.name, rules = report.rules, "blocklist downloaded");
                Ok(report)
            }
            Err(e) => {
                l.last_error = Some(e.clone());
                Err(e)
            }
        }
    }

    async fn fetch_and_validate(&self, url: &str) -> Result<(String, filter_engine::parse::ParseReport), String> {
        let mut resp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| format!("download failed: {}", root_cause(&e)))?;
        if !resp.status().is_success() {
            return Err(format!("the server answered {}", resp.status()));
        }
        let mut body: Vec<u8> = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("download interrupted: {}", root_cause(&e)))?
        {
            if body.len() + chunk.len() > MAX_LIST_BYTES {
                return Err("the list is larger than 64 MiB".into());
            }
            body.extend_from_slice(&chunk);
        }
        let text = String::from_utf8_lossy(&body).into_owned();
        if text.trim_start().starts_with('<') {
            return Err("the address returned a web page, not a blocklist".into());
        }
        let t2 = text.clone();
        let report = tokio::task::spawn_blocking(move || filter_engine::parse::parse_list(&t2).1)
            .await
            .map_err(|e| e.to_string())?;
        if report.rules == 0 {
            return Err(format!(
                "no blocking rules found in {} lines; is this a DNS blocklist?",
                report.lines
            ));
        }
        if report.malformed > report.rules {
            return Err(format!(
                "{} of {} lines are not valid rules; the list was not used",
                report.malformed, report.lines
            ));
        }
        Ok((text, report))
    }

    fn settings_view(&self) -> serde_json::Value {
        let s = self.settings.lock().clone();
        let effective = s.apply(&self.base).unwrap_or_else(|_| self.base.clone());
        let ifs: Vec<_> = interfaces().into_iter().map(|(n, ip)| json!({ "name": n, "ip": ip })).collect();
        let remote: std::collections::HashSet<PathBuf> = s.lists.iter().map(|l| l.file(&self.data_dir)).collect();
        let local: Vec<_> = self
            .base
            .filter
            .lists
            .iter()
            .filter(|l| !remote.contains(&l.path))
            .map(|l| json!({ "name": l.name, "path": l.path, "enabled": l.enabled }))
            .collect();
        let catalog: Vec<_> = CATALOG
            .iter()
            .map(|(n, u, d, rec)| json!({ "name": n, "url": u, "description": d, "recommended": rec, "added": s.lists.iter().any(|l| l.url == *u) }))
            .collect();
        json!({
            "dns_listen": effective.dns.listen,
            "dns_listen_file": self.base.dns.listen,
            "web_listen": self.web_listen,
            "web_listen_saved": effective.api.listen,
            "web_listen_file": self.base.api.listen,
            "tls": effective.api.tls,
            "interfaces": ifs,
            "lists": s.lists,
            "local_lists": local,
            "catalog": catalog,
            "settings_file": Settings::path(&self.data_dir),
        })
    }
}

fn fmt_addrs(a: &[SocketAddr]) -> String {
    a.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ")
}

fn root_cause(e: &(dyn std::error::Error + 'static)) -> String {
    let mut cur: &dyn std::error::Error = e;
    while let Some(s) = cur.source() {
        cur = s;
    }
    if cur.to_string() == e.to_string() {
        e.to_string()
    } else {
        format!("{e} ({cur})")
    }
}

async fn start_with_retry(resolver: &Arc<Resolver>, listen: &[SocketAddr]) -> std::io::Result<DnsServer> {
    let mut last = None;
    for _ in 0..20 {
        match DnsServer::start(resolver.clone(), listen).await {
            Ok(s) => return Ok(s),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                last = Some(e);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("bind failed")))
}

fn write_list(file: &Path, text: &str) -> std::io::Result<()> {
    if let Some(d) = file.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = file.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    if file.exists() {
        // Keep the last known good copy.
        let _ = std::fs::rename(file, file.with_extension("prev.txt"));
    }
    std::fs::rename(&tmp, file)
}

/// Resolves the blocklist hosts through AEROLITH's own upstreams, so downloads work even when the
/// machine's system resolver is not configured. Falls back to the system resolver.
struct OwnResolver(Arc<Resolver>);

impl reqwest::dns::Resolve for OwnResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let r = self.0.clone();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let mut addrs: Vec<SocketAddr> = vec![];
            for t in [hickory_proto::rr::RecordType::A, hickory_proto::rr::RecordType::AAAA] {
                addrs.extend(lookup(&r, &host, t).await.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            }
            if addrs.is_empty() {
                addrs = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

async fn lookup(r: &Resolver, host: &str, t: hickory_proto::rr::RecordType) -> Vec<IpAddr> {
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RData};
    let Ok(name) = Name::from_ascii(format!("{host}.")) else {
        return vec![];
    };
    let mut m = Message::new();
    m.set_id(rand::random())
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true)
        .add_query(Query::query(name, t));
    let (resp, _) = r.handle(&m).await;
    resp.answers()
        .iter()
        .filter_map(|rec| match rec.data() {
            RData::A(a) => Some(IpAddr::V4(a.0)),
            RData::AAAA(a) => Some(IpAddr::V6(a.0)),
            _ => None,
        })
        .filter(|ip| !ip.is_unspecified() && !ip.is_loopback())
        .collect()
}

// ----- HTTP routes (behind the login guard) -----

type Ctl = Arc<Control>;

#[derive(Deserialize)]
struct DnsBody {
    listen: Vec<SocketAddr>,
}
#[derive(Deserialize)]
struct WebBody {
    listen: SocketAddr,
}
#[derive(Deserialize)]
struct AddBody {
    #[serde(default)]
    name: String,
    url: String,
}
#[derive(Deserialize)]
struct EnableBody {
    enabled: bool,
}

pub fn routes(ctl: Ctl, app: shared_api::AppState) -> Router {
    Router::new()
        .route(
            "/api/v1/settings",
            get(|State(c): State<Ctl>| async move { Json(c.settings_view()) }),
        )
        .route(
            "/api/v1/settings/dns",
            put(|State(c): State<Ctl>, Json(b): Json<DnsBody>| async move { c.set_dns_listen(b.listen).await.map(Json) }),
        )
        .route(
            "/api/v1/settings/web",
            put(|State(c): State<Ctl>, Json(b): Json<WebBody>| async move { c.set_web_listen(b.listen).await.map(Json) }),
        )
        .route(
            "/api/v1/lists",
            post(|State(c): State<Ctl>, Json(b): Json<AddBody>| async move { c.add_list(b.name, b.url).await.map(Json) }),
        )
        .route(
            "/api/v1/lists/refresh",
            post(|State(c): State<Ctl>| async move { Json(c.refresh_lists(false).await) }),
        )
        .route(
            "/api/v1/lists/{id}",
            put(
                |State(c): State<Ctl>, UrlPath(id): UrlPath<String>, Json(b): Json<EnableBody>| async move {
                    c.set_list_enabled(&id, b.enabled).await.map(Json)
                },
            )
            .delete(|State(c): State<Ctl>, UrlPath(id): UrlPath<String>| async move { c.remove_list(&id).await.map(Json) }),
        )
        .with_state(ctl)
        .route_layer(axum::middleware::from_fn_with_state(app, shared_api::auth::guard))
}

/// Updates lists that were never downloaded or are older than a day; checks hourly.
pub fn spawn_list_updater(ctl: Ctl) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(30)).await;
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tick.tick().await;
            let r = ctl.refresh_lists(true).await;
            if r["results"].as_array().is_some_and(|a| !a.is_empty()) {
                tracing::info!(results = %r["results"], "scheduled blocklist update");
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aerolith_core::settings::lists_dir;

    #[test]
    fn list_file_keeps_previous_copy() {
        let d = tempfile::tempdir().unwrap();
        let f = lists_dir(d.path()).join("x.txt");
        write_list(&f, "0.0.0.0 a.test\n").unwrap();
        write_list(&f, "0.0.0.0 b.test\n").unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "0.0.0.0 b.test\n");
        assert_eq!(std::fs::read_to_string(f.with_extension("prev.txt")).unwrap(), "0.0.0.0 a.test\n");
    }

    #[test]
    fn catalog_uses_https() {
        assert!(CATALOG.iter().all(|(_, u, _, _)| u.starts_with("https://")));
        assert_eq!(CATALOG.iter().filter(|c| c.3).count(), 1, "exactly one list is preselected");
    }
}
