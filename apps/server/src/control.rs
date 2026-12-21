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
/// The lists the one-click threat protection turns on (names in [`CATALOG`]).
pub const THREAT_SET: &[&str] = &[
    "Phishing Army",
    "HaGeZi Threat Intelligence",
    "HaGeZi Fake (scam shops and sites)",
    "HaGeZi Spam TLDs",
];

pub const CATALOG: &[(&str, &str, &str, bool, &str)] = &[
    (
        "DNS ads and trackers filter",
        "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
        "Ads and trackers, made for DNS blocking",
        true,
        "ads",
    ),
    (
        "StevenBlack Unified hosts",
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        "Ads and malware, hosts format",
        false,
        "ads",
    ),
    (
        "HaGeZi Multi NORMAL",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt",
        "Ads, tracking, malware and scam, balanced",
        false,
        "ads",
    ),
    (
        "OISD small",
        "https://small.oisd.nl/",
        "Ads and trackers, very few false positives",
        false,
        "ads",
    ),
    (
        "HaGeZi Threat Intelligence",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt",
        "Malware, phishing and scam domains (large)",
        false,
        "malware",
    ),
    (
        "Phishing Army",
        "https://phishing.army/download/phishing_army_blocklist.txt",
        "Known phishing domains",
        false,
        "phishing",
    ),
    (
        "HaGeZi Spam TLDs",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/spam-tlds-adblock.txt",
        "Top-level domains that are mostly used for spam and abuse",
        false,
        "malware",
    ),
    (
        "HaGeZi Fake (scam shops and sites)",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/fake.txt",
        "Fake stores and scam sites",
        false,
        "scam",
    ),
    (
        "StevenBlack Adult",
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts",
        "Adult sites (about 77,000 domains)",
        false,
        "adult",
    ),
    (
        "StevenBlack Gambling",
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-only/hosts",
        "Gambling and betting sites",
        false,
        "gambling",
    ),
    (
        "StevenBlack Social",
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social-only/hosts",
        "Social networks (blocks them for everyone on the network)",
        false,
        "social",
    ),
    (
        "NoCoin",
        "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt",
        "Browser cryptocurrency miners",
        false,
        "cryptomining",
    ),
    (
        "HaGeZi Windows/Office telemetry",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.winoffice.txt",
        "Windows and Office telemetry (may disable some Microsoft features)",
        false,
        "telemetry",
    ),
    (
        "HaGeZi DNS/VPN/proxy bypass",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/doh-vpn-proxy-bypass.txt",
        "Blocks public encrypted-DNS, VPN and proxy hosts so devices cannot go around AEROLITH (also stops VPN apps)",
        false,
        "bypass",
    ),
];

/// Public resolvers offered for benchmarking and adding (plain DNS over UDP/TCP).
/// Resolvers the automatic selection may choose by itself: they answer without filtering of their
/// own (Quad9 only refuses known-malicious domains), so every block stays explainable by AEROLITH.
const AUTO_CANDIDATES: &[&str] = &[
    "1.1.1.1:53",
    "1.0.0.1:53",
    "8.8.8.8:53",
    "8.8.4.4:53",
    "9.9.9.9:53",
    "208.67.222.222:53",
];
/// Encrypted variants of the automatic candidates: (name, address, protocol, certificate name, DoH path).
const ENCRYPTED_CATALOG: &[(&str, &str, &str, &str, &str)] = &[
    ("Cloudflare (DoT)", "1.1.1.1:853", "dot", "cloudflare-dns.com", ""),
    ("Cloudflare 2 (DoT)", "1.0.0.1:853", "dot", "cloudflare-dns.com", ""),
    ("Google (DoT)", "8.8.8.8:853", "dot", "dns.google", ""),
    ("Google 2 (DoT)", "8.8.4.4:853", "dot", "dns.google", ""),
    ("Quad9 (DoT)", "9.9.9.9:853", "dot", "dns.quad9.net", ""),
    ("Cloudflare (DoH)", "1.1.1.1:443", "doh", "cloudflare-dns.com", "/dns-query"),
    ("Google (DoH)", "8.8.8.8:443", "doh", "dns.google", "/dns-query"),
    ("OpenDNS (DoH)", "208.67.222.222:443", "doh", "doh.opendns.com", "/dns-query"),
];

/// True when plain DNS to well-known validating public resolvers (Cloudflare, Google, Quad9) fails
/// the DNSSEC test while an encrypted connection to the same providers passes it: something on the
/// network is answering port-53 queries in their place (typically the router or the provider).
/// Plain-DNS timings are then the interceptor's, not the resolvers', so they cannot be compared.
pub fn plain_dns_intercepted(res: &[dns_engine::bench::BenchResult]) -> bool {
    const KNOWN: &[&str] = &["1.1.1.1:53", "1.0.0.1:53", "8.8.8.8:53", "8.8.4.4:53", "9.9.9.9:53"];
    let plain_fails = res
        .iter()
        .any(|r| !r.protocol.encrypted() && KNOWN.contains(&r.address.to_string().as_str()) && r.dnssec == Some(false));
    let encrypted_ok = res.iter().any(|r| r.protocol.encrypted() && r.dnssec == Some(true));
    plain_fails && encrypted_ok
}

fn encrypted_catalog() -> Vec<aerolith_core::config::UpstreamConfig> {
    use aerolith_core::config::{UpstreamConfig, UpstreamProtocol};
    ENCRYPTED_CATALOG
        .iter()
        .map(|(n, a, p, tls, path)| {
            let mut u = UpstreamConfig::plain(
                *n,
                a.parse().expect("catalog address"),
                if *p == "dot" {
                    UpstreamProtocol::Dot
                } else {
                    UpstreamProtocol::Doh
                },
            );
            u.tls_name = Some((*tls).to_string());
            u.doh_path = (!path.is_empty()).then(|| (*path).to_string());
            u
        })
        .collect()
}

/// Primary plus backups kept in the list by the automatic selection.
const AUTO_KEEP: usize = 3;

pub const RESOLVER_CATALOG: &[(&str, &str, &str)] = &[
    ("Cloudflare", "1.1.1.1:53", "Fast, privacy-focused, no filtering"),
    ("Cloudflare (secondary)", "1.0.0.1:53", "Second Cloudflare address"),
    ("Cloudflare Malware", "1.1.1.2:53", "Blocks malware domains"),
    ("Quad9", "9.9.9.9:53", "Blocks malicious domains, non-profit"),
    ("Google", "8.8.8.8:53", "Large global network, no filtering"),
    ("Google (secondary)", "8.8.4.4:53", "Second Google address"),
    ("Public DNS with ad filtering", "94.140.14.14:53", "Blocks ads and trackers"),
    ("OpenDNS", "208.67.222.222:53", "Cisco, optional filtering"),
];

pub struct Control {
    pub(crate) base: Config,
    pub(crate) data_dir: PathBuf,
    pub(crate) settings: parking_lot::Mutex<Settings>,
    /// Serialises changes so two browser tabs cannot interleave them.
    ops: tokio::sync::Mutex<()>,
    pub(crate) resolver: Arc<Resolver>,
    dns: tokio::sync::Mutex<(DnsServer, Vec<SocketAddr>)>,
    storage: Storage,
    info: Arc<parking_lot::RwLock<serde_json::Value>>,
    web_listen: SocketAddr,
    pub(crate) http: reqwest::Client,
    pub(crate) traffic: Arc<crate::insight::Traffic>,
    started: std::time::Instant,
    last_bench: parking_lot::Mutex<Option<serde_json::Value>>,
    router_names: parking_lot::Mutex<std::collections::HashMap<IpAddr, (Option<String>, i64)>>,
    /// Names devices give themselves (mDNS / NetBIOS), with the time of the last attempt.
    self_names: parking_lot::Mutex<std::collections::HashMap<IpAddr, SelfName>>,
    auto_last: parking_lot::Mutex<Option<serde_json::Value>>,
    pub(crate) health: crate::health::HealthState,
    pub(crate) bloat: Arc<crate::bloat::Bloat>,
    pub(crate) netcheck: parking_lot::Mutex<Option<serde_json::Value>>,
}

/// A name a device gave itself (and how it was asked), with the time of the last attempt.
type SelfName = (Option<(String, &'static str)>, i64);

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
    for e in b.custom_rules(&cfg.filter.custom).errors {
        tracing::warn!("custom rule skipped: {e}");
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
            traffic: Arc::new(crate::insight::Traffic::default()),
            started: std::time::Instant::now(),
            last_bench: parking_lot::Mutex::new(None),
            router_names: parking_lot::Mutex::default(),
            self_names: parking_lot::Mutex::default(),
            auto_last: parking_lot::Mutex::new(None),
            health: Default::default(),
            bloat: Default::default(),
            netcheck: Default::default(),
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
            .filter(|l| s.local_lists.get(&l.name).is_none_or(|a| a != "removed"))
            .map(|l| json!({ "name": l.name, "path": l.path, "enabled": l.enabled && !s.local_lists.contains_key(&l.name) }))
            .collect();
        let catalog: Vec<_> = CATALOG
            .iter()
            .map(|(n, u, d, rec, cat)| json!({ "name": n, "url": u, "description": d, "recommended": rec, "category": cat, "added": s.lists.iter().any(|l| l.url == *u) }))
            .collect();
        let previous: serde_json::Map<String, serde_json::Value> = s
            .lists
            .iter()
            .filter_map(|l| {
                let t = std::fs::metadata(l.file(&self.data_dir).with_extension("prev.txt"))
                    .ok()?
                    .modified()
                    .ok()?
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()?
                    .as_secs();
                Some((l.id.clone(), json!({ "saved_unix": t })))
            })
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
            "previous_versions": previous,
            "local_lists": local,
            "removed_local_lists": s.local_lists.iter().filter(|(_, a)| *a == "removed").map(|(n, _)| n).collect::<Vec<_>>(),
            "catalog": catalog,
            "settings_file": Settings::path(&self.data_dir),
        })
    }
}

// ----- resolvers, devices and system views -----
impl Control {
    fn upstream_candidates(&self, with_catalog: bool) -> Vec<aerolith_core::config::UpstreamConfig> {
        use aerolith_core::config::{UpstreamConfig, UpstreamProtocol};
        let mut v: Vec<UpstreamConfig> = self.resolver.upstreams().configs();
        if with_catalog {
            for (n, a, _) in RESOLVER_CATALOG {
                let addr: SocketAddr = a.parse().expect("catalog address");
                if !v.iter().any(|u| u.address == addr) {
                    v.push(UpstreamConfig::plain(*n, addr, UpstreamProtocol::Udp));
                }
            }
            for u in encrypted_catalog() {
                if !v.iter().any(|x| x.address == u.address) {
                    v.push(u);
                }
            }
            if let Some((g, _)) = crate::insight::default_gateway() {
                let addr = SocketAddr::new(IpAddr::V4(g), 53);
                if !v.iter().any(|u| u.address == addr) {
                    v.push(UpstreamConfig::plain("Your router", addr, UpstreamProtocol::Udp));
                }
            }
        }
        v
    }

    /// "Scan now": same as the periodic scan (applies the result when automatic selection is on).
    async fn scan_now(&self) -> serde_json::Value {
        if self.settings.lock().auto_select_on() {
            self.auto_select_once().await;
            let mut v = self.last_bench.lock().clone().unwrap_or(json!({}));
            v["decision"] = self.auto_last.lock().clone().map_or(json!(null), |d| d["decision"].clone());
            return v;
        }
        self.benchmark(true).await
    }

    async fn benchmark(&self, with_catalog: bool) -> serde_json::Value {
        let res = dns_engine::bench::benchmark(self.upstream_candidates(with_catalog), 2, Duration::from_secs(2)).await;
        let current: Vec<SocketAddr> = self.resolver.upstreams().status().iter().map(|u| u.address).collect();
        let v = json!({ "ran_unix": now_unix(), "results": res, "current": current, "names_tested": dns_engine::bench::TEST_NAMES, "plain_dns_intercepted": plain_dns_intercepted(&res) });
        *self.last_bench.lock() = Some(v.clone());
        v
    }

    fn resolvers_view(&self) -> serde_json::Value {
        let s = self.settings.lock();
        let catalog: Vec<_> = RESOLVER_CATALOG
            .iter()
            .map(|(n, a, d)| json!({ "name": n, "address": a, "description": d }))
            .collect();
        json!({
            "upstreams": self.resolver.upstreams().status(),
            "auto_select": s.auto_select_on(),
            "encrypted_dns": s.encrypted_on(),
            "now_unix": now_unix(),
            "auto_select_secs": s.auto_select_every().as_secs(),
            "auto_last": *self.auto_last.lock(),
            "catalog": catalog,
            "router": crate::insight::default_gateway().map(|(g, _)| g),
            "last_benchmark": *self.last_bench.lock(),
            "from_settings": s.upstreams.is_some(),
        })
    }

    async fn apply_upstreams(&self, list: Vec<aerolith_core::config::UpstreamConfig>, reason: &str) -> Result<(), ApiError> {
        if list.is_empty() {
            return Err(bad("keep at least one resolver"));
        }
        let mut next = self.settings.lock().clone();
        let before = self
            .resolver
            .upstreams()
            .status()
            .iter()
            .map(|u| format!("{} {}", u.name, u.address))
            .collect::<Vec<_>>()
            .join(", ");
        next.upstreams = Some(list.clone());
        let cfg = self.commit(next)?;
        self.resolver.swap_upstreams(dns_engine::UpstreamPool::new(&cfg.dns));
        let after = list
            .iter()
            .map(|u| format!("{} {}", u.name, u.address))
            .collect::<Vec<_>>()
            .join(", ");
        self.journal("dns", "set_upstreams", reason, Some(&before), Some(&after));
        tracing::info!(%after, %reason, "upstream resolvers changed");
        Ok(())
    }

    async fn set_upstreams(&self, list: Vec<aerolith_core::config::UpstreamConfig>) -> Result<serde_json::Value, ApiError> {
        let _op = self.ops.lock().await;
        self.apply_upstreams(list, "changed in the web interface").await?;
        Ok(json!({ "ok": true }))
    }

    async fn set_auto_select(&self, enabled: bool, secs: Option<u32>, encrypted: Option<bool>) -> Result<serde_json::Value, ApiError> {
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        next.auto_select = Some(enabled);
        if secs.is_some() {
            next.auto_select_secs = secs;
        }
        if encrypted.is_some() {
            next.encrypted_dns = encrypted;
        }
        self.commit(next)?;
        self.journal(
            "dns",
            if enabled { "enable_auto_select" } else { "disable_auto_select" },
            "changed in the web interface",
            None,
            None,
        );
        Ok(json!({ "ok": true }))
    }

    /// Measures the configured resolvers and keeps the best one first.
    ///
    /// Stability rules, so the order does not flap: the current first resolver is replaced right
    /// away only when it stops answering well (< 90 % success). Otherwise a challenger must be at
    /// least 15 % and 2 ms better, in two measurements in a row. Switching is an atomic swap of the
    /// resolver pool: queries already in flight finish on the previous pool, nothing is restarted.
    pub async fn auto_select_once(&self) -> Option<String> {
        if !self.settings.lock().auto_select_on() {
            return None;
        }
        use aerolith_core::config::{UpstreamConfig, UpstreamProtocol};
        let current: Vec<UpstreamConfig> = self.upstream_candidates(false);
        // Candidates: what is configured now plus the automatic catalog entries.
        let mut cands = current.clone();
        for (n, a, _) in RESOLVER_CATALOG.iter().filter(|(_, a, _)| AUTO_CANDIDATES.contains(a)) {
            let addr: SocketAddr = a.parse().expect("catalog address");
            if !cands.iter().any(|u| u.address == addr) {
                cands.push(UpstreamConfig::plain(*n, addr, UpstreamProtocol::Udp));
            }
        }
        let encrypted_on = self.settings.lock().encrypted_on();
        if encrypted_on {
            for u in encrypted_catalog() {
                if !cands.iter().any(|c| c.address == u.address) {
                    cands.push(u);
                }
            }
        }
        let res = dns_engine::bench::benchmark(cands.clone(), 2, Duration::from_secs(3)).await;
        let names: Vec<&str> = dns_engine::bench::TEST_NAMES.to_vec();
        *self.last_bench.lock() = Some(
            json!({ "ran_unix": now_unix(), "results": res, "current": current.iter().map(|u| u.address).collect::<Vec<_>>(), "names_tested": names, "automatic": true, "plain_dns_intercepted": plain_dns_intercepted(&res) }),
        );
        let first = res.iter().find(|r| r.address == current[0].address);
        // Eligible: answering resolvers; encrypted ones when any works (and the option is on);
        // among those, the ones that validate DNSSEC when any does. Best first.
        let mut eligible: Vec<&dns_engine::bench::BenchResult> = res.iter().filter(|r| r.score.is_some()).collect();
        if encrypted_on && eligible.iter().any(|r| r.protocol.encrypted()) {
            eligible.retain(|r| r.protocol.encrypted());
        }
        if !encrypted_on && eligible.iter().any(|r| !r.protocol.encrypted()) {
            eligible.retain(|r| !r.protocol.encrypted());
        }
        if eligible.iter().any(|r| r.dnssec == Some(true)) {
            eligible.retain(|r| r.dnssec == Some(true));
        }
        let Some(best) = eligible.first().copied() else {
            *self.auto_last.lock() =
                Some(json!({ "ran_unix": now_unix(), "decision": "No resolver answered this time: the current order is kept." }));
            tracing::warn!("automatic resolver check: no resolver answered");
            return None;
        };
        // Primary: the best one, unless the current primary is still good and the best is not
        // clearly better (15 % and 2 ms), so noise never reshuffles the order. Privacy (encrypted)
        // and DNSSEC upgrades are worth a little speed, or any speed when plain DNS is intercepted.
        let intercepted = plain_dns_intercepted(&res);
        let primary_score = first.and_then(|f| f.score);
        let near = matches!((best.score, primary_score), (Some(b), Some(f)) if b <= f * 1.5 + 5.0);
        let upgrade = first.is_some_and(|f| {
            (near || intercepted)
                && ((encrypted_on && !f.protocol.encrypted() && best.protocol.encrypted())
                    || (f.dnssec != Some(true) && best.dnssec == Some(true)))
        });
        let keep_primary = primary_score.is_some() && !upgrade && !clearly_better(best.score, primary_score);
        let primary_addr = if keep_primary { current[0].address } else { best.address };
        let find = |addr: SocketAddr| cands.iter().find(|u| u.address == addr).cloned();
        let mut list: Vec<UpstreamConfig> = vec![find(primary_addr)?];
        // Secondaries: the next best answering resolvers, re-ranked at every scan.
        for r in &eligible {
            if list.len() >= AUTO_KEEP {
                break;
            }
            if r.address != primary_addr {
                list.extend(find(r.address));
            }
        }
        // Safety net: if only encrypted resolvers are listed and the network blocks their ports,
        // there would be no way to resolve. Keep the best plain resolver as the last backup.
        if !list.iter().any(|u| !u.protocol.encrypted()) {
            if let Some(p) = res
                .iter()
                .filter(|r| r.score.is_some() && !r.protocol.encrypted())
                .find_map(|r| find(r.address))
            {
                list.push(p);
            }
        }
        // Backups are only reshuffled when the primary changes or a resolver enters or leaves the
        // list: swapping equally good backups every minute would only add noise.
        let same_set = list.len() == current.len() && list.iter().all(|u| current.iter().any(|c| c.address == u.address));
        let same = same_set && primary_addr == current[0].address;
        let names = |l: &[UpstreamConfig]| l.iter().map(|u| u.name.as_str()).collect::<Vec<_>>().join(" → ");
        let score_of = |a: SocketAddr| {
            res.iter()
                .find(|r| r.address == a)
                .and_then(|r| r.score)
                .map(|s| format!("{s:.1} ms"))
        };
        if same {
            tracing::info!(order = %names(&list), "automatic resolver check: order unchanged");
            *self.auto_last.lock() =
                Some(json!({ "ran_unix": now_unix(), "decision": format!("Order unchanged: {}.", names(&list)), "switched": false }));
            return None;
        }
        let why = if primary_addr == current[0].address {
            "backup order updated".to_string()
        } else {
            format!(
                "{} ({}) replaced {} ({})",
                list[0].name,
                score_of(list[0].address).unwrap_or_default(),
                current[0].name,
                score_of(current[0].address).unwrap_or_else(|| "not answering reliably".into())
            )
        };
        let reason = format!("automatic scan: {why}; new order {}", names(&list));
        let _op = self.ops.lock().await;
        self.apply_upstreams(list.clone(), &reason).await.ok()?;
        *self.auto_last.lock() = Some(
            json!({ "ran_unix": now_unix(), "decision": format!("New order applied without interrupting connections: {}.", names(&list)), "switched": true }),
        );
        tracing::info!(%reason, "resolver order changed");
        Some(reason)
    }

    // ----- gateway mode: shown first, applied only on request, one step at a time, undoable -----

    fn gateway_ifaces() -> Vec<String> {
        let mut v: Vec<String> = crate::insight::default_routes().into_iter().map(|(n, _, _)| n).collect();
        for (n, ip) in interfaces() {
            if ip.is_ipv4() && !v.contains(&n) {
                v.push(n);
            }
        }
        v
    }

    fn gateway_plan(&self, iface: Option<String>, mbps: Option<u32>, pilot: Option<String>) -> Result<serde_json::Value, ApiError> {
        let ifaces = Self::gateway_ifaces();
        let iface = iface
            .or_else(|| ifaces.first().cloned())
            .ok_or_else(|| bad("no network interface found"))?;
        if !ifaces.contains(&iface) {
            return Err(bad("unknown interface"));
        }
        let suggested = match self.bloat.view() {
            crate::bloat::BloatState::Done { result, .. } => result.suggested_up_mbps,
            _ => None,
        };
        let server_ip = interfaces()
            .into_iter()
            .find(|(n, ip)| *n == iface && ip.is_ipv4())
            .map(|(_, ip)| ip.to_string());
        let pilot = self
            .settings
            .lock()
            .gateway_pilot
            .as_ref()
            .map(|p| p.device_ip.clone())
            .or(pilot)
            .and_then(|p| p.parse::<std::net::Ipv4Addr>().ok());
        let mut plan = crate::gateway::plan(&iface, mbps, suggested, &ifaces, pilot, server_ip);
        plan["pilot"] = json!(self.settings.lock().gateway_pilot);
        Ok(plan)
    }

    async fn gateway_apply(&self, iface: String, mbps: u32) -> Result<serde_json::Value, ApiError> {
        if !Self::gateway_ifaces().contains(&iface) {
            return Err(bad("unknown interface"));
        }
        if !crate::gateway::valid_mbps(mbps) {
            return Err(bad("speed must be between 1 and 10000 Mbps"));
        }
        if !crate::gateway::has_net_admin() {
            return Err(ApiError(
                StatusCode::FORBIDDEN,
                "AEROLITH does not have permission to manage queues (CAP_NET_ADMIN). Follow the permission step first.".into(),
            ));
        }
        let _op = self.ops.lock().await;
        let i2 = iface.clone();
        let previous = tokio::task::spawn_blocking(move || crate::gateway::apply_cake(&i2, mbps))
            .await
            .map_err(|e| bad(e.to_string()))?
            .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, format!("could not apply: {e}")))?;
        // Health check: if nothing reaches the internet any more, undo at once.
        let reach = |a: &str| {
            let addr: SocketAddr = a.parse().expect("addr");
            async move {
                tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(addr))
                    .await
                    .is_ok_and(|r| r.is_ok())
            }
        };
        if !(reach("1.1.1.1:443").await || reach("8.8.8.8:443").await) {
            let (i3, p3) = (iface.clone(), previous.clone());
            let _ = tokio::task::spawn_blocking(move || crate::gateway::restore(&i3, &p3)).await;
            self.journal(
                "gateway",
                "cake_rolled_back",
                &format!("the connection failed after applying CAKE on {iface}"),
                Some(&previous),
                None,
            );
            return Err(ApiError(
                StatusCode::BAD_GATEWAY,
                "The connection stopped working after the change, so it was undone automatically.".into(),
            ));
        }
        let mut next = self.settings.lock().clone();
        next.gateway_previous.insert(iface.clone(), previous.clone());
        self.commit(next)?;
        self.journal(
            "gateway",
            "cake_applied",
            &format!("smart queue (CAKE) on {iface} at {mbps} Mbit, applied from the web interface"),
            Some(&previous),
            Some(&format!("cake {mbps}mbit")),
        );
        Ok(json!({ "ok": true, "interface": iface, "queue": crate::gateway::root_qdisc(&iface) }))
    }

    /// Lets one known LAN device use this server as its gateway, for `minutes` (5–480).
    async fn pilot_apply(&self, device_ip: String, wan: String, minutes: u32) -> Result<serde_json::Value, ApiError> {
        let ip: std::net::Ipv4Addr = device_ip.parse().map_err(|_| bad("not an IPv4 address"))?;
        if !crate::gateway::valid_pilot(ip) {
            return Err(bad("the pilot must be a device on your local network"));
        }
        if !(5..=480).contains(&minutes) {
            return Err(bad("choose between 5 minutes and 8 hours"));
        }
        if !Self::gateway_ifaces().contains(&wan) {
            return Err(bad("unknown interface"));
        }
        let own: Vec<IpAddr> = interfaces().into_iter().map(|(_, i)| i).collect();
        let router = crate::insight::default_gateway().map(|(g, _)| g);
        if own.contains(&IpAddr::V4(ip)) || Some(ip) == router {
            return Err(bad("choose a device, not this server or the router"));
        }
        if !crate::insight::arp_table().iter().any(|n| n.ip == IpAddr::V4(ip)) {
            return Err(bad(
                "that device is not on the network right now (it is not in the neighbour table)",
            ));
        }
        if !crate::gateway::has_net_admin() {
            return Err(ApiError(
                StatusCode::FORBIDDEN,
                "AEROLITH does not have permission to manage the network (CAP_NET_ADMIN). Follow the permission step first.".into(),
            ));
        }
        let _op = self.ops.lock().await;
        if self.settings.lock().gateway_pilot.is_some() {
            return Err(ApiError(StatusCode::CONFLICT, "a pilot is already running: undo it first".into()));
        }
        let w2 = wan.clone();
        let previous = tokio::task::spawn_blocking(move || crate::gateway::apply_pilot(ip, &w2))
            .await
            .map_err(|e| bad(e.to_string()))?
            .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, format!("could not apply: {e}")))?;
        let until = now_unix() + i64::from(minutes) * 60;
        let mut next = self.settings.lock().clone();
        next.gateway_pilot = Some(aerolith_core::settings::GatewayPilot {
            device_ip: ip.to_string(),
            wan: wan.clone(),
            previous_ip_forward: previous.clone(),
            until_unix: until,
        });
        self.commit(next)?;
        self.journal(
            "gateway",
            "pilot_started",
            &format!("pilot: {ip} may use this server as gateway via {wan} for {minutes} minutes"),
            Some(&format!("ip_forward={previous}")),
            Some("table ip aerolith"),
        );
        Ok(json!({ "ok": true, "until_unix": until }))
    }

    async fn pilot_undo(&self, why: &str) -> Result<serde_json::Value, ApiError> {
        let _op = self.ops.lock().await;
        let Some(p) = self.settings.lock().gateway_pilot.clone() else {
            return Err(ApiError(StatusCode::NOT_FOUND, "no pilot is running".into()));
        };
        let prev = p.previous_ip_forward.clone();
        tokio::task::spawn_blocking(move || crate::gateway::remove_pilot(&prev))
            .await
            .map_err(|e| bad(e.to_string()))?
            .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, format!("could not undo: {e}")))?;
        let mut next = self.settings.lock().clone();
        next.gateway_pilot = None;
        self.commit(next)?;
        self.journal(
            "gateway",
            "pilot_ended",
            &format!(
                "pilot for {} ended ({why}); rules removed, ip_forward back to {}",
                p.device_ip, p.previous_ip_forward
            ),
            Some("table ip aerolith"),
            Some(&format!("ip_forward={}", p.previous_ip_forward)),
        );
        Ok(json!({ "ok": true }))
    }

    /// Ends a pilot whose time is up.
    pub async fn expire_pilot(&self) {
        let due = self
            .settings
            .lock()
            .gateway_pilot
            .as_ref()
            .is_some_and(|p| p.until_unix <= now_unix());
        if due {
            if let Err(e) = self.pilot_undo("time limit reached").await {
                tracing::warn!(error = ?e.1, "could not end the gateway pilot");
            }
        }
    }

    async fn gateway_undo(&self, iface: String) -> Result<serde_json::Value, ApiError> {
        if !Self::gateway_ifaces().contains(&iface) {
            return Err(bad("unknown interface"));
        }
        let _op = self.ops.lock().await;
        let previous = self.settings.lock().gateway_previous.get(&iface).cloned().unwrap_or_default();
        let (i2, p2) = (iface.clone(), previous.clone());
        tokio::task::spawn_blocking(move || crate::gateway::restore(&i2, &p2))
            .await
            .map_err(|e| bad(e.to_string()))?
            .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, format!("could not undo: {e}")))?;
        let mut next = self.settings.lock().clone();
        next.gateway_previous.remove(&iface);
        self.commit(next)?;
        self.journal(
            "gateway",
            "cake_removed",
            &format!("smart queue on {iface} removed, previous queue restored"),
            None,
            Some(&previous),
        );
        Ok(json!({ "ok": true, "interface": iface, "queue": crate::gateway::root_qdisc(&iface) }))
    }

    // ----- lists that come from the configuration file (turn off / remove, without editing the file) -----

    fn custom_rules_view(&self) -> serde_json::Value {
        let text = self.settings.lock().custom_rules.clone();
        let (_, rep) = filter_engine::custom::parse(&text);
        json!({ "text": text, "report": rep })
    }

    async fn set_custom_rules(&self, text: String) -> Result<serde_json::Value, ApiError> {
        let text = text.replace('\r', "");
        let (_, rep) = filter_engine::custom::parse(&text);
        if !rep.errors.is_empty() {
            // nothing is saved: a half-applied rule set would be hard to reason about
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                format!(
                    "{} line{} not valid, nothing was saved: {}",
                    rep.errors.len(),
                    if rep.errors.len() == 1 { " is" } else { "s are" },
                    rep.errors.iter().take(5).cloned().collect::<Vec<_>>().join(" | ")
                ),
            ));
        }
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        let before = format!("{} rules", filter_engine::custom::parse(&next.custom_rules).1.rules);
        next.custom_rules = text;
        self.commit(next)?;
        self.rebuild_filter().await;
        self.journal(
            "filter",
            "set_custom_rules",
            "edited in the web interface",
            Some(&before),
            Some(&format!("{} rules", rep.rules)),
        );
        Ok(json!({ "ok": true, "report": rep }))
    }

    async fn set_local_list(&self, name: String, action: String) -> Result<serde_json::Value, ApiError> {
        if !self.base.filter.lists.iter().any(|l| l.name == name) {
            return Err(ApiError(StatusCode::NOT_FOUND, "no such list in the configuration file".into()));
        }
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        let before = next.local_lists.get(&name).cloned();
        match action.as_str() {
            "off" | "removed" => {
                next.local_lists.insert(name.clone(), action.clone());
            }
            "on" => {
                next.local_lists.remove(&name);
            }
            _ => return Err(bad("action must be on, off or removed")),
        }
        self.commit(next)?;
        self.rebuild_filter().await;
        self.journal(
            "blocklists",
            &format!("local_list_{action}"),
            &format!("“{name}” from the configuration file, in the web interface"),
            before.as_deref(),
            Some(&action),
        );
        Ok(json!({ "ok": true }))
    }

    // ----- backup: export, import, restore a previous list version -----

    /// Everything configurable from the interface, as one file. No passwords or keys are inside.
    fn export(&self) -> serde_json::Value {
        json!({ "format": "aerolith-settings", "version": 1, "exported_unix": now_unix(), "aerolith_version": aerolith_core::VERSION, "settings": *self.settings.lock() })
    }

    async fn import(&self, bundle: serde_json::Value) -> Result<serde_json::Value, ApiError> {
        if bundle["format"] != "aerolith-settings" || bundle["version"] != 1 {
            return Err(bad("this is not an AEROLITH settings file (format aerolith-settings, version 1)"));
        }
        let mut incoming: Settings =
            serde_json::from_value(bundle["settings"].clone()).map_err(|e| bad(format!("the settings file is not valid: {e}")))?;
        // Network addresses and the cache size belong to the machine, not to the backup.
        let keep = self.settings.lock().clone();
        incoming.dns_listen = keep.dns_listen;
        incoming.web_listen = keep.web_listen;
        incoming.cache_profile = keep.cache_profile;
        for l in &mut incoming.lists {
            if !l.url.starts_with("https://") {
                return Err(bad(format!("list “{}” does not use https://", l.name)));
            }
            (l.updated_unix, l.last_attempt_unix, l.rules, l.last_error) = (None, None, None, None);
        }
        {
            let _op = self.ops.lock().await;
            let before = self.settings.lock().lists.len();
            let cfg = self.commit(incoming)?;
            self.resolver.swap_upstreams(dns_engine::UpstreamPool::new(&cfg.dns));
            self.rebuild_filter().await;
            self.journal(
                "settings",
                "import_settings",
                "restored from a settings file in the web interface",
                Some(&format!("{before} lists")),
                Some(&format!("{} lists", cfg.filter.lists.len())),
            );
        }
        let r = self.refresh_lists(false).await;
        Ok(json!({ "ok": true, "lists": r["results"] }))
    }

    async fn restore_list(&self, id: &str) -> Result<serde_json::Value, ApiError> {
        let _op = self.ops.lock().await;
        let l = self
            .settings
            .lock()
            .lists
            .iter()
            .find(|l| l.id == id)
            .cloned()
            .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no such list".into()))?;
        let file = l.file(&self.data_dir);
        let prev = file.with_extension("prev.txt");
        if !prev.exists() {
            return Err(ApiError(StatusCode::NOT_FOUND, "there is no previous version of this list".into()));
        }
        // Swap, so that restoring again goes back to the version just replaced.
        let tmp = file.with_extension("swap.txt");
        std::fs::rename(&file, &tmp).map_err(internal)?;
        std::fs::rename(&prev, &file).map_err(internal)?;
        std::fs::rename(&tmp, &prev).map_err(internal)?;
        self.rebuild_filter().await;
        let rules = self
            .resolver
            .filter()
            .lists()
            .iter()
            .find(|x| x.name == l.name)
            .map(|x| x.report.rules);
        let mut next = self.settings.lock().clone();
        if let Some(t) = next.lists.iter_mut().find(|x| x.id == id) {
            t.rules = rules;
        }
        self.commit(next)?;
        self.journal(
            "blocklists",
            "restore_list",
            &format!("“{}” went back to its previous version", l.name),
            None,
            None,
        );
        Ok(json!({ "ok": true, "rules": rules }))
    }

    // ----- cache profile (applied by restarting the service) -----

    fn cache_view(&self) -> serde_json::Value {
        use aerolith_core::config::CacheProfile as P;
        let s = self.settings.lock();
        let effective = s.apply(&self.base).map(|c| c.cache.profile).unwrap_or(self.base.cache.profile);
        let list: Vec<_> = [
            (P::LowMemory, "low_memory", "Low memory", "Small cache for devices with little RAM"),
            (P::Balanced, "balanced", "Balanced", "Good for most homes"),
            (P::Gaming, "gaming", "Gaming", "Larger cache; fewer lookups while playing"),
            (P::MaximumPerformance, "maximum_performance", "Maximum performance", "Largest home cache"),
            (P::Server, "server", "Server", "For networks with many devices"),
        ]
        .into_iter()
        .map(|(p, id, name, d)| json!({ "id": id, "name": name, "description": d, "entries": cache_engine::profile_capacity(p), "active": p == effective }))
        .collect();
        json!({ "profiles": list, "automatic": s.cache_profile.is_none(), "memory_total": aerolith_core::settings::total_memory() })
    }

    async fn set_cache_profile(&self, id: Option<String>) -> Result<serde_json::Value, ApiError> {
        use aerolith_core::config::CacheProfile as P;
        let profile = match id.as_deref() {
            None | Some("auto") => None,
            Some("low_memory") => Some(P::LowMemory),
            Some("balanced") => Some(P::Balanced),
            Some("gaming") => Some(P::Gaming),
            Some("maximum_performance") => Some(P::MaximumPerformance),
            Some("server") => Some(P::Server),
            Some(_) => return Err(bad("unknown cache profile")),
        };
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        let before = format!("{:?}", next.cache_profile);
        next.cache_profile = profile;
        self.commit(next)?;
        self.journal(
            "cache",
            "set_cache_profile",
            "changed in the web interface; the service restarts to apply it",
            Some(&before),
            Some(&format!("{profile:?}")),
        );
        tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(600)).await;
            std::process::exit(RESTART_EXIT_CODE);
        });
        Ok(json!({ "ok": true, "restarting": true }))
    }

    // ----- your own allow/deny rules -----

    fn rules_view(&self) -> serde_json::Value {
        let now = now_unix();
        let s = self.settings.lock();
        let rules: Vec<_> = s.rules.iter().filter(|r| !r.expired(now)).collect();
        json!({ "rules": rules, "now_unix": now })
    }

    async fn add_rule(&self, domain: String, action: String, minutes: Option<u32>) -> Result<serde_json::Value, ApiError> {
        let domain = aerolith_core::settings::clean_domain(&domain).ok_or_else(|| bad("that is not a valid domain name"))?;
        if action != "allow" && action != "deny" {
            return Err(bad("action must be allow or deny"));
        }
        if minutes.is_some_and(|m| !(1..=60 * 24 * 30).contains(&m)) {
            return Err(bad("a temporary rule lasts between 1 minute and 30 days"));
        }
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        let now = now_unix();
        next.rules.retain(|r| r.domain != domain);
        next.rules.push(aerolith_core::settings::UserRule {
            domain: domain.clone(),
            action: action.clone(),
            until_unix: minutes.map(|m| now + i64::from(m) * 60),
            created_unix: now,
        });
        self.commit(next)?;
        self.rebuild_filter().await;
        let how = minutes.map_or("permanently".to_string(), |m| format!("for {m} minutes"));
        self.journal(
            "filtering",
            "add_rule",
            &format!("{action} {domain} {how}, from the web interface"),
            None,
            Some(&domain),
        );
        Ok(json!({ "ok": true }))
    }

    async fn remove_rule(&self, domain: String) -> Result<serde_json::Value, ApiError> {
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        let before = next.rules.len();
        next.rules.retain(|r| r.domain != domain);
        if next.rules.len() == before {
            return Err(ApiError(StatusCode::NOT_FOUND, "no such rule".into()));
        }
        self.commit(next)?;
        self.rebuild_filter().await;
        self.journal("filtering", "remove_rule", "removed in the web interface", Some(&domain), None);
        Ok(json!({ "ok": true }))
    }

    /// Drops temporary rules whose time is up.
    pub async fn expire_rules(&self) {
        let now = now_unix();
        if !self.settings.lock().rules.iter().any(|r| r.expired(now)) {
            return;
        }
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        next.rules.retain(|r| !r.expired(now));
        if self.commit(next).is_ok() {
            self.rebuild_filter().await;
            self.journal("filtering", "rules_expired", "temporary exceptions ended", None, None);
        }
    }

    async fn devices(&self) -> serde_json::Value {
        let arp = crate::insight::arp_table();
        let clients = self.resolver.clients().snapshot();
        let names = self.settings.lock().device_names.clone();
        let gw = crate::insight::default_gateway();
        let own: std::collections::HashSet<IpAddr> = interfaces().into_iter().map(|(_, ip)| ip).collect();
        // IPv6 addresses of a device already listed by its IPv4 address (same MAC) are folded into it.
        let ndp = crate::insight::ndp_table();
        let alias: std::collections::HashMap<IpAddr, IpAddr> = ndp
            .iter()
            .filter_map(|n| arp.iter().find(|a| a.mac == n.mac).map(|a| (n.ip, a.ip)))
            .collect();
        let mut ips: Vec<IpAddr> = arp.iter().map(|n| n.ip).collect();
        for n in &ndp {
            // IPv6-only neighbours; link-local ones are only useful as aliases.
            if !alias.contains_key(&n.ip) && !ips.contains(&n.ip) && !matches!(n.ip, IpAddr::V6(v) if (v.segments()[0] & 0xffc0) == 0xfe80)
            {
                ips.push(n.ip);
            }
        }
        for ip in clients.keys() {
            if !ips.contains(ip) && !alias.contains_key(ip) {
                ips.push(*ip);
            }
        }
        // Names from the router, cached for 10 minutes.
        let now = now_unix();
        if let Some((g, _)) = gw {
            let need: Vec<IpAddr> = {
                let c = self.router_names.lock();
                ips.iter()
                    .filter(|ip| ip.is_ipv4() && !ip.is_loopback() && c.get(ip).is_none_or(|(_, t)| now - t > 600))
                    .copied()
                    .collect()
            };
            let mut set = tokio::task::JoinSet::new();
            for ip in need.into_iter().take(64) {
                set.spawn(async move { (ip, crate::insight::router_name(g, ip).await) });
            }
            while let Some(Ok((ip, n))) = set.join_next().await {
                self.router_names.lock().insert(ip, (n, now));
            }
        }
        // Names the devices give themselves, asked directly (mDNS, then NetBIOS), retried every 10 minutes.
        let need_self: Vec<std::net::Ipv4Addr> = {
            let c = self.self_names.lock();
            ips.iter()
                .filter_map(|ip| match ip {
                    IpAddr::V4(v4)
                        if !own.contains(ip)
                            && gw.as_ref().is_none_or(|(g, _)| g != v4)
                            && c.get(ip).is_none_or(|(_, t)| now - t > 600) =>
                    {
                        Some(*v4)
                    }
                    _ => None,
                })
                .take(48)
                .collect()
        };
        if !need_self.is_empty() {
            let mut set = tokio::task::JoinSet::new();
            for ip in need_self {
                set.spawn(async move {
                    let found = match crate::insight::mdns_name(ip).await {
                        Some(n) => Some((n, "device (mDNS)")),
                        None => crate::insight::netbios_name(ip).await.map(|n| (n, "device (NetBIOS)")),
                    };
                    (IpAddr::V4(ip), found)
                });
            }
            while let Some(Ok((ip, n))) = set.join_next().await {
                self.self_names.lock().insert(ip, (n, now));
            }
        }
        let sn = self.self_names.lock().clone();
        let rn = self.router_names.lock().clone();
        let leases = crate::insight::dhcp_leases();
        let mut out: Vec<serde_json::Value> = ips
            .into_iter()
            .map(|ip| {
                let n = arp.iter().chain(ndp.iter()).find(|n| n.ip == ip);
                let mac = n.map(|n| n.mac.clone());
                let v6: Vec<IpAddr> = alias.iter().filter(|(_, v4)| **v4 == ip).map(|(v6, _)| *v6).collect();
                let key = mac.clone().unwrap_or_else(|| ip.to_string());
                // Counters of the IPv4 address and of its IPv6 addresses, together.
                let merged: Option<dns_engine::clients::ClientStats> = {
                    let parts: Vec<&dns_engine::clients::ClientStats> = std::iter::once(&ip).chain(v6.iter()).filter_map(|a| clients.get(a)).collect();
                    (!parts.is_empty()).then(|| dns_engine::clients::ClientStats::merged(&parts))
                };
                let c = merged.as_ref();
                let dhcp = leases.iter().find(|(lip, lmac, _)| *lip == ip || mac.as_deref() == Some(lmac.as_str())).map(|(_, _, h)| h.clone());
                let own_name = sn.get(&ip).and_then(|x| x.0.clone());
                let ven = mac.as_deref().and_then(crate::insight::vendor);
                let (name, source) = match (names.get(&key), dhcp, own_name, rn.get(&ip).and_then(|x| x.0.clone())) {
                    (Some(n), _, _, _) => (Some(n.clone()), Some("you")),
                    (None, Some(d), _, _) => (Some(d), Some("DHCP server")),
                    (None, None, Some((o, how)), _) => (Some(o), Some(how)),
                    (None, None, None, Some(r)) => (Some(r), Some("router")),
                    _ if routers::lease_name(mac.as_deref(), &ip.to_string()).is_some() => (routers::lease_name(mac.as_deref(), &ip.to_string()), Some("your router")),
                    _ if ip.is_loopback() || own.contains(&ip) => (Some("This server".to_string()), Some("aerolith")),
                    // Last resort: the maker of the network card, shown as it is (nothing invented).
                    _ if ven.is_some() => (ven.map(|v| v.0.to_string()), Some("brand")),
                    _ => (None, None),
                };
                let policy = {
                    let st = self.settings.lock();
                    st.device_policies.get(&key).or(st.device_policies.get(&ip.to_string())).filter(|p| p.until_unix.is_none_or(|u| u > now)).cloned()
                };
                let (paused_until, blocklists_off) = {
                    let st = self.settings.lock();
                    let ipk = ip.to_string();
                    (
                        st.pauses.get(&key).or(st.pauses.get(&ipk)).or(st.pauses.get("*")).copied().filter(|u| *u > now),
                        st.filter_off.contains(&key) || st.filter_off.contains(&ipk),
                    )
                };
                let svc_names: Vec<&str> = c.map(|c| c.services.keys().copied().collect()).unwrap_or_default();
                let cat = if gw.as_ref().is_some_and(|(g, _)| IpAddr::V4(*g) == ip) {
                    Some(("router", "default gateway"))
                } else if ip.is_loopback() || own.contains(&ip) {
                    Some(("this server", "this machine"))
                } else {
                    crate::insight::category(name.as_deref(), ven.map(|v| v.1), &svc_names, c.map(|c| c.smart.as_slice()).unwrap_or(&[]), mac.as_deref().is_some_and(crate::insight::randomized_mac))
                };
                let mut services: Vec<serde_json::Value> = c
                    .map(|c| {
                        c.services
                            .iter()
                            .map(|(svc, u)| json!({ "service": svc, "category": u.category, "lookups": u.lookups, "first_seen_unix": u.first_seen_unix, "last_seen_unix": u.last_seen_unix }))
                            .collect()
                    })
                    .unwrap_or_default();
                services.sort_by_key(|v| std::cmp::Reverse(v["last_seen_unix"].as_i64().unwrap_or(0)));
                json!({
                    "key": key,
                    "ip": ip,
                    "mac": mac,
                    "ipv6": v6.iter().filter(|a| !matches!(a, IpAddr::V6(x) if (x.segments()[0] & 0xffc0) == 0xfe80)).collect::<Vec<_>>(),
                    "randomized_mac": mac.as_deref().is_some_and(crate::insight::randomized_mac),
                    "interface": n.map(|n| n.interface.clone()),
                    "name": name,
                    "name_source": source,
                    "vendor": ven.map(|v| v.0),
                    "suggested_name": serde_json::Value::Null,
                    "category": cat.map(|c| c.0),
                    "category_basis": cat.map(|c| c.1),
                    "is_router": gw.as_ref().is_some_and(|(g, _)| IpAddr::V4(*g) == ip),
                    "policy": policy,
                    "uses_aerolith": c.is_some(),
                    "activity": auto::describe(c, now),
                    "own_dns": c.map(|c| c.own_dns.clone()).unwrap_or_default(),
                    "smart_home": c.map(|c| c.smart.iter().map(|(k, b)| format!("{b} {k}")).collect::<Vec<_>>()).unwrap_or_default(),
                    "paused_until": paused_until,
                    "blocklists_off": blocklists_off,
                    "generated_names": c.map(|c| c.dga_like),
                    "queries": c.map(|c| c.queries),
                    "blocked": c.map(|c| c.blocked),
                    "first_seen_unix": c.map(|c| c.first_seen_unix),
                    "last_seen_unix": c.map(|c| c.last_seen_unix),
                    "services": services,
                })
            })
            .collect();
        out.sort_by_key(|d| {
            (
                std::cmp::Reverse(d["last_seen_unix"].as_i64().unwrap_or(0)),
                d["ip"].as_str().unwrap_or("").to_string(),
            )
        });
        json!({ "devices": out, "now_unix": now, "router": gw.as_ref().map(|(g, _)| *g), "counters_since_unix": now - self.started.elapsed().as_secs() as i64 })
    }

    /// Rebuilds the resolver's per-address policies from the per-device ones (devices change address).
    pub fn refresh_policies(&self) {
        let pol = self.settings.lock().device_policies.clone();
        let auto = auto::overlay();
        if pol.is_empty() && auto.is_empty() {
            self.resolver.set_policies(Default::default());
            return;
        }
        let mut hosts = crate::insight::arp_table();
        hosts.extend(crate::insight::ndp_table());
        let mut map = std::collections::HashMap::new();
        let (wd, min) = local_weekday_minute(now_unix());
        for (key, p) in pol {
            if p.schedule.as_ref().is_some_and(|s| !s.active(wd, min)) {
                continue; // outside its hours
            }
            let blocked: Vec<dns_engine::clients::Category> =
                p.blocked.iter().filter_map(|c| dns_engine::clients::Category::parse(c)).collect();
            if blocked.is_empty() {
                continue;
            }
            let ips: Vec<IpAddr> = match key.parse::<IpAddr>() {
                Ok(ip) => vec![ip],
                Err(_) => hosts.iter().filter(|n| n.mac == key).map(|n| n.ip).collect(),
            };
            for ip in ips {
                map.insert(
                    ip,
                    dns_engine::resolver::ClientPolicy {
                        blocked: blocked.clone(),
                        until_unix: p.until_unix.unwrap_or(0),
                        also: vec![],
                    },
                );
            }
        }
        // Categories blocked for now by automatic profiles, on top of the manual ones.
        for (ip, cats) in auto {
            map.entry(ip)
                .or_insert_with(|| dns_engine::resolver::ClientPolicy {
                    blocked: vec![],
                    until_unix: 0,
                    also: vec![],
                })
                .also = cats;
        }
        self.resolver.set_policies(map);
    }

    async fn set_device_policy(
        &self,
        key: String,
        blocked: Vec<String>,
        minutes: Option<u32>,
        schedule: Option<aerolith_core::settings::Schedule>,
    ) -> Result<serde_json::Value, ApiError> {
        let key = key.trim().to_lowercase();
        let known_key = key.parse::<IpAddr>().is_ok() || (key.len() == 17 && key.split(':').count() == 6);
        if !known_key {
            return Err(bad("invalid device"));
        }
        if blocked
            .iter()
            .any(|c| !aerolith_core::settings::POLICY_CATEGORIES.contains(&c.as_str()))
        {
            return Err(bad("unknown category"));
        }
        if minutes.is_some_and(|m| !(1..=60 * 24 * 30).contains(&m)) {
            return Err(bad("duration must be between 1 minute and 30 days"));
        }
        if schedule.as_ref().is_some_and(|s| !s.valid()) {
            return Err(bad("the schedule needs at least one day and two different times"));
        }
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        let before = next.device_policies.get(&key).map(|p| p.blocked.join(","));
        let mut cats: Vec<String> = blocked;
        cats.sort();
        cats.dedup();
        if cats.is_empty() {
            next.device_policies.remove(&key);
        } else {
            next.device_policies.insert(
                key.clone(),
                aerolith_core::settings::DevicePolicy {
                    blocked: cats.clone(),
                    until_unix: minutes.map(|m| now_unix() + i64::from(m) * 60),
                    schedule,
                },
            );
        }
        self.commit(next)?;
        self.refresh_policies();
        let how = minutes.map_or("until removed".to_string(), |m| format!("for {m} minutes"));
        self.journal(
            "devices",
            "set_policy",
            &format!(
                "device {key}: blocked categories {} {how}",
                if cats.is_empty() { "none".into() } else { cats.join(", ") }
            ),
            before.as_deref(),
            Some(&cats.join(",")),
        );
        Ok(json!({ "ok": true }))
    }

    /// Drops policies whose time is up (the resolver already ignores them).
    pub fn expire_policies(&self) {
        let now = now_unix();
        let any = self
            .settings
            .lock()
            .device_policies
            .values()
            .any(|p| p.until_unix.is_some_and(|u| u <= now));
        if any {
            let mut next = self.settings.lock().clone();
            next.device_policies.retain(|_, p| p.until_unix.is_none_or(|u| u > now));
            if self.commit(next).is_ok() {
                self.refresh_policies();
            }
        }
    }

    async fn set_device_name(&self, key: String, name: String) -> Result<serde_json::Value, ApiError> {
        let key = key.trim().to_lowercase();
        if key.is_empty() || key.len() > 64 {
            return Err(bad("invalid device"));
        }
        let name: String = name.trim().chars().take(60).collect();
        let _op = self.ops.lock().await;
        let mut next = self.settings.lock().clone();
        let before = next.device_names.get(&key).cloned();
        if name.is_empty() {
            next.device_names.remove(&key);
        } else {
            next.device_names.insert(key.clone(), name.clone());
        }
        self.commit(next)?;
        self.journal(
            "devices",
            "rename_device",
            &format!("device {key} renamed in the web interface"),
            before.as_deref(),
            Some(&name),
        );
        Ok(json!({ "ok": true }))
    }
}

fn fmt_addrs(a: &[SocketAddr]) -> String {
    a.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ")
}

pub(crate) fn root_cause(e: &(dyn std::error::Error + 'static)) -> String {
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

pub(crate) async fn lookup(r: &Resolver, host: &str, t: hickory_proto::rr::RecordType) -> Vec<IpAddr> {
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

mod alerts;
mod auto;
pub mod backup;
mod doctor;
mod family;
mod games;
mod groups;
mod internet;
mod local;
mod metrics;
mod mobile;
mod protect;
mod qlog;
mod quarantine;
mod routers;
mod scan;
mod sync;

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
#[derive(Deserialize)]
struct PolicyBody {
    key: String,
    blocked: Vec<String>,
    minutes: Option<u32>,
    schedule: Option<aerolith_core::settings::Schedule>,
}
#[derive(Deserialize)]
struct GatewayQuery {
    iface: Option<String>,
    mbps: Option<u32>,
    pilot: Option<String>,
}
#[derive(Deserialize)]
struct PilotBody {
    device_ip: String,
    wan: String,
    minutes: u32,
}
#[derive(Deserialize)]
struct GatewayBody {
    iface: String,
    mbps: Option<u32>,
}
#[derive(Deserialize)]
struct LocalListBody {
    name: String,
    action: String,
}
#[derive(Deserialize)]
struct ProfileBody {
    profile: Option<String>,
}
#[derive(Deserialize)]
struct RuleBody {
    domain: String,
    action: String,
    minutes: Option<u32>,
}
#[derive(Deserialize)]
struct NameBody2 {
    domain: String,
}
#[derive(Deserialize)]
struct AutoBody {
    enabled: bool,
    secs: Option<u32>,
    encrypted: Option<bool>,
}
#[derive(Deserialize)]
struct UpstreamsBody {
    upstreams: Vec<aerolith_core::config::UpstreamConfig>,
}
#[derive(Deserialize)]
struct NameBody {
    key: String,
    name: String,
}

#[derive(Deserialize)]
struct CustomBody {
    text: String,
}

pub fn routes(ctl: Ctl, app: shared_api::AppState) -> Router {
    Router::new()
        .route(
            "/api/v1/filter/custom-rules",
            get(|State(c): State<Ctl>| async move { Json(c.custom_rules_view()) }).put(|State(c): State<Ctl>, Json(b): Json<CustomBody>| async move { c.set_custom_rules(b.text).await.map(Json) }),
        )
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
        .route("/api/v1/dns/resolvers", get(|State(c): State<Ctl>| async move { Json(c.resolvers_view()) }))
        .route(
            "/api/v1/dns/benchmark",
            post(|State(c): State<Ctl>| async move { Json(c.scan_now().await) }),
        )
        .route(
            "/api/v1/settings/upstreams",
            put(|State(c): State<Ctl>, Json(b): Json<UpstreamsBody>| async move { c.set_upstreams(b.upstreams).await.map(Json) }),
        )
        .route(
            "/api/v1/settings/auto-select",
            put(|State(c): State<Ctl>, Json(b): Json<AutoBody>| async move { c.set_auto_select(b.enabled, b.secs, b.encrypted).await.map(Json) }),
        )
        .route(
            "/api/v1/local-lists",
            post(|State(c): State<Ctl>, Json(b): Json<LocalListBody>| async move { c.set_local_list(b.name, b.action).await.map(Json) }),
        )
        .route("/api/v1/export", get(|State(c): State<Ctl>| async move { Json(c.export()) }))
        .route("/api/v1/import", post(|State(c): State<Ctl>, Json(b): Json<serde_json::Value>| async move { c.import(b).await.map(Json) }))
        .route("/api/v1/lists/{id}/restore", post(|State(c): State<Ctl>, axum::extract::Path(id): axum::extract::Path<String>| async move { c.restore_list(&id).await.map(Json) }))
        .route("/api/v1/cache/profile", get(|State(c): State<Ctl>| async move { Json(c.cache_view()) }))
        .route(
            "/api/v1/cache/profile",
            put(|State(c): State<Ctl>, Json(b): Json<ProfileBody>| async move { c.set_cache_profile(b.profile).await.map(Json) }),
        )
        .route("/api/v1/rules", get(|State(c): State<Ctl>| async move { Json(c.rules_view()) }))
        .route(
            "/api/v1/rules",
            post(|State(c): State<Ctl>, Json(b): Json<RuleBody>| async move { c.add_rule(b.domain, b.action, b.minutes).await.map(Json) }),
        )
        .route(
            "/api/v1/rules/remove",
            post(|State(c): State<Ctl>, Json(b): Json<NameBody2>| async move { c.remove_rule(b.domain).await.map(Json) }),
        )
        .route(
            "/api/v1/bufferbloat",
            get(|State(c): State<Ctl>| async move { Json(c.bloat.view()) }).post(|State(c): State<Ctl>| async move {
                if c.bloat.start() {
                    Ok(Json(json!({ "started": true })))
                } else {
                    Err(ApiError(StatusCode::CONFLICT, "a test is already running".into()))
                }
            }),
        )
        .route(
            "/api/v1/netcheck",
            get(|State(c): State<Ctl>| async move { Json(c.netcheck.lock().clone().unwrap_or(json!({ "verdict": null }))) }).post(|State(c): State<Ctl>| async move {
                let r = crate::netcheck::run().await;
                *c.netcheck.lock() = Some(r.clone());
                Json(r)
            }),
        )
        .route("/api/v1/health-score", get(|State(c): State<Ctl>| async move { Json(c.health.view()) }))
        .route("/api/v1/devices", get(|State(c): State<Ctl>| async move { Json(c.devices().await) }))
        .route(
            "/api/v1/devices/policy",
            put(|State(c): State<Ctl>, Json(b): Json<PolicyBody>| async move { c.set_device_policy(b.key, b.blocked, b.minutes, b.schedule).await.map(Json) }),
        )
        .route(
            "/api/v1/devices/name",
            put(|State(c): State<Ctl>, Json(b): Json<NameBody>| async move { c.set_device_name(b.key, b.name).await.map(Json) }),
        )
        .route("/api/v1/traffic", get(|State(c): State<Ctl>| async move { Json(c.traffic.view()) }))
        .route(
            "/api/v1/server",
            get(|State(c): State<Ctl>| async move { Json(crate::insight::server_status(&c.data_dir, c.started)) }),
        )
        .route("/api/v1/wans", get(|| async { Json(crate::insight::wans().await) }))
        .route("/api/v1/gateway", get(|| async { Json(crate::insight::gateway_readiness()) }))
        .route(
            "/api/v1/gateway/plan",
            get(|State(c): State<Ctl>, axum::extract::Query(q): axum::extract::Query<GatewayQuery>| async move { c.gateway_plan(q.iface, q.mbps, q.pilot).map(Json) }),
        )
        .route(
            "/api/v1/gateway/apply",
            post(|State(c): State<Ctl>, Json(b): Json<GatewayBody>| async move { c.gateway_apply(b.iface, b.mbps.unwrap_or(0)).await.map(Json) }),
        )
        .route(
            "/api/v1/gateway/pilot",
            post(|State(c): State<Ctl>, Json(b): Json<PilotBody>| async move { c.pilot_apply(b.device_ip, b.wan, b.minutes).await.map(Json) })
                .delete(|State(c): State<Ctl>| async move { c.pilot_undo("ended from the web interface").await.map(Json) }),
        )
        .route("/api/v1/gateway/undo", post(|State(c): State<Ctl>, Json(b): Json<GatewayBody>| async move { c.gateway_undo(b.iface).await.map(Json) }))
        .route(
            "/api/v1/routing",
            get(|| async {
                Json(json!({ "routes": crate::insight::routes(), "gateway": crate::insight::default_gateway().map(|(g, i)| json!({ "address": g, "interface": i })), "interfaces": interfaces().into_iter().map(|(n, ip)| json!({ "name": n, "ip": ip })).collect::<Vec<_>>() }))
            }),
        )
        .route("/api/v1/diagnostics", post(|State(c): State<Ctl>| async move { Json(crate::insight::diagnostics(&c).await) }))
        .route("/api/v1/updates", get(|State(c): State<Ctl>| async move { Json(crate::insight::check_updates(&c).await) }))
        .merge(qlog::routes())
        .merge(local::routes())
        .merge(mobile::routes())
        .merge(backup::routes())
        .merge(games::routes())
        .merge(alerts::routes())
        .merge(auto::routes())
        .merge(family::routes())
        .merge(internet::routes())
        .merge(scan::routes())
        .merge(routers::routes())
        .merge(groups::routes())
        .merge(quarantine::routes())
        .merge(sync::routes())
        .merge(doctor::routes())
        .merge(metrics::routes())
        .merge(protect::routes())
        .with_state(ctl)
        .route_layer(axum::middleware::from_fn_with_state(app, shared_api::auth::guard))
}

/// Weekday (0 = Monday) and minute of the day in the server's local time.
fn local_weekday_minute(unix: i64) -> (u8, u16) {
    #[cfg(unix)]
    {
        let t: libc::time_t = unix as libc::time_t;
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        // SAFETY: localtime_r only writes into `tm`, which lives for the call.
        if !unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
            return (((tm.tm_wday + 6) % 7) as u8, (tm.tm_hour * 60 + tm.tm_min) as u16);
        }
    }
    let days = unix.div_euclid(86_400);
    (((days + 3).rem_euclid(7)) as u8, (unix.rem_euclid(86_400) / 60) as u16)
}

/// Hysteresis for automatic selection: a challenger must beat the current resolver by 15 % and
/// 2 ms; any answering resolver beats one that does not answer reliably.
fn clearly_better(best: Option<f64>, first: Option<f64>) -> bool {
    match (best, first) {
        (Some(b), Some(f)) => b < f * 0.85 && f - b >= 2.0,
        (Some(_), None) => true,
        _ => false,
    }
}

/// Background work: interface traffic sampling and automatic resolver selection (interval from
/// the settings, read again before every run so changes apply without a restart).
pub fn spawn_background(ctl: Ctl) -> Vec<tokio::task::JoinHandle<()>> {
    // Connection type (NAT, CGNAT, IPv6): once after start, then every 6 hours. Light: two STUN
    // packets and a short trace.
    let nc = ctl.clone();
    let netcheck = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(120)).await;
        loop {
            let r = crate::netcheck::run().await;
            tracing::info!(verdict = %r["verdict"], "connection type check");
            *nc.netcheck.lock() = Some(r);
            tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
        }
    });
    let t = ctl.traffic.clone().spawn();
    let c2 = ctl.clone();
    let ctl3 = ctl.clone();
    let e = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(20));
        loop {
            tick.tick().await;
            c2.expire_rules().await;
            c2.expire_pilot().await;
            c2.expire_policies();
            c2.refresh_policies();
            c2.apply_family();
        }
    });
    let a = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(45)).await;
        loop {
            if let Some(r) = ctl.auto_select_once().await {
                tracing::info!(%r, "resolver order changed");
            }
            let every = ctl.settings.lock().auto_select_every();
            tokio::time::sleep(every).await;
        }
    });
    ctl3.apply_local();
    ctl3.apply_family();
    ctl3.apply_protect();
    let al = alerts::spawn(ctl3.clone());
    let au = auto::spawn(ctl3.clone());
    let sy = sync::spawn(ctl3.clone());
    let it = internet::spawn(ctl3.clone());
    let sc = scan::spawn(ctl3.clone());
    let rt = routers::spawn(ctl3.clone());
    let gm = games::spawn(ctl3.clone());
    let bk = backup::spawn(ctl3.clone());
    let ql = qlog::spawn(ctl3.clone());
    vec![
        t,
        a,
        e,
        netcheck,
        ql,
        bk,
        gm,
        al,
        au,
        sy,
        it,
        sc,
        rt,
        crate::health::HealthState::spawn(ctl3),
    ]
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
    fn selection_hysteresis() {
        assert!(clearly_better(Some(10.0), Some(20.0)));
        assert!(!clearly_better(Some(18.0), Some(20.0)), "10 % is not enough");
        assert!(!clearly_better(Some(1.0), Some(2.5)), "under 2 ms is noise");
        assert!(clearly_better(Some(50.0), None), "current one is failing");
        assert!(!clearly_better(None, Some(5.0)));
    }

    #[test]
    fn catalog_uses_https() {
        assert!(CATALOG.iter().all(|(_, u, _, _, _)| u.starts_with("https://")));
        assert_eq!(CATALOG.iter().filter(|c| c.3).count(), 1, "exactly one list is preselected");
    }
}
