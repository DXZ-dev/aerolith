//! Settings changed from the web interface. They are stored by the service in
//! `data_dir/settings.toml` (the only place it may write; `/etc` stays read-only to it) and applied
//! on top of the administrator's configuration file. Deleting the file restores the file's values.
use crate::config::{CacheProfile, Config, ListSource, TlsMode, UpstreamConfig};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

pub const FILE_NAME: &str = "settings.toml";

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    /// Replaces `[dns] listen` when set.
    pub dns_listen: Option<Vec<SocketAddr>>,
    /// Replaces `[api] listen` when set. A non-loopback address turns on the self-signed certificate
    /// if the configuration file has TLS off.
    pub web_listen: Option<SocketAddr>,
    /// Blocklists downloaded from the internet.
    pub lists: Vec<RemoteList>,
    /// Replaces `[dns] upstreams` when set (order = preference).
    pub upstreams: Option<Vec<UpstreamConfig>>,
    /// Keep the best-measured upstream first, checked periodically (default: on).
    pub auto_select: Option<bool>,
    /// Minutes between automatic measurements (default 10, 5–1440).
    pub auto_select_minutes: Option<u32>,
    /// Scan interval in seconds (30 s to 24 h); takes precedence over the older `auto_select_minutes`.
    pub auto_select_secs: Option<u32>,
    /// Prefer DNS over TLS/HTTPS resolvers for the automatic selection (default: on).
    pub encrypted_dns: Option<bool>,
    /// Cache profile chosen in the interface; unset means automatic (by this machine's memory).
    pub cache_profile: Option<CacheProfile>,
    /// Lists defined in the configuration file that were turned `off` or `removed` in the interface
    /// (the file itself is never edited). Keyed by list name.
    pub local_lists: std::collections::BTreeMap<String, String>,
    /// Names given to devices in the interface, keyed by MAC address (or IP when no MAC is known).
    /// Queue each interface had before AEROLITH installed its smart queue (to restore it exactly).
    /// The one device currently allowed to use this server as its gateway (pilot), until `until_unix`.
    pub gateway_pilot: Option<GatewayPilot>,
    /// Service categories blocked per device (key: MAC, or IP when unknown), optionally temporary.
    pub device_policies: std::collections::BTreeMap<String, DevicePolicy>,
    pub gateway_previous: std::collections::BTreeMap<String, String>,
    pub device_names: std::collections::BTreeMap<String, String>,
    /// Your own allow/deny rules (applied before any blocklist), optionally temporary.
    pub rules: Vec<UserRule>,
    /// Your own rules as text (see the filter engine's `custom` syntax); checked before the lists.
    pub custom_rules: String,
    /// Query log: `off`, `memory` (default: recent queries in RAM, gone at restart) or `disk`.
    pub query_log_mode: Option<String>,
    /// Days of history kept when the mode is `disk` (default 7).
    pub query_log_days: Option<u32>,
    /// Your own DNS names (`nas.home` or `*.home` → an address or another name).
    pub rewrites: Vec<Rewrite>,
    /// Domains answered by another server (for example `lan` by the router).
    pub forwards: Vec<Forward>,
    /// Force the safe mode of Google, Bing, YouTube and DuckDuckGo.
    pub safe_search: Option<bool>,
    /// `null_ip` (0.0.0.0 / ::) or `nxdomain` for blocked names; default from the configuration file.
    pub block_mode: Option<String>,
    /// Queries per second one device may send before extra ones are dropped (0 = no limit; default 1000).
    pub rate_limit_qps: Option<u32>,
    pub alerts: Option<Alerts>,
    /// Hardware addresses of devices already seen, so a new one can be announced.
    pub known_devices: Vec<String>,
    /// Rules that change what is blocked while a device is doing something (see [`AutoProfile`]).
    pub auto_profiles: Vec<AutoProfile>,
    /// Internet paused until a Unix time, by device key (MAC or IP); `*` pauses everyone.
    pub pauses: std::collections::BTreeMap<String, i64>,
    /// Devices (MAC or IP) that skip the blocklists.
    pub filter_off: Vec<String>,
    /// New devices cannot look up names until approved (see `control::quarantine`).
    pub quarantine: bool,
    /// MAC addresses waiting for approval while `quarantine` is on.
    pub quarantined: Vec<String>,
    /// Answer Firefox's secure-DNS check with "does not exist" so it keeps using this server (default: on).
    pub secure_dns_check: Option<bool>,
    /// Week (days since 1970 ÷ 7) of the last weekly report sent, so it goes out once.
    pub last_report_week: Option<i64>,
    /// This server mirrors the shared settings of another AEROLITH server (see [`SyncCfg`]).
    pub sync: Option<SyncCfg>,
    /// Minutes between automatic light speed tests (0 = off; default 60).
    pub speed_every_min: Option<u32>,
    /// Routers and switches AEROLITH reads from (read-only; see [`RouterCfg`]).
    pub routers: Vec<RouterCfg>,
    /// Named groups of devices (name -> device keys: MAC or IP) so one action reaches all of them.
    pub groups: std::collections::BTreeMap<String, Vec<String>>,
}

/// Where alerts go and which events send one.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Alerts {
    pub telegram_token: Option<String>,
    pub telegram_chat: Option<String>,
    pub webhook_url: Option<String>,
    /// ntfy topic address, e.g. `https://ntfy.sh/my-topic` (or your own ntfy server).
    pub ntfy_url: Option<String>,
    /// Home Assistant address (`http://192.168.x.x:8123`) and a long-lived access token; every alert is
    /// sent as the event `aerolith_alert`, and also as a notification when `ha_service` is set.
    pub ha_url: Option<String>,
    pub ha_token: Option<String>,
    pub ha_service: Option<String>,
    /// dns_down, dns_recovered, list_failed, new_device, anomaly, backup_failed, weekly_report
    pub events: Vec<String>,
}

/// "While a device is doing `when`, block `block` on `target` for at least `hold_min` minutes."
/// The activity is read from DNS lookups of known services in the last few minutes; blocking only
/// affects new lookups, so connections already open keep working.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AutoProfile {
    pub name: String,
    pub enabled: bool,
    /// Category that triggers the rule (one of [`POLICY_CATEGORIES`]).
    pub when: String,
    /// Devices (MAC or IP) whose activity triggers it; any device when empty.
    #[serde(default)]
    pub devices: Vec<String>,
    /// Categories blocked while it is active.
    pub block: Vec<String>,
    /// `same_device` (the one doing the activity) or `other_devices` (everyone else).
    pub target: String,
    /// Minutes the block stays after the activity was last seen.
    pub hold_min: u32,
}

impl AutoProfile {
    pub fn validate(&self) -> std::result::Result<(), String> {
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > 60 {
            return Err("the profile needs a name of up to 60 characters".into());
        }
        if !POLICY_CATEGORIES.contains(&self.when.as_str()) {
            return Err(format!("“{}” is not a known activity", self.when));
        }
        if self.block.is_empty() || self.block.iter().any(|c| !POLICY_CATEGORIES.contains(&c.as_str())) {
            return Err("choose at least one known category to block".into());
        }
        if !matches!(self.target.as_str(), "same_device" | "other_devices") {
            return Err("the target must be the same device or the other devices".into());
        }
        if self.target == "same_device" && self.block.contains(&self.when) {
            return Err("a profile cannot block, on the same device, the activity that triggers it".into());
        }
        if !(1..=240).contains(&self.hold_min) {
            return Err("the block must last between 1 and 240 minutes".into());
        }
        if self.devices.len() > 64
            || self.devices.iter().any(|d| {
                let d = d.trim();
                let group = d.strip_prefix("group:").is_some_and(|g| !g.is_empty() && g.len() <= 40);
                !group && d.parse::<std::net::IpAddr>().is_err() && !(d.len() == 17 && d.split(':').count() == 6)
            })
        {
            return Err("devices must be MAC or IP addresses, or group:NAME (at most 64)".into());
        }
        Ok(())
    }
}

pub const ALERT_EVENTS: [&str; 11] = [
    "dns_down",
    "dns_recovered",
    "list_failed",
    "new_device",
    "anomaly",
    "backup_failed",
    "weekly_report",
    "speed_low",
    "service_down",
    "router_down",
    "smart_device_new",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Rewrite {
    pub name: String,
    /// An IPv4/IPv6 address, or a host name (answered as an alias).
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    pub domain: String,
    /// `address` or `address:port` (port 53 when missing).
    pub server: String,
}

/// `nas.home` or `*.home`, lower-cased; `None` when invalid.
pub fn clean_rewrite_name(n: &str) -> Option<String> {
    let n = n.trim().to_ascii_lowercase();
    match n.strip_prefix("*.") {
        Some(base) => clean_domain(base).map(|b| format!("*.{b}")),
        None if n.contains('*') => None,
        None => clean_domain(&n),
    }
}

/// `ip` or `ip:port` / `[v6]:port` → socket address (port 53 by default).
pub fn parse_server(s: &str) -> Option<std::net::SocketAddr> {
    let s = s.trim();
    s.parse()
        .ok()
        .or_else(|| s.parse::<std::net::IpAddr>().ok().map(|ip| std::net::SocketAddr::new(ip, 53)))
}

/// What one device may not reach: categories of known services, until a time (None = until removed).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DevicePolicy {
    pub blocked: Vec<String>,
    pub until_unix: Option<i64>,
    /// Only enforced at these times (the server's local time); always when missing.
    #[serde(default)]
    pub schedule: Option<Schedule>,
}

/// Days (0 = Monday … 6 = Sunday) and a daily window in minutes since midnight. A window that ends
/// before it starts (22:00–07:00) runs past midnight, and belongs to the day it started on.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    pub days: Vec<u8>,
    pub from_min: u16,
    pub to_min: u16,
}

impl Schedule {
    pub fn valid(&self) -> bool {
        !self.days.is_empty()
            && self.days.len() <= 7
            && self.days.iter().all(|d| *d < 7)
            && self.from_min < 1440
            && self.to_min < 1440
            && self.from_min != self.to_min
    }

    pub fn active(&self, weekday: u8, minute: u16) -> bool {
        if self.from_min < self.to_min {
            self.days.contains(&weekday) && minute >= self.from_min && minute < self.to_min
        } else if minute >= self.from_min {
            self.days.contains(&weekday)
        } else if minute < self.to_min {
            self.days.contains(&((weekday + 6) % 7))
        } else {
            false
        }
    }
}

/// Follow another AEROLITH server: its rules, lists, names and profiles replace this server's.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SyncCfg {
    /// `https://192.168.1.10:8053` of the main server (a private address).
    pub primary_url: String,
    /// A read-only API token created on the main server.
    pub token: String,
    pub every_min: u32,
}

/// A router or switch AEROLITH reads status from. Only read requests are ever sent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RouterCfg {
    /// Short id used in the API (letters, digits, dashes).
    pub id: String,
    pub name: String,
    /// `mikrotik` (RouterOS 7 REST API), `openwrt` (ubus over HTTPS) or `snmp` (v2c, read-only community in `password`).
    pub kind: String,
    /// `https://192.168.88.1` (a private address; the certificate is usually self-signed).
    pub url: String,
    pub user: String,
    pub password: String,
    pub every_min: u32,
}

pub const ROUTER_KINDS: &[&str] = &["mikrotik", "openwrt", "snmp"];

/// What is shared between servers. Hardware-specific choices (cache profile, listen addresses,
/// resolvers), secrets (alert channels, tokens) and local state (known devices, pauses) are not.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields, default)]
pub struct SyncExport {
    /// (name, url, enabled)
    pub lists: Vec<(String, String, bool)>,
    pub rules: Vec<UserRule>,
    pub custom_rules: String,
    pub rewrites: Vec<Rewrite>,
    pub forwards: Vec<Forward>,
    pub device_policies: std::collections::BTreeMap<String, DevicePolicy>,
    pub device_names: std::collections::BTreeMap<String, String>,
    pub auto_profiles: Vec<AutoProfile>,
    pub filter_off: Vec<String>,
    pub safe_search: Option<bool>,
    pub block_mode: Option<String>,
    pub rate_limit_qps: Option<u32>,
    pub secure_dns_check: Option<bool>,
}

impl Settings {
    pub fn export_shared(&self) -> SyncExport {
        SyncExport {
            lists: self.lists.iter().map(|l| (l.name.clone(), l.url.clone(), l.enabled)).collect(),
            rules: self.rules.clone(),
            custom_rules: self.custom_rules.clone(),
            rewrites: self.rewrites.clone(),
            forwards: self.forwards.clone(),
            device_policies: self.device_policies.clone(),
            device_names: self.device_names.clone(),
            auto_profiles: self.auto_profiles.clone(),
            filter_off: self.filter_off.clone(),
            safe_search: self.safe_search,
            block_mode: self.block_mode.clone(),
            rate_limit_qps: self.rate_limit_qps,
            secure_dns_check: self.secure_dns_check,
        }
    }

    /// Replaces the shared part with `e`. Lists already here keep their downloaded copy.
    pub fn import_shared(&mut self, e: SyncExport) {
        let old = std::mem::take(&mut self.lists);
        self.lists = e
            .lists
            .into_iter()
            .map(|(name, url, enabled)| match old.iter().find(|l| l.url == url) {
                Some(l) => RemoteList {
                    name,
                    enabled,
                    ..l.clone()
                },
                None => RemoteList {
                    id: format!("{:08x}", rand_id(&url)),
                    name,
                    url,
                    enabled,
                    updated_unix: None,
                    last_attempt_unix: None,
                    rules: None,
                    last_error: None,
                },
            })
            .collect();
        self.rules = e.rules;
        self.custom_rules = e.custom_rules;
        self.rewrites = e.rewrites;
        self.forwards = e.forwards;
        self.device_policies = e.device_policies;
        self.device_names = e.device_names;
        self.auto_profiles = e.auto_profiles;
        self.filter_off = e.filter_off;
        self.safe_search = e.safe_search;
        self.block_mode = e.block_mode;
        self.rate_limit_qps = e.rate_limit_qps;
        self.secure_dns_check = e.secure_dns_check;
    }
}

/// `https://host[:port]` with nothing else (no path, query or credentials).
fn reqwest_free_url_ok(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("https://") else { return false };
    !rest.is_empty() && !rest.contains(['/', '?', '#', '@', ' ']) && rest.len() < 100
}

fn rand_id(seed: &str) -> u32 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    seed.hash(&mut h);
    std::time::SystemTime::now().hash(&mut h);
    h.finish() as u32
}

/// A device key: a MAC address (`aa:bb:cc:dd:ee:ff`) or an IP address.
pub fn valid_device_key(k: &str) -> bool {
    k.parse::<std::net::IpAddr>().is_ok()
        || (k.len() == 17 && k.split(':').count() == 6 && k.chars().all(|c| c.is_ascii_hexdigit() || c == ':'))
}

/// Categories the service list knows.
pub const POLICY_CATEGORIES: [&str; 5] = ["gaming", "streaming", "downloads", "social", "video"];

/// Pilot of gateway mode: one device, a time limit, and what to put back when it ends.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GatewayPilot {
    pub device_ip: String,
    pub wan: String,
    pub previous_ip_forward: String,
    pub until_unix: i64,
}

/// An allow or deny rule for a domain and all of its subdomains.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UserRule {
    pub domain: String,
    /// `allow` (never block) or `deny` (always block).
    pub action: String,
    /// Temporary exception: the rule disappears at this Unix time.
    pub until_unix: Option<i64>,
    pub created_unix: i64,
}

impl UserRule {
    pub fn expired(&self, now: i64) -> bool {
        self.until_unix.is_some_and(|u| u <= now)
    }
}

/// Lower-cases and checks a domain typed by the user; `None` when it is not a valid name.
pub fn clean_domain(d: &str) -> Option<String> {
    let d = d.trim().trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase();
    let ok = !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    ok.then_some(d)
}

/// Cache profile suited to `mem_bytes` of RAM: automatic mode never takes more than a small share.
pub fn auto_cache_profile(mem_bytes: Option<u64>) -> CacheProfile {
    match mem_bytes {
        Some(m) if m < 1 << 30 => CacheProfile::LowMemory,
        Some(m) if m < 3 << 30 => CacheProfile::Balanced,
        Some(_) => CacheProfile::MaximumPerformance,
        None => CacheProfile::Balanced,
    }
}

/// The memory limit of the container or plan this runs in, when there is one.
pub fn memory_limit() -> Option<u64> {
    ["/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"]
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok()?.trim().parse::<u64>().ok())
        // "max" does not parse and huge values mean "no limit".
        .find(|v| *v > 0 && *v < 1 << 50)
}

/// Memory this service may really use: the machine's, or the container limit if that is smaller.
pub fn total_memory() -> Option<u64> {
    let machine = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("MemTotal:")?.split_whitespace().next()?.parse::<u64>().ok())
        })
        .map(|k| k * 1024);
    match (machine, memory_limit()) {
        (Some(m), Some(l)) => Some(m.min(l)),
        (m, l) => m.or(l),
    }
}

impl Settings {
    pub fn nx_block(&self, base: &crate::config::Config) -> bool {
        match self.block_mode.as_deref() {
            Some(m) => m == "nxdomain",
            None => base.dns.block_mode == crate::config::BlockMode::Nxdomain,
        }
    }
    pub fn speed_every(&self) -> u32 {
        self.speed_every_min.unwrap_or(60)
    }
    pub fn secure_dns_check_on(&self) -> bool {
        self.secure_dns_check.unwrap_or(true)
    }
    pub fn rate_limit(&self) -> u32 {
        self.rate_limit_qps.unwrap_or(1000)
    }
    pub fn query_log_mode(&self) -> &str {
        self.query_log_mode.as_deref().unwrap_or("memory")
    }
    pub fn query_log_days(&self) -> u32 {
        self.query_log_days.unwrap_or(7)
    }
    pub fn encrypted_on(&self) -> bool {
        self.encrypted_dns.unwrap_or(true)
    }
    pub fn auto_select_on(&self) -> bool {
        self.auto_select.unwrap_or(true)
    }
    pub fn auto_select_every(&self) -> std::time::Duration {
        let secs = self
            .auto_select_secs
            .or(self.auto_select_minutes.map(|m| m.saturating_mul(60)))
            .unwrap_or(60);
        std::time::Duration::from_secs(u64::from(secs.clamp(30, 86_400)))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RemoteList {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Last successful download (unix seconds).
    #[serde(default)]
    pub updated_unix: Option<i64>,
    #[serde(default)]
    pub last_attempt_unix: Option<i64>,
    /// Rules found in the last successful download.
    #[serde(default)]
    pub rules: Option<usize>,
    /// Why the last attempt failed (the previous good copy stays in use).
    #[serde(default)]
    pub last_error: Option<String>,
}
fn yes() -> bool {
    true
}

impl RemoteList {
    pub fn file(&self, data_dir: &Path) -> PathBuf {
        lists_dir(data_dir).join(format!("{}.txt", self.id))
    }
}

pub fn lists_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("lists")
}

impl Settings {
    pub fn path(data_dir: &Path) -> PathBuf {
        data_dir.join(FILE_NAME)
    }

    /// Missing file → no overrides.
    pub fn load(data_dir: &Path) -> Result<Self> {
        match std::fs::read_to_string(Self::path(data_dir)) {
            Ok(t) => toml::from_str(&t).map_err(|e| Error::Config(format!("{}: {e}", FILE_NAME))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Atomic write (temporary file + rename) so a crash never leaves a half-written file.
    pub fn save(&self, data_dir: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self).map_err(|e| Error::Config(e.to_string()))?;
        let path = Self::path(data_dir);
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, format!("# Written by AEROLITH when settings are changed in the web interface.\n# Delete this file to go back to the values in the configuration file.\n\n{text}"))?;
        // the file may hold an alert token: only the service account may read it
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// The configuration with these settings applied, validated.
    pub fn apply(&self, base: &Config) -> Result<Config> {
        let mut cfg = base.clone();
        if let Some(l) = &self.dns_listen {
            cfg.dns.listen = l.clone();
        }
        if let Some(w) = self.web_listen {
            cfg.api.listen = w;
            if !w.ip().is_loopback() && cfg.api.tls == TlsMode::Off {
                cfg.api.tls = TlsMode::SelfSigned;
            }
        }
        match self.cache_profile {
            Some(p) => cfg.cache.profile = p,
            // Only when the file keeps the default profile: an explicit choice in the file wins.
            None if base.cache.profile == CacheProfile::Balanced && base.cache.max_entries.is_none() => {
                cfg.cache.profile = auto_cache_profile(total_memory())
            }
            None => {}
        }
        if self.auto_select_secs.is_some_and(|v| !(30..=86_400).contains(&v)) {
            return Err(Error::Config("auto_select_secs must be between 30 and 86400".into()));
        }
        if let Some(m) = self.auto_select_minutes {
            if !(5..=1440).contains(&m) {
                return Err(Error::Config("auto_select_minutes must be between 5 and 1440".into()));
            }
        }
        if let Some(u) = &self.upstreams {
            if u.len() > 8 {
                return Err(Error::Config("at most 8 upstream resolvers".into()));
            }
            cfg.dns.upstreams = u.clone();
        }
        if self.rules.len() > 5000 {
            return Err(Error::Config("at most 5000 custom rules".into()));
        }
        if let Some(m) = &self.query_log_mode {
            if !matches!(m.as_str(), "off" | "memory" | "disk") {
                return Err(Error::Config("query_log_mode must be off, memory or disk".into()));
            }
        }
        if self.query_log_days.is_some_and(|d| !(1..=365).contains(&d)) {
            return Err(Error::Config("query_log_days must be between 1 and 365".into()));
        }
        if let Some(m) = &self.block_mode {
            if !matches!(m.as_str(), "null_ip" | "nxdomain") {
                return Err(Error::Config("block_mode must be null_ip or nxdomain".into()));
            }
        }
        if self.rate_limit_qps.is_some_and(|q| q > 100_000) {
            return Err(Error::Config("rate_limit_qps is too high".into()));
        }
        if let Some(a) = &self.alerts {
            if a.events.iter().any(|e| !ALERT_EVENTS.contains(&e.as_str())) {
                return Err(Error::Config("unknown alert event".into()));
            }
            if a.telegram_token
                .as_deref()
                .is_some_and(|t| t.len() > 200 || t.contains(char::is_whitespace))
                || a.telegram_chat.as_deref().is_some_and(|t| t.len() > 40)
            {
                return Err(Error::Config("the Telegram token or chat id is not valid".into()));
            }
            if a.ha_token
                .as_deref()
                .is_some_and(|t| t.len() > 800 || t.contains(char::is_whitespace))
                || [&a.ntfy_url, &a.ha_url, &a.webhook_url]
                    .iter()
                    .any(|u| u.as_deref().is_some_and(|u| u.len() > 500))
                || a.ha_service.as_deref().is_some_and(|s| s.len() > 80)
            {
                return Err(Error::Config("an alert address, token or service name is not valid".into()));
            }
        }
        if self.speed_every_min.is_some_and(|m| m != 0 && !(15..=1440).contains(&m)) {
            return Err(Error::Config(
                "the speed test interval must be off or between 15 and 1440 minutes".into(),
            ));
        }
        if let Some(s) = &self.sync {
            let ok = reqwest_free_url_ok(&s.primary_url);
            if !ok
                || s.token.is_empty()
                || s.token.len() > 200
                || s.token.contains(char::is_whitespace)
                || !(1..=1440).contains(&s.every_min)
            {
                return Err(Error::Config(
                    "sync needs the main server's https address, a token and 1 to 1440 minutes".into(),
                ));
            }
        }
        if self.groups.len() > 32 {
            return Err(Error::Config("at most 32 device groups".into()));
        }
        for (name, members) in &self.groups {
            if name.trim().is_empty() || name.chars().count() > 40 || name.contains(|c: char| c.is_control() || c == '/') {
                return Err(Error::Config("a group needs a name of up to 40 characters".into()));
            }
            if members.len() > 64 || members.iter().any(|k| !valid_device_key(k)) {
                return Err(Error::Config(format!(
                    "group “{name}” has too many devices or one that is not a MAC or IP address"
                )));
            }
        }
        if self.routers.len() > 16 {
            return Err(Error::Config("at most 16 routers or switches".into()));
        }
        for (i, r) in self.routers.iter().enumerate() {
            let id_ok = !r.id.is_empty() && r.id.len() <= 32 && r.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
            if !id_ok
                || self.routers[..i].iter().any(|o| o.id == r.id)
                || r.name.trim().is_empty()
                || r.name.chars().count() > 60
                || !ROUTER_KINDS.contains(&r.kind.as_str())
                || !(if r.kind == "snmp" {
                    r.url
                        .strip_prefix("snmp://")
                        .is_some_and(|h| !h.is_empty() && h.len() < 60 && !h.contains(['/', '?', '#', '@', ' ']))
                } else {
                    reqwest_free_url_ok(&r.url)
                })
                || r.user.is_empty()
                || r.user.len() > 64
                || r.password.is_empty()
                || r.password.len() > 200
                || !(1..=1440).contains(&r.every_min)
            {
                return Err(Error::Config(format!(
                    "router “{}” is not valid (check address, user, password and interval)",
                    r.id
                )));
            }
        }
        if self.pauses.len() > 512 || self.filter_off.len() > 256 {
            return Err(Error::Config("too many paused or unfiltered devices".into()));
        }
        for k in self.pauses.keys().chain(self.filter_off.iter()) {
            if !valid_device_key(k) && k != "*" {
                return Err(Error::Config(format!("“{k}” is not a device (MAC or IP address)")));
            }
        }
        if self.quarantined.len() > 256 || self.quarantined.iter().any(|k| !valid_device_key(k)) {
            return Err(Error::Config("the quarantine list is not valid".into()));
        }
        if self.filter_off.iter().any(|k| k == "*") {
            return Err(Error::Config(
                "the blocklists cannot be turned off for everyone here; turn the filter off instead".into(),
            ));
        }
        if self.auto_profiles.len() > 20 {
            return Err(Error::Config("at most 20 automatic profiles".into()));
        }
        for p in &self.auto_profiles {
            p.validate().map_err(Error::Config)?;
        }
        if self.known_devices.len() > 4096 {
            return Err(Error::Config("too many known devices".into()));
        }
        if self.rewrites.len() > 500 || self.forwards.len() > 32 {
            return Err(Error::Config("at most 500 local names and 32 forwarded domains".into()));
        }
        for r in &self.rewrites {
            if clean_rewrite_name(&r.name).is_none() {
                return Err(Error::Config(format!("“{}” is not a valid name (use nas.home or *.home)", r.name)));
            }
            if r.target.parse::<std::net::IpAddr>().is_err() && clean_domain(&r.target).is_none() {
                return Err(Error::Config(format!("“{}” is neither an address nor a name", r.target)));
            }
        }
        for f in &self.forwards {
            if clean_domain(&f.domain).is_none() || parse_server(&f.server).is_none() {
                return Err(Error::Config(format!(
                    "forwarded domain “{}” → “{}” is not valid",
                    f.domain, f.server
                )));
            }
        }
        if self.custom_rules.len() > 64 * 1024 {
            return Err(Error::Config("custom rules are larger than 64 KB".into()));
        }
        cfg.filter.custom = self.custom_rules.clone();
        cfg.filter
            .lists
            .retain(|l| self.local_lists.get(&l.name).is_none_or(|a| a != "removed"));
        for l in &mut cfg.filter.lists {
            if self.local_lists.contains_key(&l.name) {
                l.enabled = false;
            }
        }
        let now = crate::journal::now_unix();
        for r in self.rules.iter().filter(|r| !r.expired(now)) {
            match r.action.as_str() {
                "allow" => cfg.filter.allow.push(r.domain.clone()),
                "deny" => cfg.filter.deny.push(r.domain.clone()),
                other => return Err(Error::Config(format!("unknown rule action {other}"))),
            }
        }
        for l in &self.lists {
            cfg.filter.lists.push(ListSource {
                name: l.name.clone(),
                path: l.file(&cfg.storage.data_dir),
                enabled: l.enabled,
            });
        }
        if self.dns_listen.as_ref().is_some_and(|l| l.len() > 16) {
            return Err(Error::Config("at most 16 DNS listen addresses".into()));
        }
        cfg.validate()?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_profile_follows_memory_unless_chosen() {
        assert_eq!(auto_cache_profile(Some(512 << 20)), CacheProfile::LowMemory);
        assert_eq!(auto_cache_profile(Some(2 << 30)), CacheProfile::Balanced);
        assert_eq!(auto_cache_profile(Some(8 << 30)), CacheProfile::MaximumPerformance);
        let st = Settings {
            cache_profile: Some(CacheProfile::Gaming),
            ..Default::default()
        };
        assert_eq!(st.apply(&Config::default()).unwrap().cache.profile, CacheProfile::Gaming);
    }

    #[test]
    fn schedules_cross_midnight_and_belong_to_the_starting_day() {
        let night = Schedule {
            days: vec![4],
            from_min: 22 * 60,
            to_min: 7 * 60,
        }; // Fridays 22:00 to Saturday 07:00
        assert!(night.valid());
        assert!(night.active(4, 23 * 60));
        assert!(night.active(5, 3 * 60), "Saturday 03:00 is still Friday's window");
        assert!(!night.active(5, 8 * 60));
        assert!(!night.active(4, 3 * 60), "Friday 03:00 belongs to Thursday's window");
        let day = Schedule {
            days: vec![0, 1],
            from_min: 8 * 60,
            to_min: 15 * 60,
        };
        assert!(day.active(1, 8 * 60) && !day.active(1, 15 * 60) && !day.active(2, 9 * 60));
        assert!(!Schedule {
            days: vec![],
            from_min: 1,
            to_min: 2
        }
        .valid());
        assert!(!Schedule {
            days: vec![0],
            from_min: 5,
            to_min: 5
        }
        .valid());
    }

    #[test]
    fn user_rules_apply_until_they_expire() {
        let now = crate::journal::now_unix();
        let st = Settings {
            rules: vec![
                UserRule {
                    domain: "a.com".into(),
                    action: "allow".into(),
                    until_unix: None,
                    created_unix: now,
                },
                UserRule {
                    domain: "b.com".into(),
                    action: "deny".into(),
                    until_unix: Some(now + 60),
                    created_unix: now,
                },
                UserRule {
                    domain: "c.com".into(),
                    action: "allow".into(),
                    until_unix: Some(now - 1),
                    created_unix: now,
                },
            ],
            ..Default::default()
        };
        let cfg = st.apply(&Config::default()).unwrap();
        assert_eq!(cfg.filter.allow, vec!["a.com"]);
        assert_eq!(cfg.filter.deny, vec!["b.com"]);
        assert_eq!(clean_domain(" *.Example.COM. ").as_deref(), Some("example.com"));
        assert!(clean_domain("bad domain").is_none() && clean_domain("").is_none() && clean_domain("a..b").is_none());
    }

    #[test]
    fn missing_file_means_no_overrides() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(Settings::load(d.path()).unwrap(), Settings::default());
    }

    #[test]
    fn round_trip_and_apply() {
        let d = tempfile::tempdir().unwrap();
        let s = Settings {
            dns_listen: Some(vec!["127.0.0.1:53".parse().unwrap(), "192.168.1.5:53".parse().unwrap()]),
            web_listen: Some("192.168.1.5:8053".parse().unwrap()),
            lists: vec![RemoteList {
                id: "abc".into(),
                name: "Test".into(),
                url: "https://example.com/list.txt".into(),
                enabled: true,
                updated_unix: Some(1),
                last_attempt_unix: None,
                rules: Some(10),
                last_error: None,
            }],
            ..Default::default()
        };
        s.save(d.path()).unwrap();
        let back = Settings::load(d.path()).unwrap();
        assert_eq!(back, s);
        let mut base = Config::default();
        base.storage.data_dir = d.path().to_path_buf();
        let cfg = back.apply(&base).unwrap();
        assert_eq!(cfg.dns.listen.len(), 2);
        assert_eq!(cfg.api.tls, TlsMode::SelfSigned, "LAN web address turns TLS on");
        assert_eq!(cfg.filter.lists.last().unwrap().path, d.path().join("lists").join("abc.txt"));
    }

    #[test]
    fn invalid_overrides_rejected() {
        let s = Settings {
            dns_listen: Some(vec![]),
            ..Default::default()
        };
        assert!(s.apply(&Config::default()).is_err());
    }

    #[test]
    fn unknown_keys_rejected() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(Settings::path(d.path()), "dns_listn = []\n").unwrap();
        assert!(Settings::load(d.path()).is_err());
    }
}
