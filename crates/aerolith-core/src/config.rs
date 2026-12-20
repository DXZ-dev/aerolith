//! Strongly typed configuration. Unknown keys are rejected so typos never silently fall back to defaults.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub dns: DnsConfig,
    pub cache: CacheConfig,
    pub filter: FilterConfig,
    pub api: ApiConfig,
    pub storage: StorageConfig,
    pub logging: LoggingConfig,
    pub updates: UpdateConfig,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamProtocol {
    Udp,
    Tcp,
    /// DNS over TLS (port 853). Needs `tls_name`.
    Dot,
    /// DNS over HTTPS (HTTP/2, port 443). Needs `tls_name`.
    Doh,
}

impl UpstreamProtocol {
    pub fn encrypted(self) -> bool {
        matches!(self, Self::Dot | Self::Doh)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    pub name: String,
    pub address: SocketAddr,
    #[serde(default = "default_protocol")]
    pub protocol: UpstreamProtocol,
    /// Server name checked against the certificate (DoT/DoH), e.g. `cloudflare-dns.com`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_name: Option<String>,
    /// DoH path, default `/dns-query`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doh_path: Option<String>,
}

impl UpstreamConfig {
    pub fn plain(name: impl Into<String>, address: SocketAddr, protocol: UpstreamProtocol) -> Self {
        Self {
            name: name.into(),
            address,
            protocol,
            tls_name: None,
            doh_path: None,
        }
    }
}
fn default_protocol() -> UpstreamProtocol {
    UpstreamProtocol::Udp
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum BlockMode {
    /// Answer A/AAAA with 0.0.0.0 / ::, other types with an empty NOERROR answer.
    #[default]
    NullIp,
    /// Answer NXDOMAIN.
    Nxdomain,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct DnsConfig {
    pub listen: Vec<SocketAddr>,
    pub upstreams: Vec<UpstreamConfig>,
    pub upstream_timeout_ms: u64,
    /// Consecutive failures before an upstream is marked unhealthy.
    pub failure_threshold: u32,
    /// Seconds an unhealthy upstream waits before it is probed again.
    pub recovery_secs: u64,
    pub block_mode: BlockMode,
    /// TTL used for synthesized block answers.
    pub block_ttl: u32,
    /// Addresses (usually port 853) that serve DNS over TLS to your own devices. Needs `api.tls`
    /// (the web interface certificate is used). Empty = off. Private-network clients only.
    pub dot_listen: Vec<SocketAddr>,
}
impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            listen: vec!["127.0.0.1:15353".parse().unwrap()],
            upstreams: vec![
                UpstreamConfig::plain("Cloudflare", "1.1.1.1:53".parse().unwrap(), UpstreamProtocol::Udp),
                UpstreamConfig::plain("Quad9", "9.9.9.9:53".parse().unwrap(), UpstreamProtocol::Udp),
            ],
            upstream_timeout_ms: 2000,
            failure_threshold: 3,
            recovery_secs: 30,
            block_mode: BlockMode::NullIp,
            block_ttl: 60,
            dot_listen: vec![],
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum CacheProfile {
    #[default]
    Balanced,
    MaximumPerformance,
    LowMemory,
    Server,
    Gaming,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct CacheConfig {
    pub enabled: bool,
    pub profile: CacheProfile,
    /// Overrides the profile's entry capacity when set.
    pub max_entries: Option<usize>,
    /// Upper bound applied to upstream TTLs (lowering only, never extending).
    pub max_ttl: u32,
    /// Utilisation thresholds in percent: purge expired / evict / intensive.
    pub thresholds: [u8; 3],
    /// Refresh popular names in the background shortly before they expire, so they are always
    /// answered from the cache.
    pub prefetch: bool,
    /// RFC 8767 serve-stale: when every upstream fails, answer with an expired record (TTL 30 s)
    /// that expired at most this many seconds ago. 0 disables it.
    pub serve_stale_secs: u32,
}
impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            profile: CacheProfile::Balanced,
            max_entries: None,
            max_ttl: 86_400,
            thresholds: [70, 85, 95],
            prefetch: true,
            serve_stale_secs: 86_400,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ListSource {
    pub name: String,
    /// Local file path. Remote URLs are handled by the list manager (phase 3).
    pub path: PathBuf,
    #[serde(default = "yes")]
    pub enabled: bool,
}
fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct FilterConfig {
    pub enabled: bool,
    pub lists: Vec<ListSource>,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    /// Your own rules, one per line (domains, wildcards, regular expressions, exceptions).
    pub custom: String,
}

// Filtering is the product's purpose: on unless the configuration turns it off.
impl Default for FilterConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            lists: vec![],
            allow: vec![],
            deny: vec![],
            custom: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct ApiConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
    /// Require administrator login for the web interface and API (strongly recommended).
    pub require_auth: bool,
    /// Hours a login stays valid without being used; every use extends it (sliding expiry).
    pub session_hours: u32,
    /// HTTPS for the web interface and API. Required for any non-loopback `listen` address.
    pub tls: TlsMode,
    /// Certificate and key (PEM) for `tls = "custom"`.
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// Accept connections from public (non-private) IP addresses. Off: only loopback, RFC 1918,
    /// CGNAT, link-local and IPv6 ULA clients may connect.
    pub allow_public_clients: bool,
    /// Serve DNS over HTTPS at `/dns-query` on the web interface address (needs `tls`).
    pub doh: bool,
}
impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: "127.0.0.1:8053".parse().unwrap(),
            require_auth: true,
            session_hours: 720,
            tls: TlsMode::Off,
            tls_cert: None,
            tls_key: None,
            allow_public_clients: false,
            doh: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    /// Plain HTTP; only allowed on loopback addresses.
    #[default]
    Off,
    /// Generate (once) and use a self-signed certificate stored in the data directory.
    SelfSigned,
    /// Use `tls_cert` / `tls_key`.
    Custom,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct StorageConfig {
    pub data_dir: PathBuf,
}
impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("data"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct LoggingConfig {
    pub level: String,
    pub json: bool,
    /// Per-query logging (privacy sensitive). Off by default.
    pub query_log: bool,
}
impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
            json: false,
            query_log: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields, default)]
pub struct UpdateConfig {
    /// GitHub owner of the official repository. Empty = update checks disabled.
    pub github_owner: String,
    pub github_repo: String,
    pub auto_check: bool,
}

impl Config {
    pub fn from_toml_str(s: &str) -> Result<Self> {
        let cfg: Config = toml::from_str(s).map_err(|e| Error::Config(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Self::from_toml_str(&text)
    }

    /// Semantic validation beyond what the type system enforces.
    pub fn validate(&self) -> Result<()> {
        let bad = |m: &str| Err(Error::Config(m.to_string()));
        if self.dns.listen.is_empty() {
            return bad("dns.listen must contain at least one address");
        }
        for u in &self.dns.upstreams {
            if u.protocol.encrypted()
                && u.tls_name
                    .as_deref()
                    .is_none_or(|n| n.is_empty() || n.contains(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-')))
            {
                return Err(Error::Config(format!(
                    "upstream {}: DoT/DoH needs a valid tls_name (the certificate's host name)",
                    u.name
                )));
            }
        }
        if self.dns.upstreams.is_empty() {
            return bad("dns.upstreams must contain at least one upstream");
        }
        if !(50..=30_000).contains(&self.dns.upstream_timeout_ms) {
            return bad("dns.upstream_timeout_ms must be between 50 and 30000");
        }
        if self.dns.failure_threshold == 0 {
            return bad("dns.failure_threshold must be >= 1");
        }
        let [a, b, c] = self.cache.thresholds;
        if !(a < b && b < c && c <= 100) {
            return bad("cache.thresholds must be strictly increasing and <= 100");
        }
        if !(1..=720).contains(&self.api.session_hours) {
            return bad("api.session_hours must be between 1 and 720");
        }
        if self.cache.max_entries == Some(0) {
            return bad("cache.max_entries must be > 0");
        }
        if self.updates.github_owner.is_empty() != self.updates.github_repo.is_empty() {
            return bad("updates.github_owner and updates.github_repo must be set together");
        }
        if self.api.enabled && !self.api.listen.ip().is_loopback() {
            if self.api.tls == TlsMode::Off {
                return bad("api.listen is not a loopback address: set api.tls = \"self_signed\" or \"custom\" so passwords never travel unencrypted");
            }
            if !self.api.require_auth {
                return bad("api.require_auth must be true when api.listen is not a loopback address");
            }
        }
        if !self.dns.dot_listen.is_empty() && (!self.api.enabled || self.api.tls == TlsMode::Off) {
            return bad("dns.dot_listen needs the web interface with api.tls = \"self_signed\" or \"custom\" (its certificate is used for DNS over TLS)");
        }
        if self.api.tls == TlsMode::Custom && (self.api.tls_cert.is_none() || self.api.tls_key.is_none()) {
            return bad("api.tls = \"custom\" needs api.tls_cert and api.tls_key");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_upstreams_need_a_certificate_name() {
        let mut cfg = Config::default();
        let mut u = UpstreamConfig::plain("x", "1.1.1.1:853".parse().unwrap(), UpstreamProtocol::Dot);
        cfg.dns.upstreams = vec![u.clone()];
        assert!(cfg.validate().is_err());
        u.tls_name = Some("cloudflare-dns.com".into());
        cfg.dns.upstreams = vec![u];
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn defaults_are_valid() {
        Config::default().validate().unwrap();
    }

    #[test]
    fn example_config_parses() {
        let text = include_str!("../../../config/aerolith.example.toml");
        let cfg = Config::from_toml_str(text).unwrap();
        assert!(!cfg.dns.upstreams.is_empty());
    }

    #[test]
    fn linux_template_parses() {
        let cfg = Config::from_toml_str(include_str!("../../../installers/linux/aerolith.toml")).unwrap();
        assert!(cfg.api.listen.ip().is_loopback());
        assert_eq!(cfg.storage.data_dir, std::path::PathBuf::from("/var/lib/aerolith"));
    }

    #[test]
    fn dot_needs_tls() {
        assert!(Config::from_toml_str("[dns]\ndot_listen = [\"127.0.0.1:853\"]\n").is_err());
        assert!(Config::from_toml_str("[dns]\ndot_listen = [\"127.0.0.1:853\"]\n[api]\ntls = \"self_signed\"\n").is_ok());
    }

    #[test]
    fn lan_api_requires_tls_and_auth() {
        assert!(Config::from_toml_str("[api]\nlisten = \"0.0.0.0:8053\"\n").is_err());
        assert!(Config::from_toml_str("[api]\nlisten = \"0.0.0.0:8053\"\ntls = \"self_signed\"\nrequire_auth = false\n").is_err());
        assert!(Config::from_toml_str("[api]\nlisten = \"0.0.0.0:8053\"\ntls = \"self_signed\"\n").is_ok());
        assert!(Config::from_toml_str("[api]\ntls = \"custom\"\n").is_err());
    }

    #[test]
    fn filtering_is_on_by_default() {
        assert!(Config::default().filter.enabled);
        assert!(Config::from_toml_str("[dns]\n").unwrap().filter.enabled);
        assert!(!Config::from_toml_str("[filter]\nenabled = false\n").unwrap().filter.enabled);
    }

    #[test]
    fn unknown_keys_rejected() {
        let err = Config::from_toml_str("[dns]\nlisten_typo = []\n").unwrap_err();
        assert!(err.to_string().contains("listen_typo"));
    }

    #[test]
    fn bad_thresholds_rejected() {
        assert!(Config::from_toml_str("[cache]\nthresholds = [90, 80, 95]\n").is_err());
    }

    #[test]
    fn partial_update_config_rejected() {
        assert!(Config::from_toml_str("[updates]\ngithub_owner = \"x\"\n").is_err());
    }
}
