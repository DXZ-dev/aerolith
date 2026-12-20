//! Settings changed from the web interface. They are stored by the service in
//! `data_dir/settings.toml` (the only place it may write; `/etc` stays read-only to it) and applied
//! on top of the administrator's configuration file. Deleting the file restores the file's values.
use crate::config::{Config, ListSource, TlsMode, UpstreamConfig};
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
    /// Re-order the upstreams by measured speed every few hours.
    pub auto_select: bool,
    /// Names given to devices in the interface, keyed by MAC address (or IP when no MAC is known).
    pub device_names: std::collections::BTreeMap<String, String>,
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
        if let Some(u) = &self.upstreams {
            if u.len() > 8 {
                return Err(Error::Config("at most 8 upstream resolvers".into()));
            }
            cfg.dns.upstreams = u.clone();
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
