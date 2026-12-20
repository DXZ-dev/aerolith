//! TLS for the web interface: a self-signed certificate generated once per installation,
//! or an administrator-provided certificate.
use aerolith_core::config::{ApiConfig, TlsMode};
use anyhow::{bail, Context, Result};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

#[derive(Clone)]
pub struct TlsFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// Returns the certificate/key to use, generating a self-signed pair on first use.
pub fn prepare(api: &ApiConfig, data_dir: &Path) -> Result<Option<TlsFiles>> {
    match api.tls {
        TlsMode::Off => Ok(None),
        TlsMode::Custom => {
            let (Some(cert), Some(key)) = (&api.tls_cert, &api.tls_key) else {
                bail!("api.tls = custom needs tls_cert and tls_key")
            };
            Ok(Some(TlsFiles {
                cert: cert.clone(),
                key: key.clone(),
            }))
        }
        TlsMode::SelfSigned => {
            let dir = data_dir.join("tls");
            let files = TlsFiles {
                cert: dir.join("cert.pem"),
                key: dir.join("key.pem"),
            };
            // `names` lists the addresses the certificate covers. When the web interface moves to
            // an address it does not cover, a new certificate is made (the browser asks once more).
            let names_file = dir.join("names");
            let ip = api.listen.ip();
            let exists = files.cert.exists() && files.key.exists();
            let covered = match std::fs::read_to_string(&names_file) {
                Ok(n) => ip.is_unspecified() || ip.is_loopback() || n.lines().any(|l| l.trim() == ip.to_string()),
                // Certificates made before this file existed were made for the address in use then.
                Err(_) => true,
            };
            if !exists || !covered {
                let names = generate(&dir, &files, ip)?;
                std::fs::write(&names_file, names.join("\n") + "\n")?;
            } else if !names_file.exists() {
                let _ = std::fs::write(&names_file, format!("{ip}\n"));
            }
            Ok(Some(files))
        }
    }
}

/// rustls settings for DNS over TLS, from the same certificate as the web interface.
pub fn server_config(files: &TlsFiles) -> Result<std::sync::Arc<rustls::ServerConfig>> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let certs = CertificateDer::pem_file_iter(&files.cert)
        .with_context(|| format!("reading {}", files.cert.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parsing the certificate")?;
    let key = PrivateKeyDer::from_pem_file(&files.key).with_context(|| format!("reading {}", files.key.display()))?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .context("TLS versions")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("certificate and key do not match")?;
    cfg.alpn_protocols = vec![b"dot".to_vec()];
    Ok(std::sync::Arc::new(cfg))
}

fn generate(dir: &Path, files: &TlsFiles, listen: IpAddr) -> Result<Vec<String>> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let mut names = vec!["localhost".to_string(), "127.0.0.1".to_string(), "::1".to_string()];
    if !listen.is_unspecified() && !listen.is_loopback() {
        names.push(listen.to_string());
    }
    if let Ok(h) = std::fs::read_to_string("/etc/hostname") {
        let h = h.trim();
        if !h.is_empty() {
            names.push(h.to_string());
        }
    }
    // An unspecified listen address (0.0.0.0) cannot be named in the certificate: the browser
    // warning will mention the mismatch, which the administrator accepts once.
    let mut params = rcgen::CertificateParams::new(names.clone())?;
    params.distinguished_name.push(rcgen::DnType::CommonName, "AEROLITH Server");
    params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    params.not_after = rcgen::date_time_ymd(2035, 1, 1);
    let key = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    write_private(&files.key, key.serialize_pem().as_bytes())?;
    std::fs::write(&files.cert, cert.pem())?;
    tracing::info!(names = ?names, path = %files.cert.display(), "generated self-signed TLS certificate");
    Ok(names)
}

pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(data)?;
    }
    #[cfg(not(unix))]
    std::fs::write(path, data)?;
    Ok(())
}

/// Clients allowed when `allow_public_clients = false`: loopback, private, CGNAT, link-local, ULA.
pub fn is_private_client(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_client(IpAddr::V4(v4));
            }
            let s = v6.segments()[0];
            v6.is_loopback() || (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_ranges() {
        for ok in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.18.5",
            "100.64.0.1",
            "169.254.1.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:192.168.1.1",
        ] {
            assert!(is_private_client(ok.parse().unwrap()), "{ok}");
        }
        for bad in ["8.8.8.8", "172.32.0.1", "100.128.0.1", "2001:4860::1", "::ffff:1.1.1.1"] {
            assert!(!is_private_client(bad.parse().unwrap()), "{bad}");
        }
    }

    #[test]
    fn self_signed_generated_once() {
        let dir = std::env::temp_dir().join(format!("aerolith-tls-{}", std::process::id()));
        let api = ApiConfig {
            tls: TlsMode::SelfSigned,
            listen: "192.168.1.10:8053".parse().unwrap(),
            ..Default::default()
        };
        let f = prepare(&api, &dir).unwrap().unwrap();
        let first = std::fs::read(&f.cert).unwrap();
        assert!(String::from_utf8_lossy(&first).contains("BEGIN CERTIFICATE"));
        let f2 = prepare(&api, &dir).unwrap().unwrap();
        assert_eq!(first, std::fs::read(&f2.cert).unwrap(), "must reuse the existing certificate");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Runs before the TLS handshake: a connection whose first byte is not a TLS record (0x16) is
/// plain HTTP, so it receives a redirect to the same host over HTTPS and is closed.
#[derive(Clone, Copy, Debug, Default)]
pub struct HttpsRedirect;

impl<S: Send + 'static> axum_server::accept::Accept<tokio::net::TcpStream, S> for HttpsRedirect {
    type Stream = tokio::net::TcpStream;
    type Service = S;
    type Future = std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<(Self::Stream, S)>> + Send>>;

    fn accept(&self, stream: tokio::net::TcpStream, service: S) -> Self::Future {
        Box::pin(async move {
            let mut first = [0u8; 1];
            let n = tokio::time::timeout(std::time::Duration::from_secs(10), stream.peek(&mut first))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "no data"))??;
            if n == 0 || first[0] == 0x16 {
                return Ok((stream, service));
            }
            redirect_plain_http(stream).await;
            Err(std::io::Error::other("plain HTTP redirected to HTTPS"))
        })
    }
}

async fn redirect_plain_http(mut stream: tokio::net::TcpStream) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut buf))
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or(0);
    let head = String::from_utf8_lossy(&buf[..n]);
    let host = redirect_host(&head);
    let path = head
        .split_whitespace()
        .nth(1)
        .filter(|p| p.starts_with('/') && p.bytes().all(|b| b.is_ascii_graphic()))
        .unwrap_or("/");
    let resp = match host {
        Some(h) => {
            format!("HTTP/1.1 301 Moved Permanently\r\nLocation: https://{h}{path}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        }
        None => "HTTP/1.1 400 Bad Request\r\nContent-Length: 30\r\nConnection: close\r\n\r\nThis server only speaks HTTPS\n".to_string(),
    };
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// The `Host` header value, only if it is a plain host[:port] (no header injection possible).
fn redirect_host(head: &str) -> Option<String> {
    let v = head.lines().find_map(|l| {
        l.split_once(':')
            .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.trim())
    })?;
    let ok = !v.is_empty() && v.len() <= 255 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b));
    ok.then(|| v.to_string())
}

#[cfg(test)]
mod redirect_tests {
    use super::redirect_host;

    #[test]
    fn host_header_is_sanitised() {
        assert_eq!(
            redirect_host("GET / HTTP/1.1\r\nHost: 192.168.18.70:8053\r\n\r\n").as_deref(),
            Some("192.168.18.70:8053")
        );
        assert_eq!(
            redirect_host("GET / HTTP/1.1\r\nhost: [fd00::1]:8053\r\n").as_deref(),
            Some("[fd00::1]:8053")
        );
        assert!(redirect_host("GET / HTTP/1.1\r\nHost: evil.com\r\nX: y\r\n").is_some());
        assert!(redirect_host("GET / HTTP/1.1\r\nHost: a b\r\n").is_none());
        assert!(redirect_host("GET / HTTP/1.1\r\n\r\n").is_none());
    }
}
