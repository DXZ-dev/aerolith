//! The Android app, offered from the panel. The server looks up the newest `android-v*` release of
//! the configured repository, downloads the APK, checks it against the published SHA-256 list and
//! serves it, so a phone on the home network can install it without visiting GitHub.
//! Nothing is bundled and nothing is guessed: if no release exists or the checksum does not match,
//! the panel says so and serves nothing.
use super::{Control, Ctl};
use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Mutex;

/// Upper bound for the APK we are willing to relay (the real one is well under 1 MiB).
const MAX_APK: usize = 32 * 1024 * 1024;
const TAG_PREFIX: &str = "android-v";

struct Cached {
    tag: String,
    sha256: String,
    bytes: bytes::Bytes,
}

static CACHE: Mutex<Option<Cached>> = Mutex::new(None);

struct Found {
    tag: String,
    version: String,
    apk_name: String,
    apk_url: String,
    size: u64,
    sums_url: Option<String>,
    html_url: String,
}

fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// Finds the checksum of `name` in a `sha256sum`-style list.
fn checksum_for(sums: &str, name: &str) -> Option<String> {
    sums.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        let sum = it.next()?;
        let file = it.next()?.trim_start_matches('*');
        (file == name && sum.len() == 64 && sum.bytes().all(|b| b.is_ascii_hexdigit())).then(|| sum.to_ascii_lowercase())
    })
}

/// Picks the newest published Android release out of GitHub's release list (newest first).
fn pick(releases: &Value) -> Option<Found> {
    releases.as_array()?.iter().find_map(|r| {
        if r["draft"].as_bool() == Some(true) {
            return None;
        }
        let tag = r["tag_name"].as_str()?;
        let version = tag.strip_prefix(TAG_PREFIX)?;
        let assets = r["assets"].as_array()?;
        let apk = assets.iter().find(|a| a["name"].as_str().is_some_and(|n| n.ends_with(".apk")))?;
        let sums = assets
            .iter()
            .find(|a| a["name"].as_str().is_some_and(|n| n.starts_with("SHA256SUMS")));
        Some(Found {
            tag: tag.to_string(),
            version: version.to_string(),
            apk_name: apk["name"].as_str()?.to_string(),
            apk_url: apk["browser_download_url"].as_str()?.to_string(),
            size: apk["size"].as_u64().unwrap_or(0),
            sums_url: sums.and_then(|s| s["browser_download_url"].as_str().map(str::to_string)),
            html_url: r["html_url"].as_str().unwrap_or("").to_string(),
        })
    })
}

impl Control {
    async fn android_lookup(&self) -> Result<Option<Found>, String> {
        let u = &self.base.updates;
        if u.github_owner.is_empty() {
            return Err("Update checks are not configured ([updates] github_owner / github_repo), so the server does not know where the app is published.".into());
        }
        let url = format!(
            "https://api.github.com/repos/{}/{}/releases?per_page=30",
            u.github_owner, u.github_repo
        );
        let r = self
            .http
            .get(&url)
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            .map_err(|e| format!("could not reach GitHub: {}", super::root_cause(&e)))?;
        if !r.status().is_success() {
            return Err(format!("GitHub answered {}", r.status()));
        }
        let v: Value = r.json().await.map_err(|e| format!("unreadable answer from GitHub: {e}"))?;
        Ok(pick(&v))
    }

    async fn android_info(&self) -> Value {
        match self.android_lookup().await {
            Err(e) => json!({ "available": false, "error": e }),
            Ok(None) => json!({ "available": false, "message": "No Android app has been published in this repository yet." }),
            Ok(Some(f)) => {
                let sha256 = match &f.sums_url {
                    Some(u) => match self.http.get(u).send().await {
                        Ok(r) if r.status().is_success() => r.text().await.ok().and_then(|t| checksum_for(&t, &f.apk_name)),
                        _ => None,
                    },
                    None => None,
                };
                json!({
                    "available": true, "version": f.version, "tag": f.tag, "file": f.apk_name,
                    "size": f.size, "sha256": sha256, "url": f.html_url,
                    "server_version": aerolith_core::VERSION,
                })
            }
        }
    }

    async fn android_apk(&self) -> Result<(String, String, bytes::Bytes), (StatusCode, String)> {
        let bad = |m: String| (StatusCode::BAD_GATEWAY, m);
        let f = self.android_lookup().await.map_err(bad)?.ok_or((
            StatusCode::NOT_FOUND,
            "No Android app has been published in this repository yet.".to_string(),
        ))?;
        if let Some(c) = CACHE.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            if c.tag == f.tag {
                return Ok((f.apk_name, c.sha256.clone(), c.bytes.clone()));
            }
        }
        let sums_url = f
            .sums_url
            .clone()
            .ok_or_else(|| bad("The release has no SHA256SUMS file, so the download cannot be verified and is not offered.".into()))?;
        let sums = self
            .http
            .get(&sums_url)
            .send()
            .await
            .map_err(|e| bad(format!("could not download the checksum list: {}", super::root_cause(&e))))?
            .text()
            .await
            .map_err(|e| bad(format!("unreadable checksum list: {e}")))?;
        let want = checksum_for(&sums, &f.apk_name).ok_or_else(|| bad(format!("{} is not in the release's checksum list.", f.apk_name)))?;
        let r = self
            .http
            .get(&f.apk_url)
            .send()
            .await
            .map_err(|e| bad(format!("could not download the app: {}", super::root_cause(&e))))?;
        if !r.status().is_success() {
            return Err(bad(format!("GitHub answered {} for the app file", r.status())));
        }
        if r.content_length().is_some_and(|n| n as usize > MAX_APK) {
            return Err(bad("The app file is larger than expected, so it was not downloaded.".into()));
        }
        let body = r.bytes().await.map_err(|e| bad(format!("download interrupted: {e}")))?;
        if body.len() > MAX_APK {
            return Err(bad("The app file is larger than expected, so it was not served.".into()));
        }
        let got = hex(&Sha256::digest(&body));
        if got != want {
            return Err(bad(
                "The downloaded app does not match its published SHA-256, so it was NOT served.".into(),
            ));
        }
        *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some(Cached {
            tag: f.tag,
            sha256: got.clone(),
            bytes: body.clone(),
        });
        Ok((f.apk_name, got, body))
    }
}

pub(super) fn routes() -> Router<Ctl> {
    Router::new()
        .route(
            "/api/v1/app/android",
            get(|State(c): State<Ctl>| async move { Json(c.android_info().await) }),
        )
        .route(
            "/api/v1/app/android/apk",
            get(|State(c): State<Ctl>| async move {
                match c.android_apk().await {
                    Ok((name, sha, bytes)) => {
                        let mut resp: Response = bytes.to_vec().into_response();
                        let h = resp.headers_mut();
                        h.insert(
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("application/vnd.android.package-archive"),
                        );
                        if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
                            h.insert(header::CONTENT_DISPOSITION, v);
                        }
                        if let Ok(v) = HeaderValue::from_str(&sha) {
                            h.insert("x-content-sha256", v);
                        }
                        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                        resp
                    }
                    Err((code, msg)) => (code, Json(json!({ "error": msg }))).into_response(),
                }
            }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_is_found_by_file_name() {
        let h = "a".repeat(64);
        let list = format!("{h}  other.bin\n{}  *app.apk\n", "B".repeat(64));
        assert_eq!(checksum_for(&list, "app.apk"), Some("b".repeat(64)));
        assert_eq!(checksum_for(&list, "missing.apk"), None);
        assert_eq!(checksum_for("short  app.apk", "app.apk"), None);
    }

    #[test]
    fn newest_published_android_release_is_picked() {
        let rel = json!([
            { "tag_name": "v0.1.10", "draft": false, "assets": [] },
            { "tag_name": "android-v0.2.0", "draft": true, "assets": [{ "name": "x.apk", "browser_download_url": "u" }] },
            { "tag_name": "android-v0.1.0", "draft": false, "html_url": "h", "assets": [
                { "name": "SHA256SUMS-android", "browser_download_url": "s" },
                { "name": "a.apk", "browser_download_url": "u", "size": 5 } ] }
        ]);
        let f = pick(&rel).unwrap();
        assert_eq!((f.version.as_str(), f.apk_name.as_str(), f.size), ("0.1.0", "a.apk", 5));
        assert!(f.sums_url.is_some());
        assert!(pick(&json!([{ "tag_name": "v1.0.0", "draft": false, "assets": [] }])).is_none());
    }
}
