//! Backups of the database and settings: made by hand or automatically every day, kept on this
//! server, restored with a restart. A restore first saves what it replaces.
use super::{bad, internal, ApiError, Control, Ctl, RESTART_EXIT_CODE};
use aerolith_core::journal::now_unix;
use aerolith_core::settings::Settings;
use axum::extract::{Path as UrlPath, State};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::time::Duration;

const KEEP_AUTO: usize = 7;
const KEEP_ALL: usize = 30;

fn dir(data: &Path) -> PathBuf {
    data.join("backups")
}

/// `auto-1700000000` or `manual-1700000000`; anything else is refused (no path tricks).
fn valid_name(n: &str) -> Option<(&str, i64)> {
    let (kind, ts) = n.split_once('-')?;
    (matches!(kind, "auto" | "manual") && ts.len() == 10 && ts.bytes().all(|b| b.is_ascii_digit())).then(|| (kind, ts.parse().unwrap_or(0)))
}

fn size_of(p: &Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

pub struct Entry {
    pub name: String,
    pub kind: &'static str,
    pub ts: i64,
    pub bytes: u64,
}

pub fn list(data: &Path) -> Vec<Entry> {
    let mut v: Vec<Entry> = std::fs::read_dir(dir(data))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            let (kind, ts) = valid_name(&name)?;
            let p = e.path();
            Some(Entry {
                kind: if kind == "auto" { "auto" } else { "manual" },
                ts,
                bytes: size_of(&p.join("aerolith.db")) + size_of(&p.join("settings.toml")),
                name,
            })
        })
        .collect();
    v.sort_by_key(|e| std::cmp::Reverse(e.ts));
    v
}

/// Called at start, before anything is opened: finishes a restore chosen in the web interface.
pub fn apply_pending_restore(data: &Path) {
    let staged = data.join("restore");
    if !staged.join("aerolith.db").exists() {
        return;
    }
    let stamp = now_unix();
    let keep = dir(data).join(format!("manual-{stamp:010}"));
    let _ = std::fs::create_dir_all(&keep);
    // what is being replaced stays available as a backup
    let _ = std::fs::rename(data.join("aerolith.db"), keep.join("aerolith.db"));
    let _ = std::fs::copy(Settings::path(data), keep.join("settings.toml"));
    for ext in ["db-wal", "db-shm"] {
        let _ = std::fs::remove_file(data.join(format!("aerolith.{ext}")));
    }
    match std::fs::rename(staged.join("aerolith.db"), data.join("aerolith.db")) {
        Ok(()) => {
            if staged.join("settings.toml").exists() {
                let _ = std::fs::rename(staged.join("settings.toml"), Settings::path(data));
            }
            tracing::warn!("restored the database and settings chosen in the web interface; the previous ones are in backups/");
        }
        Err(e) => {
            // put things back so the service still starts
            let _ = std::fs::rename(keep.join("aerolith.db"), data.join("aerolith.db"));
            tracing::error!(error = %e, "restore failed; the previous database was kept");
        }
    }
    let _ = std::fs::remove_dir_all(staged);
}

impl Control {
    fn make_backup(&self, kind: &str) -> Result<String, ApiError> {
        let name = format!("{kind}-{:010}", now_unix());
        let d = dir(&self.data_dir).join(&name);
        std::fs::create_dir_all(&d).map_err(internal)?;
        let db = d.join("aerolith.db");
        // VACUUM INTO writes a consistent copy while the service keeps running
        self.storage
            .with(|c| c.execute("VACUUM INTO ?1", [db.to_string_lossy().as_ref()]).map(|_| ()))
            .map_err(internal)?;
        let sp = Settings::path(&self.data_dir);
        if sp.exists() {
            std::fs::copy(&sp, d.join("settings.toml")).map_err(internal)?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for f in ["aerolith.db", "settings.toml"] {
                let _ = std::fs::set_permissions(d.join(f), std::fs::Permissions::from_mode(0o600));
            }
        }
        self.prune_backups();
        Ok(name)
    }

    fn prune_backups(&self) {
        let all = list(&self.data_dir);
        let autos: Vec<&Entry> = all.iter().filter(|e| e.kind == "auto").collect();
        for e in autos.iter().skip(KEEP_AUTO) {
            let _ = std::fs::remove_dir_all(dir(&self.data_dir).join(&e.name));
        }
        for e in list(&self.data_dir).iter().skip(KEEP_ALL) {
            let _ = std::fs::remove_dir_all(dir(&self.data_dir).join(&e.name));
        }
    }

    fn backups_view(&self) -> serde_json::Value {
        let v: Vec<_> = list(&self.data_dir)
            .into_iter()
            .map(|e| json!({ "name": e.name, "kind": e.kind, "ts": e.ts, "bytes": e.bytes }))
            .collect();
        json!({ "backups": v, "directory": dir(&self.data_dir), "auto_keep": KEEP_AUTO })
    }

    async fn restore_backup(&self, name: String) -> Result<serde_json::Value, ApiError> {
        valid_name(&name).ok_or_else(|| bad("not a backup name"))?;
        let src = dir(&self.data_dir).join(&name);
        if !src.join("aerolith.db").exists() {
            return Err(ApiError(axum::http::StatusCode::NOT_FOUND, "no such backup".into()));
        }
        let _op = self.ops.lock().await;
        // check it before replacing anything: it must open, migrate and pass SQLite's own check
        let check = self.data_dir.join("restore-check.db");
        let _ = std::fs::remove_file(&check);
        std::fs::copy(src.join("aerolith.db"), &check).map_err(internal)?;
        let ok = {
            let st = aerolith_core::storage::Storage::open(&check).map_err(|e| bad(format!("this backup cannot be opened: {e}")))?;
            st.with(|c| c.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0)))
                .map(|s| s == "ok")
                .unwrap_or(false)
        };
        for ext in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(self.data_dir.join(format!("restore-check.db{ext}")));
        }
        if !ok {
            return Err(bad("this backup is damaged and was not restored"));
        }
        let staged = self.data_dir.join("restore");
        let _ = std::fs::remove_dir_all(&staged);
        std::fs::create_dir_all(&staged).map_err(internal)?;
        std::fs::copy(src.join("aerolith.db"), staged.join("aerolith.db")).map_err(internal)?;
        if src.join("settings.toml").exists() {
            std::fs::copy(src.join("settings.toml"), staged.join("settings.toml")).map_err(internal)?;
        }
        self.journal(
            "backup",
            "restore_backup",
            &format!("restoring {name} from the web interface; the service restarts"),
            None,
            Some(&name),
        );
        tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            std::process::exit(RESTART_EXIT_CODE);
        });
        Ok(json!({ "ok": true, "restarting": true }))
    }
}

pub(super) fn spawn(ctl: Ctl) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(300)).await;
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tick.tick().await;
            let newest_auto = list(&ctl.data_dir).into_iter().find(|e| e.kind == "auto").map(|e| e.ts);
            if newest_auto.is_none_or(|t| now_unix() - t >= 24 * 3600) {
                let c = ctl.clone();
                match tokio::task::spawn_blocking(move || c.make_backup("auto")).await {
                    Ok(Ok(n)) => tracing::info!(backup = %n, "daily backup made"),
                    Ok(Err(e)) => {
                        tracing::warn!(error = %e.1, "daily backup failed");
                        ctl.alert("backup_failed", "auto", "The daily backup failed".into(), e.1).await;
                    }
                    Err(e) => tracing::warn!(error = %e, "daily backup failed"),
                }
            }
        }
    })
}

#[derive(serde::Deserialize)]
struct ExportBody {
    passphrase: String,
}

pub(super) fn routes() -> Router<Ctl> {
    Router::new()
        .route(
            "/api/v1/backups",
            get(|State(c): State<Ctl>| async move { Json(c.backups_view()) }).post(|State(c): State<Ctl>| async move {
                let c2 = c.clone();
                let name = tokio::task::spawn_blocking(move || c2.make_backup("manual"))
                    .await
                    .map_err(internal)??;
                c.journal("backup", "create_backup", "made in the web interface", None, Some(&name));
                Ok::<_, ApiError>(Json(json!({ "ok": true, "name": name })))
            }),
        )
        .route(
            "/api/v1/backups/{name}",
            delete(|State(c): State<Ctl>, UrlPath(name): UrlPath<String>| async move {
                valid_name(&name).ok_or_else(|| bad("not a backup name"))?;
                std::fs::remove_dir_all(dir(&c.data_dir).join(&name)).map_err(internal)?;
                c.journal("backup", "delete_backup", "deleted in the web interface", Some(&name), None);
                Ok::<_, ApiError>(Json(json!({ "ok": true })))
            }),
        )
        .route(
            "/api/v1/backups/{name}/export",
            post(
                |State(c): State<Ctl>, UrlPath(name): UrlPath<String>, Json(b): Json<ExportBody>| async move {
                    valid_name(&name).ok_or_else(|| bad("not a backup name"))?;
                    let d = dir(&c.data_dir).join(&name);
                    let db = std::fs::read(d.join("aerolith.db"))
                        .map_err(|_| ApiError(axum::http::StatusCode::NOT_FOUND, "no such backup".into()))?;
                    let mut files = vec![("aerolith.db", db)];
                    if let Ok(s) = std::fs::read(d.join("settings.toml")) {
                        files.push(("settings.toml", s));
                    }
                    let pass = b.passphrase;
                    let blob = tokio::task::spawn_blocking(move || crate::backup_crypt::encrypt(&pass, &files))
                        .await
                        .map_err(internal)?
                        .map_err(bad)?;
                    c.journal(
                        "backup",
                        "export_backup",
                        "an encrypted copy was downloaded (the passphrase is not recorded)",
                        Some(&name),
                        None,
                    );
                    let mut r = axum::response::Response::new(axum::body::Body::from(blob));
                    let h = r.headers_mut();
                    h.insert(
                        axum::http::header::CONTENT_TYPE,
                        axum::http::HeaderValue::from_static("application/octet-stream"),
                    );
                    if let Ok(v) = axum::http::HeaderValue::from_str(&format!("attachment; filename=\"aerolith-{name}.enc\"")) {
                        h.insert(axum::http::header::CONTENT_DISPOSITION, v);
                    }
                    h.insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
                    Ok::<_, ApiError>(r)
                },
            ),
        )
        .route(
            "/api/v1/backups/{name}/restore",
            post(|State(c): State<Ctl>, UrlPath(name): UrlPath<String>| async move { c.restore_backup(name).await.map(Json) }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_our_own_names_are_accepted() {
        assert_eq!(valid_name("auto-1700000000"), Some(("auto", 1700000000)));
        assert!(valid_name("manual-1700000000").is_some());
        for bad in [
            "../etc",
            "auto-17",
            "auto-1700000000/../x",
            "other-1700000000",
            "auto-17000000a0",
            "",
        ] {
            assert!(valid_name(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_restore_swaps_the_files_and_keeps_the_old_ones() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        std::fs::write(p.join("aerolith.db"), b"old").unwrap();
        std::fs::create_dir_all(p.join("restore")).unwrap();
        std::fs::write(p.join("restore/aerolith.db"), b"new").unwrap();
        std::fs::write(p.join("restore/settings.toml"), b"safe_search = true\n").unwrap();
        apply_pending_restore(p);
        assert_eq!(std::fs::read(p.join("aerolith.db")).unwrap(), b"new");
        assert_eq!(std::fs::read(Settings::path(p)).unwrap(), b"safe_search = true\n");
        assert!(!p.join("restore").exists());
        let kept = list(p);
        assert_eq!(kept.len(), 1);
        assert_eq!(
            std::fs::read(p.join("backups").join(&kept[0].name).join("aerolith.db")).unwrap(),
            b"old"
        );
    }
}
