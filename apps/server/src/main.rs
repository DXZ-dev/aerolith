//! `aerolithd` — AEROLITH Server daemon.
use aerolith_core::{logging, storage::Storage, Config};
use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use dns_engine::{DnsServer, Resolver};
use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

mod backup_crypt;
mod bloat;
mod control;
mod doh;
mod gateway;
mod hardware;
mod health;
mod insight;
mod netcheck;
mod tls;
mod web;

#[derive(Parser)]
#[command(name = "aerolithd", version, about = "AEROLITH Server daemon")]
struct Args {
    /// Path to the TOML configuration file. Without it, built-in defaults are used.
    #[arg(short, long)]
    config: Option<PathBuf>,
    /// Validate the configuration and exit (used by installers before restarting the service).
    #[arg(long)]
    check_config: bool,
    /// Print the effective listen addresses (configuration file + settings made in the web
    /// interface) as key=value lines and exit. Used by the installer.
    #[arg(long)]
    print_effective: bool,
    /// Print what this machine is (CPUs, memory, disk, virtual or physical) and how AEROLITH will
    /// size itself to it, then exit. Used by the installer.
    #[arg(long)]
    print_hardware: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Set or change the administrator password (reads it from the terminal or from stdin).
    /// Run as the service user: sudo -u aerolith aerolithd --config /etc/aerolith/aerolith.toml set-admin-password
    SetAdminPassword,
    /// Put an encrypted backup file (made with "Download encrypted copy") back. Stop nothing: it is applied
    /// the next time the service starts. Run as the service user.
    RestoreBackup {
        /// The `.enc` file.
        file: PathBuf,
    },
}

fn restore_encrypted(base: &Config, file: &std::path::Path) -> Result<()> {
    let blob = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    let pass = if std::io::stdin().is_terminal() {
        rpassword::prompt_password("Backup passphrase: ")?
    } else {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        line.trim_end_matches(['\r', '\n']).to_string()
    };
    let files = backup_crypt::decrypt(&pass, &blob).map_err(|e| anyhow::anyhow!(e))?;
    // it must be a real database before anything is staged
    let dir = &base.storage.data_dir;
    std::fs::create_dir_all(dir)?;
    let check = dir.join("restore-check.db");
    let db = files
        .iter()
        .find(|(n, _)| n == "aerolith.db")
        .map(|f| &f.1)
        .context("no database in the backup")?;
    std::fs::write(&check, db)?;
    let ok = Storage::open(&check)
        .ok()
        .and_then(|s| {
            s.with(|c| c.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0)))
                .ok()
        })
        .is_some_and(|r| r == "ok");
    for ext in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(dir.join(format!("restore-check.db{ext}")));
    }
    if !ok {
        bail!("the database inside this backup is damaged; nothing was changed");
    }
    let staged = dir.join("restore");
    let _ = std::fs::remove_dir_all(&staged);
    std::fs::create_dir_all(&staged)?;
    for (name, data) in files {
        std::fs::write(staged.join(&name), data)?;
    }
    println!("Backup checked and staged. Restart the service to apply it: sudo systemctl restart aerolith");
    println!("What it replaces is kept in {}", dir.join("backups").display());
    Ok(())
}

fn read_password() -> Result<String> {
    if std::io::stdin().is_terminal() {
        let a = rpassword::prompt_password("New administrator password: ")?;
        let b = rpassword::prompt_password("Repeat password: ")?;
        if a != b {
            bail!("passwords do not match");
        }
        Ok(a)
    } else {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        Ok(line.trim_end_matches(['\r', '\n']).to_string())
    }
}

/// Exit status for problems only an administrator can fix (see `RestartPreventExitStatus` in the unit).
const EXIT_CONFIG: i32 = 78;

fn set_admin_password(cfg: &Config) -> Result<()> {
    let password = read_password()?;
    let phc = shared_api::auth::hash_password(&password).map_err(anyhow::Error::msg)?;
    let storage = Storage::open(&cfg.storage.data_dir.join("aerolith.db")).context("opening database")?;
    let had = storage.admin_hash()?.is_some();
    storage.set_admin_hash(&phc, aerolith_core::journal::now_unix())?;
    // First-run setup from the browser is no longer needed.
    let _ = std::fs::remove_file(cfg.storage.data_dir.join("setup-code"));
    storage.record_change(
        aerolith_core::journal::NewChange {
            component: "auth",
            action: if had { "change_admin_password" } else { "set_admin_password" },
            reason: "set from the command line",
            previous_state: None,
            new_state: None,
        },
        aerolith_core::journal::ChangeStatus::Applied,
    )?;
    let mut out = std::io::stdout();
    writeln!(
        out,
        "Administrator password {}. Existing sessions are signed out.",
        if had { "changed" } else { "set" }
    )?;
    Ok(())
}

/// The configuration file with the settings made in the web interface applied. An unreadable or
/// invalid settings file is set aside (renamed) so the service still starts with the file's values.
fn effective(base: &Config) -> (aerolith_core::settings::Settings, Config) {
    use aerolith_core::settings::Settings;
    let dir = &base.storage.data_dir;
    let attempt = Settings::load(dir).and_then(|s| s.apply(base).map(|c| (s, c)));
    match attempt {
        Ok(v) => v,
        Err(e) => {
            let path = Settings::path(dir);
            let aside = path.with_extension(format!("toml.invalid-{}", aerolith_core::journal::now_unix()));
            tracing::error!(error = %e, file = %path.display(), moved_to = %aside.display(), "ignoring invalid web-interface settings");
            let _ = std::fs::rename(&path, &aside);
            (Settings::default(), base.clone())
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let base = match &args.config {
        Some(p) => Config::load(p).with_context(|| format!("loading {}", p.display()))?,
        None => Config::default(),
    };
    if args.check_config {
        println!("configuration OK");
        return Ok(());
    }
    if args.print_hardware {
        let (hw, t) = hardware::current(&base.storage.data_dir);
        print!("{}", hardware::summary(hw, t));
        return Ok(());
    }
    if args.print_effective {
        let cfg = aerolith_core::settings::Settings::load(&base.storage.data_dir)
            .and_then(|s| s.apply(&base))
            .unwrap_or_else(|_| base.clone());
        let tls = serde_json::to_value(cfg.api.tls)?;
        println!("api_listen={}", cfg.api.listen);
        println!("api_tls={}", tls.as_str().unwrap_or("off"));
        println!(
            "dns_listen={}",
            cfg.dns.listen.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(",")
        );
        return Ok(());
    }
    if let Some(Command::SetAdminPassword) = args.command {
        return set_admin_password(&base);
    }
    if let Some(Command::RestoreBackup { file }) = &args.command {
        return restore_encrypted(&base, file);
    }
    logging::init(&base.logging);
    tracing::info!(version = aerolith_core::VERSION, "starting aerolithd");
    control::backup::apply_pending_restore(&base.storage.data_dir);
    let (settings, mut cfg) = effective(&base);

    if !cfg.api.require_auth {
        tracing::warn!("api.require_auth = false: the web interface and API are usable without logging in");
    }

    let storage = match Storage::open(&cfg.storage.data_dir.join("aerolith.db")) {
        Ok(s) => s,
        Err(e) => {
            // A damaged or newer database needs a person, not a restart loop: 78 (configuration error)
            // is listed in the unit as "do not restart".
            eprintln!("aerolithd: cannot use the database: {e}");
            std::process::exit(EXIT_CONFIG);
        }
    };
    let resolver = Arc::new(Resolver::new(&cfg, control::build_filter(&cfg)));
    let dns = match DnsServer::start(resolver.clone(), &cfg.dns.listen).await {
        Ok(d) => d,
        // An address chosen in the web interface may be gone (e.g. the LAN address changed):
        // fall back to the configuration file so the service stays reachable.
        Err(e) if cfg.dns.listen != base.dns.listen => {
            tracing::error!(error = %e, wanted = ?cfg.dns.listen, fallback = ?base.dns.listen, "cannot listen on the DNS addresses chosen in the web interface; using the configuration file's");
            cfg.dns.listen = base.dns.listen.clone();
            DnsServer::start(resolver.clone(), &cfg.dns.listen)
                .await
                .context("binding DNS listeners")?
        }
        Err(e) => return Err(e).context("binding DNS listeners"),
    };
    if cfg.api.listen != base.api.listen && std::net::TcpListener::bind(cfg.api.listen).is_err() {
        tracing::error!(wanted = %cfg.api.listen, fallback = %base.api.listen, "cannot listen on the web address chosen in the web interface; using the configuration file's");
        cfg.api = base.api.clone();
    }

    let info = Arc::new(parking_lot::RwLock::new(serde_json::json!({
        "version": aerolith_core::VERSION,
        "hostname": std::fs::read_to_string("/etc/hostname").map(|h| h.trim().to_string()).ok(),
        "dns_listen": cfg.dns.listen,
        "web_listen": cfg.api.listen,
        "tls": cfg.api.tls,
        "require_auth": cfg.api.require_auth,
        "filter_enabled": cfg.filter.enabled,
        "cache_profile": cfg.cache.profile,
        "block_mode": cfg.dns.block_mode,
        "query_log": cfg.logging.query_log,
        "upstream_timeout_ms": cfg.dns.upstream_timeout_ms,
        "failure_threshold": cfg.dns.failure_threshold,
        "recovery_secs": cfg.dns.recovery_secs,
    })));
    let ctl = control::Control::new(
        base.clone(),
        settings,
        resolver.clone(),
        dns,
        cfg.dns.listen.clone(),
        storage.clone(),
        info.clone(),
        cfg.api.listen,
    )?;
    let _warm = resolver.spawn_keep_warm();
    let updater = control::spawn_list_updater(ctl.clone());
    let background = control::spawn_background(ctl.clone());

    let tls_files = if cfg.api.enabled {
        tls::prepare(&cfg.api, &cfg.storage.data_dir).context("preparing TLS")?
    } else {
        None
    };

    // DNS over TLS for your own devices (same certificate as the web interface).
    let _dot = match (&tls_files, cfg.dns.dot_listen.is_empty()) {
        (Some(f), false) => {
            let conf = tls::server_config(f).context("DNS over TLS certificate")?;
            Some(
                dns_engine::server::DotServer::start(resolver.clone(), &cfg.dns.dot_listen, conf, tls::is_private_client)
                    .await
                    .context("binding DNS over TLS listeners")?,
            )
        }
        _ => None,
    };
    let encrypted_status = serde_json::json!({
        "doh": { "enabled": cfg.api.doh && tls_files.is_some(), "path": "/dns-query", "listen": cfg.api.listen.to_string() },
        "dot": { "listening": _dot.as_ref().map(|d| d.addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>()).unwrap_or_default() },
        "certificate": { "mode": cfg.api.tls, "file": tls_files.as_ref().map(|f| f.cert.display().to_string()), "names": std::fs::read_to_string(cfg.storage.data_dir.join("tls").join("names")).ok().map(|n| n.lines().map(str::to_string).collect::<Vec<_>>()) },
        "server_ips": if_addrs::get_if_addrs().unwrap_or_default().into_iter().filter(|i| !i.is_loopback()).filter_map(|i| match i.ip() { std::net::IpAddr::V4(v) if v.is_private() => Some(v.to_string()), _ => None }).collect::<Vec<_>>(),
    });
    let cert_file = tls_files.as_ref().map(|f| f.cert.clone());

    let api_task = if cfg.api.enabled {
        let auth = Arc::new(
            shared_api::auth::Auth::new(cfg.api.require_auth, cfg.api.session_hours, tls_files.is_some()).with_storage(storage.clone()),
        );
        if cfg.api.require_auth && storage.admin_hash()?.is_none() {
            let code = shared_api::auth::generate_setup_code();
            let file = cfg.storage.data_dir.join("setup-code");
            tls::write_private(&file, format!("{code}\n").as_bytes()).context("writing setup code")?;
            tracing::warn!(
                setup_code = %code,
                file = %file.display(),
                "no administrator password yet: open the web interface and enter this one-time setup code"
            );
            auth.open_setup(code, Some(file));
        }
        let state = shared_api::AppState {
            resolver: resolver.clone(),
            storage: storage.clone(),
            started: Instant::now(),
            auth,
            info: info.clone(),
        };
        let mut app = shared_api::router(state.clone())
            .merge(control::routes(ctl.clone(), state.clone()))
            .merge(doh::admin_routes(encrypted_status, cert_file, state))
            .merge(web::routes());
        if cfg.api.doh && tls_files.is_some() {
            app = app.merge(doh::public_routes(resolver.clone()));
        }
        if !cfg.api.allow_public_clients {
            app = app.layer(axum::middleware::from_fn(web::private_clients_only));
        }
        let app = app.layer(axum::middleware::from_fn(web::security_headers));
        let svc = app.into_make_service_with_connect_info::<std::net::SocketAddr>();
        let addr = cfg.api.listen;
        Some(match tls_files {
            Some(f) => {
                let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
                let rc = axum_server::tls_rustls::RustlsConfig::from_pem_file(&f.cert, &f.key)
                    .await
                    .with_context(|| format!("loading TLS certificate {}", f.cert.display()))?;
                tracing::info!(url = %format!("https://{addr}/"), "web interface and API listening (TLS)");
                let acceptor = axum_server::tls_rustls::RustlsAcceptor::new(rc).acceptor(tls::HttpsRedirect);
                tokio::spawn(async move { axum_server::bind(addr).acceptor(acceptor).serve(svc).await })
            }
            None => {
                let listener = tokio::net::TcpListener::bind(addr).await.context("binding API")?;
                tracing::info!(url = %format!("http://{addr}/"), "web interface and API listening");
                tokio::spawn(async move { axum::serve(listener, svc).await })
            }
        })
    } else {
        None
    };

    // Persist aggregated counters every minute (no per-query data).
    let flush = {
        let (r, s) = (resolver.clone(), storage.clone());
        tokio::spawn(async move {
            let mut last = r.stats();
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            tick.tick().await;
            loop {
                tick.tick().await;
                let now = r.stats();
                let hour = aerolith_core::journal::now_unix() / 3600 * 3600;
                if let Err(e) = s.add_dns_stats(
                    hour,
                    now.queries - last.queries,
                    now.blocked - last.blocked,
                    now.cache_hits - last.cache_hits,
                    now.upstream_failures - last.upstream_failures,
                ) {
                    tracing::warn!(error = %e, "failed to persist stats");
                }
                last = now;
            }
        })
    };

    shutdown_signal().await;
    tracing::info!("shutting down");
    ctl.shutdown().await;
    updater.abort();
    background.iter().for_each(|t| t.abort());
    flush.abort();
    if let Some(t) = api_task {
        t.abort();
    }
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
