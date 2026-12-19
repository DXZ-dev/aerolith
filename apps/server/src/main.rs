//! `aerolithd` — AEROLITH Server daemon.
use aerolith_core::{logging, storage::Storage, Config};
use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use dns_engine::{DnsServer, Resolver};
use filter_engine::FilterBuilder;
use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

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
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Set or change the administrator password (reads it from the terminal or from stdin).
    /// Run as the service user: sudo -u aerolith aerolithd --config /etc/aerolith/aerolith.toml set-admin-password
    SetAdminPassword,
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

fn build_filter(cfg: &Config) -> filter_engine::Filter {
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
            Err(e) => tracing::error!(list = %l.name, path = %l.path.display(), error = %e, "cannot read blocklist; skipped"),
        }
    }
    b.build()
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let cfg = match &args.config {
        Some(p) => Config::load(p).with_context(|| format!("loading {}", p.display()))?,
        None => Config::default(),
    };
    if args.check_config {
        println!("configuration OK");
        return Ok(());
    }
    if let Some(Command::SetAdminPassword) = args.command {
        return set_admin_password(&cfg);
    }
    logging::init(&cfg.logging);
    tracing::info!(version = aerolith_core::VERSION, "starting aerolithd");

    if !cfg.api.require_auth {
        tracing::warn!("api.require_auth = false: the web interface and API are usable without logging in");
    }

    let storage = Storage::open(&cfg.storage.data_dir.join("aerolith.db")).context("opening database")?;
    let resolver = Arc::new(Resolver::new(&cfg, build_filter(&cfg)));
    let dns = DnsServer::start(resolver.clone(), &cfg.dns.listen)
        .await
        .context("binding DNS listeners")?;

    let api_task = if cfg.api.enabled {
        let tls_files = tls::prepare(&cfg.api, &cfg.storage.data_dir).context("preparing TLS")?;
        let auth = Arc::new(shared_api::auth::Auth::new(
            cfg.api.require_auth,
            cfg.api.session_hours,
            tls_files.is_some(),
        ));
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
        let info = serde_json::json!({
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
        });
        let mut app = shared_api::router(shared_api::AppState {
            resolver: resolver.clone(),
            storage: storage.clone(),
            started: Instant::now(),
            auth,
            info: Arc::new(info),
        })
        .merge(web::routes());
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
    dns.shutdown();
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
