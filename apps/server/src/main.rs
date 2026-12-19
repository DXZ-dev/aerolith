//! `aerolithd` — AEROLITH Server daemon.
use aerolith_core::{logging, storage::Storage, Config};
use anyhow::{bail, Context, Result};
use clap::Parser;
use dns_engine::{DnsServer, Resolver};
use filter_engine::FilterBuilder;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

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
    logging::init(&cfg.logging);
    tracing::info!(version = aerolith_core::VERSION, "starting aerolithd");

    // The API has no authentication yet: never expose it beyond loopback.
    if cfg.api.enabled && !cfg.api.listen.ip().is_loopback() {
        bail!(
            "api.listen = {} is not a loopback address; remote management requires authentication and TLS, which are not implemented yet",
            cfg.api.listen
        );
    }

    let storage = Storage::open(&cfg.storage.data_dir.join("aerolith.db")).context("opening database")?;
    let resolver = Arc::new(Resolver::new(&cfg, build_filter(&cfg)));
    let dns = DnsServer::start(resolver.clone(), &cfg.dns.listen)
        .await
        .context("binding DNS listeners")?;

    let api_task = if cfg.api.enabled {
        let app = shared_api::router(shared_api::AppState {
            resolver: resolver.clone(),
            storage: storage.clone(),
            started: Instant::now(),
        })
        .merge(web::routes())
        .layer(axum::middleware::from_fn(web::security_headers));
        let listener = tokio::net::TcpListener::bind(cfg.api.listen).await.context("binding API")?;
        tracing::info!(addr = %cfg.api.listen, "web interface and API listening");
        Some(tokio::spawn(async move { axum::serve(listener, app).await }))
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
