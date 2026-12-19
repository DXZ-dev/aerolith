use crate::config::LoggingConfig;
use tracing_subscriber::{fmt, EnvFilter};

/// Initialise global tracing. `RUST_LOG` overrides the configured level.
pub fn init(cfg: &LoggingConfig) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&cfg.level));
    let builder = fmt().with_env_filter(filter).with_target(true);
    let res = if cfg.json { builder.json().try_init() } else { builder.try_init() };
    if res.is_err() {
        eprintln!("logging already initialised");
    }
}
