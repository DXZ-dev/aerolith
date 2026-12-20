//! AEROLITH shared core: configuration, persistent storage, change journal and logging.
pub mod config;
pub mod error;
pub mod journal;
pub mod logging;
pub mod querylog;
pub mod settings;
pub mod storage;

pub use config::Config;
pub use error::{Error, Result};

/// Version of the running AEROLITH build.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
