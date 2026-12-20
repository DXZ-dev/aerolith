//! AEROLITH DNS engine: listeners, resolution pipeline (filter → cache → upstream) and failover.
pub mod bench;
pub mod clients;
pub mod encrypted;
pub mod local;
pub mod message;
pub mod querylog;
pub mod resolver;
pub mod server;
pub mod upstream;

pub use resolver::{Resolver, ResolverStats};
pub use server::DnsServer;
pub use upstream::{UpstreamPool, UpstreamStatus};
