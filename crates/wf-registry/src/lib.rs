pub mod error;
pub mod federation;
pub mod ipfs;
pub mod metrics;
pub mod models;
pub mod repo;
pub mod routes;
pub mod transparency;

pub use error::RegistryError;
pub use federation::{FederationSyncReport, sync_from_peer};
pub use ipfs::IpfsClient;
pub use metrics::RegistryMetrics;
pub use repo::{PostgresRepository, RegistryRepository, SqliteRepository};
pub use routes::{AppState, build_router, build_router_with_metrics};

/// Deployment role flags for running the unified modular binary in all-in-one or split mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ServiceRole {
    All,
    Registry,
    Discovery,
    MirrorCoordinator,
}
