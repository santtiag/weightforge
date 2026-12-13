use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;
use wf_crypto::SigningKeypair;
use wf_registry::{
    AppState, IpfsClient, PostgresRepository, RegistryRepository, ServiceRole, SqliteRepository,
    build_router,
};

#[derive(Debug, Parser)]
#[command(
    name = "weightforge-registry",
    version,
    about = "WeightForge Federated Registry Server"
)]
struct Args {
    /// Socket address to bind HTTP server.
    #[arg(long, default_value = "127.0.0.1:8080", env = "WEIGHTFORGE_BIND")]
    bind: SocketAddr,

    /// Database URL (supports `postgres://...` or `sqlite://...`).
    #[arg(
        long,
        default_value = "sqlite://weightforge-registry.db?mode=rwc",
        env = "DATABASE_URL"
    )]
    database_url: String,

    /// Optional IPFS Kubo RPC endpoint for metadata pinning (e.g. http://127.0.0.1:5001).
    #[arg(long, env = "WEIGHTFORGE_IPFS_API")]
    ipfs_api: Option<String>,

    /// Service role for modular monolith deployment.
    #[arg(long, value_enum, default_value_t = ServiceRole::All)]
    role: ServiceRole,

    /// Optional path to Ed25519 node signing key for Transparency Log checkpoints.
    #[arg(long, env = "WEIGHTFORGE_NODE_KEY")]
    node_key: Option<PathBuf>,

    /// Structured log output format (`pretty` or `json`).
    #[arg(long, default_value = "pretty", env = "WEIGHTFORGE_LOG_FORMAT")]
    log_format: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    if args.log_format.eq_ignore_ascii_case("json") {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(env_filter)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(env_filter).init();
    }

    let repo: Arc<dyn RegistryRepository> = if args.database_url.starts_with("postgres://")
        || args.database_url.starts_with("postgresql://")
    {
        Arc::new(PostgresRepository::connect(&args.database_url).await?)
    } else {
        Arc::new(SqliteRepository::connect(&args.database_url).await?)
    };

    let node_key = match args.node_key {
        Some(path) if path.exists() => SigningKeypair::load_from_path(&path)?,
        Some(path) => {
            let kp = SigningKeypair::generate()?;
            kp.save_to_path(&path)?;
            kp
        }
        None => SigningKeypair::generate()?,
    };

    let node_id = node_key.key_id();
    let state = AppState {
        repo,
        ipfs: args.ipfs_api.map(IpfsClient::new),
        node_id: node_id.clone(),
        node_key: Arc::new(node_key),
        archivist_quorum: 2,
    };

    let app = build_router(state);
    let listener = TcpListener::bind(args.bind).await?;
    tracing::info!(
        bind = %args.bind,
        role = ?args.role,
        node_id = %node_id,
        "weightforge-registry listening"
    );
    axum::serve(listener, app).await?;
    Ok(())
}
