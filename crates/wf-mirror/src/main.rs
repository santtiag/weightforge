use clap::Parser;
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;
use wf_crypto::SigningKeypair;
use wf_mirror::{MirrorNodeState, ReplicationPolicy, build_mirror_router, replicate_from_registry};
use wf_storage::LocalStore;

#[derive(Debug, Parser)]
#[command(
    name = "weightforge-mirror",
    version,
    about = "WeightForge Community & Enterprise Mirror Node Daemon (CAS HTTP Range + PoA)"
)]
struct Args {
    #[arg(long, default_value = "mirror-local-01", env = "WEIGHTFORGE_MIRROR_ID")]
    mirror_id: String,

    #[arg(long, default_value = "local", env = "WEIGHTFORGE_MIRROR_REGION")]
    region: String,

    #[arg(long, default_value = "127.0.0.1:8790")]
    bind: SocketAddr,

    /// Public base URL advertised to the Registry (defaults to http://<bind>).
    #[arg(long)]
    public_url: Option<String>,

    /// Optional Registry URL to register with and selectively replicate from.
    #[arg(long, env = "WEIGHTFORGE_REGISTRY")]
    registry: Option<String>,

    /// Local mirror CAS storage home directory.
    #[arg(long, env = "WEIGHTFORGE_MIRROR_HOME")]
    home: Option<PathBuf>,

    /// Mark mirror as private/enterprise (hidden from public mirror listings).
    #[arg(long, default_value_t = false)]
    private: bool,

    /// Namespace(s) to selectively replicate from the Registry.
    #[arg(long = "replicate-namespace")]
    replicate_namespaces: Vec<String>,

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
    let home = args
        .home
        .unwrap_or_else(|| LocalStore::default_home().join("mirror"));
    let store = LocalStore::open(home).await?;
    let signing_key = Arc::new(SigningKeypair::generate()?);

    if let Some(reg_url) = &args.registry {
        let base_url = args
            .public_url
            .clone()
            .unwrap_or_else(|| format!("http://{}", args.bind));
        let client = reqwest::Client::new();
        let _ = client
            .post(format!(
                "{}/v1/mirrors/register",
                reg_url.trim_end_matches('/')
            ))
            .json(&json!({
                "mirror_id": args.mirror_id,
                "base_url": base_url,
                "region": args.region,
                "is_private": args.private,
            }))
            .send()
            .await;

        if !args.replicate_namespaces.is_empty() {
            let policy = ReplicationPolicy {
                allowed_namespaces: args.replicate_namespaces.clone(),
                max_model_size_bytes: None,
                safe_only: true,
            };
            match replicate_from_registry(reg_url, &store, &policy).await {
                Ok(rep) => tracing::info!(?rep, "initial selective replication complete"),
                Err(e) => tracing::warn!(error = %e, "initial selective replication failed"),
            }
        }
    }

    let state = MirrorNodeState {
        mirror_id: args.mirror_id.clone(),
        region: args.region.clone(),
        is_private: args.private,
        store,
        signing_key,
        artificial_delay_ms: 0,
        corrupt_poa: false,
    };

    let app = build_mirror_router(state);
    let listener = TcpListener::bind(args.bind).await?;
    tracing::info!(
        mirror_id = %args.mirror_id,
        bind = %args.bind,
        "weightforge-mirror listening"
    );
    axum::serve(listener, app).await?;
    Ok(())
}
