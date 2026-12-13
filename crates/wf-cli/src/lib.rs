pub mod client;
pub mod init;
pub mod pull;

use chrono::{Duration, Utc};
use clap::{Parser, Subcommand, ValueEnum};
use client::RegistryClient;
use init::{InitOptions, build_manifest_from_dir};
use pull::{PullOptions, execute_pull};
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use tokio::net::TcpListener;
use wf_core::{
    ExportRuntime, PullPolicy, ServeBackend, ServeState, analyze_license_text, build_openai_router,
    build_signed_compliance_attestation, export_installed_model, generate_cyclonedx_ml_bom,
    generate_eu_ai_act_report,
};
use wf_crypto::{
    PublicKeyRef, SigningKeypair, add_signature, decode_payload, manifest_digest, sign_jcs,
    verify_envelope,
};
use wf_schema::{
    DsseEnvelopeV1, KeyAlgorithm, ModelManifestV1, NAMESPACE_TRUST_SCHEMA_VERSION,
    NamespaceTrustDocV1, PAYLOAD_TYPE_ATTESTATION, PAYLOAD_TYPE_MANIFEST,
    PAYLOAD_TYPE_NAMESPACE_TRUST, PAYLOAD_TYPE_SOURCES, SourceBundleV1, TrustKeyEntry, jcs,
};
use wf_storage::{LocalStore, export_bundle, import_bundle};
use wf_transport::{SeederConfig, SeederState, build_seeder_router};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliExportRuntime {
    Ollama,
    Huggingface,
    Vllm,
    Llamacpp,
    Lmstudio,
}

impl From<CliExportRuntime> for ExportRuntime {
    fn from(v: CliExportRuntime) -> Self {
        match v {
            CliExportRuntime::Ollama => ExportRuntime::Ollama,
            CliExportRuntime::Huggingface => ExportRuntime::Huggingface,
            CliExportRuntime::Vllm => ExportRuntime::Vllm,
            CliExportRuntime::Llamacpp => ExportRuntime::Llamacpp,
            CliExportRuntime::Lmstudio => ExportRuntime::Lmstudio,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliServeBackend {
    Echo,
    Proxy,
}

#[derive(Debug, Parser)]
#[command(
    name = "weightforge",
    version,
    about = "WeightForge — The Open-Weight Resilience Layer"
)]
pub struct Cli {
    /// Federated Registry base URL.
    #[arg(
        long,
        global = true,
        default_value = "http://127.0.0.1:8080",
        env = "WEIGHTFORGE_REGISTRY"
    )]
    pub registry: String,

    /// Local WeightForge CAS/state home directory.
    #[arg(long, global = true, env = "WEIGHTFORGE_HOME")]
    pub home: Option<PathBuf>,

    /// Emit machine-readable JSON output for SDKs and automation.
    #[arg(long, global = true, default_value_t = false)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Generate a new Ed25519 signing keypair (0600) and optional self-signed NamespaceTrustDoc.
    Keygen {
        #[arg(long, default_value = "weightforge.key.json")]
        out: PathBuf,
        #[arg(long)]
        namespace: Option<String>,
        #[arg(long)]
        trust_out: Option<PathBuf>,
    },

    /// Scan a model directory, compute dual BLAKE3 + SHA-256 digests, and emit a ModelManifest v1 JSON.
    Init {
        dir: PathBuf,
        #[arg(long)]
        namespace: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "1.0.0")]
        version: String,
        #[arg(long, default_value = "Independent Publisher")]
        entity: String,
        #[arg(long, default_value = "Apache-2.0")]
        license: String,
        #[arg(long, default_value = "llama")]
        family: String,
        #[arg(long, default_value = "LlamaForCausalLM")]
        architecture: String,
        #[arg(long, default_value_t = 7_000_000_000)]
        parameters: u64,
        #[arg(long, default_value = "bf16")]
        precision: String,
        #[arg(long = "runtime")]
        runtimes: Vec<String>,
        #[arg(long, default_value = "manifest.json")]
        out: PathBuf,
        #[arg(long)]
        torrent: bool,
        #[arg(long = "tracker")]
        trackers: Vec<String>,
        #[arg(long = "webseed")]
        webseeds: Vec<String>,
    },

    /// Sign a WeightForge JSON document (canonicalized via RFC 8785 JCS) into a DSSE v1 envelope.
    Sign {
        input: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long, default_value = "envelope.json")]
        out: PathBuf,
        #[arg(long)]
        payload_type: Option<String>,
        #[arg(long)]
        cosign: bool,
    },

    /// Publish a signed manifest envelope (and optional trust doc & source bundle) to the Registry.
    Publish {
        envelope: PathBuf,
        #[arg(long)]
        sources: Option<PathBuf>,
        #[arg(long)]
        trust: Option<PathBuf>,
    },

    /// Search indexed open-weight models in the Registry.
    Search {
        query: Option<String>,
        #[arg(long)]
        namespace: Option<String>,
        #[arg(long)]
        license_category: Option<String>,
        #[arg(long)]
        format: Option<String>,
        #[arg(long)]
        runtime: Option<String>,
        #[arg(long)]
        safe_only: bool,
    },

    /// Inspect a local manifest JSON file or resolve a model reference from the Registry.
    Inspect { target: String },

    /// Parse, validate invariants, and print canonical BLAKE3 digest & compliance summary for a local manifest.
    InspectManifest { path: PathBuf },

    /// Verify a DSSE v1 envelope against a trusted Ed25519 public key.
    VerifyEnvelope {
        path: PathBuf,
        #[arg(long)]
        pubkey_b64: String,
        #[arg(long, default_value = PAYLOAD_TYPE_MANIFEST)]
        payload_type: String,
    },

    /// Pull, cryptographically verify, and materialize a model into the local CAS.
    Pull {
        reference: String,
        #[arg(long)]
        allow_unverified: bool,
        #[arg(long)]
        allow_unsafe_pickle: bool,
        #[arg(long)]
        source: Option<String>,
        #[arg(long, env = "HF_TOKEN")]
        hf_token: Option<String>,
        /// Number of parallel shard download workers.
        #[arg(long, default_value_t = 4)]
        concurrency: usize,
        /// Optional glob pattern(s) for selective shard downloads (e.g. --shards '*.gguf').
        #[arg(long = "shards")]
        shards: Vec<String>,
        /// Automatically register the verified model for background seeding.
        #[arg(long)]
        auto_seed: bool,
    },

    /// Re-verify every materialized file of an installed model against BLAKE3 + SHA-256 digests.
    Verify { reference: String },

    /// List locally installed verified models.
    List,

    /// Remove an installed model and optionally garbage-collect orphaned CAS blobs.
    Rm {
        reference: String,
        #[arg(long)]
        gc: bool,
    },

    /// Export a verified installed model with zero-copy CAS hardlinks for Ollama, Hugging Face, vLLM, llama.cpp, or LM Studio.
    Export {
        #[arg(value_enum)]
        runtime: CliExportRuntime,
        reference: String,
        #[arg(long)]
        out: PathBuf,
    },

    /// Start a local OpenAI-compatible HTTP endpoint backed by a verified installed model.
    Serve {
        reference: String,
        #[arg(long, default_value = "127.0.0.1:11435")]
        bind: SocketAddr,
        #[arg(long, value_enum, default_value_t = CliServeBackend::Echo)]
        backend: CliServeBackend,
        /// Upstream OpenAI-compatible server URL (e.g. http://127.0.0.1:8000) when --backend proxy.
        #[arg(long)]
        upstream: Option<String>,
    },

    /// Run the background auto-seeding CAS/WebSeed daemon for installed verified models.
    Daemon {
        #[arg(long, default_value = "127.0.0.1:8787")]
        bind: SocketAddr,
        #[arg(long)]
        max_upload_kbps: Option<u64>,
        #[arg(long, default_value_t = 2.0)]
        seed_ratio: f64,
    },

    /// Display local WeightForge Web Dashboard connection details and launch instructions.
    Ui {
        #[arg(long, default_value_t = 3000)]
        port: u16,
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        daemon: String,
    },

    /// Export or import self-contained, cryptographically verifiable air-gapped `.wf.tar` bundles.
    Bundle {
        #[command(subcommand)]
        action: BundleCommands,
    },

    /// License analysis, EU AI Act Art. 53 reporting, and CycloneDX 1.6 ML-BOM generation.
    Compliance {
        #[command(subcommand)]
        action: ComplianceCommands,
    },

    /// Zero-config 2-second interactive sandbox walkthrough (sign, publish, pull, verify, EU AI Act check).
    Quickstart,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ComplianceFormat {
    EuAiAct,
    Cyclonedx,
}

#[derive(Debug, Subcommand)]
pub enum ComplianceCommands {
    /// Generate an EU AI Act Art. 53 compliance report or CycloneDX 1.6 ML-BOM from a manifest.
    Report {
        manifest: PathBuf,
        #[arg(long, value_enum, default_value_t = ComplianceFormat::EuAiAct)]
        format: ComplianceFormat,
        #[arg(long)]
        license_file: Option<PathBuf>,
        #[arg(long)]
        sign_key: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Analyze raw license text for MAU/revenue thresholds, MaaS, AUP, and synthetic data restrictions.
    AnalyzeLicense { license_file: PathBuf },
}

#[derive(Debug, Subcommand)]
pub enum BundleCommands {
    /// Export an installed verified model into an offline `.wf.tar` archive.
    Export {
        reference: String,
        #[arg(long)]
        out: PathBuf,
        /// Optional DSSE-signed NamespaceTrustDoc envelope to bundle for offline verification.
        #[arg(long)]
        trust: Option<PathBuf>,
    },
    /// Import and cryptographically verify an air-gapped `.wf.tar` archive with zero network calls.
    Import {
        bundle: PathBuf,
        #[arg(long)]
        allow_unverified: bool,
    },
}

pub fn run_entrypoint() -> ExitCode {
    let cli = Cli::parse();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    match rt.block_on(execute(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

pub async fn execute(cli: Cli) -> Result<(), String> {
    let home = cli.home.unwrap_or_else(LocalStore::default_home);
    let client = RegistryClient::new(&cli.registry);
    let json_out = cli.json;

    match cli.command {
        Commands::Keygen {
            out,
            namespace,
            trust_out,
        } => {
            let kp = SigningKeypair::generate().map_err(|e| e.to_string())?;
            kp.save_to_path(&out).map_err(|e| e.to_string())?;
            let pk = kp.public_key();
            println!("Keyfile:        {}", out.display());
            println!("KeyID:          {}", pk.key_id());
            println!("PublicKeyB64:   {}", pk.to_base64());

            if let Some(ns) = namespace {
                let now = Utc::now();
                let entry = TrustKeyEntry {
                    key_id: pk.key_id().to_string(),
                    algorithm: KeyAlgorithm::Ed25519,
                    public_key_b64: pk.to_base64(),
                    not_before: now - Duration::minutes(5),
                    not_after: now + Duration::days(365),
                };
                let doc = NamespaceTrustDocV1 {
                    schema_version: NAMESPACE_TRUST_SCHEMA_VERSION.to_string(),
                    namespace: ns.clone(),
                    version: 1,
                    updated_at: now,
                    expires_at: now + Duration::days(365),
                    root_keys: vec![entry.clone()],
                    publisher_keys: vec![entry],
                    revoked_key_ids: vec![],
                };
                let env =
                    sign_jcs(PAYLOAD_TYPE_NAMESPACE_TRUST, &doc, &kp).map_err(|e| e.to_string())?;
                let trust_path =
                    trust_out.unwrap_or_else(|| PathBuf::from(format!("{ns}.trust.envelope.json")));
                std::fs::write(
                    &trust_path,
                    serde_json::to_string_pretty(&env).map_err(|e| e.to_string())? + "\n",
                )
                .map_err(|e| e.to_string())?;
                println!("TrustEnvelope:  {}", trust_path.display());
            }
            Ok(())
        }

        Commands::Init {
            dir,
            namespace,
            name,
            version,
            entity,
            license,
            family,
            architecture,
            parameters,
            precision,
            runtimes,
            out,
            torrent,
            trackers,
            webseeds,
        } => {
            let res = build_manifest_from_dir(&InitOptions {
                dir,
                namespace,
                name,
                version,
                entity,
                license,
                family,
                architecture,
                parameter_count: parameters,
                precision,
                runtimes,
                generate_torrent: torrent,
                trackers,
                webseeds,
            })?;

            let pretty = serde_json::to_string_pretty(&res.manifest).map_err(|e| e.to_string())?;
            std::fs::write(&out, pretty + "\n").map_err(|e| e.to_string())?;
            println!("Manifest:       {}", out.display());
            println!("ManifestDigest: {}", res.manifest_digest);
            println!(
                "Artifacts:      {} files ({} bytes)",
                res.manifest.totals.artifact_count, res.manifest.totals.total_size_bytes
            );

            if let Some((meta, bundle)) = res.torrent {
                let torrent_path = out.with_extension("torrent");
                let sources_path = out.with_extension("sources.json");
                std::fs::write(&torrent_path, &meta.torrent_bytes).map_err(|e| e.to_string())?;
                std::fs::write(
                    &sources_path,
                    serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())? + "\n",
                )
                .map_err(|e| e.to_string())?;
                println!("TorrentFile:    {}", torrent_path.display());
                println!("InfoHashV1:     {}", meta.infohash_v1);
                println!("SourcesJSON:    {}", sources_path.display());
            }
            Ok(())
        }

        Commands::Sign {
            input,
            key,
            out,
            payload_type,
            cosign,
        } => {
            let kp = SigningKeypair::load_from_path(&key).map_err(|e| e.to_string())?;
            let raw = std::fs::read_to_string(&input)
                .map_err(|e| format!("failed to read {}: {e}", input.display()))?;

            let envelope = if cosign {
                let mut env: DsseEnvelopeV1 =
                    serde_json::from_str(&raw).map_err(|e| format!("invalid DSSE JSON: {e}"))?;
                add_signature(&mut env, &kp).map_err(|e| e.to_string())?;
                env
            } else {
                let val: serde_json::Value =
                    serde_json::from_str(&raw).map_err(|e| format!("invalid JSON: {e}"))?;
                let pt = match payload_type {
                    Some(p) => p,
                    None => detect_payload_type(&val)?,
                };
                sign_jcs(&pt, &val, &kp).map_err(|e| e.to_string())?
            };

            std::fs::write(
                &out,
                serde_json::to_string_pretty(&envelope).map_err(|e| e.to_string())? + "\n",
            )
            .map_err(|e| e.to_string())?;
            println!("Envelope:       {}", out.display());
            println!("PayloadType:    {}", envelope.payload_type);
            println!("SignerKeyID:    {}", kp.key_id());
            println!("Signatures:     {}", envelope.signatures.len());
            Ok(())
        }

        Commands::Publish {
            envelope,
            sources,
            trust,
        } => {
            if let Some(trust_path) = trust {
                let raw = std::fs::read_to_string(&trust_path).map_err(|e| e.to_string())?;
                let trust_env: DsseEnvelopeV1 =
                    serde_json::from_str(&raw).map_err(|e| e.to_string())?;
                let doc_bytes = decode_payload(&trust_env).map_err(|e| e.to_string())?;
                let doc: NamespaceTrustDocV1 =
                    serde_json::from_slice(&doc_bytes).map_err(|e| e.to_string())?;
                client.put_trust(&doc.namespace, &trust_env).await?;
                println!("PublishedTrust: {} (v{})", doc.namespace, doc.version);
            }

            let raw = std::fs::read_to_string(&envelope).map_err(|e| e.to_string())?;
            let env: DsseEnvelopeV1 = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            let payload_bytes = decode_payload(&env).map_err(|e| e.to_string())?;
            let manifest: ModelManifestV1 =
                serde_json::from_slice(&payload_bytes).map_err(|e| e.to_string())?;

            let resp = client
                .publish_release(&manifest.id.namespace, &manifest.id.name, &env)
                .await?;
            println!(
                "Published:      {}/{}:{}",
                manifest.id.namespace, manifest.id.name, manifest.id.version
            );
            println!("ManifestDigest: {}", resp.manifest_digest);
            println!("LogIndex:       {}", resp.log_index);
            if let Some(cid) = resp.ipfs_cid {
                println!("IpfsCid:        {cid}");
            }

            if let Some(sources_path) = sources {
                let sraw = std::fs::read_to_string(&sources_path).map_err(|e| e.to_string())?;
                let senv: DsseEnvelopeV1 =
                    serde_json::from_str(&sraw).map_err(|e| e.to_string())?;
                client.submit_sources(&resp.manifest_digest, &senv).await?;
                println!("PublishedSrcs:  {}", sources_path.display());
            }
            Ok(())
        }

        Commands::Search {
            query,
            namespace,
            license_category,
            format,
            runtime,
            safe_only,
        } => {
            let resp = client
                .search(
                    query.as_deref(),
                    namespace.as_deref(),
                    license_category.as_deref(),
                    format.as_deref(),
                    runtime.as_deref(),
                    safe_only,
                )
                .await?;
            if json_out {
                let items: Vec<_> = resp
                    .items
                    .iter()
                    .map(|i| {
                        json!({
                            "namespace": i.namespace,
                            "name": i.name,
                            "latest_version": i.latest_version,
                            "latest_digest": i.latest_digest,
                            "license_spdx": i.license_spdx,
                            "license_category": i.license_category,
                            "parameter_count": i.parameter_count,
                            "formats": i.formats,
                            "trust_tier": i.trust_tier,
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string(&json!({ "items": items })).unwrap()
                );
                return Ok(());
            }
            if resp.items.is_empty() {
                println!("No models found.");
                return Ok(());
            }
            for item in resp.items {
                println!(
                    "{}/{}:{} | {} | {} | [{}] | {}",
                    item.namespace,
                    item.name,
                    item.latest_version,
                    item.license_spdx,
                    item.formats.join(","),
                    item.trust_tier,
                    item.latest_digest
                );
            }
            Ok(())
        }

        Commands::Inspect { target } => {
            let as_path = PathBuf::from(&target);
            if as_path.is_file() {
                return print_local_manifest(&as_path);
            }
            let (envelope, trust_tier, digest) = if target.starts_with("blake3:") {
                let env = client.get_manifest_by_digest(&target).await?;
                (env, "unknown".to_string(), target)
            } else if let Some((repo, version)) = target.split_once(':') {
                let (ns, name) = repo
                    .split_once('/')
                    .ok_or_else(|| "expected <namespace>/<name>:<version>".to_string())?;
                let res = client.get_release(ns, name, version).await?;
                (res.envelope, res.trust_tier, res.manifest_digest)
            } else if let Some((ns, name)) = target.split_once('/') {
                let detail = client.get_model_detail(ns, name).await?;
                let latest = detail
                    .releases
                    .first()
                    .ok_or_else(|| "model has no releases".to_string())?;
                let res = client.get_release(ns, name, &latest.version).await?;
                (res.envelope, res.trust_tier, res.manifest_digest)
            } else {
                return Err(format!(
                    "target '{target}' is neither a file nor a valid model reference"
                ));
            };

            let bytes = decode_payload(&envelope).map_err(|e| e.to_string())?;
            let manifest: ModelManifestV1 =
                serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string(&json!({
                        "manifest_digest": digest,
                        "trust_tier": trust_tier,
                        "manifest": manifest,
                    }))
                    .unwrap()
                );
                return Ok(());
            }
            println!(
                "Model:          {}/{}:{}",
                manifest.id.namespace, manifest.id.name, manifest.id.version
            );
            println!("ManifestDigest: {digest}");
            println!("TrustTier:      {trust_tier}");
            println!(
                "License:        {} ({:?})",
                manifest.license.spdx_expression, manifest.license.category
            );
            println!(
                "Artifacts:      {} files ({} bytes)",
                manifest.totals.artifact_count, manifest.totals.total_size_bytes
            );
            Ok(())
        }

        Commands::InspectManifest { path } => print_local_manifest(&path),

        Commands::VerifyEnvelope {
            path,
            pubkey_b64,
            payload_type,
        } => {
            let raw = std::fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let envelope: DsseEnvelopeV1 = serde_json::from_str(&raw)
                .map_err(|e| format!("invalid DSSE envelope JSON: {e}"))?;
            let pubkey = PublicKeyRef::from_base64(&pubkey_b64)
                .map_err(|e| format!("invalid public key: {e}"))?;
            let verified = verify_envelope(&envelope, &payload_type, &[pubkey])
                .map_err(|e| format!("signature verification failed: {e}"))?;
            println!("Status:         VERIFIED");
            println!("PayloadType:    {}", envelope.payload_type);
            println!("VerifiedKeys:   {}", verified.join(", "));
            Ok(())
        }

        Commands::Pull {
            reference,
            allow_unverified,
            allow_unsafe_pickle,
            source,
            hf_token,
            concurrency,
            shards,
            auto_seed,
        } => {
            let store = LocalStore::open(home).await.map_err(|e| e.to_string())?;
            let policy = PullPolicy {
                allow_unverified,
                deny_unsafe_pickle: !allow_unsafe_pickle,
                ..PullPolicy::default()
            };
            let res = execute_pull(
                &client,
                &store,
                &PullOptions {
                    reference,
                    policy,
                    preferred_source: source,
                    hf_token,
                    bt_peer_timeout: std::time::Duration::from_secs(15),
                    concurrency,
                    shard_globs: shards,
                    auto_seed,
                },
            )
            .await?;

            if json_out {
                println!("{}", serde_json::to_string(&res).unwrap());
                return Ok(());
            }

            println!("Status:         VERIFIED & INSTALLED");
            println!("ManifestDigest: {}", res.manifest_digest);
            println!("TrustTier:      {}", res.trust_tier);
            println!("Path:           {}", res.materialized_dir.display());
            println!(
                "Artifacts:      {} downloaded, {} reused from CAS",
                res.downloaded_artifacts, res.cached_artifacts
            );
            if res.auto_seed_enabled {
                println!("AutoSeed:       ENABLED");
            }
            Ok(())
        }

        Commands::Verify { reference } => {
            let store = LocalStore::open(home).await.map_err(|e| e.to_string())?;
            let (rec, verified_count) = store
                .verify_installed_model(&reference)
                .await
                .map_err(|e| e.to_string())?;
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string(&json!({
                        "status": "verified",
                        "model": format!("{}/{}:{}", rec.namespace, rec.name, rec.version),
                        "manifest_digest": rec.manifest_digest,
                        "files_verified": verified_count,
                    }))
                    .unwrap()
                );
                return Ok(());
            }
            println!("Status:         VERIFIED");
            println!(
                "Model:          {}/{}:{}",
                rec.namespace, rec.name, rec.version
            );
            println!("ManifestDigest: {}", rec.manifest_digest);
            println!("FilesVerified:  {verified_count}");
            Ok(())
        }

        Commands::List => {
            let store = LocalStore::open(home).await.map_err(|e| e.to_string())?;
            let models = store.list_models().await.map_err(|e| e.to_string())?;
            if json_out {
                let items: Vec<_> = models
                    .iter()
                    .map(|m| {
                        json!({
                            "namespace": m.namespace,
                            "name": m.name,
                            "version": m.version,
                            "manifest_digest": m.manifest_digest,
                            "trust_tier": m.trust_tier,
                            "materialized_dir": m.materialized_dir,
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string(&json!({ "models": items })).unwrap()
                );
                return Ok(());
            }
            if models.is_empty() {
                println!("No models installed.");
                return Ok(());
            }
            for m in models {
                println!(
                    "{}/{}:{} | [{}] | {} | {}",
                    m.namespace,
                    m.name,
                    m.version,
                    m.trust_tier,
                    m.manifest_digest,
                    m.materialized_dir.display()
                );
            }
            Ok(())
        }

        Commands::Rm { reference, gc } => {
            let store = LocalStore::open(home).await.map_err(|e| e.to_string())?;
            let summary = store
                .remove_model(&reference, gc)
                .await
                .map_err(|e| e.to_string())?;
            println!("Removed:        {}", summary.manifest_digest);
            println!("RemovedDir:     {}", summary.removed_dir.display());
            if gc {
                println!("GcBlobsRemoved: {}", summary.gc_blobs_removed);
            }
            Ok(())
        }

        Commands::Export {
            runtime,
            reference,
            out,
        } => {
            let store = LocalStore::open(home).await.map_err(|e| e.to_string())?;
            let res = export_installed_model(&store, &reference, runtime.into(), &out).await?;
            if json_out {
                println!("{}", serde_json::to_string(&res).unwrap());
                return Ok(());
            }
            println!("Runtime:        {}", res.runtime.as_str());
            println!("Model:          {}", res.model_ref);
            println!("OutputDir:      {}", res.output_dir.display());
            println!("NextCommand:    {}", res.next_command);
            Ok(())
        }

        Commands::Serve {
            reference,
            bind,
            backend,
            upstream,
        } => {
            let store = LocalStore::open(home).await.map_err(|e| e.to_string())?;
            let (rec, _) = store
                .verify_installed_model(&reference)
                .await
                .map_err(|e| format!("refusing to serve unverified/corrupted model: {e}"))?;
            let manifest: ModelManifestV1 = serde_json::from_str(&rec.manifest_json)
                .map_err(|e| format!("corrupt manifest: {e}"))?;

            let serve_backend = match backend {
                CliServeBackend::Echo => ServeBackend::Echo,
                CliServeBackend::Proxy => ServeBackend::Proxy {
                    upstream_url: upstream.ok_or_else(|| {
                        "--upstream <url> is required when --backend proxy".to_string()
                    })?,
                },
            };

            let model_id = format!("{}/{}:{}", rec.namespace, rec.name, rec.version);
            let app = build_openai_router(ServeState::new(
                model_id.clone(),
                rec.namespace,
                rec.manifest_digest,
                rec.trust_tier,
                manifest.license.spdx_expression,
                serve_backend,
            ));

            let listener = TcpListener::bind(bind)
                .await
                .map_err(|e| format!("failed binding {bind}: {e}"))?;
            println!(
                "WeightForge OpenAI-compatible server listening on http://{bind} (model: {model_id})"
            );
            axum::serve(listener, app)
                .await
                .map_err(|e| format!("serve error: {e}"))?;
            Ok(())
        }

        Commands::Daemon {
            bind,
            max_upload_kbps,
            seed_ratio,
        } => {
            let store = LocalStore::open(home).await.map_err(|e| e.to_string())?;
            let state = SeederState::new(
                store,
                SeederConfig {
                    max_upload_kbps,
                    seed_ratio,
                },
            );
            let app = build_seeder_router(state);
            let listener = TcpListener::bind(bind)
                .await
                .map_err(|e| format!("failed binding {bind}: {e}"))?;
            println!("WeightForge auto-seeding daemon listening on http://{bind}");
            axum::serve(listener, app)
                .await
                .map_err(|e| format!("daemon error: {e}"))?;
            Ok(())
        }

        Commands::Ui { port, daemon } => {
            println!("WeightForge Web Dashboard");
            println!("  Dashboard URL:  http://127.0.0.1:{port}");
            println!("  Registry API:   {}", cli.registry);
            println!("  Local Daemon:   {daemon}");
            println!(
                "  Dev command:    NEXT_PUBLIC_REGISTRY_URL={} NEXT_PUBLIC_DAEMON_URL={daemon} pnpm --dir web dev -p {port}",
                cli.registry
            );
            Ok(())
        }

        Commands::Bundle { action } => {
            let store = LocalStore::open(home).await.map_err(|e| e.to_string())?;
            match action {
                BundleCommands::Export {
                    reference,
                    out,
                    trust,
                } => {
                    let res = export_bundle(&store, &reference, &out, trust.as_deref())
                        .await
                        .map_err(|e| e.to_string())?;
                    if json_out {
                        println!("{}", serde_json::to_string(&res).unwrap());
                        return Ok(());
                    }
                    println!("Bundle:         {}", res.bundle_path.display());
                    println!("ManifestDigest: {}", res.manifest_digest);
                    println!(
                        "Artifacts:      {} files ({} bytes archive)",
                        res.artifact_count, res.total_bytes
                    );
                    println!("TrustBundled:   {}", res.included_trust_doc);
                    Ok(())
                }
                BundleCommands::Import {
                    bundle,
                    allow_unverified,
                } => {
                    let res = import_bundle(&store, &bundle, allow_unverified)
                        .await
                        .map_err(|e| e.to_string())?;
                    if json_out {
                        println!("{}", serde_json::to_string(&res).unwrap());
                        return Ok(());
                    }
                    println!("Status:         VERIFIED & IMPORTED (AIR-GAPPED)");
                    println!("Model:          {}", res.model_ref);
                    println!("ManifestDigest: {}", res.manifest_digest);
                    println!("TrustTier:      {}", res.trust_tier);
                    println!("BlobsImported:  {}", res.blobs_imported);
                    println!("Path:           {}", res.materialized_dir.display());
                    Ok(())
                }
            }
        }

        Commands::Compliance { action } => match action {
            ComplianceCommands::Report {
                manifest,
                format,
                license_file,
                sign_key,
                out,
            } => {
                let raw = std::fs::read_to_string(&manifest).map_err(|e| e.to_string())?;
                let parsed: ModelManifestV1 =
                    serde_json::from_str(&raw).map_err(|e| e.to_string())?;
                parsed.validate().map_err(|e| e.to_string())?;
                let digest = manifest_digest(&parsed).map_err(|e| e.to_string())?;
                let lic_text = match license_file {
                    Some(p) => Some(std::fs::read_to_string(&p).map_err(|e| e.to_string())?),
                    None => None,
                };

                let output_json = match format {
                    ComplianceFormat::EuAiAct => {
                        let report = generate_eu_ai_act_report(
                            &parsed,
                            &digest,
                            "verified_publisher",
                            lic_text.as_deref(),
                        );
                        if let Some(key_path) = sign_key {
                            let kp = SigningKeypair::load_from_path(&key_path)
                                .map_err(|e| e.to_string())?;
                            let att = build_signed_compliance_attestation(
                                &report,
                                "WeightForge Compliance CLI",
                                &kp,
                            )?;
                            serde_json::to_string_pretty(&att).map_err(|e| e.to_string())?
                        } else {
                            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                        }
                    }
                    ComplianceFormat::Cyclonedx => {
                        let bom = generate_cyclonedx_ml_bom(&parsed, &digest);
                        serde_json::to_string_pretty(&bom).map_err(|e| e.to_string())?
                    }
                };

                if let Some(out_path) = out {
                    std::fs::write(&out_path, format!("{output_json}\n"))
                        .map_err(|e| e.to_string())?;
                    println!("Written: {}", out_path.display());
                } else {
                    println!("{output_json}");
                }
                Ok(())
            }
            ComplianceCommands::AnalyzeLicense { license_file } => {
                let raw = std::fs::read_to_string(&license_file).map_err(|e| e.to_string())?;
                let analysis = analyze_license_text(&raw);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&analysis).map_err(|e| e.to_string())?
                );
                Ok(())
            }
        },
        Commands::Quickstart => run_quickstart(cli.json).await,
    }
}

async fn run_quickstart(json_out: bool) -> Result<(), String> {
    use axum::{Router, extract::Path as AxumPath, http::StatusCode, routing::get};
    use std::sync::Arc;
    use std::time::{Duration as StdDuration, Instant};
    use wf_registry::{AppState, RegistryRepository, SqliteRepository, build_router};
    use wf_schema::{SOURCES_SCHEMA_VERSION, SourceLocator};

    let started = Instant::now();
    let tmp = tempfile::tempdir().map_err(|e| format!("tempdir failed: {e}"))?;
    let model_dir = tmp.path().join("hello-weights");
    std::fs::create_dir_all(&model_dir).map_err(|e| e.to_string())?;
    std::fs::write(
        model_dir.join("model.safetensors"),
        b"weightforge-quickstart-verified-safetensors-payload-v1",
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(
        model_dir.join("config.json"),
        br#"{"architectures":["LlamaForCausalLM"],"model_type":"llama"}"#,
    )
    .map_err(|e| e.to_string())?;

    // 1. Ephemeral in-process Registry (in-memory SQLite) + local HTTP mirror
    let repo: Arc<dyn RegistryRepository> = Arc::new(
        SqliteRepository::in_memory()
            .await
            .map_err(|e| e.to_string())?,
    );
    let node_key = Arc::new(SigningKeypair::generate().map_err(|e| e.to_string())?);
    let reg_app = build_router(AppState {
        repo,
        ipfs: None,
        node_id: node_key.key_id(),
        node_key,
        archivist_quorum: 1,
    });
    let reg_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let reg_addr = reg_listener.local_addr().map_err(|e| e.to_string())?;
    let reg_handle = tokio::spawn(async move {
        let _ = axum::serve(reg_listener, reg_app).await;
    });

    let serve_root = model_dir.clone();
    let mirror_app = Router::new().route(
        "/{*path}",
        get(move |AxumPath(path): AxumPath<String>| {
            let root = serve_root.clone();
            async move {
                match tokio::fs::read(root.join(path)).await {
                    Ok(bytes) => Ok(bytes),
                    Err(_) => Err(StatusCode::NOT_FOUND),
                }
            }
        }),
    );
    let mirror_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let mirror_addr = mirror_listener.local_addr().map_err(|e| e.to_string())?;
    let mirror_handle = tokio::spawn(async move {
        let _ = axum::serve(mirror_listener, mirror_app).await;
    });

    // 2. Generate Ed25519 key, build manifest, sign & publish
    let kp = SigningKeypair::generate().map_err(|e| e.to_string())?;
    let pk = kp.public_key();
    let now = Utc::now();
    let key_entry = TrustKeyEntry {
        key_id: pk.key_id().to_string(),
        algorithm: KeyAlgorithm::Ed25519,
        public_key_b64: pk.to_base64(),
        not_before: now - Duration::hours(1),
        not_after: now + Duration::days(365),
    };
    let trust_doc = NamespaceTrustDocV1 {
        schema_version: NAMESPACE_TRUST_SCHEMA_VERSION.to_string(),
        namespace: "demo".to_string(),
        version: 1,
        updated_at: now,
        expires_at: now + Duration::days(365),
        root_keys: vec![key_entry.clone()],
        publisher_keys: vec![key_entry],
        revoked_key_ids: vec![],
    };
    let trust_env =
        sign_jcs(PAYLOAD_TYPE_NAMESPACE_TRUST, &trust_doc, &kp).map_err(|e| e.to_string())?;

    let init_out = build_manifest_from_dir(&InitOptions {
        dir: model_dir.clone(),
        namespace: "demo".to_string(),
        name: "hello-weights".to_string(),
        version: "1.0.0".to_string(),
        entity: "WeightForge Sandbox".to_string(),
        license: "Apache-2.0".to_string(),
        family: "llama".to_string(),
        architecture: "LlamaForCausalLM".to_string(),
        parameter_count: 7_000_000_000,
        precision: "bf16".to_string(),
        runtimes: vec!["transformers".to_string(), "vllm".to_string()],
        generate_torrent: false,
        trackers: vec![],
        webseeds: vec![],
    })?;
    let manifest = init_out.manifest;
    let digest = init_out.manifest_digest;
    let manifest_env =
        sign_jcs(PAYLOAD_TYPE_MANIFEST, &manifest, &kp).map_err(|e| e.to_string())?;

    let sources = SourceBundleV1 {
        schema_version: SOURCES_SCHEMA_VERSION.to_string(),
        manifest_digest: digest.clone(),
        updated_at: now,
        sources: vec![SourceLocator::HttpMirror {
            id: "sandbox-mirror".to_string(),
            mirror_id: "quickstart-local".to_string(),
            base_url: format!("http://{mirror_addr}"),
            layout: wf_schema::MirrorLayout::PathTree,
            supports_range: false,
            region: Some("local".to_string()),
        }],
    };
    let sources_env = sign_jcs(PAYLOAD_TYPE_SOURCES, &sources, &kp).map_err(|e| e.to_string())?;

    let client = RegistryClient::new(&format!("http://{reg_addr}"));
    client.put_trust("demo", &trust_env).await?;
    client
        .publish_release("demo", "hello-weights", &manifest_env)
        .await?;
    client.submit_sources(&digest, &sources_env).await?;

    // 3. Pull & verify using shorthand `demo/hello-weights` (no :version needed!)
    let store = LocalStore::open(tmp.path().join("wf-home"))
        .await
        .map_err(|e| e.to_string())?;
    let pull_res = execute_pull(
        &client,
        &store,
        &PullOptions {
            reference: "demo/hello-weights".to_string(),
            policy: PullPolicy::default(),
            preferred_source: None,
            hf_token: None,
            bt_peer_timeout: StdDuration::from_secs(5),
            concurrency: 2,
            shard_globs: vec![],
            auto_seed: false,
        },
    )
    .await?;
    let (_, files_verified) = store
        .verify_installed_model("demo/hello-weights")
        .await
        .map_err(|e| e.to_string())?;
    let compliance = generate_eu_ai_act_report(&manifest, &digest, &pull_res.trust_tier, None);

    reg_handle.abort();
    mirror_handle.abort();
    let elapsed_ms = started.elapsed().as_millis() as u64;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "status": "ok",
                "model_ref": "demo/hello-weights",
                "manifest_digest": digest,
                "trust_tier": pull_res.trust_tier,
                "files_verified": files_verified,
                "eu_ai_act_readiness": compliance.overall_readiness,
                "elapsed_ms": elapsed_ms,
            }))
            .map_err(|e| e.to_string())?
        );
    } else {
        println!("WeightForge Quickstart Sandbox — completed in {elapsed_ms}ms");
        println!("  [1/4] Signed Ed25519 manifest   -> {digest}");
        println!(
            "  [2/4] Pulled demo/hello-weights -> {} verified artifacts (trust: {})",
            pull_res.downloaded_artifacts, pull_res.trust_tier
        );
        println!("  [3/4] Verified BLAKE3 + SHA-256 -> {files_verified} files bit-exact");
        println!(
            "  [4/4] EU AI Act Art. 53 check   -> {:?}",
            compliance.overall_readiness
        );
        println!();
        println!("Next — use WeightForge in 1 line:");
        println!("  Python:   import weightforge; weightforge.patch_huggingface()");
        println!("  Terminal: wf pull <org/model> && wf export ollama <org/model>");
    }
    Ok(())
}

fn detect_payload_type(val: &serde_json::Value) -> Result<String, String> {
    match val.get("schema_version").and_then(|v| v.as_str()) {
        Some("weightforge.manifest/v1") => Ok(PAYLOAD_TYPE_MANIFEST.to_string()),
        Some("weightforge.sources/v1") => Ok(PAYLOAD_TYPE_SOURCES.to_string()),
        Some("weightforge.attestation/v1") => Ok(PAYLOAD_TYPE_ATTESTATION.to_string()),
        Some("weightforge.namespace-trust/v1") => Ok(PAYLOAD_TYPE_NAMESPACE_TRUST.to_string()),
        Some(other) => Err(format!(
            "unknown schema_version '{other}'; pass --payload-type explicitly"
        )),
        None => Err("missing schema_version; pass --payload-type explicitly".to_string()),
    }
}

fn print_local_manifest(path: &PathBuf) -> Result<(), String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let manifest: ModelManifestV1 =
        serde_json::from_str(&raw).map_err(|e| format!("invalid manifest JSON: {e}"))?;
    manifest
        .validate()
        .map_err(|e| format!("manifest validation failed: {e}"))?;
    let digest = manifest_digest(&manifest)
        .map_err(|e| format!("failed to compute canonical digest: {e}"))?;
    let _ = jcs::to_canonical_bytes(&manifest).map_err(|e| e.to_string())?;

    println!(
        "Model:          {}/{}:{}",
        manifest.id.namespace, manifest.id.name, manifest.id.version
    );
    println!("ManifestDigest: {digest}");
    println!(
        "Publisher:      {} ({:?})",
        manifest.publisher.entity, manifest.publisher.assertion_role
    );
    println!(
        "License:        {} ({:?})",
        manifest.license.spdx_expression, manifest.license.category
    );
    println!(
        "CommercialUse:  {:?}",
        manifest.license.restrictions.commercial_use
    );
    println!(
        "Artifacts:      {} files ({} bytes)",
        manifest.totals.artifact_count, manifest.totals.total_size_bytes
    );
    println!(
        "FormatSafety:   {}",
        if manifest.has_unsafe_formats() {
            "WARNING: contains unsafe_pickle weights"
        } else {
            "OK (no unsafe pickle weights declared)"
        }
    );
    Ok(())
}

/// Helper used by tests and scripts to parse a SourceBundle from disk.
pub fn parse_source_bundle(path: &PathBuf) -> Result<SourceBundleV1, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    serde_json::from_str(&raw).map_err(|e| e.to_string())
}
