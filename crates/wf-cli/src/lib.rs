pub mod client;
pub mod init;
pub mod pull;

use chrono::{Duration, Utc};
use clap::{Parser, Subcommand};
use client::RegistryClient;
use init::{InitOptions, build_manifest_from_dir};
use pull::{PullOptions, execute_pull};
use std::path::PathBuf;
use std::process::ExitCode;
use wf_core::PullPolicy;
use wf_crypto::{
    PublicKeyRef, SigningKeypair, add_signature, decode_payload, manifest_digest, sign_jcs,
    verify_envelope,
};
use wf_schema::{
    DsseEnvelopeV1, KeyAlgorithm, ModelManifestV1, NAMESPACE_TRUST_SCHEMA_VERSION,
    NamespaceTrustDocV1, PAYLOAD_TYPE_ATTESTATION, PAYLOAD_TYPE_MANIFEST,
    PAYLOAD_TYPE_NAMESPACE_TRUST, PAYLOAD_TYPE_SOURCES, SourceBundleV1, TrustKeyEntry, jcs,
};
use wf_storage::LocalStore;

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

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Generate a new Ed25519 signing keypair (0600) and optional self-signed NamespaceTrustDoc.
    Keygen {
        /// Output path for the generated keyfile JSON.
        #[arg(long, default_value = "weightforge.key.json")]
        out: PathBuf,
        /// Optional namespace to emit an initial self-signed NamespaceTrustDoc envelope.
        #[arg(long)]
        namespace: Option<String>,
        /// Output path for the optional NamespaceTrustDoc DSSE envelope.
        #[arg(long)]
        trust_out: Option<PathBuf>,
    },

    /// Scan a model directory, compute dual BLAKE3 + SHA-256 digests, and emit a ModelManifest v1 JSON.
    Init {
        /// Directory containing model weights, tokenizer, license, and model card.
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
        /// Output path for the generated manifest JSON.
        #[arg(long, default_value = "manifest.json")]
        out: PathBuf,
        /// Also generate a BEP-3 .torrent file and SourceBundle v1 JSON.
        #[arg(long)]
        torrent: bool,
        #[arg(long = "tracker")]
        trackers: Vec<String>,
        #[arg(long = "webseed")]
        webseeds: Vec<String>,
    },

    /// Sign a WeightForge JSON document (canonicalized via RFC 8785 JCS) into a DSSE v1 envelope.
    Sign {
        /// Path to the JSON document (or existing DSSE envelope when --cosign is set).
        input: PathBuf,
        /// Path to the Ed25519 KeyFileV1 JSON.
        #[arg(long)]
        key: PathBuf,
        /// Output path for the DSSE envelope JSON.
        #[arg(long, default_value = "envelope.json")]
        out: PathBuf,
        /// Explicit DSSE payloadType (auto-detected from schema_version if omitted).
        #[arg(long)]
        payload_type: Option<String>,
        /// Append an additional signature to an existing DSSE envelope.
        #[arg(long)]
        cosign: bool,
    },

    /// Publish a signed manifest envelope (and optional trust doc & source bundle) to the Registry.
    Publish {
        /// Path to the DSSE-signed ModelManifest envelope JSON.
        envelope: PathBuf,
        /// Optional DSSE-signed SourceBundle envelope JSON to register alongside the release.
        #[arg(long)]
        sources: Option<PathBuf>,
        /// Optional DSSE-signed NamespaceTrustDoc envelope JSON to publish first.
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
    Inspect {
        /// Local manifest path, `<namespace>/<name>[:<version>]`, or `blake3:<hex>`.
        target: String,
    },

    /// Parse, validate invariants, and print canonical BLAKE3 digest & compliance summary for a local manifest.
    InspectManifest {
        /// Path to a ModelManifest v1 JSON file.
        path: PathBuf,
    },

    /// Verify a DSSE v1 envelope against a trusted Ed25519 public key.
    VerifyEnvelope {
        /// Path to a DSSE v1 envelope JSON file.
        path: PathBuf,
        /// Trusted Ed25519 public key encoded in standard Base64 (32 bytes).
        #[arg(long)]
        pubkey_b64: String,
        /// Expected DSSE payloadType (defaults to ModelManifest v1).
        #[arg(long, default_value = PAYLOAD_TYPE_MANIFEST)]
        payload_type: String,
    },

    /// Pull, cryptographically verify, and materialize a model into the local CAS.
    Pull {
        /// Model reference (`<namespace>/<name>:<version>` or `blake3:<hex>`).
        reference: String,
        /// Allow pulling models without a verified publisher signature.
        #[arg(long)]
        allow_unverified: bool,
        /// Allow pulling models containing unsafe_pickle weight formats.
        #[arg(long)]
        allow_unsafe_pickle: bool,
        /// Preferred transport kind (`huggingface`, `bittorrent`, `http_mirror`).
        #[arg(long)]
        source: Option<String>,
        /// Optional Hugging Face Bearer token for gated repositories.
        #[arg(long, env = "HF_TOKEN")]
        hf_token: Option<String>,
    },

    /// Re-verify every materialized file of an installed model against BLAKE3 + SHA-256 digests.
    Verify {
        /// Installed model reference (`<namespace>/<name>:<version>` or `blake3:<hex>`).
        reference: String,
    },

    /// List locally installed verified models.
    List,

    /// Remove an installed model and optionally garbage-collect orphaned CAS blobs.
    Rm {
        /// Installed model reference (`<namespace>/<name>:<version>` or `blake3:<hex>`).
        reference: String,
        /// Garbage-collect CAS blobs no longer referenced by any installed model.
        #[arg(long)]
        gc: bool,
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
                },
            )
            .await?;

            println!("Status:         VERIFIED & INSTALLED");
            println!("ManifestDigest: {}", res.manifest_digest);
            println!("TrustTier:      {}", res.trust_tier);
            println!("Path:           {}", res.materialized_dir.display());
            println!(
                "Artifacts:      {} downloaded, {} reused from CAS",
                res.downloaded_artifacts, res.cached_artifacts
            );
            Ok(())
        }

        Commands::Verify { reference } => {
            let store = LocalStore::open(home).await.map_err(|e| e.to_string())?;
            let (rec, verified_count) = store
                .verify_installed_model(&reference)
                .await
                .map_err(|e| e.to_string())?;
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
    }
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
