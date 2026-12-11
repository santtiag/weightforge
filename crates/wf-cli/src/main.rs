use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;
use wf_crypto::{PublicKeyRef, manifest_digest, verify_envelope};
use wf_schema::{DsseEnvelopeV1, ModelManifestV1, PAYLOAD_TYPE_MANIFEST};

#[derive(Debug, Parser)]
#[command(
    name = "weightforge",
    version,
    about = "WeightForge — The Open-Weight Resilience Layer"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Parse, validate invariants, and print canonical BLAKE3 digest & compliance summary for a manifest.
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
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::InspectManifest { path } => {
            let raw = std::fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let manifest: ModelManifestV1 =
                serde_json::from_str(&raw).map_err(|e| format!("invalid manifest JSON: {e}"))?;
            manifest
                .validate()
                .map_err(|e| format!("manifest validation failed: {e}"))?;
            let digest = manifest_digest(&manifest)
                .map_err(|e| format!("failed to compute canonical digest: {e}"))?;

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
    }
}
