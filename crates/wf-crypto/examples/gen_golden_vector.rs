use serde_json::json;
use std::path::PathBuf;
use wf_crypto::{SigningKeypair, blake3_hex, manifest_digest, pae, sha256_hex, sign_jcs};
use wf_schema::{ModelManifestV1, PAYLOAD_TYPE_MANIFEST, jcs};

fn main() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates")
        .parent()
        .expect("root")
        .to_path_buf();

    let raw = std::fs::read_to_string(root.join("spec/vectors/manifest_valid_gguf.json"))
        .expect("read manifest_valid_gguf.json");
    let manifest: ModelManifestV1 = serde_json::from_str(&raw).expect("parse manifest");
    manifest.validate().expect("valid manifest");

    let seed = [0x42u8; 32];
    let keypair = SigningKeypair::from_seed(seed);
    let pubkey = keypair.public_key();

    let canonical_jcs = jcs::to_canonical_string(&manifest).expect("canonicalize");
    let canonical_bytes = canonical_jcs.as_bytes();
    let digest = manifest_digest(&manifest).expect("manifest digest");
    let canonical_sha256 = sha256_hex(canonical_bytes);
    let pae_bytes = pae(PAYLOAD_TYPE_MANIFEST, canonical_bytes);
    let pae_sha256 = sha256_hex(&pae_bytes);
    let pae_blake3 = blake3_hex(&pae_bytes);
    let envelope = sign_jcs(PAYLOAD_TYPE_MANIFEST, &manifest, &keypair).expect("sign");

    let golden = json!({
        "description": "Deterministic WeightForge wf-sig/v1 golden test vector (RFC 8785 JCS + BLAKE3 + DSSE v1 PAE + Ed25519)",
        "source_manifest": "spec/vectors/manifest_valid_gguf.json",
        "seed_hex": hex::encode(seed),
        "public_key_b64": pubkey.to_base64(),
        "key_id": pubkey.key_id(),
        "canonical_jcs": canonical_jcs,
        "manifest_digest_blake3": digest,
        "canonical_sha256": canonical_sha256,
        "pae_sha256": pae_sha256,
        "pae_blake3": pae_blake3,
        "envelope": envelope
    });

    std::fs::write(
        root.join("spec/vectors/dsse_ed25519_golden.json"),
        serde_json::to_string_pretty(&golden).expect("pretty json") + "\n",
    )
    .expect("write dsse_ed25519_golden.json");

    std::fs::write(
        root.join("spec/vectors/dsse_envelope_valid.json"),
        serde_json::to_string_pretty(&envelope).expect("pretty envelope") + "\n",
    )
    .expect("write dsse_envelope_valid.json");

    println!("Generated golden vectors with key_id={}", pubkey.key_id());
    println!("public_key_b64={}", pubkey.to_base64());
}
