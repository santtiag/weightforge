use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::Deserialize;
use serde_json::Value;
use std::path::PathBuf;
use wf_crypto::{
    CryptoError, PublicKeyRef, SigningKeypair, add_signature, blake3_hex, decode_payload,
    manifest_digest, pae, sha256_hex, sign_jcs, verify_envelope,
};
use wf_schema::{
    DsseEnvelopeV1, ModelManifestV1, PAYLOAD_TYPE_MANIFEST, PAYLOAD_TYPE_SOURCES, jcs,
};

#[derive(Debug, Deserialize)]
struct GoldenVector {
    seed_hex: String,
    public_key_b64: String,
    key_id: String,
    canonical_jcs: String,
    manifest_digest_blake3: String,
    canonical_sha256: String,
    pae_sha256: String,
    pae_blake3: String,
    envelope: DsseEnvelopeV1,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates")
        .parent()
        .expect("root")
        .to_path_buf()
}

fn load_golden() -> GoldenVector {
    let raw = std::fs::read_to_string(repo_root().join("spec/vectors/dsse_ed25519_golden.json"))
        .expect("read dsse_ed25519_golden.json");
    serde_json::from_str(&raw).expect("parse golden vector")
}

#[test]
fn golden_vector_matches_bit_for_bit_and_validates_schema() {
    let golden = load_golden();

    // 1. Envelope must satisfy dsse-envelope.v1.schema.json
    let schema_raw =
        std::fs::read_to_string(repo_root().join("spec/schemas/dsse-envelope.v1.schema.json"))
            .expect("read dsse schema");
    let schema: Value = serde_json::from_str(&schema_raw).expect("parse dsse schema");
    let validator = jsonschema::draft202012::new(&schema).expect("compile dsse schema");
    let env_value = serde_json::to_value(&golden.envelope).expect("envelope to value");
    assert!(
        validator.is_valid(&env_value),
        "golden DSSE envelope failed schema validation: {:?}",
        validator.iter_errors(&env_value).collect::<Vec<_>>()
    );

    // 2. Deterministic key derivation from seed
    let seed_bytes: [u8; 32] = hex::decode(&golden.seed_hex)
        .expect("hex seed")
        .try_into()
        .expect("32-byte seed");
    let keypair = SigningKeypair::from_seed(seed_bytes);
    let pubkey = keypair.public_key();
    assert_eq!(pubkey.to_base64(), golden.public_key_b64);
    assert_eq!(pubkey.key_id(), golden.key_id);

    // 3. Canonical JCS, digests, PAE, and Ed25519 signature match bit-for-bit
    let manifest_raw =
        std::fs::read_to_string(repo_root().join("spec/vectors/manifest_valid_gguf.json"))
            .expect("read manifest");
    let manifest: ModelManifestV1 = serde_json::from_str(&manifest_raw).expect("parse manifest");

    let canonical = jcs::to_canonical_string(&manifest).expect("jcs");
    assert_eq!(canonical, golden.canonical_jcs);
    assert_eq!(
        manifest_digest(&manifest).expect("digest"),
        golden.manifest_digest_blake3
    );
    assert_eq!(sha256_hex(canonical.as_bytes()), golden.canonical_sha256);

    let pae_bytes = pae(PAYLOAD_TYPE_MANIFEST, canonical.as_bytes());
    assert_eq!(sha256_hex(&pae_bytes), golden.pae_sha256);
    assert_eq!(blake3_hex(&pae_bytes), golden.pae_blake3);

    let re_signed = sign_jcs(PAYLOAD_TYPE_MANIFEST, &manifest, &keypair).expect("re-sign");
    assert_eq!(re_signed, golden.envelope);

    // 4. Verify signature via public key
    let verified = verify_envelope(&golden.envelope, PAYLOAD_TYPE_MANIFEST, &[pubkey])
        .expect("verify golden envelope");
    assert_eq!(verified, vec![golden.key_id]);
}

#[test]
fn single_byte_payload_tamper_fails_verification() {
    let golden = load_golden();
    let pubkey = PublicKeyRef::from_base64(&golden.public_key_b64).expect("pubkey");

    let mut tampered = golden.envelope.clone();
    let mut payload_bytes = decode_payload(&tampered).expect("decode payload");
    // Flip a single bit in the canonical JSON payload
    payload_bytes[0] ^= 0x01;
    tampered.payload = B64.encode(&payload_bytes);

    let err = verify_envelope(&tampered, PAYLOAD_TYPE_MANIFEST, &[pubkey])
        .expect_err("tampered payload must fail verification");
    assert!(matches!(err, CryptoError::VerificationFailed));
}

#[test]
fn payload_type_substitution_fails_pae_verification() {
    let golden = load_golden();
    let pubkey = PublicKeyRef::from_base64(&golden.public_key_b64).expect("pubkey");

    // Wrong expected payloadType
    let err = verify_envelope(
        &golden.envelope,
        PAYLOAD_TYPE_SOURCES,
        std::slice::from_ref(&pubkey),
    )
    .expect_err("mismatched expected payloadType must fail");
    assert!(matches!(err, CryptoError::PayloadTypeMismatch { .. }));

    // Attacker mutates envelope.payloadType to match expected_payload_type without re-signing
    let mut substituted = golden.envelope.clone();
    substituted.payload_type = PAYLOAD_TYPE_SOURCES.to_string();
    let err = verify_envelope(&substituted, PAYLOAD_TYPE_SOURCES, &[pubkey])
        .expect_err("PAE must reject mutated payloadType");
    assert!(matches!(err, CryptoError::VerificationFailed));
}

#[test]
fn multisignature_publisher_and_archivist_both_verify() {
    let golden = load_golden();
    let publisher_pub = PublicKeyRef::from_base64(&golden.public_key_b64).expect("publisher pub");
    let archivist_key = SigningKeypair::from_seed([0x99u8; 32]);
    let archivist_pub = archivist_key.public_key();

    let mut envelope = golden.envelope.clone();
    add_signature(&mut envelope, &archivist_key).expect("add archivist signature");
    assert_eq!(envelope.signatures.len(), 2);

    let verified = verify_envelope(
        &envelope,
        PAYLOAD_TYPE_MANIFEST,
        &[publisher_pub.clone(), archivist_pub.clone()],
    )
    .expect("both signatures must verify");

    assert_eq!(verified.len(), 2);
    assert!(verified.contains(&publisher_pub.key_id().to_string()));
    assert!(verified.contains(&archivist_pub.key_id().to_string()));
}
