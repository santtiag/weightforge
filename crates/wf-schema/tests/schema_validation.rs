use serde_json::Value;
use std::path::PathBuf;
use wf_schema::{AttestationV1, DenylistV1, ModelManifestV1, NamespaceTrustDocV1, SourceBundleV1};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn load_json(rel_path: &str) -> Value {
    let full = repo_root().join(rel_path);
    let raw = std::fs::read_to_string(&full)
        .unwrap_or_else(|e| panic!("failed reading {}: {e}", full.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("failed parsing {}: {e}", full.display()))
}

fn compile_schema(rel_path: &str) -> jsonschema::Validator {
    let schema = load_json(rel_path);
    jsonschema::draft202012::new(&schema)
        .unwrap_or_else(|e| panic!("schema {rel_path} failed Draft 2020-12 compilation: {e}"))
}

#[test]
fn all_five_json_schemas_compile_as_draft_2020_12() {
    for schema_path in [
        "spec/schemas/manifest.v1.schema.json",
        "spec/schemas/sources.v1.schema.json",
        "spec/schemas/attestation.v1.schema.json",
        "spec/schemas/namespace-trust.v1.schema.json",
        "spec/schemas/dsse-envelope.v1.schema.json",
        "spec/schemas/denylist.v1.schema.json",
    ] {
        let _validator = compile_schema(schema_path);
    }
}

#[test]
fn valid_manifests_pass_json_schema_and_rust_invariants() {
    let validator = compile_schema("spec/schemas/manifest.v1.schema.json");
    for vector in [
        "spec/vectors/manifest_valid_safetensors.json",
        "spec/vectors/manifest_valid_gguf.json",
    ] {
        let value = load_json(vector);
        assert!(
            validator.is_valid(&value),
            "vector {vector} failed JSON schema validation: {:?}",
            validator.iter_errors(&value).collect::<Vec<_>>()
        );
        let parsed: ModelManifestV1 = serde_json::from_value(value).expect("deserialize manifest");
        parsed
            .validate()
            .unwrap_or_else(|e| panic!("vector {vector} failed Rust validation: {e}"));
        assert!(!parsed.has_unsafe_formats());
    }
}

#[test]
fn path_traversal_manifest_is_rejected_by_schema_and_rust() {
    let validator = compile_schema("spec/schemas/manifest.v1.schema.json");
    let value = load_json("spec/vectors/manifest_invalid_path_traversal.json");
    assert!(
        !validator.is_valid(&value),
        "path traversal vector must be rejected by JSON Schema"
    );
    let parsed: ModelManifestV1 = serde_json::from_value(value).expect("deserialize");
    assert!(
        parsed.validate().is_err(),
        "path traversal vector must be rejected by Rust invariant validator"
    );
}

#[test]
fn totals_mismatch_manifest_is_rejected_by_rust_invariants() {
    let value = load_json("spec/vectors/manifest_invalid_totals_mismatch.json");
    let parsed: ModelManifestV1 = serde_json::from_value(value).expect("deserialize");
    let err = parsed
        .validate()
        .expect_err("totals mismatch must fail semantic validation");
    assert!(err.to_string().contains("totals.total_size_bytes"));
}

#[test]
fn valid_sources_attestation_and_trust_vectors_pass() {
    let sources_validator = compile_schema("spec/schemas/sources.v1.schema.json");
    let sources_val = load_json("spec/vectors/sources_valid_multisource.json");
    assert!(
        sources_validator.is_valid(&sources_val),
        "sources vector errors: {:?}",
        sources_validator
            .iter_errors(&sources_val)
            .collect::<Vec<_>>()
    );
    let sources: SourceBundleV1 = serde_json::from_value(sources_val).expect("deserialize sources");
    sources.validate().expect("validate sources");
    assert_eq!(sources.sources.len(), 7);

    let att_validator = compile_schema("spec/schemas/attestation.v1.schema.json");
    let att_val = load_json("spec/vectors/attestation_valid_archivist.json");
    assert!(
        att_validator.is_valid(&att_val),
        "attestation vector errors: {:?}",
        att_validator.iter_errors(&att_val).collect::<Vec<_>>()
    );
    let att: AttestationV1 = serde_json::from_value(att_val).expect("deserialize attestation");
    att.validate().expect("validate attestation");

    let trust_validator = compile_schema("spec/schemas/namespace-trust.v1.schema.json");
    let trust_val = load_json("spec/vectors/namespace_trust_valid.json");
    assert!(
        trust_validator.is_valid(&trust_val),
        "trust vector errors: {:?}",
        trust_validator.iter_errors(&trust_val).collect::<Vec<_>>()
    );
    let trust: NamespaceTrustDocV1 = serde_json::from_value(trust_val).expect("deserialize trust");
    trust.validate().expect("validate trust");

    let deny_validator = compile_schema("spec/schemas/denylist.v1.schema.json");
    let deny_val = load_json("spec/vectors/denylist_valid.json");
    assert!(
        deny_validator.is_valid(&deny_val),
        "denylist vector errors: {:?}",
        deny_validator.iter_errors(&deny_val).collect::<Vec<_>>()
    );
    let denylist: DenylistV1 = serde_json::from_value(deny_val).expect("deserialize denylist");
    denylist.validate().expect("validate denylist");
}
