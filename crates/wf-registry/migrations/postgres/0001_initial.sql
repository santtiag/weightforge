CREATE TABLE IF NOT EXISTS namespace_trust (
    namespace TEXT PRIMARY KEY NOT NULL,
    version BIGINT NOT NULL,
    envelope_json TEXT NOT NULL,
    doc_json TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS models (
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    latest_version TEXT NOT NULL,
    latest_digest TEXT NOT NULL,
    license_spdx TEXT NOT NULL,
    license_category TEXT NOT NULL,
    parameter_count BIGINT NOT NULL,
    formats_json TEXT NOT NULL,
    runtimes_json TEXT NOT NULL,
    has_unsafe_formats BOOLEAN NOT NULL,
    trust_tier TEXT NOT NULL,
    summary TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (namespace, name)
);

CREATE TABLE IF NOT EXISTS releases (
    manifest_digest TEXT PRIMARY KEY NOT NULL,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    total_size_bytes BIGINT NOT NULL,
    trust_tier TEXT NOT NULL,
    ipfs_cid TEXT,
    envelope_json TEXT NOT NULL,
    manifest_json TEXT NOT NULL,
    UNIQUE (namespace, name, version)
);

CREATE TABLE IF NOT EXISTS source_bundles (
    id BIGSERIAL PRIMARY KEY,
    manifest_digest TEXT NOT NULL,
    envelope_json TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_source_bundles_digest ON source_bundles (manifest_digest);

CREATE TABLE IF NOT EXISTS attestations (
    id BIGSERIAL PRIMARY KEY,
    subject_digest TEXT NOT NULL,
    attestation_type TEXT NOT NULL,
    issuer_key_id TEXT NOT NULL,
    envelope_json TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attestations_digest ON attestations (subject_digest);

CREATE TABLE IF NOT EXISTS transparency_log (
    log_index BIGSERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,
    entry_type TEXT NOT NULL,
    digest TEXT NOT NULL
);
