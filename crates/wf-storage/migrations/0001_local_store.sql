CREATE TABLE IF NOT EXISTS blobs (
    blake3 TEXT PRIMARY KEY NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS installed_models (
    manifest_digest TEXT PRIMARY KEY NOT NULL,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    manifest_json TEXT NOT NULL,
    envelope_json TEXT,
    trust_tier TEXT NOT NULL,
    materialized_dir TEXT NOT NULL,
    installed_at TEXT NOT NULL,
    UNIQUE(namespace, name, version)
);

CREATE TABLE IF NOT EXISTS download_progress (
    staging_key TEXT PRIMARY KEY NOT NULL,
    manifest_digest TEXT NOT NULL,
    artifact_path TEXT NOT NULL,
    expected_blake3 TEXT NOT NULL,
    expected_sha256 TEXT NOT NULL,
    expected_size INTEGER NOT NULL,
    bytes_downloaded INTEGER NOT NULL,
    etag TEXT,
    source_id TEXT,
    updated_at TEXT NOT NULL
);
