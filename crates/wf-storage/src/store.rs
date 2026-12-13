use crate::{ContentStore, StorageError};
use chrono::Utc;
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use wf_crypto::{DualDigest, hash_file_dual, manifest_digest, verify_file_dual};
use wf_schema::{DsseEnvelopeV1, ModelManifestV1, jcs};

const MIGRATION_0001: &str = include_str!("../migrations/0001_local_store.sql");
const MIGRATION_0002: &str = include_str!("../migrations/0002_seeding.sql");

#[derive(Debug, Clone, PartialEq)]
pub struct SeedingJobRecord {
    pub manifest_digest: String,
    pub namespace: String,
    pub name: String,
    pub version: String,
    pub enabled: bool,
    pub seed_ratio: f64,
    pub bytes_uploaded: u64,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledModelRecord {
    pub manifest_digest: String,
    pub namespace: String,
    pub name: String,
    pub version: String,
    pub manifest_json: String,
    pub envelope_json: Option<String>,
    pub trust_tier: String,
    pub materialized_dir: PathBuf,
    pub installed_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadProgressRecord {
    pub staging_key: String,
    pub manifest_digest: String,
    pub artifact_path: String,
    pub expected_blake3: String,
    pub expected_sha256: String,
    pub expected_size: u64,
    pub bytes_downloaded: u64,
    pub etag: Option<String>,
    pub source_id: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoveSummary {
    pub manifest_digest: String,
    pub removed_dir: PathBuf,
    pub gc_blobs_removed: usize,
}

/// Local verified Content-Addressable Storage (CAS) + SQLite inventory and resume state.
#[derive(Debug, Clone)]
pub struct LocalStore {
    root: PathBuf,
    pool: SqlitePool,
}

impl LocalStore {
    /// Returns the default XDG data directory (`WEIGHTFORGE_HOME` or `~/.local/share/weightforge`).
    pub fn default_home() -> PathBuf {
        if let Ok(env_home) = std::env::var("WEIGHTFORGE_HOME") {
            if !env_home.trim().is_empty() {
                return PathBuf::from(env_home);
            }
        }
        dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("weightforge")
    }

    /// Opens or initializes the local store at `root`.
    pub async fn open(root: PathBuf) -> Result<Self, StorageError> {
        std::fs::create_dir_all(root.join("cas").join("blake3"))?;
        std::fs::create_dir_all(root.join("staging"))?;
        std::fs::create_dir_all(root.join("models"))?;

        let db_path = root.join("state.sqlite");
        let opts = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal);

        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(opts)
            .await?;

        sqlx::raw_sql(MIGRATION_0001).execute(&pool).await?;
        sqlx::raw_sql(MIGRATION_0002).execute(&pool).await?;

        Ok(Self { root, pool })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn validate_blake3_hex(blake3_hex: &str) -> Result<(), StorageError> {
        if blake3_hex.len() != 64
            || !blake3_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(StorageError::InvalidDigest(blake3_hex.to_string()));
        }
        Ok(())
    }

    /// Returns the deterministic staging `.part` path for an in-progress artifact download.
    pub fn staging_path(
        &self,
        manifest_digest: &str,
        artifact_blake3: &str,
    ) -> Result<PathBuf, StorageError> {
        Self::validate_blake3_hex(artifact_blake3)?;
        let clean_manifest = manifest_digest
            .strip_prefix("blake3:")
            .unwrap_or(manifest_digest);
        let dir = self.root.join("staging").join(clean_manifest);
        std::fs::create_dir_all(&dir)?;
        Ok(dir.join(format!("{artifact_blake3}.part")))
    }

    /// Computes a stable staging key for SQLite resume tracking.
    pub fn staging_key(manifest_digest: &str, artifact_blake3: &str) -> String {
        format!("{manifest_digest}:{artifact_blake3}")
    }

    pub async fn get_download_progress(
        &self,
        manifest_digest: &str,
        artifact_blake3: &str,
    ) -> Result<Option<DownloadProgressRecord>, StorageError> {
        let key = Self::staging_key(manifest_digest, artifact_blake3);
        let row = sqlx::query_as::<
            _,
            (
                String,
                String,
                String,
                String,
                String,
                i64,
                i64,
                Option<String>,
                Option<String>,
                String,
            ),
        >(
            "SELECT staging_key, manifest_digest, artifact_path, expected_blake3, expected_sha256,
                    expected_size, bytes_downloaded, etag, source_id, updated_at
             FROM download_progress WHERE staging_key = ?",
        )
        .bind(&key)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|r| DownloadProgressRecord {
            staging_key: r.0,
            manifest_digest: r.1,
            artifact_path: r.2,
            expected_blake3: r.3,
            expected_sha256: r.4,
            expected_size: r.5 as u64,
            bytes_downloaded: r.6 as u64,
            etag: r.7,
            source_id: r.8,
            updated_at: r.9,
        }))
    }

    pub async fn upsert_download_progress(
        &self,
        record: &DownloadProgressRecord,
    ) -> Result<(), StorageError> {
        sqlx::query(
            "INSERT INTO download_progress (
                staging_key, manifest_digest, artifact_path, expected_blake3, expected_sha256,
                expected_size, bytes_downloaded, etag, source_id, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(staging_key) DO UPDATE SET
                bytes_downloaded = excluded.bytes_downloaded,
                etag = excluded.etag,
                source_id = excluded.source_id,
                updated_at = excluded.updated_at",
        )
        .bind(&record.staging_key)
        .bind(&record.manifest_digest)
        .bind(&record.artifact_path)
        .bind(&record.expected_blake3)
        .bind(&record.expected_sha256)
        .bind(record.expected_size as i64)
        .bind(record.bytes_downloaded as i64)
        .bind(&record.etag)
        .bind(&record.source_id)
        .bind(&record.updated_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn clear_download_progress(
        &self,
        manifest_digest: &str,
        artifact_blake3: &str,
    ) -> Result<(), StorageError> {
        let key = Self::staging_key(manifest_digest, artifact_blake3);
        sqlx::query("DELETE FROM download_progress WHERE staging_key = ?")
            .bind(&key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Verifies a staged file against expected size, BLAKE3, and SHA-256, then atomically promotes it to CAS.
    ///
    /// On ANY mismatch, deletes the staged file and returns `StorageError::IntegrityMismatch`.
    /// Corrupted bytes NEVER enter `cas/blake3/`.
    pub async fn commit_staged_blob(
        &self,
        staged_path: &Path,
        expected_blake3: &str,
        expected_sha256: &str,
        expected_size: u64,
    ) -> Result<PathBuf, StorageError> {
        Self::validate_blake3_hex(expected_blake3)?;

        let meta = std::fs::metadata(staged_path)?;
        if meta.len() != expected_size {
            let _ = std::fs::remove_file(staged_path);
            return Err(StorageError::IntegrityMismatch {
                digest: expected_blake3.to_string(),
                reason: format!(
                    "size mismatch: expected {expected_size}, got {}",
                    meta.len()
                ),
            });
        }

        if let Err(err) = verify_file_dual(staged_path, expected_blake3, expected_sha256) {
            let _ = std::fs::remove_file(staged_path);
            return Err(StorageError::IntegrityMismatch {
                digest: expected_blake3.to_string(),
                reason: err.to_string(),
            });
        }

        let target = self.blob_path(expected_blake3)?;
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }

        if target.exists() {
            // Blob already verified in CAS; remove redundant staged copy
            let _ = std::fs::remove_file(staged_path);
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(staged_path, std::fs::Permissions::from_mode(0o444))?;
            }
            std::fs::rename(staged_path, &target)?;
        }

        let now = Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT OR IGNORE INTO blobs (blake3, sha256, size_bytes, created_at)
             VALUES (?, ?, ?, ?)",
        )
        .bind(expected_blake3)
        .bind(expected_sha256)
        .bind(expected_size as i64)
        .bind(&now)
        .execute(&self.pool)
        .await?;

        Ok(target)
    }

    /// Ingests an existing local file into the CAS (computing dual BLAKE3 + SHA-256).
    pub async fn ingest_local_file(
        &self,
        src_path: &Path,
    ) -> Result<(DualDigest, u64, PathBuf), StorageError> {
        let (digest, size) = hash_file_dual(src_path)?;
        let target = self.blob_path(&digest.blake3)?;
        if !target.exists() {
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let tmp = target.with_extension("tmp");
            std::fs::copy(src_path, &tmp)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o444))?;
            }
            std::fs::rename(&tmp, &target)?;
        }
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT OR IGNORE INTO blobs (blake3, sha256, size_bytes, created_at)
             VALUES (?, ?, ?, ?)",
        )
        .bind(&digest.blake3)
        .bind(&digest.sha256)
        .bind(size as i64)
        .bind(&now)
        .execute(&self.pool)
        .await?;
        Ok((digest, size, target))
    }

    /// Materializes a verified model (or selected artifact subset) into `<root>/models/<ns>/<name>/<version>/`.
    pub async fn materialize_model_subset(
        &self,
        manifest: &ModelManifestV1,
        selected_paths: Option<&HashSet<String>>,
        envelope: Option<&DsseEnvelopeV1>,
        trust_tier: &str,
    ) -> Result<PathBuf, StorageError> {
        // Defense in depth: always re-validate paths and totals before touching the filesystem
        manifest.validate()?;
        let digest = manifest_digest(manifest)?;

        let model_dir = self
            .root
            .join("models")
            .join(&manifest.id.namespace)
            .join(&manifest.id.name)
            .join(&manifest.id.version);
        std::fs::create_dir_all(&model_dir)?;

        for artifact in &manifest.artifacts {
            if let Some(filter) = selected_paths {
                if !filter.contains(&artifact.path) {
                    continue;
                }
            }
            let blob = self.blob_path(&artifact.digests.blake3)?;
            if !blob.exists() {
                return Err(StorageError::NotFound(artifact.digests.blake3.clone()));
            }
            let dest = model_dir.join(&artifact.path);
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent)?;
            }
            if dest.exists() {
                std::fs::remove_file(&dest)?;
            }
            if std::fs::hard_link(&blob, &dest).is_err() {
                std::fs::copy(&blob, &dest)?;
            }
        }

        let canonical_manifest = jcs::to_canonical_string(manifest)?;
        std::fs::write(
            model_dir.join(".weightforge.manifest.json"),
            &canonical_manifest,
        )?;

        let envelope_json = if let Some(env) = envelope {
            let s = serde_json::to_string_pretty(env)? + "\n";
            std::fs::write(model_dir.join(".weightforge.envelope.json"), &s)?;
            Some(s)
        } else {
            None
        };

        let now = Utc::now().to_rfc3339();
        let dir_str = model_dir.to_string_lossy().to_string();

        sqlx::query(
            "INSERT INTO installed_models (
                manifest_digest, namespace, name, version, manifest_json,
                envelope_json, trust_tier, materialized_dir, installed_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(namespace, name, version) DO UPDATE SET
                manifest_digest = excluded.manifest_digest,
                manifest_json = excluded.manifest_json,
                envelope_json = excluded.envelope_json,
                trust_tier = excluded.trust_tier,
                materialized_dir = excluded.materialized_dir,
                installed_at = excluded.installed_at",
        )
        .bind(&digest)
        .bind(&manifest.id.namespace)
        .bind(&manifest.id.name)
        .bind(&manifest.id.version)
        .bind(&canonical_manifest)
        .bind(&envelope_json)
        .bind(trust_tier)
        .bind(&dir_str)
        .bind(&now)
        .execute(&self.pool)
        .await?;

        Ok(model_dir)
    }

    /// Materializes a verified model into `<root>/models/<ns>/<name>/<version>/` using hardlinks to CAS blobs.
    pub async fn materialize_model(
        &self,
        manifest: &ModelManifestV1,
        envelope: Option<&DsseEnvelopeV1>,
        trust_tier: &str,
    ) -> Result<PathBuf, StorageError> {
        self.materialize_model_subset(manifest, None, envelope, trust_tier)
            .await
    }

    /// Registers an installed model for background auto-seeding by `weightforge daemon`.
    pub async fn enable_seeding(
        &self,
        manifest_digest: &str,
        namespace: &str,
        name: &str,
        version: &str,
        seed_ratio: f64,
    ) -> Result<(), StorageError> {
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO seeding_jobs (
                manifest_digest, namespace, name, version, enabled, seed_ratio, bytes_uploaded, updated_at
             ) VALUES (?, ?, ?, ?, 1, ?, 0, ?)
             ON CONFLICT(manifest_digest) DO UPDATE SET
                enabled = 1,
                seed_ratio = excluded.seed_ratio,
                updated_at = excluded.updated_at",
        )
        .bind(manifest_digest)
        .bind(namespace)
        .bind(name)
        .bind(version)
        .bind(seed_ratio)
        .bind(&now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_seeding_jobs(&self) -> Result<Vec<SeedingJobRecord>, StorageError> {
        let rows = sqlx::query_as::<_, (String, String, String, String, i64, f64, i64, String)>(
            "SELECT manifest_digest, namespace, name, version, enabled, seed_ratio, bytes_uploaded, updated_at
             FROM seeding_jobs
             WHERE enabled = 1
             ORDER BY updated_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| SeedingJobRecord {
                manifest_digest: r.0,
                namespace: r.1,
                name: r.2,
                version: r.3,
                enabled: r.4 != 0,
                seed_ratio: r.5,
                bytes_uploaded: r.6 as u64,
                updated_at: r.7,
            })
            .collect())
    }

    pub async fn list_models(&self) -> Result<Vec<InstalledModelRecord>, StorageError> {
        let rows = sqlx::query_as::<
            _,
            (
                String,
                String,
                String,
                String,
                String,
                Option<String>,
                String,
                String,
                String,
            ),
        >(
            "SELECT manifest_digest, namespace, name, version, manifest_json,
                    envelope_json, trust_tier, materialized_dir, installed_at
             FROM installed_models
             ORDER BY namespace, name, version",
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| InstalledModelRecord {
                manifest_digest: r.0,
                namespace: r.1,
                name: r.2,
                version: r.3,
                manifest_json: r.4,
                envelope_json: r.5,
                trust_tier: r.6,
                materialized_dir: PathBuf::from(r.7),
                installed_at: r.8,
            })
            .collect())
    }

    /// Finds an installed model by `blake3:<hex>` digest or `<namespace>/<name>:<version>`.
    pub async fn find_model(&self, reference: &str) -> Result<InstalledModelRecord, StorageError> {
        if reference.starts_with("blake3:") {
            let row = sqlx::query_as::<
                _,
                (
                    String,
                    String,
                    String,
                    String,
                    String,
                    Option<String>,
                    String,
                    String,
                    String,
                ),
            >(
                "SELECT manifest_digest, namespace, name, version, manifest_json,
                        envelope_json, trust_tier, materialized_dir, installed_at
                 FROM installed_models WHERE manifest_digest = ?",
            )
            .bind(reference)
            .fetch_optional(&self.pool)
            .await?;
            return row
                .map(|r| InstalledModelRecord {
                    manifest_digest: r.0,
                    namespace: r.1,
                    name: r.2,
                    version: r.3,
                    manifest_json: r.4,
                    envelope_json: r.5,
                    trust_tier: r.6,
                    materialized_dir: PathBuf::from(r.7),
                    installed_at: r.8,
                })
                .ok_or_else(|| StorageError::ModelNotFound(reference.to_string()));
        }

        let row = if let Some((repo, version)) = reference.split_once(':') {
            let (namespace, name) = repo
                .split_once('/')
                .ok_or_else(|| StorageError::ModelNotFound(reference.to_string()))?;
            sqlx::query_as::<
                _,
                (
                    String,
                    String,
                    String,
                    String,
                    String,
                    Option<String>,
                    String,
                    String,
                    String,
                ),
            >(
                "SELECT manifest_digest, namespace, name, version, manifest_json,
                        envelope_json, trust_tier, materialized_dir, installed_at
                 FROM installed_models
                 WHERE namespace = ? AND name = ? AND version = ?",
            )
            .bind(namespace)
            .bind(name)
            .bind(version)
            .fetch_optional(&self.pool)
            .await?
        } else {
            let (namespace, name) = reference
                .split_once('/')
                .ok_or_else(|| StorageError::ModelNotFound(reference.to_string()))?;
            sqlx::query_as::<
                _,
                (
                    String,
                    String,
                    String,
                    String,
                    String,
                    Option<String>,
                    String,
                    String,
                    String,
                ),
            >(
                "SELECT manifest_digest, namespace, name, version, manifest_json,
                        envelope_json, trust_tier, materialized_dir, installed_at
                 FROM installed_models
                 WHERE namespace = ? AND name = ?
                 ORDER BY installed_at DESC
                 LIMIT 1",
            )
            .bind(namespace)
            .bind(name)
            .fetch_optional(&self.pool)
            .await?
        };

        row.map(|r| InstalledModelRecord {
            manifest_digest: r.0,
            namespace: r.1,
            name: r.2,
            version: r.3,
            manifest_json: r.4,
            envelope_json: r.5,
            trust_tier: r.6,
            materialized_dir: PathBuf::from(r.7),
            installed_at: r.8,
        })
        .ok_or_else(|| StorageError::ModelNotFound(reference.to_string()))
    }

    /// Re-verifies every materialized artifact on disk against BLAKE3 and SHA-256 in the stored manifest.
    pub async fn verify_installed_model(
        &self,
        reference: &str,
    ) -> Result<(InstalledModelRecord, usize), StorageError> {
        let record = self.find_model(reference).await?;
        let manifest: ModelManifestV1 = serde_json::from_str(&record.manifest_json)?;
        manifest.validate()?;

        for artifact in &manifest.artifacts {
            let file_path = record.materialized_dir.join(&artifact.path);
            if !file_path.exists() {
                return Err(StorageError::IntegrityMismatch {
                    digest: artifact.digests.blake3.clone(),
                    reason: format!("missing materialized file {}", file_path.display()),
                });
            }
            let size = verify_file_dual(
                &file_path,
                &artifact.digests.blake3,
                &artifact.digests.sha256,
            )
            .map_err(|e| StorageError::IntegrityMismatch {
                digest: artifact.digests.blake3.clone(),
                reason: e.to_string(),
            })?;
            if size != artifact.size_bytes {
                return Err(StorageError::IntegrityMismatch {
                    digest: artifact.digests.blake3.clone(),
                    reason: format!(
                        "size mismatch on {}: expected {}, got {size}",
                        artifact.path, artifact.size_bytes
                    ),
                });
            }
        }

        Ok((record, manifest.artifacts.len()))
    }

    /// Removes an installed model and optionally garbage-collects unreferenced CAS blobs.
    pub async fn remove_model(
        &self,
        reference: &str,
        gc_orphans: bool,
    ) -> Result<RemoveSummary, StorageError> {
        let record = self.find_model(reference).await?;

        sqlx::query("DELETE FROM installed_models WHERE manifest_digest = ?")
            .bind(&record.manifest_digest)
            .execute(&self.pool)
            .await?;

        if record.materialized_dir.exists() {
            std::fs::remove_dir_all(&record.materialized_dir)?;
        }

        let mut gc_blobs_removed = 0usize;
        if gc_orphans {
            let remaining = self.list_models().await?;
            let mut referenced = HashSet::new();
            for model in remaining {
                if let Ok(m) = serde_json::from_str::<ModelManifestV1>(&model.manifest_json) {
                    for a in m.artifacts {
                        referenced.insert(a.digests.blake3);
                    }
                }
            }

            let all_blobs: Vec<(String,)> = sqlx::query_as("SELECT blake3 FROM blobs")
                .fetch_all(&self.pool)
                .await?;
            for (b3,) in all_blobs {
                if !referenced.contains(&b3) {
                    if let Ok(path) = self.blob_path(&b3) {
                        if path.exists() {
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::PermissionsExt as _;
                                let _ = std::fs::set_permissions(
                                    &path,
                                    std::fs::Permissions::from_mode(0o644),
                                );
                            }
                            let _ = std::fs::remove_file(&path);
                        }
                    }
                    sqlx::query("DELETE FROM blobs WHERE blake3 = ?")
                        .bind(&b3)
                        .execute(&self.pool)
                        .await?;
                    gc_blobs_removed += 1;
                }
            }
        }

        Ok(RemoveSummary {
            manifest_digest: record.manifest_digest,
            removed_dir: record.materialized_dir,
            gc_blobs_removed,
        })
    }
}

impl ContentStore for LocalStore {
    fn has_blob(&self, blake3_hex: &str) -> Result<bool, StorageError> {
        Ok(self.blob_path(blake3_hex)?.exists())
    }

    fn blob_path(&self, blake3_hex: &str) -> Result<PathBuf, StorageError> {
        Self::validate_blake3_hex(blake3_hex)?;
        let prefix = &blake3_hex[..2];
        Ok(self
            .root
            .join("cas")
            .join("blake3")
            .join(prefix)
            .join(blake3_hex))
    }
}
