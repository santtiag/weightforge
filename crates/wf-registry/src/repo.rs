use crate::error::RegistryError;
use crate::models::{
    MirrorInfo, ModelDetail, ModelSummary, RegisterMirrorRequest, ReleaseListItem,
    ReleaseResolution, SearchQuery, TransparencyLogEntry, UpdateMirrorPoaRequest,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{PgPool, SqlitePool};
use wf_schema::{DenylistV1, DsseEnvelopeV1, ModelManifestV1, NamespaceTrustDocV1};

const SQLITE_MIGRATION: &str = include_str!("../migrations/sqlite/0001_initial.sql");
const SQLITE_MIGRATION_0002: &str = include_str!("../migrations/sqlite/0002_mirrors.sql");
const SQLITE_MIGRATION_0003: &str = include_str!("../migrations/sqlite/0003_denylist.sql");
const POSTGRES_MIGRATION: &str = include_str!("../migrations/postgres/0001_initial.sql");
const POSTGRES_MIGRATION_0002: &str = include_str!("../migrations/postgres/0002_mirrors.sql");
const POSTGRES_MIGRATION_0003: &str = include_str!("../migrations/postgres/0003_denylist.sql");

#[derive(Debug, Clone)]
pub struct StoredDenylist {
    pub version: u64,
    pub envelope: DsseEnvelopeV1,
    pub doc: DenylistV1,
}

#[derive(Debug, Clone)]
pub struct StoredTrustDoc {
    pub version: u64,
    pub envelope: DsseEnvelopeV1,
    pub doc: NamespaceTrustDocV1,
}

#[derive(Debug, Clone)]
pub struct NewReleaseRecord {
    pub manifest_digest: String,
    pub manifest: ModelManifestV1,
    pub manifest_json: String,
    pub envelope_json: String,
    pub trust_tier: String,
    pub ipfs_cid: Option<String>,
}

#[async_trait]
pub trait RegistryRepository: Send + Sync {
    async fn get_namespace_trust(
        &self,
        namespace: &str,
    ) -> Result<Option<StoredTrustDoc>, RegistryError>;

    async fn put_namespace_trust(
        &self,
        namespace: &str,
        version: u64,
        envelope_json: &str,
        doc_json: &str,
    ) -> Result<i64, RegistryError>;

    async fn publish_release(&self, rec: NewReleaseRecord) -> Result<i64, RegistryError>;

    async fn search_models(&self, q: &SearchQuery) -> Result<Vec<ModelSummary>, RegistryError>;

    async fn get_model_detail(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<Option<ModelDetail>, RegistryError>;

    async fn get_release(
        &self,
        namespace: &str,
        name: &str,
        version: &str,
    ) -> Result<Option<ReleaseResolution>, RegistryError>;

    async fn get_manifest_envelope(
        &self,
        digest: &str,
    ) -> Result<Option<DsseEnvelopeV1>, RegistryError>;

    async fn insert_source_bundle(
        &self,
        manifest_digest: &str,
        envelope_json: &str,
    ) -> Result<(), RegistryError>;

    async fn list_source_bundles(
        &self,
        manifest_digest: &str,
    ) -> Result<Vec<DsseEnvelopeV1>, RegistryError>;

    async fn insert_attestation(
        &self,
        subject_digest: &str,
        attestation_type: &str,
        issuer_key_id: &str,
        envelope_json: &str,
    ) -> Result<usize, RegistryError>;

    async fn upgrade_release_trust_tier(
        &self,
        manifest_digest: &str,
        new_tier: &str,
    ) -> Result<(), RegistryError>;

    async fn list_attestations(
        &self,
        subject_digest: &str,
    ) -> Result<Vec<DsseEnvelopeV1>, RegistryError>;

    async fn list_log_entries(
        &self,
        since: i64,
        limit: i64,
    ) -> Result<Vec<TransparencyLogEntry>, RegistryError>;

    async fn upsert_mirror(&self, req: &RegisterMirrorRequest) -> Result<(), RegistryError>;

    async fn update_mirror_poa(
        &self,
        mirror_id: &str,
        req: &UpdateMirrorPoaRequest,
    ) -> Result<(), RegistryError>;

    async fn list_mirrors(&self, include_private: bool) -> Result<Vec<MirrorInfo>, RegistryError>;

    async fn get_denylist(&self) -> Result<Option<StoredDenylist>, RegistryError>;

    async fn put_denylist(
        &self,
        version: u64,
        authority: &str,
        envelope_json: &str,
        doc_json: &str,
    ) -> Result<(), RegistryError>;
}

// ========================== SQLITE REPOSITORY ==========================

#[derive(Debug, Clone)]
pub struct SqliteRepository {
    pool: SqlitePool,
}

impl SqliteRepository {
    pub async fn connect(url: &str) -> Result<Self, RegistryError> {
        let pool = SqlitePool::connect(url).await?;
        sqlx::raw_sql(SQLITE_MIGRATION).execute(&pool).await?;
        sqlx::raw_sql(SQLITE_MIGRATION_0002).execute(&pool).await?;
        sqlx::raw_sql(SQLITE_MIGRATION_0003).execute(&pool).await?;
        Ok(Self { pool })
    }

    pub async fn in_memory() -> Result<Self, RegistryError> {
        Self::connect("sqlite::memory:").await
    }
}

#[async_trait]
impl RegistryRepository for SqliteRepository {
    async fn get_namespace_trust(
        &self,
        namespace: &str,
    ) -> Result<Option<StoredTrustDoc>, RegistryError> {
        let row = sqlx::query_as::<_, (i64, String, String)>(
            "SELECT version, envelope_json, doc_json FROM namespace_trust WHERE namespace = ?",
        )
        .bind(namespace)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some((version, env_json, doc_json)) => {
                let envelope: DsseEnvelopeV1 = serde_json::from_str(&env_json)
                    .map_err(|e| RegistryError::Internal(e.to_string()))?;
                let doc: NamespaceTrustDocV1 = serde_json::from_str(&doc_json)
                    .map_err(|e| RegistryError::Internal(e.to_string()))?;
                Ok(Some(StoredTrustDoc {
                    version: version as u64,
                    envelope,
                    doc,
                }))
            }
            None => Ok(None),
        }
    }

    async fn put_namespace_trust(
        &self,
        namespace: &str,
        version: u64,
        envelope_json: &str,
        doc_json: &str,
    ) -> Result<i64, RegistryError> {
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO namespace_trust (namespace, version, envelope_json, doc_json, updated_at)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(namespace) DO UPDATE SET
               version = excluded.version,
               envelope_json = excluded.envelope_json,
               doc_json = excluded.doc_json,
               updated_at = excluded.updated_at",
        )
        .bind(namespace)
        .bind(version as i64)
        .bind(envelope_json)
        .bind(doc_json)
        .bind(&now)
        .execute(&self.pool)
        .await?;

        let log_digest = format!("namespace_trust:{namespace}:v{version}");
        let res = sqlx::query(
            "INSERT INTO transparency_log (timestamp, entry_type, digest) VALUES (?, ?, ?)",
        )
        .bind(&now)
        .bind("namespace_trust")
        .bind(&log_digest)
        .execute(&self.pool)
        .await?;

        Ok(res.last_insert_rowid())
    }

    async fn publish_release(&self, rec: NewReleaseRecord) -> Result<i64, RegistryError> {
        let existing: Option<(String,)> = sqlx::query_as(
            "SELECT manifest_digest FROM releases WHERE namespace = ? AND name = ? AND version = ?",
        )
        .bind(&rec.manifest.id.namespace)
        .bind(&rec.manifest.id.name)
        .bind(&rec.manifest.id.version)
        .fetch_optional(&self.pool)
        .await?;

        if let Some((existing_digest,)) = existing {
            if existing_digest != rec.manifest_digest {
                return Err(RegistryError::Conflict(format!(
                    "release {}/{}:{} already exists with different digest {}",
                    rec.manifest.id.namespace,
                    rec.manifest.id.name,
                    rec.manifest.id.version,
                    existing_digest
                )));
            }
            // Idempotent re-publish of identical manifest digest
            let idx: (i64,) = sqlx::query_as(
                "SELECT COALESCE(MAX(log_index), 0) FROM transparency_log WHERE digest = ?",
            )
            .bind(&rec.manifest_digest)
            .fetch_one(&self.pool)
            .await?;
            return Ok(idx.0);
        }

        let now = Utc::now().to_rfc3339();
        let created_at = rec.manifest.created_at.to_rfc3339();
        let formats_json = serde_json::to_string(&rec.manifest.model.formats)
            .map_err(|e| RegistryError::Internal(e.to_string()))?;
        let runtimes_json = serde_json::to_string(&rec.manifest.model.compatible_runtimes)
            .map_err(|e| RegistryError::Internal(e.to_string()))?;
        let license_cat = serde_json::to_value(rec.manifest.license.category)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_else(|| "unknown".to_string());
        let has_unsafe = i64::from(rec.manifest.has_unsafe_formats());

        sqlx::query(
            "INSERT INTO releases (
                manifest_digest, namespace, name, version, created_at,
                total_size_bytes, trust_tier, ipfs_cid, envelope_json, manifest_json
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&rec.manifest_digest)
        .bind(&rec.manifest.id.namespace)
        .bind(&rec.manifest.id.name)
        .bind(&rec.manifest.id.version)
        .bind(&created_at)
        .bind(rec.manifest.totals.total_size_bytes as i64)
        .bind(&rec.trust_tier)
        .bind(&rec.ipfs_cid)
        .bind(&rec.envelope_json)
        .bind(&rec.manifest_json)
        .execute(&self.pool)
        .await?;

        sqlx::query(
            "INSERT INTO models (
                namespace, name, latest_version, latest_digest, license_spdx,
                license_category, parameter_count, formats_json, runtimes_json,
                has_unsafe_formats, trust_tier, summary, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(namespace, name) DO UPDATE SET
                latest_version = excluded.latest_version,
                latest_digest = excluded.latest_digest,
                license_spdx = excluded.license_spdx,
                license_category = excluded.license_category,
                parameter_count = excluded.parameter_count,
                formats_json = excluded.formats_json,
                runtimes_json = excluded.runtimes_json,
                has_unsafe_formats = excluded.has_unsafe_formats,
                trust_tier = excluded.trust_tier,
                summary = excluded.summary,
                updated_at = excluded.updated_at",
        )
        .bind(&rec.manifest.id.namespace)
        .bind(&rec.manifest.id.name)
        .bind(&rec.manifest.id.version)
        .bind(&rec.manifest_digest)
        .bind(&rec.manifest.license.spdx_expression)
        .bind(&license_cat)
        .bind(rec.manifest.model.parameter_count as i64)
        .bind(&formats_json)
        .bind(&runtimes_json)
        .bind(has_unsafe)
        .bind(&rec.trust_tier)
        .bind(&rec.manifest.model_card.summary)
        .bind(&now)
        .execute(&self.pool)
        .await?;

        let log_res = sqlx::query(
            "INSERT INTO transparency_log (timestamp, entry_type, digest) VALUES (?, ?, ?)",
        )
        .bind(&now)
        .bind("manifest_release")
        .bind(&rec.manifest_digest)
        .execute(&self.pool)
        .await?;

        Ok(log_res.last_insert_rowid())
    }

    async fn search_models(&self, q: &SearchQuery) -> Result<Vec<ModelSummary>, RegistryError> {
        let rows = sqlx::query_as::<
            _,
            (
                String,
                String,
                String,
                String,
                String,
                String,
                i64,
                String,
                String,
                i64,
                String,
                String,
            ),
        >(
            "SELECT namespace, name, latest_version, latest_digest, license_spdx,
                    license_category, parameter_count, formats_json, runtimes_json,
                    has_unsafe_formats, trust_tier, summary
             FROM models
             ORDER BY updated_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;

        let limit = q.limit.unwrap_or(20).clamp(1, 100) as usize;
        let query_lower = q.q.as_deref().map(str::to_lowercase);

        let mut results = Vec::new();
        for r in rows {
            let formats: Vec<String> = serde_json::from_str(&r.7).unwrap_or_default();
            let runtimes: Vec<String> = serde_json::from_str(&r.8).unwrap_or_default();
            let has_unsafe = r.9 != 0;

            if q.safe_only && has_unsafe {
                continue;
            }
            if let Some(ns) = &q.namespace {
                if &r.0 != ns {
                    continue;
                }
            }
            if let Some(lc) = &q.license_category {
                if &r.5 != lc {
                    continue;
                }
            }
            if let Some(fmt) = &q.format {
                if !formats.iter().any(|f| f.eq_ignore_ascii_case(fmt)) {
                    continue;
                }
            }
            if let Some(rt) = &q.runtime {
                if !runtimes.iter().any(|x| x.eq_ignore_ascii_case(rt)) {
                    continue;
                }
            }
            if let Some(needle) = &query_lower {
                let hay = format!("{} {} {}", r.0, r.1, r.11).to_lowercase();
                if !hay.contains(needle) {
                    continue;
                }
            }

            results.push(ModelSummary {
                namespace: r.0,
                name: r.1,
                latest_version: r.2,
                latest_digest: r.3,
                license_spdx: r.4,
                license_category: r.5,
                parameter_count: r.6 as u64,
                formats,
                trust_tier: r.10,
            });
            if results.len() >= limit {
                break;
            }
        }

        Ok(results)
    }

    async fn get_model_detail(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<Option<ModelDetail>, RegistryError> {
        let rows = sqlx::query_as::<_, (String, String, String, i64)>(
            "SELECT version, manifest_digest, created_at, total_size_bytes
             FROM releases
             WHERE namespace = ? AND name = ?
             ORDER BY created_at DESC",
        )
        .bind(namespace)
        .bind(name)
        .fetch_all(&self.pool)
        .await?;

        if rows.is_empty() {
            return Ok(None);
        }

        Ok(Some(ModelDetail {
            namespace: namespace.to_string(),
            name: name.to_string(),
            releases: rows
                .into_iter()
                .map(|r| ReleaseListItem {
                    version: r.0,
                    manifest_digest: r.1,
                    created_at: r.2,
                    total_size_bytes: r.3 as u64,
                })
                .collect(),
        }))
    }

    async fn get_release(
        &self,
        namespace: &str,
        name: &str,
        version: &str,
    ) -> Result<Option<ReleaseResolution>, RegistryError> {
        let row = sqlx::query_as::<_, (String, String, Option<String>, String)>(
            "SELECT manifest_digest, trust_tier, ipfs_cid, envelope_json
             FROM releases
             WHERE namespace = ? AND name = ? AND version = ?",
        )
        .bind(namespace)
        .bind(name)
        .bind(version)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some((manifest_digest, trust_tier, ipfs_cid, env_json)) => {
                let envelope: DsseEnvelopeV1 = serde_json::from_str(&env_json)
                    .map_err(|e| RegistryError::Internal(e.to_string()))?;
                Ok(Some(ReleaseResolution {
                    manifest_digest,
                    trust_tier,
                    ipfs_cid,
                    envelope,
                }))
            }
            None => Ok(None),
        }
    }

    async fn get_manifest_envelope(
        &self,
        digest: &str,
    ) -> Result<Option<DsseEnvelopeV1>, RegistryError> {
        let row = sqlx::query_as::<_, (String,)>(
            "SELECT envelope_json FROM releases WHERE manifest_digest = ?",
        )
        .bind(digest)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some((env_json,)) => Ok(Some(
                serde_json::from_str(&env_json)
                    .map_err(|e| RegistryError::Internal(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    async fn insert_source_bundle(
        &self,
        manifest_digest: &str,
        envelope_json: &str,
    ) -> Result<(), RegistryError> {
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO source_bundles (manifest_digest, envelope_json, created_at)
             VALUES (?, ?, ?)",
        )
        .bind(manifest_digest)
        .bind(envelope_json)
        .bind(&now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_source_bundles(
        &self,
        manifest_digest: &str,
    ) -> Result<Vec<DsseEnvelopeV1>, RegistryError> {
        let rows = sqlx::query_as::<_, (String,)>(
            "SELECT envelope_json FROM source_bundles WHERE manifest_digest = ? ORDER BY id DESC",
        )
        .bind(manifest_digest)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|(s,)| {
                serde_json::from_str(&s).map_err(|e| RegistryError::Internal(e.to_string()))
            })
            .collect()
    }

    async fn insert_attestation(
        &self,
        subject_digest: &str,
        attestation_type: &str,
        issuer_key_id: &str,
        envelope_json: &str,
    ) -> Result<usize, RegistryError> {
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO attestations (subject_digest, attestation_type, issuer_key_id, envelope_json, created_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(subject_digest)
        .bind(attestation_type)
        .bind(issuer_key_id)
        .bind(envelope_json)
        .bind(&now)
        .execute(&self.pool)
        .await?;

        let count: (i64,) = sqlx::query_as(
            "SELECT COUNT(DISTINCT issuer_key_id) FROM attestations
             WHERE subject_digest = ? AND attestation_type = 'archivist_witness'",
        )
        .bind(subject_digest)
        .fetch_one(&self.pool)
        .await?;

        Ok(count.0 as usize)
    }

    async fn upgrade_release_trust_tier(
        &self,
        manifest_digest: &str,
        new_tier: &str,
    ) -> Result<(), RegistryError> {
        sqlx::query(
            "UPDATE releases SET trust_tier = ? WHERE manifest_digest = ? AND trust_tier = 'unverified'",
        )
        .bind(new_tier)
        .bind(manifest_digest)
        .execute(&self.pool)
        .await?;

        sqlx::query(
            "UPDATE models SET trust_tier = ? WHERE latest_digest = ? AND trust_tier = 'unverified'",
        )
        .bind(new_tier)
        .bind(manifest_digest)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_attestations(
        &self,
        subject_digest: &str,
    ) -> Result<Vec<DsseEnvelopeV1>, RegistryError> {
        let rows = sqlx::query_as::<_, (String,)>(
            "SELECT envelope_json FROM attestations WHERE subject_digest = ? ORDER BY id DESC",
        )
        .bind(subject_digest)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|(s,)| {
                serde_json::from_str(&s).map_err(|e| RegistryError::Internal(e.to_string()))
            })
            .collect()
    }

    async fn list_log_entries(
        &self,
        since: i64,
        limit: i64,
    ) -> Result<Vec<TransparencyLogEntry>, RegistryError> {
        let rows = sqlx::query_as::<_, (i64, String, String, String)>(
            "SELECT log_index, timestamp, entry_type, digest
             FROM transparency_log
             WHERE log_index >= ?
             ORDER BY log_index ASC
             LIMIT ?",
        )
        .bind(since)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| TransparencyLogEntry {
                index: r.0,
                timestamp: r.1,
                entry_type: r.2,
                digest: r.3,
            })
            .collect())
    }

    async fn upsert_mirror(&self, req: &RegisterMirrorRequest) -> Result<(), RegistryError> {
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO mirrors (mirror_id, base_url, region, is_private, uptime_score, poa_score, avg_rtt_ms, status, updated_at)
             VALUES (?, ?, ?, ?, 1.0, 1.0, 50.0, 'healthy', ?)
             ON CONFLICT(mirror_id) DO UPDATE SET
               base_url = excluded.base_url,
               region = excluded.region,
               is_private = excluded.is_private,
               updated_at = excluded.updated_at",
        )
        .bind(&req.mirror_id)
        .bind(&req.base_url)
        .bind(&req.region)
        .bind(i64::from(req.is_private))
        .bind(&now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn update_mirror_poa(
        &self,
        mirror_id: &str,
        req: &UpdateMirrorPoaRequest,
    ) -> Result<(), RegistryError> {
        let now = Utc::now().to_rfc3339();
        let res = sqlx::query(
            "UPDATE mirrors
             SET uptime_score = ?, poa_score = ?, avg_rtt_ms = ?, status = ?, updated_at = ?
             WHERE mirror_id = ?",
        )
        .bind(req.uptime_score)
        .bind(req.poa_score)
        .bind(req.avg_rtt_ms)
        .bind(&req.status)
        .bind(&now)
        .bind(mirror_id)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(RegistryError::NotFound(format!(
                "mirror '{mirror_id}' not found"
            )));
        }
        Ok(())
    }

    async fn list_mirrors(&self, include_private: bool) -> Result<Vec<MirrorInfo>, RegistryError> {
        let sql = if include_private {
            "SELECT mirror_id, base_url, region, is_private, uptime_score, poa_score, avg_rtt_ms, status
             FROM mirrors
             ORDER BY CASE status WHEN 'healthy' THEN 0 WHEN 'degraded' THEN 1 ELSE 2 END ASC, poa_score DESC, uptime_score DESC"
        } else {
            "SELECT mirror_id, base_url, region, is_private, uptime_score, poa_score, avg_rtt_ms, status
             FROM mirrors
             WHERE is_private = 0
             ORDER BY CASE status WHEN 'healthy' THEN 0 WHEN 'degraded' THEN 1 ELSE 2 END ASC, poa_score DESC, uptime_score DESC"
        };
        let rows = sqlx::query_as::<_, (String, String, String, i64, f64, f64, f64, String)>(sql)
            .fetch_all(&self.pool)
            .await?;

        Ok(rows
            .into_iter()
            .map(|r| MirrorInfo {
                mirror_id: r.0,
                base_url: r.1,
                region: r.2,
                is_private: r.3 != 0,
                uptime_score: r.4,
                poa_score: r.5,
                avg_rtt_ms: r.6,
                status: r.7,
            })
            .collect())
    }

    async fn get_denylist(&self) -> Result<Option<StoredDenylist>, RegistryError> {
        let row = sqlx::query_as::<_, (i64, String, String)>(
            "SELECT version, envelope_json, doc_json FROM denylists WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some((ver, env_json, doc_json)) => Ok(Some(StoredDenylist {
                version: ver as u64,
                envelope: serde_json::from_str(&env_json)
                    .map_err(|e| RegistryError::Internal(e.to_string()))?,
                doc: serde_json::from_str(&doc_json)
                    .map_err(|e| RegistryError::Internal(e.to_string()))?,
            })),
            None => Ok(None),
        }
    }

    async fn put_denylist(
        &self,
        version: u64,
        authority: &str,
        envelope_json: &str,
        doc_json: &str,
    ) -> Result<(), RegistryError> {
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO denylists (id, version, authority, envelope_json, doc_json, updated_at)
             VALUES (1, ?, ?, ?, ?, ?)
             ON CONFLICT(id) DO UPDATE SET
               version = excluded.version,
               authority = excluded.authority,
               envelope_json = excluded.envelope_json,
               doc_json = excluded.doc_json,
               updated_at = excluded.updated_at",
        )
        .bind(version as i64)
        .bind(authority)
        .bind(envelope_json)
        .bind(doc_json)
        .bind(&now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

// ========================== POSTGRES REPOSITORY ==========================

#[derive(Debug, Clone)]
pub struct PostgresRepository {
    pool: PgPool,
}

impl PostgresRepository {
    pub async fn connect(url: &str) -> Result<Self, RegistryError> {
        let pool = PgPool::connect(url).await?;
        sqlx::raw_sql(POSTGRES_MIGRATION).execute(&pool).await?;
        sqlx::raw_sql(POSTGRES_MIGRATION_0002)
            .execute(&pool)
            .await?;
        sqlx::raw_sql(POSTGRES_MIGRATION_0003)
            .execute(&pool)
            .await?;
        Ok(Self { pool })
    }
}

#[async_trait]
impl RegistryRepository for PostgresRepository {
    async fn get_namespace_trust(
        &self,
        namespace: &str,
    ) -> Result<Option<StoredTrustDoc>, RegistryError> {
        let row = sqlx::query_as::<_, (i64, String, String)>(
            "SELECT version, envelope_json, doc_json FROM namespace_trust WHERE namespace = $1",
        )
        .bind(namespace)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some((version, env_json, doc_json)) => {
                let envelope: DsseEnvelopeV1 = serde_json::from_str(&env_json)
                    .map_err(|e| RegistryError::Internal(e.to_string()))?;
                let doc: NamespaceTrustDocV1 = serde_json::from_str(&doc_json)
                    .map_err(|e| RegistryError::Internal(e.to_string()))?;
                Ok(Some(StoredTrustDoc {
                    version: version as u64,
                    envelope,
                    doc,
                }))
            }
            None => Ok(None),
        }
    }

    async fn put_namespace_trust(
        &self,
        namespace: &str,
        version: u64,
        envelope_json: &str,
        doc_json: &str,
    ) -> Result<i64, RegistryError> {
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO namespace_trust (namespace, version, envelope_json, doc_json, updated_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT(namespace) DO UPDATE SET
               version = EXCLUDED.version,
               envelope_json = EXCLUDED.envelope_json,
               doc_json = EXCLUDED.doc_json,
               updated_at = EXCLUDED.updated_at",
        )
        .bind(namespace)
        .bind(version as i64)
        .bind(envelope_json)
        .bind(doc_json)
        .bind(now)
        .execute(&self.pool)
        .await?;

        let log_digest = format!("namespace_trust:{namespace}:v{version}");
        let (idx,): (i64,) = sqlx::query_as(
            "INSERT INTO transparency_log (timestamp, entry_type, digest)
             VALUES ($1, $2, $3) RETURNING log_index",
        )
        .bind(now)
        .bind("namespace_trust")
        .bind(&log_digest)
        .fetch_one(&self.pool)
        .await?;

        Ok(idx)
    }

    async fn publish_release(&self, rec: NewReleaseRecord) -> Result<i64, RegistryError> {
        let existing: Option<(String,)> = sqlx::query_as(
            "SELECT manifest_digest FROM releases WHERE namespace = $1 AND name = $2 AND version = $3",
        )
        .bind(&rec.manifest.id.namespace)
        .bind(&rec.manifest.id.name)
        .bind(&rec.manifest.id.version)
        .fetch_optional(&self.pool)
        .await?;

        if let Some((existing_digest,)) = existing {
            if existing_digest != rec.manifest_digest {
                return Err(RegistryError::Conflict(format!(
                    "release {}/{}:{} already exists with different digest {}",
                    rec.manifest.id.namespace,
                    rec.manifest.id.name,
                    rec.manifest.id.version,
                    existing_digest
                )));
            }
            let (idx,): (i64,) = sqlx::query_as(
                "SELECT COALESCE(MAX(log_index), 0) FROM transparency_log WHERE digest = $1",
            )
            .bind(&rec.manifest_digest)
            .fetch_one(&self.pool)
            .await?;
            return Ok(idx);
        }

        let now = Utc::now();
        let formats_json = serde_json::to_string(&rec.manifest.model.formats)
            .map_err(|e| RegistryError::Internal(e.to_string()))?;
        let runtimes_json = serde_json::to_string(&rec.manifest.model.compatible_runtimes)
            .map_err(|e| RegistryError::Internal(e.to_string()))?;
        let license_cat = serde_json::to_value(rec.manifest.license.category)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_else(|| "unknown".to_string());

        sqlx::query(
            "INSERT INTO releases (
                manifest_digest, namespace, name, version, created_at,
                total_size_bytes, trust_tier, ipfs_cid, envelope_json, manifest_json
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(&rec.manifest_digest)
        .bind(&rec.manifest.id.namespace)
        .bind(&rec.manifest.id.name)
        .bind(&rec.manifest.id.version)
        .bind(rec.manifest.created_at)
        .bind(rec.manifest.totals.total_size_bytes as i64)
        .bind(&rec.trust_tier)
        .bind(&rec.ipfs_cid)
        .bind(&rec.envelope_json)
        .bind(&rec.manifest_json)
        .execute(&self.pool)
        .await?;

        sqlx::query(
            "INSERT INTO models (
                namespace, name, latest_version, latest_digest, license_spdx,
                license_category, parameter_count, formats_json, runtimes_json,
                has_unsafe_formats, trust_tier, summary, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
             ON CONFLICT(namespace, name) DO UPDATE SET
                latest_version = EXCLUDED.latest_version,
                latest_digest = EXCLUDED.latest_digest,
                license_spdx = EXCLUDED.license_spdx,
                license_category = EXCLUDED.license_category,
                parameter_count = EXCLUDED.parameter_count,
                formats_json = EXCLUDED.formats_json,
                runtimes_json = EXCLUDED.runtimes_json,
                has_unsafe_formats = EXCLUDED.has_unsafe_formats,
                trust_tier = EXCLUDED.trust_tier,
                summary = EXCLUDED.summary,
                updated_at = EXCLUDED.updated_at",
        )
        .bind(&rec.manifest.id.namespace)
        .bind(&rec.manifest.id.name)
        .bind(&rec.manifest.id.version)
        .bind(&rec.manifest_digest)
        .bind(&rec.manifest.license.spdx_expression)
        .bind(&license_cat)
        .bind(rec.manifest.model.parameter_count as i64)
        .bind(&formats_json)
        .bind(&runtimes_json)
        .bind(rec.manifest.has_unsafe_formats())
        .bind(&rec.trust_tier)
        .bind(&rec.manifest.model_card.summary)
        .bind(now)
        .execute(&self.pool)
        .await?;

        let (idx,): (i64,) = sqlx::query_as(
            "INSERT INTO transparency_log (timestamp, entry_type, digest)
             VALUES ($1, $2, $3) RETURNING log_index",
        )
        .bind(now)
        .bind("manifest_release")
        .bind(&rec.manifest_digest)
        .fetch_one(&self.pool)
        .await?;

        Ok(idx)
    }

    async fn search_models(&self, q: &SearchQuery) -> Result<Vec<ModelSummary>, RegistryError> {
        let rows = sqlx::query_as::<
            _,
            (
                String,
                String,
                String,
                String,
                String,
                String,
                i64,
                String,
                String,
                bool,
                String,
                String,
            ),
        >(
            "SELECT namespace, name, latest_version, latest_digest, license_spdx,
                    license_category, parameter_count, formats_json, runtimes_json,
                    has_unsafe_formats, trust_tier, summary
             FROM models
             ORDER BY updated_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;

        let limit = q.limit.unwrap_or(20).clamp(1, 100) as usize;
        let query_lower = q.q.as_deref().map(str::to_lowercase);

        let mut results = Vec::new();
        for r in rows {
            let formats: Vec<String> = serde_json::from_str(&r.7).unwrap_or_default();
            let runtimes: Vec<String> = serde_json::from_str(&r.8).unwrap_or_default();

            if q.safe_only && r.9 {
                continue;
            }
            if let Some(ns) = &q.namespace {
                if &r.0 != ns {
                    continue;
                }
            }
            if let Some(lc) = &q.license_category {
                if &r.5 != lc {
                    continue;
                }
            }
            if let Some(fmt) = &q.format {
                if !formats.iter().any(|f| f.eq_ignore_ascii_case(fmt)) {
                    continue;
                }
            }
            if let Some(rt) = &q.runtime {
                if !runtimes.iter().any(|x| x.eq_ignore_ascii_case(rt)) {
                    continue;
                }
            }
            if let Some(needle) = &query_lower {
                let hay = format!("{} {} {}", r.0, r.1, r.11).to_lowercase();
                if !hay.contains(needle) {
                    continue;
                }
            }

            results.push(ModelSummary {
                namespace: r.0,
                name: r.1,
                latest_version: r.2,
                latest_digest: r.3,
                license_spdx: r.4,
                license_category: r.5,
                parameter_count: r.6 as u64,
                formats,
                trust_tier: r.10,
            });
            if results.len() >= limit {
                break;
            }
        }
        Ok(results)
    }

    async fn get_model_detail(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<Option<ModelDetail>, RegistryError> {
        let rows = sqlx::query_as::<_, (String, String, DateTime<Utc>, i64)>(
            "SELECT version, manifest_digest, created_at, total_size_bytes
             FROM releases
             WHERE namespace = $1 AND name = $2
             ORDER BY created_at DESC",
        )
        .bind(namespace)
        .bind(name)
        .fetch_all(&self.pool)
        .await?;

        if rows.is_empty() {
            return Ok(None);
        }

        Ok(Some(ModelDetail {
            namespace: namespace.to_string(),
            name: name.to_string(),
            releases: rows
                .into_iter()
                .map(|r| ReleaseListItem {
                    version: r.0,
                    manifest_digest: r.1,
                    created_at: r.2.to_rfc3339(),
                    total_size_bytes: r.3 as u64,
                })
                .collect(),
        }))
    }

    async fn get_release(
        &self,
        namespace: &str,
        name: &str,
        version: &str,
    ) -> Result<Option<ReleaseResolution>, RegistryError> {
        let row = sqlx::query_as::<_, (String, String, Option<String>, String)>(
            "SELECT manifest_digest, trust_tier, ipfs_cid, envelope_json
             FROM releases
             WHERE namespace = $1 AND name = $2 AND version = $3",
        )
        .bind(namespace)
        .bind(name)
        .bind(version)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some((manifest_digest, trust_tier, ipfs_cid, env_json)) => {
                let envelope: DsseEnvelopeV1 = serde_json::from_str(&env_json)
                    .map_err(|e| RegistryError::Internal(e.to_string()))?;
                Ok(Some(ReleaseResolution {
                    manifest_digest,
                    trust_tier,
                    ipfs_cid,
                    envelope,
                }))
            }
            None => Ok(None),
        }
    }

    async fn get_manifest_envelope(
        &self,
        digest: &str,
    ) -> Result<Option<DsseEnvelopeV1>, RegistryError> {
        let row = sqlx::query_as::<_, (String,)>(
            "SELECT envelope_json FROM releases WHERE manifest_digest = $1",
        )
        .bind(digest)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some((env_json,)) => Ok(Some(
                serde_json::from_str(&env_json)
                    .map_err(|e| RegistryError::Internal(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    async fn insert_source_bundle(
        &self,
        manifest_digest: &str,
        envelope_json: &str,
    ) -> Result<(), RegistryError> {
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO source_bundles (manifest_digest, envelope_json, created_at)
             VALUES ($1, $2, $3)",
        )
        .bind(manifest_digest)
        .bind(envelope_json)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_source_bundles(
        &self,
        manifest_digest: &str,
    ) -> Result<Vec<DsseEnvelopeV1>, RegistryError> {
        let rows = sqlx::query_as::<_, (String,)>(
            "SELECT envelope_json FROM source_bundles WHERE manifest_digest = $1 ORDER BY id DESC",
        )
        .bind(manifest_digest)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|(s,)| {
                serde_json::from_str(&s).map_err(|e| RegistryError::Internal(e.to_string()))
            })
            .collect()
    }

    async fn insert_attestation(
        &self,
        subject_digest: &str,
        attestation_type: &str,
        issuer_key_id: &str,
        envelope_json: &str,
    ) -> Result<usize, RegistryError> {
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO attestations (subject_digest, attestation_type, issuer_key_id, envelope_json, created_at)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(subject_digest)
        .bind(attestation_type)
        .bind(issuer_key_id)
        .bind(envelope_json)
        .bind(now)
        .execute(&self.pool)
        .await?;

        let (count,): (i64,) = sqlx::query_as(
            "SELECT COUNT(DISTINCT issuer_key_id) FROM attestations
             WHERE subject_digest = $1 AND attestation_type = 'archivist_witness'",
        )
        .bind(subject_digest)
        .fetch_one(&self.pool)
        .await?;

        Ok(count as usize)
    }

    async fn upgrade_release_trust_tier(
        &self,
        manifest_digest: &str,
        new_tier: &str,
    ) -> Result<(), RegistryError> {
        sqlx::query(
            "UPDATE releases SET trust_tier = $1 WHERE manifest_digest = $2 AND trust_tier = 'unverified'",
        )
        .bind(new_tier)
        .bind(manifest_digest)
        .execute(&self.pool)
        .await?;

        sqlx::query(
            "UPDATE models SET trust_tier = $1 WHERE latest_digest = $2 AND trust_tier = 'unverified'",
        )
        .bind(new_tier)
        .bind(manifest_digest)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_attestations(
        &self,
        subject_digest: &str,
    ) -> Result<Vec<DsseEnvelopeV1>, RegistryError> {
        let rows = sqlx::query_as::<_, (String,)>(
            "SELECT envelope_json FROM attestations WHERE subject_digest = $1 ORDER BY id DESC",
        )
        .bind(subject_digest)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|(s,)| {
                serde_json::from_str(&s).map_err(|e| RegistryError::Internal(e.to_string()))
            })
            .collect()
    }

    async fn list_log_entries(
        &self,
        since: i64,
        limit: i64,
    ) -> Result<Vec<TransparencyLogEntry>, RegistryError> {
        let rows = sqlx::query_as::<_, (i64, DateTime<Utc>, String, String)>(
            "SELECT log_index, timestamp, entry_type, digest
             FROM transparency_log
             WHERE log_index >= $1
             ORDER BY log_index ASC
             LIMIT $2",
        )
        .bind(since)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| TransparencyLogEntry {
                index: r.0,
                timestamp: r.1.to_rfc3339(),
                entry_type: r.2,
                digest: r.3,
            })
            .collect())
    }

    async fn upsert_mirror(&self, req: &RegisterMirrorRequest) -> Result<(), RegistryError> {
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO mirrors (mirror_id, base_url, region, is_private, uptime_score, poa_score, avg_rtt_ms, status, updated_at)
             VALUES ($1, $2, $3, $4, 1.0, 1.0, 50.0, 'healthy', $5)
             ON CONFLICT(mirror_id) DO UPDATE SET
               base_url = EXCLUDED.base_url,
               region = EXCLUDED.region,
               is_private = EXCLUDED.is_private,
               updated_at = EXCLUDED.updated_at",
        )
        .bind(&req.mirror_id)
        .bind(&req.base_url)
        .bind(&req.region)
        .bind(req.is_private)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn update_mirror_poa(
        &self,
        mirror_id: &str,
        req: &UpdateMirrorPoaRequest,
    ) -> Result<(), RegistryError> {
        let now = Utc::now();
        let res = sqlx::query(
            "UPDATE mirrors
             SET uptime_score = $1, poa_score = $2, avg_rtt_ms = $3, status = $4, updated_at = $5
             WHERE mirror_id = $6",
        )
        .bind(req.uptime_score)
        .bind(req.poa_score)
        .bind(req.avg_rtt_ms)
        .bind(&req.status)
        .bind(now)
        .bind(mirror_id)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(RegistryError::NotFound(format!(
                "mirror '{mirror_id}' not found"
            )));
        }
        Ok(())
    }

    async fn list_mirrors(&self, include_private: bool) -> Result<Vec<MirrorInfo>, RegistryError> {
        let sql = if include_private {
            "SELECT mirror_id, base_url, region, is_private, uptime_score, poa_score, avg_rtt_ms, status
             FROM mirrors
             ORDER BY CASE status WHEN 'healthy' THEN 0 WHEN 'degraded' THEN 1 ELSE 2 END ASC, poa_score DESC, uptime_score DESC"
        } else {
            "SELECT mirror_id, base_url, region, is_private, uptime_score, poa_score, avg_rtt_ms, status
             FROM mirrors
             WHERE is_private = FALSE
             ORDER BY CASE status WHEN 'healthy' THEN 0 WHEN 'degraded' THEN 1 ELSE 2 END ASC, poa_score DESC, uptime_score DESC"
        };
        let rows = sqlx::query_as::<_, (String, String, String, bool, f64, f64, f64, String)>(sql)
            .fetch_all(&self.pool)
            .await?;

        Ok(rows
            .into_iter()
            .map(|r| MirrorInfo {
                mirror_id: r.0,
                base_url: r.1,
                region: r.2,
                is_private: r.3,
                uptime_score: r.4,
                poa_score: r.5,
                avg_rtt_ms: r.6,
                status: r.7,
            })
            .collect())
    }

    async fn get_denylist(&self) -> Result<Option<StoredDenylist>, RegistryError> {
        let row = sqlx::query_as::<_, (i64, String, String)>(
            "SELECT version, envelope_json, doc_json FROM denylists WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some((ver, env_json, doc_json)) => Ok(Some(StoredDenylist {
                version: ver as u64,
                envelope: serde_json::from_str(&env_json)
                    .map_err(|e| RegistryError::Internal(e.to_string()))?,
                doc: serde_json::from_str(&doc_json)
                    .map_err(|e| RegistryError::Internal(e.to_string()))?,
            })),
            None => Ok(None),
        }
    }

    async fn put_denylist(
        &self,
        version: u64,
        authority: &str,
        envelope_json: &str,
        doc_json: &str,
    ) -> Result<(), RegistryError> {
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO denylists (id, version, authority, envelope_json, doc_json, updated_at)
             VALUES (1, $1, $2, $3, $4, $5)
             ON CONFLICT(id) DO UPDATE SET
               version = EXCLUDED.version,
               authority = EXCLUDED.authority,
               envelope_json = EXCLUDED.envelope_json,
               doc_json = EXCLUDED.doc_json,
               updated_at = EXCLUDED.updated_at",
        )
        .bind(version as i64)
        .bind(authority)
        .bind(envelope_json)
        .bind(doc_json)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
