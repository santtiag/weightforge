pub mod bundle;
pub mod store;

pub use bundle::{
    BUNDLE_SCHEMA_VERSION, BundleExportSummary, BundleHeaderV1, BundleImportSummary, export_bundle,
    import_bundle,
};
pub use store::{
    DownloadProgressRecord, InstalledModelRecord, LocalStore, RemoveSummary, SeedingJobRecord,
};

use std::path::PathBuf;
use thiserror::Error;
use wf_crypto::CryptoError;
use wf_schema::SchemaError;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("blob not found in local CAS: {0}")]
    NotFound(String),

    #[error("model not found in local store: {0}")]
    ModelNotFound(String),

    #[error("integrity verification failed for {digest}: {reason}")]
    IntegrityMismatch { digest: String, reason: String },

    #[error("invalid digest format: {0}")]
    InvalidDigest(String),

    #[error("schema validation error: {0}")]
    Schema(#[from] SchemaError),

    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Abstraction over WeightForge's verified Content-Addressable Storage.
pub trait ContentStore: Send + Sync {
    /// Returns true if a verified blob with the given lowercase BLAKE3 hex digest exists.
    fn has_blob(&self, blake3_hex: &str) -> Result<bool, StorageError>;

    /// Resolves the immutable path of a verified blob in local storage.
    fn blob_path(&self, blake3_hex: &str) -> Result<PathBuf, StorageError>;
}
