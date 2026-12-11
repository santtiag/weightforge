//! Content-Addressable Storage (CAS) interface for verified model blobs.
//!
//! Concrete disk CAS (hardlinks/reflinks) + SQLite chunk resume state is implemented in Stage 1.

use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("blob not found in local CAS: {0}")]
    NotFound(String),
    #[error("integrity verification failed for {digest}")]
    IntegrityMismatch { digest: String },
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
