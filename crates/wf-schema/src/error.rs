use thiserror::Error;

#[derive(Debug, Error)]
pub enum SchemaError {
    #[error("invalid schema_version: expected '{expected}', got '{actual}'")]
    InvalidSchemaVersion { expected: String, actual: String },

    #[error("invalid identifier '{field}': '{value}'")]
    InvalidIdentifier { field: &'static str, value: String },

    #[error("invalid semantic version '{0}': {1}")]
    InvalidSemver(String, String),

    #[error("unsafe or invalid artifact path '{0}': {1}")]
    InvalidArtifactPath(String, &'static str),

    #[error("duplicate artifact path '{0}'")]
    DuplicateArtifactPath(String),

    #[error("manifest must contain at least one artifact")]
    EmptyArtifacts,

    #[error("totals mismatch for {field}: declared {declared}, computed {computed}")]
    TotalsMismatch {
        field: &'static str,
        declared: u64,
        computed: u64,
    },

    #[error("arithmetic overflow while computing total artifact size")]
    SizeOverflow,

    #[error("invalid digest for '{field}': '{value}'")]
    InvalidDigest { field: String, value: String },

    #[error("referenced artifact '{path}' in '{field}' does not exist in artifacts[]")]
    MissingReferencedArtifact { field: &'static str, path: String },

    #[error("invalid shard metadata on '{path}': index {index} out of total {total}")]
    InvalidShard {
        path: String,
        index: u32,
        total: u32,
    },

    #[error("empty collection in required field '{0}'")]
    EmptyCollection(&'static str),

    #[error("invalid trust document window: {0}")]
    InvalidTimeWindow(String),

    #[error("non-finite floating point value is forbidden in RFC 8785 JCS")]
    NonFiniteFloat,

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}
