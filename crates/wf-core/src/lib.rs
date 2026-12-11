pub mod integrations;
pub mod serve;

pub use integrations::{ExportResult, ExportRuntime, export_installed_model};
pub use serve::{ServeBackend, ServeState, build_openai_router};

/// Explicit three-tier trust classification per `spec/protocol/signing-and-trust.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustTier {
    /// Signed by an active, non-revoked upstream publisher key or verified Sigstore OIDC identity.
    VerifiedPublisher,
    /// Verified by a quorum of independent trusted archivists (`N/M` witnesses).
    CommunityArchive { witnesses: usize, quorum: usize },
    /// No trusted signature; rejected by default unless `--allow-unverified` is explicitly set.
    Unverified,
}

/// Client-side security and license enforcement policy evaluated before downloading shards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullPolicy {
    pub allow_unverified: bool,
    pub deny_unsafe_pickle: bool,
    pub min_archivist_quorum: usize,
}

impl Default for PullPolicy {
    fn default() -> Self {
        Self {
            allow_unverified: false,
            deny_unsafe_pickle: true,
            min_archivist_quorum: 2,
        }
    }
}
