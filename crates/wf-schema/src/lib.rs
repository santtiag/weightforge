pub mod attestation;
pub mod denylist;
pub mod dsse;
pub mod error;
pub mod jcs;
pub mod manifest;
pub mod sources;
pub mod trust;

pub use attestation::{AttestationIssuer, AttestationType, AttestationV1, IssuerRole};
pub use denylist::{
    DENYLIST_SCHEMA_VERSION, DenylistEntry, DenylistReasonCode, DenylistTargetKind, DenylistV1,
};
pub use dsse::{
    DsseEnvelopeV1, DsseSignature, PAYLOAD_TYPE_ATTESTATION, PAYLOAD_TYPE_DENYLIST,
    PAYLOAD_TYPE_MANIFEST, PAYLOAD_TYPE_NAMESPACE_TRUST, PAYLOAD_TYPE_SOURCES,
};
pub use error::SchemaError;
pub use manifest::{
    Artifact, ArtifactDigests, ArtifactRole, ArtifactSecurity, AssertionRole, CommercialUse,
    ComplianceMetadata, EuAiActCompliance, FormatSafety, LicenseCategory, LicenseInfo,
    LicenseRestrictions, LicenseThreshold, MANIFEST_SCHEMA_VERSION, ModelCard, ModelId,
    ModelManifestV1, ModelMetadata, ModelTotals, Provenance, PublisherInfo, ShardInfo,
    SyntheticDataPolicy, UpstreamSource,
};
pub use sources::{MirrorLayout, SOURCES_SCHEMA_VERSION, SourceBundleV1, SourceLocator};
pub use trust::{KeyAlgorithm, NAMESPACE_TRUST_SCHEMA_VERSION, NamespaceTrustDocV1, TrustKeyEntry};
