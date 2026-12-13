pub mod audit;
pub mod auth;
pub mod policy;
pub mod sync;

pub use audit::{AuditChainError, AuditEntry, ImmutableAuditLog};
pub use auth::{
    AuthError, EnterpriseRole, Permission, SsoClaims, has_permission, issue_eddsa_jwt,
    verify_eddsa_jwt,
};
pub use policy::{
    ApprovalStore, EnterprisePolicy, PolicyDecision, PolicyViolation, evaluate_policy,
};
pub use sync::{AirGapDeltaPlan, compute_airgap_delta};
