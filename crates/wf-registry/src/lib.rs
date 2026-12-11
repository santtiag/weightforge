//! Federated WeightForge Registry service module.
//!
//! Stage 1 implements the Axum HTTP API (`spec/api/openapi.v1.yaml`), PostgreSQL 17 storage,
//! DSSE signature verification on publish, and IPFS metadata pinning.

/// Deployment role flags for running the unified modular binary in all-in-one or split mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceRole {
    All,
    Registry,
    Discovery,
    MirrorCoordinator,
}
