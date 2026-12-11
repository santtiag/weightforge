//! Pluggable transport abstraction decoupling WeightForge from any single download backend.
//!
//! Stage 1 implements Hugging Face HTTP/LFS + `librqbit` (BitTorrent + WebSeeds BEP 19).
//! Stage 2 adds ModelScope, IPFS Trustless Gateway (IPIP-402), HTTP Range Mirrors, S3, and Git LFS.

use thiserror::Error;
use wf_schema::SourceLocator;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("unsupported source locator for adapter '{adapter}'")]
    UnsupportedSource { adapter: &'static str },
    #[error("source unavailable: {0}")]
    Unavailable(String),
}

/// Health and performance metrics used by the Multi-Source Orchestrator to rank sources.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SourceHealth {
    pub rtt_ms: u32,
    pub throughput_bytes_per_sec: u64,
    pub reliability_score: f32,
}

/// Pluggable transport adapter interface.
pub trait SourceTransport: Send + Sync {
    fn name(&self) -> &'static str;
    fn supports(&self, locator: &SourceLocator) -> bool;
}
