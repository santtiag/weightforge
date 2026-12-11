pub mod bittorrent;
pub mod huggingface;
pub mod torrent_meta;

pub use bittorrent::BitTorrentTransport;
pub use huggingface::HuggingFaceTransport;
pub use torrent_meta::{TorrentFileEntry, TorrentMeta, create_torrent_v1};

use async_trait::async_trait;
use std::path::PathBuf;
use std::sync::Arc;
use thiserror::Error;
use wf_schema::{Artifact, SourceLocator};

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("unsupported source locator for adapter '{adapter}'")]
    UnsupportedSource { adapter: &'static str },

    #[error("source unavailable ({source_id}): {reason}")]
    Unavailable { source_id: String, reason: String },

    #[error("all {attempted} candidate sources failed: {last_error}")]
    AllSourcesFailed {
        attempted: usize,
        last_error: String,
    },

    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Health and performance metrics used by the Multi-Source Orchestrator to rank sources.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SourceHealth {
    pub rtt_ms: u32,
    pub throughput_bytes_per_sec: u64,
    pub reliability_score: f32,
}

#[derive(Debug, Clone)]
pub struct DownloadRequest {
    pub manifest_digest: String,
    pub artifact: Artifact,
    pub staging_path: PathBuf,
    pub auth_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadOutcome {
    pub bytes_written: u64,
    pub resumed_from: u64,
    pub source_id: String,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgressEvent {
    pub bytes_written: u64,
    pub total_bytes: u64,
}

pub type ProgressCallback = Arc<dyn Fn(ProgressEvent) + Send + Sync>;

/// Pluggable transport adapter interface.
#[async_trait]
pub trait SourceTransport: Send + Sync {
    fn name(&self) -> &'static str;
    fn supports(&self, locator: &SourceLocator) -> bool;

    async fn download_artifact(
        &self,
        locator: &SourceLocator,
        req: &DownloadRequest,
        on_progress: Option<ProgressCallback>,
    ) -> Result<DownloadOutcome, TransportError>;
}

/// Multi-source downloader with deterministic priority ordering and automatic failover.
pub struct MultiSourceDownloader {
    adapters: Vec<Box<dyn SourceTransport>>,
}

impl Default for MultiSourceDownloader {
    fn default() -> Self {
        Self::new()
    }
}

impl MultiSourceDownloader {
    pub fn new() -> Self {
        Self {
            adapters: vec![
                Box::new(HuggingFaceTransport::new()),
                Box::new(BitTorrentTransport::new()),
            ],
        }
    }

    pub fn with_adapters(adapters: Vec<Box<dyn SourceTransport>>) -> Self {
        Self { adapters }
    }

    /// Attempts to download `req.artifact` from `sources`, verifying each completed download
    /// with `verify_fn` before returning. On transport or integrity failure, fails over to the next source.
    pub async fn download_and_verify<F>(
        &self,
        sources: &[SourceLocator],
        preferred_kind: Option<&str>,
        req: &DownloadRequest,
        on_progress: Option<ProgressCallback>,
        verify_fn: F,
    ) -> Result<DownloadOutcome, TransportError>
    where
        F: Fn(&std::path::Path) -> Result<(), String>,
    {
        let mut ordered: Vec<&SourceLocator> = sources.iter().collect();
        ordered.sort_by_key(|s| source_priority(s, preferred_kind));

        let mut attempted = 0usize;
        let mut last_error = "no compatible transport adapter found".to_string();

        for locator in ordered {
            let Some(adapter) = self.adapters.iter().find(|a| a.supports(locator)) else {
                continue;
            };
            attempted += 1;
            match adapter
                .download_artifact(locator, req, on_progress.clone())
                .await
            {
                Ok(outcome) => match verify_fn(&req.staging_path) {
                    Ok(()) => return Ok(outcome),
                    Err(verify_err) => {
                        tracing::warn!(
                            source = outcome.source_id,
                            artifact = req.artifact.path,
                            error = %verify_err,
                            "source delivered corrupted artifact; discarding staged file and failing over"
                        );
                        let _ = std::fs::remove_file(&req.staging_path);
                        last_error = format!(
                            "integrity check failed from {}: {verify_err}",
                            outcome.source_id
                        );
                    }
                },
                Err(err) => {
                    tracing::warn!(
                        adapter = adapter.name(),
                        artifact = req.artifact.path,
                        error = %err,
                        "source download failed; trying next source"
                    );
                    last_error = err.to_string();
                }
            }
        }

        Err(TransportError::AllSourcesFailed {
            attempted,
            last_error,
        })
    }
}

fn source_priority(locator: &SourceLocator, preferred_kind: Option<&str>) -> u8 {
    let kind_name = match locator {
        SourceLocator::Huggingface { .. } => "huggingface",
        SourceLocator::Modelscope { .. } => "modelscope",
        SourceLocator::Bittorrent { .. } => "bittorrent",
        SourceLocator::Ipfs { .. } => "ipfs",
        SourceLocator::HttpMirror { .. } => "http_mirror",
        SourceLocator::S3 { .. } => "s3",
        SourceLocator::GitLfs { .. } => "git_lfs",
    };
    if preferred_kind == Some(kind_name) {
        return 0;
    }
    match locator {
        SourceLocator::HttpMirror { .. } => 1,
        SourceLocator::Bittorrent { .. } => 2,
        SourceLocator::Huggingface { .. } => 3,
        SourceLocator::Ipfs { .. } => 4,
        SourceLocator::S3 { .. } => 5,
        SourceLocator::Modelscope { .. } => 6,
        SourceLocator::GitLfs { .. } => 7,
    }
}
