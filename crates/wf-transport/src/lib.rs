pub mod bittorrent;
pub mod git_lfs;
pub mod http_mirror;
pub mod huggingface;
pub mod ipfs;
pub mod modelscope;
pub mod ranker;
pub mod s3;
pub mod seeder;
pub mod striped;
pub mod torrent_meta;

pub use bittorrent::BitTorrentTransport;
pub use git_lfs::GitLfsTransport;
pub use http_mirror::HttpMirrorTransport;
pub use huggingface::HuggingFaceTransport;
pub use ipfs::IpfsTransport;
pub use modelscope::ModelScopeTransport;
pub use ranker::{SourceScoreboard, SourceStats, locator_id, locator_kind};
pub use s3::S3Transport;
pub use seeder::{
    DaemonModelEntry, DaemonModelsResponse, DaemonStatusResponse, SeederConfig, SeederState,
    build_seeder_router,
};
pub use torrent_meta::{TorrentFileEntry, TorrentMeta, create_torrent_v1};

use async_trait::async_trait;
use futures::StreamExt as _;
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

    #[error("invalid shard glob pattern '{0}': {1}")]
    InvalidGlob(String, String),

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

/// Filters manifest artifacts using selective glob patterns (e.g. `*.gguf`, `model-00001-*`).
/// When `patterns` is empty, returns all artifacts.
pub fn filter_artifacts_by_globs<'a>(
    artifacts: &'a [Artifact],
    patterns: &[String],
) -> Result<Vec<&'a Artifact>, TransportError> {
    if patterns.is_empty() {
        return Ok(artifacts.iter().collect());
    }
    let compiled: Vec<glob::Pattern> = patterns
        .iter()
        .map(|p| {
            glob::Pattern::new(p).map_err(|e| TransportError::InvalidGlob(p.clone(), e.to_string()))
        })
        .collect::<Result<_, _>>()?;

    Ok(artifacts
        .iter()
        .filter(|a| compiled.iter().any(|pat| pat.matches(&a.path)))
        .collect())
}

/// Multi-source downloader with all 7 adapters, adaptive ranking, bad-peer banning, and parallel shard execution.
pub struct MultiSourceDownloader {
    adapters: Vec<Box<dyn SourceTransport>>,
    scoreboard: SourceScoreboard,
}

impl Default for MultiSourceDownloader {
    fn default() -> Self {
        Self::new()
    }
}

impl MultiSourceDownloader {
    pub fn new() -> Self {
        Self::with_adapters(vec![
            Box::new(HttpMirrorTransport::new()),
            Box::new(BitTorrentTransport::new()),
            Box::new(HuggingFaceTransport::new()),
            Box::new(ModelScopeTransport::new()),
            Box::new(IpfsTransport::new()),
            Box::new(S3Transport::new()),
            Box::new(GitLfsTransport::new()),
        ])
    }

    pub fn with_adapters(adapters: Vec<Box<dyn SourceTransport>>) -> Self {
        Self {
            adapters,
            scoreboard: SourceScoreboard::new(),
        }
    }

    pub fn scoreboard(&self) -> &SourceScoreboard {
        &self.scoreboard
    }

    /// Attempts to download `req.artifact` from `sources` ranked by the adaptive scoreboard,
    /// verifying each download with `verify_fn` before returning. On transport or integrity
    /// failure, updates the scoreboard (immediately banning corrupt sources) and fails over.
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
        let ordered = self.scoreboard.rank_sources(sources, preferred_kind);

        let mut attempted = 0usize;
        let mut last_error = "no compatible transport adapter found".to_string();

        for locator in ordered {
            let Some(adapter) = self.adapters.iter().find(|a| a.supports(locator)) else {
                continue;
            };
            let source_id = locator_id(locator);
            attempted += 1;
            match adapter
                .download_artifact(locator, req, on_progress.clone())
                .await
            {
                Ok(outcome) => match verify_fn(&req.staging_path) {
                    Ok(()) => {
                        self.scoreboard.record_success(
                            source_id,
                            outcome.bytes_written,
                            outcome.elapsed_ms,
                        );
                        return Ok(outcome);
                    }
                    Err(verify_err) => {
                        self.scoreboard.record_corruption(source_id);
                        tracing::warn!(
                            source = source_id,
                            artifact = req.artifact.path,
                            error = %verify_err,
                            "source delivered corrupted artifact; banning source and failing over"
                        );
                        let _ = std::fs::remove_file(&req.staging_path);
                        last_error =
                            format!("integrity check failed from {source_id}: {verify_err}");
                    }
                },
                Err(err) => {
                    self.scoreboard.record_failure(source_id);
                    tracing::warn!(
                        adapter = adapter.name(),
                        source = source_id,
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

    /// Downloads and verifies multiple shard requests concurrently up to `concurrency` workers.
    pub async fn download_artifacts_parallel<F>(
        self: &Arc<Self>,
        sources: Arc<Vec<SourceLocator>>,
        preferred_kind: Option<String>,
        requests: Vec<DownloadRequest>,
        concurrency: usize,
        verify_fn: Arc<F>,
    ) -> Result<Vec<(DownloadRequest, DownloadOutcome)>, TransportError>
    where
        F: Fn(&Artifact, &std::path::Path) -> Result<(), String> + Send + Sync + 'static,
    {
        let max_concurrent = concurrency.max(1);
        let results: Vec<Result<(DownloadRequest, DownloadOutcome), TransportError>> =
            futures::stream::iter(requests.into_iter().map(|req| {
                let downloader = Arc::clone(self);
                let srcs = Arc::clone(&sources);
                let pref = preferred_kind.clone();
                let verifier = Arc::clone(&verify_fn);
                async move {
                    let art = req.artifact.clone();
                    let outcome = downloader
                        .download_and_verify(&srcs, pref.as_deref(), &req, None, |path| {
                            verifier(&art, path)
                        })
                        .await?;
                    Ok((req, outcome))
                }
            }))
            .buffer_unordered(max_concurrent)
            .collect()
            .await;

        results.into_iter().collect()
    }
}
