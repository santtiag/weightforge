use crate::{
    DownloadOutcome, DownloadRequest, HuggingFaceTransport, ProgressCallback, SourceTransport,
    TransportError,
};
use async_trait::async_trait;
use librqbit::{AddTorrent, AddTorrentOptions, AddTorrentResponse, Session, SessionOptions};
use std::path::Path;
use std::time::{Duration, Instant};
use wf_schema::SourceLocator;

/// BitTorrent transport backed by pure-Rust `librqbit` (P2P swarm) with BEP 19 WebSeed HTTP Range fallback.
#[derive(Debug, Clone)]
pub struct BitTorrentTransport {
    http_client: reqwest::Client,
    peer_timeout: Duration,
    enable_dht: bool,
}

impl Default for BitTorrentTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl BitTorrentTransport {
    pub fn new() -> Self {
        let http_client = reqwest::Client::builder()
            .user_agent(concat!("weightforge-bt/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(15))
            .build()
            .expect("reqwest client");
        Self {
            http_client,
            peer_timeout: Duration::from_secs(15),
            enable_dht: true,
        }
    }

    /// Configures shorter peer timeout & optional DHT toggle (useful in air-gapped or test networks).
    pub fn with_options(mut self, peer_timeout: Duration, enable_dht: bool) -> Self {
        self.peer_timeout = peer_timeout;
        self.enable_dht = enable_dht;
        self
    }

    async fn try_librqbit_p2p(
        &self,
        source_id: &str,
        magnet_uri: &str,
        req: &DownloadRequest,
    ) -> Result<DownloadOutcome, TransportError> {
        let started = Instant::now();
        let temp_dir = req
            .staging_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(format!("bt-{}", req.artifact.digests.blake3));
        tokio::fs::create_dir_all(&temp_dir).await?;

        let opts = SessionOptions {
            dht: if self.enable_dht {
                Some(Default::default())
            } else {
                None
            },
            persistence: None,
            ..Default::default()
        };

        let session = Session::new_with_opts(temp_dir.clone(), opts)
            .await
            .map_err(|e| TransportError::Unavailable {
                source_id: source_id.to_string(),
                reason: format!("librqbit session init failed: {e}"),
            })?;

        let escaped_path = req.artifact.path.replace('.', "\\.");
        let add_opts = AddTorrentOptions {
            only_files_regex: Some(format!("(^|/){escaped_path}$")),
            overwrite: true,
            ..Default::default()
        };

        let add_fut = session.add_torrent(AddTorrent::from_url(magnet_uri), Some(add_opts));
        let added = tokio::time::timeout(self.peer_timeout, add_fut)
            .await
            .map_err(|_| TransportError::Unavailable {
                source_id: source_id.to_string(),
                reason: format!(
                    "librqbit timed out after {:?} waiting for torrent metadata/peers",
                    self.peer_timeout
                ),
            })?
            .map_err(|e| TransportError::Unavailable {
                source_id: source_id.to_string(),
                reason: format!("librqbit add_torrent failed: {e}"),
            })?;

        let handle = match added {
            AddTorrentResponse::Added(_, h) | AddTorrentResponse::AlreadyManaged(_, h) => h,
            AddTorrentResponse::ListOnly(_) => {
                return Err(TransportError::Unavailable {
                    source_id: source_id.to_string(),
                    reason: "librqbit returned ListOnly response".to_string(),
                });
            }
        };

        tokio::time::timeout(self.peer_timeout, handle.wait_until_completed())
            .await
            .map_err(|_| TransportError::Unavailable {
                source_id: source_id.to_string(),
                reason: format!(
                    "librqbit peer download timed out after {:?}",
                    self.peer_timeout
                ),
            })?
            .map_err(|e| TransportError::Unavailable {
                source_id: source_id.to_string(),
                reason: format!("librqbit transfer failed: {e}"),
            })?;

        let downloaded_file = find_file_in_dir(&temp_dir, &req.artifact.path).ok_or_else(|| {
            TransportError::Unavailable {
                source_id: source_id.to_string(),
                reason: format!(
                    "artifact '{}' not found in librqbit output directory",
                    req.artifact.path
                ),
            }
        })?;

        tokio::fs::copy(&downloaded_file, &req.staging_path).await?;
        let bytes_written = tokio::fs::metadata(&req.staging_path).await?.len();
        let _ = tokio::fs::remove_dir_all(&temp_dir).await;

        Ok(DownloadOutcome {
            bytes_written,
            resumed_from: 0,
            source_id: source_id.to_string(),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }
}

fn find_file_in_dir(root: &Path, expected_rel: &str) -> Option<std::path::PathBuf> {
    let direct = root.join(expected_rel);
    if direct.is_file() {
        return Some(direct);
    }
    let entries = std::fs::read_dir(root).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if let Some(found) = find_file_in_dir(&p, expected_rel) {
                return Some(found);
            }
        } else if p.ends_with(expected_rel) {
            return Some(p);
        }
    }
    None
}

#[async_trait]
impl SourceTransport for BitTorrentTransport {
    fn name(&self) -> &'static str {
        "bittorrent"
    }

    fn supports(&self, locator: &SourceLocator) -> bool {
        matches!(locator, SourceLocator::Bittorrent { .. })
    }

    async fn download_artifact(
        &self,
        locator: &SourceLocator,
        req: &DownloadRequest,
        on_progress: Option<ProgressCallback>,
    ) -> Result<DownloadOutcome, TransportError> {
        let SourceLocator::Bittorrent {
            id,
            magnet_uri,
            webseeds,
            ..
        } = locator
        else {
            return Err(TransportError::UnsupportedSource {
                adapter: self.name(),
            });
        };

        // 1. Try P2P BitTorrent swarm via librqbit when DHT/peer timeout is non-zero
        let mut p2p_error = None;
        if !self.peer_timeout.is_zero() {
            match self.try_librqbit_p2p(id, magnet_uri, req).await {
                Ok(outcome) => return Ok(outcome),
                Err(err) => {
                    tracing::debug!(source = id, error = %err, "librqbit P2P unavailable; checking BEP 19 webseeds");
                    p2p_error = Some(err.to_string());
                }
            }
        }

        // 2. Fallback to BEP 19 HTTP WebSeeds (with resumable Range download)
        let mut last_ws_err = p2p_error.unwrap_or_else(|| "no webseeds configured".to_string());
        for webseed in webseeds {
            let base = webseed.trim_end_matches('/');
            let url = format!("{base}/{}", req.artifact.path);
            match HuggingFaceTransport::download_url_resumable(
                &self.http_client,
                id,
                &url,
                req.artifact.size_bytes,
                &req.staging_path,
                req.auth_token.as_deref(),
                2,
                on_progress.clone(),
            )
            .await
            {
                Ok(outcome) => return Ok(outcome),
                Err(e) => last_ws_err = e.to_string(),
            }
        }

        Err(TransportError::Unavailable {
            source_id: id.clone(),
            reason: last_ws_err,
        })
    }
}
