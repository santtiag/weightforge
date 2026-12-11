use crate::{
    DownloadOutcome, DownloadRequest, ProgressCallback, ProgressEvent, SourceTransport,
    TransportError,
};
use async_trait::async_trait;
use futures::StreamExt as _;
use reqwest::header::ACCEPT;
use std::time::{Duration, Instant};
use tokio::fs::OpenOptions;
use tokio::io::AsyncWriteExt as _;
use wf_schema::SourceLocator;

/// IPFS Trustless Gateway (IPIP-402) transport with multi-gateway failover.
///
/// Prefers raw verified block retrieval (`/ipfs/<artifact_cid>?format=raw`) when `ipfs_cidv1`
/// is present on the artifact, falling back to `/ipfs/<root_cid>/<artifact_path>`.
#[derive(Debug, Clone)]
pub struct IpfsTransport {
    client: reqwest::Client,
}

impl Default for IpfsTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl IpfsTransport {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .user_agent(concat!("weightforge-ipfs/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(15))
            .build()
            .expect("reqwest client");
        Self { client }
    }

    async fn fetch_url(
        &self,
        source_id: &str,
        url: &str,
        accept: Option<&str>,
        req: &DownloadRequest,
        on_progress: Option<ProgressCallback>,
    ) -> Result<DownloadOutcome, TransportError> {
        let started = Instant::now();
        let mut request = self.client.get(url);
        if let Some(a) = accept {
            request = request.header(ACCEPT, a);
        }
        let resp = request.send().await?;
        if !resp.status().is_success() {
            return Err(TransportError::Unavailable {
                source_id: source_id.to_string(),
                reason: format!("HTTP {} from {url}", resp.status()),
            });
        }

        if let Some(parent) = req.staging_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&req.staging_path)
            .await?;

        let mut written = 0u64;
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let bytes = chunk?;
            file.write_all(&bytes).await?;
            written += bytes.len() as u64;
            if let Some(cb) = &on_progress {
                cb(ProgressEvent {
                    bytes_written: written,
                    total_bytes: req.artifact.size_bytes,
                });
            }
        }
        file.flush().await?;

        Ok(DownloadOutcome {
            bytes_written: written,
            resumed_from: 0,
            source_id: source_id.to_string(),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }
}

#[async_trait]
impl SourceTransport for IpfsTransport {
    fn name(&self) -> &'static str {
        "ipfs"
    }

    fn supports(&self, locator: &SourceLocator) -> bool {
        matches!(locator, SourceLocator::Ipfs { .. })
    }

    async fn download_artifact(
        &self,
        locator: &SourceLocator,
        req: &DownloadRequest,
        on_progress: Option<ProgressCallback>,
    ) -> Result<DownloadOutcome, TransportError> {
        let SourceLocator::Ipfs {
            id,
            root_cidv1,
            gateways,
        } = locator
        else {
            return Err(TransportError::UnsupportedSource {
                adapter: self.name(),
            });
        };

        if gateways.is_empty() {
            return Err(TransportError::Unavailable {
                source_id: id.clone(),
                reason: "no IPFS gateways configured".to_string(),
            });
        }

        let mut last_err = String::new();
        for gw in gateways {
            let base = gw.trim_end_matches('/');

            // 1. Trustless raw block retrieval if artifact has its own CIDv1
            if let Some(cid) = &req.artifact.digests.ipfs_cidv1 {
                let raw_url = format!("{base}/ipfs/{cid}?format=raw");
                match self
                    .fetch_url(
                        id,
                        &raw_url,
                        Some("application/vnd.ipld.raw"),
                        req,
                        on_progress.clone(),
                    )
                    .await
                {
                    Ok(out) => return Ok(out),
                    Err(e) => {
                        tracing::debug!(source = id, url = %raw_url, error = %e, "IPFS raw block fetch failed, trying root CID path");
                    }
                }
            }

            // 2. Fallback to root CID directory path
            let path_url = format!("{base}/ipfs/{root_cidv1}/{}", req.artifact.path);
            match self
                .fetch_url(id, &path_url, None, req, on_progress.clone())
                .await
            {
                Ok(out) => return Ok(out),
                Err(e) => last_err = e.to_string(),
            }
        }

        Err(TransportError::Unavailable {
            source_id: id.clone(),
            reason: last_err,
        })
    }
}
