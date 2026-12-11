use crate::{
    DownloadOutcome, DownloadRequest, ProgressCallback, ProgressEvent, SourceTransport,
    TransportError,
};
use async_trait::async_trait;
use futures::StreamExt as _;
use reqwest::StatusCode;
use reqwest::header::RANGE;
use std::time::{Duration, Instant};
use tokio::fs::OpenOptions;
use tokio::io::AsyncWriteExt as _;
use wf_schema::SourceLocator;

/// S3-compatible (AWS S3, MinIO, Cloudflare R2, Backblaze B2) path-style transport with Range resume.
#[derive(Debug, Clone)]
pub struct S3Transport {
    client: reqwest::Client,
}

impl Default for S3Transport {
    fn default() -> Self {
        Self::new()
    }
}

impl S3Transport {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .user_agent(concat!("weightforge-s3/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(15))
            .build()
            .expect("reqwest client");
        Self { client }
    }
}

#[async_trait]
impl SourceTransport for S3Transport {
    fn name(&self) -> &'static str {
        "s3"
    }

    fn supports(&self, locator: &SourceLocator) -> bool {
        matches!(locator, SourceLocator::S3 { .. })
    }

    async fn download_artifact(
        &self,
        locator: &SourceLocator,
        req: &DownloadRequest,
        on_progress: Option<ProgressCallback>,
    ) -> Result<DownloadOutcome, TransportError> {
        let SourceLocator::S3 {
            id,
            endpoint,
            bucket,
            prefix,
            requester_pays,
            ..
        } = locator
        else {
            return Err(TransportError::UnsupportedSource {
                adapter: self.name(),
            });
        };

        let base = endpoint.trim_end_matches('/');
        let clean_prefix = prefix.trim_matches('/');
        let url = if clean_prefix.is_empty() {
            format!("{base}/{bucket}/{}", req.artifact.path)
        } else {
            format!("{base}/{bucket}/{clean_prefix}/{}", req.artifact.path)
        };

        if let Some(parent) = req.staging_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }

        let started = Instant::now();
        let existing = tokio::fs::metadata(&req.staging_path)
            .await
            .map(|m| m.len())
            .unwrap_or(0);
        let offset = if existing > req.artifact.size_bytes {
            let _ = tokio::fs::remove_file(&req.staging_path).await;
            0
        } else {
            existing
        };

        let mut request = self.client.get(&url);
        if *requester_pays {
            request = request.header("x-amz-request-payer", "requester");
        }
        if offset > 0 && offset < req.artifact.size_bytes {
            request = request.header(RANGE, format!("bytes={offset}-"));
        }

        let resp = request.send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(TransportError::Unavailable {
                source_id: id.clone(),
                reason: format!("HTTP {status} from S3 {url}"),
            });
        }

        let append = status == StatusCode::PARTIAL_CONTENT && offset > 0;
        let mut written = if append { offset } else { 0 };
        let mut file = if append {
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(&req.staging_path)
                .await?
        } else {
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&req.staging_path)
                .await?
        };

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
            resumed_from: if append { offset } else { 0 },
            source_id: id.clone(),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }
}
