use crate::{
    DownloadOutcome, DownloadRequest, ProgressCallback, ProgressEvent, SourceTransport,
    TransportError,
};
use async_trait::async_trait;
use futures::StreamExt as _;
use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, RANGE};
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::fs::OpenOptions;
use tokio::io::AsyncWriteExt as _;
use wf_schema::SourceLocator;

const DEFAULT_HF_ENDPOINT: &str = "https://huggingface.co";
const MAX_RETRIES: usize = 3;

/// Resumable HTTP/LFS transport for Hugging Face repositories (and compatible mirrors).
#[derive(Debug, Clone)]
pub struct HuggingFaceTransport {
    client: reqwest::Client,
    max_retries: usize,
}

impl Default for HuggingFaceTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl HuggingFaceTransport {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .user_agent(concat!("weightforge/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(15))
            .build()
            .expect("reqwest client");
        Self {
            client,
            max_retries: MAX_RETRIES,
        }
    }

    pub fn with_retries(mut self, max_retries: usize) -> Self {
        self.max_retries = max_retries;
        self
    }

    /// Streams a URL to `staging_path` with HTTP `Range: bytes=<offset>-` resume and bounded retry.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn download_url_resumable(
        client: &reqwest::Client,
        source_id: &str,
        url: &str,
        expected_size: u64,
        staging_path: &Path,
        auth_token: Option<&str>,
        max_retries: usize,
        on_progress: Option<ProgressCallback>,
    ) -> Result<DownloadOutcome, TransportError> {
        if let Some(parent) = staging_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }

        let started = Instant::now();
        let initial_existing = existing_file_len(staging_path, expected_size).await?;
        if initial_existing == expected_size && expected_size > 0 {
            if let Some(cb) = &on_progress {
                cb(ProgressEvent {
                    bytes_written: expected_size,
                    total_bytes: expected_size,
                });
            }
            return Ok(DownloadOutcome {
                bytes_written: expected_size,
                resumed_from: expected_size,
                source_id: source_id.to_string(),
                elapsed_ms: started.elapsed().as_millis() as u64,
            });
        }

        let mut last_err = String::new();
        for attempt in 0..=max_retries {
            let offset = existing_file_len(staging_path, expected_size).await?;
            let mut request = client.get(url);
            if let Some(tok) = auth_token {
                request = request.header(AUTHORIZATION, format!("Bearer {tok}"));
            }
            if offset > 0 {
                request = request.header(RANGE, format!("bytes={offset}-"));
            }

            let resp = match request.send().await {
                Ok(r) => r,
                Err(e) => {
                    last_err = e.to_string();
                    if attempt < max_retries {
                        tokio::time::sleep(Duration::from_millis(150 * (attempt as u64 + 1))).await;
                        continue;
                    }
                    return Err(TransportError::Unavailable {
                        source_id: source_id.to_string(),
                        reason: last_err,
                    });
                }
            };

            let status = resp.status();
            if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
                last_err = format!("HTTP {status} from {url}");
                if attempt < max_retries {
                    tokio::time::sleep(Duration::from_millis(200 * (attempt as u64 + 1))).await;
                    continue;
                }
                return Err(TransportError::Unavailable {
                    source_id: source_id.to_string(),
                    reason: last_err,
                });
            }

            if status == StatusCode::RANGE_NOT_SATISFIABLE {
                // Local .part is out of sync; truncate and restart from 0
                let _ = tokio::fs::remove_file(staging_path).await;
                last_err = format!("HTTP 416 Range Not Satisfiable from {url}");
                if attempt < max_retries {
                    continue;
                }
                return Err(TransportError::Unavailable {
                    source_id: source_id.to_string(),
                    reason: last_err,
                });
            }

            if !status.is_success() {
                return Err(TransportError::Unavailable {
                    source_id: source_id.to_string(),
                    reason: format!("HTTP {status} from {url}"),
                });
            }

            let append_mode = status == StatusCode::PARTIAL_CONTENT && offset > 0;
            let mut written = if append_mode { offset } else { 0 };

            let mut file = if append_mode {
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(staging_path)
                    .await?
            } else {
                OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(staging_path)
                    .await?
            };

            let mut stream = resp.bytes_stream();
            let mut stream_error = None;
            while let Some(chunk_res) = stream.next().await {
                match chunk_res {
                    Ok(chunk) => {
                        file.write_all(&chunk).await?;
                        written += chunk.len() as u64;
                        if let Some(cb) = &on_progress {
                            cb(ProgressEvent {
                                bytes_written: written,
                                total_bytes: expected_size,
                            });
                        }
                    }
                    Err(e) => {
                        stream_error = Some(e.to_string());
                        break;
                    }
                }
            }
            file.flush().await?;
            drop(file);

            if let Some(err_msg) = stream_error {
                last_err =
                    format!("stream interrupted at {written}/{expected_size} bytes: {err_msg}");
                if attempt < max_retries {
                    tokio::time::sleep(Duration::from_millis(150 * (attempt as u64 + 1))).await;
                    continue;
                }
                return Err(TransportError::Unavailable {
                    source_id: source_id.to_string(),
                    reason: last_err,
                });
            }

            if written < expected_size {
                last_err = format!("truncated response: received {written}/{expected_size} bytes");
                if attempt < max_retries {
                    tokio::time::sleep(Duration::from_millis(100 * (attempt as u64 + 1))).await;
                    continue;
                }
                return Err(TransportError::Unavailable {
                    source_id: source_id.to_string(),
                    reason: last_err,
                });
            }

            return Ok(DownloadOutcome {
                bytes_written: written,
                resumed_from: initial_existing,
                source_id: source_id.to_string(),
                elapsed_ms: started.elapsed().as_millis() as u64,
            });
        }

        Err(TransportError::Unavailable {
            source_id: source_id.to_string(),
            reason: last_err,
        })
    }
}

async fn existing_file_len(path: &Path, expected_size: u64) -> Result<u64, TransportError> {
    match tokio::fs::metadata(path).await {
        Ok(meta) => {
            let len = meta.len();
            if len > expected_size {
                let _ = tokio::fs::remove_file(path).await;
                Ok(0)
            } else {
                Ok(len)
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(TransportError::Io(e)),
    }
}

#[async_trait]
impl SourceTransport for HuggingFaceTransport {
    fn name(&self) -> &'static str {
        "huggingface"
    }

    fn supports(&self, locator: &SourceLocator) -> bool {
        matches!(locator, SourceLocator::Huggingface { .. })
    }

    async fn download_artifact(
        &self,
        locator: &SourceLocator,
        req: &DownloadRequest,
        on_progress: Option<ProgressCallback>,
    ) -> Result<DownloadOutcome, TransportError> {
        let SourceLocator::Huggingface {
            id,
            repo_id,
            revision,
            endpoint,
        } = locator
        else {
            return Err(TransportError::UnsupportedSource {
                adapter: self.name(),
            });
        };

        let base = endpoint
            .as_deref()
            .unwrap_or(DEFAULT_HF_ENDPOINT)
            .trim_end_matches('/');
        let url = format!("{base}/{repo_id}/resolve/{revision}/{}", req.artifact.path);

        Self::download_url_resumable(
            &self.client,
            id,
            &url,
            req.artifact.size_bytes,
            &req.staging_path,
            req.auth_token.as_deref(),
            self.max_retries,
            on_progress,
        )
        .await
    }
}
