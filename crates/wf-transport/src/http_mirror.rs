use crate::{
    DownloadOutcome, DownloadRequest, HuggingFaceTransport, ProgressCallback, SourceTransport,
    TransportError,
};
use async_trait::async_trait;
use std::time::Duration;
use wf_schema::{MirrorLayout, SourceLocator};

/// Transport for community and private HTTP mirrors supporting CAS (`blake3`, `sha256`) or path-tree layouts.
#[derive(Debug, Clone)]
pub struct HttpMirrorTransport {
    client: reqwest::Client,
    max_retries: usize,
}

impl Default for HttpMirrorTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpMirrorTransport {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .user_agent(concat!("weightforge-mirror/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(15))
            .build()
            .expect("reqwest client");
        Self {
            client,
            max_retries: 3,
        }
    }
}

#[async_trait]
impl SourceTransport for HttpMirrorTransport {
    fn name(&self) -> &'static str {
        "http_mirror"
    }

    fn supports(&self, locator: &SourceLocator) -> bool {
        matches!(locator, SourceLocator::HttpMirror { .. })
    }

    async fn download_artifact(
        &self,
        locator: &SourceLocator,
        req: &DownloadRequest,
        on_progress: Option<ProgressCallback>,
    ) -> Result<DownloadOutcome, TransportError> {
        let SourceLocator::HttpMirror {
            id,
            base_url,
            layout,
            supports_range,
            ..
        } = locator
        else {
            return Err(TransportError::UnsupportedSource {
                adapter: self.name(),
            });
        };

        let base = base_url.trim_end_matches('/');
        let url = match layout {
            MirrorLayout::CasBlake3 => {
                let d = &req.artifact.digests.blake3;
                format!("{base}/{}/{d}", &d[..2])
            }
            MirrorLayout::CasSha256 => {
                let d = &req.artifact.digests.sha256;
                format!("{base}/{}/{d}", &d[..2])
            }
            MirrorLayout::PathTree => format!("{base}/{}", req.artifact.path),
        };

        if !*supports_range && req.staging_path.exists() {
            let _ = tokio::fs::remove_file(&req.staging_path).await;
        }

        HuggingFaceTransport::download_url_resumable(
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
