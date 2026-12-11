use crate::{
    DownloadOutcome, DownloadRequest, HuggingFaceTransport, ProgressCallback, SourceTransport,
    TransportError,
};
use async_trait::async_trait;
use std::time::Duration;
use wf_schema::SourceLocator;

const DEFAULT_MODELSCOPE_ENDPOINT: &str = "https://modelscope.cn";

/// Resumable HTTP transport for ModelScope repositories.
#[derive(Debug, Clone)]
pub struct ModelScopeTransport {
    client: reqwest::Client,
    max_retries: usize,
}

impl Default for ModelScopeTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl ModelScopeTransport {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .user_agent(concat!("weightforge-ms/", env!("CARGO_PKG_VERSION")))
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
impl SourceTransport for ModelScopeTransport {
    fn name(&self) -> &'static str {
        "modelscope"
    }

    fn supports(&self, locator: &SourceLocator) -> bool {
        matches!(locator, SourceLocator::Modelscope { .. })
    }

    async fn download_artifact(
        &self,
        locator: &SourceLocator,
        req: &DownloadRequest,
        on_progress: Option<ProgressCallback>,
    ) -> Result<DownloadOutcome, TransportError> {
        let SourceLocator::Modelscope {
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
            .unwrap_or(DEFAULT_MODELSCOPE_ENDPOINT)
            .trim_end_matches('/');
        let url = format!(
            "{base}/models/{repo_id}/resolve/{revision}/{}",
            req.artifact.path
        );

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
