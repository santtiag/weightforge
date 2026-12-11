use crate::{
    DownloadOutcome, DownloadRequest, HuggingFaceTransport, ProgressCallback, SourceTransport,
    TransportError,
};
use async_trait::async_trait;
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;
use wf_schema::SourceLocator;

const LFS_MEDIA_TYPE: &str = "application/vnd.git-lfs+json";

#[derive(Debug, Serialize)]
struct LfsBatchRequest<'a> {
    operation: &'a str,
    transfers: [&'a str; 1],
    objects: [LfsObjectSpec<'a>; 1],
}

#[derive(Debug, Serialize)]
struct LfsObjectSpec<'a> {
    oid: &'a str,
    size: u64,
}

#[derive(Debug, Deserialize)]
struct LfsBatchResponse {
    objects: Vec<LfsObjectResp>,
}

#[derive(Debug, Deserialize)]
struct LfsObjectResp {
    actions: Option<LfsActions>,
}

#[derive(Debug, Deserialize)]
struct LfsActions {
    download: Option<LfsDownloadAction>,
}

#[derive(Debug, Deserialize)]
struct LfsDownloadAction {
    href: String,
    #[serde(default)]
    header: HashMap<String, String>,
}

/// Git LFS transport implementing the Git LFS Batch API (`POST /info/lfs/objects/batch`)
/// with fallback to raw commit file retrieval for non-LFS metadata files.
#[derive(Debug, Clone)]
pub struct GitLfsTransport {
    client: reqwest::Client,
}

impl Default for GitLfsTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl GitLfsTransport {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .user_agent(concat!("weightforge-lfs/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(15))
            .build()
            .expect("reqwest client");
        Self { client }
    }
}

#[async_trait]
impl SourceTransport for GitLfsTransport {
    fn name(&self) -> &'static str {
        "git_lfs"
    }

    fn supports(&self, locator: &SourceLocator) -> bool {
        matches!(locator, SourceLocator::GitLfs { .. })
    }

    async fn download_artifact(
        &self,
        locator: &SourceLocator,
        req: &DownloadRequest,
        on_progress: Option<ProgressCallback>,
    ) -> Result<DownloadOutcome, TransportError> {
        let SourceLocator::GitLfs {
            id,
            repo_url,
            commit_sha,
        } = locator
        else {
            return Err(TransportError::UnsupportedSource {
                adapter: self.name(),
            });
        };

        let base = repo_url.trim_end_matches('/');
        let batch_url = format!("{base}/info/lfs/objects/batch");

        let body = LfsBatchRequest {
            operation: "download",
            transfers: ["basic"],
            objects: [LfsObjectSpec {
                oid: &req.artifact.digests.sha256,
                size: req.artifact.size_bytes,
            }],
        };

        // 1. Try Git LFS Batch API
        if let Ok(resp) = self
            .client
            .post(&batch_url)
            .header(ACCEPT, LFS_MEDIA_TYPE)
            .header(CONTENT_TYPE, LFS_MEDIA_TYPE)
            .json(&body)
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(parsed) = resp.json::<LfsBatchResponse>().await {
                    if let Some(download) = parsed
                        .objects
                        .into_iter()
                        .next()
                        .and_then(|o| o.actions)
                        .and_then(|a| a.download)
                    {
                        let auth_from_lfs = download
                            .header
                            .get("Authorization")
                            .and_then(|v| v.strip_prefix("Bearer "))
                            .map(String::from);
                        return HuggingFaceTransport::download_url_resumable(
                            &self.client,
                            id,
                            &download.href,
                            req.artifact.size_bytes,
                            &req.staging_path,
                            auth_from_lfs.as_deref().or(req.auth_token.as_deref()),
                            2,
                            on_progress,
                        )
                        .await;
                    }
                }
            }
        }

        // 2. Fallback to raw git file URL for non-LFS text/config files
        let raw_url = format!(
            "{}/raw/{commit_sha}/{}",
            base.trim_end_matches(".git"),
            req.artifact.path
        );
        HuggingFaceTransport::download_url_resumable(
            &self.client,
            id,
            &raw_url,
            req.artifact.size_bytes,
            &req.staging_path,
            req.auth_token.as_deref(),
            2,
            on_progress,
        )
        .await
    }
}
