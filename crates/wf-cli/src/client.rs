use serde::Deserialize;
use wf_schema::DsseEnvelopeV1;

#[derive(Debug, Clone)]
pub struct RegistryClient {
    base_url: String,
    http: reqwest::Client,
}

#[derive(Debug, Deserialize)]
pub struct SearchResponse {
    pub items: Vec<ModelSummary>,
}

#[derive(Debug, Deserialize)]
pub struct ModelSummary {
    pub namespace: String,
    pub name: String,
    pub latest_version: String,
    pub latest_digest: String,
    pub license_spdx: String,
    pub license_category: String,
    pub parameter_count: u64,
    pub formats: Vec<String>,
    pub trust_tier: String,
}

#[derive(Debug, Deserialize)]
pub struct PublishReleaseResponse {
    pub manifest_digest: String,
    pub ipfs_cid: Option<String>,
    pub log_index: i64,
}

#[derive(Debug, Deserialize)]
pub struct ReleaseResolution {
    pub manifest_digest: String,
    pub trust_tier: String,
    pub ipfs_cid: Option<String>,
    pub envelope: DsseEnvelopeV1,
}

#[derive(Debug, Deserialize)]
pub struct SourcesResponse {
    pub manifest_digest: String,
    pub bundles: Vec<DsseEnvelopeV1>,
}

#[derive(Debug, Deserialize)]
pub struct ModelDetail {
    pub namespace: String,
    pub name: String,
    pub releases: Vec<ReleaseListItem>,
}

#[derive(Debug, Deserialize)]
pub struct ReleaseListItem {
    pub version: String,
    pub manifest_digest: String,
    pub created_at: String,
    pub total_size_bytes: u64,
}

impl RegistryClient {
    pub fn new(base_url: &str) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            http: reqwest::Client::builder()
                .user_agent(concat!("weightforge-cli/", env!("CARGO_PKG_VERSION")))
                .build()
                .expect("reqwest client"),
        }
    }

    pub async fn put_trust(
        &self,
        namespace: &str,
        envelope: &DsseEnvelopeV1,
    ) -> Result<(), String> {
        let url = format!("{}/v1/namespaces/{namespace}/trust", self.base_url);
        let resp = self
            .http
            .put(&url)
            .json(envelope)
            .send()
            .await
            .map_err(|e| format!("request failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("PUT {url} failed ({status}): {text}"));
        }
        Ok(())
    }

    pub async fn get_trust(&self, namespace: &str) -> Result<Option<DsseEnvelopeV1>, String> {
        let url = format!("{}/v1/namespaces/{namespace}/trust", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("request failed: {e}"))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("GET {url} failed ({status}): {text}"));
        }
        let env = resp
            .json::<DsseEnvelopeV1>()
            .await
            .map_err(|e| format!("invalid trust response: {e}"))?;
        Ok(Some(env))
    }

    pub async fn publish_release(
        &self,
        namespace: &str,
        name: &str,
        envelope: &DsseEnvelopeV1,
    ) -> Result<PublishReleaseResponse, String> {
        let url = format!("{}/v1/models/{namespace}/{name}/releases", self.base_url);
        let resp = self
            .http
            .post(&url)
            .json(envelope)
            .send()
            .await
            .map_err(|e| format!("request failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("POST {url} failed ({status}): {text}"));
        }
        resp.json::<PublishReleaseResponse>()
            .await
            .map_err(|e| format!("invalid publish response: {e}"))
    }

    pub async fn submit_sources(
        &self,
        digest: &str,
        envelope: &DsseEnvelopeV1,
    ) -> Result<(), String> {
        let url = format!("{}/v1/sources/{digest}", self.base_url);
        let resp = self
            .http
            .post(&url)
            .json(envelope)
            .send()
            .await
            .map_err(|e| format!("request failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("POST {url} failed ({status}): {text}"));
        }
        Ok(())
    }

    pub async fn get_sources(&self, digest: &str) -> Result<SourcesResponse, String> {
        let url = format!("{}/v1/sources/{digest}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("request failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("GET {url} failed ({status}): {text}"));
        }
        resp.json::<SourcesResponse>()
            .await
            .map_err(|e| format!("invalid sources response: {e}"))
    }

    pub async fn search(
        &self,
        query: Option<&str>,
        namespace: Option<&str>,
        license_category: Option<&str>,
        format: Option<&str>,
        runtime: Option<&str>,
        safe_only: bool,
    ) -> Result<SearchResponse, String> {
        let mut params: Vec<(&str, String)> = Vec::new();
        if let Some(q) = query {
            params.push(("q", q.to_string()));
        }
        if let Some(ns) = namespace {
            params.push(("namespace", ns.to_string()));
        }
        if let Some(lc) = license_category {
            params.push(("license_category", lc.to_string()));
        }
        if let Some(f) = format {
            params.push(("format", f.to_string()));
        }
        if let Some(r) = runtime {
            params.push(("runtime", r.to_string()));
        }
        if safe_only {
            params.push(("safe_only", "true".to_string()));
        }

        let url = format!("{}/v1/models", self.base_url);
        let resp = self
            .http
            .get(&url)
            .query(&params)
            .send()
            .await
            .map_err(|e| format!("request failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("GET {url} failed ({status}): {text}"));
        }
        resp.json::<SearchResponse>()
            .await
            .map_err(|e| format!("invalid search response: {e}"))
    }

    pub async fn get_model_detail(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<ModelDetail, String> {
        let url = format!("{}/v1/models/{namespace}/{name}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("request failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("GET {url} failed ({status}): {text}"));
        }
        resp.json::<ModelDetail>()
            .await
            .map_err(|e| format!("invalid model detail response: {e}"))
    }

    pub async fn get_release(
        &self,
        namespace: &str,
        name: &str,
        version: &str,
    ) -> Result<ReleaseResolution, String> {
        let url = format!(
            "{}/v1/models/{namespace}/{name}/releases/{version}",
            self.base_url
        );
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("request failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("GET {url} failed ({status}): {text}"));
        }
        resp.json::<ReleaseResolution>()
            .await
            .map_err(|e| format!("invalid release response: {e}"))
    }

    pub async fn get_manifest_by_digest(&self, digest: &str) -> Result<DsseEnvelopeV1, String> {
        let url = format!("{}/v1/manifests/{digest}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("request failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("GET {url} failed ({status}): {text}"));
        }
        resp.json::<DsseEnvelopeV1>()
            .await
            .map_err(|e| format!("invalid manifest response: {e}"))
    }
}
