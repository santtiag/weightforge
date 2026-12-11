use serde::Deserialize;
use std::time::Duration;

/// Optional IPFS Kubo HTTP RPC client for pinning immutable signed manifests.
#[derive(Debug, Clone)]
pub struct IpfsClient {
    api_url: String,
    client: reqwest::Client,
}

#[derive(Debug, Deserialize)]
struct IpfsAddResponse {
    #[serde(rename = "Hash")]
    hash: String,
}

impl IpfsClient {
    pub fn new(api_url: String) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("ipfs reqwest client");
        Self {
            api_url: api_url.trim_end_matches('/').to_string(),
            client,
        }
    }

    pub async fn is_connected(&self) -> bool {
        let url = format!("{}/api/v0/id", self.api_url);
        self.client
            .post(url)
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
    }

    /// Pins raw bytes as a CIDv1 block on Kubo. Returns `None` if Kubo is unreachable.
    pub async fn pin_bytes(&self, payload: &[u8]) -> Option<String> {
        let url = format!("{}/api/v0/add?cid-version=1&pin=true", self.api_url);
        let boundary = "----weightforge-ipfs-boundary";
        let mut body = Vec::with_capacity(payload.len() + 256);
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"manifest.json\"\r\nContent-Type: application/json\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(payload);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let resp = self
            .client
            .post(url)
            .header(
                reqwest::header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(body)
            .send()
            .await
            .ok()?;

        if !resp.status().is_success() {
            return None;
        }
        let parsed: IpfsAddResponse = resp.json().await.ok()?;
        Some(parsed.hash)
    }
}
