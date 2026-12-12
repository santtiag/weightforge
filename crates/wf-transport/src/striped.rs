//! Parallel striped HTTP Range downloader for high-throughput large model shards.

use crate::TransportError;
use futures::StreamExt as _;
use reqwest::header::RANGE;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use tokio::fs::OpenOptions;
use tokio::io::{AsyncSeekExt as _, AsyncWriteExt as _};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripedOutcome {
    pub bytes_written: u64,
    pub stripes_completed: usize,
    pub elapsed_ms: u64,
}

/// Downloads a large artifact by splitting `[0, total_size)` into `stripe_size` byte ranges,
/// fetching stripes concurrently across `urls` (round-robin), and writing each stripe at its exact offset.
pub async fn download_striped_ranges(
    client: &reqwest::Client,
    urls: &[String],
    total_size: u64,
    stripe_size: u64,
    concurrency: usize,
    staging_path: &Path,
) -> Result<StripedOutcome, TransportError> {
    if urls.is_empty() {
        return Err(TransportError::Unavailable {
            source_id: "striped".to_string(),
            reason: "no URLs provided for striped download".to_string(),
        });
    }
    if let Some(parent) = staging_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }

    let started = Instant::now();
    // Pre-allocate destination file to exact total_size
    let init_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(staging_path)
        .await?;
    init_file.set_len(total_size).await?;
    drop(init_file);

    if total_size == 0 {
        return Ok(StripedOutcome {
            bytes_written: 0,
            stripes_completed: 0,
            elapsed_ms: started.elapsed().as_millis() as u64,
        });
    }

    let step = stripe_size.max(1024);
    let mut ranges: Vec<(usize, u64, u64)> = Vec::new();
    let mut offset = 0u64;
    let mut idx = 0usize;
    while offset < total_size {
        let end = (offset + step - 1).min(total_size - 1);
        ranges.push((idx, offset, end));
        offset = end + 1;
        idx += 1;
    }

    let stripe_count = ranges.len();
    let urls_arc = Arc::new(urls.to_vec());
    let path_arc = Arc::new(staging_path.to_path_buf());

    let results: Vec<Result<u64, TransportError>> =
        futures::stream::iter(ranges.into_iter().map(|(i, start, end)| {
            let http = client.clone();
            let urls_ref = Arc::clone(&urls_arc);
            let out_path = Arc::clone(&path_arc);
            async move {
                let url = &urls_ref[i % urls_ref.len()];
                let resp = http
                    .get(url)
                    .header(RANGE, format!("bytes={start}-{end}"))
                    .send()
                    .await?;
                if !resp.status().is_success() {
                    return Err(TransportError::Unavailable {
                        source_id: url.clone(),
                        reason: format!("HTTP {} for stripe {start}-{end}", resp.status()),
                    });
                }
                let bytes = resp.bytes().await?;
                let expected_len = (end - start + 1) as usize;
                if bytes.len() != expected_len {
                    return Err(TransportError::Unavailable {
                        source_id: url.clone(),
                        reason: format!(
                            "stripe {start}-{end} returned {} bytes, expected {expected_len}",
                            bytes.len()
                        ),
                    });
                }

                let mut f = OpenOptions::new()
                    .write(true)
                    .open(out_path.as_ref())
                    .await?;
                f.seek(std::io::SeekFrom::Start(start)).await?;
                f.write_all(&bytes).await?;
                f.flush().await?;
                Ok(expected_len as u64)
            }
        }))
        .buffer_unordered(concurrency.max(1))
        .collect()
        .await;

    let mut total_written = 0u64;
    for r in results {
        total_written += r?;
    }

    Ok(StripedOutcome {
        bytes_written: total_written,
        stripes_completed: stripe_count,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}
