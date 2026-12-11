use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use wf_schema::SourceLocator;

#[derive(Debug, Clone, Default)]
pub struct SourceStats {
    pub successes: u64,
    pub failures: u64,
    pub corruption_strikes: u64,
    pub ewma_throughput_bps: f64,
    pub ewma_rtt_ms: f64,
}

/// Thread-safe adaptive source ranker tracking throughput, latency, reliability, and corruption bans.
#[derive(Debug, Clone, Default)]
pub struct SourceScoreboard {
    inner: Arc<RwLock<HashMap<String, SourceStats>>>,
}

impl SourceScoreboard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_success(&self, source_id: &str, bytes: u64, elapsed_ms: u64) {
        let mut map = self.inner.write().expect("scoreboard lock");
        let entry = map.entry(source_id.to_string()).or_default();
        entry.successes += 1;

        let secs = (elapsed_ms.max(1) as f64) / 1000.0;
        let bps = (bytes as f64) / secs;
        let rtt = elapsed_ms as f64;

        if entry.ewma_throughput_bps == 0.0 {
            entry.ewma_throughput_bps = bps;
            entry.ewma_rtt_ms = rtt;
        } else {
            entry.ewma_throughput_bps = 0.3 * bps + 0.7 * entry.ewma_throughput_bps;
            entry.ewma_rtt_ms = 0.3 * rtt + 0.7 * entry.ewma_rtt_ms;
        }
    }

    pub fn record_failure(&self, source_id: &str) {
        let mut map = self.inner.write().expect("scoreboard lock");
        let entry = map.entry(source_id.to_string()).or_default();
        entry.failures += 1;
    }

    /// Records a cryptographic integrity violation, immediately banning/quarantining the source.
    pub fn record_corruption(&self, source_id: &str) {
        let mut map = self.inner.write().expect("scoreboard lock");
        let entry = map.entry(source_id.to_string()).or_default();
        entry.corruption_strikes += 1;
    }

    pub fn is_banned(&self, source_id: &str) -> bool {
        let map = self.inner.read().expect("scoreboard lock");
        map.get(source_id)
            .map(|s| s.corruption_strikes > 0)
            .unwrap_or(false)
    }

    pub fn stats(&self, source_id: &str) -> Option<SourceStats> {
        let map = self.inner.read().expect("scoreboard lock");
        map.get(source_id).cloned()
    }

    /// Computes a higher-is-better composite score for `locator`.
    pub fn score(&self, locator: &SourceLocator, preferred_kind: Option<&str>) -> f64 {
        let id = locator_id(locator);
        let map = self.inner.read().expect("scoreboard lock");
        let stats = map.get(id);

        if let Some(s) = stats {
            if s.corruption_strikes > 0 {
                return -1_000_000.0 - (s.corruption_strikes as f64 * 1000.0);
            }
        }

        let mut score = base_transport_score(locator, preferred_kind);

        if let Some(s) = stats {
            let total = (s.successes + s.failures).max(1) as f64;
            let reliability = (s.successes as f64) / total;
            let mbps = s.ewma_throughput_bps / 1_000_000.0;
            let latency_penalty = (s.ewma_rtt_ms / 500.0).min(50.0);

            score += reliability * 40.0;
            score += mbps.min(100.0);
            score -= latency_penalty;
            score -= (s.failures as f64) * 15.0;
        }

        score
    }

    /// Orders candidate sources from highest score to lowest, filtering out banned sources when
    /// at least one non-banned source is available.
    pub fn rank_sources<'a>(
        &self,
        sources: &'a [SourceLocator],
        preferred_kind: Option<&str>,
    ) -> Vec<&'a SourceLocator> {
        let mut ranked: Vec<(&SourceLocator, f64, bool)> = sources
            .iter()
            .map(|s| {
                let id = locator_id(s);
                (s, self.score(s, preferred_kind), self.is_banned(id))
            })
            .collect();

        ranked.sort_by(|a, b| b.1.total_cmp(&a.1));

        let has_non_banned = ranked.iter().any(|(_, _, banned)| !banned);
        if has_non_banned {
            ranked
                .into_iter()
                .filter(|(_, _, banned)| !banned)
                .map(|(s, _, _)| s)
                .collect()
        } else {
            ranked.into_iter().map(|(s, _, _)| s).collect()
        }
    }
}

pub fn locator_id(locator: &SourceLocator) -> &str {
    match locator {
        SourceLocator::Huggingface { id, .. }
        | SourceLocator::Modelscope { id, .. }
        | SourceLocator::Bittorrent { id, .. }
        | SourceLocator::Ipfs { id, .. }
        | SourceLocator::HttpMirror { id, .. }
        | SourceLocator::S3 { id, .. }
        | SourceLocator::GitLfs { id, .. } => id,
    }
}

pub fn locator_kind(locator: &SourceLocator) -> &'static str {
    match locator {
        SourceLocator::Huggingface { .. } => "huggingface",
        SourceLocator::Modelscope { .. } => "modelscope",
        SourceLocator::Bittorrent { .. } => "bittorrent",
        SourceLocator::Ipfs { .. } => "ipfs",
        SourceLocator::HttpMirror { .. } => "http_mirror",
        SourceLocator::S3 { .. } => "s3",
        SourceLocator::GitLfs { .. } => "git_lfs",
    }
}

fn base_transport_score(locator: &SourceLocator, preferred_kind: Option<&str>) -> f64 {
    if preferred_kind == Some(locator_kind(locator)) {
        return 500.0;
    }
    match locator {
        SourceLocator::HttpMirror { .. } => 100.0,
        SourceLocator::Bittorrent { .. } => 90.0,
        SourceLocator::Huggingface { .. } => 80.0,
        SourceLocator::Ipfs { .. } => 70.0,
        SourceLocator::S3 { .. } => 65.0,
        SourceLocator::Modelscope { .. } => 60.0,
        SourceLocator::GitLfs { .. } => 50.0,
    }
}
