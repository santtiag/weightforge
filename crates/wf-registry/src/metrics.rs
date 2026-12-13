use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

const LATENCY_BUCKETS: [f64; 10] = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0];

/// Zero-dependency lock-free Prometheus 0.0.4 metrics collector for `weightforge-registry`.
#[derive(Debug)]
pub struct RegistryMetrics {
    started_at: Instant,
    http_2xx: AtomicU64,
    http_4xx: AtomicU64,
    http_5xx: AtomicU64,
    http_duration_buckets: [AtomicU64; 10],
    http_duration_count: AtomicU64,
    /// Stored as microseconds to avoid floating-point CAS loops.
    http_duration_sum_us: AtomicU64,
    publish_accepted: AtomicU64,
    publish_rejected: AtomicU64,
    publish_denylisted: AtomicU64,
    denylist_blocks: AtomicU64,
    poa_updates: AtomicU64,
    federation_checkpoints: AtomicU64,
}

impl Default for RegistryMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl RegistryMetrics {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            http_2xx: AtomicU64::new(0),
            http_4xx: AtomicU64::new(0),
            http_5xx: AtomicU64::new(0),
            http_duration_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            http_duration_count: AtomicU64::new(0),
            http_duration_sum_us: AtomicU64::new(0),
            publish_accepted: AtomicU64::new(0),
            publish_rejected: AtomicU64::new(0),
            publish_denylisted: AtomicU64::new(0),
            denylist_blocks: AtomicU64::new(0),
            poa_updates: AtomicU64::new(0),
            federation_checkpoints: AtomicU64::new(0),
        }
    }

    pub fn record_http(&self, status_code: u16, duration_secs: f64) {
        if status_code >= 500 {
            self.http_5xx.fetch_add(1, Ordering::Relaxed);
        } else if status_code >= 400 {
            self.http_4xx.fetch_add(1, Ordering::Relaxed);
        } else {
            self.http_2xx.fetch_add(1, Ordering::Relaxed);
        }

        for (idx, bound) in LATENCY_BUCKETS.iter().enumerate() {
            if duration_secs <= *bound {
                self.http_duration_buckets[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.http_duration_count.fetch_add(1, Ordering::Relaxed);
        let micros = (duration_secs * 1_000_000.0).max(0.0) as u64;
        self.http_duration_sum_us
            .fetch_add(micros, Ordering::Relaxed);
    }

    pub fn record_publish_accepted(&self) {
        self.publish_accepted.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_publish_rejected(&self) {
        self.publish_rejected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_denylist_block(&self) {
        self.publish_denylisted.fetch_add(1, Ordering::Relaxed);
        self.denylist_blocks.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_poa_update(&self) {
        self.poa_updates.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_checkpoint(&self) {
        self.federation_checkpoints.fetch_add(1, Ordering::Relaxed);
    }

    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(2048);

        let _ = writeln!(
            out,
            "# HELP weightforge_registry_http_requests_total Total HTTP requests handled by weightforge-registry."
        );
        let _ = writeln!(
            out,
            "# TYPE weightforge_registry_http_requests_total counter"
        );
        let _ = writeln!(
            out,
            "weightforge_registry_http_requests_total{{status_class=\"2xx\"}} {}",
            self.http_2xx.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "weightforge_registry_http_requests_total{{status_class=\"4xx\"}} {}",
            self.http_4xx.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "weightforge_registry_http_requests_total{{status_class=\"5xx\"}} {}",
            self.http_5xx.load(Ordering::Relaxed)
        );

        let total_count = self.http_duration_count.load(Ordering::Relaxed);
        let sum_secs = self.http_duration_sum_us.load(Ordering::Relaxed) as f64 / 1_000_000.0;
        let _ = writeln!(
            out,
            "# HELP weightforge_registry_http_request_duration_seconds HTTP request latency histogram."
        );
        let _ = writeln!(
            out,
            "# TYPE weightforge_registry_http_request_duration_seconds histogram"
        );
        for (idx, bound) in LATENCY_BUCKETS.iter().enumerate() {
            let count = self.http_duration_buckets[idx].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "weightforge_registry_http_request_duration_seconds_bucket{{le=\"{bound}\"}} {count}"
            );
        }
        let _ = writeln!(
            out,
            "weightforge_registry_http_request_duration_seconds_bucket{{le=\"+Inf\"}} {total_count}"
        );
        let _ = writeln!(
            out,
            "weightforge_registry_http_request_duration_seconds_sum {sum_secs:.6}"
        );
        let _ = writeln!(
            out,
            "weightforge_registry_http_request_duration_seconds_count {total_count}"
        );

        let _ = writeln!(
            out,
            "# HELP weightforge_registry_publishes_total Release publication outcomes."
        );
        let _ = writeln!(out, "# TYPE weightforge_registry_publishes_total counter");
        let _ = writeln!(
            out,
            "weightforge_registry_publishes_total{{outcome=\"accepted\"}} {}",
            self.publish_accepted.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "weightforge_registry_publishes_total{{outcome=\"rejected\"}} {}",
            self.publish_rejected.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "weightforge_registry_publishes_total{{outcome=\"denylisted\"}} {}",
            self.publish_denylisted.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP weightforge_registry_denylist_blocks_total Releases blocked with HTTP 451 by signed denylist."
        );
        let _ = writeln!(
            out,
            "# TYPE weightforge_registry_denylist_blocks_total counter"
        );
        let _ = writeln!(
            out,
            "weightforge_registry_denylist_blocks_total {}",
            self.denylist_blocks.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP weightforge_registry_poa_updates_total Mirror Proof-of-Availability updates recorded."
        );
        let _ = writeln!(out, "# TYPE weightforge_registry_poa_updates_total counter");
        let _ = writeln!(
            out,
            "weightforge_registry_poa_updates_total {}",
            self.poa_updates.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP weightforge_registry_federation_checkpoints_total Signed transparency checkpoints served."
        );
        let _ = writeln!(
            out,
            "# TYPE weightforge_registry_federation_checkpoints_total counter"
        );
        let _ = writeln!(
            out,
            "weightforge_registry_federation_checkpoints_total {}",
            self.federation_checkpoints.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP weightforge_registry_uptime_seconds Process uptime in seconds."
        );
        let _ = writeln!(out, "# TYPE weightforge_registry_uptime_seconds gauge");
        let _ = writeln!(
            out,
            "weightforge_registry_uptime_seconds {:.3}",
            self.started_at.elapsed().as_secs_f64()
        );

        out
    }
}
