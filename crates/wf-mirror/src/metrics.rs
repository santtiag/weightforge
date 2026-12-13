use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

const LATENCY_BUCKETS: [f64; 10] = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0];

/// Zero-dependency lock-free Prometheus 0.0.4 metrics collector for `weightforge-mirror`.
#[derive(Debug)]
pub struct MirrorMetrics {
    started_at: Instant,
    poa_ok: AtomicU64,
    poa_not_found: AtomicU64,
    poa_error: AtomicU64,
    cas_requests_full: AtomicU64,
    cas_requests_partial: AtomicU64,
    cas_bytes_served: AtomicU64,
    http_duration_buckets: [AtomicU64; 10],
    http_duration_count: AtomicU64,
    http_duration_sum_us: AtomicU64,
}

impl Default for MirrorMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl MirrorMetrics {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            poa_ok: AtomicU64::new(0),
            poa_not_found: AtomicU64::new(0),
            poa_error: AtomicU64::new(0),
            cas_requests_full: AtomicU64::new(0),
            cas_requests_partial: AtomicU64::new(0),
            cas_bytes_served: AtomicU64::new(0),
            http_duration_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            http_duration_count: AtomicU64::new(0),
            http_duration_sum_us: AtomicU64::new(0),
        }
    }

    pub fn record_http_duration(&self, duration_secs: f64) {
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

    pub fn record_poa_ok(&self) {
        self.poa_ok.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_poa_not_found(&self) {
        self.poa_not_found.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_poa_error(&self) {
        self.poa_error.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_cas_served(&self, partial: bool, bytes: u64) {
        if partial {
            self.cas_requests_partial.fetch_add(1, Ordering::Relaxed);
        } else {
            self.cas_requests_full.fetch_add(1, Ordering::Relaxed);
        }
        self.cas_bytes_served.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(2048);

        let _ = writeln!(
            out,
            "# HELP weightforge_mirror_poa_challenges_total Proof-of-Availability challenges handled."
        );
        let _ = writeln!(
            out,
            "# TYPE weightforge_mirror_poa_challenges_total counter"
        );
        let _ = writeln!(
            out,
            "weightforge_mirror_poa_challenges_total{{outcome=\"ok\"}} {}",
            self.poa_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "weightforge_mirror_poa_challenges_total{{outcome=\"not_found\"}} {}",
            self.poa_not_found.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "weightforge_mirror_poa_challenges_total{{outcome=\"error\"}} {}",
            self.poa_error.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP weightforge_mirror_cas_requests_total CAS blob download requests served."
        );
        let _ = writeln!(out, "# TYPE weightforge_mirror_cas_requests_total counter");
        let _ = writeln!(
            out,
            "weightforge_mirror_cas_requests_total{{range=\"full\"}} {}",
            self.cas_requests_full.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "weightforge_mirror_cas_requests_total{{range=\"partial\"}} {}",
            self.cas_requests_partial.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP weightforge_mirror_cas_bytes_served_total Total verified CAS bytes transmitted."
        );
        let _ = writeln!(
            out,
            "# TYPE weightforge_mirror_cas_bytes_served_total counter"
        );
        let _ = writeln!(
            out,
            "weightforge_mirror_cas_bytes_served_total {}",
            self.cas_bytes_served.load(Ordering::Relaxed)
        );

        let total_count = self.http_duration_count.load(Ordering::Relaxed);
        let sum_secs = self.http_duration_sum_us.load(Ordering::Relaxed) as f64 / 1_000_000.0;
        let _ = writeln!(
            out,
            "# HELP weightforge_mirror_http_request_duration_seconds Mirror HTTP latency histogram."
        );
        let _ = writeln!(
            out,
            "# TYPE weightforge_mirror_http_request_duration_seconds histogram"
        );
        for (idx, bound) in LATENCY_BUCKETS.iter().enumerate() {
            let count = self.http_duration_buckets[idx].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "weightforge_mirror_http_request_duration_seconds_bucket{{le=\"{bound}\"}} {count}"
            );
        }
        let _ = writeln!(
            out,
            "weightforge_mirror_http_request_duration_seconds_bucket{{le=\"+Inf\"}} {total_count}"
        );
        let _ = writeln!(
            out,
            "weightforge_mirror_http_request_duration_seconds_sum {sum_secs:.6}"
        );
        let _ = writeln!(
            out,
            "weightforge_mirror_http_request_duration_seconds_count {total_count}"
        );

        let _ = writeln!(
            out,
            "# HELP weightforge_mirror_uptime_seconds Mirror process uptime in seconds."
        );
        let _ = writeln!(out, "# TYPE weightforge_mirror_uptime_seconds gauge");
        let _ = writeln!(
            out,
            "weightforge_mirror_uptime_seconds {:.3}",
            self.started_at.elapsed().as_secs_f64()
        );

        out
    }
}
