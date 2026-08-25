//! High-resolution performance metrics collector and statistical analyzer for Secure-MAVLink.

use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Statistical summary of latency/duration samples
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyStats {
    pub sample_count: usize,
    pub min_us: f64,
    pub max_us: f64,
    pub mean_us: f64,
    pub std_dev_us: f64,
    pub p50_us: f64,
    pub p90_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
}

impl LatencyStats {
    /// Compute statistical distribution from a list of durations
    pub fn compute(durations: &[Duration]) -> Option<Self> {
        if durations.is_empty() {
            return None;
        }

        let mut microseconds: Vec<f64> = durations.iter().map(|d| d.as_nanos() as f64 / 1_000.0).collect();
        microseconds.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

        let count = microseconds.len();
        let min_us = microseconds[0];
        let max_us = microseconds[count - 1];

        let sum: f64 = microseconds.iter().sum();
        let mean_us = sum / count as f64;

        let variance: f64 = microseconds
            .iter()
            .map(|&val| {
                let diff = val - mean_us;
                diff * diff
            })
            .sum::<f64>()
            / count as f64;
        let std_dev_us = variance.sqrt();

        let p50_us = percentile(&microseconds, 50.0);
        let p90_us = percentile(&microseconds, 90.0);
        let p95_us = percentile(&microseconds, 95.0);
        let p99_us = percentile(&microseconds, 99.0);

        Some(Self {
            sample_count: count,
            min_us,
            max_us,
            mean_us,
            std_dev_us,
            p50_us,
            p90_us,
            p95_us,
            p99_us,
        })
    }
}

fn percentile(sorted_samples: &[f64], pct: f64) -> f64 {
    if sorted_samples.is_empty() {
        return 0.0;
    }
    let idx = ((pct / 100.0) * (sorted_samples.len() as f64 - 1.0)).round() as usize;
    sorted_samples[idx.min(sorted_samples.len() - 1)]
}

/// Comprehensive Benchmark Summary for a specific Cipher Suite & Scenario
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkReport {
    pub cipher_suite: String,
    pub message_type: String,
    pub plain_payload_bytes: usize,
    pub plain_wire_bytes: usize,
    pub secure_wire_bytes: usize,
    pub security_overhead_bytes: usize,
    pub overhead_percentage: f64,
    pub iterations: usize,
    pub encrypt_stats: LatencyStats,
    pub decrypt_stats: LatencyStats,
    pub total_pipeline_stats: LatencyStats,
    pub throughput_msgs_per_sec: f64,
    pub throughput_kbps: f64,
}

impl BenchmarkReport {
    pub fn print_summary(&self) {
        log::info!("==========================================================================================");
        log::info!(
            " BENCHMARK REPORT: {} | Cipher: {}",
            self.message_type,
            self.cipher_suite
        );
        log::info!("==========================================================================================");
        log::info!(
            " Payload: {} B | Plain Wire: {} B | Secure Wire: {} B | Overhead: +{} B (+{:.2}%)",
            self.plain_payload_bytes,
            self.plain_wire_bytes,
            self.secure_wire_bytes,
            self.security_overhead_bytes,
            self.overhead_percentage
        );
        log::info!(" Iterations: {}", self.iterations);
        log::info!(
            " Encryption Latency (µs) -> Mean: {:.3} | Min: {:.3} | Max: {:.3} | P50: {:.3} | P95: {:.3} | P99: {:.3}",
            self.encrypt_stats.mean_us,
            self.encrypt_stats.min_us,
            self.encrypt_stats.max_us,
            self.encrypt_stats.p50_us,
            self.encrypt_stats.p95_us,
            self.encrypt_stats.p99_us
        );
        log::info!(
            " Decryption Latency (µs) -> Mean: {:.3} | Min: {:.3} | Max: {:.3} | P50: {:.3} | P95: {:.3} | P99: {:.3}",
            self.decrypt_stats.mean_us,
            self.decrypt_stats.min_us,
            self.decrypt_stats.max_us,
            self.decrypt_stats.p50_us,
            self.decrypt_stats.p95_us,
            self.decrypt_stats.p99_us
        );
        log::info!(
            " Full Pipeline Latency (µs) -> Mean: {:.3} | StdDev: {:.3} | P95: {:.3} | P99: {:.3}",
            self.total_pipeline_stats.mean_us,
            self.total_pipeline_stats.std_dev_us,
            self.total_pipeline_stats.p95_us,
            self.total_pipeline_stats.p99_us
        );
        log::info!(
            " Processing Throughput: {:.2} msgs/sec ({:.2} KB/sec)",
            self.throughput_msgs_per_sec,
            self.throughput_kbps
        );
        log::info!("==========================================================================================\n");
    }
}
