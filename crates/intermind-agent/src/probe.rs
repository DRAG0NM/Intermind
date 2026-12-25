//! Adaptive baseline (15s) / burst (1-2s) sampling state machine and host collector.
//!
//! Uses Linux `/proc` filesystem directly when available, with deterministic
//! cross-platform fallback so development and CI tests run cleanly everywhere.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::protocol::{BurstProcessSample, InventorySnapshot, KeyValue, ProcessEntry, TelemetryDeltaFrame};

pub const DEFAULT_BASELINE_INTERVAL: Duration = Duration::from_secs(15);
pub const MIN_BURST_INTERVAL: Duration = Duration::from_secs(1);
pub const MAX_BURST_INTERVAL: Duration = Duration::from_secs(2);
pub const DEFAULT_COOLDOWN: Duration = Duration::from_secs(30);
pub const MAX_TOP_PROCESSES: usize = 100;

/// Sanitize a percentage metric for wire emission: non-finite values become `0.0`,
/// and finite values are clamped to `[0.0, 100.0]`.
pub fn sanitize_finite_pct(v: f64) -> f64 {
    if !v.is_finite() {
        0.0
    } else {
        v.clamp(0.0, 100.0)
    }
}

/// Sanitize a non-negative metric for wire emission: non-finite or negative values become `0.0`.
pub fn sanitize_finite_nonneg(v: f64) -> f64 {
    if !v.is_finite() || v < 0.0 {
        0.0
    } else {
        v
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SamplingMode {
    Baseline,
    Burst {
        reason: String,
        interval: Duration,
        expires_at_ms: u64,
        manual: bool,
    },
}

impl SamplingMode {
    pub fn as_wire_str(&self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::Burst { .. } => "burst",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SamplerThresholds {
    pub cpu_spike_pct: f64,
    pub memory_spike_pct: f64,
    pub error_rate_spike_pct: f64,
    pub baseline_interval: Duration,
    pub burst_interval: Duration,
    pub cooldown: Duration,
}

impl Default for SamplerThresholds {
    fn default() -> Self {
        Self {
            cpu_spike_pct: 80.0,
            memory_spike_pct: 85.0,
            error_rate_spike_pct: 5.0,
            baseline_interval: DEFAULT_BASELINE_INTERVAL,
            burst_interval: MIN_BURST_INTERVAL,
            cooldown: DEFAULT_COOLDOWN,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct HostMetrics {
    pub cpu_usage_pct: f64,
    pub memory_used_bytes: u64,
    pub memory_total_bytes: u64,
    pub load_avg_1m: f64,
    pub net_rx_bytes_delta: u64,
    pub net_tx_bytes_delta: u64,
    pub disk_read_bytes_delta: u64,
    pub disk_write_bytes_delta: u64,
    pub error_rate_pct: f64,
    pub open_fds: u32,
}

impl HostMetrics {
    pub fn memory_usage_pct(&self) -> f64 {
        if self.memory_total_bytes == 0 {
            0.0
        } else {
            sanitize_finite_pct(
                (self.memory_used_bytes as f64 / self.memory_total_bytes as f64) * 100.0,
            )
        }
    }
}

/// Adaptive sampler transitioning between 15s baseline and 1-2s burst windows.
pub struct AdaptiveSampler {
    thresholds: SamplerThresholds,
    mode: SamplingMode,
    last_cpu_totals: Option<(u64, u64)>,
}

impl AdaptiveSampler {
    pub fn new(mut thresholds: SamplerThresholds) -> Self {
        thresholds.burst_interval = thresholds
            .burst_interval
            .clamp(MIN_BURST_INTERVAL, MAX_BURST_INTERVAL);
        Self {
            thresholds,
            mode: SamplingMode::Baseline,
            last_cpu_totals: None,
        }
    }

    pub fn mode(&self) -> &SamplingMode {
        &self.mode
    }

    pub fn is_burst(&self) -> bool {
        matches!(self.mode, SamplingMode::Burst { .. })
    }

    pub fn current_interval(&self) -> Duration {
        match &self.mode {
            SamplingMode::Baseline => self.thresholds.baseline_interval,
            SamplingMode::Burst { interval, .. } => *interval,
        }
    }

    /// Observe fresh metrics at `now_ms`, escalating to burst on spikes or cooling down
    /// back to baseline once the cooldown window elapses without active spikes.
    pub fn observe_at(&mut self, metrics: &HostMetrics, now_ms: u64) -> &SamplingMode {
        let spike_reason = self.detect_spike(metrics);
        let cooldown_ms = self.thresholds.cooldown.as_millis() as u64;

        match (&mut self.mode, spike_reason) {
            (_, Some(reason)) => {
                let interval = self.thresholds.burst_interval;
                let expires_at_ms = now_ms.saturating_add(cooldown_ms);
                self.mode = SamplingMode::Burst {
                    reason,
                    interval,
                    expires_at_ms,
                    manual: false,
                };
            }
            (SamplingMode::Burst { expires_at_ms, .. }, None) if now_ms >= *expires_at_ms => {
                self.mode = SamplingMode::Baseline;
            }
            _ => {}
        }

        &self.mode
    }

    /// Force burst mode due to a gateway `ControlCommand` (`enter_burst`).
    pub fn enter_burst_at(
        &mut self,
        reason: impl Into<String>,
        requested_interval: Option<Duration>,
        duration: Duration,
        now_ms: u64,
    ) {
        let interval = requested_interval
            .unwrap_or(self.thresholds.burst_interval)
            .clamp(MIN_BURST_INTERVAL, MAX_BURST_INTERVAL);
        let expires_at_ms = now_ms.saturating_add(duration.as_millis() as u64);
        self.mode = SamplingMode::Burst {
            reason: reason.into(),
            interval,
            expires_at_ms,
            manual: true,
        };
    }

    /// Return immediately to baseline sampling (e.g., on `exit_burst` control command).
    pub fn exit_burst(&mut self) {
        self.mode = SamplingMode::Baseline;
    }

    pub fn collect_inventory(
        &self,
        agent_id: &str,
        workspace_id: &str,
        spiffe_id: &str,
    ) -> InventorySnapshot {
        let (hostname, kernel_version, total_memory_bytes) = read_host_identity();
        InventorySnapshot {
            agent_id: agent_id.to_string(),
            workspace_id: workspace_id.to_string(),
            spiffe_id: spiffe_id.to_string(),
            hostname,
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            kernel_version,
            cpu_cores: std::thread::available_parallelism()
                .map(|n| n.get() as u32)
                .unwrap_or(1),
            total_memory_bytes,
            ip_addresses: Vec::new(),
            services: Vec::new(),
            captured_at_ms: now_unix_ms(),
        }
    }

    pub fn sample_host_metrics(&mut self) -> HostMetrics {
        let (cpu_usage_pct, next_totals) = read_cpu_usage_pct(self.last_cpu_totals);
        self.last_cpu_totals = next_totals;
        let (memory_used_bytes, memory_total_bytes) = read_mem_bytes();
        let load_avg_1m = read_load_avg_1m();
        HostMetrics {
            cpu_usage_pct,
            memory_used_bytes,
            memory_total_bytes,
            load_avg_1m,
            ..HostMetrics::default()
        }
    }

    pub fn build_telemetry_frame(
        &self,
        seq: u64,
        agent_id: &str,
        workspace_id: &str,
        metrics: &HostMetrics,
        labels: Vec<KeyValue>,
    ) -> TelemetryDeltaFrame {
        TelemetryDeltaFrame {
            seq,
            agent_id: agent_id.to_string(),
            workspace_id: workspace_id.to_string(),
            timestamp_ms: now_unix_ms(),
            sampling_mode: self.mode.as_wire_str().to_string(),
            cpu_usage_pct: sanitize_finite_pct(metrics.cpu_usage_pct),
            memory_used_bytes: metrics.memory_used_bytes,
            memory_total_bytes: metrics.memory_total_bytes,
            load_avg_1m: sanitize_finite_nonneg(metrics.load_avg_1m),
            net_rx_bytes_delta: metrics.net_rx_bytes_delta,
            net_tx_bytes_delta: metrics.net_tx_bytes_delta,
            disk_read_bytes_delta: metrics.disk_read_bytes_delta,
            disk_write_bytes_delta: metrics.disk_write_bytes_delta,
            error_rate_pct: sanitize_finite_pct(metrics.error_rate_pct),
            open_fds: metrics.open_fds,
            labels,
        }
    }

    pub fn collect_burst_processes(
        &self,
        seq: u64,
        agent_id: &str,
        workspace_id: &str,
        trigger_reason: impl Into<String>,
        top_n: usize,
    ) -> BurstProcessSample {
        let capped_top_n = top_n.min(MAX_TOP_PROCESSES);
        BurstProcessSample {
            seq,
            agent_id: agent_id.to_string(),
            workspace_id: workspace_id.to_string(),
            timestamp_ms: now_unix_ms(),
            trigger_reason: trigger_reason.into(),
            top_processes: read_top_processes(capped_top_n),
        }
    }

    fn detect_spike(&self, metrics: &HostMetrics) -> Option<String> {
        if metrics.cpu_usage_pct.is_finite() {
            let cpu_pct = sanitize_finite_pct(metrics.cpu_usage_pct);
            if cpu_pct >= self.thresholds.cpu_spike_pct {
                return Some(format!(
                    "cpu_spike:{:.1}%>={:.1}%",
                    cpu_pct, self.thresholds.cpu_spike_pct
                ));
            }
        }
        let mem_pct = metrics.memory_usage_pct();
        if mem_pct.is_finite() && mem_pct >= self.thresholds.memory_spike_pct {
            return Some(format!(
                "memory_spike:{:.1}%>={:.1}%",
                mem_pct, self.thresholds.memory_spike_pct
            ));
        }
        if metrics.error_rate_pct.is_finite() {
            let error_pct = sanitize_finite_pct(metrics.error_rate_pct);
            if error_pct >= self.thresholds.error_rate_spike_pct {
                return Some(format!(
                    "error_rate_spike:{:.2}%>={:.2}%",
                    error_pct, self.thresholds.error_rate_spike_pct
                ));
            }
        }
        None
    }
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(target_os = "linux")]
fn read_host_identity() -> (String, String, u64) {
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown-host".to_string());
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown-kernel".to_string());
    let (_, total_mem) = read_mem_bytes();
    (hostname, kernel, total_mem)
}

#[cfg(not(target_os = "linux"))]
fn read_host_identity() -> (String, String, u64) {
    let hostname = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "local-dev-host".to_string());
    (hostname, "cross-platform-fallback".to_string(), 0)
}

#[cfg(target_os = "linux")]
fn read_cpu_usage_pct(prev: Option<(u64, u64)>) -> (f64, Option<(u64, u64)>) {
    let Ok(stat) = std::fs::read_to_string("/proc/stat") else {
        return (0.0, prev);
    };
    let Some(line) = stat.lines().next() else {
        return (0.0, prev);
    };
    let vals: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|v| v.parse::<u64>().ok())
        .collect();
    if vals.len() < 4 {
        return (0.0, prev);
    }
    let idle = vals[3].saturating_add(vals.get(4).copied().unwrap_or(0));
    let total: u64 = vals.iter().copied().sum();
    let pct = match prev {
        Some((prev_idle, prev_total)) => {
            let dt = total.saturating_sub(prev_total);
            let di = idle.saturating_sub(prev_idle);
            if dt == 0 {
                0.0
            } else {
                ((dt.saturating_sub(di)) as f64 / dt as f64) * 100.0
            }
        }
        None => 0.0,
    };
    (sanitize_finite_pct(pct), Some((idle, total)))
}

#[cfg(not(target_os = "linux"))]
fn read_cpu_usage_pct(prev: Option<(u64, u64)>) -> (f64, Option<(u64, u64)>) {
    (0.0, prev)
}

#[cfg(target_os = "linux")]
fn read_mem_bytes() -> (u64, u64) {
    let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") else {
        return (0, 0);
    };
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    let total = total_kb.saturating_mul(1024);
    let used = total_kb.saturating_sub(avail_kb).saturating_mul(1024);
    (used, total)
}

#[cfg(not(target_os = "linux"))]
fn read_mem_bytes() -> (u64, u64) {
    (0, 0)
}

#[cfg(target_os = "linux")]
fn read_load_avg_1m() -> f64 {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(sanitize_finite_nonneg)
        .unwrap_or(0.0)
}

#[cfg(not(target_os = "linux"))]
fn read_load_avg_1m() -> f64 {
    0.0
}

#[cfg(target_os = "linux")]
fn read_top_processes(top_n: usize) -> Vec<ProcessEntry> {
    let top_n = top_n.min(MAX_TOP_PROCESSES);
    if top_n == 0 {
        return Vec::new();
    }
    let mut entries = Vec::new();
    let Ok(read_dir) = std::fs::read_dir("/proc") else {
        return entries;
    };
    for dent in read_dir.flatten() {
        let Ok(pid) = dent.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let status_path = dent.path().join("status");
        let Ok(status) = std::fs::read_to_string(status_path) else {
            continue;
        };
        let mut name = String::new();
        let mut state = String::new();
        let mut rss_kb = 0u64;
        let mut threads = 1u32;
        for line in status.lines() {
            if let Some(v) = line.strip_prefix("Name:") {
                name = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("State:") {
                state = v.split_whitespace().next().unwrap_or("").to_string();
            } else if let Some(v) = line.strip_prefix("VmRSS:") {
                rss_kb = v
                    .split_whitespace()
                    .next()
                    .and_then(|n| n.parse::<u64>().ok())
                    .unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("Threads:") {
                threads = v.trim().parse::<u32>().unwrap_or(1);
            }
        }
        entries.push(ProcessEntry {
            pid,
            name,
            cpu_pct: 0.0,
            rss_bytes: rss_kb.saturating_mul(1024),
            threads,
            state,
        });
    }
    entries.sort_by(|a, b| b.rss_bytes.cmp(&a.rss_bytes));
    entries.truncate(top_n);
    entries
}

#[cfg(not(target_os = "linux"))]
fn read_top_processes(_top_n: usize) -> Vec<ProcessEntry> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_sampler_escalates_on_spike_and_cools_down() {
        let thresholds = SamplerThresholds {
            cpu_spike_pct: 80.0,
            memory_spike_pct: 85.0,
            error_rate_spike_pct: 5.0,
            baseline_interval: Duration::from_secs(15),
            burst_interval: Duration::from_secs(1),
            cooldown: Duration::from_secs(30),
        };
        let mut sampler = AdaptiveSampler::new(thresholds);
        assert_eq!(sampler.current_interval(), Duration::from_secs(15));
        assert!(!sampler.is_burst());

        // Normal telemetry keeps baseline interval.
        let calm = HostMetrics {
            cpu_usage_pct: 25.0,
            memory_used_bytes: 400,
            memory_total_bytes: 1000,
            error_rate_pct: 0.1,
            ..HostMetrics::default()
        };
        sampler.observe_at(&calm, 1_000);
        assert!(!sampler.is_burst());
        assert_eq!(sampler.current_interval(), Duration::from_secs(15));

        // CPU spike escalates immediately to 1s burst mode.
        let spike = HostMetrics {
            cpu_usage_pct: 91.5,
            ..calm.clone()
        };
        sampler.observe_at(&spike, 16_000);
        assert!(sampler.is_burst());
        assert_eq!(sampler.current_interval(), Duration::from_secs(1));

        // During cooldown window (before 46_000ms), stays in burst even after metrics calm.
        sampler.observe_at(&calm, 35_000);
        assert!(sampler.is_burst());

        // After cooldown elapses without new spikes, returns smoothly to 15s baseline.
        sampler.observe_at(&calm, 46_500);
        assert!(!sampler.is_burst());
        assert_eq!(sampler.current_interval(), Duration::from_secs(15));
    }

    #[test]
    fn adaptive_sampler_clamps_manual_burst_interval_and_respects_exit() {
        let mut sampler = AdaptiveSampler::new(SamplerThresholds::default());

        // Too-small requested interval clamps to 1s.
        sampler.enter_burst_at(
            "control_command",
            Some(Duration::from_millis(100)),
            Duration::from_secs(20),
            10_000,
        );
        assert!(sampler.is_burst());
        assert_eq!(sampler.current_interval(), Duration::from_secs(1));

        // Too-large requested interval clamps to 2s.
        sampler.enter_burst_at(
            "control_command",
            Some(Duration::from_secs(10)),
            Duration::from_secs(20),
            11_000,
        );
        assert_eq!(sampler.current_interval(), Duration::from_secs(2));

        // Explicit exit returns immediately to baseline.
        sampler.exit_burst();
        assert!(!sampler.is_burst());
        assert_eq!(sampler.current_interval(), Duration::from_secs(15));
    }

    #[test]
    fn telemetry_frame_and_spike_detection_sanitize_non_finite_floats() {
        let mut sampler = AdaptiveSampler::new(SamplerThresholds::default());

        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let metrics = HostMetrics {
                cpu_usage_pct: bad,
                load_avg_1m: bad,
                error_rate_pct: bad,
                memory_used_bytes: 100,
                memory_total_bytes: 1000,
                ..HostMetrics::default()
            };
            let frame = sampler.build_telemetry_frame(1, "agent-1", "ws-1", &metrics, Vec::new());
            assert_eq!(frame.cpu_usage_pct, 0.0);
            assert_eq!(frame.load_avg_1m, 0.0);
            assert_eq!(frame.error_rate_pct, 0.0);
            assert!(frame.cpu_usage_pct.is_finite());
            assert!(frame.load_avg_1m.is_finite());
            assert!(frame.error_rate_pct.is_finite());

            sampler.observe_at(&metrics, 1_000);
            assert!(!sampler.is_burst(), "non-finite metric {bad} must not trigger burst");
        }

        // Negative and out-of-range finite values are clamped cleanly.
        let clamped_metrics = HostMetrics {
            cpu_usage_pct: 145.0,
            load_avg_1m: -3.25,
            error_rate_pct: -2.0,
            memory_used_bytes: 2000,
            memory_total_bytes: 1000,
            ..HostMetrics::default()
        };
        assert_eq!(clamped_metrics.memory_usage_pct(), 100.0);
        let frame = sampler.build_telemetry_frame(2, "agent-1", "ws-1", &clamped_metrics, Vec::new());
        assert_eq!(frame.cpu_usage_pct, 100.0);
        assert_eq!(frame.load_avg_1m, 0.0);
        assert_eq!(frame.error_rate_pct, 0.0);

        let zero_mem = HostMetrics {
            memory_used_bytes: 500,
            memory_total_bytes: 0,
            ..HostMetrics::default()
        };
        assert_eq!(zero_mem.memory_usage_pct(), 0.0);

        // Even with a 0.0 threshold, NaN/+Inf/-Inf must not trigger a spike.
        let zero_thresh = AdaptiveSampler::new(SamplerThresholds {
            cpu_spike_pct: 0.0,
            memory_spike_pct: 101.0,
            error_rate_spike_pct: 0.0,
            ..SamplerThresholds::default()
        });
        assert!(zero_thresh
            .detect_spike(&HostMetrics {
                cpu_usage_pct: f64::NAN,
                error_rate_pct: f64::INFINITY,
                ..HostMetrics::default()
            })
            .is_none());
        assert!(zero_thresh
            .detect_spike(&HostMetrics {
                cpu_usage_pct: f64::NEG_INFINITY,
                error_rate_pct: f64::NAN,
                ..HostMetrics::default()
            })
            .is_none());
    }

    #[test]
    fn burst_processes_respect_max_top_processes_cap() {
        let sampler = AdaptiveSampler::new(SamplerThresholds::default());
        let sample = sampler.collect_burst_processes(1, "agent-1", "ws-1", "test", usize::MAX);
        assert!(sample.top_processes.len() <= MAX_TOP_PROCESSES);

        let empty = read_top_processes(0);
        assert!(empty.is_empty());

        let capped = read_top_processes(MAX_TOP_PROCESSES + 50);
        assert!(capped.len() <= MAX_TOP_PROCESSES);
    }
}
