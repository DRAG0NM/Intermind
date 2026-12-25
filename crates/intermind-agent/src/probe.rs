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
pub const MAX_PROC_READ_BYTES: usize = 4 * 1024 * 1024;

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
    last_net_totals: Option<(u64, u64)>,
    last_disk_totals: Option<(u64, u64)>,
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
            last_net_totals: None,
            last_disk_totals: None,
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
        let ((net_rx_bytes_delta, net_tx_bytes_delta), next_net_totals) =
            compute_counter_delta(self.last_net_totals, read_net_bytes_totals());
        self.last_net_totals = next_net_totals;
        let ((disk_read_bytes_delta, disk_write_bytes_delta), next_disk_totals) =
            compute_counter_delta(self.last_disk_totals, read_disk_bytes_totals());
        self.last_disk_totals = next_disk_totals;
        let open_fds = read_open_fds();
        HostMetrics {
            cpu_usage_pct,
            memory_used_bytes,
            memory_total_bytes,
            load_avg_1m,
            net_rx_bytes_delta,
            net_tx_bytes_delta,
            disk_read_bytes_delta,
            disk_write_bytes_delta,
            error_rate_pct: 0.0,
            open_fds,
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

#[cfg(any(target_os = "linux", test))]
pub(crate) fn read_proc_bounded(path: &str, max_bytes: usize) -> Option<String> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::with_capacity(max_bytes.min(8192));
    file.take(max_bytes as u64).read_to_end(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

pub(crate) fn compute_counter_delta(
    prev: Option<(u64, u64)>,
    curr: Option<(u64, u64)>,
) -> ((u64, u64), Option<(u64, u64)>) {
    match (prev, curr) {
        (Some((pr, pt)), Some((cr, ct))) => (
            (cr.saturating_sub(pr), ct.saturating_sub(pt)),
            Some((cr, ct)),
        ),
        (None, Some(c)) => ((0, 0), Some(c)),
        (p, None) => ((0, 0), p),
    }
}

/// Parse `/proc/net/dev`, skipping the 2 header lines and loopback `lo`, summing
/// `(rx_bytes, tx_bytes)` (fields 0 and 8 after `:`) with saturating addition.
pub(crate) fn parse_proc_net_dev(content: &str) -> (u64, u64) {
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    for line in content.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = iface.trim();
        if iface.is_empty() || iface == "lo" {
            continue;
        }
        let mut fields = rest.split_whitespace();
        let Some(rx_str) = fields.next() else {
            continue;
        };
        let Some(tx_str) = fields.nth(7) else {
            continue;
        };
        let (Ok(rx), Ok(tx)) = (rx_str.parse::<u64>(), tx_str.parse::<u64>()) else {
            continue;
        };
        rx_total = rx_total.saturating_add(rx);
        tx_total = tx_total.saturating_add(tx);
    }
    (rx_total, tx_total)
}

fn is_whole_block_device(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    if name.starts_with("loop")
        || name.starts_with("ram")
        || name.starts_with("zram")
        || name.starts_with("dm-")
        || name.starts_with("md")
        || name.starts_with("sr")
    {
        return false;
    }
    if let Some(rest) = name
        .strip_prefix("xvd")
        .or_else(|| name.strip_prefix("sd"))
        .or_else(|| name.strip_prefix("vd"))
        .or_else(|| name.strip_prefix("hd"))
    {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_lowercase());
    }
    if let Some(rest) = name.strip_prefix("nvme") {
        let Some((ctrl, ns)) = rest.split_once('n') else {
            return false;
        };
        return !ctrl.is_empty()
            && !ns.is_empty()
            && ctrl.bytes().all(|b| b.is_ascii_digit())
            && ns.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(rest) = name.strip_prefix("mmcblk") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(pos) = name.rfind('p') {
        let before = &name[..pos];
        let after = &name[pos + 1..];
        if !after.is_empty()
            && after.bytes().all(|b| b.is_ascii_digit())
            && before.bytes().last().is_some_and(|b| b.is_ascii_digit())
        {
            return false;
        }
    }
    true
}

/// Parse `/proc/diskstats` across whole block devices (excluding virtual devices and
/// partitions to avoid double-counting), summing `(sectors_read * 512, sectors_written * 512)`
/// from fields 5 and 9 with saturating arithmetic.
pub(crate) fn parse_proc_diskstats(content: &str) -> (u64, u64) {
    let mut read_bytes = 0u64;
    let mut write_bytes = 0u64;
    for line in content.lines() {
        let mut fields = line.split_whitespace();
        let Some(dev) = fields.nth(2) else {
            continue;
        };
        if !is_whole_block_device(dev) {
            continue;
        }
        let Some(read_str) = fields.nth(2) else {
            continue;
        };
        let Some(write_str) = fields.nth(3) else {
            continue;
        };
        let (Ok(sectors_read), Ok(sectors_written)) =
            (read_str.parse::<u64>(), write_str.parse::<u64>())
        else {
            continue;
        };
        read_bytes = read_bytes.saturating_add(sectors_read.saturating_mul(512));
        write_bytes = write_bytes.saturating_add(sectors_written.saturating_mul(512));
    }
    (read_bytes, write_bytes)
}

/// Parse `/proc/sys/fs/file-nr` (`allocated - unused`), saturating at 0 and clamping to `u32::MAX`.
pub(crate) fn parse_proc_file_nr(content: &str) -> u32 {
    let mut fields = content.split_whitespace();
    let Some(allocated) = fields.next().and_then(|v| v.parse::<u64>().ok()) else {
        return 0;
    };
    let Some(unused) = fields.next().and_then(|v| v.parse::<u64>().ok()) else {
        return 0;
    };
    allocated.saturating_sub(unused).min(u32::MAX as u64) as u32
}

#[cfg(target_os = "linux")]
fn read_net_bytes_totals() -> Option<(u64, u64)> {
    let content = read_proc_bounded("/proc/net/dev", MAX_PROC_READ_BYTES)?;
    Some(parse_proc_net_dev(&content))
}

#[cfg(not(target_os = "linux"))]
fn read_net_bytes_totals() -> Option<(u64, u64)> {
    None
}

#[cfg(target_os = "linux")]
fn read_disk_bytes_totals() -> Option<(u64, u64)> {
    let content = read_proc_bounded("/proc/diskstats", MAX_PROC_READ_BYTES)?;
    Some(parse_proc_diskstats(&content))
}

#[cfg(not(target_os = "linux"))]
fn read_disk_bytes_totals() -> Option<(u64, u64)> {
    None
}

#[cfg(target_os = "linux")]
fn read_open_fds() -> u32 {
    read_proc_bounded("/proc/sys/fs/file-nr", MAX_PROC_READ_BYTES)
        .map(|content| parse_proc_file_nr(&content))
        .unwrap_or(0)
}

#[cfg(not(target_os = "linux"))]
fn read_open_fds() -> u32 {
    0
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

    #[test]
    fn parse_proc_net_dev_excludes_loopback_handles_malformed_and_saturates() {
        let sample = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 99999999  1000    0    0    0     0          0         0 88888888  1000    0    0    0     0       0          0
  eth0: 1000         5    0    0    0     0          0         0     2000     6    0    0    0     0       0          0
ens3f0:500           2    0    0    0     0          0         0      700     3    0    0    0     0       0          0
  bad1: no_colon_missing_fields
  bad2: 100 1 0
  bad3: notanumber 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0
  bad4: 123 1 0 0 0 0 0 0 notanumber 1 0 0 0 0 0 0
      : 400 1 0 0 0 0 0 0 500 1 0 0 0 0 0 0
";
        assert_eq!(parse_proc_net_dev(sample), (1500, 2700));
        assert_eq!(parse_proc_net_dev(""), (0, 0));

        let overflow = format!(
            "h1\nh2\n  eth0: {} 1 0 0 0 0 0 0 {} 1 0 0 0 0 0 0\n  eth1: 10 1 0 0 0 0 0 0 20 1 0 0 0 0 0 0\n",
            u64::MAX - 5,
            u64::MAX - 3
        );
        assert_eq!(parse_proc_net_dev(&overflow), (u64::MAX, u64::MAX));
    }

    #[test]
    fn parse_proc_diskstats_filters_virtual_and_partitions_and_converts_sectors() {
        let sample = "\
   8       0 sda 100 0 10 1 50 0 20 2 0 1 3
   8       1 sda1 90 0 9 1 40 0 18 2 0 1 3
   8      16 sdaa 1 0 2 1 1 0 4 2 0 1 3
   8      17 sdaa1 1 0 999 1 1 0 999 2 0 1 3
 254       0 vda 10 0 3 1 10 0 5 2 0 1 3
 254       2 vda2 10 0 999 1 10 0 999 2 0 1 3
 202       0 xvda 1 0 1 1 1 0 1 2 0 1 3
 202       1 xvda1 1 0 999 1 1 0 999 2 0 1 3
 259       0 nvme0n1 10 0 4 1 10 0 6 2 0 1 3
 259       1 nvme0n1p1 10 0 999 1 10 0 999 2 0 1 3
 259       2 nvme0c0n1 10 0 999 1 10 0 999 2 0 1 3
 179       0 mmcblk0 10 0 5 1 10 0 7 2 0 1 3
 179       1 mmcblk0p1 10 0 999 1 10 0 999 2 0 1 3
 179       2 mmcblk0boot0 10 0 999 1 10 0 999 2 0 1 3
   7       0 loop0 10 0 999 1 10 0 999 2 0 1 3
   1       0 ram0 10 0 999 1 10 0 999 2 0 1 3
 253       0 zram0 10 0 999 1 10 0 999 2 0 1 3
 252       0 dm-0 10 0 999 1 10 0 999 2 0 1 3
   9       0 md0 10 0 999 1 10 0 999 2 0 1 3
  11       0 sr0 10 0 999 1 10 0 999 2 0 1 3
  43       0 nbd0 1 0 2 1 1 0 3 2 0 1 3
  43       1 nbd0p1 1 0 999 1 1 0 999 2 0 1 3
   8      32 malformed
   8      33 sdb 1 0 bad 1 1 0 5 2 0 1 3
";
        // read sectors: sda(10) + sdaa(2) + vda(3) + xvda(1) + nvme0n1(4) + mmcblk0(5) + nbd0(2) = 27
        // write sectors: sda(20) + sdaa(4) + vda(5) + xvda(1) + nvme0n1(6) + mmcblk0(7) + nbd0(3) = 46
        assert_eq!(parse_proc_diskstats(sample), (27 * 512, 46 * 512));

        let overflow = format!(
            "   8 0 sda 0 0 {} 0 0 0 {} 0 0 0 0\n",
            u64::MAX,
            u64::MAX
        );
        assert_eq!(parse_proc_diskstats(&overflow), (u64::MAX, u64::MAX));
    }

    #[test]
    fn parse_proc_file_nr_handles_normal_underflow_clamp_and_invalid() {
        assert_eq!(parse_proc_file_nr("1472\t0\t9223372036854775807\n"), 1472);
        assert_eq!(parse_proc_file_nr("1000 250 65536\n"), 750);
        assert_eq!(parse_proc_file_nr("100 250 65536\n"), 0);
        assert_eq!(parse_proc_file_nr("5000000000 0 9999999999\n"), u32::MAX);
        assert_eq!(
            parse_proc_file_nr(&format!("{} 10 99999999999\n", (u32::MAX as u64) + 50)),
            u32::MAX
        );
        assert_eq!(parse_proc_file_nr(""), 0);
        assert_eq!(parse_proc_file_nr("not-a-number 0 100"), 0);
        assert_eq!(parse_proc_file_nr("100"), 0);
        assert_eq!(parse_proc_file_nr("100 bad 1000"), 0);
    }

    #[test]
    fn compute_counter_delta_handles_baseline_deltas_reset_and_read_error() {
        // First sample yields zero delta and stores baseline.
        let (delta, state) = compute_counter_delta(None, Some((1000, 2000)));
        assert_eq!(delta, (0, 0));
        assert_eq!(state, Some((1000, 2000)));

        // Second sample yields exact deltas.
        let (delta, state) = compute_counter_delta(state, Some((1450, 2900)));
        assert_eq!(delta, (450, 900));
        assert_eq!(state, Some((1450, 2900)));

        // Transient read error preserves previous baseline.
        let (delta, state) = compute_counter_delta(state, None);
        assert_eq!(delta, (0, 0));
        assert_eq!(state, Some((1450, 2900)));

        // Counter reset saturates to zero and resets baseline.
        let (delta, state) = compute_counter_delta(state, Some((100, 200)));
        assert_eq!(delta, (0, 0));
        assert_eq!(state, Some((100, 200)));

        // Subsequent sample measures from the new baseline.
        let (delta, state) = compute_counter_delta(state, Some((175, 250)));
        assert_eq!(delta, (75, 50));
        assert_eq!(state, Some((175, 250)));
    }

    #[test]
    fn read_proc_bounded_truncates_at_max_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("bounded.txt");
        std::fs::write(&path, "0123456789abcdef").expect("write");
        let read = read_proc_bounded(path.to_str().expect("utf8 path"), 8).expect("read");
        assert_eq!(read, "01234567");
        assert!(read_proc_bounded(dir.path().join("missing.txt").to_str().expect("utf8 path"), 8).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sample_host_metrics_linux_populates_open_fds_and_computes_two_sample_deltas() {
        let mut sampler = AdaptiveSampler::new(SamplerThresholds::default());
        let first = sampler.sample_host_metrics();
        assert!(first.open_fds > 0, "expected /proc/sys/fs/file-nr open_fds > 0 on Linux");
        assert_eq!(first.net_rx_bytes_delta, 0);
        assert_eq!(first.net_tx_bytes_delta, 0);
        assert_eq!(first.disk_read_bytes_delta, 0);
        assert_eq!(first.disk_write_bytes_delta, 0);
        assert!(sampler.last_net_totals.is_some());
        assert!(sampler.last_disk_totals.is_some());

        let second = sampler.sample_host_metrics();
        assert!(second.open_fds > 0);
    }
}
