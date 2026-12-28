//! Experimental `/proc/net/tcp` + `/proc/net/tcp6` parser and 32-byte ring-frame wire format decoder.
//!
//! NOTE: This crate does NOT ship a kernel-space eBPF / `aya` loader. It provides:
//! - A userspace `/proc/net/tcp` parser for established IPv4 TCP socket discovery.
//! - A userspace `/proc/net/tcp6` parser for established IPv6 (including IPv4-mapped `::ffff:a.b.c.d`) TCP socket discovery.
//! - An experimental decoder for a fixed-size 32-byte little-endian ring-frame format.
//! - A deduplicating emitter producing `intermind.topology.discovered.v1` CloudEvent 1.0 JSON
//!   payloads conforming to `contracts/events/cloudevent.schema.json`.

use std::collections::HashMap;
use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const DEFAULT_PROC_NET_TCP_PATH: &str = "/proc/net/tcp";
pub const DEFAULT_PROC_NET_TCP6_PATH: &str = "/proc/net/tcp6";
pub const CLOUD_EVENT_SPEC_VERSION: &str = "1.0";
pub const TOPOLOGY_DISCOVERED_EVENT_TYPE: &str = "intermind.topology.discovered.v1";
pub const RING_EVENT_SIZE: usize = 32;
pub const MAX_PROC_NET_TCP_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_DISCOVERED_EDGES: usize = 4096;

const TCP_ESTABLISHED_STATE: &str = "01";
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

/// Directed service dependency edge observed from `/proc/net/tcp` or an experimental ring frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyEdge {
    pub src_pid: u32,
    pub src_service: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub protocol: String,
    /// Socket transmit queue size in bytes (NOT cumulative bytes transmitted).
    pub tx_queue_bytes: u64,
    pub observed_at_ms: u64,
}

impl DependencyEdge {
    pub fn dedup_key(&self) -> (String, String, u16, String) {
        (
            self.src_service.clone(),
            self.dst_ip.clone(),
            self.dst_port,
            self.protocol.clone(),
        )
    }
}

#[derive(Debug, Error)]
pub enum ProbeError {
    #[error("failed to read socket table: {0}")]
    Io(#[from] std::io::Error),
    #[error("malformed /proc/net/tcp entry: {0}")]
    Parse(String),
    #[error("truncated ring-buffer event: expected {expected} bytes, got {actual} bytes")]
    TruncatedFrame { expected: usize, actual: usize },
    #[error("ring-buffer batch length {actual} is not a multiple of {frame_size} bytes")]
    UnalignedBatch { actual: usize, frame_size: usize },
    #[error("ring-buffer batch contains {count} events, exceeding max {max}")]
    BatchTooLarge { count: usize, max: usize },
    #[error("unsupported IP protocol number: {0}")]
    InvalidProtocol(u8),
}

/// Read a `/proc/net/tcp{,6}` file with a strict byte bound.
///
/// If reading hits `max_bytes` mid-line, the trailing partial line after the last `\n`
/// is trimmed so callers can parse complete entries safely without failing on a cut line.
pub fn read_bounded_proc_file(path: &Path, max_bytes: usize) -> Result<String, ProbeError> {
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes as u64).read_to_end(&mut buf)?;
    if buf.len() == max_bytes && max_bytes > 0 && !buf.ends_with(b"\n") {
        match buf.iter().rposition(|&b| b == b'\n') {
            Some(pos) => buf.truncate(pos + 1),
            None => buf.clear(),
        }
    }
    String::from_utf8(buf)
        .map_err(|e| ProbeError::Parse(format!("invalid UTF-8 in `{}`: {e}", path.display())))
}

/// Pluggable backend for dependency edge discovery.
pub trait EbpfProbeBackend {
    fn backend_name(&self) -> &'static str;
    fn collect_edges(&self, observed_at_ms: u64) -> Result<Vec<DependencyEdge>, ProbeError>;
}

/// Linux `/proc/net/tcp` (and optional `/proc/net/tcp6`) userspace socket-table probe.
#[derive(Debug, Clone)]
pub struct ProcNetTcpFallbackProbe {
    proc_path: PathBuf,
    proc_path_v6: Option<PathBuf>,
    default_pid: u32,
    default_service: String,
}

impl Default for ProcNetTcpFallbackProbe {
    fn default() -> Self {
        Self {
            proc_path: PathBuf::from(DEFAULT_PROC_NET_TCP_PATH),
            proc_path_v6: None,
            default_pid: std::process::id(),
            default_service: "unknown-service".to_string(),
        }
    }
}

impl ProcNetTcpFallbackProbe {
    pub fn new(
        proc_path: impl Into<PathBuf>,
        default_pid: u32,
        default_service: impl Into<String>,
    ) -> Self {
        Self {
            proc_path: proc_path.into(),
            proc_path_v6: None,
            default_pid,
            default_service: default_service.into(),
        }
    }

    pub fn with_ipv6_path(mut self, proc_path_v6: impl Into<PathBuf>) -> Self {
        self.proc_path_v6 = Some(proc_path_v6.into());
        self
    }

    pub fn from_proc(default_service: impl Into<String>) -> Self {
        Self::new(
            DEFAULT_PROC_NET_TCP_PATH,
            std::process::id(),
            default_service,
        )
    }

    pub fn from_proc_dual_stack(default_service: impl Into<String>) -> Self {
        Self::from_proc(default_service).with_ipv6_path(DEFAULT_PROC_NET_TCP6_PATH)
    }

    pub fn proc_path(&self) -> &Path {
        &self.proc_path
    }

    pub fn proc_path_v6(&self) -> Option<&Path> {
        self.proc_path_v6.as_deref()
    }

    /// Decode a `/proc/net/tcp` IPv4 address:port token (e.g. `6401A8C0:1538` -> `(192.168.1.100, 5432)`).
    ///
    /// Linux formats IPv4 addresses in host-endian hex on little-endian architectures,
    /// and ports in big-endian (natural) hex.
    pub fn decode_hex_addr_v4(addr_port: &str) -> Result<(Ipv4Addr, u16), ProbeError> {
        let (ip_hex, port_hex) = addr_port
            .split_once(':')
            .ok_or_else(|| ProbeError::Parse(format!("missing ':' in address `{addr_port}`")))?;
        if ip_hex.len() != 8 {
            return Err(ProbeError::Parse(format!(
                "expected 8 hex digits for IPv4 address, got `{ip_hex}`"
            )));
        }
        let raw_ip = u32::from_str_radix(ip_hex, 16)
            .map_err(|e| ProbeError::Parse(format!("invalid IPv4 hex `{ip_hex}`: {e}")))?;
        let port = u16::from_str_radix(port_hex, 16)
            .map_err(|e| ProbeError::Parse(format!("invalid port hex `{port_hex}`: {e}")))?;
        let octets = raw_ip.to_le_bytes();
        Ok((Ipv4Addr::from(octets), port))
    }

    /// Decode a `/proc/net/tcp6` IPv6 address:port token (32 hex digits + `:` + 4 hex digits).
    ///
    /// Linux prints `struct in6_addr` as four 32-bit host-endian words (little-endian on x86_64/arm64-le),
    /// and ports in big-endian hex.
    pub fn decode_hex_addr_v6(addr_port: &str) -> Result<(Ipv6Addr, u16), ProbeError> {
        let (ip_hex, port_hex) = addr_port
            .split_once(':')
            .ok_or_else(|| ProbeError::Parse(format!("missing ':' in address `{addr_port}`")))?;
        if ip_hex.len() != 32 || !ip_hex.is_ascii() {
            return Err(ProbeError::Parse(format!(
                "expected 32 ASCII hex digits for IPv6 address, got `{ip_hex}`"
            )));
        }
        let mut octets = [0u8; 16];
        for i in 0..4 {
            let word_hex = &ip_hex[i * 8..(i + 1) * 8];
            let word = u32::from_str_radix(word_hex, 16)
                .map_err(|e| ProbeError::Parse(format!("invalid IPv6 hex `{word_hex}`: {e}")))?;
            octets[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        let port = u16::from_str_radix(port_hex, 16)
            .map_err(|e| ProbeError::Parse(format!("invalid port hex `{port_hex}`: {e}")))?;
        Ok((Ipv6Addr::from(octets), port))
    }

    /// Parse `/proc/net/tcp` contents into active established TCP dependency edges.
    pub fn parse_proc_net_tcp(
        content: &str,
        src_pid: u32,
        src_service: &str,
        observed_at_ms: u64,
    ) -> Result<Vec<DependencyEdge>, ProbeError> {
        let mut edges = Vec::new();
        for line in content.lines() {
            if edges.len() >= MAX_DISCOVERED_EDGES {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("sl") {
                continue;
            }
            let cols: Vec<&str> = trimmed.split_whitespace().collect();
            if cols.len() < 5 {
                return Err(ProbeError::Parse(format!(
                    "expected at least 5 columns, got {}: `{trimmed}`",
                    cols.len()
                )));
            }

            let state = cols[3];
            if state != TCP_ESTABLISHED_STATE {
                continue;
            }

            let (dst_ip, dst_port) = Self::decode_hex_addr_v4(cols[2])?;
            if dst_ip.is_unspecified() && dst_port == 0 {
                continue;
            }

            let tx_queue_hex = cols[4].split(':').next().unwrap_or("0");
            let tx_queue_bytes = u64::from_str_radix(tx_queue_hex, 16).map_err(|e| {
                ProbeError::Parse(format!("invalid tx_queue hex `{tx_queue_hex}`: {e}"))
            })?;

            edges.push(DependencyEdge {
                src_pid,
                src_service: src_service.to_string(),
                dst_ip: dst_ip.to_string(),
                dst_port,
                protocol: "tcp".to_string(),
                tx_queue_bytes,
                observed_at_ms,
            });
        }
        Ok(edges)
    }

    /// Parse `/proc/net/tcp6` contents into active established TCP dependency edges.
    ///
    /// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are normalized to canonical dotted-quad
    /// IPv4 strings so dual-stack edges deduplicate cleanly with `/proc/net/tcp`.
    pub fn parse_proc_net_tcp6(
        content: &str,
        src_pid: u32,
        src_service: &str,
        observed_at_ms: u64,
    ) -> Result<Vec<DependencyEdge>, ProbeError> {
        let mut edges = Vec::new();
        for line in content.lines() {
            if edges.len() >= MAX_DISCOVERED_EDGES {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("sl") {
                continue;
            }
            let cols: Vec<&str> = trimmed.split_whitespace().collect();
            if cols.len() < 5 {
                return Err(ProbeError::Parse(format!(
                    "expected at least 5 columns, got {}: `{trimmed}`",
                    cols.len()
                )));
            }

            let state = cols[3];
            if state != TCP_ESTABLISHED_STATE {
                continue;
            }

            let (dst_ip6, dst_port) = Self::decode_hex_addr_v6(cols[2])?;
            if dst_ip6.is_unspecified() && dst_port == 0 {
                continue;
            }

            let dst_ip = match dst_ip6.to_ipv4_mapped() {
                Some(v4) => v4.to_string(),
                None => dst_ip6.to_string(),
            };

            let tx_queue_hex = cols[4].split(':').next().unwrap_or("0");
            let tx_queue_bytes = u64::from_str_radix(tx_queue_hex, 16).map_err(|e| {
                ProbeError::Parse(format!("invalid tx_queue hex `{tx_queue_hex}`: {e}"))
            })?;

            edges.push(DependencyEdge {
                src_pid,
                src_service: src_service.to_string(),
                dst_ip,
                dst_port,
                protocol: "tcp".to_string(),
                tx_queue_bytes,
                observed_at_ms,
            });
        }
        Ok(edges)
    }
}

impl EbpfProbeBackend for ProcNetTcpFallbackProbe {
    fn backend_name(&self) -> &'static str {
        if self.proc_path_v6.is_some() {
            "procfs_net_tcp_dual_stack"
        } else {
            "procfs_net_tcp"
        }
    }

    fn collect_edges(&self, observed_at_ms: u64) -> Result<Vec<DependencyEdge>, ProbeError> {
        let content_v4 = read_bounded_proc_file(&self.proc_path, MAX_PROC_NET_TCP_BYTES)?;
        let mut edges = Self::parse_proc_net_tcp(
            &content_v4,
            self.default_pid,
            &self.default_service,
            observed_at_ms,
        )?;
        if edges.len() < MAX_DISCOVERED_EDGES {
            if let Some(ref path_v6) = self.proc_path_v6 {
                match read_bounded_proc_file(path_v6, MAX_PROC_NET_TCP_BYTES) {
                    Ok(content_v6) => {
                        let v6_edges = Self::parse_proc_net_tcp6(
                            &content_v6,
                            self.default_pid,
                            &self.default_service,
                            observed_at_ms,
                        )?;
                        let remaining = MAX_DISCOVERED_EDGES - edges.len();
                        edges.extend(v6_edges.into_iter().take(remaining));
                    }
                    Err(ProbeError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(err),
                }
            }
        }
        Ok(edges)
    }
}

/// Experimental fixed-size 32-byte little-endian ring-frame wire format record.
///
/// NOTE: This struct defines the wire encoding only; no kernel loader is bundled in this crate.
///
/// Binary layout (little-endian, total 32 bytes):
/// - `[0..4]`   `src_pid: u32`
/// - `[4..8]`   `dst_ipv4: [u8; 4]` (network-order IPv4 octets)
/// - `[8..10]`  `dst_port: u16`
/// - `[10]`     `protocol: u8` (`6` = tcp, `17` = udp)
/// - `[11]`     `event_kind: u8` (`1` = connect, `2` = established, `3` = tx_queue_update)
/// - `[12..16]` `cgroup_hash: u32`
/// - `[16..24]` `tx_queue_bytes: u64`
/// - `[24..32]` `observed_at_ms: u64`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AyaRingEvent {
    pub src_pid: u32,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
    pub protocol: u8,
    pub event_kind: u8,
    pub cgroup_hash: u32,
    pub tx_queue_bytes: u64,
    pub observed_at_ms: u64,
}

impl AyaRingEvent {
    pub fn protocol_name(&self) -> Result<&'static str, ProbeError> {
        match self.protocol {
            PROTO_TCP => Ok("tcp"),
            PROTO_UDP => Ok("udp"),
            other => Err(ProbeError::InvalidProtocol(other)),
        }
    }

    pub fn encode(&self) -> [u8; RING_EVENT_SIZE] {
        let mut buf = [0u8; RING_EVENT_SIZE];
        buf[0..4].copy_from_slice(&self.src_pid.to_le_bytes());
        buf[4..8].copy_from_slice(&self.dst_ip.octets());
        buf[8..10].copy_from_slice(&self.dst_port.to_le_bytes());
        buf[10] = self.protocol;
        buf[11] = self.event_kind;
        buf[12..16].copy_from_slice(&self.cgroup_hash.to_le_bytes());
        buf[16..24].copy_from_slice(&self.tx_queue_bytes.to_le_bytes());
        buf[24..32].copy_from_slice(&self.observed_at_ms.to_le_bytes());
        buf
    }

    pub fn into_dependency_edge(
        self,
        src_service: impl Into<String>,
    ) -> Result<DependencyEdge, ProbeError> {
        let protocol = self.protocol_name()?.to_string();
        Ok(DependencyEdge {
            src_pid: self.src_pid,
            src_service: src_service.into(),
            dst_ip: self.dst_ip.to_string(),
            dst_port: self.dst_port,
            protocol,
            tx_queue_bytes: self.tx_queue_bytes,
            observed_at_ms: self.observed_at_ms,
        })
    }
}

/// Experimental decoder for fixed-size 32-byte little-endian ring-frame records.
#[derive(Debug, Default, Clone, Copy)]
pub struct AyaRingEventDecoder;

impl AyaRingEventDecoder {
    pub fn decode(bytes: &[u8]) -> Result<AyaRingEvent, ProbeError> {
        if bytes.len() < RING_EVENT_SIZE {
            return Err(ProbeError::TruncatedFrame {
                expected: RING_EVENT_SIZE,
                actual: bytes.len(),
            });
        }

        let src_pid = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let dst_ip = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
        let dst_port = u16::from_le_bytes([bytes[8], bytes[9]]);
        let protocol = bytes[10];
        let event_kind = bytes[11];
        let cgroup_hash = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let tx_queue_bytes = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let observed_at_ms = u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]);

        let event = AyaRingEvent {
            src_pid,
            dst_ip,
            dst_port,
            protocol,
            event_kind,
            cgroup_hash,
            tx_queue_bytes,
            observed_at_ms,
        };
        let _ = event.protocol_name()?;
        Ok(event)
    }

    pub fn decode_batch(bytes: &[u8]) -> Result<Vec<AyaRingEvent>, ProbeError> {
        if bytes.len() % RING_EVENT_SIZE != 0 {
            return Err(ProbeError::UnalignedBatch {
                actual: bytes.len(),
                frame_size: RING_EVENT_SIZE,
            });
        }
        let count = bytes.len() / RING_EVENT_SIZE;
        if count > MAX_DISCOVERED_EDGES {
            return Err(ProbeError::BatchTooLarge {
                count,
                max: MAX_DISCOVERED_EDGES,
            });
        }
        let mut out = Vec::with_capacity(count);
        for chunk in bytes.chunks_exact(RING_EVENT_SIZE) {
            out.push(Self::decode(chunk)?);
        }
        Ok(out)
    }
}

/// CloudEvent 1.0 JSON payload emitted for newly discovered service dependencies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyDiscoveredEvent {
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub subject: String,
    pub time: String,
    pub datacontenttype: String,
    pub workspaceid: String,
    pub data: DependencyEdge,
}

impl TopologyDiscoveredEvent {
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

/// Stateful deduplicating emitter that converts observed `DependencyEdge`s into
/// `intermind.topology.discovered.v1` CloudEvent envelopes.
pub struct TopologyDiscoveryEmitter {
    workspace_id: String,
    source: String,
    seen: HashMap<(String, String, u16, String), DependencyEdge>,
    seq: u64,
}

impl TopologyDiscoveryEmitter {
    pub fn new(workspace_id: impl Into<String>, agent_id: impl Into<String>) -> Self {
        let agent = agent_id.into();
        Self {
            workspace_id: workspace_id.into(),
            source: format!("urn:intermind:edge-agent:{agent}"),
            seen: HashMap::new(),
            seq: 0,
        }
    }

    pub fn tracked_edge_count(&self) -> usize {
        self.seen.len()
    }

    pub fn tracked_edge(&self, key: &(String, String, u16, String)) -> Option<&DependencyEdge> {
        self.seen.get(key)
    }

    /// Ingest a batch of edges, returning CloudEvents only for newly discovered edges
    /// while updating latest `tx_queue_bytes` and timestamps for duplicates.
    pub fn ingest(&mut self, edges: Vec<DependencyEdge>) -> Vec<TopologyDiscoveredEvent> {
        let mut emitted = Vec::new();
        for edge in edges {
            let key = edge.dedup_key();
            if let Some(existing) = self.seen.get_mut(&key) {
                existing.tx_queue_bytes = edge.tx_queue_bytes;
                existing.observed_at_ms = existing.observed_at_ms.max(edge.observed_at_ms);
                existing.src_pid = edge.src_pid;
                continue;
            }

            self.seq = self.seq.saturating_add(1);
            let time = DateTime::<Utc>::from_timestamp_millis(edge.observed_at_ms as i64)
                .unwrap_or_else(Utc::now)
                .to_rfc3339();
            let event = TopologyDiscoveredEvent {
                specversion: CLOUD_EVENT_SPEC_VERSION.to_string(),
                id: format!("topo-disc-{}-{}", self.seq, edge.observed_at_ms),
                source: self.source.clone(),
                event_type: TOPOLOGY_DISCOVERED_EVENT_TYPE.to_string(),
                subject: format!("intermind.v1.{}.topology.discovered", self.workspace_id),
                time,
                datacontenttype: "application/json".to_string(),
                workspaceid: self.workspace_id.clone(),
                data: edge.clone(),
            };
            if self.seen.len() >= MAX_DISCOVERED_EDGES {
                // Reset dedup cache when full so ephemeral IP/port churn cannot grow memory unboundedly.
                self.seen.clear();
            }
            self.seen.insert(key, edge);
            emitted.push(event);
        }
        emitted
    }

    /// Reset deduplication state (e.g. for periodic full topology reconciliation).
    pub fn reset(&mut self) {
        self.seen.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_PROC_NET_TCP: &str = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00:00000000   100        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0A00000A:C350 6401A8C0:1538 01 00000400:00000000 02:00000001 00000000   100        0 23456 2 0000000000000000 20 4 30 10 -1
   2: 0A00000A:C351 0100007F:01BB 01 00000020:00000010 00:00000000 00000000   100        0 34567 1 0000000000000000 20 4 30 10 -1
   3: 0A00000A:C352 04030201:0050 06 00000000:00000000 03:00000000 00000000     0        0 0 3 0000000000000000
";

    #[test]
    fn proc_net_tcp_parses_established_edges_and_skips_listen_or_timewait() {
        let edges = ProcNetTcpFallbackProbe::parse_proc_net_tcp(
            SAMPLE_PROC_NET_TCP,
            4242,
            "order-api",
            1_700_000_000_000,
        )
        .expect("parse sample /proc/net/tcp");

        assert_eq!(edges.len(), 2);

        assert_eq!(edges[0].src_pid, 4242);
        assert_eq!(edges[0].src_service, "order-api");
        assert_eq!(edges[0].dst_ip, "192.168.1.100");
        assert_eq!(edges[0].dst_port, 5432);
        assert_eq!(edges[0].protocol, "tcp");
        assert_eq!(edges[0].tx_queue_bytes, 0x400);

        assert_eq!(edges[1].dst_ip, "127.0.0.1");
        assert_eq!(edges[1].dst_port, 443);
        assert_eq!(edges[1].tx_queue_bytes, 0x20);
    }

    #[test]
    fn proc_net_tcp_rejects_malformed_hex_address() {
        let err = ProcNetTcpFallbackProbe::decode_hex_addr_v4("ZZZZ:0050")
            .expect_err("invalid hex should fail");
        assert!(matches!(err, ProbeError::Parse(_)));
    }

    const SAMPLE_PROC_NET_TCP6: &str = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000   100        0 11111 1 0000000000000000 100 0 0 10 0
   1: 0000000000000000FFFF00000A00000A:C350 0000000000000000FFFF00006401A8C0:1538 01 00000100:00000000 02:00000001 00000000   100        0 22222 2 0000000000000000 20 4 30 10 -1
   2: 00000000000000000000000001000000:C351 00000000000000000000000001000000:01BB 01 00000040:00000000 00:00000000 00000000   100        0 33333 1 0000000000000000 20 4 30 10 -1
   3: B80D0120000000000000000002000000:C352 B80D0120000000000000000001000000:18EB 01 00000080:00000010 00:00000000 00000000   100        0 44444 1 0000000000000000 20 4 30 10 -1
   4: 000080FE000000000000000001000000:C353 000080FE000000000000000001000000:1F90 06 00000000:00000000 03:00000000 00000000     0        0 0 3 0000000000000000
";

    #[test]
    fn proc_net_tcp6_parses_ipv4_mapped_and_native_ipv6_edges() {
        let edges = ProcNetTcpFallbackProbe::parse_proc_net_tcp6(
            SAMPLE_PROC_NET_TCP6,
            7777,
            "payment-api",
            1_700_000_005_000,
        )
        .expect("parse sample /proc/net/tcp6");

        assert_eq!(edges.len(), 3);

        // ::ffff:192.168.1.100:5432 normalized to dotted-quad IPv4
        assert_eq!(edges[0].src_pid, 7777);
        assert_eq!(edges[0].src_service, "payment-api");
        assert_eq!(edges[0].dst_ip, "192.168.1.100");
        assert_eq!(edges[0].dst_port, 5432);
        assert_eq!(edges[0].tx_queue_bytes, 0x100);

        // ::1:443 native IPv6 loopback
        assert_eq!(edges[1].dst_ip, "::1");
        assert_eq!(edges[1].dst_port, 443);
        assert_eq!(edges[1].tx_queue_bytes, 0x40);

        // 2001:db8::1:6379 native IPv6 global
        assert_eq!(edges[2].dst_ip, "2001:db8::1");
        assert_eq!(edges[2].dst_port, 6379);
        assert_eq!(edges[2].tx_queue_bytes, 0x80);
    }

    #[test]
    fn proc_net_tcp6_rejects_malformed_address() {
        assert!(ProcNetTcpFallbackProbe::decode_hex_addr_v6("6401A8C0:1538").is_err());
        assert!(ProcNetTcpFallbackProbe::decode_hex_addr_v6(
            "ZZZZ0000000000000000000000000000:0050"
        )
        .is_err());
        assert!(ProcNetTcpFallbackProbe::decode_hex_addr_v6(
            "00000000000000000000000001000000"
        )
        .is_err());
    }

    #[test]
    fn proc_net_tcp_dual_stack_collects_and_deduplicates_v4_and_v6_mapped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let p4 = dir.path().join("tcp");
        let p6 = dir.path().join("tcp6");
        std::fs::write(&p4, SAMPLE_PROC_NET_TCP).expect("write tcp");
        std::fs::write(&p6, SAMPLE_PROC_NET_TCP6).expect("write tcp6");

        let probe = ProcNetTcpFallbackProbe::new(&p4, 55, "gateway").with_ipv6_path(&p6);
        assert_eq!(probe.backend_name(), "procfs_net_tcp_dual_stack");

        let edges = probe.collect_edges(1_700_000_010_000).expect("dual-stack collect");
        assert_eq!(edges.len(), 5);

        let mut emitter = TopologyDiscoveryEmitter::new("ws-prod", "agent-dual");
        let emitted = emitter.ingest(edges);
        // 192.168.1.100:5432 appears in both tcp and tcp6 (::ffff:192.168.1.100:5432) -> deduplicated to 4 unique edges.
        assert_eq!(emitted.len(), 4);
        assert_eq!(emitter.tracked_edge_count(), 4);
    }

    #[test]
    fn ring_event_decoder_round_trips_32_byte_le_frame() {
        let original = AyaRingEvent {
            src_pid: 9001,
            dst_ip: Ipv4Addr::new(10, 42, 0, 19),
            dst_port: 6379,
            protocol: PROTO_TCP,
            event_kind: 2,
            cgroup_hash: 0xDEAD_BEEF,
            tx_queue_bytes: 8_192,
            observed_at_ms: 1_760_000_123_456,
        };
        let encoded = original.encode();
        assert_eq!(encoded.len(), RING_EVENT_SIZE);

        let decoded = AyaRingEventDecoder::decode(&encoded).expect("decode ring event");
        assert_eq!(decoded, original);

        let edge = decoded
            .into_dependency_edge("checkout-svc")
            .expect("convert to edge");
        assert_eq!(edge.src_pid, 9001);
        assert_eq!(edge.src_service, "checkout-svc");
        assert_eq!(edge.dst_ip, "10.42.0.19");
        assert_eq!(edge.dst_port, 6379);
        assert_eq!(edge.protocol, "tcp");
        assert_eq!(edge.tx_queue_bytes, 8_192);
        assert_eq!(edge.observed_at_ms, 1_760_000_123_456);
    }

    #[test]
    fn ring_event_decoder_validates_batch_alignment_and_protocol() {
        let err = AyaRingEventDecoder::decode(&[0u8; 16]).expect_err("short frame must fail");
        assert!(matches!(
            err,
            ProbeError::TruncatedFrame {
                expected: 32,
                actual: 16
            }
        ));

        let mut bad_proto = AyaRingEvent {
            src_pid: 1,
            dst_ip: Ipv4Addr::new(127, 0, 0, 1),
            dst_port: 53,
            protocol: PROTO_UDP,
            event_kind: 1,
            cgroup_hash: 0,
            tx_queue_bytes: 64,
            observed_at_ms: 1_000,
        }
        .encode();
        bad_proto[10] = 250;
        let err = AyaRingEventDecoder::decode(&bad_proto).expect_err("unknown proto must fail");
        assert!(matches!(err, ProbeError::InvalidProtocol(250)));

        let err =
            AyaRingEventDecoder::decode_batch(&[0u8; 40]).expect_err("unaligned batch must fail");
        assert!(matches!(
            err,
            ProbeError::UnalignedBatch {
                actual: 40,
                frame_size: 32
            }
        ));
    }

    #[test]
    fn topology_emitter_deduplicates_edges_and_serializes_cloudevent_json() {
        let mut emitter = TopologyDiscoveryEmitter::new("ws-prod", "agent-01");
        let e1 = DependencyEdge {
            src_pid: 100,
            src_service: "api-gateway".to_string(),
            dst_ip: "10.0.1.25".to_string(),
            dst_port: 5432,
            protocol: "tcp".to_string(),
            tx_queue_bytes: 512,
            observed_at_ms: 1_760_000_001_000,
        };
        let e1_dup = DependencyEdge {
            src_pid: 101,
            tx_queue_bytes: 1024,
            observed_at_ms: 1_760_000_002_000,
            ..e1.clone()
        };
        let e2 = DependencyEdge {
            dst_port: 6379,
            tx_queue_bytes: 256,
            ..e1.clone()
        };

        let first_batch = emitter.ingest(vec![e1.clone(), e1_dup, e2]);
        assert_eq!(first_batch.len(), 2);
        assert_eq!(emitter.tracked_edge_count(), 2);

        // Duplicate edge updated latest tx_queue_bytes and advanced timestamp without re-emitting.
        let tracked = emitter
            .tracked_edge(&e1.dedup_key())
            .expect("tracked first edge");
        assert_eq!(tracked.tx_queue_bytes, 1024);
        assert_eq!(tracked.observed_at_ms, 1_760_000_002_000);
        assert_eq!(tracked.src_pid, 101);

        // Second identical batch emits nothing.
        let second_batch = emitter.ingest(vec![e1]);
        assert!(second_batch.is_empty());

        // Validate CloudEvent 1.0 JSON structure matching cloudevent.schema.json `.vN` pattern.
        let json_str = first_batch[0].to_json().expect("serialize CloudEvent");
        let val: serde_json::Value = serde_json::from_str(&json_str).expect("parse CloudEvent");
        assert_eq!(val["specversion"], "1.0");
        assert_eq!(val["type"], "intermind.topology.discovered.v1");
        assert_eq!(val["subject"], "intermind.v1.ws-prod.topology.discovered");
        assert_eq!(val["source"], "urn:intermind:edge-agent:agent-01");
        assert_eq!(val["workspaceid"], "ws-prod");
        assert_eq!(val["datacontenttype"], "application/json");
        assert_eq!(val["data"]["dst_ip"], "10.0.1.25");
        assert_eq!(val["data"]["dst_port"], 5432);
        assert_eq!(val["data"]["tx_queue_bytes"], 512);
    }

    #[test]
    fn parse_proc_net_tcp_caps_at_max_discovered_edges() {
        let mut content = String::from(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
        );
        for i in 0..(MAX_DISCOVERED_EDGES + 50) {
            let port = ((i % 60_000) + 1) as u16;
            content.push_str(&format!(
                " {i:3}: 0A00000A:C350 6401A8C0:{port:04X} 01 00000010:00000000 00:00000000 00000000   100        0 {i} 1 0000000000000000 20 4 30 10 -1\n"
            ));
        }

        let edges = ProcNetTcpFallbackProbe::parse_proc_net_tcp(
            &content,
            1000,
            "cap-svc",
            1_700_000_000_000,
        )
        .expect("bounded parse should succeed");
        assert_eq!(edges.len(), MAX_DISCOVERED_EDGES);
    }

    #[test]
    fn read_bounded_proc_file_trims_truncated_partial_line() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("tcp");
        let header = "  sl  local_address rem_address   st tx_queue rx_queue\n";
        let row1 = "   0: 0A00000A:C350 6401A8C0:1538 01 00000400:00000000\n";
        let row2 = "   1: 0A00000A:C351 0100007F:01BB 01 00000020:00000010\n";
        let full = format!("{header}{row1}{row2}");
        std::fs::write(&path, &full).expect("write tcp");

        // Cap midway through row2 so it gets truncated before its newline.
        let cap = header.len() + row1.len() + 18;
        let bounded = read_bounded_proc_file(&path, cap).expect("bounded read should succeed");
        assert_eq!(bounded, format!("{header}{row1}"));

        let edges = ProcNetTcpFallbackProbe::parse_proc_net_tcp(
            &bounded,
            42,
            "trim-svc",
            1_700_000_000_000,
        )
        .expect("parse trimmed content");
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].dst_ip, "192.168.1.100");
        assert_eq!(edges[0].dst_port, 5432);
    }

    #[test]
    fn ring_event_decoder_rejects_batch_exceeding_max_discovered_edges() {
        let oversized = vec![0u8; (MAX_DISCOVERED_EDGES + 1) * RING_EVENT_SIZE];
        let err =
            AyaRingEventDecoder::decode_batch(&oversized).expect_err("oversized batch must fail");
        assert!(matches!(
            err,
            ProbeError::BatchTooLarge {
                count,
                max,
            } if count == MAX_DISCOVERED_EDGES + 1 && max == MAX_DISCOVERED_EDGES
        ));
    }

    #[test]
    fn proc_net_tcp6_rejects_32_byte_multibyte_utf8_without_panicking() {
        // 10 * 3-byte UTF-8 chars + 2 ASCII bytes = 32 bytes; byte offset 8 falls inside a char.
        let utf8_32_bytes = format!("{}{}:0050", "中".repeat(10), "ab");
        assert_eq!(utf8_32_bytes.split_once(':').unwrap().0.len(), 32);
        let err = ProcNetTcpFallbackProbe::decode_hex_addr_v6(&utf8_32_bytes)
            .expect_err("non-ASCII 32-byte IPv6 token must return Parse error");
        assert!(matches!(err, ProbeError::Parse(_)));
    }

    #[test]
    fn topology_emitter_bounds_seen_map_at_max_discovered_edges() {
        let mut emitter = TopologyDiscoveryEmitter::new("ws-prod", "agent-bound");
        let total = MAX_DISCOVERED_EDGES + 250;
        let edges: Vec<DependencyEdge> = (0..total)
            .map(|i| DependencyEdge {
                src_pid: 1,
                src_service: "svc".to_string(),
                dst_ip: format!("10.{}.{}.{}", (i / 65_536) % 256, (i / 256) % 256, i % 256),
                dst_port: (1000 + (i % 50_000)) as u16,
                protocol: "tcp".to_string(),
                tx_queue_bytes: 0,
                observed_at_ms: 1_760_000_000_000 + i as u64,
            })
            .collect();

        let emitted = emitter.ingest(edges);
        assert_eq!(emitted.len(), total);
        assert!(
            emitter.tracked_edge_count() <= MAX_DISCOVERED_EDGES,
            "seen map grew to {}, exceeding MAX_DISCOVERED_EDGES ({MAX_DISCOVERED_EDGES})",
            emitter.tracked_edge_count()
        );
    }
}
