//! Kernel-ABI `SockConnectEvent` layout and `aya` eBPF runtime capability probe scaffold.
//!
//! This module does NOT require `aya` kernel dependencies for default cross-platform builds.
//! When compiled with `--features ebpf-aya` on Linux kernels `>= 5.8` with `/sys/fs/bpf`
//! mounted and CO-RE BTF (`/sys/kernel/btf/vmlinux`) available, callers can select
//! `BackendMode::AyaRingBuf`; on all other hosts it cleanly falls back to
//! `BackendMode::ProcNetDualStackFallback`.

use std::fmt;
use std::net::Ipv4Addr;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::ebpf_probe::{AyaRingEvent, DependencyEdge, ProbeError, MAX_DISCOVERED_EDGES};

pub const SOCK_CONNECT_EVENT_SIZE: usize = 32;
pub const BPF_FS_PATH: &str = "/sys/fs/bpf";
pub const BTF_VMLINUX_PATH: &str = "/sys/kernel/btf/vmlinux";
pub const PROC_OSRELEASE_PATH: &str = "/proc/sys/kernel/osrelease";
pub const MIN_RINGBUF_KERNEL_MAJOR: u32 = 5;
pub const MIN_RINGBUF_KERNEL_MINOR: u32 = 8;

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

/// Kernel-ABI-aligned 32-byte little-endian socket connect event matching Linux eBPF
/// `BPF_MAP_TYPE_RINGBUF` layout with zero implicit padding bytes.
///
/// Field layout:
/// - `[0..4]`   `src_pid: u32`
/// - `[4..8]`   `dst_ipv4: [u8; 4]` (network byte order octets)
/// - `[8..10]`  `dst_port: u16`
/// - `[10]`     `protocol: u8` (`6` = tcp, `17` = udp)
/// - `[11]`     `event_kind: u8` (`1` = connect, `2` = established, `3` = tx_queue_update)
/// - `[12..16]` `cgroup_hash: u32`
/// - `[16..24]` `tx_queue_bytes: u64`
/// - `[24..32]` `observed_at_ms: u64`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockConnectEvent {
    pub src_pid: u32,
    pub dst_ipv4: [u8; 4],
    pub dst_port: u16,
    pub protocol: u8,
    pub event_kind: u8,
    pub cgroup_hash: u32,
    pub tx_queue_bytes: u64,
    pub observed_at_ms: u64,
}

const _: () = assert!(std::mem::size_of::<SockConnectEvent>() == SOCK_CONNECT_EVENT_SIZE);
const _: () = assert!(std::mem::align_of::<SockConnectEvent>() == 8);

impl SockConnectEvent {
    pub fn protocol_name(&self) -> Result<&'static str, ProbeError> {
        match self.protocol {
            PROTO_TCP => Ok("tcp"),
            PROTO_UDP => Ok("udp"),
            other => Err(ProbeError::InvalidProtocol(other)),
        }
    }

    pub fn dst_ip(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.dst_ipv4)
    }

    /// Encode into a fixed 32-byte little-endian buffer.
    pub fn to_le_bytes(&self) -> [u8; SOCK_CONNECT_EVENT_SIZE] {
        let mut buf = [0u8; SOCK_CONNECT_EVENT_SIZE];
        buf[0..4].copy_from_slice(&self.src_pid.to_le_bytes());
        buf[4..8].copy_from_slice(&self.dst_ipv4);
        buf[8..10].copy_from_slice(&self.dst_port.to_le_bytes());
        buf[10] = self.protocol;
        buf[11] = self.event_kind;
        buf[12..16].copy_from_slice(&self.cgroup_hash.to_le_bytes());
        buf[16..24].copy_from_slice(&self.tx_queue_bytes.to_le_bytes());
        buf[24..32].copy_from_slice(&self.observed_at_ms.to_le_bytes());
        buf
    }

    /// Zero-copy view of the event as a 32-byte slice on little-endian targets.
    #[cfg(target_endian = "little")]
    pub fn as_bytes(&self) -> &[u8; SOCK_CONNECT_EVENT_SIZE] {
        // SAFETY: `SockConnectEvent` is `#[repr(C)]`, exactly 32 bytes with zero padding,
        // and all byte patterns are valid for `u8`.
        unsafe { &*(self as *const Self as *const [u8; SOCK_CONNECT_EVENT_SIZE]) }
    }

    /// Decode a 32-byte little-endian ring-buffer frame (works regardless of pointer alignment).
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, ProbeError> {
        if bytes.len() < SOCK_CONNECT_EVENT_SIZE {
            return Err(ProbeError::TruncatedFrame {
                expected: SOCK_CONNECT_EVENT_SIZE,
                actual: bytes.len(),
            });
        }
        let event = Self {
            src_pid: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            dst_ipv4: [bytes[4], bytes[5], bytes[6], bytes[7]],
            dst_port: u16::from_le_bytes([bytes[8], bytes[9]]),
            protocol: bytes[10],
            event_kind: bytes[11],
            cgroup_hash: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            tx_queue_bytes: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            observed_at_ms: u64::from_le_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                bytes[31],
            ]),
        };
        let _ = event.protocol_name()?;
        Ok(event)
    }

    /// Zero-copy cast of an aligned 32-byte little-endian ring-buffer slot into `&SockConnectEvent`.
    /// Returns an error if the buffer is truncated, unaligned, or has an invalid protocol byte.
    #[cfg(target_endian = "little")]
    pub fn try_cast_ref(bytes: &[u8]) -> Result<&Self, ProbeError> {
        if bytes.len() < SOCK_CONNECT_EVENT_SIZE {
            return Err(ProbeError::TruncatedFrame {
                expected: SOCK_CONNECT_EVENT_SIZE,
                actual: bytes.len(),
            });
        }
        let align = std::mem::align_of::<Self>();
        if (bytes.as_ptr() as usize) % align != 0 {
            return Err(ProbeError::Parse(format!(
                "ring-buffer frame pointer is not {align}-byte aligned for zero-copy cast"
            )));
        }
        let proto = bytes[10];
        if proto != PROTO_TCP && proto != PROTO_UDP {
            return Err(ProbeError::InvalidProtocol(proto));
        }
        // SAFETY: `bytes` has length >= 32, matches `align_of::<Self>()`, `SockConnectEvent`
        // is `#[repr(C)]` with zero padding bytes and every bit pattern is valid for its
        // integer fields, and the returned lifetime is tied to `bytes`.
        Ok(unsafe { &*(bytes.as_ptr() as *const Self) })
    }

    /// Decode a contiguous batch of 32-byte little-endian ring-buffer frames.
    pub fn decode_batch(bytes: &[u8]) -> Result<Vec<Self>, ProbeError> {
        if bytes.len() % SOCK_CONNECT_EVENT_SIZE != 0 {
            return Err(ProbeError::UnalignedBatch {
                actual: bytes.len(),
                frame_size: SOCK_CONNECT_EVENT_SIZE,
            });
        }
        let count = bytes.len() / SOCK_CONNECT_EVENT_SIZE;
        if count > MAX_DISCOVERED_EDGES {
            return Err(ProbeError::BatchTooLarge {
                count,
                max: MAX_DISCOVERED_EDGES,
            });
        }
        let mut out = Vec::with_capacity(count);
        for chunk in bytes.chunks_exact(SOCK_CONNECT_EVENT_SIZE) {
            out.push(Self::from_le_bytes(chunk)?);
        }
        Ok(out)
    }

    pub fn to_aya_ring_event(self) -> AyaRingEvent {
        AyaRingEvent {
            src_pid: self.src_pid,
            dst_ip: self.dst_ip(),
            dst_port: self.dst_port,
            protocol: self.protocol,
            event_kind: self.event_kind,
            cgroup_hash: self.cgroup_hash,
            tx_queue_bytes: self.tx_queue_bytes,
            observed_at_ms: self.observed_at_ms,
        }
    }

    pub fn into_dependency_edge(
        self,
        src_service: impl Into<String>,
    ) -> Result<DependencyEdge, ProbeError> {
        let protocol = self.protocol_name()?.to_string();
        Ok(DependencyEdge {
            src_pid: self.src_pid,
            src_service: src_service.into(),
            dst_ip: self.dst_ip().to_string(),
            dst_port: self.dst_port,
            protocol,
            tx_queue_bytes: self.tx_queue_bytes,
            observed_at_ms: self.observed_at_ms,
        })
    }
}

impl From<AyaRingEvent> for SockConnectEvent {
    fn from(ev: AyaRingEvent) -> Self {
        Self {
            src_pid: ev.src_pid,
            dst_ipv4: ev.dst_ip.octets(),
            dst_port: ev.dst_port,
            protocol: ev.protocol,
            event_kind: ev.event_kind,
            cgroup_hash: ev.cgroup_hash,
            tx_queue_bytes: ev.tx_queue_bytes,
            observed_at_ms: ev.observed_at_ms,
        }
    }
}

/// Parsed Linux kernel release version (`major.minor.patch`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct KernelVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl KernelVersion {
    /// Parse a Linux `/proc/sys/kernel/osrelease` string such as `"5.15.0-91-generic"`,
    /// `"6.8.12-arch1-1"`, or `"6.1"`.
    pub fn parse(osrelease: &str) -> Result<Self, ProbeError> {
        let core = osrelease
            .trim()
            .split(|c: char| c == '-' || c == '+' || c.is_whitespace())
            .next()
            .unwrap_or("");
        if core.is_empty() {
            return Err(ProbeError::Parse(format!(
                "empty kernel version string `{osrelease}`"
            )));
        }
        let mut parts = core.split('.');
        let major = parts
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or_else(|| ProbeError::Parse(format!("invalid kernel major in `{osrelease}`")))?;
        let minor = parts
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or_else(|| ProbeError::Parse(format!("invalid kernel minor in `{osrelease}`")))?;
        let patch = match parts.next() {
            Some(raw) => raw.parse::<u32>().map_err(|_| {
                ProbeError::Parse(format!("invalid kernel patch in `{osrelease}`"))
            })?,
            None => 0,
        };
        Ok(Self {
            major,
            minor,
            patch,
        })
    }

    /// `BPF_MAP_TYPE_RINGBUF` was introduced in Linux 5.8.
    pub fn supports_bpf_ringbuf(&self) -> bool {
        (self.major, self.minor) >= (MIN_RINGBUF_KERNEL_MAJOR, MIN_RINGBUF_KERNEL_MINOR)
    }
}

impl fmt::Display for KernelVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Selected socket discovery backend mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendMode {
    AyaRingBuf,
    ProcNetDualStackFallback,
}

/// Runtime probe report describing eBPF/CO-RE/ringbuf prerequisites on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfKernelCapabilities {
    pub is_linux: bool,
    pub kernel_version: Option<KernelVersion>,
    pub bpf_fs_mounted: bool,
    pub btf_vmlinux_available: bool,
    pub ringbuf_supported: bool,
    pub aya_feature_enabled: bool,
    pub selected_backend: BackendMode,
    pub fallback_reason: Option<String>,
}

impl EbpfKernelCapabilities {
    /// Probe the current host using standard Linux runtime paths.
    pub fn probe() -> Self {
        Self::probe_from_paths(
            cfg!(target_os = "linux"),
            Path::new(PROC_OSRELEASE_PATH),
            Path::new(BPF_FS_PATH),
            Path::new(BTF_VMLINUX_PATH),
        )
    }

    /// Probe runtime prerequisites from explicit filesystem paths (testable on any platform).
    pub fn probe_from_paths(
        is_linux: bool,
        osrelease_path: &Path,
        bpffs_path: &Path,
        btf_path: &Path,
    ) -> Self {
        let osrelease = if is_linux {
            std::fs::read_to_string(osrelease_path).ok()
        } else {
            None
        };
        let bpf_fs_mounted = is_linux && bpffs_path.is_dir();
        let btf_vmlinux_available = is_linux && btf_path.is_file();
        Self::evaluate(
            is_linux,
            osrelease.as_deref(),
            bpf_fs_mounted,
            btf_vmlinux_available,
            cfg!(feature = "ebpf-aya"),
        )
    }

    /// Pure backend selection policy given probed host signals.
    pub fn evaluate(
        is_linux: bool,
        osrelease: Option<&str>,
        bpf_fs_mounted: bool,
        btf_vmlinux_available: bool,
        aya_feature_enabled: bool,
    ) -> Self {
        let kernel_version = osrelease.and_then(|s| KernelVersion::parse(s).ok());
        let ringbuf_supported = kernel_version
            .map(|v| v.supports_bpf_ringbuf())
            .unwrap_or(false);

        let fallback_reason = if !is_linux {
            Some("non-Linux host OS; using /proc/net fallback interface".to_string())
        } else if kernel_version.is_none() {
            Some("unable to parse Linux kernel version from /proc/sys/kernel/osrelease".to_string())
        } else if !ringbuf_supported {
            Some(format!(
                "kernel {} is older than 5.8 required for BPF_MAP_TYPE_RINGBUF",
                kernel_version.unwrap()
            ))
        } else if !bpf_fs_mounted {
            Some("/sys/fs/bpf is not mounted".to_string())
        } else if !btf_vmlinux_available {
            Some("/sys/kernel/btf/vmlinux CO-RE BTF info is unavailable".to_string())
        } else {
            None
        };

        let selected_backend = if fallback_reason.is_none() {
            BackendMode::AyaRingBuf
        } else {
            BackendMode::ProcNetDualStackFallback
        };

        Self {
            is_linux,
            kernel_version,
            bpf_fs_mounted,
            btf_vmlinux_available,
            ringbuf_supported,
            aya_feature_enabled,
            selected_backend,
            fallback_reason,
        }
    }

    /// Returns `true` only when the kernel supports `BPF_MAP_TYPE_RINGBUF` with CO-RE BTF
    /// and the optional `ebpf-aya` Cargo feature is compiled in.
    pub fn can_attach_live_aya(&self) -> bool {
        self.selected_backend == BackendMode::AyaRingBuf && self.aya_feature_enabled
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sock_connect_event_abi_size_and_roundtrip() {
        assert_eq!(std::mem::size_of::<SockConnectEvent>(), 32);
        assert_eq!(std::mem::align_of::<SockConnectEvent>(), 8);

        let event = SockConnectEvent {
            src_pid: 4242,
            dst_ipv4: [10, 20, 30, 40],
            dst_port: 5432,
            protocol: PROTO_TCP,
            event_kind: 1,
            cgroup_hash: 0xCAFE_BABE,
            tx_queue_bytes: 4096,
            observed_at_ms: 1_760_000_000_999,
        };

        let le = event.to_le_bytes();
        assert_eq!(le.len(), SOCK_CONNECT_EVENT_SIZE);

        let decoded = SockConnectEvent::from_le_bytes(&le).expect("decode LE");
        assert_eq!(decoded, event);

        #[cfg(target_endian = "little")]
        {
            assert_eq!(event.as_bytes(), &le);

            // Force 8-byte alignment for zero-copy cast verification.
            let mut aligned = [0u64; 4];
            let dst: &mut [u8] = unsafe {
                std::slice::from_raw_parts_mut(aligned.as_mut_ptr() as *mut u8, 32)
            };
            dst.copy_from_slice(&le);
            let casted = SockConnectEvent::try_cast_ref(dst).expect("zero-copy cast");
            assert_eq!(casted, &event);

            // Unaligned pointer must be rejected safely.
            let mut padded = [0u8; 40];
            padded[1..33].copy_from_slice(&le);
            assert!(SockConnectEvent::try_cast_ref(&padded[1..33]).is_err());
        }

        // Round-trip through AyaRingEvent and DependencyEdge.
        let ring = event.to_aya_ring_event();
        assert_eq!(SockConnectEvent::from(ring.clone()), event);
        let edge = event
            .into_dependency_edge("billing-api")
            .expect("convert edge");
        assert_eq!(edge.src_pid, 4242);
        assert_eq!(edge.dst_ip, "10.20.30.40");
        assert_eq!(edge.dst_port, 5432);
        assert_eq!(edge.protocol, "tcp");
    }

    #[test]
    fn sock_connect_event_rejects_short_unaligned_and_bad_protocol() {
        assert!(matches!(
            SockConnectEvent::from_le_bytes(&[0u8; 16]),
            Err(ProbeError::TruncatedFrame {
                expected: 32,
                actual: 16
            })
        ));
        assert!(matches!(
            SockConnectEvent::decode_batch(&[0u8; 33]),
            Err(ProbeError::UnalignedBatch {
                actual: 33,
                frame_size: 32
            })
        ));
        let mut bad = [0u8; 32];
        bad[10] = 99;
        assert!(matches!(
            SockConnectEvent::from_le_bytes(&bad),
            Err(ProbeError::InvalidProtocol(99))
        ));
    }

    #[test]
    fn kernel_version_parsing_and_ringbuf_threshold() {
        let v515 = KernelVersion::parse("5.15.0-91-generic\n").expect("parse 5.15");
        assert_eq!(
            v515,
            KernelVersion {
                major: 5,
                minor: 15,
                patch: 0
            }
        );
        assert!(v515.supports_bpf_ringbuf());
        assert_eq!(v515.to_string(), "5.15.0");

        let v58 = KernelVersion::parse("5.8.0").expect("parse 5.8");
        assert!(v58.supports_bpf_ringbuf());

        let v57 = KernelVersion::parse("5.7.19-1").expect("parse 5.7");
        assert!(!v57.supports_bpf_ringbuf());

        let v54 = KernelVersion::parse("5.4.0-174-generic").expect("parse 5.4");
        assert!(!v54.supports_bpf_ringbuf());

        let v61 = KernelVersion::parse("6.1").expect("parse 6.1");
        assert!(v61.supports_bpf_ringbuf());
        assert_eq!(v61.patch, 0);

        let v612 = KernelVersion::parse("6.12.0-rc3+").expect("parse 6.12-rc3+");
        assert!(v612.supports_bpf_ringbuf());

        assert!(KernelVersion::parse("").is_err());
        assert!(KernelVersion::parse("linux-custom").is_err());
    }

    #[test]
    fn capability_probe_selects_aya_or_fallback_cleanly() {
        // Full Linux 6.8 prerequisites -> AyaRingBuf selected.
        let full = EbpfKernelCapabilities::evaluate(true, Some("6.8.12-arch1-1"), true, true, true);
        assert_eq!(full.selected_backend, BackendMode::AyaRingBuf);
        assert!(full.fallback_reason.is_none());
        assert!(full.can_attach_live_aya());

        // Same kernel without cargo feature -> still selects AyaRingBuf capability, live attach false.
        let no_feat =
            EbpfKernelCapabilities::evaluate(true, Some("6.8.12-arch1-1"), true, true, false);
        assert_eq!(no_feat.selected_backend, BackendMode::AyaRingBuf);
        assert!(!no_feat.can_attach_live_aya());

        // Missing BTF -> fallback.
        let no_btf = EbpfKernelCapabilities::evaluate(true, Some("6.8.12"), true, false, true);
        assert_eq!(no_btf.selected_backend, BackendMode::ProcNetDualStackFallback);
        assert!(no_btf
            .fallback_reason
            .as_deref()
            .is_some_and(|r| r.contains("BTF")));

        // Missing bpffs -> fallback.
        let no_bpffs = EbpfKernelCapabilities::evaluate(true, Some("6.8.12"), false, true, true);
        assert_eq!(
            no_bpffs.selected_backend,
            BackendMode::ProcNetDualStackFallback
        );
        assert!(no_bpffs
            .fallback_reason
            .as_deref()
            .is_some_and(|r| r.contains("/sys/fs/bpf")));

        // Old kernel < 5.8 -> fallback.
        let old = EbpfKernelCapabilities::evaluate(true, Some("5.4.0-174-generic"), true, true, true);
        assert_eq!(old.selected_backend, BackendMode::ProcNetDualStackFallback);
        assert!(!old.ringbuf_supported);
        assert!(old
            .fallback_reason
            .as_deref()
            .is_some_and(|r| r.contains("5.8")));

        // Non-Linux host -> fallback.
        let win = EbpfKernelCapabilities::evaluate(false, None, false, false, false);
        assert_eq!(win.selected_backend, BackendMode::ProcNetDualStackFallback);

        // Path-based probe using tempdir.
        let dir = tempfile::tempdir().expect("tempdir");
        let osrel = dir.path().join("osrelease");
        let bpffs = dir.path().join("bpf");
        let btf = dir.path().join("vmlinux");
        std::fs::write(&osrel, "6.1.75-1\n").unwrap();
        std::fs::create_dir(&bpffs).unwrap();
        std::fs::write(&btf, b"btf").unwrap();
        let probed = EbpfKernelCapabilities::probe_from_paths(true, &osrel, &bpffs, &btf);
        assert_eq!(probed.selected_backend, BackendMode::AyaRingBuf);
        assert_eq!(
            probed.kernel_version,
            Some(KernelVersion {
                major: 6,
                minor: 1,
                patch: 75
            })
        );

        // Live host probe must never panic.
        let _host = EbpfKernelCapabilities::probe();
    }

    #[test]
    fn sock_connect_event_decode_batch_rejects_oversized_batch() {
        let oversized = vec![0u8; (MAX_DISCOVERED_EDGES + 1) * SOCK_CONNECT_EVENT_SIZE];
        let err = SockConnectEvent::decode_batch(&oversized)
            .expect_err("oversized batch must fail before allocating");
        assert!(matches!(
            err,
            ProbeError::BatchTooLarge {
                count,
                max,
            } if count == MAX_DISCOVERED_EDGES + 1 && max == MAX_DISCOVERED_EDGES
        ));
    }
}
