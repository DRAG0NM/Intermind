//! Intermind v2.2 edge telemetry agent library.

pub mod aya_ebpf;
pub mod compression;
pub mod ebpf_bundle;
pub mod ebpf_probe;
pub mod probe;
pub mod protocol;
pub mod tunnel;
pub mod wal;

pub use aya_ebpf::{
    BackendMode, EbpfKernelCapabilities, KernelVersion, SockConnectEvent, BPF_FS_PATH,
    BTF_VMLINUX_PATH, MIN_RINGBUF_KERNEL_MAJOR, MIN_RINGBUF_KERNEL_MINOR, PROC_OSRELEASE_PATH,
    SOCK_CONNECT_EVENT_SIZE,
};
pub use compression::{CompressionError, DictCodec, DictStats, DEFAULT_DICT_SIZE_BYTES};
pub use ebpf_bundle::{
    sign_ebpf_bundle, validate_elf64_bpf_header, EbpfBackendSelection, EbpfBundleError,
    EbpfBundleVerifier, EbpfBytecodeManifest, EbpfLoaderPipeline, SignedEbpfBundle,
    VerifiedEbpfBundle, DEFAULT_MAX_ELF_BYTES, ELF64_HEADER_SIZE, ELFCLASS64, ELFDATA2LSB,
    ELF_MAGIC, EM_BPF, ET_REL, MIN_ELF64_BPF_BYTES,
};
pub use ebpf_probe::{
    AyaRingEvent, AyaRingEventDecoder, DependencyEdge, EbpfProbeBackend, ProbeError,
    ProcNetTcpFallbackProbe, TopologyDiscoveredEvent, TopologyDiscoveryEmitter,
    CLOUD_EVENT_SPEC_VERSION, DEFAULT_PROC_NET_TCP6_PATH, DEFAULT_PROC_NET_TCP_PATH,
    RING_EVENT_SIZE, TOPOLOGY_DISCOVERED_EVENT_TYPE,
};
pub use probe::{AdaptiveSampler, HostMetrics, SamplerThresholds, SamplingMode};
pub use protocol::{
    BurstProcessSample, ControlCommand, ControlHeartbeat, ControlHello, FrameAck, FrameKind,
    InventorySnapshot, KeyValue, ProcessEntry, ProtocolError, TelemetryDeltaFrame, WireEnvelope,
    ALPN_PROTOCOL,
};
pub use tunnel::{ActiveTransport, TunnelConfig, TunnelError, TunnelTransport};
pub use wal::{DiskWal, WalConfig, WalError, WalRecord};
