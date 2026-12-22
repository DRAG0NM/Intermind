//! Intermind v2.2 edge telemetry agent library.

pub mod compression;
pub mod probe;
pub mod protocol;
pub mod tunnel;
pub mod wal;

pub use compression::{CompressionError, DictCodec, DictStats, DEFAULT_DICT_SIZE_BYTES};
pub use probe::{AdaptiveSampler, HostMetrics, SamplerThresholds, SamplingMode};
pub use protocol::{
    BurstProcessSample, ControlCommand, ControlHeartbeat, ControlHello, FrameAck, FrameKind,
    InventorySnapshot, KeyValue, ProcessEntry, ProtocolError, TelemetryDeltaFrame, WireEnvelope,
    ALPN_PROTOCOL,
};
pub use tunnel::{ActiveTransport, TunnelConfig, TunnelError, TunnelTransport};
pub use wal::{DiskWal, WalConfig, WalError, WalRecord};
