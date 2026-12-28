//! Separated inventory, telemetry, burst, and control wire models for Intermind agents.
//!
//! Frame layout on any bidirectional QUIC or Yamux stream:
//! `[kind: u8][flags: u8][length: u32 BE][payload: length bytes]`
//!
//! When `flags & FLAG_ZSTD_DICT != 0`, `payload` is compressed with the shared
//! 64KB static `zstd` dictionary negotiated for the tunnel session.

use futures_util::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use prost::Message;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::compression::{CompressionError, DictCodec};

/// ALPN token required by both Go `quic-go` gateway and Rust `quinn` agent.
pub const ALPN_PROTOCOL: &[u8] = b"intermind-tunnel/1";

/// Bit flag indicating the frame payload is compressed with the shared zstd dictionary.
pub const FLAG_ZSTD_DICT: u8 = 0x01;

/// Maximum allowed wire frame payload size (16 MiB) to guard against malformed headers.
pub const MAX_FRAME_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Maximum allowed decompressed frame payload size (32 MiB).
pub const MAX_DECOMPRESSED_FRAME_BYTES: usize = 32 * 1024 * 1024;

/// Fixed frame header length: kind (1) + flags (1) + length (4).
pub const FRAME_HEADER_LEN: usize = 6;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("unknown frame kind byte: {0}")]
    UnknownFrameKind(u8),
    #[error("unknown frame flags byte: 0x{0:02x}")]
    UnknownFlags(u8),
    #[error("frame payload size {0} exceeds maximum {1}")]
    FrameTooLarge(usize, usize),
    #[error("truncated frame: expected {expected} bytes, got {actual}")]
    TruncatedFrame { expected: usize, actual: usize },
    #[error("protobuf decode error: {0}")]
    Decode(#[from] prost::DecodeError),
    #[error("compression error: {0}")]
    Compression(#[from] CompressionError),
    #[error("stream io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    ControlHello = 1,
    ControlHeartbeat = 2,
    ControlCommand = 3,
    InventorySnapshot = 10,
    TelemetryDelta = 11,
    BurstProcessSample = 12,
    Ack = 20,
}

impl FrameKind {
    pub fn from_byte(b: u8) -> Result<Self, ProtocolError> {
        match b {
            1 => Ok(Self::ControlHello),
            2 => Ok(Self::ControlHeartbeat),
            3 => Ok(Self::ControlCommand),
            10 => Ok(Self::InventorySnapshot),
            11 => Ok(Self::TelemetryDelta),
            12 => Ok(Self::BurstProcessSample),
            20 => Ok(Self::Ack),
            other => Err(ProtocolError::UnknownFrameKind(other)),
        }
    }
}

#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
pub struct KeyValue {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(string, tag = "2")]
    pub value: String,
}

/// Control-stream handshake sent once on Stream 0 right after mTLS establishment.
#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
pub struct ControlHello {
    #[prost(string, tag = "1")]
    pub agent_id: String,
    #[prost(string, tag = "2")]
    pub workspace_id: String,
    #[prost(string, tag = "3")]
    pub spiffe_id: String,
    #[prost(string, tag = "4")]
    pub agent_version: String,
    #[prost(uint32, tag = "5")]
    pub zstd_dict_id: u32,
    #[prost(string, tag = "6")]
    pub transport_mode: String,
    #[prost(uint64, tag = "7")]
    pub timestamp_ms: u64,
}

/// Periodic liveness heartbeat sent over Stream 0.
#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
pub struct ControlHeartbeat {
    #[prost(string, tag = "1")]
    pub agent_id: String,
    #[prost(uint64, tag = "2")]
    pub timestamp_ms: u64,
    #[prost(uint64, tag = "3")]
    pub last_wal_seq: u64,
    #[prost(string, tag = "4")]
    pub sampling_mode: String,
    #[prost(string, tag = "5")]
    pub transport_mode: String,
}

/// Control plane instruction sent from gateway to agent over Stream 0.
#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
pub struct ControlCommand {
    #[prost(string, tag = "1")]
    pub command_id: String,
    /// One of: "enter_burst", "exit_burst", "request_inventory", "ack", "heartbeat".
    #[prost(string, tag = "2")]
    pub kind: String,
    #[prost(uint64, tag = "3")]
    pub duration_sec: u64,
    #[prost(uint64, tag = "4")]
    pub interval_ms: u64,
    #[prost(uint64, tag = "5")]
    pub ack_seq: u64,
    #[prost(uint64, tag = "6")]
    pub issued_at_ms: u64,
}

/// Explicit acknowledgement frame for telemetry / inventory delivery.
#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
pub struct FrameAck {
    #[prost(uint64, tag = "1")]
    pub ack_seq: u64,
    #[prost(bool, tag = "2")]
    pub ok: bool,
    #[prost(string, tag = "3")]
    pub message: String,
}

/// Low-frequency host inventory snapshot separated from high-frequency telemetry deltas.
#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
pub struct InventorySnapshot {
    #[prost(string, tag = "1")]
    pub agent_id: String,
    #[prost(string, tag = "2")]
    pub workspace_id: String,
    #[prost(string, tag = "3")]
    pub spiffe_id: String,
    #[prost(string, tag = "4")]
    pub hostname: String,
    #[prost(string, tag = "5")]
    pub os: String,
    #[prost(string, tag = "6")]
    pub arch: String,
    #[prost(string, tag = "7")]
    pub kernel_version: String,
    #[prost(uint32, tag = "8")]
    pub cpu_cores: u32,
    #[prost(uint64, tag = "9")]
    pub total_memory_bytes: u64,
    #[prost(string, repeated, tag = "10")]
    pub ip_addresses: Vec<String>,
    #[prost(string, repeated, tag = "11")]
    pub services: Vec<String>,
    #[prost(uint64, tag = "12")]
    pub captured_at_ms: u64,
}

/// High-frequency compact telemetry delta emitted on baseline (15s) or burst (1-2s) ticks.
#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
pub struct TelemetryDeltaFrame {
    #[prost(uint64, tag = "1")]
    pub seq: u64,
    #[prost(string, tag = "2")]
    pub agent_id: String,
    #[prost(string, tag = "3")]
    pub workspace_id: String,
    #[prost(uint64, tag = "4")]
    pub timestamp_ms: u64,
    /// "baseline" or "burst"
    #[prost(string, tag = "5")]
    pub sampling_mode: String,
    #[prost(double, tag = "6")]
    pub cpu_usage_pct: f64,
    #[prost(uint64, tag = "7")]
    pub memory_used_bytes: u64,
    #[prost(uint64, tag = "8")]
    pub memory_total_bytes: u64,
    #[prost(double, tag = "9")]
    pub load_avg_1m: f64,
    #[prost(uint64, tag = "10")]
    pub net_rx_bytes_delta: u64,
    #[prost(uint64, tag = "11")]
    pub net_tx_bytes_delta: u64,
    #[prost(uint64, tag = "12")]
    pub disk_read_bytes_delta: u64,
    #[prost(uint64, tag = "13")]
    pub disk_write_bytes_delta: u64,
    #[prost(double, tag = "14")]
    pub error_rate_pct: f64,
    #[prost(uint32, tag = "15")]
    pub open_fds: u32,
    #[prost(message, repeated, tag = "16")]
    pub labels: Vec<KeyValue>,
}

#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
pub struct ProcessEntry {
    #[prost(uint32, tag = "1")]
    pub pid: u32,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(double, tag = "3")]
    pub cpu_pct: f64,
    #[prost(uint64, tag = "4")]
    pub rss_bytes: u64,
    #[prost(uint32, tag = "5")]
    pub threads: u32,
    #[prost(string, tag = "6")]
    pub state: String,
}

/// Top-N process snapshot collected only during burst escalation windows.
#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
pub struct BurstProcessSample {
    #[prost(uint64, tag = "1")]
    pub seq: u64,
    #[prost(string, tag = "2")]
    pub agent_id: String,
    #[prost(string, tag = "3")]
    pub workspace_id: String,
    #[prost(uint64, tag = "4")]
    pub timestamp_ms: u64,
    #[prost(string, tag = "5")]
    pub trigger_reason: String,
    #[prost(message, repeated, tag = "6")]
    pub top_processes: Vec<ProcessEntry>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum WireEnvelope {
    ControlHello(ControlHello),
    ControlHeartbeat(ControlHeartbeat),
    ControlCommand(ControlCommand),
    InventorySnapshot(InventorySnapshot),
    TelemetryDelta(TelemetryDeltaFrame),
    BurstProcessSample(BurstProcessSample),
    Ack(FrameAck),
}

impl WireEnvelope {
    pub fn kind(&self) -> FrameKind {
        match self {
            Self::ControlHello(_) => FrameKind::ControlHello,
            Self::ControlHeartbeat(_) => FrameKind::ControlHeartbeat,
            Self::ControlCommand(_) => FrameKind::ControlCommand,
            Self::InventorySnapshot(_) => FrameKind::InventorySnapshot,
            Self::TelemetryDelta(_) => FrameKind::TelemetryDelta,
            Self::BurstProcessSample(_) => FrameKind::BurstProcessSample,
            Self::Ack(_) => FrameKind::Ack,
        }
    }

    pub fn sequence(&self) -> Option<u64> {
        match self {
            Self::TelemetryDelta(t) => Some(t.seq),
            Self::BurstProcessSample(b) => Some(b.seq),
            Self::Ack(a) => Some(a.ack_seq),
            _ => None,
        }
    }

    /// Encode inner protobuf payload bytes without the 6-byte frame header.
    pub fn encode_payload(&self) -> Vec<u8> {
        match self {
            Self::ControlHello(m) => m.encode_to_vec(),
            Self::ControlHeartbeat(m) => m.encode_to_vec(),
            Self::ControlCommand(m) => m.encode_to_vec(),
            Self::InventorySnapshot(m) => m.encode_to_vec(),
            Self::TelemetryDelta(m) => m.encode_to_vec(),
            Self::BurstProcessSample(m) => m.encode_to_vec(),
            Self::Ack(m) => m.encode_to_vec(),
        }
    }

    /// Decode inner protobuf payload bytes for a known `FrameKind`.
    pub fn decode_payload(kind: FrameKind, payload: &[u8]) -> Result<Self, ProtocolError> {
        let env = match kind {
            FrameKind::ControlHello => Self::ControlHello(ControlHello::decode(payload)?),
            FrameKind::ControlHeartbeat => {
                Self::ControlHeartbeat(ControlHeartbeat::decode(payload)?)
            }
            FrameKind::ControlCommand => Self::ControlCommand(ControlCommand::decode(payload)?),
            FrameKind::InventorySnapshot => {
                Self::InventorySnapshot(InventorySnapshot::decode(payload)?)
            }
            FrameKind::TelemetryDelta => {
                Self::TelemetryDelta(TelemetryDeltaFrame::decode(payload)?)
            }
            FrameKind::BurstProcessSample => {
                Self::BurstProcessSample(BurstProcessSample::decode(payload)?)
            }
            FrameKind::Ack => Self::Ack(FrameAck::decode(payload)?),
        };
        Ok(env)
    }

    /// Serialize into a self-delimited wire frame, optionally compressed via `DictCodec`.
    pub fn encode_framed(&self, codec: Option<&DictCodec>) -> Result<Vec<u8>, ProtocolError> {
        let raw = self.encode_payload();
        let (flags, payload) = match codec {
            Some(c) => (FLAG_ZSTD_DICT, c.compress(&raw)?),
            None => (0u8, raw),
        };
        if payload.len() > MAX_FRAME_PAYLOAD_BYTES {
            return Err(ProtocolError::FrameTooLarge(
                payload.len(),
                MAX_FRAME_PAYLOAD_BYTES,
            ));
        }

        let mut out = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
        out.push(self.kind() as u8);
        out.push(flags);
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&payload);
        Ok(out)
    }

    /// Parse a single self-delimited wire frame from a byte slice.
    pub fn decode_framed(
        frame: &[u8],
        codec: Option<&DictCodec>,
    ) -> Result<(Self, usize), ProtocolError> {
        if frame.len() < FRAME_HEADER_LEN {
            return Err(ProtocolError::TruncatedFrame {
                expected: FRAME_HEADER_LEN,
                actual: frame.len(),
            });
        }
        let kind = FrameKind::from_byte(frame[0])?;
        let flags = frame[1];
        let len = u32::from_be_bytes([frame[2], frame[3], frame[4], frame[5]]) as usize;
        if len > MAX_FRAME_PAYLOAD_BYTES {
            return Err(ProtocolError::FrameTooLarge(len, MAX_FRAME_PAYLOAD_BYTES));
        }
        let total = FRAME_HEADER_LEN + len;
        if frame.len() < total {
            return Err(ProtocolError::TruncatedFrame {
                expected: total,
                actual: frame.len(),
            });
        }

        let raw_slice = &frame[FRAME_HEADER_LEN..total];
        let env = decode_frame_payload(kind, flags, raw_slice, codec)?;
        Ok((env, total))
    }
}

fn decode_frame_payload(
    kind: FrameKind,
    flags: u8,
    raw_slice: &[u8],
    codec: Option<&DictCodec>,
) -> Result<WireEnvelope, ProtocolError> {
    if flags & !FLAG_ZSTD_DICT != 0 {
        return Err(ProtocolError::UnknownFlags(flags));
    }
    if flags & FLAG_ZSTD_DICT != 0 {
        let c = codec
            .ok_or_else(|| ProtocolError::Compression(CompressionError::MissingDictionary))?;
        let decoded = c.decompress(raw_slice, MAX_DECOMPRESSED_FRAME_BYTES)?;
        WireEnvelope::decode_payload(kind, &decoded)
    } else {
        WireEnvelope::decode_payload(kind, raw_slice)
    }
}

/// Write a framed envelope to any `tokio::io::AsyncWrite` stream (e.g. `quinn::SendStream`).
pub async fn write_envelope_tokio<W>(
    writer: &mut W,
    envelope: &WireEnvelope,
    codec: Option<&DictCodec>,
) -> Result<(), ProtocolError>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    let bytes = envelope.encode_framed(codec)?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Read a framed envelope from any `tokio::io::AsyncRead` stream (e.g. `quinn::RecvStream`).
pub async fn read_envelope_tokio<R>(
    reader: &mut R,
    codec: Option<&DictCodec>,
) -> Result<WireEnvelope, ProtocolError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut header = [0u8; FRAME_HEADER_LEN];
    reader.read_exact(&mut header).await?;
    let kind = FrameKind::from_byte(header[0])?;
    let flags = header[1];
    if flags & !FLAG_ZSTD_DICT != 0 {
        return Err(ProtocolError::UnknownFlags(flags));
    }
    let len = u32::from_be_bytes([header[2], header[3], header[4], header[5]]) as usize;
    if len > MAX_FRAME_PAYLOAD_BYTES {
        return Err(ProtocolError::FrameTooLarge(len, MAX_FRAME_PAYLOAD_BYTES));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    decode_frame_payload(kind, flags, &payload, codec)
}

/// Write a framed envelope to any `futures_util::io::AsyncWrite` stream (e.g. `yamux::Stream`).
pub async fn write_envelope_futures<W>(
    writer: &mut W,
    envelope: &WireEnvelope,
    codec: Option<&DictCodec>,
) -> Result<(), ProtocolError>
where
    W: AsyncWrite + Unpin,
{
    let bytes = envelope.encode_framed(codec)?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Read a framed envelope from any `futures_util::io::AsyncRead` stream (e.g. `yamux::Stream`).
pub async fn read_envelope_futures<R>(
    reader: &mut R,
    codec: Option<&DictCodec>,
) -> Result<WireEnvelope, ProtocolError>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; FRAME_HEADER_LEN];
    reader.read_exact(&mut header).await?;
    let kind = FrameKind::from_byte(header[0])?;
    let flags = header[1];
    if flags & !FLAG_ZSTD_DICT != 0 {
        return Err(ProtocolError::UnknownFlags(flags));
    }
    let len = u32::from_be_bytes([header[2], header[3], header[4], header[5]]) as usize;
    if len > MAX_FRAME_PAYLOAD_BYTES {
        return Err(ProtocolError::FrameTooLarge(len, MAX_FRAME_PAYLOAD_BYTES));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    decode_frame_payload(kind, flags, &payload, codec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_framed_rejects_unknown_flags() {
        let env = WireEnvelope::Ack(FrameAck {
            ack_seq: 1,
            ok: true,
            message: "ok".to_string(),
        });
        let mut framed = env.encode_framed(None).unwrap();
        framed[1] = 0x02;
        let err = WireEnvelope::decode_framed(&framed, None)
            .expect_err("unknown flag bit must be rejected");
        assert!(
            matches!(err, ProtocolError::UnknownFlags(0x02)),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn decode_framed_rejects_truncated_header_and_unknown_kind() {
        for len in 0..FRAME_HEADER_LEN {
            let buf = vec![0u8; len];
            let err = WireEnvelope::decode_framed(&buf, None)
                .expect_err("truncated header must fail");
            assert!(matches!(
                err,
                ProtocolError::TruncatedFrame { expected: FRAME_HEADER_LEN, actual } if actual == len
            ));
        }

        let bad_kind = [0xFFu8, 0x00, 0x00, 0x00, 0x00, 0x00];
        let err = WireEnvelope::decode_framed(&bad_kind, None)
            .expect_err("unknown frame kind must fail");
        assert!(matches!(err, ProtocolError::UnknownFrameKind(0xFF)));
    }
}
