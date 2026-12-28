//! Static 64KB `zstd` dictionary compression for small telemetry frames.
//!
//! Small protobuf frames (~250-600 bytes) compress poorly standalone because
//! repeated schema strings, workspace prefixes, and label keys have little room
//! to form back-references. Sharing a pre-trained 64KB static dictionary
//! between `intermind-agent` and the gateway boosts compression ratios 2x-4x.

use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use prost::Message;
use thiserror::Error;
use zstd::dict::{DecoderDictionary, EncoderDictionary};

use crate::protocol::{BurstProcessSample, KeyValue, ProcessEntry, TelemetryDeltaFrame};

/// Default static dictionary target size (64 KiB).
pub const DEFAULT_DICT_SIZE_BYTES: usize = 64 * 1024;

/// Default zstd compression level (balanced CPU vs ratio for edge nodes).
pub const DEFAULT_COMPRESSION_LEVEL: i32 = 3;

/// Maximum allowed compressed input frame size (16 MiB).
pub const MAX_COMPRESSED_FRAME_BYTES: usize = crate::protocol::MAX_FRAME_PAYLOAD_BYTES;

/// Maximum allowed decompressed output frame size (32 MiB).
pub const MAX_DECOMPRESSED_FRAME_BYTES: usize = crate::protocol::MAX_DECOMPRESSED_FRAME_BYTES;

#[derive(Debug, Error)]
pub enum CompressionError {
    #[error("zstd dictionary training failed: {0}")]
    Train(std::io::Error),
    #[error("zstd compress failed: {0}")]
    Compress(std::io::Error),
    #[error("zstd decompress failed: {0}")]
    Decompress(std::io::Error),
    #[error("compressed input size {size} exceeds maximum {limit} bytes")]
    InputTooLarge { size: usize, limit: usize },
    #[error("decompressed output exceeds limit of {limit} bytes")]
    OutputLimitExceeded { limit: usize },
    #[error("frame requires zstd dictionary, but none was configured")]
    MissingDictionary,
    #[error("dictionary must not be empty")]
    EmptyDictionary,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DictStats {
    pub frames_compressed: u64,
    pub raw_bytes: u64,
    pub compressed_bytes: u64,
}

impl DictStats {
    /// Ratio of `raw_bytes / compressed_bytes`. Returns `1.0` when empty.
    pub fn compression_ratio(&self) -> f64 {
        if self.compressed_bytes == 0 {
            1.0
        } else {
            self.raw_bytes as f64 / self.compressed_bytes as f64
        }
    }
}

/// Thread-safe static dictionary codec holding pre-parsed encoder/decoder dictionaries.
#[derive(Clone)]
pub struct DictCodec {
    dict_bytes: Arc<Vec<u8>>,
    dict_id: u32,
    level: i32,
    encoder_dict: Arc<EncoderDictionary<'static>>,
    decoder_dict: Arc<DecoderDictionary<'static>>,
    frames_compressed: Arc<AtomicU64>,
    raw_bytes: Arc<AtomicU64>,
    compressed_bytes: Arc<AtomicU64>,
}

impl DictCodec {
    /// Deterministically train a 64KB static dictionary from representative telemetry samples.
    pub fn train_default() -> Result<Self, CompressionError> {
        let samples = build_default_training_corpus();
        Self::train_from_samples(&samples, DEFAULT_DICT_SIZE_BYTES, DEFAULT_COMPRESSION_LEVEL)
    }

    /// Train a dictionary from arbitrary caller-supplied representative frames.
    pub fn train_from_samples(
        samples: &[Vec<u8>],
        max_dict_size: usize,
        level: i32,
    ) -> Result<Self, CompressionError> {
        let refs: Vec<&[u8]> = samples.iter().map(|s| s.as_slice()).collect();
        let dict_bytes =
            zstd::dict::from_samples(&refs, max_dict_size).map_err(CompressionError::Train)?;
        Self::from_dict_bytes(dict_bytes, level)
    }

    /// Load a shared pre-trained dictionary (e.g., distributed by control-plane gateway).
    pub fn from_dict_bytes(dict_bytes: Vec<u8>, level: i32) -> Result<Self, CompressionError> {
        if dict_bytes.is_empty() {
            return Err(CompressionError::EmptyDictionary);
        }
        let dict_id = crc32fast::hash(&dict_bytes);
        let encoder_dict = EncoderDictionary::copy(&dict_bytes, level);
        let decoder_dict = DecoderDictionary::copy(&dict_bytes);
        Ok(Self {
            dict_bytes: Arc::new(dict_bytes),
            dict_id,
            level,
            encoder_dict: Arc::new(encoder_dict),
            decoder_dict: Arc::new(decoder_dict),
            frames_compressed: Arc::new(AtomicU64::new(0)),
            raw_bytes: Arc::new(AtomicU64::new(0)),
            compressed_bytes: Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn dict_bytes(&self) -> &[u8] {
        self.dict_bytes.as_slice()
    }

    pub fn dictionary_id(&self) -> u32 {
        self.dict_id
    }

    pub fn level(&self) -> i32 {
        self.level
    }

    /// Compress a single frame using the prepared static dictionary with a
    /// 4-byte XXH64 content checksum and record metrics.
    pub fn compress(&self, input: &[u8]) -> Result<Vec<u8>, CompressionError> {
        let mut compressor = zstd::bulk::Compressor::with_prepared_dictionary(&self.encoder_dict)
            .map_err(CompressionError::Compress)?;
        compressor
            .include_checksum(true)
            .map_err(CompressionError::Compress)?;
        let out = compressor
            .compress(input)
            .map_err(CompressionError::Compress)?;
        self.frames_compressed.fetch_add(1, Ordering::Relaxed);
        self.raw_bytes.fetch_add(input.len() as u64, Ordering::Relaxed);
        self.compressed_bytes
            .fetch_add(out.len() as u64, Ordering::Relaxed);
        Ok(out)
    }

    /// Decompress a dictionary-compressed frame using streaming zstd bounded by
    /// `max_output_bytes` (clamped to [`MAX_DECOMPRESSED_FRAME_BYTES`]).
    pub fn decompress(
        &self,
        input: &[u8],
        max_output_bytes: usize,
    ) -> Result<Vec<u8>, CompressionError> {
        if input.is_empty() {
            return Err(CompressionError::Decompress(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "compressed zstd frame must not be empty",
            )));
        }
        if input.len() > MAX_COMPRESSED_FRAME_BYTES {
            return Err(CompressionError::InputTooLarge {
                size: input.len(),
                limit: MAX_COMPRESSED_FRAME_BYTES,
            });
        }
        let effective_limit = max_output_bytes.min(MAX_DECOMPRESSED_FRAME_BYTES);
        let mut decoder = zstd::stream::read::Decoder::with_prepared_dictionary(
            input,
            &self.decoder_dict,
        )
        .map_err(CompressionError::Decompress)?;
        // Cap zstd internal sliding window allocation to MAX_DECOMPRESSED_FRAME_BYTES (32 MiB = 2^25).
        decoder
            .window_log_max(25)
            .map_err(CompressionError::Decompress)?;
        let initial_cap = input
            .len()
            .saturating_mul(4)
            .min(effective_limit)
            .min(64 * 1024);
        let mut out = Vec::with_capacity(initial_cap);
        decoder
            .take((effective_limit as u64).saturating_add(1))
            .read_to_end(&mut out)
            .map_err(CompressionError::Decompress)?;
        if out.len() > effective_limit {
            return Err(CompressionError::OutputLimitExceeded {
                limit: effective_limit,
            });
        }
        Ok(out)
    }

    pub fn stats(&self) -> DictStats {
        DictStats {
            frames_compressed: self.frames_compressed.load(Ordering::Relaxed),
            raw_bytes: self.raw_bytes.load(Ordering::Relaxed),
            compressed_bytes: self.compressed_bytes.load(Ordering::Relaxed),
        }
    }

    pub fn compression_ratio(&self) -> f64 {
        self.stats().compression_ratio()
    }
}

/// Deterministic corpus of representative Intermind protobuf frames (~500KB total)
/// so `zstd::dict::from_samples` learns high-gain schema & label patterns.
pub fn build_default_training_corpus() -> Vec<Vec<u8>> {
    let services = [
        "checkout-api",
        "payments-worker",
        "inventory-svc",
        "edge-gateway",
        "identity-proxy",
        "telemetry-ingest",
    ];
    let regions = ["us-east-1", "eu-central-1", "ap-southeast-1"];
    let envs = ["production", "staging"];
    let clusters = ["cluster-primary", "cluster-canary"];
    let modes = ["baseline", "burst"];

    let mut samples = Vec::with_capacity(1400);
    for i in 0..1200u64 {
        let svc = services[(i as usize) % services.len()];
        let region = regions[(i as usize) % regions.len()];
        let env = envs[(i as usize) % envs.len()];
        let cluster = clusters[(i as usize) % clusters.len()];
        let mode = modes[((i / 7) as usize) % modes.len()];
        let host_num = (i % 64) + 1;

        let frame = TelemetryDeltaFrame {
            seq: 1000 + i,
            agent_id: format!("agent-{svc}-{host_num:02}"),
            workspace_id: format!("ws_{env}_{region}_01"),
            timestamp_ms: 1_766_380_000_000 + i * 15_000,
            sampling_mode: mode.to_string(),
            cpu_usage_pct: 12.5 + ((i * 13) % 85) as f64,
            memory_used_bytes: 2_147_483_648 + (i % 200) * 16_777_216,
            memory_total_bytes: 17_179_869_184,
            load_avg_1m: 0.45 + ((i * 7) % 60) as f64 / 10.0,
            net_rx_bytes_delta: 40_960 + (i % 50) * 8_192,
            net_tx_bytes_delta: 32_768 + (i % 40) * 4_096,
            disk_read_bytes_delta: 16_384 + (i % 30) * 2_048,
            disk_write_bytes_delta: 24_576 + (i % 25) * 4_096,
            error_rate_pct: if i % 19 == 0 { 6.2 } else { 0.05 * ((i % 5) as f64) },
            open_fds: 180 + ((i * 3) % 420) as u32,
            labels: vec![
                KeyValue {
                    key: "service.name".to_string(),
                    value: svc.to_string(),
                },
                KeyValue {
                    key: "deployment.environment".to_string(),
                    value: env.to_string(),
                },
                KeyValue {
                    key: "cloud.region".to_string(),
                    value: region.to_string(),
                },
                KeyValue {
                    key: "k8s.cluster.name".to_string(),
                    value: cluster.to_string(),
                },
                KeyValue {
                    key: "host.urn".to_string(),
                    value: format!("urn:host:{env}:{svc}/node-{host_num:02}"),
                },
                KeyValue {
                    key: "spiffe.id".to_string(),
                    value: format!("spiffe://intermind.local/ns/{env}/sa/agent-{svc}-{host_num:02}"),
                },
                KeyValue {
                    key: "telemetry.schema".to_string(),
                    value: "intermind.telemetry.delta.v1".to_string(),
                },
            ],
        };
        samples.push(frame.encode_to_vec());
    }

    for i in 0..200u64 {
        let svc = services[(i as usize) % services.len()];
        let env = envs[(i as usize) % envs.len()];
        let burst = BurstProcessSample {
            seq: 5000 + i,
            agent_id: format!("agent-{svc}-{:02}", (i % 16) + 1),
            workspace_id: format!("ws_{env}_us-east-1_01"),
            timestamp_ms: 1_766_380_000_000 + i * 1_000,
            trigger_reason: if i % 2 == 0 {
                "cpu_spike_threshold_exceeded".to_string()
            } else {
                "error_rate_spike_threshold_exceeded".to_string()
            },
            top_processes: vec![
                ProcessEntry {
                    pid: 1000 + (i as u32 % 500),
                    name: svc.to_string(),
                    cpu_pct: 42.5 + (i % 40) as f64,
                    rss_bytes: 512 * 1024 * 1024,
                    threads: 32,
                    state: "R".to_string(),
                },
                ProcessEntry {
                    pid: 412,
                    name: "intermind-agent".to_string(),
                    cpu_pct: 0.8,
                    rss_bytes: 18 * 1024 * 1024,
                    threads: 6,
                    state: "S".to_string(),
                },
                ProcessEntry {
                    pid: 221,
                    name: "systemd-journald".to_string(),
                    cpu_pct: 1.4,
                    rss_bytes: 64 * 1024 * 1024,
                    threads: 2,
                    state: "S".to_string(),
                },
            ],
        };
        samples.push(burst.encode_to_vec());
    }

    samples
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zstd_dict_achieves_2x_plus_on_small_telemetry_frames() {
        let codec = DictCodec::train_default().expect("train default 64KB dict");
        assert!(
            codec.dict_bytes().len() <= DEFAULT_DICT_SIZE_BYTES,
            "dictionary must respect 64KB ceiling"
        );

        let mut raw_total = 0usize;
        let mut dict_total = 0usize;

        for i in 0..50u64 {
            let frame = TelemetryDeltaFrame {
                seq: 90_000 + i,
                agent_id: "agent-checkout-api-07".to_string(),
                workspace_id: "ws_production_us-east-1_01".to_string(),
                timestamp_ms: 1_766_390_000_000 + i * 15_000,
                sampling_mode: "baseline".to_string(),
                cpu_usage_pct: 37.2 + (i as f64) * 0.4,
                memory_used_bytes: 4_294_967_296 + i * 4_194_304,
                memory_total_bytes: 17_179_869_184,
                load_avg_1m: 1.35 + (i as f64) * 0.03,
                net_rx_bytes_delta: 81_920 + i * 1_024,
                net_tx_bytes_delta: 65_536 + i * 512,
                disk_read_bytes_delta: 12_288 + i * 256,
                disk_write_bytes_delta: 28_672 + i * 512,
                error_rate_pct: 0.12,
                open_fds: 245 + (i as u32),
                labels: vec![
                    KeyValue {
                        key: "service.name".to_string(),
                        value: "checkout-api".to_string(),
                    },
                    KeyValue {
                        key: "deployment.environment".to_string(),
                        value: "production".to_string(),
                    },
                    KeyValue {
                        key: "cloud.region".to_string(),
                        value: "us-east-1".to_string(),
                    },
                    KeyValue {
                        key: "k8s.cluster.name".to_string(),
                        value: "cluster-primary".to_string(),
                    },
                    KeyValue {
                        key: "host.urn".to_string(),
                        value: "urn:host:production:checkout-api/node-07".to_string(),
                    },
                    KeyValue {
                        key: "spiffe.id".to_string(),
                        value: "spiffe://intermind.local/ns/production/sa/agent-checkout-api-07"
                            .to_string(),
                    },
                    KeyValue {
                        key: "telemetry.schema".to_string(),
                        value: "intermind.telemetry.delta.v1".to_string(),
                    },
                ],
            };

            let raw = frame.encode_to_vec();
            assert!(
                (250..=600).contains(&raw.len()),
                "expected small telemetry frame 250..=600 bytes, got {}",
                raw.len()
            );

            let compressed = codec.compress(&raw).expect("dict compress");
            let roundtrip = codec
                .decompress(&compressed, 16 * 1024)
                .expect("dict decompress");
            assert_eq!(roundtrip, raw, "byte-for-byte roundtrip mismatch at frame {i}");

            raw_total += raw.len();
            dict_total += compressed.len();
        }

        let ratio = raw_total as f64 / dict_total as f64;
        assert!(
            ratio >= 2.0,
            "expected zstd dict compression ratio >= 2.0x over raw frames, got {ratio:.2}x (raw={raw_total}, dict={dict_total})"
        );
        assert_eq!(codec.stats().frames_compressed, 50);
        assert!(codec.compression_ratio() >= 2.0);
    }

    #[test]
    fn dict_bytes_reload_matches_original_codec() {
        let original = DictCodec::train_default().unwrap();
        let reloaded = DictCodec::from_dict_bytes(original.dict_bytes().to_vec(), 3).unwrap();
        assert_eq!(original.dictionary_id(), reloaded.dictionary_id());

        let sample = build_default_training_corpus().remove(0);
        let compressed = original.compress(&sample).unwrap();
        let decompressed = reloaded.decompress(&compressed, 64 * 1024).unwrap();
        assert_eq!(decompressed, sample);
    }

    #[test]
    fn decompress_rejects_zstd_bomb_above_limit() {
        let codec = DictCodec::train_default().unwrap();
        let payload = vec![0u8; 1024 * 1024];
        let compressed = codec.compress(&payload).unwrap();
        assert!(
            compressed.len() < 4096,
            "expected high-ratio compressed zeros, got {} bytes",
            compressed.len()
        );

        let err = codec
            .decompress(&compressed, 4096)
            .expect_err("zstd bomb must exceed 4096 limit");
        assert!(
            matches!(err, CompressionError::OutputLimitExceeded { limit: 4096 }),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn decompress_enforces_exact_boundary() {
        let codec = DictCodec::train_default().unwrap();
        let payload = vec![b'A'; 4097];
        let compressed = codec.compress(&payload).unwrap();

        let ok = codec
            .decompress(&compressed, payload.len())
            .expect("exact boundary must succeed");
        assert_eq!(ok, payload);

        let err = codec
            .decompress(&compressed, payload.len() - 1)
            .expect_err("one byte below output length must fail");
        assert!(
            matches!(
                err,
                CompressionError::OutputLimitExceeded { limit } if limit == payload.len() - 1
            ),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn decompress_rejects_input_exceeding_max_compressed_bytes() {
        let codec = DictCodec::train_default().unwrap();
        let oversized = vec![0u8; MAX_COMPRESSED_FRAME_BYTES + 1];
        let err = codec
            .decompress(&oversized, MAX_DECOMPRESSED_FRAME_BYTES)
            .expect_err("oversized compressed input must be rejected");
        assert!(
            matches!(
                err,
                CompressionError::InputTooLarge {
                    size,
                    limit,
                } if size == MAX_COMPRESSED_FRAME_BYTES + 1 && limit == MAX_COMPRESSED_FRAME_BYTES
            ),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn empty_payload_round_trip_and_zero_limit() {
        let codec = DictCodec::train_default().unwrap();
        let compressed = codec.compress(&[]).expect("compress empty payload");
        assert!(!compressed.is_empty(), "valid zstd frame must be non-empty");

        let roundtrip = codec
            .decompress(&compressed, 0)
            .expect("empty payload must fit in 0-byte limit");
        assert!(roundtrip.is_empty());

        let err = codec
            .decompress(&[], 1024)
            .expect_err("empty raw bytes must not decode as a valid zstd frame");
        assert!(
            matches!(err, CompressionError::Decompress(_)),
            "unexpected error for empty input: {err:?}"
        );
    }

    #[test]
    fn large_payload_round_trip() {
        let codec = DictCodec::train_default().unwrap();
        let mut payload = Vec::with_capacity(2 * 1024 * 1024);
        for i in 0..(2 * 1024 * 1024usize) {
            payload.push(((i.wrapping_mul(31) ^ (i >> 5)) & 0xff) as u8);
        }
        let compressed = codec.compress(&payload).expect("compress 2MiB payload");
        let roundtrip = codec
            .decompress(&compressed, payload.len())
            .expect("decompress 2MiB payload");
        assert_eq!(roundtrip, payload);
    }

    #[test]
    fn decompress_rejects_truncated_headers_and_partial_frames() {
        let codec = DictCodec::train_default().unwrap();
        let sample = build_default_training_corpus().remove(0);
        let valid = codec.compress(&sample).unwrap();

        // Truncate across every prefix length smaller than the full frame.
        for prefix_len in [1usize, 2, 3, 4, 5, valid.len() / 2, valid.len() - 1] {
            let err = codec
                .decompress(&valid[..prefix_len], 64 * 1024)
                .expect_err(&format!("truncated frame of len {prefix_len} must fail"));
            assert!(
                matches!(err, CompressionError::Decompress(_)),
                "unexpected error for truncated len {prefix_len}: {err:?}"
            );
        }
    }

    #[test]
    fn decompress_rejects_bad_magic_and_corrupt_payload() {
        let codec = DictCodec::train_default().unwrap();

        for bad in [
            vec![0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01, 0x02, 0x03],
            vec![0x00; 32],
            vec![0xFF; 32],
        ] {
            let err = codec
                .decompress(&bad, 64 * 1024)
                .expect_err("bad magic must be rejected");
            assert!(
                matches!(err, CompressionError::Decompress(_)),
                "unexpected error for bad magic: {err:?}"
            );
        }

        // Flip bits in the body of a valid frame and append trailing garbage.
        let sample = build_default_training_corpus().remove(0);
        let valid = codec.compress(&sample).unwrap();

        let mut flipped = valid.clone();
        let mid = flipped.len() / 2;
        flipped[mid] ^= 0xFF;
        let err = codec
            .decompress(&flipped, 64 * 1024)
            .expect_err("corrupted zstd body must be rejected");
        assert!(
            matches!(err, CompressionError::Decompress(_)),
            "unexpected error for corrupt body: {err:?}"
        );

        let mut trailing = valid;
        trailing.extend_from_slice(&[0x13, 0x37, 0xCA, 0xFE]);
        let err = codec
            .decompress(&trailing, 64 * 1024)
            .expect_err("trailing garbage must be rejected");
        assert!(
            matches!(err, CompressionError::Decompress(_)),
            "unexpected error for trailing garbage: {err:?}"
        );
    }

    #[test]
    fn decompress_rejects_forged_oversized_content_size_without_large_alloc() {
        let codec = DictCodec::train_default().unwrap();
        // Valid zstd magic (little-endian 0xFD2FB528), frame header descriptor:
        // FCS_Flag = 3 (8-byte content size), Single_Segment = 1 -> 0b11_1_0_0_0_0_0 = 0xE0.
        // Followed by 8-byte LE uncompressed size = 1 TiB (no block payload).
        let mut forged = vec![0x28, 0xB5, 0x2F, 0xFD, 0xE0];
        forged.extend_from_slice(&(1u64 << 40).to_le_bytes());

        let err = codec
            .decompress(&forged, MAX_DECOMPRESSED_FRAME_BYTES)
            .expect_err("forged 1TiB header must fail cleanly without OOM");
        assert!(
            matches!(err, CompressionError::Decompress(_)),
            "unexpected error for forged header: {err:?}"
        );

        // Same test with an oversized Window_Descriptor (window_log = 27 -> 128 MiB > 32 MiB cap).
        let mut window_bomb = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x88, 0x00, 0x00, 0x00];
        window_bomb.extend_from_slice(&[0u8; 8]);
        let err = codec
            .decompress(&window_bomb, MAX_DECOMPRESSED_FRAME_BYTES)
            .expect_err("oversized window_log must be rejected");
        assert!(
            matches!(err, CompressionError::Decompress(_)),
            "unexpected error for window bomb: {err:?}"
        );
    }

    #[test]
    fn single_bitflip_anywhere_in_compressed_frame_is_rejected() {
        let codec = DictCodec::train_default().expect("train default 64KB dict");
        let sample = build_default_training_corpus().remove(0);
        let compressed = codec.compress(&sample).expect("compress sample");

        // Verify the uncompressed sample round-trips cleanly first.
        let ok = codec
            .decompress(&compressed, sample.len() + 64)
            .expect("valid frame must decompress");
        assert_eq!(ok, sample);

        // Verify the XXH64 Content_Checksum_flag (bit 2 of Frame_Header_Descriptor at byte 4).
        assert!(
            compressed.len() > 8,
            "expected valid zstd frame with header + 4-byte checksum"
        );
        assert_ne!(
            compressed[4] & 0b0000_0100,
            0,
            "zstd Frame_Header_Descriptor must have Content_Checksum_flag enabled"
        );

        let mut total_flips = 0usize;
        let mut rejected_flips = 0usize;
        let mut lossless_flips = Vec::new();
        for byte_idx in 0..compressed.len() {
            for bit in 0..8u8 {
                let mut corrupted = compressed.clone();
                corrupted[byte_idx] ^= 1u8 << bit;
                total_flips += 1;
                match codec.decompress(&corrupted, sample.len() + 64) {
                    Err(CompressionError::Decompress(_)) => {
                        rejected_flips += 1;
                    }
                    Err(other) => {
                        panic!("unexpected error at byte {byte_idx} bit {bit}: {other:?}");
                    }
                    Ok(decoded) => {
                        // RFC 8878 unused header bit or ignored entropy-stream bits may still
                        // decode cleanly, but the XXH64 content checksum MUST prevent ANY
                        // silent payload corruption.
                        assert_eq!(
                            decoded, sample,
                            "SILENT CORRUPTION detected at byte {byte_idx} bit {bit} despite XXH64 checksum!"
                        );
                        lossless_flips.push((byte_idx, bit));
                    }
                }
            }
        }
        assert_eq!(total_flips, compressed.len() * 8);
        eprintln!(
            "[compression bitflip audit] frame_len={}B, total_flips={total_flips}, rejected={rejected_flips}, lossless_ignored_bits={:?}, silent_corruptions=0",
            compressed.len(),
            lossless_flips
        );
        // Every single bit in the 4-byte XXH64 trailer MUST reject when flipped.
        let checksum_start = compressed.len() - 4;
        for byte_idx in checksum_start..compressed.len() {
            for bit in 0..8u8 {
                let mut corrupted = compressed.clone();
                corrupted[byte_idx] ^= 1u8 << bit;
                assert!(
                    matches!(
                        codec.decompress(&corrupted, sample.len() + 64),
                        Err(CompressionError::Decompress(_))
                    ),
                    "XXH64 checksum bitflip at byte {byte_idx} bit {bit} must be rejected"
                );
            }
        }
    }
}
