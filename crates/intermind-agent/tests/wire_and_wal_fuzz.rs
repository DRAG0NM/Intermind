use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

use intermind_agent::compression::{
    CompressionError, DictCodec, MAX_COMPRESSED_FRAME_BYTES, MAX_DECOMPRESSED_FRAME_BYTES,
};
use intermind_agent::protocol::{
    FrameAck, FrameKind, KeyValue, ProtocolError, TelemetryDeltaFrame, WireEnvelope,
    FLAG_ZSTD_DICT, FRAME_HEADER_LEN, MAX_FRAME_PAYLOAD_BYTES,
};
use intermind_agent::wal::{DiskWal, WalConfig, MAX_WAL_RECORD_BYTES, WAL_MAGIC};
use tempfile::tempdir;

const WAL_HEADER_LEN: usize = 16; // magic (4) + seq (8) + len (4)
const WAL_TRAILER_LEN: usize = 4; // crc32 (4)
const WAL_FUZZ_SEEDS: u64 = 50;

/// Deterministic SplitMix64 PRNG so fuzz failures are 100% reproducible.
#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_add(0x9E37_79B9_7F4A_7C15))
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn next_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let chunk = self.next_u64().to_le_bytes();
            let take = (len - out.len()).min(chunk.len());
            out.extend_from_slice(&chunk[..take]);
        }
        out
    }
}

fn sample_envelope(idx: u64) -> WireEnvelope {
    WireEnvelope::TelemetryDelta(TelemetryDeltaFrame {
        seq: 1_000 + idx,
        agent_id: format!("agent-fuzz-{:02}", idx % 8),
        workspace_id: "ws_production_fuzz_01".to_string(),
        timestamp_ms: 1_766_390_000_000 + idx * 1_000,
        sampling_mode: if idx % 3 == 0 { "burst" } else { "baseline" }.to_string(),
        cpu_usage_pct: 22.5 + (idx % 70) as f64,
        memory_used_bytes: 2_147_483_648 + idx * 4_096,
        memory_total_bytes: 17_179_869_184,
        load_avg_1m: 1.25,
        net_rx_bytes_delta: 4096 + idx,
        net_tx_bytes_delta: 2048 + idx,
        disk_read_bytes_delta: 1024,
        disk_write_bytes_delta: 512,
        error_rate_pct: 0.05,
        open_fds: 256,
        labels: vec![
            KeyValue {
                key: "service.name".to_string(),
                value: "checkout-api".to_string(),
            },
            KeyValue {
                key: "telemetry.schema".to_string(),
                value: "intermind.telemetry.delta.v1".to_string(),
            },
        ],
    })
}

fn wrap_wire_frame(kind: u8, flags: u8, len_prefix: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    frame.push(kind);
    frame.push(flags);
    frame.extend_from_slice(&len_prefix.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

#[test]
fn wire_codec_adversarial_fuzz_1200_plus_frames_zero_panics() {
    let started = Instant::now();
    let codec = DictCodec::train_default().expect("train default 64KB zstd dict");
    let mut rng = Rng::new(0x1337_C0DE_5EED_0001);

    let base_env = sample_envelope(1);
    let valid_zstd_frame = base_env
        .encode_framed(Some(&codec))
        .expect("encode valid zstd frame");
    let valid_plain_frame = base_env
        .encode_framed(None)
        .expect("encode valid plain frame");
    let valid_ack_zstd = WireEnvelope::Ack(FrameAck {
        ack_seq: 42,
        ok: true,
        message: "ok".to_string(),
    })
    .encode_framed(Some(&codec))
    .expect("encode valid ack zstd frame");

    // Sanity roundtrip before fuzzing.
    let (decoded, consumed) = WireEnvelope::decode_framed(&valid_zstd_frame, Some(&codec))
        .expect("valid zstd frame must decode");
    assert_eq!(consumed, valid_zstd_frame.len());
    assert_eq!(decoded, base_env);

    let mut total_cases = 0usize;
    let mut rejected_cases = 0usize;
    let mut bomb_rejected = 0usize;
    let mut flag_rejected = 0usize;
    let mut oversized_rejected = 0usize;
    let mut trunc_rejected = 0usize;
    let mut mutation_total = [0usize; 6];
    let mut mutation_rejected = [0usize; 6];

    let run_decode = |buf: &[u8], use_codec: Option<&DictCodec>| -> Result<(WireEnvelope, usize), ProtocolError> {
        catch_unwind(AssertUnwindSafe(|| WireEnvelope::decode_framed(buf, use_codec)))
            .expect("WireEnvelope::decode_framed panicked on adversarial input")
    };

    // 1. All truncated header & payload prefixes across valid frames.
    for frame in [&valid_zstd_frame, &valid_plain_frame, &valid_ack_zstd] {
        for cut in 0..frame.len() {
            total_cases += 1;
            let res = run_decode(&frame[..cut], Some(&codec));
            assert!(res.is_err(), "truncated prefix len={cut} must fail");
            rejected_cases += 1;
            trunc_rejected += 1;
        }
    }

    // 2. Every invalid wire flag byte (0x02..=0xFF).
    for flags in 2u8..=u8::MAX {
        total_cases += 1;
        let mut mutated = valid_zstd_frame.clone();
        mutated[1] = flags;
        let res = run_decode(&mutated, Some(&codec));
        assert!(
            matches!(res, Err(ProtocolError::UnknownFlags(f)) if f == flags),
            "expected UnknownFlags(0x{flags:02x}), got {res:?}"
        );
        rejected_cases += 1;
        flag_rejected += 1;
    }

    // 3. Oversized length prefixes (boundary + huge/max values).
    let oversized_lengths: [u32; 8] = [
        (MAX_FRAME_PAYLOAD_BYTES + 1) as u32,
        (MAX_FRAME_PAYLOAD_BYTES + 1024) as u32,
        (MAX_DECOMPRESSED_FRAME_BYTES + 1) as u32,
        0x1000_0000,
        0x7FFF_FFFF,
        0x8000_0000,
        u32::MAX - 1,
        u32::MAX,
    ];
    for len in oversized_lengths {
        for flags in [0u8, FLAG_ZSTD_DICT] {
            total_cases += 1;
            let buf = wrap_wire_frame(FrameKind::TelemetryDelta as u8, flags, len, &[0u8; 16]);
            let res = run_decode(&buf, Some(&codec));
            assert!(
                matches!(res, Err(ProtocolError::FrameTooLarge(got, MAX_FRAME_PAYLOAD_BYTES)) if got == len as usize),
                "expected FrameTooLarge for len={len}, flags={flags}, got {res:?}"
            );
            rejected_cases += 1;
            oversized_rejected += 1;
        }
    }

    // 4. Unknown frame kinds + empty compressed payload + missing dictionary.
    for kind in 0u8..=u8::MAX {
        if FrameKind::from_byte(kind).is_ok() {
            continue;
        }
        total_cases += 1;
        let buf = wrap_wire_frame(kind, 0, 0, &[]);
        let res = run_decode(&buf, Some(&codec));
        assert!(
            matches!(res, Err(ProtocolError::UnknownFrameKind(k)) if k == kind),
            "expected UnknownFrameKind({kind}), got {res:?}"
        );
        rejected_cases += 1;
    }
    for kind in [
        FrameKind::ControlHello,
        FrameKind::ControlHeartbeat,
        FrameKind::ControlCommand,
        FrameKind::InventorySnapshot,
        FrameKind::TelemetryDelta,
        FrameKind::BurstProcessSample,
        FrameKind::Ack,
    ] {
        // Empty zstd payload must always error cleanly.
        total_cases += 1;
        let empty_zstd = wrap_wire_frame(kind as u8, FLAG_ZSTD_DICT, 0, &[]);
        let res = run_decode(&empty_zstd, Some(&codec));
        assert!(res.is_err(), "empty zstd payload must fail for {kind:?}");
        rejected_cases += 1;

        // Valid zstd frame without dictionary configured must return MissingDictionary.
        total_cases += 1;
        let res = run_decode(&valid_zstd_frame, None);
        assert!(
            matches!(
                res,
                Err(ProtocolError::Compression(CompressionError::MissingDictionary))
            ),
            "expected MissingDictionary, got {res:?}"
        );
        rejected_cases += 1;

        // Empty plain protobuf payload must never panic (valid default message or clean Err).
        total_cases += 1;
        let empty_plain = wrap_wire_frame(kind as u8, 0, 0, &[]);
        if run_decode(&empty_plain, Some(&codec)).is_err() {
            rejected_cases += 1;
        }
    }

    // 5. Zstd decompression bombs (actual high-ratio payload + forged headers).
    {
        // 5a. 33 MiB of zeros compresses to a tiny frame but exceeds 32 MiB MAX_DECOMPRESSED_FRAME_BYTES.
        let bomb_raw = vec![0u8; MAX_DECOMPRESSED_FRAME_BYTES + 1024 * 1024];
        let bomb_zstd = codec.compress(&bomb_raw).expect("compress zero bomb");
        assert!(
            bomb_zstd.len() < 8192,
            "expected highly compressed zero bomb, got {} bytes",
            bomb_zstd.len()
        );
        let bomb_frame = wrap_wire_frame(
            FrameKind::TelemetryDelta as u8,
            FLAG_ZSTD_DICT,
            bomb_zstd.len() as u32,
            &bomb_zstd,
        );
        total_cases += 1;
        let res = run_decode(&bomb_frame, Some(&codec));
        assert!(
            matches!(
                res,
                Err(ProtocolError::Compression(
                    CompressionError::OutputLimitExceeded { limit: MAX_DECOMPRESSED_FRAME_BYTES }
                ))
            ),
            "expected OutputLimitExceeded for 33MiB zero bomb, got {res:?}"
        );
        rejected_cases += 1;
        bomb_rejected += 1;

        // 5b. Direct codec.decompress with tight 4 KiB cap.
        total_cases += 1;
        let tight = catch_unwind(AssertUnwindSafe(|| codec.decompress(&bomb_zstd, 4096)))
            .expect("codec.decompress panicked on bomb");
        assert!(matches!(
            tight,
            Err(CompressionError::OutputLimitExceeded { limit: 4096 })
        ));
        rejected_cases += 1;
        bomb_rejected += 1;

        // 5c. Forged 1 TiB single-segment content size header (no payload).
        let mut forged_1tb = vec![0x28, 0xB5, 0x2F, 0xFD, 0xE0];
        forged_1tb.extend_from_slice(&(1u64 << 40).to_le_bytes());
        let forged_frame = wrap_wire_frame(
            FrameKind::TelemetryDelta as u8,
            FLAG_ZSTD_DICT,
            forged_1tb.len() as u32,
            &forged_1tb,
        );
        total_cases += 1;
        let res = run_decode(&forged_frame, Some(&codec));
        assert!(res.is_err(), "forged 1TiB zstd frame must fail cleanly");
        rejected_cases += 1;
        bomb_rejected += 1;

        // 5d. Forged oversized Window_Descriptor (window_log > 25).
        let mut window_bomb = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x88, 0x00, 0x00, 0x00];
        window_bomb.extend_from_slice(&[0u8; 8]);
        let window_frame = wrap_wire_frame(
            FrameKind::TelemetryDelta as u8,
            FLAG_ZSTD_DICT,
            window_bomb.len() as u32,
            &window_bomb,
        );
        total_cases += 1;
        let res = run_decode(&window_frame, Some(&codec));
        assert!(res.is_err(), "oversized window_log bomb must fail cleanly");
        rejected_cases += 1;
        bomb_rejected += 1;

        // 5e. Direct codec.decompress oversized compressed input > MAX_COMPRESSED_FRAME_BYTES.
        total_cases += 1;
        let oversized_in = vec![0u8; MAX_COMPRESSED_FRAME_BYTES + 1];
        let res = catch_unwind(AssertUnwindSafe(|| {
            codec.decompress(&oversized_in, MAX_DECOMPRESSED_FRAME_BYTES)
        }))
        .expect("codec.decompress panicked on oversized input");
        assert!(matches!(res, Err(CompressionError::InputTooLarge { .. })));
        rejected_cases += 1;
        bomb_rejected += 1;
    }

    // 6. 600 deterministic bitflip / payload / header mutations on valid zstd frames.
    for i in 0..600usize {
        total_cases += 1;
        let mut mutated = if i % 2 == 0 {
            valid_zstd_frame.clone()
        } else {
            valid_ack_zstd.clone()
        };
        let strategy = rng.next_usize(6);
        mutation_total[strategy] += 1;
        match strategy {
            0 => {
                // Single-bit flip in compressed payload.
                let idx = FRAME_HEADER_LEN + rng.next_usize(mutated.len() - FRAME_HEADER_LEN);
                mutated[idx] ^= 1u8 << rng.next_usize(8);
            }
            1 => {
                // Multi-byte burst corruption in compressed payload.
                let start = FRAME_HEADER_LEN + rng.next_usize(mutated.len() - FRAME_HEADER_LEN);
                let count = 1 + rng.next_usize(6);
                for offset in 0..count {
                    if start + offset < mutated.len() {
                        mutated[start + offset] ^= (rng.next_u64() as u8) | 0x01;
                    }
                }
            }
            2 => {
                // Corrupt header length to strictly mismatch actual payload length.
                let orig_len = (mutated.len() - FRAME_HEADER_LEN) as u32;
                let delta = 1 + (rng.next_usize(1024) as u32);
                let bad_len = if i % 4 == 0 {
                    orig_len.saturating_sub(delta)
                } else {
                    orig_len.saturating_add(delta)
                };
                assert_ne!(bad_len, orig_len);
                mutated[2..6].copy_from_slice(&bad_len.to_be_bytes());
            }
            3 => {
                // Append garbage inside declared zstd payload length.
                let extra_len = 1 + rng.next_usize(16);
                let extra = rng.next_bytes(extra_len);
                mutated.extend_from_slice(&extra);
                let new_len = (mutated.len() - FRAME_HEADER_LEN) as u32;
                mutated[2..6].copy_from_slice(&new_len.to_be_bytes());
            }
            4 => {
                // Replace zstd magic bytes with corrupted bytes.
                let magic_idx = FRAME_HEADER_LEN + rng.next_usize(4);
                mutated[magic_idx] ^= 0xFF;
            }
            _ => {
                // Overwrite payload with random non-zstd bytes.
                let rand_len = 1 + rng.next_usize(64);
                mutated = wrap_wire_frame(
                    FrameKind::TelemetryDelta as u8,
                    FLAG_ZSTD_DICT,
                    rand_len as u32,
                    &rng.next_bytes(rand_len),
                );
            }
        }
        if run_decode(&mutated, Some(&codec)).is_err() {
            rejected_cases += 1;
            mutation_rejected[strategy] += 1;
        }
    }

    // 7. 300 fully random wire frames + direct zstd garbage payloads.
    for _ in 0..300usize {
        total_cases += 1;
        let len = rng.next_usize(512);
        let raw = rng.next_bytes(len);
        if run_decode(&raw, Some(&codec)).is_err() {
            rejected_cases += 1;
        }
    }

    assert!(
        total_cases >= 1_200,
        "expected >= 1200 mutated wire frames, ran {total_cases}"
    );
    // Framing, trailing-garbage, magic-byte, and random-bytes mutations must reject 100%.
    for s in [2usize, 3, 4, 5] {
        assert_eq!(
            mutation_rejected[s], mutation_total[s],
            "strategy {s} must reject 100% of mutated frames ({}/{})",
            mutation_rejected[s], mutation_total[s]
        );
    }
    let bitflip_rejected = mutation_rejected[0] + mutation_rejected[1];
    let bitflip_total = mutation_total[0] + mutation_total[1];
    assert!(
        bitflip_rejected * 10 >= bitflip_total * 8,
        "expected >=80% payload bitflips rejected without zstd XXH64 checksum, got {bitflip_rejected}/{bitflip_total}"
    );

    println!(
        "[Wire Codec Fuzz] PASSED: {total_cases} adversarial cases ({rejected_cases} cleanly rejected, 0 panics, 0 OOM) in {:.2} ms | trunc={trunc_rejected}, flags={flag_rejected}, oversized={oversized_rejected}, bombs={bomb_rejected}, strict_mutations={}/{}, payload_bitflip_rejected={bitflip_rejected}/{bitflip_total} (note: zstd frame checksum disabled by default)",
        started.elapsed().as_secs_f64() * 1000.0,
        mutation_rejected[2] + mutation_rejected[3] + mutation_rejected[4] + mutation_rejected[5],
        mutation_total[2] + mutation_total[3] + mutation_total[4] + mutation_total[5],
    );
}

#[test]
fn disk_wal_recovery_adversarial_fuzz_50_seeds_zero_panics() {
    let started = Instant::now();
    let mut total_verified_records = 0usize;
    let mut total_recovered_corrupt_bytes = 0u64;
    let mut mutation_counts = [0usize; 6];

    for seed in 0..WAL_FUZZ_SEEDS {
        let mut rng = Rng::new(0xFA11_5EED_0000_0000 ^ seed);
        let dir = tempdir().expect("create temp wal dir");
        let cfg = WalConfig {
            dir: dir.path().to_path_buf(),
            max_bytes: 256 * 1024,
            max_segment_bytes: 512 + (rng.next_usize(512) as u64),
            sync_on_append: false,
        };

        let mut expected: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let record_count = 8 + rng.next_usize(18);
        let active_path;
        let mut max_acked = 0u64;

        {
            let mut wal = DiskWal::open(cfg.clone()).expect("open fresh WAL");
            for idx in 0..record_count {
                let payload_len = 24 + rng.next_usize(200);
                let mut payload = format!("seed={seed:02}|idx={idx:02}|").into_bytes();
                let rem = payload_len.saturating_sub(payload.len());
                payload.extend_from_slice(&rng.next_bytes(rem));
                let seq = wal.append(&payload).expect("append valid record");
                expected.insert(seq, payload);
            }

            // On every third seed, ack an early prefix before crashing.
            if seed % 3 == 0 && record_count >= 6 {
                let ack_seq = (record_count / 3) as u64;
                wal.ack_through(ack_seq).expect("ack prefix");
                max_acked = ack_seq;
                expected.retain(|&s, _| s > ack_seq);
            }

            active_path = wal.wal_file_path().to_path_buf();
        }

        let original_len = fs::metadata(&active_path)
            .expect("active segment metadata")
            .len();
        assert!(original_len > 0, "seed {seed}: expected non-empty active segment");

        let mutation = (seed as usize) % 6;
        mutation_counts[mutation] += 1;

        match mutation {
            0 => {
                // Random tail truncation (1..=half segment bytes).
                let cut = 1 + (rng.next_usize((original_len / 2).max(1) as usize) as u64);
                let new_len = original_len.saturating_sub(cut);
                let f = OpenOptions::new()
                    .write(true)
                    .open(&active_path)
                    .expect("open active segment");
                f.set_len(new_len).expect("truncate active segment");
                f.sync_all().expect("sync truncated segment");
            }
            1 => {
                // Corrupted frame header with forged oversized length prefix appended to tail.
                let mut forged = Vec::with_capacity(WAL_HEADER_LEN + 20);
                forged.extend_from_slice(&WAL_MAGIC);
                forged.extend_from_slice(&9_999u64.to_be_bytes());
                let huge_len = match seed % 2 {
                    0 => (MAX_WAL_RECORD_BYTES + 1) as u32,
                    _ => u32::MAX,
                };
                forged.extend_from_slice(&huge_len.to_be_bytes());
                forged.extend_from_slice(&rng.next_bytes(20));

                let mut f = OpenOptions::new()
                    .append(true)
                    .open(&active_path)
                    .expect("open active segment");
                f.write_all(&forged).expect("write forged header");
                f.sync_all().expect("sync forged header");
            }
            2 => {
                // Append a valid-looking frame with corrupted CRC32 trailer.
                let payload = rng.next_bytes(48);
                let mut frame = Vec::with_capacity(WAL_HEADER_LEN + payload.len() + WAL_TRAILER_LEN);
                frame.extend_from_slice(&WAL_MAGIC);
                frame.extend_from_slice(&5_000u64.to_be_bytes());
                frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                frame.extend_from_slice(&payload);
                let crc = crc32fast::hash(&frame[4..]) ^ (1u32 << rng.next_usize(32));
                frame.extend_from_slice(&crc.to_be_bytes());

                let mut f = OpenOptions::new()
                    .append(true)
                    .open(&active_path)
                    .expect("open active segment");
                f.write_all(&frame).expect("write bad-crc frame");
                f.sync_all().expect("sync bad-crc frame");
            }
            3 => {
                // Flip random bit(s) inside the existing active segment (header, payload, or CRC).
                let mut bytes = fs::read(&active_path).expect("read active segment");
                let flips = 1 + rng.next_usize(4);
                for _ in 0..flips {
                    let pos = rng.next_usize(bytes.len());
                    bytes[pos] ^= 1u8 << rng.next_usize(8);
                }
                fs::write(&active_path, &bytes).expect("write bitflipped segment");
            }
            4 => {
                // Zero-filled gap appended after valid records (simulating preallocated zero page).
                let gap_len = 16 + rng.next_usize(128);
                let mut f = OpenOptions::new()
                    .append(true)
                    .open(&active_path)
                    .expect("open active segment");
                f.write_all(&vec![0u8; gap_len]).expect("write zero gap");
                f.sync_all().expect("sync zero gap");
            }
            _ => {
                // Overwrite a mid-segment slice with a zero-filled gap.
                let gap_start = (rng.next_usize(original_len as usize)) as u64;
                let gap_len = (1 + rng.next_usize(32)).min((original_len - gap_start) as usize);
                let mut f = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&active_path)
                    .expect("open active segment");
                f.seek(SeekFrom::Start(gap_start)).expect("seek to gap");
                f.write_all(&vec![0u8; gap_len]).expect("write mid-segment zeros");
                f.sync_all().expect("sync mid-segment zeros");
            }
        }

        // Reopen inside catch_unwind to assert zero panics and zero corrupted records.
        let reopen_res = catch_unwind(AssertUnwindSafe(|| DiskWal::open(cfg.clone())))
            .unwrap_or_else(|_| panic!("DiskWal::open panicked on fuzz seed {seed}"));
        let mut recovered =
            reopen_res.unwrap_or_else(|e| panic!("DiskWal::open failed on seed {seed}: {e}"));
        total_recovered_corrupt_bytes += recovered.recovered_corrupt_tail_bytes();

        let replayed = recovered
            .replay_unacked()
            .unwrap_or_else(|e| panic!("replay_unacked failed on seed {seed}: {e}"));

        // Every replayed record must be strictly monotonic, unacked, and byte-for-byte identical
        // to the original uncorrupted payload.
        let mut prev_seq = max_acked;
        for rec in &replayed {
            assert!(
                rec.seq > prev_seq,
                "seed {seed}: non-monotonic seq {} <= {}",
                rec.seq,
                prev_seq
            );
            prev_seq = rec.seq;
            let expected_payload = expected
                .get(&rec.seq)
                .unwrap_or_else(|| panic!("seed {seed}: unexpected/corrupted seq {}", rec.seq));
            assert_eq!(
                &rec.payload, expected_payload,
                "seed {seed}: payload corruption detected for seq {}",
                rec.seq
            );
            total_verified_records += 1;
        }

        // Tail-only append corruptions (mutations 1, 2, 4) must preserve 100% of valid records.
        if matches!(mutation, 1 | 2 | 4) {
            assert_eq!(
                replayed.len(),
                expected.len(),
                "seed {seed} (mutation {mutation}): tail-only corruption lost valid records"
            );
            assert!(
                recovered.recovered_corrupt_tail_bytes() > 0,
                "seed {seed} (mutation {mutation}): expected non-zero recovered_corrupt_tail_bytes"
            );
        }

        // Subsequent append after recovery must succeed cleanly and persist across reopen.
        let post_payload = format!("post-recovery-seed-{seed}");
        let expected_next = recovered.next_seq();
        let new_seq = recovered
            .append(post_payload.as_bytes())
            .unwrap_or_else(|e| panic!("append after recovery failed on seed {seed}: {e}"));
        assert_eq!(new_seq, expected_next);
        drop(recovered);

        let mut reopened =
            DiskWal::open(cfg).unwrap_or_else(|e| panic!("second reopen failed on seed {seed}: {e}"));
        assert_eq!(
            reopened.recovered_corrupt_tail_bytes(),
            0,
            "seed {seed}: stale corrupt bytes left after clean recovery"
        );
        let after = reopened.replay_unacked().expect("replay after second reopen");
        assert_eq!(
            after.last().map(|r| (r.seq, r.payload.as_slice())),
            Some((new_seq, post_payload.as_bytes())),
            "seed {seed}: post-recovery record did not survive reopen"
        );
    }

    println!(
        "[WAL Recovery Fuzz] PASSED: {WAL_FUZZ_SEEDS} deterministic seeds, {total_verified_records} verified uncorrupted records, {total_recovered_corrupt_bytes} corrupt tail bytes recovered, 0 panics in {:.2} ms | mutations={mutation_counts:?}",
        started.elapsed().as_secs_f64() * 1000.0
    );
}
