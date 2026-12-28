use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;

use intermind_agent::{DiskWal, WalConfig};
use tempfile::tempdir;

const TOTAL_FRAMES: usize = 1000;
const CRASH_CYCLES: usize = 5;
const FRAMES_PER_CYCLE: usize = TOTAL_FRAMES / CRASH_CYCLES;
const MAX_SEGMENT_BYTES: u64 = 32 * 1024; // 32 KiB
const MAX_WAL_BYTES: u64 = 2 * 1024 * 1024; // 2 MiB

fn make_variable_payload(idx: usize) -> Vec<u8> {
    // Deterministic variable payload sizes ranging from 128 B to 2,048 B to force
    // multiple segment rotations across 1,000 frames (~1.0 MiB total raw payload).
    let len = 128 + ((idx * 197 + 53) % 1921);
    let mut buf = Vec::with_capacity(len);
    let header = format!("frame={idx:04}|len={len:04}|");
    buf.extend_from_slice(header.as_bytes());
    let mut state = (idx as u64).wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    while buf.len() < len {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        buf.push((state >> 56) as u8);
    }
    buf
}

fn corrupt_tail_for_cycle(cycle: usize) -> Vec<u8> {
    match cycle {
        // Partial magic header (torn write mid-magic)
        0 => b"IM".to_vec(),
        // Valid magic + truncated sequence/length header
        1 => b"IMWL\x00\x00\x00\x00\x00\x00".to_vec(),
        // Valid header claiming a 512-byte payload, truncated after 17 bytes
        2 => {
            let mut tail = Vec::with_capacity(16 + 17);
            tail.extend_from_slice(b"IMWL");
            tail.extend_from_slice(&999_999u64.to_be_bytes());
            tail.extend_from_slice(&512u32.to_be_bytes());
            tail.extend_from_slice(&[0xAB; 17]);
            tail
        }
        // Complete record structure with corrupted CRC32 trailer
        3 => {
            let payload = b"torn-record-bad-crc-payload";
            let mut tail = Vec::with_capacity(16 + payload.len() + 4);
            tail.extend_from_slice(b"IMWL");
            tail.extend_from_slice(&123_456u64.to_be_bytes());
            tail.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            tail.extend_from_slice(payload);
            tail.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
            tail
        }
        // Arbitrary garbage bytes appended after a valid record
        _ => (0..37u8).map(|i| i.wrapping_mul(13).wrapping_add(7)).collect(),
    }
}

#[test]
fn wal_durability_soak_1000_frames_5_crash_recovery_cycles() {
    let dir = tempdir().expect("create temp wal dir");
    let config = WalConfig {
        dir: dir.path().to_path_buf(),
        max_bytes: MAX_WAL_BYTES,
        max_segment_bytes: MAX_SEGMENT_BYTES,
        sync_on_append: true,
    };

    let mut unacked: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
    let mut expected_last_seq = 0u64;
    let mut expected_next_seq = 1u64;
    let mut max_observed_segments = 0usize;
    let mut total_recovered_bytes = 0u64;
    let mut total_acked = 0usize;
    let mut written = 0usize;

    for cycle in 0..CRASH_CYCLES {
        let mut wal = DiskWal::open(config.clone()).expect("open WAL");

        if cycle > 0 {
            let expected_corrupt_len = corrupt_tail_for_cycle(cycle - 1).len() as u64;
            let recovered = wal.recovered_corrupt_tail_bytes();
            assert!(
                recovered > 0,
                "cycle {cycle}: expected recovered_corrupt_tail_bytes > 0 after crash injection"
            );
            assert_eq!(
                recovered, expected_corrupt_len,
                "cycle {cycle}: expected exact corrupt tail recovery ({expected_corrupt_len} B), got {recovered} B"
            );
            total_recovered_bytes += recovered;

            assert_eq!(
                wal.last_appended_seq(),
                expected_last_seq,
                "cycle {cycle}: last_appended_seq mismatch after reopen"
            );
            assert_eq!(
                wal.next_seq(),
                expected_next_seq,
                "cycle {cycle}: next_seq discontinuity after reopen"
            );
            assert_eq!(wal.dropped_records(), 0, "cycle {cycle}: unexpected dropped records");

            let replayed = wal.replay_unacked().expect("replay unacked after reopen");
            assert_eq!(
                replayed.len(),
                unacked.len(),
                "cycle {cycle}: unacked frame count mismatch after reopen"
            );
            for (rec, (exp_seq, exp_payload)) in replayed.iter().zip(unacked.iter()) {
                assert_eq!(rec.seq, *exp_seq, "cycle {cycle}: sequence mismatch on replay");
                assert_eq!(
                    rec.payload, *exp_payload,
                    "cycle {cycle}: payload corruption on seq {exp_seq}"
                );
            }
        }

        for local_idx in 0..FRAMES_PER_CYCLE {
            let global_idx = written;
            let payload = make_variable_payload(global_idx);
            let seq = wal.append(&payload).expect("append frame");
            assert_eq!(seq, expected_next_seq, "strict monotonic seq violated at frame {global_idx}");
            expected_last_seq = seq;
            expected_next_seq = seq + 1;
            unacked.push_back((seq, payload));
            written += 1;

            max_observed_segments = max_observed_segments.max(wal.segment_count());
            assert!(
                wal.bytes_on_disk() <= MAX_WAL_BYTES,
                "WAL exceeded max_bytes budget: {} > {MAX_WAL_BYTES}",
                wal.bytes_on_disk()
            );

            // Periodically acknowledge older frames while retaining a rolling unacked window
            // so multiple segments remain active across crash/reopen cycles.
            if local_idx > 0 && local_idx % 45 == 0 && unacked.len() > 60 {
                let ack_count = 30usize;
                let mut ack_seq = 0u64;
                for _ in 0..ack_count {
                    let (s, _) = unacked.pop_front().expect("unacked item");
                    ack_seq = s;
                }
                wal.ack_through(ack_seq).expect("ack_through");
                total_acked += ack_count;
            }
        }

        // Capture active segment path, drop WAL handle (releasing lock), and simulate crash
        // by appending a corrupt truncated tail directly to the active segment file on disk.
        let active_path = wal.wal_file_path().to_path_buf();
        drop(wal);

        let tail = corrupt_tail_for_cycle(cycle);
        let mut raw_seg = OpenOptions::new()
            .append(true)
            .open(&active_path)
            .expect("open active segment for crash injection");
        raw_seg.write_all(&tail).expect("append corrupt tail");
        raw_seg.sync_all().expect("sync corrupt tail");
        drop(raw_seg);
    }

    // Final reopen verifies recovery after the 5th crash and drains all remaining unacked records.
    let mut wal = DiskWal::open(config).expect("final reopen WAL");
    let final_expected_tail = corrupt_tail_for_cycle(CRASH_CYCLES - 1).len() as u64;
    assert_eq!(wal.recovered_corrupt_tail_bytes(), final_expected_tail);
    total_recovered_bytes += wal.recovered_corrupt_tail_bytes();

    assert_eq!(wal.last_appended_seq(), TOTAL_FRAMES as u64);
    assert_eq!(wal.next_seq(), (TOTAL_FRAMES + 1) as u64);
    assert_eq!(wal.dropped_records(), 0);

    let final_replayed = wal.replay_unacked().expect("final replay_unacked");
    assert_eq!(final_replayed.len(), unacked.len());
    for (rec, (exp_seq, exp_payload)) in final_replayed.iter().zip(unacked.iter()) {
        assert_eq!(rec.seq, *exp_seq);
        assert_eq!(rec.payload, *exp_payload);
    }

    assert!(
        max_observed_segments >= 4,
        "expected multiple segment rotations (>= 4), observed max {max_observed_segments}"
    );
    assert_eq!(written, TOTAL_FRAMES);
    assert_eq!(total_acked + final_replayed.len(), TOTAL_FRAMES);

    // Ack everything and confirm clean empty state.
    wal.ack_through(TOTAL_FRAMES as u64).expect("final ack_through");
    assert!(wal.replay_unacked().expect("replay after final ack").is_empty());

    println!(
        "[WAL Durability Soak] PASSED: {TOTAL_FRAMES} frames, {CRASH_CYCLES} crash/reopen cycles, max_segments={max_observed_segments}, acked={total_acked}, replayed_final={}, recovered_corrupt_tail_bytes={total_recovered_bytes}",
        final_replayed.len()
    );
}
