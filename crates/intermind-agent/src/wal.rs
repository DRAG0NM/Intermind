//! Crash-safe local append-only Write-Ahead Log (WAL) with CRC32 verification,
//! bounded disk budget / ring rotation, and truncated-tail recovery.
//!
//! Record binary format:
//! `[MAGIC: 4B = b"IMWL"][SEQ: 8B u64 BE][LEN: 4B u32 BE][PAYLOAD: LEN bytes][CRC32: 4B u32 BE]`
//! CRC32 covers `SEQ || LEN || PAYLOAD`.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use thiserror::Error;
use tracing::warn;

pub const WAL_MAGIC: [u8; 4] = *b"IMWL";
const HEADER_LEN: usize = 4 + 8 + 4; // magic + seq + payload_len
const TRAILER_LEN: usize = 4; // crc32
const MAX_RECORD_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
const WAL_FILE_NAME: &str = "wal.log";
const WAL_TMP_FILE_NAME: &str = "wal.log.tmp";
const ACK_FILE_NAME: &str = "ack.cursor";
const ACK_TMP_FILE_NAME: &str = "ack.cursor.tmp";

#[derive(Debug, Error)]
pub enum WalError {
    #[error("wal io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("wal record payload {0} exceeds maximum {1}")]
    RecordTooLarge(usize, usize),
    #[error("invalid ack cursor file format")]
    InvalidAckCursor,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalRecord {
    pub seq: u64,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct WalConfig {
    pub dir: PathBuf,
    /// Hard disk budget in bytes for `wal.log`. Oldest records are dropped via
    /// compaction / ring rotation when exceeded.
    pub max_bytes: u64,
    /// Call `sync_data()` after each append for durability.
    pub sync_on_append: bool,
}

impl WalConfig {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            max_bytes: 64 * 1024 * 1024, // 64 MiB default edge budget
            sync_on_append: true,
        }
    }
}

pub struct DiskWal {
    config: WalConfig,
    wal_path: PathBuf,
    ack_path: PathBuf,
    file: File,
    bytes_on_disk: u64,
    next_seq: u64,
    acked_seq: u64,
    dropped_records: u64,
    recovered_corrupt_tail_bytes: u64,
}

impl DiskWal {
    /// Open or create a crash-safe WAL in `config.dir`.
    /// Truncated or corrupted tail bytes are detected via CRC32 and truncated safely.
    pub fn open(config: WalConfig) -> Result<Self, WalError> {
        fs::create_dir_all(&config.dir)?;
        let wal_path = config.dir.join(WAL_FILE_NAME);
        let ack_path = config.dir.join(ACK_FILE_NAME);

        let acked_seq = read_ack_cursor(&ack_path)?;

        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&wal_path)?;

        let (valid_records, valid_end, corrupt_tail_bytes) = scan_records(&mut file)?;
        if corrupt_tail_bytes > 0 {
            warn!(
                wal = %wal_path.display(),
                corrupt_tail_bytes,
                truncated_to = valid_end,
                "WAL recovered by truncating corrupted/truncated tail"
            );
            file.set_len(valid_end)?;
            file.sync_all()?;
        }
        file.seek(SeekFrom::End(0))?;

        let max_seen_seq = valid_records.iter().map(|r| r.seq).max().unwrap_or(0);
        let next_seq = max_seen_seq.max(acked_seq) + 1;

        Ok(Self {
            config,
            wal_path,
            ack_path,
            file,
            bytes_on_disk: valid_end,
            next_seq,
            acked_seq,
            dropped_records: 0,
            recovered_corrupt_tail_bytes: corrupt_tail_bytes,
        })
    }

    /// Append a frame payload to disk and return its monotonic sequence number.
    pub fn append(&mut self, payload: &[u8]) -> Result<u64, WalError> {
        if payload.len() > MAX_RECORD_PAYLOAD_BYTES {
            return Err(WalError::RecordTooLarge(
                payload.len(),
                MAX_RECORD_PAYLOAD_BYTES,
            ));
        }

        let record_bytes = (HEADER_LEN + payload.len() + TRAILER_LEN) as u64;
        if self.config.max_bytes > 0 && self.bytes_on_disk + record_bytes > self.config.max_bytes {
            self.enforce_budget(record_bytes)?;
        }

        let seq = self.next_seq;
        self.next_seq += 1;

        let encoded = encode_record(seq, payload);
        self.file.seek(SeekFrom::End(0))?;
        self.file.write_all(&encoded)?;
        if self.config.sync_on_append {
            self.file.sync_data()?;
        }
        self.bytes_on_disk += encoded.len() as u64;
        Ok(seq)
    }

    /// Replay all valid unacknowledged records (`seq > acked_seq`) in ascending order.
    pub fn replay_unacked(&mut self) -> Result<Vec<WalRecord>, WalError> {
        let mut reader = File::open(&self.wal_path)?;
        let (records, _, _) = scan_records(&mut reader)?;
        Ok(records
            .into_iter()
            .filter(|r| r.seq > self.acked_seq)
            .collect())
    }

    /// Persist acknowledgement through `seq` and compact acknowledged records from disk.
    /// Returns the number of records removed during compaction.
    pub fn ack_through(&mut self, seq: u64) -> Result<usize, WalError> {
        if seq > self.acked_seq {
            self.acked_seq = seq;
            write_ack_cursor(&self.config.dir, &self.ack_path, self.acked_seq)?;
        }
        self.compact_internal(self.acked_seq, false)
    }

    pub fn acked_seq(&self) -> u64 {
        self.acked_seq
    }

    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    pub fn bytes_on_disk(&self) -> u64 {
        self.bytes_on_disk
    }

    pub fn dropped_records(&self) -> u64 {
        self.dropped_records
    }

    pub fn recovered_corrupt_tail_bytes(&self) -> u64 {
        self.recovered_corrupt_tail_bytes
    }

    pub fn wal_file_path(&self) -> &Path {
        &self.wal_path
    }

    fn enforce_budget(&mut self, incoming_bytes: u64) -> Result<(), WalError> {
        // First reclaim already-acked records without losing anything unacked.
        self.compact_internal(self.acked_seq, false)?;
        if self.bytes_on_disk + incoming_bytes <= self.config.max_bytes {
            return Ok(());
        }

        // Still over budget: ring-rotate by dropping oldest unacked records until incoming fits.
        let mut reader = File::open(&self.wal_path)?;
        let (records, _, _) = scan_records(&mut reader)?;
        let mut keep_start = 0usize;
        let mut projected: u64 = records
            .iter()
            .map(|r| (HEADER_LEN + r.payload.len() + TRAILER_LEN) as u64)
            .sum();

        while keep_start < records.len() && projected + incoming_bytes > self.config.max_bytes {
            let sz = (HEADER_LEN + records[keep_start].payload.len() + TRAILER_LEN) as u64;
            projected = projected.saturating_sub(sz);
            keep_start += 1;
        }

        if keep_start > 0 {
            let drop_through_seq = records[keep_start - 1].seq;
            let dropped = self.compact_internal(drop_through_seq, true)?;
            warn!(
                dropped,
                drop_through_seq,
                max_bytes = self.config.max_bytes,
                "WAL ring rotation evicted oldest records to honor disk budget"
            );
            if drop_through_seq > self.acked_seq {
                self.acked_seq = drop_through_seq;
                write_ack_cursor(&self.config.dir, &self.ack_path, self.acked_seq)?;
            }
        }
        Ok(())
    }

    fn compact_internal(
        &mut self,
        drop_through_seq: u64,
        count_as_dropped: bool,
    ) -> Result<usize, WalError> {
        let mut reader = File::open(&self.wal_path)?;
        let (records, _, _) = scan_records(&mut reader)?;
        let total = records.len();
        let kept: Vec<WalRecord> = records
            .into_iter()
            .filter(|r| r.seq > drop_through_seq)
            .collect();
        let removed = total - kept.len();
        if count_as_dropped {
            self.dropped_records += removed as u64;
        }

        let tmp_path = self.config.dir.join(WAL_TMP_FILE_NAME);
        let mut new_bytes = 0u64;
        {
            let mut tmp = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)?;
            for rec in &kept {
                let encoded = encode_record(rec.seq, &rec.payload);
                tmp.write_all(&encoded)?;
                new_bytes += encoded.len() as u64;
            }
            tmp.sync_all()?;
        }

        // Replace WAL atomically on Unix; remove-then-rename fallback handles Windows file semantics.
        #[cfg(windows)]
        {
            let _ = std::mem::replace(
                &mut self.file,
                OpenOptions::new().read(true).open(&tmp_path)?,
            );
            if self.wal_path.exists() {
                fs::remove_file(&self.wal_path)?;
            }
        }
        fs::rename(&tmp_path, &self.wal_path)?;

        let mut reopened = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.wal_path)?;
        reopened.seek(SeekFrom::End(0))?;
        self.file = reopened;
        self.bytes_on_disk = new_bytes;
        Ok(removed)
    }
}

fn encode_record(seq: u64, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(HEADER_LEN + payload.len() + TRAILER_LEN);
    buf.extend_from_slice(&WAL_MAGIC);
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(payload);
    let crc = crc32fast::hash(&buf[4..]); // covers seq || len || payload
    buf.extend_from_slice(&crc.to_be_bytes());
    buf
}

fn scan_records(file: &mut File) -> Result<(Vec<WalRecord>, u64, u64), WalError> {
    let file_len = file.metadata()?.len();
    file.seek(SeekFrom::Start(0))?;

    let mut records = Vec::new();
    let mut offset = 0u64;

    loop {
        if offset == file_len {
            break;
        }
        if file_len - offset < (HEADER_LEN + TRAILER_LEN) as u64 {
            return Ok((records, offset, file_len - offset));
        }

        let mut header = [0u8; HEADER_LEN];
        file.read_exact(&mut header)?;
        if header[0..4] != WAL_MAGIC {
            return Ok((records, offset, file_len - offset));
        }

        let seq = u64::from_be_bytes(header[4..12].try_into().unwrap());
        let len = u32::from_be_bytes(header[12..16].try_into().unwrap()) as usize;
        if len > MAX_RECORD_PAYLOAD_BYTES {
            return Ok((records, offset, file_len - offset));
        }

        let frame_len = (HEADER_LEN + len + TRAILER_LEN) as u64;
        if offset + frame_len > file_len {
            return Ok((records, offset, file_len - offset));
        }

        let mut payload = vec![0u8; len];
        file.read_exact(&mut payload)?;

        let mut crc_bytes = [0u8; TRAILER_LEN];
        file.read_exact(&mut crc_bytes)?;
        let stored_crc = u32::from_be_bytes(crc_bytes);

        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&header[4..]);
        hasher.update(&payload);
        let computed_crc = hasher.finalize();

        if stored_crc != computed_crc {
            return Ok((records, offset, file_len - offset));
        }

        records.push(WalRecord { seq, payload });
        offset += frame_len;
    }

    Ok((records, offset, 0))
}

fn read_ack_cursor(path: &Path) -> Result<u64, WalError> {
    if !path.exists() {
        return Ok(0);
    }
    let text = fs::read_to_string(path)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    trimmed
        .parse::<u64>()
        .map_err(|_| WalError::InvalidAckCursor)
}

fn write_ack_cursor(dir: &Path, ack_path: &Path, seq: u64) -> Result<(), WalError> {
    let tmp_path = dir.join(ACK_TMP_FILE_NAME);
    {
        let mut tmp = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        write!(tmp, "{seq}")?;
        tmp.sync_all()?;
    }
    #[cfg(windows)]
    if ack_path.exists() {
        fs::remove_file(ack_path)?;
    }
    fs::rename(&tmp_path, ack_path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn wal_persists_replays_and_compacts_across_restarts() {
        let dir = tempdir().unwrap();
        let cfg = WalConfig::new(dir.path());

        let (s1, s2, s3) = {
            let mut wal = DiskWal::open(cfg.clone()).unwrap();
            let a = wal.append(b"frame-one").unwrap();
            let b = wal.append(b"frame-two").unwrap();
            let c = wal.append(b"frame-three").unwrap();
            (a, b, c)
        };
        assert_eq!((s1, s2, s3), (1, 2, 3));

        // Reopen simulating process restart.
        let mut wal = DiskWal::open(cfg.clone()).unwrap();
        let replayed = wal.replay_unacked().unwrap();
        assert_eq!(replayed.len(), 3);
        assert_eq!(replayed[0].payload, b"frame-one");
        assert_eq!(replayed[2].payload, b"frame-three");

        // Ack through seq 2 and verify compaction drops records 1..=2.
        let size_before = wal.bytes_on_disk();
        let removed = wal.ack_through(s2).unwrap();
        assert_eq!(removed, 2);
        assert!(wal.bytes_on_disk() < size_before);
        drop(wal);

        let mut wal_after = DiskWal::open(cfg).unwrap();
        assert_eq!(wal_after.acked_seq(), s2);
        let remaining = wal_after.replay_unacked().unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].seq, s3);
        assert_eq!(remaining[0].payload, b"frame-three");

        let s4 = wal_after.append(b"frame-four").unwrap();
        assert_eq!(s4, 4);
    }

    #[test]
    fn wal_recovers_from_truncated_and_corrupted_tail() {
        let dir = tempdir().unwrap();
        let cfg = WalConfig::new(dir.path());
        let wal_path = {
            let mut wal = DiskWal::open(cfg.clone()).unwrap();
            wal.append(b"good-1").unwrap();
            wal.append(b"good-2").unwrap();
            wal.wal_file_path().to_path_buf()
        };

        // Append partial/corrupted tail bytes mimicking a power loss mid-write.
        {
            let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
            f.write_all(&WAL_MAGIC).unwrap();
            f.write_all(&99u64.to_be_bytes()).unwrap();
            f.write_all(&50u32.to_be_bytes()).unwrap();
            f.write_all(b"partial-unfini").unwrap();
            f.sync_all().unwrap();
        }

        let mut recovered = DiskWal::open(cfg).unwrap();
        assert!(recovered.recovered_corrupt_tail_bytes() > 0);
        let records = recovered.replay_unacked().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].payload, b"good-1");
        assert_eq!(records[1].payload, b"good-2");

        // Subsequent appends must remain clean and readable.
        let s3 = recovered.append(b"good-3").unwrap();
        assert_eq!(s3, 3);
        let after = recovered.replay_unacked().unwrap();
        assert_eq!(after.len(), 3);
        assert_eq!(after[2].payload, b"good-3");
    }

    #[test]
    fn wal_ring_rotation_enforces_disk_budget() {
        let dir = tempdir().unwrap();
        let mut cfg = WalConfig::new(dir.path());
        cfg.max_bytes = 220; // fits ~3-4 small records
        cfg.sync_on_append = false;

        let mut wal = DiskWal::open(cfg.clone()).unwrap();
        for i in 0..10u32 {
            let payload = format!("telemetry-payload-{i:04}-data");
            wal.append(payload.as_bytes()).unwrap();
        }
        assert!(
            wal.bytes_on_disk() <= cfg.max_bytes,
            "WAL bytes {} exceeded budget {}",
            wal.bytes_on_disk(),
            cfg.max_bytes
        );
        assert!(wal.dropped_records() > 0);

        let replayed = wal.replay_unacked().unwrap();
        assert!(!replayed.is_empty());
        assert_eq!(replayed.last().unwrap().payload, b"telemetry-payload-0009-data");
    }
}
