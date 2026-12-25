//! Crash-safe segmented append-only Write-Ahead Log (WAL) with CRC32 verification,
//! O(1) segment-based budget rotation, clamped ACK cursor, and truncated-tail recovery.
//!
//! File layout inside `config.dir`:
//! - `seg-0000000001.wal`, `seg-0000000002.wal`, ... (immutable sealed segments + active segment)
//! - `ack.cursor` (compact atomic cursor file storing the highest acknowledged sequence number)
//!
//! Record binary format:
//! `[MAGIC: 4B = b"IMWL"][SEQ: 8B u64 BE][LEN: 4B u32 BE][PAYLOAD: LEN bytes][CRC32: 4B u32 BE]`
//! CRC32 covers `SEQ || LEN || PAYLOAD`.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use thiserror::Error;
use tracing::warn;

pub const WAL_MAGIC: [u8; 4] = *b"IMWL";
pub const DEFAULT_MAX_SEGMENT_BYTES: u64 = 32 * 1024; // 32 KiB
const HEADER_LEN: usize = 4 + 8 + 4; // magic + seq + payload_len
const TRAILER_LEN: usize = 4; // crc32
/// Maximum accepted single-record payload size (16 MiB), matching the wire frame limit.
pub const MAX_WAL_RECORD_BYTES: usize = crate::protocol::MAX_FRAME_PAYLOAD_BYTES;
const SEG_PREFIX: &str = "seg-";
const SEG_SUFFIX: &str = ".wal";
const ACK_FILE_NAME: &str = "ack.cursor";
const ACK_TMP_FILE_NAME: &str = "ack.cursor.tmp";
const LOCK_FILE_NAME: &str = ".wal.lock";

#[derive(Debug, Error)]
pub enum WalError {
    #[error("wal io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("wal record payload {size} exceeds maximum {limit}")]
    RecordTooLarge { size: usize, limit: usize },
    #[error("invalid ack cursor file format")]
    InvalidAckCursor,
    #[error("wal sequence number overflow")]
    SequenceOverflow,
    #[error("wal directory is exclusively locked by another active handle: {0}")]
    DirectoryLocked(PathBuf),
}

struct WalDirLock {
    #[allow(dead_code)]
    file: File,
    #[cfg(not(unix))]
    path: PathBuf,
}

impl WalDirLock {
    fn acquire(dir: &Path) -> Result<Self, WalError> {
        let lock_path = dir.join(LOCK_FILE_NAME);
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            const LOCK_EX: std::ffi::c_int = 2;
            const LOCK_NB: std::ffi::c_int = 4;

            extern "C" {
                fn flock(fd: std::ffi::c_int, operation: std::ffi::c_int) -> std::ffi::c_int;
            }

            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&lock_path)?;

            // Safety: `file.as_raw_fd()` is a valid open file descriptor owned by `file`.
            let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock {
                    return Err(WalError::DirectoryLocked(lock_path));
                }
                return Err(WalError::Io(err));
            }
            Ok(Self { file })
        }
        #[cfg(not(unix))]
        {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(file) => Ok(Self {
                    file,
                    path: lock_path,
                }),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    Err(WalError::DirectoryLocked(lock_path))
                }
                Err(err) => Err(WalError::Io(err)),
            }
        }
    }
}

#[cfg(not(unix))]
impl Drop for WalDirLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalRecord {
    pub seq: u64,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct WalConfig {
    pub dir: PathBuf,
    /// Hard disk budget in bytes across all WAL segment files. Oldest sealed segments
    /// are unlinked in O(1) when exceeded.
    pub max_bytes: u64,
    /// Maximum size of a single segment file before sealing and rolling to the next segment.
    pub max_segment_bytes: u64,
    /// Call `sync_data()` after each append for durability.
    pub sync_on_append: bool,
}

impl WalConfig {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            max_bytes: 64 * 1024 * 1024, // 64 MiB default edge budget
            max_segment_bytes: DEFAULT_MAX_SEGMENT_BYTES,
            sync_on_append: true,
        }
    }
}

#[derive(Debug, Clone)]
struct SegmentMeta {
    id: u64,
    path: PathBuf,
    #[allow(dead_code)]
    min_seq: u64,
    max_seq: u64,
    record_count: u64,
    size_bytes: u64,
}

pub struct DiskWal {
    config: WalConfig,
    ack_path: PathBuf,
    _dir_lock: WalDirLock,
    sealed: VecDeque<SegmentMeta>,
    active: SegmentMeta,
    active_file: File,
    next_segment_id: u64,
    bytes_on_disk: u64,
    last_appended_seq: u64,
    next_seq: u64,
    acked_seq: u64,
    dropped_records: u64,
    recovered_corrupt_tail_bytes: u64,
    #[cfg(test)]
    fail_next_sync: bool,
}

impl DiskWal {
    /// Open or create a crash-safe segmented WAL in `config.dir`.
    /// Acquires an exclusive directory lock (`.wal.lock`) before touching any segment files.
    /// Truncated or corrupted tail bytes are detected via CRC32 and truncated safely.
    pub fn open(config: WalConfig) -> Result<Self, WalError> {
        fs::create_dir_all(&config.dir)?;
        let dir_lock = WalDirLock::acquire(&config.dir)?;
        let ack_path = config.dir.join(ACK_FILE_NAME);
        let raw_acked_seq = read_ack_cursor(&ack_path)?;

        let mut seg_files = list_segment_files(&config.dir)?;
        seg_files.sort_by_key(|(id, _)| *id);

        let mut scanned = Vec::new();
        let mut max_seen_seq = 0u64;
        let mut recovered_corrupt_tail_bytes = 0u64;
        let mut max_seg_id = 0u64;

        for (seg_id, path) in seg_files {
            max_seg_id = max_seg_id.max(seg_id);
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .truncate(false)
                .open(&path)?;

            let (records, valid_end, corrupt_tail) = scan_records(&mut file)?;
            if corrupt_tail > 0 {
                warn!(
                    segment = %path.display(),
                    corrupt_tail_bytes = corrupt_tail,
                    truncated_to = valid_end,
                    "WAL segment recovered by truncating corrupted/truncated tail"
                );
                file.set_len(valid_end)?;
                file.sync_all()?;
                recovered_corrupt_tail_bytes += corrupt_tail;
            }

            if records.is_empty() {
                drop(file);
                let _ = fs::remove_file(&path);
                continue;
            }

            let min_seq = records.first().map(|r| r.seq).unwrap_or(0);
            let max_seq = records.last().map(|r| r.seq).unwrap_or(0);
            max_seen_seq = max_seen_seq.max(max_seq);

            scanned.push(SegmentMeta {
                id: seg_id,
                path,
                min_seq,
                max_seq,
                record_count: records.len() as u64,
                size_bytes: valid_end,
            });
        }

        // Guard against `ack.cursor == u64::MAX` overflow and out-of-range cursor corruption:
        // clamp acked_seq <= max_seen_seq whenever segments exist or ack.cursor == u64::MAX.
        let mut acked_seq = raw_acked_seq;
        let mut cursor_clamped = false;
        if acked_seq == u64::MAX || (max_seen_seq > 0 && acked_seq > max_seen_seq) {
            warn!(
                raw_acked_seq,
                max_seen_seq,
                "WAL ack.cursor exceeded valid range; clamping to max_seen_seq"
            );
            acked_seq = max_seen_seq;
            cursor_clamped = true;
        }
        if acked_seq == u64::MAX {
            return Err(WalError::SequenceOverflow);
        }
        if cursor_clamped {
            write_ack_cursor(&config.dir, &ack_path, acked_seq)?;
        }

        let mut sealed = VecDeque::new();
        let mut bytes_on_disk = 0u64;
        for meta in scanned {
            // Drop already fully-acked segments discovered on startup.
            if meta.max_seq <= acked_seq {
                let _ = fs::remove_file(&meta.path);
                continue;
            }
            bytes_on_disk += meta.size_bytes;
            sealed.push_back(meta);
        }

        let (active, active_file, next_segment_id) = if let Some(last) = sealed.pop_back() {
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .truncate(false)
                .open(&last.path)?;
            f.seek(SeekFrom::End(0))?;
            let next_id = max_seg_id
                .max(last.id)
                .checked_add(1)
                .ok_or(WalError::SequenceOverflow)?;
            (last, f, next_id)
        } else {
            let id = max_seg_id
                .checked_add(1)
                .ok_or(WalError::SequenceOverflow)?;
            let path = segment_path(&config.dir, id);
            let f = open_new_segment_file(&path)?;
            let meta = SegmentMeta {
                id,
                path,
                min_seq: 0,
                max_seq: 0,
                record_count: 0,
                size_bytes: 0,
            };
            let next_id = id.checked_add(1).ok_or(WalError::SequenceOverflow)?;
            (meta, f, next_id)
        };

        let last_appended_seq = max_seen_seq.max(acked_seq);
        let next_seq = last_appended_seq
            .checked_add(1)
            .ok_or(WalError::SequenceOverflow)?;

        sync_dir(&config.dir);

        Ok(Self {
            config,
            ack_path,
            _dir_lock: dir_lock,
            sealed,
            active,
            active_file,
            next_segment_id,
            bytes_on_disk,
            last_appended_seq,
            next_seq,
            acked_seq,
            dropped_records: 0,
            recovered_corrupt_tail_bytes,
            #[cfg(test)]
            fail_next_sync: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn inject_next_sync_failure(&mut self) {
        self.fail_next_sync = true;
    }

    /// Append a frame payload to disk and return its monotonic sequence number.
    pub fn append(&mut self, payload: &[u8]) -> Result<u64, WalError> {
        if payload.len() > MAX_WAL_RECORD_BYTES {
            return Err(WalError::RecordTooLarge {
                size: payload.len(),
                limit: MAX_WAL_RECORD_BYTES,
            });
        }

        let record_bytes = (HEADER_LEN + payload.len() + TRAILER_LEN) as u64;
        if self.config.max_bytes > 0 && record_bytes > self.config.max_bytes {
            return Err(WalError::RecordTooLarge {
                size: record_bytes as usize,
                limit: self.config.max_bytes as usize,
            });
        }

        let seg_limit = self.effective_max_segment_bytes(record_bytes);
        if self.active.size_bytes > 0 && self.active.size_bytes + record_bytes > seg_limit {
            self.roll_active_segment()?;
        }

        if self.config.max_bytes > 0 && self.bytes_on_disk + record_bytes > self.config.max_bytes {
            self.enforce_budget(record_bytes)?;
        }

        let seq = self.next_seq;
        let next_after = self.next_seq.checked_add(1).ok_or(WalError::SequenceOverflow)?;

        let encoded = encode_record(seq, payload);
        let prev_len = self.active.size_bytes;
        if let Err(err) = self.active_file.write_all(&encoded) {
            let _ = self.active_file.set_len(prev_len);
            let _ = self.active_file.seek(SeekFrom::Start(prev_len));
            return Err(err.into());
        }
        if self.config.sync_on_append {
            #[cfg(test)]
            let sync_result = if self.fail_next_sync {
                self.fail_next_sync = false;
                Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    "injected WAL sync_data failure",
                ))
            } else {
                self.active_file.sync_data()
            };
            #[cfg(not(test))]
            let sync_result = self.active_file.sync_data();

            if let Err(err) = sync_result {
                let _ = self.active_file.set_len(prev_len);
                let _ = self.active_file.seek(SeekFrom::Start(prev_len));
                return Err(err.into());
            }
        }

        self.next_seq = next_after;
        self.last_appended_seq = seq;

        if self.active.record_count == 0 {
            self.active.min_seq = seq;
        }
        self.active.max_seq = seq;
        self.active.record_count += 1;
        self.active.size_bytes += encoded.len() as u64;
        self.bytes_on_disk += encoded.len() as u64;
        Ok(seq)
    }

    /// Replay all valid unacknowledged records (`seq > acked_seq`) in ascending order.
    pub fn replay_unacked(&mut self) -> Result<Vec<WalRecord>, WalError> {
        let mut out = Vec::new();
        for seg in &self.sealed {
            let mut reader = File::open(&seg.path)?;
            let (records, _, _) = scan_records(&mut reader)?;
            for r in records {
                if r.seq > self.acked_seq {
                    out.push(r);
                }
            }
        }

        if self.active.size_bytes > 0 {
            let mut reader = File::open(&self.active.path)?;
            let (records, _, _) = scan_records(&mut reader)?;
            for r in records {
                if r.seq > self.acked_seq {
                    out.push(r);
                }
            }
        }

        Ok(out)
    }

    /// Persist acknowledgement through `seq` (clamped to `<= last_appended_seq`)
    /// and unlink only fully-acknowledged segments in O(1) per segment.
    /// Returns the number of records removed via segment deletion.
    pub fn ack_through(&mut self, seq: u64) -> Result<usize, WalError> {
        let clamped = seq.min(self.last_appended_seq);
        if clamped > self.acked_seq {
            self.acked_seq = clamped;
            write_ack_cursor(&self.config.dir, &self.ack_path, self.acked_seq)?;
        }

        let mut removed_records = 0u64;
        let mut removed_any_file = false;

        while let Some(front) = self.sealed.front() {
            if front.max_seq <= self.acked_seq {
                let seg = self.sealed.pop_front().unwrap();
                if seg.path.exists() {
                    fs::remove_file(&seg.path)?;
                    removed_any_file = true;
                }
                self.bytes_on_disk = self.bytes_on_disk.saturating_sub(seg.size_bytes);
                removed_records += seg.record_count;
            } else {
                break;
            }
        }

        if self.active.record_count > 0 && self.active.max_seq <= self.acked_seq {
            let old_size = self.active.size_bytes;
            let old_count = self.active.record_count;
            self.active_file.set_len(0)?;
            self.active_file.seek(SeekFrom::Start(0))?;
            if self.config.sync_on_append {
                self.active_file.sync_data()?;
            }
            self.bytes_on_disk = self.bytes_on_disk.saturating_sub(old_size);
            self.active.min_seq = 0;
            self.active.max_seq = 0;
            self.active.record_count = 0;
            self.active.size_bytes = 0;
            removed_records += old_count;
        }

        if removed_any_file {
            sync_dir(&self.config.dir);
        }

        Ok(removed_records as usize)
    }

    pub fn acked_seq(&self) -> u64 {
        self.acked_seq
    }

    pub fn last_appended_seq(&self) -> u64 {
        self.last_appended_seq
    }

    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    pub fn bytes_on_disk(&self) -> u64 {
        self.bytes_on_disk
    }

    pub fn segment_count(&self) -> usize {
        self.sealed.len() + if self.active.size_bytes > 0 { 1 } else { 0 }
    }

    pub fn dropped_records(&self) -> u64 {
        self.dropped_records
    }

    pub fn recovered_corrupt_tail_bytes(&self) -> u64 {
        self.recovered_corrupt_tail_bytes
    }

    pub fn wal_file_path(&self) -> &Path {
        &self.active.path
    }

    fn effective_max_segment_bytes(&self, incoming_record_bytes: u64) -> u64 {
        let base = self.config.max_segment_bytes.max(1);
        if self.config.max_bytes == 0 {
            return base.max(incoming_record_bytes);
        }
        base.min((self.config.max_bytes / 4).max(incoming_record_bytes))
    }

    fn roll_active_segment(&mut self) -> Result<(), WalError> {
        if self.config.sync_on_append {
            self.active_file.sync_data()?;
        }

        let new_id = self.next_segment_id;
        self.next_segment_id += 1;
        let new_path = segment_path(&self.config.dir, new_id);
        let new_file = open_new_segment_file(&new_path)?;
        let new_meta = SegmentMeta {
            id: new_id,
            path: new_path,
            min_seq: 0,
            max_seq: 0,
            record_count: 0,
            size_bytes: 0,
        };

        let old_meta = std::mem::replace(&mut self.active, new_meta);
        let _old_file = std::mem::replace(&mut self.active_file, new_file);
        if old_meta.record_count > 0 {
            self.sealed.push_back(old_meta);
        }
        Ok(())
    }

    fn enforce_budget(&mut self, incoming_bytes: u64) -> Result<(), WalError> {
        let mut removed_any = false;
        while self.config.max_bytes > 0 && self.bytes_on_disk + incoming_bytes > self.config.max_bytes
        {
            if let Some(oldest) = self.sealed.pop_front() {
                if oldest.path.exists() {
                    fs::remove_file(&oldest.path)?;
                    removed_any = true;
                }
                self.bytes_on_disk = self.bytes_on_disk.saturating_sub(oldest.size_bytes);
                if oldest.max_seq > self.acked_seq {
                    self.dropped_records += oldest.record_count;
                }
                continue;
            }

            // No sealed segments left; if active holds records, roll and evict it cleanly.
            if self.active.record_count > 0 {
                self.roll_active_segment()?;
                continue;
            }
            break;
        }

        if removed_any && self.config.sync_on_append {
            sync_dir(&self.config.dir);
        }
        Ok(())
    }
}

fn segment_path(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("{SEG_PREFIX}{id:010}{SEG_SUFFIX}"))
}

fn parse_segment_id(file_name: &str) -> Option<u64> {
    let rest = file_name.strip_prefix(SEG_PREFIX)?;
    let num = rest.strip_suffix(SEG_SUFFIX)?;
    num.parse::<u64>().ok()
}

fn list_segment_files(dir: &Path) -> Result<Vec<(u64, PathBuf)>, WalError> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if let Some(s) = name.to_str() {
            if let Some(id) = parse_segment_id(s) {
                out.push((id, entry.path()));
            }
        }
    }
    Ok(out)
}

fn open_new_segment_file(path: &Path) -> Result<File, WalError> {
    OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
        .map_err(WalError::Io)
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
        if len > MAX_WAL_RECORD_BYTES {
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
    sync_dir(dir);
    Ok(())
}

#[cfg(unix)]
fn sync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};
    use tempfile::tempdir;

    #[test]
    fn wal_persists_replays_and_reclaims_sealed_segments_across_restarts() {
        let dir = tempdir().unwrap();
        let mut cfg = WalConfig::new(dir.path());
        cfg.max_segment_bytes = 60; // ~2 small records per segment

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

        // Ack through seq 2 and verify sealed segment containing 1..=2 is deleted.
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
    fn wal_ack_through_clamps_to_last_appended_seq() {
        let dir = tempdir().unwrap();
        let cfg = WalConfig::new(dir.path());
        let mut wal = DiskWal::open(cfg.clone()).unwrap();

        wal.append(b"rec-1").unwrap();
        wal.append(b"rec-2").unwrap();
        wal.append(b"rec-3").unwrap();
        assert_eq!(wal.last_appended_seq(), 3);
        assert_eq!(wal.next_seq(), 4);

        // Attempting to ack a future seq beyond last_appended_seq must clamp to 3.
        let removed = wal.ack_through(9999).unwrap();
        assert_eq!(removed, 3);
        assert_eq!(wal.acked_seq(), 3);
        assert_eq!(wal.next_seq(), 4);

        let s4 = wal.append(b"rec-4").unwrap();
        assert_eq!(s4, 4);

        // Verify persisted ack cursor also stayed clamped across restart.
        drop(wal);
        let reopened = DiskWal::open(cfg).unwrap();
        assert_eq!(reopened.acked_seq(), 3);
        assert_eq!(reopened.next_seq(), 5);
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
        cfg.max_bytes = 220; // fits ~3-4 small records across segments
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
        assert_eq!(
            replayed.last().unwrap().payload,
            b"telemetry-payload-0009-data"
        );
    }

    #[test]
    fn wal_3000_appends_under_256kib_budget_is_fast() {
        let dir = tempdir().unwrap();
        let mut cfg = WalConfig::new(dir.path());
        cfg.max_bytes = 256 * 1024;
        cfg.max_segment_bytes = 32 * 1024;
        cfg.sync_on_append = false;

        let payload = vec![b'x'; 300];
        let mut wal = DiskWal::open(cfg.clone()).unwrap();

        let start = Instant::now();
        for _ in 0..3_000 {
            wal.append(&payload).unwrap();
        }
        let elapsed = start.elapsed();

        eprintln!(
            "WAL 3000x300B appends under 256 KiB budget: elapsed={elapsed:?}, bytes_on_disk={}, dropped_records={}, segments={}",
            wal.bytes_on_disk(),
            wal.dropped_records(),
            wal.segment_count()
        );

        assert!(
            wal.bytes_on_disk() <= cfg.max_bytes,
            "WAL bytes {} exceeded budget {}",
            wal.bytes_on_disk(),
            cfg.max_bytes
        );
        assert!(wal.dropped_records() > 0);
        assert!(
            elapsed < Duration::from_millis(2_000),
            "expected 3000 appends under 256 KiB budget in < 2000ms, got {elapsed:?}"
        );
    }

    #[test]
    fn wal_clamps_u64_max_ack_cursor_without_overflow_panic() {
        // Case 1: u64::MAX ack.cursor on empty WAL directory -> clamped to 0, next_seq = 1.
        let dir_empty = tempdir().unwrap();
        fs::write(dir_empty.path().join(ACK_FILE_NAME), u64::MAX.to_string()).unwrap();
        let cfg_empty = WalConfig::new(dir_empty.path());
        let mut wal_empty = DiskWal::open(cfg_empty).expect("must not panic on u64::MAX cursor");
        assert_eq!(wal_empty.acked_seq(), 0);
        assert_eq!(wal_empty.next_seq(), 1);
        assert_eq!(wal_empty.append(b"after-clamp").unwrap(), 1);

        // Case 2: u64::MAX ack.cursor with existing records 1..=3 -> clamped to max_seen_seq (3), next_seq = 4.
        let dir_existing = tempdir().unwrap();
        let cfg_existing = WalConfig::new(dir_existing.path());
        {
            let mut wal = DiskWal::open(cfg_existing.clone()).unwrap();
            assert_eq!(wal.append(b"r1").unwrap(), 1);
            assert_eq!(wal.append(b"r2").unwrap(), 2);
            assert_eq!(wal.append(b"r3").unwrap(), 3);
        }
        fs::write(
            dir_existing.path().join(ACK_FILE_NAME),
            u64::MAX.to_string(),
        )
        .unwrap();

        let mut reopened =
            DiskWal::open(cfg_existing).expect("must clamp u64::MAX to max_seen_seq cleanly");
        assert_eq!(reopened.acked_seq(), 3);
        assert_eq!(reopened.last_appended_seq(), 3);
        assert_eq!(reopened.next_seq(), 4);
        assert_eq!(reopened.append(b"r4").unwrap(), 4);
    }

    #[test]
    fn wal_exclusive_directory_lock_blocks_concurrent_open_and_preserves_active_segment() {
        let dir = tempdir().unwrap();
        let cfg = WalConfig::new(dir.path());

        let mut wal1 = DiskWal::open(cfg.clone()).expect("first open succeeds");
        let active_path = wal1.wal_file_path().to_path_buf();
        assert!(active_path.exists());

        // Second concurrent open on same dir MUST fail cleanly without deleting wal1's active segment.
        let err = match DiskWal::open(cfg.clone()) {
            Ok(_) => panic!("concurrent open on locked WAL directory must fail"),
            Err(e) => e,
        };
        assert!(
            matches!(err, WalError::DirectoryLocked(_)),
            "expected WalError::DirectoryLocked, got {err:?}"
        );
        assert!(
            active_path.exists(),
            "active segment of first WAL handle must remain intact"
        );

        // First instance remains completely functional.
        let s1 = wal1.append(b"survives-concurrent-open").unwrap();
        assert_eq!(s1, 1);
        drop(wal1);

        // After first handle drops, lock is released and reopen succeeds with record intact.
        let mut wal2 = DiskWal::open(cfg).expect("reopen after lock release must succeed");
        let records = wal2.replay_unacked().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].payload, b"survives-concurrent-open");
    }

    #[test]
    fn wal_recovers_from_corrupted_crc_and_torn_half_frame() {
        let dir = tempdir().unwrap();
        let cfg = WalConfig::new(dir.path());

        let (wal_path, valid_len) = {
            let mut wal = DiskWal::open(cfg.clone()).unwrap();
            assert_eq!(wal.append(b"durable-1").unwrap(), 1);
            assert_eq!(wal.append(b"durable-2").unwrap(), 2);
            let path = wal.wal_file_path().to_path_buf();
            let len = fs::metadata(&path).unwrap().len();
            (path, len)
        };

        // Build a complete seq=3 frame with a corrupted CRC32 byte, followed by a torn half-frame.
        let mut bad_crc_frame = encode_record(3, b"corrupt-crc-payload");
        let last_idx = bad_crc_frame.len() - 1;
        bad_crc_frame[last_idx] ^= 0x5A;

        let mut torn_half = encode_record(4, b"torn-write-payload-never-finished");
        torn_half.truncate(HEADER_LEN + 6);

        let expected_tail_bytes = (bad_crc_frame.len() + torn_half.len()) as u64;
        {
            let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
            f.write_all(&bad_crc_frame).unwrap();
            f.write_all(&torn_half).unwrap();
            f.sync_all().unwrap();
        }

        let mut recovered =
            DiskWal::open(cfg.clone()).expect("WAL must recover from corrupted CRC + torn tail");
        assert_eq!(
            recovered.recovered_corrupt_tail_bytes(),
            expected_tail_bytes
        );
        assert_eq!(fs::metadata(&wal_path).unwrap().len(), valid_len);

        let records = recovered.replay_unacked().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].seq, 1);
        assert_eq!(records[0].payload, b"durable-1");
        assert_eq!(records[1].seq, 2);
        assert_eq!(records[1].payload, b"durable-2");

        // Appending after recovery must reuse seq=3 cleanly and survive another reopen.
        let s3 = recovered.append(b"clean-after-recovery").unwrap();
        assert_eq!(s3, 3);
        drop(recovered);

        let mut reopened = DiskWal::open(cfg).expect("reopen after recovery append succeeds");
        assert_eq!(reopened.recovered_corrupt_tail_bytes(), 0);
        let final_records = reopened.replay_unacked().unwrap();
        assert_eq!(final_records.len(), 3);
        assert_eq!(final_records[2].seq, 3);
        assert_eq!(final_records[2].payload, b"clean-after-recovery");
    }

    #[test]
    fn wal_append_rejects_oversized_payload_without_mutating_state() {
        let dir = tempdir().unwrap();
        let mut cfg = WalConfig::new(dir.path());
        cfg.max_bytes = 0;
        let mut wal = DiskWal::open(cfg).unwrap();

        let s1 = wal.append(b"initial-valid").unwrap();
        assert_eq!(s1, 1);
        let next_before = wal.next_seq();
        let last_before = wal.last_appended_seq();
        let bytes_before = wal.bytes_on_disk();
        let file_len_before = fs::metadata(wal.wal_file_path()).unwrap().len();

        let oversized = vec![0u8; MAX_WAL_RECORD_BYTES + 1];
        let err = wal
            .append(&oversized)
            .expect_err("oversized payload must be rejected");
        assert!(
            matches!(
                err,
                WalError::RecordTooLarge { size, limit }
                    if size == MAX_WAL_RECORD_BYTES + 1 && limit == MAX_WAL_RECORD_BYTES
            ),
            "expected WalError::RecordTooLarge with exact size/limit, got {err:?}"
        );

        assert_eq!(wal.next_seq(), next_before);
        assert_eq!(wal.last_appended_seq(), last_before);
        assert_eq!(wal.bytes_on_disk(), bytes_before);
        assert_eq!(
            fs::metadata(wal.wal_file_path()).unwrap().len(),
            file_len_before
        );

        let replayed = wal.replay_unacked().unwrap();
        assert_eq!(replayed.len(), 1);
        assert_eq!(replayed[0].seq, 1);
        assert_eq!(replayed[0].payload, b"initial-valid");

        let s2 = wal.append(b"after-reject").unwrap();
        assert_eq!(s2, 2);
    }

    #[test]
    fn wal_append_rolls_back_file_and_seq_on_sync_failure() {
        let dir = tempdir().unwrap();
        let cfg = WalConfig::new(dir.path());
        let mut wal = DiskWal::open(cfg.clone()).unwrap();

        let s1 = wal.append(b"durable-before-fault").unwrap();
        assert_eq!(s1, 1);
        let prev_len = fs::metadata(wal.wal_file_path()).unwrap().len();
        let next_before = wal.next_seq();
        let last_before = wal.last_appended_seq();
        let bytes_before = wal.bytes_on_disk();

        // Inject a deterministic sync_data failure after write_all succeeds.
        wal.inject_next_sync_failure();
        let err = wal
            .append(b"must-roll-back-on-sync-error")
            .expect_err("injected sync failure must return Err");
        assert!(
            matches!(err, WalError::Io(_)),
            "expected WalError::Io, got {err:?}"
        );

        // File must be truncated back to prev_len and metadata must remain unchanged.
        assert_eq!(fs::metadata(wal.wal_file_path()).unwrap().len(), prev_len);
        assert_eq!(wal.next_seq(), next_before);
        assert_eq!(wal.last_appended_seq(), last_before);
        assert_eq!(wal.bytes_on_disk(), bytes_before);

        // Subsequent append must reuse seq=2 cleanly and replay without corrupt tail.
        let s2 = wal.append(b"clean-after-rollback").unwrap();
        assert_eq!(s2, 2);
        let replayed = wal.replay_unacked().unwrap();
        assert_eq!(replayed.len(), 2);
        assert_eq!(replayed[0].seq, 1);
        assert_eq!(replayed[0].payload, b"durable-before-fault");
        assert_eq!(replayed[1].seq, 2);
        assert_eq!(replayed[1].payload, b"clean-after-rollback");
        drop(wal);

        // Reopen WAL and verify zero corrupt tail bytes were left on disk.
        let mut reopened = DiskWal::open(cfg).expect("reopen after rollback must succeed");
        assert_eq!(reopened.recovered_corrupt_tail_bytes(), 0);
        let persisted = reopened.replay_unacked().unwrap();
        assert_eq!(persisted.len(), 2);
        assert_eq!(persisted[0].payload, b"durable-before-fault");
        assert_eq!(persisted[1].payload, b"clean-after-rollback");
    }
}
