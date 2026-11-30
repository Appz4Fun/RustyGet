//! Zero-waste I/O helpers for live-phase splicing:
//! - [`SpliceLedger`]: maintains per-run CRC32s, 1 MiB cumulative checkpoints over the contiguous
//!   extracted prefix, and a bounded 256 KiB in-RAM tail buffer right before the frontier, so
//!   probing at the frontier, restarting a compressed donor, and whole-file CRC verification avoid
//!   re-reading already-extracted bytes from disk.
//! - [`SpliceSink`] / [`PartialFileSink`]: streams donor plaintext directly into an existing
//!   `zipfast::partial::PartialFile` (abandoning the tail cleanly when interrupted mid-member) and
//!   verifies in-place without re-reading the extracted prefix.

use std::collections::BTreeMap;
#[cfg(not(unix))]
use std::io::{Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

/// Distance between cumulative CRC32 checkpoints along the contiguous prefix (1 MiB).
pub(crate) const CHECKPOINT_STRIDE: u64 = 1 << 20;

/// Maximum bytes kept in RAM right before the end of the contiguous extracted prefix (256 KiB).
pub(crate) const FRONTIER_RING_BYTES: usize = 256 << 10;

/// Incremental builder fed while the extractor copies/writes initial bytes into a splice target.
pub(crate) struct SpliceLedgerBuilder {
    size: u64,
    runs: BTreeMap<u64, (u64, u32)>,
    contiguous_prefix: u64,
    prefix_hasher: zipfast::crc32::Hasher,
    next_checkpoint: u64,
    checkpoints: Vec<u32>,
    tail_offset: u64,
    tail: Vec<u8>,
    saw_hole: bool,
    invalidated: bool,
}

impl SpliceLedgerBuilder {
    pub(crate) fn new(size: u64) -> Self {
        Self {
            size,
            runs: BTreeMap::new(),
            contiguous_prefix: 0,
            prefix_hasher: zipfast::crc32::Hasher::new(),
            next_checkpoint: CHECKPOINT_STRIDE,
            checkpoints: Vec::new(),
            tail_offset: 0,
            tail: Vec::new(),
            saw_hole: false,
            invalidated: false,
        }
    }

    /// Records `data` read contiguously at output offset `offset`. Calls must advance in order.
    pub(crate) fn record_filled(&mut self, offset: u64, data: &[u8]) {
        if self.invalidated || data.is_empty() {
            return;
        }
        let Ok(len_u64) = u64::try_from(data.len()) else {
            self.invalidated = true;
            return;
        };
        if offset.checked_add(len_u64).is_none_or(|end| end > self.size) {
            self.invalidated = true;
            return;
        }
        let mut h = zipfast::crc32::Hasher::new();
        h.update(data);
        if !insert_disjoint_run(&mut self.runs, offset, len_u64, h.finalize()) {
            self.invalidated = true;
            return;
        }
        if offset == self.contiguous_prefix {
            self.advance_contiguous(offset, data);
        } else {
            self.saw_hole = true;
        }
    }

    /// Marks an interior hole before the frontier so `tail` freezes right before the first hole.
    pub(crate) fn note_hole(&mut self) {
        self.saw_hole = true;
    }

    fn advance_contiguous(&mut self, base: u64, data: &[u8]) {
        let mut pos = 0usize;
        while pos < data.len() {
            let abs = base + pos as u64;
            let until_cp = (self.next_checkpoint - abs) as usize;
            let step = until_cp.min(data.len() - pos);
            self.prefix_hasher.update(&data[pos..pos + step]);
            self.contiguous_prefix += step as u64;
            pos += step;
            if self.contiguous_prefix == self.next_checkpoint {
                self.checkpoints.push(self.prefix_hasher.clone().finalize());
                self.next_checkpoint += CHECKPOINT_STRIDE;
            }
        }
        if !self.saw_hole {
            self.push_tail(base, data);
        }
    }

    fn push_tail(&mut self, base: u64, data: &[u8]) {
        if data.len() >= FRONTIER_RING_BYTES {
            let skip = data.len() - FRONTIER_RING_BYTES;
            self.tail.clear();
            self.tail.extend_from_slice(&data[skip..]);
            self.tail_offset = base + skip as u64;
            return;
        }
        let combined = self.tail.len() + data.len();
        if combined > FRONTIER_RING_BYTES {
            let drop_bytes = combined - FRONTIER_RING_BYTES;
            self.tail.drain(..drop_bytes);
            self.tail_offset += drop_bytes as u64;
        }
        if self.tail.is_empty() {
            self.tail_offset = base;
        }
        self.tail.extend_from_slice(data);
    }

    pub(crate) fn finish(self) -> SpliceLedger {
        SpliceLedger {
            size: self.size,
            runs: self.runs,
            contiguous_prefix: self.contiguous_prefix,
            checkpoints: self.checkpoints,
            tail_offset: self.tail_offset,
            tail: self.tail,
            invalidated: self.invalidated,
        }
    }
}

/// Tracks written runs, cumulative prefix CRC32 checkpoints, and a 256 KiB RAM tail window.
#[derive(Debug)]
pub struct SpliceLedger {
    size: u64,
    runs: BTreeMap<u64, (u64, u32)>,
    contiguous_prefix: u64,
    checkpoints: Vec<u32>,
    tail_offset: u64,
    tail: Vec<u8>,
    invalidated: bool,
}

impl SpliceLedger {
    /// Records plaintext written by a donor at `[offset .. offset + data.len())`.
    pub(crate) fn record_write(&mut self, offset: u64, data: &[u8]) {
        if self.invalidated || data.is_empty() {
            return;
        }
        let Ok(len_u64) = u64::try_from(data.len()) else {
            self.invalidated = true;
            return;
        };
        if offset.checked_add(len_u64).is_none_or(|end| end > self.size) {
            self.invalidated = true;
            return;
        }
        let mut h = zipfast::crc32::Hasher::new();
        h.update(data);
        if !insert_disjoint_run(&mut self.runs, offset, len_u64, h.finalize()) {
            self.invalidated = true;
        }
    }

    /// Serves a read strictly inside the in-RAM tail window without touching disk.
    pub(crate) fn read_tail(&self, offset: u64, buf: &mut [u8]) -> bool {
        if self.invalidated {
            return false;
        }
        if buf.is_empty() {
            return true;
        }
        let Ok(len) = u64::try_from(buf.len()) else {
            return false;
        };
        let Some(end) = offset.checked_add(len) else {
            return false;
        };
        let tail_end = self.tail_offset.saturating_add(self.tail.len() as u64);
        if offset < self.tail_offset || end > tail_end {
            return false;
        }
        let from = (offset - self.tail_offset) as usize;
        buf.copy_from_slice(&self.tail[from..from + buf.len()]);
        true
    }

    /// Returns the combined CRC32 over `[0 .. size)` if every byte is accounted for with zero gaps.
    pub(crate) fn whole_crc(&self) -> Option<u32> {
        if self.invalidated || self.size == 0 {
            return None;
        }
        let (&start, &(len, crc)) = self.runs.iter().next()?;
        if start == 0 && len == self.size && self.runs.len() == 1 {
            Some(crc)
        } else {
            None
        }
    }

    /// Returns `(crc, offset)` at the nearest checkpoint `<= from` along the contiguous prefix.
    pub(crate) fn prefix_checkpoint(&self, from: u64) -> Option<(u32, u64)> {
        if self.invalidated || from > self.contiguous_prefix {
            return None;
        }
        if from == 0 {
            return Some((0, 0));
        }
        let cp_idx = usize::try_from(from / CHECKPOINT_STRIDE).ok()?;
        if cp_idx > 0 {
            let c = *self.checkpoints.get(cp_idx - 1)?;
            Some((c, (cp_idx as u64) * CHECKPOINT_STRIDE))
        } else {
            Some((0u32, 0u64))
        }
    }

    /// Computes the CRC32 of `[0 .. from)` using the nearest `<= from` checkpoint plus at most
    /// `< 1 MiB` of tail/disk reads.
    #[cfg(test)]
    pub(crate) fn prefix_crc(
        &self,
        from: u64,
        read_slice: &mut dyn FnMut(u64, &mut [u8]) -> bool,
    ) -> Option<u32> {
        let (mut crc, mut at) = self.prefix_checkpoint(from)?;
        if at == from {
            return Some(crc);
        }
        let mut buf = vec![0u8; (from - at).min(256 << 10) as usize];
        while at < from {
            let chunk = ((from - at) as usize).min(buf.len());
            let dst = &mut buf[..chunk];
            if !self.read_tail(at, dst) && !read_slice(at, dst) {
                return None;
            }
            let mut h = zipfast::crc32::Hasher::new();
            h.update(dst);
            crc = zipfast::crc32::combine(crc, h.finalize(), chunk as u64);
            at += chunk as u64;
        }
        Some(crc)
    }

    /// Like [`Self::prefix_crc`], releasing `ledger` before calling `read_slice` so a callback
    /// that inspects the same [`SpliceLedger`] cannot self-deadlock.
    pub(crate) fn prefix_crc_locked(
        ledger: &Mutex<Self>,
        from: u64,
        read_slice: &mut dyn FnMut(u64, &mut [u8]) -> bool,
    ) -> Option<u32> {
        let (mut crc, mut at) = ledger
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .prefix_checkpoint(from)?;
        if at == from {
            return Some(crc);
        }
        let mut buf = vec![0u8; (from - at).min(256 << 10) as usize];
        while at < from {
            let chunk = ((from - at) as usize).min(buf.len());
            let dst = &mut buf[..chunk];
            let in_tail = ledger
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .read_tail(at, dst);
            if !in_tail && !read_slice(at, dst) {
                return None;
            }
            let mut h = zipfast::crc32::Hasher::new();
            h.update(dst);
            crc = zipfast::crc32::combine(crc, h.finalize(), chunk as u64);
            at += chunk as u64;
        }
        Some(crc)
    }
}

fn insert_disjoint_run(
    runs: &mut BTreeMap<u64, (u64, u32)>,
    offset: u64,
    len: u64,
    crc: u32,
) -> bool {
    let end = match offset.checked_add(len) {
        Some(e) => e,
        None => return false,
    };
    if let Some((&prev_start, &(prev_len, _))) = runs.range(..=offset).next_back() {
        if prev_start + prev_len > offset {
            return false;
        }
    }
    if let Some((&next_start, _)) = runs.range(offset..).next() {
        if next_start < end {
            return false;
        }
    }
    let mut new_start = offset;
    let mut new_len = len;
    let mut new_crc = crc;

    if let Some((&prev_start, &(prev_len, prev_crc))) = runs.range(..=offset).next_back() {
        if prev_start + prev_len == new_start {
            runs.remove(&prev_start);
            new_start = prev_start;
            new_crc = zipfast::crc32::combine(prev_crc, new_crc, new_len);
            new_len += prev_len;
        }
    }
    if let Some((&next_start, &(next_len, next_crc))) = runs.range(new_start + 1..).next() {
        if new_start + new_len == next_start {
            runs.remove(&next_start);
            new_crc = zipfast::crc32::combine(new_crc, next_crc, next_len);
            new_len += next_len;
        }
    }
    runs.insert(new_start, (new_len, new_crc));
    true
}

/// Destination backing a live splice (`ProgressiveUnpack` bare file or Linux persistent `PartialFile`).
pub trait SpliceSink: Send {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> std::io::Result<()>;
    fn write_at(&mut self, offset: u64, data: &[u8]) -> std::io::Result<()>;
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
    fn needs_tail_abandon(&self) -> bool {
        false
    }
    fn prepare_tail(
        &mut self,
        _keyed: bool,
        _plain_crc: Option<u32>,
        _plain_blake2sp: Option<[u8; 32]>,
    ) -> Result<(), String> {
        Ok(())
    }
    /// Verifies the completed sink directly when supported (e.g., `PartialFile::poll_verify`),
    /// returning `Some(Ok((Some(plain_crc), plain_b2)))` when plaintext checks are known,
    /// `Some(Ok((None, None)))` when verified against an archive keyed check, or `Some(Err(why))`
    /// on verification failure.
    fn verified_crc(&mut self) -> Option<Result<(Option<u32>, Option<[u8; 32]>), String>> {
        None
    }
}

/// Write coalescing cap before flushing buffered donor writes via `PartialFile::fill_from`.
const PARTIAL_WRITE_BUF_BYTES: usize = 8 << 20;

/// In-place [`SpliceSink`] backed by an active `zipfast::partial::PartialFile`.
pub(crate) struct PartialFileSink {
    partial: Arc<Mutex<Option<zipfast::partial::PartialFile>>>,
    reader: std::fs::File,
    size: u64,
    plain_crc: Option<u32>,
    plain_blake2sp: Option<[u8; 32]>,
    needs_tail_abandon: bool,
    tail_abandon_failed_keyed: Arc<std::sync::atomic::AtomicBool>,
    buf_offset: u64,
    buf: Vec<u8>,
    pending_flush_err: Option<String>,
}

impl PartialFileSink {
    pub(crate) fn new(
        partial: Arc<Mutex<Option<zipfast::partial::PartialFile>>>,
        reader: std::fs::File,
        size: u64,
        plain_crc: Option<u32>,
        plain_blake2sp: Option<[u8; 32]>,
        needs_tail_abandon: bool,
        tail_abandon_failed_keyed: Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        Self {
            partial,
            reader,
            size,
            plain_crc,
            plain_blake2sp,
            needs_tail_abandon,
            tail_abandon_failed_keyed,
            buf_offset: 0,
            buf: Vec::new(),
            pending_flush_err: None,
        }
    }

    fn flush_buf(&mut self) -> std::io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let data = std::mem::take(&mut self.buf);
        let offset = self.buf_offset;
        self.buf_offset = 0;
        let mut guard = self.partial.lock().unwrap_or_else(|e| e.into_inner());
        let Some(file) = guard.as_mut() else {
            let msg = "partial handle missing".to_string();
            if self.pending_flush_err.is_none() {
                self.pending_flush_err = Some(msg.clone());
            }
            return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, msg));
        };
        file.fill_from(offset, data.len() as u64, &mut std::io::Cursor::new(&data))
            .map(|_| ())
            .map_err(|e| {
                let msg = e.to_string();
                if self.pending_flush_err.is_none() {
                    self.pending_flush_err = Some(msg.clone());
                }
                std::io::Error::other(msg)
            })
    }
}

impl Drop for PartialFileSink {
    fn drop(&mut self) {
        let _ = self.flush_buf();
    }
}

impl SpliceSink for PartialFileSink {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        if !self.buf.is_empty() {
            let read_end = offset.saturating_add(buf.len() as u64);
            let buf_end = self.buf_offset.saturating_add(self.buf.len() as u64);
            if offset < buf_end && self.buf_offset < read_end {
                self.flush_buf()?;
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.reader.read_exact_at(buf, offset)
        }
        #[cfg(not(unix))]
        {
            self.reader.seek(SeekFrom::Start(offset))?;
            self.reader.read_exact(buf)
        }
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> std::io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if !self.buf.is_empty()
            && (offset != self.buf_offset + self.buf.len() as u64
                || self.buf.len() + data.len() > PARTIAL_WRITE_BUF_BYTES)
        {
            self.flush_buf()?;
        }
        if data.len() >= PARTIAL_WRITE_BUF_BYTES {
            let mut guard = self.partial.lock().unwrap_or_else(|e| e.into_inner());
            let file = guard
                .as_mut()
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "partial handle missing"))?;
            return file
                .fill_from(offset, data.len() as u64, &mut std::io::Cursor::new(data))
                .map(|_| ())
                .map_err(|e| std::io::Error::other(e.to_string()));
        }
        if self.buf.is_empty() {
            self.buf_offset = offset;
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let res = self.flush_buf();
        let prev = self.pending_flush_err.take();
        match (res, prev) {
            (Err(e), _) => Err(e),
            (Ok(()), Some(msg)) => Err(std::io::Error::other(msg)),
            (Ok(()), None) => Ok(()),
        }
    }

    fn needs_tail_abandon(&self) -> bool {
        self.needs_tail_abandon
    }

    fn prepare_tail(
        &mut self,
        keyed: bool,
        plain_crc: Option<u32>,
        plain_blake2sp: Option<[u8; 32]>,
    ) -> Result<(), String> {
        if !self.needs_tail_abandon {
            return Ok(());
        }
        let mut guard = self.partial.lock().unwrap_or_else(|e| e.into_inner());
        let file = guard
            .as_mut()
            .ok_or_else(|| "partial handle missing".to_string())?;
        if !keyed && (plain_crc.is_some() || plain_blake2sp.is_some()) {
            let checks = zipfast::partial::MemberChecks {
                size: self.size,
                crc32: plain_crc,
                blake2sp: plain_blake2sp,
            };
            file.abandon_tail(Some(checks)).map_err(|e| e.to_string())?;
            if !matches!(file.tail_checks(), Ok(Some(zipfast::partial::TailChecks::Archive))) {
                self.plain_crc = self.plain_crc.or(plain_crc);
                self.plain_blake2sp = self.plain_blake2sp.or(plain_blake2sp);
            }
        } else {
            file.abandon_tail(None).map_err(|e| {
                self.tail_abandon_failed_keyed
                    .store(true, std::sync::atomic::Ordering::Release);
                e.to_string()
            })?;
        }
        self.needs_tail_abandon = false;
        Ok(())
    }

    fn verified_crc(&mut self) -> Option<Result<(Option<u32>, Option<[u8; 32]>), String>> {
        if self.needs_tail_abandon {
            return None;
        }
        if let Err(e) = self.flush() {
            return Some(Err(format!("flushing spliced bytes failed: {e}")));
        }
        let mut guard = self.partial.lock().unwrap_or_else(|e| e.into_inner());
        let file = guard.as_mut()?;
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            match file.poll_verify(&mut cx) {
                Poll::Ready(Ok(zipfast::partial::Verdict::Ok { .. })) => {
                    return Some(Ok((self.plain_crc, self.plain_blake2sp)));
                }
                Poll::Ready(Ok(other)) => {
                    return Some(Err(format!("the completed video failed verification: {other:?}")));
                }
                Poll::Ready(Err(e)) => {
                    return Some(Err(format!("the completed video could not be verified: {e}")));
                }
                Poll::Pending => std::thread::yield_now(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crc_of(data: &[u8]) -> u32 {
        let mut h = zipfast::crc32::Hasher::new();
        h.update(data);
        h.finalize()
    }

    #[test]
    fn ledger_tracks_checkpoints_ram_tail_and_chained_donor_writes() {
        let total = (3 << 20) + 123_456usize;
        let payload: Vec<u8> = (0..total).map(|i| ((i * 31) ^ (i >> 7)) as u8).collect();
        let frontier = (2 << 20) + 50_000usize;
        let hole_start = 900_000usize;
        let hole_end = 950_000usize;

        let mut b = SpliceLedgerBuilder::new(total as u64);
        b.record_filled(0, &payload[..frontier]);
        let mut ledger = b.finish();

        // In-RAM tail window covers the last FRONTIER_RING_BYTES before the frontier.
        let mut probe = vec![0u8; 16 << 10];
        let tail_start = frontier - (16 << 10);
        assert!(ledger.read_tail(tail_start as u64, &mut probe));
        assert_eq!(&probe[..], &payload[tail_start..frontier]);
        assert!(!ledger.read_tail((tail_start - FRONTIER_RING_BYTES) as u64, &mut probe));

        // Checkpoint prefix CRC at any offset <= contiguous_prefix matches ground truth with <= 1 MiB read.
        let mut slice_reads = 0usize;
        let restart_at = (2 << 20) + 10_000usize;
        let p_crc = ledger
            .prefix_crc(restart_at as u64, &mut |off, out| {
                slice_reads += out.len();
                let s = off as usize;
                out.copy_from_slice(&payload[s..s + out.len()]);
                true
            })
            .unwrap();
        assert_eq!(p_crc, crc_of(&payload[..restart_at]));
        assert!(slice_reads <= 10_000);
        assert!(ledger.whole_crc().is_none());

        // Chained donor writes across [frontier .. f2] and [f2 .. total].
        let f2 = frontier + 400_000;
        ledger.record_write(frontier as u64, &payload[frontier..f2]);
        assert!(ledger.whole_crc().is_none());
        ledger.record_write(f2 as u64, &payload[f2..]);
        assert_eq!(ledger.whole_crc(), Some(crc_of(&payload)));

        // Ledger with an interior hole freezes tail before the hole and combines once filled.
        let mut b2 = SpliceLedgerBuilder::new(total as u64);
        b2.record_filled(0, &payload[..hole_start]);
        b2.note_hole();
        b2.record_filled(hole_end as u64, &payload[hole_end..frontier]);
        let mut l2 = b2.finish();
        assert!(l2.read_tail((hole_start - 1024) as u64, &mut probe[..1024]));
        assert_eq!(&probe[..1024], &payload[hole_start - 1024..hole_start]);
        l2.record_write(hole_start as u64, &payload[hole_start..hole_end]);
        l2.record_write(frontier as u64, &payload[frontier..]);
        assert_eq!(l2.whole_crc(), Some(crc_of(&payload)));

        // Overlapping donor write invalidates the ledger safely rather than combining twice.
        l2.record_write(0, &payload[..16]);
        assert!(l2.whole_crc().is_none());
        assert!(!l2.read_tail((hole_start - 1024) as u64, &mut probe[..1024]));
    }

    #[test]
    fn partial_file_sink_flush_retains_prior_write_at_flush_error() {
        let partial = Arc::new(Mutex::new(None));
        let path = std::env::temp_dir().join(format!("rg-partial-sink-test-{}", std::process::id()));
        let reader = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        let _ = std::fs::remove_file(&path);
        let mut sink = PartialFileSink::new(
            partial,
            reader,
            1024,
            None,
            None,
            false,
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
        // Buffered in RAM without contacting PartialFile.
        sink.write_at(0, b"hello").unwrap();
        // Non-contiguous write triggers flush_buf(), which fails because partial handle is None.
        assert!(sink.write_at(100, b"world").is_err());
        // Follow-up flush must still report the prior flush failure instead of Ok(()).
        assert!(sink.flush().is_err());
        // Once consumed, a subsequent flush on clean state succeeds.
        assert!(sink.flush().is_ok());
    }

    #[test]
    fn prefix_crc_locked_allows_reentrant_ledger_lock_in_read_slice() {
        let total = (3 << 20) + 64_000usize;
        let payload: Vec<u8> = (0..total).map(|i| ((i * 17) ^ (i >> 5)) as u8).collect();
        let frontier = (2 << 20) + 500_000usize;
        let mut b = SpliceLedgerBuilder::new(total as u64);
        b.record_filled(0, &payload[..frontier]);
        let ledger = Mutex::new(b.finish());

        // `restart_at` is inside [2 MiB .. frontier), outside the last 256 KiB tail ring,
        // forcing a `read_slice` fallback that locks the same Mutex<SpliceLedger>.
        let restart_at = (2 << 20) + 120_000usize;
        let crc = SpliceLedger::prefix_crc_locked(&ledger, restart_at as u64, &mut |off, out| {
            let g = ledger.lock().unwrap();
            assert!(!g.read_tail(off, out));
            let s = off as usize;
            out.copy_from_slice(&payload[s..s + out.len()]);
            true
        })
        .unwrap();
        assert_eq!(crc, crc_of(&payload[..restart_at]));
    }
}
