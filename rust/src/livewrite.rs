//! Writer-fed live extraction: the volumes a download is still writing, article by article.
//!
//! A live extraction used to wait for each volume to be finished and renamed, then read it
//! back; the last volume (often hundreds of MB) was only decoded after the download ended. The
//! article writer now reports every article it has written into a volume's direct-write output
//! (`written`, after its write returned), and the extraction reads those bytes right away
//! through zipfast's `map::VolumeFiles` (`set_file`, `mark_written`; see [`LiveVolume::sync`]):
//! when the last article lands, nearly everything before it is already extracted.
//!
//! Only direct-write outputs are reported: a file assembled from article temporaries (direct
//! write off, dupe-fallback articles) has no bytes in place until it completes, and is read
//! when it is finished as before. Lost articles are never reported here: a volume that
//! completes with holes is handed over with them by the download's feed
//! (`progressive_unpack::VolumeFeed`), exactly as a finished volume is.

use std::collections::HashMap;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::Waker;
use std::time::Duration;

/// A volume being written by the download.
#[derive(Debug)]
pub struct LiveVolume {
    nzb_id: i32,
    file_id: i32,
    /// The file the writer writes the articles into (its direct-write output).
    out_path: PathBuf,
    /// The volume's decoded length (its yEnc `size`), which the output was created with.
    size: u64,
    state: Mutex<State>,
    notify: Condvar,
    read_live: AtomicU64,
}

#[derive(Debug, Default)]
struct State {
    /// The full path the volume will have once complete, as the download names it now.
    final_path: Vec<u8>,
    /// Byte ranges written to disk, sorted and disjoint.
    written: Vec<Range<u64>>,
    /// Byte ranges currently held in `ArticleCache` RAM (not yet flushed to disk), sorted and
    /// disjoint. Used by [`wanted_in_cache`] so the cache only urgency-flushes when it actually
    /// holds the offset a live extraction is blocked on.
    cached: Vec<Range<u64>>,
    /// A reader waiting for an offset not written yet, woken (when parked) once it is. The
    /// article cache writes the volume's articles out once its cache holds that offset
    /// (see [`wanted_offset`] and [`wanted_in_cache`]).
    waiting: Option<(u64, Option<Waker>)>,
    /// The download dropped this volume (finished, moved or deleted): nothing more comes.
    forgotten: bool,
    /// Bumped by every write, so a reader hands over only what changed (see `sync`).
    generation: u64,
    /// Its first bytes (offset 0, the headers) are written.
    head: bool,
}

impl LiveVolume {
    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn out_path(&self) -> &Path {
        &self.out_path
    }

    /// The written run holding `offset`: its end, or `None` when `offset` is not written yet.
    pub fn written_end(&self, offset: u64) -> Option<u64> {
        let st = lock(&self.state);
        run_holding(&st.written, offset).map(|r| r.end)
    }

    /// Where the next written run after `offset` starts, if any.
    pub fn next_written(&self, offset: u64) -> Option<u64> {
        let st = lock(&self.state);
        let at = st.written.partition_point(|r| r.end <= offset);
        st.written.get(at).map(|r| r.start.max(offset))
    }

    /// Parks `waker` until `offset` is written (or the volume is dropped). False when it is
    /// written already, or nothing more comes: the caller reads again instead of waiting.
    pub fn wait_for(&self, offset: u64, waker: &Waker) -> bool {
        let path = {
            let mut st = lock(&self.state);
            if st.forgotten || run_holding(&st.written, offset).is_some() {
                return false;
            }
            st.waiting = Some((offset, Some(waker.clone())));
            st.final_path.clone()
        };
        crate::liveorder::note_unpack_volume(self.nzb_id, &path);
        true
    }

    /// A reader that polls (no waker) waits for `offset`: the article cache writes this
    /// volume's articles out once its cache holds that offset (see [`wanted_in_cache`]).
    pub fn want(&self, offset: u64) {
        let path = {
            let mut st = lock(&self.state);
            if !st.forgotten && run_holding(&st.written, offset).is_none() {
                if !matches!(st.waiting, Some((_, Some(_)))) {
                    st.waiting = Some((offset, None));
                }
                Some(st.final_path.clone())
            } else {
                None
            }
        };
        if let Some(path) = path {
            crate::liveorder::note_unpack_volume(self.nzb_id, &path);
        }
    }

    /// Whether a reader gave up on or finished with this volume.
    pub fn is_forgotten(&self) -> bool {
        lock(&self.state).forgotten
    }

    /// Waits up to `timeout` on this volume's condition variable until `offset` is written
    /// or the volume is forgotten. Returns `true` when `offset` is available (or forgotten).
    pub fn wait_offset(&self, offset: u64, timeout: Duration) -> bool {
        let path = {
            let mut st = lock(&self.state);
            if st.forgotten || run_holding(&st.written, offset).is_some() {
                return true;
            }
            if !matches!(st.waiting, Some((_, Some(_)))) {
                st.waiting = Some((offset, None));
            }
            st.final_path.clone()
        };
        crate::liveorder::note_unpack_volume(self.nzb_id, &path);
        let mut st = lock(&self.state);
        if st.forgotten || run_holding(&st.written, offset).is_some() {
            return true;
        }
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let Some(rem) = deadline.checked_duration_since(std::time::Instant::now()) else {
                return false;
            };
            let (next, res) = self
                .notify
                .wait_timeout(st, rem)
                .unwrap_or_else(|e| e.into_inner());
            st = next;
            if st.forgotten || run_holding(&st.written, offset).is_some() {
                return true;
            }
            if res.timed_out() {
                return false;
            }
        }
    }

    /// Gives zipfast's writer-fed source the written ranges when anything was written since
    /// the last call (`synced` is the write generation handed over; marking a range again is
    /// harmless).
    pub fn sync(&self, files: &mut zipfast::map::VolumeFiles, volume: u32, synced: &mut u64) {
        let st = lock(&self.state);
        if st.generation == *synced {
            return;
        }
        for r in &st.written {
            files.mark_written(volume, r.clone());
        }
        *synced = st.generation;
    }

    /// The reader no longer waits for this volume's writes (it reads the finished volume, gave
    /// up, or is gone): the article cache stops writing this file out early for it.
    pub fn stop_waiting(&self) {
        lock(&self.state).waiting = None;
    }

    /// Whether a reader waits for a write into this volume.
    pub fn is_waited(&self) -> bool {
        lock(&self.state).waiting.is_some()
    }

    fn has_wanted_in_cache(&self) -> bool {
        let st = lock(&self.state);
        st.waiting
            .as_ref()
            .is_some_and(|(off, _)| run_holding(&st.cached, *off).is_some())
    }

    /// Packed bytes extractions read from this volume as it was written.
    pub fn read_live(&self) -> u64 {
        self.read_live.load(Ordering::Relaxed)
    }

    /// Counts `n` bytes an extraction read from this volume as it was written.
    pub fn count_live(&self, n: u64) {
        self.read_live.fetch_add(n, Ordering::Relaxed);
        count_read(n, ReadKind::Live);
    }

    /// Records a write; also says whether it was the first one holding offset 0 of a first
    /// volume (see [`take_new_heads`]) and whether it satisfied a registered reader wait.
    fn written(&self, range: Range<u64>) -> (Option<Waker>, bool, bool) {
        let mut st = lock(&self.state);
        remove_range(&mut st.cached, range.clone());
        insert(&mut st.written, range);
        st.generation += 1;
        let new_head = !st.head && run_holding(&st.written, 0).is_some();
        st.head |= new_head;
        let first_volume = new_head && is_first_volume(&st.final_path);
        let (waker, wait_satisfied) = match st.waiting.take() {
            Some((offset, waker)) if run_holding(&st.written, offset).is_some() => (waker, true),
            other => {
                st.waiting = other;
                (None, false)
            }
        };
        self.notify.notify_all();
        (waker, first_volume, wait_satisfied)
    }

    fn forget(&self) -> Option<Waker> {
        let mut st = lock(&self.state);
        st.forgotten = true;
        st.cached.clear();
        let w = st.waiting.take().and_then(|(_, w)| w);
        self.notify.notify_all();
        w
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn run_holding(runs: &[Range<u64>], offset: u64) -> Option<&Range<u64>> {
    let at = runs.partition_point(|r| r.end <= offset);
    runs.get(at).filter(|r| r.start <= offset)
}

/// Adds `range` to sorted, disjoint `runs`, merging what touches it.
fn insert(runs: &mut Vec<Range<u64>>, range: Range<u64>) {
    if range.start >= range.end {
        return;
    }
    let first = runs.partition_point(|r| r.end < range.start);
    let last = runs.partition_point(|r| r.start <= range.end);
    if first == last {
        runs.insert(first, range);
        return;
    }
    let start = runs[first].start.min(range.start);
    let end = runs[last - 1].end.max(range.end);
    runs.splice(first..last, std::iter::once(start..end));
}

/// Removes `range` from sorted, disjoint `runs`.
fn remove_range(runs: &mut Vec<Range<u64>>, range: Range<u64>) {
    if range.start >= range.end || runs.is_empty() {
        return;
    }
    let first = runs.partition_point(|r| r.end <= range.start);
    let last = runs.partition_point(|r| r.start < range.end);
    if first >= last {
        return;
    }
    let mut replacement = Vec::new();
    if runs[first].start < range.start {
        replacement.push(runs[first].start..range.start);
    }
    if runs[last - 1].end > range.end {
        replacement.push(range.end..runs[last - 1].end);
    }
    runs.splice(first..last, replacement);
}

/// Every volume being written, by download.
static VOLUMES: std::sync::LazyLock<Mutex<HashMap<i32, Vec<Arc<LiveVolume>>>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

/// Cached ranges for files whose direct-write output file has not been registered yet
/// (e.g., an obfuscated DirectRename probe deferred before `.out.tmp` creation).
/// Absorbed into `LiveVolume::state.cached` when [`register`] runs.
static PENDING_CACHED: std::sync::LazyLock<Mutex<HashMap<(i32, i32), Vec<Range<u64>>>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

/// Bumped on every reported write, for live extractions that poll (see [`wait_any`]).
static WRITES: (Mutex<u64>, Condvar) = (Mutex::new(0), Condvar::new());

/// Writes `(0)` and significant state transitions `(1)` per download (`register`,
/// `forget`, first-head arrival, satisfied waiter offset), so extractions can detect writes
/// vs state transitions cleanly (see [`nzb_write_count`] and [`nzb_state_count`]).
static NZB_WRITES: std::sync::LazyLock<Mutex<HashMap<i32, (u64, u64)>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

fn bump_nzb(nzb_id: i32, bump_state: bool) {
    let mut map = lock(&NZB_WRITES);
    let entry = map.entry(nzb_id).or_insert((0, 0));
    entry.0 = entry.0.wrapping_add(1);
    if bump_state {
        entry.1 = entry.1.wrapping_add(1);
    }
}

fn bump_nzb_state(nzb_id: i32) {
    let mut map = lock(&NZB_WRITES);
    let entry = map.entry(nzb_id).or_insert((0, 0));
    entry.1 = entry.1.wrapping_add(1);
}

/// How many writes (and forgets) download `nzb_id` reported so far.
pub fn nzb_write_count(nzb_id: i32) -> u64 {
    lock(&NZB_WRITES).get(&nzb_id).map_or(0, |v| v.0)
}

/// How many volume-registration/head/wait-satisfied/forget transitions `nzb_id` saw so far.
pub fn nzb_state_count(nzb_id: i32) -> u64 {
    lock(&NZB_WRITES).get(&nzb_id).map_or(0, |v| v.1)
}

/// Drops the per-download write counter for `nzb_id` once its live extraction or lifecycle ends.
pub fn forget_nzb_writes(nzb_id: i32) {
    lock(&NZB_WRITES).remove(&nzb_id);
}

/// Where a live extraction read packed bytes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadKind {
    /// A volume still being written, as its articles landed.
    Live,
    /// A volume opened while it was written but read only after it finished: read back.
    Back,
    /// A volume that had finished before the extraction opened it.
    Finished,
}

static READS: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

/// Counts `n` packed bytes a live extraction read (shown in its summary line).
pub fn count_read(n: u64, kind: ReadKind) {
    READS[kind as usize].fetch_add(n, Ordering::Relaxed);
}

/// The bytes [`count_read`] counted so far, as (live, read back, finished).
pub fn read_counts() -> (u64, u64, u64) {
    let get = |k: ReadKind| READS[k as usize].load(Ordering::Relaxed);
    (get(ReadKind::Live), get(ReadKind::Back), get(ReadKind::Finished))
}

/// The summary of what an extraction read, from [`read_counts`] at its start and end.
/// `None` when nothing was read as written or read back (no volume was being written).
/// Process-wide: an extraction running beside another counts its bytes too.
pub fn read_summary(before: (u64, u64, u64), after: (u64, u64, u64)) -> Option<String> {
    if after.0 == before.0 && after.1 == before.1 {
        return None;
    }
    let mb = |a: u64, b: u64| b.saturating_sub(a) as f64 / 1_048_576.0;
    Some(format!(
        "Live extraction read {:.1} MB as written, {:.1} MB read back after their volume finished, {:.1} MB from volumes finished before",
        mb(before.0, after.0),
        mb(before.1, after.1),
        mb(before.2, after.2)
    ))
}

/// The writer opened (or created at `size` bytes) `out_path`, the direct-write output of file
/// `file_id` of download `nzb_id`, whose complete volume will be `final_path`.
/// `created`: the output was (re)created just now, zero-filled: nothing written into an
/// earlier one counts.
///
/// Returns `true` when this registration (absorbing pending cached probes or renaming a
/// cached file into a first volume) immediately makes a wanted offset available in
/// `ArticleCache`, so the caller should wake the cache flusher.
pub fn register(
    nzb_id: i32,
    file_id: i32,
    final_path: &[u8],
    out_path: &[u8],
    size: u64,
    created: bool,
) -> bool {
    if size == 0 || out_path.is_empty() {
        return false;
    }
    let mut map = lock(&VOLUMES);
    let list = map.entry(nzb_id).or_default();
    if let Some(v) = list.iter().find(|v| v.file_id == file_id) {
        if !created && v.size == size && v.out_path.as_path() == crate::fsops::path(out_path) {
            let mut st = lock(&v.state);
            if st.final_path != final_path {
                // Renamed while downloading (direct rename, deobfuscation).
                st.final_path = final_path.to_vec();
                if is_first_volume(final_path) {
                    if st.head {
                        // Known as a set's first volume only now: its headers are there.
                        drop(st);
                        drop(map);
                        note_head(nzb_id);
                        bump_nzb_state(nzb_id);
                        return false;
                    } else {
                        let v = v.clone();
                        drop(st);
                        drop(map);
                        v.want(0);
                        bump_nzb_state(nzb_id);
                        return v.has_wanted_in_cache();
                    }
                }
            }
            return false;
        }
        // Another output or length: what was written into the old one does not count.
        let old = v.clone();
        list.retain(|v| v.file_id != file_id);
        if let Some(w) = old.forget() {
            w.wake();
        }
    }
    let pending_cached = lock(&PENDING_CACHED)
        .remove(&(nzb_id, file_id))
        .unwrap_or_default();
    let v = Arc::new(LiveVolume {
        nzb_id,
        file_id,
        out_path: crate::fsops::path(out_path).to_path_buf(),
        size,
        state: Mutex::new(State {
            final_path: final_path.to_vec(),
            cached: pending_cached
                .into_iter()
                .filter_map(|r| {
                    let end = r.end.min(size);
                    (r.start < end).then_some(r.start..end)
                })
                .collect(),
            ..State::default()
        }),
        notify: Condvar::new(),
        read_live: AtomicU64::new(0),
    });
    let want_head = is_first_volume(final_path);
    list.push(v.clone());
    drop(map);
    bump_nzb_state(nzb_id);
    // A set's first volume: the article cache writes its first article out at once (instead of
    // holding it until the volume is done), so direct unpack can start from its headers while
    // the rest downloads (see `take_new_heads`).
    if want_head {
        v.want(0);
    }
    v.has_wanted_in_cache()
}

/// Whether `path` names the first volume of an archive set direct unpack extracts (a RAR set's
/// first volume, or the first volume of a set `crate::livefeed` reads).
fn is_first_volume(path: &[u8]) -> bool {
    let name = match path
        .iter()
        .rposition(|&b| b == b'/' || b == crate::paths::PATH_SEPARATOR)
    {
        Some(i) => &path[i + 1..],
        None => path,
    };
    crate::unpack::direct_unpack_is_main_archive(name)
}

/// Downloads with a first volume whose headers were written since [`take_new_heads`] last ran.
static NEW_HEADS: Mutex<Vec<i32>> = Mutex::new(Vec::new());

fn note_head(nzb_id: i32) {
    let mut heads = lock(&NEW_HEADS);
    if !heads.contains(&nzb_id) {
        heads.push(nzb_id);
    }
}

/// Downloads in which the headers of a set's first volume were written since the last call:
/// direct unpack can start there, before the volume finishes.
pub fn take_new_heads() -> Vec<i32> {
    std::mem::take(&mut *lock(&NEW_HEADS))
}

/// The complete paths of the first volumes download `nzb_id` is writing whose headers are
/// written: direct unpack extracts them while they download.
pub fn heads(nzb_id: i32) -> Vec<Vec<u8>> {
    let map = lock(&VOLUMES);
    let Some(list) = map.get(&nzb_id) else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|v| {
            let st = lock(&v.state);
            (st.head && !st.forgotten && is_first_volume(&st.final_path)).then(|| st.final_path.clone())
        })
        .collect()
}

/// The file holding the headers of the volume that will be `final_path`, while it is still
/// being written (its first bytes are): readers of a volume's headers (its signature, its
/// members' names and times) read them there before the volume is complete. `None` when no
/// download writes it, or two do.
pub fn head_path(final_path: &Path) -> Option<PathBuf> {
    #[cfg(unix)]
    let key = {
        use std::os::unix::ffi::OsStrExt;
        final_path.as_os_str().as_bytes().to_vec()
    };
    #[cfg(not(unix))]
    let key = final_path.to_string_lossy().as_bytes().to_vec();
    let map = lock(&VOLUMES);
    let mut found = map.values().flatten().filter(|v| {
        let st = lock(&v.state);
        st.final_path == key && st.head && !st.forgotten
    });
    let first = found.next()?.out_path.clone();
    found.next().is_none().then_some(first)
}

/// The writer wrote bytes `offset..offset + len` of file `file_id` into its direct-write
/// output (the write returned).
pub fn written(nzb_id: i32, file_id: i32, offset: u64, len: u64) {
    report(nzb_id, file_id, None, offset, len);
}

/// Live PAR's decode-ahead rebuilt bytes `offset..offset + len` of file `file_id` (a damaged
/// slice, checked against its par2 checksums) and wrote them into `path`. Counted as written
/// only when `path` is the volume's direct-write output: the extraction reads that file.
pub fn rebuilt(nzb_id: i32, file_id: i32, path: &Path, offset: u64, len: u64) {
    report(nzb_id, file_id, Some(path), offset, len);
}

fn report(nzb_id: i32, file_id: i32, path: Option<&Path>, offset: u64, len: u64) {
    if len == 0 {
        return;
    }
    let volume = {
        let map = lock(&VOLUMES);
        map.get(&nzb_id).and_then(|l| {
            l.iter()
                .find(|v| v.file_id == file_id && path.is_none_or(|p| p == v.out_path))
                .cloned()
        })
    };
    let Some(v) = volume else {
        return;
    };
    let end = offset.saturating_add(len).min(v.size);
    if offset >= end {
        return;
    }
    let (waker, first_head, wait_satisfied) = v.written(offset..end);
    if let Some(w) = waker {
        w.wake();
    }
    if first_head {
        note_head(nzb_id);
    }
    bump_nzb(nzb_id, first_head || wait_satisfied);
    let (m, cv) = &WRITES;
    *lock(m) += 1;
    cv.notify_all();
}

/// The volume download `nzb_id` is writing that will be `final_path` once complete.
/// `None` also when two files of the download are written under that name (copies with one
/// name: which one ends up as it is not known yet).
pub fn lookup(nzb_id: i32, final_path: &[u8]) -> Option<Arc<LiveVolume>> {
    let map = lock(&VOLUMES);
    let mut found = map.get(&nzb_id)?.iter().filter(|v| lock(&v.state).final_path == final_path);
    let first = found.next()?.clone();
    found.next().is_none().then_some(first)
}

/// Download `nzb_id` writes no volume any more (it finished, moved or was deleted): readers
/// parked on its volumes are woken to find them finished or gone.
pub fn forget(nzb_id: i32) {
    crate::liveorder::clear(nzb_id);
    crate::articledl::clear_deferred_output_for_nzb(nzb_id);
    let gone = {
        let mut map = lock(&VOLUMES);
        let gone = map.remove(&nzb_id).unwrap_or_default();
        lock(&PENDING_CACHED).retain(|&(n, _), _| n != nzb_id);
        gone
    };
    if gone.is_empty() {
        return;
    }
    for v in gone {
        debug_assert_eq!(v.nzb_id, nzb_id);
        if let Some(w) = v.forget() {
            w.wake();
        }
    }
    bump_nzb(nzb_id, true);
    let (m, cv) = &WRITES;
    *lock(m) += 1;
    cv.notify_all();
}

/// Minimum cached bytes accumulated in a live unpack front volume before pre-flushing.
pub const FRONT_PREFLUSH_MIN_BYTES: u64 = 4 * 1024 * 1024;

/// Records that bytes `offset..offset + len` of file `file_id` of download `nzb_id` are now
/// held in `ArticleCache` RAM (not yet written to disk). Returns `true` when a live extraction
/// is currently waiting on an offset inside this range or a front volume crossed the pre-flush threshold.
pub fn cached(nzb_id: i32, file_id: i32, offset: u64, len: u64) -> bool {
    if len == 0 {
        return false;
    }
    let end = offset.saturating_add(len);
    if offset >= end {
        return false;
    }
    let volume = {
        let map = lock(&VOLUMES);
        if let Some(v) = map
            .get(&nzb_id)
            .and_then(|l| l.iter().find(|v| v.file_id == file_id))
        {
            Some(v.clone())
        } else {
            let mut pending = lock(&PENDING_CACHED);
            insert(pending.entry((nzb_id, file_id)).or_default(), offset..end);
            None
        }
    };
    let Some(v) = volume else {
        return false;
    };
    let end = end.min(v.size);
    if offset >= end {
        return false;
    }
    let (want_hit, front_check) = {
        let mut st = lock(&v.state);
        if st.forgotten {
            return false;
        }
        let before_bytes: u64 = st.cached.iter().map(|r| r.end - r.start).sum();
        insert(&mut st.cached, offset..end);
        let after_bytes: u64 = st.cached.iter().map(|r| r.end - r.start).sum();
        let want_hit = st
            .waiting
            .as_ref()
            .is_some_and(|(want, _)| run_holding(&st.cached, *want).is_some());
        let front_check = (!want_hit
            && before_bytes < FRONT_PREFLUSH_MIN_BYTES
            && after_bytes >= FRONT_PREFLUSH_MIN_BYTES)
            .then(|| st.final_path.clone());
        (want_hit, front_check)
    };
    want_hit
        || front_check
            .is_some_and(|path| crate::liveorder::is_unpack_front_volume(nzb_id, &path))
}

/// Removes only bytes `offset..offset + len` from tracked `ArticleCache` ranges for
/// `(nzb_id, file_id)` (e.g. a flushed, skipped, certified-dropped, or failed cache segment)
/// without erasing concurrently-arrived articles that are still sitting in RAM.
pub fn uncached(nzb_id: i32, file_id: i32, offset: u64, len: u64) {
    if len == 0 {
        return;
    }
    let end = offset.saturating_add(len);
    if offset >= end {
        return;
    }
    let volume = {
        let map = lock(&VOLUMES);
        if let Some(v) = map
            .get(&nzb_id)
            .and_then(|l| l.iter().find(|v| v.file_id == file_id))
        {
            Some(v.clone())
        } else {
            let mut pending = lock(&PENDING_CACHED);
            if let Some(runs) = pending.get_mut(&(nzb_id, file_id)) {
                remove_range(runs, offset..end);
                if runs.is_empty() {
                    pending.remove(&(nzb_id, file_id));
                }
            }
            None
        }
    };
    if let Some(v) = volume {
        let end = end.min(v.size);
        if offset < end {
            remove_range(&mut lock(&v.state).cached, offset..end);
        }
    }
}

/// Clears all tracked `ArticleCache` byte ranges for `(nzb_id, file_id)` once the file has
/// completed or been deleted (no more articles can arrive for it).
pub fn clear_cached(nzb_id: i32, file_id: i32) {
    let map = lock(&VOLUMES);
    if let Some(v) = map
        .get(&nzb_id)
        .and_then(|l| l.iter().find(|v| v.file_id == file_id))
    {
        lock(&v.state).cached.clear();
    }
    lock(&PENDING_CACHED).remove(&(nzb_id, file_id));
}

/// The exact byte offset in file `file_id` of download `nzb_id` that a live extraction is
/// currently waiting on, or `None` when nothing waits on this file.
#[cfg_attr(not(test), allow(dead_code))]
pub fn wanted_offset(nzb_id: i32, file_id: i32) -> Option<u64> {
    let map = lock(&VOLUMES);
    map.get(&nzb_id)
        .and_then(|l| l.iter().find(|v| v.file_id == file_id))
        .and_then(|v| lock(&v.state).waiting.as_ref().map(|(off, _)| *off))
}

/// Whether a live extraction waits for an article of file `file_id` of download `nzb_id`
/// that is not written yet.
#[cfg_attr(not(test), allow(dead_code))]
pub fn wanted(nzb_id: i32, file_id: i32) -> bool {
    wanted_offset(nzb_id, file_id).is_some()
}

/// Whether a live extraction waits for a specific offset in `(nzb_id, file_id)` AND `ArticleCache`
/// currently holds bytes covering that exact offset (so flushing this file immediately unblocks
/// extraction, instead of flushing unrelated arriving articles one by one).
pub fn wanted_in_cache(nzb_id: i32, file_id: i32) -> bool {
    let map = lock(&VOLUMES);
    map.get(&nzb_id)
        .and_then(|l| l.iter().find(|v| v.file_id == file_id))
        .is_some_and(|v| {
            let st = lock(&v.state);
            st.waiting
                .as_ref()
                .is_some_and(|(off, _)| run_holding(&st.cached, *off).is_some())
        })
}

/// Whether a live extraction waits for any article not written yet (see [`wanted`]).
#[allow(dead_code)]
pub fn any_wanted() -> bool {
    let map = lock(&VOLUMES);
    map.values()
        .flatten()
        .any(|v| lock(&v.state).waiting.is_some())
}

/// Whether a live extraction waits for an offset that is currently present in `ArticleCache`
/// RAM (see [`wanted_in_cache`]).
pub fn any_wanted_in_cache() -> bool {
    let map = lock(&VOLUMES);
    map.values().flatten().any(|v| {
        let st = lock(&v.state);
        st.waiting
            .as_ref()
            .is_some_and(|(off, _)| run_holding(&st.cached, *off).is_some())
    })
}

/// Whether a non-forgotten live volume at or behind the unpack frontier holds at least
/// [`FRONT_PREFLUSH_MIN_BYTES`] in `ArticleCache` RAM ready to pre-flush.
pub fn any_front_batch_in_cache() -> bool {
    let candidates: Vec<(i32, Vec<u8>)> = {
        let map = lock(&VOLUMES);
        map.values()
            .flatten()
            .filter_map(|v| {
                let st = lock(&v.state);
                (!st.forgotten
                    && st.cached.iter().map(|r| r.end - r.start).sum::<u64>()
                        >= FRONT_PREFLUSH_MIN_BYTES)
                    .then(|| (v.nzb_id, st.final_path.clone()))
            })
            .collect()
    };
    candidates
        .iter()
        .any(|(id, p)| crate::liveorder::is_unpack_front_volume(*id, p))
}

/// The current write count, for [`wait_any`].
pub fn write_count() -> u64 {
    *lock(&WRITES.0)
}

/// Waits at most `timeout` for a write reported after `seen` (a [`write_count`]).
pub fn wait_any(seen: u64, timeout: Duration) {
    let (m, cv) = &WRITES;
    let guard = lock(m);
    if *guard != seen {
        return;
    }
    let _ = cv.wait_timeout(guard, timeout);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A weak fleet primary that fails over stops its direct unpack and forgets its live
    /// volumes (queuecoord's weak-primary switch): a volume its reader wanted no longer keeps
    /// the article cache writing early, and nothing of that download stays registered.
    #[test]
    fn forgetting_a_download_drops_its_wanted_volumes() {
        let nzb_id = 0x7fff_0724;
        register(nzb_id, 1, b"/x/fwp.part01.rar", b"/x/fwp.part01.rar.tmp", 1000, true);
        let v = lookup(nzb_id, b"/x/fwp.part01.rar").expect("registered");
        v.want(0);
        assert!(wanted(nzb_id, 1), "the reader waits for its first article");
        forget(nzb_id);
        assert!(!wanted(nzb_id, 1), "forgotten: the cache holds articles again");
        assert!(lookup(nzb_id, b"/x/fwp.part01.rar").is_none());
        v.want(0);
        assert!(!wanted(nzb_id, 1), "a stale handle cannot ask again");
    }

    #[test]
    fn written_ranges_merge() {
        let mut r = Vec::new();
        insert(&mut r, 10..20);
        insert(&mut r, 30..40);
        insert(&mut r, 0..5);
        assert_eq!(r, vec![0..5, 10..20, 30..40]);
        insert(&mut r, 20..30);
        assert_eq!(r, vec![0..5, 10..40]);
        insert(&mut r, 3..12);
        assert_eq!(r, vec![0..40]);
        insert(&mut r, 50..50);
        assert_eq!(r, vec![0..40]);
        assert_eq!(run_holding(&r, 39), Some(&(0..40)));
        assert_eq!(run_holding(&r, 40), None);
    }

    #[test]
    fn a_parked_reader_wakes_only_for_its_offset() {
        use std::sync::atomic::AtomicUsize;
        struct Count(AtomicUsize);
        impl std::task::Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let id = -7_310_001;
        register(id, 1, b"/d/a.part01.rar", b"/d/1.out.tmp", 1000, true);
        let v = lookup(id, b"/d/a.part01.rar").unwrap();
        assert_eq!(v.size(), 1000);
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        assert!(v.wait_for(100, &waker));
        written(id, 1, 200, 100);
        assert_eq!(count.0.load(Ordering::SeqCst), 0);
        written(id, 1, 0, 150);
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        assert_eq!(v.written_end(120), Some(150));
        assert!(!v.wait_for(120, &waker));
        // Past the volume's length is cut off.
        written(id, 1, 900, 500);
        assert_eq!(v.written_end(950), Some(1000));
        let mut files = zipfast::map::VolumeFiles::new();
        let mut synced = 0;
        v.sync(&mut files, 0, &mut synced);
        assert_eq!(files.written(0), vec![0..150, 200..300, 900..1000]);
        written(id, 1, 150, 50);
        v.sync(&mut files, 0, &mut synced);
        assert_eq!(files.written(0), vec![0..300, 900..1000]);
        // A rename moves the lookup to the new name.
        register(id, 1, b"/d/b.part01.rar", b"/d/1.out.tmp", 1000, false);
        assert!(lookup(id, b"/d/a.part01.rar").is_none());
        assert!(lookup(id, b"/d/b.part01.rar").is_some());
        assert!(v.wait_for(500, &waker));
        forget(id);
        assert_eq!(count.0.load(Ordering::SeqCst), 2);
        assert!(lookup(id, b"/d/b.part01.rar").is_none());
        assert!(!v.wait_for(500, &waker));
    }

    #[test]
    fn a_recreated_output_forgets_what_was_written_into_the_old_one() {
        let id = -7_310_002;
        register(id, 1, b"/d/c.rar", b"/d/1.out.tmp", 1000, true);
        written(id, 1, 0, 500);
        let old = lookup(id, b"/d/c.rar").unwrap();
        assert_eq!(old.written_end(0), Some(500));
        // The same output opened again keeps its writes; created again, it does not.
        register(id, 1, b"/d/c.rar", b"/d/1.out.tmp", 1000, false);
        assert_eq!(lookup(id, b"/d/c.rar").unwrap().written_end(0), Some(500));
        register(id, 1, b"/d/c.rar", b"/d/1.out.tmp", 1000, true);
        let new = lookup(id, b"/d/c.rar").unwrap();
        assert_eq!(new.written_end(0), None);
        assert!(!old.wait_for(600, &Waker::noop().clone()), "the old one is dropped");
        forget(id);
    }

    #[test]
    fn a_reader_that_stops_waiting_releases_the_cache() {
        let id = -7_310_003;
        register(id, 4, b"/d/d.r00", b"/d/4.out.tmp", 1000, true);
        let v = lookup(id, b"/d/d.r00").unwrap();
        assert!(!wanted(id, 4));
        v.want(100);
        assert!(wanted(id, 4) && v.is_waited());
        v.stop_waiting();
        assert!(!wanted(id, 4));
        assert!(v.wait_for(100, &Waker::noop().clone()));
        assert!(wanted(id, 4));
        written(id, 4, 0, 200);
        assert!(!wanted(id, 4), "the write it waited for releases it");
        forget(id);
    }

    #[test]
    fn a_first_volume_whose_headers_are_written_starts_direct_unpack() {
        let id = -7_310_004;
        // A first volume is wanted from the start: the cache writes its first article out.
        register(id, 1, b"/d/Rel.part01.rar", b"/d/1.out.tmp", 1000, true);
        register(id, 2, b"/d/Rel.part02.rar", b"/d/2.out.tmp", 1000, true);
        assert!(wanted(id, 1) && !wanted(id, 2));
        assert!(heads(id).is_empty());
        assert!(head_path(Path::new("/d/Rel.part01.rar")).is_none());
        written(id, 2, 0, 100);
        written(id, 1, 100, 100);
        assert!(!take_new_heads().contains(&id), "not the first volume's offset 0");
        written(id, 1, 0, 100);
        assert!(!wanted(id, 1));
        assert!(take_new_heads().contains(&id));
        assert!(!take_new_heads().contains(&id), "once");
        written(id, 1, 0, 300);
        assert!(!take_new_heads().contains(&id));
        assert_eq!(heads(id), vec![b"/d/Rel.part01.rar".to_vec()]);
        assert_eq!(head_path(Path::new("/d/Rel.part01.rar")), Some(PathBuf::from("/d/1.out.tmp")));
        // Named a first volume only by a later rename: noted then.
        register(id, 3, b"/d/abc123", b"/d/3.out.tmp", 1000, true);
        written(id, 3, 0, 100);
        assert!(!take_new_heads().contains(&id));
        register(id, 3, b"/d/Other.7z.001", b"/d/3.out.tmp", 1000, false);
        assert!(take_new_heads().contains(&id));
        assert_eq!(heads(id).len(), 2);
        forget(id);
        assert!(heads(id).is_empty());
        assert!(head_path(Path::new("/d/Rel.part01.rar")).is_none());
    }

    #[test]
    fn wanted_in_cache_is_offset_aware_and_absorbs_pending_probes() {
        let id = -7_310_005;
        register(id, 1, b"/d/Show.part01.rar", b"/d/1.out.tmp", 1000, true);
        assert!(wanted(id, 1));
        assert_eq!(wanted_offset(id, 1), Some(0));
        assert!(!wanted_in_cache(id, 1));
        // Unrelated offsets arriving in cache must not trigger an urgency flush.
        assert!(!cached(id, 1, 500, 200));
        assert!(!wanted_in_cache(id, 1));
        // Once offset 0 lands in cache, wanted_in_cache flips true.
        assert!(cached(id, 1, 0, 100));
        assert!(wanted_in_cache(id, 1));
        assert!(any_wanted_in_cache());
        // Flushing offset 0 clears waiting and removes 0..100 from cached.
        written(id, 1, 0, 100);
        assert_eq!(wanted_offset(id, 1), None);
        assert!(!wanted_in_cache(id, 1));

        // Reader waits on offset 250: caching 400..500 stays false, caching 200..300 wakes it.
        let v = lookup(id, b"/d/Show.part01.rar").unwrap();
        v.want(250);
        assert_eq!(wanted_offset(id, 1), Some(250));
        assert!(!cached(id, 1, 400, 100));
        assert!(!wanted_in_cache(id, 1));
        assert!(cached(id, 1, 200, 100));
        assert!(wanted_in_cache(id, 1));
        clear_cached(id, 1);
        assert!(!wanted_in_cache(id, 1));

        // Deferred probe cached BEFORE register is absorbed once the file registers as part01.
        assert!(!cached(id, 2, 0, 100));
        assert!(register(
            id,
            2,
            b"/d/Other.part01.rar",
            b"/d/2.out.tmp",
            1000,
            true
        ));
        assert_eq!(wanted_offset(id, 2), Some(0));
        assert!(wanted_in_cache(id, 2));
        forget(id);
        assert!(!wanted_in_cache(id, 2));
    }

    #[test]
    fn uncached_removes_only_flushed_ranges_preserving_concurrently_cached_articles() {
        let id = -7_310_006;
        register(id, 1, b"/d/Race.part01.rar", b"/d/1.out.tmp", 1000, true);
        let v = lookup(id, b"/d/Race.part01.rar").unwrap();
        // Flush header so volume starts, then park unpack waiting on offset 250.
        written(id, 1, 0, 100);
        v.want(250);
        // Batch 1 is collected for flush: [100..200] (flushed) and [300..400] (dropped/skipped).
        assert!(!cached(id, 1, 100, 100));
        assert!(!cached(id, 1, 300, 100));
        // Concurrently while batch 1 flushes to disk, another download thread caches [200..300].
        assert!(cached(id, 1, 200, 100));
        assert!(wanted_in_cache(id, 1));
        // Batch 1 finishes: [100..200] written, and `uncached` runs ONLY for batch 1's ranges.
        written(id, 1, 100, 100);
        uncached(id, 1, 100, 100);
        uncached(id, 1, 300, 100);
        // Concurrently-arrived [200..300] MUST remain tracked so unpack is not stalled!
        assert!(wanted_in_cache(id, 1));
        assert!(any_wanted_in_cache());
        // Removing [200..300] clears it cleanly.
        uncached(id, 1, 200, 100);
        assert!(!wanted_in_cache(id, 1));
        forget(id);
    }

    #[test]
    fn register_returns_wakeup_when_absorbing_pending_head_or_renaming_cached_head() {
        let id = -7_310_007;
        // Case A: obfuscated file registered first, offset 0 cached, then DirectRename renames
        // it to part01.rar -> register(..., created: false) drops VOLUMES before want(0) and
        // returns true so caller wakes the cache flusher.
        assert!(!register(id, 1, b"/d/a8f7d6e5", b"/d/1.out.tmp", 1000, true));
        assert!(!cached(id, 1, 0, 100));
        assert!(!wanted_in_cache(id, 1));
        assert!(register(
            id,
            1,
            b"/d/Show.part01.rar",
            b"/d/1.out.tmp",
            1000,
            false
        ));
        assert_eq!(wanted_offset(id, 1), Some(0));
        assert!(wanted_in_cache(id, 1));

        // Case B: deferred probe cached into PENDING_CACHED before register -> register as
        // part01.rar absorbs it and returns true (while non-head part02.rar returns false).
        assert!(!cached(id, 2, 0, 100));
        assert!(!register(
            id,
            2,
            b"/d/Show.part02.rar",
            b"/d/2.out.tmp",
            1000,
            true
        ));
        assert!(!cached(id, 3, 0, 100));
        assert!(register(
            id,
            3,
            b"/d/Another.part01.rar",
            b"/d/3.out.tmp",
            1000,
            true
        ));
        assert!(wanted_in_cache(id, 3));
        forget(id);
    }

    #[test]
    fn forget_on_untracked_nzb_does_not_grow_nzb_writes_and_forget_nzb_writes_removes() {
        let untracked = -7_310_901;
        let tracked = -7_310_902;
        forget_nzb_writes(untracked);
        forget_nzb_writes(tracked);

        // Calling forget on a download that never registered any livewrite volumes
        // must NOT insert a new entry into NZB_WRITES.
        forget(untracked);
        assert_eq!(nzb_write_count(untracked), 0);
        assert!(!lock(&NZB_WRITES).contains_key(&untracked));

        // A tracked download bumps NZB_WRITES on write and on its first forget.
        register(tracked, 1, b"/d/Track.part01.rar", b"/d/1.out.tmp", 1000, true);
        written(tracked, 1, 0, 100);
        let after_write = nzb_write_count(tracked);
        assert_eq!(after_write, 1);
        forget(tracked);
        assert_eq!(nzb_write_count(tracked), 2);
        assert!(lock(&NZB_WRITES).contains_key(&tracked));

        // A redundant forget after VOLUMES was already removed must not bump again.
        forget(tracked);
        assert_eq!(nzb_write_count(tracked), 2);

        // forget_nzb_writes removes the tracked entry completely; subsequent forget stays absent.
        forget_nzb_writes(tracked);
        assert_eq!(nzb_write_count(tracked), 0);
        assert!(!lock(&NZB_WRITES).contains_key(&tracked));
        forget(tracked);
        assert!(!lock(&NZB_WRITES).contains_key(&tracked));
    }

    #[test]
    fn wait_offset_wakes_only_for_covering_range() {
        let id = -7_310_950;
        forget_nzb_writes(id);
        register(id, 1, b"/d/Wait.7z.001", b"/d/wait.out.tmp", 4096, true);
        let v = lookup(id, b"/d/Wait.7z.001").expect("registered");
        // Writing an unrelated range [0..512] must not satisfy wait_offset(2048).
        written(id, 1, 0, 512);
        assert!(!v.wait_offset(2048, Duration::from_millis(15)));

        let v2 = v.clone();
        let h = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(15));
            written(id, 1, 2000, 100);
        });
        assert!(v2.wait_offset(2048, Duration::from_secs(2)));
        h.join().unwrap();
        forget(id);
        forget_nzb_writes(id);
    }
}
