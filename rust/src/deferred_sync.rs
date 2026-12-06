//! Makes unpacked output durable off the job's critical path.
//!
//! Direct unpack used to `fsync` each finished output before renaming it into place. With the
//! download writing faster than the disk drains, that one call waited for the whole dirty
//! backlog: 24 s on a 2.1 GB file over bcache, after extraction had kept pace with the download
//! and finished 2 s after the last article. unrar never syncs its output. Now the output is
//! published as soon as it is extracted and verified, and this module syncs it on its own
//! thread. The job carries on with post-processing meanwhile.
//!
//! What still has to wait for the data to be on disk waits here instead:
//!
//! * **Source volumes.** `unpack_controller_cleanup` passes the archive files it would delete
//!   to [`defer_deletes`]. They are deleted only after the outputs of the same unpack folder
//!   were synced. The move stage leaves them where they are ([`delete_pending`]) and hands an
//!   intermediate folder holding them over ([`defer_remove_dir`]), so the volumes are never
//!   carried into the final folder and the job does not wait for the sync.
//! * **A restart.** Each batch has a small record in `<QueueDir>/unsynced/`, written durably
//!   before the batch is queued and removed once it is synced and its deletions are done.
//!   [`recover_on_start`] reads what the last process left:
//!   - Same boot (a crash or kill of the process): the page cache still held the bytes. The
//!     files are synced (on Linux the whole filesystem when one was moved since; elsewhere a
//!     moved file keeps the volumes) and the deletions done.
//!   - Another boot (power loss, kernel crash) or a boot id that cannot be read: the outputs
//!     may have lost data. Nothing is deleted: the record becomes a hold, as does a failed
//!     sync. A hold keeps its folder's archive files (those a cleanup handed over already
//!     stay out of the move stage and ExtCleanupDisk) until a new unpack of the same outputs
//!     replaces it, a later cleanup hands the same files over again ("post-process again"),
//!     or [`HELD_MAX_AGE`] passes. Post-processing the job again extracts it once more.
//! * **Handles.** A batch keeps an open handle on its largest files (it follows the move out
//!   of a temporary unpack folder), at most [`HANDLES_PER_BATCH`] per batch and
//!   [`HANDLES_TOTAL`] in all. A file without one is reopened by its path; when that fails,
//!   Linux syncs the whole filesystem and other systems keep the archive files.
//! * **Persistent partial state.** zipfast runs with `defer_output_sync` (see
//!   `progressive_unpack::persistent`): its anchored state may claim bytes still in the page
//!   cache. A marker file in the set's metadata root covers that until the outputs are
//!   published (see [`write_marker`] and [`marker_state`]).
//!
//! `RUSTYGET_DEFER_UNPACK_SYNC=0` restores the old order: sync, then rename.

use std::collections::VecDeque;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Folder under `QueueDir` holding one record per batch not yet synced.
pub const JOURNAL_DIR: &str = "unsynced";
/// File in a persistent set's metadata root while its outputs may not be on disk.
pub const MARKER: &str = "unsynced";
const RECORD_MAGIC: &str = "rustyget-unsynced 1";
/// Open handles one batch keeps (its largest files).
pub const HANDLES_PER_BATCH: usize = 64;
/// Open handles all pending batches keep together.
pub const HANDLES_TOTAL: usize = 256;
/// How long a record from another boot is held for its cleanup.
pub const HELD_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);

/// Whether outputs are synced in the background (the default) or before they are renamed into
/// place. `RUSTYGET_DEFER_UNPACK_SYNC`: 0/false/off/no for the old order.
pub fn enabled() -> bool {
    #[cfg(test)]
    if let Some(v) = TEST_ENABLED.with(std::cell::Cell::get) {
        return v;
    }
    let value = std::env::var("RUSTYGET_DEFER_UNPACK_SYNC").unwrap_or_default();
    !matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "off" | "no"
    )
}

#[cfg(test)]
thread_local! {
    /// Tests: overrides [`enabled`] on this thread.
    pub(crate) static TEST_ENABLED: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    /// Tests: overrides [`boot_id`] on this thread.
    pub(crate) static TEST_BOOT_ID: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Called with each file before the worker syncs it: tests block or slow the worker with it.
type SyncHook = Arc<dyn Fn(&Path) + Send + Sync>;
static SYNC_HOOK: Mutex<Option<SyncHook>> = Mutex::new(None);

/// Tests and benchmarks: runs `hook` before each background sync (process-wide).
#[doc(hidden)]
pub fn set_sync_hook(hook: Option<SyncHook>) {
    *SYNC_HOOK.lock().unwrap_or_else(|e| e.into_inner()) = hook;
}

/// Functional tests: `RUSTYGET_TEST_UNPACK_SYNC_DELAY_MS` holds each background sync that
/// long, standing in for a disk that drains slowly.
fn test_delay() -> Option<Duration> {
    static DELAY: std::sync::OnceLock<Option<Duration>> = std::sync::OnceLock::new();
    *DELAY.get_or_init(|| {
        std::env::var("RUSTYGET_TEST_UNPACK_SYNC_DELAY_MS")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .filter(|&ms: &u64| ms > 0)
            .map(Duration::from_millis)
    })
}

/// One unpack's outputs waiting for their sync.
struct Batch {
    id: u64,
    /// The unpack folder the outputs were published into.
    key: PathBuf,
    /// Paths as published, with a handle opened then (it follows a later rename).
    files: Vec<(PathBuf, Option<File>)>,
    /// Archive files to delete once the outputs are synced.
    deletes: Vec<PathBuf>,
    /// Folders to remove (with what is left in them) after those deletions: an intermediate
    /// folder the move stage left because these archive files were still in it.
    remove_dirs: Vec<PathBuf>,
    record: Option<PathBuf>,
}

/// Outputs that may not be on disk (a record from another boot, or a failed sync): the
/// archive files of their folder are kept.
struct Held {
    key: PathBuf,
    /// Its record (empty: none), kept on disk while the hold lasts.
    record: PathBuf,
    /// Boot id the record carries ([`FAILED_BOOT`] for a failed sync).
    boot: String,
    files: Vec<PathBuf>,
    /// The sync itself failed (not a machine restart): another unpack into the folder does
    /// not replace it, and the folder's other batches keep their archive files too.
    failed: bool,
    /// Archive files kept for it: the move stage, ExtCleanupDisk and the intermediate
    /// folder's removal leave them alone, until a later cleanup hands them over again.
    kept: Vec<PathBuf>,
    /// When it was created or last took archive files: a cleanup handing the same files over
    /// again releases it only when every output was written after this (extracted again).
    since: std::time::SystemTime,
}

impl Held {
    /// Whether its outputs were all written again since it took its archive files.
    fn extracted_again(&self) -> bool {
        !self.files.is_empty()
            && self.files.iter().all(|f| {
                std::fs::metadata(f)
                    .and_then(|m| m.modified())
                    .is_ok_and(|t| t > self.since)
            })
    }
}

impl Held {
    /// Rewrites its record (with what it keeps now).
    fn save(&self) {
        if self.record.as_os_str().is_empty() {
            return;
        }
        let r = Record {
            boot: self.boot.clone(),
            key: self.key.clone(),
            files: self.files.clone(),
            deletes: self.kept.clone(),
            remove_dirs: Vec::new(),
        };
        if let Err(e) = write_record_parts(&self.record, &r) {
            log(
                crate::log::MK_WARNING,
                &format!("Could not update {}: {e}", self.record.display()),
            );
        }
    }
}

/// Whether a failed sync holds the folder `key` (or one inside or around it).
fn failed_in(held: &[Held], key: &Path) -> bool {
    held.iter()
        .any(|h| h.failed && (h.key.starts_with(key) || key.starts_with(&h.key)))
}

#[derive(Default)]
struct State {
    queue: VecDeque<Batch>,
    /// The batch being synced (its handles are with the worker).
    running: Option<Batch>,
    held: Vec<Held>,
    worker: bool,
    next_id: u64,
    /// Handles kept by queued and running batches.
    handles: usize,
}

static STATE: Mutex<State> = Mutex::new(State {
    queue: VecDeque::new(),
    running: None,
    held: Vec::new(),
    worker: false,
    next_id: 0,
    handles: 0,
});
static CHANGED: Condvar = Condvar::new();

fn state() -> MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

fn log(kind: i32, msg: &str) {
    crate::log::log_active_bytes(kind, msg.as_bytes());
}

/// `<QueueDir>/unsynced`, when a queue folder is configured.
fn journal_dir() -> Option<PathBuf> {
    let opts = crate::options::active_options()?;
    let q = crate::cstr::until_nul(opts.str_bytes(crate::options::OptStr::QueueDir));
    (!q.is_empty()).then(|| crate::fsops::path(q).join(JOURNAL_DIR))
}

/// Queues `files`, just published into `key`, for a background sync. Without the deferral
/// ([`enabled`] false) they are synced here before it returns.
pub fn submit(key: &Path, files: Vec<PathBuf>) {
    submit_with_journal(key, files, journal_dir().as_deref());
}

/// [`submit`] with the record written into `journal` (none: in memory only).
pub(crate) fn submit_with_journal(key: &Path, files: Vec<PathBuf>, journal: Option<&Path>) {
    if files.is_empty() {
        return;
    }
    if !enabled() {
        for path in &files {
            if let Ok(f) = File::open(path) {
                sync_file(path, &f);
            }
        }
        sync_parents(files.iter().map(PathBuf::as_path));
        return;
    }
    let budget = {
        let mut st = state();
        let n = HANDLES_PER_BATCH.min(HANDLES_TOTAL.saturating_sub(st.handles));
        st.handles += n;
        n
    };
    // The largest files get the handles: a reopen by path is what may fail later.
    let mut by_size: Vec<(usize, u64)> = files
        .iter()
        .enumerate()
        .map(|(i, p)| (i, std::fs::metadata(p).map_or(0, |m| m.len())))
        .collect();
    by_size.sort_by(|a, b| b.1.cmp(&a.1));
    let mut gets_handle = vec![false; files.len()];
    for &(i, _) in by_size.iter().take(budget) {
        gets_handle[i] = true;
    }
    let files: Vec<(PathBuf, Option<File>)> = files
        .into_iter()
        .zip(gets_handle)
        .map(|(p, h)| {
            let f = h.then(|| File::open(&p).ok()).flatten();
            (p, f)
        })
        .collect();
    let mut st = state();
    // Give back what was reserved and not opened.
    let opened = files.iter().filter(|(_, f)| f.is_some()).count();
    st.handles -= budget - opened;
    st.next_id += 1;
    let mut batch = Batch {
        id: st.next_id,
        key: key.to_path_buf(),
        files,
        deletes: Vec::new(),
        remove_dirs: Vec::new(),
        record: None,
    };
    if let Some(dir) = journal {
        let name = format!(
            "{}-{}-{}.rec",
            std::process::id(),
            batch.id,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let record = dir.join(name);
        match write_record(&record, &batch) {
            Ok(()) => batch.record = Some(record),
            // Without its record a restart cannot see the batch: sync now, as before.
            Err(e) => {
                st.handles -= opened;
                drop(st);
                log(
                    crate::log::MK_WARNING,
                    &format!(
                        "Could not record unsynced unpack output in {}: {e}; syncing it now",
                        dir.display()
                    ),
                );
                sync_now(&batch.key, batch.files, None);
                return;
            }
        }
    }
    // A new unpack of the same outputs replaces what a record from another boot held for
    // them (another set unpacked into the folder does not). Only once the new record is down:
    // a crash in between leaves one of the two.
    st.held.retain(|h| {
        let stale = !h.failed
            && h.key == batch.key
            && h.files
                .iter()
                .all(|f| batch.files.iter().any(|(p, _)| p == f));
        if stale {
            let _ = std::fs::remove_file(&h.record);
        }
        !stale
    });
    st.queue.push_back(batch);
    if !start_worker(&mut st) {
        // No worker to sync it later: sync it now, as before.
        let batch = st.queue.pop_back().expect("just queued");
        st.handles -= batch.files.iter().filter(|(_, f)| f.is_some()).count();
        drop(st);
        sync_now(&batch.key, batch.files, batch.record);
        return;
    }
    CHANGED.notify_all();
}

/// Syncs `files` on this thread (the background sync is not available). A failure holds `key`
/// like a failed background sync: its archive files are kept.
fn sync_now(key: &Path, files: Vec<(PathBuf, Option<File>)>, record: Option<PathBuf>) {
    let mut ok = true;
    for (p, f) in &files {
        ok &= match f {
            Some(f) => sync_file(p, f),
            None => File::open(p).is_ok_and(|f| sync_file(p, &f)),
        };
    }
    sync_parents(files.iter().map(|(p, _)| p.as_path()));
    if ok {
        if let Some(record) = &record {
            let _ = std::fs::remove_file(record);
        }
        return;
    }
    // Its record (if any) is rewritten as failed, so a restart holds it as well.
    let hold = Held {
        key: key.to_path_buf(),
        record: record.unwrap_or_default(),
        boot: FAILED_BOOT.to_string(),
        files: files.into_iter().map(|(p, _)| p).collect(),
        failed: true,
        kept: Vec::new(),
        since: std::time::SystemTime::now(),
    };
    hold.save();
    state().held.push(hold);
}

/// What became of archive files handed to [`defer_deletes`].
#[derive(Debug, PartialEq, Eq)]
pub enum Deferral {
    /// No sync pending for that folder: delete them now.
    NotPending,
    /// Deleted once the folder's outputs are synced.
    Deferred,
    /// The outputs may have lost data in a restart: keep them.
    Kept,
}

fn matches(key: &Path, dirs: &[&Path]) -> bool {
    dirs.iter()
        .any(|d| !d.as_os_str().is_empty() && (key == *d || key.starts_with(d)))
}

/// Hands `paths` (archive files of an unpack whose outputs went into one of `dirs` or a folder
/// under them) over to be deleted once those outputs are synced.
pub fn defer_deletes(dirs: &[&Path], paths: Vec<PathBuf>) -> Deferral {
    let mut st = state();
    // A hold whose archive files are handed over again by the cleanup of a new unpack ("post-
    // process again": its outputs were written again since): that cleanup decides now. A
    // cleanup resumed without extracting again (after a restart) gets Kept once more.
    st.held.retain(|h| {
        let again = h.kept.iter().any(|k| paths.contains(k)) && h.extracted_again();
        if again && !h.record.as_os_str().is_empty() {
            let _ = std::fs::remove_file(&h.record);
        }
        !again
    });
    let State {
        queue,
        running,
        held,
        ..
    } = &mut *st;
    // A hold (failed sync, or outputs a machine restart may have lost) wins over a pending
    // batch of the folder, whatever the timing.
    let failed = held.iter().any(|h| matches(&h.key, dirs));
    let pending = queue
        .iter_mut()
        .rev()
        .find(|b| matches(&b.key, dirs))
        .or_else(|| running.as_mut().filter(|b| matches(&b.key, dirs)))
        .filter(|_| !failed);
    if let Some(batch) = pending {
        batch.deletes.extend(paths);
        if let Some(record) = &batch.record {
            if let Err(e) = write_record(record, batch) {
                // The deletions are lost if the process stops before the sync: the volumes
                // stay behind, never the reverse.
                log(
                    crate::log::MK_WARNING,
                    &format!("Could not update {}: {e}", record.display()),
                );
            }
        }
        return Deferral::Deferred;
    }
    if let Some(h) = held.iter_mut().find(|h| matches(&h.key, dirs)) {
        // Kept, and protected from the later stages, across a restart too.
        for p in paths {
            if !h.kept.contains(&p) {
                h.kept.push(p);
            }
        }
        h.since = std::time::SystemTime::now();
        h.save();
        let names: Vec<String> = held
            .iter()
            .filter(|h| matches(&h.key, dirs))
            .flat_map(|h| &h.files)
            .map(|p| p.display().to_string())
            .collect();
        log(
            crate::log::MK_WARNING,
            &format!(
                "Keeping the archive files: {} may not be on disk (the machine restarted before its sync, or the sync failed); post-process again to unpack it once more",
                names.join(", ")
            ),
        );
        return Deferral::Kept;
    }
    Deferral::NotPending
}

/// Whether outputs published into `dir` (or a folder under it) still wait for their sync.
pub fn pending(dir: &Path) -> bool {
    let st = state();
    st.queue
        .iter()
        .chain(st.running.iter())
        .any(|b| matches(&b.key, &[dir]))
}

/// Waits until outputs published into `dir` (or under it) are synced and their deletions done.
#[cfg(test)]
pub(crate) fn wait_synced(dir: &Path) {
    let mut st = state();
    let busy = |st: &State| {
        st.queue
            .iter()
            .chain(st.running.iter())
            .any(|b| matches(&b.key, &[dir]))
    };
    while busy(&st) {
        st = CHANGED
            .wait_timeout(st, Duration::from_millis(500))
            .unwrap_or_else(|e| e.into_inner())
            .0;
    }
}

/// Whether `path` is an archive file waiting for its deletion (the move stage leaves it where
/// it is: it is deleted there once the outputs are synced).
pub fn delete_pending(path: &Path) -> bool {
    let st = state();
    st.held.iter().flat_map(|h| &h.kept).any(|d| d == path)
        || st
            .queue
            .iter()
            .chain(st.running.iter())
            .any(|b| b.deletes.iter().any(|d| d == path))
}

/// Hands `dir` (an intermediate folder the move stage would remove now) over to be removed
/// after the deletions queued in it, when there are any. False: remove it now.
pub fn defer_remove_dir(dir: &Path) -> bool {
    let mut st = state();
    if st
        .held
        .iter()
        .flat_map(|h| &h.kept)
        .any(|d| d.starts_with(dir))
    {
        // Archive files are kept in it: the folder stays.
        return true;
    }
    let State { queue, running, .. } = &mut *st;
    let pending = queue
        .iter_mut()
        .rev()
        .chain(running.iter_mut())
        .find(|b| b.deletes.iter().any(|d| d.starts_with(dir)));
    let Some(batch) = pending else {
        return false;
    };
    batch.remove_dirs.push(dir.to_path_buf());
    if let Some(record) = &batch.record {
        if let Err(e) = write_record(record, batch) {
            log(
                crate::log::MK_WARNING,
                &format!("Could not update {}: {e}", record.display()),
            );
        }
    }
    true
}

/// Waits up to `limit` for every queued batch (daemon shutdown). Returns whether all finished;
/// what is left is finished from its record on the next start.
pub fn drain(limit: Duration) -> bool {
    let until = Instant::now() + limit;
    let mut st = state();
    while !st.queue.is_empty() || st.running.is_some() {
        let now = Instant::now();
        if now >= until {
            return false;
        }
        st = CHANGED
            .wait_timeout(st, until - now)
            .unwrap_or_else(|e| e.into_inner())
            .0;
    }
    true
}

/// Starts the worker unless it runs; false when it could not be started.
fn start_worker(st: &mut State) -> bool {
    if st.worker {
        return true;
    }
    let spawned = std::thread::Builder::new()
        .name("unpack-sync".into())
        .spawn(worker);
    match spawned {
        Ok(_) => st.worker = true,
        Err(e) => log(
            crate::log::MK_ERROR,
            &format!("Could not start the unpack sync thread: {e}"),
        ),
    }
    st.worker
}

fn worker() {
    loop {
        let mut st = state();
        let mut batch = loop {
            if let Some(b) = st.queue.pop_front() {
                break b;
            }
            st = CHANGED
                .wait_timeout(st, Duration::from_secs(60))
                .unwrap_or_else(|e| e.into_inner())
                .0;
            if st.queue.is_empty() {
                // Idle: let the thread go; the next submit starts another.
                st.worker = false;
                return;
            }
        };
        // The handles go to the worker; the paths stay, so a record rewritten meanwhile
        // (`defer_deletes`) still names every output.
        let files: Vec<(PathBuf, Option<File>)> = batch
            .files
            .iter_mut()
            .map(|(p, f)| (p.clone(), f.take()))
            .collect();
        let key = batch.key.clone();
        st.running = Some(batch);
        drop(st);

        let ok = sync_batch(&key, &files);
        let handles = files.iter().filter(|(_, f)| f.is_some()).count();
        drop(files);
        state().handles -= handles;
        finish_running(ok);
        CHANGED.notify_all();
    }
}

/// Does the running batch's deletions, leaving it `running` meanwhile so the move stage keeps
/// seeing them as pending; deletions handed over while it runs are done too.
fn finish_running(synced: bool) {
    // Batches of one folder run in order: a failure of an earlier one is known here, and it
    // keeps the archive files of the whole folder.
    let synced = synced && {
        let st = state();
        let key = &st.running.as_ref().expect("running batch").key;
        !failed_in(&st.held, key)
    };
    let (mut done_deletes, mut done_dirs) = (0, 0);
    loop {
        let mut st = state();
        let batch = st.running.as_ref().expect("running batch");
        let deletes = batch.deletes[done_deletes..].to_vec();
        let dirs = batch.remove_dirs[done_dirs..].to_vec();
        if deletes.is_empty() && dirs.is_empty() {
            let batch = st.running.take().expect("running batch");
            if synced {
                // Under the lock: a reload's `recover_from` must not see the record unowned.
                if let Some(record) = &batch.record {
                    let _ = std::fs::remove_file(record);
                }
                return;
            }
            log(
                crate::log::MK_ERROR,
                &format!(
                    "Keeping the archive files of {}: its unpacked output could not be synced",
                    batch.key.display()
                ),
            );
            if !batch.deletes.is_empty() {
                // The cleanup handed its deletions over: what an earlier batch's failure held
                // for that cleanup is covered by this hold.
                let key = batch.key.clone();
                st.held.retain(|h| {
                    let done = h.failed
                        && h.kept.is_empty()
                        && (h.key.starts_with(&key) || key.starts_with(&h.key));
                    if done && !h.record.as_os_str().is_empty() {
                        let _ = std::fs::remove_file(&h.record);
                    }
                    !done
                });
            }
            // Hold the folder: its archive files are kept (the ones handed over already, and
            // the cleanup's if it is still to come). A retried sync can report success after
            // a write error, so the record is marked failed and a restart holds it as well
            // instead of syncing again.
            let hold = Held {
                key: batch.key,
                record: batch.record.unwrap_or_default(),
                boot: FAILED_BOOT.to_string(),
                files: batch.files.into_iter().map(|(p, _)| p).collect(),
                failed: true,
                kept: batch.deletes,
                since: std::time::SystemTime::now(),
            };
            hold.save();
            st.held.push(hold);
            return;
        }
        drop(st);
        done_deletes += deletes.len();
        done_dirs += dirs.len();
        if synced {
            delete_now(&deletes, &dirs);
        }
    }
}

/// Syncs a batch's files; false when one could not be synced.
fn sync_batch(key: &Path, files: &[(PathBuf, Option<File>)]) -> bool {
    let started = Instant::now();
    let hook = SYNC_HOOK.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let mut ok = true;
    let mut moved = false;
    for (path, handle) in files {
        if let Some(hook) = &hook {
            hook(path);
        }
        #[cfg(test)]
        test_gate::wait(path);
        if let Some(delay) = test_delay() {
            std::thread::sleep(delay);
        }
        let reopened;
        let file = match handle {
            Some(f) => f,
            None => match File::open(path) {
                Ok(f) => {
                    reopened = f;
                    &reopened
                }
                Err(_) => {
                    // Moved or deleted since: synced with the whole filesystem below.
                    moved = true;
                    continue;
                }
            },
        };
        ok &= sync_file(path, file);
        #[cfg(test)]
        if test_gate::failing(path) {
            ok = false;
        }
    }
    if moved {
        ok &= sync_filesystem(key);
    }
    sync_parents(files.iter().map(|(p, _)| p.as_path()));
    let bytes: u64 = files
        .iter()
        .filter_map(|(p, f)| {
            f.as_ref()
                .and_then(|f| f.metadata().ok())
                .or_else(|| std::fs::metadata(p).ok())
        })
        .map(|m| m.len())
        .sum();
    log(
        crate::log::MK_DETAIL,
        &format!(
            "Unpacked output of {} on disk: {} file(s), {bytes} bytes synced in {:.1} s off the job",
            key.display(),
            files.len(),
            started.elapsed().as_secs_f64()
        ),
    );
    ok
}

/// Deletes a synced batch's archive files and the folders handed over with them.
fn delete_now(deletes: &[PathBuf], remove_dirs: &[PathBuf]) {
    {
        for path in deletes {
            match std::fs::remove_file(path) {
                Ok(()) => log(
                    crate::log::MK_DETAIL,
                    &format!("Deleted archive file {} (output on disk)", path.display()),
                ),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => log(
                    crate::log::MK_ERROR,
                    &format!("Could not delete file {}: {e}", path.display()),
                ),
            }
        }
        for dir in remove_dirs {
            // Only what is empty now: a new job may have reused the folder's name meanwhile.
            remove_empty_tree(dir);
            if dir.exists() {
                log(
                    crate::log::MK_WARNING,
                    &format!(
                        "Could not delete intermediate directory {}: not empty",
                        dir.display()
                    ),
                );
            }
        }
    }
}

/// Removes `dir` and the folders under it that hold no files.
fn remove_empty_tree(dir: &Path) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                remove_empty_tree(&entry.path());
            }
        }
    }
    let _ = std::fs::remove_dir(dir);
}

fn sync_file(path: &Path, file: &File) -> bool {
    use std::os::fd::AsRawFd;
    let mut errmsg = Vec::new();
    if crate::fsops::flush_file_buffers(file.as_raw_fd(), &mut errmsg) {
        return true;
    }
    log(
        crate::log::MK_ERROR,
        &format!(
            "Could not sync {}: {}",
            path.display(),
            String::from_utf8_lossy(&errmsg)
        ),
    );
    false
}

/// Syncs the folders holding `paths` (their renames), once each.
fn sync_parents<'a>(paths: impl Iterator<Item = &'a Path>) {
    let mut done: Vec<&Path> = Vec::new();
    for p in paths {
        let Some(parent) = p.parent() else { continue };
        if done.contains(&parent) {
            continue;
        }
        done.push(parent);
        if let Ok(d) = File::open(parent) {
            let _ = d.sync_all();
        }
    }
}

/// Syncs the filesystem holding `dir` (or its nearest existing ancestor).
fn sync_filesystem(dir: &Path) -> bool {
    let mut at = Some(dir);
    while let Some(d) = at {
        if let Ok(f) = File::open(d) {
            #[cfg(target_os = "linux")]
            {
                use std::os::fd::AsRawFd;
                // SAFETY: `f` is an open descriptor for the duration of the call.
                return unsafe { libc::syncfs(f.as_raw_fd()) } == 0;
            }
            #[cfg(not(target_os = "linux"))]
            {
                // `sync` only schedules the writes here and does not flush the drive's cache:
                // it cannot vouch for the data, so the archive files stay.
                drop(f);
                log(
                    crate::log::MK_WARNING,
                    &format!(
                        "An unpacked file of {} was moved before its sync; keeping its archive files",
                        dir.display()
                    ),
                );
                return false;
            }
        }
        at = d.parent();
    }
    false
}

/// This boot's identity: a restart of the machine (not only of the process) changes it.
pub(crate) fn boot_id() -> Option<String> {
    #[cfg(test)]
    if let Some(id) = TEST_BOOT_ID.with(|b| b.borrow().clone()) {
        return Some(id);
    }
    #[cfg(target_os = "linux")]
    {
        let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
        let id = id.trim();
        (!id.is_empty()).then(|| id.to_string())
    }
    #[cfg(target_os = "macos")]
    {
        // A UUID per boot; `kern.boottime` can shift within a boot after a clock step.
        let mut buf = [0u8; 64];
        let mut len = buf.len();
        // SAFETY: the name is NUL-terminated and `buf`/`len` describe a valid buffer.
        let rc = unsafe {
            libc::sysctlbyname(
                c"kern.bootsessionuuid".as_ptr(),
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 {
            let id = crate::cstr::until_nul(&buf[..len.min(buf.len())]);
            let id = String::from_utf8_lossy(id).trim().to_string();
            if !id.is_empty() {
                return Some(id);
            }
        }
        let mut tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        };
        let mut len = std::mem::size_of::<libc::timeval>();
        // SAFETY: the name is NUL-terminated and `tv`/`len` describe a valid buffer.
        let rc = unsafe {
            libc::sysctlbyname(
                c"kern.boottime".as_ptr(),
                (&raw mut tv).cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        (rc == 0 && tv.tv_sec > 0).then(|| format!("boottime-{}.{}", tv.tv_sec, tv.tv_usec))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    None
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn path_hex(p: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    hex(p.as_os_str().as_bytes())
}

fn hex_path(s: &str) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    Some(PathBuf::from(std::ffi::OsString::from_vec(unhex(s)?)))
}

/// Writes `contents` to `path` durably: a temporary file synced, renamed over, the folder synced.
fn write_durably(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    if !dir.exists() {
        std::fs::create_dir_all(dir)?;
        // The new folder's own entry has to be on disk too.
        if let Some(parent) = dir.parent() {
            File::open(parent)?.sync_all()?;
        }
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = File::create(&tmp)?;
        f.write_all(contents)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    File::open(dir)?.sync_all()
}

fn write_record(path: &Path, batch: &Batch) -> std::io::Result<()> {
    write_record_as(path, batch, &boot_id().unwrap_or_default())
}

/// Boot id of a record whose sync failed: never this boot, so a restart holds it.
const FAILED_BOOT: &str = "sync-failed";

fn write_record_as(path: &Path, batch: &Batch, boot: &str) -> std::io::Result<()> {
    write_record_parts(
        path,
        &Record {
            boot: boot.to_string(),
            key: batch.key.clone(),
            files: batch.files.iter().map(|(p, _)| p.clone()).collect(),
            deletes: batch.deletes.clone(),
            remove_dirs: batch.remove_dirs.clone(),
        },
    )
}

fn write_record_parts(path: &Path, r: &Record) -> std::io::Result<()> {
    let mut s = format!(
        "{RECORD_MAGIC}\nboot {}\nkey {}\n",
        r.boot,
        path_hex(&r.key)
    );
    for p in &r.files {
        s.push_str(&format!("file {}\n", path_hex(p)));
    }
    for p in &r.deletes {
        s.push_str(&format!("delete {}\n", path_hex(p)));
    }
    for p in &r.remove_dirs {
        s.push_str(&format!("rmdir {}\n", path_hex(p)));
    }
    write_durably(path, s.as_bytes())
}

/// A record read back.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Record {
    pub boot: String,
    pub key: PathBuf,
    pub files: Vec<PathBuf>,
    pub deletes: Vec<PathBuf>,
    pub remove_dirs: Vec<PathBuf>,
}

pub(crate) fn read_record(path: &Path) -> Option<Record> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut lines = text.lines();
    if lines.next()? != RECORD_MAGIC {
        return None;
    }
    let mut r = Record::default();
    let mut key = None;
    for line in lines {
        let (tag, value) = line.split_once(' ').unwrap_or((line, ""));
        match tag {
            "boot" => r.boot = value.to_string(),
            "key" => key = Some(hex_path(value)?),
            "file" => r.files.push(hex_path(value)?),
            "delete" => r.deletes.push(hex_path(value)?),
            "rmdir" => r.remove_dirs.push(hex_path(value)?),
            _ => {}
        }
    }
    r.key = key?;
    Some(r)
}

/// Reads the records the last process left in `<QueueDir>/unsynced` (see the module docs).
/// Call once at daemon start, before post-processing resumes.
pub fn recover_on_start() {
    if let Some(dir) = journal_dir() {
        recover_from(&dir, boot_id().as_deref());
    }
}

/// [`recover_on_start`] for `dir`, as on a machine whose boot id is `boot`.
pub(crate) fn recover_from(dir: &Path, boot: Option<&str>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut st = state();
    let owned: Vec<PathBuf> = st
        .queue
        .iter()
        .chain(st.running.iter())
        .filter_map(|b| b.record.clone())
        .chain(st.held.iter().map(|h| h.record.clone()))
        .collect();
    let mut found = false;
    // In the order they were written (`<pid>-<id>-<nanos>.rec`): a folder's deletions go with
    // its newest batch, which must run after the older ones.
    let created = |p: &Path| -> u128 {
        p.file_stem()
            .and_then(|s| s.to_str())
            .and_then(|s| s.rsplit('-').next())
            .and_then(|n| n.parse().ok())
            .unwrap_or(0)
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort_by_key(|p| created(p));
    for path in paths {
        match path.extension().and_then(|e| e.to_str()) {
            Some("rec") => {}
            Some("tmp") => {
                // A write that never reached its rename: a new record (synced inline) or a rewrite whose older .rec still stands (the volumes stay).
                let _ = std::fs::remove_file(&path);
                continue;
            }
            _ => continue,
        }
        if owned.contains(&path) {
            continue;
        }
        let Some(record) = read_record(&path) else {
            log(
                crate::log::MK_WARNING,
                &format!(
                    "Ignoring unreadable unsynced-output record {}",
                    path.display()
                ),
            );
            let _ = std::fs::remove_file(&path);
            continue;
        };
        let same_boot = boot.is_some_and(|b| !b.is_empty() && b == record.boot);
        if same_boot {
            log(
                crate::log::MK_INFO,
                &format!(
                    "Syncing {} unpacked file(s) of {} left unsynced by the last run",
                    record.files.len(),
                    record.key.display()
                ),
            );
            st.next_id += 1;
            let id = st.next_id;
            st.queue.push_back(Batch {
                id,
                key: record.key,
                files: record.files.into_iter().map(|p| (p, None)).collect(),
                deletes: record.deletes,
                remove_dirs: record.remove_dirs,
                record: Some(path),
            });
            found = true;
        } else {
            log(
                crate::log::MK_WARNING,
                &format!(
                    "The machine restarted before {} unpacked file(s) of {} were synced; keeping its archive files",
                    record.files.len(),
                    record.key.display()
                ),
            );
            let old = std::fs::metadata(&path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > HELD_MAX_AGE);
            if old {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            // Its archive files (the ones a cleanup handed over already) stay protected.
            let since = std::fs::metadata(&path)
                .and_then(|m| m.modified())
                .unwrap_or_else(|_| std::time::SystemTime::now());
            st.held.push(Held {
                failed: record.boot == FAILED_BOOT,
                boot: record.boot,
                key: record.key,
                record: path,
                files: record.files,
                kept: record.deletes,
                since,
            });
        }
    }
    if found {
        start_worker(&mut st);
        CHANGED.notify_all();
    }
}

/// Writes the persistent set's marker into `meta_root` durably, with this boot's id.
pub(crate) fn write_marker(meta_root: &Path) -> std::io::Result<()> {
    write_durably(
        &meta_root.join(MARKER),
        format!("{}\n", boot_id().unwrap_or_default()).as_bytes(),
    )
}

/// What a marker left in a persistent set's metadata root says about its state.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MarkerState {
    /// No marker: the state's outputs were synced.
    Absent,
    /// Written on this boot: sync the outputs and the state is true.
    SameBoot,
    /// Written on another boot (or unreadable): the state may claim lost bytes.
    Untrusted,
}

pub(crate) fn marker_state(meta_root: &Path) -> MarkerState {
    let path = meta_root.join(MARKER);
    match std::fs::read_to_string(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => MarkerState::Absent,
        Err(_) => MarkerState::Untrusted,
        Ok(text) => {
            let written = text.trim();
            match boot_id() {
                Some(b) if !written.is_empty() && b == written => MarkerState::SameBoot,
                _ => MarkerState::Untrusted,
            }
        }
    }
}

/// Syncs every regular file under `dir` (a persistent stage), then the folders. False when
/// one could not be synced.
pub(crate) fn sync_tree(dir: &Path) -> bool {
    let mut ok = true;
    let mut stack = vec![dir.to_path_buf()];
    let mut dirs = Vec::new();
    while let Some(d) = stack.pop() {
        let entries = match std::fs::read_dir(&d) {
            Ok(entries) => entries,
            // No stage at all: nothing to sync.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && d == dir => continue,
            // A walk that misses part of the stage cannot vouch for it.
            Err(_) => {
                ok = false;
                continue;
            }
        };
        for e in entries {
            let Ok(e) = e else {
                ok = false;
                continue;
            };
            let Ok(ty) = e.file_type() else {
                ok = false;
                continue;
            };
            if ty.is_dir() {
                stack.push(e.path());
            } else if ty.is_file() {
                match File::open(e.path()) {
                    Ok(f) => ok &= sync_file(&e.path(), &f),
                    Err(_) => ok = false,
                }
            }
        }
        dirs.push(d);
    }
    for d in dirs {
        if let Ok(f) = File::open(&d) {
            let _ = f.sync_all();
        }
    }
    ok
}

/// Removes the marker once the outputs it covered are synced (or gone).
pub(crate) fn remove_marker(meta_root: &Path) {
    let _ = std::fs::remove_file(meta_root.join(MARKER));
    if let Ok(d) = File::open(meta_root) {
        let _ = d.sync_all();
    }
}

/// Tests: holds the worker before syncing a file under a blocked folder.
#[cfg(test)]
pub(crate) mod test_gate {
    use std::path::{Path, PathBuf};
    use std::sync::{Condvar, Mutex};
    static BLOCKED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    static OPENED: Condvar = Condvar::new();
    pub(crate) fn wait(path: &Path) {
        let mut b = BLOCKED.lock().unwrap_or_else(|e| e.into_inner());
        while b.iter().any(|d| path.starts_with(d)) {
            b = OPENED.wait(b).unwrap_or_else(|e| e.into_inner());
        }
    }
    /// Blocks syncs under `dir` until the guard drops.
    pub(crate) fn block(dir: &Path) -> Guard {
        BLOCKED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(dir.to_path_buf());
        Guard(dir.to_path_buf())
    }
    static FAILING: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    /// Whether the sync of `path` is to report a failure.
    pub(crate) fn failing(path: &Path) -> bool {
        FAILING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|d| path.starts_with(d))
    }
    /// Makes syncs under `dir` fail from now on (each test has its own folder).
    pub(crate) fn fail(dir: &Path) {
        FAILING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(dir.to_path_buf());
    }
    pub(crate) struct Guard(PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            BLOCKED
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|d| *d != self.0);
            OPENED.notify_all();
        }
    }
}

#[cfg(test)]
mod tests;
