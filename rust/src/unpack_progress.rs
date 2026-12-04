//! Live per-NZB extraction progress tracking across DirectUnpack and post-download Unpack.
//!
//! Exposes a unified `(UnpackState, UnpackProgress 0..=1000 / -1, done_bytes, total_bytes)` view
//! for `listgroups` so the WebUI can render a real-time extraction progress bar alongside download
//! progress during both DirectUnpack (RAR progressive/persistent, live-fed 7z/ZIP/split) and
//! post-download `UnpackController` (RAR, 7z, ZIP, TAR/compressed streams, split join, nested
//! Extended Unpacker).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};

use crate::status::{DirectUnpackStatus, PostStage, UnpackStatus};

/// Lifecycle state of extraction for a queued or post-processing NZB group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(i32)]
pub enum UnpackState {
    /// Extraction does not apply (URL, `UnpackStatus::Skipped`, or bare non-archive).
    #[default]
    None = 0,
    /// Extraction disabled (`Unpack=no` or per-NZB `*Unpack:=no`).
    Disabled = 1,
    /// Extractable archive(s) or obfuscated files waiting to start / paused / queued for
    /// post-download unpack (including after DirectUnpack aborted for repair).
    Queued = 2,
    /// Actively extracting (DirectUnpack or post-download `UnpackController`).
    Running = 3,
    /// DirectUnpack active (`DirectUnpackStatus::Running`), parked waiting for next volume,
    /// unpack slot, or damaged-volume repair.
    Waiting = 4,
    /// Extraction verified and succeeded (`1000` permille).
    Done = 5,
    /// Terminal extraction failure (`Failure`, `Space`, `Password`, or DirectUnpack password-locked).
    Failed = 6,
}

impl UnpackState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::Disabled => "DISABLED",
            Self::Queued => "QUEUED",
            Self::Running => "RUNNING",
            Self::Waiting => "WAITING",
            Self::Done => "DONE",
            Self::Failed => "FAILED",
        }
    }

    pub const fn as_code(self) -> i32 {
        self as i32
    }

    pub const fn from_code(code: i32) -> Self {
        match code {
            0 => Self::None,
            1 => Self::Disabled,
            2 => Self::Queued,
            3 => Self::Running,
            4 => Self::Waiting,
            5 => Self::Done,
            6 => Self::Failed,
            _ => Self::None,
        }
    }
}

/// Resolved extraction progress snapshot emitted per `listgroups` entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub state: UnpackState,
    /// `-1` for `None`/`Disabled`, `0..=999` while queued/running/waiting/failed, `1000` for `Done`.
    pub progress: i32,
    pub done: u64,
    pub total: u64,
}

/// Classification of one NZB file's filename for queued archive detection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileExtractKind {
    /// Recognized archive or split-volume filename.
    Archive,
    /// Recognized non-archive filename (video, audio, parity, nfo, subtitle, etc.).
    NonArchive,
    /// Extensionless or unrecognized extension (may be an obfuscated archive before rename).
    Unknown,
}

/// Zero-allocation summary of an NZB's queued + completed files.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NzbArchiveSummary {
    pub has_archive: bool,
    pub has_unknown: bool,
    /// Estimated decoded byte sum of queued archive/split files.
    pub queued_archive_bytes: u64,
    /// Estimated decoded byte sum of queued non-PAR unknown/obfuscated files.
    pub queued_unknown_bytes: u64,
    /// Estimated decoded byte sum of queued non-PAR files.
    pub queued_non_par_bytes: u64,
}

impl NzbArchiveSummary {
    /// Records one non-deleted queued or completed file into the summary.
    ///
    /// Pass `queued_bytes = Some((size, decoded_file_size))` for queued files, or `None` for
    /// completed files (which only carry filename/par metadata).
    pub fn record_file(
        &mut self,
        filename: &[u8],
        par_file: bool,
        queued_bytes: Option<(i64, i64)>,
    ) {
        let kind = classify_filename(filename);
        let est_bytes = queued_bytes.map_or(0, |(wire, decoded)| {
            if decoded > 0 {
                decoded as u64
            } else if wire > 0 {
                // yEnc wire size is ~2-3% larger than decoded output.
                (wire as u64).saturating_mul(975) / 1000
            } else {
                0
            }
        });
        if !par_file {
            self.queued_non_par_bytes = self.queued_non_par_bytes.saturating_add(est_bytes);
        }
        match kind {
            FileExtractKind::Archive => {
                self.has_archive = true;
                self.queued_archive_bytes = self.queued_archive_bytes.saturating_add(est_bytes);
            }
            FileExtractKind::Unknown => {
                if !par_file {
                    self.has_unknown = true;
                    self.queued_unknown_bytes =
                        self.queued_unknown_bytes.saturating_add(est_bytes);
                }
            }
            FileExtractKind::NonArchive => {}
        }
    }

    /// Best in-memory estimate of expected extraction bytes when no active tracker total exists.
    pub fn estimated_total_bytes(&self, nzb_size: i64, nzb_par_size: i64) -> u64 {
        let archive_and_unknown = self
            .queued_archive_bytes
            .saturating_add(self.queued_unknown_bytes);
        if archive_and_unknown > 0 {
            return archive_and_unknown;
        }
        let non_par_nzb = nzb_size.saturating_sub(nzb_par_size).max(0) as u64;
        if non_par_nzb > 0 {
            return non_par_nzb.saturating_mul(975) / 1000;
        }
        if self.queued_non_par_bytes > 0 {
            return self.queued_non_par_bytes;
        }
        0
    }
}

fn basename(path: &[u8]) -> &[u8] {
    match path
        .iter()
        .rposition(|&b| b == b'/' || b == b'\\' || b == crate::paths::PATH_SEPARATOR)
    {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

/// Classifies `filename` without allocating.
pub fn classify_filename(filename: &[u8]) -> FileExtractKind {
    let bare = basename(filename);
    if bare.is_empty() {
        return FileExtractKind::Unknown;
    }
    if crate::unpack::classify_archive_file(bare) != 0
        || crate::unpack::is_zipfast_supported_extension(bare)
        || crate::filetypes::is_rar_file(bare)
        || crate::livefeed::is_live_volume(bare)
    {
        return FileExtractKind::Archive;
    }
    if crate::filetypes::is_clutter_file(bare) {
        return FileExtractKind::NonArchive;
    }
    let ext = crate::filetypes::file_extension(bare);
    if !ext.is_empty() {
        // Generic `.bin`/`.img` can be obfuscated archive payloads; keep them Unknown unless
        // another extension identifies them.
        if crate::filetypes::is_side_file_ext(ext)
            || (crate::filetypes::is_known_collection_ext(ext)
                && !crate::filetypes::is_archive_ext(ext)
                && !crate::filetypes::is_generic_disc_image_ext(ext))
        {
            return FileExtractKind::NonArchive;
        }
        const EXTRA_NON_ARCHIVE: &[&[u8]] = &[
            b".sha256", b".m3u", b".m3u8", b".pls", b".asc", b".sig", b".torrent", b".msi",
            b".dmg", b".pkg", b".deb", b".rpm", b".apk", b".rtf", b".doc", b".docx", b".csv",
        ];
        if EXTRA_NON_ARCHIVE
            .iter()
            .any(|e| ext.eq_ignore_ascii_case(e))
        {
            return FileExtractKind::NonArchive;
        }
    }
    FileExtractKind::Unknown
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum ActiveKind {
    #[default]
    Idle,
    DirectRunning,
    DirectWaiting,
    PostRunning,
}

#[derive(Clone, Debug, Default)]
struct JobProgress {
    /// Total estimated packed archive bytes across all top-level archives of this NZB.
    nzb_archive_packed: u64,
    /// Cumulative unpacked bytes from archives already completed in this NZB.
    completed_done: u64,
    /// Original top-level packed bytes already accounted for by completed archives.
    completed_est_packed: u64,
    /// Bytes written so far for the currently active archive.
    current_done: u64,
    /// Packed size of the currently active top-level archive (0 for nested archives so
    /// `remaining_packed` is never reduced by nested work).
    current_packed: u64,
    /// Packed estimate of a nested archive currently extracting (kept separate from top-level
    /// `remaining_packed`).
    current_nested_packed: u64,
    /// Sum of known uncompressed member sizes for the current archive (RAR `MemberStarted`,
    /// or exact archive total when `current_exact_total` is true).
    current_known_unpacked: Option<u64>,
    /// True when `current_known_unpacked` is the complete total for the current archive
    /// (7z, ZIP, split file, tar/compressed stream).
    current_exact_total: bool,
    active_kind: ActiveKind,
    /// DirectUnpack stopped due to a missing/wrong password with no passfile available.
    password_locked: bool,
    /// Set to true once any top-level or nested archive has started tracking bytes.
    in_archive: bool,
    /// True if the active archive is a nested archive (Extended Unpacker depth >= 1).
    current_is_nested: bool,
}

impl JobProgress {
    fn done_bytes(&self) -> u64 {
        self.completed_done.saturating_add(self.current_done)
    }

    fn total_bytes(&self) -> u64 {
        let top_consumed = self
            .completed_est_packed
            .saturating_add(if self.in_archive && !self.current_is_nested {
                self.current_packed
            } else {
                0
            });
        let remaining_packed = self.nzb_archive_packed.saturating_sub(top_consumed);
        let current_expected = if self.in_archive {
            let packed_floor = if self.current_is_nested {
                self.current_nested_packed
            } else {
                self.current_packed
            };
            if self.current_exact_total {
                self.current_known_unpacked.unwrap_or(packed_floor)
            } else {
                self.current_known_unpacked.unwrap_or(0).max(packed_floor)
            }
        } else {
            0
        };
        let raw_total = self
            .completed_done
            .saturating_add(current_expected)
            .saturating_add(remaining_packed);
        if raw_total == 0 {
            0
        } else {
            raw_total.max(self.done_bytes())
        }
    }

    fn clamped_permille(&self, fallback_total: u64) -> (i32, u64, u64) {
        let done = self.done_bytes();
        let raw_total = self.total_bytes();
        let total = if raw_total > 0 {
            raw_total.max(done)
        } else if fallback_total > 0 {
            fallback_total.max(done)
        } else {
            0
        };
        let permille = if total == 0 || done == 0 {
            0
        } else {
            let p = (u128::from(done) * 1000 / u128::from(total)) as i32;
            p.clamp(0, 999)
        };
        (permille, done, total)
    }

    fn finish_current(&mut self, ok: bool, summary_bytes: Option<u64>) {
        if !self.in_archive {
            return;
        }
        if ok {
            let arch_done = self.current_done.max(summary_bytes.unwrap_or(0));
            self.completed_done = self.completed_done.saturating_add(arch_done);
            if !self.current_is_nested {
                self.completed_est_packed = self
                    .completed_est_packed
                    .saturating_add(self.current_packed);
            }
        }
        self.current_done = 0;
        self.current_packed = 0;
        self.current_nested_packed = 0;
        self.current_known_unpacked = None;
        self.current_exact_total = false;
        self.in_archive = false;
        self.current_is_nested = false;
    }

    fn reset_current(&mut self) {
        self.current_done = 0;
        self.current_known_unpacked = None;
        self.current_exact_total = false;
    }
}

static JOBS: LazyLock<Mutex<HashMap<i32, JobProgress>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static ANY: AtomicBool = AtomicBool::new(false);

fn lock_jobs() -> std::sync::MutexGuard<'static, HashMap<i32, JobProgress>> {
    JOBS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Removes all extraction progress state for `nzb_id`.
pub fn clear(nzb_id: i32) {
    if !ANY.load(Ordering::Acquire) {
        return;
    }
    let mut map = lock_jobs();
    map.remove(&nzb_id);
    ANY.store(!map.is_empty(), Ordering::Release);
}

/// Initializes or updates the DirectUnpack tracking entry for `nzb_id`.
pub fn begin_direct_unpack(nzb_id: i32, total_archive_bytes: u64) {
    let mut map = lock_jobs();
    let job = map.entry(nzb_id).or_default();
    if total_archive_bytes > 0 {
        job.nzb_archive_packed = total_archive_bytes;
    }
    job.password_locked = false;
    job.active_kind = ActiveKind::DirectWaiting;
    ANY.store(true, Ordering::Release);
}

/// Updates whether DirectUnpack is currently parked waiting (volume/slot/repair) vs working.
pub fn set_direct_waiting(nzb_id: i32, waiting: bool) {
    if !ANY.load(Ordering::Acquire) {
        return;
    }
    let mut map = lock_jobs();
    if let Some(job) = map.get_mut(&nzb_id) {
        if matches!(
            job.active_kind,
            ActiveKind::DirectRunning | ActiveKind::DirectWaiting
        ) {
            job.active_kind = if waiting {
                ActiveKind::DirectWaiting
            } else {
                ActiveKind::DirectRunning
            };
        }
    }
}

/// Marks the start of extracting one top-level archive in DirectUnpack.
pub fn begin_direct_archive(nzb_id: i32, archive_packed_bytes: u64) {
    let mut map = lock_jobs();
    let job = map.entry(nzb_id).or_default();
    let remaining = job
        .nzb_archive_packed
        .saturating_sub(job.completed_est_packed);
    let packed = if archive_packed_bytes > 0 {
        archive_packed_bytes
    } else {
        remaining
    };
    if job.nzb_archive_packed < job.completed_est_packed.saturating_add(packed) {
        job.nzb_archive_packed = job.completed_est_packed.saturating_add(packed);
    }
    job.current_done = 0;
    job.current_packed = packed;
    job.current_nested_packed = 0;
    job.current_known_unpacked = None;
    job.current_exact_total = false;
    job.in_archive = true;
    job.current_is_nested = false;
    job.active_kind = ActiveKind::DirectRunning;
    ANY.store(true, Ordering::Release);
}

/// Marks the end of extracting one top-level archive in DirectUnpack.
pub fn finish_direct_archive(nzb_id: i32, ok: bool, summary_bytes: Option<u64>) {
    if !ANY.load(Ordering::Acquire) {
        return;
    }
    let mut map = lock_jobs();
    if let Some(job) = map.get_mut(&nzb_id) {
        job.finish_current(ok, summary_bytes);
        if job.active_kind == ActiveKind::DirectRunning {
            job.active_kind = ActiveKind::DirectWaiting;
        }
    }
}

/// Marks DirectUnpack password-locked for `nzb_id`.
pub fn mark_password_locked(nzb_id: i32) {
    let mut map = lock_jobs();
    let job = map.entry(nzb_id).or_default();
    job.password_locked = true;
    ANY.store(true, Ordering::Release);
}

/// Whether DirectUnpack marked `nzb_id` as password-locked (no password / passfile).
pub fn is_password_locked(nzb_id: i32) -> bool {
    if !ANY.load(Ordering::Acquire) {
        return false;
    }
    let map = lock_jobs();
    map.get(&nzb_id).is_some_and(|j| j.password_locked)
}

/// Marks DirectUnpack finished for `nzb_id`.
pub fn end_direct_unpack(nzb_id: i32, status: DirectUnpackStatus) {
    if !ANY.load(Ordering::Acquire) {
        return;
    }
    let mut map = lock_jobs();
    if let Some(job) = map.get_mut(&nzb_id) {
        match status {
            DirectUnpackStatus::Success => {
                if job.in_archive {
                    job.finish_current(true, None);
                }
                job.password_locked = false;
            }
            DirectUnpackStatus::Failure => {
                if !job.password_locked {
                    if job.in_archive {
                        job.finish_current(false, None);
                    }
                    // DirectUnpack deletes `_unpack` on failure so post-download unpack starts fresh.
                    job.completed_done = 0;
                    job.completed_est_packed = 0;
                }
            }
            // Interrupted / preserved partial state keeps `current_done` intact.
            DirectUnpackStatus::None | DirectUnpackStatus::Running | DirectUnpackStatus::Other(_) => {}
        }
        job.active_kind = ActiveKind::Idle;
    }
}

/// Starts tracking post-download `UnpackController` extraction for `nzb_id`.
///
/// When `keep_completed` is true (e.g. DirectUnpack already extracted RARs and `UnpackController`
/// is now unpacking an additional `.7z`/`.zip`/split archive), previous `completed_done` is kept;
/// otherwise a fresh post-download pass starts from `0`.
pub fn begin_post_unpack(nzb_id: i32, total_archive_bytes: u64, keep_completed: bool) {
    let mut map = lock_jobs();
    let job = map.entry(nzb_id).or_default();
    if !keep_completed {
        job.completed_done = 0;
        job.completed_est_packed = 0;
        job.nzb_archive_packed = total_archive_bytes;
    } else if total_archive_bytes > 0 {
        job.nzb_archive_packed = job
            .completed_est_packed
            .saturating_add(total_archive_bytes);
    }
    job.current_done = 0;
    job.current_packed = 0;
    job.current_nested_packed = 0;
    job.current_known_unpacked = None;
    job.current_exact_total = false;
    job.in_archive = false;
    job.current_is_nested = false;
    job.password_locked = false;
    job.active_kind = ActiveKind::PostRunning;
    ANY.store(true, Ordering::Release);
}

/// Starts tracking one top-level archive inside post-download `UnpackController`.
pub fn begin_post_archive(nzb_id: i32, archive_packed_bytes: u64) {
    let mut map = lock_jobs();
    let job = map.entry(nzb_id).or_default();
    let remaining = job
        .nzb_archive_packed
        .saturating_sub(job.completed_est_packed);
    let packed = if archive_packed_bytes > 0 {
        archive_packed_bytes
    } else {
        remaining
    };
    if job.nzb_archive_packed < job.completed_est_packed.saturating_add(packed) {
        job.nzb_archive_packed = job.completed_est_packed.saturating_add(packed);
    }
    job.current_done = 0;
    job.current_packed = packed;
    job.current_nested_packed = 0;
    job.current_known_unpacked = None;
    job.current_exact_total = false;
    job.in_archive = true;
    job.current_is_nested = false;
    job.active_kind = ActiveKind::PostRunning;
    ANY.store(true, Ordering::Release);
}

/// Finishes one top-level archive inside post-download `UnpackController`.
pub fn finish_post_archive(nzb_id: i32, ok: bool, summary_bytes: Option<u64>) {
    if !ANY.load(Ordering::Acquire) {
        return;
    }
    let mut map = lock_jobs();
    if let Some(job) = map.get_mut(&nzb_id) {
        job.finish_current(ok, summary_bytes);
    }
}

/// Starts tracking one nested archive discovered by Extended Unpacker (depth >= 1).
///
/// Folds the enclosing archive's progress into `completed_done` first so nested member sizes and
/// written bytes never double-count against the outer archive.
pub fn begin_nested_archive(nzb_id: i32, nested_packed_bytes: u64) {
    if !ANY.load(Ordering::Acquire) {
        return;
    }
    let mut map = lock_jobs();
    let Some(job) = map.get_mut(&nzb_id) else {
        return;
    };
    if job.in_archive {
        job.finish_current(true, None);
    }
    job.current_done = 0;
    job.current_packed = 0;
    job.current_nested_packed = nested_packed_bytes;
    job.current_known_unpacked = None;
    job.current_exact_total = false;
    job.in_archive = true;
    job.current_is_nested = true;
}

/// Finishes one nested archive inside Extended Unpacker.
pub fn finish_nested_archive(nzb_id: i32, ok: bool, summary_bytes: Option<u64>) {
    if !ANY.load(Ordering::Acquire) {
        return;
    }
    let mut map = lock_jobs();
    if let Some(job) = map.get_mut(&nzb_id) {
        if job.current_is_nested {
            job.finish_current(ok, summary_bytes);
        }
    }
}

/// Marks post-download `UnpackController` finished for `nzb_id`.
pub fn end_post_unpack(nzb_id: i32, status: UnpackStatus) {
    if !ANY.load(Ordering::Acquire) {
        return;
    }
    let mut map = lock_jobs();
    if let Some(job) = map.get_mut(&nzb_id) {
        if job.in_archive && status == UnpackStatus::Success {
            job.finish_current(true, None);
        }
        job.active_kind = ActiveKind::Idle;
    }
}

/// Adds a known member uncompressed size (e.g. RAR `MemberStarted { size: Some(sz) }`).
pub fn note_member_size(nzb_id: i32, size: u64) {
    if !ANY.load(Ordering::Acquire) || size == 0 {
        return;
    }
    let mut map = lock_jobs();
    if let Some(job) = map.get_mut(&nzb_id) {
        if job.in_archive && !job.current_exact_total {
            let cur = job.current_known_unpacked.unwrap_or(0);
            job.current_known_unpacked = Some(cur.saturating_add(size));
        }
    }
}

/// Sets the exact uncompressed (or input-stream) total for the currently active archive
/// (7z, ZIP, split file, TAR/compressed stream).
pub fn set_archive_exact_total(nzb_id: i32, exact_total: u64) {
    if !ANY.load(Ordering::Acquire) || exact_total == 0 {
        return;
    }
    let mut map = lock_jobs();
    if let Some(job) = map.get_mut(&nzb_id) {
        if job.in_archive {
            job.current_known_unpacked = Some(exact_total);
            job.current_exact_total = true;
        }
    }
}

/// Records `bytes` written to unpacked output and returns the updated clamped permille (`0..=999`).
pub fn note_written(nzb_id: i32, bytes: u64) -> Option<i32> {
    if !ANY.load(Ordering::Acquire) || bytes == 0 {
        return None;
    }
    let mut map = lock_jobs();
    let job = map.get_mut(&nzb_id)?;
    job.current_done = job.current_done.saturating_add(bytes);
    if job.active_kind == ActiveKind::DirectWaiting {
        job.active_kind = ActiveKind::DirectRunning;
    }
    Some(job.clamped_permille(0).0)
}

/// Records `bytes` adopted from persistent partial state on resume and returns the updated
/// clamped permille (`0..=999`).
pub fn note_adopted(nzb_id: i32, bytes: u64) -> Option<i32> {
    if !ANY.load(Ordering::Acquire) || bytes == 0 {
        return None;
    }
    let mut map = lock_jobs();
    let job = map.get_mut(&nzb_id)?;
    job.current_done = job.current_done.saturating_add(bytes);
    Some(job.clamped_permille(0).0)
}

/// Updates the current archive's written bytes monotonically to at least `absolute_bytes`
/// (for 7z disk sampling, TAR `CountingReader`, or split-file join) and returns the clamped
/// permille (`0..=999`).
pub fn set_current_written(nzb_id: i32, absolute_bytes: u64) -> Option<i32> {
    if !ANY.load(Ordering::Acquire) {
        return None;
    }
    let mut map = lock_jobs();
    let job = map.get_mut(&nzb_id)?;
    if absolute_bytes > job.current_done {
        job.current_done = absolute_bytes;
    }
    Some(job.clamped_permille(0).0)
}

/// Resets progress for the current archive only (e.g. persistent fallback `Progress::Reset` or
/// password-list retry), preserving any previously completed archives in the same NZB.
pub fn reset_current_archive(nzb_id: i32) {
    if !ANY.load(Ordering::Acquire) {
        return;
    }
    let mut map = lock_jobs();
    if let Some(job) = map.get_mut(&nzb_id) {
        job.reset_current();
    }
}

/// Returns the current clamped permille (`0..=999`) for `nzb_id`, if tracked.
pub fn current_permille(nzb_id: i32) -> Option<i32> {
    if !ANY.load(Ordering::Acquire) {
        return None;
    }
    let map = lock_jobs();
    let job = map.get(&nzb_id)?;
    Some(job.clamped_permille(0).0)
}

/// Inputs required to resolve a `listgroups` entry's extraction progress snapshot.
#[derive(Clone, Copy, Debug)]
pub struct ResolveInput {
    pub nzb_id: i32,
    pub kind: i32,
    pub unpack_disabled: bool,
    pub direct_unpack_status: DirectUnpackStatus,
    pub unpack_status: UnpackStatus,
    pub has_post_info: bool,
    pub post_stage: PostStage,
    pub direct_awaiting_repair: bool,
    pub nzb_size: i64,
    pub nzb_par_size: i64,
    pub summary: NzbArchiveSummary,
}

/// Resolves the unified `(UnpackState, UnpackProgress, done, total)` snapshot for a queue item.
pub fn resolve(input: ResolveInput) -> Snapshot {
    let tracked = if ANY.load(Ordering::Acquire) {
        lock_jobs().get(&input.nzb_id).cloned()
    } else {
        None
    };
    resolve_with_job(input, tracked.as_ref())
}

fn resolve_with_job(input: ResolveInput, job: Option<&JobProgress>) -> Snapshot {
    // 1. URL fetch: files are not known yet.
    if input.kind == 1 {
        return Snapshot {
            state: UnpackState::None,
            progress: -1,
            done: 0,
            total: 0,
        };
    }

    // 2. Unpack disabled globally or via `*Unpack:=no`.
    if input.unpack_disabled {
        return Snapshot {
            state: UnpackState::Disabled,
            progress: -1,
            done: 0,
            total: 0,
        };
    }

    let est_total = input
        .summary
        .estimated_total_bytes(input.nzb_size, input.nzb_par_size);

    // 3. Post-download UnpackController actively running (overrides prior DirectUnpackStatus::Success
    //    if UnpackController discovered additional unextracted archives or re-unpacks).
    if let Some(j) = job.filter(|j| j.active_kind == ActiveKind::PostRunning) {
        let (permille, done, total) = j.clamped_permille(est_total);
        return Snapshot {
            state: UnpackState::Running,
            progress: permille,
            done,
            total,
        };
    }

    // 4. DirectUnpack actively running (either while downloading or finishing post-download).
    if input.direct_unpack_status == DirectUnpackStatus::Running {
        let waiting = input.direct_awaiting_repair
            || job.is_none_or(|j| j.active_kind == ActiveKind::DirectWaiting);
        let state = if waiting {
            UnpackState::Waiting
        } else {
            UnpackState::Running
        };
        let (permille, done, total) = match job {
            Some(j) => j.clamped_permille(est_total),
            None => (0, 0, est_total),
        };
        return Snapshot {
            state,
            progress: permille,
            done,
            total,
        };
    }

    // 5. Post-download Unpack succeeded.
    if input.unpack_status == UnpackStatus::Success {
        let (done, total) = done_snapshot_bytes(job, est_total);
        return Snapshot {
            state: UnpackState::Done,
            progress: 1000,
            done,
            total,
        };
    }

    // 6. Terminal post-download Unpack failure.
    if matches!(
        input.unpack_status,
        UnpackStatus::Failure | UnpackStatus::Space | UnpackStatus::Password
    ) {
        let (permille, done, total) = match job {
            Some(j) => j.clamped_permille(est_total),
            None => (0, 0, est_total),
        };
        return Snapshot {
            state: UnpackState::Failed,
            progress: permille,
            done,
            total,
        };
    }

    // 7. Post-download Unpack confirmed nothing to unpack (or skipped due to par failure).
    if input.unpack_status == UnpackStatus::Skipped {
        return Snapshot {
            state: UnpackState::None,
            progress: -1,
            done: 0,
            total: 0,
        };
    }

    // 8. DirectUnpack succeeded (stays 100% through MOVING / RENAMING / EXECUTING_SCRIPT).
    if input.direct_unpack_status == DirectUnpackStatus::Success {
        let (done, total) = done_snapshot_bytes(job, est_total);
        return Snapshot {
            state: UnpackState::Done,
            progress: 1000,
            done,
            total,
        };
    }

    // 9. Password-locked DirectUnpack is terminal FAILED.
    if input.direct_unpack_status == DirectUnpackStatus::Failure
        && job.is_some_and(|j| j.password_locked)
    {
        let (permille, done, total) = match job {
            Some(j) => j.clamped_permille(est_total),
            None => (0, 0, est_total),
        };
        return Snapshot {
            state: UnpackState::Failed,
            progress: permille,
            done,
            total,
        };
    }

    // 10. Post-processing entered Unpacking stage before controller registered its tracker
    //     (takes precedence over non-locked DirectUnpackStatus::Failure so entering post-download
    //     unpack after repair never flickers back to QUEUED).
    if input.has_post_info && input.post_stage == PostStage::Unpacking {
        let (permille, done, total) = match job {
            Some(j) => j.clamped_permille(est_total),
            None => (0, 0, est_total),
        };
        return Snapshot {
            state: UnpackState::Running,
            progress: permille,
            done,
            total,
        };
    }

    // 11. Non-locked DirectUnpack failure: post-download unpack will still run after repair, so
    //     report QUEUED.
    if input.direct_unpack_status == DirectUnpackStatus::Failure {
        let total = job
            .map(|j| j.total_bytes())
            .filter(|&t| t > 0)
            .unwrap_or(est_total);
        return Snapshot {
            state: UnpackState::Queued,
            progress: 0,
            done: 0,
            total,
        };
    }

    // 11. Queued / paused / downloading before DirectUnpack starts (or DirectUnpack=no).
    let has_saved_progress = job.is_some_and(|j| j.done_bytes() > 0);
    if input.summary.has_archive || input.summary.has_unknown || has_saved_progress {
        let (permille, done, total) = match job {
            Some(j) => j.clamped_permille(est_total),
            None => (0, 0, est_total),
        };
        return Snapshot {
            state: UnpackState::Queued,
            progress: permille,
            done,
            total,
        };
    }

    // Bare non-archive download (e.g. `.mkv` + `.par2` + `.nfo`).
    Snapshot {
        state: UnpackState::None,
        progress: -1,
        done: 0,
        total: 0,
    }
}

fn done_snapshot_bytes(job: Option<&JobProgress>, est_total: u64) -> (u64, u64) {
    if let Some(j) = job {
        let done = j.done_bytes();
        if done > 0 {
            return (done, done);
        }
        let total = j.total_bytes();
        if total > 0 {
            return (total, total);
        }
    }
    (est_total, est_total)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_input(nzb_id: i32) -> ResolveInput {
        ResolveInput {
            nzb_id,
            kind: 0,
            unpack_disabled: false,
            direct_unpack_status: DirectUnpackStatus::None,
            unpack_status: UnpackStatus::None,
            has_post_info: false,
            post_stage: PostStage::Queued,
            direct_awaiting_repair: false,
            nzb_size: 1000,
            nzb_par_size: 100,
            summary: NzbArchiveSummary::default(),
        }
    }

    #[test]
    fn classify_filenames_archives_media_and_obfuscated() {
        for arch in [
            b"Movie.rar".as_slice(),
            b"Movie.part01.rar",
            b"Movie.r00",
            b"Movie.rar.001",
            b"Movie.7z",
            b"Movie.7z.001",
            b"Movie.zip",
            b"Movie.z01",
            b"Comic.cbz",
            b"Release.tar",
            b"Release.tar.gz",
            b"Release.tgz",
            b"Release.tar.xz",
            b"Release.tar.zst",
            b"Movie.mkv.001",
            b"Movie.mkv.002",
        ] {
            assert_eq!(
                classify_filename(arch),
                FileExtractKind::Archive,
                "expected archive: {}",
                String::from_utf8_lossy(arch)
            );
        }
        for plain in [
            b"Movie.2024.2160p.mkv".as_slice(),
            b"Movie.mp4",
            b"Movie.par2",
            b"Movie.vol00+01.PAR2",
            b"Movie.sfv",
            b"Movie.nfo",
            b"Movie.en.srt",
            b"Cover.jpg",
            b"Track01.flac",
            b"Disc.iso",
            b"readme.txt",
            b"release.srr",
            b".DS_Store",
            b"._Movie.mkv",
        ] {
            assert_eq!(
                classify_filename(plain),
                FileExtractKind::NonArchive,
                "expected non-archive: {}",
                String::from_utf8_lossy(plain)
            );
        }
        for obf in [
            b"9f8e7d6c5b4a3210".as_slice(),
            b"a1b2c3d4.xyz123",
            b"payload.bin",
            b"chunk.001",
        ] {
            assert_eq!(
                classify_filename(obf),
                FileExtractKind::Unknown,
                "expected unknown/obfuscated: {}",
                String::from_utf8_lossy(obf)
            );
        }
    }

    #[test]
    fn resolve_bare_mkv_url_and_disabled() {
        let mut bare_summary = NzbArchiveSummary::default();
        bare_summary.record_file(b"Movie.2160p.mkv", false, Some((40_000, 40_000)));
        bare_summary.record_file(b"Movie.2160p.par2", true, Some((4_000, 4_000)));
        bare_summary.record_file(b"Movie.2160p.nfo", false, Some((500, 500)));

        let bare = resolve_with_job(
            ResolveInput {
                summary: bare_summary,
                ..base_input(900_001)
            },
            None,
        );
        assert_eq!(bare.state, UnpackState::None);
        assert_eq!(bare.progress, -1);
        assert_eq!(bare.done, 0);
        assert_eq!(bare.total, 0);

        let url = resolve_with_job(
            ResolveInput {
                kind: 1,
                ..base_input(900_002)
            },
            None,
        );
        assert_eq!(url.state, UnpackState::None);
        assert_eq!(url.progress, -1);

        let mut arch_summary = NzbArchiveSummary::default();
        arch_summary.record_file(b"Movie.part01.rar", false, Some((1000, 1000)));
        let disabled = resolve_with_job(
            ResolveInput {
                unpack_disabled: true,
                summary: arch_summary,
                ..base_input(900_003)
            },
            None,
        );
        assert_eq!(disabled.state, UnpackState::Disabled);
        assert_eq!(disabled.progress, -1);
    }

    #[test]
    fn resolve_obfuscated_pending_then_renamed_to_mkv() {
        let mut obf = NzbArchiveSummary::default();
        obf.record_file(b"a8f93c1e7b02", false, Some((10_000, 10_000)));
        obf.record_file(b"a8f93c1e7b02.par2", true, Some((1_000, 1_000)));

        let queued = resolve_with_job(
            ResolveInput {
                nzb_size: 11_000,
                nzb_par_size: 1_000,
                summary: obf,
                ..base_input(900_004)
            },
            None,
        );
        assert_eq!(queued.state, UnpackState::Queued);
        assert_eq!(queued.progress, 0);
        assert_eq!(queued.total, 10_000);

        // Once DirectRename renames the file to Movie.mkv, it flips cleanly to NONE (-1).
        let mut renamed = NzbArchiveSummary::default();
        renamed.record_file(b"Movie.mkv", false, Some((10_000, 10_000)));
        renamed.record_file(b"Movie.par2", true, Some((1_000, 1_000)));
        let none = resolve_with_job(
            ResolveInput {
                nzb_size: 11_000,
                nzb_par_size: 1_000,
                summary: renamed,
                ..base_input(900_004)
            },
            None,
        );
        assert_eq!(none.state, UnpackState::None);
        assert_eq!(none.progress, -1);
    }

    #[test]
    fn compressed_rar_member_size_refines_denominator_and_clamps_to_999() {
        let id = 910_001;
        clear(id);
        // 2 GiB packed RAR containing a single 10 GiB compressed ISO.
        let packed = 2u64 << 30;
        let unpacked = 10u64 << 30;
        begin_direct_unpack(id, packed);
        begin_direct_archive(id, packed);
        note_member_size(id, unpacked);
        assert_eq!(note_written(id, 5u64 << 30), Some(500));

        let snap = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::Running,
            ..base_input(id)
        });
        assert_eq!(snap.state, UnpackState::Running);
        assert_eq!(snap.progress, 500);
        assert_eq!(snap.done, 5u64 << 30);
        assert_eq!(snap.total, unpacked);

        // Reaching 100% of written bytes while still verifying clamps to 999 until completion.
        assert_eq!(note_written(id, 5u64 << 30), Some(999));
        let near = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::Running,
            ..base_input(id)
        });
        assert_eq!(near.progress, 999);

        finish_direct_archive(id, true, Some(unpacked));
        end_direct_unpack(id, DirectUnpackStatus::Success);
        let done = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::Success,
            has_post_info: true,
            post_stage: PostStage::Moving,
            ..base_input(id)
        });
        assert_eq!(done.state, UnpackState::Done);
        assert_eq!(done.progress, 1000);
        assert_eq!(done.done, unpacked);
        assert_eq!(done.total, unpacked);
        clear(id);
    }

    #[test]
    fn multi_archive_and_nested_archive_progress_stay_monotonic_without_resetting() {
        let id = 910_002;
        clear(id);
        let movie_packed = 4000u64;
        let sample_packed = 1000u64;
        begin_direct_unpack(id, movie_packed + sample_packed);

        // Archive 1 (4000 bytes) reaches 50% of Archive 1 = 40% overall.
        begin_direct_archive(id, movie_packed);
        note_member_size(id, movie_packed);
        assert_eq!(note_written(id, 2000), Some(400));

        // Persistent fallback resets only Archive 1.
        reset_current_archive(id);
        assert_eq!(current_permille(id), Some(0));

        // Archive 1 completes (4000 of 5000 = 800 permille).
        note_member_size(id, movie_packed);
        assert_eq!(note_written(id, 4000), Some(800));
        finish_direct_archive(id, true, Some(movie_packed));

        // Waiting for Archive 2 keeps 800 permille instead of collapsing to 0%.
        let between = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::Running,
            ..base_input(id)
        });
        assert_eq!(between.state, UnpackState::Waiting);
        assert_eq!(between.progress, 800);
        assert_eq!(between.done, 4000);
        assert_eq!(between.total, 5000);

        // Archive 2 (1000 bytes) extracts 500 bytes -> 4500 / 5000 = 900 permille.
        begin_direct_archive(id, sample_packed);
        assert_eq!(note_written(id, 500), Some(900));
        // Resetting Archive 2 preserves Archive 1's 4000 completed bytes!
        reset_current_archive(id);
        assert_eq!(current_permille(id), Some(800));

        assert_eq!(note_written(id, 1000), Some(999));
        // Nested archive (1000 bytes) discovered inside Archive 2 folds Archive 2 into
        // completed_done (5000) and adds 1000 to total (6000) without double-counting.
        begin_nested_archive(id, 1000);
        assert_eq!(current_permille(id), Some(833));
        assert_eq!(note_written(id, 500), Some(916));
        finish_nested_archive(id, true, Some(1000));
        finish_direct_archive(id, true, None);
        end_direct_unpack(id, DirectUnpackStatus::Success);

        let done = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::Success,
            ..base_input(id)
        });
        assert_eq!(done.state, UnpackState::Done);
        assert_eq!(done.progress, 1000);
        assert_eq!(done.done, 6000);
        assert_eq!(done.total, 6000);
        clear(id);
    }

    #[test]
    fn adopted_resume_and_pause_preserve_progress() {
        let id = 910_003;
        clear(id);
        begin_direct_unpack(id, 10_000);
        begin_direct_archive(id, 10_000);
        note_member_size(id, 10_000);
        assert_eq!(note_adopted(id, 6_000), Some(600));
        assert_eq!(note_written(id, 1_000), Some(700));

        // Parked waiting for next volume / repair.
        set_direct_waiting(id, true);
        let waiting = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::Running,
            ..base_input(id)
        });
        assert_eq!(waiting.state, UnpackState::Waiting);
        assert_eq!(waiting.progress, 700);

        // If user pauses mid-download and DirectUnpack stops (status back to None), saved progress
        // remains visible in QUEUED state.
        end_direct_unpack(id, DirectUnpackStatus::None);
        let paused = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::None,
            ..base_input(id)
        });
        assert_eq!(paused.state, UnpackState::Queued);
        assert_eq!(paused.progress, 700);
        assert_eq!(paused.done, 7_000);
        clear(id);
    }

    #[test]
    fn direct_unpack_failure_vs_password_locked_and_post_unpack_override() {
        let id = 910_004;
        clear(id);
        begin_direct_unpack(id, 5_000);
        begin_direct_archive(id, 5_000);
        note_written(id, 1_000);
        end_direct_unpack(id, DirectUnpackStatus::Failure);

        // Non-locked DirectUnpack failure -> QUEUED for post-download unpack after repair.
        let retry_queued = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::Failure,
            ..base_input(id)
        });
        assert_eq!(retry_queued.state, UnpackState::Queued);
        assert_eq!(retry_queued.progress, 0);
        assert_eq!(retry_queued.total, 5_000);

        // Password-locked DirectUnpack -> FAILED.
        mark_password_locked(id);
        let locked = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::Failure,
            ..base_input(id)
        });
        assert_eq!(locked.state, UnpackState::Failed);

        // Post-download UnpackController taking over overrides prior DirectUnpackStatus::Success.
        begin_post_unpack(id, 8_000, false);
        begin_post_archive(id, 8_000);
        set_archive_exact_total(id, 10_000);
        assert_eq!(set_current_written(id, 4_000), Some(400));
        let post_running = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::Success,
            has_post_info: true,
            post_stage: PostStage::Unpacking,
            ..base_input(id)
        });
        assert_eq!(post_running.state, UnpackState::Running);
        assert_eq!(post_running.progress, 400);
        assert_eq!(post_running.done, 4_000);
        assert_eq!(post_running.total, 10_000);

        // Monotonic guard on set_current_written.
        assert_eq!(set_current_written(id, 3_500), Some(400));

        finish_post_archive(id, true, Some(10_000));
        end_post_unpack(id, UnpackStatus::Success);
        let finished = resolve(ResolveInput {
            unpack_status: UnpackStatus::Success,
            has_post_info: true,
            post_stage: PostStage::Moving,
            ..base_input(id)
        });
        assert_eq!(finished.state, UnpackState::Done);
        assert_eq!(finished.progress, 1000);
        assert_eq!(finished.done, 10_000);
        assert_eq!(finished.total, 10_000);
        clear(id);
    }

    #[test]
    fn skipped_terminal_failures_repair_wait_and_cleanup() {
        let id = 910_005;
        clear(id);

        // Skipped -> NONE (-1) even if summary had unknown files.
        let mut unk = NzbArchiveSummary::default();
        unk.record_file(b"obfuscated_blob", false, Some((5_000, 5_000)));
        let skipped = resolve(ResolveInput {
            unpack_status: UnpackStatus::Skipped,
            summary: unk,
            ..base_input(id)
        });
        assert_eq!(skipped.state, UnpackState::None);
        assert_eq!(skipped.progress, -1);

        // Terminal UnpackStatus failures (Failure, Space, Password) -> FAILED.
        for st in [
            UnpackStatus::Failure,
            UnpackStatus::Space,
            UnpackStatus::Password,
        ] {
            let failed = resolve(ResolveInput {
                unpack_status: st,
                summary: unk,
                ..base_input(id)
            });
            assert_eq!(failed.state, UnpackState::Failed, "status={st:?}");
            assert!((0..=999).contains(&failed.progress));
        }

        // direct_awaiting_repair forces WAITING even if active_kind was DirectRunning.
        begin_direct_unpack(id, 10_000);
        begin_direct_archive(id, 8_000);
        note_written(id, 4_000);
        let repair_wait = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::Running,
            direct_awaiting_repair: true,
            ..base_input(id)
        });
        assert_eq!(repair_wait.state, UnpackState::Waiting);
        assert_eq!(repair_wait.progress, 400);

        // On Done, done == total even when initial nzb_archive_packed slightly exceeded actual extracted bytes.
        finish_direct_archive(id, true, Some(7_500));
        end_direct_unpack(id, DirectUnpackStatus::Success);
        let done = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::Success,
            ..base_input(id)
        });
        assert_eq!(done.state, UnpackState::Done);
        assert_eq!(done.progress, 1000);
        assert_eq!(done.done, 7_500);
        assert_eq!(done.total, 7_500);

        // clear() removes all tracked state so a subsequent bare lookup has no residual progress.
        clear(id);
        assert_eq!(current_permille(id), None);
        let after_clear = resolve(base_input(id));
        assert_eq!(after_clear.state, UnpackState::None);
        assert_eq!(after_clear.progress, -1);
    }

    #[test]
    fn slot_wait_transitions_direct_waiting_to_running_and_back() {
        let id = 910_006;
        clear(id);

        // Fresh DirectUnpack starts in WAITING until take_slot succeeds and extraction begins.
        begin_direct_unpack(id, 10_000);
        let initial_wait = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::Running,
            ..base_input(id)
        });
        assert_eq!(initial_wait.state, UnpackState::Waiting);
        assert_eq!(initial_wait.progress, 0);

        // Once slot acquired and archive started -> RUNNING.
        begin_direct_archive(id, 10_000);
        assert_eq!(note_written(id, 3_000), Some(300));
        let running = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::Running,
            ..base_input(id)
        });
        assert_eq!(running.state, UnpackState::Running);
        assert_eq!(running.progress, 300);

        // Yielding slot / blocking in take_slot flips to WAITING while preserving progress.
        set_direct_waiting(id, true);
        let slot_wait = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::Running,
            ..base_input(id)
        });
        assert_eq!(slot_wait.state, UnpackState::Waiting);
        assert_eq!(slot_wait.progress, 300);

        // Re-acquiring slot flips cleanly back to RUNNING.
        set_direct_waiting(id, false);
        let resumed = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::Running,
            ..base_input(id)
        });
        assert_eq!(resumed.state, UnpackState::Running);
        assert_eq!(resumed.progress, 300);

        // Finishing archive parks in WAITING for any next archive.
        finish_direct_archive(id, true, Some(10_000));
        let between = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::Running,
            ..base_input(id)
        });
        assert_eq!(between.state, UnpackState::Waiting);
        clear(id);
    }

    #[test]
    fn obfuscated_partial_rename_grows_total_in_summary_and_begin_direct_archive() {
        let id = 910_007;
        clear(id);

        // Mixed named small archive + large obfuscated non-PAR payload + PAR2.
        let mut mixed = NzbArchiveSummary::default();
        mixed.record_file(b"Sample.rar", false, Some((50_000, 50_000)));
        mixed.record_file(b"9f8e7d6c5b4a", false, Some((5_000_000, 5_000_000)));
        mixed.record_file(b"9f8e7d6c5b4a.par2", true, Some((500_000, 500_000)));
        assert_eq!(mixed.queued_archive_bytes, 50_000);
        assert_eq!(mixed.queued_unknown_bytes, 5_000_000);
        assert_eq!(
            mixed.estimated_total_bytes(5_550_000, 500_000),
            5_050_000,
            "must include both named archives and non-PAR unknown files"
        );

        // DirectUnpack initially sees only 50 MB renamed (`part01.rar`), then `execute_unrar`
        // passes the full 5 GB renamed set to `begin_direct_archive`.
        let small = 50u64 << 20;
        let full_set = 5u64 << 30;
        let second_set = 1u64 << 30;
        begin_direct_unpack(id, small);
        begin_direct_archive(id, full_set);
        assert_eq!(note_written(id, full_set / 2), Some(500));
        let mid = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::Running,
            ..base_input(id)
        });
        assert_eq!(mid.total, full_set);
        assert_eq!(mid.progress, 500);

        // After Archive 1 finishes, a second archive grows `nzb_archive_packed` past `completed_est_packed`
        // so `remaining_packed` never underflows.
        finish_direct_archive(id, true, Some(full_set));
        begin_direct_archive(id, second_set);
        let second_start = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::Running,
            ..base_input(id)
        });
        assert_eq!(second_start.done, full_set);
        assert_eq!(second_start.total, full_set + second_set);
        assert_eq!(second_start.progress, 833);
        clear(id);
    }

    #[test]
    fn post_stage_unpacking_after_non_locked_direct_unpack_failure_reports_running() {
        let id = 910_008;
        clear(id);

        // DirectUnpack extracted Archive 1, then failed on Archive 2 (aborted for repair).
        begin_direct_unpack(id, 10_000);
        begin_direct_archive(id, 4_000);
        note_written(id, 4_000);
        finish_direct_archive(id, true, Some(4_000));
        begin_direct_archive(id, 6_000);
        note_written(id, 2_000);
        end_direct_unpack(id, DirectUnpackStatus::Failure);

        // While repairing (before Unpacking stage), reports QUEUED at 0.
        let repairing = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::Failure,
            has_post_info: true,
            post_stage: PostStage::Repairing,
            ..base_input(id)
        });
        assert_eq!(repairing.state, UnpackState::Queued);
        assert_eq!(repairing.progress, 0);
        assert_eq!(repairing.done, 0);
        assert_eq!(repairing.total, 10_000);

        // Entering PostStage::Unpacking (even before begin_post_unpack runs) reports RUNNING,
        // never flickering back to QUEUED, and starts cleanly at 0 bytes done.
        let entering = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::Failure,
            has_post_info: true,
            post_stage: PostStage::Unpacking,
            ..base_input(id)
        });
        assert_eq!(entering.state, UnpackState::Running);
        assert_eq!(entering.progress, 0);
        assert_eq!(entering.done, 0);
        assert_eq!(entering.total, 10_000);

        // Password-locked DirectUnpack failure still reports FAILED.
        mark_password_locked(id);
        let locked = resolve(ResolveInput {
            direct_unpack_status: DirectUnpackStatus::Failure,
            has_post_info: true,
            post_stage: PostStage::Unpacking,
            ..base_input(id)
        });
        assert_eq!(locked.state, UnpackState::Failed);
        clear(id);
    }
}
