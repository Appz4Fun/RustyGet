//! Rust implementation of `QueueCoordinator` (`daemon/queue/QueueCoordinator.cpp`).

use crate::queuesubsys_host::NzbRef;
use crate::queuesubsys_host::FileRef;
use crate::status::{DeleteStatus, DirectRenameStatus, DirectUnpackStatus, DupeMode, PostStage, UnpackStatus};
use std::ffi::CStr;

#[inline]
pub fn strcasecmp_bytes(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

#[inline]
pub fn find_subslice_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| strcasecmp_bytes(w, needle))
}

// ============================================================================
// Status Constants Shared with HistoryCoordinator
// ============================================================================

pub const ARTICLE_UNDEFINED: i32 = 0;
pub const ARTICLE_RUNNING: i32 = 1;

/// Downloads whose first volume's headers were written, waiting to start direct unpack, with
/// when to try (`liveorder::now_ms`; see `drain_live_heads`).
static PENDING_HEADS: std::sync::Mutex<Vec<(i32, u64)>> = std::sync::Mutex::new(Vec::new());
/// How long a download that could not start direct unpack from its headers waits to try again.
const LIVE_HEAD_RETRY_MS: u64 = 500;
/// How often running articles are checked for ones far slower than the rest.
const STRAGGLER_CHECK_MS: u64 = 250;
static NEXT_STRAGGLER_CHECK_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// How often the queue is checked for jobs that should have a live PAR session and have none.
const LIVE_REARM_CHECK_MS: u64 = 5_000;
/// A job's live session start from its completed par2 index is retried at most this often,
/// and at most this many times.
const LIVE_REARM_RETRY_MS: u64 = 120_000;
const LIVE_REARM_ATTEMPTS: u32 = 5;
/// A damaged download's start is retried at every re-arm check
/// (`LIVE_REARM_CHECK_MS`), at most this many times.
const LIVE_REARM_DAMAGED_ATTEMPTS: u32 = 24;
/// A start the memory refused for now is tried again when the pool gives a reservation back,
/// and at least this often (memory pressure easing frees nothing in the pool).
const LIVE_REARM_BUSY_MS: u64 = 30_000;
static NEXT_LIVE_REARM_CHECK_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Queued jobs by id whose re-armed start was told in the log, with the kind of refusal
/// ([`LiveRefusal::kind`], 0 for none) it was told under.
static LIVE_REARM_TOLD: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<i32, u8>>> =
    std::sync::LazyLock::new(Default::default);
/// [`crate::parlive::pool_releases`] as the last re-arm check saw it.
static LIVE_REARM_RELEASES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Queued jobs by id: when their live session start was last re-armed
/// (`liveorder::now_ms`) and how often. A job seen with a session, or re-armed from a
/// recovery volume (parsing it reads the whole volume), is done (`u32::MAX` attempts):
/// a session that ended is not started again by this.
static LIVE_REARMED: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<i32, (u64, u32)>>> =
    std::sync::LazyLock::new(Default::default);

/// Clears per-process live PAR coordinator state across an in-process daemon reload so
/// running jobs re-arm and resume from their shutdown checkpoints instead of being blocked by
/// stale `LIVE_REARMED` (`u32::MAX`) or refusal marks from the prior coordinator instance.
fn reset_live_par_reload_state() {
    NEXT_LIVE_REARM_CHECK_MS.store(0, std::sync::atomic::Ordering::Relaxed);
    LIVE_REARMED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    LIVE_REARM_TOLD
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    LIVE_START_REFUSALS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    LIVE_START_NAME_WAITS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    crate::parchecker::clear_live_refusals_for_reload();
    crate::liveparlog::clear_all();
    #[cfg(unix)]
    crate::postproc::clear_live_end_repairs();
}

/// A download's live extraction order (`liveorder`), lowest unfinished volume, and pacing snapshot.
struct LiveOrder {
    ranks: std::sync::Arc<crate::liveorder::Ranks>,
    lowest: Option<usize>,
    unpack_pace_cap: Option<i32>,
    unpack_rank: Option<usize>,
    has_urgent: bool,
    is_unpack_pacing: bool,
    unpack_waiting: bool,
    /// Pacing holds this download's volumes ahead of unpack back (see `liveorder`).
    pace_active: bool,
}

impl LiveOrder {
    /// Whether the volume named `filename` stays exempt from unpack pacing: the volume
    /// unpack is reading, or (while unpack waits for network data) one in the window.
    fn pace_exempt(&self, filename: &[u8]) -> Option<bool> {
        let r = self.ranks.of(filename)?;
        Some(
            self.unpack_rank == Some(r)
                || (self.unpack_waiting
                    && (self
                        .unpack_rank
                        .is_some_and(|f| crate::liveorder::in_window(r, f))
                        || self.window_rank(filename).is_some())),
        )
    }

    /// The rank of the file named `filename` when it is a volume within the window.
    fn window_rank(&self, filename: &[u8]) -> Option<usize> {
        let rank = self.ranks.of(filename)?;
        self.lowest
            .filter(|&l| crate::liveorder::in_window(rank, l))
            .map(|_| rank)
    }
}

/// The volumes, in extraction order, of the set whose first volume is named `first`, from the
/// names of download `nzb_ptr`'s files: what direct unpack registers once it starts
/// (`liveorder::set_order`).
fn live_set_order(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb_ptr: NzbRef,
    first: Option<&[u8]>,
) -> Option<Vec<Vec<u8>>> {
    let mut names: Vec<Vec<u8>> = (0..host.nzb_file_len(nzb_ptr))
        .map(|i| host.file_snap(host.nzb_file_at(nzb_ptr, i)))
        .filter(|f| !f.deleted)
        .map(|f| crate::cstr::until_nul(&f.filename).to_vec())
        .collect();
    names.extend((0..host.nzb_completed_files_len(nzb_ptr)).map(|i| {
        crate::cstr::until_nul(&host.nzb_completed_file_at(nzb_ptr, i).filename).to_vec()
    }));
    // Without a first volume whose headers are written: the first one the names show.
    let first = match first {
        Some(f) => f.to_vec(),
        None => names
            .iter()
            .find(|n| crate::unpack::direct_unpack_is_main_archive(n))?
            .clone(),
    };
    if crate::livefeed::is_live_first(&first) {
        return crate::livefeed::live_set(&first, &names).map(|set| set.volumes);
    }
    let rars = names
        .iter()
        .filter(|n| crate::filetypes::is_rar_file(n))
        .count() as u64;
    (rars > 1).then(|| crate::postproc::rar_volume_names(&first, rars))
}

/// Whether direct unpack may extract download `nzb_ptr` live at all: it is on, the download
/// writes its files to disk, and unpacking is not turned off for it. Only such downloads get an
/// extraction order (and their slow articles asked again).
fn live_extraction_allowed(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb_ptr: NzbRef,
    nzb: &crate::queuesubsys_host::NzbSnap,
) -> bool {
    let opts = host.opts();
    opts.direct_unpack
        && !opts.raw_article
        && !opts.skip_write
        && !nzb.skip_disk_write
        && host
            .nzb_get_param(nzb_ptr, b"*Unpack:")
            .as_ref()
            .is_none_or(|v| v.eq_ignore_ascii_case(b"yes"))
}

/// The name of the first volume download `nzb_id` has written the headers of, if any.
fn head_name(nzb_id: i32) -> Option<Vec<u8>> {
    let heads = crate::livewrite::heads(nzb_id);
    let path = heads.first()?;
    Some(match path
        .iter()
        .rposition(|&b| b == b'/' || b == crate::paths::PATH_SEPARATOR)
    {
        Some(i) => path[i + 1..].to_vec(),
        None => path.clone(),
    })
}

/// Downloads whose file names were looked at for a set to take in extraction order.
static ORDER_BY_NAME_SEEN: std::sync::Mutex<Vec<i32>> = std::sync::Mutex::new(Vec::new());
static NEXT_ORDER_BY_NAME_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The live extraction order of download `nzb_id` (`nzb_ptr`), from `cache` or looked up (once
/// per download): the files still queued give the lowest unfinished volume.
fn cached_live_order<'c>(
    cache: &'c mut Vec<(i32, Option<LiveOrder>)>,
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb_ptr: NzbRef,
    nzb_id: i32,
) -> Option<&'c LiveOrder> {
    if !crate::liveorder::any() {
        return None;
    }
    let at = match cache.iter().position(|(id, _)| *id == nzb_id) {
        Some(at) => at,
        None => {
            let order = crate::liveorder::queue_snapshot(nzb_id).map(|snap| {
                let flen = host.nzb_file_len(nzb_ptr);
                let need_sizes = !snap.has_volume_sizes;
                let mut sizes = if need_sizes {
                    vec![0u64; snap.ranks.len()]
                } else {
                    Vec::new()
                };
                let mut lowest: Option<usize> = None;
                for j in 0..flen {
                    let f = host.file_snap(host.nzb_file_at(nzb_ptr, j));
                    if let Some(rank) = (!f.deleted).then(|| snap.ranks.of(&f.filename)).flatten() {
                        if need_sizes && rank < sizes.len() {
                            let sz = if f.decoded_file_size > 0 {
                                f.decoded_file_size as u64
                            } else {
                                f.size.max(0) as u64
                            };
                            if sz > 0 {
                                sizes[rank] = sz;
                            }
                        }
                        // (a paused volume waits: the window goes on past it)
                        if !f.paused {
                            lowest = Some(lowest.map_or(rank, |cur| cur.min(rank)));
                        }
                    }
                }
                if snap.lowest_queued_rank != lowest {
                    crate::liveorder::set_lowest_queued_rank(nzb_id, lowest);
                }
                let mut unpack_rank = snap.unpack_rank;
                if need_sizes {
                    if let Some(&fallback) = sizes.iter().find(|&&s| s > 0) {
                        for slot in &mut sizes {
                            if *slot == 0 {
                                *slot = fallback;
                            }
                        }
                        crate::liveorder::set_volume_sizes(nzb_id, &sizes);
                        unpack_rank = crate::liveorder::unpack_rank(nzb_id);
                    }
                }
                LiveOrder {
                    ranks: snap.ranks,
                    lowest,
                    unpack_pace_cap: snap.unpack_pace_cap,
                    unpack_rank,
                    has_urgent: snap.has_urgent,
                    is_unpack_pacing: snap.is_unpack_pacing,
                    unpack_waiting: snap.unpack_waiting,
                    pace_active: snap.pace_active,
                }
            });
            cache.push((nzb_id, order));
            cache.len() - 1
        }
    };
    cache[at].1.as_ref()
}
pub const ARTICLE_FINISHED: i32 = 2;
pub const ARTICLE_FAILED: i32 = 3;

pub const PARTIAL_STATE_NONE: i32 = 0;
pub const PARTIAL_STATE_PARTIAL: i32 = 1;
pub const PARTIAL_STATE_COMPLETED: i32 = 2;

pub const COMPLETED_FILE_NONE: i32 = 0;
pub const COMPLETED_FILE_SUCCESS: i32 = 1;
pub const COMPLETED_FILE_PARTIAL: i32 = 2;
pub const COMPLETED_FILE_FAILURE: i32 = 3;

/// `QueueCoordinator::DeleteFileInfo` (`QueueCoordinator.cpp`):
/// Classifies `CompletedFile::EStatus` from article counts.
pub fn classify_completed_file_status(
    total_articles: i32,
    success_articles: i32,
    missed_articles: i32,
    failed_articles: i32,
) -> i32 {
    if total_articles == success_articles {
        COMPLETED_FILE_SUCCESS
    } else if total_articles == missed_articles + failed_articles {
        COMPLETED_FILE_FAILURE
    } else if success_articles > 0 || failed_articles > 0 {
        COMPLETED_FILE_PARTIAL
    } else {
        COMPLETED_FILE_NONE
    }
}

/// Base filename after last `/` or `\`.
pub fn base_file_name(path: &[u8]) -> &[u8] {
    if let Some(pos) = path.iter().rposition(|&b| b == b'/' || b == b'\\') {
        &path[pos + 1..]
    } else {
        path
    }
}

/// `QueueCoordinator::DeleteFileInfo` (`QueueCoordinator.cpp`):
/// Resolves the filename recorded in `CompletedFile`, preserving relative subfolder
/// paths under `dest_dir` and falling back to `file_filename` when `cfFailure` never
/// created `output_filename` on disk.
pub fn resolve_completed_filename(
    completed: bool,
    file_status: i32,
    output_filename: &[u8],
    file_filename: &[u8],
    dest_dir: &[u8],
    path_sep: u8,
    output_file_exists: bool,
) -> Vec<u8> {
    let mut filename: Vec<u8> = if completed && !output_filename.is_empty() {
        base_file_name(output_filename).to_vec()
    } else {
        file_filename.to_vec()
    };

    let mut dest_prefix = Vec::with_capacity(dest_dir.len() + 1);
    dest_prefix.extend_from_slice(dest_dir);
    dest_prefix.push(path_sep);

    if completed
        && !output_filename.is_empty()
        && output_filename.len() > dest_prefix.len()
        && output_filename.starts_with(&dest_prefix)
        && output_filename[dest_prefix.len()..].contains(&path_sep)
    {
        filename = output_filename[dest_prefix.len()..].to_vec();
    }

    if completed
        && file_status == COMPLETED_FILE_FAILURE
        && !file_filename.is_empty()
        && !output_file_exists
    {
        filename = file_filename.to_vec();
    }

    filename
}

// ============================================================================
// QueueCoordinator (daemon/queue/QueueCoordinator.cpp)
// ============================================================================

/// `QueueCoordinator::AdjustDownloadsLimit` (`QueueCoordinator.cpp`):
/// Base 2 threads + maxConnections for each active level-0 or level-1 server.
pub fn calc_downloads_limit(norm_levels: &[i32], actives: &[u8], max_conns: &[i32]) -> i32 {
    let mut limit = 2i32;
    let n = norm_levels.len().min(actives.len()).min(max_conns.len());
    for i in 0..n {
        if (norm_levels[i] == 0 || norm_levels[i] == 1) && actives[i] != 0 {
            limit += max_conns[i];
        }
    }
    limit
}

/// `QueueCoordinator::IsPropagationWait` (`QueueCoordinator.cpp`).
#[inline]
pub fn is_propagation_wait(post_time: i64, propagation_delay: i32, cur_date: i64) -> bool {
    propagation_delay > 0 && (post_time as i32).wrapping_add(propagation_delay) >= (cur_date as i32)
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct RsCandidateFile {
    pub nzb_priority: i32,
    pub extra_priority: i32,
    pub paused: i32,
    pub deleted: i32,
    pub already_checked: i32,
    pub post_time: i64,
}

/// `QueueCoordinator::GetNextArticle` (`QueueCoordinator.cpp`) inner candidate selection:
/// Selects the best runnable file index (`out_best_idx`, or `-1`) and the earliest
/// propagation-held file index (`out_prop_wait_idx`, or `-1`).
pub fn select_next_file(
    files: &[RsCandidateFile],
    propagation_delay: i32,
    cur_date: i64,
) -> (i32, i32) {
    let mut best_idx: Option<usize> = None;
    let mut prop_wait_idx: Option<usize> = None;

    for (idx, f) in files.iter().enumerate() {
        if f.already_checked != 0 || f.paused != 0 || f.deleted != 0 {
            continue;
        }
        let prop_wait = is_propagation_wait(f.post_time, propagation_delay, cur_date);
        if !prop_wait {
            let higher = match best_idx {
                None => true,
                Some(prev_i) => {
                    let prev = &files[prev_i];
                    let cur_ep = f.extra_priority != 0;
                    let prev_ep = prev.extra_priority != 0;
                    (cur_ep == prev_ep && f.nzb_priority > prev.nzb_priority)
                        || (cur_ep && !prev_ep)
                }
            };
            if higher {
                best_idx = Some(idx);
            }
        } else {
            let earlier = match prop_wait_idx {
                None => true,
                Some(prev_i) => f.post_time < files[prev_i].post_time,
            };
            if earlier {
                prop_wait_idx = Some(idx);
            }
        }
    }

    (
        best_idx.map(|i| i as i32).unwrap_or(-1),
        prop_wait_idx.map(|i| i as i32).unwrap_or(-1),
    )
}

/// `QueueCoordinator::CertainlyParless` `dataName` check (`QueueCoordinator.cpp`).
pub fn is_data_filename(filename: &[u8]) -> bool {
    let Some(dot_pos) = filename.iter().rposition(|&b| b == b'.') else {
        return false;
    };
    let ext = &filename[dot_pos..];
    if ext.len() <= 1 {
        return false;
    }
    const EXTENSIONS: &[&[u8]] = &[
        b".mkv", b".mp4", b".avi", b".m4v", b".ts", b".m2ts", b".mov", b".wmv", b".mpg", b".mpeg",
        b".iso", b".rar", b".7z", b".zip", b".nfo", b".sfv", b".srr", b".srt", b".sub", b".idx",
        b".jpg", b".png", b".txt", b".flac", b".mp3", b".m4a",
    ];
    for &known in EXTENSIONS {
        if strcasecmp_bytes(ext, known) {
            return true;
        }
    }
    let digits = if ext[1] == b'r' || ext[1] == b'R' {
        &ext[2..]
    } else {
        &ext[1..]
    };
    digits.len() >= 2 && digits.len() <= 3 && digits.iter().all(|b| b.is_ascii_digit())
}

/// `QueueCoordinator::HasSizeTwin` `sizeNear` check (`QueueCoordinator.cpp`):
/// `llabs(size1 - size2) * 1000 <= size1 * 3`
#[inline]
pub fn size_near(size1: i64, size2: i64) -> bool {
    (size1 - size2).wrapping_abs().saturating_mul(1000) <= size1.saturating_mul(3)
}

pub const DUPE_HOPELESS_TRIED_PERCENT: i64 = 10;
pub const DUPE_HOPELESS_ALIVE_PERCENT: i64 = 10;
pub const DEAD_DOWNLOAD_FAILURES: i32 = 64;
pub const DEAD_RUN_FAILURES: i32 = 40;
pub const PROJECTED_FAILURE_SAMPLE: i32 = 200;
pub const SLOW_PROBE_SEC: i32 = 10;
pub const PARK_BELOW_CRITICAL_SAMPLE: i32 = 1000;

/// A download is failing in bulk: at least `DUPE_MASS_FAILURE_MIN` articles and
/// `DUPE_MASS_FAILURE_PERCENT` percent of the collection could not be fetched. Below that,
/// option DupeBorrowFirst repairs from duplicates instead of failing over.
pub const DUPE_MASS_FAILURE_MIN: i32 = 20;
pub const DUPE_MASS_FAILURE_PERCENT: i64 = 2;

pub fn dupe_mass_failure(total_articles: i32, failed_articles: i32) -> bool {
    failed_articles >= DUPE_MASS_FAILURE_MIN
        && (failed_articles as i64) * 100 >= (total_articles as i64) * DUPE_MASS_FAILURE_PERCENT
}

/// `QueueCoordinator::DownloadHopeless` (`QueueCoordinator.cpp`).
pub fn download_hopeless(total: i32, current_success: i32, current_failed: i32) -> bool {
    let tried = current_success + current_failed;
    total > 0
        && (tried as i64) * 100 >= (total as i64) * DUPE_HOPELESS_TRIED_PERCENT
        && (current_success as i64) * 100 < (tried as i64) * DUPE_HOPELESS_ALIVE_PERCENT
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RsDeadDownloadEval {
    pub own: i32,
    pub tried: i32,
    pub dead_rate: i32,
    pub dead_run: i32,
    pub dead: i32,
    pub projected: i32,
    pub doomed: i32,
    pub hopeless: i32,
    pub far_below: i32,
    pub below: i32,
}

/// `QueueCoordinator::CheckDeadDownload` metrics (`QueueCoordinator.cpp`).
#[allow(clippy::too_many_arguments)]
/// Of `articles` covering `size` bytes, about how many are not par2 files' (`par_size` of
/// the bytes): par2 articles are assumed as large as the others.
fn data_articles(articles: i32, size: i64, par_size: i64) -> i32 {
    if size <= 0 || par_size <= 0 {
        return articles;
    }
    let data = (size - par_size).clamp(0, size);
    (i128::from(articles.max(0)) * i128::from(data) / i128::from(size)) as i32
}

pub fn eval_dead_download(
    current_success: i32,
    dupe_recovered: i32,
    current_failed: i32,
    file_count: i32,
    dupe_failed_run: i32,
    par_cannot_cover_exact: bool,
    critical: i32,
    par_edge_margin: i32,
    files_tried: i32,
    probing_sec: i32,
) -> RsDeadDownloadEval {
    let own = (current_success - dupe_recovered.max(0)).max(0);
    let failed = current_failed;
    let tried = own + failed;

    let dead_rate =
        failed >= DEAD_DOWNLOAD_FAILURES + file_count && (own as i64) * 100 < (failed as i64);
    let dead_run = dupe_failed_run >= DEAD_RUN_FAILURES && par_cannot_cover_exact;
    let dead = dead_rate || dead_run;

    let projected = if tried > 0 {
        ((own as i64) * 1000 / (tried as i64)) as i32
    } else {
        1000
    };
    let doomed = !dead
        && tried >= PROJECTED_FAILURE_SAMPLE
        && files_tried >= 3
        && projected < critical + par_edge_margin;

    let hopeless = own == 0 && failed >= PROJECTED_FAILURE_SAMPLE && probing_sec >= SLOW_PROBE_SEC;
    let far_below = projected * 2 < critical;
    let below = projected < critical && tried >= PARK_BELOW_CRITICAL_SAMPLE;

    RsDeadDownloadEval {
        own,
        tried,
        dead_rate: i32::from(dead_rate),
        dead_run: i32::from(dead_run),
        dead: i32::from(dead),
        projected,
        doomed: i32::from(doomed),
        hopeless: i32::from(hopeless),
        far_below: i32::from(far_below),
        below: i32::from(below),
    }
}

/// True when a download that lost a stretch of articles should keep going instead of failing
/// over: its backup is a twin or an alt in a borrowable packing (the same video, stored), live
/// borrowing and direct unpack are on (`live_borrowing`; only direct unpack reads a rebuilt dead
/// volume), the download's own packing is not unborrowable, and at least half of what
/// it tried arrived. The lost parts are then borrowed from the backup (whole dead volumes
/// included, see `deadvolume`), and the extraction already running is kept; a failover would
/// delete it and download and extract the backup from its first byte. A download whose
/// articles are mostly gone (`dead_rate`) still fails over, unless direct unpack of it runs
/// (`extracting`): the backup then feeds the rest of that extraction, however much is gone.
/// A direct unpack still waiting for an unpack slot counts as running (its status is Running
/// from its start; see `unpackslots`, where an active download goes first): another download's
/// extraction holding the slots never makes a weak primary fail over and its backup download
/// whole (6790 XB copy 02/05, X54: a paused download's direct unpack held the one unpack lock).
///
/// A backup whose kind is not known yet (an alt nested in another container, say: its first
/// file is an archive, not the video) lends too once a borrow from it is underway, or while
/// direct unpack of the download runs (`extracting`) if it was labelled the same video in
/// another container, or a proven twin (`labelled_same_video`, see `backup_may_lend_while_extracting`;
/// a `container` label counts too, the borrow checks the video): the
/// first dead volume fails many articles in a row before it ends, which is before any borrow
/// can start, and failing over then would throw the running extraction away. An unlabelled
/// backup still fails over.
///
/// A label is no proof of the same video ("another container" says nothing of what is
/// inside), so a backup whose video the live dead-volume borrow checked and found to differ
/// (`backup_mismatched`, see `postproc::dead_volume_donor_cannot_lend`) lends nothing, whatever
/// its kind: the download fails over then, instead of downloading to its end first. It is not
/// called mismatched while another donor lends the dead volumes.
///
/// `borrow_underway` is also set once a live repair run matched this backup's video against
/// the download's own bytes ([`borrow_underway_or_video_confirmed`]): such a backup lends
/// whatever its label, also in the seconds before direct unpack starts (6790 XB X52: a fast
/// download fell under its critical health just as direct rename finished, after the backup's
/// video had matched, and failed over before direct unpack ran).
#[allow(clippy::too_many_arguments)]
pub fn alt_covers_lost_articles(
    dead_rate: bool,
    live_borrowing: bool,
    own_kind: crate::donorkind::DonorKind,
    backup_kind: crate::donorkind::DonorKind,
    projected_permille: i32,
    borrow_underway: bool,
    extracting: bool,
    labelled_same_video: bool,
    backup_mismatched: bool,
) -> bool {
    use crate::donorkind::DonorKind;
    // A backup labelled the same video lends while the extraction runs even when a fleet found
    // it unborrowable by range (its video compressed): zipfast restarts its decoder near the
    // frontier (`restartlend`). One that cannot be restarted is refused by that try and counts
    // as mismatched (`backup_mismatched`), and the download fails over then.
    let backup_lends = matches!(
        backup_kind,
        DonorKind::Twin | DonorKind::Borrowable | DonorKind::EncryptedBorrowable
    ) || (extracting && labelled_same_video)
        || (borrow_underway && backup_kind != DonorKind::Unborrowable);
    // While direct unpack runs, failing over would throw its extraction away and start the
    // backup from its first byte: the download stays however much of it is gone, and every
    // volume it lost is borrowed from the backup, so the extraction carries on with the
    // backup's bytes (a dead volume is handed to it before its borrow finishes, see
    // `streamrepair::offer_dead_fills`). Without a running extraction there is nothing to keep,
    // and a download mostly gone fails over as before.
    let mostly_alive = !dead_rate && projected_permille >= 500;
    !backup_mismatched
        && live_borrowing
        && own_kind != DonorKind::Unborrowable
        && backup_lends
        && (extracting || mostly_alive)
}

/// True when a compressed or encrypted primary whose extraction is already running can continue
/// by a live splice from `backup_kind`: even though its own container cannot borrow holes
/// byte-for-byte, stopping/failing over from byte zero throws away everything already unpacked.
#[allow(clippy::too_many_arguments)]
pub fn splice_covers_lost_articles(
    live_borrowing: bool,
    splice_possible: bool,
    own_kind: crate::donorkind::DonorKind,
    backup_kind: crate::donorkind::DonorKind,
    own_success_articles: i32,
    extracting: bool,
    labelled_same_video: bool,
    backup_mismatched: bool,
) -> bool {
    use crate::donorkind::DonorKind;
    let backup_lends = matches!(
        backup_kind,
        DonorKind::Twin | DonorKind::Borrowable | DonorKind::EncryptedBorrowable
    ) || labelled_same_video;
    !backup_mismatched
        && live_borrowing
        && splice_possible
        && own_kind == DonorKind::Unborrowable
        && own_success_articles > 0
        && extracting
        && backup_lends
}

/// A primary whose own articles arrive at most this share (permille of those
/// tried) is weak next to a whole copy of the same video.
pub const WEAK_PRIMARY_PERMILLE: i32 = 900;
/// A held copy at least this alive (permille sampled) may replace a weak primary.
pub const SWITCH_BACKUP_ALIVE_PERMILLE: i32 = 975;
/// A weak primary that has downloaded less than this share (permille) of its
/// data fails over to a whole alt instead of borrowing every lost article.
pub const WEAK_SWITCH_MAX_DONE_PERMILLE: i32 = 500;

/// What a fleet primary measured weak does about a held alt of the same video
/// ([`weak_primary_switch`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WeakSwitch {
    /// keep it as it is (borrowing what it lacks)
    Stay,
    /// fail over to the alt now, while little of the primary came: the alt
    /// downloads and extracts from its first byte (only when the primary's
    /// extraction is not running or the alt cannot lend live)
    FailOver,
    /// cut the primary at its frontier (`frontiercut`): its extraction goes on,
    /// it fetches none of its own data articles left, and the alt lends every
    /// byte past the frontier (failover-continue), so nothing the primary
    /// downloaded is fetched again
    ContinueAtFrontier,
}

/// The facts [`weak_primary_switch`] decides on.
#[derive(Clone, Copy, Debug, Default)]
pub struct WeakSwitchFacts {
    /// the backup is a copy held in the primary's own fleet
    pub held_in_fleet: bool,
    /// articles of the primary tried so far, and its projected share (permille)
    pub tried: i32,
    pub projected: i32,
    /// the backup's sampled alive share (permille)
    pub backup_alive: i32,
    /// the backup is proven to hold the same video (equal inner keys)
    pub same_video: bool,
    /// the backup is labelled a twin: its articles already stand in one for one
    /// (article fallback, cutover), so it is never failed over to from here
    pub backup_twin: bool,
    /// the primary is held already (failed over a moment ago; its last
    /// articles in flight still report)
    pub primary_held: bool,
    /// the backup is locked (no password for its encrypted headers)
    pub backup_locked: bool,
    /// the share of the primary's data downloaded (permille)
    pub done: i32,
    /// direct unpack already finished and verified the extraction
    pub extraction_verified: bool,
    /// the primary's extraction runs and the alt can lend what lies past its
    /// frontier live (live borrowing on, the alt not refused by a check or a
    /// restart): the switch cuts the primary there instead of failing over
    pub continuable: bool,
    /// the primary is cut at its frontier already
    pub cut: bool,
}

/// Dune on 6790: a 77% primary downloaded for hours, borrowing hole by hole
/// (2.6 times the bytes it recovered), while a held alt of the same video was
/// 100% alive. Asked where the dead-download check reached a doomed or dead
/// primary: once its own articles prove it weak (enough tried, at most
/// [`WEAK_PRIMARY_PERMILLE`] arrived) next to an alt held in its fleet whose
/// video is proven the same (equal inner keys) and at least
/// [`SWITCH_BACKUP_ALIVE_PERMILLE`] alive (and clearly ahead), the alt takes
/// over while less than [`WEAK_SWITCH_MAX_DONE_PERMILLE`] of the primary came.
/// A twin backup is left to the article fallback, which takes its articles one
/// for one already.
pub fn weak_primary_switch(f: &WeakSwitchFacts) -> WeakSwitch {
    let weak = f.held_in_fleet
        && !f.primary_held
        && !f.cut
        && f.same_video
        && !f.backup_twin
        && !f.backup_locked
        && !f.extraction_verified
        && f.tried >= PROJECTED_FAILURE_SAMPLE
        && f.projected >= 0
        && f.projected <= WEAK_PRIMARY_PERMILLE
        && f.backup_alive >= SWITCH_BACKUP_ALIVE_PERMILLE
        && f.backup_alive >= f.projected + 50
        && f.done < WEAK_SWITCH_MAX_DONE_PERMILLE;
    if !weak {
        WeakSwitch::Stay
    } else if f.continuable {
        WeakSwitch::ContinueAtFrontier
    } else {
        WeakSwitch::FailOver
    }
}

/// Whether `backup` is proven to hold the video of `nzb`: equal inner keys
/// (size and CRC32/BLAKE2sp from the archive headers,
/// [`crate::twinfields::same_inner_key`]) on both copies. Nothing else: a
/// label recorded against another copy proves nothing about this one.
#[cfg(unix)]
fn backup_same_video(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb: &crate::queuesubsys_host::NzbSnap,
    backup: &crate::queuesubsys_host::NzbSnap,
) -> bool {
    let key = |ptr| host.nzb_get_param(ptr, crate::twinfields::INNER_KEY_PARAM);
    match (key(nzb.ptr), key(backup.ptr)) {
        (Some(a), Some(b)) => {
            crate::twinfields::same_inner_key(&a, &b, crate::twinfields::MIN_KEY_SIZE) == Some(true)
        }
        _ => false,
    }
}

/// Whether `backup` carries any twin label (TwinCheck's `DupeKind=twin`, or
/// the fleet's twin kind): its articles already stand in one for one, so the
/// weak-primary switch leaves it to the article fallback.
#[cfg(unix)]
fn backup_is_twin(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    backup: &crate::queuesubsys_host::NzbSnap,
) -> bool {
    host.nzb_get_param(backup.ptr, b"DupeKind")
        .is_some_and(|k| k.trim_ascii().starts_with(b"twin"))
        || crate::donorkind::DonorKind::from_param(
            host.nzb_get_param(backup.ptr, crate::donorkind::KIND_PARAM).as_deref(),
        ) == crate::donorkind::DonorKind::Twin
}

/// True while a live borrow of download `nzb` is under way, or once a live repair run matched
/// the video of `backup` against the download's own bytes (with no later check finding it
/// different: `postproc::dead_volume_donor_confirmed`) and no label says the backup holds
/// another video: that backup lends. This is the match the repair itself reuses
/// (`streamrepair_coord`: a copy labelled `other` or `DupeVideo=different` never lends
/// unchecked, and a match against an encrypted download is never recorded).
fn borrow_underway_or_video_confirmed(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb_id: i32,
    backup: NzbRef,
    backup_id: i32,
) -> bool {
    let label = |name: &[u8]| host.nzb_get_param(backup, name);
    borrow_underway_or_confirmed_unless_other(
        nzb_id,
        backup_id,
        crate::streamrepair_coord::other_video_label(
            label(b"DupeKind").as_deref(),
            label(crate::dupesearch_coord::VIDEO_PARAM).as_deref(),
        ),
    )
}

/// [`borrow_underway_or_video_confirmed`] with the backup's labels already read:
/// `backup_other_video` is `streamrepair_coord::other_video_label` of them.
fn borrow_underway_or_confirmed_unless_other(
    nzb_id: i32,
    backup_id: i32,
    backup_other_video: bool,
) -> bool {
    crate::postproc::dead_volume_borrow_underway(nzb_id)
        || (!backup_other_video
            && crate::postproc::dead_volume_donor_confirmed(nzb_id, backup_id).is_some())
}

/// Why `backup` cannot carry on the running (or kept) extraction of `nzb`, which failing
/// over to it throws away (failover-continue: wherever it can, the backup lends the rest
/// instead, see [`alt_covers_lost_articles`]). Asked only while an extraction runs.
fn cannot_continue_reason(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    nzb: &crate::queuesubsys_host::NzbSnap,
    backup: &crate::queuesubsys_host::NzbSnap,
) -> std::borrow::Cow<'static, str> {
    use crate::donorkind::DonorKind;
    let kind = |ptr| {
        DonorKind::from_param(host.nzb_get_param(ptr, crate::donorkind::KIND_PARAM).as_deref())
    };
    if let Some(why) = crate::restartlend::refusal(nzb.id, &backup.queued_filename) {
        // zipfast could not restart its decoder near the frontier (no restart point in its
        // coder, say): the reason the restart gave
        return format!("zipfast could not restart its decoder near the frontier ({why})").into();
    }
    if !live_borrowing(opts) {
        "live borrowing is off (it needs DupeArticleFallback=live, DirectUnpack and no RawArticle)".into()
    } else if crate::postproc::dead_volume_donor_cannot_lend(nzb.id, &backup.queued_filename) {
        "its video failed the check against the download's, or it holds the video compressed".into()
    } else if host
        .nzb_get_param(backup.ptr, b"DupeKind")
        .is_some_and(|k| k.trim_ascii() == b"other")
    {
        "TwinCheck found another video in it".into()
    } else if kind(backup.ptr) == DonorKind::Unborrowable {
        "it holds the video compressed (or encrypted with no password), which live repair cannot lend from".into()
    } else if kind(nzb.ptr) == DonorKind::Unborrowable {
        "the download's own archive cannot be borrowed into".into()
    } else if host
        .nzb_get_param(backup.ptr, b"DupeKind")
        .is_some_and(|k| k.trim_ascii().starts_with(b"twin:"))
    {
        "it is a near twin (only some of its files agree), which proves nothing of the video".into()
    } else if kind(backup.ptr) == DonorKind::Unknown && !backup_may_lend_while_extracting(host, backup.ptr) {
        "nothing shows it holds the same video".into()
    } else {
        "its labels do not show it can lend what lies past the frontier".into()
    }
}

/// Logs why the backup a download fails over to cannot continue its running extraction (see
/// [`cannot_continue_reason`]): it starts from its first byte. Nothing is logged without a
/// running extraction (nothing to continue) or without a reason.
fn note_cannot_continue(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    nzb: &crate::queuesubsys_host::NzbSnap,
    backup: &crate::queuesubsys_host::NzbSnap,
) {
    // failing over ends a frontier cut (`frontiercut`): the download fetches its own articles
    // again if it is ever released
    crate::frontiercut::forget(nzb.id);
    crate::streamrepair::forget_live_decompressed(nzb.id);
    if nzb.direct_unpack_status != DirectUnpackStatus::Running {
        crate::restartlend::forget(nzb.id);
        return;
    }
    let why = cannot_continue_reason(host, opts, nzb, backup);
    // the restarts tried for it (and their scratch files) go too, once their refusal is worded
    crate::restartlend::forget(nzb.id);
    let mut msg = b"Backup ".to_vec();
    msg.extend_from_slice(&backup.name);
    msg.extend_from_slice(b" cannot continue the extraction of ");
    msg.extend_from_slice(&nzb.name);
    msg.extend_from_slice(b": ");
    msg.extend_from_slice(why.as_bytes());
    msg.extend_from_slice(b"; failing over starts it from its first byte");
    host.nzb_print_message(
        nzb.ptr,
        crate::queuesubsys_host::MK_INFO,
        &crate::releasename::log_name(&msg),
    );
}

/// True while direct unpack of `nzb` runs and `backup` can feed the rest of it (see
/// [`alt_covers_lost_articles`]): failing over would throw that extraction away, so the lost
/// parts are borrowed from the backup instead, whatever the damage.
fn backup_continues_extraction(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    nzb: &crate::queuesubsys_host::NzbSnap,
    backup: &crate::queuesubsys_host::NzbSnap,
) -> bool {
    if direct_unpack_verified(nzb.direct_unpack_status)
        || crate::postproc::direct_unpack_splice_in_progress_or_placed(nzb.id)
    {
        return true;
    }
    let own_kind = crate::donorkind::DonorKind::from_param(
        host.nzb_get_param(nzb.ptr, crate::donorkind::KIND_PARAM).as_deref(),
    );
    let backup_kind = crate::donorkind::DonorKind::from_param(
        host.nzb_get_param(backup.ptr, crate::donorkind::KIND_PARAM).as_deref(),
    );
    let mismatched = backup_cannot_lend(host, nzb, backup);
    let labelled = backup_may_lend_while_extracting(host, backup.ptr);
    // a primary cut at its frontier (`frontiercut`) has its alt lend the rest while it can
    if nzb.direct_unpack_status == DirectUnpackStatus::Running
        && crate::frontiercut::cut_for(nzb.id) == Some(backup.id)
        && live_borrowing(opts)
        && crate::restartlend::refusal(nzb.id, &backup.queued_filename).is_none()
        && !mismatched
    {
        return true;
    }
    nzb.direct_unpack_status == DirectUnpackStatus::Running
        && (alt_covers_lost_articles(
            true,
            live_borrowing(opts),
            own_kind,
            backup_kind,
            0,
            borrow_underway_or_video_confirmed(host, nzb.id, backup.ptr, backup.id),
            true,
            labelled,
            mismatched,
        ) || splice_covers_lost_articles(
            live_borrowing(opts),
            crate::prepost::splice_possible(opts, nzb),
            own_kind,
            backup_kind,
            nzb.current_success_articles,
            true,
            labelled,
            mismatched,
        ))
}

/// Whether `backup_ptr` carries a label that makes keeping a running extraction for it worth it:
/// a twin TwinCheck proved (`DupeKind=twin`), the same video in another container, another
/// container whose video is not verified yet (`container`; see
/// `donorkind::unknown_kind_is_labelled_alt`), or a compressed copy the fleet intake found the
/// same video (`DupeCopyKind=unborrowable`, `DupeVideo=same`: restarted by `restartlend`)
/// unless TwinCheck labelled it another video (`DupeKind=other`). Not proof of the same video:
/// each borrow checks the video before it lends.
pub(crate) fn backup_may_lend_while_extracting(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    backup_ptr: NzbRef,
) -> bool {
    // A copy TwinCheck proved a twin (`twin`: every par2 file agrees) holds the same files, so
    // the same video: it lends whatever its fleet kind (none for a plain dupe-key copy). A near
    // twin (`twin:N/M`, only some files agree) is not a twin and proves nothing of the video.
    if host
        .nzb_get_param(backup_ptr, b"DupeKind")
        .is_some_and(|k| k.trim_ascii() == b"twin")
    {
        return true;
    }
    let copy_kind = host.nzb_get_param(backup_ptr, crate::donorkind::KIND_PARAM);
    let video = host.nzb_get_param(backup_ptr, crate::dupesearch_coord::VIDEO_PARAM);
    // A copy the fleet intake found the same video (its video read inside both) but holding it
    // compressed lends too: zipfast restarts its decoder near the frontier (`restartlend`),
    // and a refused restart makes it one that cannot lend (`backup_cannot_lend`). TwinCheck
    // without par2 may clear its DupeKind; the intake's verdict stands.
    if copy_kind.as_deref().map(|k| k.trim_ascii()) == Some(b"unborrowable".as_slice())
        && video.as_deref().map(|v| v.trim_ascii()) == Some(b"same".as_slice())
        && host
            .nzb_get_param(backup_ptr, b"DupeKind")
            .is_none_or(|k| k.trim_ascii() != b"other")
    {
        return true;
    }
    crate::donorkind::unknown_kind_is_labelled_alt(
        copy_kind.as_deref(),
        host.nzb_get_param(backup_ptr, b"DupeKind").as_deref(),
        video.as_deref(),
    )
}

/// Articles the coordinator starts at most in one hold of the queue lock ...
const MAX_STARTS_PER_PASS: usize = 64;
/// ... and the time it goes on starting more in one hold (a long queue makes each pick
/// a scan; the API and edits wait for the lock meanwhile).
const MAX_START_PASS_TIME: std::time::Duration = std::time::Duration::from_millis(5);

/// Test hook: `RUSTYGET_TEST_COORD_PASS_DELAY_MS` sleeps that long after each pass of
/// the coordinator loop (outside the queue lock), as a pass slowed by a long queue and
/// lock waits is (6790). The queuebatchstart scenario sets it; unset, it costs one load.
fn test_coord_pass_delay() {
    static DELAY_MS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    let ms = *DELAY_MS.get_or_init(|| {
        std::env::var("RUSTYGET_TEST_COORD_PASS_DELAY_MS")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
    });
    if ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}

/// Test hook: microseconds [`NzbgetRsQueueCoordinator::restart_stragglers_running_for`]
/// sleeps before it takes the queue lock, so a test can end downloads in that gap.
#[cfg(test)]
static STRAGGLER_TEST_PAUSE_US: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
fn straggler_test_pause() {
    let us = STRAGGLER_TEST_PAUSE_US.load(std::sync::atomic::Ordering::SeqCst);
    if us > 0 {
        std::thread::sleep(std::time::Duration::from_micros(us));
    }
}

#[cfg(test)]
thread_local! {
    static STRAGGLER_BEFORE_RESTART_HOOK: std::cell::RefCell<
        Option<Box<dyn FnMut(&crate::articledl::NzbgetRsArticleDownloader)>>,
    > = std::cell::RefCell::new(None);
}

#[cfg(test)]
fn run_straggler_before_restart_hook(ad: &crate::articledl::NzbgetRsArticleDownloader) {
    STRAGGLER_BEFORE_RESTART_HOOK.with(|slot| {
        if let Some(f) = slot.borrow_mut().as_mut() {
            f(ad);
        }
    });
}

/// Set while the download next in line waits for its dead-pick probe's connection (see
/// `dupeprobe::probe_waiting_for_connection`): the queue has work left, so it neither idles
/// nor, in standalone mode, ends with the download unfinished.
static PROBE_HELD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

static KEPT_FOR_BORROWING: std::sync::Mutex<Option<std::collections::HashSet<i32>>> =
    std::sync::Mutex::new(None);
static KEPT_FOR_BORROWING_LOGGED: std::sync::Mutex<Option<std::collections::HashSet<i32>>> =
    std::sync::Mutex::new(None);

/// Clears the keep-for-borrowing marker and its log-once bit for `nzb_id`.
fn clear_kept_for_borrowing(nzb_id: i32) {
    if let Some(g) = KEPT_FOR_BORROWING.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        g.remove(&nzb_id);
    }
    if let Some(g) = KEPT_FOR_BORROWING_LOGGED.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        g.remove(&nzb_id);
    }
}

/// (download, backup) pairs already told they cannot lend (see [`backup_cannot_lend`]).
static TOLD_CANNOT_LEND: std::sync::Mutex<Option<std::collections::HashSet<(i32, i32)>>> =
    std::sync::Mutex::new(None);

/// Forgets that download `nzb_id` was kept for borrowing and what it was told of its backups.
pub(crate) fn forget_kept_for_borrowing(nzb_id: i32) {
    clear_kept_for_borrowing(nzb_id);
    if let Some(g) = TOLD_CANNOT_LEND.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        g.retain(|&(id, _)| id != nzb_id);
    }
    if let Some(g) = UNVERIFIED_KEEP.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        g.retain(|&(id, _), _| id != nzb_id);
    }
}

/// A download kept to borrow from a backup whose video is not verified yet waits this long
/// (seconds) for a borrow to land before it fails over instead (soak r0012: a `container`
/// backup kept its primary 43 minutes while every article of it failed on every server and
/// nothing was ever borrowed).
pub const UNVERIFIED_KEEP_SECS: i64 = 60;
/// A borrow under way from such a backup, which is not known gone from the servers, holds the
/// keep at most this long (seconds) from the keep or the last article borrowed: the first live
/// run probes the backup, maps it and fetches a whole volume before its video check is
/// recorded, which takes longer than [`UNVERIFIED_KEEP_SECS`] on a slow line.
pub const UNVERIFIED_KEEP_BORROWING_SECS: i64 = 600;

/// (download, backup) kept on a backup whose video is not verified: since when, and the
/// download's borrowed articles then (see [`unverified_keep_open`]).
static UNVERIFIED_KEEP: std::sync::Mutex<Option<std::collections::HashMap<(i32, i32), (i64, i64, i32)>>> =
    std::sync::Mutex::new(None);

/// Whether `backup` is proven to hold the video of download `nzb`: a proven twin, an alt
/// (the intake read the video inside both, or a live borrow matched its video bytes through
/// the payload map), or a dead-volume borrow whose video check passed. A near twin
/// (`twin:N/M`) or a `container` (another container, video not verified yet) is not.
fn lender_verified(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb: &crate::queuesubsys_host::NzbSnap,
    backup: &crate::queuesubsys_host::NzbSnap,
) -> bool {
    let nzb_id = nzb.id;
    let video_same = |ptr| {
        host.nzb_get_param(ptr, crate::dupesearch_coord::VIDEO_PARAM)
            .is_some_and(|v| v.trim_ascii() == b"same")
    };
    let kind = host.nzb_get_param(backup.ptr, b"DupeKind");
    let kind = kind.as_deref().map(|k| k.trim_ascii());
    if kind == Some(b"other".as_slice()) {
        return false;
    }
    kind == Some(b"twin".as_slice())
        || kind == Some(b"alt".as_slice())
        // the intake read the video inside both: each matched the fleet's sampled payload
        || (video_same(backup.ptr) && video_same(nzb.ptr))
        || host
            .nzb_get_param(backup.ptr, crate::twin::LIVE_VIDEO_PARAM)
            .is_some_and(|v| v.trim_ascii() == crate::twin::live_video_value(nzb_id).as_slice())
        || crate::postproc::dead_volume_donor_confirmed(nzb_id, backup.id).is_some()
}

/// Whether held copy `backup` carries on the running extraction of `nzb` at once: its video is
/// proven the same ([`lender_verified`]), it lends by range (a twin, or stored, or stored and
/// encrypted with the password its nzb carries) and no check or restart refused it. The fleet
/// picks such a copy first while an extraction runs (`fleethold::next_held_host`).
#[cfg(unix)]
pub(crate) fn proven_range_lender(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb: &crate::queuesubsys_host::NzbSnap,
    backup: &crate::queuesubsys_host::NzbSnap,
) -> bool {
    use crate::donorkind::DonorKind;
    // (a proven twin only: a near twin, `twin:N/M`, proves nothing of the video)
    let by_range = host
        .nzb_get_param(backup.ptr, b"DupeKind")
        .is_some_and(|k| k.trim_ascii() == b"twin")
        || matches!(
            DonorKind::from_param(host.nzb_get_param(backup.ptr, crate::donorkind::KIND_PARAM).as_deref()),
            DonorKind::Twin | DonorKind::Borrowable | DonorKind::EncryptedBorrowable
        );
    by_range
        && !crate::dupecoord::locked_host(host, backup.ptr)
        && !crate::postproc::dead_volume_donor_cannot_lend(nzb.id, &backup.queued_filename)
        && crate::restartlend::refusal(nzb.id, &backup.queued_filename).is_none()
        && lender_verified(host, nzb, backup)
}

/// Whether download `nzb_id`, kept on `backup_id` whose video is not verified, may stay kept
/// at `now` with `recovered` articles borrowed, `borrowing` (a dead-volume borrow under way)
/// and `gone` (the backup's articles are gone from every server,
/// `postproc::dead_volume_donor_gone`). An article borrowed since the last look starts the wait
/// again. A borrow under way from a backup not known gone holds it up to
/// [`UNVERIFIED_KEEP_BORROWING_SECS`] from the keep or the last article borrowed (one that lands
/// verifies the backup, [`lender_verified`]); otherwise it stays [`UNVERIFIED_KEEP_SECS`].
/// Time, not failed articles, bounds it: a dead volume fails its articles in a row within a
/// second at line speed.
fn unverified_keep_open(
    nzb_id: i32,
    backup_id: i32,
    now: i64,
    recovered: i32,
    borrowing: bool,
    gone: bool,
) -> bool {
    let mut g = UNVERIFIED_KEEP.lock().unwrap_or_else(|e| e.into_inner());
    let map = g.get_or_insert_with(Default::default);
    // a keep on another backup is over: the live repair asks only the backup kept on now
    // (`unverified_keep_backup`)
    map.retain(|&(id, b), _| id != nzb_id || b == backup_id);
    // (last seen lending or borrowing, last article landed or the keep, articles then)
    let e = map.entry((nzb_id, backup_id)).or_insert((now, now, recovered));
    if recovered > e.2 {
        *e = (now, now, recovered);
        return true;
    }
    if borrowing && !gone && now - e.1 < UNVERIFIED_KEEP_BORROWING_SECS {
        e.0 = now;
        return true;
    }
    now - e.0 < UNVERIFIED_KEEP_SECS
}

/// The backup download `nzb_id` is kept on while its video is not verified (an open
/// [`unverified_keep_open`] wait), if any. The live repair asks it right after the twins and the
/// copies labelled the same video (`streamrepair_coord::donor_rank`): the wait ends when it
/// lends nothing, so it must be asked (soak r0042, r0045 and r0048: the
/// repair spent the whole wait on other copies, never reached the backup and the primary
/// failed over, its extraction and downloaded bytes thrown away).
pub(crate) fn unverified_keep_backup(nzb_id: i32) -> Option<i32> {
    UNVERIFIED_KEEP
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()?
        .keys()
        .find(|&&(id, _)| id == nzb_id)
        .map(|&(_, backup)| backup)
}

/// Forgets every unverified keep of download `nzb_id`: its backup is verified now, or cannot
/// carry the extraction on.
fn end_unverified_keeps_of(nzb_id: i32) {
    if let Some(g) = UNVERIFIED_KEEP.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        g.retain(|&(id, _), _| id != nzb_id);
    }
}

/// Forgets the unverified keep of download `nzb_id` on `backup_id`: it ended, or the backup
/// stopped being a lender, so a later keep starts its wait afresh.
fn end_unverified_keep(nzb_id: i32, backup_id: i32) {
    if let Some(g) = UNVERIFIED_KEEP.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        g.remove(&(nzb_id, backup_id));
    }
}

/// Marks download `nzb_id` kept for borrowing without suppressing the "Keeping" log line.
fn mark_kept_for_borrowing(nzb_id: i32) {
    let mut g = KEPT_FOR_BORROWING.lock().unwrap_or_else(|e| e.into_inner());
    g.get_or_insert_with(Default::default).insert(nzb_id);
}

/// Logs "keeping for borrowing" once per download and ensures it is marked kept.
fn note_kept_for_borrowing(nzb_id: i32) -> bool {
    mark_kept_for_borrowing(nzb_id);
    let mut g = KEPT_FOR_BORROWING_LOGGED.lock().unwrap_or_else(|e| e.into_inner());
    g.get_or_insert_with(Default::default).insert(nzb_id)
}

/// True while download `nzb_id` is kept to borrow its lost parts (see
/// [`note_kept_for_borrowing`]).
pub(crate) fn was_kept_for_borrowing(nzb_id: i32) -> bool {
    KEPT_FOR_BORROWING
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .is_some_and(|g| g.contains(&nzb_id))
}

/// What [`weak_primary_switch`] decides on for download `nzb` and its best backup, with the
/// dead-download check's `tried` articles and `projected` health.
#[cfg(unix)]
fn weak_switch_facts(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    nzb: &crate::queuesubsys_host::NzbSnap,
    backup_nzb: &crate::queuesubsys_host::NzbSnap,
    tried: i32,
    projected: i32,
) -> WeakSwitchFacts {
    WeakSwitchFacts {
        held_in_fleet: crate::fleethold::holds_in_queue(host, nzb)
            && crate::fleethold::is_held(host, backup_nzb.ptr)
            && backup_nzb.dupe_key.eq_ignore_ascii_case(&nzb.dupe_key),
        tried,
        projected,
        backup_alive: backup_alive_permille(host, backup_nzb.ptr),
        same_video: backup_same_video(host, nzb, backup_nzb),
        backup_twin: backup_is_twin(host, backup_nzb),
        primary_held: crate::fleethold::is_held(host, nzb.ptr),
        backup_locked: crate::dupecoord::locked_host(host, backup_nzb.ptr),
        done: data_done_permille(nzb),
        extraction_verified: direct_unpack_verified(nzb.direct_unpack_status),
        // (a cut is kept only for the alt it was made for: another copy the failover order
        // picks later was never proven to hold the video)
        continuable: nzb.direct_unpack_status == DirectUnpackStatus::Running
            && crate::frontiercut::cut_for(nzb.id).is_none_or(|alt| alt == backup_nzb.id)
            && live_borrowing(opts)
            && !crate::postproc::dead_volume_donor_cannot_lend(nzb.id, &backup_nzb.queued_filename)
            && crate::restartlend::refusal(nzb.id, &backup_nzb.queued_filename).is_none(),
        cut: crate::frontiercut::is_cut(nzb.id),
    }
}

/// A download the dead-download check leaves alone: not an nzb, already being removed or parked,
/// or one whose direct unpack already finished and verified. Failing that one over (on projected
/// health, as nest3v on 6790 did 1 s after its verified extraction) only downloads and extracts
/// the release again.
fn dead_check_skipped(nzb: &crate::queuesubsys_host::NzbSnap) -> bool {
    nzb.kind != crate::queuesubsys_host::NK_NZB
        || nzb.deleting
        || nzb.parking
        || nzb.delete_status != DeleteStatus::None
        || direct_unpack_verified(nzb.direct_unpack_status)
        || crate::postproc::direct_unpack_splice_in_progress_or_placed(nzb.id)
}

/// Direct unpack finished and verified the extraction.
fn direct_unpack_verified(status: DirectUnpackStatus) -> bool {
    status == DirectUnpackStatus::Success
}

/// True when the live dead-volume borrow of download `nzb` found the video of `backup`
/// to differ and no other donor lends the dead volumes (see
/// `postproc::dead_volume_donor_cannot_lend`). Says so once.
fn backup_cannot_lend(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb: &crate::queuesubsys_host::NzbSnap,
    backup: &crate::queuesubsys_host::NzbSnap,
) -> bool {
    if !crate::postproc::dead_volume_donor_cannot_lend(nzb.id, &backup.queued_filename)
        && crate::restartlend::refusal(nzb.id, &backup.queued_filename).is_none()
    {
        return false;
    }
    let was_kept = was_kept_for_borrowing(nzb.id);
    let first = TOLD_CANNOT_LEND
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(Default::default)
        .insert((nzb.id, backup.id));
    if first {
        let mut msg = if was_kept { b"No longer keeping ".to_vec() } else { b"Not keeping ".to_vec() };
        msg.extend_from_slice(&nzb.name);
        msg.extend_from_slice(b" for borrowing: duplicate ");
        msg.extend_from_slice(&backup.name);
        match crate::restartlend::refusal(nzb.id, &backup.queued_filename) {
            // its video is compressed and zipfast found no restart near the frontier: no word
            // on whether it is the same video
            Some(why) => msg.extend_from_slice(
                format!(" cannot lend its dead volumes: zipfast could not restart its decoder near the frontier ({why})")
                    .as_bytes(),
            ),
            None if crate::postproc::dead_volume_donor_gone(nzb.id, &backup.queued_filename) => msg
                .extend_from_slice(
                    format!(
                        " cannot lend its dead volumes (in {} borrow attempts none of its sampled articles existed on any server)",
                        crate::postproc::DEAD_VOLUME_DONOR_MISMATCH_RUNS
                    )
                    .as_bytes(),
                ),
            None => msg.extend_from_slice(
                format!(
                    " cannot lend its dead volumes (in {} borrow attempts the video inside did not match, or was compressed, which live repair cannot lend from)",
                    crate::postproc::DEAD_VOLUME_DONOR_MISMATCH_RUNS
                )
                .as_bytes(),
            ),
        }
        host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_WARNING, &msg);
    }
    true
}

/// `QueueCoordinator::SideFile` (`QueueCoordinator.cpp`).
pub fn is_side_file(filename: &[u8], ext_cleanup_disk: &[u8]) -> bool {
    let Some(dot_pos) = filename.iter().rposition(|&b| b == b'.') else {
        return false;
    };
    let extension = &filename[dot_pos..];
    const BUILTIN_SIDES: &[&[u8]] = &[
        b".nfo", b".sfv", b".txt", b".url", b".srr", b".srs", b".nzb", b".jpg", b".jpeg", b".png",
    ];
    for &side in BUILTIN_SIDES {
        if strcasecmp_bytes(extension, side) {
            return true;
        }
    }
    for token in ext_cleanup_disk.split(|&b| b == b',' || b == b';' || b == b' ') {
        if token.is_empty() {
            continue;
        }
        if strcasecmp_bytes(extension, token) && !strcasecmp_bytes(token, b".par2") {
            return true;
        }
    }
    false
}

/// `QueueCoordinator::ResetHangingDownloads` (`QueueCoordinator.cpp`).
#[inline]
pub fn is_hanging_download(
    now: i64,
    last_update: i64,
    article_timeout: i32,
    is_running: bool,
) -> bool {
    is_running && article_timeout > 0 && (now - last_update) > (article_timeout as i64) + 1
}

/// Tie-breaking comparison for duplicate file sizes and indices (`QueueCoordinator::CheckDupeFileInfos`).
#[inline]
pub fn is_smaller_dupe_file(size1: i64, idx1: i32, size2: i64, idx2: i32) -> bool {
    size1 < size2 || (size1 == size2 && idx2 < idx1)
}

/// Identifies indices of files in `filenames` (`0..filenames.len()`) whose filename
/// appears exactly twice and which lose the size/index tie-breaker
/// (`QueueCoordinator::CheckDupeFileInfos` in `daemon/queue/QueueCoordinator.cpp`).
pub fn find_dupe_file_indices(
    filenames: &[&[u8]],
    sizes: &[i64],
    out_dupe_indices: &mut [usize],
) -> usize {
    let n = filenames.len().min(sizes.len());
    let mut by_name: std::collections::HashMap<&[u8], Vec<(i32, usize)>> =
        std::collections::HashMap::with_capacity(n);
    for (idx, &name) in filenames.iter().enumerate().take(n) {
        by_name
            .entry(name)
            .or_default()
            .push(((idx + 1) as i32, idx));
    }
    let mut written = 0usize;
    for (idx, &name) in filenames.iter().enumerate().take(n) {
        let Some(same) = by_name.get(name) else {
            continue;
        };
        if same.len() != 2 {
            continue;
        }
        let (self_pos, self_idx) = if same[0].1 == idx { same[0] } else { same[1] };
        let (other_pos, other_idx) = if same[0].1 == idx { same[1] } else { same[0] };
        if is_smaller_dupe_file(sizes[self_idx], self_pos, sizes[other_idx], other_pos)
            && written < out_dupe_indices.len()
        {
            out_dupe_indices[written] = idx;
            written += 1;
        }
    }
    written
}

/// Computes `(posted_min_ago, start_in_min)` for the `PropagationDelay` log message in `QueueCoordinator::GetNextArticle`.
#[inline]
pub fn calc_propagation_wait_log_mins(
    file_time: i64,
    propagation_delay: i32,
    cur_date: i64,
) -> (i32, i32) {
    let wait_sec = (file_time as i32)
        .wrapping_add(propagation_delay)
        .wrapping_sub(cur_date as i32);
    let posted_min = (cur_date.wrapping_sub(file_time) as i32) / 60;
    let start_min = (wait_sec / 60).wrapping_add(1);
    (posted_min, start_min)
}

/// The counters a finished article whose bytes were lost (`articles_uncommitted`) changes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LostArticleCounters {
    pub file_success_size: i64,
    pub file_success_articles: i32,
    pub file_failed_size: i64,
    pub file_failed_articles: i32,
    pub file_remaining_size: i64,
    pub file_completed_articles: i32,
    pub nzb_success_size: i64,
    pub nzb_success_articles: i32,
    pub nzb_par_success_size: i64,
    pub nzb_failed_size: i64,
    pub nzb_failed_articles: i32,
    pub nzb_par_failed_size: i64,
    pub nzb_remaining_size: i64,
    pub nzb_paused_size: i64,
}

/// What becomes of a finished article whose cached bytes could not be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LostArticle {
    /// Back to not downloaded: the queue fetches it again (once the disk has room: the
    /// `DiskSpace` pause holds downloading meanwhile).
    Refetch,
    /// Counted as failed (a hole par2 or a duplicate fills): the file's completion is already
    /// decided (every article has its result), or the article was lost too often.
    Fail,
}

/// How often one article may be lost and fetched again before it counts as failed: a disk
/// that fails every write (DiskSpace=0 on a full disk) must not download it forever.
pub const MAX_LOST_REFETCHES: u32 = 3;

/// The fate of a lost article: `completed`/`total` its file's counts (the lost article still
/// among the completed), `refetches` how often it was fetched again already, `open` whether
/// the file still downloads (not deleted, not cut over to a donor: the pick never hands out
/// articles of such a file, so a reset one would wait forever).
pub fn lost_article_fate(completed: i32, total: i32, refetches: u32, open: bool) -> LostArticle {
    if !open || completed >= total || refetches >= MAX_LOST_REFETCHES {
        LostArticle::Fail
    } else {
        LostArticle::Refetch
    }
}

/// Takes a lost finished article of `size` bytes out of the success counters, and puts it
/// back to remaining (`Refetch`; to paused as well when its file is paused) or into the
/// failed counters (`Fail`).
pub fn apply_lost_article(
    c: &mut LostArticleCounters,
    size: i32,
    par_file: bool,
    file_paused: bool,
    fate: LostArticle,
) {
    let size = i64::from(size.max(0));
    c.file_success_size = (c.file_success_size - size).max(0);
    c.file_success_articles = (c.file_success_articles - 1).max(0);
    c.nzb_success_size = (c.nzb_success_size - size).max(0);
    c.nzb_success_articles = (c.nzb_success_articles - 1).max(0);
    if par_file {
        c.nzb_par_success_size = (c.nzb_par_success_size - size).max(0);
    }
    match fate {
        LostArticle::Refetch => {
            c.file_remaining_size += size;
            c.nzb_remaining_size += size;
            if file_paused {
                c.nzb_paused_size += size;
            }
            c.file_completed_articles = (c.file_completed_articles - 1).max(0);
        }
        LostArticle::Fail => {
            c.file_failed_size += size;
            c.file_failed_articles += 1;
            c.nzb_failed_size += size;
            c.nzb_failed_articles += 1;
            if par_file {
                c.nzb_par_failed_size += size;
            }
        }
    }
}

/// How often each lost article (by download id, file id and part number) was fetched again.
/// Bounded: cleared when it grows past `LOST_REFETCH_TRACKED`.
static LOST_REFETCHES: std::sync::Mutex<Option<std::collections::HashMap<(i32, i32, i32), u32>>> =
    std::sync::Mutex::new(None);
const LOST_REFETCH_TRACKED: usize = 65536;

/// Article `part` of file `file_id` (download `nzb_id`) came whole from its server but could not
/// be written into its file (a full disk; DirectWrite, no cache): true while it may be fetched
/// again, counted with the cache's lost articles ([`MAX_LOST_REFETCHES`] times at most, so a
/// disk that fails every write never downloads it forever); false once it counts as failed.
pub(crate) fn local_write_refetch(nzb_id: i32, file_id: i32, part: i32) -> bool {
    let mut g = LOST_REFETCHES.lock().unwrap_or_else(|e| e.into_inner());
    let map = g.get_or_insert_with(Default::default);
    if map.len() >= LOST_REFETCH_TRACKED {
        map.clear();
    }
    let key = (nzb_id, file_id, part);
    let n = map.entry(key).or_insert(0);
    if *n < MAX_LOST_REFETCHES {
        *n += 1;
        true
    } else {
        map.remove(&key);
        false
    }
}

/// Articles of file `file_id` that the cache flush counted as finished but could not write
/// (a full disk, an I/O error; `article_ptrs`): their bytes are gone, so each goes back to
/// the queue to be downloaded again, or, when that is no longer possible, counts as failed.
/// Never leaves a hole counted as downloaded.
///
/// The caller still holds the cache flush lock (not the file's busy mark), and the flush left
/// these articles in the file's cached count: a completion of this file that starts meanwhile
/// sees cached articles, waits for the flush lock and so reads the articles' new status, never
/// the finished one of bytes that are not on disk. The cached count is taken down here. Takes
/// the queue lock. A file that left the queue (deleted) needs nothing. Returns how many
/// articles were handed back (fetched again, failed).
#[cfg(unix)]
pub(crate) fn articles_uncommitted(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    file_id: i32,
    article_ptrs: &[usize],
) -> (u32, u32) {
    use crate::queuesubsys_host as h;
    host.with_locked_queue(|dq_ptr| {
        // By file id across the queue: a split or merge may have moved the file to another job.
        let Some(file_ptr) = (0..host.queue_len(dq_ptr))
            .map(|i| host.queue_at(dq_ptr, i))
            .flat_map(|n| (0..host.nzb_file_len(n)).map(move |j| host.nzb_file_at(n, j)))
            .find(|&f| host.file_snap(f).id == file_id)
        else {
            return (0, 0);
        };
        let mut refetched = 0u32;
        let mut failed = 0u32;
        for &art_ptr in article_ptrs {
            let Some((_, art)) = host.file_find_article(file_ptr, art_ptr) else {
                continue;
            };
            if art.status != h::AI_FINISHED {
                continue;
            }
            let file = host.file_snap(file_ptr);
            let nzb = host.nzb_snap(file.nzb_ptr, false);
            let open = !file.deleted && !file.dupe_deleted && !file.dupe_cutover;
            let key = (nzb.id, file_id, art.part_number);
            let fate = {
                let mut g = LOST_REFETCHES.lock().unwrap_or_else(|e| e.into_inner());
                let map = g.get_or_insert_with(Default::default);
                if map.len() >= LOST_REFETCH_TRACKED {
                    map.clear();
                }
                let n = map.entry(key).or_insert(0);
                let fate =
                    lost_article_fate(file.completed_articles, file.articles_len as i32, *n, open);
                if fate == LostArticle::Refetch {
                    *n += 1;
                } else {
                    map.remove(&key);
                }
                fate
            };
            let mut c = LostArticleCounters {
                file_success_size: file.success_size,
                file_success_articles: file.success_articles,
                file_failed_size: file.failed_size,
                file_failed_articles: file.failed_articles,
                file_remaining_size: file.remaining_size,
                file_completed_articles: file.completed_articles,
                nzb_success_size: nzb.current_success_size,
                nzb_success_articles: nzb.current_success_articles,
                nzb_par_success_size: nzb.par_current_success_size,
                nzb_failed_size: nzb.current_failed_size,
                nzb_failed_articles: nzb.current_failed_articles,
                nzb_par_failed_size: nzb.par_current_failed_size,
                nzb_remaining_size: nzb.remaining_size,
                nzb_paused_size: nzb.paused_size,
            };
            apply_lost_article(&mut c, art.size, file.par_file, file.paused, fate);
            // As `count_as_failed`: a lost article no longer backs a live repair source claim,
            // and a borrowed one no longer counts as recovered. A borrowed article keeps its
            // donor's message id: donors lend one for one only as proven twins, so fetching it
            // again from there gives the same bytes.
            host.invalidate_source_replacement(file_ptr, art.ptr);
            if !art.dupe_proactive
                && !art.dupe_original_message_id.is_empty()
                && art.message_id != art.dupe_original_message_id
            {
                host.file_set_int(
                    file_ptr,
                    h::FILE_INT_DUPE_RECOVERED_ARTICLES,
                    file.dupe_recovered_articles.saturating_sub(1).max(0),
                );
                host.nzb_set_int(
                    nzb.ptr,
                    h::NZB_INT_DUPE_RECOVERED_ARTICLES,
                    nzb.dupe_recovered_articles.saturating_sub(1).max(0),
                );
                if file.par_file {
                    note_dupe_par_article(host, nzb.ptr, file_id, false);
                }
            }
            match fate {
                LostArticle::Refetch => {
                    host.article_edit(art.ptr, crate::qarticle::ArticleEdit::ResetForRetry);
                    refetched += 1;
                }
                LostArticle::Fail => {
                    host.article_edit(art.ptr, crate::qarticle::ArticleEdit::Status(h::AI_FAILED));
                    failed += 1;
                }
            }
            host.file_set_i64(file_ptr, h::FILE_I64_SUCCESS_SIZE, c.file_success_size);
            host.file_set_int(file_ptr, h::FILE_INT_SUCCESS_ARTICLES, c.file_success_articles);
            host.file_set_i64(file_ptr, h::FILE_I64_FAILED_SIZE, c.file_failed_size);
            host.file_set_int(file_ptr, h::FILE_INT_FAILED_ARTICLES, c.file_failed_articles);
            host.file_set_i64(file_ptr, h::FILE_I64_REMAINING_SIZE, c.file_remaining_size);
            host.file_set_int(file_ptr, h::FILE_INT_COMPLETED_ARTICLES, c.file_completed_articles);
            host.file_set_int(file_ptr, h::FILE_INT_PARTIAL_CHANGED, 1);
            host.nzb_set_i64(nzb.ptr, h::NZB_I64_CUR_SUCCESS_SIZE, c.nzb_success_size);
            host.nzb_set_int(nzb.ptr, h::NZB_INT_CUR_SUCCESS_ARTICLES, c.nzb_success_articles);
            host.nzb_set_i64(nzb.ptr, h::NZB_I64_PAR_CUR_SUCCESS_SIZE, c.nzb_par_success_size);
            host.nzb_set_i64(nzb.ptr, h::NZB_I64_CUR_FAILED_SIZE, c.nzb_failed_size);
            host.nzb_set_int(nzb.ptr, h::NZB_INT_CUR_FAILED_ARTICLES, c.nzb_failed_articles);
            host.nzb_set_i64(nzb.ptr, h::NZB_I64_PAR_CUR_FAILED_SIZE, c.nzb_par_failed_size);
            host.nzb_set_i64(nzb.ptr, h::NZB_I64_REMAINING_SIZE, c.nzb_remaining_size);
            host.nzb_set_i64(nzb.ptr, h::NZB_I64_PAUSED_SIZE, c.nzb_paused_size);
        }
        // Only now, every lost article reset or failed: a completion that reads the cached
        // count without the queue lock must not see it drop while one is still finished.
        let cached = host.file_snap(file_ptr).cached_articles;
        let lost_count = i32::try_from(article_ptrs.len()).unwrap_or(i32::MAX);
        host.file_set_int(
            file_ptr,
            h::FILE_INT_CACHED_ARTICLES,
            cached.saturating_sub(lost_count).max(0),
        );
        if refetched + failed > 0 {
            let file = host.file_snap(file_ptr);
            let mut msg = file.filename.clone();
            msg.extend_from_slice(
                format!(
                    ": {} article(s) could not be written and will be downloaded again, {} counted as failed",
                    refetched, failed
                )
                .as_bytes(),
            );
            host.nzb_print_message(file.nzb_ptr, h::MK_WARNING, &msg);
            host.dq_save_changed(dq_ptr);
        }
        (refetched, failed)
    })
}

/// Applies article completion success counters to file and NZB counters in `QueueCoordinator::ArticleCompleted`.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn apply_success_article_counters(
    article_size: i64,
    is_par_file: bool,
    file_success_size: i64,
    nzb_cur_success_size: i64,
    nzb_par_cur_success_size: i64,
    file_success_articles: i32,
    nzb_cur_success_articles: i32,
) -> (i64, i64, i64, i32, i32) {
    let par_add = if is_par_file { article_size } else { 0 };
    (
        file_success_size.wrapping_add(article_size),
        nzb_cur_success_size.wrapping_add(article_size),
        nzb_par_cur_success_size.wrapping_add(par_add),
        file_success_articles.wrapping_add(1),
        nzb_cur_success_articles.wrapping_add(1),
    )
}

/// Updates the file and NZB failed-article counters in `QueueCoordinator::ArticleCompleted`.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn apply_failed_article_counters(
    part_number: i32,
    par_file: i32,
    article_size: i32,
    dupe_failed_run: i32,
    file_failed_size: i64,
    nzb_cur_failed_size: i64,
    nzb_par_cur_failed_size: i64,
    file_failed_articles: i32,
    nzb_cur_failed_articles: i32,
) -> (i32, i64, i64, i64, i32, i32) {
    let next_dupe_failed_run = if part_number != 1 && par_file == 0 {
        dupe_failed_run.wrapping_add(1)
    } else {
        dupe_failed_run
    };
    let size64 = article_size as i64;
    let next_file_failed_size = file_failed_size.wrapping_add(size64);
    let next_nzb_cur_failed_size = nzb_cur_failed_size.wrapping_add(size64);
    let next_nzb_par_cur_failed_size =
        nzb_par_cur_failed_size.wrapping_add(if par_file != 0 { size64 } else { 0 });
    let next_file_failed_articles = file_failed_articles.wrapping_add(1);
    let next_nzb_cur_failed_articles = nzb_cur_failed_articles.wrapping_add(1);
    (
        next_dupe_failed_run,
        next_file_failed_size,
        next_nzb_cur_failed_size,
        next_nzb_par_cur_failed_size,
        next_file_failed_articles,
        next_nzb_cur_failed_articles,
    )
}

/// Selects the duplicate donor ID for a completed article in `QueueCoordinator::ArticleCompleted`.
#[inline]
pub fn select_dupe_donor_id(
    dupe_fallback_round: i32,
    donors: &[i32],
    msg_id: &[u8],
    orig_msg_id: &[u8],
) -> i32 {
    let source = dupe_fallback_round.wrapping_sub(1);
    if source >= 0 && (source as usize) < donors.len() && msg_id != orig_msg_id {
        donors[source as usize]
    } else {
        0
    }
}

/// Evaluates whether a finished article counts as a proven duplicate recovery and whether `DupeCutover` should be triggered.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn eval_dupe_recovery_and_cutover(
    dupe_fallback_round: i32,
    dupe_proactive: bool,
    msg_id: &[u8],
    orig_msg_id: &[u8],
    cur_file_recovered: i32,
    cur_nzb_recovered: i32,
    dupe_cutover: bool,
    cutover_threshold: i32,
) -> (bool, i32, i32, bool) {
    let recovered = dupe_fallback_round > 0
        && !dupe_proactive
        && !orig_msg_id.is_empty()
        && msg_id != orig_msg_id;
    if !recovered {
        return (false, cur_file_recovered, cur_nzb_recovered, false);
    }
    let next_file_rec = cur_file_recovered.wrapping_add(1);
    let next_nzb_rec = cur_nzb_recovered.wrapping_add(1);
    let trigger_cutover = !dupe_cutover && next_file_rec >= cutover_threshold;
    (true, next_file_rec, next_nzb_rec, trigger_cutover)
}

/// Advances remaining sizes and completed article count when an article finishes without retry in `QueueCoordinator::ArticleCompleted`.
#[inline]
pub fn advance_article_completion_counters(
    rem_file_size: i64,
    rem_nzb_size: i64,
    paused_size: i64,
    article_size: i32,
    is_paused: bool,
    completed_articles: i32,
    total_articles: i32,
) -> (i64, i64, i64, i32, bool) {
    let sz = i64::from(article_size);
    let new_rem_file = rem_file_size.wrapping_sub(sz);
    let new_rem_nzb = rem_nzb_size.wrapping_sub(sz);
    let new_paused = if is_paused {
        paused_size.wrapping_sub(sz)
    } else {
        paused_size
    };
    let new_completed = completed_articles.wrapping_add(1);
    let file_completed = total_articles == new_completed;
    (
        new_rem_file,
        new_rem_nzb,
        new_paused,
        new_completed,
        file_completed,
    )
}

/// Evaluates `(file_completed, complete_file_parts)` after health and dead-download checks in `QueueCoordinator::ArticleCompleted`.
#[inline]
pub fn eval_file_completion_and_assembly(
    file_completed: bool,
    parking: bool,
    active_downloads: i32,
    dupe_deleted: bool,
    file_deleted: bool,
    finished_before_cancel: bool,
) -> (bool, bool) {
    let fc = if parking && active_downloads == 1 && !dupe_deleted {
        true
    } else {
        file_completed
    };
    let complete_parts = fc && (!file_deleted || parking || finished_before_cancel);
    (fc, complete_parts)
}

/// Applies counter adjustments when `CompleteFileParts()` fails in `QueueCoordinator::ArticleCompleted`.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn apply_assembly_failure_counters(
    success_articles: i32,
    success_size: i64,
    is_par_file: bool,
    inout_file_failed_articles: &mut i32,
    inout_file_failed_size: &mut i64,
    inout_nzb_cur_failed_articles: &mut i32,
    inout_nzb_cur_success_articles: &mut i32,
    inout_nzb_cur_failed_size: &mut i64,
    inout_nzb_cur_success_size: &mut i64,
    inout_nzb_par_cur_failed_size: &mut i64,
    inout_nzb_par_cur_success_size: &mut i64,
) {
    *inout_file_failed_articles = inout_file_failed_articles.wrapping_add(success_articles);
    *inout_file_failed_size = inout_file_failed_size.wrapping_add(success_size);
    *inout_nzb_cur_failed_articles = inout_nzb_cur_failed_articles.wrapping_add(success_articles);
    *inout_nzb_cur_success_articles = inout_nzb_cur_success_articles
        .wrapping_sub(success_articles)
        .max(0);
    *inout_nzb_cur_failed_size = inout_nzb_cur_failed_size.wrapping_add(success_size);
    *inout_nzb_cur_success_size = inout_nzb_cur_success_size.wrapping_sub(success_size).max(0);
    if is_par_file {
        *inout_nzb_par_cur_failed_size = inout_nzb_par_cur_failed_size.wrapping_add(success_size);
        *inout_nzb_par_cur_success_size = inout_nzb_par_cur_success_size
            .wrapping_sub(success_size)
            .max(0);
    }
}

/// Deduplicates, sorts, and formats a comma-separated list of donor IDs (`QueueCoordinator::RejectBorrowedArticles`).
pub fn format_donor_id_list(donor_ids: &[i32]) -> (Vec<i32>, Vec<u8>) {
    let mut unique: Vec<i32> = donor_ids.to_vec();
    unique.sort_unstable();
    unique.dedup();
    let mut out = String::new();
    for (i, id) in unique.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&id.to_string());
    }
    (unique, out.into_bytes())
}

/// Evaluates `(delete_data, save_partial)` flags for `DiskState` operations in `QueueCoordinator::DeleteFileInfo`.
#[inline]
pub fn eval_delete_file_diskstate_flags(
    file_status: i32,
    cf_success: i32,
    cf_partial: i32,
    file_deleted: i32,
    parking: i32,
    completed: i32,
) -> (bool, bool) {
    let delete_data = file_status == cf_success || (file_deleted != 0 && parking == 0);
    let save_partial = file_status == cf_partial && (completed != 0 || parking != 0);
    (delete_data, save_partial)
}

/// Demotes a finished article's counters back to failed in `QueueCoordinator::CountAsFailed`.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn demote_article_counters(
    article_size: i32,
    is_par_file: bool,
    dupe_proactive: bool,
    msg_id: &[u8],
    orig_msg_id: &[u8],
    inout_file_success_size: &mut i64,
    inout_file_failed_size: &mut i64,
    inout_file_success_articles: &mut i32,
    inout_file_failed_articles: &mut i32,
    inout_nzb_cur_success_size: &mut i64,
    inout_nzb_cur_failed_size: &mut i64,
    inout_nzb_par_cur_success_size: &mut i64,
    inout_nzb_par_cur_failed_size: &mut i64,
    inout_nzb_cur_success_articles: &mut i32,
    inout_nzb_cur_failed_articles: &mut i32,
    inout_file_dupe_recovered: &mut i32,
    inout_nzb_dupe_recovered: &mut i32,
) {
    let sz = i64::from(article_size);
    *inout_file_success_size = inout_file_success_size.wrapping_sub(sz);
    *inout_file_failed_size = inout_file_failed_size.wrapping_add(sz);
    *inout_file_success_articles = inout_file_success_articles.wrapping_sub(1);
    *inout_file_failed_articles = inout_file_failed_articles.wrapping_add(1);
    *inout_nzb_cur_success_size = inout_nzb_cur_success_size.wrapping_sub(sz);
    *inout_nzb_cur_failed_size = inout_nzb_cur_failed_size.wrapping_add(sz);
    if is_par_file {
        *inout_nzb_par_cur_success_size = inout_nzb_par_cur_success_size.wrapping_sub(sz);
        *inout_nzb_par_cur_failed_size = inout_nzb_par_cur_failed_size.wrapping_add(sz);
    }
    *inout_nzb_cur_success_articles = inout_nzb_cur_success_articles.wrapping_sub(1);
    *inout_nzb_cur_failed_articles = inout_nzb_cur_failed_articles.wrapping_add(1);

    if !dupe_proactive && !orig_msg_id.is_empty() && msg_id != orig_msg_id {
        *inout_file_dupe_recovered = inout_file_dupe_recovered.wrapping_sub(1);
        *inout_nzb_dupe_recovered = inout_nzb_dupe_recovered.wrapping_sub(1);
    }
}

/// Evaluates whether `QueueCoordinator::CheckHealth` should return early without taking action.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn should_skip_health_check(
    health_check: i32,
    hc_none: i32,
    hc_park: i32,
    par_scan: i32,
    ps_dupe: i32,
    health_paused: bool,
    delete_status: DeleteStatus,
    health: i32,
    critical_health: i32,
    success_articles: i32,
    total_articles: i32,
) -> bool {
    health_check == hc_none
        || health_paused
        || delete_status == DeleteStatus::Health
        || health >= critical_health
        || (par_scan == ps_dupe
            && health_check == hc_park
            && total_articles > 0
            && i64::from(success_articles) * 100 / i64::from(total_articles) > 10)
}

/// Evaluates whether `other` is a size twin of `nzbInfo` (`QueueCoordinator::HasSizeTwin`).
pub fn is_size_twin(
    is_self: bool,
    same_name_or_key: bool,
    self_size: i64,
    other_size: i64,
    other_par_size: i64,
    largest_self_file: i64,
    other_file_sizes: &[i64],
) -> bool {
    if is_self || !same_name_or_key {
        return false;
    }
    if size_near(self_size, other_size)
        || (other_par_size > 0 && size_near(self_size, other_size - other_par_size))
    {
        return true;
    }
    other_file_sizes
        .iter()
        .any(|&fs| size_near(largest_self_file, fs))
}

/// Evaluates whether a queued duplicate entry is considered active (`QueueCoordinator::HasActiveDupe`).
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn is_queued_dupe_active(
    deleting: bool,
    delete_status: DeleteStatus,
    active_downloads: i32,
    has_post_info: bool,
    post_working: bool,
    post_stage: PostStage,
    extra_priority: bool,
    self_completed_empty: bool,
    direct_unpack_status: DirectUnpackStatus,
) -> bool {
    if (deleting || delete_status != DeleteStatus::None) && active_downloads == 0 {
        return false;
    }
    let is_active_download = active_downloads > 0;
    let is_post_processing = has_post_info
        && (post_working
            || post_stage != PostStage::Queued
            || extra_priority
            || self_completed_empty);
    let is_direct_unpacking = direct_unpack_status == DirectUnpackStatus::Running;
    is_active_download || is_post_processing || is_direct_unpacking
}

/// Whether a copy in post-processing lets the other copies of its duplicate key download: with
/// HealthCheck=dupe (or park), one that is stream-repairing its lost articles from duplicates
/// does. The repair can take long (a slow duplicate), and a copy downloading whole meanwhile
/// may finish first. Only one of them goes on past the repair to unpack and move: the post
/// stages after it are gated by duplicate key (`prepost::dupe_post_gate`), and the copy that
/// finishes on disk first stops the other, which stays in history as a backup (see
/// `dupecoord::nzb_completed_host`).
///
/// Only when both copies download into folders of their own under InterDir (`repairing_dir`,
/// `own_dir`; `opts` gives the health check and InterDir). Without InterDir a copy downloads
/// into its final folder: under the same name and category that is the repairing copy's
/// folder, and with DupeCheck its files would be taken for duplicates of those and discarded;
/// under another name both copies' files would end up in the destination.
pub fn repair_lets_other_copies_download(
    has_post_info: bool,
    post_stage: PostStage,
    (repairing_dir, repairing_id): (&[u8], i32),
    (own_dir, own_id): (&[u8], i32),
    opts: impl FnOnce() -> (i32, Vec<u8>),
) -> bool {
    if !has_post_info || post_stage != PostStage::StreamRepairing {
        return false;
    }
    let (health_check, inter_dir) = opts();
    let sep = crate::paths::PATH_SEPARATOR;
    matches!(
        health_check,
        crate::queuesubsys_host::HC_DUPE | crate::queuesubsys_host::HC_PARK
    ) && repairing_dir != own_dir
        && crate::unpack::job_dir_is_intermediate(repairing_dir, &inter_dir, sep, Some(repairing_id))
        && crate::unpack::job_dir_is_intermediate(own_dir, &inter_dir, sep, Some(own_id))
}

/// Whether a queued download's folder should be named again after InterDir changed: it was
/// named by an earlier InterDir (`<old InterDir>/<name>.#<id>`, see
/// [`crate::unpack::job_dir_is_intermediate`]), not by the current one, it never started
/// (`started`: no article came, failed or is in flight) and nothing of it is on disk
/// (`dir_exists` false; a folder that is gone because its disk is not mounted does not make a
/// started download unwritten). A download that wrote something keeps its folder; it is still
/// unpacked and moved from there. With InterDir emptied nothing is renamed: the downloads queued
/// before go through the old InterDir, which still counts as intermediate.
pub fn should_rename_unwritten_job_dir(
    kind: i32,
    has_post_info: bool,
    started: bool,
    dest_dir: &[u8],
    inter_dir: &[u8],
    nzb_id: i32,
    dir_exists: impl FnOnce() -> bool,
) -> bool {
    let sep = crate::paths::PATH_SEPARATOR;
    kind == crate::queuesubsys_host::NK_NZB
        && !has_post_info
        && !started
        && !inter_dir.is_empty()
        && !crate::unpack::use_inter_dir(dest_dir, inter_dir, sep)
        && crate::unpack::named_by_an_inter_dir(dest_dir, sep, Some(nzb_id))
        && !dir_exists()
}

/// Names again, under the current InterDir, the folders of the queued downloads that an
/// earlier InterDir named and that have nothing on disk yet
/// ([`should_rename_unwritten_job_dir`]). Called with the queue loaded and locked. Returns
/// how many were renamed.
fn relocate_unwritten_job_dirs(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    dq_ptr: usize,
) -> usize {
    let inter_dir = host.opts().inter_dir;
    if inter_dir.is_empty() {
        return 0;
    }
    let mut moved = 0;
    for i in 0..host.queue_len(dq_ptr) {
        let nzb_ptr = host.queue_at(dq_ptr, i);
        if nzb_ptr.is_none() {
            continue;
        }
        let nzb = host.nzb_snap(nzb_ptr, false);
        let started = crate::interbudget::started(
            i64::from(nzb.success_articles),
            i64::from(nzb.failed_articles),
            nzb.active_downloads,
            nzb.downloaded_size,
        );
        if should_rename_unwritten_job_dir(
            nzb.kind,
            nzb.has_post_info,
            started,
            &nzb.dest_dir,
            &inter_dir,
            nzb.id,
            || crate::fsops::directory_exists(&nzb.dest_dir, &crate::fsops::posix_stat),
        ) {
            host.nzb_action(nzb_ptr, crate::queuesubsys_host::NZB_ACT_BUILD_DEST_DIR);
            moved += 1;
        }
    }
    moved
}

/// Determines whether `QueueCoordinator::CheckDupeFailover` should defer failover and whether `DupeFailoverChecked` should be updated.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn should_defer_dupe_failover(
    fallback_enabled: bool,
    attempted: i32,
    recovered: i32,
    failover_sample: i32,
    defer_state: i32,
    dp_deferred: i32,
    par_cannot_cover: bool,
    failed_articles: i32,
    failover_checked: i32,
) -> (bool, bool) {
    if fallback_enabled
        && attempted > 0
        && (attempted < failover_sample || recovered.saturating_mul(2) >= attempted)
    {
        return (true, false);
    }
    if fallback_enabled && attempted == 0 && defer_state == dp_deferred && !par_cannot_cover {
        return (true, false);
    }
    if failover_checked >= 0 && failed_articles.wrapping_sub(failover_checked) < failover_sample {
        return (true, false);
    }
    (false, true)
}

/// Determines whether `QueueCoordinator::CheckDeadDownload` should park an unhealthy download that has no backup in history.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn should_park_dead_without_backup(
    fallback_enabled: bool,
    defer_state: i32,
    dp_deferred: i32,
    attempted: i32,
    recovered: i32,
    tried: i32,
    projected_sample: i32,
    files_tried: i32,
    far_below: bool,
    below: bool,
) -> bool {
    let borrowing = fallback_enabled
        && (defer_state == dp_deferred
            || (attempted > 0 && recovered.saturating_mul(2) >= attempted));
    tried >= projected_sample && files_tried >= 3 && (far_below || below) && !borrowing
}

/// Determines whether `QueueCoordinator::CheckParDamage` should wait for duplicate article borrowing before failing over.
///
/// It waits for `failover_sample` lost articles tried for borrowing only while that many can
/// still come (`untried`: the lost articles expected among the data articles left, see
/// [`expected_lost`]): lost articles count only once the par2
/// damage is known (before, they wait for par-check), so a download whose damage turned up
/// late may never reach the sample, and it would download to its end and fail par-repair
/// before any failover (functional `pardamageborrow` with 4 connections counted 30 to 35 of
/// its 48 lost articles). It then judges on what it counted, but never on fewer than half the
/// sample: one or two failed borrows (a donor not read yet, say) are no reason to throw away a
/// download that is nearly done.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn should_wait_for_borrowing_on_par_damage(
    fallback_enabled: bool,
    raw_article: bool,
    dupe_mode: DupeMode,
    has_par2: bool,
    defer_state: i32,
    dp_deferred: i32,
    attempted: i32,
    failover_sample: i32,
    recovered: i32,
    untried: i32,
) -> bool {
    if fallback_enabled && !raw_article && dupe_mode != DupeMode::Force && has_par2 {
        defer_state == dp_deferred
            || (attempted < failover_sample
                && (attempted < failover_sample / 2
                    || attempted.saturating_add(untried.max(0)) >= failover_sample))
            || recovered.saturating_mul(2) >= attempted
    } else {
        false
    }
}

/// How many of `untried` articles are expected to be lost, at the rate the `tried_ok` +
/// `tried_failed` articles so far were (rounded down: a lost article is expected only once a
/// whole one is; all of them before anything was tried). Articles a duplicate lent count as
/// arrived, so the rate is low while borrowing works partly: the failover comes earlier, still
/// judged on at least half the sample.
pub fn expected_lost(untried: i32, tried_ok: i32, tried_failed: i32) -> i32 {
    let tried = i64::from(tried_ok.max(0)) + i64::from(tried_failed.max(0));
    if tried == 0 {
        return untried.max(0);
    }
    let lost = i64::from(untried.max(0)) * i64::from(tried_failed.max(0));
    (lost / tried) as i32
}

/// Formats PAR damage summary string for `QueueCoordinator::CheckParDamage`.
pub fn format_par_damage_summary(
    certain: bool,
    damaged_blocks: i32,
    projected_blocks: i32,
    block_size: i64,
    recovery_blocks: i32,
) -> Vec<u8> {
    let blocks = if certain {
        damaged_blocks
    } else {
        projected_blocks
    };
    let mb = (block_size as f64) / 1024.0 / 1024.0;
    let suffix = if certain { "" } else { " at the rate so far" };
    format!(
        "{blocks} par2 block(s) of {mb:.1} MB damaged{suffix}, its par2-files hold {recovery_blocks} recovery block(s)"
    )
    .into_bytes()
}

/// Evaluates `(discard_par_probe_article, discard_article_infos)` in `QueueCoordinator::DiscardDirectRename`.
///
/// Only a par2 file's first-article probe is discarded, never a whole par2 file: when the
/// file has a single article that probe is the complete file. The download can complete
/// on that very file (its completion runs the discard before the file leaves the queue,
/// and under load a one-article par2 index is often the last file written); discarding it
/// then deleted the set's only par2 index, so par-rename, par-check and recreation of a
/// dead volume had nothing to work from and unpack failed on the unrenamed volumes.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn eval_discard_direct_rename_file(
    is_par_file: bool,
    completed_articles: i32,
    total_articles: i32,
    active_downloads: i32,
    server_mode: bool,
    has_articles: bool,
    continue_partial: bool,
    cached_articles: i32,
) -> (bool, bool) {
    let discard_par = is_par_file
        && completed_articles == 1
        && completed_articles < total_articles
        && active_downloads == 0;
    let discard_infos = server_mode
        && has_articles
        && continue_partial
        && active_downloads == 0
        && cached_articles == 0;
    (discard_par, discard_infos)
}

/// Validates a file entry in `QueueCoordinator::SplitQueueEntries`.
/// Returns `0` if valid, `1` if already (partially) downloaded, `2` if in post-process stage, `3` if from a different collection.
#[inline]
pub fn validate_split_file_state(
    active_downloads: i32,
    completed_articles: i32,
    has_post_info: bool,
    same_nzb: bool,
) -> i32 {
    if active_downloads > 0 || completed_articles > 0 {
        1
    } else if has_post_info {
        2
    } else if !same_nzb {
        3
    } else {
        0
    }
}

/// Counter bundle for `QueueCoordinator::MergeQueueEntries` and `QueueCoordinator::SplitQueueEntries`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NzbgetRsNzbMergeSplitCounters {
    pub file_count: i32,
    pub active_downloads: i32,
    pub full_content_hash: u32,
    pub filtered_content_hash: u32,
    pub size: i64,
    pub remaining_size: i64,
    pub paused_file_count: i32,
    pub paused_size: i64,
    pub success_size: i64,
    pub current_success_size: i64,
    pub failed_size: i64,
    pub current_failed_size: i64,
    pub par_size: i64,
    pub par_success_size: i64,
    pub par_current_success_size: i64,
    pub par_failed_size: i64,
    pub par_current_failed_size: i64,
    pub remaining_par_count: i32,
    pub total_articles: i32,
    pub success_articles: i32,
    pub failed_articles: i32,
    pub current_success_articles: i32,
    pub current_failed_articles: i32,
    pub min_time: i64,
    pub max_time: i64,
    pub downloaded_size: i64,
    pub download_sec: i32,
    pub download_start_time: i64,
}

/// File counter snapshot for `QueueCoordinator::SplitQueueEntries`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NzbgetRsSplitFileCounters {
    pub size: i64,
    pub remaining_size: i64,
    pub success_size: i64,
    pub failed_size: i64,
    pub missed_size: i64,
    pub total_articles: i32,
    pub missed_articles: i32,
    pub success_articles: i32,
    pub failed_articles: i32,
    pub par_file: i32,
    pub paused: i32,
}

/// Accumulates `src` counters into `dest` for `QueueCoordinator::MergeQueueEntries`.
pub fn merge_counters(
    dest: &mut NzbgetRsNzbMergeSplitCounters,
    src: &NzbgetRsNzbMergeSplitCounters,
) {
    dest.file_count = dest.file_count.wrapping_add(src.file_count);
    dest.active_downloads = dest.active_downloads.wrapping_add(src.active_downloads);
    dest.full_content_hash = 0;
    dest.filtered_content_hash = 0;

    dest.size = dest.size.wrapping_add(src.size);
    dest.remaining_size = dest.remaining_size.wrapping_add(src.remaining_size);
    dest.paused_file_count = dest.paused_file_count.wrapping_add(src.paused_file_count);
    dest.paused_size = dest.paused_size.wrapping_add(src.paused_size);

    dest.success_size = dest.success_size.wrapping_add(src.success_size);
    dest.current_success_size = dest
        .current_success_size
        .wrapping_add(src.current_success_size);
    dest.failed_size = dest.failed_size.wrapping_add(src.failed_size);
    dest.current_failed_size = dest
        .current_failed_size
        .wrapping_add(src.current_failed_size);

    dest.par_size = dest.par_size.wrapping_add(src.par_size);
    dest.par_success_size = dest.par_success_size.wrapping_add(src.par_success_size);
    dest.par_current_success_size = dest
        .par_current_success_size
        .wrapping_add(src.par_current_success_size);
    dest.par_failed_size = dest.par_failed_size.wrapping_add(src.par_failed_size);
    dest.par_current_failed_size = dest
        .par_current_failed_size
        .wrapping_add(src.par_current_failed_size);
    dest.remaining_par_count = dest
        .remaining_par_count
        .wrapping_add(src.remaining_par_count);

    dest.total_articles = dest.total_articles.wrapping_add(src.total_articles);
    dest.success_articles = dest.success_articles.wrapping_add(src.success_articles);
    dest.failed_articles = dest.failed_articles.wrapping_add(src.failed_articles);
    dest.current_success_articles = dest
        .current_success_articles
        .wrapping_add(src.current_success_articles);
    dest.current_failed_articles = dest
        .current_failed_articles
        .wrapping_add(src.current_failed_articles);

    if src.min_time < dest.min_time {
        dest.min_time = src.min_time;
    }
    if src.max_time > dest.max_time {
        dest.max_time = src.max_time;
    }

    dest.downloaded_size = dest.downloaded_size.wrapping_add(src.downloaded_size);
    dest.download_sec = dest.download_sec.wrapping_add(src.download_sec);
    if !((dest.download_start_time > 0 && dest.download_start_time < src.download_start_time)
        || src.download_start_time == 0)
    {
        dest.download_start_time = src.download_start_time;
    }
}

/// Transfers one file's counters from `src` to `dst` in `QueueCoordinator::SplitQueueEntries`.
pub fn split_transfer_file(
    src: &mut NzbgetRsNzbMergeSplitCounters,
    dst: &mut NzbgetRsNzbMergeSplitCounters,
    f: &NzbgetRsSplitFileCounters,
) {
    let failed_and_missed_size = f.failed_size.wrapping_add(f.missed_size);
    let failed_and_missed_articles = f.failed_articles.wrapping_add(f.missed_articles);

    src.file_count = src.file_count.wrapping_sub(1);
    src.size = src.size.wrapping_sub(f.size);
    src.remaining_size = src.remaining_size.wrapping_sub(f.remaining_size);
    src.current_success_size = src.current_success_size.wrapping_sub(f.success_size);
    src.current_failed_size = src.current_failed_size.wrapping_sub(failed_and_missed_size);
    src.total_articles = src.total_articles.wrapping_sub(f.total_articles);
    src.failed_articles = src.failed_articles.wrapping_sub(f.missed_articles);
    src.current_success_articles = src
        .current_success_articles
        .wrapping_sub(f.success_articles);
    src.current_failed_articles = src
        .current_failed_articles
        .wrapping_sub(failed_and_missed_articles);

    dst.file_count = dst.file_count.wrapping_add(1);
    dst.size = dst.size.wrapping_add(f.size);
    dst.remaining_size = dst.remaining_size.wrapping_add(f.remaining_size);
    dst.current_success_size = dst.current_success_size.wrapping_add(f.success_size);
    dst.current_failed_size = dst.current_failed_size.wrapping_add(failed_and_missed_size);
    dst.total_articles = dst.total_articles.wrapping_add(f.total_articles);
    dst.failed_articles = dst.failed_articles.wrapping_add(f.missed_articles);
    dst.current_success_articles = dst
        .current_success_articles
        .wrapping_add(f.success_articles);
    dst.current_failed_articles = dst
        .current_failed_articles
        .wrapping_add(failed_and_missed_articles);

    if f.par_file != 0 {
        src.par_size = src.par_size.wrapping_sub(f.size);
        src.par_current_success_size = src.par_current_success_size.wrapping_sub(f.success_size);
        src.par_current_failed_size = src
            .par_current_failed_size
            .wrapping_sub(failed_and_missed_size);
        src.remaining_par_count = src.remaining_par_count.wrapping_sub(1);

        dst.par_size = dst.par_size.wrapping_add(f.size);
        dst.par_current_success_size = dst.par_current_success_size.wrapping_add(f.success_size);
        dst.par_current_failed_size = dst
            .par_current_failed_size
            .wrapping_add(failed_and_missed_size);
        dst.remaining_par_count = dst.remaining_par_count.wrapping_add(1);
    }

    if f.paused != 0 {
        src.paused_file_count = src.paused_file_count.wrapping_sub(1);
        src.paused_size = src.paused_size.wrapping_sub(f.remaining_size);

        dst.paused_file_count = dst.paused_file_count.wrapping_add(1);
        dst.paused_size = dst.paused_size.wrapping_add(f.remaining_size);
    }
}

/// Computes the updated NZB and file counters when discarding downloaded articles
/// in `QueueCoordinator::DiscardDownloadedArticles`.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn discard_downloaded_articles_counters(
    nzb_rem_size: i64,
    nzb_paused_size: i64,
    nzb_cur_succ_art: i32,
    nzb_cur_succ_size: i64,
    nzb_par_cur_succ_size: i64,
    nzb_cur_fail_art: i32,
    nzb_cur_fail_size: i64,
    nzb_par_cur_fail_size: i64,
    file_paused: i32,
    file_succ_art: i32,
    file_succ_size: i64,
    file_fail_art: i32,
    file_fail_size: i64,
    file_size: i64,
    file_missed_size: i64,
) -> (i64, i64, i32, i64, i64, i32, i64, i64, i64) {
    let delta_size = file_succ_size.wrapping_add(file_fail_size);
    let next_nzb_rem_size = nzb_rem_size.wrapping_add(delta_size);
    let next_nzb_paused_size = if file_paused != 0 {
        nzb_paused_size.wrapping_add(delta_size)
    } else {
        nzb_paused_size
    };
    let next_nzb_cur_succ_art = nzb_cur_succ_art.wrapping_sub(file_succ_art);
    let next_nzb_cur_succ_size = nzb_cur_succ_size.wrapping_sub(file_succ_size);
    let next_nzb_par_cur_succ_size = nzb_par_cur_succ_size.wrapping_sub(file_succ_size);
    let next_nzb_cur_fail_art = nzb_cur_fail_art.wrapping_sub(file_fail_art);
    let next_nzb_cur_fail_size = nzb_cur_fail_size.wrapping_sub(file_fail_size);
    let next_nzb_par_cur_fail_size = nzb_par_cur_fail_size.wrapping_sub(file_fail_size);
    let next_file_rem_size = file_size.wrapping_sub(file_missed_size);
    (
        next_nzb_rem_size,
        next_nzb_paused_size,
        next_nzb_cur_succ_art,
        next_nzb_cur_succ_size,
        next_nzb_par_cur_succ_size,
        next_nzb_cur_fail_art,
        next_nzb_cur_fail_size,
        next_nzb_par_cur_fail_size,
        next_file_rem_size,
    )
}

#[cfg(unix)]
const DUPE_FAILOVER_SAMPLE: i32 = 32;
#[cfg(unix)]
const BACKUP_LEAD: i32 = 100;

/// How long a backup that just reached history may stay of unknown kind before a download
/// that only looks doomed fails over to it: classifying it (a nested alt, say) takes a few
/// seconds, and failing over first throws away an extraction the backup could have fed.
const BACKUP_CLASSIFY_GRACE_SEC: i64 = 120;

/// Whether a backup parked at `parked_at` (Unix seconds) is still too new to tell whether it
/// lends: its kind is unknown and it arrived under [`BACKUP_CLASSIFY_GRACE_SEC`] ago, or, whatever
/// its kind and age, the fleet intake is still `checking` its video (a nested alt can take
/// longer to open down to it). That check is bounded on its own: it reads until its deadline,
/// then lets go.
///
/// The grace for an unknown kind is only worth its wait while a backup could keep the
/// extraction going (`lending_possible`, see [`extraction_fed_by_duplicates`]). Without that
/// (`RawArticle`, `DupeArticleFallback=no` or `article`, or no `DirectUnpack`) no kind found later could
/// save anything, and waiting would only download the dead copy in full (B25, functional
/// `dupefailoverraw`; B48/B49 `projectedswap`, `projectededge`, `parlesscritical`).
///
/// Nor is it once TwinCheck labelled the backup (`labelled`: a `DupeKind` of `twin`, `alt`,
/// `container`, `other`, ...): that label is what [`alt_covers_lost_articles`] reads for a copy
/// of unknown kind. The kind itself is set as a copy is added (fleet intake, dupe search), so a
/// plain duplicate never gets one later: waiting on for it only downloaded a doomed copy further
/// (functional `pardamageborrow`, labelled `container` within 2 s, then held for its 120 s).
/// The fleet intake still reading a copy's video holds it all the same (`checking`).
fn backup_still_unclassified(
    kind: crate::donorkind::DonorKind,
    labelled: bool,
    parked_at: i64,
    now: i64,
    checking: bool,
    lending_possible: bool,
) -> bool {
    // the packing kind says nothing about the video: a copy still being read may carry another
    checking
        || (lending_possible
            && kind == crate::donorkind::DonorKind::Unknown
            && !labelled
            && now - parked_at < BACKUP_CLASSIFY_GRACE_SEC)
}

/// Whether a dead run of a download's own articles may still be saved by borrowing from a
/// backup not classified yet (the `lending_possible` argument of [`backup_still_unclassified`]
/// on the dead path): live borrowing is on (see [`live_borrowing`]), direct unpack of the
/// download runs (`extracting`), the download itself can be borrowed into, and TwinCheck is
/// reading the backup or the download, or just stored its read (`labelling`), so a label
/// may follow. Without a running extraction a dead download has nothing to keep, and without
/// a check under way no label comes: it fails over at once.
#[cfg(unix)]
fn dead_run_may_be_borrowed(
    live_borrowing: bool,
    extracting: bool,
    own_kind: crate::donorkind::DonorKind,
    labelling: bool,
) -> bool {
    live_borrowing
        && extracting
        && labelling
        && own_kind != crate::donorkind::DonorKind::Unborrowable
}

/// Whether TwinCheck labelled `backup_ptr` (see [`backup_still_unclassified`]).
#[cfg(unix)]
fn backup_twincheck_labelled(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    backup_ptr: NzbRef,
) -> bool {
    host.nzb_get_param(backup_ptr, b"DupeKind")
        .is_some_and(|k| !k.trim_ascii().is_empty())
}

/// Whether a duplicate's bytes can feed the extraction while the download runs (the
/// `lending_possible` argument of [`backup_still_unclassified`]): live borrowing (see
/// [`live_borrowing`]), or live stream repair (`DupeArticleFallback=stream`) patching what
/// direct unpack extracted, which keeps a download whose extraction a duplicate already
/// patched (`dupe_recovered_bytes`, see `check_dupe_failover`). Not with
/// `DupeArticleFallback=no` or `article`, without `DirectUnpack`, or with `RawArticle`.
#[cfg(unix)]
fn extraction_fed_by_duplicates(opts: &crate::queuesubsys_host::GlobalOptsSnap) -> bool {
    opts.dupe_article_fallback >= crate::queuesubsys_host::DAF_STREAM
        && opts.direct_unpack
        && !opts.raw_article
}

/// Whether the live dead-volume borrow can feed a running extraction (the `live_borrowing`
/// argument of [`alt_covers_lost_articles`]): `DupeArticleFallback=live` with `DirectUnpack`,
/// and a duplicate can lend at all: not with `RawArticle`, which keeps articles encoded
/// (article borrowing, stream repair and extraction all skip it).
#[cfg(unix)]
fn live_borrowing(opts: &crate::queuesubsys_host::GlobalOptsSnap) -> bool {
    opts.dupe_article_fallback == crate::queuesubsys_host::DAF_LIVE
        && opts.direct_unpack
        && !opts.raw_article
}
#[cfg(unix)]
const DUPE_PROBE_SAMPLE_COUNT: i32 = 10;
#[cfg(unix)]
const DUPE_PROBE_MIN_ARTICLES: usize = 4;
#[cfg(unix)]
const DUPE_PROBE_MIN_ALIVE_SAMPLES: i32 = 2;

#[cfg(unix)]
pub struct NzbgetRsQueueCoordinator {
    live_startups: crate::parchecker::LiveStartupFence,
    callback_metrics: Option<Box<crate::callback_metrics::Histogram>>,
    downloads_limit: std::sync::atomic::AtomicI32,
    server_config_generation: std::sync::atomic::AtomicI32,
    propagation_wait_logged_id: std::sync::atomic::AtomicI32,
    donor_cache: std::sync::Mutex<crate::dupefallback::DonorCacheState>,
    par_loaders_stopped: std::sync::Arc<std::sync::atomic::AtomicBool>,
    par_loaders: std::sync::Mutex<Vec<std::thread::JoinHandle<()>>>,
    pub(crate) stopped: std::sync::atomic::AtomicBool,
    has_more_jobs: std::sync::atomic::AtomicBool,
    state_changed: std::sync::atomic::AtomicBool,
    mass_edit: std::sync::atomic::AtomicBool,
    want_save: std::sync::atomic::AtomicBool,
    history_changed: std::sync::atomic::AtomicBool,
    wait_lock: (std::sync::Mutex<bool>, std::sync::Condvar),
    active_downloads:
        std::sync::Mutex<Vec<std::sync::Arc<crate::articledl::NzbgetRsArticleDownloader>>>,
    active_dl_threads: (std::sync::Mutex<usize>, std::sync::Condvar),
}

#[cfg(unix)]
impl Drop for NzbgetRsQueueCoordinator {
    fn drop(&mut self) {
        self.par_loaders_stopped
            .store(true, std::sync::atomic::Ordering::Release);
        let handles: Vec<_> = self
            .par_loaders
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect();
        for h in handles {
            let _ = h.join();
        }
    }
}

#[cfg(unix)]
impl Default for NzbgetRsQueueCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(unix)]
fn automatic_live_par_repair(opts: &crate::queuesubsys_host::GlobalOptsSnap) -> bool {
    opts.par_check != crate::queuesubsys_host::PC_MANUAL
        && crate::options::active_options().is_some_and(|o| o.scalars().par_repair != 0)
}

/// The file a download's articles are written into while it downloads (its DirectWrite
/// output, `<dest>/<id>.out.tmp`), once created. Live PAR reads a slice back from it when
/// RAM no longer holds the slice's bytes. `None` without DirectWrite: each article then
/// waits in a file of its own until the download completes.
fn live_written_file(file: &crate::queuesubsys_host::FileSnap) -> Option<std::path::PathBuf> {
    (file.output_initialized && !file.output_filename.is_empty())
        .then(|| crate::fsops::path(&file.output_filename).to_path_buf())
}

/// Live par2 hashing and syndromes while downloading: automatic repair plus
/// `LiveParRepair=auto` (the default) or `yes`, the same mode. Without them (`no`) no live
/// session starts, nothing is hashed, and repair runs after the download; damage tracking and
/// recovery-volume unpausing (`pardamage`) still follow [`automatic_live_par_repair`] alone.
#[cfg(unix)]
fn live_par_syndromes(opts: &crate::queuesubsys_host::GlobalOptsSnap) -> bool {
    automatic_live_par_repair(opts) && crate::options::live_par_repair()
}

/// Live par2 for download `nzb_id`: every download with a par2 set, from its index par2 on
/// (a par2 file of it completed whole, `pardamage::has_par_file`), damaged or not, so each
/// article is hashed and folded as it is written, from the first one (inline hashing; before,
/// `auto` waited for a damaged file and read everything written before back from disk, past
/// the 64 MB pre-session store), and for as long as a session of it runs or a completion of it
/// waits for one. A download without par2 files gets nothing queued for a session it can
/// never have; what a download writes before its index arrives is kept by the pre-session
/// store (`parchecker::presession_wanted`).
#[cfg(unix)]
fn live_par_for(opts: &crate::queuesubsys_host::GlobalOptsSnap, nzb_id: i32) -> bool {
    live_par_syndromes(opts)
        && (crate::pardamage::has_par_file(nzb_id)
            || crate::parchecker::streaming_session_has_session(nzb_id)
            || crate::parchecker::streaming_session_pending_completed_jobs().contains(&nzb_id))
        && (crate::parchecker::streaming_session_has_session(nzb_id)
            || !crate::parchecker::live_refused_for_good(nzb_id))
}

/// Why a job's live session could not start, for the re-arm. Cleared once a session of the
/// job runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LiveRefusal {
    /// No retry can start it while ParBuffer stays as configured (`configured` bytes when
    /// refused): its par2 blocks need more ([`crate::parchecker::LIVE_STARTUP_TOO_BIG`]), or its
    /// par2 metadata is over the fixed live metadata charge ("live PAR metadata"). A reload
    /// with another ParBuffer makes it stale: the start is tried again.
    Permanent { configured: u64 },
    /// The memory is taken for now: another job's session holds the shared ParBuffer ("shared
    /// live PAR reservation", typically the job before, still in post-processing), or memory
    /// pressure lowered the effective ParBuffer ([`crate::parchecker::LIVE_STARTUP_PRESSURE`]).
    /// `releases` is [`crate::parlive::pool_releases`] read before the refused attempt: the
    /// start is tried again once an installed session gives its reservation back (a failed
    /// start's leases never count), without an attempt cap.
    Busy { releases: u64 },
}

impl LiveRefusal {
    /// The kind, for telling a refusal once ([`note_live_start_refusal`]).
    fn kind(self) -> u8 {
        match self {
            LiveRefusal::Permanent { .. } => 1,
            LiveRefusal::Busy { .. } => 2,
        }
    }
}

static LIVE_START_REFUSALS: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<i32, LiveRefusal>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// The kind of a live start refusal, or `None` for an error that is not a start refusal of
/// the pool or the configured ParBuffer.
/// `releases` is [`crate::parlive::pool_releases`] read before the attempt, `configured` the
/// configured ParBuffer bytes.
fn classify_live_start_refusal(
    error: &crate::parchecker::RepairError,
    releases: u64,
    configured: u64,
) -> Option<LiveRefusal> {
    let crate::parchecker::RepairError::StreamingMemoryLimit { context, .. } = error else {
        return None;
    };
    match *context {
        crate::parchecker::LIVE_STARTUP_TOO_BIG | "live PAR metadata" => Some(LiveRefusal::Permanent { configured }),
        // Shared or per-job limits that clear later: the pool, memory pressure, the control
        // queue across all jobs (held by other sessions' control leases) and this job's
        // control limit (its own pending completion charges). A failed start's leases are
        // never installed, so they do not count as releases and cannot wake its own retry.
        "shared live PAR reservation"
        | crate::parchecker::LIVE_STARTUP_PRESSURE
        | "live control queue"
        | "live job control context" => Some(LiveRefusal::Busy { releases }),
        // Any other memory refusal (e.g. "live control context", one control request over
        // 1 MiB for a job of thousands of files) is not recorded: the capped re-arm policy
        // applies to it. It usually recurs on every attempt (the job's file count is fixed) and
        // ends with the capped attempts; one a Busy refusal alternates with keeps its spent
        // attempts (see `record_live_start_failure`).
        _ => None,
    }
}

/// Records refusal `refusal` of a live start of `nzb_id`. Returns whether it is news (none, or
/// one of another kind, was recorded before), so a refusal repeated by retries is told once.
fn note_live_start_refusal(nzb_id: i32, refusal: LiveRefusal) -> bool {
    let mut refusals = LIVE_START_REFUSALS.lock().unwrap_or_else(|e| e.into_inner());
    let before = refusals.get(&nzb_id).copied();
    if refusals.len() < 4096 || before.is_some() {
        refusals.insert(nzb_id, refusal);
        crate::parchecker::set_live_refused_for_good(
            nzb_id,
            match refusal {
                LiveRefusal::Permanent { configured } => Some(configured),
                LiveRefusal::Busy { .. } => None,
            },
        );
        if matches!(refusal, LiveRefusal::Permanent { .. }) {
            // No session will take what was kept for one (and nothing more is kept for it,
            // marked above first): release it now.
            crate::parchecker::presession_forget(nzb_id);
            crate::pardamage::drop_completed_here(nzb_id);
        }
    }
    before.is_none_or(|b| b.kind() != refusal.kind())
}

/// Records a failed live start attempt of `nzb_id` for the re-arm, `releases` being
/// [`crate::parlive::pool_releases`] read before the attempt (a session that ends during it
/// then still wakes the retry; the attempt's own leases never count, see
/// [`crate::parlive::pool_releases`]):
/// - a refusal [`classify_live_start_refusal`] names is recorded;
/// - another memory refusal (one that recurs on every attempt, "live control context") forgets
///   a recorded busy refusal, so the capped policy applies; the attempts already counted stay
///   (attempts that waited on the pool never counted, so the budget survives bouncing);
/// - any other failure (cancelled as the job's files changed, a start fence, I/O) keeps it: the
///   job still waits on the pool.
///
/// Returns whether the failure is to be told (not a refusal repeated by a retry).
fn record_live_start_failure(
    nzb_id: i32,
    error: &crate::parchecker::RepairError,
    releases: u64,
    configured: u64,
) -> bool {
    if let Some(refusal) = classify_live_start_refusal(error, releases, configured) {
        return note_live_start_refusal(nzb_id, refusal);
    }
    if matches!(error, crate::parchecker::RepairError::StreamingMemoryLimit { .. }) {
        // Another memory refusal (one that recurs on every attempt, "live control context")
        // forgets a recorded busy refusal, so the capped policy applies. The job's attempts
        // are not reset: attempts made while a busy refusal was recorded are never counted
        // (the re-arm), so a job bouncing between the two kinds of refusal spends the capped
        // budget on the attempts that were not waiting for the pool and still ends.
        let mut refusals = LIVE_START_REFUSALS.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(refusals.get(&nzb_id), Some(LiveRefusal::Busy { .. })) {
            refusals.remove(&nzb_id);
        }
    }
    true
}

/// Forgets the refusals of `nzb_id` (a session of it runs, or it left the queue).
fn clear_live_start_refusal(nzb_id: i32) {
    LIVE_START_REFUSALS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&nzb_id);
    crate::parchecker::set_live_refused_for_good(nzb_id, None);
}

/// The last memory refusal of a live start of `nzb_id` (see [`LIVE_START_REFUSALS`]); a
/// permanent one made under another ParBuffer than the configured one is stale and forgotten.
fn live_start_refusal(nzb_id: i32) -> Option<LiveRefusal> {
    let refusal = LIVE_START_REFUSALS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&nzb_id)
        .copied();
    match refusal {
        Some(LiveRefusal::Permanent { configured })
            if configured != crate::parchecker::configured_live_pool_bytes() =>
        {
            clear_live_start_refusal(nzb_id);
            None
        }
        other => other,
    }
}

/// A job's first re-armed starts come at every check (`LIVE_REARM_CHECK_MS`), this many: a
/// start cancelled because the job's files changed between its capture and its install is
/// common while a download runs, and two minutes later most of it is written.
const LIVE_REARM_FAST_ATTEMPTS: u32 = 6;

/// How long after its last re-armed start a job without a live session waits for the next, and
/// how many re-armed starts it gets (`attempts` made so far): a start refused for now
/// ([`LiveRefusal::Busy`]) is tried at the next check once the pool gave a reservation back
/// since (`releases_now` moved past the refusal's), else every `LIVE_REARM_BUSY_MS`, with no
/// cap; a damaged job every check, `LIVE_REARM_DAMAGED_ATTEMPTS` times; any other every check
/// for its first `LIVE_REARM_FAST_ATTEMPTS`, then every `LIVE_REARM_RETRY_MS`, up to
/// `LIVE_REARM_ATTEMPTS` more. (A permanent refusal is not re-armed at all.)
fn live_rearm_policy(refusal: Option<LiveRefusal>, damaged: bool, releases_now: u64, attempts: u32) -> (u64, u32) {
    match refusal {
        Some(LiveRefusal::Busy { releases }) if releases != releases_now => (LIVE_REARM_CHECK_MS, u32::MAX - 1),
        Some(LiveRefusal::Busy { .. }) => (LIVE_REARM_BUSY_MS, u32::MAX - 1),
        _ if damaged => (LIVE_REARM_CHECK_MS, LIVE_REARM_DAMAGED_ATTEMPTS),
        _ if attempts < LIVE_REARM_FAST_ATTEMPTS => {
            (LIVE_REARM_CHECK_MS, LIVE_REARM_FAST_ATTEMPTS + LIVE_REARM_ATTEMPTS)
        }
        _ => (LIVE_REARM_RETRY_MS, LIVE_REARM_FAST_ATTEMPTS + LIVE_REARM_ATTEMPTS),
    }
}

/// Whether the re-arm check runs now, before its next tick: the pool gave a reservation back
/// since the last check saw `releases_now` and a start waits on a busy pool.
fn rearm_woken_by_release(releases_now: u64) -> bool {
    use std::sync::atomic::Ordering;
    LIVE_REARM_RELEASES.swap(releases_now, Ordering::Relaxed) != releases_now
        && LIVE_START_REFUSALS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|r| matches!(r, LiveRefusal::Busy { .. }))
}

/// How long live PAR's start waits for the names of files whose first article is still
/// coming ([`NzbgetRsQueueCoordinator::live_start_waits_for_names`]).
const LIVE_START_NAME_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// When each job's live start began to wait for file names.
static LIVE_START_NAME_WAITS: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<i32, std::time::Instant>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// `Cancelled` for a job whose live start was refused for good under the configured ParBuffer:
/// checked first by [`NzbgetRsQueueCoordinator::start_checked_live_session`], so a later par2
/// file of the set does not parse its metadata to be refused again.
fn live_start_guard(nzb_id: i32) -> Result<(), crate::parchecker::RepairError> {
    if live_start_refused_for_good(nzb_id) {
        return Err(crate::parchecker::RepairError::Cancelled);
    }
    Ok(())
}

/// Whether no retry can start a live session of `nzb_id` under the configured ParBuffer.
pub(crate) fn live_start_refused_for_good(nzb_id: i32) -> bool {
    matches!(live_start_refusal(nzb_id), Some(LiveRefusal::Permanent { .. }))
}

/// Whether `get_next_first_article` (and `live_start_waits_for_names`) should eagerly probe
/// `filename`'s first article before normal download order. When the download already carries
/// a complete cleanly-named archive set (`clean_archive_names == true`), non-par2 volumes do
/// not need eager upfront probing — only `.par2` files whose names are not yet clean do.
fn should_probe_first_article(
    clean_archive_names: bool,
    is_par_file: bool,
    filename: &[u8],
) -> bool {
    if !clean_archive_names {
        return true;
    }
    is_par_file || crate::util::ends_with(base_file_name(filename), b".par2", false)
}

/// Whether file `f` of a download goes before `best`, the file picked so far of the same
/// download: with live PAR on, its index par2 (no recovery blocks) is fetched first, so the
/// session hashes inline from the first data article on instead of the pre-session store
/// holding what arrives before the index (a large release outgrew its 64 MB, and the rest was
/// read back from disk). An index is a few articles.
fn live_index_first(
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    f: &crate::queuesubsys_host::FileSnap,
    best: &crate::queuesubsys_host::FileSnap,
) -> bool {
    let index = |file: &crate::queuesubsys_host::FileSnap| {
        file.par_file
            && crate::parparser::parse_par_filename(&file.filename, true).is_some_and(|(_, blocks)| blocks == 0)
    };
    // The cheap file checks first: this runs for every file the pick compares.
    if !index(f) || index(best) {
        return false;
    }
    #[cfg(unix)]
    let live = live_par_syndromes(opts);
    #[cfg(not(unix))]
    let live = {
        let _ = opts;
        false
    };
    live
}

/// The par2 file a live session of download `ptr` starts from: its index (no recovery
/// blocks) if it completed, else its first completed recovery volume (`true`: parsing it reads
/// the whole volume). The caller holds the queue lock.
#[cfg(unix)]
fn live_start_file(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    ptr: NzbRef,
) -> Option<(bool, crate::queuesubsys_host::CompletedFileSnap)> {
    let mut found: Option<(bool, crate::queuesubsys_host::CompletedFileSnap)> = None;
    for j in 0..host.nzb_completed_files_len(ptr) {
        let file = host.nzb_completed_file_at(ptr, j);
        let par = file.par_file || crate::parparser::parse_par_filename(&file.filename, true).is_some();
        if !par || file.status != crate::queuesubsys_host::CF_SUCCESS {
            continue;
        }
        let volume = crate::parchecker::volume_range(&file.filename).is_some();
        if found.is_none() || !volume {
            found = Some((volume, file));
        }
        if !volume {
            break;
        }
    }
    found
}

/// Queues completed par2 file `file` of download `nzb` as the start of its live session (the
/// same path as its completion). Returns the detail line to log when it was queued.
#[cfg(unix)]
fn queue_live_start(
    nzb: &crate::queuesubsys_host::NzbSnap,
    file: &crate::queuesubsys_host::CompletedFileSnap,
) -> Option<Vec<u8>> {
    let bytes = 1024 + 2 * (nzb.dest_dir.len() + file.filename.len() + file.hash16k.len());
    crate::parchecker::streaming_session_queue_completed_file(nzb.id, bytes as u64, || {
        let path = join_path(&nzb.dest_dir, &file.filename);
        Ok(crate::parchecker::LiveCompletedFile {
            nzb_id: nzb.id,
            base_dir: crate::fsops::path(&nzb.dest_dir).to_path_buf(),
            path: crate::fsops::path(&path).to_path_buf(),
            name: file.filename.clone(),
            hash16k: file.hash16k.clone(),
            par_file: true,
            successful: true,
            accepted: Vec::new(),
            queued_id: u64::try_from(file.id).ok(),
        })
    })
    .ok()?;
    let mut message = b"Live PAR: queued a session start from ".to_vec();
    message.extend_from_slice(&file.filename);
    message.extend_from_slice(
        b", which completed before (after a restart, a start refused or not yet run, or damage found without a session)",
    );
    Some(message)
}

/// After a restart nothing of download `ptr` is recorded in `pardamage` (memory only, filled
/// as files complete): rebuilds it from what the queue kept, so the damage-driven start retries
/// apply and a live session's catch-up knows each damaged file's holes. The par2 files completed
/// whole are counted from the completed files; a damaged file's holes come from its stream
/// repair job (kept across restarts), a file of which nothing arrived counts as lost whole.
/// A file that arrived in part without a stream repair job (its stream repair ended before the
/// restart, given up or without a donor, which erases the download's jobs) is recorded as
/// damaged with unknown holes: enough for the damage-driven retries, while the damage judge
/// leaves it out and a live session's catch-up reads it whole (`pardamage::unknown_holes`).
/// A file that completed in this process is left to what its completion recorded. It also runs
/// once for a job that never restarted (the re-arm runs it first for every job), where it merges into
/// what completions recorded. The caller holds the queue lock.
#[cfg(unix)]
fn seed_damage_after_restart(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    ptr: NzbRef,
    nzb: &crate::queuesubsys_host::NzbSnap,
) {
    // Once a job: a record a completion created before this ran is merged, not taken as
    // seeded (a file completing right after a restart left par_files_ok 0 and the job
    // without live PAR).
    if crate::pardamage::seeded(nzb.id) {
        return;
    }
    let completed = host.nzb_completed_files(ptr);
    let is_par = |cf: &crate::queuesubsys_host::CompletedFileSnap| {
        cf.par_file || crate::parparser::parse_par_filename(&cf.filename, true).is_some()
    };
    let par_done = completed.iter().filter(|cf| is_par(cf)).count();
    let par_ok = completed
        .iter()
        .filter(|cf| is_par(cf) && cf.status == crate::queuesubsys_host::CF_SUCCESS)
        .count();
    let jobs: Vec<_> = (0..host.nzb_stream_repair_jobs_len(ptr))
        .map(|i| host.nzb_stream_repair_job_detail(ptr, i))
        .collect();
    let mut files = Vec::new();
    let mut unknown = Vec::new();
    let mut sizeless = Vec::new();
    for cf in completed.iter().filter(|cf| !is_par(cf)) {
        if cf.status == crate::queuesubsys_host::CF_PARTIAL {
            let job = jobs
                .iter()
                .find(|j| !j.par_file && (j.filename == cf.filename || j.filename == cf.origname));
            match job {
                Some(job) if job.decoded_file_size > 0 => files.push(crate::pardamage::FileDamage {
                    name: cf.filename.clone(),
                    size: job.decoded_file_size,
                    holes: job.holes.clone(),
                }),
                // A stream repair job that kept no size: damaged with unknown holes (a
                // session's catch-up reads it whole), unless the file completed in this
                // process, where the job may still be setting up and records its holes
                // (`pardamage::seed_after_restart` decides).
                Some(_) => sizeless.push(cf.filename.clone()),
                // No stream repair job: damaged with unknown holes.
                None => unknown.push(cf.filename.clone()),
            }
        } else if cf.status == crate::queuesubsys_host::CF_FAILURE {
            files.push(crate::pardamage::FileDamage {
                name: cf.filename.clone(),
                size: 0,
                holes: vec![crate::dupefallback::NzbgetRsByteRange { offset: 0, size: 1 }],
            });
        }
    }
    let positive = |v: i64| v.max(0);
    let done = positive(nzb.current_failed_size - nzb.par_current_failed_size)
        + positive(nzb.current_success_size - nzb.par_current_success_size);
    crate::pardamage::seed_after_restart(
        nzb.id,
        i32::try_from(par_ok).unwrap_or(i32::MAX),
        i32::try_from(par_done).unwrap_or(i32::MAX),
        done,
        files,
        unknown,
        sizeless,
    );
}

#[cfg(unix)]
pub(crate) fn live_start_context_matches(
    nzb: &crate::queuesubsys_host::NzbSnap,
    root: &std::path::Path,
    automatic: bool,
) -> bool {
    automatic
        && !nzb.deleting
        && !nzb.many_dupe_files
        && crate::fsops::path(&nzb.dest_dir) == root
        && (!nzb.has_post_info
            || !nzb.post_working && nzb.post_stage == PostStage::Queued)
}

/// Whether a completed file of download `nzb` may still be handed to its running live PAR
/// session (`resolve_live_completed_file`): as for a start ([`live_start_context_matches`]),
/// and also while post-processing only holds the job for direct unpack. A download that ends
/// while its extraction runs is queued for post-processing marked working at stage Queued,
/// with no post-processing thread and no par decision yet, until the extraction finishes or
/// post-processing takes the job back. Post-processing waits for these completions
/// (`postproc::live_par_work_idle`) before it decides whether live PAR covers the download.
/// Before, a completion drained in that window was dropped: under load the last volumes
/// were never completed for live PAR, a slice rebuilt ahead in one stayed waiting for its
/// file to complete, and the par-check read the whole set again (liveparrarobfuscated).
#[cfg(unix)]
pub(crate) fn live_completion_context_matches(
    nzb: &crate::queuesubsys_host::NzbSnap,
    post: Option<&crate::queuesubsys_host::PostSnap>,
    root: &std::path::Path,
) -> bool {
    if live_start_context_matches(nzb, root, true) {
        return true;
    }
    !nzb.deleting
        && !nzb.many_dupe_files
        && crate::fsops::path(&nzb.dest_dir) == root
        && nzb.has_post_info
        && nzb.post_stage == PostStage::Queued
        && nzb.par_status <= crate::status::NzbParStatus::Skipped
        && post.is_some_and(|ps| {
            ps.working && !ps.deleted && !ps.has_post_thread && ps.stage == PostStage::Queued
        })
}

#[cfg(unix)]
fn snapshot_file_articles(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    file_ptr: FileRef,
    len: usize,
) -> Vec<crate::queuesubsys_host::ArticleSnap> {
    let mut v = Vec::with_capacity(len);
    for i in 0..len {
        v.push(host.article_at(file_ptr, i));
    }
    v
}

#[cfg(unix)]
fn pack_merge_split_counters(
    n: &crate::queuesubsys_host::NzbSnap,
) -> NzbgetRsNzbMergeSplitCounters {
    NzbgetRsNzbMergeSplitCounters {
        file_count: n.file_count,
        active_downloads: n.active_downloads,
        full_content_hash: n.full_content_hash,
        filtered_content_hash: n.filtered_content_hash,
        size: n.size,
        remaining_size: n.remaining_size,
        paused_file_count: n.paused_file_count,
        paused_size: n.paused_size,
        success_size: n.success_size,
        current_success_size: n.current_success_size,
        failed_size: n.failed_size,
        current_failed_size: n.current_failed_size,
        par_size: n.par_size,
        par_success_size: n.par_success_size,
        par_current_success_size: n.par_current_success_size,
        par_failed_size: n.par_failed_size,
        par_current_failed_size: n.par_current_failed_size,
        remaining_par_count: n.remaining_par_count,
        total_articles: n.total_articles,
        success_articles: n.success_articles,
        failed_articles: n.failed_articles,
        current_success_articles: n.current_success_articles,
        current_failed_articles: n.current_failed_articles,
        min_time: n.min_time,
        max_time: n.max_time,
        downloaded_size: n.downloaded_size,
        download_sec: n.download_sec,
        download_start_time: n.download_start_time,
    }
}

#[cfg(unix)]
fn join_path(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(dir.len() + 1 + name.len());
    out.extend_from_slice(dir);
    out.push(crate::paths::PATH_SEPARATOR);
    out.extend_from_slice(name);
    out
}

/// The IDs of the files of the download's video set: the files whose name has the same set stem
/// (the name without its volume number: `.partNN.rar`, `.rNN`, `.rar`, `.7z.NNN`, `.zNN`,
/// `.zip`, `.NNN`) as its largest file. A frontier cut covers only these: extras (subs, a
/// sample, a second set) are not lent by the alt. (Files already completed have left the
/// queue's list; the stem needs none of them.)
#[cfg(unix)]
fn video_set_file_ids(host: &crate::queuesubsys_host::QueueSubsysHost, nzb_ptr: NzbRef) -> Vec<i32> {
    let files: Vec<_> = (0..host.nzb_file_len(nzb_ptr))
        .map(|j| host.file_snap(host.nzb_file_at(nzb_ptr, j)))
        .filter(|f| !f.par_file)
        .collect();
    video_set_pick(files.iter().map(|f| (f.id, f.filename.as_slice(), f.size)))
}

#[cfg(unix)]
pub(crate) fn splice_cut_file_ids(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb_ptr: NzbRef,
    held_paths: &[Vec<u8>],
) -> Vec<i32> {
    let files: Vec<_> = (0..host.nzb_file_len(nzb_ptr))
        .map(|j| host.file_snap(host.nzb_file_at(nzb_ptr, j)))
        .filter(|f| !f.par_file && !f.deleted)
        .collect();
    splice_cut_pick(
        files.iter().map(|f| (f.id, f.filename.as_slice(), f.size)),
        held_paths,
    )
}

fn splice_cut_pick<'a>(
    files: impl Iterator<Item = (i32, &'a [u8], i64)>,
    held_names: &[Vec<u8>],
) -> Vec<i32> {
    let files: Vec<(i32, &'a [u8], i64)> = files.collect();
    let held_stems: std::collections::HashSet<Vec<u8>> = held_names
        .iter()
        .filter_map(|p| {
            let base = p
                .rsplit(|&b| b == b'/' || b == crate::paths::PATH_SEPARATOR)
                .next()
                .unwrap_or(p);
            let stem = set_stem(base);
            (stem != base.to_ascii_lowercase()).then_some(stem)
        })
        .collect();
    if held_stems.is_empty() {
        return video_set_pick(files.into_iter());
    }
    let matched: Vec<i32> = files
        .iter()
        .filter(|(_, name, _)| held_stems.contains(&set_stem(name)))
        .map(|(id, _, _)| *id)
        .collect();
    if matched.is_empty() {
        video_set_pick(files.into_iter())
    } else {
        matched
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StragglerAction {
    None,
    AbortSideFileTail,
    HedgeLiveWindow,
    HedgeTail,
    HedgeExtreme,
}

#[allow(clippy::too_many_arguments)]
fn classify_straggler_action(
    ran_ms: u64,
    is_par: bool,
    is_side: bool,
    remaining_non_par_non_side_files: usize,
    has_unstarted_non_par_non_side_articles: bool,
    live_window_rank: Option<usize>,
    live_front_rank: Option<usize>,
    unpack_pacing: bool,
    live_after_ms: Option<u64>,
    tail_after_ms: Option<u64>,
    extreme_after_ms: Option<u64>,
) -> StragglerAction {
    if is_side
        && remaining_non_par_non_side_files == 0
        && ran_ms >= crate::liveorder::SIDE_FILE_TAIL_MAX_MS
    {
        return StragglerAction::AbortSideFileTail;
    }
    if let (Some(after), Some(rank)) = (live_after_ms, live_window_rank) {
        let blocked_by_pacing = unpack_pacing && live_front_rank != Some(rank);
        if ran_ms >= after && !blocked_by_pacing {
            return StragglerAction::HedgeLiveWindow;
        }
    }
    if let Some(after) = tail_after_ms {
        if !is_par
            && !is_side
            && !has_unstarted_non_par_non_side_articles
            && ran_ms >= after
        {
            return StragglerAction::HedgeTail;
        }
    }
    if let Some(after) = extreme_after_ms {
        if !is_side && ran_ms >= after {
            return StragglerAction::HedgeExtreme;
        }
    }
    StragglerAction::None
}

fn should_skip_straggler_restart(
    splice_active: bool,
    cut_file: bool,
    failed_run: i32,
    known_missing: bool,
) -> bool {
    splice_active || cut_file || failed_run >= 4 || known_missing
}

/// Picks the video set among `(id, name, size)` files (par2 left out): the stem with the largest
/// total size, so a sample or subs file larger than one volume cannot win over a set of many
/// volumes. When no stem groups several files (obfuscated names, one file per stem), or the set
/// holds under half the data, every file is taken: a cut that missed the video would leave the
/// primary fetching it, never failing over (extras are then cut too, and come from nowhere).
fn video_set_pick<'a>(files: impl Iterator<Item = (i32, &'a [u8], i64)>) -> Vec<i32> {
    let files: Vec<(i32, Vec<u8>, i64)> =
        files.map(|(id, name, size)| (id, set_stem(name), size)).collect();
    let mut totals: std::collections::HashMap<&[u8], (i64, usize)> = Default::default();
    for (_, stem, size) in &files {
        let t = totals.entry(stem.as_slice()).or_insert((0, 0));
        t.0 += *size;
        t.1 += 1;
    }
    let all: i64 = files.iter().map(|f| f.2).sum();
    let Some((stem, (size, count))) = totals
        .iter()
        .max_by(|a, b| a.1 .0.cmp(&b.1 .0).then_with(|| b.0.cmp(a.0)))
    else {
        return Vec::new();
    };
    // (nor when the set holds under half the data: obfuscated video volumes beside a small
    // named set)
    if (*count < 2 && files.len() > 1) || size.saturating_mul(2) < all {
        return files.iter().map(|f| f.0).collect();
    }
    let stem = stem.to_vec();
    files.iter().filter(|f| f.1 == stem).map(|f| f.0).collect()
}

/// A volume's name without its volume number, lower case (see [`video_set_file_ids`]).
fn set_stem(name: &[u8]) -> Vec<u8> {
    fn numeric(b: &[u8]) -> bool {
        !b.is_empty() && b.iter().all(u8::is_ascii_digit)
    }
    fn split_ext(n: &[u8]) -> Option<(&[u8], &[u8])> {
        let dot = n.iter().rposition(|&b| b == b'.')?;
        Some((&n[..dot], &n[dot + 1..]))
    }
    let n = name.to_ascii_lowercase();
    let Some((base, ext)) = split_ext(&n) else {
        return n;
    };
    if ext == b"rar" {
        // name.partNN.rar or name.rar
        if let Some((inner, part)) = split_ext(base) {
            if part.starts_with(b"part") && numeric(&part[4..]) {
                return inner.to_vec();
            }
        }
        return base.to_vec();
    }
    let numbered = ext.len() >= 2 && matches!(ext[0], b'r' | b's' | b'z') && numeric(&ext[1..]);
    if numbered || ext == b"zip" || numeric(ext) {
        return base.to_vec();
    }
    n
}


/// The share of a download's data (par2 left out) that came, success or
/// failure, in permille of its total size.
#[cfg(unix)]
fn data_done_permille(nzb: &crate::queuesubsys_host::NzbSnap) -> i32 {
    let done = (nzb.current_success_size + nzb.current_failed_size)
        - (nzb.par_current_success_size + nzb.par_current_failed_size);
    let total = nzb.size - nzb.par_size;
    if total <= 0 {
        return 0;
    }
    ((i128::from(done.max(0)) * 1000) / i128::from(total)).clamp(0, 1000) as i32
}

#[cfg(unix)]
fn backup_alive_permille(host: &crate::queuesubsys_host::QueueSubsysHost, nzb_ptr: NzbRef) -> i32 {
    let mut best = -1i32;
    for key in [b"DupeAlive".as_slice(), b"DupeHealth".as_slice()] {
        if let Some(val) = host.nzb_get_param(nzb_ptr, key) {
            best = best.max(crate::dupecoord::parse_alive_permille_bytes(&val));
        }
    }
    best
}

#[cfg(unix)]
impl NzbgetRsQueueCoordinator {
    pub fn new() -> Self {
        Self {
            live_startups: crate::parchecker::LiveStartupFence::default(),
            callback_metrics: crate::callback_metrics::Histogram::configured(),
            downloads_limit: std::sync::atomic::AtomicI32::new(0),
            server_config_generation: std::sync::atomic::AtomicI32::new(0),
            propagation_wait_logged_id: std::sync::atomic::AtomicI32::new(0),
            donor_cache: std::sync::Mutex::new(crate::dupefallback::DonorCacheState::default()),
            par_loaders_stopped: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            par_loaders: std::sync::Mutex::new(Vec::new()),
            stopped: std::sync::atomic::AtomicBool::new(false),
            has_more_jobs: std::sync::atomic::AtomicBool::new(true),
            state_changed: std::sync::atomic::AtomicBool::new(false),
            mass_edit: std::sync::atomic::AtomicBool::new(false),
            want_save: std::sync::atomic::AtomicBool::new(false),
            history_changed: std::sync::atomic::AtomicBool::new(false),
            wait_lock: (std::sync::Mutex::new(false), std::sync::Condvar::new()),
            active_downloads: std::sync::Mutex::new(Vec::new()),
            active_dl_threads: (std::sync::Mutex::new(0), std::sync::Condvar::new()),
        }
    }

    pub(crate) fn spawn_par_loader(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        nzb_id: i32,
        par_files: Vec<Vec<u8>>,
    ) {
        let mut guard = self.par_loaders.lock().unwrap_or_else(|e| e.into_inner());
        let mut alive = Vec::with_capacity(guard.len() + 1);
        for h in guard.drain(..) {
            if h.is_finished() {
                let _ = h.join();
            } else {
                alive.push(h);
            }
        }
        let ctx_addr = host.ctx as usize;
        let cb = host.cb;
        // keep a mock host a mock: only the real host answers ops in Rust
        let use_active = host.use_active;
        let stopped = std::sync::Arc::clone(&self.par_loaders_stopped);
        if let Ok(handle) = std::thread::Builder::new().spawn(move || {
            let loader_host = crate::queuesubsys_host::QueueSubsysHost {
                ctx: ctx_addr as *mut std::ffi::c_void,
                cb,
                use_active,
            };
            crate::directrenamer::run_par_loader(loader_host, &stopped, nzb_id, par_files);
        }) {
            alive.push(handle);
        }
        *guard = alive;
    }

    fn with_donor_cache<R>(
        &self,
        f: impl FnOnce(&mut crate::dupefallback::DonorCacheState) -> R,
    ) -> R {
        let mut guard = self.donor_cache.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard)
    }

    pub(crate) fn init(&self, host: &crate::queuesubsys_host::QueueSubsysHost) {
        self.par_loaders_stopped
            .store(false, std::sync::atomic::Ordering::Release);
        host.log(
            crate::queuesubsys_host::MK_DEBUG,
            b"Creating QueueCoordinator",
        );
        host.coord_dq_init();
        crate::dupeprobe::probe_reset();
        crate::twin::reset_all();
        reset_live_par_reload_state();
    }

    pub(crate) fn destroy(&self, host: &crate::queuesubsys_host::QueueSubsysHost) {
        host.log(
            crate::queuesubsys_host::MK_DEBUG,
            b"Destroying QueueCoordinator",
        );
        self.par_loaders_stopped
            .store(true, std::sync::atomic::Ordering::Release);
        let loader_handles: Vec<_> = self
            .par_loaders
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect();
        for h in loader_handles {
            let _ = h.join();
        }
        crate::dupeprobe::probe_wait_all();
        crate::twin::wait_all();
        host.delete_all_active_downloads();
        if let Some(metrics) = &self.callback_metrics {
            metrics.emit_after_join();
        }
        // Live repair helpers were cancelled with their sessions at stop; give them a
        // bounded moment to leave the files before the final cleanup.
        crate::postproc::live_par_helpers_wait(std::time::Duration::from_secs(10));
        crate::parchecker::streaming_sessions_forget_all();
        reset_live_par_reload_state();
        host.coord_dq_final();
        host.log(
            crate::queuesubsys_host::MK_DEBUG,
            b"QueueCoordinator destroyed",
        );
    }

    fn stop_live_startups(&self) {
        // Before the sessions are cancelled: each running one writes what it hashed so far,
        // so the restarted daemon resumes it instead of reading those bytes back.
        crate::parchecker::streaming_sessions_checkpoint_all();
        self.live_startups.stop(|| {
            self.stopped
                .store(true, std::sync::atomic::Ordering::SeqCst);
            crate::parchecker::streaming_sessions_cancel_all()
        });
    }

    pub(crate) fn stop(&self, host: &crate::queuesubsys_host::QueueSubsysHost) {
        // With live PAR sessions running, no new download starts and the running ones are
        // told to stop and given a moment to end before the sessions' shutdown checkpoints:
        // an article that finished after its checkpoint would be read back after the
        // restart (liveparrestartseed: 3 articles, 0.15 MB).
        if crate::parchecker::streaming_sessions_running() {
            self.stopped
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Self::notify_downloads_stop(host);
            self.wait_download_threads(std::time::Duration::from_secs(3));
        }
        self.stop_live_startups();
        self.par_loaders_stopped
            .store(true, std::sync::atomic::Ordering::Release);
        crate::dupeprobe::probe_stop_all();
        crate::twin::stop_all_jobs();
        host.log(
            crate::queuesubsys_host::MK_DEBUG,
            b"Stopping ArticleDownloads",
        );
        Self::notify_downloads_stop(host);
        host.log(
            crate::queuesubsys_host::MK_DEBUG,
            b"ArticleDownloads are notified",
        );
    }

    fn notify_downloads_stop(host: &crate::queuesubsys_host::QueueSubsysHost) {
        host.with_locked_queue(|_| {
            let n = host.active_downloads_len();
            for i in 0..n {
                let ad = host.active_download_at(i);
                host.ad_action(ad.ad_ptr, crate::queuesubsys_host::AD_ACT_STOP, 0);
            }
        });
    }

    /// Waits, at most `limit`, for every article download thread to end.
    fn wait_download_threads(&self, limit: std::time::Duration) {
        let deadline = std::time::Instant::now() + limit;
        let mut count = self
            .active_dl_threads
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        while *count > 0 {
            let now = std::time::Instant::now();
            if now >= deadline {
                break;
            }
            count = self
                .active_dl_threads
                .1
                .wait_timeout(count, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    fn load(&self, host: &crate::queuesubsys_host::QueueSubsysHost) {
        host.with_locked_queue(|dq_ptr| {
            let opts = host.opts();
            let mut stat_loaded = true;
            let mut perfect_server_match = true;
            let mut queue_loaded = false;

            if opts.server_mode {
                let (sl, pm) = host.stat_meter_load();
                stat_loaded = sl;
                perfect_server_match = pm;
                if host.disk_queue_exists() {
                    queue_loaded = host.disk_load_queue(dq_ptr);
                } else {
                    host.disk_discard_queue();
                }
            }

            if queue_loaded && stat_loaded {
                host.disk_cleanup_temp_dir(dq_ptr);
            }

            if queue_loaded && host.disk_legacy_queue_read() {
                host.log(
                    crate::queuesubsys_host::MK_INFO,
                    b"Saving the queue and history of an earlier build in the upstream format",
                );
                host.dq_history_changed(dq_ptr);
                host.dq_save(dq_ptr);
            }

            if queue_loaded && stat_loaded && !perfect_server_match {
                host.log(
                    crate::queuesubsys_host::MK_DEBUG,
                    b"Changes in section <NEWS SERVERS> of config file detected, resaving queue",
                );
                host.stat_meter_save();
                host.dq_history_changed(dq_ptr);
                host.dq_save(dq_ptr);

                if opts.server_mode {
                    let qlen = host.queue_len(dq_ptr);
                    for i in 0..qlen {
                        let nzb_ptr = host.queue_at(dq_ptr, i);
                        if opts.continue_partial {
                            let flen = host.nzb_file_len(nzb_ptr);
                            for j in 0..flen {
                                let fp = host.nzb_file_at(nzb_ptr, j);
                                let f = host.file_snap(fp);
                                if f.articles_len > 0 {
                                    host.disk_save_file_state(fp, false);
                                }
                            }
                        }
                        for cf in host.nzb_completed_files(nzb_ptr) {
                            if (cf.status == crate::queuesubsys_host::CF_PARTIAL
                                || cf.status == crate::queuesubsys_host::CF_FAILURE)
                                && cf.id > 0
                            {
                                host.disk_resave_completed_file_state(cf.id);
                            }
                        }
                    }
                }
            }

            if queue_loaded {
                if !opts.direct_unpack {
                    let qlen = host.queue_len(dq_ptr);
                    for i in 0..qlen {
                        let ptr = host.queue_at(dq_ptr, i);
                        let nzb = host.nzb_snap(ptr, false);
                        if !nzb.has_unpack_thread {
                            crate::postproc::direct_unpack_forget_holds_keep_borrows(nzb.id);
                            let _ = crate::postproc::take_direct_unpack_spliced(nzb.id);
                        }
                    }
                }
                // partial copies a recategorize left when the daemon stopped
                #[cfg(unix)]
                crate::recatmove::clean_leftovers_at_start(host, dq_ptr);
                let moved = relocate_unwritten_job_dirs(host, dq_ptr);
                if moved > 0 {
                    host.log(
                        crate::queuesubsys_host::MK_INFO,
                        format!(
                            "InterDir changed: {moved} queued download(s) with nothing on disk \
                             yet now download into {}",
                            String::from_utf8_lossy(&host.opts().inter_dir)
                        )
                        .as_bytes(),
                    );
                    host.dq_save(dq_ptr);
                }
            }

            host.coord_dq_loaded();
        });
    }

    fn adjust_downloads_limit(&self, host: &crate::queuesubsys_host::QueueSubsysHost) {
        let cur_gen = host.server_pool_generation();
        if self
            .server_config_generation
            .load(std::sync::atomic::Ordering::Relaxed)
            == cur_gen
        {
            return;
        }
        let (levels, actives, conns) = host.server_pool_servers();
        let limit = calc_downloads_limit(&levels, &actives, &conns);
        self.downloads_limit
            .store(limit, std::sync::atomic::Ordering::Relaxed);
        self.server_config_generation
            .store(cur_gen, std::sync::atomic::Ordering::Relaxed);
    }

    fn wait_jobs(&self, host: &crate::queuesubsys_host::QueueSubsysHost) {
        host.log(
            crate::queuesubsys_host::MK_DEBUG,
            b"QueueCoordinator: waiting for Downloads to complete",
        );
        loop {
            let mut empty = false;
            host.with_locked_queue(|_| {
                empty = host.active_downloads_len() == 0;
            });
            if empty {
                break;
            }
            host.sleep_ms(100);
            self.reset_hanging_downloads(host);
        }
        host.log(
            crate::queuesubsys_host::MK_DEBUG,
            b"QueueCoordinator: Downloads are completed",
        );
    }

    pub(crate) fn run(&self, host: &crate::queuesubsys_host::QueueSubsysHost) {
        host.log(
            crate::queuesubsys_host::MK_DEBUG,
            b"Entering QueueCoordinator-loop",
        );
        // The state saves of this thread (partial states, progress, queue) are written,
        // synced and renamed on the queue-saver thread: a slow disk must not stop the
        // handing out of articles (statesaver).
        let async_saves = crate::statesaver::AsyncSaves::enter();
        self.load(host);
        self.adjust_downloads_limit(host);
        let mut was_standby = true;
        let mut article_downloads_running = false;
        let mut last_reset: i64 = 0;
        host.stat_meter_interval_check();
        let mut wait_interval: i32 = 100;

        while !host.self_is_stopped() {
            let mut downloads_checked = false;
            let mut download_started = false;

            // Start articles while one is assignable, a connection is free and the limit
            // allows, up to MAX_STARTS_PER_PASS in one hold of the queue lock: one start per
            // pass (each pass taking the lock, scanning the queue and running the live
            // drains) capped the start rate, and so the articles in flight (6790: 117 of
            // 345 connections busy on one item while 148 waited).
            host.with_locked_queue(|dq_ptr| {
                let opts = host.opts();
                let pass_start = std::time::Instant::now();
                let mut conn_blocked: Vec<NzbRef> = Vec::new();
                for n in 0..MAX_STARTS_PER_PASS {
                    let mut started_this_slot = false;
                    loop {
                        if (n > 0 || !conn_blocked.is_empty())
                            && pass_start.elapsed() >= MAX_START_PASS_TIME
                        {
                            break;
                        }
                        let mut yielded: Vec<(i32, NzbRef)> = Vec::new();
                        let (next_pair, used_paced_fallback) = self.pick_next_article(
                            host,
                            &opts,
                            dq_ptr,
                            &conn_blocked,
                            &mut yielded,
                        );
                        // The download next in line waits while its dead-pick probe waits for a
                        // connection (see `dupeprobe::probe_waiting_for_connection`): the connection it
                        // would take goes to the probe. Nothing of lower priority takes it meanwhile
                        // (a fleet's primary stays first), and the queue stays busy (`PROBE_HELD`).
                        let held = next_pair.as_ref().is_some_and(|(file, _)| {
                            crate::dupeprobe::probe_waiting_for_connection(
                                host.nzb_snap(file.nzb_ptr, false).id,
                            )
                        });
                        PROBE_HELD.store(held, std::sync::atomic::Ordering::Relaxed);
                        let next_pair = if held { None } else { next_pair };
                        let has_more_articles =
                            next_pair.is_some() || held || !conn_blocked.is_empty();
                        let active_len = host.active_downloads_len();
                        article_downloads_running = active_len > 0;
                        host.self_set_has_more_jobs(
                            has_more_articles || article_downloads_running,
                        );

                        let dl_limit = self
                            .downloads_limit
                            .load(std::sync::atomic::Ordering::Relaxed);
                        let effective_limit = host.effective_downloads_limit(dl_limit);
                        let can_proceed =
                            !host.self_is_stopped() && (active_len as i32) < effective_limit;

                        let Some((file, art)) = next_pair else {
                            break;
                        };
                        if !(can_proceed && (!opts.download_held || file.extra_priority)) {
                            break;
                        }
                        let nzb = host.nzb_snap(file.nzb_ptr, false);
                        let conn_ptr = host.server_pool_get_connection(
                            nzb.has_desired_server,
                            nzb.desired_server_id,
                        );
                        if conn_ptr != 0 {
                            apply_pick_yield(file.nzb_ptr, used_paced_fallback, &yielded);
                            downloads_checked = true;
                            article_downloads_running = true;
                            download_started = true;
                            self.start_dead_pick_probe(host, &opts, dq_ptr, &nzb);
                            self.start_article_download(host, &opts, &nzb, &file, &art, conn_ptr);
                            started_this_slot = true;
                            break;
                        }
                        if nzb.has_desired_server && !conn_blocked.contains(&file.nzb_ptr) {
                            let mut dbg = b"Could not start download for ".to_vec();
                            dbg.extend_from_slice(&nzb.name);
                            dbg.extend_from_slice(
                                format!(
                                    ": desired server {} has no available connections",
                                    nzb.desired_server_id
                                )
                                .as_bytes(),
                            );
                            host.log(crate::queuesubsys_host::MK_DEBUG, &dbg);
                            conn_blocked.push(file.nzb_ptr);
                            continue;
                        }
                        // No connection free: the rest waits for the next pass.
                        break;
                    }
                    if !started_this_slot {
                        break;
                    }
                }
            });
            test_coord_pass_delay();

            crate::parchecker::streaming_session_retry_completion_tick();
            Self::rearm_live_par_sessions(host);
            self.drain_live_par_completed_files(host);
            Self::drain_live_par_articles(host);
            self.order_by_names(host);
            self.drain_live_heads(host);
            self.restart_stragglers(host);

            if !downloads_checked {
                host.with_locked_queue(|_| {
                    article_downloads_running = host.active_downloads_len() > 0;
                });
            }

            // (a download held for its probe's connection resumes as soon as the probe has one)
            // (and one held while live PAR's hashing catches up resumes as soon as it has)
            let standby = !article_downloads_running
                && !PROBE_HELD.load(std::sync::atomic::Ordering::Relaxed)
                && !crate::parchecker::streaming_session_holding();
            if standby != was_standby {
                host.stat_meter_enter_leave_standby(standby);
                host.work_state_set_downloading(!standby);
                was_standby = standby;
                if standby {
                    self.save_all_partial_state(host);
                }
            }

            if standby {
                wait_interval = (wait_interval * 2).min(2000);
                host.self_standby_wait(wait_interval);
            } else {
                // Nothing started this pass (no free connection, the download limit, a hold,
                // pause): wait up to 5 ms, but go on at once when an article thread ends, work
                // is added, the work state changes or the coordinator is stopped (all of these
                // signal `wait_lock`). A blind 5 ms sleep here capped a fast line.
                if !download_started {
                    host.self_busy_wait(5);
                }
                host.stat_meter_add_zero_speed();
                wait_interval = 100;
            }

            let now = host.opts().cur_time;
            if last_reset != now {
                // F16a: the fleets' failover order, as their members show it
                host.with_locked_queue(|dq_ptr| crate::fleethold::refresh_all_host(host, dq_ptr));
                host.server_pool_close_unused();
                self.reset_hanging_downloads(host);
                if !standby {
                    self.save_all_partial_state(host);
                }
                host.stat_meter_interval_check();
                host.log_interval_check();
                self.adjust_downloads_limit(host);
                host.set_standby_mode(standby);
                last_reset = host.opts().cur_time;
            }
        }

        self.wait_jobs(host);
        self.save_all_partial_state(host);
        self.save_queue_if_changed(host);
        self.save_all_file_state(host);
        // The volume stats counted since the last interval check (at most a second's
        // worth, or all of them for a daemon stopped within its first second of
        // downloading) would otherwise be lost.
        host.stat_meter_save_if_changed();
        // Saves run inline again; the queued ones reach the disk before the loop exits.
        drop(async_saves);

        host.log(
            crate::queuesubsys_host::MK_DEBUG,
            b"Exiting QueueCoordinator-loop",
        );
    }

    /// Adds the collection the handle at `uptr_addr` owns and returns its id
    /// (0 when it went to history and is not kept there). The id is read
    /// under the queue lock: once the lock is released another thread may
    /// free the collection, so the caller must not touch it afterwards.
    pub(crate) fn add_nzb_file_to_queue(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        uptr_addr: usize,
        url_ptr: NzbRef,
        add_first: bool,
    ) -> i32 {
        host.log(
            crate::queuesubsys_host::MK_DEBUG,
            b"Adding NZBFile to queue",
        );
        host.with_locked_queue(|dq_ptr| {
            let opts = host.opts();
            // Read raw NzbInfo* from std::unique_ptr<NzbInfo>* at uptr_addr
            let raw_nzb_ptr = unsafe { *(uptr_addr as *const usize) };
            let added_nzb_ptr = NzbRef::from_addr(raw_nzb_ptr);

            host.dq_notify(
                dq_ptr,
                crate::queuesubsys_host::ASPECT_NZB_FOUND,
                added_nzb_ptr,
                FileRef::NONE,
            );

            let nzb = host.nzb_snap(added_nzb_ptr, false);
            let delete_status = nzb.delete_status;

            if delete_status != DeleteStatus::None {
                let flen = host.nzb_file_len(added_nzb_ptr);
                let mut all_paused = flen > 0;
                for i in 0..flen {
                    let fp = host.nzb_file_at(added_nzb_ptr, i);
                    let f = host.file_snap(fp);
                    all_paused &= f.paused;
                    if opts.server_mode {
                        host.disk_discard_file(f.id, true, false, false);
                    }
                }
                host.nzb_set_int(
                    added_nzb_ptr,
                    crate::queuesubsys_host::NZB_INT_DELETE_PAUSED,
                    i32::from(all_paused),
                );
            }

            if delete_status == DeleteStatus::None {
                if opts.dupe_check && nzb.dupe_mode != DupeMode::Force {
                    self.check_dupe_file_infos(host, added_nzb_ptr);
                }
                host.queue_insert_owned(dq_ptr, uptr_addr, url_ptr, add_first);
            } else {
                host.queue_insert_owned(dq_ptr, uptr_addr, NzbRef::NONE, true);
            }

            if url_ptr.is_some() {
                let url_snap = host.nzb_snap(url_ptr, false);
                host.nzb_set_int(
                    added_nzb_ptr,
                    crate::queuesubsys_host::NZB_INT_ID,
                    url_snap.id,
                );
                host.queue_remove(dq_ptr, url_ptr);
            }

            let cur_nzb = host.nzb_snap(added_nzb_ptr, false);
            if delete_status == DeleteStatus::None {
                let mut msg = b"Collection ".to_vec();
                msg.extend_from_slice(&cur_nzb.name);
                msg.extend_from_slice(b" added to queue");
                host.nzb_print_message(added_nzb_ptr, crate::queuesubsys_host::MK_INFO, &msg);
            }

            if delete_status != DeleteStatus::Manual {
                host.dq_notify(
                    dq_ptr,
                    crate::queuesubsys_host::ASPECT_NZB_ADDED,
                    added_nzb_ptr,
                    FileRef::NONE,
                );
            }

            let mut added_id = if added_nzb_ptr.is_some() {
                cur_nzb.id
            } else {
                0
            };
            if delete_status != DeleteStatus::None {
                host.queue_remove(dq_ptr, added_nzb_ptr);
                if host.history_find_by_id(dq_ptr, cur_nzb.id) == 0 {
                    added_id = 0;
                }
            }

            host.dq_save(dq_ptr);
            added_id
        })
    }

    pub(crate) fn check_dupe_file_infos(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        nzb_ptr: NzbRef,
    ) {
        host.log(crate::queuesubsys_host::MK_DEBUG, b"CheckDupeFileInfos");
        if nzb_ptr.is_none() {
            return;
        }
        let flen = host.nzb_file_len(nzb_ptr);
        if flen == 0 {
            return;
        }
        let opts = host.opts();
        let mut snaps = Vec::with_capacity(flen);
        let mut sizes = Vec::with_capacity(flen);
        for i in 0..flen {
            let f = host.file_snap(host.nzb_file_at(nzb_ptr, i));
            sizes.push(f.size);
            snaps.push(f);
        }
        let names: Vec<&[u8]> = snaps.iter().map(|f| f.filename.as_slice()).collect();
        let mut dupes = vec![0usize; flen];
        let count = find_dupe_file_indices(&names, &sizes, &mut dupes);
        for &idx in &dupes[..count] {
            let f = &snaps[idx];
            let mut msg = b"File \"".to_vec();
            msg.extend_from_slice(&f.filename);
            msg.extend_from_slice(b"\" appears twice in collection, adding only the biggest file");
            host.log(crate::queuesubsys_host::MK_WARNING, &msg);
            host.nzb_update_deleted_stats(nzb_ptr, f.ptr);
            host.nzb_remove_file(nzb_ptr, f.ptr);
            if opts.server_mode {
                host.disk_discard_file(f.id, true, false, false);
            }
        }
    }

    fn discard_temp_files(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        opts: &crate::queuesubsys_host::GlobalOptsSnap,
        file: &crate::queuesubsys_host::FileSnap,
    ) {
        discard_temp_files_host(host, opts, file);
    }

    pub(crate) fn fail_over_dead_pick(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        dq_ptr: usize,
        nzb_id: i32,
        samples: i32,
        missing_servers: i32,
        active_servers: i32,
        recovered_at_start: i32,
    ) {
        let nzb_ptr = host.queue_find_by_id(dq_ptr, nzb_id);
        if nzb_ptr.is_none() {
            return;
        }
        let nzb = host.nzb_snap(nzb_ptr, false);
        if nzb.deleting
            || nzb.parking
            || nzb.delete_status != DeleteStatus::None
            || direct_unpack_verified(nzb.direct_unpack_status)
            || crate::postproc::direct_unpack_splice_in_progress_or_placed(nzb.id)
        {
            return;
        }
        let own_success = nzb.current_success_articles
            - (nzb.dupe_recovered_articles - recovered_at_start).max(0);
        if own_success >= DUPE_PROBE_MIN_ALIVE_SAMPLES {
            return;
        }
        let opts = host.opts();
        let backup = if crate::dupecoord::fails_over_snap(&opts, &nzb) {
            crate::dupecoord::find_dupe_backup_host(
                host,
                &opts,
                dq_ptr,
                nzb.ptr,
                &nzb.name,
                &nzb.dupe_key,
            )
            .filter(|(_, b)| !crate::dupecoord::locked_host(host, b.ptr))
        } else {
            None
        };
        let Some((_, backup_nzb)) = backup else {
            return;
        };
        if backup_continues_extraction(host, &opts, &nzb, &backup_nzb)
            || !crate::dupecoord::dupe_failover_warranted_inline(
                nzb.dupe_score,
                0,
                backup_nzb.dupe_score,
            )
        {
            return;
        }
        note_cannot_continue(host, &opts, &nzb, &backup_nzb);
        let mut msg = b"Failing over ".to_vec();
        msg.extend_from_slice(&nzb.name);
        msg.extend_from_slice(b" to duplicate ");
        msg.extend_from_slice(&backup_nzb.name);
        msg.extend_from_slice(
            format!(
                ": none of {} sampled articles exists on any server ({} of {} servers answered definitively)",
                samples, missing_servers, active_servers
            )
            .as_bytes(),
        );
        host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_WARNING, &crate::releasename::log_name(&msg));
        // judged dead from the sample, whatever its Health says
        host.nzb_set_param(nzb.ptr, crate::dupecoord::PROJECTED_PARAM, Some(b"0.0"));
        crate::fleethold::park_on_health_host(host, dq_ptr, &nzb);
    }

    pub(crate) fn delete_queue_entry(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        dq_ptr: usize,
        file_ptr: FileRef,
    ) -> bool {
        host.file_set_int(file_ptr, crate::queuesubsys_host::FILE_INT_DELETED, 1);
        let mut downloading = false;
        let n = host.active_downloads_len();
        for i in 0..n {
            let ad = host.active_download_at(i);
            if ad.file_ptr == file_ptr {
                downloading = true;
                host.ad_action(ad.ad_ptr, crate::queuesubsys_host::AD_ACT_STOP, 0);
            }
        }
        if !downloading {
            self.delete_file_info(host, dq_ptr, file_ptr, false);
        }
        downloading
    }

    pub(crate) fn set_queue_entry_category(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        nzb_ptr: NzbRef,
        category: &[u8],
    ) -> bool {
        let nzb = host.nzb_snap(nzb_ptr, false);
        if nzb.has_post_info {
            let mut msg = b"Could not change category for ".to_vec();
            msg.extend_from_slice(&nzb.name);
            msg.extend_from_slice(b". File in post-process-stage");
            host.log(crate::queuesubsys_host::MK_ERROR, &msg);
            return false;
        }
        let old_dest_dir = nzb.dest_dir;
        host.nzb_set_str(nzb_ptr, crate::queuesubsys_host::NZB_STR_CATEGORY, category);
        host.nzb_action(nzb_ptr, crate::queuesubsys_host::NZB_ACT_BUILD_DEST_DIR);
        let new_nzb = host.nzb_snap(nzb_ptr, false);
        new_nzb.dest_dir == old_dest_dir
            || Self::defer_completed_move(host, nzb_ptr, &old_dest_dir, &new_nzb.dest_dir)
            || host.move_completed_files(nzb_ptr, &old_dest_dir)
    }

    /// A move of completed files onto another disk runs after the queue lock is let go
    /// (recatmove.rs); the job keeps its directory until then.
    fn defer_completed_move(
        host: &crate::queuesubsys_host::QueueSubsysHost,
        nzb_ptr: NzbRef,
        old_dest_dir: &[u8],
        new_dest_dir: &[u8],
    ) -> bool {
        #[cfg(unix)]
        {
            crate::recatmove::defer(host, nzb_ptr, old_dest_dir, new_dest_dir)
        }
        #[cfg(not(unix))]
        {
            let _ = (host, nzb_ptr, old_dest_dir, new_dest_dir);
            false
        }
    }

    pub(crate) fn set_queue_entry_name(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        nzb_ptr: NzbRef,
        name: &[u8],
    ) -> bool {
        let nzb = host.nzb_snap(nzb_ptr, false);
        if nzb.has_post_info {
            let mut msg = b"Could not rename ".to_vec();
            msg.extend_from_slice(&nzb.name);
            msg.extend_from_slice(b". File in post-process-stage");
            host.log(crate::queuesubsys_host::MK_ERROR, &msg);
            return false;
        }
        if name.is_empty() {
            let mut msg = b"Could not rename ".to_vec();
            msg.extend_from_slice(&nzb.name);
            msg.extend_from_slice(b". The new name cannot be empty");
            host.log(crate::queuesubsys_host::MK_ERROR, &msg);
            return false;
        }
        let nice = crate::downloadinfo::make_nice_nzb_name(name, false);
        host.nzb_set_str(nzb_ptr, crate::queuesubsys_host::NZB_STR_NAME, &nice);

        if nzb.kind == crate::queuesubsys_host::NK_URL {
            let mut fn_buf = nice;
            fn_buf.extend_from_slice(b".nzb");
            host.nzb_set_str(nzb_ptr, crate::queuesubsys_host::NZB_STR_FILENAME, &fn_buf);
            return true;
        }

        let old_dest_dir = nzb.dest_dir;
        host.nzb_action(nzb_ptr, crate::queuesubsys_host::NZB_ACT_BUILD_DEST_DIR);
        let new_nzb = host.nzb_snap(nzb_ptr, false);
        new_nzb.dest_dir == old_dest_dir
            || Self::defer_completed_move(host, nzb_ptr, &old_dest_dir, &new_nzb.dest_dir)
            || host.move_completed_files(nzb_ptr, &old_dest_dir)
    }

    pub(crate) fn merge_queue_entries(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        dq_ptr: usize,
        dest_ptr: NzbRef,
        src_ptr: NzbRef,
    ) -> bool {
        let dest = host.nzb_snap(dest_ptr, false);
        let src = host.nzb_snap(src_ptr, false);
        if dest.has_post_info || src.has_post_info {
            let mut msg = b"Could not merge ".to_vec();
            msg.extend_from_slice(&dest.name);
            msg.extend_from_slice(b" and ");
            msg.extend_from_slice(&src.name);
            msg.extend_from_slice(b". File in post-process-stage");
            host.log(crate::queuesubsys_host::MK_ERROR, &msg);
            return false;
        }
        if dest.kind == crate::queuesubsys_host::NK_URL
            || src.kind == crate::queuesubsys_host::NK_URL
        {
            let mut msg = b"Could not merge ".to_vec();
            msg.extend_from_slice(&dest.name);
            msg.extend_from_slice(b" and ");
            msg.extend_from_slice(&src.name);
            msg.extend_from_slice(b". URLs cannot be merged");
            host.log(crate::queuesubsys_host::MK_ERROR, &msg);
            return false;
        }

        crate::postproc::direct_unpack_join_live_par_repair(dest.id);
        crate::postproc::direct_unpack_join_live_par_repair(src.id);
        let old_dest_dir = src.dest_dir.clone();
        host.nzb_set_str(
            src_ptr,
            crate::queuesubsys_host::NZB_STR_CATEGORY,
            &dest.category,
        );
        host.nzb_set_str(
            src_ptr,
            crate::queuesubsys_host::NZB_STR_DEST_DIR,
            &dest.dest_dir,
        );
        if old_dest_dir != dest.dest_dir {
            let _ = host.move_completed_files(src_ptr, &old_dest_dir);
        }

        let mut dc = pack_merge_split_counters(&dest);
        let sc = pack_merge_split_counters(&src);
        merge_counters(&mut dc, &sc);

        host.nzb_merge_lists_and_stats(dest_ptr, src_ptr);
        host.nzb_apply_merge_split_counters(dest_ptr, &dc);

        let mut merged_qf = dest.queued_filename;
        merged_qf.push(b'|');
        merged_qf.extend_from_slice(&src.queued_filename);
        host.nzb_set_str(
            dest_ptr,
            crate::queuesubsys_host::NZB_STR_QUEUED_FILENAME,
            &merged_qf,
        );

        for param in [
            b"DupeFiles".as_slice(),
            crate::twin::PAR_SET_PARAM,
            b"DupeKind".as_slice(),
            crate::donorkind::KIND_PARAM,
            crate::donorkind::ARCHIVE_ENCRYPTED_PARAM,
            b"DupeSampled".as_slice(),
            b"DupeSampledOf".as_slice(),
            crate::dupeintake::INNER_PARAM,
            crate::twinfields::INNER_KEY_PARAM,
            crate::twin::LIVE_VIDEO_PARAM,
            crate::streamrepair_coord::FULL_PAR_FOR_BORROW_PARAM,
        ] {
            host.nzb_set_param(dest_ptr, param, None);
        }
        // a live video match made on either side's earlier files no longer stands
        crate::postproc::forget_dead_volume_confirmations_of(dest.id);
        crate::postproc::forget_dead_volume_confirmations_of(src.id);
        crate::twin::clear_live_evidence_naming(host, dq_ptr, dest.id);
        crate::twin::clear_live_evidence_naming(host, dq_ptr, src.id);

        merge_dupe_par_params(host, dest_ptr, src_ptr);
        // what the source borrowed moves with its files, like its par2 counts
        host.nzb_set_int(
            dest_ptr,
            crate::queuesubsys_host::NZB_INT_DUPE_RECOVERED_ARTICLES,
            dest.dupe_recovered_articles
                .saturating_add(src.dupe_recovered_articles),
        );
        host.nzb_set_int(
            dest_ptr,
            crate::queuesubsys_host::NZB_INT_DUPE_RECOVERED_HOLES,
            dest.dupe_recovered_holes
                .saturating_add(src.dupe_recovered_holes),
        );
        host.nzb_set_i64(
            dest_ptr,
            crate::queuesubsys_host::NZB_I64_DUPE_RECOVERED_BYTES,
            dest.dupe_recovered_bytes
                .saturating_add(src.dupe_recovered_bytes),
        );

        // its repair counts move with its files
        crate::repairsummary::merge(host, dest_ptr, src_ptr);
        host.disk_discard_files(src_ptr);
        crate::dupefallback::par_damage_forget_all(src.id);
        crate::postproc::live_par_time_discard(src.id);
        crate::livewrite::forget(src.id);
        crate::livewrite::forget_nzb_writes(src.id);
        host.queue_remove(dq_ptr, src_ptr);
        true
    }

    pub(crate) fn split_queue_entries(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        dq_ptr: usize,
        file_ptrs: &[FileRef],
        name: &[u8],
    ) -> bool {
        let mut src_nzb_ptr = NzbRef::NONE;
        let mut file_snaps = Vec::with_capacity(file_ptrs.len());

        for &fp in file_ptrs {
            let f = host.file_snap(fp);
            let f_nzb = host.nzb_snap(f.nzb_ptr, false);
            let same_src = src_nzb_ptr.is_none() || f.nzb_ptr == src_nzb_ptr;
            let v = validate_split_file_state(
                f.active_downloads,
                f.completed_articles,
                f_nzb.has_post_info,
                same_src,
            );
            if v != 0 {
                let mut msg = b"Could not split ".to_vec();
                msg.extend_from_slice(&f.filename);
                msg.extend_from_slice(if v == 1 {
                    b". File is already (partially) downloaded"
                } else if v == 2 {
                    b". File in post-process-stage"
                } else {
                    b". The files belong to different collections"
                });
                host.log(crate::queuesubsys_host::MK_ERROR, &msg);
                return false;
            }
            src_nzb_ptr = f.nzb_ptr;
            file_snaps.push(f);
        }

        if src_nzb_ptr.is_none() {
            return false;
        }

        let src_snap = host.nzb_snap(src_nzb_ptr, false);
        crate::postproc::direct_unpack_join_live_par_repair(src_snap.id);
        let (uptr_addr, new_nzb_ptr) = host.alloc_new_nzb_uptr();

        host.nzb_set_str(
            new_nzb_ptr,
            crate::queuesubsys_host::NZB_STR_FILENAME,
            &src_snap.filename,
        );
        host.nzb_set_str(new_nzb_ptr, crate::queuesubsys_host::NZB_STR_NAME, name);
        host.nzb_set_str(
            new_nzb_ptr,
            crate::queuesubsys_host::NZB_STR_CATEGORY,
            &src_snap.category,
        );
        host.nzb_set_int(new_nzb_ptr, crate::queuesubsys_host::NZB_INT_FULL_HASH, 0);
        host.nzb_set_int(
            new_nzb_ptr,
            crate::queuesubsys_host::NZB_INT_FILTERED_HASH,
            0,
        );
        host.nzb_set_int(
            new_nzb_ptr,
            crate::queuesubsys_host::NZB_INT_PRIORITY,
            src_snap.priority,
        );
        host.nzb_action(new_nzb_ptr, crate::queuesubsys_host::NZB_ACT_BUILD_DEST_DIR);
        host.nzb_set_str(
            new_nzb_ptr,
            crate::queuesubsys_host::NZB_STR_QUEUED_FILENAME,
            &src_snap.queued_filename,
        );
        host.nzb_copy_params(new_nzb_ptr, src_nzb_ptr);
        // borrowed par2 counts stay with the source, as its recovered-article count does
        host.nzb_set_param(new_nzb_ptr, PAR_ARTICLES_PARAM, None);
        host.nzb_set_param(new_nzb_ptr, PAR_FILES_PARAM, None);
        // a split-off part is not another post of the fleet: drop its fleet
        // identity, as merge does on its destination
        for param in SPLIT_DROPPED_PARAMS {
            host.nzb_set_param(new_nzb_ptr, param, None);
        }
        // the source lost files: a live video match made on them no longer stands
        crate::postproc::forget_dead_volume_confirmations_of(src_snap.id);
        host.nzb_set_param(src_nzb_ptr, crate::twin::LIVE_VIDEO_PARAM, None);
        crate::twin::clear_live_evidence_naming(host, dq_ptr, src_snap.id);

        let new_init_snap = host.nzb_snap(new_nzb_ptr, false);
        let mut sc = pack_merge_split_counters(&src_snap);
        let mut nc = pack_merge_split_counters(&new_init_snap);
        sc.full_content_hash = 0;
        sc.filtered_content_hash = 0;

        for f in &file_snaps {
            host.dq_notify(
                dq_ptr,
                crate::queuesubsys_host::ASPECT_FILE_DELETED,
                src_nzb_ptr,
                f.ptr,
            );
            host.nzb_transfer_split_file(src_nzb_ptr, new_nzb_ptr, f.ptr);
            let fc = NzbgetRsSplitFileCounters {
                size: f.size,
                remaining_size: f.remaining_size,
                success_size: f.success_size,
                failed_size: f.failed_size,
                missed_size: f.missed_size,
                total_articles: f.total_articles,
                missed_articles: f.missed_articles,
                success_articles: f.success_articles,
                failed_articles: f.failed_articles,
                par_file: i32::from(f.par_file),
                paused: i32::from(f.paused),
            };
            split_transfer_file(&mut sc, &mut nc, &fc);
        }

        host.nzb_apply_merge_split_counters(src_nzb_ptr, &sc);
        host.nzb_apply_merge_split_counters(new_nzb_ptr, &nc);

        host.nzb_action(
            new_nzb_ptr,
            crate::queuesubsys_host::NZB_ACT_UPDATE_MIN_MAX_TIME,
        );
        if host.nzb_completed_files(src_nzb_ptr).is_empty() {
            host.nzb_action(
                src_nzb_ptr,
                crate::queuesubsys_host::NZB_ACT_UPDATE_MIN_MAX_TIME,
            );
        }

        if host.nzb_file_len(src_nzb_ptr) == 0 {
            host.disk_discard_files(src_nzb_ptr);
            crate::dupefallback::par_damage_forget_all(src_snap.id);
            crate::postproc::live_par_time_discard(src_snap.id);
            host.queue_remove(dq_ptr, src_nzb_ptr);
        }

        host.finish_new_nzb_uptr(dq_ptr, uptr_addr);
        true
    }

    pub(crate) fn log_debug_info(&self, host: &crate::queuesubsys_host::QueueSubsysHost) {
        host.with_locked_queue(|dq_ptr| {
            let opts = host.opts();
            host.log(crate::queuesubsys_host::MK_INFO, b"   ---------- Queue");
            let (remaining, remaining_forced) = host.dq_calc_remaining_size(dq_ptr);
            let rem_mb = (remaining as f64) / 1024.0 / 1024.0;
            let forced_mb = (remaining_forced as f64) / 1024.0 / 1024.0;
            host.log(
                crate::queuesubsys_host::MK_INFO,
                format!(
                    "     Remaining: {:.1} MB, Forced: {:.1} MB",
                    rem_mb, forced_mb
                )
                .as_bytes(),
            );
            let dl_state = if opts.pause_download {
                "paused"
            } else if opts.temp_pause_download {
                "temp-paused"
            } else {
                "active"
            };
            let pp_state = if opts.pause_post_process {
                "paused"
            } else {
                "active"
            };
            let sc_state = if opts.pause_scan { "paused" } else { "active" };
            host.log(
                crate::queuesubsys_host::MK_INFO,
                format!(
                    "     Download: {}, Post-process: {}, Scan: {}",
                    dl_state, pp_state, sc_state
                )
                .as_bytes(),
            );
            host.log(
                crate::queuesubsys_host::MK_INFO,
                b"   ---------- QueueCoordinator",
            );
            let active_n = host.active_downloads_len();
            let dl_limit = self
                .downloads_limit
                .load(std::sync::atomic::Ordering::Relaxed);
            host.log(
                crate::queuesubsys_host::MK_INFO,
                format!("    Active Downloads: {}, Limit: {}", active_n, dl_limit).as_bytes(),
            );
            for i in 0..active_n {
                let ad = host.active_download_at(i);
                host.ad_action(ad.ad_ptr, crate::queuesubsys_host::AD_ACT_LOG_DEBUG, 0);
            }
        });
    }

    #[cfg(test)]
    fn get_next_article(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        opts: &crate::queuesubsys_host::GlobalOptsSnap,
        dq_ptr: usize,
    ) -> Option<(
        crate::queuesubsys_host::FileSnap,
        crate::queuesubsys_host::ArticleSnap,
    )> {
        let mut yielded: Vec<(i32, NzbRef)> = Vec::new();
        let (picked, used_paced_fallback) =
            self.pick_next_article(host, opts, dq_ptr, &[], &mut yielded);
        if let Some((ref f, _)) = picked {
            apply_pick_yield(f.nzb_ptr, used_paced_fallback, &yielded);
        }
        picked
    }

    /// `get_next_article`'s pick, side-effect-free with respect to `liveorder` yield state so
    /// the coordinator can retry around `desired_server_id` exhaustion before committing yield.
    /// Returns `(picked, used_paced_fallback)`; callers invoke `apply_pick_yield` only once a
    /// connection is actually acquired for the picked article.
    fn pick_next_article(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        opts: &crate::queuesubsys_host::GlobalOptsSnap,
        dq_ptr: usize,
        excluded_nzbs: &[NzbRef],
        yielded: &mut Vec<(i32, NzbRef)>,
    ) -> (
        Option<(
            crate::queuesubsys_host::FileSnap,
            crate::queuesubsys_host::ArticleSnap,
        )>,
        bool,
    ) {
        let mut checked_files: Vec<FileRef> = Vec::new();
        let cur_date = opts.cur_time;
        // Downloads extracted live, by id: their volumes' extraction order and the lowest
        // unfinished volume (see `liveorder`), looked up once per call.
        let mut orders: Vec<(i32, Option<LiveOrder>)> = Vec::new();
        // The queue, read once per call, and only as far as the pick needs: each pass of the
        // loop below that finds a file with nothing left to fetch (all its articles in flight)
        // goes round again, and the coordinator calls this every few milliseconds whether or
        // not a connection is free. Re-reading a thousand-item queue whole per pass kept it
        // busy most of the time (6790); most items (paused, held, lower priority) need only
        // their priority and paused file count. Choosing an article changes nothing read here;
        // the chosen collection is read afresh before it is used.
        let queue: Vec<PickEntry> = (0..host.queue_len(dq_ptr))
            .map(|i| PickEntry::read(host, host.queue_at(dq_ptr, i), i))
            .collect();
        // The queue's copies by duplicate key, indexed once per call when first needed (see
        // `has_active_dupe`).
        let mut copies_by_key: Option<CopiesByKey> = None;
        // Downloads the InterDir budget holds this call: the pick goes round without them.
        let mut budget_held: Vec<NzbRef> = Vec::new();
        // A download paced to its direct unpack gives its connections to the rest of the queue
        // (its volumes ahead of unpack are passed over) while another download can use them.
        // When nothing else can, the pick goes round once more with pacing as before.
        let mut yield_paced = true;
        let mut used_paced_fallback = false;

        loop {
            // Under PostStrategy=Sequential (0), finish downloading the active NZB before starting
            // another at equal or lower priority (higher-priority / Force / extra_priority still pass).
            // Ignore fully-paused NZBs, downloads excluded in this pass (`conn_blocked`), and
            // (during pass 1) unpack-paced downloads whose spare connections may go to the next job.
            let seq_active_priority = sequential_active_priority(
                opts.post_strategy,
                &queue,
                yield_paced,
                excluded_nzbs,
                |e| crate::liveorder::is_unpack_pacing(e.snap(host).id),
            );
            let mut best_file: Option<(
                crate::queuesubsys_host::NzbSnap,
                crate::queuesubsys_host::FileSnap,
                Option<usize>,
            )> = None;
            let mut prop_wait_file: Option<(
                crate::queuesubsys_host::NzbSnap,
                crate::queuesubsys_host::FileSnap,
            )> = None;

            for entry in &queue {
                let (nzb_ptr, flen) = (entry.ptr, entry.file_len);
                if sequential_blocks_entry(
                    opts.post_strategy,
                    opts.download_held,
                    seq_active_priority,
                    entry.active_downloads,
                    entry.has_post_info,
                    entry.has_extra_priority,
                    entry.priority,
                ) {
                    continue;
                }

                let entry_ep =
                    entry.has_extra_priority && (opts.post_strategy != 0 || entry.has_post_info);
                let nzb_higher = match &best_file {
                    None => true,
                    Some((best_nzb, _, _)) => {
                        let best_ep = best_nzb.has_extra_priority
                            && (opts.post_strategy != 0 || best_nzb.has_post_info);
                        if entry_ep == best_ep {
                            entry.priority > best_nzb.priority
                        } else {
                            entry_ep && !best_ep
                        }
                    }
                };

                let nzb_paused = entry.is_paused();

                if nzb_higher
                    && !nzb_paused
                    && !excluded_nzbs.contains(&nzb_ptr)
                    && !budget_held.contains(&nzb_ptr)
                    && !interdir_budget_skips(host, entry, cur_date)
                    && !self.has_active_dupe(host, &queue, entry.snap(host), &mut copies_by_key)
                    && ((!opts.pause_download && !opts.quota_reached)
                        || entry.snap(host).force_priority)
                {
                    let nzb = entry.snap(host);
                    // Live PAR's hashing is behind: no new article of this download until
                    // it catches up (bounded), rather than parking articles to read back.
                    if crate::parchecker::streaming_session_holds_downloads(nzb.id) {
                        continue;
                    }
                    let propagation_delay = opts.propagation_delay;
                    let order = cached_live_order(&mut orders, host, nzb_ptr, nzb.id);
                    let (unpack_pace_cap, has_urgent, pace_active) = match order {
                        Some(o) => (o.unpack_pace_cap, o.has_urgent, o.pace_active),
                        None => (None, false, false),
                    };
                    // A par2 file with articles to fetch seen earlier in the list: the window
                    // does not go ahead of it (live PAR reads it early).
                    let mut par_before = false;
                    for j in 0..flen {
                        let fp = host.nzb_file_at(nzb_ptr, j);
                        if checked_files.contains(&fp) {
                            continue;
                        }
                        let f = host.file_snap(fp);
                        if f.paused || f.deleted {
                            continue;
                        }
                        let par_file = f.par_file;
                        let prop_wait = is_propagation_wait(f.time, propagation_delay, cur_date);
                        if !prop_wait {
                            // When unpack pacing is heavily engaged (lag past HARD, disk stall,
                            // wait-overflow bulk cap, or bucket debt backed up), cap concurrent
                            // dispatches for archive volumes ahead of unpack while leaving par2,
                            // extra-priority, urgent, the volume unpack is actually reading (and
                            // lookahead window volumes while unpack is waiting) unthrottled.
                            // While another download can use the connections, a paced
                            // download's volumes ahead of unpack are passed over entirely.
                            if !has_urgent
                                && !par_file
                                && !f.extra_priority
                                && ((yield_paced && pace_active)
                                    || unpack_pace_cap
                                        .is_some_and(|cap| nzb.active_downloads >= cap))
                                && order.as_ref().and_then(|o| o.pace_exempt(&f.filename))
                                    == Some(false)
                            {
                                if yield_paced
                                    && pace_active
                                    && !yielded.iter().any(|&(id, _)| id == nzb.id)
                                {
                                    yielded.push((nzb.id, nzb.ptr));
                                }
                                continue;
                            }
                            // A volume of a set extracted live, within the window: taken in
                            // extraction order before the download's other files (a par2
                            // file ahead of it keeps its place: live PAR reads it early).
                            let rank = order.as_ref().and_then(|o| o.window_rank(&f.filename));
                            let higher = match &best_file {
                                None => true,
                                Some((best_nzb, bf, best_rank)) => {
                                    (f.extra_priority == bf.extra_priority
                                        && nzb.priority > best_nzb.priority)
                                        || (f.extra_priority && !bf.extra_priority)
                                        || (f.extra_priority == bf.extra_priority
                                            && best_nzb.ptr == nzb.ptr
                                            && !par_before
                                            && rank.is_some_and(|r| best_rank.is_none_or(|b| r < b)))
                                        || (f.extra_priority == bf.extra_priority
                                            && best_nzb.ptr == nzb.ptr
                                            && live_index_first(opts, &f, bf))
                                }
                            };
                            if higher {
                                best_file = Some((nzb.clone(), f, rank));
                            }
                            par_before |= par_file;
                        } else if prop_wait_file
                            .as_ref()
                            .is_none_or(|(_, pw)| f.time < pw.time)
                        {
                            prop_wait_file = Some((nzb.clone(), f));
                        }
                    }
                }
            }

            let Some((mut nzb, mut file, _)) = best_file else {
                // Nothing else can use the connections: pace the passed-over downloads as
                // before (their articles go out and sleep at unpack speed).
                if yield_paced && !yielded.is_empty() {
                    yield_paced = false;
                    used_paced_fallback = true;
                    continue;
                }
                if let Some((pw_nzb, pw_file)) = prop_wait_file {
                    let prev_logged = self
                        .propagation_wait_logged_id
                        .load(std::sync::atomic::Ordering::Relaxed);
                    if pw_file.id != prev_logged {
                        self.propagation_wait_logged_id
                            .store(pw_file.id, std::sync::atomic::Ordering::Relaxed);
                        let (posted_min, start_min) = calc_propagation_wait_log_mins(
                            pw_file.time,
                            opts.propagation_delay,
                            cur_date,
                        );
                        let mut msg = b"Holding ".to_vec();
                        msg.extend_from_slice(&pw_nzb.name);
                        msg.push(crate::paths::PATH_SEPARATOR);
                        msg.extend_from_slice(&pw_file.filename);
                        msg.extend_from_slice(
                            format!(
                                " due to PropagationDelay: posted {} min ago, download starts in {} min",
                                posted_min, start_min
                            )
                            .as_bytes(),
                        );
                        host.nzb_print_message(
                            pw_nzb.ptr,
                            crate::queuesubsys_host::MK_DETAIL,
                            &msg,
                        );
                    }
                }
                break;
            };
            // The snapshot was taken at the start of the call (see `queue`).
            nzb = host.nzb_snap(nzb.ptr, false);

            // The InterDir budget, for the download actually picked (checked earlier, a
            // lower-priority item met first in the queue would take the room of a higher one).
            // FORCE starts regardless; the check still reserves its room.
            if let Some(entry) = queue.iter().find(|e| e.ptr == nzb.ptr) {
                let mut dupe_held =
                    |e: &PickEntry| self.has_active_dupe(host, &queue, e.snap(host), &mut copies_by_key);
                if !interdir_budget_admits(host, &queue, entry, cur_date, &mut dupe_held) {
                    budget_held.push(nzb.ptr);
                    continue;
                }
            }

            // Headers a live extraction waits for come before anything else, including
            // speculative DirectRename first-article probes.
            let skip_urgent = orders
                .iter()
                .find(|(id, _)| *id == nzb.id)
                .is_some_and(|(_, o)| o.as_ref().is_some_and(|lo| !lo.has_urgent));
            if !skip_urgent {
                if let Some((f1, a1)) = self.get_next_urgent_article(host, opts, &nzb) {
                    self.propagation_wait_logged_id
                        .store(0, std::sync::atomic::Ordering::Relaxed);
                    return (Some((f1, a1)), used_paced_fallback);
                }
            }

            if opts.direct_rename
                && nzb.direct_rename_status <= DirectRenameStatus::Running
                && !nzb.all_first
            {
                if let Some((f1, a1)) = self.get_next_first_article(host, opts, &nzb) {
                    self.propagation_wait_logged_id
                        .store(0, std::sync::atomic::Ordering::Relaxed);
                    return (Some((f1, a1)), used_paced_fallback);
                }
            }

            // `file` was read before the direct-rename pass, which may have
            // loaded this file's articles meanwhile: decide on a fresh read.
            file = self.ensure_articles_loaded(host, opts, &nzb, file.ptr);

            if let Some((idx, mut art)) = host.file_first_undefined_article(file.ptr) {
                if file.dupe_cutover && art.dupe_fallback_round == 0 {
                    art.dupe_proactive = true;
                    host.article_edit(art.ptr, crate::qarticle::ArticleEdit::Proactive(true));
                    let ok = self.with_donor_cache(|cache| {
                        crate::dupefallback::try_fallback_host(
                            cache, host, opts, dq_ptr, &mut nzb, &mut file, idx, &mut art,
                        )
                    });
                    art.dupe_proactive = ok;
                    host.article_edit(art.ptr, crate::qarticle::ArticleEdit::Proactive(ok));
                }
                self.propagation_wait_logged_id
                    .store(0, std::sync::atomic::Ordering::Relaxed);
                return (Some((file, art)), used_paced_fallback);
            }

            if checked_files.capacity() < 100 {
                checked_files.reserve(100);
            }
            checked_files.push(file.ptr);
        }

        (None, false)
    }

    /// An article a live extraction waits for before it can go on (see `liveorder::urge`): the
    /// one holding a header byte it asked for, or the next one of a volume it needs whole.
    fn get_next_urgent_article(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        opts: &crate::queuesubsys_host::GlobalOptsSnap,
        nzb: &crate::queuesubsys_host::NzbSnap,
    ) -> Option<(
        crate::queuesubsys_host::FileSnap,
        crate::queuesubsys_host::ArticleSnap,
    )> {
        use crate::liveorder::Urgent;
        let urgent = crate::liveorder::urgent(nzb.id);
        if urgent.is_empty() {
            return None;
        }
        let flen = host.nzb_file_len(nzb.ptr);
        for u in urgent {
            let found = (0..flen).map(|i| host.nzb_file_at(nzb.ptr, i)).find(|&fp| {
                let f = host.file_snap(fp);
                !f.deleted && !f.paused && f.filename.eq_ignore_ascii_case(u.name())
            });
            let Some(fp) = found else {
                // Finished (or not in the queue): nothing to hand out.
                crate::liveorder::done_urgent(nzb.id, &u);
                continue;
            };
            let f = self.ensure_articles_loaded(host, opts, nzb, fp);
            let n = f.articles_len;
            // (a file led by duplicates gets its articles from them, in the usual order)
            if n == 0 || f.dupe_cutover {
                continue;
            }
            let candidates: Vec<usize> = match &u {
                Urgent::Whole { .. } => match host.file_first_undefined_article(fp) {
                    Some((_, art)) => return Some((f, art)),
                    None => {
                        if (0..n).any(|i| {
                            let a = host.article_at(fp, i);
                            a.status == crate::queuesubsys_host::AI_UNDEFINED
                                && host.article_proof_held(a.ptr)
                        }) {
                            continue;
                        }
                        Vec::new()
                    }
                },
                Urgent::At { offset, .. } => {
                    let known: Vec<Option<(u64, u64)>> = (0..n)
                        .map(|i| {
                            let a = host.article_at(fp, i);
                            (a.segment_offset >= 0 && a.segment_size > 0)
                                .then(|| (a.segment_offset as u64, a.segment_size as u64))
                        })
                        .collect();
                    let total = if f.decoded_file_size > 0 {
                        f.decoded_file_size
                    } else {
                        f.size
                    }
                    .max(0) as u64;
                    let idx = crate::liveorder::article_for(*offset, &known, n, total);
                    let placed = known[idx].is_some_and(|(o, s)| o <= *offset && *offset < o + s);
                    if placed {
                        vec![idx]
                    } else {
                        // Placed by estimate: its neighbours too.
                        let mut c = vec![idx, (idx + 1).min(n - 1), idx.saturating_sub(1)];
                        c.dedup();
                        c
                    }
                }
            };
            let mut held = false;
            for i in candidates {
                let a = host.article_at(fp, i);
                if a.status == crate::queuesubsys_host::AI_UNDEFINED {
                    // held for a twin proof: still wanted, handed out once released
                    if host.article_proof_held(a.ptr) {
                        held = true;
                        continue;
                    }
                    return Some((f, a));
                }
            }
            if held {
                continue;
            }
            // Handed out already: asked again if the extraction still waits once it is written.
            crate::liveorder::done_urgent(nzb.id, &u);
        }
        None
    }

    /// Starts direct unpack for downloads in which the headers of a set's first volume are now
    /// written (`livewrite::take_new_heads`), on the same terms as when a volume completes:
    /// the set is then read while it downloads, from before its first volume is complete.
    /// One that cannot start yet (direct rename still running, another unpack busy) is tried
    /// again a little later; its completed volumes start it as before anyway.
    fn drain_live_heads(&self, host: &crate::queuesubsys_host::QueueSubsysHost) {
        let now = crate::liveorder::now_ms();
        let due: Vec<i32> = {
            let mut pending = PENDING_HEADS.lock().unwrap_or_else(|e| e.into_inner());
            for id in crate::livewrite::take_new_heads() {
                if !pending.iter().any(|(p, _)| *p == id) {
                    pending.push((id, 0));
                }
            }
            if pending.iter().all(|(_, at)| *at > now) {
                return;
            }
            let (due, later): (Vec<_>, Vec<_>) = pending.drain(..).partition(|(_, at)| *at <= now);
            *pending = later;
            due.into_iter().map(|(id, _)| id).collect()
        };
        let mut again = Vec::new();
        host.with_locked_queue(|dq_ptr| {
            for id in due {
                let nzb_ptr = host.queue_find_by_id(dq_ptr, id);
                if nzb_ptr.is_none() {
                    continue;
                }
                let nzb = host.nzb_snap(nzb_ptr, false);
                if nzb.direct_unpack_status != DirectUnpackStatus::None || nzb.is_download_completed {
                    // Running (it picks the volume up itself), done, or the download is over.
                    continue;
                }
                if !live_extraction_allowed(host, nzb_ptr, &nzb) {
                    // Never extracted live (unpack off for it, nothing written to disk).
                    continue;
                }
                // The set's extraction order from now on (by the names it has now, after a
                // direct rename), also while direct rename runs.
                {
                    if let Some(order) = head_name(id)
                        .and_then(|first| live_set_order(host, nzb_ptr, Some(&first)))
                    {
                        crate::liveorder::set_order(id, &order);
                    }
                }
                if !crate::directrenamer::holds_direct_unpack_host(host, &nzb) {
                    host.prepost_queue_changed(
                        dq_ptr,
                        crate::queuesubsys_host::ASPECT_LIVE_HEAD,
                        nzb_ptr,
                        FileRef::NONE,
                    );
                    if host.nzb_snap(nzb_ptr, false).direct_unpack_status != DirectUnpackStatus::None {
                        continue;
                    }
                }
                again.push((id, now + LIVE_HEAD_RETRY_MS));
            }
        });
        if !again.is_empty() {
            let mut pending = PENDING_HEADS.lock().unwrap_or_else(|e| e.into_inner());
            for (id, at) in again {
                if !pending.iter().any(|(p, _)| *p == id) {
                    pending.push((id, at));
                }
            }
        }
    }

    /// Downloads whose file names already show a set direct unpack will extract (its first
    /// volume and the rest) take it in extraction order from their start: the names are only a
    /// download preference, direct unpack itself starts from the headers once they are written
    /// (`drain_live_heads`), and registers the order again then by the names it has by then.
    fn order_by_names(&self, host: &crate::queuesubsys_host::QueueSubsysHost) {
        let now = crate::liveorder::now_ms();
        if now < NEXT_ORDER_BY_NAME_MS.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        NEXT_ORDER_BY_NAME_MS.store(now + 500, std::sync::atomic::Ordering::Relaxed);
        if !host.opts().direct_unpack {
            return;
        }
        host.with_locked_queue(|dq_ptr| {
            let mut seen = ORDER_BY_NAME_SEEN.lock().unwrap_or_else(|e| e.into_inner());
            let mut present = Vec::new();
            for i in 0..host.queue_len(dq_ptr) {
                let nzb_ptr = host.queue_at(dq_ptr, i);
                let nzb = host.nzb_snap(nzb_ptr, false);
                present.push(nzb.id);
                if seen.contains(&nzb.id) {
                    continue;
                }
                if nzb.direct_unpack_status != DirectUnpackStatus::None
                    || crate::liveorder::ranks(nzb.id).is_some()
                {
                    seen.push(nzb.id);
                    continue;
                }
                // (looked at again while it may not be extracted live: that can change)
                if !live_extraction_allowed(host, nzb_ptr, &nzb) {
                    continue;
                }
                seen.push(nzb.id);
                if let Some(order) = live_set_order(host, nzb_ptr, None) {
                    crate::liveorder::set_order(nzb.id, &order);
                }
            }
            seen.retain(|id| present.contains(id));
        });
    }

    /// A live PAR session starts only when a par2 file of the job completes. A job whose par2
    /// index completed earlier had none after a restart (or a start that was refused): it ran
    /// without one until its next par2 file completed, a recovery volume at the very end, and
    /// that session read every byte downloaded meanwhile back from disk (6790 job 2466: 86 GB).
    /// Such a job, still downloading data (an unpaused data file queued), gets its completed
    /// index queued as the start again (the same path as its completion), retried while it has
    /// no session as [`live_rearm_policy`] says (a start the memory refused for now waits for
    /// the pool to give a reservation back, without a cap). A job seen with a session is not
    /// re-armed when that session ends (within this run of the daemon).
    fn rearm_live_par_sessions(host: &crate::queuesubsys_host::QueueSubsysHost) {
        use std::sync::atomic::Ordering;
        let now = crate::liveorder::now_ms();
        // A reservation given back to the pool wakes the check at once: a start refused for
        // now runs before the waiting download writes much more (each byte written before its
        // session starts is kept or read back later).
        let woken = rearm_woken_by_release(crate::parlive::pool_releases());
        if now < NEXT_LIVE_REARM_CHECK_MS.load(Ordering::Relaxed) && !woken {
            return;
        }
        NEXT_LIVE_REARM_CHECK_MS.store(now + LIVE_REARM_CHECK_MS, Ordering::Relaxed);
        if !live_par_syndromes(&host.opts()) {
            return;
        }
        let mut rearmed = LIVE_REARMED.lock().unwrap_or_else(|e| e.into_inner());
        let mut queued_ids = std::collections::HashSet::new();
        let mut starts = Vec::new();
        host.with_locked_queue(|dq| {
            // Read under the queue lock: a completion queues its file under it too.
            let pending = crate::parchecker::streaming_session_pending_completed_jobs();
            for i in 0..host.queue_len(dq) {
                let ptr = host.queue_at(dq, i);
                if ptr.is_none() {
                    continue;
                }
                let nzb = host.nzb_snap(ptr, false);
                queued_ids.insert(nzb.id);
                if crate::parchecker::streaming_session_has_session(nzb.id) {
                    rearmed.insert(nzb.id, (now, u32::MAX));
                    if live_start_refusal(nzb.id).is_some() {
                        clear_live_start_refusal(nzb.id);
                    }
                    continue;
                }
                // Its par2 blocks need more than the configured ParBuffer: no retry can start
                // it (each would parse the index and log the refusal again).
                let refusal = live_start_refusal(nzb.id);
                if matches!(refusal, Some(LiveRefusal::Permanent { .. })) {
                    continue;
                }
                if pending.contains(&nzb.id) {
                    // A completion of it waits to be drained (maybe a start re-armed here):
                    // not now. A re-armed start still waiting delays its retry; a first
                    // re-arm only waits for the next check.
                    if let Some(entry) = rearmed.get_mut(&nzb.id) {
                        entry.0 = now;
                    }
                    continue;
                }
                // After a restart the damage record is rebuilt from the queue first, so the
                // session's catch-up knows each damaged file's holes.
                seed_damage_after_restart(host, ptr, &nzb);
                let damaged =
                    crate::pardamage::has_damage_with_par(nzb.id, crate::fsops::path(&nzb.dest_dir));
                // A damaged download is tried again at every check, up to
                // LIVE_REARM_DAMAGED_ATTEMPTS times: a start is refused (silently, as cancelled)
                // when the job's files change between its capture and its install, which is
                // common right as damage is found (recovery volumes unpaused, headers rebuilt,
                // stream repair starting), and a retry two minutes later comes after the end.
                // A start the memory refused for now (the job before still holds its session
                // in post-processing, maybe for a long unpack or a move; or memory pressure
                // lowered the effective ParBuffer) waits for the pool to give a reservation
                // back, then is tried at the next check, with no attempt cap: until the
                // session starts every write is kept or read back later. Memory pressure
                // easing is no pool release, so such a start is also tried every
                // LIVE_REARM_BUSY_MS.
                let made = rearmed.get(&nzb.id).map_or(0, |&(_, n)| n);
                let (retry, cap) = live_rearm_policy(refusal, damaged, crate::parlive::pool_releases(), made);
                if rearmed.get(&nzb.id).is_some_and(|&(at, attempts)| {
                    attempts >= cap || now < at.saturating_add(retry)
                }) || !live_start_context_matches(&nzb, crate::fsops::path(&nzb.dest_dir), true)
                {
                    continue;
                }
                // Only while something is still to come: what is on disk already is read once
                // either way (a restart's seeding replay, counted and logged), the point is to
                // hash the rest from RAM. Recovery volumes count: a damaged download's repair
                // still finishes live while they download (damage in its last data file).
                let downloading = (0..host.nzb_file_len(ptr)).any(|j| {
                    let file = host.file_snap(host.nzb_file_at(ptr, j));
                    !file.deleted && !file.paused
                });
                if !downloading && !crate::parchecker::streaming_has_checkpoint(nzb.id) {
                    continue;
                }
                if let Some((volume, file)) = live_start_file(host, ptr) {
                    starts.push((nzb, file, volume));
                }
            }
        });
        rearmed.retain(|id, _| queued_ids.contains(id));
        let gone: Vec<i32> = LIVE_START_REFUSALS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .filter(|id| !queued_ids.contains(id))
            .collect();
        for id in gone {
            clear_live_start_refusal(id);
        }
        let mut told = LIVE_REARM_TOLD.lock().unwrap_or_else(|e| e.into_inner());
        told.retain(|id, _| queued_ids.contains(id));
        for (nzb, file, volume) in starts {
            // A queued retry of a start refused for now waits for the next session release (or
            // LIVE_REARM_BUSY_MS) again if it fails without a new refusal: a cancelled start
            // (the job's files changed) keeps its busy record (`record_live_start_failure`).
            let kind = {
                let mut refusals = LIVE_START_REFUSALS.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(LiveRefusal::Busy { releases }) = refusals.get_mut(&nzb.id) {
                    *releases = crate::parlive::pool_releases();
                }
                refusals.get(&nzb.id).map_or(0, |r| r.kind())
            };
            // An attempt made while a busy refusal is recorded waits for the pool and is not
            // counted: the capped budget is only spent by attempts that were not waiting, so
            // it survives a job bouncing between a busy and another memory refusal.
            let waiting = kind == (LiveRefusal::Busy { releases: 0 }).kind();
            let attempts = rearmed.get(&nzb.id).map_or(0, |&(_, n)| n) + u32::from(!waiting);
            let done_for_volume =
                volume && !waiting && !crate::parchecker::streaming_has_checkpoint(nzb.id);
            rearmed.insert(nzb.id, (now, if done_for_volume { u32::MAX } else { attempts }));
            if let Some(message) = queue_live_start(&nzb, &file) {
                // Told on the first re-armed start and when the refusal it waits on changes
                // kind, not on every retry of a long wait.
                if told.insert(nzb.id, kind) != Some(kind) {
                    host.with_locked_queue(|dq| {
                        let ptr = host.queue_find_by_id(dq, nzb.id);
                        host.nzb_print_message(ptr, crate::queuesubsys_host::MK_DETAIL, &message);
                    });
                }
            }
        }
    }

    /// Asks again for articles a live extraction will wait for that run far longer than the
    /// others (see `liveorder`): the slow request is dropped and the article handed out anew,
    /// which on another connection usually comes in a second.
    fn restart_stragglers(&self, host: &crate::queuesubsys_host::QueueSubsysHost) {
        {
            let g = self
                .active_downloads
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if g.is_empty() {
                return;
            }
        }
        let now = crate::liveorder::now_ms();
        if now < NEXT_STRAGGLER_CHECK_MS.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        NEXT_STRAGGLER_CHECK_MS.store(
            now + STRAGGLER_CHECK_MS,
            std::sync::atomic::Ordering::Relaxed,
        );
        let median_opt = crate::liveorder::median_ms();
        let live_after = median_opt.map(crate::liveorder::hedge_threshold);
        let tail_after = median_opt.map(crate::liveorder::tail_hedge_threshold);
        let extreme_after = median_opt.map(crate::liveorder::extreme_stall_threshold);
        let min_after = [
            Some(crate::liveorder::SIDE_FILE_TAIL_MAX_MS),
            live_after,
            tail_after,
            extreme_after,
        ]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(crate::liveorder::SIDE_FILE_TAIL_MAX_MS);
        self.restart_stragglers_inner(
            host,
            now,
            min_after,
            live_after,
            tail_after,
            extreme_after,
            median_opt,
        );
    }

    /// Test-compatible wrapper invoking [`Self::restart_stragglers_inner`] with a fixed threshold.
    #[cfg(test)]
    fn restart_stragglers_running_for(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        now: u64,
        after: u64,
        median: u64,
    ) {
        self.restart_stragglers_inner(
            host,
            now,
            after,
            Some(after),
            Some(after),
            Some(after),
            Some(median),
        );
    }

    /// Checks slow in-flight articles across all downloads: aborts stalling tail side files,
    /// hedges live-extraction window stragglers (exempting front rank from unpack pacing),
    /// hedges tail stragglers when no other non-side files wait, and hedges extreme stalls.
    #[allow(clippy::too_many_arguments)]
    fn restart_stragglers_inner(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        now: u64,
        min_after: u64,
        live_after: Option<u64>,
        tail_after: Option<u64>,
        extreme_after: Option<u64>,
        median_opt: Option<u64>,
    ) {
        #[cfg(test)]
        straggler_test_pause();
        let min_waiting_after = min_after.max(crate::liveorder::WAITING_HEDGE_MIN_MS);
        // Pure-atomic pre-check avoids taking the DownloadQueue lock every 250 ms when no
        // active download has crossed the earliest straggler threshold.
        let any_candidate = self
            .active_downloads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|ad| {
                if ad.stopped.load(std::sync::atomic::Ordering::SeqCst) {
                    return false;
                }
                match ad.status() {
                    crate::queuesubsys_host::AD_RUNNING => ad
                        .running_since_ms()
                        .is_some_and(|since| now.saturating_sub(since) >= min_after),
                    crate::queuesubsys_host::AD_WAITING => ad
                        .waiting_since_ms()
                        .is_some_and(|since| now.saturating_sub(since) >= min_waiting_after),
                    _ => false,
                }
            });
        if !any_candidate {
            return;
        }
        // The running downloads are read under the queue lock: a download that ended is taken
        // off the list and its file freed (`delete_downloader`) in one locked section, so every
        // download read here has its file still.
        host.with_locked_queue(|_| {
            let slow: Vec<_> = self
                .active_downloads
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .filter_map(|ad| {
                    if ad.stopped.load(std::sync::atomic::Ordering::SeqCst) {
                        return None;
                    }
                    match ad.status() {
                        crate::queuesubsys_host::AD_RUNNING => {
                            let since = ad.running_since_ms()?;
                            (now.saturating_sub(since) >= min_after)
                                .then(|| (ad.clone(), false, since))
                        }
                        crate::queuesubsys_host::AD_WAITING => {
                            let since = ad.waiting_since_ms()?;
                            (now.saturating_sub(since) >= min_waiting_after)
                                .then(|| (ad.clone(), true, since))
                        }
                        _ => None,
                    }
                })
                .collect();
            if slow.is_empty() {
                return;
            }
            let opts = host.opts();
            let mut orders: Vec<(i32, Option<LiveOrder>)> = Vec::new();
            let mut tail_cache: Vec<(i32, (usize, bool))> = Vec::new();
            let still_eligible = |ad: &crate::articledl::NzbgetRsArticleDownloader,
                                  is_waiting: bool,
                                  min_wait: u64| {
                if is_waiting {
                    ad.status() == crate::queuesubsys_host::AD_WAITING
                        && ad
                            .waiting_since_ms()
                            .is_some_and(|t| now.saturating_sub(t) >= min_wait)
                } else {
                    ad.status() == crate::queuesubsys_host::AD_RUNNING
                }
            };
            for (ad, is_waiting, since_ms) in slow {
                let f = host.file_snap(ad.file_ptr);
                if f.deleted {
                    continue;
                }
                let nzb = host.nzb_snap(f.nzb_ptr, false);
                let ran = now.saturating_sub(since_ms);
                let is_side = is_side_file(&f.filename, &opts.ext_cleanup_disk);
                let (remaining_non_par_non_side, has_unstarted_non_par_non_side) =
                    if let Some((_, cached)) = tail_cache.iter().find(|(id, _)| *id == nzb.id) {
                        *cached
                    } else {
                        let mut rem_files = 0usize;
                        let mut has_unstarted = false;
                        let flen = host.nzb_file_len(f.nzb_ptr);
                        for i in 0..flen {
                            let qf = host.file_snap(host.nzb_file_at(f.nzb_ptr, i));
                            if qf.deleted || qf.paused || qf.par_file {
                                continue;
                            }
                            if !is_side_file(&qf.filename, &opts.ext_cleanup_disk) {
                                rem_files += 1;
                                if usize::try_from(
                                    qf.completed_articles
                                        .saturating_add(qf.active_downloads)
                                        .max(0),
                                )
                                .unwrap_or(0)
                                    < qf.articles_len
                                {
                                    has_unstarted = true;
                                }
                            }
                        }
                        tail_cache.push((nzb.id, (rem_files, has_unstarted)));
                        (rem_files, has_unstarted)
                    };

                if is_side
                    && remaining_non_par_non_side == 0
                    && ran >= crate::liveorder::SIDE_FILE_TAIL_MAX_MS
                {
                    if still_eligible(&ad, is_waiting, crate::liveorder::SIDE_FILE_TAIL_MAX_MS)
                        && ad.abort_side_file_tail()
                    {
                        let mut msg = b"Stopping stalled tail side file ".to_vec();
                        msg.extend_from_slice(ad.info_name());
                        let state = if is_waiting { "waiting" } else { "running" };
                        msg.extend_from_slice(
                            format!(
                                ": {state} {:.1} s after payload completed",
                                ran as f64 / 1000.0
                            )
                            .as_bytes(),
                        );
                        host.nzb_print_message(f.nzb_ptr, crate::queuesubsys_host::MK_DETAIL, &msg);
                    }
                    continue;
                }

                if should_skip_straggler_restart(
                    crate::postproc::direct_unpack_splice_in_progress_or_placed(nzb.id),
                    crate::frontiercut::cuts_file(nzb.id, f.id),
                    nzb.dupe_failed_run,
                    crate::articlefetcher::known_missing_everywhere(
                        &host.article_snap(ad.article_ptr).message_id,
                    ),
                ) {
                    continue;
                }

                let (live_window_rank, live_unpack_rank, live_unpack_pacing) =
                    match cached_live_order(&mut orders, host, f.nzb_ptr, nzb.id) {
                        Some(order) => (
                            order.window_rank(&f.filename),
                            order.unpack_rank,
                            order.is_unpack_pacing && !order.unpack_waiting,
                        ),
                        None => (None, None, crate::liveorder::is_unpack_pacing(nzb.id)),
                    };
                let (eff_live, eff_tail, eff_extreme) = if is_waiting {
                    (
                        live_after.map(|t| t.max(crate::liveorder::WAITING_HEDGE_MIN_MS)),
                        tail_after.map(|t| t.max(crate::liveorder::WAITING_HEDGE_MIN_MS)),
                        extreme_after.map(|t| t.max(crate::liveorder::WAITING_HEDGE_MIN_MS)),
                    )
                } else {
                    (live_after, tail_after, extreme_after)
                };
                let action = classify_straggler_action(
                    ran,
                    f.par_file,
                    is_side,
                    remaining_non_par_non_side,
                    has_unstarted_non_par_non_side,
                    live_window_rank,
                    live_unpack_rank,
                    live_unpack_pacing,
                    eff_live,
                    eff_tail,
                    eff_extreme,
                );
                let reason = match action {
                    StragglerAction::None | StragglerAction::AbortSideFileTail => continue,
                    StragglerAction::HedgeLiveWindow => "and the live extraction will wait for it",
                    StragglerAction::HedgeTail => "tail straggler blocking completion",
                    StragglerAction::HedgeExtreme => "extreme per-article stall",
                };

                #[cfg(test)]
                run_straggler_before_restart_hook(&ad);

                // Re-verify before consuming a restart budget or cancelling: an AD_WAITING
                // request that just acquired a connection and transitioned to AD_RUNNING
                // (or finished meanwhile) must not be cancelled.
                if !still_eligible(&ad, is_waiting, min_waiting_after) {
                    continue;
                }
                let slow_server = if is_waiting { None } else { ad.active_server() };
                if !crate::liveorder::note_straggler_restart(
                    nzb.id,
                    ad.article_ptr,
                    slow_server,
                ) {
                    continue;
                }
                // Finished or transitioned to running meanwhile: nothing to ask again.
                if !still_eligible(&ad, is_waiting, min_waiting_after) {
                    continue;
                }
                // Its body read already (decoded and written now): not stopped.
                if !ad.restart_for_live() {
                    continue;
                }
                let median_s = median_opt.unwrap_or(0) as f64 / 1000.0;
                let mut msg = b"Asking again for ".to_vec();
                msg.extend_from_slice(ad.info_name());
                let detail = if is_waiting {
                    format!(
                        ": waiting {:.1} s for connection where articles take {:.1} s ({reason})",
                        ran as f64 / 1000.0,
                        median_s,
                    )
                } else {
                    format!(
                        ": running {:.1} s where articles take {:.1} s ({reason})",
                        ran as f64 / 1000.0,
                        median_s,
                    )
                };
                msg.extend_from_slice(detail.as_bytes());
                host.nzb_print_message(f.nzb_ptr, crate::queuesubsys_host::MK_DETAIL, &msg);
            }
        });
    }

    fn get_next_first_article(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        opts: &crate::queuesubsys_host::GlobalOptsSnap,
        nzb: &crate::queuesubsys_host::NzbSnap,
    ) -> Option<(
        crate::queuesubsys_host::FileSnap,
        crate::queuesubsys_host::ArticleSnap,
    )> {
        if crate::directrenamer::names_need_no_eager_probe_host(host, nzb.ptr) {
            host.nzb_set_int(nzb.ptr, crate::queuesubsys_host::NZB_INT_ALL_FIRST, 1);
            return None;
        }
        let clean_archive_names = crate::directrenamer::names_need_no_rename_host(host, nzb.ptr);
        let flen = host.nzb_file_len(nzb.ptr);
        let mut any_held = false;
        for i in 0..flen {
            let fp = host.nzb_file_at(nzb.ptr, i);
            let mut f = host.file_snap(fp);
            if !f.filename_confirmed
                && should_probe_first_article(clean_archive_names, f.par_file, &f.filename)
            {
                f = self.ensure_articles_loaded(host, opts, nzb, fp);
                if f.articles_len > 0 {
                    let a0 = host.article_at(fp, 0);
                    if a0.status == crate::queuesubsys_host::AI_UNDEFINED {
                        if host.article_proof_held(a0.ptr) {
                            any_held = true;
                        } else {
                            host.nzb_set_direct_rename_status(nzb.ptr, DirectRenameStatus::Running);
                            return Some((f, a0));
                        }
                    }
                }
            }
        }
        if !any_held {
            host.nzb_set_int(nzb.ptr, crate::queuesubsys_host::NZB_INT_ALL_FIRST, 1);
        }
        None
    }

    fn start_article_download(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        opts: &crate::queuesubsys_host::GlobalOptsSnap,
        nzb: &crate::queuesubsys_host::NzbSnap,
        file: &crate::queuesubsys_host::FileSnap,
        art: &crate::queuesubsys_host::ArticleSnap,
        conn_ptr: usize,
    ) {
        host.log(
            crate::queuesubsys_host::MK_DEBUG,
            b"Starting new ArticleDownloader",
        );
        let attach_analyzer = art.part_number == 1
            && !opts.raw_article
            && (opts.direct_rename
                || opts.dupe_article_fallback != crate::queuesubsys_host::DAF_NONE);

        let mut info_name = nzb.name.clone();
        info_name.push(crate::paths::PATH_SEPARATOR);
        info_name.extend_from_slice(&file.filename);
        info_name
            .extend_from_slice(format!(" [{}/{}]", art.part_number, file.articles_len).as_bytes());

        host.start_article_download(file.ptr, art.ptr, conn_ptr, attach_analyzer, &info_name);
    }

    fn unpause_streaming_par_volumes(
        host: &crate::queuesubsys_host::QueueSubsysHost,
        nzb_ptr: NzbRef,
        nzb_id: i32,
    ) {
        loop {
            let ids = crate::parchecker::streaming_session_take_unpause_ids_bounded(nzb_id, 32);
            if ids.is_empty() {
                break;
            }
            let flen = host.nzb_file_len(nzb_ptr);
            for uid in ids {
                for i in 0..flen {
                    let qf_ptr = host.nzb_file_at(nzb_ptr, i);
                    let qf = host.file_snap(qf_ptr);
                    if (qf.id as u64) == uid && qf.paused && !qf.deleted {
                        host.file_set_int(qf_ptr, crate::queuesubsys_host::FILE_INT_PAUSED, 0);
                        host.file_set_int(
                            qf_ptr,
                            crate::queuesubsys_host::FILE_INT_EXTRA_PRIORITY,
                            1,
                        );
                        break;
                    }
                }
            }
        }
    }

    fn capture_live_completed_file(
        nzb: &crate::queuesubsys_host::NzbSnap,
        file: &crate::queuesubsys_host::FileSnap,
        articles: &[crate::queuesubsys_host::ArticleSnap],
        filename: &[u8],
        successful: bool,
    ) -> Result<(), crate::parchecker::RepairError> {
        // the downloaded byte ranges, adjacent articles merged (par-rs
        // normalize_ranges): a damaged 5 GB volume of 7,000 articles with a
        // few holes is a handful of ranges, not 7,000
        let accepted = if successful {
            Vec::new()
        } else {
            downloaded_ranges(articles.iter().map(|a| {
                (
                    a.status == crate::queuesubsys_host::AI_FINISHED,
                    a.segment_offset,
                    a.segment_size as i64,
                )
            }))
        };
        let count = accepted.len();
        if count > 4096 {
            return Err(crate::parchecker::RepairError::Io {
                context: "capturing live PAR completion".into(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "{} arrived in {} separate pieces between its missing articles (live repair takes up to 4096 per file); it is repaired after the download",
                        String::from_utf8_lossy(filename),
                        count
                    ),
                ),
            });
        }
        let bytes = 1024
            + 2 * (nzb.dest_dir.len() + filename.len() + file.hash16k.len())
            + count * 6 * std::mem::size_of::<crate::parchecker::ByteRange>();
        crate::parchecker::streaming_session_queue_completed_file(nzb.id, bytes as u64, || {
            let path = join_path(&nzb.dest_dir, filename);
            Ok(crate::parchecker::LiveCompletedFile {
                nzb_id: nzb.id,
                base_dir: crate::fsops::path(&nzb.dest_dir).to_path_buf(),
                path: crate::fsops::path(&path).to_path_buf(),
                name: filename.to_vec(),
                hash16k: file.hash16k.clone(),
                par_file: file.par_file
                    || crate::parparser::parse_par_filename(filename, true).is_some(),
                successful,
                accepted,
                queued_id: Some(file.id as u64),
            })
        })
    }

    /// The message for live PAR that could not start or catch up; a memory
    /// refusal is told in MB with the ParBuffer it would take.
    fn live_par_deferred_message(error: &crate::parchecker::RepairError) -> String {
        if let crate::parchecker::RepairError::StreamingMemoryLimit {
            context: crate::parchecker::LIVE_STARTUP_TOO_BIG,
            required_bytes,
            limit_bytes,
        } = error
        {
            let mb = |b: u64| b.div_ceil(1024 * 1024);
            return format!(
                "Live PAR start deferred: this release's par2 blocks need {} MB of ParBuffer to repair during the download, {} MB is available; set ParBuffer to {} MB or more for live repair. Ordinary repair remains available.",
                mb(*required_bytes),
                mb(*limit_bytes),
                mb(*required_bytes)
            );
        }
        if let crate::parchecker::RepairError::StreamingMemoryLimit {
            context: crate::parchecker::LIVE_STARTUP_PRESSURE,
            required_bytes,
            limit_bytes,
        } = error
        {
            let mb = |b: u64| b.div_ceil(1024 * 1024);
            return format!(
                "Live PAR start deferred: memory pressure has lowered ParBuffer to {} MB, this release's par2 blocks need {} MB; retrying as memory frees. Ordinary repair remains available.",
                mb(*limit_bytes),
                mb(*required_bytes)
            );
        }
        if let crate::parchecker::RepairError::StreamingMemoryLimit {
            context: "shared live PAR reservation",
            ..
        } = error
        {
            return format!(
                "Live PAR start deferred: another download's live session holds the ParBuffer ({error}); retrying when it is released. Ordinary repair remains available."
            );
        }
        if matches!(
            error,
            crate::parchecker::RepairError::UnknownFile(crate::parchecker::FileId(id)) if *id == [0; 16]
        ) {
            return "Live PAR catch-up deferred: queue file not matched to a par2 file yet. Ordinary repair remains available.".to_owned();
        }
        format!("Live PAR catch-up deferred: {error}. Ordinary repair remains available.")
    }

    fn report_live_completion_error(
        host: &crate::queuesubsys_host::QueueSubsysHost,
        nzb_id: i32,
        error: &crate::parchecker::RepairError,
    ) {
        if matches!(error, crate::parchecker::RepairError::Cancelled)
            || crate::parchecker::streaming_session_capture_busy(error)
        {
            return;
        }
        host.with_locked_queue(|dq| {
            let nzb = host.queue_find_by_id(dq, nzb_id);
            if nzb.is_some() {
                let message = Self::live_par_deferred_message(error);
                host.nzb_print_message(nzb, crate::queuesubsys_host::MK_DETAIL, message.as_bytes());
            }
        });
    }

    fn resolve_live_completed_file(
        host: &crate::queuesubsys_host::QueueSubsysHost,
        file: &mut crate::parchecker::LiveCompletedFile,
    ) -> Result<(), crate::parchecker::RepairError> {
        let mut result = Err(crate::parchecker::RepairError::Cancelled);
        host.with_locked_queue(|dq| {
            let ptr = host.queue_find_by_id(dq, file.nzb_id);
            if ptr.is_none() || !live_par_for(&host.opts(), file.nzb_id) {
                return;
            }
            let nzb = host.nzb_snap(ptr, false);
            let post = nzb.has_post_info.then(|| host.post_snap(nzb.post_info_ptr));
            if !live_completion_context_matches(&nzb, post.as_ref(), &file.base_dir) {
                return;
            }
            let Some(id) = file.queued_id else {
                return;
            };
            let completed = (0..host.nzb_completed_files_len(ptr))
                .map(|i| host.nzb_completed_file_at(ptr, i))
                .find(|cf| cf.id as u64 == id);
            let Some(current) = completed else {
                return;
            };
            if file.successful && current.status != crate::queuesubsys_host::CF_SUCCESS {
                return;
            }
            file.name = current.filename;
            file.hash16k = current.hash16k;
            file.base_dir = crate::fsops::path(&nzb.dest_dir).to_path_buf();
            let path = join_path(&nzb.dest_dir, &file.name);
            file.path = crate::fsops::path(&path).to_path_buf();
            result = Ok(());
        });
        result
    }

    /// Starts the live session of `file`'s job from its par2 file, unless a refusal under the
    /// configured ParBuffer holds for it. A memory refusal of the start is recorded for the
    /// re-arm ([`LiveRefusal`]), with the pool's releases taken before the attempt (a release
    /// during it then wakes the retry); one repeated from a retry returns `Cancelled`, which is
    /// not told again.
    fn start_checked_live_session(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        file: &crate::parchecker::LiveCompletedFile,
        writers: std::sync::Arc<crate::parlive::WriteCoordinator>,
    ) -> Result<(), crate::parchecker::RepairError> {
        // Refused for good earlier (par2 blocks over the configured ParBuffer, or metadata over
        // the live charge): a later par2 file of the set cannot start it either.
        live_start_guard(file.nzb_id)?;
        if Self::live_start_waits_for_names(host, file) {
            return Err(crate::parchecker::RepairError::Io {
                context: "live namespace busy".to_owned(),
                source: std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "waiting for the names of files whose first article is coming",
                ),
            });
        }
        // Before the attempt: a session that ends during it wakes the retry (the attempt's own
        // leases are no installed session's and never count).
        let releases = crate::parlive::pool_releases();
        let result = self.start_live_session_now(host, file, writers);
        if let Err(error) = &result {
            let configured = crate::parchecker::configured_live_pool_bytes();
            if !record_live_start_failure(file.nzb_id, error, releases, configured) {
                return Err(crate::parchecker::RepairError::Cancelled);
            }
        }
        result
    }

    /// Whether live PAR's start from the par2 file `file` waits a moment: files of the job
    /// still carry the nzb's names and their first article, which names them, is coming.
    /// With DirectRename every file's first article is fetched first, so their names (a
    /// recovery volume's `.volXX+YY.par2`, which tells its blocks) are known within moments.
    /// The session plans its recovery slots at the start from the volumes it can name; a
    /// volume named only later gets slots after slices were verified, and those are back-filled
    /// by reading every verified slice back from disk (e.g., when an nzb named the volumes
    /// `.vol-02.par2` ..., an unwaited session planned only 2 slots and read hundreds of MB
    /// back). Articles written meanwhile wait in RAM (the pre-session store). Bounded
    /// by [`LIVE_START_NAME_WAIT`]; without DirectRename or active downloading it never waits.
    fn live_start_waits_for_names(
        host: &crate::queuesubsys_host::QueueSubsysHost,
        file: &crate::parchecker::LiveCompletedFile,
    ) -> bool {
        let nzb_id = file.nzb_id;
        let opts = host.opts();
        let downloads_enabled =
            !opts.pause_download && !opts.temp_pause_download && !opts.quota_reached;
        let pending = if opts.direct_rename && downloads_enabled {
            host.with_locked_queue(|dq| {
                let ptr = host.queue_find_by_id(dq, nzb_id);
                if ptr.is_none() {
                    return 0;
                }
                let nzb = host.nzb_snap(ptr, false);
                if nzb.deleting || nzb.direct_rename_status > DirectRenameStatus::Running {
                    return 0;
                }
                if crate::directrenamer::names_need_no_eager_probe_host(host, ptr) {
                    return 0;
                }
                let clean_archive_names =
                    crate::directrenamer::names_need_no_rename_host(host, ptr);
                let mut any_runnable = false;
                let mut pending = 0usize;
                for i in 0..host.nzb_file_len(ptr).min(4096) {
                    let f = host.file_snap(host.nzb_file_at(ptr, i));
                    if f.deleted {
                        continue;
                    }
                    if !f.paused || f.active_downloads > 0 {
                        any_runnable = true;
                    }
                    // DirectRename also fetches the first article of paused par2 volumes;
                    // `all_first` is set when those first articles are assigned, before they finish.
                    if (!f.paused || f.active_downloads > 0 || !nzb.all_first)
                        && !f.filename_confirmed
                        && f.success_articles == 0
                        && f.failed_articles == 0
                        && file.queued_id != Some(f.id as u64)
                        && should_probe_first_article(
                            clean_archive_names,
                            f.par_file,
                            &f.filename,
                        )
                    {
                        pending += 1;
                    }
                }
                if any_runnable { pending } else { 0 }
            })
        } else {
            0
        };
        let mut waits = LIVE_START_NAME_WAITS.lock().unwrap_or_else(|e| e.into_inner());
        if pending == 0 {
            waits.remove(&nzb_id);
            return false;
        }
        if waits.len() > 1024 {
            waits.clear();
        }
        let now = std::time::Instant::now();
        let since = *waits.entry(nzb_id).or_insert_with(|| {
            let message = format!(
                "Live PAR (job {nzb_id}): start waits for the names of {pending} file(s) whose first article is coming, so its recovery volumes are planned up front"
            );
            crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, message.as_bytes());
            now
        });
        if now.duration_since(since) < LIVE_START_NAME_WAIT {
            return true;
        }
        waits.remove(&nzb_id);
        let message = format!(
            "Live PAR (job {nzb_id}): starts with {pending} file name(s) still unknown after {} s",
            LIVE_START_NAME_WAIT.as_secs()
        );
        crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, message.as_bytes());
        false
    }

    fn start_live_session_now(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        file: &crate::parchecker::LiveCompletedFile,
        writers: std::sync::Arc<crate::parlive::WriteCoordinator>,
    ) -> Result<(), crate::parchecker::RepairError> {
        use crate::parchecker::{prepare_live_start, RepairError};
        use std::os::unix::fs::MetadataExt;
        let root_identity = || -> Result<(u64, u64), RepairError> {
            let metadata =
                std::fs::symlink_metadata(&file.base_dir).map_err(|source| RepairError::Io {
                    context: "live source root identity".into(),
                    source,
                })?;
            if !metadata.is_dir() {
                return Err(RepairError::Cancelled);
            }
            Ok((metadata.dev(), metadata.ino()))
        };
        let root = root_identity()?;
        let attempt = self.live_startups.begin()?;
        let check_stamp = |dq| -> Result<NzbRef, RepairError> {
            attempt.ensure_current()?;
            if self.stopped.load(std::sync::atomic::Ordering::Acquire) || host.self_is_stopped() {
                return Err(RepairError::Cancelled);
            }
            let ptr = host.queue_find_by_id(dq, file.nzb_id);
            if ptr.is_none() || !live_par_for(&host.opts(), file.nzb_id) {
                return Err(RepairError::Cancelled);
            }
            let nzb = host.nzb_snap(ptr, false);
            if !live_start_context_matches(&nzb, &file.base_dir, true)
                || file.queued_id.is_none_or(|id| {
                    !host.live_completed_matches(ptr, id, &file.name, file.successful)
                })
            {
                return Err(RepairError::Cancelled);
            }
            Ok(ptr)
        };
        let pool = crate::parchecker::effective_live_pool_bytes();
        let mut metadata = prepare_live_start(&file.path, &file.base_dir, pool, writers)?;
        let catalog = metadata.catalog_required_bytes()?;
        let mut hint = crate::parchecker::LivePlanHint::default();
        let facts = host.with_locked_queue(|dq| {
            let ptr = check_stamp(dq)?;
            hint = Self::live_plan_hint(host, ptr, &file.name);
            host.live_namespace_capture(ptr, file.nzb_id, &file.base_dir, catalog, pool)
        })?;
        metadata.set_plan_hint(hint);
        let mut prepared = metadata.finish_tracked(&file.path, facts, &attempt)?;
        // Before the install, so before any article reaches it: a session the daemon stopped
        // cleanly carries on from its checkpoint instead of reading its bytes back.
        let resumed = prepared.resume_from_checkpoint(file.nzb_id);
        if root_identity()? != root {
            return Err(RepairError::Cancelled);
        }
        let installed = host.with_locked_queue(|dq| {
            let ptr = check_stamp(dq)?;
            crate::repairsummary::seed_live_totals(host, ptr);
            prepared.check_and_install(file.nzb_id, |proof| {
                host.live_namespace_visit(ptr, |row| {
                    proof.recheck_row(row.queue_id, row.flags, row.fields)
                })
            })
        })?;
        installed.finish(file.nzb_id);
        // Installed: the checkpoint it resumed from is older than its state now.
        if resumed {
            crate::parchecker::streaming_checkpoint_consumed(file.nzb_id);
        }
        Ok(())
    }

    /// The recovery volumes of the set of `par_name` in the queue and the job's failures so
    /// far, for sizing live PAR's recovery slots. The caller holds the queue lock.
    fn live_plan_hint(
        host: &crate::queuesubsys_host::QueueSubsysHost,
        ptr: NzbRef,
        par_name: &[u8],
    ) -> crate::parchecker::LivePlanHint {
        let nzb = host.nzb_snap(ptr, false);
        let positive = |v: i64| u64::try_from(v).unwrap_or(0);
        let failed = positive(nzb.current_failed_size - nzb.par_current_failed_size);
        let succeeded = positive(nzb.current_success_size - nzb.par_current_success_size);
        let mut hint = crate::parchecker::LivePlanHint {
            volumes: Vec::new(),
            failed_bytes: failed,
            failed_articles: positive(i64::from(nzb.current_failed_articles)),
            done_bytes: failed + succeeded,
            total_bytes: positive(nzb.size - nzb.par_size),
        };
        for i in 0..host.nzb_file_len(ptr).min(4096) {
            let file = host.file_snap(host.nzb_file_at(ptr, i));
            if file.deleted
                || !crate::parparser::same_par_collection(
                    par_name,
                    &file.filename,
                    file.filename_confirmed,
                )
            {
                continue;
            }
            let Some((first_exponent, count)) = crate::parchecker::volume_range(&file.filename)
            else {
                continue;
            };
            hint.volumes.push(crate::parchecker::LiveQueuedVolume {
                id: file.id as u64,
                first_exponent,
                count,
                size: positive(file.size),
                articles: u32::try_from(file.total_articles).unwrap_or(0),
                paused: file.paused,
            });
        }
        hint
    }

    fn drain_live_par_completed_files(&self, host: &crate::queuesubsys_host::QueueSubsysHost) {
        for id in crate::parchecker::streaming_session_pending_completed_jobs() {
            let Some(_owner) = crate::parchecker::streaming_session_claim_completion_drain(id)
            else {
                continue;
            };
            while !self.stopped.load(std::sync::atomic::Ordering::Acquire) {
                let Some(result) =
                    crate::parchecker::streaming_session_process_completed_file_with_start(
                        id,
                        |file| Self::resolve_live_completed_file(host, file),
                        |file, writers| self.start_checked_live_session(host, file, writers),
                    )
                else {
                    break;
                };
                match result {
                    Ok(true) => self.reconcile_live_par_startup(host, id),
                    Ok(false) => {}
                    Err(error) if crate::parchecker::streaming_session_capture_busy(&error) => {
                        break
                    }
                    Err(error) => Self::report_live_completion_error(host, id, &error),
                }
            }
            if !self.stopped.load(std::sync::atomic::Ordering::Acquire) {
                host.with_locked_queue(|dq| {
                    let ptr = host.queue_find_by_id(dq, id);
                    if ptr.is_some() {
                        crate::postproc::direct_unpack_try_live_par_repair(
                            host,
                            &host.nzb_snap(ptr, false),
                        );
                    }
                });
            }
        }
    }

    fn reconcile_live_par_startup(&self, host: &crate::queuesubsys_host::QueueSubsysHost, id: i32) {
        if crate::parchecker::streaming_session_par_filename(id).is_none() {
            return;
        }
        let mut live = false;
        host.with_locked_queue(|dq| {
            let ptr = host.queue_find_by_id(dq, id);
            let Some(par_name) = crate::parchecker::streaming_session_par_filename(id) else {
                return;
            };
            if ptr.is_none() || !live_par_for(&host.opts(), id) {
                return;
            }
            let nzb = host.nzb_snap(ptr, false);
            if nzb.deleting {
                return;
            }
            live = true;
            let count = host.nzb_file_len(ptr).min(4096);
            for i in 0..count {
                let file = host.file_snap(host.nzb_file_at(ptr, i));
                if file.deleted
                    || !crate::parparser::same_par_collection(
                        &par_name,
                        &file.filename,
                        file.filename_confirmed,
                    )
                {
                    continue;
                }
                if let Some((_, blocks)) =
                    crate::parparser::parse_par_filename(&file.filename, file.filename_confirmed)
                {
                    if blocks != 0
                        && !crate::parchecker::streaming_session_register_queued_volume(
                            id,
                            file.id as u64,
                            blocks.max(1),
                            file.paused,
                        )
                    {
                        break;
                    }
                }
            }
        });
        if !live {
            crate::parchecker::streaming_session_forget(id);
            return;
        }
        // Finished articles of files still downloading first: their bytes are in the
        // cache or kept aside now, and a file completing before this walk reaches it
        // would read them back.
        // Accepted in-progress bytes may still be in the cache. Snapshot a few
        // at a time; uncached data waits for its own committed completion event.
        let mut ids = Vec::new();
        host.with_locked_queue(|dq| {
            let ptr = host.queue_find_by_id(dq, id);
            if ptr.is_none() {
                return;
            }
            for i in 0..host.nzb_file_len(ptr).min(32768) {
                let file = host.file_snap(host.nzb_file_at(ptr, i));
                if !file.deleted && !file.par_file {
                    ids.push(file.id);
                }
            }
        });
        for file_id in ids {
            let mut article = 0;
            loop {
                if self.stopped.load(std::sync::atomic::Ordering::Acquire) {
                    return;
                }
                let mut done = false;
                host.with_locked_queue(|dq| {
                    let ptr = host.queue_find_by_id(dq, id);
                    if ptr.is_none() || !live_par_for(&host.opts(), id) {
                        done = true;
                        return;
                    }
                    let nzb = host.nzb_snap(ptr, false);
                    if nzb.deleting {
                        done = true;
                        return;
                    }
                    let file = (0..host.nzb_file_len(ptr))
                        .map(|i| host.file_snap(host.nzb_file_at(ptr, i)))
                        .find(|file| file.id == file_id && !file.deleted);
                    let Some(file) = file else {
                        done = true;
                        return;
                    };
                    for _ in 0..32 {
                        if article >= file.articles_len {
                            done = true;
                            break;
                        }
                        let part = host.article_at(file.ptr, article);
                        article += 1;
                        if part.status == crate::queuesubsys_host::AI_FINISHED
                            && part.segment_size > 0
                            && part.segment_offset >= 0
                        {
                            let written = live_written_file(&file);
                            if let Some(Err(_error)) =
                                crate::parchecker::streaming_session_defer_committed_article(
                                    id,
                                    (Some(file.id), &file.filename, &file.hash16k),
                                    part.segment_offset as u64,
                                    part.segment_size as u64,
                                    part.crc,
                                    written.as_deref(),
                                    || {
                                        host.article_cache_snapshot_segment(
                                            file.ptr,
                                            part.ptr,
                                            part.segment_size as usize,
                                        )
                                    },
                                )
                            {
                                Self::report_live_par_warning(host, ptr, id);
                            }
                        }
                    }
                });
                if done {
                    break;
                }
            }
        }
        Self::drain_live_par_articles(host);
        // Walk completed history one owned item at a time. Large prefixes never
        // require a second queue-sized snapshot or a long global queue lock.
        let mut index = 0;
        loop {
            if self.stopped.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            let mut done = false;
            let mut captured = Ok(false);
            host.with_locked_queue(|dq| {
                let ptr = host.queue_find_by_id(dq, id);
                if ptr.is_none() || !live_par_for(&host.opts(), id) {
                    done = true;
                    return;
                }
                let nzb = host.nzb_snap(ptr, false);
                if nzb.deleting || index >= host.nzb_completed_files_len(ptr) {
                    done = true;
                    return;
                }
                let par_name =
                    crate::parchecker::streaming_session_par_filename(id).unwrap_or_default();
                let file = host.nzb_completed_file_at(ptr, index);
                index += 1;
                if file.par_file
                    && (file.filename == par_name
                        || !crate::parparser::same_par_collection(&par_name, &file.filename, true))
                {
                    return;
                }
                let successful = file.status == crate::queuesubsys_host::CF_SUCCESS;
                let partial = file.status == crate::queuesubsys_host::CF_PARTIAL;
                let count = if partial { 4096 } else { 0 };
                let bytes = 1024
                    + 2 * (nzb.dest_dir.len() + file.filename.len() + file.hash16k.len())
                    + count * 6 * std::mem::size_of::<crate::parchecker::ByteRange>();
                captured = crate::parchecker::streaming_session_queue_completed_file(
                    id,
                    bytes as u64,
                    || {
                        let accepted = if partial {
                            let length = crate::parchecker::streaming_session_source_length(
                                id,
                                &file.filename,
                                &file.hash16k,
                            )
                            .ok_or(
                                crate::parchecker::RepairError::UnknownFile(
                                    crate::parchecker::FileId([0; 16]),
                                ),
                            )?;
                            crate::pardamage::completed_accepted_ranges(id, &file.filename, length)
                                .or_else(|| {
                                    crate::pardamage::completed_accepted_ranges(
                                        id,
                                        &file.origname,
                                        length,
                                    )
                                })
                                .or_else(|| {
                                    // Holes unknown (no stream repair job kept them over a
                                    // restart; nothing writes into the file any more): read
                                    // it whole like a file that completed, so its damaged
                                    // slices fail their check and count as damaged.
                                    (crate::pardamage::unknown_holes(id, &file.filename)
                                        || crate::pardamage::unknown_holes(id, &file.origname))
                                    .then(|| {
                                        vec![crate::parchecker::ByteRange::new(0, length as i64)]
                                    })
                                    .filter(|_| length <= i64::MAX as u64)
                                })
                                .ok_or_else(|| crate::parchecker::RepairError::Io {
                                    context: "live partial-file history".into(),
                                    source: std::io::Error::new(
                                        std::io::ErrorKind::InvalidData,
                                        "accepted range history unavailable",
                                    ),
                                })?
                        } else {
                            Vec::new()
                        };
                        let path = join_path(&nzb.dest_dir, &file.filename);
                        Ok(crate::parchecker::LiveCompletedFile {
                            nzb_id: id,
                            base_dir: crate::fsops::path(&nzb.dest_dir).to_path_buf(),
                            path: crate::fsops::path(&path).to_path_buf(),
                            name: file.filename.clone(),
                            hash16k: file.hash16k.clone(),
                            par_file: file.par_file,
                            successful,
                            accepted,
                            queued_id: Some(file.id as u64),
                        })
                    },
                )
                .map(|()| true);
            });
            if done {
                break;
            }
            match captured {
                Ok(true) => {
                    if let Some(Err(error)) =
                        crate::parchecker::streaming_session_process_completed_file_with_start(
                            id,
                            |file| Self::resolve_live_completed_file(host, file),
                            |file, writers| self.start_checked_live_session(host, file, writers),
                        )
                    {
                        Self::report_live_completion_error(host, id, &error);
                    }
                }
                Ok(false) => {}
                Err(error) => Self::report_live_completion_error(host, id, &error),
            }
            Self::drain_live_par_articles(host);
        }
    }

    fn report_live_par_warning(
        host: &crate::queuesubsys_host::QueueSubsysHost,
        nzb_ptr: NzbRef,
        nzb_id: i32,
    ) {
        if let Some(warning) = crate::parchecker::streaming_session_take_warning(nzb_id) {
            let message = format!(
                "Live PAR accumulation deferred: {warning}. Ordinary repair remains available."
            );
            host.nzb_print_message(
                nzb_ptr,
                crate::queuesubsys_host::MK_DETAIL,
                message.as_bytes(),
            );
        }
    }

    fn maybe_log_live_par_progress(
        host: &crate::queuesubsys_host::QueueSubsysHost,
        nzb_ptr: NzbRef,
        nzb_id: i32,
        nzb_name: &[u8],
    ) {
        let Some(st) = crate::parchecker::streaming_session_status(nzb_id) else {
            return;
        };
        let generation = crate::parchecker::streaming_session_generation(nzb_id);
        let snapshot = crate::liveparlog::Snapshot {
            verified: st.verified,
            damaged: st.damaged,
            not_arrived: st.unarrived + st.partially_arrived,
            total: st.total,
            recovery_ready: st.ready_recovery,
            recovery_in_flight: st.unpaused_in_flight,
            recovery_needed: st.needed_recovery_blocks,
            repair_possible: st.early_cutover_possible,
        };
        if let Some(tail) =
            crate::liveparlog::line_if_due_for_generation(nzb_id, generation, snapshot)
        {
            let mut msg = b"Live par2 for ".to_vec();
            msg.extend_from_slice(nzb_name);
            msg.extend_from_slice(tail.as_bytes());
            host.nzb_print_message(nzb_ptr, crate::queuesubsys_host::MK_DETAIL, &msg);
        }
    }

    /// Run hashing/folding outside the daemon's global queue lock, then refresh
    /// queue identity before applying the cheap scheduling decision.
    fn drain_live_par_articles(host: &crate::queuesubsys_host::QueueSubsysHost) {
        for id in crate::parchecker::streaming_session_pending_article_jobs() {
            // Operation errors are retained by the session and surfaced once below.
            let failed = matches!(
                crate::parchecker::streaming_session_drain_articles(id),
                Some(Err(_))
            );
            crate::parchecker::streaming_session_kick_backfill(id);
            let polled = crate::parchecker::streaming_session_poll(id, false).is_some();
            host.with_locked_queue(|dq| {
                let ptr = host.queue_find_by_id(dq, id);
                if ptr.is_none() || !live_par_for(&host.opts(), id) {
                    crate::parchecker::streaming_session_forget(id);
                    return;
                }
                let nzb = host.nzb_snap(ptr, false);
                if nzb.deleting {
                    return;
                }
                if polled {
                    Self::maybe_log_live_par_progress(host, ptr, id, &nzb.name);
                }
                if failed || crate::parchecker::streaming_session_last_error(id).is_some() {
                    Self::report_live_par_warning(host, ptr, id);
                }
                Self::unpause_streaming_par_volumes(host, ptr, id);
                crate::postproc::direct_unpack_try_live_par_repair(host, &nzb);
            });
        }
    }

    pub(crate) fn article_completed(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        ad_ptr: usize,
    ) {
        let _callback_sample = self
            .callback_metrics
            .as_ref()
            .map(|metrics| metrics.sample());
        host.log(crate::queuesubsys_host::MK_DEBUG, b"Article downloaded");
        let ad = host.ad_snap(ad_ptr);
        // How long articles take, for telling a slow one (see `restart_live_stragglers`).
        if ad.status == crate::queuesubsys_host::AD_FINISHED {
            if let Some(since) = self.find_ad(ad_ptr).and_then(|a| a.running_since_ms()) {
                crate::liveorder::note_duration(crate::liveorder::now_ms().saturating_sub(since));
            }
        }
        let file_ptr = ad.file_ptr;
        let mut complete_file_parts = false;

        host.with_locked_queue(|dq_ptr| {
            let opts = host.opts();
            let mut file = host.file_snap(file_ptr);
            let mut nzb = host.nzb_snap(file.nzb_ptr, false);
            let articles_len = file.articles_len;
            let Some((art_idx, mut art)) = host.file_find_article(file_ptr, ad.article_ptr) else {
                self.delete_downloader(host, host.self_download_queue_ptr(), ad_ptr, false);
                return;
            };

            let mut retry = false;
            let mut file_completed = false;

            let check_aligned = ad.status == crate::queuesubsys_host::AD_FINISHED
                && art.dupe_fallback_round > 0
                && ad.decoded_file_size > 0;
            let misplaced = check_aligned
                && !crate::dupefallback::segment_aligned_at(
                    host,
                    file_ptr,
                    articles_len,
                    art_idx,
                    &art,
                    file.decoded_file_size,
                );
            if misplaced {
                self.discard_article_segment(host, &mut file, &art);
                let mut msg = b"Discarding misaligned article ".to_vec();
                msg.extend_from_slice(&file.filename);
                msg.extend_from_slice(
                    format!(" [{}/{}] from duplicate", art.part_number, articles_len).as_bytes(),
                );
                host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_DETAIL, &msg);
            }

            if ad.status == crate::queuesubsys_host::AD_FINISHED && !misplaced {
                art.status = crate::queuesubsys_host::AI_FINISHED;
                host.article_edit(art.ptr, crate::qarticle::ArticleEdit::Status(crate::queuesubsys_host::AI_FINISHED));
                if art.dupe_fallback_round == 0
                    || (!art.dupe_original_message_id.is_empty()
                        && art.message_id == art.dupe_original_message_id)
                {
                    nzb.dupe_failed_run = 0;
                    host.nzb_set_int(nzb.ptr, crate::queuesubsys_host::NZB_INT_DUPE_FAILED_RUN, 0);
                }

                let (fs, ns, ps, fa, na) = apply_success_article_counters(
                    i64::from(art.size),
                    file.par_file,
                    file.success_size,
                    nzb.current_success_size,
                    nzb.par_current_success_size,
                    file.success_articles,
                    nzb.current_success_articles,
                );
                file.success_size = fs;
                nzb.current_success_size = ns;
                nzb.par_current_success_size = ps;
                file.success_articles = fa;
                nzb.current_success_articles = na;
                host.file_set_i64(file.ptr, crate::queuesubsys_host::FILE_I64_SUCCESS_SIZE, fs);
                host.nzb_set_i64(
                    nzb.ptr,
                    crate::queuesubsys_host::NZB_I64_CUR_SUCCESS_SIZE,
                    ns,
                );
                host.nzb_set_i64(
                    nzb.ptr,
                    crate::queuesubsys_host::NZB_I64_PAR_CUR_SUCCESS_SIZE,
                    ps,
                );
                host.file_set_int(
                    file.ptr,
                    crate::queuesubsys_host::FILE_INT_SUCCESS_ARTICLES,
                    fa,
                );
                host.nzb_set_int(
                    nzb.ptr,
                    crate::queuesubsys_host::NZB_INT_CUR_SUCCESS_ARTICLES,
                    na,
                );

                let previous_file_size = file.decoded_file_size;
                if crate::dupefallback::merge_decoded_file_size_host(
                    host,
                    &mut file,
                    ad.decoded_file_size,
                ) {
                    let mut msg = b"Articles of ".to_vec();
                    msg.extend_from_slice(&file.filename);
                    msg.extend_from_slice(
                        format!(
                            " declare different file sizes ({} vs {}); ignoring the declared size",
                            previous_file_size, ad.decoded_file_size
                        )
                        .as_bytes(),
                    );
                    host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_DETAIL, &msg);
                }

                let (_, source_donors) = host.article_pinned_sources(art.ptr);
                let donor_id = select_dupe_donor_id(
                    art.dupe_fallback_round,
                    &source_donors,
                    &art.message_id,
                    &art.dupe_original_message_id,
                );
                art.dupe_donor_id = donor_id;
                host.article_edit(art.ptr, crate::qarticle::ArticleEdit::DonorId(donor_id));

                let (rec, next_file_rec, next_nzb_rec, trig_cutover) =
                    eval_dupe_recovery_and_cutover(
                        art.dupe_fallback_round,
                        art.dupe_proactive,
                        &art.message_id,
                        &art.dupe_original_message_id,
                        file.dupe_recovered_articles,
                        nzb.dupe_recovered_articles,
                        file.dupe_cutover,
                        crate::dupefallback::CUTOVER_THRESHOLD,
                    );
                if rec {
                    if file.par_file {
                        note_dupe_par_article(host, nzb.ptr, file.id, true);
                    }
                    // the donor's label is looked up once per job (history scan)
                    let label = crate::repairsummary::cached_label(nzb.id, donor_id)
                        .unwrap_or_else(|| {
                            let donor = crate::repairsummary::find_item(host, dq_ptr, donor_id);
                            crate::repairsummary::donor_label(host, donor)
                        });
                    crate::repairsummary::note_borrow(nzb.id, donor_id, label);
                    file.dupe_recovered_articles = next_file_rec;
                    nzb.dupe_recovered_articles = next_nzb_rec;
                    host.file_set_int(
                        file.ptr,
                        crate::queuesubsys_host::FILE_INT_DUPE_RECOVERED_ARTICLES,
                        next_file_rec,
                    );
                    host.nzb_set_int(
                        nzb.ptr,
                        crate::queuesubsys_host::NZB_INT_DUPE_RECOVERED_ARTICLES,
                        next_nzb_rec,
                    );
                    if trig_cutover {
                        file.dupe_cutover = true;
                        host.file_set_int(
                            file.ptr,
                            crate::queuesubsys_host::FILE_INT_DUPE_CUTOVER,
                            1,
                        );
                        let mut msg = b"Leading with duplicate collections for ".to_vec();
                        msg.extend_from_slice(&file.filename);
                        msg.extend_from_slice(b" (primary is missing many articles)");
                        host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_INFO, &msg);
                    }
                }

                crate::dupefallback::register_lead_success_at(
                    host,
                    &mut file,
                    articles_len,
                    art_idx,
                    &art,
                );

                if file.dupe_recovered_articles > 0 && ad.decoded_file_size > 0 {
                    self.demote_misaligned_dupe_neighbors(
                        host,
                        &mut nzb,
                        &mut file,
                        articles_len,
                        art_idx,
                    );
                }

                if !file.par_file
                    && art.segment_offset >= 0
                    && art.segment_size > 0
                    && crate::parchecker::streaming_session_has_session(nzb.id)
                {
                    if live_par_for(&opts, nzb.id) {
                        let written = live_written_file(&file);
                        if let Some(Err(_error)) = crate::parchecker::streaming_session_defer_committed_article(
                            nzb.id, (Some(file.id), &file.filename, &file.hash16k), art.segment_offset as u64,
                            art.segment_size as u64, art.crc, written.as_deref(),
                            || host.article_cache_snapshot_segment(file.ptr, art.ptr, art.segment_size as usize),
                        ) {
                            Self::report_live_par_warning(host, nzb.ptr, nzb.id);
                        }
                    }
                }
            } else if (ad.status == crate::queuesubsys_host::AD_FAILED || misplaced)
                && self.with_donor_cache(|cache| {
                    crate::dupefallback::try_fallback_host(
                        cache,
                        host,
                        &opts,
                        dq_ptr,
                        &mut nzb,
                        &mut file,
                        art_idx,
                        &mut art,
                    )
                })
            {
                art.status = crate::queuesubsys_host::AI_UNDEFINED;
                host.article_edit(art.ptr, crate::qarticle::ArticleEdit::Status(crate::queuesubsys_host::AI_UNDEFINED));
                retry = true;
                if art.part_number == 1 {
                    nzb.all_first = false;
                    host.nzb_set_int(nzb.ptr, crate::queuesubsys_host::NZB_INT_ALL_FIRST, 0);
                }
            } else if ad.status == crate::queuesubsys_host::AD_FAILED
                || ad.status == crate::queuesubsys_host::AD_FATAL_ERROR
                || misplaced
            {
                art.status = crate::queuesubsys_host::AI_FAILED;
                host.article_edit(art.ptr, crate::qarticle::ArticleEdit::Status(crate::queuesubsys_host::AI_FAILED));
                let (dfr, ff_sz, nf_sz, npf_sz, ff_art, nf_art) = apply_failed_article_counters(
                    art.part_number,
                    file.par_file as i32,
                    art.size,
                    nzb.dupe_failed_run,
                    file.failed_size,
                    nzb.current_failed_size,
                    nzb.par_current_failed_size,
                    file.failed_articles,
                    nzb.current_failed_articles,
                );
                nzb.dupe_failed_run = dfr;
                file.failed_articles = ff_art;
                nzb.current_failed_articles = nf_art;
                file.failed_size = ff_sz;
                nzb.current_failed_size = nf_sz;
                nzb.par_current_failed_size = npf_sz;
                host.nzb_set_int(nzb.ptr, crate::queuesubsys_host::NZB_INT_DUPE_FAILED_RUN, dfr);
                host.file_set_int(
                    file.ptr,
                    crate::queuesubsys_host::FILE_INT_FAILED_ARTICLES,
                    ff_art,
                );
                host.nzb_set_int(
                    nzb.ptr,
                    crate::queuesubsys_host::NZB_INT_CUR_FAILED_ARTICLES,
                    nf_art,
                );
                host.file_set_i64(file.ptr, crate::queuesubsys_host::FILE_I64_FAILED_SIZE, ff_sz);
                host.nzb_set_i64(
                    nzb.ptr,
                    crate::queuesubsys_host::NZB_I64_CUR_FAILED_SIZE,
                    nf_sz,
                );
                host.nzb_set_i64(
                    nzb.ptr,
                    crate::queuesubsys_host::NZB_I64_PAR_CUR_FAILED_SIZE,
                    npf_sz,
                );
                if !file.par_file && nf_art == 1 {
                    crate::dupefallback::prewarm_donor_maps_async(host, dq_ptr, &nzb);
                }

                if !file.par_file
                    && crate::parchecker::streaming_session_has_session(nzb.id)
                    && art.segment_size > 0
                    && art.segment_offset >= 0
                {
                    if live_par_for(&opts, nzb.id) {
                        if let Some(Err(_error)) = crate::parchecker::streaming_session_defer_failure_for_queue(
                            nzb.id, (Some(file.id), &file.filename, &file.hash16k), art.segment_offset as u64, art.segment_size as u64,
                        ) {
                            Self::report_live_par_warning(host, nzb.ptr, nzb.id);
                        }
                    }
                }
            } else if ad.status == crate::queuesubsys_host::AD_RETRY {
                art.status = crate::queuesubsys_host::AI_UNDEFINED;
                host.article_edit(art.ptr, crate::qarticle::ArticleEdit::Status(crate::queuesubsys_host::AI_UNDEFINED));
                retry = true;
                if art.part_number == 1 {
                    nzb.all_first = false;
                    host.nzb_set_int(nzb.ptr, crate::queuesubsys_host::NZB_INT_ALL_FIRST, 0);
                }
            }

            if ad.status != crate::queuesubsys_host::AD_RETRY {
                crate::liveorder::clear_article_hedge(nzb.id, ad.article_ptr);
                host.ad_action(
                    ad_ptr,
                    crate::queuesubsys_host::AD_ACT_ADD_SERVER_STATS,
                    0,
                );
            }

            // Refresh paused state in case UnpauseStreamingParVolumes changed it
            file = host.file_snap(file_ptr);
            nzb = host.nzb_snap(file.nzb_ptr, false);

            if !retry {
                let (rf, rn, pz, comp, fc) = advance_article_completion_counters(
                    file.remaining_size,
                    nzb.remaining_size,
                    nzb.paused_size,
                    art.size,
                    file.paused,
                    file.completed_articles,
                    articles_len as i32,
                );
                file.remaining_size = rf;
                nzb.remaining_size = rn;
                nzb.paused_size = pz;
                file.completed_articles = comp;
                file.partial_changed = true;
                file_completed = fc;
                host.file_set_i64(file.ptr, crate::queuesubsys_host::FILE_I64_REMAINING_SIZE, rf);
                host.nzb_set_i64(nzb.ptr, crate::queuesubsys_host::NZB_I64_REMAINING_SIZE, rn);
                host.nzb_set_i64(nzb.ptr, crate::queuesubsys_host::NZB_I64_PAUSED_SIZE, pz);
                host.file_set_int(
                    file.ptr,
                    crate::queuesubsys_host::FILE_INT_COMPLETED_ARTICLES,
                    comp,
                );
                host.file_set_int(file.ptr, crate::queuesubsys_host::FILE_INT_PARTIAL_CHANGED, 1);
            }

            if !file.filename_confirmed
                && !misplaced
                && ad.status == crate::queuesubsys_host::AD_FINISHED
                && ad.has_article_filename
            {
                let mut use_from_article = opts.file_naming == crate::queuesubsys_host::NF_ARTICLE
                    || (opts.file_naming == crate::queuesubsys_host::NF_AUTO
                        && !crate::deobfuscation::is_excessively_obfuscated(&ad.article_filename)
                        && !nzb.many_dupe_files);
                // A direct unpack that started on the download's posted names (they were final,
                // `directrenamer::names_need_no_rename`) waits for this volume by its name: the
                // name in the article does not pull it from under the extraction.
                if use_from_article
                    && crate::directrenamer::rename_races_unpack(
                        host.nzb_snap(nzb.ptr, false).direct_unpack_status,
                        nzb.id,
                        &file.filename,
                        &ad.article_filename,
                    )
                {
                    use_from_article = false;
                    let mut msg = b"Keeping the name ".to_vec();
                    msg.extend_from_slice(&file.filename);
                    msg.extend_from_slice(b" (the article names it ");
                    msg.extend_from_slice(&ad.article_filename);
                    msg.extend_from_slice(b"): direct unpack is extracting the set under its names");
                    host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_DETAIL, &msg);
                }
                if use_from_article {
                    host.file_set_str(
                        file.ptr,
                        crate::queuesubsys_host::FILE_STR_FILENAME,
                        Some(&ad.article_filename),
                    );
                    host.file_action(
                        file.ptr,
                        crate::queuesubsys_host::FILE_ACT_MAKE_VALID_FILENAME,
                    );
                    file = host.file_snap(file.ptr);
                }
                file.filename_confirmed = true;
                host.file_set_int(
                    file.ptr,
                    crate::queuesubsys_host::FILE_INT_FILENAME_CONFIRMED,
                    1,
                );
                let mut dupe_file_exists = false;
                if opts.dupe_check
                    && nzb.dupe_mode != DupeMode::Force
                    && !nzb.many_dupe_files
                {
                    let check_path = join_path(&nzb.dest_dir, &file.filename);
                    dupe_file_exists =
                        crate::fsops::file_exists(&check_path, &crate::fsops::posix_stat);
                }
                if dupe_file_exists {
                    let mut msg = b"File \"".to_vec();
                    msg.extend_from_slice(&file.filename);
                    msg.extend_from_slice(
                        b"\" seems to be duplicate, cancelling download and deleting file from queue",
                    );
                    host.log(crate::queuesubsys_host::MK_WARNING, &msg);
                    file_completed = false;
                    file.dupe_deleted = true;
                    host.file_set_int(file.ptr, crate::queuesubsys_host::FILE_INT_DUPE_DELETED, 1);
                    self.delete_queue_entry(host, dq_ptr, file.ptr);
                    file = host.file_snap(file.ptr);
                }
            }

            if ad.has_content_analyzer
                && !misplaced
                && ad.status == crate::queuesubsys_host::AD_FINISHED
            {
                let fc = if ad.analyzed_par_file {
                    crate::queuesubsys_host::FC_PAR2
                } else {
                    crate::queuesubsys_host::FC_OTHER
                };
                file.first_content = fc;
                host.file_set_int(file.ptr, crate::queuesubsys_host::FILE_INT_FIRST_CONTENT, fc);
                if opts.direct_rename {
                    crate::directrenamer::article_downloaded_host(
                        self,
                        host,
                        &opts,
                        dq_ptr,
                        file.ptr,
                        art.size,
                        ad_ptr,
                    );
                }
            }

            nzb = host.nzb_snap(file.nzb_ptr, false);
            let next_dl_size = nzb.downloaded_size + ad.downloaded_size;
            host.nzb_set_i64(
                nzb.ptr,
                crate::queuesubsys_host::NZB_I64_DOWNLOADED_SIZE,
                next_dl_size,
            );

            file = host.file_snap(file.ptr);
            let finished_before_cancel = file_completed && !file.deleted;

            self.check_health(host, &opts, dq_ptr, file.ptr);
            self.check_dead_download(host, &opts, dq_ptr, nzb.ptr);
            self.check_locked_archive(host, &opts, dq_ptr, nzb.ptr);

            file = host.file_snap(file.ptr);
            nzb = host.nzb_snap(file.nzb_ptr, false);

            let (fc_out, cp_out) = eval_file_completion_and_assembly(
                file_completed,
                nzb.parking,
                file.active_downloads,
                file.dupe_deleted,
                file.deleted,
                finished_before_cancel,
            );
            file_completed = fc_out;
            complete_file_parts = cp_out;

            if file_completed
                && file.success_articles == file.total_articles
                && (opts.dupe_article_fallback != crate::queuesubsys_host::DAF_NONE
                    || file.dupe_recovered_articles > 0
                    || file.dupe_attempted_articles > 0)
            {
                let mut fresh_articles = snapshot_file_articles(host, file.ptr, file.articles_len);
                self.validate_completed_file_tiling(
                    host,
                    &mut nzb,
                    &mut file,
                    &mut fresh_articles,
                );
            }

            if !complete_file_parts {
                self.delete_downloader(host, host.self_download_queue_ptr(), ad_ptr, false);
            }
        });

        if complete_file_parts {
            if !host.ad_action(
                ad_ptr,
                crate::queuesubsys_host::AD_ACT_COMPLETE_FILE_PARTS,
                0,
            ) {
                host.with_locked_queue(|dq_ptr| {
                    let opts = host.opts();
                    let file = host.file_snap(file_ptr);
                    let nzb = host.nzb_snap(file.nzb_ptr, false);
                    let mut f_fa = file.failed_articles;
                    let mut f_fs = file.failed_size;
                    let mut n_fa = nzb.current_failed_articles;
                    let mut n_sa = nzb.current_success_articles;
                    let mut n_fs = nzb.current_failed_size;
                    let mut n_ss = nzb.current_success_size;
                    let mut np_fs = nzb.par_current_failed_size;
                    let mut np_ss = nzb.par_current_success_size;
                    apply_assembly_failure_counters(
                        file.success_articles,
                        file.success_size,
                        file.par_file,
                        &mut f_fa,
                        &mut f_fs,
                        &mut n_fa,
                        &mut n_sa,
                        &mut n_fs,
                        &mut n_ss,
                        &mut np_fs,
                        &mut np_ss,
                    );
                    host.file_set_int(
                        file.ptr,
                        crate::queuesubsys_host::FILE_INT_FAILED_ARTICLES,
                        f_fa,
                    );
                    host.file_set_int(
                        file.ptr,
                        crate::queuesubsys_host::FILE_INT_SUCCESS_ARTICLES,
                        0,
                    );
                    host.file_set_i64(
                        file.ptr,
                        crate::queuesubsys_host::FILE_I64_FAILED_SIZE,
                        f_fs,
                    );
                    host.file_set_i64(file.ptr, crate::queuesubsys_host::FILE_I64_SUCCESS_SIZE, 0);
                    host.nzb_set_int(
                        nzb.ptr,
                        crate::queuesubsys_host::NZB_INT_CUR_FAILED_ARTICLES,
                        n_fa,
                    );
                    host.nzb_set_int(
                        nzb.ptr,
                        crate::queuesubsys_host::NZB_INT_CUR_SUCCESS_ARTICLES,
                        n_sa,
                    );
                    host.nzb_set_i64(
                        nzb.ptr,
                        crate::queuesubsys_host::NZB_I64_CUR_FAILED_SIZE,
                        n_fs,
                    );
                    host.nzb_set_i64(
                        nzb.ptr,
                        crate::queuesubsys_host::NZB_I64_CUR_SUCCESS_SIZE,
                        n_ss,
                    );
                    host.nzb_set_i64(
                        nzb.ptr,
                        crate::queuesubsys_host::NZB_I64_PAR_CUR_FAILED_SIZE,
                        np_fs,
                    );
                    host.nzb_set_i64(
                        nzb.ptr,
                        crate::queuesubsys_host::NZB_I64_PAR_CUR_SUCCESS_SIZE,
                        np_ss,
                    );
                    host.file_action(
                        file.ptr,
                        crate::queuesubsys_host::FILE_ACT_FAIL_FINISHED_ARTICLES,
                    );
                    self.discard_temp_files(host, &opts, &file);
                    self.delete_downloader(host, dq_ptr, ad_ptr, true);
                });
                return;
            }

            host.file_set_int(
                file_ptr,
                crate::queuesubsys_host::FILE_INT_PARTIAL_CHANGED,
                0,
            );

            let (mut path, dest_dir, filename, articles, daf_mode) = {
                let mut tup = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), 0i32);
                host.with_locked_queue(|_| {
                    let opts = host.opts();
                    if opts.dupe_article_fallback != crate::queuesubsys_host::DAF_NONE {
                        let f = host.file_snap(file_ptr);
                        let n = host.nzb_snap(f.nzb_ptr, false);
                        let arts = snapshot_file_articles(host, file_ptr, f.articles_len);
                        tup = (
                            f.output_filename,
                            n.dest_dir,
                            f.filename,
                            arts,
                            opts.dupe_article_fallback,
                        );
                    }
                });
                tup
            };

            if daf_mode != crate::queuesubsys_host::DAF_NONE
                && (path.is_empty() || !crate::fsops::file_exists(&path, &crate::fsops::posix_stat))
            {
                path = join_path(&dest_dir, &filename);
            }
            let wrong_indices = if daf_mode != crate::queuesubsys_host::DAF_NONE {
                crate::dupefallback::borrowed_par2_mismatches_slice(
                    &articles, &path, &dest_dir, &filename,
                )
            } else {
                Vec::new()
            };

            host.with_locked_queue(|dq_ptr| {
                if !wrong_indices.is_empty() {
                    let mut f = host.file_snap(file_ptr);
                    let mut n = host.nzb_snap(f.nzb_ptr, false);
                    let mut fresh_arts = snapshot_file_articles(host, file_ptr, f.articles_len);
                    self.reject_borrowed_articles(
                        host,
                        &mut n,
                        &mut f,
                        &mut fresh_arts,
                        &wrong_indices,
                    );
                }
                self.delete_downloader(host, dq_ptr, ad_ptr, true);
            });
        }
        self.drain_live_par_completed_files(host);
        Self::drain_live_par_articles(host);
    }

    fn reject_borrowed_articles(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        nzb: &mut crate::queuesubsys_host::NzbSnap,
        file: &mut crate::queuesubsys_host::FileSnap,
        articles: &mut [crate::queuesubsys_host::ArticleSnap],
        wrong_indices: &[usize],
    ) {
        let mut donor_ids = Vec::with_capacity(wrong_indices.len());
        let mut rejected_count = 0usize;
        for &idx in wrong_indices {
            if idx >= articles.len() {
                continue;
            }
            rejected_count += 1;
            donor_ids.push(articles[idx].dupe_donor_id);
            if articles[idx].status == crate::queuesubsys_host::AI_FINISHED {
                self.count_as_failed(host, nzb, file, &mut articles[idx]);
            }
        }
        let (unique_ids, formatted_names) = format_donor_id_list(&donor_ids);
        for id in unique_ids {
            host.nzb_block_donor(nzb.ptr, id);
        }
        let mut msg = format!("{} article(s) of ", rejected_count).into_bytes();
        msg.extend_from_slice(&file.filename);
        msg.extend_from_slice(
            b" borrowed from duplicates don't match its par2 checksums: counted as failed, and duplicate(s) ",
        );
        msg.extend_from_slice(&formatted_names);
        msg.extend_from_slice(b" lend this download no more articles");
        host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_WARNING, &msg);
    }

    fn delete_downloader(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        dq_ptr: usize,
        ad_ptr: usize,
        file_completed: bool,
    ) {
        let ad = host.ad_snap(ad_ptr);
        let file = host.file_snap(ad.file_ptr);
        let nzb = host.nzb_snap(file.nzb_ptr, false);
        let delete_file_obj = file_completed || (file.deleted && file.active_downloads == 1);

        host.remove_active_download(ad_ptr);

        let next_f_ad = file.active_downloads - 1;
        let next_n_ad = nzb.active_downloads - 1;
        host.file_set_int(
            file.ptr,
            crate::queuesubsys_host::FILE_INT_ACTIVE_DOWNLOADS,
            next_f_ad,
        );
        host.nzb_set_int(
            nzb.ptr,
            crate::queuesubsys_host::NZB_INT_ACTIVE_DOWNLOADS,
            next_n_ad,
        );

        if delete_file_obj {
            let nzb_id = nzb.id;
            self.delete_file_info(host, dq_ptr, file.ptr, file_completed);
            let found_nzb = host.queue_find_by_id(dq_ptr, nzb_id);
            if found_nzb.is_some() {
                host.nzb_set_int(found_nzb, crate::queuesubsys_host::NZB_INT_CHANGED, 1);
                host.dq_save_changed(dq_ptr);
            }
        } else if next_n_ad == 0 {
            let ended = host.nzb_snap(nzb.ptr, false);
            if ended.direct_rename_status == DirectRenameStatus::Running
                && !ended.deleting
                && ended.is_download_completed
            {
                // The last article in flight was direct rename's probe of a paused par2
                // file (its first article), fetched after every other file had completed:
                // no file completes now, so the end of the download was never noticed while
                // the rename waited (a first article under 16 KiB of a file of several never
                // gives the hash it waits for), and the job sat in the queue for good
                // (farm fleetparskiprestart, soak 20261129T181847Z). As a completed file does
                // (`delete_file_info`), the probes are discarded and the download completes.
                self.discard_direct_rename(host, &host.opts(), nzb.ptr);
                host.prepost_download_ended_renaming(dq_ptr, nzb.ptr);
            } else {
                host.prepost_check_download_completed(dq_ptr, nzb.ptr);
            }
        }
    }

    fn delete_file_info(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        dq_ptr: usize,
        file_ptr: FileRef,
        completed: bool,
    ) {
        while host.article_cache_file_busy(file_ptr) {
            host.sleep_ms(5);
        }

        let opts = host.opts();
        let file = host.file_snap(file_ptr);
        let nzb = host.nzb_snap(file.nzb_ptr, false);
        let parking = nzb.parking;
        let file_deleted = file.deleted;

        host.file_set_int(file.ptr, crate::queuesubsys_host::FILE_INT_DELETED, 1);
        crate::articledl::clear_deferred_output_for_file(nzb.id, file.id);
        crate::livewrite::clear_cached(nzb.id, file.id);

        if completed && file.dupe_attempted_articles > 0 {
            let mut msg = format!(
                "Recovered {} of {} missing article(s) of ",
                file.dupe_recovered_articles, file.dupe_attempted_articles
            )
            .into_bytes();
            msg.extend_from_slice(&file.filename);
            msg.extend_from_slice(b" from duplicate collections");
            host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_INFO, &msg);
        }

        if completed || nzb.deleting {
            host.nzb_update_completed_stats(nzb.ptr, file.ptr);
        } else {
            host.nzb_update_deleted_stats(nzb.ptr, file.ptr);
        }

        let file_status = classify_completed_file_status(
            file.total_articles,
            file.success_articles,
            file.missed_articles,
            file.failed_articles,
        );

        if opts.server_mode {
            let (del_data, save_part) = eval_delete_file_diskstate_flags(
                file_status,
                crate::queuesubsys_host::CF_SUCCESS,
                crate::queuesubsys_host::CF_PARTIAL,
                file_deleted as i32,
                parking as i32,
                completed as i32,
            );
            host.disk_discard_file(file.id, del_data, true, false);
            if save_part {
                host.disk_save_file_state(file.ptr, true);
            }
        }

        if !completed {
            self.discard_temp_files(host, &opts, &file);
        }

        if completed || parking {
            let out_exists = !file.output_filename.is_empty()
                && crate::fsops::file_exists(&file.output_filename, &crate::fsops::posix_stat);
            let filename = resolve_completed_filename(
                completed,
                file_status,
                &file.output_filename,
                &file.filename,
                &nzb.dest_dir,
                crate::paths::PATH_SEPARATOR,
                out_exists,
            );

            let articles = snapshot_file_articles(host, file.ptr, file.articles_len);
            let fresh_nzb = host.nzb_snap(nzb.ptr, false);

            if completed {
                crate::dupefallback::par_damage_file_completed_host(
                    host, &fresh_nzb, &file, &articles, &filename,
                );
                // The session normally runs from the index par2 on. If none runs (its start
                // was refused or never came), the first damage to a file of the par2 set (or
                // the first par2 file completing after such damage) starts it at once, from
                // its par2 file completed before: whatever is still to come is folded from
                // RAM, and a start is queued even when this was the last data file (the
                // recovery volumes still download, or the download-end repair waits for the
                // session), so post-processing never takes the repair.
                if live_par_syndromes(&opts)
                    && !crate::pardamage::live_armed(fresh_nzb.id)
                    && !live_start_refused_for_good(fresh_nzb.id)
                    && crate::pardamage::has_damage_with_par(fresh_nzb.id, crate::fsops::path(&fresh_nzb.dest_dir))
                    && !crate::parchecker::streaming_session_has_session(fresh_nzb.id)
                    && !crate::parchecker::streaming_session_pending_completed_jobs().contains(&fresh_nzb.id)
                    && live_start_context_matches(&fresh_nzb, crate::fsops::path(&fresh_nzb.dest_dir), true)
                {
                    // (LIVE_REARMED is not touched here: the re-arm takes it before the queue
                    // lock. The pending start keeps the re-arm from queueing a second one.)
                    if let Some((_, start)) = live_start_file(host, nzb.ptr) {
                        if let Some(message) = queue_live_start(&fresh_nzb, &start) {
                            host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_DETAIL, &message);
                        }
                    }
                }
                if live_par_for(&opts, fresh_nzb.id) {
                    if let Err(error) = Self::capture_live_completed_file(
                        &fresh_nzb,
                        &file,
                        &articles,
                        &filename,
                        file_status == crate::queuesubsys_host::CF_SUCCESS,
                    ) {
                        let message = Self::live_par_deferred_message(&error).replacen(
                            "catch-up",
                            "completion",
                            1,
                        );
                        host.nzb_print_message(
                            nzb.ptr,
                            crate::queuesubsys_host::MK_DETAIL,
                            message.as_bytes(),
                        );
                    }
                }
            }

            let is_incomplete = completed
                && (file_status == crate::queuesubsys_host::CF_PARTIAL
                    || file_status == crate::queuesubsys_host::CF_FAILURE);
            let is_side = is_incomplete && is_side_file(&filename, &opts.ext_cleanup_disk);
            if is_side {
                let mut msg = b"Not repairing side file ".to_vec();
                msg.extend_from_slice(&filename);
                msg.extend_from_slice(b" from duplicates");
                host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_DETAIL, &msg);
            }
            // a copy its fleet holds as a donor is not repaired: nothing is borrowed into a copy
            // nobody extracts (soak r0048, r0066: a held copy's last file completed and its
            // stream repair started)
            let held = is_incomplete && !is_side && crate::fleethold::is_held(host, nzb.ptr);
            if held {
                let mut msg = b"Not repairing ".to_vec();
                msg.extend_from_slice(&filename);
                msg.extend_from_slice(b" from duplicates: its fleet holds this copy as a donor");
                host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_DETAIL, &msg);
            }
            if is_incomplete
                && !is_side
                && !held
                && crate::dupefallback::build_repair_job_host(
                    host, &opts, &fresh_nzb, &file, &articles, &filename,
                )
            {
                let mut msg = b"Queueing stream repair of ".to_vec();
                msg.extend_from_slice(&filename);
                if file_status == crate::queuesubsys_host::CF_FAILURE {
                    msg.extend_from_slice(b" (no article available) from duplicate collections");
                } else {
                    msg.extend_from_slice(b" from duplicate collections");
                }
                host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_INFO, &msg);

                let flen = host.nzb_file_len(nzb.ptr);
                let mut more_files_queued = false;
                for i in 0..flen {
                    let qf_ptr = host.nzb_file_at(nzb.ptr, i);
                    if qf_ptr != file.ptr {
                        let qf = host.file_snap(qf_ptr);
                        if !qf.deleted {
                            more_files_queued = true;
                            break;
                        }
                    }
                }
                let latest_nzb = host.nzb_snap(nzb.ptr, false);
                // The last file too while direct unpack runs: its extraction waits at this
                // file, and the live repair (post-processing waits for it) lends its holes
                // before any par-check runs (soak c11: the lost last article of the last
                // volume held a stored 7z's end header; left to post-processing, par2 ran
                // first and failed, and the extraction was dropped).
                if opts.dupe_article_fallback == crate::queuesubsys_host::DAF_LIVE
                    && (more_files_queued || latest_nzb.has_unpack_thread)
                    && !latest_nzb.has_live_repair_thread
                    && !crate::postproc::direct_unpack_was_spliced(latest_nzb.id)
                    && !direct_unpack_verified(latest_nzb.direct_unpack_status)
                    && !(crate::frontiercut::is_splice_cut(latest_nzb.id)
                        && crate::frontiercut::cuts_file(latest_nzb.id, file.id))
                {
                    host.stream_repair_start_live(nzb.ptr);
                }
            }

            let file_crc = if file_status == crate::queuesubsys_host::CF_SUCCESS {
                file.crc
            } else {
                0
            };
            host.nzb_push_completed_file(nzb.ptr, file.ptr, &filename, file_status, file_crc);

            // A dead volume the live repair could not place yet may be placeable now that
            // another volume arrived, a volume that just went dead wants a borrow pass of its
            // own, and once the last data file arrives any remaining held volumes need a final
            // live pass / splice decision before post-processing takes over.
            let waits_on_dead = crate::postproc::direct_unpack_waits_on_dead_volume(nzb.id);
            let final_with_holds = !waits_on_dead
                && crate::postproc::direct_unpack_has_holds(nzb.id)
                && !(0..host.nzb_file_len(nzb.ptr)).any(|i| {
                    let qf_ptr = host.nzb_file_at(nzb.ptr, i);
                    qf_ptr != file.ptr && {
                        let qf = host.file_snap(qf_ptr);
                        !qf.par_file && !qf.deleted
                    }
                });
            if completed
                && opts.dupe_article_fallback == crate::queuesubsys_host::DAF_LIVE
                && opts.direct_unpack
                && (waits_on_dead || final_with_holds)
                && !crate::postproc::direct_unpack_was_spliced(nzb.id)
                && !direct_unpack_verified(host.nzb_snap(nzb.ptr, false).direct_unpack_status)
                && !(crate::frontiercut::is_splice_cut(nzb.id)
                    && crate::frontiercut::cuts_file(nzb.id, file.id))
            {
                if host.nzb_snap(nzb.ptr, false).has_live_repair_thread {
                    crate::postproc::request_dead_volume_rerun(nzb.id);
                } else {
                    host.stream_repair_start_live(nzb.ptr);
                }
            }

            // Live par2: fetch the recovery volumes for the damage known so far. Checked again
            // when a par2 file completes, because the damage may predate the par2 index.
            // Both follow the repair settings: nothing is fetched or repaired on its own with
            // ParRepair=no or ParCheck=manual.
            let auto_par_repair = automatic_live_par_repair(&opts);
            if completed
                && !is_side
                && (is_incomplete || file.par_file)
                && auto_par_repair
                && crate::pardamage::has_damage(nzb.id)
            {
                let latest_nzb = host.nzb_snap(nzb.ptr, false);
                if crate::dupefallback::unpause_pars_for_damage_host(host, &latest_nzb) > 0 {
                    host.nzb_set_int(nzb.ptr, crate::queuesubsys_host::NZB_INT_CHANGED, 1);
                }
            }

            // Live par2 cutover for a paused direct unpack: repair the held volumes as soon as
            // the recovery blocks on disk cover all damaged and not yet downloaded slices.
            if completed && auto_par_repair && crate::postproc::direct_unpack_has_holds(nzb.id) {
                Self::maybe_log_live_par_progress(host, nzb.ptr, nzb.id, &nzb.name);
                crate::postproc::direct_unpack_try_live_par_repair(
                    host,
                    &host.nzb_snap(nzb.ptr, false),
                );
            }
        }

        if opts.direct_rename {
            crate::directrenamer::file_downloaded_host(self, host, &opts, dq_ptr, file.ptr);
        }

        let check_nzb = host.nzb_snap(nzb.ptr, false);
        if check_nzb.direct_rename_status == DirectRenameStatus::Running
            && !check_nzb.deleting
            && check_nzb.is_download_completed
        {
            self.discard_direct_rename(host, &opts, nzb.ptr);
        }

        let removed_action = if completed && !file_deleted {
            crate::queuesubsys_host::ASPECT_FILE_COMPLETED
        } else {
            crate::queuesubsys_host::ASPECT_FILE_DELETED
        };
        // Read before nzb_remove_file_and_notify: removing the last file of a
        // deleted collection synchronously frees nzb.ptr inside PrePostProcessor.
        let was_last_file = host.nzb_file_len(nzb.ptr) <= 1;
        host.nzb_remove_file_and_notify(dq_ptr, nzb.ptr, file.ptr, removed_action);
        if was_last_file {
            crate::liveorder::clear_hedges(nzb.id);
        }
    }

    fn demote_misaligned_dupe_neighbors(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        nzb: &mut crate::queuesubsys_host::NzbSnap,
        file: &mut crate::queuesubsys_host::FileSnap,
        articles_len: usize,
        index: usize,
    ) {
        let mut neighbors = [None, None];
        if index > 0 {
            neighbors[0] = Some(index - 1);
        }
        if index + 1 < articles_len {
            neighbors[1] = Some(index + 1);
        }
        for nb_opt in neighbors {
            let Some(nb_idx) = nb_opt else {
                continue;
            };
            let mut nb = host.article_at(file.ptr, nb_idx);
            if nb.status != crate::queuesubsys_host::AI_FINISHED
                || nb.dupe_fallback_round <= 0
                || crate::dupefallback::segment_aligned_at(
                    host,
                    file.ptr,
                    articles_len,
                    nb_idx,
                    &nb,
                    file.decoded_file_size,
                )
            {
                continue;
            }
            let part_num = nb.part_number;
            self.demote_finished_article(host, nzb, file, &mut nb);
            let mut msg = b"Discarding misaligned article ".to_vec();
            msg.extend_from_slice(&file.filename);
            msg.extend_from_slice(
                format!(" [{}/{}] from duplicate", part_num, articles_len).as_bytes(),
            );
            host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_DETAIL, &msg);
        }
    }

    fn validate_completed_file_tiling(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        nzb: &mut crate::queuesubsys_host::NzbSnap,
        file: &mut crate::queuesubsys_host::FileSnap,
        articles: &mut [crate::queuesubsys_host::ArticleSnap],
    ) {
        if file.success_articles != file.total_articles {
            return;
        }
        if !crate::dupefallback::has_donor_articles_slice(articles) {
            return;
        }
        let Some(untiled_idx) =
            crate::dupefallback::first_untiled_article_slice(articles, file.decoded_file_size)
        else {
            return;
        };
        let part_num = articles[untiled_idx].part_number;
        let total_len = articles.len();
        self.demote_finished_article(host, nzb, file, &mut articles[untiled_idx]);
        let mut msg = b"Discarding misaligned article ".to_vec();
        msg.extend_from_slice(&file.filename);
        msg.extend_from_slice(
            format!(
                " [{}/{}]: decoded bytes do not tile the file (leaving to par-repair)",
                part_num, total_len
            )
            .as_bytes(),
        );
        host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_WARNING, &msg);
    }

    fn count_as_failed(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        nzb: &mut crate::queuesubsys_host::NzbSnap,
        file: &mut crate::queuesubsys_host::FileSnap,
        art: &mut crate::queuesubsys_host::ArticleSnap,
    ) {
        // Every accepted-to-failed route must revoke source identity, including
        // direct checksum demotion that does not discard cached content here.
        host.invalidate_source_replacement(file.ptr, art.ptr);
        art.status = crate::queuesubsys_host::AI_FAILED;
        host.article_edit(
            art.ptr,
            crate::qarticle::ArticleEdit::Status(crate::queuesubsys_host::AI_FAILED),
        );
        let par_recovered_before = file.dupe_recovered_articles;
        demote_article_counters(
            art.size,
            file.par_file,
            art.dupe_proactive,
            &art.message_id,
            &art.dupe_original_message_id,
            &mut file.success_size,
            &mut file.failed_size,
            &mut file.success_articles,
            &mut file.failed_articles,
            &mut nzb.current_success_size,
            &mut nzb.current_failed_size,
            &mut nzb.par_current_success_size,
            &mut nzb.par_current_failed_size,
            &mut nzb.current_success_articles,
            &mut nzb.current_failed_articles,
            &mut file.dupe_recovered_articles,
            &mut nzb.dupe_recovered_articles,
        );
        // a borrowed par2 article taken back: it no longer counts as borrowed
        if file.par_file && file.dupe_recovered_articles < par_recovered_before {
            note_dupe_par_article(host, nzb.ptr, file.id, false);
        }
        if file.dupe_recovered_articles < par_recovered_before {
            crate::repairsummary::note_unborrow(nzb.id, art.dupe_donor_id);
        }
        host.file_set_int(
            file.ptr,
            crate::queuesubsys_host::FILE_INT_SUCCESS_ARTICLES,
            file.success_articles,
        );
        host.file_set_int(
            file.ptr,
            crate::queuesubsys_host::FILE_INT_FAILED_ARTICLES,
            file.failed_articles,
        );
        host.nzb_set_int(
            nzb.ptr,
            crate::queuesubsys_host::NZB_INT_CUR_SUCCESS_ARTICLES,
            nzb.current_success_articles,
        );
        host.nzb_set_int(
            nzb.ptr,
            crate::queuesubsys_host::NZB_INT_CUR_FAILED_ARTICLES,
            nzb.current_failed_articles,
        );
        host.file_set_int(
            file.ptr,
            crate::queuesubsys_host::FILE_INT_DUPE_RECOVERED_ARTICLES,
            file.dupe_recovered_articles,
        );
        host.nzb_set_int(
            nzb.ptr,
            crate::queuesubsys_host::NZB_INT_DUPE_RECOVERED_ARTICLES,
            nzb.dupe_recovered_articles,
        );
        host.file_set_i64(
            file.ptr,
            crate::queuesubsys_host::FILE_I64_SUCCESS_SIZE,
            file.success_size,
        );
        host.file_set_i64(
            file.ptr,
            crate::queuesubsys_host::FILE_I64_FAILED_SIZE,
            file.failed_size,
        );
        host.nzb_set_i64(
            nzb.ptr,
            crate::queuesubsys_host::NZB_I64_CUR_SUCCESS_SIZE,
            nzb.current_success_size,
        );
        host.nzb_set_i64(
            nzb.ptr,
            crate::queuesubsys_host::NZB_I64_CUR_FAILED_SIZE,
            nzb.current_failed_size,
        );
        host.nzb_set_i64(
            nzb.ptr,
            crate::queuesubsys_host::NZB_I64_PAR_CUR_SUCCESS_SIZE,
            nzb.par_current_success_size,
        );
        host.nzb_set_i64(
            nzb.ptr,
            crate::queuesubsys_host::NZB_I64_PAR_CUR_FAILED_SIZE,
            nzb.par_current_failed_size,
        );
    }

    fn demote_finished_article(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        nzb: &mut crate::queuesubsys_host::NzbSnap,
        file: &mut crate::queuesubsys_host::FileSnap,
        art: &mut crate::queuesubsys_host::ArticleSnap,
    ) {
        self.discard_article_segment(host, file, art);
        self.count_as_failed(host, nzb, file, art);
        if crate::dupefallback::register_lead_failure_host(host, file, art) {
            let mut msg = b"Switching lead duplicate collection for ".to_vec();
            msg.extend_from_slice(&file.filename);
            msg.extend_from_slice(b" (the lead duplicate is missing many articles)");
            host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_INFO, &msg);
        }
        file.partial_changed = true;
        host.file_set_int(
            file.ptr,
            crate::queuesubsys_host::FILE_INT_PARTIAL_CHANGED,
            1,
        );
    }

    fn discard_article_segment(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        file: &mut crate::queuesubsys_host::FileSnap,
        art: &crate::queuesubsys_host::ArticleSnap,
    ) {
        host.invalidate_source_replacement(file.ptr, art.ptr);
        host.article_cache_discard_segment(file.ptr, art.ptr);
        file.cached_articles = host.file_snap(file.ptr).cached_articles;
    }

    fn save_queue_if_changed(&self, host: &crate::queuesubsys_host::QueueSubsysHost) {
        if !host.opts().server_mode {
            return;
        }
        host.with_locked_queue(|dq_ptr| {
            let qlen = host.queue_len(dq_ptr);
            let mut has_changes = false;
            for i in 0..qlen {
                let nzb = host.nzb_snap(host.queue_at(dq_ptr, i), false);
                // Live PAR time not yet in the saved times would be lost on restart.
                has_changes |= nzb.changed || crate::parchecker::live_par_time_pending(nzb.id);
            }
            if has_changes {
                host.dq_save(dq_ptr);
            }
        });
    }

    fn save_all_partial_state(&self, host: &crate::queuesubsys_host::QueueSubsysHost) {
        let opts = host.opts();
        if !opts.server_mode || !opts.continue_partial {
            return;
        }
        host.with_locked_queue(|dq_ptr| {
            let qlen = host.queue_len(dq_ptr);
            for i in 0..qlen {
                let nzb_ptr = host.queue_at(dq_ptr, i);
                let flen = host.nzb_file_len(nzb_ptr);
                for j in 0..flen {
                    self.save_partial_state(host, host.nzb_file_at(nzb_ptr, j));
                }
            }
            host.dq_save_changed(dq_ptr);
        });
    }

    fn save_partial_state(&self, host: &crate::queuesubsys_host::QueueSubsysHost, file_ptr: FileRef) {
        save_partial_state_host(host, file_ptr);
    }

    /// Loads a file's article list (and partial state) from disk unless it
    /// is already in memory, and returns a fresh snapshot. Always decides on
    /// a fresh read: the loader appends, so loading twice doubles the list
    /// (137 articles became 274 on a restart), the saved state then no longer
    /// matches it and the file is written under its temporary name.
    fn ensure_articles_loaded(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        opts: &crate::queuesubsys_host::GlobalOptsSnap,
        nzb: &crate::queuesubsys_host::NzbSnap,
        file_ptr: FileRef,
    ) -> crate::queuesubsys_host::FileSnap {
        ensure_articles_loaded_host(host, opts, nzb, file_ptr)
    }

    fn save_all_file_state(&self, host: &crate::queuesubsys_host::QueueSubsysHost) {
        if host.opts().server_mode && host.coord_dq_state_changed() {
            host.with_locked_queue(|dq_ptr| {
                host.disk_save_all_file_infos(dq_ptr);
            });
        }
    }

    fn check_health(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        opts: &crate::queuesubsys_host::GlobalOptsSnap,
        dq_ptr: usize,
        file_ptr: FileRef,
    ) {
        let file = host.file_snap(file_ptr);
        let nzb = host.nzb_snap(file.nzb_ptr, false);
        if crate::postproc::direct_unpack_splice_in_progress_or_placed(nzb.id) {
            return;
        }
        let dl_crit = self.download_critical_health(host, opts, dq_ptr, &nzb);
        if should_skip_health_check(
            opts.health_check,
            crate::queuesubsys_host::HC_NONE,
            crate::queuesubsys_host::HC_PARK,
            opts.par_scan,
            crate::queuesubsys_host::PS_DUPE,
            nzb.health_paused,
            nzb.delete_status,
            nzb.health,
            dl_crit,
            nzb.success_articles,
            nzb.total_articles,
        ) {
            return;
        }

        if opts.health_check == crate::queuesubsys_host::HC_PAUSE {
            let mut msg = b"Pausing ".to_vec();
            msg.extend_from_slice(&nzb.name);
            msg.extend_from_slice(
                format!(
                    " due to health {:.1}% below critical {:.1}%",
                    (nzb.health as f64) / 10.0,
                    (nzb.critical_health_opt as f64) / 10.0
                )
                .as_bytes(),
            );
            host.log(crate::queuesubsys_host::MK_WARNING, &msg);
            host.nzb_set_int(nzb.ptr, crate::queuesubsys_host::NZB_INT_HEALTH_PAUSED, 1);
            host.dq_edit_entry(
                dq_ptr,
                nzb.id,
                crate::queuesubsys_host::EA_GROUP_PAUSE,
                None,
            );
        } else if opts.health_check == crate::queuesubsys_host::HC_DELETE
            || opts.health_check == crate::queuesubsys_host::HC_PARK
        {
            let mut msg = b"Cancelling download and deleting ".to_vec();
            msg.extend_from_slice(&nzb.name);
            msg.extend_from_slice(
                format!(
                    " due to health {:.1}% below critical {:.1}%",
                    (nzb.health as f64) / 10.0,
                    (nzb.critical_health_opt as f64) / 10.0
                )
                .as_bytes(),
            );
            host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_WARNING, &crate::releasename::log_name(&msg));
            if opts.health_check == crate::queuesubsys_host::HC_PARK {
                crate::fleethold::park_on_health_host(host, dq_ptr, &nzb);
                return;
            }
            host.nzb_set_delete_status(nzb.ptr, DeleteStatus::Health);
            host.dq_edit_entry(
                dq_ptr,
                nzb.id,
                if opts.health_check == crate::queuesubsys_host::HC_PARK {
                    crate::queuesubsys_host::EA_GROUP_PARK_DELETE
                } else {
                    crate::queuesubsys_host::EA_GROUP_DELETE
                },
                None,
            );
        } else if opts.health_check == crate::queuesubsys_host::HC_DUPE {
            self.check_dupe_failover(host, opts, dq_ptr, &nzb);
        }
    }

    fn download_critical_health(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        opts: &crate::queuesubsys_host::GlobalOptsSnap,
        dq_ptr: usize,
        nzb: &crate::queuesubsys_host::NzbSnap,
    ) -> i32 {
        if opts.health_check == crate::queuesubsys_host::HC_DUPE
            && nzb.critical_health_exact == 1000
            && Self::certainly_parless(host, nzb)
            && !Self::has_size_twin(host, dq_ptr, nzb)
        {
            return 1000;
        }
        nzb.critical_health_opt
    }

    fn certainly_parless(
        host: &crate::queuesubsys_host::QueueSubsysHost,
        nzb: &crate::queuesubsys_host::NzbSnap,
    ) -> bool {
        if crate::dupefallback::has_par2_host(host, nzb) {
            return false;
        }
        let mut files = 0i32;
        let flen = host.nzb_file_len(nzb.ptr);
        for i in 0..flen {
            let f = host.file_snap(host.nzb_file_at(nzb.ptr, i));
            if !is_data_filename(&f.filename) {
                return false;
            }
            files += 1;
        }
        for cf in host.nzb_completed_files(nzb.ptr) {
            if !is_data_filename(&cf.filename) {
                return false;
            }
            files += 1;
        }
        files > 0
    }

    fn has_size_twin(
        host: &crate::queuesubsys_host::QueueSubsysHost,
        dq_ptr: usize,
        nzb: &crate::queuesubsys_host::NzbSnap,
    ) -> bool {
        let mut largest = 0i64;
        let flen = host.nzb_file_len(nzb.ptr);
        for i in 0..flen {
            let f = host.file_snap(host.nzb_file_at(nzb.ptr, i));
            largest = largest.max(f.size);
        }
        if largest <= 0 {
            return false;
        }
        let check_other = |other_ptr: NzbRef| -> bool {
            if other_ptr.is_none() || other_ptr == nzb.ptr {
                return false;
            }
            let other = host.nzb_snap(other_ptr, false);
            let same_key = crate::dupecoord::same_name_or_key(
                &other.name,
                &other.dupe_key,
                &nzb.name,
                &nzb.dupe_key,
            );
            let oflen = host.nzb_file_len(other_ptr);
            let mut sizes = Vec::with_capacity(oflen);
            for j in 0..oflen {
                sizes.push(host.file_snap(host.nzb_file_at(other_ptr, j)).size);
            }
            is_size_twin(
                other_ptr == nzb.ptr,
                same_key,
                nzb.size,
                other.size,
                other.par_size,
                largest,
                &sizes,
            )
        };
        let qlen = host.queue_len(dq_ptr);
        for i in 0..qlen {
            if check_other(host.queue_at(dq_ptr, i)) {
                return true;
            }
        }
        let hlen = host.history_len(dq_ptr);
        for i in 0..hlen {
            let hi = host.history_at(dq_ptr, i);
            if hi.kind == crate::queuesubsys_host::HK_NZB && check_other(hi.nzb()) {
                return true;
            }
        }
        false
    }

    /// Whether another queued copy of `nzb`'s duplicate key downloads or is processed, so this
    /// one waits. `queue` is the caller's snapshot of the queue and `copies` its entries grouped
    /// by key, built on first need and kept for the rest of the caller's pass: read per
    /// candidate, a queue of a thousand items with a hundred fleets' primaries cost a hundred
    /// whole-queue reads every few milliseconds (6790).
    fn has_active_dupe(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        queue: &[PickEntry],
        nzb: &crate::queuesubsys_host::NzbSnap,
        copies: &mut Option<CopiesByKey>,
    ) -> bool {
        if nzb.dupe_key.is_empty() {
            return false;
        }
        if nzb.has_extra_priority
            || (nzb.has_post_info
                && (nzb.post_working || nzb.post_stage != PostStage::Queued))
        {
            return false;
        }
        let self_completed_empty = host.nzb_completed_files(nzb.ptr).is_empty();
        let copies = copies.get_or_insert_with(|| {
            let mut by_key = CopiesByKey::new();
            for (i, entry) in queue.iter().enumerate() {
                if entry.ptr.is_none() {
                    continue;
                }
                let key = host.nzb_dupe_key(entry.ptr);
                if !key.is_empty() {
                    by_key.entry(key.to_ascii_lowercase()).or_default().push(i);
                }
            }
            by_key
        });
        let Some(same_key) = copies.get(&nzb.dupe_key.to_ascii_lowercase()) else {
            return false;
        };
        for queued in same_key.iter().map(|&i| queue[i].snap(host)) {
            if queued.ptr == nzb.ptr {
                continue;
            }
            {
                if repair_lets_other_copies_download(
                    queued.has_post_info,
                    queued.post_stage,
                    (&queued.dest_dir, queued.id),
                    (&nzb.dest_dir, nzb.id),
                    || {
                        let o = host.opts();
                        (o.health_check, o.inter_dir)
                    },
                ) {
                    continue;
                }
                if is_queued_dupe_active(
                    queued.deleting,
                    queued.delete_status,
                    queued.active_downloads,
                    queued.has_post_info,
                    queued.post_working,
                    queued.post_stage,
                    queued.has_extra_priority,
                    self_completed_empty,
                    // a copy its fleet holds downloads nothing: an extraction of it still
                    // winding down (the hold stops it, `fleethold::hold_host`) keeps no other
                    // copy from downloading
                    if queued.direct_unpack_status == DirectUnpackStatus::Running
                        && crate::fleethold::is_held(host, queued.ptr)
                    {
                        DirectUnpackStatus::None
                    } else {
                        queued.direct_unpack_status
                    },
                ) {
                    return true;
                }
            }
        }
        false
    }

    fn check_dupe_failover(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        opts: &crate::queuesubsys_host::GlobalOptsSnap,
        dq_ptr: usize,
        nzb: &crate::queuesubsys_host::NzbSnap,
    ) {
        if nzb.deleting
            || nzb.parking
            || crate::postproc::direct_unpack_splice_in_progress_or_placed(nzb.id)
        {
            return;
        }
        let attempted = nzb.dupe_attempted_articles + nzb.dupe_unsourced_articles;
        let recovered = nzb.dupe_recovered_articles;
        let failed = nzb.current_failed_articles;
        let (defer, upd_checked) = should_defer_dupe_failover(
            opts.dupe_article_fallback != crate::queuesubsys_host::DAF_NONE,
            attempted,
            recovered,
            DUPE_FAILOVER_SAMPLE,
            nzb.dupe_par_defer_state,
            crate::queuesubsys_host::DP_DEFERRED,
            crate::dupefallback::par_cannot_cover_snap(nzb, true),
            failed,
            nzb.dupe_failover_checked,
        );
        if defer {
            return;
        }
        if upd_checked {
            host.nzb_set_int(
                nzb.ptr,
                crate::queuesubsys_host::NZB_INT_DUPE_FAILOVER_CHECKED,
                failed,
            );
        }

        let backup = if crate::dupecoord::fails_over_snap(opts, nzb) {
            crate::dupecoord::find_dupe_backup_host(
                host,
                opts,
                dq_ptr,
                nzb.ptr,
                &nzb.name,
                &nzb.dupe_key,
            )
            .filter(|(_, b)| !crate::dupecoord::locked_host(host, b.ptr))
        } else {
            None
        };

        let dl_crit = self.download_critical_health(host, opts, dq_ptr, nzb);
        let effective_failover_health = if dl_crit > nzb.critical_health_opt {
            0
        } else {
            nzb.health
        };

        // Option DupeBorrowFirst: light damage is repaired from the duplicates (live stream
        // repair, then post-processing) instead of replacing the download. Only a download
        // that is failing in bulk is replaced while it downloads.
        let light_damage = crate::options::dupe_borrow_first()
            && opts.dupe_article_fallback >= crate::queuesubsys_host::DAF_STREAM
            && !dupe_mass_failure(nzb.total_articles, failed);

        // Set when the backup feeds the running extraction: neither a failover nor parking the
        // download as hopeless may throw that extraction away.
        let mut feeds_extraction = false;
        if let Some((backup_hi, backup_nzb)) = backup {
            // A backup that only just arrived has not been classified yet: give it the
            // grace to be sampled, so a twin or alt that can lend is not skipped over by
            // a failover that throws away the extraction that runs.
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as i64);
            let backup_kind = crate::donorkind::DonorKind::from_param(
                host.nzb_get_param(backup_nzb.ptr, crate::donorkind::KIND_PARAM)
                    .as_deref(),
            );
            if backup_still_unclassified(
                backup_kind,
                backup_twincheck_labelled(host, backup_nzb.ptr),
                backup_hi.time,
                now,
                crate::dupesearch_coord::intake_pending(backup_nzb.id, &nzb.dupe_key),
                extraction_fed_by_duplicates(opts),
            ) && !download_hopeless(nzb.total_articles, nzb.current_success_articles, failed)
            {
                // Not checked yet: the next round looks again instead of waiting for
                // another sample of failed articles.
                if upd_checked {
                    host.nzb_set_int(
                        nzb.ptr,
                        crate::queuesubsys_host::NZB_INT_DUPE_FAILOVER_CHECKED,
                        nzb.dupe_failover_checked,
                    );
                }
                return;
            }
            // A stretch of lost articles (whole volumes included) that a twin or a
            // borrowable alt can lend is borrowed too, keeping the extraction that runs.
            let own_kind = crate::donorkind::DonorKind::from_param(
                host.nzb_get_param(nzb.ptr, crate::donorkind::KIND_PARAM)
                    .as_deref(),
            );
            let labelled_same_video = backup_may_lend_while_extracting(host, backup_nzb.ptr);
            let backup_mismatched = backup_cannot_lend(host, nzb, &backup_nzb);
            let lendable =
                (alt_covers_lost_articles(
                    false,
                    live_borrowing(opts),
                    own_kind,
                    backup_kind,
                    nzb.health,
                    borrow_underway_or_video_confirmed(host, nzb.id, backup_nzb.ptr, backup_nzb.id),
                    nzb.direct_unpack_status == DirectUnpackStatus::Running,
                    labelled_same_video,
                    backup_mismatched,
                ) || splice_covers_lost_articles(
                    live_borrowing(opts),
                    crate::prepost::splice_possible(opts, nzb),
                    own_kind,
                    backup_kind,
                    nzb.current_success_articles,
                    nzb.direct_unpack_status == DirectUnpackStatus::Running,
                    labelled_same_video,
                    backup_mismatched,
                )) && (nzb.direct_unpack_status == DirectUnpackStatus::Running
                    || !download_hopeless(
                        nzb.total_articles,
                        nzb.current_success_articles,
                        failed,
                    ));
            // A primary cut at its frontier lends from its alt by design (`frontiercut`).
            let lendable = lendable
                || (crate::frontiercut::is_cut(nzb.id)
                    && backup_continues_extraction(host, &opts, &nzb, &backup_nzb));
            // A duplicate whose bytes the running extraction already patched in (a nested or
            // otherwise unlabelled alt the cross-packing repair maps by the video inside) lends:
            // the article-level count of recovered articles misses those bytes.
            // Unless finishing by borrowing costs more than the failover: the bytes still
            // missing at the measured yield of its borrows so far outweigh the backup's
            // (repair cost forecast).
            let patched_in = nzb.direct_unpack_status == DirectUnpackStatus::Running
                && nzb.dupe_recovered_bytes > 0
                && !backup_cannot_lend(host, nzb, &backup_nzb);
            let borrow_fetched = host
                .nzb_get_param(nzb.ptr, crate::streamrepair_coord::BORROW_FETCHED_PARAM)
                .and_then(|v| std::str::from_utf8(crate::cstr::until_nul(&v)).ok()?.trim().parse::<i64>().ok())
                .unwrap_or(0);
            let unrecovered = nzb
                .failed_size
                .saturating_sub(nzb.par_failed_size)
                .saturating_sub(nzb.dupe_recovered_bytes);
            let failover_bytes = if backup_nzb.remaining_size > 0 { backup_nzb.remaining_size } else { backup_nzb.size };
            let borrow_failing = crate::repaircost::finishing_costs_more(
                borrow_fetched,
                nzb.dupe_recovered_bytes,
                unrecovered,
                failover_bytes,
            );
            let lendable = lendable || (patched_in && !borrow_failing);
            // An extraction direct unpack already finished and verified has nothing left to
            // lose or gain: replacing the download only downloads and extracts it again (nest3v
            // on 6790 failed over 3 s after its verified extraction).
            let extraction_verified = direct_unpack_verified(nzb.direct_unpack_status);
            let lendable = lendable || extraction_verified;
            feeds_extraction = lendable
                && (nzb.direct_unpack_status == DirectUnpackStatus::Running || extraction_verified);
            if !light_damage
                && !lendable
                && crate::dupecoord::dupe_failover_warranted_inline(
                    nzb.dupe_score,
                    effective_failover_health,
                    backup_nzb.dupe_score,
                )
            {
                note_cannot_continue(host, &opts, &nzb, &backup_nzb);
                if patched_in && borrow_failing {
                    let line = format!(
                        "Repair forecast for {}: finishing it is no longer preferred: its borrows fetched {:.1} MB for {:.1} MB recovered, {:.1} MB still missing, the failover fetches {:.1} MB",
                        String::from_utf8_lossy(&nzb.name),
                        borrow_fetched as f64 / 1e6,
                        nzb.dupe_recovered_bytes as f64 / 1e6,
                        unrecovered as f64 / 1e6,
                        failover_bytes as f64 / 1e6
                    );
                    host.nzb_print_message(
                        nzb.ptr,
                        crate::queuesubsys_host::MK_INFO,
                        &crate::releasename::log_name(line.as_bytes()),
                    );
                }
                let mut msg = b"Failing over ".to_vec();
                msg.extend_from_slice(&nzb.name);
                msg.extend_from_slice(b" to duplicate ");
                msg.extend_from_slice(&backup_nzb.name);
                msg.extend_from_slice(
                    format!(
                        ": health {:.1}% below critical {:.1}%, {} of {} missing article(s) recovered from duplicates",
                        (nzb.health as f64) / 10.0,
                        (dl_crit as f64) / 10.0,
                        recovered,
                        attempted
                    )
                    .as_bytes(),
                );
                host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_WARNING, &crate::releasename::log_name(&msg));
                set_projected_from_tried(host, nzb);
                crate::fleethold::park_on_health_host(host, dq_ptr, &nzb);
                return;
            }
        }

        if !feeds_extraction
            && download_hopeless(
                nzb.total_articles,
                nzb.current_success_articles,
                nzb.current_failed_articles,
            )
        {
            let tried = nzb.current_success_articles + nzb.current_failed_articles;
            set_projected_from_tried(host, nzb);
            let reason = crate::dupecoord::no_backup_reason_host(host, opts, dq_ptr, nzb);
            let mut msg = b"Parking ".to_vec();
            msg.extend_from_slice(&nzb.name);
            msg.extend_from_slice(
                format!(
                    ": health {:.1}% below critical {:.1}%, {} of {} missing article(s) recovered from duplicates, {} of {} tried article(s) exist and no better duplicate in history (",
                    (nzb.health as f64) / 10.0,
                    (dl_crit as f64) / 10.0,
                    recovered,
                    attempted,
                    nzb.current_success_articles,
                    tried
                )
                .as_bytes(),
            );
            msg.extend_from_slice(&reason);
            msg.push(b')');
            crate::dupecoord::push_queued_copies_note(host, dq_ptr, nzb, &mut msg);
            host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_WARNING, &msg);
            crate::fleethold::park_on_health_host(host, dq_ptr, &nzb);
        }
    }

    fn check_dead_download(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        opts: &crate::queuesubsys_host::GlobalOptsSnap,
        dq_ptr: usize,
        nzb_ptr: NzbRef,
    ) {
        let nzb = host.nzb_snap(nzb_ptr, false);
        if opts.health_check != crate::queuesubsys_host::HC_DUPE
            || !opts.dupe_check
            || !crate::dupecoord::fails_over_snap(opts, &nzb)
            || dead_check_skipped(&nzb)
        {
            return;
        }

        // Kept to borrow its dead volumes from a backup whose video then turned out to differ:
        // nothing else would fail it over before its end (its later volumes arrive whole), so
        // it fails over now.
        if was_kept_for_borrowing(nzb.id) {
            if let Some((_, backup_nzb)) = crate::dupecoord::find_dupe_backup_host(
                host,
                opts,
                dq_ptr,
                nzb.ptr,
                &nzb.name,
                &nzb.dupe_key,
            ) {
                if backup_cannot_lend(host, &nzb, &backup_nzb)
                    && !crate::dupecoord::locked_host(host, backup_nzb.ptr)
                {
                    clear_kept_for_borrowing(nzb.id);
                    note_cannot_continue(host, &opts, &nzb, &backup_nzb);
                    let mut msg = b"Failing over ".to_vec();
                    msg.extend_from_slice(&nzb.name);
                    msg.extend_from_slice(b" to duplicate ");
                    msg.extend_from_slice(&backup_nzb.name);
                    msg.extend_from_slice(
                        b": it was kept to borrow its dead volumes, but the duplicate holds another video",
                    );
                    host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_WARNING, &crate::releasename::log_name(&msg));
                    crate::fleethold::park_on_health_host(host, dq_ptr, &nzb);
                    return;
                }
            }
        }

        let critical = self.download_critical_health(host, opts, dq_ptr, &nzb);
        let probing = crate::dupeprobe::probe_probing_for(nzb.id);
        let failed = nzb.current_failed_articles;
        let files_tried = Self::files_tried(host, &nzb);
        // Judge the data files only: par2 recovery files are tried early (live PAR asks for
        // them), and a dead one says nothing about whether the data can be finished, from the
        // duplicates or otherwise. Their articles are taken out by their share of the size.
        let eval = eval_dead_download(
            data_articles(
                nzb.current_success_articles,
                nzb.current_success_size,
                nzb.par_current_success_size,
            ),
            nzb.dupe_recovered_articles,
            data_articles(failed, nzb.current_failed_size, nzb.par_current_failed_size),
            nzb.file_count,
            nzb.dupe_failed_run,
            crate::dupefallback::par_cannot_cover_snap(&nzb, false),
            critical,
            crate::dupefallback::PAR_EDGE_MARGIN,
            files_tried,
            probing,
        );
        let dead = eval.dead != 0;
        let doomed = eval.doomed != 0;
        let hopeless = eval.hopeless != 0;
        let dead_rate = eval.dead_rate != 0;
        let far_below = eval.far_below != 0;
        let below = eval.below != 0;

        // A doomed download (projected health near critical) still gets the par2 check: the
        // doomed failover below needs a backup known alive enough and may decline (functional
        // `pardamageborrow`, projected 84.5-85% against critical 81% plus the margin, missed its
        // par failover). Not while it is kept to borrow its lost parts, a dead-volume borrow
        // runs, or its backup is still within the classify grace: those decide first below.
        if !dead
            && (!doomed
                || self.doomed_par_check_allowed(
                    host,
                    opts,
                    dq_ptr,
                    &nzb,
                    dead_rate,
                    eval.tried,
                    eval.projected,
                ))
            && self.check_par_damage(host, opts, dq_ptr, &nzb)
        {
            return;
        }
        if (!dead && !doomed) || (probing >= 0 && !hopeless) {
            return;
        }
        // Judged on the articles tried so far: the health shown is the projection, not
        // the download's own health, which counts every untried article as good.
        if eval.tried > 0 {
            host.nzb_set_param(
                nzb.ptr,
                crate::dupecoord::PROJECTED_PARAM,
                Some(format!("{:.1}", f64::from(eval.projected.clamp(0, 1000)) / 10.0).as_bytes()),
            );
        }

        // A copy whose archive needs a password nobody has can never be extracted: failing over
        // to it would throw this download away for nothing. The selector only picks a locked copy
        // when nothing better qualifies, so keep downloading this one rather than parking it,
        // since parking would hand the slot to that same locked copy.
        let backup = crate::dupecoord::find_dupe_backup_host(
            host,
            opts,
            dq_ptr,
            nzb.ptr,
            &nzb.name,
            &nzb.dupe_key,
        );
        if backup
            .as_ref()
            .is_some_and(|(_, b)| crate::dupecoord::locked_host(host, b.ptr))
        {
            return;
        }
        let Some((backup_hi, backup_nzb)) = backup else {
            let attempted = nzb.dupe_attempted_articles + nzb.dupe_unsourced_articles;
            if should_park_dead_without_backup(
                opts.dupe_article_fallback != crate::queuesubsys_host::DAF_NONE,
                nzb.dupe_par_defer_state,
                crate::queuesubsys_host::DP_DEFERRED,
                attempted,
                nzb.dupe_recovered_articles,
                eval.tried,
                PROJECTED_FAILURE_SAMPLE,
                files_tried,
                far_below,
                below,
            ) {
                let reason = crate::dupecoord::no_backup_reason_host(host, opts, dq_ptr, &nzb);
                let mut msg = b"Parking ".to_vec();
                msg.extend_from_slice(&nzb.name);
                msg.extend_from_slice(
                    format!(
                        ": {} of {} tried article(s) of its own arrived, projected health {:.1}% {} critical {:.1}%, and no duplicate in history to fail over to (",
                        eval.own,
                        eval.tried,
                        (eval.projected as f64) / 10.0,
                        if far_below { "under half the" } else { "below" },
                        (critical as f64) / 10.0
                    )
                    .as_bytes(),
                );
                msg.extend_from_slice(&reason);
                msg.push(b')');
                crate::dupecoord::push_queued_copies_note(host, dq_ptr, &nzb, &mut msg);
                host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_WARNING, &msg);
                crate::fleethold::park_on_health_host(host, dq_ptr, &nzb);
            }
            return;
        };

        let backup_kind = crate::donorkind::DonorKind::from_param(
            host.nzb_get_param(backup_nzb.ptr, crate::donorkind::KIND_PARAM)
                .as_deref(),
        );
        let own_kind = crate::donorkind::DonorKind::from_param(
            host.nzb_get_param(nzb.ptr, crate::donorkind::KIND_PARAM)
                .as_deref(),
        );
        let facts = weak_switch_facts(host, opts, &nzb, &backup_nzb, eval.tried, eval.projected);
        // A primary cut at its frontier keeps its extraction while its alt lends the rest:
        // its own articles fail by design, so the dead-download check does not fail it over
        // unless the alt turned out unable to lend (a check found its video different, or
        // it could not be restarted).
        if facts.cut {
            if facts.continuable {
                return;
            }
            crate::frontiercut::forget(nzb.id);
        }
        match weak_primary_switch(&facts) {
            WeakSwitch::Stay => {}
            WeakSwitch::ContinueAtFrontier => {
                crate::frontiercut::cut(nzb.id, backup_nzb.id, video_set_file_ids(host, nzb.ptr));
                let mut msg = b"Continuing ".to_vec();
                msg.extend_from_slice(&nzb.name);
                msg.extend_from_slice(b" at its frontier from alt ");
                msg.extend_from_slice(&backup_nzb.name);
                msg.extend_from_slice(
                    format!(
                        ": weak, {} of {} tried article(s) of its own arrived (projected {:.1}%), {:.1}% of it downloaded; the alt holds the same video (equal inner keys) and is {:.0}% alive, so it lends everything past the frontier and the extraction carries on (nothing downloaded is fetched again)",
                        eval.own,
                        eval.tried,
                        (eval.projected as f64) / 10.0,
                        (facts.done as f64) / 10.0,
                        (facts.backup_alive as f64) / 10.0
                    )
                    .as_bytes(),
                );
                host.nzb_print_message(
                    nzb.ptr,
                    crate::queuesubsys_host::MK_WARNING,
                    &crate::releasename::log_name(&msg),
                );
                return;
            }
            WeakSwitch::FailOver => {
                // the fleet's failover order picked this alt (no dupe score
                // check: held copies of a fleet are ranked by it already)
                note_cannot_continue(host, opts, &nzb, &backup_nzb);
                let mut msg = b"Failing over ".to_vec();
                msg.extend_from_slice(&nzb.name);
                msg.extend_from_slice(b" to alt ");
                msg.extend_from_slice(&backup_nzb.name);
                msg.extend_from_slice(
                    format!(
                        ": weak, {} of {} tried article(s) of its own arrived (projected {:.1}%), {:.1}% of it downloaded; the alt holds the same video (equal inner keys) and is {:.0}% alive, so it downloads instead of borrowing every lost article",
                        eval.own,
                        eval.tried,
                        (eval.projected as f64) / 10.0,
                        (facts.done as f64) / 10.0,
                        (facts.backup_alive as f64) / 10.0
                    )
                    .as_bytes(),
                );
                host.nzb_print_message(
                    nzb.ptr,
                    crate::queuesubsys_host::MK_WARNING,
                    &crate::releasename::log_name(&msg),
                );
                // its direct unpack would wait for its next volume for ever and
                // keep the alt from downloading (a copy of the key that extracts
                // counts as active), and its live repair would go on borrowing
                // for a copy that no longer downloads
                if nzb.has_unpack_thread {
                    host.direct_unpack_stop(dq_ptr, nzb.ptr);
                }
                if nzb.has_live_repair_thread {
                    host.live_repair_stop(nzb.ptr);
                }
                // writer-fed live extraction (#721): the held copy writes no volume any more
                // and its stopped extraction reads none; left registered, a volume its reader
                // wanted would keep the article cache writing early for every download
                // (`livewrite::any_wanted`) until this copy finished, which it never does
                crate::livewrite::forget(nzb.id);
                crate::fleethold::park_on_health_host(host, dq_ptr, &nzb);
                return;
            }
        }
        let labelled_same_video = backup_may_lend_while_extracting(host, backup_nzb.ptr);
        let backup_mismatched = backup_cannot_lend(host, &nzb, &backup_nzb);
        let covers = alt_covers_lost_articles(
            dead_rate,
            live_borrowing(opts),
            own_kind,
            backup_kind,
            eval.projected,
            borrow_underway_or_video_confirmed(host, nzb.id, backup_nzb.ptr, backup_nzb.id),
            nzb.direct_unpack_status == DirectUnpackStatus::Running,
            labelled_same_video,
            backup_mismatched,
        ) || splice_covers_lost_articles(
            live_borrowing(opts),
            crate::prepost::splice_possible(opts, &nzb),
            own_kind,
            backup_kind,
            eval.own,
            nzb.direct_unpack_status == DirectUnpackStatus::Running,
            labelled_same_video,
            backup_mismatched,
        );
        if !covers {
            end_unverified_keeps_of(nzb.id);
        }
        if covers {
            let verified = lender_verified(host, &nzb, &backup_nzb);
            if verified {
                end_unverified_keeps_of(nzb.id);
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as i64);
            if verified
                || unverified_keep_open(
                    nzb.id,
                    backup_nzb.id,
                    now,
                    nzb.dupe_recovered_articles,
                    crate::postproc::dead_volume_borrow_underway(nzb.id),
                    crate::postproc::dead_volume_donor_gone(nzb.id, &backup_nzb.queued_filename),
                )
            {
                if note_kept_for_borrowing(nzb.id) {
                    let mut msg = b"Keeping ".to_vec();
                    msg.extend_from_slice(&nzb.name);
                    msg.extend_from_slice(
                        format!(
                            ": {} of {} tried article(s) of its own arrived ({} failed in a row); ",
                            eval.own, eval.tried, nzb.dupe_failed_run
                        )
                        .as_bytes(),
                    );
                    if verified {
                        msg.extend_from_slice(b"backup ");
                        msg.extend_from_slice(&backup_nzb.name);
                        msg.extend_from_slice(
                            b" holds the same video and lends the lost parts, so the extraction carries on instead of starting over",
                        );
                    } else {
                        msg.extend_from_slice(b"backup ");
                        msg.extend_from_slice(&backup_nzb.name);
                        msg.extend_from_slice(
                            format!(
                                " may lend the lost parts (its video is not verified yet; each borrow checks it first), so the extraction carries on unless nothing is borrowed within {UNVERIFIED_KEEP_SECS} s"
                            )
                            .as_bytes(),
                        );
                    }
                    host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_INFO, &msg);
                }
                return;
            }
            // kept on a backup that lent nothing and whose video was never verified: the wait
            // is over, and the dead-download check below fails it over as it would have
            if was_kept_for_borrowing(nzb.id) {
                clear_kept_for_borrowing(nzb.id);
                end_unverified_keep(nzb.id, backup_nzb.id);
                let mut msg = b"No longer keeping ".to_vec();
                msg.extend_from_slice(&nzb.name);
                msg.extend_from_slice(b": backup ");
                msg.extend_from_slice(&backup_nzb.name);
                msg.extend_from_slice(
                    format!(
                        " lent nothing within {UNVERIFIED_KEEP_SECS} s and its video is not verified ({} failed in a row)",
                        nzb.dupe_failed_run
                    )
                    .as_bytes(),
                );
                host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_WARNING, &msg);
            }
        }

        if dead {
            // a backup the fleet intake is still reading may yet feed this extraction: a
            // dead run waits for its verdict too, unless nothing of this copy can be saved
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as i64);
            //
            // While direct unpack runs and live borrowing could keep it, an unlabelled backup
            // whose TwinCheck label is under way (a job for it or the download runs, or stored
            // its read a few seconds ago) waits for that label as well (within the classify
            // grace): a dead volume fails its first 40 articles in a row within a second at line
            // speed, while TwinCheck still reads. Its `container` label (the video inside not
            // verified yet) a second later lets the live borrow start, which checks the video
            // and keeps the download (`alt_covers_lost_articles`). Failing over first threw the
            // extraction and every downloaded article away to fetch the same video again from
            // the backup (prybar 4 GiB alt, 6 of 12 runs: 1.1 GB downloaded twice). A backup no
            // check will label fails over at once as before.
            if !hopeless
                && backup_still_unclassified(
                    backup_kind,
                    backup_twincheck_labelled(host, backup_nzb.ptr),
                    backup_hi.time,
                    now,
                    crate::dupesearch_coord::intake_pending(backup_nzb.id, &nzb.dupe_key),
                    dead_run_may_be_borrowed(
                        live_borrowing(opts),
                        nzb.direct_unpack_status == DirectUnpackStatus::Running,
                        own_kind,
                        crate::twin::twin_label_pending(backup_nzb.id)
                            || crate::twin::twin_label_pending(nzb.id),
                    ),
                )
            {
                return;
            }
            if !crate::dupecoord::dupe_failover_warranted_inline(
                nzb.dupe_score,
                0,
                backup_nzb.dupe_score,
            ) {
                return;
            }
            note_cannot_continue(host, &opts, &nzb, &backup_nzb);
            let mut msg = b"Failing over ".to_vec();
            msg.extend_from_slice(&nzb.name);
            msg.extend_from_slice(b" to duplicate ");
            msg.extend_from_slice(&backup_nzb.name);
            if dead_rate {
                msg.extend_from_slice(
                    format!(
                        ": {} of its own articles downloaded, {} failed",
                        eval.own, failed
                    )
                    .as_bytes(),
                );
            } else {
                msg.extend_from_slice(
                    format!(
                        ": {} of its articles failed in a row ({} of {} tried arrived)",
                        nzb.dupe_failed_run, eval.own, eval.tried
                    )
                    .as_bytes(),
                );
            }
            host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_WARNING, &crate::releasename::log_name(&msg));
        } else {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as i64);
            if backup_still_unclassified(
                backup_kind,
                backup_twincheck_labelled(host, backup_nzb.ptr),
                backup_hi.time,
                now,
                crate::dupesearch_coord::intake_pending(backup_nzb.id, &nzb.dupe_key),
                extraction_fed_by_duplicates(opts),
            ) {
                return;
            }
            let backup_alive = backup_alive_permille(host, backup_nzb.ptr);
            if backup_alive < eval.projected + BACKUP_LEAD
                || backup_alive < critical
                || !crate::dupecoord::dupe_failover_warranted_inline(
                    nzb.dupe_score,
                    eval.projected,
                    backup_nzb.dupe_score,
                )
            {
                return;
            }
            note_cannot_continue(host, &opts, &nzb, &backup_nzb);
            let mut msg = b"Failing over ".to_vec();
            msg.extend_from_slice(&nzb.name);
            msg.extend_from_slice(b" to duplicate ");
            msg.extend_from_slice(&backup_nzb.name);
            msg.extend_from_slice(
                format!(
                    ": {} of {} tried article(s) of its own arrived, projected health {:.1}% {} critical {:.1}%; the duplicate is {:.0}% alive",
                    eval.own,
                    eval.tried,
                    (eval.projected as f64) / 10.0,
                    if eval.projected < critical {
                        "below"
                    } else {
                        "too close to"
                    },
                    (critical as f64) / 10.0,
                    (backup_alive as f64) / 10.0
                )
                .as_bytes(),
            );
            host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_WARNING, &crate::releasename::log_name(&msg));
        }
        crate::fleethold::park_on_health_host(host, dq_ptr, &nzb);
    }

    /// Direct unpack found the download's archive needs a password that neither its nzb nor
    /// `UnpackPassFile` gives (encrypted headers, say): it can never be extracted, so it fails
    /// over to the best duplicate in history now rather than downloading whole first.
    fn check_locked_archive(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        opts: &crate::queuesubsys_host::GlobalOptsSnap,
        dq_ptr: usize,
        nzb_ptr: NzbRef,
    ) {
        let nzb = host.nzb_snap(nzb_ptr, false);
        // the mark is taken first, so one this download cannot act on never
        // lingers to fail it over later (a history return reuses the id)
        if !crate::postproc::take_direct_unpack_locked(nzb.id)
            || opts.health_check != crate::queuesubsys_host::HC_DUPE
            || !crate::dupecoord::fails_over_snap(opts, &nzb)
            || nzb.kind != crate::queuesubsys_host::NK_NZB
            || nzb.deleting
            || nzb.parking
            || nzb.delete_status != DeleteStatus::None
        {
            return;
        }
        let Some((_, backup_nzb)) = crate::dupecoord::find_dupe_backup_host(
            host,
            opts,
            dq_ptr,
            nzb.ptr,
            &nzb.name,
            &nzb.dupe_key,
        )
        .filter(|(_, b)| !crate::dupecoord::locked_host(host, b.ptr)) else {
            let mut msg = b"Downloading ".to_vec();
            msg.extend_from_slice(&nzb.name);
            msg.extend_from_slice(
                b" on: its archive needs a password its nzb does not carry, and no duplicate in history to fail over to",
            );
            host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_WARNING, &msg);
            return;
        };
        let mut msg = b"Failing over ".to_vec();
        msg.extend_from_slice(&nzb.name);
        msg.extend_from_slice(b" to duplicate ");
        msg.extend_from_slice(&backup_nzb.name);
        msg.extend_from_slice(
            b": its archive needs a password its nzb does not carry, so it can never be extracted",
        );
        host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_WARNING, &crate::releasename::log_name(&msg));
        crate::fleethold::park_on_health_host(host, dq_ptr, &nzb);
    }

    fn check_par_damage(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        opts: &crate::queuesubsys_host::GlobalOptsSnap,
        dq_ptr: usize,
        nzb: &crate::queuesubsys_host::NzbSnap,
    ) -> bool {
        if direct_unpack_verified(nzb.direct_unpack_status)
            || crate::postproc::direct_unpack_splice_in_progress_or_placed(nzb.id)
        {
            return false;
        }
        let verdict = crate::dupefallback::par_damage_judge_host(host, nzb);
        let certain = verdict.certain();
        if !certain && !verdict.projected() {
            return false;
        }
        let attempted = nzb.dupe_attempted_articles + nzb.dupe_unsourced_articles;
        // (walks the files only while the sample is not reached) the lost articles still to
        // come, at the rate the data articles tried so far were lost
        let untried = if (DUPE_FAILOVER_SAMPLE / 2..DUPE_FAILOVER_SAMPLE).contains(&attempted) {
            expected_lost(
                Self::untried_articles(host, nzb),
                data_articles(
                    nzb.current_success_articles,
                    nzb.current_success_size,
                    nzb.par_current_success_size,
                ),
                data_articles(
                    nzb.current_failed_articles,
                    nzb.current_failed_size,
                    nzb.par_current_failed_size,
                ),
            )
        } else {
            0
        };
        if should_wait_for_borrowing_on_par_damage(
            opts.dupe_article_fallback != crate::queuesubsys_host::DAF_NONE,
            opts.raw_article,
            nzb.dupe_mode,
            crate::dupefallback::has_par2_host(host, nzb),
            nzb.dupe_par_defer_state,
            crate::queuesubsys_host::DP_DEFERRED,
            attempted,
            DUPE_FAILOVER_SAMPLE,
            nzb.dupe_recovered_articles,
            untried,
        ) {
            return false;
        }

        let qlen = host.queue_len(dq_ptr);
        for i in 0..qlen {
            let qp = host.queue_at(dq_ptr, i);
            if qp.is_none() || qp == nzb.ptr {
                continue;
            }
            let queued = host.nzb_snap(qp, false);
            if queued.paused_size < queued.remaining_size
                && crate::dupecoord::same_name_or_key(
                    &queued.name,
                    &queued.dupe_key,
                    &nzb.name,
                    &nzb.dupe_key,
                )
            {
                return false;
            }
        }

        let backup = crate::dupecoord::find_dupe_backup_host(
            host,
            opts,
            dq_ptr,
            nzb.ptr,
            &nzb.name,
            &nzb.dupe_key,
        )
        .filter(|(_, b)| !crate::dupecoord::locked_host(host, b.ptr));
        let damage = format_par_damage_summary(
            certain,
            verdict.damaged_blocks,
            verdict.projected_blocks,
            verdict.block_size as i64,
            verdict.recovery_blocks,
        );
        let Some((_, backup_nzb)) = backup else {
            if crate::pardamage::first_report(nzb.id) {
                let mut msg = nzb.name.clone();
                msg.extend_from_slice(b": ");
                msg.extend_from_slice(&damage);
                msg.extend_from_slice(b"; no duplicate in history to fail over to");
                host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_INFO, &msg);
            }
            return false;
        };

        // A backup the fleet intake is still reading may carry another video, or lend: wait
        // for its verdict (the next round looks again).
        if crate::dupesearch_coord::intake_pending(backup_nzb.id, &nzb.dupe_key) {
            return true;
        }
        // A running extraction is kept: the backup lends what par2 cannot repair.
        if backup_continues_extraction(host, opts, nzb, &backup_nzb) {
            mark_kept_for_borrowing(nzb.id);
            return true;
        }
        let backup_alive = backup_alive_permille(host, backup_nzb.ptr);
        if (!certain && backup_alive < 999)
            || !crate::dupecoord::dupe_failover_warranted_inline(
                nzb.dupe_score,
                0,
                backup_nzb.dupe_score,
            )
        {
            return false;
        }

        note_cannot_continue(host, &opts, &nzb, &backup_nzb);
        let mut msg = b"Failing over ".to_vec();
        msg.extend_from_slice(&nzb.name);
        msg.extend_from_slice(b" to duplicate ");
        msg.extend_from_slice(&backup_nzb.name);
        msg.extend_from_slice(b": ");
        msg.extend_from_slice(&damage);
        msg.extend_from_slice(b", par-repair can't fix it");
        host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_WARNING, &crate::releasename::log_name(&msg));
        crate::dupefallback::par_damage_forget_all(nzb.id);
        crate::fleethold::park_on_health_host(host, dq_ptr, &nzb);
        true
    }

    /// Articles of the data files `nzb` still downloads (not paused) that were not tried yet.
    /// par2 files are left out: borrowing never fills their articles.
    fn untried_articles(
        host: &crate::queuesubsys_host::QueueSubsysHost,
        nzb: &crate::queuesubsys_host::NzbSnap,
    ) -> i32 {
        (0..host.nzb_file_len(nzb.ptr))
            .map(|i| host.file_snap(host.nzb_file_at(nzb.ptr, i)))
            .filter(|f| !f.paused && !f.deleted && !crate::dupefallback::file_is_par_snap(f))
            .map(|f| {
                (f.total_articles - f.success_articles - f.failed_articles - f.missed_articles)
                    .max(0)
            })
            .fold(0i32, i32::saturating_add)
    }

    /// Whether a doomed download may be failed over by the par2 check (see
    /// `check_dead_download`): not while the weak-primary switch would move it to its fleet's
    /// alt, nor while it is kept to borrow its lost parts, or would be kept
    /// this round (the same [`alt_covers_lost_articles`] the doomed path asks, with its
    /// `dead_rate` and `projected` health), a dead-volume borrow of it runs, or its backup is
    /// still within the classify grace ([`backup_still_unclassified`]).
    fn doomed_par_check_allowed(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        opts: &crate::queuesubsys_host::GlobalOptsSnap,
        dq_ptr: usize,
        nzb: &crate::queuesubsys_host::NzbSnap,
        dead_rate: bool,
        tried: i32,
        projected: i32,
    ) -> bool {
        if was_kept_for_borrowing(nzb.id)
            || crate::postproc::dead_volume_borrow_underway(nzb.id)
            || direct_unpack_verified(nzb.direct_unpack_status)
            || crate::postproc::direct_unpack_splice_in_progress_or_placed(nzb.id)
        {
            return false;
        }
        let Some((backup_hi, backup_nzb)) = crate::dupecoord::find_dupe_backup_host(
            host,
            opts,
            dq_ptr,
            nzb.ptr,
            &nzb.name,
            &nzb.dupe_key,
        ) else {
            return true;
        };
        // a weak fleet primary the doomed path switches to its alt (#724): that switch stops
        // its extraction and live writes first, which the par2 failover would skip
        // (as does its continuing at the frontier, which the dead-download check makes; a
        // primary already cut there fails its own articles by design while its alt lends)
        let facts = weak_switch_facts(host, opts, nzb, &backup_nzb, tried, projected);
        if (facts.cut && facts.continuable)
            || matches!(
                weak_primary_switch(&facts),
                WeakSwitch::FailOver | WeakSwitch::ContinueAtFrontier
            )
        {
            return false;
        }
        let own_kind = crate::donorkind::DonorKind::from_param(
            host.nzb_get_param(nzb.ptr, crate::donorkind::KIND_PARAM)
                .as_deref(),
        );
        let backup_kind = crate::donorkind::DonorKind::from_param(
            host.nzb_get_param(backup_nzb.ptr, crate::donorkind::KIND_PARAM)
                .as_deref(),
        );
        let labelled_same_video = backup_may_lend_while_extracting(host, backup_nzb.ptr);
        let backup_mismatched = backup_cannot_lend(host, nzb, &backup_nzb);
        if alt_covers_lost_articles(
            dead_rate,
            live_borrowing(opts),
            own_kind,
            backup_kind,
            projected,
            borrow_underway_or_video_confirmed(host, nzb.id, backup_nzb.ptr, backup_nzb.id),
            nzb.direct_unpack_status == DirectUnpackStatus::Running,
            labelled_same_video,
            backup_mismatched,
        ) || splice_covers_lost_articles(
            live_borrowing(opts),
            crate::prepost::splice_possible(opts, nzb),
            own_kind,
            backup_kind,
            nzb.current_success_articles,
            nzb.direct_unpack_status == DirectUnpackStatus::Running,
            labelled_same_video,
            backup_mismatched,
        ) {
            return false;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        !backup_still_unclassified(
            backup_kind,
            backup_twincheck_labelled(host, backup_nzb.ptr),
            backup_hi.time,
            now,
            crate::dupesearch_coord::intake_pending(backup_nzb.id, &nzb.dupe_key),
            extraction_fed_by_duplicates(opts),
        )
    }

    fn files_tried(
        host: &crate::queuesubsys_host::QueueSubsysHost,
        nzb: &crate::queuesubsys_host::NzbSnap,
    ) -> i32 {
        let mut files = host.nzb_completed_files(nzb.ptr).len() as i32;
        let flen = host.nzb_file_len(nzb.ptr);
        for i in 0..flen {
            let f = host.file_snap(host.nzb_file_at(nzb.ptr, i));
            if f.success_articles + f.failed_articles > 0 {
                files += 1;
            }
        }
        files
    }

    fn start_dead_pick_probe(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        opts: &crate::queuesubsys_host::GlobalOptsSnap,
        dq_ptr: usize,
        nzb: &crate::queuesubsys_host::NzbSnap,
    ) {
        if opts.health_check != crate::queuesubsys_host::HC_DUPE
            || !opts.dupe_check
            || nzb.dead_pick_probed
            || !crate::dupecoord::fails_over_snap(opts, nzb)
            || nzb.kind != crate::queuesubsys_host::NK_NZB
            || nzb.deleting
            || nzb.parking
            || nzb.delete_status != DeleteStatus::None
        {
            return;
        }
        host.nzb_set_int(
            nzb.ptr,
            crate::queuesubsys_host::NZB_INT_DEAD_PICK_PROBED,
            1,
        );
        if nzb.current_success_articles > 0 {
            return;
        }
        if crate::dupecoord::find_dupe_backup_host(
            host,
            opts,
            dq_ptr,
            nzb.ptr,
            &nzb.name,
            &nzb.dupe_key,
        )
        .is_none()
        {
            return;
        }

        let flen = host.nzb_file_len(nzb.ptr);
        let mut files: Vec<crate::queuesubsys_host::FileSnap> = Vec::new();
        for pass in 0..2 {
            if !files.is_empty() {
                break;
            }
            for i in 0..flen {
                let f = host.file_snap(host.nzb_file_at(nzb.ptr, i));
                if !f.deleted && !f.paused && f.total_articles > 0 && (pass == 1 || !f.par_file) {
                    files.push(f);
                }
            }
        }

        let total: usize = files.iter().map(|f| f.total_articles.max(0) as usize).sum();
        if total < DUPE_PROBE_MIN_ARTICLES {
            return;
        }

        // Interior articles only, so a posting that lost just its volume
        // headers is not abandoned as dead (dupeprobe::interior_sample_positions).
        let counts: Vec<usize> = files.iter().map(|f| f.total_articles.max(0) as usize).collect();
        let picks = crate::dupeprobe::interior_sample_positions(&counts, DUPE_PROBE_SAMPLE_COUNT);
        let mut samples: Vec<(Vec<u8>, Vec<Vec<u8>>)> = Vec::with_capacity(picks.len());
        for (fi, idx) in picks {
            let f = &mut files[fi];
            if f.articles_len == 0 {
                *f = self.ensure_articles_loaded(host, opts, nzb, f.ptr);
            }
            if idx < f.articles_len {
                let art = host.article_at(f.ptr, idx);
                let groups = host.file_groups(f.ptr);
                samples.push((art.message_id, groups));
            }
        }
        if samples.len() < DUPE_PROBE_MIN_ARTICLES {
            return;
        }

        let mut probe = Box::new(crate::dupeprobe::NzbgetRsDupeProbe::new(
            nzb.id,
            false,
            nzb.dupe_recovered_articles,
        ));
        for (msg_id, groups) in samples {
            probe.add_sample(msg_id, groups);
        }
        #[cfg(unix)]
        if host.use_active {
            crate::dupeprobe::launch_probe_rs(probe);
        }
        #[cfg(not(unix))]
        let _ = probe;
    }

    fn reset_hanging_downloads(&self, host: &crate::queuesubsys_host::QueueSubsysHost) {
        let opts = host.opts();
        if opts.article_timeout == 0 {
            return;
        }
        host.with_locked_queue(|_| {
            let tm = host.opts().cur_time;
            let n = host.active_downloads_len();
            for i in 0..n {
                let ad = host.active_download_at(i);
                if is_hanging_download(
                    tm,
                    ad.last_update_time,
                    opts.article_timeout,
                    ad.status == crate::queuesubsys_host::AD_RUNNING,
                ) {
                    host.ad_action(ad.ad_ptr, crate::queuesubsys_host::AD_ACT_CANCEL_HANGING, 0);
                }
            }
        });
    }

    fn discard_direct_rename(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        opts: &crate::queuesubsys_host::GlobalOptsSnap,
        nzb_ptr: NzbRef,
    ) {
        discard_direct_rename_host(host, opts, nzb_ptr);
    }

    pub(crate) fn wakeup(&self) {
        crate::log::log_active_bytes(
            crate::queuesubsys_host::MK_DEBUG,
            b"Waking up QueueCoordinator",
        );
        let mut g = self.wait_lock.0.lock().unwrap_or_else(|e| e.into_inner());
        self.has_more_jobs
            .store(true, std::sync::atomic::Ordering::SeqCst);
        *g = true;
        self.wait_lock.1.notify_all();
    }

    /// Wakes the run loop's wait without the debug line `wakeup` logs; used on every
    /// article thread end, so a connection or download slot it freed is reused at once.
    fn signal_run_loop(&self) {
        let mut g = self.wait_lock.0.lock().unwrap_or_else(|e| e.into_inner());
        *g = true;
        self.wait_lock.1.notify_all();
    }

    pub(crate) fn standby_wait(&self, wait_ms: i32) {
        let mut g = self.wait_lock.0.lock().unwrap_or_else(|e| e.into_inner());
        if !*g && !self.stopped.load(std::sync::atomic::Ordering::SeqCst) && wait_ms > 0 {
            g = self
                .wait_lock
                .1
                .wait_timeout(g, std::time::Duration::from_millis(wait_ms as u64))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        *g = false;
    }

    pub(crate) fn is_stopped(&self) -> bool {
        self.stopped.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn set_has_more_jobs(&self, more: bool) {
        self.has_more_jobs
            .store(more, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn has_more_jobs(&self) -> bool {
        self.has_more_jobs.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn dq_state_changed(&self) -> bool {
        self.state_changed.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn dq_history_changed(&self) {
        self.history_changed
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn dq_save(&self, host: &crate::queuesubsys_host::QueueSubsysHost, dq_ptr: usize) {
        if self.mass_edit.load(std::sync::atomic::Ordering::SeqCst) {
            self.want_save
                .store(true, std::sync::atomic::Ordering::SeqCst);
            return;
        }
        if host.opts().server_mode {
            let hc = self
                .history_changed
                .load(std::sync::atomic::Ordering::SeqCst);
            let _ = crate::diskstate_format::active_disk_save_queue(host, dq_ptr, hc);
            self.state_changed
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        let qlen = host.queue_len(dq_ptr);
        for i in 0..qlen {
            let nzb_ptr = host.queue_at(dq_ptr, i);
            host.nzb_set_int(nzb_ptr, crate::queuesubsys_host::NZB_INT_CHANGED, 0);
        }
        self.want_save
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.history_changed
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.wakeup();
    }

    pub(crate) fn dq_save_changed(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        dq_ptr: usize,
    ) {
        if host.opts().server_mode {
            let _ = crate::diskstate_format::active_disk_save_progress(host, dq_ptr);
            self.state_changed
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    pub(crate) fn dq_edit_entry(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        dq_ptr: usize,
        id: i32,
        action: i32,
        args: Option<&[u8]>,
    ) -> bool {
        crate::queueeditor::edit_entry_host(self, host, dq_ptr, id, action, args)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn dq_edit_list(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        dq_ptr: usize,
        ids: Option<&[i32]>,
        names: Option<&[&[u8]]>,
        match_mode: i32,
        action: i32,
        args: Option<&[u8]>,
    ) -> bool {
        // (Nested in an outer edit list, as when a post job deleted from one completes and
        // stops another copy: the outer one's mass edit stays on.)
        let outer = self
            .mass_edit
            .swap(true, std::sync::atomic::Ordering::SeqCst);
        let ret = crate::queueeditor::edit_list_host(
            self, host, dq_ptr, ids, names, match_mode, action, args,
        );
        self.mass_edit
            .store(outer, std::sync::atomic::Ordering::SeqCst);
        if !outer && self.want_save.load(std::sync::atomic::Ordering::SeqCst) {
            self.dq_save(host, dq_ptr);
        }
        ret
    }

    fn find_ad(
        &self,
        ad_ptr: usize,
    ) -> Option<std::sync::Arc<crate::articledl::NzbgetRsArticleDownloader>> {
        let g = self
            .active_downloads
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.iter()
            .find(|a| (std::sync::Arc::as_ptr(a) as usize) == ad_ptr)
            .cloned()
    }

    pub(crate) fn active_downloads_len(&self) -> usize {
        self.active_downloads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub(crate) fn active_download_at(
        &self,
        idx: usize,
    ) -> crate::queuesubsys_host::RunningDownloadSnap {
        let ad_opt = self
            .active_downloads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(idx)
            .cloned();
        match ad_opt {
            Some(ad) => crate::queuesubsys_host::RunningDownloadSnap {
                ad_ptr: std::sync::Arc::as_ptr(&ad) as usize,
                file_ptr: ad.file_ptr,
                status: ad.status(),
                last_update_time: ad.last_update_time(),
            },
            None => crate::queuesubsys_host::RunningDownloadSnap {
                ad_ptr: 0,
                file_ptr: FileRef::NONE,
                status: 0,
                last_update_time: 0,
            },
        }
    }

    pub(crate) fn ad_snap(&self, ad_ptr: usize) -> crate::queuesubsys_host::ActiveDownloadSnap {
        match self.find_ad(ad_ptr) {
            Some(ad) => ad.snap_for_coord(),
            None => crate::queuesubsys_host::ActiveDownloadSnap::default(),
        }
    }

    pub(crate) fn ad_finish_analyzer(&self, ad_ptr: usize) -> Option<(bool, Vec<u8>, Vec<u8>)> {
        self.find_ad(ad_ptr).and_then(|ad| ad.finish_analyzer())
    }

    pub(crate) fn ad_action(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        ad_ptr: usize,
        action: i32,
    ) -> bool {
        let Some(ad) = self.find_ad(ad_ptr) else {
            return false;
        };
        match action {
            crate::queuesubsys_host::AD_ACT_STOP => {
                ad.stop();
                false
            }
            crate::queuesubsys_host::AD_ACT_LOG_DEBUG => {
                ad.log_debug();
                false
            }
            crate::queuesubsys_host::AD_ACT_ADD_SERVER_STATS => {
                ad.merge_server_stats(host);
                false
            }
            crate::queuesubsys_host::AD_ACT_COMPLETE_FILE_PARTS => ad.complete_file_parts(host),
            crate::queuesubsys_host::AD_ACT_CANCEL_HANGING => {
                ad.cancel_hanging();
                false
            }
            _ => false,
        }
    }

    pub(crate) fn remove_active_download(&self, ad_ptr: usize) {
        let mut g = self
            .active_downloads
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = g
            .iter()
            .position(|a| (std::sync::Arc::as_ptr(a) as usize) == ad_ptr)
        {
            g.remove(pos);
        }
    }

    pub(crate) fn delete_all_active_downloads(&self) {
        let mut cnt = self
            .active_dl_threads
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        while *cnt > 0 {
            cnt = self
                .active_dl_threads
                .1
                .wait(cnt)
                .unwrap_or_else(|e| e.into_inner());
        }
        drop(cnt);
        let drained: Vec<_> = self
            .active_downloads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect();
        drop(drained);
    }

    pub(crate) fn spawn_article_download(
        self: &std::sync::Arc<Self>,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        file_ptr: FileRef,
        article_ptr: usize,
        conn_ptr: usize,
        with_analyzer: bool,
        info_name: &[u8],
    ) {
        let ad = std::sync::Arc::new(crate::articledl::NzbgetRsArticleDownloader::new_for_queue(
            file_ptr,
            article_ptr,
            with_analyzer,
            crate::ffi::build_parcheck_enabled(),
            conn_ptr,
            info_name.to_vec(),
        ));
        let ad_ptr = std::sync::Arc::as_ptr(&ad) as usize;
        host.article_edit(
            article_ptr,
            crate::qarticle::ArticleEdit::Status(ARTICLE_RUNNING),
        );
        let f = host.file_snap(file_ptr);
        host.file_set_int(
            file_ptr,
            crate::queuesubsys_host::FILE_INT_ACTIVE_DOWNLOADS,
            f.active_downloads + 1,
        );
        let n = host.nzb_snap(f.nzb_ptr, false);
        host.nzb_set_int(
            f.nzb_ptr,
            crate::queuesubsys_host::NZB_INT_ACTIVE_DOWNLOADS,
            n.active_downloads + 1,
        );
        self.active_downloads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(std::sync::Arc::clone(&ad));
        {
            let mut cnt = self
                .active_dl_threads
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *cnt += 1;
        }
        let coord_cl = std::sync::Arc::clone(self);
        if std::thread::Builder::new()
            .name("article-dl".into())
            .spawn(move || {
                struct ActiveDlGuard(std::sync::Arc<NzbgetRsQueueCoordinator>);
                impl Drop for ActiveDlGuard {
                    fn drop(&mut self) {
                        let mut cnt = self
                            .0
                            .active_dl_threads
                            .0
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        *cnt = cnt.saturating_sub(1);
                        self.0.active_dl_threads.1.notify_all();
                        drop(cnt);
                        self.0.signal_run_loop();
                    }
                }
                let _cnt_guard = ActiveDlGuard(std::sync::Arc::clone(&coord_cl));
                {
                    let _tg = crate::ffi::RustThreadGuard::enter(&ad.stopped);
                    if let Some(qh) = crate::ffi::queue_host() {
                        ad.run_with_coord(&qh, &coord_cl);
                    }
                }
                drop(ad);
                crate::ffi::stop_ssl_thread();
            })
            .is_err()
        {
            self.remove_active_download(ad_ptr);
            // The worker never ran, so hand back the connection run() reserved for it.
            if conn_ptr != 0 {
                crate::net::return_connection(conn_ptr as *mut crate::net::PooledNntpConn, false);
            }
            host.article_edit(
                article_ptr,
                crate::qarticle::ArticleEdit::Status(ARTICLE_UNDEFINED),
            );
            host.file_set_int(
                file_ptr,
                crate::queuesubsys_host::FILE_INT_ACTIVE_DOWNLOADS,
                f.active_downloads,
            );
            host.nzb_set_int(
                f.nzb_ptr,
                crate::queuesubsys_host::NZB_INT_ACTIVE_DOWNLOADS,
                n.active_downloads,
            );
            let mut cnt = self
                .active_dl_threads
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *cnt = cnt.saturating_sub(1);
            self.active_dl_threads.1.notify_all();
            drop(cnt);
            self.signal_run_loop();
        }
    }

    pub(crate) fn on_article_finished(
        &self,
        ad: &std::sync::Arc<crate::articledl::NzbgetRsArticleDownloader>,
        host: &crate::queuesubsys_host::QueueSubsysHost,
    ) {
        host.log(
            crate::queuesubsys_host::MK_DEBUG,
            b"Notification from ArticleDownloader received",
        );
        let st = ad.status();
        if st == crate::queuesubsys_host::AD_FINISHED
            || st == crate::queuesubsys_host::AD_FAILED
            || st == crate::queuesubsys_host::AD_RETRY
            || st == crate::queuesubsys_host::AD_FATAL_ERROR
        {
            self.article_completed(host, std::sync::Arc::as_ptr(ad) as usize);
        }
    }
}

#[cfg(unix)]
static DAEMON_QC_INST: std::sync::Mutex<Option<std::sync::Arc<NzbgetRsQueueCoordinator>>> =
    std::sync::Mutex::new(None);
#[cfg(unix)]
static DAEMON_QC_RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(unix)]
static DAEMON_QC_HANDLE: std::sync::Mutex<Option<std::thread::JoinHandle<()>>> =
    std::sync::Mutex::new(None);

#[cfg(unix)]
pub(crate) fn create_daemon_queue_coord() {
    let qc = std::sync::Arc::new(NzbgetRsQueueCoordinator::new());
    crate::ffi::set_active_queue_coord(Some(std::sync::Arc::downgrade(&qc)));
    if let Some(lg) = crate::log::active_log() {
        lg.register_debuggable(5);
    }
    if let Some(qh) = crate::ffi::queue_host() {
        qc.init(&qh);
    }
    if let Ok(mut g) = DAEMON_QC_INST.lock() {
        *g = Some(qc);
    }
}

#[cfg(unix)]
pub(crate) fn start_daemon_queue_coord() {
    let mut hg = DAEMON_QC_HANDLE.lock().unwrap_or_else(|e| e.into_inner());
    if hg.is_some() {
        return;
    }
    let Some(qc) = DAEMON_QC_INST.lock().ok().and_then(|g| g.clone()) else {
        return;
    };
    if !qc.live_startups.reset() {
        return;
    }
    qc.stopped.store(false, std::sync::atomic::Ordering::SeqCst);
    crate::parchecker::streaming_checkpoints_rearm();
    reset_live_par_reload_state();
    DAEMON_QC_RUNNING.store(true, std::sync::atomic::Ordering::SeqCst);
    if let Ok(h) = std::thread::Builder::new()
        .name("queue-coord".into())
        .spawn(move || {
            struct RunningReset;
            impl Drop for RunningReset {
                fn drop(&mut self) {
                    DAEMON_QC_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
                }
            }
            let _reset = RunningReset;
            let _tg = crate::ffi::RustThreadGuard::enter(&qc.stopped);
            if let Some(qh) = crate::ffi::queue_host() {
                qc.run(&qh);
            }
        })
    {
        *hg = Some(h);
    } else {
        DAEMON_QC_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(unix)]
pub(crate) fn stop_daemon_queue_coord(log_stopping: bool) {
    let Some(qc) = DAEMON_QC_INST.lock().ok().and_then(|g| g.clone()) else {
        return;
    };
    if log_stopping {
        crate::log::log_active_bytes(
            crate::queuesubsys_host::MK_DEBUG,
            b"Stopping QueueCoordinator",
        );
    } else if qc.is_stopped() {
        return;
    }
    if let Some(qh) = crate::ffi::queue_host() {
        qc.stop(&qh);
    } else {
        qc.stop_live_startups();
    }
    let mut g = qc.wait_lock.0.lock().unwrap_or_else(|e| e.into_inner());
    *g = true;
    qc.wait_lock.1.notify_all();
}

#[cfg(unix)]
pub(crate) fn is_daemon_queue_coord_running() -> bool {
    DAEMON_QC_RUNNING.load(std::sync::atomic::Ordering::SeqCst)
}

#[cfg(unix)]
pub(crate) fn daemon_queue_coord_has_more_jobs() -> bool {
    DAEMON_QC_INST
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .is_some_and(|qc| qc.has_more_jobs())
}

#[cfg(unix)]
pub(crate) fn shutdown_daemon_queue_coord() {
    stop_daemon_queue_coord(false);
    if let Some(h) = DAEMON_QC_HANDLE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    {
        let _ = h.join();
    }
    DAEMON_QC_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
    let qc_opt = DAEMON_QC_INST
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    if let Some(qc) = qc_opt {
        if let Some(qh) = crate::ffi::queue_host() {
            qc.destroy(&qh);
        }
        if let Some(lg) = crate::log::active_log() {
            lg.unregister_debuggable(5);
        }
        crate::ffi::set_active_queue_coord(None);
    }
}

#[cfg(unix)]
pub(crate) fn notify_from_workstate() {
    if let Some(qc) = crate::ffi::active_queue_coord() {
        crate::log::log_active_bytes(
            crate::queuesubsys_host::MK_DEBUG,
            b"Notification from WorkState received",
        );
        qc.wakeup();
    }
}

#[cfg(unix)]
pub(crate) fn direct_rename_completed_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    dq_ptr: usize,
    nzb_ptr: NzbRef,
) {
    let flen = host.nzb_file_len(nzb_ptr);
    for i in 0..flen {
        let fp = host.nzb_file_at(nzb_ptr, i);
        let f = host.file_snap(fp);
        if opts.server_mode && f.articles_len > 0 {
            host.disk_save_file(fp);
        }
    }

    discard_direct_rename_host(host, opts, nzb_ptr);

    let nzb = host.nzb_snap(nzb_ptr, false);
    host.nzb_set_direct_rename_status(nzb_ptr, DirectRenameStatus::Success);

    // a held copy stays paused: its release resumes what this would have
    if opts.par_check != crate::queuesubsys_host::PC_FORCE
        && !crate::fleethold::direct_rename_done_held_host(host, nzb_ptr)
    {
        host.dq_edit_entry(
            dq_ptr,
            nzb.id,
            crate::queuesubsys_host::EA_GROUP_RESUME,
            None,
        );
        host.dq_edit_entry(
            dq_ptr,
            nzb.id,
            crate::queuesubsys_host::EA_GROUP_PAUSE_ALL_PARS,
            None,
        );
    }

    if opts.reorder_files {
        let mut msg = b"Reordering files for ".to_vec();
        msg.extend_from_slice(&nzb.name);
        host.nzb_print_message(nzb_ptr, crate::queuesubsys_host::MK_INFO, &msg);
        host.dq_edit_entry(
            dq_ptr,
            nzb.id,
            crate::queuesubsys_host::EA_GROUP_SORT_FILES,
            None,
        );
    }
    crate::dupefallback::prioritize_par_index_host(host, nzb_ptr);

    host.nzb_set_int(nzb_ptr, crate::queuesubsys_host::NZB_INT_CHANGED, 1);
    host.dq_save_changed(dq_ptr);

    host.dq_notify(
        dq_ptr,
        crate::queuesubsys_host::ASPECT_NZB_NAMED,
        nzb_ptr,
        FileRef::NONE,
    );
}

#[cfg(unix)]
fn discard_direct_rename_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    nzb_ptr: NzbRef,
) {
    let mut discarded_size = 0i64;
    let mut discarded_count = 0i32;
    let flen = host.nzb_file_len(nzb_ptr);

    for i in 0..flen {
        let fp = host.nzb_file_at(nzb_ptr, i);
        let f = host.file_snap(fp);
        let (discard_par, discard_infos) = eval_discard_direct_rename_file(
            f.par_file,
            f.completed_articles,
            f.total_articles,
            f.active_downloads,
            opts.server_mode,
            f.articles_len > 0,
            opts.continue_partial,
            f.cached_articles,
        );

        // Live PAR unpauses recovery volumes while the download runs: one unpaused would
        // fetch its probed first article a second time. A paused volume keeps the article
        // until the download ends (`discard_par_probes_at_download_end`). Direct rename
        // finishes before the index par2 often enough, so this does not wait for the job's
        // session (`live_par_for`): every job with par2 gets one (as `LiveParRepair=yes` kept
        // them before; `auto` dropped them until damage armed the session).
        let keep_probe = f.paused && live_par_syndromes(opts);
        if discard_par && !keep_probe && host.file_try_acquire_flush_lock(fp) {
            discarded_size += f.success_size;
            discarded_count += 1;
            discard_downloaded_articles_host(host, opts, nzb_ptr, fp);
            host.file_release_flush_lock(fp);
        }

        let f_after = host.file_snap(fp);
        if discard_infos && f_after.articles_len > 0 {
            let nzb = host.nzb_snap(nzb_ptr, false);
            let mut dbg = b"Discarding article infos for ".to_vec();
            dbg.extend_from_slice(&nzb.name);
            dbg.push(b'/');
            dbg.extend_from_slice(&f_after.filename);
            host.log(crate::queuesubsys_host::MK_DEBUG, &dbg);
            host.file_set_int(fp, crate::queuesubsys_host::FILE_INT_PARTIAL_CHANGED, 1);
            save_partial_state_host(host, fp);
            host.file_action(fp, crate::queuesubsys_host::FILE_ACT_CLEAR_ARTICLES);
        }
    }

    if discarded_size > 0 {
        let fmt_sz = crate::util::format_size(discarded_size);
        let mut msg = b"Discarded ".to_vec();
        msg.extend_from_slice(&fmt_sz);
        msg.extend_from_slice(
            format!(" from {} files used for direct renaming", discarded_count).as_bytes(),
        );
        host.nzb_print_message(nzb_ptr, crate::queuesubsys_host::MK_DETAIL, &msg);
    }
}

/// The download of job `nzb_ptr` ended: the par2 files still paused give back the first
/// article direct rename probed and live PAR kept for them
/// ([`discard_direct_rename_host`]), as direct rename would have, so post-processing never
/// takes a partial par2 file for a whole one (par-rename reads every file in the folder).
/// A volume unpaused meanwhile was downloaded on from that article, not fetched twice.
#[cfg(unix)]
pub(crate) fn discard_par_probes_at_download_end(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb_ptr: NzbRef,
) {
    let opts = host.opts();
    if !live_par_syndromes(&opts) {
        return;
    }
    let mut discarded_size = 0i64;
    let mut discarded_count = 0i32;
    for i in 0..host.nzb_file_len(nzb_ptr) {
        let fp = host.nzb_file_at(nzb_ptr, i);
        let f = host.file_snap(fp);
        let (discard_par, _) = eval_discard_direct_rename_file(
            f.par_file,
            f.completed_articles,
            f.total_articles,
            f.active_downloads,
            opts.server_mode,
            f.articles_len > 0,
            opts.continue_partial,
            f.cached_articles,
        );
        if discard_par && f.paused && host.file_try_acquire_flush_lock(fp) {
            discarded_size += f.success_size;
            discarded_count += 1;
            discard_downloaded_articles_host(host, &opts, nzb_ptr, fp);
            host.file_release_flush_lock(fp);
        }
    }
    if discarded_count > 0 {
        let mut msg = b"Discarded ".to_vec();
        msg.extend_from_slice(&crate::util::format_size(discarded_size));
        msg.extend_from_slice(
            format!(" from {discarded_count} paused par2-files probed for direct renaming").as_bytes(),
        );
        host.nzb_print_message(nzb_ptr, crate::queuesubsys_host::MK_DETAIL, &msg);
    }
}

#[cfg(unix)]
fn discard_downloaded_articles_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    nzb_ptr: NzbRef,
    file_ptr: FileRef,
) {
    host.file_subtract_and_clear_server_stats(file_ptr, nzb_ptr);
    let nzb = host.nzb_snap(nzb_ptr, false);
    let file = host.file_snap(file_ptr);
    let (
        next_nzb_rem_size,
        next_nzb_paused_size,
        next_nzb_cur_succ_art,
        next_nzb_cur_succ_size,
        next_nzb_par_cur_succ_size,
        next_nzb_cur_fail_art,
        next_nzb_cur_fail_size,
        next_nzb_par_cur_fail_size,
        next_file_rem_size,
    ) = discard_downloaded_articles_counters(
        nzb.remaining_size,
        nzb.paused_size,
        nzb.current_success_articles,
        nzb.current_success_size,
        nzb.par_current_success_size,
        nzb.current_failed_articles,
        nzb.current_failed_size,
        nzb.par_current_failed_size,
        i32::from(file.paused),
        file.success_articles,
        file.success_size,
        file.failed_articles,
        file.failed_size,
        file.size,
        file.missed_size,
    );

    host.nzb_set_i64(
        nzb_ptr,
        crate::queuesubsys_host::NZB_I64_REMAINING_SIZE,
        next_nzb_rem_size,
    );
    host.nzb_set_i64(
        nzb_ptr,
        crate::queuesubsys_host::NZB_I64_PAUSED_SIZE,
        next_nzb_paused_size,
    );
    host.nzb_set_int(
        nzb_ptr,
        crate::queuesubsys_host::NZB_INT_CUR_SUCCESS_ARTICLES,
        next_nzb_cur_succ_art,
    );
    host.nzb_set_i64(
        nzb_ptr,
        crate::queuesubsys_host::NZB_I64_CUR_SUCCESS_SIZE,
        next_nzb_cur_succ_size,
    );
    host.nzb_set_i64(
        nzb_ptr,
        crate::queuesubsys_host::NZB_I64_PAR_CUR_SUCCESS_SIZE,
        next_nzb_par_cur_succ_size,
    );
    host.file_set_i64(file_ptr, crate::queuesubsys_host::FILE_I64_SUCCESS_SIZE, 0);
    host.file_set_int(
        file_ptr,
        crate::queuesubsys_host::FILE_INT_SUCCESS_ARTICLES,
        0,
    );
    host.nzb_set_int(
        nzb_ptr,
        crate::queuesubsys_host::NZB_INT_CUR_FAILED_ARTICLES,
        next_nzb_cur_fail_art,
    );
    host.nzb_set_i64(
        nzb_ptr,
        crate::queuesubsys_host::NZB_I64_CUR_FAILED_SIZE,
        next_nzb_cur_fail_size,
    );
    host.nzb_set_i64(
        nzb_ptr,
        crate::queuesubsys_host::NZB_I64_PAR_CUR_FAILED_SIZE,
        next_nzb_par_cur_fail_size,
    );
    host.file_set_i64(file_ptr, crate::queuesubsys_host::FILE_I64_FAILED_SIZE, 0);
    host.file_set_int(
        file_ptr,
        crate::queuesubsys_host::FILE_INT_FAILED_ARTICLES,
        0,
    );
    host.file_set_int(
        file_ptr,
        crate::queuesubsys_host::FILE_INT_COMPLETED_ARTICLES,
        0,
    );
    host.file_set_i64(
        file_ptr,
        crate::queuesubsys_host::FILE_I64_REMAINING_SIZE,
        next_file_rem_size,
    );

    discard_temp_files_host(host, opts, &file);
    host.disk_discard_file(file.id, false, true, false);

    host.file_set_str(
        file_ptr,
        crate::queuesubsys_host::FILE_STR_OUTPUT_FILENAME,
        None,
    );
    host.file_set_int(
        file_ptr,
        crate::queuesubsys_host::FILE_INT_OUTPUT_INITIALIZED,
        0,
    );
    host.file_set_int(
        file_ptr,
        crate::queuesubsys_host::FILE_INT_CACHED_ARTICLES,
        0,
    );
    host.file_set_int(
        file_ptr,
        crate::queuesubsys_host::FILE_INT_PARTIAL_CHANGED,
        0,
    );
    host.file_set_int(
        file_ptr,
        crate::queuesubsys_host::FILE_INT_PARTIAL_STATE,
        crate::queuesubsys_host::PARTIAL_NONE,
    );

    if opts.server_mode {
        host.file_action(file_ptr, crate::queuesubsys_host::FILE_ACT_CLEAR_ARTICLES);
    } else {
        host.file_action(
            file_ptr,
            crate::queuesubsys_host::FILE_ACT_RESET_ARTICLES_NONSERV,
        );
    }
}

#[cfg(unix)]
fn discard_temp_files_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    file: &crate::queuesubsys_host::FileSnap,
) {
    let unlink_bytes = |b: &[u8]| {
        let c = crate::queuesubsys_host::c_bytes(b);
        if let Ok(cs) = CStr::from_bytes_with_nul(&c) {
            let _ = crate::fsops::delete_file(cs);
        }
    };
    let effective_direct = file.effective_direct_write(opts.direct_write);
    host.file_discard_temp_articles(file.ptr, !effective_direct);
    if effective_direct && !file.output_filename.is_empty() && !file.force_direct_write {
        unlink_bytes(&file.output_filename);
        if file.is_hard_linked && !file.hard_link_path.is_empty() {
            unlink_bytes(&file.hard_link_path);
        }
    }
}

/// [`NzbgetRsQueueCoordinator::ensure_articles_loaded`] for callers outside the
/// coordinator: the article list and its saved per-article state, loaded together.
pub(crate) fn ensure_articles_loaded_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    nzb: &crate::queuesubsys_host::NzbSnap,
    file_ptr: FileRef,
) -> crate::queuesubsys_host::FileSnap {
    let file = host.file_snap(file_ptr);
    if file.articles_len > 0 || !opts.server_mode {
        return file;
    }
    host.disk_load_articles(file_ptr);
    load_partial_state_host(host, opts, nzb, file_ptr);
    host.file_snap(file_ptr)
}

fn load_partial_state_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    nzb: &crate::queuesubsys_host::NzbSnap,
    file_ptr: FileRef,
) {
    let file = host.file_snap(file_ptr);
    if file.partial_state == crate::queuesubsys_host::PARTIAL_PARTIAL {
        host.disk_load_file_state(file.ptr, false);
        let f2 = host.file_snap(file.ptr);
        if f2.effective_direct_write(opts.direct_write) && !f2.output_initialized {
            let out_tmp = join_path(&nzb.dest_dir, format!("{}.out.tmp", f2.id).as_bytes());
            if crate::fsops::file_exists(&out_tmp, &crate::fsops::posix_stat) {
                host.file_set_str(
                    file.ptr,
                    crate::queuesubsys_host::FILE_STR_OUTPUT_FILENAME,
                    Some(&out_tmp),
                );
                host.file_set_int(
                    file.ptr,
                    crate::queuesubsys_host::FILE_INT_OUTPUT_INITIALIZED,
                    1,
                );
            } else if f2.force_direct_write {
                let out_fn = join_path(&nzb.dest_dir, &f2.filename);
                if crate::fsops::file_exists(&out_fn, &crate::fsops::posix_stat) {
                    host.file_set_str(
                        file.ptr,
                        crate::queuesubsys_host::FILE_STR_OUTPUT_FILENAME,
                        Some(&out_fn),
                    );
                    host.file_set_int(
                        file.ptr,
                        crate::queuesubsys_host::FILE_INT_OUTPUT_INITIALIZED,
                        1,
                    );
                }
            }
        }
    } else if file.partial_state == crate::queuesubsys_host::PARTIAL_COMPLETED {
        host.disk_load_file_state(file.ptr, true);
        let f2 = host.file_snap(file.ptr);
        let out_fn = join_path(&nzb.dest_dir, &f2.filename);
        host.file_set_str(
            file.ptr,
            crate::queuesubsys_host::FILE_STR_OUTPUT_FILENAME,
            Some(&out_fn),
        );
        host.file_set_int(
            file.ptr,
            crate::queuesubsys_host::FILE_INT_OUTPUT_INITIALIZED,
            1,
        );
        host.file_set_int(
            file.ptr,
            crate::queuesubsys_host::FILE_INT_FORCE_DIRECT_WRITE,
            1,
        );
        host.file_set_int(
            file.ptr,
            crate::queuesubsys_host::FILE_INT_FILENAME_CONFIRMED,
            1,
        );
    }
}

#[cfg(unix)]
fn save_partial_state_host(host: &crate::queuesubsys_host::QueueSubsysHost, file_ptr: FileRef) {
    // Run every second over every file in the queue: check the flag before taking a whole
    // snapshot (a thousand-item queue's file snapshots were a tenth of the coordinator's
    // time on 6790).
    if !host.file_partial_changed(file_ptr) {
        return;
    }
    let file = host.file_snap(file_ptr);
    if file.partial_changed {
        let mut dbg = b"Saving partial state for ".to_vec();
        dbg.extend_from_slice(&file.filename);
        host.log(crate::queuesubsys_host::MK_DEBUG, &dbg);
        if file.partial_state == crate::queuesubsys_host::PARTIAL_COMPLETED {
            host.disk_discard_file(file.id, false, false, true);
        }
        host.disk_save_file_state(file.ptr, false);
        host.file_set_int(
            file.ptr,
            crate::queuesubsys_host::FILE_INT_PARTIAL_CHANGED,
            0,
        );
        host.file_set_int(
            file.ptr,
            crate::queuesubsys_host::FILE_INT_PARTIAL_STATE,
            crate::queuesubsys_host::PARTIAL_PARTIAL,
        );
    }
}

/// NZB parameters for par2 data borrowed from duplicates: `DupeParArticles` counts
/// the articles, `DupeParFiles` lists each par2 file still holding some as
/// `id:count`. They are saved with the item and stay with it in history, so a
/// restart (which forgets the per-file recovered count) never counts a file
/// twice, and a demotion that empties a file drops it from the list.
pub(crate) const PAR_ARTICLES_PARAM: &[u8] = b"DupeParArticles";

/// The fleet identity a part split off a download does not keep: it is not
/// another post of the fleet, so neither its labels nor its rank or fleet
/// membership (`DupeFleetMember` would make it a managed fleet copy forever).
pub(crate) const SPLIT_DROPPED_PARAMS: [&[u8]; 13] = [
    b"DupeFiles",
    crate::twin::PAR_SET_PARAM,
    b"DupeKind",
    crate::donorkind::KIND_PARAM,
    crate::donorkind::ARCHIVE_ENCRYPTED_PARAM,
    b"DupeSampled",
    b"DupeSampledOf",
    crate::twinfields::INNER_KEY_PARAM,
    crate::dupesearch_coord::FLEET_PARAM,
    crate::fleethold::MEMBER_PARAM,
    crate::dupesearch_coord::VIDEO_PARAM,
    crate::twin::LIVE_VIDEO_PARAM,
    crate::streamrepair_coord::FULL_PAR_FOR_BORROW_PARAM,
];
pub(crate) const PAR_FILES_PARAM: &[u8] = b"DupeParFiles";

/// Records one par2 article of file `file_id` borrowed from a duplicate
/// (`borrowed`), or taken back after it failed its check (`!borrowed`).
pub(crate) fn note_dupe_par_article(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb_ptr: NzbRef,
    file_id: i32,
    borrowed: bool,
) {
    let delta = if borrowed { 1 } else { -1 };
    let cur = host.nzb_get_param(nzb_ptr, PAR_ARTICLES_PARAM);
    let next = bumped_count(cur.as_deref(), delta);
    host.nzb_set_param(
        nzb_ptr,
        PAR_ARTICLES_PARAM,
        Some(next.to_string().as_bytes()),
    );
    let mut files = par_files(
        host.nzb_get_param(nzb_ptr, PAR_FILES_PARAM)
            .as_deref()
            .unwrap_or(b""),
    );
    bump_par_file(&mut files, file_id, i64::from(delta));
    host.nzb_set_param(
        nzb_ptr,
        PAR_FILES_PARAM,
        format_par_files(&files).as_deref(),
    );
}

/// Merge: the source's borrowed par2 articles and files move to the destination
/// along with its files.
fn merge_dupe_par_params(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    dest_ptr: NzbRef,
    src_ptr: NzbRef,
) {
    let src_articles = bumped_count(
        host.nzb_get_param(src_ptr, PAR_ARTICLES_PARAM).as_deref(),
        0,
    );
    if src_articles > 0 {
        let dest = host.nzb_get_param(dest_ptr, PAR_ARTICLES_PARAM);
        let total = bumped_count(dest.as_deref(), 0).saturating_add(src_articles);
        host.nzb_set_param(
            dest_ptr,
            PAR_ARTICLES_PARAM,
            Some(total.to_string().as_bytes()),
        );
    }
    if let Some(src_files) = host.nzb_get_param(src_ptr, PAR_FILES_PARAM) {
        let mut files = par_files(
            host.nzb_get_param(dest_ptr, PAR_FILES_PARAM)
                .as_deref()
                .unwrap_or(b""),
        );
        for (id, n) in par_files(&src_files) {
            bump_par_file(&mut files, id, n);
        }
        host.nzb_set_param(
            dest_ptr,
            PAR_FILES_PARAM,
            format_par_files(&files).as_deref(),
        );
    }
}

/// The par2 files borrowed from, as `id:count` pairs joined by commas (a bare
/// `id` counts 1). Unreadable entries are skipped and repeated ids add up.
fn par_files(list: &[u8]) -> Vec<(i32, i64)> {
    let mut out: Vec<(i32, i64)> = Vec::new();
    for entry in std::str::from_utf8(list).unwrap_or("").split(',') {
        let mut parts = entry.trim().splitn(2, ':');
        let Some(Ok(id)) = parts.next().map(|t| t.trim().parse::<i32>()) else {
            continue;
        };
        let n = match parts.next() {
            None => 1,
            Some(t) => match t.trim().parse::<i64>() {
                Ok(n) => n,
                Err(_) => continue,
            },
        };
        if n > 0 {
            bump_par_file(&mut out, id, n);
        }
    }
    out
}

/// Adds `delta` articles to file `id`; a file left with none is dropped.
fn bump_par_file(files: &mut Vec<(i32, i64)>, id: i32, delta: i64) {
    match files.iter().position(|(f, _)| *f == id) {
        Some(i) => {
            files[i].1 = files[i].1.saturating_add(delta);
            if files[i].1 <= 0 {
                files.remove(i);
            }
        }
        None if delta > 0 => files.push((id, delta)),
        None => {}
    }
}

/// The param value for `files`, or None (param removed) when there are none.
fn format_par_files(files: &[(i32, i64)]) -> Option<Vec<u8>> {
    if files.is_empty() {
        return None;
    }
    let parts: Vec<String> = files.iter().map(|(id, n)| format!("{id}:{n}")).collect();
    Some(parts.join(",").into_bytes())
}

/// A count parameter's value after adding `delta`, never below 0; a missing or
/// unreadable value counts as 0.
fn bumped_count(cur: Option<&[u8]>, delta: i32) -> i64 {
    cur.and_then(|v| std::str::from_utf8(v).ok())
        .and_then(|t| t.trim().parse::<i64>().ok())
        .unwrap_or(0)
        .max(0)
        .saturating_add(i64::from(delta))
        .max(0)
}

/// The downloaded byte ranges of a file from its articles (finished?,
/// offset, size), adjacent ones merged, capacity trimmed to the length.
fn downloaded_ranges(
    articles: impl Iterator<Item = (bool, i64, i64)>,
) -> Vec<crate::parchecker::ByteRange> {
    let ranges: Vec<crate::parchecker::ByteRange> = articles
        .filter(|&(done, offset, size)| done && offset >= 0 && size > 0)
        .map(|(_, offset, size)| crate::parchecker::ByteRange::new(offset, size))
        .collect();
    let mut merged = par_rs::damage::normalize_ranges(&ranges);
    merged.shrink_to_fit();
    merged
}

/// Whether a started download's articles still land on the disk the InterDir budget measures
/// (the current InterDir, or DestDir without one): not when its folder was named by an earlier
/// InterDir (`unpack::job_dir_is_intermediate`), which keeps it on that earlier disk.
fn budget_counts_download_bytes(dest_dir: &[u8], inter_dir: &[u8], nzb_id: i32) -> bool {
    let sep = crate::paths::PATH_SEPARATOR;
    if inter_dir.is_empty() {
        !crate::unpack::named_by_an_inter_dir(dest_dir, sep, Some(nzb_id))
    } else {
        crate::unpack::use_inter_dir(dest_dir, inter_dir, sep)
    }
}

/// What a started queue item's unpack will still write next to its archives: its data size
/// (par2 files are not extracted) until its unpack has run (or was skipped: no archives);
/// 0 with unpacking off. A download without archives is overcounted while it downloads.
fn interdir_unpack_bytes(nzb: &crate::queuesubsys_host::NzbSnap, unpack_on: bool) -> i64 {
    if !unpack_on || nzb.unpack_status != UnpackStatus::None {
        return 0;
    }
    nzb.size.saturating_sub(nzb.par_size).max(0)
}

/// Whether an unstarted queue item may skip the budget check at once in the pick's walk (see
/// `interbudget::held_now`).
#[cfg(unix)]
fn interdir_budget_skips(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    entry: &PickEntry,
    now: i64,
) -> bool {
    let Some((id, _, _, success, failed, active, downloaded)) = host.nzb_budget_fields(entry.ptr)
    else {
        return false;
    };
    // FORCE starts regardless: never skipped for a held download ranked above it.
    !crate::interbudget::started(success, failed, active, downloaded)
        && !entry.snap(host).force_priority
        && crate::interbudget::held_now(now, id, (entry.has_extra_priority, entry.priority, std::cmp::Reverse(entry.index)))
}

/// The InterDir budget (see `interbudget`) for a queue item the pick would take: a download
/// that has started always may go on; one that has not starts only when the disk has room
/// for it after what the started ones will still write (a copy `dupe_held` keeps from
/// downloading counts nothing: should a failover let it go on later, it goes on unchecked,
/// as any started download, and `DiskSpace` still pauses at the line). FORCE starts
/// regardless but reserves its room. Held, it says why once.
#[cfg(unix)]
fn interdir_budget_admits(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    queue: &[PickEntry],
    entry: &PickEntry,
    now: i64,
    dupe_held: &mut dyn FnMut(&PickEntry) -> bool,
) -> bool {
    let Some((_, remaining, paused, success, failed, active, downloaded)) =
        host.nzb_budget_fields(entry.ptr)
    else {
        return true;
    };
    if crate::interbudget::started(success, failed, active, downloaded) {
        return true;
    }
    let unpack_on = crate::interbudget::unpack_on();
    let nzb = entry.snap(host);
    let pick = crate::interbudget::Pick {
        id: nzb.id,
        // Its own unpack is not counted yet: whether it has archives at all shows only once
        // it downloads (a download larger than half the disk would never start). From its
        // start it reserves the unpack too, until the unpack has run.
        need: crate::interbudget::need_bytes(remaining, paused, 0),
        rank: (entry.has_extra_priority, entry.priority, std::cmp::Reverse(entry.index)),
        force: nzb.force_priority,
    };
    let inter_now = host.opts().inter_dir;
    let mut items = || {
        queue
            .iter()
            .filter_map(|e| {
                let (id, remaining, paused, success, failed, active, downloaded) =
                    host.nzb_budget_fields(e.ptr)?;
                let started = crate::interbudget::started(success, failed, active, downloaded);
                let reserve = if started && (active > 0 || !dupe_held(e)) {
                    let snap = e.snap(host);
                    let unpack = interdir_unpack_bytes(snap, unpack_on);
                    // a download still in a folder an earlier InterDir named writes its
                    // articles to that disk, not this one; only its unpack lands here
                    let here = budget_counts_download_bytes(&snap.dest_dir, &inter_now, snap.id);
                    crate::interbudget::need_bytes(
                        if here { remaining } else { 0 },
                        if here { paused } else { 0 },
                        unpack,
                    )
                } else {
                    0
                };
                Some(crate::interbudget::Item {
                    id,
                    started,
                    reserve,
                })
            })
            .collect()
    };
    match crate::interbudget::check(now, &pick, &mut items) {
        crate::interbudget::Verdict::Start => true,
        crate::interbudget::Verdict::Hold(log) => {
            if let Some(log) = log {
                let dir = if crate::options::active_options()
                    .is_some_and(|o| o.str_bytes(crate::options::OptStr::InterDir).is_empty())
                {
                    "DestDir"
                } else {
                    "InterDir"
                };
                let mut msg = b"Holding ".to_vec();
                msg.extend_from_slice(&nzb.name);
                let (kind, tail) = if log.never_fits {
                    (
                        crate::queuesubsys_host::MK_WARNING,
                        "; that is more than the whole disk, free space or add room",
                    )
                } else {
                    (crate::queuesubsys_host::MK_INFO, "")
                };
                msg.extend_from_slice(
                    format!(
                        ": needs {} MB in {}, {} MB free (option DiskSpace){}",
                        log.need_mb, dir, log.free_mb, tail
                    )
                    .as_bytes(),
                );
                host.nzb_print_message(nzb.ptr, kind, &msg);
            }
            false
        }
    }
}
fn apply_pick_yield(picked_nzb: NzbRef, used_paced_fallback: bool, yielded: &[(i32, NzbRef)]) {
    if used_paced_fallback {
        for &(id, _) in yielded {
            crate::liveorder::clear_unpack_yield(id);
        }
    } else {
        // Another download took a connection a paced download passed over: that one's
        // articles in flight stop sleeping at unpack speed for a while (`liveorder`).
        for &(id, ptr) in yielded {
            if ptr != picked_nzb {
                crate::liveorder::note_unpack_yield(id);
            }
        }
    }
}

fn sequential_active_priority(
    post_strategy: i32,
    queue: &[PickEntry],
    yield_paced: bool,
    excluded_nzbs: &[NzbRef],
    is_paced: impl Fn(&PickEntry) -> bool,
) -> Option<i32> {
    if post_strategy != 0 {
        return None;
    }
    queue
        .iter()
        .filter(|e| {
            e.active_downloads > 0
                && !e.is_paused()
                && !excluded_nzbs.contains(&e.ptr)
                && !(yield_paced && is_paced(e))
        })
        .map(|e| e.priority)
        .max()
}

fn sequential_blocks_entry(
    post_strategy: i32,
    download_held: bool,
    seq_active_priority: Option<i32>,
    entry_active_downloads: i32,
    entry_has_post_info: bool,
    entry_has_extra_priority: bool,
    entry_priority: i32,
) -> bool {
    if post_strategy != 0 {
        return false;
    }
    if download_held {
        return !(entry_has_post_info && entry_has_extra_priority);
    }
    seq_active_priority.is_some_and(|active_prio| {
        entry_active_downloads == 0
            && !(entry_has_post_info && entry_has_extra_priority)
            && entry_priority <= active_prio
    })
}

/// A queue item as `get_next_article` reads it: the fields its pick reads first, and the
/// whole snapshot, taken only when the item gets that far.
struct PickEntry {
    ptr: NzbRef,
    priority: i32,
    has_extra_priority: bool,
    paused_file_count: i32,
    active_downloads: i32,
    has_post_info: bool,
    /// Its position in the queue (the pick's order among equal priorities).
    index: usize,
    file_len: usize,
    snap: std::cell::OnceCell<crate::queuesubsys_host::NzbSnap>,
}

impl PickEntry {
    fn read(host: &crate::queuesubsys_host::QueueSubsysHost, ptr: NzbRef, index: usize) -> Self {
        let (priority, has_extra_priority, paused_file_count, active_downloads, has_post_info) =
            host.nzb_pick_fields(ptr);
        PickEntry {
            ptr,
            priority,
            has_extra_priority,
            paused_file_count,
            active_downloads,
            has_post_info,
            index,
            file_len: host.nzb_file_len(ptr),
            snap: std::cell::OnceCell::new(),
        }
    }

    fn is_paused(&self) -> bool {
        (self.file_len as i32) == self.paused_file_count
    }

    fn snap(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
    ) -> &crate::queuesubsys_host::NzbSnap {
        self.snap.get_or_init(|| host.nzb_snap(self.ptr, false))
    }
}

/// Positions in the caller's queue snapshot grouped by lowercased duplicate key (see
/// `has_active_dupe`).
type CopiesByKey = std::collections::HashMap<Vec<u8>, Vec<usize>>;

#[cfg(test)]
pub(crate) static RELOAD_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::RELOAD_TEST_LOCK;

    /// The scanner reads the id of the collection it added. Another thread
    /// may take the collection out of the queue and free it (sent straight to
    /// history and purged, or deleted) the moment the queue lock is released,
    /// so the id is read under the lock and nothing touches the collection
    /// after it.
    #[cfg(unix)]
    #[test]
    fn added_collection_id_is_read_before_another_thread_frees_it() {
        use crate::qqueue;
        use crate::queuesubsys_host::{NzbRef, QueueSubsysHost};
        use std::sync::atomic::{AtomicBool, Ordering};
        const ROUNDS: usize = 300;
        fn reap(dq: usize) {
            while qqueue::queue_len(dq) > 0 {
                // (frees the collection)
                qqueue::queue_remove(dq, qqueue::queue_at(dq, 0));
            }
        }
        let _s = qqueue::tests::serial();
        qqueue::daemon_queue_init();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let reaper = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    qqueue::with_current_locked(reap);
                    std::thread::yield_now();
                }
            })
        };
        let host = QueueSubsysHost::active();
        let qc = super::NzbgetRsQueueCoordinator::new();
        for _ in 0..ROUNDS {
            let (h, n) = qqueue::new_nzb_handle();
            let want = host.nzb_snap(NzbRef::from_addr(n), false).id;
            let got = qc.add_nzb_file_to_queue(&host, h, NzbRef::NONE, false);
            assert_eq!(got, want);
            unsafe { qqueue::free_nzb_handle(h) };
        }
        stop.store(true, Ordering::SeqCst);
        reaper.join().unwrap();
        qqueue::with_current_locked(reap);
        qqueue::daemon_queue_final();
    }

    /// A download that ends is taken off the running list and its file freed under the
    /// queue lock (`delete_downloader`). The live-extraction straggler check read that list
    /// before it took the queue lock, so a download ending in between left it a freed file
    /// to read (`file_snap`). It reads the list under the queue lock now.
    #[cfg(unix)]
    #[test]
    fn a_straggler_check_never_reads_the_file_of_a_download_that_ended_meanwhile() {
        use crate::articledl::NzbgetRsArticleDownloader;
        use crate::qqueue;
        use crate::queuesubsys_host::QueueSubsysHost;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        const ROUNDS: usize = 300;
        let _s = qqueue::tests::serial();
        qqueue::daemon_queue_init();
        let qc = Arc::new(super::NzbgetRsQueueCoordinator::new());
        // what `delete_downloader` does when a download ends: off the list, file freed
        fn end_all(qc: &super::NzbgetRsQueueCoordinator) {
            let ended: Vec<_> = qc
                .active_downloads
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drain(..)
                .collect();
            for ad in ended {
                unsafe { crate::qfile::nzbget_rs_file_free(ad.file_ptr.addr() as *mut _) };
            }
        }
        let stop = Arc::new(AtomicBool::new(false));
        let ender = {
            let (stop, qc) = (stop.clone(), qc.clone());
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    qqueue::with_current_locked(|_| end_all(&qc));
                    std::thread::yield_now();
                }
            })
        };
        super::STRAGGLER_TEST_PAUSE_US.store(200, Ordering::SeqCst);
        let host = QueueSubsysHost::active();
        for _ in 0..ROUNDS {
            let file = crate::qfile::nzbget_rs_file_new(0);
            let ad = NzbgetRsArticleDownloader::new_for_queue(
                FileRef::from_addr(file as usize),
                0,
                false,
                false,
                0,
                b"straggler".to_vec(),
            );
            ad.test_mark_running();
            qqueue::with_current_locked(|_| {
                qc.active_downloads
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(Arc::new(ad));
            });
            // (every running download counts as slow)
            qc.restart_stragglers_running_for(&host, crate::liveorder::now_ms(), 0, 1);
        }
        super::STRAGGLER_TEST_PAUSE_US.store(0, Ordering::SeqCst);
        stop.store(true, Ordering::SeqCst);
        ender.join().unwrap();
        qqueue::with_current_locked(|_| end_all(&qc));
        qqueue::daemon_queue_final();
    }

    #[test]
    fn the_budget_counts_download_bytes_only_on_the_measured_disk() {
        use super::budget_counts_download_bytes as f;
        assert!(f(b"/dst/Movies/Movie", b"", 42));
        assert!(f(b"/hdd/inter/Movie.#42", b"/hdd/inter", 42));
        assert!(!f(b"/nvme/inter/Movie.#42", b"/hdd/inter", 42));
        assert!(!f(b"/nvme/inter/Movie.#42", b"", 42));
    }

    #[test]
    fn only_unwritten_downloads_from_an_earlier_inter_dir_are_renamed() {
        use super::should_rename_unwritten_job_dir as f;
        use crate::queuesubsys_host::{NK_NZB, NK_URL};
        let old = b"/nvme/inter/Movie.#42";
        let new = b"/hdd/inter";
        assert!(f(NK_NZB, false, false, old, new, 42, || false));
        // started (its folder may be on a disk that is not mounted)
        assert!(!f(NK_NZB, false, true, old, new, 42, || false));
        // something on disk, in post-processing, a URL, another id, no InterDir
        assert!(!f(NK_NZB, false, false, old, new, 42, || true));
        assert!(!f(NK_NZB, true, false, old, new, 42, || false));
        assert!(!f(NK_URL, false, false, old, new, 42, || false));
        assert!(!f(NK_NZB, false, false, old, new, 43, || false));
        assert!(!f(NK_NZB, false, false, old, b"", 42, || false));
        // already under the current InterDir, or a final folder
        assert!(!f(NK_NZB, false, false, b"/hdd/inter/Movie.#42", new, 42, || false));
        assert!(!f(NK_NZB, false, false, b"/dst/Movies/Movie", new, 42, || false));
    }

    #[test]
    fn discard_direct_rename_keeps_a_whole_one_article_par2_file() {
        // the probe of a longer par2 file is discarded
        assert!(eval_discard_direct_rename_file(true, 1, 5, 0, false, true, true, 0).0);
        // a one-article par2 file is complete: its probe is the file itself
        assert!(!eval_discard_direct_rename_file(true, 1, 1, 0, false, true, true, 0).0);
        // still downloading, or not a par2 file: kept
        assert!(!eval_discard_direct_rename_file(true, 1, 5, 1, false, true, true, 0).0);
        assert!(!eval_discard_direct_rename_file(false, 1, 5, 0, false, true, true, 0).0);
    }

    #[test]
    fn a_lost_article_is_fetched_again_until_the_file_is_decided_closed_or_it_was_lost_too_often() {
        use super::{lost_article_fate, LostArticle, MAX_LOST_REFETCHES};
        assert_eq!(lost_article_fate(5, 10, 0, true), LostArticle::Refetch);
        assert_eq!(lost_article_fate(9, 10, MAX_LOST_REFETCHES - 1, true), LostArticle::Refetch);
        assert_eq!(lost_article_fate(10, 10, 0, true), LostArticle::Fail, "completion is decided");
        assert_eq!(lost_article_fate(5, 10, MAX_LOST_REFETCHES, true), LostArticle::Fail);
        assert_eq!(lost_article_fate(5, 10, 0, false), LostArticle::Fail, "deleted or cut over");
    }

    #[test]
    fn an_article_that_could_not_be_written_is_fetched_again_a_bounded_number_of_times() {
        use super::{local_write_refetch, MAX_LOST_REFETCHES};
        // ids no other test uses
        let (nzb, file, part) = (-7_001, -7_002, 3);
        for _ in 0..MAX_LOST_REFETCHES {
            assert!(local_write_refetch(nzb, file, part));
        }
        assert!(!local_write_refetch(nzb, file, part), "failed once lost too often");
        assert!(local_write_refetch(nzb, file, part), "counted afresh after it failed");
        assert!(local_write_refetch(nzb, file, part + 1), "per article");
    }

    #[test]
    fn a_lost_article_leaves_the_success_counters() {
        use super::{apply_lost_article, LostArticle, LostArticleCounters};
        let base = LostArticleCounters {
            file_success_size: 300,
            file_success_articles: 3,
            file_remaining_size: 700,
            file_completed_articles: 3,
            nzb_success_size: 1300,
            nzb_success_articles: 13,
            nzb_par_success_size: 50,
            nzb_remaining_size: 5000,
            nzb_paused_size: 40,
            ..Default::default()
        };
        let mut c = base;
        apply_lost_article(&mut c, 100, false, false, LostArticle::Refetch);
        assert_eq!(
            c,
            LostArticleCounters {
                file_success_size: 200,
                file_success_articles: 2,
                file_remaining_size: 800,
                file_completed_articles: 2,
                nzb_success_size: 1200,
                nzb_success_articles: 12,
                nzb_remaining_size: 5100,
                ..base
            }
        );
        let mut c = base;
        apply_lost_article(&mut c, 50, true, true, LostArticle::Refetch);
        assert_eq!((c.nzb_par_success_size, c.nzb_paused_size), (0, 90));
        let mut c = base;
        apply_lost_article(&mut c, 100, true, false, LostArticle::Fail);
        assert_eq!(
            c,
            LostArticleCounters {
                file_success_size: 200,
                file_success_articles: 2,
                file_failed_size: 100,
                file_failed_articles: 1,
                nzb_success_size: 1200,
                nzb_success_articles: 12,
                nzb_par_success_size: 0,
                nzb_failed_size: 100,
                nzb_failed_articles: 1,
                nzb_par_failed_size: 100,
                ..base
            }
        );
    }

    /// Dune on 6790 (item 2): a 77% primary next to a held 100% alt of the
    /// same video switches while little of it came.
    #[test]
    fn a_weak_primary_switches_to_a_whole_copy_of_the_same_video() {
        use super::{weak_primary_switch, WeakSwitch, WeakSwitchFacts};
        assert_eq!(super::set_stem(b"Show.part07.rar"), super::set_stem(b"show.part12.rar"));
        assert_eq!(super::set_stem(b"Show.r07"), super::set_stem(b"Show.rar"));
        assert_eq!(super::set_stem(b"movie.7z.003"), b"movie.7z".to_vec());
        assert_ne!(super::set_stem(b"Subs.part01.rar"), super::set_stem(b"Show.part01.rar"));
        // the set with the largest total wins over a sample larger than one volume
        let pick = |v: &[(i32, &'static [u8], i64)]| {
            let mut ids = super::video_set_pick(v.iter().copied());
            ids.sort();
            ids
        };
        assert_eq!(
            pick(&[(1, b"Show.part01.rar", 100), (2, b"Show.part02.rar", 100), (3, b"Show.sample.mkv", 150)]),
            vec![1, 2]
        );
        // obfuscated names group nothing: every file is cut
        assert_eq!(pick(&[(1, b"a8f3e1", 100), (2, b"77c0d2", 100), (3, b"0e19aa", 90)]), vec![1, 2, 3]);
        assert_eq!(pick(&[(4, b"movie.mkv", 900)]), vec![4]);
        // obfuscated video volumes beside a small named subs set: every file
        assert_eq!(
            pick(&[(1, b"a8f3e1", 100), (2, b"77c0d2", 100), (3, b"0e19aa", 100), (5, b"subs.part1.rar", 60), (6, b"subs.part2.rar", 60)]),
            vec![1, 2, 3, 5, 6]
        );
        let dune = WeakSwitchFacts {
            held_in_fleet: true,
            tried: 73477,
            projected: 776,
            backup_alive: 1000,
            same_video: true,
            backup_twin: false,
            primary_held: false,
            backup_locked: false,
            done: 300,
            extraction_verified: false,
            continuable: false,
            cut: false,
        };
        assert_eq!(weak_primary_switch(&dune), WeakSwitch::FailOver);
        assert_eq!(
            weak_primary_switch(&WeakSwitchFacts { continuable: true, ..dune }),
            WeakSwitch::ContinueAtFrontier,
            "the extraction runs and the alt lends live: cut at the frontier, not from zero"
        );
        assert_eq!(
            weak_primary_switch(&WeakSwitchFacts { continuable: true, cut: true, ..dune }),
            WeakSwitch::Stay,
            "cut once"
        );
        assert_eq!(weak_primary_switch(&WeakSwitchFacts { backup_twin: true, ..dune }), WeakSwitch::Stay, "a twin lends one for one");
        assert_eq!(weak_primary_switch(&WeakSwitchFacts { primary_held: true, ..dune }), WeakSwitch::Stay, "failed over already");
        assert_eq!(weak_primary_switch(&WeakSwitchFacts { done: 600, ..dune }), WeakSwitch::Stay, "most of it came: borrow on");
        assert_eq!(weak_primary_switch(&WeakSwitchFacts { same_video: false, ..dune }), WeakSwitch::Stay, "video not proven");
        assert_eq!(weak_primary_switch(&WeakSwitchFacts { backup_alive: 960, ..dune }), WeakSwitch::Stay, "backup not whole");
        assert_eq!(weak_primary_switch(&WeakSwitchFacts { projected: 950, ..dune }), WeakSwitch::Stay, "primary not weak");
        assert_eq!(weak_primary_switch(&WeakSwitchFacts { tried: 50, ..dune }), WeakSwitch::Stay, "too few tried");
        assert_eq!(weak_primary_switch(&WeakSwitchFacts { held_in_fleet: false, ..dune }), WeakSwitch::Stay);
        assert_eq!(weak_primary_switch(&WeakSwitchFacts { backup_locked: true, ..dune }), WeakSwitch::Stay);
        assert_eq!(weak_primary_switch(&WeakSwitchFacts { extraction_verified: true, ..dune }), WeakSwitch::Stay);
    }

    /// 6790 XB X52: a backup labelled only `container` (no packing kind) whose video a live run
    /// matched lends, so a fast download that falls under its critical health before direct
    /// unpack starts is kept instead of failing over; a later mismatch takes that back.
    #[test]
    fn a_confirmed_live_video_match_keeps_the_download_before_direct_unpack_starts() {
        use crate::donorkind::DonorKind;
        let (nzb, backup) = (2_000_001, 2_000_002);
        let confirmed = |backup, other| super::borrow_underway_or_confirmed_unless_other(nzb, backup, other);
        assert!(!confirmed(backup, false));
        let keep = |confirmed| {
            super::alt_covers_lost_articles(
                false, true, DonorKind::Unknown, DonorKind::Unknown, 953, confirmed, false, true, false,
            )
        };
        assert!(!keep(confirmed(backup, false)));
        crate::postproc::note_dead_volume_donor_confirmed(nzb, backup, 2_000_000_000);
        assert!(confirmed(backup, false));
        assert!(keep(confirmed(backup, false)));
        // a backup labelled another video (`other`, `DupeVideo=different`) never lends on a
        // stored match: the repair never reuses it either (review of edaa5f25)
        assert!(!confirmed(backup, true));
        assert!(!keep(confirmed(backup, true)));
        let labelled_other = |kind: &[u8], video: &[u8]| {
            crate::streamrepair_coord::other_video_label(Some(kind), Some(video))
        };
        assert!(labelled_other(b"other", b""));
        assert!(labelled_other(b"container", crate::dupesearch_coord::VIDEO_DIFFERENT));
        assert!(!labelled_other(b"container", b""));
        assert!(!labelled_other(b"alt", b""));
        // a match with another backup proves nothing of this one
        assert!(!confirmed(backup + 1, false));
        crate::postproc::forget_dead_volume_donor_confirmed(nzb, backup);
        assert!(!confirmed(backup, false));
    }

    /// Review of b38a5981: a split-off part drops the fleet's rank and its
    /// membership, so it never stays a managed fleet copy.
    #[test]
    fn a_split_part_leaves_its_fleet() {
        assert!(super::SPLIT_DROPPED_PARAMS.contains(&crate::fleethold::MEMBER_PARAM));
        // a live match was made on the whole download's video, not on the part's
        assert!(super::SPLIT_DROPPED_PARAMS.contains(&crate::twin::LIVE_VIDEO_PARAM));
        assert!(super::SPLIT_DROPPED_PARAMS.contains(&crate::dupesearch_coord::FLEET_PARAM));
    }

    #[test]
    fn dead_par2_recovery_articles_leave_the_data_projection_alone() {
        // 300 articles failed, 200 of them in par2 files by size: 100 data articles failed.
        assert_eq!(super::data_articles(300, 3_000_000, 2_000_000), 100);
        assert_eq!(super::data_articles(300, 3_000_000, 0), 300);
        assert_eq!(super::data_articles(300, 0, 0), 300);
        assert_eq!(super::data_articles(300, 1_000, 5_000), 0);
        // Terabytes of articles: no overflow on the way.
        assert_eq!(super::data_articles(4_000_000, 3_000_000_000_000, 1_500_000_000_000), 2_000_000);
        // 900 own data articles of 1000 tried: no longer far below a 90% critical health
        // because 400 dead par2 articles were tried first.
        let own = super::data_articles(900, 9_000_000, 0);
        let failed = super::data_articles(500, 5_000_000, 4_000_000);
        let e = super::eval_dead_download(own, 0, failed, 10, 0, false, 900, 0, 5, -1);
        assert_eq!(e.projected, 900);
        assert_eq!(e.far_below, 0);
    }


    #[test]
    fn a_verified_direct_unpack_is_never_failed_over() {
        assert!(direct_unpack_verified(DirectUnpackStatus::Success));
        assert!(!direct_unpack_verified(DirectUnpackStatus::Running));
        assert!(!direct_unpack_verified(DirectUnpackStatus::Failure));
        assert!(!direct_unpack_verified(DirectUnpackStatus::None));
    }

    #[test]
    fn the_dead_check_skips_a_verified_direct_unpack() {
        let mut nzb = crate::queuesubsys_host::NzbSnap {
            kind: crate::queuesubsys_host::NK_NZB,
            direct_unpack_status: DirectUnpackStatus::Running,
            ..Default::default()
        };
        assert!(!dead_check_skipped(&nzb));
        nzb.direct_unpack_status = DirectUnpackStatus::Success;
        assert!(dead_check_skipped(&nzb));
        nzb.direct_unpack_status = DirectUnpackStatus::Failure;
        assert!(!dead_check_skipped(&nzb));
        nzb.parking = true;
        assert!(dead_check_skipped(&nzb));

        nzb.parking = false;
        nzb.id = -9_817_001;
        assert!(!dead_check_skipped(&nzb));
        crate::postproc::direct_unpack_hold(nzb.id, b"/dl/Set.part02.rar");
        crate::postproc::direct_unpack_abandon_for_splice(nzb.id);
        assert!(dead_check_skipped(&nzb));
        crate::postproc::direct_unpack_abandon(nzb.id);
        assert!(!dead_check_skipped(&nzb));
        crate::postproc::direct_unpack_forget_holds(nzb.id);
    }

    #[test]
    fn late_backup_waits_until_classified() {
        use crate::donorkind::DonorKind;
        let parked = 1_000;
        let unclassified = super::backup_still_unclassified;
        assert!(unclassified(DonorKind::Unknown, false, parked, parked + 2, false, true));
        assert!(unclassified(DonorKind::Unknown, false, parked, parked + 119, false, true));
        assert!(!unclassified(DonorKind::Unknown, false, parked, parked + 120, false, true));
        // still being read in the background: held while the check runs, however old
        assert!(unclassified(DonorKind::Unknown, false, parked, parked + 3_600, true, true));
        for kind in [DonorKind::Twin, DonorKind::Borrowable, DonorKind::Unborrowable] {
            assert!(!unclassified(kind, false, parked, parked + 2, false, true));
            assert!(unclassified(kind, false, parked, parked + 3_600, true, true));
        }
        // nothing can lend (RawArticle): an unknown kind is no reason to wait, but the
        // fleet intake still reading the copy's video is (it may drop another video)
        assert!(!unclassified(DonorKind::Unknown, false, parked, parked + 2, false, false));
        assert!(unclassified(DonorKind::Unknown, false, parked, parked + 2, true, false));
        // TwinCheck labelled it (container, alt, ...): its label decides, no grace; the
        // fleet intake still reading the copy's video holds it all the same
        assert!(!unclassified(DonorKind::Unknown, true, parked, parked + 2, false, true));
        assert!(unclassified(DonorKind::Unknown, true, parked, parked + 2, true, true));
    }

    #[test]
    fn dead_run_waits_for_the_label_only_while_its_extraction_can_be_kept() {
        use crate::donorkind::DonorKind;
        let parked = 1_000;
        // prybar 4 GiB alt: a dead volume fails 40 articles in a row a second after direct
        // unpack starts; TwinCheck labels the backup `container` a second later
        let wait = |live, extracting, own, labelled, now| {
            super::backup_still_unclassified(
                DonorKind::Unknown,
                labelled,
                parked,
                now,
                false,
                super::dead_run_may_be_borrowed(live, extracting, own, true),
            )
        };
        // no TwinCheck under way: no label is coming, so nothing to wait for
        // (functional `deadvolumeunlabelled`)
        assert!(!super::backup_still_unclassified(
            DonorKind::Unknown,
            false,
            parked,
            parked + 1,
            false,
            super::dead_run_may_be_borrowed(true, true, DonorKind::Unknown, false),
        ));
        assert!(wait(true, true, DonorKind::Unknown, false, parked + 1));
        assert!(wait(true, true, DonorKind::Borrowable, false, parked + 119));
        // the label decides once it is there (`alt_covers_lost_articles`)
        assert!(!wait(true, true, DonorKind::Unknown, true, parked + 1));
        // the grace is bounded
        assert!(!wait(true, true, DonorKind::Unknown, false, parked + 120));
        // nothing to keep: no running extraction, no live borrowing, or a download nothing
        // can be borrowed into fails over at once as before
        assert!(!wait(true, false, DonorKind::Unknown, false, parked + 1));
        assert!(!wait(false, true, DonorKind::Unknown, false, parked + 1));
        assert!(!wait(true, true, DonorKind::Unborrowable, false, parked + 1));
    }

    #[test]
    fn lost_articles_expected_at_the_rate_so_far() {
        assert_eq!(super::expected_lost(120, 255, 45), 18);
        assert_eq!(super::expected_lost(10, 85, 15), 1);
        // 31 counted needs one more: expected only once a whole lost article is
        assert_eq!(super::expected_lost(6, 85, 15), 0);
        assert_eq!(super::expected_lost(7, 85, 15), 1);
        assert_eq!(super::expected_lost(0, 85, 15), 0);
        assert_eq!(super::expected_lost(40, 0, 0), 40);
        assert_eq!(super::expected_lost(40, 100, 0), 0);
    }

    #[test]
    fn par_damage_waits_for_the_borrow_sample_only_while_it_can_be_reached() {
        use crate::queuesubsys_host::DP_DEFERRED;
        let wait = |attempted, recovered, untried| {
            super::should_wait_for_borrowing_on_par_damage(
                true, false, DupeMode::Score, true, 0, DP_DEFERRED, attempted, 32, recovered, untried,
            )
        };
        // fewer than 32 tried and enough left to try: borrowing gets its turn
        assert!(wait(10, 0, 100));
        assert!(wait(30, 0, 2));
        // pardamageborrow: 30 counted, too few articles left to reach 32: fail over now
        assert!(!wait(30, 0, 1));
        assert!(!wait(30, 0, 0));
        assert!(!wait(31, 0, 0));
        assert!(wait(31, 0, 1));
        assert!(!wait(16, 0, 0));
        // but never on fewer than half the sample: one failed borrow near the end waits
        assert!(wait(1, 0, 0));
        assert!(wait(15, 7, 3));
        // the sample reached: under half recovered fails over, half or more keeps borrowing
        assert!(!wait(32, 15, 0));
        assert!(wait(32, 16, 0));
        // few tried and nothing left, all recovered: borrowing works, nothing to fail over for
        assert!(wait(4, 2, 0));
        // deferred to par-check: waits whatever the counts
        assert!(super::should_wait_for_borrowing_on_par_damage(
            true, false, DupeMode::Score, true, DP_DEFERRED, DP_DEFERRED, 40, 32, 0, 0,
        ));
    }

    #[test]
    fn classify_grace_waits_only_while_duplicates_feed_the_extraction() {
        use crate::queuesubsys_host::{GlobalOptsSnap, DAF_LIVE, DAF_NONE, DAF_STREAM};
        let opts = |daf, direct_unpack, raw_article| GlobalOptsSnap {
            dupe_article_fallback: daf,
            direct_unpack,
            raw_article,
            ..GlobalOptsSnap::default()
        };
        // live borrowing: DupeArticleFallback=live with DirectUnpack and no RawArticle
        assert!(super::live_borrowing(&opts(DAF_LIVE, true, false)));
        assert!(!super::live_borrowing(&opts(DAF_NONE, true, false)));
        assert!(!super::live_borrowing(&opts(DAF_STREAM, true, false)));
        assert!(!super::live_borrowing(&opts(DAF_LIVE, false, false)));
        assert!(!super::live_borrowing(&opts(DAF_LIVE, true, true)));
        // the grace: live borrowing, or live stream repair patching the extraction; not
        // with DupeArticleFallback=no (B48/B49 projectedswap, parlesscritical), without
        // DirectUnpack, or with RawArticle (dupefailoverraw)
        assert!(super::extraction_fed_by_duplicates(&opts(DAF_LIVE, true, false)));
        assert!(super::extraction_fed_by_duplicates(&opts(DAF_STREAM, true, false)));
        assert!(!super::extraction_fed_by_duplicates(&opts(DAF_NONE, true, false)));
        assert!(!super::extraction_fed_by_duplicates(&opts(DAF_STREAM, false, false)));
        assert!(!super::extraction_fed_by_duplicates(&opts(DAF_LIVE, true, true)));
    }

    #[test]
    fn bumped_count_starts_from_zero_and_never_goes_negative() {
        assert_eq!(bumped_count(None, 1), 1);
        assert_eq!(bumped_count(Some(b"41"), 1), 42);
        assert_eq!(bumped_count(Some(b" 7 "), 3), 10);
        assert_eq!(bumped_count(Some(b"junk"), 2), 2);
        assert_eq!(bumped_count(Some(b"-5"), 1), 1);
        assert_eq!(bumped_count(Some(b"9"), -4), 5);
        assert_eq!(bumped_count(Some(b"1"), -1), 0);
        assert_eq!(bumped_count(None, -1), 0);
    }

    #[test]
    fn par_files_parse_counts_and_skip_junk() {
        assert_eq!(
            par_files(b"12:3, 15,x,,7:0,9:y,12:1"),
            vec![(12, 4), (15, 1)]
        );
        assert_eq!(par_files(b""), Vec::<(i32, i64)>::new());
    }

    #[test]
    fn par_files_count_per_file_and_drop_emptied_ones() {
        let mut f = par_files(b"");
        bump_par_file(&mut f, 12, 1);
        bump_par_file(&mut f, 12, 1);
        bump_par_file(&mut f, 15, 1);
        assert_eq!(format_par_files(&f), Some(b"12:2,15:1".to_vec()));
        bump_par_file(&mut f, 15, -1);
        bump_par_file(&mut f, 99, -1);
        assert_eq!(format_par_files(&f), Some(b"12:2".to_vec()));
        bump_par_file(&mut f, 12, -2);
        assert_eq!(format_par_files(&f), None);
    }

    #[test]
    fn live_start_refusals_are_classified() {
        use super::{classify_live_start_refusal, live_rearm_policy, LiveRefusal};
        use crate::parchecker::{RepairError, LIVE_STARTUP_PRESSURE, LIVE_STARTUP_TOO_BIG};
        let limit = |context| RepairError::StreamingMemoryLimit {
            context,
            required_bytes: 1,
            limit_bytes: 1,
        };
        let permanent = Some(LiveRefusal::Permanent { configured: 500 });
        assert_eq!(classify_live_start_refusal(&limit(LIVE_STARTUP_TOO_BIG), 3, 500), permanent);
        assert_eq!(classify_live_start_refusal(&limit("live PAR metadata"), 3, 500), permanent);
        assert_eq!(
            classify_live_start_refusal(&limit(LIVE_STARTUP_PRESSURE), 3, 500),
            Some(LiveRefusal::Busy { releases: 3 })
        );
        assert_eq!(
            classify_live_start_refusal(&limit("shared live PAR reservation"), 7, 500),
            Some(LiveRefusal::Busy { releases: 7 })
        );
        // the control queue across jobs and this job's control limit clear later: busy
        assert_eq!(
            classify_live_start_refusal(&limit("live control queue"), 7, 500),
            Some(LiveRefusal::Busy { releases: 7 })
        );
        assert_eq!(
            classify_live_start_refusal(&limit("live job control context"), 7, 500),
            Some(LiveRefusal::Busy { releases: 7 })
        );
        // a refusal that recurs on every attempt is not recorded: the capped policy applies
        assert_eq!(classify_live_start_refusal(&limit("live control context"), 7, 500), None);
        assert_eq!(classify_live_start_refusal(&limit("live article snapshots"), 7, 500), None);
        assert_eq!(classify_live_start_refusal(&RepairError::Cancelled, 0, 500), None);
        assert_eq!(classify_live_start_refusal(&RepairError::NoMainPacket, 0, 500), None);
        // a pool-busy refusal: no attempt cap; at the next check once the pool gave a
        // reservation back since the attempt (the wake on release), else every 30 s
        let busy = Some(LiveRefusal::Busy { releases: 4 });
        assert_eq!(live_rearm_policy(busy, false, 5, 100), (super::LIVE_REARM_CHECK_MS, u32::MAX - 1));
        assert_eq!(live_rearm_policy(busy, true, 4, 100), (super::LIVE_REARM_BUSY_MS, u32::MAX - 1));
        assert_eq!(
            live_rearm_policy(None, true, 0, 0),
            (super::LIVE_REARM_CHECK_MS, super::LIVE_REARM_DAMAGED_ATTEMPTS)
        );
        // a clean job's start cancelled (its files changed): fast first, then slower
        let cap = super::LIVE_REARM_FAST_ATTEMPTS + super::LIVE_REARM_ATTEMPTS;
        assert_eq!(live_rearm_policy(None, false, 0, 0), (super::LIVE_REARM_CHECK_MS, cap));
        assert_eq!(
            live_rearm_policy(None, false, 0, super::LIVE_REARM_FAST_ATTEMPTS - 1),
            (super::LIVE_REARM_CHECK_MS, cap)
        );
        assert_eq!(
            live_rearm_policy(None, false, 0, super::LIVE_REARM_FAST_ATTEMPTS),
            (super::LIVE_REARM_RETRY_MS, cap)
        );
    }

    #[test]
    fn busy_refusal_survives_cancel_and_keeps_attempts_across_bounce() {
        let _guard = RELOAD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        use super::{live_rearm_policy, live_start_refusal, record_live_start_failure, LiveRefusal};
        use crate::parchecker::RepairError;
        let limit = |context| RepairError::StreamingMemoryLimit {
            context,
            required_bytes: 1,
            limit_bytes: 1,
        };
        let id = -40_005;
        // refused by a busy pool: recorded with the releases read before the attempt
        assert!(record_live_start_failure(id, &limit("shared live PAR reservation"), 10, 500));
        assert_eq!(live_start_refusal(id), Some(LiveRefusal::Busy { releases: 10 }));
        // it waited 12 re-armed attempts behind a long unpack
        super::LIVE_REARMED.lock().unwrap().insert(id, (0, 12));
        // a session release woke it and the start was cancelled (a file completed between
        // capture and install): still waiting on the pool, not dropped to the capped policy
        // (which would see 12 attempts against its cap of 11 and never re-arm it)
        assert!(record_live_start_failure(id, &RepairError::Cancelled, 11, 500));
        assert_eq!(live_start_refusal(id), Some(LiveRefusal::Busy { releases: 10 }));
        assert_eq!(live_rearm_policy(live_start_refusal(id), false, 11, 12).1, u32::MAX - 1);
        // a refusal after its lease grew ("live control context"): the busy record goes, the
        // attempts already counted stay (the budget survives the bounce)
        assert!(record_live_start_failure(id, &limit("live control context"), 11, 500));
        assert_eq!(live_start_refusal(id), None);
        let attempts = super::LIVE_REARMED.lock().unwrap().get(&id).map(|e| e.1);
        assert_eq!(attempts, Some(12));
        // refused busy again: the same kind is told once
        assert!(record_live_start_failure(id, &limit("shared live PAR reservation"), 12, 500));
        assert!(!record_live_start_failure(id, &limit("shared live PAR reservation"), 13, 500));
        assert_eq!(live_start_refusal(id), Some(LiveRefusal::Busy { releases: 13 }));
        super::LIVE_REARMED.lock().unwrap().remove(&id);
        super::clear_live_start_refusal(id);
    }

    #[test]
    fn repeated_live_start_refusal_is_told_once() {
        let _guard = RELOAD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        use super::LiveRefusal;
        let id = -40_001;
        let configured = crate::parchecker::configured_live_pool_bytes();
        assert!(super::note_live_start_refusal(id, LiveRefusal::Busy { releases: 1 }));
        assert!(!super::note_live_start_refusal(id, LiveRefusal::Busy { releases: 2 }));
        assert!(!super::live_start_refused_for_good(id));
        assert!(!crate::parchecker::live_refused_for_good(id));
        assert!(super::note_live_start_refusal(id, LiveRefusal::Permanent { configured }));
        assert!(!super::note_live_start_refusal(id, LiveRefusal::Permanent { configured }));
        assert!(super::live_start_refused_for_good(id));
        // the pre-session store and the queue's live PAR leave it alone too
        // (`presession_wanted_for` and `live_par_for` check this)
        assert!(crate::parchecker::live_refused_for_good(id));
        super::clear_live_start_refusal(id);
        assert!(!crate::parchecker::live_refused_for_good(id));
    }

    #[test]
    fn permanent_refusal_is_stale_after_par_buffer_changes() {
        let _guard = RELOAD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        use super::LiveRefusal;
        let id = -40_002;
        let configured = crate::parchecker::configured_live_pool_bytes();
        // refused under another ParBuffer (the user raised it and the config reloaded)
        assert!(super::note_live_start_refusal(id, LiveRefusal::Permanent { configured: configured / 4 }));
        assert!(!crate::parchecker::live_refused_for_good(id));
        assert!(!super::live_start_refused_for_good(id));
        assert_eq!(super::live_start_refusal(id), None, "a stale refusal is forgotten");
        assert!(super::LIVE_START_REFUSALS.lock().unwrap().get(&id).is_none());
        super::clear_live_start_refusal(id);
    }

    #[test]
    fn honoured_permanent_refusal_does_not_start() {
        let _guard = RELOAD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // live_start_guard, which start_checked_live_session calls first, returns Cancelled
        // for a job refused for good under the configured ParBuffer (a later par2 file of the
        // set). Only the guard is tested here, not a start through a queue host.
        use super::LiveRefusal;
        let id = -40_003;
        let configured = crate::parchecker::configured_live_pool_bytes();
        assert!(super::live_start_guard(id).is_ok());
        super::note_live_start_refusal(id, LiveRefusal::Permanent { configured });
        assert!(matches!(super::live_start_guard(id), Err(crate::parchecker::RepairError::Cancelled)));
        // under another ParBuffer it is stale: the start runs again
        super::note_live_start_refusal(id, LiveRefusal::Permanent { configured: configured + 1 });
        assert!(super::live_start_guard(id).is_ok());
        super::clear_live_start_refusal(id);
    }

    #[test]
    fn pool_release_wakes_a_busy_start() {
        let _guard = RELOAD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        use super::LiveRefusal;
        let id = -40_004;
        // (other tests may hold busy refusals of their own: only the wake is asserted)
        let base = crate::parlive::pool_releases() + 1_000_000;
        super::note_live_start_refusal(id, LiveRefusal::Busy { releases: base });
        super::rearm_woken_by_release(base);
        // the same releases as last seen: no wake; one more: wake, once
        assert!(!super::rearm_woken_by_release(base));
        assert!(super::rearm_woken_by_release(base + 1));
        assert!(!super::rearm_woken_by_release(base + 1));
        super::clear_live_start_refusal(id);
    }

    #[test]
    fn live_par_pressure_refusal_does_not_ask_for_more_par_buffer() {
        let err = crate::parchecker::RepairError::StreamingMemoryLimit {
            context: crate::parchecker::LIVE_STARTUP_PRESSURE,
            required_bytes: 40 * 1024 * 1024,
            limit_bytes: 16 * 1024 * 1024,
        };
        let msg = super::NzbgetRsQueueCoordinator::live_par_deferred_message(&err);
        assert!(msg.contains("memory pressure has lowered ParBuffer to 16 MB"), "{msg}");
        assert!(msg.contains("need 40 MB"), "{msg}");
        assert!(!msg.contains("set ParBuffer"), "{msg}");
    }

    #[test]
    fn live_par_memory_refusal_is_told_in_mb() {
        let err = crate::parchecker::RepairError::StreamingMemoryLimit {
            context: "bounded live PAR startup",
            required_bytes: 152_502_272,
            limit_bytes: 128 * 1024 * 1024,
        };
        let msg = super::NzbgetRsQueueCoordinator::live_par_deferred_message(&err);
        assert!(msg.contains("need 146 MB of ParBuffer"), "{msg}");
        assert!(msg.contains("128 MB is available"), "{msg}");
        assert!(msg.contains("set ParBuffer to 146 MB or more"), "{msg}");
        assert!(!msg.contains("bytes"), "{msg}");
        // a busy pool or a fixed cap is not a ParBuffer question
        let busy = crate::parchecker::RepairError::StreamingMemoryLimit {
            context: "shared live PAR reservation",
            required_bytes: 128 * 1024 * 1024,
            limit_bytes: 500 * 1024 * 1024,
        };
        let msg = super::NzbgetRsQueueCoordinator::live_par_deferred_message(&busy);
        assert!(!msg.contains("set ParBuffer"), "{msg}");
        assert!(msg.contains("shared live PAR reservation"), "{msg}");
    }

    #[test]
    fn downloaded_ranges_merge_adjacent_articles() {
        // a 7,315-article volume with two missing articles: three ranges
        let art = 739_786i64;
        let rows = (0..7315i64).map(|i| (i != 100 && i != 5000, i * art, art));
        let r = super::downloaded_ranges(rows);
        assert_eq!(r.len(), 3);
        assert_eq!(r[0], crate::parchecker::ByteRange::new(0, 100 * art));
        assert_eq!(r[1].offset, 101 * art);
        assert!(r.capacity() == r.len());
    }

    #[test]
    fn a_keep_on_an_unverified_backup_ends_unless_a_borrow_lands() {
        // soak r0012: kept on a `container` backup that never lent, 43 minutes of dead articles
        let (id, b) = (-5_220_101, -5_220_102);
        let t0 = 1_000_000;
        assert!(unverified_keep_open(id, b, t0, 0, false, false));
        assert!(unverified_keep_open(id, b, t0 + UNVERIFIED_KEEP_SECS - 1, 0, false, false));
        assert!(!unverified_keep_open(id, b, t0 + UNVERIFIED_KEEP_SECS, 0, false, false));
        // ended, a later keep waits afresh
        end_unverified_keep(id, b);
        assert!(unverified_keep_open(id, b, t0 + 3_600, 0, false, false));
        end_unverified_keep(id, b);
        // a borrowed article starts the wait again
        let (id, b) = (-5_220_103, -5_220_104);
        assert!(unverified_keep_open(id, b, t0, 0, false, false));
        assert!(unverified_keep_open(id, b, t0 + 50, 3, false, false));
        assert!(unverified_keep_open(id, b, t0 + 50 + UNVERIFIED_KEEP_SECS - 1, 3, false, false));
        assert!(!unverified_keep_open(id, b, t0 + 50 + UNVERIFIED_KEEP_SECS, 3, false, false));
        end_unverified_keep(id, b);
        // a borrow under way holds it while it lasts, up to its own bound; not from a backup gone
        let (id, b) = (-5_220_105, -5_220_106);
        assert!(unverified_keep_open(id, b, t0, 0, true, false));
        assert!(unverified_keep_open(id, b, t0 + UNVERIFIED_KEEP_BORROWING_SECS - 1, 0, true, false));
        assert!(unverified_keep_open(id, b, t0 + UNVERIFIED_KEEP_BORROWING_SECS + 30, 0, true, false));
        assert!(!unverified_keep_open(
            id,
            b,
            t0 + UNVERIFIED_KEEP_BORROWING_SECS + UNVERIFIED_KEEP_SECS,
            0,
            true,
            false
        ));
        end_unverified_keep(id, b);
        assert!(unverified_keep_open(id, b, t0, 0, true, true));
        assert!(!unverified_keep_open(id, b, t0 + UNVERIFIED_KEEP_SECS, 0, true, true));
        // leaving the queue forgets it
        forget_kept_for_borrowing(id);
        assert!(unverified_keep_open(id, b, t0 + 10_000, 0, false, false));
        forget_kept_for_borrowing(id);
    }

    #[test]
    fn keeping_for_borrowing_is_forgotten_when_the_download_leaves_the_queue() {
        let id = -5_220_005;
        assert!(note_kept_for_borrowing(id));
        assert!(!note_kept_for_borrowing(id)); // said once
        TOLD_CANNOT_LEND
            .lock()
            .unwrap()
            .get_or_insert_with(Default::default)
            .insert((id, 7));
        crate::postproc::forget_dead_volume_verdicts(id);
        assert!(!was_kept_for_borrowing(id));
        assert!(!TOLD_CANNOT_LEND.lock().unwrap().as_ref().is_some_and(|g| g.contains(&(id, 7))));
        assert!(note_kept_for_borrowing(id)); // a new stay in the queue says it again
        forget_kept_for_borrowing(id);
    }

    #[test]
    fn mark_kept_for_borrowing_does_not_suppress_keeping_log() {
        let id = -5_220_006;
        forget_kept_for_borrowing(id);
        mark_kept_for_borrowing(id);
        assert!(was_kept_for_borrowing(id));
        assert!(note_kept_for_borrowing(id));
        assert!(!note_kept_for_borrowing(id));
        clear_kept_for_borrowing(id);
        assert!(!was_kept_for_borrowing(id));
        assert!(note_kept_for_borrowing(id));
        forget_kept_for_borrowing(id);
    }

    #[test]
    fn lost_articles_an_alt_can_lend_keep_the_download() {
        use crate::donorkind::DonorKind::*;
        assert!(alt_covers_lost_articles(
            false, true, Borrowable, Borrowable, 952, false, false, true, false
        ));
        assert!(alt_covers_lost_articles(
            false, true, Unknown, Twin, 600, false, false, true, false
        ));
        // an encrypted store copy whose nzb password opens it lends like a plain one,
        // even unlabelled and before its borrow starts
        assert!(alt_covers_lost_articles(
            false, true, Borrowable, EncryptedBorrowable, 952, false, false, false, false
        ));
        // Mostly gone, no live borrowing, an unborrowable backup or download: fail over.
        assert!(!alt_covers_lost_articles(
            true, true, Borrowable, Borrowable, 952, false, false, true, false
        ));
        assert!(!alt_covers_lost_articles(
            false, false, Borrowable, Borrowable, 952, false, false, true, false
        ));
        assert!(!alt_covers_lost_articles(
            false,
            true,
            Borrowable,
            Unborrowable,
            952,
            false,
            false,
            true,
            false
        ));
        assert!(!alt_covers_lost_articles(
            false, true, Borrowable, Unknown, 952, false, false, true, false
        ));
        assert!(!alt_covers_lost_articles(
            false,
            true,
            Unborrowable,
            Borrowable,
            952,
            false,
            false,
            true,
            false
        ));
        assert!(!alt_covers_lost_articles(
            false, true, Borrowable, Borrowable, 499, false, false, true, false
        ));
        // A backup of unknown kind lends once a borrow from it is underway ...
        assert!(alt_covers_lost_articles(
            false, true, Unknown, Unknown, 952, true, false, true, false
        ));
        assert!(!alt_covers_lost_articles(
            false,
            true,
            Unknown,
            Unborrowable,
            952,
            true,
            false,
            true,
            false
        ));
        assert!(!alt_covers_lost_articles(
            true, true, Unknown, Unknown, 952, true, false, true, false
        ));
        // ... or while direct unpack runs if labelled an alt (no par2: the first dead volume
        // trips the failed-in-a-row check before it ends), also one a fleet found unborrowable
        // by range (its video compressed: zipfast restarts it near the frontier) until that
        // restart is refused (mismatched), but never when live borrowing is off.
        assert!(alt_covers_lost_articles(
            false, true, Borrowable, Unknown, 952, false, true, true, false
        ));
        assert!(alt_covers_lost_articles(
            false, true, Borrowable, Unborrowable, 952, false, true, true, false
        ));
        assert!(!alt_covers_lost_articles(
            false, true, Borrowable, Unborrowable, 952, false, true, true, true
        ));
        assert!(!alt_covers_lost_articles(
            false, true, Borrowable, Unborrowable, 952, false, true, false, false
        ));
        assert!(!alt_covers_lost_articles(
            false, false, Borrowable, Unknown, 952, false, true, true, false
        ));
        // Mostly gone while direct unpack runs: the backup feeds the rest of the extraction
        // instead of a failover starting it over, a borrowable or labelled backup alike.
        assert!(alt_covers_lost_articles(
            true, true, Borrowable, Unknown, 952, false, true, true, false
        ));
        assert!(alt_covers_lost_articles(
            true, true, Borrowable, Borrowable, 100, false, true, false, false
        ));
        assert!(alt_covers_lost_articles(
            false, true, Unknown, Borrowable, 0, false, true, false, false
        ));
        // ... but never from an unlabelled unborrowable or a mismatched backup (a compressed
        // one zipfast could not restart counts as mismatched), an unborrowable download, or
        // with live borrowing off.
        assert!(!alt_covers_lost_articles(
            true, true, Borrowable, Unborrowable, 100, false, true, false, false
        ));
        assert!(!alt_covers_lost_articles(
            true, true, Borrowable, Unborrowable, 100, false, true, true, true
        ));
        assert!(!alt_covers_lost_articles(
            true, true, Borrowable, Borrowable, 100, false, true, true, true
        ));
        assert!(!alt_covers_lost_articles(
            true, true, Unborrowable, Borrowable, 100, false, true, true, false
        ));
        assert!(!alt_covers_lost_articles(
            true, false, Borrowable, Borrowable, 100, false, true, true, false
        ));
        // An unlabelled backup (not classed the same video in another container) still
        // fails over while extracting.
        assert!(!alt_covers_lost_articles(
            false, true, Borrowable, Unknown, 952, false, true, false, false
        ));
        // A backup whose video the dead-volume borrow found to differ lends nothing, a
        // labelled alt with a borrow underway or a borrowable one included.
        assert!(!alt_covers_lost_articles(
            false, true, Borrowable, Unknown, 952, true, true, true, true
        ));
        assert!(!alt_covers_lost_articles(
            false, true, Borrowable, Borrowable, 952, false, false, true, true
        ));
    }

    #[test]
    fn dupe_mass_failure_thresholds() {
        assert!(!dupe_mass_failure(1000, 3));
        assert!(!dupe_mass_failure(1000, 19));
        assert!(dupe_mass_failure(1000, 20));
        assert!(!dupe_mass_failure(100_000, 500));
        assert!(dupe_mass_failure(100_000, 2000));
        assert!(!dupe_mass_failure(10, 5));
    }

    use super::*;

    #[test]
    fn a_copy_in_stream_repair_lets_other_copies_download_with_dupe_health() {
        use crate::queuesubsys_host::{HC_DUPE, HC_PARK};
        let lets = |post, stage, a: &str, b: &str, inter: &str, hc: i32| {
            repair_lets_other_copies_download(post, stage, (a.as_bytes(), 1), (b.as_bytes(), 2), || {
                (hc, inter.as_bytes().to_vec())
            })
        };
        let (a, b, inter) = ("/i/Rel.#1", "/i/Rel.#2", "/i");
        assert!(lets(true, PostStage::StreamRepairing, a, b, inter, HC_DUPE));
        assert!(lets(true, PostStage::StreamRepairing, a, b, inter, HC_PARK));
        // any other stage still holds them back, as does a health check without dupes ...
        assert!(!lets(true, PostStage::Unpacking, a, b, inter, HC_DUPE));
        assert!(!lets(false, PostStage::StreamRepairing, a, b, inter, HC_DUPE));
        assert!(!lets(
            true,
            PostStage::StreamRepairing,
            a,
            b,
            inter,
            crate::queuesubsys_host::HC_NONE
        ));
        // ... or folders not both under InterDir: shared (the same name, no InterDir), or
        // final folders that would both land files in the destination
        assert!(!lets(true, PostStage::StreamRepairing, "/d/Rel", "/d/Rel", "", HC_DUPE));
        assert!(!lets(true, PostStage::StreamRepairing, "/d/RelA", "/d/RelB", "", HC_DUPE));
        assert!(!lets(true, PostStage::StreamRepairing, a, "/d/RelB", inter, HC_DUPE));
    }

    #[test]
    fn test_queue_coordinator_helpers() {
        assert!(is_data_filename(b"Movie.2026.mkv"));
        assert!(is_data_filename(b"archive.r00"));
        assert!(is_data_filename(b"split.001"));
        assert!(!is_data_filename(b"checksum.par2"));

        assert!(is_side_file(b"release.NFO", b""));
        assert!(is_side_file(b"sample.srs", b""));
        assert!(is_side_file(b"extra.sfv", b".par2, .nzb"));
        assert!(!is_side_file(b"repair.par2", b".par2, .nfo"));

        let eval = eval_dead_download(0, 0, 250, 10, 45, true, 900, 20, 4, 15);
        assert_eq!(eval.dead_rate, 1);
        assert_eq!(eval.dead_run, 1);
        assert_eq!(eval.dead, 1);
        assert_eq!(eval.hopeless, 1);

        let names: &[&[u8]] = &[b"a.rar", b"b.rar", b"a.rar"];
        let sizes: &[i64] = &[100, 200, 300];
        let mut out = [0usize; 3];
        assert_eq!(find_dupe_file_indices(names, sizes, &mut out), 1);
        assert_eq!(out[0], 0);

        let (uniq, formatted) = format_donor_id_list(&[3, 1, 3, 2]);
        assert_eq!(uniq, vec![1, 2, 3]);
        assert_eq!(formatted, b"1, 2, 3");

        let mut d = NzbgetRsNzbMergeSplitCounters {
            file_count: 2,
            size: 100,
            min_time: 50,
            max_time: 60,
            ..Default::default()
        };
        let s = NzbgetRsNzbMergeSplitCounters {
            file_count: 3,
            size: 200,
            min_time: 40,
            max_time: 80,
            ..Default::default()
        };
        merge_counters(&mut d, &s);
        assert_eq!(
            (d.file_count, d.size, d.min_time, d.max_time),
            (5, 300, 40, 80)
        );
    }

    #[test]
    fn propagation_wait_disabled_test() {
        let now: i64 = 1_760_000_000;
        assert!(!is_propagation_wait(now, 0, now));
        assert!(!is_propagation_wait(now + 60, 0, now));
    }

    #[test]
    fn propagation_wait_test() {
        let now: i64 = 1_760_000_000;
        let delay: i32 = 15 * 60;

        // posted just now or within the delay: held back
        assert!(is_propagation_wait(now, delay, now));
        assert!(is_propagation_wait(now - 14 * 60, delay, now));
        assert!(is_propagation_wait(now - delay as i64, delay, now));

        // posted before the delay: downloadable
        assert!(!is_propagation_wait(now - delay as i64 - 1, delay, now));
        assert!(!is_propagation_wait(now - 3600, delay, now));
    }

    #[test]
    fn propagation_wait_per_file_test() {
        let now: i64 = 1_760_000_000;
        let delay: i32 = 15 * 60;
        let mkv_posted = now - 3600;
        let nfo_posted = now - 60;

        assert!(!is_propagation_wait(mkv_posted, delay, now));
        assert!(is_propagation_wait(nfo_posted, delay, now));
        assert!(!is_propagation_wait(
            nfo_posted,
            delay,
            nfo_posted + delay as i64 + 1
        ));
    }

    #[cfg(unix)]
    #[test]
    fn reset_hanging_downloads_uses_minimal_running_snapshot() {
        use std::ffi::{c_char, c_int, c_void};
        struct State {
            cancelled: Vec<usize>,
            saw_non_null_strs_on_running_snap: bool,
        }
        unsafe extern "C" fn cb(
            ctx: *mut c_void,
            op: c_int,
            a1: c_int,
            _a2: c_int,
            p1: usize,
            p2: usize,
            _s1: *const c_char,
            _s2: *const c_char,
            ints: *mut c_int,
            i64s: *mut i64,
            strs: *mut *const c_char,
        ) -> usize {
            let st = &mut *(ctx as *mut State);
            match op {
                1 => {
                    *ints.add(13) = 30; // article_timeout
                    *i64s = 1_000; // cur_time
                    0
                }
                20 => {
                    let f: unsafe extern "C" fn(*mut c_void, usize) = std::mem::transmute(p1);
                    f(p2 as *mut c_void, 0xDEAD);
                    0
                }
                50 => {
                    if a1 < 0 {
                        return 2;
                    }
                    if !strs.is_null() {
                        st.saw_non_null_strs_on_running_snap = true;
                    }
                    if a1 == 0 {
                        *ints = crate::queuesubsys_host::AD_RUNNING;
                        *i64s = 0x100;
                        *i64s.add(1) = 990; // fresh: not hanging
                        0xAD01
                    } else {
                        *ints = crate::queuesubsys_host::AD_RUNNING;
                        *i64s = 0x200;
                        *i64s.add(1) = 900; // stale > 30s: hanging
                        0xAD02
                    }
                }
                51 => {
                    if a1 == crate::queuesubsys_host::AD_ACT_CANCEL_HANGING {
                        st.cancelled.push(p1);
                    }
                    0
                }
                _ => 0,
            }
        }
        let mut st = State {
            cancelled: Vec::new(),
            saw_non_null_strs_on_running_snap: false,
        };
        let host = crate::queuesubsys_host::QueueSubsysHost::new_mock(
            &mut st as *mut State as *mut c_void,
            cb,
        );
        let coord = NzbgetRsQueueCoordinator::new();
        coord.reset_hanging_downloads(&host);
        assert!(!st.saw_non_null_strs_on_running_snap);
        assert_eq!(st.cancelled, vec![0xAD02]);
    }

    #[test]
    fn splice_cut_pick_matches_held_archive_stem_or_falls_back_to_video_set() {
        let pick = |held: &[&[u8]]| {
            let h: Vec<Vec<u8>> = held.iter().map(|s| s.to_vec()).collect();
            let mut ids = super::splice_cut_pick(
                [
                    (1, b"Show.part09.rar".as_slice(), 1_000_000),
                    (2, b"Show.part10.rar".as_slice(), 1_000_000),
                    (3, b"Subs.part01.rar".as_slice(), 500_000),
                ]
                .into_iter(),
                &h,
            );
            ids.sort();
            ids
        };
        assert_eq!(pick(&[b"/dl/Show.part08.rar"]), vec![1, 2]);
        assert_eq!(pick(&[b"/dl/a8f3e1d2"]), vec![1, 2]);
    }

    #[test]
    fn splice_covers_lost_articles_guards_unborrowable_extracting_primaries() {
        use crate::donorkind::DonorKind::*;
        assert!(super::splice_covers_lost_articles(
            true, true, Unborrowable, Borrowable, 50, true, false, false
        ));
        assert!(super::splice_covers_lost_articles(
            true, true, Unborrowable, Unknown, 1, true, true, false
        ));
        assert!(!super::splice_covers_lost_articles(
            true, true, Unborrowable, Borrowable, 0, true, false, false
        ));
        assert!(!super::splice_covers_lost_articles(
            true, false, Unborrowable, Borrowable, 50, true, false, false
        ));
        assert!(!super::splice_covers_lost_articles(
            false, true, Unborrowable, Borrowable, 50, true, false, false
        ));
        assert!(!super::splice_covers_lost_articles(
            true, true, Unborrowable, Borrowable, 50, false, false, false
        ));
        assert!(!super::splice_covers_lost_articles(
            true, true, Borrowable, Borrowable, 50, true, false, false
        ));
        assert!(!super::splice_covers_lost_articles(
            true, true, Unborrowable, Borrowable, 50, true, false, true
        ));
    }

    #[test]
    fn straggler_restart_skips_cut_splice_dead_run_or_known_missing() {
        assert!(!super::should_skip_straggler_restart(false, false, 0, false));
        assert!(!super::should_skip_straggler_restart(false, false, 3, false));
        assert!(super::should_skip_straggler_restart(true, false, 0, false));
        assert!(super::should_skip_straggler_restart(false, true, 0, false));
        assert!(super::should_skip_straggler_restart(false, false, 4, false));
        assert!(super::should_skip_straggler_restart(false, false, 0, true));
    }

    #[test]
    fn classify_straggler_action_covers_side_file_live_tail_and_extreme() {
        use super::StragglerAction as SA;
        assert_eq!(
            super::classify_straggler_action(
                5_000, false, true, 0, false, None, None, false, Some(3_000), Some(5_000), Some(20_000)
            ),
            SA::AbortSideFileTail
        );
        assert_eq!(
            super::classify_straggler_action(
                25_000, false, true, 1, false, None, None, false, Some(3_000), Some(5_000), Some(20_000)
            ),
            SA::None
        );
        assert_eq!(
            super::classify_straggler_action(
                3_000, false, false, 3, true, Some(2), Some(2), true, Some(3_000), Some(5_000), Some(20_000)
            ),
            SA::HedgeLiveWindow
        );
        assert_eq!(
            super::classify_straggler_action(
                3_000, false, false, 3, true, Some(3), Some(2), true, Some(3_000), Some(5_000), Some(20_000)
            ),
            SA::None
        );
        assert_eq!(
            super::classify_straggler_action(
                5_000, false, false, 1, false, None, None, false, Some(3_000), Some(5_000), Some(20_000)
            ),
            SA::HedgeTail
        );
        assert_eq!(
            super::classify_straggler_action(
                5_000, false, false, 1, true, None, None, false, Some(3_000), Some(5_000), Some(20_000)
            ),
            SA::None
        );
        assert_eq!(
            super::classify_straggler_action(
                20_000, false, false, 1, true, None, None, false, Some(3_000), Some(5_000), Some(20_000)
            ),
            SA::HedgeExtreme
        );
    }

    #[test]
    fn sequential_pick_blocks_only_lower_or_equal_inactive_nzb() {
        // Non-sequential never blocks via sequential gate
        assert!(!super::sequential_blocks_entry(1, true, Some(0), 0, false, true, -50));
        // When downloads are held under Sequential, only post-job extra_priority passes
        assert!(super::sequential_blocks_entry(0, true, None, 0, false, true, 0));
        assert!(super::sequential_blocks_entry(0, true, None, 0, true, false, 0));
        assert!(!super::sequential_blocks_entry(0, true, None, 0, true, true, 0));
        // While an NZB is actively downloading under Sequential, queued NZBs (even with
        // extra_priority par2 index files) wait unless higher priority or active post recovery
        assert!(!super::sequential_blocks_entry(0, false, None, 0, false, false, 0));
        assert!(!super::sequential_blocks_entry(0, false, Some(0), 2, false, false, 0));
        assert!(super::sequential_blocks_entry(0, false, Some(0), 0, false, false, 0));
        assert!(super::sequential_blocks_entry(0, false, Some(0), 0, false, true, 0));
        assert!(super::sequential_blocks_entry(0, false, Some(0), 0, false, false, -50));
        assert!(!super::sequential_blocks_entry(0, false, Some(0), 0, true, true, 0));
        assert!(!super::sequential_blocks_entry(0, false, Some(0), 0, false, false, 50));
    }

    #[test]
    fn paused_nzb_with_inflight_articles_does_not_block_sequential_queue() {
        let mk = |priority: i32, file_len: usize, paused_file_count: i32, active_downloads: i32| {
            super::PickEntry {
                ptr: crate::queuesubsys_host::NzbRef::NONE,
                priority,
                has_extra_priority: false,
                paused_file_count,
                active_downloads,
                has_post_info: false,
                index: 0,
                file_len,
                snap: std::cell::OnceCell::new(),
            }
        };
        // A paused NZB (all remaining files paused) with an in-flight article winding down
        // must not gate subsequent NZBs under PostStrategy=Sequential.
        let paused_active = mk(100, 1, 1, 1);
        let queued_b = mk(100, 3, 0, 0);
        assert_eq!(
            super::sequential_active_priority(0, &[paused_active, queued_b], true, &[], |_| false),
            None
        );

        // An unpaused NZB with active downloads still gates equal/lower-priority NZBs.
        let running_a = mk(100, 2, 1, 1);
        let queued_b2 = mk(100, 3, 0, 0);
        assert_eq!(
            super::sequential_active_priority(0, &[running_a, queued_b2], true, &[], |_| false),
            Some(100)
        );

        // Non-sequential never gates.
        let running_a2 = mk(100, 2, 0, 1);
        assert_eq!(
            super::sequential_active_priority(1, &[running_a2], true, &[], |_| false),
            None
        );
    }

    #[test]
    fn reload_clears_live_rearm_done_mark_so_checkpointed_jobs_resume() {
        let _guard = RELOAD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let id = -40_099;
        let configured = crate::parchecker::configured_live_pool_bytes();
        // Before reload, an active live PAR job has LIVE_REARMED marked with u32::MAX.
        super::LIVE_REARMED.lock().unwrap().insert(id, (1_000_000, u32::MAX));
        super::LIVE_REARM_TOLD.lock().unwrap().insert(id, 0);
        super::NEXT_LIVE_REARM_CHECK_MS.store(9_999_999, std::sync::atomic::Ordering::Relaxed);
        super::note_live_start_refusal(id, super::LiveRefusal::Permanent { configured });

        // Across reload, QueueCoordinator init/start clears the prior coordinator's re-arm state.
        super::reset_live_par_reload_state();

        assert!(!super::LIVE_REARMED.lock().unwrap().contains_key(&id));
        assert!(!super::LIVE_REARM_TOLD.lock().unwrap().contains_key(&id));
        assert_eq!(
            super::NEXT_LIVE_REARM_CHECK_MS.load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        assert_eq!(super::live_start_refusal(id), None);
        assert!(!crate::parchecker::live_refused_for_good(id));
    }

    #[test]
    fn should_probe_first_article_skips_clean_data_volumes() {
        assert!(super::should_probe_first_article(false, false, b"a8f7d6e5"));
        assert!(super::should_probe_first_article(false, true, b"Show.vol00+01.par2"));
        assert!(!super::should_probe_first_article(true, false, b"Show.part002.rar"));
        assert!(!super::should_probe_first_article(true, false, b"Show.nfo"));
        assert!(super::should_probe_first_article(true, true, b"Show.vol-02.par2"));
        assert!(super::should_probe_first_article(true, false, b"Show.vol-02.PAR2"));
    }

    /// Adds a download of two 2-article RAR volumes named `<base>.partNN.rar` to the queue.
    #[cfg(unix)]
    fn add_two_volume_download(
        host: &crate::queuesubsys_host::QueueSubsysHost,
        base: &str,
    ) -> (crate::queuesubsys_host::NzbRef, i32, Vec<FileRef>) {
        use crate::qnzb::{self, ParsedFile};
        use crate::qqueue;
        use crate::queuesubsys_host::NzbRef;
        use std::ffi::CString;

        let (hn, nzb_addr) = qqueue::new_nzb_handle();
        let nzb = NzbRef::from_addr(nzb_addr);
        qqueue::with_current_locked(|dq| unsafe {
            qqueue::queue_add_handle(dq, hn);
        });
        let nzb_id = host.nzb_snap(nzb, false).id;
        let parts = [1i32, 2i32];
        let sizes = [700_000i64, 700_000i64];
        let mut files = Vec::new();
        for vol in 1..=2 {
            let name = CString::new(format!("{base}.part0{vol}.rar")).unwrap();
            let m1 = CString::new(format!("<{base}{vol}a@example>")).unwrap();
            let m2 = CString::new(format!("<{base}{vol}b@example>")).unwrap();
            let msg_ids = [m1.as_ptr(), m2.as_ptr()];
            files.push(qnzb::add_parsed_file(
                nzb,
                &ParsedFile {
                    id: 0,
                    subject: name.as_ptr(),
                    filename: name.as_ptr(),
                    time: 0,
                    size: 1_400_000,
                    remaining_size: 1_400_000,
                    missed_size: 0,
                    total_articles: 2,
                    missed_articles: 0,
                    par_file: false,
                    groups: &[],
                    article_parts: &parts,
                    article_sizes: &sizes,
                    article_msg_ids: &msg_ids,
                },
            ));
        }
        (nzb, nzb_id, files)
    }

    #[cfg(unix)]
    #[test]
    fn paced_download_gives_its_connections_to_the_next_queued_download() {
        use crate::qqueue;
        use crate::queuesubsys_host::QueueSubsysHost;

        let _s = qqueue::tests::serial();
        qqueue::daemon_queue_init();
        let opts_guard = crate::options::test_options(&[c"WriteLog=none", c"LogBuffer=100"]);
        let host = QueueSubsysHost::active();
        let qc = super::NzbgetRsQueueCoordinator::new();
        let pick = |qc: &super::NzbgetRsQueueCoordinator| {
            host.with_locked_queue(|dq_ptr| {
                let opts = host.opts();
                qc.get_next_article(&host, &opts, dq_ptr)
                    .map(|(f, _)| f.nzb_ptr)
            })
        };

        let (nzb_a, id_a, files_a) = add_two_volume_download(&host, "PacedA");
        crate::liveorder::set_order(
            id_a,
            &[b"PacedA.part01.rar".to_vec(), b"PacedA.part02.rar".to_vec()],
        );
        // Unpack at 45 MB/s, the download 1.7 GB ahead of it: paced. Unpack reads part01.
        crate::liveorder::test_force_paced(id_a, 45.0 * 1048576.0, 1700 << 20);
        assert!(crate::liveorder::is_unpack_pacing(id_a));
        // The articles of part01 (the volume unpack reads, never passed over) are in flight.
        let set_vol1 = |status: i32| {
            for i in 0..2 {
                let art = host.article_at(files_a[0], i).ptr;
                host.article_edit(art, crate::qarticle::ArticleEdit::Status(status));
            }
        };
        set_vol1(crate::qarticle::AI_RUNNING);

        // 1. Alone in the queue, the paced download still gets articles of the volume ahead
        //    (paced as before: they sleep at unpack speed).
        assert_eq!(pick(&qc), Some(nzb_a));
        assert_eq!(crate::liveorder::unpack_rank(id_a), Some(0));
        assert!(!crate::liveorder::is_unpack_yielding(id_a));
        assert!(
            crate::liveorder::unpack_pace_delay(id_a, b"PacedA.part02.rar", 8 << 20)
                > std::time::Duration::from_millis(50)
        );

        // 2. A second queued download gets the connections; the paced one's articles in
        //    flight stop sleeping in their slots.
        let (nzb_b, _id_b, files_b) = add_two_volume_download(&host, "NextB");
        assert_eq!(pick(&qc), Some(nzb_b));
        assert!(crate::liveorder::is_unpack_yielding(id_a));
        assert_eq!(
            crate::liveorder::unpack_pace_delay(id_a, b"PacedA.part02.rar", 8 << 20),
            std::time::Duration::ZERO
        );
        assert!(crate::liveorder::unpack_pace_status(id_a).is_some_and(|s| s.yielding));

        // 2b. The other download's work runs out: the paced download is paced again at once.
        for i in 0..2 {
            for f in &files_b {
                let art = host.article_at(*f, i).ptr;
                host.article_edit(art, crate::qarticle::ArticleEdit::Status(crate::qarticle::AI_RUNNING));
            }
        }
        assert_eq!(pick(&qc), Some(nzb_a));
        assert!(!crate::liveorder::is_unpack_yielding(id_a));
        for i in 0..2 {
            for f in &files_b {
                let art = host.article_at(*f, i).ptr;
                host.article_edit(art, crate::qarticle::ArticleEdit::Status(crate::qarticle::AI_UNDEFINED));
            }
        }
        assert_eq!(pick(&qc), Some(nzb_b));

        // 3. The volume unpack is reading still goes to the paced download first.
        set_vol1(crate::qarticle::AI_UNDEFINED);
        assert_eq!(pick(&qc), Some(nzb_a));
        set_vol1(crate::qarticle::AI_RUNNING);

        // 4. UnpackPacing=no: queue order again, nothing passed over.
        crate::liveorder::test_set_pacing_off(true);
        let off_pick = pick(&qc);
        crate::liveorder::test_set_pacing_off(false);
        assert_eq!(off_pick, Some(nzb_a));

        crate::liveorder::clear(id_a);
        drop(opts_guard);
    }

    #[cfg(unix)]
    #[test]
    fn paced_download_falls_back_under_sequential_when_replacement_desired_server_is_excluded() {
        use crate::qnzb;
        use crate::qqueue;
        use crate::queuesubsys_host::QueueSubsysHost;

        let _s = qqueue::tests::serial();
        qqueue::daemon_queue_init();
        let opts_guard = crate::options::test_options(&[
            c"WriteLog=none",
            c"LogBuffer=100",
            c"PostStrategy=sequential",
        ]);
        let host = QueueSubsysHost::active();
        let qc = super::NzbgetRsQueueCoordinator::new();

        let (nzb_a, id_a, files_a) = add_two_volume_download(&host, "PacedSeqA");
        crate::liveorder::set_order(
            id_a,
            &[
                b"PacedSeqA.part01.rar".to_vec(),
                b"PacedSeqA.part02.rar".to_vec(),
            ],
        );
        crate::liveorder::test_force_paced(id_a, 45.0 * 1048576.0, 1700 << 20);
        for i in 0..2 {
            let art = host.article_at(files_a[0], i).ptr;
            host.article_edit(art, crate::qarticle::ArticleEdit::Status(crate::qarticle::AI_RUNNING));
        }
        // Even with ActiveDownloads > 0 under PostStrategy=sequential, a paced download
        // yields spare connections to the next queued download.
        qnzb::set_int(nzb_a, qnzb::NzbInt::ActiveDownloads, 1);

        let (nzb_b, _id_b, _files_b) = add_two_volume_download(&host, "BlockedDesiredB");

        let (picked_first, fallback_first, yielded_first) = host.with_locked_queue(|dq_ptr| {
            let opts = host.opts();
            let mut yielded = Vec::new();
            let (p, fb) = qc.pick_next_article(&host, &opts, dq_ptr, &[], &mut yielded);
            (p.map(|(f, _)| f.nzb_ptr), fb, yielded)
        });
        assert_eq!(picked_first, Some(nzb_b));
        assert!(!fallback_first);
        assert_eq!(yielded_first, vec![(id_a, nzb_a)]);
        // Coordinator gets conn_ptr == 0 for BlockedDesiredB's desired_server_id, so
        // apply_pick_yield has NOT been called yet and PacedSeqA stays paced.
        assert!(!crate::liveorder::is_unpack_yielding(id_a));

        // Retrying the same pass with BlockedDesiredB excluded skips it and falls back
        // to PacedSeqA while keeping PacedSeqA paced (not unpaced via note_unpack_yield).
        let blocked = [nzb_b];
        let (picked_retry, fallback_retry, yielded_retry) = host.with_locked_queue(|dq_ptr| {
            let opts = host.opts();
            let mut yielded = Vec::new();
            let (p, fb) = qc.pick_next_article(&host, &opts, dq_ptr, &blocked, &mut yielded);
            (p.map(|(f, _)| f.nzb_ptr), fb, yielded)
        });
        assert_eq!(picked_retry, Some(nzb_a));
        assert!(fallback_retry);
        super::apply_pick_yield(nzb_a, fallback_retry, &yielded_retry);
        assert!(!crate::liveorder::is_unpack_yielding(id_a));
        assert!(
            crate::liveorder::unpack_pace_delay(id_a, b"PacedSeqA.part02.rar", 8 << 20)
                > std::time::Duration::from_millis(50)
        );

        crate::liveorder::clear(id_a);
        drop(opts_guard);
    }

    #[cfg(unix)]
    #[test]
    fn waiting_stragglers_are_hedged_after_floor_and_guarded_against_races() {
        use crate::articledl::NzbgetRsArticleDownloader;
        use crate::qnzb::{self, MessageRange, ParsedFile};
        use crate::qqueue;
        use crate::queuesubsys_host::{NzbRef, QueueSubsysHost, AD_RUNNING};
        use std::sync::atomic::Ordering;
        use std::sync::Arc;

        let _s = qqueue::tests::serial();
        qqueue::daemon_queue_init();
        let opts_guard = crate::options::test_options(&[c"WriteLog=none", c"LogBuffer=100"]);
        let host = QueueSubsysHost::active();
        let qc = super::NzbgetRsQueueCoordinator::new();

        let (hn, nzb_addr) = qqueue::new_nzb_handle();
        let nzb = NzbRef::from_addr(nzb_addr);
        qqueue::with_current_locked(|dq| unsafe {
            qqueue::queue_add_handle(dq, hn);
        });
        let nzb_id = host.nzb_snap(nzb, false).id;

        let parts = [1i32, 2i32];
        let sizes = [700_000i64, 700_000i64];
        let msg_ids_1 = [c"<p1a1@example>".as_ptr(), c"<p1a2@example>".as_ptr()];
        let msg_ids_2 = [c"<p2a1@example>".as_ptr(), c"<p2a2@example>".as_ptr()];
        let file1 = qnzb::add_parsed_file(
            nzb,
            &ParsedFile {
                id: 0,
                subject: c"Show.part01.rar".as_ptr(),
                filename: c"Show.part01.rar".as_ptr(),
                time: 0,
                size: 1_400_000,
                remaining_size: 1_400_000,
                missed_size: 0,
                total_articles: 2,
                missed_articles: 0,
                par_file: false,
                groups: &[],
                article_parts: &parts,
                article_sizes: &sizes,
                article_msg_ids: &msg_ids_1,
            },
        );
        let _file2 = qnzb::add_parsed_file(
            nzb,
            &ParsedFile {
                id: 0,
                subject: c"Show.part02.rar".as_ptr(),
                filename: c"Show.part02.rar".as_ptr(),
                time: 0,
                size: 1_400_000,
                remaining_size: 1_400_000,
                missed_size: 0,
                total_articles: 2,
                missed_articles: 0,
                par_file: false,
                groups: &[],
                article_parts: &parts,
                article_sizes: &sizes,
                article_msg_ids: &msg_ids_2,
            },
        );
        let art0 = host.article_at(file1, 0).ptr;
        let art1 = host.article_at(file1, 1).ptr;

        crate::liveorder::set_order(
            nzb_id,
            &[b"Show.part01.rar".to_vec(), b"Show.part02.rar".to_vec()],
        );

        let now = 50_000u64;
        let min_wait = crate::liveorder::WAITING_HEDGE_MIN_MS;
        let new_ad = |art_ptr: usize, name: &[u8]| {
            Arc::new(NzbgetRsArticleDownloader::new_for_queue(
                file1,
                art_ptr,
                false,
                false,
                0,
                name.to_vec(),
            ))
        };

        // 1. AD_WAITING under WAITING_HEDGE_MIN_MS is skipped even when live_after is lower (3s).
        let ad_short = new_ad(art0, b"Show/Show.part01.rar [1/2]");
        ad_short.test_mark_waiting(now - (min_wait - 1));
        qc.active_downloads.lock().unwrap().push(ad_short.clone());
        qc.restart_stragglers_inner(&host, now, 3_000, Some(3_000), Some(5_000), Some(20_000), Some(100));
        assert!(!ad_short.stopped.load(Ordering::SeqCst));
        assert!(!crate::liveorder::has_straggler_hedge(nzb_id, art0));

        // 2. AD_WAITING with waiting_since_ms == None (e.g. backoff outside fetch_shared) is skipped.
        ad_short.test_mark_waiting(now - min_wait - 5_000);
        ad_short.test_clear_waiting();
        assert_eq!(ad_short.waiting_since_ms(), None);
        qc.restart_stragglers_inner(&host, now, 3_000, Some(3_000), Some(5_000), Some(20_000), Some(100));
        assert!(!ad_short.stopped.load(Ordering::SeqCst));
        assert!(!crate::liveorder::has_straggler_hedge(nzb_id, art0));
        qc.active_downloads.lock().unwrap().clear();

        // 3. Live-window AD_WAITING past WAITING_HEDGE_MIN_MS is hedged, leaves hedged_skip_servers
        //    empty (active_server is None), logs waiting wording, and respects MAX_RESTARTS.
        for attempt in 0..crate::liveorder::MAX_RESTARTS {
            let ad = new_ad(art0, b"Show/Show.part01.rar [1/2]");
            ad.test_mark_waiting(now - min_wait);
            qc.active_downloads.lock().unwrap().push(ad.clone());
            qc.restart_stragglers_inner(&host, now, 3_000, Some(3_000), Some(5_000), Some(20_000), Some(100));
            assert!(
                ad.stopped.load(Ordering::SeqCst),
                "waiting hedge attempt {attempt} should restart"
            );
            assert!(crate::liveorder::has_straggler_hedge(nzb_id, art0));
            assert!(
                crate::liveorder::hedged_skip_servers(nzb_id, art0).is_empty(),
                "hedging from AD_WAITING must not blame any server"
            );
            qc.active_downloads.lock().unwrap().clear();
        }
        let msgs = qnzb::cached_messages(nzb, MessageRange::Last(10));
        assert!(
            msgs.iter().any(|m| {
                m.text.to_bytes()
                    == b"Asking again for Show/Show.part01.rar [1/2]: waiting 5.0 s for connection where articles take 0.1 s (and the live extraction will wait for it)"
            }),
            "expected waiting hedge message, got: {:?}",
            msgs.iter().map(|m| m.text.to_string_lossy()).collect::<Vec<_>>()
        );

        // Next attempt exceeds MAX_RESTARTS and must not restart again.
        let ad_over = new_ad(art0, b"Show/Show.part01.rar [1/2]");
        ad_over.test_mark_waiting(now - min_wait - 10_000);
        qc.active_downloads.lock().unwrap().push(ad_over.clone());
        qc.restart_stragglers_inner(&host, now, 3_000, Some(3_000), Some(5_000), Some(20_000), Some(100));
        assert!(
            !ad_over.stopped.load(Ordering::SeqCst),
            "must respect MAX_RESTARTS for AD_WAITING hedges"
        );
        qc.active_downloads.lock().unwrap().clear();

        // 4. If AD_WAITING transitions to AD_RUNNING just before restart (connection acquired),
        //    the race guard skips cancelling and does not consume a hedge restart.
        let ad_race = new_ad(art1, b"Show/Show.part01.rar [2/2]");
        ad_race.test_mark_waiting(now - min_wait - 1_000);
        qc.active_downloads.lock().unwrap().push(ad_race.clone());
        super::STRAGGLER_BEFORE_RESTART_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(|ad| {
                ad.test_mark_running();
            }));
        });
        qc.restart_stragglers_inner(&host, now, 3_000, Some(3_000), Some(5_000), Some(20_000), Some(100));
        super::STRAGGLER_BEFORE_RESTART_HOOK.with(|slot| {
            *slot.borrow_mut() = None;
        });
        assert!(
            !ad_race.stopped.load(Ordering::SeqCst),
            "must not cancel an AD_WAITING download that just transitioned to AD_RUNNING"
        );
        assert_eq!(ad_race.status(), AD_RUNNING);
        assert!(
            !crate::liveorder::has_straggler_hedge(nzb_id, art1),
            "must not record a hedge restart when transition race aborts the hedge"
        );

        qc.active_downloads.lock().unwrap().clear();
        crate::liveorder::clear(nzb_id);
        crate::options::release_options(opts_guard);
        qqueue::with_current_locked(|dq| {
            while qqueue::queue_len(dq) > 0 {
                qqueue::queue_remove(dq, qqueue::queue_at(dq, 0));
            }
        });
        qqueue::daemon_queue_final();
    }

    #[cfg(unix)]
    #[test]
    fn delete_file_info_clears_hedges_on_last_file_without_post_remove_nzb_read() {
        use crate::qnzb::{self, ParsedFile};
        use crate::qqueue;
        use crate::queuesubsys_host::{NzbRef, QueueSubsysHost};

        let _s = qqueue::tests::serial();
        qqueue::daemon_queue_init();
        let opts_guard = crate::options::test_options(&[c"WriteLog=none", c"LogBuffer=100"]);
        let host = QueueSubsysHost::active();
        let qc = super::NzbgetRsQueueCoordinator::new();

        let (hn, nzb_addr) = qqueue::new_nzb_handle();
        let nzb = NzbRef::from_addr(nzb_addr);
        qqueue::with_current_locked(|dq| unsafe {
            qqueue::queue_add_handle(dq, hn);
        });
        let nzb_id = host.nzb_snap(nzb, false).id;

        let parts = [1i32];
        let sizes = [100_000i64];
        let msg_ids_1 = [c"<dfi1@example>".as_ptr()];
        let msg_ids_2 = [c"<dfi2@example>".as_ptr()];
        let mk_file = |name: &std::ffi::CStr, msg_ids: &[*const std::ffi::c_char]| {
            qnzb::add_parsed_file(
                nzb,
                &ParsedFile {
                    id: 0,
                    subject: name.as_ptr(),
                    filename: name.as_ptr(),
                    time: 0,
                    size: 100_000,
                    remaining_size: 100_000,
                    missed_size: 0,
                    total_articles: 1,
                    missed_articles: 0,
                    par_file: false,
                    groups: &[],
                    article_parts: &parts,
                    article_sizes: &sizes,
                    article_msg_ids: msg_ids,
                },
            )
        };
        let file1 = mk_file(c"Show.part01.rar", &msg_ids_1);
        let file2 = mk_file(c"Show.part02.rar", &msg_ids_2);
        let art1 = host.article_at(file1, 0).ptr;
        let art2 = host.article_at(file2, 0).ptr;
        assert!(crate::liveorder::note_straggler_restart(nzb_id, art1, Some(0)));
        assert!(crate::liveorder::note_straggler_restart(nzb_id, art2, Some(0)));

        // Removing the first of two files keeps the collection's remaining hedges intact.
        qqueue::with_current_locked(|dq| {
            qc.delete_file_info(&host, dq, file1, false);
        });
        assert!(crate::liveorder::has_straggler_hedge(nzb_id, art2));

        // Removing the last file clears the collection's hedges using the pre-removal count.
        qqueue::with_current_locked(|dq| {
            qc.delete_file_info(&host, dq, file2, false);
        });
        assert!(!crate::liveorder::has_straggler_hedge(nzb_id, art1));
        assert!(!crate::liveorder::has_straggler_hedge(nzb_id, art2));

        crate::options::release_options(opts_guard);
        qqueue::with_current_locked(|dq| {
            while qqueue::queue_len(dq) > 0 {
                qqueue::queue_remove(dq, qqueue::queue_at(dq, 0));
            }
        });
        qqueue::daemon_queue_final();
    }

    #[cfg(unix)]
    #[test]
    fn article_completed_records_duration_from_ad_finished() {
        use crate::articledl::NzbgetRsArticleDownloader;
        use crate::qnzb::{self, ParsedFile};
        use crate::qqueue;
        use crate::queuesubsys_host::{AD_FINISHED, NzbRef, QueueSubsysHost};
        use std::sync::Arc;

        let _s = qqueue::tests::serial();
        qqueue::daemon_queue_init();
        let opts_guard = crate::options::test_options(&[c"WriteLog=none", c"LogBuffer=100"]);
        let host = QueueSubsysHost::active();
        let qc = Arc::new(super::NzbgetRsQueueCoordinator::new());
        crate::ffi::set_active_queue_coord(Some(Arc::downgrade(&qc)));
        struct ClearActiveQc;
        impl Drop for ClearActiveQc {
            fn drop(&mut self) {
                crate::ffi::set_active_queue_coord(None);
            }
        }
        let _clear_qc = ClearActiveQc;

        let (hn, nzb_addr) = qqueue::new_nzb_handle();
        let nzb = NzbRef::from_addr(nzb_addr);
        qqueue::with_current_locked(|dq| unsafe {
            qqueue::queue_add_handle(dq, hn);
        });

        let parts: Vec<i32> = (1..=17).collect();
        let sizes = [100_000i64; 17];
        let cids: Vec<std::ffi::CString> = (0..17)
            .map(|i| std::ffi::CString::new(format!("<dur{i}@example>")).unwrap())
            .collect();
        let msg_ids: Vec<*const std::ffi::c_char> = cids.iter().map(|c| c.as_ptr()).collect();
        let file1 = qnzb::add_parsed_file(
            nzb,
            &ParsedFile {
                id: 0,
                subject: c"Dur.part01.rar".as_ptr(),
                filename: c"Dur.part01.rar".as_ptr(),
                time: 0,
                size: 1_700_000,
                remaining_size: 1_700_000,
                missed_size: 0,
                total_articles: 17,
                missed_articles: 0,
                par_file: false,
                groups: &[],
                article_parts: &parts,
                article_sizes: &sizes,
                article_msg_ids: &msg_ids,
            },
        );

        let before = crate::liveorder::duration_sample_count();
        for i in 0..16usize {
            let art_ptr = host.article_at(file1, i).ptr;
            let ad = Arc::new(NzbgetRsArticleDownloader::new_for_queue(
                file1,
                art_ptr,
                false,
                false,
                0,
                format!("Dur/Dur.part01.rar [{}/17]", i + 1).into_bytes(),
            ));
            ad.test_mark_attempt_running(0);
            ad.test_set_status(AD_FINISHED, false);
            qc.active_downloads.lock().unwrap().push(ad.clone());
            qc.on_article_finished(&ad, &host);
        }
        let after = crate::liveorder::duration_sample_count();
        assert!(
            after >= before + 16,
            "expected at least 16 duration samples from AD_FINISHED articles (before={before}, after={after})"
        );
        assert!(crate::liveorder::median_ms().is_some());

        qc.active_downloads.lock().unwrap().clear();
        crate::options::release_options(opts_guard);
        qqueue::with_current_locked(|dq| {
            while qqueue::queue_len(dq) > 0 {
                qqueue::queue_remove(dq, qqueue::queue_at(dq, 0));
            }
        });
        qqueue::daemon_queue_final();
    }
}

/// Stores the share of a download's tried articles that arrived as the health it
/// was judged on ([`crate::dupecoord::PROJECTED_PARAM`]): its own Health counts
/// every untried article as good.
#[cfg(unix)]
fn set_projected_from_tried(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb: &crate::queuesubsys_host::NzbSnap,
) {
    let projected =
        crate::dupecoord::arrived_percent(nzb.current_success_articles, nzb.current_failed_articles);
    host.nzb_set_param(
        nzb.ptr,
        crate::dupecoord::PROJECTED_PARAM,
        Some(format!("{projected:.1}").as_bytes()),
    );
}
