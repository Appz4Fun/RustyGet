//! End-to-end Rust implementation of `ParChecker` (`daemon/postprocess/ParChecker.cpp`)
//! and live repair-while-downloading powered by `par-rs`.
//!
//! Consolidates:
//! 1. Live streaming repair (`par_rs::streaming::StreamingParSession`) during NNTP download,
//!    with IFSC slice verification, zero-reread syndrome folding, selective `.vol` unpausing,
//!    early cutover (`repair_available_targets_now`), and live `DirectUnpack` splicing
//!    (`try_splice_live_slice`).
//! 2. Pure-memory streaming slice assembly (`par_rs::stream::{StreamingSliceAssembler, SyndromeBank}`).
//! 3. Post-download verification, escalation (more volumes, split fragments, extra/dupe files,
//!    twin sets), and Reed-Solomon repair (`par_rs::repairer::Par2Repairer`).

use crate::parlive::{
    download_writes, reserve_control, resources, ControlLease, SessionBudgetLease,
    SessionGeneration, WriteCoordinator,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

#[cfg(test)]
mod live_capture_tests;
mod live_checkpoint;
#[cfg(test)]
mod live_lifecycle_tests;
#[cfg(test)]
mod live_trust_tests;
pub(crate) use live_checkpoint::{
    streaming_checkpoint_consumed, streaming_checkpoint_discard, streaming_checkpoints_rearm,
    streaming_has_checkpoint, streaming_sessions_checkpoint_all, streaming_sessions_running,
};
#[cfg(test)]
pub(crate) use live_checkpoint::{streaming_session_checkpoint_one_for_test, with_test_queue_dir};
mod live_metrics;
pub(crate) mod live_namespace;
#[cfg(test)]
use live_metrics::streaming_session_metrics;

pub use par_rs::damage::{
    blocks_touched, compute_holes, normalize_ranges, par_cannot_cover, presumed_valid_blocks,
    project_par_damage, quick_verify, range_covered, verify_partial_file, verify_success_file_crc,
    ByteRange, DownloadStatus, FileDamage, NoDiskAccess, QuickVerdict, RangeReader,
    Segment as ParSegment,
};
pub use par_rs::filenames::{
    ascii_lower, calc_completed_volume_blocks, calc_queued_volume_blocks, find_main_pars,
    find_main_pars_in_dir, parse_par_filename, pick_twin_volume, same_par_collection,
    select_more_pars, volume_blocks_bytes, volume_filename, volume_number_width, volume_range,
    ParName,
};
pub use par_rs::packet::{
    load_par2_bytes, load_par2_collection, load_par2_file, FileDescPacket, FileId, IfscPacket,
    MainPacket, PacketSet, RecoverySliceRef, ScanOptions, SetId, SliceChecksum,
};
pub use par_rs::renamer::{
    direct_par_name, is_split_fragment, maybe_split_fragment, ParRenamer, RenamerEvent,
    RenamerOptions, RenamerReport,
};
pub use par_rs::repairer::{
    BackupPolicy, FileStatus, Level as ParLogLevel, NullObserver, Par2Repairer, QuickInfo,
    QuickVerifier, RepairError, RepairObserver, RepairOptions, RepairResult, SourceFileState,
    Stage as ParStage, VerifyResult,
};
pub use par_rs::stream::{
    FileLayout, SliceState as StreamSliceState, StreamEvent, StreamStatus, StreamingSliceAssembler,
    SyndromeBank,
};
pub use par_rs::streaming::{
    ArticleOutcome, EarlyRepairReport, LiveIoStats, LiveRepairProgress, LiveRepairStep,
    LiveStatus, QueuedVolume, SessionOptions,
    SliceEvent, SliceState, StreamingParSession, UnpauseAction, VolumeStatus,
};
pub use par_rs::twin::{
    block_size as twin_block_size, block_size_of_set, compare_twin_par2_data, compare_twin_sets,
    fingerprint as twin_fingerprint, name_mapping as twin_name_mapping, par2_set as twin_par2_set,
    sigs_of_set, FileSig, TwinRelation,
};
pub use par_rs::Kernel;

pub const PAR_STAGE_LOADING_PARS: i32 = 0;
pub const PAR_STAGE_VERIFYING_SOURCES: i32 = 1;
pub const PAR_STAGE_REPAIRING: i32 = 2;
pub const PAR_STAGE_VERIFYING_REPAIRED: i32 = 3;

/// The outcome of a par2 verify or repair, with par2cmdline's exit-code meanings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParResult {
    Success,
    RepairPossible,
    RepairNotPossible,
    InvalidArgs,
    InsufficientCriticalData,
    RepairFailed,
    FileIoError,
    LogicError,
    MemoryError,
}

impl ParResult {
    /// par2cmdline's exit code for this outcome, as the debug log prints it.
    pub const fn code(self) -> i32 {
        match self {
            Self::Success => 0,
            Self::RepairPossible => 1,
            Self::RepairNotPossible => 2,
            Self::InvalidArgs => 3,
            Self::InsufficientCriticalData => 4,
            Self::RepairFailed => 5,
            Self::FileIoError => 6,
            Self::LogicError => 7,
            Self::MemoryError => 8,
        }
    }

    /// par2cmdline's description of this outcome.
    pub const fn message(self) -> &'static str {
        match self {
            Self::Success => "OK",
            Self::RepairPossible => {
                "data files are damaged and there is enough recovery data available to repair them"
            }
            Self::RepairNotPossible => "data files are damaged and there is insufficient recovery data available to be able to repair them",
            Self::InvalidArgs => "there was something wrong with the command line arguments",
            Self::InsufficientCriticalData => "the PAR2 files did not contain sufficient information about the data files to be able to verify them",
            Self::RepairFailed => "repair completed but the data files still appear to be damaged",
            Self::FileIoError => "an error occurred when accessing files",
            Self::LogicError => "internal error occurred",
            Self::MemoryError => "out of memory",
        }
    }
}

impl std::fmt::Display for ParResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

/// Loads a `.par2` index file and any sibling volumes of the same collection in its directory
/// into a [`PacketSet`].
pub fn load_par2_set(main_path: &Path) -> Result<PacketSet, RepairError> {
    let (set, _files) =
        load_par2_collection(main_path, ScanOptions::METADATA).map_err(|source| {
            RepairError::Io {
                context: format!("loading par2 collection of {}", main_path.display()),
                source,
            }
        })?;
    Ok(set)
}

/// Loads a `.par2` packet set directly from in-memory bytes.
pub fn load_par2_set_bytes(bytes: &[u8]) -> Result<PacketSet, std::io::Error> {
    load_par2_bytes(bytes, ScanOptions::METADATA)
}

// =============================================================================================
// 1. Live Streaming Repair Session Registry (`StreamingParSession`)
// =============================================================================================

struct ActiveStreamingSession {
    session: StreamingParSession,
    /// Why bytes written before this session are read back from disk, if they are: it did
    /// not resume from a shutdown checkpoint (none was written, or it was refused). Named
    /// in the seeding and read-back lines.
    resume_note: Mutex<Option<String>>,
    generation: SessionGeneration,
    writers: Arc<WriteCoordinator>,
    operation: Mutex<()>,
    articles: Mutex<DeferredArticles>,
    /// Grows when free ParBuffer is lent to queued snapshots (`lend_memory`).
    article_byte_limit: AtomicU64,
    /// ParBuffer lent to RAM staging and queued snapshots, at most half of
    /// the pool; returned with the session's budget.
    lent_memory: AtomicU64,
    pending_unpause_ids: Mutex<Vec<u64>>,
    /// A back-fill thread is re-reading verified slices for new slots.
    backfill_running: AtomicBool,
    /// After a back-fill that left slices out (verified from RAM, not on
    /// disk yet), no new one starts before this time.
    backfill_retry_at: Mutex<Option<std::time::Instant>>,
    /// When syndrome slot capacity was last raised, so multi-GB background
    /// back-fills wait briefly for bursts of damage or recovery arrivals.
    last_slot_growth: Mutex<Option<std::time::Instant>>,
    /// Recovery blocks of registered volumes that have not arrived yet: the
    /// most recovery a damaged block can still get, so growth never charges
    /// ParBuffer for slots no block could fill.
    queued_blocks: Mutex<HashMap<u64, u64>>,
    /// Queued recovery volumes that fill none of the slots planned up front
    /// ([`beyond_plan_volumes`]): fetching one adds slots after slices verified, and those
    /// are back-filled from disk. See [`ActiveStreamingSession::release_held_volumes`].
    beyond_plan: HashSet<u64>,
    /// The paused ones among them (queue id, blocks), kept out of the volume selector's
    /// reach (registered as not paused) and out of `queued_blocks` while the planned
    /// volumes may still cover the damage.
    held_volumes: Mutex<HashMap<u64, i32>>,
    /// When the selector last started to fall short of recovery blocks with volumes held.
    shortfall_since: Mutex<Option<std::time::Instant>>,
    /// The held volumes were given back; none is held any more.
    held_released: AtomicBool,
    /// Slot cap last written to the log, so growth is not logged per block.
    logged_slots: AtomicUsize,
    file_lengths: HashMap<FileId, u64>,
    target_names: HashMap<FileId, PathBuf>,
    base_dir: PathBuf,
    par_name: Mutex<Vec<u8>>,
    catchup_source_bytes: AtomicU64,
    /// Bytes read back from disk already handed to the job's repair record.
    read_back_taken: AtomicU64,
    metrics: live_metrics::LiveMetricCounters,
    last_error: Mutex<Option<String>>,
    warning_reported: AtomicBool,
    /// Distinct refusal reasons with counts (bounded), so the log says why
    /// captures failed, not only the first failure.
    refusals: Mutex<Vec<(String, u64)>>,
    stop_logged: AtomicBool,
    /// Staging took part of the snapshot queue's loan (`shift_snapshot_loan_to_staging`);
    /// logged once.
    staging_shift_logged: AtomicBool,
    /// Where each file's bytes are written and the articles that wait for theirs to get
    /// there; see [`CommittedSources`].
    committed: Mutex<CommittedSources>,
    /// Rises with every step a live repair helper takes before par-rs's repair call (the
    /// cache fence passed, a target opened, an article folded by the drain), so a helper
    /// that is busy admitting its repair is not taken for a stuck one.
    admission_progress: AtomicU64,
    /// The par2 file each queue file resolved to (by name, 16k hash or the namespace), so a
    /// repair target still under another (obfuscated) name is admitted by its queue id.
    queue_bindings: Mutex<HashMap<i32, FileId>>,
    /// Direct renames of completed files this session followed (each under the target
    /// naming lock): their count, and each queue file's latest name and path (at most one
    /// entry per queue file, 65536 in all). A completion or repair captured under the queue
    /// lock before a rename reads them under the same lock, so it never acts on the name
    /// the file had.
    renames: AtomicU64,
    renamed: Mutex<HashMap<i32, (Vec<u8>, PathBuf)>>,
    /// 16k hashes several par2 files share: a first article never binds by one of them.
    shared_hash16k: HashSet<[u8; 16]>,
    /// The whole-file read at repair end was put back (`set_trust_verified_slices(false)`):
    /// a write into a target could not be vouched for. See [`ActiveStreamingSession::distrust`].
    trust_revoked: AtomicBool,
    /// Recovery volumes being written, by queue file id: their bytes as written, so the
    /// completed volume is absorbed from RAM (`on_recovery_volume_bytes`), not read back.
    recovery_tees: Mutex<HashMap<i32, RecoveryTee>>,
    /// Bytes reached a target file since staged slices were last completed: par-rs may now
    /// finish a slice a RAM-only article completed whose committed part was not readable yet
    /// (`complete_staged_slices`, M6f: reads only those committed gaps).
    staged_due: AtomicBool,
    /// Bytes held in RAM for recovery slots that wait for a back-fill (file, offset, run),
    /// and their total; see [`ActiveStreamingSession::backfill_held`].
    held_backfill: Mutex<(Vec<(FileId, u64, Vec<u8>)>, u64)>,
    /// par2 files whose download completed: nothing writes into them any more. A slice
    /// decode-ahead rebuilds in one of them needs no second look ([`Self::recheck_rebuilt`]).
    completed_sources: Mutex<HashSet<FileId>>,
    /// Completed queue files live PAR could not match to a par2 file (an obfuscated name whose
    /// first article was lost, so no 16k hash binds it): nothing of them was read. A borrowed
    /// write that puts the first article back binds such a file by its 16k hash on disk and
    /// replays it then ([`Self::adopt_unbound`]), instead of stopping live PAR.
    unbound_completed: Mutex<Vec<UnboundCompletion>>,
    /// Slices decode-ahead rebuilt (file, offset, length) while their file was still being
    /// written: re-verified once the file completes, see [`Self::hand_over_rebuilt`].
    rebuilt_recheck: Mutex<Vec<(FileId, u64, u64)>>,
    /// par2 files with a slice decode-ahead rebuilt: verified now, but the download counts
    /// their lost articles, so the repair as the download ends still takes them and
    /// certifies them (see [`streaming_session_download_end_targets`]).
    rebuilt_files: Mutex<HashSet<FileId>>,
    /// The set lists files outside its recovery set: live PAR never verifies those.
    non_recoverable: bool,
    /// Every file of the set as post-processing first found it fully verified (see
    /// [`streaming_session_verified_cover`]): a later change to one ends the trust.
    cover_seal: Mutex<Option<Vec<(FileId, crate::parlive::FileStamp)>>>,
    /// Slices whose own check failed on an article that arrived whole (a transport check that
    /// passed on wrong bytes): direct unpack takes them (`streaming_session_take_bad_slices`)
    /// and declares them holes, so the extraction never reads them and the refill after the
    /// repair reads only these slices. Bounded by `LIVE_STASH_LIMIT`.
    bad_slices: Mutex<Vec<(FileId, usize, std::time::Instant)>>,
    /// Files whose rebuilt slices `recheck_rebuilt` is reading again right now: their slice
    /// states are not final until it ends (see `streaming_session_ranges_good`).
    rechecking: Mutex<HashSet<FileId>>,
    /// Threads the article drain may fold on at once (par-rs admits as many payloads),
    /// itself included; see [`ActiveStreamingSession::drain_helpers`].
    hash_workers: usize,
    /// Helpers beside the draining thread whose scratch (two slices each) is lent from
    /// ParBuffer so far.
    hash_helpers: AtomicUsize,
    /// The hashing thread count was logged.
    hash_logged: AtomicBool,
    /// Queued snapshot bytes past which new downloads wait for hashing to catch up
    /// ([`streaming_session_holds_downloads`]), so free ParBuffer stays for staging and no
    /// article is parked for a read-back only because the hashers are behind.
    hold_bytes: u64,
    /// When the current hold of new downloads began ([`live_hold_clock_ms`]), 0 without
    /// one, `u64::MAX` after one timed out until the queue falls below `hold_bytes`.
    hold_since_ms: AtomicU64,
    /// The first wait for hashing was logged.
    hold_logged: AtomicBool,
    /// A thread drains the queue for a hold ([`ActiveStreamingSession::kick_drain`]).
    drain_kicked: AtomicBool,
    /// The fewest bytes queued since the current hold began, and when that low was last
    /// lowered ([`live_hold_clock_ms`]): a hold gives up only after the drain made no
    /// progress for [`LIVE_HOLD_MAX`].
    hold_low: AtomicU64,
    hold_progress_ms: AtomicU64,
    /// Only one non-forced status poll runs at a time per session.
    poll_running: AtomicBool,
    // Drop last, after the session, queue and all owned metadata. Grows with
    // the syndrome slots as damage appears (see `grow_for_damage`).
    budget: Mutex<SessionBudgetLease>,
    /// The budget lease's installed flag ([`SessionBudgetLease::installed_flag`]): set without
    /// the budget's lock, which a resize may hold while the queue lock is taken.
    budget_installed: Arc<AtomicBool>,
}

/// Live repair's None path: an article whose bytes RAM cannot supply is handed to par-rs
/// without them (`on_article_finished(.., None)`) once they are in the file, and par-rs
/// reads the slice from that file when the slice is complete. The file is the job's
/// DirectWrite output (`<dest>/<id>.out.tmp`) or the completed file under its current
/// (possibly obfuscated) name, given to par-rs with `set_target_path`.
///
/// The None path is the last resort. An article refused while still in the cache (RAM
/// staging full, or the snapshot queue full) waits here until the article cache writes it
/// out, and that write hands it over with its bytes (`streaming_session_articles_written`);
/// an article written before its capture (a flush that ran first, or no cache buffer) is
/// taken from bytes kept at the write. Only past the snapshot byte limit is an article in
/// its file handed over without bytes; one never written before its file completes is
/// covered by the completion replay.
#[derive(Default)]
struct CommittedSources {
    /// The file each queue file's bytes are written into, and whether par-rs knows it.
    paths: HashMap<FileId, (PathBuf, bool)>,
    /// Articles (offset, size, CRC32) waiting for the cache to write them out.
    awaiting: HashMap<FileId, Vec<(u64, u64, u32)>>,
}

struct DeferredArticle {
    file_id: FileId,
    offset: u64,
    crc32: u32,
    size: u64,
    bytes: Option<Vec<u8>>,
    /// Without `bytes`: the article is in its file (par-rs reads it there), not lost.
    committed: bool,
}

// Keep both payload ownership and its reservation through the actual fold.
struct LiveArticleLease {
    article: Option<DeferredArticle>,
    source_slices: u64,
    entry: Arc<ActiveStreamingSession>,
    /// par-rs took the article (a fold returned `Ok`). One dropped without that leaves no
    /// RAM copy behind, so a later capture of it is not a repeat (see `DeferredArticles::taken`).
    folded: AtomicBool,
}

fn take_live_article(entry: &Arc<ActiveStreamingSession>) -> Option<LiveArticleLease> {
    let mut queue = entry.articles.lock().unwrap_or_else(|e| e.into_inner());
    let article = queue.pending.pop_front()?;
    let size = entry.session.slice_size();
    let source_slices = if article.bytes.is_some() {
        (article.offset % size)
            .saturating_add(article.size)
            .div_ceil(size)
    } else {
        0
    };
    // Geometry and serialized consumption bound this by the source slice count.
    queue.active_upper_bound += source_slices;
    drop(queue);
    Some(LiveArticleLease {
        article: Some(article),
        source_slices,
        entry: Arc::clone(entry),
        folded: AtomicBool::new(false),
    })
}

impl LiveArticleLease {
    fn fold(&self) -> Result<ArticleOutcome, RepairError> {
        self.mark_folded(self.fold_inner())
    }

    /// [`Self::fold`] of bytes in their file as well, as committed (see [`Self::fold_inner`]).
    fn fold_as_committed(&self) -> Result<ArticleOutcome, RepairError> {
        self.mark_folded(self.fold_committed())
    }

    fn mark_folded(&self, result: Result<ArticleOutcome, RepairError>) -> Result<ArticleOutcome, RepairError> {
        if result.is_ok() {
            self.folded.store(true, Ordering::Relaxed);
        }
        result
    }

    /// Bytes that are in their file as well (kept from before the session, stashed at their
    /// cache write, or handed over by it) fold as RAM-only first:
    /// par-rs stages a committed payload only while its partial-slice staging cap has room
    /// and otherwise drops it silently, to read the slice's gaps back from the file at its
    /// completion. Folded RAM-only, a full cap refuses the article instead, so the drain
    /// lends free ParBuffer and folds it again ([`drain_live_article`]); only a shortfall
    /// no loan covers folds it as committed ([`Self::fold_committed`]).
    fn fold_inner(&self) -> Result<ArticleOutcome, RepairError> {
        let article = self.article.as_ref().unwrap();
        match &article.bytes {
            Some(data) if article.committed => self.entry.session.on_article_finished_memory_only(
                &article.file_id,
                article.offset,
                data,
                article.crc32,
            ),
            _ => self.fold_committed(),
        }
    }

    /// [`Self::fold_inner`], with bytes that are in their file as well taken as committed.
    fn fold_committed(&self) -> Result<ArticleOutcome, RepairError> {
        let article = self.article.as_ref().unwrap();
        match &article.bytes {
            // In the file as well: par-rs takes the bytes, and may read a slice's gaps there.
            Some(data) if article.committed => self.entry.session.on_article_finished(
                &article.file_id,
                article.offset,
                article.size,
                article.crc32,
                Some(data),
            ),
            Some(data) => self.entry.session.on_article_finished_memory_only(
                &article.file_id,
                article.offset,
                data,
                article.crc32,
            ),
            None if article.committed => self.entry.session.on_article_finished(
                &article.file_id,
                article.offset,
                article.size,
                article.crc32,
                None,
            ),
            None => self
                .entry
                .session
                .on_article_failed_permanently(&article.file_id, article.offset, article.size)
                .map(|(events, unpause)| ArticleOutcome { events, unpause }),
        }
    }
}

impl Drop for LiveArticleLease {
    fn drop(&mut self) {
        let article = self.article.take().unwrap();
        let bytes = article.bytes.as_ref().map_or(0, |data| data.len() as u64);
        let key = (article.file_id, article.offset);
        let copy = (article.size, article.crc32);
        drop(article);
        let mut queue = self
            .entry
            .articles
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        queue.bytes -= bytes;
        // Not taken by par-rs: a later capture of the same bytes must not be skipped.
        if bytes > 0 && !self.folded.load(Ordering::Relaxed) && queue.taken.get(&key) == Some(&copy) {
            queue.taken.remove(&key);
        }
        queue.active_upper_bound -= self.source_slices;
    }
}

#[derive(Default)]
struct DeferredArticles {
    pending: VecDeque<DeferredArticle>,
    // Includes the item currently being folded, until its owned bytes drop, and the
    // stashed bytes below.
    bytes: u64,
    active_upper_bound: u64,
    /// Articles captured from RAM whose cache write is still to come: the write needs to
    /// hand nothing over for them.
    captured: HashSet<(FileId, u64)>,
    /// Bytes of articles written to disk before live PAR captured them (a cache flush that
    /// ran first, or an article written straight to disk with the cache full or off). The
    /// capture takes them here instead of par-rs reading them back from the file. Charged
    /// to the snapshot byte limit like queued snapshots; dropped with the file's completion.
    stash: HashMap<(FileId, u64), Vec<u8>>,
    /// Articles queued with their bytes from RAM, by (file, offset): their size and CRC32.
    /// One article can be captured twice (the session start's replay of finished articles
    /// and its own completion both capture it); the repeat finds the RAM copy gone (stash
    /// taken, cache written) and would have par-rs read the same bytes back from the file.
    /// A repeat with the same size and CRC32 is skipped; a rewrite (another CRC32) is not.
    taken: HashMap<(FileId, u64), (u64, u32)>,
    /// Articles (offset, size, CRC32, bytes) of queue files not matched to a par2 file yet
    /// (an obfuscated name, no 16k hash known yet), by queue id: queued once the file's
    /// first article binds it, instead of par-rs reading them back at its completion.
    /// Charged like snapshots, at most half of the byte limit.
    unbound: HashMap<i32, Vec<(u64, u64, u32, Vec<u8>)>>,
    /// Queue files whose first article matched no par2 file: not part of the set.
    not_in_set: HashSet<i32>,
}

/// At most this many bytes wait for the back-fill thread ([`ActiveStreamingSession::backfill_held`]).
pub(crate) const HELD_BACKFILL_LIMIT: u64 = 64 << 20;

/// At most this many captured-article marks and stashed articles per session.
const LIVE_MARK_LIMIT: usize = 65536;
const LIVE_STASH_LIMIT: usize = 4096;

static STREAMING_SESSIONS: LazyLock<Mutex<HashMap<i32, Arc<ActiveStreamingSession>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT_LIVE_GENERATION: AtomicU64 = AtomicU64::new(1);

fn live_error(context: &str, message: &str) -> RepairError {
    RepairError::Io {
        context: context.to_owned(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidData, message),
    }
}

pub(crate) fn effective_live_pool_bytes() -> u64 {
    let configured = crate::options::active_options().map_or(500, |o| o.scalars().par_buffer);
    crate::articledl::memory_monitor_effective_par_buffer_mb(configured).max(0) as u64 * 1024 * 1024
}

/// The configured ParBuffer in bytes: what [`effective_live_pool_bytes`] is lowered from under
/// memory pressure (`articledl::memory_monitor_effective_par_buffer_mb`).
pub(crate) fn configured_live_pool_bytes() -> u64 {
    let configured = crate::options::active_options().map_or(500, |o| o.scalars().par_buffer);
    configured.max(0) as u64 * 1024 * 1024
}

/// A live start refused because par2 blocks of `slice_size` need more than the whole ParBuffer:
/// no retry in this process can start it, and raising ParBuffer is the remedy.
pub(crate) const LIVE_STARTUP_TOO_BIG: &str = "bounded live PAR startup";
/// A live start refused because memory pressure lowered the effective ParBuffer below what
/// the par2 blocks need, while the configured ParBuffer holds them: it clears with the pressure.
pub(crate) const LIVE_STARTUP_PRESSURE: &str = "live PAR startup under memory pressure";

/// The refusal for par2 blocks of `slice_size` that do not fit the effective pool `pool`
/// ([`resources`] returned `None`): [`LIVE_STARTUP_TOO_BIG`] only when they would not fit the
/// configured ParBuffer either (a pool at least as large as the configured one, as tests'
/// own pools are, is taken as is), else [`LIVE_STARTUP_PRESSURE`].
pub(crate) fn live_startup_refusal(slice_size: u64, pool: u64, configured: u64) -> RepairError {
    let context = if pool < configured && resources(slice_size, configured).is_some() {
        LIVE_STARTUP_PRESSURE
    } else {
        LIVE_STARTUP_TOO_BIG
    };
    RepairError::StreamingMemoryLimit {
        context,
        required_bytes: crate::parlive::min_reservation(slice_size),
        limit_bytes: pool,
    }
}

/// The size of the pool a session's lease draws from: the effective ParBuffer for the
/// daemon's shared pool.
fn lease_pool_bytes(lease: &SessionBudgetLease) -> u64 {
    lease.pool().size().unwrap_or_else(effective_live_pool_bytes)
}

#[cfg(test)]
thread_local! {
    /// A test's own budget pool for sessions started on its thread (see `live_lifecycle_tests`):
    /// the daemon's shared pool is one process-wide 500 MB that parallel tests would exhaust.
    pub(crate) static TEST_BUDGET_POOL: std::cell::RefCell<Option<Arc<crate::parlive::BudgetPool>>> =
        const { std::cell::RefCell::new(None) };
}

/// The first lease of a live start, for its par2 metadata ([`LIVE_METADATA_BYTES`]) from the
/// effective pool `pool`. A configured ParBuffer that cannot hold even that (0 included) is
/// refused for good ([`LIVE_STARTUP_TOO_BIG`], with the smallest ParBuffer a session takes as
/// the hint), an effective pool lowered below it by memory pressure for now
/// ([`LIVE_STARTUP_PRESSURE`]); otherwise a full pool is busy ("shared live PAR reservation").
fn acquire_metadata_budget(pool: u64) -> Result<SessionBudgetLease, RepairError> {
    if let Some(refusal) = metadata_admission_refusal(pool, configured_live_pool_bytes()) {
        return Err(refusal);
    }
    acquire_session_budget(LIVE_METADATA_BYTES, pool)
}

/// The refusal of [`acquire_metadata_budget`] before it tries the pool, if any.
fn metadata_admission_refusal(pool: u64, configured: u64) -> Option<RepairError> {
    if configured < LIVE_METADATA_BYTES && pool <= configured {
        return Some(RepairError::StreamingMemoryLimit {
            context: LIVE_STARTUP_TOO_BIG,
            required_bytes: crate::parlive::min_reservation(0),
            limit_bytes: configured,
        });
    }
    (pool < LIVE_METADATA_BYTES).then_some(RepairError::StreamingMemoryLimit {
        context: LIVE_STARTUP_PRESSURE,
        required_bytes: LIVE_METADATA_BYTES,
        limit_bytes: pool,
    })
}

fn acquire_session_budget(bytes: u64, limit: u64) -> Result<SessionBudgetLease, RepairError> {
    let pool = crate::parlive::live_pool();
    pool
        .acquire(bytes, limit)
        .ok_or(RepairError::StreamingMemoryLimit {
            context: "shared live PAR reservation",
            required_bytes: bytes,
            limit_bytes: limit,
        })
}

fn build_streaming_session(
    set: &PacketSet,
    base_dir: &Path,
    options: SessionOptions,
    budget: SessionBudgetLease,
    writers: Arc<WriteCoordinator>,
) -> Result<Arc<ActiveStreamingSession>, RepairError> {
    build_streaming_session_with(set, base_dir, options, budget, writers, None, HashSet::new())
}

/// What the queue knows when live PAR starts, to size the recovery slots up front
/// ([`live_recovery_plan`]).
#[derive(Clone, Debug, Default)]
pub(crate) struct LivePlanHint {
    /// The set's recovery volumes in the queue.
    pub volumes: Vec<LiveQueuedVolume>,
    /// Source bytes and articles that failed so far.
    pub failed_bytes: u64,
    pub failed_articles: u64,
    /// Source bytes downloaded (good or failed) so far, and in all.
    pub done_bytes: u64,
    pub total_bytes: u64,
}

/// A `.volXX+YY.par2` file in the queue.
#[derive(Clone, Debug)]
pub(crate) struct LiveQueuedVolume {
    pub id: u64,
    pub first_exponent: u32,
    pub count: u32,
    pub size: u64,
    pub articles: u32,
    pub paused: bool,
}

/// Damaged slices expected by the end of the download: the failures so far, projected
/// over the rest of it. Each failed article damages the slices its bytes cover plus at most
/// one more where it straddles a slice boundary.
pub(crate) fn expected_damaged_slices(hint: &LivePlanHint, slice_size: u64) -> u64 {
    if slice_size == 0 {
        return 0;
    }
    let done = hint.done_bytes.max(1);
    let total = hint.total_bytes.max(done);
    let project = |value: u64| {
        u64::try_from(u128::from(value) * u128::from(total) / u128::from(done)).unwrap_or(u64::MAX)
    };
    project(hint.failed_bytes)
        .div_ceil(slice_size)
        .saturating_add(project(hint.failed_articles))
}

/// Recovery slots to plan for `expected` damaged slices: 20% more, at least 2 more. Live
/// folding costs memory bandwidth per slot (slots x slice bytes for every slice that
/// arrives), so the plan follows the expected damage, not the free memory; more damage
/// grows the slots later (`grow_for_damage`).
pub(crate) fn planned_recovery_slots(expected: u64) -> u64 {
    expected
        .saturating_add(expected.div_ceil(5).max(2))
        .min(65535)
}

/// The recovery exponents to give syndrome slots before any source slice arrives, so none
/// is back-filled: those of the volumes the live session's selector unpauses first (paused,
/// fewest blocks first, `select_more_pars`), planned with par-rs's
/// `plan_recovery_articles`, for the expected damage plus margin. RustyGet fetches whole
/// volumes, so each volume is planned whole. Without known volumes, the first exponents
/// (volumes count up from exponent 0).
pub(crate) fn live_recovery_plan(
    hint: &LivePlanHint,
    slice_size: u64,
    loaded: &HashSet<u32>,
) -> par_rs::recovery_plan::RecoveryArticlePlan {
    use par_rs::recovery_plan::{plan_recovery_articles, RecoveryVolume};
    let needed = planned_recovery_slots(expected_damaged_slices(hint, slice_size)) as u32;
    let mut paused: Vec<&LiveQueuedVolume> = hint
        .volumes
        .iter()
        .filter(|v| v.paused && v.count > 0)
        .collect();
    paused.sort_by_key(|v| (v.count, v.id));
    let counts: Vec<i32> = paused
        .iter()
        .map(|v| i32::try_from(v.count).unwrap_or(i32::MAX))
        .collect();
    let (selected, _) = select_more_pars(&counts, i32::try_from(needed).unwrap_or(i32::MAX));
    let volumes: Vec<RecoveryVolume> = selected
        .into_iter()
        .filter_map(|i| paused.get(i))
        .map(|v| {
            let size = v.size.max(1);
            let articles = u64::from(v.articles.max(1)).min(size);
            RecoveryVolume {
                id: v.id,
                first_exponent: v.first_exponent,
                count: v.count,
                layout: None,
                article_ends: (1..=articles).map(|k| size * k / articles).collect(),
                fetched: Vec::new(),
            }
        })
        .collect();
    let mut plan = plan_recovery_articles(&volumes, loaded, needed);
    let mut next = 0u32;
    while plan.exponents.len() < needed as usize && next < 65535 {
        if !loaded.contains(&next) && !plan.exponents.contains(&next) {
            plan.exponents.push(next);
        }
        next += 1;
    }
    plan.exponents.sort_unstable();
    plan.exponents.truncate(needed as usize);
    plan
}

/// At most this many syndrome slots are planned up front: every arriving slice is folded into
/// each slot, so the slots cost memory bandwidth as well as memory.
const PLANNED_SLOT_CAP: usize = 16;

/// Slots that may be planned up front for slices of `slice_size` in a pool of `pool` bytes:
/// at most a quarter of the pool (two slices per slot) and [`PLANNED_SLOT_CAP`].
pub(crate) fn planned_slot_room(pool: u64, slice_size: u64) -> usize {
    let per_slot = slice_size.max(1).saturating_mul(2);
    usize::try_from((pool / 4) / per_slot)
        .unwrap_or(usize::MAX)
        .min(PLANNED_SLOT_CAP)
}

/// The pool use an up-front plan may reach: three quarters of it, so another job's live PAR
/// can still start and damage can still grow the slots.
fn planned_pool_limit(pool: u64) -> u64 {
    pool - pool / 4
}

/// Adds the exponents of the queue's recovery volumes to `plan`, whole volumes, fewest blocks
/// first (the order live PAR fetches them in), while they fit `room` slots besides the
/// recovery packets already loaded. RustyGet fetches whole volumes, so every exponent of a
/// fetched volume arrives; with all of them planned, no slot is added after the first slice
/// verified, and nothing is back-filled from disk.
pub(crate) fn extend_plan_with_queued_volumes(
    plan: &mut par_rs::recovery_plan::RecoveryArticlePlan,
    hint: &LivePlanHint,
    loaded: &HashSet<u32>,
    room: usize,
) {
    let mut volumes: Vec<&LiveQueuedVolume> = hint.volumes.iter().filter(|v| v.count > 0).collect();
    volumes.sort_by_key(|v| (v.count, v.first_exponent, v.id));
    let mut planned: HashSet<u32> = plan.exponents.iter().copied().collect();
    for volume in volumes {
        let exponents: Vec<u32> = (volume.first_exponent..volume.first_exponent.saturating_add(volume.count))
            .filter(|e| *e <= 65534 && !loaded.contains(e) && !planned.contains(e))
            .collect();
        if planned.len() + exponents.len() > room {
            break;
        }
        planned.extend(exponents);
    }
    let mut exponents: Vec<u32> = planned.into_iter().collect();
    exponents.sort_unstable();
    plan.exponents = exponents;
}

/// The paused queue volumes whose recovery blocks fill none of the planned slots (every
/// exponent of theirs is neither planned nor loaded). They are fetched only when the planned
/// volumes fall short for a while, or when the download has ended short
/// ([`ActiveStreamingSession::release_held_volumes`]): the volume selector takes the smallest
/// volume that covers the shortfall at once, and that may be one past the plan although the
/// planned volumes left cover it too. A volume of unknown size (`count` 0) is never held.
pub(crate) fn beyond_plan_volumes(
    hint: &LivePlanHint,
    planned: &[u32],
    loaded: &HashSet<u32>,
) -> HashSet<u64> {
    let planned: HashSet<u32> = planned.iter().copied().collect();
    hint.volumes
        .iter()
        .filter(|v| v.paused && v.count > 0)
        .filter(|v| {
            !(v.first_exponent..v.first_exponent.saturating_add(v.count))
                .any(|e| planned.contains(&e) && !loaded.contains(&e))
        })
        .map(|v| v.id)
        .collect()
}

/// Creates the engine sized by a recovery plan (`StreamingParSession::with_recovery_plan`):
/// syndrome slots for the loaded and planned exponents, no more, and the lease shrunk to
/// match; `grow_for_damage` adds slots when damage outgrows the plan.
fn build_planned_streaming_session(
    set: &PacketSet,
    base_dir: &Path,
    options: SessionOptions,
    mut budget: SessionBudgetLease,
    writers: Arc<WriteCoordinator>,
    hint: &LivePlanHint,
) -> Result<Arc<ActiveStreamingSession>, RepairError> {
    let main = set.main.as_ref().ok_or(RepairError::NoMainPacket)?;
    let slice_size = main.slice_size.max(1);
    let loaded: HashSet<u32> = set.recovery.keys().copied().collect();
    let mut plan = live_recovery_plan(hint, slice_size, &loaded);
    // Damage seen later than the start would add slots after slices verified, and those
    // slots are back-filled by reading the verified slices from disk again. So slots go up
    // front to every recovery block the queue holds (the `.volXX+YY.par2` names), as far as
    // memory allows: a slot is one slice of syndrome and one of repair output.
    let pool = lease_pool_bytes(&budget);
    let room = planned_slot_room(pool, slice_size).saturating_sub(loaded.len());
    extend_plan_with_queued_volumes(&mut plan, hint, &loaded, room);
    let slots = (loaded.len() + plan.exponents.len()).max(1) as u64;
    let wanted = slots.saturating_mul(slice_size).max(slice_size);
    let syndrome_ram = if wanted > options.max_syndrome_bytes {
        // More than the options allowed: the lease grows by one slice per extra slot (its
        // syndrome; par-rs writes rebuilt slices out one at a time, see `grow_for_damage`).
        let extra = (wanted - options.max_syndrome_bytes) / slice_size;
        let granted = budget.grow_by_units(slice_size, extra, planned_pool_limit(pool));
        options
            .max_syndrome_bytes
            .saturating_add(granted.saturating_mul(slice_size))
            .max(slice_size)
    } else {
        // The reservation paid two slices (syndrome and output) for every slot the options
        // allowed; give back what the plan does not use, so growth pays for itself.
        let unused = options.max_syndrome_bytes.saturating_sub(wanted);
        budget.shrink_by(unused.saturating_mul(2));
        wanted
    };
    build_streaming_session_with(
        set,
        base_dir,
        options,
        budget,
        writers,
        Some((&plan, syndrome_ram)),
        beyond_plan_volumes(hint, &plan.exponents, &loaded),
    )
}

fn build_streaming_session_with(
    set: &PacketSet,
    base_dir: &Path,
    options: SessionOptions,
    budget: SessionBudgetLease,
    writers: Arc<WriteCoordinator>,
    plan: Option<(&par_rs::recovery_plan::RecoveryArticlePlan, u64)>,
    beyond_plan: HashSet<u64>,
) -> Result<Arc<ActiveStreamingSession>, RepairError> {
    let main = set.main.as_ref().ok_or(RepairError::NoMainPacket)?;
    let mut lengths = HashMap::new();
    let mut target_names = HashMap::new();
    let mut hash_counts: HashMap<[u8; 16], usize> = HashMap::new();
    for id in &main.recoverable_file_ids {
        if let Some(desc) = set.file_descs.get(id) {
            *hash_counts.entry(desc.hash_16k).or_default() += 1;
        }
    }
    let shared_hash16k: HashSet<[u8; 16]> = hash_counts
        .into_iter()
        .filter(|(_, count)| *count > 1)
        .map(|(hash, _)| hash)
        .collect();
    for id in &main.recoverable_file_ids {
        let desc = set
            .file_descs
            .get(id)
            .ok_or_else(|| RepairError::IncompleteMetadata {
                missing_descriptions: vec![*id],
            })?;
        if !set.ifscs.contains_key(id) {
            return Err(live_error("live PAR metadata", "missing slice checksums"));
        }
        lengths.insert(*id, desc.file_length);
        target_names.insert(*id, PathBuf::from(desc.local_name()));
    }
    let generation = NEXT_LIVE_GENERATION
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            value.checked_add(1)
        })
        .map_err(|_| live_error("live PAR generation", "exhausted"))?;
    let article_byte_limit = options.max_working_bytes;
    // Hashing (CRC32 + MD5) and folding a verified slice into every syndrome slot cost about
    // as much as a core downloads; one thread caps live PAR well below line speed, the
    // snapshot queue overruns, and every article staging then refuses costs a whole slice
    // read back at its file's completion. par-rs admits `max_working_bytes / (2 * slice)`
    // payloads at once: raise that to the hashing threads, while staging keeps its own cap
    // and the extra scratch is lent from ParBuffer before a helper runs (`drain_helpers`).
    let hash_workers = live_hash_workers();
    let hold_bytes = live_hold_bytes(lease_pool_bytes(&budget), article_byte_limit);
    let mut options = options;
    if hash_workers > 1 {
        options.max_staging_bytes = options.max_staging_bytes.min(options.max_working_bytes);
        // The drain's threads fold inline: par-rs's own fold lanes would leave folds pending
        // after an article returns (a verified cover needs none pending).
        let payloads = main
            .slice_size
            .checked_mul(2 * hash_workers as u64)
            .and_then(|bytes| bytes.checked_add(1 << 20))
            .unwrap_or(u64::MAX);
        options.max_working_bytes = options.max_working_bytes.max(payloads);
        options.fold_threads = 0;
    }
    let session = match plan {
        Some((plan, syndrome_ram)) => {
            let slots = usize::try_from(syndrome_ram / main.slice_size.max(1)).unwrap_or(usize::MAX);
            StreamingParSession::with_recovery_plan_limits(
                set,
                base_dir,
                options,
                plan,
                syndrome_ram,
                slots,
            )?
        }
        None => StreamingParSession::new(set, base_dir, options)?,
    };
    // Every byte live PAR verifies is the byte written to its target (see
    // `ActiveStreamingSession::distrust` for the writes that turn this off), so a target whose
    // every slice verified needs no whole-file read at repair end.
    let trust = live_trust_allowed();
    session.set_trust_verified_slices(trust);
    // Decode-ahead (par-rs #126/#127): once slices are damaged for good and as many recovery
    // slices are ready, every later fold goes straight into the solution, and the damaged
    // slices are rebuilt, checked and written to their targets within the call that verifies
    // the last other slice, not at the repair as the download ends. They are handed to live
    // extraction at once (`hand_over_rebuilt`). Its scratch is transient: while it switches
    // the slots to the solution and back, par-rs holds up to about two extra copies of the
    // damaged slices' slots, and the rebuilt bytes until they are taken (each operation).
    // That is the same order as the scratch of the repair it replaces, and bounded by the
    // slot cap (the session reservation holds a second syndrome copy, `parlive::resources`). Only when the targets hold the
    // bytes verified (as for trusted slices): with SkipWrite there is nothing to write into.
    session.set_decode_ahead(trust);
    Ok(Arc::new(ActiveStreamingSession {
        session,
        generation: SessionGeneration(generation),
        writers,
        budget_installed: budget.installed_flag(),
        budget: Mutex::new(budget),
        operation: Mutex::new(()),
        articles: Mutex::new(DeferredArticles::default()),
        article_byte_limit: AtomicU64::new(article_byte_limit),
        lent_memory: AtomicU64::new(0),
        pending_unpause_ids: Mutex::new(Vec::new()),
        backfill_running: AtomicBool::new(false),
        backfill_retry_at: Mutex::new(None),
        last_slot_growth: Mutex::new(None),
        queued_blocks: Mutex::new(HashMap::new()),
        beyond_plan,
        held_volumes: Mutex::new(HashMap::new()),
        shortfall_since: Mutex::new(None),
        held_released: AtomicBool::new(false),
        logged_slots: AtomicUsize::new(0),
        file_lengths: lengths,
        target_names,
        base_dir: base_dir.to_path_buf(),
        par_name: Mutex::new(Vec::new()),
        catchup_source_bytes: AtomicU64::new(0),
        read_back_taken: AtomicU64::new(0),
        metrics: {
            let metrics = live_metrics::LiveMetricCounters::default();
            metrics.flush_snapshots_base.store(
                crate::articledl::SNAPSHOTS_DURING_FLUSH.load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
            metrics
        },
        last_error: Mutex::new(None),
        warning_reported: AtomicBool::new(false),
        refusals: Mutex::new(Vec::new()),
        stop_logged: AtomicBool::new(false),
        staging_shift_logged: AtomicBool::new(false),
        committed: Mutex::new(CommittedSources::default()),
        admission_progress: AtomicU64::new(0),
        queue_bindings: Mutex::new(HashMap::new()),
        renames: AtomicU64::new(0),
        renamed: Mutex::new(HashMap::new()),
        shared_hash16k,
        trust_revoked: AtomicBool::new(!trust),
        recovery_tees: Mutex::new(HashMap::new()),
        staged_due: AtomicBool::new(false),
        held_backfill: Mutex::new((Vec::new(), 0)),
        completed_sources: Mutex::new(HashSet::new()),
        unbound_completed: Mutex::new(Vec::new()),
        rebuilt_recheck: Mutex::new(Vec::new()),
        rebuilt_files: Mutex::new(HashSet::new()),
        non_recoverable: !main.non_recoverable_file_ids.is_empty(),
        cover_seal: Mutex::new(None),
        bad_slices: Mutex::new(Vec::new()),
        rechecking: Mutex::new(HashSet::new()),
        hash_workers,
        hash_helpers: AtomicUsize::new(0),
        hash_logged: AtomicBool::new(false),
        hold_bytes,
        hold_since_ms: AtomicU64::new(0),
        hold_logged: AtomicBool::new(false),
        drain_kicked: AtomicBool::new(false),
        hold_low: AtomicU64::new(u64::MAX),
        hold_progress_ms: AtomicU64::new(0),
        poll_running: AtomicBool::new(false),
        resume_note: Mutex::new(None),
    }))
}

/// [`ActiveStreamingSession::hold_bytes`]: an eighth of ParBuffer (loans may take half),
/// at most [`LIVE_HOLD_BYTES`] and never below the queue's own first limit.
fn live_hold_bytes(pool: u64, first_limit: u64) -> u64 {
    (pool / 8).min(LIVE_HOLD_BYTES).max(first_limit)
}

/// About a quarter second of a gigabit line queued for hashing: the most the hashers
/// still have to fold after the last article, when they are the bottleneck.
const LIVE_HOLD_BYTES: u64 = 256 << 20;
/// Longest a hold of new downloads lasts while its queue does not shrink.
const LIVE_HOLD_MAX: std::time::Duration = std::time::Duration::from_secs(2);

/// Threads one job's live PAR may hash on: ParThreads (all cores when 0), at most half the
/// cores (downloads, decoding and extraction run too) and at most [`MAX_HASH_WORKERS`].
fn live_hash_workers() -> usize {
    #[cfg(test)]
    if let Some(workers) = TEST_HASH_WORKERS.with(std::cell::Cell::get) {
        return workers;
    }
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let configured = crate::options::active_options()
        .map_or(0, |options| options.scalars().par_threads)
        .max(0) as usize;
    let wanted = if configured == 0 { cores } else { configured };
    wanted.min(cores / 2).clamp(1, MAX_HASH_WORKERS)
}

#[cfg(test)]
thread_local! {
    /// A test's hashing thread count for sessions started on its thread.
    static TEST_HASH_WORKERS: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Cap on [`live_hash_workers`]: eight threads hash and fold well past 1 GB/s.
const MAX_HASH_WORKERS: usize = 8;

fn active_streaming_session(nzb_id: i32) -> Option<Arc<ActiveStreamingSession>> {
    STREAMING_SESSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&nzb_id)
        .cloned()
}

fn install_streaming_session(
    nzb_id: i32,
    entry: Arc<ActiveStreamingSession>,
) -> Result<(), RepairError> {
    let old = entry
        .writers
        .bind_generation(entry.generation, || {
            STREAMING_SESSIONS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(nzb_id, Arc::clone(&entry))
        })
        .map_err(|_| RepairError::Cancelled)?;
    if let Some(old) = old {
        old.session.cancel();
        old.writers.cancel_generation(old.generation);
    }
    // Installed: its reservation given back wakes starts refused for now (`parlive::pool_releases`).
    entry.budget_installed.store(true, Ordering::SeqCst);
    crate::pardamage::drop_completed_here(nzb_id);
    entry.observe_count_readiness();
    entry.emit_live_metrics(nzb_id, "started");
    Ok(())
}

fn ensure_current_generation(
    nzb_id: i32,
    entry: &ActiveStreamingSession,
) -> Result<(), RepairError> {
    if !entry.writers.is_current_generation(entry.generation) {
        return Err(RepairError::Cancelled);
    }
    ensure_registry_generation(nzb_id, entry)
}

fn ensure_registry_generation(
    nzb_id: i32,
    entry: &ActiveStreamingSession,
) -> Result<(), RepairError> {
    if entry.session.is_cancelled()
        || active_streaming_session(nzb_id)
            .is_none_or(|current| current.generation != entry.generation)
    {
        return Err(RepairError::Cancelled);
    }
    Ok(())
}

impl ActiveStreamingSession {
    fn note_admission_progress(&self) {
        self.admission_progress.fetch_add(1, Ordering::Relaxed);
    }

    /// File `id`'s bytes are written into `path` now. Only noted (callers may hold the
    /// queue lock); [`Self::apply_target_paths`] tells par-rs.
    fn note_written(&self, id: FileId, path: &Path) {
        let mut sources = self.committed.lock().unwrap_or_else(|e| e.into_inner());
        if sources.paths.get(&id).is_none_or(|(known, _)| known != path) {
            sources.paths.insert(id, (path.to_path_buf(), false));
        }
    }

    /// Tells par-rs where the files noted since last time are (`set_target_path`). It waits
    /// for a repair under way, so callers hold the operation lock (no RustyGet repair runs)
    /// and never call it from a repair's slice callback.
    fn apply_target_paths(&self) -> Result<(), RepairError> {
        let pending: Vec<(FileId, PathBuf)> = self
            .committed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .paths
            .iter()
            .filter(|(_, (_, applied))| !applied)
            .map(|(id, (path, _))| (*id, path.clone()))
            .collect();
        for (id, path) in pending {
            self.session.set_target_path(&id, &path)?;
            let mut sources = self.committed.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((current, applied)) = sources.paths.get_mut(&id) {
                if *current == path {
                    *applied = true;
                }
            }
        }
        Ok(())
    }

    /// The par2 file whose bytes live PAR reads from `path` (noted when its queue file
    /// bound or completed), whatever its name on disk; `None` unless exactly one is.
    fn file_id_written_at(&self, path: &Path) -> Option<FileId> {
        let sources = self.committed.lock().unwrap_or_else(|e| e.into_inner());
        let mut ids = sources
            .paths
            .iter()
            .filter(|(_, (known, _))| known == path)
            .map(|(id, _)| *id);
        let id = ids.next()?;
        ids.next().is_none().then_some(id)
    }

    /// A rewrite of `size` bytes at `offset` reached the completed queue file at `path` that no
    /// par2 file matched (`unbound_completed`, or its completion still queued: its first
    /// article was lost, so no 16k hash bound it, and live PAR read nothing of it). When the file now starts with the 16k hash
    /// of exactly one par2 file of its length, whose bytes reached live PAR from no other
    /// file, it is that file: bound to it as its completion would have been, its arrived
    /// articles and this rewrite read back and verified, the rest of it reported lost (a
    /// later rewrite into it is a range replaced like any other). `None`, changing nothing,
    /// when it is not such a file. Called under the operation lock.
    fn adopt_unbound(
        &self,
        nzb_id: i32,
        path: &Path,
        offset: u64,
        size: u64,
    ) -> Result<Option<FileId>, RepairError> {
        let known = |u: &UnboundCompletion| u.path == path;
        // Its completion may still wait to be handed to live PAR: taken from that queue then.
        let queued = |item: &PendingCompletedFile| {
            item.file.nzb_id == nzb_id
                && !item.file.par_file
                && item.file.path == path
                && item.generation.is_none_or(|g| g == self.generation)
        };
        if !self
            .unbound_completed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(known)
            && !COMPLETED_LIVE_FILES
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .any(queued)
        {
            return Ok(None);
        }
        let io = |source| RepairError::Io {
            context: format!("live PAR matching {}", path.display()),
            source,
        };
        let mut file = std::fs::File::open(path).map_err(io)?;
        let length = file.metadata().map_err(io)?.len();
        let mut head = vec![0u8; length.min(16 * 1024) as usize];
        file.read_exact(&mut head).map_err(io)?;
        drop(file);
        let hint = first_article_hash16k(&head);
        let Some(id) = live_hint_hash16k(&hint)
            .filter(|hash| !self.shared_hash16k.contains(hash))
            .and_then(|hash| self.session.file_id_by_hash16k(&hash))
        else {
            return Ok(None);
        };
        if self.file_lengths.get(&id) != Some(&length)
            || self.has_written_file(&id)
            || self
                .completed_sources
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&id)
            || self
                .queue_bindings
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .any(|bound| *bound == id)
            || self
                .session
                .slice_states(&id)?
                .iter()
                .any(|state| *state != SliceState::Unarrived)
        {
            return Ok(None);
        }
        let stashed = {
            let mut list = self
                .unbound_completed
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            list.iter().position(known).map(|index| list.remove(index))
        };
        let unbound = match stashed {
            Some(unbound) => unbound,
            None => {
                let mut pending = COMPLETED_LIVE_FILES
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let Some(item) = pending
                    .iter()
                    .position(queued)
                    .and_then(|index| pending.remove(index))
                else {
                    return Ok(None);
                };
                drop(pending);
                UnboundCompletion {
                    path: item.file.path,
                    name: item.file.name,
                    queue_id: item.file.queued_id.and_then(|id| i32::try_from(id).ok()),
                    successful: item.file.successful,
                    accepted: item.file.accepted,
                }
            }
        };
        if live_source_id(self, unbound.queue_id, &unbound.name, &hint)? != id {
            return Err(live_error("live PAR matching", "the 16k hash names another file"));
        }
        let _ = self.file_completed(id, path);
        self.completed_sources
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id);
        self.apply_target_paths()?;
        let mut accepted = if unbound.successful {
            vec![ByteRange::new(0, length as i64)]
        } else {
            unbound.accepted
        };
        let end = offset.saturating_add(size).min(length);
        if offset < end {
            accepted.push(ByteRange::new(offset as i64, (end - offset) as i64));
        }
        if accepted.iter().any(|range| {
            range.offset < 0
                || range.size < 0
                || range
                    .offset
                    .checked_add(range.size)
                    .is_none_or(|end| end as u64 > length)
        }) {
            return Err(live_error("live PAR matching", "invalid accepted range"));
        }
        let accepted = normalize_ranges(&accepted);
        // Read back first, so a slice an arrived article only partly covers keeps those
        // bytes; then what is still missing is lost, as at completion.
        let mut replayed = 0;
        reconcile_live_file(nzb_id, self, id, path, &accepted, &mut replayed)?;
        let next = self.session.complete_waiting_slices()?;
        self.unpause(next.unpause.as_ref());
        let mut covered = 0i64;
        for range in accepted.iter().chain(std::iter::once(&ByteRange::new(length as i64, 0))) {
            if range.offset > covered {
                let (_, action) = self.session.on_article_failed_permanently(
                    &id,
                    covered as u64,
                    (range.offset - covered) as u64,
                )?;
                self.unpause(action.as_ref());
            }
            covered = covered.max(range.end());
        }
        self.recheck_rebuilt(nzb_id, id)?;
        let message = format!(
            "Live PAR (job {nzb_id}): {} is {} by its 16k hash now that its first article is back; read {:.1} MB of it back from disk",
            path.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
            self.target_names
                .get(&id)
                .map_or_else(String::new, |name| name.display().to_string()),
            replayed as f64 / (1024.0 * 1024.0),
        );
        crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, message.as_bytes());
        Ok(Some(id))
    }

    /// The written file of `id` is known.
    fn has_written_file(&self, id: &FileId) -> bool {
        self.committed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .paths
            .contains_key(id)
    }

    /// The path a followed direct rename gave file `id`, if any.
    fn renamed_path(&self, id: &FileId) -> Option<PathBuf> {
        if self.renames.load(Ordering::Acquire) == 0 {
            return None;
        }
        let bindings = self.queue_bindings.lock().unwrap_or_else(|e| e.into_inner());
        let renamed = self.renamed.lock().unwrap_or_else(|e| e.into_inner());
        bindings
            .iter()
            .filter(|(_, bound)| *bound == id)
            .find_map(|(queue_id, _)| renamed.get(queue_id).map(|(_, path)| path.clone()))
    }

    /// An article RAM cannot take while it is still in the cache: the cache write hands it
    /// over with the bytes it writes ([`Self::articles_written`]). False when too many wait
    /// (the completion replay covers it then).
    fn await_commit(&self, id: FileId, offset: u64, size: u64, crc32: u32) -> bool {
        let mut sources = self.committed.lock().unwrap_or_else(|e| e.into_inner());
        let awaiting = sources.awaiting.entry(id).or_default();
        if awaiting.len() >= 4096 {
            return false;
        }
        awaiting.push((offset, size, crc32));
        drop(sources);
        self.metrics
            .awaited_commits
            .fetch_add(1, Ordering::Relaxed);
        true
    }

    /// The article cache wrote `items` (offset, bytes) of file `id`, into its DirectWrite file
    /// when `in_file`. Every article live PAR still waits for is handed over with the bytes
    /// written, so par-rs never reads them back: one that waited for the write (RAM could not
    /// take it) is queued with them, one not captured yet is stashed for its capture. A copy
    /// is taken only within the snapshot byte limit (ParBuffer); past it, an article in its
    /// file is handed over without bytes (par-rs reads it there), any other is left to the
    /// completion replay. Copies only, no I/O: the cache thread calls it after its write.
    /// This is the one place a cache write meets live PAR.
    fn articles_written(&self, id: FileId, in_file: bool, items: &[(u64, &[u8])]) -> usize {
        self.backfill_held(&id, items);
        self.hand_over_written(id, in_file, items)
    }

    /// [`Self::articles_written`] without keeping bytes for a pending back-fill: for a writer
    /// that keeps those itself (file completion joins whole runs for it).
    fn hand_over_written(&self, id: FileId, in_file: bool, items: &[(u64, &[u8])]) -> usize {
        // Committed gaps of staged slices may be readable now: the next drain finishes them.
        if !items.is_empty() {
            self.staged_due.store(true, Ordering::Release);
        }
        let in_file = in_file && self.has_written_file(&id);
        let mut ready: Vec<(u64, u64, u32)> = Vec::new();
        {
            let mut sources = self.committed.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(awaiting) = sources.awaiting.get_mut(&id) {
                awaiting.retain(|&(o, n, crc)| {
                    let written = items
                        .iter()
                        .any(|&(offset, bytes)| offset == o && bytes.len() as u64 == n);
                    if written {
                        ready.push((o, n, crc));
                    }
                    !written
                });
            }
        }
        enum Plan {
            /// Waited for this write: queue it, with a copy of its bytes when charged.
            Queue { crc32: u32, copy: bool },
            /// Not captured yet: keep a copy for its capture (charged).
            Stash,
        }
        // A write that ran before the capture is the article's last time in RAM: keeping its
        // bytes is what spares par-rs reading it back. Lend free ParBuffer for what does not
        // fit (as a capture does on its own shortfall) before deciding; the first byte limit
        // is only about two slices, far below what many files arriving at once need.
        {
            let queue = self.articles.lock().unwrap_or_else(|e| e.into_inner());
            let limit = self.article_byte_limit.load(Ordering::Acquire);
            let need: u64 = items
                .iter()
                .filter(|&&(offset, bytes)| {
                    !bytes.is_empty()
                        && (ready.iter().any(|&(o, _, _)| o == offset)
                            || !queue.captured.contains(&(id, offset)))
                })
                .map(|&(_, bytes)| bytes.len() as u64)
                .sum();
            let required = queue.bytes.saturating_add(need);
            drop(queue);
            if need > 0 && required > limit {
                self.lend_memory(&RepairError::StreamingMemoryLimit {
                    context: "live article snapshots",
                    required_bytes: required,
                    limit_bytes: limit,
                });
            }
        }
        // Decide and charge under the lock; copy with no lock held (captures take this lock
        // under the daemon queue lock); insert under it again.
        let mut plans: Vec<(usize, Plan)> = Vec::new();
        {
            let mut queue = self.articles.lock().unwrap_or_else(|e| e.into_inner());
            let limit = self.article_byte_limit.load(Ordering::Acquire);
            let mut queued = queue.pending.len();
            let mut stashed = queue.stash.len();
            for (index, &(offset, bytes)) in items.iter().enumerate() {
                let size = bytes.len() as u64;
                // Captured from RAM already (and folded, or parked: handled as waiting).
                let captured = queue.captured.remove(&(id, offset));
                if size == 0 {
                    continue;
                }
                let room = queue.bytes.checked_add(size).is_some_and(|n| n <= limit);
                if let Some(&(_, _, crc32)) = ready.iter().find(|&&(o, _, _)| o == offset) {
                    if queued >= 4096 || (!room && !in_file) {
                        continue; // the completion replay covers it
                    }
                    if room {
                        queue.bytes += size;
                    }
                    queued += 1;
                    plans.push((index, Plan::Queue { crc32, copy: room }));
                } else if !captured && room && stashed < LIVE_STASH_LIMIT {
                    queue.bytes += size;
                    stashed += 1;
                    plans.push((index, Plan::Stash));
                } else if !captured {
                    self.metrics.stash_refusals.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        if plans.is_empty() {
            return 0;
        }
        let copies: Vec<Option<Vec<u8>>> = plans
            .iter()
            .map(|(index, plan)| match plan {
                Plan::Queue { copy: false, .. } => None,
                _ => Some(items[*index].1.to_vec()),
            })
            .collect();
        let mut queue = self.articles.lock().unwrap_or_else(|e| e.into_inner());
        let mut handed = 0;
        for ((index, plan), copy) in plans.into_iter().zip(copies) {
            let (offset, bytes) = items[index];
            let size = bytes.len() as u64;
            match plan {
                Plan::Queue { crc32, copy: copied } => {
                    if copied {
                        self.metrics.captured_bytes.fetch_add(size, Ordering::Relaxed);
                        self.metrics.written_handoffs.fetch_add(1, Ordering::Relaxed);
                        Self::note_taken(&mut queue, id, offset, size, crc32);
                    }
                    queue.pending.push_back(DeferredArticle {
                        file_id: id,
                        offset,
                        crc32,
                        size,
                        bytes: copy,
                        committed: in_file,
                    });
                    handed += 1;
                }
                Plan::Stash => {
                    // A capture that came meanwhile took it from the cache: not needed.
                    if queue.captured.contains(&(id, offset)) {
                        queue.bytes -= size;
                        continue;
                    }
                    if let Some(old) = queue.stash.insert((id, offset), copy.unwrap_or_default()) {
                        queue.bytes -= old.len() as u64;
                    }
                }
            }
        }
        handed
    }

    /// Recovery slots added after slices were verified (growth past the plan, or a volume
    /// beyond the preallocated exponents) wait for a back-fill of those slices. Bytes still
    /// held in RAM (a cache flush, completion assembly) are kept for it here, joined into
    /// contiguous runs (articles are usually smaller than a slice), and the back-fill thread
    /// folds them (`backfill_from_bytes`: whole IFSC-verified slices only) before it reads
    /// disk ([`Self::apply_held_backfill`]). Copies only: the callers hold the cache flush
    /// lock, and par-rs's fold waits on a repair's exclusive payload gate, so it never runs
    /// here. Nothing is copied unless a back-fill is pending; at most `HELD_BACKFILL_LIMIT`
    /// bytes wait. Returns the bytes kept.
    fn backfill_held(&self, id: &FileId, items: &[(u64, &[u8])]) -> u64 {
        if items.is_empty() || !self.session.needs_backfill() || self.session.is_cancelled() {
            // Nothing waits for held bytes any more: release what an earlier flush kept.
            if !items.is_empty() {
                let mut held = self.held_backfill.lock().unwrap_or_else(|e| e.into_inner());
                if held.1 > 0 && !self.session.needs_backfill() {
                    *held = (Vec::new(), 0);
                }
            }
            return 0;
        }
        let mut sorted: Vec<(u64, &[u8])> = items
            .iter()
            .copied()
            .filter(|(_, bytes)| !bytes.is_empty())
            .collect();
        sorted.sort_unstable_by_key(|&(offset, _)| offset);
        // A run shorter than a slice (or the whole file) holds no whole slice.
        let floor = self
            .session
            .slice_size()
            .min(self.file_lengths.get(id).copied().unwrap_or(0))
            .max(1);
        // Run boundaries first (indices into `sorted`), so only runs that hold a whole slice
        // and fit the room left are copied.
        let mut spans: Vec<(usize, usize, u64)> = Vec::new(); // first, end (exclusive), bytes
        for (i, &(offset, bytes)) in sorted.iter().enumerate() {
            match spans.last_mut() {
                Some((first, end, len)) if sorted[*first].0 + *len == offset => {
                    *end = i + 1;
                    *len += bytes.len() as u64;
                }
                _ => spans.push((i, i + 1, bytes.len() as u64)),
            }
        }
        let mut held = self.held_backfill.lock().unwrap_or_else(|e| e.into_inner());
        let mut kept = 0u64;
        for (first, end, len) in spans {
            if len < floor || held.1 + len > HELD_BACKFILL_LIMIT {
                continue;
            }
            let mut run = Vec::with_capacity(len as usize);
            for &(_, bytes) in &sorted[first..end] {
                run.extend_from_slice(bytes);
            }
            held.1 += len;
            kept += len;
            held.0.push((*id, sorted[first].0, run));
        }
        kept
    }

    /// Folds the bytes [`Self::backfill_held`] kept into the slots that wait for them, on the
    /// back-fill thread, before it reads anything from disk. Returns the slices filled.
    fn apply_held_backfill(&self) -> usize {
        let runs = {
            let mut held = self.held_backfill.lock().unwrap_or_else(|e| e.into_inner());
            held.1 = 0;
            std::mem::take(&mut held.0)
        };
        if !self.session.needs_backfill() {
            return 0;
        }
        let mut done = 0usize;
        for (id, start, run) in runs {
            if let Ok(n) = self.session.backfill_from_bytes(&id, start, &run) {
                done += n;
            }
        }
        if done > 0 {
            self.metrics
                .ram_backfilled_slices
                .fetch_add(done as u64, Ordering::Relaxed);
        }
        done
    }

    /// An article of a queue file not matched to a par2 file yet. The file's first article
    /// binds it by the MD5 of its first 16 KiB (par2's 16k hash), from RAM; until then its
    /// other articles wait here with their bytes, within half of the snapshot byte limit,
    /// so none has to be read back from the file. A first article that cannot bind (gone
    /// from the cache, shorter than 16 KiB in a longer file, a 16k hash several par2 files
    /// share, or no match) releases what waited and stops further waiting for that file
    /// ([`Self::release_unbound`]); so do its failure and its completion. Those articles
    /// are refused as before, and the completion replay covers them.
    #[allow(clippy::too_many_arguments)]
    fn defer_unbound(
        &self,
        nzb_id: i32,
        identity: (Option<i32>, &[u8], &[u8]),
        offset: u64,
        size: u64,
        crc32: u32,
        written: Option<&Path>,
        snapshot: impl FnOnce() -> Option<Vec<u8>>,
    ) -> Result<(), RepairError> {
        let unknown = || RepairError::UnknownFile(FileId([0; 16]));
        let Some(queue_id) = identity.0 else {
            return Err(unknown());
        };
        let mut queue = self.articles.lock().unwrap_or_else(|e| e.into_inner());
        let limit = self.article_byte_limit.load(Ordering::Acquire);
        let parked: usize = queue.unbound.values().map(Vec::len).sum();
        let unbound_bytes: u64 = queue
            .unbound
            .values()
            .flat_map(|list| list.iter().map(|a| a.1))
            .sum();
        if queue.not_in_set.contains(&queue_id)
            || size == 0
            || parked >= 4096
            || queue.pending.len() >= 4096
            || queue.bytes.checked_add(size).is_none_or(|n| n > limit)
            || (offset != 0 && unbound_bytes + size > limit / 2)
        {
            return Err(unknown());
        }
        let Some(bytes) = snapshot().filter(|b| b.len() as u64 == size) else {
            if offset == 0 {
                drop(queue);
                self.release_unbound(queue_id);
            }
            return Err(unknown());
        };
        // Charged from here; returned below on every refusal.
        queue.bytes += size;
        if offset != 0 {
            queue
                .unbound
                .entry(queue_id)
                .or_default()
                .push((offset, size, crc32, bytes));
            return Ok(());
        }
        drop(queue);
        // The first article: bind the file by its 16k hash, never by one several share.
        let hint = first_article_hash16k(&bytes);
        let bound = live_hint_hash16k(&hint)
            .filter(|hash| !self.shared_hash16k.contains(hash))
            .and_then(|_| {
                resolve_live_source_id(self, Some(queue_id), identity.1, &hint).ok()
            })
            .filter(|id| {
                let length = self.file_lengths[id];
                size <= length && (bytes.len() >= 16 * 1024 || length == size)
            });
        let current = ensure_current_generation(nzb_id, self).is_ok();
        let Some(id) = bound.filter(|_| current) else {
            self.articles.lock().unwrap_or_else(|e| e.into_inner()).bytes -= size;
            self.release_unbound(queue_id);
            return Err(unknown());
        };
        // Accepted: later articles of this queue file resolve to it.
        self.queue_bindings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(queue_id, id);
        if let Some(path) = written {
            self.note_written(id, path);
        }
        let length = self.file_lengths[&id];
        let mut queue = self.articles.lock().unwrap_or_else(|e| e.into_inner());
        let waiting = queue.unbound.remove(&queue_id).unwrap_or_default();
        if queue.captured.len() < LIVE_MARK_LIMIT {
            queue.captured.insert((id, 0));
        }
        queue.pending.push_back(DeferredArticle {
            file_id: id,
            offset: 0,
            crc32,
            size,
            bytes: Some(bytes),
            committed: false,
        });
        for (offset, size, crc32, data) in waiting {
            if offset.checked_add(size).is_none_or(|end| end > length) {
                queue.bytes -= data.len() as u64;
                continue;
            }
            // No capture mark: its cache write may have happened while it waited.
            queue.pending.push_back(DeferredArticle {
                file_id: id,
                offset,
                crc32,
                size,
                bytes: Some(data),
                committed: false,
            });
        }
        drop(queue);
        self.metrics
            .bound_by_first_article
            .fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Queue file `queue_id` cannot be bound from RAM (its first article failed, left the
    /// cache, or matched no par2 file) or completed: its waiting articles are dropped with
    /// their charge, and none of its articles waits any more.
    fn release_unbound(&self, queue_id: i32) {
        let mut queue = self.articles.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(waiting) = queue.unbound.remove(&queue_id) {
            let freed: u64 = waiting.iter().map(|a| a.3.len() as u64).sum();
            queue.bytes -= freed;
        }
        if queue.not_in_set.len() < LIVE_MARK_LIMIT {
            queue.not_in_set.insert(queue_id);
        }
    }

    /// The article of `id` at `offset` was captured from RAM and its cache write is still
    /// to come.
    fn write_pending(&self, id: FileId, offset: u64) -> bool {
        self.articles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .captured
            .contains(&(id, offset))
    }

    /// Takes the stashed bytes of the article of `id` at `offset` of `size` bytes, if any.
    fn take_stashed(
        queue: &mut DeferredArticles,
        id: FileId,
        offset: u64,
        size: u64,
    ) -> Option<Vec<u8>> {
        let bytes = queue.stash.remove(&(id, offset))?;
        if bytes.len() as u64 == size {
            return Some(bytes); // stays charged: it moves into the queue
        }
        queue.bytes -= bytes.len() as u64;
        None
    }

    /// The article of `id` at `offset` (`size` bytes, `crc32`) is queued with its bytes from
    /// RAM: a repeated capture of it needs no read-back (see [`DeferredArticles::taken`]).
    fn note_taken(queue: &mut DeferredArticles, id: FileId, offset: u64, size: u64, crc32: u32) {
        if queue.taken.len() < LIVE_MARK_LIMIT || queue.taken.contains_key(&(id, offset)) {
            queue.taken.insert((id, offset), (size, crc32));
        }
    }

    /// Queues every article of completed file `id` (queue file `queue_id`) whose bytes are
    /// still kept in RAM: kept before the session started (`presession_take_file`) or
    /// stashed at their write before a capture that has not come. A file that completed
    /// while the session started has no capture left to take them (it left the queue), so
    /// without this its completion replay read those bytes back from disk.
    ///
    /// `stashed` is what [`Self::file_completed`] took out of the stash for the file (no
    /// longer charged: charged again here, like the pre-session copies).
    fn queue_kept_bytes(
        &self,
        nzb_id: i32,
        id: FileId,
        queue_id: Option<i32>,
        stashed: Vec<(u64, Vec<u8>)>,
    ) {
        let length = self.file_lengths.get(&id).copied().unwrap_or(0);
        let presession = queue_id.map_or_else(Vec::new, |queue_id| presession_take_file(nzb_id, queue_id));
        let mut queue = self.articles.lock().unwrap_or_else(|e| e.into_inner());
        let committed = self.has_written_file(&id);
        let mut items: Vec<(u64, Vec<u8>, bool)> =
            stashed.into_iter().map(|(offset, bytes)| (offset, bytes, true)).collect();
        items.extend(presession.into_iter().map(|(offset, bytes)| (offset, bytes, false)));
        items.sort_by_key(|item| item.0);
        for (offset, bytes, from_stash) in items {
            let size = bytes.len() as u64;
            if size == 0 || offset.checked_add(size).is_none_or(|end| end > length) || queue.pending.len() >= 4096 {
                continue;
            }
            queue.bytes = queue.bytes.saturating_add(size);
            if from_stash {
                self.metrics.stashed_articles.fetch_add(1, Ordering::Relaxed);
            } else {
                self.metrics.presession_articles.fetch_add(1, Ordering::Relaxed);
            }
            let crc32 = crc32fast::hash(&bytes);
            Self::note_taken(&mut queue, id, offset, size, crc32);
            queue.pending.push_back(DeferredArticle {
                file_id: id,
                offset,
                crc32,
                size,
                bytes: Some(bytes),
                committed,
            });
        }
    }

    /// Stashes `bytes` of the article of `id` at `offset`, already charged to the queue.
    fn stash_charged(&self, id: FileId, offset: u64, bytes: Vec<u8>, charged: u64) {
        let mut queue = self.articles.lock().unwrap_or_else(|e| e.into_inner());
        queue.bytes -= charged;
        let size = bytes.len() as u64;
        if size == 0
            || queue.captured.contains(&(id, offset))
            || queue.stash.len() >= LIVE_STASH_LIMIT
            || queue.bytes.checked_add(size).is_none()
        {
            return;
        }
        if let Some(old) = queue.stash.insert((id, offset), bytes) {
            queue.bytes -= old.len() as u64;
        }
        queue.bytes += size;
    }

    /// File `id` completed: its completion replay covers what waits, and par-rs reads it at
    /// `path` from now on. Returns the file's stashed bytes (offset, bytes), uncharged, for
    /// [`Self::queue_kept_bytes`]: no capture of the file is left to take them (dropped, they
    /// are freed with nothing left charged).
    #[must_use]
    fn file_completed(&self, id: FileId, path: &Path) -> Vec<(u64, Vec<u8>)> {
        self.staged_due.store(true, Ordering::Release);
        let mut sources = self.committed.lock().unwrap_or_else(|e| e.into_inner());
        sources.awaiting.remove(&id);
        sources.paths.insert(id, (path.to_path_buf(), false));
        drop(sources);
        let mut queue = self.articles.lock().unwrap_or_else(|e| e.into_inner());
        queue.captured.retain(|(file, _)| *file != id);
        queue.taken.retain(|(file, _), _| *file != id);
        let keys: Vec<(FileId, u64)> = queue.stash.keys().filter(|(file, _)| *file == id).copied().collect();
        let stashed: Vec<(u64, Vec<u8>)> = keys
            .into_iter()
            .filter_map(|key| queue.stash.remove(&key).map(|bytes| (key.1, bytes)))
            .collect();
        queue.bytes -= stashed.iter().map(|(_, bytes)| bytes.len() as u64).sum::<u64>();
        stashed
    }

    /// Articles still waiting for the cache, for the log.
    fn awaiting_commits(&self) -> usize {
        self.committed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .awaiting
            .values()
            .map(Vec::len)
            .sum()
    }

    /// A back-fill is pending, none runs, and no retry delay is in force.
    fn backfill_due(&self) -> bool {
        if !self.session.needs_backfill() || self.backfill_running.load(Ordering::Acquire) {
            return false;
        }
        let status = self.session.status();
        if Self::is_nothing_to_repair(&status) {
            // No back-fill will run: give back the bytes a flush held for one.
            let mut held = self.held_backfill.lock().unwrap_or_else(|e| e.into_inner());
            if held.1 > 0 {
                *held = (Vec::new(), 0);
            }
            return false;
        }
        let now = std::time::Instant::now();
        let verified_bytes = (status.verified as u64).saturating_mul(self.session.slice_size());
        let settled = self.download_settled(&status);
        let last_growth = *self.last_slot_growth.lock().unwrap_or_else(|e| e.into_inner());
        if backfill_deferred_mid_download(
            verified_bytes,
            settled,
            status.unpaused_in_flight,
            last_growth,
            now,
        ) {
            return false;
        }
        self.backfill_retry_at
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_none_or(|at| now >= at)
    }

    fn record<T>(&self, result: Result<T, RepairError>) -> Result<T, RepairError> {
        if let Err(error) = &result {
            *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(error.to_string());
            self.note_refusal(error);
            self.lend_memory(error);
        } else {
            self.observe_count_readiness();
            self.hand_over_rebuilt();
        }
        result
    }
    /// Count a refusal by reason; log each new reason once as it first appears.
    fn note_refusal(&self, error: &RepairError) {
        const MAX_REASONS: usize = 8;
        let mut reason = error.to_string();
        if matches!(error, RepairError::UnknownFile(FileId(id)) if *id == [0; 16]) {
            // live_source_id's "no binding yet": an obfuscated queue file
            // whose real name and 16k hash are not known yet.
            reason = "queue file not matched to a par2 file yet".to_owned();
        }
        if matches!(error, RepairError::Cancelled) {
            if let Some(why) = self.writers.stop_reason() {
                reason = format!("{reason} ({why})");
            }
        }
        // Key without numbers, so byte counts and ids in one kind of error
        // do not each take a slot; the first full message is logged.
        let mut key = String::with_capacity(reason.len());
        for c in reason.chars() {
            if !c.is_ascii_digit() {
                key.push(c);
            } else if !key.ends_with('#') {
                key.push('#');
            }
        }
        let mut refusals = self.refusals.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, count)) = refusals.iter_mut().find(|(known, _)| *known == key) {
            *count += 1;
            return;
        }
        if refusals.len() >= MAX_REASONS {
            let other = "other reasons".to_owned();
            match refusals.iter_mut().find(|(known, _)| *known == other) {
                Some((_, count)) => *count += 1,
                None => refusals.push((other, 1)),
            }
            return;
        }
        let message = format!(
            "Live PAR (job {}) refused: {reason}",
            self.metrics.report_nzb_id()
        );
        refusals.push((key, 1));
        drop(refusals);
        crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, message.as_bytes());
    }

    /// RAM staging or the snapshot queue ran out while many files arrive at
    /// once: lend it free ParBuffer, up to half of the pool, so later
    /// articles are verified from RAM instead of being replayed
    /// from disk. A refused staging article is folded again at once when the
    /// loan makes room for it (`drain_live_articles_locked`); otherwise it is
    /// replayed when its file completes. The memory returns with the
    /// session's budget. Returns whether the limit now holds `required_bytes`.
    fn lend_memory(&self, error: &RepairError) -> bool {
        self.lend_memory_with(error, false)
    }

    /// [`Self::lend_memory`]; with `wait` it waits for the budget instead of giving up when
    /// another thread holds it. Only for callers that hold neither the daemon queue lock
    /// nor a par-rs payload: the drain's threads, which lend at once and may race.
    fn lend_memory_with(&self, error: &RepairError, wait: bool) -> bool {
        let RepairError::StreamingMemoryLimit {
            context,
            required_bytes,
            limit_bytes,
        } = error
        else {
            return false;
        };
        let staging = *context == "RAM-only partial staging";
        // Only a byte shortfall: the snapshot queue's article-count limit
        // reports the same context, and memory cannot relieve it. A staging
        // cap of 0 means staging was turned off on purpose. Replay payloads
        // share the snapshot queue's byte limit.
        if (!staging && *context != "live article snapshots" && *context != "live replay payload")
            || required_bytes <= limit_bytes
            || (staging && self.session.max_staging_bytes() == 0)
            || self.session.is_cancelled()
        {
            return false;
        }
        let unit = self.session.slice_size();
        // Callers may hold the daemon queue lock; growth of repair slots holds
        // the budget across volume absorbs, so never wait for it here.
        let current = || {
            if staging {
                self.session.max_staging_bytes()
            } else {
                self.article_byte_limit.load(Ordering::Acquire)
            }
        };
        let mut lease = match self.budget.try_lock() {
            Ok(lease) => lease,
            Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) if wait => {
                let lease = self.budget.lock().unwrap_or_else(|e| e.into_inner());
                // Another drain thread lent meanwhile: its loan may cover this too.
                if current() >= *required_bytes {
                    return true;
                }
                lease
            }
            Err(std::sync::TryLockError::WouldBlock) => return current() >= *required_bytes,
        };
        let pool = lease_pool_bytes(&lease);
        let before = self.lent_memory.load(Ordering::Relaxed);
        if unit == 0 {
            return false;
        }
        // Cover the whole shortfall at once: every refusal drops data. With
        // many files downloading at once staging holds the received part of
        // one partial slice per file (par-rs charges bytes held, not whole
        // slices), so loans may take up to half of ParBuffer. They never take
        // the last quarter, which stays free for repair slots; when the pool
        // has room for two ordinary jobs, it is at least one ordinary job's
        // start reservation, so another job's live PAR can still start (a job
        // with very large slices may reserve more than that).
        let wanted = (required_bytes - limit_bytes).div_ceil(unit);
        let room = (pool / 2).saturating_sub(before) / unit;
        let ceiling = crate::parlive::JOB_CEILING;
        let keep_free = if pool >= 2 * ceiling {
            (pool / 4).max(ceiling)
        } else {
            pool / 4
        };
        let units = lease.grow_by_units(unit, wanted.min(room), pool.saturating_sub(keep_free));
        if units == 0 {
            drop(lease);
            return staging && self.shift_snapshot_loan_to_staging(wanted, unit, *required_bytes);
        }
        let grant = units * unit;
        let lent = before + grant;
        self.lent_memory.store(lent, Ordering::Relaxed);
        let limit = if staging {
            let limit = self.session.max_staging_bytes().saturating_add(grant);
            self.session.set_max_staging_bytes(limit);
            limit
        } else {
            self.article_byte_limit.fetch_add(grant, Ordering::AcqRel) + grant
        };
        drop(lease);
        // Log the first loan, then each doubling.
        if before / unit == 0 || (lent / unit).ilog2() > (before / unit).ilog2() {
            let name = self.par_name.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let msg = format!(
                "Live PAR for {}: staging memory grew by {} MB ({} MB of {} MB ParBuffer lent) for many files arriving at once",
                String::from_utf8_lossy(&name),
                grant.div_ceil(1024 * 1024),
                lent.div_ceil(1024 * 1024),
                pool / (1024 * 1024),
            );
            crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, msg.as_bytes());
        }
        limit >= *required_bytes
    }

    /// No ParBuffer is left to lend (loans reached half of the pool) while RAM staging is
    /// short: move part of the snapshot queue's loan that the queue does not use to staging.
    /// A staging refusal drops a partial slice's bytes, so its slice can no longer verify
    /// from RAM and live repair may never run. Headroom of the snapshot limit is only a
    /// bound: with the hashing hold the queue stays near `hold_bytes`, so the limit keeps
    /// `hold_bytes` above what is queued now and never falls below where it started (also
    /// at most `hold_bytes`). Staging needs at most one partial slice per file downloading
    /// at once, far less than the startup backlog the snapshot loans grew for. The total
    /// lent does not change. Returns whether staging now holds `required_bytes`.
    fn shift_snapshot_loan_to_staging(&self, wanted: u64, unit: u64, required_bytes: u64) -> bool {
        if wanted == 0 || unit == 0 {
            return false;
        }
        let shifted = {
            // Under the queue lock: snapshot admission reads the limit under it.
            let queue = self.articles.lock().unwrap_or_else(|e| e.into_inner());
            let limit = self.article_byte_limit.load(Ordering::Acquire);
            let floor = queue.bytes.saturating_add(self.hold_bytes);
            let units = (limit.saturating_sub(floor) / unit).min(wanted);
            if units == 0 {
                return false;
            }
            self.article_byte_limit.fetch_sub(units * unit, Ordering::AcqRel);
            units * unit
        };
        let staging = self.session.max_staging_bytes().saturating_add(shifted);
        self.session.set_max_staging_bytes(staging);
        if !self.staging_shift_logged.swap(true, Ordering::Relaxed) {
            let name = self.par_name.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let msg = format!(
                "Live PAR for {}: staging took {} MB of the hashing queue's unused loan (no ParBuffer left to lend)",
                String::from_utf8_lossy(&name),
                shifted.div_ceil(1024 * 1024),
            );
            crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, msg.as_bytes());
        }
        staging >= required_bytes
    }

    /// Articles queued for the drain.
    fn pending_articles(&self) -> usize {
        self.articles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending
            .len()
    }

    /// Helper threads the article drain may fold on beside its own, up to
    /// `hash_workers - 1`. Each needs scratch for two slices in par-rs (the slice it
    /// assembles and its split for folding), lent from free ParBuffer under the same rules
    /// as [`Self::lend_memory`]; a helper without its loan does not run. Logged once.
    fn drain_helpers(&self) -> usize {
        let want = self.hash_workers.saturating_sub(1);
        let have = self.hash_helpers.load(Ordering::Acquire);
        if have >= want || self.session.is_cancelled() {
            return have;
        }
        let unit = self.session.slice_size().saturating_mul(2);
        let Ok(mut lease) = self.budget.try_lock() else {
            return have;
        };
        let pool = lease_pool_bytes(&lease);
        let before = self.lent_memory.load(Ordering::Relaxed);
        let ceiling = crate::parlive::JOB_CEILING;
        let keep_free = if pool >= 2 * ceiling {
            (pool / 4).max(ceiling)
        } else {
            pool / 4
        };
        let room = if unit == 0 {
            0
        } else {
            (pool / 2).saturating_sub(before) / unit
        };
        let units = lease.grow_by_units(
            unit,
            ((want - have) as u64).min(room),
            pool.saturating_sub(keep_free),
        );
        self.lent_memory
            .store(before + units * unit, Ordering::Relaxed);
        let have = have + units as usize;
        self.hash_helpers.store(have, Ordering::Release);
        drop(lease);
        if !self.hash_logged.swap(true, Ordering::Relaxed) {
            let name = self.par_name.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let msg = if have == 0 {
                format!(
                    "Live PAR for {}: hashing on one thread: no free ParBuffer for {} more ({} MB each)",
                    String::from_utf8_lossy(&name),
                    want,
                    unit.div_ceil(1024 * 1024),
                )
            } else {
                format!(
                    "Live PAR for {}: hashing on {} threads ({} MB of ParBuffer lent for their scratch)",
                    String::from_utf8_lossy(&name),
                    have + 1,
                    (have as u64 * unit).div_ceil(1024 * 1024),
                )
            };
            crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, msg.as_bytes());
        }
        have
    }

    /// Log once why this session stopped taking work.
    fn note_stop(&self, nzb_id: i32, why: &str) {
        if self.session.is_cancelled() || self.stop_logged.swap(true, Ordering::Relaxed) {
            return;
        }
        let message = format!("Live PAR (job {nzb_id}) stopped: {why}");
        crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, message.as_bytes());
    }

    /// The refusal counts, for the disposal footer.
    fn refusal_summary(&self) -> Option<String> {
        let refusals = self.refusals.lock().unwrap_or_else(|e| e.into_inner());
        (!refusals.is_empty()).then(|| {
            // Each reason above shows its first message, from before any loan;
            // the final limits tell whether loans kept up.
            let mb = |bytes: u64| bytes.div_ceil(1024 * 1024);
            format!(
                "{} (final limits: staging {} MB, article snapshots {} MB, {} MB of ParBuffer lent)",
                refusals
                    .iter()
                    .map(|(reason, count)| format!("{count} x {reason}"))
                    .collect::<Vec<_>>()
                    .join("; "),
                mb(self.session.max_staging_bytes()),
                mb(self.article_byte_limit.load(Ordering::Relaxed)),
                mb(self.lent_memory.load(Ordering::Relaxed)),
            )
        })
    }

    /// The download has ended for the set and nothing waits to change the damage count: every
    /// slice arrived or failed (a queued fold is of a slice already verified), no article
    /// waits for its turn, and no staged
    /// slice waits for a retry after a flush (par-rs counts a RAM-only slice damaged while the
    /// bytes it reads from its file are not final yet, and retries it once they are).
    fn download_settled(&self, status: &LiveStatus) -> bool {
        status.unarrived + status.partially_arrived == 0
            && !self.staged_due.load(Ordering::Acquire)
            && self
                .articles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pending
                .is_empty()
    }

    /// Nothing is left to repair: the download has ended, no slice is damaged and no repaired
    /// target diverged. A back-fill then fills slots no repair will use.
    fn is_nothing_to_repair(status: &LiveStatus) -> bool {
        status.damaged == 0
            && status.unarrived + status.partially_arrived == 0
            && status.early_cutover_possible
    }

    #[cfg(test)]
    fn nothing_to_repair(&self) -> bool {
        Self::is_nothing_to_repair(&self.session.status())
    }

    /// Registers a queued recovery volume with the selector. A paused one past the plan
    /// ([`beyond_plan_volumes`]) is held: the selector sees it as not paused (so never picks
    /// it) and its blocks do not count as coming, so neither a fetch nor slot growth follows
    /// from damage the planned volumes still cover.
    fn register_volume(&self, volume_id: u64, blocks: i32, paused: bool) {
        let mut held = self.held_volumes.lock().unwrap_or_else(|e| e.into_inner());
        if paused
            && !self.held_released.load(Ordering::Acquire)
            && self.beyond_plan.contains(&volume_id)
        {
            held.insert(volume_id, blocks);
            self.session.register_queued_volume(QueuedVolume {
                id: volume_id,
                blocks,
                paused: false,
            });
            return;
        }
        held.remove(&volume_id);
        drop(held);
        self.session.register_queued_volume(QueuedVolume {
            id: volume_id,
            blocks,
            paused,
        });
        self.queued_blocks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(volume_id, u64::try_from(blocks).unwrap_or(0));
    }

    /// The volume selector falls short (`status.needed_recovery_blocks > 0`). Held volumes
    /// ([`Self::register_volume`]) are given back to it once the shortfall has lasted
    /// [`HELD_VOLUME_GRACE`] or the download has settled short ([`Self::download_settled`]):
    /// damage that passes within the grace (a slice counted damaged while its file bytes were
    /// not final) fetches nothing past the plan, and so adds no slot that a back-fill would
    /// fill by reading every verified slice again. Returns whether volumes were given back.
    fn release_held_volumes(&self, status: &LiveStatus) -> bool {
        if self
            .held_volumes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
        {
            return false;
        }
        let settled = self.download_settled(status);
        let now = std::time::Instant::now();
        {
            let mut since = self.shortfall_since.lock().unwrap_or_else(|e| e.into_inner());
            let first = *since.get_or_insert(now);
            if !settled && now.duration_since(first) < HELD_VOLUME_GRACE {
                return false;
            }
        }
        let released: Vec<(u64, i32)> = {
            let mut held = self.held_volumes.lock().unwrap_or_else(|e| e.into_inner());
            self.held_released.store(true, Ordering::Release);
            held.drain().collect()
        };
        if released.is_empty() {
            return false;
        }
        let blocks: i64 = released.iter().map(|(_, b)| i64::from(*b)).sum();
        for (id, b) in released.iter().copied() {
            self.session.register_queued_volume(QueuedVolume {
                id,
                blocks: b,
                paused: true,
            });
            self.queued_blocks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(id, u64::try_from(b).unwrap_or(0));
        }
        let name = self
            .par_name
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let msg = format!(
            "Live PAR for {}: {} damaged blocks outgrew the {} recovery blocks of the planned volumes ({}); {} more in {} volume(s) past the plan may be fetched",
            String::from_utf8_lossy(&name),
            status.damaged,
            status.ready_recovery as i64 + status.unpaused_in_flight,
            if settled { "download ended" } else { "for a while" },
            blocks,
            released.len(),
        );
        crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, msg.as_bytes());
        true
    }

    /// A held volume arrived or was lost anyway (fetched by the batch path or by hand).
    fn forget_held_volume(&self, volume_id: u64) {
        self.held_volumes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&volume_id);
    }

    /// Grow the syndrome slots so every damaged block can take a recovery
    /// block, paid from free ParBuffer: each slot costs one slice (its
    /// syndrome). par-rs writes rebuilt slices to their targets and refolds
    /// them from there one at a time; that one read-back slice is covered by
    /// the session's initial reservation. The memory goes back to the pool
    /// when the session ends.
    fn grow_for_damage(&self) {
        let status = self.session.status();
        let coming: u64 = self
            .queued_blocks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .sum();
        let turned_away = self.session.turned_away_recovery_slices();
        let cap = self.session.max_syndrome_slots();
        let pool_bytes = {
            let lease = self.budget.lock().unwrap_or_else(|e| e.into_inner());
            lease_pool_bytes(&lease)
        };
        let slice_size = self.session.slice_size();
        let want = growth_slot_target(SlotGrowthInput {
            cap,
            syndrome_slots: status.syndrome_slots,
            ready_recovery: status.ready_recovery,
            damaged: status.damaged,
            turned_away,
            coming: usize::try_from(coming).unwrap_or(usize::MAX),
            unpaused_in_flight: usize::try_from(status.unpaused_in_flight.max(0))
                .unwrap_or(usize::MAX),
            settled: self.download_settled(&status),
            verified_bytes: (status.verified as u64).saturating_mul(slice_size),
            slice_size,
            pool_bytes,
        });
        self.grow_slots_to(want, &status);
    }

    fn grow_slots_to(&self, want: usize, status: &LiveStatus) {
        if self.session.is_cancelled() || want <= self.session.max_syndrome_slots() {
            return;
        }
        let unit = self.session.slice_size();
        let mut lease = self.budget.lock().unwrap_or_else(|e| e.into_inner());
        let cap = self.session.max_syndrome_slots();
        if want <= cap {
            return;
        }
        let pool = lease_pool_bytes(&lease);
        let granted = lease.grow_by_units(unit, (want - cap) as u64, pool);
        if granted == 0 {
            return;
        }
        let asked = cap + granted as usize;
        let result = self.session.set_max_syndrome_slots(asked);
        let effective = self.session.max_syndrome_slots().max(cap);
        if effective < asked {
            lease.shrink_by(unit * (asked - effective) as u64);
        }
        if effective > cap {
            *self.last_slot_growth.lock().unwrap_or_else(|e| e.into_inner()) =
                Some(std::time::Instant::now());
        }
        let logged = self.logged_slots.load(Ordering::Relaxed);
        // Log the first growth, then each further quarter (at least 4 blocks).
        if effective > cap && (logged == 0 || effective >= logged + (logged / 4).max(4)) {
            self.logged_slots.store(effective, Ordering::Relaxed);
            let name = self
                .par_name
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let msg = format!(
                "Live PAR for {}: repair memory grew to {} blocks ({} MB of {} MB ParBuffer) for {} damaged blocks",
                String::from_utf8_lossy(&name),
                effective,
                (effective as u64 * unit).div_ceil(1024 * 1024),
                pool / (1024 * 1024),
                status.damaged,
            );
            crate::log::log_active_bytes(crate::queuesubsys_host::MK_INFO, msg.as_bytes());
        }
        if let Err(error) = result {
            *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(error.to_string());
        }
    }

    fn unpause(&self, action: Option<&UnpauseAction>) {
        // Every outcome may carry new damage, also when volumes already in
        // flight cover it and no unpause is due.
        self.grow_for_damage();
        if let Some(action) = action {
            let mut ids = self
                .pending_unpause_ids
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for id in &action.volume_ids_to_unpause {
                if !ids.contains(id) {
                    ids.push(*id);
                }
            }
        }
        // The download may have just settled short (its last slice failed or completed
        // damaged): give held volumes back now, not at the next poll, so they are fetched
        // before the job leaves the download queue.
        if !self
            .held_volumes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
        {
            let status = self.session.status();
            if status.needed_recovery_blocks > 0 && self.release_held_volumes(&status) {
                if let Some(more) = self.session.request_unpause() {
                    let mut ids = self
                        .pending_unpause_ids
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    for id in &more.volume_ids_to_unpause {
                        if !ids.contains(id) {
                            ids.push(*id);
                        }
                    }
                }
                self.grow_for_damage();
            }
        }
    }
}

/// Whether job `nzb_id`'s live session holds queue file `file_id`, a paused recovery volume
/// past the plan ([`ActiveStreamingSession::register_volume`]): other volume pickers leave it
/// paused too, or its late slots would be back-filled from disk.
pub(crate) fn streaming_session_holds_volume(nzb_id: i32, file_id: i32) -> bool {
    active_streaming_session(nzb_id).is_some_and(|entry| {
        entry
            .held_volumes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&(file_id as u64))
    })
}

/// Wall time live PAR spent on each job's work, verifying and repairing, kept past the
/// session (a job may have several) until the job reaches history
/// (`postproc::live_par_time_settle`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct LiveParTime {
    verify: std::time::Duration,
    repair: std::time::Duration,
    /// Whole seconds of par time (verify + repair) and of repair already moved into the
    /// job's saved times by queue checkpoints.
    taken_par: u64,
    taken_repair: u64,
}

static LIVE_PAR_TIME: LazyLock<Mutex<HashMap<i32, LiveParTime>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

thread_local! {
    static LIVE_PAR_TIMING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

impl ActiveStreamingSession {
    /// Runs live PAR work for `nzb_id` and charges its wall time to the job: the part
    /// par-rs spent in target repair calls is repair, the rest verification. Nested
    /// calls are charged by the outermost one only.
    fn timed<T>(&self, nzb_id: i32, f: impl FnOnce() -> T) -> T {
        if LIVE_PAR_TIMING.with(|timing| timing.replace(true)) {
            return f();
        }
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                LIVE_PAR_TIMING.with(|timing| timing.set(false));
            }
        }
        let _reset = Reset;
        let started = std::time::Instant::now();
        let before = self.session.repair_phase_stats();
        let result = f();
        let elapsed = started.elapsed();
        let after = self.session.repair_phase_stats();
        let (verify, repair) = split_live_time(
            elapsed,
            after.total_ns.saturating_sub(before.total_ns),
            after.payload_wait_ns.saturating_sub(before.payload_wait_ns),
        );
        let mut times = LIVE_PAR_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let time = times.entry(nzb_id).or_default();
        time.verify += verify;
        time.repair += repair;
        result
    }
}

/// Splits an operation's wall time into verification and repair: par-rs's target
/// repair calls (`repair_ns`) are repair, except their wait for exclusive payload
/// admission (`wait_ns`), which is neither; the rest is verification.
fn split_live_time(
    elapsed: std::time::Duration,
    repair_ns: u64,
    wait_ns: u64,
) -> (std::time::Duration, std::time::Duration) {
    let in_repair = std::time::Duration::from_nanos(repair_ns).min(elapsed);
    let wait = std::time::Duration::from_nanos(wait_ns).min(in_repair);
    (elapsed - in_repair, in_repair - wait)
}

/// Takes the seconds live PAR spent on job `nzb_id` since the last take: verifying and
/// repairing (par time, which includes the repair) and repairing alone.
pub(crate) fn streaming_session_take_par_secs(nzb_id: i32) -> (i32, i32) {
    let time = LIVE_PAR_TIME
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&nzb_id)
        .unwrap_or_default();
    let secs = |d: std::time::Duration, taken: u64| {
        (d.as_secs_f64().round() as u64)
            .saturating_sub(taken)
            .min(i32::MAX as u64) as i32
    };
    (
        secs(time.verify + time.repair, time.taken_par),
        secs(time.repair, time.taken_repair),
    )
}

/// Whether job `nzb_id` has live PAR time not yet in its times.
pub(crate) fn live_par_time_pending(nzb_id: i32) -> bool {
    LIVE_PAR_TIME
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&nzb_id)
        .is_some_and(|time| (time.verify + time.repair).as_secs() > time.taken_par)
}

/// Takes only the whole seconds of job `nzb_id`'s live PAR time (par time, which
/// includes the repair, and repair alone) and keeps the fraction for later, so
/// repeated checkpoints neither lose nor add time.
pub(crate) fn streaming_session_take_whole_par_secs(nzb_id: i32) -> (i32, i32) {
    let mut times = LIVE_PAR_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(time) = times.get_mut(&nzb_id) else {
        return (0, 0);
    };
    // Measured time is never reduced; only the whole seconds not yet taken move, so the
    // repair seconds can never pass the par seconds and no fraction is lost.
    let par = (time.verify + time.repair).as_secs().saturating_sub(time.taken_par);
    let repair = time.repair.as_secs().saturating_sub(time.taken_repair);
    time.taken_par += par;
    time.taken_repair += repair;
    (par.min(i32::MAX as u64) as i32, repair.min(i32::MAX as u64) as i32)
}

/// Charges live PAR time to job `nzb_id` as if it had been measured.
#[cfg(test)]
pub(crate) fn live_par_time_add_for_test(nzb_id: i32, verify_ms: u64, repair_ms: u64) {
    let mut times = LIVE_PAR_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let time = times.entry(nzb_id).or_default();
    time.verify += std::time::Duration::from_millis(verify_ms);
    time.repair += std::time::Duration::from_millis(repair_ms);
}

fn with_live_session<T>(
    nzb_id: i32,
    f: impl FnOnce(&ActiveStreamingSession) -> Result<T, RepairError>,
) -> Option<Result<T, RepairError>> {
    let entry = active_streaming_session(nzb_id)?;
    Some(with_live_entry(nzb_id, &entry, f))
}

fn with_live_entry<T>(
    nzb_id: i32,
    entry: &Arc<ActiveStreamingSession>,
    f: impl FnOnce(&ActiveStreamingSession) -> Result<T, RepairError>,
) -> Result<T, RepairError> {
    let _operation = entry.operation.lock().unwrap_or_else(|e| e.into_inner());
    entry.timed(nzb_id, || {
        entry.record((|| {
            ensure_current_generation(nzb_id, entry)?;
            let result = f(entry)?;
            ensure_current_generation(nzb_id, entry)?;
            Ok(result)
        })())
    })
}

/// Reserve before taking an owned snapshot. This capture path performs no source I/O,
/// hashing or GF work and may be called while the daemon queue is locked.
#[cfg(test)]
pub(crate) fn streaming_session_defer_article(
    nzb_id: i32,
    identity: (&[u8], &[u8]),
    offset: u64,
    size: u64,
    crc32: u32,
    snapshot: impl FnOnce() -> Option<Vec<u8>>,
) -> Option<Result<(), RepairError>> {
    streaming_session_defer_article_for_queue(
        nzb_id,
        (None, identity.0, identity.1),
        offset,
        size,
        crc32,
        snapshot,
    )
}

#[cfg(test)]
pub(crate) fn streaming_session_defer_article_for_queue(
    nzb_id: i32,
    identity: (Option<i32>, &[u8], &[u8]),
    offset: u64,
    size: u64,
    crc32: u32,
    snapshot: impl FnOnce() -> Option<Vec<u8>>,
) -> Option<Result<(), RepairError>> {
    streaming_session_defer_committed_article(
        nzb_id, identity, offset, size, crc32, None, snapshot,
    )
}

/// Captures a finished article for live PAR, with `written`: the file the article's
/// bytes were written into (the job's DirectWrite file). When RAM cannot supply the bytes
/// (the article cache dropped them, or the snapshot queue is full) the article's slices are
/// parked and read back whole from that file once every byte of them is on disk, instead of
/// refusing the article. Does no I/O: the caller may hold the daemon queue lock.
#[allow(clippy::too_many_arguments)]
pub(crate) fn streaming_session_defer_committed_article(
    nzb_id: i32,
    identity: (Option<i32>, &[u8], &[u8]),
    offset: u64,
    size: u64,
    crc32: u32,
    written: Option<&Path>,
    snapshot: impl FnOnce() -> Option<Vec<u8>>,
) -> Option<Result<(), RepairError>> {
    let entry = active_streaming_session(nzb_id)?;
    let result = (|| {
        ensure_current_generation(nzb_id, &entry)?;
        let id = match live_source_id(&entry, identity.0, identity.1, identity.2) {
            Ok(id) => id,
            Err(RepairError::UnknownFile(FileId(unknown))) if unknown == [0; 16] => {
                // Not matched to a par2 file yet: an obfuscated name whose 16k hash is not
                // known. Its first article binds it from RAM; the others wait for that.
                return entry.defer_unbound(nzb_id, identity, offset, size, crc32, written, snapshot);
            }
            Err(error) => return Err(error),
        };
        let length = entry.file_lengths[&id];
        if size == 0 || offset.checked_add(size).is_none_or(|end| end > length) {
            return Err(live_error(
                "live article snapshot",
                "invalid accepted range",
            ));
        }
        if let Some(path) = written {
            entry.note_written(id, path);
        }
        let mut queue = entry.articles.lock().unwrap_or_else(|e| e.into_inner());
        // Queued from RAM already: a repeated capture of the same bytes (the session start's
        // replay of finished articles and the article's own completion both capture it).
        // Skipped whether or not the cache still holds it: a second RAM copy would reach
        // par-rs while the first one's slice is being hashed, start a second completion of
        // that slice and have it read the slice's other articles back from the file
        // (liveparflushrace: 0.5 MB, one slice). A rewrite (another CRC32) is not skipped.
        if crc32 != 0 && queue.taken.get(&(id, offset)) == Some(&(size, crc32)) {
            entry
                .metrics
                .repeated_captures
                .fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        // Written before this capture: its bytes were kept aside then, already charged.
        if queue.pending.len() < 4096 {
            if let Some(bytes) = ActiveStreamingSession::take_stashed(&mut queue, id, offset, size) {
                ActiveStreamingSession::note_taken(&mut queue, id, offset, size, crc32);
                queue.pending.push_back(DeferredArticle {
                    file_id: id,
                    offset,
                    crc32,
                    size,
                    bytes: Some(bytes),
                    committed: entry.has_written_file(&id),
                });
                // Not in the article cache: still a cache miss, but nothing is read back.
                entry.metrics.cache_misses.fetch_add(1, Ordering::Relaxed);
                entry
                    .metrics
                    .stashed_articles
                    .fetch_add(1, Ordering::Relaxed);
                entry
                    .metrics
                    .captured_bytes
                    .fetch_add(size, Ordering::Relaxed);
                return Ok(());
            }
        }
        let next = queue.bytes.checked_add(size);
        let mut limit = entry.article_byte_limit.load(Ordering::Acquire);
        // Many files arriving at once fill the first byte limit; a loan of free
        // ParBuffer that covers the shortfall takes the snapshot, not a refusal.
        if let Some(required_bytes) = next.filter(|&n| n > limit && queue.pending.len() < 4096) {
            let shortfall = RepairError::StreamingMemoryLimit {
                context: "live article snapshots",
                required_bytes,
                limit_bytes: limit,
            };
            // A short loan still raises the limit, so the refusal reports the new one.
            entry.lend_memory(&shortfall);
            limit = entry.article_byte_limit.load(Ordering::Acquire);
        }
        if queue.pending.len() >= 4096 || next.is_none_or(|n| n > limit) {
            drop(queue);
            if entry.await_commit(id, offset, size, crc32) {
                return Ok(());
            }
            return Err(RepairError::StreamingMemoryLimit {
                context: "live article snapshots",
                required_bytes: next.unwrap_or(u64::MAX),
                limit_bytes: limit,
            });
        }
        // Not in the cache: maybe written before the session started, and kept then.
        let mut presession = false;
        let snapshot = match snapshot() {
            Some(bytes) => {
                // The cache holds the article: any copy kept of an earlier write is stale.
                if let Some(queue_id) = identity.0 {
                    presession_drop(nzb_id, queue_id, &[offset]);
                }
                Some(bytes)
            }
            None => identity.0.and_then(|queue_id| {
                let bytes = presession_take(nzb_id, queue_id, offset, size)?;
                presession = true;
                Some(bytes)
            }),
        };
        if presession {
            entry.metrics.cache_misses.fetch_add(1, Ordering::Relaxed);
            entry
                .metrics
                .presession_articles
                .fetch_add(1, Ordering::Relaxed);
        }
        let Some(bytes) = snapshot else {
            // Taken already: verified, or kept in RAM for its partial slice (resumed from
            // the shutdown checkpoint, or captured from RAM before). Nothing to read. Not
            // an article written again (taken before with another size or CRC32): its new
            // bytes are read from the file.
            let rewritten = queue
                .taken
                .get(&(id, offset))
                .is_some_and(|&taken| taken != (size, crc32));
            if !rewritten && entry.range_known(&id, offset, size) {
                entry.metrics.verified_skips.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
            entry.metrics.cache_misses.fetch_add(1, Ordering::Relaxed);
            // Not in the cache any more: the article reached its file. par-rs reads it
            // there once its slice is complete.
            if entry.has_written_file(&id) && queue.pending.len() < 4096 {
                queue.pending.push_back(DeferredArticle {
                    file_id: id,
                    offset,
                    crc32,
                    size,
                    bytes: None,
                    committed: true,
                });
                // Taken as written: a later write of it (rare: the cache dropped it unwritten)
                // must not keep a copy that no capture ever takes.
                if queue.captured.len() < LIVE_MARK_LIMIT {
                    queue.captured.insert((id, offset));
                }
                let read_back = entry
                    .metrics
                    .committed_articles
                    .fetch_add(1, Ordering::Relaxed);
                drop(queue);
                // A read-back from disk: the first few are named, to find their cause.
                if read_back < 8 {
                    let message = format!(
                        "Live PAR (job {nzb_id}): article of {} at {offset} ({size} bytes) is read back from its file: not in the cache, and no copy of it was kept in RAM{}",
                        String::from_utf8_lossy(identity.1),
                        entry.resume_reason(),
                    );
                    crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, message.as_bytes());
                }
                return Ok(());
            }
            drop(queue);
            return Err(live_error(
                "live article cache",
                "cache bytes unavailable; committed replay required",
            ));
        };
        if bytes.len() as u64 != size || bytes.capacity() as u64 > size {
            return Err(live_error(
                "live article snapshot",
                "snapshot size differs from admitted payload",
            ));
        }
        ensure_current_generation(nzb_id, &entry)?;
        queue.bytes = next.unwrap();
        // Bytes kept aside for it (a write that ran first) are not needed any more; else
        // its coming cache write has nothing to hand over.
        // (Kept from before the session: written already, no write is to come.)
        if let Some(old) = queue.stash.remove(&(id, offset)) {
            queue.bytes -= old.len() as u64;
        } else if !presession && queue.captured.len() < LIVE_MARK_LIMIT {
            queue.captured.insert((id, offset));
        }
        ActiveStreamingSession::note_taken(&mut queue, id, offset, size, crc32);
        queue.pending.push_back(DeferredArticle {
            file_id: id,
            offset,
            crc32,
            size,
            bytes: Some(bytes),
            committed: presession && entry.has_written_file(&id),
        });
        if !presession {
            entry
                .metrics
                .captured_articles
                .fetch_add(1, Ordering::Relaxed);
        }
        entry
            .metrics
            .captured_bytes
            .fetch_add(size, Ordering::Relaxed);
        Ok(())
    })();
    if result.is_err() {
        entry
            .metrics
            .capture_refusals
            .fetch_add(1, Ordering::Relaxed);
    }
    Some(entry.record(result))
}

/// Capture a permanent failure without waiting for a hash/fold operation.
#[cfg(test)]
pub(crate) fn streaming_session_defer_failure(
    nzb_id: i32,
    identity: (&[u8], &[u8]),
    offset: u64,
    size: u64,
) -> Option<Result<(), RepairError>> {
    streaming_session_defer_failure_for_queue(nzb_id, (None, identity.0, identity.1), offset, size)
}

pub(crate) fn streaming_session_defer_failure_for_queue(
    nzb_id: i32,
    identity: (Option<i32>, &[u8], &[u8]),
    offset: u64,
    size: u64,
) -> Option<Result<(), RepairError>> {
    let entry = active_streaming_session(nzb_id)?;
    Some(entry.record((|| {
        ensure_current_generation(nzb_id, &entry)?;
        let id = match live_source_id(&entry, identity.0, identity.1, identity.2) {
            Ok(id) => id,
            Err(error) => {
                // A file not bound yet loses its first article: it cannot bind from RAM.
                if let (Some(queue_id), true) = (identity.0, offset == 0) {
                    entry.release_unbound(queue_id);
                }
                return Err(error);
            }
        };
        if size == 0
            || offset
                .checked_add(size)
                .is_none_or(|end| end > entry.file_lengths[&id])
        {
            return Err(live_error(
                "live failure snapshot",
                "invalid accepted range",
            ));
        }
        let mut queue = entry.articles.lock().unwrap_or_else(|e| e.into_inner());
        if queue.pending.len() >= 4096 {
            return Err(live_error(
                "live failure snapshot",
                "event limit reached; committed replay required",
            ));
        }
        queue.pending.push_back(DeferredArticle {
            file_id: id,
            offset,
            size,
            crc32: 0,
            bytes: None,
            committed: false,
        });
        Ok(())
    })()))
}

/// Surface one fallback warning per generation rather than flooding the log for
/// each cache miss. The detailed last error remains available separately.
pub(crate) fn streaming_session_take_warning(nzb_id: i32) -> Option<String> {
    let entry = active_streaming_session(nzb_id)?;
    if entry.session.is_cancelled() {
        return None;
    }
    let warning = entry
        .last_error
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()?;
    entry
        .warning_reported
        .compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
        .ok()
        .map(|_| warning)
}

impl ActiveStreamingSession {
    fn queued_bytes(&self) -> u64 {
        self.articles.lock().unwrap_or_else(|e| e.into_inner()).bytes
    }

    /// While new downloads are held no article completes, and completions are what start
    /// drains: a thread of its own drains the queue for the hold (one at a time). It ends
    /// once the queue is empty, the hold is over, or after twice the hold's bound.
    fn kick_drain(self: &Arc<Self>, nzb_id: i32) {
        if self.drain_kicked.swap(true, Ordering::AcqRel) {
            return;
        }
        let entry = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("live-par-drain".to_owned())
            .spawn(move || {
                let started = std::time::Instant::now();
                while started.elapsed() < 2 * LIVE_HOLD_MAX && !entry.session.is_cancelled() {
                    // Another thread draining (or a repair) holds the operation lock: wait.
                    if matches!(streaming_session_drain_articles(nzb_id), Some(Ok(n)) if n > 0) {
                        continue;
                    }
                    if entry.pending_articles() == 0
                        || entry.hold_since_ms.load(Ordering::Relaxed) == 0
                    {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                entry.drain_kicked.store(false, Ordering::Release);
            });
        if spawned.is_err() {
            self.drain_kicked.store(false, Ordering::Release);
        }
    }
}

/// When a hold of new downloads was last reported ([`live_hold_clock_ms`]), 0 if never.
static LIVE_HOLD_SEEN_MS: AtomicU64 = AtomicU64::new(0);

/// A job's new downloads were held within the last 100 ms: the coordinator keeps polling
/// (no standby) so they resume as soon as the hashers catch up.
pub(crate) fn streaming_session_holding() -> bool {
    let seen = LIVE_HOLD_SEEN_MS.load(Ordering::Relaxed);
    seen != 0 && live_hold_clock_ms().saturating_sub(seen) < 100
}

/// Backpressure from live PAR on the downloads: true while job `nzb_id`'s snapshot queue
/// holds more than its `hold_bytes`, and the coordinator starts no new article of the job
/// meanwhile. When the hashers are slower than the line, downloads slow to their pace
/// instead of the queue filling, every further article being parked and read back from
/// disk (hashed either way, so nothing is gained but the read), and the free ParBuffer the
/// queue borrows starving RAM staging. A hold in which the queue does not shrink for
/// [`LIVE_HOLD_MAX`] (the drain is held up, e.g. by a repair) is dropped until the queue
/// falls below `hold_bytes`. Logged once per job; totals in its I/O line. No I/O, no wait: the caller
/// holds the daemon queue lock.
pub(crate) fn streaming_session_holds_downloads(nzb_id: i32) -> bool {
    let Some(entry) = active_streaming_session(nzb_id) else {
        return false;
    };
    let now = live_hold_clock_ms();
    let since = entry.hold_since_ms.load(Ordering::Relaxed);
    let queued = entry.queued_bytes();
    if entry.session.is_cancelled() || queued < entry.hold_bytes {
        if since != 0 {
            entry.hold_since_ms.store(0, Ordering::Relaxed);
            if since != u64::MAX {
                entry.metrics.held_downloads.fetch_add(1, Ordering::Relaxed);
                entry
                    .metrics
                    .held_ns
                    .fetch_add(now.saturating_sub(since).saturating_mul(1_000_000), Ordering::Relaxed);
            }
        }
        return false;
    }
    if since == u64::MAX {
        return false;
    }
    LIVE_HOLD_SEEN_MS.store(now, Ordering::Relaxed);
    entry.kick_drain(nzb_id);
    if since == 0 {
        entry.hold_since_ms.store(now.max(1), Ordering::Relaxed);
        entry.hold_low.store(queued, Ordering::Relaxed);
        entry.hold_progress_ms.store(now, Ordering::Relaxed);
        if !entry.hold_logged.swap(true, Ordering::Relaxed) {
            let message = format!(
                "Live PAR (job {nzb_id}): new downloads wait for hashing to catch up ({} MB queued); they go on at its pace",
                queued >> 20
            );
            crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, message.as_bytes());
        }
        return true;
    }
    // A big backlog takes a while to drain; only a drain making no progress gives up.
    if queued < entry.hold_low.load(Ordering::Relaxed) {
        entry.hold_low.store(queued, Ordering::Relaxed);
        entry.hold_progress_ms.store(now, Ordering::Relaxed);
    }
    let progress = entry.hold_progress_ms.load(Ordering::Relaxed);
    if now.saturating_sub(progress) >= LIVE_HOLD_MAX.as_millis() as u64 {
        // Given up until the queue falls below the mark.
        entry.hold_since_ms.store(u64::MAX, Ordering::Relaxed);
        entry.metrics.held_downloads.fetch_add(1, Ordering::Relaxed);
        entry
            .metrics
            .held_ns
            .fetch_add(now.saturating_sub(since).saturating_mul(1_000_000), Ordering::Relaxed);
        entry.metrics.hold_timeouts.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    true
}

/// Milliseconds on a monotonic clock that starts an hour in (any hold's start minus its
/// bound stays positive), never 0 or `u64::MAX` (the hold's markers).
fn live_hold_clock_ms() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let start = *START.get_or_init(std::time::Instant::now);
    (start.elapsed().as_millis() as u64)
        .saturating_add(3_600_000)
        .min(u64::MAX - 1)
}

/// Consume owned snapshots outside the daemon queue lock. Another active drain
/// retains ownership; the coordinator will retry on its next tick.
pub(crate) fn streaming_session_drain_articles(nzb_id: i32) -> Option<Result<usize, RepairError>> {
    let entry = active_streaming_session(nzb_id)?;
    let _operation = match entry.operation.try_lock() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return Some(Ok(0)),
    };
    Some(drain_live_articles_locked(nzb_id, &entry))
}

fn drain_live_articles_locked(
    nzb_id: i32,
    entry: &Arc<ActiveStreamingSession>,
) -> Result<usize, RepairError> {
    entry.record((|| {
        entry.apply_target_paths()?;
        // A drain lasts as long as articles keep arriving: one that starts with a short
        // queue still takes helpers once it grows (`drain_live_articles_parallel`).
        let count = if entry.hash_workers <= 1 {
            let mut count = 0;
            loop {
                ensure_current_generation(nzb_id, entry)?;
                let Some(article) = take_live_article(entry) else {
                    break;
                };
                drain_live_article(nzb_id, entry, article)?;
                count += 1;
            }
            count
        } else {
            drain_live_articles_parallel(nzb_id, entry)?
        };
        if entry.staged_due.swap(false, Ordering::AcqRel) {
            entry.complete_staged_slices(nzb_id)?;
        }
        Ok(count)
    })())
}

/// Which queued articles may fold beside others: those that bring bytes. A failure, or an
/// article par-rs reads from its file, waits until every article taken before it folded and
/// folds alone, so the order a slice sees arrivals and losses in stays the queue's.
fn folds_alongside(article: &DeferredArticle) -> bool {
    article.bytes.is_some()
}

#[derive(Default)]
struct DrainGate {
    /// Articles (file, offset) folding beside each other now.
    in_flight: Vec<(FileId, u64)>,
    /// An article that must fold alone waits for, or is in, its turn.
    exclusive: bool,
    /// An error stops every thread; the first one is returned.
    error: Option<RepairError>,
    count: usize,
}

/// The drain on up to `helpers + 1` threads: the caller's (which holds the operation lock,
/// so no repair or completion replay runs meanwhile) and scoped helpers, started while the
/// queue holds more articles than threads fold (a drain runs as long as articles keep
/// arriving). Each takes the next queued article and folds it; par-rs verifies and folds
/// concurrent payloads on their own threads (one lock per syndrome slot). A repeat of an
/// article still folding, a failure and an article without bytes fold alone
/// ([`folds_alongside`]).
fn drain_live_articles_parallel(
    nzb_id: i32,
    entry: &Arc<ActiveStreamingSession>,
) -> Result<usize, RepairError> {
    let gate = Mutex::new(DrainGate::default());
    let turn = std::sync::Condvar::new();
    // One article: false once the queue is empty or the drain stopped.
    let step = || -> bool {
        let mut state = gate.lock().unwrap_or_else(|e| e.into_inner());
        let (article, alone) = loop {
            if state.error.is_some() {
                return false;
            }
            if state.exclusive {
                state = turn.wait(state).unwrap_or_else(|e| e.into_inner());
                continue;
            }
            let alongside = {
                let queue = entry.articles.lock().unwrap_or_else(|e| e.into_inner());
                match queue.pending.front() {
                    None => return false,
                    Some(next) => {
                        folds_alongside(next)
                            && !state.in_flight.contains(&(next.file_id, next.offset))
                    }
                }
            };
            if alongside {
                let Some(article) = take_live_article(entry) else {
                    return false;
                };
                let key = article.article.as_ref().map(|a| (a.file_id, a.offset));
                state.in_flight.extend(key);
                break (article, false);
            }
            state.exclusive = true;
            while !state.in_flight.is_empty() && state.error.is_none() {
                state = turn.wait(state).unwrap_or_else(|e| e.into_inner());
            }
            let article = if state.error.is_none() {
                take_live_article(entry)
            } else {
                None
            };
            let Some(article) = article else {
                state.exclusive = false;
                turn.notify_all();
                return false;
            };
            break (article, true);
        };
        drop(state);
        let key = article.article.as_ref().map(|a| (a.file_id, a.offset));
        let result = ensure_current_generation(nzb_id, entry)
            .and_then(|()| drain_live_article(nzb_id, entry, article));
        let mut state = gate.lock().unwrap_or_else(|e| e.into_inner());
        if alone {
            state.exclusive = false;
        } else if let Some(position) =
            key.and_then(|key| state.in_flight.iter().position(|k| *k == key))
        {
            state.in_flight.swap_remove(position);
        }
        let more = match result {
            Ok(()) => {
                state.count += 1;
                true
            }
            Err(error) => {
                if state.error.is_none() {
                    state.error = Some(error);
                }
                false
            }
        };
        drop(state);
        turn.notify_all();
        more
    };
    let running = AtomicUsize::new(0);
    // Wall time is charged once, by this thread, for the whole drain: the helpers' own
    // folds are not timed again (`timed` charges only the outermost call on a thread).
    entry.timed(nzb_id, || {
        std::thread::scope(|scope| {
            let mut spawn_failed = false;
            // Helpers with their scratch lent (`drain_helpers`), asked for once the queue
            // first holds more than one article.
            let mut helpers = None;
            loop {
                let backlog = entry.pending_articles();
                if helpers.is_none() && backlog > 1 {
                    helpers = Some(entry.drain_helpers());
                }
                // Helpers leave when the queue runs dry; new ones start when it grows again.
                while !spawn_failed
                    && running.load(Ordering::Acquire) < helpers.unwrap_or(0)
                    && backlog > running.load(Ordering::Acquire) + 1
                {
                    running.fetch_add(1, Ordering::AcqRel);
                    let spawned = std::thread::Builder::new()
                        .name("live-par-hash".to_owned())
                        .spawn_scoped(scope, || {
                            LIVE_PAR_TIMING.with(|timing| timing.set(true));
                            while step() {}
                            running.fetch_sub(1, Ordering::AcqRel);
                        });
                    if spawned.is_err() {
                        running.fetch_sub(1, Ordering::AcqRel);
                        spawn_failed = true;
                    }
                }
                if !step() {
                    break;
                }
            }
        });
    });
    let state = gate.into_inner().unwrap_or_else(|e| e.into_inner());
    match state.error {
        Some(error) => Err(error),
        None => Ok(state.count),
    }
}

/// Folds one queued article (`drain_live_articles_locked`): a parked or renamed-away one
/// counts as consumed; any other error ends the drain.
fn drain_live_article(
    nzb_id: i32,
    entry: &Arc<ActiveStreamingSession>,
    article: LiveArticleLease,
) -> Result<(), RepairError> {
    let mut result = entry.timed(nzb_id, || article.fold());
    // Staging that a loan of free ParBuffer enlarges enough takes the article after
    // all: not a refusal. A shortfall no loan covers parks the article's slices,
    // read back whole from its file once complete; without a known file it is
    // refused and reported. Since par-rs M6f a RAM-only article that completes a
    // slice partly committed on disk is no longer refused ("RAM-only slice
    // coverage"): par-rs reads only the committed gap, or keeps the RAM bytes staged
    // until `complete_staged_slices`. Only a full partial-slice staging cap parks.
    // Drain threads overrunning together: a loan another thread made may cover this
    // article's shortfall as it was measured but not once theirs is staged too, so
    // lend again while each loan helps, a bounded number of times.
    for _ in 0..=entry.hash_workers {
        if !matches!(&result, Err(error) if entry.lend_memory_with(error, true)) {
            break;
        }
        result = entry.timed(nzb_id, || article.fold());
    }
    // Bytes in their file as well that no loan made room for: par-rs takes them as
    // committed (it reads the slice's gaps back from the file at its completion).
    if matches!(&result, Err(RepairError::StreamingMemoryLimit { .. }))
        && article
            .article
            .as_ref()
            .is_some_and(|a| a.committed && a.bytes.is_some())
    {
        if entry.metrics.staging_fallbacks.fetch_add(1, Ordering::Relaxed) == 0 {
            let message = format!(
                "Live PAR (job {nzb_id}): partial-slice staging is full and no ParBuffer is left to lend: par-rs reads the slices of bytes kept in RAM back from their file"
            );
            crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, message.as_bytes());
        }
        result = entry.timed(nzb_id, || article.fold_as_committed());
    }
    // Only while its cache write is still to come (it hands the bytes over again);
    // after it, the refusal is reported and the completion replay covers it.
    let parked = matches!(&result, Err(RepairError::StreamingMemoryLimit { .. }))
        && article.article.as_ref().is_some_and(|a| {
            a.bytes.is_some()
                && entry.write_pending(a.file_id, a.offset)
                && entry.await_commit(a.file_id, a.offset, a.size, a.crc32)
        });
    // The file was renamed (completed) before par-rs learned its new path: an article
    // read from its file, or a slice par-rs completes from the file, finds nothing
    // there. Its completion replay covers it: no warning, and the drain goes on.
    let renamed = article
        .article
        .as_ref()
        .is_some_and(|a| renamed_away(&result, a.committed));
    let parked = parked || renamed;
    // An article that arrived (bytes, or in its file), not one that failed for good:
    // a slice it turns Damaged failed its own check.
    let arrived = article
        .article
        .as_ref()
        .is_some_and(|a| a.bytes.is_some() || a.committed);
    drop(article);
    if parked {
        return Ok(());
    }
    let outcome = result?;
    if arrived {
        entry.note_bad_slices(&outcome.events);
    }
    ensure_current_generation(nzb_id, entry)?;
    entry.unpause(outcome.unpause.as_ref());
    entry.note_admission_progress();
    // The fold that verifies the last other slice rebuilds the damaged ones: hand
    // them on at once, not after the rest of the queue.
    entry.hand_over_rebuilt();
    Ok(())
}

/// An article's fold failed only because its file was renamed away: any I/O error for one
/// par-rs reads from its file (`committed`), a missing file for one from RAM (par-rs may
/// complete its slice from the file).
fn renamed_away<T>(result: &Result<T, RepairError>, committed: bool) -> bool {
    match result {
        Err(RepairError::Io { source, .. }) => {
            committed || source.kind() == std::io::ErrorKind::NotFound
        }
        _ => false,
    }
}

impl ActiveStreamingSession {
    /// Keeps the slices `events` turned Damaged (see `bad_slices`).
    fn note_bad_slices(&self, events: &[SliceEvent]) {
        let mut bad = self.bad_slices.lock().unwrap_or_else(|e| e.into_inner());
        let now = std::time::Instant::now();
        for event in events.iter().filter(|e| e.state == SliceState::Damaged) {
            let known = bad
                .iter()
                .any(|(f, s, _)| *f == event.file_id && *s == event.slice_idx);
            if bad.len() < LIVE_STASH_LIMIT && !known {
                bad.push((event.file_id, event.slice_idx, now));
            }
        }
    }
}

/// True when live PAR of job `nzb_id` has verified every slice of file `name` that `ranges`
/// (offset, length) touch, with the file complete and no rebuilt slice of it waiting for its
/// second look: bytes direct unpack declared damaged there are good on disk now (repaired by
/// live PAR, or found good after all). False when unknown (no session, no ranges).
pub(crate) fn streaming_session_ranges_good(nzb_id: i32, name: &[u8], ranges: &[(u64, u64)]) -> bool {
    let Some(entry) = active_streaming_session(nzb_id) else {
        return false;
    };
    let Some(id) = entry.session.file_id_by_name(name) else {
        return false;
    };
    if ranges.is_empty()
        || !entry
            .completed_sources
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&id)
        || entry
            .rebuilt_recheck
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|(f, _, _)| *f == id)
        || entry
            .rechecking
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&id)
    {
        return false;
    }
    let Ok(states) = entry.session.slice_states(&id) else {
        return false;
    };
    // A slice verified and then changed on disk stays VerifiedGood in par-rs: diverged.
    let diverged: Vec<usize> = entry
        .session
        .diverged_slices()
        .into_iter()
        .filter(|(f, _)| *f == id)
        .map(|(_, s)| s)
        .collect();
    let size = entry.session.slice_size().max(1);
    ranges.iter().all(|&(off, len)| {
        let first = (off / size) as usize;
        let last = (off.saturating_add(len.max(1)) - 1) / size;
        (first..=last as usize).all(|s| {
            states.get(s) == Some(&SliceState::VerifiedGood) && !diverged.contains(&s)
        })
    })
}

/// How long a slice live PAR found damaged stays so before direct unpack takes it as bad.
const BAD_SLICE_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

/// Byte ranges (offset, length) of file `name` of job `nzb_id` whose slice failed its own
/// check on an article that arrived whole and is still damaged now: taken, each once. Direct
/// unpack declares them holes (see `progressive_unpack::persistent`). Empty without a live
/// session or such a slice; cheap then (one lock, no name lookup).
pub(crate) fn streaming_session_take_bad_slices(nzb_id: i32, name: &[u8]) -> Vec<(u64, u64)> {
    let Some(entry) = active_streaming_session(nzb_id) else {
        return Vec::new();
    };
    if entry.bad_slices.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
        return Vec::new();
    }
    let Some(id) = entry.session.file_id_by_name(name) else {
        return Vec::new();
    };
    // Only once its file is complete (every byte on disk) and the damage has lasted past the
    // grace in which par-rs checks a slice again that it counted damaged while bytes it read
    // from the file were not final yet (seen re-verified within 4-8 s).
    if !entry
        .completed_sources
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&id)
    {
        return Vec::new();
    }
    let now = std::time::Instant::now();
    let taken: Vec<usize> = {
        let mut bad = entry.bad_slices.lock().unwrap_or_else(|e| e.into_inner());
        let mut taken = Vec::new();
        bad.retain(|(file, slice, at)| {
            if *file == id && now.duration_since(*at) >= BAD_SLICE_GRACE {
                taken.push(*slice);
                false
            } else {
                true
            }
        });
        taken
    };
    let size = entry.session.slice_size();
    let mut ranges: Vec<(u64, u64)> = taken
        .into_iter()
        .filter(|&slice| {
            matches!(entry.session.slice_state(&id, slice), Ok(SliceState::Damaged))
        })
        .map(|slice| (slice as u64 * size, size))
        .collect();
    ranges.sort_unstable();
    ranges
}

/// Queue file `identity` of job `nzb_id` is at `path` now (completed, possibly renamed since):
/// par-rs reads and back-fills it there (`set_target_path`, applied before the next fold or
/// repair). Metadata only; callers may hold the queue lock.
pub(crate) fn streaming_session_note_file_path(
    nzb_id: i32,
    identity: (Option<i32>, &[u8], &[u8]),
    path: &Path,
) {
    let Some(entry) = active_streaming_session(nzb_id) else {
        return;
    };
    if let Ok(id) = live_source_id(&entry, identity.0, identity.1, identity.2) {
        entry.note_written(id, path);
    }
}

/// The direct renamer renames completed queue file `queue_id` of job `nzb_id` in place, to
/// `name` at `path`, by `rename` (returning whether it moved the file, and the errno). Called
/// under the queue lock and the job's target naming lock. Without a live session it just
/// renames. With one, it renames only while live PAR can follow: no repair holds its write
/// barrier (its targets may be open by their old names) and no session operation runs
/// (par-rs reads nothing by the old path meanwhile; the operation lock is only tried, never
/// waited for, under the queue lock). Then live PAR binds the file under its new name (the
/// namespace proof checks that it still names the same PAR destination, else the session
/// stops) and reads, back-fills and repairs it at `path` from its next operation on; a
/// completion or repair captured before the rename sees it ([`ActiveStreamingSession::renamed`]).
/// `None`, having renamed nothing, when live PAR cannot follow now: the caller leaves the
/// file under its name (post-processing's par-rename names it).
pub(crate) fn streaming_session_follow_rename(
    nzb_id: i32,
    queue_id: i32,
    name: &[u8],
    path: &Path,
    wait: std::time::Duration,
    rename: impl FnOnce() -> (bool, i32),
) -> Option<(bool, i32)> {
    let Some(entry) = active_streaming_session(nzb_id) else {
        return Some(rename());
    };
    if entry.session.is_cancelled() || entry.writers.repair_pending() {
        return None;
    }
    // A session operation (an article drain, a completion's slice) is short; wait for it up
    // to `wait`, by trying only: an operation never waits for the queue lock held here, and
    // if one did, the bounded wait just ends (the caller retries outside the queue lock).
    let deadline = std::time::Instant::now() + wait;
    let _operation = loop {
        match entry.operation.try_lock() {
            Ok(guard) => break guard,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Err(std::sync::TryLockError::WouldBlock) => return None,
        }
    };
    if entry.writers.repair_pending() {
        return None;
    }
    let result = rename();
    if !result.0 {
        return Some(result);
    }
    entry.renames.fetch_add(1, Ordering::AcqRel);
    {
        let mut renamed = entry.renamed.lock().unwrap_or_else(|e| e.into_inner());
        if renamed.len() < 65536 || renamed.contains_key(&queue_id) {
            renamed.insert(queue_id, (name.to_vec(), path.to_path_buf()));
        }
    }
    if let Ok(id) = live_source_id(&entry, Some(queue_id), name, &[]) {
        entry.note_written(id, path);
    }
    Some(result)
}

/// Outcome of letting an active live PAR session follow an in-place `.par2` direct rename.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FollowParRename {
    /// No active session, or rename ran under the operation lock with `par_name` updated.
    Done((bool, i32)),
    /// Session is busy (`operation` lock held or repair pending): retry once idle.
    Busy,
    /// Session cannot follow (already cancelled, or turned-away recovery slices reference
    /// paths on disk): caller must cancel live PAR before renaming.
    CannotFollow,
}

/// Lets job `nzb_id`'s live PAR session follow an in-place rename of a `.par2` file from
/// `old_name` to `new_name` at `new_path` without cancelling verification. Runs `rename` under
/// the session's operation lock (recording the new path in `renamed` and updating `par_name`
/// if it matched `old_name`) once no repair or session operation is active, unless turned-away
/// recovery slices reference paths on disk.
pub(crate) fn streaming_session_follow_par_rename(
    nzb_id: i32,
    queue_id: i32,
    old_name: &[u8],
    new_name: &[u8],
    new_path: &Path,
    wait: std::time::Duration,
    rename: impl FnOnce() -> (bool, i32),
) -> FollowParRename {
    let Some(entry) = active_streaming_session(nzb_id) else {
        return FollowParRename::Done(rename());
    };
    if entry.session.is_cancelled() {
        return FollowParRename::CannotFollow;
    }
    if entry.writers.repair_pending() {
        return FollowParRename::Busy;
    }
    let deadline = std::time::Instant::now() + wait;
    let _operation = loop {
        match entry.operation.try_lock() {
            Ok(guard) => break guard,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Err(std::sync::TryLockError::WouldBlock) => return FollowParRename::Busy,
        }
    };
    if entry.session.is_cancelled() {
        return FollowParRename::CannotFollow;
    }
    if entry.writers.repair_pending() {
        return FollowParRename::Busy;
    }
    if entry.session.turned_away_recovery_slices() > 0 {
        return FollowParRename::CannotFollow;
    }
    let result = rename();
    if result.0 {
        {
            let mut renamed = entry.renamed.lock().unwrap_or_else(|e| e.into_inner());
            if renamed.len() < 65536 || renamed.contains_key(&queue_id) {
                renamed.insert(queue_id, (new_name.to_vec(), new_path.to_path_buf()));
            }
        }
        let mut par_name = entry.par_name.lock().unwrap_or_else(|e| e.into_inner());
        if par_name.as_slice() == old_name {
            *par_name = new_name.to_vec();
        }
    }
    FollowParRename::Done(result)
}

/// Waits, at most `timeout` and without any queue lock, until the download's live PAR
/// session could follow a rename: no session, or no session operation running and no
/// repair admitted. Returns early with `false` when `stopped` is set.
pub(crate) fn streaming_session_wait_idle(
    nzb_id: i32,
    timeout: std::time::Duration,
    stopped: &std::sync::atomic::AtomicBool,
) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if stopped.load(Ordering::Acquire) {
            return false;
        }
        let Some(entry) = active_streaming_session(nzb_id) else {
            return true;
        };
        if entry.session.is_cancelled() {
            return true;
        }
        let idle = !entry.writers.repair_pending()
            && match entry.operation.try_lock() {
                Ok(_) | Err(std::sync::TryLockError::Poisoned(_)) => true,
                Err(std::sync::TryLockError::WouldBlock) => false,
            };
        if idle {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        drop(entry);
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

/// The article cache wrote `items` (offset, bytes) of a queue file, into its DirectWrite
/// file when `in_file` (else into article temporaries). Live PAR takes what it still needs
/// of them from these bytes, never from the file (see `articles_written`). No I/O; the
/// cache thread calls it after its write. Returns how many waiting articles were queued.
pub(crate) fn streaming_session_articles_written(
    nzb_id: i32,
    identity: (Option<i32>, &[u8], &[u8]),
    in_file: bool,
    items: &[(u64, &[u8])],
) -> usize {
    if let Some(queue_id) = identity.0 {
        let offsets: Vec<u64> = items.iter().map(|&(offset, _)| offset).collect();
        presession_drop(nzb_id, queue_id, &offsets);
    }
    let Some(entry) = active_streaming_session(nzb_id) else {
        return 0;
    };
    if entry.session.is_cancelled() || items.is_empty() {
        return 0;
    }
    let Ok(id) = live_source_id(&entry, identity.0, identity.1, identity.2) else {
        return 0;
    };
    entry.articles_written(id, in_file, items)
}

/// File completion wrote `items` (offset, bytes) of a data file's cached articles, into its
/// DirectWrite file when `in_file`, and frees them next: live PAR keeps what it has not
/// captured yet, as for a cache flush (`articles_written`), except bytes for a pending
/// back-fill (the completion keeps those itself). No I/O.
pub(crate) fn streaming_session_articles_completed(
    nzb_id: i32,
    identity: (Option<i32>, &[u8], &[u8]),
    in_file: bool,
    items: &[(u64, &[u8])],
) -> usize {
    if let Some(queue_id) = identity.0 {
        let offsets: Vec<u64> = items.iter().map(|&(offset, _)| offset).collect();
        presession_drop(nzb_id, queue_id, &offsets);
    }
    let Some(entry) = active_streaming_session(nzb_id) else {
        return 0;
    };
    if entry.session.is_cancelled() || items.is_empty() {
        return 0;
    }
    let Ok(id) = live_source_id(&entry, identity.0, identity.1, identity.2) else {
        return 0;
    };
    entry.hand_over_written(id, in_file, items)
}

/// Bytes RustyGet wrote for a job before its live session could take them: articles written
/// before the session started (the par2 index has to arrive and be parsed first, and the
/// start runs after that), and recovery volume articles written
/// before the volume's size was known. Kept, within [`presession_limit`] for all jobs (a job
/// past its fair share gives copies back to one that needs room), for the capture (data files, `presession_take`) or the
/// recovery volume's tee (`presession_take_file`), so par-rs never reads them back. Every item
/// is a copy of bytes already written successfully. Dropped after [`PRESESSION_TTL`] (a job
/// whose session never starts), when taken, and with the job's session or the job.
#[derive(Default)]
struct PresessionKept {
    jobs: HashMap<i32, PresessionJob>,
    bytes: u64,
    /// Jobs some of whose bytes were not kept (or were given back) for want of room: logged
    /// once, when a session of the job starts and has to read them back.
    overflowed: std::collections::HashSet<i32>,
}

struct PresessionJob {
    since: std::time::Instant,
    /// By queue file id and offset.
    articles: HashMap<(i32, u64), Vec<u8>>,
}

pub(crate) const PRESESSION_LIMIT: u64 = 64 << 20;

/// What the pre-session store may hold for every job together: [`PRESESSION_LIMIT`], and at
/// most a quarter of the effective ParBuffer, so it shrinks with it under memory pressure.
/// Not leased from the live budget pool itself: the store exists to feed a session at the
/// moment that session leases its own budget from the pool, and a lease held by the store
/// then could refuse the very session it was kept for. Nothing is kept at critical memory
/// pressure (every caller checks the tier).
pub(crate) fn presession_limit() -> u64 {
    PRESESSION_LIMIT.min(effective_live_pool_bytes() / 4)
}

fn presession_job_bytes(job: &PresessionJob) -> u64 {
    job.articles.values().map(|b| b.len() as u64).sum()
}

/// A job's fair share of `limit`: an even split among the jobs kept for, `nzb_id` included.
fn presession_fair_share(kept: &PresessionKept, nzb_id: i32, limit: u64) -> u64 {
    let jobs = kept.jobs.len() as u64 + u64::from(!kept.jobs.contains_key(&nzb_id));
    limit / jobs.max(1)
}

/// Bytes `nzb_id` may still keep: the free room, plus what other jobs hold past their fair
/// share while `nzb_id` is under its own.
fn presession_room_locked(kept: &PresessionKept, nzb_id: i32, limit: u64) -> u64 {
    let free = limit.saturating_sub(kept.bytes);
    let fair = presession_fair_share(kept, nzb_id, limit);
    let own = kept.jobs.get(&nzb_id).map_or(0, presession_job_bytes);
    let over: u64 = kept
        .jobs
        .iter()
        .filter(|(id, _)| **id != nzb_id)
        .map(|(_, job)| presession_job_bytes(job).saturating_sub(fair))
        .sum();
    free + over.min(fair.saturating_sub(own))
}

/// Whether `size` more bytes of job `nzb_id` would be kept now: checked before a copy is
/// made, so a job whose bytes would be refused allocates none.
pub(crate) fn presession_room(nzb_id: i32, size: u64) -> bool {
    presession_room_bytes(nzb_id) >= size
}

/// The bytes job `nzb_id` may still keep (see [`presession_room`]).
pub(crate) fn presession_room_bytes(nzb_id: i32) -> u64 {
    let limit = presession_limit();
    let kept = PRESESSION.lock().unwrap_or_else(|e| e.into_inner());
    presession_room_locked(&kept, nzb_id, limit)
}

/// Makes room for `size` bytes of job `nzb_id` by giving back copies of other jobs past
/// their fair share (one job never holds the store at another's cost). False when the job
/// is past its own share, or nobody else is: the bytes are not kept.
fn presession_make_room(kept: &mut PresessionKept, nzb_id: i32, size: u64, limit: u64) -> bool {
    while kept.bytes.saturating_add(size) > limit {
        let fair = presession_fair_share(kept, nzb_id, limit);
        let own = kept.jobs.get(&nzb_id).map_or(0, presession_job_bytes);
        if own.saturating_add(size) > fair {
            return false;
        }
        let Some((victim, mut held)) = kept
            .jobs
            .iter()
            .filter(|(id, _)| **id != nzb_id)
            .map(|(id, job)| (*id, presession_job_bytes(job)))
            .filter(|(_, held)| *held > fair)
            .max_by_key(|(_, held)| *held)
        else {
            return false;
        };
        let Some(job) = kept.jobs.get_mut(&victim) else {
            return false;
        };
        let mut freed = 0u64;
        // The latest-written copies go first: the earliest are the first a session takes.
        let mut keys: Vec<(i32, u64)> = job.articles.keys().copied().collect();
        keys.sort_unstable();
        while held > fair && kept.bytes - freed + size > limit {
            let Some(key) = keys.pop() else { break };
            let len = job.articles.remove(&key).map_or(0, |b| b.len() as u64);
            held -= len;
            freed += len;
        }
        if job.articles.is_empty() {
            kept.jobs.remove(&victim);
        }
        kept.bytes -= freed;
        if kept.overflowed.len() < 4096 {
            kept.overflowed.insert(victim);
        }
        if freed == 0 {
            return false;
        }
    }
    true
}

const PRESESSION_TTL: std::time::Duration = std::time::Duration::from_secs(120);

static PRESESSION: LazyLock<Mutex<PresessionKept>> =
    LazyLock::new(|| Mutex::new(PresessionKept::default()));

/// Whether a job's written bytes are worth keeping for a live session not running (or not
/// sized) yet: live PAR is on (`LiveParRepair=auto` or `yes`) and the job has par2 files.
/// Every such job hashes inline from its index par2 on; what this store bridges is only the
/// short window before that session runs (the index downloading and being parsed, the start
/// queued, a restart's start), and recovery volume articles written before the volume's size
/// is known. Kept, the session takes them from RAM instead of reading them back from disk.
pub(crate) fn presession_wanted(par_size: i64) -> bool {
    par_size > 0 && crate::options::live_par_repair()
}

/// Jobs whose live start was refused for good (par2 blocks or metadata over the configured
/// ParBuffer; see `queuecoord::LiveRefusal::Permanent`), with the configured ParBuffer bytes it
/// was refused under: no session can start for them while that holds, so nothing is kept
/// for one before it (`presession_wanted_for`). A reload with another ParBuffer makes the
/// entry stale.
static REFUSED_FOR_GOOD: LazyLock<Mutex<HashMap<i32, u64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Records (`Some(configured bytes)`) or clears (`None`) a permanent live start refusal of
/// `nzb_id`.
pub(crate) fn set_live_refused_for_good(nzb_id: i32, configured: Option<u64>) {
    let mut map = REFUSED_FOR_GOOD.lock().unwrap_or_else(|e| e.into_inner());
    match configured {
        Some(bytes) if map.len() < 4096 || map.contains_key(&nzb_id) => {
            map.insert(nzb_id, bytes);
        }
        Some(_) => {}
        None => {
            map.remove(&nzb_id);
        }
    }
}

/// Clears recorded permanent live start refusals across an in-process daemon reload.
pub(crate) fn clear_live_refusals_for_reload() {
    REFUSED_FOR_GOOD
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

/// Whether a live start of `nzb_id` was refused for good under the ParBuffer configured now.
pub(crate) fn live_refused_for_good(nzb_id: i32) -> bool {
    REFUSED_FOR_GOOD
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&nzb_id)
        .is_some_and(|&bytes| bytes == configured_live_pool_bytes())
}

/// [`presession_wanted`] for job `nzb_id`: not for a job refused for good.
pub(crate) fn presession_wanted_for(nzb_id: i32, par_size: i64) -> bool {
    presession_wanted(par_size) && !live_refused_for_good(nzb_id)
}

/// Keeps copies of `items` (offset, bytes written) of queue file `file_id` of job `nzb_id`
/// (see [`PresessionKept`]). No I/O; returns the bytes kept.
pub(crate) fn presession_keep(nzb_id: i32, file_id: i32, items: &[(u64, &[u8])]) -> u64 {
    let now = std::time::Instant::now();
    let limit = presession_limit();
    let mut kept = PRESESSION.lock().unwrap_or_else(|e| e.into_inner());
    // Checked under the store's lock: a permanent refusal marks the job before it forgets the
    // job's kept bytes under this lock (`queuecoord::note_live_start_refusal`), so a write
    // racing it is either forgotten with them or not kept.
    if live_refused_for_good(nzb_id) {
        return 0;
    }
    let mut freed = 0u64;
    let mut expired = Vec::new();
    kept.jobs.retain(|id, job| {
        let keep = now.duration_since(job.since) < PRESESSION_TTL;
        if !keep {
            freed += presession_job_bytes(job);
            expired.push(*id);
        }
        keep
    });
    kept.bytes -= freed;
    for id in expired {
        kept.overflowed.remove(&id);
    }
    let mut added = 0u64;
    let mut refused = 0usize;
    for &(offset, bytes) in items {
        let size = bytes.len() as u64;
        // A copy of an earlier write of this article is stale now: never hand it over.
        let stale = kept
            .jobs
            .get_mut(&nzb_id)
            .and_then(|job| job.articles.remove(&(file_id, offset)));
        kept.bytes -= stale.map_or(0, |b| b.len() as u64);
        if size == 0 {
            continue;
        }
        if kept.bytes.saturating_add(size) > limit
            && !presession_make_room(&mut kept, nzb_id, size, limit)
        {
            refused += 1;
            continue;
        }
        let job = kept.jobs.entry(nzb_id).or_insert_with(|| PresessionJob {
            since: now,
            articles: HashMap::new(),
        });
        job.since = now;
        job.articles.insert((file_id, offset), bytes.to_vec());
        kept.bytes += size;
        added += size;
    }
    kept.jobs.retain(|_, job| !job.articles.is_empty());
    // Logged only if a session of the job starts and misses them (`presession_take`): most
    // jobs kept for never start one.
    if refused > 0 && kept.overflowed.len() < 4096 {
        kept.overflowed.insert(nzb_id);
    }
    added
}

/// Drops kept copies of articles of queue file `file_id` written again at `offsets` (the
/// later write is what is on disk now).
pub(crate) fn presession_drop(nzb_id: i32, file_id: i32, offsets: &[u64]) {
    let mut kept = PRESESSION.lock().unwrap_or_else(|e| e.into_inner());
    let Some(job) = kept.jobs.get_mut(&nzb_id) else {
        return;
    };
    let freed: u64 = offsets
        .iter()
        .filter_map(|offset| job.articles.remove(&(file_id, *offset)))
        .map(|b| b.len() as u64)
        .sum();
    if job.articles.is_empty() {
        kept.jobs.remove(&nzb_id);
    }
    kept.bytes -= freed;
}

/// The kept bytes of the article of queue file `file_id` at `offset` of `size` bytes.
fn presession_take(nzb_id: i32, file_id: i32, offset: u64, size: u64) -> Option<Vec<u8>> {
    let mut kept = PRESESSION.lock().unwrap_or_else(|e| e.into_inner());
    let taken = presession_take_locked(&mut kept, nzb_id, file_id, offset, size);
    let missed_overflow = taken.is_none() && kept.overflowed.remove(&nzb_id);
    drop(kept);
    if missed_overflow {
        // The session started and reads back from disk what had no room: say so, once a job.
        let message = format!(
            "Live PAR (job {nzb_id}): bytes written before its session passed the {} MB kept for it; par-rs reads the articles past that back from disk",
            presession_limit() >> 20
        );
        crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, message.as_bytes());
    }
    taken
}

fn presession_take_locked(
    kept: &mut PresessionKept,
    nzb_id: i32,
    file_id: i32,
    offset: u64,
    size: u64,
) -> Option<Vec<u8>> {
    let job = kept.jobs.get_mut(&nzb_id)?;
    if job.since.elapsed() >= PRESESSION_TTL {
        let freed: u64 = job.articles.values().map(|b| b.len() as u64).sum();
        kept.jobs.remove(&nzb_id);
        kept.bytes -= freed;
        return None;
    }
    let bytes = job.articles.remove(&(file_id, offset))?;
    let empty = job.articles.is_empty();
    if empty {
        kept.jobs.remove(&nzb_id);
    }
    kept.bytes -= bytes.len() as u64;
    (bytes.len() as u64 == size).then_some(bytes)
}

/// Every kept article of queue file `file_id`, taken.
fn presession_take_file(nzb_id: i32, file_id: i32) -> Vec<(u64, Vec<u8>)> {
    let mut kept = PRESESSION.lock().unwrap_or_else(|e| e.into_inner());
    let Some(job) = kept.jobs.get_mut(&nzb_id) else {
        return Vec::new();
    };
    if job.since.elapsed() >= PRESESSION_TTL {
        let freed: u64 = job.articles.values().map(|b| b.len() as u64).sum();
        kept.jobs.remove(&nzb_id);
        kept.bytes -= freed;
        return Vec::new();
    }
    let keys: Vec<(i32, u64)> = job
        .articles
        .keys()
        .filter(|(file, _)| *file == file_id)
        .copied()
        .collect();
    let taken: Vec<(u64, Vec<u8>)> = keys
        .into_iter()
        .filter_map(|key| job.articles.remove(&key).map(|bytes| (key.1, bytes)))
        .collect();
    if job.articles.is_empty() {
        kept.jobs.remove(&nzb_id);
    }
    kept.bytes -= taken.iter().map(|(_, b)| b.len() as u64).sum::<u64>();
    taken
}

/// A whole recovery volume of `len` bytes from the kept articles of queue file `file_id`,
/// when they cover it exactly (no tee took them: a single-article volume, or one whose every
/// article was written before its size was known). Takes them either way.
fn presession_volume(nzb_id: i32, file_id: i32, len: u64) -> Option<Vec<u8>> {
    let mut items = presession_take_file(nzb_id, file_id);
    items.sort_unstable_by_key(|(offset, _)| *offset);
    let mut bytes = Vec::with_capacity(usize::try_from(len).ok()?);
    for (offset, data) in items {
        if offset != bytes.len() as u64 {
            return None;
        }
        bytes.extend_from_slice(&data);
    }
    (bytes.len() as u64 == len && len > 0).then_some(bytes)
}

/// Drops what is kept for job `nzb_id` (its session ended, or the job left the queue).
pub(crate) fn presession_forget(nzb_id: i32) {
    let mut kept = PRESESSION.lock().unwrap_or_else(|e| e.into_inner());
    kept.overflowed.remove(&nzb_id);
    if let Some(job) = kept.jobs.remove(&nzb_id) {
        kept.bytes -= job.articles.values().map(|b| b.len() as u64).sum::<u64>();
    }
}

#[cfg(test)]
pub(crate) fn presession_bytes_for_test(nzb_id: i32) -> u64 {
    PRESESSION
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .jobs
        .get(&nzb_id)
        .map_or(0, |job| job.articles.values().map(|b| b.len() as u64).sum())
}

/// Room for an article of `size` bytes written straight to disk (no cache buffer): its
/// decoded bytes are kept aside for live PAR's capture, charged to the session's snapshot
/// byte limit (ParBuffer, a cap) while held. `None` without a session or room.
pub(crate) fn streaming_session_reserve_tee(nzb_id: i32, size: u64) -> Option<LiveTee> {
    streaming_session_try_reserve_tee(nzb_id, size).ok()
}

/// Why [`streaming_session_try_reserve_tee`] gave no tee.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TeeRefused {
    /// No session for the job when it looked.
    NoSession,
    /// A session was there and kept nothing (cancelled, empty, or no room).
    Refused,
}

/// [`streaming_session_reserve_tee`], saying whether a session was there to refuse.
pub(crate) fn streaming_session_try_reserve_tee(
    nzb_id: i32,
    size: u64,
) -> Result<LiveTee, TeeRefused> {
    let entry = active_streaming_session(nzb_id).ok_or(TeeRefused::NoSession)?;
    reserve_tee_from(entry, nzb_id, size).ok_or(TeeRefused::Refused)
}

fn reserve_tee_from(
    entry: Arc<ActiveStreamingSession>,
    nzb_id: i32,
    size: u64,
) -> Option<LiveTee> {
    if entry.session.is_cancelled() || size == 0 {
        return None;
    }
    let mut queue = entry.articles.lock().unwrap_or_else(|e| e.into_inner());
    let mut next = queue.bytes.checked_add(size)?;
    let mut limit = entry.article_byte_limit.load(Ordering::Acquire);
    if next > limit && queue.stash.len() < LIVE_STASH_LIMIT {
        // As for a snapshot: a loan of free ParBuffer (at most half of the pool) covers the
        // shortfall rather than letting par-rs read the article back later.
        drop(queue);
        entry.lend_memory(&RepairError::StreamingMemoryLimit {
            context: "live article snapshots",
            required_bytes: next,
            limit_bytes: limit,
        });
        queue = entry.articles.lock().unwrap_or_else(|e| e.into_inner());
        next = queue.bytes.checked_add(size)?;
        limit = entry.article_byte_limit.load(Ordering::Acquire);
    }
    if next > limit || queue.stash.len() >= LIVE_STASH_LIMIT {
        drop(queue);
        // Written to disk with no copy kept: its capture has par-rs read it back.
        entry.metrics.stash_refusals.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    queue.bytes = next;
    drop(queue);
    Some(LiveTee {
        entry: Some(entry),
        nzb_id,
        charged: size,
        bytes: Vec::with_capacity(usize::try_from(size).ok()?),
        void: false,
    })
}

/// The decoded bytes of one article written straight to disk, kept for live PAR's capture
/// so par-rs need not read them back (see [`streaming_session_reserve_tee`]). Its charge
/// returns when it drops, or moves to the kept bytes with [`LiveTee::stash`].
pub(crate) struct LiveTee {
    entry: Option<Arc<ActiveStreamingSession>>,
    nzb_id: i32,
    charged: u64,
    bytes: Vec<u8>,
    void: bool,
}

impl LiveTee {
    /// Appends decoded bytes. More than reserved voids the tee (nothing is kept).
    pub(crate) fn push(&mut self, data: &[u8]) {
        if self.void {
            return;
        }
        if self.bytes.len() as u64 + data.len() as u64 > self.charged {
            self.void = true;
            self.bytes = Vec::new();
            return;
        }
        self.bytes.extend_from_slice(data);
    }

    /// The article is written whole at `offset` of queue file `identity`: keep its bytes for
    /// the capture, when the session that reserved them is still the job's.
    pub(crate) fn stash(mut self, identity: (Option<i32>, &[u8], &[u8]), offset: u64) {
        let Some(entry) = self.entry.take() else {
            return;
        };
        let bytes = std::mem::take(&mut self.bytes);
        let current = !self.void
            && !entry.session.is_cancelled()
            && active_streaming_session(self.nzb_id)
                .is_some_and(|now| now.generation == entry.generation);
        let id = current
            .then(|| live_source_id(&entry, identity.0, identity.1, identity.2).ok())
            .flatten();
        match id {
            Some(id) => entry.stash_charged(id, offset, bytes, self.charged),
            None => {
                entry.articles.lock().unwrap_or_else(|e| e.into_inner()).bytes -= self.charged;
            }
        }
    }
}

impl Drop for LiveTee {
    fn drop(&mut self) {
        if let Some(entry) = self.entry.take() {
            entry.articles.lock().unwrap_or_else(|e| e.into_inner()).bytes -= self.charged;
        }
    }
}

/// Whether live PAR may take its verified slices as proof that a target is whole
/// (`set_trust_verified_slices`). Not when nothing is written (SkipWrite) or the files hold
/// raw articles (RawArticle): the bytes verified are then not the bytes on disk.
fn live_trust_allowed() -> bool {
    crate::options::active_options().is_none_or(|o| {
        let sc = o.scalars();
        sc.skip_write == 0 && sc.raw_article == 0
    })
}

impl ActiveStreamingSession {
    /// par-rs `complete_staged_slices` (M6f): finishes slices whose coverage is complete but
    /// whose committed part was not readable when a RAM-only article completed them, reading
    /// only those committed gaps. Damage it finds asks for recovery as any article would.
    ///
    /// Only a cancellation is an error: any other failure (a gap not readable yet) keeps the
    /// RAM bytes staged in par-rs and is retried after the next flush.
    fn complete_staged_slices(&self, nzb_id: i32) -> Result<(), RepairError> {
        match self.timed(nzb_id, || self.session.complete_staged_slices()) {
            Ok(outcome) => {
                self.unpause(outcome.unpause.as_ref());
                Ok(())
            }
            Err(RepairError::Cancelled) => Err(RepairError::Cancelled),
            Err(_) => Ok(()),
        }
    }

    /// Puts the whole-file read back for this session's remaining repairs: something wrote
    /// into a target that live PAR cannot vouch for (bytes on disk that may differ from the
    /// bytes it verified, and that it was not told about with `on_range_replaced`). Once per
    /// session; logged with the reason.
    fn distrust(&self, nzb_id: i32, reason: &str) {
        if self.trust_revoked.swap(true, Ordering::AcqRel) {
            return;
        }
        self.session.set_trust_verified_slices(false);
        let message = format!(
            "Live PAR (job {nzb_id}): whole-file check kept at repair end: {reason}"
        );
        crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, message.as_bytes());
    }
}

impl ActiveStreamingSession {
    /// Takes the slices decode-ahead rebuilt (`take_rebuilt_slices`) and hands them on. par-rs
    /// checked each against its IFSC checksums and wrote it into its target before queueing
    /// it, so a live extraction reading that file as it is written may read those bytes now
    /// (`livewrite::rebuilt`), instead of waiting for the repair at download end.
    ///
    /// The write order (par-rs `set_decode_ahead`): a writer that still writes bytes of a
    /// lost or corrupt article into a rebuilt slice afterwards undoes the rebuild. Nothing
    /// writes a file once its download completed, so a slice rebuilt in a completed file is
    /// final. One rebuilt while its file is still being written (a retry that wrote a
    /// CRC-failed copy, a late cache flush) is re-verified from its target once the file
    /// completes ([`Self::recheck_rebuilt`]).
    fn hand_over_rebuilt(&self) {
        let rebuilt = self.session.take_rebuilt_slices();
        if rebuilt.is_empty() {
            return;
        }
        let nzb_id = self.metrics.report_nzb_id();
        let completed = self
            .completed_sources
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let paths: HashMap<FileId, PathBuf> = self
            .committed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .paths
            .iter()
            .filter(|(_, (_, applied))| *applied)
            .map(|(id, (path, _))| (*id, path.clone()))
            .collect();
        let bindings: Vec<(i32, FileId)> = self
            .queue_bindings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(queue_id, id)| (*queue_id, *id))
            .collect();
        let mut bytes = 0u64;
        let mut recheck = Vec::new();
        for slice in &rebuilt {
            let len = slice.data.len() as u64;
            bytes += len;
            if !completed.contains(&slice.file_id) {
                recheck.push((slice.file_id, slice.offset, len));
            }
            // par-rs wrote into the target path it was given; a growing volume is read from
            // its direct-write output, so only that same file counts.
            if let Some(path) = paths.get(&slice.file_id) {
                for (queue_id, _) in bindings.iter().filter(|(_, id)| *id == slice.file_id) {
                    crate::livewrite::rebuilt(nzb_id, *queue_id, path, slice.offset, len);
                }
            }
        }
        self.rebuilt_files
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(rebuilt.iter().map(|slice| slice.file_id));
        if !recheck.is_empty() {
            self.rebuilt_recheck
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend(recheck);
        }
        self.metrics
            .rebuilt_ahead_slices
            .fetch_add(rebuilt.len() as u64, Ordering::Relaxed);
        self.metrics
            .rebuilt_ahead_bytes
            .fetch_add(bytes, Ordering::Relaxed);
        // one recovery block per rebuilt slice
        crate::repairsummary::note_live(
            nzb_id,
            rebuilt.len(),
            rebuilt.len(),
            self.session.status().ready_recovery,
        );
        let message = format!(
            "Live PAR (job {nzb_id}): rebuilt {} damaged slice(s) ({:.1} MB) ahead while downloading",
            rebuilt.len(),
            bytes as f64 / (1024.0 * 1024.0)
        );
        crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, message.as_bytes());
    }

    /// File `id`'s download completed: nothing writes into it any more. Re-verifies the
    /// slices decode-ahead rebuilt in it while it was still being written
    /// (`on_range_replaced`, reading only those slices back): a slice something overwrote
    /// since is diverged, so the trusted check at repair end fails it and the set is
    /// repaired from disk instead. Callers hold the operation lock.
    fn recheck_rebuilt(&self, nzb_id: i32, id: FileId) -> Result<(), RepairError> {
        self.rechecking
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id);
        let result = self.recheck_rebuilt_inner(nzb_id, id);
        self.rechecking
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
        result
    }

    fn recheck_rebuilt_inner(&self, nzb_id: i32, id: FileId) -> Result<(), RepairError> {
        self.completed_sources
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id);
        let ranges: Vec<(u64, u64)> = {
            let mut pending = self.rebuilt_recheck.lock().unwrap_or_else(|e| e.into_inner());
            let mut ranges = Vec::new();
            pending.retain(|(file, offset, len)| {
                if *file == id {
                    ranges.push((*offset, *len));
                    false
                } else {
                    true
                }
            });
            ranges
        };
        if ranges.is_empty() {
            return Ok(());
        }
        let mut diverged = 0usize;
        let checked = self.apply_target_paths().and_then(|()| {
            for (offset, len) in &ranges {
                let outcome = self.session.on_range_replaced(&id, *offset, *len, None)?;
                self.unpause(outcome.unpause.as_ref());
                diverged += outcome.unreconcilable().count();
            }
            Ok(())
        });
        if let Err(error) = checked {
            // Not re-verified (par-rs: fall back as for an unreconcilable slice): the
            // whole-file check decides at repair end.
            self.distrust(nzb_id, &format!("a slice rebuilt ahead could not be re-verified ({error})"));
            return Err(error);
        }
        self.metrics
            .rebuilt_rechecked
            .fetch_add(ranges.len() as u64, Ordering::Relaxed);
        if diverged > 0 {
            let message = format!(
                "Live PAR (job {nzb_id}): {diverged} slice(s) rebuilt ahead were overwritten before their file completed; the set is checked from disk at repair end"
            );
            crate::log::log_active_bytes(crate::queuesubsys_host::MK_WARNING, message.as_bytes());
        }
        Ok(())
    }

    /// Rebuilt slices waiting for their file to complete (tests).
    #[cfg(test)]
    fn rebuilt_pending(&self) -> usize {
        self.rebuilt_recheck.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// See [`ActiveStreamingSession::distrust`]. No-op without a live session.
pub(crate) fn streaming_session_distrust(nzb_id: i32, reason: &str) {
    if let Some(entry) = active_streaming_session(nzb_id) {
        entry.distrust(nzb_id, reason);
    }
}

/// Whether live PAR of `nzb_id` still takes verified slices as proof (tests and the log).
#[cfg(test)]
pub(crate) fn streaming_session_trusts_slices(nzb_id: i32) -> Option<bool> {
    active_streaming_session(nzb_id).map(|entry| !entry.trust_revoked.load(Ordering::Acquire))
}

/// The bytes of a recovery volume as they are written, charged to the session's snapshot
/// byte limit (ParBuffer) for the whole volume. Void (kept only as a mark) when there was no
/// room or anything went wrong: the volume is then read back as before.
struct RecoveryTee {
    size: u64,
    charged: u64,
    bytes: Vec<u8>,
    written: std::collections::BTreeMap<u64, u64>,
    covered: u64,
    void: bool,
}

impl ActiveStreamingSession {
    fn release_recovery_tee(&self, tee: RecoveryTee) {
        if tee.charged > 0 {
            self.articles.lock().unwrap_or_else(|e| e.into_inner()).bytes -= tee.charged;
        }
    }

    fn recovery_bytes_written(&self, file_id: i32, size: u64, items: &[(u64, &[u8])]) {
        let mut tees = self.recovery_tees.lock().unwrap_or_else(|e| e.into_inner());
        if !tees.contains_key(&file_id) {
            // Charge the whole volume up front, as a snapshot would be; a loan of free
            // ParBuffer covers a shortfall (charged to the snapshot limit, so lent as for one).
            let teed: u64 = tees.values().map(|tee| tee.charged).sum();
            let charged = (|| {
                let alloc = usize::try_from(size).ok().filter(|&n| n > 0)?;
                let mut queue = self.articles.lock().unwrap_or_else(|e| e.into_inner());
                let mut next = queue.bytes.checked_add(size)?;
                let mut limit = self.article_byte_limit.load(Ordering::Acquire);
                // Room for the volume, and for the tees' half of the limit below.
                let required = next.max(teed.saturating_add(size).saturating_mul(2));
                if required > limit {
                    drop(queue);
                    self.lend_memory(&RepairError::StreamingMemoryLimit {
                        context: "live article snapshots",
                        required_bytes: required,
                        limit_bytes: limit,
                    });
                    queue = self.articles.lock().unwrap_or_else(|e| e.into_inner());
                    next = queue.bytes.checked_add(size)?;
                    limit = self.article_byte_limit.load(Ordering::Acquire);
                }
                // All tees together at most half the limit, so recovery volumes never starve
                // the source articles' snapshots (each of those is a read-back saved too).
                if next > limit || teed.saturating_add(size) > limit / 2 {
                    return None;
                }
                queue.bytes = next;
                Some(alloc)
            })();
            let tee = match charged {
                Some(alloc) => RecoveryTee {
                    size,
                    charged: size,
                    bytes: vec![0u8; alloc],
                    written: std::collections::BTreeMap::new(),
                    covered: 0,
                    void: false,
                },
                None => RecoveryTee {
                    size,
                    charged: 0,
                    bytes: Vec::new(),
                    written: std::collections::BTreeMap::new(),
                    covered: 0,
                    void: true,
                },
            };
            tees.insert(file_id, tee);
        }
        let Some(tee) = tees.get_mut(&file_id) else {
            return;
        };
        if tee.void {
            return;
        }
        for &(offset, data) in items {
            let len = data.len() as u64;
            let end = offset.checked_add(len);
            if tee.size != size || end.is_none_or(|end| end > tee.size) {
                tee.void = true;
                break;
            }
            // The same article again is fine; any other overlap would make `covered` lie.
            match tee.written.get(&offset) {
                Some(&known) if known == len => {}
                Some(_) => {
                    tee.void = true;
                    break;
                }
                None => {
                    let before = tee
                        .written
                        .range(..offset)
                        .next_back()
                        .is_some_and(|(&o, &l)| o + l > offset);
                    let after = tee
                        .written
                        .range(offset..)
                        .next()
                        .is_some_and(|(&o, _)| o < offset + len);
                    if before || after {
                        tee.void = true;
                        break;
                    }
                    tee.written.insert(offset, len);
                    tee.covered += len;
                }
            }
            tee.bytes[offset as usize..(offset + len) as usize].copy_from_slice(data);
        }
        if tee.void {
            if let Some(tee) = tees.remove(&file_id) {
                let charged = tee.charged;
                tees.insert(
                    file_id,
                    RecoveryTee {
                        size: tee.size,
                        charged: 0,
                        bytes: Vec::new(),
                        written: std::collections::BTreeMap::new(),
                        covered: 0,
                        void: true,
                    },
                );
                drop(tees);
                if charged > 0 {
                    self.articles.lock().unwrap_or_else(|e| e.into_inner()).bytes -= charged;
                }
            }
        }
    }

    /// The whole written volume `file_id` (`len` bytes on disk), when every byte of it went
    /// through the tee with no overlap. Takes the tee either way.
    fn take_recovery_bytes(&self, file_id: i32, len: u64) -> Option<RecoveryTee> {
        let tee = self
            .recovery_tees
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&file_id)?;
        if tee.void || tee.size != len || tee.covered != len || tee.bytes.len() as u64 != len {
            self.release_recovery_tee(tee);
            return None;
        }
        Some(tee)
    }
}

/// The article writer wrote `items` (offset, decoded bytes) of recovery volume `file_id`
/// (`size` bytes in all) of job `nzb_id`: keep them for the volume's absorption at its
/// completion. No I/O; called after the write succeeded, before the bytes are freed.
pub(crate) fn streaming_session_recovery_bytes_written(
    nzb_id: i32,
    file_id: i32,
    size: u64,
    items: &[(u64, &[u8])],
) {
    let Some(entry) = active_streaming_session(nzb_id) else {
        return;
    };
    if entry.session.is_cancelled() || items.is_empty() {
        return;
    }
    // Articles written before the session started or the volume's size was known.
    let early = presession_take_file(nzb_id, file_id);
    if !early.is_empty() {
        let early: Vec<(u64, &[u8])> = early.iter().map(|(o, b)| (*o, b.as_slice())).collect();
        entry.recovery_bytes_written(file_id, size, &early);
    }
    entry.recovery_bytes_written(file_id, size, items);
}

/// A write of recovery volume `file_id` failed or bypassed the tee: read it back instead.
pub(crate) fn streaming_session_recovery_void(nzb_id: i32, file_id: i32) {
    let Some(entry) = active_streaming_session(nzb_id) else {
        return;
    };
    let mut tees = entry.recovery_tees.lock().unwrap_or_else(|e| e.into_inner());
    let size = tees.get(&file_id).map_or(0, |tee| tee.size);
    let old = tees.insert(
        file_id,
        RecoveryTee {
            size,
            charged: 0,
            bytes: Vec::new(),
            written: std::collections::BTreeMap::new(),
            covered: 0,
            void: true,
        },
    );
    drop(tees);
    if let Some(old) = old {
        entry.release_recovery_tee(old);
    }
}

/// Whether job `nzb_id`'s live session has recovery slots waiting for a back-fill.
pub(crate) fn streaming_session_needs_backfill(nzb_id: i32) -> bool {
    active_streaming_session(nzb_id)
        .is_some_and(|entry| !entry.session.is_cancelled() && entry.session.needs_backfill())
}

/// Bytes of queue file `identity` RustyGet holds in RAM right after writing them: kept for
/// recovery slots added after their slices verified, so the back-fill need not read them
/// from disk (see `backfill_held`). Returns the bytes kept.
pub(crate) fn streaming_session_backfill_held(
    nzb_id: i32,
    identity: (Option<i32>, &[u8], &[u8]),
    items: &[(u64, &[u8])],
) -> u64 {
    let Some(entry) = active_streaming_session(nzb_id) else {
        return 0;
    };
    if entry.session.is_cancelled() {
        return 0;
    }
    let Ok(id) = live_source_id(&entry, identity.0, identity.1, identity.2) else {
        return 0;
    };
    entry.backfill_held(&id, items)
}

/// Drops recovery volume `file_id`'s tee and its charge (a lost, deleted or failed volume).
pub(crate) fn streaming_session_recovery_forget(nzb_id: i32, file_id: i32) {
    let Some(entry) = active_streaming_session(nzb_id) else {
        return;
    };
    let old = entry
        .recovery_tees
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&file_id);
    if let Some(old) = old {
        entry.release_recovery_tee(old);
    }
}

/// Whether job `nzb_id` has a live session that would take recovery volume bytes.
pub(crate) fn streaming_session_wants_recovery_bytes(nzb_id: i32) -> bool {
    active_streaming_session(nzb_id).is_some_and(|entry| !entry.session.is_cancelled())
}

/// Jobs with queued work, copied under the registry lock without doing repair work.
pub(crate) fn streaming_session_pending_article_jobs() -> Vec<i32> {
    let entries: Vec<_> = STREAMING_SESSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(&id, entry)| (id, Arc::clone(entry)))
        .collect();
    entries
        .into_iter()
        .filter_map(|(id, entry)| {
            if entry.session.is_cancelled() {
                return None;
            }
            let queued = !entry
                .articles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pending
                .is_empty();
            let warning = !entry.warning_reported.load(Ordering::Relaxed)
                && entry
                    .last_error
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some();
            // Damage found by a completed-file replay or a recovery volume
            // also asks for volumes; they must be unpaused even when no
            // article waits, or recovery fetching stalls.
            let unpause = !entry
                .pending_unpause_ids
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty();
            let backfill = entry.backfill_due();
            let poll = live_poll_due(id);
            let staged = entry.staged_due.load(Ordering::Acquire);
            (queued || warning || unpause || backfill || poll || staged).then_some(id)
        })
        .collect()
}

/// Owned completion facts, captured only after the downloader's assembly/flush
/// barrier. No queue pointers are retained beyond that lock.
pub(crate) struct LiveCompletedFile {
    pub nzb_id: i32,
    pub base_dir: PathBuf,
    pub path: PathBuf,
    pub name: Vec<u8>,
    pub hash16k: Vec<u8>,
    pub par_file: bool,
    pub successful: bool,
    pub accepted: Vec<ByteRange>,
    pub queued_id: Option<u64>,
}

static COMPLETED_LIVE_FILES: LazyLock<Mutex<VecDeque<PendingCompletedFile>>> =
    LazyLock::new(|| Mutex::new(VecDeque::new()));
static COMPLETION_DRAINERS: LazyLock<Mutex<HashSet<i32>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
pub(crate) struct CompletionDrainLease {
    nzb_id: i32,
}
impl Drop for CompletionDrainLease {
    fn drop(&mut self) {
        COMPLETION_DRAINERS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.nzb_id);
    }
}
/// A completion drain for `nzb_id` is folding files and has not yet made its
/// follow-up live repair decision.
pub(crate) fn streaming_session_completion_drain_active(nzb_id: i32) -> bool {
    COMPLETION_DRAINERS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&nzb_id)
}
pub(crate) fn streaming_session_claim_completion_drain(
    nzb_id: i32,
) -> Option<CompletionDrainLease> {
    let admitted = COMPLETION_DRAINERS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(nzb_id);
    admitted.then(|| CompletionDrainLease { nzb_id })
}

/// A completed queue file no par2 file matched (see `ActiveStreamingSession::unbound_completed`).
struct UnboundCompletion {
    path: PathBuf,
    name: Vec<u8>,
    queue_id: Option<i32>,
    successful: bool,
    accepted: Vec<ByteRange>,
}

/// At most this many unmatched completed files are kept per session.
const UNBOUND_COMPLETION_LIMIT: usize = 256;

struct PendingCompletedFile {
    file: LiveCompletedFile,
    generation: Option<SessionGeneration>,
    writers: Arc<WriteCoordinator>,
    retry_ready: bool,
    _charge: ControlLease,
}

pub(crate) fn streaming_session_queue_completed_file(
    nzb_id: i32,
    bytes: u64,
    capture: impl FnOnce() -> Result<LiveCompletedFile, RepairError>,
) -> Result<(), RepairError> {
    let charge = reserve_control(nzb_id, bytes, effective_live_pool_bytes());
    let file = capture()?;
    // The file is complete: articles still waiting for it to be bound never will be, on
    // every exit below.
    if let (Some(entry), Some(queue_id)) = (
        active_streaming_session(nzb_id),
        file.queued_id.and_then(|id| i32::try_from(id).ok()),
    ) {
        entry.release_unbound(queue_id);
    }
    let charge = charge?;
    let actual = file.name.capacity()
        + file.hash16k.capacity()
        + file.base_dir.capacity()
        + file.path.capacity()
        + file.accepted.capacity() * std::mem::size_of::<ByteRange>()
        + 512;
    if file.nzb_id != nzb_id || actual as u64 > bytes || file.accepted.len() > 4096 {
        return Err(live_error(
            "live completion capture",
            "completion facts exceed admission",
        ));
    }
    let writers = download_writes(nzb_id, &file.base_dir).map_err(|_| RepairError::Cancelled)?;
    let generation = active_streaming_session(nzb_id).map(|entry| entry.generation);
    COMPLETED_LIVE_FILES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push_back(PendingCompletedFile {
            file,
            generation,
            writers,
            retry_ready: true,
            _charge: charge,
        });
    Ok(())
}

pub(crate) fn streaming_session_pending_completed_jobs() -> Vec<i32> {
    let pending = COMPLETED_LIVE_FILES
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut ids = Vec::new();
    for item in pending.iter() {
        if !ids.contains(&item.file.nzb_id) {
            ids.push(item.file.nzb_id);
        }
    }
    ids
}

/// Only a later coordinator loop may re-admit an event deferred by capture.
pub(crate) fn streaming_session_retry_completion_tick() {
    for item in COMPLETED_LIVE_FILES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter_mut()
    {
        item.retry_ready = true;
    }
}

pub(crate) fn streaming_session_capture_busy(error: &RepairError) -> bool {
    matches!(error, RepairError::Io { context, source }
        if context == "live namespace busy" && source.kind() == std::io::ErrorKind::WouldBlock)
}

fn live_source_id(
    entry: &ActiveStreamingSession,
    queue_id: Option<i32>,
    name: &[u8],
    hash16k: &[u8],
) -> Result<FileId, RepairError> {
    let id = resolve_live_source_id(entry, queue_id, name, hash16k)?;
    if let Some(queue_id) = queue_id {
        let mut bindings = entry.queue_bindings.lock().unwrap_or_else(|e| e.into_inner());
        if bindings.len() < 65536 || bindings.contains_key(&queue_id) {
            bindings.insert(queue_id, id);
        }
    }
    Ok(id)
}

fn resolve_live_source_id(
    entry: &ActiveStreamingSession,
    queue_id: Option<i32>,
    name: &[u8],
    hash16k: &[u8],
) -> Result<FileId, RepairError> {
    match entry
        .writers
        .namespace_source_id(entry.generation, queue_id, name, hash16k)
    {
        Ok(Some(Some(id))) => return Ok(id),
        Ok(Some(None)) => return Err(RepairError::UnknownFile(FileId([0; 16]))),
        Err(_) => {
            let why = entry.writers.stop_reason().unwrap_or_else(|| "live namespace refused".to_owned());
            entry.note_stop(entry.metrics.report_nzb_id(), &why);
            entry.session.cancel();
            return Err(RepairError::Cancelled);
        }
        Ok(None) => {}
    }
    entry
        .session
        .file_id_by_name(name)
        .or_else(|| live_hint_hash16k(hash16k).and_then(|hash| entry.session.file_id_by_hash16k(&hash)))
        .or_else(|| {
            // Bound earlier by its first article's 16k hash (an obfuscated name).
            let queue_id = queue_id?;
            entry
                .queue_bindings
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&queue_id)
                .copied()
        })
        .ok_or(RepairError::UnknownFile(FileId([0; 16])))
}

/// The par2 16k hash of a file whose first article is `bytes` (the MD5 of its first 16 KiB,
/// or of the whole article when shorter: then right only for a file that short), printed the
/// way the queue stores `Hash16k` (`renameanalyzer::print`), so every hint live PAR gets is
/// in one form and read by one parser, [`live_hint_hash16k`].
fn first_article_hash16k(bytes: &[u8]) -> [u8; 32] {
    use md5::{Digest, Md5};
    let digest = Md5::digest(&bytes[..bytes.len().min(16 * 1024)]);
    let printed = crate::renameanalyzer::print(&digest);
    printed[..32].try_into().expect("32 hex digits")
}

/// The digest (par2 byte order) of a 16k hash hint handed to live PAR: the queue's
/// `Hash16k` text or [`first_article_hash16k`], both printed nzbget-style (bytes last to
/// first). Before, live PAR read the queue's text in digest order, so a hash never matched
/// its par2 entry: renamed or obfuscated files could not bind by hash, and a file bound by
/// its first article then failed "bound source hash identity changed" on its next write.
pub(crate) fn live_hint_hash16k(hint: &[u8]) -> Option<[u8; 16]> {
    crate::parrenamer::parse_printed_hash16k(hint)
}

#[cfg(test)]
pub(crate) fn streaming_session_process_completed_file(
    nzb_id: i32,
    resolve: impl FnOnce(&mut LiveCompletedFile) -> Result<(), RepairError>,
) -> Option<Result<bool, RepairError>> {
    streaming_session_process_completed_file_with_start(nzb_id, resolve, |file, writers| {
        streaming_session_start_bounded_with_context(
            nzb_id,
            &file.path,
            &file.base_dir,
            effective_live_pool_bytes(),
            writers,
        )
    })
}

pub(crate) fn streaming_session_process_completed_file_with_start(
    nzb_id: i32,
    resolve: impl FnOnce(&mut LiveCompletedFile) -> Result<(), RepairError>,
    start: impl FnOnce(&LiveCompletedFile, Arc<WriteCoordinator>) -> Result<(), RepairError>,
) -> Option<Result<bool, RepairError>> {
    let mut item = {
        let mut pending = COMPLETED_LIVE_FILES
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let index = pending
            .iter()
            .position(|item| item.file.nzb_id == nzb_id && item.retry_ready)?;
        pending.remove(index)?
    };
    let result = (|| {
        resolve(&mut item.file)?;
        let file = &item.file;
        let actual = file.name.capacity()
            + file.hash16k.capacity()
            + file.base_dir.capacity()
            + file.path.capacity()
            + file.accepted.capacity() * std::mem::size_of::<ByteRange>()
            + 512;
        if actual as u64 > item._charge.bytes() {
            return Err(live_error(
                "live completion refresh",
                "renamed context exceeds admission",
            ));
        }
        if let Some(generation) = item.generation {
            if active_streaming_session(nzb_id).is_none_or(|entry| entry.generation != generation) {
                return Err(RepairError::Cancelled);
            }
        }
        let file = &item.file;
        if file.par_file {
            // The production per-job CompletionDrainLease owns initialization;
            // shutdown must never wait on a lock held through recovery work.
            if active_streaming_session(nzb_id).is_none() {
                if !file.successful {
                    return Ok(false);
                }
                start(file, Arc::clone(&item.writers))?;
                return Ok(true);
            }
            // A failed or partial recovery volume is handled inside
            // `streaming_session_on_recovery_volume_completed` under `entry.operation`, so it
            // resolves any concurrent in-place `.par2` direct rename atomically.
            streaming_session_on_recovery_volume_completed(
                nzb_id,
                &file.path,
                file.queued_id,
                file.successful,
            )
            .ok_or(RepairError::Cancelled)??;
            return Ok(false);
        }
        let Some(entry) = active_streaming_session(nzb_id) else {
            return Ok(false);
        };
        let queue_id = file.queued_id.and_then(|id| i32::try_from(id).ok());
        // Under the target naming lock, so no direct rename lands between taking the
        // file's current name (resolved under the queue lock, or renamed since) and binding
        // it: the session never binds or reads it under a name it no longer has.
        let Some((id, path, stashed)) = crate::parlive::with_target_naming(nzb_id, || {
            let (name, path) = queue_id
                .and_then(|queue_id| {
                    entry
                        .renamed
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&queue_id)
                        .filter(|(name, _)| *name != file.name)
                        .cloned()
                })
                .unwrap_or_else(|| (file.name.clone(), file.path.clone()));
            let id = match live_source_id(&entry, queue_id, &name, &file.hash16k) {
                Ok(id) => id,
                Err(RepairError::UnknownFile(FileId(unknown)))
                    if unknown == [0; 16] && file.successful && !file.hash16k.is_empty() =>
                {
                    // Complete with a known 16k hash, and neither its name, its 16k hash nor
                    // a bound article matches a file of the par2 set: a file outside it (a
                    // readme, a sample). An incomplete or hashless obfuscated file must still
                    // fall through to `unbound_completed` so later repair of its first 16 KiB
                    // can adopt it (`adopt_unbound`).
                    let message = format!(
                        "Live PAR (job {nzb_id}): {} is not a file of the par2 set; not checked live",
                        String::from_utf8_lossy(&name)
                    );
                    crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, message.as_bytes());
                    return Ok::<_, RepairError>(None);
                }
                Err(error) => return Err(error),
            };
            let stashed = entry.file_completed(id, &path);
            Ok::<_, RepairError>(Some((id, path, stashed)))
        })? else {
            return Ok(false);
        };
        let length = entry.file_lengths[&id];
        if length > i64::MAX as u64 {
            return Err(live_error(
                "live completed source",
                "file length exceeds range geometry",
            ));
        }
        let accepted = if file.successful {
            vec![ByteRange::new(0, length as i64)]
        } else {
            file.accepted.clone()
        };
        for range in &accepted {
            if range.offset < 0
                || range.size < 0
                || range
                    .offset
                    .checked_add(range.size)
                    .is_none_or(|end| end as u64 > length)
            {
                return Err(live_error(
                    "live completed source",
                    "invalid accepted range",
                ));
            }
        }
        let accepted = normalize_ranges(&accepted);
        with_live_entry(nzb_id, &entry, |entry| {
            // Completed: a slice decode-ahead rebuilds from here on is final (the lost ranges
            // reported below may finish it within this call).
            entry
                .completed_sources
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(id);
            let mut end = 0;
            for range in &accepted {
                if range.offset > end {
                    let (_, action) = entry.session.on_article_failed_permanently(
                        &id,
                        end as u64,
                        (range.offset - end) as u64,
                    )?;
                    entry.unpause(action.as_ref());
                }
                end = range.end();
            }
            if end < length as i64 {
                let (_, action) = entry.session.on_article_failed_permanently(
                    &id,
                    end as u64,
                    length - end as u64,
                )?;
                entry.unpause(action.as_ref());
            }
            Ok(())
        })?;
        // Bytes of it still kept in RAM (written before the session started, or before
        // their capture) are queued first: the drain below folds them, and the replay
        // skips the slices they complete instead of reading them back.
        entry.queue_kept_bytes(nzb_id, id, queue_id, stashed);
        with_live_entry(nzb_id, &entry, |held| {
            drain_live_articles_locked(nzb_id, &entry)?;
            let next = held.session.complete_waiting_slices()?;
            held.unpause(next.unpause.as_ref());
            Ok(())
        })?;
        // Replay one slice at a time and prioritize incoming snapshots between
        // slices, so a late index's prefix cannot monopolize the operation gate.
        let mut replayed = 0u64;
        for range in accepted {
            let size = entry.session.slice_size();
            let mut offset = (range.offset as u64).div_ceil(size) * size;
            while offset < range.end() as u64 {
                let end = (offset + size).min(length);
                // Permanently missing bytes make this whole PAR slice an
                // erasure. Reading its good prefix cannot contribute a row.
                if end > range.end() as u64 {
                    break;
                }
                if let Some(Err(error)) = streaming_session_drain_articles(nzb_id) {
                    if matches!(error, RepairError::Cancelled) {
                        return Err(error);
                    }
                }
                with_live_entry(nzb_id, &entry, |held| {
                    // Under the operation lock, so no drain runs elsewhere: articles still
                    // queued fold first. A slice whose bytes wait in RAM is then verified
                    // and skipped, not read back from the file (and its RAM bytes dropped
                    // as a repeat afterwards).
                    drain_live_articles_locked(nzb_id, &entry)?;
                    reconcile_live_file(
                        nzb_id,
                        held,
                        id,
                        &path,
                        &[ByteRange::new(offset as i64, (end - offset) as i64)],
                        &mut replayed,
                    )
                })?;
                offset = end;
            }
        }
        // Seeding: bytes written before the session started that RAM no longer held (a
        // restart, or a start past the pre-session store's limit) are read back once.
        // Legitimate, but never silent: counted as "RustyGet replay" in the I/O line and
        // logged here, once per file.
        if replayed > 0 {
            let message = format!(
                "Live PAR (job {nzb_id}): seeding read {:.1} MB of {} back from disk (written before the session started){}",
                replayed as f64 / (1024.0 * 1024.0),
                String::from_utf8_lossy(&file.name),
                entry.resume_reason(),
            );
            crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, message.as_bytes());
        }
        with_live_entry(nzb_id, &entry, |held| {
            let next = held.session.complete_waiting_slices()?;
            held.unpause(next.unpause.as_ref());
            held.recheck_rebuilt(nzb_id, id)
        })?;
        Ok(false)
    })();
    if result
        .as_ref()
        .is_err_and(|error| streaming_session_capture_busy(error))
    {
        item.retry_ready = false;
        COMPLETED_LIVE_FILES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(item);
    } else if !item.file.par_file && matches!(result, Err(RepairError::UnknownFile(_))) {
        // No par2 file matched it (yet): kept, without its charge, so a borrowed write that
        // completes its first 16 KiB can still hand it to live PAR (`adopt_unbound`).
        if let Some(entry) = active_streaming_session(nzb_id)
            .filter(|entry| item.generation.is_none_or(|g| g == entry.generation))
        {
            let mut unbound = entry
                .unbound_completed
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            unbound.retain(|known| known.path != item.file.path);
            if unbound.len() < UNBOUND_COMPLETION_LIMIT {
                unbound.push(UnboundCompletion {
                    path: item.file.path.clone(),
                    name: item.file.name.clone(),
                    queue_id: item.file.queued_id.and_then(|id| i32::try_from(id).ok()),
                    successful: item.file.successful,
                    accepted: item.file.accepted.clone(),
                });
            }
        }
    } else if result.is_err() && item.file.par_file {
        // Not retried: a recovery volume's kept bytes would hold their charge until the
        // session ends.
        if let Some(id) = item.file.queued_id.and_then(|id| i32::try_from(id).ok()) {
            streaming_session_recovery_forget(nzb_id, id);
        }
    }
    Some(result)
}

const LIVE_METADATA_BYTES: u64 = 8 << 20;

fn live_metadata_charge(
    total: &mut u64,
    raw: &par_rs::packet::RawPacket,
) -> Result<(), RepairError> {
    use par_rs::packet::PacketType;
    // Charge owned strings/maps/checksum vectors conservatively, including
    // duplicate framing. Recovery payloads remain on disk, but their refs count.
    let payload = match raw.header.kind() {
        PacketType::RecoverySlice | PacketType::Unknown => 0,
        _ => raw.header.length,
    };
    let next = payload
        .checked_mul(4)
        .and_then(|n| n.checked_add(256))
        .and_then(|n| total.checked_add(n));
    if next.is_none_or(|bytes| bytes > LIVE_METADATA_BYTES) {
        return Err(RepairError::StreamingMemoryLimit {
            context: "live PAR metadata",
            required_bytes: next.unwrap_or(u64::MAX),
            limit_bytes: LIVE_METADATA_BYTES,
        });
    }
    *total = next.unwrap();
    Ok(())
}

fn load_bounded_live_metadata(path: &Path) -> Result<PacketSet, RepairError> {
    use par_rs::packet::{parse_packet, FileSource, Packet, PacketIter};
    let io = |source| RepairError::Io {
        context: format!("loading bounded PAR metadata {}", path.display()),
        source,
    };
    let source = FileSource::open(path).map_err(io)?;
    let mut charge = 0;
    // Inspect framing before authenticating or allocating metadata. Conservative
    // rejection of malformed framing is safe: ordinary repair remains available.
    for raw in PacketIter::new(&source, ScanOptions::UNVERIFIED) {
        live_metadata_charge(&mut charge, &raw.map_err(io)?)?;
    }
    let mut set = PacketSet::new();
    charge = 0;
    for raw in PacketIter::new(&source, ScanOptions::METADATA) {
        let raw = raw.map_err(io)?;
        live_metadata_charge(&mut charge, &raw)?;
        if raw.header.kind() == par_rs::packet::PacketType::Main {
            if let Ok(Packet::Main(main)) = parse_packet(&source, &raw, 0).map_err(io)? {
                set.add(raw.header.set_id, Packet::Main(main));
                break;
            }
        }
    }
    if set.main.is_none() {
        return Err(RepairError::NoMainPacket);
    }
    charge = 0;
    for raw in PacketIter::new(&source, ScanOptions::METADATA) {
        let raw = raw.map_err(io)?;
        live_metadata_charge(&mut charge, &raw)?;
        if let Ok(packet) = parse_packet(&source, &raw, 0).map_err(io)? {
            set.add(raw.header.set_id, packet);
        }
    }
    Ok(set)
}

/// Starts bounded download-time accumulation. Insufficient admission leaves normal repair available.
pub fn streaming_session_start_bounded(
    nzb_id: i32,
    par2_path: &Path,
    base_dir: &Path,
    effective_pool_bytes: u64,
) -> Result<(), RepairError> {
    let writers = download_writes(nzb_id, base_dir).map_err(|_| RepairError::Cancelled)?;
    streaming_session_start_bounded_with_context(
        nzb_id,
        par2_path,
        base_dir,
        effective_pool_bytes,
        writers,
    )
}

fn streaming_session_start_bounded_with_context(
    nzb_id: i32,
    par2_path: &Path,
    base_dir: &Path,
    effective_pool_bytes: u64,
    writers: Arc<WriteCoordinator>,
) -> Result<(), RepairError> {
    let mut budget = acquire_metadata_budget(effective_pool_bytes)?;
    let set = load_bounded_live_metadata(par2_path)?;
    let slice_size = set
        .main
        .as_ref()
        .ok_or(RepairError::NoMainPacket)?
        .slice_size;
    let limits = resources(slice_size, effective_pool_bytes).ok_or_else(|| {
        live_startup_refusal(slice_size, effective_pool_bytes, configured_live_pool_bytes())
    })?;
    if !budget.resize(limits.reservation_bytes, effective_pool_bytes) {
        return Err(RepairError::StreamingMemoryLimit {
            context: "shared live PAR reservation",
            required_bytes: limits.reservation_bytes,
            limit_bytes: effective_pool_bytes,
        });
    }
    let entry = build_planned_streaming_session(
        &set,
        base_dir,
        limits.options,
        budget,
        writers,
        &LivePlanHint::default(),
    )?;
    entry.session.on_recovery_volume_arrived(par2_path, None)?;
    *entry.par_name.lock().unwrap_or_else(|e| e.into_inner()) = par2_path
        .file_name()
        .map(par_rs::filenames::os_str_bytes)
        .unwrap_or_default();
    install_streaming_session(nzb_id, entry)
}

pub(crate) struct PreparedLiveMetadata {
    set: PacketSet,
    base_dir: PathBuf,
    options: SessionOptions,
    writers: Arc<WriteCoordinator>,
    budget: SessionBudgetLease,
    hint: LivePlanHint,
}

pub(crate) struct PreparedLiveSession {
    entry: Arc<ActiveStreamingSession>,
    proof: Option<live_namespace::NamespaceProof>,
    startup: Option<Arc<LiveStartupLease>>,
}

pub(crate) struct InstalledLiveSession {
    entry: Arc<ActiveStreamingSession>,
    old: Option<Arc<ActiveStreamingSession>>,
    startup: Option<Arc<LiveStartupLease>>,
}

/// One coordinator owns both unpublished cancellation and install admission.
#[derive(Clone, Default)]
pub(crate) struct LiveStartupFence(Arc<Mutex<LiveStartupState>>);
pub(crate) struct LiveStartupAttempt {
    fence: LiveStartupFence,
    epoch: u64,
}
#[derive(Default)]
struct LiveStartupState {
    stopped: bool,
    epoch: u64,
    entries: Vec<(SessionGeneration, std::sync::Weak<ActiveStreamingSession>)>,
}
struct LiveStartupLease {
    fence: LiveStartupFence,
    epoch: u64,
    // Keeps engine metadata and its charge alive until index removal on Drop.
    entry: Arc<ActiveStreamingSession>,
}
impl LiveStartupFence {
    /// Capture the epoch before parsing, not only once an engine exists.
    pub fn begin(&self) -> Result<LiveStartupAttempt, RepairError> {
        let state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if state.stopped {
            return Err(RepairError::Cancelled);
        }
        Ok(LiveStartupAttempt {
            fence: self.clone(),
            epoch: state.epoch,
        })
    }
    fn track(
        &self,
        entry: &Arc<ActiveStreamingSession>,
        epoch: u64,
    ) -> Result<Arc<LiveStartupLease>, RepairError> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if state.stopped || state.epoch != epoch {
            drop(state);
            entry.session.cancel();
            return Err(RepairError::Cancelled);
        }
        state
            .entries
            .try_reserve(1)
            .map_err(|_| live_error("live startup cancellation", "allocation refused"))?;
        state
            .entries
            .push((entry.generation, Arc::downgrade(entry)));
        Ok(Arc::new(LiveStartupLease {
            fence: self.clone(),
            epoch: state.epoch,
            entry: Arc::clone(entry),
        }))
    }
    /// No queue acquisition or joining while this admission mutex is held.
    pub fn stop<T>(&self, cancel_installed: impl FnOnce() -> T) -> T {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if !state.stopped {
            state.stopped = true;
            state.epoch = state.epoch.saturating_add(1);
        }
        for (_, entry) in &state.entries {
            if let Some(entry) = entry.upgrade() {
                entry.session.cancel();
            }
        }
        cancel_installed()
    }
    pub fn reset(&self) -> bool {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if state.epoch == u64::MAX {
            return false;
        }
        state.stopped = false;
        true
    }
}
impl LiveStartupAttempt {
    pub fn ensure_current(&self) -> Result<(), RepairError> {
        let state = self.fence.0.lock().unwrap_or_else(|e| e.into_inner());
        if state.stopped || state.epoch != self.epoch {
            return Err(RepairError::Cancelled);
        }
        Ok(())
    }
}
impl LiveStartupLease {
    fn admitted<T>(
        &self,
        action: impl FnOnce() -> Result<T, RepairError>,
    ) -> Result<T, RepairError> {
        let state = self.fence.0.lock().unwrap_or_else(|e| e.into_inner());
        if state.stopped || state.epoch != self.epoch || self.entry.session.is_cancelled() {
            return Err(RepairError::Cancelled);
        }
        action()
    }
}
impl Drop for LiveStartupLease {
    fn drop(&mut self) {
        self.fence
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .retain(|(generation, _)| *generation != self.entry.generation);
    }
}

pub(crate) fn prepare_live_start(
    par2_path: &Path,
    base_dir: &Path,
    pool: u64,
    writers: Arc<WriteCoordinator>,
) -> Result<PreparedLiveMetadata, RepairError> {
    let mut budget = acquire_metadata_budget(pool)?;
    let set = load_bounded_live_metadata(par2_path)?;
    let size = set
        .main
        .as_ref()
        .ok_or(RepairError::NoMainPacket)?
        .slice_size;
    let limits = resources(size, pool)
        .ok_or_else(|| live_startup_refusal(size, pool, configured_live_pool_bytes()))?;
    if !budget.resize(limits.reservation_bytes, pool) {
        return Err(RepairError::StreamingMemoryLimit {
            context: "shared live PAR reservation",
            required_bytes: limits.reservation_bytes,
            limit_bytes: pool,
        });
    }
    Ok(PreparedLiveMetadata {
        set,
        base_dir: base_dir.to_path_buf(),
        options: limits.options,
        writers,
        budget,
        hint: LivePlanHint::default(),
    })
}

impl PreparedLiveMetadata {
    /// The queue's recovery volumes and failures so far, to plan the recovery slots.
    pub fn set_plan_hint(&mut self, hint: LivePlanHint) {
        self.hint = hint;
    }
    pub fn catalog_required_bytes(&self) -> Result<usize, RepairError> {
        live_namespace::NamespaceProof::catalog_required_bytes(&self.set)
    }
    /// Parsing, initial recovery work and engine construction happen off queue.
    #[cfg(test)]
    pub fn finish(
        self,
        path: &Path,
        facts: live_namespace::NamespaceFacts,
    ) -> Result<PreparedLiveSession, RepairError> {
        self.finish_inner(path, facts, None)
    }
    pub fn finish_tracked(
        self,
        path: &Path,
        facts: live_namespace::NamespaceFacts,
        attempt: &LiveStartupAttempt,
    ) -> Result<PreparedLiveSession, RepairError> {
        self.finish_inner(path, facts, Some(attempt))
    }
    fn finish_inner(
        self,
        path: &Path,
        facts: live_namespace::NamespaceFacts,
        attempt: Option<&LiveStartupAttempt>,
    ) -> Result<PreparedLiveSession, RepairError> {
        if let Some(attempt) = attempt {
            attempt.ensure_current()?;
        }
        if facts.root != self.base_dir {
            return Err(RepairError::Cancelled);
        }
        let proof = live_namespace::NamespaceProof::prepare(&self.set, facts)?;
        let entry = build_planned_streaming_session(
            &self.set,
            &self.base_dir,
            self.options,
            self.budget,
            self.writers,
            &self.hint,
        )?;
        // Register before the potentially long recovery arrival scan/fold.
        let startup = attempt
            .map(|attempt| attempt.fence.track(&entry, attempt.epoch))
            .transpose()?;
        entry.session.on_recovery_volume_arrived(path, None)?;
        *entry.par_name.lock().unwrap_or_else(|e| e.into_inner()) = path
            .file_name()
            .map(par_rs::filenames::os_str_bytes)
            .unwrap_or_default();
        Ok(PreparedLiveSession {
            entry,
            proof: Some(proof),
            startup,
        })
    }
}

impl PreparedLiveSession {
    /// The caller owns the queue throughout this final borrowed recheck/install.
    /// Retain self until after unlocking, including every failed/busy attempt.
    pub fn check_and_install(
        &mut self,
        nzb_id: i32,
        check: impl FnOnce(&mut live_namespace::NamespaceProof) -> Result<(), RepairError>,
    ) -> Result<InstalledLiveSession, RepairError> {
        let proof = self.proof.as_mut().ok_or(RepairError::Cancelled)?;
        proof.begin_recheck();
        check(proof)?;
        proof.finish_recheck()?;
        let startup = self.startup.clone();
        let mut install = || {
            let namespace = self.proof.take().ok_or(RepairError::Cancelled)?;
            self.entry
                .writers
                .bind_namespace_generation(self.entry.generation, namespace, || {
                    STREAMING_SESSIONS
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(nzb_id, Arc::clone(&self.entry))
                })
                .map_err(|_| RepairError::Cancelled)
        };
        let old = match &startup {
            Some(startup) => startup.admitted(install)?,
            None => install()?,
        };
        // Installed: its reservation given back wakes starts refused for now
        // (`parlive::pool_releases`).
        self.entry.budget_installed.store(true, Ordering::SeqCst);
        crate::pardamage::drop_completed_here(nzb_id);
        Ok(InstalledLiveSession {
            entry: Arc::clone(&self.entry),
            old,
            startup: self.startup.clone(),
        })
    }
}

impl InstalledLiveSession {
    /// Run after the global queue guard has dropped.
    pub fn finish(self, nzb_id: i32) {
        // Retired engines may join their workers on last drop; keep that work
        // outside startup admission, just as it stays outside the queue.
        if let Some(old) = self.old {
            old.session.cancel();
            old.writers.cancel_generation(old.generation);
        }
        let finish = || {
            if ensure_current_generation(nzb_id, &self.entry).is_ok() {
                self.entry.observe_count_readiness();
                self.entry.emit_live_metrics(nzb_id, "started");
            }
            Ok(())
        };
        match &self.startup {
            Some(startup) => {
                let _ = startup.admitted(finish);
            }
            None => {
                let _ = finish();
            }
        }
    }
}

fn options_reservation(options: &SessionOptions) -> Result<u64, RepairError> {
    options
        .max_syndrome_bytes
        .checked_mul(2)
        .and_then(|n| options.max_working_bytes.checked_mul(5)?.checked_add(n))
        .and_then(|n| n.checked_add(options.max_staging_bytes))
        .and_then(|n| n.checked_add(options.solve_mem_limit_bytes.max(16 << 20).checked_mul(2)?))
        .and_then(|n| n.checked_add(8 << 20))
        .ok_or_else(|| live_error("live PAR reservation", "byte count overflow"))
}

/// Starts or replaces a session with explicit limits, charged to the shared PAR pool.
pub fn streaming_session_start(
    nzb_id: i32,
    par2_path: &Path,
    base_dir: &Path,
    options: SessionOptions,
) -> Result<(), RepairError> {
    let budget =
        acquire_session_budget(options_reservation(&options)?, effective_live_pool_bytes())?;
    start_streaming_session_with(nzb_id, par2_path, base_dir, options, budget)
}

/// Starts a session charged to a pool of its own (fixed size), so what it lends does
/// not depend on what other tests' sessions hold in the shared one.
#[cfg(test)]
pub(crate) fn streaming_session_start_in_pool(
    pool: &Arc<crate::parlive::BudgetPool>,
    nzb_id: i32,
    par2_path: &Path,
    base_dir: &Path,
    options: SessionOptions,
) -> Result<(), RepairError> {
    let bytes = options_reservation(&options)?;
    let budget = pool.acquire(bytes, pool.size().unwrap_or(u64::MAX)).ok_or(
        RepairError::StreamingMemoryLimit {
            context: "test live PAR reservation",
            required_bytes: bytes,
            limit_bytes: pool.size().unwrap_or(u64::MAX),
        },
    )?;
    start_streaming_session_with(nzb_id, par2_path, base_dir, options, budget)
}

fn start_streaming_session_with(
    nzb_id: i32,
    par2_path: &Path,
    base_dir: &Path,
    options: SessionOptions,
    budget: SessionBudgetLease,
) -> Result<(), RepairError> {
    let writers = download_writes(nzb_id, base_dir).map_err(|_| RepairError::Cancelled)?;
    let set = load_par2_set(par2_path)?;
    let entry = build_streaming_session(&set, base_dir, options, budget, writers)?;
    entry.session.on_recovery_volume_arrived(par2_path, None)?;
    *entry.par_name.lock().unwrap_or_else(|e| e.into_inner()) = par2_path
        .file_name()
        .map(par_rs::filenames::os_str_bytes)
        .unwrap_or_default();
    install_streaming_session(nzb_id, entry)
}

/// Whether the live session of `nzb_id` reads a file named `name` (one of its par2 set); false
/// when no live session runs for the download.
pub fn streaming_session_knows_file(nzb_id: i32, name: &[u8]) -> bool {
    with_live_session(nzb_id, |entry| Ok(entry.session.file_id_by_name(name).is_some()))
        .is_some_and(|known| known.unwrap_or(false))
}

/// Tells the live session of `nzb_id` that `size` bytes at `offset` of file `name` were
/// rewritten on disk (a stream-repair patch, a rebuilt volume head or end): it reads the range
/// back and re-verifies the slices it touches instead of being cancelled. `Some(true)` when
/// every slice was reconciled; `Some(false)` when one could not be (the caller falls back to
/// cancelling); `None` when no live session runs for the download.
pub fn streaming_session_on_range_replaced_by_name(
    nzb_id: i32,
    name: &[u8],
    offset: u64,
    size: u64,
) -> Option<bool> {
    on_range_replaced(nzb_id, name, None, offset, size)
}

/// [`streaming_session_on_range_replaced_by_name`] for the file at `path`: also finds a par2
/// file whose bytes live PAR reads from `path` under another (obfuscated) name, and one it
/// could not match before because its first article was lost, once the rewrite puts that
/// article back ([`ActiveStreamingSession::adopt_unbound`]).
pub fn streaming_session_on_range_replaced_at(
    nzb_id: i32,
    path: &Path,
    offset: u64,
    size: u64,
) -> Option<bool> {
    let Some(name) = path.file_name() else {
        return active_streaming_session(nzb_id).map(|_| false);
    };
    on_range_replaced(nzb_id, name.as_encoded_bytes(), Some(path), offset, size)
}

fn on_range_replaced(
    nzb_id: i32,
    name: &[u8],
    path: Option<&Path>,
    offset: u64,
    size: u64,
) -> Option<bool> {
    let outcome = with_live_session(nzb_id, |entry| {
        let known = entry
            .session
            .file_id_by_name(name)
            .or_else(|| path.and_then(|path| entry.file_id_written_at(path)));
        let id = match known {
            Some(id) => id,
            None => {
                let adopted = match path {
                    Some(path) => entry.adopt_unbound(nzb_id, path, offset, size)?,
                    None => None,
                };
                return match adopted {
                    Some(_) => Ok(entry.session.diverged_slices().is_empty()),
                    None => Err(RepairError::UnknownFile(FileId([0; 16]))),
                };
            }
        };
        entry.apply_target_paths()?;
        let outcome = entry.session.on_range_replaced(&id, offset, size, None)?;
        entry.unpause(outcome.unpause.as_ref());
        let open: Vec<String> = outcome
            .slices
            .iter()
            .filter(|(_, r)| {
                matches!(r, par_rs::streaming::PatchedSlice::Damaged
                    | par_rs::streaming::PatchedSlice::Unreconcilable)
            })
            .map(|(b, r)| format!("{b}:{r:?}"))
            .collect();
        if !open.is_empty() {
            let msg = format!(
                "Live PAR (job {nzb_id}): {} rewritten at {offset} ({size} bytes) leaves slice(s) {}",
                String::from_utf8_lossy(name),
                open.join(", ")
            );
            crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, msg.as_bytes());
        }
        Ok(outcome.is_reconciled() && entry.session.diverged_slices().is_empty())
    })?;
    Some(outcome.unwrap_or(false))
}

/// Cancels the current generation permanently; in-flight owners retain their reservation.
#[track_caller]
pub fn streaming_session_cancel(nzb_id: i32) {
    presession_forget(nzb_id);
    if let Some(entry) = active_streaming_session(nzb_id) {
        let at = std::panic::Location::caller();
        entry.note_stop(nzb_id, &format!("cancelled from {}:{}", at.file(), at.line()));
        entry
            .writers
            .cancel_generation_with(entry.generation, || entry.session.cancel());
    }
}

pub(crate) struct CancelledLiveOwners {
    _entries: Vec<Arc<ActiveStreamingSession>>,
}
/// Retain the returned owners until after the startup admission guard drops.
pub(crate) fn streaming_sessions_cancel_all() -> CancelledLiveOwners {
    let entries: Vec<_> = STREAMING_SESSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .cloned()
        .collect();
    for entry in &entries {
        entry
            .writers
            .cancel_generation_with(entry.generation, || entry.session.cancel());
    }
    CancelledLiveOwners { _entries: entries }
}
pub(crate) fn streaming_sessions_forget_all() {
    let entries: Vec<_> = STREAMING_SESSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .keys()
        .copied()
        .collect();
    for id in entries {
        streaming_session_forget(id);
    }
    COMPLETED_LIVE_FILES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

/// Last operation failure for the current generation.
pub fn streaming_session_last_error(nzb_id: i32) -> Option<String> {
    active_streaming_session(nzb_id)?
        .last_error
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

pub(crate) fn streaming_session_par_filename(nzb_id: i32) -> Option<Vec<u8>> {
    let entry = active_streaming_session(nzb_id)?;
    let name = entry
        .par_name
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    Some(name)
}

pub(crate) fn streaming_session_source_length(
    nzb_id: i32,
    name: &[u8],
    hash16k: &[u8],
) -> Option<u64> {
    let entry = active_streaming_session(nzb_id)?;
    let id = entry.session.file_id_by_name(name).or_else(|| {
        live_hint_hash16k(hash16k).and_then(|hash| entry.session.file_id_by_hash16k(&hash))
    })?;
    entry.file_lengths.get(&id).copied()
}

impl ActiveStreamingSession {
    /// Bytes read back from disk (par-rs reads, RustyGet replays, back-fill) not
    /// handed out before.
    fn take_read_back(&self) -> u64 {
        let io = self.session.io_stats();
        let total = io
            .source_bytes_read
            .saturating_add(self.catchup_source_bytes.load(Ordering::Relaxed))
            .saturating_add(io.backfill_bytes_read);
        total.saturating_sub(self.read_back_taken.fetch_max(total, Ordering::AcqRel))
    }
}

/// What job `nzb_id`'s live PAR session read back from disk since last asked (0 without one).
pub(crate) fn streaming_session_take_read_back(nzb_id: i32) -> u64 {
    active_streaming_session(nzb_id).map_or(0, |entry| entry.take_read_back())
}

/// Logical successful I/O, including bounded source reads made by caller catch-up.
pub fn streaming_session_io_stats(nzb_id: i32) -> Option<LiveIoStats> {
    let entry = active_streaming_session(nzb_id)?;
    let mut stats = entry.session.io_stats();
    stats.source_bytes_read = stats
        .source_bytes_read
        .saturating_add(entry.catchup_source_bytes.load(Ordering::Relaxed));
    Some(stats)
}

/// Replays only accepted, committed ranges. The caller must first establish its flush barrier.
/// Already verified slices are skipped; neither sparse holes nor preallocated bytes are accepted.
pub fn streaming_session_reconcile_file(
    nzb_id: i32,
    file_id: FileId,
    source_path: &Path,
    accepted: &[ByteRange],
) -> Option<Result<ArticleOutcome, RepairError>> {
    let entry = active_streaming_session(nzb_id)?;
    Some(with_live_entry(nzb_id, &entry, |held| {
        drain_live_articles_locked(nzb_id, &entry)?;
        let flush = held.session.complete_waiting_slices()?;
        held.unpause(flush.unpause.as_ref());
        let mut outcome = reconcile_live_file(nzb_id, held, file_id, source_path, accepted, &mut 0)?;
        let next = held.session.complete_waiting_slices()?;
        held.unpause(next.unpause.as_ref());
        let mut events = flush.events;
        events.extend(outcome.events);
        events.extend(next.events);
        outcome.events = events;
        outcome.unpause = next.unpause.or(outcome.unpause).or(flush.unpause);
        Ok(outcome)
    }))
}

struct CallerPayloadCharge<'a> {
    entry: &'a ActiveStreamingSession,
    bytes: u64,
}
impl<'a> CallerPayloadCharge<'a> {
    /// Replays run one chunk at a time under the session's operation lock, so
    /// a chunk that fits the limit on its own is admitted even while article
    /// snapshots fill the queue: otherwise a busy download defers committed
    /// replay, the fallback for every refused snapshot, until it ends. Memory
    /// stays bounded by the limit plus one chunk.
    fn acquire(entry: &'a ActiveStreamingSession, bytes: u64) -> Result<Self, RepairError> {
        let mut queue = entry.articles.lock().unwrap_or_else(|e| e.into_inner());
        let next = queue.bytes.checked_add(bytes);
        let limit = entry.article_byte_limit.load(Ordering::Acquire);
        if next.is_none() || bytes > limit {
            return Err(RepairError::StreamingMemoryLimit {
                context: "live replay payload",
                required_bytes: if next.is_none() { u64::MAX } else { bytes },
                limit_bytes: limit,
            });
        }
        queue.bytes = next.unwrap();
        Ok(Self { entry, bytes })
    }
}
impl Drop for CallerPayloadCharge<'_> {
    fn drop(&mut self) {
        self.entry
            .articles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .bytes -= self.bytes;
    }
}

/// `replayed` grows by the bytes read back from `source_path` (the caller logs them once per
/// file: a completed file is replayed one slice per call).
fn reconcile_live_file(
    nzb_id: i32,
    entry: &ActiveStreamingSession,
    file_id: FileId,
    source_path: &Path,
    accepted: &[ByteRange],
    replayed: &mut u64,
) -> Result<ArticleOutcome, RepairError> {
    let length = *entry
        .file_lengths
        .get(&file_id)
        .ok_or(RepairError::UnknownFile(file_id))?;
    for range in accepted {
        if range.offset < 0
            || range.size < 0
            || range
                .offset
                .checked_add(range.size)
                .is_none_or(|end| end as u64 > length)
        {
            return Err(live_error("live PAR catch-up", "invalid accepted range"));
        }
    }
    // Where the file is now: a direct rename since its completion moved it (the renamer
    // notes the new path under the naming lock, right after the move).
    let mut source = crate::parlive::with_target_naming(nzb_id, || {
        let current = entry.renamed_path(&file_id);
        let path = current.as_deref().unwrap_or(source_path);
        std::fs::File::open(path).map_err(|source| RepairError::Io {
            context: format!("opening live catch-up {}", path.display()),
            source,
        })
    })?;
    let mut outcome = ArticleOutcome::default();
    let slice_size = entry.session.slice_size();
    for range in accepted {
        let mut offset = range.offset as u64;
        let end = offset + range.size as u64;
        while offset < end {
            ensure_current_generation(nzb_id, entry)?;
            let slice = offset / slice_size;
            let slice_end = ((slice + 1) * slice_size).min(length);
            let chunk_end = slice_end.min(end);
            // Verified already, or damaged (an article of it failed for good, or it failed
            // its check): reading its good bytes again changes nothing (a later write into
            // it calls `on_range_replaced`, which takes it out of Damaged).
            let state = entry.session.slice_state(&file_id, slice as usize)?;
            if matches!(state, SliceState::VerifiedGood | SliceState::Damaged) {
                offset = chunk_end;
                continue;
            }
            let count = (chunk_end - offset) as usize;
            // A read-back of bytes RAM may have seen: the first few are named, to find
            // their cause; the total is in the job's I/O line.
            if entry.metrics.replayed_slices.fetch_add(1, Ordering::Relaxed) < 8 {
                let name = entry
                    .target_names
                    .get(&file_id)
                    .map_or_else(String::new, |name| name.display().to_string());
                let message = format!(
                    "Live PAR (job {nzb_id}): slice {slice} of {name} ({count} bytes) is read back from its file at completion ({state:?}){}",
                    entry.resume_reason()
                );
                crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, message.as_bytes());
            }
            let _charge = CallerPayloadCharge::acquire(entry, count as u64)?;
            let mut buffer = vec![0u8; count];
            source
                .seek(SeekFrom::Start(offset))
                .map_err(|source| RepairError::Io {
                    context: "seeking live catch-up".to_owned(),
                    source,
                })?;
            let mut read = 0;
            while read < count {
                ensure_current_generation(nzb_id, entry)?;
                let n = source
                    .read(&mut buffer[read..count.min(read + 64 * 1024)])
                    .map_err(|source| RepairError::Io {
                        context: "reading live catch-up".to_owned(),
                        source,
                    })?;
                if n == 0 {
                    return Err(live_error(
                        "live PAR catch-up",
                        "unexpected end of committed source",
                    ));
                }
                entry
                    .catchup_source_bytes
                    .fetch_add(n as u64, Ordering::Relaxed);
                *replayed += n as u64;
                read += n;
            }
            let next = entry.session.on_article_finished_memory_only(
                &file_id,
                offset,
                &buffer,
                crc32fast::hash(&buffer),
            )?;
            entry.unpause(next.unpause.as_ref());
            outcome.events.extend(next.events);
            if next.unpause.is_some() {
                outcome.unpause = next.unpause;
            }
            offset += count as u64;
        }
    }
    Ok(outcome)
}

/// Registers a queued `.vol*.par2` volume with the active [`StreamingParSession`] for `nzb_id`.
pub fn streaming_session_register_queued_volume(
    nzb_id: i32,
    volume_id: u64,
    blocks: i32,
    paused: bool,
) -> bool {
    let Some(entry) = active_streaming_session(nzb_id) else {
        return false;
    };
    entry.register_volume(volume_id, blocks, paused);
    true
}

/// Feeds a completed article by filename.
pub fn streaming_session_on_article_finished_by_name(
    nzb_id: i32,
    name: &[u8],
    offset: u64,
    size: u64,
    crc32: u32,
    bytes: Option<&[u8]>,
) -> Option<Result<ArticleOutcome, RepairError>> {
    with_live_session(nzb_id, |entry| {
        let outcome = entry
            .session
            .on_article_finished_by_name(name, offset, size, crc32, bytes)?;
        entry.unpause(outcome.unpause.as_ref());
        Ok(outcome)
    })
}

/// Marks a permanently failed article by file ID.
pub fn streaming_session_on_article_failed_permanently(
    nzb_id: i32,
    file_id: &FileId,
    offset: u64,
    size: u64,
) -> Option<Result<(Vec<SliceEvent>, Option<UnpauseAction>), RepairError>> {
    with_live_session(nzb_id, |entry| {
        let outcome = entry
            .session
            .on_article_failed_permanently(file_id, offset, size)?;
        entry.unpause(outcome.1.as_ref());
        Ok(outcome)
    })
}

/// A recovery volume that was in flight failed outright and left nothing on
/// disk: stop counting its blocks as coming and fetch a replacement.
#[cfg(test)]
pub(crate) fn streaming_session_on_recovery_volume_lost(nzb_id: i32, queued_id: u64) {
    // Its kept bytes (if any) are of no use now: give their charge back.
    if let Ok(file_id) = i32::try_from(queued_id) {
        streaming_session_recovery_forget(nzb_id, file_id);
    }
    let _ = with_live_session(nzb_id, |entry| {
        entry
            .queued_blocks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&queued_id);
        entry.forget_held_volume(queued_id);
        entry.unpause(entry.session.on_recovery_volume_lost(queued_id).as_ref());
        Ok(())
    });
}

/// A recovery volume of the queue completed at `path`: absorbed from the bytes the article
/// writer wrote (`on_recovery_volume_bytes`, no read-back) when every byte of it went through
/// the recovery tee and the file on disk has their length; otherwise read back from `path`
/// as before (`on_recovery_volume_arrived`). `path` stays the volume's location for a later
/// slot-cap raise either way.
pub(crate) fn streaming_session_on_recovery_volume_completed(
    nzb_id: i32,
    path: &Path,
    queued_id: Option<u64>,
    successful: bool,
) -> Option<Result<usize, RepairError>> {
    let mut trigger_backfill = false;
    let result = with_live_session(nzb_id, |entry| {
        let file_id = queued_id.and_then(|id| i32::try_from(id).ok());
        let renamed_path = file_id.and_then(|id| {
            entry
                .renamed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&id)
                .map(|(_, p)| p.clone())
        });
        let path = renamed_path.as_deref().unwrap_or(path);
        // A volume that failed outright may never have been written: fetch
        // a replacement for the blocks it was expected to bring.
        if !successful && !path.exists() {
            if let Some(id) = file_id {
                let _ = presession_take_file(nzb_id, id);
                if let Some(old) = entry.take_recovery_bytes(id, 0) {
                    entry.release_recovery_tee(old);
                }
            }
            if let Some(id) = queued_id {
                entry
                    .queued_blocks
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id);
                entry.forget_held_volume(id);
                entry.unpause(entry.session.on_recovery_volume_lost(id).as_ref());
            }
            return Ok(0);
        }
        let len = std::fs::metadata(path).ok().filter(|m| m.is_file()).map(|m| m.len());
        let tee = match (file_id, len) {
            (Some(id), Some(len)) if successful => entry.take_recovery_bytes(id, len).or_else(|| {
                presession_volume(nzb_id, id, len).map(|bytes| RecoveryTee {
                    size: len,
                    charged: 0,
                    bytes,
                    written: std::collections::BTreeMap::new(),
                    covered: len,
                    void: false,
                })
            }),
            (Some(id), _) => {
                streaming_session_recovery_void(nzb_id, id);
                let _ = presession_take_file(nzb_id, id);
                entry.take_recovery_bytes(id, 0)
            }
            _ => None,
        };
        entry.grow_for_damage();
        if let Some(id) = queued_id {
            entry
                .queued_blocks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
            entry.forget_held_volume(id);
        }
        let count_res = if let Some(tee) = tee {
            let res = entry.session.on_recovery_volume_bytes(path, &tee.bytes, queued_id);
            if res.is_ok() {
                entry.metrics.recovery_volumes_from_ram.fetch_add(1, Ordering::Relaxed);
                entry
                    .metrics
                    .recovery_bytes_from_ram
                    .fetch_add(tee.bytes.len() as u64, Ordering::Relaxed);
            }
            entry.release_recovery_tee(tee);
            res
        } else {
            entry.session.on_recovery_volume_arrived(path, queued_id)
        };
        let count = count_res?;
        entry.grow_for_damage();
        // The volume may have brought fewer usable blocks than it promised
        // while in flight; fetch the rest now, not at the next damage.
        entry.unpause(entry.session.request_unpause().as_ref());
        if let Some(id) = queued_id {
            entry
                .pending_unpause_ids
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|&x| x != id);
        }
        trigger_backfill = true;
        Ok(count)
    });
    if trigger_backfill {
        streaming_session_kick_backfill(nzb_id);
    }
    result
}

/// Registers a newly downloaded `.vol*.par2` recovery volume with the active [`StreamingParSession`].
pub fn streaming_session_on_recovery_volume_arrived(
    nzb_id: i32,
    path: &Path,
    queued_id: Option<u64>,
) -> Option<Result<usize, RepairError>> {
    with_live_session(nzb_id, |entry| {
        // Growth that found ParBuffer full earlier may fit now.
        entry.grow_for_damage();
        if let Some(id) = queued_id {
            entry
                .queued_blocks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
            entry.forget_held_volume(id);
        }
        let count = entry.session.on_recovery_volume_arrived(path, queued_id)?;
        entry.grow_for_damage();
        // The volume may have brought fewer usable blocks than it promised
        // while in flight; fetch the rest now, not at the next damage.
        entry.unpause(entry.session.request_unpause().as_ref());
        if let Some(id) = queued_id {
            entry
                .pending_unpause_ids
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|&x| x != id);
        }
        Ok(count)
    })
    .inspect(|_| streaming_session_kick_backfill(nzb_id))
}

/// A back-fill that could not re-read every slice (slices verified from RAM
/// reach the disk when the cache flushes them) is retried after this delay,
/// not on every coordinator tick.
const BACKFILL_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(5);

/// Below this many verified bytes (small sets and tiny tests), slots grow
/// strictly on demand and back-fill runs immediately without coalescing.
const BACKFILL_BATCH_MIN_VERIFIED_BYTES: u64 = 64 << 20;

/// Speculative syndrome headroom above exact damage stays within the smaller
/// of half the pool and this limit so batching cannot starve staging.
const SPECULATIVE_SYNDROME_MAX_BYTES: u64 = 1024 << 20;

/// Quiet window after raising the slot cap before starting a multi-GB
/// background back-fill while the download is still active.
const BACKFILL_COALESCE_DELAY: std::time::Duration = std::time::Duration::from_secs(15);

/// Inputs for [`growth_slot_target`].
#[derive(Clone, Copy)]
struct SlotGrowthInput {
    cap: usize,
    syndrome_slots: usize,
    ready_recovery: usize,
    damaged: usize,
    turned_away: usize,
    coming: usize,
    unpaused_in_flight: usize,
    settled: bool,
    verified_bytes: u64,
    slice_size: u64,
    pool_bytes: u64,
}

/// Target syndrome slot cap when damage outgrows `input.cap`: exact demand
/// for tiny or settled sets, or geometric/committed headroom mid-download so
/// growing damage does not trigger O(D) full-dataset disk back-fills.
fn growth_slot_target(input: SlotGrowthInput) -> usize {
    let usable = input
        .ready_recovery
        .saturating_add(input.turned_away)
        .saturating_add(input.coming);
    let mut exact_need = input.damaged.min(usable);
    if input.ready_recovery < input.damaged && input.syndrome_slots >= input.cap {
        exact_need = exact_need.max(
            input
                .cap
                .saturating_add((input.damaged - input.ready_recovery).min(input.turned_away)),
        );
    }
    if exact_need <= input.cap {
        return input.cap;
    }
    if input.settled || input.verified_bytes < BACKFILL_BATCH_MIN_VERIFIED_BYTES {
        return exact_need;
    }
    let base_slots = input.syndrome_slots.max(input.ready_recovery);
    let max_usable = base_slots
        .saturating_add(input.turned_away)
        .saturating_add(input.coming);
    let doubled = input
        .cap
        .saturating_mul(2)
        .saturating_add(1)
        .max(input.cap.saturating_add(16));
    let headroom = doubled.max(exact_need.saturating_add(exact_need / 2));
    let committed = base_slots
        .saturating_add(input.turned_away)
        .saturating_add(input.unpaused_in_flight);
    let commit_limit = headroom.max(exact_need.saturating_add(100));
    let desired = if committed >= exact_need && committed <= commit_limit {
        committed
    } else {
        headroom
    };
    let spec_budget = (input.pool_bytes / 2).min(SPECULATIVE_SYNDROME_MAX_BYTES);
    let spec_cap = usize::try_from(spec_budget / input.slice_size.max(1)).unwrap_or(usize::MAX);
    exact_need.max(desired.min(spec_cap).min(max_usable))
}

/// Whether a multi-GB background back-fill should wait mid-download so in-flight
/// recovery volumes or a recent burst of slot growth finish in one pass.
fn backfill_deferred_mid_download(
    verified_bytes: u64,
    settled: bool,
    unpaused_in_flight: i64,
    last_slot_growth: Option<std::time::Instant>,
    now: std::time::Instant,
) -> bool {
    if settled || verified_bytes < BACKFILL_BATCH_MIN_VERIFIED_BYTES {
        return false;
    }
    unpaused_in_flight > 0
        || last_slot_growth
            .is_some_and(|at| now.saturating_duration_since(at) < BACKFILL_COALESCE_DELAY)
}

/// Starts re-reading verified slices for syndrome slots allocated since the
/// last back-fill, on a thread of its own: it can take seconds per GB, and
/// live articles keep folding meanwhile. At most one runs per session; after
/// an error the back-fill is tried again once [`BACKFILL_RETRY_DELAY`] passes.
pub(crate) fn streaming_session_kick_backfill(nzb_id: i32) {
    let Some(entry) = active_streaming_session(nzb_id) else {
        return;
    };
    if entry.session.is_cancelled()
        || !entry.backfill_due()
        || entry
            .backfill_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return;
    }
    let worker = Arc::clone(&entry);
    let spawned = std::thread::Builder::new()
        .name(format!("live-par-backfill-{nzb_id}"))
        .spawn(move || {
            // Clears the running flag even if the back-fill panics.
            struct Running<'a>(&'a AtomicBool);
            impl Drop for Running<'_> {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::Release);
                }
            }
            let _running = Running(&worker.backfill_running);
            let retry_at = || {
                worker
                    .backfill_retry_at
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
            };
            // Back off up front, so a panic below waits out the delay too.
            *retry_at() = Some(std::time::Instant::now() + BACKFILL_RETRY_DELAY);
            // A shared back-fill error is expected while verified slices still
            // sit in the article cache, so it is retried, never reported: the
            // strict back-fill inside repair surfaces any error that persists.
            // Back-fill rereads and folds verified data: verification time for the job.
            // Charged directly, not through `timed`, whose repair-stat delta could pick up a
            // foreground repair running at the same time.
            let started = std::time::Instant::now();
            // Bytes a flush or a completion held in RAM go first: never read back.
            worker.apply_held_backfill();
            let reread = worker.session.io_stats().backfill_bytes_read;
            let backfilled = worker.session.backfill_pending().is_ok();
            let reread = worker.session.io_stats().backfill_bytes_read.saturating_sub(reread);
            if reread > 0 {
                let message = format!(
                    "Live PAR (job {nzb_id}): back-fill re-read {:.1} MB for recovery slots added after the plan",
                    reread as f64 / (1024.0 * 1024.0)
                );
                crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, message.as_bytes());
            }
            LIVE_PAR_TIME
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entry(nzb_id)
                .or_default()
                .verify += started.elapsed();
            if backfilled {
                *retry_at() = None;
            }
        });
    if spawned.is_err() {
        entry.backfill_running.store(false, Ordering::Release);
    }
}

/// How long the planned volumes may fall short before held volumes past the plan are given
/// to the selector ([`ActiveStreamingSession::release_held_volumes`]). On 6790 a slice counted
/// damaged while its file bytes were not final was verified again within 4-8 s.
pub(crate) const HELD_VOLUME_GRACE: std::time::Duration = std::time::Duration::from_secs(20);

/// How often each job's live status is polled ([`streaming_session_poll`]).
pub(crate) const LIVE_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3);

/// The last polled status of each job's live session, with its time.
static LIVE_POLLS: LazyLock<
    Mutex<HashMap<i32, (std::time::Instant, LiveStatus, SessionGeneration)>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Drops job `nzb_id`'s last poll when it belongs to the session `generation` that ended.
fn forget_live_poll(nzb_id: i32, generation: SessionGeneration) {
    let mut polls = LIVE_POLLS.lock().unwrap_or_else(|e| e.into_inner());
    if polls
        .get(&nzb_id)
        .is_some_and(|(_, _, polled)| *polled == generation)
    {
        polls.remove(&nzb_id);
    }
}

/// A poll of job `nzb_id`'s live status is due.
fn live_poll_due(nzb_id: i32) -> bool {
    LIVE_POLLS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&nzb_id)
        .is_none_or(|(at, _, _)| at.elapsed() >= LIVE_POLL_INTERVAL)
}

/// Polls `status()` of job `nzb_id`'s live session, at most every [`LIVE_POLL_INTERVAL`]
/// unless `force`: keeps it for the RPC progress field
/// ([`streaming_session_progress_permille`]) and decides between fetching and repairing.
/// While recovery blocks are short (`needed_recovery_blocks`), it grows the recovery slots
/// and asks the session's selector for more volumes (queued for unpausing). Once
/// `early_cutover_possible`, the caller repairs now
/// (`postproc::direct_unpack_try_live_par_repair`). Returns the status when polled.
pub(crate) fn streaming_session_poll(nzb_id: i32, force: bool) -> Option<LiveStatus> {
    struct PollGuard<'a>(&'a AtomicBool);
    impl Drop for PollGuard<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }
    let entry = active_streaming_session(nzb_id)?;
    if entry.session.is_cancelled() || (!force && !live_poll_due(nzb_id)) {
        return None;
    }
    let _poll_guard = if !force {
        if entry
            .poll_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        Some(PollGuard(&entry.poll_running))
    } else {
        None
    };
    if !force && !live_poll_due(nzb_id) {
        return None;
    }
    // Hold `entry.operation` across `unpause` / `set_max_syndrome_slots` so re-absorbing
    // turned-away recovery slices cannot race with `streaming_session_follow_par_rename`.
    // Non-forced coordinator polls must not block behind a background repair holding
    // `entry.operation`; returning `None` clears `_poll_guard` and leaves `LIVE_POLLS`
    // unchanged so the next tick retries once the operation finishes.
    let status = {
        let _operation = if force {
            entry.operation.lock().unwrap_or_else(|e| e.into_inner())
        } else {
            match entry.operation.try_lock() {
                Ok(guard) => guard,
                Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => return None,
            }
        };
        let mut status = entry.session.status();
        if status.needed_recovery_blocks > 0 {
            entry.release_held_volumes(&status);
            if entry.session.turned_away_recovery_slices() > 0 {
                entry.grow_for_damage();
            }
            let action = entry.session.request_unpause();
            entry.unpause(action.as_ref());
            status = entry.session.status();
        } else {
            *entry.shortfall_since.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
        status
    };
    LIVE_POLLS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(nzb_id, (std::time::Instant::now(), status.clone(), entry.generation));
    Some(status)
}

/// Live repair progress of job `nzb_id` in permille: slices verified (or already rebuilt)
/// of all slices, from the last poll; -1 without a live session.
pub(crate) fn streaming_session_progress_permille(nzb_id: i32) -> i32 {
    let polled = LIVE_POLLS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&nzb_id)
        .map(|(_, status, _)| status.clone());
    let status = match polled {
        Some(status) if active_streaming_session(nzb_id).is_some() => status,
        _ => return -1,
    };
    live_progress_permille(&status)
}

fn live_progress_permille(status: &LiveStatus) -> i32 {
    if status.total == 0 {
        return 0;
    }
    (status.verified.min(status.total) as u64 * 1000 / status.total as u64) as i32
}

/// The par2 names of job `nzb_id`'s files that still need a repair, when the download has
/// ended for the set (every slice arrived or failed) and the ready recovery covers every
/// damaged slice: the live repair can finish the job right now. `None` otherwise.
pub(crate) fn streaming_session_download_end_targets(nzb_id: i32) -> Option<Vec<Vec<u8>>> {
    let entry = active_streaming_session(nzb_id)?;
    if ensure_current_generation(nzb_id, &entry).is_err() {
        return None;
    }
    // Slices decode-ahead rebuilt are taken before the status is read: their files are
    // verified already, but they lost articles, so they are certified here (a repair with
    // nothing left to rebuild) instead of by a batch par-check.
    entry.hand_over_rebuilt();
    let rebuilt = entry
        .rebuilt_files
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let status = entry.session.status();
    // Folds still queued do not matter: the repair applies them before its solve.
    if !status.early_cutover_possible
        || (status.damaged == 0 && rebuilt.is_empty())
        || status.unarrived + status.partially_arrived > 0
    {
        return None;
    }
    let mut names: Vec<Vec<u8>> = entry
        .target_names
        .iter()
        .filter(|(id, _)| {
            rebuilt.contains(id)
                || !matches!(
                    entry.session.volume_status(id),
                    Ok(VolumeStatus::CompleteAndVerified)
                )
        })
        .map(|(_, name)| par_rs::filenames::os_str_bytes(name.as_os_str()).to_vec())
        .collect();
    names.sort_unstable();
    (!names.is_empty()).then_some(names)
}

/// The par2 name of queue file `identity` of job `nzb_id`: the file's live binding, which
/// also holds for a file still under another (obfuscated) name. `None` without a session or
/// when the file is not matched to a par2 file. Metadata only; callers may hold the queue lock.
pub(crate) fn streaming_session_par_name_of(
    nzb_id: i32,
    identity: (Option<i32>, &[u8], &[u8]),
) -> Option<Vec<u8>> {
    let entry = active_streaming_session(nzb_id)?;
    let id = live_source_id(&entry, identity.0, identity.1, identity.2).ok()?;
    let name = entry.target_names.get(&id)?;
    Some(par_rs::filenames::os_str_bytes(name.as_os_str()).to_vec())
}

/// Live progress of the repair call running on job `nzb_id`'s session (par-rs #104): its
/// step, the step's done and total units, and the session's work counter, which rises while
/// a repair makes progress. `None` without a session.
pub(crate) fn streaming_session_repair_progress(nzb_id: i32) -> Option<LiveRepairProgress> {
    Some(active_streaming_session(nzb_id)?.session.repair_progress())
}

/// A counter that rises whenever job `nzb_id`'s live session makes progress: slices
/// folded, source or recovery bytes read, articles captured, repair work, admission steps.
/// Post-processing waits for live work while it rises and hands over to batch repair only
/// when it stalls. `None` without a session.
pub(crate) fn streaming_session_progress_token(nzb_id: i32) -> Option<u64> {
    let entry = active_streaming_session(nzb_id)?;
    let io = entry.session.io_stats();
    let (folds, _) = entry.session.fold_stats();
    Some(
        [
            folds,
            io.source_bytes_read,
            io.backfill_bytes_read,
            io.recovery_bytes_read,
            io.target_verification_bytes_read,
            entry.catchup_source_bytes.load(Ordering::Relaxed),
            entry.session.repair_progress().work,
            entry.admission_progress.load(Ordering::Relaxed),
            entry.metrics.captured_articles.load(Ordering::Relaxed),
            entry.metrics.committed_articles.load(Ordering::Relaxed),
        ]
        .iter()
        .fold(0u64, |total, n| total.wrapping_add(*n)),
    )
}

/// Job `nzb_id`'s live repair admission counter (see `admission_progress`).
pub(crate) fn streaming_session_admission_progress(nzb_id: i32) -> Option<u64> {
    Some(
        active_streaming_session(nzb_id)?
            .admission_progress
            .load(Ordering::Relaxed),
    )
}

/// The name of a live repair step, for the RPC and the log; empty when idle.
pub(crate) fn live_repair_step_name(step: LiveRepairStep) -> &'static str {
    match step {
        LiveRepairStep::Idle => "",
        LiveRepairStep::PayloadWait => "waiting",
        LiveRepairStep::Backfill => "backfill",
        LiveRepairStep::Matrix => "matrix",
        LiveRepairStep::Decode => "decode",
        LiveRepairStep::Sync => "sync",
        LiveRepairStep::Refold => "refold",
        LiveRepairStep::Verify => "verify",
        _ => "repair",
    }
}

/// Polls the live status of the [`StreamingParSession`] for `nzb_id`.
pub fn streaming_session_status(nzb_id: i32) -> Option<LiveStatus> {
    Some(active_streaming_session(nzb_id)?.session.status())
}

/// Active live session generation for `nzb_id`, if any.
pub(crate) fn streaming_session_generation(nzb_id: i32) -> Option<u64> {
    Some(active_streaming_session(nzb_id)?.generation.0)
}

/// A target CRC is reusable only while its original publication remains fenced.
/// Used by the ordinary quick verifier; full/reprocess checks bypass this path.
pub(crate) fn streaming_session_verified_target_crc(
    nzb_id: i32,
    base_dir: &Path,
    queue_id: i32,
    filename: &[u8],
) -> Option<u32> {
    let entry = active_streaming_session(nzb_id)?;
    if entry.base_dir != base_dir || entry.session.is_cancelled() {
        return None;
    }
    entry.writers.certified_crc(
        entry.generation,
        queue_id,
        &base_dir.join(crate::fsops::path(filename)),
    )
}

/// What live PAR proved about a download's par2 set by the time post-processing asks: see
/// [`streaming_session_verified_cover`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LiveCover {
    /// The par2 file the session was built from.
    pub par_name: Vec<u8>,
    /// Files of the set (every one of them verified).
    pub files: usize,
    /// The queue ids of those files.
    pub queue_ids: Vec<i32>,
}

/// Whether live PAR of job `nzb_id` has a complete verified state of its par2 set, so a
/// post-processing par-check would only read the set again to learn nothing new:
///
/// - the session is current (not cancelled, stopped or replaced: every RustyGet writer into
///   a source either reported its write to live PAR or stopped it), repairs `dest_dir`, and
///   still takes verified slices as proof (`trust_revoked` unset: each verified byte is the
///   byte written);
/// - every slice of every file is verified, or was rebuilt by a live repair and verified,
///   none diverged after a patch, and no fold is pending;
/// - the set has no file outside its recovery set (live PAR never checks those);
/// - each file of the set is one of `files` (the download's completed queue files as
///   `(queue id, name in dest_dir)`), under its par2 name, the queue file whose bytes live
///   PAR verified for it (its binding, or no other queue file bound to it), and on disk at
///   its par2 length;
/// - and no file changed since the first call that found all this: that call records each
///   file's inode, length and modification time, later ones compare.
///
/// `Err` says what is missing (for the log). Metadata only, at most one `stat` per file;
/// callers may hold the queue lock.
pub(crate) fn streaming_session_verified_cover(
    nzb_id: i32,
    dest_dir: &Path,
    files: &[(i32, Vec<u8>)],
) -> Result<LiveCover, String> {
    let entry = active_streaming_session(nzb_id).ok_or("no live PAR session")?;
    ensure_current_generation(nzb_id, &entry).map_err(|_| "live PAR stopped".to_string())?;
    if entry.base_dir != dest_dir {
        return Err("live PAR verified another folder".into());
    }
    if entry.trust_revoked.load(Ordering::Acquire) {
        return Err("a write into a file was not vouched for".into());
    }
    if entry.non_recoverable {
        return Err("the par2 set lists files outside its recovery set".into());
    }
    let status = entry.session.status();
    if status.total == 0
        || status.verified != status.total
        || status.damaged > 0
        || status.unarrived + status.partially_arrived > 0
        || status.pending_folds > 0
    {
        return Err(format!(
            "{} of {} slice(s) verified, {} damaged, {} not arrived",
            status.verified,
            status.total,
            status.damaged,
            status.unarrived + status.partially_arrived
        ));
    }
    if !entry.session.diverged_slices().is_empty() {
        return Err("a slice changed after it was verified".into());
    }
    if !entry.rebuilt_recheck.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
        return Err("a slice rebuilt ahead waits for its file to complete".into());
    }
    if !entry.rebuilt_files.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
        return Err("a file rebuilt ahead is not certified by the end repair yet".into());
    }
    let bindings = entry
        .queue_bindings
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let bound_ids: HashSet<FileId> = bindings.values().copied().collect();
    let mut stamps: Vec<(FileId, crate::parlive::FileStamp)> =
        Vec::with_capacity(entry.target_names.len());
    let mut queue_ids = Vec::with_capacity(entry.target_names.len());
    for (queue_id, name) in files {
        let Some(id) = entry.session.file_id_by_name(name) else {
            continue; // not a file of this set, or not under its par2 name
        };
        let par_name = entry
            .target_names
            .get(&id)
            .map(|n| par_rs::filenames::os_str_bytes(n.as_os_str()));
        if par_name.as_deref() != Some(name.as_slice()) {
            continue;
        }
        let owned = match bindings.get(queue_id) {
            Some(bound) => *bound == id,
            None => !bound_ids.contains(&id),
        };
        if !owned {
            return Err(format!(
                "{} is not the file live PAR verified under that name",
                String::from_utf8_lossy(name)
            ));
        }
        if stamps.iter().any(|(known, _)| *known == id) {
            return Err(format!("two files named {}", String::from_utf8_lossy(name)));
        }
        let stamp = crate::parlive::FileStamp::of(&dest_dir.join(crate::fsops::path(name)))
            .ok_or_else(|| format!("{} is not on disk", String::from_utf8_lossy(name)))?;
        if Some(stamp.len()) != entry.file_lengths.get(&id).copied() {
            return Err(format!("{} changed length", String::from_utf8_lossy(name)));
        }
        stamps.push((id, stamp));
        queue_ids.push(*queue_id);
    }
    if stamps.len() != entry.target_names.len() {
        return Err(format!(
            "{} of {} file(s) under their par2 names",
            stamps.len(),
            entry.target_names.len()
        ));
    }
    stamps.sort_unstable_by_key(|(id, _)| id.0);
    let mut seal = entry.cover_seal.lock().unwrap_or_else(|e| e.into_inner());
    match seal.as_ref() {
        Some(sealed) if *sealed != stamps => {
            return Err("a file changed after live PAR verified it".into());
        }
        Some(_) => {}
        None => *seal = Some(stamps),
    }
    drop(seal);
    let par_name = entry.par_name.lock().unwrap_or_else(|e| e.into_inner()).clone();
    Ok(LiveCover {
        par_name,
        files: entry.target_names.len(),
        queue_ids,
    })
}

/// Whether [`streaming_session_verified_cover`] already recorded job `nzb_id`'s files.
pub(crate) fn streaming_session_cover_sealed(nzb_id: i32) -> bool {
    active_streaming_session(nzb_id).is_some_and(|entry| {
        entry.cover_seal.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    })
}

/// A bounded count upper bound only: the helper must authenticate owned RAM and
/// validate actual recovery rank before patching. This function performs no GF or I/O.
pub(crate) fn streaming_session_can_schedule_repair(nzb_id: i32) -> bool {
    let Some(entry) = active_streaming_session(nzb_id) else {
        return false;
    };
    if ensure_current_generation(nzb_id, &entry).is_err() {
        return false;
    }
    // Hold ownership stable while sampling the engine counters. Otherwise a fold
    // could finish and release its active bound after a stale status read.
    // The fold never holds the article mutex while calling the engine.
    let queue = entry.articles.lock().unwrap_or_else(|e| e.into_inner());
    let status = entry.session.status();
    if status.early_cutover_possible {
        return true;
    }
    // A repair holds every writer of the job behind its barrier while it waits for the
    // operation lock and drains the queue: one that cannot succeed stalls the download for
    // nothing. Slices damaged for good need a recovery block each whatever the queue holds.
    if status.damaged > status.ready_recovery {
        return false;
    }
    // Queued articles can at most complete the slices they touch, each slice once (about
    // five articles share one): counting an article per slice made a long queue look like
    // enough to finish every unknown slice, and a futile repair was tried on every tick.
    let size = entry.session.slice_size().max(1);
    let mut touched: HashSet<(FileId, u64)> = HashSet::new();
    for article in queue.pending.iter().filter(|article| article.bytes.is_some()) {
        let first = article.offset / size;
        let last = (article.offset + article.size.max(1) - 1) / size;
        for slice in first..=last.min(first + 64) {
            touched.insert((article.file_id, slice));
        }
    }
    let queued_upper_bound = queue
        .active_upper_bound
        .saturating_add(touched.len() as u64);
    let unknown = status.unarrived + status.partially_arrived + status.damaged;
    unknown as u64 <= (status.ready_recovery as u64).saturating_add(queued_upper_bound)
}

/// Missing repair targets one admission created: each under a temporary name until the
/// admission succeeds, then under its target name. On failure the temporary names are
/// removed, and the target names already given only while each still points at the file
/// this admission created (checked right before the unlink), so a file the direct renamer
/// moves to a target's name meanwhile is never removed.
struct CreatedTargets<'a> {
    writers: &'a WriteCoordinator,
    /// (temporary name, target path, index into the admitted files)
    temps: Vec<(std::ffi::CString, PathBuf, usize)>,
    /// Target names given, with the file each one was given to.
    named: Vec<(PathBuf, std::fs::File)>,
}

impl CreatedTargets<'_> {
    /// Gives every created file its target name, never replacing a file that has the name
    /// (see `parlive::name_repair_temp`), updating `files` where the name had to be created
    /// directly. Every name is checked free first.
    fn name_all(
        &mut self,
        files: &mut [par_rs::RepairTargetFile],
    ) -> Result<(), RepairError> {
        let unproven = || live_error("live target admission", "target ownership unproven");
        for (_, path, _) in &self.temps {
            if !crate::parlive::repair_target_name_is_free(self.writers, path)
                .map_err(|_| unproven())?
            {
                return Err(unproven());
            }
        }
        let mut modes = [0usize; 3];
        while let Some((temp, path, index)) = self.temps.first().cloned() {
            let file = &mut files[index].file;
            // The handle that records a given name, taken before anything changes.
            let Ok(handle) = file.try_clone() else {
                return Err(unproven());
            };
            match crate::parlive::name_repair_temp(self.writers, &temp, &path) {
                Ok(naming) => {
                    self.temps.remove(0);
                    let named = match naming {
                        crate::parlive::TargetNaming::Linked => {
                            modes[0] += 1;
                            handle
                        }
                        crate::parlive::TargetNaming::Renamed => {
                            modes[1] += 1;
                            handle
                        }
                        crate::parlive::TargetNaming::Created(created) => {
                            modes[2] += 1;
                            let Ok(named) = created.try_clone() else {
                                // The name exists and is this file: record it to roll back.
                                self.named.push((path, created));
                                return Err(unproven());
                            };
                            *file = created;
                            named
                        }
                    };
                    self.named.push((path, named));
                }
                Err((_, left)) => {
                    match left {
                        crate::parlive::NamingLeft::Temp => {}
                        crate::parlive::NamingLeft::Named => {
                            // Linked, but the temporary name stayed: both names are this file.
                            self.named.push((path.clone(), handle));
                        }
                        crate::parlive::NamingLeft::Nothing => {
                            self.temps.remove(0);
                        }
                    }
                    return Err(unproven());
                }
            }
        }
        if modes.iter().sum::<usize>() > 0 {
            let message = format!(
                "Live PAR: created {} missing repair target(s): {} by hard link, {} by rename, {} directly (no hard links on this filesystem)",
                modes.iter().sum::<usize>(),
                modes[0],
                modes[1],
                modes[2],
            );
            crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, message.as_bytes());
        }
        Ok(())
    }

    fn keep(mut self) {
        self.temps.clear();
        self.named.clear();
    }
}

impl Drop for CreatedTargets<'_> {
    fn drop(&mut self) {
        for (temp, path, _) in self.temps.drain(..) {
            let _ = crate::parlive::unlink_repair_temp(self.writers, &temp, &path);
        }
        for (path, file) in self.named.drain(..) {
            let _ = crate::parlive::remove_named_repair_target(self.writers, &path, &file);
        }
    }
}

/// Opens the repair targets under the write barrier. An existing file is opened as it is;
/// a missing one is created under a temporary name, and named as the target only once every
/// target is open, the session is still current and the download folder is still the one
/// bound (before the targets are checked or published). On any error, cancellation
/// included, the temporary names are removed and the target names already given are
/// removed only while they still point at the files created here, so a cancelled or refused
/// repair leaves no empty file behind and never removes another file.
fn open_live_repair_targets(
    nzb_id: i32,
    entry: &ActiveStreamingSession,
    targets: &[(PathBuf, FileId)],
    cancelled: impl Fn() -> bool,
) -> Result<Vec<par_rs::RepairTargetFile>, RepairError> {
    let unproven = || live_error("live target admission", "target ownership unproven");
    // Declared before `created`, so a rollback (its drop) still runs under the lock.
    let naming = crate::parlive::target_naming_lock(nzb_id);
    let naming_guard;
    let mut created = CreatedTargets {
        writers: &entry.writers,
        temps: Vec::new(),
        named: Vec::new(),
    };
    let mut files = Vec::with_capacity(targets.len());
    for (path, file_id) in targets {
        if cancelled() {
            return Err(RepairError::Cancelled);
        }
        let file = match crate::parlive::open_repair_target(&entry.writers, path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let (file, temp) = crate::parlive::create_repair_temp(&entry.writers, path)
                    .map_err(|_| unproven())?;
                created.temps.push((temp, path.clone(), files.len()));
                file
            }
            Err(_) => return Err(unproven()),
        };
        entry.note_admission_progress();
        files.push(par_rs::RepairTargetFile {
            file_id: *file_id,
            file,
        });
    }
    if cancelled() {
        return Err(RepairError::Cancelled);
    }
    // From here through naming and any rollback, no rename, link or removal in the folder
    // (the direct renamer, file completion) can interleave. Nothing below takes the queue
    // lock or the cache flush lock. The renamer checks for this repair's barrier under the
    // same lock, so either it saw the barrier and did not move a target, or the rename is
    // seen here.
    naming_guard = naming.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, path, _)) = created.temps.first() {
        crate::parlive::repair_root_is_current(&entry.writers, path).map_err(|_| unproven())?;
    }
    // A target the direct renamer moved after the capture: neither created again under the
    // name it had nor published under it.
    if targets
        .iter()
        .any(|(path, file_id)| entry.renamed_path(file_id).is_some_and(|now| now != *path))
    {
        return Err(live_error("live target admission", "target renamed since capture"));
    }
    created.name_all(&mut files)?;
    if cancelled() {
        return Err(RepairError::Cancelled);
    }
    created.keep();
    drop(naming_guard);
    Ok(files)
}

/// Captured under the queue lock; it owns the original session and admitted metadata.
pub(crate) struct LiveRepairRequest {
    nzb_id: i32,
    entry: Arc<ActiveStreamingSession>,
    ids: Vec<(i32, FileId)>,
    targets: Vec<crate::parlive::WriterTarget>,
    charge: Arc<ControlLease>,
}
struct RepairTargetAdmission {
    targets: Vec<crate::parlive::WriterTarget>,
    charge: Arc<ControlLease>,
}
struct RepairFinished<F: FnOnce()> {
    finished: Option<F>,
}
impl<F: FnOnce()> Drop for RepairFinished<F> {
    fn drop(&mut self) {
        if let Some(finished) = self.finished.take() {
            finished();
        }
    }
}
pub(crate) struct TargetWriteLease {
    nzb_id: i32,
    ids: Vec<(i32, FileId)>,
    ownership: crate::parlive::RepairWriteLease,
    // Descriptors admitted after writers drained; repair and verification use
    // only these, and publication requires each path to still name them.
    paths: Vec<PathBuf>,
    files: Vec<par_rs::RepairTargetFile>,
    writer_wait_ns: u64,
    // Retain all live session resources until actual I/O and publication finish.
    entry: Arc<ActiveStreamingSession>,
}

pub(crate) fn streaming_session_prepare_repair(
    nzb_id: i32,
    targets: Vec<crate::parlive::WriterTarget>,
    charge: impl Into<Arc<ControlLease>>,
) -> Result<LiveRepairRequest, RepairError> {
    let admission = RepairTargetAdmission {
        targets,
        charge: charge.into(),
    };
    let targets = &admission.targets;
    let entry = active_streaming_session(nzb_id).ok_or(RepairError::Cancelled)?;
    ensure_current_generation(nzb_id, &entry)?;
    let bytes = targets
        .capacity()
        .checked_mul(std::mem::size_of::<crate::parlive::WriterTarget>())
        .and_then(|bytes| {
            targets.iter().try_fold(bytes, |total, target| {
                total.checked_add(target.path.capacity())
            })
        })
        .and_then(|bytes| bytes.checked_add(targets.len().checked_mul(128)?))
        .and_then(|bytes| bytes.checked_add(1024));
    if targets.is_empty()
        || targets.len() > 512
        || bytes.is_none_or(|bytes| bytes as u64 > admission.charge.bytes())
    {
        return Err(live_error(
            "live target admission",
            "target metadata exceeds reservation",
        ));
    }
    let mut ids: Vec<(i32, FileId)> = Vec::with_capacity(targets.len());
    for target in targets {
        let name = target
            .path
            .file_name()
            .ok_or_else(|| live_error("live target admission", "target has no filename"))?;
        let leaf = par_rs::filenames::os_str_bytes(name);
        // The par2 file under its own name in the repair destination.
        let by_name = entry
            .session
            .file_id_by_name(&leaf)
            .filter(|id| entry.base_dir.join(&entry.target_names[id]) == target.path);
        // The queue file's live binding: a file still under another (obfuscated) name is
        // repaired where it is, never written to under a par2 name it does not have yet.
        let recorded = entry
            .queue_bindings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&target.file_id)
            .copied();
        let bound = recorded
            .or_else(|| resolve_live_source_id(&entry, Some(target.file_id), &leaf, &[]).ok());
        let id = match (by_name, bound) {
            (Some(named), Some(bound)) if named != bound => {
                return Err(live_error(
                    "live target admission",
                    "target name and queue binding disagree",
                ));
            }
            (Some(id), _) => id,
            (None, Some(id)) if target.path.parent() == Some(entry.base_dir.as_path()) => id,
            (None, Some(_)) => {
                return Err(live_error(
                    "live target admission",
                    "target path differs from repair destination",
                ));
            }
            (None, None) => {
                return Err(live_error(
                    "live target admission",
                    "target is not in this PAR set",
                ));
            }
        };
        if ids.iter().any(|(_, known)| *known == id) {
            return Err(live_error(
                "live target admission",
                "two targets name one PAR file",
            ));
        }
        ids.push((target.file_id, id));
    }
    Ok(LiveRepairRequest {
        nzb_id,
        entry,
        ids,
        targets: admission.targets,
        charge: admission.charge,
    })
}
impl LiveRepairRequest {
    pub(crate) fn admission_hold(&self) -> Arc<ControlLease> {
        Arc::clone(&self.charge)
    }
    pub(crate) fn generation(&self) -> SessionGeneration {
        self.entry.generation
    }
    pub(crate) fn acquire(self) -> Result<TargetWriteLease, RepairError> {
        // Fence native cache flushing before installing a pending barrier. No queue lock here.
        let waited = std::time::Instant::now();
        let paths: Vec<PathBuf> = self.targets.iter().map(|t| t.path.clone()).collect();
        // Bind the physical root through the ordinary registry (alias and
        // cross-job checks) only when no source writer attested it yet, and
        // before the repair barrier, so the check never cancels this repair.
        if !self.entry.writers.has_physical_root() {
            for (path, (queue_id, _)) in paths.iter().zip(&self.ids) {
                if let Some(name) = path.file_name() {
                    if let Ok(context) = crate::parlive::source_write_context(
                        self.nzb_id,
                        *queue_id,
                        &self.entry.base_dir,
                        name.as_encoded_bytes(),
                    ) {
                        let _ = context.attest_existing_source();
                    }
                }
            }
        }
        // Cancelled while waiting for the cache fence (the job was deleted or stopped): give
        // up rather than block, since the canceller may hold the queue lock that the cache
        // flusher holding the fence waits for.
        let cancelled = || {
            self.entry.session.is_cancelled()
                || !self.entry.writers.is_current_generation(self.entry.generation)
        };
        let ownership = crate::articledl::with_live_cache_fence_unless(cancelled, || {
            self.entry
                .writers
                .begin_repair(self.entry.generation, self.targets, self.charge)
        })
        .ok_or(RepairError::Cancelled)?
        .map_err(|_| RepairError::Cancelled)?;
        self.entry.note_admission_progress();
        // Writers are drained: bind the actual target inodes under the barrier.
        let targets: Vec<(PathBuf, FileId)> = paths
            .iter()
            .zip(&self.ids)
            .map(|(path, (_, file_id))| (path.clone(), *file_id))
            .collect();
        let files = open_live_repair_targets(self.nzb_id, &self.entry, &targets, cancelled)?;
        Ok(TargetWriteLease {
            nzb_id: self.nzb_id,
            ids: self.ids,
            ownership,
            paths,
            files,
            writer_wait_ns: live_metrics::nanos(waited.elapsed()),
            entry: self.entry,
        })
    }
}
impl TargetWriteLease {
    pub(crate) fn repair_and_publish(
        self,
        publish: impl FnOnce(&[i32]) -> usize,
        finished: impl FnOnce(),
    ) -> Result<(EarlyRepairReport, usize), RepairError> {
        let Self {
            nzb_id,
            ids,
            ownership,
            paths,
            files,
            writer_wait_ns,
            entry,
        } = self;
        let targets_current = || {
            paths.iter().zip(&files).try_for_each(|(path, target)| {
                crate::parlive::repair_target_is_current(&entry.writers, path, &target.file)
            })
            .map_err(|_| live_error("live target ownership", "target replaced after admission"))
        };
        entry
            .metrics
            .writer_wait_ns
            .fetch_add(writer_wait_ns, Ordering::Relaxed);
        let waited = std::time::Instant::now();
        let _operation = entry.operation.lock().unwrap_or_else(|e| e.into_inner());
        // Reset helper state before an article drainer can acquire this operation.
        // The callback is metadata-only and must never reacquire the daemon queue.
        let _finished = RepairFinished {
            finished: Some(finished),
        };
        entry
            .metrics
            .operation_wait_ns
            .fetch_add(live_metrics::nanos(waited.elapsed()), Ordering::Relaxed);
        ensure_current_generation(nzb_id, &entry)?;
        // The final queue callback can precede its deferred RAM fold. Consume the
        // admitted snapshots here before ordinary postprocessing may take over.
        drain_live_articles_locked(nzb_id, &entry)?;
        // Before the live path gives up on a slice: one a RAM-only article completed while
        // its committed part was not on disk yet is finished now (only those gaps are read).
        entry.complete_staged_slices(nzb_id)?;
        let par_ids: Vec<_> = ids.iter().map(|(_, id)| *id).collect();
        targets_current()?;
        let (report, hashes) = entry.record(entry.timed(nzb_id, || {
            entry
                .session
                .repair_available_targets_with_files_and_hashes_now(&par_ids, &files)
        }))?;
        ensure_current_generation(nzb_id, &entry)?;
        targets_current()?;
        // The library checks both the whole-file MD5 and actual file length under our lease.
        let verified: Vec<_> = ids
            .iter()
            .filter(|(_, id)| {
                report.files.iter().any(|(fid, status, ok)| {
                    fid == id && *ok && *status == VolumeStatus::CompleteAndVerified
                })
            })
            .map(|(queue_id, _)| *queue_id)
            .collect();
        let crcs: Vec<_> = ids
            .iter()
            .filter_map(|(queue_id, par_id)| {
                verified
                    .contains(queue_id)
                    .then(|| {
                        hashes
                            .iter()
                            .find(|(file_id, _)| file_id == par_id)
                            .map(|(_, hash)| (*queue_id, hash.crc32))
                    })
                    .flatten()
            })
            .collect();
        if crcs.len() != verified.len() {
            return Err(live_error(
                "live verification",
                "verified target hash missing",
            ));
        }
        let released = ownership
            .publish(&crcs, || {
                ensure_registry_generation(nzb_id, &entry)?;
                let released = publish(&verified);
                if released > 0 {
                    entry.record_live_handoff();
                }
                Ok(released)
            })
            .map_err(|_| RepairError::Cancelled)??;
        // Certified now: a file with slices rebuilt ahead is no end-repair target any more
        // (`streaming_session_download_end_targets`), or the end repair would run again.
        {
            let mut rebuilt = entry.rebuilt_files.lock().unwrap_or_else(|e| e.into_inner());
            for (queue_id, par_id) in &ids {
                if verified.contains(queue_id) {
                    rebuilt.remove(par_id);
                }
            }
        }
        entry.emit_live_metrics(nzb_id, "repair_complete");
        Ok((report, released))
    }
}

/// Repairs the specified target files immediately using streamed syndromes (`early_cutover_possible`).
pub fn streaming_session_repair_available_targets_now(
    nzb_id: i32,
    target_file_ids: &[FileId],
) -> Option<Result<EarlyRepairReport, RepairError>> {
    with_live_session(nzb_id, |entry| {
        entry.session.repair_available_targets_now(target_file_ids)
    })
}

/// Takes up to `max_ids` pending volume IDs recommended for unpausing by
/// `on_article_failed_permanently`, preserving any remaining IDs for subsequent calls.
pub fn streaming_session_take_unpause_ids_bounded(nzb_id: i32, max_ids: usize) -> Vec<u64> {
    if max_ids == 0 {
        return Vec::new();
    }
    let Some(entry) = active_streaming_session(nzb_id) else {
        return Vec::new();
    };
    let mut pending = entry
        .pending_unpause_ids
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let take_count = pending.len().min(max_ids);
    pending.drain(..take_count).collect()
}

/// Takes any pending volume IDs recommended for unpausing by `on_article_failed_permanently`.
pub fn streaming_session_take_unpause_ids(nzb_id: i32) -> Vec<u64> {
    streaming_session_take_unpause_ids_bounded(nzb_id, usize::MAX)
}

/// Returns `true` if `nzb_id` currently has an active [`StreamingParSession`].
pub fn streaming_session_has_session(nzb_id: i32) -> bool {
    let map = STREAMING_SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
    map.contains_key(&nzb_id)
}

/// Drops the [`StreamingParSession`] for `nzb_id`.
#[track_caller]
pub fn streaming_session_forget(nzb_id: i32) {
    presession_forget(nzb_id);
    live_checkpoint::forget_checkpoint(nzb_id);
    LIVE_POLLS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&nzb_id);
    if let Some(old) = active_streaming_session(nzb_id) {
        let at = std::panic::Location::caller();
        old.note_stop(nzb_id, &format!("forgotten from {}:{}", at.file(), at.line()));
        old.writers.cancel_generation_with(old.generation, || {
            old.session.cancel();
            let mut sessions = STREAMING_SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
            if sessions
                .get(&nzb_id)
                .is_some_and(|entry| entry.generation == old.generation)
            {
                sessions.remove(&nzb_id);
            }
        });
        // Its slots and staging go with the last reference; give the freed
        // heap back to the OS. Off this thread: callers may hold the queue lock.
        drop(old);
        let _ = std::thread::Builder::new()
            .name("live-par-trim".into())
            .spawn(crate::memory_pressure::trim_heap);
    }
    COMPLETED_LIVE_FILES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|item| item.file.nzb_id != nzb_id);
}

// =============================================================================================
// 2. Lower-Level Pure-Memory Streaming Variant (`StreamingSliceAssembler` + `SyndromeBank`)
// =============================================================================================

/// Pure-memory streaming slice assembler + GF(2^16) syndrome bank (`par_rs::stream`).
/// Operates entirely in RAM with zero disk I/O.
pub struct MemoryStreamingSession {
    pub assembler: StreamingSliceAssembler,
    pub file_ids: Vec<FileId>,
}

impl MemoryStreamingSession {
    /// Creates a pure-memory streaming session from explicit [`FileLayout`]s and recovery exponents.
    pub fn new(
        slice_size: usize,
        files: Vec<FileLayout>,
        exponents: &[u32],
        kernel: Kernel,
        max_staging_bytes: usize,
    ) -> Result<Self, par_rs::repair::RepairError> {
        let file_ids = files.iter().map(|f| FileId(f.file_id)).collect();
        let assembler =
            StreamingSliceAssembler::new(slice_size, files, exponents, kernel, max_staging_bytes)?;
        Ok(Self {
            assembler,
            file_ids,
        })
    }

    /// Creates a pure-memory streaming session from a [`PacketSet`] and recovery exponents.
    pub fn from_packet_set(
        set: &PacketSet,
        exponents: &[u32],
        max_staging_bytes: usize,
    ) -> Result<Self, RepairError> {
        let main = set.main.as_ref().ok_or(RepairError::NoMainPacket)?;
        let mut files = Vec::with_capacity(main.recoverable_file_ids.len());
        let mut file_ids = Vec::with_capacity(main.recoverable_file_ids.len());
        for id in &main.recoverable_file_ids {
            let fd = set
                .file_descs
                .get(id)
                .ok_or_else(|| RepairError::IncompleteMetadata {
                    missing_descriptions: vec![*id],
                })?;
            let block_count = main.slice_count_for(fd.file_length) as usize;
            let slices = match set.ifscs.get(id) {
                Some(ifsc) if ifsc.slices.len() == block_count => ifsc.slices.clone(),
                _ => vec![
                    SliceChecksum {
                        md5: [0u8; 16],
                        crc32: 0
                    };
                    block_count
                ],
            };
            files.push(FileLayout {
                file_id: id.0,
                size: fd.file_length,
                slices,
            });
            file_ids.push(*id);
        }
        let assembler = StreamingSliceAssembler::new(
            main.slice_size as usize,
            files,
            exponents,
            Kernel::detect(),
            max_staging_bytes,
        )
        .map_err(|_| RepairError::Singular)?;
        Ok(Self {
            assembler,
            file_ids,
        })
    }

    /// Feeds an arbitrary chunk (e.g. a yEnc article) at `byte_offset` for `file_id`, verifying
    /// completed slices against IFSC CRC32/MD5 and folding them into the internal [`SyndromeBank`].
    pub fn push_chunk(
        &mut self,
        file_id: &[u8; 16],
        byte_offset: u64,
        data: &[u8],
    ) -> Result<Vec<StreamEvent>, par_rs::repair::RepairError> {
        self.assembler.push_chunk(file_id, byte_offset, data)
    }

    /// Marks `[byte_offset, byte_offset + len)` in `file_id` as permanently damaged.
    pub fn mark_range_damaged(
        &mut self,
        file_id: &[u8; 16],
        byte_offset: u64,
        len: u64,
    ) -> Vec<StreamEvent> {
        self.assembler.mark_range_damaged(file_id, byte_offset, len)
    }

    /// Supplies a recovery block for `exponent`.
    pub fn push_recovery(
        &mut self,
        exponent: u32,
        data: &[u8],
    ) -> Result<Vec<StreamEvent>, par_rs::repair::RepairError> {
        self.assembler.push_recovery(exponent, data)
    }

    /// Snapshot of current progress and whether early repair is possible.
    pub fn status(&self) -> StreamStatus {
        self.assembler.status()
    }

    /// Whether early solve is currently possible.
    pub fn can_solve_now(&self) -> bool {
        self.assembler.can_solve_now()
    }

    /// Reconstructs all non-verified slices once `can_solve_now()` is true.
    pub fn solve_now(&mut self) -> Result<Vec<(usize, Vec<u8>)>, par_rs::repair::RepairError> {
        self.assembler.solve_now()
    }

    /// Reconstructs only the requested global slice indices (`wanted_globals`).
    pub fn solve_selected_slices(
        &self,
        wanted_globals: &[usize],
    ) -> Result<Vec<(usize, Vec<u8>)>, par_rs::repair::RepairError> {
        self.assembler.solve_selected_slices(wanted_globals)
    }
}

// =============================================================================================
// 3. Post-Download `Par2Repairer` Engine (`RustParRepairer`)
// =============================================================================================

#[inline]
fn os_str_bytes(s: &std::ffi::OsStr) -> &[u8] {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        s.as_bytes()
    }
    #[cfg(not(unix))]
    {
        s.to_str().unwrap_or_default().as_bytes()
    }
}

/// Safe Rust event sink for [`RustParRepairer`].
pub trait ParRepairEvents {
    fn on_filename(&self, _name: &[u8]) {}
    fn on_progress(&self, _progress: i32) {}
    fn on_done(&self, _name: &[u8], _available: i32, _total: i32, _target_exists: bool) {}
    fn on_quick_verify(&self, _name: &[u8]) -> Option<QuickInfo> {
        None
    }
    fn on_quick_verified_inc(&self) {}
}

pub struct NoopParEvents;
impl ParRepairEvents for NoopParEvents {}

struct CallbackObserver<'a> {
    events: &'a dyn ParRepairEvents,
    emit_file_signals: bool,
}

impl RepairObserver for CallbackObserver<'_> {
    fn progress(&mut self, permille: u32, _label: &str) {
        self.events.on_progress(permille as i32);
    }

    fn file_verified(&mut self, file: &SourceFileState) {
        if !self.emit_file_signals {
            return;
        }
        let name = file.target_filename.as_bytes();
        if file.target_exists {
            self.events.on_filename(name);
        }
        if file.quick_verified {
            self.events.on_quick_verified_inc();
        }
        let file_exists = file.target_exists || crate::paths::base_file_name(name) > 0;
        self.events.on_done(
            name,
            file.available_blocks as i32,
            file.block_count as i32,
            file_exists,
        );
        self.events.on_progress(1000);
    }
}

struct CallbackQuickVerifier<'a> {
    events: &'a dyn ParRepairEvents,
}

impl QuickVerifier for CallbackQuickVerifier<'_> {
    fn quick_info(&mut self, target_filename: &str) -> Option<QuickInfo> {
        self.events.on_quick_verify(target_filename.as_bytes())
    }
}

/// The batch fallback, for when live repair did not finish the job during the download:
/// write only the missing blocks into the damaged files (no full-size backup copies), keep
/// recovery volumes out of the page cache so the files extracted next stay cached, and when
/// a post-repair check runs, read back only the slices the repair wrote.
fn configure_batch_repairer(repairer: &mut Par2Repairer) {
    repairer.set_in_place_repair(true);
    repairer.set_uncached_recovery_reads(true);
    repairer.set_verify_rebuilt_slices_only(true);
}

/// The one-line phase split of a batch repair (`repair_timings`, par-rs #79), in seconds,
/// and the files it repaired in place.
fn batch_repair_timing_line(
    timings: &par_rs::repairer::RepairTimings,
    in_place: &[par_rs::repairer::InPlaceRepair],
    name: &str,
    ok: bool,
) -> String {
    let secs = |d: std::time::Duration| format!("{:.2}", d.as_secs_f64());
    let mut line = format!(
        "PAR repair {} for {name}: verify {} s, backups {} s, plan {} s, reconstruct {} s, sync {} s, total {} s",
        if ok { "timings" } else { "timings (failed)" },
        secs(timings.verify),
        secs(timings.backups),
        secs(timings.plan),
        secs(timings.reconstruct),
        secs(timings.sync),
        secs(timings.total),
    );
    if ok {
        let blocks: u64 = in_place.iter().map(|f| u64::from(f.blocks_written)).sum();
        line.push_str(&format!(
            "; {} file(s) repaired in place ({blocks} block(s) written)",
            in_place.len()
        ));
    }
    line
}

fn in_place_rewrite_lines(in_place: &[par_rs::repairer::InPlaceRepair], ok: bool) -> Vec<String> {
    if !ok {
        return Vec::new();
    }
    in_place
        .iter()
        .map(|file| {
            format!(
                "Rewrote {} of {} blocks of {} in place",
                file.blocks_written, file.block_count, file.target_filename
            )
        })
        .collect()
}

fn log_batch_repair(repairer: &Par2Repairer, base_dir: &Path, ok: bool) {
    let name = base_dir
        .file_name()
        .map_or_else(|| base_dir.display().to_string(), |n| n.to_string_lossy().into_owned());
    let in_place = repairer.in_place_repairs();
    let line = batch_repair_timing_line(&repairer.repair_timings(), in_place, &name, ok);
    crate::log::log_active_bytes(crate::queuesubsys_host::MK_INFO, line.as_bytes());
    for msg in in_place_rewrite_lines(in_place, ok) {
        crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, msg.as_bytes());
    }
}

/// At most this many syndromes are folded during a batch verify.
pub(crate) const FOLD_DURING_VERIFY_CAP: usize = 64;

/// Blocks of `block_size` that `lost_bytes` of failed articles touch at the least, plus one
/// for an article that straddles a block boundary; 0 when nothing is lost.
pub(crate) fn known_damaged_blocks(lost_bytes: u64, block_size: u64) -> u32 {
    if lost_bytes == 0 || block_size == 0 {
        return 0;
    }
    u32::try_from(lost_bytes.div_ceil(block_size).saturating_add(1)).unwrap_or(u32::MAX)
}

/// `k` for folding during verify: the damage the download knows of plus 2, 0 without any.
pub(crate) fn fold_during_verify_k(known_damaged: u32) -> usize {
    if known_damaged == 0 {
        return 0;
    }
    (known_damaged as usize)
        .saturating_add(2)
        .min(FOLD_DURING_VERIFY_CAP)
}

/// Stateful post-download repairer backing `ParChecker.cpp`.
pub struct RustParRepairer {
    pub repairer: Par2Repairer,
    pub base_dir: PathBuf,
    pub threads_to_use: i32,
    pub mem_to_use_mb: i32,
    pub par_quick: bool,
    pub par_scan_full: bool,
    pub par_ignore_ext: Vec<u8>,
    pub has_verified: bool,
    pub split_candidates: Vec<PathBuf>,
    /// Why the par2 set could not be loaded (`preprocess`), for the job's log: a damaged
    /// or hostile set (for example a file description of an implausible length, which par-rs
    /// refuses with an InvalidData error instead of allocating for it).
    pub load_error: Option<String>,
    pub leftovers: Vec<PathBuf>,
}

impl RustParRepairer {
    pub fn new(
        base_dir: PathBuf,
        threads_to_use: i32,
        mem_to_use_mb: i32,
        par_quick: bool,
        par_scan_full: bool,
        par_ignore_ext: Vec<u8>,
    ) -> Self {
        let ignore_extensions = parse_ignore_ext_tokens(&par_ignore_ext);
        let options = RepairOptions {
            num_threads: threads_to_use.max(1) as usize,
            mem_limit_bytes: (mem_to_use_mb.max(16) as u64) << 20,
            backup: BackupPolicy::RenameNumbered,
            verify_repaired: !par_quick,
            sync_repaired: false,
            rename_misnamed: true,
            full_file_md5: false,
            ignore_extensions,
            ..RepairOptions::default()
        };
        let mut repairer = Par2Repairer::new(&base_dir, options);
        configure_batch_repairer(&mut repairer);
        Self {
            repairer,
            base_dir,
            threads_to_use,
            mem_to_use_mb,
            par_quick,
            par_scan_full,
            par_ignore_ext,
            has_verified: false,
            split_candidates: Vec::new(),
            load_error: None,
            leftovers: Vec::new(),
        }
    }

    /// Blocks the download already knows are damaged (articles that failed for good): the
    /// verify folds the surviving data into `known + 2` recovery syndromes as it reads it
    /// (par-rs `set_fold_during_verify`), so a repair of up to that many blocks reads no
    /// surviving data again. Nothing known damaged: no folding (it costs `k` times the data
    /// in GF work). At most [`FOLD_DURING_VERIFY_CAP`]; par-rs also caps it by memory.
    pub fn set_known_damage(&mut self, known_damaged: u32) {
        self.repairer
            .set_fold_during_verify(fold_during_verify_k(known_damaged));
    }

    /// One line on what folding during verify did (`fold_report`), or `None` without it.
    pub fn fold_report_line(&self) -> Option<String> {
        let report = self.repairer.fold_report()?;
        Some(format!(
            "PAR fold during verify: {} of {} exponent(s) tracked, {} block(s) folded, {} cancelled; {:?}",
            report.tracked,
            report.requested,
            report.folded_blocks,
            report.cancelled_slices,
            report.outcome,
        ))
    }

    pub fn preprocess(&mut self, par_filename: &Path, events: Option<&dyn ParRepairEvents>) -> ParResult {
        if !par_filename.is_file() {
            return ParResult::InsufficientCriticalData;
        }
        if let Err(error) = self.repairer.load_par2_set(par_filename) {
            self.load_error = Some(error.to_string());
            return ParResult::InsufficientCriticalData;
        }
        if let Some(events) = events {
            let main_name = par_filename
                .file_name()
                .map(os_str_bytes)
                .unwrap_or_default();
            events.on_filename(main_name);
            if let Some(parent) = par_filename.parent() {
                if let Ok(entries) = std::fs::read_dir(parent) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if p == par_filename || !p.is_file() {
                            continue;
                        }
                        let Some(os_name) = p.file_name() else {
                            continue;
                        };
                        let name = os_str_bytes(os_name);
                        if name.len() >= 5
                            && name[name.len() - 5..].eq_ignore_ascii_case(b".par2")
                            && same_par_collection(name, main_name, false)
                        {
                            events.on_filename(name);
                        }
                    }
                }
            }
        }
        match self.repairer.finalize() {
            Ok(()) => ParResult::Success,
            Err(error) => {
                self.load_error = Some(error.to_string());
                ParResult::InsufficientCriticalData
            }
        }
    }

    pub fn process(&mut self, do_repair: bool, events: &dyn ParRepairEvents) -> ParResult {
        if !do_repair {
            if !self.has_verified {
                let mut obs = CallbackObserver {
                    events,
                    emit_file_signals: true,
                };
                let res = if self.par_quick {
                    let mut qv = CallbackQuickVerifier { events };
                    self.repairer.verify(Some(&mut qv), &mut obs)
                } else {
                    self.repairer.verify(None, &mut obs)
                };
                if let Err(err) = res {
                    return map_repair_error(err);
                }
                if self.par_scan_full {
                    let mut extra_obs = CallbackObserver {
                        events,
                        emit_file_signals: false,
                    };
                    let _ = self
                        .repairer
                        .add_extra_files_from_dir(&self.base_dir, &mut extra_obs);
                }
                self.has_verified = true;
            }
            let v = self.repairer.verify_result();
            if !v.repair_needed {
                ParResult::Success
            } else if v.repair_possible {
                ParResult::RepairPossible
            } else {
                ParResult::RepairNotPossible
            }
        } else {
            let mut obs = CallbackObserver {
                events,
                emit_file_signals: false,
            };
            let repaired_filenames: Vec<Vec<u8>> = self
                .repairer
                .source_files()
                .iter()
                .filter(|sf| sf.status != FileStatus::Complete)
                .map(|sf| sf.target_filename.as_bytes().to_vec())
                .collect();
            let used_split_fragments: Vec<PathBuf> = self
                .split_candidates
                .iter()
                .filter(|frag| {
                    let used = self
                        .repairer
                        .disk_files()
                        .iter()
                        .position(|p| p == *frag)
                        .is_some_and(|di| {
                            self.repairer
                                .block_locations()
                                .iter()
                                .flatten()
                                .any(|loc| loc.file == di)
                        });
                    let is_target = self
                        .repairer
                        .source_files()
                        .iter()
                        .any(|f| &f.target_path == *frag);
                    used && !is_target
                })
                .cloned()
                .collect();
            let result = self.repairer.repair(&mut obs);
            log_batch_repair(&self.repairer, &self.base_dir, result.is_ok());
            match result {
                Ok(RepairResult::NotNeeded) => ParResult::Success,
                Ok(RepairResult::Repaired { mut leftovers, .. }) => {
                    for name in &repaired_filenames {
                        events.on_filename(name);
                    }
                    for frag in used_split_fragments {
                        if frag.is_file() && !leftovers.contains(&frag) {
                            leftovers.push(frag);
                        }
                    }
                    self.leftovers = leftovers;
                    ParResult::Success
                }
                Err(err) => map_repair_error(err),
            }
        }
    }

    pub fn load_extra_par2_file(
        &mut self,
        path: &Path,
        events: Option<&dyn ParRepairEvents>,
    ) -> bool {
        if !path.is_file() {
            return false;
        }
        let before_files = self.repairer.packets().recovery.len()
            + self.repairer.packets().file_descs.len()
            + usize::from(self.repairer.packets().main.is_some());
        let ok = match self.repairer.load_par2_file(path) {
            Ok(added_recovery) => {
                if added_recovery > 0 {
                    true
                } else if let Ok(set) = load_par2_file(path, ScanOptions::METADATA) {
                    set.set_id.is_some() && set.set_id == self.repairer.set_id()
                } else {
                    before_files > 0
                }
            }
            Err(_) => false,
        };
        if ok {
            if let Some(events) = events {
                if let Some(name) = path.file_name() {
                    events.on_filename(os_str_bytes(name));
                }
            }
        }
        ok
    }

    pub fn verify_extra_file(
        &mut self,
        path: &Path,
        is_split_fragment: bool,
        events: &dyn ParRepairEvents,
    ) -> bool {
        if !path.is_file() {
            return false;
        }
        let base_name = path
            .file_name()
            .map(os_str_bytes)
            .unwrap_or_default()
            .to_vec();
        events.on_filename(&base_name);
        let was_missing_files = self.missing_file_count();
        let mut obs = CallbackObserver {
            events,
            emit_file_signals: false,
        };
        let gained = self.repairer.add_extra_file(path, &mut obs).unwrap_or(0);
        if is_split_fragment && gained > 0 && !self.split_candidates.iter().any(|p| p == path) {
            self.split_candidates.push(path.to_path_buf());
        }
        events.on_done(&base_name, gained as i32, gained as i32, true);
        gained > 0 || self.missing_file_count() < was_missing_files
    }

    pub fn cancel(&self) {
        self.repairer.cancel();
    }

    pub fn cancel_token(&self) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
        self.repairer.cancel_token()
    }

    pub fn creator(&self) -> String {
        self.repairer
            .packets()
            .creator
            .as_ref()
            .map(|c| c.client())
            .unwrap_or_default()
    }

    pub fn block_size(&self) -> i64 {
        self.repairer.block_size() as i64
    }

    pub fn source_files(&self) -> &[SourceFileState] {
        self.repairer.source_files()
    }

    pub fn leftovers(&self) -> &[PathBuf] {
        &self.leftovers
    }

    pub fn missing_file_count(&self) -> u32 {
        self.repairer
            .source_files()
            .iter()
            .filter(|f| !f.ignored && f.status == FileStatus::Missing)
            .count() as u32
    }

    pub fn damaged_file_count(&self) -> u32 {
        self.repairer
            .source_files()
            .iter()
            .filter(|f| {
                !f.ignored && matches!(f.status, FileStatus::Damaged | FileStatus::Misnamed)
            })
            .count() as u32
    }

    pub fn missing_block_count(&self) -> u32 {
        self.repairer.missing_blocks() as u32
    }

    pub fn recovery_block_count(&self) -> u32 {
        self.repairer.recovery_blocks() as u32
    }

    /// `ParChecker::DeleteLeftovers`: logs and deletes every leftover file recorded by `repair()`.
    pub fn delete_leftovers(&self, log_cb: &mut dyn FnMut(&[u8])) {
        for path in &self.leftovers {
            let path_bytes = crate::fsops::path_to_bytes(path);
            if !path_bytes.is_empty() {
                let base = &path_bytes[crate::paths::base_file_name(path_bytes)..];
                let msg = [b"Deleting file ", base].concat();
                log_cb(&msg);
                if let Ok(cpath) = std::ffi::CString::new(path_bytes) {
                    let _ = crate::fsops::delete_file(&cpath);
                }
            }
        }
    }

    /// `ParChecker::CheckEmptyFiles`: when `ParQuick` is disabled, checks any source file that was
    /// not yet added to `processed_files` (e.g., empty damaged files), emits its warning message,
    /// and returns `true` if any unignored damaged file was found.
    pub fn check_empty_files(
        &self,
        processed_files: &[&[u8]],
        log_cb: &mut dyn FnMut(&[u8]),
    ) -> bool {
        let mut found_unignored_damaged = false;
        for sf in self.source_files() {
            let filename = sf.target_filename.as_bytes();
            if !filename.is_empty() && !is_processed_file(filename, processed_files) {
                let ignore =
                    crate::util::match_file_ext_locale(filename, &self.par_ignore_ext, b",;");
                found_unignored_damaged |= !ignore;
                let suffix: &[u8] = if ignore { b" (ignored)" } else { b"" };
                let msg = [
                    b"File ",
                    filename,
                    format!(
                        " has {} bad block(s) of total {} block(s)",
                        sf.block_count, sf.block_count
                    )
                    .as_bytes(),
                    suffix,
                ]
                .concat();
                log_cb(&msg);
            }
        }
        found_unignored_damaged
    }

    /// Used by `ParChecker::SignalDone`: returns `false` if any missing (`!target_exists`) source
    /// file in this set has a base filename equal to `file_name`.
    pub fn target_file_exists_by_basename(&self, file_name: &[u8]) -> bool {
        for sf in self.source_files() {
            let target_bytes = sf.target_filename.as_bytes();
            let base = &target_bytes[crate::paths::base_file_name(target_bytes)..];
            if !sf.target_exists && base == file_name {
                return false;
            }
        }
        true
    }

    /// Used at the end of `ParChecker::RunParCheck` to update `m_verifiedFiles`: invokes
    /// `cb(target_path_bytes, keep_verified)` for each source file in the set.
    pub fn for_each_target_verification(
        &self,
        set_succeeded: bool,
        cb: &mut dyn FnMut(&[u8], bool),
    ) {
        for sf in self.source_files() {
            let target_path = crate::fsops::path_to_bytes(&sf.target_path);
            let is_complete_target = sf.status == FileStatus::Complete
                && sf.complete_file.as_ref() == Some(&sf.target_path);
            cb(target_path, set_succeeded && is_complete_target);
        }
    }

    /// `ParChecker::AddSplittedFragments` candidate discovery: scans `dest_dir` for split fragments
    /// matching any source file in the PAR2 set (or its pre-rename original name).
    pub fn discover_splitted_fragments(
        &self,
        dest_dir: &[u8],
        processed_files: &[&[u8]],
        is_parred_cb: &mut dyn FnMut(&[u8]) -> bool,
        find_origname_cb: &mut dyn FnMut(&[u8]) -> Option<Vec<u8>>,
        detail_cb: &mut dyn FnMut(&[u8]),
    ) -> Vec<Vec<u8>> {
        let mut extrafiles = Vec::new();
        let sep = crate::paths::PATH_SEPARATOR;
        for filename in crate::fsops::list_dir_entries(dest_dir) {
            if !is_parred_cb(&filename) && !is_processed_file(&filename, processed_files) {
                for sf in self.source_files() {
                    let target = sf.target_filename.as_bytes();
                    let current = &target[crate::paths::base_file_name(target)..];
                    let orig = find_origname_cb(current);
                    let matched = maybe_splitted_fragment(&filename, current)
                        || orig.as_deref().is_some_and(|o| {
                            !o.eq_ignore_ascii_case(current)
                                && maybe_splitted_fragment(&filename, o)
                        });
                    if matched {
                        let msg = [b"Found splitted fragment ", filename.as_slice()].concat();
                        detail_cb(&msg);
                        extrafiles.push([dest_dir, &[sep], filename.as_slice()].concat());
                        break;
                    }
                }
            }
        }
        extrafiles
    }
}

/// `ParChecker::IsProcessedFile`: returns `true` if `filename` matches the base filename of any
/// entry in `processed_files` (case-insensitively).
pub fn is_processed_file(filename: &[u8], processed_files: &[&[u8]]) -> bool {
    processed_files.iter().any(|p| {
        let base = &p[crate::paths::base_file_name(p)..];
        base.eq_ignore_ascii_case(filename)
    })
}

fn collect_extra_files_rec(
    directory: &[u8],
    external_dir: bool,
    processed_files: &[&[u8]],
    is_parred_cb: &mut dyn FnMut(&[u8]) -> bool,
    out: &mut Vec<Vec<u8>>,
) {
    let sep = crate::paths::PATH_SEPARATOR;
    for filename in crate::fsops::list_dir_entries(directory) {
        // Direct unpack's partial outputs and state (extracted bytes, never par2 data): a
        // scan for misnamed volumes would read every extracted byte once more.
        if !external_dir
            && filename == crate::progressive_unpack::PERSISTENT_STATE_DIR.as_bytes()
        {
            continue;
        }
        let full = [directory, &[sep], &filename].concat();
        if crate::fsops::directory_exists(&full, &crate::fsops::posix_stat) {
            collect_extra_files_rec(&full, external_dir, processed_files, is_parred_cb, out);
        } else {
            let is_parred = !external_dir && is_parred_cb(&filename);
            let is_processed =
                !external_dir && !is_parred && is_processed_file(&filename, processed_files);
            if external_dir || (!is_parred && !is_processed) {
                out.push(full);
            }
        }
    }
}

/// `ParChecker::FindExtraFiles` + `ParChecker::SortExtraFiles`:
/// Recursively collects candidate extra files under `directory` and sorts files whose stem matches
/// the `.par2` stem ahead of other files.
pub fn find_and_sort_extra_files(
    directory: &[u8],
    external_dir: bool,
    par_filename: &[u8],
    processed_files: &[&[u8]],
    is_parred_cb: &mut dyn FnMut(&[u8]) -> bool,
) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    collect_extra_files_rec(
        directory,
        external_dir,
        processed_files,
        is_parred_cb,
        &mut out,
    );
    let base_par_stem = extract_base_par_stem(par_filename);
    out.sort_by_key(|a| {
        let base = &a[crate::paths::base_file_name(a)..];
        let stem = match base.iter().rposition(|&b| b == b'.') {
            Some(pos) => &base[..pos],
            None => base,
        };
        stem != base_par_stem.as_slice()
    });
    out
}

/// `ParIgnoreExt` as `RepairOptions::ignore_extensions`: the raw option bytes split on `,` /
/// `;` and trimmed, as `Util::MatchFileExt` does, each token passed through verbatim. A token
/// that is not UTF-8 is dropped on its own; the others stay. par-rs applies nzbget's rules to
/// each: a case-insensitive suffix match on the local name (`.nfo`, `nfo`, a literal
/// `readme.nfo`), and for a token with `*` or `?` a `WildMask` match over the whole local name
/// (`*` any run, `?` one byte, `#` one digit).
fn parse_ignore_ext_tokens(raw: &[u8]) -> Vec<String> {
    raw.split(|b| *b == b',' || *b == b';')
        .map(|t| t.trim_ascii())
        .filter(|t| !t.is_empty())
        .filter_map(|t| std::str::from_utf8(t).ok())
        .map(str::to_string)
        .collect()
}

fn map_repair_error(err: RepairError) -> ParResult {
    match err {
        RepairError::NoMainPacket | RepairError::IncompleteMetadata { .. } => {
            ParResult::InsufficientCriticalData
        }
        RepairError::NotEnoughRecovery { .. } => ParResult::RepairNotPossible,
        RepairError::Io { .. } => ParResult::FileIoError,
        RepairError::Cancelled
        | RepairError::VerificationFailed { .. }
        | RepairError::Singular
        | RepairError::StreamingMemoryLimit { .. }
        | RepairError::RecoveryMemoryLimit { .. } => ParResult::RepairFailed,
        RepairError::NotFinalized | RepairError::WrongSet { .. } | RepairError::UnknownFile(_) => {
            ParResult::LogicError
        }
    }
}

/// Computes `(threads_to_use, mem_to_use_mb)` for `Repairer::Repairer`.
/// Threads for a batch repair. `ParThreads` from 1 to the logical CPU count is kept. With
/// `ParThreads=0`, or more threads than logical CPUs (the "uber" preset asks for two more;
/// a 6C/12T i7-8700K repaired no faster with 14 than with 12): the physical cores while
/// downloads or extraction share the CPU (6 threads cost 5-14% wall time there and save
/// 36% CPU), every logical CPU when the repair runs alone.
pub fn batch_repair_threads(par_threads: i32, logical: i32, physical: i32, busy: bool) -> i32 {
    let logical = logical.max(1);
    if par_threads > 0 && par_threads <= logical {
        return par_threads;
    }
    if busy {
        physical.clamp(1, logical)
    } else {
        logical
    }
}

/// Whether downloads or extraction share the CPU with a repair starting now.
pub(crate) fn repair_shares_cpu() -> bool {
    let downloading = crate::statmeter::active_statmeter()
        .is_some_and(|sm| sm.current_download_speed() > 0);
    downloading || crate::postproc::extraction_running()
}

pub fn calc_repairer_resources(
    par_threads: i32,
    cpu_cores: i32,
    has_memory_monitor: bool,
    monitor_mem_mb: i32,
    configured_par_buffer_mb: i32,
) -> (i32, i32) {
    let effective_mem_mb = if has_memory_monitor {
        monitor_mem_mb
    } else if configured_par_buffer_mb > 0 {
        configured_par_buffer_mb
    } else {
        16
    };
    let raw_threads = if par_threads > 0 {
        par_threads
    } else {
        cpu_cores
    };
    let threads = if raw_threads > 0 { raw_threads } else { 1 };
    let mem = effective_mem_mb.max(16);
    (threads, mem)
}

/// `ParChecker::StreamBuf::overflow` line classifier:
/// Returns `(extra_debug, msg_offset)`.
pub fn classify_streambuf_line(msg: &[u8]) -> (bool, usize) {
    let extra_debug = msg.contains(&b'%')
        || msg.starts_with(b"Loading")
        || (msg.starts_with(b"Target: ") && !msg.ends_with(b"found"));
    let offset = if msg.starts_with(b"You have ") { 9 } else { 0 };
    (extra_debug, offset)
}

/// `ParChecker::MaybeSplittedFragement` (par-rs's `renamer::maybe_split_fragment`).
pub use par_rs::renamer::maybe_split_fragment as maybe_splitted_fragment;

/// Extracts the base filename of `par_filename` with its last `.ext` stripped (`ParChecker::SortExtraFiles`).
pub fn extract_base_par_stem(par_filename: &[u8]) -> Vec<u8> {
    let base = &par_filename[crate::paths::base_file_name(par_filename)..];
    match base.iter().rposition(|&b| b == b'.') {
        Some(dot) => base[..dot].to_vec(),
        None => base.to_vec(),
    }
}

/// `ParChecker::SignalProgress` stage-progress calculation.
pub fn calc_stage_progress(
    stage: i32,
    file_progress: i32,
    processed_count: i32,
    files_to_repair: i32,
    source_files_count: i32,
    extra_files: i32,
    quick_files: i32,
) -> i32 {
    let stage_progress = if stage == PAR_STAGE_REPAIRING {
        file_progress
    } else {
        let mut total_files;
        let mut processed_files = processed_count;
        if stage == PAR_STAGE_VERIFYING_REPAIRED {
            total_files = files_to_repair;
        } else {
            total_files = source_files_count + extra_files;
            if extra_files > 0 {
                total_files -= quick_files;
                processed_files -= quick_files;
            }
        }

        if total_files > 0 {
            if file_progress < 1000 {
                (processed_files * 1000 + file_progress) / total_files
            } else {
                processed_files * 1000 / total_files
            }
        } else {
            0
        }
    };

    stage_progress.clamp(0, 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One healthy job never holds the whole pre-session store: a second job under its fair
    /// share takes back what the first holds past its own, the latest-written copies first.
    #[test]
    fn presession_store_shares_room_between_jobs() {
        let mut kept = PresessionKept::default();
        let now = std::time::Instant::now();
        let limit = 8u64;
        let mut first = PresessionJob { since: now, articles: HashMap::new() };
        for i in 0..8u64 {
            first.articles.insert((1, i), vec![0; 1]);
        }
        kept.jobs.insert(10, first);
        kept.bytes = 8;
        // Room for the second job: half the store, all of it held by the first now.
        assert_eq!(presession_room_locked(&kept, 20, limit), 4);
        assert!(presession_make_room(&mut kept, 20, 3, limit));
        assert_eq!(kept.bytes, 5);
        let first = &kept.jobs[&10];
        assert!(first.articles.contains_key(&(1, 0)) && !first.articles.contains_key(&(1, 7)));
        assert!(kept.overflowed.contains(&10));
        // Past its own share, a job takes nothing from another.
        kept.jobs.insert(20, PresessionJob { since: now, articles: (0..3u64).map(|i| ((2, i), vec![0; 1])).collect() });
        kept.bytes = 8;
        assert!(!presession_make_room(&mut kept, 20, 2, limit));
        assert_eq!(kept.bytes, 8);
    }

    /// Slices decode-ahead rebuilt before the repair call (handed on first, as the next
    /// operation would): a repair finds those verified already.
    fn rebuilt_ahead(entry: &ActiveStreamingSession) -> usize {
        entry.hand_over_rebuilt();
        entry.metrics.rebuilt_ahead_slices.load(Ordering::Relaxed) as usize
    }

    #[test]
    fn test_parse_ignore_ext_tokens_keeps_wildcard_masks() {
        // Tokens are nzbget's: split on `,` / `;`, trimmed, otherwise verbatim (a space inside a
        // token is part of it; nothing is prefixed or dropped).
        assert_eq!(
            parse_ignore_ext_tokens(b".sfv, nfo;.NZB"),
            vec![".sfv", "nfo", ".NZB"]
        );
        assert_eq!(
            parse_ignore_ext_tokens(b"*, *.nfo ; sample##.mkv,my file.txt, readme.nfo"),
            vec!["*", "*.nfo", "sample##.mkv", "my file.txt", "readme.nfo"]
        );
        assert!(parse_ignore_ext_tokens(b"").is_empty());
        assert!(parse_ignore_ext_tokens(b" ,; ").is_empty());
        assert!(parse_ignore_ext_tokens(&[0xFF, 0xFE]).is_empty());
        // One bad token does not take the good ones with it.
        assert_eq!(
            parse_ignore_ext_tokens(b"*.nfo,\xff,.sfv"),
            vec!["*.nfo", ".sfv"]
        );
        // par-rs applies MatchFileExt + WildMask semantics to each token.
        let m = par_rs::repairer::ignore_name_matches;
        for token in parse_ignore_ext_tokens(b"*, *.nfo, nfo, .NFO") {
            assert!(m("release.nfo", &token), "{token}");
        }
        assert!(m("readme.nfo", "readme.nfo"), "literal file name");
        assert!(
            !m("extras/clip.mkv", "clip*"),
            "masks see the whole local name, as nzbget's do"
        );
        assert!(m("sample01.mkv", "sample##.*"), "# is one digit");
        assert!(!m("sample1.mkv", "sample##.*"));
        assert!(!m("release.rar", "*.nfo"));
    }

    #[test]
    fn live_plan_follows_expected_damage() {
        let hint = |failed_bytes, failed_articles, done_bytes, total_bytes| LivePlanHint {
            volumes: Vec::new(),
            failed_bytes,
            failed_articles,
            done_bytes,
            total_bytes,
        };
        // Nothing failed: no damage expected, a margin of 2 slots.
        assert_eq!(expected_damaged_slices(&hint(0, 0, 0, 1 << 30), 1 << 20), 0);
        assert_eq!(planned_recovery_slots(0), 2);
        // 2 articles (1.5 MB) failed in the first quarter: 4x over the whole download,
        // each article's slices plus a boundary slice.
        let h = hint(3 << 19, 2, 1 << 28, 1 << 30);
        assert_eq!(expected_damaged_slices(&h, 1 << 20), 6 + 8);
        assert_eq!(planned_recovery_slots(14), 14 + 3);
        assert_eq!(planned_recovery_slots(100), 120);
        assert_eq!(planned_recovery_slots(u64::MAX), 65535);
        assert_eq!(expected_damaged_slices(&h, 0), 0);
    }

    #[test]
    fn live_plan_takes_the_volumes_the_selector_unpauses_first() {
        let volume = |id, first_exponent, count, paused| LiveQueuedVolume {
            id,
            first_exponent,
            count,
            size: u64::from(count) * 1000,
            articles: count * 2,
            paused,
        };
        let mut hint = LivePlanHint {
            volumes: vec![
                volume(10, 0, 1, true),
                volume(11, 1, 2, true),
                volume(12, 3, 4, true),
                volume(13, 7, 8, true),
            ],
            ..LivePlanHint::default()
        };
        // 2 slots for no damage yet: the smallest volume that covers them (vol01+2), as
        // the session's selector unpauses it.
        let plan = live_recovery_plan(&hint, 1000, &HashSet::new());
        assert_eq!(plan.exponents, vec![1, 2]);
        // 5 damaged slices so far, half way: 10 expected, 12 planned.
        hint.failed_bytes = 5000;
        hint.done_bytes = 50_000;
        hint.total_bytes = 100_000;
        let plan = live_recovery_plan(&hint, 1000, &HashSet::new());
        assert_eq!(plan.exponents.len(), 12);
        assert!(plan.exponents.windows(2).all(|w| w[0] < w[1]));
        // Exponents already loaded get their slots anyway and are not planned twice.
        let loaded: HashSet<u32> = [0, 1, 2].into_iter().collect();
        hint.failed_bytes = 0;
        let plan = live_recovery_plan(&hint, 1000, &loaded);
        assert_eq!(plan.exponents.len(), 2);
        assert!(plan.exponents.iter().all(|e| !loaded.contains(e)));
        // No volume known: the first exponents.
        let plan = live_recovery_plan(&LivePlanHint::default(), 1000, &HashSet::new());
        assert_eq!(plan.exponents, vec![0, 1]);
    }

    #[test]
    fn live_repair_steps_have_rpc_names() {
        assert_eq!(live_repair_step_name(LiveRepairStep::Idle), "");
        assert_eq!(live_repair_step_name(LiveRepairStep::Matrix), "matrix");
        assert_eq!(live_repair_step_name(LiveRepairStep::Decode), "decode");
        assert_eq!(live_repair_step_name(LiveRepairStep::Sync), "sync");
        assert_eq!(live_repair_step_name(LiveRepairStep::PayloadWait), "waiting");
    }

    #[test]
    fn renamed_away_tolerates_only_the_rename_window() {
        let io = |kind| -> Result<(), RepairError> {
            Err(RepairError::Io {
                context: "reading".into(),
                source: std::io::Error::from(kind),
            })
        };
        assert!(renamed_away(&io(std::io::ErrorKind::NotFound), false));
        assert!(renamed_away(&io(std::io::ErrorKind::UnexpectedEof), true));
        assert!(!renamed_away(&io(std::io::ErrorKind::UnexpectedEof), false));
        assert!(!renamed_away(&Err::<(), _>(RepairError::Cancelled), true));
        assert!(!renamed_away(&Ok::<(), RepairError>(()), true));
    }

    #[test]
    fn batch_repair_timing_line_has_every_phase() {
        let timings = par_rs::repairer::RepairTimings::default();
        let line = batch_repair_timing_line(&timings, &[], "job", true);
        for phase in ["verify", "backups", "plan", "reconstruct", "sync", "total"] {
            assert!(line.contains(&format!("{phase} 0.00 s")), "{line}");
        }
        assert!(line.contains("0 file(s) repaired in place"));
        assert!(batch_repair_timing_line(&timings, &[], "job", false).contains("(failed)"));
    }

    #[test]
    fn batch_repair_timing_line_omits_unwritten_in_place_when_failed() {
        use par_rs::create::{build_set, SetOptions, VolumeScheme};
        use par_rs::repairer::{Level, RepairObserver};

        struct CancelOnInPlace {
            token: Arc<AtomicBool>,
        }
        impl RepairObserver for CancelOnInPlace {
            fn message(&mut self, _level: Level, msg: &str) {
                if msg.contains("in place (no backup)") {
                    self.token.store(true, Ordering::Release);
                }
            }
        }

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "rg-batch-log-{}-{nonce}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let slice = 4096usize;
        let data: Vec<u8> = (0..slice * 4).map(|i| ((i * 29 + 3) & 0xff) as u8).collect();
        let built = build_set(
            "job",
            &[("part01.rar", &data)],
            &SetOptions {
                slice_size: slice,
                recovery_blocks: 2,
                first_exponent: 0,
                volumes: VolumeScheme::Single,
                creator: "rustyget-test".to_string(),
                unicode_names: false,
                kernel: Kernel::detect(),
            },
        )
        .unwrap();
        let index_path = dir.join("job.par2");
        let vol_path = dir.join(&built.volumes[0].0);
        std::fs::write(&index_path, &built.index).unwrap();
        std::fs::write(&vol_path, &built.volumes[0].1).unwrap();
        let mut damaged = data.clone();
        damaged[slice..slice * 2].fill(0);
        std::fs::write(dir.join("part01.rar"), &damaged).unwrap();

        // Cancel right as par-rs begins planning in-place repair (before any blocks are written).
        let mut repairer = Par2Repairer::new(&dir, par_rs::RepairOptions::default());
        configure_batch_repairer(&mut repairer);
        let cancel = repairer.cancel_token();
        repairer.load_par2_set(&index_path).unwrap();
        repairer.finalize().unwrap();
        let mut obs = CancelOnInPlace { token: cancel };
        let res = repairer.repair(&mut obs);
        assert!(res.is_err(), "{res:?}");
        let written = repairer.in_place_repairs();
        assert!(
            written.is_empty(),
            "par-rs omits unwritten in-place entries when cancelled before reconstruct"
        );

        let failed = batch_repair_timing_line(&repairer.repair_timings(), written, "job", false);
        assert!(failed.contains("(failed)"), "{failed}");
        assert!(!failed.contains("repaired in place"), "{failed}");
        assert!(!failed.contains("block(s) written"), "{failed}");
        assert!(in_place_rewrite_lines(written, false).is_empty());

        // When repair succeeds (`ok == true`), the in-place summary and rewrite lines are emitted.
        let mut ok_repairer = Par2Repairer::new(&dir, par_rs::RepairOptions::default());
        configure_batch_repairer(&mut ok_repairer);
        ok_repairer.load_par2_set(&index_path).unwrap();
        ok_repairer.finalize().unwrap();
        ok_repairer.repair(&mut NullObserver).unwrap();
        let ok_written = ok_repairer.in_place_repairs();
        assert!(!ok_written.is_empty());
        // Even when in-place entries exist, `ok == false` still omits in-place rewrite summaries.
        let failed_with_entries =
            batch_repair_timing_line(&ok_repairer.repair_timings(), ok_written, "job", false);
        assert!(failed_with_entries.contains("(failed)"), "{failed_with_entries}");
        assert!(!failed_with_entries.contains("repaired in place"), "{failed_with_entries}");
        assert!(!failed_with_entries.contains("block(s) written"), "{failed_with_entries}");
        assert!(in_place_rewrite_lines(ok_written, false).is_empty());

        let succeeded = batch_repair_timing_line(
            &ok_repairer.repair_timings(),
            ok_written,
            "job",
            true,
        );
        assert!(
            succeeded.contains("1 file(s) repaired in place (1 block(s) written)"),
            "{succeeded}"
        );
        assert_eq!(
            in_place_rewrite_lines(ok_written, true),
            vec!["Rewrote 1 of 4 blocks of part01.rar in place"]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch_repairer_is_configured_for_in_place_uncached_repair() {
        let dir = std::env::temp_dir();
        let repairer = RustParRepairer::new(dir, 1, 16, true, false, Vec::new());
        // The options themselves are private to par-rs; the timings start empty and the
        // in-place list is empty before any repair.
        assert!(repairer.repairer.in_place_repairs().is_empty());
        assert_eq!(repairer.repairer.repair_timings().total, std::time::Duration::ZERO);
    }

    #[test]
    fn par_buffer_below_the_metadata_charge_is_refused_for_good() {
        const MB: u64 = 1024 * 1024;
        let context = |e: Option<RepairError>| match e {
            Some(RepairError::StreamingMemoryLimit { context, .. }) => Some(context),
            None => None,
            Some(other) => panic!("{other:?}"),
        };
        assert_eq!(context(metadata_admission_refusal(0, 0)), Some(LIVE_STARTUP_TOO_BIG));
        assert_eq!(context(metadata_admission_refusal(4 * MB, 4 * MB)), Some(LIVE_STARTUP_TOO_BIG));
        // memory pressure lowered a 500 MB ParBuffer below the charge: for now
        assert_eq!(context(metadata_admission_refusal(4 * MB, 500 * MB)), Some(LIVE_STARTUP_PRESSURE));
        assert_eq!(context(metadata_admission_refusal(500 * MB, 500 * MB)), None);
        // the hint names a ParBuffer a session can take
        let Some(RepairError::StreamingMemoryLimit { required_bytes, .. }) = metadata_admission_refusal(0, 0) else {
            panic!()
        };
        assert!(required_bytes > LIVE_METADATA_BYTES);
    }

    #[test]
    fn live_startup_refusal_blames_par_buffer_only_when_configured_is_short() {
        const MB: u64 = 1024 * 1024;
        let context = |e: RepairError| match e {
            RepairError::StreamingMemoryLimit { context, limit_bytes, .. } => (context, limit_bytes),
            other => panic!("{other:?}"),
        };
        // memory pressure lowered a 500 MB ParBuffer to 16 MB: temporary
        assert_eq!(context(live_startup_refusal(MB, 16 * MB, 500 * MB)), (LIVE_STARTUP_PRESSURE, 16 * MB));
        // the configured ParBuffer itself is too small: raise it
        assert_eq!(context(live_startup_refusal(MB, 16 * MB, 16 * MB)).0, LIVE_STARTUP_TOO_BIG);
        // blocks too big for the configured ParBuffer as well
        assert_eq!(context(live_startup_refusal(256 * MB, 16 * MB, 500 * MB)).0, LIVE_STARTUP_TOO_BIG);
        // a block size live PAR cannot take at all
        assert_eq!(context(live_startup_refusal(MB + 2, 16 * MB, 500 * MB)).0, LIVE_STARTUP_TOO_BIG);
        // a pool larger than the configured one (tests' own pools) is taken as is
        assert_eq!(context(live_startup_refusal(256 * MB, 600 * MB, 500 * MB)).0, LIVE_STARTUP_TOO_BIG);
    }

    #[test]
    fn test_repairer_resources() {
        assert_eq!(batch_repair_threads(0, 12, 6, true), 6);
        assert_eq!(batch_repair_threads(0, 12, 6, false), 12);
        assert_eq!(batch_repair_threads(14, 12, 6, false), 12);
        assert_eq!(batch_repair_threads(14, 12, 6, true), 6);
        assert_eq!(batch_repair_threads(4, 12, 6, true), 4);
        assert_eq!(batch_repair_threads(0, 0, 0, true), 1);
        assert_eq!(calc_repairer_resources(0, 8, false, 0, 250), (8, 250));
        assert_eq!(calc_repairer_resources(4, 8, false, 0, 0), (4, 16));
        assert_eq!(calc_repairer_resources(0, 0, true, 8, 250), (1, 16));

    }

    fn make_deterministic_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        (0..len)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                (s >> 37) as u8
            })
            .collect()
    }

    #[test]
    fn live_session_grows_syndrome_slots_from_free_par_buffer_as_damage_appears() {
        grow_live_slots_case(0x6a0f_0001, 0, 6, 3);
    }

    #[test]
    fn live_session_never_grows_past_the_recovery_blocks_that_can_come() {
        // Three damaged blocks but only two recovery blocks exist: ParBuffer
        // is charged for two slots, not three.
        grow_live_slots_case(0x6a0f_0003, 0, 2, 2);
    }

    #[test]
    fn live_session_grows_past_a_preallocated_slot_whose_exponent_never_comes() {
        // The preallocated slot holds exponent 0, but the volumes carry 3..8:
        // after arrival one more slot is needed and the turned-away block is
        // absorbed again.
        grow_live_slots_case(0x6a0f_0002, 3, 6, 4);
    }

    /// prybar m3-dmg (#774): the snapshot queue's loans took half of ParBuffer during the
    /// startup backlog, and staging, one slice short later, was refused 139 times (live
    /// repair never ran). Staging takes the loan the queue no longer uses, keeping the
    /// queue `hold_bytes` above what it holds; nothing is lent beyond half of the pool.
    #[test]
    fn staging_takes_the_snapshot_queues_unused_loan_when_none_is_left_to_lend() {
        use par_rs::create::{build_set, SetOptions, VolumeScheme};

        // Its own ID: sessions live in one process-wide registry keyed by NZB ID, and a
        // test sharing one (live_par_time_is_charged_once_and_taken_once uses 0x6a0f_0012)
        // replaces or cancels this session when the two run at once.
        let nzb_id = 0x6a0f_0014;
        let dir = std::env::temp_dir().join(format!(
            "rustyget-parchecker-shift-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f0 = make_deterministic_bytes(8 * 4096, 406);
        let built = build_set(
            "shift",
            &[("part01.rar", &f0)],
            &SetOptions {
                slice_size: 4096,
                recovery_blocks: 2,
                first_exponent: 0,
                volumes: VolumeScheme::Single,
                creator: "rustyget-test".to_string(),
                unicode_names: false,
                kernel: Kernel::detect(),
            },
        )
        .unwrap();
        let index_path = dir.join("shift.par2");
        std::fs::write(&index_path, &built.index).unwrap();
        let pool = Arc::new(crate::parlive::BudgetPool::with_size(500 << 20));
        streaming_session_start_in_pool(
            &pool,
            nzb_id,
            &index_path,
            &dir,
            SessionOptions {
                preallocated_syndrome_slots: 1,
                max_syndrome_slots: 1,
                max_syndrome_bytes: 4096,
                max_working_bytes: 4 << 20,
                max_staging_bytes: 4096,
                solve_mem_limit_bytes: 16 << 20,
                ..SessionOptions::default()
            },
        )
        .unwrap();
        let entry = active_streaming_session(nzb_id).unwrap();
        let unit = entry.session.slice_size();
        // Loans already at half of the pool; the queue's limit grew far past what it holds.
        entry
            .lent_memory
            .store(pool.size().unwrap() / 2, Ordering::Relaxed);
        let queued = 3 * unit;
        entry.articles.lock().unwrap().bytes += queued;
        let queue_limit = queued + entry.hold_bytes + 5 * unit;
        entry.article_byte_limit.store(queue_limit, Ordering::Release);
        let staging = entry.session.max_staging_bytes();
        let reserved = entry.budget.lock().unwrap().reserved_bytes();
        let _ = entry.record::<()>(Err(RepairError::StreamingMemoryLimit {
            context: "RAM-only partial staging",
            required_bytes: staging + 2 * unit - 100,
            limit_bytes: staging,
        }));
        assert_eq!(entry.session.max_staging_bytes(), staging + 2 * unit);
        assert_eq!(entry.article_byte_limit.load(Ordering::Relaxed), queue_limit - 2 * unit);
        // Moved, not lent: the budget and the loan total are unchanged.
        assert_eq!(entry.budget.lock().unwrap().reserved_bytes(), reserved);
        assert_eq!(
            entry.lent_memory.load(Ordering::Relaxed),
            pool.size().unwrap() / 2
        );
        // Never below `hold_bytes` above what is queued: 3 more units can move, not 10.
        let _ = entry.record::<()>(Err(RepairError::StreamingMemoryLimit {
            context: "RAM-only partial staging",
            required_bytes: staging + 12 * unit,
            limit_bytes: staging + 2 * unit,
        }));
        assert_eq!(entry.session.max_staging_bytes(), staging + 5 * unit);
        assert_eq!(
            entry.article_byte_limit.load(Ordering::Relaxed),
            queued + entry.hold_bytes
        );
        let _ = entry.record::<()>(Err(RepairError::StreamingMemoryLimit {
            context: "RAM-only partial staging",
            required_bytes: staging + 6 * unit,
            limit_bytes: staging + 5 * unit,
        }));
        assert_eq!(entry.session.max_staging_bytes(), staging + 5 * unit);
        entry.articles.lock().unwrap().bytes -= queued;
        streaming_session_cancel(nzb_id);
        drop(entry);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_session_lends_free_par_buffer_to_staging_and_snapshots_up_to_half() {
        use par_rs::create::{build_set, SetOptions, VolumeScheme};

        let nzb_id = 0x6a0f_0010;
        let dir = std::env::temp_dir().join(format!(
            "rustyget-parchecker-lend-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f0 = make_deterministic_bytes(8 * 4096, 405);
        let built = build_set(
            "lend",
            &[("part01.rar", &f0)],
            &SetOptions {
                slice_size: 4096,
                recovery_blocks: 2,
                first_exponent: 0,
                volumes: VolumeScheme::Single,
                creator: "rustyget-test".to_string(),
                unicode_names: false,
                kernel: Kernel::detect(),
            },
        )
        .unwrap();
        let index_path = dir.join("lend.par2");
        std::fs::write(&index_path, &built.index).unwrap();
        // A pool of its own, so other tests' sessions cannot take the room it lends.
        let pool = Arc::new(crate::parlive::BudgetPool::with_size(500 << 20));
        streaming_session_start_in_pool(
            &pool,
            nzb_id,
            &index_path,
            &dir,
            SessionOptions {
                preallocated_syndrome_slots: 1,
                max_syndrome_slots: 1,
                max_syndrome_bytes: 4096,
                max_working_bytes: 4 << 20,
                max_staging_bytes: 4096,
                solve_mem_limit_bytes: 16 << 20,
                ..SessionOptions::default()
            },
        )
        .unwrap();
        let entry = active_streaming_session(nzb_id).unwrap();
        let start = entry.budget.lock().unwrap().reserved_bytes();
        let staging_full = RepairError::StreamingMemoryLimit {
            context: "RAM-only partial staging",
            required_bytes: 8192,
            limit_bytes: 4096,
        };
        let queue_full = RepairError::StreamingMemoryLimit {
            context: "live article snapshots",
            required_bytes: 8192,
            limit_bytes: 4096,
        };
        let queue_start = entry.article_byte_limit.load(Ordering::Relaxed);
        let _ = entry.record::<()>(Err(staging_full));
        assert_eq!(entry.session.max_staging_bytes(), 8192);
        let _ = entry.record::<()>(Err(queue_full));
        assert_eq!(entry.article_byte_limit.load(Ordering::Relaxed), queue_start + 4096);
        assert_eq!(entry.budget.lock().unwrap().reserved_bytes(), start + 8192);
        // The article-count limit (bytes fit) lends nothing.
        let _ = entry.record::<()>(Err(RepairError::StreamingMemoryLimit {
            context: "live article snapshots",
            required_bytes: 4096,
            limit_bytes: 1 << 20,
        }));
        assert_eq!(entry.budget.lock().unwrap().reserved_bytes(), start + 8192);
        // Other limits lend nothing.
        let _ = entry.record::<()>(Err(RepairError::StreamingMemoryLimit {
            context: "article metadata",
            required_bytes: 1,
            limit_bytes: 0,
        }));
        assert_eq!(entry.budget.lock().unwrap().reserved_bytes(), start + 8192);
        // A shortfall of several slices is covered in one loan.
        let _ = entry.record::<()>(Err(RepairError::StreamingMemoryLimit {
            context: "RAM-only partial staging",
            required_bytes: 8192 + 3 * 4096 - 100,
            limit_bytes: 8192,
        }));
        assert_eq!(entry.session.max_staging_bytes(), 8192 + 3 * 4096);
        // Replay payloads share, and grow, the snapshot byte limit.
        let _ = entry.record::<()>(Err(RepairError::StreamingMemoryLimit {
            context: "live replay payload",
            required_bytes: queue_start + 4096 + 2 * 4096,
            limit_bytes: queue_start + 4096,
        }));
        assert_eq!(entry.article_byte_limit.load(Ordering::Relaxed), queue_start + 3 * 4096);
        assert_eq!(entry.budget.lock().unwrap().reserved_bytes(), start + 7 * 4096);
        assert_eq!(entry.lent_memory.load(Ordering::Relaxed), 7 * 4096);
        // A replay chunk that fits the limit on its own is admitted even
        // while snapshots fill the queue; a larger one is refused.
        let limit = entry.article_byte_limit.load(Ordering::Relaxed);
        entry.articles.lock().unwrap().bytes += limit - 10;
        {
            let charge = CallerPayloadCharge::acquire(&entry, limit).unwrap();
            assert_eq!(entry.articles.lock().unwrap().bytes, 2 * limit - 10);
            drop(charge);
        }
        assert_eq!(entry.articles.lock().unwrap().bytes, limit - 10);
        assert!(matches!(
            CallerPayloadCharge::acquire(&entry, limit + 1),
            Err(RepairError::StreamingMemoryLimit { context: "live replay payload", required_bytes, .. })
                if required_bytes == limit + 1
        ));
        entry.articles.lock().unwrap().bytes -= limit - 10;
        // Pending volume unpauses are drained even with no article queued.
        let _ = streaming_session_take_warning(nzb_id);
        // A fresh status poll is not due again for a few seconds.
        assert!(streaming_session_poll(nzb_id, true).is_some());
        assert!(!streaming_session_pending_article_jobs().contains(&nzb_id));
        entry.pending_unpause_ids.lock().unwrap().push(77);
        assert!(streaming_session_pending_article_jobs().contains(&nzb_id));
        assert_eq!(streaming_session_take_unpause_ids(nzb_id), vec![77]);
        assert!(!streaming_session_pending_article_jobs().contains(&nzb_id));
        // Never more than half of the pool.
        entry
            .lent_memory
            .store(pool.size().unwrap() / 2, Ordering::Relaxed);
        let _ = entry.record::<()>(Err(RepairError::StreamingMemoryLimit {
            context: "RAM-only partial staging",
            required_bytes: 1,
            limit_bytes: 0,
        }));
        assert_eq!(entry.session.max_staging_bytes(), 8192 + 3 * 4096);
        streaming_session_cancel(nzb_id);
        drop(entry);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Many files arriving at once overrun the first staging cap: the loan of free
    /// ParBuffer that follows takes the refused article at once, so the drain neither
    /// drops it nor leaves an error to report.
    #[test]
    fn live_staging_overrun_that_a_loan_covers_is_not_a_refusal() {
        use par_rs::create::{build_set, SetOptions, VolumeScheme};

        let nzb_id = 0x6a0f_0011;
        let dir = std::env::temp_dir().join(format!(
            "rustyget-parchecker-lend-retry-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f0 = make_deterministic_bytes(8 * 4096, 406);
        let built = build_set(
            "retry",
            &[("part01.rar", &f0)],
            &SetOptions {
                slice_size: 4096,
                recovery_blocks: 2,
                first_exponent: 0,
                volumes: VolumeScheme::Single,
                creator: "rustyget-test".to_string(),
                unicode_names: false,
                kernel: Kernel::detect(),
            },
        )
        .unwrap();
        let index_path = dir.join("retry.par2");
        std::fs::write(&index_path, &built.index).unwrap();
        // A pool of its own: what other tests' sessions hold in the shared one must
        // not decide whether the loan is made.
        let pool = Arc::new(crate::parlive::BudgetPool::with_size(500 << 20));
        streaming_session_start_in_pool(
            &pool,
            nzb_id,
            &index_path,
            &dir,
            SessionOptions {
                preallocated_syndrome_slots: 1,
                max_syndrome_slots: 1,
                max_syndrome_bytes: 4096,
                max_working_bytes: 4 << 20,
                max_staging_bytes: 4096,
                solve_mem_limit_bytes: 16 << 20,
                ..SessionOptions::default()
            },
        )
        .unwrap();
        // The first 3000 bytes of three slices: each piece stays partial, 9000 bytes
        // staged against a 4096-byte cap.
        for slice in 0..3u64 {
            let offset = slice * 4096;
            let piece = f0[offset as usize..offset as usize + 3000].to_vec();
            let crc = crc32fast::hash(&piece);
            streaming_session_defer_article(nzb_id, (b"part01.rar", &[]), offset, 3000, crc, || {
                Some(piece)
            })
            .unwrap()
            .unwrap();
        }
        assert_eq!(streaming_session_drain_articles(nzb_id).unwrap().unwrap(), 3);
        let entry = active_streaming_session(nzb_id).unwrap();
        assert!(entry.session.max_staging_bytes() >= 9000);
        assert!(entry.refusals.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
        assert!(streaming_session_take_warning(nzb_id).is_none());
        streaming_session_forget(nzb_id);
        drop(entry);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The drain folds queued articles on several threads (#740): every slice two half
    /// articles complete verifies from RAM, a loss still marks its slice damaged in queue
    /// order, nothing is refused and nothing is read back.
    #[test]
    fn live_drain_folds_on_several_threads_in_queue_order() {
        use par_rs::create::{build_set, SetOptions, VolumeScheme};

        let nzb_id = 0x6a0f_0740;
        let dir = std::env::temp_dir().join(format!(
            "rustyget-parchecker-parallel-drain-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let slices = 64u64;
        let f0 = make_deterministic_bytes((slices * 4096) as usize, 740);
        let built = build_set(
            "parallel",
            &[("part01.rar", &f0)],
            &SetOptions {
                slice_size: 4096,
                recovery_blocks: 2,
                first_exponent: 0,
                volumes: VolumeScheme::Single,
                creator: "rustyget-test".to_string(),
                unicode_names: false,
                kernel: Kernel::detect(),
            },
        )
        .unwrap();
        let index_path = dir.join("parallel.par2");
        std::fs::write(&index_path, &built.index).unwrap();
        let pool = Arc::new(crate::parlive::BudgetPool::with_size(500 << 20));
        TEST_HASH_WORKERS.with(|workers| workers.set(Some(4)));
        streaming_session_start_in_pool(
            &pool,
            nzb_id,
            &index_path,
            &dir,
            SessionOptions {
                preallocated_syndrome_slots: 2,
                max_syndrome_slots: 2,
                max_syndrome_bytes: 2 * 4096,
                max_working_bytes: 4 << 20,
                max_staging_bytes: 1 << 20,
                solve_mem_limit_bytes: 16 << 20,
                ..SessionOptions::default()
            },
        )
        .unwrap();
        TEST_HASH_WORKERS.with(|workers| workers.set(None));
        let entry = active_streaming_session(nzb_id).unwrap();
        assert_eq!(entry.hash_workers, 4);
        // Second halves first, then first halves: every slice completes on the article
        // folded after its partner, whichever thread took that one. The last slice's second
        // half is lost (queued after its first half arrived).
        let mut queued = 0;
        for half in [1u64, 0] {
            for slice in 0..slices {
                let offset = slice * 4096 + half * 2048;
                if slice == slices - 1 && half == 1 {
                    continue;
                }
                let piece = f0[offset as usize..offset as usize + 2048].to_vec();
                let crc = crc32fast::hash(&piece);
                streaming_session_defer_article(nzb_id, (b"part01.rar", &[]), offset, 2048, crc, || {
                    Some(piece)
                })
                .unwrap()
                .unwrap();
                queued += 1;
            }
        }
        streaming_session_defer_failure(nzb_id, (b"part01.rar", &[]), (slices - 1) * 4096 + 2048, 2048)
            .unwrap()
            .unwrap();
        queued += 1;
        assert_eq!(streaming_session_drain_articles(nzb_id).unwrap().unwrap(), queued);
        assert_eq!(entry.hash_helpers.load(Ordering::Relaxed), 3);
        let status = entry.session.status();
        assert_eq!(status.verified as u64, slices - 1);
        assert_eq!(status.damaged, 1);
        assert!(entry.refusals.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
        assert_eq!(entry.catchup_source_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(entry.session.io_stats().source_bytes_read, 0);
        streaming_session_forget(nzb_id);
        drop(entry);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Backpressure: past its hold mark the queue holds new downloads of the job; the hold
    /// ends (and is counted) once the queue falls below the mark, and one that outlasts
    /// `LIVE_HOLD_MAX` is dropped until it does. A completed file's bytes kept in RAM before
    /// the session are queued, so its slices verify without a read-back.
    #[test]
    fn live_queue_holds_downloads_and_completed_file_takes_kept_bytes() {
        use par_rs::create::{build_set, SetOptions, VolumeScheme};

        let nzb_id = 0x6a0f_0741;
        let dir = std::env::temp_dir().join(format!(
            "rustyget-parchecker-hold-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f0 = make_deterministic_bytes(8 * 4096, 741);
        let built = build_set(
            "hold",
            &[("part01.rar", &f0)],
            &SetOptions {
                slice_size: 4096,
                recovery_blocks: 2,
                first_exponent: 0,
                volumes: VolumeScheme::Single,
                creator: "rustyget-test".to_string(),
                unicode_names: false,
                kernel: Kernel::detect(),
            },
        )
        .unwrap();
        let index_path = dir.join("hold.par2");
        std::fs::write(&index_path, &built.index).unwrap();
        let pool = Arc::new(crate::parlive::BudgetPool::with_size(500 << 20));
        streaming_session_start_in_pool(
            &pool,
            nzb_id,
            &index_path,
            &dir,
            SessionOptions {
                preallocated_syndrome_slots: 2,
                max_syndrome_slots: 2,
                max_syndrome_bytes: 2 * 4096,
                max_working_bytes: 4 << 20,
                max_staging_bytes: 1 << 20,
                solve_mem_limit_bytes: 16 << 20,
                ..SessionOptions::default()
            },
        )
        .unwrap();
        let entry = active_streaming_session(nzb_id).unwrap();
        assert_eq!(entry.hold_bytes, live_hold_bytes(500 << 20, 4 << 20));
        assert!(!streaming_session_holds_downloads(nzb_id));
        let set_queued = |bytes: u64| {
            entry.articles.lock().unwrap_or_else(|e| e.into_inner()).bytes = bytes;
        };
        set_queued(entry.hold_bytes);
        assert!(streaming_session_holds_downloads(nzb_id));
        assert!(streaming_session_holds_downloads(nzb_id));
        set_queued(entry.hold_bytes - 1);
        assert!(!streaming_session_holds_downloads(nzb_id));
        assert_eq!(entry.metrics.held_downloads.load(Ordering::Relaxed), 1);
        assert_eq!(entry.metrics.hold_timeouts.load(Ordering::Relaxed), 0);
        // A hold that outlasts its bound is dropped until the queue falls below the mark.
        set_queued(entry.hold_bytes);
        assert!(streaming_session_holds_downloads(nzb_id));
        let past = live_hold_clock_ms().saturating_sub(LIVE_HOLD_MAX.as_millis() as u64);
        entry.hold_since_ms.store(past, Ordering::Relaxed);
        entry.hold_progress_ms.store(past, Ordering::Relaxed);
        assert!(!streaming_session_holds_downloads(nzb_id));
        assert!(!streaming_session_holds_downloads(nzb_id));
        assert_eq!(entry.metrics.hold_timeouts.load(Ordering::Relaxed), 1);
        set_queued(0);
        assert!(!streaming_session_holds_downloads(nzb_id));
        set_queued(entry.hold_bytes);
        assert!(streaming_session_holds_downloads(nzb_id));
        set_queued(0);
        assert!(!streaming_session_holds_downloads(nzb_id));
        // The holds kicked a drain thread; on a loaded host it may start late and would
        // drain the articles queued below itself. It ends once no hold is active.
        let kicked_since = std::time::Instant::now();
        while entry.drain_kicked.load(Ordering::Acquire) {
            assert!(kicked_since.elapsed() < std::time::Duration::from_secs(30));
            std::thread::sleep(std::time::Duration::from_millis(5));
        }

        // Every article of queue file 7 kept before the session: queued at its completion.
        let queue_id = 7;
        let items: Vec<(u64, &[u8])> = (0..16u64)
            .map(|i| (i * 2048, &f0[(i * 2048) as usize..((i + 1) * 2048) as usize]))
            .collect();
        presession_keep(nzb_id, queue_id, &items);
        let id = entry.session.file_id_by_name(b"part01.rar").unwrap();
        entry.queue_kept_bytes(nzb_id, id, Some(queue_id), Vec::new());
        assert_eq!(entry.pending_articles(), 16);
        assert_eq!(streaming_session_drain_articles(nzb_id).unwrap().unwrap(), 16);
        assert_eq!(entry.session.status().verified, 8);
        assert_eq!(entry.metrics.presession_articles.load(Ordering::Relaxed), 16);
        assert_eq!(entry.catchup_source_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(entry.session.io_stats().source_bytes_read, 0);
        streaming_session_forget(nzb_id);
        drop(entry);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A live session over one 8-slice file (4096-byte slices) written whole at its target,
    /// with a partial-slice staging cap of `staging` bytes. Returns the work dir, the file's
    /// bytes, its par2 id and its target path.
    fn kept_bytes_session(nzb_id: i32, tag: &str, staging: u64) -> (PathBuf, Vec<u8>, FileId, PathBuf) {
        use par_rs::create::{build_set, SetOptions, VolumeScheme};

        let dir = std::env::temp_dir().join(format!(
            "rustyget-parchecker-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f0 = make_deterministic_bytes(8 * 4096, nzb_id as u64);
        let built = build_set(
            tag,
            &[("part01.rar", &f0)],
            &SetOptions {
                slice_size: 4096,
                recovery_blocks: 2,
                first_exponent: 0,
                volumes: VolumeScheme::Single,
                creator: "rustyget-test".to_string(),
                unicode_names: false,
                kernel: Kernel::detect(),
            },
        )
        .unwrap();
        let index_path = dir.join(format!("{tag}.par2"));
        std::fs::write(&index_path, &built.index).unwrap();
        let target = dir.join("part01.rar");
        std::fs::write(&target, &f0).unwrap();
        let pool = Arc::new(crate::parlive::BudgetPool::with_size(500 << 20));
        streaming_session_start_in_pool(
            &pool,
            nzb_id,
            &index_path,
            &dir,
            SessionOptions {
                preallocated_syndrome_slots: 2,
                max_syndrome_slots: 2,
                max_syndrome_bytes: 2 * 4096,
                max_working_bytes: 4 << 20,
                max_staging_bytes: staging,
                solve_mem_limit_bytes: 16 << 20,
                ..SessionOptions::default()
            },
        )
        .unwrap();
        let id = active_streaming_session(nzb_id)
            .unwrap()
            .session
            .file_id_by_name(b"part01.rar")
            .unwrap();
        (dir, f0, id, target)
    }

    /// The 3072-byte articles of the file of [`kept_bytes_session`]: odd ones kept before
    /// the session (queue file `queue_id`), even ones written while it ran, before a capture
    /// that never came (the file left the queue). Returns how many of each.
    fn keep_and_stash_articles(nzb_id: i32, queue_id: i32, f0: &[u8]) -> (usize, usize) {
        let article = |i: u64| (i * 3072, &f0[(i * 3072) as usize..((i + 1) * 3072).min(8 * 4096) as usize]);
        let kept: Vec<(u64, &[u8])> = (0..11u64).filter(|i| i % 2 == 1).map(article).collect();
        presession_keep(nzb_id, queue_id, &kept);
        let written: Vec<(u64, &[u8])> = (0..11u64).filter(|i| i % 2 == 0).map(article).collect();
        streaming_session_articles_completed(nzb_id, (Some(queue_id), b"part01.rar", b""), false, &written);
        (kept.len(), written.len())
    }

    /// A file that completed before its session started (or while it started) has its
    /// bytes kept in RAM: the pre-session copies and the stash of writes no capture took.
    /// Queued at its completion, they fold from RAM even when they overrun the partial-slice
    /// staging cap: par-rs dropped committed payloads past the cap silently and read the
    /// slices back from the file (liveparbacktoback: 9.9-15.2 MB of two 12 MB files kept
    /// before the session, folded on 8 drain threads). The stash is handed over, not
    /// dropped by the completion.
    #[test]
    fn completed_file_kept_bytes_past_the_staging_cap_fold_without_a_read_back() {
        let nzb_id = 0x6a0f_0742;
        // Less than one article's piece of a slice: nothing partial fits until a loan grows it.
        let (dir, f0, id, target) = kept_bytes_session(nzb_id, "keptcap", 1024);
        let entry = active_streaming_session(nzb_id).unwrap();
        let queue_id = 9;
        let (kept, written) = keep_and_stash_articles(nzb_id, queue_id, &f0);
        assert_eq!(entry.pending_articles(), 0);

        let stashed = entry.file_completed(id, &target);
        assert_eq!(stashed.len(), written);
        entry.queue_kept_bytes(nzb_id, id, Some(queue_id), stashed);
        assert_eq!(entry.pending_articles(), 11);
        assert_eq!(streaming_session_drain_articles(nzb_id).unwrap().unwrap(), 11);
        assert_eq!(entry.session.status().verified, 8);
        assert_eq!(entry.metrics.presession_articles.load(Ordering::Relaxed), kept as u64);
        assert_eq!(entry.metrics.stashed_articles.load(Ordering::Relaxed), written as u64);
        assert_eq!(entry.metrics.staging_fallbacks.load(Ordering::Relaxed), 0);
        assert!(entry.session.max_staging_bytes() > 1024, "a loan grew staging");
        assert_eq!(entry.session.io_stats().source_bytes_read, 0);
        assert_eq!(entry.catchup_source_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(entry.articles.lock().unwrap_or_else(|e| e.into_inner()).bytes, 0);
        streaming_session_forget(nzb_id);
        drop(entry);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The same kept bytes with partial-slice staging turned off (no loan grows a cap of 0):
    /// each refused RAM-only fold folds as committed, as before, and par-rs reads the gaps
    /// back from the file. Every slice still verifies, the fallback is counted, and nothing
    /// stays charged to the queue.
    #[test]
    fn kept_bytes_staging_cannot_take_fold_as_committed() {
        let nzb_id = 0x6a0f_0743;
        let (dir, f0, id, target) = kept_bytes_session(nzb_id, "keptoff", 0);
        let entry = active_streaming_session(nzb_id).unwrap();
        let queue_id = 9;
        let (kept, written) = keep_and_stash_articles(nzb_id, queue_id, &f0);
        let stashed = entry.file_completed(id, &target);
        assert_eq!(stashed.len(), written);
        entry.queue_kept_bytes(nzb_id, id, Some(queue_id), stashed);
        assert_eq!(entry.pending_articles(), kept + written);
        assert_eq!(streaming_session_drain_articles(nzb_id).unwrap().unwrap(), kept + written);
        assert_eq!(entry.session.status().verified, 8);
        assert!(entry.metrics.staging_fallbacks.load(Ordering::Relaxed) > 0);
        assert_eq!(entry.session.max_staging_bytes(), 0);
        assert!(entry.session.io_stats().source_bytes_read > 0);
        assert_eq!(entry.articles.lock().unwrap_or_else(|e| e.into_inner()).bytes, 0);
        streaming_session_forget(nzb_id);
        drop(entry);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The snapshot queue's first byte limit, overrun by many files arriving at once,
    /// takes the snapshot when a loan of free ParBuffer covers it: no refusal to report.
    #[test]
    fn live_snapshot_overrun_that_a_loan_covers_is_not_a_refusal() {
        use par_rs::create::{build_set, SetOptions, VolumeScheme};

        let nzb_id = 0x6a0f_0013;
        let dir = std::env::temp_dir().join(format!(
            "rustyget-parchecker-lend-queue-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f0 = make_deterministic_bytes(8 * 4096, 408);
        let built = build_set(
            "queue",
            &[("part01.rar", &f0)],
            &SetOptions {
                slice_size: 4096,
                recovery_blocks: 2,
                first_exponent: 0,
                volumes: VolumeScheme::Single,
                creator: "rustyget-test".to_string(),
                unicode_names: false,
                kernel: Kernel::detect(),
            },
        )
        .unwrap();
        let index_path = dir.join("queue.par2");
        std::fs::write(&index_path, &built.index).unwrap();
        // A pool of its own: what other tests' sessions hold in the shared one must
        // not decide whether the loan is made.
        let pool = Arc::new(crate::parlive::BudgetPool::with_size(500 << 20));
        streaming_session_start_in_pool(
            &pool,
            nzb_id,
            &index_path,
            &dir,
            SessionOptions {
                preallocated_syndrome_slots: 1,
                max_syndrome_slots: 1,
                max_syndrome_bytes: 4096,
                max_working_bytes: 4 << 20,
                max_staging_bytes: 4096,
                solve_mem_limit_bytes: 16 << 20,
                ..SessionOptions::default()
            },
        )
        .unwrap();
        let entry = active_streaming_session(nzb_id).unwrap();
        entry.article_byte_limit.store(4096, Ordering::Release);
        let results: Vec<_> = (0..2u64)
            .map(|slice| {
                let offset = slice * 4096;
                let piece = f0[offset as usize..offset as usize + 4096].to_vec();
                let crc = crc32fast::hash(&piece);
                streaming_session_defer_article(
                    nzb_id,
                    (b"part01.rar", &[]),
                    offset,
                    4096,
                    crc,
                    || Some(piece),
                )
                .unwrap()
            })
            .collect();
        assert!(results.iter().all(Result::is_ok), "{results:?}");
        assert_eq!(entry.article_byte_limit.load(Ordering::Relaxed), 2 * 4096);
        assert!(entry.refusals.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
        assert!(streaming_session_take_warning(nzb_id).is_none());
        assert_eq!(streaming_session_drain_articles(nzb_id).unwrap().unwrap(), 2);
        // An overrun no loan can cover is still refused: the pool is full.
        let full = *pool.reserved_for_test();
        let filler = pool.acquire(pool.size().unwrap() - full, u64::MAX).unwrap();
        entry.article_byte_limit.store(4096, Ordering::Release);
        let piece = f0[8192..12288].to_vec();
        let crc = crc32fast::hash(&piece);
        streaming_session_defer_article(nzb_id, (b"part01.rar", &[]), 8192, 4096, crc, || {
            Some(piece.clone())
        })
        .unwrap()
        .unwrap();
        let piece2 = f0[12288..16384].to_vec();
        let crc2 = crc32fast::hash(&piece2);
        // An overrun no loan covers waits for the cache write, which hands its bytes over
        // (not refused, and never read back from a file).
        streaming_session_defer_article(nzb_id, (b"part01.rar", &[]), 12288, 4096, crc2, || {
            Some(piece2.clone())
        })
        .unwrap()
        .unwrap();
        assert_eq!(entry.awaiting_commits(), 1);
        drop(filler);
        entry.article_byte_limit.store(1 << 20, Ordering::Release);
        assert_eq!(
            streaming_session_articles_written(nzb_id, (None, b"part01.rar", &[]), false, &[(12288, &piece2)]),
            1
        );
        assert_eq!(entry.awaiting_commits(), 0);
        streaming_session_forget(nzb_id);
        drop(entry);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_time_split_leaves_payload_wait_out_of_repair() {
        let ms = std::time::Duration::from_millis;
        // 10 ms in all, 6 ms in repair calls of which 1 ms waiting for admission.
        assert_eq!(split_live_time(ms(10), 6_000_000, 1_000_000), (ms(4), ms(5)));
        // Library timers can overshoot the caller's: never more than the wall time.
        assert_eq!(split_live_time(ms(10), 12_000_000, 20_000_000), (ms(0), ms(0)));
        assert_eq!(split_live_time(ms(3), 0, 0), (ms(3), ms(0)));
    }

    /// Checkpoints take whole seconds and keep the fraction: however often the queue
    /// is saved, the saved and the settled time add up to what was measured.
    #[test]
    fn live_par_time_checkpoints_take_whole_seconds_once() {
        let nzb_id = 0x6a0f_0021;
        let _ = streaming_session_take_par_secs(nzb_id);
        live_par_time_add_for_test(nzb_id, 1_700, 600); // 2.3 s, 0.6 s repair
        assert!(live_par_time_pending(nzb_id));
        assert_eq!(streaming_session_take_whole_par_secs(nzb_id), (2, 0));
        assert_eq!(streaming_session_take_whole_par_secs(nzb_id), (0, 0));
        assert!(!live_par_time_pending(nzb_id));
        // 0.3 s kept; 2.3 s more of which 0.9 s repair: 2.6 s, 1.2 s repair.
        live_par_time_add_for_test(nzb_id, 1_400, 900);
        assert_eq!(streaming_session_take_whole_par_secs(nzb_id), (2, 1));
        // The rest settles at history, rounded: 5 s par for 4.6 s, 2 s repair for 1.5 s.
        assert_eq!(streaming_session_take_par_secs(nzb_id), (1, 1));
        assert_eq!(streaming_session_take_whole_par_secs(nzb_id), (0, 0));
        // A repair fraction larger than the par fraction is kept, not folded into verify:
        // 3.7 s repair + 0.5 s verify checkpoints 4 s / 3 s and settles 0 s / 1 s.
        live_par_time_add_for_test(nzb_id, 500, 3_700);
        assert_eq!(streaming_session_take_whole_par_secs(nzb_id), (4, 3));
        assert_eq!(streaming_session_take_par_secs(nzb_id), (0, 1));
    }

    /// Live PAR work is charged to the job's par time, once, nested calls included once,
    /// and survives the session until the job reaches history and takes it.
    #[test]
    fn live_par_time_is_charged_once_and_taken_once() {
        use par_rs::create::{build_set, SetOptions, VolumeScheme};

        let nzb_id = 0x6a0f_0012;
        let dir = std::env::temp_dir().join(format!(
            "rustyget-parchecker-time-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f0 = make_deterministic_bytes(8 * 4096, 407);
        let built = build_set(
            "time",
            &[("part01.rar", &f0)],
            &SetOptions {
                slice_size: 4096,
                recovery_blocks: 2,
                first_exponent: 0,
                volumes: VolumeScheme::Single,
                creator: "rustyget-test".to_string(),
                unicode_names: false,
                kernel: Kernel::detect(),
            },
        )
        .unwrap();
        let index_path = dir.join("time.par2");
        std::fs::write(&index_path, &built.index).unwrap();
        let pool = Arc::new(crate::parlive::BudgetPool::with_size(500 << 20));
        streaming_session_start_in_pool(
            &pool,
            nzb_id,
            &index_path,
            &dir,
            SessionOptions {
                preallocated_syndrome_slots: 1,
                max_syndrome_slots: 1,
                max_syndrome_bytes: 4096,
                max_working_bytes: 4 << 20,
                max_staging_bytes: 4096,
                solve_mem_limit_bytes: 16 << 20,
                ..SessionOptions::default()
            },
        )
        .unwrap();
        assert_eq!(streaming_session_take_par_secs(nzb_id), (0, 0));
        let entry = active_streaming_session(nzb_id).unwrap();
        let times = || LIVE_PAR_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let value = entry.timed(nzb_id, || {
            let inner = entry.timed(nzb_id, || {
                std::thread::sleep(std::time::Duration::from_millis(100));
                7
            });
            // The nested call charged nothing of its own: the outer one charges it.
            assert!(!times().contains_key(&nzb_id));
            inner
        });
        assert_eq!(value, 7);
        let time = times()[&nzb_id];
        assert!(time.verify >= std::time::Duration::from_millis(100));
        assert_eq!(time.repair, std::time::Duration::ZERO);
        // Ordinary article work goes through the same accounting.
        let piece = f0[..4096].to_vec();
        let crc = crc32fast::hash(&piece);
        streaming_session_on_article_finished_by_name(
            nzb_id,
            b"part01.rar",
            0,
            4096,
            crc,
            Some(&piece),
        )
        .unwrap()
        .unwrap();
        assert!(times()[&nzb_id].verify > time.verify);
        streaming_session_forget(nzb_id);
        drop(entry);
        // Kept past the session; par time includes the repair; whole seconds.
        times().insert(
            nzb_id,
            LiveParTime {
                verify: std::time::Duration::from_millis(1400),
                repair: std::time::Duration::from_millis(600),
                ..Default::default()
            },
        );
        assert_eq!(streaming_session_take_par_secs(nzb_id), (2, 1));
        assert_eq!(streaming_session_take_par_secs(nzb_id), (0, 0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_session_grows_into_blocks_turned_away_before_new_damage() {
        use par_rs::create::{build_set, SetOptions, VolumeScheme};

        let nzb_id = 0x6a0f_0004;
        let dir = std::env::temp_dir().join(format!(
            "rustyget-parchecker-grow-late-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f0 = make_deterministic_bytes(8 * 4096, 404);
        let built = build_set(
            "late",
            &[("part01.rar", &f0)],
            &SetOptions {
                slice_size: 4096,
                recovery_blocks: 6,
                first_exponent: 0,
                volumes: VolumeScheme::Single,
                creator: "rustyget-test".to_string(),
                unicode_names: false,
                kernel: Kernel::detect(),
            },
        )
        .unwrap();
        let index_path = dir.join("late.par2");
        std::fs::write(&index_path, &built.index).unwrap();
        streaming_session_start(
            nzb_id,
            &index_path,
            &dir,
            SessionOptions {
                preallocated_syndrome_slots: 1,
                max_syndrome_slots: 1,
                max_syndrome_bytes: 4096,
                max_working_bytes: 4 << 20,
                max_staging_bytes: 0,
                solve_mem_limit_bytes: 16 << 20,
                ..SessionOptions::default()
            },
        )
        .unwrap();
        let entry = active_streaming_session(nzb_id).unwrap();
        let (vname, vbytes) = &built.volumes[0];
        assert!(streaming_session_register_queued_volume(nzb_id, 7, 6, true));
        let id0 = entry.session.file_id_by_name(b"part01.rar").unwrap();
        let mut disk = f0.clone();
        for s in [1usize, 4, 6] {
            disk[s * 4096..(s + 1) * 4096].fill(0);
        }
        std::fs::write(dir.join("part01.rar"), &disk).unwrap();
        let feed = |s: usize| {
            let off = (s * 4096) as u64;
            if matches!(s, 1 | 4 | 6) {
                streaming_session_on_article_failed_permanently(nzb_id, &id0, off, 4096)
                    .unwrap()
                    .unwrap();
            } else {
                let chunk = &f0[s * 4096..(s + 1) * 4096];
                entry
                    .session
                    .on_article_finished(&id0, off, 4096, par_rs::crc::crc32(chunk), Some(chunk))
                    .unwrap();
            }
        };
        for s in 0..6 {
            feed(s);
        }
        assert_eq!(entry.session.max_syndrome_slots(), 2);
        // The whole volume arrives while only two blocks are damaged.
        let path = dir.join(vname);
        std::fs::write(&path, vbytes).unwrap();
        streaming_session_on_recovery_volume_arrived(nzb_id, &path, Some(7))
            .unwrap()
            .unwrap();
        assert_eq!(entry.session.status().ready_recovery, 2);
        assert_eq!(entry.session.turned_away_recovery_slices(), 4);
        // A third damaged block grows into a block the volume turned away.
        feed(6);
        feed(7);
        assert_eq!(entry.session.max_syndrome_slots(), 3);
        assert_eq!(entry.session.status().ready_recovery, 3);
        let report = streaming_session_repair_available_targets_now(nzb_id, &[id0])
            .unwrap()
            .unwrap();
        assert_eq!(report.repaired_slices.len() + rebuilt_ahead(&entry), 3);
        assert_eq!(std::fs::read(dir.join("part01.rar")).unwrap(), f0);
        // The repair is charged as repair time, the feeding as verification.
        let time = LIVE_PAR_TIME.lock().unwrap_or_else(|e| e.into_inner())[&nzb_id];
        assert!(time.repair > std::time::Duration::ZERO);
        assert!(time.verify > std::time::Duration::ZERO);
        let stats = entry.session.repair_phase_stats();
        assert_eq!(
            time.repair.as_nanos() as u64,
            stats.total_ns - stats.payload_wait_ns
        );
        let _ = streaming_session_take_par_secs(nzb_id);
        streaming_session_cancel(nzb_id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A set of 40 source slices with one recovery volume of 12 blocks: damage appears only
    /// after most slices verified (the plan at the start saw no failure). With the volume's
    /// exponents planned up front (from its `.vol00+12.par2` name), the volume's blocks fold
    /// into slots that already hold every verified slice: nothing is back-filled from disk.
    /// Without the volume in the hint (the control), the same damage adds slots after the
    /// slices verified and they are back-filled by reading the file.
    fn single_volume_backfill_case(nzb_id: i32, with_volume: bool) -> (u64, usize) {
        use par_rs::create::{build_set, SetOptions, VolumeScheme};

        let dir = std::env::temp_dir().join(format!(
            "rustyget-parchecker-vol40-{}-{nzb_id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f0 = make_deterministic_bytes(40 * 4096, 440);
        let built = build_set(
            "vol40",
            &[("part01.rar", &f0)],
            &SetOptions {
                slice_size: 4096,
                recovery_blocks: 12,
                first_exponent: 0,
                volumes: VolumeScheme::Single,
                creator: "rustyget-test".to_string(),
                unicode_names: false,
                kernel: Kernel::detect(),
            },
        )
        .unwrap();
        let index_path = dir.join("vol40.par2");
        std::fs::write(&index_path, &built.index).unwrap();
        let (vname, vbytes) = &built.volumes[0];
        let (first_exponent, count) = volume_range(vname.as_bytes()).unwrap();
        assert_eq!((first_exponent, count), (0, 12));
        let damaged = [33usize, 35, 36, 38, 39];
        let mut disk = f0.clone();
        for s in damaged {
            disk[s * 4096..(s + 1) * 4096].fill(0);
        }
        std::fs::write(dir.join("part01.rar"), &disk).unwrap();
        let hint = LivePlanHint {
            volumes: if with_volume {
                vec![LiveQueuedVolume {
                    id: 9,
                    first_exponent,
                    count,
                    size: vbytes.len() as u64,
                    articles: 4,
                    paused: true,
                }]
            } else {
                Vec::new()
            },
            ..LivePlanHint::default()
        };
        let pool = Arc::new(crate::parlive::BudgetPool::with_size(500 << 20));
        let limits = crate::parlive::resources(4096, 500 << 20).unwrap();
        let budget = pool.acquire(limits.reservation_bytes, 500 << 20).unwrap();
        let writers = download_writes(nzb_id, &dir).unwrap();
        let set = load_par2_set(&index_path).unwrap();
        let entry =
            build_planned_streaming_session(&set, &dir, limits.options, budget, writers, &hint)
                .unwrap();
        install_streaming_session(nzb_id, Arc::clone(&entry)).unwrap();
        let slots = entry.session.status().syndrome_slots;
        assert!(streaming_session_register_queued_volume(nzb_id, 9, 12, true));
        let id0 = entry.session.file_id_by_name(b"part01.rar").unwrap();
        entry.note_written(id0, &dir.join("part01.rar"));
        entry.apply_target_paths().unwrap();
        for s in 0..40usize {
            let off = (s * 4096) as u64;
            let outcome = if damaged.contains(&s) {
                streaming_session_on_article_failed_permanently(nzb_id, &id0, off, 4096)
                    .unwrap()
                    .unwrap()
                    .1
            } else {
                let chunk = &f0[s * 4096..(s + 1) * 4096];
                entry
                    .session
                    .on_article_finished(&id0, off, 4096, par_rs::crc::crc32(chunk), Some(chunk))
                    .unwrap()
                    .unpause
            };
            entry.unpause(outcome.as_ref());
        }
        // par-rs folds verified slices on its own threads. A fold still queued when the volume's
        // slots appear lands in them directly, with no read: under load that left the control
        // with nothing to back-fill. Drain the queue so every verified slice is folded before
        // the slots are added (as in a download whose articles arrived well before the volume).
        entry.session.flush();
        let path = dir.join(vname);
        std::fs::write(&path, vbytes).unwrap();
        streaming_session_on_recovery_volume_arrived(nzb_id, &path, Some(9))
            .unwrap()
            .unwrap();
        while entry.session.needs_backfill() {
            entry.session.backfill_pending().unwrap();
        }
        let report = streaming_session_repair_available_targets_now(nzb_id, &[id0])
            .unwrap()
            .unwrap();
        assert_eq!(report.repaired_slices.len() + rebuilt_ahead(&entry), damaged.len());
        assert_eq!(std::fs::read(dir.join("part01.rar")).unwrap(), f0);
        let backfill = entry.session.io_stats().backfill_bytes_read;
        streaming_session_cancel(nzb_id);
        drop(entry);
        crate::parlive::forget_download_writes(nzb_id);
        let _ = std::fs::remove_dir_all(&dir);
        (backfill, slots)
    }

    #[test]
    fn live_40_slice_single_volume_recovery_is_planned_whole_and_never_backfilled() {
        let (backfill, slots) = single_volume_backfill_case(0x6a0f_0040, true);
        assert_eq!(slots, 12, "every exponent of the queued volume has a slot up front");
        assert_eq!(backfill, 0, "no verified slice is read again");
        // The control: the same damage without the volume in the plan back-fills from disk.
        let (backfill, slots) = single_volume_backfill_case(0x6a0f_0041, false);
        assert_eq!(slots, 2);
        assert!(backfill > 0);
    }

    /// 60 source slices with 25 recovery blocks in five volumes of five (queue ids 10-14):
    /// the plan takes three whole volumes (15 blocks, ids 10-12) and leaves two past it
    /// (ids 13, 14). Returns the fixture, the planned entry and the volumes by queue id.
    #[allow(clippy::type_complexity)]
    fn five_volume_session(
        nzb_id: i32,
    ) -> (
        PathBuf,
        Arc<ActiveStreamingSession>,
        Vec<u8>,
        HashMap<u64, (String, Vec<u8>)>,
    ) {
        use par_rs::create::{build_set, SetOptions, VolumeScheme};

        let dir = std::env::temp_dir().join(format!(
            "rustyget-parchecker-held-{}-{nzb_id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f0 = make_deterministic_bytes(60 * 4096, 460);
        let built = build_set(
            "held",
            &[("part01.rar", &f0)],
            &SetOptions {
                slice_size: 4096,
                recovery_blocks: 25,
                first_exponent: 0,
                volumes: VolumeScheme::Uniform(5),
                creator: "rustyget-test".to_string(),
                unicode_names: false,
                kernel: Kernel::detect(),
            },
        )
        .unwrap();
        let index_path = dir.join("held.par2");
        std::fs::write(&index_path, &built.index).unwrap();
        let mut volumes = HashMap::new();
        let mut hint = LivePlanHint::default();
        for (i, (name, bytes)) in built.volumes.iter().enumerate() {
            let (first_exponent, count) = volume_range(name.as_bytes()).unwrap();
            assert_eq!((first_exponent, count), (5 * i as u32, 5));
            let id = 10 + i as u64;
            hint.volumes.push(LiveQueuedVolume {
                id,
                first_exponent,
                count,
                size: bytes.len() as u64,
                articles: 2,
                paused: true,
            });
            volumes.insert(id, (name.clone(), bytes.clone()));
        }
        std::fs::write(dir.join("part01.rar"), &f0).unwrap();
        let pool = Arc::new(crate::parlive::BudgetPool::with_size(500 << 20));
        let limits = crate::parlive::resources(4096, 500 << 20).unwrap();
        let budget = pool.acquire(limits.reservation_bytes, 500 << 20).unwrap();
        let writers = download_writes(nzb_id, &dir).unwrap();
        let set = load_par2_set(&index_path).unwrap();
        let entry =
            build_planned_streaming_session(&set, &dir, limits.options, budget, writers, &hint)
                .unwrap();
        install_streaming_session(nzb_id, Arc::clone(&entry)).unwrap();
        assert_eq!(entry.session.status().syndrome_slots, 15);
        assert_eq!(entry.beyond_plan, HashSet::from([13, 14]));
        for id in 10..15u64 {
            assert!(streaming_session_register_queued_volume(nzb_id, id, 5, true));
        }
        let id0 = entry.session.file_id_by_name(b"part01.rar").unwrap();
        entry.note_written(id0, &dir.join("part01.rar"));
        entry.apply_target_paths().unwrap();
        (dir, entry, f0, volumes)
    }

    fn feed_good_slice(entry: &ActiveStreamingSession, f0: &[u8], s: usize) {
        let id0 = entry.session.file_id_by_name(b"part01.rar").unwrap();
        let chunk = &f0[s * 4096..(s + 1) * 4096];
        let outcome = entry
            .session
            .on_article_finished(&id0, (s * 4096) as u64, 4096, par_rs::crc::crc32(chunk), Some(chunk))
            .unwrap();
        entry.unpause(outcome.unpause.as_ref());
    }

    fn fail_slices(nzb_id: i32, entry: &ActiveStreamingSession, first: usize, count: usize) {
        let id0 = entry.session.file_id_by_name(b"part01.rar").unwrap();
        let disk_path = entry.base_dir.join("part01.rar");
        let mut disk = std::fs::read(&disk_path).unwrap();
        disk[first * 4096..(first + count) * 4096].fill(0);
        std::fs::write(&disk_path, &disk).unwrap();
        // One article lost on every server whose bytes span `count` slices: the damage
        // grows by all of them in one step, as for an article longer than a slice.
        let _ = streaming_session_on_article_failed_permanently(
            nzb_id,
            &id0,
            (first * 4096) as u64,
            (count * 4096) as u64,
        )
        .unwrap()
        .unwrap();
    }

    fn deliver_volume(
        nzb_id: i32,
        dir: &Path,
        volumes: &HashMap<u64, (String, Vec<u8>)>,
        id: u64,
    ) {
        let (name, bytes) = &volumes[&id];
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        streaming_session_on_recovery_volume_arrived(nzb_id, &path, Some(id))
            .unwrap()
            .unwrap();
    }

    /// The 6790 case (PR #729 measurement, job 3082): the planned recovery volumes cover the
    /// damage, but the volume selector takes the smallest volume that covers the shortfall at
    /// once, and that was one past the plan. Its blocks needed slots added after nearly every
    /// slice verified, and the back-fill read the set again (3169.7 MB of 3.3 GB). Held past
    /// the plan, the selector fetches planned volumes only, and nothing is back-filled. The
    /// control (every volume visible to the selector, as before) fetches a volume past the
    /// plan and back-fills from disk.
    fn held_volume_case(nzb_id: i32, hold: bool) -> (u64, Vec<u64>) {
        let (dir, entry, f0, volumes) = five_volume_session(nzb_id);
        if !hold {
            for id in 10..15u64 {
                entry.forget_held_volume(id);
                entry.held_released.store(true, Ordering::Release);
                entry.register_volume(id, 5, true);
            }
        } else {
            assert_eq!(
                entry.held_volumes.lock().unwrap().keys().copied().collect::<HashSet<_>>(),
                HashSet::from([13, 14])
            );
        }
        for s in 0..48usize {
            feed_good_slice(&entry, &f0, s);
        }
        // Nine damaged blocks at once: 15 planned blocks cover them.
        fail_slices(nzb_id, &entry, 48, 9);
        // Folds queued on par-rs's threads land in slots added later without a read; drain
        // them so the control's volume past the plan always needs a back-fill (see
        // `single_volume_backfill_case`).
        entry.session.flush();
        let mut fetched = streaming_session_take_unpause_ids(nzb_id);
        fetched.sort_unstable();
        for &id in &fetched {
            deliver_volume(nzb_id, &dir, &volumes, id);
        }
        for s in 57..60usize {
            feed_good_slice(&entry, &f0, s);
        }
        let _ = streaming_session_poll(nzb_id, true);
        let more = streaming_session_take_unpause_ids(nzb_id);
        assert!(more.is_empty(), "nothing more fetched: {more:?}");
        while entry.session.needs_backfill() {
            entry.session.backfill_pending().unwrap();
        }
        let id0 = entry.session.file_id_by_name(b"part01.rar").unwrap();
        let report = streaming_session_repair_available_targets_now(nzb_id, &[id0])
            .unwrap()
            .unwrap();
        assert_eq!(report.repaired_slices.len() + rebuilt_ahead(&entry), 9);
        assert_eq!(std::fs::read(dir.join("part01.rar")).unwrap(), f0);
        let backfill = entry.session.io_stats().backfill_bytes_read;
        streaming_session_cancel(nzb_id);
        drop(entry);
        crate::parlive::forget_download_writes(nzb_id);
        let _ = std::fs::remove_dir_all(&dir);
        (backfill, fetched)
    }

    #[test]
    fn live_planned_volumes_cover_the_damage_before_any_volume_past_the_plan() {
        let (backfill, fetched) = held_volume_case(0x6a0f_0050, true);
        assert!(
            fetched.iter().all(|id| (10..13).contains(id)) && !fetched.is_empty(),
            "planned volumes only: {fetched:?}"
        );
        assert_eq!(backfill, 0, "no verified slice is read again");
        // The control: the selector sees every volume and takes one past the plan.
        let (backfill, fetched) = held_volume_case(0x6a0f_0051, false);
        assert!(fetched.iter().any(|id| *id >= 13), "control fetched {fetched:?}");
        assert!(backfill > 0, "the control back-fills from disk");
    }

    /// Damage past every planned block: the held volumes stay held while the shortfall is
    /// younger than the grace and the download runs (a slice counted damaged while its file
    /// bytes were not final passes within it), then go to the selector once the grace has
    /// passed. With the download settled short, they go at once.
    #[test]
    fn live_held_volumes_are_fetched_after_the_grace_or_when_the_download_settles_short() {
        for settle in [false, true] {
            let nzb_id = 0x6a0f_0052 + i32::from(settle);
            let (dir, entry, f0, volumes) = five_volume_session(nzb_id);
            for s in 0..40usize {
                feed_good_slice(&entry, &f0, s);
            }
            // 17 damaged blocks: more than the 15 planned.
            fail_slices(nzb_id, &entry, 40, 17);
            let mut fetched = streaming_session_take_unpause_ids(nzb_id);
            fetched.sort_unstable();
            assert_eq!(fetched, vec![10, 11, 12], "the planned volumes first");
            for &id in &fetched {
                deliver_volume(nzb_id, &dir, &volumes, id);
            }
            let status = streaming_session_poll(nzb_id, true).unwrap();
            assert_eq!(status.needed_recovery_blocks, 2);
            assert_eq!(status.syndrome_slots, 15, "no slot for blocks not coming");
            assert!(streaming_session_take_unpause_ids(nzb_id).is_empty(), "held in the grace");
            assert_eq!(entry.held_volumes.lock().unwrap().len(), 2);
            if settle {
                // The last slice settles the download: the held volumes go at once, from
                // the slice's own outcome, without waiting for the next poll.
                for s in 57..60usize {
                    feed_good_slice(&entry, &f0, s);
                }
            } else {
                *entry.shortfall_since.lock().unwrap() =
                    Some(std::time::Instant::now() - HELD_VOLUME_GRACE);
                let _ = streaming_session_poll(nzb_id, true);
            }
            let more = streaming_session_take_unpause_ids(nzb_id);
            assert_eq!(
                more.len(),
                1,
                "one volume past the plan covers 2 blocks (settle {settle}): {more:?} {:?}",
                entry.session.status()
            );
            assert!(more[0] >= 13);
            assert!(entry.held_volumes.lock().unwrap().is_empty());
            streaming_session_cancel(nzb_id);
            drop(entry);
            crate::parlive::forget_download_writes(nzb_id);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A recovery volume that arrives after the repair finished (no damage left, the
    /// download over) waits for no back-fill: the slots it would fill serve no repair.
    #[test]
    fn live_no_backfill_once_nothing_is_left_to_repair() {
        let nzb_id = 0x6a0f_0054;
        let (dir, entry, f0, volumes) = five_volume_session(nzb_id);
        for s in 0..60usize {
            feed_good_slice(&entry, &f0, s);
        }
        entry.session.set_max_syndrome_slots(20).unwrap();
        entry.forget_held_volume(13);
        deliver_volume(nzb_id, &dir, &volumes, 13);
        assert!(entry.session.needs_backfill(), "the new slots wait for a back-fill");
        assert!(entry.nothing_to_repair());
        assert!(!entry.backfill_due(), "no back-fill once nothing is left to repair");
        streaming_session_cancel(nzb_id);
        drop(entry);
        crate::parlive::forget_download_writes(nzb_id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A hostile par2 index: one forged FileDesc claims a file of 4 TiB in 4-byte slices
    /// (2^40 slices, none with checksums). par-rs (#133) refuses it with an InvalidData
    /// error instead of allocating tens of GB at finalize. The batch repairer reports the
    /// set as unusable (no repair, no panic) and keeps the reason for the job's log; a live
    /// session refuses it at start. A plausible set built the same way still loads.
    #[test]
    fn forged_file_description_is_refused_without_allocating_for_it() {
        use par_rs::packet::{
            compute_set_id, encode_file_desc_body, encode_main_body, encode_packet, TYPE_FILEDESC,
            TYPE_MAIN,
        };
        let build = |len: u64| {
            let id = FileId([7; 16]);
            let main = encode_main_body(4, &[id], &[]);
            let set = compute_set_id(&main);
            let mut out = encode_packet(&set, &TYPE_MAIN, &main);
            out.extend(encode_packet(
                &set,
                &TYPE_FILEDESC,
                &encode_file_desc_body(&id, &[1; 16], &[2; 16], len, b"big.bin"),
            ));
            out
        };
        let dir = std::env::temp_dir().join(format!(
            "rustyget-parchecker-forged-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let forged = dir.join("forged.par2");
        std::fs::write(&forged, build(4 << 40)).unwrap();
        let mut r = RustParRepairer::new(dir.clone(), 1, 64, false, false, Vec::new());
        assert_eq!(
            r.preprocess(&forged, Some(&NoopParEvents)),
            ParResult::InsufficientCriticalData
        );
        let error = r.load_error.clone().expect("the reason is kept for the log");
        assert!(error.contains("implausible file lengths"), "{error}");
        // Live PAR refuses it at start as well.
        // 0x6a0f_0050 belongs to live_planned_volumes_cover_the_damage_before_any_volume_past_the_plan,
        // whose live session this would see or forget when both run at once.
        assert!(
            streaming_session_start_bounded(0x6a0f_0055, &forged, &dir, 500 << 20).is_err()
        );
        assert!(active_streaming_session(0x6a0f_0055).is_none());
        crate::parlive::forget_download_writes(0x6a0f_0055);
        // 32768 slices without checksums is still a set.
        let plausible = dir.join("ok.par2");
        std::fs::write(&plausible, build(4 * 32768)).unwrap();
        let mut r = RustParRepairer::new(dir.clone(), 1, 64, false, false, Vec::new());
        assert_eq!(r.preprocess(&plausible, Some(&NoopParEvents)), ParResult::Success);
        assert!(r.load_error.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The batch repair of a download that knows of 2 damaged blocks folds 4 syndromes while
    /// it verifies (par-rs fold-during-verify), and the repair rebuilds from them: no
    /// surviving byte is read a second time. Nothing known damaged: no folding.
    #[test]
    fn batch_verify_folds_for_the_known_damage() {
        use par_rs::create::{build_set, SetOptions, VolumeScheme};

        assert_eq!(known_damaged_blocks(0, 4096), 0);
        assert_eq!(known_damaged_blocks(5000, 4096), 3);
        assert_eq!(fold_during_verify_k(0), 0);
        assert_eq!(fold_during_verify_k(3), 5);
        assert_eq!(fold_during_verify_k(1000), FOLD_DURING_VERIFY_CAP);
        let dir = std::env::temp_dir().join(format!(
            "rustyget-parchecker-fold-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f0 = make_deterministic_bytes(32 * 4096, 450);
        let built = build_set(
            "fold",
            &[("part01.rar", &f0)],
            &SetOptions {
                slice_size: 4096,
                recovery_blocks: 6,
                first_exponent: 0,
                volumes: VolumeScheme::Single,
                creator: "rustyget-test".to_string(),
                unicode_names: false,
                kernel: Kernel::detect(),
            },
        )
        .unwrap();
        built.write_to(&dir, "fold").unwrap();
        let mut disk = f0.clone();
        disk[5 * 4096 + 7] ^= 0xff;
        disk[20 * 4096 + 9] ^= 0xff;
        std::fs::write(dir.join("part01.rar"), &disk).unwrap();
        let mut r = RustParRepairer::new(dir.clone(), 1, 64, false, false, Vec::new());
        r.set_known_damage(2);
        assert_eq!(r.preprocess(&dir.join("fold.par2"), Some(&NoopParEvents)), ParResult::Success);
        assert_eq!(r.process(false, &NoopParEvents), ParResult::RepairPossible);
        assert_eq!(r.process(true, &NoopParEvents), ParResult::Success);
        assert_eq!(std::fs::read(dir.join("part01.rar")).unwrap(), f0);
        let report = r.repairer.fold_report().expect("the verify folded");
        assert_eq!(report.requested, 4);
        assert_eq!(report.outcome, par_rs::repairer::FoldOutcome::Used);
        assert!(r.fold_report_line().unwrap().contains("Used"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn queued_volumes_extend_the_plan_whole_while_they_fit() {
        let volume = |id, first_exponent, count| LiveQueuedVolume {
            id,
            first_exponent,
            count,
            size: 1,
            articles: 1,
            paused: true,
        };
        // The PTV set: vol00+01, vol01+02, vol03+04, vol07+08, vol15+16, vol31+10.
        let hint = LivePlanHint {
            volumes: vec![
                volume(1, 0, 1),
                volume(2, 1, 2),
                volume(3, 3, 4),
                volume(4, 7, 8),
                volume(5, 15, 16),
                volume(6, 31, 10),
            ],
            ..LivePlanHint::default()
        };
        let mut plan = live_recovery_plan(&hint, 1000, &HashSet::new());
        extend_plan_with_queued_volumes(&mut plan, &hint, &HashSet::new(), 41);
        assert_eq!(plan.exponents, (0..41).collect::<Vec<u32>>());
        // Room for 20: whole volumes, fewest blocks first (1 + 2 + 4 + 8), never part of one.
        let mut plan = live_recovery_plan(&hint, 1000, &HashSet::new());
        extend_plan_with_queued_volumes(&mut plan, &hint, &HashSet::new(), 20);
        assert_eq!(plan.exponents, (0..15).collect::<Vec<u32>>());
        // A loaded exponent needs no slot of its own in the plan.
        let loaded: HashSet<u32> = [0].into_iter().collect();
        let mut plan = live_recovery_plan(&hint, 1000, &loaded);
        extend_plan_with_queued_volumes(&mut plan, &hint, &loaded, 41);
        assert_eq!(plan.exponents, (1..41).collect::<Vec<u32>>());
        // Room is a quarter of the pool, two slices per slot, at most 16.
        assert_eq!(planned_slot_room(4096 << 20, 5 << 20), 16);
        assert_eq!(planned_slot_room(200 << 20, 5 << 20), 5);
    }

    fn grow_live_slots_case(
        nzb_id: i32,
        first_exponent: u32,
        recovery_blocks: u32,
        final_cap: usize,
    ) {
        use par_rs::create::{build_set, SetOptions, VolumeScheme};

        let dir = std::env::temp_dir().join(format!(
            "rustyget-parchecker-grow-{}-{nzb_id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f0 = make_deterministic_bytes(8 * 4096, 303);
        let built = build_set(
            "grow",
            &[("part01.rar", &f0)],
            &SetOptions {
                slice_size: 4096,
                recovery_blocks,
                first_exponent,
                volumes: VolumeScheme::Single,
                creator: "rustyget-test".to_string(),
                unicode_names: false,
                kernel: Kernel::detect(),
            },
        )
        .unwrap();
        let index_path = dir.join("grow.par2");
        std::fs::write(&index_path, &built.index).unwrap();
        // Start with room for one recovery block only.
        streaming_session_start(
            nzb_id,
            &index_path,
            &dir,
            SessionOptions {
                preallocated_syndrome_slots: 1,
                max_syndrome_slots: 1,
                max_syndrome_bytes: 4096,
                max_working_bytes: 4 << 20,
                max_staging_bytes: 0,
                solve_mem_limit_bytes: 16 << 20,
                defer_backfill: true,
                ..SessionOptions::default()
            },
        )
        .unwrap();
        let entry = active_streaming_session(nzb_id).unwrap();
        let reserved =
            |entry: &ActiveStreamingSession| entry.budget.lock().unwrap().reserved_bytes();
        let start_bytes = reserved(&entry);
        assert_eq!(entry.session.max_syndrome_slots(), 1);
        for (idx, (vname, _)) in built.volumes.iter().enumerate() {
            let blocks = volume_blocks_bytes(vname.as_bytes()).unwrap_or(1) as i32;
            assert!(streaming_session_register_queued_volume(
                nzb_id,
                2000 + idx as u64,
                blocks,
                true
            ));
        }
        let id0 = entry.session.file_id_by_name(b"part01.rar").unwrap();
        let mut disk = f0.clone();
        for s in [1usize, 4, 6] {
            disk[s * 4096..(s + 1) * 4096].fill(0);
        }
        std::fs::write(dir.join("part01.rar"), &disk).unwrap();
        for s in 0..8usize {
            let off = (s * 4096) as u64;
            if matches!(s, 1 | 4 | 6) {
                streaming_session_on_article_failed_permanently(nzb_id, &id0, off, 4096)
                    .unwrap()
                    .unwrap();
                continue;
            }
            let chunk = &f0[s * 4096..(s + 1) * 4096];
            entry
                .session
                .on_article_finished(&id0, off, 4096, par_rs::crc::crc32(chunk), Some(chunk))
                .unwrap();
        }
        // Three damaged blocks: the cap grew to one slot per block that can
        // come, one slice each.
        assert_eq!(entry.session.status().damaged, 3);
        let grown = 3.min(recovery_blocks as usize);
        assert_eq!(entry.session.max_syndrome_slots(), grown);
        assert_eq!(reserved(&entry), start_bytes + (grown as u64 - 1) * 4096);
        for (idx, (vname, bytes)) in built.volumes.iter().enumerate() {
            let path = dir.join(vname);
            std::fs::write(&path, bytes).unwrap();
            streaming_session_on_recovery_volume_arrived(nzb_id, &path, Some(2000 + idx as u64))
                .unwrap()
                .unwrap();
        }
        assert_eq!(entry.session.max_syndrome_slots(), final_cap);
        // Slots that arrived after slices were verified are back-filled on a
        // thread of their own, not inside the arrival.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while entry.session.needs_backfill() || entry.backfill_running.load(Ordering::Acquire) {
            assert!(std::time::Instant::now() < deadline, "back-fill never finished");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(
            reserved(&entry),
            start_bytes + (final_cap as u64 - 1) * 4096
        );
        if recovery_blocks < 3 {
            assert_eq!(entry.session.status().ready_recovery, recovery_blocks as usize);
            streaming_session_cancel(nzb_id);
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        assert_eq!(entry.session.status().ready_recovery, 3);
        let report = streaming_session_repair_available_targets_now(nzb_id, &[id0])
            .unwrap()
            .unwrap();
        assert_eq!(report.repaired_slices.len() + rebuilt_ahead(&entry), 3);
        assert_eq!(std::fs::read(dir.join("part01.rar")).unwrap(), f0);
        streaming_session_cancel(nzb_id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_streaming_par_session_end_to_end() {
        use par_rs::create::{build_set, SetOptions, VolumeScheme};

        let dir = std::env::temp_dir().join(format!(
            "rustyget-parchecker-stream-{}-{}",
            std::process::id(),
            1
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let f0 = make_deterministic_bytes(16_384, 101);
        let f1 = make_deterministic_bytes(9_500, 202);
        let built = build_set(
            "release",
            &[("part01.rar", &f0), ("part02.rar", &f1)],
            &SetOptions {
                slice_size: 4096,
                recovery_blocks: 6,
                first_exponent: 0,
                volumes: VolumeScheme::Exponential,
                creator: "rustyget-test".to_string(),
                unicode_names: false,
                kernel: Kernel::detect(),
            },
        )
        .unwrap();

        // 1. Write the .par2 index and load it via `load_par2_set`, then start StreamingParSession.
        let index_path = dir.join("release.par2");
        std::fs::write(&index_path, &built.index).unwrap();
        let set = load_par2_set(&index_path).unwrap();
        let session = StreamingParSession::new(&set, &dir, SessionOptions::default()).unwrap();

        // Register every queued .vol*.par2 with `register_queued_volume`.
        for (idx, (vname, _)) in built.volumes.iter().enumerate() {
            let blocks = volume_blocks_bytes(vname.as_bytes()).unwrap_or(1) as i32;
            session.register_queued_volume(QueuedVolume {
                id: 1000 + idx as u64,
                blocks,
                paused: true,
            });
        }

        // 2. Resolve file IDs via `file_id_by_name` and `file_id_by_hash16k`.
        let id0 = session.file_id_by_name(b"part01.rar").unwrap();
        let id1 = session.file_id_by_name(b"part02.rar").unwrap();
        let fd0_hash16k = set.file_descs[&id0].hash_16k;
        assert_eq!(session.file_id_by_hash16k(&fd0_hash16k), Some(id0));

        // Simulate downloader writing part01.rar (with slice 1 missing) and part02.rar (with slice 2 corrupted)
        let mut f0_disk = f0.clone();
        f0_disk[4096..8192].fill(0);
        std::fs::write(dir.join("part01.rar"), &f0_disk).unwrap();

        let mut f1_disk = f1.clone();
        f1_disk[8192] ^= 0xFF;
        std::fs::write(dir.join("part02.rar"), &f1_disk).unwrap();

        // Feed completed articles out of order for part01.rar (slices 0, 2, 3) using `on_article_finished`
        for &s in &[3usize, 0, 2] {
            let off = (s * 4096) as u64;
            let chunk = &f0[s * 4096..(s + 1) * 4096];
            let crc = par_rs::crc::crc32(chunk);
            let outcome = session
                .on_article_finished(&id0, off, 4096, crc, Some(chunk))
                .unwrap();
            assert_eq!(outcome.events.len(), 1);
            assert_eq!(outcome.events[0].slice_idx, s);
            assert_eq!(outcome.events[0].state, SliceState::VerifiedGood);
        }

        // Feed completed articles for part02.rar (slices 0, 1 intact; slice 2 corrupted) using `on_article_finished_by_name`
        for s in 0..2usize {
            let off = (s * 4096) as u64;
            let chunk = &f1[s * 4096..(s + 1) * 4096];
            let crc = par_rs::crc::crc32(chunk);
            let outcome = session
                .on_article_finished_by_name(b"part02.rar", off, 4096, crc, Some(chunk))
                .unwrap();
            assert_eq!(outcome.events.len(), 1);
            assert_eq!(outcome.events[0].slice_idx, s);
            assert_eq!(outcome.events[0].state, SliceState::VerifiedGood);
        }
        // Corrupted tail slice of part02.rar
        let tail_chunk = &f1_disk[8192..];
        let bad_crc = par_rs::crc::crc32(tail_chunk);
        let bad_outcome = session
            .on_article_finished_by_name(
                b"part02.rar",
                8192,
                tail_chunk.len() as u64,
                bad_crc,
                Some(tail_chunk),
            )
            .unwrap();
        assert!(bad_outcome
            .events
            .iter()
            .any(|e| e.slice_idx == 2 && e.state == SliceState::Damaged));

        // 3. Permanently fail slice 1 of part01.rar and check `UnpauseAction`
        let (ev_fail, unpause_action) = session
            .on_article_failed_permanently(&id0, 4096, 4096)
            .unwrap();
        assert_eq!(ev_fail.len(), 1);
        assert_eq!(ev_fail[0].slice_idx, 1);
        assert_eq!(ev_fail[0].state, SliceState::Damaged);

        let mut to_unpause = Vec::new();
        if let Some(act) = bad_outcome.unpause {
            to_unpause.extend(act.volume_ids_to_unpause);
        }
        if let Some(act) = unpause_action {
            to_unpause.extend(act.volume_ids_to_unpause);
        }
        assert!(!to_unpause.is_empty());

        // 4. Deliver the unpaused recovery volumes via `on_recovery_volume_arrived`
        for vid in to_unpause {
            let v_idx = (vid - 1000) as usize;
            let (vname, vbytes) = &built.volumes[v_idx];
            let vol_path = dir.join(vname);
            std::fs::write(&vol_path, vbytes).unwrap();
            let added = session
                .on_recovery_volume_arrived(&vol_path, Some(vid))
                .unwrap();
            assert!(added > 0);
        }

        // 5. Poll `status()` -> `LiveStatus`
        let st = session.status();
        assert_eq!(st.damaged, 2);
        assert_eq!(st.unarrived, 0);
        assert!(st.early_cutover_possible);

        // Test `try_splice_live_slice` for DirectUnpack holes (splicing slice 1 of part01.rar)
        let spliced_indices = session
            .try_splice_live_slice(
                &id0,
                ByteRange::new(4096, 4096),
                &f0[4096..8192],
                &dir.join("part01.rar"),
            )
            .unwrap();
        assert_eq!(spliced_indices, vec![1]);
        assert_eq!(std::fs::read(dir.join("part01.rar")).unwrap(), f0);
        assert_eq!(
            session.volume_status(&id0).unwrap(),
            VolumeStatus::CompleteAndVerified
        );

        // Repair remaining incomplete targets via `repair_available_targets_now`
        let report = session.repair_available_targets_now(&[id1]).unwrap();
        assert_eq!(report.erasures, 1);
        assert_eq!(std::fs::read(dir.join("part01.rar")).unwrap(), f0);
        assert_eq!(std::fs::read(dir.join("part02.rar")).unwrap(), f1);
        assert_eq!(
            session.volume_status(&id1).unwrap(),
            VolumeStatus::CompleteAndVerified
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_pure_memory_streaming_assembler_and_syndrome_bank() {
        use par_rs::create::{build_set, SetOptions, VolumeScheme};

        let f0 = make_deterministic_bytes(12_288, 303);
        let f1 = make_deterministic_bytes(6_000, 404);
        let built = build_set(
            "memset",
            &[("mem0.bin", &f0), ("mem1.bin", &f1)],
            &SetOptions {
                slice_size: 4096,
                recovery_blocks: 3,
                first_exponent: 0,
                volumes: VolumeScheme::Single,
                creator: "rustyget-mem-test".to_string(),
                unicode_names: false,
                kernel: Kernel::detect(),
            },
        )
        .unwrap();

        let set = load_par2_set_bytes(&built.index).unwrap();
        let vol_bytes = &built.volumes[0].1;
        let vol_set = load_par2_set_bytes(vol_bytes).unwrap();
        let exponents: Vec<u32> = vol_set.recovery.keys().copied().collect();
        let mut mem_session =
            MemoryStreamingSession::from_packet_set(&set, &exponents, 1 << 20).unwrap();
        let id0 = set
            .file_descs
            .iter()
            .find(|(_, fd)| fd.name == b"mem0.bin")
            .map(|(id, _)| id.0)
            .unwrap();
        let id1 = set
            .file_descs
            .iter()
            .find(|(_, fd)| fd.name == b"mem1.bin")
            .map(|(id, _)| id.0)
            .unwrap();

        // Feed mem0.bin in irregular article chunks (skipping slice 1 = bytes 4096..8192)
        mem_session.push_chunk(&id0, 0, &f0[0..2500]).unwrap();
        mem_session.push_chunk(&id0, 2500, &f0[2500..4096]).unwrap();
        mem_session
            .push_chunk(&id0, 8192, &f0[8192..12_288])
            .unwrap();
        let damaged0 = mem_session.mark_range_damaged(&id0, 4500, 500);
        assert!(!damaged0.is_empty());

        // Feed mem1.bin slice 0 intact, corrupt slice 1
        mem_session.push_chunk(&id1, 0, &f1[0..4096]).unwrap();
        let mut bad_tail = f1[4096..].to_vec();
        bad_tail[0] ^= 0xAA;
        let evs = mem_session.push_chunk(&id1, 4096, &bad_tail).unwrap();
        assert!(evs
            .iter()
            .any(|e| matches!(e, StreamEvent::SliceMismatch { .. })));

        // Push recovery slices from the volume bytes into the syndrome bank
        for (&exp, rref) in &vol_set.recovery {
            let start = rref.data_offset as usize;
            let end = start + rref.slice_size as usize;
            mem_session
                .push_recovery(exp, &vol_bytes[start..end])
                .unwrap();
        }

        assert!(mem_session.can_solve_now());
        assert!(matches!(
            mem_session.status(),
            StreamStatus::ReadyToSolve {
                unknown: 2,
                ready: 3
            }
        ));

        // Find the global indices of the 2 damaged slices and verify `solve_selected_slices` + `solve_now`
        let all_recovered = mem_session.solve_now().unwrap();
        assert_eq!(all_recovered.len(), 2);
        let g_first = all_recovered[0].0;
        let single = mem_session.solve_selected_slices(&[g_first]).unwrap();
        assert_eq!(single.len(), 1);
        assert_eq!(single[0], all_recovered[0]);
    }

    #[test]
    fn test_post_download_par2_repairer_and_par_renamer_fallback() {
        use par_rs::create::{build_set, SetOptions, VolumeScheme};

        let dir = std::env::temp_dir().join(format!(
            "rustyget-parchecker-fallback-{}-{}",
            std::process::id(),
            2
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let data_a = make_deterministic_bytes(20_000, 505);
        let data_b = make_deterministic_bytes(8_192, 606);
        let data_nfo = b"release info".to_vec();
        let built = build_set(
            "fallback",
            &[
                ("archive.r00", &data_a),
                ("archive.r01", &data_b),
                ("readme.nfo", &data_nfo),
            ],
            &SetOptions {
                slice_size: 2048,
                recovery_blocks: 6,
                first_exponent: 0,
                volumes: VolumeScheme::Exponential,
                creator: "rustyget-fallback-test".to_string(),
                unicode_names: false,
                kernel: Kernel::detect(),
            },
        )
        .unwrap();

        let index_path = dir.join("fallback.par2");
        std::fs::write(&index_path, &built.index).unwrap();
        for (vname, vbytes) in &built.volumes {
            std::fs::write(dir.join(vname), vbytes).unwrap();
        }

        // Write `archive.r01` under an obfuscated name and verify `direct_par_name` + `ParRenamer`
        let direct_name = direct_par_name(&built.set_id.to_string(), b"fallback.par2", &|_| false);
        assert!(direct_name.to_ascii_lowercase().ends_with(".par2"));
        let direct_vol = direct_par_name(
            &built.set_id.to_string(),
            b"fallback.vol01+02.par2",
            &|_| false,
        );
        assert!(direct_vol.ends_with(".vol01+02.par2"));
        std::fs::write(dir.join("0bfu5c4t3d_file"), &data_b).unwrap();

        let renamer = ParRenamer::new(&dir, RenamerOptions::default());
        let rename_report = renamer.run(None, &mut |_| {}).unwrap();
        assert_eq!(rename_report.renamed_count(), 1);
        assert!(dir.join("archive.r01").is_file());

        // Write `archive.r00` with 2 corrupted blocks, and leave `readme.nfo` missing (ignored via ParIgnoreExt)
        let mut corrupt_a = data_a.clone();
        corrupt_a[100] ^= 0xFF;
        corrupt_a[5000] ^= 0x55;
        std::fs::write(dir.join("archive.r00"), &corrupt_a).unwrap();

        let opts = RepairOptions {
            full_file_md5: false,
            sync_repaired: false,
            ignore_extensions: vec![".nfo".to_string()],
            backup: BackupPolicy::RenameNumbered,
            ..RepairOptions::default()
        };
        let mut repairer = Par2Repairer::new(&dir, opts);
        repairer.load_par2_set(&index_path).unwrap();
        repairer.finalize().unwrap();

        // Quick-verify `archive.r01` by whole-file CRC
        let crc_b = par_rs::crc::crc32(&data_b);
        let mut qv = |name: &str| -> Option<QuickInfo> {
            if name == "archive.r01" {
                Some(QuickInfo::Success { crc: crc_b })
            } else {
                None
            }
        };
        let vres = repairer.verify(Some(&mut qv), &mut NullObserver).unwrap();
        assert_eq!(vres.quick_verified_files, 1);
        assert_eq!(vres.ignored_damaged, vec!["readme.nfo".to_string()]);
        assert!(vres.repair_needed);
        assert!(vres.repair_possible);

        // Recreate readme.nfo so repair covers all files cleanly, then run repair and verify `.1` backup in `leftovers`
        std::fs::write(dir.join("readme.nfo"), &data_nfo).unwrap();
        repairer.verify(None, &mut NullObserver).unwrap();
        let rep = repairer.repair(&mut NullObserver).unwrap();
        match rep {
            RepairResult::Repaired {
                files,
                blocks_recovered,
                leftovers,
            } => {
                assert!(files.contains(&"archive.r00".to_string()));
                assert_eq!(blocks_recovered, 2);
                assert_eq!(leftovers, vec![dir.join("archive.r00.1")]);
                for b in leftovers {
                    std::fs::remove_file(b).unwrap();
                }
            }
            RepairResult::NotNeeded => panic!("expected repair"),
        }
        assert_eq!(std::fs::read(dir.join("archive.r00")).unwrap(), data_a);
        assert_eq!(std::fs::read(dir.join("archive.r01")).unwrap(), data_b);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_escalation_more_pars_split_extra_and_twin() {
        use par_rs::create::{build_set, SetOptions, VolumeScheme};

        let dir = std::env::temp_dir().join(format!(
            "rustyget-parchecker-escalation-{}-{}",
            std::process::id(),
            3
        ));
        let dupe_dir = dir.join("dupe");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dupe_dir).unwrap();

        let data_a = make_deterministic_bytes(16_384, 707);
        let data_b = make_deterministic_bytes(12_288, 808);
        let built = build_set(
            "esc",
            &[("movie.mkv", &data_a), ("sample.mkv", &data_b)],
            &SetOptions {
                slice_size: 4096,
                recovery_blocks: 7,
                first_exponent: 0,
                volumes: VolumeScheme::Exponential, // 1, 2, 4
                creator: "rustyget-escalation-test".to_string(),
                unicode_names: false,
                kernel: Kernel::detect(),
            },
        )
        .unwrap();

        // Build a twin set over the same content with different filenames and block size
        let twin_built = build_set(
            "twin",
            &[("twin_movie.mkv", &data_a), ("twin_sample.mkv", &data_b)],
            &SetOptions {
                slice_size: 2048,
                recovery_blocks: 4,
                first_exponent: 0,
                volumes: VolumeScheme::Exponential,
                creator: "rustyget-twin-test".to_string(),
                unicode_names: false,
                kernel: Kernel::detect(),
            },
        )
        .unwrap();

        // Verify twin::compare_twin_sets and twin_name_mapping
        let (set_own, _) = twin_par2_set(&built.index);
        let (set_twin, _) = twin_par2_set(&twin_built.index);
        assert_eq!(
            compare_twin_sets(&set_own, &twin_built.index),
            TwinRelation::NamesFilesOtherwise
        );
        let mapping = twin_name_mapping(&set_own, &set_twin);
        assert_eq!(mapping.len(), 2);

        // Write only index initially; keep volumes off-dir so `load_par2_set` doesn't auto-load them
        let index_path = dir.join("esc.par2");
        std::fs::write(&index_path, &built.index).unwrap();

        // Write `movie.mkv` split into `movie.mkv.001` (first 8192 bytes) and `movie.mkv.002` (last 8192 bytes, with 2 damaged slices)
        std::fs::write(dir.join("movie.mkv.001"), &data_a[0..8192]).unwrap();
        let mut split2 = data_a[8192..16_384].to_vec();
        split2[10] ^= 0xFF;
        split2[4200] ^= 0xFF;
        std::fs::write(dir.join("movie.mkv.002"), &split2).unwrap();

        // Put `sample.mkv` in `dupe_dir` (missing from main `dir`)
        std::fs::write(dupe_dir.join("dupe_sample.mkv"), &data_b).unwrap();

        let empty_cbs = NoopParEvents;

        let mut r = RustParRepairer::new(dir.clone(), 2, 64, false, false, Vec::new());
        assert_eq!(
            r.preprocess(&index_path, Some(&empty_cbs)),
            ParResult::Success
        );
        assert_eq!(r.creator(), "rustyget-escalation-test");
        assert_eq!(r.block_size(), 4096);

        // Initial verify: both files are missing on target path (7 blocks missing, 0 recovery)
        assert_eq!(r.process(false, &empty_cbs), ParResult::RepairNotPossible);
        assert_eq!(r.missing_file_count(), 2);
        assert_eq!(r.missing_block_count(), 7);

        // Step 1: Add split fragments (`movie.mkv.001` and `movie.mkv.002`) -> recovers 2 of 4 blocks of `movie.mkv`
        assert!(r.verify_extra_file(&dir.join("movie.mkv.001"), true, &empty_cbs));
        let _ = r.verify_extra_file(&dir.join("movie.mkv.002"), true, &empty_cbs);
        assert_eq!(r.missing_block_count(), 5);

        // Step 2: Scan `dupe_dir` via `add_extra_files_from_dir` -> recovers all 3 blocks of `sample.mkv`
        let dupe_gained = r
            .repairer
            .add_extra_files_from_dir(&dupe_dir, &mut NullObserver)
            .unwrap();
        assert_eq!(dupe_gained, 3);
        assert_eq!(r.missing_block_count(), 2);
        assert_eq!(r.repairer.blocks_needed(), 2);

        // Step 3: Select volume(s) for 2 needed blocks with `filenames::select_more_pars`
        let vol_counts: Vec<i32> = built
            .volumes
            .iter()
            .map(|(vname, _)| volume_blocks_bytes(vname.as_bytes()).unwrap() as i32)
            .collect();
        let (chosen, block_found) =
            select_more_pars(&vol_counts, r.repairer.blocks_needed() as i32);
        assert_eq!(block_found, 7);
        assert_eq!(chosen, vec![1]);
        for idx in chosen {
            let (vname, vbytes) = &built.volumes[idx];
            let vpath = dir.join(vname);
            std::fs::write(&vpath, vbytes).unwrap();
            assert!(r.load_extra_par2_file(&vpath, Some(&empty_cbs)));
        }

        // Now repair is possible and succeeds!
        assert_eq!(r.process(false, &empty_cbs), ParResult::RepairPossible);
        assert_eq!(r.process(true, &empty_cbs), ParResult::Success);
        assert_eq!(std::fs::read(dir.join("movie.mkv")).unwrap(), data_a);
        assert_eq!(std::fs::read(dir.join("sample.mkv")).unwrap(), data_b);
        assert!(r.leftovers().contains(&dir.join("movie.mkv.001")));

        // Verify target_file_exists_by_basename, for_each_target_verification, and delete_leftovers
        assert!(r.target_file_exists_by_basename(b"movie.mkv"));
        let mut verified = Vec::new();
        r.for_each_target_verification(true, &mut |path, keep| {
            assert!(keep);
            verified.push(path.to_vec());
        });
        assert_eq!(verified.len(), 2);

        let mut deleted_logs = Vec::new();
        r.delete_leftovers(&mut |msg| deleted_logs.push(msg.to_vec()));
        assert!(!deleted_logs.is_empty());
        assert!(!dir.join("movie.mkv.001").exists());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_parchecker_extra_files_fragments_and_empty_check() {
        use par_rs::create::{build_set, SetOptions, VolumeScheme};

        let dir = std::env::temp_dir().join(format!(
            "rustyget-parchecker-helpers-{}-{}",
            std::process::id(),
            4
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        assert!(is_processed_file(
            b"Archive.R00",
            &[b"/tmp/sub/archive.r00", b"/tmp/sub/other.r01"]
        ));
        assert!(!is_processed_file(
            b"missing.r02",
            &[b"/tmp/sub/archive.r00"]
        ));

        let data_a = make_deterministic_bytes(8192, 909);
        let built = build_set(
            "hlp",
            &[("archive.bin", &data_a)],
            &SetOptions {
                slice_size: 4096,
                recovery_blocks: 2,
                first_exponent: 0,
                volumes: VolumeScheme::Single,
                creator: "rustyget-helper-test".to_string(),
                unicode_names: false,
                kernel: Kernel::detect(),
            },
        )
        .unwrap();

        let index_path = dir.join("hlp.par2");
        std::fs::write(&index_path, &built.index).unwrap();
        std::fs::write(dir.join("archive.bin.001"), &data_a[0..4096]).unwrap();
        std::fs::write(dir.join("hlp.nfo"), b"info").unwrap();
        std::fs::write(dir.join("zzz.txt"), b"other").unwrap();

        let empty_cbs = NoopParEvents;

        let mut r = RustParRepairer::new(dir.clone(), 1, 16, false, false, Vec::new());
        assert_eq!(
            r.preprocess(&index_path, Some(&empty_cbs)),
            ParResult::Success
        );
        let _ = r.process(false, &empty_cbs);
        assert!(!r.target_file_exists_by_basename(b"archive.bin"));

        let mut empty_logs = Vec::new();
        let has_damaged = r.check_empty_files(&[], &mut |msg| {
            empty_logs.push(String::from_utf8_lossy(msg).into_owned())
        });
        assert!(has_damaged);
        assert_eq!(empty_logs.len(), 1);
        assert!(empty_logs[0].contains("File archive.bin has 2 bad block(s) of total 2 block(s)"));

        let dir_bytes = crate::fsops::path_to_bytes(&dir).to_vec();
        let frags = r.discover_splitted_fragments(
            &dir_bytes,
            &[],
            &mut |name| name.ends_with(b".par2"),
            &mut |_| None,
            &mut |_| {},
        );
        assert_eq!(frags.len(), 1);
        assert!(frags[0].ends_with(b"archive.bin.001"));

        let extras = find_and_sort_extra_files(
            &dir_bytes,
            false,
            b"hlp.par2",
            &[b"archive.bin.001"],
            &mut |name| name.ends_with(b".par2"),
        );
        assert_eq!(extras.len(), 2);
        assert!(extras[0].ends_with(b"hlp.nfo"));
        assert!(extras[1].ends_with(b"zzz.txt"));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn growth_slot_target_batches_large_sets_without_overgrowing() {
        let big_verified = 128 << 20;
        let base = SlotGrowthInput {
            cap: 15,
            syndrome_slots: 15,
            ready_recovery: 15,
            damaged: 16,
            turned_away: 0,
            coming: 547,
            unpaused_in_flight: 16,
            settled: false,
            verified_bytes: big_verified,
            slice_size: 5 << 20,
            pool_bytes: 4096 << 20,
        };
        // Tiny verified sets and settled downloads always grow strictly on demand.
        assert_eq!(
            growth_slot_target(SlotGrowthInput {
                verified_bytes: 32 << 10,
                ..base
            }),
            16
        );
        assert_eq!(
            growth_slot_target(SlotGrowthInput {
                settled: true,
                ..base
            }),
            16
        );

        // Typical binary PAR2 chain (e.g. 15 -> 31 -> 63 -> 98 with vol+035 arriving).
        assert_eq!(growth_slot_target(base), 31);
        assert_eq!(
            growth_slot_target(SlotGrowthInput {
                cap: 31,
                syndrome_slots: 31,
                ready_recovery: 31,
                damaged: 32,
                turned_away: 0,
                coming: 531,
                unpaused_in_flight: 32,
                ..base
            }),
            63
        );
        assert_eq!(
            growth_slot_target(SlotGrowthInput {
                cap: 63,
                syndrome_slots: 63,
                ready_recovery: 63,
                damaged: 64,
                turned_away: 0,
                coming: 467,
                unpaused_in_flight: 35,
                ..base
            }),
            98
        );

        // Large single volume: capped at min(pool / 2, 1024 MiB) = 204 slots (1020 MiB at 5 MiB slice).
        assert_eq!(
            growth_slot_target(SlotGrowthInput {
                cap: 100,
                syndrome_slots: 100,
                ready_recovery: 100,
                damaged: 101,
                turned_away: 0,
                coming: 500,
                unpaused_in_flight: 500,
                ..base
            }),
            201
        );

        // Unused preallocated slots (syndrome_slots > ready_recovery) must not clamp below exact_need.
        assert_eq!(
            growth_slot_target(SlotGrowthInput {
                cap: 15,
                syndrome_slots: 15,
                ready_recovery: 10,
                damaged: 16,
                turned_away: 6,
                coming: 0,
                unpaused_in_flight: 0,
                ..base
            }),
            21
        );
    }

    #[test]
    fn backfill_deferred_mid_download_waits_for_inflight_or_coalesce_window() {
        let now = std::time::Instant::now();
        let big = 128 << 20;
        let tiny = 32 << 20;

        // Settled or tiny verified datasets never defer.
        assert!(!backfill_deferred_mid_download(tiny, false, 16, Some(now), now));
        assert!(!backfill_deferred_mid_download(big, true, 16, Some(now), now));

        // Large active downloads wait when recovery volumes are in flight or slots just grew.
        assert!(backfill_deferred_mid_download(big, false, 16, None, now));
        assert!(backfill_deferred_mid_download(big, false, 0, Some(now), now));

        // Once in-flight volumes settle and the quiet window expires, backfill runs.
        let past = now - BACKFILL_COALESCE_DELAY - std::time::Duration::from_secs(1);
        assert!(!backfill_deferred_mid_download(big, false, 0, Some(past), now));
        assert!(!backfill_deferred_mid_download(big, false, 0, None, now));
    }

    #[test]
    fn mid_download_reload_checkpoints_resumes_and_repairs_at_download_end() {
        use par_rs::create::{build_set, SetOptions, VolumeScheme};

        let nzb_id = -42_901;
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "rg-live-reload-{}-{nonce}",
            std::process::id()
        ));
        let qdir = dir.join("queue");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&qdir).unwrap();

        let slice = 4096usize;
        let mut f0 = vec![0u8; slice * 4];
        for (i, b) in f0.iter_mut().enumerate() {
            *b = ((i * 31 + 7) & 0xff) as u8;
        }
        let mut f1 = vec![0u8; slice * 4];
        for (i, b) in f1.iter_mut().enumerate() {
            *b = ((i * 17 + 3) & 0xff) as u8;
        }
        let built = build_set(
            "reloadset",
            &[("part01.rar", &f0), ("part02.rar", &f1)],
            &SetOptions {
                slice_size: slice,
                recovery_blocks: 2,
                first_exponent: 0,
                volumes: VolumeScheme::Single,
                creator: "rustyget-test".to_string(),
                unicode_names: false,
                kernel: Kernel::detect(),
            },
        )
        .unwrap();
        let index_path = dir.join("reloadset.par2");
        let vol_path = dir.join(&built.volumes[0].0);
        std::fs::write(&index_path, &built.index).unwrap();
        std::fs::write(&vol_path, &built.volumes[0].1).unwrap();

        // part01.rar has 1 damaged slice (slice 1); part02.rar arrives after reload.
        let mut f0_damaged = f0.clone();
        f0_damaged[slice..slice * 2].fill(0);
        std::fs::write(dir.join("part01.rar"), &f0_damaged).unwrap();
        std::fs::write(dir.join("part02.rar"), &f1).unwrap();

        with_test_queue_dir(&qdir, || {
            let writers = download_writes(nzb_id, &dir).unwrap();
            let set = load_par2_set(&index_path).unwrap();
            let make_rows = |completed: bool| -> Vec<live_namespace::NamespaceRow> {
                set.main
                    .as_ref()
                    .unwrap()
                    .recoverable_file_ids
                    .iter()
                    .enumerate()
                    .map(|(i, id)| {
                        let desc = &set.file_descs[id];
                        live_namespace::NamespaceRow {
                            queue_id: i as i32 + 1,
                            name: desc.name.clone(),
                            original: desc.name.clone(),
                            hash16k: Vec::new(),
                            output: Vec::new(),
                            par_file: false,
                            deleted: false,
                            completed,
                        }
                    })
                    .collect()
            };
            let make_facts = |rows: Vec<live_namespace::NamespaceRow>| live_namespace::NamespaceFacts {
                root: dir.clone(),
                rows,
                reservation: reserve_control(nzb_id, 16384, 500 << 20).unwrap(),
            };
            let recheck_rows = |proof: &mut live_namespace::NamespaceProof, rows: &[live_namespace::NamespaceRow]| {
                for row in rows {
                    let flags = u32::from(row.completed) * 4;
                    proof.recheck_row(
                        row.queue_id,
                        flags,
                        [&row.name, &row.original, &row.hash16k, &row.output],
                    )?;
                }
                Ok(())
            };

            let rows1 = make_rows(false);
            let mut meta = prepare_live_start(&index_path, &dir, 500 << 20, Arc::clone(&writers)).unwrap();
            meta.set_plan_hint(LivePlanHint::default());
            let mut prep = meta.finish(&index_path, make_facts(make_rows(false))).unwrap();
            let installed = prep.check_and_install(nzb_id, |proof| recheck_rows(proof, &rows1)).unwrap();
            installed.finish(nzb_id);

            let entry = active_streaming_session(nzb_id).unwrap();
            let id0 = entry.session.file_id_by_name(b"part01.rar").unwrap();
            let id1 = entry.session.file_id_by_name(b"part02.rar").unwrap();
            for s in [0usize, 2, 3] {
                let chunk = &f0[s * slice..(s + 1) * slice];
                entry
                    .session
                    .on_article_finished_memory_only(&id0, (s * slice) as u64, chunk, par_rs::crc::crc32(chunk))
                    .unwrap();
            }
            entry
                .session
                .on_article_failed_permanently(&id0, slice as u64, slice as u64)
                .unwrap();
            // Half of part02.rar verified before reload.
            for s in 0..2usize {
                let chunk = &f1[s * slice..(s + 1) * slice];
                entry
                    .session
                    .on_article_finished_memory_only(&id1, (s * slice) as u64, chunk, par_rs::crc::crc32(chunk))
                    .unwrap();
            }
            drop(entry);

            // Simulate reload stop for this job without cancelling unrelated concurrent test sessions.
            let _ckpt_guard = crate::queuecoord::RELOAD_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            streaming_session_checkpoint_one_for_test(nzb_id);
            streaming_session_cancel(nzb_id);
            streaming_session_forget(nzb_id);
            crate::parlive::forget_download_writes(nzb_id);
            assert!(!streaming_session_has_session(nzb_id));
            assert!(streaming_has_checkpoint(nzb_id));

            // Reload startup: rearm checkpoints and restore from checkpoint.
            streaming_checkpoints_rearm();
            drop(_ckpt_guard);
            let writers2 = download_writes(nzb_id, &dir).unwrap();
            let rows2 = make_rows(true);
            let mut meta2 = prepare_live_start(&index_path, &dir, 500 << 20, writers2).unwrap();
            meta2.set_plan_hint(LivePlanHint::default());
            let mut prep2 = meta2.finish(&index_path, make_facts(make_rows(true))).unwrap();
            assert!(prep2.resume_from_checkpoint(nzb_id));
            let installed2 = prep2.check_and_install(nzb_id, |proof| recheck_rows(proof, &rows2)).unwrap();
            installed2.finish(nzb_id);
            streaming_checkpoint_consumed(nzb_id);
            assert!(!streaming_has_checkpoint(nzb_id));

            let entry2 = active_streaming_session(nzb_id).unwrap();
            let st_resumed = entry2.session.status();
            assert_eq!(st_resumed.verified, 5);
            assert_eq!(st_resumed.damaged, 1);

            // Recovery volume and remaining slices arrive after reload.
            streaming_session_on_recovery_volume_arrived(nzb_id, &vol_path, Some(10))
                .unwrap()
                .unwrap();
            for s in 2..4usize {
                let chunk = &f1[s * slice..(s + 1) * slice];
                entry2
                    .session
                    .on_article_finished_memory_only(&id1, (s * slice) as u64, chunk, par_rs::crc::crc32(chunk))
                    .unwrap();
            }
            entry2.note_written(id0, &dir.join("part01.rar"));
            entry2.note_written(id1, &dir.join("part02.rar"));
            entry2.apply_target_paths().unwrap();

            let targets = streaming_session_download_end_targets(nzb_id).unwrap();
            assert_eq!(targets, vec![b"part01.rar".to_vec()]);
            let report = streaming_session_repair_available_targets_now(nzb_id, &[id0])
                .unwrap()
                .unwrap();
            assert_eq!(report.repaired_slices.len() + rebuilt_ahead(&entry2), 1);
            assert_eq!(entry2.session.io_stats().source_bytes_read, 0);
            assert_eq!(std::fs::read(dir.join("part01.rar")).unwrap(), f0);

            drop(entry2);
            streaming_session_forget(nzb_id);
            crate::parlive::forget_download_writes(nzb_id);
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_forced_poll_skips_when_another_poll_is_in_flight() {
        let (dir, entry, _f0, _volumes) = five_volume_session(-42_902);
        let nzb_id = -42_902;
        LIVE_POLLS.lock().unwrap().remove(&nzb_id);

        // Another thread currently holds `poll_running`: non-forced poll must return None
        // instead of queuing on `operation.lock()` and emitting an out-of-order snapshot.
        entry.poll_running.store(true, Ordering::Release);
        assert!(streaming_session_poll(nzb_id, false).is_none());
        entry.poll_running.store(false, Ordering::Release);

        // Once clear and due, non-forced poll succeeds once and suppresses an immediate repeat.
        assert!(streaming_session_poll(nzb_id, false).is_some());
        assert!(streaming_session_poll(nzb_id, false).is_none());

        drop(entry);
        streaming_session_forget(nzb_id);
        crate::parlive::forget_download_writes(nzb_id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_forced_poll_skips_when_operation_lock_is_held() {
        let (dir, entry, _f0, _volumes) = five_volume_session(-42_903);
        let nzb_id = -42_903;
        LIVE_POLLS.lock().unwrap().remove(&nzb_id);

        // Background repair / operation holds `entry.operation`: non-forced poll must
        // return None immediately instead of blocking the coordinator.
        let op_guard = entry.operation.lock().unwrap();
        assert!(streaming_session_poll(nzb_id, false).is_none());
        assert!(!entry.poll_running.load(Ordering::Acquire));
        drop(op_guard);

        // Once the operation lock is released, the deferred poll runs normally.
        assert!(streaming_session_poll(nzb_id, false).is_some());

        drop(entry);
        streaming_session_forget(nzb_id);
        crate::parlive::forget_download_writes(nzb_id);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
