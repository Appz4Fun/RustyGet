//! End-to-end Rust implementation of `StreamRepairController`
//! (`daemon/postprocess/StreamRepair.cpp` / `daemon/util/Util.h`), covering both
//! post-processing stream repair (`Run`) and download-concurrent live stream repair (`RunLive`).

use crate::queuesubsys_host::NzbRef;
use crate::cstr;
use crate::options::OptStr;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CStr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::articlefetcher::{
    ArticleFetcher, BatchFetcherPool, DonorParsedFile, DonorParsedNzb, NntpHost,
};
use crate::dupecoord::same_name_or_key;
use crate::dupefallback::NzbgetRsByteRange;
use crate::dupeprobe::{
    interior_sample_positions, NzbgetRsDupeProbe, MIN_ARTICLES, SAMPLE_COUNT,
};
use crate::nntp::BatchRequest;
use crate::streamrepair::{
    build_donor_key, classify_remaining_hole_target, compute_positional_rank,
    format_rar_volume_debug_lines, format_whole_files_suffix,
    is_incomplete_nzb_hole, is_par2_job_or_file, partial_hole_credit, process_m1_donor,
    resolve_completion_par_action, stream_repair_bytes_to_mb, total_size, watchdog_eval_tick,
    CrossPackDonorEnv, CrossPackRepairSession, CrossPackTargetInput, FetchedDonorArticle,
    M1DonorEnv, M1RepairTarget, NzbSizes, SizePair, TargetMessageKind,
};

use crate::log::MessageKind;
use crate::postproc::JobQueue;
use crate::status::DupeMode;

const RS_NONE: i32 = 0;

const SLOW_REPAIR_FACTOR: i32 = 3;
const MAX_RUN_FACTOR: i32 = 5;
const MAX_CONNECTION_WAIT_SEC: i32 = 1800;
const DONOR_CHECK_SEC: i32 = 20;
/// Articles over the holes a donor is asked for when every donor is asked at once.
const RACE_KEYS_PER_DONOR: usize = 4;
/// Donors asked at once, the first ones in donor order (a thread each).
const RACE_MAX_DONORS: usize = 12;
/// How long a donor that answered with the data waits for the donors ahead of it in donor
/// order before the repair starts on it.
const RACE_GRACE: Duration = Duration::from_millis(1500);
/// Tighter grace once at least one donor has verified hole-article keys to probe.
const RACE_GRACE_WITH_KEYS: Duration = Duration::from_millis(200);
/// Reuse donor race serving order + dead verdicts across frequent live-pass yields for 30s.
const RACE_MEMO_TTL: Duration = Duration::from_secs(30);

#[derive(Clone)]
struct CachedRace {
    at: std::time::Instant,
    donor_ids: Vec<i32>,
    ordered_ids: Vec<i32>,
    late_ids: Vec<i32>,
    dead_verdicts: Vec<(Vec<u8>, bool, i32)>,
}

fn race_memo() -> &'static Mutex<std::collections::HashMap<i32, CachedRace>> {
    static MEMO: std::sync::OnceLock<Mutex<std::collections::HashMap<i32, CachedRace>>> =
        std::sync::OnceLock::new();
    MEMO.get_or_init(Default::default)
}

fn invalidate_race_memo(target_nzb_id: i32) {
    if target_nzb_id > 0 {
        race_memo().lock().unwrap_or_else(|e| e.into_inner()).remove(&target_nzb_id);
    }
}

#[inline]
const fn map_target_msg_kind(kind: TargetMessageKind) -> MessageKind {
    match kind {
        TargetMessageKind::Info => MessageKind::Info,
        TargetMessageKind::Warning => MessageKind::Warning,
        TargetMessageKind::Error => MessageKind::Error,
        TargetMessageKind::Detail => MessageKind::Detail,
    }
}

/// Fetch workers of a repair that borrows in earnest (post-download, drained download, or live splice).
fn stream_fetch_worker_count(primary_connections: i32) -> i32 {
    primary_connections.clamp(4, 128)
}

/// Fetch workers of a live repair that borrows a dead volume direct unpack waits on, while the
/// download still runs: takes half the connections, scaling up to 64 for high-connection gigabit setups.
fn live_borrow_fetch_worker_count(primary_connections: i32) -> i32 {
    (primary_connections / 2).clamp(4, 64)
}

/// Fetch workers of a live repair that borrows no dead volume: fewer than after the download,
/// so the download keeps most connections, scaling up to 32.
fn live_hole_fetch_worker_count(primary_connections: i32) -> i32 {
    (primary_connections / 4).clamp(2, 32)
}

/// The target download as read under the queue lock.
struct TargetSnap {
    nzb_ptr: NzbRef,
    has_par_files: bool,
    /// its par2 files are taken to cover its damage so far (`par_cannot_cover` says no
    /// otherwise, par checks are not manual): what a donor saves it is then at most the par2
    /// recovery for the holes (repair cost forecast)
    par_covers: bool,
    completed_count: usize,
    job_count: usize,
    queue_count: usize,
    history_count: usize,
    full_hash: i64,
    name: Vec<u8>,
    dest_dir: Vec<u8>,
    dupe_key: Vec<u8>,
    password: Option<Vec<u8>>,
}

/// A possible donor download as read under the queue lock.
struct CandSnap {
    id: i32,
    dupe_score: i32,
    dupe_mode: DupeMode,
    full_hash: i64,
    name: Vec<u8>,
    dupe_key: Vec<u8>,
    queued_filename: Vec<u8>,
    password: Vec<u8>,
    other_container: bool,
    same_video_label: bool,
    /// Labelled another video (see [`other_video_label`]): never restarted, and a match never
    /// carries over to later runs.
    other_video: bool,
    /// Its par2 fingerprint (`DupeFiles`), as TwinCheck stored it.
    files_fp: Vec<u8>,
    /// TwinCheck labelled it a twin of the download (`DupeKind=twin`).
    twin_label: bool,
    /// The fleet's packing kind (`DupeCopyKind`).
    kind: crate::donorkind::DonorKind,
    /// A fleet found its video compressed (or encrypted with no password): it can lend only
    /// through a restart near the frontier (`restartlend`) or a whole decompression.
    unborrowable: bool,
    /// Articles of it are known missing ([`measured_damaged`]).
    damaged: bool,
}

/// Whether articles of a copy are known missing: an alive share below 1000 per mille
/// (`DupeAlive`, from the fleet probe or the articles a parked copy downloaded) or a sampled
/// article the server answered as missing (`DupeAliveSample`; no answer is no evidence). Such a
/// copy cannot run a compressed decode through to the end of its video: the restart a splice
/// would try near the frontier stops at the first lost article past it (soak r0046: three
/// compressed copies of 96 to 98% read 74 MB in a splice, each restart failing on a hole in
/// its own volumes, and recovered nothing).
fn measured_damaged(alive: Option<&[u8]>, sample: Option<&[u8]>) -> bool {
    let permille = alive.map_or(-1, crate::dupecoord::parse_alive_permille_bytes);
    let (present, answered) = crate::fleethold::parse_alive_sample(sample.map(cstr::until_nul));
    (0..1000).contains(&permille) || present < answered
}

#[derive(Clone, Debug)]
struct RepairTarget {
    file_id: i32,
    filename: Vec<u8>,
    decoded_file_size: i64,
    holes: Vec<NzbgetRsByteRange>,
    initial_hole_bytes: i64,
    encoded_size: i64,
    article_count: i32,
    recreated: bool,
    failed_size: i64,
    missed_size: i64,
    failed_articles: i32,
    is_par_file: bool,
    patch_eligible: bool,
    positional_rank: i32,
    positional_window: i32,
    steps_hash: u64,
    /// An earlier live repair already took this file on (it is not `patch_eligible` then).
    tried_before: bool,
}

/// True for a dead-volume status line (or the live repair's start line) already logged in the
/// last ten minutes: the live repair reruns as each volume arrives, and the same lines would
/// otherwise repeat every few seconds.
fn repeats_recent_dead_volume_line(key: i32, text: &[u8]) -> bool {
    const PREFIXES: [&[u8]; 6] = [
        b"Starting live stream repair",
        b"Leaving dead volume",
        b"Dead volumes in",
        b"Could not borrow dead volume",
        b"No byte-identical duplicate holds",
        b"Not borrowing dead volume",
    ];
    if !PREFIXES.iter().any(|p| text.starts_with(p)) {
        return false;
    }
    static SEEN: std::sync::Mutex<Vec<(i32, Vec<u8>, std::time::Instant)>> =
        std::sync::Mutex::new(Vec::new());
    let now = std::time::Instant::now();
    let window = std::time::Duration::from_secs(600);
    let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    seen.retain(|(_, _, at)| now.duration_since(*at) < window);
    if seen.iter().any(|(k, t, _)| *k == key && t == text) {
        return true;
    }
    if seen.len() < 512 {
        seen.push((key, text.to_vec(), now));
    }
    false
}

/// The files the par2 index in `dest_dir` describes, with their exact lengths: the smallest
/// `.par2` file there (the index, read for its descriptions only), none when there is none or
/// it cannot be read. Live, a queued split volume none of whose articles arrived yet takes
/// its exact size from it.
fn par2_file_lengths(dest_dir: &[u8]) -> Vec<(Vec<u8>, i64)> {
    // an index holds descriptions and checksums only: a larger file is a recovery volume
    const MAX_INDEX: u64 = 16 * 1024 * 1024;
    let Ok(entries) = std::fs::read_dir(crate::fsops::path(dest_dir)) else {
        return Vec::new();
    };
    let index = entries
        .filter_map(Result::ok)
        .filter(|e| {
            let name = e.file_name();
            let name = name.as_encoded_bytes();
            name.len() > 5 && name[name.len() - 5..].eq_ignore_ascii_case(b".par2")
        })
        .filter_map(|e| {
            let meta = e.metadata().ok()?;
            (meta.is_file() && meta.len() > 0 && meta.len() <= MAX_INDEX).then(|| (meta.len(), e.path()))
        })
        .min();
    let Some((_, path)) = index else {
        return Vec::new();
    };
    let Ok(set) = par_rs::packet::load_par2_file(&path, par_rs::packet::ScanOptions::METADATA) else {
        return Vec::new();
    };
    set.file_descs
        .values()
        .filter_map(|d| Some((d.local_name().into_bytes(), i64::try_from(d.file_length).ok()?)))
        .collect()
}

/// True when DirectUnpack is on: only direct unpack reads a rebuilt dead volume.
fn direct_unpack_on() -> bool {
    crate::options::active_options().is_some_and(|o| o.scalars().direct_unpack != 0)
}

/// Whether the live repair leaves dead volume `t` to the dead-volume borrow: `None` when `t`
/// is not a volume of which nothing arrived (par2 files included), else `Ok(())` to borrow it or
/// `Err(reason)` saying why not. The borrow plans `.partNN.rar` sets from a readable first
/// volume, and files direct unpack holds under a name that is not a RAR name (obfuscated ones).
/// The archive's own headers say whether it is stored and unencrypted, so a password set on the
/// download does not rule it out here.
fn dead_volume_decision(dest_dir: &[u8], t: &RepairTarget) -> Option<Result<(), &'static str>> {
    dead_volume_decision_with(dest_dir, t, direct_unpack_on())
}

fn dead_volume_decision_with(
    dest_dir: &[u8],
    t: &RepairTarget,
    direct_unpack: bool,
) -> Option<Result<(), &'static str>> {
    if t.is_par_file || !crate::streamrepair::nothing_arrived(t.decoded_file_size, &t.holes) {
        return None;
    }
    if !direct_unpack {
        return Some(Err("DirectUnpack is off"));
    }
    if let Some((_, n, _, _)) = crate::streamrepair::rar_part_number(&t.filename) {
        return Some(if n > 1 {
            Ok(())
        } else {
            Err("the first volume cannot be rebuilt")
        });
    }
    if crate::filetypes::is_rar_file(&t.filename) {
        return Some(Err("only .partNN.rar volumes can be rebuilt"));
    }
    let full = [
        dest_dir,
        &[crate::paths::PATH_SEPARATOR],
        t.filename.as_slice(),
    ]
    .concat();
    Some(if crate::postproc::direct_unpack_is_held_path(&full) {
        Ok(())
    } else {
        Err("direct unpack is not waiting on it")
    })
}

/// True when the live repair leaves `t` to the dead-volume borrow, see [`dead_volume_decision`].
fn borrowable_dead_volume(dest_dir: &[u8], t: &RepairTarget) -> bool {
    matches!(dead_volume_decision(dest_dir, t), Some(Ok(())))
}

/// Which targets the live repair leaves to the dead-volume borrow instead of recreating them
/// whole first: recreating fetches every article one by one (minutes, long enough for the queue
/// to fail over) and only works from a twin.
fn dead_volumes_to_borrow(dest_dir: &[u8], targets: &[RepairTarget]) -> Vec<bool> {
    targets
        .iter()
        .map(|t| borrowable_dead_volume(dest_dir, t))
        .collect()
}

/// Downloads whose stream repair after the download runs now, by NZB id (a
/// count: a job runs once, but a mark must never outlive its repair).
fn running_repairs() -> &'static Mutex<std::collections::BTreeMap<i32, u32>> {
    static RUNNING: std::sync::OnceLock<Mutex<std::collections::BTreeMap<i32, u32>>> =
        std::sync::OnceLock::new();
    RUNNING.get_or_init(|| Mutex::new(std::collections::BTreeMap::new()))
}

/// Whether the stream repair after the download of `nzb_id` runs now:
/// TwinCheck holds its sampling against that copy meanwhile.
pub(crate) fn stream_repair_running(nzb_id: i32) -> bool {
    running_repairs()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(&nzb_id)
}

/// Job parameter marking that the full par-check of a job was asked for only by a stream
/// repair that put borrowed bytes back (`resolve_completion_par_action`). A quick par-check
/// would trust the failed articles' checksums for them. Live PAR does not: each borrowed
/// write reaches it as a replaced range it reads back and verifies again
/// (`WriteContext::range_replaced`), so its verified cover still stands for such a job
/// (`prepost::live_par_cover`). Saved with the job, as `force_par_full` is, so a restart
/// keeps both.
pub(crate) const FULL_PAR_FOR_BORROW_PARAM: &[u8] = b"DupeParFullForBorrow";

fn note_full_par_check_for_borrow(nzb: NzbRef) {
    crate::qnzb::set_param(nzb, FULL_PAR_FOR_BORROW_PARAM, Some(b"yes"));
}

/// Whether the full par-check of `nzb` was asked for only by a stream repair's borrowed
/// bytes (see [`FULL_PAR_FOR_BORROW_PARAM`]).
pub(crate) fn full_par_check_only_for_borrow(nzb: NzbRef) -> bool {
    crate::qnzb::param(nzb, FULL_PAR_FOR_BORROW_PARAM).as_deref() == Some(b"yes")
}

/// Something else asked for a full par-check of `nzb` (a par-check requested again), or its
/// par damage was forgotten (the job went back to the queue): the borrow alone no longer
/// explains it. The mark otherwise leaves with the job.
pub(crate) fn forget_full_par_check_for_borrow(nzb: NzbRef) {
    crate::qnzb::set_param(nzb, FULL_PAR_FOR_BORROW_PARAM, None);
}

/// Marks the stream repair of a download running for as long as it lives
/// (also on unwind).
struct RunningRepair(i32);

impl RunningRepair {
    fn mark(nzb_id: i32) -> Self {
        *running_repairs()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(nzb_id)
            .or_insert(0) += 1;
        Self(nzb_id)
    }
}

impl Drop for RunningRepair {
    fn drop(&mut self) {
        let mut running = running_repairs().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = running.get_mut(&self.0) {
            *n -= 1;
            if *n == 0 {
                running.remove(&self.0);
            }
        }
    }
}

/// Marks a borrow of dead volumes of a download underway for as long as it lives, so the
/// queue does not fail over meanwhile; dropping it (also on unwind) clears the mark.
struct BorrowNote(Option<i32>);

impl BorrowNote {
    fn mark(nzb_id: Option<i32>) -> Self {
        if let Some(id) = nzb_id {
            crate::postproc::note_dead_volume_borrow(id, true);
        }
        Self(nzb_id)
    }
}

impl Drop for BorrowNote {
    fn drop(&mut self) {
        // A rebuilt volume handed to direct unpack keeps the borrow marked on its own.
        if let Some(id) = self.0.take() {
            crate::postproc::note_dead_volume_borrow(id, false);
        }
    }
}

impl RepairTarget {
    #[inline]
    fn needs_repair(&self) -> bool {
        !self.holes.is_empty() || self.decoded_file_size <= 0
    }
}

/// How a donor's answer reads in the race's log line ([`NzbgetRsStreamRepairCtrl::race_donors`]).
fn race_answer_text(answer: Option<&crate::donorrace::Answer>) -> String {
    use crate::donorrace::Hole;
    let Some(a) = answer else {
        return " no answer yet".to_string();
    };
    let secs = a.took.as_secs_f64();
    if a.dead == Some(true) {
        return format!(" none of {} sampled articles exists ({secs:.1} s)", a.sample_cnt);
    }
    match a.hole {
        Hole::Present => format!(" has an article over the holes ({secs:.1} s)"),
        Hole::NoKeys => format!(" answered ({secs:.1} s)"),
        Hole::Unknown => format!(" could not tell ({secs:.1} s)"),
        Hole::Absent => format!(" lost every article over the holes ({secs:.1} s)"),
    }
}

/// The dead-copy check's samples of a donor (message id, groups): interior articles only, of
/// its data files (its par2 files when it has no others), as header-only damage (a lost first
/// article of every volume) leaves what a donor lends intact.
fn dead_check_samples(donor_nzb: &DonorParsedNzb) -> Vec<(Vec<u8>, Vec<Vec<u8>>)> {
    let mut selected: Vec<&DonorParsedFile> = Vec::new();
    for pass in 0..2 {
        if !selected.is_empty() {
            break;
        }
        for df in &donor_nzb.files {
            if df.total_articles > 0 && (pass == 1 || !df.par_file) {
                selected.push(df);
            }
        }
    }
    let counts: Vec<usize> = selected.iter().map(|df| df.total_articles.max(0) as usize).collect();
    interior_sample_positions(&counts, SAMPLE_COUNT)
        .into_iter()
        .filter_map(|(f, idx)| {
            let df = selected[f];
            df.article_msg_ids.get(idx).map(|id| (id.clone(), (*df.groups).clone()))
        })
        .collect()
}

/// The message ids a donor is asked for over the holes of `targets`, at most
/// [`RACE_KEYS_PER_DONOR`]: for each patchable file with holes, its byte-identical
/// counterpart's articles over them (`streamrepair::byte_identical_counterpart`). A donor
/// with no such file is asked nothing here (it lends by another packing).
fn hole_keys(targets: &[RepairTarget], donor_nzb: &DonorParsedNzb) -> Vec<Vec<u8>> {
    let names: Vec<&[u8]> = donor_nzb.files.iter().map(|f| f.filename.as_slice()).collect();
    let is_par: Vec<u8> = donor_nzb.files.iter().map(|f| u8::from(f.par_file)).collect();
    let steps: Vec<u64> = donor_nzb.files.iter().map(|f| f.steps_hash).collect();
    let mut keys: Vec<Vec<u8>> = Vec::new();
    for t in targets {
        if keys.len() >= RACE_KEYS_PER_DONOR {
            break;
        }
        if !t.patch_eligible || t.decoded_file_size <= 0 || t.holes.is_empty() {
            continue;
        }
        let Some(ci) =
            crate::streamrepair::byte_identical_counterpart(&t.filename, t.steps_hash, &names, &is_par, &steps)
        else {
            continue;
        };
        let df = &donor_nzb.files[ci];
        let holes: Vec<(i64, i64)> = t.holes.iter().map(|h| (h.offset, h.size)).collect();
        for id in crate::donorrace::articles_over_holes(
            &df.article_sizes,
            &df.article_msg_ids,
            t.decoded_file_size,
            &holes,
            RACE_KEYS_PER_DONOR - keys.len(),
        ) {
            if !keys.contains(&id) {
                keys.push(id);
            }
        }
    }
    keys
}

#[derive(Clone, Debug)]
struct DonorSource {
    /// The donor's NZBID: unique for the life of the process, unlike its queued nzb file's
    /// name, which a later copy can reuse.
    id: i32,
    queued_filename: Vec<u8>,
    info_name: Vec<u8>,
    password: Vec<u8>,
    /// Labelled as not a twin of this download (see [`other_container`]): its volume files are
    /// never compared with this download's or copied over them.
    other_container: bool,
    /// Labelled as holding another video (see [`other_video_label`]): a check that matched in
    /// an earlier run never lets later runs lend it unchecked, and its compressed video is
    /// never restarted near the frontier (`restartlend`).
    other_video: bool,
    /// Its place in AGENTS.md's donor order ([`donor_tier`]).
    order: u8,
    /// A twin of the download (see [`donor_tier`]): the same-bytes pass treats it as proven.
    twin: bool,
    /// A fleet found its video compressed ([`CandSnap::unborrowable`]).
    unborrowable: bool,
    /// Articles of it are known missing ([`measured_damaged`]).
    damaged: bool,
    /// Its par2 fingerprint (`DupeFiles`): two donors with the same known one are twins of
    /// each other ([`files_relation`]), so a video match of one stands for the other.
    files_fp: Vec<u8>,
    /// Its band of the donor order ([`race_band`]): asking every donor at once never
    /// serves it before a donor of an earlier band.
    band: u8,
}

/// Whether a copy's labels say it holds the same video as the download: TwinCheck's `twin` or
/// `alt` (checked against the download itself), or a fleet intake that read the video inside
/// (`DupeVideo=same`). A packing kind alone (`borrowable*`) says nothing of the video, and a
/// fleet kind `twin` only says the copy is a twin of some member of its fleet, not of this
/// download; nor does `container`, `other`, a near twin, or no label say it. Such a copy comes
/// first in the donor order; whether a match carries over is [`other_video_label`]'s call.
fn same_video_label(_copy_kind: Option<&[u8]>, twin_label: Option<&[u8]>, video: Option<&[u8]>) -> bool {
    match twin_label.map(<[u8]>::trim_ascii) {
        Some(b"twin") | Some(b"alt") => true,
        Some(label) if !label.is_empty() => false,
        _ => video.map(<[u8]>::trim_ascii) == Some(b"same"),
    }
}

/// Whether a copy's labels say it holds another video than the download: TwinCheck's `other`
/// (the fleet intake read both videos and they differ) or the intake's `DupeVideo=different`.
///
/// Any other label lets a match carry over (failover-continue): the match is a check of the
/// copy's video bytes, reached through the one payload map, against the download's own bytes at
/// the same video offsets (a video of the download's exact size), and that check is the proof
/// that the copy holds the same video (AGENTS.md: other par2 checksums prove only another
/// container, never another video; user requirement F9: another container becomes a borrowable
/// alt once the video inside matches). So a copy labelled `container`, a near twin, a fleet kind alone
/// or no label lends the later dead volumes unchecked once a run of this download matched its
/// video; before such a match, every run's own check must match.
pub(crate) fn other_video_label(twin_label: Option<&[u8]>, video: Option<&[u8]>) -> bool {
    let trimmed = |v: Option<&[u8]>| v.map(|v| cstr::until_nul(v).trim_ascii().to_vec());
    trimmed(twin_label).as_deref() == Some(b"other")
        || trimmed(video).as_deref() == Some(crate::dupesearch_coord::VIDEO_DIFFERENT)
}

/// The payload size an earlier match of donor `donor_id`'s video with download `nzb_id`'s was
/// for (`postproc::dead_volume_donor_confirmed`), or of a twin of it among `donors` (id, par2
/// fingerprint, labelled another video): the same known par2 file list means the same bytes
/// (AGENTS.md: twins are proven by par2 file lists), so the match is of its video too.
fn known_same_video(nzb_id: i32, donor_id: i32, files_fp: &[u8], donors: &[(i32, Vec<u8>, bool)]) -> Option<i64> {
    crate::postproc::dead_volume_donor_confirmed(nzb_id, donor_id).or_else(|| {
        donors
            .iter()
            .filter(|(id, fp, other)| *id != donor_id && !*other && files_relation(files_fp, fp) == Some(true))
            .find_map(|(id, _, _)| crate::postproc::dead_volume_donor_confirmed(nzb_id, *id))
    })
}

/// Whether the damage of download `ns` projected over all its data still fits its par2
/// bytes, once enough of it was tried to project at all: `PROJECTION_SAMPLE` articles, or
/// half of a smaller download (`par_cannot_cover` projects only past the sample and takes an
/// earlier download as covered; for weighing a donor's map that unknown must not count as
/// covered).
fn par_projection_covers(ns: &crate::queuesubsys_host::NzbSnap) -> bool {
    let tried = i64::from(ns.current_success_articles) + i64::from(ns.current_failed_articles);
    let sample = i64::from(crate::dupefallback::PROJECTION_SAMPLE).min(i64::from(ns.total_articles.max(2)) / 2);
    if tried < sample.max(1) {
        return false;
    }
    let par_available = ns.par_size.saturating_sub(ns.par_current_failed_size);
    let data_failed = ns.current_failed_size.saturating_sub(ns.par_current_failed_size);
    let data_total = ns.size.saturating_sub(ns.par_size);
    let data_tried = ns
        .current_success_size
        .saturating_sub(ns.par_current_success_size)
        .saturating_add(data_failed);
    if data_failed <= 0 {
        return true;
    }
    if data_tried <= 0 || data_total <= 0 {
        return false;
    }
    let projected = i128::from(data_failed) * i128::from(data_total) / i128::from(data_tried);
    projected <= i128::from(par_available)
}

/// What two par2 fingerprints (`DupeFiles`, TwinCheck's) say of a copy: `Some(true)` when both
/// are known and equal (the same files: a twin), `Some(false)` when both are known and differ,
/// `None` when either is unknown (`lost`, `none` or missing). Only equality is used: a
/// fingerprint salvaged from part of a damaged par2 set can differ from a twin's whole one, so
/// a difference is left to TwinCheck's label (`DupeKind`).
fn files_relation(own: &[u8], other: &[u8]) -> Option<bool> {
    let known = |fp: &[u8]| !fp.is_empty() && fp != b"lost" && fp != b"none";
    (known(own) && known(other)).then(|| own == other)
}

/// AGENTS.md's donor order, lowest first: twins of the download (TwinCheck's `twin`, or the
/// same par2 file list), then copies labelled the same video that are not known compressed
/// (alts lending by range), then unlabelled ones that lend by range (a fleet twin or stored
/// packing, then stored with a known password), then ones of unknown packing, then compressed
/// ones, labelled or not (restarted or extracted whole).
fn donor_tier(twin: bool, same_video: bool, kind: crate::donorkind::DonorKind) -> u8 {
    use crate::donorkind::DonorKind;
    if twin {
        return 0;
    }
    match kind {
        DonorKind::Unborrowable => 5,
        _ if same_video => 1,
        DonorKind::Twin | DonorKind::Borrowable => 2,
        DonorKind::EncryptedBorrowable => 3,
        DonorKind::Unknown => 4,
    }
}

/// Where a donor of `order` ([`donor_tier`]) goes in a live pass, lowest first: one whose video
/// already failed this download's dead-volume check (`mismatch_seen`) behind every copy not yet
/// checked; the backup the download is kept on while its video is not verified (`kept`,
/// `queuecoord::unverified_keep_backup`) right behind the twins and the copies labelled the
/// same video (proven alts lend first), ahead of every other copy. The keep ends when nothing
/// is borrowed within its wait, so the pass must ask it before the copies that come after it
/// (soak r0042, r0045 and r0048: a pass spent the wait reading every volume header of copies
/// whose identity it could not confirm, never reached the backup, and the primary failed over
/// to fetch the movie again).
fn donor_rank(mismatch_seen: bool, order: u8, kept: bool) -> (bool, u8, bool) {
    (mismatch_seen, if kept { order.min(1) } else { order }, kept)
}

/// The band of the donor order ([`donor_rank`]) a donor stays in when every donor is asked at
/// once ([`NzbgetRsStreamRepairCtrl::race_donors`]): the ones that answered with the data are
/// served first only within a band. Twins ([`donor_tier`] 0) are a band of their own, first
/// (AGENTS.md: twins, then alts that lend by range, then alts extracted whole): an alt that
/// answered first waits for a twin still out only up to the race's grace
/// ([`crate::donorrace::settled`]) and is never served before it; a twin whose copy of the
/// holes is gone or got no answer still takes its same-bytes turn late
/// ([`crate::donorrace::ready_for_passes`]). The other copies that lend by range (copies
/// labelled the same video, stored and encrypted stored copies: tiers 1 to 3) up to the
/// kept backup form the next band; the range copies behind the kept backup come next (the keep ends when nothing is borrowed
/// within its wait, so nothing behind it goes first: soak r0042); then copies of an unknown
/// packing, then compressed ones (they lend only through a restart or a whole decompression,
/// bytes a range copy would not cost), then the ones whose video already failed this
/// download's dead-volume check (`deadvolumetwolenders`). `past_kept`: the kept backup came
/// earlier in donor order.
fn race_band(mismatch_seen: bool, order: u8, kept: bool, past_kept: bool) -> u8 {
    if mismatch_seen {
        5
    } else if order == 0 {
        0
    } else if kept {
        1
    } else if order >= 5 {
        4
    } else if order == 4 {
        3
    } else if past_kept {
        2
    } else {
        1
    }
}

/// A download in the queue or in history, by NZBID, and whether it is in history.
fn find_queued_or_history(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    dq_ptr: usize,
    nzb_id: i32,
) -> Option<(NzbRef, bool)> {
    let queued = host.queue_find_by_id(dq_ptr, nzb_id);
    if queued.is_some() {
        return Some((queued, false));
    }
    (0..host.history_len(dq_ptr)).find_map(|idx| {
        let h = host.history_at(dq_ptr, idx);
        (h.kind == crate::queuesubsys_host::HK_NZB
            && h.nzb().is_some()
            && host.nzb_snap(h.nzb(), false).id == nzb_id)
            .then(|| (h.nzb(), true))
    })
}

/// Leaves on donor `donor_id` the evidence that a live borrow of download `nzb_id` compared the
/// donor's video, read through the payload map, with the download's own bytes and found it the
/// same ([`crate::twin::LIVE_VIDEO_PARAM`]), and nudges TwinCheck, which labels the copy: one it
/// could only call another container (`container`) becomes an alt of that download while that
/// download is its primary, with the evidence named in the log (`twin::live_alt`; user
/// requirement F9). A copy labelled `other` gets no evidence (it holds another video; this
/// run's snapshot of it was older). Written once per pair, and only while no pack merge or
/// split ran since the run captured `generation` (merge and split bump it under the queue lock
/// when they clear such evidence: a cancelled helper reaped after one never writes it back).
fn note_live_video_match(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb_id: i32,
    donor_id: i32,
    generation: u64,
) {
    let evidence = crate::twin::live_video_value(nzb_id);
    let written = host.with_locked_queue(|dq_ptr| {
        if crate::postproc::dead_volume_confirmation_generation() != generation {
            return false;
        }
        let Some((donor, in_history)) = find_queued_or_history(host, dq_ptr, donor_id) else {
            return false;
        };
        let param = |name: &[u8]| {
            host.nzb_get_param(donor, name)
                .map(|v| cstr::until_nul(&v).trim_ascii().to_vec())
                .unwrap_or_default()
        };
        if param(crate::twin::LIVE_VIDEO_PARAM) == evidence
            || other_video_label(
                Some(&param(b"DupeKind")),
                Some(&param(crate::dupesearch_coord::VIDEO_PARAM)),
            )
        {
            return false;
        }
        host.nzb_set_param(donor, crate::twin::LIVE_VIDEO_PARAM, Some(&evidence));
        host.nzb_set_int(donor, crate::queuesubsys_host::NZB_INT_CHANGED, 1);
        if in_history {
            host.dq_history_changed(dq_ptr);
        }
        host.dq_save(dq_ptr);
        true
    });
    if written {
        crate::twin::nudge_and_wake_active();
    }
}

/// Takes back the evidence [`note_live_video_match`] left on donor `donor_id` for download
/// `nzb_id`: a later check compared its video in full and found it different. TwinCheck, nudged,
/// then labels the copy by its par2 lists again (`container`), never as an alt.
fn revoke_live_video_match(host: &crate::queuesubsys_host::QueueSubsysHost, nzb_id: i32, donor_id: i32) {
    let evidence = crate::twin::live_video_value(nzb_id);
    let cleared = host.with_locked_queue(|dq_ptr| {
        let Some((donor, in_history)) = find_queued_or_history(host, dq_ptr, donor_id) else {
            return false;
        };
        let held = host
            .nzb_get_param(donor, crate::twin::LIVE_VIDEO_PARAM)
            .is_some_and(|v| cstr::until_nul(&v).trim_ascii() == evidence.as_slice());
        if !held {
            return false;
        }
        host.nzb_set_param(donor, crate::twin::LIVE_VIDEO_PARAM, None);
        host.nzb_set_int(donor, crate::queuesubsys_host::NZB_INT_CHANGED, 1);
        if in_history {
            host.dq_history_changed(dq_ptr);
        }
        host.dq_save(dq_ptr);
        true
    });
    if cleared {
        crate::twin::nudge_and_wake_active();
    }
}

/// Whether TwinCheck's labels prove a copy's files differ from this download's: `container`
/// or `other` (their par2 lists differ), a near twin (`twin:N/M`), or `alt` unless its samples
/// found the same files cut into other article sizes (`DupeSampled=samefiles`). Container bytes
/// of such a copy never match this download's and are never compared (AGENTS.md, twins and
/// alts): the whole-file pass, which copies a donor file over a damaged file of about its size
/// once sampled bytes agree, leaves it out; only the payload map lends from it, by the bytes of
/// the video. Fleet kinds and intake verdicts alone do not prove it (a repost of the same files
/// in other article sizes carries `borrowable` too), so such copies keep the whole-file pass,
/// which samples before it copies anything.
fn other_container(twin_label: Option<&[u8]>, sampled: Option<&[u8]>) -> bool {
    match twin_label.map(<[u8]>::trim_ascii) {
        Some(b"container") | Some(b"other") => true,
        Some(label) if label.starts_with(b"twin:") => true,
        Some(b"alt") => sampled.map(<[u8]>::trim_ascii) != Some(b"samefiles"),
        _ => false,
    }
}

/// Whether the packing kinds a fleet worked out ([`crate::donorkind::KIND_PARAM`]) say a copy
/// and this download are posted differently: one stored as plain bytes (`borrowable`), the other
/// encrypted or compressed. A twin posts the very same files, so it is never one of them, and
/// the same-bytes pass, which compares container bytes, leaves such a copy out (soak r0001: two
/// compressed alts probed for each damaged volume of a stored download, 0.08x the movie). Only
/// a plain `borrowable` kind against another counts: an encrypted twin is `borrowable-encrypted`
/// or `unborrowable` as its nzb carries the password or not, a fleet's `twin` hides the packing,
/// and `unknown` says nothing.
fn packings_differ(own: crate::donorkind::DonorKind, other: crate::donorkind::DonorKind) -> bool {
    use crate::donorkind::DonorKind;
    let packed = |k: DonorKind| matches!(k, DonorKind::EncryptedBorrowable | DonorKind::Unborrowable);
    (own == DonorKind::Borrowable && packed(other)) || (packed(own) && other == DonorKind::Borrowable)
}

#[derive(Clone, Debug)]
struct HostOptions {
    timeout_sec: i32,
    allow_decompress_opt: bool,
    primary_connections: i32,
    /// Light connections kept on the primary servers (`crate::light_pool`): not
    /// there for the bulk fetch workers.
    light_connections: i32,
    par_check: i32,
    download_rate: i64,
    par_ignore_ext: Vec<u8>,
    /// What the download fetches instead if this pass stops early
    /// ([`watchdog_eval_tick`]): the whole copy once par2 has failed or cannot cover
    /// the damage, else 0 (the bytes still missing, as par2 recovery blocks).
    alternative_bytes: i64,
}

impl HostOptions {
    /// `workers`, but no more than the connections downloads and bulk fetches
    /// may use (`crate::light_pool::fit_workers`).
    fn fit_workers(&self, workers: i32) -> i32 {
        crate::light_pool::fit_workers(workers, self.primary_connections, self.light_connections)
    }
}

#[derive(Default)]
struct RunCounters {
    /// The pack merge/split generation when this run read its target and donors (under the
    /// queue lock): a match found by the run is recorded only while it is unchanged
    /// (`postproc::note_dead_volume_donor_confirmed_at`).
    confirmation_generation: u64,
    has_par_files: bool,
    /// [`TargetSnap::par_covers`]
    par_covers: bool,
    target_password: Vec<u8>,
    recovered_articles: i32,
    recovered_bytes: i64,
    recovered_holes: i32,
    recovered_failed_size: i64,
    recovered_failed_par_size: i64,
    holes_remain: bool,
    donor_dead: BTreeMap<Vec<u8>, bool>,
}

/// Bytes of duplicates' articles a download's stream repairs fetched from the network (the
/// payload maps, identity checks, same-bytes probes and borrows), as a decimal count. RPC's
/// `DownloadedSize` counts only the download's own articles; this is what it borrowed on top.
pub(crate) const BORROW_FETCHED_PARAM: &[u8] = b"DupeBorrowFetched";

/// Donor articles fetched one at a time, by message id: each repair wave builds its donor's
/// map again and reads every volume's first article for it (39 of them per wave in A2 on
/// 6790, about 27 MB a wave), so later waves take them from here. At most
/// `RECENT_SINGLES_MAX` articles and `RECENT_SINGLES_BYTES` in all; an article over a
/// sixteenth of that is not kept.
static RECENT_SINGLES: Mutex<std::collections::VecDeque<(Vec<u8>, FetchedDonorArticle)>> =
    Mutex::new(std::collections::VecDeque::new());
const RECENT_SINGLES_MAX: usize = 64;
const RECENT_SINGLES_BYTES: usize = 48 << 20;

/// Donor articles a borrow fetched in batches moments ago, kept apart from
/// [`RECENT_SINGLES`] (the archive headers every run's payload map reads) so a long borrow
/// does not push those out. An entry is dropped after [`RECENT_BATCHED_TTL`], checked whenever
/// a repair run plans a batch, keeps an article or ends, or a download leaves the queue: it
/// serves the check and run right after the one that fetched it.
static RECENT_BATCHED: Mutex<std::collections::VecDeque<(Vec<u8>, FetchedDonorArticle)>> =
    Mutex::new(std::collections::VecDeque::new());
static RECENT_BATCHED_AT: Mutex<std::collections::VecDeque<(Vec<u8>, std::time::Instant)>> =
    Mutex::new(std::collections::VecDeque::new());
const RECENT_BATCHED_TTL: std::time::Duration = std::time::Duration::from_secs(120);

/// Drops batched articles older than [`RECENT_BATCHED_TTL`].
pub(crate) fn expire_batched() {
    let mut at = RECENT_BATCHED_AT.lock().unwrap_or_else(|e| e.into_inner());
    let mut memo = RECENT_BATCHED.lock().unwrap_or_else(|e| e.into_inner());
    while at.front().is_some_and(|(_, t)| t.elapsed() > RECENT_BATCHED_TTL) {
        if let Some((id, _)) = at.pop_front() {
            memo.retain(|(m, _)| *m != id);
        }
    }
    // Entries the size bound pushed out of the memo have no business here either.
    at.retain(|(id, _)| memo.iter().any(|(m, _)| m == id));
}

fn recent_single(msg_id: &[u8]) -> Option<FetchedDonorArticle> {
    for memo in [&RECENT_SINGLES, &RECENT_BATCHED] {
        let g = memo.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, a)) = g.iter().find(|(id, _)| id == msg_id) {
            return Some(a.clone());
        }
    }
    None
}

/// An article already fetched: from the memos of recent articles, or else from the store of
/// donor articles fetched to map or sample a donor copy ([`crate::donorstore`], on disk, which
/// `owner`, the download repaired, now also owns). The flag is true when the store served it.
fn held_article(owner: i32, msg_id: &[u8]) -> Option<(FetchedDonorArticle, bool)> {
    if let Some(hit) = recent_single(msg_id) {
        return Some((hit, false));
    }
    let stored = crate::donorstore::get(owner, msg_id)?;
    Some((
        FetchedDonorArticle {
            success: true,
            offset: stored.offset,
            file_size: stored.file_size,
            data: stored.data,
            missing: false,
        },
        true,
    ))
}

/// Keeps a single fetch (archive headers and footers while the payload map is built, a
/// member's size) in memory and in the donor article store for `owner`: every later run of
/// the download maps its donor again and asks for the same articles.
fn keep_single(owner: i32, msg_id: &[u8], article: FetchedDonorArticle, filename: &[u8]) {
    if article.success {
        crate::donorstore::put_named(owner, msg_id, article.offset, article.file_size, &article.data, filename);
    }
    keep_in(&RECENT_SINGLES, msg_id, article);
}

fn keep_batched(msg_id: &[u8], article: FetchedDonorArticle) {
    // (see `keep_in`)
    expire_batched();
    if keep_in(&RECENT_BATCHED, msg_id, article) {
        let mut at = RECENT_BATCHED_AT.lock().unwrap_or_else(|e| e.into_inner());
        at.retain(|(id, _)| id.as_slice() != msg_id);
        at.push_back((msg_id.to_vec(), std::time::Instant::now()));
    }
}

/// Keeps `article` in `memo` (oldest out first, within its count and byte bounds); false when
/// it was not added (too big, or held already).
fn keep_in(
    memo: &Mutex<std::collections::VecDeque<(Vec<u8>, FetchedDonorArticle)>>,
    msg_id: &[u8],
    article: FetchedDonorArticle,
) -> bool {
    if article.data.len() > RECENT_SINGLES_BYTES / 16 {
        return false;
    }
    let mut g = memo.lock().unwrap_or_else(|e| e.into_inner());
    if g.iter().any(|(id, _)| id == msg_id) {
        return false;
    }
    let mut held: usize = g.iter().map(|(_, a)| a.data.len()).sum();
    while !g.is_empty()
        && (g.len() >= RECENT_SINGLES_MAX || held + article.data.len() > RECENT_SINGLES_BYTES)
    {
        if let Some((_, old)) = g.pop_front() {
            held -= old.data.len();
        }
    }
    g.push_back((msg_id.to_vec(), article));
    true
}

/// A donor article to fetch: its message-id, its groups, and whether it is the first or last
/// article of its volume (the ones a payload map reads: kept in the donor article store too).
type PrefetchId = (Vec<u8>, Arc<Vec<Vec<u8>>>, bool);

/// Whether the donor being read gives way to the next one: it recovered nothing for a whole
/// `DupeStreamTimeout` (no progress, no fetch, no wait, nothing materializing) and another
/// donor follows it. The watchdog then lets the donor loop move on instead of stopping the
/// pass: each donor has its own wait, the pass's run cap still bounds them all.
fn donor_gives_way(active: bool, since_last_progress_sec: i64, timeout_sec: i32, more_donors: bool) -> bool {
    !active && more_donors && since_last_progress_sec >= i64::from(timeout_sec)
}

/// True when part `pi` of a volume of `parts` articles is its first or last (see [`PrefetchId`]).
fn is_edge_part(pi: usize, parts: usize) -> bool {
    pi == 0 || pi + 1 == parts
}

/// One article of an open prefetch batch, in delivery order: already held (fetched by an
/// earlier repair run or check moments ago, so never fetched again), or still to come from
/// the batch fetcher under this message-id.
enum PrefetchSlot {
    /// Held already; true when the donor article store served it (not the memos).
    Held(FetchedDonorArticle, bool),
    /// To come from the batch fetcher; true for a volume's first or last article.
    Fetching(Vec<u8>, bool),
}

/// The batch to fetch for `ids` (in delivery order) and the delivery plan: articles
/// [`RECENT_SINGLES`] holds are served from it instead of the network. A borrow run, the
/// identity check before it and the next run often want the same donor articles (the one
/// straddling a dead volume's edge, a probe window); each is fetched once.
fn plan_prefetch(
    owner: i32,
    ids: Vec<PrefetchId>,
) -> (Vec<BatchRequest>, std::collections::VecDeque<PrefetchSlot>) {
    expire_batched();
    let mut requests = Vec::with_capacity(ids.len());
    let mut plan = std::collections::VecDeque::with_capacity(ids.len());
    for (message_id, groups, edge) in ids {
        match held_article(owner, &message_id) {
            Some((hit, stored)) => plan.push_back(PrefetchSlot::Held(hit, stored)),
            None => {
                plan.push_back(PrefetchSlot::Fetching(message_id.clone(), edge));
                requests.push(BatchRequest { message_id, groups, edge });
            }
        }
    }
    (requests, plan)
}

#[derive(Default)]
struct PrefetchReadyState {
    held: std::collections::VecDeque<(usize, FetchedDonorArticle, bool)>,
    req_to_plan: Vec<(usize, Vec<u8>, bool)>,
}

/// Fetches of one donor's borrow: how many went one at a time and how many in batches, and
/// how long the repair waited on them, so a slow borrow tells whether the network or the
/// repair itself held it up.
#[derive(Debug, Default)]
struct DonorFetchStats {
    singles: u32,
    batches: u32,
    batch_parts: u32,
    /// Batches that fetched the next holes of several volumes at once, and their articles.
    waves: u32,
    wave_parts: u32,
    largest: u32,
    bytes: u64,
    waited: std::time::Duration,
    /// Articles served from the memory of recent articles ([`RECENT_SINGLES`],
    /// [`RECENT_BATCHED`]) instead of the network: not in `singles` or `batch_parts`.
    from_memory: u32,
    /// Articles served from the donor article store ([`crate::donorstore`]): fetched by an
    /// earlier run, check or map of this process, so not fetched again.
    from_store: u32,
}

impl DonorFetchStats {
    fn count_batch(&mut self, parts: usize, wave: bool) {
        let parts = u32::try_from(parts).unwrap_or(u32::MAX);
        self.batches += 1;
        self.batch_parts = self.batch_parts.saturating_add(parts);
        self.largest = self.largest.max(parts);
        if wave {
            self.waves += 1;
            self.wave_parts = self.wave_parts.saturating_add(parts);
        }
    }
}

impl DonorFetchStats {
    fn line(&self, donor: &[u8], elapsed: std::time::Duration, workers: i32) -> Vec<u8> {
        let mut msg = b"Fetch cost of borrowing from ".to_vec();
        msg.extend_from_slice(donor);
        msg.extend_from_slice(
            format!(
                ": {:.1} MB in {:.1} s, waiting on the network {:.1} s; {} single fetch(es), {} batch(es) of {} article(s) ({} wave(s) of {} across volumes, largest {}), {} taken from memory, {} from the fetched-article store, {} worker(s)",
                self.bytes as f64 / 1_000_000.0,
                elapsed.as_secs_f64(),
                self.waited.as_secs_f64(),
                self.singles,
                self.batches,
                self.batch_parts,
                self.waves,
                self.wave_parts,
                self.largest,
                self.from_memory,
                self.from_store,
                workers,
            )
            .as_bytes(),
        );
        msg
    }
}

/// What a cross-packing credit of `bytes` adds to the watchdog's progress:
/// the part the pass's writes ([`CrossPackDonorEnv::note_patched`]) did not
/// already add as they happened. Takes the covered part off `uncredited`.
fn credit_after_patched(uncredited: &AtomicI64, bytes: i64) -> i64 {
    let bytes = bytes.max(0);
    let mut u = uncredited.load(Ordering::SeqCst);
    loop {
        let covered = u.clamp(0, bytes);
        match uncredited.compare_exchange_weak(u, u.max(0) - covered, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return bytes - covered,
            Err(now) => u = now,
        }
    }
}

pub struct NzbgetRsStreamRepairCtrl {
    live_mode: bool,
    /// Keys the repeated-line filter, so one job's lines never hide another's.
    nzb_id: i32,
    /// Set once a live repair borrows a dead volume: its fetches then run in parallel.
    parallel_live_fetch: AtomicBool,
    /// The live pass that is borrowing: the dead volumes it took on, and when the queue was
    /// last asked for new ones (see `yield_for_new_dead`).
    pass_dead: Mutex<PassDead>,
    /// Raised when a volume went dead while a live pass borrows: the pass stops so the next
    /// one hands every dead volume to direct unpack at once.
    yielding: AtomicBool,
    /// Set while the cross-pack session borrows one dead volume: a yield waits until that
    /// volume is in, so its borrow is handed over whole instead of restarting from zero.
    finishing_volume: AtomicBool,
    /// Dead volumes whose whole-file recreation a yielded pass skipped: a later pass still owes
    /// it, though the queue now marks them tried.
    recreate_owed: Mutex<std::collections::BTreeSet<Vec<u8>>>,
    /// What borrowing from the current donor cost in fetches, logged after each donor.
    fetch_stats: Mutex<DonorFetchStats>,
    /// Donor bytes this run fetched from the network (every donor, the same-bytes probes
    /// included), not yet added to the download's [`BORROW_FETCHED_PARAM`].
    borrow_fetched: Arc<AtomicU64>,
    /// Reads of a donor volume's first or last article (where its archive headers lie), single
    /// or batched, answered as gone from every server: the donor is answering, which the
    /// stream-repair watchdog counts as activity (soak r0038: a donor whose every volume lost its
    /// first article spent the pass on 430 replies while its payload map was built, the pass
    /// stopped as "nothing recovered" and the copies behind it in donor order were never asked).
    /// A lost middle article does not count: a donor whose payload is gone still stops the pass.
    map_reads_answered: Arc<AtomicU64>,
    /// Each donor's own time budget: a donor started (counted, so the watchdog's "nothing
    /// recovered" wait starts over for it), whether another donor follows it in this run
    /// (in this loop, or `donors_follow`: a later pass of the run asks more), and the
    /// watchdog's word that it recovered nothing for a whole wait, so the loop moves on to
    /// the next donor instead of the whole pass stopping (soak r0075p, r0078p, r0104).
    donor_turns: Arc<AtomicU64>,
    more_donors: Arc<AtomicBool>,
    donors_follow: AtomicBool,
    skip_donor: Arc<AtomicBool>,
    turn_donor: Mutex<Vec<u8>>,
    /// Fetch workers a live repair takes once the download has nothing left to fetch (0 until
    /// a live repair runs), and when the queue was last asked (see `widen_when_drained`).
    drained_workers: AtomicI32,
    drain_checked: Mutex<Option<std::time::Instant>>,
    tls_enabled: bool,
    debug_enabled: bool,
    fetcher: ArticleFetcher,
    batch_fetcher: BatchFetcherPool,
    /// The delivery order of the open prefetch batch: an article another run of this process
    /// fetched a moment ago is served from [`RECENT_SINGLES`] in its place; the others come
    /// from `batch_fetcher`, in order, and are kept there too (see [`PrefetchSlot`]).
    prefetch_plan: Mutex<std::collections::VecDeque<PrefetchSlot>>,
    prefetch_ready: Mutex<PrefetchReadyState>,
    timed_out: Arc<AtomicBool>,
    external_stop: AtomicBool,
    stop_lock: Mutex<()>,
    progress_bytes: Arc<AtomicI64>,
    /// Bytes a cross-packing pass wrote into the download that its credit
    /// ([`CrossPackDonorEnv::add_recovered`], given when the donor's pass
    /// ends) has not covered yet: they moved `progress_bytes` as they were
    /// written, so the credit adds only what they did not.
    patched_uncredited: AtomicI64,
    checking_donor: Arc<AtomicI32>,
    materializing: Arc<AtomicI32>,
    /// The donor download the cross-packing pass reads now (0: none): articles fetched from
    /// it are kept in the donor article store for it too, so it does not fetch them again
    /// once it downloads itself (soak r0045: a twin released after it lent refetched 27 MB).
    lending: AtomicI32,
    /// Files of sets whose 7-Zip headers lie in a volume still downloading, as the last live
    /// cross-packing pass left them: taken on again by a later live pass, which can map them
    /// once the headers are back (soak c11).
    headers_wait: Mutex<Vec<i32>>,
    waiting_for_connection: Arc<AtomicI32>,
    slow_reason: Arc<Mutex<Vec<u8>>>,
    watchdog_pair: Arc<(Mutex<bool>, Condvar)>,
    /// The run's donors asked at once ([`crate::donorrace`]), with their queued nzb files'
    /// names in the race's order: a donor's dead check is taken from it.
    donor_race: Mutex<Option<(Arc<crate::donorrace::Race>, Vec<Vec<u8>>)>>,
    /// Late donor IDs carried from a 30s `RACE_MEMO` hit when no active `Race` ran this pass.
    cached_late_ids: Mutex<std::collections::BTreeSet<i32>>,
    /// Donor nzb files this run parsed, by queued file name: the race and the passes read
    /// each once.
    parsed_donors: Mutex<BTreeMap<Vec<u8>, Option<Arc<DonorParsedNzb>>>>,
}

impl Drop for NzbgetRsStreamRepairCtrl {
    fn drop(&mut self) {
        self.end_donor_race();
        // One repair run is over. The next run of the download (seconds later, a new controller)
        // still wants what this one fetched, so only articles past their time go.
        expire_batched();
    }
}

impl NzbgetRsStreamRepairCtrl {
    /// Stores the planned prefetch slots and initializes out-of-order ready mappings.
    fn set_prefetch_plan(&self, plan: std::collections::VecDeque<PrefetchSlot>) {
        // Also populate out-of-order ready map for `next_planned_article_ready`.
        let mut ready = self.prefetch_ready.lock().unwrap_or_else(|e| e.into_inner());
        ready.held.clear();
        ready.req_to_plan.clear();
        for (plan_idx, slot) in plan.iter().enumerate() {
            match slot {
                PrefetchSlot::Held(hit, stored) => {
                    ready.held.push_back((plan_idx, hit.clone(), *stored));
                }
                PrefetchSlot::Fetching(id, edge) => {
                    ready.req_to_plan.push((plan_idx, id.clone(), *edge));
                }
            }
        }
        drop(ready);
        *self.prefetch_plan.lock().unwrap_or_else(|e| e.into_inner()) = plan;
    }

    fn record_fetched_article(
        &self,
        message_id: Option<Vec<u8>>,
        edge: bool,
        mut fetched: crate::nntp::BatchFetchedArticle,
    ) -> FetchedDonorArticle {
        let filename = std::mem::take(&mut fetched.filename);
        self.fetch_stats.lock().unwrap_or_else(|e| e.into_inner()).bytes += fetched.data.len() as u64;
        let missing = !fetched.success
            && !fetched.transient
            && message_id.as_deref().is_some_and(crate::articlefetcher::known_missing_everywhere);
        if missing && edge {
            self.map_reads_answered.fetch_add(1, Ordering::SeqCst);
        }
        let article = FetchedDonorArticle {
            success: fetched.success,
            offset: fetched.offset,
            file_size: fetched.file_size,
            data: fetched.data,
            missing,
        };
        if let (true, Some(id)) = (article.success, message_id) {
            if edge {
                crate::donorstore::put_named(
                    self.nzb_id,
                    &id,
                    article.offset,
                    article.file_size,
                    &article.data,
                    &filename,
                );
                crate::donorstore::also_owned_by(self.lending.load(Ordering::SeqCst), &id);
            }
            keep_batched(&id, article.clone());
        }
        article
    }

    fn next_planned_article_ready(&self) -> Option<(usize, FetchedDonorArticle)> {
        if let Some((plan_idx, hit, stored)) = self
            .prefetch_ready
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .held
            .pop_front()
        {
            let mut st = self.fetch_stats.lock().unwrap_or_else(|e| e.into_inner());
            if stored {
                st.from_store += 1;
            } else {
                st.from_memory += 1;
            }
            return Some((plan_idx, hit));
        }
        let (req_idx, fetched) = self.batch_fetcher.next_ready()?;
        let (plan_idx, msg_id, edge) = self
            .prefetch_ready
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .req_to_plan
            .get(req_idx)
            .cloned()
            .map(|(p, id, e)| (p, Some(id), e))
            .unwrap_or((req_idx, None, false));
        let article = self.record_fetched_article(msg_id, edge, fetched);
        Some((plan_idx, article))
    }

    fn next_planned_article(&self) -> Option<FetchedDonorArticle> {
        let slot = self.prefetch_plan.lock().unwrap_or_else(|e| e.into_inner()).pop_front();
        let (message_id, edge) = match slot {
            Some(PrefetchSlot::Held(hit, stored)) => {
                let mut st = self.fetch_stats.lock().unwrap_or_else(|e| e.into_inner());
                if stored {
                    st.from_store += 1;
                } else {
                    st.from_memory += 1;
                }
                return Some(hit);
            }
            Some(PrefetchSlot::Fetching(id, edge)) => (Some(id), edge),
            None => (None, false),
        };
        let mut fetched = self.batch_fetcher.next()?;
        let filename = std::mem::take(&mut fetched.filename);
        self.fetch_stats.lock().unwrap_or_else(|e| e.into_inner()).bytes += fetched.data.len() as u64;
        let missing = !fetched.success
            && !fetched.transient
            && message_id.as_deref().is_some_and(crate::articlefetcher::known_missing_everywhere);
        if missing && edge {
            self.map_reads_answered.fetch_add(1, Ordering::SeqCst);
        }
        let article = FetchedDonorArticle {
            success: fetched.success,
            offset: fetched.offset,
            file_size: fetched.file_size,
            data: fetched.data,
            missing,
        };
        if let (true, Some(id)) = (article.success, message_id) {
            if edge {
                // a volume's first or last article: the next run's payload map reads it
                crate::donorstore::put_named(
                    self.nzb_id,
                    &id,
                    article.offset,
                    article.file_size,
                    &article.data,
                    &filename,
                );
                crate::donorstore::also_owned_by(self.lending.load(Ordering::SeqCst), &id);
            }
            keep_batched(&id, article.clone());
        }
        Some(article)
    }

    pub fn new(
        live_mode: bool,
        nzb_id: i32,
        nntp_host: &'static dyn NntpHost,
        tls_enabled: bool,
        debug_enabled: bool,
    ) -> Self {
        Self {
            live_mode,
            nzb_id,
            parallel_live_fetch: AtomicBool::new(false),
            pass_dead: Mutex::new(PassDead::default()),
            yielding: AtomicBool::new(false),
            finishing_volume: AtomicBool::new(false),
            recreate_owed: Mutex::new(Default::default()),
            fetch_stats: Mutex::new(DonorFetchStats::default()),
            borrow_fetched: Arc::new(AtomicU64::new(0)),
            map_reads_answered: Arc::new(AtomicU64::new(0)),
            donor_turns: Arc::new(AtomicU64::new(0)),
            more_donors: Arc::new(AtomicBool::new(false)),
            skip_donor: Arc::new(AtomicBool::new(false)),
            donors_follow: AtomicBool::new(false),
            turn_donor: Mutex::new(Vec::new()),
            drained_workers: AtomicI32::new(0),
            drain_checked: Mutex::new(None),
            tls_enabled,
            debug_enabled,
            // single reads (archive headers and footers while the payload map
            // is built, one article at a time) take light connections at Next
            // priority; the batch fetchers that borrow in bulk stay on the main pool
            fetcher: ArticleFetcher::new(nntp_host.repair_light_host().unwrap_or(nntp_host)),
            batch_fetcher: BatchFetcherPool::new(nntp_host),
            prefetch_plan: Mutex::new(std::collections::VecDeque::new()),
            prefetch_ready: Mutex::new(PrefetchReadyState::default()),
            timed_out: Arc::new(AtomicBool::new(false)),
            external_stop: AtomicBool::new(false),
            stop_lock: Mutex::new(()),
            progress_bytes: Arc::new(AtomicI64::new(0)),
            patched_uncredited: AtomicI64::new(0),
            checking_donor: Arc::new(AtomicI32::new(0)),
            materializing: Arc::new(AtomicI32::new(0)),
            lending: AtomicI32::new(0),
            headers_wait: Mutex::new(Vec::new()),
            waiting_for_connection: Arc::new(AtomicI32::new(0)),
            slow_reason: Arc::new(Mutex::new(Vec::new())),
            watchdog_pair: Arc::new((Mutex::new(false), Condvar::new())),
            donor_race: Mutex::new(None),
            cached_late_ids: Mutex::new(std::collections::BTreeSet::new()),
            parsed_donors: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn stop(&self) {
        let _guard = self.stop_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.external_stop.store(true, Ordering::SeqCst);
        self.batch_fetcher.stop();
        self.fetcher.stop();
    }

    pub(crate) fn stop_for_timeout(&self) {
        let _guard = self.stop_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.batch_fetcher.stop();
        self.fetcher.stop();
    }

    fn host_is_stopped(&self, q: JobQueue<'_>) -> bool {
        q.is_stopped()
    }

    fn interrupted(&self, q: JobQueue<'_>) -> bool {
        self.external_stop.load(Ordering::SeqCst)
            || (self.host_is_stopped(q) && !self.timed_out.load(Ordering::SeqCst))
    }

    /// Adds a message to the job's download: the queued one with this job's id in live
    /// mode (under the queue lock), else the post job's.
    fn print_message(&self, q: JobQueue<'_>, kind: MessageKind, text: &[u8]) {
        if self.live_mode && repeats_recent_dead_volume_line(self.nzb_id, text) {
            return;
        }
        let text = cstr::until_nul(text);
        let host = q.host;
        if self.live_mode {
            host.with_locked_queue(|dq| {
                let nzb = host.queue_find_by_id(dq, q.nzb_id());
                if nzb.is_some() {
                    host.nzb_add_message(nzb, kind as i32, text);
                }
            });
        } else if q.post_ptr().is_some() {
            let nzb = host.post_snap(q.post_ptr()).nzb_ptr;
            if nzb.is_some() {
                host.nzb_add_message(nzb, kind as i32, text);
            }
        }
    }

    /// The id of the download this repair works on.
    fn target_nzb_id(&self, q: JobQueue<'_>) -> Option<i32> {
        if self.live_mode {
            return Some(q.nzb_id());
        }
        let post_ptr = q.post_ptr();
        if post_ptr.is_none() {
            return None;
        }
        q.host.with_locked_queue(|_| {
            let nzb = q.host.post_snap(post_ptr).nzb_ptr;
            (!nzb.is_none()).then(|| q.host.nzb_snap(nzb, false).id)
        })
    }

    /// Writes to the global log.
    fn global_log(&self, q: JobQueue<'_>, kind: MessageKind, text: &[u8]) {
        q.host.log(kind as i32, cstr::until_nul(text));
    }

    fn set_post_progress(&self, q: JobQueue<'_>, label: &[u8], stage_progress: i32) {
        use crate::queuesubsys_host::POST_INT_STAGE_PROGRESS;
        let post_ptr = q.post_ptr();
        if post_ptr.is_none() {
            return;
        }
        let label = cstr::until_nul(label);
        q.host.with_locked_queue(|_| {
            q.host.post_set_progress_label(post_ptr, label);
            q.host.post_set_int(post_ptr, POST_INT_STAGE_PROGRESS, stage_progress);
        });
    }

    /// The target download, read under the queue lock (`dq_ptr`); `None` when it is gone or,
    /// in live mode, this thread no longer holds it. `set_init_label` sets the post job's
    /// first progress label.
    fn inspect_target(
        &self,
        q: JobQueue<'_>,
        dq_ptr: usize,
        set_init_label: bool,
    ) -> Option<TargetSnap> {
        let host = q.host;
        let nzb = if self.live_mode {
            let n = host.queue_find_by_id(dq_ptr, q.nzb_id());
            if n.is_none() || host.nzb_snap(n, false).live_repair_thread_ptr != q.thread_ptr() {
                return None;
            }
            n
        } else {
            let post_ptr = q.post_ptr();
            if post_ptr.is_none() {
                return None;
            }
            let n = host.post_snap(post_ptr).nzb_ptr;
            if n.is_none() {
                return None;
            }
            if set_init_label {
                host.post_set_progress_label(post_ptr, b"Repairing files from duplicates");
            }
            n
        };
        let ns = host.nzb_snap(nzb, false);
        Some(TargetSnap {
            nzb_ptr: nzb,
            has_par_files: ns.par_size > 0,
            par_covers: ns.par_size > 0
                && host.opts().par_check != crate::queuesubsys_host::PC_MANUAL
                && !crate::dupefallback::par_cannot_cover_snap(&ns, true)
                && par_projection_covers(&ns)
                // recovery volumes still listed by name (an index alone covers nothing)
                && crate::fleethold::par_recovery_of(
                    (0..host.nzb_file_len(nzb))
                        .map(|i| host.file_snap(host.nzb_file_at(nzb, i)).filename)
                        .collect::<Vec<_>>()
                        .iter()
                        .map(Vec::as_slice),
                ) == Some(true),
            completed_count: host.nzb_completed_files_len(nzb),
            job_count: host.nzb_stream_repair_jobs_len(nzb),
            queue_count: host.queue_len(dq_ptr),
            history_count: host.history_len(dq_ptr),
            full_hash: i64::from(ns.full_content_hash),
            name: cstr::until_nul(&ns.name).to_vec(),
            dest_dir: cstr::until_nul(&ns.dest_dir).to_vec(),
            dupe_key: cstr::until_nul(&ns.dupe_key).to_vec(),
            password: host
                .nzb_get_param(nzb, b"*Unpack:Password")
                .map(|p| cstr::until_nul(&p).to_vec()),
        })
    }

    /// Id, par flag and name of the completed file at `idx` of `nzb`.
    fn completed_file(q: JobQueue<'_>, nzb: NzbRef, idx: usize) -> (i32, bool, Vec<u8>) {
        let cf = q.host.nzb_completed_file_at(nzb, idx);
        (cf.id, cf.par_file, cstr::until_nul(&cf.filename).to_vec())
    }

    /// The stream-repair job at `idx` of `nzb`.
    fn repair_job(
        q: JobQueue<'_>,
        nzb: NzbRef,
        idx: usize,
    ) -> crate::queuesubsys_host::StreamRepairJobDetailSnap {
        let mut jd = q.host.nzb_stream_repair_job_detail(nzb, idx);
        jd.filename = cstr::until_nul(&jd.filename).to_vec();
        jd
    }

    /// A queued (`from_history` false) or history download at `idx` that may donate, `None`
    /// when it is no plain download.
    fn candidate(
        q: JobQueue<'_>,
        dq_ptr: usize,
        from_history: bool,
        idx: usize,
    ) -> Option<(NzbRef, CandSnap)> {
        use crate::queuesubsys_host::{HK_NZB, NK_NZB};
        let host = q.host;
        let cand = if from_history {
            let h = host.history_at(dq_ptr, idx);
            if h.kind != HK_NZB || h.nzb().is_none() {
                return None;
            }
            h.nzb()
        } else {
            let c = host.queue_at(dq_ptr, idx);
            if c.is_none() || host.nzb_snap(c, false).kind != NK_NZB {
                return None;
            }
            c
        };
        let cs = host.nzb_snap(cand, false);
        Some((
            cand,
            CandSnap {
                id: cs.id,
                dupe_score: cs.dupe_score,
                dupe_mode: cs.dupe_mode,
                full_hash: i64::from(cs.full_content_hash),
                name: cstr::until_nul(&cs.name).to_vec(),
                dupe_key: cstr::until_nul(&cs.dupe_key).to_vec(),
                queued_filename: cstr::until_nul(&cs.queued_filename).to_vec(),
                password: host
                    .nzb_get_param(cand, b"*Unpack:Password")
                    .map_or_else(Vec::new, |p| cstr::until_nul(&p).to_vec()),
                other_container: other_container(
                    host.nzb_get_param(cand, b"DupeKind").as_deref(),
                    host.nzb_get_param(cand, b"DupeSampled").as_deref(),
                ),
                same_video_label: same_video_label(
                    host.nzb_get_param(cand, crate::donorkind::KIND_PARAM).as_deref(),
                    host.nzb_get_param(cand, b"DupeKind").as_deref(),
                    host.nzb_get_param(cand, crate::dupesearch_coord::VIDEO_PARAM).as_deref(),
                ),
                other_video: other_video_label(
                    host.nzb_get_param(cand, b"DupeKind").as_deref(),
                    host.nzb_get_param(cand, crate::dupesearch_coord::VIDEO_PARAM).as_deref(),
                ),
                unborrowable: crate::donorkind::DonorKind::from_param(
                    host.nzb_get_param(cand, crate::donorkind::KIND_PARAM).as_deref(),
                ) == crate::donorkind::DonorKind::Unborrowable,
                damaged: measured_damaged(
                    host.nzb_get_param(cand, crate::dupesearch_coord::ALIVE_PARAM).as_deref(),
                    host.nzb_get_param(cand, crate::dupesearch_coord::ALIVE_SAMPLE_PARAM).as_deref(),
                ),
                twin_label: host
                    .nzb_get_param(cand, b"DupeKind")
                    .is_some_and(|k| cstr::until_nul(&k).trim_ascii() == b"twin"),
                files_fp: host
                    .nzb_get_param(cand, b"DupeFiles")
                    .map_or_else(Vec::new, |p| cstr::until_nul(&p).trim_ascii().to_vec()),
                kind: crate::donorkind::DonorKind::from_param(
                    host.nzb_get_param(cand, crate::donorkind::KIND_PARAM).as_deref(),
                ),
            },
        ))
    }

    /// Sets a job's hole list and, when `new_decoded_size >= 0`, its decoded size.
    fn update_job_holes(
        q: JobQueue<'_>,
        nzb: NzbRef,
        idx: usize,
        new_decoded_size: i64,
        holes: &[NzbgetRsByteRange],
    ) {
        q.host
            .nzb_stream_repair_update_job_holes(nzb, idx, new_decoded_size, holes);
    }

    fn query_host_options(
        &self,
        ) -> HostOptions {
        let opts = crate::options::active_options();
        let primary_connections = crate::net::active_server_pool().map_or(0, |p| unsafe {
            crate::net::nzbget_rs_serverpool_ctl(Arc::as_ptr(&p), 6, 0, 0, 0, 0) as i32
        });
        let light_connections =
            crate::net::active_server_pool().map_or(0, |p| p.primary_light_connections());
        let download_rate = crate::statmeter::active_statmeter().map_or(0, |sm| {
            let (_up, dn_sec, all_bytes, _sb) = sm.total_stat_snapshot();
            if dn_sec > 0 {
                all_bytes / i64::from(dn_sec)
            } else {
                0
            }
        });
        HostOptions {
            timeout_sec: opts
                .as_deref()
                .map_or(0, |o| o.scalars().dupe_stream_timeout),
            allow_decompress_opt: opts
                .as_deref()
                .is_some_and(|o| o.scalars().dupe_stream_decompress != 0),
            primary_connections,
            light_connections,
            par_check: opts.as_deref().map_or(0, |o| o.scalars().par_check),
            download_rate,
            par_ignore_ext: opts
                .as_deref()
                .map_or_else(Vec::new, |o| o.str_bytes(OptStr::ParIgnoreExt).to_vec()),
            alternative_bytes: 0,
        }
    }

    fn collect_targets_and_donors(
        &self,
        q: JobQueue<'_>,
        dq_ptr: usize,
        set_init_label: bool,
        mark_live_attempted: bool,
        counters: &mut RunCounters,
    ) -> Option<(
        Vec<u8>,
        Vec<u8>,
        Vec<RepairTarget>,
        Vec<DonorSource>,
        Vec<Vec<u8>>,
    )> {
        // Merge and split bump it under the queue lock, held here: one after this read
        // changes the files this run reads (Codex 4707781630, review of 1b66a7f5).
        counters.confirmation_generation = crate::postproc::dead_volume_confirmation_generation();
        let target = self.inspect_target(q, dq_ptr, set_init_label)?;
        let nzb_ptr = target.nzb_ptr;
        let own_nzb_ptr = nzb_ptr;
        counters.has_par_files = target.has_par_files;
        counters.par_covers = target.par_covers;
        let completed_count = target.completed_count;
        let job_count = target.job_count;
        let queue_count = target.queue_count;
        let history_count = target.history_count;
        let own_full_hash = target.full_hash;
        let nzb_name = target.name;
        let dest_dir = target.dest_dir;
        let own_dupe_key = target.dupe_key;
        if let Some(password) = target.password {
            counters.target_password = password;
        }

        let mut completed_files: Vec<(i32, bool, Vec<u8>)> = Vec::with_capacity(completed_count);
        let mut member_names: Vec<Vec<u8>> = Vec::with_capacity(completed_count);
        for idx in 0..completed_count {
            let (cf_id, cf_par, fname) = Self::completed_file(q, nzb_ptr, idx);
            member_names.push(fname.clone());
            completed_files.push((cf_id, cf_par, fname));
        }

        let mut job_file_ids: Vec<i32> = Vec::with_capacity(job_count);
        let mut targets: Vec<RepairTarget> = Vec::new();
        for idx in 0..job_count {
            let jd = Self::repair_job(q, nzb_ptr, idx);
            let file_id = jd.file_id;
            job_file_ids.push(file_id);
            let failed_articles = jd.failed_articles;
            let mut is_par_file = jd.par_file;
            let decoded_file_size = jd.decoded_file_size;
            let failed_size = jd.failed_size;
            let missed_size = jd.missed_size;
            let steps_hash = jd.steps_hash;
            let live_attempted = jd.live_attempted;
            let mut filename = jd.filename;
            if is_par2_job_or_file(is_par_file, &filename) {
                continue;
            }
            let holes = jd.holes;
            for (cf_id, cf_par, cf_name) in &completed_files {
                if *cf_id == file_id {
                    filename = cf_name.clone();
                    is_par_file = is_par_file || *cf_par;
                    break;
                }
            }
            if is_par2_job_or_file(is_par_file, &filename) {
                continue;
            }
            let initial_hole_bytes = total_size(&holes);
            targets.push(RepairTarget {
                file_id,
                filename,
                decoded_file_size,
                holes,
                initial_hole_bytes,
                encoded_size: failed_size.saturating_add(missed_size),
                article_count: failed_articles,
                recreated: false,
                failed_size,
                missed_size,
                failed_articles,
                is_par_file,
                patch_eligible: true,
                tried_before: live_attempted,
                positional_rank: -1,
                positional_window: 0,
                steps_hash,
            });
        }

        struct CandRow {
            dupe_score: i32,
            id: i32,
            full_hash: i64,
            queued_filename: Vec<u8>,
            info_name: Vec<u8>,
            password: Vec<u8>,
            other_container: bool,
            same_video_label: bool,
            other_video: bool,
            unborrowable: bool,
            damaged: bool,
            twin: bool,
            kind: crate::donorkind::DonorKind,
            files_fp: Vec<u8>,
        }
        let own_files_fp = q
            .host
            .nzb_get_param(nzb_ptr, b"DupeFiles")
            .map_or_else(Vec::new, |p| cstr::until_nul(&p).trim_ascii().to_vec());
        let own_kind = crate::donorkind::DonorKind::from_param(
            q.host.nzb_get_param(nzb_ptr, crate::donorkind::KIND_PARAM).as_deref(),
        );
        let mut cand_rows: Vec<CandRow> = Vec::new();
        for (from_history, count) in [(false, queue_count), (true, history_count)] {
            for idx in 0..count {
                let Some((cand_ptr, cand)) = Self::candidate(q, dq_ptr, from_history, idx) else {
                    continue;
                };
                if !from_history && cand_ptr == own_nzb_ptr {
                    continue;
                }
                if cand.dupe_mode == DupeMode::Force {
                    continue;
                }
                if !same_name_or_key(&cand.name, &cand.dupe_key, &nzb_name, &own_dupe_key) {
                    continue;
                }
                let files = files_relation(&own_files_fp, &cand.files_fp);
                cand_rows.push(CandRow {
                    dupe_score: cand.dupe_score,
                    id: cand.id,
                    full_hash: cand.full_hash,
                    queued_filename: cand.queued_filename,
                    info_name: cand.name,
                    password: cand.password,
                    // another par2 file list proves another container (AGENTS.md): its
                    // container bytes are never compared with this download's (soak r0075p:
                    // the same-bytes pass sampled a RAR4 store copy against a RAR5 download)
                    other_container: cand.other_container
                        || (files == Some(false) && !cand.twin_label)
                        || (files != Some(true) && !cand.twin_label && packings_differ(own_kind, cand.kind)),
                    same_video_label: cand.same_video_label,
                    other_video: cand.other_video,
                    unborrowable: cand.unborrowable,
                    damaged: cand.damaged,
                    twin: files == Some(true) || cand.twin_label,
                    kind: cand.kind,
                    files_fp: cand.files_fp,
                });
            }
        }

        // Donor order: copies that lend by range (twins, stored alts) before those a fleet found
        // compressed, which lend only through a restart reading from the first hole on, or a
        // whole decompression; by score within each.
        cand_rows.sort_by(|a, b| {
            if a.unborrowable != b.unborrowable {
                a.unborrowable.cmp(&b.unborrowable)
            } else if a.dupe_score != b.dupe_score {
                b.dupe_score.cmp(&a.dupe_score)
            } else {
                a.id.cmp(&b.id)
            }
        });

        let mut donors: Vec<DonorSource> = Vec::new();
        for row in cand_rows {
            if (own_full_hash > 0 && own_full_hash == row.full_hash)
                || row.queued_filename.is_empty()
            {
                continue;
            }
            donors.push(DonorSource {
                id: row.id,
                queued_filename: row.queued_filename,
                info_name: row.info_name,
                password: row.password,
                other_container: row.other_container,
                other_video: row.other_video,
                order: donor_tier(row.twin, row.same_video_label, row.kind),
                twin: row.twin,
                unborrowable: row.unborrowable,
                damaged: row.damaged,
                files_fp: row.files_fp,
                band: 0,
            });
        }
        // Donor order (AGENTS.md): twins, then copies labelled the same video that lend by range,
        // then unlabelled copies by packing, compressed ones last ([`donor_tier`]); one whose
        // video already failed this download's dead-volume check goes behind every copy not yet
        // checked, and the dupe score decides within a tier. A pass is cut short by each new dead
        // volume, so by score alone the same mismatched copy was checked pass after pass until
        // it "could not lend" and the download failed over to it, while the labelled alt behind
        // it was never tried (functional `deadvolumetwolenders`).
        let own_id = q.host.nzb_snap(nzb_ptr, false).id;
        let kept_on = crate::queuecoord::unverified_keep_backup(own_id);
        // (keys read once: another run may record a check meanwhile)
        let mut ranked: Vec<(DonorSource, bool, bool)> = donors
            .into_iter()
            .map(|d| {
                let mismatch = crate::postproc::dead_volume_donor_mismatch_seen(own_id, &d.queued_filename);
                let kept = kept_on == Some(d.id);
                (d, mismatch, kept)
            })
            .collect();
        ranked.sort_by_key(|(d, mismatch, kept)| donor_rank(*mismatch, d.order, *kept));
        let mut past_kept = false;
        let mut donors: Vec<DonorSource> = Vec::with_capacity(ranked.len());
        for (mut d, mismatch, kept) in ranked {
            d.band = race_band(mismatch, d.order, kept, past_kept);
            past_kept |= kept;
            donors.push(d);
        }

        // A live pass with no duplicate to borrow from leaves its files
        // unattempted, so a backup added later (a fleet member, DupeWatch)
        // still gets them; only a pass that could borrow marks them.
        if mark_live_attempted && !donors.is_empty() {
            for target in &mut targets {
                for (j_idx, &jf_id) in job_file_ids.iter().enumerate() {
                    if jf_id == target.file_id {
                        let was_attempted =
                            q.host.nzb_stream_repair_mark_live_attempted(nzb_ptr, j_idx);
                        target.patch_eligible = !was_attempted;
                        target.tried_before = was_attempted;
                        break;
                    }
                }
            }
        }

        Some((nzb_name, dest_dir, targets, donors, member_names))
    }

    fn refresh_live_names(
        &self,
        q: JobQueue<'_>,
        targets: &mut [RepairTarget],
        member_names: &mut Vec<Vec<u8>>,
    ) {
        q.host.with_locked_queue(|dq_ptr| {
            let Some(t) = self.inspect_target(q, dq_ptr, false) else {
                return;
            };
            let completed_files: Vec<(i32, bool, Vec<u8>)> = (0..t.completed_count)
                .map(|idx| Self::completed_file(q, t.nzb_ptr, idx))
                .collect();
            for target in targets.iter_mut() {
                if let Some((_, cf_par, cf_name)) =
                    completed_files.iter().find(|(id, _, _)| *id == target.file_id)
                {
                    target.filename = cf_name.clone();
                    target.is_par_file = target.is_par_file || *cf_par;
                }
            }
            member_names.clear();
            member_names.extend(completed_files.into_iter().map(|(_, _, name)| name));
        });
    }

    fn refresh_live_target_name(
        &self,
        q: JobQueue<'_>,
        file_id: i32,
        cur_filename: &mut Vec<u8>,
    ) {
        q.host.with_locked_queue(|dq_ptr| {
            let Some(t) = self.inspect_target(q, dq_ptr, false) else {
                return;
            };
            for idx in 0..t.completed_count {
                let (id, _, name) = Self::completed_file(q, t.nzb_ptr, idx);
                if id == file_id {
                    *cur_filename = name;
                    break;
                }
            }
        });
    }

    fn compute_positional_ranks(
        &self,
        q: JobQueue<'_>,
        dest_dir: &[u8],
        targets: &mut [RepairTarget],
        member_names: &[Vec<u8>],
    ) {
        let sep = std::path::MAIN_SEPARATOR as u8;
        let mut sizes = Vec::with_capacity(member_names.len());
        let mut name_refs = Vec::with_capacity(member_names.len());
        for m in member_names {
            let full_path =
                crate::artwritercore::article_writer_format_dest_file_path(dest_dir, sep, m);
            let full_c = cstr::nul_terminated(&full_path);
            let sz =
                crate::fsops::file_size(unsafe { CStr::from_bytes_with_nul_unchecked(&full_c) });
            sizes.push(sz);
            name_refs.push(m.as_slice());
        }
        // While the download runs, the files still queued count too (at their decoded size,
        // else their listed one): a volume's rank among the finished files alone is not its
        // rank in the post, so a twin under other names would be probed file by file.
        let queued = self.queued_data_files(q);
        for (name, size, _) in &queued {
            if !member_names.iter().any(|m| m == name) {
                sizes.push(*size);
                name_refs.push(name.as_slice());
            }
        }
        for target in targets.iter_mut() {
            let (rank, win) = compute_positional_rank(
                &name_refs,
                &sizes,
                &target.filename,
                target.decoded_file_size,
            );
            target.positional_rank = rank;
            target.positional_window = win;
        }
    }

    /// The download's data files still in the queue, with their decoded size (their listed
    /// size before an article arrived) and whether that size is exact (an arrived article's
    /// yEnc header); none after the download (all files finished).
    fn queued_data_files(&self, q: JobQueue<'_>) -> Vec<(Vec<u8>, i64, bool)> {
        if !self.live_mode {
            return Vec::new();
        }
        let host = q.host;
        host.with_locked_queue(|dq_ptr| {
            let nzb = host.queue_find_by_id(dq_ptr, q.nzb_id());
            if nzb.is_none() {
                return Vec::new();
            }
            (0..host.nzb_file_len(nzb))
                .map(|i| host.file_snap(host.nzb_file_at(nzb, i)))
                .filter(|f| !f.ptr.is_none() && !f.par_file && !f.deleted)
                .map(|f| {
                    let exact = f.decoded_file_size > 0;
                    let size = if exact { f.decoded_file_size } else { f.size };
                    (cstr::until_nul(&f.filename).to_vec(), size, exact)
                })
                .collect()
        })
    }

    /// The download's size once its par2 check has failed, or post-processing found its
    /// par2 files cannot cover its damage: stopping a slow borrow then leaves failing over
    /// to another whole copy, not a par2 repair ([`HostOptions`]). 0 otherwise.
    fn par_failed_copy_size(&self, q: JobQueue<'_>) -> i64 {
        q.host.with_locked_queue(|_| {
            let post_ptr = q.post_ptr();
            if post_ptr.is_none() {
                return 0;
            }
            let ps = q.host.post_snap(post_ptr);
            if ps.nzb_ptr.is_none() {
                return 0;
            }
            let ns = q.host.nzb_snap(ps.nzb_ptr, false);
            if ns.par_status == crate::status::NzbParStatus::Failure || ps.par_cannot_cover {
                ns.size.max(0)
            } else {
                0
            }
        })
    }

    fn start_watchdog(
        &self,
        q: JobQueue<'_>,
        opts: &HostOptions,
        targets: &[RepairTarget],
    ) -> Option<JoinHandle<()>> {
        self.fetcher
            .set_wait_counter(Some(Arc::clone(&self.waiting_for_connection)));
        self.batch_fetcher
            .set_wait_counter(Some(Arc::clone(&self.waiting_for_connection)));

        let timeout = opts.timeout_sec;
        if timeout <= 0 {
            return None;
        }

        let mut missing_bytes: i64 = 0;
        for target in targets {
            missing_bytes = missing_bytes.saturating_add(if target.decoded_file_size > 0 {
                total_size(&target.holes)
            } else {
                target.encoded_size
            });
        }

        let download_rate = opts.download_rate;
        if let Ok(mut done) = self.watchdog_pair.0.lock() {
            *done = false;
        }

        let pair = Arc::clone(&self.watchdog_pair);
        let timed_out = Arc::clone(&self.timed_out);
        let progress_bytes = Arc::clone(&self.progress_bytes);
        let checking_donor = Arc::clone(&self.checking_donor);
        let materializing = Arc::clone(&self.materializing);
        let waiting_for_connection = Arc::clone(&self.waiting_for_connection);
        let slow_reason = Arc::clone(&self.slow_reason);
        let single_fetched = Arc::clone(&self.borrow_fetched);
        let batch_fetched = self.batch_fetcher.fetched_counter();
        let batch_edge_misses = self.batch_fetcher.edge_misses();
        let map_reads_answered = Arc::clone(&self.map_reads_answered);
        let donor_turns = Arc::clone(&self.donor_turns);
        let more_donors = Arc::clone(&self.more_donors);
        let skip_donor = Arc::clone(&self.skip_donor);
        // bytes arrived, or a volume's first or last article answered "gone everywhere" (see
        // `map_reads_answered`; a batched one counts when its answer arrives, not when the
        // reader reaches it in order behind a slower article)
        let donor_bytes = move || {
            single_fetched
                .load(Ordering::SeqCst)
                .wrapping_add(batch_fetched.load(Ordering::Relaxed))
                .wrapping_add(map_reads_answered.load(Ordering::SeqCst))
                .wrapping_add(batch_edge_misses.load(Ordering::SeqCst))
                .wrapping_add(donor_turns.load(Ordering::SeqCst))
        };
        let alternative_bytes = opts.alternative_bytes;
        let stop_job = q.stop_handle();

        Some(std::thread::spawn(move || {
            let (lock, cvar) = &*pair;
            let mut done_guard = lock.lock().unwrap();
            let start_progress = progress_bytes.load(Ordering::SeqCst);
            let mut progress = start_progress;
            let mut start = Instant::now();
            let begun = start;
            let mut last_progress = start;
            let mut last_tick = start;
            let mut last_donor_bytes = donor_bytes();

            while !*done_guard {
                let (g, _) = cvar
                    .wait_timeout(done_guard, Duration::from_millis(500))
                    .unwrap();
                done_guard = g;
                if *done_guard {
                    break;
                }
                let now = Instant::now();
                let waiting = waiting_for_connection.load(Ordering::SeqCst) > 0
                    || checking_donor.load(Ordering::SeqCst) > 0;
                if waiting {
                    start += now.saturating_duration_since(last_tick);
                }
                last_tick = now;

                let since_last_progress_sec =
                    now.saturating_duration_since(last_progress).as_secs() as i64;
                let since_begun_sec = now.saturating_duration_since(begun).as_secs() as i64;
                let since_start_sec = now.saturating_duration_since(start).as_secs() as i64;
                let elapsed_sec = now.saturating_duration_since(start).as_secs_f64();
                let cur_progress = progress_bytes.load(Ordering::SeqCst);
                let cur_donor_bytes = donor_bytes();
                let fetching = cur_donor_bytes != last_donor_bytes;
                last_donor_bytes = cur_donor_bytes;

                // A donor that recovered nothing for a whole wait gives way to the next one:
                // the pass stops only when no donor follows it.
                let active = cur_progress != progress
                    || waiting
                    || fetching
                    || materializing.load(Ordering::SeqCst) > 0;
                if donor_gives_way(active, since_last_progress_sec, timeout, more_donors.load(Ordering::SeqCst))
                    && !skip_donor.swap(true, Ordering::SeqCst)
                {
                    last_progress = now;
                    continue;
                }
                let mut new_progress = progress;
                let mut reset_last = false;
                let stop_reason = watchdog_eval_tick(
                    cur_progress,
                    progress,
                    waiting,
                    fetching,
                    materializing.load(Ordering::SeqCst),
                    since_last_progress_sec,
                    since_begun_sec,
                    since_start_sec,
                    elapsed_sec,
                    timeout,
                    MAX_RUN_FACTOR,
                    MAX_CONNECTION_WAIT_SEC,
                    SLOW_REPAIR_FACTOR,
                    download_rate,
                    start_progress,
                    missing_bytes,
                    alternative_bytes,
                    &mut new_progress,
                    &mut reset_last,
                );
                progress = new_progress;
                if reset_last {
                    last_progress = now;
                }
                if let Some(reason) = stop_reason {
                    if let Ok(mut sr) = slow_reason.lock() {
                        *sr = reason;
                    }
                    break;
                }
            }

            if !*done_guard {
                timed_out.store(true, Ordering::SeqCst);
                drop(done_guard);
                // SAFETY: stop_watchdog joins this thread before the run (and so the
                // job) can end.
                unsafe { stop_job.stop_timeout() };
            }
        }))
    }

    fn stop_watchdog(
        &self,
        q: JobQueue<'_>,
        handle: Option<JoinHandle<()>>,
        nzb_name: &[u8],
        targets: &[RepairTarget],
        recovered_bytes: i64,
    ) {
        let Some(join_handle) = handle else {
            return;
        };
        if let Ok(mut done) = self.watchdog_pair.0.lock() {
            *done = true;
        }
        self.watchdog_pair.1.notify_all();
        let _ = join_handle.join();

        if self.timed_out.load(Ordering::SeqCst) {
            let mut missing: i64 = 0;
            let mut unsized_cnt: i32 = 0;
            for target in targets {
                missing = missing.saturating_add(total_size(&target.holes));
                if target.decoded_file_size <= 0 {
                    unsized_cnt += 1;
                }
            }
            let suffix = format_whole_files_suffix(unsized_cnt);
            let reason = self
                .slow_reason
                .lock()
                .map(|r| r.clone())
                .unwrap_or_default();
            let rec_mb = stream_repair_bytes_to_mb(recovered_bytes);
            let miss_mb = stream_repair_bytes_to_mb(missing);
            let mut msg = b"Stream repair of ".to_vec();
            msg.extend_from_slice(nzb_name);
            msg.extend_from_slice(b" stopped: ");
            msg.extend_from_slice(&reason);
            msg.extend_from_slice(
                format!(" (option DupeStreamTimeout); {rec_mb:.1} MB recovered, {miss_mb:.1} MB")
                    .as_bytes(),
            );
            msg.extend_from_slice(&suffix);
            msg.extend_from_slice(b" still missing");
            self.print_message(q, MessageKind::Warning, &msg);
        }
    }

    fn build_parsed_donor_key(donor_nzb: &DonorParsedNzb, password: &[u8]) -> Vec<u8> {
        let file_count = donor_nzb.files.len();
        let mut file_names: Vec<&[u8]> = Vec::with_capacity(file_count);
        let mut file_sizes: Vec<i64> = Vec::with_capacity(file_count);
        let mut file_is_par: Vec<u8> = Vec::with_capacity(file_count);
        let mut file_group_counts: Vec<usize> = Vec::with_capacity(file_count);
        let mut groups: Vec<&[u8]> = Vec::new();
        let mut file_article_counts: Vec<usize> = Vec::with_capacity(file_count);
        let mut art_part_numbers: Vec<i32> = Vec::new();
        let mut art_sizes: Vec<i32> = Vec::new();
        let mut art_msg_ids: Vec<&[u8]> = Vec::new();

        for df in &donor_nzb.files {
            file_names.push(&df.filename);
            file_sizes.push(df.size);
            file_is_par.push(u8::from(df.par_file));
            file_group_counts.push(df.groups.len());
            for g in df.groups.iter() {
                groups.push(g.as_slice());
            }
            let art_cnt = df
                .article_parts
                .len()
                .min(df.article_sizes.len())
                .min(df.article_msg_ids.len());
            file_article_counts.push(art_cnt);
            for i in 0..art_cnt {
                art_part_numbers.push(df.article_parts[i]);
                art_sizes.push(df.article_sizes[i]);
                art_msg_ids.push(&df.article_msg_ids[i]);
            }
        }

        build_donor_key(
            password,
            &file_names,
            &file_sizes,
            &file_is_par,
            &file_group_counts,
            &groups,
            &file_article_counts,
            &art_part_numbers,
            &art_sizes,
            &art_msg_ids,
        )
    }

    /// Asks every donor at once ([`crate::donorrace`]) whether it still exists and, for a
    /// byte-identical copy, whether it still has its articles over the holes, and returns the
    /// donors in serving order: the ones that answered with the data first (each class in
    /// donor order). Asked one at a time, behind slow servers, each donor cost about 22 s (soak
    /// r0071p) and the stream timeout ran out before a later donor that had the data was asked.
    /// Only presence is asked (STAT), so a donor that loses downloads nothing; the questions
    /// still open when the repair moves on finish in the background and their answers are used
    /// when that donor's turn comes ([`Self::donor_dead`]).
    fn race_donors(
        &self,
        q: JobQueue<'_>,
        opts: &HostOptions,
        targets: &[RepairTarget],
        donors: &[DonorSource],
        counters: &mut RunCounters,
    ) -> Vec<DonorSource> {
        // a pass after a yield asks again: the earlier race's STATs end now, and the dead
        // checks it finished stand (one still running has no verdict yet, so this race asks
        // that donor's samples again; the old check ends on its own and is not used)
        let earlier = self.donor_race.lock().unwrap_or_else(|e| e.into_inner()).clone();
        self.end_donor_race();
        self.cached_late_ids.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let known: BTreeMap<Vec<u8>, (bool, i32)> = earlier
            .map(|(race, names)| {
                names
                    .iter()
                    .enumerate()
                    .filter_map(|(i, n)| {
                        let a = race.peek(i)?;
                        Some((n.clone(), (a.dead?, a.sample_cnt))).filter(|_| a.done)
                    })
                    .collect()
            })
            .unwrap_or_default();
        for donor in donors {
            if let Some(&(dead, cnt)) = known.get(&donor.queued_filename) {
                if !counters.donor_dead.contains_key(&donor.queued_filename) {
                    self.record_donor_dead(q, donor, dead, cnt, counters);
                }
            }
        }
        if donors.len() < 2 || self.host_is_stopped(q) {
            return donors.to_vec();
        }
        let target_id = self.target_nzb_id(q).unwrap_or(0);
        let donor_ids: Vec<i32> = donors.iter().map(|d| d.id).collect();
        if target_id > 0 {
            let hit = {
                let mut memo = race_memo().lock().unwrap_or_else(|e| e.into_inner());
                memo.retain(|_, v| v.at.elapsed() < RACE_MEMO_TTL);
                memo.get(&target_id)
                    .filter(|c| c.donor_ids == donor_ids)
                    .cloned()
            };
            if let Some(cached) = hit {
                for (qfn, dead, cnt) in &cached.dead_verdicts {
                    if let Some(donor) = donors.iter().find(|d| &d.queued_filename == qfn) {
                        if !counters.donor_dead.contains_key(&donor.queued_filename) {
                            self.record_donor_dead(q, donor, *dead, *cnt, counters);
                        }
                    }
                }
                *self.cached_late_ids.lock().unwrap_or_else(|e| e.into_inner()) =
                    cached.late_ids.iter().copied().collect();
                let mut reordered = Vec::with_capacity(donors.len());
                for id in &cached.ordered_ids {
                    if let Some(d) = donors.iter().find(|d| d.id == *id) {
                        reordered.push(d.clone());
                    }
                }
                for d in donors {
                    if !cached.ordered_ids.contains(&d.id) {
                        reordered.push(d.clone());
                    }
                }
                return reordered;
            }
        }
        // the first ones in donor order, a thread each; any further ones are asked when their
        // turn comes, as before
        let raced = donors.len().min(RACE_MAX_DONORS);
        let target_files: Vec<(Vec<u8>, i64, Vec<(i64, i64)>)> = targets
            .iter()
            .map(|t| {
                (
                    t.filename.clone(),
                    t.decoded_file_size,
                    t.holes
                        .iter()
                        .map(|h| (h.offset, h.size))
                        .collect::<Vec<_>>(),
                )
            })
            .collect();
        let asks: Vec<crate::donorrace::Ask> = donors[..raced]
            .iter()
            .map(|donor| {
                let Some(nzb) = self.parse_donor(q, &donor.queued_filename, &opts.par_ignore_ext) else {
                    return crate::donorrace::Ask::default();
                };
                let keys = if donor.other_container {
                    crate::streamrepair::lookup_memoized_donor_hole_keys(
                        target_id,
                        &target_files,
                        &donor.queued_filename,
                        donor.id,
                        &nzb,
                        &donor.password,
                        RACE_KEYS_PER_DONOR,
                    )
                } else {
                    hole_keys(targets, &nzb)
                };
                crate::donorrace::Ask {
                    keys,
                    samples: if counters.donor_dead.contains_key(&donor.queued_filename) {
                        Vec::new()
                    } else {
                        dead_check_samples(&nzb)
                    },
                }
            })
            .collect();
        let grace = if asks.iter().any(|a| !a.keys.is_empty()) {
            RACE_GRACE_WITH_KEYS
        } else {
            RACE_GRACE
        };
        let race = crate::donorrace::Race::start(asks, DONOR_CHECK_SEC);
        *self.donor_race.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((Arc::clone(&race), donors[..raced].iter().map(|d| d.queued_filename.clone()).collect()));
        // waiting for answers, as a donor's dead check is: the watchdog's clock stands still
        self.checking_donor.fetch_add(1, Ordering::SeqCst);
        let deadline = Duration::from_secs(u64::try_from(DONOR_CHECK_SEC).unwrap_or(20) + 2);
        let mut answers = race.wait(grace, deadline, &|| self.host_is_stopped(q));
        self.checking_donor.fetch_sub(1, Ordering::SeqCst);
        answers.resize(donors.len(), None);
        let bands: Vec<u8> = donors.iter().map(|d| d.band).collect();
        let order = crate::donorrace::serving_order(&answers, &bands);
        let mut msg = format!(
            "Asked {} copies at once in {:.1} s:",
            raced,
            race.started().elapsed().as_secs_f64()
        )
        .into_bytes();
        for (i, (donor, answer)) in donors[..raced].iter().zip(&answers).enumerate() {
            msg.extend_from_slice(if i == 0 { b" " } else { b"; " });
            msg.extend_from_slice(&donor.info_name);
            msg.extend_from_slice(race_answer_text(answer.as_ref()).as_bytes());
        }
        msg.extend_from_slice(b"; serving order: ");
        for (n, &i) in order.iter().enumerate() {
            if n > 0 {
                msg.extend_from_slice(b", ");
            }
            msg.extend_from_slice(&donors[i].info_name);
        }
        self.print_message(q, MessageKind::Info, &msg);
        // dead-copy verdicts already in: recorded (and a dead copy logged) now, as its turn
        // would; the others are taken when their turn comes ([`Self::donor_dead`])
        let mut dead_verdicts = Vec::new();
        for (donor, answer) in donors.iter().zip(&answers) {
            if let Some(a) = answer.as_ref().filter(|a| a.done) {
                if let Some(dead) = a.dead {
                    dead_verdicts.push((donor.queued_filename.clone(), dead, a.sample_cnt));
                    if !counters.donor_dead.contains_key(&donor.queued_filename) && !self.host_is_stopped(q) {
                        self.record_donor_dead(q, donor, dead, a.sample_cnt, counters);
                    }
                }
            }
        }
        let ordered: Vec<DonorSource> = order.into_iter().map(|i| donors[i].clone()).collect();
        if target_id > 0 && !self.host_is_stopped(q) {
            let late_ids: Vec<i32> = donors[..raced]
                .iter()
                .enumerate()
                .filter(|(i, _)| !race.ready_for_passes(*i))
                .map(|(_, d)| d.id)
                .collect();
            let ordered_ids: Vec<i32> = ordered.iter().map(|d| d.id).collect();
            let mut memo = race_memo().lock().unwrap_or_else(|e| e.into_inner());
            if memo.len() >= 128 {
                memo.clear();
            }
            memo.insert(
                target_id,
                CachedRace {
                    at: std::time::Instant::now(),
                    donor_ids,
                    ordered_ids,
                    late_ids,
                    dead_verdicts,
                },
            );
        }
        ordered
    }

    /// The donors in serving order split into the ones [`crate::donorrace::ready_for_passes`]
    /// and the others. The same-bytes pass ([`Self::exec_repair`]) runs over all donors
    /// before the cross-packing pass, so a donor still out (a slow twin's dead check, up to
    /// 20 s), or one whose copy of the holes is gone or got no answer, would hold up every alt
    /// behind it there: it takes its same-bytes turn after the cross-packing pass instead,
    /// when holes are left.
    fn split_late_donors(&self, donors: &[DonorSource]) -> (Vec<DonorSource>, Vec<DonorSource>) {
        let g = self.donor_race.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((race, names)) = g.as_ref() {
            return donors.iter().cloned().partition(|d| {
                names
                    .iter()
                    .position(|n| *n == d.queued_filename)
                    .is_none_or(|i| race.ready_for_passes(i))
            });
        }
        drop(g);
        let late = self.cached_late_ids.lock().unwrap_or_else(|e| e.into_inner());
        if late.is_empty() {
            return (donors.to_vec(), Vec::new());
        }
        donors
            .iter()
            .cloned()
            .partition(|d| !late.contains(&d.id))
    }

    /// The donors of the cross-packing pass split into the ones that lend by range or of a
    /// packing not known yet (race bands up to 3) and the ones read only extracted whole
    /// (compressed, or whose video failed a check: bands 4 and 5), when late donors
    /// ([`Self::split_late_donors`]) take their same-bytes turn between the two: a twin whose
    /// race question was cancelled still comes before a copy decompressed whole (donor
    /// order: twins, range alts, then alts extracted whole). Without late donors one pass
    /// takes them all.
    fn split_extract_band(donors: &[DonorSource], late: &[DonorSource]) -> (Vec<DonorSource>, Vec<DonorSource>) {
        if late.is_empty() {
            return (donors.to_vec(), Vec::new());
        }
        donors.iter().cloned().partition(|d| d.band < 4)
    }

    /// The race's answer for `donor` so far ([`Self::race_donors`]), without waiting.
    fn raced_peek(&self, donor: &DonorSource) -> Option<crate::donorrace::Answer> {
        let g = self.donor_race.lock().unwrap_or_else(|e| e.into_inner());
        let (race, names) = g.as_ref()?;
        race.peek(names.iter().position(|n| *n == donor.queued_filename)?)
    }

    /// The race's answer for `donor` ([`Self::race_donors`]), waited for while it is out.
    fn raced_answer(&self, q: JobQueue<'_>, donor: &DonorSource) -> Option<crate::donorrace::Answer> {
        let (race, index) = {
            let g = self.donor_race.lock().unwrap_or_else(|e| e.into_inner());
            let (race, names) = g.as_ref()?;
            (Arc::clone(race), names.iter().position(|n| *n == donor.queued_filename)?)
        };
        self.checking_donor.fetch_add(1, Ordering::SeqCst);
        let answer = race.answer_of(index, &|| self.host_is_stopped(q));
        self.checking_donor.fetch_sub(1, Ordering::SeqCst);
        answer
    }

    /// The run is over: the race's questions still open are cancelled.
    fn end_donor_race(&self) {
        if let Some((race, _)) = self.donor_race.lock().unwrap_or_else(|e| e.into_inner()).take() {
            race.cancel();
        }
    }

    fn donor_dead(
        &self,
        q: JobQueue<'_>,
        donor: &DonorSource,
        donor_nzb: &DonorParsedNzb,
        counters: &mut RunCounters,
    ) -> bool {
        if let Some(&cached) = counters.donor_dead.get(&donor.queued_filename) {
            return cached;
        }

        // found with an article over the holes while its dead check still runs: it is
        // alive for this run, and lends at once instead of waiting for the check (whose
        // verdict alone counts for the dead-volume decision, so none is noted here)
        if self.raced_peek(donor).is_some_and(|a| !a.done && a.hole == crate::donorrace::Hole::Present) {
            counters.donor_dead.insert(donor.queued_filename.clone(), false);
            return false;
        }
        let samples = dead_check_samples(donor_nzb);
        let mut sample_cnt = i32::try_from(samples.len()).unwrap_or(i32::MAX);
        let mut dead = false;
        // asked already with every other donor at once ([`Self::race_donors`]): its answer,
        // waited for while it is still out, instead of asking again
        let raced = self.raced_answer(q, donor);
        if let Some(answer) = &raced {
            sample_cnt = answer.sample_cnt;
        }
        if sample_cnt >= MIN_ARTICLES && !self.host_is_stopped(q) {
            dead = match raced.and_then(|a| a.dead) {
                Some(d) => d,
                None => {
                    let mut probe = NzbgetRsDupeProbe::new(0, false, 0);
                    for (id, groups) in samples {
                        probe.add_sample(id, groups);
                    }
                    self.checking_donor.fetch_add(1, Ordering::SeqCst);
                    let d = probe.check(DONOR_CHECK_SEC);
                    self.checking_donor.fetch_sub(1, Ordering::SeqCst);
                    d
                }
            };
        }
        self.record_donor_dead(q, donor, dead, sample_cnt, counters);
        dead
    }

    /// Records a donor's dead-copy verdict for this run (logged when dead), and for the
    /// dead-volume decision when enough articles were sampled.
    fn record_donor_dead(
        &self,
        q: JobQueue<'_>,
        donor: &DonorSource,
        dead: bool,
        sample_cnt: i32,
        counters: &mut RunCounters,
    ) {
        if dead {
            if let Some(target_id) = self.target_nzb_id(q) {
                invalidate_race_memo(target_id);
            }
            let mut msg = b"Skipping duplicate ".to_vec();
            msg.extend_from_slice(&donor.info_name);
            msg.extend_from_slice(
                format!(" for stream repair: none of {SAMPLE_COUNT} sampled articles exists on any server")
                    .as_bytes(),
            );
            self.print_message(q, MessageKind::Info, &msg);
        }
        if sample_cnt >= MIN_ARTICLES {
            crate::postproc::note_dead_volume_donor_gone(q.nzb_id(), &donor.queued_filename, dead);
        }
        counters.donor_dead.insert(donor.queued_filename.clone(), dead);
    }

    fn parse_donor(
        &self,
        q: JobQueue<'_>,
        queued_filename: &[u8],
        par_ignore_ext: &[u8],
    ) -> Option<Arc<DonorParsedNzb>> {
        if let Some(hit) = self.parsed_donors.lock().unwrap_or_else(|e| e.into_inner()).get(queued_filename) {
            return hit.clone();
        }
        let parsed = crate::dupefallback::parsed_donor_cached(queued_filename, par_ignore_ext, |msg| {
            self.global_log(q, MessageKind::Detail, msg);
        });
        self.parsed_donors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(queued_filename.to_vec(), parsed.clone());
        parsed
    }

    /// `donor`'s turn begins: its own "nothing recovered" wait (see `donor_turns`); `more`
    /// when another donor follows it in its loop (or a later pass of the run asks more,
    /// `donors_follow`), so a stall moves on to that one.
    fn begin_donor_turn(&self, q: JobQueue<'_>, donor: &DonorSource, more: bool, timeout: i32) {
        self.end_donor_turns(q, timeout);
        *self.turn_donor.lock().unwrap_or_else(|e| e.into_inner()) = donor.info_name.clone();
        // counted first: a watchdog tick between the two sees the new turn's activity before
        // it may let the donor give way
        self.donor_turns.fetch_add(1, Ordering::SeqCst);
        self.more_donors
            .store(more || self.donors_follow.load(Ordering::SeqCst), Ordering::SeqCst);
    }

    /// The donor loop ends (or the next donor's turn begins): says so when the last donor
    /// gave way for recovering nothing.
    fn end_donor_turns(&self, q: JobQueue<'_>, timeout: i32) {
        self.more_donors.store(false, Ordering::SeqCst);
        if self.skip_donor.swap(false, Ordering::SeqCst) {
            let name = std::mem::take(&mut *self.turn_donor.lock().unwrap_or_else(|e| e.into_inner()));
            let mut msg = b"Moving on from duplicate ".to_vec();
            msg.extend_from_slice(&name);
            msg.extend_from_slice(
                format!(
                    ": nothing recovered from it for {} seconds (option DupeStreamTimeout)",
                    timeout
                )
                .as_bytes(),
            );
            self.print_message(q, MessageKind::Info, &msg);
        }
    }

    fn exec_repair(
        &self,
        q: JobQueue<'_>,
        opts: &HostOptions,
        dest_dir: &[u8],
        targets: &mut [RepairTarget],
        donors: &[DonorSource],
        member_names: &[Vec<u8>],
        counters: &mut RunCounters,
        left_to_borrow: &[bool],
    ) {
        if self.live_mode {
            self.drained_workers.store(
                opts.fit_workers(stream_fetch_worker_count(opts.primary_connections)),
                Ordering::SeqCst,
            );
        }
        let workers = if self.live_mode {
            if self.parallel_live_fetch.load(Ordering::SeqCst) {
                // Half the connections only while a dead volume is left to borrow: a later
                // pass that patches a few holes keeps to the usual count.
                if left_to_borrow.iter().any(|b| *b) {
                    live_borrow_fetch_worker_count(opts.primary_connections)
                } else {
                    stream_fetch_worker_count(opts.primary_connections)
                }
            } else {
                live_hole_fetch_worker_count(opts.primary_connections)
            }
        } else {
            stream_fetch_worker_count(opts.primary_connections)
        };
        self.batch_fetcher
            .set_worker_count(opts.fit_workers(workers));
        let mut tried_postings: BTreeSet<Vec<u8>> = BTreeSet::new();
        // Dead volumes left to the cross-packing repair to borrow (the mask from
        // `dead_volumes_to_borrow`, or empty for none) skip the whole-file recreation.
        let left_to_borrow: Vec<bool> = (0..targets.len())
            .map(|i| left_to_borrow.get(i).copied().unwrap_or(false))
            .collect();
        for (t, _) in targets.iter().zip(&left_to_borrow).filter(|(_, l)| **l) {
            let mut msg = b"Leaving dead volume ".to_vec();
            msg.extend_from_slice(&t.filename);
            msg.extend_from_slice(b" to be borrowed from a duplicate; direct unpack keeps going");
            self.print_message(q, MessageKind::Info, &msg);
        }

        for donor in donors {
            if self.host_is_stopped(q) || self.yielding.load(Ordering::SeqCst) {
                break;
            }
            let any_holes = targets
                .iter()
                .zip(&left_to_borrow)
                .any(|(t, left)| !left && t.patch_eligible && t.needs_repair());
            if !any_holes {
                break;
            }
            if donor.other_container {
                continue;
            }

            let Some(donor_nzb) = self.parse_donor(q, &donor.queued_filename, &opts.par_ignore_ext)
            else {
                continue;
            };
            let donor_key = Self::build_parsed_donor_key(&donor_nzb, &donor.password);
            if !tried_postings.insert(donor_key) {
                let mut msg = b"Skipping another copy of duplicate posting ".to_vec();
                msg.extend_from_slice(&donor.info_name);
                self.print_message(q, MessageKind::Info, &msg);
                continue;
            }
            if self.donor_dead(q, donor, &donor_nzb, counters) {
                continue;
            }
            self.begin_donor_turn(q, donor, !donors.last().is_some_and(|l| std::ptr::eq(l, donor)), opts.timeout_sec);

            if !self.live_mode {
                let mut label = b"Repairing from duplicate ".to_vec();
                label.extend_from_slice(&donor.info_name);
                self.set_post_progress(q, &label, 0);
            }

            let member_name_refs: Vec<&[u8]> = member_names.iter().map(|m| m.as_slice()).collect();
            let mut m1_targets: Vec<M1RepairTarget> = targets
                .iter()
                .zip(&left_to_borrow)
                .map(|(t, left)| M1RepairTarget {
                    filename: t.filename.clone(),
                    decoded_file_size: t.decoded_file_size,
                    holes: t.holes.clone(),
                    encoded_size: t.encoded_size,
                    article_count: t.article_count,
                    recreated: t.recreated,
                    donor_set: Vec::new(),
                    patch_eligible: t.patch_eligible && !left,
                    positional_rank: t.positional_rank,
                    positional_window: t.positional_window,
                    steps_hash: t.steps_hash,
                })
                .collect();
            let target_file_ids: Vec<i32> = targets.iter().map(|t| t.file_id).collect();
            let mut live_filenames: Vec<Vec<u8>> =
                targets.iter().map(|t| t.filename.clone()).collect();

            let donor_file_names: Vec<&[u8]> = donor_nzb
                .files
                .iter()
                .map(|f| f.filename.as_slice())
                .collect();
            let donor_file_sizes: Vec<i64> = donor_nzb.files.iter().map(|f| f.size).collect();
            let donor_file_is_par: Vec<u8> = donor_nzb
                .files
                .iter()
                .map(|f| u8::from(f.par_file))
                .collect();
            let donor_file_steps_hashes: Vec<u64> =
                donor_nzb.files.iter().map(|f| f.steps_hash).collect();
            let donor_article_sizes: Vec<Vec<i32>> = donor_nzb
                .files
                .iter()
                .map(|f| f.article_sizes.clone())
                .collect();

            struct NativeM1Env<'a> {
                ctrl: &'a NzbgetRsStreamRepairCtrl,
                q: JobQueue<'a>,
                donor_files: &'a [DonorParsedFile],
                target_file_ids: &'a [i32],
                live_filenames: &'a mut [Vec<u8>],
                recovered_bytes: &'a mut i64,
            }

            impl M1DonorEnv for NativeM1Env<'_> {
                fn is_stopped(&self) -> bool {
                    self.ctrl.host_is_stopped(self.q) || self.ctrl.skip_donor.load(Ordering::SeqCst)
                }

                fn refresh_live_target_name(&mut self, target_index: usize) -> Option<Vec<u8>> {
                    if target_index >= self.target_file_ids.len() {
                        return None;
                    }
                    self.ctrl.refresh_live_target_name(
                        self.q,
                        self.target_file_ids[target_index],
                        &mut self.live_filenames[target_index],
                    );
                
                    Some(self.live_filenames[target_index].clone())
                }

                fn begin_member_batch(&mut self, donor_file_index: i32, part_indices: &[i32]) {
                    if donor_file_index < 0 {
                        return;
                    }
                    let Some(df) = self.donor_files.get(donor_file_index as usize) else {
                        return;
                    };
                    let parts = df.article_msg_ids.len();
                    let ids = part_indices
                        .iter()
                        .filter(|&&pi| pi >= 0)
                        .filter_map(|&pi| {
                            let id = df.article_msg_ids.get(pi as usize)?;
                            Some((id.clone(), Arc::clone(&df.groups), is_edge_part(pi as usize, parts)))
                        })
                        .collect();
                    let (requests, plan) = plan_prefetch(self.ctrl.nzb_id, ids);
                    *self.ctrl.prefetch_plan.lock().unwrap_or_else(|e| e.into_inner()) = plan;
                    self.ctrl.batch_fetcher.begin(requests);
                }

                fn next_article(&mut self) -> Option<FetchedDonorArticle> {
                    self.ctrl.next_planned_article()
                }

                fn cancel_remaining(&mut self) {
                    self.ctrl.prefetch_plan.lock().unwrap_or_else(|e| e.into_inner()).clear();
                    self.ctrl.batch_fetcher.cancel_remaining();
                }

                fn add_progress_bytes(&mut self, bytes: i64) {
                    self.ctrl.progress_bytes.fetch_add(bytes, Ordering::SeqCst);
                }

                fn add_recovered_bytes(&mut self, bytes: i64) {
                    *self.recovered_bytes = self.recovered_bytes.saturating_add(bytes);
                }

                fn emit_message_bytes(&mut self, kind: TargetMessageKind, text: &[u8]) {
                    self.ctrl
                        .print_message(self.q, map_target_msg_kind(kind), text);
                
                }
            }

            let mut env = NativeM1Env {
                ctrl: self,
                q,
                donor_files: &donor_nzb.files,
                target_file_ids: &target_file_ids,
                live_filenames: &mut live_filenames,
                recovered_bytes: &mut counters.recovered_bytes,
            };

            process_m1_donor(
                dest_dir,
                self.live_mode,
                &mut m1_targets,
                &member_name_refs,
                &donor.info_name,
                &donor_file_names,
                &donor_file_sizes,
                &donor_file_is_par,
                &donor_file_steps_hashes,
                &donor_article_sizes,
                donor.twin,
                &mut env,
            );

            for (target, m1) in targets.iter_mut().zip(m1_targets.into_iter()) {
                if !m1.filename.is_empty() {
                    target.filename = m1.filename;
                }
                target.decoded_file_size = m1.decoded_file_size;
                if m1.recreated {
                    target.recreated = true;
                }
                target.holes = m1.holes;
            }
        }
        self.end_donor_turns(q, opts.timeout_sec);
    }

    /// Runs the whole-file recreation for the dead volumes left to the borrow that it did not
    /// rebuild, and for nothing else.
    #[allow(clippy::too_many_arguments)]
    fn recreate_unborrowed(
        &self,
        q: JobQueue<'_>,
        opts: &HostOptions,
        dest_dir: &[u8],
        targets: &mut [RepairTarget],
        donors: &[DonorSource],
        member_names: &[Vec<u8>],
        counters: &mut RunCounters,
        left_to_borrow: &[bool],
    ) {
        let mut owed = self.recreate_owed.lock().unwrap_or_else(|e| e.into_inner());
        let retry: Vec<bool> = (0..targets.len())
            .map(|i| {
                let t = &targets[i];
                left_to_borrow.get(i).copied().unwrap_or(false)
                    && (!t.tried_before || owed.contains(&t.filename))
                    && t.needs_repair()
                    && !crate::postproc::direct_unpack_has_virtual(
                        &[
                            dest_dir,
                            &[crate::paths::PATH_SEPARATOR],
                            t.filename.as_slice(),
                        ]
                        .concat(),
                    )
            })
            .collect();
        for (t, r) in targets.iter().zip(&retry) {
            if *r {
                owed.remove(&t.filename);
            }
        }
        drop(owed);
        if !retry.iter().any(|r| *r) {
            return;
        }
        let saved: Vec<bool> = targets.iter().map(|t| t.patch_eligible).collect();
        for (t, r) in targets.iter_mut().zip(&retry) {
            if *r {
                let mut msg = b"Could not borrow dead volume ".to_vec();
                msg.extend_from_slice(&t.filename);
                msg.extend_from_slice(b"; recreating it from a byte-identical duplicate");
                self.print_message(q, MessageKind::Info, &msg);
            } else {
                t.patch_eligible = false;
            }
        }
        self.exec_repair(
            q,
            opts,
            dest_dir,
            targets,
            donors,
            member_names,
            counters,
            &[],
        );
    
        for ((t, s), r) in targets.iter_mut().zip(saved).zip(&retry) {
            t.patch_eligible = s;
            if *r && t.needs_repair() {
                let mut msg = b"No byte-identical duplicate holds ".to_vec();
                msg.extend_from_slice(&t.filename);
                msg.extend_from_slice(
                    b" either; a later run may still borrow it, else par2 rebuilds it",
                );
                self.print_message(q, MessageKind::Info, &msg);
            }
        }
    }

    /// Data files of the download still queued and the download's id (`op == 16`), each
    /// `None` when the host cannot tell.
    /// The number of data files still queued in the target download, and its id; both
    /// `None` when the download is gone.
    fn pending_data_files(&self, q: JobQueue<'_>) -> (Option<usize>, Option<i32>) {
        let host = q.host;
        host.with_locked_queue(|dq_ptr| {
            let nzb = if self.live_mode {
                host.queue_find_by_id(dq_ptr, q.nzb_id())
            } else if q.post_ptr().is_some() {
                host.post_snap(q.post_ptr()).nzb_ptr
            } else {
                NzbRef::NONE
            };
            if nzb.is_none() {
                return (None, None);
            }
            let pending = (0..host.nzb_file_len(nzb))
                .map(|i| host.nzb_file_at(nzb, i))
                .filter(|&f| f.is_some() && !host.file_snap(f).par_file)
                .count();
            (Some(pending), Some(host.nzb_snap(nzb, false).id))
        })
    }

    /// A direct unpack thread still runs for the post-processed download (paused for its
    /// repair): it reads rebuilt dead volumes itself.
    fn direct_unpack_running(&self, q: JobQueue<'_>) -> bool {
        let host = q.host;
        host.with_locked_queue(|_| {
            let nzb = if q.post_ptr().is_some() {
                host.post_snap(q.post_ptr()).nzb_ptr
            } else {
                NzbRef::NONE
            };
            !nzb.is_none() && host.nzb_snap(nzb, false).has_unpack_thread
        })
    }

    fn exec_cross_pack_repair(
        &self,
        q: JobQueue<'_>,
        opts: &HostOptions,
        dest_dir: &[u8],
        targets: &mut [RepairTarget],
        donors: &[DonorSource],
        member_names: &[Vec<u8>],
        counters: &mut RunCounters,
        splice: bool,
    ) -> Option<(bool, Vec<u8>)> {
        self.exec_cross_pack_repair_with_splice(
            q,
            opts,
            dest_dir,
            targets,
            donors,
            member_names,
            counters,
            splice,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_cross_pack_repair_with_splice(
        &self,
        q: JobQueue<'_>,
        opts: &HostOptions,
        dest_dir: &[u8],
        targets: &mut [RepairTarget],
        donors: &[DonorSource],
        member_names: &[Vec<u8>],
        counters: &mut RunCounters,
        splice: bool,
        splice_ledger: Option<std::sync::Arc<std::sync::Mutex<crate::spliceio::SpliceLedger>>>,
        splice_sink: Option<std::sync::Arc<std::sync::Mutex<Box<dyn crate::spliceio::SpliceSink>>>>,
    ) -> Option<(bool, Vec<u8>)> {
        let member_name_refs: Vec<&[u8]> = member_names.iter().map(|m| m.as_slice()).collect();
        let target_inputs: Vec<CrossPackTargetInput> = targets
            .iter()
            .map(|t| CrossPackTargetInput {
                filename: t.filename.clone(),
                decoded_file_size: t.decoded_file_size,
                encoded_size: t.encoded_size,
                patch_eligible: t.patch_eligible,
                holes: t.holes.clone(),
                all_articles_failed: crate::streamrepair::nothing_arrived(
                    t.decoded_file_size,
                    &t.holes,
                ),
            })
            .collect();
        let pw =
            (!counters.target_password.is_empty()).then_some(counters.target_password.as_slice());

        // A splice whose extraction ended (a fleet hold stops it) is filled no further.
        let splice_id = if splice { self.target_nzb_id(q) } else { None };
        let dropped = || splice_id.is_some_and(crate::postproc::direct_unpack_splice_dropped);
        let aborted = || self.host_is_stopped(q) || self.yield_stops_now() || dropped();
        let mut emit_msg = |kind: TargetMessageKind, text: &[u8]| {
            self.print_message(q, map_target_msg_kind(kind), text);
        };
        let rar_vol_cb = |member_name: &[u8],
                          vol: &crate::rarreader::Volume,
                          files: &[crate::rarreader::RarFile]| {
            for line in format_rar_volume_debug_lines(member_name, vol, files) {
                self.global_log(q, MessageKind::Debug, &line);
            }
        };
        let rar_vol_ref: Option<
            &dyn Fn(&[u8], &crate::rarreader::Volume, &[crate::rarreader::RarFile]),
        > = self.debug_enabled.then_some(
            &rar_vol_cb as &dyn Fn(&[u8], &crate::rarreader::Volume, &[crate::rarreader::RarFile]),
        );

        let (pending_data_files, nzb_id) = self.pending_data_files(q);
        // The download's own id, also for a splice: an earlier match of a copy's video with
        // this download's carries over to the splice of the same video (soak r0029).
        let confirmed_for = nzb_id;
        // Only direct unpack reads a rebuilt dead volume: without it nothing is borrowed.
        // (a splice target is a bare file: there are no dead volumes to rebuild in its run)
        let nzb_id = nzb_id.filter(|_| direct_unpack_on() && !splice);
        let dead_nzb_id = nzb_id;
        // After direct unpack ended without them, finished dead volumes are written as real
        // volumes for the ordinary unpack.
        let materialize = nzb_id.is_some() && !self.live_mode && !self.direct_unpack_running(q);
        let dead_context = crate::streamrepair::DeadVolumeContext {
            pending_data_files,
            nzb_id,
            materialize,
            live: self.live_mode,
        };
        // The queued data files with their exact sizes where known: an arrived article's yEnc
        // header, else the par2 index on disk (a split's queued volumes then map with it).
        let queued = self.queued_data_files(q);
        let queued_names: Vec<Vec<u8>> = queued.iter().map(|(n, _, _)| n.clone()).collect();
        let par2_sizes =
            if queued.iter().any(|(_, _, exact)| !exact) { par2_file_lengths(dest_dir) } else { Vec::new() };
        let queued_sizes: Vec<(Vec<u8>, Option<i64>)> = queued
            .into_iter()
            .map(|(name, size, exact)| {
                let size = if exact {
                    Some(size)
                } else {
                    par2_sizes.iter().find(|(n, _)| n.eq_ignore_ascii_case(&name)).map(|&(_, len)| len)
                };
                (name, size)
            })
            .collect();
        let Some(mut session) = CrossPackRepairSession::new_with_queued_and_splice(
            dest_dir,
            &member_name_refs,
            &target_inputs,
            pw,
            self.tls_enabled,
            Some(&aborted),
            &mut emit_msg,
            rar_vol_ref,
            dead_context,
            &queued_sizes,
            splice_sink.clone(),
        ) else {
            return None;
        };
        session.set_splice_io(splice_ledger, splice_sink);
        // Live: a split whose other volumes are still downloading has no video size yet,
        // unless each of them has its exact size (they joined its set above).
        session.set_queued_members(&queued_names, &mut emit_msg);
        session.set_whole_proof(splice);
        // what the password did to borrowed encrypted 7z headers is kept for the download's
        // later passes
        session.set_header_memo_download(confirmed_for);
        // Every file arrived: a held copy whose decoder cannot restart is decompressed in this
        // live pass rather than after the download (zero post-processing work).
        session.set_live_decompress(
            self.live_mode && opts.allow_decompress_opt && !splice && dead_nzb_id.is_some()
                && pending_data_files == Some(0),
        );
        if let Some(id) = splice_id {
            session.set_splice_owner(id);
        }
        let mut proven: Option<(bool, Vec<u8>)> = None;
        // A volume that lost only its headers is rebuilt and written back as the session
        // starts, before any donor pass would report it: it is repaired already. A lost
        // volume of a split given its length and a file (`presize_dead_split_pieces`) is one
        // hole now: the job keeps it even when no donor pass follows, or a later pass would
        // take the file's zeros for the download's own bytes.
        // (as they were: a placeholder the session removes again restores its target)
        let before: Vec<(i64, Vec<NzbgetRsByteRange>, bool)> =
            targets.iter().map(|t| (t.decoded_file_size, t.holes.clone(), t.recreated)).collect();
        for (t, holes) in targets.iter_mut().zip(session.target_holes()) {
            if holes.is_empty() {
                t.holes.clear();
            } else if t.holes.is_empty() {
                t.holes = holes.clone();
                // the file is there now, as long as the volume: once borrowed whole it is
                // repaired, not a file no duplicate could supply
                if t.decoded_file_size <= 0 {
                    if let Some(end) = holes.iter().map(|h| h.offset + h.size).max() {
                        t.decoded_file_size = end;
                        t.recreated = true;
                    }
                }
            }
        }

        let mut tried_postings: BTreeSet<Vec<u8>> = BTreeSet::new();
        // Holes only in volumes that arrived: a twin lends them one for one in the same-bytes
        // pass (its container is this download's), so this pass reads nothing of it (soak
        // r0075p, r0078p: the twin's volume headers were swept and its own lost copy of the
        // holes asked again, until the pass's wait ran out before the alt behind it was asked).
        // A dead volume is borrowed only here, so while one is left the twin stays (also one a
        // live run tried before, no longer patch-eligible but still offered to the borrow).
        let twins_lend_one_for_one = !splice && !target_inputs.iter().any(|t| t.all_articles_failed);
        // A splice restarts a compressed copy near the frontier or leaves it to the fallback,
        // which downloads it whole anyway: decompressing it whole here only spends the same.
        let allow_decompress = !self.live_mode && opts.allow_decompress_opt && !splice;

        // (id, par2 fingerprint, labelled another video) of every donor, for twin lookups
        let donor_prints: Vec<(i32, Vec<u8>, bool)> =
            donors.iter().map(|d| (d.id, d.files_fp.clone(), d.other_video)).collect();
        for donor in donors {
            // A pass stopping for a newly dead volume probes no further donor, nor one whose holes
            // no donor may fill now.
            // A splice target filled by a copy that gave no check of it is checked against the
            // next copy's headers.
            let awaiting_check = splice && !session.has_inner_holes();
            if self.host_is_stopped(q)
                || dropped()
                || self.yielding.load(Ordering::SeqCst)
                || (!awaiting_check && (!session.has_inner_holes() || !session.has_patchable_holes()))
            {
                break;
            }
            // A compressed copy lends a splice only through a restart near the frontier, which
            // a copy missing articles cannot run to the end: nothing of it is read. (A filled
            // splice waiting for a check still reads its headers: the check needs no restart.)
            if donor.twin && twins_lend_one_for_one {
                let mut msg = b"Not cross-packing twin ".to_vec();
                msg.extend_from_slice(&donor.info_name);
                msg.extend_from_slice(b": it lends one for one, in the same-bytes pass");
                self.print_message(q, MessageKind::Detail, &msg);
                continue;
            }
            if splice && !awaiting_check && donor.unborrowable && donor.damaged {
                let mut msg = b"Skipping copy ".to_vec();
                msg.extend_from_slice(&donor.info_name);
                msg.extend_from_slice(
                    b" for the splice: it lends by no range (compressed or locked) and misses articles a restart would need",
                );
                self.print_message(q, MessageKind::Info, &msg);
                continue;
            }

            let Some(donor_nzb) = self.parse_donor(q, &donor.queued_filename, &opts.par_ignore_ext)
            else {
                continue;
            };
            let donor_key = Self::build_parsed_donor_key(&donor_nzb, &donor.password);
            if !tried_postings.insert(donor_key) {
                let mut msg = b"Skipping another copy of duplicate posting ".to_vec();
                msg.extend_from_slice(&donor.info_name);
                self.print_message(q, MessageKind::Info, &msg);
                continue;
            }
            if self.donor_dead(q, donor, &donor_nzb, counters) {
                continue;
            }
            self.begin_donor_turn(q, donor, !donors.last().is_some_and(|l| std::ptr::eq(l, donor)), opts.timeout_sec);

            let donor_file_names: Vec<&[u8]> = donor_nzb
                .files
                .iter()
                .map(|f| f.filename.as_slice())
                .collect();
            let donor_file_sizes: Vec<i64> = donor_nzb.files.iter().map(|f| f.size).collect();
            let donor_article_sizes: Vec<Vec<i32>> = donor_nzb
                .files
                .iter()
                .map(|f| f.article_sizes.clone())
                .collect();

            struct NativeCrossPackEnv<'a> {
                ctrl: &'a NzbgetRsStreamRepairCtrl,
                q: JobQueue<'a>,
                donor_files: &'a [DonorParsedFile],
                targets: &'a mut [RepairTarget],
                recovered_bytes: &'a mut i64,
                recovered_holes: &'a mut i32,
                splice_id: Option<i32>,
            }

            impl NativeCrossPackEnv<'_> {
                fn begin_multi(&mut self, parts: &[(i32, i32)], wave: bool) -> bool {
                    let mut ids = Vec::with_capacity(parts.len());
                    for &(member, part) in parts {
                        let msg = usize::try_from(member)
                            .ok()
                            .and_then(|m| self.donor_files.get(m))
                            .and_then(|df| {
                                let pi = usize::try_from(part).ok()?;
                                let id = df.article_msg_ids.get(pi)?;
                                let edge = is_edge_part(pi, df.article_msg_ids.len());
                                Some((id.clone(), Arc::clone(&df.groups), edge))
                            });
                        // Every part must map to a request, or the delivery order would shift.
                        let Some(id) = msg else {
                            return false;
                        };
                        ids.push(id);
                    }
                    let (requests, plan) = plan_prefetch(self.ctrl.nzb_id, ids);
                    {
                        let mut st = self.ctrl.fetch_stats.lock().unwrap_or_else(|e| e.into_inner());
                        st.count_batch(requests.len(), wave);
                    }
                    self.ctrl.set_prefetch_plan(plan);
                    self.ctrl.batch_fetcher.begin(requests);
                    true
                }
            }

            impl CrossPackDonorEnv for NativeCrossPackEnv<'_> {
                fn is_stopped(&mut self) -> bool {
                    // Still asks the queue for new dead volumes while a volume finishes, so
                    // the yield is raised as soon as one turns up.
                    let new_dead = self.ctrl.yield_for_new_dead(self.q);
                    self.ctrl.widen_when_drained(self.q);
                    self.ctrl.host_is_stopped(self.q)
                        || self.ctrl.skip_donor.load(Ordering::SeqCst)
                        || (new_dead && self.ctrl.yield_stops_now())
                        || self.splice_id.is_some_and(crate::postproc::direct_unpack_splice_dropped)
                }

                fn set_finishing_volume(&mut self, on: bool) {
                    self.ctrl.finishing_volume.store(on, Ordering::SeqCst);
                }

                fn finishing_volume(&self) -> bool {
                    self.ctrl.finishing_volume.load(Ordering::SeqCst)
                }

                fn fetch_donor_part(
                    &mut self,
                    member_index: i32,
                    part_index: i32,
                ) -> Option<FetchedDonorArticle> {
                    if member_index < 0 || part_index < 0 {
                        return None;
                    }
                    let df = self.donor_files.get(member_index as usize)?;
                    let msg_id = df.article_msg_ids.get(part_index as usize)?;
                    if let Some((hit, stored)) = held_article(self.ctrl.nzb_id, msg_id) {
                        let mut st = self.ctrl.fetch_stats.lock().unwrap_or_else(|e| e.into_inner());
                        if stored {
                            st.from_store += 1;
                        } else {
                            st.from_memory += 1;
                        }
                        return Some(hit);
                    }
                    let started = std::time::Instant::now();
                    let fetched = self.ctrl.fetcher.fetch(msg_id, &df.groups);
                    if fetched.success {
                        keep_single(
                            self.ctrl.nzb_id,
                            msg_id,
                            FetchedDonorArticle {
                                success: true,
                                offset: fetched.offset,
                                file_size: fetched.file_size,
                                data: fetched.data.clone(),
                                missing: false,
                            },
                            &fetched.filename,
                        );
                        crate::donorstore::also_owned_by(self.ctrl.lending.load(Ordering::SeqCst), msg_id);
                    }
                    {
                        let mut st = self.ctrl.fetch_stats.lock().unwrap_or_else(|e| e.into_inner());
                        st.singles += 1;
                        st.bytes += fetched.data.len() as u64;
                        self.ctrl.borrow_fetched.fetch_add(fetched.data.len() as u64, Ordering::SeqCst);
                        st.waited += started.elapsed();
                    }
                    // only a 430 from every server proves the article gone; a timeout is no evidence
                    let missing = !fetched.success
                        && fetched.not_found_430
                        && !fetched.transient
                        && !fetched.timed_out
                        && crate::articlefetcher::known_missing_everywhere(msg_id);
                    if missing && is_edge_part(part_index as usize, df.article_msg_ids.len()) {
                        self.ctrl.map_reads_answered.fetch_add(1, Ordering::SeqCst);
                    }
                    Some(FetchedDonorArticle {
                        success: fetched.success,
                        offset: fetched.offset,
                        file_size: fetched.file_size,
                        data: fetched.data,
                        missing,
                    })
                }

                fn begin_donor_prefetch(&mut self, member_index: i32, part_indices: &[i32]) {
                    if member_index < 0 {
                        return;
                    }
                    let Some(df) = self.donor_files.get(member_index as usize) else {
                        return;
                    };
                    let parts = df.article_msg_ids.len();
                    let ids = part_indices
                        .iter()
                        .filter(|&&pi| pi >= 0)
                        .filter_map(|&pi| {
                            let id = df.article_msg_ids.get(pi as usize)?;
                            Some((id.clone(), Arc::clone(&df.groups), is_edge_part(pi as usize, parts)))
                        })
                        .collect();
                    let (requests, plan) = plan_prefetch(self.ctrl.nzb_id, ids);
                    {
                        let mut st = self.ctrl.fetch_stats.lock().unwrap_or_else(|e| e.into_inner());
                        st.count_batch(requests.len(), false);
                    }
                    self.ctrl.set_prefetch_plan(plan);
                    self.ctrl.batch_fetcher.begin(requests);
                }

                fn begin_donor_prefetch_multi(&mut self, parts: &[(i32, i32)]) -> bool {
                    self.begin_multi(parts, true)
                }

                fn begin_donor_prefetch_edges(&mut self, parts: &[(i32, i32)]) -> bool {
                    self.begin_multi(parts, false)
                }

                fn next_donor_prefetch(&mut self) -> Option<FetchedDonorArticle> {
                    // A wave drains its batch here without asking `is_stopped`: the download
                    // ending during it must still widen it.
                    self.ctrl.widen_when_drained(self.q);
                    let started = std::time::Instant::now();
                    let fetched = self.ctrl.next_planned_article();
                    let mut st = self.ctrl.fetch_stats.lock().unwrap_or_else(|e| e.into_inner());
                    st.waited += started.elapsed();
                    fetched
                }

                fn next_donor_prefetch_ready(&mut self, _fallback_index: usize) -> Option<(usize, FetchedDonorArticle)> {
                    self.ctrl.widen_when_drained(self.q);
                    let started = std::time::Instant::now();
                    let fetched = self.ctrl.next_planned_article_ready();
                    let mut st = self.ctrl.fetch_stats.lock().unwrap_or_else(|e| e.into_inner());
                    st.waited += started.elapsed();
                    fetched
                }

                fn cancel_donor_prefetch(&mut self) {
                    self.ctrl.prefetch_plan.lock().unwrap_or_else(|e| e.into_inner()).clear();
                    let mut ready = self.ctrl.prefetch_ready.lock().unwrap_or_else(|e| e.into_inner());
                    ready.held.clear();
                    ready.req_to_plan.clear();
                    drop(ready);
                    self.ctrl.batch_fetcher.cancel_remaining();
                }

                fn begin_materialize_member(&mut self, member_index: i32) {
                    if member_index < 0 {
                        return;
                    }
                    let Some(df) = self.donor_files.get(member_index as usize) else {
                        return;
                    };
                    let parts = df.article_msg_ids.len();
                    let ids = df
                        .article_msg_ids
                        .iter()
                        .enumerate()
                        .map(|(pi, msg_id)| (msg_id.clone(), Arc::clone(&df.groups), is_edge_part(pi, parts)))
                        .collect();
                    let (requests, plan) = plan_prefetch(self.ctrl.nzb_id, ids);
                    {
                        let mut st = self.ctrl.fetch_stats.lock().unwrap_or_else(|e| e.into_inner());
                        st.count_batch(requests.len(), false);
                    }
                    self.ctrl.set_prefetch_plan(plan);
                    self.ctrl.batch_fetcher.begin(requests);
                }

                fn next_materialize_article(&mut self) -> Option<FetchedDonorArticle> {
                    self.next_donor_prefetch()
                }

                fn cancel_materialize_member(&mut self) {
                    self.cancel_donor_prefetch();
                }

                fn set_progress(&mut self, label: &[u8], stage_progress: i32) {
                    if !self.ctrl.live_mode {
                        self.ctrl
                            .set_post_progress(self.q, label, stage_progress);
                    
                    }
                }

                fn set_materializing(&mut self, delta: i32) {
                    self.ctrl.materializing.fetch_add(delta, Ordering::SeqCst);
                }

                fn add_recovered(&mut self, bytes: i64, holes: i32) {
                    *self.recovered_bytes = self.recovered_bytes.saturating_add(bytes);
                    let fresh = credit_after_patched(&self.ctrl.patched_uncredited, bytes);
                    self.ctrl.progress_bytes.fetch_add(fresh, Ordering::SeqCst);
                    *self.recovered_holes = self.recovered_holes.saturating_add(holes);
                }

                fn note_patched(&mut self, bytes: i64) {
                    if bytes > 0 {
                        self.ctrl.patched_uncredited.fetch_add(bytes, Ordering::SeqCst);
                        self.ctrl.progress_bytes.fetch_add(bytes, Ordering::SeqCst);
                    }
                }

                fn drop_uncredited(&mut self) {
                    self.ctrl.patched_uncredited.store(0, Ordering::SeqCst);
                }

                fn sync_target_holes(&mut self, target_holes: &[Vec<NzbgetRsByteRange>]) {
                    for (t, holes) in self.targets.iter_mut().zip(target_holes.iter()) {
                        t.holes = holes.clone();
                    }
                }

                fn emit_message_bytes(&mut self, kind: TargetMessageKind, text: &[u8]) {
                    self.ctrl
                        .print_message(self.q, map_target_msg_kind(kind), text);
                
                }

                fn emit_extractor_log(&mut self, kind: i32, msg: &str) {
                    // the extractor's codes: 0 info, 1 error, 2 warning, else detail
                    let log_kind = match kind {
                        0 => MessageKind::Info,
                        1 => MessageKind::Error,
                        2 => MessageKind::Warning,
                        _ => MessageKind::Detail,
                    };
                    self.ctrl
                        .global_log(self.q, log_kind, msg.as_bytes());
                
                }

                fn on_rar_volume_parsed(
                    &mut self,
                    member_name: &[u8],
                    vol: &crate::rarreader::Volume,
                    files: &[crate::rarreader::RarFile],
                ) {
                    if self.ctrl.debug_enabled {
                        for line in format_rar_volume_debug_lines(member_name, vol, files) {
                            self.ctrl.global_log(self.q, MessageKind::Debug, &line);
                        }
                    }
                }
            }

            self.lending.store(donor.id, Ordering::SeqCst);
            let mut env = NativeCrossPackEnv {
                ctrl: self,
                q,
                donor_files: &donor_nzb.files,
                targets,
                recovered_bytes: &mut counters.recovered_bytes,
                recovered_holes: &mut counters.recovered_holes,
                splice_id,
            };

            // Borrowing dead volumes: a yield waits for this donor's first dead volume (its
            // check included), so the next pass resumes after it instead of fetching it again.
            // The session clears this after each volume it borrows.
            self.finishing_volume
                .store(session.has_pending_dead_fills(), Ordering::SeqCst);
            *self.fetch_stats.lock().unwrap_or_else(|e| e.into_inner()) =
                DonorFetchStats::default();
            let donor_started = std::time::Instant::now();
            // A merge or split since this run read its target and donors changed the files this
            // check compares: its match is then not recorded
            // (see `postproc::note_dead_volume_donor_confirmed_at`).
            let confirmation_generation = counters.confirmation_generation;
            // A match of an earlier run of this download (its video bytes against the
            // download's own) carries over to the dead volumes that have none of the download's
            // bytes left around them, unless a label says the copy holds another video.
            // A splice has no dead volumes but the same video to finish: a match carries over to
            // it as well. So does a match of a twin of this copy (the same par2 file list, so the
            // same bytes): soak r0029's splice skipped the twin of the copy whose video a live
            // borrow had matched, "content identity not confirmed", and failed over.
            session.set_donor_known_same(
                dead_nzb_id
                    .or(confirmed_for.filter(|_| splice))
                    .filter(|_| !donor.other_video)
                    .and_then(|id| known_same_video(id, donor.id, &donor.files_fp, &donor_prints)),
            );
            // A splice restarts a compressed copy only when its decode can run to the end.
            session.set_donor_restartable(!donor.other_video && !(splice && donor.damaged));
            session.set_map_memo_donor(donor.id);
            // what the download fetches instead of this donor's lending: a failover once par2
            // failed or cannot cover, the par2 recovery while it covers and a live session of
            // this download runs to repair it (`LiveParRepair` yes or auto: the option alone
            // does not say the job gets one, as after a restart, with too small a ParBuffer or
            // too many pieces), else not known: a par2 repair after the download is
            // post-processing work, which a live borrow beats whatever its bytes
            session.set_map_alternative(if opts.alternative_bytes > 0 {
                Some(opts.alternative_bytes)
            } else if counters.par_covers
                && crate::options::live_par_repair()
                && crate::parchecker::streaming_session_has_session(self.nzb_id)
            {
                Some(0)
            } else {
                None
            });
            session.process_donor(
                &donor.queued_filename,
                &donor.info_name,
                &donor.password,
                &donor_file_names,
                &donor_file_sizes,
                &donor_article_sizes,
                allow_decompress,
                &mut env,
            );
            // later fetches of this run (another donor, a one-for-one pass) lend for no copy
            self.lending.store(0, Ordering::SeqCst);
            self.finishing_volume.store(false, Ordering::SeqCst);
            {
                let st = self.fetch_stats.lock().unwrap_or_else(|e| e.into_inner());
                if st.bytes > 0 {
                    let line = st.line(
                        &donor.info_name,
                        donor_started.elapsed(),
                        self.batch_fetcher.worker_count(),
                    );
                    drop(st);
                    self.print_message(q, MessageKind::Info, &line);
                }
            }
            // A donor whose video was checked while dead volumes waited for it: the queue
            // stops keeping the download for it once it fails the check in a few runs. Live
            // repair decompresses only once every file arrived, so before that a donor holding
            // its video compressed cannot lend live and counts as one that failed it.
            let identity = if session.donor_differed() {
                Some(false)
            } else {
                session
                    .donor_identity()
                    .or_else(|| (self.live_mode && session.donor_compressed()).then_some(false))
            };
            if let (Some(id), Some(confirmed)) = (dead_nzb_id, identity) {
                if session.has_pending_dead_fills() || confirmed {
                    crate::postproc::note_dead_volume_donor_identity(
                        id,
                        &donor.queued_filename,
                        confirmed,
                    );
                }
                // Lends unchecked later only while no check found its video different, and only
                // when the match was a check of the video itself.
                if let (true, false, Some(size)) =
                    (confirmed, session.donor_differed(), session.video_confirmed_size())
                {
                    let recorded = crate::postproc::note_dead_volume_donor_confirmed_at(
                        id,
                        donor.id,
                        size,
                        confirmation_generation,
                    );
                    if recorded && !donor.other_video {
                        note_live_video_match(q.host, id, donor.id, confirmation_generation);
                    }
                }
            }
            if let (Some(id), true) = (dead_nzb_id, session.donor_differed()) {
                crate::postproc::forget_dead_volume_donor_confirmed(id, donor.id);
                revoke_live_video_match(q.host, id, donor.id);
            }
            // A splice's own match of a copy's video with the kept output stands for that copy's
            // twins later in the pass: one that lent only part (its own articles lost past some
            // point) hands the rest to its twin, which has none of the download's bytes around
            // the holes left to compare (`known_same_video`). A check that differed forgets it.
            // (Not when the whole file it completed failed its CRC32, nor for a copy labelled
            // another video; a twin placed before it in the donor order has had its turn.)
            if let (true, Some(id)) = (splice, confirmed_for) {
                if session.donor_differed() || session.whole_proven() == Some(false) {
                    crate::postproc::forget_dead_volume_donor_confirmed(id, donor.id);
                    revoke_live_video_match(q.host, id, donor.id);
                } else if let (Some(true), Some(size), false) =
                    (session.donor_identity(), session.video_confirmed_size(), donor.other_video)
                {
                    crate::postproc::note_dead_volume_donor_confirmed_at(
                        id,
                        donor.id,
                        size,
                        confirmation_generation,
                    );
                }
            }
            if let Some(ok) = session.whole_proven() {
                // the copy's video matched the download's own output and the whole file its
                // CRC32: an alt
                if let (true, Some(id)) = (ok, self.target_nzb_id(q)) {
                    note_live_video_match(q.host, id, donor.id, counters.confirmation_generation);
                }
                proven = Some((ok, donor.info_name.clone()));
                break;
            }
        }
        self.end_donor_turns(q, opts.timeout_sec);
        if self.live_mode && !session.arrival_wait_targets().is_empty() {
            let mut ids = self.headers_wait.lock().unwrap_or_else(|e| e.into_inner());
            for t in session.arrival_wait_targets().iter().filter_map(|&t| targets.get(t)) {
                if !ids.contains(&t.file_id) {
                    ids.push(t.file_id);
                }
            }
        }
        if self.live_mode && session.restart_waiting_kept() {
            let mut ids = self.headers_wait.lock().unwrap_or_else(|e| e.into_inner());
            for t in targets.iter().filter(|t| t.needs_repair()) {
                if !ids.contains(&t.file_id) {
                    ids.push(t.file_id);
                }
            }
        }
        // A lost split volume's file removed again (its set borrowed nothing) is the file of
        // which nothing arrived it was: a later pass gives it a file again.
        for &t in session.dropped_placeholders() {
            if let (Some(target), Some((size, holes, recreated))) = (targets.get_mut(t), before.get(t)) {
                target.decoded_file_size = *size;
                target.holes = holes.clone();
                target.recreated = *recreated;
            }
        }
        proven
    }

    fn report_remaining_holes(
        &self,
        q: JobQueue<'_>,
        targets: &[RepairTarget],
        counters: &mut RunCounters,
    ) {
        let interrupted = self.interrupted(q);
        if interrupted {
            let unfinished = targets
                .iter()
                .filter(|t| t.decoded_file_size <= 0 || !t.holes.is_empty())
                .count() as i32;
            counters.holes_remain |= unfinished > 0;
            let msg =
                format!("Stream repair interrupted with {unfinished} file(s) still incomplete");
            self.print_message(q, MessageKind::Info, msg.as_bytes());
        }

        let par_disposition: &[u8] = if counters.has_par_files {
            b"left to par-repair"
        } else {
            b"no par2 files to repair it"
        };

        for target in targets {
            let (outcome, new_articles, new_failed_size, new_failed_par_size) =
                classify_remaining_hole_target(
                    interrupted,
                    target.decoded_file_size,
                    target.holes.is_empty(),
                    target.is_par_file,
                    target.failed_articles,
                    target.failed_size,
                    target.missed_size,
                    counters.recovered_articles,
                    counters.recovered_failed_size,
                    counters.recovered_failed_par_size,
                );
            counters.recovered_articles = new_articles;
            counters.recovered_failed_size = new_failed_size;
            counters.recovered_failed_par_size = new_failed_par_size;
            if outcome == 0 || outcome == 1 {
                continue;
            }
            counters.holes_remain = true;
            if outcome == 2 {
                let mut msg = b"Stream repair of ".to_vec();
                msg.extend_from_slice(&target.filename);
                msg.extend_from_slice(b": no duplicate could supply the file (");
                msg.extend_from_slice(par_disposition);
                msg.push(b')');
                self.print_message(q, MessageKind::Info, &msg);
            } else {
                let missing = total_size(&target.holes);
                let (part_articles, part_size) = partial_hole_credit(
                    target.initial_hole_bytes,
                    missing,
                    target.failed_articles,
                    target.failed_size,
                    target.missed_size,
                );
                counters.recovered_articles =
                    counters.recovered_articles.saturating_add(part_articles);
                counters.recovered_failed_size =
                    counters.recovered_failed_size.saturating_add(part_size);
                if target.is_par_file {
                    counters.recovered_failed_par_size =
                        counters.recovered_failed_par_size.saturating_add(part_size);
                }
                let miss_mb = stream_repair_bytes_to_mb(missing);
                let mut msg = b"Stream repair of ".to_vec();
                msg.extend_from_slice(&target.filename);
                msg.extend_from_slice(
                    format!(": {miss_mb:.1} MB still missing after stream repair (").as_bytes(),
                );
                msg.extend_from_slice(par_disposition);
                msg.push(b')');
                self.print_message(q, MessageKind::Info, &msg);

                if is_incomplete_nzb_hole(missing, target.encoded_size) {
                    let dec_mb = stream_repair_bytes_to_mb(target.decoded_file_size);
                    let cov_mb =
                        stream_repair_bytes_to_mb(target.decoded_file_size.saturating_sub(missing));
                    let mut warn_msg = target.filename.clone();
                    warn_msg.extend_from_slice(
                        format!(
                            " is {dec_mb:.1} MB according to its articles, but the nzb's articles cover only {cov_mb:.1} MB of it: the nzb is incomplete"
                        )
                        .as_bytes(),
                    );
                    self.print_message(q, MessageKind::Warning, &warn_msg);
                }
            }
        }
    }

    fn repair_completed_post(
        &self,
        q: JobQueue<'_>,
        opts: &HostOptions,
        dest_dir: &[u8],
        targets: &[RepairTarget],
        counters: &RunCounters,
    ) {
        use crate::queuesubsys_host::{
            NZB_I64_CUR_FAILED_SIZE, NZB_I64_CUR_SUCCESS_SIZE, NZB_I64_DUPE_RECOVERED_BYTES,
            NZB_I64_FAILED_SIZE, NZB_I64_PAR_CUR_FAILED_SIZE, NZB_I64_PAR_CUR_SUCCESS_SIZE,
            NZB_I64_PAR_FAILED_SIZE, NZB_I64_PAR_SUCCESS_SIZE, NZB_I64_SUCCESS_SIZE,
            NZB_INT_DUPE_RECOVERED_ARTICLES, NZB_INT_DUPE_RECOVERED_HOLES,
            NZB_INT_PAR_RENAME_STATUS, POST_INT_FORCE_PAR_FULL, POST_INT_REQUEST_PAR_CHECK,
            POST_INT_STREAM_REPAIR_DONE, POST_INT_STREAM_REPAIR_RECOVERED, POST_INT_WORKING,
        };
        let interrupted = self.interrupted(q);
        let host = q.host;
        host.with_locked_queue(|dq_ptr| {
            let Some(snap) = self.inspect_target(q, dq_ptr, false) else {
                return;
            };
            let nzb_ptr = snap.nzb_ptr;
            self.publish_borrow_fetched(host, nzb_ptr);
            let mut job_count = snap.job_count;

            for target in targets {
                if target.decoded_file_size > 0 && target.holes.is_empty() {
                    host.nzb_stream_repair_update_completed_file(nzb_ptr, target.file_id, 1);
                } else if target.recreated {
                    host.nzb_stream_repair_update_completed_file(nzb_ptr, target.file_id, 2);
                }
            }

            let mut job_idx = 0usize;
            while job_idx < job_count {
                if !interrupted {
                    host.nzb_stream_repair_erase_job(nzb_ptr, job_idx, false);
                    job_count -= 1;
                    continue;
                }

                let jd = Self::repair_job(q, nzb_ptr, job_idx);
                let mut erased = false;
                if let Some(target) = targets.iter().find(|t| t.file_id == jd.file_id) {
                    if target.holes.is_empty() && target.decoded_file_size > 0 {
                        host.nzb_stream_repair_erase_job(nzb_ptr, job_idx, false);
                        job_count -= 1;
                        erased = true;
                    } else {
                        let new_dec = if jd.decoded_file_size <= 0 && target.decoded_file_size > 0 {
                            target.decoded_file_size
                        } else {
                            -1
                        };
                        Self::update_job_holes(q, nzb_ptr, job_idx, new_dec, &target.holes);
                    }
                }
                if !erased {
                    job_idx += 1;
                }
            }

            let ns = host.nzb_snap(nzb_ptr, false);
            let action = resolve_completion_par_action(
                counters.recovered_bytes,
                counters.holes_remain,
                ns.par_rename_status != RS_NONE,
                ns.par_status,
                opts.par_check == crate::queuesubsys_host::PC_MANUAL,
            );
            let request_par_check = action.check_main_pars
                && crate::parparser::find_main_pars(crate::fsops::path(dest_dir), false, |_| {});

            if counters.recovered_articles > 0
                || counters.recovered_bytes > 0
                || counters.recovered_holes > 0
            {
                crate::repairsummary::note_payload(
                    ns.id,
                    counters.recovered_articles.max(0) as u64,
                    counters.recovered_bytes.max(0) as u64,
                    counters.recovered_holes.max(0) as u64,
                );
                host.nzb_set_int(
                    nzb_ptr,
                    NZB_INT_DUPE_RECOVERED_ARTICLES,
                    ns.dupe_recovered_articles + counters.recovered_articles,
                );
                host.nzb_set_i64(
                    nzb_ptr,
                    NZB_I64_DUPE_RECOVERED_BYTES,
                    ns.dupe_recovered_bytes + counters.recovered_bytes,
                );
                host.nzb_set_int(
                    nzb_ptr,
                    NZB_INT_DUPE_RECOVERED_HOLES,
                    ns.dupe_recovered_holes + counters.recovered_holes,
                );
            }
            if counters.recovered_failed_size > 0 {
                let pair = |failed, success| SizePair { failed, success };
                let mut sizes = NzbSizes {
                    total: pair(ns.failed_size, ns.success_size),
                    current: pair(ns.current_failed_size, ns.current_success_size),
                    par: pair(ns.par_failed_size, ns.par_success_size),
                    par_current: pair(ns.par_current_failed_size, ns.par_current_success_size),
                };
                sizes.credit_repaired(
                    counters.recovered_failed_size,
                    counters.recovered_failed_par_size,
                );
                host.nzb_set_i64(nzb_ptr, NZB_I64_FAILED_SIZE, sizes.total.failed);
                host.nzb_set_i64(nzb_ptr, NZB_I64_SUCCESS_SIZE, sizes.total.success);
                host.nzb_set_i64(nzb_ptr, NZB_I64_CUR_FAILED_SIZE, sizes.current.failed);
                host.nzb_set_i64(nzb_ptr, NZB_I64_CUR_SUCCESS_SIZE, sizes.current.success);
                host.nzb_set_i64(nzb_ptr, NZB_I64_PAR_FAILED_SIZE, sizes.par.failed);
                host.nzb_set_i64(nzb_ptr, NZB_I64_PAR_SUCCESS_SIZE, sizes.par.success);
                host.nzb_set_i64(nzb_ptr, NZB_I64_PAR_CUR_FAILED_SIZE, sizes.par_current.failed);
                host.nzb_set_i64(nzb_ptr, NZB_I64_PAR_CUR_SUCCESS_SIZE, sizes.par_current.success);
            }
            let post_ptr = q.post_ptr();
            host.post_set_int(post_ptr, POST_INT_STREAM_REPAIR_DONE, 1);
            host.post_set_int(
                post_ptr,
                POST_INT_STREAM_REPAIR_RECOVERED,
                i32::from(counters.recovered_bytes > 0),
            );
            if action.reset_par_rename {
                host.nzb_set_int(nzb_ptr, NZB_INT_PAR_RENAME_STATUS, RS_NONE);
            }
            if let Some(status) = action.new_par_status {
                host.nzb_set_par_status(nzb_ptr, status);
            }
            if action.force_par_full {
                // Only this borrow asks for it (nothing else did before): live PAR, which
                // re-verified each borrowed range as it landed, may still stand for it.
                let before = host.post_snap(post_ptr).force_par_full;
                if !before {
                    note_full_par_check_for_borrow(nzb_ptr);
                }
                host.post_set_int(post_ptr, POST_INT_FORCE_PAR_FULL, 1);
            }
            if action.clear_request_par_check {
                host.post_set_int(post_ptr, POST_INT_REQUEST_PAR_CHECK, 0);
            }
            if request_par_check {
                host.post_set_int(post_ptr, POST_INT_REQUEST_PAR_CHECK, 1);
            }
            host.dq_save(dq_ptr);
            host.post_set_int(post_ptr, POST_INT_WORKING, 0);
        });
    }

    fn repair_completed_live(
        &self,
        q: JobQueue<'_>,
        targets: &[RepairTarget],
        counters: &RunCounters,
    ) {
        q.host.with_locked_queue(|dq_ptr| {
            self.record_live_pass(q, dq_ptr, targets, counters);
        });
    }

    /// Adds the donor bytes fetched since the last call to the download's
    /// [`BORROW_FETCHED_PARAM`] (under the queue lock): `DownloadedSize` counts only the
    /// download's own articles.
    fn publish_borrow_fetched(&self, host: &crate::queuesubsys_host::QueueSubsysHost, nzb_ptr: NzbRef) {
        // Batched articles count as they arrive, so those of a cancelled batch count too.
        let fetched = self.borrow_fetched.swap(0, Ordering::SeqCst) + self.batch_fetcher.take_fetched_bytes();
        if fetched == 0 {
            return;
        }
        let before = host
            .nzb_get_param(nzb_ptr, BORROW_FETCHED_PARAM)
            .and_then(|v| std::str::from_utf8(cstr::until_nul(&v)).ok()?.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let total = before.saturating_add(fetched).to_string();
        host.nzb_set_param(nzb_ptr, BORROW_FETCHED_PARAM, Some(total.as_bytes()));
    }

    /// Writes one live pass's results to the job; returns the job, 0 when this thread no
    /// longer holds it.
    fn record_live_pass(
        &self,
        q: JobQueue<'_>,
        dq_ptr: usize,
        targets: &[RepairTarget],
        counters: &RunCounters,
    ) -> NzbRef {
        use crate::queuesubsys_host::{
            NZB_I64_CUR_FAILED_SIZE, NZB_I64_CUR_SUCCESS_SIZE, NZB_I64_DUPE_RECOVERED_BYTES,
            NZB_I64_FAILED_SIZE, NZB_I64_PAR_CUR_FAILED_SIZE, NZB_I64_PAR_CUR_SUCCESS_SIZE,
            NZB_I64_PAR_FAILED_SIZE, NZB_I64_PAR_SUCCESS_SIZE, NZB_I64_SUCCESS_SIZE,
            NZB_INT_DUPE_RECOVERED_ARTICLES, NZB_INT_DUPE_RECOVERED_HOLES,
        };
        let host = q.host;
        let nzb_ptr = host.queue_find_by_id(dq_ptr, q.nzb_id());
        if nzb_ptr.is_none() {
            return NzbRef::NONE;
        }
        self.publish_borrow_fetched(host, nzb_ptr);
        let ns = host.nzb_snap(nzb_ptr, false);
        let rec_bytes = counters.recovered_bytes;
        if ns.live_repair_thread_ptr != q.thread_ptr() {
            crate::repairsummary::note_payload(ns.id, 0, rec_bytes.max(0) as u64, 0);
            // Another live repair took the job over: keep only the byte count.
            host.nzb_set_i64(
                nzb_ptr,
                NZB_I64_DUPE_RECOVERED_BYTES,
                ns.dupe_recovered_bytes + rec_bytes,
            );
            return NzbRef::NONE;
        }
        let rec_holes = counters.recovered_holes;
        let job_ids: Vec<i32> = (0..host.nzb_stream_repair_jobs_len(nzb_ptr))
            .map(|j_idx| Self::repair_job(q, nzb_ptr, j_idx).file_id)
            .collect();

        let mut live_articles: i32 = 0;
        let mut live_failed_size: i64 = 0;
        let mut live_failed_par_size: i64 = 0;
        for target in targets.iter().filter(|t| t.patch_eligible) {
            if let Some(j_idx) = job_ids.iter().position(|&id| id == target.file_id) {
                let new_dec = if target.recreated {
                    host.nzb_stream_repair_update_completed_file(nzb_ptr, target.file_id, 2);
                    target.decoded_file_size
                } else {
                    -1
                };
                Self::update_job_holes(q, nzb_ptr, j_idx, new_dec, &target.holes);
                let (art, sz) = if target.decoded_file_size > 0 && target.holes.is_empty() {
                    (
                        target.failed_articles,
                        target.failed_size.saturating_add(target.missed_size),
                    )
                } else if target.decoded_file_size > 0 {
                    partial_hole_credit(
                        target.initial_hole_bytes,
                        total_size(&target.holes),
                        target.failed_articles,
                        target.failed_size,
                        target.missed_size,
                    )
                } else {
                    (0, 0)
                };
                if art > 0 || sz > 0 {
                    host.nzb_stream_repair_credit_job(nzb_ptr, j_idx, art, sz);
                    live_articles = live_articles.saturating_add(art);
                    live_failed_size = live_failed_size.saturating_add(sz);
                    if target.is_par_file {
                        live_failed_par_size = live_failed_par_size.saturating_add(sz);
                    }
                }
            }
        }
        if rec_bytes > 0 || rec_holes > 0 || live_articles > 0 {
            crate::repairsummary::note_payload(
                ns.id,
                live_articles.max(0) as u64,
                rec_bytes.max(0) as u64,
                rec_holes.max(0) as u64,
            );
            if rec_bytes > 0 {
                host.nzb_set_i64(
                    nzb_ptr,
                    NZB_I64_DUPE_RECOVERED_BYTES,
                    ns.dupe_recovered_bytes + rec_bytes,
                );
            }
            if rec_holes > 0 {
                host.nzb_set_int(
                    nzb_ptr,
                    NZB_INT_DUPE_RECOVERED_HOLES,
                    ns.dupe_recovered_holes + rec_holes,
                );
            }
            if live_articles > 0 {
                host.nzb_set_int(
                    nzb_ptr,
                    NZB_INT_DUPE_RECOVERED_ARTICLES,
                    ns.dupe_recovered_articles + live_articles,
                );
            }
        }
        if live_failed_size > 0 {
            let pair = |failed, success| SizePair { failed, success };
            let mut sizes = NzbSizes {
                total: pair(ns.failed_size, ns.success_size),
                current: pair(ns.current_failed_size, ns.current_success_size),
                par: pair(ns.par_failed_size, ns.par_success_size),
                par_current: pair(ns.par_current_failed_size, ns.par_current_success_size),
            };
            sizes.credit_repaired(live_failed_size, live_failed_par_size);
            host.nzb_set_i64(nzb_ptr, NZB_I64_FAILED_SIZE, sizes.total.failed);
            host.nzb_set_i64(nzb_ptr, NZB_I64_SUCCESS_SIZE, sizes.total.success);
            host.nzb_set_i64(nzb_ptr, NZB_I64_CUR_FAILED_SIZE, sizes.current.failed);
            host.nzb_set_i64(nzb_ptr, NZB_I64_CUR_SUCCESS_SIZE, sizes.current.success);
            host.nzb_set_i64(nzb_ptr, NZB_I64_PAR_FAILED_SIZE, sizes.par.failed);
            host.nzb_set_i64(nzb_ptr, NZB_I64_PAR_SUCCESS_SIZE, sizes.par.success);
            host.nzb_set_i64(nzb_ptr, NZB_I64_PAR_CUR_FAILED_SIZE, sizes.par_current.failed);
            host.nzb_set_i64(
                nzb_ptr,
                NZB_I64_PAR_CUR_SUCCESS_SIZE,
                sizes.par_current.success,
            );
        }
        nzb_ptr
    }

    /// Ends the live repair: gives the job back (clears the live-repair thread, lets a waiting
    /// post-processing go on). Called once, after the last pass.
    fn release_live_job(&self, q: JobQueue<'_>) {
        use crate::postproc::{
            direct_unpack_awaiting_repair, direct_unpack_waits_on_dead_volume,
            take_dead_volume_rerun,
        };
        use crate::queuesubsys_host::{NZB_ACT_CLEAR_LIVE_REPAIR_THREAD, POST_INT_WORKING};
        let host = q.host;
        host.with_locked_queue(|dq_ptr| {
            let nzb_ptr = self.record_live_pass(q, dq_ptr, &[], &RunCounters::default());
            if nzb_ptr.is_none() {
                return;
            }
            host.nzb_action(nzb_ptr, NZB_ACT_CLEAR_LIVE_REPAIR_THREAD);
            let ns = host.nzb_snap(nzb_ptr, false);
            // A volume arrived while this pass ran and direct unpack still waits on a dead
            // volume: one more pass may now place it for the borrow. Also when that volume was
            // the download's last and post-processing was queued meanwhile, as long as direct
            // unpack runs: post-processing waits for this live repair then, and the pass run
            // with every file arrived is the one that lends the last holes live (decompressing
            // a held copy that cannot restart). Dropping it left that work to post-processing
            // (failcont_heldlive soak, arm64 3c5b2966: "recovering from duplicates before
            // par-check", the copy decompressed after the download).
            if (ns.post_info_ptr.is_none() || ns.has_unpack_thread)
                && take_dead_volume_rerun(ns.id)
                && (direct_unpack_waits_on_dead_volume(ns.id)
                    || (crate::postproc::direct_unpack_has_holds(ns.id)
                        && !crate::postproc::direct_unpack_splice_wanted_or_abandoned(ns.id)))
            {
                host.stream_repair_start_live(nzb_ptr);
                // that pass hands post-processing the job when it ends
                if ns.post_info_ptr.is_some() && host.nzb_snap(nzb_ptr, false).has_live_repair_thread {
                    let mut msg = b"One more live repair pass for ".to_vec();
                    msg.extend_from_slice(&ns.name);
                    msg.extend_from_slice(b": its last file arrived while the previous pass ran");
                    host.nzb_print_message(nzb_ptr, crate::queuesubsys_host::MK_DETAIL, &msg);
                    host.dq_save(dq_ptr);
                    return;
                }
            }
            // A direct unpack parked on damaged volumes waits for post-processing itself, so
            // it will not release the job: the ending live repair has to.
            if ns.post_info_ptr.is_some()
                && (!ns.has_unpack_thread || direct_unpack_awaiting_repair(ns.id))
            {
                host.post_set_int(ns.post_info_ptr, POST_INT_WORKING, 0);
            }
            host.dq_save(dq_ptr);
        });
    }

    pub(crate) fn run(&self, q: JobQueue<'_>) {
        if self.live_mode {
            self.run_live(q);
        } else {
            self.run_post(q);
        }
    }

    fn run_post(&self, q: JobQueue<'_>) {
        // (self.nzb_id is set for a live repair only)
        let _running = self.pending_data_files(q).1.map(RunningRepair::mark);
        // Direct unpack kept its output of the member the download died in and waits for
        // another copy's video to complete it (flip-continue): this run fills that file only.
        if let Some(id) = self.target_nzb_id(q) {
            if let Some(splice) = crate::postproc::direct_unpack_take_splice(id) {
                let filled = self.run_splice(q, &splice);
                crate::postproc::direct_unpack_splice_done(id, filled);
                return;
            }
        }
        // Direct unpack already extracted the whole archive (dead volumes read in place from
        // what the live repair borrowed): borrowing those volumes again into files nothing
        // reads only spends downloads.
        let already_unpacked = q.host.with_locked_queue(|_| {
            let post_ptr = q.post_ptr();
            if post_ptr.is_none() {
                return false;
            }
            let nzb = q.host.post_snap(post_ptr).nzb_ptr;
            !nzb.is_none()
                && q.host.nzb_snap(nzb, false).direct_unpack_status
                    == crate::status::DirectUnpackStatus::Success
        });
        let mut counters = RunCounters::default();
        let Some((nzb_name, dest_dir, mut targets, donors, member_names)) =
            q.host.with_locked_queue(|dq_ptr| {
                self.collect_targets_and_donors(q, dq_ptr, true, false, &mut counters)
            })
        else {
            return;
        };
        self.restore_lost_heads(q, &dest_dir, &mut targets);

        let mut opts = self.query_host_options();
        opts.alternative_bytes = self.par_failed_copy_size(q);

        // Direct unpack reads RAR volumes only: a damaged file of another kind (a 7z, a
        // standalone file) is still repaired.
        let skipped = if already_unpacked {
            let before = targets.len();
            targets.retain(|t| !crate::filetypes::is_rar_file(&t.filename));
            before - targets.len()
        } else {
            0
        };
        if skipped > 0 {
            let mut msg = format!("Not stream-repairing {skipped} RAR volume(s) of ").into_bytes();
            msg.extend_from_slice(&nzb_name);
            msg.extend_from_slice(b": direct unpack already extracted them");
            self.print_message(q, MessageKind::Info, &msg);
        }
        if targets.is_empty() {
            if skipped == 0 {
                let mut msg = b"Nothing to stream-repair for ".to_vec();
                msg.extend_from_slice(&nzb_name);
                self.print_message(q, MessageKind::Info, &msg);
            }
        } else if donors.is_empty() {
            let mut msg = b"No duplicate collections found for stream repair of ".to_vec();
            msg.extend_from_slice(&nzb_name);
            self.print_message(q, MessageKind::Info, &msg);
        } else {
            let wd_handle = self.start_watchdog(q, &opts, &targets);
            self.compute_positional_ranks(q, &dest_dir, &mut targets, &member_names);
            let donors = self.race_donors(q, &opts, &targets, &donors, &mut counters);
            let (answered, late) = self.split_late_donors(&donors);
            let (range_donors, whole_donors) = Self::split_extract_band(&donors, &late);
            self.donors_follow.store(!late.is_empty() || donors.iter().any(|d| !d.twin), Ordering::SeqCst);
            self.exec_repair(
                q,
                &opts,
                &dest_dir,
                &mut targets,
                &answered,
                &member_names,
                &mut counters,
                &[],
            );
            self.donors_follow.store(!late.is_empty() || !whole_donors.is_empty(), Ordering::SeqCst);
            let any_holes = targets.iter().any(|t| t.needs_repair());
            if any_holes && !self.host_is_stopped(q) {
                self.exec_cross_pack_repair(
                    q,
                    &opts,
                    &dest_dir,
                    &mut targets,
                    &range_donors,
                    &member_names,
                    &mut counters,
                    false,
                );
            }
            self.donors_follow.store(!whole_donors.is_empty(), Ordering::SeqCst);
            if !late.is_empty() && targets.iter().any(|t| t.needs_repair()) && !self.host_is_stopped(q) {
                self.exec_repair(q, &opts, &dest_dir, &mut targets, &late, &member_names, &mut counters, &[]);
            }
            self.donors_follow.store(false, Ordering::SeqCst);
            if !whole_donors.is_empty() && targets.iter().any(|t| t.needs_repair()) && !self.host_is_stopped(q) {
                self.exec_cross_pack_repair(
                    q,
                    &opts,
                    &dest_dir,
                    &mut targets,
                    &whole_donors,
                    &member_names,
                    &mut counters,
                    false,
                );
            }
            self.restore_lost_tails(q, &dest_dir, &mut targets, &member_names);
            self.stop_watchdog(
                q,
                wd_handle,
                &nzb_name,
                &targets,
                counters.recovered_bytes,
            );
        
        }

        self.report_remaining_holes(q, &targets, &mut counters);
        self.repair_completed_post(q, &opts, &dest_dir, &targets, &counters);
        // Volumes this repair completed can be read by a paused direct unpack again, as after
        // a live pass: left held, they wait for a par2 repair that may fail over another file
        // (a dead volume direct unpack reads rebuilt in place), and the extraction is dropped.
        // Only all at once: with any still held, par2 runs next and may rewrite a released one.
        #[cfg(unix)]
        if let Some(id) = self.target_nzb_id(q) {
            let complete: Vec<Vec<u8>> = targets
                .iter()
                .filter(|t| !t.needs_repair())
                .map(|t| [dest_dir.as_slice(), &[crate::paths::PATH_SEPARATOR], &t.filename].concat())
                .collect();
            crate::postproc::direct_unpack_release_if_all(id, &complete);
        }
    
    }

    /// Completes direct unpack's output `splice` (a bare file beside the volumes: the member's
    /// bytes to the extraction's frontier, the rest missing) from another copy's video, mapped by
    /// its payload through every container around it, and checks the whole file against the
    /// CRC32 the copy's member records. True when it is whole and matched.
    fn run_splice(&self, q: JobQueue<'_>, splice: &crate::postproc::SpliceTarget) -> bool {
        let mut counters = RunCounters::default();
        let Some((nzb_name, dest_dir, _, donors, _)) = q.host.with_locked_queue(|dq_ptr| {
            self.collect_targets_and_donors(q, dq_ptr, true, false, &mut counters)
        }) else {
            return false;
        };
        let size = i64::try_from(splice.size).unwrap_or(0);
        let holes: Vec<NzbgetRsByteRange> = splice
            .holes
            .iter()
            .filter_map(|&(o, l)| {
                Some(NzbgetRsByteRange { offset: i64::try_from(o).ok()?, size: i64::try_from(l).ok()? })
            })
            .collect();
        let missing: i64 = holes.iter().map(|h| h.size).sum();
        let mut targets = vec![RepairTarget {
            file_id: 0,
            filename: splice.name.clone(),
            decoded_file_size: size,
            holes,
            initial_hole_bytes: missing,
            encoded_size: missing,
            article_count: 0,
            recreated: false,
            failed_size: missing,
            missed_size: 0,
            failed_articles: 0,
            is_par_file: false,
            patch_eligible: true,
            positional_rank: -1,
            positional_window: 0,
            steps_hash: 0,
            tried_before: false,
        }];
        let member_names = vec![splice.name.clone()];
        let mut msg = b"Splicing another copy's video into ".to_vec();
        msg.extend_from_slice(&splice.name);
        msg.extend_from_slice(b" of ");
        msg.extend_from_slice(&nzb_name);
        msg.extend_from_slice(
            format!(": direct unpack kept {} bytes, {missing} are missing", size - missing).as_bytes(),
        );
        self.print_message(q, MessageKind::Info, &msg);
        if donors.is_empty() {
            let mut msg = b"No other copies found to splice into ".to_vec();
            msg.extend_from_slice(&nzb_name);
            self.print_message(q, MessageKind::Info, &msg);
            return false;
        }
        let opts = self.query_host_options();
        let proven = self.exec_cross_pack_repair_with_splice(
            q,
            &opts,
            &dest_dir,
            &mut targets,
            &donors,
            &member_names,
            &mut counters,
            true,
            splice.ledger.clone(),
            splice.sink.clone(),
        );
        match proven {
            Some((true, donor)) => {
                let mut msg = b"Spliced the video of Backup ".to_vec();
                msg.extend_from_slice(&donor);
                msg.extend_from_slice(b" into ");
                msg.extend_from_slice(&nzb_name);
                msg.extend_from_slice(
                    format!(" at {} ({} bytes from the backup)", splice.frontier, counters.recovered_bytes)
                        .as_bytes(),
                );
                self.print_message(q, MessageKind::Info, &msg);
                true
            }
            _ => {
                let mut msg = b"Could not splice another copy's video into ".to_vec();
                msg.extend_from_slice(&nzb_name);
                msg.extend_from_slice(if proven.is_some() {
                    b": the copy refused it (see the whole-file check above)" as &[u8]
                } else {
                    b": no copy completed it with a check"
                });
                self.print_message(q, MessageKind::Info, &msg);
                false
            }
        }
    }

    fn run_live(&self, q: JobQueue<'_>) {
        // Volumes can go dead while a pass borrows another one (a run of dead volumes arrives
        // over a minute or two): look again after each pass, while this thread still holds the
        // job, and borrow the new ones before post-processing takes over and par2 rebuilds them.
        // The job is given back only after the last pass: giving it back after each one would
        // end this thread's hold, and the next look would find nothing.
        // Holes also turn up while a pass runs, in files still arriving when it collected its
        // targets: the pass marks those files tried, so without another pass their holes go to
        // a par2 repair that may not exist, though the duplicate could lend them.
        // Such a file finishing while a pass runs gets its repair job then (a new file to this
        // repair), and the live repair already running keeps the queue from starting another.
        let mut tried: std::collections::BTreeSet<Vec<u8>> = Default::default();
        let mut seen: std::collections::BTreeMap<Vec<u8>, Vec<(i64, i64)>> = Default::default();
        let mut again: std::collections::BTreeSet<Vec<u8>> = Default::default();
        let mut rerun_for: std::collections::BTreeMap<Vec<u8>, Vec<(i64, i64)>> =
            Default::default();
        let mut ran = false;
        // Passes stopped for a volume that went dead meanwhile do not count against the bound:
        // a long run of dead volumes can stop several.
        let (mut passes, mut yields) = (0, 0);
        while passes < MAX_LIVE_BORROW_PASSES {
            passes += 1;
            let Some((left, attempted)) = self.run_live_pass(q, &again) else {
                break;
            };
            ran = true;
            tried.extend(left);
            if self.host_is_stopped(q) {
                break;
            }
            // The pass stopped for a volume that went dead meanwhile: start the next one now,
            // taking on again every file it had taken on (it was cut short: the files are marked
            // tried, and their holes are not counted as seen, so a later look retries them).
            if self.yielding.swap(false, Ordering::SeqCst) && yields < MAX_LIVE_YIELDS {
                yields += 1;
                passes -= 1;
                again = attempted.into_iter().map(|(name, _)| name).collect();
                continue;
            }
            for (name, holes) in attempted {
                seen.entry(name).or_default().extend(holes);
            }
            let (fresh, now) = self.look_again(q);
            let (newcomers, retry) = holes_to_rerun(&seen, &mut rerun_for, now);
            again = retry;
            if fresh.iter().all(|n| tried.contains(n)) && again.is_empty() && !newcomers {
                break;
            }
        }
        if ran {
            #[cfg(unix)]
            if !self.interrupted(q) {
                self.splice_live(q);
            }
            self.release_live_job(q);
        }
    }

    /// Starts the splice while the download goes on (flip-continue, live): direct unpack holds
    /// damaged volumes of a set that cannot be rebuilt as its own container (compressed or
    /// encrypted), the passes of this live repair could not fill them (no twin lent them), and
    /// par2 cannot cover the damage. Post-processing would only find the same after the
    /// download (stream repair, then par2, both failing) and splice then: the extraction keeps
    /// what it wrote to its frontier now and another copy's video completes the member here,
    /// so the download and the splice end together and nothing is left for post-processing.
    #[cfg(unix)]
    fn splice_live(&self, q: JobQueue<'_>) {
        let id = q.nzb_id();
        let held = crate::postproc::direct_unpack_held_paths(id);
        if held.is_empty() || crate::postproc::direct_unpack_splice_wanted_or_abandoned(id) {
            return;
        }
        let due = q.host.with_locked_queue(|dq_ptr| {
            let n = q.host.queue_find_by_id(dq_ptr, id);
            if n.is_none() || q.host.nzb_snap(n, false).live_repair_thread_ptr != q.thread_ptr() {
                return None;
            }
            let nzb = q.host.nzb_snap(n, false);
            let opts = q.host.opts();
            (nzb.direct_unpack_status == crate::status::DirectUnpackStatus::Running
                && crate::prepost::splice_possible(&opts, &nzb)
                // a copy its fleet holds is a donor: its extraction is stopped (`hold_host`)
                && !crate::fleethold::is_held(q.host, n)
                // par2 cannot cover the damage (no recovery volumes, or too few)
                && nzb.health > 0
                && nzb.health < nzb.critical_health_exact)
                .then(|| nzb.dest_dir.clone())
        });
        let Some(dest_dir) = due else {
            return;
        };
        let base = |p: &[u8]| -> Vec<u8> {
            p.rsplit(|&b| b == crate::paths::PATH_SEPARATOR).next().unwrap_or(p).to_vec()
        };
        let cannot_rebuild = held
            .iter()
            .all(|p| crate::streamrepair::rar_set_cannot_be_rebuilt(&dest_dir, &base(p)));
        // Rebuildable sets can still borrow and repair their volumes live while data files arrive;
        // once every data file has arrived (`pending_data_files == 0`), any held volumes that
        // live repair still could not fill are spliced here rather than left to post-processing.
        if !cannot_rebuild
            && (self.pending_data_files(q).0 != Some(0)
                || (crate::parchecker::streaming_session_has_session(id)
                    && !crate::postproc::live_par_work_idle(id)))
        {
            return;
        }
        // Another copy must be there to splice from: without one the damage is left to
        // post-processing as before.
        let mut counters = RunCounters::default();
        let Some((nzb_name, _, targets, donors, _)) = q.host.with_locked_queue(|dq_ptr| {
            self.collect_targets_and_donors(q, dq_ptr, false, false, &mut counters)
        }) else {
            return;
        };
        if donors.is_empty() {
            return;
        }
        // Only volumes a live repair pass tried and could not fill: one not taken on yet
        // may still be lent by a twin.
        if !all_held_tried_and_unfilled(&held, &targets) {
            return;
        }
        if self.timed_out.swap(false, Ordering::SeqCst) {
            self.prefetch_plan.lock().unwrap_or_else(|e| e.into_inner()).clear();
            self.fetcher.reset();
            self.batch_fetcher.reset();
            let resumed = {
                let _stop_guard = self.stop_lock.lock().unwrap_or_else(|e| e.into_inner());
                if self.external_stop.load(Ordering::SeqCst) {
                    self.batch_fetcher.stop();
                    self.fetcher.stop();
                    false
                } else {
                    true
                }
            };
            if !resumed {
                return;
            }
            let resumed = q.host.with_locked_queue(|dq_ptr| {
                let n = q.host.queue_find_by_id(dq_ptr, id);
                if n.is_none() || q.host.nzb_snap(n, false).live_repair_thread_ptr != q.thread_ptr()
                {
                    return false;
                }
                let _stop_guard = self.stop_lock.lock().unwrap_or_else(|e| e.into_inner());
                if self.external_stop.load(Ordering::SeqCst) {
                    self.batch_fetcher.stop();
                    self.fetcher.stop();
                    return false;
                }
                q.host.thread_resume(q.thread_ptr());
                true
            });
            if !resumed {
                return;
            }
        }
        if !cannot_rebuild {
            let hole_wait = std::time::Instant::now();
            while !crate::postproc::direct_unpack_waiting_repaired_or_no_skippable_holes(id)
                && !self.host_is_stopped(q)
                && hole_wait.elapsed() < std::time::Duration::from_secs(5)
            {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
        let mut msg = b"Keeping what direct unpack extracted of ".to_vec();
        msg.extend_from_slice(&nzb_name);
        msg.extend_from_slice(if cannot_rebuild {
            b" to complete it from another copy's video while the download goes on: its damaged \
              volumes cannot be rebuilt as its own container and par2 cannot cover them"
                as &[u8]
        } else {
            b" to complete it from another copy's video while the download goes on: no duplicate \
              could repair its damaged volumes and par2 cannot cover them"
        });
        self.print_message(q, MessageKind::Info, &msg);
        crate::postproc::direct_unpack_abandon_for_splice(id);
        // The extraction stops at its frontier and registers the member to complete (at once
        // when it waits on the held volumes; once it reaches them otherwise).
        let started = std::time::Instant::now();
        let splice = loop {
            if let Some(t) = crate::postproc::direct_unpack_take_splice(id) {
                break t;
            }
            let running = q.host.with_locked_queue(|dq_ptr| {
                let n = q.host.queue_find_by_id(dq_ptr, id);
                !n.is_none()
                    && q.host.nzb_snap(n, false).direct_unpack_status
                        == crate::status::DirectUnpackStatus::Running
            });
            // given up, or still on its way: post-processing takes the member on then
            if !running || self.host_is_stopped(q) || started.elapsed() >= LIVE_SPLICE_WAIT {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        };
        // Direct unpack stands still until the member is complete: fetch at full speed, and
        // stop fetching the primary's remaining archive volumes so slow 430s do not drag on.
        let cut_applied = q.host.with_locked_queue(|dq_ptr| {
            let n = q.host.queue_find_by_id(dq_ptr, id);
            if n.is_none() {
                return false;
            }
            let files = crate::queuecoord::splice_cut_file_ids(q.host, n, &held);
            if files.is_empty() || !crate::frontiercut::cut_for_splice(id, files.iter().copied()) {
                return false;
            }
            let active_len = q.host.active_downloads_len();
            for i in 0..active_len {
                let ad = q.host.active_download_at(i);
                let f = q.host.file_snap(ad.file_ptr);
                if f.nzb_ptr == n && !f.par_file && files.contains(&f.id) {
                    q.host.ad_action(ad.ad_ptr, crate::queuesubsys_host::AD_ACT_STOP, 0);
                }
            }
            true
        });
        if cut_applied {
            let mut stop_msg = b"Stopping remaining volume downloads of ".to_vec();
            stop_msg.extend_from_slice(&nzb_name);
            stop_msg.extend_from_slice(
                b": the live splice completes it from another copy",
            );
            self.print_message(q, MessageKind::Info, &stop_msg);
        }
        self.parallel_live_fetch.store(true, Ordering::SeqCst);
        let opts = self.query_host_options();
        let workers = if cut_applied {
            stream_fetch_worker_count(opts.primary_connections)
        } else {
            live_borrow_fetch_worker_count(opts.primary_connections)
        };
        self.batch_fetcher.set_worker_count(opts.fit_workers(workers));
        let filled = self.run_splice(q, &splice);
        if !filled {
            crate::frontiercut::forget(id);
        }
        crate::postproc::direct_unpack_splice_done(id, filled);
    }

    /// Clears the live-tried marks of `targets` still holding holes after a pass that ended with
    /// a 7-Zip set waiting for its lost headers (soak c11: a stored 7z's end header in the lost
    /// last article of the last RAR volume, still downloading): the next pass, started when
    /// that volume completes, takes them on again and borrows them once the headers are back.
    fn retake_waiting_files(&self, q: JobQueue<'_>, targets: &[RepairTarget], waiting: &[i32]) {
        let ids: Vec<i32> = targets
            .iter()
            .filter(|t| t.needs_repair() && waiting.contains(&t.file_id))
            .map(|t| t.file_id)
            .collect();
        if ids.is_empty() {
            return;
        }
        q.host.with_locked_queue(|dq_ptr| {
            let Some(target) = self.inspect_target(q, dq_ptr, false) else {
                return;
            };
            for idx in 0..target.job_count {
                if ids.contains(&Self::repair_job(q, target.nzb_ptr, idx).file_id) {
                    q.host.nzb_stream_repair_unmark_live_attempted(target.nzb_ptr, idx);
                }
            }
        });
    }

    /// Restores the ends of RAR volumes whose only lost bytes lie behind their file's data (the
    /// end block and the quick-open record in front of it, lost with a volume's last article):
    /// no duplicate lends those, they belong to no file, and without them the extraction stops
    /// at the volume. Rebuilt from the nearest complete volume of the same set; see
    /// `deadvolume::restore_tail_from_sibling`.
    /// Writes back the first bytes of RAR5 volumes that lost them (their first article) from
    /// each volume's own quick-open record (see [`crate::deadvolume::restore_head_from_tail`]),
    /// and leaves only the rest of that hole, which holds archived data, to the borrow. When
    /// every copy and the par2 set lost every volume's first article, nothing else says where
    /// a volume's data belongs; with the headers back each volume reads, maps and lends again.
    fn restore_lost_heads(&self, q: JobQueue<'_>, dest_dir: &[u8], targets: &mut [RepairTarget]) {
        let path = |name: &[u8]| [dest_dir, &[crate::paths::PATH_SEPARATOR], name].concat();
        for t in targets.iter_mut().filter(|t| t.holes.first().is_some_and(|h| h.offset == 0)) {
            let Some((_, number, _, _)) = crate::streamrepair::rar_part_number(&t.filename) else {
                continue;
            };
            let holes: Vec<(u64, u64)> = hole_spans(t)
                .into_iter()
                .filter_map(|(s, e)| Some((u64::try_from(s).ok()?, u64::try_from(e).ok()?)))
                .collect();
            let Some(head_len) = number.checked_sub(1).and_then(|index| {
                // Guarded: live PAR re-checks the rewritten head (or stops), never trusts
                // slices it verified before this write.
                crate::deadvolume::restore_head_guarded(&path(&t.filename), &holes, index as usize)
                    .map(|(head, _)| head)
            }) else {
                continue;
            };
            let head_len = head_len as i64;
            let first = &mut t.holes[0];
            let end = first.offset.saturating_add(first.size);
            if end <= head_len {
                t.holes.remove(0);
            } else {
                first.offset = head_len;
                first.size = end - head_len;
            }
            let mut msg = b"Rebuilt the headers of ".to_vec();
            msg.extend_from_slice(&t.filename);
            msg.extend_from_slice(
                format!(
                    " ({head_len} bytes) from its own quick-open record; borrowing the {:.1} MB \
                     of archived data its first article held",
                    crate::streamrepair::stream_repair_bytes_to_mb(end.saturating_sub(head_len))
                )
                .as_bytes(),
            );
            self.print_message(q, MessageKind::Info, &msg);
        }
    }

    fn restore_lost_tails(
        &self,
        q: JobQueue<'_>,
        dest_dir: &[u8],
        targets: &mut [RepairTarget],
        member_names: &[Vec<u8>],
    ) {
        let damaged: Vec<Vec<u8>> = targets
            .iter()
            .filter(|t| t.needs_repair())
            .map(|t| t.filename.to_ascii_lowercase())
            .collect();
        let path = |name: &[u8]| [dest_dir, &[crate::paths::PATH_SEPARATOR], name].concat();
        // (looked up once, and only when a volume may need it)
        let mut all_arrived: Option<bool> = None;
        for t in targets
            .iter_mut()
            .filter(|t| t.patch_eligible && !t.holes.is_empty() && t.decoded_file_size > 0)
        {
            let Some((prefix, number, _, _)) = crate::streamrepair::rar_part_number(&t.filename)
            else {
                continue;
            };
            let holes: Vec<(u64, u64)> = hole_spans(t)
                .into_iter()
                .filter_map(|(s, e)| Some((u64::try_from(s).ok()?, u64::try_from(e).ok()?)))
                .collect();
            // Once the data in front of it is whole again (the borrow above), zipfast rebuilds
            // the tail from the volume itself. A RAR 1.5-4 end block records its number and the
            // CRC32 of every byte in front of it, so no sibling's can be copied; nor can one for
            // a RAR5 last volume, whose end block says no volume follows (soak c11: the lost
            // last article held a stored 7z's end header, borrowed above, and the end block).
            if let Some(data_end) = rar_tail_only(&path(&t.filename), &holes) {
                let spans: Vec<(u64, u64)> = holes.iter().map(|&(s, e)| (s, e - s)).collect();
                // The set's last volume: no later one among the download's files, every file
                // of the download arrived, and it is shorter than an earlier volume of the set
                // on disk (the names are from the pass's start: a later volume that arrived
                // since, or one lost whole, is never on that list; a volume in the middle of
                // the set is as long as the first).
                let same_set = |n: &&Vec<u8>| {
                    crate::streamrepair::rar_part_number(n)
                        .filter(|(p, _, _, _)| p.eq_ignore_ascii_case(&prefix))
                        .map(|(_, k, _, _)| k)
                };
                let later = member_names.iter().any(|n| same_set(&n).is_some_and(|k| k > number));
                let disk_len = |n: &[u8]| {
                    std::fs::metadata(crate::cleanup::bytes_to_path_buf(&path(n))).ok().map(|m| m.len())
                };
                // (lengths on disk: the one zipfast rebuilds the tail against)
                // (never shorter than its posted size: a middle volume whose tail was never
                // written is as long as the first)
                let own_len = disk_len(&t.filename)
                    .map(|len| len.max(u64::try_from(t.decoded_file_size).unwrap_or(0)));
                let shorter = member_names
                    .iter()
                    .filter(|n| same_set(n).is_some_and(|k| k < number))
                    .filter_map(|n| disk_len(n))
                    .any(|len| own_len.is_some_and(|own| len > own));
                let last_volume = !later
                    && shorter
                    && *all_arrived.get_or_insert_with(|| self.pending_data_files(q).0 == Some(0));
                if crate::deadvolume::restore_tail_guarded_final(
                    &path(&t.filename),
                    &spans,
                    data_end,
                    last_volume,
                )
                .is_some_and(|left| left.is_empty())
                {
                    t.holes.clear();
                    if let Some(id) = self.target_nzb_id(q) {
                        crate::postproc::note_volume_end_rebuilt(id);
                    }
                    let mut msg = b"Rebuilt the end block of ".to_vec();
                    msg.extend_from_slice(&t.filename);
                    msg.extend_from_slice(
                        b" from its own bytes: its lost bytes lie behind the archived data",
                    );
                    self.print_message(q, MessageKind::Info, &msg);
                    continue;
                }
            }
            let mut siblings: Vec<(u32, &Vec<u8>)> = member_names
                .iter()
                .filter(|n| !damaged.contains(&n.to_ascii_lowercase()))
                .filter_map(|n| {
                    let (p, k, _, _) = crate::streamrepair::rar_part_number(n)?;
                    (p.eq_ignore_ascii_case(&prefix) && k != number)
                        .then_some((k.abs_diff(number), n))
                })
                .collect();
            siblings.sort();
            for (_, sibling) in siblings.into_iter().take(4) {
                if crate::deadvolume::restore_tail_from_sibling_guarded(
                    &path(&t.filename),
                    &holes,
                    &path(sibling),
                ) {
                    t.holes.clear();
                    if let Some(id) = self.target_nzb_id(q) {
                        crate::postproc::note_volume_end_rebuilt(id);
                    }
                    let mut msg = b"Rebuilt the end of ".to_vec();
                    msg.extend_from_slice(&t.filename);
                    msg.extend_from_slice(b" from ");
                    msg.extend_from_slice(sibling);
                    msg.extend_from_slice(b": its lost bytes lie behind the archived data");
                    self.print_message(q, MessageKind::Info, &msg);
                    break;
                }
            }
        }
    }

    /// Names of the dead volumes a pass would leave to the borrow now, and the holes of every
    /// file that still has some.
    /// True once a volume went dead that the borrowing live pass did not take on. Until the
    /// pass ends, a dead volume found after it started waits for the whole borrow before it is
    /// handed to direct unpack, so the extraction stands at it (minutes for a run of dead
    /// volumes). Stopping the pass instead lets the next one hand every dead volume over at
    /// once and resume the borrow where this one left it (its borrowed bytes are kept). The
    /// queue is asked at most every `YIELD_CHECK`.
    /// Whether a raised yield stops the pass now: not while a dead volume's borrow finishes.
    fn yield_stops_now(&self) -> bool {
        self.yielding.load(Ordering::SeqCst) && !self.finishing_volume.load(Ordering::SeqCst)
    }

    fn yield_for_new_dead(&self, q: JobQueue<'_>) -> bool {
        if !self.live_mode {
            return false;
        }
        if self.yielding.load(Ordering::SeqCst) {
            return true;
        }
        let taken = {
            let mut g = self.pass_dead.lock().unwrap_or_else(|e| e.into_inner());
            if !g.borrowing {
                return false;
            }
            let now = std::time::Instant::now();
            if g.checked.is_some_and(|t| now.duration_since(t) < YIELD_CHECK) {
                return false;
            }
            g.checked = Some(now);
            g.taken.clone()
        };
        let mut counters = RunCounters::default();
        let Some((_, dest_dir, targets, _, member_names)) = q.host.with_locked_queue(|dq_ptr| {
            self.collect_targets_and_donors(q, dq_ptr, false, false, &mut counters)
        }) else {
            return false;
        };
        // Every finished file of the download, damaged or not.
        let finished: Vec<&[u8]> = member_names.iter().map(Vec::as_slice).collect();
        let Some(new) = dead_volumes_to_borrow(&dest_dir, &targets)
            .into_iter()
            .zip(&targets)
            .filter_map(|(left, t)| left.then_some(&t.filename))
            .find(|n| !taken.contains(*n) && placeable_now(n, &finished))
            .cloned()
        else {
            return false;
        };
        let mut msg = b"Dead volume ".to_vec();
        msg.extend_from_slice(&new);
        msg.extend_from_slice(
            b" went dead while borrowing others: handing it to direct unpack now, the borrow goes on after",
        );
        self.print_message(q, MessageKind::Info, &msg);
        self.yielding.store(true, Ordering::SeqCst);
        true
    }

    /// A live repair fetches with few workers so the download keeps its connections. Once the
    /// download has nothing left to fetch (it holds only paused par2 files), those connections
    /// are idle while extraction waits on the repair: A2's last wave on 6790 borrowed 182 MB
    /// across the download end with 15 of 60 connections, at 6 MB/s, and was most of the 40 s
    /// wait. The wave running now takes the workers of a repair after the download at once,
    /// and so does every later pass. The queue is asked at most every `YIELD_CHECK`.
    fn widen_when_drained(&self, q: JobQueue<'_>) {
        let want = self.drained_workers.load(Ordering::SeqCst);
        if !self.live_mode || want <= self.batch_fetcher.worker_count() {
            return;
        }
        {
            let mut checked = self.drain_checked.lock().unwrap_or_else(|e| e.into_inner());
            let now = std::time::Instant::now();
            if checked.is_some_and(|t| now.duration_since(t) < YIELD_CHECK) {
                return;
            }
            *checked = Some(now);
        }
        let host = q.host;
        let drained = host.with_locked_queue(|dq_ptr| {
            let nzb = host.queue_find_by_id(dq_ptr, q.nzb_id());
            // Only par2 files held back: a data file paused means the user paused the
            // download, which goes on when resumed.
            !nzb.is_none()
                && (0..host.nzb_file_len(nzb)).all(|i| {
                    let f = host.file_snap(host.nzb_file_at(nzb, i));
                    f.paused && f.par_file
                })
        });
        if !drained {
            return;
        }
        self.parallel_live_fetch.store(true, Ordering::SeqCst);
        self.batch_fetcher.raise_worker_count(want);
        let msg = format!(
            "The download has nothing left to fetch: the live repair now fetches with {want} workers"
        );
        self.print_message(q, MessageKind::Info, msg.as_bytes());
    }

    fn look_again(&self, q: JobQueue<'_>) -> (Vec<Vec<u8>>, Vec<(Vec<u8>, Vec<(i64, i64)>)>) {
        let mut counters = RunCounters::default();
        // Only looks: the live-attempted marks belong to the pass that repairs the files.
        let Some((_, dest_dir, targets, _, _)) = q.host.with_locked_queue(|dq_ptr| {
            self.collect_targets_and_donors(q, dq_ptr, false, false, &mut counters)
        }) else {
            return (Vec::new(), Vec::new());
        };
        let holes = targets
            .iter()
            .filter(|t| !t.holes.is_empty())
            .map(|t| (t.filename.clone(), hole_spans(t)))
            .collect();
        let dead = dead_volumes_to_borrow(&dest_dir, &targets)
            .into_iter()
            .zip(targets)
            .filter_map(|(left, t)| left.then_some(t.filename))
            .collect();
        (dead, holes)
    }

    /// One live pass; returns the dead volumes it left to the borrow and the holes it took on
    /// (by file), None when there was nothing to look at. The files in `again` are taken on
    /// even though an earlier pass of this repair marked them tried: they have new holes.
    #[allow(clippy::type_complexity)]
    fn run_live_pass(
        &self,
        q: JobQueue<'_>,
        again: &std::collections::BTreeSet<Vec<u8>>,
    ) -> Option<(Vec<Vec<u8>>, Vec<(Vec<u8>, Vec<(i64, i64)>)>)> {
        let mut counters = RunCounters::default();
        // Only this pass's own waits are taken on at its end.
        self.headers_wait.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let Some((nzb_name, dest_dir, mut targets, donors, mut member_names)) =
            q.host.with_locked_queue(|dq_ptr| {
                self.collect_targets_and_donors(q, dq_ptr, false, true, &mut counters)
            })
        else {
            return None;
        };
        self.restore_lost_heads(q, &dest_dir, &mut targets);

        // A dead volume is offered to the borrow on every run, also after an earlier one could
        // not place it yet: volumes arriving since may let it be placed now. Planning costs no
        // fetches; only the whole-file recreation is not repeated.
        let left_to_borrow = dead_volumes_to_borrow(&dest_dir, &targets);
        for (t, left) in targets.iter_mut().zip(&left_to_borrow) {
            if *left || again.contains(&t.filename) {
                t.patch_eligible = true;
            }
        }
        let attempted: Vec<(Vec<u8>, Vec<(i64, i64)>)> = if donors.is_empty() {
            Vec::new()
        } else {
            targets
                .iter()
                .filter(|t| t.patch_eligible && !t.holes.is_empty())
                .map(|t| (t.filename.clone(), hole_spans(t)))
                .collect()
        };
        let any_eligible = targets.iter().any(|t| t.patch_eligible && t.needs_repair());
        // Dead volumes this pass could place (the rest wait for a later pass, see `PassDead`).
        let mut taken: std::collections::BTreeSet<Vec<u8>> = Default::default();
        if any_eligible && !donors.is_empty() {
            let mut msg = b"Starting live stream repair for ".to_vec();
            msg.extend_from_slice(&nzb_name);
            self.print_message(q, MessageKind::Info, &msg);

            let opts = self.query_host_options();
            // Keep the queue from failing over while the repair works towards borrowing a dead
            // volume: the switch would throw away the extraction already done.
            for t in &targets {
                if let Some(Err(why)) = dead_volume_decision(&dest_dir, t) {
                    let mut msg = b"Not borrowing dead volume ".to_vec();
                    msg.extend_from_slice(&t.filename);
                    msg.extend_from_slice(b": ");
                    msg.extend_from_slice(why.as_bytes());
                    self.print_message(q, MessageKind::Info, &msg);
                }
            }
            let borrowing = left_to_borrow.iter().any(|l| *l);
            let borrow_note = BorrowNote::mark(if borrowing {
                self.pending_data_files(q).1
            } else {
                None
            });
            let wd_handle = self.start_watchdog(q, &opts, &targets);
            self.compute_positional_ranks(q, &dest_dir, &mut targets, &member_names);
            {
                // Only the dead volumes this pass can place count as taken: one it cannot place
                // yet (an earlier volume is still downloading) stops it once it can be.
                let finished: Vec<&[u8]> = member_names.iter().map(Vec::as_slice).collect();
                let mut g = self.pass_dead.lock().unwrap_or_else(|e| e.into_inner());
                g.taken = left_to_borrow
                    .iter()
                    .zip(&targets)
                    .filter(|(left, t)| **left && placeable_now(&t.filename, &finished))
                    .map(|(_, t)| t.filename.clone())
                    .collect();
                g.borrowing = borrowing;
                g.checked = Some(std::time::Instant::now());
                taken = g.taken.clone();
            }
            let donors = self.race_donors(q, &opts, &targets, &donors, &mut counters);
            let (answered, late) = self.split_late_donors(&donors);
            let (range_donors, whole_donors) = Self::split_extract_band(&donors, &late);
            self.donors_follow.store(!late.is_empty() || donors.iter().any(|d| !d.twin), Ordering::SeqCst);
            self.exec_repair(
                q,
                &opts,
                &dest_dir,
                &mut targets,
                &answered,
                &member_names,
                &mut counters,
                &left_to_borrow,
            );
            self.donors_follow.store(!late.is_empty() || !whole_donors.is_empty(), Ordering::SeqCst);
            let any_holes = targets.iter().any(|t| t.patch_eligible && t.needs_repair());
            if any_holes && !self.host_is_stopped(q) {
                // Live repairs fetch with a few workers so they never crowd out the download.
                // Direct unpack stands still until a dead volume is borrowed, so from here on
                // this live repair (the borrow, the recreation fallback and any later pass)
                // fetches with as many workers as the repair after the download does. Once
                // raised it stays raised.
                if borrowing {
                    self.parallel_live_fetch.store(true, Ordering::SeqCst);
                    let workers = live_borrow_fetch_worker_count(opts.primary_connections);
                    self.batch_fetcher
                        .set_worker_count(opts.fit_workers(workers));
                }
                self.refresh_live_names(q, &mut targets, &mut member_names);
                self.exec_cross_pack_repair(
                    q,
                    &opts,
                    &dest_dir,
                    &mut targets,
                    &range_donors,
                    &member_names,
                    &mut counters,
                    false,
                );
            }
            self.donors_follow.store(!whole_donors.is_empty(), Ordering::SeqCst);
            if !late.is_empty()
                && targets.iter().any(|t| t.patch_eligible && t.needs_repair())
                && !self.host_is_stopped(q)
            {
                self.exec_repair(q, &opts, &dest_dir, &mut targets, &late, &member_names, &mut counters, &left_to_borrow);
            }
            self.donors_follow.store(false, Ordering::SeqCst);
            if !whole_donors.is_empty()
                && targets.iter().any(|t| t.patch_eligible && t.needs_repair())
                && !self.host_is_stopped(q)
            {
                self.refresh_live_names(q, &mut targets, &mut member_names);
                self.exec_cross_pack_repair(
                    q,
                    &opts,
                    &dest_dir,
                    &mut targets,
                    &whole_donors,
                    &member_names,
                    &mut counters,
                    false,
                );
            }
            drop(borrow_note);
            self.restore_lost_tails(q, &dest_dir, &mut targets, &member_names);
            // A pass that stopped for a new dead volume leaves the rest to the next one.
            let yielded = self.yielding.load(Ordering::SeqCst);
            *self.pass_dead.lock().unwrap_or_else(|e| e.into_inner()) = PassDead::default();
            // Dead volumes the borrow could not rebuild (a compressed set, a volume that cannot
            // be placed yet, the real last one...) still get the whole-file recreation from a
            // byte-identical duplicate, as before.
            if borrowing && yielded {
                let mut owed = self.recreate_owed.lock().unwrap_or_else(|e| e.into_inner());
                for (t, left) in targets.iter().zip(&left_to_borrow) {
                    if *left && t.needs_repair() {
                        owed.insert(t.filename.clone());
                    }
                }
            }
            if borrowing && !yielded && !self.host_is_stopped(q) {
                self.recreate_unborrowed(
                    q,
                    &opts,
                    &dest_dir,
                    &mut targets,
                    &donors,
                    &member_names,
                    &mut counters,
                    &left_to_borrow,
                );
            
            }
            self.stop_watchdog(
                q,
                wd_handle,
                &nzb_name,
                &targets,
                counters.recovered_bytes,
            );
        
        }

        self.repair_completed_live(q, &targets, &counters);
        // A volume the live repair completed can be read by a paused direct unpack again.
        release_completed_holds(&dest_dir, &targets);
        let waiting_ids = std::mem::take(&mut *self.headers_wait.lock().unwrap_or_else(|e| e.into_inner()));
        if !waiting_ids.is_empty() {
            self.retake_waiting_files(q, &targets, &waiting_ids);
        }
        // A dead `partNN` volume still waiting for an earlier volume does not count as tried: it
        // gets another pass once that volume finishes. Any other one does.
        let waiting = |name: &[u8]| {
            !taken.contains(name) && crate::streamrepair::rar_part_number(name).is_some()
        };
        Some((
            left_to_borrow
                .iter()
                .zip(&targets)
                .filter_map(|(left, t)| (*left && !waiting(&t.filename)).then(|| t.filename.clone()))
                .collect(),
            attempted,
        ))
    }
}

/// A target's holes as (start, end) byte spans.
fn hole_spans(t: &RepairTarget) -> Vec<(i64, i64)> {
    t.holes
        .iter()
        .map(|h| (h.offset, h.offset.saturating_add(h.size)))
        .collect()
}

#[cfg(any(unix, test))]
fn all_held_tried_and_unfilled(held: &[Vec<u8>], targets: &[RepairTarget]) -> bool {
    held.iter().all(|p| {
        let name = p
            .rsplit(|&b| b == crate::paths::PATH_SEPARATOR)
            .next()
            .unwrap_or(p);
        targets
            .iter()
            .any(|t| t.filename.eq_ignore_ascii_case(name) && t.tried_before && t.needs_repair())
    })
}

/// What another live pass is for: whether a file with holes that no pass of this repair took
/// on turned up (the next pass takes it on by itself), and the files a pass took on that have
/// a hole no pass tried (taken on again). Each file is rerun for once per state of its holes
/// (`rerun_for`), so a pass that cannot take them on is not repeated for nothing.
#[allow(clippy::type_complexity)]
fn holes_to_rerun(
    seen: &std::collections::BTreeMap<Vec<u8>, Vec<(i64, i64)>>,
    rerun_for: &mut std::collections::BTreeMap<Vec<u8>, Vec<(i64, i64)>>,
    now: Vec<(Vec<u8>, Vec<(i64, i64)>)>,
) -> (bool, std::collections::BTreeSet<Vec<u8>>) {
    let fresh: Vec<(Vec<u8>, Vec<(i64, i64)>)> = now
        .into_iter()
        .filter(|(name, holes)| rerun_for.get(name) != Some(holes))
        .collect();
    let newcomers: Vec<&(Vec<u8>, Vec<(i64, i64)>)> =
        fresh.iter().filter(|(name, _)| !seen.contains_key(name)).collect();
    let any_new = !newcomers.is_empty();
    let again = holes_not_tried(seen, fresh.clone());
    for (name, holes) in fresh {
        if !seen.contains_key(&name) || again.contains(&name) {
            rerun_for.insert(name, holes);
        }
    }
    (any_new, again)
}

/// Files with a hole that no earlier pass took on: a byte of it lies outside every span tried
/// for that file. What is left of a hole a pass tried and could not fill is not new.
fn holes_not_tried(
    seen: &std::collections::BTreeMap<Vec<u8>, Vec<(i64, i64)>>,
    now: Vec<(Vec<u8>, Vec<(i64, i64)>)>,
) -> std::collections::BTreeSet<Vec<u8>> {
    let covered = |tried: &[(i64, i64)], (start, end): (i64, i64)| {
        let mut spans: Vec<(i64, i64)> = tried.to_vec();
        spans.sort_unstable();
        let mut at = start;
        for (s, e) in spans {
            if s > at {
                break;
            }
            at = at.max(e);
            if at >= end {
                return true;
            }
        }
        at >= end
    };
    now.into_iter()
        .filter(|(name, holes)| {
            seen.get(name)
                .is_some_and(|tried| holes.iter().any(|&h| !covered(tried, h)))
        })
        .map(|(name, _)| name)
        .collect()
}

/// The live pass that is borrowing, as `yield_for_new_dead` sees it.
#[derive(Default)]
struct PassDead {
    /// The pass borrows a dead volume.
    borrowing: bool,
    /// The dead volumes it could place when it started.
    taken: std::collections::BTreeSet<Vec<u8>>,
    /// When the queue was last asked for new ones.
    checked: Option<std::time::Instant>,
}

/// Whether a dead volume can be placed now: every earlier volume of its set is finished (on
/// disk or dead too). A borrow plan walks the set from part 1, so a dead volume behind one
/// still downloading waits; stopping a pass for it would only start the borrow over.
fn placeable_now(name: &[u8], finished: &[&[u8]]) -> bool {
    let Some((prefix, n, width, suffix)) = crate::streamrepair::rar_part_number(name) else {
        return false;
    };
    let done: std::collections::BTreeSet<u32> = finished
        .iter()
        .filter_map(|f| crate::streamrepair::rar_part_number(f))
        .filter(|(p, _, w, x)| {
            p.eq_ignore_ascii_case(&prefix) && *w == width && x.eq_ignore_ascii_case(&suffix)
        })
        .map(|(_, k, _, _)| k)
        .collect();
    (1..n).all(|k| done.contains(&k))
}

/// How often a borrowing live pass asks the queue for volumes that went dead since it started.
const YIELD_CHECK: std::time::Duration = std::time::Duration::from_secs(2);

/// Bounds the passes one live repair stops early for volumes that went dead while it borrowed.
const MAX_LIVE_YIELDS: usize = 32;

/// How long a live repair waits for the extraction to reach the member it gave up for a
/// splice; past it post-processing completes the member once it is registered.
#[cfg(unix)]
const LIVE_SPLICE_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// Bounds the borrow passes one live repair makes for volumes that go dead while it runs.
const MAX_LIVE_BORROW_PASSES: usize = 8;

/// Releases direct unpack's hold on every target a repair left complete.
fn release_completed_holds(dest_dir: &[u8], targets: &[RepairTarget]) {
    #[cfg(unix)]
    for t in targets.iter().filter(|t| !t.needs_repair()) {
        let full = [
            dest_dir,
            &[crate::paths::PATH_SEPARATOR],
            t.filename.as_slice(),
        ]
        .concat();
        crate::postproc::direct_unpack_release_path(&full);
    }
    #[cfg(not(unix))]
    let _ = (dest_dir, targets);
}

/// Where the data of RAR volume `full` (1.5-4 or 5) ends when `place_holes` puts its lost
/// ranges in `holes` (`start`, `end`) at its tail (`restore_tail` refuses any that start in the
/// data).
fn rar_tail_only(full: &[u8], holes: &[(u64, u64)]) -> Option<u64> {
    use std::io::Read;
    let path = crate::fsops::path(full);
    let mut sig = [0u8; 7];
    std::fs::File::open(path).ok()?.read_exact(&mut sig).ok()?;
    if &sig[..6] != b"Rar!\x1a\x07" || sig[6] > 1 || holes.iter().any(|&(s, e)| s >= e) {
        return None;
    }
    let spans: Vec<(u64, u64)> = holes.iter().map(|&(s, e)| (s, e - s)).collect();
    match crate::progressive_unpack::place_holes(path, &spans) {
        crate::progressive_unpack::HolePlacement::Tail { data_end } => Some(data_end),
        _ => None,
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn worker_counts_scale_with_primary_connections_for_gigabit() {
        assert_eq!(stream_fetch_worker_count(0), 4);
        assert_eq!(stream_fetch_worker_count(10), 10);
        assert_eq!(stream_fetch_worker_count(40), 40);
        assert_eq!(stream_fetch_worker_count(100), 100);
        assert_eq!(stream_fetch_worker_count(155), 128);
        assert_eq!(stream_fetch_worker_count(300), 128);

        assert_eq!(live_borrow_fetch_worker_count(0), 4);
        assert_eq!(live_borrow_fetch_worker_count(10), 5);
        assert_eq!(live_borrow_fetch_worker_count(40), 20);
        assert_eq!(live_borrow_fetch_worker_count(100), 50);
        assert_eq!(live_borrow_fetch_worker_count(155), 64);
        assert_eq!(live_borrow_fetch_worker_count(300), 64);

        assert_eq!(live_hole_fetch_worker_count(0), 2);
        assert_eq!(live_hole_fetch_worker_count(40), 10);
        assert_eq!(live_hole_fetch_worker_count(155), 32);
    }

    #[test]
    fn full_par_check_for_borrow_mark_is_a_saved_job_parameter() {
        let p = crate::qnzb::nzbget_rs_nzb_scalars_new();
        let nzb = NzbRef::from_addr(p as usize);
        assert!(!full_par_check_only_for_borrow(nzb));
        note_full_par_check_for_borrow(nzb);
        assert!(full_par_check_only_for_borrow(nzb));
        // a parameter: written to the queue file with the job, so a restart keeps it
        assert!(crate::qnzb::params(nzb)
            .iter()
            .any(|(n, v)| n.as_slice() == FULL_PAR_FOR_BORROW_PARAM && v.as_slice() == b"yes"));
        forget_full_par_check_for_borrow(nzb);
        assert!(!full_par_check_only_for_borrow(nzb));
        unsafe { crate::qnzb::nzbget_rs_nzb_scalars_free(p) };
    }

    #[test]
    fn measured_damaged_reads_the_fleet_measurement() {
        use super::measured_damaged;
        // nothing measured: not damaged
        assert!(!measured_damaged(None, None));
        assert!(!measured_damaged(Some(b"100"), Some(b"50/50")));
        assert!(!measured_damaged(Some(b"100\0"), Some(b"50/50\0")));
        // 99.96 rounds to 1000 per mille: only a sampled miss marks it
        assert!(!measured_damaged(Some(b"99.96"), None));
        assert!(measured_damaged(Some(b"99.96"), Some(b"49/50")));
        assert!(measured_damaged(Some(b"96"), None));
        assert!(measured_damaged(Some(b"0"), None));
        assert!(measured_damaged(None, Some(b"48/50")));
        // no answers, or a malformed value, is no evidence
        assert!(!measured_damaged(None, Some(b"0/0")));
        assert!(!measured_damaged(Some(b"x"), Some(b"5/3")));
        assert!(!measured_damaged(Some(b""), Some(b"")));
    }

    /// The memos are process-wide: their tests take turns.
    static MEMO_TESTS: Mutex<()> = Mutex::new(());

    #[test]
    fn a_batch_serves_held_articles_without_asking_for_them_again() {
        let _turn = MEMO_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let held = b"<plan-held@x>".to_vec();
        let fresh = b"<plan-fresh@x>".to_vec();
        let article = FetchedDonorArticle { success: true, offset: 0, file_size: 3, data: vec![7, 8, 9], missing: false };
        keep_batched(&held, article);
        let groups = Arc::new(vec![b"alt.binaries.test".to_vec()]);
        let (requests, plan) =
            plan_prefetch(-1, vec![(fresh.clone(), Arc::clone(&groups), false), (held.clone(), groups, false)]);
        // Only the article not held goes to the network; delivery keeps the asked order.
        assert_eq!(requests.iter().map(|r| r.message_id.clone()).collect::<Vec<_>>(), vec![fresh.clone()]);
        assert!(matches!(plan.front(), Some(PrefetchSlot::Fetching(id, false)) if *id == fresh));
        assert!(matches!(plan.back(), Some(PrefetchSlot::Held(a, false)) if a.data == vec![7, 8, 9]));
        // A batch of many articles never pushes the headers' singles out.
        let header = b"<plan-header@x>".to_vec();
        keep_single(-1, &header, FetchedDonorArticle { success: true, offset: 0, file_size: 1, data: vec![1], missing: false }, b"");
        for i in 0..RECENT_SINGLES_MAX * 2 {
            keep_batched(
                format!("<plan-filler-{i}@x>").as_bytes(),
                FetchedDonorArticle { success: true, offset: 0, file_size: 1, data: vec![0], missing: false },
            );
        }
        assert!(recent_single(&header).is_some());
    }

    #[test]
    fn only_a_label_of_the_same_video_puts_a_copy_first() {
        assert!(same_video_label(None, Some(b"twin"), None));
        assert!(same_video_label(None, Some(b"alt"), None));
        // A fleet kind `twin` is a twin of some fleet member, not necessarily of this download.
        assert!(!same_video_label(Some(b"twin"), None, None));
        assert!(same_video_label(Some(b"borrowable"), None, Some(b"same")));
        // A packing kind alone proves nothing of the video.
        assert!(!same_video_label(Some(b"borrowable"), None, None));
        assert!(!same_video_label(Some(b"borrowable"), None, Some(b"unverified")));
        assert!(!same_video_label(Some(b"borrowable-encrypted"), None, Some(b"differ")));
        assert!(!same_video_label(Some(b"borrowable-encrypted"), None, None));
        assert!(same_video_label(Some(b"unknown"), None, Some(b"same")));
        assert!(!same_video_label(Some(b"borrowable"), Some(b"container"), None));
        assert!(!same_video_label(Some(b"borrowable"), Some(b"other"), None));
        assert!(!same_video_label(None, Some(b"twin:2/3"), None));
        assert!(!same_video_label(Some(b"unknown"), None, None));
        assert!(!same_video_label(None, None, None));
    }

    #[test]
    fn only_a_label_of_another_video_stops_a_confirmation_carrying() {
        // The intake read another video in it: a match never carries over.
        assert!(other_video_label(Some(b"other"), None));
        assert!(other_video_label(None, Some(b"different")));
        assert!(other_video_label(Some(b"alt"), Some(b"different")));
        assert!(other_video_label(Some(b"other\0"), None));
        // Everything else carries a match of the video bytes over: twins and alts, and copies
        // whose video no label proves yet (the 6790 XB copy 05: `container`, par2 checksums
        // differ, the damaged primary's headers unreadable at intake).
        assert!(!other_video_label(Some(b"twin"), None));
        assert!(!other_video_label(Some(b"alt"), None));
        assert!(!other_video_label(Some(b"container"), None));
        assert!(!other_video_label(Some(b"twin:2/3"), None));
        assert!(!other_video_label(None, Some(b"same")));
        assert!(!other_video_label(None, Some(b"unverified")));
        assert!(!other_video_label(Some(b""), None));
        assert!(!other_video_label(None, None));
    }

    #[test]
    fn copies_whose_files_differ_are_known_by_twinchecks_labels() {
        {
            use crate::donorkind::DonorKind as K;
            assert!(packings_differ(K::Borrowable, K::Unborrowable));
            assert!(packings_differ(K::Unborrowable, K::Borrowable));
            assert!(packings_differ(K::Borrowable, K::EncryptedBorrowable));
            // an encrypted twin is either, as its nzb carries the password or not
            assert!(!packings_differ(K::EncryptedBorrowable, K::Unborrowable));
            assert!(!packings_differ(K::Unborrowable, K::Unborrowable));
            assert!(!packings_differ(K::Borrowable, K::Borrowable));
            assert!(!packings_differ(K::Twin, K::Unborrowable));
            assert!(!packings_differ(K::Borrowable, K::Unknown));
        }
        assert!(other_container(Some(b"container"), None));
        assert!(other_container(Some(b"other"), None));
        assert!(other_container(Some(b"twin:2/3"), None));
        assert!(other_container(Some(b"alt"), None));
        assert!(other_container(Some(b"alt"), Some(b"rerar:2")));
        // The same files cut into other article sizes: compared as files, after sampling.
        assert!(!other_container(Some(b"alt"), Some(b"samefiles")));
        // A proven twin, and copies TwinCheck has not labelled (fleet kinds prove nothing of
        // the files), keep the whole-file pass.
        assert!(!other_container(Some(b"twin"), None));
        assert!(!other_container(None, None));
    }

    /// Par2 fingerprints: equal and known is a twin, known and different another container,
    /// and an unknown one (lost, none, missing) says nothing. Donors follow AGENTS.md's order.
    #[test]
    fn par2_fingerprints_and_donor_order() {
        use crate::donorkind::DonorKind;
        assert_eq!(files_relation(b"82ed-29", b"82ed-29"), Some(true));
        // a twin of a matched copy carries the match; another container or another video not
        let (id, a, b, c, d) = (987_771, 61, 62, 63, 64);
        crate::postproc::note_dead_volume_donor_confirmed(id, a, 9_000);
        let prints = vec![
            (a, b"82ed-29".to_vec(), false),
            (b, b"82ed-29".to_vec(), false),
            (c, b"81e3-21".to_vec(), false),
            (d, b"82ed-29".to_vec(), true),
        ];
        assert_eq!(known_same_video(id, a, b"82ed-29", &prints), Some(9_000));
        assert_eq!(known_same_video(id, b, b"82ed-29", &prints), Some(9_000));
        assert_eq!(known_same_video(id, c, b"81e3-21", &prints), None);
        assert_eq!(known_same_video(id, b, b"lost", &prints), None);
        crate::postproc::forget_dead_volume_confirmations_of(id);
        assert_eq!(known_same_video(id, b, b"82ed-29", &prints), None);
        // a match of a twin labelled another video stands for nothing
        crate::postproc::note_dead_volume_donor_confirmed(id, d, 9_000);
        assert_eq!(known_same_video(id, b, b"82ed-29", &prints), None);
        crate::postproc::forget_dead_volume_confirmations_of(id);
        assert_eq!(files_relation(b"82ed-29", b"81e3-21"), Some(false));
        assert_eq!(files_relation(b"82ed-29", b"lost"), None);
        assert_eq!(files_relation(b"none", b"none"), None);
        assert_eq!(files_relation(b"", b"82ed-29"), None);
        let tiers: Vec<u8> = [
            (true, false, DonorKind::Unborrowable),
            (false, true, DonorKind::Unknown),
            (false, false, DonorKind::Twin),
            (false, false, DonorKind::Borrowable),
            (false, false, DonorKind::EncryptedBorrowable),
            (false, false, DonorKind::Unknown),
            (false, true, DonorKind::Unborrowable),
        ]
        .iter()
        .map(|&(twin, same, kind)| donor_tier(twin, same, kind))
        .collect();
        assert_eq!(tiers, vec![0, 1, 2, 2, 3, 4, 5]);
    }

    /// Soak r0042, r0045 and r0048: the backup a download is kept on while its video is not
    /// verified is asked right behind the twins and the copies labelled the same video, ahead
    /// of every other copy; a copy whose video failed the check stays behind.
    #[test]
    fn the_backup_a_download_is_kept_on_is_asked_right_behind_the_twins() {
        // (name, mismatch seen, tier, kept)
        let mut donors = [
            ("unknown", false, 4u8, false),
            ("kept-bare", false, 4, true),
            ("stored", false, 2, false),
            ("labelled-alt", false, 1, false),
            ("twin", false, 0, false),
            ("mismatched", true, 1, false),
        ];
        donors.sort_by_key(|&(_, m, o, k)| donor_rank(m, o, k));
        let names: Vec<&str> = donors.iter().map(|d| d.0).collect();
        assert_eq!(names, ["twin", "labelled-alt", "kept-bare", "stored", "unknown", "mismatched"]);
        // a kept twin stays among the twins, ahead of every alt
        assert!(donor_rank(false, 0, true) < donor_rank(false, 1, false));
        // a kept backup whose video failed the check goes behind the unchecked copies
        assert!(donor_rank(true, 4, true) > donor_rank(false, 5, false));
    }

    /// Each donor has its own "nothing recovered" wait: a stalled one gives way when another
    /// donor follows it in the run, the last one stops the pass as before.
    #[test]
    fn a_stalled_donor_gives_way_only_when_another_follows() {
        assert!(donor_gives_way(false, 12, 12, true));
        assert!(!donor_gives_way(false, 11, 12, true), "its own wait is not over");
        assert!(!donor_gives_way(true, 30, 12, true), "a donor still answering keeps its turn");
        assert!(!donor_gives_way(false, 30, 12, false), "the last donor stops the pass as before");
    }

    /// Asking every donor at once serves the ones that answered with the data first only
    /// within a band of the donor order: a slow twin no longer holds up a stored copy, but
    /// nothing goes before the kept backup (r0042), a compressed copy never before a range
    /// copy, and a copy whose video failed the check never before an unchecked one.
    #[test]
    fn a_donor_that_answers_first_is_promoted_only_within_its_band() {
        // donors in donor order: (name, mismatch seen, tier, kept)
        let donors = [
            ("twin", false, 0u8, false),
            ("labelled-alt", false, 1, false),
            ("kept-bare", false, 4, true),
            ("stored", false, 2, false),
            ("encrypted", false, 3, false),
            ("unknown", false, 4, false),
            ("compressed", false, 5, false),
            ("mismatched", true, 1, false),
        ];
        let mut past_kept = false;
        let bands: Vec<u8> = donors
            .iter()
            .map(|&(_, m, o, k)| {
                let b = race_band(m, o, k, past_kept);
                past_kept |= k;
                b
            })
            .collect();
        assert_eq!(bands, vec![0, 1, 1, 2, 2, 3, 4, 5]);
        // twins are a band of their own: a stored copy that answered never goes before a twin
        // still out (AGENTS.md donor order), even with no kept backup
        assert!(race_band(false, 2, false, false) > race_band(false, 0, false, false));
        // a kept twin stays among the twins
        assert_eq!(race_band(false, 0, true, false), 0);
        // a kept compressed copy is asked right behind the twins, so it stays in the first band
        // of alts
        assert_eq!(race_band(false, 5, true, false), 1);
        // every copy but the twin answered with nothing to ask; the twin is still out: it stays
        // first
        use crate::donorrace::{serving_order, Answer, Hole};
        let answer = |hole| Some(Answer { hole, dead: Some(false), sample_cnt: 10, took: Duration::ZERO, done: true });
        let mut answers = vec![answer(Hole::NoKeys); donors.len()];
        answers[0] = None;
        let order: Vec<&str> = serving_order(&answers, &bands).into_iter().map(|i| donors[i].0).collect();
        assert_eq!(
            order,
            ["twin", "labelled-alt", "kept-bare", "stored", "encrypted", "unknown", "compressed", "mismatched"]
        );
    }

    #[test]
    fn twin_band_waits_within_grace_and_absent_twin_yields_to_range_alt() {
        use std::time::Instant;
        use crate::donorrace::{ready_for_passes, serving_order, settled, Answer, Hole};

        let grace = Duration::from_millis(1500);
        let t0 = Instant::now();
        let bands = [race_band(false, 0, false, false), race_band(false, 2, false, false)];
        assert_eq!(bands, [0, 1]);

        let ans_alt_fast = Some(Answer {
            hole: Hole::Present,
            dead: Some(false),
            sample_cnt: 10,
            took: Duration::from_millis(20),
            done: true,
        });
        let ans_twin_delayed = Some(Answer {
            hole: Hole::Present,
            dead: Some(false),
            sample_cnt: 10,
            took: Duration::from_millis(400),
            done: true,
        });

        // Before the twin answers, the fast alt holds the race open until grace or twin reply.
        assert!(!settled(&[None, ans_alt_fast.clone()], Some(t0), grace, t0 + Duration::from_millis(400)));
        // Once the twin answers within grace, it stays ahead of the alt regardless of answer order.
        let both = [ans_twin_delayed, ans_alt_fast.clone()];
        assert!(settled(&both, Some(t0), grace, t0 + Duration::from_millis(400)));
        assert_eq!(serving_order(&both, &bands), vec![0, 1]);

        // When the twin lacks the hole articles (`Hole::Absent`), the twin yields its ahead-of-alt
        // pass (`ready_for_passes == false`) so the alt serves without waiting.
        let twin_absent = Some(Answer {
            hole: Hole::Absent,
            dead: Some(false),
            sample_cnt: 10,
            took: Duration::from_millis(250),
            done: true,
        });
        assert!(!ready_for_passes(twin_absent.as_ref()));
        assert!(ready_for_passes(ans_alt_fast.as_ref()));
    }

    #[test]
    fn the_fetch_cost_line_tells_network_from_repair_time() {
        let st = DonorFetchStats {
            singles: 3,
            batches: 2,
            batch_parts: 40,
            waves: 1,
            wave_parts: 30,
            largest: 30,
            bytes: 30_000_000,
            waited: std::time::Duration::from_secs(9),
            from_memory: 41,
            from_store: 170,
        };
        let line = String::from_utf8(st.line(b"Copy.05", std::time::Duration::from_secs(12), 8)).unwrap();
        assert_eq!(
            line,
            "Fetch cost of borrowing from Copy.05: 30.0 MB in 12.0 s, waiting on the network 9.0 s; 3 single fetch(es), 2 batch(es) of 40 article(s) (1 wave(s) of 30 across volumes, largest 30), 41 taken from memory, 170 from the fetched-article store, 8 worker(s)"
        );
    }

    /// Dune on 6790: a cross-packing pass wrote 313.8 MB over 131.8 s and was
    /// credited only at its end, so the watchdog saw nothing for 300 s. Its
    /// writes count as they happen; the credit adds only what they did not.
    #[test]
    fn cross_packing_writes_count_as_progress_once() {
        let u = AtomicI64::new(0);
        assert_eq!(credit_after_patched(&u, 100), 100, "nothing written before: all fresh");
        u.store(70, Ordering::SeqCst);
        assert_eq!(credit_after_patched(&u, 100), 30, "70 already counted as written");
        assert_eq!(u.load(Ordering::SeqCst), 0);
        u.store(150, Ordering::SeqCst);
        assert_eq!(credit_after_patched(&u, 100), 0);
        assert_eq!(u.load(Ordering::SeqCst), 50, "the rest waits for the next credit");
        assert_eq!(credit_after_patched(&u, -5), 0);
    }

    #[test]
    fn a_yield_waits_for_the_dead_volume_being_borrowed() {
        static HOST: crate::articlefetcher::NativeNntpHost = crate::articlefetcher::NativeNntpHost;
        let ctrl = NzbgetRsStreamRepairCtrl::new(true, 1, &HOST, false, false);
        assert!(!ctrl.yield_stops_now());
        ctrl.yielding.store(true, Ordering::SeqCst);
        assert!(ctrl.yield_stops_now());
        // mid-volume: the borrow finishes first, then the pass stops
        ctrl.finishing_volume.store(true, Ordering::SeqCst);
        assert!(!ctrl.yield_stops_now());
        ctrl.finishing_volume.store(false, Ordering::SeqCst);
        assert!(ctrl.yield_stops_now());
    }

    #[test]
    fn a_dead_volume_is_placeable_once_every_earlier_volume_finished() {
        let done: Vec<&[u8]> = vec![b"x.part01.rar", b"x.part02.rar", b"y.part01.rar"];
        assert!(placeable_now(b"x.part03.rar", &done));
        assert!(!placeable_now(b"x.part04.rar", &done));
        // Another set's volumes do not count.
        assert!(!placeable_now(b"y.part03.rar", &done));
        assert!(placeable_now(b"y.part02.rar", &done));
        assert!(!placeable_now(b"movie.mkv", &done));
    }

    #[test]
    fn holes_that_turned_up_during_a_pass_are_taken_on_again() {
        let mut seen = std::collections::BTreeMap::new();
        seen.insert(b"a.part20.rar".to_vec(), vec![(0, 100), (200, 300)]);
        seen.insert(b"a.part21.rar".to_vec(), vec![(0, 50)]);
        let now = vec![
            // What is left of holes already tried: not new.
            (b"a.part20.rar".to_vec(), vec![(10, 90), (200, 250)]),
            // A hole past what the pass saw.
            (b"a.part21.rar".to_vec(), vec![(0, 50), (60, 900)]),
            // Never taken on by this repair: the next pass collects it anyway.
            (b"a.part22.rar".to_vec(), vec![(0, 10)]),
        ];
        let again = holes_not_tried(&seen, now.clone());
        assert_eq!(again.into_iter().collect::<Vec<_>>(), vec![b"a.part21.rar".to_vec()]);
        // part22 finished during the pass: another pass runs for it, and for part21 again.
        let mut rerun_for = std::collections::BTreeMap::new();
        let (newcomers, again) = holes_to_rerun(&seen, &mut rerun_for, now.clone());
        assert!(newcomers);
        assert_eq!(again.into_iter().collect::<Vec<_>>(), vec![b"a.part21.rar".to_vec()]);
        // A pass that could not take them on changes nothing: not run again for them.
        let (newcomers, again) = holes_to_rerun(&seen, &mut rerun_for, now);
        assert!(!newcomers && again.is_empty());
        // Spans tried in two passes cover a hole together.
        let mut seen = std::collections::BTreeMap::new();
        seen.insert(b"b".to_vec(), vec![(50, 100), (0, 60)]);
        assert!(holes_not_tried(&seen, vec![(b"b".to_vec(), vec![(0, 100)])]).is_empty());
    }

    #[test]
    fn a_running_repair_is_marked_until_its_last_mark_drops() {
        let id = -7_301_101;
        assert!(!stream_repair_running(id));
        let a = RunningRepair::mark(id);
        let b = RunningRepair::mark(id);
        assert!(stream_repair_running(id));
        drop(a);
        assert!(stream_repair_running(id));
        drop(b);
        assert!(!stream_repair_running(id));
    }

    fn target(name: &str, decoded: i64, holes: Vec<NzbgetRsByteRange>) -> RepairTarget {
        let initial_hole_bytes = total_size(&holes);
        RepairTarget {
            file_id: 1,
            filename: name.as_bytes().to_vec(),
            decoded_file_size: decoded,
            holes,
            initial_hole_bytes,
            encoded_size: 277_872_640,
            article_count: 388,
            recreated: false,
            failed_size: 0,
            missed_size: 0,
            failed_articles: 388,
            is_par_file: false,
            patch_eligible: true,
            tried_before: false,
            positional_rank: 0,
            positional_window: 0,
            steps_hash: 0,
        }
    }

    /// The decision with DirectUnpack on (tests run without active options).
    fn borrowable_dead_volume(dest_dir: &[u8], t: &RepairTarget) -> bool {
        matches!(dead_volume_decision_with(dest_dir, t, true), Some(Ok(())))
    }

    #[test]
    fn a_dead_volume_not_borrowed_says_why() {
        let dir = b"/dst/dead-volume-reasons-test";
        let dead = target("Movie.part36.rar", 0, vec![]);
        assert_eq!(dead_volume_decision_with(dir, &dead, true), Some(Ok(())));
        assert_eq!(
            dead_volume_decision_with(dir, &dead, false),
            Some(Err("DirectUnpack is off"))
        );
        // A volume an earlier run could not place is offered to the borrow again.
        let mut tried = dead.clone();
        tried.patch_eligible = false;
        tried.tried_before = true;
        assert_eq!(dead_volume_decision_with(dir, &tried, true), Some(Ok(())));
        assert_eq!(
            dead_volume_decision_with(dir, &target("Movie.part01.rar", 0, vec![]), true),
            Some(Err("the first volume cannot be rebuilt"))
        );
        assert_eq!(
            dead_volume_decision_with(dir, &target("Movie.r05", 0, vec![]), true),
            Some(Err("only .partNN.rar volumes can be rebuilt"))
        );
        // Damaged but partly arrived: not a dead volume, nothing to say.
        let hole = vec![NzbgetRsByteRange {
            offset: 0,
            size: 10,
        }];
        assert_eq!(
            dead_volume_decision_with(dir, &target("Movie.part36.rar", 1000, hole), true),
            None
        );
    }

    #[test]
    fn only_dead_volumes_the_borrow_can_rebuild_skip_the_whole_file_recreate() {
        let dir = b"/dst/borrowable-dead-volume-test";
        // The live case: part36 of a stored set, nothing arrived.
        assert!(borrowable_dead_volume(
            dir,
            &target("Movie.part36.rar", 0, vec![])
        ));
        // Holes covering the whole file count as nothing arrived too.
        let whole = vec![NzbgetRsByteRange {
            offset: 0,
            size: 1000,
        }];
        assert!(borrowable_dead_volume(
            dir,
            &target("Movie.part36.rar", 1000, whole)
        ));
        // A damaged volume with a small hole keeps the article-level repair.
        let hole = vec![NzbgetRsByteRange {
            offset: 0,
            size: 10,
        }];
        assert!(!borrowable_dead_volume(
            dir,
            &target("Movie.part36.rar", 1000, hole)
        ));
        // The first volume cannot be rebuilt, old naming and par2 files are not borrowed.
        assert!(!borrowable_dead_volume(
            dir,
            &target("Movie.part01.rar", 0, vec![])
        ));
        assert!(!borrowable_dead_volume(
            dir,
            &target("Movie.r05", 0, vec![])
        ));
        let mut par = target("Movie.vol07+08.par2", 0, vec![]);
        par.is_par_file = true;
        assert!(!borrowable_dead_volume(dir, &par));
        // Held RAR names that the borrow cannot plan stay with the recreation.
        for name in ["Movie.part01.rar", "Movie.r05", "Movie.rar"] {
            let full = [
                dir.as_slice(),
                &[crate::paths::PATH_SEPARATOR],
                name.as_bytes(),
            ]
            .concat();
            crate::postproc::direct_unpack_hold(987_653, &full);
            let held = borrowable_dead_volume(dir, &target(name, 0, vec![]));
            crate::postproc::direct_unpack_forget_holds(987_653);
            assert!(!held, "{name}");
        }
        // An obfuscated name counts once direct unpack holds it.
        let obf = target("a8f3c1d9e2", 0, vec![]);
        assert!(!borrowable_dead_volume(dir, &obf));
        let full = [
            dir.as_slice(),
            &[crate::paths::PATH_SEPARATOR],
            b"a8f3c1d9e2",
        ]
        .concat();
        crate::postproc::direct_unpack_hold(987_654, &full);
        let held = borrowable_dead_volume(dir, &obf);
        crate::postproc::direct_unpack_forget_holds(987_654);
        assert!(held);
        assert!(!borrowable_dead_volume(dir, &obf));
    }

    #[test]
    fn splice_live_requires_every_held_volume_to_be_tried_and_unfilled() {
        let mut tried_unfilled = target("Movie.part02.rar", 1000, vec![NzbgetRsByteRange { offset: 0, size: 10 }]);
        tried_unfilled.tried_before = true;

        let untried = target("Movie.part03.rar", 1000, vec![NzbgetRsByteRange { offset: 0, size: 10 }]);

        let mut tried_repaired = target("Movie.part04.rar", 1000, vec![]);
        tried_repaired.failed_articles = 0;
        tried_repaired.tried_before = true;

        assert!(all_held_tried_and_unfilled(
            &[b"/dl/movie.part02.rar".to_vec()],
            std::slice::from_ref(&tried_unfilled),
        ));
        assert!(!all_held_tried_and_unfilled(
            &[b"/dl/Movie.part03.rar".to_vec()],
            std::slice::from_ref(&untried),
        ));
        assert!(!all_held_tried_and_unfilled(
            &[b"/dl/Movie.part04.rar".to_vec()],
            std::slice::from_ref(&tried_repaired),
        ));
        assert!(!all_held_tried_and_unfilled(
            &[b"/dl/Movie.part02.rar".to_vec(), b"/dl/Movie.part03.rar".to_vec()],
            &[tried_unfilled, untried],
        ));
    }

    #[test]
    fn the_borrow_note_is_cleared_when_dropped_even_on_unwind() {
        let id = 987_655;
        {
            let _note = BorrowNote::mark(Some(id));
            assert!(crate::postproc::dead_volume_borrow_underway(id));
        }
        assert!(!crate::postproc::dead_volume_borrow_underway(id));
        let unwound = std::panic::catch_unwind(|| {
            let _note = BorrowNote::mark(Some(id));
            panic!("repair failed");
        });
        assert!(unwound.is_err());
        assert!(!crate::postproc::dead_volume_borrow_underway(id));
        drop(BorrowNote::mark(None));
    }
}
