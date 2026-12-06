//! Direct unpack of stored RAR members into zipfast persistent partial files.
//!
//! Each stored member is written as a persistent `PartialFile` into a private stage under the
//! destination. Lost article ranges become holes in that file instead of stopping extraction,
//! and once the damaged volumes are repaired (from par2 or a twin's articles written into the
//! volume files) only those ranges are read back in with `refill_from_packed`. Verified outputs
//! are then moved into place (a rename); nothing already extracted is redone when a primary
//! dies and the fleet takes over. On by default; `RUSTYGET_PERSISTENT_UNPACK=0` turns it off.
//!
//! The persistent path runs only when it can: stored members of known size in the first
//! volume, an expected volume count, overwrite mode and a Unix build. Anything else, and any
//! failure, falls back to the progressive path in the parent module with no persistent output
//! left behind (`Outcome::Fallback`).

use super::*;
use std::io::Seek;
use anchors::DurableAnchors;
use zipfast::partial::{
    ArchiveBinding, HoleReport, MemberKey, PartialFile, PartialLimits, PartialNaming,
    PartialOptions, Verdict,
};
use zipfast::progressive::{
    ProtectedVolume, ProtectionDeclaration, ProtectionInventory, SessionControl, VolumeBacking,
};

/// On by default on Linux since zipfast groups persistent commits (#121): on a Linux VM a 15 GB
/// stored member took 348 s persistent against 320 s for the progressive copy path, and 4 GB
/// took 22.8 s against 33.9 s. Off by default on macOS, where each group commit's F_FULLFSYNCs
/// made 4 GB about 2.5x slower than the copy path. `RUSTYGET_PERSISTENT_UNPACK` overrides
/// either way: 0/false/off/no or 1/true/on/yes (any case).
pub(super) fn enabled() -> bool {
    if cfg!(test) {
        return true;
    }
    let value = std::env::var("RUSTYGET_PERSISTENT_UNPACK").unwrap_or_default();
    switch_value(&value, !cfg!(target_os = "macos"))
}

/// Reads the switch's value; anything unrecognised (including empty) keeps the default.
pub(super) fn switch_value(value: &str, default: bool) -> bool {
    match value.trim().to_ascii_lowercase().as_str() {
        "0" | "false" | "off" | "no" => false,
        "1" | "true" | "on" | "yes" => true,
        _ => default,
    }
}

/// Most members a set's first volume may hold for the persistent path: zipfast keeps every
/// member's state for the session (about 3 of its 128 state pages and 6 descriptors each).
const MAX_FIRST_VOLUME_MEMBERS: usize = 30;

/// Output bytes one durable group commit covers (zipfast's maximum is 16 GiB). Each commit
/// syncs the output, writes the ledger and makes two anchor CASes (each a file and a directory
/// sync in `DurableAnchors`), so on slower or writeback-cached storage repeated output
/// `sync_all()` barriers stall extraction far below download speed.
/// Keeping the commit threshold at zipfast's maximum (16 GiB / 1 h) avoids mid-stream `fsync()`
/// stalls on large streaming sets while `PartialCore::drop` still commits cleanly on graceful
/// shutdown and crash recovery re-extracts at most one group from volumes already on disk.
const GROUP_COMMIT_BYTES: u64 = 16 << 30;
/// A group also commits once it has been open this long (zipfast's maximum is 3600 s), and
/// before the session waits for a volume when it is older than this.
const GROUP_COMMIT_INTERVAL: Duration = Duration::from_secs(3600);
/// Bytes of one extraction write and of one `refill_from_packed` step (zipfast's default is
/// 1 MiB). Each refill step is its own durable transaction.
const FILL_BYTES: u32 = 8 << 20;

#[cfg(test)]
thread_local! {
    /// Benchmarks: (group bytes, group interval, fill bytes) instead of the constants above.
    pub(super) static TUNING: std::cell::Cell<Option<(u64, Duration, u32)>> =
        const { std::cell::Cell::new(None) };
    /// Benchmarks: true runs as before this tuning: each reported hole refilled on its own,
    /// inline refills checked every 100 ms and holes answered once per read.
    pub(super) static LEGACY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Benchmarks: false leaves `PartialLimits::group_refills` off.
    pub(super) static GROUP_REFILLS: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
    /// Tests: `(verify_calls, verify_skips, anchor_syncs)` observed in the last `try_extract` run
    /// on this thread (isolated from concurrent test threads).
    pub(super) static LAST_RUN_STATS: std::cell::Cell<(usize, usize, u64)> =
        const { std::cell::Cell::new((0, 0, 0)) };
}

fn group_refills() -> bool {
    #[cfg(test)]
    return GROUP_REFILLS.with(|g| g.get());
    #[cfg(not(test))]
    true
}

fn legacy() -> bool {
    #[cfg(test)]
    return LEGACY.with(|l| l.get());
    #[cfg(not(test))]
    false
}

fn tuning() -> (u64, Duration, u32) {
    #[cfg(test)]
    if let Some(t) = TUNING.with(|t| t.get()) {
        return t;
    }
    (GROUP_COMMIT_BYTES, GROUP_COMMIT_INTERVAL, FILL_BYTES)
}

/// What one persistent run cost in durable syncs, for the per-job log line. zipfast's counter
/// and the anchor stores' are process-wide, so another set extracting at the same time adds
/// its syncs to this one's.
struct SyncMeter {
    zipfast: u64,
    anchors: u64,
    started: std::time::Instant,
}

impl SyncMeter {
    fn start() -> Self {
        Self {
            zipfast: zipfast::partial::durable_sync_count(),
            anchors: anchors::anchor_sync_count(),
            started: std::time::Instant::now(),
        }
    }

    fn line(&self, bytes: u64) -> String {
        let zipfast = zipfast::partial::durable_sync_count().saturating_sub(self.zipfast);
        let anchors = anchors::anchor_sync_count().saturating_sub(self.anchors);
        let syncs = zipfast + anchors;
        let secs = self.started.elapsed().as_secs_f64();
        let mib = bytes as f64 / (1024.0 * 1024.0);
        format!(
            "Unrar: persistent partial files wrote {bytes} bytes in {secs:.1} s ({:.1} MB/s) with {syncs} durable syncs ({zipfast} output and state, {anchors} anchor store; {:.1} MiB per sync)",
            if secs > 0.0 { bytes as f64 / 1e6 / secs } else { 0.0 },
            if syncs > 0 { mib / syncs as f64 } else { mib },
        )
    }
}

/// Directory under the destination that holds each set's partial state and trusted anchors.
pub(crate) const STATE_DIR: &str = ".rustyget-partial";

pub(super) enum Outcome {
    Done(Result<zipfast::extract::Summary, Error>),
    /// The persistent path does not apply, or failed and removed what it wrote: run the
    /// progressive path with this feed.
    Fallback(Box<dyn VolumeFeed>, String),
}

/// Extracts the set with persistent partial files when it qualifies.
pub(super) fn try_extract<F>(
    req: &Request<'_>,
    feed: Box<dyn VolumeFeed>,
    log_cb: &mut F,
    is_cancelled: &mut dyn FnMut() -> bool,
) -> Outcome
where
    F: FnMut(i32, &str),
{
    let plan = match Plan::new(req, feed.as_ref()) {
        Ok(plan) => plan,
        Err(why) => {
            // State a crashed earlier run left for this set is no use without its outputs.
            remove_roots_for_request(req);
            return Outcome::Fallback(feed, why);
        }
    };
    let feed = Arc::new(Mutex::new(feed));
    let meter = SyncMeter::start();
    let mut run = Run::new(req, &plan, feed.clone());
    let damaged = run.damaged.clone();
    let result = run.extract(log_cb, is_cancelled);
    #[cfg(test)]
    let anchors_for_stats = run.anchors.clone();
    let outcome = match result {
        Ok(summary) => run.publish().map(|()| summary).map_err(|why| {
            if run.spliced {
                Step::Fail(Failure::Other(why))
            } else {
                Step::Fallback(why)
            }
        }),
        Err(e) => Err(e),
    };
    let written = run.written;
    let spliced = run.spliced;
    let deferred = run.deferred;
    #[cfg(test)]
    let (verify_calls, verify_skips) = (run.verify_calls, run.verify_skips);
    drop(run);
    #[cfg(test)]
    LAST_RUN_STATS.with(|s| {
        let anchor_syncs = anchors_for_stats
            .as_ref()
            .map_or(0, |a| a.instance_sync_count());
        s.set((verify_calls, verify_skips, anchor_syncs));
    });
    if spliced {
        feed.lock().unwrap_or_else(|e| e.into_inner()).splice_placed(outcome.is_ok());
    }
    log_cb(3, &meter.line(written));
    let done = finish(outcome, &plan, feed, damaged, deferred, log_cb);
    // Links made while it ran (option StreamWhileUnpacking) follow what became of the files,
    // once the stage is published, kept or removed.
    crate::livelink::settle(req.dest);
    done
}

fn finish(
    outcome: Result<zipfast::extract::Summary, Step>,
    plan: &Plan,
    feed: Arc<Mutex<Box<dyn VolumeFeed>>>,
    damaged: HandedHoles,
    deferred: bool,
    log_cb: &mut dyn FnMut(i32, &str),
) -> Outcome {
    match outcome {
        Ok(summary) => {
            log_cb(4, "Unrar: All OK");
            Outcome::Done(Ok(summary))
        }
        Err(Step::GaveUp) => {
            plan.remove_roots();
            Outcome::Done(Err(Error::Failed(Failure::Damaged(
                "the damaged volumes were not repaired".into(),
            ))))
        }
        Err(Step::Fail(f)) => {
            // Everything this run wrote is in its own state directory, unpublished. A cancel
            // keeps it: a daemon shutdown resumes from it on the next start, and deleting the
            // job removes it with the direct-unpack cleanup (unpack::direct_unpack_cleanup).
            if !matches!(f, Failure::Canceled) {
                plan.remove_roots();
            } else if deferred {
                // Kept to resume from: synced now (a shutdown), so a machine restart before the
                // next start does not throw it away.
                // A failed sync is not retried (a retry can report success after a write
                // error): the state is dropped and the next start extracts again.
                if crate::deferred_sync::sync_tree(&plan.stage) {
                    crate::deferred_sync::remove_marker(&plan.meta_root);
                } else {
                    plan.remove_roots();
                }
            }
            Outcome::Done(Err(Error::Failed(f)))
        }
        Err(Step::Fallback(why)) => {
            plan.remove_roots();
            match Arc::try_unwrap(feed) {
                Ok(m) => {
                    let inner = m.into_inner().unwrap_or_else(|e| e.into_inner());
                    let handed =
                        std::mem::take(&mut *damaged.lock().unwrap_or_else(|e| e.into_inner()));
                    let feed: Box<dyn VolumeFeed> = if handed.is_empty() {
                        inner
                    } else {
                        Box::new(RememberedHoles {
                            inner,
                            holes: handed,
                            repaired: false,
                        })
                    };
                    Outcome::Fallback(feed, why)
                }
                // The session that held the other reference is gone with `run`.
                Err(_) => Outcome::Done(Err(Error::Failed(Failure::Other(format!(
                    "direct unpack: {why}"
                ))))),
            }
        }
    }
}

/// The fallback when the damaged volumes were given up so another copy's video completes the
/// member they lie in (flip-continue): the progressive path splices (`splice_member`); the
/// persistent path does not (soak r0063: 104.5 of 105.5 MB extracted, the job failed as
/// damaged and the release was downloaded whole). The progressive run extracts again from the
/// volumes on disk, reading the damaged ones with the holes this run was handed
/// (`RememberedHoles`), so only those holes are asked for.
const SPLICE_FALLBACK: &str = "the damaged volumes were given up for a splice from another copy";

/// Why the persistent path stopped: give the set to the progressive path, or fail the job.
enum Step {
    Fallback(String),
    Fail(Failure),
    /// The repair was given up: intact members are published, the job fails as damaged.
    GaveUp,
}

/// Everything decided before the session starts.
struct Plan {
    dir: PathBuf,
    names: Vec<OsString>,
    /// Per-set staging root under `req.dest/.rustyget-partial/<hash>` (holds `out/` on `dest`'s
    /// filesystem so publishing is a zero-copy rename).
    stage_root: PathBuf,
    /// Per-set metadata root holding `state/`, `anchors/`, and `pending-repair`. Points to
    /// `<meta_parent>/<hash>` when `req.meta_parent` is set and no legacy in-dest state exists;
    /// otherwise equals `stage_root`.
    meta_root: PathBuf,
    binding: ArchiveBinding,
    /// Where the session writes its outputs, inside `stage_root`: nothing reaches the destination
    /// until every member verified, and anything left on failure goes with `stage_root`.
    stage: PathBuf,
}

impl Plan {
    fn new(req: &Request<'_>, feed: &dyn VolumeFeed) -> Result<Self, String> {
        if cfg!(not(unix)) {
            return Err("persistent partial files need Linux or macOS".into());
        }
        if req.overwrite != Overwrite::Always {
            return Err("not in overwrite mode".into());
        }
        let expected = feed.expected_volumes();
        if expected == 0 {
            return Err("volume count unknown".into());
        }
        let dir = req
            .first_volume
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        let mut names = Vec::new();
        let mut p = req.first_volume.to_path_buf();
        for i in 0..expected {
            names.push(p.file_name().ok_or("volume name")?.to_os_string());
            if i + 1 < expected {
                p = zipfast::volume::next_volume(&p).ok_or("volume naming")?;
            }
        }
        let members = first_volume_qualifies(req.first_volume, req.password, expected)?;
        // The session holds about one descriptor per volume and six per member; a set that would
        // crowd the process's descriptors (and its sockets and article files) stays on the copy
        // path.
        if !fits_open_file_limit(names.len() + 6 * members) {
            return Err("not enough file descriptors".into());
        }
        let binding = binding_for(req);
        let (stage_root, meta_root) = set_roots(req, &binding);
        let stage = stage_root.join("out");
        Ok(Self {
            dir,
            names,
            stage_root,
            meta_root,
            binding,
            stage,
        })
    }

    fn remove_roots(&self) {
        if self.meta_root != self.stage_root {
            remove_state_root(&self.meta_root);
        }
        remove_state_root(&self.stage_root);
    }

    fn inventory(&self) -> ProtectionDeclaration {
        ProtectionDeclaration::Complete {
            epoch: 1,
            inventory: ProtectionInventory {
                volumes: self
                    .names
                    .iter()
                    .enumerate()
                    .map(|(i, name)| ProtectedVolume {
                        index: i as u32,
                        name: name.clone(),
                        backing: VolumeBacking::NonFile,
                    })
                    .collect(),
                auxiliary_paths: Vec::new(),
            },
        }
    }
}

/// Computes `(stage_root, meta_root)` for `req`. Preserves legacy in-dest `state/`/`anchors/`
/// when resuming a mid-job upgrade even if `req.meta_parent` is now configured.
fn set_roots(req: &Request<'_>, binding: &ArchiveBinding) -> (PathBuf, PathBuf) {
    let set_id = hex(&binding.archive[..8]);
    let stage_root = req.dest.join(STATE_DIR).join(&set_id);
    let has_legacy_meta = stage_root.join("state").exists()
        || stage_root.join("anchors").exists()
        || stage_root.join(PENDING_REPAIR).exists();
    let meta_root = match req.meta_parent {
        Some(parent) if !has_legacy_meta => parent.join(&set_id),
        _ => stage_root.clone(),
    };
    (stage_root, meta_root)
}

/// Removes both the in-dest staging root and any split metadata root for `req`.
fn remove_roots_for_request(req: &Request<'_>) {
    let set_id = hex(&binding_for(req).archive[..8]);
    let stage_root = req.dest.join(STATE_DIR).join(&set_id);
    if stage_root.exists() {
        remove_state_root(&stage_root);
    }
    if let Some(meta_parent) = req.meta_parent {
        let meta_root = meta_parent.join(&set_id);
        if meta_root != stage_root && meta_root.exists() {
            remove_state_root(&meta_root);
        }
    }
}

/// Removes state a crashed or killed earlier persistent run left for this set, when the
/// persistent path is not taken now.
pub(super) fn forget_state(req: &Request<'_>) {
    remove_roots_for_request(req);
}

/// Zipfast's hard cap on `PartialResource::CrcLeaves` (64 KiB leaves across a member + per-part).
const MAX_PERSISTENT_CRC_LEAVES: u64 = 1_048_576;

/// Members that start in the first volume must all be stored files of known size (RAR5 plain
/// or AES, RAR4 plain), with names both path rules agree on. Later volumes are checked by
/// zipfast when reached; a refusal there falls back.
pub(super) fn first_volume_qualifies(
    first: &Path,
    password: &str,
    expected_volumes: u64,
) -> Result<usize, String> {
    use zipfast::rar5::reader::{Block, Volume};
    let pw = (!password.is_empty()).then_some(password);
    // A first volume still being written is read as far as it is written: its headers past
    // that are not there yet (members starting later are checked by zipfast when reached).
    let (source, opened) = super::open_header_source(first, |p| {
        Volume::open_damaged(p, pw, zipfast::extract::DamagedInput::Refuse)
    });
    let live = source.as_path() != first;
    let mut vol = opened.map_err(|e| format!("headers: {e}"))?;
    let mut members = 0;
    let mut total_leaves: u64 = 0;
    for _ in 0..100_000 {
        match vol.next_block() {
            Ok(Some(Block::File(h))) => {
                if h.split_before() {
                    continue;
                }
                // A directory entry is made at publish (see `Run::publish_where`).
                if h.is_dir() {
                    continue;
                }
                if h.method != 0 {
                    return Err("compressed member".into());
                }
                if h.size_unknown() {
                    return Err("member of unknown size".into());
                }
                if h.name.contains(['\\', '<', '>', ':', '"', '|', '?', '*']) {
                    return Err("member name differs between path rules".into());
                }
                let aligned = h.unpacked_size.div_ceil(65_536);
                // zipfast::partial::PartialFile::write_original splits CRC leaves at both
                // 64 KiB boundaries and unaligned live-read / volume / hole boundaries without
                // coalescing sub-64 KiB leaves. Reserve +20% for live Usenet article splits
                // (up to 1 extra leaf per 320 KiB article) plus 2x volumes and 4096 headroom
                // so large sets route to non-persistent progressive extraction at byte 0
                // instead of hitting zipfast's hard 1,048,576 CrcLeaves cap near completion.
                total_leaves = total_leaves
                    .saturating_add(aligned)
                    .saturating_add(aligned.div_ceil(5))
                    .saturating_add(expected_volumes.saturating_mul(2));
                if total_leaves.saturating_add(4096) > MAX_PERSISTENT_CRC_LEAVES {
                    return Err(format!(
                        "member size exceeds persistent leaf budget ({total_leaves} estimated leaves)"
                    ));
                }
                members += 1;
            }
            Ok(Some(Block::End { .. })) | Ok(None) => break,
            Ok(Some(_)) => {}
            // The first header not written yet.
            Err(_) if live && members > 0 => break,
            Err(e) => return Err(format!("headers: {e}")),
        }
    }
    if members > MAX_FIRST_VOLUME_MEMBERS {
        return Err(format!("{members} members in the first volume"));
    }
    if members == 0 {
        return Err("no member starts in the first volume".into());
    }
    Ok(members)
}

fn binding_for(req: &Request<'_>) -> ArchiveBinding {
    use md5::{Digest, Md5};
    let digest = |parts: &[&[u8]]| -> [u8; 16] {
        let mut h = Md5::new();
        for p in parts {
            h.update((p.len() as u64).to_le_bytes());
            h.update(p);
        }
        h.finalize().into()
    };
    let dest = path_bytes(req.dest);
    let first = path_bytes(req.first_volume);
    let job = digest(&[b"rustyget-job", &dest]);
    let a = digest(&[b"rustyget-archive", &first]);
    let b = digest(&[b"rustyget-archive-2", &first, &dest]);
    let mut archive = [0u8; 32];
    archive[..16].copy_from_slice(&a);
    archive[16..].copy_from_slice(&b);
    ArchiveBinding { job, archive }
}

/// Removes one set's state directory and, when empty, the shared state directory above it.
fn remove_state_root(root: &Path) {
    let _ = std::fs::remove_dir_all(root);
    if let Some(parent) = root.parent() {
        let _ = std::fs::remove_dir(parent);
    }
}

/// File in a set's state directory naming the damaged volumes still waiting for their repair.
const PENDING_REPAIR: &str = "pending-repair";

/// Saves the damaged volumes still waiting for their repair, one per line as
/// `offset:len,offset:len<TAB>file name`, replacing the file atomically; removes it when there
/// are none. Best effort: without it a restart reads the damaged bytes and falls back.
pub(super) fn save_pending_repair(file: &Path, damaged: &std::collections::HashMap<PathBuf, Vec<(u64, u64)>>) {
    if damaged.is_empty() {
        let _ = std::fs::remove_file(file);
        return;
    }
    let mut entries: Vec<_> = damaged.iter().collect();
    entries.sort();
    let mut out = Vec::new();
    for (path, holes) in entries {
        let Some(name) = path.file_name() else {
            continue;
        };
        let name = name.as_encoded_bytes();
        if name.contains(&b'\n') || holes.is_empty() {
            continue;
        }
        let ranges: Vec<String> = holes.iter().map(|(o, l)| format!("{o}:{l}")).collect();
        out.extend_from_slice(ranges.join(",").as_bytes());
        out.push(b'\t');
        out.extend_from_slice(name);
        out.push(b'\n');
    }
    let tmp = file.with_extension("tmp");
    let written = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&out)?;
        f.sync_all()?;
        std::fs::rename(&tmp, file)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// The damaged volumes `save_pending_repair` saved, as paths under `dir`.
pub(super) fn load_pending_repair(file: &Path, dir: &Path) -> Vec<(PathBuf, Vec<(u64, u64)>)> {
    let Ok(bytes) = std::fs::read(file) else {
        return Vec::new();
    };
    bytes
        .split(|&b| b == b'\n')
        .filter_map(|line| {
            let tab = line.iter().position(|&b| b == b'\t')?;
            let (ranges, name) = (&line[..tab], &line[tab + 1..]);
            if name.is_empty() || name.contains(&b'/') || name == b"." || name == b".." {
                return None;
            }
            let holes: Option<Vec<(u64, u64)>> = std::str::from_utf8(ranges)
                .ok()?
                .split(',')
                .map(|r| {
                    let (o, l) = r.split_once(':')?;
                    Some((o.parse().ok()?, l.parse().ok()?))
                })
                .collect();
            let holes = holes.filter(|h| !h.is_empty())?;
            // SAFETY: the bytes were written from `OsStr::as_encoded_bytes` on this platform.
            let name = unsafe { std::ffi::OsStr::from_encoded_bytes_unchecked(name) };
            Some((dir.join(name), holes))
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Creates `dir` and every missing ancestor, syncing each new link's parent so the trusted
/// anchor store's directory is durable before it is opened. Retries on `NotFound` in case a
/// concurrent job's cleanup removed an empty shared parent directory between scan and `create_dir`.
fn provision_dir(dir: &Path) -> std::io::Result<()> {
    for attempt in 0..4 {
        let mut missing = Vec::new();
        let mut p = dir;
        while !p.exists() {
            missing.push(p.to_path_buf());
            match p.parent() {
                Some(parent) => p = parent,
                None => break,
            }
        }
        let mut retry = false;
        for d in missing.iter().rev() {
            match std::fs::create_dir(d) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && attempt < 3 => {
                    retry = true;
                    break;
                }
                Err(e) => return Err(e),
            }
            if let Some(parent) = d.parent() {
                match std::fs::File::open(parent).and_then(|f| f.sync_all()) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound && attempt < 3 => {
                        retry = true;
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        if !retry {
            return Ok(());
        }
    }
    unreachable!()
}

/// Holes handed to the session, by volume path, until a repair succeeds.
type HandedHoles = Arc<Mutex<std::collections::HashMap<PathBuf, Vec<(u64, u64)>>>>;

/// The feed handed to the progressive path after a fallback. The direct-unpack feed forgets
/// a volume's holes when it gives up a repair; the progressive run must still see the holes
/// the persistent run was handed, or it reads the lost ranges as data.
struct RememberedHoles {
    inner: Box<dyn VolumeFeed>,
    holes: std::collections::HashMap<PathBuf, Vec<(u64, u64)>>,
    repaired: bool,
}

impl VolumeFeed for RememberedHoles {
    fn volume(&mut self, path: &Path) -> VolumeView {
        match self.inner.volume(path) {
            VolumeView::Ready { holes }
                if holes.is_empty() && !self.repaired && !self.inner.released_repaired(path) =>
            {
                VolumeView::Ready {
                    holes: self.holes.get(path).cloned().unwrap_or_default(),
                }
            }
            // given up for a splice (flip-continue), a held volume is answered missing; one the
            // persistent run read past is read with the same holes again, so the splice asks
            // another copy for those holes only, not for the member's rest (soak r0063)
            VolumeView::Missing
                if self.inner.can_splice()
                    && path.is_file()
                    && self.holes.get(path).is_some_and(|h| !h.is_empty()) =>
            {
                VolumeView::Ready {
                    holes: self.holes.get(path).cloned().unwrap_or_default(),
                }
            }
            other => other,
        }
    }
    fn wait_repaired(&mut self, is_cancelled: &mut dyn FnMut() -> bool) -> bool {
        let repaired = self.inner.wait_repaired(is_cancelled);
        self.repaired |= repaired;
        repaired
    }
    fn set_is_final(&self) -> bool {
        self.inner.set_is_final()
    }
    fn expected_volumes(&self) -> u64 {
        self.inner.expected_volumes()
    }
    fn set_became_final(&self) -> bool {
        self.inner.set_became_final()
    }
    fn rar_set_became_final(&self) -> bool {
        self.inner.rar_set_became_final()
    }
    fn may_become_final(&self) -> bool {
        self.inner.may_become_final()
    }
    fn has_borrowed(&self) -> bool {
        self.inner.has_borrowed()
    }
    fn remember_damaged(&mut self, path: &Path, holes: Vec<(u64, u64)>) {
        self.inner.remember_damaged(path, holes)
    }
    fn declare_damaged(&mut self, path: &Path, holes: Vec<(u64, u64)>) -> bool {
        self.inner.declare_damaged(path, holes)
    }
    fn late_damage(&mut self, path: &Path) -> Vec<(u64, u64)> {
        self.inner.late_damage(path)
    }
    fn still_held(&self, path: &Path) -> bool {
        self.inner.still_held(path)
    }
    fn stand_in_given_up(&self, path: &Path) -> bool {
        self.inner.stand_in_given_up(path)
    }
    fn released_repaired(&self, path: &Path) -> bool {
        self.inner.released_repaired(path)
    }
    fn repaired(&self, path: &Path) -> bool {
        self.inner.repaired(path)
    }
    fn growing(&mut self, path: &Path) -> Option<Arc<crate::livewrite::LiveVolume>> {
        if self.holes.contains_key(path) {
            return None;
        }
        self.inner.growing(path)
    }
    fn urge(&mut self, path: &Path, offset: u64) {
        self.inner.urge(path, offset)
    }
    fn urge_whole(&mut self, path: &Path) {
        self.inner.urge_whole(path)
    }
    // flip-continue: the progressive run after a fallback splices as the direct-unpack feed does
    fn splice(
        &mut self,
        name: &[u8],
        size: u64,
        frontier: u64,
        holes: Vec<(u64, u64)>,
        is_cancelled: &mut dyn FnMut() -> bool,
    ) -> bool {
        self.inner.splice(name, size, frontier, holes, is_cancelled)
    }
    fn can_splice(&self) -> bool {
        self.inner.can_splice()
    }
    fn splice_placed(&mut self, placed: bool) {
        self.inner.splice_placed(placed)
    }
}

/// Volume provider of a persistent session: every expected volume is declared up front as a
/// non-file source, handed over once the feed has it.
struct Provider {
    dir: PathBuf,
    feed: Arc<Mutex<Box<dyn VolumeFeed>>>,
    pending: PendingWait,
    declaration: ProtectionDeclaration,
    /// Volumes handed out with holes: (index, path).
    damaged: HandedHoles,
    /// Where the damaged volumes still waiting for their repair are saved (see
    /// `save_pending_repair`).
    pending_repair: PathBuf,
    /// The damaged volumes in that file.
    saved: SavedRepairs,
}

type SavedRepairs = Arc<Mutex<std::collections::HashSet<PathBuf>>>;

/// Records damaged volume `path`, handed out with `holes`, and saves the damaged volumes still
/// waiting for their repair when that changed (`changed` says it already did).
fn record_damaged(
    damaged: &HandedHoles,
    saved: &SavedRepairs,
    pending_repair: &Path,
    path: &Path,
    holes: &[(u64, u64)],
    mut changed: bool,
) {
    let mut damaged = damaged.lock().unwrap_or_else(|e| e.into_inner());
    let mut saved = saved.lock().unwrap_or_else(|e| e.into_inner());
    if !holes.is_empty() {
        changed |= damaged.get(path).map(Vec::as_slice) != Some(holes) || !saved.contains(path);
        damaged.insert(path.to_path_buf(), holes.to_vec());
        saved.insert(path.to_path_buf());
    }
    if changed {
        let pending: std::collections::HashMap<PathBuf, Vec<(u64, u64)>> = damaged
            .iter()
            .filter(|(p, _)| saved.contains(*p))
            .map(|(p, h)| (p.clone(), h.clone()))
            .collect();
        save_pending_repair(pending_repair, &pending);
    }
}

impl VolumeSource for Provider {
    fn volume(
        &mut self,
        request: &VolumeRequest,
        cx: &mut Context<'_>,
    ) -> ProgressiveResult<VolumeAnswer> {
        let path = self.dir.join(&request.expected);
        let view = {
            let mut feed = self.feed.lock().unwrap_or_else(|e| e.into_inner());
            // Damaged volumes repaired and released since: a restart must not hold them again.
            // Saved below whatever the answer is (a volume not here yet included).
            let changed = {
                let mut saved = self.saved.lock().unwrap_or_else(|e| e.into_inner());
                let before = saved.len();
                saved.retain(|p| feed.still_held(p));
                saved.len() != before
            };
            let view = feed.volume(&path);
            drop(feed);
            let holes = match &view {
                VolumeView::Ready { holes } => holes.as_slice(),
                _ => &[],
            };
            record_damaged(&self.damaged, &self.saved, &self.pending_repair, &path, holes, changed);
            view
        };
        match view {
            VolumeView::Ready { holes } => {
                let mut volume = HoledVolume::open(&path, holes).map_err(|cause| {
                    ProgressiveFailure::new(FailureKind::Input {
                        operation: zipfast::progressive::InputOperation::Open,
                        cause,
                    })
                })?;
                // Declared NonFile: zipfast must not see a backing file.
                volume.expose_backing = false;
                volume.count_as = Some(crate::livewrite::ReadKind::Finished);
                if !legacy() {
                    volume.allow_long_holes(&path);
                }
                Ok(VolumeAnswer::Ready(Box::new(volume)))
            }
            VolumeView::NotYet => {
                // Being written: read its articles as they land.
                let live = self.feed.lock().unwrap_or_else(|e| e.into_inner()).growing(&path);
                // Asked again once it starts being written, unless it is and could not be read
                // that way (then only once it finishes).
                let asked = live.is_none();
                if let Some(live) = live {
                    let (damaged, saved) = (self.damaged.clone(), self.saved.clone());
                    let pending_repair = self.pending_repair.clone();
                    let on_finished: super::OnFinished =
                        Arc::new(move |path: &Path, holes: &[(u64, u64)], _: bool| {
                            record_damaged(&damaged, &saved, &pending_repair, path, holes, false)
                        });
                    // Declared NonFile, as a finished volume is here.
                    if let Ok(volume) = super::WrittenSource::open(
                        &path,
                        live,
                        self.feed.clone(),
                        self.pending.clone(),
                        false,
                        !legacy(),
                        on_finished,
                    ) {
                        return Ok(VolumeAnswer::Ready(Box::new(volume)));
                    }
                }
                *self.pending.lock().unwrap_or_else(|e| e.into_inner()) =
                    // A stand-in with holes is read here: it ends the wait.
                    Some((path, cx.waker().clone(), false, asked));
                Ok(VolumeAnswer::Wait)
            }
            VolumeView::Missing => Ok(VolumeAnswer::Missing),
            // A dead volume rebuilt around bytes borrowed from a duplicate (see `deadvolume`).
            VolumeView::Virtual(v) => Ok(VolumeAnswer::Ready(Box::new(
                super::VirtualSource::open(&path, v).map_err(|cause| {
                    ProgressiveFailure::new(FailureKind::Input {
                        operation: zipfast::progressive::InputOperation::Open,
                        cause,
                    })
                })?,
            ))),
        }
    }

    fn protection(&mut self) -> ProgressiveResult<ProtectionDeclaration> {
        Ok(self.declaration.clone())
    }
}

/// One persistent extraction.
enum SpliceInPlace {
    Spliced { already_finished: bool },
    NotSpliced,
    Fallback,
}

fn missing_ranges(good: &[std::ops::Range<u64>], size: u64) -> Vec<(u64, u64)> {
    let mut holes = Vec::new();
    let mut at = 0u64;
    for r in good {
        let start = r.start.min(size);
        let end = r.end.min(size);
        if start > at {
            holes.push((at, start - at));
        }
        at = at.max(end);
    }
    if at < size {
        holes.push((at, size - at));
    }
    holes
}

struct Run<'a> {
    req: &'a Request<'a>,
    plan: &'a Plan,
    feed: Arc<Mutex<Box<dyn VolumeFeed>>>,
    damaged: HandedHoles,
    /// Each member's handle and output path, by archive order.
    handles: Vec<(MemberKey, PartialFile, Member)>,
    holes: Vec<HoleReport>,
    /// Members adopted from an earlier run's state (a restart) that still have holes: their
    /// holes were reported to that run, so they are refilled from every volume.
    adopted_holed: Vec<MemberKey>,
    /// Every member zipfast adopted from an earlier run's state.
    adopted: Vec<MemberKey>,
    anchors: Option<Arc<DurableAnchors>>,
    /// Holes of this run not read back yet, patched as soon as their volume is repaired.
    inline: InlineRefill,
    /// Directory entries this run passed, made in the destination (with their stored mode and
    /// time) when the outputs are published.
    dirs: Vec<Member>,
    /// Output bytes the session wrote (the extraction itself, not refills).
    written: u64,
    /// When live PAR's bad slices were last asked for (see `declare_late_damage`).
    late: Option<std::time::Instant>,
    /// The damaged volumes saved for a restart (shared with the session's provider).
    saved: SavedRepairs,
    /// Members whose archive check failed once and were refilled from their repaired volumes:
    /// a second failure fails the job instead of waiting again.
    reverified: bool,
    /// True once a held or mid-member partial file was spliced in place via another copy's video.
    spliced: bool,
    /// Members that `zipfast` already verified `Verdict::Ok` when finishing cleanly, so
    /// `Run::verify` skips redundant `poll_verify` + anchor/state syncs on them.
    verified: Vec<MemberKey>,
    #[cfg(test)]
    verify_calls: usize,
    #[cfg(test)]
    verify_skips: usize,
    /// Cancellation control shared with `PartialOptions` / `PartialFile`.
    control: SessionControl,
    /// zipfast skips the output fsync (`defer_output_sync`): the marker in `meta_root` stands
    /// until the outputs are synced, and published outputs go to `deferred_sync`.
    deferred: bool,
}

/// The holes of a running session whose volumes have not been repaired yet. Each one is read
/// back into its member as soon as the live repair releases its volume, while extraction goes
/// on, so the output is whole when the session reaches the end of the set (see
/// `refill_released`).
#[derive(Default)]
struct InlineRefill {
    /// (member, volume, packed range) of every reported hole not refilled yet.
    pending: Vec<(MemberKey, u32, std::ops::Range<u64>)>,
    /// A refill here failed: what is left waits for the refill after the set, which reports
    /// the failure as it always did.
    failed: bool,
    /// When the volumes were last asked about (asked at most every `INLINE_CHECK`).
    checked: Option<std::time::Instant>,
    /// No password: every member is plain, so `refill_from_packed` joins the open group
    /// (`PartialLimits::group_refills`) and is used even for a span with good bytes in it.
    plain: bool,
    /// (member, volume, packed range) of every `DeclaredBad` hole (a stored part that failed its
    /// own check) not closed yet. The whole part is a hole, but only the slices live PAR
    /// repaired are read back for it (`refill_declared`).
    declared: Vec<(MemberKey, u32, std::ops::Range<u64>)>,
    /// Packed ranges live PAR found bad, by volume (`declare_late_damage`): what its repair
    /// rewrites in that volume.
    slices: std::collections::HashMap<u32, Vec<std::ops::Range<u64>>>,
}

/// How often a running session asks whether the volumes of its holes were repaired. Patching
/// commits the session's open group first, so a check that patches costs a durable commit.
const INLINE_CHECK: Duration = Duration::from_secs(1);

impl InlineRefill {
    /// True when every hole this run reported was patched while extracting.
    fn all_patched(&self) -> bool {
        self.pending.is_empty() && !self.failed
    }
}

/// A volume's bytes for reading holes back: its file, or the finished stand-in of a dead volume
/// that was rebuilt from a duplicate (it has no file). `None` when neither is there.
fn open_repaired(
    feed: &Mutex<Box<dyn VolumeFeed>>,
    path: &Path,
) -> Option<std::io::Result<Box<dyn ReadSeek>>> {
    // A stand-in wins over a file at the volume's path (a dead or placeholder one), as it does
    // when the extraction asks for the volume: the holes were recorded against its layout.
    match feed.lock().unwrap_or_else(|e| e.into_inner()).volume(path) {
        VolumeView::Virtual(v) if v.holes.is_empty() => {
            Some(super::VirtualFile::open(&v).map(|f| Box::new(f) as Box<dyn ReadSeek>))
        }
        VolumeView::Virtual(_) => None,
        _ if path.is_file() => {
            Some(std::fs::File::open(path).map(|f| Box::new(f) as Box<dyn ReadSeek>))
        }
        _ => None,
    }
}

/// What reading holes back needs of a volume.
trait ReadSeek: std::io::Read + std::io::Seek {}
impl<T: std::io::Read + std::io::Seek> ReadSeek for T {}

/// Merges the pending holes of volume `v` within one member into as few refills as possible.
/// zipfast answers a lost range in reads of at most 1 MiB, so one lost stretch arrives as many
/// `Hole` reports, and every refill call is at least one durable transaction of its own.
/// Holes that touch or overlap become one range for `refill_from_packed`, which reads only the
/// bytes still missing. Holes further apart but within `window` bytes of the first one become one
/// span with good bytes between them (the flag is true), filled with a single `fill_packed`
/// call: zipfast checks the good bytes against the output and writes only the holes.
/// Other volumes' holes are kept as they are, in their order.
fn coalesce_pending(
    pending: Vec<(MemberKey, u32, std::ops::Range<u64>)>,
    v: u32,
    window: u64,
) -> Vec<(MemberKey, u32, std::ops::Range<u64>, bool)> {
    if legacy() {
        return pending.into_iter().map(|(k, hv, r)| (k, hv, r, false)).collect();
    }
    let (mut mine, other): (Vec<_>, Vec<_>) = pending.into_iter().partition(|(_, hv, _)| *hv == v);
    let mut out: Vec<_> = other.into_iter().map(|(k, hv, r)| (k, hv, r, false)).collect();
    // Stable: members keep the order their first hole was reported in.
    let mut members: Vec<MemberKey> = Vec::new();
    for (k, _, _) in &mine {
        if !members.contains(k) {
            members.push(k.clone());
        }
    }
    mine.sort_by_key(|(k, _, r)| (members.iter().position(|m| m == k), r.start));
    let first = out.len();
    for (key, hv, range) in mine {
        match out[first..].last_mut() {
            Some((k, _, last, _)) if *k == key && range.start <= last.end => {
                last.end = last.end.max(range.end);
            }
            Some((k, _, last, gaps))
                if *k == key && range.end.saturating_sub(last.start) <= window =>
            {
                last.end = range.end;
                *gaps = true;
            }
            _ => out.push((key, hv, range, false)),
        }
    }
    out
}

/// Reads `range` of a repaired volume.
fn read_span(f: &mut dyn ReadSeek, range: &std::ops::Range<u64>) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; (range.end - range.start) as usize];
    f.seek(std::io::SeekFrom::Start(range.start))?;
    f.read_exact(&mut buf)?;
    Ok(buf)
}

/// Closes the `DeclaredBad` holes of member `key` on repaired volume `v` by reading back only
/// the slices live PAR repaired in them (`PartialFile::refill_declared_from_packed`): zipfast
/// keeps the output the extraction wrote and lets the part's own check decide. Without known
/// slices, or when zipfast cannot decide from them, the hole is left to `refill_from_packed`,
/// which reads the whole part. Returns the volume bytes read for the holes it closed.
fn refill_declared<F>(
    inline: &mut InlineRefill,
    key: &MemberKey,
    name: &[u8],
    file: &mut PartialFile,
    v: u32,
    volume: &str,
    f: &mut Box<dyn ReadSeek>,
    log_cb: &mut F,
) -> u64
where
    F: FnMut(i32, &str),
{
    use zipfast::partial::{DeclaredRefillFailure, PartialErrorKind};
    let mut read = 0u64;
    let holes: Vec<std::ops::Range<u64>> = inline
        .declared
        .iter()
        .filter(|(k, hv, _)| k == key && *hv == v)
        .map(|(_, _, r)| r.clone())
        .collect();
    for hole in holes {
        let mut repaired: Vec<std::ops::Range<u64>> = inline
            .slices
            .get(&v)
            .map(|s| {
                s.iter()
                    .map(|r| r.start.max(hole.start)..r.end.min(hole.end))
                    .filter(|r| r.start < r.end)
                    .collect()
            })
            .unwrap_or_default();
        repaired.sort_by_key(|r| r.start);
        repaired.dedup();
        let mut merged: Vec<std::ops::Range<u64>> = Vec::with_capacity(repaired.len());
        for r in repaired {
            match merged.last_mut() {
                Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
                _ => merged.push(r),
            }
        }
        if merged.is_empty() {
            continue;
        }
        let bytes: u64 = merged.iter().map(|r| r.end - r.start).sum();
        let display = String::from_utf8_lossy(name);
        match file.refill_declared_from_packed(v, hole.clone(), &merged, f) {
            Ok(_) => {
                read += bytes;
                inline.declared.retain(|(k, hv, r)| !(k == key && *hv == v && *r == hole));
                inline.pending.retain(|(k, hv, r)| {
                    !(k == key && *hv == v && hole.start <= r.start && r.end <= hole.end)
                });
                log_cb(
                    0,
                    &format!(
                        "Unrar: patched {display} from repaired {volume}: {bytes} bytes live PAR repaired, the rest of its {} byte damaged part checked against the part's own check",
                        hole.end - hole.start
                    ),
                );
            }
            Err(e) => {
                let unprovable = matches!(
                    e.kind,
                    PartialErrorKind::DeclaredRefill(DeclaredRefillFailure::Unprovable)
                );
                if unprovable {
                    // Nothing was read: zipfast cannot decide this hole from slices.
                    inline.declared.retain(|(k, hv, r)| !(k == key && *hv == v && *r == hole));
                }
                log_cb(
                    if unprovable { 3 } else { 2 },
                    &format!(
                        "Unrar: patching {display} from the {bytes} bytes live PAR repaired in {volume} did not close its damaged part ({:?}); reading the whole part back",
                        e.kind
                    ),
                );
            }
        }
    }
    read
}

/// Reads the holes of `inline` whose volume the repair has released back into their members.
/// `force` skips the rate limit (the session ended). Runs on the session's own thread,
/// between its steps and while it is parked. zipfast takes a fill on a member's handle while
/// the session is still writing that member: it commits the open group first, and only bytes
/// that are still holes are read.
fn refill_released<F>(
    inline: &mut InlineRefill,
    handles: &mut [(MemberKey, PartialFile, Member)],
    damaged: &HandedHoles,
    plan: &Plan,
    feed: &Mutex<Box<dyn VolumeFeed>>,
    log_cb: &mut F,
    on_progress: Option<&dyn Fn(Progress)>,
    force: bool,
) where
    F: FnMut(i32, &str),
{
    if inline.pending.is_empty() || inline.failed {
        return;
    }
    let now = std::time::Instant::now();
    let every = if legacy() {
        Duration::from_millis(100)
    } else {
        INLINE_CHECK
    };
    if !force && inline.checked.is_some_and(|t| now.duration_since(t) < every) {
        return;
    }
    inline.checked = Some(now);
    let mut volumes: Vec<u32> = inline.pending.iter().map(|(_, v, _)| *v).collect();
    volumes.sort_unstable();
    volumes.dedup();
    let repaired: Vec<(u32, PathBuf)> = {
        let feed = feed.lock().unwrap_or_else(|e| e.into_inner());
        volumes
            .into_iter()
            .filter_map(|v| {
                let path = plan.dir.join(plan.names.get(v as usize)?);
                feed.repaired(&path).then_some((v, path))
            })
            .collect()
    };
    for (v, path) in repaired {
        let volume = path.file_name().unwrap_or_default().to_string_lossy();
        let mut f = match open_repaired(feed, &path) {
            Some(Ok(f)) => f,
            Some(Err(e)) => {
                log_cb(
                    2,
                    &format!("Unrar: cannot read repaired {volume} while extracting ({e}); its holes are filled after the set"),
                );
                inline.failed = true;
                return;
            }
            // Released without a file or a finished stand-in (recreated later, say): the
            // refill after the set reads it.
            None => continue,
        };
        let mut patched: Vec<(String, u64)> = Vec::new();
        let mut declared_bytes = 0u64;
        for (key, file, member) in handles.iter_mut() {
            if inline.declared.iter().any(|(k, hv, _)| k == key && *hv == v) {
                declared_bytes = declared_bytes.saturating_add(refill_declared(
                    inline,
                    key,
                    &member.name,
                    file,
                    v,
                    &volume,
                    &mut f,
                    log_cb,
                ));
            }
        }
        if declared_bytes > 0 {
            if let Some(cb) = on_progress {
                cb(Progress::Written(declared_bytes));
            }
        }
        let mut left = Vec::new();
        // One `fill_packed` call takes at most the handle's fill limit (see `Run::extract`).
        let window = u64::from(tuning().2).max(1 << 20);
        for (key, hv, range, gaps) in
            coalesce_pending(std::mem::take(&mut inline.pending), v, window)
        {
            if hv != v || inline.failed {
                left.push((key, hv, range));
                continue;
            }
            let Some((_, file, member)) = handles.iter_mut().find(|(k, _, _)| *k == key) else {
                left.push((key, hv, range));
                continue;
            };
            // A plain member's refill reads only the holes inside the span and joins the open
            // group; an encrypted member's span with good bytes in it is one `fill_packed`
            // instead.
            let filled = if gaps && !inline.plain {
                match read_span(f.as_mut(), &range) {
                    Ok(bytes) => file.fill_packed(v, range.start, &bytes),
                    Err(cause) => Err(zipfast::partial::PartialError::new(
                        zipfast::partial::PartialErrorKind::PackedRead(cause),
                    )),
                }
            } else {
                file.refill_from_packed(v, range.clone(), &mut f)
            };
            match filled {
                Ok(r) => {
                    let name = String::from_utf8_lossy(&member.name).into_owned();
                    let bytes: u64 = r.applied.iter().map(|a| a.end - a.start).sum();
                    if bytes > 0 {
                        if let Some(cb) = on_progress {
                            cb(Progress::Written(bytes));
                        }
                    }
                    match patched.iter_mut().find(|(n, _)| *n == name) {
                        Some((_, b)) => *b += bytes,
                        None => patched.push((name, bytes)),
                    }
                }
                Err(e) => {
                    log_cb(
                        2,
                        &format!(
                            "Unrar: patching {} from {volume} while extracting failed ({:?}); its holes are filled after the set",
                            String::from_utf8_lossy(&member.name),
                            e.kind
                        ),
                    );
                    inline.failed = true;
                    left.push((key, hv, range));
                }
            }
        }
        inline.pending = left;
        if inline.failed {
            return;
        }
        // Nothing of this volume waits any more: a fallback must not hand it out holed again.
        damaged
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&path);
        for (name, bytes) in patched {
            log_cb(
                0,
                &format!("Unrar: patched {name} from repaired {volume} while extracting ({bytes} bytes)"),
            );
        }
    }
}

/// Adds `add` to the lost ranges recorded for damaged volume `path` and saves the volumes
/// still waiting for their repair, so a restart holds this one again too.
fn note_damaged(
    damaged: &HandedHoles,
    saved: &SavedRepairs,
    plan: &Plan,
    path: &Path,
    add: &[(u64, u64)],
) {
    let mut merged = damaged
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(path)
        .cloned()
        .unwrap_or_default();
    merged.extend_from_slice(add);
    merged.sort_unstable();
    merged.dedup();
    record_damaged(damaged, saved, &plan.meta_root.join(PENDING_REPAIR), path, &merged, true);
}

/// A `DeclaredBad` hole (a stored part that failed its own check): holds each of its volumes,
/// so the hole is refilled only after the volume is repaired, never from the damaged file.
fn hold_declared<F>(
    report: &HoleReport,
    damaged: &HandedHoles,
    saved: &SavedRepairs,
    plan: &Plan,
    feed: &Mutex<Box<dyn VolumeFeed>>,
    log_cb: &mut F,
) where
    F: FnMut(i32, &str),
{
    let mut volumes: Vec<u32> = report.packed.iter().map(|s| s.volume).collect();
    volumes.sort_unstable();
    volumes.dedup();
    for v in volumes {
        let Some(name) = plan.names.get(v as usize) else {
            continue;
        };
        let path = plan.dir.join(name);
        let spans: Vec<(u64, u64)> = report
            .packed
            .iter()
            .filter(|s| s.volume == v)
            .map(|s| (s.range.start, s.range.end - s.range.start))
            .collect();
        // Declared already (a slice live PAR found bad, reached now): held since.
        let known = damaged
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&path)
            .is_some_and(|k| {
                spans
                    .iter()
                    .all(|&(o, l)| k.iter().any(|&(ko, kl)| ko <= o && o + l <= ko + kl))
            });
        if known || spans.is_empty() {
            continue;
        }
        let held = feed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .declare_damaged(&path, spans.clone());
        note_damaged(damaged, saved, plan, &path, &spans);
        log_cb(
            2,
            &format!(
                "Unrar: {} failed its own check in {}; {}",
                String::from_utf8_lossy(&report.name),
                name.to_string_lossy(),
                if held {
                    "patched once the volume is repaired"
                } else {
                    "nothing here repairs the volume"
                }
            ),
        );
    }
}

/// Asks the feed (at most every `INLINE_CHECK`) for slices live PAR found bad in volumes that
/// are complete on disk, and declares each one that lies in member data a hole of the session
/// (`ProgressiveSession::declare_hole`): bytes not read yet are never read, output already
/// written from them becomes a hole again. The volume is held until repaired, and the refill
/// reads only these slices. A bad slice touching a header is left to the part's own check.
#[allow(clippy::too_many_arguments)]
fn declare_late_damage<F>(
    session: &mut ProgressiveSession,
    checked: &mut Option<std::time::Instant>,
    inline: &mut InlineRefill,
    holes: &mut Vec<HoleReport>,
    verified: &mut Vec<MemberKey>,
    damaged: &HandedHoles,
    saved: &SavedRepairs,
    plan: &Plan,
    feed: &Mutex<Box<dyn VolumeFeed>>,
    log_cb: &mut F,
) where
    F: FnMut(i32, &str),
{
    let now = std::time::Instant::now();
    if checked.is_some_and(|t| now.duration_since(t) < INLINE_CHECK) {
        return;
    }
    *checked = Some(now);
    for (v, name) in plan.names.iter().enumerate() {
        let path = plan.dir.join(name);
        let Ok(len) = std::fs::metadata(&path).map(|m| m.len()) else {
            continue;
        };
        let bad = feed.lock().unwrap_or_else(|e| e.into_inner()).late_damage(&path);
        let bad: Vec<(u64, u64)> = bad
            .into_iter()
            .filter(|&(off, _)| off < len)
            .map(|(off, l)| (off, l.min(len - off)))
            .collect();
        if bad.is_empty() {
            continue;
        }
        inline
            .slices
            .entry(v as u32)
            .or_default()
            .extend(bad.iter().map(|&(off, l)| off..off + l));
        let spans = match super::place_holes(&path, &bad) {
            HolePlacement::Data(spans) => spans,
            _ => {
                log_cb(
                    3,
                    &format!(
                        "Unrar: live PAR found {} bad slice(s) in {} touching its headers; left to the archive checks",
                        bad.len(),
                        name.to_string_lossy()
                    ),
                );
                continue;
            }
        };
        let mut declared = Vec::new();
        for &(off, l) in &spans {
            match session.declare_hole(v as u32, off..off + l) {
                Ok(receipt) => {
                    for report in receipt.holes {
                        verified.retain(|k| k != &report.member);
                        inline.pending.extend(
                            report
                                .packed
                                .iter()
                                .map(|s| (report.member.clone(), s.volume, s.range.clone())),
                        );
                        holes.push(report);
                    }
                    declared.push((off, l));
                }
                Err(e) => log_cb(
                    3,
                    &format!(
                        "Unrar: declaring a bad slice of {} a hole failed ({:?}); left to the archive checks",
                        name.to_string_lossy(),
                        e.kind
                    ),
                ),
            }
        }
        if declared.is_empty() {
            continue;
        }
        let held = feed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .declare_damaged(&path, declared.clone());
        note_damaged(damaged, saved, plan, &path, &declared);
        let bytes: u64 = declared.iter().map(|(_, l)| l).sum();
        log_cb(
            0,
            &format!(
                "Unrar: live PAR found {bytes} bytes of {} bad; not read, {}",
                name.to_string_lossy(),
                if held {
                    "patched once repaired"
                } else {
                    "nothing here repairs them"
                }
            ),
        );
    }
}

impl<'a> Run<'a> {
    fn new(req: &'a Request<'a>, plan: &'a Plan, feed: Arc<Mutex<Box<dyn VolumeFeed>>>) -> Self {
        Self {
            req,
            plan,
            feed,
            damaged: Arc::new(Mutex::new(std::collections::HashMap::new())),
            handles: Vec::new(),
            holes: Vec::new(),
            adopted_holed: Vec::new(),
            adopted: Vec::new(),
            anchors: None,
            inline: InlineRefill::default(),
            dirs: Vec::new(),
            written: 0,
            late: None,
            saved: Arc::new(Mutex::new(std::collections::HashSet::new())),
            reverified: false,
            spliced: false,
            verified: Vec::new(),
            #[cfg(test)]
            verify_calls: 0,
            #[cfg(test)]
            verify_skips: 0,
            control: SessionControl::default(),
            deferred: false,
        }
    }

    fn extract<F>(
        &mut self,
        log_cb: &mut F,
        is_cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<zipfast::extract::Summary, Step>
    where
        F: FnMut(i32, &str),
    {
        // An earlier run's state for this set (a restart) is kept: zipfast adopts the members it
        // anchored and resumes the one that was mid-extraction from its committed output.
        let state_dir = self.plan.meta_root.join("state");
        let anchor_dir = self.plan.meta_root.join("anchors");
        // State an earlier run anchored without syncing its outputs (`defer_output_sync`): true
        // once synced if this machine kept running (the page cache held the bytes), worthless
        // after the machine restarted, when it may claim bytes the disk never got.
        match crate::deferred_sync::marker_state(&self.plan.meta_root) {
            crate::deferred_sync::MarkerState::Absent => {}
            crate::deferred_sync::MarkerState::SameBoot => {
                if crate::deferred_sync::sync_tree(&self.plan.stage) {
                    crate::deferred_sync::remove_marker(&self.plan.meta_root);
                } else {
                    self.plan.remove_roots();
                }
            }
            crate::deferred_sync::MarkerState::Untrusted => {
                log_cb(
                    2,
                    "Unrar: the machine restarted before the last run's output reached the disk; extracting again",
                );
                self.plan.remove_roots();
            }
        }
        // Provision `stage` (`dest/.rustyget-partial/<hash>/out`) BEFORE split `meta_root`
        // (`<QueueDir>/partial/<hash>/{state,anchors}`) so a crash mid-provisioning can never
        // leave an undiscoverable `<hash>` under `QueueDir/partial` without its stage marker.
        provision_dir(&self.plan.stage)
            .and_then(|_| provision_dir(&state_dir))
            .and_then(|_| provision_dir(&anchor_dir))
            .map_err(|e| Step::Fallback(format!("state directory: {e}")))?;
        let anchors = Arc::new(
            DurableAnchors::open(&anchor_dir)
                .map_err(|e| Step::Fallback(format!("anchor store: {e:?}")))?,
        );
        self.anchors = Some(anchors.clone());
        // Written before the first unsynced byte: a restart that finds it trusts the state only
        // on the same boot. Without it, zipfast syncs as before.
        self.deferred = crate::deferred_sync::enabled()
            && crate::deferred_sync::write_marker(&self.plan.meta_root).is_ok();
        self.remember_pending_repair(log_cb);
        let volumes = self.plan.names.len() as u64;
        let pending: PendingWait = Arc::new(Mutex::new(None));
        *self.saved.lock().unwrap_or_else(|e| e.into_inner()) = self
            .damaged
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        let provider = Provider {
            dir: self.plan.dir.clone(),
            feed: self.feed.clone(),
            pending: pending.clone(),
            declaration: self.plan.inventory(),
            damaged: self.damaged.clone(),
            pending_repair: self.plan.meta_root.join(PENDING_REPAIR),
            saved: self.saved.clone(),
        };
        let first_name = self.plan.names[0].clone();
        let mut opts = ProgressiveOptions::new(
            zipfast::extract::Options {
                mode: zipfast::extract::Mode::Extract,
                dest: self.plan.stage.clone(),
                overwrite: zipfast::extract::Overwrite::Always,
                flatten: false,
                threads: None,
                protected_paths: Default::default(),
                parallel_min: None,
                select: None,
                windows_safe_names: false,
                special_entries: Default::default(),
                fallback_mtime: None,
                compressed_tar: Default::default(),
                version_naming: Default::default(),
                preexisting_links: Default::default(),
                refused_link_placeholder: false,
                restart_from_first_volume: false,
                replace_placed_links: false,
                keep_broken: false,
                attempt_continued_members: false,
                salvage_truncated_zip: false,
                unix_modes: Default::default(),
                backslashes: Default::default(),
                unsupported_filters: Default::default(),
                damaged_input: Default::default(),
                unverified_output: Default::default(),
                encrypted_links: Default::default(),
                hard_link_targets: Default::default(),
                seven_zip_strict: false,
                rar4_raw_names: false,
                folder_times: zipfast::extract::FolderTimes::AtEnd,
            },
            first_name,
        );
        // A persistent session keeps every volume it opened.
        opts.limits.volume_handles = opts.limits.volume_handles.max(volumes + 16).min(4096);
        opts.limits.protection_paths = opts.limits.protection_paths.max(volumes + 16);
        // 64 KiB CRC leaves (~64 B each) across up to 64 GiB plus transaction snapshot copies
        // and encoded page caches exceed zipfast's 128 MiB default at ~41 GiB.
        opts.limits.metadata_bytes = opts.limits.metadata_bytes.max(512 << 20);
        // A RAR 1.5-4 dead volume handed over before its borrow finished carries part
        // checksum 0 (see `deadvolume::synthesize_frame`): skip that part's own check, the
        // member checksum still checks the file. Set on every session, a restart included.
        opts.rar4_unknown_part_crc = true;
        if !self.req.password.is_empty() {
            opts.set_password(Some(self.req.password.to_string()))
                .map_err(|e| Step::Fail(Failure::from_progressive(&e)))?;
        }
        let mut limits = PartialLimits::default();
        // Every member keeps its handle (and a few descriptors) for the session's life.
        limits.open_partials = limits.open_partials.max(256);
        limits.open_files = limits.open_files.max(2048);
        let (group_bytes, group_interval, fill_bytes) = tuning();
        limits.fill_bytes = fill_bytes.max(opts.limits.read_chunk as u32);
        limits.group_commit_bytes = group_bytes;
        limits.group_commit_interval = group_interval;
        // Holes the extraction meets and refills (of encrypted members too, unless they touch
        // alt output) join the open group instead of a transaction each. After a crash a
        // grouped hole is met and reported again (the member resumes before it), and grouped
        // refill bytes are holes again: the restarted run's inline refill and its refill of
        // adopted members read them back.
        limits.group_holes = !legacy();
        limits.group_refills = !legacy() && group_refills();
        limits.defer_output_sync = self.deferred;
        self.inline.plain = self.req.password.is_empty() && !legacy();
        let popts = PartialOptions {
            binding: self.plan.binding.clone(),
            naming: PartialNaming::ArchivePath,
            state_dir,
            limits,
            anchors,
            control: self.control.clone(),
        };
        let mut session = ProgressiveSession::new_partial(Box::new(provider), opts, popts)
            .map_err(|e| Step::Fallback(format!("session: {:?}", e.kind)))?;
        log_cb(
            3,
            &format!("Unrar: direct unpack into persistent partial files ({volumes} volume(s))"),
        );
        let mut summary = zipfast::extract::Summary::default();
        let mut terminated: Option<(ProgressiveFailure, Option<Vec<u8>>)> = None;
        {
            let mut drive = Driver::new(&mut session, self.feed.clone(), pending, self.req.on_wait);
            let mut current: Option<Vec<u8>> = None;
            let mut current_member = Member::default();
            let mut current_volume = self.req.first_volume.to_path_buf();
            let mut meta_cache = MetaCache::default();
            // Set once a volume was opened or a member finished: the next turn, after that
            // event was handled and before the session works again, is a safe point
            // (`Request::on_boundary`).
            let mut at_boundary = false;
            loop {
                if std::mem::take(&mut at_boundary) {
                    if let Some(cb) = self.req.on_boundary {
                        cb();
                    }
                }
                let event = drive.next_event_or_tick(is_cancelled, &mut || {
                    refill_released(
                        &mut self.inline,
                        &mut self.handles,
                        &self.damaged,
                        self.plan,
                        &self.feed,
                        log_cb,
                        self.req.on_progress,
                        false,
                    )
                });
                // Also between steps: a session that never parks still patches as it goes.
                refill_released(
                    &mut self.inline,
                    &mut self.handles,
                    &self.damaged,
                    self.plan,
                    &self.feed,
                    log_cb,
                    self.req.on_progress,
                    false,
                );
                // Slices live PAR found bad in volumes already complete: holes now, so the
                // extraction does not read them and the refill reads only them.
                declare_late_damage(
                    drive.session,
                    &mut self.late,
                    &mut self.inline,
                    &mut self.holes,
                    &mut self.verified,
                    &self.damaged,
                    &self.saved,
                    self.plan,
                    &self.feed,
                    log_cb,
                );
                at_boundary = matches!(
                    event,
                    Ok(Some(
                        ProgressiveEvent::VolumeOpened { .. } | ProgressiveEvent::MemberFinished { .. }
                    ))
                );
                match event {
                    Ok(None) => break,
                    Ok(Some(ProgressiveEvent::VolumeOpened { index, .. })) => {
                        if let Some(name) = self.plan.names.get(index as usize) {
                            current_volume = self.plan.dir.join(name);
                            log_cb(
                                4,
                                &format!("Unrar: Extracting from {}", name.to_string_lossy()),
                            );
                        }
                    }
                    Ok(Some(ProgressiveEvent::MemberStarted { name, size, .. })) => {
                        let meta = meta_cache.lookup(&current_volume, self.req.password, &name);
                        if let (Some(cb), Some(enc)) = (self.req.on_progress, meta.encrypted) {
                            cb(Progress::Encrypted(enc));
                        }
                        let display = String::from_utf8_lossy(&name).into_owned();
                        if name.iter().any(|b| b"\\<>:\"|?*".contains(b)) {
                            return Err(Step::Fallback(
                                "member name differs between path rules".into(),
                            ));
                        }
                        super::admit_member(self.req.dest, &name, meta).map_err(Step::Fail)?;
                        if let Some(sz) = size.filter(|&s| s > 0) {
                            if let Some(cb) = self.req.on_progress {
                                cb(Progress::MemberSize(sz));
                            }
                        }
                        log_cb(4, &format!("Unrar: Extracting  {display}"));
                        current_member = Member {
                            name: name.to_vec(),
                            meta,
                            ordinal: 0,
                            occurrence: 0,
                        };
                        current = Some(name.to_vec());
                    }
                    Ok(Some(ProgressiveEvent::PartialReady { member, .. })) => {
                        let file = drive
                            .session
                            .partial_file(&member)
                            .map_err(|e| Step::Fallback(format!("partial handle: {e:?}")))?;
                        self.show_live(&file, &current_member, log_cb);
                        self.handles.push((member, file, current_member.clone()));
                    }
                    Ok(Some(ProgressiveEvent::PartialAdopted {
                        member,
                        produced,
                        finished,
                        ..
                    })) => {
                        let file = drive
                            .session
                            .partial_file(&member)
                            .map_err(|e| Step::Fallback(format!("partial handle: {e:?}")))?;
                        log_cb(
                            3,
                            &format!(
                                "Unrar: resuming {} from its saved state ({produced} bytes{})",
                                String::from_utf8_lossy(&current_member.name),
                                if finished { ", finished" } else { "" }
                            ),
                        );
                        if file.remaining().map(|r| !r.is_empty()).unwrap_or(true) && finished {
                            self.adopted_holed.push(member.clone());
                        }
                        self.adopted.push(member.clone());
                        if let Some(cb) = self.req.on_progress {
                            cb(Progress::Adopted(produced));
                        }
                        self.show_live(&file, &current_member, log_cb);
                        self.handles.push((member, file, current_member.clone()));
                    }
                    Ok(Some(ProgressiveEvent::Hole(report))) => {
                        log_cb(
                            3,
                            &format!(
                                "Unrar: {} has a hole at {}..{} ({:?}); patched once its volume is repaired",
                                String::from_utf8_lossy(&report.name),
                                report.out.start,
                                report.out.end,
                                report.cause
                            ),
                        );
                        self.verified.retain(|k| k != &report.member);
                        if report.cause == zipfast::partial::HoleCause::DeclaredBad {
                            self.inline.declared.extend(report.packed.iter().map(|s| {
                                (report.member.clone(), s.volume, s.range.clone())
                            }));
                            // A stored part that failed its own check: its volume was handed
                            // out whole, so nothing repairs it unless it is held now. Refilling
                            // from the file as it is would write the same wrong bytes back.
                            hold_declared(
                                &report,
                                &self.damaged,
                                &self.saved,
                                self.plan,
                                &self.feed,
                                log_cb,
                            );
                        }
                        self.inline.pending.extend(
                            report
                                .packed
                                .iter()
                                .map(|s| (report.member.clone(), s.volume, s.range.clone())),
                        );
                        self.holes.push(report);
                    }
                    Ok(Some(ProgressiveEvent::BytesWritten { valid_bytes, .. })) => {
                        summary.bytes += valid_bytes;
                        self.written += valid_bytes;
                        if let Some(cb) = self.req.on_progress {
                            cb(Progress::Written(valid_bytes));
                        }
                    }
                    Ok(Some(ProgressiveEvent::MemberFinished {
                        outcome: zipfast::progressive::MemberOutcome::Refused { reason },
                        ..
                    })) => {
                        // zipfast wrote nothing for this member: an ordinary session extracts it.
                        return Err(Step::Fallback(format!(
                            "zipfast refused {}: {reason:?}",
                            current
                                .as_deref()
                                .map(String::from_utf8_lossy)
                                .unwrap_or("a member".into())
                        )));
                    }
                    // A directory entry: noted and made in the destination at publish, so the
                    // session goes on. Falling back here would throw away everything this run
                    // extracted (and patched inline) and extract the whole set again; scene
                    // releases end with one.
                    Ok(Some(ProgressiveEvent::MemberFinished {
                        outcome: zipfast::progressive::MemberOutcome::Directory { .. },
                        ..
                    })) => {
                        summary.dirs += 1;
                        if current.is_some() {
                            self.dirs.push(current_member.clone());
                        }
                        current = None;
                    }
                    Ok(Some(ProgressiveEvent::MemberFinished {
                        outcome:
                            zipfast::progressive::MemberOutcome::PersistentComplete {
                                member,
                                verdict: Verdict::Ok { .. },
                                ..
                            },
                        ..
                    })) => {
                        if !self.verified.contains(&member) {
                            self.verified.push(member);
                        }
                        summary.files += 1;
                        current = None;
                    }
                    Ok(Some(ProgressiveEvent::MemberFinished { .. })) => {
                        summary.files += 1;
                        current = None;
                    }
                    Ok(Some(ProgressiveEvent::SessionTerminated { failure, .. }))
                    | Err(failure) => {
                        terminated = Some((failure, current.clone()));
                        break;
                    }
                    Ok(Some(_)) => {}
                }
            }
        }
        drop(session);
        if let Some((failure, member)) = terminated {
            if !is_cancelled()
                && !matches!(failure.kind, FailureKind::Canceled)
                && !super::is_unsupported(&failure)
                && self.feed.lock().unwrap_or_else(|e| e.into_inner()).can_splice()
            {
                match self.splice_in_place(log_cb, is_cancelled)? {
                    SpliceInPlace::Spliced { already_finished } => {
                        if !already_finished {
                            summary.files += 1;
                        }
                        self.verify(log_cb, is_cancelled)?;
                        return Ok(summary);
                    }
                    SpliceInPlace::Fallback => {
                        return Err(Step::Fallback(SPLICE_FALLBACK.into()));
                    }
                    SpliceInPlace::NotSpliced => {
                        self.feed.lock().unwrap_or_else(|e| e.into_inner()).splice_placed(false);
                        if is_cancelled() {
                            self.control.cancel();
                            return Err(Step::Fail(Failure::Canceled));
                        }
                        let f = super::Failure::from_progressive(&failure);
                        log_cb(1, &super::unrar_error_line(&f, b""));
                        self.publish_intact(is_cancelled).map_err(Step::Fallback)?;
                        return Err(Step::Fail(f));
                    }
                }
            }
            return Err(self.stop(&failure, member.as_deref()));
        }
        // Volumes repaired since the last look: patch them now, before deciding to wait.
        refill_released(
            &mut self.inline,
            &mut self.handles,
            &self.damaged,
            self.plan,
            &self.feed,
            log_cb,
            self.req.on_progress,
            true,
        );
        // A resumed member that was mid-extraction may have been finished by this run: check
        // every adopted member for holes now. Holes this run reported do not name the volumes
        // of holes the earlier run reported, so an adopted member with any hole left is
        // refilled from every volume.
        for (key, file, _) in &self.handles {
            if self.adopted.contains(key)
                && !self.adopted_holed.contains(key)
                && file.remaining().map(|r| !r.is_empty()).unwrap_or(false)
            {
                self.adopted_holed.push(key.clone());
            }
        }
        if !self.holes.is_empty() || !self.adopted_holed.is_empty() {
            match self.refill(log_cb, is_cancelled) {
                Err(Step::GaveUp) => {
                    self.publish_intact(is_cancelled).map_err(Step::Fallback)?;
                    return Err(Step::Fail(Failure::Damaged(
                        "the damaged volumes were not repaired".into(),
                    )));
                }
                other => other?,
            }
        }
        self.verify(log_cb, is_cancelled)?;
        Ok(summary)
    }

    /// Unsupported members (compressed, folders, unknown size, encrypted headers) and anything
    /// else zipfast refuses go to the progressive path; cancellation and wrong passwords fail.
    fn stop(&self, e: &ProgressiveFailure, member: Option<&[u8]>) -> Step {
        match &e.kind {
            FailureKind::Canceled => Step::Fail(Failure::Canceled),
            // Password errors, like everything else zipfast refuses, go to the progressive path:
            // it reports them (the line the unpack parsers read) and places the members before
            // the encrypted one exactly as before.
            _ => Step::Fallback(format!(
                "{:?}{}",
                e.kind,
                member
                    .map(|m| format!(" in {}", String::from_utf8_lossy(m)))
                    .unwrap_or_default()
            )),
        }
    }

    /// Waits for the damaged volumes to be repaired in place (par2, or a twin's articles), then
    /// reads back only the bytes that are still holes in each member.
    /// A restart: the volumes the earlier run was handed damaged and that were not repaired
    /// before it stopped go back on hold with their lost ranges, so the refill waits for their
    /// repair instead of reading the damaged bytes.
    fn remember_pending_repair<F>(&mut self, log_cb: &mut F)
    where
        F: FnMut(i32, &str),
    {
        let saved = load_pending_repair(&self.plan.meta_root.join(PENDING_REPAIR), &self.plan.dir);
        if saved.is_empty() {
            return;
        }
        let mut feed = self.feed.lock().unwrap_or_else(|e| e.into_inner());
        let mut damaged = self.damaged.lock().unwrap_or_else(|e| e.into_inner());
        for (path, holes) in saved {
            let known = path
                .file_name()
                .is_some_and(|n| self.plan.names.iter().any(|v| v.as_os_str() == n));
            if !known || !path.is_file() {
                continue;
            }
            log_cb(
                3,
                &format!(
                    "Unrar: {} is still waiting for its repair (from before the restart)",
                    path.file_name().unwrap_or_default().to_string_lossy()
                ),
            );
            feed.remember_damaged(&path, holes.clone());
            damaged.insert(path, holes);
        }
    }

    fn refill<F>(
        &mut self,
        log_cb: &mut F,
        is_cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), Step>
    where
        F: FnMut(i32, &str),
    {
        if self.adopted_holed.is_empty() && self.inline.all_patched() {
            // Every hole was patched from its repaired volume while extracting: nothing to
            // wait for (verify still checks every member).
            log_cb(
                0,
                "Unrar: every hole was patched while extracting; nothing waits for a repair",
            );
            let mut damaged = self.damaged.lock().unwrap_or_else(|e| e.into_inner());
            damaged.clear();
            save_pending_repair(&self.plan.meta_root.join(PENDING_REPAIR), &damaged);
            return Ok(());
        }
        let mut damaged: Vec<String> = self
            .holes
            .iter()
            .map(|h| String::from_utf8_lossy(&h.name).into_owned())
            .collect();
        damaged.dedup();
        if damaged.is_empty() {
            // Only damage an earlier run saw (a restart): name its volumes instead.
            let mut names: Vec<String> = self
                .damaged
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .keys()
                .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                .collect();
            names.sort();
            damaged = names;
        }
        log_cb(
            0,
            &format!(
                "Unrar: extracted past damage in {}; waiting for the volumes to be repaired",
                damaged.join(", ")
            ),
        );
        if let Some(cb) = self.req.on_wait {
            cb(true);
        }
        let repaired = self
            .feed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .wait_repaired(is_cancelled);
        if repaired {
            // The holes are really gone now: a later fallback reads the repaired bytes.
            let mut damaged = self.damaged.lock().unwrap_or_else(|e| e.into_inner());
            damaged.clear();
            save_pending_repair(&self.plan.meta_root.join(PENDING_REPAIR), &damaged);
        }
        if let Some(cb) = self.req.on_wait {
            cb(false);
        }
        if !repaired {
            if !is_cancelled() && self.feed.lock().unwrap_or_else(|e| e.into_inner()).can_splice() {
                match self.splice_in_place(log_cb, is_cancelled)? {
                    SpliceInPlace::Spliced { .. } => return Ok(()),
                    SpliceInPlace::Fallback => return Err(Step::Fallback(SPLICE_FALLBACK.into())),
                    SpliceInPlace::NotSpliced => {
                        self.feed.lock().unwrap_or_else(|e| e.into_inner()).splice_placed(false);
                        if is_cancelled() {
                            self.control.cancel();
                            return Err(Step::Fail(Failure::Canceled));
                        }
                        return Err(Step::GaveUp);
                    }
                }
            }
            // Repair given up: the intact members are placed and the damage reported, as the
            // progressive path does (a fallback would not see the holes any more: the feed
            // forgets them when it gives up).
            return Err(if is_cancelled() {
                Step::Fail(Failure::Canceled)
            } else {
                Step::GaveUp
            });
        }
        // Slices live PAR found bad after the session stopped asking: what its repair rewrote in
        // the volumes of parts that failed their own check.
        let mut declared_volumes: Vec<u32> = self.inline.declared.iter().map(|(_, v, _)| *v).collect();
        declared_volumes.sort_unstable();
        declared_volumes.dedup();
        for v in declared_volumes {
            let Some(name) = self.plan.names.get(v as usize) else {
                continue;
            };
            let late = self
                .feed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .late_damage(&self.plan.dir.join(name));
            self.inline
                .slices
                .entry(v)
                .or_default()
                .extend(late.into_iter().map(|(off, l)| off..off + l));
        }
        let mut volumes: Vec<u32> = if self.adopted_holed.is_empty() {
            self.holes
                .iter()
                .flat_map(|h| h.packed.iter().map(|s| s.volume))
                .collect()
        } else {
            (0..self.plan.names.len() as u32).collect()
        };
        volumes.sort_unstable();
        volumes.dedup();
        // Volumes a hole of this run named must be on disk; the rest of an all-volumes refill
        // skips a volume that has no file (one rebuilt from a duplicate): a hole it was needed
        // for stays and verify sends the set to the progressive path.
        let required: Vec<u32> = self
            .holes
            .iter()
            .flat_map(|h| h.packed.iter().map(|s| s.volume))
            .collect();
        for (key, file, member) in self.handles.iter_mut() {
            let name = if self.holes.iter().any(|h| &h.member == key)
                || self.adopted_holed.contains(key)
            {
                String::from_utf8_lossy(&member.name).into_owned()
            } else {
                continue;
            };
            let mut refilled = 0u64;
            for &v in &volumes {
                let Some(name) = self.plan.names.get(v as usize) else {
                    continue;
                };
                let path = self.plan.dir.join(name);
                let opened = open_repaired(&self.feed, &path);
                if !required.contains(&v) && opened.is_none() {
                    continue;
                }
                let mut f = match opened {
                    Some(r) => r.map_err(|e| {
                        Step::Fallback(format!("repaired volume {}: {e}", path.display()))
                    })?,
                    None => {
                        return Err(Step::Fallback(format!(
                            "repaired volume {}: not on disk",
                            path.display()
                        )))
                    }
                };
                let len = f
                    .seek(std::io::SeekFrom::End(0))
                    .map_err(|e| Step::Fallback(format!("repaired volume {}: {e}", path.display())))?;
                if self.inline.declared.iter().any(|(k, hv, _)| k == key && *hv == v) {
                    let volume = name.to_string_lossy().into_owned();
                    let decl = refill_declared(
                        &mut self.inline,
                        key,
                        &member.name,
                        file,
                        v,
                        &volume,
                        &mut f,
                        log_cb,
                    );
                    refilled += decl;
                    if decl > 0 {
                        if let Some(cb) = self.req.on_progress {
                            cb(Progress::Written(decl));
                        }
                    }
                }
                // A limit or any other refusal here is zipfast's, not damage: the progressive
                // path extracts the repaired set again.
                let r = file.refill_from_packed(v, 0..len, &mut f).map_err(|e| {
                    Step::Fallback(format!("refilling from {}: {:?}", path.display(), e.kind))
                })?;
                let applied = r.applied.iter().map(|a| a.end - a.start).sum::<u64>();
                refilled += applied;
                if applied > 0 {
                    if let Some(cb) = self.req.on_progress {
                        cb(Progress::Written(applied));
                    }
                }
            }
            log_cb(
                0,
                &format!("Unrar: repaired {name} from the repaired volumes (holes refilled, {refilled} bytes read back)"),
            );
        }
        Ok(())
    }

    /// Every member must verify Ok against its archive checksums. A member whose bytes fail
    /// its check (a part, or the whole member) keeps its output: the volumes concerned become
    /// holes of it (`PartialFile::declare_hole`) and are held until repaired, then only those
    /// holes are read back and the member is verified again. Nothing is extracted twice.
    fn verify<F>(
        &mut self,
        log_cb: &mut F,
        is_cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), Step>
    where
        F: FnMut(i32, &str),
    {
        let mut bad: Vec<(usize, Option<u32>)> = Vec::new();
        for i in 0..self.handles.len() {
            if is_cancelled() {
                return Err(Step::Fail(Failure::Canceled));
            }
            let key = &self.handles[i].0;
            if self.verified.contains(key)
                && !self.holes.iter().any(|h| &h.member == key)
                && !self.adopted_holed.contains(key)
            {
                #[cfg(test)]
                {
                    self.verify_skips += 1;
                }
                continue;
            }
            #[cfg(test)]
            {
                self.verify_calls += 1;
            }
            match self.verify_one(i, is_cancelled)? {
                Ok(Verdict::Ok { .. }) => {
                    let key = self.handles[i].0.clone();
                    if !self.verified.contains(&key) {
                        self.verified.push(key);
                    }
                }
                Ok(Verdict::PartBad { volume, .. }) => bad.push((i, Some(volume))),
                Ok(Verdict::Bad { .. }) => bad.push((i, None)),
                // Holes left or no stored checksum: the progressive path decides and reports
                // exactly as before.
                Ok(other) => {
                    return Err(Step::Fallback(format!("verification: {other:?}")));
                }
                Err(e) => {
                    return Err(Step::Fallback(format!("verification: {:?}", e.kind)));
                }
            }
        }
        if bad.is_empty() {
            return Ok(());
        }
        if !self.req.password.is_empty() {
            // A keyed check that fails may be a wrong password: the progressive path tells
            // the two apart and reports them as before.
            return Err(Step::Fallback("verification: an encrypted member failed its check".into()));
        }
        let names: Vec<String> = bad
            .iter()
            .map(|(i, _)| String::from_utf8_lossy(&self.handles[*i].2.name).into_owned())
            .collect();
        if self.reverified {
            return Err(Step::Fail(Failure::Damaged(format!(
                "{} failed its checksum again after the repair",
                names.join(", ")
            ))));
        }
        self.reverified = true;
        // The volumes each bad member's output came from (the one of the failing part when it
        // is known), declared holes of that member: (handle, volume, packed spans). Without
        // the part (`Bad`) every volume is declared: the wait covers each volume the member
        // spans and the refill reads the member back whole, the cost of not knowing where.
        let mut declared: Vec<(usize, u32, Vec<(u64, u64)>)> = Vec::new();
        for (i, volume) in &bad {
            let volumes: Vec<u32> = match volume {
                Some(v) => vec![*v],
                None => (0..self.plan.names.len() as u32).collect(),
            };
            for v in volumes {
                let Some(name) = self.plan.names.get(v as usize) else {
                    continue;
                };
                let path = self.plan.dir.join(name);
                let len = match open_repaired(&self.feed, &path) {
                    Some(Ok(mut f)) => f.seek(std::io::SeekFrom::End(0)).unwrap_or(0),
                    _ => 0,
                };
                if len == 0 {
                    continue;
                }
                let (key, file, _) = &mut self.handles[*i];
                let reports = file.declare_hole(v, 0..len).map_err(|e| {
                    Step::Fallback(format!("declaring {} damaged: {:?}", path.display(), e.kind))
                })?;
                if reports.is_empty() {
                    continue;
                }
                self.verified.retain(|k| k != key);
                let spans: Vec<(u64, u64)> = reports
                    .iter()
                    .flat_map(|r| r.packed.iter())
                    .filter(|s| s.volume == v)
                    .map(|s| (s.range.start, s.range.end - s.range.start))
                    .collect();
                declared.push((*i, v, spans));
            }
        }
        let mut volumes: Vec<u32> = declared.iter().map(|(_, v, _)| *v).collect();
        volumes.sort_unstable();
        volumes.dedup();
        let mut held = !volumes.is_empty();
        for &v in &volumes {
            let path = self.plan.dir.join(&self.plan.names[v as usize]);
            let spans: Vec<(u64, u64)> = declared
                .iter()
                .filter(|(_, dv, _)| *dv == v)
                .flat_map(|(_, _, s)| s.iter().copied())
                .collect();
            held &= self
                .feed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .declare_damaged(&path, spans.clone());
            note_damaged(&self.damaged, &self.saved, self.plan, &path, &spans);
        }
        let volume_names: Vec<String> = volumes
            .iter()
            .map(|&v| self.plan.names[v as usize].to_string_lossy().into_owned())
            .collect();
        log_cb(
            2,
            &format!(
                "Unrar: {} failed its checksum (bad bytes in {}); kept as extracted, waiting for the repair to read back only those bytes",
                names.join(", "),
                volume_names.join(", ")
            ),
        );
        if !held {
            // Nothing here repairs the volumes: the intact members are placed and the damage
            // reported, as when a repair is given up.
            self.publish_intact(is_cancelled).map_err(Step::Fallback)?;
            return Err(Step::Fail(Failure::Damaged(format!(
                "{} failed its checksum",
                names.join(", ")
            ))));
        }
        if let Some(cb) = self.req.on_wait {
            cb(true);
        }
        let repaired = self
            .feed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .wait_repaired(is_cancelled);
        if let Some(cb) = self.req.on_wait {
            cb(false);
        }
        if !repaired {
            if is_cancelled() {
                return Err(Step::Fail(Failure::Canceled));
            }
            if self.feed.lock().unwrap_or_else(|e| e.into_inner()).can_splice() {
                match self.splice_in_place(log_cb, is_cancelled)? {
                    SpliceInPlace::Spliced { .. } => return self.verify(log_cb, is_cancelled),
                    SpliceInPlace::Fallback => return Err(Step::Fallback(SPLICE_FALLBACK.into())),
                    SpliceInPlace::NotSpliced => {
                        self.feed.lock().unwrap_or_else(|e| e.into_inner()).splice_placed(false);
                        if is_cancelled() {
                            self.control.cancel();
                            return Err(Step::Fail(Failure::Canceled));
                        }
                    }
                }
            }
            self.publish_intact(is_cancelled).map_err(Step::Fallback)?;
            return Err(Step::Fail(Failure::Damaged(
                "the damaged volumes were not repaired".into(),
            )));
        }
        {
            let mut damaged = self.damaged.lock().unwrap_or_else(|e| e.into_inner());
            damaged.clear();
            save_pending_repair(&self.plan.meta_root.join(PENDING_REPAIR), &damaged);
        }
        for (i, v, _) in &declared {
            let path = self.plan.dir.join(&self.plan.names[*v as usize]);
            let mut f = match open_repaired(&self.feed, &path) {
                Some(Ok(f)) => f,
                // As in `refill`: a refusal here is not damage; the progressive path extracts
                // the repaired set.
                Some(Err(e)) => {
                    return Err(Step::Fallback(format!(
                        "repaired volume {}: {e}",
                        path.display()
                    )))
                }
                None => {
                    return Err(Step::Fallback(format!(
                        "repaired volume {}: not on disk",
                        path.display()
                    )))
                }
            };
            let len = f.seek(std::io::SeekFrom::End(0)).map_err(|e| {
                Step::Fallback(format!("repaired volume {}: {e}", path.display()))
            })?;
            let (_, file, member) = &mut self.handles[*i];
            let filled = file.refill_from_packed(*v, 0..len, &mut f).map_err(|e| {
                Step::Fallback(format!("refilling from {}: {:?}", path.display(), e.kind))
            })?;
            let bytes: u64 = filled.applied.iter().map(|a| a.end - a.start).sum();
            log_cb(
                0,
                &format!(
                    "Unrar: repaired {} from repaired {} ({bytes} bytes read back)",
                    String::from_utf8_lossy(&member.name),
                    path.file_name().unwrap_or_default().to_string_lossy()
                ),
            );
        }
        self.verify(log_cb, is_cancelled)
    }

    fn splice_in_place<F>(
        &mut self,
        log_cb: &mut F,
        is_cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<SpliceInPlace, Step>
    where
        F: FnMut(i32, &str),
    {
        let mut candidates = Vec::new();
        for i in 0..self.handles.len() {
            let Ok(held) = self.handles[i].1.held_output() else {
                return Ok(SpliceInPlace::Fallback);
            };
            let missing = missing_ranges(&held.good, held.size);
            if !missing.is_empty() || !held.finished {
                candidates.push((i, held, missing));
            }
        }
        if candidates.is_empty() {
            return Ok(SpliceInPlace::Fallback);
        }
        if candidates.len() > 1 {
            return Ok(SpliceInPlace::NotSpliced);
        }
        let (idx, held, missing) = candidates.into_iter().next().unwrap();
        if missing.is_empty() {
            return Ok(SpliceInPlace::Fallback);
        }
        let missing_total: u64 = missing.iter().map(|&(_, l)| l).sum();
        let kept = held.size.saturating_sub(missing_total);
        if kept == 0 {
            return Ok(SpliceInPlace::NotSpliced);
        }
        let frontier = if held.finished {
            held.size
        } else {
            held.good.iter().map(|r| r.end).max().unwrap_or(0)
        };
        if frontier == 0 {
            return Ok(SpliceInPlace::NotSpliced);
        }
        let Ok(reader) = std::fs::File::open(&held.output_path) else {
            return Ok(SpliceInPlace::Fallback);
        };
        let (key, file, member) = self.handles.remove(idx);
        self.verified.retain(|k| k != &key);
        let splice_name = super::splice_file_name(&member.name);
        log_cb(
            2,
            &format!(
                "Unrar: keeping the {} bytes of {} extracted before the download died; asking another copy for the {} bytes missing{}",
                kept,
                String::from_utf8_lossy(&member.name),
                missing_total,
                if held.finished {
                    " (it was read to its end around its holes)"
                } else {
                    ""
                },
            ),
        );
        let partial_slot = Arc::new(Mutex::new(Some(file)));
        let keyed_failed = Arc::new(AtomicBool::new(false));
        let sink = crate::spliceio::PartialFileSink::new(
            partial_slot.clone(),
            reader,
            held.size,
            held.checks.as_ref().and_then(|c| c.crc32),
            held.checks.as_ref().and_then(|c| c.blake2sp),
            !held.finished,
            keyed_failed.clone(),
        );
        let control = self.control.clone();
        let mut splice_cancelled = || {
            if is_cancelled() {
                control.cancel();
                true
            } else {
                false
            }
        };
        let filled = self
            .feed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .splice_with(
                &splice_name,
                held.size,
                frontier,
                missing,
                None,
                Some(Arc::new(Mutex::new(Box::new(sink)))),
                &mut splice_cancelled,
            );
        let Some(file) = partial_slot.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            return Ok(SpliceInPlace::Fallback);
        };
        self.handles.insert(idx, (key, file, member));
        if filled {
            self.holes.clear();
            self.adopted_holed.clear();
            self.inline.pending.clear();
            self.inline.declared.clear();
            {
                let mut damaged = self.damaged.lock().unwrap_or_else(|e| e.into_inner());
                damaged.clear();
                save_pending_repair(&self.plan.meta_root.join(PENDING_REPAIR), &damaged);
            }
            self.spliced = true;
            return Ok(SpliceInPlace::Spliced {
                already_finished: held.finished,
            });
        }
        if keyed_failed.load(Ordering::Acquire) {
            return Ok(SpliceInPlace::Fallback);
        }
        Ok(SpliceInPlace::NotSpliced)
    }

    /// Polls member `i`'s verification to its verdict.
    fn verify_one(
        &mut self,
        i: usize,
        is_cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<zipfast::partial::PartialResult<Verdict>, Step> {
        let parker = Arc::new(Parker {
            thread: std::thread::current(),
            woken: AtomicBool::new(false),
        });
        let waker = Waker::from(parker.clone());
        let mut cx = Context::from_waker(&waker);
        let file = &mut self.handles[i].1;
        loop {
            if is_cancelled() {
                return Err(Step::Fail(Failure::Canceled));
            }
            parker.woken.store(false, Ordering::Release);
            match file.poll_verify(&mut cx) {
                Poll::Ready(r) => return Ok(r),
                Poll::Pending => {
                    if !parker.woken.load(Ordering::Acquire) {
                        std::thread::park_timeout(PARK_SLICE);
                    }
                }
            }
        }
    }

    /// The repair was given up: publishes the members that had no hole and verify (or have no
    /// checksum to verify against), as the progressive path places them; the rest is dropped
    /// with the state.
    fn publish_intact(&mut self, is_cancelled: &mut dyn FnMut() -> bool) -> Result<(), String> {
        let mut keep = std::collections::HashSet::new();
        for i in 0..self.handles.len() {
            let key = self.handles[i].0.clone();
            // A member whose holes were all patched from repaired volumes while extracting is
            // judged like any other below; one with a hole still pending is not intact.
            if self.inline.pending.iter().any(|(k, _, _)| *k == key) {
                continue;
            }
            let intact = if self.verified.contains(&key)
                && !self.holes.iter().any(|h| h.member == key)
                && !self.adopted_holed.contains(&key)
            {
                true
            } else {
                match self.verify_one(i, is_cancelled) {
                    Ok(Ok(Verdict::Ok { .. })) => true,
                    Ok(Ok(Verdict::Incomplete { holes, .. })) => holes.is_empty(),
                    _ => false,
                }
            };
            if intact {
                let m = &self.handles[i].2;
                if let Ok(rel) =
                    zipfast::path::sanitize(&String::from_utf8_lossy(&m.name), m.meta.windows_names)
                {
                    keep.insert(rel);
                }
            }
        }
        self.publish_where(Some(&keep))
    }

    /// Option StreamWhileUnpacking: links the member's partial file into the final folder so
    /// it can be played while it is written (`livelink`).
    fn show_live<F>(&self, file: &PartialFile, member: &Member, log_cb: &mut F)
    where
        F: FnMut(i32, &str),
    {
        // held_output() flushes the open commit group, so only call it for a registered folder.
        if !crate::livelink::shows(self.req.dest) {
            return;
        }
        let Ok(rel) = zipfast::path::sanitize(
            &String::from_utf8_lossy(&member.name),
            member.meta.windows_names,
        ) else {
            return;
        };
        let Ok(held) = file.held_output() else {
            return;
        };
        match crate::livelink::expose(self.req.dest, &rel, &held.output_path) {
            Some(Ok(line)) => log_cb(0, &line),
            Some(Err(line)) => log_cb(3, &line),
            None => {}
        }
    }

    /// Every member verified: moves the outputs from the stage into the destination (with the
    /// copy path's modes and folder modes) and drops the partial state.
    fn publish(&mut self) -> Result<(), String> {
        self.publish_where(None)
    }

    /// Publishes the stage's files (only those in `keep`, when given).
    fn publish_where(
        &mut self,
        keep: Option<&std::collections::HashSet<PathBuf>>,
    ) -> Result<(), String> {
        let members: Vec<Member> = self.handles.drain(..).map(|(_, _, m)| m).collect();
        self.anchors = None;
        let stage = self.plan.stage.clone();
        let mut published = Vec::new();
        let mut files = Vec::new();
        let mut staged_dirs = Vec::new();
        let mut stack = vec![stage.clone()];
        while let Some(d) = stack.pop() {
            let entries = std::fs::read_dir(&d).map_err(|e| format!("stage: {e}"))?;
            for e in entries.flatten() {
                let ty = e.file_type().map_err(|e| format!("stage: {e}"))?;
                if ty.is_dir() {
                    staged_dirs.push(e.path());
                    stack.push(e.path());
                } else if ty.is_file() {
                    files.push(e.path());
                }
            }
        }
        for from in files {
            let rel = from
                .strip_prefix(&stage)
                .map_err(|e| format!("stage: {e}"))?;
            if keep.is_some_and(|k| !k.contains(rel)) {
                continue;
            }
            let member = members.iter().find(|m| {
                zipfast::path::sanitize(&String::from_utf8_lossy(&m.name), m.meta.windows_names)
                    .is_ok_and(|r| r == rel)
            });
            set_copy_path_mode(&from, member.and_then(|m| m.meta.unix_mode));
            // Folders as the copy path makes them: never through a symlink, mode 0777 less the
            // umask.
            let to = match rel.parent().filter(|p| !p.as_os_str().is_empty()) {
                Some(parent_rel) => {
                    let dir =
                        crate::archive_native::create_dir_all_no_follow(self.req.dest, parent_rel)?;
                    dir.join(rel.file_name().unwrap_or_default())
                }
                None => self.req.dest.join(rel),
            };
            std::fs::rename(&from, &to).map_err(|e| format!("{}: {e}", to.display()))?;
            published.push(to);
        }
        // Synced off the job: recorded durably first, so the marker (removed with the roots
        // below) is never the only trace of unsynced output.
        if self.deferred {
            crate::deferred_sync::submit(self.req.dest, published);
        }
        // Directory entries, as the progressive path places them: the ones this run passed
        // with their stored mode, then their stored times once their children are in place.
        // An empty folder zipfast staged (one a resumed run passed before a restart) is made
        // too, so no folder is lost. Only for a whole set: a repair that was given up
        // publishes just its intact files and leaves no empty folders behind.
        let dirs = std::mem::take(&mut self.dirs);
        if keep.is_some() {
            self.plan.remove_roots();
            return Ok(());
        }
        let mut placed = Vec::new();
        for m in dirs {
            let dir = super::place_directory(self.req.dest, &m).map_err(|f| f.to_string())?;
            placed.retain(|(d, _): &(PathBuf, _)| *d != dir);
            placed.push((dir, m.meta.mtime));
        }
        for d in staged_dirs {
            if let Ok(rel) = d.strip_prefix(&stage) {
                crate::archive_native::create_dir_all_no_follow(self.req.dest, rel)?;
            }
        }
        super::set_directory_times(placed);
        self.plan.remove_roots();
        Ok(())
    }
}

/// The mode the copy path gives an output: a stored Unix mode with owner read/write kept,
/// otherwise 0666 less the umask. zipfast created the stage file at 0600 or applied the
/// stored mode as is; without the header (an undecoded name) 0600 means none was stored.
fn set_copy_path_mode(path: &Path, stored: Option<u32>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Ok(meta) = std::fs::metadata(path) else {
            return;
        };
        let current = meta.permissions().mode() & 0o777;
        let mode = match stored {
            Some(m) => (m & 0o777) | 0o600,
            None if current == 0o600 => 0o666 & !crate::lifecycle::active_umask() & 0o777,
            None => current | 0o600,
        };
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = (path, stored);
}

#[cfg(test)]
pub(super) fn set_id_for_test(req: &Request<'_>) -> String {
    hex(&binding_for(req).archive[..8])
}

#[cfg(test)]
pub(super) fn plant_state_for_test(req: &Request<'_>) {
    let root = req
        .dest
        .join(STATE_DIR)
        .join(hex(&binding_for(req).archive[..8]));
    std::fs::create_dir_all(root.join("state")).unwrap();
    std::fs::write(root.join("state").join("bundle"), b"x").unwrap();
}

#[cfg(test)]
#[test]
fn the_fallback_feed_passes_a_given_up_stand_in_through() {
    struct GaveUp;
    impl VolumeFeed for GaveUp {
        fn volume(&mut self, _path: &Path) -> VolumeView {
            VolumeView::Missing
        }
        fn stand_in_given_up(&self, path: &Path) -> bool {
            path == Path::new("x.part2.rar")
        }
    }
    // the copy path after a fallback must see the give-up too, or it waits for ever (r0028)
    let feed = RememberedHoles {
        inner: Box::new(GaveUp),
        holes: std::collections::HashMap::new(),
        repaired: false,
    };
    assert!(feed.stand_in_given_up(Path::new("x.part2.rar")));
    assert!(!feed.stand_in_given_up(Path::new("x.part3.rar")));
}

#[cfg(test)]
#[test]
fn the_fallback_feed_forgets_the_holes_of_a_volume_its_repair_completed() {
    struct Repaired;
    impl VolumeFeed for Repaired {
        fn volume(&mut self, _path: &Path) -> VolumeView {
            VolumeView::Ready { holes: Vec::new() }
        }
        fn released_repaired(&self, path: &Path) -> bool {
            path == Path::new("x.r05")
        }
    }
    // soak r0029: stream repair completed x.r05, then par2 failed for x.r06 and the holds were
    // given up; the copy path must read x.r05 whole and stop only at x.r06
    let hole = vec![(1000, 640_000)];
    let mut feed = RememberedHoles {
        inner: Box::new(Repaired),
        holes: [(PathBuf::from("x.r05"), hole.clone()), (PathBuf::from("x.r06"), hole.clone())]
            .into_iter()
            .collect(),
        repaired: false,
    };
    assert!(matches!(feed.volume(Path::new("x.r05")), VolumeView::Ready { holes } if holes.is_empty()));
    assert!(matches!(feed.volume(Path::new("x.r06")), VolumeView::Ready { holes } if holes == hole));
}

#[cfg(test)]
#[test]
fn coalesce_pending_merges_adjacent_holes_of_one_volume_and_member() {
    let binding = ArchiveBinding {
        job: [1; 16],
        archive: [2; 32],
    };
    let a = MemberKey::new(binding.clone(), 0, [3; 32]);
    let b = MemberKey::new(binding, 1, [4; 32]);
    let pending = vec![
        (a.clone(), 2, 200..300),
        (a.clone(), 1, 0..10),
        (a.clone(), 2, 100..200),
        (b.clone(), 2, 300..400),
        (a.clone(), 2, 250..260),
        (a.clone(), 2, 500..600),
        (b.clone(), 2, 400..450),
    ];
    assert_eq!(
        coalesce_pending(pending.clone(), 2, 150),
        vec![
            (a.clone(), 1, 0..10, false),
            (a.clone(), 2, 100..300, false),
            (a.clone(), 2, 500..600, false),
            (b.clone(), 2, 300..450, false),
        ]
    );
    // A wider window spans the gap between 100..300 and 500..600: one fill with good bytes.
    assert_eq!(
        coalesce_pending(pending, 2, 500),
        vec![
            (a.clone(), 1, 0..10, false),
            (a, 2, 100..600, true),
            (b, 2, 300..450, false),
        ]
    );
}
