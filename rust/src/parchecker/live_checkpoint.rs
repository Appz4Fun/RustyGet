//! Shutdown checkpoints of live PAR sessions (par-rs `StreamingParSession::checkpoint`).
//!
//! A daemon that stops cleanly writes each running session's state next to the queue
//! (`QueueDir/livepar-<id>.ckpt`): which slices were hashed and folded, the slots, and the
//! RAM-staged bytes of partial slices. When the restarted daemon starts that job's session
//! again it takes the checkpoint over before the first article (`restore_checkpoint`), so
//! nothing written before the restart is read back from disk. Without one (the daemon was
//! killed, or the checkpoint was refused) the session reads those bytes back once, and the
//! seeding and read-back lines say why.
use super::*;

/// Set once the shutdown checkpoints are written: a session forgotten after that (the
/// daemon's teardown) keeps its checkpoint file for the restart.
static CHECKPOINTS_WRITTEN: AtomicBool = AtomicBool::new(false);

/// The jobs whose checkpoint was written at this stop: only theirs outlive the session.
static CHECKPOINTED: LazyLock<Mutex<HashSet<i32>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

/// When the queue coordinator first started in this process: a target file older than it
/// was written before a restart.
static STARTED: Mutex<Option<std::time::SystemTime>> = Mutex::new(None);

const MAGIC: &[u8; 8] = b"RGLPCK02";

/// What a target file was on disk when the checkpoint was written. A restored session
/// trusts that the file still holds the bytes it hashed: the same file (device and inode),
/// not shorter. A job downloaded again deletes and recreates its files, and its checkpoint
/// is refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct DiskIdentity {
    dev: u64,
    ino: u64,
    len: u64,
}

fn disk_identity(path: &Path) -> Option<DiskIdentity> {
    let meta = std::fs::metadata(path)
        .ok()
        .filter(std::fs::Metadata::is_file)?;
    #[cfg(unix)]
    let (dev, ino) = {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino())
    };
    #[cfg(not(unix))]
    let (dev, ino) = (0, 0);
    Some(DiskIdentity {
        dev,
        ino,
        len: meta.len(),
    })
}

/// `(name, identity)` of every target file of the session present on disk, sorted by name.
fn target_identities(entry: &ActiveStreamingSession) -> Vec<(Vec<u8>, DiskIdentity)> {
    let mut out: Vec<(Vec<u8>, DiskIdentity)> = entry
        .target_names
        .values()
        .filter_map(|name| {
            let identity = disk_identity(&entry.base_dir.join(name))?;
            Some((name.as_os_str().as_encoded_bytes().to_vec(), identity))
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.0 == b.0);
    out
}

fn encode_identities(identities: &[(Vec<u8>, DiskIdentity)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(identities.len() as u32).to_le_bytes());
    for (name, id) in identities {
        out.extend_from_slice(&(name.len() as u32).to_le_bytes());
        out.extend_from_slice(name);
        for v in [id.dev, id.ino, id.len] {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    out
}

/// Splits the identities off the front of `data`; `None` if they are malformed.
fn decode_identities(data: &[u8]) -> Option<(Vec<(Vec<u8>, DiskIdentity)>, &[u8])> {
    fn take<'a>(data: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        if data.len() < n {
            return None;
        }
        let (head, tail) = data.split_at(n);
        *data = tail;
        Some(head)
    }
    fn u32_of(data: &mut &[u8]) -> Option<u32> {
        Some(u32::from_le_bytes(take(data, 4)?.try_into().ok()?))
    }
    fn u64_of(data: &mut &[u8]) -> Option<u64> {
        Some(u64::from_le_bytes(take(data, 8)?.try_into().ok()?))
    }
    let mut rest = data;
    let count = u32_of(&mut rest)? as usize;
    if count > 65536 {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let len = u32_of(&mut rest)? as usize;
        let name = take(&mut rest, len)?.to_vec();
        let identity = DiskIdentity {
            dev: u64_of(&mut rest)?,
            ino: u64_of(&mut rest)?,
            len: u64_of(&mut rest)?,
        };
        out.push((name, identity));
    }
    Some((out, rest))
}

#[cfg(test)]
std::thread_local! {
    static TEST_QUEUE_DIR: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn with_test_queue_dir<T>(dir: &Path, f: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_QUEUE_DIR.with(|slot| *slot.borrow_mut() = None);
        }
    }
    TEST_QUEUE_DIR.with(|slot| *slot.borrow_mut() = Some(dir.to_path_buf()));
    let _reset = Reset;
    f()
}

fn checkpoint_path(nzb_id: i32) -> Option<PathBuf> {
    #[cfg(test)]
    if let Some(dir) = TEST_QUEUE_DIR.with(|slot| slot.borrow().clone()) {
        return Some(dir.join(format!("livepar-{nzb_id}.ckpt")));
    }
    let opts = crate::options::active_options()?;
    let dir = opts.str_bytes(crate::options::OptStr::QueueDir);
    if dir.is_empty() {
        return None;
    }
    Some(crate::fsops::path(dir).join(format!("livepar-{nzb_id}.ckpt")))
}

/// The largest checkpoint read back: slots and staging come out of ParBuffer, so twice the
/// live pool plus metadata covers any this daemon wrote.
fn checkpoint_limit() -> u64 {
    effective_live_pool_bytes()
        .saturating_mul(2)
        .saturating_add(64 << 20)
}

fn write_checkpoint(
    path: &Path,
    nzb_id: i32,
    identities: &[u8],
    blob: &[u8],
) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("ckpt.tmp");
    let result = (|| {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(MAGIC)?;
        file.write_all(&nzb_id.to_le_bytes())?;
        file.write_all(identities)?;
        file.write_all(blob)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn read_checkpoint(path: &Path, nzb_id: i32) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let invalid = |m: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, m.to_owned());
    let file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    if !file.metadata()?.is_file() || len > checkpoint_limit() || len < 12 {
        return Err(invalid("not a checkpoint of a plausible size"));
    }
    let mut data = Vec::with_capacity(len as usize);
    file.take(len).read_to_end(&mut data)?;
    if data.len() as u64 != len {
        return Err(invalid("short read"));
    }
    if &data[..8] != MAGIC || data[8..12] != nzb_id.to_le_bytes() {
        return Err(invalid("not this job's checkpoint"));
    }
    data.drain(..12);
    Ok(data)
}

/// Whether job `nzb_id` has a shutdown checkpoint file on disk.
pub(crate) fn streaming_has_checkpoint(nzb_id: i32) -> bool {
    checkpoint_path(nzb_id).is_some_and(|path| path.is_file())
}

/// Whether any live session runs (the daemon's stop lets downloads end before the
/// checkpoints only then).
pub(crate) fn streaming_sessions_running() -> bool {
    !STREAMING_SESSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_empty()
}

fn checkpoint_one(nzb_id: i32, entry: &Arc<ActiveStreamingSession>) {
    if entry.session.is_cancelled() {
        return;
    }
    let Some(path) = checkpoint_path(nzb_id) else {
        return;
    };
    let result = with_live_entry(nzb_id, entry, |held| {
        drain_live_articles_locked(nzb_id, entry)?;
        let next = held.session.complete_waiting_slices()?;
        held.unpause(next.unpause.as_ref());
        held.session.checkpoint()
    })
    .and_then(|blob| {
        let identities = encode_identities(&target_identities(entry));
        write_checkpoint(&path, nzb_id, &identities, &blob)
            .map(|()| blob.len())
            .map_err(|source| RepairError::Io {
                context: format!("writing {}", path.display()),
                source,
            })
    });
    let message = match result {
        Ok(bytes) => {
            CHECKPOINTED
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(nzb_id);
            let status = entry.session.status();
            format!(
                "Live PAR (job {nzb_id}): checkpoint written for the restart ({} of {} slice(s) verified, {:.1} MB)",
                status.verified,
                status.total,
                bytes as f64 / (1024.0 * 1024.0)
            )
        }
        Err(error) => {
            let _ = std::fs::remove_file(&path);
            format!(
                "Live PAR (job {nzb_id}): no checkpoint for the restart ({error}): what it downloaded so far is read back once after it"
            )
        }
    };
    crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, message.as_bytes());
}

#[cfg(test)]
pub(crate) fn streaming_session_checkpoint_one_for_test(nzb_id: i32) {
    CHECKPOINTS_WRITTEN.store(true, Ordering::SeqCst);
    if let Some(entry) = active_streaming_session(nzb_id) {
        checkpoint_one(nzb_id, &entry);
    }
}

/// Writes the checkpoint of every running session (the daemon is stopping). Articles still
/// queued for a session are folded first, so the checkpoint holds every byte it was handed.
/// Each result is logged: a session without a checkpoint reads its bytes back after the
/// restart.
pub(crate) fn streaming_sessions_checkpoint_all() {
    CHECKPOINTS_WRITTEN.store(true, Ordering::SeqCst);
    let entries: Vec<(i32, Arc<ActiveStreamingSession>)> = STREAMING_SESSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(id, entry)| (*id, Arc::clone(entry)))
        .collect();
    for (nzb_id, entry) in entries {
        checkpoint_one(nzb_id, &entry);
    }
}

/// The queue coordinator runs again in this process (a reload): sessions forgotten from
/// now on remove their checkpoints again.
pub(crate) fn streaming_checkpoints_rearm() {
    STARTED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(std::time::SystemTime::now);
    CHECKPOINTED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    CHECKPOINTS_WRITTEN.store(false, Ordering::SeqCst);
}

/// Removes job `nzb_id`'s checkpoint (its session ended, or the job left the queue), unless
/// the daemon is stopping and wrote it for the restart.
pub(crate) fn forget_checkpoint(nzb_id: i32) {
    if CHECKPOINTS_WRITTEN.load(Ordering::SeqCst)
        && CHECKPOINTED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&nzb_id)
    {
        return;
    }
    streaming_checkpoint_discard(nzb_id);
}

/// Removes job `nzb_id`'s checkpoint whatever the daemon is doing: the job is downloaded
/// again, so nothing hashed before holds for its new files.
pub(crate) fn streaming_checkpoint_discard(nzb_id: i32) {
    CHECKPOINTED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&nzb_id);
    if let Some(path) = checkpoint_path(nzb_id) {
        let _ = std::fs::remove_file(path);
    }
}

/// The session restored from job `nzb_id`'s checkpoint is installed: from here on its state
/// is newer than the file.
pub(crate) fn streaming_checkpoint_consumed(nzb_id: i32) {
    if let Some(path) = checkpoint_path(nzb_id) {
        let _ = std::fs::remove_file(path);
    }
}

/// Whether some target file of the session was on disk before this process started its
/// queue: only then can bytes read back be blamed on a missing checkpoint.
fn written_before_start(entry: &ActiveStreamingSession) -> bool {
    let Some(started) = *STARTED.lock().unwrap_or_else(|e| e.into_inner()) else {
        return false;
    };
    entry.target_names.values().any(|name| {
        std::fs::metadata(entry.base_dir.join(name))
            .and_then(|m| m.modified())
            .is_ok_and(|modified| modified < started)
    })
}

impl PreparedLiveSession {
    /// Takes over job `nzb_id`'s shutdown checkpoint, if one was written, before the
    /// session is installed (so before its first article). A refused or unreadable file is
    /// removed; a restored one stays until the session is installed
    /// ([`streaming_checkpoint_consumed`]), so a start that fails after this finds it again.
    /// Without it, notes why bytes written before the restart will be read back.
    /// Returns whether the session was restored from it.
    pub fn resume_from_checkpoint(&self, nzb_id: i32) -> bool {
        let (restored, note) = resume(nzb_id, &self.entry);
        *self
            .entry
            .resume_note
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = note;
        restored
    }
}

/// `(restored, note)`: whether the session took the checkpoint over, and why not.
fn resume(nzb_id: i32, entry: &ActiveStreamingSession) -> (bool, Option<String>) {
    let mut restored = false;
    let note = resume_inner(nzb_id, entry, &mut restored);
    (restored, note)
}

fn resume_inner(
    nzb_id: i32,
    entry: &ActiveStreamingSession,
    restored: &mut bool,
) -> Option<String> {
    let path = checkpoint_path(nzb_id)?;
    let data = match read_checkpoint(&path, nzb_id) {
        Ok(data) => data,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return written_before_start(entry).then(|| {
                "no shutdown checkpoint (the daemon did not stop cleanly, or no session ran before it stopped)"
                    .to_owned()
            });
        }
        Err(error) => {
            let _ = std::fs::remove_file(&path);
            return Some(format!("shutdown checkpoint unreadable: {error}"));
        }
    };
    let Some((identities, blob)) = decode_identities(&data) else {
        let _ = std::fs::remove_file(&path);
        return Some("shutdown checkpoint unreadable: bad file list".to_owned());
    };
    // Recorded names are this set's target names (the same release, so the same names);
    // one that is not, or a file replaced or shortened, refuses the checkpoint.
    let changed = identities.iter().find(|(name, then)| {
        let target = entry
            .target_names
            .values()
            .find(|t| t.as_os_str().as_encoded_bytes() == name.as_slice());
        target
            .and_then(|t| disk_identity(&entry.base_dir.join(t)))
            .is_none_or(|now| now.dev != then.dev || now.ino != then.ino || now.len < then.len)
    });
    if let Some((name, _)) = changed {
        let _ = std::fs::remove_file(&path);
        return Some(format!(
            "shutdown checkpoint refused: {} was replaced or shortened since it was written (downloaded again?)",
            String::from_utf8_lossy(name)
        ));
    }
    match entry.session.restore_checkpoint(blob) {
        Ok(report) => {
            entry
                .metrics
                .restored_slices
                .store(report.verified_slices as u64, Ordering::Relaxed);
            let message = format!(
                "Live PAR (job {nzb_id}): resumed from its shutdown checkpoint: {} slice(s) verified before the restart are not read again ({} damaged, {} partial with {:.1} MB kept in RAM, {} slot(s) restored, {} dropped, {} back-filled from disk)",
                report.verified_slices,
                report.damaged_slices,
                report.partial_slices,
                report.staged_bytes as f64 / (1024.0 * 1024.0),
                report.slots_restored,
                report.slots_dropped,
                report.slots_needing_backfill,
            );
            crate::log::log_active_bytes(crate::queuesubsys_host::MK_DETAIL, message.as_bytes());
            *restored = true;
            None
        }
        Err(error) => {
            let _ = std::fs::remove_file(&path);
            Some(format!("shutdown checkpoint refused: {error}"))
        }
    }
}

impl ActiveStreamingSession {
    /// ` (<why>)` for the seeding and read-back lines when the session did not resume from
    /// a shutdown checkpoint; empty otherwise.
    pub(super) fn resume_reason(&self) -> String {
        self.resume_note
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map_or_else(String::new, |note| format!(" ({note})"))
    }

    /// par-rs has `[offset, offset + size)` of file `id` already: every slice it touches is
    /// verified (hashed and folded), or covers the part of it (bytes kept in RAM, as a
    /// partial slice resumed from the shutdown checkpoint holds them). A capture of it
    /// without its bytes has nothing to add, and handed over as committed it would make
    /// par-rs drop those RAM bytes and read the range back from the file.
    pub(super) fn range_known(&self, id: &FileId, offset: u64, size: u64) -> bool {
        let slice = self.session.slice_size().max(1);
        if size == 0 {
            return false;
        }
        let end = offset + size;
        let first = offset / slice;
        let last = (end - 1) / slice;
        (first..=last).all(|s| {
            let Ok(index) = usize::try_from(s) else {
                return false;
            };
            match self.session.slice_state(id, index) {
                Ok(SliceState::VerifiedGood) => true,
                Ok(SliceState::PartiallyArrived { covered }) => {
                    let lo = (offset.max(s * slice) - s * slice) as i64;
                    let hi = (end.min((s + 1) * slice) - s * slice) as i64;
                    par_rs::damage::range_covered(&covered, lo, hi)
                }
                _ => false,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_identities_round_trip_and_reject_truncation() {
        let ids = vec![
            (
                b"data0.bin".to_vec(),
                DiskIdentity {
                    dev: 1,
                    ino: 42,
                    len: 12 << 20,
                },
            ),
            (
                b"data1.bin".to_vec(),
                DiskIdentity {
                    dev: 1,
                    ino: 43,
                    len: 0,
                },
            ),
        ];
        let mut data = encode_identities(&ids);
        data.extend_from_slice(b"BLOB");
        let (back, rest) = decode_identities(&data).expect("decodes");
        assert!(back == ids);
        assert_eq!(rest, b"BLOB");
        for cut in 0..data.len() - 4 {
            assert!(decode_identities(&data[..cut]).is_none(), "cut at {cut}");
        }
    }

    #[test]
    fn a_recreated_file_has_another_identity() {
        let dir = std::env::temp_dir().join(format!("rg-ckpt-id-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("data0.bin");
        std::fs::write(&path, b"first download").unwrap();
        let then = disk_identity(&path).unwrap();
        // Downloading again deletes the file and writes it anew: another inode.
        let keep = dir.join("old");
        std::fs::rename(&path, &keep).unwrap();
        std::fs::write(&path, b"first download").unwrap();
        let now = disk_identity(&path).unwrap();
        assert!(now.ino != then.ino || now.dev != then.dev);
        assert!(disk_identity(&dir.join("missing")).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
