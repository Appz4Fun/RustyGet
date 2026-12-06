use super::*;

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "rg-deferred-sync-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        // Canonical: the worker compares paths by prefix.
        Self(p.canonicalize().unwrap())
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn block_under(dir: &Path) -> test_gate::Guard {
    test_gate::block(dir)
}

fn wait_not_pending(dir: &Path) {
    let until = Instant::now() + Duration::from_secs(20);
    while pending(dir) {
        assert!(
            Instant::now() < until,
            "sync of {} never finished",
            dir.display()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn file(path: &Path, bytes: &[u8]) -> PathBuf {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
    path.to_path_buf()
}

#[test]
fn archives_are_deleted_only_after_the_outputs_are_synced() {
    let tmp = TempDir::new();
    let job = tmp.path().join("job");
    let unpack = job.join("_unpack");
    let out = file(&unpack.join("movie.mkv"), b"video");
    let vol = file(&job.join("movie.part01.rar"), b"rar");
    let journal = tmp.path().join("queue").join(JOURNAL_DIR);
    let release = block_under(&unpack);

    submit_with_journal(&unpack, vec![out.clone()], Some(&journal));
    assert!(pending(&unpack));
    assert!(pending(&job), "the job folder covers its unpack folder");
    let records: Vec<_> = std::fs::read_dir(&journal).unwrap().flatten().collect();
    assert_eq!(
        records.len(),
        1,
        "one durable record while the sync is pending"
    );
    let record = read_record(&records[0].path()).unwrap();
    assert_eq!(record.files, vec![out.clone()]);

    // The cleanup moves the output on (the handle follows it) and hands the volume over.
    let moved = job.join("movie.mkv");
    std::fs::rename(&out, &moved).unwrap();
    assert_eq!(
        defer_deletes(&[&job, &unpack], vec![vol.clone()]),
        Deferral::Deferred
    );
    assert_eq!(
        read_record(&records[0].path()).unwrap().deletes,
        vec![vol.clone()]
    );
    std::thread::sleep(Duration::from_millis(50));
    assert!(vol.exists(), "volume deleted before the output was synced");

    drop(release);
    wait_not_pending(&job);
    assert!(!vol.exists(), "volume kept after the sync");
    assert!(moved.exists());
    assert_eq!(
        std::fs::read_dir(&journal).unwrap().count(),
        0,
        "record left"
    );
    // Nothing pending any more: the next cleanup deletes inline.
    assert_eq!(defer_deletes(&[&job], vec![vol]), Deferral::NotPending);
}

#[test]
fn the_move_stage_leaves_archives_waiting_for_their_deletion() {
    let tmp = TempDir::new();
    let inter = tmp.path().join("inter").join("job");
    let dest = tmp.path().join("dst").join("job");
    let unpack = inter.join("_unpack");
    let out = file(&inter.join("a.mkv"), b"a");
    let nfo = file(&inter.join("a.nfo"), b"n");
    let vol = file(&inter.join("a.rar"), b"r");
    let release = block_under(&inter);
    submit_with_journal(&unpack, vec![out], None);
    assert_eq!(
        defer_deletes(&[&inter, &unpack], vec![vol.clone()]),
        Deferral::Deferred
    );
    assert!(crate::cleanup::move_files(
        &inter,
        &dest,
        || false,
        |_, _| {},
        |_, _| {}
    ));
    // The output and the nfo moved on; the volume waits where it was, and so does its folder.
    assert!(dest.join("a.mkv").exists() && dest.join("a.nfo").exists());
    assert!(!nfo.exists());
    assert!(vol.exists(), "volume moved or deleted before the sync");
    assert!(
        !dest.join("a.rar").exists(),
        "volume carried into the final folder"
    );
    drop(release);
    wait_not_pending(&inter);
    assert!(!vol.exists());
    assert!(!inter.exists(), "intermediate folder left behind");
    assert!(dest.join("a.mkv").exists());
}

#[test]
fn without_the_deferral_files_are_synced_before_submit_returns() {
    TEST_ENABLED.with(|e| e.set(Some(false)));
    let tmp = TempDir::new();
    let out = file(&tmp.path().join("u").join("a.bin"), b"x");
    submit_with_journal(
        &tmp.path().join("u"),
        vec![out],
        Some(&tmp.path().join("j")),
    );
    TEST_ENABLED.with(|e| e.set(None));
    assert!(!pending(tmp.path()));
    assert!(
        !tmp.path().join("j").exists(),
        "no record for an inline sync"
    );
}

#[test]
fn a_restart_on_the_same_boot_syncs_and_finishes_the_deletions() {
    let tmp = TempDir::new();
    let job = tmp.path().join("job");
    let unpack = job.join("_unpack");
    let out = file(&job.join("movie.mkv"), b"video");
    let vol = file(&job.join("movie.rar"), b"rar");
    let journal = tmp.path().join(JOURNAL_DIR);
    // What a process killed mid-sync left: a record naming the output where it was published
    // (moved since) and the volume to delete.
    let batch = Batch {
        id: 0,
        key: unpack.clone(),
        files: vec![(unpack.join("movie.mkv"), None)],
        deletes: vec![vol.clone()],
        remove_dirs: Vec::new(),
        record: None,
    };
    let rec = journal.join("1-1-1.rec");
    TEST_BOOT_ID.with(|b| *b.borrow_mut() = Some("boot-a".into()));
    write_record(&rec, &batch).unwrap();
    std::fs::write(journal.join("2-2-2.tmp"), b"half").unwrap();
    recover_from(&journal, Some("boot-a"));
    TEST_BOOT_ID.with(|b| *b.borrow_mut() = None);
    wait_not_pending(&job);
    // The output was moved since its publish: Linux syncs the filesystem and finishes the
    // deletion; elsewhere nothing can vouch for the moved file, so the volume stays.
    assert_eq!(!vol.exists(), cfg!(target_os = "linux"));
    assert!(out.exists());
    // Elsewhere the failure holds the volume, across a restart too.
    let held = usize::from(!cfg!(target_os = "linux"));
    assert_eq!(std::fs::read_dir(&journal).unwrap().count(), held);
    assert_eq!(delete_pending(&vol), held == 1);
}

#[test]
fn a_restart_on_the_same_boot_finishes_the_deletions_of_files_still_in_place() {
    let tmp = TempDir::new();
    let job = tmp.path().join("job");
    let out = file(&job.join("movie.mkv"), b"video");
    let vol = file(&job.join("movie.rar"), b"rar");
    let journal = tmp.path().join(JOURNAL_DIR);
    let batch = Batch {
        id: 0,
        key: job.clone(),
        files: vec![(out.clone(), None)],
        deletes: vec![vol.clone()],
        remove_dirs: Vec::new(),
        record: None,
    };
    TEST_BOOT_ID.with(|b| *b.borrow_mut() = Some("boot-a".into()));
    write_record(&journal.join("1-1-1.rec"), &batch).unwrap();
    recover_from(&journal, Some("boot-a"));
    TEST_BOOT_ID.with(|b| *b.borrow_mut() = None);
    wait_not_pending(&job);
    assert!(!vol.exists(), "synced by its path, then deleted");
    assert!(out.exists());
    assert_eq!(std::fs::read_dir(&journal).unwrap().count(), 0);
}

#[test]
fn a_restart_of_the_machine_keeps_the_archives() {
    let tmp = TempDir::new();
    let job = tmp.path().join("job");
    let unpack = job.join("_unpack");
    let vol = file(&job.join("movie.rar"), b"rar");
    let journal = tmp.path().join(JOURNAL_DIR);
    // Published, cleanup not run yet: held for the cleanup.
    let waiting = Batch {
        id: 0,
        key: unpack.clone(),
        files: vec![(unpack.join("movie.mkv"), None)],
        deletes: Vec::new(),
        remove_dirs: Vec::new(),
        record: None,
    };
    // Another job whose cleanup already ran: nothing left to hold.
    let other = tmp.path().join("other");
    let other_vol = file(&other.join("show.rar"), b"rar");
    let cleaned = Batch {
        id: 0,
        key: other.clone(),
        files: vec![(other.join("show.mkv"), None)],
        deletes: vec![other_vol.clone()],
        remove_dirs: Vec::new(),
        record: None,
    };
    let rec = journal.join("1-1-1.rec");
    let cleaned_rec = journal.join("1-2-1.rec");
    TEST_BOOT_ID.with(|b| *b.borrow_mut() = Some("boot-a".into()));
    write_record(&rec, &waiting).unwrap();
    write_record(&cleaned_rec, &cleaned).unwrap();
    TEST_BOOT_ID.with(|b| *b.borrow_mut() = None);
    recover_from(&journal, Some("boot-b"));
    assert!(
        vol.exists() && other_vol.exists(),
        "nothing deleted after a machine restart"
    );
    // A record whose cleanup ran already keeps its volumes out of the later stages.
    assert!(cleaned_rec.exists());
    assert!(!pending(&other));
    assert!(delete_pending(&other_vol));
    assert!(rec.exists(), "record kept until the cleanup asks");
    // The restarted job's cleanup asks to delete the volumes: they are kept, and protected.
    assert_eq!(
        defer_deletes(&[&job, &unpack], vec![vol.clone()]),
        Deferral::Kept
    );
    assert!(vol.exists());
    assert!(delete_pending(&vol));
    assert_eq!(read_record(&rec).unwrap().deletes, vec![vol.clone()]);
    // A cleanup resumed without extracting again keeps them once more.
    assert_eq!(defer_deletes(&[&job], vec![vol.clone()]), Deferral::Kept);
    assert!(rec.exists());
    // "Post-process again" releases the hold; the cleanup of that unpack decides.
    assert!(has_holds(&job));
    release_holds(&job);
    assert!(!has_holds(&job));
    assert_eq!(
        defer_deletes(&[&job], vec![vol.clone()]),
        Deferral::NotPending
    );
    assert!(!rec.exists());
    assert!(!delete_pending(&vol));
}

#[test]
fn a_new_unpack_replaces_a_record_from_another_boot() {
    let tmp = TempDir::new();
    let job = tmp.path().join("job");
    let out = file(&job.join("movie.mkv"), b"video");
    let vol = file(&job.join("movie.rar"), b"rar");
    let journal = tmp.path().join(JOURNAL_DIR);
    let old = Batch {
        id: 0,
        key: job.clone(),
        files: vec![(out.clone(), None)],
        deletes: Vec::new(),
        remove_dirs: Vec::new(),
        record: None,
    };
    let rec = journal.join("1-1-1.rec");
    TEST_BOOT_ID.with(|b| *b.borrow_mut() = Some("boot-a".into()));
    write_record(&rec, &old).unwrap();
    TEST_BOOT_ID.with(|b| *b.borrow_mut() = None);
    recover_from(&journal, Some("boot-b"));
    assert!(rec.exists());
    // Extracted again into the same folder: its sync decides now.
    let release = block_under(&job);
    submit_with_journal(&job, vec![out.clone()], Some(&journal));
    assert!(!rec.exists(), "the old record was replaced");
    assert_eq!(
        defer_deletes(&[&job], vec![vol.clone()]),
        Deferral::Deferred
    );
    drop(release);
    wait_not_pending(&job);
    assert!(!vol.exists());
}

#[test]
fn records_round_trip_any_path_bytes() {
    use std::os::unix::ffi::OsStrExt;
    let tmp = TempDir::new();
    let odd = tmp
        .path()
        .join(std::ffi::OsStr::from_bytes(b"a\nb \xff.mkv"));
    let batch = Batch {
        id: 0,
        key: tmp.path().to_path_buf(),
        files: vec![(odd.clone(), None)],
        deletes: vec![odd.clone()],
        remove_dirs: vec![odd.clone()],
        record: None,
    };
    let rec = tmp.path().join("x.rec");
    write_record(&rec, &batch).unwrap();
    let r = read_record(&rec).unwrap();
    assert_eq!(r.key, tmp.path());
    assert_eq!(r.files, vec![odd.clone()]);
    assert_eq!(r.deletes, vec![odd.clone()]);
    assert_eq!(r.remove_dirs, vec![odd]);
    std::fs::write(&rec, b"garbage").unwrap();
    assert!(read_record(&rec).is_none());
}

#[test]
fn the_marker_tells_a_process_restart_from_a_machine_restart() {
    let tmp = TempDir::new();
    assert_eq!(marker_state(tmp.path()), MarkerState::Absent);
    TEST_BOOT_ID.with(|b| *b.borrow_mut() = Some("boot-a".into()));
    write_marker(tmp.path()).unwrap();
    assert_eq!(marker_state(tmp.path()), MarkerState::SameBoot);
    TEST_BOOT_ID.with(|b| *b.borrow_mut() = Some("boot-b".into()));
    assert_eq!(marker_state(tmp.path()), MarkerState::Untrusted);
    TEST_BOOT_ID.with(|b| *b.borrow_mut() = None);
    remove_marker(tmp.path());
    assert_eq!(marker_state(tmp.path()), MarkerState::Absent);
}

#[test]
fn this_machine_has_a_boot_id() {
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        let id = boot_id().expect("boot id");
        assert_eq!(
            boot_id().as_deref(),
            Some(id.as_str()),
            "stable within a boot"
        );
    }
}

#[test]
fn a_record_rewritten_during_the_sync_still_names_the_outputs() {
    let tmp = TempDir::new();
    let job = tmp.path().join("job");
    let out = file(&job.join("movie.mkv"), b"video");
    let vol = file(&job.join("movie.rar"), b"rar");
    let journal = tmp.path().join(JOURNAL_DIR);
    let release = block_under(&job);
    submit_with_journal(&job, vec![out.clone()], Some(&journal));
    // Wait until the worker holds the batch, then hand the deletions over.
    let until = Instant::now() + Duration::from_secs(20);
    while state().running.as_ref().is_none_or(|b| b.key != job) {
        assert!(Instant::now() < until, "worker never took the batch");
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(
        defer_deletes(&[&job], vec![vol.clone()]),
        Deferral::Deferred
    );
    let rec = std::fs::read_dir(&journal)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let record = read_record(&rec).unwrap();
    assert_eq!(
        record.files,
        vec![out.clone()],
        "outputs kept in the rewritten record"
    );
    assert_eq!(record.deletes, vec![vol.clone()]);
    drop(release);
    wait_not_pending(&job);
    assert!(!vol.exists());
}

#[test]
fn a_failed_sync_keeps_the_archives_of_the_later_cleanup() {
    let tmp = TempDir::new();
    let job = tmp.path().join("job");
    let out = file(&job.join("movie.mkv"), b"video");
    let vol = file(&job.join("movie.rar"), b"rar");
    let journal = tmp.path().join(JOURNAL_DIR);
    test_gate::fail(&job);
    submit_with_journal(&job, vec![out.clone()], Some(&journal));
    wait_not_pending(&job);
    // The sync failed before the cleanup: the cleanup keeps the volumes.
    assert_eq!(defer_deletes(&[&job], vec![vol.clone()]), Deferral::Kept);
    assert!(vol.exists());
    assert!(delete_pending(&vol), "kept out of the later stages");
    let rec = std::fs::read_dir(&journal)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let record = read_record(&rec).unwrap();
    assert_eq!(
        (record.boot.as_str(), record.deletes),
        (FAILED_BOOT, vec![vol.clone()])
    );
}

#[test]
fn a_restart_after_a_failed_sync_does_not_sync_again() {
    let tmp = TempDir::new();
    let job = tmp.path().join("job");
    let out = file(&job.join("movie.mkv"), b"video");
    let journal = tmp.path().join(JOURNAL_DIR);
    test_gate::fail(&job);
    submit_with_journal(&job, vec![out.clone()], Some(&journal));
    wait_not_pending(&job);
    let rec = std::fs::read_dir(&journal)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(read_record(&rec).unwrap().boot, FAILED_BOOT);
    // Forget it in memory, as a restart does, and recover on this boot: it is held.
    state().held.retain(|h| h.key != job);
    TEST_BOOT_ID.with(|b| *b.borrow_mut() = Some("boot-a".into()));
    recover_from(&journal, Some("boot-a"));
    TEST_BOOT_ID.with(|b| *b.borrow_mut() = None);
    assert!(!pending(&job), "not queued for another sync");
    assert_eq!(defer_deletes(&[&job], vec![]), Deferral::Kept);
}

#[test]
fn a_failed_set_keeps_the_archives_of_its_folder() {
    let tmp = TempDir::new();
    let job = tmp.path().join("job");
    let bad = file(&job.join("bad").join("a.mkv"), b"video a");
    let good = file(&job.join("b.mkv"), b"video b");
    let vol = file(&job.join("set.rar"), b"rar");
    let journal = tmp.path().join(JOURNAL_DIR);
    // Two sets of one job publish into the same folder; the first one's sync fails.
    test_gate::fail(&job.join("bad"));
    let release = block_under(&job);
    submit_with_journal(&job, vec![bad.clone()], Some(&journal));
    submit_with_journal(&job, vec![good.clone()], Some(&journal));
    // The cleanup comes while both are queued: the deletions go with the newest batch.
    assert_eq!(
        defer_deletes(&[&job], vec![vol.clone()]),
        Deferral::Deferred
    );
    drop(release);
    wait_not_pending(&job);
    assert!(
        vol.exists(),
        "a failed set keeps the folder's archive files"
    );
    assert!(
        delete_pending(&vol),
        "and keeps them out of the later stages"
    );
    assert_eq!(
        std::fs::read_dir(&journal).unwrap().count(),
        1,
        "one hold for the folder"
    );

    // The same, with the cleanup after the failure and a second set submitted in between.
    let job2 = tmp.path().join("job2");
    let bad2 = file(&job2.join("bad").join("a.mkv"), b"video a");
    let good2 = file(&job2.join("b.mkv"), b"video b");
    let vol2 = file(&job2.join("set.rar"), b"rar");
    test_gate::fail(&job2.join("bad"));
    submit_with_journal(&job2, vec![bad2], Some(&journal));
    wait_not_pending(&job2);
    submit_with_journal(&job2, vec![good2], Some(&journal));
    assert_eq!(defer_deletes(&[&job2], vec![vol2.clone()]), Deferral::Kept);
    wait_not_pending(&job2);
    assert!(vol2.exists());
}

#[test]
fn archives_a_failed_sync_kept_stay_out_of_the_move_and_its_folder() {
    let tmp = TempDir::new();
    let inter = tmp.path().join("inter").join("job");
    let out = file(&inter.join("movie.mkv"), b"video");
    let vol = file(&inter.join("movie.rar"), b"rar");
    test_gate::fail(&inter);
    let release = block_under(&inter);
    submit_with_journal(&inter, vec![out.clone()], None);
    assert_eq!(
        defer_deletes(&[&inter], vec![vol.clone()]),
        Deferral::Deferred
    );
    // The move stage skips the volume while the sync runs; then the sync fails.
    assert!(delete_pending(&vol));
    drop(release);
    wait_not_pending(&inter);
    assert!(vol.exists());
    assert!(delete_pending(&vol), "still left out of the move");
    assert!(defer_remove_dir(&inter), "its folder is not removed");
    // Handed over again without a release: still kept.
    assert_eq!(defer_deletes(&[&inter], vec![vol.clone()]), Deferral::Kept);
    // "Post-process again" releases it: the next cleanup decides afresh.
    release_holds(&inter);
    assert_eq!(
        defer_deletes(&[&inter], vec![vol.clone()]),
        Deferral::NotPending
    );
    assert!(!delete_pending(&vol));
}

#[test]
fn another_set_of_the_folder_does_not_release_a_record_from_another_boot() {
    let tmp = TempDir::new();
    let job = tmp.path().join("job");
    let a = file(&job.join("a.mkv"), b"video a");
    let b = file(&job.join("b.mkv"), b"video b");
    let vol = file(&job.join("a.rar"), b"rar");
    let journal = tmp.path().join(JOURNAL_DIR);
    let old = Batch {
        id: 0,
        key: job.clone(),
        files: vec![(a.clone(), None)],
        deletes: Vec::new(),
        remove_dirs: Vec::new(),
        record: None,
    };
    let rec = journal.join("1-1-1.rec");
    TEST_BOOT_ID.with(|x| *x.borrow_mut() = Some("boot-a".into()));
    write_record(&rec, &old).unwrap();
    TEST_BOOT_ID.with(|x| *x.borrow_mut() = None);
    recover_from(&journal, Some("boot-b"));
    // Set B is extracted again into the same folder; set A is not.
    let release = block_under(&job);
    submit_with_journal(&job, vec![b.clone()], Some(&journal));
    assert!(rec.exists(), "A's record is still held");
    assert_eq!(defer_deletes(&[&job], vec![vol.clone()]), Deferral::Kept);
    drop(release);
    wait_not_pending(&job);
    assert!(vol.exists());
}

#[test]
fn a_restart_replays_records_in_the_order_they_were_written() {
    let tmp = TempDir::new();
    let job = tmp.path().join("job");
    let a = file(&job.join("a").join("a.mkv"), b"video a");
    let b = file(&job.join("b.mkv"), b"video b");
    let vol = file(&job.join("set.rar"), b"rar");
    let journal = tmp.path().join(JOURNAL_DIR);
    let batch = |files: Vec<PathBuf>, deletes: Vec<PathBuf>| Batch {
        id: 0,
        key: job.clone(),
        files: files.into_iter().map(|p| (p, None)).collect(),
        deletes,
        remove_dirs: Vec::new(),
        record: None,
    };
    // The older batch's name sorts after the newer one's: only the creation time orders them.
    TEST_BOOT_ID.with(|x| *x.borrow_mut() = Some("boot-a".into()));
    write_record(&journal.join("9-1-100.rec"), &batch(vec![a], Vec::new())).unwrap();
    write_record(
        &journal.join("1-2-200.rec"),
        &batch(vec![b], vec![vol.clone()]),
    )
    .unwrap();
    test_gate::fail(&job.join("a"));
    recover_from(&journal, Some("boot-a"));
    TEST_BOOT_ID.with(|x| *x.borrow_mut() = None);
    wait_not_pending(&job);
    assert!(
        vol.exists(),
        "the older batch failed first and holds the folder"
    );
}

#[test]
fn a_stage_walk_that_cannot_read_a_folder_is_not_a_sync() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new();
    let stage = tmp.path().join("stage");
    file(&stage.join("sub").join("x.bin"), b"x");
    assert!(sync_tree(&stage));
    assert!(
        sync_tree(&tmp.path().join("none")),
        "no stage: nothing to sync"
    );
    let sub = stage.join("sub");
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o000)).unwrap();
    let unreadable = std::fs::read_dir(&sub).is_err();
    let ok = sync_tree(&stage);
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o755)).unwrap();
    if unreadable {
        assert!(!ok);
    }
}

#[test]
fn a_failed_inline_sync_keeps_its_record_as_a_hold() {
    let tmp = TempDir::new();
    let job = tmp.path().join("job");
    let gone = job.join("gone.mkv");
    let journal = tmp.path().join(JOURNAL_DIR);
    let rec = journal.join("1-1-1.rec");
    let batch = Batch {
        id: 0,
        key: job.clone(),
        files: vec![(gone.clone(), None)],
        deletes: Vec::new(),
        remove_dirs: Vec::new(),
        record: None,
    };
    write_record(&rec, &batch).unwrap();
    // The file cannot be opened: the inline sync fails.
    sync_now(&job, vec![(gone, None)], Some(rec.clone()));
    assert_eq!(read_record(&rec).unwrap().boot, FAILED_BOOT);
    assert_eq!(defer_deletes(&[&job], vec![]), Deferral::Kept);
}
