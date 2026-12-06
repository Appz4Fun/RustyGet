//! End-to-end Rust orchestration for post-processing controllers:
//! `ParChecker`, `UnpackController`, `DirectUnpack`, `MoveController`,
//! `CleanupController`, `RenameController`, and `PostRenamerController`.

use crate::queuesubsys_host::NzbRef;
use crate::queuesubsys_host::FileRef;
use crate::cstr;
use crate::parchecker::{
    is_processed_file, ParRepairEvents, ParResult, ParSegment, QuickInfo, RustParRepairer,
};
use crate::options::OptStr;
use crate::postrepair::NzbgetRsParSegment;
use crate::queuesubsys_host::QueueSubsysHost;
use crate::status::{
    DeleteStatus, DirectUnpackStatus, NzbParStatus, ParCheckerStatus, PostStage, UnpackStatus,
};
use std::collections::VecDeque;
use std::ffi::c_int;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub use crate::log::{MK_INFO, MK_WARNING, MK_ERROR, MK_DEBUG, MK_DETAIL};

pub const PAR_STAGE_LOADING_PARS: i32 = 0;
pub const PAR_STAGE_VERIFYING_SOURCES: i32 = 1;
pub const PAR_STAGE_REPAIRING: i32 = 2;
pub const PAR_STAGE_VERIFYING_REPAIRED: i32 = 3;

pub const PAR_SCAN_EXTENDED: i32 = 1;
pub const PAR_SCAN_FULL: i32 = 2;
pub const PAR_SCAN_DUPE: i32 = 3;

/// An extraction (unrar, 7-Zip, direct unpack) holds an unpack slot right now.
pub(crate) fn extraction_running() -> bool {
    crate::unpackslots::in_use() > 0
}

/// The unpack-slot class of download `n`'s direct unpack (`unpackslots::download_class`):
/// paused when the files other than par2 it still needs are all paused, every download is
/// paused for it, or its fleet holds it. The caller holds the queue lock.
pub(crate) fn direct_unpack_class(
    host: &QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    n: NzbRef,
) -> crate::unpackslots::Class {
    let ns = host.nzb_snap(n, false);
    let (mut data, mut paused) = (0, 0);
    for i in 0..host.nzb_file_len(n) {
        let f = host.file_snap(host.nzb_file_at(n, i));
        if f.deleted || f.par_file {
            continue;
        }
        data += 1;
        paused += usize::from(f.paused);
    }
    crate::unpackslots::download_class(
        data,
        paused,
        (opts.pause_download || opts.quota_reached) && !ns.force_priority,
        crate::fleethold::is_held(host, n),
    )
}

/// The message logged once when an extraction waits for an unpack slot.
fn slot_wait_message(in_use: usize, cap: usize) -> Vec<u8> {
    format!("Waiting for an unpack slot ({in_use} of {cap} in use, option UnpackSlots)").into_bytes()
}

/// Test hook: `RUSTYGET_TEST_EXTRACT_BOUNDARY_DELAY_MS` sleeps that long at each safe point of
/// a direct unpack, holding its unpack slot, as an extraction onto a slow disk does. The
/// slotpreemptpaused and slotfinishedlive scenarios set it; unset, it costs one load.
fn test_boundary_delay() {
    static DELAY_MS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    let ms = *DELAY_MS.get_or_init(|| {
        std::env::var("RUSTYGET_TEST_EXTRACT_BOUNDARY_DELAY_MS")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
    });
    if ms > 0 {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

/// Test hook: with `RUSTYGET_TEST_EXTRACT_AFTER_DOWNLOAD=1` each safe point of a direct
/// unpack waits (up to 120 s) until the download of `nzb_id` ended, so the extraction reads
/// every volume but the first only after the download: damage it finds of its own is found
/// after the end of the download. The liveparrarlatedeclare scenarios set it; unset, it costs
/// one load.
fn test_wait_download_end(nzb_id: i32) {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if !*ON.get_or_init(|| {
        std::env::var("RUSTYGET_TEST_EXTRACT_AFTER_DOWNLOAD").is_ok_and(|v| v.trim() == "1")
    }) {
        return;
    }
    let started = std::time::Instant::now();
    while !direct_unpack_download_finished(nzb_id) && started.elapsed() < Duration::from_secs(120) {
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[inline]
pub(crate) fn current_time_sec() -> i64 {
    // SAFETY: `libc::time(null)` is async-signal-safe and reads the wall clock.
    unsafe { libc::time(ptr::null_mut()) as i64 }
}

#[inline]
fn current_thread_key() -> usize {
    // SAFETY: `pthread_self` returns the calling POSIX thread identifier.
    unsafe { libc::pthread_self() as usize }
}

#[inline]
fn trunc_1023(mut v: Vec<u8>) -> Vec<u8> {
    if v.len() > 1023 {
        v.truncate(1023);
    }
    v
}

// ============================================================================
// 1. ParChecker (`daemon/postprocess/ParChecker.cpp`)
// ============================================================================

#[derive(Clone, Default)]
pub struct ParDupeSource {
    pub id: i32,
    pub used_blocks: i32,
    pub directory: Vec<u8>,
}

#[derive(Clone, Default)]
pub struct ParCheckerOptions {
    pub par_buffer_mb: i32,
    pub has_memory_monitor: bool,
    pub par_threads: i32,
    pub par_scan: i32,
    pub par_repair: bool,
    pub par_ignore_ext: Vec<u8>,
}

pub trait ParCheckerHooks {
    fn read_options(&self) -> ParCheckerOptions;
    /// Bytes of the par set's data files the download knows are lost (failed for good, less
    /// what a duplicate lent back; recovery volumes not counted): the batch verify folds the
    /// blocks they touch plus 2 syndromes as it reads.
    fn known_damaged_bytes(&self) -> u64 {
        0
    }
    fn is_stopped(&self) -> bool {
        false
    }
    fn request_more_pars(&self, block_needed: i32) -> (bool, i32);
    fn update_progress(&self) {}
    fn completed(&self) {}
    fn print_message(&self, _kind: i32, _msg: &[u8]) {}
    fn global_log(&self, _kind: i32, _msg: &[u8]) {}
    fn register_parred_file(&self, _filename: &[u8]) {}
    fn register_verified_file(&self, _filename: &[u8]) {}
    fn is_parred_file(&self, _filename: &[u8]) -> bool {
        false
    }
    fn find_file_quick_info(&self, _filename: &[u8]) -> Option<QuickInfo> {
        None
    }
    fn find_file_origname(&self, _filename: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn request_dupe_sources(&self) -> Vec<ParDupeSource> {
        Vec::new()
    }
    fn stat_dupe_sources(&self, _sources: &[ParDupeSource]) {}
    /// Par-repair rebuilt `repaired` slices with `available` recovery blocks at hand.
    fn note_repaired(&self, _repaired: u64, _available: u64) {}
    fn request_twin_index(&self) -> Vec<u8> {
        Vec::new()
    }
    fn request_twin_volumes(&self, _block_needed: i32) -> Vec<Vec<u8>> {
        Vec::new()
    }
}

#[derive(Default)]
struct ParCheckerMeta {
    info_name: Vec<u8>,
    dest_dir: Vec<u8>,
    nzb_name: Vec<u8>,
    par_filename: Vec<u8>,
    progress_label: Vec<u8>,
}

#[derive(Default)]
struct ParQueueState {
    queued_par_files: VecDeque<Vec<u8>>,
    changed: bool,
}

#[derive(Default)]
struct ParSignalState {
    processed_count: i32,
    files_to_repair: i32,
    extra_files: i32,
    verifying_extra_files: bool,
    has_damaged_files: bool,
    processed_files: Vec<Vec<u8>>,
    par_ignore_ext: Vec<u8>,
}

pub struct NzbgetRsParChecker {
    meta: Mutex<ParCheckerMeta>,
    queue: Mutex<ParQueueState>,
    signal: Mutex<ParSignalState>,
    cancel_token: Mutex<Option<Arc<AtomicBool>>>,
    verified_files: Mutex<Vec<Vec<u8>>>,
    err_msg: Mutex<Vec<u8>>,
    status: AtomicI32,
    stage: AtomicI32,
    file_progress: AtomicI32,
    stage_progress: AtomicI32,
    quick_files: AtomicI32,
    par_quick: AtomicBool,
    par_full: AtomicBool,
    force_repair: AtomicBool,
    block_size: AtomicI64,
    source_file_count: AtomicUsize,
}

impl Default for NzbgetRsParChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl NzbgetRsParChecker {
    pub fn new() -> Self {
        Self {
            meta: Mutex::new(ParCheckerMeta::default()),
            queue: Mutex::new(ParQueueState::default()),
            signal: Mutex::new(ParSignalState::default()),
            cancel_token: Mutex::new(None),
            verified_files: Mutex::new(Vec::new()),
            err_msg: Mutex::new(Vec::new()),
            status: AtomicI32::new(ParCheckerStatus::Failed.into()),
            stage: AtomicI32::new(PAR_STAGE_LOADING_PARS),
            file_progress: AtomicI32::new(0),
            stage_progress: AtomicI32::new(0),
            quick_files: AtomicI32::new(0),
            par_quick: AtomicBool::new(false),
            par_full: AtomicBool::new(false),
            force_repair: AtomicBool::new(false),
            block_size: AtomicI64::new(0),
            source_file_count: AtomicUsize::new(0),
        }
    }

    fn lock_meta(&self) -> std::sync::MutexGuard<'_, ParCheckerMeta> {
        self.meta.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_queue(&self) -> std::sync::MutexGuard<'_, ParQueueState> {
        self.queue.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_signal(&self) -> std::sync::MutexGuard<'_, ParSignalState> {
        self.signal.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_dest_dir(&self, v: Vec<u8>) {
        self.lock_meta().dest_dir = v;
    }
    pub fn dest_dir(&self) -> Vec<u8> {
        self.lock_meta().dest_dir.clone()
    }
    pub fn set_info_name(&self, v: Vec<u8>) {
        self.lock_meta().info_name = v;
    }
    pub fn info_name(&self) -> Vec<u8> {
        self.lock_meta().info_name.clone()
    }
    pub fn set_nzb_name(&self, v: Vec<u8>) {
        self.lock_meta().nzb_name = v;
    }
    pub fn nzb_name(&self) -> Vec<u8> {
        self.lock_meta().nzb_name.clone()
    }
    pub fn par_filename(&self) -> Vec<u8> {
        self.lock_meta().par_filename.clone()
    }
    pub fn progress_label(&self) -> Vec<u8> {
        self.lock_meta().progress_label.clone()
    }
    pub fn set_par_quick(&self, v: bool) {
        self.par_quick.store(v, Ordering::Release);
    }
    pub fn par_quick(&self) -> bool {
        self.par_quick.load(Ordering::Acquire)
    }
    pub fn set_force_repair(&self, v: bool) {
        self.force_repair.store(v, Ordering::Release);
    }
    pub fn set_par_full(&self, v: bool) {
        self.par_full.store(v, Ordering::Release);
    }
    pub fn par_full(&self) -> bool {
        self.par_full.load(Ordering::Acquire)
    }
    pub fn status(&self) -> ParCheckerStatus {
        ParCheckerStatus::from(self.status.load(Ordering::Acquire))
    }
    pub fn stage(&self) -> i32 {
        self.stage.load(Ordering::Acquire)
    }
    pub fn file_progress(&self) -> i32 {
        self.file_progress.load(Ordering::Acquire)
    }
    pub fn stage_progress(&self) -> i32 {
        self.stage_progress.load(Ordering::Acquire)
    }
    pub fn block_size(&self) -> i64 {
        self.block_size.load(Ordering::Acquire)
    }

    pub fn add_par_file(&self, par_filename: Vec<u8>) {
        let mut q = self.lock_queue();
        q.queued_par_files.push_back(par_filename);
        q.changed = true;
    }

    pub fn queue_changed(&self) {
        self.lock_queue().changed = true;
    }

    pub fn cancel(&self) {
        {
            let guard = self.cancel_token.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref tok) = *guard {
                tok.store(true, Ordering::Relaxed);
            }
        }
        self.queue_changed();
    }

    fn set_err_msg(&self, msg: Vec<u8>) {
        *self.err_msg.lock().unwrap_or_else(|e| e.into_inner()) = msg;
    }

    fn get_err_msg(&self) -> Vec<u8> {
        self.err_msg
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn cleanup(
        &self,
        repairer: &mut Option<RustParRepairer>,
        dupe_sources: &mut Vec<ParDupeSource>,
    ) {
        *self.cancel_token.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *repairer = None;
        self.block_size.store(0, Ordering::Release);
        self.source_file_count.store(0, Ordering::Release);
        self.lock_queue().queued_par_files.clear();
        self.lock_signal().processed_files.clear();
        dupe_sources.clear();
        self.set_err_msg(Vec::new());
        crate::memory_pressure::trim_heap();
    }

    pub fn execute(&self, hooks: &dyn ParCheckerHooks) {
        self.verified_files
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let mut st = self.run_par_check_all(hooks);
        self.status.store(st.into(), Ordering::Release);

        if st == ParCheckerStatus::RepairNotNeeded
            && self.par_quick()
            && self.force_repair.load(Ordering::Acquire)
            && !hooks.is_stopped()
        {
            let nzb_name = self.nzb_name();
            hooks.print_message(
                MK_INFO,
                &[b"Performing full par-check for ", nzb_name.as_slice()].concat(),
            );
            self.set_par_quick(false);
            self.verified_files
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            st = self.run_par_check_all(hooks);
            self.status.store(st.into(), Ordering::Release);
        }

        let vf = self
            .verified_files
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        for filename in &vf {
            hooks.register_verified_file(filename);
        }
        hooks.completed();
    }

    fn run_par_check_all(&self, hooks: &dyn ParCheckerHooks) -> ParCheckerStatus {
        let (dest_dir, nzb_name) = {
            let m = self.lock_meta();
            (m.dest_dir.clone(), m.nzb_name.clone())
        };
        let mut file_list: Vec<Vec<u8>> = Vec::new();
        if !crate::parparser::find_main_pars(crate::fsops::path(&dest_dir), true, |name| {
            file_list.push(name.to_vec());
        }) {
            hooks.print_message(
                MK_ERROR,
                &[
                    b"Could not start par-check for ",
                    nzb_name.as_slice(),
                    b". Could not find any par-files",
                ]
                .concat(),
            );
            return ParCheckerStatus::Failed;
        }

        let mut all_status = ParCheckerStatus::RepairNotNeeded;
        self.set_par_full(true);
        let sep = crate::paths::PATH_SEPARATOR;

        for par_filename in file_list {
            hooks.global_log(
                MK_DEBUG,
                &[b"Found par: ", par_filename.as_slice()].concat(),
            );

            if !hooks.is_stopped() {
                let path = [dest_dir.as_slice(), &[sep], par_filename.as_slice()].concat();
                let full_par_filename = crate::fsops::get_real_path(&path).unwrap_or(path);

                let probe = &par_filename[..par_filename.len().min(1023)];
                let base_len = crate::parparser::parse_par_filename(probe, true)
                    .map_or(0, |(l, _)| l.min(1023).min(par_filename.len()));
                let par_info_name =
                    trunc_1023([nzb_name.as_slice(), &[sep], &par_filename[..base_len]].concat());
                self.set_info_name(par_info_name);

                let status = self.run_par_check(full_par_filename, hooks);
                if all_status > status {
                    all_status = status;
                }
            }
        }

        all_status
    }

    fn run_par_check(
        &self,
        par_filename: Vec<u8>,
        hooks: &dyn ParCheckerHooks,
    ) -> ParCheckerStatus {
        let mut repairer: Option<RustParRepairer> = None;
        let mut dupe_sources: Vec<ParDupeSource> = Vec::new();
        let mut threads_to_use = 1i32;
        let mut mem_to_use = 16i32;

        self.cleanup(&mut repairer, &mut dupe_sources);

        let info_name = {
            let mut m = self.lock_meta();
            m.par_filename = par_filename.clone();
            m.progress_label = [b"Verifying ", m.info_name.as_slice()].concat();
            m.info_name.clone()
        };

        self.stage.store(PAR_STAGE_LOADING_PARS, Ordering::Release);
        {
            let mut sig = self.lock_signal();
            sig.processed_count = 0;
            sig.extra_files = 0;
            sig.verifying_extra_files = false;
            sig.has_damaged_files = false;
            sig.par_ignore_ext = hooks.read_options().par_ignore_ext;
        }
        self.quick_files.store(0, Ordering::Release);
        self.file_progress.store(0, Ordering::Release);
        self.stage_progress.store(0, Ordering::Release);

        hooks.print_message(MK_INFO, &[b"Verifying ", info_name.as_slice()].concat());
        hooks.global_log(MK_DEBUG, &[b"par: ", par_filename.as_slice()].concat());
        hooks.update_progress();

        let mut res = self.pre_process_par(
            &mut repairer,
            &mut dupe_sources,
            &mut threads_to_use,
            &mut mem_to_use,
            hooks,
        );
        if hooks.is_stopped() || res != ParResult::Success {
            self.cleanup(&mut repairer, &mut dupe_sources);
            return ParCheckerStatus::Failed;
        }

        let creator = repairer
            .as_ref()
            .map(RustParRepairer::creator)
            .unwrap_or_default();
        let creator_disp = if creator.is_empty() {
            "unknown"
        } else {
            creator.as_str()
        };
        hooks.global_log(
            MK_INFO,
            format!("Recovery files created by: {creator_disp}").as_bytes(),
        );

        self.stage
            .store(PAR_STAGE_VERIFYING_SOURCES, Ordering::Release);
        res = self.process_repairer(
            repairer.as_mut().expect("repairer initialized"),
            false,
            threads_to_use,
            mem_to_use,
            hooks,
        );

        if !self.par_quick() {
            let processed_snapshot = self.lock_signal().processed_files.clone();
            let refs: Vec<&[u8]> = processed_snapshot.iter().map(Vec::as_slice).collect();
            if repairer
                .as_ref()
                .expect("repairer initialized")
                .check_empty_files(&refs, &mut |msg| hooks.print_message(MK_WARNING, msg))
            {
                self.lock_signal().has_damaged_files = true;
            }
        }

        let opts = hooks.read_options();
        let mut added_splitted_fragments = false;
        if self.lock_signal().has_damaged_files
            && !hooks.is_stopped()
            && res == ParResult::RepairNotPossible
        {
            added_splitted_fragments = self
                .add_splitted_fragments(repairer.as_mut().expect("repairer initialized"), hooks);
            if added_splitted_fragments {
                res = self.process_repairer(
                    repairer.as_mut().expect("repairer initialized"),
                    false,
                    threads_to_use,
                    mem_to_use,
                    hooks,
                );
            }
        }

        if self.lock_signal().has_damaged_files
            && !hooks.is_stopped()
            && repairer
                .as_ref()
                .expect("repairer initialized")
                .missing_file_count()
                > 0
            && !(added_splitted_fragments && res == ParResult::RepairPossible)
            && (opts.par_scan == PAR_SCAN_EXTENDED || opts.par_scan == PAR_SCAN_DUPE)
        {
            let dest_dir = self.dest_dir();
            if self.add_extra_files(
                repairer.as_mut().expect("repairer initialized"),
                true,
                false,
                &dest_dir,
                hooks,
            ) {
                res = self.process_repairer(
                    repairer.as_mut().expect("repairer initialized"),
                    false,
                    threads_to_use,
                    mem_to_use,
                    hooks,
                );
            }
        }

        if self.lock_signal().has_damaged_files
            && !hooks.is_stopped()
            && res == ParResult::RepairNotPossible
        {
            res = self.process_more_pars(
                repairer.as_mut().expect("repairer initialized"),
                threads_to_use,
                mem_to_use,
                hooks,
            );
        }

        if self.lock_signal().has_damaged_files
            && !hooks.is_stopped()
            && res == ParResult::RepairNotPossible
            && opts.par_scan == PAR_SCAN_DUPE
        {
            if self.add_dupe_files(
                repairer.as_mut().expect("repairer initialized"),
                &mut dupe_sources,
                hooks,
            ) {
                res = self.process_repairer(
                    repairer.as_mut().expect("repairer initialized"),
                    false,
                    threads_to_use,
                    mem_to_use,
                    hooks,
                );
                if res == ParResult::RepairNotPossible && !hooks.is_stopped() {
                    res = self.process_more_pars(
                        repairer.as_mut().expect("repairer initialized"),
                        threads_to_use,
                        mem_to_use,
                        hooks,
                    );
                }
            }
        }

        if self.lock_signal().has_damaged_files
            && !hooks.is_stopped()
            && res == ParResult::RepairNotPossible
        {
            res = self.process_twin_set(
                &mut repairer,
                &mut dupe_sources,
                &mut threads_to_use,
                &mut mem_to_use,
                hooks,
            );
        }

        if hooks.is_stopped() {
            self.cleanup(&mut repairer, &mut dupe_sources);
            return ParCheckerStatus::Failed;
        }

        let mut status = ParCheckerStatus::Failed;
        let has_damaged = self.lock_signal().has_damaged_files;

        if res == ParResult::Success || !has_damaged {
            hooks.print_message(
                MK_INFO,
                &[b"Repair not needed for ", info_name.as_slice()].concat(),
            );
            status = ParCheckerStatus::RepairNotNeeded;
        } else if res == ParResult::RepairPossible {
            status = ParCheckerStatus::RepairPossible;
            if hooks.read_options().par_repair {
                hooks.print_message(MK_INFO, &[b"Repairing ", info_name.as_slice()].concat());
                self.lock_meta().progress_label = [b"Repairing ", info_name.as_slice()].concat();
                self.file_progress.store(0, Ordering::Release);
                self.stage_progress.store(0, Ordering::Release);
                {
                    let r = repairer.as_ref().expect("repairer initialized");
                    let mut sig = self.lock_signal();
                    sig.processed_count = 0;
                    sig.files_to_repair = (r.damaged_file_count() + r.missing_file_count()) as i32;
                }
                self.stage.store(PAR_STAGE_REPAIRING, Ordering::Release);
                hooks.update_progress();
                let mut to_repair;
                let mut available;
                loop {
                    {
                        let r = repairer.as_ref().expect("repairer initialized");
                        to_repair = r.missing_block_count() as u64;
                        available = r.recovery_block_count() as u64;
                    }
                    res = self.process_repairer(
                        repairer.as_mut().expect("repairer initialized"),
                        true,
                        threads_to_use,
                        mem_to_use,
                        hooks,
                    );
                    let after_drop = repairer
                        .as_ref()
                        .expect("repairer initialized")
                        .recovery_block_count() as u64;
                    // `load_par2_file` indexes RecvSlic headers lazily; if repair() dropped
                    // corrupt recovery slices below `to_repair`, fetch additional `.par2` volumes
                    // before declaring par-check failure.
                    if res == ParResult::RepairNotPossible
                        && !hooks.is_stopped()
                        && after_drop < to_repair
                    {
                        res = self.process_more_pars(
                            repairer.as_mut().expect("repairer initialized"),
                            threads_to_use,
                            mem_to_use,
                            hooks,
                        );
                        let after_more = repairer
                            .as_ref()
                            .expect("repairer initialized")
                            .recovery_block_count() as u64;
                        if res == ParResult::RepairPossible && after_more > after_drop {
                            self.lock_meta().progress_label =
                                [b"Repairing ", info_name.as_slice()].concat();
                            self.stage.store(PAR_STAGE_REPAIRING, Ordering::Release);
                            hooks.update_progress();
                            continue;
                        }
                    }
                    break;
                }
                if res == ParResult::Success {
                    hooks.print_message(
                        MK_INFO,
                        &[b"Successfully repaired ", info_name.as_slice()].concat(),
                    );
                    status = ParCheckerStatus::Repaired;
                    hooks.stat_dupe_sources(&dupe_sources);
                    hooks.note_repaired(to_repair, available);
                    repairer
                        .as_ref()
                        .expect("repairer initialized")
                        .delete_leftovers(&mut |msg| hooks.print_message(MK_INFO, msg));
                } else {
                    status = ParCheckerStatus::Failed;
                }
            } else {
                hooks.print_message(
                    MK_INFO,
                    &[b"Repair possible for ", info_name.as_slice()].concat(),
                );
            }
        }

        if hooks.is_stopped() {
            if self.stage() >= PAR_STAGE_REPAIRING {
                hooks.print_message(
                    MK_WARNING,
                    &[b"Repair cancelled for ", info_name.as_slice()].concat(),
                );
                self.set_err_msg(b"repair cancelled".to_vec());
                status = ParCheckerStatus::RepairPossible;
            } else {
                hooks.print_message(
                    MK_WARNING,
                    &[b"Par-check cancelled for ", info_name.as_slice()].concat(),
                );
                self.set_err_msg(b"par-check cancelled".to_vec());
                status = ParCheckerStatus::Failed;
            }
        } else if status == ParCheckerStatus::Failed {
            let mut err = self.get_err_msg();
            if err.is_empty() {
                err = res.message().as_bytes().to_vec();
                self.set_err_msg(err.clone());
            }
            let msg = [
                b"Repair failed for ",
                info_name.as_slice(),
                b": ",
                err.as_slice(),
                b". Recovery files created by: ",
                creator_disp.as_bytes(),
            ]
            .concat();
            hooks.print_message(MK_ERROR, &msg);
        }

        if let Some(ref r) = repairer {
            let set_ok =
                status == ParCheckerStatus::Repaired || status == ParCheckerStatus::RepairNotNeeded;
            let mut vf = self
                .verified_files
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            r.for_each_target_verification(set_ok, &mut |target_path, keep_verified| {
                vf.retain(|prev| prev.as_slice() != target_path);
                if keep_verified {
                    vf.push(target_path.to_vec());
                }
            });
        }

        self.cleanup(&mut repairer, &mut dupe_sources);
        status
    }

    fn pre_process_par(
        &self,
        repairer: &mut Option<RustParRepairer>,
        dupe_sources: &mut Vec<ParDupeSource>,
        threads_to_use: &mut i32,
        mem_to_use: &mut i32,
        hooks: &dyn ParCheckerHooks,
    ) -> ParResult {
        let mut res = ParResult::RepairFailed;
        let info_name = self.info_name();

        while !hooks.is_stopped() && res != ParResult::Success {
            self.cleanup(repairer, dupe_sources);

            let opts = hooks.read_options();
            self.lock_signal().par_ignore_ext = opts.par_ignore_ext.clone();
            let cpu_cores = crate::parchecker::batch_repair_threads(
                opts.par_threads,
                crate::sysmetrics::usable_cpu_count() as i32,
                crate::sysmetrics::physical_cpu_count() as i32,
                crate::parchecker::repair_shares_cpu(),
            );
            let monitor_mb = if opts.has_memory_monitor {
                crate::articledl::memory_monitor_effective_par_buffer_mb(opts.par_buffer_mb)
            } else {
                0
            };
            let (threads, mem) = crate::parchecker::calc_repairer_resources(
                0,
                cpu_cores,
                opts.has_memory_monitor,
                monitor_mb,
                opts.par_buffer_mb,
            );
            *threads_to_use = threads;
            *mem_to_use = mem;

            let dest_dir = self.dest_dir();
            // Temporary live-repair files an earlier daemon left (killed mid-admission).
            #[cfg(unix)]
            crate::parlive::remove_stale_repair_temps(crate::fsops::path(&dest_dir));
            let mut r = RustParRepairer::new(
                crate::fsops::path(&dest_dir).to_path_buf(),
                threads,
                mem,
                self.par_quick(),
                opts.par_scan == PAR_SCAN_FULL,
                opts.par_ignore_ext,
            );
            *self.cancel_token.lock().unwrap_or_else(|e| e.into_inner()) = Some(r.cancel_token());

            let par_fn = self.par_filename();
            let ev = CheckerEvents {
                checker: self,
                hooks,
            };
            res = r.preprocess(crate::fsops::path(&par_fn), Some(&ev));
            r.set_known_damage(crate::parchecker::known_damaged_blocks(
                hooks.known_damaged_bytes(),
                r.block_size() as u64,
            ));
            if let Some(error) = r.load_error.as_deref().filter(|_| res != ParResult::Success) {
                hooks.print_message(
                    MK_WARNING,
                    &[b"Par2 set of ", info_name.as_slice(), b" refused: ", error.as_bytes()].concat(),
                );
            }
            self.block_size.store(r.block_size(), Ordering::Release);
            self.source_file_count
                .store(r.source_files().len(), Ordering::Release);
            *repairer = Some(r);

            hooks.global_log(
                MK_DEBUG,
                format!("ParChecker: PreProcess-result={}", res.code()).as_bytes(),
            );

            if hooks.is_stopped() {
                hooks.print_message(
                    MK_ERROR,
                    &[b"Could not verify ", info_name.as_slice(), b": stopping"].concat(),
                );
                self.set_err_msg(b"par-check was stopped".to_vec());
                return ParResult::RepairFailed;
            }

            if res == ParResult::InvalidArgs {
                hooks.print_message(
                    MK_ERROR,
                    &[
                        b"Could not start par-check for ",
                        info_name.as_slice(),
                        b". Par-file: ",
                        par_fn.as_slice(),
                    ]
                    .concat(),
                );
                self.set_err_msg(b"Command line could not be parsed".to_vec());
                return res;
            }

            if res != ParResult::Success {
                hooks.print_message(
                    MK_WARNING,
                    &[
                        b"Could not verify ",
                        info_name.as_slice(),
                        b": par2-file could not be processed",
                    ]
                    .concat(),
                );
                hooks.print_message(
                    MK_INFO,
                    &[b"Requesting more par2-files for ", info_name.as_slice()].concat(),
                );
                if !self.load_main_par_bak(hooks) {
                    hooks.print_message(MK_WARNING, b"No more par2-files found");
                    break;
                }
            }
        }

        if res != ParResult::Success {
            hooks.print_message(
                MK_ERROR,
                &[
                    b"Could not verify ",
                    info_name.as_slice(),
                    b": par2-file could not be processed",
                ]
                .concat(),
            );
            self.set_err_msg(b"par2-file could not be processed".to_vec());
        }

        res
    }

    fn load_main_par_bak(&self, hooks: &dyn ParCheckerHooks) -> bool {
        while !hooks.is_stopped() {
            let has_more = {
                let mut q = self.lock_queue();
                let non_empty = !q.queued_par_files.is_empty();
                q.queued_par_files.clear();
                non_empty
            };
            if has_more {
                return true;
            }

            let (requested, _) = hooks.request_more_pars(1);
            if requested {
                self.lock_meta().progress_label = b"Awaiting additional par-files".to_vec();
                self.file_progress.store(0, Ordering::Release);
                hooks.update_progress();
            }

            let has_more = {
                let mut q = self.lock_queue();
                q.changed = false;
                !q.queued_par_files.is_empty()
            };

            if !requested && !has_more {
                return false;
            }

            if !has_more {
                let mut changed = false;
                while !changed && !hooks.is_stopped() {
                    changed = self.lock_queue().changed;
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        false
    }

    fn process_repairer(
        &self,
        repairer: &mut RustParRepairer,
        do_repair: bool,
        threads_to_use: i32,
        mem_to_use: i32,
        hooks: &dyn ParCheckerHooks,
    ) -> ParResult {
        if do_repair {
            let nzb_name = self.nzb_name();
            let prefix = format!(
                "Using {threads_to_use} thread(s) and {mem_to_use} MB to repair {} block(s) for ",
                repairer.missing_block_count()
            );
            hooks.print_message(MK_INFO, &[prefix.as_bytes(), nzb_name.as_slice()].concat());
        }
        self.source_file_count
            .store(repairer.source_files().len(), Ordering::Release);
        let ev = CheckerEvents {
            checker: self,
            hooks,
        };
        let res = repairer.process(do_repair, &ev);
        if let Some(line) = repairer.fold_report_line() {
            hooks.print_message(MK_DETAIL, line.as_bytes());
        }
        if !do_repair {
            let files = repairer.source_files();
            let quick = files.iter().filter(|file| file.quick_verified).count();
            hooks.print_message(MK_DETAIL, format!(
                "PAR verification metrics {{\"source_files\":{},\"quick_verified_files\":{},\"repair_needed\":{}}}",
                files.len(), quick, repairer.repairer.verify_result().repair_needed,
            ).as_bytes());
        }
        self.source_file_count
            .store(repairer.source_files().len(), Ordering::Release);
        hooks.global_log(
            MK_DEBUG,
            format!("ParChecker: Process-result={}", res.code()).as_bytes(),
        );
        res
    }

    fn verify_extra_files(
        &self,
        repairer: &mut RustParRepairer,
        extrafiles: &[Vec<u8>],
        is_split_fragment: bool,
        hooks: &dyn ParCheckerHooks,
    ) -> bool {
        let ev = CheckerEvents {
            checker: self,
            hooks,
        };
        let mut any_added = false;
        for extra in extrafiles {
            if repairer.verify_extra_file(crate::fsops::path(extra), is_split_fragment, &ev) {
                any_added = true;
            }
        }
        any_added
    }

    fn process_more_pars(
        &self,
        repairer: &mut RustParRepairer,
        threads_to_use: i32,
        mem_to_use: i32,
        hooks: &dyn ParCheckerHooks,
    ) -> ParResult {
        let mut res = ParResult::RepairNotPossible;
        let mut more_files_loaded = true;
        let info_name = self.info_name();

        while !hooks.is_stopped() && res == ParResult::RepairNotPossible {
            let missing_block_count =
                repairer.missing_block_count() as i32 - repairer.recovery_block_count() as i32;
            if missing_block_count <= 0 {
                return ParResult::RepairPossible;
            }

            if more_files_loaded {
                hooks.print_message(
                    MK_INFO,
                    &[
                        format!("Need more {missing_block_count} par-block(s) for ").as_bytes(),
                        info_name.as_slice(),
                    ]
                    .concat(),
                );
            }

            let mut has_more_pars = !self.lock_queue().queued_par_files.is_empty();
            if !has_more_pars {
                let (requested, block_found) = hooks.request_more_pars(missing_block_count);
                if requested {
                    self.lock_meta().progress_label = b"Awaiting additional par-files".to_vec();
                    self.file_progress.store(0, Ordering::Release);
                    hooks.update_progress();
                }

                has_more_pars = {
                    let mut q = self.lock_queue();
                    q.changed = false;
                    !q.queued_par_files.is_empty()
                };

                if !requested && !has_more_pars {
                    self.set_err_msg(
                        format!(
                            "not enough par-blocks, {missing_block_count} block(s) needed, but {block_found} block(s) available"
                        )
                        .into_bytes(),
                    );
                    break;
                }

                if !has_more_pars {
                    let mut changed = false;
                    while !changed && !hooks.is_stopped() {
                        changed = self.lock_queue().changed;
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
            }

            if hooks.is_stopped() {
                break;
            }

            let more_files: Vec<Vec<u8>> = {
                let mut q = self.lock_queue();
                q.queued_par_files.drain(..).collect()
            };

            let ev = CheckerEvents {
                checker: self,
                hooks,
            };
            for par_fn in &more_files {
                let loaded_ok =
                    repairer.load_extra_par2_file(crate::fsops::path(par_fn), Some(&ev));
                let base = &par_fn[crate::paths::base_file_name(par_fn)..];
                if loaded_ok {
                    hooks.print_message(
                        MK_INFO,
                        &[b"File ", base, b" successfully loaded for par-check"].concat(),
                    );
                } else {
                    hooks.print_message(
                        MK_INFO,
                        &[b"Could not load file ", base, b" for par-check"].concat(),
                    );
                }
            }

            more_files_loaded = !more_files.is_empty();
            if more_files_loaded {
                res = self.process_repairer(repairer, false, threads_to_use, mem_to_use, hooks);
            }
        }

        res
    }

    fn process_twin_set(
        &self,
        repairer: &mut Option<RustParRepairer>,
        dupe_sources: &mut Vec<ParDupeSource>,
        threads_to_use: &mut i32,
        mem_to_use: &mut i32,
        hooks: &dyn ParCheckerHooks,
    ) -> ParResult {
        let index = hooks.request_twin_index();
        if index.is_empty() || hooks.is_stopped() {
            return ParResult::RepairNotPossible;
        }

        let own_par_filename = self.par_filename();
        let own_err_msg = self.get_err_msg();
        self.lock_meta().par_filename = index;
        self.set_err_msg(Vec::new());

        let mut res =
            self.pre_process_par(repairer, dupe_sources, threads_to_use, mem_to_use, hooks);
        if res != ParResult::Success || hooks.is_stopped() {
            self.lock_meta().par_filename = own_par_filename;
            self.set_err_msg(own_err_msg);
            return ParResult::RepairNotPossible;
        }

        res = self.process_repairer(
            repairer.as_mut().expect("repairer initialized"),
            false,
            *threads_to_use,
            *mem_to_use,
            hooks,
        );
        if res == ParResult::RepairNotPossible && !hooks.is_stopped() {
            let r = repairer.as_ref().expect("repairer initialized");
            let block_needed =
                (r.missing_block_count() as i32 - r.recovery_block_count() as i32).max(1);
            let info_name = self.info_name();
            hooks.print_message(
                MK_INFO,
                &[
                    format!("Need {block_needed} par-block(s) of the twin's set for ").as_bytes(),
                    info_name.as_slice(),
                ]
                .concat(),
            );
            let volumes = hooks.request_twin_volumes(block_needed);
            let ev = CheckerEvents {
                checker: self,
                hooks,
            };
            let r_mut = repairer.as_mut().expect("repairer initialized");
            for volume in &volumes {
                if r_mut.load_extra_par2_file(crate::fsops::path(volume), Some(&ev)) {
                    let base = &volume[crate::paths::base_file_name(volume)..];
                    hooks.print_message(
                        MK_INFO,
                        &[b"File ", base, b" of the twin loaded for par-check"].concat(),
                    );
                }
            }
            if !volumes.is_empty() && !hooks.is_stopped() {
                res = self.process_repairer(
                    repairer.as_mut().expect("repairer initialized"),
                    false,
                    *threads_to_use,
                    *mem_to_use,
                    hooks,
                );
            }
        }

        if res == ParResult::RepairNotPossible {
            let msg = if own_err_msg.is_empty() {
                b"not enough par-blocks, the twin's included".to_vec()
            } else {
                [own_err_msg.as_slice(), b"; the twin's didn't do either"].concat()
            };
            self.set_err_msg(msg);
        }
        res
    }

    fn add_splitted_fragments(
        &self,
        repairer: &mut RustParRepairer,
        hooks: &dyn ParCheckerHooks,
    ) -> bool {
        let dest_dir = self.dest_dir();
        let processed_snapshot = self.lock_signal().processed_files.clone();
        let refs: Vec<&[u8]> = processed_snapshot.iter().map(Vec::as_slice).collect();

        let extrafiles = repairer.discover_splitted_fragments(
            &dest_dir,
            &refs,
            &mut |fname| hooks.is_parred_file(fname),
            &mut |curr| hooks.find_file_origname(curr),
            &mut |msg| hooks.global_log(MK_DETAIL, msg),
        );

        let mut fragments_added = false;
        if !extrafiles.is_empty() {
            {
                let mut sig = self.lock_signal();
                sig.extra_files += extrafiles.len() as i32;
                sig.verifying_extra_files = true;
            }
            let info_name = self.info_name();
            hooks.print_message(
                MK_INFO,
                &[
                    format!("Found {} splitted fragments for ", extrafiles.len()).as_bytes(),
                    info_name.as_slice(),
                ]
                .concat(),
            );
            fragments_added = self.verify_extra_files(repairer, &extrafiles, true, hooks);
            self.lock_signal().verifying_extra_files = false;
        }
        fragments_added
    }

    fn add_dupe_files(
        &self,
        repairer: &mut RustParRepairer,
        dupe_sources: &mut Vec<ParDupeSource>,
        hooks: &dyn ParCheckerHooks,
    ) -> bool {
        let par_fn = self.par_filename();
        let sep = crate::paths::PATH_SEPARATOR;
        let dir_len = par_fn
            .iter()
            .rposition(|&b| b == sep)
            .unwrap_or(par_fn.len())
            .min(1023);
        let directory = par_fn[..dir_len].to_vec();

        let mut added = self.add_extra_files(repairer, false, false, &directory, hooks);

        if repairer.missing_block_count() > 0 {
            *dupe_sources = hooks.request_dupe_sources();
            if !dupe_sources.is_empty() {
                let was_blocks_missing = repairer.missing_block_count();
                let mut total_extra_blocks_found = 0u32;
                for ds in dupe_sources.iter_mut() {
                    if repairer.missing_block_count() > 0
                        && crate::fsops::directory_exists(&ds.directory, &crate::fsops::posix_stat)
                    {
                        let was_missing2 = repairer.missing_block_count();
                        let one_added =
                            self.add_extra_files(repairer, false, true, &ds.directory, hooks);
                        added |= one_added;
                        let now_missing2 = repairer.missing_block_count();
                        ds.used_blocks += (was_missing2.wrapping_sub(now_missing2)) as i32;
                        total_extra_blocks_found = if now_missing2 < was_blocks_missing {
                            was_blocks_missing - now_missing2
                        } else {
                            0
                        };
                    }
                }

                if total_extra_blocks_found > 0 {
                    hooks.print_message(
                        MK_INFO,
                        format!("Found extra {total_extra_blocks_found} blocks in dupe sources")
                            .as_bytes(),
                    );
                } else {
                    hooks.print_message(MK_INFO, b"No extra blocks found in dupe sources");
                }
            }
        }

        added
    }

    fn add_extra_files(
        &self,
        repairer: &mut RustParRepairer,
        only_missing: bool,
        external_dir: bool,
        directory: &[u8],
        hooks: &dyn ParCheckerHooks,
    ) -> bool {
        let info_name = self.info_name();
        if external_dir {
            let base = &directory[crate::paths::base_file_name(directory)..];
            hooks.print_message(
                MK_INFO,
                &[
                    b"Performing dupe par-scan for ",
                    info_name.as_slice(),
                    b" in ",
                    base,
                ]
                .concat(),
            );
        } else {
            hooks.print_message(
                MK_INFO,
                &[b"Performing extra par-scan for ", info_name.as_slice()].concat(),
            );
        }

        let par_fn = self.par_filename();
        let processed_snapshot = self.lock_signal().processed_files.clone();
        let refs: Vec<&[u8]> = processed_snapshot.iter().map(Vec::as_slice).collect();
        let extrafiles = crate::parchecker::find_and_sort_extra_files(
            directory,
            external_dir,
            &par_fn,
            &refs,
            &mut |fname| hooks.is_parred_file(fname),
        );

        let mut files_added = false;
        if !extrafiles.is_empty() {
            {
                let mut sig = self.lock_signal();
                sig.extra_files += extrafiles.len() as i32;
                sig.verifying_extra_files = true;
            }

            let mut idx = 0usize;
            while !hooks.is_stopped() && idx < extrafiles.len() {
                let extra_file = &extrafiles[idx];
                idx += 1;

                let was_files_missing = repairer.missing_file_count();
                let was_blocks_missing = repairer.missing_block_count();

                self.verify_extra_files(repairer, std::slice::from_ref(extra_file), false, hooks);

                let now_files_missing = repairer.missing_file_count();
                let now_blocks_missing = repairer.missing_block_count();
                let file_added = was_files_missing > now_files_missing;
                let block_added = was_blocks_missing > now_blocks_missing;
                files_added = files_added || file_added || block_added;

                if file_added && !external_dir {
                    let base = &extra_file[crate::paths::base_file_name(extra_file)..];
                    hooks.print_message(MK_INFO, &[b"Found missing file ", base].concat());
                    hooks.register_parred_file(base);
                } else if block_added {
                    hooks.print_message(
                        MK_INFO,
                        format!(
                            "Found {} missing blocks",
                            was_blocks_missing - now_blocks_missing
                        )
                        .as_bytes(),
                    );
                }

                if only_missing && now_files_missing == 0 {
                    hooks.print_message(MK_INFO, b"All missing files found, aborting par-scan");
                    break;
                }
                if !only_missing && now_blocks_missing == 0 {
                    hooks.print_message(MK_INFO, b"All missing blocks found, aborting par-scan");
                    break;
                }
            }

            self.lock_signal().verifying_extra_files = false;
        }

        files_added
    }

    fn signal_filename(&self, name: &[u8], hooks: &dyn ParCheckerHooks) {
        let mut sig = self.lock_signal();
        let mut stage = self.stage();
        if stage == PAR_STAGE_REPAIRING {
            stage = PAR_STAGE_VERIFYING_REPAIRED;
            self.stage.store(stage, Ordering::Release);
        }

        let stage_msg: &[u8] = match stage {
            PAR_STAGE_LOADING_PARS => b"Loading file",
            PAR_STAGE_VERIFYING_SOURCES => b"Verifying file",
            PAR_STAGE_REPAIRING => b"Repairing file",
            PAR_STAGE_VERIFYING_REPAIRED => b"Verifying repaired file",
            _ => b"Verifying file",
        };
        if !(stage == PAR_STAGE_VERIFYING_REPAIRED && self.par_quick()) {
            hooks.print_message(MK_INFO, &[stage_msg, b" ", name].concat());
        }

        self.lock_meta().progress_label = [stage_msg, b" ", name].concat();

        if stage == PAR_STAGE_LOADING_PARS || stage == PAR_STAGE_VERIFYING_SOURCES {
            sig.processed_files.push(name.to_vec());
        }
        self.file_progress.store(0, Ordering::Release);
        drop(sig);
        hooks.update_progress();
    }

    fn signal_progress(&self, progress: i32, hooks: &dyn ParCheckerHooks) {
        let sig = self.lock_signal();
        self.file_progress.store(progress, Ordering::Release);
        let stage = self.stage();

        let raw_stage_progress = if stage == PAR_STAGE_REPAIRING {
            progress
        } else {
            let mut processed_files = sig.processed_count;
            let mut total_files = if stage == PAR_STAGE_VERIFYING_REPAIRED {
                sig.files_to_repair
            } else {
                let mut tf =
                    self.source_file_count.load(Ordering::Acquire) as i32 + sig.extra_files;
                if sig.extra_files > 0 {
                    let qf = self.quick_files.load(Ordering::Acquire);
                    tf -= qf;
                    processed_files -= qf;
                }
                tf
            };
            if total_files > 0 {
                let numer = if progress < 1000 {
                    processed_files * 1000 + progress
                } else {
                    processed_files * 1000
                };
                numer / total_files
            } else {
                total_files = 0;
                total_files
            }
        };
        let clamped = raw_stage_progress.clamp(0, 1000);
        self.stage_progress.store(clamped, Ordering::Release);
        drop(sig);
        hooks.global_log(
            MK_DEBUG,
            format!("Current-progress: {progress}, Total-progress: {clamped}").as_bytes(),
        );
        hooks.update_progress();
    }

    fn signal_done(
        &self,
        file_name: &[u8],
        available: i32,
        total: i32,
        file_exists: bool,
        hooks: &dyn ParCheckerHooks,
    ) {
        let mut sig = self.lock_signal();
        sig.processed_count += 1;

        if self.stage() == PAR_STAGE_VERIFYING_SOURCES
            && available < total
            && !sig.verifying_extra_files
        {
            let ignore = crate::util::match_file_ext_locale(file_name, &sig.par_ignore_ext, b",;");
            sig.has_damaged_files = sig.has_damaged_files || !ignore;
            let suffix: &[u8] = if ignore { b" (ignored)" } else { b"" };
            let msg = if file_exists {
                [
                    b"File ",
                    file_name,
                    format!(
                        " has {} bad block(s) of total {total} block(s)",
                        total - available
                    )
                    .as_bytes(),
                    suffix,
                ]
                .concat()
            } else {
                [
                    b"File ",
                    file_name,
                    format!(" with {total} block(s) is missing").as_bytes(),
                    suffix,
                ]
                .concat()
            };
            hooks.print_message(MK_WARNING, &msg);

            let refs: Vec<&[u8]> = sig.processed_files.iter().map(Vec::as_slice).collect();
            if !is_processed_file(file_name, &refs) {
                sig.processed_files.push(file_name.to_vec());
            }
        }
    }
}

struct CheckerEvents<'a> {
    checker: &'a NzbgetRsParChecker,
    hooks: &'a dyn ParCheckerHooks,
}

impl ParRepairEvents for CheckerEvents<'_> {
    fn on_filename(&self, name: &[u8]) {
        self.checker.signal_filename(name, self.hooks);
    }

    fn on_progress(&self, progress: i32) {
        self.checker.signal_progress(progress, self.hooks);
    }

    fn on_done(&self, name: &[u8], available: i32, total: i32, target_exists: bool) {
        self.checker
            .signal_done(name, available, total, target_exists, self.hooks);
    }

    fn on_quick_verify(&self, name: &[u8]) -> Option<QuickInfo> {
        self.hooks.find_file_quick_info(name)
    }

    fn on_quick_verified_inc(&self) {
        self.checker.quick_files.fetch_add(1, Ordering::AcqRel);
        self.checker.set_par_full(false);
    }
}

pub(crate) fn quick_info_from_status(
    status: i32,
    crc: u32,
    raw_segs: &[NzbgetRsParSegment],
) -> Option<QuickInfo> {
    match status {
        1 => Some(QuickInfo::Success { crc }),
        2 => {
            let segments = raw_segs
                .iter()
                .filter(|s| s.offset >= 0 && s.size >= 0)
                .map(|s| ParSegment {
                    success: s.success != 0,
                    offset: s.offset,
                    size: s.size as i64,
                    crc: s.crc,
                })
                .collect();
            Some(QuickInfo::Partial { segments })
        }
        3 => Some(QuickInfo::Failure),
        _ => None,
    }
}

// ============================================================================
// 2. UnpackController (`daemon/postprocess/UnpackController.cpp`)
// ============================================================================

#[derive(Default)]
struct UnpackRunState {
    /// "Waiting for an unpack slot" was logged for this job.
    slot_wait_told: bool,
    /// The download's id.
    nzb_id: i32,
    name: Vec<u8>,
    info_name: Vec<u8>,
    info_name_up: Vec<u8>,
    dest_dir: Vec<u8>,
    final_dir: Vec<u8>,
    unpack_dir: Vec<u8>,
    password: Vec<u8>,
    unpack_pass_file: Vec<u8>,
    unpack_ignore_ext: Vec<u8>,
    inter_dir_opt: Vec<u8>,
    downloaded_files: Vec<Vec<u8>>,
    extracted_archives: Vec<Vec<u8>>,
    joined_files: Vec<Vec<u8>>,
    log_prefix: Option<&'static [u8]>,
    is_seven_zip: bool,
    inter_dir: bool,
    all_ok_received: bool,
    has_par_files: bool,
    has_rar_files: bool,
    has_not_unpacked_rar_files: bool,
    has_renamed_archive_files: bool,
    has_seven_zip_files: bool,
    has_seven_zip_multi_files: bool,
    has_splitted_files: bool,
    unpack_ok: bool,
    unpack_start_error: bool,
    unpack_space_error: bool,
    /// An unpack limit was breached (`unpacklimits`): a par repair cannot help.
    unpack_limit_error: bool,
    /// The job's unpack limits, shared by every unpack pass.
    unpack_guard: Option<crate::unpacklimits::SharedGuard>,
    unpack_decrypt_error: bool,
    unpack_password_error: bool,
    cleaned_up_disk: bool,
    auto_terminated: bool,
    final_dir_created: bool,
    unpack_dir_created: bool,
    pass_list_tried: bool,
    unpack_tried: bool,
    par_repaired: bool,
    prev_pass_list_tried: bool,
    last_unpack_status: UnpackStatus,
    direct_unpack_status: DirectUnpackStatus,
    /// Volumes of a 7z, ZIP or split-file set direct unpack extracted live are in the folder.
    has_live_extracted: bool,
    par_status: NzbParStatus,
    par_rename_status: i32,
    use_temp_unpack_dir: bool,
    unpack_cleanup_disk: bool,
    write_buffer_kb: i32,
    par_rename_opt: bool,
    umask: u32,
    parcheck_enabled: bool,
}

/// A post job together with the queue host it reports to.
#[cfg(unix)]
#[derive(Clone, Copy)]
pub(crate) struct JobQueue<'a> {
    job: &'a NzbgetRsPostJob,
    pub(crate) host: &'a crate::queuesubsys_host::QueueSubsysHost,
}

/// The address of a post job, for stopping it from a helper thread.
#[cfg(unix)]
pub(crate) struct JobStopHandle(usize);

#[cfg(unix)]
impl JobStopHandle {
    /// Stops a stream-repair job for an inactivity timeout without setting external stop.
    ///
    /// # Safety
    /// The job must still be alive.
    pub(crate) unsafe fn stop_timeout(&self) {
        let Some(host) = crate::ffi::queue_host() else {
            return;
        };
        let job = unsafe { &*(self.0 as *const NzbgetRsPostJob) };
        job.stop_for_timeout(&host);
    }
}

#[cfg(unix)]
impl JobQueue<'_> {
    pub(crate) fn post_ptr(self) -> crate::queuesubsys_host::PostRef {
        self.job.post_ptr
    }

    /// Adds a message to the job's nzb.
    pub(crate) fn job_message(self, kind: i32, msg: &[u8]) {
        self.job.add_message(self.host, kind, msg);
    }

    /// Stops the job's thread and its controller.
    pub(crate) fn stop(self) {
        self.job.stop_from_rust(self.host);
    }

    fn nzb_ptr(self) -> NzbRef {
        self.job.nzb_ptr(self.host)
    }

    pub(crate) fn nzb_id(self) -> i32 {
        self.job.nzb_id
    }

    pub(crate) fn thread_ptr(self) -> usize {
        self.job.thread_ptr
    }

    /// A handle another thread can use to stop this job. The caller must not use it
    /// after the job is gone (the stream-repair watchdog is joined before its run returns).
    pub(crate) fn stop_handle(self) -> JobStopHandle {
        JobStopHandle(self.job as *const NzbgetRsPostJob as usize)
    }

    pub(crate) fn is_stopped(self) -> bool {
        self.host.thread_is_stopped(self.job.thread_ptr)
    }

    fn is_deleted(self) -> bool {
        self.job.post_ptr.is_some() && self.host.post_snap(self.job.post_ptr).deleted
    }

    fn add_message(self, kind: i32, msg: &[u8]) {
        if self.job.post_ptr.is_some() {
            self.job.add_message(self.host, kind, cstr::until_nul(msg));
        }
    }

    /// Writes to the global log only (not the job's message list).
    fn log(self, kind: i32, msg: &[u8]) {
        self.host.log(kind, cstr::until_nul(msg));
    }

    fn set_progress_label(self, label: &[u8]) {
        self.host.with_locked_queue(|_| {
            self.host
                .post_set_progress_label(self.job.post_ptr, cstr::until_nul(label));
        });
    }

    fn set_stage_progress(self, stage_progress: i32) {
        use crate::queuesubsys_host::POST_INT_STAGE_PROGRESS;
        if self.job.post_ptr.is_some() {
            self.host
                .post_set_int(self.job.post_ptr, POST_INT_STAGE_PROGRESS, stage_progress);
        }
    }

    fn reset_stage_time(self) {
        if self.job.post_ptr.is_some() {
            self.host
                .post_set_stage_time(self.job.post_ptr, current_time_sec());
        }
    }

    /// Fills `st` from the job and the options; returns whether unpacking is enabled.
    /// The caller holds the queue lock.
    fn read_unpack_settings(self, st: &mut UnpackRunState) -> bool {
        let host = self.host;
        let post_ptr = self.job.post_ptr;
        let ps = host.post_snap(post_ptr);
        let n = ps.nzb_ptr;
        let ns = host.nzb_snap(n, false);
        let unpack_param = host.nzb_get_param(n, b"*Unpack:");
        let password = host.nzb_get_param(n, b"*Unpack:Password");
        let opts = crate::options::active_options();
        let opt = |id| {
            cstr::until_nul(opts.as_ref().map_or(&b""[..], |o| o.str_bytes(id))).to_vec()
        };
        let sc = opts.as_ref().map(|o| o.scalars());

        st.nzb_id = ns.id;
        st.dest_dir = ns.dest_dir;
        st.final_dir = ns.final_dir;
        st.name = ns.name;
        st.password = password
            .as_deref()
            .map_or_else(Vec::new, |p| cstr::until_nul(p).to_vec());
        st.unpack_pass_file = opt(OptStr::UnpackPassFile);
        st.unpack_ignore_ext = opt(OptStr::UnpackIgnoreExt);
        st.inter_dir_opt = opt(OptStr::InterDir);
        st.downloaded_files = (0..host.nzb_completed_files_len(n))
            .map(|i| cstr::until_nul(&host.nzb_completed_file_at(n, i).filename).to_vec())
            .collect();
        st.extracted_archives = host.post_extracted_archives(post_ptr);
        st.unpack_tried = ps.unpack_tried;
        st.par_repaired = ps.par_repaired;
        st.prev_pass_list_tried = ps.pass_list_tried;
        st.last_unpack_status = ps.last_unpack_status;
        st.direct_unpack_status = ns.direct_unpack_status;
        st.par_status = ns.par_status;
        st.par_rename_status = ns.par_rename_status;
        st.use_temp_unpack_dir = sc.as_ref().is_some_and(|s| s.use_temp_unpack_dir != 0);
        st.unpack_cleanup_disk = sc.as_ref().is_some_and(|s| s.unpack_cleanup_disk != 0);
        st.write_buffer_kb = sc.as_ref().map_or(0, |s| s.write_buffer);
        st.par_rename_opt = sc.as_ref().is_some_and(|s| s.par_rename != 0);
        st.umask = crate::lifecycle::active_umask() as u32;
        st.parcheck_enabled = crate::ffi::build_parcheck_enabled();

        !unpack_param
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case(b"no"))
    }

    fn set_unpack_status(self, status: UnpackStatus) {
        self.host.nzb_set_unpack_status(self.nzb_ptr(), status);
    }

    fn unpack_succeeded(self, cleaned_up_disk: bool, par_rename: bool) {
        use crate::queuesubsys_host::{
            NZB_INT_PAR_RENAME_STATUS, NZB_INT_UNPACK_CLEANED_UP_DISK, RS_NONE,
        };
        let n = self.nzb_ptr();
        self.host.nzb_set_unpack_status(n, UnpackStatus::Success);
        self.host
            .nzb_set_int(n, NZB_INT_UNPACK_CLEANED_UP_DISK, i32::from(cleaned_up_disk));
        if par_rename {
            self.host.nzb_set_int(n, NZB_INT_PAR_RENAME_STATUS, RS_NONE);
        }
    }

    fn request_par_check(
        self,
        force_repair: bool,
        pass_list_tried: bool,
        last_status: UnpackStatus,
    ) {
        use crate::queuesubsys_host::{
            POST_INT_FORCE_REPAIR, POST_INT_LAST_UNPACK_STATUS, POST_INT_PASS_LIST_TRIED,
            POST_INT_REQUEST_PAR_CHECK, POST_INT_UNPACK_TRIED,
        };
        let pi = self.job.post_ptr;
        self.host.post_set_int(pi, POST_INT_REQUEST_PAR_CHECK, 1);
        self.host
            .post_set_int(pi, POST_INT_FORCE_REPAIR, i32::from(force_repair));
        self.host.post_set_int(pi, POST_INT_UNPACK_TRIED, 1);
        self.host
            .post_set_int(pi, POST_INT_PASS_LIST_TRIED, i32::from(pass_list_tried));
        self.host
            .post_set_int(pi, POST_INT_LAST_UNPACK_STATUS, last_status.into());
    }

    /// Adds `elapsed_sec` to the job's unpack time and ends the stage.
    fn finish(self, elapsed_sec: i32) {
        use crate::queuesubsys_host::{NZB_INT_UNPACK_SEC, POST_INT_WORKING};
        let n = self.nzb_ptr();
        let ns = self.host.nzb_snap(n, false);
        self.host
            .nzb_set_int(n, NZB_INT_UNPACK_SEC, ns.unpack_sec + elapsed_sec);
        self.host.post_set_int(self.job.post_ptr, POST_INT_WORKING, 0);
    }

    /// The job's par status and whether par was a full check.
    fn par_info(self) -> (NzbParStatus, bool) {
        let ns = self.host.nzb_snap(self.nzb_ptr(), false);
        (ns.par_status, ns.par_full)
    }

    fn build_final_dir_name(self) -> Vec<u8> {
        cstr::until_nul(&self.host.nzb_build_final_dir_name(self.nzb_ptr())).to_vec()
    }

    fn set_final_dir(self, final_dir: &[u8]) {
        use crate::queuesubsys_host::NZB_STR_FINAL_DIR;
        self.host
            .nzb_set_str(self.nzb_ptr(), NZB_STR_FINAL_DIR, cstr::until_nul(final_dir));
    }
}

#[cfg(unix)]
pub struct NzbgetRsUnpackController {
    terminated: AtomicBool,
    unpacking: AtomicBool,
    exec_thread_key: AtomicUsize,
}

#[cfg(unix)]
impl Default for NzbgetRsUnpackController {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(unix)]
impl NzbgetRsUnpackController {
    pub fn new() -> Self {
        Self {
            terminated: AtomicBool::new(false),
            unpacking: AtomicBool::new(false),
            exec_thread_key: AtomicUsize::new(0),
        }
    }

    pub fn stop(&self) {
        self.terminated.store(true, Ordering::Release);
    }

    fn is_stopped_or_terminated(&self, q: JobQueue<'_>) -> bool {
        q.is_stopped() || self.terminated.load(Ordering::Acquire)
    }

    fn print_message(
        &self,
        q: JobQueue<'_>,
        st: &mut UnpackRunState,
        kind: i32,
        msg: &[u8],
    ) {
        if let Some(prefix) = st.log_prefix {
            let full = [prefix, b": ", msg].concat();
            self.add_message(q, st, kind, &full);
        } else {
            self.add_message(q, st, kind, msg);
        }
    }

    fn add_message(
        &self,
        q: JobQueue<'_>,
        st: &mut UnpackRunState,
        kind: i32,
        text: &[u8],
    ) {
        let info = crate::unpack::parse_unpack_message(text, &st.unpack_dir, st.is_seven_zip);
        let msg_text: Vec<u8> = if !st.is_seven_zip && info.strip_extracting_dir != 0 {
            trunc_1023([b"Unrar: Extracting ", &text[info.stripped_suffix_offset..]].concat())
        } else {
            trunc_1023(text.to_vec())
        };

        q.add_message(kind, &msg_text);

        if !st.is_seven_zip && info.reset_stage_time != 0 {
            q.reset_stage_time();
        }

        if !st.is_seven_zip && info.has_extracting_progress != 0 && msg_text.len() >= 7 {
            q.set_progress_label(&msg_text[7..]);
        }

        if !st.is_seven_zip && info.has_extracting_from != 0 && text.len() >= 7 {
            if text.len() >= 23 {
                q.log(
                    MK_DEBUG,
                    &[b"Filename: ", &text[23..]].concat(),
                );
            }
            q.set_progress_label(&text[7..]);
        }

        if info.decrypt_error != 0 {
            st.unpack_decrypt_error = true;
        }
        if info.password_error != 0 {
            st.unpack_password_error = true;
        }
        if crate::unpack::is_unpack_space_error(kind == MK_ERROR, text) {
            st.unpack_space_error = true;
        }
        // Also behind a log prefix ("Join: Unpack limit: ...").
        if kind == MK_ERROR
            && text
                .windows(crate::unpacklimits::LIMIT_PREFIX.len())
                .any(|w| w == crate::unpacklimits::LIMIT_PREFIX.as_bytes())
        {
            st.unpack_limit_error = true;
        }

        if !q.is_stopped()
            && (st.unpack_decrypt_error
                || st.unpack_password_error
                || info.crc_or_volume_error != 0)
        {
            if !((st.unpack_decrypt_error || st.unpack_password_error)
                && st.password.is_empty()
                && !st.unpack_pass_file.is_empty())
            {
                let warn_msg = trunc_1023(
                    [b"Cancelling ", st.info_name.as_slice(), b" due to errors"].concat(),
                );
                q.add_message(MK_WARNING, &warn_msg);
            }
            st.auto_terminated = true;
            q.job.stop_from_rust(q.host);
        }

        if info.all_ok != 0 {
            st.all_ok_received = true;
        }
    }

    fn run(&self, q: JobQueue<'_>) {
        let start = current_time_sec();
        let mut st = UnpackRunState {
            unpack_ok: true,
            ..UnpackRunState::default()
        };

        let unpack = q.host.with_locked_queue(|_| q.read_unpack_settings(&mut st));

        st.info_name = [b"unpack for ", st.name.as_slice()].concat();
        st.info_name_up = [b"Unpack for ", st.name.as_slice()].concat();
        st.has_par_files =
            crate::parparser::find_main_pars(crate::fsops::path(&st.dest_dir), false, |_| {});

        if unpack {
            let dl_refs: Vec<&[u8]> = st.downloaded_files.iter().map(Vec::as_slice).collect();
            let ex_refs: Vec<&[u8]> = st.extracted_archives.iter().map(Vec::as_slice).collect();
            let chk = crate::unpack::check_archive_files(
                &st.dest_dir,
                st.use_temp_unpack_dir,
                &dl_refs,
                &ex_refs,
                &st.unpack_ignore_ext,
            );
            st.has_rar_files = chk.has_rar_files;
            st.has_not_unpacked_rar_files = chk.has_not_unpacked_rar_files;
            st.has_renamed_archive_files = chk.has_renamed_archive_files;
            st.has_seven_zip_files = chk.has_seven_zip_files;
            st.has_seven_zip_multi_files = chk.has_seven_zip_multi_files;
            st.has_splitted_files = chk.has_splitted_files;
            st.has_live_extracted = chk.has_live_extracted;
        }

        let has_files = st.has_rar_files
            || st.has_seven_zip_files
            || st.has_seven_zip_multi_files
            || st.has_splitted_files
            || st.has_live_extracted;

        if st.unpack_tried
            && !st.par_repaired
            && (!st.password.is_empty()
                || st.unpack_pass_file.is_empty()
                || st.prev_pass_list_tried)
        {
            let m1 = [
                b"Second unpack attempt skipped for ",
                st.name.as_slice(),
                b" due to par-check not repaired anything",
            ]
            .concat();
            self.print_message(q, &mut st, MK_INFO, &m1);
            let m2 = if st.last_unpack_status == UnpackStatus::Password {
                [
                    st.info_name_up.as_slice(),
                    b" failed: checksum error in the encrypted file. Corrupt file or wrong password.",
                ]
                .concat()
            } else {
                [st.info_name_up.as_slice(), b" failed."].concat()
            };
            self.print_message(q, &mut st, MK_ERROR, &m2);
            q.set_unpack_status(st.last_unpack_status);
        } else if unpack && has_files {
            let m = [b"Unpacking ", st.name.as_slice()].concat();
            self.print_message(q, &mut st, MK_INFO, &m);
            self.create_unpack_dir(q, &mut st);
            // One guard for the job's unpack limits, continuing the count of the job's direct
            // unpack. Without one (after a restart), a temporary unpack folder that was there
            // already holds what direct unpack wrote for this job: it counts too.
            let guard = crate::unpacklimits::take_handed_over(crate::fsops::path(&st.unpack_dir))
                .unwrap_or_else(|| {
                    let mut guard = crate::unpacklimits::Guard::new(
                        crate::unpacklimits::Limits::from_options(),
                        crate::fsops::path(&st.unpack_dir),
                        &[
                            crate::fsops::path(&st.dest_dir),
                            crate::fsops::path(&st.final_dir),
                        ],
                    );
                    if st.use_temp_unpack_dir && !st.unpack_dir_created {
                        guard.seed_existing();
                    }
                    std::sync::Arc::new(std::sync::Mutex::new(guard))
                });
            st.unpack_guard = Some(guard);

            if st.has_live_extracted {
                // What direct unpack extracted live is gone, or par2 repaired volumes since: a
                // split file has no checksum of its own, so its join is redone from the repaired
                // pieces (archive members were verified against their checksums).
                let gone = st.unpack_dir_created;
                let redo = |a: &Vec<u8>| {
                    crate::livefeed::is_live_first(a)
                        && (gone || crate::livefeed::is_split_first(a))
                };
                if gone || (st.par_repaired && st.extracted_archives.iter().any(redo)) {
                    let txt: &[u8] = if gone {
                        b"Could not find files unpacked by direct unpack, unpacking them again"
                    } else {
                        b"Par-repair changed the pieces of a file joined by direct unpack, joining it again"
                    };
                    self.print_message(q, &mut st, if gone { MK_WARNING } else { MK_INFO }, txt);
                    st.extracted_archives.retain(|a| !redo(a));
                    let dl_refs: Vec<&[u8]> =
                        st.downloaded_files.iter().map(Vec::as_slice).collect();
                    let ex_refs: Vec<&[u8]> =
                        st.extracted_archives.iter().map(Vec::as_slice).collect();
                    let chk = crate::unpack::check_archive_files(
                        &st.dest_dir,
                        st.use_temp_unpack_dir,
                        &dl_refs,
                        &ex_refs,
                        &st.unpack_ignore_ext,
                    );
                    st.has_seven_zip_files |= chk.has_seven_zip_files;
                    st.has_seven_zip_multi_files |= chk.has_seven_zip_multi_files;
                    st.has_splitted_files |= chk.has_splitted_files;
                    st.has_live_extracted = chk.has_live_extracted;
                }
                if st.has_live_extracted && !st.has_rar_files {
                    self.print_message(q, &mut st, MK_INFO, b"Using directly unpacked files");
                }
            }

            let unpack_rar = st.has_rar_files
                && (st.has_not_unpacked_rar_files || st.unpack_dir_created);
            let will_unpack = unpack_rar
                || st.has_seven_zip_files
                || st.has_seven_zip_multi_files
                || st.has_splitted_files;
            if will_unpack {
                let keep_completed = st.has_live_extracted || (st.has_rar_files && !unpack_rar);
                let total_bytes = Self::estimate_post_unpack_bytes(&st, unpack_rar);
                crate::unpack_progress::begin_post_unpack(st.nzb_id, total_bytes, keep_completed);
                if let Some(pm) = crate::unpack_progress::current_permille(st.nzb_id) {
                    q.set_stage_progress(pm);
                }
            }

            if st.has_rar_files {
                if unpack_rar {
                    if st.direct_unpack_status == DirectUnpackStatus::Success {
                        let (kind, txt): (i32, &[u8]) = if st.unpack_dir_created {
                            (
                                MK_WARNING,
                                b"Could not find files unpacked by direct unpack, unpacking all files again",
                            )
                        } else {
                            (
                                MK_INFO,
                                b"Found archive files not processed by direct unpack, unpacking all files again",
                            )
                        };
                        self.print_message(q, &mut st, kind, txt);
                    }
                    q.host.post_clear_extracted_archives(q.job.post_ptr);
                    self.unpack_archives(q, &mut st, false, false);
                } else {
                    self.print_message(
                        q,
                        &mut st,
                        MK_INFO,
                        b"Using directly unpacked files",
                    );
                }
            }

            if st.has_seven_zip_files && st.unpack_ok {
                self.unpack_archives(q, &mut st, true, false);
            }
            if st.has_seven_zip_multi_files && st.unpack_ok {
                self.unpack_archives(q, &mut st, true, true);
            }
            if st.has_splitted_files && st.unpack_ok {
                self.join_splitted_files(q, &mut st);
            }

            self.completed(q, &mut st);
            st.joined_files.clear();
        } else if unpack {
            if st.parcheck_enabled
                && st.par_status <= NzbParStatus::Skipped
                && st.par_rename_status <= 1
                && st.has_par_files
            {
                let m = [b"Nothing to unpack for ", st.name.as_slice()].concat();
                self.print_message(q, &mut st, MK_INFO, &m);
                self.request_par_check(q, &mut st, false);
            } else if st.has_renamed_archive_files {
                let m = [
                    b"Could not unpack ",
                    st.name.as_slice(),
                    b" due to renamed archive files",
                ]
                .concat();
                self.print_message(q, &mut st, MK_ERROR, &m);
                q.set_unpack_status(UnpackStatus::Failure);
            } else {
                let m = [b"Nothing to unpack for ", st.name.as_slice()].concat();
                self.print_message(q, &mut st, MK_INFO, &m);
                q.set_unpack_status(UnpackStatus::Skipped);
            }
        } else {
            let m = [b"Unpack for ", st.name.as_slice(), b" skipped"].concat();
            self.print_message(q, &mut st, MK_INFO, &m);
            q.set_unpack_status(UnpackStatus::Skipped);
        }

        let elapsed = (current_time_sec() - start) as c_int;
        q.finish(elapsed);
    }

    fn estimate_post_unpack_bytes(st: &UnpackRunState, unpack_rar: bool) -> u64 {
        let sep = crate::paths::PATH_SEPARATOR;
        let dl_refs: Vec<&[u8]> = st.downloaded_files.iter().map(Vec::as_slice).collect();
        let ex_refs: Vec<&[u8]> = st.extracted_archives.iter().map(Vec::as_slice).collect();
        let mut total = 0u64;
        let mut add_discovered = |is_seven_zip: bool, multi_volumes: bool| {
            for arch in crate::unpack::discover_unpack_archives(
                &st.dest_dir,
                is_seven_zip,
                multi_volumes,
                st.use_temp_unpack_dir,
                &dl_refs,
                &ex_refs,
            ) {
                let full = [st.dest_dir.as_slice(), &[sep], arch.as_slice()].concat();
                total = total.saturating_add(crate::unpack::archive_volumes_total_bytes(
                    crate::fsops::path(&full),
                ));
            }
        };
        if unpack_rar {
            add_discovered(false, false);
        }
        if st.has_seven_zip_files {
            add_discovered(true, false);
        }
        if st.has_seven_zip_multi_files {
            add_discovered(true, true);
        }
        if st.has_splitted_files {
            for filename in crate::fsops::list_dir_entries(&st.dest_dir) {
                if crate::livefeed::in_extracted_set(&filename, &ex_refs) {
                    continue;
                }
                let kind = crate::unpack::classify_archive_file(&filename);
                if kind == 4 || kind == 6 {
                    let full = [st.dest_dir.as_slice(), &[sep], filename.as_slice()].concat();
                    let path = crate::fsops::path(&full);
                    if kind == 4 && crate::unpack::file_has_rar_signature(path) {
                        continue;
                    }
                    if let Ok(meta) = std::fs::metadata(path) {
                        total = total.saturating_add(meta.len());
                    }
                }
            }
        }
        total
    }

    fn create_unpack_dir(
        &self,
        q: JobQueue<'_>,
        st: &mut UnpackRunState,
    ) {
        let sep = crate::paths::PATH_SEPARATOR;
        st.inter_dir = crate::unpack::job_dir_is_intermediate(
            &st.dest_dir,
            &st.inter_dir_opt,
            sep,
            Some(st.nzb_id),
        );

        if st.inter_dir && st.final_dir.is_empty() {
            st.final_dir = q.build_final_dir_name();
            q.host.with_locked_queue(|_| q.set_final_dir(&st.final_dir));
            st.final_dir_created =
                !crate::fsops::directory_exists(&st.final_dir, &crate::fsops::posix_stat);
        }

        let base_dest = if !st.final_dir.is_empty() {
            st.final_dir.as_slice()
        } else {
            st.dest_dir.as_slice()
        };
        st.unpack_dir = if st.use_temp_unpack_dir {
            [base_dest, &[sep], b"_unpack"].concat()
        } else {
            base_dest.to_vec()
        };
        st.unpack_dir_created =
            !crate::fsops::directory_exists(&st.unpack_dir, &crate::fsops::posix_stat);

        q.log(
            MK_DETAIL,
            &[b"Unpacking into ", st.unpack_dir.as_slice()].concat(),
        );

        let mut errmsg = Vec::new();
        if !crate::fsops::force_directories(&st.unpack_dir, &mut errmsg, &crate::fsops::posix_stat)
        {
            let m = [
                b"Could not create directory ",
                st.unpack_dir.as_slice(),
                b": ",
                errmsg.as_slice(),
            ]
            .concat();
            self.print_message(q, st, MK_ERROR, &m);
        }
    }

    fn unpack_archives(
        &self,
        q: JobQueue<'_>,
        st: &mut UnpackRunState,
        is_seven_zip: bool,
        multi_volumes: bool,
    ) {
        if !st.unpack_tried || st.par_repaired {
            let pw = st.password.clone();
            self.execute_unpack(q, st, is_seven_zip, &pw, multi_volumes);
            if !st.unpack_ok
                && st.has_par_files
                && !st.unpack_password_error
                && st.par_status <= NzbParStatus::Skipped
            {
                q.log(
                    MK_DEBUG,
                    b"For rar4- or 7z-archives try par-check first, before trying password file",
                );
                return;
            }
        } else {
            st.unpack_ok = false;
            st.unpack_decrypt_error = st.last_unpack_status == UnpackStatus::Password;
        }

        if !st.unpack_ok
            && !st.unpack_start_error
            && !st.unpack_space_error
            && (st.unpack_decrypt_error || st.unpack_password_error)
            && (!self.terminated.load(Ordering::Acquire) || st.auto_terminated)
            && st.password.is_empty()
            && !st.unpack_pass_file.is_empty()
        {
            let pass_file = st.unpack_pass_file.clone();
            let state_cell = std::cell::RefCell::new(&mut *st);
            let opened = crate::unpack::try_passwords_from_file(
                crate::fsops::path(&pass_file),
                || {
                    let s = state_cell.borrow();
                    !s.unpack_ok
                        && !s.unpack_start_error
                        && !s.unpack_space_error
                        && (s.unpack_decrypt_error || s.unpack_password_error)
                },
                |pw| {
                    let mut s = state_cell.borrow_mut();
                    q.log(MK_DEBUG, &[b"Password line: ", pw].concat());
                    if q.is_stopped() && s.auto_terminated {
                        self.terminated.store(false, Ordering::Release);
                        q.host.thread_resume(q.job.thread_ptr);
                    }
                    s.unpack_decrypt_error = false;
                    s.unpack_password_error = false;
                    s.auto_terminated = false;
                    let m = [b"Trying password ", pw, b" for ", s.name.as_slice()].concat();
                    self.print_message(q, &mut s, MK_INFO, &m);
                    self.execute_unpack(q, &mut s, is_seven_zip, pw, multi_volumes);
                },
            );

            if !opened {
                let m = [b"Could not open file ", pass_file.as_slice()].concat();
                self.print_message(q, st, MK_ERROR, &m);
                return;
            }

            st.pass_list_tried = !q.is_stopped() || st.auto_terminated;
        }
    }

    fn execute_unpack(
        &self,
        q: JobQueue<'_>,
        st: &mut UnpackRunState,
        is_seven_zip: bool,
        password: &[u8],
        multi_volumes: bool,
    ) {
        st.all_ok_received = false;
        st.unpack_space_error = false;
        st.unpack_limit_error = false;
        st.is_seven_zip = is_seven_zip;

        if is_seven_zip {
            self.print_message(q, st, MK_INFO, b"Executing 7-Zip");
            st.log_prefix = Some(b"7-Zip");
        }
        q.set_progress_label(b"");

        let Some(_unpack_slot) = crate::unpackslots::acquire(
            crate::unpackslots::Kind::Post,
            &mut || crate::unpackslots::Class::Finished,
            &mut || q.is_stopped(),
            &mut |in_use, cap| {
                if !st.slot_wait_told {
                    st.slot_wait_told = true;
                    self.print_message(q, st, MK_INFO, &slot_wait_message(in_use, cap));
                }
            },
        ) else {
            st.log_prefix = None;
            q.set_progress_label(b"");
            return;
        };
        self.exec_thread_key
            .store(current_thread_key(), Ordering::Release);
        self.unpacking.store(true, Ordering::Release);

        let dest_dir = st.dest_dir.clone();
        let unpack_dir = st.unpack_dir.clone();
        let dl_snapshot = st.downloaded_files.clone();
        let dl_refs: Vec<&[u8]> = dl_snapshot.iter().map(Vec::as_slice).collect();
        let ex_snapshot = st.extracted_archives.clone();
        let ex_refs: Vec<&[u8]> = ex_snapshot.iter().map(Vec::as_slice).collect();
        let use_temp = st.use_temp_unpack_dir;
        let cleanup_disk = st.unpack_cleanup_disk;
        let pw_str = std::str::from_utf8(password).unwrap_or("");

        // Unpacked files may end up in the download or the final folder.
        let guard = st
            .unpack_guard
            .get_or_insert_with(|| {
                crate::unpacklimits::Guard::shared(
                    crate::fsops::path(&unpack_dir),
                    &[
                        crate::fsops::path(&st.dest_dir),
                        crate::fsops::path(&st.final_dir),
                    ],
                )
            })
            .clone();
        let st_cell = std::cell::RefCell::new(&mut *st);
        let nzb_id = st_cell.borrow().nzb_id;
        let last_stage_pm = AtomicI32::new(-1);
        let on_stage_permille = |pm: i32| {
            if last_stage_pm.swap(pm, Ordering::Relaxed) != pm {
                q.set_stage_progress(pm);
            }
        };
        crate::unpack::cleanup_split_persistent_meta(
            &unpack_dir,
            queue_partial_meta_parent(&q.host.opts().queue_dir).as_deref(),
        );
        let all_ok = crate::unpack::extract_discovered_archives(
            &dest_dir,
            crate::fsops::path(&unpack_dir),
            &guard,
            pw_str,
            is_seven_zip,
            multi_volumes,
            use_temp,
            cleanup_disk,
            &dl_refs,
            &ex_refs,
            Some(nzb_id),
            Some(&on_stage_permille),
            &mut || st_cell.borrow_mut().all_ok_received = false,
            &mut || st_cell.borrow().all_ok_received,
            &mut |kind, msg| {
                let msg_kind = match kind {
                    0 | 4 => MK_INFO,
                    1 => MK_ERROR,
                    2 => MK_WARNING,
                    _ => MK_DETAIL,
                };
                self.add_message(
                    q,
                    &mut st_cell.borrow_mut(),
                    msg_kind,
                    msg.as_bytes(),
                );
            },
            &mut || self.is_stopped_or_terminated(q),
        );

        self.unpacking.store(false, Ordering::Release);
        self.exec_thread_key.store(0, Ordering::Release);
        drop(_unpack_slot);

        st.log_prefix = None;
        q.set_progress_label(b"");

        st.unpack_ok = all_ok
            && st.all_ok_received
            && !self.terminated.load(Ordering::Acquire)
            && !q.is_stopped();
        st.unpack_start_error = false;
    }

    fn join_splitted_files(
        &self,
        q: JobQueue<'_>,
        st: &mut UnpackRunState,
    ) {
        st.log_prefix = Some(b"Join");
        q.set_progress_label(b"");
        q.set_stage_progress(crate::unpack_progress::current_permille(st.nzb_id).unwrap_or(0));

        let dest_dir = st.dest_dir.clone();
        let unpack_dir = st.unpack_dir.clone();
        let par_success = st.par_status == NzbParStatus::Success;
        let write_buf = st.write_buffer_kb;
        let mut joined = std::mem::take(&mut st.joined_files);
        let guard = st.unpack_guard.clone();
        let _scope = guard.as_ref().map(crate::unpacklimits::Scope::enter);
        let ex_snapshot = st.extracted_archives.clone();
        let ex_refs: Vec<&[u8]> = ex_snapshot.iter().map(Vec::as_slice).collect();

        let nzb_id = st.nzb_id;
        let last_stage_pm = AtomicI32::new(-1);
        let ok = crate::unpack::join_splitted_files_with_progress(
            &dest_dir,
            &unpack_dir,
            par_success,
            write_buf,
            &ex_refs,
            &mut joined,
            Some(nzb_id),
            &mut |kind, msg| {
                let msg_kind = match kind {
                    0 => MK_INFO,
                    1 => MK_ERROR,
                    2 => MK_WARNING,
                    _ => MK_DETAIL,
                };
                self.print_message(q, st, msg_kind, msg);
            },
            &mut |label, stage_progress| {
                if let Some(lbl) = label {
                    q.set_progress_label(lbl);
                }
                if stage_progress >= 0 && last_stage_pm.swap(stage_progress, Ordering::Relaxed) != stage_progress {
                    q.set_stage_progress(stage_progress);
                }
            },
        );
        st.joined_files = joined;
        // A joined file named like an archive volume is output: count it now.
        if ok {
            if let Some(g) = &guard {
                if let Err(why) = crate::unpacklimits::settle(g) {
                    self.print_message(q, st, MK_ERROR, why.as_bytes());
                }
            }
        }
        let ok = ok && guard.as_ref().is_none_or(|g| crate::unpacklimits::breach_of(g).is_none());
        if !ok {
            st.unpack_ok = false;
            if guard.as_ref().is_some_and(|g| crate::unpacklimits::breach_of(g).is_some()) {
                st.unpack_limit_error = true;
            }
        }
        st.log_prefix = None;
        q.set_progress_label(b"");
    }

    fn cleanup(
        &self,
        q: JobQueue<'_>,
        st: &mut UnpackRunState,
    ) -> bool {
        let dest_dir = st.dest_dir.clone();
        let final_dir = st.final_dir.clone();
        let unpack_dir = st.unpack_dir.clone();
        let dl_snapshot = st.downloaded_files.clone();
        let jn_snapshot = st.joined_files.clone();
        let dl_refs: Vec<&[u8]> = dl_snapshot.iter().map(Vec::as_slice).collect();
        let jn_refs: Vec<&[u8]> = jn_snapshot.iter().map(Vec::as_slice).collect();
        let ex_snapshot = st.extracted_archives.clone();
        let ex_refs: Vec<&[u8]> = ex_snapshot.iter().map(Vec::as_slice).collect();
        let unpack_ok = st.unpack_ok;
        let use_temp = st.use_temp_unpack_dir;
        let fin_created = st.final_dir_created;
        let cleanup_disk = st.unpack_cleanup_disk;
        let inter_dir = st.inter_dir;
        let has_split = st.has_splitted_files;
        let umask = st.umask;

        crate::unpack::cleanup_split_persistent_meta(
            &unpack_dir,
            queue_partial_meta_parent(&q.host.opts().queue_dir).as_deref(),
        );
        let (ok, cleaned) = crate::unpack::unpack_controller_cleanup(
            &dest_dir,
            &final_dir,
            &unpack_dir,
            unpack_ok,
            use_temp,
            fin_created,
            cleanup_disk,
            inter_dir,
            has_split,
            umask,
            &dl_refs,
            &jn_refs,
            &ex_refs,
            &mut |kind, msg| {
                let msg_kind = match kind {
                    0 => MK_INFO,
                    1 => MK_ERROR,
                    2 => MK_WARNING,
                    _ => MK_DETAIL,
                };
                self.print_message(q, st, msg_kind, msg);
            },
        );
        st.cleaned_up_disk = cleaned;
        ok
    }

    fn completed(
        &self,
        q: JobQueue<'_>,
        st: &mut UnpackRunState,
    ) {
        let deleted = q.is_deleted();
        if !st.auto_terminated && !deleted && self.is_stopped_or_terminated(q) {
            crate::unpack_progress::end_post_unpack(st.nzb_id, UnpackStatus::None);
            q.log(
                MK_DEBUG,
                b"Unpack stopped due to reload/shutdown, preserving _unpack directory",
            );
            return;
        }

        // Every file the job unpacked is counted (archive volumes held back included), then
        // names are made ASCII: once every unpack pass of the job is done.
        if st.unpack_ok {
            if let Some(guard) = st.unpack_guard.clone() {
                if let Err(why) = crate::unpacklimits::settle_job(&guard) {
                    self.print_message(q, st, MK_ERROR, why.as_bytes());
                    st.unpack_ok = false;
                    st.unpack_limit_error = true;
                }
            }
        }
        if st.unpack_ok {
            if let Some(guard) = st.unpack_guard.clone() {
                let mut lines: Vec<(i32, String)> = Vec::new();
                let named = crate::unpacklimits::finish_names(&guard, &mut |k, m| {
                    lines.push((k, m.to_string()));
                });
                for (k, m) in lines {
                    let kind = if k == 1 { MK_ERROR } else { MK_INFO };
                    self.print_message(q, st, kind, m.as_bytes());
                }
                if named.is_err() {
                    // A file system error: a par repair cannot help.
                    st.unpack_ok = false;
                    st.unpack_start_error = true;
                }
            }
        }

        let cleanup_success = self.cleanup(q, st);
        if st.unpack_ok && cleanup_success {
            let m = [st.info_name_up.as_slice(), b" successful"].concat();
            self.print_message(q, st, MK_INFO, &m);
            crate::unpack_progress::end_post_unpack(st.nzb_id, UnpackStatus::Success);
            q.set_stage_progress(1000);
            q.unpack_succeeded(st.cleaned_up_disk, st.par_rename_opt);
        } else {
            let (par_status, par_full) = q.par_info();
            let (req_par, force_rep, unpack_status) = crate::unpack::eval_unpack_completed_failure(
                st.parcheck_enabled,
                st.unpack_ok,
                par_status,
                par_full,
                st.unpack_start_error || st.unpack_limit_error,
                st.unpack_space_error,
                st.unpack_password_error,
                st.unpack_decrypt_error,
                self.terminated.load(Ordering::Acquire),
                q.is_stopped(),
                st.auto_terminated,
                st.has_par_files,
                !st.password.is_empty(),
                !st.unpack_pass_file.is_empty(),
                st.pass_list_tried,
            );
            if st.parcheck_enabled && req_par {
                crate::unpack_progress::end_post_unpack(st.nzb_id, UnpackStatus::None);
                self.request_par_check(q, st, force_rep);
            } else {
                let m = [st.info_name_up.as_slice(), b" failed"].concat();
                self.print_message(q, st, MK_ERROR, &m);
                if unpack_status == UnpackStatus::Password {
                    record_archive_encrypted(q.host, st.nzb_id, true);
                }
                crate::unpack_progress::end_post_unpack(st.nzb_id, unpack_status);
                q.set_unpack_status(unpack_status);
            }
        }
    }

    fn request_par_check(
        &self,
        q: JobQueue<'_>,
        st: &mut UnpackRunState,
        force_repair: bool,
    ) {
        let suffix: &[u8] = if force_repair {
            b" requested par-check with forced repair"
        } else {
            b" requested par-check/repair"
        };
        let m = [st.info_name_up.as_slice(), suffix].concat();
        self.print_message(q, st, MK_INFO, &m);
        let last_status = if st.unpack_space_error {
            UnpackStatus::Space
        } else if st.unpack_password_error || st.unpack_decrypt_error {
            UnpackStatus::Password
        } else {
            UnpackStatus::Failure
        };
        q.request_par_check(force_repair, st.pass_list_tried, last_status);
    }
}

// ============================================================================
// 3. DirectUnpack (`daemon/postprocess/DirectUnpack.cpp`)
// ============================================================================

// ---------------------------------------------------------------------------
// Direct-unpack holds: a damaged archive volume pauses extraction instead of
// cancelling it. The volume is released once it has been repaired (borrowed
// articles, stream repair from a duplicate, or par-repair), and extraction
// continues from where it stopped.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct DirectUnpackHoldState {
    /// Full paths of damaged volumes extraction must not read yet.
    held: Vec<Vec<u8>>,
    /// File names released since the unpack thread last looked.
    released: Vec<Vec<u8>>,
    /// The download finished with volumes still held: post-processing repairs first.
    awaiting_repair: bool,
    /// The repair failed: the unpack thread gives up.
    abandoned: bool,
    /// A live par2 repair of the held volumes is running on its helper thread.
    live_repair_running: bool,
    live_repair_generation: Option<crate::parlive::SessionGeneration>,
    /// Lost byte ranges of held volumes, by full path. A held volume with known ranges is
    /// handed to the extraction session with those ranges as holes instead of pausing it.
    holes: std::collections::HashMap<Vec<u8>, Vec<(u64, u64)>>,
    /// The download finished: a volume that is not on disk now never will be.
    download_finished: bool,
    /// Every RAR volume in the NZB has finished downloading (even while auxiliary files such as
    /// `.par2` or `.nfo` remain queued). Used only by [`DirectUnpackFeed::rar_set_became_final`].
    rar_volumes_finished: bool,
    /// Dead volumes rebuilt from a duplicate (see `deadvolume`), by full path: the extraction
    /// reads these instead of the missing files.
    virtuals: std::collections::HashMap<Vec<u8>, crate::deadvolume::VirtualVolume>,
    /// Dead volumes handed over before their borrow finished, by full path: rebuilt like
    /// `virtuals`, with the bytes not borrowed yet as holes. They stay held until the borrow
    /// completes and `direct_unpack_set_virtual` replaces them.
    offered: std::collections::HashMap<Vec<u8>, crate::deadvolume::VirtualVolume>,
    /// Direct unpack found damage the download did not report (a stored part that failed its
    /// own check on an article whose transport check passed): the volumes it declared, see
    /// `direct_unpack_declare_damaged`.
    declared: Vec<Vec<u8>>,
    /// Post-processing ran its repair stages and resumed direct unpack: nothing repairs a
    /// volume held after this (the job is not picked for post-processing again until direct
    /// unpack ends).
    resumed_after_repair: bool,
    /// The repair could not rebuild the damaged volumes as the download's own container
    /// (encrypted, compressed): the extraction is to keep its output to its frontier and have
    /// the rest of the member spliced in from another copy's video (flip-continue). The volumes
    /// held at that moment are answered missing, never read with their holes.
    splice_wanted: bool,
    splice_unread: Vec<Vec<u8>>,
    splice: Option<SpliceTarget>,
    /// True while [`DirectUnpackFeed::wait_repaired`] is actively waiting for held volumes
    /// to be repaired (direct unpack already finished reading past any skippable holes).
    waiting_repaired: bool,
    /// Full paths of held volumes released because their repair completed them (stream
    /// repair, a borrow or par2): whole on disk, also after a later repair of other volumes
    /// failed and the holds were given up (see `DirectUnpackFeed::released_repaired`).
    repaired: std::collections::HashSet<Vec<u8>>,
}

/// The member a splice completes (see [`direct_unpack_abandon_for_splice`]): a bare file beside
/// the volumes holding the extraction's own output, with the bytes still missing as holes,
/// or an in-place persistent `PartialFile` splice sink.
#[derive(Clone)]
pub(crate) struct SpliceTarget {
    /// File name inside the download's directory.
    pub name: Vec<u8>,
    pub size: u64,
    /// The extraction's frontier: every byte from here on is missing.
    pub frontier: u64,
    /// Missing ranges (`offset`, `len`), sorted.
    pub holes: Vec<(u64, u64)>,
    pub state: SpliceState,
    pub ledger: Option<Arc<Mutex<crate::spliceio::SpliceLedger>>>,
    pub sink: Option<Arc<Mutex<Box<dyn crate::spliceio::SpliceSink>>>>,
}

impl std::fmt::Debug for SpliceTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpliceTarget")
            .field("name", &String::from_utf8_lossy(&self.name))
            .field("size", &self.size)
            .field("frontier", &self.frontier)
            .field("holes", &self.holes)
            .field("state", &self.state)
            .field("has_ledger", &self.ledger.is_some())
            .field("has_sink", &self.sink.is_some())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SpliceState {
    /// Waiting for the repair to fill it.
    Pending,
    /// The repair run that fills it started.
    Repairing,
    Filled,
    Failed,
}

/// The names of a RAR set's volumes in order, from its first volume `first` (`count` of them at
/// most, at least the first): the order direct unpack reads them in.
pub(crate) fn rar_volume_names(first: &[u8], count: u64) -> Vec<Vec<u8>> {
    let mut names = vec![first.to_vec()];
    let mut cur = crate::fsops::path(first).to_path_buf();
    while (names.len() as u64) < count.max(1) {
        match zipfast::volume::next_volume(&cur) {
            Some(next) if next != cur => {
                names.push(next.as_os_str().as_encoded_bytes().to_vec());
                cur = next;
            }
            _ => break,
        }
    }
    names
}

/// What direct unpack's extraction session sees of a download in progress: a volume is ready
/// once it is complete on disk, a damaged one comes with its lost ranges as holes, one that has
/// not arrived parks the session until it does.
struct DirectUnpackFeed {
    nzb_id: i32,
    /// RAR files the download will contain (queued plus completed).
    expected_volumes: u64,
}

impl DirectUnpackFeed {
    /// [`VolumeFeed::volume`](crate::progressive_unpack::VolumeFeed::volume), with `on_disk`
    /// asking whether the volume's file is in place (a test stands in for the disk).
    fn volume_on_disk(
        &self,
        path: &std::path::Path,
        on_disk: &mut dyn FnMut(&std::path::Path) -> bool,
    ) -> crate::progressive_unpack::VolumeView {
        use crate::progressive_unpack::VolumeView;
        #[cfg(unix)]
        let full = {
            use std::os::unix::ffi::OsStrExt;
            path.as_os_str().as_bytes().to_vec()
        };
        #[cfg(not(unix))]
        let full = path.to_string_lossy().as_bytes().to_vec();
        if let Some(v) = direct_unpack_virtual(self.nzb_id, &full) {
            return VolumeView::Virtual(v);
        }
        if direct_unpack_holds()
            .get(&self.nzb_id)
            .is_some_and(|st| st.splice_wanted && st.splice_unread.iter().any(|p| p == &full))
        {
            return VolumeView::Missing;
        }
        // Whether nothing more can bring this volume, asked before the disk is looked at: the
        // download moves a finished file into place before it ends, so a volume absent after
        // the end was seen is really missing. Asked after, the last file could complete and
        // the download end between the two looks, and a volume on disk was called missing
        // (liveparsplitborrow soak 2026-11-30: "piece movie.mkv.006 of movie.mkv is missing"
        // the moment the collection was downloaded, then a post-processing join).
        // With dead files still on hold this volume may be one of them, borrowed later.
        let nothing_more = direct_unpack_abandoned(self.nzb_id)
            || (direct_unpack_download_finished(self.nzb_id) && !direct_unpack_has_holds(self.nzb_id));
        match direct_unpack_hole_view(&full) {
            Some(holes) if !holes.is_empty() => VolumeView::Ready { holes },
            Some(_) => VolumeView::NotYet,
            None if on_disk(path) => VolumeView::Ready { holes: Vec::new() },
            None if nothing_more => VolumeView::Missing,
            None => VolumeView::NotYet,
        }
    }
}

impl crate::progressive_unpack::VolumeFeed for DirectUnpackFeed {
    fn writes(&self) -> u64 {
        crate::livewrite::nzb_write_count(self.nzb_id)
    }

    fn volume(&mut self, path: &std::path::Path) -> crate::progressive_unpack::VolumeView {
        self.volume_on_disk(path, &mut |p| p.is_file())
    }

    fn note_active_volume(&mut self, path: &std::path::Path) {
        crate::liveorder::note_unpack_volume(self.nzb_id, &path_bytes(path));
    }

    fn note_packed_read(&self, bytes: u64) {
        crate::liveorder::note_packed_read(self.nzb_id, bytes);
    }

    fn state_gen(&self) -> u64 {
        if direct_unpack_declared_damage(self.nzb_id) {
            release_declared_verified(self.nzb_id);
        }
        direct_unpack_state_gen_val(self.nzb_id)
            .wrapping_add(crate::livewrite::nzb_state_count(self.nzb_id))
    }

    fn expected_volumes(&self) -> u64 {
        self.expected_volumes
    }

    fn stand_in_given_up(&self, path: &std::path::Path) -> bool {
        direct_unpack_gave_up(self.nzb_id)
            && direct_unpack_virtual(self.nzb_id, &path_bytes(path))
                .is_some_and(|v| !v.holes.is_empty())
    }

    fn has_borrowed(&self) -> bool {
        direct_unpack_holds()
            .get(&self.nzb_id)
            .is_some_and(|st| !st.virtuals.is_empty() || !st.offered.is_empty())
    }

    fn download_finished(&self) -> bool {
        direct_unpack_download_finished(self.nzb_id)
    }

    fn set_became_final(&self) -> bool {
        direct_unpack_download_finished(self.nzb_id)
            && !direct_unpack_has_holds(self.nzb_id)
            && !direct_unpack_abandoned(self.nzb_id)
    }

    fn rar_set_became_final(&self) -> bool {
        (direct_unpack_download_finished(self.nzb_id)
            || direct_unpack_rar_volumes_finished(self.nzb_id))
            && !direct_unpack_has_holds(self.nzb_id)
            && !direct_unpack_abandoned(self.nzb_id)
    }

    fn may_become_final(&self) -> bool {
        !direct_unpack_abandoned(self.nzb_id) && !direct_unpack_has_holds(self.nzb_id)
    }

    fn remember_damaged(&mut self, path: &std::path::Path, holes: Vec<(u64, u64)>) {
        #[cfg(unix)]
        let full = {
            use std::os::unix::ffi::OsStrExt;
            path.as_os_str().as_bytes().to_vec()
        };
        #[cfg(not(unix))]
        let full = path.to_string_lossy().as_bytes().to_vec();
        direct_unpack_rehold(self.nzb_id, &full, holes);
    }

    fn declare_damaged(&mut self, path: &std::path::Path, holes: Vec<(u64, u64)>) -> bool {
        direct_unpack_declare_damaged(self.nzb_id, &path_bytes(path), holes)
    }

    fn late_damage(&mut self, path: &std::path::Path) -> Vec<(u64, u64)> {
        match path.file_name() {
            Some(name) => crate::parchecker::streaming_session_take_bad_slices(
                self.nzb_id,
                name.as_encoded_bytes(),
            ),
            None => Vec::new(),
        }
    }

    fn still_held(&self, path: &std::path::Path) -> bool {
        #[cfg(unix)]
        let full = {
            use std::os::unix::ffi::OsStrExt;
            path.as_os_str().as_bytes().to_vec()
        };
        #[cfg(not(unix))]
        let full = path.to_string_lossy().as_bytes().to_vec();
        direct_unpack_holds()
            .get(&self.nzb_id)
            .is_some_and(|st| st.held.iter().any(|p| p == &full))
    }

    fn released_repaired(&self, path: &std::path::Path) -> bool {
        #[cfg(unix)]
        let full = {
            use std::os::unix::ffi::OsStrExt;
            path.as_os_str().as_bytes().to_vec()
        };
        #[cfg(not(unix))]
        let full = path.to_string_lossy().as_bytes().to_vec();
        direct_unpack_holds()
            .get(&self.nzb_id)
            .is_some_and(|st| st.repaired.contains(&full))
    }

    fn repaired(&self, path: &std::path::Path) -> bool {
        #[cfg(unix)]
        let full = {
            use std::os::unix::ffi::OsStrExt;
            path.as_os_str().as_bytes().to_vec()
        };
        #[cfg(not(unix))]
        let full = path.to_string_lossy().as_bytes().to_vec();
        // Asked only of volumes handed out with holes, which were held then. Released by its
        // repair: no longer held, and the holds were not given up (an abandon clears every
        // hold without repairing anything).
        release_declared_verified(self.nzb_id);
        direct_unpack_holds()
            .get(&self.nzb_id)
            .is_some_and(|st| {
                !st.abandoned
                    && !st.held.iter().any(|p| p == &full)
                    && !st.splice_unread.iter().any(|p| p == &full)
            })
    }

    fn growing(&mut self, path: &std::path::Path) -> Option<Arc<crate::livewrite::LiveVolume>> {
        #[cfg(unix)]
        let full = {
            use std::os::unix::ffi::OsStrExt;
            path.as_os_str().as_bytes().to_vec()
        };
        #[cfg(not(unix))]
        let full = path.to_string_lossy().as_bytes().to_vec();
        // Only a volume still being written: not one on disk, held for a repair, borrowed or
        // given up on.
        if path.exists()
            || direct_unpack_abandoned(self.nzb_id)
            || direct_unpack_hole_view(&full).is_some()
            || direct_unpack_virtual(self.nzb_id, &full).is_some()
        {
            return None;
        }
        // Only once its first article (its headers) is written: a volume whose download dies
        // before any article of it lands is rebuilt (`deadvolume`) with its own
        // layout, which the extraction must read from its start.
        let live = crate::livewrite::lookup(self.nzb_id, &full)?;
        if live.written_end(0).is_none() {
            // Asked for already: the article cache writes its first article out now instead of
            // holding it until the volume is done (see `livewrite::wanted`).
            live.want(0);
            return None;
        }
        Some(live)
    }

    fn urge(&mut self, path: &std::path::Path, offset: u64) {
        if let Some(name) = path.file_name() {
            crate::liveorder::urge(self.nzb_id, name.as_encoded_bytes(), offset);
        }
    }

    fn urge_whole(&mut self, path: &std::path::Path) {
        if let Some(name) = path.file_name() {
            crate::liveorder::urge_whole(self.nzb_id, name.as_encoded_bytes());
        }
    }

    fn splice(
        &mut self,
        name: &[u8],
        size: u64,
        frontier: u64,
        holes: Vec<(u64, u64)>,
        is_cancelled: &mut dyn FnMut() -> bool,
    ) -> bool {
        self.splice_with(name, size, frontier, holes, None, None, is_cancelled)
    }

    fn splice_with(
        &mut self,
        name: &[u8],
        size: u64,
        frontier: u64,
        holes: Vec<(u64, u64)>,
        ledger: Option<Arc<Mutex<crate::spliceio::SpliceLedger>>>,
        sink: Option<Arc<Mutex<Box<dyn crate::spliceio::SpliceSink>>>>,
        is_cancelled: &mut dyn FnMut() -> bool,
    ) -> bool {
        {
            let mut map = direct_unpack_holds();
            let Some(st) = map.get_mut(&self.nzb_id) else {
                return false;
            };
            if !st.splice_wanted || st.splice.is_some() {
                return false;
            }
            st.splice = Some(SpliceTarget {
                name: name.to_vec(),
                size,
                frontier,
                holes,
                state: SpliceState::Pending,
                ledger,
                sink,
            });
            // post-processing comes back for it: the repair stage fills it
            st.awaiting_repair = true;
        }
        let registered = std::time::Instant::now();
        loop {
            let state = direct_unpack_holds()
                .get(&self.nzb_id)
                .and_then(|st| st.splice.as_ref().map(|t| t.state));
            match state {
                Some(SpliceState::Filled) => return true,
                // no repair run took it up: nothing is coming to fill it, and waiting on would
                // hold the extraction (and the job) for ever
                Some(SpliceState::Pending)
                    if registered.elapsed() >= SPLICE_PENDING_MAX
                        && direct_unpack_splice_expire(self.nzb_id) =>
                {
                    return false;
                }
                Some(SpliceState::Pending | SpliceState::Repairing) if !is_cancelled() => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                _ => {
                    // given up (cancelled): no repair run may take the file on any more
                    direct_unpack_splice_done(self.nzb_id, false);
                    return false;
                }
            }
        }
    }

    fn can_splice(&self) -> bool {
        direct_unpack_holds()
            .get(&self.nzb_id)
            .is_some_and(|st| st.splice_wanted && st.splice.is_none())
    }

    fn splice_placed(&mut self, placed: bool) {
        if placed {
            spliced().insert(self.nzb_id);
        } else {
            spliced().remove(&self.nzb_id);
        }
    }

    fn wait_repaired(&mut self, is_cancelled: &mut dyn FnMut() -> bool) -> bool {
        struct ClearWaiting(i32);
        impl Drop for ClearWaiting {
            fn drop(&mut self) {
                if let Some(st) = direct_unpack_holds().get_mut(&self.0) {
                    st.waiting_repaired = false;
                }
            }
        }
        if let Some(st) = direct_unpack_holds().get_mut(&self.nzb_id) {
            st.waiting_repaired = true;
        }
        let _guard = ClearWaiting(self.nzb_id);
        loop {
            // volumes given up for a splice were not repaired
            if direct_unpack_abandoned(self.nzb_id)
                || is_cancelled()
                || direct_unpack_holds().get(&self.nzb_id).is_some_and(|st| st.splice_wanted)
            {
                return false;
            }
            release_declared_verified(self.nzb_id);
            if !direct_unpack_has_holds(self.nzb_id) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

static DIRECT_UNPACK_HOLDS: std::sync::LazyLock<
    Mutex<std::collections::HashMap<i32, DirectUnpackHoldState>>,
> = std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

static DIRECT_UNPACK_STATE_GEN: std::sync::LazyLock<
    Mutex<std::collections::HashMap<i32, std::sync::Arc<std::sync::atomic::AtomicU64>>>,
> = std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

fn direct_unpack_state_gen_entry(nzb_id: i32) -> std::sync::Arc<std::sync::atomic::AtomicU64> {
    let mut map = DIRECT_UNPACK_STATE_GEN
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    map.entry(nzb_id)
        .or_insert_with(|| std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1)))
        .clone()
}

fn direct_unpack_state_gen_val(nzb_id: i32) -> u64 {
    direct_unpack_state_gen_entry(nzb_id).load(Ordering::Acquire)
}

fn direct_unpack_bump_state(nzb_id: i32) {
    direct_unpack_state_gen_entry(nzb_id).fetch_add(1, Ordering::Release);
}

fn direct_unpack_drop_state_gen(nzb_id: i32) {
    DIRECT_UNPACK_STATE_GEN
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&nzb_id);
}

fn direct_unpack_holds(
) -> std::sync::MutexGuard<'static, std::collections::HashMap<i32, DirectUnpackHoldState>> {
    DIRECT_UNPACK_HOLDS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn hold_path_filename(path: &[u8]) -> &[u8] {
    match path
        .iter()
        .rposition(|&b| b == crate::paths::PATH_SEPARATOR)
    {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

/// Marks `full_path` (a damaged volume of download `nzb_id`) as not readable by direct unpack.
pub(crate) fn direct_unpack_hold(nzb_id: i32, full_path: &[u8]) {
    let held = {
        let mut map = direct_unpack_holds();
        let st = map.entry(nzb_id).or_default();
        if splice_takes_hold(st, full_path) {
            return;
        }
        if !st.held.iter().any(|p| p == full_path) {
            st.held.push(full_path.to_vec());
            st.repaired.remove(full_path);
        }
        !st.held.is_empty()
    };
    crate::liveorder::set_unpack_has_holds(nzb_id, held);
    direct_unpack_bump_state(nzb_id);
}

/// A volume going dead after the extraction gave its damaged volumes up for a splice (the live
/// repair starts the splice while the download goes on): another copy's video completes the
/// member, so the volume is answered missing like those given up then, and never held for a
/// repair nothing waits for (post-processing would repair it after the download).
fn splice_takes_hold(st: &mut DirectUnpackHoldState, full_path: &[u8]) -> bool {
    if !st.splice_wanted {
        return false;
    }
    if !st.splice_unread.iter().any(|p| p == full_path) {
        st.splice_unread.push(full_path.to_vec());
    }
    true
}

/// Holds `full_path` and records its lost byte ranges (`offset`, `len`), so extraction can run
/// past them while the volume is repaired.
pub(crate) fn direct_unpack_hold_with_holes(nzb_id: i32, full_path: &[u8], holes: Vec<(u64, u64)>) {
    let held = {
        let mut map = direct_unpack_holds();
        let st = map.entry(nzb_id).or_default();
        if splice_takes_hold(st, full_path) {
            return;
        }
        if !st.held.iter().any(|p| p == full_path) {
            st.held.push(full_path.to_vec());
            st.repaired.remove(full_path);
        }
        if holes.is_empty() {
            st.holes.remove(full_path);
        } else {
            st.holes.insert(full_path.to_vec(), holes);
        }
        !st.held.is_empty()
    };
    crate::liveorder::set_unpack_has_holds(nzb_id, held);
    direct_unpack_bump_state(nzb_id);
}

/// Replaces the lost ranges of a volume still on hold with `holes`; false when the hold is gone
/// (a repair released it, or the download ended), so nothing is held again.
pub(crate) fn direct_unpack_widen_hold(nzb_id: i32, full_path: &[u8], holes: Vec<(u64, u64)>) -> bool {
    let mut map = direct_unpack_holds();
    let Some(st) = map.get_mut(&nzb_id) else {
        return false;
    };
    if !st.held.iter().any(|p| p == full_path) {
        return false;
    }
    if holes.is_empty() {
        st.holes.remove(full_path);
    } else {
        st.holes.insert(full_path.to_vec(), holes);
        // The unpack thread picks this up like a release: a wait on it ends, a first volume
        // is queued for extraction.
        st.released.push(hold_path_filename(full_path).to_vec());
    }
    drop(map);
    direct_unpack_bump_state(nzb_id);
    true
}

/// Holds `full_path` again with its lost ranges after a restart, unless the download is over or
/// abandoned: nothing would release a new hold then (post-processing only waits for holds the
/// download left), so the refill reads the volume as it is. One lock, so `NzbDownloaded` sees
/// either no hold or this one.
fn direct_unpack_rehold(nzb_id: i32, full_path: &[u8], holes: Vec<(u64, u64)>) -> bool {
    let held = {
        let mut map = direct_unpack_holds();
        let st = map.entry(nzb_id).or_default();
        if st.download_finished || st.abandoned || holes.is_empty() {
            return false;
        }
        if !st.held.iter().any(|p| p == full_path) {
            st.held.push(full_path.to_vec());
            st.repaired.remove(full_path);
        }
        st.holes.insert(full_path.to_vec(), holes);
        !st.held.is_empty()
    };
    crate::liveorder::set_unpack_has_holds(nzb_id, held);
    direct_unpack_bump_state(nzb_id);
    true
}

fn path_bytes(path: &std::path::Path) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        path.to_string_lossy().as_bytes().to_vec()
    }
}

/// Direct unpack found bytes of volume `full_path` wrong on its own (see
/// `VolumeFeed::declare_damaged`): holds it with `holes` added to its known lost ranges, also
/// after the download ended (post-processing then repairs the download first and releases
/// it, see `prepost`), and marks the job's damage as found by the extraction. False when the
/// holds were given up: nothing repairs the volume any more. True without a hold once
/// post-processing resumed direct unpack after its repair stages: the volume is repaired.
pub(crate) fn direct_unpack_declare_damaged(nzb_id: i32, full_path: &[u8], holes: Vec<(u64, u64)>) -> bool {
    let held = {
        let mut map = direct_unpack_holds();
        let st = map.entry(nzb_id).or_default();
        if st.abandoned {
            return false;
        }
        if st.resumed_after_repair {
            // Post-processing ran its repair stages before it resumed direct unpack: the volume on
            // disk is as repaired as it gets, so it is read back now (holding it would wait for a
            // repair that never comes). A member still bad after that fails.
            return true;
        }
        if !st.held.iter().any(|p| p == full_path) {
            st.held.push(full_path.to_vec());
            st.repaired.remove(full_path);
        }
        if !st.declared.iter().any(|p| p == full_path) {
            st.declared.push(full_path.to_vec());
        }
        if !holes.is_empty() {
            let known = st.holes.entry(full_path.to_vec()).or_default();
            known.extend(holes);
            known.sort_unstable();
            let mut merged: Vec<(u64, u64)> = Vec::with_capacity(known.len());
            for &(off, len) in known.iter() {
                match merged.last_mut() {
                    Some((o, l)) if off <= *o + *l => *l = (*l).max(off + len - *o),
                    _ => merged.push((off, len)),
                }
            }
            *known = merged;
        }
        if st.download_finished {
            st.awaiting_repair = true;
        }
        !st.held.is_empty()
    };
    crate::liveorder::set_unpack_has_holds(nzb_id, held);
    direct_unpack_bump_state(nzb_id);
    true
}

/// Releases the volumes direct unpack of `nzb_id` declared damaged whose declared ranges
/// live PAR has verified good on disk since (it repaired them while downloading, decode-ahead
/// rebuilt them, or the damage was not real): nothing else would release them before the
/// post-processing repair, and a hold nothing releases stops the job.
fn release_declared_verified(nzb_id: i32) {
    let candidates: Vec<(Vec<u8>, Vec<(u64, u64)>)> = {
        let map = direct_unpack_holds();
        let Some(st) = map.get(&nzb_id) else {
            return;
        };
        st.declared
            .iter()
            .filter(|p| st.held.contains(p))
            .filter_map(|p| st.holes.get(p).map(|h| (p.clone(), h.clone())))
            .collect()
    };
    for (path, holes) in candidates {
        let name = hold_path_filename(&path);
        if crate::parchecker::streaming_session_ranges_good(nzb_id, name, &holes) {
            direct_unpack_release_path(&path);
        }
    }
}

/// True while a volume direct unpack of `nzb_id` found damaged on its own
/// (`direct_unpack_declare_damaged`) is still held: the download's health does not show that
/// damage, so only a par-check (or a twin) can repair it.
pub(crate) fn direct_unpack_declared_damage(nzb_id: i32) -> bool {
    direct_unpack_holds()
        .get(&nzb_id)
        .is_some_and(|st| st.declared.iter().any(|p| st.held.contains(p)))
}

/// `None` when `full_path` is not on hold; otherwise its recorded lost ranges (empty when they
/// are not known, in which case extraction waits for the repair).
pub(crate) fn direct_unpack_hole_view(full_path: &[u8]) -> Option<Vec<(u64, u64)>> {
    let map = direct_unpack_holds();
    map.values().find_map(|st| {
        st.held
            .iter()
            .any(|p| p == full_path)
            .then(|| st.holes.get(full_path).cloned().unwrap_or_default())
    })
}

fn direct_unpack_mark_downloaded(nzb_id: i32) {
    direct_unpack_holds()
        .entry(nzb_id)
        .or_default()
        .download_finished = true;
    direct_unpack_bump_state(nzb_id);
    // Nothing is written any more: extractions parked on a volume being written look again.
    crate::livewrite::forget(nzb_id);
}

fn direct_unpack_download_finished(nzb_id: i32) -> bool {
    direct_unpack_holds()
        .get(&nzb_id)
        .is_some_and(|st| st.download_finished)
}

fn direct_unpack_mark_rar_volumes_finished(nzb_id: i32) {
    direct_unpack_holds()
        .entry(nzb_id)
        .or_default()
        .rar_volumes_finished = true;
    direct_unpack_bump_state(nzb_id);
}

fn direct_unpack_rar_volumes_finished(nzb_id: i32) -> bool {
    direct_unpack_holds()
        .get(&nzb_id)
        .is_some_and(|st| st.rar_volumes_finished)
}

/// True only for filenames with a known non-RAR extension. Unknown or obfuscated names return
/// `false` so `rar_volumes_finished` stays conservative until they are renamed or downloaded.
fn is_known_non_rar_file(filename: &[u8]) -> bool {
    if crate::filetypes::is_rar_file(filename) {
        return false;
    }
    let Some(dot) = filename.iter().rposition(|&b| b == b'.') else {
        return false;
    };
    let ext = &filename[dot + 1..];
    const KNOWN_NON_RAR: &[&[u8]] = &[
        b"par2", b"par", b"nfo", b"sfv", b"srr", b"srs", b"nzb", b"txt", b"jpg", b"jpeg", b"png",
        b"gif", b"bmp", b"srt", b"sub", b"idx", b"sup", b"ass", b"ssa", b"mkv", b"mp4", b"avi",
        b"m4v", b"mov", b"wmv", b"ts", b"m2ts", b"flac", b"mp3", b"xml", b"diz", b"url", b"htm",
        b"html", b"md5", b"sha1", b"sha256", b"log", b"cue", b"m3u", b"m3u8",
    ];
    KNOWN_NON_RAR
        .iter()
        .any(|known| ext.eq_ignore_ascii_case(known))
}

/// Returns `<QueueDir>/partial` when `QueueDir` is configured, for cleaning up any matching
/// split persistent metadata directories.
fn queue_partial_meta_parent(queue_dir: &[u8]) -> Option<std::path::PathBuf> {
    crate::unpack::queue_partial_meta_parent(queue_dir)
}

/// Pure device-comparison predicate for [`persistent_meta_parent_for_dest`].
#[cfg(unix)]
fn select_split_meta_parent(
    qpath: &std::path::Path,
    queue_dev: u64,
    dest_dev: u64,
) -> Option<std::path::PathBuf> {
    (queue_dev != dest_dev).then(|| qpath.join("partial"))
}

/// Returns `<QueueDir>/partial` when `QueueDir` is configured, exists as a writable directory,
/// and resides on a different filesystem (`st_dev`) than `dest`. Keeping persistent partial
/// `state/` + `anchors/` on a faster local device (such as NVMe `QueueDir`) avoids slow fsync
/// latency on bulk array storage while staged outputs stay on `dest`'s filesystem for rename.
fn persistent_meta_parent_for_dest(
    queue_dir: &[u8],
    dest: &std::path::Path,
) -> Option<std::path::PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;
        let q = cstr::until_nul(queue_dir);
        if q.is_empty() {
            return None;
        }
        let qpath = crate::fsops::path(q);
        let qmeta = std::fs::metadata(qpath).ok()?;
        if !qmeta.is_dir() {
            return None;
        }
        let c_qpath = std::ffi::CString::new(qpath.as_os_str().as_bytes()).ok()?;
        // SAFETY: `c_qpath` is a valid NUL-terminated path.
        if unsafe { libc::access(c_qpath.as_ptr(), libc::W_OK | libc::X_OK) } != 0 {
            return None;
        }
        let dmeta = std::fs::metadata(dest).ok()?;
        select_split_meta_parent(qpath, qmeta.dev(), dmeta.dev())
    }
    #[cfg(not(unix))]
    {
        let _ = (queue_dir, dest);
        None
    }
}

/// Returns `true` when `nzb_ptr` has at least one completed RAR volume and no remaining queued file that
/// could be a RAR volume (excluding `finished_file_id` which just completed cleanly).
fn all_rar_volumes_finished_in_nzb(
    host: &QueueSubsysHost,
    nzb_ptr: NzbRef,
    finished_file_id: Option<i32>,
    finished_was_rar: bool,
) -> bool {
    let has_completed_rar = finished_was_rar
        || (0..host.nzb_completed_files_len(nzb_ptr))
            .any(|i| crate::filetypes::is_rar_file(&host.nzb_completed_file_at(nzb_ptr, i).filename));
    if !has_completed_rar {
        return false;
    }
    for i in 0..host.nzb_file_len(nzb_ptr) {
        let f = host.file_snap(host.nzb_file_at(nzb_ptr, i));
        if f.deleted || f.par_file || finished_file_id == Some(f.id) {
            continue;
        }
        if !is_known_non_rar_file(&f.filename) {
            return false;
        }
    }
    true
}

/// True once post-processing gave the damaged volumes of `nzb_id` up: for a splice, or abandoned.
fn direct_unpack_gave_up(nzb_id: i32) -> bool {
    direct_unpack_holds()
        .get(&nzb_id)
        .is_some_and(|st| st.splice_wanted || st.abandoned)
}

fn direct_unpack_abandoned(nzb_id: i32) -> bool {
    direct_unpack_holds()
        .get(&nzb_id)
        .is_some_and(|st| st.abandoned)
}

/// True while `full_path` is a damaged volume waiting for its repair.
pub(crate) fn direct_unpack_is_held_path(full_path: &[u8]) -> bool {
    direct_unpack_holds()
        .values()
        .any(|st| st.held.iter().any(|p| p == full_path))
}

/// True when download `nzb_id` has volumes on hold.
pub(crate) fn direct_unpack_has_holds(nzb_id: i32) -> bool {
    direct_unpack_holds()
        .get(&nzb_id)
        .is_some_and(|st| !st.held.is_empty())
}

/// The rebuilt stand-in for dead volume `full_path` of download `nzb_id`, if one was handed over.
pub(crate) fn direct_unpack_virtual(nzb_id: i32, full_path: &[u8]) -> Option<crate::deadvolume::VirtualVolume> {
    direct_unpack_holds()
        .get(&nzb_id)
        .and_then(|st| {
            // Names may differ in case between the extractor and the dead job (see set_virtual).
            st.virtuals.get(full_path).or_else(|| {
                st.virtuals.iter().find(|(k, _)| k.eq_ignore_ascii_case(full_path)).map(|(_, v)| v)
            })
            // One handed over before its borrow finished, with holes.
            .or_else(|| case_blind(&st.offered, full_path))
            .cloned()
        })
}

/// True when every file direct unpack of `nzb_id` still holds is a file that never reached the
/// disk under a name that is not a RAR volume's (an obfuscated stand-in held in case it was a
/// volume). Releasing those is safe: a volume the extraction really needs then shows as missing
/// and the extraction fails as it would have, while one it never needed lets it finish.
pub(crate) fn direct_unpack_holds_only_absent_stand_ins(nzb_id: i32) -> bool {
    direct_unpack_holds().get(&nzb_id).is_some_and(|st| {
        !st.held.is_empty()
            && st.held.iter().all(|p| {
                !crate::filetypes::is_rar_file(hold_path_filename(p))
                    && !crate::fsops::path(p).exists()
            })
    })
}

/// Downloads that had dead volumes rebuilt from a duplicate, with how many. Kept past the end
/// of direct unpack (which forgets its holds) so post-processing can tell why par-check failed.
fn dead_volumes_borrowed(
) -> std::sync::MutexGuard<'static, std::collections::HashMap<i32, usize>> {
    static MAP: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<i32, usize>>> =
        std::sync::OnceLock::new();
    MAP.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Downloads whose dead volumes were placed in a duplicate's video by a repair still running.
fn dead_volume_borrows() -> std::sync::MutexGuard<'static, std::collections::HashSet<i32>> {
    static SET: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<i32>>> =
        std::sync::OnceLock::new();
    SET.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// What live repair runs found of each donor's video, by (download, donor's queued nzb file),
/// while dead volumes waited for it: `Err(n)`, the runs in which it did not match;
/// `Ok(())` once it matched (see [`note_dead_volume_donor_identity`]).
fn dead_volume_donor_identities() -> std::sync::MutexGuard<
    'static,
    std::collections::HashMap<(i32, Vec<u8>), Result<(), u32>>,
> {
    static MAP: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<(i32, Vec<u8>), Result<(), u32>>>,
    > = std::sync::OnceLock::new();
    MAP.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Runs in which a donor must fail the identity check before it counts as unable to lend. Only
/// a check that compared in full counts (`streamrepair::DonorCheck::Differs`: donor bytes that
/// arrived whole against target bytes on disk, or a payload of another size); one that could not
/// run in full counts for nothing and is retried by a later run.
pub(crate) const DEAD_VOLUME_DONOR_MISMATCH_RUNS: u32 = 2;

/// Records what a live repair run of download `nzb_id` found of the video in the donor whose
/// queued nzb file is `donor` while dead volumes waited for it: `confirmed` is a check that
/// matched, otherwise one that compared in full and differed (inconclusive checks are not
/// recorded at all). A match is kept for good. Before any match, mismatches are counted.
pub(crate) fn note_dead_volume_donor_identity(nzb_id: i32, donor: &[u8], confirmed: bool) {
    let mut map = dead_volume_donor_identities();
    let entry = map.entry((nzb_id, donor.to_vec())).or_insert(Err(0));
    if confirmed {
        *entry = Ok(());
    } else if let Err(n) = entry {
        *n += 1;
    }
}

/// True when the donor whose queued nzb file is `donor` failed the identity check of
/// download `nzb_id`'s dead volumes in [`DEAD_VOLUME_DONOR_MISMATCH_RUNS`] runs and never
/// passed it: it holds another video and cannot lend them.
pub(crate) fn dead_volume_donor_mismatched(nzb_id: i32, donor: &[u8]) -> bool {
    !donor.is_empty()
        && dead_volume_donor_identities()
            .get(&(nzb_id, donor.to_vec()))
            .is_some_and(|r| matches!(r, Err(n) if *n >= DEAD_VOLUME_DONOR_MISMATCH_RUNS))
}

/// (download, donor NZBID) pairs whose video a live repair run checked against the download's
/// own bytes and found the same, with no check of that run finding it different (see
/// [`dead_volume_donor_confirmed`]).
fn dead_volume_donor_confirmations(
) -> std::sync::MutexGuard<'static, std::collections::HashMap<(i32, i32), i64>> {
    static SET: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<(i32, i32), i64>>> =
        std::sync::OnceLock::new();
    SET.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Bumped by every pack merge or split ([`forget_dead_volume_confirmations_of`]), under the
/// confirmations lock and, at its callers, the queue lock. One counter for all downloads, on
/// purpose: merge and split come only from user edits, and a run of another download that
/// loses its match to one simply records it on its next run.
static DEAD_VOLUME_CONFIRMATION_GENERATION: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// The merge/split generation a repair run captures before it checks a donor: a match it found
/// is recorded only while no merge or split ran since ([`note_dead_volume_donor_confirmed_at`]),
/// so a cancelled helper reaped after a merge or split never brings back a match made on the
/// earlier files (Codex review of 575facfb).
pub(crate) fn dead_volume_confirmation_generation() -> u64 {
    DEAD_VOLUME_CONFIRMATION_GENERATION.load(std::sync::atomic::Ordering::SeqCst)
}

/// Records that donor `donor_id`'s video matched download `nzb_id`'s video of `payload_size`
/// bytes (see [`dead_volume_donor_confirmed`]). Live runs use
/// [`note_dead_volume_donor_confirmed_at`].
#[cfg(test)]
pub(crate) fn note_dead_volume_donor_confirmed(nzb_id: i32, donor_id: i32, payload_size: i64) {
    if donor_id > 0 {
        dead_volume_donor_confirmations().insert((nzb_id, donor_id), payload_size);
    }
}

/// [`note_dead_volume_donor_confirmed`] for a match found by a run that captured merge/split
/// `generation` before its check: records nothing, and returns false, once a merge or split ran
/// since (the check compared files that changed).
pub(crate) fn note_dead_volume_donor_confirmed_at(
    nzb_id: i32,
    donor_id: i32,
    payload_size: i64,
    generation: u64,
) -> bool {
    let mut set = dead_volume_donor_confirmations();
    if donor_id <= 0 || dead_volume_confirmation_generation() != generation {
        return false;
    }
    set.insert((nzb_id, donor_id), payload_size);
    true
}

/// Forgets that donor `donor_id`'s video matched download `nzb_id`'s: a later check compared it
/// in full and found it different.
pub(crate) fn forget_dead_volume_donor_confirmed(nzb_id: i32, donor_id: i32) {
    dead_volume_donor_confirmations().remove(&(nzb_id, donor_id));
}

/// Forgets every video match download or donor `nzb_id` takes part in: a pack merge or split
/// changed its files, so a match made on its earlier files proves nothing of them now.
pub(crate) fn forget_dead_volume_confirmations_of(nzb_id: i32) {
    let mut set = dead_volume_donor_confirmations();
    set.retain(|&(id, donor), _| id != nzb_id && donor != nzb_id);
    DEAD_VOLUME_CONFIRMATION_GENERATION.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

/// True when the video of donor `donor_id` matched the one of download `nzb_id` in an earlier
/// live repair run, by a check that compared in full, and no check of that run found it
/// different. A later dead volume then has none of the download's own bytes around it to
/// compare (the primary died for good), and the donor lends it still (failover-continue).
/// Keyed by NZBID, which no later copy reuses.
/// Returns the payload size the match was for.
pub(crate) fn dead_volume_donor_confirmed(nzb_id: i32, donor_id: i32) -> Option<i64> {
    (donor_id > 0)
        .then(|| dead_volume_donor_confirmations().get(&(nzb_id, donor_id)).copied())
        .flatten()
}

/// True when the donor whose queued nzb file is `donor` failed the identity check of download
/// `nzb_id`'s dead volumes at least once and never passed it (see
/// [`dead_volume_donor_mismatched`] for the verdict that it cannot lend).
pub(crate) fn dead_volume_donor_mismatch_seen(nzb_id: i32, donor: &[u8]) -> bool {
    !donor.is_empty()
        && dead_volume_donor_identities()
            .get(&(nzb_id, donor.to_vec()))
            .is_some_and(|r| matches!(r, Err(n) if *n >= 1))
}

/// True when some donor's video matched the one of download `nzb_id` while dead volumes waited
/// for it: that donor lends them.
pub(crate) fn dead_volume_any_donor_confirmed(nzb_id: i32) -> bool {
    dead_volume_donor_identities()
        .iter()
        .any(|((id, _), r)| *id == nzb_id && r.is_ok())
}

/// Live repair runs of download `nzb_id` in which the donor whose queued nzb file is `donor`
/// was skipped because none of its sampled articles exists on any server, by (download,
/// donor); a run that found it alive clears the count (see [`dead_volume_donor_gone`]).
fn dead_volume_donors_gone(
) -> std::sync::MutexGuard<'static, std::collections::HashMap<(i32, Vec<u8>), u32>> {
    static MAP: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<(i32, Vec<u8>), u32>>> =
        std::sync::OnceLock::new();
    MAP.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Records what a live repair run of download `nzb_id` found of the donor whose queued nzb file
/// is `donor`: `gone`, none of its sampled articles exists on any server.
pub(crate) fn note_dead_volume_donor_gone(nzb_id: i32, donor: &[u8], gone: bool) {
    if nzb_id <= 0 || donor.is_empty() {
        return;
    }
    let mut map = dead_volume_donors_gone();
    if gone {
        *map.entry((nzb_id, donor.to_vec())).or_insert(0) += 1;
    } else {
        map.remove(&(nzb_id, donor.to_vec()));
    }
}

/// True when the donor whose queued nzb file is `donor` was found gone from every server (none
/// of its sampled articles exists) in [`DEAD_VOLUME_DONOR_MISMATCH_RUNS`] live repair runs of
/// download `nzb_id` in a row: it lends nothing, whatever video it holds (soak r0012: a borrow
/// from such a copy stayed under way for ever, and the extraction waited on it).
pub(crate) fn dead_volume_donor_gone(nzb_id: i32, donor: &[u8]) -> bool {
    !donor.is_empty()
        && dead_volume_donors_gone()
            .get(&(nzb_id, donor.to_vec()))
            .is_some_and(|n| *n >= DEAD_VOLUME_DONOR_MISMATCH_RUNS)
}

/// How long a registered splice waits for a repair run to take it up before it is given up
/// (the extraction then fails as if no copy completed it). Waiting in the post-processing
/// queue behind other jobs' repairs counts too, so it is generous: it bounds a wait nothing
/// will end, not a slow one.
const SPLICE_PENDING_MAX: Duration = Duration::from_secs(3_600);

/// Gives up the splice of `nzb_id` if no repair run took it up yet (still pending), under the
/// one lock a run takes it with ([`direct_unpack_take_splice`]); false once a run has it.
fn direct_unpack_splice_expire(nzb_id: i32) -> bool {
    let mut map = direct_unpack_holds();
    let Some(st) = map.get_mut(&nzb_id) else {
        return false;
    };
    match st.splice.as_mut() {
        Some(t) if t.state == SpliceState::Pending => {
            t.state = SpliceState::Failed;
            st.awaiting_repair = false;
            true
        }
        _ => false,
    }
}

/// True when the donor whose queued nzb file is `donor` cannot lend the dead volumes of
/// download `nzb_id` (its video differs, [`dead_volume_donor_mismatched`], or its articles are
/// gone, [`dead_volume_donor_gone`]) and no other donor lends them
/// either: none matched, and direct unpack holds no volume rebuilt from one. (A repair run
/// under way says nothing of that: every run marks a borrow under way, also one that only
/// checks the mismatched donor again, and runs follow each other closely.)
pub(crate) fn dead_volume_donor_cannot_lend(nzb_id: i32, donor: &[u8]) -> bool {
    (dead_volume_donor_mismatched(nzb_id, donor) || dead_volume_donor_gone(nzb_id, donor))
        && !dead_volume_rebuilt(nzb_id)
        && !dead_volume_any_donor_confirmed(nzb_id)
}

/// True once direct unpack of download `nzb_id` holds a dead volume rebuilt from a duplicate.
fn dead_volume_rebuilt(nzb_id: i32) -> bool {
    // A volume handed over before its borrow finished proves nothing of the donor: it is
    // offered before any donor is read.
    direct_unpack_holds()
        .get(&nzb_id)
        .is_some_and(|st| !st.virtuals.is_empty())
}

/// Forgets what was found of the donors of download `nzb_id` and whether the queue kept it for
/// them: it left the queue, or came back to it from history to start over.
pub(crate) fn forget_dead_volume_verdicts(nzb_id: i32) {
    forget_dead_volume_verdicts_with_cut(nzb_id, true);
}

fn forget_dead_volume_verdicts_with_cut(nzb_id: i32, forget_cut: bool) {
    crate::restartlend::forget(nzb_id);
    crate::streamrepair::forget_donor_maps(nzb_id);
    crate::streamrepair::forget_header_passwords(nzb_id);
    if forget_cut {
        crate::frontiercut::forget(nzb_id);
    }
    dead_volume_donor_identities().retain(|(id, _), _| *id != nzb_id);
    dead_volume_donors_gone().retain(|(id, _), _| *id != nzb_id);
    dead_volume_donor_confirmations().retain(|(id, _), _| *id != nzb_id);
    crate::queuecoord::forget_kept_for_borrowing(nzb_id);
    crate::streamrepair_coord::expire_batched();
}

/// Forgets what was put back into the volumes of download `nzb_id` (dead volumes read
/// borrowed, volume ends rebuilt): it left the queue, or starts over, and a fresh attempt must
/// not skip par-check over an earlier one's repairs.
pub(crate) fn forget_put_back(nzb_id: i32) {
    let _ = take_dead_volumes_borrowed(nzb_id);
    let _ = take_volume_end_rebuilt(nzb_id);
}

/// Marks (or clears) a borrow of dead volumes of download `nzb_id` in progress.
pub(crate) fn note_dead_volume_borrow(nzb_id: i32, underway: bool) {
    if underway {
        dead_volume_borrows().insert(nzb_id);
    } else {
        dead_volume_borrows().remove(&nzb_id);
    }
}

/// Persists [`crate::donorkind::ARCHIVE_ENCRYPTED_PARAM`] on `nzb_id`:
/// `"yes"` is sticky; `"no"` only writes when not already `"yes"` (allowing
/// runtime header inspection to refute a speculative `DupeEncrypted7z` without
/// clearing a confirmed encrypted archive in a multi-archive NZB).
pub(crate) fn record_archive_encrypted(host: &QueueSubsysHost, nzb_id: i32, encrypted: bool) {
    use crate::donorkind::ARCHIVE_ENCRYPTED_PARAM;
    if nzb_id <= 0 {
        return;
    }
    host.with_locked_queue(|dq_ptr| {
        let q_ptr = host.queue_find_by_id(dq_ptr, nzb_id);
        let (nzb_ptr, in_history) = if q_ptr.is_some() {
            (q_ptr, false)
        } else {
            let hi_ptr = host.history_find_by_id(dq_ptr, nzb_id);
            if hi_ptr == 0 {
                return;
            }
            let hi = host.hist_item_snap(hi_ptr);
            if hi.kind != crate::queuesubsys_host::HK_NZB
                && hi.kind != crate::queuesubsys_host::HK_URL
            {
                return;
            }
            let p = NzbRef::from_addr(hi.inner_ptr);
            if p.is_none() {
                return;
            }
            (p, true)
        };
        let cur = host.nzb_get_param(nzb_ptr, ARCHIVE_ENCRYPTED_PARAM);
        let cur_trimmed = cur.as_deref().map(|v| v.trim_ascii());
        if cur_trimmed.is_some_and(|v| v.eq_ignore_ascii_case(b"yes")) {
            return;
        }
        if !encrypted && cur_trimmed.is_some_and(|v| v.eq_ignore_ascii_case(b"no")) {
            return;
        }
        let want: &[u8] = if encrypted { b"yes" } else { b"no" };
        host.nzb_set_param(nzb_ptr, ARCHIVE_ENCRYPTED_PARAM, Some(want));
        host.nzb_set_int(nzb_ptr, crate::queuesubsys_host::NZB_INT_CHANGED, 1);
        if in_history {
            host.dq_history_changed(dq_ptr);
        }
        host.dq_save(dq_ptr);
    });
}

/// Calls [`record_archive_encrypted`] against the active daemon queue, if any.
pub(crate) fn record_archive_encrypted_active(nzb_id: i32, encrypted: bool) {
    #[cfg(unix)]
    if let Some(host) = crate::ffi::queue_host() {
        record_archive_encrypted(&host, nzb_id, encrypted);
    }
    #[cfg(not(unix))]
    let _ = (nzb_id, encrypted);
}

fn locked_archives() -> std::sync::MutexGuard<'static, std::collections::HashSet<i32>> {
    static SET: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<i32>>> =
        std::sync::OnceLock::new();
    SET.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Whether direct unpack of download `nzb_id` stopped because its archive needs a password
/// that neither its nzb nor `UnpackPassFile` can give (encrypted headers, say): the download
/// can never be extracted, so the queue fails it over now instead of downloading it whole.
/// Answered once: the mark is cleared as it is read.
pub(crate) fn take_direct_unpack_locked(nzb_id: i32) -> bool {
    locked_archives().remove(&nzb_id)
}

/// Whether a direct unpack failure means the download can never be extracted.
fn failure_locks_archive(
    failure: &crate::progressive_unpack::Failure,
    password: &[u8],
    pass_file_set: bool,
) -> bool {
    *failure == crate::progressive_unpack::Failure::PasswordRequired
        && password.is_empty()
        && !pass_file_set
}

/// True while dead volumes of download `nzb_id` are being borrowed from a duplicate, or once
/// direct unpack reads one rebuilt: replacing the download would throw that away.
pub(crate) fn dead_volume_borrow_underway(nzb_id: i32) -> bool {
    dead_volume_borrows().contains(&nzb_id)
        || direct_unpack_holds()
            .get(&nzb_id)
            .is_some_and(|st| !st.virtuals.is_empty() || !st.offered.is_empty())
}

/// How many dead volumes of download `nzb_id` were rebuilt from a duplicate (0 if none), once:
/// the count is forgotten as it is read.
pub(crate) fn take_dead_volumes_borrowed(nzb_id: i32) -> usize {
    dead_volumes_borrowed().remove(&nzb_id).unwrap_or(0)
}

/// Downloads with a RAR volume end rebuilt from a sibling volume (see
/// `deadvolume::restore_tail_from_sibling`): par2 sees the rebuilt bytes as damage when the
/// sibling's quick-open record differs, though the extraction read them fine.
fn volume_ends_rebuilt() -> std::sync::MutexGuard<'static, std::collections::HashSet<i32>> {
    static SET: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<i32>>> =
        std::sync::OnceLock::new();
    SET.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Notes that a volume end of download `nzb_id` was rebuilt from a sibling volume.
pub(crate) fn note_volume_end_rebuilt(nzb_id: i32) {
    volume_ends_rebuilt().insert(nzb_id);
}

/// True when a volume end of download `nzb_id` was rebuilt from a sibling volume, once: it is
/// forgotten as it is read.
pub(crate) fn take_volume_end_rebuilt(nzb_id: i32) -> bool {
    volume_ends_rebuilt().remove(&nzb_id)
}

/// True when a volume end of download `nzb_id` was rebuilt from a sibling volume, without
/// forgetting it (see [`take_volume_end_rebuilt`]).
pub(crate) fn volume_end_was_rebuilt(nzb_id: i32) -> bool {
    volume_ends_rebuilt().contains(&nzb_id)
}

/// How many dead volumes of download `nzb_id` direct unpack read borrowed, without forgetting
/// it (see [`take_dead_volumes_borrowed`]).
pub(crate) fn dead_volumes_borrowed_count(nzb_id: i32) -> usize {
    dead_volumes_borrowed().get(&nzb_id).copied().unwrap_or(0)
}

/// True while direct unpack of download `nzb_id` waits on a volume of which nothing is on disk
/// and that has no rebuilt stand-in yet: a later live repair may be able to place and borrow it
/// once the volumes before it have arrived.
pub(crate) fn direct_unpack_waits_on_dead_volume(nzb_id: i32) -> bool {
    let candidates: Vec<Vec<u8>> = direct_unpack_holds().get(&nzb_id).map_or_else(Vec::new, |st| {
        st.held
            .iter()
            // A volume handed over with holes still waits for the rest of its borrow.
            .filter(|p| !st.virtuals.contains_key(*p))
            .cloned()
            .collect()
    });
    // The disk is looked at after the holds lock is released.
    candidates
        .iter()
        .any(|p| !std::fs::metadata(crate::fsops::path(p)).is_ok_and(|m| m.len() > 0))
}

fn dead_volume_reruns() -> std::sync::MutexGuard<'static, std::collections::HashSet<i32>> {
    static RERUNS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<i32>>> =
        std::sync::OnceLock::new();
    RERUNS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Asks the running live repair of download `nzb_id` for one more pass: a volume arrived while
/// it ran, which may let a dead volume be placed.
pub(crate) fn request_dead_volume_rerun(nzb_id: i32) {
    dead_volume_reruns().insert(nzb_id);
}

/// True (once) when a pass was asked for since the last call.
pub(crate) fn take_dead_volume_rerun(nzb_id: i32) -> bool {
    dead_volume_reruns().remove(&nzb_id)
}

/// True when dead volume `full_path` already has a rebuilt stand-in.
pub(crate) fn direct_unpack_has_virtual(full_path: &[u8]) -> bool {
    direct_unpack_holds()
        .values()
        .any(|st| st.virtuals.keys().any(|k| k.eq_ignore_ascii_case(full_path)))
}

fn case_blind<'a>(
    map: &'a std::collections::HashMap<Vec<u8>, crate::deadvolume::VirtualVolume>,
    full_path: &[u8],
) -> Option<&'a crate::deadvolume::VirtualVolume> {
    map.get(full_path).or_else(|| {
        map.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(full_path))
            .map(|(_, v)| v)
    })
}

/// The stand-in for dead volume `full_path` of download `nzb_id` handed over before its borrow
/// finished (see [`direct_unpack_offer_virtual`]), if any.
#[cfg(test)]
pub(crate) fn direct_unpack_offered(
    nzb_id: i32,
    full_path: &[u8],
) -> Option<crate::deadvolume::VirtualVolume> {
    direct_unpack_holds()
        .get(&nzb_id)
        .and_then(|st| case_blind(&st.offered, full_path).cloned())
}

/// Hands direct unpack of download `nzb_id` a rebuilt stand-in for dead volume `full_path`
/// whose borrow has not finished: its `holes` are read as holes, so extraction goes on past
/// them instead of waiting at the volume. The volume stays held: the holes are patched into
/// the output once [`direct_unpack_set_virtual`] hands over the finished volume. Ignored once
/// a finished stand-in is there.
pub(crate) fn direct_unpack_offer_virtual(
    nzb_id: i32,
    full_path: &[u8],
    volume: crate::deadvolume::VirtualVolume,
) {
    let mut map = direct_unpack_holds();
    let st = map.entry(nzb_id).or_default();
    if case_blind(&st.virtuals, full_path).is_some() {
        return;
    }
    st.offered
        .retain(|k, _| !k.eq_ignore_ascii_case(full_path));
    st.offered.insert(full_path.to_vec(), volume);
    drop(map);
    direct_unpack_bump_state(nzb_id);
}

/// Hands direct unpack of download `nzb_id` a rebuilt stand-in for dead volume `full_path`,
/// releasing the volume from hold when one was set for it (a dead file with an obfuscated name
/// is held under that name instead, see below).
pub(crate) fn direct_unpack_set_virtual(
    nzb_id: i32,
    full_path: &[u8],
    volume: crate::deadvolume::VirtualVolume,
) {
    let held = {
        let mut map = direct_unpack_holds();
        let id = nzb_id;
        let st = map.entry(id).or_default();
        st.offered
            .retain(|k, _| !k.eq_ignore_ascii_case(full_path));
        st.virtuals.insert(full_path.to_vec(), volume);
        // counted once per volume, whatever the spelling
        crate::repairsummary::note_dead_volume(id, full_path);
        // The extractor derives volume names from part 1's spelling, a dead job keeps its posted
        // spelling: match the hold case-blind.
        if let Some(i) = st.held.iter().position(|p| p.eq_ignore_ascii_case(full_path)) {
            let held_path = st.held.remove(i);
            st.holes.remove(&held_path);
        } else if let Some(i) = st.held.iter().position(|p| {
            // A held part-numbered volume stands only for itself.
            !crate::fsops::path(p).exists()
                && crate::streamrepair::rar_part_number(hold_path_filename(p)).is_none()
        }) {
            // Under obfuscated names a dead file is held under its posted name, which tells nothing
            // of its place in the set: drop one held file of this download that never reached the
            // disk for each stand-in, so the holds still count the volumes that wait for a repair.
            // Its own name is never reported released: it is no archive to extract.
            let stand_in = st.held.remove(i);
            st.holes.remove(&stand_in);
        } else {
            // The volume arrived intact under a name not renamed yet: nothing was lost for it.
            return;
        }
        *dead_volumes_borrowed().entry(nzb_id).or_default() += 1;
        st.released.push(hold_path_filename(full_path).to_vec());
        if st.held.is_empty() {
            st.awaiting_repair = false;
        }
        !st.held.is_empty()
    };
    crate::liveorder::set_unpack_has_holds(nzb_id, held);
    direct_unpack_bump_state(nzb_id);
}

/// Releases one repaired volume by path. Returns true when it was on hold.
pub(crate) fn direct_unpack_release_path(full_path: &[u8]) -> bool {
    let settled = settle_offered(full_path);
    let released = {
        let mut map = direct_unpack_holds();
        let mut found = None;
        for (&nzb_id, st) in map.iter_mut() {
            if let Some(i) = st.held.iter().position(|p| p == full_path) {
                let path = st.held.remove(i);
                drop_offered(st, &path, settled.as_ref());
                st.holes.remove(&path);
                st.released.push(hold_path_filename(&path).to_vec());
                st.repaired.insert(path.clone());
                if st.held.is_empty() {
                    st.awaiting_repair = false;
                }
                found = Some((nzb_id, !st.held.is_empty()));
                break;
            }
        }
        found
    };
    if let Some((nzb_id, held)) = released {
        crate::liveorder::set_unpack_has_holds(nzb_id, held);
        direct_unpack_bump_state(nzb_id);
        true
    } else {
        false
    }
}

/// The stand-in for `full_path` handed over with holes, completed from the real volume now on
/// disk (recreated whole from a twin, or repaired by par2), if both are there. The extraction
/// may have read the stand-in already and recorded its holes against the stand-in's layout,
/// which for RAR5 has no part checksum and so starts its data at another offset than the real
/// volume: the real volume's data is copied into the stand-in's scratch file instead of
/// switching to the real file, so the recorded holes still name the right bytes. The real
/// volume must end like the stand-in and be long enough to hold its data; anything it gets
/// wrong is caught when the extracted file is verified.
fn settle_offered(full_path: &[u8]) -> Option<crate::deadvolume::VirtualVolume> {
    use std::io::{Read, Seek, SeekFrom, Write};
    let offered = direct_unpack_holds()
        .values()
        .find_map(|st| case_blind(&st.offered, full_path).cloned())?;
    let real = crate::fsops::path(full_path);
    let tail_len = offered.tail.len() as u64;
    let complete = (|| -> std::io::Result<Option<u32>> {
        let mut src = std::fs::File::open(real)?;
        let len = src.metadata()?.len();
        let Some(head_len) = len.checked_sub(offered.data_len + tail_len) else {
            return Ok(None);
        };
        let mut tail = vec![0u8; tail_len as usize];
        src.seek(SeekFrom::Start(len - tail_len))?;
        src.read_exact(&mut tail)?;
        if tail != offered.tail {
            return Ok(None);
        }
        src.seek(SeekFrom::Start(head_len))?;
        let mut dst = std::fs::OpenOptions::new().write(true).open(&offered.data)?;
        let mut hasher = crc32fast::Hasher::new();
        let mut buf = vec![0u8; 1 << 20];
        let mut left = offered.data_len;
        while left > 0 {
            let want = left.min(buf.len() as u64) as usize;
            let n = src.read(&mut buf[..want])?;
            if n == 0 {
                return Ok(None);
            }
            hasher.update(&buf[..n]);
            dst.write_all(&buf[..n])?;
            left -= n as u64;
        }
        dst.flush()?;
        Ok(Some(hasher.finalize()))
    })()
    .ok()
    .flatten();
    // A RAR 1.5-4 stand-in was handed over with part checksum 0 (not known yet); the finished
    // one carries the real one, as a reader that checks it (the copy path) needs.
    complete.map(|crc| crate::deadvolume::VirtualVolume {
        head: crate::deadvolume::with_part_crc(&offered.head, crc),
        holes: Vec::new(),
        ..offered
    })
}

/// Drops the stand-in for `path` handed over with holes, as its real volume is released: it
/// becomes a finished stand-in when `settled` completed it (see [`settle_offered`]), otherwise
/// it goes with its scratch file and the real volume answers.
fn drop_offered(
    st: &mut DirectUnpackHoldState,
    path: &[u8],
    settled: Option<&crate::deadvolume::VirtualVolume>,
) {
    let mut stale = Vec::new();
    st.offered.retain(|k, v| {
        let keep = !k.eq_ignore_ascii_case(path);
        if !keep {
            stale.push((k.clone(), v.data.clone()));
        }
        keep
    });
    for (key, data) in stale {
        match settled {
            Some(v) if v.data == data => {
                st.virtuals.insert(key, v.clone());
            }
            _ => {
                if crate::deadvolume::is_scratch(&data) {
                    let _ = std::fs::remove_file(&data);
                }
            }
        }
    }
}

/// Releases the held volumes of download `nzb_id` if every one of them is in `complete` (full
/// paths of volumes a repair completed); otherwise releases none. A partial release would let
/// direct unpack read on while post-processing goes on to a par2 repair, which may rewrite a
/// released volume it sees as damaged (a volume end rebuilt from a sibling) under the reader.
pub(crate) fn direct_unpack_release_if_all(nzb_id: i32, complete: &[Vec<u8>]) -> bool {
    let held: Vec<Vec<u8>> = match direct_unpack_holds().get(&nzb_id) {
        Some(st) if !st.held.is_empty() && st.held.iter().all(|p| complete.contains(p)) => {
            st.held.clone()
        }
        _ => return false,
    };
    for path in held {
        direct_unpack_release_path(&path);
    }
    true
}

/// Releases every held volume of download `nzb_id`: its repair succeeded (`repaired`), or only
/// obfuscated files that never arrived are held (they may not be volumes; not repaired).
pub(crate) fn direct_unpack_release_all(nzb_id: i32, repaired: bool) {
    {
        let mut map = direct_unpack_holds();
        if let Some(st) = map.get_mut(&nzb_id) {
            let held = std::mem::take(&mut st.held);
            st.holes.clear();
            for path in held {
                st.released.push(hold_path_filename(&path).to_vec());
                if repaired {
                    st.repaired.insert(path);
                }
            }
            st.awaiting_repair = false;
            st.resumed_after_repair = true;
        }
    }
    crate::liveorder::set_unpack_has_holds(nzb_id, false);
    direct_unpack_bump_state(nzb_id);
}

struct LiveHoldRun {
    nzb_id: i32,
    generation: crate::parlive::SessionGeneration,
    active: bool,
}
impl LiveHoldRun {
    fn finish(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        if let Some(state) = direct_unpack_holds().get_mut(&self.nzb_id) {
            if state.live_repair_generation == Some(self.generation) {
                state.live_repair_running = false;
                state.live_repair_generation = None;
            }
        }
    }
}
impl Drop for LiveHoldRun {
    fn drop(&mut self) {
        self.finish();
    }
}
struct LivePublication {
    targets: Vec<(i32, Vec<u8>)>,
    _admission: std::sync::Arc<crate::parlive::ControlLease>,
}
fn begin_live_hold_run(
    nzb_id: i32,
    generation: crate::parlive::SessionGeneration,
) -> Option<LiveHoldRun> {
    let mut map = direct_unpack_holds();
    let state = map.get_mut(&nzb_id)?;
    // Never alongside the download-end repair of the same download (checked under the
    // holds lock, which that repair also takes before it starts).
    if state.held.is_empty()
        || state.abandoned
        || state.live_repair_running
        || live_end_repair_running(nzb_id)
    {
        return None;
    }
    state.live_repair_running = true;
    state.live_repair_generation = Some(generation);
    Some(LiveHoldRun {
        nzb_id,
        generation,
        active: true,
    })
}
fn publish_live_holds(
    nzb_id: i32,
    generation: crate::parlive::SessionGeneration,
    targets: &[(i32, Vec<u8>)],
    verified: &[i32],
) -> usize {
    let settled: Vec<(&[u8], Option<crate::deadvolume::VirtualVolume>)> = targets
        .iter()
        .filter(|(id, _)| verified.contains(id))
        .map(|(_, path)| (path.as_slice(), settle_offered(path)))
        .collect();
    let mut map = direct_unpack_holds();
    let Some(state) = map.get_mut(&nzb_id) else {
        return 0;
    };
    if state.abandoned
        || !state.live_repair_running
        || state.live_repair_generation != Some(generation)
    {
        return 0;
    }
    let mut released = 0;
    for (id, path) in targets {
        if !verified.contains(id) {
            continue;
        }
        if let Some(index) = state.held.iter().position(|held| held == path) {
            let path = state.held.remove(index);
            let done = settled.iter().find(|(p, _)| *p == path.as_slice()).and_then(|(_, v)| v.as_ref());
            drop_offered(state, &path, done);
            state.released.push(hold_path_filename(&path).to_vec());
            state.repaired.insert(path);
            released += 1;
        }
    }
    if state.held.is_empty() {
        state.awaiting_repair = false;
    }
    released
}

/// Capture only completed targets while the caller owns the queue. The helper never takes it.
#[cfg(unix)]
fn live_repair_may_start(nzb: &crate::queuesubsys_host::NzbSnap) -> bool {
    // Ordinary postprocessing owns all mutation once its queued stage is taken.
    !nzb.has_post_info
        || (!nzb.post_working && nzb.post_stage == PostStage::Queued)
}

/// Post-processing waits while live work for `nzb_id` is still pending: completed files
/// not yet folded into the live session, or a live repair helper that is running. It waits
/// as long as the session makes progress (`streaming_session_progress_token`), so a
/// completion drain that is still reading is never cut off for a batch repair that would
/// read the whole download again; only 10 s without any progress hands the job over.
#[cfg(unix)]
pub(crate) fn live_repair_should_defer_post(nzb_id: i32) -> bool {
    let auto_par_repair = crate::options::active_options().is_some_and(|options| {
        options.scalars().par_repair != 0
            && options.scalars().par_check != crate::queuesubsys_host::PC_MANUAL
    });
    live_repair_should_defer_post_inner(nzb_id, auto_par_repair, crate::options::live_par_repair())
}

#[cfg(unix)]
fn live_repair_should_defer_post_inner(
    nzb_id: i32,
    auto_par_repair: bool,
    live_par_enabled: bool,
) -> bool {
    type Since = std::collections::HashMap<i32, (std::time::Instant, Option<u64>)>;
    static SINCE: std::sync::LazyLock<Mutex<Since>> =
        std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));
    const LIMIT: Duration = Duration::from_secs(10);
    // A running download-end repair is waited for while it progresses: never cut off
    // mid-decode, and its own wait does not start the clock below.
    match live_end_repair_defers_post(nzb_id) {
        Some(true) => return true,
        Some(false) => {}
        None => {}
    }
    let running = direct_unpack_holds()
        .get(&nzb_id)
        .is_some_and(|state| state.live_repair_running);
    // A download-end live repair that can start now finishes the job from the live
    // syndromes: wait (boundedly) for it to start rather than starting a batch repair. Not
    // when it failed or its targets cannot be resolved, nor when automatic repair is off.
    let end_repair_due = live_end_repair_defers_post(nzb_id).is_none()
        && auto_par_repair
        && crate::parchecker::streaming_session_download_end_targets(nzb_id).is_some();
    let checkpoint_pending = auto_par_repair
        && live_par_enabled
        && crate::parchecker::streaming_has_checkpoint(nzb_id)
        && !crate::queuecoord::live_start_refused_for_good(nzb_id)
        && !crate::parchecker::live_refused_for_good(nzb_id);
    let pending = running
        || crate::parchecker::streaming_session_pending_completed_jobs().contains(&nzb_id)
        || crate::parchecker::streaming_session_completion_drain_active(nzb_id)
        || end_repair_due
        || checkpoint_pending;
    let mut since = SINCE.lock().unwrap_or_else(|e| e.into_inner());
    if !pending {
        since.remove(&nzb_id);
        return false;
    }
    let progress = crate::parchecker::streaming_session_progress_token(nzb_id);
    let now = std::time::Instant::now();
    let clock = since.entry(nzb_id).or_insert((now, progress));
    if progress.is_some() && clock.1 != progress {
        // Still working: the stall clock starts again.
        *clock = (now, progress);
    }
    if live_defer_within(clock.0, now, LIMIT) {
        return true;
    }
    // Past the cap ordinary repair takes over, but never alongside a live
    // repair: cancel it and wait for its helper to leave the files.
    if running {
        crate::parchecker::streaming_session_cancel(nzb_id);
        return true;
    }
    false
}

/// No live PAR work of `nzb_id` is running or still due: no repair helper (download-end or
/// of held direct-unpack volumes) and no completed file waiting to be folded in. Read-only:
/// unlike [`live_repair_should_defer_post`] it starts no clock and cancels nothing.
#[cfg(unix)]
pub(crate) fn live_par_work_idle(nzb_id: i32) -> bool {
    !live_end_repair_running(nzb_id)
        && !direct_unpack_holds()
            .get(&nzb_id)
            .is_some_and(|state| state.live_repair_running)
        && !crate::parchecker::streaming_session_pending_completed_jobs().contains(&nzb_id)
        && !crate::parchecker::streaming_session_completion_drain_active(nzb_id)
}

/// Within `limit` of the last progress at `since`: post-processing still waits.
#[cfg(unix)]
fn live_defer_within(since: std::time::Instant, now: std::time::Instant, limit: Duration) -> bool {
    now.saturating_duration_since(since) < limit
}

#[cfg(unix)]
pub(crate) fn direct_unpack_try_live_par_repair(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb: &crate::queuesubsys_host::NzbSnap,
) {
    let nzb_id = nzb.id;
    if host.self_is_stopped()
        || nzb.deleting
        || nzb.delete_status != DeleteStatus::None
        || !live_repair_may_start(nzb)
        || host.opts().par_check == crate::queuesubsys_host::PC_MANUAL
        || !crate::options::active_options()
            .is_some_and(|options| options.scalars().par_repair != 0)
        || !crate::parchecker::streaming_session_can_schedule_repair(nzb_id)
    {
        return;
    }
    let bytes = {
        let map = direct_unpack_holds();
        let holding = map.get(&nzb_id).is_some_and(|state| !state.held.is_empty());
        if !holding {
            drop(map);
            live_par_repair_at_download_end(host, nzb);
            return;
        }
        let Some(state) = map.get(&nzb_id) else {
            return;
        };
        if state.held.is_empty()
            || state.held.len() > 512
            || state.live_repair_running
            || state.abandoned
        {
            return;
        }
        state.held.iter().try_fold(4096u64, |total, path| {
            total.checked_add((path.len() as u64).checked_mul(4)?.checked_add(512)?)
        })
    };
    let Some(bytes) = bytes else {
        return;
    };
    let Ok(charge) = crate::parlive::reserve_control(
        nzb_id,
        bytes,
        crate::parchecker::effective_live_pool_bytes(),
    ) else {
        return;
    };
    let charge = std::sync::Arc::new(charge);
    let held = {
        let map = direct_unpack_holds();
        let Some(state) = map.get(&nzb_id) else {
            return;
        };
        let actual = state.held.iter().try_fold(4096u64, |total, path| {
            total.checked_add((path.len() as u64).checked_mul(4)?.checked_add(512)?)
        });
        if actual.is_none_or(|actual| actual > bytes)
            || state.live_repair_running
            || state.held.len() > 512
        {
            return;
        }
        state.held.clone()
    };
    let mut targets = Vec::with_capacity(held.len());
    let mut publication = Vec::with_capacity(held.len());
    for path in held {
        let name = hold_path_filename(&path);
        let mut queue_id = None;
        for index in 0..host.nzb_completed_files_len(nzb.ptr) {
            let file = host.nzb_completed_file_at(nzb.ptr, index);
            if file.filename == name && !file.par_file {
                queue_id = Some(file.id);
                break;
            }
        }
        let Some(file_id) = queue_id else {
            return;
        };
        let expected = crate::fsops::path(&nzb.dest_dir).join(crate::fsops::path(name));
        if expected != crate::fsops::path(&path) {
            return;
        }
        targets.push(crate::parlive::WriterTarget {
            file_id,
            path: expected,
        });
        publication.push((file_id, path));
    }
    refresh_live_target_paths(host, nzb);
    let Ok(request) = crate::parchecker::streaming_session_prepare_repair(
        nzb_id,
        targets,
        std::sync::Arc::clone(&charge),
    ) else {
        return;
    };
    let publication = LivePublication {
        targets: publication,
        _admission: request.admission_hold(),
    };
    let generation = request.generation();
    let Some(run) = begin_live_hold_run(nzb_id, generation) else {
        return;
    };
    let nzb_name = nzb.name.clone();
    let spawned = std::thread::Builder::new().name("live-par-repair".to_string()).spawn(move || {
        let mut run = run; // Every exit, including unwind, returns to ordinary repair.
        let started = std::time::Instant::now();
        let outcome = match request.acquire() {
            Ok(lease) => lease.repair_and_publish(
                |verified| publish_live_holds(nzb_id, generation, &publication.targets, verified),
                || run.finish(),
            ),
            Err(error) => { run.finish(); Err(error) }
        };
        let mut message = b"Live par-repair for ".to_vec();
        message.extend_from_slice(&nzb_name);
        let kind = match outcome {
            Ok((report, released)) => {
                let available = crate::parchecker::streaming_session_status(nzb_id).map_or(0, |s| s.ready_recovery);
                crate::repairsummary::note_live(nzb_id, report.repaired_slices.len(), report.recovery_used, available.max(report.recovery_used));
                let (slices, recovery, note) = live_repair_counts(nzb_id, report.repaired_slices.len(), report.recovery_used);
                message.extend_from_slice(format!(": repaired {slices} block(s) with {recovery} recovery block(s) in {:.1} s while downloading{note}, {released} paused volume(s) released", started.elapsed().as_secs_f64()).as_bytes());
                MK_INFO
            }
            Err(error) => {
                message.extend_from_slice(format!(" not possible yet ({error}); left to par-check").as_bytes());
                MK_DETAIL
            }
        };
        crate::log::log_active_bytes(kind, &message);
    });
    if let Ok(handle) = spawned {
        keep_live_helper(&LIVE_PAR_HELPERS, nzb_id, handle);
    }
}

/// The download-end live repair of a download, while it runs or once it cannot.
#[cfg(unix)]
#[derive(Clone, Copy, Debug)]
enum EndRepair {
    /// Running; see [`EndRepairClock`].
    Running(EndRepairClock),
    /// It failed: par-check repairs the download; no retry.
    Failed,
    /// Its targets are not under their par2 names (or not complete) yet: par-check goes
    /// ahead without waiting; tried again after `retry_at`.
    Unresolvable { retry_at: std::time::Instant },
}

#[cfg(unix)]
static LIVE_END_REPAIRS: std::sync::LazyLock<Mutex<std::collections::HashMap<i32, EndRepair>>> =
    std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

/// Clears recorded download-end live repair states across an in-process daemon reload.
#[cfg(unix)]
pub(crate) fn clear_live_end_repairs() {
    LIVE_END_REPAIRS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

/// Post-processing waits for a running download-end repair while it makes progress: while
/// par-rs's work counter rises, or the repair is idle (not in a repair call yet) or waiting
/// for another one. It is given up after this long in a step without the counter rising.
#[cfg(unix)]
const END_REPAIR_STALL: Duration = Duration::from_secs(300);
/// The sync step syncs one file at a time, and one large target's sync can stay flat for
/// a long while: it gets this long instead.
#[cfg(unix)]
const END_REPAIR_SYNC_STALL: Duration = Duration::from_secs(1800);

/// A running helper outside any repair call (still admitting its targets, behind the cache
/// fence or the write barrier) is given up after this long.
#[cfg(unix)]
const END_REPAIR_IDLE: Duration = Duration::from_secs(120);

/// A running end repair's progress: par-rs's work counter, when it last rose (or the repair
/// waited for another one), the helper's admission counter, and since when the helper has
/// been outside a repair call with neither rising.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EndRepairClock {
    work: u64,
    progressed_at: std::time::Instant,
    admission: u64,
    idle_since: Option<std::time::Instant>,
}

#[cfg(unix)]
impl EndRepairClock {
    fn start(work: u64, now: std::time::Instant) -> Self {
        Self {
            work,
            progressed_at: now,
            admission: 0,
            idle_since: None,
        }
    }

    /// Advances the clock with a fresh progress sample and the helper's admission counter;
    /// true when the repair has stalled: no work in a working step for longer than that step
    /// allows, or idle (outside a repair call: passing the cache fence, draining writers,
    /// opening targets, folding queued articles) with nothing advancing for
    /// [`END_REPAIR_IDLE`]. Waiting for another repair never stalls.
    fn update(
        &mut self,
        progress: Option<crate::parchecker::LiveRepairProgress>,
        admission: Option<u64>,
        now: std::time::Instant,
    ) -> bool {
        use crate::parchecker::LiveRepairStep;
        let Some(progress) = progress else {
            return false;
        };
        if progress.step == LiveRepairStep::Idle {
            let admission = admission.unwrap_or(self.admission);
            if admission != self.admission || progress.work != self.work {
                self.idle_since = None;
            }
            self.admission = admission;
            let since = *self.idle_since.get_or_insert(now);
            self.work = progress.work;
            self.progressed_at = now;
            return now.duration_since(since) >= END_REPAIR_IDLE;
        }
        self.idle_since = None;
        if progress.work != self.work || progress.step == LiveRepairStep::PayloadWait {
            self.work = progress.work;
            self.progressed_at = now;
            return false;
        }
        let limit = if progress.step == LiveRepairStep::Sync {
            END_REPAIR_SYNC_STALL
        } else {
            END_REPAIR_STALL
        };
        now.duration_since(self.progressed_at) >= limit
    }
}

#[cfg(unix)]
const END_REPAIR_RETRY: Duration = Duration::from_secs(10);

#[cfg(unix)]
fn live_end_repair_state(nzb_id: i32) -> Option<EndRepair> {
    LIVE_END_REPAIRS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&nzb_id)
        .copied()
}

#[cfg(unix)]
fn live_end_repair_running(nzb_id: i32) -> bool {
    matches!(live_end_repair_state(nzb_id), Some(EndRepair::Running(_)))
}

/// Whether post-processing should wait for the download-end repair of `nzb_id`: one that
/// runs and made progress within [`END_REPAIR_STALL`] (a stalled one is cancelled, and
/// post-processing waits for its helper to leave the files), or one that can start right
/// now. `None` when no end repair concerns post-processing.
#[cfg(unix)]
fn live_end_repair_defers_post(nzb_id: i32) -> Option<bool> {
    let now = std::time::Instant::now();
    let mut map = LIVE_END_REPAIRS.lock().unwrap_or_else(|e| e.into_inner());
    match map.get_mut(&nzb_id) {
        Some(EndRepair::Running(clock)) => {
            let stalled = clock.update(
                crate::parchecker::streaming_session_repair_progress(nzb_id),
                crate::parchecker::streaming_session_admission_progress(nzb_id),
                now,
            );
            if stalled {
                drop(map);
                crate::parchecker::streaming_session_cancel(nzb_id);
            }
            Some(true)
        }
        Some(EndRepair::Failed) => Some(false),
        Some(EndRepair::Unresolvable { retry_at }) if now < *retry_at => Some(false),
        _ => None,
    }
}

/// Keeps a live repair helper's handle for joining before cleanup. Handles of helpers that
/// already ended are joined here (they return at once); a running one is never waited for,
/// since callers may hold the queue lock.
#[cfg(unix)]
fn keep_live_helper(
    helpers: &LiveHelpers,
    nzb_id: i32,
    handle: std::thread::JoinHandle<()>,
) {
    let finished = {
        let mut map = helpers.lock().unwrap_or_else(|e| e.into_inner());
        let list = map.entry(nzb_id).or_default();
        let (done, running): (Vec<_>, Vec<_>) =
            std::mem::take(list).into_iter().partition(|h| h.is_finished());
        *list = running;
        list.push(handle);
        done
    };
    for handle in finished {
        let _ = handle.join();
    }
}

/// The live repair at the end of a download without held direct-unpack volumes: once every
/// slice arrived or failed and the recovery on hand covers the damage, rebuild the damaged
/// files from the live syndromes (no batch verify or repair read) and certify their CRCs,
/// so post-processing's par-check finds them repaired and no batch repair runs. A file still
/// under another name (obfuscated, not renamed yet) is repaired where it is: its live binding
/// names its par2 file, and the certified CRC follows it through par-rename. The caller
/// holds the queue lock; the repair runs on its own thread.
#[cfg(unix)]
fn live_par_repair_at_download_end(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb: &crate::queuesubsys_host::NzbSnap,
) {
    let nzb_id = nzb.id;
    let now = std::time::Instant::now();
    match live_end_repair_state(nzb_id) {
        Some(EndRepair::Running(_) | EndRepair::Failed) => return,
        Some(EndRepair::Unresolvable { retry_at }) if now < retry_at => return,
        _ => {}
    }
    // Never alongside a live repair of held direct-unpack volumes.
    if direct_unpack_holds()
        .get(&nzb_id)
        .is_some_and(|state| state.live_repair_running)
    {
        return;
    }
    let Some(names) = crate::parchecker::streaming_session_download_end_targets(nzb_id) else {
        return;
    };
    let unresolvable = || {
        LIVE_END_REPAIRS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(nzb_id, EndRepair::Unresolvable { retry_at: now + END_REPAIR_RETRY });
    };
    if names.len() > 512 {
        unresolvable();
        return;
    }
    let mut targets = Vec::with_capacity(names.len());
    for name in &names {
        // Under its par2 name, or still under another (obfuscated) one: the live binding
        // of the queue file names its par2 file, and it is repaired where it is.
        let found = (0..host.nzb_completed_files_len(nzb.ptr))
            .map(|index| host.nzb_completed_file_at(nzb.ptr, index))
            .filter(|file| !file.par_file)
            .find(|file| file.filename == *name)
            .or_else(|| {
                (0..host.nzb_completed_files_len(nzb.ptr))
                    .map(|index| host.nzb_completed_file_at(nzb.ptr, index))
                    .filter(|file| !file.par_file)
                    .find(|file| {
                        crate::parchecker::streaming_session_par_name_of(
                            nzb_id,
                            (Some(file.id), &file.filename, &file.hash16k),
                        )
                        .is_some_and(|par_name| par_name == *name)
                    })
            });
        let Some(file) = found else {
            unresolvable();
            return;
        };
        let path =
            crate::fsops::path(&nzb.dest_dir).join(crate::fsops::path(&file.filename));
        if !path.is_file() {
            unresolvable();
            return;
        }
        targets.push(crate::parlive::WriterTarget {
            file_id: file.id,
            path,
        });
    }
    refresh_live_target_paths(host, nzb);
    let bytes = targets.iter().fold(4096u64, |total, target| {
        total.saturating_add((target.path.as_os_str().len() as u64).saturating_mul(4) + 512)
    });
    let Ok(charge) = crate::parlive::reserve_control(
        nzb_id,
        bytes,
        crate::parchecker::effective_live_pool_bytes(),
    ) else {
        return;
    };
    let Ok(request) = crate::parchecker::streaming_session_prepare_repair(
        nzb_id,
        targets,
        std::sync::Arc::new(charge),
    ) else {
        return;
    };
    {
        // The holds lock first, as the held path takes it: one of the two starts.
        let holds = direct_unpack_holds();
        if holds.get(&nzb_id).is_some_and(|state| state.live_repair_running) {
            return;
        }
        let mut map = LIVE_END_REPAIRS.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(map.get(&nzb_id), Some(EndRepair::Running(_))) {
            return;
        }
        let work = crate::parchecker::streaming_session_repair_progress(nzb_id)
            .map_or(0, |progress| progress.work);
        let mut clock = EndRepairClock::start(work, now);
        clock.admission =
            crate::parchecker::streaming_session_admission_progress(nzb_id).unwrap_or(0);
        map.insert(nzb_id, EndRepair::Running(clock));
        drop(map);
        drop(holds);
    }
    /// Ends the running state: removed after success, `Failed` otherwise (also on unwind).
    struct Running {
        nzb_id: i32,
        ok: bool,
    }
    impl Drop for Running {
        fn drop(&mut self) {
            let mut map = LIVE_END_REPAIRS.lock().unwrap_or_else(|e| e.into_inner());
            if self.ok {
                map.remove(&self.nzb_id);
            } else {
                map.insert(self.nzb_id, EndRepair::Failed);
            }
        }
    }
    let running = Running { nzb_id, ok: false };
    let nzb_name = nzb.name.clone();
    let spawned = std::thread::Builder::new()
        .name("live-par-end-repair".to_string())
        .spawn(move || {
            let mut running = running; // Every exit, including unwind, lets par-check run.
            let started = std::time::Instant::now();
            let outcome = request
                .acquire()
                .and_then(|lease| lease.repair_and_publish(|verified| verified.len(), || {}));
            let mut message = b"Live par-repair for ".to_vec();
            message.extend_from_slice(&nzb_name);
            let kind = match outcome {
                Ok((report, files)) => {
                    running.ok = true;
                    let available = crate::parchecker::streaming_session_status(nzb_id).map_or(0, |s| s.ready_recovery);
                    crate::repairsummary::note_live(nzb_id, report.repaired_slices.len(), report.recovery_used, available.max(report.recovery_used));
                    let (slices, recovery, note) = live_repair_counts(nzb_id, report.repaired_slices.len(), report.recovery_used);
                    message.extend_from_slice(format!(": repaired {slices} block(s) with {recovery} recovery block(s) in {:.1} s as the download ended{note}, {files} file(s) verified; no batch repair needed", started.elapsed().as_secs_f64()).as_bytes());
                    MK_INFO
                }
                Err(error) => {
                    message.extend_from_slice(format!(" at download end not possible ({error}); left to par-check").as_bytes());
                    MK_DETAIL
                }
            };
            crate::log::log_active_bytes(kind, &message);
            drop(running);
        });
    if let Ok(handle) = spawned {
        keep_live_helper(&LIVE_END_HELPERS, nzb_id, handle);
    }
}

/// What a live par-repair line reports: the slices and recovery blocks live PAR has repaired
/// for the job in all, as the repair summary counts them, and a note naming those repaired
/// before this run started: rebuilt by decode-ahead while downloading, or by an earlier live
/// repair (this run then finds nothing left: e.g. logging "repaired 0 block(s)" next to a
/// summary of 4 slices decode-ahead had rebuilt).
#[cfg(unix)]
fn live_repair_counts(nzb_id: i32, slices: usize, recovery_used: usize) -> (u64, u64, String) {
    let (total, total_recovery) = crate::repairsummary::live_counts(nzb_id);
    let (total, total_recovery) = (total.max(slices as u64), total_recovery.max(recovery_used as u64));
    let ahead = total - slices as u64;
    let note = if ahead == 0 { String::new() } else { format!(" ({ahead} of them repaired live earlier)") };
    (total, total_recovery, note)
}

/// Tells the live session where every completed file of the download is now, so a rename
/// since its completion (the direct renamer) cannot make a repair's back-fill read a stale
/// path. The caller holds the queue lock; par-rs learns the paths before the repair.
#[cfg(unix)]
fn refresh_live_target_paths(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb: &crate::queuesubsys_host::NzbSnap,
) {
    for index in 0..host.nzb_completed_files_len(nzb.ptr).min(4096) {
        let file = host.nzb_completed_file_at(nzb.ptr, index);
        if file.par_file {
            continue;
        }
        let path = crate::fsops::path(&nzb.dest_dir).join(crate::fsops::path(&file.filename));
        crate::parchecker::streaming_session_note_file_path(
            nzb.id,
            (Some(file.id), &file.filename, &[]),
            &path,
        );
    }
}

#[cfg(unix)]
type LiveHelpers =
    std::sync::LazyLock<Mutex<std::collections::HashMap<i32, Vec<std::thread::JoinHandle<()>>>>>;

/// Helper threads of live par2 repairs of held direct-unpack volumes, per download.
#[cfg(unix)]
static LIVE_PAR_HELPERS: LiveHelpers =
    std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

/// Helper threads of download-end live par2 repairs, per download.
#[cfg(unix)]
static LIVE_END_HELPERS: LiveHelpers =
    std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

/// Stops the live par2 repairs of download `nzb_id` before its files are deleted, moved,
/// renamed, merged or split (deletion, shutdown, the direct renamer's renames and its
/// merge or split of output files, a dupe hand-off): cancels them, and joins their helper
/// threads on a reaper thread, never here. Callers hold the queue lock, and a helper may be waiting for the
/// article cache's flush lock while the flusher holding it waits for the queue lock; joining
/// here would hang the queue. Cancelled, a helper stops waiting for that lock within 50 ms,
/// par-rs stops between slices, and its target writes go through descriptors it owns, so
/// nothing it writes lands in a file another job uses. Post-processing still waits for a
/// helper until it has ended (its running state clears on exit).
#[track_caller]
pub(crate) fn direct_unpack_join_live_par_repair(nzb_id: i32) {
    // Whether this call cancels a running end repair, decided together with the cancel
    // under the end-repair lock (no repair can start or end in between): only then is its
    // Failed state (set by the cancel) cleared afterwards; a genuine failure stays Failed.
    #[cfg(unix)]
    let cancels_end_repair = {
        let map = LIVE_END_REPAIRS.lock().unwrap_or_else(|e| e.into_inner());
        let running = matches!(map.get(&nzb_id), Some(EndRepair::Running(_)));
        crate::parchecker::streaming_session_cancel(nzb_id);
        running
    };
    #[cfg(not(unix))]
    crate::parchecker::streaming_session_cancel(nzb_id);
    #[cfg(unix)]
    {
        let mut handles = Vec::new();
        for helpers in [&LIVE_PAR_HELPERS, &LIVE_END_HELPERS] {
            if let Some(list) = helpers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&nzb_id)
            {
                handles.extend(list);
            }
        }
        reap_live_helpers(nzb_id, handles, cancels_end_repair);
    }
    #[cfg(not(unix))]
    let _ = nzb_id;
}

/// Reaper threads still joining cancelled helpers, for the bounded wait at shutdown.
#[cfg(unix)]
static LIVE_REAPERS: std::sync::LazyLock<Mutex<Vec<std::thread::JoinHandle<()>>>> =
    std::sync::LazyLock::new(|| Mutex::new(Vec::new()));

/// At shutdown, after the live sessions are cancelled: waits up to `limit` for every live
/// repair helper and reaper to end, so no repair write outlives the daemon's own cleanup
/// when it can be helped. Helpers still running then are left to end on their own. Never
/// call it with the queue lock held.
pub(crate) fn live_par_helpers_wait(limit: Duration) {
    #[cfg(unix)]
    {
        let deadline = std::time::Instant::now() + limit;
        let mut handles: Vec<std::thread::JoinHandle<()>> = Vec::new();
        for helpers in [&LIVE_PAR_HELPERS, &LIVE_END_HELPERS] {
            let mut map = helpers.lock().unwrap_or_else(|e| e.into_inner());
            handles.extend(map.drain().flat_map(|(_, list)| list));
        }
        handles.extend(LIVE_REAPERS.lock().unwrap_or_else(|e| e.into_inner()).drain(..));
        while !handles.iter().all(std::thread::JoinHandle::is_finished)
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        for handle in handles {
            if handle.is_finished() {
                let _ = handle.join();
            }
        }
    }
    #[cfg(not(unix))]
    let _ = limit;
}

/// Joins ended or cancelled live repair helpers on a thread of its own (finished ones at once).
/// Once they ended, when `cancelled_end_repair` (this stop cancelled a running end repair),
/// its `Failed` state is cleared, so a later live session of the same download (after a
/// rename) may run one again.
#[cfg(unix)]
fn reap_live_helpers(
    nzb_id: i32,
    handles: Vec<std::thread::JoinHandle<()>>,
    cancelled_end_repair: bool,
) {
    let clear_failed = move || {
        if !cancelled_end_repair {
            return;
        }
        let mut map = LIVE_END_REPAIRS.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(map.get(&nzb_id), Some(EndRepair::Failed)) {
            map.remove(&nzb_id);
        }
    };
    let (finished, running): (Vec<_>, Vec<_>) =
        handles.into_iter().partition(|handle| handle.is_finished());
    for handle in finished {
        let _ = handle.join();
    }
    if running.is_empty() {
        clear_failed();
        return;
    }
    let reaper = std::thread::Builder::new()
        .name("live-par-reaper".into())
        .spawn(move || {
            for handle in running {
                let _ = handle.join();
            }
            clear_failed();
        });
    // Without a reaper the handles are dropped: the threads still end on their own.
    if let Ok(reaper) = reaper {
        let mut reapers = LIVE_REAPERS.lock().unwrap_or_else(|e| e.into_inner());
        reapers.retain(|handle| !handle.is_finished());
        reapers.push(reaper);
    }
}

/// Gives up on the held volumes of download `nzb_id` (its repair failed).
pub(crate) fn direct_unpack_abandon(nzb_id: i32) {
    {
        let mut map = direct_unpack_holds();
        if let Some(st) = map.get_mut(&nzb_id) {
            st.held.clear();
            st.holes.clear();
            st.awaiting_repair = false;
            st.abandoned = true;
        }
    }
    crate::liveorder::set_unpack_has_holds(nzb_id, false);
    direct_unpack_bump_state(nzb_id);
}

/// As [`direct_unpack_abandon`], when the damaged volumes cannot be rebuilt as the download's own
/// container: the extraction keeps what it wrote of the member it stands in and asks for the
/// rest from another copy's video (flip-continue, `VolumeFeed::splice`). The volumes held now
/// are never read with their holes: they count as missing.
pub(crate) fn direct_unpack_abandon_for_splice(nzb_id: i32) {
    {
        let mut map = direct_unpack_holds();
        if let Some(st) = map.get_mut(&nzb_id) {
            st.splice_unread = std::mem::take(&mut st.held);
            st.holes.clear();
            st.awaiting_repair = false;
            // not `abandoned`: that stops the extraction thread, which must go on to the splice
            st.splice_wanted = true;
        }
    }
    crate::liveorder::set_unpack_has_holds(nzb_id, false);
    direct_unpack_bump_state(nzb_id);
}

/// Full paths of the volumes direct unpack of `nzb_id` holds for a repair now.
pub(crate) fn direct_unpack_held_paths(nzb_id: i32) -> Vec<Vec<u8>> {
    direct_unpack_holds()
        .get(&nzb_id)
        .map(|st| st.held.clone())
        .unwrap_or_default()
}

/// True when direct unpack of `nzb_id` is already inside [`DirectUnpackFeed::wait_repaired`]
/// (or holds no skippable-hole volume that it might still be reading past).
pub(crate) fn direct_unpack_waiting_repaired_or_no_skippable_holes(nzb_id: i32) -> bool {
    direct_unpack_holds()
        .get(&nzb_id)
        .is_none_or(|st| st.waiting_repaired || st.holes.is_empty())
}

/// True once direct unpack of `nzb_id` gave its damaged volumes up for a splice, or for good.
pub(crate) fn direct_unpack_splice_wanted_or_abandoned(nzb_id: i32) -> bool {
    direct_unpack_holds()
        .get(&nzb_id)
        .is_some_and(|st| st.splice_wanted || st.abandoned)
}

/// True while direct unpack of `nzb_id` has a member placed by a splice (see
/// [`take_direct_unpack_spliced`], which also forgets it).
pub(crate) fn direct_unpack_was_spliced(nzb_id: i32) -> bool {
    spliced().contains(&nzb_id)
}

/// True while direct unpack of `nzb_id` has requested, is running, or has placed a splice
/// (anything except a failed or abandoned splice): health and failover checks must not
/// cancel, park, or fail over the download while its video is being completed or verified.
pub(crate) fn direct_unpack_splice_in_progress_or_placed(nzb_id: i32) -> bool {
    if spliced().contains(&nzb_id) {
        return true;
    }
    direct_unpack_holds().get(&nzb_id).is_some_and(|st| match st.splice.as_ref() {
        Some(t) => t.state != SpliceState::Failed,
        None => st.splice_wanted && !st.abandoned,
    })
}

/// The splice target direct unpack of `nzb_id` registered and waits on, while no repair run
/// has taken it on yet.
pub(crate) fn direct_unpack_splice_pending(nzb_id: i32) -> bool {
    direct_unpack_holds()
        .get(&nzb_id)
        .and_then(|st| st.splice.as_ref())
        .is_some_and(|t| t.state == SpliceState::Pending)
}

/// The splice target of `nzb_id` a repair run fills now (marking it taken on), if any.
pub(crate) fn direct_unpack_take_splice(nzb_id: i32) -> Option<SpliceTarget> {
    let mut map = direct_unpack_holds();
    let t = map.get_mut(&nzb_id)?.splice.as_mut()?;
    if matches!(t.state, SpliceState::Pending | SpliceState::Repairing) {
        t.state = SpliceState::Repairing;
        Some(t.clone())
    } else {
        None
    }
}

/// The repair run filling the splice target of `nzb_id` ended: `filled` when every byte is in
/// and proven.
pub(crate) fn direct_unpack_splice_done(nzb_id: i32, filled: bool) {
    {
        let mut map = direct_unpack_holds();
        let Some(st) = map.get_mut(&nzb_id) else {
            return;
        };
        // the extraction goes on (or gives up) by itself: post-processing waits for it to end
        st.awaiting_repair = false;
        if let Some(t) = st.splice.as_mut() {
            t.ledger = None;
            t.sink = None;
            if t.state == SpliceState::Repairing || t.state == SpliceState::Pending {
                t.state = if filled { SpliceState::Filled } else { SpliceState::Failed };
            }
        }
    }
    direct_unpack_bump_state(nzb_id);
}

fn spliced() -> std::sync::MutexGuard<'static, std::collections::HashSet<i32>> {
    static SET: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<i32>>> =
        std::sync::OnceLock::new();
    SET.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// True while direct unpack of `nzb_id` has a splice target registered (whatever its state).
pub(crate) fn direct_unpack_has_splice(nzb_id: i32) -> bool {
    direct_unpack_holds()
        .get(&nzb_id)
        .is_some_and(|st| st.splice.is_some())
}

/// True when the splice of `nzb_id` was given up (its extraction ended, for one by a fleet
/// hold): the repair run filling it stops.
pub(crate) fn direct_unpack_splice_dropped(nzb_id: i32) -> bool {
    direct_unpack_holds()
        .get(&nzb_id)
        .and_then(|st| st.splice.as_ref())
        .is_some_and(|t| t.state == SpliceState::Failed)
}

/// Takes the mark that direct unpack of `nzb_id` completed a member with an alt's video
/// spliced in: its dead volumes were never rebuilt, and the member's own check verified it.
pub(crate) fn take_direct_unpack_spliced(nzb_id: i32) -> bool {
    spliced().remove(&nzb_id)
}

/// True when the unpack thread of `nzb_id` is parked until post-processing repaired the download.
/// Not while a live par2 repair of the held volumes is running: post-processing must not
/// repair the same files at the same time.
pub(crate) fn direct_unpack_awaiting_repair(nzb_id: i32) -> bool {
    direct_unpack_holds()
        .get(&nzb_id)
        .is_some_and(|st| st.awaiting_repair && !st.live_repair_running)
}

/// True when direct unpack of `nzb_id` found damage of its own after the download ended
/// (`direct_unpack_declare_damaged` with the download finished): it waits for a repair of
/// volumes it holds, no live repair of them runs, and post-processing has not resumed it
/// after its repair stages yet. Post-processing must take the job back then (see
/// `prepost::hand_back_late_declared_damage`, which has the unpack controller's
/// `nzb_downloaded` run again): the download-end hand-off found nothing held and left the
/// job marked as working for direct unpack, which blocks both the post stages and a live
/// repair.
pub(crate) fn direct_unpack_late_damage_unclaimed(nzb_id: i32) -> bool {
    direct_unpack_holds().get(&nzb_id).is_some_and(|st| {
        st.awaiting_repair
            && st.download_finished
            && !st.held.is_empty()
            && !st.live_repair_running
            && !st.abandoned
            && !st.resumed_after_repair
    })
}

fn direct_unpack_set_awaiting_repair(nzb_id: i32) -> bool {
    let mut map = direct_unpack_holds();
    match map.get_mut(&nzb_id) {
        Some(st) if !st.held.is_empty() => {
            st.awaiting_repair = true;
            true
        }
        _ => false,
    }
}

fn direct_unpack_take_released(nzb_id: i32) -> (Vec<Vec<u8>>, bool) {
    let mut map = direct_unpack_holds();
    match map.get_mut(&nzb_id) {
        Some(st) => (std::mem::take(&mut st.released), st.abandoned),
        None => (Vec::new(), false),
    }
}

/// New `(ParSec, live part of ParSec, RepairSec)` once live PAR's `(par, repair)`
/// seconds are charged; `None` when nothing changes. A deleted job's time is dropped.
fn live_par_time_charge(
    deleted: bool,
    (par_sec, live_par_sec, repair_sec): (i32, i32, i32),
    (live_par, live_repair): (i32, i32),
) -> Option<(i32, i32, i32)> {
    (!deleted && (live_par, live_repair) != (0, 0)).then_some((
        par_sec.saturating_add(live_par),
        live_par_sec.saturating_add(live_par),
        repair_sec.saturating_add(live_repair),
    ))
}

/// The job reaches history (or leaves the queue without it): live PAR's verification
/// and repair while downloading is charged to its times, once, whether or not a
/// par-check ran. A deleted job's, or one leaving without history, is dropped.
pub(crate) fn live_par_time_settle(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb_ptr: NzbRef,
    keep: bool,
) {
    use crate::queuesubsys_host::{NZB_INT_LIVE_PAR_SEC, NZB_INT_PAR_SEC, NZB_INT_REPAIR_SEC};
    let nzb = host.nzb_snap(nzb_ptr, false);
    let taken = crate::parchecker::streaming_session_take_par_secs(nzb.id);
    let current = (nzb.par_sec, nzb.live_par_sec, nzb.repair_sec);
    let deleted = !keep || nzb.delete_status != DeleteStatus::None;
    if let Some((par, live, repair)) = live_par_time_charge(deleted, current, taken) {
        host.nzb_set_int(nzb_ptr, NZB_INT_PAR_SEC, par);
        host.nzb_set_int(nzb_ptr, NZB_INT_LIVE_PAR_SEC, live);
        host.nzb_set_int(nzb_ptr, NZB_INT_REPAIR_SEC, repair);
    }
    // after the times: the repair record carries the settled repair time, and what
    // live PAR's session (still open here; it is forgotten later) read back from disk
    let read_back = crate::parchecker::streaming_session_take_read_back(nzb.id);
    crate::repairsummary::settle(host, nzb_ptr, keep, read_back);
    #[cfg(unix)]
    crate::parchecker::streaming_checkpoint_discard(nzb.id);
}

/// Queue checkpoint: moves the whole seconds of a queued job's live PAR time into its
/// saved times now, so a restart keeps them; the fraction stays for later, and the
/// rest is settled at history. Nothing is counted twice.
pub(crate) fn live_par_time_checkpoint(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb_ptr: NzbRef,
) {
    use crate::queuesubsys_host::{NZB_INT_LIVE_PAR_SEC, NZB_INT_PAR_SEC, NZB_INT_REPAIR_SEC};
    let nzb = host.nzb_snap(nzb_ptr, false);
    if nzb.delete_status != DeleteStatus::None {
        return; // dropped at history
    }
    let taken = crate::parchecker::streaming_session_take_whole_par_secs(nzb.id);
    let current = (nzb.par_sec, nzb.live_par_sec, nzb.repair_sec);
    if let Some((par, live, repair)) = live_par_time_charge(false, current, taken) {
        host.nzb_set_int(nzb_ptr, NZB_INT_PAR_SEC, par);
        host.nzb_set_int(nzb_ptr, NZB_INT_LIVE_PAR_SEC, live);
        host.nzb_set_int(nzb_ptr, NZB_INT_REPAIR_SEC, repair);
    }
    crate::repairsummary::checkpoint(host, nzb_ptr);
}

/// Drops job `nzb_id`'s unsettled live PAR time: live work that ended after the job
/// reached history, or a job that merge/split removed, belongs to no job's times.
pub(crate) fn live_par_time_discard(nzb_id: i32) {
    let _ = crate::parchecker::streaming_session_take_par_secs(nzb_id);
    crate::repairsummary::discard(nzb_id);
    #[cfg(unix)]
    crate::parchecker::streaming_checkpoint_discard(nzb_id);
}

/// Borrowed dead volumes of downloads whose direct unpack ended without success, by full
/// path: post-processing's stream repair resumes them ([`direct_unpack_borrowed`]) and
/// writes them as real volumes, instead of fetching their bytes from the duplicate again.
/// Their scratch files go when the download leaves post-processing
/// ([`direct_unpack_forget_holds`]).
static KEPT_BORROWS: std::sync::LazyLock<
    Mutex<std::collections::HashMap<i32, std::collections::HashMap<Vec<u8>, crate::deadvolume::VirtualVolume>>>,
> = std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

fn kept_borrows() -> std::sync::MutexGuard<
    'static,
    std::collections::HashMap<i32, std::collections::HashMap<Vec<u8>, crate::deadvolume::VirtualVolume>>,
> {
    KEPT_BORROWS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Forgets download `nzb_id`'s holds and deletes the scratch files of its borrowed dead
/// volumes: the download is done with them (it left post-processing, was deleted, or
/// direct unpack extracted them).
pub(crate) fn direct_unpack_forget_holds(nzb_id: i32) {
    direct_unpack_forget_holds_with_cut(nzb_id, true);
}

fn direct_unpack_forget_holds_with_cut(nzb_id: i32, forget_cut: bool) {
    note_dead_volume_borrow(nzb_id, false);
    forget_dead_volume_verdicts_with_cut(nzb_id, forget_cut);
    // The donor articles fetched for it go too. Not when post-processing still repairs it
    // (`direct_unpack_forget_holds_keep_borrows`): its repair maps the donor again.
    crate::donorstore::forget(nzb_id);
    let gone = direct_unpack_holds().remove(&nzb_id);
    crate::liveorder::set_unpack_has_holds(nzb_id, false);
    direct_unpack_bump_state(nzb_id);
    direct_unpack_drop_state_gen(nzb_id);
    let kept = kept_borrows().remove(&nzb_id);
    for v in gone
        .iter()
        .flat_map(|st| st.virtuals.values().chain(st.offered.values()))
        .chain(kept.iter().flat_map(|k| k.values()))
    {
        if crate::deadvolume::is_scratch(&v.data) {
            let _ = std::fs::remove_file(&v.data);
        }
    }
}

/// Forgets download `nzb_id`'s holds while post-processing still needs its borrowed dead
/// volumes: direct unpack ended without extracting them (or never paused for them), so the
/// stages below repair and unpack the download. The borrowed bytes are kept for them, so no
/// dead volume is ever fetched twice.
pub(crate) fn direct_unpack_forget_holds_keep_borrows(nzb_id: i32) {
    note_dead_volume_borrow(nzb_id, false);
    forget_dead_volume_verdicts(nzb_id);
    let Some(gone) = direct_unpack_holds().remove(&nzb_id) else {
        return;
    };
    crate::liveorder::set_unpack_has_holds(nzb_id, false);
    direct_unpack_bump_state(nzb_id);
    direct_unpack_drop_state_gen(nzb_id);
    let DirectUnpackHoldState {
        virtuals, offered, ..
    } = gone;
    if virtuals.is_empty() && offered.is_empty() {
        return;
    }
    let mut kept = kept_borrows();
    let entry = kept.entry(nzb_id).or_default();
    // A finished stand-in replaces one handed over with holes.
    for (path, volume) in offered.into_iter().chain(virtuals) {
        if let Some(old) = entry.insert(path, volume) {
            if crate::deadvolume::is_scratch(&old.data)
                && !entry.values().any(|v| v.data == old.data)
            {
                let _ = std::fs::remove_file(&old.data);
            }
        }
    }
}

/// The borrowed stand-in for dead volume `full_path` of download `nzb_id`, finished or
/// handed over with holes, whether direct unpack still holds it or post-processing kept it.
pub(crate) fn direct_unpack_borrowed(
    nzb_id: i32,
    full_path: &[u8],
) -> Option<crate::deadvolume::VirtualVolume> {
    direct_unpack_virtual(nzb_id, full_path).or_else(|| {
        kept_borrows()
            .get(&nzb_id)
            .and_then(|kept| case_blind(kept, full_path).cloned())
    })
}

/// Drops the kept borrow of dead volume `full_path` of download `nzb_id` once it was
/// written as a real volume (its scratch file is gone).
pub(crate) fn direct_unpack_forget_borrowed(nzb_id: i32, full_path: &[u8]) {
    let mut kept = kept_borrows();
    if let Some(entry) = kept.get_mut(&nzb_id) {
        entry.retain(|k, _| !k.eq_ignore_ascii_case(full_path));
        if entry.is_empty() {
            kept.remove(&nzb_id);
        }
    }
    drop(kept);
    let mut holds = direct_unpack_holds();
    if let Some(st) = holds.get_mut(&nzb_id) {
        st.virtuals.retain(|k, _| !k.eq_ignore_ascii_case(full_path));
        st.offered.retain(|k, _| !k.eq_ignore_ascii_case(full_path));
    }
}

#[derive(Default)]
struct DirectUnpackVolumeState {
    archives: VecDeque<Vec<u8>>,
    waiting_file: Option<Vec<u8>>,
    nzb_completed: bool,
    progress_label: Vec<u8>,
    info_name: Vec<u8>,
}

struct DirectUnpackRunLocal {
    name: Vec<u8>,
    info_name: Vec<u8>,
    info_name_up: Vec<u8>,
    dest_dir: Vec<u8>,
    final_dir: Vec<u8>,
    unpack_dir: Vec<u8>,
    password: Vec<u8>,
    inter_dir_opt: Vec<u8>,
    extracted_archives: Vec<Vec<u8>>,
    all_ok_received: bool,
    unpack_ok: bool,
    final_dir_created: bool,
    use_temp_unpack_dir: bool,
    unpack_cleanup_disk: bool,
    expected_volumes: u64,
    /// The job's unpack limits, shared by every archive set this run unpacks.
    unpack_guard: Option<crate::unpacklimits::SharedGuard>,
}

/// Wall time a job spends in one activity, which starts and stops as it goes.
#[derive(Default)]
struct BusyTime {
    since: Option<std::time::Instant>,
    /// Not yet reported.
    total: Duration,
    /// The part of `total` from before the download completed.
    live: Duration,
    download_done: bool,
}

impl BusyTime {
    fn set_active(&mut self, active: bool, now: std::time::Instant) {
        match (active, self.since) {
            (true, None) => self.since = Some(now),
            (false, Some(since)) => {
                self.total += now.saturating_duration_since(since);
                self.since = None;
            }
            _ => {}
        }
    }

    /// Folds an open period into `total` up to `now`, and keeps it open.
    fn fold_open(&mut self, now: std::time::Instant) {
        if let Some(since) = self.since.as_mut() {
            self.total += now.saturating_duration_since(*since);
            *since = now;
        }
    }

    /// The download completed: what was busy so far ran while downloading. Idle time
    /// after this (waiting for a volume or the unpack lock) is not busy, so it never
    /// shifts the split.
    fn mark_download_done(&mut self, now: std::time::Instant) {
        if !self.download_done {
            self.fold_open(now);
            self.live = self.total;
            self.download_done = true;
        }
    }

    /// Whole seconds so far (an open period included) that no earlier take reported,
    /// and the part of them from before the download completed.
    fn take_secs(&mut self, now: std::time::Instant) -> (i32, i32) {
        self.fold_open(now);
        if !self.download_done {
            self.live = self.total;
        }
        let secs = |d: Duration| d.as_secs_f64().round().min(i32::MAX as f64);
        let total = secs(self.total);
        let live = secs(self.live).min(total);
        self.total = self.total.saturating_sub(Duration::from_secs_f64(total));
        self.live = self.live.saturating_sub(Duration::from_secs_f64(live));
        (total as i32, live as i32)
    }
}

/// What direct unpack reads from its download in the queue.
#[cfg(unix)]
struct DirectUnpackNzb {
    ptr: NzbRef,
    name: Vec<u8>,
    dest_dir: Vec<u8>,
    password: Option<Vec<u8>>,
    inter_dir_opt: Vec<u8>,
    use_temp_unpack_dir: bool,
    unpack_cleanup_disk: bool,
    /// The download's unpack thread is this direct unpack's.
    owned: bool,
    has_post_info: bool,
}

fn direct_unpack_should_skip_rehold(nzb_id: i32, full_path: &[u8]) -> bool {
    direct_unpack_holds().get(&nzb_id).is_some_and(|st| {
        st.abandoned
            || st.resumed_after_repair
            || st.splice_wanted
            || st.held.iter().any(|p| p.eq_ignore_ascii_case(full_path))
            || st
                .splice_unread
                .iter()
                .any(|p| p.eq_ignore_ascii_case(full_path))
            || st
                .repaired
                .iter()
                .any(|p| p.eq_ignore_ascii_case(full_path))
            || case_blind(&st.virtuals, full_path).is_some()
            || case_blind(&st.offered, full_path).is_some()
    })
}

fn direct_unpack_reset_interrupted_splice(nzb_id: i32) {
    let held = {
        let mut map = direct_unpack_holds();
        let Some(st) = map.get_mut(&nzb_id) else {
            return;
        };
        st.splice_wanted = false;
        st.splice = None;
        for path in std::mem::take(&mut st.splice_unread) {
            if !st.held.iter().any(|p| p.eq_ignore_ascii_case(&path)) {
                st.held.push(path.clone());
                st.repaired.remove(&path);
            }
        }
        !st.held.is_empty()
    };
    crate::liveorder::set_unpack_has_holds(nzb_id, held);
    direct_unpack_bump_state(nzb_id);
}

/// Cross-checks `CompletedFiles` at Direct Unpack startup so any already-completed damaged
/// RAR volume (`CF_PARTIAL`/`CF_FAILURE`) without an in-memory hole view is placed on hold
/// (`direct_unpack_hold`) rather than fed raw to Unrar after a restart or reload.
fn hold_damaged_completed_rars(
    nzb_id: i32,
    dest_dir: &[u8],
    completed: &[crate::queuesubsys_host::CompletedFileSnap],
) {
    for cf in completed {
        if (cf.status != crate::queuesubsys_host::CF_PARTIAL
            && cf.status != crate::queuesubsys_host::CF_FAILURE)
            || cf.par_file
            || !crate::filetypes::is_rar_file(&cf.filename)
        {
            continue;
        }
        let full = [
            dest_dir,
            &[crate::paths::PATH_SEPARATOR],
            cf.filename.as_slice(),
        ]
        .concat();
        if direct_unpack_hole_view(&full).is_some()
            || direct_unpack_should_skip_rehold(nzb_id, &full)
        {
            continue;
        }
        direct_unpack_hold(nzb_id, &full);
    }
}

fn direct_unpack_finish_holds(
    nzb_id: i32,
    deleted: bool,
    extracted: bool,
    has_post_info: bool,
    interrupted: bool,
) {
    if !extracted {
        // Clear any partial splice mark when extraction did not finish (including on
        // reload: the next run cleans `_unpack` and re-extracts from part001.rar).
        let _ = take_direct_unpack_spliced(nzb_id);
    }
    if deleted || (extracted && has_post_info) {
        // The download was deleted or already left downloading for post-processing: forget
        // everything including any active frontier cut.
        direct_unpack_forget_holds(nzb_id);
    } else if extracted {
        // Direct unpack succeeded while cut volumes may still be draining from DownloadQueue:
        // keep the frontier cut active until `nzb_completed` or `nzb_deleted` forgets it.
        direct_unpack_forget_holds_with_cut(nzb_id, false);
    } else if interrupted {
        // Reload interrupted direct unpack: keep held volumes, hole maps, and borrowed
        // virtuals, but drop any in-flight/failed splice state so volumes retry cleanly.
        direct_unpack_reset_interrupted_splice(nzb_id);
    } else {
        // Post-processing repairs and unpacks the download: its borrowed dead volumes
        // are written as real volumes then, never fetched again.
        direct_unpack_forget_holds_keep_borrows(nzb_id);
    }
}

pub struct NzbgetRsDirectUnpack {
    nzb_id: i32,
    thread_ptr: usize,
    vol: Mutex<DirectUnpackVolumeState>,
    extra_start_time: AtomicI64,
    /// Time spent unpacking (not waiting for a volume), for the job's UnpackSec.
    busy: Mutex<BusyTime>,
    processed: AtomicBool,
    cancelled: AtomicBool,
    /// The download was deleted (`nzb_deleted`): only then does a stop delete the dead
    /// volumes it borrowed. Any other stop (a failure, a hold) leaves them for
    /// post-processing, so no dead volume is fetched twice.
    deleted: AtomicBool,
    waiting_volume: AtomicBool,
    unpacking: AtomicBool,
    terminated: AtomicBool,
    exec_thread_key: AtomicUsize,
    /// The unpack slot this extraction holds while it extracts (`unpackslots`): given back
    /// while it waits for a volume, taken again when it goes on.
    slot: Mutex<Option<crate::unpackslots::Slot>>,
    /// "Waiting for an unpack slot" was logged for this download.
    slot_wait_told: AtomicBool,
    /// When `yield_if_wanted` last worked out this download's class.
    yield_check: Mutex<Option<std::time::Instant>>,
    /// True once `PostInfo` exists for this download (so `PostStageProgress` should mirror live
    /// extraction permille).
    post_active: AtomicBool,
    /// Last permille written to `POST_INT_STAGE_PROGRESS` (avoids redundant queue locks).
    last_stage_progress: AtomicI32,
}

/// Gives the direct unpack's slot back when the extraction step that took it ends, however it
/// ends.
struct SlotBack<'a>(&'a NzbgetRsDirectUnpack);

impl Drop for SlotBack<'_> {
    fn drop(&mut self) {
        self.0.yield_slot();
    }
}

/// Clears live direct-unpack pacing when the extraction step returns.
struct EndUnpackPacing(i32);

impl Drop for EndUnpackPacing {
    fn drop(&mut self) {
        crate::liveorder::end_unpack_pacing(self.0);
    }
}

impl NzbgetRsDirectUnpack {
    pub fn new(nzb_id: i32, thread_ptr: usize) -> Self {
        Self {
            nzb_id,
            thread_ptr,
            vol: Mutex::new(DirectUnpackVolumeState::default()),
            extra_start_time: AtomicI64::new(0),
            busy: Mutex::new(BusyTime::default()),
            processed: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
            deleted: AtomicBool::new(false),
            waiting_volume: AtomicBool::new(false),
            unpacking: AtomicBool::new(false),
            terminated: AtomicBool::new(false),
            exec_thread_key: AtomicUsize::new(0),
            slot: Mutex::new(None),
            slot_wait_told: AtomicBool::new(false),
            yield_check: Mutex::new(None),
            post_active: AtomicBool::new(false),
            last_stage_progress: AtomicI32::new(-1),
        }
    }

    /// Takes an unpack slot for this extraction unless it holds one, waiting while none is
    /// free for it (see `unpackslots`); false when the download was stopped meanwhile. Called
    /// on the extraction's own thread only, never with the queue locked.
    fn take_slot(&self, host: &QueueSubsysHost) -> bool {
        if self.slot.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
            return true;
        }
        let slot = crate::unpackslots::acquire(
            crate::unpackslots::Kind::Direct,
            &mut || self.slot_class(host),
            &mut || self.is_stopped_or_terminated(host),
            &mut |in_use, cap| {
                crate::unpack_progress::set_direct_waiting(self.nzb_id, true);
                if self.slot_wait_told.swap(true, Ordering::AcqRel) {
                    return;
                }
                let msg = cstr::nul_terminated(&slot_wait_message(in_use, cap));
                host.with_locked_queue(|dq_ptr| {
                    let n = host.queue_find_by_id(dq_ptr, self.nzb_id);
                    if n.is_some() {
                        Self::nzb_message(host, n, MK_INFO, &msg);
                    }
                });
            },
        );
        match slot {
            Some(slot) => {
                *self.slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(slot);
                true
            }
            None => false,
        }
    }

    /// At a safe point of the extraction (a volume opened or a member finished, a pass of a
    /// live set's members done: nothing is being written, the same state as when it stops to
    /// wait for a volume), gives the slot up and asks again when a waiter goes before this
    /// download now (`unpackslots::should_yield`): a paused or held download's extraction for
    /// an active download or a finished job, any one for a finished job that waited
    /// `unpackslots::OVERDUE`. Its class is worked out (under the queue lock) only when
    /// someone waits, at most every quarter second. Called on the extraction's own thread only,
    /// never with the queue locked.
    fn yield_if_wanted(&self, host: &QueueSubsysHost) {
        test_boundary_delay();
        test_wait_download_end(self.nzb_id);
        if !crate::unpackslots::anyone_waiting() {
            return;
        }
        {
            let mut last = self.yield_check.lock().unwrap_or_else(|e| e.into_inner());
            if last.is_some_and(|t| t.elapsed() < Duration::from_millis(250)) {
                return;
            }
            *last = Some(std::time::Instant::now());
        }
        let class = self.slot_class(host);
        let why = self
            .slot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|slot| crate::unpackslots::should_yield(slot, class));
        if let Some(why) = why {
            crate::unpack_progress::set_direct_waiting(self.nzb_id, true);
            self.yield_slot();
            host.with_locked_queue(|dq_ptr| {
                let n = host.queue_find_by_id(dq_ptr, self.nzb_id);
                if n.is_some() {
                    let name = host.nzb_snap(n, false).name;
                    let mut msg = b"Giving the unpack slot of ".to_vec();
                    msg.extend_from_slice(crate::cstr::until_nul(&name));
                    msg.extend_from_slice(match why {
                        crate::unpackslots::YieldFor::GoesFirst => {
                            b" to a download that goes first (option UnpackSlots)".as_slice()
                        }
                        crate::unpackslots::YieldFor::Overdue => {
                            b" to a finished download that waited a minute (option UnpackSlots)".as_slice()
                        }
                    });
                    Self::nzb_message(host, n, MK_INFO, &cstr::nul_terminated(&msg));
                }
            });
            // (stopped meanwhile: it goes on without one, and ends at its next look)
            if self.take_slot(host) {
                crate::unpack_progress::set_direct_waiting(self.nzb_id, false);
            }
        }
    }

    /// Gives the unpack slot back (the extraction waits for a volume, or ended).
    fn yield_slot(&self) {
        let slot = self.slot.lock().unwrap_or_else(|e| e.into_inner()).take();
        drop(slot);
    }

    /// The session tells the extraction it waits for a volume (`wait`) or goes on, on the
    /// extraction's own thread: waiting, it gives its unpack slot back; going on, it takes one
    /// again first (waiting for it while none is free), and only then counts as unpacking.
    fn session_wait(&self, host: &QueueSubsysHost, wait: bool) {
        crate::liveorder::set_unpack_waiting(self.nzb_id, wait);
        if wait {
            self.set_waiting(true);
            self.yield_slot();
        } else {
            // (stopped meanwhile: it goes on without one, and ends at its next look)
            if self.take_slot(host) {
                self.set_waiting(false);
            }
        }
    }

    fn archive_downloaded_bytes(
        &self,
        host: &QueueSubsysHost,
        dest_dir: &std::path::Path,
        ranks: &crate::liveorder::Ranks,
    ) -> u64 {
        let (mut total, completed_names) = host.with_locked_queue(|dq_ptr| {
            let Some(nzb) = self.find_nzb(host, dq_ptr) else {
                return (0u64, Vec::new());
            };
            let mut sum = 0u64;
            for i in 0..host.nzb_file_len(nzb.ptr) {
                let f = host.file_snap(host.nzb_file_at(nzb.ptr, i));
                if !f.deleted && ranks.of(cstr::until_nul(&f.filename)).is_some() {
                    sum = sum.saturating_add(f.size.saturating_sub(f.remaining_size).max(0) as u64);
                }
            }
            let mut done = Vec::new();
            for i in 0..host.nzb_completed_files_len(nzb.ptr) {
                let cf = host.nzb_completed_file_at(nzb.ptr, i);
                let name = cstr::until_nul(&cf.filename);
                if ranks.of(name).is_some() {
                    done.push(name.to_vec());
                }
            }
            (sum, done)
        });
        for name in completed_names {
            if let Ok(meta) = std::fs::metadata(dest_dir.join(crate::fsops::path(&name))) {
                total = total.saturating_add(meta.len());
            }
        }
        total
    }

    /// Where this download's extraction stands in the queue for a slot.
    fn slot_class(&self, host: &QueueSubsysHost) -> crate::unpackslots::Class {
        let opts = host.opts();
        host.with_locked_queue(|dq_ptr| {
            let n = host.queue_find_by_id(dq_ptr, self.nzb_id);
            if n.is_none() {
                return crate::unpackslots::Class::Paused;
            }
            direct_unpack_class(host, &opts, n)
        })
    }

    fn lock_vol(&self) -> std::sync::MutexGuard<'_, DirectUnpackVolumeState> {
        self.vol.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_unpacking(&self) -> bool {
        self.unpacking.load(Ordering::Acquire)
    }

    pub fn is_waiting_volume(&self) -> bool {
        self.waiting_volume.load(Ordering::Acquire)
    }

    fn set_waiting(&self, waiting: bool) {
        self.account_busy(&self.waiting_volume, waiting);
        crate::unpack_progress::set_direct_waiting(self.nzb_id, waiting);
    }

    fn sync_post_stage_progress(&self, host: &QueueSubsysHost, permille: i32) {
        if !self.post_active.load(Ordering::Acquire) {
            return;
        }
        let clamped = permille.clamp(0, 1000);
        if self.last_stage_progress.swap(clamped, Ordering::Relaxed) == clamped {
            return;
        }
        host.with_locked_queue(|dq_ptr| {
            let n = host.queue_find_by_id(dq_ptr, self.nzb_id);
            if n.is_some() {
                let ns = host.nzb_snap(n, false);
                if ns.post_info_ptr.is_some() {
                    host.post_set_int(
                        ns.post_info_ptr,
                        crate::queuesubsys_host::POST_INT_STAGE_PROGRESS,
                        clamped,
                    );
                }
            }
        });
    }

    fn archive_set_total_bytes(
        &self,
        host: &QueueSubsysHost,
        dest_dir: &std::path::Path,
        ranks: &crate::liveorder::Ranks,
    ) -> u64 {
        let (mut total, completed_names) = host.with_locked_queue(|dq_ptr| {
            let Some(nzb) = self.find_nzb(host, dq_ptr) else {
                return (0u64, Vec::new());
            };
            let mut sum = 0u64;
            for i in 0..host.nzb_file_len(nzb.ptr) {
                let f = host.file_snap(host.nzb_file_at(nzb.ptr, i));
                if !f.deleted && ranks.of(cstr::until_nul(&f.filename)).is_some() {
                    let est = if f.decoded_file_size > 0 {
                        f.decoded_file_size as u64
                    } else if f.size > 0 {
                        (f.size as u64).saturating_mul(975) / 1000
                    } else {
                        0
                    };
                    sum = sum.saturating_add(est);
                }
            }
            let mut done = Vec::new();
            for i in 0..host.nzb_completed_files_len(nzb.ptr) {
                let cf = host.nzb_completed_file_at(nzb.ptr, i);
                let name = cstr::until_nul(&cf.filename);
                if ranks.of(name).is_some() {
                    done.push(name.to_vec());
                }
            }
            (sum, done)
        });
        for name in completed_names {
            if let Ok(meta) = std::fs::metadata(dest_dir.join(crate::fsops::path(&name))) {
                total = total.saturating_add(meta.len());
            }
        }
        total
    }

    fn set_unpacking(&self, unpacking: bool) {
        self.account_busy(&self.unpacking, unpacking);
    }

    /// Sets `flag`; unpacking counts while an archive is being extracted and no volume
    /// is awaited. The store and the reading of both flags happen under the busy lock,
    /// so transitions from the downloader and the extractor apply in order.
    fn account_busy(&self, flag: &AtomicBool, value: bool) {
        let mut busy = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        flag.store(value, Ordering::Release);
        let active =
            self.unpacking.load(Ordering::Acquire) && !self.waiting_volume.load(Ordering::Acquire);
        busy.set_active(active, std::time::Instant::now());
    }

    fn is_stopped(&self, host: &QueueSubsysHost) -> bool {
        host.thread_is_stopped(self.thread_ptr)
    }

    fn is_stopped_or_terminated(&self, host: &QueueSubsysHost) -> bool {
        self.is_stopped(host) || self.terminated.load(Ordering::Acquire)
    }

    /// Writes to the global log only.
    fn global_log(kind: i32, msg: &[u8]) {
        crate::log::log_active_bytes(kind, cstr::until_nul(msg));
    }

    /// Adds a message to the download's message list.
    fn nzb_message(host: &QueueSubsysHost, nzb_ptr: NzbRef, kind: i32, msg: &[u8]) {
        host.nzb_add_message(nzb_ptr, kind, cstr::until_nul(msg));
    }

    /// Shows `label` as the post-processing progress, when the download has post info.
    fn post_progress_label(host: &QueueSubsysHost, nzb_ptr: NzbRef, label: &[u8]) {
        let ns = host.nzb_snap(nzb_ptr, false);
        if ns.post_info_ptr.is_some() {
            host.post_set_progress_label(ns.post_info_ptr, cstr::until_nul(label));
        }
    }

    /// The direct unpack's download in the locked queue `dq_ptr`.
    fn find_nzb(&self, host: &QueueSubsysHost, dq_ptr: usize) -> Option<DirectUnpackNzb> {
        let n = host.queue_find_by_id(dq_ptr, self.nzb_id);
        if n.is_none() {
            return None;
        }
        let ns = host.nzb_snap(n, false);
        let password = host.nzb_get_param(n, b"*Unpack:Password");
        let opts = crate::options::active_options();
        let sc = opts.as_ref().map(|o| o.scalars());
        Some(DirectUnpackNzb {
            ptr: n,
            name: cstr::until_nul(&ns.name).to_vec(),
            dest_dir: cstr::until_nul(&ns.dest_dir).to_vec(),
            password: password.map(|p| cstr::until_nul(&p).to_vec()),
            inter_dir_opt: cstr::until_nul(
                opts.as_ref()
                    .map_or(&b""[..], |o| o.str_bytes(OptStr::InterDir)),
            )
            .to_vec(),
            use_temp_unpack_dir: sc.as_ref().is_some_and(|s| s.use_temp_unpack_dir != 0),
            unpack_cleanup_disk: sc.as_ref().is_some_and(|s| s.unpack_cleanup_disk != 0),
            owned: host.nzb_unpack_thread_ptr(n) == self.thread_ptr,
            has_post_info: ns.has_post_info,
        })
    }

    fn final_dir_name(host: &QueueSubsysHost, nzb_ptr: NzbRef) -> Vec<u8> {
        cstr::until_nul(&host.nzb_build_final_dir_name(nzb_ptr)).to_vec()
    }

    /// Clears the download's unpack thread and sets its direct unpack status.
    fn finish_nzb(host: &QueueSubsysHost, nzb_ptr: NzbRef, status: DirectUnpackStatus) {
        use crate::queuesubsys_host::NZB_ACT_CLEAR_UNPACK_THREAD;
        host.nzb_action(nzb_ptr, NZB_ACT_CLEAR_UNPACK_THREAD);
        host.nzb_set_direct_unpack_status(nzb_ptr, status);
        crate::directrenamer::forget_posted_set(host.nzb_snap(nzb_ptr, false).id);
    }

    fn add_extra_time(&self, host: &QueueSubsysHost, nzb_ptr: NzbRef, clear_working: bool) {
        let start = self.extra_start_time.swap(0, Ordering::AcqRel);
        let extra_sec = if start != 0 {
            (current_time_sec() - start) as c_int
        } else {
            0
        };
        // The unpacking done so far, while downloading and after, and the part while
        // downloading (split when the download completed); reported once.
        let (busy_sec, live_sec) = self
            .busy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take_secs(std::time::Instant::now());
        if start != 0 || clear_working || busy_sec != 0 {
            use crate::queuesubsys_host::{
                NZB_INT_LIVE_UNPACK_SEC, NZB_INT_POST_TOTAL_SEC, NZB_INT_UNPACK_SEC,
                POST_INT_WORKING,
            };
            // busy_sec: seconds spent unpacking (while downloading too), live_sec: the part
            // of it while downloading; extra_sec: the wait after the download, which
            // post-processing spent on direct unpack.
            let ns = host.nzb_snap(nzb_ptr, false);
            if busy_sec != 0 {
                host.nzb_set_int(nzb_ptr, NZB_INT_UNPACK_SEC, ns.unpack_sec + busy_sec);
            }
            if live_sec != 0 {
                host.nzb_set_int(
                    nzb_ptr,
                    NZB_INT_LIVE_UNPACK_SEC,
                    ns.live_unpack_sec + live_sec,
                );
            }
            if start != 0 {
                host.nzb_set_int(
                    nzb_ptr,
                    NZB_INT_POST_TOTAL_SEC,
                    ns.post_total_sec + extra_sec,
                );
            }
            if clear_working && ns.post_info_ptr.is_some() && !ns.has_live_repair_thread {
                host.post_set_int(ns.post_info_ptr, POST_INT_WORKING, 0);
            }
        }
    }

    pub(crate) fn stop_with_nzb(&self, host: &QueueSubsysHost, nzb_ptr: NzbRef) {
        let info_name = self.lock_vol().info_name.clone();
        Self::global_log(MK_DEBUG, &[b"Stopping ", info_name.as_slice()].concat());

        let pp_stopped =
            crate::ffi::active_prepost().is_some_and(|pp| host.prepost_is_stopped(pp.owner_ptr()));
        if !pp_stopped {
            self.cancelled.store(true, Ordering::Release);
        }

        if self.processed.load(Ordering::Acquire) {
            let cancel_msg = trunc_1023([b"Cancelling ", info_name.as_slice()].concat());
            if nzb_ptr.is_some() {
                let c_msg = cstr::nul_terminated(&cancel_msg);
                Self::nzb_message(host, nzb_ptr, MK_WARNING, &c_msg);
            } else {
                Self::global_log(MK_WARNING, &cancel_msg);
            }
        }

        if nzb_ptr.is_some() {
            self.add_extra_time(host, nzb_ptr, true);
        }

        host.thread_stop(self.thread_ptr);

        if self.unpacking.load(Ordering::Acquire) {
            self.terminated.store(true, Ordering::Release);
        }
    }

    /// Picks up volumes released by a repair: a released volume the extractor is waiting for
    /// ends the wait, a released first volume is queued for extraction. A failed repair stops
    /// the thread.
    fn apply_releases(&self, host: &QueueSubsysHost) {
        let (released, abandoned) = direct_unpack_take_released(self.nzb_id);
        if abandoned && !self.cancelled.swap(true, Ordering::AcqRel) {
            host.thread_stop(self.thread_ptr);
            if self.unpacking.load(Ordering::Acquire) {
                self.terminated.store(true, Ordering::Release);
            }
            return;
        }
        if released.is_empty() {
            return;
        }
        let mut v = self.lock_vol();
        for filename in released {
            Self::global_log(
                MK_DEBUG,
                &[b"Released repaired volume ".as_slice(), filename.as_slice()].concat(),
            );
            if v.waiting_file
                .as_ref()
                .is_some_and(|wf| wf.eq_ignore_ascii_case(&filename))
            {
                v.waiting_file = None;
                self.set_waiting(false);
            }
            if crate::unpack::direct_unpack_is_main_archive(&filename) {
                v.archives.push_back(filename);
            }
        }
    }

    /// Queues the first volumes whose headers the download has written (see
    /// `livewrite::heads`): their sets are extracted from there while they download, before
    /// the first volume is complete.
    fn take_heads(&self, dest_dir: &[u8], started: &[Vec<u8>]) {
        let heads = crate::livewrite::heads(self.nzb_id);
        if heads.is_empty() {
            return;
        }
        let mut v = self.lock_vol();
        for full in heads {
            let Some(name) = full
                .strip_prefix(dest_dir)
                .and_then(|rest| rest.strip_prefix(&[crate::paths::PATH_SEPARATOR][..]))
            else {
                continue;
            };
            if name.is_empty()
                || !crate::unpack::direct_unpack_is_main_archive(name)
                || direct_unpack_hole_view(&full).is_some_and(|h| h.is_empty())
                || started.iter().any(|a| a.eq_ignore_ascii_case(name))
                || v.archives.iter().any(|a| a.eq_ignore_ascii_case(name))
            {
                continue;
            }
            v.archives.push_back(name.to_vec());
        }
    }

    pub(crate) fn file_downloaded(&self, host: &QueueSubsysHost, fi_ptr: FileRef) {
        let fs = host.file_snap(fi_ptr);
        let nzb_ptr = fs.nzb_ptr;
        let nzb_name = if nzb_ptr.is_some() {
            cstr::until_nul(&host.nzb_snap(nzb_ptr, false).name).to_vec()
        } else {
            Vec::new()
        };
        let filename = cstr::until_nul(&fs.filename).to_vec();
        let failed_articles = fs.failed_articles;

        Self::global_log(
            MK_DEBUG,
            &[
                b"FileDownloaded for ",
                nzb_name.as_slice(),
                b"/",
                filename.as_slice(),
            ]
            .concat(),
        );

        if crate::filetypes::is_rar_file(&filename) && failed_articles > 0 {
            // A damaged volume pauses extraction until it is repaired; nothing is cancelled.
            let dest_dir = (nzb_ptr.is_some()).then(|| host.nzb_snap(nzb_ptr, false).dest_dir);
            let Some(dest_dir) = dest_dir else {
                self.stop_with_nzb(host, nzb_ptr);
                return;
            };
            let full = [
                dest_dir.as_slice(),
                &[crate::paths::PATH_SEPARATOR],
                filename.as_slice(),
            ]
            .concat();
            let skippable = direct_unpack_hole_view(&full).is_some_and(|h| !h.is_empty());
            if skippable {
                // Its lost ranges are known: extraction reads past them and the output is
                // patched once the volume is repaired.
                let mut v = self.lock_vol();
                if v.waiting_file
                    .as_ref()
                    .is_some_and(|wf| wf.eq_ignore_ascii_case(&filename))
                {
                    v.waiting_file = None;
                    self.set_waiting(false);
                }
                if crate::unpack::direct_unpack_is_main_archive(&filename) {
                    v.archives.push_back(filename);
                }
                return;
            }
            direct_unpack_hold(self.nzb_id, &full);
            let msg = trunc_1023(
                [
                    b"Pausing direct unpack at ".as_slice(),
                    filename.as_slice(),
                    b" until it is repaired",
                ]
                .concat(),
            );
            let c_msg = cstr::nul_terminated(&msg);
            Self::nzb_message(host, nzb_ptr, MK_INFO, &c_msg);
            return;
        }

        let mut v = self.lock_vol();
        if v.waiting_file
            .as_ref()
            .is_some_and(|wf| wf.eq_ignore_ascii_case(&filename))
        {
            v.waiting_file = None;
            self.set_waiting(false);
        }

        if crate::unpack::direct_unpack_is_main_archive(&filename) {
            v.archives.push_back(filename.clone());
        }
        drop(v);

        if failed_articles == 0
            && nzb_ptr.is_some()
            && all_rar_volumes_finished_in_nzb(
                host,
                nzb_ptr,
                Some(fs.id),
                crate::filetypes::is_rar_file(&filename),
            )
        {
            direct_unpack_mark_rar_volumes_finished(self.nzb_id);
        }
        direct_unpack_bump_state(self.nzb_id);
    }

    pub(crate) fn nzb_downloaded(&self, host: &QueueSubsysHost, nzb_ptr: NzbRef) {
        // Extraction from here on is post-download work, also when it resumes after a
        // repair releases volumes parked below.
        self.busy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .mark_download_done(std::time::Instant::now());
        let ns = host.nzb_snap(nzb_ptr, false);
        let nzb_name = cstr::until_nul(&ns.name).to_vec();
        let has_post_info = ns.has_post_info;
        Self::global_log(
            MK_DEBUG,
            &[b"NzbDownloaded for ", nzb_name.as_slice()].concat(),
        );

        let (waiting_missing, progress_label) = {
            let mut v = self.lock_vol();
            v.nzb_completed = true;
            direct_unpack_mark_downloaded(self.nzb_id);
            if direct_unpack_set_awaiting_repair(self.nzb_id) {
                drop(v);
                // Volumes are still on hold: post-processing repairs the download first, then
                // releases them and extraction continues where it paused.
                let msg = trunc_1023(
                    [
                        b"Direct unpack for ".as_slice(),
                        nzb_name.as_slice(),
                        b" waits for the repair of its damaged volumes",
                    ]
                    .concat(),
                );
                let c_msg = cstr::nul_terminated(&msg);
                Self::nzb_message(host, nzb_ptr, MK_INFO, &c_msg);
                self.add_extra_time(host, nzb_ptr, true);
                return;
            }
            if let Some(ref wf) = v.waiting_file {
                (Some(wf.clone()), Vec::new())
            } else {
                (None, v.progress_label.clone())
            }
        };

        if let Some(wf) = waiting_missing {
            let msg = trunc_1023([b"Could not find volume ", wf.as_slice()].concat());
            let c_msg = cstr::nul_terminated(&msg);
            Self::nzb_message(host, nzb_ptr, MK_WARNING, &c_msg);
            self.stop_with_nzb(host, nzb_ptr);
            return;
        }

        self.extra_start_time
            .store(current_time_sec(), Ordering::Release);
        if has_post_info {
            self.post_active.store(true, Ordering::Release);
            let c_lbl = cstr::nul_terminated(&progress_label);
            Self::post_progress_label(host, nzb_ptr, &c_lbl);
            if let Some(pm) = crate::unpack_progress::current_permille(self.nzb_id) {
                let clamped = pm.clamp(0, 1000);
                self.last_stage_progress.store(clamped, Ordering::Relaxed);
                let ns = host.nzb_snap(nzb_ptr, false);
                if ns.post_info_ptr.is_some() {
                    host.post_set_int(
                        ns.post_info_ptr,
                        crate::queuesubsys_host::POST_INT_STAGE_PROGRESS,
                        clamped,
                    );
                }
            }
        }
    }

    pub(crate) fn nzb_deleted(&self, host: &QueueSubsysHost, nzb_ptr: NzbRef) {
        let ns = host.nzb_snap(nzb_ptr, false);
        let nzb_name = cstr::until_nul(&ns.name).to_vec();
        Self::global_log(
            MK_DEBUG,
            &[b"NzbDeleted for ", nzb_name.as_slice()].concat(),
        );
        crate::unpack_progress::clear(self.nzb_id);
        Self::finish_nzb(host, nzb_ptr, DirectUnpackStatus::Failure);
        self.deleted.store(true, Ordering::Release);
        self.stop_with_nzb(host, nzb_ptr);
    }

    fn add_message(
        &self,
        host: &QueueSubsysHost,
        kind: i32,
        text: &[u8],
        local: &mut DirectUnpackRunLocal,
    ) {
        Self::global_log(MK_DEBUG, text);

        let info = crate::unpack::parse_unpack_message(text, &local.unpack_dir, false);
        let msg_text: Vec<u8> = if info.strip_extracting_dir != 0 {
            trunc_1023([b"Unrar: Extracting ", &text[info.stripped_suffix_offset..]].concat())
        } else {
            trunc_1023(text.to_vec())
        };

        if info.is_insert_disk != 0 {
            let filename = if info.insert_disk_name_len > 0
                && info.insert_disk_name_offset + info.insert_disk_name_len <= text.len()
            {
                trunc_1023(
                    text[info.insert_disk_name_offset
                        ..info.insert_disk_name_offset + info.insert_disk_name_len]
                        .to_vec(),
                )
            } else {
                Vec::new()
            };
            self.wait_next_volume(host, &filename, local);
            return;
        }

        host.with_locked_queue(|dq_ptr| {
            let nzb = self.find_nzb(host, dq_ptr);
            let nzb_ptr = nzb.as_ref().map_or(NzbRef::NONE, |n| n.ptr);
            let has_post_info = nzb.as_ref().is_some_and(|n| n.has_post_info);
            if has_post_info {
                self.post_active.store(true, Ordering::Release);
            }

            let c_msg = cstr::nul_terminated(&msg_text);
            if nzb_ptr.is_some() {
                Self::nzb_message(host, nzb_ptr, kind, &c_msg);
            } else {
                Self::global_log(kind, &msg_text);
            }

            if info.has_extracting_progress != 0 && nzb_ptr.is_some() && msg_text.len() >= 7 {
                let lbl = msg_text[7..].to_vec();
                self.lock_vol().progress_label = lbl.clone();
                if has_post_info {
                    let c_lbl = cstr::nul_terminated(&lbl);
                    Self::post_progress_label(host, nzb_ptr, &c_lbl);
                }
            }

            if info.has_extracting_from != 0 && nzb_ptr.is_some() && text.len() >= 7 {
                let lbl = text[7..].to_vec();
                self.lock_vol().progress_label = lbl.clone();
                if has_post_info {
                    let c_lbl = cstr::nul_terminated(&lbl);
                    Self::post_progress_label(host, nzb_ptr, &c_lbl);
                }
                if text.len() >= 23 {
                    local.extracted_archives.push(text[23..].to_vec());
                }
            }

            if !self.is_stopped(host)
                && (info.decrypt_error != 0
                    || info.direct_password_error != 0
                    || info.crc_or_volume_error != 0)
            {
                self.stop_with_nzb(host, nzb_ptr);
            }
        });

        if info.all_ok != 0 {
            local.all_ok_received = true;
        }
    }

    fn wait_next_volume(
        &self,
        host: &QueueSubsysHost,
        filename: &[u8],
        local: &mut DirectUnpackRunLocal,
    ) {
        Self::global_log(MK_DEBUG, &[b"WaitNextVolume for ", filename].concat());

        host.with_locked_queue(|dq_ptr| {
            if let Some(nzb) = self.find_nzb(host, dq_ptr) {
                let nzb_ptr = nzb.ptr;
                let cur_final = Self::final_dir_name(host, nzb_ptr);
                if nzb.dest_dir != local.dest_dir || cur_final != local.final_dir {
                    let cur_name = nzb.name;
                    let msg = trunc_1023(
                        [
                            b"Stopping direct unpack for ",
                            cur_name.as_slice(),
                            b" due to changed destination directory",
                        ]
                        .concat(),
                    );
                    let c_msg = cstr::nul_terminated(&msg);
                    Self::nzb_message(host, nzb_ptr, MK_WARNING, &c_msg);
                    self.stop_with_nzb(host, nzb_ptr);
                }
            }
        });

        let sep = crate::paths::PATH_SEPARATOR;
        let full_filename = [local.dest_dir.as_slice(), &[sep], filename].concat();
        let on_hold = direct_unpack_is_held_path(&full_filename);
        if !on_hold && crate::fsops::file_exists(&full_filename, &crate::fsops::posix_stat) {
            self.set_waiting(false);
        } else {
            let nzb_completed = {
                let mut v = self.lock_vol();
                v.waiting_file = Some(filename.to_vec());
                self.set_waiting(true);
                v.nzb_completed
            };
            if nzb_completed && !on_hold {
                let msg = [b"Could not find volume ", filename].concat();
                self.add_message(host, MK_WARNING, &msg, local);
                host.with_locked_queue(|dq_ptr| {
                    let nzb_ptr = self.find_nzb(host, dq_ptr).map_or(NzbRef::NONE, |n| n.ptr);
                    self.stop_with_nzb(host, nzb_ptr);
                });
            }
        }
    }

    /// Ends direct unpack after a typed extraction failure (wrong or missing password, damage
    /// that could not be repaired); post-processing takes over as before.
    fn stop_for_failure(
        &self,
        host: &QueueSubsysHost,
        failure: &crate::progressive_unpack::Failure,
    ) {
        Self::global_log(
            MK_DEBUG,
            format!("Direct unpack stopped: {failure}").as_bytes(),
        );
        host.with_locked_queue(|dq_ptr| {
            let nzb_ptr = self.find_nzb(host, dq_ptr).map_or(NzbRef::NONE, |n| n.ptr);
            if !self.is_stopped(host) {
                self.stop_with_nzb(host, nzb_ptr);
            }
        });
    }

    fn create_unpack_dir(&self, host: &QueueSubsysHost, local: &mut DirectUnpackRunLocal) {
        let sep = crate::paths::PATH_SEPARATOR;
        let use_inter_dir = crate::unpack::job_dir_is_intermediate(
            &local.dest_dir,
            &local.inter_dir_opt,
            sep,
            Some(self.nzb_id),
        );
        local.final_dir_created = use_inter_dir
            && !crate::fsops::directory_exists(&local.final_dir, &crate::fsops::posix_stat);

        let dest_dir = if use_inter_dir && !local.final_dir.is_empty() {
            local.final_dir.as_slice()
        } else {
            local.dest_dir.as_slice()
        };
        local.unpack_dir = if local.use_temp_unpack_dir {
            [dest_dir, &[sep], b"_unpack"].concat()
        } else {
            dest_dir.to_vec()
        };

        Self::global_log(
            MK_DETAIL,
            &[b"Unpacking into ", local.unpack_dir.as_slice()].concat(),
        );

        let mut errmsg = Vec::new();
        if !crate::fsops::force_directories(
            &local.unpack_dir,
            &mut errmsg,
            &crate::fsops::posix_stat,
        ) {
            let m = [
                b"Could not create directory ",
                local.unpack_dir.as_slice(),
                b": ",
                errmsg.as_slice(),
            ]
            .concat();
            self.add_message(host, MK_ERROR, &m, local);
        }
    }

    fn cleanup(&self, host: &QueueSubsysHost, local: &mut DirectUnpackRunLocal) {
        Self::global_log(
            MK_DEBUG,
            &[b"Cleanup for ", local.info_name.as_slice()].concat(),
        );
        let use_temp = local.use_temp_unpack_dir;
        let unpack_dir = local.unpack_dir.clone();
        let fin_created = local.final_dir_created;
        let final_dir = local.final_dir.clone();

        let meta_parent = queue_partial_meta_parent(&host.opts().queue_dir);
        crate::unpack::direct_unpack_cleanup_with_meta(
            use_temp,
            &unpack_dir,
            fin_created,
            &final_dir,
            meta_parent.as_deref(),
            &mut |kind, msg| {
                let mk = if kind == 1 { MK_ERROR } else { MK_INFO };
                self.add_message(host, mk, msg, local);
            },
        );
    }

    /// Extracts a 7z, ZIP or split-file set while it downloads (see `livefeed`). The set's
    /// last volume, which holds its directory, is moved up the download queue first. A set
    /// that cannot be extracted live is left to post-processing, which extracts it as before.
    fn execute_live(
        &self,
        host: &QueueSubsysHost,
        archive_name: &[u8],
        local: &mut DirectUnpackRunLocal,
    ) {
        use crate::livefeed::Outcome;
        local.all_ok_received = false;
        let names = host.with_locked_queue(|dq_ptr| {
            let Some(nzb) = self.find_nzb(host, dq_ptr) else {
                return Vec::new();
            };
            let mut names: Vec<Vec<u8>> = Vec::new();
            for i in 0..host.nzb_file_len(nzb.ptr) {
                let f = host.file_snap(host.nzb_file_at(nzb.ptr, i));
                if !f.deleted {
                    names.push(cstr::until_nul(&f.filename).to_vec());
                }
            }
            for i in 0..host.nzb_completed_files_len(nzb.ptr) {
                let f = host.nzb_completed_file_at(nzb.ptr, i);
                names.push(cstr::until_nul(&f.filename).to_vec());
            }
            names
        });
        let Some(set) = crate::livefeed::live_set(archive_name, &names) else {
            // Not a set this download carries whole: post-processing looks at it.
            local.unpack_ok = true;
            return;
        };
        // The download takes the set's volumes in extraction order; the headers the map needs
        // first (the start of the first volume, the directory at the end of the last) are
        // asked for by offset while it waits for them (`livefeed::try_map`).
        crate::liveorder::set_order(self.nzb_id, &set.volumes);

        let _slot_back = SlotBack(self);
        if !self.take_slot(host) || self.is_stopped(host) {
            return;
        }
        self.set_waiting(false);
        self.exec_thread_key
            .store(current_thread_key(), Ordering::Release);
        self.set_unpacking(true);

        let dir = crate::fsops::path(&local.dest_dir).to_path_buf();
        let ranks_opt = crate::liveorder::ranks(self.nzb_id);
        let initial_downloaded = ranks_opt
            .as_ref()
            .map_or(0, |ranks| self.archive_downloaded_bytes(host, &dir, ranks));
        let set_packed_bytes = ranks_opt
            .as_ref()
            .map_or(0, |ranks| self.archive_set_total_bytes(host, &dir, ranks));
        let nzb_id = self.nzb_id;
        crate::unpack_progress::begin_direct_archive(nzb_id, set_packed_bytes);
        crate::liveorder::begin_unpack_pacing(nzb_id, initial_downloaded);
        crate::liveorder::set_unpack_has_holds(nzb_id, direct_unpack_has_holds(nzb_id));
        let _end_pace = EndUnpackPacing(nzb_id);
        let password = String::from_utf8_lossy(&local.password).into_owned();
        let mut feed = DirectUnpackFeed {
            nzb_id: self.nzb_id,
            expected_volumes: set.volumes.len() as u64,
        };
        let on_progress = |n: u64| {
            crate::liveorder::note_unpacked(nzb_id, n);
            if let Some(pm) = crate::unpack_progress::note_written(nzb_id, n) {
                self.sync_post_stage_progress(host, pm);
            }
        };
        let on_total = |total: u64| {
            crate::unpack_progress::set_archive_exact_total(nzb_id, total);
        };
        let on_encrypted = |enc: bool| {
            record_archive_encrypted(host, nzb_id, enc);
        };
        let req = crate::livefeed::Request {
            dir: &dir,
            set: &set,
            password: &password,
            on_progress: Some(&on_progress),
            on_total: Some(&on_total),
            on_encrypted: Some(&on_encrypted),
        };
        let cell = std::cell::RefCell::new(&mut *local);
        let reads = crate::livewrite::read_counts();
        let outcome = crate::livefeed::extract(
            &req,
            &mut feed,
            &mut || {
                let mut guard_local = cell.borrow_mut();
                let local = &mut **guard_local;
                if !self.processed.load(Ordering::Acquire) {
                    let m = [b"Directly unpacking ", local.name.as_slice()].concat();
                    self.add_message(host, MK_INFO, &m, local);
                    self.cleanup(host, local);
                    self.create_unpack_dir(host, local);
                    self.processed.store(true, Ordering::Release);
                }
                if local.unpack_dir.is_empty() {
                    return None;
                }
                let unpack_dir = local.unpack_dir.clone();
                let guard = local
                    .unpack_guard
                    .get_or_insert_with(|| {
                        let _ = crate::unpacklimits::take_handed_over(crate::fsops::path(
                            &unpack_dir,
                        ));
                        crate::unpacklimits::Guard::shared(
                            crate::fsops::path(&unpack_dir),
                            &[
                                crate::fsops::path(&local.dest_dir),
                                crate::fsops::path(&local.final_dir),
                            ],
                        )
                    })
                    .clone();
                Some((crate::fsops::path(&unpack_dir).to_path_buf(), Some(guard)))
            },
            &mut |kind, msg| {
                let msg_kind = match kind {
                    0 | 4 => MK_INFO,
                    1 => MK_ERROR,
                    2 => MK_WARNING,
                    _ => MK_DETAIL,
                };
                self.add_message(host, msg_kind, msg.as_bytes(), &mut cell.borrow_mut());
            },
            &mut || {
                self.apply_releases(host);
                self.is_stopped_or_terminated(host)
            },
            &|waiting| self.session_wait(host, waiting),
            &|| self.yield_if_wanted(host),
        );
        drop(cell);
        if let Some(summary) = crate::livewrite::read_summary(reads, crate::livewrite::read_counts()) {
            self.add_message(host, MK_DETAIL, summary.as_bytes(), local);
        }

        self.set_unpacking(false);
        self.exec_thread_key.store(0, Ordering::Release);
        self.set_waiting(false);

        match outcome {
            Outcome::Done { files, bytes, .. } => {
                Self::global_log(
                    MK_DETAIL,
                    format!(
                        "Direct unpack extracted {} live: {files} file(s), {bytes} bytes",
                        String::from_utf8_lossy(archive_name)
                    )
                    .as_bytes(),
                );
                self.add_message(host, MK_INFO, b"Unrar: All OK", local);
                local.unpack_ok = local.all_ok_received
                    && !self.terminated.load(Ordering::Acquire)
                    && !self.is_stopped(host);
                crate::unpack_progress::finish_direct_archive(nzb_id, local.unpack_ok, Some(bytes));
            }
            Outcome::Declined(why) => {
                crate::unpack_progress::finish_direct_archive(nzb_id, false, None);
                let msg = trunc_1023(
                    [
                        b"Direct unpack leaves ".as_slice(),
                        archive_name,
                        b" to post-processing: ",
                        why.as_bytes(),
                    ]
                    .concat(),
                );
                host.with_locked_queue(|dq_ptr| {
                    let nzb_ptr = self.find_nzb(host, dq_ptr).map_or(NzbRef::NONE, |n| n.ptr);
                    if nzb_ptr.is_some() {
                        Self::nzb_message(host, nzb_ptr, MK_INFO, &cstr::nul_terminated(&msg));
                    }
                });
                local.unpack_ok =
                    !self.terminated.load(Ordering::Acquire) && !self.is_stopped(host);
            }
            Outcome::Failed(why) => {
                crate::unpack_progress::finish_direct_archive(nzb_id, false, None);
                Self::global_log(
                    MK_DEBUG,
                    format!("Direct unpack stopped: {why}").as_bytes(),
                );
                local.unpack_ok = false;
            }
        }
    }

    fn execute_unrar(
        &self,
        host: &QueueSubsysHost,
        archive_name: &[u8],
        local: &mut DirectUnpackRunLocal,
    ) {
        local.all_ok_received = false;

        let _slot_back = SlotBack(self);
        if !self.take_slot(host) || self.is_stopped(host) {
            return;
        }
        self.set_waiting(false);
        self.exec_thread_key
            .store(current_thread_key(), Ordering::Release);
        self.set_unpacking(true);

        let sep = crate::paths::PATH_SEPARATOR;
        let full_archive_path =
            trunc_1023([local.dest_dir.as_slice(), &[sep], archive_name].concat());
        let unpack_dir = local.unpack_dir.clone();
        let pw_bytes = local.password.clone();
        let pw_str = std::str::from_utf8(&pw_bytes).unwrap_or("");
        let cleanup_disk = local.unpack_cleanup_disk;

        let mut failure: Option<crate::progressive_unpack::Failure> = None;
        // Set while the progressive session itself is parked on a volume: it logs from inside
        // its wait (a volume patched in line, say), and holding it there would never end.
        let session_parked = AtomicBool::new(false);
        let guard = local
            .unpack_guard
            .get_or_insert_with(|| {
                // A guard an earlier run left for this folder is stale.
                let _ = crate::unpacklimits::take_handed_over(crate::fsops::path(&unpack_dir));
                crate::unpacklimits::Guard::shared(
                    crate::fsops::path(&unpack_dir),
                    &[
                        crate::fsops::path(&local.dest_dir),
                        crate::fsops::path(&local.final_dir),
                    ],
                )
            })
            .clone();
        let feed = Box::new(DirectUnpackFeed {
            nzb_id: self.nzb_id,
            expected_volumes: local.expected_volumes,
        });
        // The download takes the set's volumes in extraction order (as registered from the
        // set's names already, when it was).
        if crate::liveorder::ranks(self.nzb_id).is_none() {
            crate::liveorder::set_order(
                self.nzb_id,
                &rar_volume_names(archive_name, local.expected_volumes),
            );
        }
        let nzb_id = self.nzb_id;
        let ranks_opt = crate::liveorder::ranks(nzb_id);
        let dest_path = crate::fsops::path(&local.dest_dir);
        let initial_downloaded = ranks_opt
            .as_ref()
            .map_or(0, |ranks| self.archive_downloaded_bytes(host, dest_path, ranks));
        let set_packed_bytes = ranks_opt
            .as_ref()
            .map_or(0, |ranks| self.archive_set_total_bytes(host, dest_path, ranks));
        crate::unpack_progress::begin_direct_archive(nzb_id, set_packed_bytes);
        crate::liveorder::begin_unpack_pacing(nzb_id, initial_downloaded);
        let _end_pace = EndUnpackPacing(nzb_id);
        let on_progress = |p: crate::progressive_unpack::Progress| match p {
            crate::progressive_unpack::Progress::Written(n) => {
                crate::liveorder::note_unpacked(nzb_id, n);
            }
            crate::progressive_unpack::Progress::Adopted(n) => {
                crate::liveorder::note_adopted(nzb_id, n);
            }
            crate::progressive_unpack::Progress::MemberSize(_) => {}
            crate::progressive_unpack::Progress::Encrypted(_) => {}
            crate::progressive_unpack::Progress::Reset => {
                crate::liveorder::reset_unpack_progress(nzb_id);
            }
        };
        let on_stage_permille = |pm: i32| {
            self.sync_post_stage_progress(host, pm);
        };
        let reads = crate::livewrite::read_counts();
        let meta_parent = persistent_meta_parent_for_dest(
            &host.opts().queue_dir,
            crate::fsops::path(&unpack_dir),
        );
        let res = crate::unpack::extract_archive_with_feed(
            crate::fsops::path(&full_archive_path),
            crate::fsops::path(&unpack_dir),
            pw_str,
            1,
            cleanup_disk,
            |kind, msg| {
                let msg_kind = match kind {
                    0 | 4 => MK_INFO,
                    1 => MK_ERROR,
                    2 => MK_WARNING,
                    _ => MK_DETAIL,
                };
                self.add_message(host, msg_kind, msg.as_bytes(), local);
                // A volume wait signalled through a log line holds the extractor here; RAR sets
                // read by the progressive session wait in the session and never block here.
                let log_wait = self.waiting_volume.load(Ordering::Acquire)
                    && !session_parked.load(Ordering::Acquire);
                if log_wait {
                    self.yield_slot();
                }
                while self.waiting_volume.load(Ordering::Acquire)
                    && !session_parked.load(Ordering::Acquire)
                    && !self.is_stopped_or_terminated(host)
                {
                    std::thread::sleep(Duration::from_millis(20));
                    self.apply_releases(host);
                }
                if log_wait && self.take_slot(host) {
                    crate::unpack_progress::set_direct_waiting(self.nzb_id, false);
                }
            },
            &mut || {
                self.apply_releases(host);
                self.is_stopped_or_terminated(host)
            },
            crate::unpack::RarFeed {
                feed: Some(feed),
                failure: Some(&mut failure),
                // A parked session counts as waiting, as the volume handshake did, so reloads
                // are not deferred behind it.
                on_wait: Some(&|waiting| {
                    session_parked.store(waiting, Ordering::Release);
                    self.session_wait(host, waiting);
                }),
                on_boundary: Some(&|| self.yield_if_wanted(host)),
                on_progress: Some(&on_progress),
                guard: Some(&guard),
                meta_parent: meta_parent.as_deref(),
                progress_nzb_id: Some(nzb_id),
                on_stage_permille: Some(&on_stage_permille),
            },
        );
        let mut locked = false;
        if let Some(f) = &failure {
            if f.is_password()
                || matches!(f, crate::progressive_unpack::Failure::EncryptedChecksum(_))
            {
                record_archive_encrypted(host, self.nzb_id, true);
            }
            if failure_locks_archive(f, &local.password, crate::options::unpack_pass_file_set()) {
                locked = true;
                locked_archives().insert(self.nzb_id);
                crate::unpack_progress::mark_password_locked(self.nzb_id);
            }
            if f.is_password() || f.is_damage() {
                self.stop_for_failure(host, f);
            }
        }

        if let Some(summary) = crate::livewrite::read_summary(reads, crate::livewrite::read_counts()) {
            self.add_message(host, MK_DETAIL, summary.as_bytes(), local);
        }

        self.set_unpacking(false);
        self.exec_thread_key.store(0, Ordering::Release);
        self.set_waiting(false);
        drop(_slot_back);

        local.unpack_ok = res.is_ok()
            && local.all_ok_received
            && !self.terminated.load(Ordering::Acquire)
            && !self.is_stopped(host);
        if local.unpack_ok {
            crate::unpack_progress::finish_direct_archive(
                nzb_id,
                true,
                res.as_ref().ok().map(|s| s.bytes),
            );
        } else if !locked && !self.is_stopped_or_terminated(host) {
            crate::unpack_progress::finish_direct_archive(nzb_id, false, None);
        }
    }

    pub(crate) fn run(&self, host: &QueueSubsysHost) {
        Self::global_log(
            MK_DEBUG,
            format!("Entering DirectUnpack-loop for {}", self.nzb_id).as_bytes(),
        );
        // a mark from an earlier run (before a password was set) is stale
        locked_archives().remove(&self.nzb_id);

        let mut local = DirectUnpackRunLocal {
            name: Vec::new(),
            info_name: Vec::new(),
            info_name_up: Vec::new(),
            dest_dir: Vec::new(),
            final_dir: Vec::new(),
            unpack_dir: Vec::new(),
            password: Vec::new(),
            inter_dir_opt: Vec::new(),
            extracted_archives: Vec::new(),
            all_ok_received: false,
            unpack_ok: false,
            final_dir_created: false,
            use_temp_unpack_dir: false,
            unpack_cleanup_disk: false,
            expected_volumes: 0,
            unpack_guard: None,
        };

        let mut completed_files = Vec::new();
        let mut queued_archive_bytes = 0u64;
        let found = host.with_locked_queue(|dq_ptr| {
            let Some(nzb) = self.find_nzb(host, dq_ptr) else {
                return false;
            };
            let nzb_ptr = nzb.ptr;
            local.name = nzb.name;
            local.dest_dir = nzb.dest_dir;
            local.final_dir = Self::final_dir_name(host, nzb_ptr);
            if let Some(pw) = nzb.password {
                local.password = pw;
            }
            local.inter_dir_opt = nzb.inter_dir_opt;
            local.use_temp_unpack_dir = nzb.use_temp_unpack_dir;
            local.unpack_cleanup_disk = nzb.unpack_cleanup_disk;
            if nzb.has_post_info {
                self.post_active.store(true, Ordering::Release);
            }
            // The set is still downloading: count every RAR file the queue
            // knows of, so the session's volume budget covers the whole set.
            {
                let mut queued = 0usize;
                for i in 0..host.nzb_file_len(nzb_ptr) {
                    let f = host.file_snap(host.nzb_file_at(nzb_ptr, i));
                    if f.deleted {
                        continue;
                    }
                    let fname = cstr::until_nul(&f.filename);
                    if crate::filetypes::is_rar_file(fname) {
                        queued += 1;
                    }
                    let kind = crate::unpack_progress::classify_filename(fname);
                    if kind == crate::unpack_progress::FileExtractKind::Archive
                        || (!f.par_file && kind == crate::unpack_progress::FileExtractKind::Unknown)
                    {
                        let est = if f.decoded_file_size > 0 {
                            f.decoded_file_size as u64
                        } else if f.size > 0 {
                            (f.size as u64).saturating_mul(975) / 1000
                        } else {
                            0
                        };
                        queued_archive_bytes = queued_archive_bytes.saturating_add(est);
                    }
                }
                completed_files = (0..host.nzb_completed_files_len(nzb_ptr))
                    .map(|i| host.nzb_completed_file_at(nzb_ptr, i))
                    .collect();
                let completed = completed_files
                    .iter()
                    .filter(|f| crate::filetypes::is_rar_file(&f.filename))
                    .count();
                local.expected_volumes = (queued + completed) as u64;
                if completed > 0 && all_rar_volumes_finished_in_nzb(host, nzb_ptr, None, false) {
                    direct_unpack_mark_rar_volumes_finished(self.nzb_id);
                }
            }
            true
        });

        if !found {
            Self::global_log(
                MK_DEBUG,
                format!("Could not find NzbInfo for {}", self.nzb_id).as_bytes(),
            );
            crate::livewrite::forget_nzb_writes(self.nzb_id);
            self.set_unpacking(false);
            return;
        }

        let mut total_archive_bytes = queued_archive_bytes;
        let dest_path = crate::fsops::path(&local.dest_dir);
        for cf in &completed_files {
            let fname = cstr::until_nul(&cf.filename);
            let kind = crate::unpack_progress::classify_filename(fname);
            if kind == crate::unpack_progress::FileExtractKind::Archive
                || (!cf.par_file && kind == crate::unpack_progress::FileExtractKind::Unknown)
            {
                if let Ok(meta) = std::fs::metadata(dest_path.join(crate::fsops::path(fname))) {
                    total_archive_bytes = total_archive_bytes.saturating_add(meta.len());
                }
            }
        }
        crate::unpack_progress::begin_direct_unpack(self.nzb_id, total_archive_bytes);

        hold_damaged_completed_rars(self.nzb_id, &local.dest_dir, &completed_files);

        local.info_name = [b"direct unpack for ", local.name.as_slice()].concat();
        local.info_name_up = [b"Direct unpack for ", local.name.as_slice()].concat();

        {
            let mut v = self.lock_vol();
            v.info_name = local.info_name.clone();
            for arch in crate::unpack::direct_unpack_find_archive_files(&local.dest_dir) {
                let full = [
                    local.dest_dir.as_slice(),
                    &[crate::paths::PATH_SEPARATOR],
                    arch.as_slice(),
                ]
                .concat();
                if direct_unpack_hole_view(&full).is_none_or(|h| !h.is_empty()) {
                    v.archives.push_back(arch);
                }
            }
        }

        let mut started: Vec<Vec<u8>> = Vec::new();
        while !self.is_stopped(host) {
            self.take_heads(&local.dest_dir, &started);
            let next_archive = self.lock_vol().archives.pop_front();
            if let Some(archive) = next_archive {
                // A main volume extracted past its damage is queued again when its repair
                // releases it; the session already handled it.
                if started.iter().any(|a| a.eq_ignore_ascii_case(&archive)) {
                    continue;
                }
                started.push(archive.clone());
                // A 7z, ZIP or split-file set prepares its unpack folder only once it is known
                // to be extracted live.
                let live = crate::livefeed::is_live_first(&archive);
                if !live && !self.processed.load(Ordering::Acquire) {
                    let m = [b"Directly unpacking ", local.name.as_slice()].concat();
                    self.add_message(host, MK_INFO, &m, &mut local);
                    self.cleanup(host, &mut local);
                    self.create_unpack_dir(host, &mut local);
                    self.processed.store(true, Ordering::Release);
                }

                let committed = local.extracted_archives.len();
                if live {
                    self.execute_live(host, &archive, &mut local);
                } else {
                    self.execute_unrar(host, &archive, &mut local);
                }
                if !local.unpack_ok {
                    local.extracted_archives.truncate(committed);
                    break;
                }
            } else {
                if self.lock_vol().nzb_completed && !direct_unpack_has_holds(self.nzb_id) {
                    // Nothing queued, nothing on hold: one last look for a volume released
                    // right now, then done.
                    self.apply_releases(host);
                    if self.lock_vol().archives.is_empty() {
                        break;
                    }
                    continue;
                }
                self.set_waiting(true);
                std::thread::sleep(Duration::from_millis(100));
                self.apply_releases(host);
            }
        }

        self.set_unpacking(false);
        self.account_busy(&self.waiting_volume, false);
        // Nothing is extracted live any more: the download goes on in its own order.
        crate::liveorder::clear(self.nzb_id);
        crate::livewrite::forget_nzb_writes(self.nzb_id);

        let cancelled = self.cancelled.load(Ordering::Acquire);
        let interrupted = !cancelled && self.is_stopped_or_terminated(host);
        // Names are ASCII only. A temporary unpack folder is renamed by post-processing, which
        // counts what is in it; files unpacked next to the download are renamed now.
        if local.unpack_ok && !interrupted && !cancelled {
            // Post-processing continues this count.
            if let Some(guard) = &local.unpack_guard {
                crate::unpacklimits::hand_over(guard);
            }
        }
        if local.unpack_ok && !interrupted && !cancelled && !local.use_temp_unpack_dir {
            if let Some(guard) = local.unpack_guard.clone() {
                let mut lines: Vec<(i32, String)> = Vec::new();
                let named = crate::unpacklimits::finish_names(&guard, &mut |k, m| {
                    lines.push((k, m.to_string()));
                });
                for (k, m) in lines {
                    let kind = if k == 1 { MK_ERROR } else { MK_INFO };
                    self.add_message(host, kind, m.as_bytes(), &mut local);
                }
                if named.is_err() {
                    local.unpack_ok = false;
                }
            }
        }
        if (!local.unpack_ok && !interrupted) || cancelled {
            self.cleanup(host, &mut local);
        }

        let mut extracted = false;
        let mut has_post_info = false;
        let valid_owner = host.with_locked_queue(|dq_ptr| {
            let Some(nzb) = self.find_nzb(host, dq_ptr).filter(|n| n.owned) else {
                return false;
            };
            let nzb_ptr = nzb.ptr;
            has_post_info = nzb.has_post_info;

            let processed = self.processed.load(Ordering::Acquire);
            let status = if !processed || interrupted {
                DirectUnpackStatus::None
            } else if local.unpack_ok && !cancelled {
                DirectUnpackStatus::Success
            } else {
                DirectUnpackStatus::Failure
            };

            if interrupted {
                Self::global_log(
                    MK_DEBUG,
                    &[
                        local.info_name.as_slice(),
                        b" stopped due to reload/shutdown, preserving unpack state",
                    ]
                    .concat(),
                );
            } else if status != DirectUnpackStatus::None {
                let ok = status == DirectUnpackStatus::Success;
                let suffix: &[u8] = if ok { b" successful" } else { b" failed" };
                let msg = trunc_1023([local.info_name_up.as_slice(), suffix].concat());
                let c_msg = cstr::nul_terminated(&msg);
                Self::nzb_message(host, nzb_ptr, if ok { MK_INFO } else { MK_WARNING }, &c_msg);
            }

            if status == DirectUnpackStatus::Success || interrupted {
                for arch in &local.extracted_archives {
                    let c_arch = cstr::nul_terminated(arch);
                    host.nzb_push_extracted_archive(nzb_ptr, cstr::until_nul(&c_arch));
                }
            }

            self.add_extra_time(host, nzb_ptr, true);

            extracted = status == DirectUnpackStatus::Success;
            crate::unpack_progress::end_direct_unpack(self.nzb_id, status);
            if extracted && has_post_info {
                let ns = host.nzb_snap(nzb_ptr, false);
                if ns.post_info_ptr.is_some() {
                    host.post_set_int(
                        ns.post_info_ptr,
                        crate::queuesubsys_host::POST_INT_STAGE_PROGRESS,
                        1000,
                    );
                }
            }
            Self::finish_nzb(host, nzb_ptr, status);
            true
        });

        if !valid_owner {
            Self::global_log(
                MK_DEBUG,
                &[b"Could not find NzbInfo for ", local.info_name.as_slice()].concat(),
            );
            crate::unpack_progress::clear(self.nzb_id);
            let _ = take_direct_unpack_spliced(self.nzb_id);
            direct_unpack_forget_holds(self.nzb_id);
            return;
        }

        let deleted = self.deleted.load(Ordering::Acquire);
        direct_unpack_finish_holds(
            self.nzb_id,
            deleted,
            extracted,
            has_post_info,
            interrupted,
        );
        Self::global_log(
            MK_DEBUG,
            format!("Exiting DirectUnpack-loop for {}", self.nzb_id).as_bytes(),
        );
    }

    /// Runs `f` with the active queue host; does nothing without one.
    #[cfg(unix)]
    fn with_active_host(&self, f: impl FnOnce(&QueueSubsysHost)) {
        if let Some(host) = crate::ffi::queue_host() {
            f(&host);
        }
    }

    /// Runs the direct unpack on its thread.
    pub(crate) fn run_active(&self) {
        #[cfg(unix)]
        self.with_active_host(|host| self.run(host));
    }

    /// Stops the direct unpack of the collection `nzb`.
    pub(crate) fn stop_active(&self, nzb: NzbRef) {
        #[cfg(unix)]
        self.with_active_host(|host| self.stop_with_nzb(host, nzb));
        #[cfg(not(unix))]
        let _ = nzb;
    }

    /// Tells the direct unpack that `file` finished downloading.
    pub(crate) fn file_downloaded_active(&self, file: FileRef) {
        #[cfg(unix)]
        self.with_active_host(|host| self.file_downloaded(host, file));
        #[cfg(not(unix))]
        let _ = file;
    }

    /// Tells the direct unpack that the collection `nzb` finished downloading.
    pub(crate) fn nzb_downloaded_active(&self, nzb: NzbRef) {
        #[cfg(unix)]
        self.with_active_host(|host| self.nzb_downloaded(host, nzb));
        #[cfg(not(unix))]
        let _ = nzb;
    }

    /// Tells the direct unpack that the collection `nzb` was deleted.
    pub(crate) fn nzb_deleted_active(&self, nzb: NzbRef) {
        #[cfg(unix)]
        self.with_active_host(|host| self.nzb_deleted(host, nzb));
        #[cfg(not(unix))]
        let _ = nzb;
    }
}

// ============================================================================
// 4. Move, Cleanup, Rename & PostRenamer Controllers
// ============================================================================

fn map_cleanup_kind(kind: crate::cleanup::CleanupLogKind) -> i32 {
    match kind {
        crate::cleanup::CleanupLogKind::Info => MK_INFO,
        crate::cleanup::CleanupLogKind::Warning => MK_WARNING,
        crate::cleanup::CleanupLogKind::Error => MK_ERROR,
        crate::cleanup::CleanupLogKind::Detail => MK_DETAIL,
    }
}

#[cfg(unix)]
impl NzbgetRsPostJob {
    fn nzb_ptr(&self, host: &crate::queuesubsys_host::QueueSubsysHost) -> NzbRef {
        host.post_snap(self.post_ptr).nzb_ptr
    }

    fn add_message(&self, host: &crate::queuesubsys_host::QueueSubsysHost, kind: i32, msg: &[u8]) {
        host.nzb_add_message(self.nzb_ptr(host), kind, msg);
    }

    fn run_move(&self) {
        use crate::queuesubsys_host::{NZB_STR_DEST_DIR, NZB_STR_FINAL_DIR, POST_INT_WORKING};
        let Some(host) = crate::ffi::queue_host() else {
            return;
        };
        let host = &host;
        let (nzb_name, inter_dir, dest_dir) = host.with_locked_queue(|_| {
            let n = self.nzb_ptr(host);
            let ns = host.nzb_snap(n, false);
            let dest = if ns.final_dir.is_empty() {
                host.nzb_build_final_dir_name(n)
            } else {
                ns.final_dir
            };
            (trunc_1023(ns.name), ns.dest_dir, dest)
        });

        self.add_message(
            host,
            MK_INFO,
            &[b"Moving completed files for ", nzb_name.as_slice()].concat(),
        );

        let inter_path = crate::cleanup::bytes_to_path_buf(&inter_dir);
        let dest_path = crate::cleanup::bytes_to_path_buf(&dest_dir);
        let is_stopped = || host.thread_is_stopped(self.thread_ptr);
        let ok = crate::cleanup::move_files(
            &inter_path,
            &dest_path,
            is_stopped,
            |kind, msg| self.add_message(host, map_cleanup_kind(kind), msg),
            |old_rel, new_rel| {
                host.with_locked_queue(|_| {
                    if self.post_ptr.is_none() {
                        return;
                    }
                    let n = self.nzb_ptr(host);
                    if n.is_some() {
                        host.nzb_rename_completed_file(
                            n,
                            cstr::until_nul(old_rel),
                            cstr::until_nul(new_rel),
                        );
                    }
                });
            },
        );

        let up_info_name = trunc_1023([b"Move for ", nzb_name.as_slice()].concat());

        if ok {
            let hard_links = host.nzb_hard_link_path(self.nzb_ptr(host));
            if !hard_links.is_empty() {
                let hl_path = crate::cleanup::bytes_to_path_buf(&hard_links);
                crate::cleanup::remove_stale_hardlinks(&hl_path, &dest_path, |kind, msg| {
                    self.add_message(host, map_cleanup_kind(kind), msg);
                });
            }
        }

        host.with_locked_queue(|_| {
            if self.post_ptr.is_none() {
                return;
            }
            let n = self.nzb_ptr(host);
            if n.is_none() {
                return;
            }
            let (outcome, move_status) =
                crate::cleanup::decide_move_outcome(ok, is_stopped());
            if outcome == 1 {
                self.add_message(
                    host,
                    MK_INFO,
                    &[up_info_name.as_slice(), b" successful"].concat(),
                );
                host.nzb_set_str(n, NZB_STR_DEST_DIR, cstr::until_nul(&dest_dir));
                host.nzb_set_str(n, NZB_STR_FINAL_DIR, b"");
                host.nzb_set_move_status(n, move_status);
            } else if outcome == 2 {
                self.add_message(
                    host,
                    MK_INFO,
                    &[
                        up_info_name.as_slice(),
                        b" interrupted, resumes after the restart",
                    ]
                    .concat(),
                );
            } else {
                self.add_message(
                    host,
                    MK_ERROR,
                    &[up_info_name.as_slice(), b" failed"].concat(),
                );
                host.nzb_set_move_status(n, move_status);
            }
            host.post_set_int(self.post_ptr, POST_INT_WORKING, 0);
        });
    }

    fn run_cleanup(&self) {
        use crate::queuesubsys_host::POST_INT_WORKING;
        let Some(host) = crate::ffi::queue_host() else {
            return;
        };
        let host = &host;
        let (nzb_name, dest_dir, final_dir, ext_cleanup_disk) = host.with_locked_queue(|_| {
            let ns = host.nzb_snap(self.nzb_ptr(host), false);
            let ext = crate::options::active_options()
                .map(|o| o.str_bytes(OptStr::ExtCleanupDisk).to_vec())
                .unwrap_or_default();
            (trunc_1023(ns.name), ns.dest_dir, ns.final_dir, ext)
        });

        self.add_message(host, MK_INFO, &[b"Cleaning up ", nzb_name.as_slice()].concat());

        let dst_path = crate::cleanup::bytes_to_path_buf(&dest_dir);
        let fin_path = crate::cleanup::bytes_to_path_buf(&final_dir);
        let (outcome, cleanup_status) =
            crate::cleanup::run_cleanup(&dst_path, &fin_path, &ext_cleanup_disk, |kind, msg| {
                self.add_message(host, map_cleanup_kind(kind), msg);
            });

        let up_info_name = trunc_1023([b"Cleanup for ", nzb_name.as_slice()].concat());
        if outcome == 1 {
            self.add_message(
                host,
                MK_INFO,
                &[up_info_name.as_slice(), b" successful"].concat(),
            );
        } else if outcome == 2 {
            self.add_message(
                host,
                MK_INFO,
                &[b"Nothing to cleanup for ", nzb_name.as_slice()].concat(),
            );
        } else {
            self.add_message(
                host,
                MK_ERROR,
                &[up_info_name.as_slice(), b" failed"].concat(),
            );
        }

        host.nzb_set_cleanup_status(self.nzb_ptr(host), cleanup_status);
        host.post_set_int(self.post_ptr, POST_INT_WORKING, 0);
    }
}

#[cfg(unix)]
struct RenameRarCallbacks<'a> {
    job: &'a NzbgetRsPostJob,
    host: &'a crate::queuesubsys_host::QueueSubsysHost,
    renamed_count: i32,
}

#[cfg(unix)]
impl crate::rarrenamer::RunCallbacks for RenameRarCallbacks<'_> {
    fn stopped(&mut self) -> Result<bool, ()> {
        Ok(self.host.thread_is_stopped(self.job.thread_ptr))
    }

    fn progress(&mut self, label: &[u8], stage_progress: i32) -> Result<(), ()> {
        self.job.set_progress(self.host, label, stage_progress);
        Ok(())
    }

    fn message(&mut self, kind: i32, text: &[u8]) -> Result<(), ()> {
        self.job.add_message(self.host, renamer_msg_kind(kind), text);
        Ok(())
    }

    fn register_renamed(&mut self, old_base: &[u8], new_base: &[u8]) -> Result<(), ()> {
        self.job
            .register_renamed(self.host, old_base, new_base, &mut self.renamed_count);
        Ok(())
    }
}

/// Maps a renamer message level (0 info, 1 warning, else error) to a message kind.
fn renamer_msg_kind(kind: i32) -> i32 {
    match kind {
        0 => MK_INFO,
        1 => MK_WARNING,
        _ => MK_ERROR,
    }
}

#[cfg(unix)]
impl NzbgetRsPostJob {
    fn is_stopped(&self, host: &crate::queuesubsys_host::QueueSubsysHost) -> bool {
        host.thread_is_stopped(self.thread_ptr)
    }

    fn set_progress(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        label: &[u8],
        stage_progress: i32,
    ) {
        use crate::queuesubsys_host::POST_INT_STAGE_PROGRESS;
        host.with_locked_queue(|_| {
            host.post_set_progress_label(self.post_ptr, cstr::until_nul(label));
            host.post_set_int(self.post_ptr, POST_INT_STAGE_PROGRESS, stage_progress);
        });
    }

    /// Records a renamed completed file, warning when the queue has no entry for it.
    fn register_renamed(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        old_fn: &[u8],
        new_fn: &[u8],
        renamed_count: &mut i32,
    ) {
        let found = host.with_locked_queue(|_| {
            host.nzb_rename_completed_file(
                self.nzb_ptr(host),
                cstr::until_nul(old_fn),
                cstr::until_nul(new_fn),
            )
        });
        if !found {
            self.add_message(
                host,
                MK_WARNING,
                &[
                    b"Could not find completed-file entry for ",
                    old_fn,
                    b" while renaming to ",
                    new_fn,
                ]
                .concat(),
            );
        }
        *renamed_count += 1;
    }

    /// Par-rename (`kind` 0) or rar-rename (`kind` 1) of the downloaded files.
    fn run_rename(&self, kind: i32) {
        use crate::queuesubsys_host::{
            EA_GROUP_PAUSE_EXTRA_PARS, EA_GROUP_RESUME, NZB_INT_PAR_RENAME_STATUS,
            NZB_INT_RAR_RENAME_STATUS, POST_INT_REQUEST_PAR_CHECK, POST_INT_WORKING,
        };
        let Some(host) = crate::ffi::queue_host() else {
            return;
        };
        let host = &host;
        let parcheck_enabled = crate::ffi::build_parcheck_enabled();
        let tls_enabled = !crate::ffi::build_tls_disabled();

        let (
            (nzb_name, dest_dir, final_dir, password, par_ignore_ext, unpack_ignore_ext, unpack_status),
            known_hash16k,
        ) = host.with_locked_queue(|_| {
                let n = self.nzb_ptr(host);
                let ns = host.nzb_snap(n, false);
                // The first-16-KiB MD5 of every file downloaded whole, as its first article
                // gave it (stored printed, bytes last to first): par-rename identifies those
                // without reading them.
                // (The analyzer sets hash16k only for a first article whose NZB size is at
                // least 16 KiB, or a file's only article: the MD5 of min(16 KiB, file size),
                // except for a first article that decodes to just under 16 KiB, where the
                // hash is short and par-rename misses the file as DirectRename already does.)
                // A name two completed files share is left to the renamer's own read.
                let mut known: Vec<(Vec<u8>, [u8; 16])> = (0..host.nzb_completed_files_len(n))
                    .map(|i| host.nzb_completed_file_at(n, i))
                    .filter(|f| f.status == crate::queuesubsys_host::CF_SUCCESS && !f.par_file)
                    .filter_map(|f| Some((f.filename, crate::parrenamer::parse_printed_hash16k(&f.hash16k)?)))
                    .collect();
                let names: Vec<Vec<u8>> = known.iter().map(|(name, _)| name.clone()).collect();
                known.retain(|(name, _)| names.iter().filter(|other| *other == name).count() == 1);
                let password = host.nzb_get_param(n, b"*Unpack:Password").unwrap_or_default();
                let opts = crate::options::active_options();
                let opt = |id| opts.as_ref().map_or(&b""[..], |o| o.str_bytes(id)).to_vec();
                (
                    (
                        trunc_1023(ns.name),
                        ns.dest_dir,
                        ns.final_dir,
                        cstr::until_nul(&password).to_vec(),
                        opt(OptStr::ParIgnoreExt),
                        opt(OptStr::UnpackIgnoreExt),
                        ns.unpack_status,
                    ),
                    known,
                )
            });

        let archive_prefix: &[u8] = if kind == 1 { b"archive " } else { b"" };
        self.add_message(
            host,
            MK_INFO,
            &[
                b"Checking renamed ",
                archive_prefix,
                b"files for ",
                nzb_name.as_slice(),
            ]
            .concat(),
        );

        let mut renamed_count = 0i32;
        let mut has_missed_files = false;
        let mut has_damaged_par_files = false;

        if kind == 0 {
            if parcheck_enabled {
                let (use_final, detect_missing) =
                    crate::cleanup::rename_eval_par_config(unpack_status, final_dir.is_empty());
                let target_dir = if use_final { &final_dir } else { &dest_dir };
                let mut renamed_to: Vec<Vec<u8>> = Vec::new();
                // The hashes name files in the download folder; the final folder after an
                // unpack holds other files.
                let known: &[(Vec<u8>, [u8; 16])] =
                    if use_final { &[] } else { &known_hash16k };
                let state = crate::parrenamer::execute_all_known(
                    &nzb_name,
                    target_dir,
                    &par_ignore_ext,
                    detect_missing,
                    known,
                    &mut || self.is_stopped(host),
                    &mut |label: &[u8], stage: i32| self.set_progress(host, label, stage),
                    &mut |mk: crate::parrenamer::Kind, text: &[u8]| {
                        self.add_message(host, renamer_msg_kind(mk as i32), text);
                    },
                    &mut |name: &[u8]| {
                        host.post_push_parred_file(self.post_ptr, cstr::until_nul(name));
                    },
                    &mut |old_rel: &[u8], new_rel: &[u8]| {
                        self.register_renamed(host, old_rel, new_rel, &mut renamed_count);
                        renamed_to.push(new_rel.to_vec());
                    },
                );
                has_missed_files = state.has_missed_files;
                has_damaged_par_files = state.has_damaged_par_files;
                // After an unpack, names are ASCII only (`unpacklimits`): a par rename back to a
                // non-ASCII name is renamed again.
                if unpack_status == UnpackStatus::Success {
                    for rel in renamed_to {
                        self.ascii_rename(host, target_dir, &rel, &mut renamed_count);
                    }
                }
            }
        } else if kind == 1 {
            let mut cbs = RenameRarCallbacks {
                job: self,
                host,
                renamed_count: 0,
            };
            let mut ignored_out = 0;
            let _ = crate::rarrenamer::execute_all(
                &dest_dir,
                &nzb_name,
                &password,
                &unpack_ignore_ext,
                tls_enabled,
                &mut ignored_out,
                &mut cbs,
            );
            renamed_count = cbs.renamed_count;
        }

        let run_outcome =
            crate::cleanup::rename_classify_run_outcome(self.is_stopped(host), renamed_count);
        let summary = match run_outcome {
            1 => [b"Renaming cancelled for ", nzb_name.as_slice()].concat(),
            2 => [
                format!("Successfully renamed {renamed_count} ").as_bytes(),
                archive_prefix,
                b"file(s) for ",
                nzb_name.as_slice(),
            ]
            .concat(),
            _ => [
                b"No renamed ",
                archive_prefix,
                b"files found for ",
                nzb_name.as_slice(),
            ]
            .concat(),
        };
        self.add_message(host, if run_outcome == 1 { MK_WARNING } else { MK_INFO }, &summary);

        host.with_locked_queue(|dq_ptr| {
            let n = self.nzb_ptr(host);
            let ns = host.nzb_snap(n, false);
            let (initial_status, req_extra, req_par_check) = crate::cleanup::rename_complete_action(
                kind,
                renamed_count,
                has_damaged_par_files,
                ns.remaining_par_count,
                has_missed_files,
                ns.par_status,
            );

            let mut final_status = initial_status;
            if kind == 0 && parcheck_enabled && req_extra {
                self.add_message(
                    host,
                    MK_INFO,
                    &[
                        b"Requesting extra par2-files for ",
                        nzb_name.as_slice(),
                        b" to perform par-rename",
                    ]
                    .concat(),
                );
                host.nzb_set_int(n, NZB_INT_PAR_RENAME_STATUS, initial_status);
                host.dq_edit_entry(dq_ptr, ns.id, EA_GROUP_RESUME, None);
                host.dq_edit_entry(dq_ptr, ns.id, EA_GROUP_PAUSE_EXTRA_PARS, None);
                let rem_sz = host.nzb_snap(n, false).remaining_size;
                if crate::cleanup::rename_should_reset_par_status(rem_sz) {
                    final_status = 0; // rsNone
                }
            }

            let do_req_par = parcheck_enabled
                && req_par_check
                && !(ns.par_status <= NzbParStatus::Skipped
                    && crate::prepost::direct_unpack_verified_everything(host, &ns, ns.par_status));
            if do_req_par {
                self.add_message(
                    host,
                    MK_INFO,
                    &[
                        b"Requesting par-check/repair for ",
                        nzb_name.as_slice(),
                        b" to restore missing files ",
                    ]
                    .concat(),
                );
            }

            match kind {
                0 => host.nzb_set_int(n, NZB_INT_PAR_RENAME_STATUS, final_status),
                1 => host.nzb_set_int(n, NZB_INT_RAR_RENAME_STATUS, final_status),
                _ => {}
            }
            if do_req_par {
                host.post_set_int(self.post_ptr, POST_INT_REQUEST_PAR_CHECK, 1);
            }
            host.post_set_int(self.post_ptr, POST_INT_WORKING, 0);
        });
    }

    /// Renames a par-renamed file under `target_dir` again when its name is not ASCII.
    fn ascii_rename(
        &self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        target_dir: &[u8],
        rel: &[u8],
        renamed_count: &mut i32,
    ) {
        let sep = crate::paths::PATH_SEPARATOR;
        let full = [target_dir, &[sep], rel].concat();
        match crate::unpacklimits::ascii_rename(crate::fsops::path(&full)) {
            Ok(Some(new)) => {
                let new_rel = new
                    .strip_prefix(crate::fsops::path(target_dir))
                    .map(|p| crate::fsops::path_to_bytes(p).to_vec())
                    .unwrap_or_default();
                if !new_rel.is_empty() {
                    self.register_renamed(host, rel, &new_rel, renamed_count);
                }
                let m = format!(
                    "Renamed {} to {} (names are ASCII only)",
                    String::from_utf8_lossy(&full),
                    new.display()
                );
                self.add_message(host, MK_INFO, m.as_bytes());
            }
            Ok(None) => {}
            Err(e) => {
                let m = format!(
                    "Could not rename {} to an ASCII name: {e}",
                    String::from_utf8_lossy(&full)
                );
                self.add_message(host, MK_ERROR, m.as_bytes());
            }
        }
    }

    /// Post-download (`is_post_unpack` false) or post-unpack renaming of obfuscated files.
    fn run_post_renamer(&self, is_post_unpack: bool) {
        use crate::queuesubsys_host::{
            NZB_INT_POST_DOWNLOAD_RENAMING_STATUS, NZB_INT_POST_UNPACK_RENAMING_STATUS,
            POST_INT_WORKING,
        };
        let Some(host) = crate::ffi::queue_host() else {
            return;
        };
        let host = &host;
        let (meta_name, nzb_name, dst_dir, ignore_ext) = host.with_locked_queue(|_| {
            let n = self.nzb_ptr(host);
            let ns = host.nzb_snap(n, false);
            let opts = crate::options::active_options();
            (
                host.nzb_meta_name(n),
                ns.name,
                ns.dest_dir,
                opts.as_ref()
                    .map_or(&b""[..], |o| o.str_bytes(OptStr::RenameIgnoreExt))
                    .to_vec(),
            )
        });

        let dst_path = crate::cleanup::bytes_to_path_buf(&dst_dir);
        let status = crate::cleanup::run_post_renamer(
            is_post_unpack,
            &meta_name,
            &nzb_name,
            &dst_path,
            &ignore_ext,
            |_| {},
            || self.is_stopped(host),
            |kind, msg| self.add_message(host, map_cleanup_kind(kind), msg),
            |old_name, new_name| {
                host.with_locked_queue(|_| {
                    if self.post_ptr.is_none() {
                        return;
                    }
                    let n = self.nzb_ptr(host);
                    if n.is_some() {
                        host.nzb_rename_completed_file(
                            n,
                            cstr::until_nul(old_name),
                            cstr::until_nul(new_name),
                        );
                    }
                });
            },
        );

        host.with_locked_queue(|_| {
            let n = self.nzb_ptr(host);
            let field = if is_post_unpack {
                NZB_INT_POST_UNPACK_RENAMING_STATUS
            } else {
                NZB_INT_POST_DOWNLOAD_RENAMING_STATUS
            };
            host.nzb_set_int(n, field, status);
            host.post_set_int(self.post_ptr, POST_INT_WORKING, 0);
        });
    }
}

/// Marks the post-processing of `post_ptr` as finished (`PostInfo::ptFinished`).
#[cfg(unix)]
fn finish_post_job(post_ptr: crate::queuesubsys_host::PostRef) {
    use crate::queuesubsys_host::POST_INT_WORKING;
    let Some(host) = crate::ffi::queue_host() else {
        return;
    };
    host.post_set_stage(post_ptr, PostStage::Finished);
    host.post_set_int(post_ptr, POST_INT_WORKING, 0);
}

#[cfg(unix)]
enum PostJobInner {
    Rename(c_int),
    StreamRepair(crate::streamrepair_coord::NzbgetRsStreamRepairCtrl),
    Repair(Option<crate::repair::NzbgetRsRepairController>),
    Unpack(NzbgetRsUnpackController),
    Cleanup,
    Move,
    PostRenamer(bool),
    /// Last stage: marks post-processing as finished.
    Finish,
}

#[cfg(unix)]
pub struct NzbgetRsPostJob {
    thread_ptr: usize,
    post_ptr: crate::queuesubsys_host::PostRef,
    nzb_id: i32,
    inner: PostJobInner,
}

#[cfg(unix)]
impl NzbgetRsPostJob {
    pub(crate) fn new(
        kind: c_int,
        thread_ptr: usize,
        post_ptr: crate::queuesubsys_host::PostRef,
        nzb_id: c_int,
    ) -> Self {
        let inner = match kind {
            0 | 1 => {
                crate::log::log_active_bytes(MK_DEBUG, b"Creating RenameController");
                PostJobInner::Rename(kind)
            }
            2 | 10 => PostJobInner::StreamRepair(
                crate::streamrepair_coord::NzbgetRsStreamRepairCtrl::new(
                    kind == 10,
                    nzb_id,
                    &crate::articlefetcher::NativeNntpHost,
                    !crate::ffi::build_tls_disabled(),
                    crate::ffi::build_debug_enabled(),
                ),
            ),
            3 => {
                crate::log::log_active_bytes(MK_DEBUG, b"Creating RepairController");
                let ctrl = if crate::ffi::build_parcheck_enabled() {
                    Some(crate::repair::NzbgetRsRepairController::new(
                        &crate::articlefetcher::NativeNntpHost,
                    ))
                } else {
                    None
                };
                PostJobInner::Repair(ctrl)
            }
            4 => PostJobInner::Unpack(NzbgetRsUnpackController::new()),
            5 => PostJobInner::Cleanup,
            6 => PostJobInner::Move,
            7 | 8 => PostJobInner::PostRenamer(kind == 8),
            9 => PostJobInner::Finish,
            _ => PostJobInner::Cleanup,
        };
        Self {
            thread_ptr,
            post_ptr,
            nzb_id,
            inner,
        }
    }

    /// Asks the job's running controller to stop.
    pub(crate) fn request_stop(&self) {
        match &self.inner {
            PostJobInner::Repair(ctrl_opt) => {
                crate::log::log_active_bytes(MK_DEBUG, b"Stopping RepairController");
                if let Some(ctrl) = ctrl_opt {
                    ctrl.stop();
                }
            }
            PostJobInner::StreamRepair(ctrl) => ctrl.stop(),
            PostJobInner::Unpack(ctrl) => {
                crate::log::log_active_bytes(MK_DEBUG, b"Stopping unpack");
                ctrl.stop();
            }
            _ => {}
        }
    }

    fn stop_from_rust(&self, host: &crate::queuesubsys_host::QueueSubsysHost) {
        if matches!(self.inner, PostJobInner::StreamRepair(_)) {
            self.request_stop();
            host.thread_stop(self.thread_ptr);
        } else {
            match &self.inner {
                PostJobInner::Repair(_) => {
                    crate::log::log_active_bytes(MK_DEBUG, b"Stopping RepairController");
                }
                PostJobInner::Unpack(_) => {
                    crate::log::log_active_bytes(MK_DEBUG, b"Stopping unpack");
                }
                _ => {}
            }
            host.thread_stop(self.thread_ptr);
            match &self.inner {
                PostJobInner::Repair(Some(ctrl)) => ctrl.stop(),
                PostJobInner::Unpack(ctrl) => ctrl.stop(),
                _ => {}
            }
        }
    }

    fn stop_for_timeout(&self, host: &crate::queuesubsys_host::QueueSubsysHost) {
        if let PostJobInner::StreamRepair(ctrl) = &self.inner {
            ctrl.stop_for_timeout();
            host.thread_stop(self.thread_ptr);
        } else {
            self.stop_from_rust(host);
        }
    }

    /// Runs the job's work on its thread.
    pub(crate) fn run(&self) {
        match &self.inner {
            PostJobInner::Rename(rk) => {
                self.run_rename(*rk);
            }
            PostJobInner::StreamRepair(ctrl) => {
                if let Some(host) = crate::ffi::queue_host() {
                    ctrl.run(JobQueue { job: self, host: &host });
                }
            }
            PostJobInner::Repair(Some(ctrl)) => {
                if let Some(host) = crate::ffi::queue_host() {
                    ctrl.run(JobQueue { job: self, host: &host });
                }
            }
            PostJobInner::Repair(None) => {}
            PostJobInner::Unpack(ctrl) => {
                if let Some(host) = crate::ffi::queue_host() {
                    ctrl.run(JobQueue { job: self, host: &host });
                }
            }
            PostJobInner::Cleanup => {
                self.run_cleanup();
            }
            PostJobInner::Move => {
                self.run_move();
            }
            PostJobInner::PostRenamer(post_unpack) => {
                self.run_post_renamer(*post_unpack);
            }
            PostJobInner::Finish => {
                finish_post_job(self.post_ptr);
            }
        }
    }

    /// Adds the par file `file` (`deleted` when it was deleted) to a running
    /// repair. False for other jobs or when the repair did not take it.
    pub(crate) fn add_par(&self, file: FileRef, deleted: bool) -> bool {
        if let PostJobInner::Repair(Some(ctrl)) = &self.inner {
            crate::ffi::queue_host()
                .is_some_and(|host| ctrl.add_par(JobQueue { job: self, host: &host }, file, deleted))
        } else {
            false
        }
    }
}

#[cfg(all(test, unix))]
mod live_hold_tests {
    #[test]
    fn borrowed_volume_is_released_under_its_own_name_not_the_stand_in() {
        let dir = std::env::temp_dir().join(format!("rg-standin-rel-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = |n: &str| dir.join(n).to_string_lossy().as_bytes().to_vec();
        let id = 917_302;
        super::direct_unpack_hold(id, &p("x3obf.rar"));
        let v = crate::deadvolume::VirtualVolume {
            head: Vec::new(),
            data: dir.join("none"),
            data_len: 0,
            tail: Vec::new(),
            holes: Vec::new(),
        };
        super::direct_unpack_set_virtual(id, &p("movie.part04.rar"), v.clone());
        let (released, _) = super::direct_unpack_take_released(id);
        assert_eq!(released, vec![b"movie.part04.rar".to_vec()]);
        assert!(!super::direct_unpack_has_holds(id));
        // An intact volume not renamed yet: nothing held for it, nothing counted.
        std::fs::write(dir.join("y1obf.rar"), b"intact").unwrap();
        super::direct_unpack_hold(id, &p("y1obf.rar"));
        super::direct_unpack_set_virtual(id, &p("movie.part05.rar"), v);
        assert!(super::direct_unpack_has_holds(id));
        // Another dead volume held under its own name is no stand-in for this one.
        super::direct_unpack_hold(id, &p("movie.part07.rar"));
        let v2 = crate::deadvolume::VirtualVolume {
            head: Vec::new(),
            data: dir.join("none"),
            data_len: 0,
            tail: Vec::new(),
            holes: Vec::new(),
        };
        super::direct_unpack_set_virtual(id, &p("movie.part06.rar"), v2);
        assert!(super::direct_unpack_is_held_path(&p("movie.part07.rar")));
        assert_eq!(super::take_dead_volumes_borrowed(id), 1);
        super::direct_unpack_forget_holds(id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_volume_recreated_whole_drops_its_stand_in_handed_over_with_holes() {
        use crate::progressive_unpack::{VolumeFeed, VolumeView};
        let dir = std::env::temp_dir().join(format!("rg-offer-rel-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let vol = dir.join("movie.part04.rar");
        let full = vol.to_string_lossy().as_bytes().to_vec();
        let scratch = dir.join(String::from_utf8(crate::deadvolume::scratch_name(b"movie.part04.rar")).unwrap());
        std::fs::write(&scratch, vec![0u8; 8]).unwrap();
        let id = 917_303;
        super::direct_unpack_hold(id, &full);
        super::direct_unpack_offer_virtual(
            id,
            &full,
            crate::deadvolume::VirtualVolume {
                head: vec![1, 2],
                data: scratch.clone(),
                data_len: 8,
                tail: Vec::new(),
                holes: vec![(2, 8)],
            },
        );
        let mut feed = super::DirectUnpackFeed { nzb_id: id, expected_volumes: 6 };
        assert!(matches!(feed.volume(&vol), VolumeView::Virtual(_)));
        // Recreated whole from a twin: its data completes the stand-in, whose layout the
        // extraction may have recorded holes against.
        std::fs::write(&vol, b"HEADwhole-v!TL").unwrap();
        super::direct_unpack_offer_virtual(
            id,
            &full,
            crate::deadvolume::VirtualVolume {
                head: vec![1, 2],
                data: scratch.clone(),
                data_len: 8,
                tail: b"TL".to_vec(),
                holes: vec![(2, 8)],
            },
        );
        assert!(super::direct_unpack_release_path(&full));
        assert!(super::direct_unpack_offered(id, &full).is_none());
        assert_eq!(std::fs::read(&scratch).unwrap(), b"whole-v!");
        assert!(matches!(feed.volume(&vol), VolumeView::Virtual(ref v) if v.holes.is_empty()));
        super::direct_unpack_forget_holds(id);
        assert!(!scratch.exists());
        // A real volume that does not end like the stand-in: the stand-in goes, the file answers.
        std::fs::write(&scratch, vec![0u8; 8]).unwrap();
        super::direct_unpack_hold(id, &full);
        super::direct_unpack_offer_virtual(
            id,
            &full,
            crate::deadvolume::VirtualVolume {
                head: vec![1, 2],
                data: scratch.clone(),
                data_len: 8,
                tail: b"XX".to_vec(),
                holes: vec![(2, 8)],
            },
        );
        assert!(super::direct_unpack_release_path(&full));
        assert!(super::direct_unpack_offered(id, &full).is_none());
        assert!(!scratch.exists());
        assert!(!super::dead_volume_borrow_underway(id));
        assert!(matches!(feed.volume(&vol), VolumeView::Ready { ref holes } if holes.is_empty()));
        super::direct_unpack_forget_holds(id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stand_in_with_holes_is_given_up_with_the_repair() {
        use crate::progressive_unpack::{VolumeFeed, VolumeView};
        let dir = std::env::temp_dir().join(format!("rg-offer-gaveup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let vol = dir.join("movie.part02.rar");
        let full = vol.to_string_lossy().as_bytes().to_vec();
        let scratch = dir.join(String::from_utf8(crate::deadvolume::scratch_name(b"movie.part02.rar")).unwrap());
        std::fs::write(&scratch, vec![0u8; 8]).unwrap();
        let mut feed = super::DirectUnpackFeed { nzb_id: 0, expected_volumes: 6 };
        for (id, splice) in [(917_331, true), (917_332, false)] {
            feed.nzb_id = id;
            super::direct_unpack_hold(id, &full);
            super::direct_unpack_offer_virtual(
                id,
                &full,
                crate::deadvolume::VirtualVolume {
                    head: vec![1, 2],
                    data: scratch.clone(),
                    data_len: 8,
                    tail: Vec::new(),
                    holes: vec![(2, 8)],
                },
            );
            assert!(matches!(feed.volume(&vol), VolumeView::Virtual(_)));
            assert!(!feed.stand_in_given_up(&vol));
            // soak r0028: par2 failed and nothing lends the volume; the copy path waits for a
            // holed stand-in to finish, so it must learn that nothing will finish it
            if splice {
                super::direct_unpack_abandon_for_splice(id);
            } else {
                super::direct_unpack_abandon(id);
            }
            assert!(feed.stand_in_given_up(&vol), "splice {splice}");
            // the persistent session still reads it as handed over (past its holes)
            assert!(matches!(feed.volume(&vol), VolumeView::Virtual(_)));
            super::direct_unpack_forget_holds(id);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_volume_its_repair_completed_stays_repaired_after_the_holds_are_given_up() {
        use crate::progressive_unpack::VolumeFeed;
        let dir = std::env::temp_dir().join(format!("rg-released-repaired-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (r05, r06) = (dir.join("movie.r05"), dir.join("movie.r06"));
        let bytes = |p: &std::path::Path| p.to_string_lossy().as_bytes().to_vec();
        let id = 917_341;
        let feed = super::DirectUnpackFeed { nzb_id: id, expected_volumes: 13 };
        super::direct_unpack_hold(id, &bytes(&r05));
        super::direct_unpack_hold(id, &bytes(&r06));
        assert!(!feed.released_repaired(&r05));
        // soak r0029: stream repair completed r05; par2 then failed for r06 and the holds
        // were given up for a splice
        assert!(super::direct_unpack_release_path(&bytes(&r05)));
        super::direct_unpack_abandon_for_splice(id);
        assert!(feed.released_repaired(&r05));
        assert!(!feed.released_repaired(&r06));
        super::direct_unpack_forget_holds(id);
        assert!(!feed.released_repaired(&r05));
        // held again after its release (the extraction found it damaged after all): no longer
        // repaired, also once the holds are given up
        super::direct_unpack_hold(id, &bytes(&r05));
        assert!(super::direct_unpack_release_path(&bytes(&r05)));
        assert!(feed.released_repaired(&r05));
        super::direct_unpack_hold(id, &bytes(&r05));
        super::direct_unpack_abandon(id);
        assert!(!feed.released_repaired(&r05));
        super::direct_unpack_forget_holds(id);
        // released with only absent stand-ins held: not repaired
        super::direct_unpack_hold(id, &bytes(&r06));
        super::direct_unpack_release_all(id, false);
        assert!(!feed.released_repaired(&r06));
        super::direct_unpack_forget_holds(id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_volume_remembered_after_a_restart_is_held_until_repaired() {
        use crate::progressive_unpack::{VolumeFeed, VolumeView};
        let dir = std::env::temp_dir().join(format!("rg-remember-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let vol = dir.join("movie.part02.rar");
        std::fs::write(&vol, b"damaged").unwrap();
        let id = 917_311;
        let mut feed = super::DirectUnpackFeed { nzb_id: id, expected_volumes: 4 };
        assert!(matches!(feed.volume(&vol), VolumeView::Ready { ref holes } if holes.is_empty()));
        feed.remember_damaged(&vol, vec![(2, 3)]);
        assert!(super::direct_unpack_has_holds(id));
        assert!(matches!(feed.volume(&vol), VolumeView::Ready { ref holes } if holes == &[(2, 3)]));
        assert!(!feed.wait_repaired(&mut || true), "still held: waits (here cancelled)");
        super::direct_unpack_forget_holds(id);
        // Once the download is over nothing would release a new hold.
        super::direct_unpack_mark_downloaded(id);
        feed.remember_damaged(&vol, vec![(2, 3)]);
        assert!(!super::direct_unpack_has_holds(id));
        super::direct_unpack_forget_holds(id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_volume_finished_as_the_download_ends_is_not_called_missing() {
        use crate::progressive_unpack::VolumeView;
        let id = 917_312;
        let vol = std::path::Path::new("/dl/movie.mkv.006");
        let feed = super::DirectUnpackFeed { nzb_id: id, expected_volumes: 0 };
        // The disk is looked at while the last file is still being written; before the next
        // look its file is moved into place and the download ends (liveparsplitborrow soak
        // 2026-11-30). Not on disk yet is not missing: the next look finds it.
        let view = feed.volume_on_disk(vol, &mut |_| {
            super::direct_unpack_mark_downloaded(id);
            false
        });
        assert!(matches!(view, VolumeView::NotYet));
        assert!(matches!(feed.volume_on_disk(vol, &mut |_| true), VolumeView::Ready { ref holes } if holes.is_empty()));
        // Absent once the end was seen: really missing.
        assert!(matches!(feed.volume_on_disk(vol, &mut |_| false), VolumeView::Missing));
        super::direct_unpack_forget_holds(id);
    }

    #[test]
    fn rar_set_became_final_tracks_rar_completion_without_changing_set_became_final() {
        use crate::progressive_unpack::VolumeFeed;
        let id = 917_313;
        let feed = super::DirectUnpackFeed {
            nzb_id: id,
            expected_volumes: 4,
        };
        assert!(!feed.set_became_final());
        assert!(!feed.rar_set_became_final());

        // Once all RAR volumes finish (while .par2/.nfo may still be downloading),
        // `rar_set_became_final` flips true while `set_became_final` stays false for livefeed.
        super::direct_unpack_mark_rar_volumes_finished(id);
        assert!(feed.rar_set_became_final());
        assert!(!feed.set_became_final());

        // An active damaged-volume hold blocks `rar_set_became_final` and `may_become_final`.
        assert!(feed.may_become_final());
        super::direct_unpack_hold(id, b"/dl/set.part02.rar");
        assert!(!feed.rar_set_became_final());
        assert!(!feed.may_become_final());
        assert!(super::direct_unpack_release_path(b"/dl/set.part02.rar"));
        assert!(feed.rar_set_became_final());
        assert!(feed.may_become_final());

        // Abandoning the holds blocks `rar_set_became_final` and `may_become_final`.
        super::direct_unpack_abandon(id);
        assert!(!feed.rar_set_became_final());
        assert!(!feed.may_become_final());
        super::direct_unpack_forget_holds(id);
        assert!(!feed.rar_set_became_final());

        // Conservative non-RAR filename check: known auxiliary extensions pass, RAR/unknown fail.
        assert!(super::is_known_non_rar_file(b"Release.vol01+02.par2"));
        assert!(super::is_known_non_rar_file(b"Release.nfo"));
        assert!(super::is_known_non_rar_file(b"Release.sfv"));
        assert!(super::is_known_non_rar_file(b"Release.srt"));
        assert!(!super::is_known_non_rar_file(b"Release.part01.rar"));
        assert!(!super::is_known_non_rar_file(b"Release.r00"));
        assert!(!super::is_known_non_rar_file(b"a7f9c12b4e8d"));
        assert!(!super::is_known_non_rar_file(b"Release.001"));
    }

    #[test]
    fn persistent_meta_parent_requires_existing_writable_different_device() {
        let base = std::env::temp_dir().join(format!(
            "rg-meta-parent-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let qdir = base.join("queue");
        let dest = base.join("dest");
        std::fs::create_dir_all(&qdir).unwrap();
        std::fs::create_dir_all(&dest).unwrap();

        // Empty or missing or non-directory QueueDir never enables split metadata.
        assert_eq!(super::queue_partial_meta_parent(b""), None);
        assert_eq!(super::queue_partial_meta_parent(b"\0"), None);
        assert_eq!(
            super::queue_partial_meta_parent(b"/mnt/nvme/queue\0"),
            Some(std::path::PathBuf::from("/mnt/nvme/queue/partial"))
        );
        assert_eq!(super::persistent_meta_parent_for_dest(b"", &dest), None);
        let missing = base.join("does-not-exist");
        assert_eq!(
            super::persistent_meta_parent_for_dest(
                missing.as_os_str().as_encoded_bytes(),
                &dest
            ),
            None
        );
        let file = base.join("not-a-dir");
        std::fs::write(&file, b"x").unwrap();
        assert_eq!(
            super::persistent_meta_parent_for_dest(file.as_os_str().as_encoded_bytes(), &dest),
            None
        );

        // Same filesystem (same st_dev) keeps metadata inside dest/.rustyget-partial.
        assert_eq!(
            super::persistent_meta_parent_for_dest(qdir.as_os_str().as_encoded_bytes(), &dest),
            None
        );

        #[cfg(unix)]
        {
            assert_eq!(super::select_split_meta_parent(&qdir, 10, 10), None);
            assert_eq!(
                super::select_split_meta_parent(&qdir, 10, 20),
                Some(qdir.join("partial"))
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn only_absent_obfuscated_stand_ins_can_be_released_without_repair() {
        let dir = std::env::temp_dir().join(format!("rg-standins-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = |n: &str| dir.join(n).to_string_lossy().as_bytes().to_vec();
        let id = 917_301;
        super::direct_unpack_hold(id, &p("a8f3k2b9"));
        assert!(super::direct_unpack_holds_only_absent_stand_ins(id));
        std::fs::write(dir.join("x1y2z3"), b"damaged").unwrap();
        super::direct_unpack_hold(id, &p("x1y2z3"));
        assert!(!super::direct_unpack_holds_only_absent_stand_ins(id), "a damaged file on disk");
        super::direct_unpack_forget_holds(id);
        super::direct_unpack_hold(id, &p("movie.part04.rar"));
        assert!(!super::direct_unpack_holds_only_absent_stand_ins(id), "a missing RAR volume");
        super::direct_unpack_forget_holds(id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    use super::*;
    #[test]
    fn a_widened_hold_reaches_the_unpack_thread_and_a_released_one_stays_released() {
        let id = -1900299;
        let path = b"/fixture/widen.part02.rar".as_slice();
        assert!(!direct_unpack_widen_hold(id, path, vec![(70_000, 10)]));
        direct_unpack_hold_with_holes(id, path, Vec::new());
        assert_eq!(direct_unpack_hole_view(path), Some(Vec::new()));
        assert!(direct_unpack_widen_hold(id, path, vec![(70_000, 10)]));
        assert_eq!(direct_unpack_hole_view(path), Some(vec![(70_000, 10)]));
        let (released, _) = direct_unpack_take_released(id);
        assert_eq!(released, vec![b"widen.part02.rar".to_vec()]);
        direct_unpack_holds().remove(&id);
        assert!(!direct_unpack_widen_hold(id, path, vec![(70_000, 10)]));
        assert_eq!(direct_unpack_hole_view(path), None);
    }

    #[test]
    fn damage_declared_after_the_download_ended_is_unclaimed_until_repaired_or_resumed() {
        let id = -1900252;
        let (a, b) = (b"/dl/y.part07.rar".as_slice(), b"/dl/y.part02.rar".as_slice());
        // Declared while downloading: the download-end hand-off sees the hold, not this.
        assert!(direct_unpack_declare_damaged(id, b, vec![(0, 10)]));
        assert!(!direct_unpack_late_damage_unclaimed(id));
        direct_unpack_release_path(b);
        direct_unpack_mark_downloaded(id);
        assert!(!direct_unpack_late_damage_unclaimed(id), "nothing held");
        // Declared after the download ended: post-processing must take the job back.
        assert!(direct_unpack_declare_damaged(id, a, vec![(0, 800_000)]));
        assert!(direct_unpack_late_damage_unclaimed(id));
        // Not while a live repair of the held volumes runs.
        direct_unpack_holds().get_mut(&id).unwrap().live_repair_running = true;
        assert!(!direct_unpack_late_damage_unclaimed(id));
        direct_unpack_holds().get_mut(&id).unwrap().live_repair_running = false;
        assert!(direct_unpack_late_damage_unclaimed(id));
        // Released by a repair: nothing left to claim.
        direct_unpack_release_path(a);
        assert!(!direct_unpack_late_damage_unclaimed(id));
        // Resumed by post-processing, or given up: never again.
        assert!(direct_unpack_declare_damaged(id, a, vec![(0, 10)]));
        direct_unpack_release_all(id, true);
        assert!(direct_unpack_declare_damaged(id, a, vec![(0, 10)]));
        assert!(!direct_unpack_late_damage_unclaimed(id));
        direct_unpack_forget_holds(id);
        direct_unpack_mark_downloaded(id);
        assert!(direct_unpack_declare_damaged(id, a, vec![(0, 10)]));
        direct_unpack_abandon(id);
        assert!(!direct_unpack_late_damage_unclaimed(id));
        direct_unpack_forget_holds(id);
    }

    #[test]
    fn damage_direct_unpack_declares_is_held_until_the_repair_resumes_it_and_not_after() {
        let id = -1900251;
        let (a, b) = (b"/dl/x.part01.rar".as_slice(), b"/dl/x.part02.rar".as_slice());
        direct_unpack_mark_downloaded(id);
        assert!(direct_unpack_declare_damaged(id, a, vec![(100, 50), (120, 80)]));
        assert_eq!(direct_unpack_hole_view(a), Some(vec![(100, 100)]));
        // After the download: post-processing repairs it first.
        assert!(direct_unpack_awaiting_repair(id));
        assert!(direct_unpack_declared_damage(id));
        direct_unpack_release_all(id, true);
        assert!(!direct_unpack_declared_damage(id));
        // Its repair stages are over: nothing would release a new hold, and the volume is
        // repaired already. Read back at once, not held.
        assert!(direct_unpack_declare_damaged(id, b, vec![(0, 10)]));
        assert!(!direct_unpack_has_holds(id));
        assert!(!direct_unpack_declared_damage(id));
        direct_unpack_abandon(id);
        assert!(!direct_unpack_declare_damaged(id, b, vec![(0, 10)]));
        direct_unpack_forget_holds(id);
    }

    #[test]
    fn live_hold_publication_is_scoped_to_its_generation_and_download() {
        let id = -1900240;
        let other = -1900241;
        direct_unpack_hold(id, b"/fixture/part40.rar");
        direct_unpack_hold(other, b"/fixture/part40.rar");
        direct_unpack_set_awaiting_repair(id);
        let old = begin_live_hold_run(id, crate::parlive::SessionGeneration(1)).unwrap();
        assert_eq!(
            publish_live_holds(
                id,
                crate::parlive::SessionGeneration(2),
                &[(40, b"/fixture/part40.rar".to_vec())],
                &[40]
            ),
            0
        );
        assert!(direct_unpack_has_holds(id));
        assert_eq!(
            publish_live_holds(
                id,
                crate::parlive::SessionGeneration(1),
                &[(40, b"/fixture/part40.rar".to_vec())],
                &[40]
            ),
            1
        );
        assert!(!direct_unpack_has_holds(id));
        assert!(direct_unpack_has_holds(other));
        drop(old);
        direct_unpack_forget_holds(id);
        direct_unpack_forget_holds(other);
    }
    #[test]
    fn finished_run_cannot_clear_a_new_run_in_the_same_generation() {
        let id = -1900243;
        direct_unpack_hold(id, b"/fixture/part40.rar");
        direct_unpack_set_awaiting_repair(id);
        let generation = crate::parlive::SessionGeneration(4);
        let mut first = begin_live_hold_run(id, generation).unwrap();
        first.finish();
        let second = begin_live_hold_run(id, generation).unwrap();
        drop(first);
        assert!(
            !direct_unpack_awaiting_repair(id),
            "old finished guard reset the next helper"
        );
        drop(second);
        assert!(direct_unpack_awaiting_repair(id));
        direct_unpack_forget_holds(id);
    }

    #[test]
    fn normal_postprocessing_takeover_prevents_a_late_live_retry() {
        use crate::queuesubsys_host::NzbSnap;
        let mut nzb = NzbSnap::default();
        assert!(live_repair_may_start(&nzb));
        nzb.has_post_info = true;
        nzb.post_stage = PostStage::Queued;
        assert!(live_repair_may_start(&nzb));
        nzb.post_working = true;
        assert!(!live_repair_may_start(&nzb));
        nzb.post_working = false;
        nzb.post_stage = PostStage::LoadingPars;
        assert!(!live_repair_may_start(&nzb));
        nzb.post_stage = PostStage::Unpacking;
        assert!(!live_repair_may_start(&nzb));
    }

    #[test]
    fn failed_live_helper_keeps_normal_repair_available() {
        let id = -1900242;
        direct_unpack_hold(id, b"/fixture/part40.rar");
        direct_unpack_set_awaiting_repair(id);
        let run = begin_live_hold_run(id, crate::parlive::SessionGeneration(3)).unwrap();
        assert!(!direct_unpack_awaiting_repair(id));
        drop(run); // failure, spawn refusal or unwind
        assert!(direct_unpack_has_holds(id));
        assert!(direct_unpack_awaiting_repair(id));
        direct_unpack_forget_holds(id);
    }
}

#[cfg(test)]
mod live_par_time_tests {
    use super::live_par_time_charge;

    #[test]
    fn live_par_time_is_charged_at_history_unless_deleted() {
        // A job whose par-check was skipped (ParSec 0) still gets its live time.
        assert_eq!(live_par_time_charge(false, (0, 0, 0), (7, 3)), Some((7, 7, 3)));
        // Added to an ordinary par-check's times.
        assert_eq!(live_par_time_charge(false, (4, 0, 2), (7, 3)), Some((11, 7, 5)));
        // Deleted, or leaving the queue without history: dropped.
        assert_eq!(live_par_time_charge(true, (4, 0, 2), (7, 3)), None);
        // Nothing to charge.
        assert_eq!(live_par_time_charge(false, (4, 1, 2), (0, 0)), None);
    }

    /// Time from live work that ended after the job reached history (or of a job
    /// merge/split removed) is dropped, so a return from history never adds it.
    #[test]
    fn orphaned_live_par_time_is_discarded() {
        let nzb_id = 0x6a0f_0022;
        let _ = crate::parchecker::streaming_session_take_par_secs(nzb_id);
        crate::parchecker::live_par_time_add_for_test(nzb_id, 5_000, 2_000);
        super::live_par_time_discard(nzb_id);
        let after_return = crate::parchecker::streaming_session_take_par_secs(nzb_id);
        assert_eq!(live_par_time_charge(false, (4, 0, 1), after_return), None);
    }

    /// The job's live time is taken once: a second settle (a job returned from
    /// history and completed again) never adds the first download's time again.
    #[test]
    fn live_par_time_is_taken_once() {
        let nzb_id = 0x6a0f_0020;
        assert_eq!(crate::parchecker::streaming_session_take_par_secs(nzb_id), (0, 0));
        crate::parchecker::live_par_time_add_for_test(nzb_id, 2_400, 900);
        let first = crate::parchecker::streaming_session_take_par_secs(nzb_id);
        assert_eq!(first, (3, 1));
        assert_eq!(live_par_time_charge(false, (0, 0, 0), first), Some((3, 3, 1)));
        let again = crate::parchecker::streaming_session_take_par_secs(nzb_id);
        assert_eq!(live_par_time_charge(false, (0, 0, 0), again), None);
    }
}

#[cfg(test)]
mod busy_time_tests {
    use super::BusyTime;
    use std::time::{Duration, Instant};

    #[test]
    fn counts_only_active_periods_and_reports_each_second_once() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut busy = BusyTime::default();
        busy.set_active(true, at(0));
        busy.set_active(true, at(1)); // already active: no restart
        busy.set_active(false, at(3));
        busy.set_active(false, at(10)); // idle time is not counted
        busy.set_active(true, at(20));
        // Still downloading: all of it is live.
        assert_eq!(busy.take_secs(at(22)), (5, 5)); // 3 closed + 2 open
        assert_eq!(busy.take_secs(at(22)), (0, 0));
        busy.set_active(false, at(25));
        assert_eq!(busy.take_secs(at(30)), (3, 3));
        assert_eq!(BusyTime::default().take_secs(at(5)), (0, 0));
    }

    /// 60 s unpacking while downloading, 90 s waiting after the download (for the
    /// unpack lock), then 10 s unpacking: 70 s in all, 60 s of it live.
    #[test]
    fn splits_at_download_completion_not_by_the_wait_after_it() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut busy = BusyTime::default();
        busy.set_active(true, at(0));
        busy.set_active(false, at(60));
        busy.mark_download_done(at(60));
        busy.set_active(true, at(150));
        busy.set_active(false, at(160));
        assert_eq!(busy.take_secs(at(160)), (70, 60));
        // Download completing mid-extraction splits the open period there.
        let mut busy = BusyTime::default();
        busy.set_active(true, at(0));
        busy.mark_download_done(at(40));
        busy.mark_download_done(at(45)); // once
        assert_eq!(busy.take_secs(at(50)), (50, 40));
        assert_eq!(busy.take_secs(at(55)), (5, 0));
    }
}

#[cfg(test)]
mod dead_volume_case_tests {
    use super::*;

    #[test]
    fn a_donor_gone_from_every_server_in_repeated_runs_cannot_lend() {
        // soak r0012 / keepnolender: a borrow from such a copy stayed under way for ever
        let (id, donor) = (942_425_310, b"/q/gone.nzb".as_slice());
        note_dead_volume_donor_gone(id, donor, true);
        assert!(!dead_volume_donor_gone(id, donor));
        assert!(!dead_volume_donor_cannot_lend(id, donor));
        note_dead_volume_donor_gone(id, donor, true);
        assert!(dead_volume_donor_gone(id, donor));
        assert!(dead_volume_donor_cannot_lend(id, donor));
        // a run that finds it alive again starts over
        note_dead_volume_donor_gone(id, donor, false);
        assert!(!dead_volume_donor_gone(id, donor));
        note_dead_volume_donor_gone(id, donor, true);
        note_dead_volume_donor_gone(id, donor, true);
        forget_dead_volume_verdicts(id);
        assert!(!dead_volume_donor_gone(id, donor));
    }

    #[test]
    fn a_donor_counts_as_another_video_only_after_repeated_mismatches() {
        let (id, donor) = (-4_242_522, b"/q/backup.nzb".as_slice());
        assert!(!dead_volume_donor_mismatched(id, donor));
        note_dead_volume_donor_identity(id, donor, false);
        // one failed check may be an article that could not be read just then
        assert!(!dead_volume_donor_mismatched(id, donor));
        note_dead_volume_donor_identity(id, donor, false);
        assert!(dead_volume_donor_mismatched(id, donor));
        assert!(!dead_volume_donor_mismatched(id, b"/q/other.nzb"));
        // a confirmed check clears it, for good: later failed checks are probes landing on
        // volumes still downloading
        note_dead_volume_donor_identity(id, donor, true);
        assert!(!dead_volume_donor_mismatched(id, donor));
        for _ in 0..5 {
            note_dead_volume_donor_identity(id, donor, false);
        }
        assert!(!dead_volume_donor_mismatched(id, donor));
    }

    /// Codex review of 575facfb: a cancelled repair helper reaped after a pack merge or split
    /// never records the match it found on the earlier files.
    #[test]
    fn a_match_found_before_a_merge_or_split_is_not_recorded_after_it() {
        let (id, donor) = (-4_242_611, 7_733);
        let before = dead_volume_confirmation_generation();
        if note_dead_volume_donor_confirmed_at(id, donor, 9_000, before) {
            assert_eq!(dead_volume_donor_confirmed(id, donor), Some(9_000));
        } // else another test's merge/split ran in between: nothing recorded, as intended
        // the merge or split forgets it and bumps the generation ...
        forget_dead_volume_confirmations_of(id);
        assert_eq!(dead_volume_donor_confirmed(id, donor), None);
        assert_ne!(dead_volume_confirmation_generation(), before);
        // ... so the stale run's match stays unrecorded
        assert!(!note_dead_volume_donor_confirmed_at(id, donor, 9_000, before));
        assert_eq!(dead_volume_donor_confirmed(id, donor), None);
        assert!(!note_dead_volume_donor_confirmed_at(id, 0, 9_000, dead_volume_confirmation_generation()));
        forget_dead_volume_donor_confirmed(id, donor);
    }

    #[test]
    fn a_donor_confirmed_for_a_download_stays_confirmed_until_it_leaves() {
        let (id, donor) = (-4_242_529, 7_711);
        assert_eq!(dead_volume_donor_confirmed(id, donor), None);
        note_dead_volume_donor_confirmed(id, donor, 15_000_000);
        assert_eq!(dead_volume_donor_confirmed(id, donor), Some(15_000_000));
        assert_eq!(dead_volume_donor_confirmed(id, donor + 1), None);
        assert_eq!(dead_volume_donor_confirmed(id + 1, donor), None);
        note_dead_volume_donor_confirmed(id, 0, 1);
        assert_eq!(dead_volume_donor_confirmed(id, 0), None);
        // A later check that differs takes it back.
        forget_dead_volume_donor_confirmed(id, donor);
        assert_eq!(dead_volume_donor_confirmed(id, donor), None);
        note_dead_volume_donor_confirmed(id, donor, 15_000_000);
        forget_dead_volume_verdicts(id);
        assert_eq!(dead_volume_donor_confirmed(id, donor), None);
    }

    #[test]
    fn a_mismatched_donor_holds_nothing_back_only_while_no_other_lends() {
        let (id, b1, b2) = (-4_242_523, b"/q/b1.nzb".as_slice(), b"/q/b2.nzb".as_slice());
        for _ in 0..DEAD_VOLUME_DONOR_MISMATCH_RUNS {
            note_dead_volume_donor_identity(id, b1, false);
        }
        assert!(dead_volume_donor_cannot_lend(id, b1));
        // a repair run under way is no lender: every run marks one, also one checking b1 again
        note_dead_volume_borrow(id, true);
        assert!(dead_volume_donor_cannot_lend(id, b1));
        note_dead_volume_borrow(id, false);
        // another donor's volume was rebuilt and handed to direct unpack ...
        direct_unpack_hold(id, b"/dl/Set.part07.rar");
        direct_unpack_set_virtual(
            id,
            b"/dl/Set.part07.rar",
            crate::deadvolume::VirtualVolume {
                head: vec![1],
                data: std::path::PathBuf::from("/dl/x"),
                data_len: 0,
                tail: Vec::new(),
                holes: Vec::new(),
            },
        );
        assert!(!dead_volume_donor_cannot_lend(id, b1));
        direct_unpack_forget_holds(id);
        for _ in 0..DEAD_VOLUME_DONOR_MISMATCH_RUNS {
            note_dead_volume_donor_identity(id, b1, false);
        }
        assert!(dead_volume_donor_cannot_lend(id, b1));
        // ... or another donor's video matched
        note_dead_volume_donor_identity(id, b2, true);
        assert!(dead_volume_any_donor_confirmed(id));
        assert!(!dead_volume_donor_cannot_lend(id, b1));
        assert!(dead_volume_donor_mismatched(id, b1));
        forget_dead_volume_verdicts(id);
    }

    #[test]
    fn verdicts_on_donors_are_forgotten_when_the_download_leaves_the_queue() {
        let (id, donor) = (-4_242_534, b"/q/b1.nzb".as_slice());
        for _ in 0..DEAD_VOLUME_DONOR_MISMATCH_RUNS {
            note_dead_volume_donor_identity(id, donor, false);
        }
        note_dead_volume_donor_identity(id + 1, donor, true);
        assert!(dead_volume_donor_mismatched(id, donor));
        // the post job ends (or the download is deleted, or returned from history)
        direct_unpack_forget_holds(id);
        assert!(!dead_volume_donor_mismatched(id, donor));
        assert!(dead_volume_any_donor_confirmed(id + 1));
        forget_dead_volume_verdicts(id + 1);
        assert!(!dead_volume_any_donor_confirmed(id + 1));
    }

    #[test]
    fn a_borrowed_volume_is_found_whatever_case_the_dead_job_used() {
        let id = -4_242_471;
        let held = b"/dl/SET.part03.rar";
        let extractor = b"/dl/set.part03.rar";
        direct_unpack_hold(id, held);
        let v = crate::deadvolume::VirtualVolume {
            head: vec![1],
            data: std::path::PathBuf::from("/dl/x"),
            data_len: 0,
            tail: Vec::new(),
            holes: Vec::new(),
        };
        direct_unpack_set_virtual(id, held, v.clone());
        assert!(!direct_unpack_has_holds(id), "the hold is released");
        assert_eq!(direct_unpack_virtual(id, extractor), Some(v));
        assert!(direct_unpack_has_virtual(extractor));
        direct_unpack_holds().remove(&id);
    }

    #[test]
    fn splice_in_progress_or_placed_tracks_lifecycle() {
        let id = -4_242_499;
        let _ = take_direct_unpack_spliced(id);
        direct_unpack_holds().remove(&id);

        assert!(!direct_unpack_splice_in_progress_or_placed(id));

        direct_unpack_hold(id, b"/dl/Set.part05.rar");
        assert!(!direct_unpack_splice_in_progress_or_placed(id));

        direct_unpack_abandon_for_splice(id);
        assert!(direct_unpack_splice_in_progress_or_placed(id));

        {
            let mut map = direct_unpack_holds();
            let st = map.get_mut(&id).unwrap();
            st.splice = Some(SpliceTarget {
                name: b"movie.mkv".to_vec(),
                size: 1_000,
                frontier: 100,
                holes: Vec::new(),
                state: SpliceState::Pending,
                ledger: None,
                sink: None,
            });
        }
        assert!(direct_unpack_splice_in_progress_or_placed(id));

        assert!(direct_unpack_take_splice(id).is_some());
        assert!(direct_unpack_splice_in_progress_or_placed(id));

        direct_unpack_splice_done(id, true);
        assert!(direct_unpack_splice_in_progress_or_placed(id));

        direct_unpack_holds().get_mut(&id).unwrap().splice.as_mut().unwrap().state =
            SpliceState::Failed;
        assert!(!direct_unpack_splice_in_progress_or_placed(id));

        spliced().insert(id);
        assert!(direct_unpack_splice_in_progress_or_placed(id));
        assert!(take_direct_unpack_spliced(id));
        assert!(!direct_unpack_splice_in_progress_or_placed(id));

        // Simulate a failed direct unpack exit after a splice was placed: clearing the
        // placed mark before keeping borrows ensures health/failover checks resume.
        spliced().insert(id);
        assert!(direct_unpack_splice_in_progress_or_placed(id));
        let _ = take_direct_unpack_spliced(id);
        direct_unpack_forget_holds_keep_borrows(id);
        assert!(!direct_unpack_splice_in_progress_or_placed(id));

        direct_unpack_hold(id, b"/dl/Set.part05.rar");
        direct_unpack_holds().get_mut(&id).unwrap().splice = None;
        direct_unpack_holds().get_mut(&id).unwrap().abandoned = true;
        assert!(!direct_unpack_splice_in_progress_or_placed(id));

        direct_unpack_holds().remove(&id);
    }

    #[test]
    fn direct_unpack_forget_holds_with_cut_preserves_splice_cut_until_completion() {
        let id = 0x7ffe_1234;
        crate::frontiercut::forget(id);
        assert!(crate::frontiercut::cut_for_splice(id, [11, 12]));
        assert!(crate::frontiercut::is_splice_cut(id));

        direct_unpack_hold(id, b"/dl/Set.part05.rar");
        direct_unpack_forget_holds_with_cut(id, false);
        assert!(crate::frontiercut::is_splice_cut(id));
        assert!(crate::frontiercut::cuts_file(id, 11));

        direct_unpack_forget_holds(id);
        assert!(!crate::frontiercut::is_cut(id));
    }
}

#[cfg(test)]
mod locked_archive_tests {
    use super::*;
    use crate::progressive_unpack::Failure;

    #[test]
    fn a_password_the_nzb_lacks_locks_the_archive() {
        let locks =
            |f: Failure, password: &[u8], pass_file| failure_locks_archive(&f, password, pass_file);
        assert!(locks(Failure::PasswordRequired, b"", false));
        // a password from the nzb or the pass file may still open it
        assert!(!locks(Failure::PasswordRequired, b"pw", false));
        assert!(!locks(Failure::PasswordRequired, b"", true));
        // damage is the dupe fallback's business, not this
        assert!(!locks(Failure::WrongPassword, b"pw", false));
        assert!(!locks(Failure::Damaged(String::new()), b"", false));
    }

    #[test]
    fn the_locked_mark_is_answered_once() {
        let id = -4_242_472;
        locked_archives().insert(id);
        assert!(take_direct_unpack_locked(id));
        assert!(!take_direct_unpack_locked(id));
    }
}

#[cfg(all(test, unix))]
mod live_end_repair_tests {
    use super::*;

    impl EndRepairClock {
        /// `update` with an unchanged admission counter.
        fn update_test(
            &mut self,
            progress: Option<crate::parchecker::LiveRepairProgress>,
            now: std::time::Instant,
        ) -> bool {
            let admission = self.admission;
            self.update(progress, Some(admission), now)
        }
    }

    #[test]
    fn an_idle_helper_that_admits_targets_or_folds_articles_is_not_stuck() {
        use crate::parchecker::{LiveRepairProgress, LiveRepairStep};
        let mut idle = LiveRepairProgress::default();
        idle.step = LiveRepairStep::Idle;
        let start = std::time::Instant::now();
        let later = |secs| start + Duration::from_secs(secs);
        let mut c = EndRepairClock::start(0, start);
        // Idle for 10 minutes, but the drain folds an article every minute: not stuck.
        for minute in 1..=10u64 {
            assert!(!c.update(Some(idle), Some(minute), later(minute * 60)));
        }
        // Then nothing advances: stuck 120 s after the last step.
        assert!(!c.update(Some(idle), Some(10), later(600 + 119)));
        assert!(c.update(Some(idle), Some(10), later(600 + 120)));
    }

    #[test]
    fn an_end_repair_stalls_only_without_work_in_a_working_step() {
        use crate::parchecker::{LiveRepairProgress, LiveRepairStep};
        let progress = |step, work| {
            let mut p = LiveRepairProgress::default();
            p.step = step;
            p.work = work;
            Some(p)
        };
        let start = std::time::Instant::now();
        let later = |secs| start + Duration::from_secs(secs);
        let clock = || EndRepairClock::start(10, start);
        // The work counter rising is progress, in any working step, however long it runs.
        let mut c = clock();
        assert!(!c.update_test(progress(LiveRepairStep::Matrix, 11), later(400)));
        assert_eq!((c.work, c.progressed_at), (11, later(400)));
        // Flat in the matrix step: stalled after 300 s, not before.
        assert!(!clock().update_test(progress(LiveRepairStep::Matrix, 10), later(299)));
        assert!(clock().update_test(progress(LiveRepairStep::Matrix, 10), later(300)));
        // Waiting for another repair never stalls.
        assert!(!clock().update_test(progress(LiveRepairStep::PayloadWait, 10), later(5000)));
        // Idle (outside a repair call, still admitting targets): given up after 120 s.
        let mut c = clock();
        assert!(!c.update_test(progress(LiveRepairStep::Idle, 10), later(10)));
        assert!(!c.update_test(progress(LiveRepairStep::Idle, 10), later(129)));
        assert!(c.update_test(progress(LiveRepairStep::Idle, 10), later(130)));
        // Leaving idle resets that clock.
        let mut c = clock();
        assert!(!c.update_test(progress(LiveRepairStep::Idle, 10), later(10)));
        assert!(!c.update_test(progress(LiveRepairStep::Decode, 11), later(100)));
        assert!(!c.update_test(progress(LiveRepairStep::Idle, 11), later(200)));
        assert!(!c.update_test(progress(LiveRepairStep::Idle, 11), later(319)));
        // Syncing one large file may stay flat much longer.
        assert!(!clock().update_test(progress(LiveRepairStep::Sync, 10), later(1799)));
        assert!(clock().update_test(progress(LiveRepairStep::Sync, 10), later(1800)));
        // No session to ask: no verdict.
        assert!(!clock().update_test(None, later(100_000)));
    }

    #[test]
    fn stopping_a_download_never_waits_for_its_repair_helpers() {
        // A helper stuck (as one waiting for the cache fence would be) must not hold up
        // the caller, who may hold the queue lock; the reaper joins it once it ends.
        let id = -1_975_002;
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let stuck = std::thread::spawn(move || {
            let _ = wait.recv();
        });
        keep_live_helper(&LIVE_END_HELPERS, id, stuck);
        let (release2, wait2) = std::sync::mpsc::channel::<()>();
        keep_live_helper(
            &LIVE_PAR_HELPERS,
            id,
            std::thread::spawn(move || {
                let _ = wait2.recv();
            }),
        );
        let started = std::time::Instant::now();
        direct_unpack_join_live_par_repair(id);
        assert!(started.elapsed() < Duration::from_secs(1), "stopping must not join");
        assert!(LIVE_END_HELPERS.lock().unwrap().get(&id).is_none());
        assert!(LIVE_PAR_HELPERS.lock().unwrap().get(&id).is_none());
        release.send(()).unwrap();
        release2.send(()).unwrap();
    }

    #[test]
    fn a_cancelled_helper_stops_waiting_for_the_cache_fence() {
        // The cache flusher holds the fence (and would wait for the queue lock); the job is
        // deleted meanwhile. The helper's fence wait must end on the cancel, not hang.
        let held = crate::articledl::hold_cache_flush_lock_for_test();
        let cancelled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&cancelled);
        let waiter = std::thread::spawn(move || {
            crate::articledl::with_live_cache_fence_unless(
                || flag.load(std::sync::atomic::Ordering::Relaxed),
                || (),
            )
        });
        std::thread::sleep(Duration::from_millis(120));
        cancelled.store(true, std::sync::atomic::Ordering::Relaxed);
        let started = std::time::Instant::now();
        while !waiter.is_finished() {
            assert!(started.elapsed() < Duration::from_secs(2), "fence wait hung");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(waiter.join().unwrap().is_none());
        drop(held);
        // Not cancelled: it takes the fence once free.
        assert_eq!(crate::articledl::with_live_cache_fence_unless(|| false, || 7), Some(7));
    }

    #[test]
    fn a_cancelled_fence_waiter_never_swallows_a_plain_waiters_wakeup() {
        // The fence is held; a live repair helper and the cache flusher both wait for it.
        // The helper is cancelled and leaves without the lock: the flusher must still get it.
        for _ in 0..20 {
            let held = crate::articledl::hold_cache_flush_lock_for_test();
            let cancelled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let flag = std::sync::Arc::clone(&cancelled);
            let helper = std::thread::spawn(move || {
                crate::articledl::with_live_cache_fence_unless(
                    || flag.load(std::sync::atomic::Ordering::Relaxed),
                    || (),
                )
            });
            let flusher = std::thread::spawn(crate::articledl::lock_and_unlock_cache_flush_for_test);
            std::thread::sleep(Duration::from_millis(5));
            cancelled.store(true, std::sync::atomic::Ordering::Relaxed);
            drop(held);
            let started = std::time::Instant::now();
            while !flusher.is_finished() {
                assert!(started.elapsed() < Duration::from_secs(2), "lost wakeup: flusher hangs");
                std::thread::sleep(Duration::from_millis(2));
            }
            flusher.join().unwrap();
            let _ = helper.join().unwrap();
        }
    }

    #[test]
    fn a_genuinely_failed_end_repair_stays_failed_after_a_stop() {
        let _guard = crate::queuecoord::RELOAD_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let id = -1_975_004;
        LIVE_END_REPAIRS.lock().unwrap().insert(id, EndRepair::Failed);
        keep_live_helper(&LIVE_END_HELPERS, id, std::thread::spawn(|| {}));
        direct_unpack_join_live_par_repair(id);
        std::thread::sleep(Duration::from_millis(50));
        assert!(matches!(live_end_repair_state(id), Some(EndRepair::Failed)));
        LIVE_END_REPAIRS.lock().unwrap().remove(&id);
    }

    #[test]
    fn a_cancelled_end_repair_can_run_again_once_its_helper_ended() {
        let _guard = crate::queuecoord::RELOAD_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let id = -1_975_003;
        // Running when the stop comes; the helper's exit marks it Failed.
        LIVE_END_REPAIRS
            .lock()
            .unwrap()
            .insert(id, EndRepair::Running(EndRepairClock::start(0, std::time::Instant::now())));
        let (release, wait) = std::sync::mpsc::channel::<()>();
        keep_live_helper(
            &LIVE_END_HELPERS,
            id,
            std::thread::spawn(move || {
                let _ = wait.recv();
            }),
        );
        direct_unpack_join_live_par_repair(id);
        // The helper's exit (cancelled) marks it Failed, as the end repair's guard does.
        LIVE_END_REPAIRS.lock().unwrap().insert(id, EndRepair::Failed);
        release.send(()).unwrap();
        let started = std::time::Instant::now();
        while live_end_repair_state(id).is_some() {
            assert!(started.elapsed() < Duration::from_secs(2), "Failed never cleared");
            std::thread::sleep(Duration::from_millis(5));
        }
        // Shutdown's bounded wait returns at once with nothing left running.
        let started = std::time::Instant::now();
        live_par_helpers_wait(Duration::from_secs(5));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn keeping_a_helper_never_waits_for_a_running_one() {
        static HELPERS: LiveHelpers =
            std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let running = std::thread::spawn(move || {
            let _ = wait.recv();
        });
        keep_live_helper(&HELPERS, 7, running);
        // A second helper while the first still runs: returns at once, keeps both.
        let started = std::time::Instant::now();
        keep_live_helper(&HELPERS, 7, std::thread::spawn(|| {}));
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(HELPERS.lock().unwrap()[&7].len(), 2);
        release.send(()).unwrap();
        while !HELPERS.lock().unwrap()[&7].iter().all(|h| h.is_finished()) {
            std::thread::sleep(Duration::from_millis(5));
        }
        // Ended helpers are joined when the next one is kept.
        keep_live_helper(&HELPERS, 7, std::thread::spawn(|| {}));
        assert_eq!(HELPERS.lock().unwrap()[&7].len(), 1);
    }

    #[test]
    fn post_processing_waits_only_for_a_progressing_or_startable_end_repair() {
        let _guard = crate::queuecoord::RELOAD_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let id = -1_975_001;
        let set = |state: Option<EndRepair>| {
            let mut map = LIVE_END_REPAIRS.lock().unwrap();
            match state {
                Some(state) => map.insert(id, state),
                None => map.remove(&id),
            };
        };
        set(None);
        assert_eq!(live_end_repair_defers_post(id), None);
        // A failed end repair or unresolvable targets: par-check goes ahead at once.
        set(Some(EndRepair::Failed));
        assert_eq!(live_end_repair_defers_post(id), Some(false));
        let later = std::time::Instant::now() + Duration::from_secs(60);
        set(Some(EndRepair::Unresolvable { retry_at: later }));
        assert_eq!(live_end_repair_defers_post(id), Some(false));
        let past = std::time::Instant::now() - Duration::from_millis(1);
        set(Some(EndRepair::Unresolvable { retry_at: past }));
        assert_eq!(live_end_repair_defers_post(id), None);
        // A running one is waited for, however long it has run, while it progresses.
        set(Some(EndRepair::Running(EndRepairClock::start(0, std::time::Instant::now()))));
        assert_eq!(live_end_repair_defers_post(id), Some(true));
        assert!(live_end_repair_running(id));
        // The held-volume repair does not start beside it.
        direct_unpack_holds().entry(id).or_default().held.push(b"/x/a.rar".to_vec());
        assert!(begin_live_hold_run(id, crate::parlive::SessionGeneration(1)).is_none());
        direct_unpack_holds().remove(&id);
        set(None);
    }

    #[test]
    fn interrupted_direct_unpack_preserves_holds_and_holes() {
        let id = -1_975_002;
        direct_unpack_forget_holds(id);
        let full = b"/dl/Set.part001.rar";
        direct_unpack_hold_with_holes(id, full, vec![(1024, 512), (4096, 512)]);
        spliced().insert(id);
        {
            let mut map = direct_unpack_holds();
            let st = map.get_mut(&id).unwrap();
            st.splice_wanted = true;
            st.splice_unread.push(b"/dl/Set.part002.rar".to_vec());
        }
        direct_unpack_finish_holds(id, false, false, false, true);
        assert!(direct_unpack_has_holds(id));
        assert!(!take_direct_unpack_spliced(id));
        {
            let map = direct_unpack_holds();
            let st = map.get(&id).unwrap();
            assert!(!st.splice_wanted);
            assert!(st.splice.is_none());
            assert!(st.splice_unread.is_empty());
            assert!(st.held.iter().any(|p| p == b"/dl/Set.part002.rar"));
        }
        assert_eq!(
            direct_unpack_hole_view(full),
            Some(vec![(1024, 512), (4096, 512)])
        );
        // Non-interrupted failure hands borrows over and clears holds.
        direct_unpack_finish_holds(id, false, false, false, false);
        assert!(!direct_unpack_has_holds(id));
        assert_eq!(direct_unpack_hole_view(full), None);
        direct_unpack_forget_holds(id);
    }

    #[test]
    fn damaged_completed_rars_are_held_on_restart_unless_already_tracked_or_repaired() {
        use crate::queuesubsys_host::{CompletedFileSnap, CF_FAILURE, CF_PARTIAL};
        let id = -1_975_003;
        direct_unpack_forget_holds(id);
        let dest = b"/dl/job";
        let part1 = b"/dl/job/set.part001.rar";
        let part2 = b"/dl/job/set.part002.rar";
        let part3 = b"/dl/job/set.part003.rar";
        let part4 = b"/dl/job/set.part004.rar";
        let part5 = b"/dl/job/set.part005.rar";
        let par = b"/dl/job/set.par2";
        // part3 already has a skippable hole map; part4 was already repaired in-process;
        // part5 was already replaced with a virtual stand-in.
        direct_unpack_hold_with_holes(id, part3, vec![(500, 100)]);
        direct_unpack_hold(id, part4);
        assert!(direct_unpack_release_path(part4));
        direct_unpack_hold(id, part5);
        let tmp_virt = std::env::temp_dir().join(format!("rg-virt-skip-{}", std::process::id()));
        std::fs::write(&tmp_virt, b"stub").unwrap();
        direct_unpack_set_virtual(
            id,
            part5,
            crate::deadvolume::VirtualVolume {
                head: Vec::new(),
                data: tmp_virt.clone(),
                data_len: 4,
                tail: Vec::new(),
                holes: Vec::new(),
            },
        );

        let completed = vec![
            CompletedFileSnap {
                status: CF_PARTIAL,
                filename: b"set.part001.rar".to_vec(),
                ..Default::default()
            },
            CompletedFileSnap {
                status: CF_FAILURE,
                filename: b"set.part002.rar".to_vec(),
                ..Default::default()
            },
            CompletedFileSnap {
                status: CF_PARTIAL,
                filename: b"set.part003.rar".to_vec(),
                ..Default::default()
            },
            CompletedFileSnap {
                status: CF_PARTIAL,
                filename: b"set.part004.rar".to_vec(),
                ..Default::default()
            },
            CompletedFileSnap {
                status: CF_FAILURE,
                filename: b"Set.Part005.RAR".to_vec(),
                ..Default::default()
            },
            CompletedFileSnap {
                status: CF_PARTIAL,
                par_file: true,
                filename: b"set.par2".to_vec(),
                ..Default::default()
            },
        ];
        hold_damaged_completed_rars(id, dest, &completed);

        // part001 and part002 lacked hole views and are held (not fed raw to Unrar).
        assert_eq!(direct_unpack_hole_view(part1), Some(Vec::new()));
        assert_eq!(direct_unpack_hole_view(part2), Some(Vec::new()));
        // part003 keeps its skippable hole view.
        assert_eq!(direct_unpack_hole_view(part3), Some(vec![(500, 100)]));
        // part004 (already repaired), part005 (virtual stand-in, case-blind), and par2 are not held.
        assert_eq!(direct_unpack_hole_view(part4), None);
        assert_eq!(direct_unpack_hole_view(part5), None);
        assert_eq!(direct_unpack_hole_view(par), None);
        direct_unpack_forget_holds(id);
        let _ = std::fs::remove_file(&tmp_virt);
    }

    #[test]
    fn live_repair_defers_post_while_shutdown_checkpoint_is_waiting_rearm() {
        let _guard = crate::queuecoord::RELOAD_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let id = -1_975_006;
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rg-defer-ckpt-{}-{nonce}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        crate::parchecker::with_test_queue_dir(&dir, || {
            assert!(!super::live_repair_should_defer_post_inner(id, true, true));
            std::fs::write(dir.join(format!("livepar-{id}.ckpt")), b"stub").unwrap();
            assert!(super::live_repair_should_defer_post_inner(id, true, true));
            assert!(!super::live_repair_should_defer_post_inner(id, false, true));
            assert!(!super::live_repair_should_defer_post_inner(id, true, false));
        });
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod corrupt_recovery_fallback_tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    struct FallbackHooks {
        checker: Arc<NzbgetRsParChecker>,
        staged_vol: PathBuf,
        dest_vol: PathBuf,
        requested: AtomicUsize,
        noted: Mutex<Option<(u64, u64)>>,
    }

    impl ParCheckerHooks for FallbackHooks {
        fn read_options(&self) -> ParCheckerOptions {
            ParCheckerOptions {
                par_repair: true,
                par_threads: 1,
                par_buffer_mb: 16,
                ..Default::default()
            }
        }

        fn request_more_pars(&self, block_needed: i32) -> (bool, i32) {
            if self.requested.fetch_add(1, Ordering::SeqCst) == 0 && block_needed == 1 {
                std::fs::rename(&self.staged_vol, &self.dest_vol).unwrap();
                self.checker
                    .add_par_file(self.dest_vol.as_os_str().as_encoded_bytes().to_vec());
                (true, 1)
            } else {
                (false, 0)
            }
        }

        fn note_repaired(&self, repaired: u64, available: u64) {
            *self.noted.lock().unwrap() = Some((repaired, available));
        }
    }

    fn corrupt_first_recv_slice(path: &std::path::Path) {
        let mut data = std::fs::read(path).unwrap();
        let mut offset = 0usize;
        let mut changed = 0usize;
        while offset + 64 <= data.len() {
            assert_eq!(&data[offset..offset + 8], b"PAR2\0PKT");
            let length = u64::from_le_bytes(data[offset + 8..offset + 16].try_into().unwrap())
                as usize;
            assert!(length >= 64 && offset + length <= data.len());
            if &data[offset + 48..offset + 64] == b"PAR 2.0\0RecvSlic" {
                assert!(length > 68);
                data[offset + 68] ^= 1;
                changed += 1;
            }
            offset += length;
        }
        assert_eq!(changed, 1);
        std::fs::write(path, data).unwrap();
    }

    #[test]
    fn corrupt_on_disk_recovery_requests_more_pars_and_repairs() {
        let _opt_s = crate::options::test_options_serial();
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "rg-corrupt-rec-{}-{nonce}",
            std::process::id()
        ));
        let stage = dir.join("stage");
        std::fs::create_dir_all(&stage).unwrap();

        let source = dir.join("only.rar");
        std::fs::write(&source, [0x63u8; 512]).unwrap();
        let options = par_rs::create::CreateOptions {
            slice_size: 512,
            recovery_blocks: 2,
            volumes: par_rs::create::VolumeScheme::Uniform(1),
            engine: par_rs::EngineConfig {
                num_threads: 1,
                ..Default::default()
            },
            ..Default::default()
        };
        let created = par_rs::create::create(
            &[par_rs::create::SourceFile::new(source.clone())],
            &dir,
            "ready",
            &options,
            None,
            &mut |_, _, _| {},
        )
        .unwrap();
        let mut vols: Vec<PathBuf> = created
            .files
            .iter()
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.contains(".vol"))
            })
            .cloned()
            .collect();
        vols.sort();
        assert_eq!(vols.len(), 2, "{vols:?}");

        corrupt_first_recv_slice(&vols[0]);
        let staged_vol = stage.join("zzz_fallback.vol1+1.par2");
        let dest_vol = dir.join("zzz_fallback.vol1+1.par2");
        std::fs::rename(&vols[1], &staged_vol).unwrap();
        std::fs::write(&source, [0x00u8; 512]).unwrap();

        let checker = Arc::new(NzbgetRsParChecker::new());
        checker.set_dest_dir(dir.as_os_str().as_encoded_bytes().to_vec());
        checker.set_nzb_name(b"TestJob".to_vec());
        let hooks = FallbackHooks {
            checker: Arc::clone(&checker),
            staged_vol,
            dest_vol,
            requested: AtomicUsize::new(0),
            noted: Mutex::new(None),
        };

        checker.execute(&hooks);

        assert_eq!(checker.status(), ParCheckerStatus::Repaired);
        assert_eq!(hooks.requested.load(Ordering::SeqCst), 1);
        assert_eq!(*hooks.noted.lock().unwrap(), Some((1, 1)));
        assert_eq!(std::fs::read(&source).unwrap(), vec![0x63u8; 512]);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
