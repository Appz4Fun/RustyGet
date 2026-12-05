//! End-to-end Rust implementation of `DirectRenamer` (`daemon/queue/DirectRenamer.cpp`):
//! regular and par2 file renaming (`regular_name`, `par_name`, `par_name_formatted`),
//! par2 set rename check (`need_rename_pars`), article hash16k / par-flag delta
//! evaluation (`eval_direct_rename_article`), and full queue/loader orchestration.

use crate::queuesubsys_host::NzbRef;
use crate::queuesubsys_host::FileRef;
use crate::cstr;
use std::ffi::CStr;

/// `BuildNewRegularName`: the par2 file name the first par2 hash equal to
/// `hash16k` names, if that differs from `old_name` in more than case.
/// `hashes` yields `(filename, hash)` in list order; the result is the
/// hash's index.
pub fn regular_name<'a>(
    old_name: &CStr,
    hash16k: &CStr,
    hashes: impl Iterator<Item = (&'a CStr, &'a CStr)>,
) -> Option<usize> {
    if hash16k.is_empty() {
        return None;
    }
    let (index, (filename, _)) = hashes.enumerate().find(|(_, (_, hash))| *hash == hash16k)?;
    (!old_name
        .to_bytes()
        .eq_ignore_ascii_case(filename.to_bytes()))
    .then_some(index)
}

/// `ostream << setfill('0') << setw(3) << vol`: padded on the left, also
/// before a minus sign.
fn push_vol(out: &mut Vec<u8>, vol: i32) {
    let digits = vol.to_string();
    out.extend(std::iter::repeat_n(
        b'0',
        3usize.saturating_sub(digits.len()),
    ));
    out.extend_from_slice(digits.as_bytes());
}

/// `BuildNewParName`: `set_id` plus the old `".volNN+NN.par2"` suffix when that
/// is free in `dest_dir`, else the next free `"<set_id>.volNNN+01.PAR2"`,
/// counting `vol` up for every name tried.
pub fn par_name(
    old_name: &[u8],
    dest_dir: &[u8],
    set_id: &[u8],
    separator: u8,
    vol: &mut i32,
    exists: &mut dyn FnMut(&[u8]) -> bool,
) -> Vec<u8> {
    par_name_formatted(
        old_name,
        dest_dir,
        set_id,
        separator,
        vol,
        exists,
        &mut |vol| {
            let mut name = set_id.to_vec();
            name.extend_from_slice(b".vol");
            push_vol(&mut name, vol);
            name.extend_from_slice(b"+01.PAR2");
            Some(name)
        },
    )
}

/// `BuildNewParName` checking candidate file existence directly on disk.
pub fn par_name_on_disk(
    old_name: &[u8],
    dest_dir: &[u8],
    set_id: &[u8],
    separator: u8,
    vol: &mut i32,
) -> Vec<u8> {
    let mut exists = |path: &[u8]| {
        #[cfg(unix)]
        let p = {
            use std::os::unix::ffi::OsStrExt;
            std::path::Path::new(std::ffi::OsStr::from_bytes(path))
        };
        #[cfg(not(unix))]
        let p = std::path::Path::new(std::str::from_utf8(path).unwrap_or(""));
        p.is_file()
    };
    par_name(old_name, dest_dir, set_id, separator, vol, &mut exists)
}

/// A non-classic C++ locale may group digits or install a custom `num_put`
/// facet. Let that stream format candidates; `None` stops after an exception.
pub fn par_name_formatted(
    old_name: &[u8],
    dest_dir: &[u8],
    set_id: &[u8],
    separator: u8,
    vol: &mut i32,
    exists: &mut dyn FnMut(&[u8]) -> bool,
    format: &mut dyn FnMut(i32) -> Option<Vec<u8>>,
) -> Vec<u8> {
    let full = |name: &[u8]| [dest_dir, &[separator], name].concat();
    let suffix = old_name
        .windows(4)
        .position(|w| w == b".vol")
        .map(|i| &old_name[i..]);
    if let Some(suffix) = suffix {
        let extension = &suffix[suffix.iter().rposition(|&b| b == b'.').unwrap_or(0)..];
        let ext_end = extension
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(extension.len());
        if extension[..ext_end].eq_ignore_ascii_case(b".par2") {
            let name = [set_id, suffix].concat();
            if !exists(&full(&name)) {
                return name;
            }
        }
    }
    loop {
        let Some(name) = format(*vol) else {
            return Vec::new();
        };
        *vol = vol.wrapping_add(1);
        if !exists(&full(&name)) {
            return name;
        }
    }
}

/// `NeedRenamePars`: a par2 file without the `".par2"` extension (any case), or
/// two par2 files of one set that `ParParser::SameParCollection` does not put
/// in the same collection.
pub fn need_rename_pars(pars: &[(Option<&CStr>, &CStr)]) -> bool {
    pars.iter().enumerate().any(|(i, &(name, set_id))| {
        let Some(name) = name else { return true };
        !crate::util::ends_with(name.to_bytes(), b".par2", false)
            || pars[i + 1..].iter().any(|&(name2, set_id2)| {
                set_id == set_id2
                    && name2.is_none_or(|name2| {
                        !crate::parparser::same_par_collection(
                            name.to_bytes(),
                            name2.to_bytes(),
                            false,
                        )
                    })
            })
    })
}

/// Whether the files of a download (`names`, every queued and completed file) already carry
/// the names direct rename would give them, as far as direct unpack is concerned: one archive
/// set named in order (`x.part01.rar` .. `x.partNN.rar`, `x.rar` `x.r00` .., `x.7z.001` ..,
/// Info-ZIP and split sets), every volume of it there by name, beside par2 files and the small
/// side files a release carries. Direct rename only gives a file the name its par2 set lists
/// for its first 16 KiB, so it changes nothing direct unpack reads in such a download, and
/// direct unpack need not wait for it: it waited for every file's first article and the
/// smallest par2 file, so one slow or failing par2 article kept a plainly named set from
/// extracting during the whole download (soak r0073p: the copy released by failover was
/// unpacked in post-processing). A name direct rename might yet change (an obfuscated one, a
/// second set, a set with a volume missing by name) keeps it waiting as before.
pub fn names_need_no_rename<N: AsRef<[u8]>>(names: &[N]) -> bool {
    final_set(names).is_some()
}

/// Whether a download's posted names are already final for both direct unpack and live PAR:
/// [`names_need_no_rename`] holds (one complete ordered archive set plus optional side files)
/// AND every `.par2` file carries a standard parseable name (`blocks >= 0`) in one par2
/// collection (with an index `.par2` whenever recovery volumes are present).
///
/// In this case DirectRename does not need to eagerly probe article 1 of every volume up front
/// (which starves `part001`, creates hundreds of `.out.tmp` files, and overflows Live PAR's
/// pre-session RAM buffer), and Live PAR does not need to wait 5 s for volume names.
pub fn names_need_no_eager_probe<N: AsRef<[u8]>>(names: &[N]) -> bool {
    if !names_need_no_rename(names) {
        return false;
    }
    let mut first_par: Option<Vec<u8>> = None;
    let mut has_index = false;
    let mut has_recovery = false;
    for name in names {
        let base = crate::queuecoord::base_file_name(name.as_ref());
        if !crate::util::ends_with(base, b".par2", false) {
            continue;
        }
        let Some((_, blocks)) = crate::parparser::parse_par_filename(base, true) else {
            return false;
        };
        if blocks < 0 {
            // e.g. `.vol-02.par2`: recovery block count is unknown until probed.
            return false;
        }
        if let Some(first) = first_par.as_ref() {
            if !crate::parparser::same_par_collection(first, base, true) {
                return false;
            }
        } else {
            first_par = Some(base.to_vec());
        }
        if blocks == 0 {
            has_index = true;
        } else {
            has_recovery = true;
        }
    }
    !has_recovery || has_index
}

/// The archive set of a download whose names are final ([`names_need_no_rename`]): the names of
/// its volumes as the download has them.
fn final_set<N: AsRef<[u8]>>(names: &[N]) -> Option<Vec<Vec<u8>>> {
    let mut archives: Vec<Vec<u8>> = Vec::new();
    for name in names {
        let base = crate::queuecoord::base_file_name(name.as_ref());
        if base.is_empty() {
            return None;
        }
        if crate::util::ends_with(base, b".par2", false) {
            continue;
        }
        let ext = crate::filetypes::file_extension(base);
        if crate::filetypes::is_archive_file(base)
            || crate::livefeed::is_live_volume(base)
            || crate::filetypes::is_archive_ext(ext)
        {
            archives.push(base.to_vec());
        } else if !crate::filetypes::is_side_file_ext(ext) {
            return None;
        }
    }
    let mut mains = archives
        .iter()
        .filter(|a| crate::unpack::direct_unpack_is_main_archive(a));
    let (Some(first), None) = (mains.next(), mains.next()) else {
        return None;
    };
    let set: Vec<Vec<u8>> = if crate::livefeed::is_live_first(first) {
        match crate::livefeed::live_set(first, &archives) {
            Some(set) => set.volumes,
            None => return None,
        }
    } else if crate::filetypes::is_rar_file(first) {
        let rars = archives
            .iter()
            .filter(|a| crate::filetypes::is_rar_file(a))
            .count() as u64;
        crate::postproc::rar_volume_names(first, rars)
    } else {
        vec![first.clone()]
    };
    (set.len() == archives.len()
        && archives
            .iter()
            .all(|a| set.iter().any(|s| s.eq_ignore_ascii_case(a))))
    .then_some(archives)
}

/// The archive set each direct unpack that started while direct rename ran (on the posted
/// names, final by [`names_need_no_rename`]) extracts, by download id: the names it reads the
/// set by. Only such an extraction keeps its volumes' names ([`keeps_posted_name`]); any other
/// direct unpack goes by the names the download has, renamed as ever.
static POSTED_SETS: std::sync::Mutex<Vec<(i32, Vec<Vec<u8>>)>> = std::sync::Mutex::new(Vec::new());

fn posted_sets() -> std::sync::MutexGuard<'static, Vec<(i32, Vec<Vec<u8>>)>> {
    POSTED_SETS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Direct unpack of download `nzb` starts now: when direct rename still runs, it starts on the
/// posted names, and the set it reads keeps them while it extracts. A start without a running
/// direct rename forgets an earlier extraction's set.
#[cfg(unix)]
pub(crate) fn note_direct_unpack_start_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb: &crate::queuesubsys_host::NzbSnap,
) {
    let set = (nzb.direct_rename_status == crate::status::DirectRenameStatus::Running)
        .then(|| final_set(&download_names(host, nzb.ptr)))
        .flatten();
    let mut sets = posted_sets();
    sets.retain(|(id, _)| *id != nzb.id);
    if let Some(set) = set {
        sets.push((nzb.id, set));
    }
}

/// The direct unpack of download `nzb_id` ended (or never started): nothing keeps names for it.
pub(crate) fn forget_posted_set(nzb_id: i32) {
    posted_sets().retain(|(id, _)| *id != nzb_id);
}

/// Whether file `old_name` of download `nzb_id` keeps its name instead of `new_name` (direct
/// rename's, or the name in an article): a direct unpack that started on the posted names reads
/// it as a volume of its set and waits for it by that name. Case-only changes are no renames.
/// Once the extraction is over, renaming is safe: the archives it extracted follow their files'
/// new names (`qnzb::rename_completed_file`), so post-processing still takes its files.
pub(crate) fn rename_races_unpack(
    status: crate::status::DirectUnpackStatus,
    nzb_id: i32,
    old_name: &[u8],
    new_name: &[u8],
) -> bool {
    let sets = posted_sets();
    let set = sets.iter().find(|(id, _)| *id == nzb_id).map(|(_, s)| s.as_slice());
    keeps_posted_name(status, set, old_name, new_name)
}

/// [`rename_races_unpack`] on the set the running direct unpack started on (`None`: it did not
/// start on the posted names).
fn keeps_posted_name(
    status: crate::status::DirectUnpackStatus,
    set: Option<&[Vec<u8>]>,
    old_name: &[u8],
    new_name: &[u8],
) -> bool {
    let old = crate::queuecoord::base_file_name(old_name);
    status == crate::status::DirectUnpackStatus::Running
        && !old_name.eq_ignore_ascii_case(new_name)
        && set.is_some_and(|set| set.iter().any(|v| v.eq_ignore_ascii_case(old)))
}

/// Every queued and completed file name of download `nzb_ptr`.
#[cfg(unix)]
fn download_names(host: &crate::queuesubsys_host::QueueSubsysHost, nzb_ptr: NzbRef) -> Vec<Vec<u8>> {
    let mut names: Vec<Vec<u8>> = (0..host.nzb_file_len(nzb_ptr))
        .map(|i| host.file_snap(host.nzb_file_at(nzb_ptr, i)))
        .filter(|f| !f.deleted)
        .map(|f| cstr::until_nul(&f.filename).to_vec())
        .collect();
    names.extend(
        (0..host.nzb_completed_files_len(nzb_ptr))
            .map(|i| cstr::until_nul(&host.nzb_completed_file_at(nzb_ptr, i).filename).to_vec()),
    );
    names
}

/// Whether a download's archive file names are already final ([`names_need_no_rename`]).
#[cfg(unix)]
pub(crate) fn names_need_no_rename_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb_ptr: NzbRef,
) -> bool {
    names_need_no_rename(&download_names(host, nzb_ptr))
}

/// Whether a download's archive and par2 names are both already final
/// ([`names_need_no_eager_probe`]), so DirectRename need not eagerly probe every file's first
/// article up front.
#[cfg(unix)]
pub(crate) fn names_need_no_eager_probe_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb_ptr: NzbRef,
) -> bool {
    names_need_no_eager_probe(&download_names(host, nzb_ptr))
}

/// Whether direct rename still holds direct unpack of download `nzb` back: no direct unpack
/// has started yet, direct rename runs, and the download's names are not already final
/// ([`names_need_no_rename`]). The names are read only in that case, so a started direct
/// unpack or a finished rename costs nothing per completed file.
#[cfg(unix)]
pub(crate) fn holds_direct_unpack_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb: &crate::queuesubsys_host::NzbSnap,
) -> bool {
    if nzb.direct_rename_status != crate::status::DirectRenameStatus::Running
        || nzb.direct_unpack_status != crate::status::DirectUnpackStatus::None
    {
        return false;
    }
    !names_need_no_rename_host(host, nzb.ptr)
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RsDirectRenameParDelta {
    pub apply_hash16k: i32,
    pub par_flag_changed: i32,
    pub par_size: i64,
    pub par_current_success_size: i64,
    pub par_current_failed_size: i64,
    pub par_failed_size: i64,
    pub remaining_par_count: i32,
    pub unpause_non_par: i32,
}

/// Evaluates `DirectRenamer::ArticleDownloaded` hash16k eligibility and par-flag transition deltas.
#[allow(clippy::too_many_arguments)]
pub fn eval_direct_rename_article(
    article_size: i32,
    article_count: usize,
    old_par_file: bool,
    new_par_file: bool,
    file_paused: bool,
    file_size: i64,
    file_success_size: i64,
    file_failed_size: i64,
    file_missed_size: i64,
    par_size: i64,
    par_current_success_size: i64,
    par_current_failed_size: i64,
    par_failed_size: i64,
    remaining_par_count: i32,
) -> RsDirectRenameParDelta {
    let apply_hash16k = if article_size >= 16 * 1024 || article_count == 1 {
        1
    } else {
        0
    };
    if old_par_file == new_par_file {
        return RsDirectRenameParDelta {
            apply_hash16k,
            par_flag_changed: 0,
            par_size,
            par_current_success_size,
            par_current_failed_size,
            par_failed_size,
            remaining_par_count,
            unpause_non_par: 0,
        };
    }

    let delta: i64 = if new_par_file { 1 } else { -1 };
    let count_delta: i32 = if new_par_file { 1 } else { -1 };
    let unpause_non_par = if !new_par_file && file_paused { 1 } else { 0 };

    RsDirectRenameParDelta {
        apply_hash16k,
        par_flag_changed: 1,
        par_size: par_size + file_size * delta,
        par_current_success_size: par_current_success_size + file_success_size * delta,
        par_current_failed_size: par_current_failed_size
            + file_failed_size * delta
            + file_missed_size * delta,
        par_failed_size: par_failed_size + file_missed_size * delta,
        remaining_par_count: remaining_par_count + count_delta,
        unpause_non_par,
    }
}

/// Resolves the old output path in `DirectRenamer::RenameFilesInProgress`.
pub fn resolve_old_output_path(
    curr_output_filename: &[u8],
    dest_dir: &[u8],
    sep: u8,
    filename: &[u8],
) -> Vec<u8> {
    if !curr_output_filename.is_empty() {
        return curr_output_filename.to_vec();
    }
    let mut out = Vec::with_capacity(dest_dir.len() + 1 + filename.len());
    out.extend_from_slice(dest_dir);
    out.push(sep);
    out.extend_from_slice(filename);
    out
}

#[cfg(unix)]
pub(crate) fn article_downloaded_host(
    coord: &crate::queuecoord::NzbgetRsQueueCoordinator,
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    dq_ptr: usize,
    file_ptr: FileRef,
    article_size: i32,
    ad_ptr: usize,
) {
    use crate::queuesubsys_host::*;

    let file = host.file_snap(file_ptr);
    let mut dbg = b"Applying analyzer data ".to_vec();
    dbg.extend_from_slice(&file.filename);
    dbg.extend_from_slice(b" for ");
    host.log(MK_DEBUG, &dbg);

    let Some((new_par_file, hash16k, par_set_id)) = host.ad_finish_analyzer(ad_ptr) else {
        return;
    };

    let nzb_ptr = file.nzb_ptr;
    let nzb = host.nzb_snap(nzb_ptr, false);

    let delta = eval_direct_rename_article(
        article_size,
        file.articles_len,
        file.par_file,
        new_par_file,
        file.paused,
        file.size,
        file.success_size,
        file.failed_size,
        file.missed_size,
        nzb.par_size,
        nzb.par_current_success_size,
        nzb.par_current_failed_size,
        nzb.par_failed_size,
        nzb.remaining_par_count,
    );

    if delta.apply_hash16k != 0 {
        host.file_set_str(file_ptr, FILE_STR_HASH16K, Some(&hash16k));
        let mut msg = b"file: ".to_vec();
        msg.extend_from_slice(&file.filename);
        msg.extend_from_slice(b"; article-hash16k: ");
        msg.extend_from_slice(&hash16k);
        host.log(MK_DEBUG, &msg);
    }

    let mut det_msg = b"Detected ".to_vec();
    det_msg.extend_from_slice(if new_par_file {
        b"par2-file "
    } else {
        b"non-par2-file "
    });
    det_msg.extend_from_slice(&file.filename);
    host.nzb_print_message(nzb_ptr, MK_DETAIL, &det_msg);

    if delta.par_flag_changed != 0 {
        let mut chg_msg = b"Changing par2-flag for ".to_vec();
        chg_msg.extend_from_slice(&file.filename);
        host.log(MK_DEBUG, &chg_msg);
        host.file_set_int(file_ptr, FILE_INT_PAR_FILE, i32::from(new_par_file));

        host.nzb_set_i64(nzb_ptr, NZB_I64_PAR_SIZE, delta.par_size);
        host.nzb_set_i64(
            nzb_ptr,
            NZB_I64_PAR_CUR_SUCCESS_SIZE,
            delta.par_current_success_size,
        );
        host.nzb_set_i64(
            nzb_ptr,
            NZB_I64_PAR_CUR_FAILED_SIZE,
            delta.par_current_failed_size,
        );
        host.nzb_set_i64(nzb_ptr, NZB_I64_PAR_FAILED_SIZE, delta.par_failed_size);
        host.nzb_set_int(
            nzb_ptr,
            NZB_INT_REMAINING_PAR_COUNT,
            delta.remaining_par_count,
        );

        if delta.unpause_non_par != 0 {
            let mut res_msg = b"Resuming non-par2-file ".to_vec();
            res_msg.extend_from_slice(&file.filename);
            host.nzb_print_message(nzb_ptr, MK_INFO, &res_msg);
            host.file_set_int(file_ptr, FILE_INT_PAUSED, 0);
        }

        host.nzb_set_int(nzb_ptr, NZB_INT_CHANGED, 1);
        host.dq_save_changed(dq_ptr);
    }

    if new_par_file {
        host.file_set_str(file_ptr, FILE_STR_PAR_SET_ID, Some(&par_set_id));
        let mut sid_msg = b"file: ".to_vec();
        sid_msg.extend_from_slice(&file.filename);
        sid_msg.extend_from_slice(b"; setid: ");
        sid_msg.extend_from_slice(&par_set_id);
        host.log(MK_DEBUG, &sid_msg);
    }

    check_state_host(coord, host, opts, dq_ptr, nzb_ptr);
}

#[cfg(unix)]
pub(crate) fn file_downloaded_host(
    coord: &crate::queuecoord::NzbgetRsQueueCoordinator,
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    dq_ptr: usize,
    file_ptr: FileRef,
) {
    let file = host.file_snap(file_ptr);
    if file.nzb_ptr.is_some() {
        check_state_host(coord, host, opts, dq_ptr, file.nzb_ptr);
    }
}

#[cfg(unix)]
fn check_state_host(
    coord: &crate::queuecoord::NzbgetRsQueueCoordinator,
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    dq_ptr: usize,
    nzb_ptr: NzbRef,
) {
    use crate::queuesubsys_host::*;

    if !opts.parcheck_enabled || nzb_ptr.is_none() {
        return;
    }

    let nzb = host.nzb_snap(nzb_ptr, false);
    if nzb.direct_rename_status > crate::status::DirectRenameStatus::Running {
        return;
    }

    // A file whose first article failed never gets a 16k hash (nor, for a par2
    // file, a set id). Waiting for it held the rename, and with it direct unpack,
    // for the whole download; such a file cannot be matched by hash anyway.
    let flen = host.nzb_file_len(nzb_ptr);
    let mut files = Vec::with_capacity(flen);
    for i in 0..flen {
        let f = host.file_snap(host.nzb_file_at(nzb_ptr, i));
        if f.hash16k.is_empty() || (f.par_file && f.par_set_id.is_empty()) {
            let first_failed = f.articles_len > 0 && host.article_at(f.ptr, 0).status == AI_FAILED;
            if !first_failed {
                return;
            }
            continue;
        }
        files.push(f);
    }

    // A completed file has every article settled: a missing hash or set id means
    // its first article failed.
    let completed: Vec<_> = host
        .nzb_completed_files(nzb_ptr)
        .into_iter()
        .filter(|cf| !cf.hash16k.is_empty() && !(cf.par_file && cf.par_set_id.is_empty()))
        .collect();

    let mut waiting_par = nzb.waiting_par;
    if !waiting_par {
        unpause_pars_host(host, nzb_ptr, &files, &completed);
        host.nzb_set_int(nzb_ptr, NZB_INT_WAITING_PAR, 1);
        host.nzb_set_int(nzb_ptr, NZB_INT_CHANGED, 1);
        host.dq_save_changed(dq_ptr);
        waiting_par = true;
    }

    if waiting_par && !nzb.loading_par {
        let flen_now = host.nzb_file_len(nzb_ptr);
        let mut any_extra = false;
        for i in 0..flen_now {
            if host.file_snap(host.nzb_file_at(nzb_ptr, i)).extra_priority {
                any_extra = true;
                break;
            }
        }
        if !any_extra {
            host.nzb_set_int(nzb_ptr, NZB_INT_LOADING_PAR, 1);
            start_par_loader_host(coord, host, opts, nzb_ptr);
        }
    }
}

#[cfg(unix)]
fn unpause_pars_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb_ptr: NzbRef,
    files: &[crate::queuesubsys_host::FileSnap],
    completed: &[crate::queuesubsys_host::CompletedFileSnap],
) {
    use crate::queuesubsys_host::*;

    struct ParCand {
        id: i32,
        set_id: Vec<u8>,
        completed: bool,
    }

    let mut par_files: Vec<ParCand> = Vec::new();
    for f in files {
        if f.par_file {
            par_files.push(ParCand {
                id: f.id,
                set_id: f.par_set_id.clone(),
                completed: false,
            });
        }
    }
    for cf in completed {
        if cf.par_file {
            par_files.push(ParCand {
                id: cf.id,
                set_id: cf.par_set_id.clone(),
                completed: true,
            });
        }
    }

    while !par_files.is_empty() {
        let set_id = par_files[0].set_id.clone();
        let mut best_idx: Option<usize> = None;
        let mut set_completed = false;

        let mut i = 0;
        while i < par_files.len() {
            if par_files[i].set_id.eq_ignore_ascii_case(&set_id) {
                set_completed |= par_files[i].completed;
                let pid = par_files[i].id;
                if let Some(fidx) = files.iter().position(|f| f.id == pid) {
                    if best_idx.is_none_or(|b| files[fidx].size < files[b].size) {
                        best_idx = Some(fidx);
                    }
                }
                par_files.remove(i);
            } else {
                i += 1;
            }
        }

        if let Some(b) = best_idx {
            if !set_completed {
                let bf = &files[b];
                let mut msg = b"Increasing priority for par2-file ".to_vec();
                msg.extend_from_slice(&bf.filename);
                // a held copy stays paused: its release resumes this file
                let held = crate::fleethold::resume_on_release_host(host, nzb_ptr, bf.id);
                if held {
                    msg.extend_from_slice(b" (held: it downloads when its fleet releases the copy)");
                }
                host.nzb_print_message(nzb_ptr, MK_INFO, &msg);
                if !held {
                    host.file_set_int(bf.ptr, FILE_INT_PAUSED, 0);
                }
                host.file_set_int(bf.ptr, FILE_INT_EXTRA_PRIORITY, 1);
            }
        }
    }
}

#[cfg(unix)]
fn start_par_loader_host(
    coord: &crate::queuecoord::NzbgetRsQueueCoordinator,
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    nzb_ptr: NzbRef,
) {
    use crate::queuesubsys_host::*;

    let nzb = host.nzb_snap(nzb_ptr, false);
    if nzb.skip_disk_write || opts.skip_write {
        return;
    }

    let mut msg = b"Directly checking renamed files for ".to_vec();
    msg.extend_from_slice(&nzb.name);
    host.nzb_print_message(nzb_ptr, MK_INFO, &msg);

    let completed = host.nzb_completed_files(nzb_ptr);
    let mut par_files = Vec::new();
    for cf in &completed {
        if cf.par_file {
            par_files.push(resolve_old_output_path(
                b"",
                &nzb.dest_dir,
                b'/',
                &cf.filename,
            ));
        }
    }

    coord.spawn_par_loader(host, nzb.id, par_files);
}

#[cfg(unix)]
pub(crate) fn run_par_loader(
    host: crate::queuesubsys_host::QueueSubsysHost,
    stopped: &std::sync::atomic::AtomicBool,
    nzb_id: i32,
    par_files: Vec<Vec<u8>>,
) {
    use crate::queuesubsys_host::*;

    host.log(MK_DEBUG, b"Started DirectParLoader");

    let mut par_hashes: Vec<(std::ffi::CString, std::ffi::CString)> = Vec::new();

    for par_file in &par_files {
        use std::os::unix::ffi::OsStrExt;
        let p = std::path::Path::new(std::ffi::OsStr::from_bytes(cstr::until_nul(par_file)));
        match crate::parrenamer::load_par_entries_from_file(p) {
            None => {
                let mut w = b"Could not load par2-file ".to_vec();
                w.extend_from_slice(par_file);
                host.log(MK_WARNING, &w);
            }
            Some(entries) => {
                host.with_locked_queue(|dq_ptr| {
                    let nzb_ptr = host.queue_find_by_id(dq_ptr, nzb_id);
                    if nzb_ptr.is_none() {
                        return;
                    }
                    let base = crate::queuecoord::base_file_name(par_file);
                    let mut info_msg = b"Loaded par2-file ".to_vec();
                    info_msg.extend_from_slice(base);
                    info_msg.extend_from_slice(b" for direct-rename");
                    host.nzb_print_message(nzb_ptr, MK_INFO, &info_msg);

                    for entry in entries {
                        if stopped.load(std::sync::atomic::Ordering::Acquire) {
                            break;
                        }
                        match entry {
                            crate::parrenamer::ParEntry::Damaged => {
                                let mut dmg = b"Damaged par2-file detected: ".to_vec();
                                dmg.extend_from_slice(base);
                                host.nzb_print_message(nzb_ptr, MK_WARNING, &dmg);
                                break;
                            }
                            crate::parrenamer::ParEntry::File { name, hash } => {
                                let n = cstr::until_nul(&name);
                                let h = cstr::until_nul(&hash);
                                let mut dbg = b"file: ".to_vec();
                                dbg.extend_from_slice(n);
                                dbg.extend_from_slice(b", hash-16k: ");
                                dbg.extend_from_slice(h);
                                host.log(MK_DEBUG, &dbg);
                                par_hashes.push((cstr::to_cstring(n), cstr::to_cstring(h)));
                            }
                        }
                    }
                });
            }
        }
    }

    rename_test_wait_held(&host, stopped, nzb_id);
    let mut pending = None;
    host.with_locked_queue(|dq_ptr| {
        let opts = host.opts();
        let nzb_ptr = host.queue_find_by_id(dq_ptr, nzb_id);
        if nzb_ptr.is_some() {
            let nzb = host.nzb_snap(nzb_ptr, false);
            if !nzb.skip_disk_write && !opts.skip_write {
                pending = rename_files_host(&host, &opts, dq_ptr, nzb_ptr, &par_hashes);
            }
        }
    });
    // Completed files live PAR was busy with: retried once its session is idle, outside
    // the queue lock, before direct rename counts as done (so direct unpack and
    // post-processing see the new names). The last round stops live PAR for any file it
    // still cannot follow, as a rename always did before live PAR could follow one.
    let mut round = 0;
    while let Some(mut pass) = pending.take() {
        if stopped.load(std::sync::atomic::Ordering::Acquire) {
            break;
        }
        round += 1;
        let last_resort = round >= DEFERRED_RENAME_ROUNDS;
        crate::parchecker::streaming_session_wait_idle(
            nzb_id,
            std::time::Duration::from_millis(DEFERRED_RENAME_IDLE_WAIT_MS),
            stopped,
        );
        if stopped.load(std::sync::atomic::Ordering::Acquire) {
            break;
        }
        host.with_locked_queue(|dq_ptr| {
            let opts = host.opts();
            let nzb_ptr = host.queue_find_by_id(dq_ptr, nzb_id);
            if nzb_ptr.is_none() {
                return;
            }
            pass.busy = false;
            pass.renamed += retry_deferred_renames_host(&host, nzb_ptr, &mut pass, last_resort);
            if pass.deferred.is_empty() || last_resort {
                finish_rename_host(&host, &opts, dq_ptr, nzb_ptr, pass.renamed, &pass.kept);
            } else {
                pending = Some(pass);
            }
        });
    }
}

/// Rounds of retrying completed files live PAR was busy with, and the idle wait (outside
/// the queue lock) before each.
const DEFERRED_RENAME_ROUNDS: u32 = 5;
const DEFERRED_RENAME_IDLE_WAIT_MS: u64 = 2000;

/// How a direct-rename of a completed file interacts with an active live PAR session.
#[cfg(unix)]
#[derive(Clone, Copy)]
enum FollowRename<'a> {
    Data {
        file_id: i32,
        new_name: &'a [u8],
    },
    Par {
        file_id: i32,
        old_name: &'a [u8],
        new_name: &'a [u8],
    },
}

/// A direct-rename pass's completed files live PAR could not follow yet.
#[cfg(unix)]
struct RenamePass {
    /// A follow already waited this round: the rest of it only tries, so the queue lock is
    /// held for at most one bounded wait.
    busy: bool,
    /// (queue file id, name when deferred, new name, par_file).
    deferred: Vec<(i32, Vec<u8>, Vec<u8>, bool)>,
    renamed: i32,
    kept: Vec<Vec<u8>>,
}

#[cfg(unix)]
impl RenamePass {
    fn follow_wait(&self) -> std::time::Duration {
        if self.busy {
            std::time::Duration::ZERO
        } else {
            std::time::Duration::from_millis(200)
        }
    }
}

#[cfg(unix)]
fn retry_deferred_renames_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb_ptr: NzbRef,
    pass: &mut RenamePass,
    last_resort: bool,
) -> i32 {
    let nzb = host.nzb_snap(nzb_ptr, false);
    let completed = host.nzb_completed_files(nzb_ptr);
    let mut renamed = 0;
    for (id, old_name, new_name, par_file) in std::mem::take(&mut pass.deferred) {
        // Gone, or renamed by something else meanwhile: nothing left to do for it.
        let Some((idx, cf)) = completed
            .iter()
            .enumerate()
            .find(|(_, cf)| cf.id == id && cf.filename == old_name)
        else {
            continue;
        };
        let old_output_filename = resolve_old_output_path(b"", &nzb.dest_dir, b'/', &cf.filename);
        let output_filename = resolve_old_output_path(b"", &nzb.dest_dir, b'/', &new_name);
        let follow = if par_file {
            FollowRename::Par {
                file_id: cf.id,
                old_name: &cf.filename,
                new_name: new_name.as_slice(),
            }
        } else {
            FollowRename::Data {
                file_id: cf.id,
                new_name: new_name.as_slice(),
            }
        };
        match rename_file_on_disk(
            host,
            nzb_ptr,
            &old_output_filename,
            &output_filename,
            Some(follow),
            pass.follow_wait(),
            last_resort,
        ) {
            RenameOutcome::Moved => {
                let orig = cf.origname.is_empty().then_some(cf.filename.as_slice());
                host.nzb_update_completed_file(nzb_ptr, idx, &new_name, orig);
                renamed += 1;
            }
            RenameOutcome::Failed => {}
            RenameOutcome::Busy => {
                pass.busy = true;
                pass.deferred.push((id, old_name, new_name, par_file));
            }
        }
    }
    renamed
}

/// Test hook (functional harness only): with `RUSTYGET_TEST_DIRECT_RENAME_WAIT_HELD_MS`
/// set, a direct rename that has read its par2 files waits (at most that long)
/// until its fleet holds the copy, then completes. This forces the order
/// "rename started, copy held, rename completes while held" that production
/// hit by timing alone. Unset (production) it costs one load.
#[cfg(unix)]
fn rename_test_wait_held(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    stopped: &std::sync::atomic::AtomicBool,
    nzb_id: i32,
) {
    static WAIT_MS: std::sync::LazyLock<u64> = std::sync::LazyLock::new(|| {
        std::env::var("RUSTYGET_TEST_DIRECT_RENAME_WAIT_HELD_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map_or(0, |ms| ms.min(120_000))
    });
    if *WAIT_MS == 0 {
        return;
    }
    let end = std::time::Instant::now() + std::time::Duration::from_millis(*WAIT_MS);
    let held = |host: &crate::queuesubsys_host::QueueSubsysHost| {
        host.with_locked_queue(|dq_ptr| {
            let ptr = host.queue_find_by_id(dq_ptr, nzb_id);
            ptr.is_some() && crate::fleethold::is_held(host, ptr)
        })
    };
    while !held(host) && std::time::Instant::now() < end && !stopped.load(std::sync::atomic::Ordering::Acquire) {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    host.with_locked_queue(|dq_ptr| {
        let ptr = host.queue_find_by_id(dq_ptr, nzb_id);
        if ptr.is_some() {
            let mut msg = b"Test hook RUSTYGET_TEST_DIRECT_RENAME_WAIT_HELD_MS: direct rename of ".to_vec();
            msg.extend_from_slice(&host.nzb_snap(ptr, false).name);
            msg.extend_from_slice(if crate::fleethold::is_held(host, ptr) {
                b" completes now, held=yes"
            } else {
                b" completes now, held=no"
            });
            host.nzb_print_message(ptr, crate::queuesubsys_host::MK_WARNING, &msg);
        }
    });
}

#[cfg(unix)]
fn rename_files_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    dq_ptr: usize,
    nzb_ptr: NzbRef,
    par_hashes: &[(std::ffi::CString, std::ffi::CString)],
) -> Option<RenamePass> {
    use crate::queuesubsys_host::*;

    let mut vol: i32 = 1;
    let need_pars = check_need_rename_pars_host(host, nzb_ptr);

    let mut pass = RenamePass { busy: false, deferred: Vec::new(), renamed: 0, kept: Vec::new() };
    pass.renamed = rename_files_in_progress_host(
        host, opts, nzb_ptr, par_hashes, need_pars, &mut vol, &mut pass.kept,
    );
    pass.renamed += rename_completed_files_host(
        host, opts, nzb_ptr, par_hashes, need_pars, &mut vol, &mut pass,
    );

    if !pass.deferred.is_empty() {
        let mut msg = format!(
            "Live PAR is busy with {} completed file(s); renaming them once it is free: ",
            pass.deferred.len()
        )
        .into_bytes();
        let names: Vec<&[u8]> = pass
            .deferred
            .iter()
            .map(|(_, old, _, _)| old.as_slice())
            .collect();
        msg.extend_from_slice(&names.join(&b", "[..]));
        host.nzb_print_message(nzb_ptr, MK_DETAIL, &msg);
        return Some(pass);
    }
    finish_rename_host(host, opts, dq_ptr, nzb_ptr, pass.renamed, &pass.kept);
    None
}

#[cfg(unix)]
fn finish_rename_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    dq_ptr: usize,
    nzb_ptr: NzbRef,
    renamed_count: i32,
    kept: &[Vec<u8>],
) {
    use crate::queuesubsys_host::*;

    let nzb = host.nzb_snap(nzb_ptr, false);
    if !kept.is_empty() {
        let mut msg = format!(
            "Direct rename leaves {} file(s) of the set direct unpack is extracting under their names for now: ",
            kept.len()
        )
        .into_bytes();
        msg.extend_from_slice(&kept.join(&b", "[..]));
        host.nzb_print_message(nzb_ptr, MK_INFO, &msg);
    }
    if renamed_count > 0 {
        let mut msg = b"Successfully renamed ".to_vec();
        msg.extend_from_slice(renamed_count.to_string().as_bytes());
        msg.extend_from_slice(b" file(s) for ");
        msg.extend_from_slice(&nzb.name);
        host.nzb_print_message(nzb_ptr, MK_INFO, &msg);
    } else {
        let mut msg = b"No renamed files found for ".to_vec();
        msg.extend_from_slice(&nzb.name);
        host.nzb_print_message(nzb_ptr, MK_INFO, &msg);
    }

    crate::queuecoord::direct_rename_completed_host(host, opts, dq_ptr, nzb_ptr);
}

#[cfg(unix)]
fn check_need_rename_pars_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb_ptr: NzbRef,
) -> bool {
    let mut owned: Vec<(std::ffi::CString, std::ffi::CString)> = Vec::new();
    let flen = host.nzb_file_len(nzb_ptr);
    for i in 0..flen {
        let f = host.file_snap(host.nzb_file_at(nzb_ptr, i));
        if f.par_file {
            owned.push((cstr::to_cstring(&f.filename), cstr::to_cstring(&f.par_set_id)));
        }
    }
    for cf in host.nzb_completed_files(nzb_ptr) {
        if cf.par_file {
            owned.push((cstr::to_cstring(&cf.filename), cstr::to_cstring(&cf.par_set_id)));
        }
    }
    let refs: Vec<(Option<&CStr>, &CStr)> = owned
        .iter()
        .map(|(n, s)| (Some(n.as_c_str()), s.as_c_str()))
        .collect();
    need_rename_pars(&refs)
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn resolve_new_name(
    filename: &[u8],
    par_file: bool,
    par_set_id: &[u8],
    hash16k: &[u8],
    dest_dir: &[u8],
    par_hashes: &[(std::ffi::CString, std::ffi::CString)],
    need_pars: bool,
    hard_linking: bool,
    vol: &mut i32,
) -> Vec<u8> {
    // A par2 file whose first article failed has no set id: an empty base name
    // would make it a nameless dotfile, so it keeps its name.
    let mut new_name = if par_file && need_pars && par_set_id.is_empty() {
        Vec::new()
    } else if par_file && need_pars {
        par_name_on_disk(filename, dest_dir, par_set_id, b'/', vol)
    } else if !par_file {
        let c_old = cstr::to_cstring(filename);
        let c_hash = cstr::to_cstring(hash16k);
        match regular_name(
            &c_old,
            &c_hash,
            par_hashes.iter().map(|(f, h)| (f.as_c_str(), h.as_c_str())),
        ) {
            Some(idx) => par_hashes[idx].0.as_bytes().to_vec(),
            None => Vec::new(),
        }
    } else {
        Vec::new()
    };
    if new_name.is_empty() && !par_file && hard_linking {
        new_name = filename.to_vec();
    }
    new_name
}

#[cfg(unix)]
fn try_create_hard_link_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb_ptr: NzbRef,
    file_ptr: FileRef,
    filename: &[u8],
    old_output_filename: &[u8],
    new_name: &[u8],
    phase_label: &[u8],
) {
    use crate::queuesubsys_host::*;

    if !crate::fsops::file_exists(old_output_filename, &crate::fsops::posix_stat) {
        let mut msg = b"Skipping hardlink for ".to_vec();
        msg.extend_from_slice(filename);
        msg.extend_from_slice(b": file not assembled yet");
        host.nzb_print_message(nzb_ptr, MK_DETAIL, &msg);
        return;
    }

    let nzb_final_dir = host.nzb_build_final_dir_name(nzb_ptr);
    let final_output_filename = resolve_old_output_path(b"", &nzb_final_dir, b'/', new_name);

    let mut info_msg = b"HardLinking ".to_vec();
    info_msg.extend_from_slice(phase_label);
    info_msg.extend_from_slice(b" file ");
    info_msg.extend_from_slice(filename);
    info_msg.extend_from_slice(b" to ");
    info_msg.extend_from_slice(new_name);
    host.nzb_print_message(nzb_ptr, MK_INFO, &info_msg);

    crate::postproc::direct_unpack_join_live_par_repair(host.nzb_snap(nzb_ptr, false).id);
    let c_old = cstr::to_cstring(old_output_filename);
    let c_final = cstr::to_cstring(&final_output_filename);
    let mut errmsg = Vec::new();
    // Under the download's target naming lock: never between a live repair rollback's
    // identity check and its unlink (`parlive::target_naming_lock`).
    let linked = crate::parlive::with_target_naming(host.nzb_snap(nzb_ptr, false).id, || {
        crate::fsops::create_hard_link(&c_old, &c_final, &crate::fsops::posix_stat, &mut errmsg)
    });
    if linked {
        if file_ptr.is_some() {
            host.file_set_str(
                file_ptr,
                FILE_STR_HARD_LINK_PATH,
                Some(&final_output_filename),
            );
            host.nzb_set_str(nzb_ptr, NZB_STR_HARD_LINK_PATH, &nzb_final_dir);
        }
    } else {
        let mut err = b"Could not create hardlink ".to_vec();
        err.extend_from_slice(filename);
        err.extend_from_slice(b" to ");
        err.extend_from_slice(new_name);
        err.extend_from_slice(b": ");
        err.extend_from_slice(&errmsg);
        host.nzb_print_message(nzb_ptr, MK_ERROR, &err);
    }
}

/// Direct unpack started while direct rename ran (the names were final,
/// [`names_need_no_rename`]) and is extracting the set by its names now: a file of it keeps
/// its name ([`rename_races_unpack`]), noted in `kept` for one summary line. Post-processing's
/// par-rename renames it after the extraction; the extracted archives follow their new names.
fn keeps_name_for_unpack(
    unpack_status: crate::status::DirectUnpackStatus,
    nzb_id: i32,
    filename: &[u8],
    new_name: &[u8],
    kept: &mut Vec<Vec<u8>>,
) -> bool {
    if !rename_races_unpack(unpack_status, nzb_id, filename, new_name) {
        return false;
    }
    kept.push(filename.to_vec());
    true
}

#[cfg(unix)]
fn rename_files_in_progress_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    nzb_ptr: NzbRef,
    par_hashes: &[(std::ffi::CString, std::ffi::CString)],
    need_pars: bool,
    vol: &mut i32,
    kept: &mut Vec<Vec<u8>>,
) -> i32 {
    use crate::queuesubsys_host::*;

    let mut renamed = 0;
    let nzb = host.nzb_snap(nzb_ptr, false);
    let flen = host.nzb_file_len(nzb_ptr);

    for i in 0..flen {
        let file_ptr = host.nzb_file_at(nzb_ptr, i);
        let f = host.file_snap(file_ptr);
        let new_name = resolve_new_name(
            &f.filename,
            f.par_file,
            &f.par_set_id,
            &f.hash16k,
            &nzb.dest_dir,
            par_hashes,
            need_pars,
            opts.hard_linking,
            vol,
        );
        if new_name.is_empty() {
            continue;
        }
        if keeps_name_for_unpack(nzb.direct_unpack_status, nzb.id, &f.filename, &new_name, kept) {
            continue;
        }

        let old_output_filename =
            resolve_old_output_path(&f.output_filename, &nzb.dest_dir, b'/', &f.filename);

        let mut msg = b"Renaming in-progress file ".to_vec();
        msg.extend_from_slice(&f.filename);
        msg.extend_from_slice(b" to ");
        msg.extend_from_slice(&new_name);
        host.nzb_print_message(nzb_ptr, MK_INFO, &msg);

        if opts.hard_linking
            && !crate::util::match_file_ext_locale(&new_name, &opts.hard_linking_ignore_ext, b",")
        {
            try_create_hard_link_host(
                host,
                nzb_ptr,
                file_ptr,
                &f.filename,
                &old_output_filename,
                &new_name,
                b"in-progress",
            );
        }

        if f.origname.is_empty() {
            host.file_set_str(file_ptr, FILE_STR_ORIGNAME, Some(&f.filename));
        }
        host.file_set_str(file_ptr, FILE_STR_FILENAME, Some(&new_name));
        host.file_set_int(file_ptr, FILE_INT_FILENAME_CONFIRMED, 1);
        renamed += 1;
    }

    renamed
}

#[cfg(unix)]
fn rename_completed_files_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    nzb_ptr: NzbRef,
    par_hashes: &[(std::ffi::CString, std::ffi::CString)],
    need_pars: bool,
    vol: &mut i32,
    pass: &mut RenamePass,
) -> i32 {
    use crate::queuesubsys_host::*;

    let mut renamed = 0;
    let nzb = host.nzb_snap(nzb_ptr, false);
    let completed = host.nzb_completed_files(nzb_ptr);

    for (idx, cf) in completed.iter().enumerate() {
        let new_name = resolve_new_name(
            &cf.filename,
            cf.par_file,
            &cf.par_set_id,
            &cf.hash16k,
            &nzb.dest_dir,
            par_hashes,
            need_pars,
            opts.hard_linking,
            vol,
        );
        if new_name.is_empty() {
            continue;
        }
        if keeps_name_for_unpack(nzb.direct_unpack_status, nzb.id, &cf.filename, &new_name, &mut pass.kept) {
            continue;
        }

        let old_output_filename = resolve_old_output_path(b"", &nzb.dest_dir, b'/', &cf.filename);
        let output_filename = resolve_old_output_path(b"", &nzb.dest_dir, b'/', &new_name);

        let mut msg = b"Renaming completed file ".to_vec();
        msg.extend_from_slice(&cf.filename);
        msg.extend_from_slice(b" to ");
        msg.extend_from_slice(&new_name);
        host.nzb_print_message(nzb_ptr, MK_INFO, &msg);

        if !opts.inter_dir.is_empty()
            && opts.hard_linking
            && !crate::util::match_file_ext_locale(&new_name, &opts.hard_linking_ignore_ext, b",")
        {
            try_create_hard_link_host(
                host,
                nzb_ptr,
                FileRef::NONE,
                &cf.filename,
                &old_output_filename,
                &new_name,
                b"completed",
            );
        }

        // Both data files and `.par2` files keep live PAR running across in-folder renames:
        // data files follow via `streaming_session_follow_rename`, `.par2` files via
        // `streaming_session_follow_par_rename` (updating `par_name`), or, while the session is
        // busy, the file is retried once it is idle. A move into another folder, overwriting an
        // existing file, or a `.par2` with turned-away recovery slices still stops live PAR first.
        let follow = if cf.par_file {
            FollowRename::Par {
                file_id: cf.id,
                old_name: &cf.filename,
                new_name: new_name.as_slice(),
            }
        } else {
            FollowRename::Data {
                file_id: cf.id,
                new_name: new_name.as_slice(),
            }
        };
        match rename_file_on_disk(
            host,
            nzb_ptr,
            &old_output_filename,
            &output_filename,
            Some(follow),
            pass.follow_wait(),
            false,
        ) {
            RenameOutcome::Moved => {
                let orig = if cf.origname.is_empty() {
                    Some(cf.filename.as_slice())
                } else {
                    None
                };
                host.nzb_update_completed_file(nzb_ptr, idx, &new_name, orig);
                renamed += 1;
            }
            RenameOutcome::Failed => {}
            RenameOutcome::Busy => {
                pass.busy = true;
                pass.deferred
                    .push((cf.id, cf.filename.clone(), new_name.clone(), cf.par_file));
            }
        }
    }

    renamed
}

#[cfg(unix)]
enum RenameOutcome {
    Moved,
    Failed,
    /// Live PAR could not follow yet; nothing changed.
    Busy,
}

/// `wait` bounds how long a follow waits for a live PAR session operation; with
/// `last_resort`, a follow that still cannot happen stops live PAR and renames.
#[cfg(unix)]
fn rename_file_on_disk(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb_ptr: NzbRef,
    old_full: &[u8],
    new_full: &[u8],
    follow: Option<FollowRename<'_>>,
    wait: std::time::Duration,
    last_resort: bool,
) -> RenameOutcome {
    use crate::queuesubsys_host::*;

    let nzb_id = host.nzb_snap(nzb_ptr, false).id;
    let (old_path, old_name) = crate::paths::split_path_and_filename(old_full);
    let (new_path, new_name) = crate::paths::split_path_and_filename(new_full);
    // Live PAR follows a file renamed in place (same folder, nothing under the new name).
    // Any other path change invalidates the old accumulator before any filesystem mutation.
    let follow = follow.filter(|_| old_path == new_path);
    if follow.is_none() {
        crate::postproc::direct_unpack_join_live_par_repair(nzb_id);
    }

    if old_path != new_path {
        let mut errmsg = Vec::new();
        if !crate::fsops::force_directories(new_path, &mut errmsg, &crate::fsops::posix_stat) {
            let mut msg = b"Failed to rename file ".to_vec();
            msg.extend_from_slice(old_name);
            msg.extend_from_slice(b" to ");
            msg.extend_from_slice(new_name);
            msg.extend_from_slice(b". Could not create the target directory \"");
            msg.extend_from_slice(new_path);
            msg.extend_from_slice(b"\"");
            host.nzb_print_message(nzb_ptr, MK_ERROR, &msg);
            return RenameOutcome::Failed;
        }
    }

    let c_old = cstr::to_cstring(old_full);
    let c_new = cstr::to_cstring(new_full);
    // Under the download's target naming lock (see `parlive::target_naming_lock`).
    let rename = || {
        let moved = crate::fsops::move_file(&c_old, &c_new);
        (moved, std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    };
    // `Some(None)`: live PAR cannot follow right now (a repair holds its targets, or a
    // session operation stayed busy): nothing changes, and the caller retries the file
    // once the session is idle, rather than live PAR being stopped for a name.
    let followed = follow.and_then(|spec| {
        crate::parlive::with_target_naming(nzb_id, || {
            // Something already under the new name (a file live repair created for a
            // target it did not know was this one): the move would replace it, so live
            // PAR stops first, as for any destructive change. (On a case-insensitive file
            // system a rename that only changes letter case finds the file itself here:
            // it stops live PAR too, safely.)
            if std::fs::symlink_metadata(crate::fsops::path(new_full)).is_ok() {
                return None;
            }
            match spec {
                FollowRename::Data { file_id, new_name } => Some(
                    crate::parchecker::streaming_session_follow_rename(
                        nzb_id,
                        file_id,
                        new_name,
                        crate::fsops::path(new_full),
                        wait,
                        rename,
                    ),
                ),
                FollowRename::Par {
                    file_id,
                    old_name,
                    new_name,
                } => {
                    match crate::parchecker::streaming_session_follow_par_rename(
                        nzb_id,
                        file_id,
                        old_name,
                        new_name,
                        crate::fsops::path(new_full),
                        wait,
                        rename,
                    ) {
                        crate::parchecker::FollowParRename::Done(result) => Some(Some(result)),
                        crate::parchecker::FollowParRename::Busy => Some(None),
                        crate::parchecker::FollowParRename::CannotFollow => None,
                    }
                }
            }
        })
    });
    let (moved, move_errno) = match followed {
        Some(Some(result)) => result,
        Some(None) if !last_resort => return RenameOutcome::Busy,
        _ => {
            if follow.is_some() {
                crate::postproc::direct_unpack_join_live_par_repair(nzb_id);
            }
            crate::parlive::with_target_naming(nzb_id, rename)
        }
    };
    if !moved {
        let errno = move_errno;
        let sys_err = crate::fsops::error_message(errno);
        let mut msg = b"Failed to rename file ".to_vec();
        msg.extend_from_slice(old_name);
        msg.extend_from_slice(b" to ");
        msg.extend_from_slice(new_name);
        msg.extend_from_slice(b": ");
        msg.extend_from_slice(&sys_err);
        host.nzb_print_message(nzb_ptr, MK_ERROR, &msg);
        return RenameOutcome::Failed;
    }

    RenameOutcome::Moved
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn par_file_without_set_id_keeps_its_name() {
        let mut vol = 1;
        let name = resolve_new_name(
            b"q8w7.vol07+08.par2",
            true,
            b"",
            b"",
            b"/nonexistent-dest",
            &[],
            true,
            false,
            &mut vol,
        );
        assert!(name.is_empty());
        assert_eq!(vol, 1);
    }

    #[test]
    fn regular_name_takes_the_first_matching_hash() {
        let hashes = [(c"a.mkv", c"H1"), (c"b.mkv", c"H2"), (c"c.mkv", c"H2")];
        let find = |old: &CStr, hash: &CStr| regular_name(old, hash, hashes.iter().copied());
        assert_eq!(find(c"x.bin", c"H2"), Some(1));
        assert_eq!(find(c"B.MKV", c"H2"), None);
        assert_eq!(find(c"x.bin", c""), None);
        assert_eq!(find(c"x.bin", c"H3"), None);
    }

    #[test]
    fn par_name_reuses_the_suffix_or_counts_volumes() {
        let mut taken = vec![b"/d/S.vol01+02.par2".to_vec()];
        let mut vol = 1;
        let mut exists = |p: &[u8]| taken.iter().any(|t| t == p);
        assert_eq!(
            par_name(b"x.vol01+02.PaR2", b"/d", b"T", b'/', &mut vol, &mut exists),
            b"T.vol01+02.PaR2"
        );
        assert_eq!(vol, 1);
        assert_eq!(
            par_name(b"x.vol01+02.par2", b"/d", b"S", b'/', &mut vol, &mut exists),
            b"S.vol001+01.PAR2"
        );
        assert_eq!(vol, 2);
        taken.push(b"/d/S.vol002+01.PAR2".to_vec());
        let mut exists = |p: &[u8]| taken.iter().any(|t| t == p);
        assert_eq!(
            par_name(b"x.par2", b"/d", b"S", b'/', &mut vol, &mut exists),
            b"S.vol003+01.PAR2"
        );
        assert_eq!(vol, 4);
        assert_eq!(
            par_name(b"a.vol.b.vol1.par2", b"", b"S", b'/', &mut vol, &mut |_| {
                false
            }),
            b"S.vol.b.vol1.par2"
        );
        assert_eq!(
            par_name(b"a.vol1.par2.x", b"", b"S", b'/', &mut vol, &mut |_| false),
            b"S.vol004+01.PAR2"
        );
        let mut vol = -5;
        assert_eq!(
            par_name(b"", b"", b"S", b'/', &mut vol, &mut |_| false),
            b"S.vol0-5+01.PAR2"
        );
        let mut vol = 1234;
        assert_eq!(
            par_name(b"", b"", b"S", b'/', &mut vol, &mut |_| false),
            b"S.vol1234+01.PAR2"
        );
        let mut vol = i32::MAX;
        par_name(b"", b"", b"S", b'/', &mut vol, &mut |_| false);
        assert_eq!(vol, i32::MIN);
    }

    /// Soak r0073p: a plainly named RAR5 set with its par2 files needs no rename, so direct
    /// unpack does not wait for direct rename; obfuscated, partial or mixed names still do.
    #[test]
    fn plainly_named_sets_need_no_rename() {
        use super::names_need_no_rename as plain;
        let set = |n: usize| -> Vec<String> {
            (1..=n).map(|i| format!("Show.part{i:02}.rar")).collect()
        };
        let mut names = set(17);
        names.push("Show.par2".into());
        names.push("Show.vol0+3.par2".into());
        names.push("Show.nfo".into());
        names.push("Show.sfv".into());
        assert!(plain(&names));
        assert!(plain(&["Show.rar", "Show.r00", "Show.r01", "Show.par2"]));
        assert!(plain(&["Show.7z.001", "Show.7z.002", "Show.par2"]));
        assert!(plain(&["Show.rar"]));
        // a volume missing by name (it may be an obfuscated file direct rename names)
        assert!(!plain(&["Show.part01.rar", "Show.part03.rar", "a8f7d6e5"]));
        assert!(!plain(&["Show.part01.rar", "Show.part03.rar"]));
        // obfuscated names, a second set, nothing to extract
        assert!(!plain(&["a8f7d6e5", "b9e8c7d6", "x.par2"]));
        assert!(!plain(&["a.part01.rar", "a.part02.rar", "b.part01.rar", "b.part02.rar"]));
        assert!(!plain(&["Show.par2", "Show.nfo"]));
        assert!(!plain(&["Show.part01.rar", "Show.part02.rar", "Show.mkv"]));
        // old-style RAR names with a middle volume missing by name
        assert!(plain(&["Show.rar", "Show.r00", "Show.r01", "Show.r02"]));
        assert!(!plain(&["Show.rar", "Show.r00", "Show.r02"]));
        // a 7z split with a gap, and without
        assert!(!plain(&["Show.7z.001", "Show.7z.003"]));
        assert!(plain(&["Show.7z.001", "Show.7z.002", "Show.7z.003"]));
        // an Info-ZIP split (.z01 .. and the .zip that ends it)
        assert!(plain(&["Show.z01", "Show.z02", "Show.zip", "Show.par2"]));
        assert!(!plain(&["Show.z01", "Show.z03", "Show.zip"]));
        // a split file
        assert!(plain(&["movie.mkv.001", "movie.mkv.002", "movie.par2"]));
        assert!(!plain(&["movie.mkv.001", "movie.mkv.003"]));
        // mixed case
        assert!(plain(&["Show.PART01.rar", "show.part02.RAR", "SHOW.PAR2"]));
        // side files a release carries
        assert!(plain(&["Show.part01.rar", "Show.part02.rar", "readme.txt", "setup.exe", "cover.jpg"]));
        // in a folder of the download
        assert!(plain(&["sub/Show.part01.rar", "sub/Show.part02.rar"]));
    }

    #[test]
    fn a_rename_never_changes_the_set_direct_unpack_reads() {
        use super::keeps_posted_name as keeps;
        use crate::status::DirectUnpackStatus as Du;
        let set: Vec<Vec<u8>> = (1..=3).map(|i| format!("Show.part{i:02}.rar").into_bytes()).collect();
        let posted = Some(set.as_slice());
        // a volume of the set direct unpack started on keeps its posted name
        assert!(keeps(Du::Running, posted, b"Show.part01.rar", b"Show.S01E01.part01.rar"));
        assert!(keeps(Du::Running, posted, b"Show.part02.rar", b"x9.part02.rar"), "an article's name");
        assert!(keeps(Du::Running, posted, b"sub/Show.part03.rar", b"x.rar"));
        assert!(!keeps(Du::Running, posted, b"Show.part01.rar", b"show.PART01.rar"), "case only");
        // not a volume of that set: an obfuscated file takes its name, into the set or not
        assert!(!keeps(Du::Running, posted, b"a8f7d6e5", b"Show.part02.rar"));
        assert!(!keeps(Du::Running, posted, b"a.par2", b"Show.vol0+1.par2"));
        // a direct unpack that did not start on the posted names keeps nothing (DirectRename=no,
        // or a direct rename that had finished): obfuscated subjects, plain names in the articles
        assert!(!keeps(Du::Running, None, b"a8f7d6e5", b"Show.part02.rar"));
        assert!(!keeps(Du::Running, None, b"Show.part01.rar", b"Other.part01.rar"));
        // over: the extracted archives follow the new names (qnzb::rename_completed_file)
        assert!(!keeps(Du::Success, posted, b"Show.part01.rar", b"Other.part01.rar"));
        assert!(!keeps(Du::Failure, posted, b"Show.part01.rar", b"Other.part01.rar"));
        assert!(!keeps(Du::None, posted, b"Show.part01.rar", b"Other.part01.rar"));
    }

    #[test]
    fn need_rename_pars_checks_extensions_and_sets() {
        let need = |pars: &[(Option<&CStr>, &CStr)]| need_rename_pars(pars);
        assert!(!need(&[]));
        assert!(!need(&[
            (Some(c"a.PAR2"), c"S"),
            (Some(c"A.vol1+2.par2"), c"S"),
            (Some(c"b.par2"), c"T")
        ]));
        assert!(need(&[
            (Some(c"a.par2"), c"S"),
            (Some(c"b.vol1+2.par2"), c"S")
        ]));
        assert!(need(&[(Some(c"a.par"), c"S")]));
        assert!(need(&[(None, c"S")]));
        assert!(need(&[(Some(c"a.par2"), c"S"), (None, c"S")]));
        assert!(need(&[(Some(c".par2"), c"S"), (Some(c".par2"), c"S")]));
        assert!(!need(&[(Some(c".par2"), c"S"), (Some(c".par2"), c"T")]));
    }

    #[test]
    fn names_need_no_eager_probe_requires_clean_archive_and_standard_par2() {
        use super::names_need_no_eager_probe as skip;
        let mut names: Vec<String> = (1..=5).map(|i| format!("Show.part{i:03}.rar")).collect();
        names.push("Show.par2".into());
        names.push("Show.vol00+01.par2".into());
        names.push("Show.vol01+02.par2".into());
        names.push("Show.nfo".into());
        assert!(skip(&names));
        // Clean archive set without par2 files needs no eager probe either.
        assert!(skip(&["Show.part01.rar", "Show.part02.rar"]));
        // Non-standard recovery volume naming (blocks == -1) still needs eager probing for Live PAR.
        assert!(!skip(&[
            "Show.part01.rar",
            "Show.part02.rar",
            "Show.par2",
            "Show.vol-02.par2"
        ]));
        // Mismatched par2 collection stems still need eager probing.
        assert!(!skip(&[
            "Show.part01.rar",
            "Show.part02.rar",
            "Show.par2",
            "Other.vol00+01.par2"
        ]));
        // Recovery par2 without an index par2 still needs probing.
        assert!(!skip(&[
            "Show.part01.rar",
            "Show.part02.rar",
            "Show.vol00+01.par2"
        ]));
        // Non-archive or obfuscated files always keep eager probing.
        assert!(!skip(&["Probe.part0.bin", "Probe.par2", "Probe.vol00+01.par2"]));
        assert!(!skip(&["a8f7d6e5", "b9e8c7d6", "Show.par2"]));
    }
}
