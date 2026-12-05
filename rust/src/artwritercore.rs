//! Rust domain logic for `ArticleWriter`, `ArticleCache`, and `MemoryMonitor`
//! (`daemon/nntp/ArticleWriter.cpp`).

use crate::cstr;

/// Formats `<tmp_dir><sep><file_id>.<part_num:03>` as in `ArticleWriter::BuildOutputFilename`.
pub fn article_writer_format_result_filename(
    tmp_dir: &[u8],
    sep: u8,
    file_id: i32,
    part_num: i32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(tmp_dir.len() + 20);
    out.extend_from_slice(tmp_dir);
    out.push(sep);
    out.extend_from_slice(format!("{file_id}.{part_num:03}").as_bytes());
    out
}

/// Formats `<dest_dir><sep><file_id>.out.tmp` as in `ArticleWriter::BuildOutputFilename`.
pub fn article_writer_format_direct_out_tmp(dest_dir: &[u8], sep: u8, file_id: i32) -> Vec<u8> {
    let mut out = Vec::with_capacity(dest_dir.len() + 24);
    out.extend_from_slice(dest_dir);
    out.push(sep);
    out.extend_from_slice(format!("{file_id}.out.tmp").as_bytes());
    out
}

/// Matches `!strncmp(nzbDestDir.data(), m_outputFilename.c_str(), len) && (m_outputFilename[len] == PATH_SEPARATOR || m_outputFilename[len] == ALT_PATH_SEPARATOR)`
/// in `ArticleWriter::CleanupOldData`.
pub fn article_writer_is_within_dest_dir(
    nzb_dest_dir: &[u8],
    output_filename: &[u8],
    sep1: u8,
    sep2: u8,
) -> bool {
    let len = nzb_dest_dir.len();
    if output_filename.len() <= len {
        return false;
    }
    output_filename.starts_with(nzb_dest_dir)
        && (output_filename[len] == sep1 || output_filename[len] == sep2)
}

/// Classifies completion message kind in `ArticleWriter::ReportCompletionStatus`:
/// - `1`: `total_articles == success_articles` ("Successfully downloaded ...")
/// - `2`: `missed_articles + failed_articles > 0` ("%i of %i article downloads failed ...")
/// - `0`: partial ("Partially downloaded ...")
pub fn article_writer_classify_completion_status(
    total_articles: i32,
    success_articles: i32,
    missed_articles: i32,
    failed_articles: i32,
) -> i32 {
    if total_articles == success_articles {
        1
    } else if missed_articles.saturating_add(failed_articles) > 0 {
        2
    } else {
        0
    }
}

/// Advances the article write pointer (when not in raw mode) and checks whether the article boundary was exceeded.
#[inline]
pub fn article_writer_advance_and_check_range(
    raw_article: bool,
    cur_ptr: i32,
    len: i32,
    article_size: i32,
) -> (i32, bool) {
    let new_ptr = if !raw_article {
        cur_ptr.wrapping_add(len)
    } else {
        cur_ptr
    };
    (new_ptr, new_ptr > article_size)
}

/// Resolves `(new_output_initialized, direct_write)` in `ArticleWriter::CompleteFileParts`.
#[inline]
pub fn article_writer_resolve_direct_write_ready(
    direct_write_opt: bool,
    force_direct_write: bool,
    output_initialized: bool,
    has_own_out: bool,
    has_force_dest: bool,
) -> (bool, bool) {
    let want_direct = direct_write_opt || force_direct_write;
    let new_init = if want_direct
        && !output_initialized
        && (has_own_out || (force_direct_write && has_force_dest))
    {
        true
    } else {
        output_initialized
    };
    (new_init, want_direct && new_init)
}

/// Classifies the output file setup scenario in `ArticleWriter::SetupOutputFile`:
/// `1` = standard assembly (`.tmp`), `2` = direct write (`omReadWrite`), `3` = raw mode (create dir), `0` = none.
pub fn article_writer_classify_setup_output_scenario(raw_article: bool, direct_write: bool) -> i32 {
    if !raw_article && !direct_write {
        1
    } else if direct_write {
        2
    } else if raw_article {
        3
    } else {
        0
    }
}

/// Matches `fileInfo->GetCachedArticles() > 0 && (fileInfo->GetActiveDownloads() == 0 || flushEverything) && (!fileInfo->GetNzbInfo()->GetSkipDiskWrite() || flushEverything)`
/// in `ArticleCache::CheckFlush`.
pub fn article_cache_can_flush_file(
    cached_articles: i32,
    active_downloads: i32,
    skip_disk_write: bool,
    flush_everything: bool,
) -> bool {
    cached_articles > 0
        && (active_downloads == 0 || flush_everything)
        && (!skip_disk_write || flush_everything)
}

/// Evaluates whether `ArticleCache::Alloc` can allocate `size` bytes within `effective_limit` and whether the cache was previously empty.
#[inline]
pub fn article_cache_can_alloc(
    effective_limit: usize,
    allocated: usize,
    size: usize,
) -> (bool, bool) {
    let can_alloc = effective_limit > 0
        && allocated
            .checked_add(size)
            .is_some_and(|sum| sum <= effective_limit);
    (can_alloc, allocated == 0)
}

/// Formats `"<dest_dir><sep><filename>"` for `ArticleWriter`.
pub fn article_writer_format_dest_file_path(dest_dir: &[u8], sep: u8, filename: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(dest_dir.len() + 1 + filename.len());
    out.extend_from_slice(dest_dir);
    out.push(sep);
    out.extend_from_slice(filename);
    out
}

/// Formats `"<base_path>.tmp"` for `ArticleWriter`.
pub fn article_writer_format_tmp_path(base_path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(base_path.len() + 4);
    out.extend_from_slice(base_path);
    out.extend_from_slice(b".tmp");
    out
}

/// Evaluates whether `ArticleWriter::SetupOutputFile` should use `targetPath` directly instead of `MakeUniqueFilename`.
pub fn article_writer_use_target_path_directly(
    force_direct_write: bool,
    direct_write: bool,
    output_filename_empty: bool,
    same_filename: bool,
) -> bool {
    force_direct_write || (direct_write && !output_filename_empty && same_filename)
}

/// Formats `ArticleDownloader::Run` `m_connectionName` (`"%s (%s)"`, `server_name`, `host`).
pub fn article_dl_format_connection_name(server_name: &[u8], host: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(server_name.len() + host.len() + 3);
    out.extend_from_slice(server_name);
    out.extend_from_slice(b" (");
    out.extend_from_slice(host);
    out.push(b')');
    out
}

/// Formats `ArticleDownloader::Download` NNTP `ARTICLE` / `BODY` command line.
pub fn article_dl_format_fetch_command(raw_article: bool, message_id: &[u8]) -> Vec<u8> {
    let verb: &[u8] = if raw_article { b"ARTICLE " } else { b"BODY " };
    let mut out = Vec::with_capacity(verb.len() + message_id.len() + 2);
    out.extend_from_slice(verb);
    out.extend_from_slice(message_id);
    out.extend_from_slice(b"\r\n");
    out
}

/// Formats `fullInfoPath` / `infoName` (`"%s%c%s"`, `nzb_name`, `sep`, `filename`) in `ArticleWriter` / `ArticleCache`.
pub fn article_writer_format_info_path(nzb_name: &[u8], sep: u8, filename: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nzb_name.len() + 1 + filename.len());
    out.extend_from_slice(nzb_name);
    out.push(sep);
    out.extend_from_slice(filename);
    out
}

/// Computes the parent directory prefix length of `final_path` when `filename` contains `sep` in `ArticleWriter::SetupOutputFile`.
pub fn article_writer_parent_dir_len(filename: &[u8], final_path: &[u8], sep: u8) -> Option<usize> {
    if !filename.contains(&sep) {
        return None;
    }
    Some(
        final_path
            .iter()
            .rposition(|&b| b == sep)
            .unwrap_or(final_path.len()),
    )
}

/// Formats the raw article destination path (`"%s%c%03i"`) in `ArticleWriter::ProcessArticles`.
pub fn article_writer_format_raw_part_dest(
    final_output_path: &[u8],
    sep: u8,
    part_number: i32,
) -> Vec<u8> {
    let part_str = format!("{part_number:03}");
    let mut out = Vec::with_capacity(final_output_path.len() + 1 + part_str.len());
    out.extend_from_slice(final_output_path);
    out.push(sep);
    out.extend_from_slice(part_str.as_bytes());
    out
}

/// Steps the cumulative file CRC in `ArticleWriter::ProcessArticles` for yEnc articles.
/// Returns `(next_crc, next_first_article)` where `next_first_article` is always `false`.
pub fn article_writer_step_file_crc(
    first_article: bool,
    current_crc: u32,
    article_crc: u32,
    segment_size: i32,
) -> (u32, bool) {
    let next_crc = if first_article {
        article_crc
    } else {
        crate::crc::combine(current_crc, article_crc, segment_size as u32)
    };
    (next_crc, false)
}

/// Selects the direct-write output path mode in `ArticleWriter::BuildOutputFilename`:
/// `0` = not direct write, `1` = reuse existing `outputFilename`, `2` = use `destPath`, `3` = format `<id>.out.tmp`.
pub fn article_writer_select_direct_output_mode(
    direct_write: bool,
    force_direct_write: bool,
    has_existing_output: bool,
    output_initialized: bool,
    dest_exists: bool,
) -> i32 {
    if !direct_write && !force_direct_write {
        0
    } else if has_existing_output {
        1
    } else if force_direct_write && output_initialized && dest_exists {
        2
    } else {
        3
    }
}

/// Returns true when `ArticleWriter::SetupOutputFile` in direct-write mode should fall back to opening `finalPath`.
pub fn article_writer_should_fallback_open_to_final_path(
    open_exists: bool,
    final_exists: bool,
) -> bool {
    !open_exists && final_exists
}

/// Returns true when an article has a staged duplicate temp file to delete in `ArticleWriter::CleanupOldData`.
pub fn article_writer_is_staged_dupe_article_file(
    dupe_fallback_round: i32,
    has_result_filename: bool,
) -> bool {
    dupe_fallback_round > 0 && has_result_filename
}

/// Classifies the final output file cleanup action in `ArticleWriter::CleanupOldData` (direct-write branch):
/// `1` = move `m_outputFilename` to `finalOutputPath`, `2` = delete `m_outputFilename`, `0` = no-op.
pub fn article_writer_classify_direct_final_cleanup(
    final_empty: bool,
    same_filename: bool,
    output_exists: bool,
) -> i32 {
    if !final_empty {
        if !same_filename {
            1
        } else {
            0
        }
    } else if output_exists {
        2
    } else {
        0
    }
}

/// Output filenames computed by `ArticleWriter::BuildOutputFilename`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArticleWriterBuiltFilenames {
    pub result_filename: Vec<u8>,
    pub temp_filename: Vec<u8>,
    pub output_filename: Option<Vec<u8>>,
    pub update_file_info_output_filename: bool,
}

/// Computes `result_filename`, `temp_filename`, and (when `direct_write || force_direct_write`)
/// `output_filename` and `update_file_info_output_filename` for `ArticleWriter::BuildOutputFilename`.
#[allow(clippy::too_many_arguments)]
pub fn article_writer_build_output_filenames(
    tmp_dir: &[u8],
    dest_dir: &[u8],
    sep: u8,
    file_id: i32,
    part_num: i32,
    direct_write: bool,
    force_direct_write: bool,
    existing_output_filename: &[u8],
    output_initialized: bool,
    file_filename: &[u8],
    file_exists: impl FnOnce(&[u8]) -> bool,
) -> Option<ArticleWriterBuiltFilenames> {
    if tmp_dir.is_empty() || dest_dir.is_empty() {
        return None;
    }
    let result_filename = article_writer_format_result_filename(tmp_dir, sep, file_id, part_num);
    let temp_filename = article_writer_format_tmp_path(&result_filename);
    if !direct_write && !force_direct_write {
        return Some(ArticleWriterBuiltFilenames {
            result_filename,
            temp_filename,
            output_filename: None,
            update_file_info_output_filename: false,
        });
    }
    let has_existing_output = !existing_output_filename.is_empty();
    let dest_path = if !has_existing_output && force_direct_write && output_initialized {
        Some(article_writer_format_dest_file_path(
            dest_dir,
            sep,
            file_filename,
        ))
    } else {
        None
    };
    let dest_exists = dest_path.as_deref().is_some_and(file_exists);
    let direct_mode = article_writer_select_direct_output_mode(
        direct_write,
        force_direct_write,
        has_existing_output,
        output_initialized,
        dest_exists,
    );
    let (output_filename, update_file_info_output_filename) = match direct_mode {
        1 => (Some(existing_output_filename.to_vec()), false),
        2 => (dest_path, true),
        3 => (
            Some(article_writer_format_direct_out_tmp(dest_dir, sep, file_id)),
            true,
        ),
        _ => (Some(result_filename.clone()), false),
    };
    Some(ArticleWriterBuiltFilenames {
        result_filename,
        temp_filename,
        output_filename,
        update_file_info_output_filename,
    })
}

/// Output path setup plan computed by `ArticleWriter::SetupOutputFile`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArticleWriterSetupOutputPlan {
    pub final_path: Vec<u8>,
    pub temp_path: Vec<u8>,
    pub parent_dir_to_create: Option<Vec<u8>>,
    pub scenario: i32,
    pub direct_open_path: Vec<u8>,
    pub fallback_to_final_path: bool,
}

/// Plans `finalPath`, `tempPath`, optional `parentDir` creation, `setupScenario`, and
/// direct-write open fallback for `ArticleWriter::SetupOutputFile`.
#[allow(clippy::too_many_arguments)]
pub fn article_writer_plan_setup_output_paths(
    dest_dir: &[u8],
    filename: &[u8],
    sep: u8,
    raw_article: bool,
    direct_write: bool,
    force_direct_write: bool,
    output_filename: &[u8],
    same_filename: impl FnOnce(&[u8], &[u8]) -> bool,
    make_unique_filename: impl FnOnce(&[u8], &[u8]) -> Vec<u8>,
    mut file_exists: impl FnMut(&[u8]) -> bool,
) -> ArticleWriterSetupOutputPlan {
    let target_path = article_writer_format_dest_file_path(dest_dir, sep, filename);
    let is_same = !output_filename.is_empty() && same_filename(output_filename, &target_path);
    let final_path = if article_writer_use_target_path_directly(
        force_direct_write,
        direct_write,
        output_filename.is_empty(),
        is_same,
    ) {
        target_path
    } else {
        make_unique_filename(dest_dir, filename)
    };
    let temp_path = article_writer_format_tmp_path(&final_path);
    let parent_dir_to_create = article_writer_parent_dir_len(filename, &final_path, sep)
        .map(|len| final_path[..len].to_vec());
    let scenario = article_writer_classify_setup_output_scenario(raw_article, direct_write);
    let (direct_open_path, fallback_to_final_path) = if scenario == 2 {
        let open_exists = file_exists(output_filename);
        let final_exists = !open_exists && file_exists(&final_path);
        if article_writer_should_fallback_open_to_final_path(open_exists, final_exists) {
            (final_path.clone(), true)
        } else {
            (output_filename.to_vec(), false)
        }
    } else {
        (Vec::new(), false)
    };
    ArticleWriterSetupOutputPlan {
        final_path,
        temp_path,
        parent_dir_to_create,
        scenario,
        direct_open_path,
        fallback_to_final_path,
    }
}

/// Cleanup plan computed for `ArticleWriter::CleanupOldData`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArticleWriterCleanupOldDataPlan {
    pub direct_cleanup_action: i32,
    pub old_dest_dir_to_prune: Option<Vec<u8>>,
    pub delete_hardlinked_output: bool,
}

/// Plans the direct-write final file cleanup action (`1` = move, `2` = delete, `0` = none),
/// optional old destination directory to prune if empty, and hardlink output deletion for `ArticleWriter::CleanupOldData`.
#[allow(clippy::too_many_arguments)]
pub fn article_writer_plan_cleanup_old_data(
    direct_write: bool,
    nzb_dest_dir: &[u8],
    final_output_path: &[u8],
    output_filename: &[u8],
    is_hard_linked: bool,
    inter_dir_empty: bool,
    sep1: u8,
    sep2: u8,
    same_filename: impl FnOnce(&[u8], &[u8]) -> bool,
    file_exists: impl FnOnce(&[u8]) -> bool,
) -> ArticleWriterCleanupOldDataPlan {
    let final_empty = final_output_path.is_empty();
    let (direct_cleanup_action, old_dest_dir_to_prune) = if direct_write {
        let is_same = !final_empty && same_filename(output_filename, final_output_path);
        let out_exists = final_empty && file_exists(output_filename);
        let action = article_writer_classify_direct_final_cleanup(final_empty, is_same, out_exists);
        let old_dir =
            if !article_writer_is_within_dest_dir(nzb_dest_dir, output_filename, sep1, sep2) {
                let base_idx = output_filename
                    .iter()
                    .rposition(|&b| b == sep1 || b == sep2)
                    .map_or(0, |k| k + 1);
                Some(output_filename[..base_idx.min(1023)].to_vec())
            } else {
                None
            };
        (action, old_dir)
    } else {
        (0, None)
    };
    let delete_hardlinked_output = final_empty && is_hard_linked && inter_dir_empty;
    ArticleWriterCleanupOldDataPlan {
        direct_cleanup_action,
        old_dest_dir_to_prune,
        delete_hardlinked_output,
    }
}

/// Execution result of `ArticleWriter::SetupOutputFile`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArticleWriterSetupOutputResult {
    pub ok: bool,
    pub final_path: Vec<u8>,
    pub temp_path: Vec<u8>,
    pub updated_output_filename: Vec<u8>,
    pub parent_dir_failed: Option<Vec<u8>>,
    pub error_kind: i32, // 0 = none, 1 = could not create file, 2 = could not open file, 3 = could not create directory
    pub error_path: Vec<u8>,
}

/// Executes `ArticleWriter::SetupOutputFile` end-to-end, invoking the caller's filesystem
/// primitives (`force_directories`, `delete_file`, `open_file`, `create_directory`).
#[allow(clippy::too_many_arguments)]
pub fn article_writer_execute_setup_output_file(
    dest_dir: &[u8],
    filename: &[u8],
    sep: u8,
    raw_article: bool,
    direct_write: bool,
    force_direct_write: bool,
    output_filename: &[u8],
    same_filename: impl FnOnce(&[u8], &[u8]) -> bool,
    make_unique_filename: impl FnOnce(&[u8], &[u8]) -> Vec<u8>,
    file_exists: impl FnMut(&[u8]) -> bool,
    force_directories: impl FnOnce(&[u8]) -> bool,
    delete_file: impl FnOnce(&[u8]) -> bool,
    open_file: impl FnOnce(&[u8], bool) -> bool,
    create_directory: impl FnOnce(&[u8]) -> bool,
) -> ArticleWriterSetupOutputResult {
    let plan = article_writer_plan_setup_output_paths(
        dest_dir,
        filename,
        sep,
        raw_article,
        direct_write,
        force_direct_write,
        output_filename,
        same_filename,
        make_unique_filename,
        file_exists,
    );
    let mut parent_dir_failed = None;
    if let Some(ref pdir) = plan.parent_dir_to_create {
        if !force_directories(pdir) {
            parent_dir_failed = Some(pdir.clone());
        }
    }
    let mut updated_output_filename = output_filename.to_vec();
    let mut temp_path = plan.temp_path.clone();
    let mut error_kind = 0;
    let mut error_path = Vec::new();
    let mut ok = true;

    match plan.scenario {
        1 => {
            let _ = delete_file(&temp_path);
            if !open_file(&temp_path, false) {
                ok = false;
                error_kind = 1;
                error_path = temp_path.clone();
            }
        }
        2 => {
            if plan.fallback_to_final_path {
                updated_output_filename = plan.final_path.clone();
            }
            if !open_file(&plan.direct_open_path, true) {
                ok = false;
                error_kind = 2;
                error_path = plan.direct_open_path.clone();
            } else {
                temp_path = updated_output_filename.clone();
            }
        }
        3 => {
            let _ = delete_file(&temp_path);
            if !create_directory(&plan.final_path) {
                ok = false;
                error_kind = 3;
                error_path = plan.final_path.clone();
            }
        }
        _ => {}
    }

    ArticleWriterSetupOutputResult {
        ok,
        final_path: plan.final_path,
        temp_path,
        updated_output_filename,
        parent_dir_failed,
        error_kind,
        error_path,
    }
}

/// Execution result of `ArticleWriter::CleanupOldData`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArticleWriterCleanupOldDataResult {
    pub move_failed: bool,
    pub checked_old_dest_dir: Option<Vec<u8>>,
    pub deleted_old_dest_dir: Option<Vec<u8>>,
    pub clear_output_filename: bool,
}

/// Executes `ArticleWriter::CleanupOldData` end-to-end, invoking the caller's filesystem
/// primitives (`delete_file`, `move_file`, `dir_empty`, `remove_directory`).
#[allow(clippy::too_many_arguments)]
pub fn article_writer_execute_cleanup_old_data(
    direct_write: bool,
    nzb_dest_dir: &[u8],
    final_output_path: &[u8],
    output_filename: &[u8],
    is_hard_linked: bool,
    inter_dir_empty: bool,
    sep1: u8,
    sep2: u8,
    articles: &[(i32, Option<&[u8]>)],
    same_filename: impl FnOnce(&[u8], &[u8]) -> bool,
    file_exists: impl FnOnce(&[u8]) -> bool,
    mut delete_file: impl FnMut(&[u8]) -> bool,
    move_file: impl FnOnce(&[u8], &[u8]) -> bool,
    dir_empty: impl FnOnce(&[u8]) -> bool,
    remove_directory: impl FnOnce(&[u8]) -> bool,
) -> ArticleWriterCleanupOldDataResult {
    let plan = article_writer_plan_cleanup_old_data(
        direct_write,
        nzb_dest_dir,
        final_output_path,
        output_filename,
        is_hard_linked,
        inter_dir_empty,
        sep1,
        sep2,
        same_filename,
        file_exists,
    );
    let mut move_failed = false;
    let mut checked_old_dest_dir = None;
    let mut deleted_old_dest_dir = None;
    let mut clear_output_filename = false;

    if direct_write {
        for &(dupe_fallback_round, result_filename) in articles {
            if let Some(rf) = result_filename {
                if article_writer_is_staged_dupe_article_file(dupe_fallback_round, true) {
                    let _ = delete_file(rf);
                }
            }
        }
        if plan.direct_cleanup_action == 1 {
            if !move_file(output_filename, final_output_path) {
                move_failed = true;
            }
        } else if plan.direct_cleanup_action == 2 {
            let _ = delete_file(output_filename);
        }
        if let Some(old_dir) = plan.old_dest_dir_to_prune {
            if dir_empty(&old_dir) {
                let _ = remove_directory(&old_dir);
                deleted_old_dest_dir = Some(old_dir.clone());
            }
            checked_old_dest_dir = Some(old_dir);
        }
    } else {
        for &(_, result_filename) in articles {
            if let Some(rf) = result_filename {
                let _ = delete_file(rf);
            }
        }
    }

    if plan.delete_hardlinked_output && delete_file(output_filename) {
        clear_output_filename = true;
    }

    ArticleWriterCleanupOldDataResult {
        move_failed,
        checked_old_dest_dir,
        deleted_old_dest_dir,
        clear_output_filename,
    }
}

pub(crate) fn join_c_slices(slices: &[&[u8]]) -> Vec<u8> {
    let total: usize = slices.iter().map(|s| cstr::until_nul(s).len()).sum();
    let mut out = Vec::with_capacity(total);
    for &s in slices {
        out.extend_from_slice(cstr::until_nul(s));
    }
    out
}

/// `ArticleWriter::CreateOutputFile` (`daemon/nntp/ArticleWriter.cpp`):
/// Keeps an existing file when its size equals `size`, otherwise deletes it, creates parent
/// directories up to `base_file_name_offset`, and preallocates `output_filename` to `size` bytes.
pub fn article_writer_create_output_file(output_filename: &[u8], size: i64) -> Result<(), Vec<u8>> {
    let Ok(c_path) = std::ffi::CString::new(output_filename) else {
        return Err(b"Invalid output filename".to_vec());
    };
    if crate::fsops::file_exists(output_filename, &crate::fsops::posix_stat) {
        if crate::fsops::file_size(&c_path) == size {
            return Ok(());
        }
        crate::fsops::delete_file(&c_path);
    }
    let base_off = crate::paths::base_file_name(output_filename).min(1023);
    let dest_dir = &output_filename[..base_off];
    let mut errmsg = Vec::new();
    if !crate::fsops::force_directories(dest_dir, &mut errmsg, &crate::fsops::posix_stat) {
        return Err(join_c_slices(&[
            b"Could not create directory ",
            dest_dir,
            b": ",
            &errmsg,
        ]));
    }
    if !crate::fsops::allocate_file(&c_path, size, &mut errmsg) {
        return Err(join_c_slices(&[
            b"Could not create file ",
            output_filename,
            b": ",
            &errmsg,
        ]));
    }
    Ok(())
}

pub(crate) fn article_writer_create_output_file_guarded(
    output_filename: &[u8],
    size: i64,
    context: &crate::parlive::SourceWriteContext,
) -> Result<(), Vec<u8>> {
    let path = crate::fsops::path(cstr::until_nul(output_filename));
    // As in the unguarded path, the destination may not exist yet; the
    // physical root is attested only after it does.
    let base_off = crate::paths::base_file_name(output_filename).min(1023);
    let dest_dir = &output_filename[..base_off];
    let mut errmsg = Vec::new();
    if !crate::fsops::force_directories(dest_dir, &mut errmsg, &crate::fsops::posix_stat) {
        return Err(join_c_slices(&[
            b"Could not create directory ",
            dest_dir,
            b": ",
            &errmsg,
        ]));
    }
    let (file, context, _permit) = context
        .open_attested(path, true)
        .map_err(|error| format!("Output write ownership unavailable for {}: {error}", path.display()).into_bytes())?;
    let result = u64::try_from(size)
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))
        .and_then(|size| file.set_len(size))
        .map_err(|error| error.to_string().into_bytes());
    if result.is_err() {
        context.invalidate();
    }
    result
}

/// `ArticleWriter::MoveCompletedFiles` (`daemon/nntp/ArticleWriter.cpp`):
/// Creates `dest_dir`, moves each completed file from `old_dest_dir` to `dest_dir` (making unique
/// filenames on collision and pruning empty parent directories), and removes `old_dest_dir` when
/// empty and `has_pending_writes_fn()` is false.
pub fn article_writer_move_completed_files(
    dest_dir: &[u8],
    old_dest_dir: &[u8],
    completed_filenames: &[&[u8]],
    log_err_fn: impl FnMut(&[u8]),
    has_pending_writes_fn: impl FnOnce() -> bool,
) -> bool {
    article_writer_move_completed_files_precopied(
        dest_dir,
        old_dest_dir,
        completed_filenames,
        &mut std::collections::HashMap::new(),
        log_err_fn,
        has_pending_writes_fn,
    )
}

/// A completed file already copied to the new directory's file system, outside the
/// queue lock (`recatmove`): `temp` is the copy, next to where the file goes; the rest
/// identifies the source as it was copied, so a changed source is moved anew.
#[derive(Debug, Clone)]
pub struct PreCopied {
    pub temp: std::path::PathBuf,
    /// The copy failed with this `errno` (and `temp` was removed): an unchanged source
    /// is not copied again, the move fails with it.
    pub err: i32,
    pub len: u64,
    pub mtime: (i64, i64),
    pub dev: u64,
    pub ino: u64,
}

impl PreCopied {
    /// Whether `meta` (the source now) is the file that was copied.
    #[cfg(unix)]
    pub fn same_source(&self, meta: &std::fs::Metadata) -> bool {
        use std::os::unix::fs::MetadataExt;
        meta.len() == self.len
            && (meta.mtime(), meta.mtime_nsec()) == self.mtime
            && meta.dev() == self.dev
            && meta.ino() == self.ino
    }
}

/// [`article_writer_move_completed_files`], where a file found in `precopied` (by its
/// completed-file name) whose source is unchanged is moved by renaming its copy into
/// place and removing the source: a cross-device move whose copy was made before. The
/// entries used are taken out of `precopied`; the caller removes the copies left.
/// The paths, the unique names on collision, the messages and the result are the same.
pub fn article_writer_move_completed_files_precopied(
    dest_dir: &[u8],
    old_dest_dir: &[u8],
    completed_filenames: &[&[u8]],
    precopied: &mut std::collections::HashMap<Vec<u8>, PreCopied>,
    mut log_err_fn: impl FnMut(&[u8]),
    has_pending_writes_fn: impl FnOnce() -> bool,
) -> bool {
    #[cfg(unix)]
    use std::os::unix::ffi::OsStrExt;

    if completed_filenames.is_empty() {
        return true;
    }

    let dest_dir_path = crate::fsops::path(dest_dir);
    let old_dir_path = crate::fsops::path(old_dest_dir);
    if let Err(e) = std::fs::create_dir_all(dest_dir_path) {
        let err_msg = crate::fsops::error_message(e.raw_os_error().unwrap_or(0));
        let msg = join_c_slices(&[b"Could not create directory ", dest_dir, b": ", &err_msg]);
        log_err_fn(&msg);
        return false;
    }

    for &file_name_bytes in completed_filenames {
        let file_name_path = crate::fsops::path(file_name_bytes);
        let old_path = old_dir_path.join(file_name_path);
        let mut new_path = dest_dir_path.join(file_name_path);

        if old_path == new_path || std::fs::metadata(&old_path).is_err() {
            continue;
        }

        if std::fs::metadata(&new_path).is_ok() {
            let unique_bytes =
                crate::fsops::make_unique_path(crate::fsops::path_to_bytes(&new_path));
            #[cfg(unix)]
            {
                new_path = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&unique_bytes));
            }
            #[cfg(not(unix))]
            {
                new_path =
                    std::path::PathBuf::from(String::from_utf8_lossy(&unique_bytes).into_owned());
            }
        }

        if let Some(parent) = new_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let _ = std::fs::create_dir_all(parent);
        }

        let pre = precopied.remove(file_name_bytes);
        let move_res = match (
            std::ffi::CString::new(crate::fsops::path_to_bytes(&old_path)),
            std::ffi::CString::new(crate::fsops::path_to_bytes(&new_path)),
        ) {
            (Ok(c_src), Ok(c_dst)) => match pre {
                Some(pre) if pre_copy_usable(&pre, &old_path) => {
                    finish_precopied_move(&pre, &c_src, &c_dst)
                }
                Some(pre) => {
                    if pre.err == 0 {
                        let _ = std::fs::remove_file(&pre.temp);
                    }
                    crate::fsops::move_file_no_overwrite(&c_src, &c_dst)
                }
                None => crate::fsops::move_file_no_overwrite(&c_src, &c_dst),
            },
            _ => Err(libc::EINVAL),
        };

        if let Err(err_code) = move_res {
            let err_msg = crate::fsops::error_message(err_code);
            let msg = join_c_slices(&[
                b"Could not move file ",
                crate::fsops::path_to_bytes(&old_path),
                b" to ",
                crate::fsops::path_to_bytes(&new_path),
                b": ",
                &err_msg,
            ]);
            log_err_fn(&msg);
        } else {
            let old_dir_parent = old_dir_path.parent();
            let mut parent_opt = old_path.parent();
            while let Some(parent) = parent_opt {
                if Some(parent) == old_dir_parent {
                    break;
                }
                let is_empty = std::fs::metadata(parent).is_ok()
                    && std::fs::read_dir(parent).is_ok_and(|mut it| it.next().is_none());
                if is_empty {
                    let _ = std::fs::remove_dir(parent);
                    parent_opt = parent.parent();
                } else {
                    break;
                }
            }
        }
    }

    let old_dir_empty = std::fs::metadata(old_dir_path).is_ok()
        && std::fs::read_dir(old_dir_path).is_ok_and(|mut it| it.next().is_none());
    if old_dir_empty && !has_pending_writes_fn() {
        let _ = std::fs::remove_dir(old_dir_path);
    }

    true
}

/// The copy `pre` may stand in for moving `old_path`: the source is the file copied.
fn pre_copy_usable(pre: &PreCopied, old_path: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        (pre.err != 0
            || std::fs::symlink_metadata(&pre.temp)
                .is_ok_and(|m| m.is_file() && m.len() == pre.len))
            && std::fs::metadata(old_path).is_ok_and(|m| pre.same_source(&m))
    }
    #[cfg(not(unix))]
    {
        let _ = (pre, old_path);
        false
    }
}

/// Ends a cross-device move whose copy is `pre.temp`: renames the copy to `dst`
/// (without overwriting), then removes `src`; as `move_file_no_overwrite_exdev`, a
/// source that cannot be removed takes the new file back out, and the error is the
/// move's.
fn finish_precopied_move(
    pre: &PreCopied,
    src: &std::ffi::CStr,
    dst: &std::ffi::CStr,
) -> Result<(), i32> {
    if pre.err != 0 {
        return Err(pre.err);
    }
    let Ok(c_temp) = std::ffi::CString::new(crate::fsops::path_to_bytes(&pre.temp)) else {
        return crate::fsops::move_file_no_overwrite(src, dst);
    };
    if let Err(e) = crate::fsops::move_file_no_overwrite(&c_temp, dst) {
        let _ = std::fs::remove_file(&pre.temp);
        return Err(e);
    }
    if unsafe { libc::unlink(src.as_ptr()) } != 0 {
        let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let rm_err = if e == 0 { libc::EIO } else { e };
        unsafe { libc::unlink(dst.as_ptr()) };
        return Err(rm_err);
    }
    Ok(())
}

///Finished article descriptor for `article_writer_process_articles`.
#[derive(Debug, Clone, Copy)]
pub struct ArticleWriterProcessItem<'a> {
    pub segment_offset: i64,
    pub segment_size: i32,
    pub crc: u32,
    pub part_number: i32,
    pub dupe_fallback_round: i32,
    pub segment_content: Option<&'a [u8]>,
    pub result_filename: Option<&'a [u8]>,
}

/// `ArticleWriter::ProcessArticles` (`daemon/nntp/ArticleWriter.cpp`):
/// Processes all finished articles (gap filling, cached segment writing, staged duplicate copying,
/// partial file joining, raw article moving, and cumulative yEnc CRC calculation).
/// Returns `(crc, commit_error, failed_articles_delta)`.
#[allow(clippy::too_many_arguments)]
pub fn article_writer_process_articles(
    items: &[ArticleWriterProcessItem<'_>],
    total_articles_count: usize,
    info_filename: &[u8],
    final_output_path: &[u8],
    raw_article: bool,
    direct_write: bool,
    skip_disk_write: bool,
    is_yenc: bool,
    position_fn: impl FnMut() -> i64,
    seek_fn: impl FnMut(i64) -> bool,
    write_fn: impl FnMut(&[u8]) -> i64,
    discard_fn: impl FnMut(usize),
    log_err_fn: impl FnMut(&[u8]),
) -> (u32, bool, i32) {
    let (crc, commit_error, failed_delta, _) = article_writer_process_articles_counted(
        items,
        total_articles_count,
        info_filename,
        final_output_path,
        raw_article,
        direct_write,
        skip_disk_write,
        is_yenc,
        position_fn,
        seek_fn,
        write_fn,
        discard_fn,
        log_err_fn,
    );
    (crc, commit_error, failed_delta)
}

/// [`article_writer_process_articles`], also counting article temporaries (DirectWrite off)
/// whose copy into the output came out short (a read or write error the historical path
/// ignores): their range holds zeros or partial bytes although the article downloaded, so
/// live PAR's verified slices are no proof of the file any more.
#[allow(clippy::too_many_arguments)]
pub fn article_writer_process_articles_counted(
    items: &[ArticleWriterProcessItem<'_>],
    total_articles_count: usize,
    info_filename: &[u8],
    final_output_path: &[u8],
    raw_article: bool,
    direct_write: bool,
    skip_disk_write: bool,
    is_yenc: bool,
    mut position_fn: impl FnMut() -> i64,
    mut seek_fn: impl FnMut(i64) -> bool,
    mut write_fn: impl FnMut(&[u8]) -> i64,
    mut discard_fn: impl FnMut(usize),
    mut log_err_fn: impl FnMut(&[u8]),
) -> (u32, bool, i32, i32) {
    let mut short_copies: i32 = 0;
    let mut crc: u32 = 0;
    let mut first_article = true;
    let mut commit_error = false;
    let mut failed_delta: i32 = 0;
    let mut io_buf = if !raw_article && !direct_write {
        vec![0u8; 64 * 1024]
    } else {
        Vec::new()
    };

    for (idx, item) in items.iter().enumerate() {
        if !raw_article && !direct_write && item.segment_offset > -1 {
            let pos = position_fn();
            if item.segment_offset > pos && pos > -1 {
                io_buf.fill(0);
                if !skip_disk_write {
                    loop {
                        let cur_pos = position_fn();
                        if !(item.segment_offset > cur_pos && cur_pos > -1) {
                            break;
                        }
                        let chunk =
                            (item.segment_offset - cur_pos).min(io_buf.len() as i64) as usize;
                        if write_fn(&io_buf[..chunk]) == 0 {
                            break;
                        }
                    }
                }
            }
        }

        if let Some(content) = item.segment_content {
            if !skip_disk_write {
                if !seek_fn(item.segment_offset) {
                    commit_error = true;
                    let msg = join_c_slices(&[
                        b"Could not seek while writing cached article ",
                        info_filename,
                    ]);
                    log_err_fn(&msg);
                    continue;
                }
                if write_fn(content) != item.segment_size as i64 {
                    commit_error = true;
                    let msg = join_c_slices(&[b"Could not write cached article ", info_filename]);
                    log_err_fn(&msg);
                }
            }
            discard_fn(idx);
        } else if direct_write
            && item.dupe_fallback_round > 0
            && item.result_filename.is_some()
            && !skip_disk_write
        {
            let rf = item.result_filename.unwrap_or(b"");
            let file_sz = std::ffi::CString::new(rf)
                .ok()
                .map_or(-1, |c| crate::fsops::file_size(&c));
            if file_sz != item.segment_size as i64 {
                commit_error = true;
                let msg = join_c_slices(&[
                    b"Staged duplicate article has an invalid size for ",
                    info_filename,
                ]);
                log_err_fn(&msg);
            } else if let Some(mut infile) =
                crate::fsops::file_exists(rf, &crate::fsops::posix_stat)
                    .then(|| std::fs::File::open(crate::fsops::path(rf)).ok())
                    .flatten()
            {
                if !seek_fn(item.segment_offset) {
                    commit_error = true;
                    let msg = join_c_slices(&[
                        b"Could not seek while committing staged duplicate article ",
                        info_filename,
                    ]);
                    log_err_fn(&msg);
                    continue;
                }
                let mut staged_buf = vec![0u8; 64 * 1024];
                let mut copied: i64 = 0;
                loop {
                    match std::io::Read::read(&mut infile, &mut staged_buf) {
                        Ok(0) => break,
                        Ok(cnt) => {
                            if write_fn(&staged_buf[..cnt]) != cnt as i64 {
                                commit_error = true;
                                let msg = join_c_slices(&[
                                    b"Could not commit staged duplicate article ",
                                    info_filename,
                                ]);
                                log_err_fn(&msg);
                                break;
                            }
                            copied += cnt as i64;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                if copied != item.segment_size as i64 {
                    commit_error = true;
                }
            } else {
                commit_error = true;
            }
        } else if !raw_article && !direct_write && !skip_disk_write {
            // Overlapping parts land at the current position, not their own offset: as
            // untrustworthy for live PAR as a short copy.
            if item.segment_offset > -1 && position_fn() != item.segment_offset {
                short_copies += 1;
            }
            if let Some(mut infile) = item
                .result_filename
                .filter(|p| crate::fsops::file_exists(p, &crate::fsops::posix_stat))
                .and_then(|rf| std::fs::File::open(crate::fsops::path(rf)).ok())
            {
                let mut copied: i64 = 0;
                loop {
                    match std::io::Read::read(&mut infile, &mut io_buf) {
                        Ok(0) => break,
                        Ok(cnt) => {
                            copied += write_fn(&io_buf[..cnt]).max(0);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                if copied != i64::from(item.segment_size) {
                    short_copies += 1;
                }
            } else {
                failed_delta += 1;
                let suffix = format!(" [{}/{}]", item.part_number, total_articles_count);
                let msg = join_c_slices(&[
                    b"Could not find file ",
                    item.result_filename.unwrap_or(b"(null)"),
                    b" for ",
                    info_filename,
                    suffix.as_bytes(),
                ]);
                log_err_fn(&msg);
            }
        } else if raw_article {
            let dst_file_name = article_writer_format_raw_part_dest(
                final_output_path,
                crate::paths::PATH_SEPARATOR,
                item.part_number,
            );
            let rf = item.result_filename.unwrap_or(b"");
            let moved = if let (Ok(c_src), Ok(c_dst)) = (
                std::ffi::CString::new(rf),
                std::ffi::CString::new(dst_file_name.as_slice()),
            ) {
                crate::fsops::move_file(&c_src, &c_dst)
            } else {
                false
            };
            if !moved {
                let err_msg = crate::fsops::error_message(crate::fsops::last_errno());
                let msg = join_c_slices(&[
                    b"Could not move file ",
                    rf,
                    b" to ",
                    &dst_file_name,
                    b": ",
                    &err_msg,
                ]);
                log_err_fn(&msg);
            }
        }

        if is_yenc {
            let (next_crc, next_first) =
                article_writer_step_file_crc(first_article, crc, item.crc, item.segment_size);
            crc = next_crc;
            first_article = next_first;
        }
    }

    (crc, commit_error, failed_delta, short_copies)
}

/// Cached article descriptor for `article_writer_flush_cache`.
#[derive(Debug, Clone, Copy)]
pub struct ArticleWriterFlushItem<'a> {
    pub segment_offset: i64,
    pub segment_size: i32,
    pub segment_content: &'a [u8],
    pub result_filename: Option<&'a [u8]>,
}

/// `ArticleWriter::FlushCache` (`daemon/nntp/ArticleWriter.cpp`):
/// Flushes cached articles to disk (either seeking/writing into `output_filename` when
/// `direct_write` is true, or writing `<result_filename>.tmp` and moving it to `result_filename`
/// when `direct_write` is false) or discards them when `skip_disk_write` is true.
/// Returns `(flushed_articles, flushed_size)`.
pub fn article_writer_flush_cache(
    items: &[ArticleWriterFlushItem<'_>],
    direct_write: bool,
    skip_disk_write: bool,
    output_filename: &[u8],
    mut should_stop_fn: impl FnMut() -> bool,
    mut discard_fn: impl FnMut(usize),
    mut log_err_fn: impl FnMut(&[u8]),
) -> (i32, i64) {
    let mut flushed_articles: i32 = 0;
    let mut flushed_size: i64 = 0;
    let mut direct_file: Option<std::fs::File> = None;

    for (idx, item) in items.iter().enumerate() {
        if should_stop_fn() {
            break;
        }

        if !skip_disk_write {
            if direct_write {
                if direct_file.is_none() {
                    match std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(crate::fsops::path(cstr::until_nul(output_filename)))
                    {
                        Ok(f) => direct_file = Some(f),
                        Err(e) => {
                            let err_msg =
                                crate::fsops::error_message(e.raw_os_error().unwrap_or(0));
                            let msg = join_c_slices(&[
                                b"Could not open file ",
                                output_filename,
                                b": ",
                                &err_msg,
                            ]);
                            log_err_fn(&msg);
                            discard_fn(idx);
                            flushed_articles += 1;
                            break;
                        }
                    }
                }

                if let Some(f) = direct_file.as_mut() {
                    if let Ok(pos) = u64::try_from(item.segment_offset) {
                        let _ = std::io::Seek::seek(f, std::io::SeekFrom::Start(pos));
                    }
                    let len = (item.segment_size.max(0) as usize).min(item.segment_content.len());
                    let _ = std::io::Write::write_all(f, &item.segment_content[..len]);
                }

                flushed_size += item.segment_size as i64;
                flushed_articles += 1;
                discard_fn(idx);
            } else {
                let dest_file = join_c_slices(&[item.result_filename.unwrap_or(b""), b".tmp"]);
                let mut f = match std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(crate::fsops::path(&dest_file))
                {
                    Ok(f) => f,
                    Err(e) => {
                        let err_msg = crate::fsops::error_message(e.raw_os_error().unwrap_or(0));
                        let msg = join_c_slices(&[
                            b"Could not create file ",
                            &dest_file,
                            b": ",
                            &err_msg,
                        ]);
                        log_err_fn(&msg);
                        discard_fn(idx);
                        flushed_articles += 1;
                        break;
                    }
                };

                let len = (item.segment_size.max(0) as usize).min(item.segment_content.len());
                let _ = std::io::Write::write_all(&mut f, &item.segment_content[..len]);
                drop(f);

                flushed_size += item.segment_size as i64;
                flushed_articles += 1;
                discard_fn(idx);

                let moved = match (
                    std::ffi::CString::new(dest_file.as_slice()),
                    item.result_filename
                        .and_then(|rf| std::ffi::CString::new(cstr::until_nul(rf)).ok()),
                ) {
                    (Ok(c_src), Some(c_dst)) => crate::fsops::move_file(&c_src, &c_dst),
                    _ => false,
                };
                if !moved {
                    let err_msg = crate::fsops::error_message(crate::fsops::last_errno());
                    let msg = join_c_slices(&[
                        b"Could not rename file ",
                        &dest_file,
                        b" to ",
                        item.result_filename.unwrap_or(b"(null)"),
                        b": ",
                        &err_msg,
                    ]);
                    log_err_fn(&msg);
                }
            }
        } else {
            flushed_size += item.segment_size as i64;
            flushed_articles += 1;
            discard_fn(idx);
        }
    }

    (flushed_articles, flushed_size)
}

/// Daemon cache commit with live repair ownership. Callbacks run after the permit drops.
/// The public legacy wrapper above retains its historical commit/error behavior.
///
/// `not_written` names each item counted (and discarded) without being written: one whose
/// target live PAR has certified already. Its bytes never reached the file, so they must not
/// be reported to live PAR as written.
///
/// `uncommitted` names each item whose write failed (a full disk, an I/O error): counted and
/// discarded too, so the cache gives its memory back and a stop can finish, but its bytes
/// are not on disk; the caller downloads the article again (see
/// `queuecoord::articles_uncommitted`). The items after a failed write are not tried (on a full
/// disk they would fail too) but handed back the same way, so none stays held in memory and
/// what was written is still the items before the first failure.
#[allow(clippy::too_many_arguments)]
pub(crate) fn article_writer_flush_cache_guarded(
    items: &[ArticleWriterFlushItem<'_>],
    direct_write: bool,
    skip_disk_write: bool,
    output_filename: &[u8],
    context: &crate::parlive::SourceWriteContext,
    mut should_stop: impl FnMut() -> bool,
    mut discard: impl FnMut(usize),
    mut not_written: impl FnMut(usize),
    mut uncommitted: impl FnMut(usize),
    mut log_error: impl FnMut(&[u8]),
) -> (i32, i64) {
    use std::io::{Seek, SeekFrom, Write};
    let mut count = 0;
    let mut size = 0;
    let mut failed = 0;
    let mut direct_file = None;
    for (index, item) in items.iter().enumerate() {
        if should_stop() {
            break;
        }
        if failed > 0 {
            failed += 1;
            count += 1;
            uncommitted(index);
            discard(index);
            continue;
        }
        if skip_disk_write {
            count += 1;
            size += i64::from(item.segment_size);
            discard(index);
            continue;
        }
        let permit = match context.permit() {
            Ok(permit) => permit,
            Err(crate::parlive::WriteBlocked::Certified) => {
                // A sealed target already contains certified bytes. Drop stale cache data.
                count += 1;
                size += i64::from(item.segment_size);
                not_written(index);
                discard(index);
                continue;
            }
            Err(blocked) => {
                // Keep the segment cached and uncounted: the next flush pass
                // builds a fresh context and writes it.
                let message = join_c_slices(&[
                    b"Could not commit cached article for ",
                    output_filename,
                    format!(": write ownership unavailable ({blocked:?})").as_bytes(),
                ]);
                log_error(&message);
                break;
            }
        };
        let result = (|| -> std::io::Result<()> {
            let length = (item.segment_size.max(0) as usize).min(item.segment_content.len());
            if direct_write {
                if direct_file.is_none() {
                    direct_file = Some(
                        std::fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .open(crate::fsops::path(cstr::until_nul(output_filename)))?,
                    );
                }
                let file = direct_file.as_mut().unwrap();
                let offset = u64::try_from(item.segment_offset)
                    .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
                file.seek(SeekFrom::Start(offset))?;
                file.write_all(&item.segment_content[..length])?;
            } else {
                let destination = item
                    .result_filename
                    .ok_or(std::io::ErrorKind::InvalidInput)?;
                let temporary = join_c_slices(&[destination, b".tmp"]);
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(crate::fsops::path(&temporary))?;
                if let Err(error) = file.write_all(&item.segment_content[..length]) {
                    // A short temporary would pass for the article later: it is fetched again.
                    drop(file);
                    let _ = std::fs::remove_file(crate::fsops::path(&temporary));
                    return Err(error);
                }
                drop(file);
                let source = std::ffi::CString::new(temporary)
                    .map_err(|_| std::io::ErrorKind::InvalidInput)?;
                let target = std::ffi::CString::new(cstr::until_nul(destination))
                    .map_err(|_| std::io::ErrorKind::InvalidInput)?;
                if !crate::fsops::move_file(&source, &target) {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        })();
        if result.is_err() {
            context.invalidate();
        }
        drop(permit);
        count += 1;
        match result {
            Ok(()) => {
                size += i64::from(item.segment_size);
                discard(index);
            }
            Err(error) => {
                failed += 1;
                let message = join_c_slices(&[
                    b"Could not commit cached article for ",
                    output_filename,
                    b": ",
                    error.to_string().as_bytes(),
                    b"; it will be downloaded again",
                ]);
                log_error(&message);
                #[cfg(unix)]
                if error.raw_os_error() == Some(libc::ENOSPC) {
                    crate::lifecycle::pause_for_full_disk(cstr::until_nul(output_filename));
                }
                uncommitted(index);
                discard(index);
            }
        }
    }
    if failed > 1 {
        let message = join_c_slices(&[
            b"Could not commit ",
            (failed - 1).to_string().as_bytes(),
            b" more cached articles for ",
            output_filename,
            b" after that failure; they will be downloaded again",
        ]);
        log_error(&message);
    }
    (count, size)
}

/// `ArticleWriter::HandlePostProcessing` (`daemon/nntp/ArticleWriter.cpp`):
/// Handles post-completion file rename (when `original_filename != current_filename`) and hardlink
/// deletion (when `is_hard_linked && inter_dir_empty`).
/// Returns `(updated_output_filename, clear_output_filename_and_return)`.
pub fn article_writer_post_process_rename_and_hardlink(
    original_filename: &[u8],
    current_filename: &[u8],
    nzb_dest_dir: &[u8],
    file_output_filename: &[u8],
    writer_output_filename: &[u8],
    is_hard_linked: bool,
    inter_dir_empty: bool,
    mut log_err_fn: impl FnMut(&[u8]),
) -> (Option<Vec<u8>>, bool) {
    let mut updated_output_filename = None;
    if cstr::until_nul(original_filename) != cstr::until_nul(current_filename) {
        let c_dir = std::ffi::CString::new(cstr::until_nul(nzb_dest_dir)).unwrap_or_default();
        let c_fn = std::ffi::CString::new(cstr::until_nul(current_filename)).unwrap_or_default();
        let new_ofn = crate::fsops::make_unique_filename(&c_dir, &c_fn, &crate::fsops::posix_stat);
        let moved = match (
            std::ffi::CString::new(cstr::until_nul(file_output_filename)),
            std::ffi::CString::new(cstr::until_nul(&new_ofn)),
        ) {
            (Ok(c_src), Ok(c_dst)) => crate::fsops::move_file(&c_src, &c_dst),
            _ => false,
        };
        if !moved {
            let err_msg = crate::fsops::error_message(crate::fsops::last_errno());
            let msg = join_c_slices(&[
                b"Could not rename file ",
                file_output_filename,
                b" to ",
                &new_ofn,
                b": ",
                &err_msg,
            ]);
            log_err_fn(&msg);
        }
        updated_output_filename = Some(new_ofn);
    }

    if is_hard_linked && inter_dir_empty {
        let deleted = std::ffi::CString::new(cstr::until_nul(writer_output_filename))
            .is_ok_and(|c| crate::fsops::delete_file(&c));
        if deleted {
            return (updated_output_filename, true);
        } else {
            log_err_fn(b"Cannot remove hardlink");
        }
    }

    (updated_output_filename, false)
}

/// `ArticleWriter::Finish` (`daemon/nntp/ArticleWriter.cpp`):
/// Performs disk cleanup/rename actions when finishing an article download.
#[allow(clippy::too_many_arguments)]
pub fn article_writer_finish_disk_ops(
    success: bool,
    skip_disk_write: bool,
    raw_article: bool,
    direct_write: bool,
    has_cached_data: bool,
    temp_filename: &[u8],
    result_filename: &[u8],
    mut log_err_fn: impl FnMut(&[u8]),
) {
    if !success {
        if !skip_disk_write {
            if let Ok(c_tmp) = std::ffi::CString::new(cstr::until_nul(temp_filename)) {
                crate::fsops::delete_file(&c_tmp);
            }
            if let Ok(c_res) = std::ffi::CString::new(cstr::until_nul(result_filename)) {
                crate::fsops::delete_file(&c_res);
            }
        }
        return;
    }

    if !raw_article {
        if !direct_write && !has_cached_data && !skip_disk_write {
            let c_tmp_opt = std::ffi::CString::new(cstr::until_nul(temp_filename)).ok();
            let c_res_opt = std::ffi::CString::new(cstr::until_nul(result_filename)).ok();
            let moved = match (c_tmp_opt.as_ref(), c_res_opt.as_ref()) {
                (Some(c_src), Some(c_dst)) => crate::fsops::move_file(c_src, c_dst),
                _ => false,
            };
            if !moved {
                let err_msg = crate::fsops::error_message(crate::fsops::last_errno());
                let msg = join_c_slices(&[
                    b"Could not rename file ",
                    temp_filename,
                    b" to ",
                    result_filename,
                    b": ",
                    &err_msg,
                ]);
                log_err_fn(&msg);
            }
            if let Some(c_tmp) = c_tmp_opt {
                crate::fsops::delete_file(&c_tmp);
            }
        }
    } else if !skip_disk_write {
        let moved = match (
            std::ffi::CString::new(cstr::until_nul(temp_filename)),
            std::ffi::CString::new(cstr::until_nul(result_filename)),
        ) {
            (Ok(c_src), Ok(c_dst)) => crate::fsops::move_file(&c_src, &c_dst),
            _ => false,
        };
        if !moved {
            let err_msg = crate::fsops::error_message(crate::fsops::last_errno());
            let msg = join_c_slices(&[
                b"Could not move file ",
                temp_filename,
                b" to ",
                result_filename,
                b": ",
                &err_msg,
            ]);
            log_err_fn(&msg);
        }
    }
}

/// `ArticleWriter::SetWriteBuffer` (`ArticleWriter.cpp`).
pub fn calc_write_buffer_size(write_buffer_kb: i32, rec_size: i32) -> i32 {
    if write_buffer_kb <= 0 {
        return 0;
    }
    let max_bytes = write_buffer_kb.saturating_mul(1024);
    if rec_size > 0 && rec_size < max_bytes {
        rec_size
    } else {
        max_bytes
    }
}

/// Most the article cache holds under DirectWrite before it writes
/// everything out (scaled to `ArticleCache / 4`, clamped to
/// `[DIRECT_WRITE_CACHE_HOLD_MIN, DIRECT_WRITE_CACHE_HOLD]`; a smaller
/// `ArticleCache` still caps it at 90%).
pub const DIRECT_WRITE_CACHE_HOLD: usize = 128 * 1024 * 1024;
pub const DIRECT_WRITE_CACHE_HOLD_MIN: usize = 32 * 1024 * 1024;

pub const PRESSURE_NORMAL: i32 = 0;
pub const PRESSURE_CONSTRAINED: i32 = 1;
pub const PRESSURE_CRITICAL: i32 = 2;

/// `ArticleCache::Run` (`ArticleWriter.cpp`):
/// Evaluates whether the cache loop should call `CheckFlush` and with what flags.
#[allow(clippy::too_many_arguments)]
pub fn article_cache_should_flush(
    allocated: usize,
    effective_limit: usize,
    tier: i32,
    just_flushed: bool,
    reset_counter: i32,
    is_stopped: bool,
    direct_write: bool,
) -> (bool, bool, bool) {
    let is_critical = tier == PRESSURE_CRITICAL;
    let is_constrained = tier == PRESSURE_CONSTRAINED;
    let mut fill_threshold = if effective_limit > 0 {
        (effective_limit / 100) * 90
    } else {
        0
    };
    // With DirectWrite each article goes straight to its place in the
    // output file, so the cache batches writes up to a quarter of ArticleCache
    // (between 32 MiB and 128 MiB) while ArticleCache's 90% ceiling still caps
    // smaller caches.
    if direct_write && effective_limit > 0 {
        let dw_hold = (effective_limit / 4)
            .clamp(DIRECT_WRITE_CACHE_HOLD_MIN, DIRECT_WRITE_CACHE_HOLD);
        fill_threshold = fill_threshold.min(dw_hold);
    }
    let need_emergency_flush = is_critical && allocated > 0;
    let need_constrained_flush = is_constrained && allocated > effective_limit;

    let should_flush = (just_flushed
        || reset_counter >= 1000
        || is_stopped
        || need_emergency_flush
        || need_constrained_flush
        || (direct_write && allocated >= fill_threshold))
        && allocated > 0;

    let flush_everything = is_stopped || need_emergency_flush || allocated >= fill_threshold;
    (should_flush, flush_everything, need_emergency_flush)
}

/// Priority rank for choosing which cached file `daemon_article_cache_check_flush` flushes next.
/// Returns `None` when the file should stay buffered in `ArticleCache` for now.
///
/// Higher `(tier, cached_articles)` wins:
/// - Tier 4: `wanted_in_cache` — live extraction is blocked on an offset currently held in this
///   file's cache (flush immediately).
/// - Tier 3: file has no active downloads and all articles are completed (ready to finalize).
/// - Tier 2: idle multi-article file (`active_downloads == 0 && cached_articles > 1`),
///   deliberately holding back 1-article incomplete DirectRename probes so they do not thrash
///   disk with tiny 0.68 MB flushes.
/// - Tier 1: `flush_everything` (cache hold exceeded, shutdown, or memory pressure) — flushes
///   the largest cached file first instead of scanning from index 0.
pub fn article_cache_flush_priority(
    cached_articles: i32,
    active_downloads: i32,
    completed_articles: i32,
    articles_len: usize,
    flush_everything: bool,
    wanted_in_cache: bool,
    front_volume_ready: bool,
) -> Option<(u8, i32)> {
    if cached_articles <= 0 {
        return None;
    }
    if wanted_in_cache {
        return Some((5, cached_articles));
    }
    let file_complete = articles_len > 0 && completed_articles >= articles_len as i32;
    if active_downloads == 0 && file_complete {
        return Some((4, cached_articles));
    }
    if front_volume_ready {
        return Some((3, cached_articles));
    }
    if active_downloads == 0 && cached_articles > 1 {
        return Some((2, cached_articles));
    }
    if flush_everything {
        return Some((1, cached_articles));
    }
    None
}

/// Whether `ArticleWriter::start` should defer creating `<file_id>.out.tmp` on disk until the
/// file begins real downloading or flushes from `ArticleCache`: avoids creating hundreds of
/// `set_len(100 MB)` files upfront during speculative DirectRename article-1 probing.
#[allow(clippy::too_many_arguments)]
pub fn should_defer_direct_write_create(
    has_cached_buffer: bool,
    skip_disk_write: bool,
    output_initialized: bool,
    is_main_archive: bool,
    part_number: i32,
    articles_len: usize,
    completed_articles: i32,
    direct_rename_probing: bool,
) -> bool {
    has_cached_buffer
        && !skip_disk_write
        && !output_initialized
        && !is_main_archive
        && direct_rename_probing
        && part_number == 1
        && articles_len > 1
        && completed_articles == 0
}

/// `MemoryMonitor::UpdateState` (`ArticleWriter.cpp`):
/// Immediate escalation on higher pressure (1 sample) and 2-sample hysteresis on de-escalation.
/// Returns `(next_tier, transitioned)`.
pub fn memory_monitor_step(
    raw_sample: i32,
    current_tier: i32,
    candidate_tier: &mut i32,
    consecutive_samples: &mut i32,
) -> (i32, bool) {
    let mut next_tier = current_tier;
    let mut transitioned = false;

    if raw_sample > current_tier {
        next_tier = raw_sample;
        *candidate_tier = raw_sample;
        *consecutive_samples = 0;
        transitioned = true;
    } else if raw_sample < current_tier {
        if raw_sample == *candidate_tier {
            *consecutive_samples += 1;
            if *consecutive_samples >= 2 {
                next_tier = raw_sample;
                *consecutive_samples = 0;
                transitioned = true;
            }
        } else {
            *candidate_tier = raw_sample;
            *consecutive_samples = 1;
        }
    } else {
        *candidate_tier = raw_sample;
        *consecutive_samples = 0;
    }

    (next_tier, transitioned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_article_writer_and_cache_helpers() {
        assert_eq!(
            article_writer_format_result_filename(b"/tmp", b'/', 42, 7),
            b"/tmp/42.007"
        );
        assert_eq!(
            article_writer_format_direct_out_tmp(b"/dest", b'/', 42),
            b"/dest/42.out.tmp"
        );
        assert!(article_writer_is_within_dest_dir(
            b"/dest/job",
            b"/dest/job/file.rar",
            b'/',
            b'\\'
        ));
        assert!(!article_writer_is_within_dest_dir(
            b"/dest/job",
            b"/dest/job2/file.rar",
            b'/',
            b'\\'
        ));
        assert_eq!(article_writer_classify_completion_status(10, 10, 0, 0), 1);
        assert_eq!(article_writer_classify_completion_status(10, 8, 2, 0), 2);
        assert_eq!(article_writer_classify_completion_status(10, 8, 0, 0), 0);
        assert_eq!(
            article_writer_advance_and_check_range(false, 100, 50, 200),
            (150, false)
        );
        assert_eq!(
            article_writer_advance_and_check_range(false, 180, 50, 200),
            (230, true)
        );
        assert_eq!(
            article_writer_resolve_direct_write_ready(true, false, false, true, false),
            (true, true)
        );
        assert_eq!(
            article_writer_classify_setup_output_scenario(false, false),
            1
        );
        assert_eq!(
            article_writer_classify_setup_output_scenario(false, true),
            2
        );
        assert_eq!(
            article_writer_classify_setup_output_scenario(true, false),
            3
        );
        assert!(article_cache_can_flush_file(3, 0, false, false));
        assert!(!article_cache_can_flush_file(3, 1, false, false));
        assert!(article_cache_can_flush_file(3, 1, true, true));
        assert_eq!(article_cache_can_alloc(1000, 0, 500), (true, true));
        assert_eq!(article_cache_can_alloc(1000, 600, 500), (false, false));
        assert_eq!(calc_write_buffer_size(1024, 500_000), 500_000);
        assert_eq!(calc_write_buffer_size(512, 600_000), 512 * 1024);

        let mut cand = PRESSURE_NORMAL;
        let mut consec = 0;
        let (next1, trans1) =
            memory_monitor_step(PRESSURE_CRITICAL, PRESSURE_NORMAL, &mut cand, &mut consec);
        assert_eq!(next1, PRESSURE_CRITICAL);
        assert!(trans1);

        let (next2, trans2) =
            memory_monitor_step(PRESSURE_NORMAL, PRESSURE_CRITICAL, &mut cand, &mut consec);
        assert_eq!(next2, PRESSURE_CRITICAL);
        assert!(!trans2);
        let (next3, trans3) =
            memory_monitor_step(PRESSURE_NORMAL, PRESSURE_CRITICAL, &mut cand, &mut consec);
        assert_eq!(next3, PRESSURE_NORMAL);
        assert!(trans3);
    }

    #[test]
    fn article_writer_full_suite_port_from_cpp() {
        use std::ffi::CString;
        #[cfg(unix)]
        use std::os::unix::ffi::OsStrExt;
        use std::path::Path;

        fn fs_stat(p: &[u8]) -> i32 {
            #[cfg(unix)]
            let path = Path::new(std::ffi::OsStr::from_bytes(p));
            #[cfg(not(unix))]
            let path = Path::new(std::str::from_utf8(p).unwrap_or(""));
            match std::fs::metadata(path) {
                Ok(m) => {
                    if m.is_file() {
                        1
                    } else if m.is_dir() {
                        2
                    } else {
                        0
                    }
                }
                Err(e) => -e.raw_os_error().unwrap_or(2),
            }
        }

        // 1. ForcedDirectWriteKeepsExistingOutputInCollectionDirectory
        {
            let dir = std::env::temp_dir().join(format!(
                "nzbget-artwriter-force-direct-{}-{}",
                std::process::id(),
                1
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let output_path = dir.join("part151.rar");
            std::fs::write(&output_path, b"existing archive bytes").unwrap();

            #[cfg(unix)]
            let dir_bytes = dir.as_os_str().as_bytes();
            #[cfg(not(unix))]
            let dir_bytes = dir.to_string_lossy().as_bytes().to_vec();
            #[cfg(unix)]
            let out_bytes = output_path.as_os_str().as_bytes();
            #[cfg(not(unix))]
            let out_bytes = output_path.to_string_lossy().as_bytes().to_vec();

            let built = article_writer_build_output_filenames(
                b"/tmp",
                dir_bytes,
                crate::paths::PATH_SEPARATOR,
                1,
                1,
                false,
                true,
                out_bytes,
                true,
                b"part151.rar",
                |p| fs_stat(p) == 1,
            )
            .unwrap();
            assert_eq!(built.output_filename.as_deref(), Some(out_bytes));
            assert!(!built.update_file_info_output_filename);

            let mut opened_handle: Option<std::fs::File> = None;
            let setup = article_writer_execute_setup_output_file(
                dir_bytes,
                b"part151.rar",
                crate::paths::PATH_SEPARATOR,
                false,
                true,
                true,
                built.output_filename.as_deref().unwrap(),
                |a, b| a == b,
                |d, f| {
                    #[cfg(unix)]
                    {
                        let dc = CString::new(d).unwrap();
                        let fc = CString::new(f).unwrap();
                        crate::fsops::make_unique_filename(&dc, &fc, &fs_stat)
                    }
                    #[cfg(not(unix))]
                    {
                        [d, &[crate::paths::PATH_SEPARATOR], f].concat()
                    }
                },
                |p| fs_stat(p) == 1,
                |p| {
                    #[cfg(unix)]
                    let path = Path::new(std::ffi::OsStr::from_bytes(p));
                    #[cfg(not(unix))]
                    let path = Path::new(std::str::from_utf8(p).unwrap_or(""));
                    std::fs::create_dir_all(path).is_ok()
                },
                |p| {
                    #[cfg(unix)]
                    let path = Path::new(std::ffi::OsStr::from_bytes(p));
                    #[cfg(not(unix))]
                    let path = Path::new(std::str::from_utf8(p).unwrap_or(""));
                    std::fs::remove_file(path).is_ok()
                },
                |p, read_write| {
                    #[cfg(unix)]
                    let path = Path::new(std::ffi::OsStr::from_bytes(p));
                    #[cfg(not(unix))]
                    let path = Path::new(std::str::from_utf8(p).unwrap_or(""));
                    let res = if read_write {
                        std::fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .open(path)
                    } else {
                        std::fs::OpenOptions::new()
                            .write(true)
                            .create(true)
                            .truncate(true)
                            .open(path)
                    };
                    opened_handle = res.ok();
                    opened_handle.is_some()
                },
                |p| {
                    #[cfg(unix)]
                    let path = Path::new(std::ffi::OsStr::from_bytes(p));
                    #[cfg(not(unix))]
                    let path = Path::new(std::str::from_utf8(p).unwrap_or(""));
                    std::fs::create_dir(path).is_ok()
                },
            );
            assert!(setup.ok);
            drop(opened_handle);
            assert_eq!(setup.final_path, out_bytes);
            assert_eq!(setup.temp_path, out_bytes);

            let cleanup = article_writer_execute_cleanup_old_data(
                true,
                dir_bytes,
                &setup.final_path,
                &setup.updated_output_filename,
                false,
                true,
                crate::paths::PATH_SEPARATOR,
                crate::paths::ALT_PATH_SEPARATOR,
                &[(0, Some(built.result_filename.as_slice()))],
                |a, b| a == b,
                |p| fs_stat(p) == 1,
                |p| {
                    #[cfg(unix)]
                    let path = Path::new(std::ffi::OsStr::from_bytes(p));
                    #[cfg(not(unix))]
                    let path = Path::new(std::str::from_utf8(p).unwrap_or(""));
                    std::fs::remove_file(path).is_ok()
                },
                |from, to| {
                    #[cfg(unix)]
                    let src = Path::new(std::ffi::OsStr::from_bytes(from));
                    #[cfg(not(unix))]
                    let src = Path::new(std::str::from_utf8(from).unwrap_or(""));
                    #[cfg(unix)]
                    let dst = Path::new(std::ffi::OsStr::from_bytes(to));
                    #[cfg(not(unix))]
                    let dst = Path::new(std::str::from_utf8(to).unwrap_or(""));
                    std::fs::rename(src, dst).is_ok()
                },
                |d| {
                    #[cfg(unix)]
                    let path = Path::new(std::ffi::OsStr::from_bytes(d));
                    #[cfg(not(unix))]
                    let path = Path::new(std::str::from_utf8(d).unwrap_or(""));
                    std::fs::read_dir(path)
                        .map(|mut it| it.next().is_none())
                        .unwrap_or(false)
                },
                |d| {
                    #[cfg(unix)]
                    let path = Path::new(std::ffi::OsStr::from_bytes(d));
                    #[cfg(not(unix))]
                    let path = Path::new(std::str::from_utf8(d).unwrap_or(""));
                    std::fs::remove_dir(path).is_ok()
                },
            );
            assert!(!cleanup.move_failed);
            assert_eq!(cleanup.checked_old_dest_dir, None);
            assert!(!cleanup.clear_output_filename);
            assert!(output_path.exists());
            assert!(!dir.join("Release title").exists());
            assert_eq!(
                std::fs::read(&output_path).unwrap(),
                b"existing archive bytes"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }

        // 2. DirectWritePreservesUnrelatedExistingOutputInCollectionDirectory
        {
            let dir = std::env::temp_dir().join(format!(
                "nzbget-artwriter-direct-unrelated-{}-{}",
                std::process::id(),
                2
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let existing_path = dir.join("part151.rar");
            std::fs::write(&existing_path, b"unrelated existing archive bytes").unwrap();
            let temp_out_path = dir.join("42.out.tmp");
            std::fs::write(&temp_out_path, b"newly downloaded archive bytes").unwrap();

            #[cfg(unix)]
            let dir_bytes = dir.as_os_str().as_bytes();
            #[cfg(not(unix))]
            let dir_bytes = dir.to_string_lossy().as_bytes().to_vec();
            #[cfg(unix)]
            let existing_bytes = existing_path.as_os_str().as_bytes();
            #[cfg(not(unix))]
            let existing_bytes = existing_path.to_string_lossy().as_bytes().to_vec();
            #[cfg(unix)]
            let temp_out_bytes = temp_out_path.as_os_str().as_bytes();
            #[cfg(not(unix))]
            let temp_out_bytes = temp_out_path.to_string_lossy().as_bytes().to_vec();

            let built = article_writer_build_output_filenames(
                b"/tmp",
                dir_bytes,
                crate::paths::PATH_SEPARATOR,
                42,
                1,
                true,
                false,
                b"",
                true,
                b"part151.rar",
                |p| fs_stat(p) == 1,
            )
            .unwrap();
            assert_eq!(built.output_filename.as_deref(), Some(temp_out_bytes));
            assert!(built.update_file_info_output_filename);

            let mut opened_handle: Option<std::fs::File> = None;
            let setup = article_writer_execute_setup_output_file(
                dir_bytes,
                b"part151.rar",
                crate::paths::PATH_SEPARATOR,
                false,
                true,
                false,
                built.output_filename.as_deref().unwrap(),
                |a, b| a == b,
                |d, f| {
                    #[cfg(unix)]
                    {
                        let dc = CString::new(d).unwrap();
                        let fc = CString::new(f).unwrap();
                        crate::fsops::make_unique_filename(&dc, &fc, &fs_stat)
                    }
                    #[cfg(not(unix))]
                    {
                        [
                            d,
                            &[crate::paths::PATH_SEPARATOR],
                            b"part151.duplicate1.rar",
                        ]
                        .concat()
                    }
                },
                |p| fs_stat(p) == 1,
                |p| {
                    #[cfg(unix)]
                    let path = Path::new(std::ffi::OsStr::from_bytes(p));
                    #[cfg(not(unix))]
                    let path = Path::new(std::str::from_utf8(p).unwrap_or(""));
                    std::fs::create_dir_all(path).is_ok()
                },
                |p| {
                    #[cfg(unix)]
                    let path = Path::new(std::ffi::OsStr::from_bytes(p));
                    #[cfg(not(unix))]
                    let path = Path::new(std::str::from_utf8(p).unwrap_or(""));
                    std::fs::remove_file(path).is_ok()
                },
                |p, read_write| {
                    #[cfg(unix)]
                    let path = Path::new(std::ffi::OsStr::from_bytes(p));
                    #[cfg(not(unix))]
                    let path = Path::new(std::str::from_utf8(p).unwrap_or(""));
                    let res = if read_write {
                        std::fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .open(path)
                    } else {
                        std::fs::OpenOptions::new()
                            .write(true)
                            .create(true)
                            .truncate(true)
                            .open(path)
                    };
                    opened_handle = res.ok();
                    opened_handle.is_some()
                },
                |p| {
                    #[cfg(unix)]
                    let path = Path::new(std::ffi::OsStr::from_bytes(p));
                    #[cfg(not(unix))]
                    let path = Path::new(std::str::from_utf8(p).unwrap_or(""));
                    std::fs::create_dir(path).is_ok()
                },
            );
            assert!(setup.ok);
            drop(opened_handle);
            assert_ne!(setup.final_path, existing_bytes);
            assert!(setup.final_path.ends_with(b"part151.duplicate1.rar"));
            assert_eq!(setup.temp_path, temp_out_bytes);
            assert_eq!(
                std::fs::read(&existing_path).unwrap(),
                b"unrelated existing archive bytes"
            );

            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn create_output_file_move_completed_files_and_process_articles_work() {
        let dir =
            std::env::temp_dir().join(format!("nzbget_awc_batch217_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let out_file = dir.join("old_dest").join("sub").join("file1.bin");
        let out_bytes = out_file.to_string_lossy().as_bytes().to_vec();
        article_writer_create_output_file(&out_bytes, 128).unwrap();
        assert_eq!(std::fs::metadata(&out_file).unwrap().len(), 128);

        let old_dest = dir.join("old_dest");
        let new_dest = dir.join("new_dest");
        let mut errors = Vec::new();
        let ok = article_writer_move_completed_files(
            new_dest.to_string_lossy().as_bytes(),
            old_dest.to_string_lossy().as_bytes(),
            &[b"sub/file1.bin" as &[u8]],
            |err| errors.push(err.to_vec()),
            || false,
        );
        assert!(ok);
        assert!(errors.is_empty());
        assert!(new_dest.join("sub").join("file1.bin").exists());
        assert!(!old_dest.exists());

        let mut discarded = Vec::new();
        let mut written = Vec::new();
        let items = [
            ArticleWriterProcessItem {
                segment_offset: 0,
                segment_size: 4,
                crc: 0x1111_2222,
                part_number: 1,
                dupe_fallback_round: 0,
                segment_content: Some(b"abcd"),
                result_filename: None,
            },
            ArticleWriterProcessItem {
                segment_offset: 4,
                segment_size: 4,
                crc: 0x3333_4444,
                part_number: 2,
                dupe_fallback_round: 0,
                segment_content: Some(b"efgh"),
                result_filename: None,
            },
        ];
        let (crc, commit_error, failed_delta) = article_writer_process_articles(
            &items,
            2,
            b"NZB/file1.bin",
            b"/tmp/file1.bin",
            false,
            true,
            false,
            true,
            || 0,
            |_off| true,
            |buf| {
                written.extend_from_slice(buf);
                buf.len() as i64
            },
            |idx| discarded.push(idx),
            |_msg| {},
        );
        assert!(!commit_error);
        assert_eq!(failed_delta, 0);
        assert_ne!(crc, 0);
        assert_eq!(written, b"abcdefgh");
        assert_eq!(discarded, vec![0, 1]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// DirectWrite off: an article temporary copied into the output short (here a write that
    /// stops part way) is counted, so live PAR stops trusting its verified slices. A whole copy
    /// counts nothing.
    #[test]
    fn a_short_article_temporary_copy_is_counted() {
        let dir = std::env::temp_dir().join(format!("rustyget-short-copy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("file.001");
        let b = dir.join("file.002");
        std::fs::write(&a, vec![1u8; 100]).unwrap();
        std::fs::write(&b, vec![2u8; 100]).unwrap();
        let (a_name, b_name) = (a.to_string_lossy().into_owned(), b.to_string_lossy().into_owned());
        let item = |offset: i64, part: i32, name: &'static str| ArticleWriterProcessItem {
            segment_offset: offset,
            segment_size: 100,
            crc: 0,
            part_number: part,
            dupe_fallback_round: 0,
            segment_content: None,
            result_filename: Some(name.as_bytes()),
        };
        let a_static: &'static str = Box::leak(a_name.into_boxed_str());
        let b_static: &'static str = Box::leak(b_name.into_boxed_str());
        let items = [item(0, 1, a_static), item(100, 2, b_static)];
        let run = |budget: i64| {
            let pos = std::cell::Cell::new(0i64);
            let mut left = budget;
            article_writer_process_articles_counted(
                &items,
                2,
                b"NZB/file",
                b"/tmp/file",
                false,
                false,
                false,
                false,
                || pos.get(),
                |_| true,
                |buf| {
                    let n = (buf.len() as i64).min(left);
                    left -= n;
                    pos.set(pos.get() + n);
                    n
                },
                |_| {},
                |_| {},
            )
        };
        let (_, commit_error, failed_delta, short) = run(200);
        assert!(!commit_error);
        assert_eq!((failed_delta, short), (0, 0), "whole copies count nothing");
        let (_, _, _, short) = run(150);
        assert_eq!(short, 1, "the second temporary was copied short");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_preallocation_cannot_truncate_certified_bytes() {
        use std::os::unix::ffi::OsStrExt;
        let dir = std::env::temp_dir().join(format!(
            "rustyget-preallocate-sealed-{}",
            std::process::id()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("part40.rar");
        std::fs::write(&path, b"repaired").unwrap();
        let context =
            crate::parlive::source_write_context(-1900232, 40, &dir, b"part40.rar").unwrap();
        let gate = crate::parlive::download_writes(-1900232, &dir).unwrap();
        let generation = crate::parlive::SessionGeneration(1);
        gate.advance_generation(generation).unwrap();
        gate.begin_repair(
            generation,
            vec![crate::parlive::WriterTarget {
                file_id: 40,
                path: path.clone(),
            }],
            crate::parlive::reserve_control(-1900232, 4096, 500 << 20).unwrap(),
        )
        .unwrap()
        .publish(&[(40, 0)], || ())
        .unwrap();
        assert!(article_writer_create_output_file_guarded(
            path.as_os_str().as_bytes(),
            4096,
            &context
        )
        .is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"repaired");
        assert!(gate.is_current_generation(generation));
        crate::parlive::forget_download_writes(-1900232);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn live_cache_flush_cannot_overwrite_a_certified_target() {
        use std::os::unix::ffi::OsStrExt;
        let dir =
            std::env::temp_dir().join(format!("rustyget-cache-sealed-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("part40.rar");
        std::fs::write(&path, b"original").unwrap();
        let context =
            crate::parlive::source_write_context(-1900230, 40, &dir, b"part40.rar").unwrap();
        let gate = crate::parlive::download_writes(-1900230, &dir).unwrap();
        let generation = crate::parlive::SessionGeneration(1);
        gate.advance_generation(generation).unwrap();
        let lease = gate
            .begin_repair(
                generation,
                vec![crate::parlive::WriterTarget {
                    file_id: 40,
                    path: path.clone(),
                }],
                crate::parlive::reserve_control(-1900230, 4096, 500 << 20).unwrap(),
            )
            .unwrap();
        std::fs::write(&path, b"repaired").unwrap();
        lease.publish(&[(40, 0)], || ()).unwrap();
        let mut discarded = Vec::new();
        let mut skipped = Vec::new();
        let items = [ArticleWriterFlushItem {
            segment_offset: 0,
            segment_size: 8,
            segment_content: b"late-old",
            result_filename: None,
        }];
        let result = article_writer_flush_cache_guarded(
            &items,
            true,
            false,
            path.as_os_str().as_bytes(),
            &context,
            || false,
            |idx| discarded.push(idx),
            |idx| skipped.push(idx),
            |_| panic!("a certified drop is not a failed write"),
            |_| panic!("certified discard is expected"),
        );
        assert_eq!(result, (1, 8));
        assert_eq!(discarded, [0]);
        assert_eq!(skipped, [0], "a certified drop is reported as not written");
        assert_eq!(std::fs::read(&path).unwrap(), b"repaired");
        assert!(gate.is_current_generation(generation));
        crate::parlive::forget_download_writes(-1900230);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Two files whose names differ only in non-ASCII characters, in one folder: live PAR has
    /// certified one. The other's cached articles must be written, not dropped as "already
    /// certified" (they were counted and discarded, so their bytes were lost). A name that
    /// really is the certified file (a hard link here, as case folding or normalization would
    /// give) is still protected.
    #[test]
    fn live_cache_flush_writes_an_uncertified_file_with_a_similar_non_ascii_name() {
        use std::os::unix::ffi::OsStrExt;
        let dir = std::env::temp_dir().join(format!("rustyget-cache-nonascii-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let certified = dir.join("Ärger.part40.rar");
        let other = dir.join("Örger.part41.rar");
        std::fs::write(&certified, b"original").unwrap();
        std::fs::write(&other, vec![0u8; 8]).unwrap();
        let gate = crate::parlive::download_writes(-1900233, &dir).unwrap();
        let generation = crate::parlive::SessionGeneration(1);
        gate.advance_generation(generation).unwrap();
        let lease = gate
            .begin_repair(
                generation,
                vec![crate::parlive::WriterTarget {
                    file_id: 40,
                    path: certified.clone(),
                }],
                crate::parlive::reserve_control(-1900233, 4096, 500 << 20).unwrap(),
            )
            .unwrap();
        std::fs::write(&certified, b"repaired").unwrap();
        lease.publish(&[(40, 0)], || ()).unwrap();
        let flush = |path: &std::path::Path, file_id: i32, content: &'static [u8]| {
            let name = path.file_name().unwrap().as_bytes().to_vec();
            let context =
                crate::parlive::source_write_context(-1900233, file_id, &dir, &name).unwrap();
            let items = [ArticleWriterFlushItem {
                segment_offset: 0,
                segment_size: content.len() as i32,
                segment_content: content,
                result_filename: None,
            }];
            let mut skipped = Vec::new();
            let mut errors = Vec::new();
            let result = article_writer_flush_cache_guarded(
                &items,
                true,
                false,
                path.as_os_str().as_bytes(),
                &context,
                || false,
                |_| {},
                |idx| skipped.push(idx),
                |_| panic!("the write succeeds"),
                |msg| errors.push(msg.to_vec()),
            );
            (result, skipped, errors)
        };
        let (result, skipped, errors) = flush(&other, 41, b"new-data");
        assert_eq!(result, (1, 8));
        assert!(skipped.is_empty(), "the uncertified file's article is not dropped");
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(std::fs::read(&other).unwrap(), b"new-data", "and it is written");
        assert_eq!(std::fs::read(&certified).unwrap(), b"repaired");
        // The certified file under another non-ASCII name stays sealed.
        let alias = dir.join("Ärger-link.part40.rar");
        std::fs::hard_link(&certified, &alias).unwrap();
        let (_, skipped, _) = flush(&alias, 42, b"late-old");
        assert_eq!(skipped, [0], "the same file is still protected");
        assert_eq!(std::fs::read(&certified).unwrap(), b"repaired");
        crate::parlive::forget_download_writes(-1900233);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn live_cache_flush_failure_cancels_before_callbacks() {
        use std::os::unix::ffi::OsStrExt;
        let dir = std::env::temp_dir().join(format!("rustyget-cache-error-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("absent.rar");
        let context =
            crate::parlive::source_write_context(-1900231, 41, &dir, b"absent.rar").unwrap();
        let gate = crate::parlive::download_writes(-1900231, &dir).unwrap();
        let generation = crate::parlive::SessionGeneration(2);
        gate.advance_generation(generation).unwrap();
        let items = [ArticleWriterFlushItem {
            segment_offset: 0,
            segment_size: 4,
            segment_content: b"data",
            result_filename: None,
        }];
        let mut errors = 0;
        let mut uncommitted = Vec::new();
        let result = article_writer_flush_cache_guarded(
            &items,
            true,
            false,
            path.as_os_str().as_bytes(),
            &context,
            || false,
            |_| assert_eq!(gate.status().active_writers, 0),
            |_| panic!("a failed write is not a certified drop"),
            |idx| uncommitted.push(idx),
            |_| {
                assert_eq!(gate.status().active_writers, 0);
                assert!(!gate.is_current_generation(generation));
                errors += 1;
            },
        );
        assert_eq!(result, (1, 0));
        assert_eq!(errors, 1);
        assert_eq!(uncommitted, [0], "the failed article is handed back to be downloaded again");
        assert!(!path.exists());
        crate::parlive::forget_download_writes(-1900231);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn flush_cache_post_process_and_finish_disk_ops_work() {
        let dir =
            std::env::temp_dir().join(format!("nzbget_awc_batch218_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let part1 = dir.join("1.001");
        let part1_bytes = part1.to_string_lossy().as_bytes().to_vec();
        let mut discarded = Vec::new();
        let mut errs = Vec::new();
        let flush_items = [ArticleWriterFlushItem {
            segment_offset: 0,
            segment_size: 5,
            segment_content: b"hello",
            result_filename: Some(&part1_bytes),
        }];
        let (flushed_cnt, flushed_sz) = article_writer_flush_cache(
            &flush_items,
            false,
            false,
            b"",
            || false,
            |idx| discarded.push(idx),
            |e| errs.push(e.to_vec()),
        );
        assert_eq!(flushed_cnt, 1);
        assert_eq!(flushed_sz, 5);
        assert_eq!(discarded, vec![0]);
        assert!(errs.is_empty());
        assert_eq!(std::fs::read(&part1).unwrap(), b"hello");

        let tmp_part = dir.join("2.001.tmp");
        let res_part = dir.join("2.001");
        std::fs::write(&tmp_part, b"world").unwrap();
        article_writer_finish_disk_ops(
            true,
            false,
            false,
            false,
            false,
            tmp_part.to_string_lossy().as_bytes(),
            res_part.to_string_lossy().as_bytes(),
            |e| errs.push(e.to_vec()),
        );
        assert!(errs.is_empty());
        assert!(!tmp_part.exists());
        assert_eq!(std::fs::read(&res_part).unwrap(), b"world");

        let (updated_ofn, clear_and_ret) = article_writer_post_process_rename_and_hardlink(
            b"orig.bin",
            b"renamed.bin",
            dir.to_string_lossy().as_bytes(),
            res_part.to_string_lossy().as_bytes(),
            res_part.to_string_lossy().as_bytes(),
            false,
            true,
            |e| errs.push(e.to_vec()),
        );
        assert!(errs.is_empty());
        assert!(!clear_and_ret);
        assert!(updated_ofn.is_some());
        assert_eq!(std::fs::read(dir.join("renamed.bin")).unwrap(), b"world");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn direct_write_cache_flushes_after_a_small_burst_not_at_the_ceiling() {
        const MIB: usize = 1024 * 1024;
        let limit = 1024 * MIB;
        // DirectWrite on 1024 MiB cache holds up to 128 MiB (ArticleCache/4 capped at 128 MiB).
        let (flush, everything, _) =
            article_cache_should_flush(40 * MIB, limit, PRESSURE_NORMAL, false, 0, false, true);
        assert!(!flush && !everything);
        let (flush, everything, _) =
            article_cache_should_flush(130 * MIB, limit, PRESSURE_NORMAL, false, 0, false, true);
        assert!(flush && everything);
        // On 256 MiB cache, hold scales to ArticleCache/4 = 64 MiB.
        let (flush, _, _) =
            article_cache_should_flush(50 * MIB, 256 * MIB, PRESSURE_NORMAL, false, 0, false, true);
        assert!(!flush);
        let (flush, everything, _) =
            article_cache_should_flush(65 * MIB, 256 * MIB, PRESSURE_NORMAL, false, 0, false, true);
        assert!(flush && everything);
        // On 64 MiB cache, hold clamps to 32 MiB minimum.
        let (flush, everything, _) =
            article_cache_should_flush(33 * MIB, 64 * MIB, PRESSURE_NORMAL, false, 0, false, true);
        assert!(flush && everything);
        // Without DirectWrite the cache still fills to 90% of ArticleCache.
        let (flush, everything, _) =
            article_cache_should_flush(130 * MIB, limit, PRESSURE_NORMAL, false, 0, false, false);
        assert!(!flush && !everything);
        // A smaller ArticleCache stays the ceiling under DirectWrite (90% of 20 MiB = 18 MiB).
        let (flush, everything, _) =
            article_cache_should_flush(19 * MIB, 20 * MIB, PRESSURE_NORMAL, false, 0, false, true);
        assert!(flush && everything);
    }

    #[test]
    fn article_cache_flush_priority_skips_idle_probes_and_prefers_wanted_completed_largest() {
        // Idle 1-article incomplete DirectRename probe stays in RAM unless flush_everything.
        assert_eq!(article_cache_flush_priority(1, 0, 1, 147, false, false, false), None);
        // Completed 1-article file (e.g. par2 index) flushes at tier 4.
        let complete_small = article_cache_flush_priority(1, 0, 1, 1, false, false, false);
        assert_eq!(complete_small, Some((4, 1)));
        // Live-wanted offset in cache beats everything else (tier 5).
        let wanted = article_cache_flush_priority(2, 10, 5, 147, false, true, false);
        assert_eq!(wanted, Some((5, 2)));
        assert!(wanted > complete_small);
        // Front unpack volume batch (tier 3) preempts idle partial (tier 2) behind completed/wanted.
        let complete_vol = article_cache_flush_priority(147, 0, 147, 147, true, false, false);
        let front_batch = article_cache_flush_priority(8, 6, 10, 147, false, false, true);
        let idle_partial = article_cache_flush_priority(20, 0, 20, 147, true, false, false);
        let big_active = article_cache_flush_priority(120, 15, 120, 147, true, false, false);
        let tiny_active = article_cache_flush_priority(2, 15, 2, 147, true, false, false);
        assert_eq!(front_batch, Some((3, 8)));
        assert!(wanted > complete_vol);
        assert!(complete_vol > front_batch);
        assert!(front_batch > idle_partial);
        assert!(idle_partial > big_active);
        assert!(big_active > tiny_active);
        // Under flush_everything, 1-article probe is eligible at lowest priority behind larger files.
        let probe_forced = article_cache_flush_priority(1, 0, 1, 147, true, false, false);
        assert_eq!(probe_forced, Some((1, 1)));
        assert!(big_active > probe_forced);
    }

    #[test]
    fn should_defer_direct_write_create_only_for_cached_non_main_probes() {
        assert!(should_defer_direct_write_create(true, false, false, false, 1, 147, 0, true));
        // Main archive (part001) creates immediately for DirectUnpack startup.
        assert!(!should_defer_direct_write_create(true, false, false, true, 1, 147, 0, true));
        // Non-cached (direct to disk) or already initialized never defers.
        assert!(!should_defer_direct_write_create(false, false, false, false, 1, 147, 0, true));
        assert!(!should_defer_direct_write_create(true, false, true, false, 1, 147, 0, true));
        // Second article or single-article file creates immediately.
        assert!(!should_defer_direct_write_create(true, false, false, false, 2, 147, 0, true));
        assert!(!should_defer_direct_write_create(true, false, false, false, 1, 1, 0, true));
        // Outside DirectRename probing (all_first already set), real downloads create normally.
        assert!(!should_defer_direct_write_create(true, false, false, false, 1, 147, 0, false));
    }
}
