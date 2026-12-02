//! FileSystem's file operations (FileSystem.cpp, POSIX): FileExists,
//! DirectoryExists, ForceDirectories, MakeUniqueFilename and ExpandHomePath,
//! and the error text of GetLastErrorMessage.

use std::ffi::{c_char, c_int, CStr, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

extern "C" {
    // These libcs export the GNU ABI as strerror_r and the XSI ABI under
    // __xpg_strerror_r. In particular, Cygwin has an empty target_env.
    // Other POSIX libcs (including musl and the BSDs) use strerror_r for XSI.
    #[cfg_attr(
        any(target_env = "gnu", target_env = "uclibc", target_os = "cygwin"),
        link_name = "__xpg_strerror_r"
    )]
    fn strerror_r(errnum: c_int, buf: *mut c_char, len: usize) -> c_int;
}

/// BString<1024>'s capacity
const BSTRING_MAX: usize = 1023;

pub(crate) fn path(p: &[u8]) -> &Path {
    let nul = p.iter().position(|&b| b == 0).unwrap_or(p.len());
    Path::new(OsStr::from_bytes(&p[..nul]))
}

/// Hints the OS to start asynchronous writeback of `[offset, offset + len)` without waiting
/// or issuing a storage flush barrier, keeping dirty page cache bounded during multi-GiB
/// streaming writes so the final `sync_all()` only flushes a small tail. Best-effort no-op
/// outside Linux.
pub(crate) fn hint_writeback(file: &std::fs::File, offset: u64, len: u64) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        if len == 0 {
            return;
        }
        if let (Ok(off), Ok(n)) = (libc::off64_t::try_from(offset), libc::off64_t::try_from(len)) {
            // SAFETY: `file` owns a live file descriptor for the duration of this call, and
            // `SYNC_FILE_RANGE_WRITE` is a non-blocking writeback hint on valid ranges.
            unsafe {
                let _ = libc::sync_file_range(file.as_raw_fd(), off, n, libc::SYNC_FILE_RANGE_WRITE);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (file, offset, len);
}

pub(crate) fn path_to_bytes(p: &Path) -> &[u8] {
    p.as_os_str().as_bytes()
}

pub(crate) fn posix_stat(p: &[u8]) -> i32 {
    match std::fs::metadata(path(p)) {
        Ok(m) if m.is_file() => 1,
        Ok(m) if m.is_dir() => 2,
        Ok(_) => 0,
        Err(e) => {
            let err = e.raw_os_error().unwrap_or(1);
            set_last_errno(err);
            -err
        }
    }
}

pub(crate) fn list_dir_entries(dir: &[u8]) -> Vec<Vec<u8>> {
    let mut entries = Vec::new();
    let Ok(rd) = std::fs::read_dir(path(dir)) else {
        return entries;
    };
    for entry in rd.flatten() {
        entries.push(entry.file_name().as_bytes().to_vec());
    }
    entries
}

/// The text of an errno value, cut to BString<1024> (GetLastErrorMessage).
pub fn error_message(errnum: i32) -> Vec<u8> {
    let mut buf = [0u8; BSTRING_MAX + 1];
    // The C++ passes msg.Capacity(), 1023 including the terminator, rather
    // than sizeof(msg). Keep that cut, including on ERANGE or unknown errors.
    unsafe { strerror_r(errnum, buf.as_mut_ptr().cast(), BSTRING_MAX) };
    CStr::from_bytes_until_nul(&buf)
        .map(|c| c.to_bytes().to_vec())
        .unwrap_or_default()
}

/// A native stat callback returns -errno on failure, 1 for a regular file,
/// 2 for a directory, and 0 for another file type. Use the caller's stat ABI:
/// std::fs::metadata may use statx, changing errno and 32-bit overflow behavior.
pub type Stat<'a> = dyn Fn(&[u8]) -> i32 + 'a;

/// FileSystem::FileExists: a regular file (following links).
pub fn file_exists(p: &[u8], stat: &Stat<'_>) -> bool {
    stat(p) == 1
}

/// FileSystem::DirectoryExists: a directory (following links).
pub fn directory_exists(p: &[u8], stat: &Stat<'_>) -> bool {
    stat(p) == 2
}

fn bstring(s: &[u8]) -> Vec<u8> {
    s[..s.len().min(BSTRING_MAX)].to_vec()
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// FileSystem::ForceDirectories (POSIX): creates `path` and its missing
/// parents; on failure the message is in `errmsg`.
pub fn force_directories(orig: &[u8], errmsg: &mut Vec<u8>, stat: &Stat<'_>) -> bool {
    errmsg.clear();
    let mut norm = bstring(orig);
    crate::paths::normalize_path_separators(&mut norm);
    if norm.last() == Some(&b'/') {
        norm.pop();
    }
    let st = stat(&norm);
    match st {
        e if e < 0 && e != -ENOENT => {
            let e = -e;
            *errmsg = cat(&[
                b"could not read information for directory ",
                &norm,
                b": errno ",
                e.to_string().as_bytes(),
                b", ",
                &error_message(e),
            ]);
            return false;
        }
        kind if kind >= 0 && kind != 2 => {
            *errmsg = cat(&[b"path ", &norm, b" is not a directory"]);
            return false;
        }
        _ => {}
    }
    if st < 0 {
        if let Some(slash) = norm.iter().rposition(|&b| b == b'/') {
            let parent = &norm[..slash];
            // an empty parent is the root: it exists, and mkdir("") would only
            // hide the real error behind "could not create directory : ..."
            if !parent.is_empty() && parent.len() != orig.len() && !force_directories(parent, errmsg, stat) {
                return false;
            }
        }
        if let Err(e) = std::fs::DirBuilder::new().mode(0o777).create(path(&norm)) {
            let e = e.raw_os_error().unwrap_or(0);
            if e != EEXIST {
                *errmsg = cat(&[
                    b"could not create directory ",
                    &norm,
                    b": ",
                    &error_message(e),
                ]);
                return false;
            }
        }
        match stat(&norm) {
            e if e < 0 => {
                let e = -e;
                *errmsg = cat(&[
                    b"could not read information for directory ",
                    &norm,
                    b": ",
                    &error_message(e),
                ]);
                return false;
            }
            kind if kind >= 0 && kind != 2 => {
                *errmsg = cat(&[b"path ", &norm, b" is not a directory"]);
                return false;
            }
            _ => {}
        }
    }
    true
}

// ENOENT and EEXIST: the same on Linux, the BSDs and macOS
const ENOENT: i32 = 2;
const EEXIST: i32 = 17;

/// FileSystem::MakeUniqueFilename: `dir/basename`, or the first free
/// `dir/name.duplicateN.ext` (a par2 volume keeps its `.volNN+MM.par2`).
pub fn make_unique_filename(dir: &CStr, basename: &CStr, stat: &Stat<'_>) -> Vec<u8> {
    let base = basename.to_bytes();
    let mut result = cat(&[dir.to_bytes(), b"/", base]);
    let mut n = 0;
    while file_exists(&result, stat) {
        n += 1;
        match base.iter().rposition(|&b| b == b'.').filter(|&e| e > 0) {
            Some(ext_at) => {
                let mut without = bstring(base);
                without.truncate(ext_at.min(BSTRING_MAX));
                let mut ext = &base[ext_at..];
                if ext.eq_ignore_ascii_case(b".par2") {
                    if let Some(vol) = without.iter().rposition(|&b| b == b'.').filter(|&v| v > 0) {
                        let tail = &without[vol..];
                        if tail.len() >= 4 && tail[..4].eq_ignore_ascii_case(b".vol") {
                            without.truncate(vol);
                            ext = &base[vol..];
                        }
                    }
                }
                result = cat(&[
                    dir.to_bytes(),
                    b"/",
                    &without,
                    b".duplicate",
                    n.to_string().as_bytes(),
                    ext,
                ]);
            }
            None => {
                result = cat(&[
                    dir.to_bytes(),
                    b"/",
                    base,
                    b".duplicate",
                    n.to_string().as_bytes(),
                ]);
            }
        }
    }
    result
}

/// FileSystem::ExpandHomePath: `~/` replaced by $HOME (or the user's home
/// directory), else the name as it is (empty for none).
pub fn expand_home_path(filename: Option<&CStr>, home: Option<&[u8]>) -> Vec<u8> {
    let Some(f) = filename else { return Vec::new() };
    let b = f.to_bytes();
    if b.starts_with(b"~/") {
        let Some(home) = home else { return b.to_vec() };
        let sep: &[u8] = if home.last() == Some(&b'/') {
            b""
        } else {
            b"/"
        };
        return cat(&[home, sep, &b[2..]]);
    }
    b.to_vec()
}

pub(crate) fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

#[allow(dead_code)]

/// `FileSystem::FileSize` (`daemon/util/FileSystem.cpp`):
/// Returns `stat(filename).st_size` on success, or `-1` on failure.
pub fn file_size(filename: &CStr) -> i64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path(filename.to_bytes())).map_or(-1, |m| m.size() as i64)
}

/// `FileSystem::DeleteFile` (`daemon/util/FileSystem.cpp`):
/// Removes `filename` via `unlink`.
pub fn delete_file(filename: &CStr) -> bool {
    unsafe { libc::unlink(filename.as_ptr()) == 0 }
}

/// `FileSystem::CreateDirectoryExclusive` (`daemon/util/FileSystem.cpp`):
/// Creates `dir_filename` via `mkdir(..., 0o777)`, failing if it already exists or is a symlink.
pub fn create_directory_exclusive(dir_filename: &CStr) -> bool {
    unsafe { libc::mkdir(dir_filename.as_ptr(), 0o777) == 0 }
}

/// `FileSystem::RemoveDirectory` (`daemon/util/FileSystem.cpp`):
/// Removes an empty directory via `rmdir`.
pub fn remove_directory(dir_filename: &CStr) -> bool {
    unsafe { libc::rmdir(dir_filename.as_ptr()) == 0 }
}

/// `DiskFile::Open` (`daemon/util/FileSystem.cpp`):
/// Opens `filename` with `O_CLOEXEC` and the mode-specific flags (`omRead`, `omReadWrite`, `omWrite`, `omAppend`).
pub fn open_cloexec_fd(
    filename: &CStr,
    mode: i32,
    om_read: i32,
    om_read_write: i32,
    om_write: i32,
) -> i32 {
    let flags = if mode == om_read {
        libc::O_RDONLY
    } else if mode == om_read_write {
        libc::O_RDWR
    } else if mode == om_write {
        libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC
    } else {
        libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND
    };
    unsafe { libc::open(filename.as_ptr(), flags | libc::O_CLOEXEC, 0o666 as libc::c_uint) }
}

/// `FileSystem::FlushFileBuffers` (`daemon/util/FileSystem.cpp`):
/// Flushes `file_descriptor` to disk (`F_FULLFSYNC` on macOS/iOS, `fdatasync` on Linux/Android, `fsync` elsewhere).
pub fn flush_file_buffers(file_descriptor: i32, errmsg: &mut Vec<u8>) -> bool {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let ret = unsafe {
        if libc::fcntl(file_descriptor, libc::F_FULLFSYNC) == -1 {
            1
        } else {
            0
        }
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let ret = unsafe { libc::fdatasync(file_descriptor) };
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        target_os = "android"
    )))]
    let ret = unsafe { libc::fsync(file_descriptor) };

    if ret != 0 {
        *errmsg = error_message(last_errno());
        false
    } else {
        true
    }
}

/// `FileSystem::FlushDirBuffers` (`daemon/util/FileSystem.cpp`):
/// Opens the parent directory of `filename` with `O_RDONLY | O_CLOEXEC` and flushes its buffers.
pub fn flush_dir_buffers(filename: &CStr, path_sep: u8, errmsg: &mut Vec<u8>) -> bool {
    let mut parent = crate::util::fs_extract_parent_dir_path(filename.to_bytes(), path_sep);
    parent.push(0);
    let Ok(parent_cstr) = CStr::from_bytes_with_nul(&parent) else {
        *errmsg = error_message(libc::EINVAL);
        return false;
    };
    let fd = open_cloexec_fd(parent_cstr, 0, 0, 1, 2);
    if fd == -1 {
        *errmsg = error_message(last_errno());
        return false;
    }
    let ok = flush_file_buffers(fd, errmsg);
    unsafe { libc::close(fd) };
    ok
}

/// `FileSystem::AllocateFile` (`daemon/util/FileSystem.cpp`):
/// Preallocates `filename` to `size` bytes via `truncate`, falling back to 16KB zero chunks.
pub fn allocate_file(filename: &CStr, size: i64, errmsg: &mut Vec<u8>) -> bool {
    errmsg.clear();
    let fd = open_cloexec_fd(filename, 3, 0, 1, 2);
    if fd == -1 {
        *errmsg = error_message(last_errno());
        return false;
    }
    unsafe { libc::close(fd) };

    unsafe { libc::truncate(filename.as_ptr(), size) };
    let mut ok = file_size(filename) == size;
    if !ok {
        unsafe { libc::truncate(filename.as_ptr(), 0) };
        let fd = open_cloexec_fd(filename, 3, 0, 1, 2);
        if fd == -1 {
            *errmsg = error_message(last_errno());
            return false;
        }
        let zeros = [0u8; 16 * 1024];
        let mut remaining = size;
        while remaining > 0 {
            let need = crate::util::fs_calc_allocate_chunk_size(remaining, zeros.len() as i64);
            let written = unsafe { libc::write(fd, zeros.as_ptr().cast(), need as usize) as i64 };
            if written != need {
                *errmsg = error_message(last_errno());
                unsafe { libc::close(fd) };
                return false;
            }
            remaining -= written;
        }
        unsafe { libc::close(fd) };
        ok = file_size(filename) == size;
        if !ok {
            *errmsg = b"created file has wrong size".to_vec();
        }
    }
    ok
}

/// `FileSystem::CopyFile` (`daemon/util/FileSystem.cpp`):
/// Copies `src_filename` to `dst_filename` in 50KB chunks with `O_CLOEXEC`, verifying size and
/// removing `dst_filename` on any read/write/close/size error.
pub fn copy_file(src_filename: &CStr, dst_filename: &CStr) -> bool {
    let in_fd = open_cloexec_fd(src_filename, 0, 0, 1, 2);
    if in_fd == -1 {
        return false;
    }
    let out_fd = open_cloexec_fd(dst_filename, 2, 0, 1, 2);
    if out_fd == -1 {
        let err = last_errno();
        unsafe { libc::close(in_fd) };
        set_last_errno(err);
        return false;
    }

    let mut buffer = vec![0u8; 1024 * 50];
    let mut ok = true;
    let mut copied: i64 = 0;
    let mut write_errno: i32 = 0;
    loop {
        let cnt = unsafe { libc::read(in_fd, buffer.as_mut_ptr().cast(), buffer.len()) as i64 };
        if cnt < 0 {
            let err = last_errno();
            if err == libc::EINTR {
                continue;
            }
            write_errno = err;
            ok = false;
            break;
        }
        if cnt == 0 {
            break;
        }
        let mut off = 0usize;
        let mut write_failed = false;
        while off < cnt as usize {
            let w =
                unsafe { libc::write(out_fd, buffer[off..].as_ptr().cast(), (cnt as usize) - off) };
            if w < 0 {
                let err = last_errno();
                if err == libc::EINTR {
                    continue;
                }
                write_errno = err;
                write_failed = true;
                break;
            }
            if w == 0 {
                write_errno = libc::EIO;
                write_failed = true;
                break;
            }
            off += w as usize;
        }
        if write_failed {
            ok = false;
            break;
        }
        copied += cnt;
    }

    unsafe { libc::close(in_fd) };
    let close_ok = unsafe { libc::close(out_fd) == 0 };
    if !close_ok && write_errno == 0 {
        write_errno = last_errno();
    }
    ok = close_ok
        && ok
        && crate::util::fs_is_copied_file_valid(close_ok, ok, copied, file_size(src_filename));
    if !ok {
        delete_file(dst_filename);
        if write_errno != 0 {
            set_last_errno(write_errno);
        }
    }
    ok
}

pub(crate) fn set_last_errno(err: i32) {
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    let errno = unsafe { libc::__error() };
    #[cfg(any(target_os = "openbsd", target_os = "netbsd", target_os = "android"))]
    let errno = unsafe { libc::__errno() };
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "android"
    )))]
    let errno = unsafe { libc::__errno_location() };
    unsafe { *errno = err };
}

/// `FileSystem::MoveFile` (`daemon/util/FileSystem.cpp`):
/// Renames `src_filename` to `dst_filename`, falling back to `copy_file` + `delete_file` on `EXDEV`.
pub fn move_file(src_filename: &CStr, dst_filename: &CStr) -> bool {
    let mut ok = unsafe { libc::rename(src_filename.as_ptr(), dst_filename.as_ptr()) == 0 };
    if crate::util::fs_should_fallback_move_to_copy(ok, last_errno(), libc::EXDEV) {
        ok = copy_file(src_filename, dst_filename) && delete_file(src_filename);
    }
    ok
}

/// Cross-device (`EXDEV`) fallback for `move_file_no_overwrite`:
/// creates `dst_filename` exclusively (`O_CREAT | O_EXCL`), copies in 16 KiB chunks,
/// verifies size, preserves permissions (`st_mode & 0o7777`), and removes `src_filename`.
/// Only removes `dst_filename` on failure if this call exclusively created it.
pub(crate) fn move_file_no_overwrite_exdev(
    src_filename: &CStr,
    dst_filename: &CStr,
) -> Result<(), i32> {
    copy_file_exclusive(src_filename, dst_filename)?;
    if unsafe { libc::unlink(src_filename.as_ptr()) } != 0 {
        let e = last_errno();
        let rm_err = if e == 0 { libc::EIO } else { e };
        unsafe { libc::unlink(dst_filename.as_ptr()) };
        set_last_errno(rm_err);
        return Err(rm_err);
    }
    Ok(())
}

/// Test hook: `RUSTYGET_TEST_MOVE_COPY_DELAY_MS` makes every cross-device copy of a
/// moved file take that much longer (after its first chunk, so a partial copy is on disk
/// meanwhile), as a copy of gigabytes onto another disk does
/// (6790: a bulk recategorize copied completed files for about 4 minutes). The
/// recatmoveslow and recatmovecrash scenarios set it; unset, it costs one load.
pub(crate) fn test_move_copy_delay() {
    static DELAY_MS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    let ms = *DELAY_MS.get_or_init(|| {
        std::env::var("RUSTYGET_TEST_MOVE_COPY_DELAY_MS")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
    });
    if ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}

/// The copy half of [`move_file_no_overwrite_exdev`]: creates `dst_filename`
/// exclusively, copies `src_filename` into it in 16 KiB chunks, verifies the size and
/// takes over the permissions. On failure the copy is removed; the source stays.
pub(crate) fn copy_file_exclusive(src_filename: &CStr, dst_filename: &CStr) -> Result<(), i32> {
    use std::os::unix::fs::MetadataExt;
    let src_meta = match std::fs::metadata(path(src_filename.to_bytes())) {
        Ok(m) => m,
        Err(e) => {
            let meta_err = e.raw_os_error().unwrap_or(libc::EIO);
            let meta_err = if meta_err == 0 { libc::EIO } else { meta_err };
            set_last_errno(meta_err);
            return Err(meta_err);
        }
    };
    let src_size = src_meta.size() as i64;
    let src_mode = (src_meta.mode() & 0o7777) as libc::mode_t;

    let in_fd = unsafe { libc::open(src_filename.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if in_fd == -1 {
        let e = last_errno();
        let open_err = if e == 0 { libc::EIO } else { e };
        set_last_errno(open_err);
        return Err(open_err);
    }

    let out_fd = unsafe {
        libc::open(
            dst_filename.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
            0o666u32,
        )
    };
    if out_fd == -1 {
        let e = last_errno();
        let open_err = if e == 0 { libc::EIO } else { e };
        unsafe { libc::close(in_fd) };
        set_last_errno(open_err);
        return Err(open_err);
    }

    let mut buf = [0u8; 16 * 1024];
    let mut total_copied: i64 = 0;
    let mut copy_err: i32 = 0;
    let mut delayed = false;
    loop {
        let r = unsafe { libc::read(in_fd, buf.as_mut_ptr().cast(), buf.len()) };
        if r < 0 {
            let e = last_errno();
            if e == libc::EINTR {
                continue;
            }
            copy_err = if e == 0 { libc::EIO } else { e };
            break;
        }
        if r == 0 {
            break;
        }
        let r_len = r as usize;
        let mut off = 0usize;
        while off < r_len {
            let w = unsafe { libc::write(out_fd, buf[off..r_len].as_ptr().cast(), r_len - off) };
            if w < 0 {
                let e = last_errno();
                if e == libc::EINTR {
                    continue;
                }
                copy_err = if e == 0 { libc::EIO } else { e };
                break;
            }
            if w == 0 {
                copy_err = libc::EIO;
                break;
            }
            off += w as usize;
            total_copied += w as i64;
        }
        if copy_err != 0 {
            break;
        }
        if !delayed {
            // (after the first chunk: the copy is there, partly written, meanwhile)
            delayed = true;
            test_move_copy_delay();
        }
    }

    unsafe { libc::close(in_fd) };
    if unsafe { libc::close(out_fd) } != 0 && copy_err == 0 {
        let e = last_errno();
        copy_err = if e == 0 { libc::EIO } else { e };
    }
    if copy_err == 0 && total_copied != src_size {
        copy_err = libc::EIO;
    }
    if copy_err == 0 && unsafe { libc::chmod(dst_filename.as_ptr(), src_mode) } != 0 {
        let e = last_errno();
        copy_err = if e == 0 { libc::EIO } else { e };
    }
    if copy_err != 0 {
        unsafe { libc::unlink(dst_filename.as_ptr()) };
        set_last_errno(copy_err);
        return Err(copy_err);
    }
    Ok(())
}

/// `fs::move_file` (`daemon/util/FileSystem.h`):
/// Moves `src_filename` to `dst_filename` without overwriting an existing destination,
/// falling back to exclusive cross-device copy + source removal on `EXDEV`.
pub fn move_file_no_overwrite(src_filename: &CStr, dst_filename: &CStr) -> Result<(), i32> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::stat(dst_filename.as_ptr(), &mut st) } == 0 {
        set_last_errno(libc::EEXIST);
        return Err(libc::EEXIST);
    }
    let stat_err = last_errno();
    if stat_err != ENOENT {
        let err = if stat_err == 0 { libc::EIO } else { stat_err };
        set_last_errno(err);
        return Err(err);
    }
    if unsafe { libc::rename(src_filename.as_ptr(), dst_filename.as_ptr()) == 0 } {
        return Ok(());
    }
    let err = last_errno();
    if err != libc::EXDEV {
        let err = if err == 0 { libc::EIO } else { err };
        set_last_errno(err);
        return Err(err);
    }
    move_file_no_overwrite_exdev(src_filename, dst_filename)
}

/// Computes `(available_bytes, total_bytes)` from `(f_bavail, f_blocks, f_frsize)`
/// returned by `statvfs_fn`, saturating each product to `i64::MAX`.
pub fn get_disk_state_with(
    path: &CStr,
    statvfs_fn: &dyn Fn(&CStr) -> Option<(u64, u64, u64)>,
) -> Option<(i64, i64)> {
    let (bavail, blocks, frsize) = statvfs_fn(path)?;
    let avail_u64 = bavail.wrapping_mul(frsize);
    let total_u64 = blocks.wrapping_mul(frsize);
    let available = avail_u64.min(i64::MAX as u64) as i64;
    let total = total_u64.min(i64::MAX as u64) as i64;
    Some((available, total))
}

fn default_statvfs(path: &CStr) -> Option<(u64, u64, u64)> {
    unsafe {
        let mut diskdata: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(path.as_ptr(), &mut diskdata) == 0 {
            Some((
                diskdata.f_bavail as u64,
                diskdata.f_blocks as u64,
                diskdata.f_frsize as u64,
            ))
        } else {
            None
        }
    }
}

/// `FileSystem::GetDiskState` (`daemon/util/FileSystem.cpp`):
/// Returns `Some((available_bytes, total_bytes))` from `statvfs`, saturating to `i64::MAX`.
pub fn get_disk_state(path: &CStr) -> Option<(i64, i64)> {
    get_disk_state_with(path, &default_statvfs)
}

/// Returns unsigned available filesystem bytes (`f_bavail * f_frsize`) via `statvfs`,
/// or an OS error string if `statvfs` fails (matching `std::filesystem::space(dir, ec)`).
pub fn statvfs_available_bytes(dir: &[u8]) -> Result<u64, String> {
    let nul = dir.iter().position(|&b| b == 0).unwrap_or(dir.len());
    let Ok(cpath) = std::ffi::CString::new(&dir[..nul]) else {
        return Err("Invalid path".to_string());
    };
    unsafe {
        let mut sv: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(cpath.as_ptr(), &mut sv) == 0 {
            Ok((sv.f_bavail as u64).saturating_mul(sv.f_frsize as u64))
        } else {
            Err(std::io::Error::last_os_error().to_string())
        }
    }
}

/// `FileSystem::RestorePermissions` (`daemon/util/FileSystem.h`):
/// Sets permissions of `filename` to `(mode & !umask) & 0o7777`.
pub fn restore_permissions(filename: &[u8], mode: u32, umask: u32) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let permissions = (mode & !umask) & 0o7777;
    std::fs::set_permissions(path(filename), std::fs::Permissions::from_mode(permissions)).is_ok()
}

/// `FileSystem::RestoreFilePermissions` (`daemon/util/FileSystem.h`):
/// Restores `0o666 & !umask` permissions on `filename`.
pub fn restore_file_permissions(filename: &[u8], umask: u32) -> bool {
    restore_permissions(filename, 0o666, umask)
}

/// `FileSystem::RestoreDirPermissions` (`daemon/util/FileSystem.h`):
/// Restores `0o777 & !umask` permissions on `filename`.
pub fn restore_dir_permissions(filename: &[u8], umask: u32) -> bool {
    restore_permissions(filename, 0o777, umask)
}

/// `FileSystem::RestoreFileOrDirPermissions` (`daemon/util/FileSystem.h`):
/// Restores `0o777 & !umask` if `filename` is a directory, or `0o666 & !umask` if it is a file.
pub fn restore_file_or_dir_permissions(filename: &[u8], umask: u32) -> bool {
    let Ok(meta) = std::fs::metadata(path(filename)) else {
        return false;
    };
    if meta.is_dir() {
        restore_dir_permissions(filename, umask)
    } else {
        restore_file_permissions(filename, umask)
    }
}

/// Checks `dest_dir` and (when non-empty) `inter_dir` free disk space against `disk_space_mb`.
/// Returns `(dest_low, inter_low)`.
pub fn disk_service_check_disk_space(
    dest_dir: &CStr,
    inter_dir: Option<&CStr>,
    disk_space_mb: i32,
) -> (bool, bool) {
    if disk_space_mb < 0 {
        return (false, false);
    }
    let dest_low = get_disk_state(dest_dir)
        .is_some_and(|(avail, _)| crate::util::disk_service_is_low_space(avail, disk_space_mb));
    let inter_low = inter_dir
        .filter(|s| !s.to_bytes().is_empty())
        .and_then(get_disk_state)
        .is_some_and(|(avail, _)| crate::util::disk_service_is_low_space(avail, disk_space_mb));
    (dest_low, inter_low)
}

/// Splits `required_dir` on `','` and `';'` (`DiskService::CheckRequiredDir`), checks each path
/// for file or directory existence, invokes `on_missing` when a directory is missing and
/// `waiting_reported` was false, and returns `(all_exist, next_waiting_reported)`.
pub fn disk_service_check_required_dirs(
    required_dir: &[u8],
    waiting_reported: bool,
    mut on_missing: impl FnMut(&CStr),
) -> (bool, bool) {
    if required_dir.is_empty() {
        return (true, waiting_reported);
    }
    let mut all_exist = true;
    let was_waiting_reported = waiting_reported;
    let mut cur_waiting_reported = waiting_reported;
    let mut rest = required_dir;
    while let Some((tok_start, tok_end, next_pos)) =
        crate::util::tokenizer_find_next_token(rest, b",;")
    {
        let token = &rest[tok_start..tok_end];
        rest = &rest[next_pos..];
        let f_exists = file_exists(token, &posix_stat);
        let d_exists = directory_exists(token, &posix_stat);
        let (is_missing, should_log, next_reported) =
            crate::systemhealth::disk_service_eval_missing_required_dir(
                f_exists,
                d_exists,
                was_waiting_reported,
                cur_waiting_reported,
            );
        if is_missing {
            if should_log {
                if let Ok(c_dir) = std::ffi::CString::new(token) {
                    on_missing(&c_dir);
                }
            }
            cur_waiting_reported = next_reported;
            all_exist = false;
        }
    }
    (all_exist, cur_waiting_reported)
}

/// `FileSystem::SaveBufferIntoFile` (`daemon/util/FileSystem.h`):
/// Opens `filename` in write mode (`O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC`, `0o666`),
/// writes all bytes in `buffer`, and closes the descriptor.
pub fn save_buffer_into_file(filename: &CStr, buffer: &[u8]) -> bool {
    let fd = open_cloexec_fd(filename, 2, 0, 1, 2);
    if fd == -1 {
        return false;
    }
    let mut written = 0usize;
    let mut ok = true;
    while written < buffer.len() {
        let w = unsafe {
            libc::write(
                fd,
                buffer[written..].as_ptr().cast(),
                buffer.len() - written,
            )
        };
        if w < 0 {
            if last_errno() == libc::EINTR {
                continue;
            }
            ok = false;
            break;
        }
        if w == 0 {
            ok = false;
            break;
        }
        written += w as usize;
    }
    let close_ok = unsafe { libc::close(fd) == 0 };
    ok && close_ok && written == buffer.len()
}

/// `FileSystem::ExpandFileName` (`daemon/util/FileSystem.h`):
/// Expands relative `filename` against `getcwd()` up to `BSTRING_MAX` (1023) bytes.
pub fn expand_file_name(filename: &[u8]) -> Vec<u8> {
    let (is_rel, skip) = crate::util::fs_classify_expand_file_name(filename);
    if is_rel != 0 {
        let mut cur_dir_buf = [0u8; 1025];
        #[cfg(unix)]
        unsafe {
            let _ = libc::getcwd(cur_dir_buf.as_mut_ptr().cast(), cur_dir_buf.len() - 1);
        }
        let cur_len = cur_dir_buf
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(cur_dir_buf.len());
        let rel = if skip <= filename.len() {
            &filename[skip..]
        } else {
            &[][..]
        };
        crate::util::fs_format_expanded_rel_path(&cur_dir_buf[..cur_len], rel)
    } else {
        filename.to_vec()
    }
}

/// `FileSystem::GetExeFileName` (`daemon/util/FileSystem.h`):
/// Resolves `/proc/self/exe` (Linux) or `/proc/curproc/file` (FreeBSD), falling back
/// to `expand_file_name(argv0)`.
pub fn get_exe_file_name(argv0: &[u8]) -> Vec<u8> {
    #[cfg(unix)]
    unsafe {
        let mut buf = [0u8; BSTRING_MAX];
        let r = libc::readlink(
            c"/proc/self/exe".as_ptr(),
            buf.as_mut_ptr().cast(),
            BSTRING_MAX,
        );
        if r > 0 {
            return buf[..(r as usize).min(BSTRING_MAX)].to_vec();
        }
        let r2 = libc::readlink(
            c"/proc/curproc/file".as_ptr(),
            buf.as_mut_ptr().cast(),
            BSTRING_MAX,
        );
        if r2 > 0 {
            return buf[..(r2 as usize).min(BSTRING_MAX)].to_vec();
        }
    }
    expand_file_name(argv0)
}

/// `FileSystem::ExpandHomePath` (`daemon/util/FileSystem.h`):
/// Looks up `HOME` from the environment or `getpwuid(getuid())->pw_dir` when `filename`
/// begins with `"~/"`, and delegates to `expand_home_path`.
pub fn expand_home_path_auto(filename: Option<&CStr>) -> Vec<u8> {
    let Some(f) = filename else {
        return Vec::new();
    };
    let b = f.to_bytes();
    if b.starts_with(b"~/") {
        #[cfg(unix)]
        unsafe {
            let mut home_ptr = libc::getenv(c"HOME".as_ptr());
            if home_ptr.is_null() {
                let pw = libc::getpwuid(libc::getuid());
                if !pw.is_null() {
                    home_ptr = (*pw).pw_dir;
                }
            }
            let home_bytes = if home_ptr.is_null() {
                None
            } else {
                Some(CStr::from_ptr(home_ptr).to_bytes())
            };
            return expand_home_path(filename, home_bytes);
        }
    }
    b.to_vec()
}

/// `fs::make_unique_filename(const fs::path& targetPath)` (`daemon/util/FileSystem.h`):
/// Returns `target_path` if it does not exist, otherwise appends `" (<counter>)"`
/// between stem and extension until a free path is found.
pub fn make_unique_path(target_path: &[u8]) -> Vec<u8> {
    let exists_without_err = |p: &Path| -> bool { std::fs::metadata(p).is_ok() };
    let p = path(target_path);
    if !exists_without_err(p) {
        return path_to_bytes(p).to_vec();
    }
    let base_dir = p.parent().unwrap_or_else(|| Path::new(""));
    let stem = p.file_stem().map(|s| s.as_bytes()).unwrap_or(b"");
    let ext = p.extension().map(|e| e.as_bytes());
    let mut counter: i32 = 1;
    loop {
        let mut name = Vec::new();
        name.extend_from_slice(stem);
        name.extend_from_slice(b" (");
        name.extend_from_slice(counter.to_string().as_bytes());
        name.push(b')');
        if let Some(ext_bytes) = ext {
            name.push(b'.');
            name.extend_from_slice(ext_bytes);
        }
        counter += 1;
        let unique_path = base_dir.join(OsStr::from_bytes(&name));
        if !exists_without_err(&unique_path) {
            return path_to_bytes(&unique_path).to_vec();
        }
    }
}

/// `FileSystem::CreateHardLink` (`daemon/util/FileSystem.h`):
/// Ensures the parent directory of `to` exists via `force_directories`, then creates
/// a hard link via `libc::link(from, to)`.
pub fn create_hard_link(from: &CStr, to: &CStr, stat: &Stat<'_>, errmsg: &mut Vec<u8>) -> bool {
    let (new_path, _) = crate::paths::split_path_and_filename(to.to_bytes());
    if !force_directories(new_path, errmsg, stat) {
        return false;
    }
    if unsafe { libc::link(from.as_ptr(), to.as_ptr()) != 0 } {
        *errmsg = error_message(last_errno());
        return false;
    }
    true
}

/// `FileSystem::LoadFileIntoBuffer` (`daemon/util/FileSystem.h`):
/// Verifies `filename` is a regular file via `stat`, opens it with `O_RDONLY | O_CLOEXEC`,
/// determines its size via `lseek`, reserves the caller's buffer via `reserve_fn(buf_size)`,
/// reads `size` bytes into the reserved buffer, and appends a trailing NUL when `add_trailing_null` is true.
pub fn load_file_into_buffer(
    filename: &CStr,
    add_trailing_null: bool,
    stat: &Stat<'_>,
    reserve_fn: impl FnOnce(i32) -> *mut u8,
) -> bool {
    if !file_exists(filename.to_bytes(), stat) {
        return false;
    }
    let fd = open_cloexec_fd(filename, 0, 0, 1, 2);
    if fd == -1 {
        return false;
    }
    let file_size = unsafe { libc::lseek(fd, 0, libc::SEEK_END) as i64 };
    if unsafe { libc::lseek(fd, 0, libc::SEEK_SET) } < 0 {
        unsafe { libc::close(fd) };
        return false;
    }
    let Some((size, buf_size)) =
        crate::util::fs_validate_load_file_size(file_size, i32::from(add_trailing_null))
    else {
        unsafe { libc::close(fd) };
        return false;
    };
    let ptr = reserve_fn(buf_size);
    if buf_size > 0 && ptr.is_null() {
        unsafe { libc::close(fd) };
        return false;
    }
    if size > 0 {
        let target = size as usize;
        let mut read_total = 0usize;
        while read_total < target {
            let n = unsafe { libc::read(fd, ptr.add(read_total).cast(), target - read_total) };
            if n < 0 {
                if last_errno() == libc::EINTR {
                    continue;
                }
                unsafe { libc::close(fd) };
                return false;
            }
            if n == 0 {
                unsafe { libc::close(fd) };
                return false;
            }
            read_total += n as usize;
        }
    }
    unsafe { libc::close(fd) };
    if add_trailing_null && !ptr.is_null() {
        unsafe { *ptr.add(size as usize) = 0 };
    }
    true
}

/// `FileSystem::GetRealPath` (`daemon/util/FileSystem.h`):
/// Resolves `path_bytes` via `realpath(..., nullptr)` when non-empty.
pub fn get_real_path(path_bytes: &[u8]) -> Option<Vec<u8>> {
    if path_bytes.is_empty() {
        return None;
    }
    let c_path = std::ffi::CString::new(path_bytes).ok()?;
    #[cfg(unix)]
    unsafe {
        let real_ptr = libc::realpath(c_path.as_ptr(), std::ptr::null_mut());
        if real_ptr.is_null() {
            return None;
        }
        let res = CStr::from_ptr(real_ptr).to_bytes().to_vec();
        libc::free(real_ptr.cast());
        Some(res)
    }
    #[cfg(not(unix))]
    {
        let _ = c_path;
        None
    }
}

/// `FileSystem::GetCurrentDirectory` (`daemon/util/FileSystem.h`):
/// Returns `getcwd(..., 1024)` as a byte vector.
pub fn get_current_directory() -> Vec<u8> {
    let mut str_buf = [0u8; 1024];
    #[cfg(unix)]
    unsafe {
        let _ = libc::getcwd(str_buf.as_mut_ptr().cast(), 1024);
    }
    let len = str_buf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(str_buf.len());
    str_buf[..len].to_vec()
}

pub(crate) struct PosixFsOps;

impl crate::fsdelete::Ops for PosixFsOps {
    fn path_type(&mut self, p: &[u8]) -> crate::fsdelete::R<crate::fsdelete::PathType> {
        use crate::fsdelete::PathType;
        match std::fs::symlink_metadata(path(p)) {
            Ok(m) => {
                let ft = m.file_type();
                if ft.is_symlink() {
                    Ok(PathType::Link)
                } else if ft.is_dir() {
                    Ok(PathType::Directory)
                } else {
                    Ok(PathType::File)
                }
            }
            Err(e) => {
                if let Some(err) = e.raw_os_error() {
                    set_last_errno(err);
                }
                Ok(PathType::Error)
            }
        }
    }
    fn remove_dir(&mut self, p: &[u8]) -> crate::fsdelete::R<bool> {
        let Ok(c) = std::ffi::CString::new(p) else {
            return Ok(false);
        };
        Ok(remove_directory(&c))
    }
    fn delete_file(&mut self, p: &[u8]) -> crate::fsdelete::R<bool> {
        let Ok(c) = std::ffi::CString::new(p) else {
            return Ok(false);
        };
        Ok(delete_file(&c))
    }
    fn delete_link(
        &mut self,
        p: &[u8],
        _kind: crate::fsdelete::PathType,
    ) -> crate::fsdelete::R<bool> {
        self.delete_file(p)
    }
    fn list(&mut self, dir: &[u8]) -> crate::fsdelete::R<Vec<Vec<u8>>> {
        Ok(list_dir_entries(dir))
    }
    fn file_exists(&mut self, p: &[u8]) -> crate::fsdelete::R<bool> {
        Ok(file_exists(p, &posix_stat))
    }
    fn dir_exists(&mut self, p: &[u8]) -> crate::fsdelete::R<bool> {
        Ok(directory_exists(p, &posix_stat))
    }
    fn move_file(&mut self, from: &[u8], to: &[u8]) -> crate::fsdelete::R<bool> {
        let (Ok(f), Ok(t)) = (std::ffi::CString::new(from), std::ffi::CString::new(to)) else {
            return Ok(false);
        };
        Ok(move_file(&f, &t))
    }
    fn last_error(&mut self) -> crate::fsdelete::R<Vec<u8>> {
        Ok(error_message(last_errno()))
    }
    fn too_long(&mut self) -> crate::fsdelete::R<()> {
        set_last_errno(libc::ENAMETOOLONG);
        Ok(())
    }
}

/// `DirBrowser` (`daemon/util/FileSystem.h`):
/// Iterates directory entries (skipping `"."` and `".."`), either from a pre-read
/// snapshot (`snapshot == true`) or directly from `opendir`/`readdir` (`snapshot == false`).
pub struct PosixDirBrowser {
    #[cfg(unix)]
    dir: *mut libc::DIR,
    snapshot: bool,
    snapshot_files: Vec<std::ffi::CString>,
    snapshot_index: usize,
}

impl PosixDirBrowser {
    pub fn new(path: Option<&CStr>, snapshot: bool) -> Self {
        if snapshot {
            let mut inner = Self::new(path, false);
            let mut files = Vec::new();
            loop {
                let ptr = inner.next_ptr();
                if ptr.is_null() {
                    break;
                }
                let cstr = unsafe { CStr::from_ptr(ptr) };
                files.push(cstr.to_owned());
            }
            drop(inner);
            Self {
                #[cfg(unix)]
                dir: std::ptr::null_mut(),
                snapshot: true,
                snapshot_files: files,
                snapshot_index: 0,
            }
        } else {
            #[cfg(unix)]
            let dir = match path {
                Some(p) => unsafe { libc::opendir(p.as_ptr()) },
                None => std::ptr::null_mut(),
            };
            Self {
                #[cfg(unix)]
                dir,
                snapshot: false,
                snapshot_files: Vec::new(),
                snapshot_index: 0,
            }
        }
    }

    pub fn next_ptr(&mut self) -> *const c_char {
        if self.snapshot {
            if self.snapshot_index >= self.snapshot_files.len() {
                return std::ptr::null();
            }
            let ptr = self.snapshot_files[self.snapshot_index].as_ptr();
            self.snapshot_index += 1;
            return ptr;
        }
        #[cfg(unix)]
        if !self.dir.is_null() {
            loop {
                let entry = unsafe { libc::readdir(self.dir) };
                if entry.is_null() {
                    return std::ptr::null();
                }
                // Not `(*entry).d_name.as_ptr()`: that makes a `&[c_char; 256]`, but libc allocates only
                // as much of the entry as the name needs, so the reference would run past it.
                let ptr = unsafe { std::ptr::addr_of!((*entry).d_name).cast::<libc::c_char>() };
                let name = unsafe { CStr::from_ptr(ptr).to_bytes() };
                if crate::util::dir_browser_is_dot_or_dotdot(name) == 0 {
                    return ptr;
                }
            }
        }
        std::ptr::null()
    }
}

impl Drop for PosixDirBrowser {
    fn drop(&mut self) {
        #[cfg(unix)]
        if !self.dir.is_null() {
            unsafe { libc::closedir(self.dir) };
            self.dir = std::ptr::null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsdelete::{delete_directory, delete_directory_with_content};
    use crate::paths::{
        escape_path_for_shell, extract_file_path_from_cmd, split_path_and_filename,
    };
    use std::ffi::CString;

    fn stat(p: &[u8]) -> i32 {
        match std::fs::metadata(path(p)) {
            Ok(m) => {
                if m.is_file() {
                    1
                } else if m.is_dir() {
                    2
                } else {
                    0
                }
            }
            Err(e) => -e.raw_os_error().unwrap(),
        }
    }

    use PosixFsOps as RealPosixFsOps;

    /// The descriptor the probe script reads: dash (Debian/Ubuntu `/bin/sh`) rejects a
    /// redirection from fd 10 or above ("Bad fd number"), and under parallel tests a `dup()`
    /// lands there at random, so the child moves a high descriptor down to this one first,
    /// keeping its close-on-exec flag.
    const PROBE_FD: c_int = 9;

    fn child_sees_descriptor(fd: i32) -> i32 {
        let script = CString::new(format!(
            "exec </dev/null 2>/dev/null; IFS= read -r line <&{PROBE_FD} && [ \"$line\" = cloexec-probe ]"
        ))
        .unwrap();
        let sh = c"/bin/sh";
        let sh_arg = c"sh";
        let c_arg = c"-c";
        unsafe {
            let pid = libc::fork();
            if pid == -1 {
                return -1;
            }
            if pid == 0 {
                if fd != PROBE_FD {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags == -1 || libc::dup2(fd, PROBE_FD) == -1 {
                        libc::_exit(127);
                    }
                    // dup2 clears close-on-exec on the copy: the probe is about that flag
                    if libc::fcntl(PROBE_FD, libc::F_SETFD, flags & libc::FD_CLOEXEC) == -1 {
                        libc::_exit(127);
                    }
                }
                libc::execl(
                    sh.as_ptr(),
                    sh_arg.as_ptr(),
                    c_arg.as_ptr(),
                    script.as_ptr(),
                    std::ptr::null::<c_char>(),
                );
                libc::_exit(127);
            }
            let mut status: c_int = 0;
            if libc::waitpid(pid, &mut status, 0) != pid
                || !libc::WIFEXITED(status)
                || libc::WEXITSTATUS(status) == 127
            {
                return -1;
            }
            if libc::WEXITSTATUS(status) == 0 {
                1
            } else {
                0
            }
        }
    }

    #[test]
    fn the_cloexec_probe_reads_a_descriptor_of_ten_or_more() {
        // dash cannot redirect from fd 10+: with the descriptors below taken, as parallel
        // tests leave them, the probe still tells an inherited descriptor from a close-on-exec one
        let dir = std::env::temp_dir().join(format!("rustyget-probe-fd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("probe.txt");
        std::fs::write(&file, b"cloexec-probe\n").unwrap();
        let src = std::fs::File::open(&file).unwrap();
        use std::os::fd::AsRawFd;
        let high = unsafe { libc::fcntl(src.as_raw_fd(), libc::F_DUPFD, 12) };
        assert!(high >= 12, "{high}");
        assert_eq!(child_sees_descriptor(high), 1);
        unsafe { libc::lseek(high, 0, libc::SEEK_SET) };
        assert_ne!(unsafe { libc::fcntl(high, libc::F_SETFD, libc::FD_CLOEXEC) }, -1);
        assert_eq!(child_sees_descriptor(high), 0);
        unsafe { libc::close(high) };
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn messages() {
        assert_eq!(error_message(2), b"No such file or directory");
    }

    #[test]
    fn unique_names() {
        let dir = std::env::temp_dir().join(format!("nzbget-fsops-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = std::ffi::CString::new(dir.as_os_str().as_bytes()).unwrap();
        let mut f = dir.as_os_str().as_bytes().to_vec();
        f.extend_from_slice(b"/a.vol01+02.par2");
        std::fs::write(path(&f), b"").unwrap();
        let u = make_unique_filename(&d, c"a.vol01+02.par2", &stat);
        assert!(u.ends_with(b"/a.duplicate1.vol01+02.par2"));
        let mut msg = Vec::new();
        let mut sub = dir.as_os_str().as_bytes().to_vec();
        sub.extend_from_slice(b"/x/y/z");
        assert!(
            force_directories(&sub, &mut msg, &stat),
            "{}",
            String::from_utf8_lossy(&msg)
        );
        assert!(directory_exists(&sub, &stat));
        assert!(!force_directories(&f, &mut msg, &stat));
        assert!(msg.ends_with(b"is not a directory"));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            expand_home_path(Some(c"~/x"), Some(b"/home/u")),
            b"/home/u/x"
        );
        assert_eq!(expand_home_path(Some(c"~/x"), Some(b"/")), b"/x");
    }

    #[test]
    fn force_directories_names_the_top_directory_it_could_not_create() {
        // as root the top-level directory could really be created
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let top = format!("/rustyget-no-such-top-{}", std::process::id());
        let deep = format!("{top}/rg/dst");
        let mut msg = Vec::new();
        assert!(!force_directories(deep.as_bytes(), &mut msg, &stat));
        let text = String::from_utf8_lossy(&msg).into_owned();
        assert!(
            text.starts_with(&format!("could not create directory {top}: ")),
            "{text}"
        );
        assert!(!std::path::Path::new(&top).exists());
    }

    #[test]
    fn filesystem_full_suite_port_from_cpp() {
        let base_dir = std::env::temp_dir().join(format!(
            "nzbget-fs-suite-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base_dir).unwrap();

        // 1. FileSizeRejectsFailedStat
        {
            let p = base_dir.join("missing-stat-target");
            let p_c = CString::new(p.as_os_str().as_bytes()).unwrap();
            let p_sub_c = CString::new(p.join("missing").as_os_str().as_bytes()).unwrap();
            for _ in 0..64 {
                assert_eq!(file_size(&p_c), -1);
                assert_eq!(file_size(&p_sub_c), -1);
            }
            std::fs::write(&p, b"known file size").unwrap();
            assert_eq!(file_size(&p_c), 15);
            let not_dir_c = CString::new(p.join("not-a-directory").as_os_str().as_bytes()).unwrap();
            assert_eq!(file_size(&not_dir_c), -1);
            let _ = std::fs::remove_file(&p);
        }

        // 2. ExtractFilePathCmdTest & 3. EscapePathForShellTest
        {
            assert_eq!(
                extract_file_path_from_cmd(b"/usr/nzbget/unrar"),
                b"/usr/nzbget/unrar"
            );
            assert_eq!(
                extract_file_path_from_cmd(b"/usr/nzbget/unrar -ai"),
                b"/usr/nzbget/unrar"
            );
            assert_eq!(extract_file_path_from_cmd(b""), b"");

            assert_eq!(
                escape_path_for_shell(b"/usr/my dir/nzbget/unrar"),
                b"\"/usr/my dir/nzbget/unrar\""
            );
            assert_eq!(escape_path_for_shell(b""), b"");
        }

        // 4. DeleteDirectoryDoesNotFollowSymlink
        {
            let outside = base_dir.join("deldir-outside");
            let scratch = base_dir.join("deldir-scratch");
            std::fs::create_dir_all(outside.join("empty")).unwrap();
            std::fs::create_dir_all(outside.join("hidden")).unwrap();
            std::fs::write(outside.join("hidden/.dotfile"), b"safe").unwrap();
            std::fs::create_dir_all(&scratch).unwrap();
            std::os::unix::fs::symlink(&outside, scratch.join("escape")).unwrap();

            let mut ops = RealPosixFsOps;
            let _ = delete_directory(&mut ops, scratch.as_os_str().as_bytes(), b'/');
            assert!(outside.join("empty").exists());
            assert!(outside.join("hidden/.dotfile").exists());
            let _ = std::fs::remove_dir_all(&scratch);
            let _ = std::fs::remove_dir_all(&outside);
        }

        // 5. DeleteDirectoryWithContentDoesNotFollowNestedSymlink
        {
            let outside = base_dir.join("delete-outside");
            let scratch = base_dir.join("delete-scratch");
            let sentinel = outside.join("sentinel");
            std::fs::create_dir_all(&outside).unwrap();
            std::fs::create_dir_all(&scratch).unwrap();
            std::fs::write(&sentinel, b"safe").unwrap();
            std::os::unix::fs::symlink(&outside, scratch.join("escape")).unwrap();

            let mut ops = RealPosixFsOps;
            let mut errmsg = Vec::new();
            let deleted = delete_directory_with_content(
                &mut ops,
                scratch.as_os_str().as_bytes(),
                b'/',
                &mut errmsg,
            )
            .unwrap();
            assert!(deleted, "{}", String::from_utf8_lossy(&errmsg));
            assert!(sentinel.exists());
            assert!(!scratch.exists() && std::fs::symlink_metadata(&scratch).is_err());
            let _ = std::fs::remove_dir_all(&outside);
        }

        // 6. DeleteDirectoryWithContentDoesNotFollowRootSymlink
        {
            let outside = base_dir.join("delete-root-outside");
            let root_link = base_dir.join("delete-root-link");
            let sentinel = outside.join("sentinel");
            std::fs::create_dir_all(&outside).unwrap();
            std::fs::write(&sentinel, b"safe").unwrap();
            std::os::unix::fs::symlink(&outside, &root_link).unwrap();

            let mut ops = RealPosixFsOps;
            let mut errmsg = Vec::new();
            let deleted = delete_directory_with_content(
                &mut ops,
                root_link.as_os_str().as_bytes(),
                b'/',
                &mut errmsg,
            )
            .unwrap();
            assert!(deleted, "{}", String::from_utf8_lossy(&errmsg));
            assert!(sentinel.exists());
            assert!(!root_link.exists() && std::fs::symlink_metadata(&root_link).is_err());
            let _ = std::fs::remove_dir_all(&outside);
        }

        // 7. CreateDirectoryExclusiveRejectsSymlink & 11. CreateDirectoryExclusiveCreatesOnce
        {
            let outside = base_dir.join("create-outside");
            let dir_link = base_dir.join("create-link");
            std::fs::create_dir_all(&outside).unwrap();
            std::os::unix::fs::symlink(&outside, &dir_link).unwrap();
            let dir_link_c = CString::new(dir_link.as_os_str().as_bytes()).unwrap();
            assert!(!create_directory_exclusive(&dir_link_c));
            assert!(std::fs::symlink_metadata(&dir_link)
                .unwrap()
                .file_type()
                .is_symlink());
            assert!(outside.is_dir());

            let new_dir = base_dir.join("create-exclusive-once");
            let new_dir_c = CString::new(new_dir.as_os_str().as_bytes()).unwrap();
            assert!(create_directory_exclusive(&new_dir_c));
            assert!(!create_directory_exclusive(&new_dir_c));
            assert!(new_dir.is_dir());
        }

        // 8. DiskFileCloseOnExecTest & 9. ForkExecDoesNotRetainCloseOnExecFilesTest
        {
            let clo_dir = base_dir.join("cloexec-dir");
            std::fs::create_dir_all(&clo_dir).unwrap();
            let temp_file = clo_dir.join("file.tmp");
            let temp_file_c = CString::new(temp_file.as_os_str().as_bytes()).unwrap();
            let clo_dir_c = CString::new(clo_dir.as_os_str().as_bytes()).unwrap();

            for (target, mode) in [
                (&temp_file_c, 2), // omWrite
                (&temp_file_c, 3), // omAppend
                (&temp_file_c, 1), // omReadWrite
                (&temp_file_c, 0), // omRead
                (&clo_dir_c, 0),   // directory omRead
            ] {
                let fd = open_cloexec_fd(target, mode, 0, 1, 2);
                assert!(fd >= 0);
                let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
                assert_ne!(flags, -1);
                assert_ne!(flags & libc::FD_CLOEXEC, 0);
                unsafe { libc::close(fd) };
            }

            std::fs::write(&temp_file, b"cloexec-probe\n").unwrap();
            let fd = open_cloexec_fd(&temp_file_c, 0, 0, 1, 2);
            assert!(fd >= 0);
            let inherited = unsafe { libc::dup(fd) };
            assert!(inherited >= 0);
            assert_eq!(child_sees_descriptor(inherited), 1);
            unsafe { libc::close(inherited) };
            assert_eq!(child_sees_descriptor(fd), 0);
            unsafe { libc::close(fd) };
        }

        // 10. AllocateAndFlushDirBuffersTest
        {
            let alloc_dir = base_dir.join("allocate-dir");
            std::fs::create_dir_all(&alloc_dir).unwrap();
            let alloc_file = alloc_dir.join("allocated.bin");
            let alloc_file_c = CString::new(alloc_file.as_os_str().as_bytes()).unwrap();
            let mut errmsg = Vec::new();
            assert!(
                allocate_file(&alloc_file_c, 100_000, &mut errmsg),
                "{}",
                String::from_utf8_lossy(&errmsg)
            );
            assert_eq!(file_size(&alloc_file_c), 100_000);
            assert!(
                flush_dir_buffers(&alloc_file_c, b'/', &mut errmsg),
                "{}",
                String::from_utf8_lossy(&errmsg)
            );

            let missing_alloc_c =
                CString::new(alloc_dir.join("missing/x.bin").as_os_str().as_bytes()).unwrap();
            assert!(!allocate_file(&missing_alloc_c, 10, &mut errmsg));
            assert!(!errmsg.is_empty());
        }

        // 12. SplitPathAndFilenameTest
        {
            let check_split = |full: &[u8], exp_dir: &[u8], exp_file: &[u8]| {
                let (dir, file) = split_path_and_filename(full);
                assert_eq!((dir, file), (exp_dir, exp_file));
            };
            check_split(b"/path/to/filename.txt", b"/path/to", b"filename.txt");
            check_split(b"/path/to/", b"/path/to", b"");
            check_split(
                b"C:\\path\\to\\filename.txt",
                b"C:\\path\\to",
                b"filename.txt",
            );
            check_split(b"C:\\path\\to\\", b"C:\\path\\to", b"");
            check_split(b"/path\\to/filename.txt", b"/path\\to", b"filename.txt");
            check_split(b"", b"", b"");
            check_split(b"/filename.txt", b"", b"filename.txt");
            check_split(b"\\filename.txt", b"", b"filename.txt");
            check_split(
                b"/path/to\\a/b\\c/filename.txt",
                b"/path/to\\a/b\\c",
                b"filename.txt",
            );
            check_split(b"/", b"", b"");
            check_split(b"\\", b"", b"");
        }

        // 13. GetDiskStateUtf8PathTest, 14. DeleteFileUtf8PathTest, 15. DeleteReadOnlyFileUtf8PathTest
        {
            let utf8_dir = base_dir.join("nzbget_l\u{00e4}_utf8");
            std::fs::create_dir_all(&utf8_dir).unwrap();
            let utf8_dir_c = CString::new(utf8_dir.as_os_str().as_bytes()).unwrap();
            let state = get_disk_state(&utf8_dir_c).expect("get_disk_state should succeed");
            assert!(state.0 > 0);
            assert!(state.1 > 0);
            let sat_state =
                get_disk_state_with(&utf8_dir_c, &|_| Some((u64::MAX / 2, u64::MAX, 4096)))
                    .unwrap();
            assert_eq!(sat_state, (i64::MAX, i64::MAX));

            let utf8_file = utf8_dir.join("\u{4f60}\u{597d}_l\u{00e4}.bin");
            std::fs::write(&utf8_file, b"data").unwrap();
            let utf8_file_c = CString::new(utf8_file.as_os_str().as_bytes()).unwrap();
            assert!(delete_file(&utf8_file_c));
            assert!(!utf8_file.exists());

            let ro_file = utf8_dir.join("readonly_l\u{00e4}.bin");
            std::fs::write(&ro_file, b"data").unwrap();
            let mut perms = std::fs::metadata(&ro_file).unwrap().permissions();
            perms.set_readonly(true);
            std::fs::set_permissions(&ro_file, perms).unwrap();
            let ro_file_c = CString::new(ro_file.as_os_str().as_bytes()).unwrap();
            assert!(delete_file(&ro_file_c));
            assert!(!ro_file.exists());
        }

        // 16. CopyFileFailsOnFailedWrite & 17. MoveFileCrossDeviceFailedCopy
        // Run RLIMIT_FSIZE limit inside a forked child so process-wide RLIMIT_FSIZE never races other test threads.
        {
            let copy_dir = base_dir.join("copyfile-test");
            std::fs::create_dir_all(&copy_dir).unwrap();
            let src = copy_dir.join("src.bin");
            let dst = copy_dir.join("dst.bin");
            std::fs::write(&src, vec![b'x'; 300 * 1024]).unwrap();
            let src_c = CString::new(src.as_os_str().as_bytes()).unwrap();
            let dst_c = CString::new(dst.as_os_str().as_bytes()).unwrap();

            unsafe {
                let pid = libc::fork();
                assert!(pid >= 0);
                if pid == 0 {
                    let mut limit: libc::rlimit = std::mem::zeroed();
                    libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit);
                    limit.rlim_cur = 64 * 1024;
                    libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                    libc::setrlimit(libc::RLIMIT_FSIZE, &limit);
                    let copied = copy_file(&src_c, &dst_c);
                    libc::_exit(if !copied { 0 } else { 1 });
                }
                let mut status: c_int = 0;
                assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
                assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
            }
            assert!(!dst.exists());
            assert!(copy_file(&src_c, &dst_c));
            assert_eq!(std::fs::metadata(&dst).unwrap().len(), 300 * 1024);
            assert_eq!(move_file_no_overwrite(&src_c, &dst_c), Err(libc::EEXIST));

            let shm_src_dir = std::path::Path::new("/dev/shm")
                .join(format!("nzbget-move-src-{}", std::process::id()));
            if std::fs::create_dir_all(&shm_src_dir).is_ok() {
                use std::os::unix::fs::MetadataExt;
                let shm_dev = std::fs::metadata(&shm_src_dir).ok().map(|m| m.dev());
                let mut alt_dst_dir = None;
                let target_dst_dir = if shm_dev.is_some()
                    && std::fs::metadata(&copy_dir).ok().map(|m| m.dev()) != shm_dev
                {
                    Some(copy_dir.clone())
                } else if let Ok(cwd) = std::env::current_dir() {
                    let cwd_tmp = cwd.join(format!("nzbget-move-dst-{}", std::process::id()));
                    if std::fs::create_dir_all(&cwd_tmp).is_ok() {
                        if shm_dev.is_some()
                            && std::fs::metadata(&cwd_tmp).ok().map(|m| m.dev()) != shm_dev
                        {
                            alt_dst_dir = Some(cwd_tmp.clone());
                            Some(cwd_tmp)
                        } else {
                            let _ = std::fs::remove_dir_all(&cwd_tmp);
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(dst_dir) = target_dst_dir {
                    let shm_src = shm_src_dir.join("file.bin");
                    let move_dst = dst_dir.join("moved-cross.bin");
                    std::fs::write(&shm_src, vec![b'x'; 300 * 1024]).unwrap();
                    let shm_src_c = CString::new(shm_src.as_os_str().as_bytes()).unwrap();
                    let move_dst_c = CString::new(move_dst.as_os_str().as_bytes()).unwrap();
                    unsafe {
                        let pid = libc::fork();
                        assert!(pid >= 0);
                        if pid == 0 {
                            let mut limit: libc::rlimit = std::mem::zeroed();
                            libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit);
                            limit.rlim_cur = 64 * 1024;
                            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                            libc::setrlimit(libc::RLIMIT_FSIZE, &limit);
                            let moved = move_file_no_overwrite(&shm_src_c, &move_dst_c);
                            libc::_exit(if moved.is_err() { 0 } else { 1 });
                        }
                        let mut status: c_int = 0;
                        assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
                        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
                    }
                    assert!(!move_dst.exists());
                    assert!(shm_src.exists());
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&shm_src, std::fs::Permissions::from_mode(0o600))
                        .unwrap();
                    assert_eq!(move_file_no_overwrite(&shm_src_c, &move_dst_c), Ok(()));
                    assert!(!shm_src.exists());
                    assert!(move_dst.exists());
                    assert_eq!(
                        std::fs::metadata(&move_dst).unwrap().permissions().mode() & 0o777,
                        0o600
                    );
                }
                if let Some(d) = alt_dst_dir {
                    let _ = std::fs::remove_dir_all(&d);
                }
                let _ = std::fs::remove_dir_all(&shm_src_dir);
            }
        }

        // 18. MakeUniquePath, CreateHardLink, LoadFileIntoBuffer, GetRealPath, GetCurrentDirectory
        {
            let sub = base_dir.join("ops-sub");
            std::fs::create_dir_all(&sub).unwrap();
            let f1 = sub.join("report.txt");
            let f1_bytes = f1.as_os_str().as_bytes();
            assert_eq!(make_unique_path(f1_bytes), f1_bytes);
            std::fs::write(&f1, b"hello").unwrap();
            let u1 = make_unique_path(f1_bytes);
            assert!(u1.ends_with(b"/report (1).txt"));
            std::fs::write(path(&u1), b"hello2").unwrap();
            let u2 = make_unique_path(f1_bytes);
            assert!(u2.ends_with(b"/report (2).txt"));

            let hl_target = sub.join("nested/hardlink.txt");
            let f1_c = CString::new(f1_bytes).unwrap();
            let hl_c = CString::new(hl_target.as_os_str().as_bytes()).unwrap();
            let mut errmsg = Vec::new();
            assert!(
                create_hard_link(&f1_c, &hl_c, &posix_stat, &mut errmsg),
                "{}",
                String::from_utf8_lossy(&errmsg)
            );
            assert_eq!(std::fs::read(&hl_target).unwrap(), b"hello");

            let mut loaded = Vec::new();
            assert!(load_file_into_buffer(&hl_c, true, &posix_stat, |sz| {
                loaded.resize(sz as usize, 0);
                loaded.as_mut_ptr()
            }));
            assert_eq!(loaded, b"hello\0");

            assert!(get_real_path(b"").is_none());
            assert!(get_real_path(f1_bytes).is_some());
            assert!(!get_current_directory().is_empty());
            assert!(!expand_home_path_auto(Some(c"~/test")).is_empty());

            let exdev_src = sub.join("exdev_src.txt");
            let exdev_dst = sub.join("exdev_dst.txt");
            std::fs::write(&exdev_src, b"new-content").unwrap();
            std::fs::write(&exdev_dst, b"existing-content").unwrap();
            let exdev_src_c = CString::new(exdev_src.as_os_str().as_bytes()).unwrap();
            let exdev_dst_c = CString::new(exdev_dst.as_os_str().as_bytes()).unwrap();
            assert_eq!(
                move_file_no_overwrite_exdev(&exdev_src_c, &exdev_dst_c),
                Err(libc::EEXIST)
            );
            assert_eq!(std::fs::read(&exdev_dst).unwrap(), b"existing-content");
            assert_eq!(std::fs::read(&exdev_src).unwrap(), b"new-content");
            std::fs::remove_file(&exdev_dst).unwrap();
            assert_eq!(
                move_file_no_overwrite_exdev(&exdev_src_c, &exdev_dst_c),
                Ok(())
            );
            assert!(!exdev_src.exists());
            assert_eq!(std::fs::read(&exdev_dst).unwrap(), b"new-content");

            let wb_path = sub.join("wb_hint.bin");
            let wb_file = std::fs::File::create(&wb_path).unwrap();
            std::io::Write::write_all(&mut &wb_file, b"writeback-payload").unwrap();
            hint_writeback(&wb_file, 0, 0);
            hint_writeback(&wb_file, 0, 17);
        }

        let _ = std::fs::remove_dir_all(&base_dir);
    }
}
