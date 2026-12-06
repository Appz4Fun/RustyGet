//! Option `StreamWhileUnpacking`: a video can be played from the download's final folder while
//! direct unpack is still writing it.
//!
//! Direct unpack writes each stored member as a persistent partial file in a private stage
//! (`<unpack dir>/.rustyget-partial/<set>/out/<name>`) and moves it into place only once every
//! member verified (`progressive_unpack::persistent`). zipfast sizes that file to the member's
//! full length when it creates it and fills it in order as the volumes arrive, so a player
//! that reads behind the extraction sees the real bytes.
//!
//! With the option on, as soon as a member's partial file exists a symlink with the member's
//! name is made in the download's final folder, pointing at it (a relative target, so it
//! resolves the same over NFS or SMB and from inside a container). zipfast refuses a partial
//! file with a second hard link, and treats any change to its metadata (a chmod changes its
//! ctime) as the output having been tampered with, so a symlink is the only way to show it and
//! the file keeps the mode zipfast gave it (0600 until it is published) while it is written.
//!
//! The finished file takes the link's place by rename: zipfast's publish, then post-processing's
//! move out of `_unpack`, replace the link (a reader that already opened it keeps reading the
//! same file, which is only renamed). If the extraction falls back, fails or is cancelled the
//! links go. A marker file `.rustyget-live` in the final folder lists the links while any
//! exist, so a tool that moves finished downloads elsewhere can leave the folder alone.
//!
//! Only members at the top of the archive are shown (nothing is created in subfolders of the
//! final folder, where post-processing's move would find it in the way). Compressed members
//! and 7z/ZIP sets are extracted through other paths and are not shown early.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// The marker that lists the links in a final folder, one file name per line.
pub(crate) const MARKER: &str = ".rustyget-live";

static ENABLED: AtomicBool = AtomicBool::new(false);
/// Tests that switch the option hold this: the switch and table are process-wide.
#[cfg(test)]
pub(crate) static TEST_SERIAL: Mutex<()> = Mutex::new(());
/// Unpack folder of a running direct unpack -> the final folder its links go into.
static DIRS: Mutex<Option<HashMap<PathBuf, PathBuf>>> = Mutex::new(None);

/// Applies option `StreamWhileUnpacking` when the options load or reload.
/// Unit tests load options concurrently with the tests that switch this,
/// so there only those tests (holding `TEST_SERIAL`) change it.
pub(crate) fn apply_option(enabled: bool) {
    #[cfg(not(test))]
    configure(enabled);
    #[cfg(test)]
    let _ = enabled;
}

/// Sets the switch behind option `StreamWhileUnpacking`.
pub(crate) fn configure(enabled: bool) {
    ENABLED.store(enabled, Ordering::Release);
}

/// Whether option `StreamWhileUnpacking` is on.
pub(crate) fn enabled() -> bool {
    ENABLED.load(Ordering::Acquire)
}

fn dirs() -> std::sync::MutexGuard<'static, Option<HashMap<PathBuf, PathBuf>>> {
    DIRS.lock().unwrap_or_else(|e| e.into_inner())
}

/// A direct unpack into `unpack_dir` starts; its files end up in `final_dir`. Links left by
/// an earlier run (a crash) are removed first. Nothing is registered with the option off.
pub(crate) fn register(unpack_dir: &Path, final_dir: &Path) {
    clear(final_dir);
    if !enabled() {
        return;
    }
    dirs()
        .get_or_insert_with(HashMap::new)
        .insert(unpack_dir.to_path_buf(), final_dir.to_path_buf());
}

/// The direct unpack into `unpack_dir` is over; returns the final folder it had.
pub(crate) fn unregister(unpack_dir: &Path) -> Option<PathBuf> {
    dirs().as_mut().and_then(|m| m.remove(unpack_dir))
}

fn final_dir_for(unpack_dir: &Path) -> Option<PathBuf> {
    dirs().as_ref().and_then(|m| m.get(unpack_dir).cloned())
}

/// Whether members unpacked into `unpack_dir` are shown early: the option is on and a direct
/// unpack registered this folder. Checked before touching the partial file at all.
pub(crate) fn shows(unpack_dir: &Path) -> bool {
    enabled() && final_dir_for(unpack_dir).is_some()
}

/// A member's partial file exists at `output`; `rel` is the path it gets under `unpack_dir`
/// once published. Makes the link in the final folder. Returns a line for the log: `Ok` when
/// linked, `Err` when the member is not shown early. `None` when the option is off.
pub(crate) fn expose(
    unpack_dir: &Path,
    rel: &Path,
    output: &Path,
) -> Option<Result<String, String>> {
    let final_dir = final_dir_for(unpack_dir)?;
    let mut parts = rel.components();
    let (Some(Component::Normal(name)), None) = (parts.next(), parts.next()) else {
        return Some(Err(format!(
            "Stream while unpacking: {} is in a subfolder, shown once it is done",
            rel.display()
        )));
    };
    // The marker holds one name per line: a name with a line break is not shown early, nor
    // one in RustyGet's own namespace (the marker itself, temporary links).
    let shown = name.to_string_lossy();
    if shown.starts_with(".rustyget-") {
        return Some(Err(format!(
            "Stream while unpacking: {} has a reserved name, shown once it is done",
            rel.display()
        )));
    }
    if shown.contains(['\n', '\r']) {
        return Some(Err(format!(
            "Stream while unpacking: {} has a line break in its name, shown once it is done",
            rel.display()
        )));
    }
    let link = final_dir.join(name);
    // Only a link of ours is replaced: one the marker lists or one into a stage.
    if let Ok(m) = std::fs::symlink_metadata(&link) {
        let ours = m.file_type().is_symlink()
            && (listed(&final_dir).iter().any(|n| std::ffi::OsStr::new(n) == name)
                || std::fs::read_link(&link).is_ok_and(|t| into_stage(&t)));
        if !ours {
            return Some(Err(format!(
                "Stream while unpacking: {} already exists, not linked",
                link.display()
            )));
        }
    }
    let target = relative_target(&final_dir, output);
    // Listed first, so a crash while placing it still leaves it for `clear`.
    note(&final_dir, name.to_string_lossy().as_ref());
    if let Err(e) = place_link(&target, &link) {
        return Some(Err(format!(
            "Stream while unpacking: could not link {}: {e}",
            link.display()
        )));
    }
    Some(Ok(format!(
        "Stream while unpacking: {} can be played while it is extracted",
        link.display()
    )))
}

/// After the persistent extraction into `unpack_dir` ended (published, fallen back, given up
/// or cancelled): a link whose partial file is still there stays (a cancel keeps it to resume
/// from); one whose member was published into a separate unpack folder points at the published
/// file until post-processing moves it over the link; any other link goes.
pub(crate) fn settle(unpack_dir: &Path) {
    let Some(final_dir) = final_dir_for(unpack_dir) else {
        return;
    };
    for name in listed(&final_dir) {
        let link = final_dir.join(&name);
        let Ok(meta) = std::fs::symlink_metadata(&link) else {
            continue;
        };
        if !meta.file_type().is_symlink() || std::fs::metadata(&link).is_ok() {
            continue;
        }
        let published = unpack_dir.join(&name);
        let is_file = std::fs::symlink_metadata(&published).is_ok_and(|m| m.is_file());
        if is_file && unpack_dir != final_dir {
            let _ = place_link(&relative_target(&final_dir, &published), &link);
        } else {
            let _ = std::fs::remove_file(&link);
        }
    }
}

/// Removes the links listed in `final_dir`'s marker that are still symlinks, and the marker.
/// A file that has taken a link's place is left alone.
pub(crate) fn clear(final_dir: &Path) {
    if final_dir.as_os_str().is_empty() {
        return;
    }
    for name in listed(final_dir) {
        let link = final_dir.join(&name);
        if std::fs::symlink_metadata(&link).is_ok_and(|m| m.file_type().is_symlink()) {
            let _ = std::fs::remove_file(&link);
        }
    }
    remove_temp_links(final_dir);
    if let Some(m) = marker(final_dir) {
        let _ = std::fs::remove_file(m);
    }
}

/// Removes the listed links that no longer lead anywhere (their stage is gone) and keeps the
/// rest, with the marker listing what is kept: a post-processing unpack that starts after a
/// direct unpack must not take a still playable video away before it moves the file in.
pub(crate) fn prune(final_dir: &Path) {
    if final_dir.as_os_str().is_empty() {
        return;
    }
    let names = listed(final_dir);
    if names.is_empty() {
        return;
    }
    remove_temp_links(final_dir);
    let mut kept = String::new();
    for name in names {
        let link = final_dir.join(&name);
        if !std::fs::symlink_metadata(&link).is_ok_and(|m| m.file_type().is_symlink()) {
            continue;
        }
        if std::fs::metadata(&link).is_ok() {
            kept.push_str(&name);
            kept.push('\n');
        } else {
            let _ = std::fs::remove_file(&link);
        }
    }
    if let Some(m) = marker(final_dir) {
        if kept.is_empty() {
            let _ = std::fs::remove_file(m);
        } else {
            let _ = std::fs::write(m, kept);
        }
    }
}

/// Links being placed when the process died: temporary names of listed links only, and only
/// symlinks into a stage.
fn remove_temp_links(final_dir: &Path) {
    let prefixes: Vec<String> = listed(final_dir)
        .iter()
        .map(|n| format!(".{n}{TEMP_TAG}"))
        .collect();
    if prefixes.is_empty() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(final_dir) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if prefixes.iter().any(|p| name.starts_with(p.as_str()))
            && e.file_type().is_ok_and(|t| t.is_symlink())
            && std::fs::read_link(e.path()).is_ok_and(|t| into_stage(&t))
        {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// The marker, when it is a regular file (never anything a link or an archive put there).
fn marker(final_dir: &Path) -> Option<PathBuf> {
    let path = final_dir.join(MARKER);
    std::fs::symlink_metadata(&path)
        .is_ok_and(|m| m.is_file())
        .then_some(path)
}

/// The names in `final_dir`'s marker (plain names only).
fn listed(final_dir: &Path) -> Vec<String> {
    let Some(path) = marker(final_dir) else {
        return Vec::new();
    };
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut names: Vec<String> = Vec::new();
    for line in text.lines() {
        let plain = !line.is_empty()
            && line != "."
            && line != ".."
            && !line.contains('/')
            && !line.contains('\\');
        if plain && !names.iter().any(|n| n == line) {
            names.push(line.to_string());
        }
    }
    names
}

fn note(final_dir: &Path, name: &str) {
    if listed(final_dir).iter().any(|n| n == name) {
        return;
    }
    use std::io::Write;
    let path = final_dir.join(MARKER);
    if std::fs::symlink_metadata(&path).is_ok_and(|m| !m.is_file()) {
        return;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    if let Ok(mut f) = opts.open(&path) {
        let _ = writeln!(f, "{name}");
    }
}

/// Marks the temporary names `place_link` makes before renaming a link into place.
const TEMP_TAG: &str = ".rustyget-link-";

/// Whether a link target goes through a direct-unpack stage.
fn into_stage(target: &Path) -> bool {
    target
        .components()
        .any(|c| c.as_os_str() == crate::progressive_unpack::PERSISTENT_STATE_DIR)
}

/// Makes `link` a symlink to `target`, replacing a symlink already there in one rename.
#[cfg(unix)]
fn place_link(target: &Path, link: &Path) -> std::io::Result<()> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let name = link.file_name().unwrap_or_default().to_string_lossy();
    // A fresh name each try: symlink() never replaces what is there, so nothing else is lost.
    let mut tries = 0;
    let tmp = loop {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = link.with_file_name(format!(".{name}{TEMP_TAG}{}-{n}", std::process::id()));
        match std::os::unix::fs::symlink(target, &tmp) {
            Ok(()) => break tmp,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && tries < 8 => tries += 1,
            Err(e) => return Err(e),
        }
    };
    std::fs::rename(&tmp, link).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

#[cfg(not(unix))]
fn place_link(_target: &Path, _link: &Path) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "symlinks are not supported here",
    ))
}

/// `target` written relative to the folder `from` (lexically), or as given when they share
/// no root.
fn relative_target(from: &Path, target: &Path) -> PathBuf {
    let a: Vec<Component> = from.components().filter(|c| *c != Component::CurDir).collect();
    let b: Vec<Component> = target.components().filter(|c| *c != Component::CurDir).collect();
    let common = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let rooted = |c: &[Component]| matches!(c.first(), Some(Component::RootDir | Component::Prefix(_)));
    if common == 0 && (rooted(&a) || rooted(&b)) {
        return target.to_path_buf();
    }
    if a[common..].iter().any(|c| *c == Component::ParentDir) {
        return target.to_path_buf();
    }
    let mut out = PathBuf::new();
    for _ in common..a.len() {
        out.push("..");
    }
    for c in &b[common..] {
        out.push(c.as_os_str());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::TEST_SERIAL as SERIAL;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "rg-livelink-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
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

    #[test]
    fn relative_targets() {
        assert_eq!(
            relative_target(Path::new("/d/job"), Path::new("/d/job/_unpack/.rustyget-partial/1/out/a.mkv")),
            PathBuf::from("_unpack/.rustyget-partial/1/out/a.mkv")
        );
        assert_eq!(
            relative_target(Path::new("/d/job/"), Path::new("/d/other/a.mkv")),
            PathBuf::from("../other/a.mkv")
        );
        assert_eq!(relative_target(Path::new("rel"), Path::new("/abs/a")), PathBuf::from("/abs/a"));
    }

    #[cfg(unix)]
    fn stage(t: &Path, unpack: &Path, name: &str, body: &[u8]) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let out_dir = unpack.join(".rustyget-partial/abc/out");
        std::fs::create_dir_all(&out_dir).unwrap();
        let out = out_dir.join(name);
        std::fs::write(&out, body).unwrap();
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o600)).unwrap();
        let _ = t;
        out
    }

    #[cfg(unix)]
    #[test]
    fn temp_unpack_dir_link_follows_the_file_into_place() {
        let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        configure(true);
        let t = TempDir::new();
        let fin = t.path().join("Show.S01E01");
        let unpack = fin.join("_unpack");
        std::fs::create_dir_all(&unpack).unwrap();
        register(&unpack, &fin);
        let out = stage(t.path(), &unpack, "a.mkv", b"growing");
        assert!(expose(&unpack, Path::new("a.mkv"), &out).unwrap().unwrap().contains("can be played"));
        let link = fin.join("a.mkv");
        assert_eq!(std::fs::read(&link).unwrap(), b"growing");
        assert_eq!(
            std::fs::read_link(&link).unwrap(),
            PathBuf::from("_unpack/.rustyget-partial/abc/out/a.mkv")
        );
        assert_eq!(std::fs::read_to_string(fin.join(MARKER)).unwrap(), "a.mkv\n");
        // Exposing again (a resumed run) keeps one line.
        expose(&unpack, Path::new("a.mkv"), &out);
        assert_eq!(std::fs::read_to_string(fin.join(MARKER)).unwrap(), "a.mkv\n");

        // Published into _unpack: the link follows it.
        std::fs::rename(&out, unpack.join("a.mkv")).unwrap();
        std::fs::remove_dir_all(unpack.join(".rustyget-partial")).unwrap();
        settle(&unpack);
        assert_eq!(std::fs::read_link(&link).unwrap(), PathBuf::from("_unpack/a.mkv"));
        assert_eq!(std::fs::read(&link).unwrap(), b"growing");

        // Post-processing's move replaces it; clear leaves the file and drops the marker.
        std::fs::remove_file(&link).unwrap();
        std::fs::rename(unpack.join("a.mkv"), &link).unwrap();
        clear(&fin);
        assert_eq!(std::fs::read(&link).unwrap(), b"growing");
        assert!(!fin.join(MARKER).exists());
        assert_eq!(unregister(&unpack), Some(fin.clone()));
        configure(false);
    }

    #[cfg(unix)]
    #[test]
    fn unpack_into_final_dir_publish_replaces_link() {
        let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        configure(true);
        let t = TempDir::new();
        let fin = t.path().join("Movie");
        std::fs::create_dir_all(&fin).unwrap();
        register(&fin, &fin);
        let out = stage(t.path(), &fin, "m.mkv", b"x");
        expose(&fin, Path::new("m.mkv"), &out);
        let link = fin.join("m.mkv");
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        // zipfast's publish is a rename over the link.
        std::fs::rename(&out, &link).unwrap();
        settle(&fin);
        assert!(std::fs::symlink_metadata(&link).unwrap().is_file());
        clear(&fin);
        assert_eq!(std::fs::read(&link).unwrap(), b"x");
        unregister(&fin);
        configure(false);
    }

    #[cfg(unix)]
    #[test]
    fn fallback_removes_link_and_never_touches_real_files() {
        let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        configure(true);
        let t = TempDir::new();
        let fin = t.path().join("Job");
        let unpack = fin.join("_unpack");
        std::fs::create_dir_all(&unpack).unwrap();
        std::fs::write(fin.join("keep.mkv"), b"mine").unwrap();
        register(&unpack, &fin);
        let out = stage(t.path(), &unpack, "keep.mkv", b"y");
        assert!(expose(&unpack, Path::new("keep.mkv"), &out).unwrap().unwrap_err().contains("already exists"));
        assert_eq!(std::fs::read(fin.join("keep.mkv")).unwrap(), b"mine");
        let out2 = stage(t.path(), &unpack, "b.mkv", b"z");
        expose(&unpack, Path::new("b.mkv"), &out2);
        assert!(expose(&unpack, Path::new("sub/c.mkv"), &out2).unwrap().unwrap_err().contains("subfolder"));
        assert!(expose(&unpack, Path::new("x\nkeep.mkv"), &out2).unwrap().unwrap_err().contains("line break"));
        assert!(expose(&unpack, Path::new(MARKER), &out2).unwrap().unwrap_err().contains("reserved"));
        // A file that happens to look like a temporary link name is never touched.
        let decoy = fin.join(".b.mkv.rustyget-link-1-0");
        std::fs::write(&decoy, b"user").unwrap();
        std::os::unix::fs::symlink("/x", fin.join(".backup.rustyget-link-old")).unwrap();
        // Someone else's symlink with a member's name stays.
        std::os::unix::fs::symlink("/elsewhere/d.mkv", fin.join("d.mkv")).unwrap();
        assert!(expose(&unpack, Path::new("d.mkv"), &out2).unwrap().unwrap_err().contains("already exists"));
        assert_eq!(std::fs::read_link(fin.join("d.mkv")).unwrap(), PathBuf::from("/elsewhere/d.mkv"));
        // The stage was removed (fallback): the dangling link goes.
        std::fs::remove_dir_all(unpack.join(".rustyget-partial")).unwrap();
        settle(&unpack);
        assert!(std::fs::symlink_metadata(fin.join("b.mkv")).is_err());
        clear(&fin);
        assert_eq!(std::fs::read(fin.join("keep.mkv")).unwrap(), b"mine");
        assert_eq!(std::fs::read(&decoy).unwrap(), b"user");
        assert!(std::fs::symlink_metadata(fin.join(".backup.rustyget-link-old")).is_ok());
        unregister(&unpack);
        configure(false);
    }

    #[cfg(unix)]
    #[test]
    fn prune_keeps_playable_links_and_drops_dead_ones() {
        let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        configure(true);
        let t = TempDir::new();
        let fin = t.path().join("Job");
        let unpack = fin.join("_unpack");
        std::fs::create_dir_all(&unpack).unwrap();
        register(&unpack, &fin);
        let a = stage(t.path(), &unpack, "a.mkv", b"a");
        let b = stage(t.path(), &unpack, "b.mkv", b"b");
        expose(&unpack, Path::new("a.mkv"), &a);
        expose(&unpack, Path::new("b.mkv"), &b);
        std::fs::remove_file(&b).unwrap();
        unregister(&unpack);
        configure(false);
        prune(&fin);
        assert_eq!(std::fs::read(fin.join("a.mkv")).unwrap(), b"a");
        assert!(std::fs::symlink_metadata(fin.join("b.mkv")).is_err());
        assert_eq!(std::fs::read_to_string(fin.join(MARKER)).unwrap(), "a.mkv\n");
        std::fs::remove_file(&a).unwrap();
        prune(&fin);
        assert!(!fin.join(MARKER).exists());
    }

    #[test]
    fn off_registers_nothing() {
        let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        configure(false);
        let t = TempDir::new();
        register(t.path(), t.path());
        assert!(expose(t.path(), Path::new("a.mkv"), &t.path().join("x")).is_none());
        assert_eq!(unregister(t.path()), None);
    }
}
