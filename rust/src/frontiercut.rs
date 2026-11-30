//! A weak primary cut at its frontier: it stops fetching its own data articles and a held alt
//! of the same video lends the rest (failover-continue), instead of the alt being downloaded
//! and extracted from its first byte.
//!
//! The fleet's weak-primary switch (`queuecoord::weak_primary_switch`) fails a weak primary
//! over to a whole alt while little of it came. That threw away the payload the primary had
//! downloaded and extracted, and fetched it again from the alt. When the primary's extraction
//! runs and the alt can lend live (a stored or AES alt through its payload map, a compressed
//! one through a restart near the frontier, `restartlend`), the switch cuts the primary
//! instead: every data article it has not fetched yet is answered "not found" at once, without
//! a server, so its remaining volumes go dead and the alt lends them from the frontier to the
//! end, the way it lends the dead tail of a primary that died. Nothing before the frontier is
//! fetched again; the holes the primary had before it are borrowed as before.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, OnceLock};

/// What cut a download at its frontier.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CutTarget {
    /// Cut for a weak primary whose alt `alt_id` lends the rest.
    WeakAlt(i32),
    /// Cut for a live splice that completes the active member from another copy.
    LiveSplice,
}

/// A cut: why it was cut, and the files it covers (the video's set; extras such as
/// subs or a sample, which the alt does not lend, are still fetched).
struct Cut {
    target: CutTarget,
    files: std::collections::HashSet<i32>,
}

/// Cut downloads, by NZBID.
fn cut_set() -> MutexGuard<'static, HashMap<i32, Cut>> {
    static SET: OnceLock<Mutex<HashMap<i32, Cut>>> = OnceLock::new();
    SET.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Cuts download `nzb_id` at its frontier for alt `alt_id`, the copy proven to hold its video
/// (equal inner keys) that lends the rest; `files` are the IDs of the files of its video's set,
/// the only ones cut. True when it was not cut already.
pub fn cut(nzb_id: i32, alt_id: i32, files: impl IntoIterator<Item = i32>) -> bool {
    if nzb_id <= 0 || alt_id <= 0 {
        return false;
    }
    let mut set = cut_set();
    if set.contains_key(&nzb_id) {
        return false;
    }
    set.insert(
        nzb_id,
        Cut {
            target: CutTarget::WeakAlt(alt_id),
            files: files.into_iter().collect(),
        },
    );
    true
}

/// Cuts download `nzb_id`'s remaining archive volumes when a live splice begins completing the
/// member from another copy (`files` are the remaining file IDs of the held archive set).
/// Upgrades any existing weak cut and merges file IDs; true when `LiveSplice` newly applies or
/// extends the cut set.
pub fn cut_for_splice(nzb_id: i32, files: impl IntoIterator<Item = i32>) -> bool {
    if nzb_id <= 0 {
        return false;
    }
    let files: std::collections::HashSet<i32> = files.into_iter().collect();
    if files.is_empty() {
        return false;
    }
    let mut set = cut_set();
    match set.get_mut(&nzb_id) {
        Some(existing) => {
            let was_splice = existing.target == CutTarget::LiveSplice;
            existing.target = CutTarget::LiveSplice;
            let before = existing.files.len();
            existing.files.extend(files);
            !was_splice || existing.files.len() > before
        }
        None => {
            set.insert(
                nzb_id,
                Cut {
                    target: CutTarget::LiveSplice,
                    files,
                },
            );
            true
        }
    }
}

/// Whether download `nzb_id` is cut.
pub fn is_cut(nzb_id: i32) -> bool {
    cut_set().contains_key(&nzb_id)
}

/// Whether download `nzb_id` was cut specifically for a live splice.
pub fn is_splice_cut(nzb_id: i32) -> bool {
    cut_set()
        .get(&nzb_id)
        .is_some_and(|c| c.target == CutTarget::LiveSplice)
}

/// Whether file `file_id` of download `nzb_id` is cut: its articles not fetched yet are not
/// fetched (the alt lends them).
pub fn cuts_file(nzb_id: i32, file_id: i32) -> bool {
    cut_set().get(&nzb_id).is_some_and(|c| c.files.contains(&file_id))
}

/// The alt download `nzb_id` was cut for: only that copy keeps a weak-primary cut (another copy
/// the failover order picks later was never proven to hold the video). `None` for a live splice
/// cut, which may take from any valid donor.
pub fn cut_for(nzb_id: i32) -> Option<i32> {
    cut_set().get(&nzb_id).and_then(|c| match c.target {
        CutTarget::WeakAlt(alt) => Some(alt),
        CutTarget::LiveSplice => None,
    })
}

/// Forgets the cut of download `nzb_id` (it left the queue, failed over, or starts over).
pub fn forget(nzb_id: i32) {
    cut_set().remove(&nzb_id);
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_cut_holds_until_forgotten() {
        let id = 0x7ffe_0001;
        assert!(!super::is_cut(id));
        assert!(!super::is_splice_cut(id));
        assert!(super::cut(id, 7, [11, 12]));
        assert!(!super::cut(id, 8, [13]), "cut once");
        assert!(super::is_cut(id));
        assert!(!super::is_splice_cut(id));
        assert!(super::cuts_file(id, 12) && !super::cuts_file(id, 13), "only the video's set");
        assert_eq!(super::cut_for(id), Some(7), "for the alt it was cut for");
        assert!(super::cut_for_splice(id, [14]));
        assert!(super::is_cut(id) && super::is_splice_cut(id));
        assert_eq!(super::cut_for(id), None);
        assert!(super::cuts_file(id, 12) && super::cuts_file(id, 14));
        assert!(!super::cut_for_splice(id, [14]));
        super::forget(id);
        assert!(!super::is_cut(id));
        assert!(!super::is_splice_cut(id));
        assert!(!super::cut(0, 7, [1]), "no download 0");
        assert!(!super::cut(id, 0, [1]), "no alt 0");
        assert!(!super::cut_for_splice(0, [1]));
        assert!(!super::cut_for_splice(id, std::iter::empty()));
    }
}
