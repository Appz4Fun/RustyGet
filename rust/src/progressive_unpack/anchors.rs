// Copyright (C) 2026 xbmc4lyfe
// SPDX-License-Identifier: RPL-1.5
//
// Unless explicitly acquired and licensed from Licensor under another license,
// the contents of this file are subject to the Reciprocal Public License
// ("RPL") Version 1.5, or subsequent versions as allowed by the RPL, and You
// may not copy or use this file in either source code or executable form,
// except in compliance with the terms and conditions of the RPL.
//
// All software distributed under the RPL is provided strictly on an "AS IS"
// basis, WITHOUT WARRANTY OF ANY KIND, EITHER EXPRESS OR IMPLIED, AND LICENSOR
// HEREBY DISCLAIMS ALL SUCH WARRANTIES, INCLUDING WITHOUT LIMITATION, ANY
// WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, QUIET
// ENJOYMENT, OR NON-INFRINGEMENT. See the RPL for specific language governing
// rights and limitations under the RPL.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};
use zipfast::partial::*;
use zipfast::progressive::OutputOperation;

/// File and directory syncs issued by every `DurableAnchors` in this process, counted next to
/// zipfast's own `durable_sync_count` (which leaves the caller's anchor store out).
static ANCHOR_SYNCS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Syncs issued by anchor stores in this process so far.
pub(crate) fn anchor_sync_count() -> u64 {
    ANCHOR_SYNCS.load(std::sync::atomic::Ordering::Relaxed)
}

fn sync(file: &File) -> std::io::Result<()> {
    ANCHOR_SYNCS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    file.sync_all()
}

struct AnchorState {
    serial: u64,
    /// True until the anchor directory has been durably synced since `open` or since a
    /// `compare_exchange` attempted `fs::rename` without completing its trailing directory sync.
    dir_dirty: bool,
}

// Copied from zipfast's docs/persistent-anchor-store.rs (the reference store its
// persistent partial files are tested against), with `dir_dirty` tracking to avoid
// redundant directory fsyncs on clean `current()` reads while preserving crash/fault safety.
//
// This directory is caller-owned trusted storage, separate from output/state.
// One process holds its OS lock; threads serialize each durable CAS.
#[allow(dead_code)]
pub(crate) struct DurableAnchors {
    root: PathBuf,
    directory: File,
    _lock: File,
    state: Mutex<AnchorState>,
    #[cfg(test)]
    fault: Mutex<(usize, usize)>,
    #[cfg(test)]
    instance_syncs: std::sync::atomic::AtomicU64,
}
#[allow(
    clippy::result_large_err,
    reason = "the public typed error preserves context and committed-anchor receipts"
)]
impl DurableAnchors {
    pub(crate) fn open(root: &Path) -> PartialResult<Self> {
        // The caller must provision this trusted directory and durably sync
        // all newly created ancestor links before opening the store.
        let directory = File::open(root).map_err(store_io)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join("store.lock"))
            .map_err(store_io)?;
        lock.lock().map_err(store_io)?;
        Ok(Self {
            root: root.into(),
            directory,
            _lock: lock,
            state: Mutex::new(AnchorState {
                serial: 0,
                // A crashed prior process may have renamed an anchor file without syncing the dir.
                dir_dirty: true,
            }),
            #[cfg(test)]
            fault: Mutex::new((0, 0)),
            #[cfg(test)]
            instance_syncs: std::sync::atomic::AtomicU64::new(0),
        })
    }
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn fail_after_rename(&self, count: usize) {
        self.fault.lock().unwrap().0 = count;
    }
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn visible(&self, member: &MemberKey) -> PartialResult<Option<StateAnchor>> {
        self.read(member)
    }
    #[cfg(test)]
    pub(crate) fn instance_sync_count(&self) -> u64 {
        self.instance_syncs
            .load(std::sync::atomic::Ordering::Relaxed)
    }
    fn sync_file(&self, file: &File) -> std::io::Result<()> {
        #[cfg(test)]
        self.instance_syncs
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        sync(file)
    }
    fn sync_directory(&self) -> PartialResult<()> {
        #[cfg(test)]
        {
            let mut fault = self.fault.lock().unwrap();
            if fault.1 > 0 {
                fault.1 -= 1;
                return Err(store_io(std::io::Error::other(
                    "injected anchor directory sync failure",
                )));
            }
        }
        self.sync_file(&self.directory).map_err(store_io)
    }
    fn path(&self, member: &MemberKey) -> PathBuf {
        fn hex(bytes: &[u8]) -> String {
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        }
        self.root.join(format!(
            "{}-{}-{:016x}-{}",
            hex(&member.binding().job),
            hex(&member.binding().archive),
            member.ordinal(),
            hex(member.identity())
        ))
    }
    fn read(&self, member: &MemberKey) -> PartialResult<Option<StateAnchor>> {
        let file = match File::open(self.path(member)) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(store_io(e)),
        };
        let mut bytes = Vec::new();
        file.take(41).read_to_end(&mut bytes).map_err(store_io)?;
        if bytes.len() != 40 {
            return Err(PartialError::new(PartialErrorKind::StateUnavailable));
        }
        Ok(Some(StateAnchor::new(
            member.clone(),
            u64::from_le_bytes(bytes[..8].try_into().unwrap()),
            bytes[8..].try_into().unwrap(),
        )))
    }
}
fn store_io(cause: std::io::Error) -> PartialError {
    PartialError::new(PartialErrorKind::Io {
        operation: OutputOperation::Flush,
        cause,
    })
}
impl StateAnchorStore for DurableAnchors {
    fn current(&self, member: &MemberKey) -> PartialResult<Option<StateAnchor>> {
        let mut state = self.state.lock().unwrap();
        // A prior process or a failed CAS can have renamed successfully and failed its final sync.
        // Visibility alone cannot authorize retiring the old anchored bundle.
        if state.dir_dirty {
            self.sync_directory()?;
            state.dir_dirty = false;
        }
        self.read(member)
    }
    fn compare_exchange(
        &self,
        member: &MemberKey,
        expected: Option<&StateAnchor>,
        next: &StateAnchor,
    ) -> PartialResult<()> {
        let mut state = self.state.lock().unwrap();
        if next.member() != member || self.read(member)?.as_ref() != expected {
            return Err(PartialError::new(PartialErrorKind::AnchorConflict));
        }
        state.serial = state
            .serial
            .checked_add(1)
            .ok_or_else(|| PartialError::new(PartialErrorKind::StateUnavailable))?;
        let temporary = self
            .root
            .join(format!("new-{}-{}", std::process::id(), state.serial));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .map_err(store_io)?;
        file.write_all(&next.sequence().to_le_bytes())
            .map_err(store_io)?;
        file.write_all(next.digest()).map_err(store_io)?;
        self.sync_file(&file).map_err(store_io)?;
        // Mark dirty before rename so an uncertain rename error or a failed final directory sync
        // forces the next `current()` to sync the directory before trusting visibility.
        state.dir_dirty = true;
        fs::rename(&temporary, self.path(member)).map_err(store_io)?;
        // A late error is uncertain: rename may have durably installed next.
        #[cfg(test)]
        {
            let mut fault = self.fault.lock().unwrap();
            if fault.0 != 0 {
                fault.1 = fault.0;
                fault.0 = 0;
            }
        }
        self.sync_directory()?;
        state.dir_dirty = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_member() -> MemberKey {
        let binding = ArchiveBinding {
            job: [1; 16],
            archive: [2; 32],
        };
        MemberKey::new(binding, 0, [3; 32])
    }

    #[test]
    fn repeated_current_skips_redundant_directory_syncs_and_recovers_after_failed_cas_sync() {
        let dir = std::env::temp_dir().join(format!(
            "rg-anchors-dir-dirty-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let store = DurableAnchors::open(&dir).unwrap();
        let member = test_member();

        // First `current()` after `open` syncs the directory once in case a prior process crashed.
        let global_before = anchor_sync_count();
        assert_eq!(store.current(&member).unwrap(), None);
        assert_eq!(store.instance_sync_count(), 1);
        assert!(anchor_sync_count() > global_before);

        // Repeated clean `current()` calls must not issue additional directory syncs.
        assert_eq!(store.current(&member).unwrap(), None);
        assert_eq!(store.current(&member).unwrap(), None);
        assert_eq!(store.instance_sync_count(), 1);

        // A successful CAS syncs the temp file + directory (+2) and leaves the directory clean.
        let a1 = StateAnchor::new(member.clone(), 1, [0x11; 32]);
        store.compare_exchange(&member, None, &a1).unwrap();
        assert_eq!(store.instance_sync_count(), 3);
        assert_eq!(store.current(&member).unwrap(), Some(a1.clone()));
        assert_eq!(store.current(&member).unwrap(), Some(a1.clone()));
        assert_eq!(store.instance_sync_count(), 3);

        // If a CAS fails its trailing directory sync after rename, `dir_dirty` stays true so
        // the next `current()` syncs the directory before trusting the renamed anchor.
        let a2 = StateAnchor::new(member.clone(), 2, [0x22; 32]);
        store.fail_after_rename(1);
        assert!(store.compare_exchange(&member, Some(&a1), &a2).is_err());
        assert_eq!(store.instance_sync_count(), 4); // temp file synced, dir sync injected error
        assert_eq!(store.current(&member).unwrap(), Some(a2.clone()));
        assert_eq!(store.instance_sync_count(), 5); // recovery dir sync ran
        // Subsequent `current()` is clean again.
        assert_eq!(store.current(&member).unwrap(), Some(a2));
        assert_eq!(store.instance_sync_count(), 5);

        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }
}
