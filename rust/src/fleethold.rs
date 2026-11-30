//! F16: a fleet stays in Downloads. While a fleet of copies grouped by name
//! (a `dupes:` key, see [`crate::dupesearch_coord::is_group_key`]) is open,
//! every copy stays in the queue: one downloads (the primary), the others are
//! *held*: paused, at the lowest priority, never downloaded in full, and still
//! lending articles to the primary (the donor search reads queued copies).
//! Only when the primary succeeds do the others go to history (DELETED/DUPE,
//! nzb kept); when every copy failed the group goes to history as failures.
//!
//! F16a: the order the held copies are failed over in is computed here, once
//! ([`failover_order`]), and written on every member as [`ORDER_PARAM`] and
//! [`PRIMARY_PARAM`], so the web UI shows exactly the order failover picks
//! ([`next_held_host`] takes the first live copy of the same order).

use crate::status::{DeleteStatus, DupeMode};

/// `yes` on a held copy: paused at the lowest priority by its fleet.
pub const HELD_PARAM: &[u8] = b"DupeHeld";
/// The priority a copy had before it was held, restored when it is released.
pub const HELD_PRIORITY_PARAM: &[u8] = b"DupeHeldPriority";
/// `yes` while the fleet's background probe has not classified the copy yet.
pub const PROBING_PARAM: &[u8] = b"DupeProbing";
/// `yes` on every copy a fleet grouped by name added, from the moment it is
/// added: durable, never cleared (a restart in the middle of a probe clears
/// `DupeProbing`, and `DupeFleet` is written only when the copy is ranked).
pub const MEMBER_PARAM: &[u8] = b"DupeFleetMember";
/// The copy's place in its fleet: `0` the primary (downloading), `1` the copy
/// failover tries next, then `2`, `3`, ...
pub const ORDER_PARAM: &[u8] = b"DupeFleetOrder";
/// The NZBID of the fleet's primary (`0` while none downloads).
pub const PRIMARY_PARAM: &[u8] = b"DupeFleetPrimary";
/// How easy the copy is to borrow into ([`crate::donorkind::primary_ease`]):
/// `0` bare or split, `1` stored archive, `2` compressed, `3` encrypted.
pub const EASE_PARAM: &[u8] = b"DupeEase";
/// The priority of a held copy: the lowest NZBGet knows ("very low").
pub const HELD_PRIORITY: i32 = -100;
/// The ids of the files a hold paused (comma separated): only these are
/// resumed on release, so files the user paused and extra par2 volumes stay.
pub const HELD_FILES_PARAM: &[u8] = b"DupeHeldFiles";
/// F2c: the priority the fleet gave its primary so it downloads first (the
/// scheduler takes the highest priority before the queue order, so the front
/// of the queue alone loses to any item of a higher priority).
pub const BOOST_PARAM: &[u8] = b"DupeFleetBoost";
/// The priority the primary had before its fleet raised it ([`BOOST_PARAM`]),
/// given back when the copy is held again or leaves its fleet.
pub const OWN_PRIORITY_PARAM: &[u8] = b"DupeFleetOwnPriority";
/// The highest priority a fleet gives its primary: just under force (900),
/// which would download it even while downloads are paused.
pub const PRIMARY_PRIORITY_MAX: i32 = 899;

/// What the failover order is computed from, per held copy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemberFacts {
    /// probed alive share in permille, `-1` unverified
    pub alive: i32,
    /// the sample it rests on: present and answered articles
    /// ([`crate::dupesearch_coord::ALIVE_SAMPLE_PARAM`]; 0, 0 unknown)
    pub sample: (i32, i32),
    /// tried and failed its health check (kept as a donor): never failed over to
    pub parked: bool,
    /// archive headers encrypted and no password
    pub locked: bool,
    /// a twin of the fleet (same files by par2 lists)
    pub twin: bool,
    /// [`crate::donorkind::DonorKind`] as `u8` (borrowable before unknown before unborrowable)
    pub kind: u8,
    /// [`EASE_PARAM`]
    pub ease: u8,
    /// TwinCheck's sample, taken against the fleet's primary, found it the
    /// same files as that copy (`DupeSampled` `twin:hdr`, `rerar:<tail>`: a re-RAR lends its middle
    /// articles, or `samefiles`: stream repair copies whole files of it)
    pub sampled_same_files: bool,
    /// an encrypted 7-Zip set (its nzb carries the password), named as one
    /// (`.7z`, `.7z.001`) or found one by the kind probe from the 7-Zip
    /// signature in its first article
    /// ([`crate::donorkind::ENCRYPTED_7Z_PARAM`], so under obfuscated names
    /// too): labelled unborrowable because its first article cannot tell how
    /// it is packed, though a stored one takes borrowed bytes by range. An
    /// obfuscated set whose first volume's first article the probe could not
    /// read (or did not read: names that do not sort it first) is not seen,
    /// and stays `unknown`, never judged either
    pub encrypted_7z: bool,
    /// bytes of the files its nzb lists as par2 (index and recovery volumes)
    /// and of all its files (a file counts as par2 by its name); `par_size`
    /// 0 is not known (an obfuscated post lists its par2 files under other
    /// names); a post naming only some of them understates its recovery
    pub par_size: i64,
    /// whether its par2 files hold recovery blocks, by their names: `Some(true)`
    /// a recovery volume is listed (`.volNN+MM.par2`), `Some(false)` only an
    /// index is, `None` not known: no file named as par2 (none posted, or
    /// obfuscated names), or not read (it is read only for the copies
    /// [`Self::fragile`] can apply to; [`par_recovery_of`])
    pub par_recovery: Option<bool>,
    pub size: i64,
    /// bytes it still has to download, paused files included (0 not known:
    /// the whole `size`); a copy released before and held again keeps what it
    /// downloaded ([`crate::repaircost`] does not count those bytes again)
    pub remaining: i64,
    /// its par2 file-list fingerprint (`DupeFiles`, hashed by
    /// [`crate::repaircost::files_fp_of`]; 0 none): two twins with the same
    /// one are each other's twins
    pub files_fp: u64,
    /// donor bytes its stream repairs fetched (`DupeBorrowFetched`) and the
    /// bytes they recovered, while it downloaded: their yield
    /// ([`crate::repaircost::borrow_yield_permille`]) tells a borrow that
    /// works from one that fails
    pub borrow_fetched: i64,
    pub borrow_recovered: i64,
    pub score: i32,
    pub id: i32,
}

impl MemberFacts {
    /// Whether the copy can still complete the release: alive or unverified,
    /// never tried and failed.
    pub fn live(&self) -> bool {
        !self.parked && self.alive != 0
    }

    /// Whether failover picks the copy: live and extractable (a locked copy
    /// is refused, its archive needs a password nobody has).
    pub fn pickable(&self) -> bool {
        self.live() && !self.locked
    }

    /// Whether the copy, measured, misses more than its par2 can rebuild and
    /// can borrow nothing to make up the rest (soak r0023): its packing is
    /// unborrowable as the fleet labels it (compressed, or encrypted without
    /// a password it carries) and not an encrypted 7-Zip set named as one
    /// (its packing is not known; the exclusion is the 7-Zip's alone: a RAR
    /// whose encrypted headers no password opened is judged, nothing can
    /// decrypt it to lend it bytes), it is labelled no twin and TwinCheck's
    /// sample did not find it the same files as the primary (two held copies
    /// are never compared with each other here), so nothing is known to lend
    /// it bytes; and the share of its data missing, `1 - alive`, is more than
    /// its par2 files, themselves alive at the same share, hold. The judgement leans to "repairable": the alive
    /// share is the upper bound its sample allows
    /// ([`crate::dupesearch_nzb::wilson_upper`], one dead article in ten is
    /// not taken for 10% gone), and the par2 bytes count the index and packet
    /// headers as recovery too. It takes the sample's misses for data: a copy
    /// whose only sampled misses were par2 articles is judged as if its data
    /// missed them (rare; the copy is still failed over to, last). Such a
    /// copy fails its repair however healthy it looks (r0023's -m3 copies
    /// with an index and no recovery volumes). A copy whose par2 or total
    /// size is not known (0) is never judged so; one with an alive share but
    /// no sample behind it is judged by the share alone.
    pub fn unrepairable(&self) -> bool {
        if self.twin
            || self.sampled_same_files
            || self.encrypted_7z
            || self.kind != crate::donorkind::DonorKind::Unborrowable as u8
            || self.alive < 0
            || self.size <= 0
            || self.par_size <= 0
        {
            return false;
        }
        let bound = if self.sample.1 > 0 && self.sample.0 >= self.sample.1 {
            1000
        } else if self.sample.1 > 0 {
            (crate::dupesearch_nzb::wilson_upper(self.sample.0, self.sample.1) * 1000.0).ceil() as i32
        } else {
            0
        };
        let alive = i128::from(self.alive.max(bound).min(1000));
        let par = i128::from(self.par_size.clamp(0, self.size));
        let data = i128::from(self.size) - par;
        (1000 - alive) * data > alive * par
    }

    /// Whether the copy, measured, misses articles, holds no par2 recovery
    /// block (its par2 files, by name, are an index only) and is of a packing
    /// the fleet could not tell (`unknown`: a 7-Zip, an encrypted or a nested
    /// set), and nothing proves it the same files as the primary (no twin, no
    /// re-RAR or same-files sample): it completes only if borrowed bytes
    /// reach every hole through a payload map that may not be built (soak
    /// r0038: four such copies failed in turn while stored and bare-split
    /// copies waited). Within its health tier it goes after every other copy
    /// (the coordinator's rule, after twins, re-RARs and stored or bare-split
    /// alts at least as healthy, with "as healthy" read as the same tier). A
    /// copy with recovery blocks, or whose par2 is not known (obfuscated
    /// names), is never fragile: lean "repairable". An index named `.par2`
    /// beside recovery volumes under obfuscated names reads as an index only
    /// (a known limit).
    pub fn fragile(&self) -> bool {
        !self.twin
            && !self.sampled_same_files
            && self.kind == crate::donorkind::DonorKind::Unknown as u8
            && self.par_recovery == Some(false)
            && self.alive >= 0
            && (self.alive < 1000 || self.sample.0 < self.sample.1)
    }

    /// healthy, weak, unverified, unrepairable, locked, dead (the user's
    /// rule, F16a: a locked copy is never failed over to, so it goes after
    /// every copy that is; r0023: a copy that cannot be repaired is tried
    /// after every copy that may complete, whatever its alive share)
    fn tier(&self) -> u8 {
        if !self.live() {
            5
        } else if self.locked {
            4
        } else if self.unrepairable() {
            3
        } else if self.alive < 0 {
            2
        } else if !crate::dupesearch_nzb::sampled_healthy(self.sample.0, self.sample.1, self.alive) {
            1
        } else {
            0
        }
    }
}

/// [`MemberFacts::par_recovery`] from a copy's file names (as its nzb lists
/// them): `Some(true)` when one is a par2 recovery volume, `Some(false)` when
/// par2 files are listed and all are an index, `None` when no file is named
/// as par2 (none posted, or posted under obfuscated names: not known).
pub fn par_recovery_of<'a>(names: impl IntoIterator<Item = &'a [u8]>) -> Option<bool> {
    let mut index = false;
    for name in names {
        match crate::parparser::parse_par_filename(name, false) {
            Some((_, blocks)) if blocks > 0 => return Some(true),
            Some(_) => index = true,
            None => {}
        }
    }
    index.then_some(false)
}

/// [`MemberFacts::sample`] from a `DupeAliveSample` value, `present/answered`:
/// (0, 0), no sample, when missing, malformed or impossible.
pub fn parse_alive_sample(v: Option<&[u8]>) -> (i32, i32) {
    v.and_then(|v| {
        let (p, a) = std::str::from_utf8(v).ok()?.trim().split_once('/')?;
        let (p, a): (i32, i32) = (p.trim().parse().ok()?, a.trim().parse().ok()?);
        (0 <= p && p <= a).then_some((p, a))
    })
    .unwrap_or((0, 0))
}

/// The failover order of a fleet's held copies (indices into `members`):
/// probed alive share first (healthy copies, at least 97.5% as their sample
/// measures it, [`crate::dupesearch_nzb::sampled_healthy`], before weak
/// ones), then the ease of borrowing into (bare or split, stored, compressed,
/// encrypted: F10), twins before alts; then unverified copies; then copies
/// that miss more than their par2 rebuilds and can borrow nothing
/// ([`MemberFacts::unrepairable`], by alive share); locked copies after every
/// extractable one; dead or parked copies last. Weak copies
/// go by their alive share first: a 90% copy completes where a 40% one can't.
pub fn failover_order(members: &[MemberFacts]) -> Vec<usize> {
    failover_order_with(members, &[])
}

/// [`failover_order`] with the repair cost forecast ([`crate::repaircost`])
/// taking `extra`, the copies of the fleet not among `members` (the primary,
/// the copy failing over), as lenders too. Within a health tier (healthy or
/// weak: the 97.5% line is never crossed) a copy whose holes no known path
/// covers (unverified) goes after every other copy, and a
/// [`MemberFacts::fragile`] one after that, and verified copies go by their forecast bytes in steps of a
/// tenth of the largest copy ([`crate::repaircost::cost_bucket`]) before the
/// other keys, so only a material difference reorders them; a copy whose
/// size is not known has no forecast and goes after the verified ones.
pub fn failover_order_with(members: &[MemberFacts], extra: &[MemberFacts]) -> Vec<usize> {
    order_by_costs(members, &crate::repaircost::forecast_all(members, extra))
}

/// [`failover_order_with`] on forecasts already made (`costs[i]` for
/// `members[i]`).
fn order_by_costs(members: &[MemberFacts], costs: &[crate::repaircost::CopyCost]) -> Vec<usize> {
    let tiers: Vec<u8> = members.iter().map(MemberFacts::tier).collect();
    let largest = members.iter().map(|m| m.size).max().unwrap_or(0);
    // soak r0038: within a health tier a fragile copy goes last; the forecast
    // puts every copy without a verified path there
    // (a fragile copy after an unverified one: its map may not even be built),
    // and a copy that finishes only through post-processing work (a par2
    // repair or an unpack after the download) after one that ends extracted
    // and repaired as its download ends
    let unverified: Vec<u8> = members
        .iter()
        .zip(costs)
        .map(|(m, c)| {
            if m.fragile() {
                3
            } else if c.path == crate::repaircost::Path::Unverified {
                2
            } else {
                u8::from(c.post.is_some())
            }
        })
        .collect();
    let bucket: Vec<i64> = costs.iter().map(|c| crate::repaircost::cost_bucket(c, largest)).collect();
    let mut order: Vec<usize> = (0..members.len()).collect();
    order.sort_by(|&a, &b| {
        let (x, y) = (&members[a], &members[b]);
        let tier = tiers[a].cmp(&tiers[b]);
        let forecast = match tiers[a] {
            0 | 1 => unverified[a].cmp(&unverified[b]).then_with(|| bucket[a].cmp(&bucket[b])),
            _ => std::cmp::Ordering::Equal,
        };
        let rest = match tiers[a] {
            0 => x
                .ease
                .cmp(&y.ease)
                .then_with(|| y.twin.cmp(&x.twin))
                .then_with(|| x.kind.cmp(&y.kind))
                .then_with(|| y.alive.cmp(&x.alive)),
            1 | 3 => y
                .alive
                .cmp(&x.alive)
                .then_with(|| x.ease.cmp(&y.ease))
                .then_with(|| y.twin.cmp(&x.twin))
                .then_with(|| x.kind.cmp(&y.kind)),
            _ => y
                .twin
                .cmp(&x.twin)
                .then_with(|| x.kind.cmp(&y.kind))
                .then_with(|| y.alive.cmp(&x.alive)),
        };
        tier.then(forecast)
            .then(rest)
            .then_with(|| y.score.cmp(&x.score))
            .then_with(|| x.id.cmp(&y.id))
    });
    order
}

/// The label the failover position shows: `next` for the first, then the place.
pub fn position_label(order: i32) -> String {
    match order {
        0 => "primary".to_string(),
        1 => "next".to_string(),
        n => n.to_string(),
    }
}

/// The order the held copies are shown in (indices into `held`, which is in
/// [`failover_order`], each with whether it is still being probed): the
/// copies failover can pick now first, in that order, so place 1 ("next") is
/// the copy failover takes; then copies still being probed, locked copies
/// and dead ones, in failover order.
pub fn display_order(held: &[(MemberFacts, bool)]) -> Vec<usize> {
    let ready = |i: &usize| held[*i].0.pickable() && !held[*i].1;
    let mut out: Vec<usize> = (0..held.len()).filter(ready).collect();
    out.extend((0..held.len()).filter(|i| !ready(i)));
    out
}

/// The place written as [`ORDER_PARAM`] for each held copy, in
/// [`display_order`] (indices into `held` with their place). Place 1
/// ("next") goes only to a copy failover can take now: while every held copy
/// is still being probed, locked or dead, the places start at 2, so a copy
/// still being probed is never shown as next, not even for one refresh (B5).
pub fn display_places(held: &[(MemberFacts, bool)]) -> Vec<(usize, i32)> {
    let ready = |i: usize| held[i].0.pickable() && !held[i].1;
    let order = display_order(held);
    let first = if order.first().is_some_and(|&i| ready(i)) { 1 } else { 2 };
    order
        .into_iter()
        .enumerate()
        .map(|(pos, i)| (i, first + pos as i32))
        .collect()
}

/// What a held copy becomes when its fleet ends with no live copy left: a
/// failure (dead: nothing of it alive) or a donor kept in history
/// (DELETED/DUPE, F3: any article alive, or not known, or locked).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    Failure,
    Donor,
}

pub fn ending_of(f: &MemberFacts) -> Ending {
    if f.alive == 0 {
        Ending::Failure
    } else {
        Ending::Donor
    }
}

/// Whether a fleet ended with no live copy: nothing downloads, nothing is
/// being probed (neither the key nor a held copy), held copies are left and
/// failover can pick none of them.
pub fn fleet_ended(active: usize, probing: bool, held: &[(MemberFacts, bool)]) -> bool {
    active == 0 && !probing && !held.is_empty() && !held.iter().any(|(f, p)| *p || f.pickable())
}

/// The priority a copy leaving its hold gets: the user's own when they
/// changed it while it was held, else the one it had before.
pub fn released_priority(current: i32, stored: Option<i32>) -> i32 {
    if current != HELD_PRIORITY {
        current
    } else {
        stored.unwrap_or(0)
    }
}

/// F2c: the priority a fleet's primary needs to download before every other
/// queued item, or None when it keeps its own. `current` is its priority now,
/// `boost` the one the fleet gave it last ([`BOOST_PARAM`], None when it never
/// did) and `others` the priorities of the queued items it competes with (not
/// held, not another fleet's primary). The scheduler takes the highest
/// priority first and the queue order only among equals, so the primary goes
/// one above the highest, never to force (900 and up, which downloads even
/// while downloads are paused; an item there keeps winning). A priority the
/// user set after the fleet raised it stays theirs.
pub fn primary_priority(current: i32, boost: Option<i32>, others: &[i32]) -> Option<i32> {
    if boost.is_some_and(|b| b != current) {
        return None;
    }
    let top = others.iter().copied().filter(|&p| p <= PRIMARY_PRIORITY_MAX).max()?;
    let want = top.saturating_add(1).min(PRIMARY_PRIORITY_MAX);
    (want > current).then_some(want)
}

/// The priority to keep for a copy its fleet raised ([`primary_priority`]):
/// its own from before while the raised one is still in place, else the
/// current one (the user changed it since).
pub fn unboosted_priority(current: i32, boost: Option<i32>, own: Option<i32>) -> i32 {
    match (boost, own) {
        (Some(b), Some(o)) if b == current => o,
        _ => current,
    }
}

/// [`HELD_FILES_PARAM`] from file ids, and back.
pub fn held_files_param(ids: &[i32]) -> String {
    ids.iter().map(i32::to_string).collect::<Vec<_>>().join(",")
}

pub fn parse_held_files(value: &[u8]) -> Vec<i32> {
    std::str::from_utf8(value)
        .unwrap_or("")
        .split(',')
        .filter_map(|v| v.trim().parse().ok())
        .collect()
}

/// `yes` on a copy that leaves its fleet without its files deleted, whatever
/// the delete mode says (a copy sharing the primary's folder, or held copies
/// a fleet ends with): `prepost::delete_cleanup_host` leaves its disk alone.
pub const KEEP_FILES_PARAM: &[u8] = b"DupeKeepFiles";

/// Whether two download folders are one: the same path, or the same folder
/// once resolved (links, `..`), or equal ignoring case on macOS, whose file
/// systems are case-insensitive by default.
pub fn same_folder(a: &[u8], b: &[u8]) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    if a == b {
        return true;
    }
    let resolve = |p: &[u8]| std::fs::canonicalize(std::ffi::OsStr::new(std::str::from_utf8(p).ok()?)).ok();
    if let (Some(x), Some(y)) = (resolve(a), resolve(b)) {
        if x == y {
            return true;
        }
    }
    let trim = |p: &[u8]| -> Vec<u8> {
        let mut v = p.to_vec();
        while v.len() > 1 && v.last() == Some(&b'/') {
            v.pop();
        }
        v
    };
    let (a, b) = (trim(a), trim(b));
    a == b || (cfg!(target_os = "macos") && a.eq_ignore_ascii_case(&b))
}

/// Keys whose fleet is being ended or refreshed now: a nested end or refresh
/// of the same key (the queue editor runs a deleted copy's completion inline,
/// which refreshes its fleet) does nothing, so the outer walk keeps its copies.
static BUSY_KEYS: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());

/// Holds a key busy while it lives; None when the key is busy already.
pub struct BusyKey(Vec<u8>);

impl BusyKey {
    pub fn enter(key: &[u8]) -> Option<Self> {
        let key = key.to_ascii_lowercase();
        let mut keys = BUSY_KEYS.lock().unwrap_or_else(|e| e.into_inner());
        if keys.contains(&key) {
            return None;
        }
        keys.push(key.clone());
        Some(Self(key))
    }
}

impl Drop for BusyKey {
    fn drop(&mut self) {
        let mut keys = BUSY_KEYS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = keys.iter().position(|k| *k == self.0) {
            keys.remove(pos);
        }
    }
}

/// Keys whose background probe runs now (see [`ProbingGuard`]): their
/// `DupeProbing` copies are not stale.
static PROBING_KEYS: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());

/// Marks a key as probed in the background while it lives.
pub struct ProbingGuard(Vec<u8>);

impl ProbingGuard {
    pub fn enter(key: &[u8]) -> Self {
        let key = key.to_ascii_lowercase();
        PROBING_KEYS.lock().unwrap_or_else(|e| e.into_inner()).push(key.clone());
        Self(key)
    }
}

impl Drop for ProbingGuard {
    fn drop(&mut self) {
        let mut keys = PROBING_KEYS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = keys.iter().position(|k| *k == self.0) {
            keys.remove(pos);
        }
    }
}

/// Whether the key's background probe runs now.
pub fn probing(key: &[u8]) -> bool {
    let key = key.to_ascii_lowercase();
    PROBING_KEYS.lock().unwrap_or_else(|e| e.into_inner()).contains(&key)
}

#[cfg(unix)]
pub(crate) use host::*;

#[cfg(unix)]
mod host {
    use super::*;
    use crate::queuesubsys_host::{NzbRef, NzbSnap, QueueSubsysHost};

    fn flag(host: &QueueSubsysHost, ptr: NzbRef, name: &[u8]) -> bool {
        host.nzb_get_param(ptr, name)
            .is_some_and(|v| v.trim_ascii().eq_ignore_ascii_case(b"yes"))
    }

    /// Whether the copy is held by its fleet.
    pub(crate) fn is_held(host: &QueueSubsysHost, ptr: NzbRef) -> bool {
        flag(host, ptr, HELD_PARAM)
    }

    /// Whether the fleet's probe has not classified the copy yet.
    pub(crate) fn is_probing(host: &QueueSubsysHost, ptr: NzbRef) -> bool {
        flag(host, ptr, PROBING_PARAM)
    }

    /// Whether a download's fleet keeps its copies in the queue (F16): copies
    /// grouped by name, in DupeMode SCORE, with the duplicate check on.
    pub(crate) fn holds_in_queue(host: &QueueSubsysHost, nzb: &NzbSnap) -> bool {
        nzb.kind == crate::queuesubsys_host::NK_NZB
            && nzb.dupe_mode == DupeMode::Score
            && crate::dupesearch_coord::is_group_key(&nzb.dupe_key)
            && host.opts().dupe_check
    }

    /// The queued copies of a fleet key (not being deleted).
    pub(crate) fn queued_members(host: &QueueSubsysHost, dq_ptr: usize, key: &[u8]) -> Vec<NzbSnap> {
        queue_snaps(host, dq_ptr)
            .into_iter()
            .filter(|q| is_member(q, key))
            .collect()
    }

    /// Every queued item's snapshot, in queue order.
    fn queue_snaps(host: &QueueSubsysHost, dq_ptr: usize) -> Vec<NzbSnap> {
        (0..host.queue_len(dq_ptr))
            .map(|i| host.queue_at(dq_ptr, i))
            .filter(|qp| qp.is_some())
            .map(|qp| host.nzb_snap(qp, false))
            .collect()
    }

    /// Whether a queued item is a copy of the fleet `key` (not being deleted).
    fn is_member(q: &NzbSnap, key: &[u8]) -> bool {
        q.kind == crate::queuesubsys_host::NK_NZB
            && !q.deleting
            && q.delete_status == DeleteStatus::None
            && q.dupe_key.eq_ignore_ascii_case(key)
    }

    pub(crate) fn facts_of(host: &QueueSubsysHost, q: &NzbSnap) -> MemberFacts {
        let mut f = facts_of_params(host, q);
        // the file names are read only for the copies they can matter to: an
        // unborrowable copy of the encrypted ease (a 7-Zip or a RAR with
        // encrypted headers, such as r0023's -m3 -hp copy) that would be
        // judged unrepairable without them; a file snapshot per file, per
        // refresh, for each such held copy
        if f.ease == 3 && f.unrepairable() {
            f.encrypted_7z = host
                .nzb_get_param(q.ptr, crate::donorkind::ENCRYPTED_7Z_PARAM)
                .is_some_and(|v| v.trim_ascii() == b"yes")
                || (0..host.nzb_file_len(q.ptr))
                    .any(|i| crate::donorkind::is_7z_name(&host.file_snap(host.nzb_file_at(q.ptr, i)).filename));
        }
        // and the par2 names only for a copy that may be fragile (unknown
        // packing, measured, missing articles, nothing proving its files), or
        // whose holes its par2 bytes could hold, so listed recovery volumes
        // would give the repair cost forecast a path
        f.par_recovery = Some(false);
        if f.fragile() || crate::repaircost::par2_could_cover(&f) {
            let names: Vec<Vec<u8>> = (0..host.nzb_file_len(q.ptr))
                .map(|i| host.file_snap(host.nzb_file_at(q.ptr, i)).filename)
                .collect();
            f.par_recovery = par_recovery_of(names.iter().map(Vec::as_slice));
        } else {
            f.par_recovery = None;
        }
        f
    }

    /// [`facts_of`] without the file names: for a caller that needs only
    /// whether the copy is live.
    pub(crate) fn facts_of_params(host: &QueueSubsysHost, q: &NzbSnap) -> MemberFacts {
        let kind = crate::donorkind::DonorKind::from_param(
            host.nzb_get_param(q.ptr, crate::donorkind::KIND_PARAM).as_deref(),
        );
        let twin_label = host
            .nzb_get_param(q.ptr, b"DupeKind")
            .is_some_and(|v| v.starts_with(b"twin"));
        MemberFacts {
            alive: crate::dupecoord::alive_permille_host(host, q.ptr),
            sample: parse_alive_sample(
                host.nzb_get_param(q.ptr, crate::dupesearch_coord::ALIVE_SAMPLE_PARAM).as_deref(),
            ),
            parked: host.nzb_get_param(q.ptr, crate::dupecoord::PARKED_PARAM).is_some(),
            locked: crate::dupecoord::locked_host(host, q.ptr),
            twin: kind == crate::donorkind::DonorKind::Twin || twin_label,
            kind: kind as u8,
            ease: host
                .nzb_get_param(q.ptr, EASE_PARAM)
                .and_then(|v| std::str::from_utf8(&v).ok()?.trim().parse::<u8>().ok())
                .unwrap_or(2),
            sampled_same_files: host
                .nzb_get_param(q.ptr, b"DupeSampled")
                .and_then(|v| crate::twinfields::SampleVerdict::from_param(&v))
                .is_some_and(|v| {
                    matches!(
                        v,
                        crate::twinfields::SampleVerdict::Twin
                            | crate::twinfields::SampleVerdict::Rerar { .. }
                            | crate::twinfields::SampleVerdict::SameFiles
                    )
                }),
            encrypted_7z: false,
            par_size: q.par_size,
            par_recovery: None,
            size: q.size,
            remaining: q.remaining_size,
            files_fp: crate::repaircost::files_fp_of(host.nzb_get_param(q.ptr, b"DupeFiles").as_deref()),
            borrow_fetched: host
                .nzb_get_param(q.ptr, crate::streamrepair_coord::BORROW_FETCHED_PARAM)
                .and_then(|v| std::str::from_utf8(crate::cstr::until_nul(&v)).ok()?.trim().parse::<i64>().ok())
                .unwrap_or(0),
            borrow_recovered: q.dupe_recovered_bytes,
            score: q.dupe_score,
            id: q.id,
        }
    }

    /// The held copies of `key` in failover order, with their facts; `exclude`
    /// is left out (the copy failing over).
    pub(crate) fn held_in_order(
        host: &QueueSubsysHost,
        dq_ptr: usize,
        key: &[u8],
        exclude: NzbRef,
    ) -> Vec<(NzbSnap, MemberFacts)> {
        held_in_order_of(host, &queued_members(host, dq_ptr, key), exclude)
    }

    /// [`held_in_order`] among `members`, the fleet's queued copies.
    fn held_in_order_of(host: &QueueSubsysHost, members: &[NzbSnap], exclude: NzbRef) -> Vec<(NzbSnap, MemberFacts)> {
        held_in_order_costs_of(host, members, exclude)
            .into_iter()
            .map(|(q, f, _)| (q, f))
            .collect()
    }

    /// [`held_in_order_of`] with each copy's repair cost forecast.
    fn held_in_order_costs_of(
        host: &QueueSubsysHost,
        members: &[NzbSnap],
        exclude: NzbRef,
    ) -> Vec<(NzbSnap, MemberFacts, crate::repaircost::CopyCost)> {
        let held: Vec<&NzbSnap> = members
            .iter()
            .filter(|q| q.ptr != exclude && is_held(host, q.ptr))
            .collect();
        let facts: Vec<MemberFacts> = held.iter().map(|q| facts_of(host, q)).collect();
        // the copies not held lend too (the primary); never the copy failing
        // over: its parked share is not written yet when failover picks
        let extra: Vec<MemberFacts> = members
            .iter()
            .filter(|q| q.ptr != exclude && !held.iter().any(|h| h.ptr == q.ptr))
            .map(|q| facts_of_params(host, q))
            .collect();
        let costs = crate::repaircost::forecast_all(&facts, &extra);
        order_by_costs(&facts, &costs)
            .into_iter()
            .map(|i| (held[i].clone(), facts[i], costs[i]))
            .collect()
    }

    /// The repair cost forecast line for releasing held copy `q` as its
    /// fleet's primary: every held copy of the fleet with its forecast
    /// ([`crate::repaircost::decision_line`]), so the soak can audit each
    /// choice. `from` is the copy failing over, listed first as finishing it
    /// (its own holes and the measured yield of its borrows so far). None when
    /// `q` is not a held copy of a fleet that holds.
    fn forecast_line(
        host: &QueueSubsysHost,
        dq_ptr: usize,
        q: &NzbSnap,
        why: &[u8],
        from: Option<&NzbSnap>,
    ) -> Option<Vec<u8>> {
        if !holds_in_queue(host, q) || !is_held(host, q.ptr) {
            return None;
        }
        let members = queued_members(host, dq_ptr, &q.dupe_key);
        // (the copy failing over is held already when a park releases the next one: listed
        // once, as finishing it)
        let ordered = held_in_order_costs_of(host, &members, from.map_or(NzbRef::NONE, |f| f.ptr));
        let mut options: Vec<(Vec<u8>, crate::repaircost::CopyCost)> = Vec::new();
        if let Some(from) = from.filter(|f| f.ptr != q.ptr) {
            let f = facts_of(host, from);
            let others: Vec<MemberFacts> =
                members.iter().filter(|m| m.ptr != from.ptr).map(|m| facts_of_params(host, m)).collect();
            let mut name = b"finishing ".to_vec();
            name.extend_from_slice(&from.name);
            options.push((name, crate::repaircost::forecast(&f, crate::repaircost::lenders_for(&f, &others))));
        }
        options.extend(
            ordered
                .iter()
                .filter(|(o, f, _)| f.pickable() && !is_probing(host, o.ptr))
                .map(|(o, _, c)| (o.name.clone(), *c)),
        );
        Some(crate::repaircost::decision_line(
            &q.dupe_key,
            &q.name,
            &String::from_utf8_lossy(why),
            &options,
            crate::repaircost::measured_rate(),
        ))
    }

    /// The held copy failover picks next for `nzb`'s fleet: the first live one
    /// in [`failover_order`]; never one still being probed.
    pub(crate) fn next_held_host(
        host: &QueueSubsysHost,
        dq_ptr: usize,
        nzb: &NzbSnap,
    ) -> Option<NzbSnap> {
        if !holds_in_queue(host, nzb) {
            return None;
        }
        let ready: Vec<(NzbSnap, MemberFacts)> = held_in_order(host, dq_ptr, &nzb.dupe_key, nzb.ptr)
            .into_iter()
            .filter(|(q, f)| f.pickable() && !is_probing(host, q.ptr))
            .collect();
        // Soak r0045: the primary's extraction ran when its articles vanished, and the copy
        // first in failover order (a stored zip, the easiest to borrow into) had no verified
        // video, while a held stored RAR alt of it did. Kept on the unverified copy, the
        // primary borrowed nothing within the wait and failed over, fetching the movie again.
        // While an extraction runs, the copy that carries it on is the one to pick: a held copy
        // proven to hold the same video that lends by range comes first, within the health
        // tier failover would pick from (a weak or unrepairable copy never jumps a healthy one:
        // a failover downloads it whole).
        if nzb.direct_unpack_status == crate::status::DirectUnpackStatus::Running {
            let first_tier = ready.first().map(|(_, f)| f.tier());
            if let Some((q, _)) = ready.iter().find(|(q, f)| {
                Some(f.tier()) == first_tier && crate::queuecoord::proven_range_lender(host, nzb, q)
            }) {
                return Some(q.clone());
            }
        }
        ready.into_iter().next().map(|(q, _)| q)
    }

    /// Pauses or resumes every file of a copy: through the queue editor when
    /// the copy is in the queue (its paused sizes follow), directly on its
    /// files while it is still being added (the duplicate check of a new copy
    /// runs before it is in the queue).
    fn set_paused(host: &QueueSubsysHost, dq_ptr: usize, q: &NzbSnap, paused: bool) {
        if host.queue_find_by_id(dq_ptr, q.id).is_some() {
            let action = if paused {
                crate::queuesubsys_host::EA_GROUP_PAUSE
            } else {
                crate::queuesubsys_host::EA_GROUP_RESUME
            };
            host.dq_edit_entry(dq_ptr, q.id, action, None);
        } else {
            for i in 0..host.nzb_file_len(q.ptr) {
                let f = host.nzb_file_at(q.ptr, i);
                host.file_set_int(f, crate::queuesubsys_host::FILE_INT_PAUSED, i32::from(paused));
            }
        }
    }

    /// Whether a copy of `key` other than `exclude` downloads (is queued, not held).
    pub(crate) fn has_active(host: &QueueSubsysHost, dq_ptr: usize, key: &[u8], exclude: NzbRef) -> bool {
        queued_members(host, dq_ptr, key)
            .iter()
            .any(|q| q.ptr != exclude && !is_held(host, q.ptr))
    }

    fn int_param(host: &QueueSubsysHost, ptr: NzbRef, name: &[u8]) -> Option<i32> {
        host.nzb_get_param(ptr, name)
            .and_then(|v| std::str::from_utf8(&v).ok()?.trim().parse::<i32>().ok())
    }

    /// The copy's priority without its fleet's raise ([`unboosted_priority`]),
    /// the raise's marks gone.
    fn drop_boost(host: &QueueSubsysHost, ptr: NzbRef, current: i32) -> i32 {
        let own = unboosted_priority(
            current,
            int_param(host, ptr, BOOST_PARAM),
            int_param(host, ptr, OWN_PRIORITY_PARAM),
        );
        host.nzb_set_param(ptr, BOOST_PARAM, None);
        host.nzb_set_param(ptr, OWN_PRIORITY_PARAM, None);
        own
    }

    /// A primary whose fleet ends (it succeeded, or it failed and goes to
    /// history) gets its own priority back and loses the raise's marks, so
    /// post-processing order, History and a later return from it never see
    /// the raise.
    pub(crate) fn unboost_host(host: &QueueSubsysHost, ptr: NzbRef) {
        if host.nzb_get_param(ptr, BOOST_PARAM).is_none() {
            return;
        }
        let current = host.nzb_snap(ptr, false).priority;
        let own = drop_boost(host, ptr, current);
        host.nzb_set_int(ptr, crate::queuesubsys_host::NZB_INT_PRIORITY, own);
        host.nzb_set_int(ptr, crate::queuesubsys_host::NZB_INT_CHANGED, 1);
    }

    /// A queued item as a fleet's primary competes with it for the download
    /// ([`boost_primary_with`]).
    struct Rival {
        ptr: NzbRef,
        key: Vec<u8>,
        priority: i32,
        competes: bool,
    }

    /// The queued items the primaries compete with, read once for a pass over
    /// every fleet ([`refresh_all_host`]) rather than once per primary.
    struct Rivals(Vec<Rival>);

    /// Whether a queued item competes for the download with the primary of a
    /// fleet other than its own: not a held copy, not another fleet's primary
    /// (two fleets would raise each other in turn), not an item paused whole.
    fn competes(host: &QueueSubsysHost, o: &NzbSnap) -> bool {
        o.kind == crate::queuesubsys_host::NK_NZB
            && !o.deleting
            && o.delete_status == DeleteStatus::None
            && !is_held(host, o.ptr)
            && host.nzb_get_param(o.ptr, BOOST_PARAM).is_none()
            // another fleet's primary by its role, raised or not: two
            // fleets keep their own order and never leapfrog
            && !(holds_in_queue(host, o) && host.nzb_get_param(o.ptr, ORDER_PARAM).as_deref() == Some(b"0"))
            && host.nzb_file_len(o.ptr) as i32 != o.paused_file_count
    }

    impl Rivals {
        fn of(host: &QueueSubsysHost, snaps: &[NzbSnap]) -> Self {
            Rivals(
                snaps
                    .iter()
                    .map(|o| Rival {
                        ptr: o.ptr,
                        key: o.dupe_key.clone(),
                        priority: o.priority,
                        competes: competes(host, o),
                    })
                    .collect(),
            )
        }

        fn scan(host: &QueueSubsysHost, dq_ptr: usize) -> Self {
            Self::of(host, &queue_snaps(host, dq_ptr))
        }

        /// The priorities the primary `ptr` of fleet `key` competes with.
        fn others(&self, key: &[u8], ptr: NzbRef) -> Vec<i32> {
            self.0
                .iter()
                .filter(|r| r.competes && r.ptr != ptr && !r.key.eq_ignore_ascii_case(key))
                .map(|r| r.priority)
                .collect()
        }

        /// Reads `ptrs` again after their fleet's refresh changed them (a
        /// raise, a release, a new place).
        fn update(&mut self, host: &QueueSubsysHost, ptrs: &[NzbRef]) {
            for r in self.0.iter_mut().filter(|r| ptrs.contains(&r.ptr)) {
                let o = host.nzb_snap(r.ptr, false);
                r.priority = o.priority;
                r.competes = competes(host, &o);
            }
        }

        /// Drops `ptrs` after their fleet ended: its copies left the queue
        /// and may be freed already, so they are never read again.
        fn forget(&mut self, ptrs: &[NzbRef]) {
            for r in self.0.iter_mut().filter(|r| ptrs.contains(&r.ptr)) {
                r.competes = false;
            }
        }
    }

    #[cfg(test)]
    mod rival_tests {
        use super::*;

        fn rival(addr: usize, key: &[u8], priority: i32, competes: bool) -> Rival {
            Rival { ptr: NzbRef::from_addr(addr), key: key.to_vec(), priority, competes }
        }

        #[test]
        fn a_primary_competes_with_other_fleets_and_plain_items_only() {
            let mut rivals = Rivals(vec![
                rival(1, b"dupes:a", 50, true),  // the primary itself
                rival(2, b"DUPES:A", 70, true),  // its own fleet, any case
                rival(3, b"dupes:b", 20, true),  // another fleet's item
                rival(4, b"", 10, true),         // a plain item
                rival(5, b"dupes:c", 99, false), // held, raised or paused whole
            ]);
            assert_eq!(rivals.others(b"dupes:a", NzbRef::from_addr(1)), vec![20, 10]);
            // an ended fleet's copies never count (nor are they read) again
            rivals.forget(&[NzbRef::from_addr(3)]);
            assert_eq!(rivals.others(b"dupes:a", NzbRef::from_addr(1)), vec![10]);
            assert_eq!(rivals.others(b"dupes:b", NzbRef::from_addr(3)), vec![50, 70, 10]);
        }
    }

    /// F2c: raises a downloading copy of `key` (its primary) above every other
    /// queued item ([`primary_priority`]), so it downloads at once whatever
    /// the priorities of the rest of the queue. `rivals` are the queued items it
    /// competes with. Returns whether it changed.
    fn boost_primary_with(host: &QueueSubsysHost, rivals: &Rivals, key: &[u8], ptr: NzbRef) -> bool {
        let q = host.nzb_snap(ptr, false);
        let others = rivals.others(key, ptr);
        let boost = int_param(host, ptr, BOOST_PARAM);
        let Some(want) = primary_priority(q.priority, boost, &others) else {
            return false;
        };
        if boost.is_none() {
            host.nzb_set_param(ptr, OWN_PRIORITY_PARAM, Some(q.priority.to_string().as_bytes()));
        }
        host.nzb_set_param(ptr, BOOST_PARAM, Some(want.to_string().as_bytes()));
        host.nzb_set_int(ptr, crate::queuesubsys_host::NZB_INT_PRIORITY, want);
        let mut msg = b"Raising ".to_vec();
        msg.extend_from_slice(&q.name);
        msg.extend_from_slice(
            format!(" to priority {want}, above every other queued item: the primary of its fleet downloads first")
                .as_bytes(),
        );
        host.nzb_print_message(ptr, crate::queuesubsys_host::MK_INFO, &crate::releasename::log_name(&msg));
        host.nzb_set_int(ptr, crate::queuesubsys_host::NZB_INT_CHANGED, 1);
        true
    }

    /// Holds a queued copy: paused, at the lowest priority, marked [`HELD_PARAM`].
    /// A copy already in the queue records the files the hold paused
    /// ([`HELD_FILES_PARAM`]), so a release resumes only those.
    pub(crate) fn hold_host(host: &QueueSubsysHost, dq_ptr: usize, q: &NzbSnap, why: &[u8]) {
        if !is_held(host, q.ptr) {
            // a primary held again keeps its own priority, not its fleet's raise
            let own = drop_boost(host, q.ptr, q.priority);
            host.nzb_set_param(q.ptr, HELD_PRIORITY_PARAM, Some(own.to_string().as_bytes()));
            if host.queue_find_by_id(dq_ptr, q.id).is_some() {
                let mut paused_now = Vec::new();
                for i in 0..host.nzb_file_len(q.ptr) {
                    let f = host.file_snap(host.nzb_file_at(q.ptr, i));
                    if !f.paused && !f.deleted {
                        host.file_set_int(f.ptr, crate::queuesubsys_host::FILE_INT_PAUSED, 1);
                        paused_now.push(f.id);
                    }
                }
                host.nzb_set_param(q.ptr, HELD_FILES_PARAM, Some(held_files_param(&paused_now).as_bytes()));
                stop_held_extraction(host, dq_ptr, q.ptr);
            } else {
                // still being added: nothing of it is the user's yet; the
                // release resumes it as a fresh copy (extra pars paused)
                set_paused(host, dq_ptr, q, true);
            }
        }
        host.nzb_set_param(q.ptr, HELD_PARAM, Some(b"yes"));
        host.nzb_set_int(q.ptr, crate::queuesubsys_host::NZB_INT_PRIORITY, HELD_PRIORITY);
        if !why.is_empty() {
            let mut msg = b"Holding ".to_vec();
            msg.extend_from_slice(&q.name);
            msg.extend_from_slice(b" in its fleet: ");
            msg.extend_from_slice(why);
            host.nzb_print_message(q.ptr, crate::queuesubsys_host::MK_INFO, &crate::releasename::log_name(&msg));
        }
        host.nzb_set_int(q.ptr, crate::queuesubsys_host::NZB_INT_CHANGED, 1);
    }

    /// A copy the hold pauses downloads no more volume: its direct unpack would wait for its
    /// next one for ever, and a copy of the key that extracts counts as active
    /// (`queuecoord::is_queued_dupe_active`), so the copy the fleet releases in its place
    /// never got an article (repair soak r0006/r0009: the promoted backup sat QUEUED with
    /// nothing downloading until a restart). Its live repair would go on borrowing for a copy
    /// that no longer downloads, and a writer-fed extraction left registered keeps the article
    /// cache writing early (`livewrite::any_wanted`). All three stop, as the weak-primary
    /// switch stopped them before it failed over; the other failovers (par2 damage, dead
    /// download, health) held the copy with its extraction running.
    fn stop_held_extraction(host: &QueueSubsysHost, dq_ptr: usize, ptr: NzbRef) {
        let n = host.nzb_snap(ptr, false);
        if n.has_unpack_thread {
            host.direct_unpack_stop(dq_ptr, ptr);
        }
        if n.has_live_repair_thread {
            host.live_repair_stop(ptr);
        }
        crate::livewrite::forget(n.id);
    }

    /// Takes a copy out of its fleet's hold: its own priority back (the
    /// user's, when they changed it meanwhile) and the hold's marks gone.
    /// Its files stay as they are.
    pub(crate) fn leave_fleet_host(host: &QueueSubsysHost, ptr: NzbRef) {
        let q = host.nzb_snap(ptr, false);
        let stored = int_param(host, ptr, HELD_PRIORITY_PARAM);
        if stored.is_some() || is_held(host, ptr) {
            host.nzb_set_int(ptr, crate::queuesubsys_host::NZB_INT_PRIORITY, released_priority(q.priority, stored));
        } else if host.nzb_get_param(ptr, BOOST_PARAM).is_some() {
            // a primary leaving its fleet gets its own priority back
            let own = drop_boost(host, ptr, q.priority);
            host.nzb_set_int(ptr, crate::queuesubsys_host::NZB_INT_PRIORITY, own);
        }
        for name in [HELD_PARAM, HELD_PRIORITY_PARAM, PROBING_PARAM, HELD_FILES_PARAM] {
            host.nzb_set_param(ptr, name, None);
        }
        host.nzb_set_int(ptr, crate::queuesubsys_host::NZB_INT_CHANGED, 1);
    }

    /// Releases a held copy: it downloads at its own priority again. Only the
    /// files the hold paused are resumed; a copy held as it was added resumes
    /// as a fresh copy does (every file, then the extra par2 volumes paused
    /// again unless ParCheck is Force).
    pub(crate) fn release_host(host: &QueueSubsysHost, dq_ptr: usize, q: &NzbSnap, why: &[u8]) {
        release_host_from(host, dq_ptr, q, why, None);
    }

    /// [`release_host`] for a failover from copy `from`: its forecast line
    /// lists finishing `from` too.
    pub(crate) fn release_host_from(
        host: &QueueSubsysHost,
        dq_ptr: usize,
        q: &NzbSnap,
        why: &[u8],
        from: Option<&NzbSnap>,
    ) {
        if let Some(line) = forecast_line(host, dq_ptr, q, why, from) {
            host.nzb_print_message(q.ptr, crate::queuesubsys_host::MK_INFO, &crate::releasename::log_name(&line));
        }
        let held_files = host.nzb_get_param(q.ptr, HELD_FILES_PARAM).map(|v| parse_held_files(&v));
        leave_fleet_host(host, q.ptr);
        match held_files {
            Some(ids) => {
                for i in 0..host.nzb_file_len(q.ptr) {
                    let f = host.file_snap(host.nzb_file_at(q.ptr, i));
                    if ids.contains(&f.id) {
                        host.file_set_int(f.ptr, crate::queuesubsys_host::FILE_INT_PAUSED, 0);
                    }
                }
            }
            None => {
                set_paused(host, dq_ptr, q, false);
                if host.opts().par_check != crate::queuesubsys_host::PC_FORCE
                    && host.queue_find_by_id(dq_ptr, q.id).is_some()
                {
                    host.dq_edit_entry(dq_ptr, q.id, crate::queuesubsys_host::EA_GROUP_PAUSE_EXTRA_PARS, None);
                    // a par2 the direct rename raised while the copy was held
                    // (resume_on_release_host) downloads now: its rename waits for it
                    for i in 0..host.nzb_file_len(q.ptr) {
                        let f = host.file_snap(host.nzb_file_at(q.ptr, i));
                        if f.extra_priority && f.paused && !f.deleted {
                            host.file_set_int(f.ptr, crate::queuesubsys_host::FILE_INT_PAUSED, 0);
                        }
                    }
                }
            }
        }
        let mut msg = b"Releasing ".to_vec();
        msg.extend_from_slice(&q.name);
        msg.extend_from_slice(b" from its fleet: ");
        msg.extend_from_slice(why);
        host.nzb_print_message(q.ptr, crate::queuesubsys_host::MK_INFO, &crate::releasename::log_name(&msg));
    }

    /// A held copy finished its direct rename. Unheld, the copy would now be
    /// resumed and all its par2 files paused (GroupResume, GroupPauseAllPars);
    /// held, it stays paused and its release gets that outcome instead: the
    /// files to resume become every file but the par2 files.
    /// Returns false when the copy is not held.
    pub(crate) fn direct_rename_done_held_host(host: &QueueSubsysHost, ptr: NzbRef) -> bool {
        if !is_held(host, ptr) {
            return false;
        }
        // held as it was added: its release resumes it as a fresh copy
        if host.nzb_get_param(ptr, HELD_FILES_PARAM).is_none() {
            return true;
        }
        let mut resume = Vec::new();
        for i in 0..host.nzb_file_len(ptr) {
            let f = host.file_snap(host.nzb_file_at(ptr, i));
            if f.deleted {
                continue;
            }
            if !f.paused {
                host.file_set_int(f.ptr, crate::queuesubsys_host::FILE_INT_PAUSED, 1);
            }
            if !f.par_file {
                resume.push(f.id);
            }
        }
        host.nzb_set_param(ptr, HELD_FILES_PARAM, Some(held_files_param(&resume).as_bytes()));
        host.nzb_set_int(ptr, crate::queuesubsys_host::NZB_INT_CHANGED, 1);
        true
    }

    /// A held copy's file that would be resumed now (a direct rename raising its
    /// smallest par2) stays paused: its release resumes it instead. Returns
    /// false when the copy is not held. A copy held as it was added keeps no
    /// file list; its release resumes it as a fresh copy, this file included.
    pub(crate) fn resume_on_release_host(host: &QueueSubsysHost, ptr: NzbRef, file_id: i32) -> bool {
        if !is_held(host, ptr) {
            return false;
        }
        if let Some(v) = host.nzb_get_param(ptr, HELD_FILES_PARAM) {
            let mut ids = parse_held_files(&v);
            if !ids.contains(&file_id) {
                ids.push(file_id);
                host.nzb_set_param(ptr, HELD_FILES_PARAM, Some(held_files_param(&ids).as_bytes()));
                host.nzb_set_int(ptr, crate::queuesubsys_host::NZB_INT_CHANGED, 1);
            }
        }
        true
    }

    /// The share of a copy's tried articles that arrived, as kept on a parked donor.
    fn parked_alive_text(host: &QueueSubsysHost, nzb: &NzbSnap) -> String {
        let alive = host
            .nzb_get_param(nzb.ptr, crate::dupecoord::PROJECTED_PARAM)
            .and_then(|v| crate::dupecoord::parse_f64_prefix(&v))
            .unwrap_or_else(|| {
                crate::dupecoord::arrived_percent(
                    nzb.current_success_articles,
                    nzb.current_failed_articles,
                )
            })
            .clamp(0.0, 100.0);
        if alive <= 0.0 {
            "0".to_string()
        } else {
            format!("{alive:.1}")
        }
    }

    /// Parks a download that failed its health check (`EA_GROUP_PARK_DELETE`
    /// with DeleteStatus HEALTH), unless its fleet keeps it in the queue: then
    /// it is held as a donor with its measured alive share ([`crate::dupecoord::PARKED_PARAM`])
    /// and the next held copy in failover order downloads. When no live copy
    /// is left, the fleet failed: its held copies go to history as failures
    /// with it.
    pub(crate) fn park_on_health_host(host: &QueueSubsysHost, dq_ptr: usize, nzb: &NzbSnap) {
        // a download failed over or parked is no longer cut at its frontier: if its fleet
        // releases it again, it fetches its own articles
        crate::frontiercut::forget(nzb.id);
        // its compressed restarts too: their scratch files are not kept while it is parked
        crate::restartlend::forget(nzb.id);
        crate::streamrepair::forget_live_decompressed(nzb.id);
        // a copy already held (failed over a moment ago: its last articles in
        // flight still report) is not failed over again: that would release a
        // second copy
        if holds_in_queue(host, nzb) && is_held(host, nzb.ptr) {
            return;
        }
        if holds_in_queue(host, nzb) {
            if let Some(next) = next_held_host(host, dq_ptr, nzb) {
                let alive = parked_alive_text(host, nzb);
                host.nzb_set_param(nzb.ptr, crate::dupecoord::PARKED_PARAM, Some(alive.as_bytes()));
                host.nzb_set_param(nzb.ptr, b"DupeAlive", Some(alive.as_bytes()));
                let why = if alive == "0" {
                    b"none of its tried articles arrived, kept as dead with its nzb".to_vec()
                } else {
                    format!("{alive}% of its tried articles arrived, kept as a donor").into_bytes()
                };
                hold_host(host, dq_ptr, nzb, &why);
                let mut msg = b"failing over from ".to_vec();
                msg.extend_from_slice(&nzb.name);
                release_host_from(host, dq_ptr, &next, &msg, Some(nzb));
                refresh_key_host(host, dq_ptr, &nzb.dupe_key);
                host.dq_save_changed(dq_ptr);
                return;
            }
            if probing(&nzb.dupe_key) {
                // copies of another submission are still being probed: kept
                // as a donor; once the probe is over the fleet's refresh
                // releases the best of them, or ends the fleet
                let alive = parked_alive_text(host, nzb);
                host.nzb_set_param(nzb.ptr, crate::dupecoord::PARKED_PARAM, Some(alive.as_bytes()));
                host.nzb_set_param(nzb.ptr, b"DupeAlive", Some(alive.as_bytes()));
                hold_host(host, dq_ptr, nzb, b"failed its health check while other copies are still being probed");
                host.dq_save_changed(dq_ptr);
                return;
            }
            end_fleet_host(host, dq_ptr, &nzb.dupe_key, nzb.ptr);
        }
        unboost_host(host, nzb.ptr);
        host.nzb_set_delete_status(nzb.ptr, DeleteStatus::Health);
        host.dq_edit_entry(
            dq_ptr,
            nzb.id,
            crate::queuesubsys_host::EA_GROUP_PARK_DELETE,
            None,
        );
    }

    /// A fleet ended with no live copy (its last one failed: a health check,
    /// post-processing, HealthCheck=Delete or a delete by hand): its held
    /// copies go to history, nzbs and files kept: a dead one (nothing alive)
    /// as FAILURE/HEALTH, any other as a donor, DELETED/DUPE (F3). `exclude`
    /// is the copy that just failed. Copies still being probed are left to
    /// their probe.
    pub(crate) fn end_fleet_host(host: &QueueSubsysHost, dq_ptr: usize, key: &[u8], exclude: NzbRef) {
        let Some(_busy) = BusyKey::enter(key) else {
            return;
        };
        end_fleet_locked(host, dq_ptr, key, exclude);
    }

    /// [`end_fleet_host`] with the key held busy by the caller.
    fn end_fleet_locked(host: &QueueSubsysHost, dq_ptr: usize, key: &[u8], exclude: NzbRef) {
        // ids, not pointers: a delete can complete inline and, with
        // KeepHistory=0, free the copy before the next one is handled
        let ids: Vec<i32> = held_in_order(host, dq_ptr, key, exclude)
            .into_iter()
            .filter(|(q, _)| !is_probing(host, q.ptr))
            .map(|(q, _)| q.id)
            .collect();
        for id in ids {
            let ptr = host.queue_find_by_id(dq_ptr, id);
            if ptr.is_none() {
                continue;
            }
            let q = host.nzb_snap(ptr, false);
            if q.deleting || q.delete_status != DeleteStatus::None || !is_held(host, q.ptr) {
                continue;
            }
            let ending = ending_of(&facts_of(host, &q));
            let mut msg = b"Every copy of the fleet of ".to_vec();
            msg.extend_from_slice(&q.name);
            msg.extend_from_slice(match ending {
                Ending::Failure => b" failed: it goes to history as dead, its nzb kept".as_slice(),
                Ending::Donor => b" failed: it goes to history as a donor, its nzb kept".as_slice(),
            });
            host.nzb_print_message(q.ptr, crate::queuesubsys_host::MK_WARNING, &crate::releasename::log_name(&msg));
            leave_fleet_host(host, q.ptr);
            match ending {
                Ending::Failure => {
                    if host.nzb_get_param(q.ptr, crate::dupecoord::PROJECTED_PARAM).is_none() {
                        host.nzb_set_param(q.ptr, crate::dupecoord::PROJECTED_PARAM, Some(b"0.0"));
                    }
                    host.nzb_set_delete_status(q.ptr, DeleteStatus::Health);
                }
                Ending::Donor => host.nzb_set_delete_status(q.ptr, DeleteStatus::Dupe),
            }
            // parked, its files and nzb kept whatever the delete mode says
            host.nzb_set_param(q.ptr, KEEP_FILES_PARAM, Some(b"yes"));
            host.dq_edit_entry(dq_ptr, id, crate::queuesubsys_host::EA_GROUP_PARK_DELETE, None);
        }
    }

    /// A copy its fleet holds whose download ended (every file done: its last articles were in
    /// flight when it was held, the rest had failed) goes to history as a donor, its nzb and
    /// files kept, instead of into post-processing. Returns whether it did. Soak r0048: the
    /// primary, failed over and held as a donor, ended a moment later; its post-processing
    /// borrowed from the other copies to repair a copy nobody would extract (18.8 MB, some of
    /// it after the copy released in its place had extracted the movie). A held copy borrows
    /// and fetches nothing; from history it still lends.
    pub(crate) fn retire_held_download_host(host: &QueueSubsysHost, dq_ptr: usize, nzb: &NzbSnap) -> bool {
        if !holds_in_queue(host, nzb)
            || !is_held(host, nzb.ptr)
            || is_probing(host, nzb.ptr)
            || nzb.deleting
            || nzb.delete_status != DeleteStatus::None
            // a copy that lost nothing is post-processed as before: it may yet be the one that
            // succeeds
            || (nzb.failed_size <= 0 && nzb.current_failed_size <= 0)
            // and only while another copy of the fleet downloads in its place
            || !queued_members(host, dq_ptr, &nzb.dupe_key)
                .iter()
                .any(|q| q.ptr != nzb.ptr && !q.deleting && !is_held(host, q.ptr))
        {
            return false;
        }
        let mut msg = b"Moving ".to_vec();
        msg.extend_from_slice(&nzb.name);
        msg.extend_from_slice(
            b" to history as a donor: its fleet holds it and its download ended, so it is not post-processed (nothing is repaired or borrowed for it)",
        );
        host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_INFO, &crate::releasename::log_name(&msg));
        // its extraction and live repair stop now if the hold has not stopped them yet (the
        // hold's stop is asynchronous: the extraction went on to a dead volume and borrowed)
        stop_held_extraction(host, dq_ptr, nzb.ptr);
        leave_fleet_host(host, nzb.ptr);
        // marked as `end_fleet_locked` marks a donor; the download's end then completes it
        // without post-processing (`PrePostProcessor::nzb_downloaded`), its files and nzb kept
        host.nzb_set_delete_status(nzb.ptr, DeleteStatus::Dupe);
        host.nzb_set_param(nzb.ptr, KEEP_FILES_PARAM, Some(b"yes"));
        true
    }

    /// The primary of a fleet succeeded: every other queued copy goes to
    /// history as DELETED/DUPE (its nzb kept), whatever the HealthCheck mode.
    pub(crate) fn fleet_succeeded_host(host: &QueueSubsysHost, dq_ptr: usize, nzb: &NzbSnap) {
        unboost_host(host, nzb.ptr);
        if !holds_in_queue(host, nzb) {
            return;
        }
        let others: Vec<i32> = queued_members(host, dq_ptr, &nzb.dupe_key)
            .into_iter()
            .filter(|q| q.ptr != nzb.ptr && !q.has_post_info)
            .map(|q| q.id)
            .collect();
        for id in others {
            // re-found each time: a delete can complete inline and free a copy
            let ptr = host.queue_find_by_id(dq_ptr, id);
            if ptr.is_none() {
                continue;
            }
            let q = host.nzb_snap(ptr, false);
            if q.deleting || q.delete_status != DeleteStatus::None {
                continue;
            }
            let mut msg = b"Moving ".to_vec();
            msg.extend_from_slice(&q.name);
            msg.extend_from_slice(b" to history: ");
            msg.extend_from_slice(&nzb.name);
            msg.extend_from_slice(b", a copy of its fleet, succeeded");
            host.nzb_print_message(q.ptr, crate::queuesubsys_host::MK_INFO, &crate::releasename::log_name(&msg));
            leave_fleet_host(host, q.ptr);
            host.nzb_set_delete_status(q.ptr, DeleteStatus::Dupe);
            // its own folder only: without InterDir two copies of one name
            // share a folder, and the files there may be the primary's release
            let shares_folder =
                same_folder(&q.dest_dir, &nzb.dest_dir) || same_folder(&q.dest_dir, &nzb.final_dir);
            if shares_folder {
                // never a disk clean-up: the folder's files may be the primary's
                host.nzb_set_param(q.ptr, KEEP_FILES_PARAM, Some(b"yes"));
            }
            host.dq_edit_entry(dq_ptr, q.id, crate::queuesubsys_host::EA_GROUP_DUPE_DELETE, None);
        }
    }

    fn set_if_changed(host: &QueueSubsysHost, ptr: NzbRef, name: &[u8], value: &[u8]) -> bool {
        if host.nzb_get_param(ptr, name).as_deref() == Some(value) {
            return false;
        }
        host.nzb_set_param(ptr, name, Some(value));
        true
    }

    /// Writes [`ORDER_PARAM`] and [`PRIMARY_PARAM`] on every queued copy of
    /// `key`; when no copy downloads, nothing is being probed and a live held
    /// copy waits, it is released (a primary deleted by hand, a restart in the
    /// middle of a probe). Returns whether anything changed.
    pub(crate) fn refresh_key_host(host: &QueueSubsysHost, dq_ptr: usize, key: &[u8]) -> bool {
        let members = queued_members(host, dq_ptr, key);
        refresh_members(host, dq_ptr, key, &members, &mut None) != Refresh::Unchanged
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Refresh {
        Unchanged,
        Changed,
        /// The fleet ended: its held copies went to history.
        Ended,
    }

    /// [`refresh_key_host`] with the fleet's queued copies read already;
    /// `rivals` is read when first needed if None.
    fn refresh_members(
        host: &QueueSubsysHost,
        dq_ptr: usize,
        key: &[u8],
        members: &[NzbSnap],
        rivals: &mut Option<Rivals>,
    ) -> Refresh {
        // nested inside an end or refresh of the same key: nothing to do
        let Some(_busy) = BusyKey::enter(key) else {
            return Refresh::Unchanged;
        };
        if members.is_empty() {
            return Refresh::Unchanged;
        }
        let changed_if = |c: bool| if c { Refresh::Changed } else { Refresh::Unchanged };
        let probing_now = probing(key);
        let mut changed = false;
        // a copy left probing by a probe that no longer runs (a restart)
        if !probing_now {
            for q in members {
                if is_probing(host, q.ptr) {
                    host.nzb_set_param(q.ptr, PROBING_PARAM, None);
                    changed = true;
                }
            }
        }
        let mut active: Vec<&NzbSnap> = members.iter().filter(|q| !is_held(host, q.ptr)).collect();
        active.sort_by_key(|q| std::cmp::Reverse(q.dupe_score));
        let mut ordered = held_in_order_of(host, members, NzbRef::NONE);
        if active.is_empty() && !probing_now {
            // never a locked copy: failover refuses it
            let first = ordered
                .iter()
                .position(|(q, f)| f.pickable() && !is_probing(host, q.ptr));
            let flags: Vec<(MemberFacts, bool)> =
                ordered.iter().map(|(q, f)| (*f, is_probing(host, q.ptr))).collect();
            if first.is_none() && fleet_ended(0, probing_now, &flags) {
                end_fleet_locked(host, dq_ptr, key, NzbRef::NONE);
                host.dq_save_changed(dq_ptr);
                return Refresh::Ended;
            }
            if let Some(pos) = first {
                let (q, _) = ordered.remove(pos);
                release_host(host, dq_ptr, &q, b"no copy of its fleet downloads");
                changed = true;
                let id = q.id;
                let snap = members.iter().find(|m| m.id == id).cloned();
                if let Some(snap) = snap {
                    return changed_if(finish_refresh(host, dq_ptr, &[&snap], &ordered, rivals) || changed);
                }
            }
        }
        changed_if(finish_refresh(host, dq_ptr, &active, &ordered, rivals) || changed)
    }

    fn finish_refresh(
        host: &QueueSubsysHost,
        dq_ptr: usize,
        active: &[&NzbSnap],
        ordered: &[(NzbSnap, MemberFacts)],
        rivals: &mut Option<Rivals>,
    ) -> bool {
        let primary = active.first().map_or(0, |q| q.id).to_string();
        let mut changed = false;
        for q in active {
            // F2c: the fleet's download goes before every other queued item,
            // also after a failover (each refresh looks again)
            if !q.has_post_info {
                let rivals = rivals.get_or_insert_with(|| Rivals::scan(host, dq_ptr));
                changed |= boost_primary_with(host, rivals, &q.dupe_key, q.ptr);
            } else if host.nzb_get_param(q.ptr, BOOST_PARAM).is_some() {
                // downloaded: post-processing (and History after it) sees its
                // own priority, whatever way it ends
                unboost_host(host, q.ptr);
                changed = true;
            }
            changed |= set_if_changed(host, q.ptr, ORDER_PARAM, b"0");
            changed |= set_if_changed(host, q.ptr, PRIMARY_PARAM, primary.as_bytes());
        }
        let flags: Vec<(MemberFacts, bool)> =
            ordered.iter().map(|(q, f)| (*f, is_probing(host, q.ptr))).collect();
        for (i, place) in display_places(&flags) {
            let q = &ordered[i].0;
            changed |= set_if_changed(host, q.ptr, ORDER_PARAM, place.to_string().as_bytes());
            changed |= set_if_changed(host, q.ptr, PRIMARY_PARAM, primary.as_bytes());
        }
        if changed {
            host.dq_save_changed(dq_ptr);
        }
        changed
    }

    /// [`refresh_key_host`] for every fleet key in the queue (the queue
    /// coordinator calls it every few seconds, so labels set later, such as
    /// TwinCheck's, move a copy to its place).
    ///
    /// The queue is read once per pass: each fleet's copies come from that
    /// read, and the primaries' raise compares with one list of rivals, read
    /// again only for the copies a fleet's refresh changed. Read per fleet
    /// (and once more per primary), a queue of 1042 items in 148 fleets held
    /// the queue lock nearly all the time: the queue coordinator spun at 100%
    /// CPU and post-processing and the API waited minutes for the lock (6790,
    /// 2026-11-26).
    pub(crate) fn refresh_all_host(host: &QueueSubsysHost, dq_ptr: usize) {
        if !host.opts().dupe_check {
            return;
        }
        let snaps = queue_snaps(host, dq_ptr);
        // each fleet key once, in queue order, with its copies
        let mut keys: Vec<Vec<u8>> = Vec::new();
        let mut copies: std::collections::HashMap<Vec<u8>, Vec<NzbSnap>> = std::collections::HashMap::new();
        for q in &snaps {
            if holds_in_queue(host, q) {
                let key = q.dupe_key.to_ascii_lowercase();
                if !copies.contains_key(&key) {
                    copies.insert(key.clone(), Vec::new());
                    keys.push(key);
                }
            }
        }
        for q in &snaps {
            if let Some(members) = copies.get_mut(&q.dupe_key.to_ascii_lowercase()) {
                if is_member(q, &q.dupe_key) {
                    members.push(q.clone());
                }
            }
        }
        let mut rivals = Some(Rivals::of(host, &snaps));
        drop(snaps);
        for key in keys {
            let members = copies.remove(&key).unwrap_or_default();
            let outcome = refresh_members(host, dq_ptr, &key, &members, &mut rivals);
            if outcome != Refresh::Unchanged {
                let ptrs: Vec<NzbRef> = members.iter().map(|q| q.ptr).collect();
                if let Some(r) = rivals.as_mut() {
                    if outcome == Refresh::Ended {
                        r.forget(&ptrs);
                    } else {
                        r.update(host, &ptrs);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(id: i32, alive: i32) -> MemberFacts {
        MemberFacts {
            alive,
            kind: crate::donorkind::DonorKind::Unknown as u8,
            ease: 2,
            score: 100 - id,
            id,
            ..Default::default()
        }
    }

    /// F16a: healthy copies first, by ease, twins before alts; weak copies by
    /// their alive share; unverified, locked (never failed over to), then dead
    /// and parked copies last.
    #[test]
    fn failover_order_follows_the_fleet_rules() {
        let mut stored = m(1, 990);
        stored.ease = 1;
        let mut bare = m(2, 980);
        bare.ease = 0;
        let mut twin = m(3, 990);
        twin.ease = 1;
        twin.twin = true;
        twin.kind = crate::donorkind::DonorKind::Twin as u8;
        let weak40 = m(4, 400);
        let mut weak90 = m(5, 900);
        weak90.ease = 3;
        let unverified = m(6, -1);
        let dead = m(7, 0);
        let mut parked = m(8, 970);
        parked.parked = true;
        let mut locked = m(9, 1000);
        locked.locked = true;
        let members = [stored, bare, twin, weak40, weak90, unverified, dead, parked, locked];
        let ids: Vec<i32> = failover_order(&members).into_iter().map(|i| members[i].id).collect();
        assert_eq!(ids, vec![2, 3, 1, 5, 4, 6, 9, 8, 7]);
        assert!(!dead.live() && !parked.live() && unverified.live());
        assert!(locked.live() && !locked.pickable() && unverified.pickable());
    }

    /// Soak r0002: after a primary fails, a stored copy sampled 48 of 50
    /// alive is as healthy as a compressed, encrypted one 49 of 50 (one dead
    /// article in fifty is noise), so ease puts it first; 46 of 50 stays weak.
    #[test]
    fn failover_reads_health_from_the_sample() {
        let mut rerar = m(3, 960);
        rerar.ease = 1;
        rerar.sample = (48, 50);
        let mut m3aes = m(7, 980);
        m3aes.ease = 3;
        m3aes.sample = (49, 50);
        let members = [m3aes, rerar];
        let ids: Vec<i32> = failover_order(&members).into_iter().map(|i| members[i].id).collect();
        assert_eq!(ids, vec![3, 7]);
        rerar.sample = (46, 50);
        rerar.alive = 920;
        let members = [m3aes, rerar];
        let ids: Vec<i32> = failover_order(&members).into_iter().map(|i| members[i].id).collect();
        assert_eq!(ids, vec![7, 3]);
        assert_eq!(parse_alive_sample(Some(b"48/50")), (48, 50));
        assert_eq!(parse_alive_sample(Some(b" 48 / 50 ")), (48, 50));
        assert_eq!(parse_alive_sample(None), (0, 0));
        assert_eq!(parse_alive_sample(Some(b"50/48")), (0, 0), "reversed");
        assert_eq!(parse_alive_sample(Some(b"x/50")), (0, 0));
        assert_eq!(parse_alive_sample(Some(b"-1/50")), (0, 0));
        assert_eq!(parse_alive_sample(Some(b"48")), (0, 0));
        // no sample known: the share alone, as before
        rerar.sample = (0, 0);
        rerar.alive = 960;
        let members = [m3aes, rerar];
        let ids: Vec<i32> = failover_order(&members).into_iter().map(|i| members[i].id).collect();
        assert_eq!(ids, vec![7, 3]);
    }

    /// F16a (#717 review), pinned: the alive gate first (healthy before
    /// weak, whatever the ease), then F10 ease among healthy copies, twins
    /// before alts at the same ease, weak copies by their share, then
    /// unverified ones, dead last. A copy with any alive article (0.3%)
    /// ranks ahead of an unchecked one: intended, it can lend what it has.
    #[test]
    fn failover_order_pins_f16a() {
        // ids and scores run against the expected order, so no pair is
        // decided by the tie-break (score, then id) instead of its rule
        let mut bare_alt = m(9, 980);
        bare_alt.ease = 0;
        let mut stored_twin = m(8, 990);
        stored_twin.ease = 1;
        stored_twin.twin = true;
        stored_twin.kind = crate::donorkind::DonorKind::Twin as u8;
        let mut stored_alt = m(7, 1000);
        stored_alt.ease = 1;
        let mut encrypted_alt = m(6, 1000);
        encrypted_alt.ease = 3;
        // weak, but the easiest kind: the alive gate comes first
        let mut weak_bare = m(5, 900);
        weak_bare.ease = 0;
        let mut barely_alive = m(4, 3);
        barely_alive.ease = 0;
        let mut unverified_twin = m(3, -1);
        unverified_twin.twin = true;
        unverified_twin.kind = crate::donorkind::DonorKind::Twin as u8;
        let mut unverified = m(2, -1);
        let mut dead = m(1, 0);
        for f in [
            &mut bare_alt,
            &mut stored_twin,
            &mut stored_alt,
            &mut encrypted_alt,
            &mut weak_bare,
            &mut barely_alive,
            &mut unverified_twin,
            &mut unverified,
            &mut dead,
        ] {
            f.score = f.id;
        }
        let members = [
            dead,
            unverified,
            barely_alive,
            encrypted_alt,
            weak_bare,
            stored_alt,
            unverified_twin,
            stored_twin,
            bare_alt,
        ];
        let ids: Vec<i32> = failover_order(&members).into_iter().map(|i| members[i].id).collect();
        assert_eq!(ids, vec![9, 8, 7, 6, 5, 4, 3, 2, 1]);
        let place = |id: i32| ids.iter().position(|&x| x == id).unwrap();
        assert!(place(4) < place(3) && place(4) < place(2), "0.3% alive before unchecked");
        assert!(place(8) < place(7), "twin before alt at the same ease");
        assert!(place(3) < place(2), "unverified twin before unverified alt");
        assert!(place(6) < place(5), "healthy before weak, whatever the ease");
        assert!(place(9) < place(8), "ease before twin among healthy copies");
    }

    /// Soak r0023: the held copies after the primary (c04) failed, as
    /// probed, none with par2 recovery volumes (an index only). The -m3
    /// copies (c06 92.9%, c07 92%, unborrowable) miss more than they can
    /// rebuild and borrow nothing: tried after every copy that may complete,
    /// the 82% and 70% twins and the 80% borrowable copies included, and
    /// after the unverified one; health still orders every other copy (c09,
    /// healthy, first; c05, 48 of 50, healthy by its sample bound, next).
    /// The 97.5% line is unchanged.
    #[test]
    fn a_copy_that_may_not_borrow_and_has_no_recovery_goes_last_in_its_tier() {
        use crate::donorkind::DonorKind;
        // soak r0038's weak copies: the 7-Zip, encrypted and nested copies of
        // unknown packing with a par2 index only went before the stored RAR4
        // copy, the twins, the re-RAR and the bare split
        let copy = |id: i32, alive: i32, sample: (i32, i32), kind: DonorKind, ease: u8| MemberFacts {
            alive,
            sample,
            kind: kind as u8,
            twin: kind == DonorKind::Twin,
            ease,
            par_recovery: Some(false),
            par_size: 40 * 1024,
            size: 116 << 20,
            score: 0,
            id,
            ..Default::default()
        };
        let mut rerar = copy(3, 900, (9, 10), DonorKind::Borrowable, 1);
        rerar.sampled_same_files = true;
        let members = [
            copy(5, 960, (24, 25), DonorKind::Unknown, 2),  // RAR5 -hp, first volume dead
            copy(4, 940, (47, 50), DonorKind::Borrowable, 1), // RAR4 store
            copy(11, 940, (47, 50), DonorKind::Unknown, 2), // nested RAR5 around 7z
            copy(9, 940, (47, 50), DonorKind::Unknown, 2),  // 7z LZMA2
            // the twins: the same par2 file-list fingerprint (DupeFiles)
            MemberFacts { files_fp: 0x175d, ..copy(1, 920, (46, 50), DonorKind::Twin, 2) },
            MemberFacts { files_fp: 0x175d, ..copy(2, 900, (9, 10), DonorKind::Twin, 1) },
            rerar,
            copy(12, 900, (9, 10), DonorKind::Borrowable, 0), // bare split
            copy(8, 980, (49, 50), DonorKind::Unknown, 2),  // 7z store, healthy tier
        ];
        assert!(members[0].fragile() && members[2].fragile() && members[8].fragile());
        let ids: Vec<i32> = failover_order(&members).into_iter().map(|i| members[i].id).collect();
        // the healthy 7-Zip copy keeps its place: nothing as healthy that is
        // safe to borrow into is held; among the weak copies the fragile ones
        // go after every other, by alive share among themselves. The repair
        // cost forecast orders the others by bytes: the twins borrow one for
        // one from each other (c01 8% and c02 10% of holes at x1) before the
        // stored RAR4 (6% at x2 by range) and the bare split and re-RAR (10%
        // at x2)
        assert_eq!(ids, vec![8, 1, 2, 4, 12, 3, 5, 9, 11]);
        // twin labels without a shared fingerprint prove nothing between the
        // two: the compressed twin has no path, goes after the verified copies
        let mut unproven = members;
        unproven[4].files_fp = 0;
        unproven[5].files_fp = 0;
        let ids: Vec<i32> = failover_order(&unproven).into_iter().map(|i| unproven[i].id).collect();
        assert_eq!(ids, vec![8, 4, 12, 2, 3, 1, 5, 9, 11]);

        // recovery blocks, or par2 not known: lean "repairable", order as before
        let mut with_recovery = members[0];
        with_recovery.par_recovery = Some(true);
        assert!(!with_recovery.fragile());
        let mut obfuscated = members[0];
        obfuscated.par_recovery = None;
        assert!(!obfuscated.fragile());
        // a copy proven the same files, a twin, a stored or bare copy: never fragile
        let mut same = members[0];
        same.sampled_same_files = true;
        assert!(!same.fragile());
        let mut twin = members[0];
        twin.twin = true;
        assert!(!twin.fragile());
        assert!(!members[1].fragile() && !members[7].fragile());
        // nothing missing, or not measured: nothing to borrow
        let mut whole = members[0];
        whole.alive = 1000;
        whole.sample = (25, 25);
        assert!(!whole.fragile());
        let mut unmeasured = members[0];
        unmeasured.alive = -1;
        unmeasured.sample = (0, 0);
        assert!(!unmeasured.fragile());
        // a sample that missed one article though the share rounds to 1000
        let mut one_miss = members[0];
        one_miss.alive = 1000;
        one_miss.sample = (199, 200);
        assert!(one_miss.fragile());
        // in the healthy tier too: a compressed copy whose par2 covers what it
        // misses goes before a fragile one of the same ease (by kind alone the
        // unknown packing went first); a weak stored copy still goes after both
        let healthy_compressed = MemberFacts {
            par_size: 8 << 20,
            // its recovery volumes are listed (the forecast counts them)
            par_recovery: Some(true),
            ..copy(6, 980, (49, 50), DonorKind::Unborrowable, 2)
        };
        assert!(!healthy_compressed.unrepairable() && !healthy_compressed.fragile());
        let pair = [members[8], healthy_compressed, members[1]];
        let ids: Vec<i32> = failover_order(&pair).into_iter().map(|i| pair[i].id).collect();
        assert_eq!(ids, vec![6, 8, 4], "the 97.5% line is unchanged");
    }

    /// The repair cost forecast within a health tier: a copy of unknown
    /// packing (a 7-Zip or nested set) that misses 4%, its par2 under
    /// obfuscated names (recovery not known: not fragile, so before this it
    /// was ordered by ease and kind alone) has no verified path and goes
    /// after the stored copy a held bare split lends to by range. A lender
    /// that is not held (the primary) counts too; without any range lender
    /// the stored copy is unverified as well and the old keys decide. The
    /// weak lender never jumps the healthy tier.
    #[test]
    fn forecast_puts_a_verified_path_first_within_its_tier() {
        use crate::donorkind::DonorKind;
        let copy = |id: i32, alive: i32, sample: (i32, i32), kind: DonorKind, ease: u8| MemberFacts {
            alive,
            sample,
            kind: kind as u8,
            twin: kind == DonorKind::Twin,
            ease,
            par_recovery: Some(false),
            par_size: 40 * 1024,
            size: 100 << 20,
            id,
            ..Default::default()
        };
        let hp = MemberFacts { par_recovery: None, ..copy(5, 960, (48, 50), DonorKind::Unknown, 2) };
        assert!(!hp.fragile());
        let stored = copy(4, 960, (48, 50), DonorKind::Borrowable, 1);
        let bare_weak = copy(12, 860, (43, 50), DonorKind::Borrowable, 0);
        let members = [hp, stored, bare_weak];
        let ids: Vec<i32> = failover_order(&members).into_iter().map(|i| members[i].id).collect();
        assert_eq!(ids, vec![4, 5, 12]);
        let costs = crate::repaircost::forecast_all(&members, &[]);
        assert_eq!(costs[0].path, crate::repaircost::Path::Unverified);
        assert_eq!(costs[1].path, crate::repaircost::Path::Range);

        // no range lender held: both unverified, the old keys (ease) decide
        let packed = copy(6, 1000, (50, 50), DonorKind::Unborrowable, 2);
        let pair = [hp, stored, packed];
        let ids: Vec<i32> = failover_order(&pair).into_iter().map(|i| pair[i].id).collect();
        assert_eq!(ids, vec![6, 4, 5], "a whole copy needs nothing: verified, first");
        let pair = [hp, stored];
        let ids: Vec<i32> = failover_order(&pair).into_iter().map(|i| pair[i].id).collect();
        assert_eq!(ids, vec![4, 5]);
        // the lender is the primary failing over, not held
        let ids: Vec<i32> = failover_order_with(&[hp, stored], &[bare_weak])
            .into_iter()
            .map(|i| [hp, stored][i].id)
            .collect();
        assert_eq!(ids, vec![4, 5]);
        let costs = crate::repaircost::forecast_all(&[hp, stored], &[bare_weak]);
        assert_eq!(costs[1].path, crate::repaircost::Path::Range);
    }

    /// The user's bar, zero post-processing work: within a tier a copy that would finish only
    /// through a par2 repair after the download (`LiveParRepair=no`) goes after
    /// one a range borrow finishes live, though that costs more bytes.
    #[test]
    fn a_copy_finishing_through_post_processing_goes_after_a_live_one() {
        use crate::donorkind::DonorKind;
        let copy = |id: i32, alive: i32, sample: (i32, i32), kind: DonorKind, ease: u8| MemberFacts {
            alive,
            sample,
            kind: kind as u8,
            ease,
            par_recovery: Some(false),
            par_size: 40 * 1024,
            size: 100 << 20,
            id,
            ..Default::default()
        };
        let lender = copy(1, 1000, (50, 50), DonorKind::Borrowable, 1);
        let par_only = MemberFacts {
            par_recovery: Some(true),
            par_size: 10 << 20,
            ..copy(2, 920, (46, 50), DonorKind::Unborrowable, 2)
        };
        let stored = copy(3, 920, (46, 50), DonorKind::Borrowable, 1);
        let members = [par_only, stored, lender];
        // live_par false: LiveParRepair=no, given here (the option is process-wide and other
        // tests load configurations, whose default is now auto, meanwhile)
        let costs = crate::repaircost::forecast_all_with(&members, &[], false);
        assert_eq!(costs[0].path, crate::repaircost::Path::Par2);
        assert_eq!(costs[0].post, Some("par2 repair after the download"));
        assert_eq!(costs[1].path, crate::repaircost::Path::Range);
        assert_eq!(costs[1].post, None);
        assert!(costs[1].bytes() > costs[0].bytes(), "the live copy costs more bytes");
        assert_eq!(members[0].tier(), members[1].tier());
        let ids: Vec<i32> = order_by_costs(&members, &costs).into_iter().map(|i| members[i].id).collect();
        assert_eq!(ids, vec![1, 3, 2]);
    }

    #[test]
    fn par_recovery_is_read_from_the_par2_names() {
        let of = |names: &[&str]| par_recovery_of(names.iter().map(|n| n.as_bytes()));
        assert_eq!(of(&["rel.part01.rar", "rel.par2", "rel.vol00+01.par2"]), Some(true));
        assert_eq!(of(&["rel.part01.rar", "rel.par2"]), Some(false));
        assert_eq!(of(&["rel.7z.001", "rel.c08.par2"]), Some(false));
        assert_eq!(of(&["rel.part01.rar"]), None, "no par2 named: not known");
        assert_eq!(of(&["a8f3k2q9z", "b7d1x0w4m"]), None, "obfuscated: not known");
        assert_eq!(of(&["REL.VOL07+08.PAR2"]), Some(true));
    }

    #[test]
    fn a_copy_that_cannot_be_repaired_is_tried_last() {
        use crate::donorkind::DonorKind;
        const MB: i64 = 1 << 20;
        let copy = |id: i32, alive: i32, sample: (i32, i32), kind: DonorKind, ease: u8, mb: i64| MemberFacts {
            alive,
            sample,
            kind: kind as u8,
            twin: kind == DonorKind::Twin,
            ease,
            par_size: 40 * 1024,
            size: mb * MB,
            score: 0,
            id,
            ..Default::default()
        };
        let members = [
            copy(1, 820, (41, 50), DonorKind::Twin, 2, 97),
            copy(2, 700, (7, 10), DonorKind::Twin, 2, 97),
            copy(3, 800, (8, 10), DonorKind::Borrowable, 1, 96),
            copy(5, 945, (48, 50), DonorKind::EncryptedBorrowable, 3, 96),
            copy(6, 929, (48, 50), DonorKind::Unborrowable, 2, 73),
            copy(7, 920, (46, 50), DonorKind::Unborrowable, 3, 73),
            copy(8, 900, (9, 10), DonorKind::Unknown, 2, 96),
            copy(9, 980, (49, 50), DonorKind::Unknown, 2, 73),
            copy(10, 920, (46, 50), DonorKind::Unknown, 2, 96),
            copy(11, 900, (45, 50), DonorKind::Unknown, 2, 96),
            copy(12, 800, (8, 10), DonorKind::Borrowable, 0, 96),
            copy(13, -1, (0, 0), DonorKind::Unborrowable, 2, 96),
        ];
        let ids: Vec<i32> = failover_order(&members).into_iter().map(|i| members[i].id).collect();
        // the repair cost forecast: in the healthy tier the RAR5 -hp copy (5,
        // its password known: borrowed into, but not its end blocks) has a
        // path not known and keeps its place, while the 7-Zip of unknown
        // packing whose recovery is not known (9) has none and goes after it;
        // the weak stored copies that a copy at
        // least 80% alive lends to by range (12, 3) go first; the copies of
        // unknown packing whose par2 recovery is not known (10, 8, 11) and the
        // compressed twins with no fingerprint tying them (1, 2) have no
        // verified path and keep the old order after them
        assert_eq!(ids, vec![5, 9, 12, 3, 10, 8, 11, 1, 2, 13, 6, 7]);
        assert!(members[4].unrepairable() && members[5].unrepairable());
        assert!(!members[11].unrepairable(), "unverified: not known to miss anything");
        assert!(!members[7].unrepairable(), "unknown packing may still borrow");
        assert!(members.iter().all(MemberFacts::pickable), "still failed over to, last");

        // enough recovery for what it misses: health orders it as before
        let mut m3 = members[4];
        m3.par_size = 8 * MB;
        assert!(!m3.unrepairable(), "1.6% missing by its bound, 8 MB of 73 MB recovery");
        // a twin borrows one for one whatever its packing
        let mut twin = members[4];
        twin.twin = true;
        assert!(!twin.unrepairable());
        // a whole unborrowable copy misses nothing
        let mut whole = members[4];
        whole.alive = 1000;
        assert!(!whole.unrepairable());
        // sizes not known: never judged
        let mut unsized_copy = members[4];
        unsized_copy.size = 0;
        assert!(!unsized_copy.unrepairable());
        let mut no_par_listed = members[4];
        no_par_listed.par_size = 0;
        assert!(!no_par_listed.unrepairable(), "par2 under obfuscated names: not known");
        // a re-RAR lends its middle articles one for one
        let mut rerar = members[4];
        rerar.sampled_same_files = true;
        assert!(!rerar.unrepairable(), "a re-RAR or the same files cut otherwise");
        // an encrypted 7-Zip set may be stored: its packing is not known
        let mut seven = members[5];
        assert!(seven.unrepairable(), "RAR5 -m3 -hp");
        seven.encrypted_7z = true;
        assert!(!seven.unrepairable());
        // one dead article in a sample of ten is no proof of 10% gone: with
        // 5% recovery the bound (about 97%) leaves it repairable
        let mut small_sample = members[4];
        small_sample.alive = 900;
        small_sample.sample = (9, 10);
        small_sample.par_size = small_sample.size / 20;
        assert!(!small_sample.unrepairable());
        small_sample.par_size = 40 * 1024;
        assert!(small_sample.unrepairable(), "an index only: any miss is final");
        // a healthy unborrowable copy without recovery that misses articles
        // goes after a weak one that may complete
        let mut healthy_m3 = members[4];
        healthy_m3.alive = 980;
        healthy_m3.sample = (49, 50);
        let weak_twin = members[1];
        let pair = [healthy_m3, weak_twin];
        let ids: Vec<i32> = failover_order(&pair).into_iter().map(|i| pair[i].id).collect();
        assert_eq!(ids, vec![2, 6]);
    }

    /// Ties keep the order copies came (their scores), then their ids.
    #[test]
    fn failover_order_ties_go_by_score() {
        let members = [m(3, 1000), m(1, 1000), m(2, 1000)];
        let ids: Vec<i32> = failover_order(&members).into_iter().map(|i| members[i].id).collect();
        assert_eq!(ids, vec![1, 2, 3]);
        assert_eq!(position_label(1), "next");
        assert_eq!(position_label(3), "3");
    }

    /// Review: place 1 ("next") is the copy failover takes: never one still
    /// being probed, a locked one or a dead one.
    #[test]
    fn next_is_the_copy_failover_takes() {
        let healthy = m(1, 1000);
        let weak = m(2, 600);
        let mut locked = m(3, 900);
        locked.locked = true;
        let dead = m(4, 0);
        // in failover order: the probing healthy copy first
        let held = [(healthy, true), (weak, false), (locked, false), (dead, false)];
        assert_eq!(display_order(&held), vec![1, 0, 2, 3]);
        let none_ready = [(healthy, true), (locked, false), (dead, false)];
        assert_eq!(display_order(&none_ready), vec![0, 1, 2]);
        // B5: place 1 is the weak copy failover takes; with none ready no
        // copy gets place 1, so a copy still being probed is never "next"
        assert_eq!(display_places(&held), vec![(1, 1), (0, 2), (2, 3), (3, 4)]);
        assert_eq!(display_places(&none_ready), vec![(0, 2), (1, 3), (2, 4)]);
        let probing_only = [(healthy, true), (weak, true)];
        assert!(display_places(&probing_only).iter().all(|&(_, place)| place >= 2));
    }

    /// Review: a fleet ends only with nothing downloading, nothing probed and
    /// no copy failover can pick; dead copies end as failures, the rest as
    /// donors (F3).
    #[test]
    fn a_fleet_ends_only_without_a_live_copy() {
        let mut parked = m(1, 400);
        parked.parked = true;
        let dead = m(2, 0);
        let mut locked = m(3, 1000);
        locked.locked = true;
        let unverified = m(4, -1);
        let left = [(parked, false), (dead, false), (locked, false)];
        assert!(fleet_ended(0, false, &left));
        assert!(!fleet_ended(1, false, &left), "a copy still downloads");
        assert!(!fleet_ended(0, true, &left), "a probe still runs");
        assert!(!fleet_ended(0, false, &[(unverified, false)]), "an unverified copy is tried");
        assert!(!fleet_ended(0, false, &[(locked, true)]), "a copy is still being probed");
        assert!(!fleet_ended(0, false, &[]));
        assert_eq!(ending_of(&dead), Ending::Failure);
        assert_eq!(ending_of(&parked), Ending::Donor);
        assert_eq!(ending_of(&locked), Ending::Donor);
        assert_eq!(ending_of(&unverified), Ending::Donor);
    }

    /// Review nits: a copy leaving its hold gets the user's priority when
    /// they changed it, else its own; the files a hold paused round-trip.
    #[test]
    fn a_released_copy_keeps_the_users_priority() {
        assert_eq!(released_priority(HELD_PRIORITY, Some(50)), 50);
        assert_eq!(released_priority(HELD_PRIORITY, None), 0);
        assert_eq!(released_priority(100, Some(50)), 100);
        assert_eq!(parse_held_files(held_files_param(&[3, 17, 40]).as_bytes()), vec![3, 17, 40]);
        assert!(parse_held_files(b"").is_empty());
    }

    /// F2c (6790, 2026-11-25): a primary released at priority 0 sat QUEUED for
    /// 45 minutes behind items at 47-96. It goes one above the highest queued
    /// item, never to force, and a priority the user set after the raise stays.
    #[test]
    fn the_primary_goes_above_every_queued_priority() {
        assert_eq!(primary_priority(0, None, &[47, 96, 50]), Some(97));
        assert_eq!(primary_priority(0, None, &[]), None, "nothing to beat");
        assert_eq!(primary_priority(100, None, &[47, 96]), None, "already first");
        assert_eq!(primary_priority(96, None, &[96]), Some(97), "ties go by queue order: one above");
        // force items run anyway; the primary stays under force
        assert_eq!(primary_priority(0, None, &[900, 50]), Some(51));
        assert_eq!(primary_priority(0, None, &[899]), Some(899));
        assert_eq!(primary_priority(899, None, &[899]), None);
        // a newer item above the raise: raised again
        assert_eq!(primary_priority(97, Some(97), &[120]), Some(121));
        // the user changed the raised priority: theirs stays
        assert_eq!(primary_priority(10, Some(97), &[120]), None);
        // held again or leaving the fleet: its own priority back, unless the
        // user changed it since the raise
        assert_eq!(unboosted_priority(97, Some(97), Some(0)), 0);
        assert_eq!(unboosted_priority(50, Some(97), Some(0)), 50);
        assert_eq!(unboosted_priority(50, None, None), 50);
    }

    /// Re-review 1: a nested end or refresh of a key already being handled
    /// does nothing.
    #[test]
    fn a_busy_key_is_not_entered_twice() {
        let outer = BusyKey::enter(b"dupes:Busy.Test").expect("free");
        assert!(BusyKey::enter(b"dupes:busy.test").is_none());
        assert!(BusyKey::enter(b"dupes:other.test").is_some());
        drop(outer);
        assert!(BusyKey::enter(b"dupes:busy.test").is_some());
    }

    /// Re-review nit 2: folders compare once resolved, and ignoring case on macOS.
    #[test]
    fn shared_folders_are_found() {
        let dir = std::env::temp_dir().join(format!("rg-same-folder-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("Rel")).unwrap();
        let a = dir.join("Rel");
        let b = dir.join("x").join("..").join("Rel");
        std::fs::create_dir_all(dir.join("x")).unwrap();
        assert!(same_folder(a.to_str().unwrap().as_bytes(), b.to_str().unwrap().as_bytes()));
        let slash = format!("{}/", a.to_str().unwrap());
        assert!(same_folder(a.to_str().unwrap().as_bytes(), slash.as_bytes()));
        assert!(!same_folder(b"/x/Rel", b"/x/Other"));
        assert!(!same_folder(b"", b""));
        assert_eq!(same_folder(b"/nowhere/Rel.A", b"/nowhere/rel.a"), cfg!(target_os = "macos"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn probing_guard_marks_a_key_while_it_lives() {
        assert!(!probing(b"dupes:guard.test"));
        {
            let _g = ProbingGuard::enter(b"dupes:Guard.Test");
            assert!(probing(b"dupes:guard.test"));
        }
        assert!(!probing(b"dupes:guard.test"));
    }
}
