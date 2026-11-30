//! Repair cost forecast: before a fleet picks the copy that downloads (the
//! first primary, an early primary while the fleet is probed, or the copy a
//! failover releases), it estimates for each copy the wire bytes still to
//! fetch and whether a path to a complete, repaired release is known.
//!
//! The bytes of a copy are its own data still to download (bytes kept on disk
//! by an earlier release are not counted again; par2 files are left out) plus
//! the bytes its holes cost, by the cheapest path that covers every hole:
//!
//! - **twin**: a live copy proven its twin (both labelled twins with the
//!   same par2 file-list fingerprint, `DupeFiles`) lends the same articles
//!   one for one (holes x 1); a twin label alone, or a twin proven only by
//!   sampled articles with no fingerprint to tie the two, is not used
//!   (conservative: the forecast may miss a path, never invent one);
//! - **par2**: its listed recovery volumes, alive at its own share, hold at
//!   least the holes (holes x 1);
//! - **range**: it takes borrowed bytes by range (bare, split or stored:
//!   ease 0 or 1) and a copy measured at least 80% alive lends by range (a twin or a borrowable alt
//!   that is bare, split or stored, or a borrowable-encrypted alt whose nzb
//!   carries the password); holes x 2, as an alt's articles rarely line up
//!   with the holes.
//!
//! A copy with holes no path covers is *unverified*: it completes only if
//! something the fleet does not know works. Unknowns lean conservative:
//! recovery volumes not known (obfuscated names) cover nothing, a re-RAR or
//! same-files sample is no twin path (a re-RAR's header articles never lend),
//! and a copy not probed has no forecast at all. An encrypted 7-Zip (packing
//! not known) and a stored RAR set with encrypted headers whose password is
//! known (its end blocks and lost-header volumes take no borrowed bytes yet)
//! are neither verified nor ruled out.
//!
//! The forecast only chooses among copies the existing rules allow: health
//! tiers (the 97.5% line) come first and are never crossed, twins are
//! proven ones only, the donor search and its order (twins, then
//! range-lending alts, then alts downloaded whole) are not touched, and the
//! payload map stays `ContentMapper::build_map_with_tls`.

use crate::donorkind::DonorKind;
use crate::fleethold::MemberFacts;

/// Bytes fetched per byte of hole, in permille, for each path.
pub const TWIN_FACTOR_PERMILLE: i64 = 1000;
pub const PAR2_FACTOR_PERMILLE: i64 = 1000;
pub const RANGE_FACTOR_PERMILLE: i64 = 2000;

/// How a copy's holes get filled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Path {
    /// no hole known: the copy downloads whole
    Whole,
    /// a live proven twin lends its articles one for one
    Twin,
    /// its own par2 recovery volumes rebuild the holes
    Par2,
    /// a live copy (twin or alt) lends the bytes by range through the payload map
    Range,
    /// holes nothing the fleet knows covers
    Unverified,
    /// not known: not probed, its size not known, or an encrypted 7-Zip
    /// whose packing is not known
    Unknown,
}

impl Path {
    pub fn verified(self) -> bool {
        matches!(self, Path::Whole | Path::Twin | Path::Par2 | Path::Range)
    }

    fn label(self) -> &'static str {
        match self {
            Path::Whole => "no holes",
            Path::Twin => "twin borrow",
            Path::Par2 => "par2 recovery",
            Path::Range => "range borrow",
            Path::Unverified => "unverified",
            Path::Unknown => "not known",
        }
    }
}

/// What the other copies of a fleet can lend into a copy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lenders {
    /// a live copy proven a twin (par2 lists) is there
    pub twin: bool,
    /// a live copy that lends by range is there
    pub range: bool,
}

/// The forecast for one copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CopyCost {
    /// its own data bytes still to download
    pub own: i64,
    /// expected bytes of holes in its data (0 when none or not known)
    pub holes: i64,
    /// bytes its holes cost by `path` (0 for no path)
    pub repair: i64,
    pub path: Path,
    /// the measured yield of its borrows so far ([`borrow_yield_permille`]),
    /// `None` not measured
    pub borrow: Option<i64>,
    /// the post-processing work finishing it by `path` implies ([`post_work`]),
    /// `None` when it ends extracted and repaired as its download ends
    pub post: Option<&'static str>,
}

impl CopyCost {
    /// Expected wire bytes to a complete copy (own plus repair).
    pub fn bytes(&self) -> i64 {
        self.own.saturating_add(self.repair)
    }

    pub fn verified(&self) -> bool {
        self.path.verified()
    }

    /// Whether its holes are covered live, so it ends repaired as its download ends: it has
    /// none, or a proven twin or a range-lending copy lends them (their payload map read
    /// within the cost limit: against a failover, whose bytes the borrow saves, a map read
    /// costs less), or par2 repairs them while downloading (`LiveParRepair`). A par2 repair
    /// after the download, or holes nothing covers, are not.
    pub fn holes_covered_live(&self) -> bool {
        match self.path {
            Path::Whole | Path::Twin | Path::Range => true,
            Path::Par2 => self.post != Some(PAR2_AFTER_DOWNLOAD),
            Path::Unverified | Path::Unknown => false,
        }
    }
}

/// [`CopyCost::post`] of a par2 repair that runs after the download.
pub const PAR2_AFTER_DOWNLOAD: &str = "par2 repair after the download";

/// A copy lends only when its probe measured at least this share alive
/// (permille): a copy not measured, or mostly gone, is no known source.
pub const LENDER_MIN_ALIVE_PERMILLE: i32 = 800;

/// Whether a copy lends by range: measured at least
/// [`LENDER_MIN_ALIVE_PERMILLE`] alive, not locked, and either a bare, split
/// or stored copy (twin or borrowable alt), or a borrowable-encrypted alt
/// (its nzb carries the password). A parked copy is kept as a donor and
/// still lends (its parked share is its alive share).
pub fn lends_by_range(f: &MemberFacts) -> bool {
    if f.alive < LENDER_MIN_ALIVE_PERMILLE || f.locked {
        return false;
    }
    match DonorKind::from_u8(f.kind) {
        DonorKind::Twin | DonorKind::Borrowable => f.ease <= 1,
        DonorKind::EncryptedBorrowable => true,
        DonorKind::Unknown | DonorKind::Unborrowable => false,
    }
}

/// Whether `f` lends one for one to `target`: both are labelled twins and
/// carry the same par2 file-list fingerprint (`DupeFiles`, the proof: the
/// same files by their par2 lists), `f` is measured alive, and one of the
/// two is measured at least [`LENDER_MIN_ALIVE_PERMILLE`] alive. A twin label
/// alone says only that a copy has some twin, not that it is this one's.
///
/// Symmetric for a twin pair: one for one, the articles neither twin has are
/// the same set whichever of the two downloads, so a pair either gives both
/// copies a twin path or neither. Requiring the lender itself to be 80%
/// alive gave a weak twin (65%) a verified path through the healthy one
/// (94%) while the healthy one's few holes stayed "unverified", and the weak
/// copy was chosen over it once both fingerprints were known (soak
/// `fleetstaysqueued`: the primary flipped with the fingerprints' timing).
/// With both verified the repair bytes decide, and the healthy copy borrows
/// less.
pub fn lends_as_twin(f: &MemberFacts, target: &MemberFacts) -> bool {
    f.twin
        && target.twin
        && target.files_fp != 0
        && f.files_fp == target.files_fp
        && f.alive > 0
        && f.alive.max(target.alive) >= LENDER_MIN_ALIVE_PERMILLE
}

/// What `others` (every other copy of the fleet: held, parked or
/// downloading) lend into `target`.
pub fn lenders_for<'a>(target: &MemberFacts, others: impl IntoIterator<Item = &'a MemberFacts>) -> Lenders {
    let mut l = Lenders::default();
    for f in others {
        l.twin |= lends_as_twin(f, target);
        l.range |= lends_by_range(f);
    }
    l
}

/// Hash of a `DupeFiles` fingerprint for [`MemberFacts::files_fp`]: 0 when
/// it is missing or not a fingerprint (`none`, `lost`).
pub fn files_fp_of(param: Option<&[u8]>) -> u64 {
    let Some(v) = param.map(<[u8]>::trim_ascii) else { return 0 };
    if v.is_empty() || v == b"none" || v == b"lost" {
        return 0;
    }
    // FNV-1a; never 0
    let h = v.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3));
    h.max(1)
}

/// Whether listed par2 recovery could change `f`'s forecast: it misses
/// something and its par2 bytes, at its alive share, would hold its holes
/// (the file names are read only then).
pub fn par2_could_cover(f: &MemberFacts) -> bool {
    let size = f.size.max(0);
    let par = f.par_size.clamp(0, size);
    match missing_permille(f) {
        Some(miss) if miss > 0 && par > 0 => {
            let holes = ((size - par).saturating_mul(miss) / 1000).max(1);
            par.saturating_mul(1000 - miss) / 1000 >= holes
        }
        _ => false,
    }
}

/// The share of a copy's data missing, in permille, from its probed alive
/// share, or its sample when that saw misses the share rounds away; `None`
/// when it was not probed.
pub fn missing_permille(f: &MemberFacts) -> Option<i64> {
    if f.alive < 0 {
        return None;
    }
    let by_share = i64::from(1000 - f.alive.min(1000));
    let by_sample = if f.sample.1 > 0 && f.sample.0 < f.sample.1 {
        (i64::from(f.sample.1 - f.sample.0) * 1000 + i64::from(f.sample.1) - 1)
            / i64::from(f.sample.1)
    } else {
        0
    };
    Some(if by_share > 0 { by_share } else { by_sample })
}

/// The forecast for copy `f` with `lenders` among the other copies, with the
/// post-processing work it implies under the loaded options. `LiveParRepair` yes or auto
/// counts a par2 repair as live work for every copy: a forecast made before a copy downloads
/// cannot tell whether its live session will start (its par2 block size against ParBuffer,
/// a restart in between, more than 4096 pieces in one file), so a copy that ends up repaired
/// after its download is forecast as one without post-processing work (a known limit).
pub fn forecast(f: &MemberFacts, lenders: Lenders) -> CopyCost {
    forecast_live(f, lenders, crate::options::live_par_repair())
}

/// [`forecast`] with `live_par` (`LiveParRepair` yes or auto) given.
fn forecast_live(f: &MemberFacts, lenders: Lenders, live_par: bool) -> CopyCost {
    let mut c = forecast_path(f, lenders, live_par);
    c.post = post_work_with(f, &c, live_par, crate::options::direct_unpack());
    c
}

/// The post-processing work finishing copy `f` by its forecast `c` implies
/// (the user's bar: the file extracted and repaired when the download ends,
/// no post-processing work): a par2 repair after the download unless
/// `LiveParRepair` (`live_par`) folds it while downloading; a 7-Zip unpacked
/// after the download (direct unpack reads RAR sets only), when the copy is
/// known as one (an encrypted 7-Zip); and, without `DirectUnpack`, any
/// archive (ease 1 or more) unpacked after the download. A 7-Zip not known
/// as one (no password, ease 2) is not seen (a known limit). `None`: it ends
/// as its download ends.
pub fn post_work_with(f: &MemberFacts, c: &CopyCost, live_par: bool, direct_unpack: bool) -> Option<&'static str> {
    if c.path == Path::Par2 && !live_par {
        Some(PAR2_AFTER_DOWNLOAD)
    } else if f.encrypted_7z {
        Some("7-Zip unpack after the download")
    } else if !direct_unpack && f.ease >= 1 {
        Some("unpack after the download")
    } else {
        None
    }
}

/// The cheapest path for `f`; `live_par`: par2 repairs while downloading
/// (`LiveParRepair`). Without it a par2 repair is post-processing work, so a
/// live borrow (twin or range) is taken before it whatever their bytes.
fn forecast_path(f: &MemberFacts, lenders: Lenders, live_par: bool) -> CopyCost {
    let size = f.size.max(0);
    let par = f.par_size.clamp(0, size);
    let data = size - par;
    // a copy that borrowed before (released, then held again): its own yield replaces the
    // assumed one for range borrows, and a failing borrow is no range path (a twin's one for
    // one articles cost no map reads, so a yield measured on alts says nothing of them)
    let borrow = borrow_yield_permille(f.borrow_fetched, f.borrow_recovered);
    let failing = borrow.is_some_and(|y| y > FAILING_BORROW_PERMILLE);
    let left = if f.remaining > 0 {
        f.remaining.min(size)
    } else {
        size
    };
    // the par2 share of what is left, by the copy's own proportion
    let own = if size > 0 {
        left - (i128::from(left) * i128::from(par) / i128::from(size)) as i64
    } else {
        0
    };
    // a copy whose size is not known (0) has no forecast either
    let Some(miss) = missing_permille(f).filter(|_| size > 0) else {
        return CopyCost {
            own,
            holes: 0,
            repair: 0,
            path: Path::Unknown,
            borrow,
            post: None,
        };
    };
    let holes = if miss > 0 {
        (data.saturating_mul(miss) / 1000).max(1)
    } else {
        0
    };
    if holes == 0 {
        return CopyCost {
            own,
            holes,
            repair: 0,
            path: Path::Whole,
            borrow,
            post: None,
        };
    }
    let cost = |permille: i64| holes.saturating_mul(permille) / 1000;
    // (post-processing work, bytes): a path that ends live comes first
    let mut best: Option<(bool, i64, Path)> = None;
    let mut offer = |post: bool, c: i64, p: Path| {
        if best.is_none_or(|(bp, b, _)| (post, c) < (bp, b)) {
            best = Some((post, c, p));
        }
    };
    // in donor order: twins first, then par2, then range-lending alts
    if f.twin && lenders.twin {
        offer(false, cost(TWIN_FACTOR_PERMILLE), Path::Twin);
    }
    if f.par_recovery == Some(true) && par.saturating_mul(1000 - miss) / 1000 >= holes {
        offer(!live_par, cost(PAR2_FACTOR_PERMILLE), Path::Par2);
    }
    if f.ease <= 1 && !f.locked && lenders.range && !failing {
        offer(false, cost(borrow.unwrap_or(RANGE_FACTOR_PERMILLE)), Path::Range);
    }
    match best.map(|(_, c, p)| (c, p)) {
        Some((repair, path)) => CopyCost {
            own,
            holes,
            repair,
            path,
            borrow,
            post: None,
        },
        // an encrypted 7-Zip: how it is packed is not known (its headers are
        // at its end), a stored one takes borrowed bytes by range; neither
        // verified nor ruled out
        // a stored RAR set with encrypted headers whose nzb carries the
        // password takes range borrows through its cipher stream, but not
        // into a volume's encrypted end block or a volume whose headers were
        // lost (its first and last articles; OPEN ITEM, zipfast): some holes
        // may stay for par2, so neither verified nor ruled out either
        None if f.encrypted_7z
            || (DonorKind::from_u8(f.kind) == DonorKind::EncryptedBorrowable
                && !f.locked
                && lenders.range
                && !failing) =>
        {
            CopyCost {
                own,
                holes,
                repair: 0,
                path: Path::Unknown,
                borrow,
                post: None,
            }
        }
        None => CopyCost {
            own,
            holes,
            repair: 0,
            path: Path::Unverified,
            borrow,
            post: None,
        },
    }
}

/// The forecast of each of `members` with the others, and `extra` (copies of
/// the fleet that are not among them: the primary, a copy failing over), as
/// lenders.
pub fn forecast_all(members: &[MemberFacts], extra: &[MemberFacts]) -> Vec<CopyCost> {
    forecast_all_with(members, extra, crate::options::live_par_repair())
}

/// [`forecast_all`] with `live_par` given instead of read from the loaded options (tests: the
/// option is process-wide and other tests load configurations meanwhile).
pub(crate) fn forecast_all_with(members: &[MemberFacts], extra: &[MemberFacts], live_par: bool) -> Vec<CopyCost> {
    (0..members.len())
        .map(|i| {
            let others = members
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, f)| f)
                .chain(extra.iter());
            forecast_live(&members[i], lenders_for(&members[i], others), live_par)
        })
        .collect()
}

/// The cost bucket a copy is ordered by, in steps of a tenth of the largest
/// copy, so only a material difference in bytes reorders copies (the old
/// keys decide within a bucket): a verified copy by its forecast bytes; one
/// whose path is not known (an encrypted 7-Zip, a size not known) as if its
/// holes cost their own bytes once, neither ahead of nor behind the verified
/// ones by rule; an unverified one after all of them.
pub fn cost_bucket(c: &CopyCost, largest: i64) -> i64 {
    let step = (largest / 10).max(1);
    match c.path {
        Path::Unverified => i64::MAX,
        Path::Unknown => c.own.saturating_add(c.holes) / step,
        _ => c.bytes() / step,
    }
}

/// Whether the early primary may be this copy while its fleet is still
/// probed: its holes are covered live ([`CopyCost::holes_covered_live`]): none,
/// or par2 recovers them while downloading, or it takes borrowed bytes by
/// range and a copy already probed lends by range (`range_lender`). Twins are
/// not known yet then.
pub fn early_lead_verified(f: &MemberFacts, range_lender: bool) -> bool {
    forecast(
        f,
        Lenders {
            twin: false,
            range: range_lender,
        },
    )
    .holes_covered_live()
}

fn mb(bytes: i64) -> String {
    format!("{:.1} MB", bytes as f64 / 1_000_000.0)
}

/// One option of a decision for [`decision_line`].
pub fn option_text(name: &[u8], c: &CopyCost, rate: i64) -> Vec<u8> {
    let mut out = name.to_vec();
    let text = match c.path {
        Path::Unknown => format!(": path not known, own {}", mb(c.own)),
        Path::Unverified => format!(
            ": unverified, own {} and {} of holes nothing covers",
            mb(c.own),
            mb(c.holes)
        ),
        Path::Whole => format!(": {} ({})", mb(c.bytes()), c.path.label()),
        p => format!(
            ": {} (own {} + {} by {})",
            mb(c.bytes()),
            mb(c.own),
            mb(c.repair),
            p.label()
        ),
    };
    out.extend_from_slice(text.as_bytes());
    match c.borrow {
        Some(y) if y > FAILING_BORROW_PERMILLE => out.extend_from_slice(b", its borrows so far failing"),
        Some(y) => out.extend_from_slice(format!(", its borrows so far x{:.1}", y as f64 / 1000.0).as_bytes()),
        None => {}
    }
    if let Some(work) = c.post {
        out.extend_from_slice(format!(", then {work} (post-processing)").as_bytes());
    }
    if c.verified() && rate > 0 {
        out.extend_from_slice(format!(", ~{} s", c.bytes() / rate).as_bytes());
    }
    out
}

/// The line a decision logs: `Repair forecast for <subject>: <chosen>
/// chosen (<rule>); <option>; <option>; ...` (at most 12 options, the rest
/// counted), with the time at `rate` bytes a second (0: not known).
pub fn decision_line(
    subject: &[u8],
    chosen: &[u8],
    rule: &str,
    options: &[(Vec<u8>, CopyCost)],
    rate: i64,
) -> Vec<u8> {
    let mut out = b"Repair forecast for ".to_vec();
    out.extend_from_slice(subject);
    out.extend_from_slice(b": ");
    out.extend_from_slice(chosen);
    // a choice that finishes only through post-processing says so
    match options.iter().find(|(name, _)| name.as_slice() == chosen).and_then(|(_, c)| c.post) {
        Some(work) => out.extend_from_slice(format!(" chosen ({rule}; implies post-processing: {work})").as_bytes()),
        None => out.extend_from_slice(format!(" chosen ({rule})").as_bytes()),
    }
    for (name, c) in options.iter().take(12) {
        out.extend_from_slice(b"; ");
        out.extend_from_slice(&option_text(name, c, rate));
    }
    if options.len() > 12 {
        out.extend_from_slice(format!("; {} more", options.len() - 12).as_bytes());
    }
    if rate <= 0 {
        out.extend_from_slice(b"; rate unknown");
    }
    out
}

/// The measured download rate in bytes a second (0 when idle or not known).
pub fn measured_rate() -> i64 {
    crate::statmeter::active_statmeter()
        .map_or(0, |s| s.current_download_speed())
        .max(0)
}

/// Bytes of holes a copy's own par2 recovery is taken to cost, per byte of
/// hole, in permille, when a donor's payload map is weighed against it:
/// recovery volumes come as whole files of whole blocks, so they cost more
/// than the holes (conservative: a donor is skipped only when its map costs
/// more than this).
pub const PAR2_FETCH_PERMILLE: i64 = 2000;

/// The least a par2 repair is taken to fetch for any hole: a recovery file
/// holds whole slices (often of megabytes) and its own packets, so a small
/// hole costs far more than its bytes.
pub const PAR2_MIN_FETCH: i64 = 1_000_000;

/// What lending into a download could save at most, for weighing a donor's
/// payload map before it is read: `alternative` is what the download fetches
/// instead (`Some(0)`: its par2 covers its holes, so at most the recovery
/// for `lendable` hole bytes; `Some(n)`: a failover fetching `n` bytes;
/// `None`: not known, no limit).
pub fn map_savings(alternative: Option<i64>, lendable: i64) -> Option<i64> {
    match alternative {
        Some(0) => {
            let holes = lendable.max(0);
            Some((holes.saturating_mul(PAR2_FETCH_PERMILLE) / 1000).max(holes.saturating_add(PAR2_MIN_FETCH)))
        }
        Some(n) if n > 0 => Some(n),
        _ => None,
    }
}

/// The article bytes reading a donor set's payload map is expected to
/// fetch, from what is known before any read: its format, whether its
/// volumes are posted alike (`posted_alike`, from their article sizes), the
/// first article of each volume (`firsts`) and the last article of the last
/// one (`last_of_last`; `last_single`: that volume is one article, so for a
/// RAR set it is the first article already counted). Meant as a lower bound: a nested archive or a lost
/// volume header costs more (the read itself is capped for those); a header
/// article already cached (TwinCheck read it) costs nothing, which this does
/// not see (a known limit):
///
/// - a bare or split set needs no header: 0;
/// - a RAR set of three or more volumes posted alike reads its first
///   volume's first article and its last volume's edges (zipfast derives the
///   middle ones); any other RAR set reads each volume's first article;
/// - a ZIP reads its end record (the last article); a 7-Zip its start
///   header (the first article) and its end header (the last article).
pub fn map_read_estimate(
    format: crate::streamrepair::MemberFormat,
    posted_alike: bool,
    firsts: &[i64],
    last_of_last: i64,
    last_single: bool,
) -> i64 {
    use crate::streamrepair::MemberFormat;
    let n = firsts.len();
    let Some(&first) = firsts.first() else { return 0 };
    let first = first.max(0);
    let last = last_of_last.max(0);
    match format {
        MemberFormat::Bare | MemberFormat::Split => 0,
        MemberFormat::Zip => last,
        MemberFormat::SevenZip => first.max(last).saturating_add(if n > 1 { first.min(last) } else { 0 }),
        MemberFormat::Rar if n >= 3 && posted_alike => {
            first.saturating_add(firsts[n - 1].max(0)).saturating_add(if last_single { 0 } else { last })
        }
        MemberFormat::Rar => firsts.iter().fold(0i64, |sum, b| sum.saturating_add((*b).max(0))),
    }
}

/// Least donor bytes a copy's borrows must have fetched before their yield
/// (bytes fetched per byte recovered) counts.
pub const MEASURED_BORROW_MIN: i64 = 4_000_000;

/// A measured borrow fetching more than this per byte it recovered
/// (permille) is failing: it no longer counts as a path.
pub const FAILING_BORROW_PERMILLE: i64 = 10_000;

/// Whether finishing a download by borrowing costs more than failing over:
/// the bytes it still misses (`unrecovered`) at the measured yield of its
/// borrows so far ([`borrow_yield_permille`]) against what the failover
/// fetches (`failover`). Not measured yet (under [`MEASURED_BORROW_MIN`]
/// fetched), nothing missing or a failover of unknown size: false (finishing
/// stays preferred). Sunk header reads raise the yield, which leans toward
/// failing over; the failover being a whole copy keeps finishing preferred
/// unless much is still missing.
pub fn finishing_costs_more(fetched: i64, recovered: i64, unrecovered: i64, failover: i64) -> bool {
    if unrecovered <= 0 || failover <= 0 {
        return false;
    }
    match borrow_yield_permille(fetched, recovered) {
        Some(i64::MAX) => true,
        Some(y) => (i128::from(unrecovered) * i128::from(y) / 1000) > i128::from(failover),
        None => false,
    }
}

/// The measured yield of a copy's borrows so far, in donor bytes fetched per
/// byte recovered (permille, at least 1000), from its `DupeBorrowFetched`
/// and recovered bytes; `None` until [`MEASURED_BORROW_MIN`] bytes were
/// fetched (too few to tell); `i64::MAX` when nothing was recovered.
pub fn borrow_yield_permille(fetched: i64, recovered: i64) -> Option<i64> {
    if fetched < MEASURED_BORROW_MIN {
        return None;
    }
    if recovered <= 0 {
        return Some(i64::MAX);
    }
    let y = (i128::from(fetched) * 1000 / i128::from(recovered)).min(i128::from(i64::MAX)) as i64;
    Some(y.max(1000))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn copy(alive: i32, sample: (i32, i32), kind: DonorKind, ease: u8) -> MemberFacts {
        MemberFacts {
            alive,
            sample,
            kind: kind as u8,
            twin: kind == DonorKind::Twin,
            ease,
            size: 100_000_000,
            par_size: 100_000,
            par_recovery: Some(false),
            ..Default::default()
        }
    }

    #[test]
    fn whole_copy_costs_its_data() {
        let c = forecast(
            &copy(1000, (50, 50), DonorKind::Unborrowable, 2),
            Lenders::default(),
        );
        assert_eq!(c.path, Path::Whole);
        assert_eq!(c.holes, 0);
        assert_eq!(c.bytes(), 99_900_000);
    }

    #[test]
    fn kept_bytes_are_not_fetched_again() {
        let mut f = copy(1000, (50, 50), DonorKind::Borrowable, 0);
        f.remaining = 10_000_000;
        let c = forecast(&f, Lenders::default());
        assert_eq!(c.own, 9_990_000);
    }

    #[test]
    fn unprobed_copy_is_unknown_not_verified() {
        let c = forecast(
            &copy(-1, (0, 0), DonorKind::Borrowable, 0),
            Lenders {
                twin: true,
                range: true,
            },
        );
        assert_eq!(c.path, Path::Unknown);
        assert!(!c.verified());
    }

    #[test]
    fn index_only_unknown_packing_with_holes_is_unverified() {
        // soak r0038 c08: a 7z store the fleet could not tell, 49/50, par2 index only
        let c = forecast(
            &copy(980, (49, 50), DonorKind::Unknown, 2),
            Lenders {
                twin: true,
                range: true,
            },
        );
        assert_eq!(c.path, Path::Unverified);
        assert_eq!(c.holes, 1_998_000);
    }

    #[test]
    fn encrypted_borrowable_target_is_not_known_with_holes() {
        // soak r0046 c05: RAR5 -hp store with its password, 48/50, index only:
        // borrowed into by range, but not its end blocks or a volume whose
        // headers were lost
        let f = copy(960, (48, 50), DonorKind::EncryptedBorrowable, 3);
        let c = forecast(&f, Lenders { twin: false, range: true });
        assert_eq!(c.path, Path::Unknown);
        assert!(!c.verified());
        // enough listed recovery covers it
        let rec = MemberFacts { par_size: 10_000_000, par_recovery: Some(true), ..f };
        assert_eq!(forecast(&rec, Lenders { twin: false, range: true }).path, Path::Par2);
        // locked (no password), or no range lender: no path
        let locked = MemberFacts { locked: true, ..f };
        assert_eq!(forecast(&locked, Lenders { twin: false, range: true }).path, Path::Unverified);
        assert_eq!(forecast(&f, Lenders::default()).path, Path::Unverified);
    }

    #[test]
    fn stored_copy_with_a_range_lender_is_verified_at_twice_its_holes() {
        // soak r0038 c04: stored RAR4, 47/50, index only, stored alts lend
        let c = forecast(
            &copy(940, (47, 50), DonorKind::Borrowable, 1),
            Lenders {
                twin: false,
                range: true,
            },
        );
        assert_eq!(c.path, Path::Range);
        assert_eq!(c.repair, 2 * c.holes);
        // with no lender it is unverified
        let c = forecast(
            &copy(940, (47, 50), DonorKind::Borrowable, 1),
            Lenders::default(),
        );
        assert_eq!(c.path, Path::Unverified);
    }

    #[test]
    fn twin_borrow_beats_range_and_needs_a_twin_lender() {
        let f = copy(900, (9, 10), DonorKind::Twin, 1);
        let c = forecast(
            &f,
            Lenders {
                twin: true,
                range: true,
            },
        );
        assert_eq!((c.path, c.repair), (Path::Twin, c.holes));
        assert_eq!(
            forecast(
                &f,
                Lenders {
                    twin: false,
                    range: true
                }
            )
            .path,
            Path::Range
        );
        // a compressed twin takes no range borrow
        let f = copy(900, (9, 10), DonorKind::Twin, 2);
        assert_eq!(
            forecast(
                &f,
                Lenders {
                    twin: false,
                    range: true
                }
            )
            .path,
            Path::Unverified
        );
    }

    #[test]
    fn a_twin_pair_lends_both_ways_once_one_of_them_is_a_lender() {
        let mut healthy = copy(940, (29, 31), DonorKind::Twin, 1);
        let mut weak = copy(650, (20, 31), DonorKind::Twin, 1);
        healthy.files_fp = 7;
        weak.files_fp = 7;
        assert!(lends_as_twin(&healthy, &weak));
        assert!(lends_as_twin(&weak, &healthy));
        // neither 80% alive: no twin path either way
        let mut weaker = weak;
        weaker.alive = 700;
        assert!(!lends_as_twin(&weak, &weaker) && !lends_as_twin(&weaker, &weak));
        // a twin with nothing alive lends nothing
        let mut dead = weak;
        dead.alive = 0;
        assert!(!lends_as_twin(&dead, &healthy));
        // another fingerprint: no twin
        let mut other = weak;
        other.files_fp = 8;
        assert!(!lends_as_twin(&other, &healthy));
        // with both verified, the healthy copy borrows less
        let h = forecast(&healthy, lenders_for(&healthy, [&weak]));
        let w = forecast(&weak, lenders_for(&weak, [&healthy]));
        assert_eq!((h.path, w.path), (Path::Twin, Path::Twin));
        assert!(h.bytes() < w.bytes());
    }

    #[test]
    fn same_files_sample_is_no_twin_path() {
        let mut f = copy(900, (9, 10), DonorKind::Unknown, 2);
        f.sampled_same_files = true;
        assert_eq!(
            forecast(
                &f,
                Lenders {
                    twin: true,
                    range: true
                }
            )
            .path,
            Path::Unverified
        );
    }

    #[test]
    fn par2_covers_holes_only_when_recovery_is_listed_and_enough() {
        let mut f = copy(980, (49, 50), DonorKind::Unborrowable, 2);
        f.par_size = 5_000_000;
        f.par_recovery = Some(true);
        let c = forecast(&f, Lenders::default());
        assert_eq!(c.path, Path::Par2);
        // recovery not known (obfuscated names) covers nothing
        f.par_recovery = None;
        assert_eq!(forecast(&f, Lenders::default()).path, Path::Unverified);
        // too little recovery
        f.par_recovery = Some(true);
        f.par_size = 1_000_000;
        assert_eq!(forecast(&f, Lenders::default()).path, Path::Unverified);
    }

    #[test]
    fn encrypted_7z_with_holes_is_not_known_not_unverified() {
        let mut f = copy(800, (8, 10), DonorKind::Unborrowable, 3);
        f.encrypted_7z = true;
        let c = forecast(&f, Lenders { twin: false, range: true });
        assert_eq!(c.path, Path::Unknown);
        assert!(c.holes > 0 && !c.verified());
    }

    #[test]
    fn files_fingerprint_and_par2_cover_helpers() {
        assert_eq!(files_fp_of(None), 0);
        assert_eq!(files_fp_of(Some(b"none")), 0);
        assert_eq!(files_fp_of(Some(b"lost")), 0);
        assert_ne!(files_fp_of(Some(b"175d0115506083ee-30")), 0);
        assert_eq!(files_fp_of(Some(b"175d0115506083ee-30 ")), files_fp_of(Some(b"175d0115506083ee-30")));
        let mut f = copy(980, (49, 50), DonorKind::Unborrowable, 2);
        assert!(!par2_could_cover(&f), "a 100 KB index never holds 2 MB");
        f.par_size = 5_000_000;
        assert!(par2_could_cover(&f));
        f.alive = 1000;
        f.sample = (50, 50);
        assert!(!par2_could_cover(&f), "nothing missing");
    }

    #[test]
    fn copy_of_unknown_size_has_no_forecast() {
        let f = MemberFacts { size: 0, ..copy(980, (49, 50), DonorKind::Unknown, 2) };
        assert_eq!(forecast(&f, Lenders::default()).path, Path::Unknown);
    }

    #[test]
    fn sample_misses_count_when_the_share_rounds_them_away() {
        let c = forecast(
            &copy(1000, (199, 200), DonorKind::Unborrowable, 2),
            Lenders::default(),
        );
        assert_eq!(c.path, Path::Unverified);
        assert!(c.holes > 0);
    }

    #[test]
    fn lenders_skip_dead_locked_and_compressed_copies() {
        let dead = MemberFacts {
            alive: 0,
            ..copy(0, (0, 10), DonorKind::Borrowable, 0)
        };
        let locked = MemberFacts {
            locked: true,
            ..copy(1000, (10, 10), DonorKind::Borrowable, 1)
        };
        let packed = copy(1000, (10, 10), DonorKind::Unborrowable, 2);
        let compressed_twin = copy(1000, (10, 10), DonorKind::Twin, 2);
        let target = MemberFacts { files_fp: 7, ..copy(900, (9, 10), DonorKind::Twin, 1) };
        let compressed_twin = MemberFacts { files_fp: 7, ..compressed_twin };
        let l = lenders_for(&target, [&dead, &locked, &packed, &compressed_twin]);
        assert_eq!(l, Lenders { twin: true, range: false });
        // a twin of another post (another fingerprint) lends nothing one for one
        let other_twin = MemberFacts { files_fp: 8, ..compressed_twin };
        assert!(!lenders_for(&target, [&other_twin]).twin);
        // no fingerprint: not proven
        let unproven = MemberFacts { files_fp: 0, ..target };
        assert!(!lenders_for(&unproven, [&MemberFacts { files_fp: 0, ..compressed_twin }]).twin);
        // not measured, or mostly gone: no source
        let unmeasured = copy(-1, (0, 0), DonorKind::Borrowable, 0);
        let weak = copy(500, (5, 10), DonorKind::Borrowable, 0);
        assert!(!lenders_for(&target, [&unmeasured, &weak]).range);
        let stored = copy(900, (9, 10), DonorKind::Borrowable, 1);
        let parked = MemberFacts {
            parked: true,
            ..stored
        };
        assert!(
            lenders_for(&stored, [&parked]).range,
            "a parked copy is kept as a donor"
        );
        let enc = copy(1000, (10, 10), DonorKind::EncryptedBorrowable, 3);
        assert!(lenders_for(&stored, [&enc]).range);
    }

    #[test]
    fn forecast_all_uses_the_other_copies_and_extra() {
        let target = copy(980, (49, 50), DonorKind::Borrowable, 0);
        let packed = copy(1000, (50, 50), DonorKind::Unborrowable, 2);
        let got = forecast_all(&[target, packed], &[]);
        assert_eq!(
            got[0].path,
            Path::Unverified,
            "a compressed copy lends nothing by range"
        );
        assert_eq!(got[1].path, Path::Whole);
        let stored = copy(900, (9, 10), DonorKind::Borrowable, 1);
        let got = forecast_all(&[target, packed], &[stored]);
        assert_eq!(got[0].path, Path::Range);
        // a copy never lends to itself
        assert_eq!(
            forecast_all(&[target], &[]).first().map(|c| c.path),
            Some(Path::Unverified)
        );
    }

    #[test]
    fn early_lead_needs_a_probed_range_lender_for_holes() {
        let bare = copy(980, (49, 50), DonorKind::Borrowable, 0);
        assert!(!early_lead_verified(&bare, false));
        assert!(early_lead_verified(&bare, true));
        let whole = copy(1000, (50, 50), DonorKind::Unborrowable, 2);
        assert!(early_lead_verified(&whole, false));
    }

    #[test]
    fn decision_line_lists_bytes_per_option() {
        let a = forecast(
            &copy(940, (47, 50), DonorKind::Borrowable, 1),
            Lenders {
                twin: false,
                range: true,
            },
        );
        let b = forecast(
            &copy(980, (49, 50), DonorKind::Unknown, 2),
            Lenders::default(),
        );
        let line = decision_line(
            b"Movie",
            b"c04",
            "verified, fewest bytes",
            &[(b"c04".to_vec(), a), (b"c08".to_vec(), b)],
            10_000_000,
        );
        let s = String::from_utf8(line).unwrap();
        assert_eq!(
            s,
            "Repair forecast for Movie: c04 chosen (verified, fewest bytes); c04: 111.9 MB (own 99.9 MB + 12.0 MB by range borrow), ~11 s; c08: unverified, own 99.9 MB and 2.0 MB of holes nothing covers"
        );
        let s = String::from_utf8(decision_line(b"M", b"x", "r", &[], 0)).unwrap();
        assert!(s.ends_with("; rate unknown"));
    }

    #[test]
    fn cost_bucket_steps_by_a_tenth_of_the_largest() {
        let c = CopyCost {
            own: 99_000_000,
            holes: 0,
            repair: 0,
            path: Path::Whole,
            borrow: None,
            post: None,
        };
        assert_eq!(cost_bucket(&c, 100_000_000), 9);
        let d = CopyCost {
            own: 100_000_000,
            holes: 0,
            repair: 30_000_000,
            path: Path::Range,
            borrow: None,
            post: None,
        };
        assert_eq!(cost_bucket(&d, 100_000_000), 13);
        assert_eq!(cost_bucket(&c, 0), 99_000_000);
        let u = CopyCost { own: 1, holes: 1, repair: 0, path: Path::Unverified, borrow: None, post: None };
        assert_eq!(cost_bucket(&u, 100_000_000), i64::MAX);
        let k = CopyCost { own: 90_000_000, holes: 20_000_000, repair: 0, path: Path::Unknown, borrow: None, post: None };
        assert_eq!(cost_bucket(&k, 100_000_000), 11);
    }

    #[test]
    fn map_savings_are_the_par2_recovery_or_the_failover() {
        assert_eq!(map_savings(Some(0), 1_000_000), Some(2_000_000));
        // a small hole still costs a recovery file's slices
        assert_eq!(map_savings(Some(0), 768), Some(1_000_768));
        assert_eq!(map_savings(Some(90_000_000), 1_000_000), Some(90_000_000));
        assert_eq!(map_savings(None, 1_000_000), None);
        assert_eq!(map_savings(Some(-1), 1_000_000), None);
    }

    #[test]
    fn map_read_estimate_counts_the_headers_a_map_reads() {
        use crate::streamrepair::MemberFormat;
        let firsts = [750_000i64; 22];
        // r0047 c01: 22 volumes posted alike, zipfast derives the middle ones
        assert_eq!(map_read_estimate(MemberFormat::Rar, true, &firsts, 400_000, false), 1_900_000);
        // not posted alike: every volume's first article
        assert_eq!(map_read_estimate(MemberFormat::Rar, false, &firsts, 400_000, false), 16_500_000);
        // two volumes: no middle to derive
        assert_eq!(map_read_estimate(MemberFormat::Rar, true, &firsts[..2], 400_000, false), 1_500_000);
        assert_eq!(map_read_estimate(MemberFormat::Bare, false, &firsts, 400_000, false), 0);
        assert_eq!(map_read_estimate(MemberFormat::Split, true, &firsts, 400_000, false), 0);
        assert_eq!(map_read_estimate(MemberFormat::Zip, true, &firsts, 400_000, false), 400_000);
        assert_eq!(map_read_estimate(MemberFormat::SevenZip, true, &firsts, 400_000, false), 1_150_000);
        assert_eq!(map_read_estimate(MemberFormat::SevenZip, false, &firsts[..1], 400_000, false), 750_000);
        assert_eq!(map_read_estimate(MemberFormat::Rar, true, &[], 0, false), 0);
        // a last volume of one article: counted once for RAR, still read as a zip's end record
        assert_eq!(map_read_estimate(MemberFormat::Rar, true, &firsts, 750_000, true), 1_500_000);
        assert_eq!(map_read_estimate(MemberFormat::Zip, true, &firsts, 750_000, true), 750_000);
    }

    #[test]
    fn borrow_yield_is_measured_once_enough_was_fetched() {
        assert_eq!(borrow_yield_permille(3_999_999, 0), None);
        assert_eq!(borrow_yield_permille(4_000_000, 0), Some(i64::MAX));
        assert_eq!(borrow_yield_permille(6_000_000, 2_000_000), Some(3000));
        // recovered more than fetched (a twin's articles kept from before): at least x1
        assert_eq!(borrow_yield_permille(4_000_000, 8_000_000), Some(1000));
    }

    #[test]
    fn a_failing_borrow_is_no_path_and_a_working_one_is_priced_by_its_yield() {
        let f = copy(990, (99, 100), DonorKind::Borrowable, 1);
        let lenders = Lenders { twin: false, range: true };
        let assumed = forecast(&f, lenders);
        assert_eq!(assumed.path, Path::Range);
        assert_eq!(assumed.borrow, None);
        let working = forecast(&MemberFacts { borrow_fetched: 6_000_000, borrow_recovered: 4_000_000, ..f }, lenders);
        assert_eq!(working.path, Path::Range);
        assert_eq!(working.borrow, Some(1500));
        assert_eq!(working.repair, working.holes * 3 / 2);
        assert!(working.repair < assumed.repair);
        let failing = forecast(&MemberFacts { borrow_fetched: 20_000_000, borrow_recovered: 100_000, ..f }, lenders);
        assert_eq!(failing.path, Path::Unverified);
        assert!(!failing.verified());
        let text = String::from_utf8(option_text(b"c12", &failing, 0)).unwrap();
        assert!(text.ends_with(", its borrows so far failing"), "{text}");
        let text = String::from_utf8(option_text(b"c12", &working, 0)).unwrap();
        assert!(text.ends_with(", its borrows so far x1.5"), "{text}");
        // par2 still covers a copy whose borrows fail
        let par = MemberFacts {
            par_size: 10_000_000,
            par_recovery: Some(true),
            borrow_fetched: 20_000_000,
            ..f
        };
        assert_eq!(forecast(&par, lenders).path, Path::Par2);
    }

    #[test]
    fn post_processing_work_is_named_and_said_in_the_audit_line() {
        let f = copy(990, (99, 100), DonorKind::Borrowable, 1);
        let par = MemberFacts { par_size: 10_000_000, par_recovery: Some(true), ..f };
        let c = forecast_path(&par, Lenders::default(), false);
        assert_eq!(c.path, Path::Par2);
        assert_eq!(post_work_with(&par, &c, false, true), Some("par2 repair after the download"));
        assert_eq!(post_work_with(&par, &c, true, true), None);
        let range = forecast_path(&f, Lenders { twin: false, range: true }, false);
        assert_eq!(post_work_with(&f, &range, false, true), None);
        assert_eq!(post_work_with(&f, &range, false, false), Some("unpack after the download"));
        let bare = MemberFacts { ease: 0, ..f };
        assert_eq!(post_work_with(&bare, &forecast_path(&bare, Lenders::default(), false), false, false), None);
        let seven = MemberFacts { encrypted_7z: true, ..copy(990, (99, 100), DonorKind::Unborrowable, 3) };
        assert_eq!(
            post_work_with(&seven, &forecast_path(&seven, Lenders::default(), false), true, true),
            Some("7-Zip unpack after the download")
        );
        let c = CopyCost { post: Some("par2 repair after the download"), ..c };
        let s = String::from_utf8(decision_line(b"M", b"c01", "r", &[(b"c01".to_vec(), c)], 0)).unwrap();
        assert!(s.starts_with("Repair forecast for M: c01 chosen (r; implies post-processing: par2 repair after the download); c01: "), "{s}");
        assert!(s.contains("by par2 recovery), then par2 repair after the download (post-processing)"), "{s}");
    }

    #[test]
    fn a_live_borrow_beats_a_par2_repair_after_the_download() {
        let f = MemberFacts { par_size: 10_000_000, par_recovery: Some(true), ..copy(990, (99, 100), DonorKind::Borrowable, 1) };
        let range = Lenders { twin: false, range: true };
        // par2 after the download is post-processing: the range borrow, though it costs more bytes
        let c = forecast_path(&f, range, false);
        assert_eq!(c.path, Path::Range);
        assert_eq!(post_work_with(&f, &c, false, true), None);
        // par2 folded while downloading ends live too: the fewer bytes win
        assert_eq!(forecast_path(&f, range, true).path, Path::Par2);
        // nothing to borrow from: par2, with its post-processing named
        let c = forecast_path(&f, Lenders::default(), false);
        assert_eq!(c.path, Path::Par2);
        assert_eq!(post_work_with(&f, &c, false, true), Some("par2 repair after the download"));
        // a twin's articles are not priced by a yield its copy measured on alts
        let t = MemberFacts {
            files_fp: 9,
            borrow_fetched: 40_000_000,
            borrow_recovered: 1_000_000,
            ..copy(990, (99, 100), DonorKind::Twin, 1)
        };
        let c = forecast_path(&t, Lenders { twin: true, range: true }, false);
        assert_eq!(c.path, Path::Twin);
        assert_eq!(c.repair, c.holes);
    }

    #[test]
    fn finishing_costs_more_only_when_the_rest_at_its_yield_outweighs_the_failover() {
        // r0047-like: 17.4 MB of headers for 1.7 MB patched (x10.2), 2 MB still missing,
        // a 95 MB failover: finishing stays preferred
        assert!(!finishing_costs_more(17_400_000, 1_700_000, 2_000_000, 95_000_000));
        // 60 MB missing at that yield: the failover is cheaper
        assert!(finishing_costs_more(17_400_000, 1_700_000, 60_000_000, 95_000_000));
        assert!(!finishing_costs_more(1_000_000, 10_000, 60_000_000, 95_000_000), "not measured");
        assert!(!finishing_costs_more(17_400_000, 1_700_000, 0, 95_000_000));
        assert!(!finishing_costs_more(17_400_000, 1_700_000, 60_000_000, 0));
        assert!(finishing_costs_more(8_000_000, 0, 1, 95_000_000));
    }
}
