//! Download order for a set extracted live (direct unpack reading the volumes as they are
//! written, see `crate::livewrite`).
//!
//! The queue hands out articles in file-list order, which for a live set is usually its volume
//! order already. What kept the extraction behind the download on a fast line was not the order
//! but the slowest articles: about one in twenty-five takes 5 to 30 s while the rest take one
//! or two (a news server warming up its upstream connections, or routing an article to a slow
//! backend). The extraction reads the set front to back, so it stops at the first article that
//! is not written yet, and every volume finished only with its slowest article: on a 7 x 500 MB
//! set all volumes finished within 10 s of each other at the end of a 38 s download, and the
//! extraction, which started only then, ran 36 s after the last article.
//!
//! Once direct unpack knows the set, it registers the volumes' extraction order here
//! ([`set_order`]). The queue then:
//! - hands out the articles the extraction waits for before anything else ([`urge`]: the
//!   directory at the end of a 7z or ZIP set's last volume, which its map needs first);
//! - takes the set's volumes in extraction order, preferring the lowest unfinished volume and
//!   the next ones within [`WINDOW`] over the rest of the download (each volume still uses
//!   every connection, so the line rate holds; past the window the usual order goes on);
//! - restarts an article of the window that runs much longer than the others
//!   ([`hedge_threshold`]): asked again on another connection it comes in a second, where the
//!   slow request would hold the extraction (and the end of its volume) for half a minute.
//!
//! EXTRA_PRIORITY is not used: it raises the whole download above the queue, bypasses holds and
//! is saved with the queue.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

/// Volumes past the lowest unfinished one that are taken in extraction order before the rest.
pub const WINDOW: usize = 3;
/// An article of the window is restarted after running at least this long ...
pub const HEDGE_MIN_MS: u64 = 3_000;
/// Minimum wait time in `AD_WAITING` before hedging a stalled connect or slot-wait request,
/// giving normal TCP/TLS handshakes room while rescuing 60–120 s connect hangs or slot starvation.
pub const WAITING_HEDGE_MIN_MS: u64 = 5_000;
/// ... and this many times the median time articles took lately.
pub const HEDGE_FACTOR: u64 = 3;
/// A tail straggler (no other files waiting behind this file) is hedged after at least this long ...
pub const TAIL_HEDGE_MIN_MS: u64 = 5_000;
/// ... and this many times the recent median article time.
pub const TAIL_HEDGE_FACTOR: u64 = 5;
/// Extreme per-article stall threshold across any download regardless of file position ...
pub const EXTREME_STALL_MIN_MS: u64 = 20_000;
/// ... and this many times the recent median article time.
pub const EXTREME_STALL_FACTOR: u64 = 15;
/// Maximum time a non-critical side file (`.nfo`/`.sfv`/...) may stall at the tail of an
/// already-completed download before being aborted instead of blocking post-processing.
pub const SIDE_FILE_TAIL_MAX_MS: u64 = 5_000;
/// Restarts of one article at most (a slow server stays slow for it).
pub const MAX_RESTARTS: u32 = 2;
/// Article times needed before anything is restarted: without them a slow line (where every
/// article takes long) is not told from a slow article.
const MIN_SAMPLES: usize = 16;
/// Article times the median is taken over.
const SAMPLES: usize = 512;
/// Byte offsets asked for at most, per download.
const MAX_URGENT: usize = 16;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn basename(path: &[u8]) -> &[u8] {
    match path
        .iter()
        .rposition(|&b| b == b'/' || b == crate::paths::PATH_SEPARATOR)
    {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

/// Each volume's place in the extraction order, by file name (case ignored).
#[derive(Debug, Default)]
pub struct Ranks(HashMap<Vec<u8>, usize>);

impl Ranks {
    /// The place of the file named `filename` (a path or a bare name), if it is a volume.
    pub fn of(&self, filename: &[u8]) -> Option<usize> {
        let base = basename(filename);
        if base.len() <= 256 {
            let mut buf = [0u8; 256];
            for (dst, &src) in buf[..base.len()].iter_mut().zip(base) {
                *dst = src.to_ascii_lowercase();
            }
            self.0.get(&buf[..base.len()]).copied()
        } else {
            let lower = base.to_ascii_lowercase();
            self.0.get(lower.as_slice()).copied()
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

/// Bytes the extraction waits for before it can go on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Urgent {
    /// The article holding byte `offset` of the file named `name`.
    At { name: Vec<u8>, offset: u64 },
    /// The whole file: its next articles, in order.
    Whole { name: Vec<u8> },
}

impl Urgent {
    pub fn name(&self) -> &[u8] {
        match self {
            Urgent::At { name, .. } | Urgent::Whole { name } => name,
        }
    }
}

/// Default lead (option `UnpackPacingLag`, 1536 MB) past which a download is paced to its
/// direct unpack.
const UNPACK_LAG_SOFT: u64 = 1536 << 20;
/// Default hard lead: twice the soft one.
#[cfg(test)]
const UNPACK_LAG_HARD: u64 = 2 * UNPACK_LAG_SOFT;
/// Default lead allowed for far-ahead `Bulk` volumes while direct unpack is waiting on a
/// slow front volume (soft lead + 512 MB), keeping lookahead volumes hot in page cache
/// without multi-GB cold spills.
#[cfg(test)]
const UNPACK_WAIT_LAG_CAP: u64 = UNPACK_LAG_SOFT + UNPACK_WAIT_EXTRA;
const UNPACK_WAIT_EXTRA: u64 = 512 << 20;
/// Bounds of option `UnpackPacingLag`, in MB.
pub const UNPACK_PACING_LAG_MIN_MB: i64 = 256;
pub const UNPACK_PACING_LAG_MAX_MB: i64 = 1 << 20;
/// How long a paced download stays unpaced after the queue last gave its connections to
/// another download (`note_unpack_yield`): its articles in flight finish at line rate and
/// free their slots instead of sleeping in them.
const UNPACK_YIELD_HOLD: Duration = Duration::from_secs(2);

/// Option `UnpackPacing` (yes: pace a download to its direct unpack once it leads by more
/// than `UnpackPacingLag`; no: never pace).
static PACING_ENABLED: AtomicBool = AtomicBool::new(true);
/// Option `UnpackPacingLag` in bytes.
static PACING_LAG_SOFT: AtomicU64 = AtomicU64::new(UNPACK_LAG_SOFT);

/// Applies options `UnpackPacing` and `UnpackPacingLag` (MB, clamped to
/// `UNPACK_PACING_LAG_MIN_MB..=UNPACK_PACING_LAG_MAX_MB`); called on boot and on every
/// hot reload.
pub fn configure_unpack_pacing(enabled: bool, lag_mb: i64) {
    PACING_ENABLED.store(enabled, Ordering::Release);
    PACING_LAG_SOFT.store(pacing_lag_bytes(lag_mb), Ordering::Release);
    let map = lock(&ORDERS);
    sync_pacing_active(&map);
}

/// `UnpackPacingLag` (MB) in bytes, clamped to its bounds.
pub fn pacing_lag_bytes(lag_mb: i64) -> u64 {
    (lag_mb.clamp(UNPACK_PACING_LAG_MIN_MB, UNPACK_PACING_LAG_MAX_MB) as u64) << 20
}

#[cfg(test)]
thread_local! {
    /// Per-test-thread `UnpackPacing=no`, so a test of the off switch leaves the others alone.
    static TEST_PACING_OFF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether pacing is switched on (`UnpackPacing`).
fn pacing_enabled() -> bool {
    #[cfg(test)]
    if TEST_PACING_OFF.with(std::cell::Cell::get) {
        return false;
    }
    PACING_ENABLED.load(Ordering::Acquire)
}

/// The soft lead (`UnpackPacingLag`).
fn lag_soft() -> u64 {
    PACING_LAG_SOFT.load(Ordering::Acquire)
}

/// The hard lead: twice the soft one.
fn lag_hard() -> u64 {
    lag_soft().saturating_mul(2)
}

/// The waiting bulk cap: the soft lead plus 512 MB.
fn wait_lag_cap() -> u64 {
    lag_soft().saturating_add(UNPACK_WAIT_EXTRA)
}
const UNPACK_STALE_PROGRESS: Duration = Duration::from_secs(2);
const UNPACK_MIN_SAMPLE_BYTES: u64 = 32 << 20;
const UNPACK_UPDATE_SAMPLE_BYTES: u64 = 8 << 20;
const UNPACK_SAMPLE_WINDOW: Duration = Duration::from_millis(500);
const UNPACK_MIN_PACE_BPS: f64 = 2.0 * 1024.0 * 1024.0;
/// Cap on a single connection's sleep so it remains responsive to cancellations and
/// `waiting=true` flips while cumulative byte debt stays tracked in `bucket_until`.
const UNPACK_MAX_PACE_WAIT: Duration = Duration::from_secs(2);
/// Upper bound on accumulated shared token-bucket debt so rate transitions recover quickly.
const UNPACK_MAX_BUCKET_DEBT: Duration = Duration::from_secs(8);
/// Concurrent non-urgent archive download cap while lag is past `UNPACK_LAG_HARD`.
const UNPACK_HARD_MAX_ACTIVE: i32 = 4;
/// Concurrent non-urgent archive download cap while unpack is disk-stalled past `UNPACK_LAG_SOFT`.
const UNPACK_STALL_MAX_ACTIVE: i32 = 2;
/// Concurrent non-urgent archive download cap when shared bucket debt exceeds one wait quantum.
const UNPACK_DEBT_MAX_ACTIVE: i32 = 8;

/// Target download-to-unpack rate multiplier for a given lead `lag`:
/// tapers smoothly from `1.0` at `UNPACK_LAG_SOFT` down to `0.50` at `UNPACK_LAG_HARD`,
/// then brakes to `0.25` beyond `UNPACK_LAG_HARD` so backlog drains reliably.
fn pace_scale_for_lag(lag: u64) -> f64 {
    let (soft, hard) = (lag_soft(), lag_hard());
    if lag <= soft {
        return 1.0;
    }
    if lag > hard {
        return 0.25;
    }
    let frac = (lag - soft) as f64 / (hard - soft).max(1) as f64;
    1.0 - 0.50 * frac
}

struct UnpackPace {
    downloaded: u64,
    packed_read: u64,
    unpacked: u64,
    waiting: bool,
    has_holds: bool,
    last_progress: Option<Instant>,
    unpack_bps: f64,
    sample_bytes: u64,
    sample_start: Instant,
    bucket_until: Option<Instant>,
    /// Until when the queue hands this download's connections to another download.
    yield_until: Option<Instant>,
}

impl UnpackPace {
    fn new(initial_downloaded: u64, has_holds: bool) -> Self {
        Self {
            downloaded: initial_downloaded,
            packed_read: 0,
            unpacked: 0,
            waiting: false,
            has_holds,
            last_progress: None,
            unpack_bps: 0.0,
            sample_bytes: 0,
            sample_start: Instant::now(),
            bucket_until: None,
            yield_until: None,
        }
    }

    fn lag_progress(&self) -> u64 {
        if self.packed_read > 0 {
            self.packed_read
        } else {
            self.unpacked
        }
    }

    fn lag(&self) -> u64 {
        self.downloaded.saturating_sub(self.lag_progress())
    }

    /// True when unpack is not waiting for network data yet has made no progress for longer
    /// than `UNPACK_STALE_PROGRESS` (e.g., blocked in `fsync` or dirty-page writeback).
    fn is_stalled(&self) -> bool {
        if self.waiting || self.has_holds {
            return false;
        }
        match self.last_progress {
            Some(t) => t.elapsed() > UNPACK_STALE_PROGRESS,
            None => self.sample_start.elapsed() > UNPACK_STALE_PROGRESS,
        }
    }

    fn is_active(&self) -> bool {
        if self.has_holds || !pacing_enabled() {
            return false;
        }
        if self.waiting {
            return self.lag() > wait_lag_cap();
        }
        self.lag() > lag_soft() && (self.unpack_bps > 0.0 || self.is_stalled())
    }

    /// True while the queue gives this download's connections to another one
    /// (`note_unpack_yield`): its articles are not slept on then.
    fn is_yielding(&self) -> bool {
        self.yield_until.is_some_and(|t| t > Instant::now())
    }

    fn target_bps(&self) -> Option<f64> {
        if !self.is_active() {
            return None;
        }
        if self.waiting || self.is_stalled() || self.unpack_bps <= 0.0 {
            return Some(UNPACK_MIN_PACE_BPS);
        }
        let scale = pace_scale_for_lag(self.lag());
        Some((self.unpack_bps * scale).max(UNPACK_MIN_PACE_BPS))
    }

    fn max_active(&self) -> Option<i32> {
        if !self.is_active() {
            return None;
        }
        if self.waiting {
            return Some(UNPACK_HARD_MAX_ACTIVE);
        }
        if self.is_stalled() {
            return Some(UNPACK_STALL_MAX_ACTIVE);
        }
        if self.lag() > lag_hard() {
            return Some(UNPACK_HARD_MAX_ACTIVE);
        }
        if self
            .bucket_until
            .is_some_and(|t| t > Instant::now() + UNPACK_MAX_PACE_WAIT)
        {
            return Some(UNPACK_DEBT_MAX_ACTIVE);
        }
        None
    }
}

#[derive(Default)]
struct Order {
    ranks: Arc<Ranks>,
    /// Volume rank direct unpack is currently reading (the only archive rank exempt from
    /// unpack-lag pacing and straggler suppression, aside from explicit `urgent` entries).
    unpack_rank: Option<usize>,
    /// Explicit volume rank pinned directly from live unpack (`note_unpack_volume`/`set_unpack_rank`)
    /// rather than estimated purely from byte progress.
    authoritative_rank: Option<usize>,
    /// Lowest unpaused archive volume rank still remaining in `DownloadQueue`.
    lowest_queued_rank: Option<usize>,
    /// True while one or more volumes are held in `DIRECT_UNPACK_HOLDS`.
    has_holds: bool,
    /// Cumulative byte endpoints of ranked volumes (`0..ranks.len()`), used to map
    /// `pace.lag_progress()` to `unpack_rank` when unpack reads already-completed volumes.
    volume_cum_sizes: Vec<u64>,
    urgent: Vec<Urgent>,
    /// Restarts so far, by article (retained for legacy `note_restart` callers/tests).
    #[cfg_attr(not(test), allow(dead_code))]
    restarts: HashMap<usize, u32>,
    pace: Option<UnpackPace>,
}

impl Order {
    fn sync_unpack_rank_from_bytes(&mut self) {
        if self.volume_cum_sizes.is_empty() {
            return;
        }
        let Some(pace) = self.pace.as_ref() else {
            return;
        };
        let progress = pace.lag_progress();
        let idx = self
            .volume_cum_sizes
            .partition_point(|&end| end <= progress);
        // Keep `unpack_rank` monotonic so yEnc wire-size bloat (~2-3% larger than decoded
        // output) cannot pull an exact `note_unpack_volume` pin backwards on `note_unpacked`.
        self.unpack_rank = if idx >= self.volume_cum_sizes.len() {
            self.authoritative_rank = None;
            None
        } else {
            let next = self.unpack_rank.map_or(idx, |cur| cur.max(idx));
            if self.authoritative_rank.is_some_and(|auth| next > auth) {
                self.authoritative_rank = None;
            }
            Some(next)
        };
    }

    /// Front rank used for lookahead window exemption while waiting on incoming volumes.
    fn effective_front_rank(&self, waiting: bool) -> Option<usize> {
        if let Some(front) = self.unpack_rank {
            Some(match self.lowest_queued_rank {
                Some(lowest) if waiting => front.max(lowest),
                _ => front,
            })
        } else if !self.volume_cum_sizes.is_empty()
            && self
                .pace
                .as_ref()
                .is_some_and(|p| p.lag_progress() >= *self.volume_cum_sizes.last().unwrap_or(&0))
        {
            None
        } else {
            Some(self.lowest_queued_rank.unwrap_or(0))
        }
    }
}

#[derive(Default)]
struct StragglerHedge {
    restarts: u32,
    slow_servers: Vec<usize>,
}

static ORDERS: LazyLock<Mutex<HashMap<i32, Order>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static TAIL_HEDGES: LazyLock<Mutex<HashMap<i32, HashMap<usize, StragglerHedge>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
/// Whether any download has an order: the queue's hot path looks only at this otherwise.
static ANY: AtomicBool = AtomicBool::new(false);
/// True whenever any order can need unpack-lag pacing (`!waiting && lag > UNPACK_LAG_SOFT`,
/// or `waiting && lag > UNPACK_WAIT_LAG_CAP`).
/// Deliberately independent of `unpack_bps` / `is_stalled()` so time-based stalls are never missed
/// while the common case exits in a single atomic load.
static PACING_ACTIVE: AtomicBool = AtomicBool::new(false);
/// Whether any article currently has straggler-hedge state in `TAIL_HEDGES`.
static ANY_HEDGES: AtomicBool = AtomicBool::new(false);

fn sync_pacing_active(map: &HashMap<i32, Order>) {
    // The global switch only (not a test thread's override): this is a shared fast-path hint.
    let (soft, cap) = (lag_soft(), wait_lag_cap());
    let active = PACING_ENABLED.load(Ordering::Acquire)
        && map.values().any(|o| {
            !o.has_holds
                && o.pace.as_ref().is_some_and(|p| {
                    (!p.waiting && p.lag() > soft) || (p.waiting && p.lag() > cap)
                })
        });
    PACING_ACTIVE.store(active, Ordering::Release);
}

/// Download `nzb_id` extracts the set `volumes` (names, in extraction order) while it downloads.
pub fn set_order(nzb_id: i32, volumes: &[Vec<u8>]) {
    let ranks = Ranks(
        volumes
            .iter()
            .enumerate()
            .map(|(i, v)| (basename(v).to_ascii_lowercase(), i))
            .collect(),
    );
    let mut map = lock(&ORDERS);
    let order = map.entry(nzb_id).or_default();
    order.ranks = Arc::new(ranks);
    order.unpack_rank = None;
    order.authoritative_rank = None;
    order.lowest_queued_rank = None;
    order.volume_cum_sizes.clear();
    ANY.store(true, Ordering::Release);
}

/// Updates the volume rank direct unpack is currently reading for `nzb_id` (exempt from unpack
/// pacing). Only the volume unpack is actually reading is exempted — never the lead download
/// volume ahead of unpack.
#[cfg_attr(not(test), allow(dead_code))]
pub fn set_unpack_rank(nzb_id: i32, unpack_rank: Option<usize>) {
    if !any() {
        return;
    }
    if let Some(order) = lock(&ORDERS).get_mut(&nzb_id) {
        order.unpack_rank = unpack_rank;
        order.authoritative_rank = unpack_rank;
    }
}

/// Returns the volume rank direct unpack is currently reading for `nzb_id`, if known.
pub fn unpack_rank(nzb_id: i32) -> Option<usize> {
    if !any() {
        return None;
    }
    lock(&ORDERS).get(&nzb_id).and_then(|o| o.unpack_rank)
}

/// Records that direct unpack is actively reading or waiting on `filename` of `nzb_id`.
pub fn note_unpack_volume(nzb_id: i32, filename: &[u8]) {
    if !any() {
        return;
    }
    let mut map = lock(&ORDERS);
    let Some(order) = map.get_mut(&nzb_id) else {
        return;
    };
    if let Some(rank) = order.ranks.of(filename) {
        order.unpack_rank = Some(rank);
        order.authoritative_rank = Some(rank);
    }
}

/// Updates the lowest unpaused archive volume rank still remaining in `DownloadQueue` for `nzb_id`.
pub fn set_lowest_queued_rank(nzb_id: i32, lowest: Option<usize>) {
    if !any() {
        return;
    }
    if let Some(order) = lock(&ORDERS).get_mut(&nzb_id) {
        order.lowest_queued_rank = lowest;
    }
}

/// Returns `true` when `name` is at or behind the current live-unpack frontier for `nzb_id`.
pub fn is_unpack_front_volume(nzb_id: i32, name: &[u8]) -> bool {
    if !any() {
        return false;
    }
    let map = lock(&ORDERS);
    let Some(o) = map.get(&nzb_id) else {
        return false;
    };
    let Some(pace) = o.pace.as_ref() else {
        return false;
    };
    let waiting = pace.waiting;
    let Some(front) = o.effective_front_rank(waiting) else {
        return false;
    };
    o.ranks.of(name).is_some_and(|r| r <= front)
}

/// Marks whether `nzb_id` currently has damaged/missing volumes held in `DIRECT_UNPACK_HOLDS`.
/// While held, unpack pacing stays inactive so remaining volumes and PAR2 blocks download at full speed.
pub fn set_unpack_has_holds(nzb_id: i32, held: bool) {
    let mut map = lock(&ORDERS);
    let order = if held {
        ANY.store(true, Ordering::Release);
        map.entry(nzb_id).or_default()
    } else {
        let Some(o) = map.get_mut(&nzb_id) else {
            return;
        };
        o
    };
    order.has_holds = held;
    if let Some(pace) = order.pace.as_mut() {
        pace.has_holds = held;
        if held {
            pace.bucket_until = None;
        }
    }
    sync_pacing_active(&map);
}

/// Whether `nzb_id` already has cumulative volume sizes recorded for `unpack_rank` tracking.
#[cfg_attr(not(test), allow(dead_code))]
pub fn has_volume_sizes(nzb_id: i32) -> bool {
    if !any() {
        return false;
    }
    lock(&ORDERS)
        .get(&nzb_id)
        .is_some_and(|o| !o.volume_cum_sizes.is_empty())
}

/// Records the byte size of each ranked volume (`0..ranks.len()`) so `note_unpacked` and
/// `note_adopted` keep `unpack_rank` aligned with the volume unpack is currently reading.
pub fn set_volume_sizes(nzb_id: i32, sizes: &[u64]) {
    if !any() || sizes.is_empty() {
        return;
    }
    let mut map = lock(&ORDERS);
    let Some(order) = map.get_mut(&nzb_id) else {
        return;
    };
    let mut cum = Vec::with_capacity(sizes.len());
    let mut total = 0u64;
    for &sz in sizes {
        total = total.saturating_add(sz);
        cum.push(total);
    }
    if total == 0 {
        return;
    }
    order.volume_cum_sizes = cum;
    order.sync_unpack_rank_from_bytes();
}

/// Download `nzb_id` is no longer extracted live (done, declined, finished or deleted).
pub fn clear(nzb_id: i32) {
    if any() {
        let mut map = lock(&ORDERS);
        map.remove(&nzb_id);
        ANY.store(!map.is_empty(), Ordering::Release);
        sync_pacing_active(&map);
    }
    if ANY_HEDGES.load(Ordering::Acquire) {
        let mut hedges = lock(&TAIL_HEDGES);
        hedges.remove(&nzb_id);
        ANY_HEDGES.store(!hedges.is_empty(), Ordering::Release);
    }
}

/// Starts tracking direct-unpack throughput and download lead for `nzb_id`.
pub fn begin_unpack_pacing(nzb_id: i32, initial_downloaded: u64) {
    let mut map = lock(&ORDERS);
    let order = map.entry(nzb_id).or_default();
    order.pace = Some(UnpackPace::new(initial_downloaded, order.has_holds));
    order.sync_unpack_rank_from_bytes();
    ANY.store(true, Ordering::Release);
    sync_pacing_active(&map);
}

/// Stops direct-unpack download pacing for `nzb_id`.
pub fn end_unpack_pacing(nzb_id: i32) {
    if !any() {
        return;
    }
    let mut map = lock(&ORDERS);
    if let Some(order) = map.get_mut(&nzb_id) {
        order.pace = None;
    }
    sync_pacing_active(&map);
}

/// Marks whether `nzb_id`'s direct unpack is waiting on an incoming volume or repair.
/// While waiting, the waited front and lookahead window volumes remain unthrottled while far-ahead
/// bulk volumes are still capped past `UNPACK_WAIT_LAG_CAP`.
pub fn set_unpack_waiting(nzb_id: i32, waiting: bool) {
    if !any() {
        return;
    }
    let mut map = lock(&ORDERS);
    let Some(pace) = map.get_mut(&nzb_id).and_then(|o| o.pace.as_mut()) else {
        return;
    };
    if pace.waiting && !waiting {
        let now = Instant::now();
        if pace.sample_bytes == 0 {
            pace.sample_start = now;
        }
        // Reset the disk-stall clock when resuming from a network wait so a long
        // network wait does not immediately trip `is_stalled()` on resume.
        if pace.last_progress.is_some() {
            pace.last_progress = Some(now);
        }
        // Drop any waiting-cap bulk debt before resuming at unpack throughput.
        pace.bucket_until = None;
    }
    pace.waiting = waiting;
    if waiting && pace.lag() <= wait_lag_cap() {
        pace.bucket_until = None;
    }
    sync_pacing_active(&map);
}

/// Records `bytes` written to unpacked output by direct unpack and updates its EWMA rate.
pub fn note_unpacked(nzb_id: i32, bytes: u64) {
    if !any() || bytes == 0 {
        return;
    }
    let now = Instant::now();
    let mut map = lock(&ORDERS);
    let Some(order) = map.get_mut(&nzb_id) else {
        return;
    };
    let Some(pace) = order.pace.as_mut() else {
        return;
    };
    pace.unpacked = pace.unpacked.saturating_add(bytes);
    if pace.lag() <= lag_soft() {
        pace.bucket_until = None;
    }
    pace.last_progress = Some(now);
    if pace.sample_bytes == 0 && pace.unpack_bps == 0.0 {
        pace.sample_start = now;
    }
    pace.sample_bytes = pace.sample_bytes.saturating_add(bytes);
    let threshold = if pace.unpack_bps == 0.0 {
        UNPACK_MIN_SAMPLE_BYTES
    } else {
        UNPACK_UPDATE_SAMPLE_BYTES
    };
    let elapsed = now.saturating_duration_since(pace.sample_start);
    if elapsed >= UNPACK_SAMPLE_WINDOW && pace.sample_bytes >= threshold {
        let rate = pace.sample_bytes as f64 / elapsed.as_secs_f64();
        pace.unpack_bps = if pace.unpack_bps == 0.0 {
            rate
        } else {
            0.65 * pace.unpack_bps + 0.35 * rate
        };
        pace.sample_bytes = 0;
        pace.sample_start = now;
    }
    order.sync_unpack_rank_from_bytes();
    sync_pacing_active(&map);
}

/// Counts pre-existing resumed persistent output without skewing the unpack rate EWMA.
pub fn note_adopted(nzb_id: i32, bytes: u64) {
    if !any() || bytes == 0 {
        return;
    }
    let mut map = lock(&ORDERS);
    let Some(order) = map.get_mut(&nzb_id) else {
        return;
    };
    if let Some(pace) = order.pace.as_mut() {
        pace.unpacked = pace.unpacked.saturating_add(bytes);
        if pace.lag() <= lag_soft() {
            pace.bucket_until = None;
        }
    }
    order.sync_unpack_rank_from_bytes();
    sync_pacing_active(&map);
}

/// Records packed archive bytes read by live unpack for `nzb_id`, keeping lag and rank
/// alignment accurate even on compressed archives where output size differs from packed size.
pub fn note_packed_read(nzb_id: i32, bytes: u64) {
    if !any() || bytes == 0 {
        return;
    }
    let now = Instant::now();
    let mut map = lock(&ORDERS);
    let Some(order) = map.get_mut(&nzb_id) else {
        return;
    };
    let Some(pace) = order.pace.as_mut() else {
        return;
    };
    pace.packed_read = pace.packed_read.saturating_add(bytes);
    pace.last_progress = Some(now);
    if pace.lag() <= lag_soft() {
        pace.bucket_until = None;
    }
    order.sync_unpack_rank_from_bytes();
    sync_pacing_active(&map);
}

/// Resets unpack progress (e.g. on fallback from persistent partial extraction to copy path).
pub fn reset_unpack_progress(nzb_id: i32) {
    if !any() {
        return;
    }
    let mut map = lock(&ORDERS);
    let Some(order) = map.get_mut(&nzb_id) else {
        return;
    };
    if let Some(pace) = order.pace.as_mut() {
        pace.packed_read = 0;
        pace.unpacked = 0;
        pace.last_progress = None;
        pace.unpack_bps = 0.0;
        pace.sample_bytes = 0;
        pace.sample_start = Instant::now();
        pace.bucket_until = None;
    }
    order.unpack_rank = None;
    order.authoritative_rank = None;
    order.sync_unpack_rank_from_bytes();
    sync_pacing_active(&map);
}

/// Records `bytes` written for archive file `filename` of `nzb_id`.
pub fn note_downloaded(nzb_id: i32, filename: &[u8], bytes: u64) {
    if !any() || bytes == 0 {
        return;
    }
    let mut map = lock(&ORDERS);
    let Some(order) = map.get_mut(&nzb_id) else {
        return;
    };
    if order.ranks.of(filename).is_some() {
        if let Some(pace) = order.pace.as_mut() {
            pace.downloaded = pace.downloaded.saturating_add(bytes);
        }
        sync_pacing_active(&map);
    }
}

/// True while `nzb_id` is actively throttling archive downloads behind direct unpack.
pub fn is_unpack_pacing(nzb_id: i32) -> bool {
    if !PACING_ACTIVE.load(Ordering::Acquire) {
        return false;
    }
    lock(&ORDERS)
        .get(&nzb_id)
        .and_then(|o| o.pace.as_ref())
        .is_some_and(UnpackPace::is_active)
}

/// The queue handed a connection to another download while `nzb_id` is paced to its direct
/// unpack: for `UNPACK_YIELD_HOLD` its articles in flight are not slept on, so their slots go
/// to the other download instead of idling at unpack speed. Without another download to
/// serve the queue stops calling this and pacing resumes.
pub fn note_unpack_yield(nzb_id: i32) {
    if !PACING_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    if let Some(pace) = lock(&ORDERS).get_mut(&nzb_id).and_then(|o| o.pace.as_mut()) {
        pace.yield_until = Some(Instant::now() + UNPACK_YIELD_HOLD);
        pace.bucket_until = None;
    }
}

/// Nothing else in the queue can use the connections: `nzb_id` is paced again at once
/// rather than when its yield hold lapses.
pub fn clear_unpack_yield(nzb_id: i32) {
    if !PACING_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    if let Some(pace) = lock(&ORDERS).get_mut(&nzb_id).and_then(|o| o.pace.as_mut()) {
        pace.yield_until = None;
    }
}

/// Whether `nzb_id` currently yields its connections to another download.
#[cfg_attr(not(test), allow(dead_code))]
pub fn is_unpack_yielding(nzb_id: i32) -> bool {
    if !PACING_ACTIVE.load(Ordering::Acquire) {
        return false;
    }
    lock(&ORDERS)
        .get(&nzb_id)
        .and_then(|o| o.pace.as_ref())
        .is_some_and(|p| p.is_active() && p.is_yielding())
}

/// Tests: `nzb_id` paced to an unpack running at `unpack_bps` with the download `lag` ahead.
#[cfg(test)]
pub fn test_force_paced(nzb_id: i32, unpack_bps: f64, lag: u64) {
    let mut map = lock(&ORDERS);
    let order = map.entry(nzb_id).or_default();
    let mut pace = UnpackPace::new(lag, order.has_holds);
    pace.unpack_bps = unpack_bps;
    pace.last_progress = Some(Instant::now());
    order.pace = Some(pace);
    ANY.store(true, Ordering::Release);
    sync_pacing_active(&map);
}

/// Tests: `UnpackPacing=no` (`true`) for the calling thread only.
#[cfg(test)]
pub fn test_set_pacing_off(off: bool) {
    TEST_PACING_OFF.with(|c| c.set(off));
}

/// What the status shows for a download paced to its direct unpack.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct UnpackPaceStatus {
    /// The rate its download is held to (bytes per second).
    pub rate_bps: f64,
    /// The queue gives its connections to another download meanwhile.
    pub yielding: bool,
}

/// `Some` while `nzb_id`'s download is paced to its direct unpack (not while unpack only
/// waits for network data): the RPC status and the WebUI show "paced to unpack (X MB/s)"
/// so a lower speed is not read as a slow downloader.
pub fn unpack_pace_status(nzb_id: i32) -> Option<UnpackPaceStatus> {
    if !PACING_ACTIVE.load(Ordering::Acquire) {
        return None;
    }
    let map = lock(&ORDERS);
    let pace = map.get(&nzb_id)?.pace.as_ref()?;
    if pace.waiting {
        return None;
    }
    Some(UnpackPaceStatus {
        rate_bps: pace.target_bps()?,
        yielding: pace.is_yielding(),
    })
}

/// Caps concurrent non-urgent ahead-of-unpack archive article dispatches when unpack pacing is
/// heavily engaged (disk stall, lag past `UNPACK_LAG_HARD`, or shared bucket debt backed up),
/// preventing 50–100 concurrent connections from bursting past `target_bps` at each wait quantum.
#[cfg_attr(not(test), allow(dead_code))]
pub fn unpack_pace_max_active(nzb_id: i32) -> Option<i32> {
    if !PACING_ACTIVE.load(Ordering::Acquire) {
        return None;
    }
    let map = lock(&ORDERS);
    let pace = map.get(&nzb_id)?.pace.as_ref()?;
    pace.max_active()
}

/// Returns how long an archive article read for `filename` should yield so direct unpack can
/// keep up in page cache without sharing disk bandwidth away from extraction.
pub fn unpack_pace_delay(nzb_id: i32, filename: &[u8], wire_bytes: usize) -> Duration {
    if wire_bytes == 0 || !PACING_ACTIVE.load(Ordering::Acquire) {
        return Duration::ZERO;
    }
    let base = basename(filename);
    let mut map = lock(&ORDERS);
    let Some(order) = map.get_mut(&nzb_id) else {
        return Duration::ZERO;
    };
    let (target_bps, waiting) = match order.pace.as_mut() {
        Some(pace) => {
            let bps = pace.target_bps();
            if bps.is_none() && (pace.waiting || pace.lag() <= lag_soft()) {
                pace.bucket_until = None;
            }
            // Another download has the connections: finish this one's articles in flight at
            // line rate so their slots free up, rather than sleeping in them.
            if bps.is_some() && pace.is_yielding() {
                pace.bucket_until = None;
                return Duration::ZERO;
            }
            let Some(bps) = bps else {
                return Duration::ZERO;
            };
            (bps, pace.waiting)
        }
        None => return Duration::ZERO,
    };
    let rank = order.ranks.of(base);
    let front = order.effective_front_rank(waiting).unwrap_or(0);
    if rank.is_none()
        || rank.is_some_and(|r| order.unpack_rank == Some(r) || (waiting && in_window(r, front)))
        || order
            .urgent
            .iter()
            .any(|u| basename(u.name()).eq_ignore_ascii_case(base))
    {
        return Duration::ZERO;
    }
    let Some(pace) = order.pace.as_mut() else {
        return Duration::ZERO;
    };
    let now = Instant::now();
    let cost = Duration::from_secs_f64(wire_bytes as f64 / target_bps);
    let start = pace.bucket_until.filter(|&t| t > now).unwrap_or(now);
    // Keep cumulative byte debt across concurrent connections instead of erasing overflow at
    // UNPACK_MAX_PACE_WAIT, while capping any single sleep for responsiveness.
    let bucket_deadline = (start + cost).min(now + UNPACK_MAX_BUCKET_DEBT);
    pace.bucket_until = Some(bucket_deadline);
    let wait = bucket_deadline.saturating_duration_since(now);
    if wait <= Duration::from_millis(5) {
        Duration::ZERO
    } else {
        wait.min(UNPACK_MAX_PACE_WAIT)
    }
}

/// Single-lock snapshot of live-order and unpack-pacing state for `QueueCoordinator`.
pub struct QueueOrderSnapshot {
    pub ranks: Arc<Ranks>,
    pub has_volume_sizes: bool,
    pub unpack_pace_cap: Option<i32>,
    pub unpack_rank: Option<usize>,
    pub lowest_queued_rank: Option<usize>,
    pub has_urgent: bool,
    pub is_unpack_pacing: bool,
    pub unpack_waiting: bool,
    /// Pacing holds some of this download's volumes back (paced, or waiting with bulk past
    /// the cap): the queue gives other downloads those connections first.
    pub pace_active: bool,
}

/// Reads `nzb_id`'s live extraction order and pacing state in a single `ORDERS` lock without
/// cloning its `urgent` vector.
pub fn queue_snapshot(nzb_id: i32) -> Option<QueueOrderSnapshot> {
    if !any() {
        return None;
    }
    let map = lock(&ORDERS);
    let order = map.get(&nzb_id)?;
    if order.ranks.is_empty() {
        return None;
    }
    let unpack_waiting = order.pace.as_ref().is_some_and(|p| p.waiting);
    let (is_unpack_pacing, unpack_pace_cap, pace_active) = if PACING_ACTIVE.load(Ordering::Acquire)
    {
        match order.pace.as_ref() {
            Some(pace) if pace.is_active() => (!pace.waiting, pace.max_active(), true),
            _ => (false, None, false),
        }
    } else {
        (false, None, false)
    };
    Some(QueueOrderSnapshot {
        ranks: order.ranks.clone(),
        has_volume_sizes: !order.volume_cum_sizes.is_empty(),
        unpack_pace_cap,
        unpack_rank: order.unpack_rank,
        lowest_queued_rank: order.lowest_queued_rank,
        has_urgent: !order.urgent.is_empty(),
        is_unpack_pacing,
        unpack_waiting,
        pace_active,
    })
}

/// Whether any download is extracted live in order.
pub fn any() -> bool {
    ANY.load(Ordering::Acquire)
}

/// The extraction order of download `nzb_id`.
pub fn ranks(nzb_id: i32) -> Option<Arc<Ranks>> {
    if !any() {
        return None;
    }
    lock(&ORDERS)
        .get(&nzb_id)
        .map(|o| o.ranks.clone())
        .filter(|r| !r.is_empty())
}

fn push_urgent(nzb_id: i32, u: Urgent) {
    let mut map = lock(&ORDERS);
    // Only for a download extracted live in order (an extraction ending may race this).
    let Some(order) = map.get_mut(&nzb_id) else {
        return;
    };
    if order.urgent.contains(&u) {
        return;
    }
    if order.urgent.len() >= MAX_URGENT {
        order.urgent.remove(0);
    }
    order.urgent.push(u);
}

/// The extraction of download `nzb_id` waits for byte `offset` of the file named `name`
/// (a header it must read first): its article is handed out before anything else.
pub fn urge(nzb_id: i32, name: &[u8], offset: u64) {
    push_urgent(
        nzb_id,
        Urgent::At {
            name: basename(name).to_vec(),
            offset,
        },
    );
}

/// The extraction of download `nzb_id` needs the whole file named `name` first (its headers
/// could not be found by offset).
pub fn urge_whole(nzb_id: i32, name: &[u8]) {
    push_urgent(
        nzb_id,
        Urgent::Whole {
            name: basename(name).to_vec(),
        },
    );
}

/// What the extraction of download `nzb_id` waits for.
pub fn urgent(nzb_id: i32) -> Vec<Urgent> {
    if !any() {
        return Vec::new();
    }
    lock(&ORDERS)
        .get(&nzb_id)
        .map(|o| o.urgent.clone())
        .unwrap_or_default()
}

/// `u` is handed out (or no longer needed).
pub fn done_urgent(nzb_id: i32, u: &Urgent) {
    if let Some(order) = lock(&ORDERS).get_mut(&nzb_id) {
        order.urgent.retain(|x| x != u);
    }
}

/// Counts a restart of article `article` of download `nzb_id`; false when it was restarted
/// [`MAX_RESTARTS`] times already (it is not restarted again).
#[cfg_attr(not(test), allow(dead_code))]
pub fn note_restart(nzb_id: i32, article: usize) -> bool {
    let mut map = lock(&ORDERS);
    let Some(order) = map.get_mut(&nzb_id) else {
        return false;
    };
    let n = order.restarts.entry(article).or_insert(0);
    if *n >= MAX_RESTARTS {
        return false;
    }
    *n += 1;
    true
}

/// Counts a universal straggler restart of `article` in download `nzb_id` (works for both live
/// and plain downloads) and records `slow_server` so retries prefer another server at that level.
pub fn note_straggler_restart(nzb_id: i32, article: usize, slow_server: Option<usize>) -> bool {
    let mut map = lock(&TAIL_HEDGES);
    let entry = map
        .entry(nzb_id)
        .or_default()
        .entry(article)
        .or_default();
    if entry.restarts >= MAX_RESTARTS {
        return false;
    }
    entry.restarts += 1;
    if let Some(srv) = slow_server.filter(|&s| s != usize::MAX) {
        if !entry.slow_servers.contains(&srv) {
            entry.slow_servers.push(srv);
        }
    }
    ANY_HEDGES.store(true, Ordering::Release);
    true
}

/// Servers previously recorded as slow/stalled for `(nzb_id, article)`.
pub fn hedged_skip_servers(nzb_id: i32, article: usize) -> Vec<usize> {
    if !ANY_HEDGES.load(Ordering::Acquire) {
        return Vec::new();
    }
    lock(&TAIL_HEDGES)
        .get(&nzb_id)
        .and_then(|articles| articles.get(&article))
        .map(|h| h.slow_servers.clone())
        .unwrap_or_default()
}

/// Whether `(nzb_id, article)` has been restarted as a straggler hedge at least once
/// (including hedges triggered from `AD_WAITING`, where `slow_servers` is empty).
#[cfg_attr(not(test), allow(dead_code))]
pub fn has_straggler_hedge(nzb_id: i32, article: usize) -> bool {
    if !ANY_HEDGES.load(Ordering::Acquire) {
        return false;
    }
    lock(&TAIL_HEDGES)
        .get(&nzb_id)
        .and_then(|articles| articles.get(&article))
        .is_some_and(|h| h.restarts > 0)
}

/// Pool priority tier for an article fetch in `download_pooled`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(any(unix, test)), allow(dead_code))]
pub enum FetchTier {
    /// Active direct-unpack front volume, explicit `urgent` file, or straggler-hedged retry.
    Urgent,
    /// Lookahead volumes within [`WINDOW`] ahead of the active direct-unpack front.
    Ahead,
    /// Everything else (volumes past [`WINDOW`], non-archive files, non-live downloads).
    Bulk,
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
fn fetch_tier_from_orders(nzb_id: i32, filename: &[u8]) -> FetchTier {
    if !any() {
        return FetchTier::Bulk;
    }
    let map = lock(&ORDERS);
    let Some(order) = map.get(&nzb_id) else {
        return FetchTier::Bulk;
    };
    let base = basename(filename);
    if order
        .urgent
        .iter()
        .any(|u| basename(u.name()).eq_ignore_ascii_case(base))
    {
        return FetchTier::Urgent;
    }
    if let Some(rank) = order.ranks.of(base) {
        let waiting = order.pace.as_ref().is_some_and(|p| p.waiting);
        let front = order.effective_front_rank(waiting);
        if front == Some(rank) {
            return FetchTier::Urgent;
        }
        if front.is_some_and(|f| in_window(rank, f)) {
            return FetchTier::Ahead;
        }
    }
    FetchTier::Bulk
}

/// Classifies the pool scheduling priority tier and returns any hedged slow servers for
/// `(nzb_id, filename, article)` in at most one `TAIL_HEDGES` lock (zero when no hedges
/// are active), never holding `TAIL_HEDGES` and `ORDERS` simultaneously.
#[cfg_attr(not(any(unix, test)), allow(dead_code))]
pub fn fetch_hint(nzb_id: i32, filename: &[u8], article: usize) -> (FetchTier, Vec<usize>) {
    let (hedged, slow_servers) = if ANY_HEDGES.load(Ordering::Acquire) {
        let map = lock(&TAIL_HEDGES);
        match map.get(&nzb_id).and_then(|articles| articles.get(&article)) {
            Some(h) => (h.restarts > 0, h.slow_servers.clone()),
            None => (false, Vec::new()),
        }
    } else {
        (false, Vec::new())
    };
    if hedged {
        return (FetchTier::Urgent, slow_servers);
    }
    (fetch_tier_from_orders(nzb_id, filename), slow_servers)
}

/// Classifies the pool scheduling priority tier for an article of `filename` in `nzb_id`.
#[cfg_attr(not(test), allow(dead_code))]
pub fn fetch_tier(nzb_id: i32, filename: &[u8], article: usize) -> FetchTier {
    if has_straggler_hedge(nzb_id, article) {
        return FetchTier::Urgent;
    }
    fetch_tier_from_orders(nzb_id, filename)
}

/// Clears straggler hedge state for a single completed or permanently failed article.
pub fn clear_article_hedge(nzb_id: i32, article: usize) {
    if !ANY_HEDGES.load(Ordering::Acquire) {
        return;
    }
    let mut map = lock(&TAIL_HEDGES);
    if let Some(articles) = map.get_mut(&nzb_id) {
        articles.remove(&article);
        if articles.is_empty() {
            map.remove(&nzb_id);
        }
    }
    ANY_HEDGES.store(!map.is_empty(), Ordering::Release);
}

/// Clears all straggler hedge state for download `nzb_id`.
pub fn clear_hedges(nzb_id: i32) {
    if !ANY_HEDGES.load(Ordering::Acquire) {
        return;
    }
    let mut map = lock(&TAIL_HEDGES);
    map.remove(&nzb_id);
    ANY_HEDGES.store(!map.is_empty(), Ordering::Release);
}

/// Whether the volume at `rank` is taken in extraction order, `lowest` being the lowest
/// unfinished volume's rank.
pub fn in_window(rank: usize, lowest: usize) -> bool {
    rank >= lowest && rank < lowest.saturating_add(WINDOW)
}

/// Milliseconds since the first call (a monotonic clock for article times).
pub fn now_ms() -> u64 {
    static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);
    EPOCH.elapsed().as_millis() as u64
}

static DURATIONS: Mutex<(Vec<u32>, usize)> = Mutex::new((Vec::new(), 0));
#[cfg(test)]
static DURATION_SAMPLES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// An article took `ms` from its request to its last byte.
pub fn note_duration(ms: u64) {
    let mut d = lock(&DURATIONS);
    let v = ms.min(u64::from(u32::MAX)) as u32;
    if d.0.len() < SAMPLES {
        d.0.push(v);
    } else {
        let at = d.1;
        d.0[at] = v;
    }
    d.1 = (d.1 + 1) % SAMPLES;
    #[cfg(test)]
    DURATION_SAMPLES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(test)]
pub fn duration_sample_count() -> u64 {
    DURATION_SAMPLES.load(std::sync::atomic::Ordering::Relaxed)
}

/// The median of the article times noted lately; `None` before there are enough.
pub fn median_ms() -> Option<u64> {
    let d = lock(&DURATIONS);
    if d.0.len() < MIN_SAMPLES {
        return None;
    }
    let mut v = d.0.clone();
    drop(d);
    let mid = v.len() / 2;
    let (_, m, _) = v.select_nth_unstable(mid);
    Some(u64::from(*m))
}

/// How long an article of the window may run before it is asked again elsewhere.
pub fn hedge_threshold(median_ms: u64) -> u64 {
    HEDGE_MIN_MS.max(median_ms.saturating_mul(HEDGE_FACTOR))
}

/// How long a tail article (no other queued files waiting behind it) may run before hedging.
pub fn tail_hedge_threshold(median_ms: u64) -> u64 {
    TAIL_HEDGE_MIN_MS.max(median_ms.saturating_mul(TAIL_HEDGE_FACTOR))
}

/// Extreme stall threshold for any running article regardless of position.
pub fn extreme_stall_threshold(median_ms: u64) -> u64 {
    EXTREME_STALL_MIN_MS.max(median_ms.saturating_mul(EXTREME_STALL_FACTOR))
}

/// The article of a file of `count` articles and `total` bytes that holds byte `offset`.
/// `known` are the (offset, size) of articles already decoded, by article index (`None`: not
/// yet). yEnc posts cut a file into parts of one size, so one known part places them all.
pub fn article_for(offset: u64, known: &[Option<(u64, u64)>], count: usize, total: u64) -> usize {
    if count == 0 {
        return 0;
    }
    let last = count - 1;
    if let Some(i) = known
        .iter()
        .position(|k| k.is_some_and(|(o, s)| s > 0 && o <= offset && offset < o + s))
    {
        return i;
    }
    // The first part's length is every part's but the last.
    if let Some((i, (o, s))) = known
        .iter()
        .enumerate()
        .find_map(|(i, k)| k.filter(|&(_, s)| s > 0).map(|k| (i, k)))
    {
        let part = if i < last {
            s
        } else {
            o.checked_div(i as u64).unwrap_or(s)
        };
        if part > 0 {
            return ((offset / part) as usize).min(last);
        }
    }
    if total == 0 {
        return last;
    }
    ((u128::from(offset) * count as u128 / u128::from(total)) as usize).min(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    static PACING_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn ranks_follow_the_extraction_order_by_name() {
        let id = -7_320_001;
        set_order(
            id,
            &[
                b"Movie.7z.001".to_vec(),
                b"Movie.7z.002".to_vec(),
                b"Movie.7z.003".to_vec(),
            ],
        );
        let r = ranks(id).unwrap();
        assert_eq!(r.of(b"/dl/movie.7Z.002"), Some(1));
        assert_eq!(r.of(b"Movie.7z.003"), Some(2));
        assert_eq!(r.of(b"Movie.par2"), None);
        assert!(any());
        clear(id);
        assert!(ranks(id).is_none());
    }

    #[test]
    fn the_window_runs_from_the_lowest_unfinished_volume() {
        assert!(in_window(4, 4));
        assert!(in_window(6, 4));
        assert!(!in_window(7, 4));
        assert!(
            !in_window(3, 4),
            "a volume below the lowest unfinished one is finished"
        );
    }

    #[test]
    fn urgent_offsets_are_kept_once_until_handed_out() {
        let id = -7_320_002;
        urge(id, b"Movie.7z.007", 1);
        assert!(urgent(id).is_empty(), "no order, nothing asked for");
        set_order(id, &[b"Movie.7z.001".to_vec(), b"Movie.7z.007".to_vec()]);
        urge(id, b"/dl/Movie.7z.007", 177_000_000);
        urge(id, b"Movie.7z.007", 177_000_000);
        urge_whole(id, b"Movie.7z.007");
        let u = urgent(id);
        assert_eq!(u.len(), 2);
        assert_eq!(
            u[0],
            Urgent::At {
                name: b"Movie.7z.007".to_vec(),
                offset: 177_000_000
            }
        );
        done_urgent(id, &u[0]);
        assert_eq!(
            urgent(id),
            vec![Urgent::Whole {
                name: b"Movie.7z.007".to_vec()
            }]
        );
        for i in 0..40 {
            urge(id, b"a.zip", i);
        }
        assert_eq!(urgent(id).len(), MAX_URGENT);
        clear(id);
        assert!(urgent(id).is_empty());
    }

    #[test]
    fn an_article_is_restarted_at_most_twice() {
        let id = -7_320_003;
        assert!(!note_restart(id, 1), "no order, no restart");
        set_order(id, &[b"a.part01.rar".to_vec()]);
        assert!(note_restart(id, 1));
        assert!(note_restart(id, 1));
        assert!(!note_restart(id, 1));
        assert!(note_restart(id, 2));
        clear(id);
    }

    #[test]
    fn the_threshold_follows_the_median_with_a_floor() {
        assert_eq!(hedge_threshold(300), HEDGE_MIN_MS);
        assert_eq!(hedge_threshold(1_300), 3_900);
        assert_eq!(hedge_threshold(4_000), 12_000);
    }

    #[test]
    fn the_median_needs_enough_samples() {
        // (process-wide: other tests may add samples; only the floor is checked)
        for _ in 0..MIN_SAMPLES {
            note_duration(1_000);
        }
        assert!(median_ms().is_some());
    }

    #[test]
    fn an_offset_is_placed_in_its_article() {
        let mb = 1_000_000u64;
        // Nothing decoded yet: by proportion.
        assert_eq!(article_for(0, &[None; 10], 10, 10 * mb), 0);
        assert_eq!(article_for(10 * mb - 1, &[None; 10], 10, 10 * mb), 9);
        assert_eq!(article_for(5 * mb, &[None; 10], 10, 10 * mb), 5);
        // One part decoded: every part has its size.
        let mut known = vec![None; 10];
        known[0] = Some((0, 700_000));
        assert_eq!(article_for(1_400_001, &known, 10, 9_500_000), 2);
        assert_eq!(article_for(9_400_000, &known, 10, 9_500_000), 9);
        // The article holding it is decoded: that one.
        known[3] = Some((2_100_000, 700_000));
        assert_eq!(article_for(2_100_000, &known, 10, 9_500_000), 3);
        // Only the last part known: the parts before it share its offset.
        let mut tail = vec![None; 10];
        tail[9] = Some((6_300_000, 200_000));
        assert_eq!(article_for(1_400_001, &tail, 10, 6_500_000), 2);
        assert_eq!(article_for(5, &[], 0, 0), 0);
    }

    #[test]
    fn unpack_pacing_ramps_exempts_and_releases() {
        let _guard = lock(&PACING_TEST_LOCK);
        let id = -7_320_101;
        set_order(id, &[b"Movie.part01.rar".to_vec(), b"Movie.part02.rar".to_vec()]);
        begin_unpack_pacing(id, 400 << 20);
        // Prime sample_bytes != 0, then backdate sample_start so a single call triggers EWMA.
        note_unpacked(id, 1);
        {
            let mut map = lock(&ORDERS);
            let pace = map.get_mut(&id).unwrap().pace.as_mut().unwrap();
            pace.sample_start = Instant::now() - Duration::from_secs(1);
        }
        // 48 MiB unpacked in 1s -> unpack_bps ~ 48 MiB/s.
        note_unpacked(id, 48 << 20);
        assert!(
            !is_unpack_pacing(id),
            "lag below soft threshold must not pace"
        );
        assert_eq!(
            unpack_pace_delay(id, b"/dl/Movie.part01.rar", 512 * 1024),
            Duration::ZERO
        );

        // Non-archive, unpack-rank, and urgent files never pace even above soft lag.
        note_downloaded(id, b"/dl/Movie.part01.rar", 1700 << 20);
        assert!(is_unpack_pacing(id));
        assert_eq!(
            unpack_pace_delay(id, b"/dl/Movie.vol01+02.par2", 8 << 20),
            Duration::ZERO
        );
        set_unpack_rank(id, Some(0));
        assert_eq!(
            unpack_pace_delay(id, b"/dl/Movie.part01.rar", 8 << 20),
            Duration::ZERO
        );
        // A volume ahead of unpack_rank IS paced (not exempted as download front).
        assert!(
            unpack_pace_delay(id, b"/dl/Movie.part02.rar", 8 << 20) > Duration::from_millis(50)
        );
        set_unpack_rank(id, None);
        urge(id, b"/dl/Movie.part02.rar", 0);
        assert_eq!(
            unpack_pace_delay(id, b"/dl/Movie.part02.rar", 8 << 20),
            Duration::ZERO
        );

        // Normal archive file paces proportionally once lag exceeds soft threshold.
        {
            let mut map = lock(&ORDERS);
            map.get_mut(&id).unwrap().pace.as_mut().unwrap().bucket_until = None;
        }
        let mid_delay = unpack_pace_delay(id, b"/dl/Movie.part01.rar", 8 << 20);
        assert!(mid_delay > Duration::from_millis(50), "got {mid_delay:?}");

        // Higher lag past HARD tightens target rate further.
        end_unpack_pacing(id);
        begin_unpack_pacing(id, 400 << 20);
        note_unpacked(id, 1);
        {
            let mut map = lock(&ORDERS);
            let pace = map.get_mut(&id).unwrap().pace.as_mut().unwrap();
            pace.sample_start = Instant::now() - Duration::from_secs(1);
        }
        note_unpacked(id, 48 << 20);
        note_downloaded(id, b"/dl/Movie.part01.rar", 3600 << 20);
        let hard_delay = unpack_pace_delay(id, b"/dl/Movie.part01.rar", 8 << 20);
        assert!(hard_delay > mid_delay, "hard={hard_delay:?} mid={mid_delay:?}");
        assert_eq!(unpack_pace_max_active(id), Some(UNPACK_HARD_MAX_ACTIVE));

        // Waiting keeps front + lookahead window unthrottled while bounding Bulk past
        // UNPACK_WAIT_LAG_CAP (here lag > UNPACK_LAG_HARD, so cap holds for Bulk).
        set_unpack_waiting(id, true);
        assert!(is_unpack_pacing(id));
        assert_eq!(unpack_pace_max_active(id), Some(UNPACK_HARD_MAX_ACTIVE));
        assert_eq!(
            unpack_pace_delay(id, b"/dl/Movie.part01.rar", 8 << 20),
            Duration::ZERO
        );
        set_unpack_waiting(id, false);
        assert!(is_unpack_pacing(id));

        // Adopted bytes reduce lag without altering unpack_bps.
        note_adopted(id, 3600 << 20);
        assert!(!is_unpack_pacing(id));
        assert_eq!(
            unpack_pace_delay(id, b"/dl/Movie.part01.rar", 8 << 20),
            Duration::ZERO
        );

        // Reset clears unpack progress & rate while keeping downloaded counter.
        note_downloaded(id, b"/dl/Movie.part01.rar", 3600 << 20);
        reset_unpack_progress(id);
        assert!(!is_unpack_pacing(id));
        {
            let map = lock(&ORDERS);
            let pace = map.get(&id).unwrap().pace.as_ref().unwrap();
            assert_eq!(pace.unpacked, 0);
            assert_eq!(pace.unpack_bps, 0.0);
            assert!(pace.downloaded >= 4000 << 20);
        }

        // Stale unpack progress (>2s) while lag > SOFT and !waiting means unpack is disk-stalled:
        // keep is_unpack_pacing=true (suppressing mass straggler hedges) and clamp to MIN_PACE_BPS.
        {
            let mut map = lock(&ORDERS);
            let pace = map.get_mut(&id).unwrap().pace.as_mut().unwrap();
            pace.unpack_bps = 48.0 * 1024.0 * 1024.0;
            pace.last_progress = Some(Instant::now() - Duration::from_secs(5));
            pace.bucket_until = None;
        }
        assert!(is_unpack_pacing(id));
        assert_eq!(unpack_pace_max_active(id), Some(UNPACK_STALL_MAX_ACTIVE));
        let stall_delay = unpack_pace_delay(id, b"/dl/Movie.part01.rar", 2 << 20);
        assert!(
            stall_delay >= Duration::from_millis(900),
            "stalled unpack should clamp to MIN_PACE_BPS (~1s per 2 MiB), got {stall_delay:?}"
        );
        // Waiting exits disk-stall mode and clears front/window delay; resuming refreshes stall clock.
        set_unpack_waiting(id, true);
        assert!(is_unpack_pacing(id));
        assert_eq!(unpack_pace_max_active(id), Some(UNPACK_HARD_MAX_ACTIVE));
        assert_eq!(
            unpack_pace_delay(id, b"/dl/Movie.part01.rar", 2 << 20),
            Duration::ZERO
        );
        set_unpack_waiting(id, false);
        assert!(is_unpack_pacing(id));
        assert_eq!(
            unpack_pace_max_active(id),
            Some(UNPACK_HARD_MAX_ACTIVE),
            "resuming from network wait should not stay in disk-stall mode"
        );

        clear(id);
        assert!(!is_unpack_pacing(id));
    }

    #[test]
    fn pace_scale_tapers_from_one_at_soft_to_half_at_hard_and_quarter_beyond() {
        assert!((pace_scale_for_lag(UNPACK_LAG_SOFT) - 1.0).abs() < 1e-9);
        let mid = UNPACK_LAG_SOFT + (UNPACK_LAG_HARD - UNPACK_LAG_SOFT) / 2;
        assert!((pace_scale_for_lag(mid) - 0.75).abs() < 1e-9);
        assert!((pace_scale_for_lag(UNPACK_LAG_HARD) - 0.50).abs() < 1e-9);
        assert!((pace_scale_for_lag(UNPACK_LAG_HARD + 1) - 0.25).abs() < 1e-9);
    }

    #[test]
    fn volume_sizes_track_unpack_rank_and_pace_lead_download_volume() {
        let _guard = lock(&PACING_TEST_LOCK);
        let id = -7_320_102;
        let vols: Vec<Vec<u8>> = (1..=5)
            .map(|i| format!("Show.part{i:02}.rar").into_bytes())
            .collect();
        set_order(id, &vols);
        let vol_sz = 100u64 << 20;
        set_volume_sizes(id, &[vol_sz; 5]);
        assert!(has_volume_sizes(id));
        begin_unpack_pacing(id, 0);
        assert_eq!(unpack_rank(id), Some(0));

        // Prime unpack EWMA and advance unpack into part02 (150 MiB unpacked).
        note_unpacked(id, 1);
        {
            let mut map = lock(&ORDERS);
            let pace = map.get_mut(&id).unwrap().pace.as_mut().unwrap();
            pace.sample_start = Instant::now() - Duration::from_secs(1);
        }
        note_unpacked(id, 150 << 20);
        assert_eq!(unpack_rank(id), Some(1));

        // Push download 2 GiB ahead (lead download is part05, rank 4).
        note_downloaded(id, b"Show.part05.rar", 2200 << 20);
        assert!(is_unpack_pacing(id));
        // Unpack's actual volume (part02, rank 1) is exempted; lead download (part05) is paced.
        assert_eq!(
            unpack_pace_delay(id, b"Show.part02.rar", 8 << 20),
            Duration::ZERO
        );
        assert!(unpack_pace_delay(id, b"Show.part05.rar", 8 << 20) > Duration::from_millis(50));

        // note_unpack_volume pins unpack_rank directly when livewrite waits on a volume.
        note_unpack_volume(id, b"/dl/Show.part03.rar");
        assert_eq!(unpack_rank(id), Some(2));
        assert_eq!(
            unpack_pace_delay(id, b"Show.part03.rar", 8 << 20),
            Duration::ZERO
        );
        clear(id);
    }

    #[test]
    fn bucket_debt_accumulates_across_concurrent_connections_without_leak() {
        let _guard = lock(&PACING_TEST_LOCK);
        let id = -7_320_103;
        set_order(id, &[b"Big.part01.rar".to_vec(), b"Big.part02.rar".to_vec()]);
        begin_unpack_pacing(id, UNPACK_LAG_HARD + (512 << 20));
        {
            let mut map = lock(&ORDERS);
            let pace = map.get_mut(&id).unwrap().pace.as_mut().unwrap();
            pace.unpack_bps = 32.0 * 1024.0 * 1024.0;
            pace.last_progress = Some(Instant::now());
        }
        // target_bps = 32 * 0.25 = 8 MiB/s -> 64 chunks of 512 KiB = 32 MiB = 4.0 s debt.
        let mut max_wait = Duration::ZERO;
        for _ in 0..64 {
            let w = unpack_pace_delay(id, b"Big.part02.rar", 512 * 1024);
            assert!(w <= UNPACK_MAX_PACE_WAIT, "single wait exceeded cap: {w:?}");
            max_wait = max_wait.max(w);
        }
        assert!(
            max_wait >= UNPACK_MAX_PACE_WAIT - Duration::from_millis(20),
            "expected wait to reach single-call cap, got {max_wait:?}"
        );
        let debt = {
            let map = lock(&ORDERS);
            let pace = map.get(&id).unwrap().pace.as_ref().unwrap();
            pace.bucket_until
                .unwrap()
                .saturating_duration_since(Instant::now())
        };
        assert!(
            debt > UNPACK_MAX_PACE_WAIT + Duration::from_secs(1),
            "cumulative bucket debt should exceed single-call cap (no 500ms leak), got {debt:?}"
        );
        assert!(debt <= UNPACK_MAX_BUCKET_DEBT);
        clear(id);
    }

    #[test]
    fn unpack_rank_is_monotonic_against_wire_size_drift_and_resets_on_new_order() {
        let _guard = lock(&PACING_TEST_LOCK);
        let id = -7_320_104;
        let vols: Vec<Vec<u8>> = (1..=10)
            .map(|i| format!("Drift.part{i:02}.rar").into_bytes())
            .collect();
        set_order(id, &vols);
        // Simulate ~3% yEnc wire-size bloat (103 MiB per volume vs 100 MiB decoded).
        set_volume_sizes(id, &[103u64 << 20; 10]);
        begin_unpack_pacing(id, 0);
        assert_eq!(unpack_rank(id), Some(0));

        // Direct unpack opens/waits on part06 (rank 5) while decoded output is 500 MiB.
        note_unpack_volume(id, b"/dl/Drift.part06.rar");
        assert_eq!(unpack_rank(id), Some(5));
        // 500 MiB / 103 MiB = idx 4, which must NOT pull unpack_rank backwards to 4.
        note_unpacked(id, 500 << 20);
        assert_eq!(unpack_rank(id), Some(5));
        // Advancing past 6 * 103 = 618 MiB advances unpack_rank monotonically to 6.
        note_unpacked(id, 120 << 20);
        assert_eq!(unpack_rank(id), Some(6));

        // A second archive set in the same NZB clears stale unpack_rank in set_order.
        set_order(id, &[b"Second.part01.rar".to_vec(), b"Second.part02.rar".to_vec()]);
        assert_eq!(unpack_rank(id), None);
        clear(id);
    }

    #[test]
    fn universal_straggler_hedge_records_slow_servers_and_thresholds() {
        assert_eq!(tail_hedge_threshold(100), TAIL_HEDGE_MIN_MS);
        assert_eq!(tail_hedge_threshold(2_000), 10_000);
        assert_eq!(extreme_stall_threshold(100), EXTREME_STALL_MIN_MS);
        assert_eq!(extreme_stall_threshold(2_000), 30_000);

        let nzb_id = -7_320_202;
        let art = 99_usize;
        clear_hedges(nzb_id);
        assert!(note_straggler_restart(nzb_id, art, Some(2)));
        assert_eq!(hedged_skip_servers(nzb_id, art), vec![2]);
        assert!(note_straggler_restart(nzb_id, art, Some(5)));
        assert_eq!(hedged_skip_servers(nzb_id, art), vec![2, 5]);
        assert!(!note_straggler_restart(nzb_id, art, Some(7)));

        clear_article_hedge(nzb_id, art);
        assert!(hedged_skip_servers(nzb_id, art).is_empty());
        assert!(note_straggler_restart(nzb_id, art, Some(1)));
        clear_hedges(nzb_id);
        assert!(hedged_skip_servers(nzb_id, art).is_empty());
    }

    #[test]
    fn fetch_tier_prioritizes_hedged_urgent_front_window_and_done_unpack() {
        let id = -7_320_301;
        let art = 42_usize;
        clear(id);

        // No live order registered yet: Bulk, except straggler-hedged retries become Urgent
        // even when slow_server is None (e.g. hedged from AD_WAITING).
        assert_eq!(fetch_tier(id, b"Show.part01.rar", art), FetchTier::Bulk);
        assert!(!has_straggler_hedge(id, art));
        assert!(note_straggler_restart(id, art, None));
        assert!(has_straggler_hedge(id, art));
        assert!(hedged_skip_servers(id, art).is_empty());
        assert_eq!(fetch_tier(id, b"Show.part01.rar", art), FetchTier::Urgent);
        clear_article_hedge(id, art);
        assert!(!has_straggler_hedge(id, art));
        assert_eq!(fetch_tier(id, b"Show.part01.rar", art), FetchTier::Bulk);

        // Live order registered with 6 volumes; before unpack_rank is pinned, front is rank 0.
        let vols: Vec<Vec<u8>> = (1..=6)
            .map(|i| format!("Show.part{i:02}.rar").into_bytes())
            .collect();
        set_order(id, &vols);
        assert_eq!(
            fetch_tier(id, b"/dl/SHOW.PART01.RAR", art),
            FetchTier::Urgent,
            "initial rank 0 must be Urgent before unpack_rank is pinned"
        );
        assert_eq!(fetch_tier(id, b"Show.part02.rar", art), FetchTier::Ahead);
        assert_eq!(fetch_tier(id, b"Show.part03.rar", art), FetchTier::Ahead);
        assert_eq!(
            fetch_tier(id, b"Show.part04.rar", art),
            FetchTier::Bulk,
            "volumes past WINDOW must stay Bulk"
        );
        assert_eq!(
            fetch_tier(id, b"Show.vol01+02.par2", art),
            FetchTier::Bulk,
            "non-archive files must stay Bulk"
        );

        // Explicit urgent files are Urgent regardless of rank or archive status.
        urge(id, b"/dl/Show.part06.rar", 1234);
        urge_whole(id, b"Show.nfo");
        assert_eq!(fetch_tier(id, b"show.part06.rar", art), FetchTier::Urgent);
        assert_eq!(fetch_tier(id, b"/dl/SHOW.NFO", art), FetchTier::Urgent);
        for u in urgent(id) {
            done_urgent(id, &u);
        }
        assert_eq!(fetch_tier(id, b"Show.part06.rar", art), FetchTier::Bulk);
        assert_eq!(fetch_tier(id, b"Show.nfo", art), FetchTier::Bulk);

        // Pinning unpack_rank to part03 (rank 2) shifts Urgent to rank 2 and Ahead to 3..=4.
        note_unpack_volume(id, b"/dl/Show.part03.rar");
        assert_eq!(fetch_tier(id, b"Show.part01.rar", art), FetchTier::Bulk);
        assert_eq!(fetch_tier(id, b"Show.part02.rar", art), FetchTier::Bulk);
        assert_eq!(fetch_tier(id, b"Show.part03.rar", art), FetchTier::Urgent);
        assert_eq!(fetch_tier(id, b"Show.part04.rar", art), FetchTier::Ahead);
        assert_eq!(fetch_tier(id, b"Show.part05.rar", art), FetchTier::Ahead);
        assert_eq!(fetch_tier(id, b"Show.part06.rar", art), FetchTier::Bulk);

        // A straggler hedge promotes only that specific article even on a Bulk volume.
        assert!(note_straggler_restart(id, 77, None));
        assert_eq!(fetch_tier(id, b"Show.part06.rar", 77), FetchTier::Urgent);
        assert_eq!(fetch_tier(id, b"Show.part06.rar", 78), FetchTier::Bulk);
        clear_article_hedge(id, 77);

        // Once pace.unpacked reaches total volume_cum_sizes (unpack_rank == None),
        // do not fall back to rank 0; all ranked volumes return Bulk.
        set_volume_sizes(id, &[100 << 20; 6]);
        begin_unpack_pacing(id, 0);
        note_unpacked(id, 600 << 20);
        assert_eq!(unpack_rank(id), None);
        assert_eq!(fetch_tier(id, b"Show.part01.rar", art), FetchTier::Bulk);
        assert_eq!(fetch_tier(id, b"Show.part02.rar", art), FetchTier::Bulk);
        assert_eq!(fetch_tier(id, b"Show.part06.rar", art), FetchTier::Bulk);

        clear(id);
        assert_eq!(fetch_tier(id, b"Show.part01.rar", art), FetchTier::Bulk);
    }

    #[test]
    fn pacing_active_tracks_lag_and_catches_zero_bps_time_stall() {
        let _guard = lock(&PACING_TEST_LOCK);
        let id = -7_320_401;
        clear(id);
        assert!(!PACING_ACTIVE.load(Ordering::Acquire));

        set_order(id, &[b"Stall.part01.rar".to_vec(), b"Stall.part02.rar".to_vec()]);
        begin_unpack_pacing(id, 0);
        assert!(!PACING_ACTIVE.load(Ordering::Acquire));

        // Push lag above UNPACK_LAG_SOFT while unpack_bps is still 0.0:
        // PACING_ACTIVE must flip true immediately even before is_stalled() becomes true,
        // so elapsed time flipping is_stalled() is never missed by the atomic fast path.
        note_downloaded(id, b"Stall.part02.rar", UNPACK_LAG_SOFT + (64 << 20));
        assert!(PACING_ACTIVE.load(Ordering::Acquire));
        assert!(!is_unpack_pacing(id), "not stalled yet and unpack_bps == 0");

        // Advance stall clock past UNPACK_STALE_PROGRESS without calling any setter.
        {
            let mut map = lock(&ORDERS);
            let pace = map.get_mut(&id).unwrap().pace.as_mut().unwrap();
            assert_eq!(pace.unpack_bps, 0.0);
            pace.sample_start = Instant::now() - UNPACK_STALE_PROGRESS - Duration::from_secs(1);
        }
        assert!(is_unpack_pacing(id), "time-based stall must activate pacing");
        assert_eq!(unpack_pace_max_active(id), Some(UNPACK_STALL_MAX_ACTIVE));
        let delay = unpack_pace_delay(id, b"Stall.part02.rar", 2 << 20);
        assert!(delay >= Duration::from_millis(900), "got {delay:?}");

        let snap = queue_snapshot(id).expect("snapshot");
        assert!(snap.is_unpack_pacing);
        assert_eq!(snap.unpack_pace_cap, Some(UNPACK_STALL_MAX_ACTIVE));
        assert!(!snap.has_urgent);

        // Waiting clears PACING_ACTIVE immediately; resuming restores it.
        set_unpack_waiting(id, true);
        assert!(!PACING_ACTIVE.load(Ordering::Acquire));
        assert!(!is_unpack_pacing(id));
        assert_eq!(unpack_pace_max_active(id), None);
        set_unpack_waiting(id, false);
        assert!(PACING_ACTIVE.load(Ordering::Acquire));

        // Reducing lag below SOFT via note_adopted clears PACING_ACTIVE and stale bucket_until.
        note_adopted(id, 128 << 20);
        assert!(!PACING_ACTIVE.load(Ordering::Acquire));
        assert!(!is_unpack_pacing(id));

        // reset_unpack_progress brings lag back above SOFT -> PACING_ACTIVE becomes true again.
        reset_unpack_progress(id);
        assert!(PACING_ACTIVE.load(Ordering::Acquire));

        // end_unpack_pacing clears PACING_ACTIVE.
        end_unpack_pacing(id);
        assert!(!PACING_ACTIVE.load(Ordering::Acquire));

        // begin_unpack_pacing with initial lag > SOFT sets PACING_ACTIVE, and clear resets it.
        begin_unpack_pacing(id, UNPACK_LAG_SOFT + 1);
        assert!(PACING_ACTIVE.load(Ordering::Acquire));
        clear(id);
        assert!(!PACING_ACTIVE.load(Ordering::Acquire));
    }

    #[test]
    fn ranks_of_handles_stack_buffer_and_heap_fallback() {
        let exact_256 = format!("{}.PART01.RAR", "A".repeat(256 - 11));
        assert_eq!(exact_256.len(), 256);
        let over_256 = format!("{}.PART02.RAR", "B".repeat(290));
        assert!(over_256.len() > 256);

        let id = -7_320_402;
        set_order(
            id,
            &[
                b"Short.part00.rar".to_vec(),
                exact_256.as_bytes().to_vec(),
                over_256.as_bytes().to_vec(),
            ],
        );
        let r = ranks(id).unwrap();
        assert_eq!(r.of(b""), None);
        assert_eq!(r.of(b"/dl/SHORT.PART00.RAR"), Some(0));
        let exact_256_path = format!("/dl/dir/{}", exact_256.to_ascii_lowercase());
        assert_eq!(r.of(exact_256_path.as_bytes()), Some(1));
        let over_256_path = format!("/dl/dir/{}", over_256.to_ascii_lowercase());
        assert_eq!(r.of(over_256_path.as_bytes()), Some(2));
        assert_eq!(r.of(b"/dl/missing.rar"), None);
        clear(id);
    }

    #[test]
    fn any_hedges_and_fetch_hint_track_hedges_and_tiers() {
        let id = -7_320_403;
        let art = 555_usize;
        clear(id);

        assert_eq!(fetch_hint(id, b"Show.part04.rar", art), (FetchTier::Bulk, Vec::new()));

        set_order(
            id,
            &[
                b"Show.part01.rar".to_vec(),
                b"Show.part02.rar".to_vec(),
                b"Show.part03.rar".to_vec(),
                b"Show.part04.rar".to_vec(),
            ],
        );
        assert_eq!(fetch_hint(id, b"/dl/show.part01.rar", art), (FetchTier::Urgent, Vec::new()));
        assert_eq!(fetch_hint(id, b"Show.part02.rar", art), (FetchTier::Ahead, Vec::new()));
        assert_eq!(fetch_hint(id, b"Show.part04.rar", art), (FetchTier::Bulk, Vec::new()));

        // Recording a straggler hedge flips ANY_HEDGES and promotes Bulk -> Urgent with slow servers.
        assert!(note_straggler_restart(id, art, Some(3)));
        assert!(ANY_HEDGES.load(Ordering::Acquire));
        assert_eq!(fetch_hint(id, b"Show.part04.rar", art), (FetchTier::Urgent, vec![3]));
        assert!(note_straggler_restart(id, art, Some(7)));
        assert_eq!(fetch_hint(id, b"Show.part04.rar", art), (FetchTier::Urgent, vec![3, 7]));

        // Hedge with slow_server = None (AD_WAITING) still promotes to Urgent with empty skip list.
        assert!(note_straggler_restart(id, art + 1, None));
        assert_eq!(fetch_hint(id, b"Show.part04.rar", art + 1), (FetchTier::Urgent, Vec::new()));

        // Clearing single article hedge keeps ANY_HEDGES true while art+1 remains.
        clear_article_hedge(id, art);
        assert_eq!(fetch_hint(id, b"Show.part04.rar", art), (FetchTier::Bulk, Vec::new()));
        assert!(ANY_HEDGES.load(Ordering::Acquire));

        // Clearing remaining hedges keeps ANY_HEDGES synchronized with TAIL_HEDGES emptiness.
        clear_hedges(id);
        assert_eq!(fetch_hint(id, b"Show.part04.rar", art + 1), (FetchTier::Bulk, Vec::new()));
        {
            let map = lock(&TAIL_HEDGES);
            assert!(!map.contains_key(&id));
            assert_eq!(ANY_HEDGES.load(Ordering::Acquire), !map.is_empty());
        }

        // clear() also removes TAIL_HEDGES and updates ANY_HEDGES.
        assert!(note_straggler_restart(id, art, Some(2)));
        assert!(ANY_HEDGES.load(Ordering::Acquire));
        clear(id);
        {
            let map = lock(&TAIL_HEDGES);
            assert!(!map.contains_key(&id));
            assert_eq!(ANY_HEDGES.load(Ordering::Acquire), !map.is_empty());
        }
    }

    #[test]
    fn waiting_caps_bulk_past_wait_lag_cap_while_exempting_window_and_unblock_hedging() {
        let _guard = lock(&PACING_TEST_LOCK);
        let id = -7_320_501;
        clear(id);
        let vols: Vec<Vec<u8>> = (1..=6)
            .map(|i| format!("Show.part{i:02}.rar").into_bytes())
            .collect();
        set_order(id, &vols);
        note_unpack_volume(id, b"Show.part01.rar");
        begin_unpack_pacing(id, UNPACK_LAG_SOFT + (64 << 20));

        // 1. Lag below UNPACK_WAIT_LAG_CAP while waiting leaves PACING_ACTIVE off.
        set_unpack_waiting(id, true);
        assert!(!PACING_ACTIVE.load(Ordering::Acquire));
        assert!(!is_unpack_pacing(id));
        let under_cap = queue_snapshot(id).expect("snapshot under cap");
        assert!(under_cap.unpack_waiting);
        assert!(!under_cap.is_unpack_pacing);
        assert_eq!(under_cap.unpack_pace_cap, None);
        assert_eq!(
            unpack_pace_delay(id, b"Show.part05.rar", 8 << 20),
            Duration::ZERO
        );

        // 2. Pushing lag past UNPACK_WAIT_LAG_CAP while waiting activates PACING_ACTIVE and caps
        //    Bulk volumes (part04+) while keeping front (part01) and WINDOW (part02..03) unthrottled
        //    and leaving QueueOrderSnapshot::is_unpack_pacing=false so window straggler hedging stays on.
        note_downloaded(id, b"Show.part05.rar", 1024 << 20);
        assert!(PACING_ACTIVE.load(Ordering::Acquire));
        assert!(is_unpack_pacing(id));
        let over_cap = queue_snapshot(id).expect("snapshot over cap");
        assert!(over_cap.unpack_waiting);
        assert!(!over_cap.is_unpack_pacing);
        assert_eq!(over_cap.unpack_pace_cap, Some(UNPACK_HARD_MAX_ACTIVE));

        assert_eq!(unpack_pace_delay(id, b"Show.part01.rar", 8 << 20), Duration::ZERO);
        assert_eq!(unpack_pace_delay(id, b"Show.part02.rar", 8 << 20), Duration::ZERO);
        assert_eq!(unpack_pace_delay(id, b"Show.part03.rar", 8 << 20), Duration::ZERO);
        assert!(
            unpack_pace_delay(id, b"Show.part04.rar", 8 << 20) > Duration::from_millis(50),
            "Bulk volume past WINDOW must yield during wait overflow"
        );

        // Exiting wait clears waiting-cap debt cleanly and restores normal pacing state.
        set_unpack_waiting(id, false);
        let resumed = queue_snapshot(id).expect("snapshot resumed");
        assert!(!resumed.unpack_waiting);
        {
            let map = lock(&ORDERS);
            assert!(map.get(&id).unwrap().pace.as_ref().unwrap().bucket_until.is_none());
        }
        clear(id);
    }

    #[test]
    fn holds_disable_pacing_while_lowest_queued_and_packed_read_prevent_false_throttle() {
        let _guard = lock(&PACING_TEST_LOCK);
        let id = -7_320_601;
        clear(id);
        let vols: Vec<Vec<u8>> = (1..=8)
            .map(|i| format!("Set.7z.{i:03}").into_bytes())
            .collect();
        set_order(id, &vols);
        set_volume_sizes(id, &[100 << 20; 8]);
        begin_unpack_pacing(id, 0);

        // Jumping to the tail volume for central-directory probe and returning to volume 0
        // updates both authoritative_rank and unpack_rank cleanly.
        note_unpack_volume(id, b"Set.7z.008");
        assert_eq!(unpack_rank(id), Some(7));
        note_unpack_volume(id, b"Set.7z.001");
        assert_eq!(unpack_rank(id), Some(0));

        // On compressed archives, unpacked output growing past multiple volume sizes does not
        // pull unpack_rank or lag ahead when packed_read reports actual compressed volume reads.
        note_packed_read(id, 40 << 20);
        note_unpacked(id, 350 << 20);
        assert_eq!(unpack_rank(id), Some(0));
        note_downloaded(id, b"Set.7z.005", UNPACK_WAIT_LAG_CAP + (128 << 20));

        // Waiting with lowest_queued_rank=4 exempts ranks 4..7 instead of keeping window at 0..3.
        set_unpack_waiting(id, true);
        set_lowest_queued_rank(id, Some(4));
        assert!(is_unpack_pacing(id));
        assert_eq!(fetch_tier(id, b"Set.7z.005", 1), FetchTier::Urgent);
        assert_eq!(fetch_tier(id, b"Set.7z.006", 1), FetchTier::Ahead);
        assert_eq!(
            unpack_pace_delay(id, b"Set.7z.005", 8 << 20),
            Duration::ZERO
        );

        // Any held volume disables unpack pacing altogether so remaining volumes & PAR2 fetch at full speed.
        set_unpack_has_holds(id, true);
        assert!(!PACING_ACTIVE.load(Ordering::Acquire));
        assert!(!is_unpack_pacing(id));
        assert_eq!(unpack_pace_max_active(id), None);
        assert_eq!(queue_snapshot(id).unwrap().unpack_pace_cap, None);
        assert_eq!(
            unpack_pace_delay(id, b"Set.7z.008", 8 << 20),
            Duration::ZERO
        );

        // Releasing holds restores pacing if waiting lag still exceeds cap.
        set_unpack_has_holds(id, false);
        assert!(PACING_ACTIVE.load(Ordering::Acquire));
        clear(id);
    }

    /// Sets up `id` paced to an unpack running at ~48 MiB/s with the download 1.7 GB ahead.
    fn paced_download(id: i32) {
        set_order(id, &[b"Q.part01.rar".to_vec(), b"Q.part02.rar".to_vec()]);
        begin_unpack_pacing(id, 0);
        note_unpacked(id, 1);
        {
            let mut map = lock(&ORDERS);
            let pace = map.get_mut(&id).unwrap().pace.as_mut().unwrap();
            pace.sample_start = Instant::now() - Duration::from_secs(1);
        }
        note_unpacked(id, 48 << 20);
        note_downloaded(id, b"/dl/Q.part01.rar", (48 << 20) + (1700 << 20));
        set_unpack_rank(id, Some(0));
    }

    #[test]
    fn single_paced_download_still_sleeps_and_reports_its_rate() {
        let _guard = lock(&PACING_TEST_LOCK);
        let id = -7_320_201;
        paced_download(id);
        assert!(is_unpack_pacing(id));
        // Nothing else in the queue: the volume ahead of unpack is slept on as before.
        assert!(unpack_pace_delay(id, b"/dl/Q.part02.rar", 8 << 20) > Duration::from_millis(50));
        let st = unpack_pace_status(id).expect("paced download reports its status");
        assert!(!st.yielding);
        // ~48 MiB/s scaled for the lead (between half and all of it).
        assert!(
            st.rate_bps > 20.0 * 1048576.0 && st.rate_bps <= 49.0 * 1048576.0,
            "rate {}",
            st.rate_bps
        );
        clear(id);
        assert_eq!(unpack_pace_status(id), None);
    }

    #[test]
    fn yielding_download_frees_its_slots_instead_of_sleeping() {
        let _guard = lock(&PACING_TEST_LOCK);
        let id = -7_320_202;
        paced_download(id);
        note_unpack_yield(id);
        assert!(is_unpack_yielding(id));
        assert_eq!(
            unpack_pace_delay(id, b"/dl/Q.part02.rar", 8 << 20),
            Duration::ZERO,
            "another download has the connections: no sleep while holding a slot"
        );
        assert!(unpack_pace_status(id).is_some_and(|s| s.yielding));
        // The hold runs out when the queue stops passing it over: pacing resumes.
        {
            let mut map = lock(&ORDERS);
            let pace = map.get_mut(&id).unwrap().pace.as_mut().unwrap();
            pace.yield_until = Some(Instant::now() - Duration::from_millis(1));
        }
        assert!(!is_unpack_yielding(id));
        assert!(unpack_pace_delay(id, b"/dl/Q.part02.rar", 8 << 20) > Duration::from_millis(50));
        clear(id);
    }

    #[test]
    fn unpack_pacing_off_never_paces() {
        let _guard = lock(&PACING_TEST_LOCK);
        let id = -7_320_203;
        paced_download(id);
        TEST_PACING_OFF.with(|c| c.set(true));
        let off = (
            is_unpack_pacing(id),
            unpack_pace_delay(id, b"/dl/Q.part02.rar", 8 << 20),
            unpack_pace_max_active(id),
            unpack_pace_status(id),
            queue_snapshot(id).map(|s| (s.pace_active, s.unpack_pace_cap)),
        );
        TEST_PACING_OFF.with(|c| c.set(false));
        assert_eq!(off, (false, Duration::ZERO, None, None, Some((false, None))));
        assert!(is_unpack_pacing(id), "back on: paced again");
        clear(id);
    }

    #[test]
    fn unpack_pacing_lag_option_is_clamped_megabytes() {
        assert_eq!(pacing_lag_bytes(1536), UNPACK_LAG_SOFT);
        assert_eq!(pacing_lag_bytes(0), 256 << 20);
        assert_eq!(pacing_lag_bytes(-5), 256 << 20);
        assert_eq!(pacing_lag_bytes(i64::MAX), (1u64 << 20) << 20);
        assert_eq!(pacing_lag_bytes(8192), 8192 << 20);
    }
}
