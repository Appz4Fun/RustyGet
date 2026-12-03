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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

/// Volumes past the lowest unfinished one that are taken in extraction order before the rest.
pub const WINDOW: usize = 3;
/// An article of the window is restarted after running at least this long ...
pub const HEDGE_MIN_MS: u64 = 3_000;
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
        self.0
            .get(&basename(filename).to_ascii_lowercase())
            .copied()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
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

const UNPACK_LAG_SOFT: u64 = 1536 << 20;
const UNPACK_LAG_HARD: u64 = 3072 << 20;
const UNPACK_STALE_PROGRESS: Duration = Duration::from_secs(2);
const UNPACK_MIN_SAMPLE_BYTES: u64 = 32 << 20;
const UNPACK_UPDATE_SAMPLE_BYTES: u64 = 8 << 20;
const UNPACK_SAMPLE_WINDOW: Duration = Duration::from_millis(500);
const UNPACK_MIN_PACE_BPS: f64 = 2.0 * 1024.0 * 1024.0;
const UNPACK_MAX_PACE_WAIT: Duration = Duration::from_millis(500);

struct UnpackPace {
    downloaded: u64,
    unpacked: u64,
    waiting: bool,
    last_progress: Option<Instant>,
    unpack_bps: f64,
    sample_bytes: u64,
    sample_start: Instant,
    bucket_until: Option<Instant>,
}

impl UnpackPace {
    fn new(initial_downloaded: u64) -> Self {
        Self {
            downloaded: initial_downloaded,
            unpacked: 0,
            waiting: false,
            last_progress: None,
            unpack_bps: 0.0,
            sample_bytes: 0,
            sample_start: Instant::now(),
            bucket_until: None,
        }
    }

    fn is_active(&self) -> bool {
        !self.waiting
            && self.unpack_bps > 0.0
            && self
                .last_progress
                .is_some_and(|t| t.elapsed() <= UNPACK_STALE_PROGRESS)
            && self.downloaded.saturating_sub(self.unpacked) > UNPACK_LAG_SOFT
    }
}

#[derive(Default)]
struct Order {
    ranks: Arc<Ranks>,
    front_rank: Option<usize>,
    urgent: Vec<Urgent>,
    /// Restarts so far, by article (retained for legacy `note_restart` callers/tests).
    #[cfg_attr(not(test), allow(dead_code))]
    restarts: HashMap<usize, u32>,
    pace: Option<UnpackPace>,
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
    map.entry(nzb_id).or_default().ranks = Arc::new(ranks);
    ANY.store(true, Ordering::Release);
}

/// Updates the lowest unfinished extraction volume rank for `nzb_id` (exempt from unpack pacing).
pub fn set_front_rank(nzb_id: i32, front_rank: Option<usize>) {
    if !any() {
        return;
    }
    if let Some(order) = lock(&ORDERS).get_mut(&nzb_id) {
        order.front_rank = front_rank;
    }
}

/// Download `nzb_id` is no longer extracted live (done, declined, finished or deleted).
pub fn clear(nzb_id: i32) {
    let mut map = lock(&ORDERS);
    map.remove(&nzb_id);
    ANY.store(!map.is_empty(), Ordering::Release);
    drop(map);
    lock(&TAIL_HEDGES).remove(&nzb_id);
}

/// Starts tracking direct-unpack throughput and download lead for `nzb_id`.
pub fn begin_unpack_pacing(nzb_id: i32, initial_downloaded: u64) {
    let mut map = lock(&ORDERS);
    map.entry(nzb_id).or_default().pace = Some(UnpackPace::new(initial_downloaded));
    ANY.store(true, Ordering::Release);
}

/// Stops direct-unpack download pacing for `nzb_id`.
pub fn end_unpack_pacing(nzb_id: i32) {
    let mut map = lock(&ORDERS);
    if let Some(order) = map.get_mut(&nzb_id) {
        order.pace = None;
    }
}

/// Marks whether `nzb_id`'s direct unpack is waiting on an incoming volume or repair.
/// While waiting, any download throttle clears immediately so the waited volume arrives fast.
pub fn set_unpack_waiting(nzb_id: i32, waiting: bool) {
    if !any() {
        return;
    }
    let mut map = lock(&ORDERS);
    let Some(pace) = map.get_mut(&nzb_id).and_then(|o| o.pace.as_mut()) else {
        return;
    };
    if pace.waiting && !waiting && pace.sample_bytes == 0 {
        pace.sample_start = Instant::now();
    }
    pace.waiting = waiting;
    if waiting {
        pace.bucket_until = None;
    }
}

/// Records `bytes` written to unpacked output by direct unpack and updates its EWMA rate.
pub fn note_unpacked(nzb_id: i32, bytes: u64) {
    if !any() || bytes == 0 {
        return;
    }
    let now = Instant::now();
    let mut map = lock(&ORDERS);
    let Some(pace) = map.get_mut(&nzb_id).and_then(|o| o.pace.as_mut()) else {
        return;
    };
    pace.unpacked = pace.unpacked.saturating_add(bytes);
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
}

/// Counts pre-existing resumed persistent output without skewing the unpack rate EWMA.
pub fn note_adopted(nzb_id: i32, bytes: u64) {
    if !any() || bytes == 0 {
        return;
    }
    let mut map = lock(&ORDERS);
    if let Some(pace) = map.get_mut(&nzb_id).and_then(|o| o.pace.as_mut()) {
        pace.unpacked = pace.unpacked.saturating_add(bytes);
    }
}

/// Resets unpack progress (e.g. on fallback from persistent partial extraction to copy path).
pub fn reset_unpack_progress(nzb_id: i32) {
    if !any() {
        return;
    }
    let mut map = lock(&ORDERS);
    if let Some(pace) = map.get_mut(&nzb_id).and_then(|o| o.pace.as_mut()) {
        pace.unpacked = 0;
        pace.last_progress = None;
        pace.unpack_bps = 0.0;
        pace.sample_bytes = 0;
        pace.sample_start = Instant::now();
        pace.bucket_until = None;
    }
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
    }
}

/// True while `nzb_id` is actively throttling archive downloads behind direct unpack.
pub fn is_unpack_pacing(nzb_id: i32) -> bool {
    if !any() {
        return false;
    }
    lock(&ORDERS)
        .get(&nzb_id)
        .and_then(|o| o.pace.as_ref())
        .is_some_and(UnpackPace::is_active)
}

/// Returns how long an archive article read for `filename` should yield so direct unpack can
/// keep up in page cache without sharing disk bandwidth away from extraction.
pub fn unpack_pace_delay(nzb_id: i32, filename: &[u8], wire_bytes: usize) -> Duration {
    if !any() || wire_bytes == 0 {
        return Duration::ZERO;
    }
    let base = basename(filename);
    let mut map = lock(&ORDERS);
    let Some(order) = map.get_mut(&nzb_id) else {
        return Duration::ZERO;
    };
    let rank = order.ranks.of(base);
    if rank.is_none()
        || rank.is_some_and(|r| order.front_rank == Some(r))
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
    if pace.waiting
        || pace.unpack_bps <= 0.0
        || pace
            .last_progress
            .is_none_or(|t| t.elapsed() > UNPACK_STALE_PROGRESS)
    {
        return Duration::ZERO;
    }
    let lag = pace.downloaded.saturating_sub(pace.unpacked);
    if lag <= UNPACK_LAG_SOFT {
        pace.bucket_until = None;
        return Duration::ZERO;
    }
    let frac = ((lag - UNPACK_LAG_SOFT) as f64 / (UNPACK_LAG_HARD - UNPACK_LAG_SOFT) as f64)
        .clamp(0.0, 1.0);
    let scale = 1.15 - 0.20 * frac;
    let target_bps = (pace.unpack_bps * scale).max(UNPACK_MIN_PACE_BPS);
    let now = Instant::now();
    let cost = Duration::from_secs_f64(wire_bytes as f64 / target_bps);
    let start = pace.bucket_until.filter(|&t| t > now).unwrap_or(now);
    let deadline = (start + cost).min(now + UNPACK_MAX_PACE_WAIT);
    pace.bucket_until = Some(deadline);
    deadline.saturating_duration_since(now + Duration::from_millis(5))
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
    true
}

/// Servers previously recorded as slow/stalled for `(nzb_id, article)`.
pub fn hedged_skip_servers(nzb_id: i32, article: usize) -> Vec<usize> {
    lock(&TAIL_HEDGES)
        .get(&nzb_id)
        .and_then(|articles| articles.get(&article))
        .map(|h| h.slow_servers.clone())
        .unwrap_or_default()
}

/// Clears straggler hedge state for a single completed or permanently failed article.
pub fn clear_article_hedge(nzb_id: i32, article: usize) {
    let mut map = lock(&TAIL_HEDGES);
    if let Some(articles) = map.get_mut(&nzb_id) {
        articles.remove(&article);
        if articles.is_empty() {
            map.remove(&nzb_id);
        }
    }
}

/// Clears all straggler hedge state for download `nzb_id`.
pub fn clear_hedges(nzb_id: i32) {
    lock(&TAIL_HEDGES).remove(&nzb_id);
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

        // Non-archive, front-rank, and urgent files never pace even above soft lag.
        note_downloaded(id, b"/dl/Movie.part01.rar", 1700 << 20);
        assert!(is_unpack_pacing(id));
        assert_eq!(
            unpack_pace_delay(id, b"/dl/Movie.vol01+02.par2", 8 << 20),
            Duration::ZERO
        );
        set_front_rank(id, Some(0));
        assert_eq!(
            unpack_pace_delay(id, b"/dl/Movie.part01.rar", 8 << 20),
            Duration::ZERO
        );
        set_front_rank(id, None);
        urge(id, b"/dl/Movie.part02.rar", 0);
        assert_eq!(
            unpack_pace_delay(id, b"/dl/Movie.part02.rar", 8 << 20),
            Duration::ZERO
        );

        // Normal archive file paces proportionally once lag exceeds soft threshold.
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

        // Waiting releases throttle immediately.
        set_unpack_waiting(id, true);
        assert!(!is_unpack_pacing(id));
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

        // Stale unpack progress releases throttle.
        {
            let mut map = lock(&ORDERS);
            let pace = map.get_mut(&id).unwrap().pace.as_mut().unwrap();
            pace.unpack_bps = 48.0 * 1024.0 * 1024.0;
            pace.last_progress = Some(Instant::now() - Duration::from_secs(5));
        }
        assert!(!is_unpack_pacing(id));
        assert_eq!(
            unpack_pace_delay(id, b"/dl/Movie.part01.rar", 8 << 20),
            Duration::ZERO
        );

        clear(id);
        assert!(!is_unpack_pacing(id));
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
}
