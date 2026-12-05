//! Native Rust implementation of `ArticleFetcher`, `ArticleBatchFetcher` pool,
//! `TwinCheck::FetchEntry`, and in-memory donor NZB parsing (`ParseDonorNzb`).

use crate::cstr;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{c_char, c_int, CStr};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::decoder::{yenc_crc, yenc_decode_piece, Decoder, Format, Status};
use crate::dupefallback::{
    article_fetch_add_decoded_bytes, article_fetch_add_raw_bytes,
    article_fetch_header_within_limit, article_size_steps_hash,
};
use crate::nntp::{ArticleBatchFetcher, BatchFetchedArticle, BatchRequest};
use crate::nzbfile::{Ctype, NzbFileParser};
use crate::twin::NzbEntry;

/// Global download limits and state, read before and during each fetch.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostStatus {
    pub max_norm_level: i32,
    pub quota_reached: bool,
    pub read_chunk: usize,
    pub server_count: usize,
    pub speed_limit: i64,
    /// Current and momentary speed; only filled in when `speed_limit > 0`.
    pub cur_speed: i64,
    pub mom_speed: i64,
}

/// A pooled connection. Outside this module it can only be made with the unsafe
/// [`ConnHandle::from_pooled`], so safe code cannot hand a host a made-up connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConnHandle(usize);

impl ConnHandle {
    /// # Safety
    /// `conn` must be a connection the active server pool handed out and has not freed
    /// yet, and must stay so while the handle is in use.
    pub unsafe fn from_pooled(conn: *mut crate::net::PooledNntpConn) -> Self {
        Self(conn as usize)
    }

    /// The pooled connection behind the handle (null for none).
    pub fn pooled(self) -> *mut crate::net::PooledNntpConn {
        self.0 as *mut crate::net::PooledNntpConn
    }

    fn is_none(self) -> bool {
        self.0 == 0
    }
}

/// A news server, as named in [`NntpHost::get_connection`]'s exclusion list. Only a
/// host makes these, from servers it reported. The daemon's host uses the
/// server's process-unique id, never its address: a list made before a config
/// reload names no server of the new pool and is never dereferenced.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServerHandle(usize);

/// One configured news server.
#[derive(Clone, Debug, Default)]
pub struct ServerInfo {
    /// Identifies the server in [`NntpHost::get_connection`]'s exclusion list.
    pub handle: ServerHandle,
    pub active: bool,
    pub norm_level: i32,
    pub group: i32,
    pub id: i32,
    pub max_connections: i32,
    pub join_group: bool,
    pub retention: i32,
    pub name: Vec<u8>,
}

/// A pooled connection handed out by [`NntpHost::get_connection`].
#[derive(Clone, Debug, Default)]
pub struct ConnInfo {
    pub conn: ConnHandle,
    /// The connection was already open (it may have gone stale).
    pub reused: bool,
    pub server: ServerInfo,
}

/// The server pool, connections, speed meter and log an [`ArticleFetcher`]
/// works through. Connections and servers are passed around as opaque handles.
pub trait NntpHost: Send + Sync {
    fn status(&self) -> HostStatus;
    /// The server at `index` (`0..status().server_count`).
    fn server(&self, index: usize) -> Option<ServerInfo>;
    /// A free connection at `level`, skipping the servers in `excluded`.
    fn get_connection(&self, level: i32, excluded: &[ServerHandle]) -> Option<ConnInfo>;
    /// Books the connection's traffic and returns it to the pool, disconnecting
    /// it unless `keep_connected` (or when it was cancelled).
    fn release(&self, conn: ConnHandle, keep_connected: bool);
    /// The server `conn` belongs to.
    fn conn_server(&self, conn: ConnHandle) -> Option<ServerInfo>;
    /// Connects `conn` if it is not connected yet.
    fn connect(&self, conn: ConnHandle) -> bool;
    /// `GROUP` reply, or `None` when the connection failed.
    fn join_group(&self, conn: ConnHandle, group: &[u8]) -> Option<Vec<u8>>;
    /// Reply to a request line (`cmd` ends in CRLF), or `None` when the connection failed.
    fn request(&self, conn: ConnHandle, cmd: &[u8]) -> Option<Vec<u8>>;
    /// Reads the next chunk of the article body into `buf`, data the connection
    /// already buffered first. Returns its length; `None` when the connection is lost.
    fn read(&self, conn: ConnHandle, buf: &mut [u8]) -> Option<usize>;
    fn disconnect(&self, conn: ConnHandle);
    /// Stops a fetch in flight on `conn`, without logging its errors.
    fn cancel(&self, conn: ConnHandle);
    /// Read/write timeout for `conn`; `secs <= 0` restores the connection's own.
    fn set_io_timeout(&self, conn: ConnHandle, secs: i32);
    fn detail(&self, msg: &[u8]);
    /// The host to use for light work (`crate::light_pool::light`): one that
    /// takes light connections first. `None`: this host as it is.
    fn light_host(&self) -> Option<&'static dyn NntpHost> {
        None
    }
    /// The host for live repair's single-article light reads: takes light
    /// reserve slots when free, and keeps `Priority::Next` if it must borrow
    /// or wait when connections are scarce.
    fn repair_light_host(&self) -> Option<&'static dyn NntpHost> {
        None
    }
    /// The daemon's hosts fetch through the shared nntp-rs pool
    /// (`crate::nntprs_pool`) as this kind of work and rank; `None` (test
    /// hosts): through [`Self::get_connection`] and the raw requests.
    fn shared_work(&self) -> Option<(nntp_rs::Work, nntp_rs::Priority)> {
        None
    }
}

/// The daemon's [`NntpHost`]: the active server pool, stat meter, work state,
/// options and log.
pub struct NativeNntpHost;

impl NativeNntpHost {
    /// # Safety
    /// `conn` must be a live connection handle from [`NntpHost::get_connection`].
    unsafe fn conn<'a>(conn: ConnHandle) -> Option<&'a crate::net::PooledNntpConn> {
        unsafe { (conn.0 as *const crate::net::PooledNntpConn).as_ref() }
    }
}

fn server_info(s: &Arc<crate::net::RsNewsServer>) -> ServerInfo {
    ServerInfo {
        handle: ServerHandle(s.uid as usize),
        active: s.active.load(Ordering::SeqCst),
        norm_level: s.norm_level.load(Ordering::SeqCst),
        group: s.group(),
        id: s.id,
        max_connections: s.max_connections,
        join_group: s.join_group,
        retention: s.retention,
        name: s.name.to_bytes().to_vec(),
    }
}

impl NntpHost for NativeNntpHost {
    fn status(&self) -> HostStatus {
        let pool = crate::net::active_server_pool();
        let ws = crate::ffi::active_workstate();
        let opts = crate::options::active_options();
        let sm = crate::statmeter::active_statmeter();
        let speed_limit = ws.as_ref().map_or(0, |w| i64::from(w.speed_limit()));
        let (cur_speed, mom_speed) = match sm.as_ref() {
            Some(s) if speed_limit > 0 => {
                (s.current_download_speed(), s.momentary_download_speed())
            }
            _ => (0, 0),
        };
        HostStatus {
            max_norm_level: pool.as_ref().map_or(0, |p| p.max_norm_level()),
            quota_reached: ws.as_ref().is_some_and(|w| w.quota_reached()),
            read_chunk: opts
                .as_ref()
                .map_or(4, |o| o.scalars().article_read_chunk_size)
                .max(1) as usize,
            server_count: pool.as_ref().map_or(0, |p| p.server_count()),
            speed_limit,
            cur_speed,
            mom_speed,
        }
    }

    fn server(&self, index: usize) -> Option<ServerInfo> {
        let pool = crate::net::active_server_pool()?;
        let servers = pool.servers_snapshot();
        servers.get(index).map(server_info)
    }

    fn get_connection(&self, level: i32, excluded: &[ServerHandle]) -> Option<ConnInfo> {
        native_get_connection(level, excluded, false)
    }

    fn light_host(&self) -> Option<&'static dyn NntpHost> {
        Some(&LIGHT_HOST)
    }

    fn repair_light_host(&self) -> Option<&'static dyn NntpHost> {
        Some(&REPAIR_LIGHT_HOST)
    }

    fn shared_work(&self) -> Option<(nntp_rs::Work, nntp_rs::Priority)> {
        // live repair and donor reads: top priority ahead of fleet/kind probes and bulk (#823)
        Some((nntp_rs::Work::Download, nntp_rs::Priority::Next))
    }

    fn release(&self, conn: ConnHandle, keep_connected: bool) {
        let conn_ptr = conn.0 as *mut crate::net::PooledNntpConn;
        let Some(c) = (unsafe { Self::conn(conn) }) else {
            return;
        };
        let bytes_read = c.fetch_total_bytes_read();
        if bytes_read > 0 {
            if let Some(sm) = crate::statmeter::active_statmeter() {
                let off = crate::ffi::active_workstate().map_or(0, |w| w.local_time_offset());
                sm.add_server_stats_for_epoch(bytes_read, 0, 0, c.server.id, c.server.pool_epoch(), off);
            }
        }
        if !keep_connected || c.is_cancelled() {
            unsafe { c.disconnect() };
        }
        crate::net::return_connection(conn_ptr, true);
    }

    fn conn_server(&self, conn: ConnHandle) -> Option<ServerInfo> {
        unsafe { Self::conn(conn) }.map(|c| server_info(&c.server))
    }

    fn connect(&self, conn: ConnHandle) -> bool {
        unsafe { Self::conn(conn) }.is_some_and(|c| unsafe { c.connect() })
    }

    fn join_group(&self, conn: ConnHandle, group: &[u8]) -> Option<Vec<u8>> {
        let c = unsafe { Self::conn(conn) }?;
        let group = cstr::to_cstring(group);
        let resp = unsafe { c.join_group(group.as_ptr()) };
        (!resp.is_null()).then(|| unsafe { cstr::owned(resp) })
    }

    fn request(&self, conn: ConnHandle, cmd: &[u8]) -> Option<Vec<u8>> {
        let c = unsafe { Self::conn(conn) }?;
        let cmd = cstr::to_cstring(cmd);
        let resp = unsafe { c.request(cmd.as_ptr()) };
        (!resp.is_null()).then(|| unsafe { cstr::owned(resp) })
    }

    fn read(&self, conn: ConnHandle, buf: &mut [u8]) -> Option<usize> {
        let c = unsafe { Self::conn(conn) }?;
        let mut len = unsafe { c.read_buffered(buf) };
        if len == 0 {
            let got = unsafe { c.try_recv(buf) };
            if got <= 0 {
                return None;
            }
            len = got as usize;
        }
        if let Some(sm) = crate::statmeter::active_statmeter() {
            sm.add_speed_reading_locked(len as c_int);
        }
        note_repair_bytes(len);
        Some(len)
    }

    fn disconnect(&self, conn: ConnHandle) {
        if let Some(c) = unsafe { Self::conn(conn) } {
            unsafe { c.disconnect() };
        }
    }

    fn cancel(&self, conn: ConnHandle) {
        if let Some(c) = unsafe { Self::conn(conn) } {
            c.set_suppress_errors(true);
            c.cancel();
        }
    }

    fn set_io_timeout(&self, conn: ConnHandle, secs: i32) {
        if let Some(c) = unsafe { Self::conn(conn) } {
            c.set_io_timeout(secs);
        }
    }

    fn detail(&self, msg: &[u8]) {
        crate::log::log_active_bytes(crate::log::MK_DETAIL, msg);
    }
}

/// A connection from the active pool at `level`, skipping `excluded`. `light`:
/// a light connection (`crate::light_pool`); while every light connection is
/// busy, none (the fetch waits for one, leaving the main pool's check
/// connections to the duplicate health checks); with no reserve, the main
/// pool as for any fetch.
fn native_get_connection(level: i32, excluded: &[ServerHandle], light: bool) -> Option<ConnInfo> {
    let pool = crate::net::active_server_pool()?;
    // matched against this pool's own servers: a handle of a server of an
    // older generation (a config reload since) matches none of them
    let servers = pool.servers_snapshot();
    let failed: Vec<&crate::net::RsNewsServer> = servers
        .iter()
        .filter(|s| excluded.contains(&ServerHandle(s.uid as usize)))
        .map(|s| s.as_ref())
        .collect();
    let conn_ptr = if light {
        match pool.get_light_connection_level(level, &failed) {
            crate::net::LightPick::Got(c) => c,
            crate::net::LightPick::Busy => std::ptr::null_mut(),
            crate::net::LightPick::NoReserve => pool.get_connection(level, None, &failed),
        }
    } else {
        pool.get_connection(level, None, &failed)
    };
    // SAFETY: a non-null connection from the pool stays valid until freed.
    let conn = unsafe { conn_ptr.as_ref() }?;
    Some(ConnInfo {
        conn: ConnHandle(conn_ptr as usize),
        reused: conn.is_connected(),
        server: server_info(&conn.server),
    })
}

/// The daemon's host for light work: [`NativeNntpHost`], taking light
/// connections first (see [`native_get_connection`]).
pub struct LightNntpHost;

pub static LIGHT_HOST: LightNntpHost = LightNntpHost;

impl NntpHost for LightNntpHost {
    fn status(&self) -> HostStatus {
        NativeNntpHost.status()
    }
    fn server(&self, index: usize) -> Option<ServerInfo> {
        NativeNntpHost.server(index)
    }
    fn get_connection(&self, level: i32, excluded: &[ServerHandle]) -> Option<ConnInfo> {
        native_get_connection(level, excluded, true)
    }
    fn release(&self, conn: ConnHandle, keep_connected: bool) {
        NativeNntpHost.release(conn, keep_connected);
    }
    fn conn_server(&self, conn: ConnHandle) -> Option<ServerInfo> {
        NativeNntpHost.conn_server(conn)
    }
    fn connect(&self, conn: ConnHandle) -> bool {
        NativeNntpHost.connect(conn)
    }
    fn join_group(&self, conn: ConnHandle, group: &[u8]) -> Option<Vec<u8>> {
        NativeNntpHost.join_group(conn, group)
    }
    fn request(&self, conn: ConnHandle, cmd: &[u8]) -> Option<Vec<u8>> {
        NativeNntpHost.request(conn, cmd)
    }
    fn read(&self, conn: ConnHandle, buf: &mut [u8]) -> Option<usize> {
        NativeNntpHost.read(conn, buf)
    }
    fn disconnect(&self, conn: ConnHandle) {
        NativeNntpHost.disconnect(conn);
    }
    fn cancel(&self, conn: ConnHandle) {
        NativeNntpHost.cancel(conn);
    }
    fn set_io_timeout(&self, conn: ConnHandle, secs: i32) {
        NativeNntpHost.set_io_timeout(conn, secs);
    }
    fn detail(&self, msg: &[u8]) {
        NativeNntpHost.detail(msg);
    }
    fn light_host(&self) -> Option<&'static dyn NntpHost> {
        Some(&LIGHT_HOST)
    }

    fn repair_light_host(&self) -> Option<&'static dyn NntpHost> {
        Some(&REPAIR_LIGHT_HOST)
    }
    fn shared_work(&self) -> Option<(nntp_rs::Work, nntp_rs::Priority)> {
        Some((nntp_rs::Work::Light, nntp_rs::Priority::Ahead))
    }
}

/// [`LIGHT_HOST`] for live stream repair's single-article header/footer reads:
/// uses the light reserve when available, while ranking at [`nntp_rs::Priority::Next`]
/// ahead of `TwinCheck` and fleet probes (#823).
pub struct RepairLightNntpHost;

pub static REPAIR_LIGHT_HOST: RepairLightNntpHost = RepairLightNntpHost;

impl NntpHost for RepairLightNntpHost {
    fn status(&self) -> HostStatus {
        LIGHT_HOST.status()
    }
    fn server(&self, index: usize) -> Option<ServerInfo> {
        LIGHT_HOST.server(index)
    }
    fn get_connection(&self, level: i32, excluded: &[ServerHandle]) -> Option<ConnInfo> {
        LIGHT_HOST.get_connection(level, excluded)
    }
    fn release(&self, conn: ConnHandle, keep_connected: bool) {
        LIGHT_HOST.release(conn, keep_connected);
    }
    fn conn_server(&self, conn: ConnHandle) -> Option<ServerInfo> {
        LIGHT_HOST.conn_server(conn)
    }
    fn connect(&self, conn: ConnHandle) -> bool {
        LIGHT_HOST.connect(conn)
    }
    fn join_group(&self, conn: ConnHandle, group: &[u8]) -> Option<Vec<u8>> {
        LIGHT_HOST.join_group(conn, group)
    }
    fn request(&self, conn: ConnHandle, cmd: &[u8]) -> Option<Vec<u8>> {
        LIGHT_HOST.request(conn, cmd)
    }
    fn read(&self, conn: ConnHandle, buf: &mut [u8]) -> Option<usize> {
        LIGHT_HOST.read(conn, buf)
    }
    fn disconnect(&self, conn: ConnHandle) {
        LIGHT_HOST.disconnect(conn);
    }
    fn cancel(&self, conn: ConnHandle) {
        LIGHT_HOST.cancel(conn);
    }
    fn set_io_timeout(&self, conn: ConnHandle, secs: i32) {
        LIGHT_HOST.set_io_timeout(conn, secs);
    }
    fn detail(&self, msg: &[u8]) {
        LIGHT_HOST.detail(msg);
    }
    fn light_host(&self) -> Option<&'static dyn NntpHost> {
        Some(&LIGHT_HOST)
    }
    fn repair_light_host(&self) -> Option<&'static dyn NntpHost> {
        Some(&REPAIR_LIGHT_HOST)
    }
    fn shared_work(&self) -> Option<(nntp_rs::Work, nntp_rs::Priority)> {
        Some((nntp_rs::Work::Light, nntp_rs::Priority::Next))
    }
}

pub const MAX_TRANSIENT_ATTEMPTS: i32 = 4;

/// The longest a stream-repair fetch waits for the server to say anything. A borrow pass has
/// `DupeStreamTimeout` in all, so one article that never answers must not use it up at
/// `ArticleTimeout` per try: past this the try counts as timed out and goes to another connection.
pub const STREAM_REPLY_TIMEOUT_SECS: i32 = 60;

/// A read that failed after at least this long timed out rather than failed fast.
#[cfg(not(test))]
const TIMED_OUT_AFTER: Duration = Duration::from_secs(5);
#[cfg(test)]
const TIMED_OUT_AFTER: Duration = Duration::from_millis(50);

/// How many tries that time out one server gets for one article before the fetch moves on.
pub const MAX_TIMED_OUT_TRIES: i32 = 2;

/// Waiting longer than this for a free connection is logged.
const SLOW_CONNECTION_WAIT: Duration = Duration::from_secs(10);

/// Below this average rate, once the stream reply timeout has passed, an article is
/// trickling rather than downloading.
const ARTICLE_MIN_BYTES_PER_SEC: i64 = 4 * 1024;

/// Whether an article fetch should be dropped and retried elsewhere: nothing delivered for
/// `limit` since the last chunk, or still under `ARTICLE_MIN_BYTES_PER_SEC` on average once
/// `limit` has passed since the request.
fn article_too_slow(
    since_progress: Duration,
    since_request: Duration,
    raw_bytes: i64,
    limit: Duration,
) -> bool {
    if since_progress > limit {
        return true;
    }
    since_request > limit
        && i128::from(raw_bytes) * 1000
            < i128::from(ARTICLE_MIN_BYTES_PER_SEC) * since_request.as_millis() as i128
}

/// Whether a read that failed after `elapsed` timed out. The bar sits below the reply timeout,
/// so a very short `ArticleTimeout` still counts as a timeout.
fn read_timed_out(elapsed: Duration) -> bool {
    let reply = Duration::from_secs(stream_reply_timeout_secs() as u64);
    elapsed >= TIMED_OUT_AFTER.min(reply * 4 / 5)
}

/// `STREAM_REPLY_TIMEOUT_SECS`, or `ArticleTimeout` when that is shorter.
fn stream_reply_timeout_secs() -> i32 {
    let article = crate::options::active_options().map_or(0, |o| o.scalars().article_timeout);
    if article > 0 {
        article.min(STREAM_REPLY_TIMEOUT_SECS)
    } else {
        STREAM_REPLY_TIMEOUT_SECS
    }
}

/// How many message-ids [`note_missing_everywhere_since`] keeps before it starts over.
const KNOWN_MISSING_CAP: usize = 100_000;

/// How long an article stays recorded as missing everywhere: a fresh post
/// can be missing on a server for a while until it propagates there.
const KNOWN_MISSING_TTL: Duration = Duration::from_secs(15 * 60);

type KnownMissing = std::collections::HashMap<Vec<u8>, Instant>;

fn known_missing() -> &'static Mutex<KnownMissing> {
    static SET: OnceLock<Mutex<KnownMissing>> = OnceLock::new();
    SET.get_or_init(|| Mutex::new(KnownMissing::new()))
}

fn bare_message_id(id: &[u8]) -> &[u8] {
    let id = id.strip_prefix(b"<").unwrap_or(id);
    id.strip_suffix(b">").unwrap_or(id)
}

fn note_missing_at(set: &mut KnownMissing, id: &[u8], now: Instant) {
    if set.len() >= KNOWN_MISSING_CAP {
        set.retain(|_, at| now.saturating_duration_since(*at) < KNOWN_MISSING_TTL);
        // Free a tenth at least, so a full set isn't rescanned on every insert.
        if set.len() >= KNOWN_MISSING_CAP - KNOWN_MISSING_CAP / 10 {
            set.clear();
        }
    }
    set.insert(id.to_vec(), now);
}

fn known_missing_at(set: &mut KnownMissing, id: &[u8], now: Instant) -> bool {
    match set.get(id) {
        Some(at) if now.saturating_duration_since(*at) < KNOWN_MISSING_TTL => true,
        Some(_) => {
            set.remove(id);
            false
        }
        None => false,
    }
}

/// Records an article that every server was asked for and answered `430 no
/// such article`: a background check (TwinCheck sampling) that would only
/// ask again need not hold a connection for it. Kept for
/// [`KNOWN_MISSING_TTL`], up to [`KNOWN_MISSING_CAP`] ids. Fetches use
/// [`note_missing_everywhere_since`].
#[cfg(test)]
pub(crate) fn note_missing_everywhere(message_id: &[u8]) {
    note_missing_everywhere_since(message_id, missing_epoch());
}

/// `note_missing_everywhere` for a fetch that began at `epoch`
/// ([`missing_epoch`]): dropped when the servers or their backbones changed
/// since, so a fetch still running on the old ones cannot record a miss the
/// change has made stale.
pub(crate) fn note_missing_everywhere_since(message_id: &[u8], epoch: u64) {
    let id = bare_message_id(message_id);
    if id.is_empty() {
        return;
    }
    let mut set = known_missing().lock().unwrap_or_else(|e| e.into_inner());
    if MISSING_EPOCH.load(Ordering::SeqCst) != epoch {
        return;
    }
    note_missing_at(&mut set, id, Instant::now());
}

/// Moves on at every [`forget_missing_everywhere`].
static MISSING_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The current server/backbone epoch: a fetch reads it when it starts, and a
/// 430 it collected from a backbone counts only while the epoch stays.
pub(crate) fn missing_epoch() -> u64 {
    MISSING_EPOCH.load(Ordering::SeqCst)
}

/// Forgets every recorded article, for when the servers change (a server
/// activated, the config reloaded, backend identification moved a server to
/// another backbone) and a missing article may exist after all. Fetches in
/// flight drop their backbone 430s too (see [`missing_epoch`]).
pub(crate) fn forget_missing_everywhere() {
    let mut set = known_missing().lock().unwrap_or_else(|e| e.into_inner());
    MISSING_EPOCH.fetch_add(1, Ordering::SeqCst);
    set.clear();
}

/// Whether [`note_missing_everywhere_since`] recorded `message_id` (with or without
/// angle brackets) less than [`KNOWN_MISSING_TTL`] ago.
pub(crate) fn known_missing_everywhere(message_id: &[u8]) -> bool {
    let mut set = known_missing().lock().unwrap_or_else(|e| e.into_inner());
    known_missing_at(&mut set, bare_message_id(message_id), Instant::now())
}

/// How many message-ids [`note_bad_body_since`] keeps before it starts over.
const BAD_BODY_CAP: usize = 20_000;

/// How long a server stays recorded as having a bad copy of an article (a
/// CRC error or a size that does not match its range). A server keeps the
/// copy it stores, so asking again only fetches the same bad bytes (soak
/// r0075p asked 12 times); past this it is asked once more.
const BAD_BODY_TTL: Duration = Duration::from_secs(6 * 60 * 60);

/// Message-id (bare) -> each RustyGet server id whose copy of it was bad, with
/// when that server's was noted.
///
/// Process-wide, not per download: a bad copy is a fact about one server's
/// copy of one message-id, the same for every download that asks for it (the
/// same NZB added twice shares its message-ids; twins, re-uploads, have their
/// own), and [`ArticleFetcher::fetch`] carries no download identity anyway
/// (one fetcher serves twin checks, dupe searches and batch workers for
/// several downloads). Only a copy whose bytes are wrong is recorded (a CRC
/// error, a size that does not match its range); a body cut short or without
/// yEnc data is final for the fetch but asked again later, since it may be a
/// passing fault. Each entry lasts [`BAD_BODY_TTL`] (6 h), at most
/// [`BAD_BODY_CAP`] ids are kept, and the whole memo is forgotten when the
/// servers change or the shared pool is rebuilt ([`forget_bad_bodies`]): a
/// server id may then name another server. A pooled fetch records only while
/// its pool is the current one ([`note_bad_bodies`]).
type BadBodies = std::collections::HashMap<Vec<u8>, Vec<(i32, Instant)>>;

fn bad_bodies() -> &'static Mutex<BadBodies> {
    static SET: OnceLock<Mutex<BadBodies>> = OnceLock::new();
    SET.get_or_init(|| Mutex::new(BadBodies::new()))
}

/// Held (read) by the tests that rely on the memo: other tests install
/// server pools, and each install forgets it.
#[cfg(test)]
pub(crate) static BAD_BODY_TEST_LOCK: std::sync::RwLock<()> = std::sync::RwLock::new(());

/// Moves on at every [`forget_bad_bodies`].
static BAD_BODY_EPOCH: AtomicU64 = AtomicU64::new(0);

/// The current server epoch for [`note_bad_body_since`].
pub(crate) fn bad_body_epoch() -> u64 {
    BAD_BODY_EPOCH.load(Ordering::SeqCst)
}

fn fresh_bad(at: Instant, now: Instant) -> bool {
    now.saturating_duration_since(at) < BAD_BODY_TTL
}

/// Records `id` -> `server_id` at `now`; true when the pair is new (or its
/// old record had expired).
fn note_bad_body_at(set: &mut BadBodies, id: &[u8], server_id: i32, now: Instant) -> bool {
    if let Some(servers) = set.get_mut(id) {
        servers.retain(|&(_, at)| fresh_bad(at, now));
        if servers.iter().any(|&(sid, _)| sid == server_id) {
            return false;
        }
        servers.push((server_id, now));
        return true;
    }
    if set.len() >= BAD_BODY_CAP {
        set.retain(|_, servers| {
            servers.retain(|&(_, at)| fresh_bad(at, now));
            !servers.is_empty()
        });
        // Still nine tenths full after dropping the expired ones: start over,
        // so a full set isn't rescanned on every insert.
        if set.len() >= BAD_BODY_CAP - BAD_BODY_CAP / 10 {
            set.clear();
        }
    }
    set.insert(id.to_vec(), vec![(server_id, now)]);
    true
}

fn bad_body_servers_at(set: &mut BadBodies, id: &[u8], now: Instant) -> Vec<i32> {
    let Some(servers) = set.get_mut(id) else {
        return Vec::new();
    };
    servers.retain(|&(_, at)| fresh_bad(at, now));
    if servers.is_empty() {
        set.remove(id);
        return Vec::new();
    }
    servers.iter().map(|&(sid, _)| sid).collect()
}

/// Records that server `server_id` returned a body for `message_id` that did
/// not decode, for a fetch that began at `epoch` ([`bad_body_epoch`]): later
/// fetches do not ask that server for it again. True when this server was not
/// recorded for the article yet (the caller logs it once). Dropped when the
/// servers changed since the fetch began.
pub(crate) fn note_bad_body_since(message_id: &[u8], server_id: i32, epoch: u64) -> bool {
    let id = bare_message_id(message_id);
    if id.is_empty() {
        return false;
    }
    let mut set = bad_bodies().lock().unwrap_or_else(|e| e.into_inner());
    if BAD_BODY_EPOCH.load(Ordering::SeqCst) != epoch {
        return false;
    }
    note_bad_body_at(&mut set, id, server_id, Instant::now())
}

/// The RustyGet server ids recorded by [`note_bad_body_since`] or the active
/// nntp-rs pool for `message_id` (with or without angle brackets).
pub(crate) fn bad_body_servers(message_id: &[u8]) -> Vec<i32> {
    let id = bare_message_id(message_id);
    if id.is_empty() {
        return Vec::new();
    }
    let mut out = {
        let mut set = bad_bodies().lock().unwrap_or_else(|e| e.into_inner());
        bad_body_servers_at(&mut set, id, Instant::now())
    };
    #[cfg(unix)]
    if crate::net::active_server_pool().is_some() {
        if let Some(shared) = crate::nntprs_pool::shared().filter(|s| !s.is_retired()) {
            let bracketed = format!("<{}>", String::from_utf8_lossy(id));
            for idx in shared.pool.bad_body_servers(&bracketed) {
                if let Some(srv) = shared.server(idx) {
                    if !out.contains(&srv.id) {
                        out.push(srv.id);
                    }
                }
            }
        }
    }
    out
}

/// Forgets every recorded bad body, for when the server configuration
/// changes (a server id may then name another server).
pub(crate) fn forget_bad_bodies() {
    #[cfg(test)]
    let _quiet = BAD_BODY_TEST_LOCK.write().unwrap_or_else(|e| e.into_inner());
    let mut set = bad_bodies().lock().unwrap_or_else(|e| e.into_inner());
    BAD_BODY_EPOCH.fetch_add(1, Ordering::SeqCst);
    set.clear();
}

/// What [`bad_body_line`] ends with for a fetch that will not ask again.
pub(crate) const NOT_ASKING_AGAIN: &[u8] = b"; not asking it again";

/// The DETAIL line for a server's first undecodable body for an article.
pub(crate) fn bad_body_line(prefix: &[u8], message_id: &[u8], server_name: &[u8], suffix: &[u8]) -> Vec<u8> {
    let mut l = prefix.to_vec();
    l.extend_from_slice(server_name);
    l.extend_from_slice(b" gave an undecodable body for ");
    l.extend_from_slice(message_id);
    l.extend_from_slice(suffix);
    l
}

/// Records each server of `recs` whose body did not decode (once per article
/// and server, logged through `log`).
#[cfg(unix)]
pub(crate) fn note_bad_bodies(
    shared: &crate::nntprs_pool::Shared,
    recs: &[crate::nntprs_pool::Rec],
    message_id: &[u8],
    epoch: u64,
    prefix: &[u8],
    suffix: &[u8],
    mut log: impl FnMut(&[u8]),
) {
    use nntp_rs::decoder::Status as St;
    let id = bare_message_id(message_id);
    if id.is_empty() {
        return;
    }
    for r in recs {
        if !matches!(r.fail, Some(crate::nntprs_pool::FailKind::Decode(St::CrcError | St::InvalidSize))) {
            continue;
        }
        let Some(srv) = shared.server(r.server) else {
            continue;
        };
        let new = {
            let mut set = bad_bodies().lock().unwrap_or_else(|e| e.into_inner());
            // checked under the lock: a rebuild retires the old pool, then
            // forgets (taking the lock), so a fetch that finished on a retired
            // pool never records one of its server ids for the new servers
            BAD_BODY_EPOCH.load(Ordering::SeqCst) == epoch
                && !shared.is_retired()
                && note_bad_body_at(&mut set, id, srv.id, Instant::now())
        };
        if new {
            log(&bad_body_line(prefix, message_id, srv.name.to_bytes(), suffix));
        }
    }
}

#[inline]
pub fn transient_retry_delay(attempt: i32) -> i32 {
    attempt
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FetchedArticle {
    pub data: Vec<u8>,
    pub offset: i64,
    pub file_size: i64,
    pub success: bool,
    pub retry: bool,
    pub transient: bool,
    /// the server answered `430 no such article` (see `nntp::BackboneMiss`)
    pub not_found_430: bool,
    /// the connection was open but the server stopped answering (a read timed out)
    pub timed_out: bool,
    /// the yEnc file name (`=ybegin name=`) of an article read through the shared pool
    pub filename: Vec<u8>,
    /// the server's copy was bad (a CRC error, or a size that does not match
    /// its range): it is not asked for this article again. Set by the
    /// per-connection path only; a pooled fetch records bad copies from its
    /// attempts ([`note_bad_bodies`])
    pub bad_body: bool,
}

static UNREACHABLE_SERVERS: OnceLock<Mutex<BTreeSet<i32>>> = OnceLock::new();

fn unreachable_set() -> &'static Mutex<BTreeSet<i32>> {
    UNREACHABLE_SERVERS.get_or_init(|| Mutex::new(BTreeSet::new()))
}

pub fn server_unreachable(server_id: i32) -> bool {
    unreachable_set()
        .lock()
        .map(|s| s.contains(&server_id))
        .unwrap_or(false)
}

pub fn set_server_unreachable(server_id: i32, unreachable: bool) {
    if let Ok(mut s) = unreachable_set().lock() {
        if unreachable {
            s.insert(server_id);
        } else {
            s.remove(&server_id);
        }
    }
}

/// When a repair fetch was last held back by the speed limit (unix ms). Demand counts for
/// [`REPAIR_DEMAND_MS`] after that, so it holds the download's share across the reads in
/// between, not only while a fetch happens to be waiting.
static REPAIR_WAITED_AT_MS: AtomicI64 = AtomicI64::new(0);

/// How long repair demand lasts after a repair fetch was last held back.
const REPAIR_DEMAND_MS: i64 = 2_000;

fn unix_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// Bytes repair fetches read in the current second (unix time, bytes), like the statmeter's
/// momentary speed, so the download's own share can be told apart from the total.
static REPAIR_SECOND: Mutex<(i64, i64)> = Mutex::new((0, 0));

/// Share of the speed limit the download keeps while repair fetches wait: 1 in this many.
const DOWNLOAD_SHARE_DURING_REPAIR: i64 = 4;

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn note_repair_bytes(len: usize) {
    let now = unix_now();
    let mut g = REPAIR_SECOND.lock().unwrap_or_else(|e| e.into_inner());
    if g.0 != now {
        *g = (now, 0);
    }
    g.1 += len as i64;
}

fn repair_momentary_speed() -> i64 {
    let g = REPAIR_SECOND.lock().unwrap_or_else(|e| e.into_inner());
    if g.0 == unix_now() {
        g.1
    } else {
        0
    }
}

/// Whether the download should hold back its next read. Over the speed limit it always does.
/// While repair fetches want more of the line (one was held back in the last 2 s) it also does once its own share of this second
/// passes a quarter of the limit: everything a repair fixes lies behind the download front,
/// where the stream reaches first, so the repair gets the rest. When no repair is waiting the
/// download has the whole line.
fn download_should_yield(
    limit: i64,
    cur_speed: i64,
    mom_speed: i64,
    repair_mom_speed: i64,
    repair_waiting: bool,
) -> bool {
    if limit <= 0 {
        return false;
    }
    if cur_speed > limit || mom_speed > limit {
        return true;
    }
    repair_waiting && mom_speed - repair_mom_speed > limit / DOWNLOAD_SHARE_DURING_REPAIR
}

/// [`download_should_yield`] with the live repair state.
pub fn download_must_wait(limit: i64, cur_speed: i64, mom_speed: i64) -> bool {
    download_should_yield(
        limit,
        cur_speed,
        mom_speed,
        repair_momentary_speed(),
        unix_now_ms() - REPAIR_WAITED_AT_MS.load(Ordering::SeqCst) <= REPAIR_DEMAND_MS,
    )
}

/// The pacer for repair-class reads outside an [`ArticleFetcher`] (donor
/// body checks): counts read bytes on the speed meter and repair traffic
/// while `nntp-rs` handles speed-limit pacing.
#[cfg(unix)]
pub(crate) fn repair_pace() -> nntp_rs::Pace {
    nntp_rs::Pace::new(RepairPacer)
}

/// Counts read bytes for a repair or donor fetch through the shared pool on
/// the speed meter and as repair traffic; rate limiting itself is enforced by
/// `nntp-rs`'s `BandwidthLimiter`.
#[cfg(unix)]
struct RepairPacer;

#[cfg(unix)]
impl nntp_rs::Pacer for RepairPacer {
    fn received(&self, _server: usize, bytes: usize) -> Duration {
        if let Some(sm) = crate::statmeter::active_statmeter() {
            sm.add_speed_reading_locked(c_int::try_from(bytes).unwrap_or(c_int::MAX));
        }
        note_repair_bytes(bytes);
        Duration::ZERO
    }
}

/// A connection an [`ArticleFetcher`] holds: returned to the pool when dropped
/// (disconnected, its state unknown) unless [`Lease::release`]d.
struct Lease<'a> {
    fetcher: &'a ArticleFetcher,
    conn: ConnHandle,
}

impl Lease<'_> {
    fn release(mut self, keep_connected: bool) {
        let conn = std::mem::take(&mut self.conn);
        self.fetcher.release_connection(conn, keep_connected);
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        if !self.conn.is_none() {
            self.fetcher.release_connection(self.conn, false);
        }
    }
}

pub struct ArticleFetcher {
    host: &'static dyn NntpHost,
    wait_counter: Mutex<Option<Arc<AtomicI32>>>,
    stopped: AtomicBool,
    /// Reads past the download speed limit (see [`ArticleFetcher::unthrottled`]).
    unthrottled: AtomicBool,
    /// Skips the process-wide `known_missing_everywhere` short-circuit (for failed-article recheck).
    bypass_known_missing: AtomicBool,
    conn_ptr: Mutex<ConnHandle>,
    /// Cancels a fetch in flight through the shared pool ([`Self::stop`]).
    cancel: Mutex<nntp_rs::CancelHandle>,
    /// Cancels only the active pooled attempt when a batch head-of-line hedge triggers.
    attempt_cancel: Mutex<nntp_rs::CancelHandle>,
    /// Set by [`Self::request_hedge`] so the current `fetch_pooled` call retries without `stopped`.
    hedge_requested: AtomicBool,
    /// Pool server index currently running for the active pooled attempt (`usize::MAX` if none).
    active_server: Arc<std::sync::atomic::AtomicUsize>,
}

impl ArticleFetcher {
    pub fn new(host: &'static dyn NntpHost) -> Self {
        Self {
            host,
            wait_counter: Mutex::new(None),
            stopped: AtomicBool::new(false),
            unthrottled: AtomicBool::new(false),
            bypass_known_missing: AtomicBool::new(false),
            conn_ptr: Mutex::new(ConnHandle::default()),
            cancel: Mutex::new(nntp_rs::CancelHandle::new()),
            attempt_cancel: Mutex::new(nntp_rs::CancelHandle::new()),
            hedge_requested: AtomicBool::new(false),
            active_server: Arc::new(std::sync::atomic::AtomicUsize::new(usize::MAX)),
        }
    }

    /// Cancels only the current pooled attempt so [`Self::fetch_pooled`] retries on another server
    /// without marking this fetcher permanently stopped.
    pub fn request_hedge(&self) {
        self.hedge_requested.store(true, Ordering::SeqCst);
        self.attempt_cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cancel();
    }

    pub fn set_bypass_known_missing(&self) {
        self.bypass_known_missing.store(true, Ordering::Relaxed);
    }

    /// A fetcher whose reads skip the download speed limit: for the few
    /// articles a fleet is checked with, which would otherwise queue behind
    /// every download connection for their share of a throttled line and run
    /// out of time before the copy they classify is needed.
    pub fn unthrottled(host: &'static dyn NntpHost) -> Self {
        let fetcher = Self::new(host);
        fetcher.unthrottled.store(true, Ordering::Relaxed);
        fetcher
    }

    pub fn set_wait_counter(&self, counter: Option<Arc<AtomicI32>>) {
        if let Ok(mut g) = self.wait_counter.lock() {
            *g = counter;
        }
    }

    #[inline]
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    pub fn stop(&self) {
        let guard = self.cancel.lock().unwrap_or_else(|e| e.into_inner());
        self.stopped.store(true, Ordering::SeqCst);
        guard.cancel();
        drop(guard);
        self.attempt_cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cancel();
        if let Ok(guard) = self.conn_ptr.lock() {
            let conn = *guard;
            if !conn.is_none() {
                self.host.cancel(conn);
            }
        }
    }

    pub fn reset(&self) {
        let mut guard = self.cancel.lock().unwrap_or_else(|e| e.into_inner());
        *guard = nntp_rs::CancelHandle::new();
        drop(guard);
        *self.attempt_cancel.lock().unwrap_or_else(|e| e.into_inner()) =
            nntp_rs::CancelHandle::new();
        self.hedge_requested.store(false, Ordering::SeqCst);
        self.active_server.store(usize::MAX, Ordering::SeqCst);
        self.stopped.store(false, Ordering::SeqCst);
    }

    fn wait_before_retry(&self, seconds: i32) -> bool {
        let ticks = seconds.saturating_mul(10);
        let mut waited = 0;
        while waited < ticks && !self.is_stopped() {
            std::thread::sleep(Duration::from_millis(100));
            waited += 1;
        }
        !self.is_stopped()
    }

    fn release_connection(&self, conn: ConnHandle, keep_connected: bool) {
        let mut guard = self.conn_ptr.lock().unwrap_or_else(|e| e.into_inner());
        self.host.release(conn, keep_connected);
        if *guard == conn {
            *guard = ConnHandle::default();
        }
    }

    pub fn fetch(&self, message_id: &[u8], groups: &[Vec<u8>]) -> FetchedArticle {
        #[cfg(unix)]
        if let Some((work, priority)) = self.host.shared_work() {
            if let Some(mut shared) = crate::nntprs_pool::shared() {
                // temporary failures (a server turning connections away, a read
                // that timed out) are tried again after a growing wait, as the
                // per-connection fetch did; a 430 or a bad copy is final
                let mut transient = 0;
                let mut timed_out = 0;
                // a server turned away for a while (blocked after a refused
                // connection, or paused): wait it out, up to RetryInterval and a bit
                let blocked_budget = crate::net::active_server_pool().map_or(10, |p| p.retry_interval().max(1)) + 5;
                let mut blocked_waited = 0;
                let mut pool_reloads = 0;
                loop {
                    // a config reload retires the pool this fetch began on: try
                    // again on the current one (a retired pool says Unavailable)
                    if let Some(now) = crate::nntprs_pool::shared() {
                        shared = now;
                    }
                    let got = self.fetch_pooled(&shared, work, priority, message_id, None);
                    if got.success || !got.transient || self.is_stopped() {
                        return got;
                    }
                    if shared.is_retired() && pool_reloads < 16 {
                        pool_reloads += 1;
                        if let Some(now) = crate::nntprs_pool::shared() {
                            if !Arc::ptr_eq(&now, &shared) && !now.is_retired() {
                                shared = now;
                                continue;
                            }
                        }
                        if !self.wait_before_retry(1) {
                            return got;
                        }
                        continue;
                    }
                    if got.retry && blocked_waited < blocked_budget {
                        blocked_waited += 1;
                        if !self.wait_before_retry(1) {
                            return got;
                        }
                        continue;
                    }
                    if got.timed_out {
                        timed_out += 1;
                        if timed_out >= MAX_TIMED_OUT_TRIES {
                            return got;
                        }
                        continue;
                    }
                    transient += 1;
                    if transient >= MAX_TRANSIENT_ATTEMPTS || !self.wait_before_retry(transient_retry_delay(transient)) {
                        return got;
                    }
                }
            }
        }
        let mut result = FetchedArticle::default();
        if !self.bypass_known_missing.load(Ordering::Relaxed)
            && known_missing_everywhere(message_id)
        {
            result.not_found_430 = true;
            return result;
        }
        // servers this article failed on (only those: a login error or "too many
        // connections" says nothing about a server's backbone siblings) ...
        let mut failed_ptrs: Vec<ServerHandle> = Vec::new();
        // ... and backbones that answered 430 for it
        let mut missing: Vec<crate::nntp::BackboneMiss> = Vec::new();
        let mut transient_attempts: BTreeMap<ServerHandle, i32> = BTreeMap::new();
        let mut stale_connections: BTreeMap<ServerHandle, i32> = BTreeMap::new();
        let mut timed_out_tries: BTreeMap<ServerHandle, i32> = BTreeMap::new();
        // every server given up on answered 430
        let mut gave_up = 0u32;
        let mut only_430 = true;
        // a server or backbone change meanwhile voids the backbone 430s
        let epoch = missing_epoch();
        let mut epoch_seen = epoch;
        let bad_epoch = bad_body_epoch();
        // servers whose body for this article did not decode (now or before)
        let bad_ids = bad_body_servers(message_id);

        let mut level: i32 = 0;
        while !self.is_stopped() {
            if missing_epoch() != epoch_seen {
                // ask again from the first level, minus the servers really tried
                epoch_seen = missing_epoch();
                missing.clear();
                level = 0;
            }
            let mut st = self.host.status();
            if level > st.max_norm_level {
                break;
            }
            while st.quota_reached && !self.is_stopped() {
                std::thread::sleep(Duration::from_millis(100));
                st = self.host.status();
            }
            if self.is_stopped() {
                break;
            }

            st = self.host.status();
            let mut eligible = 0i32;
            // the failed servers plus every server a backbone miss rules out, at any level
            let mut excluded_ptrs = failed_ptrs.clone();
            for idx in 0..st.server_count {
                let srv = self.host.server(idx).unwrap_or_default();
                let s_ptr = srv.handle;
                if bad_ids.contains(&srv.id) {
                    // its body did not decode: not asked again, and no 430 proof
                    only_430 = false;
                    if !excluded_ptrs.contains(&s_ptr) {
                        excluded_ptrs.push(s_ptr);
                    }
                    continue;
                }
                let ruled_out = crate::nntp::backbone_missing(&missing, srv.group, srv.retention);
                if ruled_out && !excluded_ptrs.contains(&s_ptr) {
                    excluded_ptrs.push(s_ptr);
                }
                if !srv.active && !ruled_out {
                    // an inactive server was never asked: the article may be there
                    only_430 = false;
                }
                if !srv.active || srv.norm_level != level {
                    continue;
                }
                if !ruled_out && !failed_ptrs.contains(&s_ptr) {
                    eligible += 1;
                }
            }
            if eligible == 0 {
                level += 1;
                continue;
            }

            let wc = self.wait_counter.lock().ok().and_then(|g| g.clone());
            struct WaitGuard(Option<Arc<AtomicI32>>);
            impl Drop for WaitGuard {
                fn drop(&mut self) {
                    if let Some(ref c) = self.0 {
                        c.fetch_sub(1, Ordering::SeqCst);
                    }
                }
            }
            if let Some(ref c) = wc {
                c.fetch_add(1, Ordering::SeqCst);
            }
            let wait_guard = WaitGuard(wc);

            let mut conn = ConnHandle::default();
            let mut reused = false;
            let mut server_id: i32 = 0;
            let mut max_connections: i32 = 0;
            let mut join_group = false;
            let mut server_ptr = ServerHandle::default();
            let mut server_group_of_conn: i32 = 0;
            let mut server_retention: i32 = 0;
            let mut server_name: Vec<u8> = Vec::new();

            let wait_started = Instant::now();
            while conn.is_none() && !self.is_stopped() {
                let cur_st = self.host.status();
                if cur_st.quota_reached {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
                if let Some(got) = self.host.get_connection(level, &excluded_ptrs) {
                    conn = got.conn;
                    reused = got.reused;
                    server_id = got.server.id;
                    max_connections = got.server.max_connections;
                    join_group = got.server.join_group;
                    server_group_of_conn = got.server.group;
                    server_ptr = got.server.handle;
                    server_retention = got.server.retention;
                    server_name = got.server.name;
                } else {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            drop(wait_guard);

            if conn.is_none() {
                level += 1;
                continue;
            }
            let waited = wait_started.elapsed();
            if waited >= SLOW_CONNECTION_WAIT {
                let msg_end = message_id
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(message_id.len());
                let mut log = format!(
                    "Stream repair: waited {}s for a free connection to ",
                    waited.as_secs()
                )
                .into_bytes();
                log.extend_from_slice(&server_name);
                log.extend_from_slice(b" for ");
                log.extend_from_slice(&message_id[..msg_end]);
                self.host.detail(&log);
            }

            // goes back to the pool however the fetch ends (disconnected
            // unless released the normal way), so no connection leaks
            let lease = Lease {
                fetcher: self,
                conn,
            };
            let stopped_now = {
                let mut guard = self.conn_ptr.lock().unwrap();
                *guard = conn;
                self.is_stopped()
            };
            if stopped_now {
                lease.release(true);
                break;
            }

            result = self.fetch_from_connection_with_meta(
                conn,
                Some((&server_name, join_group)),
                message_id,
                groups,
            );
            let timed_out = result.timed_out;
            lease.release(true);

            if result.success || !result.transient {
                set_server_unreachable(server_id, false);
            }
            if result.success {
                return result;
            }
            if result.bad_body && note_bad_body_since(message_id, server_id, bad_epoch) {
                let end = message_id.iter().position(|&b| b == 0).unwrap_or(message_id.len());
                self.host
                    .detail(&bad_body_line(b"Stream repair: ", &message_id[..end], &server_name, NOT_ASKING_AGAIN));
            }
            if result.retry {
                while self.host.status().quota_reached && !self.is_stopped() {
                    std::thread::sleep(Duration::from_millis(100));
                }
                continue;
            }
            if timed_out && !self.is_stopped() {
                // a server that sits on one article is not unreachable: retry once on
                // another connection (the timed-out one was disconnected), then move on
                let tries = timed_out_tries.entry(server_ptr).or_insert(0);
                *tries += 1;
                if *tries < MAX_TIMED_OUT_TRIES {
                    continue;
                }
            } else if result.transient && !server_unreachable(server_id) {
                if reused {
                    let stale = stale_connections.entry(server_ptr).or_insert(0);
                    *stale += 1;
                    if *stale <= max_connections {
                        continue;
                    }
                }
                let attempt = {
                    let entry = transient_attempts.entry(server_ptr).or_insert(0);
                    *entry += 1;
                    *entry
                };
                if attempt < MAX_TRANSIENT_ATTEMPTS {
                    if self.wait_before_retry(transient_retry_delay(attempt)) {
                        continue;
                    }
                    break;
                }
                set_server_unreachable(server_id, true);
            }

            if result.not_found_430 && server_group_of_conn > 0 {
                let miss = crate::nntp::BackboneMiss {
                    group: server_group_of_conn,
                    retention: server_retention,
                };
                if !missing.contains(&miss) {
                    missing.push(miss);
                }
            }
            gave_up += 1;
            only_430 &= result.not_found_430 && !result.transient && !result.timed_out;
            failed_ptrs.push(server_ptr);
        }

        if gave_up > 0 && only_430 && !self.is_stopped() {
            note_missing_everywhere_since(message_id, epoch);
        }
        result
    }

    /// [`Self::fetch`] through the shared nntp-rs pool: nntp-rs walks the
    /// servers by level, shares a 430 within a backend, and hands concurrent
    /// and recent requests for one article the same body (fetched once).
    /// `only_server`: ask that server alone (its nntp-rs index).
    #[cfg(unix)]
    pub(crate) fn fetch_pooled(
        &self,
        shared: &crate::nntprs_pool::Shared,
        work: nntp_rs::Work,
        priority: nntp_rs::Priority,
        message_id: &[u8],
        only_server: Option<usize>,
    ) -> FetchedArticle {
        let mut result = FetchedArticle::default();
        if self.is_stopped() {
            return result;
        }
        let end = message_id.iter().position(|&b| b == 0).unwrap_or(message_id.len());
        let msg_slice = &message_id[..end];
        let id = String::from_utf8_lossy(msg_slice).into_owned();
        while self.host.status().quota_reached && !self.is_stopped() {
            std::thread::sleep(Duration::from_millis(100));
        }
        // counted as waiting (the stream watchdog's clock stops) until nntp-rs
        // has a connection for it, and again after each attempt, as the
        // per-server path counts its wait for a connection
        let wait = self
            .wait_counter
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .map(crate::nntprs_pool::WaitMark::start);
        struct FinishWait(Option<crate::nntprs_pool::WaitMark>);
        impl Drop for FinishWait {
            fn drop(&mut self) {
                if let Some(w) = &self.0 {
                    w.finish();
                }
            }
        }
        let wait_done = FinishWait(wait.clone());
        // A fetch that joins an in-flight single-flight leader clears WaitMark
        // via LogObserver::joined_in_flight so it does not hide a stalled
        // stream from the watchdog.
        let cached = shared.pool.cached(&id).is_some();
        if only_server.is_none()
            && !cached
            && !self.bypass_known_missing.load(Ordering::Relaxed)
            && known_missing_everywhere(msg_slice)
        {
            result.not_found_430 = true;
            return result;
        }
        // before the bad list is read: a server change in between drops what
        // this fetch would record
        let bad_epoch = bad_body_epoch();
        // Servers whose copy of this article was bad are not asked again (a
        // cached body is a good one: take it). When no server is left to ask,
        // the article cannot be had here.
        let bad: Vec<usize> = if cached {
            Vec::new()
        } else {
            bad_body_servers(msg_slice)
                .into_iter()
                .filter_map(|sid| shared.index_of(sid))
                .collect()
        };
        if !bad.is_empty()
            && (only_server.is_some_and(|o| bad.contains(&o))
                || crate::nntprs_pool::every_usable_server_in(shared, &bad))
        {
            // final: every usable server is a bad one, so no blocked server is left to wait for
            result.transient = false;
            return result;
        }
        let epoch = missing_epoch();
        let mut hedged_servers: Vec<usize> = Vec::new();
        let mut hedge_retries: u32 = 0;
        let (got, recs);
        loop {
            if self.is_stopped() {
                return result;
            }
            self.hedge_requested.store(false, Ordering::SeqCst);
            self.active_server.store(usize::MAX, Ordering::SeqCst);
            let attempt_cancel = nntp_rs::CancelHandle::new();
            {
                let mut g = self.attempt_cancel.lock().unwrap_or_else(|e| e.into_inner());
                *g = attempt_cancel.clone();
            }
            if self.is_stopped() {
                attempt_cancel.cancel();
                return result;
            }
            let skip_servers =
                crate::nntprs_pool::filter_hedged_skip_servers(shared, &bad, &hedged_servers);
            let attempts = crate::nntprs_pool::AttemptLog::default();
            let started_ms = Arc::new(AtomicU64::new(0));
            let opts = nntp_rs::FetchOptions {
                skip_servers,
                cancel: Some(attempt_cancel),
                // no deadline for the whole fetch (a slot wait plus a paced body can
                // be long under a speed limit); each read waits at most ArticleTimeout
                work,
                only_server,
                priority,
                observer: Some(attempts.observer_with(
                    shared,
                    Some({
                        let active_server = Arc::clone(&self.active_server);
                        Arc::new(move || active_server.store(usize::MAX, Ordering::SeqCst))
                    }),
                    Some({
                        let active_server = Arc::clone(&self.active_server);
                        let started_ms = Arc::clone(&started_ms);
                        Arc::new(move |srv| {
                            active_server.store(srv, Ordering::SeqCst);
                            started_ms.store(crate::liveorder::now_ms().max(1), Ordering::Relaxed);
                        })
                    }),
                    wait.clone(),
                )),
                pacer: Some(nntp_rs::Pace::new(RepairPacer)),
                unthrottled: self.unthrottled.load(Ordering::Relaxed),
                ..Default::default()
            };
            let res = shared.pool.fetch_shared(&id, &opts);
            let took_recs = attempts.take();
            if !cached && res.is_ok() {
                let s = started_ms.load(Ordering::Relaxed);
                if s > 0 {
                    crate::liveorder::note_duration(crate::liveorder::now_ms().saturating_sub(s));
                }
            }
            if matches!(res, Err(nntp_rs::Error::Cancelled))
                && !self.is_stopped()
                && self.hedge_requested.swap(false, Ordering::SeqCst)
                && hedge_retries < crate::liveorder::MAX_RESTARTS
            {
                let slow_srv = self.active_server.swap(usize::MAX, Ordering::SeqCst);
                if slow_srv != usize::MAX && !hedged_servers.contains(&slow_srv) {
                    hedged_servers.push(slow_srv);
                }
                hedge_retries += 1;
                let mut l = b"Stream repair: hedging stalled article ".to_vec();
                l.extend_from_slice(msg_slice);
                l.extend_from_slice(format!(" (retry {hedge_retries})").as_bytes());
                self.host.detail(&l);
                continue;
            }
            got = res;
            recs = took_recs;
            break;
        }
        drop(wait_done);
        for a in &recs {
            // stream-repair lines name the server alone, as before
            let name = shared
                .server(a.server)
                .map(|s| s.name.to_bytes().to_vec())
                .unwrap_or_default();
            let line = match &a.outcome {
                crate::nntprs_pool::Seen::Missing | crate::nntprs_pool::Seen::Removed => {
                    let mut l = b"Stream repair: article ".to_vec();
                    l.extend_from_slice(msg_slice);
                    l.extend_from_slice(b" not available on ");
                    l.extend_from_slice(&name);
                    Some(l)
                }
                crate::nntprs_pool::Seen::Failed(why) | crate::nntprs_pool::Seen::Unreachable(why) => {
                    let mut l = b"Stream repair: article ".to_vec();
                    l.extend_from_slice(msg_slice);
                    l.extend_from_slice(b" from ");
                    l.extend_from_slice(&name);
                    l.extend_from_slice(b" failed: ");
                    l.extend_from_slice(why.as_bytes());
                    Some(l)
                }
                crate::nntprs_pool::Seen::Have => None,
            };
            if let Some(mut l) = line {
                // where a slow probe's time goes: the wait for this server's connection, then
                // its answer (soak r0071p: about 22 s per probed article across five servers)
                l.extend_from_slice(
                    format!(
                        " ({:.1} s waiting for a connection, answered in {:.1} s{})",
                        a.waited.as_secs_f64(),
                        a.took.as_secs_f64(),
                        if a.fresh { ", new connection" } else { "" }
                    )
                    .as_bytes(),
                );
                self.host.detail(&l);
            }
        }
        note_bad_bodies(shared, &recs, msg_slice, bad_epoch, b"Stream repair: ", NOT_ASKING_AGAIN, |l| {
            self.host.detail(l);
        });
        // A hot-reload retired this pool while fetch_shared() was in flight:
        // treat any non-cancelled error as retryable on the new pool rather
        // than marking missing or consuming a transient retry budget.
        if !matches!(got, Ok(_) | Err(nntp_rs::Error::Cancelled))
            && !self.is_stopped()
            && shared.is_retired()
        {
            result.transient = true;
            result.retry = true;
            return result;
        }
        match got {
            Ok(d) => {
                if d.format == nntp_rs::Format::Yenc && d.part_end >= d.part_begin && !d.data.is_empty() {
                    result.offset = i64::try_from(d.offset).unwrap_or(0);
                    result.file_size = i64::try_from(d.file_size).unwrap_or(0);
                    result.data = d.data.clone();
                    result.filename = d.filename.as_bytes().to_vec();
                    result.success = true;
                    if let Some(srv) = shared.server(d.server) {
                        set_server_unreachable(srv.id, false);
                    }
                } else {
                    let mut l = b"Stream repair: article ".to_vec();
                    l.extend_from_slice(msg_slice);
                    l.extend_from_slice(b" failed decoding");
                    self.host.detail(&l);
                }
            }
            Err(nntp_rs::Error::NotFound) => {
                // a server skipped for its bad copy was not asked: no 430 proof
                result.not_found_430 =
                    bad.is_empty() && recs.iter().any(|r| r.outcome == crate::nntprs_pool::Seen::Missing);
                // only on the current pool: a fetch that finished on a retired
                // one must not mark the new servers' articles missing
                if !self.is_stopped()
                    && only_server.is_none()
                    && crate::nntprs_pool::shared().is_some_and(|now| std::ptr::eq(&*now, shared))
                    // a server skipped for its bad body was not asked: a 430 of
                    // its backbone sibling must not stand in for it; and require
                    // live attempts so cached 451s are never promoted to KNOWN_MISSING
                    && bad.is_empty()
                    && !recs.is_empty()
                    && crate::nntprs_pool::missing_everywhere_for(shared, &id, None, &recs)
                {
                    note_missing_everywhere_since(message_id, epoch);
                }
            }
            Err(nntp_rs::Error::Unavailable)
                if crate::nntprs_pool::missing_on_usable_for(shared, &id, None, &recs) =>
            {
                // every server switched on said 430 (or 451); switched-off ones were
                // never asked. Only an all-430 answer is 430 proof, and none
                // when a server was skipped for its bad body.
                result.not_found_430 =
                    bad.is_empty() && recs.iter().all(|r| r.outcome == crate::nntprs_pool::Seen::Missing);
            }
            Err(nntp_rs::Error::Timeout(_)) => {
                result.transient = true;
                result.timed_out = true;
            }
            Err(nntp_rs::Error::Cancelled) => {}
            Err(nntp_rs::Error::Unavailable) => {
                // no server could be asked just now (blocked or paused)
                result.transient = true;
                result.retry = true;
            }
            Err(nntp_rs::Error::Decode(_)) => {
                // A body that did not decode is final on its server (asking it
                // again brings the same bytes); a retry, which skips it, helps
                // only if another server failed for a passing reason, was
                // passed over while blocked, or a joined single-flight leader's
                // failure left other usable servers unrecorded here.
                result.transient = crate::nntprs_pool::other_server_failed_passingly(&recs)
                    || crate::nntprs_pool::unasked_server_may_return(shared, &recs, &bad)
                    || (recs.is_empty() && !crate::nntprs_pool::every_usable_server_in(shared, &bad));
            }
            Err(nntp_rs::Error::TooLarge { .. }) => {
                // larger than this caller takes, on every server
            }
            Err(e) => {
                result.transient = e.is_retryable();
            }
        }
        result
    }

    pub fn fetch_from_connection(
        &self,
        conn: ConnHandle,
        message_id: &[u8],
        groups: &[Vec<u8>],
    ) -> FetchedArticle {
        self.fetch_from_connection_with_meta(conn, None, message_id, groups)
    }

    fn fetch_from_connection_with_meta(
        &self,
        conn: ConnHandle,
        known_meta: Option<(&[u8], bool)>,
        message_id: &[u8],
        groups: &[Vec<u8>],
    ) -> FetchedArticle {
        let mut result = FetchedArticle::default();
        if self.is_stopped() || conn.is_none() {
            return result;
        }

        let owned_name;
        let (server_name, join_group): (&[u8], bool) = match known_meta {
            Some((name, jg)) => (name, jg),
            None => {
                let srv = self.host.conn_server(conn).unwrap_or_default();
                owned_name = srv.name;
                (&owned_name, srv.join_group)
            }
        };
        let connected = self.host.connect(conn);

        let msg_clean_end = message_id
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(message_id.len());
        let msg_slice = &message_id[..msg_clean_end];

        if !connected {
            let mut log = b"Stream repair: could not connect to ".to_vec();
            log.extend_from_slice(server_name);
            self.host.detail(&log);
            result.transient = true;
            return result;
        }

        // the connection goes back to the pool with its own timeout
        struct IoTimeout(&'static dyn NntpHost, ConnHandle);
        impl Drop for IoTimeout {
            fn drop(&mut self) {
                self.0.set_io_timeout(self.1, 0);
            }
        }
        self.host.set_io_timeout(conn, stream_reply_timeout_secs());
        let _io_timeout = IoTimeout(self.host, conn);

        let disconnect = || self.host.disconnect(conn);

        if join_group {
            let join_started = Instant::now();
            let mut joined_resp: Option<Vec<u8>> = None;
            for group in groups {
                if let Some(resp) = self.host.join_group(conn, group) {
                    let is_ok = resp.first() == Some(&b'2');
                    joined_resp = Some(resp);
                    if is_ok {
                        break;
                    }
                } else {
                    joined_resp = None;
                }
            }
            let joined_ok = joined_resp
                .as_ref()
                .is_some_and(|r| r.first() == Some(&b'2'));
            if !joined_ok {
                let mut log = b"Stream repair: could not join groups on ".to_vec();
                log.extend_from_slice(server_name);
                log.extend_from_slice(b" for ");
                log.extend_from_slice(msg_slice);
                self.host.detail(&log);
                result.transient = joined_resp.is_none();
                result.timed_out = result.transient && read_timed_out(join_started.elapsed());
                if result.transient {
                    disconnect();
                }
                return result;
            }
        }

        let mut body_cmd = Vec::with_capacity(msg_slice.len() + 8);
        body_cmd.extend_from_slice(b"BODY ");
        body_cmd.extend_from_slice(msg_slice);
        body_cmd.extend_from_slice(b"\r\n");
        let requested = Instant::now();
        let Some(resp) = self.host.request(conn, &body_cmd) else {
            let mut log = b"Stream repair: no response from ".to_vec();
            log.extend_from_slice(server_name);
            log.extend_from_slice(b" for ");
            log.extend_from_slice(msg_slice);
            log.extend_from_slice(format!(" after {}s", requested.elapsed().as_secs()).as_bytes());
            self.host.detail(&log);
            disconnect();
            result.transient = true;
            result.timed_out = read_timed_out(requested.elapsed());
            return result;
        };
        if resp.first() != Some(&b'2') {
            result.not_found_430 = resp.starts_with(b"430");
            let mut log = b"Stream repair: article ".to_vec();
            log.extend_from_slice(msg_slice);
            log.extend_from_slice(b" not available on ");
            log.extend_from_slice(server_name);
            self.host.detail(&log);
            return result;
        }

        let mut decoder = Decoder::new(yenc_decode_piece, yenc_crc);
        decoder.clear();
        decoder.crc_check = true;
        decoder.raw_mode = false;

        let read_chunk = self.host.status().read_chunk;
        let mut recv_buf = vec![0u8; read_chunk + 128];
        let mut raw_bytes: i64 = 0;
        let mut decoded_bytes: i64 = 0;

        // Time held back by the speed limit counts against neither deadline.
        let mut progress_mark = requested;
        let mut throttled = Duration::ZERO;
        let mut throttled_total = Duration::ZERO;
        while !self.is_stopped() && !decoder.eof {
            let st0 = self.host.status();
            if st0.quota_reached {
                disconnect();
                result.retry = true;
                return result;
            }
            let throttle_started = Instant::now();
            while !self.is_stopped() {
                let st_lim = self.host.status();
                if st_lim.quota_reached
                    || st_lim.speed_limit <= 0
                    || self.unthrottled.load(Ordering::Relaxed)
                    || (st_lim.cur_speed <= st_lim.speed_limit
                        && st_lim.mom_speed <= st_lim.speed_limit)
                {
                    break;
                }
                REPAIR_WAITED_AT_MS.store(unix_now_ms(), Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(10));
            }
            throttled += throttle_started.elapsed();
            throttled_total += throttle_started.elapsed();
            if self.host.status().quota_reached {
                disconnect();
                result.retry = true;
                return result;
            }
            if self.is_stopped() {
                break;
            }

            // A stalled or trickling connection held one cross-pack read (and every article
            // queued behind it) for 205 s until the stream timeout gave the repair up. Retried
            // elsewhere instead. Slow but steady links keep going.
            let working = requested.elapsed().saturating_sub(throttled_total);
            if article_too_slow(
                progress_mark.elapsed().saturating_sub(throttled),
                working,
                raw_bytes,
                Duration::from_secs(stream_reply_timeout_secs().max(1) as u64),
            ) {
                let mut log = b"Stream repair: ".to_vec();
                log.extend_from_slice(server_name);
                log.extend_from_slice(b" too slow for ");
                log.extend_from_slice(msg_slice);
                log.extend_from_slice(
                    format!(" ({} s); retrying it elsewhere", working.as_secs()).as_bytes(),
                );
                self.host.detail(&log);
                disconnect();
                return FetchedArticle {
                    transient: true,
                    timed_out: true,
                    ..Default::default()
                };
            }
            let read_started = Instant::now();
            // An empty read makes no progress and a length past the buffer would make the decoder
            // read out of bounds: treat either like a lost connection.
            let read = self.host.read(conn, &mut recv_buf[..read_chunk]);
            let Some(len) = read.filter(|&n| n > 0 && n <= read_chunk) else {
                let mut log = b"Stream repair: connection to ".to_vec();
                log.extend_from_slice(server_name);
                log.extend_from_slice(b" lost while fetching ");
                log.extend_from_slice(msg_slice);
                self.host.detail(&log);
                disconnect();
                return FetchedArticle {
                    transient: true,
                    timed_out: read_timed_out(read_started.elapsed()),
                    ..Default::default()
                };
            };
            progress_mark = Instant::now();
            throttled = Duration::ZERO;

            if !article_fetch_add_raw_bytes(&mut raw_bytes, len as i64) {
                let mut log = b"Stream repair: article ".to_vec();
                log.extend_from_slice(msg_slice);
                log.extend_from_slice(b" from ");
                log.extend_from_slice(server_name);
                log.extend_from_slice(b" exceeded the wire-size limit");
                self.host.detail(&log);
                disconnect();
                return result;
            }

            let decoded_len = decoder.decode_buffer(&mut recv_buf, len);
            let declared_range_known =
                decoder.begin_pos > 0 && decoder.end_pos >= decoder.begin_pos && decoder.size > 0;
            if !article_fetch_header_within_limit(raw_bytes, declared_range_known) {
                let mut log = b"Stream repair: article ".to_vec();
                log.extend_from_slice(msg_slice);
                log.extend_from_slice(b" from ");
                log.extend_from_slice(server_name);
                log.extend_from_slice(b" exceeded the yEnc-header limit");
                self.host.detail(&log);
                disconnect();
                return result;
            }
            if declared_range_known
                && !article_fetch_add_decoded_bytes(
                    &mut decoded_bytes,
                    decoded_len as i64,
                    decoder.begin_pos,
                    decoder.end_pos,
                    decoder.size,
                )
            {
                let mut log = b"Stream repair: article ".to_vec();
                log.extend_from_slice(msg_slice);
                log.extend_from_slice(b" from ");
                log.extend_from_slice(server_name);
                log.extend_from_slice(b" exceeded its declared decoded range");
                self.host.detail(&log);
                disconnect();
                return result;
            }
            if decoded_len > 0 {
                result.data.extend_from_slice(&recv_buf[..decoded_len]);
            }
        }

        if self.is_stopped() {
            disconnect();
            return result;
        }

        let status = decoder.check();
        if status != Status::Finished
            || decoder.format != Format::Yenc
            || decoder.begin_pos <= 0
            || decoder.end_pos <= 0
            || result.data.is_empty()
        {
            let mut log = b"Stream repair: article ".to_vec();
            log.extend_from_slice(msg_slice);
            log.extend_from_slice(b" from ");
            log.extend_from_slice(server_name);
            log.extend_from_slice(b" failed decoding");
            self.host.detail(&log);
            // only a copy whose bytes are wrong is remembered: one cut short
            // or without yEnc data may be a passing fault
            result.bad_body = matches!(status, Status::CrcError | Status::InvalidSize);
            return result;
        }

        result.offset = decoder.begin_pos - 1;
        result.file_size = decoder.size;
        result.success = (result.data.len() as i64) == decoder.end_pos - decoder.begin_pos + 1;
        // shorter or longer than its =ypart range: the stored copy is bad
        result.bad_body = !result.success;
        result
    }
}

struct BatchPoolState {
    worker_count: i32,
    wait_counter: Option<Arc<AtomicI32>>,
    inline_fetcher: Arc<ArticleFetcher>,
    worker_fetchers: Vec<Arc<ArticleFetcher>>,
}

/// Native Rust equivalent of `ArticleBatchFetcher` in `Util.h`, pairing
/// [`crate::nntp::ArticleBatchFetcher`] with a pool of [`ArticleFetcher`]s.
pub struct BatchFetcherPool {
    host: &'static dyn NntpHost,
    state: Arc<Mutex<BatchPoolState>>,
    batch: ArticleBatchFetcher,
    /// Article bytes received since the last [`Self::take_fetched_bytes`], also those of a
    /// batch cancelled before they were read.
    fetched_bytes: Arc<AtomicU64>,
    /// Batched first or last volume articles ([`BatchRequest::edge`]) answered gone from every
    /// server, counted as each answer arrives.
    edge_misses: Arc<AtomicU64>,
}

impl BatchFetcherPool {
    pub fn new(host: &'static dyn NntpHost) -> Self {
        let state = Arc::new(Mutex::new(BatchPoolState {
            worker_count: 0,
            wait_counter: None,
            inline_fetcher: Arc::new(ArticleFetcher::new(host)),
            worker_fetchers: Vec::new(),
        }));
        let state_fetch = Arc::clone(&state);
        let state_stop = Arc::clone(&state);
        let fetched_bytes = Arc::new(AtomicU64::new(0));
        let fetched_count = Arc::clone(&fetched_bytes);
        let edge_misses = Arc::new(AtomicU64::new(0));
        let edge_missed = Arc::clone(&edge_misses);
        let stop_hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            if let Ok(guard) = state_stop.lock() {
                guard.inline_fetcher.stop();
                for wf in &guard.worker_fetchers {
                    wf.stop();
                }
            }
        });
        let state_hedge = Arc::clone(&state);
        let batch = ArticleBatchFetcher::new(
            move |worker_idx, req: &BatchRequest| {
                let fetcher = {
                    let guard = state_fetch.lock().unwrap();
                    if worker_idx != usize::MAX && worker_idx < guard.worker_fetchers.len() {
                        Arc::clone(&guard.worker_fetchers[worker_idx])
                    } else {
                        Arc::clone(&guard.inline_fetcher)
                    }
                };
                let fetched = fetcher.fetch(&req.message_id, &req.groups);
                fetched_count.fetch_add(fetched.data.len() as u64, Ordering::Relaxed);
                if req.edge
                    && !fetched.success
                    && fetched.not_found_430
                    && !fetched.transient
                    && !fetched.timed_out
                    && known_missing_everywhere(&req.message_id)
                {
                    edge_missed.fetch_add(1, Ordering::SeqCst);
                }
                Ok(BatchFetchedArticle {
                    data: fetched.data,
                    offset: fetched.offset,
                    file_size: fetched.file_size,
                    success: fetched.success,
                    retry: fetched.retry,
                    transient: fetched.transient,
                    filename: fetched.filename,
                })
            },
            Some(stop_hook),
        )
        .with_hedge_hook(Arc::new(move |worker_idx| {
            let fetcher = state_hedge.lock().ok().and_then(|guard| {
                if worker_idx != usize::MAX && worker_idx < guard.worker_fetchers.len() {
                    Some(Arc::clone(&guard.worker_fetchers[worker_idx]))
                } else if worker_idx == usize::MAX {
                    Some(Arc::clone(&guard.inline_fetcher))
                } else {
                    None
                }
            });
            if let Some(f) = fetcher {
                f.request_hedge();
            }
        }));
        Self { host, state, batch, fetched_bytes, edge_misses }
    }

    /// The counter of batched edge articles answered gone everywhere
    /// ([`BatchRequest::edge`]): a watchdog sees a donor answering through it.
    pub fn edge_misses(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.edge_misses)
    }

    /// The counter of article bytes received: a watchdog sees donor bytes arrive
    /// through it (its value drops when [`Self::take_fetched_bytes`] takes them).
    pub fn fetched_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.fetched_bytes)
    }

    /// Article bytes received since the last call, and resets the count.
    pub fn take_fetched_bytes(&self) -> u64 {
        self.fetched_bytes.swap(0, Ordering::Relaxed)
    }

    pub fn worker_count(&self) -> i32 {
        self.state.lock().map_or(0, |g| g.worker_count)
    }

    pub fn set_worker_count(&self, worker_count: i32) {
        if let Ok(mut guard) = self.state.lock() {
            guard.worker_count = worker_count;
        }
        self.batch.set_worker_count(worker_count);
    }

    /// Raises the worker count mid-batch: the added workers join the batch running now.
    pub fn raise_worker_count(&self, worker_count: i32) {
        if worker_count <= self.worker_count() {
            return;
        }
        if let Ok(mut guard) = self.state.lock() {
            guard.worker_count = worker_count;
        }
        self.ensure_worker_fetchers();
        self.batch.raise_worker_count(worker_count);
    }

    pub fn set_wait_counter(&self, counter: Option<Arc<AtomicI32>>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.wait_counter = counter.clone();
            guard.inline_fetcher.set_wait_counter(counter.clone());
            for wf in &guard.worker_fetchers {
                wf.set_wait_counter(counter.clone());
            }
        }
    }

    fn ensure_worker_fetchers(&self) {
        if let Ok(mut guard) = self.state.lock() {
            let target = guard.worker_count.max(0) as usize;
            let wc = guard.wait_counter.clone();
            while guard.worker_fetchers.len() < target {
                let wf = Arc::new(ArticleFetcher::new(self.host));
                wf.set_wait_counter(wc.clone());
                guard.worker_fetchers.push(wf);
            }
        }
    }

    pub fn begin(&self, requests: Vec<BatchRequest>) {
        self.ensure_worker_fetchers();
        self.batch.begin(requests);
    }

    pub fn next(&self) -> Option<BatchFetchedArticle> {
        self.batch.next()
    }

    pub fn next_ready(&self) -> Option<(usize, BatchFetchedArticle)> {
        self.batch.next_ready()
    }

    pub fn cancel_remaining(&self) {
        self.batch.cancel_remaining();
    }

    pub fn stop(&self) {
        self.batch.stop();
    }

    pub fn reset(&self) {
        self.batch.reset();
        if let Ok(guard) = self.state.lock() {
            guard.inline_fetcher.reset();
            for wf in &guard.worker_fetchers {
                wf.reset();
            }
        }
    }
}

/// Port of `TwinCheck::FetchEntry`: fetches and reassembles `entry` segments up to `max_size`.
pub fn fetch_entry(
    fetcher: &ArticleFetcher,
    entry: &NzbEntry,
    max_size: i64,
    is_stopped: impl Fn() -> bool,
) -> Option<Vec<u8>> {
    let groups: Vec<Vec<u8>> = entry.groups.iter().map(|g| g.as_bytes().to_vec()).collect();
    let mut data = Vec::new();
    for (_, seg_id) in &entry.segments {
        if is_stopped() {
            return None;
        }
        let part = fetcher.fetch(seg_id.as_bytes(), &groups);
        if !part.success
            || part.offset < 0
            || part.offset.saturating_add(part.data.len() as i64) > max_size
        {
            continue;
        }
        let off = part.offset as usize;
        let end_len = off + part.data.len();
        if end_len > data.len() {
            data.resize(end_len, 0);
        }
        data[off..end_len].copy_from_slice(&part.data);
    }
    (!data.is_empty()).then_some(data)
}

#[derive(Clone, Debug)]
pub struct DonorParsedFile {
    pub filename: Vec<u8>,
    pub subject: Vec<u8>,
    pub size: i64,
    pub par_file: bool,
    pub total_articles: i32,
    pub groups: Arc<Vec<Vec<u8>>>,
    pub article_parts: Vec<i32>,
    pub article_sizes: Vec<i32>,
    pub article_msg_ids: Vec<Vec<u8>>,
    pub steps_hash: u64,
}

#[derive(Clone, Debug)]
pub struct DonorParsedNzb {
    pub files: Vec<DonorParsedFile>,
}

/// In-memory port of `DupeArticleFallback::ParseDonorNzb` using [`NzbFileParser::parse_file`]
/// directly without writing or discarding temporary `<QueueDir>/f<id>` disk-state files.
#[cfg(unix)]
pub fn parse_donor_nzb_file(
    queued_filename: &[u8],
    par_ignore_ext: &[u8],
    mut detail_log: impl FnMut(&[u8]),
) -> Option<DonorParsedNzb> {
    if queued_filename.is_empty()
        || !crate::fsops::file_exists(queued_filename, &crate::fsops::posix_stat)
    {
        return None;
    }

    let mut classes = [0u16; 256];
    let mut lower = [0i32; 384];
    for c in 0..256i32 {
        let sp = if unsafe { libc::isspace(c) } != 0 {
            1u16
        } else {
            0
        };
        let dg = if unsafe { libc::isdigit(c) } != 0 {
            2u16
        } else {
            0
        };
        classes[c as usize] = sp | dg;
    }
    for c in -128..256i32 {
        lower[(c + 128) as usize] = if c < 0 {
            c
        } else {
            unsafe { libc::tolower(c) }
        };
    }
    let ct = Ctype {
        classes: &classes,
        space: 1,
        digit: 2,
        lower: &lower,
        char_signed: (c_char::MIN as i32) != 0,
    };

    let mut parser = NzbFileParser::new(queued_filename);
    let mut next_temp_id = 0i32;
    let ok = parser.parse_file(
        par_ignore_ext,
        &ct,
        || {
            next_temp_id = next_temp_id.wrapping_add(1);
            next_temp_id
        },
        |subj, fname| {
            let mut m1 = b"Extracting a filename from Subject ".to_vec();
            m1.extend_from_slice(subj.to_bytes());
            detail_log(&m1);
            let mut m2 = b"Extracted Filename: ".to_vec();
            m2.extend_from_slice(fname.to_bytes());
            detail_log(&m2);
        },
        Some(|filenames: &[*const c_char], indices: &mut [usize]| {
            indices.sort_by(|&a, &b| {
                let sa = if filenames[a].is_null() {
                    &[][..]
                } else {
                    unsafe { CStr::from_ptr(filenames[a]).to_bytes() }
                };
                let sb = if filenames[b].is_null() {
                    &[][..]
                } else {
                    unsafe { CStr::from_ptr(filenames[b]).to_bytes() }
                };
                sb.cmp(sa)
            });
        }),
    );

    if !ok {
        let mut msg = b"Could not parse duplicate nzb-file ".to_vec();
        msg.extend_from_slice(queued_filename);
        detail_log(&msg);
        return None;
    }

    let mut files = Vec::with_capacity(parser.files.len());
    for f in parser.files {
        let article_sizes: Vec<i32> = f.article_sizes.iter().map(|&s| s as i32).collect();
        let sh = article_size_steps_hash(&article_sizes);
        let groups = Arc::new(
            f.groups
                .into_iter()
                .map(|g| g.into_bytes())
                .collect::<Vec<Vec<u8>>>(),
        );
        let article_msg_ids = f
            .article_msg_ids
            .into_iter()
            .map(|m| m.into_bytes())
            .collect();
        files.push(DonorParsedFile {
            filename: f.filename.into_bytes(),
            subject: f.subject.into_bytes(),
            size: f.size,
            par_file: f.par_file,
            total_articles: f.total_articles,
            groups,
            article_parts: f.article_parts,
            article_sizes,
            article_msg_ids,
            steps_hash: sh,
        });
    }
    Some(DonorParsedNzb { files })
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_miss_from_before_a_server_change_is_dropped() {
        // a fetch that began in an older epoch (no global forget here: other
        // tests share the set)
        let stale = missing_epoch().wrapping_sub(1);
        note_missing_everywhere_since(b"<km-epoch-old@x>", stale);
        assert!(!known_missing_everywhere(b"<km-epoch-old@x>"));
    }
    use super::*;

    #[test]
    fn a_slow_but_steady_article_is_kept_and_a_trickle_is_dropped() {
        let limit = Duration::from_secs(60);
        let s = Duration::from_secs;
        // 8 KB/s for 94 s: still downloading
        assert!(!article_too_slow(s(1), s(94), 94 * 8 * 1024, limit));
        // under 4 KB/s past the limit: trickling
        assert!(article_too_slow(s(1), s(90), 90 * 1024, limit));
        // nothing for over the limit since the last chunk
        assert!(article_too_slow(s(61), s(61), 1 << 20, limit));
        // early on, a slow start is not judged
        assert!(!article_too_slow(s(30), s(30), 0, limit));
    }

    #[test]
    fn the_download_yields_beyond_a_quarter_only_while_repair_waits() {
        let limit = 4_000_000;
        // no limit, or under it with nothing waiting: go
        assert!(!download_should_yield(0, 9e9 as i64, 9e9 as i64, 0, true));
        assert!(!download_should_yield(limit, 3_900_000, 3_900_000, 0, false));
        // over the limit: always wait
        assert!(download_should_yield(limit, 4_100_000, 100, 0, false));
        // repair waiting: the download keeps a quarter of its own, counted without repair bytes
        assert!(download_should_yield(limit, 3_000_000, 1_100_000, 0, true));
        assert!(!download_should_yield(limit, 3_000_000, 3_900_000, 3_000_000, true));
        assert!(download_should_yield(limit, 3_000_000, 3_900_000, 2_000_000, true));
    }

    #[test]
    fn articles_missing_everywhere_are_remembered_with_or_without_brackets() {
        assert!(!known_missing_everywhere(b"<km-test-1@x>"));
        note_missing_everywhere(b"<km-test-1@x>");
        assert!(known_missing_everywhere(b"km-test-1@x"));
        assert!(known_missing_everywhere(b"<km-test-1@x>"));
        note_missing_everywhere(b"km-test-2@x");
        assert!(known_missing_everywhere(b"<km-test-2@x>"));
        assert!(!known_missing_everywhere(b"km-test-3@x"));
        note_missing_everywhere(b"<>");
        assert!(!known_missing_everywhere(b""));
    }

    #[test]
    fn articles_missing_everywhere_expire() {
        let mut set = KnownMissing::new();
        let t0 = Instant::now();
        note_missing_at(&mut set, b"a@x", t0);
        assert!(known_missing_at(
            &mut set,
            b"a@x",
            t0 + KNOWN_MISSING_TTL / 2
        ));
        assert!(!known_missing_at(&mut set, b"a@x", t0 + KNOWN_MISSING_TTL));
        assert!(set.is_empty());
    }

    fn yenc_encode_single_part(payload: &[u8]) -> Vec<u8> {
        let crc = yenc_crc(payload, 0);
        let mut out = format!(
            "=ybegin part=1 total=1 line=128 size={} name=test.bin\r\n=ypart begin=1 end={}\r\n",
            payload.len(),
            payload.len()
        )
        .into_bytes();
        for &b in payload {
            let enc = b.wrapping_add(42);
            if matches!(enc, 0 | b'\n' | b'\r' | b'=') {
                out.push(b'=');
                out.push(enc.wrapping_add(64));
            } else {
                out.push(enc);
            }
        }
        out.extend_from_slice(
            format!(
                "\r\n=yend size={} part=1 pcrc32={crc:08x}\r\n.\r\n",
                payload.len()
            )
            .as_bytes(),
        );
        out
    }

    static TEST_WIRE_PAYLOAD: OnceLock<Vec<u8>> = OnceLock::new();
    static TEST_READ_POS: AtomicI32 = AtomicI32::new(0);

    fn mock_server() -> ServerInfo {
        ServerInfo {
            handle: ServerHandle(0x1000),
            active: true,
            id: 7,
            max_connections: 4,
            name: b"mock.nntp".to_vec(),
            ..Default::default()
        }
    }

    /// One server whose single article streams `TEST_WIRE_PAYLOAD`.
    struct MockHost;

    impl NntpHost for MockHost {
        fn status(&self) -> HostStatus {
            HostStatus {
                read_chunk: 64,
                server_count: 1,
                ..Default::default()
            }
        }
        fn server(&self, _index: usize) -> Option<ServerInfo> {
            Some(mock_server())
        }
        fn get_connection(&self, _level: i32, _excluded: &[ServerHandle]) -> Option<ConnInfo> {
            Some(ConnInfo {
                conn: ConnHandle(0x2000),
                reused: false,
                server: mock_server(),
            })
        }
        fn release(&self, _conn: ConnHandle, _keep_connected: bool) {}
        fn conn_server(&self, _conn: ConnHandle) -> Option<ServerInfo> {
            Some(mock_server())
        }
        fn connect(&self, _conn: ConnHandle) -> bool {
            true
        }
        fn join_group(&self, _conn: ConnHandle, _group: &[u8]) -> Option<Vec<u8>> {
            None
        }
        fn request(&self, _conn: ConnHandle, _cmd: &[u8]) -> Option<Vec<u8>> {
            Some(b"222 0 <seg1@test> body".to_vec())
        }
        fn read(&self, _conn: ConnHandle, buf: &mut [u8]) -> Option<usize> {
            let wire = TEST_WIRE_PAYLOAD.get().unwrap();
            let pos = TEST_READ_POS.load(Ordering::SeqCst) as usize;
            if pos >= wire.len() {
                return None;
            }
            let take = (wire.len() - pos).min(buf.len());
            buf[..take].copy_from_slice(&wire[pos..pos + take]);
            TEST_READ_POS.store((pos + take) as i32, Ordering::SeqCst);
            Some(take)
        }
        fn disconnect(&self, _conn: ConnHandle) {}
        fn cancel(&self, _conn: ConnHandle) {}
        fn set_io_timeout(&self, _conn: ConnHandle, _secs: i32) {}
        fn detail(&self, _msg: &[u8]) {}
    }

    #[test]
    fn article_fetcher_decodes_yenc_stream_and_reassembles_entry() {
        let expected = b"Hello from Rust ArticleFetcher yEnc test payload!";
        let _ = TEST_WIRE_PAYLOAD.set(yenc_encode_single_part(expected));
        TEST_READ_POS.store(0, Ordering::SeqCst);

        let fetcher = ArticleFetcher::new(&MockHost);
        let entry = NzbEntry {
            subject: "\"test.bin\" yEnc (1/1)".to_string(),
            filename: "test.bin".to_string(),
            groups: vec!["alt.binaries.test".to_string()],
            segments: vec![(expected.len() as u64, "<seg1@test>".to_string())],
        };
        let got = fetch_entry(&fetcher, &entry, 1024 * 1024, || false).expect("fetched entry");
        assert_eq!(got, expected);
    }

    static SILENT_REQUESTS: AtomicI32 = AtomicI32::new(0);
    static SILENT_TIMEOUTS: Mutex<Vec<c_int>> = Mutex::new(Vec::new());

    /// One server whose connections are reused and never answer `BODY`.
    struct SilentHost;

    impl NntpHost for SilentHost {
        fn status(&self) -> HostStatus {
            MockHost.status()
        }
        fn server(&self, _index: usize) -> Option<ServerInfo> {
            Some(ServerInfo {
                id: 9,
                ..mock_server()
            })
        }
        fn get_connection(&self, level: i32, excluded: &[ServerHandle]) -> Option<ConnInfo> {
            let mut got = MockHost.get_connection(level, excluded)?;
            got.reused = true;
            got.server.id = 9;
            Some(got)
        }
        fn release(&self, _conn: ConnHandle, _keep_connected: bool) {}
        fn conn_server(&self, conn: ConnHandle) -> Option<ServerInfo> {
            MockHost.conn_server(conn)
        }
        fn connect(&self, _conn: ConnHandle) -> bool {
            true
        }
        fn join_group(&self, _conn: ConnHandle, _group: &[u8]) -> Option<Vec<u8>> {
            None
        }
        fn request(&self, _conn: ConnHandle, _cmd: &[u8]) -> Option<Vec<u8>> {
            SILENT_REQUESTS.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(TIMED_OUT_AFTER + Duration::from_millis(30));
            None
        }
        fn read(&self, conn: ConnHandle, buf: &mut [u8]) -> Option<usize> {
            MockHost.read(conn, buf)
        }
        fn disconnect(&self, _conn: ConnHandle) {}
        fn cancel(&self, _conn: ConnHandle) {}
        fn set_io_timeout(&self, _conn: ConnHandle, secs: i32) {
            SILENT_TIMEOUTS.lock().unwrap().push(secs);
        }
        fn detail(&self, _msg: &[u8]) {}
    }

    #[test]
    fn an_article_that_never_answers_gets_two_tries_not_a_stale_retry_per_connection() {
        let fetcher = ArticleFetcher::new(&SilentHost);
        let started = Instant::now();
        let got = fetcher.fetch(b"<silent@test>", &[b"alt.binaries.test".to_vec()]);

        assert!(!got.success);
        assert!(got.timed_out);
        // one retry on another connection, then the server is out for this article: no
        // max_connections stale retries and no growing retry delays
        assert_eq!(SILENT_REQUESTS.load(Ordering::SeqCst), MAX_TIMED_OUT_TRIES);
        assert!(started.elapsed() < Duration::from_secs(1));
        // sitting on one article does not make the server unreachable for every other fetch
        assert!(!server_unreachable(9));
        // each try shortens the wait and gives the connection back with its own timeout
        let timeouts = SILENT_TIMEOUTS.lock().unwrap().clone();
        let short = stream_reply_timeout_secs();
        assert!(short > 0 && short <= STREAM_REPLY_TIMEOUT_SECS);
        assert_eq!(timeouts, vec![short, 0, short, 0]);
    }

    #[test]
    fn a_bad_body_is_remembered_per_article_and_server_until_it_expires() {
        let mut set = BadBodies::new();
        let t0 = Instant::now();
        assert!(note_bad_body_at(&mut set, b"bb@x", 3, t0));
        // the same server again: not new (logged once)
        assert!(!note_bad_body_at(&mut set, b"bb@x", 3, t0));
        assert!(note_bad_body_at(&mut set, b"bb@x", 5, t0));
        assert_eq!(bad_body_servers_at(&mut set, b"bb@x", t0 + BAD_BODY_TTL / 2), vec![3, 5]);
        assert!(bad_body_servers_at(&mut set, b"other@x", t0).is_empty());
        assert!(bad_body_servers_at(&mut set, b"bb@x", t0 + BAD_BODY_TTL).is_empty());
        assert!(set.is_empty());
        // an expired entry starts over when noted again
        note_bad_body_at(&mut set, b"bb2@x", 3, t0);
        assert!(note_bad_body_at(&mut set, b"bb2@x", 4, t0 + BAD_BODY_TTL));
        assert_eq!(bad_body_servers_at(&mut set, b"bb2@x", t0 + BAD_BODY_TTL), vec![4]);
        // each server keeps its own time: one noted later does not expire with
        // the first
        note_bad_body_at(&mut set, b"bb3@x", 3, t0);
        note_bad_body_at(&mut set, b"bb3@x", 5, t0 + BAD_BODY_TTL / 2);
        assert_eq!(bad_body_servers_at(&mut set, b"bb3@x", t0 + BAD_BODY_TTL), vec![5]);
        assert!(bad_body_servers_at(&mut set, b"bb3@x", t0 + BAD_BODY_TTL * 3 / 2).is_empty());
    }

    #[test]
    fn the_bad_body_memo_is_bounded() {
        let mut set = BadBodies::new();
        let t0 = Instant::now();
        for i in 0..BAD_BODY_CAP {
            note_bad_body_at(&mut set, format!("cap{i}@x").as_bytes(), 1, t0);
        }
        assert_eq!(set.len(), BAD_BODY_CAP);
        note_bad_body_at(&mut set, b"one-more@x", 1, t0);
        assert!(set.len() <= BAD_BODY_CAP);
        assert_eq!(bad_body_servers_at(&mut set, b"one-more@x", t0), vec![1]);
    }

    #[test]
    fn a_bad_body_is_noted_with_or_without_brackets_and_dropped_after_a_server_change() {
        // no server pool install (another test's) forgets the memo meanwhile
        let _held = BAD_BODY_TEST_LOCK.read().unwrap_or_else(|e| e.into_inner());
        let epoch = bad_body_epoch();
        assert!(note_bad_body_since(b"<bb-global-1@x>", 21, epoch));
        assert!(!note_bad_body_since(b"bb-global-1@x", 21, epoch));
        assert_eq!(bad_body_servers(b"bb-global-1@x"), vec![21]);
        assert_eq!(bad_body_servers(b"<bb-global-1@x>"), vec![21]);
        // a fetch that began before a server change records nothing
        assert!(!note_bad_body_since(b"<bb-global-2@x>", 21, epoch.wrapping_sub(1)));
        assert!(bad_body_servers(b"<bb-global-2@x>").is_empty());
        assert!(!note_bad_body_since(b"<>", 21, epoch));
    }

    #[test]
    fn a_decode_failure_is_not_a_passing_failure() {
        use crate::nntprs_pool::{FailKind, Rec, Seen};
        let rec = |outcome: Seen, fail: Option<FailKind>| Rec {
            server: 0,
            outcome,
            fail,
            reply: None,
            wire_bytes: 0,
            fresh: false,
            connected: true,
            waited: std::time::Duration::ZERO,
            took: std::time::Duration::ZERO,
        };
        let crc = rec(
            Seen::Failed("article did not decode: CrcError".into()),
            Some(FailKind::Decode(nntp_rs::decoder::Status::CrcError)),
        );
        let missing = rec(Seen::Missing, None);
        // soak r0075p: one server's body failed its CRC, every other said 430
        assert!(!crate::nntprs_pool::other_server_failed_passingly(&[
            crc.clone(),
            missing.clone(),
            missing.clone()
        ]));
        // a server that timed out may still have it: ask again (without the bad one)
        let timeout = rec(Seen::Failed("timeout".into()), Some(FailKind::Timeout));
        assert!(crate::nntprs_pool::other_server_failed_passingly(&[crc, missing, timeout]));
    }

    static CRCBAD_REQUESTS: AtomicI32 = AtomicI32::new(0);
    static CRCBAD_POS: AtomicI32 = AtomicI32::new(0);
    static CRCBAD_WIRE: OnceLock<Vec<u8>> = OnceLock::new();
    static CRCBAD_DETAILS: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

    fn crcbad_server() -> ServerInfo {
        ServerInfo {
            handle: ServerHandle(0x3000),
            id: 31,
            name: b"crcbad.nntp".to_vec(),
            ..mock_server()
        }
    }

    /// One server whose only copy of the article fails its CRC check.
    struct CrcBadHost;

    impl NntpHost for CrcBadHost {
        fn status(&self) -> HostStatus {
            MockHost.status()
        }
        fn server(&self, _index: usize) -> Option<ServerInfo> {
            Some(crcbad_server())
        }
        fn get_connection(&self, _level: i32, excluded: &[ServerHandle]) -> Option<ConnInfo> {
            let server = crcbad_server();
            if excluded.contains(&server.handle) {
                return None;
            }
            Some(ConnInfo {
                conn: ConnHandle(0x4000),
                reused: false,
                server,
            })
        }
        fn release(&self, _conn: ConnHandle, _keep_connected: bool) {}
        fn conn_server(&self, _conn: ConnHandle) -> Option<ServerInfo> {
            Some(crcbad_server())
        }
        fn connect(&self, _conn: ConnHandle) -> bool {
            true
        }
        fn join_group(&self, _conn: ConnHandle, _group: &[u8]) -> Option<Vec<u8>> {
            None
        }
        fn request(&self, _conn: ConnHandle, _cmd: &[u8]) -> Option<Vec<u8>> {
            CRCBAD_REQUESTS.fetch_add(1, Ordering::SeqCst);
            CRCBAD_POS.store(0, Ordering::SeqCst);
            Some(b"222 0 <crcbad@test> body".to_vec())
        }
        fn read(&self, _conn: ConnHandle, buf: &mut [u8]) -> Option<usize> {
            let wire = CRCBAD_WIRE.get().unwrap();
            let pos = CRCBAD_POS.load(Ordering::SeqCst) as usize;
            if pos >= wire.len() {
                return None;
            }
            let take = (wire.len() - pos).min(buf.len());
            buf[..take].copy_from_slice(&wire[pos..pos + take]);
            CRCBAD_POS.store((pos + take) as i32, Ordering::SeqCst);
            Some(take)
        }
        fn disconnect(&self, _conn: ConnHandle) {}
        fn cancel(&self, _conn: ConnHandle) {}
        fn set_io_timeout(&self, _conn: ConnHandle, _secs: i32) {}
        fn detail(&self, msg: &[u8]) {
            CRCBAD_DETAILS.lock().unwrap().push(msg.to_vec());
        }
    }

    #[test]
    fn a_crc_bad_article_is_asked_once_per_server_not_on_every_pass() {
        let _held = BAD_BODY_TEST_LOCK.read().unwrap_or_else(|e| e.into_inner());
        let mut wire = yenc_encode_single_part(b"payload whose stored copy has a bad CRC");
        // flip the declared part CRC: the body decodes, the check fails
        let at = wire.windows(7).position(|w| w == b"pcrc32=").unwrap() + 7;
        wire[at] = if wire[at] == b'0' { b'1' } else { b'0' };
        let _ = CRCBAD_WIRE.set(wire);

        let fetcher = ArticleFetcher::new(&CrcBadHost);
        let groups = [b"alt.binaries.test".to_vec()];
        let first = fetcher.fetch(b"<crcbad-pass@test>", &groups);
        assert!(!first.success);
        assert!(first.bad_body);
        // final: no retry with backoff on the same server
        assert!(!first.transient);
        // and no 430 proof
        assert!(!first.not_found_430);
        assert!(!known_missing_everywhere(b"<crcbad-pass@test>"));
        assert_eq!(CRCBAD_REQUESTS.load(Ordering::SeqCst), 1);

        // the next stream-repair pass does not ask it again
        let second = fetcher.fetch(b"<crcbad-pass@test>", &groups);
        assert!(!second.success);
        assert!(!second.transient);
        assert_eq!(CRCBAD_REQUESTS.load(Ordering::SeqCst), 1);

        let details = CRCBAD_DETAILS.lock().unwrap().clone();
        let once: Vec<_> = details
            .iter()
            .filter(|l| l.ends_with(NOT_ASKING_AGAIN))
            .collect();
        assert_eq!(once.len(), 1, "{details:?}");
        assert_eq!(
            once[0].as_slice(),
            b"Stream repair: crcbad.nntp gave an undecodable body for <crcbad-pass@test>; not asking it again"
        );
    }

    #[test]
    fn a_body_cut_short_is_final_for_the_pass_but_not_remembered() {
        use crate::nntprs_pool::{FailKind, Rec, Seen};
        let _held = BAD_BODY_TEST_LOCK.read().unwrap_or_else(|e| e.into_inner());
        let shared = crate::nntprs_pool::Shared::for_test(vec![pooled_test_server(9311, 1, 0)]);
        let rec = |st| Rec {
            server: 0,
            outcome: Seen::Failed("article did not decode".into()),
            fail: Some(FailKind::Decode(st)),
            reply: None,
            wire_bytes: 1,
            fresh: false,
            connected: true,
            waited: std::time::Duration::ZERO,
            took: std::time::Duration::ZERO,
        };
        let epoch = bad_body_epoch();
        let mut lines = 0;
        note_bad_bodies(&shared, &[rec(nntp_rs::decoder::Status::ArticleIncomplete)], b"<cut-9311@x>", epoch, b"", b"", |_| lines += 1);
        note_bad_bodies(&shared, &[rec(nntp_rs::decoder::Status::NoBinaryData)], b"<cut-9311@x>", epoch, b"", b"", |_| lines += 1);
        assert!(bad_body_servers(b"<cut-9311@x>").is_empty());
        note_bad_bodies(&shared, &[rec(nntp_rs::decoder::Status::InvalidSize)], b"<size-9311@x>", epoch, b"", b"", |_| lines += 1);
        assert_eq!(bad_body_servers(b"<size-9311@x>"), vec![9311]);
        assert_eq!(lines, 1);
    }

    #[test]
    fn a_retired_pool_records_no_bad_body() {
        use crate::nntprs_pool::{FailKind, Rec, Seen};
        let _held = BAD_BODY_TEST_LOCK.read().unwrap_or_else(|e| e.into_inner());
        let shared = crate::nntprs_pool::Shared::for_test(vec![pooled_test_server(9321, 1, 0)]);
        shared.retire_for_test();
        let rec = Rec {
            server: 0,
            outcome: Seen::Failed("article did not decode: CrcError".into()),
            fail: Some(FailKind::Decode(nntp_rs::decoder::Status::CrcError)),
            reply: None,
            wire_bytes: 1,
            fresh: false,
            connected: true,
            waited: std::time::Duration::ZERO,
            took: std::time::Duration::ZERO,
        };
        note_bad_bodies(&shared, &[rec], b"<retired-9321@x>", bad_body_epoch(), b"", b"", |_| {});
        assert!(bad_body_servers(b"<retired-9321@x>").is_empty());
    }

    #[test]
    fn too_large_and_blocked_servers() {
        use crate::nntprs_pool::{FailKind, Rec, Seen};
        let too_large = Rec {
            server: 0,
            outcome: Seen::Failed("too large".into()),
            fail: Some(FailKind::TooLarge),
            reply: None,
            wire_bytes: 0,
            fresh: false,
            connected: true,
            waited: std::time::Duration::ZERO,
            took: std::time::Duration::ZERO,
        };
        // too large is final, like a bad body
        assert!(!crate::nntprs_pool::other_server_failed_passingly(&[too_large]));
        // a server blocked for now, never asked, may come back: worth a retry;
        // one switched off is not waited for
        let shared = crate::nntprs_pool::Shared::for_test(vec![
            pooled_test_server(9331, 1, 0),
            std::sync::Arc::new(crate::net::RsNewsServer::new(
                9332, false, b"off", b"127.0.0.1", 1, 0, b"", b"", false, false, b"", 2, 0, 0, 0, false, 0,
            )),
            pooled_test_server(9333, 1, 0),
        ]);
        let asked = Rec {
            server: 0,
            outcome: Seen::Failed("article did not decode: CrcError".into()),
            fail: Some(FailKind::Decode(nntp_rs::decoder::Status::CrcError)),
            reply: None,
            wire_bytes: 1,
            fresh: false,
            connected: true,
            waited: std::time::Duration::ZERO,
            took: std::time::Duration::ZERO,
        };
        assert!(!crate::nntprs_pool::unasked_server_may_return(&shared, &[asked.clone()], &[2]));
        crate::nntprs_pool::block_for_test(9333, Duration::from_secs(60));
        assert!(crate::nntprs_pool::unasked_server_may_return(&shared, &[asked.clone()], &[]));
        assert!(!crate::nntprs_pool::unasked_server_may_return(&shared, &[asked], &[2]));
    }

    #[cfg(unix)]
    #[test]
    fn a_switched_off_server_does_not_make_a_bad_copy_retry() {
        let _held = BAD_BODY_TEST_LOCK.read().unwrap_or_else(|e| e.into_inner());
        let (bad_port, bad_bodies) = fake_news_server(FakeCopy::Bad);
        // the second server is switched off in the config (Active=no)
        let shared = crate::nntprs_pool::Shared::for_test(vec![
            pooled_test_server(9371, bad_port, 0),
            std::sync::Arc::new(crate::net::RsNewsServer::new(
                9372, false, b"off", b"127.0.0.1", 1, 0, b"", b"", false, false, b"", 2, 0, 0, 0, false, 0,
            )),
        ]);
        let fetcher = ArticleFetcher::new(&PooledTestHost);
        let id = b"<pooled-crcbad-9371@test>";
        let pass = || fetcher.fetch_pooled(&shared, nntp_rs::Work::Download, nntp_rs::Priority::Next, id, None);
        // not transient: fetch() returns it at once, with no retry waits
        let first = pass();
        assert!(!first.success && !first.transient, "{first:?}");
        assert_eq!(bad_bodies.load(Ordering::SeqCst), 1);
        let started = Instant::now();
        let again = pass();
        assert!(!again.success && !again.transient, "{again:?}");
        assert_eq!(bad_bodies.load(Ordering::SeqCst), 1);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    /// What a [`fake_news_server`] answers to `BODY`.
    #[derive(Clone, Copy)]
    enum FakeCopy {
        /// a body whose CRC check fails
        Bad,
        Good,
        Missing,
    }

    /// A news server on a free port answering every `BODY` alike; returns the
    /// port and the number of `BODY` requests it got.
    fn fake_news_server(copy: FakeCopy) -> (u16, Arc<AtomicI32>) {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let bodies = Arc::new(AtomicI32::new(0));
        let counted = Arc::clone(&bodies);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let counted = Arc::clone(&counted);
                std::thread::spawn(move || {
                    let Ok(read_half) = stream.try_clone() else { return };
                    let mut out = stream;
                    let mut lines = BufReader::new(read_half);
                    if out.write_all(b"200 fake ready\r\n").is_err() {
                        return;
                    }
                    let mut line = Vec::new();
                    loop {
                        line.clear();
                        if !matches!(lines.read_until(b'\n', &mut line), Ok(n) if n > 0) {
                            return;
                        }
                        let text = String::from_utf8_lossy(&line).trim_end().to_string();
                        let (verb, arg) = text.split_once(' ').unwrap_or((text.as_str(), ""));
                        let reply = match verb.to_ascii_uppercase().as_str() {
                            "BODY" => {
                                counted.fetch_add(1, Ordering::SeqCst);
                                match copy {
                                    FakeCopy::Missing => b"430 no such article\r\n".to_vec(),
                                    FakeCopy::Good | FakeCopy::Bad => {
                                        let mut wire = yenc_encode_single_part(&[77u8; 3000]);
                                        if matches!(copy, FakeCopy::Bad) {
                                            let at = wire.windows(7).position(|w| w == b"pcrc32=").unwrap() + 7;
                                            wire[at] = if wire[at] == b'0' { b'1' } else { b'0' };
                                        }
                                        let mut r = format!("222 0 {arg}\r\n").into_bytes();
                                        r.extend_from_slice(&wire);
                                        r
                                    }
                                }
                            }
                            "QUIT" => {
                                let _ = out.write_all(b"205 bye\r\n");
                                return;
                            }
                            _ => b"500 what\r\n".to_vec(),
                        };
                        if out.write_all(&reply).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (port, bodies)
    }

    fn pooled_test_server(id: i32, port: u16, level: i32) -> Arc<crate::net::RsNewsServer> {
        Arc::new(crate::net::RsNewsServer::new(
            id,
            true,
            format!("fake{id}").as_bytes(),
            b"127.0.0.1",
            i32::from(port),
            0,
            b"",
            b"",
            false,
            false,
            b"",
            2,
            0,
            level,
            0,
            false,
            0,
        ))
    }

    static POOLED_DETAILS: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

    /// A host for direct `fetch_pooled` calls: no quota, its lines kept.
    struct PooledTestHost;

    impl NntpHost for PooledTestHost {
        fn status(&self) -> HostStatus {
            MockHost.status()
        }
        fn server(&self, _index: usize) -> Option<ServerInfo> {
            None
        }
        fn get_connection(&self, _level: i32, _excluded: &[ServerHandle]) -> Option<ConnInfo> {
            None
        }
        fn release(&self, _conn: ConnHandle, _keep_connected: bool) {}
        fn conn_server(&self, _conn: ConnHandle) -> Option<ServerInfo> {
            None
        }
        fn connect(&self, _conn: ConnHandle) -> bool {
            false
        }
        fn join_group(&self, _conn: ConnHandle, _group: &[u8]) -> Option<Vec<u8>> {
            None
        }
        fn request(&self, _conn: ConnHandle, _cmd: &[u8]) -> Option<Vec<u8>> {
            None
        }
        fn read(&self, _conn: ConnHandle, _buf: &mut [u8]) -> Option<usize> {
            None
        }
        fn disconnect(&self, _conn: ConnHandle) {}
        fn cancel(&self, _conn: ConnHandle) {}
        fn set_io_timeout(&self, _conn: ConnHandle, _secs: i32) {}
        fn detail(&self, msg: &[u8]) {
            POOLED_DETAILS.lock().unwrap().push(msg.to_vec());
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_pooled_fetch_asks_a_crc_bad_server_once_and_skips_it_on_the_next_pass() {
        let _held = BAD_BODY_TEST_LOCK.read().unwrap_or_else(|e| e.into_inner());
        let (bad_port, bad_bodies) = fake_news_server(FakeCopy::Bad);
        let (miss_port, miss_bodies) = fake_news_server(FakeCopy::Missing);
        let shared = crate::nntprs_pool::Shared::for_test(vec![
            pooled_test_server(9341, bad_port, 0),
            pooled_test_server(9342, miss_port, 0),
        ]);
        let fetcher = ArticleFetcher::new(&PooledTestHost);
        let id = b"<pooled-crcbad-9341@test>";
        let pass = || fetcher.fetch_pooled(&shared, nntp_rs::Work::Download, nntp_rs::Priority::Next, id, None);

        // soak r0075p: the only copy fails its CRC check, the other server says 430
        let first = pass();
        assert!(!first.success);
        assert!(!first.transient, "a CRC error is final: no retry with backoff");
        assert!(!first.not_found_430, "a bad body is no 430 proof");
        assert_eq!(bad_bodies.load(Ordering::SeqCst), 1);
        assert_eq!(miss_bodies.load(Ordering::SeqCst), 1);
        assert_eq!(bad_body_servers(id), vec![9341]);
        assert!(!known_missing_everywhere(id));

        // the next pass skips the bad server
        let second = pass();
        assert!(!second.success);
        assert!(!second.transient);
        assert!(!second.not_found_430, "the skipped server is no 430 proof");
        assert_eq!(bad_bodies.load(Ordering::SeqCst), 1);
        assert!(!known_missing_everywhere(id), "the skipped server is no 430 proof either");

        let lines = POOLED_DETAILS.lock().unwrap().clone();
        let noted: Vec<_> = lines
            .iter()
            .filter(|l| l.ends_with(NOT_ASKING_AGAIN) && l.windows(id.len()).any(|w| w == id))
            .collect();
        assert_eq!(noted.len(), 1, "{lines:?}");
        assert!(noted[0].starts_with(b"Stream repair: fake9341 gave an undecodable body for "));
    }

    #[cfg(unix)]
    #[test]
    fn the_pooled_fetch_skips_the_fetch_when_only_bad_servers_are_left() {
        let _held = BAD_BODY_TEST_LOCK.read().unwrap_or_else(|e| e.into_inner());
        let (bad_port, bad_bodies) = fake_news_server(FakeCopy::Bad);
        let shared = crate::nntprs_pool::Shared::for_test(vec![pooled_test_server(9351, bad_port, 0)]);
        let fetcher = ArticleFetcher::new(&PooledTestHost);
        let id = b"<pooled-crcbad-9351@test>";
        let pass = || fetcher.fetch_pooled(&shared, nntp_rs::Work::Download, nntp_rs::Priority::Next, id, None);
        assert!(!pass().transient);
        assert_eq!(bad_bodies.load(Ordering::SeqCst), 1);
        let started = Instant::now();
        let again = pass();
        assert!(!again.success && !again.transient);
        assert_eq!(bad_bodies.load(Ordering::SeqCst), 1);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[cfg(unix)]
    #[test]
    fn the_pooled_fetch_takes_a_good_copy_from_another_server() {
        let _held = BAD_BODY_TEST_LOCK.read().unwrap_or_else(|e| e.into_inner());
        let (bad_port, bad_bodies) = fake_news_server(FakeCopy::Bad);
        let (good_port, good_bodies) = fake_news_server(FakeCopy::Good);
        // the bad server first (level 0), the good one as the backup (level 1)
        let shared = crate::nntprs_pool::Shared::for_test(vec![
            pooled_test_server(9361, bad_port, 0),
            pooled_test_server(9362, good_port, 1),
        ]);
        let fetcher = ArticleFetcher::new(&PooledTestHost);
        let id = b"<pooled-crcbad-9361@test>";
        let pass = || fetcher.fetch_pooled(&shared, nntp_rs::Work::Download, nntp_rs::Priority::Next, id, None);
        let first = pass();
        assert!(first.success);
        assert_eq!(first.data, vec![77u8; 3000]);
        assert_eq!(bad_bodies.load(Ordering::SeqCst), 1);
        assert_eq!(good_bodies.load(Ordering::SeqCst), 1);
        // without the cached body the next pass asks the good server alone
        let _ = shared.pool.take_cached("<pooled-crcbad-9361@test>");
        let _ = shared.pool.take_cached("pooled-crcbad-9361@test");
        let second = pass();
        assert!(second.success);
        assert_eq!(bad_bodies.load(Ordering::SeqCst), 1);
        assert_eq!(good_bodies.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn native_and_light_host_priorities() {
        assert_eq!(
            NativeNntpHost.shared_work(),
            Some((nntp_rs::Work::Download, nntp_rs::Priority::Next))
        );
        assert_eq!(
            LIGHT_HOST.shared_work(),
            Some((nntp_rs::Work::Light, nntp_rs::Priority::Ahead))
        );
        assert_eq!(
            REPAIR_LIGHT_HOST.shared_work(),
            Some((nntp_rs::Work::Light, nntp_rs::Priority::Next))
        );
        assert!(NativeNntpHost.repair_light_host().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn known_missing_everywhere_short_circuits_subsequent_fetches() {
        let _held = BAD_BODY_TEST_LOCK.read().unwrap_or_else(|e| e.into_inner());
        let (miss_port, miss_bodies) = fake_news_server(FakeCopy::Missing);
        let shared = crate::nntprs_pool::Shared::for_test(vec![pooled_test_server(9371, miss_port, 0)]);
        let fetcher = ArticleFetcher::new(&PooledTestHost);
        let id = b"<pooled-known-missing-unique-9371@test>";

        let first = fetcher.fetch_pooled(&shared, nntp_rs::Work::Download, nntp_rs::Priority::Next, id, None);
        assert!(!first.success && first.not_found_430);
        assert_eq!(miss_bodies.load(Ordering::SeqCst), 1);

        // Mark missing everywhere (test pools are not installed as the global `shared()`).
        note_missing_everywhere(id);
        assert!(known_missing_everywhere(id));

        let second = fetcher.fetch_pooled(&shared, nntp_rs::Work::Download, nntp_rs::Priority::Next, id, None);
        assert!(!second.success && second.not_found_430);
        assert_eq!(miss_bodies.load(Ordering::SeqCst), 1);

        let direct = ArticleFetcher::new(&MockHost).fetch(id, &[]);
        assert!(!direct.success && direct.not_found_430);
        assert_eq!(miss_bodies.load(Ordering::SeqCst), 1);
    }

    #[cfg(unix)]
    #[test]
    fn retired_pool_error_marks_fetch_for_retry() {
        let _held = BAD_BODY_TEST_LOCK.read().unwrap_or_else(|e| e.into_inner());
        let (miss_port, _miss_bodies) = fake_news_server(FakeCopy::Missing);
        let shared = crate::nntprs_pool::Shared::for_test(vec![pooled_test_server(9381, miss_port, 0)]);
        shared.retire_for_test();
        shared.pool.retire();
        let fetcher = ArticleFetcher::new(&PooledTestHost);
        let got = fetcher.fetch_pooled(
            &shared,
            nntp_rs::Work::Download,
            nntp_rs::Priority::Next,
            b"<retired-pool-9381@test>",
            None,
        );
        assert!(!got.success);
        assert!(!got.not_found_430);
        assert!(got.transient);
        assert!(got.retry);
    }

    #[test]
    fn request_hedge_cancels_only_attempt_without_stopping_fetcher() {
        let fetcher = ArticleFetcher::new(&MockHost);
        assert!(!fetcher.is_stopped());
        assert!(!fetcher.attempt_cancel.lock().unwrap().is_cancelled());
        fetcher.request_hedge();
        assert!(!fetcher.is_stopped());
        assert!(fetcher.hedge_requested.load(Ordering::SeqCst));
        assert!(fetcher.attempt_cancel.lock().unwrap().is_cancelled());
        fetcher.reset();
        assert!(!fetcher.hedge_requested.load(Ordering::SeqCst));
        assert!(!fetcher.attempt_cancel.lock().unwrap().is_cancelled());
        fetcher.stop();
        assert!(fetcher.is_stopped());
        assert!(fetcher.attempt_cancel.lock().unwrap().is_cancelled());
    }
}
