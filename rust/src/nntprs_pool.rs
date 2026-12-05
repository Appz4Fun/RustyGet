//! RustyGet's news servers as an nntp-rs pool: the server options mapped onto
//! `nntp_rs::ServerConfig`, and backend identification reported in the log.
//!
//! A server with a `Backbone` keeps it (nntp-rs groups by that name unless
//! the evidence contradicts it); a server without one is left to nntp-rs's
//! detection (`backbone` "auto"), so servers reading one article store are
//! found without configuration and a 430 on one skips its siblings.

use crate::net::RsNewsServer;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// `ServerN.*` as an nntp-rs server. `light_cap` is `LightConnections`.
pub fn server_config(srv: &RsNewsServer, light_cap: usize) -> nntp_rs::ServerConfig {
    server_config_with_options(srv, light_cap, true, None)
}

fn server_config_with_options(
    srv: &RsNewsServer,
    light_cap: usize,
    cert_check: bool,
    ca_pem: Option<&[u8]>,
) -> nntp_rs::ServerConfig {
    let text = |c: &std::ffi::CString| String::from_utf8_lossy(c.to_bytes()).into_owned();
    let mut cfg = nntp_rs::ServerConfig::new(text(&srv.host))
        .with_name(text(&srv.name))
        .with_port(u16::try_from(srv.port).unwrap_or(119))
        .with_tls(if srv.tls {
            nntp_rs::TlsMode::OpenSsl
        } else {
            nntp_rs::TlsMode::None
        })
        .with_max_connections(usize::try_from(srv.max_connections).unwrap_or(1).max(1))
        .with_level(u32::try_from(srv.level).unwrap_or(0))
        .with_light_connections(light_cap)
        // a server with no connections was never used: it stays out
        .with_active(srv.active.load(Ordering::SeqCst) && srv.max_connections > 0)
        .with_group(u32::try_from(srv.configured_group).unwrap_or(0))
        .with_retention_days(u32::try_from(srv.retention).unwrap_or(0));
    let user = srv.user.to_bytes();
    if !user.is_empty() {
        cfg = cfg.with_auth(
            String::from_utf8_lossy(user).into_owned(),
            text(&srv.password),
        );
    }
    let cert_verif = if !cert_check {
        nntp_rs::CertVerification::None
    } else {
        match srv.cert_verif_level {
            0 => nntp_rs::CertVerification::None,
            1 => nntp_rs::CertVerification::Minimal,
            _ => nntp_rs::CertVerification::Strict,
        }
    };
    cfg = cfg
        .with_cert_verification(cert_verif)
        .with_cipher(text(&srv.cipher))
        .with_ip_version(match srv.ip_version {
            4 => nntp_rs::IpVersion::V4,
            6 => nntp_rs::IpVersion::V6,
            _ => nntp_rs::IpVersion::Auto,
        });
    if cert_check {
        if let Some(pem) = ca_pem {
            if !pem.is_empty() {
                cfg = cfg.with_ca_pem(pem.to_vec());
            }
        }
    }
    #[cfg(unix)]
    if crate::addrpick::wants_plan(&cfg.host) {
        let pin = crate::addrpick::pinned_ip(srv.id);
        let strict_tls = cfg.tls != nntp_rs::TlsMode::None
            && cfg.cert_verification == nntp_rs::CertVerification::Strict;
        let plan = std::sync::Arc::new(nntp_rs::RankedAddressPlan::new(
            &cfg.host,
            cfg.port,
            cfg.ip_version,
            pin,
            strict_tls,
        ));
        cfg = cfg.with_address_plan(plan);
    }
    cfg.optional = srv.optional;
    // what the user typed, never a backbone identification made earlier
    cfg.backbone = Some(
        crate::backbones::name_of(srv.configured_group).unwrap_or_else(|| "auto".to_string()),
    );
    cfg.io_timeout = Duration::from_secs(60);
    cfg
}

/// What identification learned about one server's article numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    /// Not asked (inactive, or no idle connection to lend), or the probe
    /// failed (connect, login, TLS, timeout).
    NotProbed,
    /// Asked, but it gave no article numbers that another probed server
    /// also gave, so nothing could be compared.
    NothingToCompare,
    /// Its article numbers were compared with another server's.
    Compared,
}

/// [`Probe`] for each server from `fingerprints()` (`None`: not probed): a
/// server counts as compared only when it gave watermarks for a group that
/// another server also gave.
pub fn probe_states(prints: &[Option<nntp_rs::Fingerprint>], n: usize) -> Vec<Probe> {
    (0..n)
        .map(|i| match prints.get(i).and_then(Option::as_ref) {
            None => Probe::NotProbed,
            Some(fp) => {
                let shared = fp.watermarks.keys().any(|g| {
                    prints.iter().enumerate().any(|(j, other)| {
                        j != i && other.as_ref().is_some_and(|o| o.watermarks.contains_key(g))
                    })
                });
                if shared {
                    Probe::Compared
                } else {
                    Probe::NothingToCompare
                }
            }
        })
        .collect()
}

/// One log line per server saying which servers share its article store,
/// from `identify_backends`' verdicts (in server order). A server that shares
/// with none and whose numbers were not compared is reported as such, never
/// as "on its own" (unknown stays unknown).
pub fn backend_log_lines(names: &[String], probes: &[Probe], verdicts: &[nntp_rs::Verdict]) -> Vec<String> {
    use nntp_rs::backend::{Contradiction, Finding};
    names
        .iter()
        .zip(verdicts)
        .enumerate()
        .map(|(i, (name, v))| {
            if v.peers.is_empty() {
                match probes.get(i).copied().unwrap_or(Probe::NotProbed) {
                    Probe::NotProbed => {
                        return format!(
                            "Backend of {name}: not probed (inactive, no idle connection, or no answer, login or TLS failure)"
                        )
                    }
                    Probe::NothingToCompare => {
                        return format!("Backend of {name}: nothing to compare (no article numbers another server also gave)")
                    }
                    Probe::Compared => {}
                }
            }
            let how = match &v.finding {
                Finding::Detected => "detected".to_string(),
                Finding::Confirmed => "configured backbone, confirmed".to_string(),
                Finding::Unchecked => "configured backbone, nothing to compare".to_string(),
                Finding::Misconfigured { against, why } => {
                    let why = match why {
                        Contradiction::Numbers => "their article numbers differ",
                        Contradiction::Retention => "their retention differs",
                        Contradiction::Articles { .. } => "the evidence differs",
                    };
                    format!("its configured backbone puts it with server {against}, but {why}")
                }
                Finding::Alone => "no other server shares its store".to_string(),
            };
            if v.peers.is_empty() {
                format!("Backend of {name}: store {} on its own ({how})", v.identity)
            } else {
                format!(
                    "Backend of {name}: store {} shared with {} ({how})",
                    v.identity,
                    v.peers.join(", ")
                )
            }
        })
        .collect()
}

/// In-memory and persistence assignments from [`identified_groups_detailed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentifiedOutcome {
    pub in_memory: Vec<i32>,
    pub persist: Vec<Option<String>>,
}

/// The backbone each server should be on after identification, given its host,
/// configured backbone (`groups`, `ServerN.Backbone`, 0 = none), verdicts and
/// greetings, in server order. `persist` lists newly discovered backbones safe
/// to write to empty `ServerN.Backbone` entries in the configuration file.
pub fn identified_groups_detailed(
    names: &[String],
    hosts: &[String],
    groups: &[i32],
    verdicts: &[nntp_rs::Verdict],
    greetings: &[Option<&str>],
    mut intern: impl FnMut(&str) -> i32,
    mut name_of: impl FnMut(i32) -> Option<String>,
) -> IdentifiedOutcome {
    use nntp_rs::backend::Finding;
    let n = names.len().min(groups.len()).min(verdicts.len());
    let mut out: Vec<i32> = groups[..n].to_vec();
    let mut persist: Vec<Option<String>> = vec![None; n];
    // a new backbone's id must not be one a configured backbone or another
    // store of this run already has: server names need not be unique
    let mut taken: Vec<i32> = groups[..n].iter().copied().filter(|&g| g > 0).collect();

    let fresh = |first: usize,
                 taken: &mut Vec<i32>,
                 intern: &mut dyn FnMut(&str) -> i32|
     -> Option<(i32, String)> {
        let mut name = format!("Store of {}", names[first]);
        for k in 2..=64 {
            let id = intern(&name);
            if id <= 0 {
                return None; // the backbone table is unusable: leave this store alone
            }
            if !taken.contains(&id) {
                taken.push(id);
                return Some((id, name));
            }
            name = format!("Store of {} ({k})", names[first]);
        }
        None
    };

    let direct_backbone = |i: usize| -> Option<String> {
        let host = hosts.get(i).map(String::as_str).unwrap_or("");
        let found = crate::backbones::lookup(host);
        if found.kind == crate::backbones::MatchKind::Confirmed {
            return found.backbones.into_iter().next();
        }
        greetings
            .get(i)
            .and_then(|g| *g)
            .and_then(crate::backbones::identify_from_greeting)
    };

    let contradicted = |i: usize| matches!(verdicts[i].finding, Finding::Misconfigured { .. });
    let mut identities: Vec<usize> = verdicts[..n].iter().map(|v| v.identity).collect();
    identities.sort_unstable();
    identities.dedup();

    for identity in identities {
        let members: Vec<usize> = (0..n)
            .filter(|&i| verdicts[i].identity == identity)
            .collect();
        if members.len() < 2 {
            for &i in &members {
                if contradicted(i) {
                    out[i] = 0;
                } else if groups[i] == 0 {
                    if let Some(bb) = direct_backbone(i) {
                        let id = intern(&bb);
                        if id > 0 && !taken.contains(&id) {
                            taken.push(id);
                            out[i] = id;
                            persist[i] = Some(bb);
                        }
                    }
                }
            }
            continue;
        }

        if let Some(cfg_idx) = members
            .iter()
            .copied()
            .find(|&i| groups[i] > 0 && !contradicted(i))
        {
            let target = groups[cfg_idx];
            let target_name = name_of(target);
            let mut store_taken: Vec<i32> = Vec::new();
            for &i in &members {
                out[i] = target;
                if groups[i] == 0 {
                    persist[i] = match direct_backbone(i) {
                        Some(own)
                            if target_name.as_deref().is_none_or(|t| {
                                crate::backbones::normalize(&own) != crate::backbones::normalize(t)
                            }) =>
                        {
                            let id = intern(&own);
                            if id > 0 && !taken.contains(&id) {
                                if !store_taken.contains(&id) {
                                    store_taken.push(id);
                                }
                                Some(own)
                            } else {
                                None
                            }
                        }
                        _ => target_name.as_ref().and_then(|t| {
                            let host = hosts.get(i).map(String::as_str).unwrap_or("");
                            let found = crate::backbones::lookup(host);
                            let incompatible = !found.backbones.is_empty()
                                && !found.backbones.iter().any(|b| {
                                    crate::backbones::normalize(b) == crate::backbones::normalize(t)
                                });
                            if incompatible { None } else { Some(t.clone()) }
                        }),
                    };
                }
            }
            for id in store_taken {
                if !taken.contains(&id) {
                    taken.push(id);
                }
            }
            continue;
        }

        let member_hosts: Vec<&str> = members
            .iter()
            .map(|&i| hosts.get(i).map(String::as_str).unwrap_or(""))
            .collect();
        let member_greetings: Vec<Option<&str>> = members
            .iter()
            .map(|&i| greetings.get(i).and_then(|g| *g))
            .collect();
        if let Some(common_bb) = crate::backbones::common_store_backbone(&member_hosts, &member_greetings) {
            let id = intern(&common_bb);
            if id > 0 && !taken.contains(&id) {
                taken.push(id);
                for &i in &members {
                    out[i] = id;
                    if groups[i] == 0 {
                        persist[i] = Some(common_bb.clone());
                    }
                }
                continue;
            }
        }

        let Some((target, fresh_name)) = fresh(members[0], &mut taken, &mut intern) else {
            continue;
        };
        let mut store_taken: Vec<i32> = Vec::new();
        let mut remaining = Vec::new();
        for &i in &members {
            out[i] = target;
            if groups[i] == 0 {
                if let Some(own) = direct_backbone(i) {
                    let id = intern(&own);
                    if id > 0 && !taken.contains(&id) {
                        if !store_taken.contains(&id) {
                            store_taken.push(id);
                        }
                        persist[i] = Some(own);
                    } else {
                        remaining.push(i);
                    }
                } else {
                    remaining.push(i);
                }
            }
        }
        for id in store_taken {
            if !taken.contains(&id) {
                taken.push(id);
            }
        }
        if remaining.len() >= 2 {
            let rem_hosts: Vec<&str> = remaining
                .iter()
                .map(|&i| hosts.get(i).map(String::as_str).unwrap_or(""))
                .collect();
            let rem_greetings: Vec<Option<&str>> = remaining
                .iter()
                .map(|&i| greetings.get(i).and_then(|g| *g))
                .collect();
            let rem_common = crate::backbones::common_store_backbone(&rem_hosts, &rem_greetings)
                .and_then(|bb| {
                    let id = intern(&bb);
                    if id > 0 && !taken.contains(&id) {
                        taken.push(id);
                        Some(bb)
                    } else {
                        None
                    }
                });
            let rem_bb = rem_common.unwrap_or_else(|| {
                if remaining.contains(&members[0]) {
                    fresh_name
                } else {
                    fresh(remaining[0], &mut taken, &mut intern)
                        .map(|(_, n)| n)
                        .unwrap_or(fresh_name)
                }
            });
            for i in remaining {
                persist[i] = Some(rem_bb.clone());
            }
        }
    }

    IdentifiedOutcome {
        in_memory: out,
        persist,
    }
}

/// The backbone each server should be on after identification, given its
/// configured backbone (`groups`, `ServerN.Backbone`, 0 = none) and the
/// verdicts, in server order; `intern` names a new backbone. The servers of
/// one store all go on one backbone: the first configured one a member has
/// that the evidence does not contradict, else a new one named after the
/// store's first server. A server alone in its store keeps its configured
/// backbone unless the evidence contradicts it (a wrong grouping would skip
/// servers that hold the article).
pub fn identified_groups(
    names: &[String],
    groups: &[i32],
    verdicts: &[nntp_rs::Verdict],
    mut intern: impl FnMut(&str) -> i32,
) -> Vec<i32> {
    let empty_hosts = vec![String::new(); groups.len()];
    let empty_greetings = vec![None; groups.len()];
    identified_groups_detailed(
        names,
        &empty_hosts,
        groups,
        verdicts,
        &empty_greetings,
        &mut intern,
        |_| None,
    )
    .in_memory
}

/// What one server answered, as an [`AttemptLog`] keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seen {
    Have,
    /// `430`/`423`: proof the server (and its backend) lacks the article.
    Missing,
    /// `451`: removed, or a proxy whose backend timed out. Not found on
    /// this server for the attempt, but no 430 proof (as the per-server
    /// download took it: not found, not a backbone-wide miss).
    Removed,
    /// A reseller could not reach its backend; says nothing about the article.
    Unreachable(String),
    /// Any other failure, as text.
    Failed(String),
}

/// How a failed attempt failed, for the download's status.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum FailKind {
    /// The body did not decode (CRC error, cut short, no yEnc data, ...).
    Decode(nntp_rs::decoder::Status),
    Timeout,
    /// The connection limit (a refused connection).
    Login,
    /// The article is larger than the caller takes: final, on every server.
    TooLarge,
    /// Login refused (credentials rejected): the server is passed over,
    /// never waited for (`authrejected`).
    Auth,
    Other,
}

/// One server attempt of a fetch through the shared pool.
#[derive(Clone, Debug)]
pub struct Rec {
    /// nntp-rs server index.
    pub server: usize,
    pub outcome: Seen,
    pub fail: Option<FailKind>,
    /// The server's status line, when it sent one.
    pub reply: Option<String>,
    pub wire_bytes: u64,
    /// The connection was opened for this attempt.
    pub fresh: bool,
    /// The attempt had its connection (nntp-rs called `started` for it):
    /// false for a connect, login or connection-limit failure, where the
    /// per-connection download never connected.
    pub connected: bool,
    /// Time this attempt waited for its connection (from the fetch's start or the previous
    /// attempt's end to `started`), and from `started` to its answer. A fetch walks its
    /// servers one at a time; attempts that overlap (a pipelined batch on one connection)
    /// share the mark, so a later one's wait reads short.
    pub waited: std::time::Duration,
    pub took: std::time::Duration,
}

/// Collects a fetch's server attempts (nntp-rs calls the observer on its own
/// threads; the caller logs them on its own afterwards, in order) and books
/// each attempt's bytes on the server's statistics as they happen.
#[derive(Clone, Default)]
pub struct AttemptLog(std::sync::Arc<std::sync::Mutex<Vec<Rec>>>);

#[cfg(unix)]
impl AttemptLog {
    /// The observer for one fetch's `FetchOptions::observer`.
    pub fn observer(&self, shared: &Shared) -> nntp_rs::Observe {
        self.observer_with(shared, None, None, None)
    }

    /// [`Self::observer`], also calling `on_miss` after every attempt that
    /// brought no article and `on_start` when an attempt has its connection
    /// (both quickly: they run on nntp-rs's I/O threads), and keeping `wait`
    /// in step with whether the fetch has a connection.
    pub fn observer_with(
        &self,
        shared: &Shared,
        on_miss: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
        on_start: Option<std::sync::Arc<dyn Fn(usize) + Send + Sync>>,
        wait: Option<WaitMark>,
    ) -> nntp_rs::Observe {
        nntp_rs::Observe::new(LogObserver {
            log: self.clone(),
            ids: shared.servers.iter().map(|s| s.id).collect(),
            pool_epoch: shared.pool_epoch,
            on_miss,
            on_start,
            wait,
            in_hand: std::sync::Mutex::new(Vec::new()),
            clock: std::sync::Mutex::new((std::time::Instant::now(), Vec::new())),
        })
    }

    /// The attempts so far, oldest first; the log is emptied.
    pub fn take(&self) -> Vec<Rec> {
        self.0.lock().map(|mut g| std::mem::take(&mut *g)).unwrap_or_default()
    }
}

/// [`AttemptLog`]'s observer.
#[cfg(unix)]
struct LogObserver {
    log: AttemptLog,
    ids: Vec<i32>,
    pool_epoch: u64,
    on_miss: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
    on_start: Option<std::sync::Arc<dyn Fn(usize) + Send + Sync>>,
    wait: Option<WaitMark>,
    /// Per server, the attempts that have their connection (`started`) and
    /// have not reported yet (more than one in a pipelined batch).
    in_hand: std::sync::Mutex<Vec<usize>>,
    /// When the fetch started or its last attempt ended, and per server when its attempt got
    /// its connection: [`Rec::waited`] and [`Rec::took`].
    clock: std::sync::Mutex<(std::time::Instant, Vec<Option<std::time::Instant>>)>,
}

#[cfg(unix)]
impl nntp_rs::Observer for LogObserver {
    fn attempt(&self, a: &nntp_rs::Attempt<'_>) {
        use nntp_rs::Outcome;
        // until the next started(), the fetch waits for a connection again
        // (the next server's, or a retry's)
        if let Some(w) = &self.wait {
            w.set_waiting(true);
        }
        let (outcome, fail) = match &a.outcome {
            Outcome::Have { .. } => (Seen::Have, None),
            Outcome::Missing { removed: false } => (Seen::Missing, None),
            Outcome::Missing { removed: true } => (Seen::Removed, None),
            Outcome::Unreachable(t) => (Seen::Unreachable((*t).to_string()), None),
            Outcome::Failed(e) => {
                let kind = match e {
                    nntp_rs::Error::Decode(st) => FailKind::Decode(*st),
                    nntp_rs::Error::Timeout(_) => FailKind::Timeout,
                    nntp_rs::Error::Auth { .. } => FailKind::Auth,
                    nntp_rs::Error::ConnectionLimit { .. } => FailKind::Login,
                    nntp_rs::Error::TooLarge { .. } => FailKind::TooLarge,
                    _ => FailKind::Other,
                };
                (Seen::Failed(e.to_string()), Some(kind))
            }
        };
        if a.wire_bytes > 0 {
            if let (Some(sm), Some(&id)) = (crate::statmeter::active_statmeter(), self.ids.get(a.server)) {
                let off = crate::ffi::active_workstate().map_or(0, |w| w.local_time_offset());
                sm.add_server_stats_for_epoch(
                    i32::try_from(a.wire_bytes).unwrap_or(i32::MAX),
                    0,
                    0,
                    id,
                    self.pool_epoch,
                    off,
                );
            }
        }
        if !matches!(a.outcome, Outcome::Have { .. }) {
            if let Some(f) = &self.on_miss {
                f();
            }
        }
        let now = std::time::Instant::now();
        let (waited, took) = self.clock.lock().map_or_default(|mut c| {
            let started = c.1.get_mut(a.server).and_then(Option::take);
            let r = match started {
                Some(s) => (s.saturating_duration_since(c.0), now.saturating_duration_since(s)),
                None => (now.saturating_duration_since(c.0), std::time::Duration::ZERO),
            };
            c.0 = now;
            r
        });
        let connected = self.in_hand.lock().is_ok_and(|mut h| match h.get_mut(a.server) {
            Some(n) if *n > 0 => {
                *n -= 1;
                true
            }
            _ => false,
        });
        if let Ok(mut g) = self.log.0.lock() {
            g.push(Rec {
                server: a.server,
                outcome,
                fail,
                reply: a.reply.map(str::to_string),
                wire_bytes: a.wire_bytes,
                fresh: a.fresh,
                connected,
                waited,
                took,
            });
        }
    }

    fn started(&self, server: usize, _id: &str, _fresh: bool) {
        if let Ok(mut h) = self.in_hand.lock() {
            if h.len() <= server {
                h.resize(server + 1, 0);
            }
            h[server] += 1;
        }
        if let Ok(mut c) = self.clock.lock() {
            if c.1.len() <= server {
                c.1.resize(server + 1, None);
            }
            c.1[server].get_or_insert_with(std::time::Instant::now);
        }
        if let Some(w) = &self.wait {
            w.set_waiting(false);
        }
        if let Some(f) = &self.on_start {
            f(server);
        }
    }

    fn joined_in_flight(&self, _id: &str) {
        if let Some(w) = &self.wait {
            w.set_waiting(false);
        }
    }
}

/// Counts one fetch in a "waiting for a connection" counter (a stream
/// repair's watchdog stops its clock while any of its fetches wait): from
/// [`WaitMark::start`] to nntp-rs's first `started()`, and again from each
/// attempt to the next `started()`, until [`WaitMark::finish`]. Cheap to
/// clone; every clone is the same mark.
#[derive(Clone)]
pub struct WaitMark(std::sync::Arc<WaitMarkInner>);

struct WaitMarkInner {
    counter: std::sync::Arc<std::sync::atomic::AtomicI32>,
    /// WAITING (counted), RUNNING (has a connection) or FINISHED.
    state: std::sync::atomic::AtomicU8,
}

impl WaitMark {
    const WAITING: u8 = 0;
    const RUNNING: u8 = 1;
    const FINISHED: u8 = 2;

    /// Counts the fetch as waiting.
    pub fn start(counter: std::sync::Arc<std::sync::atomic::AtomicI32>) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(std::sync::Arc::new(WaitMarkInner {
            counter,
            state: std::sync::atomic::AtomicU8::new(Self::WAITING),
        }))
    }

    /// Whether the fetch is counted as waiting now.
    pub fn is_waiting(&self) -> bool {
        self.0.state.load(Ordering::SeqCst) == Self::WAITING
    }

    /// Marks the fetch waiting (true) or holding a connection (false); a
    /// finished mark stays finished (nntp-rs may report late).
    pub fn set_waiting(&self, waiting: bool) {
        let (from, to) = if waiting {
            (Self::RUNNING, Self::WAITING)
        } else {
            (Self::WAITING, Self::RUNNING)
        };
        if self
            .0
            .state
            .compare_exchange(from, to, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            if waiting {
                self.0.counter.fetch_add(1, Ordering::SeqCst);
            } else {
                self.0.counter.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    /// The fetch is over: it no longer counts, whatever nntp-rs reports later.
    pub fn finish(&self) {
        if self.0.state.swap(Self::FINISHED, Ordering::SeqCst) == Self::WAITING {
            self.0.counter.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// Whether an article posted at `posted` is still propagating according to
/// `shared`'s availability cache (`young_age`).
#[cfg(unix)]
pub fn is_young(shared: &Shared, posted: Option<std::time::SystemTime>) -> bool {
    let young_age = shared.pool.pool().availability().config().young_age;
    posted
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age < young_age)
}

#[cfg(unix)]
fn cached_missing_context(
    shared: &Shared,
    id: &str,
    posted: Option<std::time::SystemTime>,
) -> (nntp_rs::availability::Known, nntp_rs::backend::BackendView, bool) {
    let pool = shared.pool.pool();
    let avail = pool.availability();
    let known = nntp_rs::proto::command::normalize_message_id(id)
        .map_or_else(|_| Default::default(), |norm| avail.lookup(avail.key(&norm)));
    let view = pool.backend_view();
    let young = is_young(shared, posted);
    (known, view, young)
}

#[cfg(unix)]
fn cached_rules_out(
    i: usize,
    known: &nntp_rs::availability::Known,
    view: &nntp_rs::backend::BackendView,
    young: bool,
) -> bool {
    if i >= nntp_rs::availability::MAX_SLOTS {
        return false;
    }
    let rule_bits = if !young {
        view.ruled_out_by.get(i).copied().unwrap_or(0)
    } else {
        0
    };
    known.rules_out(i, rule_bits)
}

/// Whether any active server with connections has a cached 430 miss (directly or via backbone).
#[cfg(unix)]
fn any_usable_cached_miss(
    shared: &Shared,
    known: &nntp_rs::availability::Known,
    view: &nntp_rs::backend::BackendView,
    young: bool,
) -> bool {
    shared.servers.iter().enumerate().any(|(i, s)| {
        s.active.load(Ordering::SeqCst)
            && s.max_connections > 0
            && cached_rules_out(i, known, view, young)
    })
}

/// Shared evaluation for [`missing_everywhere_for`] and [`missing_on_usable_for`].
#[cfg(unix)]
fn missing_with_cache(
    shared: &Shared,
    recs: &[Rec],
    known: &nntp_rs::availability::Known,
    view: &nntp_rs::backend::BackendView,
    young: bool,
    allow_removed: bool,
    allow_unusable: bool,
) -> bool {
    let outcome_ok = |o: &Seen| {
        if allow_removed {
            matches!(o, Seen::Missing | Seen::Removed)
        } else {
            *o == Seen::Missing
        }
    };
    if (recs.is_empty() && !any_usable_cached_miss(shared, known, view, young))
        || recs.iter().any(|r| !outcome_ok(&r.outcome))
    {
        return false;
    }
    let pool = crate::net::active_server_pool();
    let misses: Vec<crate::nntp::BackboneMiss> = recs
        .iter()
        .filter_map(|r| shared.server(r.server))
        .map(|s| crate::nntp::BackboneMiss { group: s.group(), retention: s.retention })
        .collect();
    shared.servers.iter().enumerate().all(|(i, s)| {
        let usable = s.active.load(Ordering::SeqCst) && s.max_connections > 0;
        if !usable {
            return allow_unusable;
        }
        if pool.as_ref().is_some_and(|p| p.is_server_blocked(s)) {
            return false;
        }
        recs.iter().any(|r| r.server == i)
            || cached_rules_out(i, known, view, young)
            || (!young
                && misses
                    .iter()
                    .any(|m| crate::nntp::backbone_miss_covers(m, s.group(), s.retention)))
    })
}

/// Whether a fetch that ended in "not found" proves the article missing on
/// every server, as the per-server download required: every server that
/// could be asked (active, with connections, not blocked) answered 430
/// itself (in `recs` or `shared`'s availability cache for `id`), or shares
/// a non-young backbone miss with one that did
/// (`crate::nntp::backbone_miss_covers` / cached backend view); and no attempt
/// failed any other way. A server passed over for retention or because it was
/// blocked leaves the question open.
#[cfg(unix)]
pub fn missing_everywhere_for(
    shared: &Shared,
    id: &str,
    posted: Option<std::time::SystemTime>,
    recs: &[Rec],
) -> bool {
    let (known, view, young) = cached_missing_context(shared, id, posted);
    missing_with_cache(shared, recs, &known, &view, young, false, false)
}

/// Same as [`missing_everywhere_for`], judged from `recs` alone without looking up
/// cached misses by message id.
#[cfg(unix)]
pub fn missing_everywhere(shared: &Shared, recs: &[Rec]) -> bool {
    let view = shared.pool.pool().backend_view();
    missing_with_cache(shared, recs, &Default::default(), &view, false, false, false)
}

/// Whether every server that is switched on and has connections answered 430
/// or 451 for the article (in `recs`, `shared`'s availability cache for `id`,
/// or through a non-young backbone miss), and no attempt failed any other way:
/// not found for this fetch, as the per-server download took a 451.
#[cfg(unix)]
pub fn missing_on_usable_for(
    shared: &Shared,
    id: &str,
    posted: Option<std::time::SystemTime>,
    recs: &[Rec],
) -> bool {
    let (known, view, young) = cached_missing_context(shared, id, posted);
    missing_with_cache(shared, recs, &known, &view, young, true, true)
}

/// Same as [`missing_on_usable_for`], judged from `recs` alone without looking
/// up cached misses by message id.
#[cfg(unix)]
pub fn missing_on_usable(shared: &Shared, recs: &[Rec]) -> bool {
    let view = shared.pool.pool().backend_view();
    missing_with_cache(shared, recs, &Default::default(), &view, false, true, true)
}

/// Whether every server that is switched on and has connections is among
/// `idx` (nntp-rs indices): with those ruled out, no server is left to ask.
#[cfg(unix)]
pub fn every_usable_server_in(shared: &Shared, idx: &[usize]) -> bool {
    shared
        .servers
        .iter()
        .enumerate()
        .all(|(i, s)| !(s.active.load(Ordering::SeqCst) && s.max_connections > 0) || idx.contains(&i))
}

/// Whether an attempt failed for a reason that may pass (a timeout, a lost
/// connection, a refused login, an unreachable backend), not because its body
/// did not decode or was too large, nor with a 430: asking again, without the
/// servers whose body was bad, may still bring the article.
pub fn other_server_failed_passingly(recs: &[Rec]) -> bool {
    recs.iter().any(|r| {
        matches!(r.outcome, Seen::Failed(_) | Seen::Unreachable(_))
            && !matches!(r.fail, Some(FailKind::Decode(_) | FailKind::TooLarge))
    })
}

/// Whether a server the fetch did not ask (no attempt in `recs`, not in
/// `skip`) was passed over because it is blocked for now (a refused or failed
/// connection, for RetryInterval): nntp-rs marks such a server tried without
/// an attempt, and it may have the article once the block ends. A server
/// switched off is not waited for (as [`missing_on_usable`] takes it): a
/// config with one would otherwise retry every bad copy for nothing.
#[cfg(unix)]
pub fn unasked_server_may_return(shared: &Shared, recs: &[Rec], skip: &[usize]) -> bool {
    let pool = crate::net::active_server_pool();
    shared.servers.iter().enumerate().any(|(i, s)| {
        s.active.load(Ordering::SeqCst)
            && s.max_connections > 0
            && !skip.contains(&i)
            && !recs.iter().any(|r| r.server == i)
            && (blocked_unreachable(s.id) || pool.as_ref().is_some_and(|p| p.is_server_blocked(s)))
    })
}

/// Blocks server `id` for `for_` as a failed connection would.
#[cfg(all(test, unix))]
pub(crate) fn block_for_test(id: i32, for_: Duration) {
    note_block(id, for_, false);
}

/// Servers nntp-rs blocked, by RustyGet server id: until when, and whether
/// a refused login did it. Written in [`EventLog`]'s `server_blocked` (on
/// nntp-rs's I/O thread, before the failed fetch returns), so a caller sees
/// the block of the attempt it just made.
#[cfg(unix)]
static BLOCKS: std::sync::Mutex<Vec<(i32, std::time::Instant, bool)>> = std::sync::Mutex::new(Vec::new());

#[cfg(unix)]
fn note_block(id: i32, for_: Duration, auth: bool) {
    let now = std::time::Instant::now();
    if let Ok(mut b) = BLOCKS.lock() {
        let until = now + for_;
        b.retain(|e| e.0 != id);
        b.push((id, until, auth));
    }
    if let Ok(mut r) = AUTH_REFUSALS.lock() {
        // a block for another reason (the server took the login this time, or
        // could not be reached at all) ends what the refusal said
        r.retain(|e| e.0 != id);
        if auth {
            r.push((id, now + for_.max(AUTH_REFUSAL_MEMORY)));
        }
    }
}

/// Forgets every recorded login refusal: the servers changed (new
/// credentials, maybe), so none of them is known to refuse logins.
#[cfg(unix)]
fn forget_auth_refusals() {
    if let Ok(mut r) = AUTH_REFUSALS.lock() {
        r.clear();
    }
}

/// Minimum duration a refused login keeps a server counted as refusing logins
/// for [`missing_on_all_but_refusing`]. Its block lasts only RetryInterval (one
/// second on the test instance), so the block alone would be over by the time
/// the fetch's walk is judged; longer nntp-rs auth backoffs keep this memory
/// alive through the full block window (`for_.max(AUTH_REFUSAL_MEMORY)`).
#[cfg(unix)]
const AUTH_REFUSAL_MEMORY: Duration = Duration::from_secs(5 * 60);

/// Servers nntp-rs blocked for a refused login, by RustyGet server id, with
/// the deadline until which the refusal stays remembered.
#[cfg(unix)]
static AUTH_REFUSALS: std::sync::Mutex<Vec<(i32, std::time::Instant)>> = std::sync::Mutex::new(Vec::new());

/// Whether server `id` is still within its remembered login-refusal window at
/// `now`, and has not been blocked as unreachable since.
#[cfg(unix)]
fn refused_login_at(id: i32, now: std::time::Instant) -> bool {
    !blocked_unreachable_at(id, now)
        && AUTH_REFUSALS
            .lock()
            .is_ok_and(|r| r.iter().any(|e| e.0 == id && now < e.1))
}

/// Whether server `id` refused a login within `for_.max(AUTH_REFUSAL_MEMORY)`
/// of the refusal, and was not blocked for any other reason since.
#[cfg(unix)]
fn refused_login_lately(id: i32) -> bool {
    refused_login_at(id, std::time::Instant::now())
}

/// Shared evaluation for [`missing_on_all_but_refusing_for`] and [`missing_on_all_but_refusing`].
#[cfg(unix)]
fn missing_on_all_but_refusing_with_cache(
    shared: &Shared,
    recs: &[Rec],
    known: &nntp_rs::availability::Known,
    view: &nntp_rs::backend::BackendView,
    young: bool,
) -> bool {
    let auth_refused = |r: &Rec| matches!(r.outcome, Seen::Failed(_)) && r.fail == Some(FailKind::Auth);
    if (!recs.iter().any(|r| r.outcome == Seen::Missing)
        && !any_usable_cached_miss(shared, known, view, young))
        || recs.iter().any(|r| !matches!(r.outcome, Seen::Missing | Seen::Removed) && !auth_refused(r))
    {
        return false;
    }
    let misses: Vec<crate::nntp::BackboneMiss> = recs
        .iter()
        .filter(|r| r.outcome == Seen::Missing)
        .filter_map(|r| shared.server(r.server))
        .map(|s| crate::nntp::BackboneMiss { group: s.group(), retention: s.retention })
        .collect();
    shared.servers.iter().enumerate().all(|(i, s)| {
        let usable = s.active.load(Ordering::SeqCst) && s.max_connections > 0;
        !usable
            || recs.iter().any(|r| r.server == i)
            || cached_rules_out(i, known, view, young)
            || (!young
                && misses
                    .iter()
                    .any(|m| crate::nntp::backbone_miss_covers(m, s.group(), s.retention)))
            || refused_login_lately(s.id)
    })
}

/// Whether a fetch that ended in a temporary error has in fact found the
/// article missing on every server that can deliver one: at least one server
/// answered 430 (in `recs` or `shared`'s availability cache for `id`), every
/// other server that is switched on answered 430 or 451 (itself, cached, or
/// through a non-young backbone miss), or refuses logins (this attempt's login
/// was refused, or one was within [`AUTH_REFUSAL_MEMORY`]). Any other failure
/// in `recs` (e.g. a timeout, connection limit, or unreachable backend) still
/// holds the article for retries. Not proof for [`missing_everywhere_for`]:
/// the refusing server was never asked.
#[cfg(unix)]
pub fn missing_on_all_but_refusing_for(
    shared: &Shared,
    id: &str,
    posted: Option<std::time::SystemTime>,
    recs: &[Rec],
) -> bool {
    let (known, view, young) = cached_missing_context(shared, id, posted);
    missing_on_all_but_refusing_with_cache(shared, recs, &known, &view, young)
}

/// Same as [`missing_on_all_but_refusing_for`], judged from `recs` alone
/// without looking up cached misses by message id.
#[cfg(unix)]
pub fn missing_on_all_but_refusing(shared: &Shared, recs: &[Rec]) -> bool {
    let view = shared.pool.pool().backend_view();
    missing_on_all_but_refusing_with_cache(shared, recs, &Default::default(), &view, false)
}

/// Whether nntp-rs holds the server `id` blocked at `now` because it could not
/// be connected to (not for a refused login).
#[cfg(unix)]
fn blocked_unreachable_at(id: i32, now: std::time::Instant) -> bool {
    BLOCKS.lock().is_ok_and(|b| b.iter().any(|e| e.0 == id && e.1 > now && !e.2))
}

/// Whether nntp-rs holds the server `id` blocked now because it could not
/// be connected to (not for a refused login).
#[cfg(unix)]
fn blocked_unreachable(id: i32) -> bool {
    blocked_unreachable_at(id, std::time::Instant::now())
}

/// Whether a failed fetch should wait for a news server instead of spending
/// an article retry, as the per-connection download did for a connection it
/// could not establish: no attempt had a connection (a fresh connection that
/// failed before any byte counts as none), none was a refused login, and a
/// required (not optional) server the fetch may ask (switched on, with
/// connections, not in `skip`) is blocked now because it could not be
/// reached. `connect_error` is true for an error that says the same with no
/// attempts of its own (no server could be asked, or a single-flight leader's
/// connect failure). Anything else (a refused login, a server switched off,
/// every other server passed over for retention) spends retries as before.
#[cfg(unix)]
pub fn wait_for_required(shared: &Shared, recs: &[Rec], connect_error: bool, skip: &[usize]) -> bool {
    let no_connection = if recs.is_empty() {
        connect_error
    } else {
        recs.iter().all(|r| {
            let connected = r.connected && !(r.fail.is_some() && r.fresh && r.wire_bytes == 0);
            !connected && matches!(r.outcome, Seen::Failed(_)) && r.fail != Some(FailKind::Auth)
        })
    };
    no_connection
        && shared.servers.iter().enumerate().any(|(i, s)| {
            s.active.load(Ordering::SeqCst)
                && s.max_connections > 0
                && !s.optional
                && !skip.contains(&i)
                && blocked_unreachable(s.id)
        })
}

/// Servers switched on with connections: the ones a fetch can ask.
#[cfg(unix)]
pub fn usable_count(shared: &Shared) -> usize {
    shared
        .servers
        .iter()
        .filter(|s| s.active.load(Ordering::SeqCst) && s.max_connections > 0)
        .count()
}

#[cfg(unix)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PoolConfigSig {
    light_connections: i32,
    article_timeout: i32,
    retry_interval: i32,
    cert_check: bool,
    cert_store: Vec<u8>,
    server_pins: Vec<(i32, Option<std::net::IpAddr>)>,
}

#[cfg(unix)]
fn current_config_sig(servers: &[std::sync::Arc<RsNewsServer>], retry_interval: i32) -> PoolConfigSig {
    let opts = crate::options::active_options();
    let (light_connections, article_timeout, cert_check, cert_store) = opts
        .as_deref()
        .map_or((crate::light_pool::LIGHT_MAX, 60, true, Vec::new()), |o| {
            let s = o.scalars();
            (
                s.light_connections,
                s.article_timeout,
                s.cert_check != 0,
                o.str_bytes(crate::options::OptStr::CertStore).to_vec(),
            )
        });
    let server_pins = servers
        .iter()
        .map(|s| (s.id, crate::addrpick::pinned_ip(s.id)))
        .collect();
    PoolConfigSig {
        light_connections,
        article_timeout,
        retry_interval,
        cert_check,
        cert_store,
        server_pins,
    }
}

#[cfg(unix)]
fn initial_discovered(servers: &[std::sync::Arc<RsNewsServer>]) -> Vec<crate::backbones::LiveServerBackbone> {
    servers
        .iter()
        .map(|srv| {
            let backbone = if srv.configured_group > 0 {
                crate::backbones::name_of(srv.configured_group).unwrap_or_default()
            } else {
                String::new()
            };
            crate::backbones::LiveServerBackbone {
                id: srv.id,
                host: String::from_utf8_lossy(srv.host.to_bytes()).into_owned(),
                port: srv.port,
                backbone,
                persisted: srv.configured_group > 0,
            }
        })
        .collect()
}

/// The process-wide nntp-rs pool: every news server connection of the
/// daemon (downloads, repair and donor fetches, checks, probes) goes
/// through it. Built from the server pool's servers for one server
/// configuration generation; a server change builds a new one.
#[cfg(unix)]
pub struct Shared {
    pub pool: nntp_rs::BlockingPool,
    /// The server pool generation this pool serves (moves on when only a
    /// server's Active flag changed).
    generation: std::sync::atomic::AtomicI32,
    pool_epoch: u64,
    /// The RustyGet server behind each nntp-rs server index.
    servers: Vec<std::sync::Arc<RsNewsServer>>,
    /// A rebuild replaced this pool (see [`rebuild`]).
    retired: std::sync::atomic::AtomicBool,
    config_sig: PoolConfigSig,
    /// Per-server effective and persisted backbone status for UI queries.
    discovered: std::sync::Mutex<Vec<crate::backbones::LiveServerBackbone>>,
}

#[cfg(unix)]
impl Shared {
    /// The server pool generation this pool serves.
    pub fn generation(&self) -> i32 {
        self.generation.load(Ordering::SeqCst)
    }

    /// Whether a rebuild replaced this pool: its server indices and ids are
    /// not the current servers'.
    pub fn is_retired(&self) -> bool {
        self.retired.load(Ordering::SeqCst)
    }

    /// Marks this pool replaced, as a rebuild does.
    #[cfg(test)]
    pub(crate) fn retire_for_test(&self) {
        self.retired.store(true, Ordering::SeqCst);
    }

    /// A pool over `servers` that is never installed as the process-wide one.
    #[cfg(test)]
    pub(crate) fn for_test(servers: Vec<std::sync::Arc<RsNewsServer>>) -> std::sync::Arc<Shared> {
        let discovered = initial_discovered(&servers);
        std::sync::Arc::new(Shared {
            pool: nntp_rs::BlockingPool::new(pool_config(&servers, 10), 2).expect("test pool"),
            generation: std::sync::atomic::AtomicI32::new(0),
            pool_epoch: 0,
            servers,
            retired: std::sync::atomic::AtomicBool::new(false),
            config_sig: PoolConfigSig::default(),
            discovered: std::sync::Mutex::new(discovered),
        })
    }

    /// The nntp-rs index of the RustyGet server `id`.
    pub fn index_of(&self, id: i32) -> Option<usize> {
        self.servers.iter().position(|s| s.id == id)
    }

    /// How many servers the pool has.
    pub fn server_count(&self) -> usize {
        self.servers.len()
    }

    /// The RustyGet server at nntp-rs index `idx`.
    pub fn server(&self, idx: usize) -> Option<&std::sync::Arc<RsNewsServer>> {
        self.servers.get(idx)
    }

    /// "Name (host)", as RustyGet's log lines name a server's connection.
    pub fn conn_name(&self, idx: usize) -> Vec<u8> {
        self.servers.get(idx).map_or_else(Vec::new, |s| {
            crate::artwritercore::article_dl_format_connection_name(
                s.name.to_bytes(),
                s.host.to_bytes(),
            )
        })
    }

    /// Closes connections idle longer than `older_than`.
    pub fn close_idle(&self, older_than: Duration) {
        self.pool.close_idle(older_than);
    }

    /// Active nntp-rs connections checked out right now (download + light).
    pub fn connections_in_use(&self) -> usize {
        self.pool
            .stats()
            .iter()
            .map(|s| s.in_use_download + s.in_use_light)
            .sum()
    }

    /// `(server id, light reserve, light connections busy)` per server from nntp-rs.
    pub fn light_status(&self) -> Vec<(i32, i32, i32)> {
        self.servers
            .iter()
            .zip(self.pool.stats())
            .map(|(srv, st)| {
                (
                    srv.id,
                    i32::try_from(st.light_size).unwrap_or(i32::MAX),
                    i32::try_from(st.in_use_light).unwrap_or(i32::MAX),
                )
            })
            .collect()
    }

    pub fn stats(&self) -> Vec<nntp_rs::ServerStats> {
        self.pool.stats()
    }

    pub fn total_bytes_per_sec(&self) -> u64 {
        self.pool.total_bytes_per_sec()
    }

    pub fn backend_bytes_per_sec(&self) -> Vec<(String, u64)> {
        self.pool.backend_bytes_per_sec()
    }
}

/// Pure helper for [`filter_hedged_skip_servers`]: merges `base_skip` with
/// `hedged_slow` server indices without ever skipping the last active
/// non-skipped server at a given priority level.
pub fn filter_hedged_skip_servers_levels(
    servers: &[(bool, i32)],
    base_skip: &[usize],
    hedged_slow: &[usize],
) -> Vec<usize> {
    let mut skip = base_skip.to_vec();
    for &idx in hedged_slow {
        if idx >= servers.len() || skip.contains(&idx) {
            continue;
        }
        let (active, level) = servers[idx];
        if !active {
            skip.push(idx);
            continue;
        }
        let remaining_same_level = servers
            .iter()
            .enumerate()
            .filter(|(j, &(act, lvl))| *j != idx && act && lvl == level && !skip.contains(j))
            .count();
        if remaining_same_level > 0 {
            skip.push(idx);
        }
    }
    skip
}

/// Merges `base_skip` with straggler-hedged slow servers while keeping at least
/// one active server per priority level when available.
#[cfg(unix)]
pub fn filter_hedged_skip_servers(
    shared: &Shared,
    base_skip: &[usize],
    hedged_slow: &[usize],
) -> Vec<usize> {
    if hedged_slow.is_empty() {
        return base_skip.to_vec();
    }
    let levels: Vec<(bool, i32)> = shared
        .servers
        .iter()
        .map(|s| (s.active.load(Ordering::Relaxed), s.level))
        .collect();
    filter_hedged_skip_servers_levels(&levels, base_skip, hedged_slow)
}

#[cfg(unix)]
static SHARED: std::sync::RwLock<Option<std::sync::Arc<Shared>>> = std::sync::RwLock::new(None);

/// The current nntp-rs pool, if the daemon has news servers.
#[cfg(unix)]
pub fn shared() -> Option<std::sync::Arc<Shared>> {
    SHARED.read().ok().and_then(|g| g.clone())
}

/// Recently fetched bodies kept for callers that come back for the same
/// article (dupe, fleet and repair borrows), besides single-flight for
/// concurrent ones: decoded bytes.
pub const BODY_CACHE_BYTES: usize = 64 << 20;

/// [`BODY_CACHE_BYTES`], or the test hook's size (`RUSTYGET_TEST_BODY_CACHE_BYTES`): a
/// functional scenario shrinks the cache to stand for a long download that pushed earlier
/// bodies out (soak r0045 fetched a copy's lent articles again minutes later).
#[cfg(unix)]
fn body_cache_bytes() -> usize {
    std::env::var("RUSTYGET_TEST_BODY_CACHE_BYTES")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(BODY_CACHE_BYTES)
}

/// A pool event, handed from nntp-rs's I/O tasks (which must not block) to
/// [`EventLog`]'s thread.
#[cfg(unix)]
enum PoolEvent {
    Blocked { server: usize, secs: u64, reason: String },
    CapLowered { server: usize, cap: usize },
}

/// Logs nntp-rs's pool events as RustyGet's server pool did, and blocks the
/// server in RustyGet's pool too (the Status page and the level rules read
/// that). The work runs on a thread of its own that ends with the pool.
#[cfg(unix)]
struct EventLog {
    tx: std::sync::Mutex<std::sync::mpsc::Sender<PoolEvent>>,
    /// RustyGet server ids by nntp-rs index.
    ids: Vec<i32>,
}

#[cfg(unix)]
impl EventLog {
    fn new(servers: Vec<std::sync::Arc<RsNewsServer>>) -> Self {
        let ids = servers.iter().map(|s| s.id).collect();
        let (tx, rx) = std::sync::mpsc::channel::<PoolEvent>();
        let _ = std::thread::Builder::new().name("pool-events".into()).spawn(move || {
            for ev in rx {
                let label = |i: usize| {
                    servers.get(i).map(|s| {
                        (
                            std::sync::Arc::clone(s),
                            format!(
                                "{} ({})",
                                String::from_utf8_lossy(s.name.to_bytes()),
                                String::from_utf8_lossy(s.host.to_bytes())
                            ),
                        )
                    })
                };
                match ev {
                    PoolEvent::Blocked { server, secs, reason } => {
                        let Some((srv, name)) = label(server) else { continue };
                        if let Some(pool) = crate::net::active_server_pool() {
                            pool.block_server(&srv);
                        }
                        let msg = format!("{name}: not used for {secs} s: {reason}");
                        crate::log::log_active_bytes(crate::log::MK_DEBUG, msg.as_bytes());
                    }
                    PoolEvent::CapLowered { server, cap } => {
                        let Some((_, name)) = label(server) else { continue };
                        let msg = format!(
                            "{name} refused a connection at its limit; using at most {cap} connections for a while"
                        );
                        crate::log::log_active_bytes(crate::log::MK_WARNING, msg.as_bytes());
                    }
                }
            }
        });
        Self { tx: std::sync::Mutex::new(tx), ids }
    }

    fn send(&self, ev: PoolEvent) {
        if let Ok(tx) = self.tx.lock() {
            let _ = tx.send(ev);
        }
    }
}

#[cfg(unix)]
impl nntp_rs::PoolEvents for EventLog {
    fn server_blocked(&self, server: usize, for_: Duration, reason: &nntp_rs::Error) {
        if let Some(&id) = self.ids.get(server) {
            note_block(id, for_, matches!(reason, nntp_rs::Error::Auth { .. }));
        }
        self.send(PoolEvent::Blocked { server, secs: for_.as_secs(), reason: reason.to_string() });
    }

    fn cap_lowered(&self, server: usize, cap: usize) {
        self.send(PoolEvent::CapLowered { server, cap });
    }
}

#[cfg(unix)]
fn active_speed_limit_bps() -> u64 {
    crate::ffi::active_workstate().map_or(0, |w| u64::try_from(w.speed_limit()).unwrap_or(0))
}

/// Syncs `WorkState::speed_limit()` (bytes/s) to the active nntp-rs pool.
#[cfg(unix)]
pub fn sync_speed_limit() {
    if let Some(sh) = shared() {
        sh.pool.set_speed_limit(active_speed_limit_bps());
    }
}

/// The nntp-rs pool configuration for `servers` and the current options.
#[cfg(unix)]
pub fn pool_config(
    servers: &[std::sync::Arc<RsNewsServer>],
    retry_interval: i32,
) -> nntp_rs::PoolConfig {
    use std::os::unix::ffi::OsStrExt;
    let opts = crate::options::active_options();
    let (light_cap, article_timeout, cert_check, cert_store_path) = opts
        .as_deref()
        .map_or((crate::light_pool::LIGHT_MAX, 60, true, Vec::new()), |o| {
            let s = o.scalars();
            (
                s.light_connections,
                s.article_timeout,
                s.cert_check != 0,
                o.str_bytes(crate::options::OptStr::CertStore).to_vec(),
            )
        });
    let ca_pem = if cert_check && !cert_store_path.is_empty() {
        let path = std::path::Path::new(std::ffi::OsStr::from_bytes(&cert_store_path));
        if path.is_dir() {
            crate::log::log_active_bytes(
                crate::log::MK_WARNING,
                format!("CertStore {} is a directory; nntp-rs requires a PEM file", path.display())
                    .as_bytes(),
            );
            None
        } else {
            match std::fs::read(path) {
                Ok(bytes) if !bytes.is_empty() => Some(bytes),
                Ok(_) => None,
                Err(e) => {
                    crate::log::log_active_bytes(
                        crate::log::MK_WARNING,
                        format!("Could not read CertStore {}: {e}", path.display()).as_bytes(),
                    );
                    None
                }
            }
        }
    } else {
        None
    };
    let light_cap = usize::try_from(light_cap).unwrap_or(0);
    let io_timeout = Duration::from_secs(u64::try_from(article_timeout.max(1)).unwrap_or(60));
    let configs = servers
        .iter()
        .map(|s| {
            let mut c = server_config_with_options(s, light_cap, cert_check, ca_pem.as_deref());
            c.io_timeout = io_timeout;
            c.connect_timeout = io_timeout;
            c
        })
        .collect();
    nntp_rs::PoolConfig {
        servers: configs,
        limits: nntp_rs::Limits {
            body_cache_bytes: body_cache_bytes(),
            // no deadline for a whole fetch (a slot wait plus a paced body can be
            // long under a speed limit): each read waits at most ArticleTimeout,
            // and the hanging-download check catches a stalled one, as before
            article_timeout: Duration::from_secs(24 * 3600),
            ..Default::default()
        },
        policy: nntp_rs::PoolPolicy {
            retry_interval: Duration::from_secs(u64::try_from(retry_interval.max(1)).unwrap_or(10)),
            ..Default::default()
        },
        events: Some(nntp_rs::Events::new(EventLog::new(servers.to_vec()))),
        ..Default::default()
    }
}

/// Builds the nntp-rs pool for the server pool's servers (start-up and every
/// server change) and starts backend identification on it.
#[cfg(unix)]
pub fn rebuild(pool: &crate::net::NzbgetRsServerPool) {
    let servers = pool.servers_snapshot();
    let generation = pool.generation();
    let next_sig = current_config_sig(&servers, pool.retry_interval());
    if let Some(cur) = shared() {
        let same = cur.servers.len() == servers.len()
            && cur.servers.iter().zip(&servers).all(|(a, b)| std::sync::Arc::ptr_eq(a, b));
        if same && cur.config_sig == next_sig {
            // only Active flags can have changed: switch them in place
            for (i, s) in servers.iter().enumerate() {
                cur.pool
                    .set_server_active(i, s.active.load(Ordering::SeqCst) && s.max_connections > 0);
            }
            cur.pool.set_speed_limit(active_speed_limit_bps());
            cur.generation.fetch_max(generation, Ordering::SeqCst);
            spawn_identification(generation);
            return;
        }
    }
    forget_auth_refusals();
    let next = if servers.is_empty() {
        None
    } else {
        let threads = std::thread::available_parallelism().map_or(4, |n| n.get().clamp(2, 8));
        match nntp_rs::BlockingPool::new(pool_config(&servers, pool.retry_interval()), threads) {
            Ok(p) => {
                p.set_speed_limit(active_speed_limit_bps());
                let discovered = initial_discovered(&servers);
                Some(std::sync::Arc::new(Shared {
                    pool: p,
                    generation: std::sync::atomic::AtomicI32::new(generation),
                    pool_epoch: pool.stats_epoch(),
                    servers,
                    retired: std::sync::atomic::AtomicBool::new(false),
                    config_sig: next_sig,
                    discovered: std::sync::Mutex::new(discovered),
                }))
            }
            Err(e) => {
                crate::log::log_active_bytes(
                    crate::log::MK_ERROR,
                    format!("Could not set up the news server connections: {e}").as_bytes(),
                );
                None
            }
        }
    };
    let ready = next.is_some();
    let old = SHARED.write().ok().and_then(|mut g| std::mem::replace(&mut *g, next));
    if let Some(old) = old {
        // Mark retired BEFORE waking/retiring the pool so any in-flight
        // fetch_shared() returning because of retire() immediately observes
        // old.is_retired() == true (and records no bad bodies on the old ids).
        old.retired.store(true, Ordering::SeqCst);
        // the old pool opens no new connection and closes its idle ones now, so
        // an account never has the old pool's sockets beside the new pool's;
        // requests still running on it finish on their own Arc
        old.pool.retire();
        crate::articlefetcher::forget_bad_bodies();
    }
    if ready {
        spawn_identification(generation);
    }
}

/// Refreshes the active `nntp-rs` pool when global connection options
/// (`ArticleTimeout`, `ArticleInterval`, `LightConnections`, `CertCheck`,
/// `CertStore`, or server IP pins) or speed limits change while the server list
/// itself is unchanged. Returns `true` when the `nntp-rs` pool was rebuilt.
#[cfg(unix)]
pub fn sync_global_options(pool: &crate::net::NzbgetRsServerPool) -> bool {
    let servers = pool.servers_snapshot();
    let next_sig = current_config_sig(&servers, pool.retry_interval());
    if let Some(cur) = shared() {
        let same = cur.servers.len() == servers.len()
            && cur.servers.iter().zip(&servers).all(|(a, b)| std::sync::Arc::ptr_eq(a, b));
        if same && cur.config_sig == next_sig {
            cur.pool.set_speed_limit(active_speed_limit_bps());
            return false;
        }
    }
    rebuild(pool);
    true
}

/// Identifies which servers read one article store (nntp-rs
/// `identify_backends`, backbone "auto" for servers without one) on a thread
/// of its own, logs the grouping and puts the servers of one store on one
/// RustyGet backbone too. nntp-rs then shares a 430 within each store; the
/// RustyGet backbone keeps the rest of the daemon (dupe health ranks, the
/// Status page) in step. `generation` is the pool's; a result for an older
/// one is dropped.
#[cfg(unix)]
pub fn spawn_identification(generation: i32) {
    // one run at a time: a request while one runs makes it run again for the
    // pool current then. Recording a request and the worker going idle happen
    // under one lock, so no request is lost between the worker's last check
    // and its exit.
    {
        let mut st = ID_STATE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.running {
            st.again = true;
            return;
        }
        st.running = true;
        st.again = false;
    }
    let spawned = std::thread::Builder::new().name("backend-id".into()).spawn(move || {
        // a panicking run must not leave identification marked running forever
        struct Idle;
        impl Drop for Idle {
            fn drop(&mut self) {
                if std::thread::panicking() {
                    ID_STATE.lock().unwrap_or_else(std::sync::PoisonError::into_inner).running = false;
                }
            }
        }
        let _idle = Idle;
        let mut generation = generation;
        loop {
            identify(generation);
            // the worker stays `running` until it finds no request under the lock
            loop {
                let mut st = ID_STATE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if !st.again {
                    st.running = false;
                    return;
                }
                st.again = false;
                drop(st);
                if let Some(s) = shared() {
                    generation = s.generation();
                    break;
                }
            }
        }
    });
    if spawned.is_err() {
        ID_STATE.lock().unwrap_or_else(std::sync::PoisonError::into_inner).running = false;
    }
}

/// Backend identification's worker: one at a time (`running`), and whether
/// a request came while it ran (`again`).
#[cfg(unix)]
struct IdState {
    running: bool,
    again: bool,
}

#[cfg(unix)]
static ID_STATE: std::sync::Mutex<IdState> = std::sync::Mutex::new(IdState { running: false, again: false });

/// Whether backend identification is currently probing news servers.
#[cfg(unix)]
pub fn identification_running() -> bool {
    ID_STATE
        .lock()
        .map_or(false, |st| st.running)
}

/// Whether backend identification is currently probing news servers.
#[cfg(not(unix))]
pub fn identification_running() -> bool {
    false
}

/// Current per-server backbone state learned or configured for the active pool.
#[cfg(unix)]
pub fn live_server_backbones() -> Vec<crate::backbones::LiveServerBackbone> {
    shared()
        .and_then(|s| s.discovered.lock().ok().map(|g| g.clone()))
        .unwrap_or_default()
}

/// Current per-server backbone state learned or configured for the active pool.
#[cfg(not(unix))]
pub fn live_server_backbones() -> Vec<crate::backbones::LiveServerBackbone> {
    Vec::new()
}

#[cfg(unix)]
fn refresh_discovered_from_servers(
    s: &Shared,
    generation: i32,
    hosts: &[String],
    outcome: &IdentifiedOutcome,
    persisted_ids: &[i32],
) {
    if shared().is_none_or(|now| now.generation() != generation) {
        return;
    }
    if let Ok(mut guard) = s.discovered.lock() {
        let prev = std::mem::take(&mut *guard);
        *guard = s
            .servers
            .iter()
            .enumerate()
            .map(|(i, srv)| {
                let host = hosts
                    .get(i)
                    .cloned()
                    .unwrap_or_else(|| String::from_utf8_lossy(srv.host.to_bytes()).into_owned());
                let active = srv.active.load(Ordering::SeqCst) && srv.max_connections > 0;
                let backbone = if srv.configured_group > 0 {
                    crate::backbones::name_of(srv.configured_group).unwrap_or_default()
                } else if active {
                    outcome
                        .persist
                        .get(i)
                        .and_then(|p| p.clone())
                        .or_else(|| {
                            outcome
                                .in_memory
                                .get(i)
                                .copied()
                                .and_then(crate::backbones::name_of)
                        })
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                let was_persisted = !backbone.is_empty()
                    && prev.iter().any(|p| {
                        p.persisted
                            && p.id == srv.id
                            && p.host.eq_ignore_ascii_case(&host)
                            && p.port == srv.port
                            && crate::backbones::normalize(&p.backbone)
                                == crate::backbones::normalize(&backbone)
                    });
                crate::backbones::LiveServerBackbone {
                    id: srv.id,
                    host,
                    port: srv.port,
                    persisted: srv.configured_group > 0
                        || was_persisted
                        || persisted_ids.contains(&srv.id),
                    backbone,
                }
            })
            .collect();
    }
}

#[cfg(unix)]
fn persist_and_record_backbones(
    s: &Shared,
    generation: i32,
    names: &[String],
    hosts: &[String],
    outcome: &IdentifiedOutcome,
) {
    use crate::log::{log_active_bytes, MK_DETAIL, MK_INFO};
    if shared().is_none_or(|now| now.generation() != generation) {
        return;
    }
    let patches_owned: Vec<(i32, String, i32, String, usize)> = s
        .servers
        .iter()
        .enumerate()
        .filter_map(|(i, srv)| {
            if srv.configured_group > 0 {
                return None;
            }
            let bb = outcome.persist.get(i)?.as_ref()?;
            let host = hosts.get(i)?.trim().to_string();
            if host.is_empty() {
                return None;
            }
            Some((srv.id, host, srv.port, bb.clone(), i))
        })
        .collect();

    let mut persisted_ids: Vec<i32> = Vec::new();
    if !patches_owned.is_empty() {
        let cfg_path = crate::options::active_options().and_then(|o| {
            let b = o.str_bytes(crate::options::OptStr::ConfigFile);
            if b.is_empty() { None } else { Some(b.to_vec()) }
        });
        if let Some(cfg_bytes) = cfg_path {
            let patch_refs: Vec<crate::configfile::BackbonePatch<'_>> = patches_owned
                .iter()
                .map(|(id, host, port, bb, _)| crate::configfile::BackbonePatch {
                    server_id: *id,
                    expected_host: host.as_str(),
                    expected_port: *port,
                    backbone: bb.as_str(),
                })
                .collect();
            match crate::configfile::patch_empty_server_backbones(&cfg_bytes, &patch_refs) {
                Ok(ids) => {
                    for &id in &ids {
                        if let Some((_, _, _, bb, idx)) =
                            patches_owned.iter().find(|(pid, ..)| *pid == id)
                        {
                            let msg = format!(
                                "{}: saved discovered backbone {bb} to configuration",
                                names[*idx]
                            );
                            log_active_bytes(MK_INFO, msg.as_bytes());
                        }
                    }
                    persisted_ids = ids;
                }
                Err(why) => {
                    let detail = match why {
                        crate::configfile::SaveError::Conflict => "configuration changed concurrently".to_string(),
                        crate::configfile::SaveError::Failed(msg) => msg,
                    };
                    let msg = format!("Could not save discovered backbones to configuration: {detail}");
                    log_active_bytes(MK_DETAIL, msg.as_bytes());
                }
            }
        }
    }

    refresh_discovered_from_servers(s, generation, hosts, outcome, &persisted_ids);
}

#[cfg(unix)]
fn identify(generation: i32) {
    use crate::log::{log_active_bytes, MK_INFO};
    let Some(s) = shared() else {
        return;
    };
    if s.generation() != generation {
        return;
    }
    let hosts: Vec<String> = s
        .servers
        .iter()
        .map(|srv| String::from_utf8_lossy(srv.host.to_bytes()).into_owned())
        .collect();
    let configured: Vec<i32> = s.servers.iter().map(|srv| srv.configured_group).collect();
    let active_indices: Vec<usize> = s
        .servers
        .iter()
        .enumerate()
        .filter(|(_, srv)| srv.active.load(Ordering::SeqCst) && srv.max_connections > 0)
        .map(|(i, _)| i)
        .collect();
    if active_indices.is_empty() {
        let mut changed = false;
        for srv in &s.servers {
            if srv.group() != srv.configured_group {
                srv.set_group(srv.configured_group);
                changed = true;
            }
        }
        if changed {
            crate::articlefetcher::forget_missing_everywhere();
        }
        let outcome = IdentifiedOutcome {
            in_memory: configured.clone(),
            persist: vec![None; s.servers.len()],
        };
        refresh_discovered_from_servers(&s, generation, &hosts, &outcome, &[]);
        return;
    }

    let names: Vec<String> = s
        .servers
        .iter()
        .map(|srv| String::from_utf8_lossy(srv.name.to_bytes()).into_owned())
        .collect();

    if active_indices.len() == 1 {
        let idx = active_indices[0];
        let srv = &s.servers[idx];
        let mut changed = false;
        for (i, other) in s.servers.iter().enumerate() {
            if i != idx && other.group() != other.configured_group {
                other.set_group(other.configured_group);
                changed = true;
            }
        }
        if srv.configured_group > 0 {
            if changed {
                crate::articlefetcher::forget_missing_everywhere();
            }
            let outcome = IdentifiedOutcome {
                in_memory: configured.clone(),
                persist: vec![None; s.servers.len()],
            };
            refresh_discovered_from_servers(&s, generation, &hosts, &outcome, &[]);
            return;
        }
        let lookup = crate::backbones::lookup(&hosts[idx]);
        if lookup.kind == crate::backbones::MatchKind::Skipped {
            if srv.group() != 0 {
                srv.set_group(0);
                changed = true;
            }
            if changed {
                crate::articlefetcher::forget_missing_everywhere();
            }
            let outcome = IdentifiedOutcome {
                in_memory: configured.clone(),
                persist: vec![None; s.servers.len()],
            };
            refresh_discovered_from_servers(&s, generation, &hosts, &outcome, &[]);
            return;
        }
        let known = if lookup.kind == crate::backbones::MatchKind::Confirmed {
            lookup.backbones.into_iter().next()
        } else {
            crate::backbones::detected_for_host(&hosts[idx])
        };
        if let Some(bb) = known {
            let id = crate::backbones::intern(&bb);
            let taken_by_other = s
                .servers
                .iter()
                .enumerate()
                .any(|(j, other)| j != idx && other.configured_group == id);
            let mut outcome = IdentifiedOutcome {
                in_memory: configured.clone(),
                persist: vec![None; s.servers.len()],
            };
            if id > 0 && !taken_by_other {
                outcome.in_memory[idx] = id;
                outcome.persist[idx] = Some(bb.clone());
                if srv.group() != id {
                    srv.set_group(id);
                    changed = true;
                    let msg = format!(
                        "{}: backbone {bb} (backend identification); a 430 there is not asked again on its other servers",
                        names[idx]
                    );
                    log_active_bytes(MK_INFO, msg.as_bytes());
                }
            }
            if changed {
                crate::articlefetcher::forget_missing_everywhere();
            }
            persist_and_record_backbones(&s, generation, &names, &hosts, &outcome);
            return;
        }
        if changed {
            crate::articlefetcher::forget_missing_everywhere();
        }
    }

    let verdicts = s.pool.identify_backends();
    let prints = s.pool.pool().fingerprints();
    if shared().is_none_or(|now| now.generation() != generation) {
        return;
    }
    for (i, fp) in prints.iter().enumerate() {
        if let (Some(fp), Some(host)) = (fp.as_ref(), hosts.get(i)) {
            crate::backbones::remember_greeting(host, &fp.greeting);
        }
    }
    if active_indices.len() >= 2 {
        let probes = probe_states(&prints, s.servers.len());
        for line in backend_log_lines(&names, &probes, &verdicts) {
            log_active_bytes(MK_INFO, line.as_bytes());
        }
    }
    let greetings: Vec<Option<&str>> = prints
        .iter()
        .map(|p| p.as_ref().map(|fp| fp.greeting.as_str()))
        .collect();
    let outcome = identified_groups_detailed(
        &names,
        &hosts,
        &configured,
        &verdicts,
        &greetings,
        crate::backbones::intern,
        crate::backbones::name_of,
    );
    let mut changed = false;
    for (i, srv) in s.servers.iter().enumerate() {
        if shared().is_none_or(|now| now.generation() != generation) {
            break;
        }
        let Some(&target_group) = outcome.in_memory.get(i) else {
            break;
        };
        if srv.group() != target_group {
            srv.set_group(target_group);
            changed = true;
            let backbone = crate::backbones::name_of(target_group).unwrap_or_else(|| "none".into());
            let msg = format!(
                "{}: backbone {backbone} (backend identification); a 430 there is not asked again on its other servers",
                names[i]
            );
            log_active_bytes(MK_INFO, msg.as_bytes());
        }
    }
    if changed {
        // what a backbone's 430 ruled out may differ now (after the new groups
        // are set, so no miss recorded under the old ones survives)
        crate::articlefetcher::forget_missing_everywhere();
    }
    persist_and_record_backbones(&s, generation, &names, &hosts, &outcome);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait_mark_counts_only_while_waiting() {
        let c = std::sync::Arc::new(std::sync::atomic::AtomicI32::new(0));
        let w = WaitMark::start(std::sync::Arc::clone(&c));
        assert_eq!(c.load(Ordering::SeqCst), 1);
        assert!(w.is_waiting());
        w.set_waiting(false);
        w.set_waiting(false);
        assert_eq!(c.load(Ordering::SeqCst), 0);
        w.clone().set_waiting(true);
        w.set_waiting(true);
        assert_eq!(c.load(Ordering::SeqCst), 1);
        w.finish();
        assert_eq!(c.load(Ordering::SeqCst), 0);
        // late reports after the fetch ended change nothing
        w.set_waiting(true);
        w.set_waiting(false);
        w.finish();
        assert_eq!(c.load(Ordering::SeqCst), 0);
        // finishing while it holds a connection leaves the count alone
        let w2 = WaitMark::start(std::sync::Arc::clone(&c));
        w2.set_waiting(false);
        w2.finish();
        assert_eq!(c.load(Ordering::SeqCst), 0);
    }

    #[cfg(unix)]
    #[test]
    fn observer_waits_until_started_and_after_each_attempt() {
        use nntp_rs::Observer;
        let c = std::sync::Arc::new(std::sync::atomic::AtomicI32::new(0));
        let w = WaitMark::start(std::sync::Arc::clone(&c));
        let log = AttemptLog::default();
        let obs = LogObserver { log: log.clone(), ids: vec![3, 4], pool_epoch: 0, on_miss: None, on_start: None, wait: Some(w.clone()), in_hand: std::sync::Mutex::new(Vec::new()), clock: std::sync::Mutex::new((std::time::Instant::now(), Vec::new())) };
        obs.started(0, "<a@b>", true);
        assert_eq!(c.load(Ordering::SeqCst), 0, "a connection in hand is the server's time");
        obs.attempt(&nntp_rs::Attempt {
            id: "<a@b>",
            server: 0,
            outcome: nntp_rs::Outcome::Missing { removed: false },
            wire_bytes: 0,
            elapsed: Duration::ZERO,
            reply: Some("430 no such article"),
            fresh: true,
        });
        assert_eq!(c.load(Ordering::SeqCst), 1, "waiting for the next server's connection");
        obs.started(1, "<a@b>", false);
        assert_eq!(c.load(Ordering::SeqCst), 0);
        obs.attempt(&nntp_rs::Attempt {
            id: "<a@b>",
            server: 1,
            outcome: nntp_rs::Outcome::Missing { removed: false },
            wire_bytes: 0,
            elapsed: Duration::ZERO,
            reply: Some("430 no such article"),
            fresh: false,
        });
        assert_eq!(c.load(Ordering::SeqCst), 1, "waiting after attempt miss");
        obs.joined_in_flight("<a@b>");
        assert_eq!(c.load(Ordering::SeqCst), 0, "joining an in-flight leader ends connection wait");
        w.finish();
        assert_eq!(c.load(Ordering::SeqCst), 0);
        assert_eq!(log.take().len(), 2);
    }

    fn server(group: i32, user: &[u8]) -> RsNewsServer {
        RsNewsServer::new(
            3,
            true,
            b"main",
            b"news.example.com",
            563,
            0,
            user,
            b"secret",
            false,
            true,
            b"",
            40,
            3000,
            1,
            group,
            true,
            2,
        )
    }

    #[test]
    fn maps_server_options() {
        let c = server(0, b"user");
        let cfg = server_config(&c, 4);
        assert_eq!(cfg.name, "main");
        assert_eq!(cfg.host, "news.example.com");
        assert_eq!(cfg.port, 563);
        assert_eq!(cfg.tls, nntp_rs::TlsMode::OpenSsl);
        assert_eq!(cfg.max_connections, 40);
        assert_eq!(cfg.level, 1);
        assert_eq!(cfg.light_connections, 4);
        assert!(cfg.optional && cfg.active);
        assert_eq!(cfg.retention_days, 3000);
        assert_eq!(cfg.username.as_deref(), Some("user"));
        assert_eq!(cfg.password.as_deref(), Some("secret"));
        // no Backbone: detected
        assert_eq!(cfg.backbone.as_deref(), Some("auto"));
        assert_eq!(cfg.group, 0);
    }

    #[test]
    fn keeps_a_configured_backbone_and_no_login_without_user() {
        let id = crate::backbones::intern("nntprs-pool-test-backbone");
        let cfg = server_config(&server(id, b""), 0);
        assert_eq!(cfg.backbone.as_deref(), Some("nntprs-pool-test-backbone"));
        assert_eq!(cfg.group, id as u32);
        assert!(cfg.username.is_none() && cfg.password.is_none());
    }

    #[test]
    fn backend_lines_name_peers() {
        use nntp_rs::backend::Finding;
        let names = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        let v = vec![
            nntp_rs::Verdict {
                identity: 0,
                finding: Finding::Detected,
                peers: vec!["b".into()],
            },
            nntp_rs::Verdict {
                identity: 0,
                finding: Finding::Detected,
                peers: vec!["a".into()],
            },
            nntp_rs::Verdict {
                identity: 1,
                finding: Finding::Alone,
                peers: vec![],
            },
        ];
        use Probe::*;
        assert_eq!(
            backend_log_lines(&names, &[Compared, Compared, Compared], &v),
            vec![
                "Backend of a: store 0 shared with b (detected)",
                "Backend of b: store 0 shared with a (detected)",
                "Backend of c: store 1 on its own (no other server shares its store)",
            ]
        );
        // a server whose numbers were never read or compared is not "on its own"
        assert!(backend_log_lines(&names, &[Compared, Compared, NotProbed], &v)[2]
            .starts_with("Backend of c: not probed"));
        assert!(backend_log_lines(&names, &[Compared, Compared, NothingToCompare], &v)[2]
            .starts_with("Backend of c: nothing to compare"));
    }

    fn verdict(identity: usize, finding: nntp_rs::backend::Finding) -> nntp_rs::Verdict {
        nntp_rs::Verdict { identity, finding, peers: vec![] }
    }

    #[test]
    fn detected_store_gets_one_backbone() {
        use nntp_rs::backend::Finding::*;
        let names: Vec<String> = ["a", "b", "c"].iter().map(|s| s.to_string()).collect();
        let v = vec![verdict(0, Detected), verdict(0, Detected), verdict(1, Alone)];
        let mut made = Vec::new();
        let got = identified_groups(&names, &[0, 0, 0], &v, |n| {
            made.push(n.to_string());
            77
        });
        assert_eq!(got, vec![77, 77, 0]);
        assert_eq!(made, vec!["Store of a"]);
    }

    #[test]
    fn unconfigured_server_joins_a_configured_backbone() {
        use nntp_rs::backend::Finding::*;
        let names: Vec<String> = ["a", "b"].iter().map(|s| s.to_string()).collect();
        let v = vec![verdict(0, Detected), verdict(0, Unchecked)];
        let got = identified_groups(&names, &[0, 5], &v, |_| panic!("no new backbone"));
        assert_eq!(got, vec![5, 5]);
    }

    #[test]
    fn contradicted_backbone_is_dropped() {
        use nntp_rs::backend::{Contradiction, Finding::*};
        let names: Vec<String> = ["a", "b"].iter().map(|s| s.to_string()).collect();
        let mis = Misconfigured { against: "a".into(), why: Contradiction::Numbers };
        let v = vec![verdict(0, Unchecked), verdict(1, mis)];
        let got = identified_groups(&names, &[5, 5], &v, |_| panic!("no new backbone"));
        assert_eq!(got, vec![5, 0]);
    }

    #[test]
    fn stable_on_a_second_run() {
        // each run starts from the configured backbones (none here) and names
        // the store the same way, so it lands on the same backbone
        use nntp_rs::backend::Finding::*;
        let names: Vec<String> = ["a", "b"].iter().map(|s| s.to_string()).collect();
        let v = vec![verdict(0, Detected), verdict(0, Detected)];
        let mut ids = std::collections::HashMap::new();
        let mut intern = |n: &str| {
            let next = ids.len() as i32 + 1;
            *ids.entry(n.to_string()).or_insert(next)
        };
        let first = identified_groups(&names, &[0, 0], &v, &mut intern);
        let second = identified_groups(&names, &[0, 0], &v, &mut intern);
        assert_eq!(first, second);
        assert!(first[0] > 0 && first[0] == first[1]);
    }

    #[test]
    fn same_named_stores_never_share_a_backbone() {
        // two stores whose first servers have one name, and a configured
        // backbone with the name a store would get
        use nntp_rs::backend::Finding::*;
        let names: Vec<String> = ["main", "x", "main", "y", "z"].iter().map(|s| s.to_string()).collect();
        let v = vec![
            verdict(0, Detected),
            verdict(0, Detected),
            verdict(1, Detected),
            verdict(1, Detected),
            verdict(2, Alone),
        ];
        let mut ids: Vec<String> = vec!["store of main".into()]; // id 1, configured on z
        let mut intern = |n: &str| {
            let key = n.to_lowercase();
            match ids.iter().position(|k| *k == key) {
                Some(p) => p as i32 + 1,
                None => {
                    ids.push(key);
                    ids.len() as i32
                }
            }
        };
        let got = identified_groups(&names, &[0, 0, 0, 0, 1], &v, &mut intern);
        assert_eq!(got[0], got[1]);
        assert_eq!(got[2], got[3]);
        assert_ne!(got[0], got[2], "two stores, two backbones");
        assert!(got[0] != 1 && got[2] != 1, "not the configured backbone of z");
        assert_eq!(got[4], 1);
    }

    #[test]
    fn probe_states_need_a_group_in_common() {
        let fp = |groups: &[&str]| {
            let mut f = nntp_rs::Fingerprint::default();
            for g in groups {
                f.watermarks.insert(g.to_string(), nntp_rs::Watermarks { low: 1, high: 9 });
            }
            Some(f)
        };
        let prints = vec![fp(&["a.b"]), fp(&["a.b", "c.d"]), fp(&[]), None, fp(&["e.f"])];
        use Probe::*;
        assert_eq!(
            probe_states(&prints, 5),
            vec![Compared, Compared, NothingToCompare, NotProbed, NothingToCompare]
        );
    }

    /// A Shared over `servers` (no connection is made until a request).
    fn shared_of(servers: Vec<std::sync::Arc<RsNewsServer>>) -> Shared {
        let pool = nntp_rs::BlockingPool::new(pool_config(&servers, 10), 1).expect("pool");
        let discovered = initial_discovered(&servers);
        Shared {
            pool,
            generation: std::sync::atomic::AtomicI32::new(1),
            pool_epoch: 0,
            servers,
            retired: std::sync::atomic::AtomicBool::new(false),
            config_sig: PoolConfigSig::default(),
            discovered: std::sync::Mutex::new(discovered),
        }
    }

    fn srv(id: i32, active: bool, conns: i32, group: i32) -> std::sync::Arc<RsNewsServer> {
        std::sync::Arc::new(RsNewsServer::new(
            id, active, b"s", b"127.0.0.1", 119, 0, b"", b"", false, false, b"", conns, 0, 0, group, false, 2,
        ))
    }

    #[test]
    fn a_block_for_a_refused_login_is_not_waited_for() {
        note_block(-9101, Duration::from_secs(30), false);
        note_block(-9102, Duration::from_secs(30), true);
        note_block(-9103, Duration::from_secs(0), false);
        assert!(blocked_unreachable(-9101));
        assert!(!blocked_unreachable(-9102), "a refused login is passed over");
        assert!(!blocked_unreachable(-9103), "a block that ran out");
        assert!(!blocked_unreachable(-9104), "never blocked");
        note_block(-9101, Duration::from_secs(0), false);
        assert!(!blocked_unreachable(-9101), "the newest block replaces the older one");
    }

    fn rec(server: usize, outcome: Seen) -> Rec {
        Rec {
            server,
            outcome,
            fail: None,
            reply: None,
            wire_bytes: 0,
            fresh: false,
            connected: true,
            waited: std::time::Duration::ZERO,
            took: std::time::Duration::ZERO,
        }
    }

    /// Every server but one answered 430, while the remaining one refused
    /// logins. The article is missing on every server that can deliver it;
    /// a server that timed out or could not be reached still holds it.
    #[test]
    fn a_server_refusing_logins_does_not_hold_a_missing_article() {
        // ids -9201..-9203 (no other test blocks them); 0 and 1 share a backbone
        let sh = shared_of(vec![srv(-9201, true, 2, 7), srv(-9202, true, 2, 7), srv(-9203, true, 2, 0)]);
        let refused = |server| Rec { fail: Some(FailKind::Auth), connected: false, ..rec(server, Seen::Failed("auth".into())) };
        // this attempt's login was refused
        assert!(missing_on_all_but_refusing(&sh, &[rec(0, Seen::Missing), refused(2)]));
        // not asked at all: only a recent refusal lets it go
        assert!(!missing_on_all_but_refusing(&sh, &[rec(0, Seen::Missing)]));
        note_block(-9203, Duration::from_secs(1), true);
        assert!(missing_on_all_but_refusing(&sh, &[rec(0, Seen::Missing)]));
        // a timeout or any other failure still holds the article
        assert!(!missing_on_all_but_refusing(&sh, &[rec(0, Seen::Missing), rec(2, Seen::Failed("timeout".into()))]));
        // refused, then blocked because it could not be reached: it may have it now
        note_block(-9203, Duration::from_secs(30), false);
        assert!(!missing_on_all_but_refusing(&sh, &[rec(0, Seen::Missing)]));
        // a server blocked because it could not be reached may have it
        let sh2 = shared_of(vec![srv(-9204, true, 2, 0), srv(-9205, true, 2, 0)]);
        note_block(-9205, Duration::from_secs(30), false);
        assert!(!missing_on_all_but_refusing(&sh2, &[rec(0, Seen::Missing)]));
        // a 451 alone is no 430: someone must have said 430
        assert!(!missing_on_all_but_refusing(&sh, &[rec(0, Seen::Removed), refused(2)]));
        assert!(!missing_on_all_but_refusing(&sh, &[]));
        assert!(!missing_on_all_but_refusing(&sh, &[rec(0, Seen::Have), refused(2)]));
    }

    #[test]
    fn missing_rules_follow_the_servers_that_could_be_asked() {
        // 0 and 1 on one backbone, 2 on its own, 3 switched off
        let sh = shared_of(vec![srv(1, true, 2, 7), srv(2, true, 2, 7), srv(3, true, 2, 0), srv(4, false, 2, 0)]);
        let both = [rec(0, Seen::Missing), rec(2, Seen::Missing)];
        // server 1 is covered by its backbone's 430, server 3 is off: missing on
        // every usable server, but not everywhere (3 was never asked)
        assert!(missing_on_usable(&sh, &both));
        assert!(!missing_everywhere(&sh, &both));
        // a 451 is not found for this fetch, but no 430 proof
        let removed = [rec(0, Seen::Missing), rec(2, Seen::Removed)];
        assert!(missing_on_usable(&sh, &removed));
        let sh_on = shared_of(vec![srv(1, true, 2, 7), srv(3, true, 2, 0)]);
        assert!(missing_everywhere(&sh_on, &[rec(0, Seen::Missing), rec(1, Seen::Missing)]));
        assert!(!missing_everywhere(&sh_on, &[rec(0, Seen::Missing), rec(1, Seen::Removed)]));
        // server 2 not asked: open
        assert!(!missing_on_usable(&sh, &[rec(0, Seen::Missing)]));
        // any other kind of answer leaves it open
        assert!(!missing_on_usable(&sh, &[rec(0, Seen::Missing), rec(2, Seen::Failed("x".into()))]));
        assert!(!missing_on_usable(&sh, &[]));
        assert_eq!(usable_count(&sh), 3);
        // with every server on, both 430s cover all of them
        let on = shared_of(vec![srv(1, true, 2, 7), srv(2, true, 2, 7), srv(3, true, 2, 0)]);
        assert!(missing_everywhere(&on, &both));
        // a server with no connections is never usable
        let zero = shared_of(vec![srv(1, true, 2, 0), srv(2, true, 0, 0)]);
        assert!(missing_on_usable(&zero, &[rec(0, Seen::Missing)]));
        assert!(!missing_everywhere(&zero, &[rec(0, Seen::Missing)]));
    }

    #[test]
    fn a_server_without_connections_or_switched_off_is_inactive_in_nntp_rs() {
        assert!(!server_config(&srv(1, true, 0, 0), 0).active);
        assert!(!server_config(&srv(1, false, 4, 0), 0).active);
        assert!(server_config(&srv(1, true, 4, 0), 0).active);
    }

    #[test]
    fn is_young_respects_availability_young_age() {
        let sh = shared_of(vec![srv(-9210, true, 2, 0)]);
        assert!(!is_young(&sh, None));
        assert!(is_young(&sh, Some(std::time::SystemTime::now())));
        let future = std::time::SystemTime::now() + Duration::from_secs(3600);
        assert!(!is_young(&sh, Some(future)));
        let old = std::time::SystemTime::now() - Duration::from_secs(7 * 3600);
        assert!(!is_young(&sh, Some(old)));
    }

    #[test]
    fn missing_checks_honor_cached_pool_availability() {
        let srv_host = |id: i32, host: &[u8]| {
            std::sync::Arc::new(RsNewsServer::new(
                id, true, host, host, 119, 0, b"", b"", false, false, b"", 2, 0, 0, 0, false, 2,
            ))
        };
        // servers 0 & 1 share host (hence same backend identity), server 2 is a separate host (refusing auth).
        let sh = shared_of(vec![
            srv_host(-9211, b"news-a.example.test"),
            srv_host(-9212, b"news-a.example.test"),
            srv_host(-9213, b"news-c.example.test"),
        ]);
        let refused = |server| Rec {
            fail: Some(FailKind::Auth),
            connected: false,
            ..rec(server, Seen::Failed("auth".into()))
        };
        let avail = sh.pool.pool().availability();
        let view = sh.pool.pool().backend_view();
        assert_eq!(view.slot_of[0], view.slot_of[1]);
        assert_ne!(view.slot_of[0], view.slot_of[2]);
        let old = Some(std::time::SystemTime::now() - Duration::from_secs(7 * 3600));
        let young_now = Some(std::time::SystemTime::now());

        let id_cached = "<cached-miss-1@x>";
        let key = avail.key(id_cached);
        avail.record_missing(key, 0, view.slot_of[0], false);
        note_block(-9213, Duration::from_secs(1), true);

        // Cached 430 on server 0 + fresh 430 on server 1 + refusing auth on server 2.
        assert!(missing_on_all_but_refusing_for(&sh, id_cached, old, &[rec(1, Seen::Missing), refused(2)]));
        // Cached 430 on server 0 + recent auth refusal on server 2 + fresh 430 on server 1 (`recs` omits 0 & 2).
        assert!(missing_on_all_but_refusing_for(&sh, id_cached, old, &[rec(1, Seen::Missing)]));
        // Transient error on server 1 still holds for retries even if server 0 is cached.
        assert!(!missing_on_all_but_refusing_for(
            &sh,
            id_cached,
            old,
            &[rec(1, Seen::Failed("502 limit".into()))]
        ));

        // When every non-refusing server is cached, even an empty `recs` resolves.
        let id_both = "<cached-miss-2@x>";
        let key_both = avail.key(id_both);
        avail.record_missing(key_both, 0, view.slot_of[0], false);
        avail.record_missing(key_both, 1, view.slot_of[1], false);
        assert!(missing_on_all_but_refusing_for(&sh, id_both, old, &[]));
        // If server 2 did not refuse logins (timeout / unreachable instead), do not treat as all-missing.
        note_block(-9213, Duration::from_secs(30), false);
        assert!(!missing_on_all_but_refusing_for(&sh, id_both, old, &[]));

        // All servers cached missing -> missing_on_usable_for and missing_everywhere_for hold.
        let sh_all = shared_of(vec![
            srv_host(-9214, b"news-a.example.test"),
            srv_host(-9215, b"news-a.example.test"),
            srv_host(-9216, b"news-c.example.test"),
        ]);
        let av_all = sh_all.pool.pool().availability();
        let vw_all = sh_all.pool.pool().backend_view();
        let id_all = "<cached-miss-3@x>";
        let k_all = av_all.key(id_all);
        av_all.record_missing(k_all, 0, vw_all.slot_of[0], false);
        av_all.record_missing(k_all, 2, vw_all.slot_of[2], false);
        // Old post: server 0's cached miss also covers server 1 via backbone identity.
        assert!(missing_on_usable_for(&sh_all, id_all, old, &[rec(2, Seen::Missing)]));
        assert!(missing_everywhere_for(&sh_all, id_all, old, &[]));

        // Young post: server 0's cached young miss does NOT rule out sibling server 1 across backbone.
        let id_young = "<cached-miss-young@x>";
        let k_young = av_all.key(id_young);
        av_all.record_missing(k_young, 0, vw_all.slot_of[0], true);
        av_all.record_missing(k_young, 2, vw_all.slot_of[2], true);
        assert!(!missing_on_usable_for(&sh_all, id_young, young_now, &[rec(2, Seen::Missing)]));
        assert!(!missing_everywhere_for(&sh_all, id_young, young_now, &[rec(2, Seen::Missing)]));
    }

    #[test]
    fn long_auth_block_keeps_refused_login_remembered_beyond_five_minutes() {
        let before_long = std::time::Instant::now();
        note_block(-9221, Duration::from_secs(1800), true);
        let after_long = std::time::Instant::now();
        assert!(refused_login_at(
            -9221,
            before_long + AUTH_REFUSAL_MEMORY + Duration::from_secs(60)
        ));
        assert!(!refused_login_at(-9221, after_long + Duration::from_secs(1801)));

        let before_short = std::time::Instant::now();
        note_block(-9222, Duration::from_secs(1), true);
        let after_short = std::time::Instant::now();
        assert!(refused_login_at(
            -9222,
            before_short + AUTH_REFUSAL_MEMORY - Duration::from_secs(1)
        ));
        assert!(!refused_login_at(
            -9222,
            after_short + AUTH_REFUSAL_MEMORY + Duration::from_secs(1)
        ));
        let before_clear = std::time::Instant::now();
        note_block(-9222, Duration::from_secs(30), false);
        assert!(!refused_login_at(-9222, before_clear + Duration::from_secs(1)));
    }

    #[test]
    fn identified_groups_detailed_resolves_catalog_greetings_and_persistence() {
        use nntp_rs::backend::Finding::*;

        struct Table(Vec<String>);
        impl Table {
            fn intern(&mut self, n: &str) -> i32 {
                let key = crate::backbones::normalize(n);
                if key.is_empty() {
                    return 0;
                }
                if let Some(pos) = self.0.iter().position(|x| crate::backbones::normalize(x) == key) {
                    return pos as i32 + 1;
                }
                self.0.push(crate::backbones::display_name(n));
                self.0.len() as i32
            }
            fn name_of(&self, id: i32) -> Option<String> {
                if id <= 0 { None } else { self.0.get(id as usize - 1).cloned() }
            }
        }

        // 1. NGD + TheCubeNet share store -> UsenetExpress in memory & persisted
        {
            let mut tbl = Table(Vec::new());
            let out = identified_groups_detailed(
                &["ngd".into(), "cubenet".into()],
                &["news.newsgroupdirect.com".into(), "news.thecubenet.com".into()],
                &[0, 0],
                &[verdict(0, Detected), verdict(0, Detected)],
                &[Some("200 Welcome (p03.dc1)"), Some("200 Welcome (cn06.iad1)")],
                |n| tbl.intern(n),
                |_| None,
            );
            let ue = tbl.intern("UsenetExpress");
            assert_eq!(out.in_memory, vec![ue, ue]);
            assert_eq!(
                out.persist,
                vec![Some("UsenetExpress".into()), Some("UsenetExpress".into())]
            );
        }

        // 2. {newshosting, newshosting-2, eweka}: all share store in memory, and each
        //    deterministically mapped host persists its own backbone; unknown multi-member
        //    hosts fall back to Store of <first unknown>.
        {
            let mut tbl = Table(Vec::new());
            let out = identified_groups_detailed(
                &["newshosting".into(), "newshosting-2".into(), "eweka".into()],
                &[
                    "news.newshosting.com".into(),
                    "news.newshosting.com".into(),
                    "news.eweka.nl".into(),
                ],
                &[0, 0, 0],
                &[verdict(0, Detected), verdict(0, Detected), verdict(0, Detected)],
                &[
                    Some("200 NNTP unlimited.newshosting.com Service Ready"),
                    Some("200 NNTP unlimited.newshosting.com Service Ready"),
                    Some("200 Welcome to Eweka"),
                ],
                |n| tbl.intern(n),
                |_| None,
            );
            assert!(out.in_memory[0] > 0 && out.in_memory[0] == out.in_memory[1] && out.in_memory[1] == out.in_memory[2]);
            assert_eq!(
                out.persist,
                vec![
                    Some("Omicron".into()),
                    Some("Omicron".into()),
                    Some("Eweka Internet Services".into()),
                ]
            );

            let mut tbl2 = Table(Vec::new());
            let out_unknown = identified_groups_detailed(
                &["custom-a".into(), "custom-b".into(), "eweka".into(), "ue".into()],
                &[
                    "news.custom-a.invalid".into(),
                    "news.custom-b.invalid".into(),
                    "news.eweka.nl".into(),
                    "news.usenetexpress.com".into(),
                ],
                &[0, 0, 0, 0],
                &[verdict(0, Detected), verdict(0, Detected), verdict(0, Detected), verdict(0, Detected)],
                &[None, None, Some("200 Welcome to Eweka"), None],
                |n| tbl2.intern(n),
                |_| None,
            );
            assert_eq!(
                out_unknown.persist,
                vec![
                    Some("Store of custom-a".into()),
                    Some("Store of custom-a".into()),
                    Some("Eweka Internet Services".into()),
                    Some("UsenetExpress".into()),
                ]
            );
        }

        // 3. {eweka, newshosting, newshosting-2}: deterministic persistence; unknown remainder
        //    names after Store of custom-a (not Store of eweka).
        {
            let mut tbl = Table(Vec::new());
            let out = identified_groups_detailed(
                &["eweka".into(), "newshosting".into(), "newshosting-2".into()],
                &[
                    "news.eweka.nl".into(),
                    "news.newshosting.com".into(),
                    "news.newshosting.com".into(),
                ],
                &[0, 0, 0],
                &[verdict(0, Detected), verdict(0, Detected), verdict(0, Detected)],
                &[
                    Some("200 Welcome to Eweka"),
                    Some("200 NNTP unlimited.newshosting.com Service Ready"),
                    Some("200 NNTP unlimited.newshosting.com Service Ready"),
                ],
                |n| tbl.intern(n),
                |_| None,
            );
            assert_eq!(
                out.persist,
                vec![
                    Some("Eweka Internet Services".into()),
                    Some("Omicron".into()),
                    Some("Omicron".into()),
                ]
            );

            let mut tbl2 = Table(Vec::new());
            let out_rem = identified_groups_detailed(
                &["eweka".into(), "ue".into(), "custom-a".into(), "custom-b".into()],
                &[
                    "news.eweka.nl".into(),
                    "news.usenetexpress.com".into(),
                    "news.custom-a.invalid".into(),
                    "news.custom-b.invalid".into(),
                ],
                &[0, 0, 0, 0],
                &[verdict(0, Detected), verdict(0, Detected), verdict(0, Detected), verdict(0, Detected)],
                &[Some("200 Welcome to Eweka"), None, None, None],
                |n| tbl2.intern(n),
                |_| None,
            );
            assert_eq!(
                out_rem.persist,
                vec![
                    Some("Eweka Internet Services".into()),
                    Some("UsenetExpress".into()),
                    Some("Store of custom-a".into()),
                    Some("Store of custom-a".into()),
                ]
            );
        }

        // 4. {newshosting, eweka}: news.newshosting.com persists Omicron deterministically,
        //    even on reload when eweka is already configured. Meanwhile a singleton remaining
        //    unknown host does NOT persist "Store of ...".
        {
            let mut tbl = Table(Vec::new());
            let out = identified_groups_detailed(
                &["newshosting".into(), "eweka".into()],
                &["news.newshosting.com".into(), "news.eweka.nl".into()],
                &[0, 0],
                &[verdict(0, Detected), verdict(0, Detected)],
                &[Some("200 unlimited.newshosting.com"), Some("200 Welcome to Eweka")],
                |n| tbl.intern(n),
                |_| None,
            );
            assert!(out.in_memory[0] > 0 && out.in_memory[0] == out.in_memory[1]);
            assert_eq!(out.persist, vec![Some("Omicron".into()), Some("Eweka Internet Services".into())]);

            let eweka_id = tbl.intern("Eweka Internet Services");
            let snap = tbl.0.clone();
            let names_tbl = Table(snap);
            let out2 = identified_groups_detailed(
                &["newshosting".into(), "eweka".into()],
                &["news.newshosting.com".into(), "news.eweka.nl".into()],
                &[0, eweka_id],
                &[verdict(0, Detected), verdict(0, Unchecked)],
                &[Some("200 unlimited.newshosting.com"), Some("200 Welcome to Eweka")],
                |n| tbl.intern(n),
                |id| names_tbl.name_of(id),
            );
            assert_eq!(out2.in_memory, vec![eweka_id, eweka_id]);
            assert_eq!(out2.persist, vec![Some("Omicron".into()), None]);

            let mut tbl3 = Table(Vec::new());
            let out3 = identified_groups_detailed(
                &["unknown-solo".into(), "eweka".into(), "ue".into()],
                &[
                    "news.unknown.invalid".into(),
                    "news.eweka.nl".into(),
                    "news.usenetexpress.com".into(),
                ],
                &[0, 0, 0],
                &[verdict(0, Detected), verdict(0, Detected), verdict(0, Detected)],
                &[None, Some("200 Welcome to Eweka"), None],
                |n| tbl3.intern(n),
                |_| None,
            );
            assert_eq!(
                out3.persist,
                vec![
                    None,
                    Some("Eweka Internet Services".into()),
                    Some("UsenetExpress".into()),
                ]
            );
        }

        // 5. Secondary intersection pushes to taken so a subsequent separate store cannot collide.
        {
            let mut tbl = Table(Vec::new());
            let out = identified_groups_detailed(
                &[
                    "eweka".into(),
                    "ngd".into(),
                    "cubenet".into(),
                    "late-solo-ue".into(),
                ],
                &[
                    "news.eweka.nl".into(),
                    "news.newsgroupdirect.com".into(),
                    "news.thecubenet.com".into(),
                    "news.usenetexpress.com".into(),
                ],
                &[0, 0, 0, 0],
                &[
                    verdict(0, Detected),
                    verdict(0, Detected),
                    verdict(0, Detected),
                    verdict(1, Alone),
                ],
                &[
                    Some("200 Welcome to Eweka"),
                    Some("200 Welcome (p03.dc1)"),
                    Some("200 Welcome (cn06.iad1)"),
                    None,
                ],
                |n| tbl.intern(n),
                |_| None,
            );
            assert_eq!(
                out.persist[..3],
                [
                    Some("Eweka Internet Services".into()),
                    Some("UsenetExpress".into()),
                    Some("UsenetExpress".into()),
                ]
            );
            assert_eq!(out.in_memory[3], 0);
            assert_eq!(out.persist[3], None);
        }

        // 5b. Standalone server with greeting -> Giganews, unknown -> None, collision -> no merge.
        {
            let mut tbl = Table(Vec::new());
            let pre_gid = tbl.intern("Giganews");
            let snap = tbl.0.clone();
            let names_tbl = Table(snap);
            let out = identified_groups_detailed(
                &["already-giga".into(), "standalone-ngd-super".into(), "unknown-srv".into(), "colliding-giga".into()],
                &[
                    "news.giganews.com".into(),
                    "super.newsgroupdirect.com".into(),
                    "news.unknown-host.invalid".into(),
                    "news.supernews.com".into(),
                ],
                &[pre_gid, 0, 0, 0],
                &[verdict(0, Unchecked), verdict(1, Alone), verdict(2, Alone), verdict(3, Alone)],
                &[
                    None,
                    Some("200 News.GigaNews.Com"),
                    Some("200 news.unknown-host.invalid Service Ready"),
                    Some("200 News.GigaNews.Com"),
                ],
                |n| tbl.intern(n),
                |id| names_tbl.name_of(id),
            );
            assert_eq!(out.persist[0], None);
            assert_eq!(out.in_memory[1], 0);
            assert_eq!(out.persist[1], None);
            assert_eq!(out.in_memory[2], 0);
            assert_eq!(out.persist[2], None);
            assert_eq!(out.in_memory[3], 0);
            assert_eq!(out.persist[3], None);
        }

        // 6. Standalone without collision persists deterministically; unknown stays None
        {
            let mut tbl = Table(Vec::new());
            let out_solo = identified_groups_detailed(
                &["ngd-super".into(), "frugal-us".into(), "frugal-eu".into(), "unknown-srv".into()],
                &[
                    "super.newsgroupdirect.com".into(),
                    "news.frugalusenet.com".into(),
                    "eunews.frugalusenet.com".into(),
                    "news.unknown-host.invalid".into(),
                ],
                &[0, 0, 0, 0],
                &[verdict(0, Alone), verdict(1, Alone), verdict(2, Alone), verdict(3, Alone)],
                &[
                    Some("200 News.GigaNews.Com"),
                    Some("200 news.frugalusenet.com Ready"),
                    None,
                    None,
                ],
                |n| tbl.intern(n),
                |_| None,
            );
            assert_ne!(out_solo.in_memory[0], 0);
            assert_eq!(
                out_solo.persist,
                vec![
                    Some("Giganews".into()),
                    Some("NetNews".into()),
                    Some("Abavia".into()),
                    None,
                ]
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn sync_global_options_rebuilds_only_when_config_signature_changes() {
        let pool = crate::net::build_server_pool_from_staged(
            &[crate::options::StagedNewsServer {
                id: 991,
                active: false,
                name: b"test-srv".to_vec(),
                host: b"127.0.0.1".to_vec(),
                port: 119,
                ip_version: 0,
                user: Vec::new(),
                pass: Vec::new(),
                join_group: false,
                tls: false,
                cipher: Vec::new(),
                max_connections: 2,
                retention: 0,
                level: 0,
                group: 0,
                optional: false,
                cert_verif_level: 0,
            }],
            None,
            60,
            10,
        );
        rebuild(&pool);
        let first = shared().expect("initial shared pool installed");
        assert!(!first.is_retired());
        assert_eq!(first.config_sig.retry_interval, 10);

        // Unchanged global options: keeps the same pool without retiring it.
        assert!(!sync_global_options(&pool));
        let still_same = shared().expect("shared pool present");
        assert!(std::sync::Arc::ptr_eq(&first, &still_same));
        assert!(!first.is_retired());

        // Changing a global option (ArticleInterval -> retry_interval) with identical servers
        // forces a rebuild and retires the old pool.
        pool.set_retry_interval(25);
        assert!(sync_global_options(&pool));
        let refreshed = shared().expect("rebuilt shared pool present");
        assert!(!std::sync::Arc::ptr_eq(&first, &refreshed));
        assert!(first.is_retired());
        assert!(!refreshed.is_retired());
        assert_eq!(refreshed.config_sig.retry_interval, 25);

        // Tear down process-wide test state cleanly.
        if let Ok(mut g) = SHARED.write() {
            if let Some(old) = g.take() {
                old.retired.store(true, Ordering::SeqCst);
                old.pool.retire();
            }
        }
        crate::net::release_server_pool(pool);
    }

    #[test]
    fn filter_hedged_skip_servers_never_skips_last_active_at_level() {
        // Two active level-0 servers and one level-1 backup.
        let servers = vec![(true, 0), (true, 0), (true, 1)];
        assert_eq!(
            filter_hedged_skip_servers_levels(&servers, &[], &[0]),
            vec![0]
        );
        // Skipping both level-0 servers leaves server 1 active so primary level is kept.
        assert_eq!(
            filter_hedged_skip_servers_levels(&servers, &[], &[0, 1]),
            vec![0]
        );
        // When server 1 is already in base_skip, server 0 cannot be hedged away.
        assert_eq!(
            filter_hedged_skip_servers_levels(&servers, &[1], &[0]),
            vec![1]
        );
        // Backup level 1 with only one server at level 1 is also preserved.
        assert_eq!(
            filter_hedged_skip_servers_levels(&servers, &[], &[0, 2]),
            vec![0]
        );
    }
}
