//! `hosttrace` RPC: unprivileged streaming active traceroute enriched hop-by-hop
//! with reverse DNS (PTR), ASN/Org, and DB-IP City/State/Country metadata.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::hostlookup::IpMeta;

const MAX_HOPS: u8 = 24;
const TRACE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_ACTIVE_JOBS: usize = 4;
const MAX_RETAINED_JOBS: usize = 32;
const HOP_CACHE_TTL: Duration = Duration::from_secs(10 * 60);
const HOP_CACHE_CAP: usize = 512;

static NEXT_JOB_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TraceHop {
    pub hop: u32,
    pub ip: String,
    pub ptr: String,
    pub latency_ms: Option<f64>,
    pub asn: u32,
    pub org: String,
    pub city: String,
    pub state: String,
    pub country: String,
    pub country_name: String,
}

#[derive(Clone, Debug)]
struct TraceState {
    id: String,
    target_ip: String,
    family: u8,
    state: &'static str,
    tool: &'static str,
    error: String,
    reached: bool,
    hops: Vec<TraceHop>,
    updated_at: Instant,
}

impl TraceState {
    fn active(&self) -> bool {
        self.state == "running"
    }

    fn json(&self) -> String {
        let mut out = String::from("{\"JobID\":");
        quote(&mut out, &self.id);
        out.push_str(",\"TargetIP\":");
        quote(&mut out, &self.target_ip);
        let _ = write!(out, ",\"Family\":{},\"State\":", self.family);
        quote(&mut out, self.state);
        out.push_str(",\"Tool\":");
        quote(&mut out, self.tool);
        out.push_str(",\"Error\":");
        quote(&mut out, &self.error);
        let hop_count = self.hops.last().map(|h| h.hop).unwrap_or(0);
        let _ = write!(
            out,
            ",\"Reached\":{},\"HopCount\":{},\"Hops\":[",
            self.reached, hop_count
        );
        for (i, h) in self.hops.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(out, "{{\"Hop\":{},\"IP\":", h.hop);
            quote(&mut out, &h.ip);
            out.push_str(",\"PTR\":");
            quote(&mut out, &h.ptr);
            match h.latency_ms {
                Some(ms) => {
                    let _ = write!(out, ",\"LatencyMs\":{ms}");
                }
                None => out.push_str(",\"LatencyMs\":null"),
            }
            let _ = write!(out, ",\"ASN\":{},\"Org\":", h.asn);
            quote(&mut out, &h.org);
            out.push_str(",\"City\":");
            quote(&mut out, &h.city);
            out.push_str(",\"State\":");
            quote(&mut out, &h.state);
            out.push_str(",\"Country\":");
            quote(&mut out, &h.country);
            out.push_str(",\"CountryName\":");
            quote(&mut out, &h.country_name);
            out.push('}');
        }
        out.push_str("]}");
        out
    }
}

struct TraceJob {
    state: Arc<Mutex<TraceState>>,
    cancel: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

#[derive(Default)]
pub struct Service {
    jobs: Mutex<Vec<TraceJob>>,
}

pub fn service() -> &'static Service {
    static SERVICE: OnceLock<Service> = OnceLock::new();
    SERVICE.get_or_init(Service::default)
}

fn hop_cache() -> &'static Mutex<HashMap<String, (u32, Instant)>> {
    static CACHE: OnceLock<Mutex<HashMap<String, (u32, Instant)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Returns the recently measured traceroute hop count for `ip`, if cached within 10 minutes.
pub fn cached_hops(ip: &str) -> Option<u32> {
    let bare = ip.split('%').next().unwrap_or(ip).trim();
    let mut guard = hop_cache().lock().ok()?;
    let now = Instant::now();
    if let Some((hops, ts)) = guard.get(bare) {
        if now.duration_since(*ts) < HOP_CACHE_TTL {
            return Some(*hops);
        }
    }
    guard.retain(|_, (_, ts)| now.duration_since(*ts) < HOP_CACHE_TTL);
    None
}

fn store_cached_hops(ip: &str, hops: u32) {
    if hops == 0 {
        return;
    }
    if let Ok(mut guard) = hop_cache().lock() {
        let now = Instant::now();
        guard.retain(|_, (_, ts)| now.duration_since(*ts) < HOP_CACHE_TTL);
        if guard.len() >= HOP_CACHE_CAP {
            if let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest);
            }
        }
        guard.insert(ip.to_owned(), (hops, now));
    }
}

/// Strictly validates a target IPv4 or IPv6 literal (`Command` receives only its canonical form).
pub fn parse_target_ip(raw: &str) -> Result<IpAddr, &'static str> {
    let trimmed = raw.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if unbracketed.is_empty()
        || unbracketed.len() > 64
        || unbracketed.contains('%')
        || unbracketed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err("Enter a valid IPv4 or IPv6 address to traceroute.");
    }
    unbracketed
        .parse::<IpAddr>()
        .map_err(|_| "Enter a valid IPv4 or IPv6 address to traceroute.")
}

fn quote(out: &mut String, value: &str) {
    let mut escaped = Vec::new();
    crate::escape::json_encode(value.as_bytes(), &mut escaped);
    out.push('"');
    out.push_str(&String::from_utf8_lossy(&escaped));
    out.push('"');
}

#[derive(Clone, Debug)]
enum ProbeTool {
    Mtr(PathBuf),
    Traceroute(PathBuf),
    Traceroute6(PathBuf),
    Tracepath(PathBuf),
}

impl ProbeTool {
    fn name(&self) -> &'static str {
        match self {
            ProbeTool::Mtr(_) => "mtr",
            ProbeTool::Traceroute(_) => "traceroute",
            ProbeTool::Traceroute6(_) => "traceroute6",
            ProbeTool::Tracepath(_) => "tracepath",
        }
    }
}

fn find_binary(candidates: &[&str], name: &str) -> Option<PathBuf> {
    for c in candidates {
        let p = Path::new(c);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let p = dir.join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn discover_tools(is_v6: bool) -> Vec<ProbeTool> {
    let mut tools = Vec::new();
    if let Some(p) = find_binary(
        &["/usr/bin/mtr", "/usr/local/bin/mtr", "/opt/homebrew/bin/mtr"],
        "mtr",
    ) {
        tools.push(ProbeTool::Mtr(p));
    }
    if is_v6 {
        if let Some(p) = find_binary(
            &[
                "/usr/sbin/traceroute6",
                "/usr/bin/traceroute6",
                "/usr/local/bin/traceroute6",
            ],
            "traceroute6",
        ) {
            tools.push(ProbeTool::Traceroute6(p));
        }
    }
    if let Some(p) = find_binary(
        &[
            "/usr/sbin/traceroute",
            "/usr/bin/traceroute",
            "/usr/local/bin/traceroute",
        ],
        "traceroute",
    ) {
        tools.push(ProbeTool::Traceroute(p));
    }
    if let Some(p) = find_binary(&["/usr/bin/tracepath", "/usr/sbin/tracepath"], "tracepath") {
        tools.push(ProbeTool::Tracepath(p));
    }
    tools
}

fn hop_from_meta(hop: u32, ip: String, latency_ms: Option<f64>, meta: &IpMeta) -> TraceHop {
    TraceHop {
        hop,
        ip,
        ptr: meta.ptr.clone(),
        latency_ms,
        asn: meta.asn,
        org: meta.org.clone(),
        city: meta.city.clone(),
        state: meta.state.clone(),
        country: meta.country.clone(),
        country_name: meta.country_name.clone(),
    }
}

fn timeout_hop(hop: u32, label: &str) -> TraceHop {
    TraceHop {
        hop,
        ip: "*".into(),
        ptr: label.into(),
        latency_ms: None,
        asn: 0,
        org: String::new(),
        city: String::new(),
        state: String::new(),
        country: String::new(),
        country_name: String::new(),
    }
}

#[derive(Default)]
struct MtrRawState {
    hops: BTreeMap<u32, TraceHop>,
    max_ttl: u32,
}

fn apply_mtr_raw_line(
    acc: &mut MtrRawState,
    line: &str,
    enrich: &mut dyn FnMut(&str) -> IpMeta,
) -> bool {
    let mut parts = line.split_whitespace();
    let Some(kind) = parts.next() else {
        return false;
    };
    let Some(idx_str) = parts.next() else {
        return false;
    };
    let Ok(idx) = idx_str.parse::<u32>() else {
        return false;
    };
    let hop_num = idx.saturating_add(1);
    if hop_num > u32::from(MAX_HOPS) {
        return false;
    }
    match kind {
        "x" => {
            acc.max_ttl = acc.max_ttl.max(hop_num);
            false
        }
        "h" => {
            let Some(ip_tok) = parts.next() else {
                return false;
            };
            let Ok(ip) = ip_tok.parse::<IpAddr>() else {
                return false;
            };
            let ip_str = ip.to_string();
            acc.max_ttl = acc.max_ttl.max(hop_num);
            let existing = acc.hops.get(&hop_num);
            if existing.is_some_and(|h| h.ip == ip_str) {
                return false;
            }
            let latency_ms = existing.and_then(|h| h.latency_ms);
            let meta = enrich(&ip_str);
            acc.hops
                .insert(hop_num, hop_from_meta(hop_num, ip_str, latency_ms, &meta));
            true
        }
        "p" => {
            let Some(us_str) = parts.next() else {
                return false;
            };
            let Ok(us) = us_str.parse::<u64>() else {
                return false;
            };
            let ms = ((us as f64 / 1000.0) * 10.0).round() / 10.0;
            acc.max_ttl = acc.max_ttl.max(hop_num);
            if let Some(entry) = acc.hops.get_mut(&hop_num) {
                entry.latency_ms = Some(ms);
                return true;
            }
            false
        }
        _ => false,
    }
}

fn finalize_mtr_hops(acc: &MtrRawState, target_ip: &str, complete: bool) -> Vec<TraceHop> {
    let highest_known = acc.hops.keys().copied().max().unwrap_or(0);
    if highest_known == 0 && !complete {
        return Vec::new();
    }
    let limit = if complete {
        let dst_hop = acc
            .hops
            .iter()
            .find(|(_, h)| h.ip == target_ip)
            .map(|(n, _)| *n);
        dst_hop.unwrap_or(highest_known.max(acc.max_ttl).min(u32::from(MAX_HOPS)))
    } else {
        highest_known
    };
    if limit == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(limit as usize);
    for n in 1..=limit {
        if let Some(h) = acc.hops.get(&n) {
            out.push(h.clone());
        } else {
            out.push(timeout_hop(n, "(no ICMP reply)"));
        }
    }
    out
}

#[derive(Debug, PartialEq)]
enum ParsedLine {
    Timeout(u32),
    Reply {
        hop: u32,
        ip: String,
        latency_ms: Option<f64>,
    },
}

fn parse_traceroute_line(line: &str) -> Option<ParsedLine> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with("traceroute") {
        return None;
    }
    let mut tokens = trimmed.split_whitespace();
    let hop_tok = tokens.next()?.trim_end_matches(':');
    let hop = hop_tok.parse::<u32>().ok()?;
    if hop == 0 || hop > u32::from(MAX_HOPS) {
        return None;
    }
    let rest: Vec<&str> = tokens.collect();
    if rest.is_empty() || rest[0] == "*" {
        return Some(ParsedLine::Timeout(hop));
    }
    let ip = rest
        .iter()
        .find_map(|tok| tok.trim_matches(|c| c == '(' || c == ')' || c == ',').parse::<IpAddr>().ok())?;
    let latency_ms = rest.windows(2).find_map(|w| {
        if w[1].eq_ignore_ascii_case("ms") {
            w[0].parse::<f64>().ok().map(|v| (v * 10.0).round() / 10.0)
        } else {
            None
        }
    });
    Some(ParsedLine::Reply {
        hop,
        ip: ip.to_string(),
        latency_ms,
    })
}

fn parse_tracepath_line(line: &str) -> Option<ParsedLine> {
    let trimmed = line.trim();
    let (left, right) = trimmed.split_once(':')?;
    let hop_str = left.trim().trim_end_matches('?');
    let hop = hop_str.parse::<u32>().ok()?;
    if hop == 0 || hop > u32::from(MAX_HOPS) {
        return None;
    }
    let right = right.trim();
    if right.starts_with("no reply") || right == "*" {
        return Some(ParsedLine::Timeout(hop));
    }
    let mut parts = right.split_whitespace();
    let host_tok = parts.next()?;
    if host_tok.starts_with('[') && host_tok.ends_with(']') {
        return None;
    }
    let ip = host_tok.parse::<IpAddr>().ok()?;
    let mut latency_ms = None;
    let tail: Vec<&str> = parts.collect();
    for (idx, tok) in tail.iter().enumerate() {
        if let Some(num) = tok.strip_suffix("ms") {
            if let Ok(v) = num.parse::<f64>() {
                latency_ms = Some((v * 10.0).round() / 10.0);
                break;
            }
        } else if tok.eq_ignore_ascii_case("ms") && idx > 0 {
            if let Ok(v) = tail[idx - 1].parse::<f64>() {
                latency_ms = Some((v * 10.0).round() / 10.0);
                break;
            }
        }
    }
    Some(ParsedLine::Reply {
        hop,
        ip: ip.to_string(),
        latency_ms,
    })
}

fn run_tool(
    tool: &ProbeTool,
    ip: IpAddr,
    cancel: &AtomicBool,
    deadline: Instant,
    state: &Arc<Mutex<TraceState>>,
    meta_cache: &mut HashMap<String, IpMeta>,
) -> Result<(), String> {
    let ip_str = ip.to_string();
    let is_v6 = ip.is_ipv6();
    let mut cmd = match tool {
        ProbeTool::Mtr(bin) => {
            let mut c = Command::new(bin);
            c.args([
                "-n",
                "-c",
                "1",
                "-m",
                &MAX_HOPS.to_string(),
                "-G",
                "1",
                "-U",
                "4",
                "--raw",
                if is_v6 { "-6" } else { "-4" },
                &ip_str,
            ]);
            c
        }
        ProbeTool::Traceroute6(bin) => {
            let mut c = Command::new(bin);
            c.args(["-n", "-q", "1", "-w", "1", "-m", &MAX_HOPS.to_string(), &ip_str]);
            c
        }
        ProbeTool::Traceroute(bin) => {
            let mut c = Command::new(bin);
            if is_v6 {
                c.arg("-6");
            }
            c.args(["-n", "-q", "1", "-w", "1", "-m", &MAX_HOPS.to_string(), &ip_str]);
            c
        }
        ProbeTool::Tracepath(bin) => {
            let mut c = Command::new(bin);
            c.args([
                "-n",
                "-m",
                &MAX_HOPS.to_string(),
                if is_v6 { "-6" } else { "-4" },
                &ip_str,
            ]);
            c
        }
    };

    {
        let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
        s.tool = tool.name();
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Could not run {}: {e}", tool.name()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| format!("{} stdout unavailable", tool.name()))?;
    let stderr = child.stderr.take();

    let child_slot: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(Some(child)));
    let watcher_done = Arc::new(AtomicBool::new(false));
    let watcher_flag = watcher_done.clone();
    let watcher_child = child_slot.clone();
    let watcher_cancel = cancel as *const AtomicBool as usize;
    let watcher = thread::Builder::new()
        .name("hosttrace-watch".into())
        .spawn(move || {
            // SAFETY: watcher thread is joined before `cancel` leaves run_tool stack frame.
            let cancel_ref = unsafe { &*(watcher_cancel as *const AtomicBool) };
            while !watcher_flag.load(Ordering::Acquire) {
                if cancel_ref.load(Ordering::Acquire) || Instant::now() >= deadline {
                    if let Ok(mut guard) = watcher_child.lock() {
                        if let Some(ch) = guard.as_mut() {
                            let _ = ch.kill();
                        }
                    }
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        });

    let stderr_handle = stderr.and_then(|err| {
        thread::Builder::new()
            .name("hosttrace-stderr".into())
            .spawn(move || {
                let mut text = String::new();
                let mut reader = BufReader::new(err);
                let _ = reader.read_line(&mut text);
                text
            })
            .ok()
    });

    let mut enrich = |hop_ip: &str| -> IpMeta {
        if let Some(cached) = meta_cache.get(hop_ip) {
            return cached.clone();
        }
        let m = crate::hostlookup::enrich_ip(hop_ip, true);
        meta_cache.insert(hop_ip.to_owned(), m.clone());
        m
    };

    let mut mtr_acc = MtrRawState::default();
    let mut hop_map: BTreeMap<u32, TraceHop> = BTreeMap::new();
    let reader = BufReader::new(stdout);
    for line in reader.lines() {
        if cancel.load(Ordering::Acquire) || Instant::now() >= deadline {
            break;
        }
        let Ok(line) = line else {
            break;
        };
        match tool {
            ProbeTool::Mtr(_) => {
                if apply_mtr_raw_line(&mut mtr_acc, &line, &mut enrich) {
                    let partial = finalize_mtr_hops(&mtr_acc, &ip_str, false);
                    let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
                    s.reached = partial.iter().any(|h| h.ip == ip_str);
                    s.hops = partial;
                    s.updated_at = Instant::now();
                }
            }
            ProbeTool::Traceroute(_) | ProbeTool::Traceroute6(_) => {
                if let Some(parsed) = parse_traceroute_line(&line) {
                    match parsed {
                        ParsedLine::Timeout(hop) => {
                            hop_map.entry(hop).or_insert_with(|| timeout_hop(hop, "(no ICMP reply)"));
                        }
                        ParsedLine::Reply { hop, ip, latency_ms } => {
                            let meta = enrich(&ip);
                            hop_map.insert(hop, hop_from_meta(hop, ip, latency_ms, &meta));
                        }
                    }
                    let partial: Vec<TraceHop> = hop_map.values().cloned().collect();
                    let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
                    s.reached = partial.iter().any(|h| h.ip == ip_str);
                    s.hops = partial;
                    s.updated_at = Instant::now();
                }
            }
            ProbeTool::Tracepath(_) => {
                if let Some(parsed) = parse_tracepath_line(&line) {
                    match parsed {
                        ParsedLine::Timeout(hop) => {
                            hop_map.entry(hop).or_insert_with(|| timeout_hop(hop, "(no reply)"));
                        }
                        ParsedLine::Reply { hop, ip, latency_ms } => {
                            let meta = enrich(&ip);
                            hop_map.insert(hop, hop_from_meta(hop, ip, latency_ms, &meta));
                        }
                    }
                    let partial: Vec<TraceHop> = hop_map.values().cloned().collect();
                    let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
                    s.reached = partial.iter().any(|h| h.ip == ip_str);
                    s.hops = partial;
                    s.updated_at = Instant::now();
                }
            }
        }
    }

    watcher_done.store(true, Ordering::Release);
    if let Ok(w) = watcher {
        let _ = w.join();
    }
    let status = {
        let mut guard = child_slot.lock().unwrap_or_else(|e| e.into_inner());
        guard.as_mut().and_then(|c| c.wait().ok())
    };
    let err_line = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default()
        .trim()
        .to_owned();

    if matches!(tool, ProbeTool::Mtr(_)) {
        let final_hops = finalize_mtr_hops(&mtr_acc, &ip_str, true);
        if !final_hops.is_empty() {
            let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
            s.reached = final_hops.iter().any(|h| h.ip == ip_str);
            s.hops = final_hops;
            s.updated_at = Instant::now();
        }
    }

    let has_hops = !state.lock().unwrap_or_else(|e| e.into_inner()).hops.is_empty();
    if cancel.load(Ordering::Acquire) {
        return Err("Traceroute cancelled.".into());
    }
    if Instant::now() >= deadline && !has_hops {
        return Err("Traceroute timed out.".into());
    }
    if !has_hops && status.is_some_and(|st| !st.success()) {
        return Err(if err_line.is_empty() {
            format!("{} exited with an error", tool.name())
        } else {
            err_line
        });
    }
    Ok(())
}

impl Service {
    fn reap_finished(jobs: &mut Vec<TraceJob>) {
        for job in jobs.iter_mut() {
            let active = job
                .state
                .lock()
                .map(|s| s.active())
                .unwrap_or(false);
            if !active {
                if let Some(h) = job.handle.take() {
                    let _ = h.join();
                }
            }
        }
        while jobs.len() >= MAX_RETAINED_JOBS {
            if let Some(pos) = jobs.iter().position(|j| j.handle.is_none()) {
                jobs.remove(pos);
            } else {
                break;
            }
        }
    }

    pub fn start(&self, ip_raw: &str) -> Result<String, &'static str> {
        let ip = parse_target_ip(ip_raw)?;
        let tools = discover_tools(ip.is_ipv6());
        if tools.is_empty() {
            return Err("No unprivileged traceroute tool (mtr, traceroute, or tracepath) is available on this host.");
        }

        let mut jobs = self
            .jobs
            .lock()
            .map_err(|_| "Traceroute service unavailable.")?;
        Self::reap_finished(&mut jobs);
        let running_count = jobs
            .iter()
            .filter(|j| j.state.lock().map(|s| s.active()).unwrap_or(false))
            .count();
        if running_count >= MAX_ACTIVE_JOBS {
            return Err("Too many traceroutes running; wait a moment.");
        }

        let id = format!(
            "trace-{:x}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            NEXT_JOB_ID.fetch_add(1, Ordering::Relaxed)
        );
        let ip_str = ip.to_string();
        let state = Arc::new(Mutex::new(TraceState {
            id: id.clone(),
            target_ip: ip_str.clone(),
            family: if ip.is_ipv6() { 6 } else { 4 },
            state: "running",
            tool: tools[0].name(),
            error: String::new(),
            reached: false,
            hops: Vec::new(),
            updated_at: Instant::now(),
        }));
        let initial_json = state.lock().unwrap().json();
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_state = state.clone();
        let worker_cancel = cancel.clone();
        let handle = thread::Builder::new()
            .name("hosttrace".into())
            .spawn(move || {
                let deadline = Instant::now() + TRACE_TIMEOUT;
                let mut meta_cache = HashMap::new();
                let mut last_err = String::new();
                let mut ok = false;
                for tool in &tools {
                    if worker_cancel.load(Ordering::Acquire) || Instant::now() >= deadline {
                        break;
                    }
                    match run_tool(
                        tool,
                        ip,
                        &worker_cancel,
                        deadline,
                        &worker_state,
                        &mut meta_cache,
                    ) {
                        Ok(()) => {
                            ok = true;
                            break;
                        }
                        Err(e) => {
                            last_err = e;
                            if worker_cancel.load(Ordering::Acquire) {
                                break;
                            }
                            let has_hops = !worker_state
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .hops
                                .is_empty();
                            if has_hops {
                                ok = true;
                                break;
                            }
                        }
                    }
                }
                let mut s = worker_state.lock().unwrap_or_else(|e| e.into_inner());
                if worker_cancel.load(Ordering::Acquire) {
                    s.state = "cancelled";
                    if s.error.is_empty() {
                        s.error = "Traceroute cancelled.".into();
                    }
                } else if ok {
                    s.state = "completed";
                    if let Some(count) = s.hops.last().map(|h| h.hop) {
                        store_cached_hops(&ip_str, count);
                    }
                } else {
                    s.state = "failed";
                    s.error = if last_err.is_empty() {
                        "Traceroute failed.".into()
                    } else {
                        last_err
                    };
                }
                s.updated_at = Instant::now();
            })
            .map_err(|_| "Could not start traceroute worker.")?;

        jobs.push(TraceJob {
            state,
            cancel,
            handle: Some(handle),
        });
        Ok(initial_json)
    }

    pub fn status(&self, job_id: &str) -> Result<String, &'static str> {
        let mut jobs = self
            .jobs
            .lock()
            .map_err(|_| "Traceroute service unavailable.")?;
        Self::reap_finished(&mut jobs);
        let job = jobs
            .iter()
            .find(|j| j.state.lock().map(|s| s.id == job_id).unwrap_or(false))
            .ok_or("Unknown traceroute job.")?;
        let s = job
            .state
            .lock()
            .map_err(|_| "Traceroute state unavailable.")?;
        Ok(s.json())
    }

    pub fn cancel(&self, job_id: &str) -> Result<String, &'static str> {
        let jobs = self
            .jobs
            .lock()
            .map_err(|_| "Traceroute service unavailable.")?;
        let job = jobs
            .iter()
            .find(|j| j.state.lock().map(|s| s.id == job_id).unwrap_or(false))
            .ok_or("Unknown traceroute job.")?;
        job.cancel.store(true, Ordering::Release);
        let s = job
            .state
            .lock()
            .map_err(|_| "Traceroute state unavailable.")?;
        Ok(s.json())
    }

    pub fn shutdown(&self) {
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        for job in jobs.iter() {
            job.cancel.store(true, Ordering::Release);
        }
        for mut job in jobs.drain(..) {
            if let Some(h) = job.handle.take() {
                let _ = h.join();
            }
        }
    }
}

fn error_json(msg: &str) -> String {
    let mut out = String::from("{\"Error\":");
    quote(&mut out, msg);
    out.push('}');
    out
}

pub fn rpc_start(is_json: bool, ip_raw: &[u8]) -> (bool, Vec<u8>) {
    let res = service().start(&String::from_utf8_lossy(ip_raw));
    reply(is_json, res)
}

pub fn rpc_status(is_json: bool, job_id: &[u8]) -> (bool, Vec<u8>) {
    let res = service().status(&String::from_utf8_lossy(job_id));
    reply(is_json, res)
}

pub fn rpc_cancel(is_json: bool, job_id: &[u8]) -> (bool, Vec<u8>) {
    let res = service().cancel(&String::from_utf8_lossy(job_id));
    reply(is_json, res)
}

fn reply(is_json: bool, res: Result<String, &'static str>) -> (bool, Vec<u8>) {
    match res {
        Ok(json) => {
            let bytes = if is_json {
                json.into_bytes()
            } else {
                crate::sysmetrics::to_xml(&json).into_bytes()
            };
            (false, bytes)
        }
        Err(msg) => {
            let err = error_json(msg);
            let bytes = if is_json {
                err.into_bytes()
            } else {
                crate::sysmetrics::to_xml(&err).into_bytes()
            };
            (true, bytes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_target_ip_rejects_hostnames_and_injection() {
        assert_eq!(parse_target_ip("192.0.2.1").unwrap().to_string(), "192.0.2.1");
        assert_eq!(
            parse_target_ip("[2001:db8::1]").unwrap().to_string(),
            "2001:db8::1"
        );
        for bad in [
            "",
            "news.example.com",
            "1.1.1.1; id",
            "-n",
            "fe80::1%eth0",
            "1.1.1.1/24",
            "1.1.1.1 8.8.8.8",
        ] {
            assert!(parse_target_ip(bad).is_err(), "must reject {bad:?}");
        }
    }

    #[test]
    fn parses_mtr_raw_output_and_fills_gaps() {
        let mut acc = MtrRawState::default();
        let mut enrich = |ip: &str| -> IpMeta {
            IpMeta {
                city: if ip == "1.1.1.1" { "Dallas".into() } else { "Local".into() },
                state: if ip == "1.1.1.1" { "TX".into() } else { String::new() },
                country: if ip == "1.1.1.1" { "US".into() } else { String::new() },
                asn: if ip == "1.1.1.1" { 13335 } else { 0 },
                org: if ip == "1.1.1.1" { "Cloudflare".into() } else { "Private LAN".into() },
                ptr: if ip == "1.1.1.1" { "one.one.one.one".into() } else { "gw.lan".into() },
                ..IpMeta::default()
            }
        };
        for line in [
            "x 0 33000",
            "h 0 192.168.1.1",
            "p 0 420 33000",
            "x 1 33001",
            "x 2 33002",
            "h 2 1.1.1.1",
            "p 2 12340 33002",
        ] {
            apply_mtr_raw_line(&mut acc, line, &mut enrich);
        }
        let hops = finalize_mtr_hops(&acc, "1.1.1.1", true);
        assert_eq!(hops.len(), 3);
        assert_eq!((hops[0].hop, hops[0].ip.as_str(), hops[0].latency_ms), (1, "192.168.1.1", Some(0.4)));
        assert_eq!((hops[1].hop, hops[1].ip.as_str(), hops[1].latency_ms), (2, "*", None));
        assert_eq!(
            (hops[2].hop, hops[2].ip.as_str(), hops[2].ptr.as_str(), hops[2].asn, hops[2].latency_ms),
            (3, "1.1.1.1", "one.one.one.one", 13335, Some(12.3))
        );
    }

    #[test]
    fn parses_traceroute_and_tracepath_lines() {
        assert_eq!(
            parse_traceroute_line(" 1  192.168.1.1  5.909 ms"),
            Some(ParsedLine::Reply {
                hop: 1,
                ip: "192.168.1.1".into(),
                latency_ms: Some(5.9),
            })
        );
        assert_eq!(
            parse_traceroute_line(" 4  *"),
            Some(ParsedLine::Timeout(4))
        );
        assert_eq!(
            parse_traceroute_line(" 5  2001:db8::1  14.241 ms !N"),
            Some(ParsedLine::Reply {
                hop: 5,
                ip: "2001:db8::1".into(),
                latency_ms: Some(14.2),
            })
        );
        assert_eq!(parse_traceroute_line("traceroute to 1.1.1.1 (1.1.1.1), 24 hops max"), None);

        assert_eq!(
            parse_tracepath_line(" 1?: [LOCALHOST]                      pmtu 1500"),
            None
        );
        assert_eq!(
            parse_tracepath_line(" 2:  192.168.1.254                                         1.384ms "),
            Some(ParsedLine::Reply {
                hop: 2,
                ip: "192.168.1.254".into(),
                latency_ms: Some(1.4),
            })
        );
        assert_eq!(
            parse_tracepath_line(" 6:  no reply"),
            Some(ParsedLine::Timeout(6))
        );
    }

    #[test]
    fn hop_cache_stores_and_retrieves_counts() {
        store_cached_hops("192.0.2.55", 11);
        assert_eq!(cached_hops("192.0.2.55"), Some(11));
        assert_eq!(cached_hops("192.0.2.55%eth0"), Some(11));
    }
}
