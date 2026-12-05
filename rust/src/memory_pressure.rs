//! Low-Memory & OOM Resilience Monitor (Requirement R8).
//! Zero-allocation metrics sampling and 3-tier memory pressure evaluation.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
#[cfg(test)]
use std::sync::atomic::AtomicU64;
use std::sync::{Mutex, OnceLock};

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PressureTier {
    Normal = 0,
    Constrained = 1,
    Critical = 2,
}

impl PressureTier {
    pub fn from_i32(val: i32) -> Self {
        match val {
            1 => PressureTier::Constrained,
            2 => PressureTier::Critical,
            _ => PressureTier::Normal,
        }
    }
}

static OVERRIDE_TIER: AtomicI32 = AtomicI32::new(-1);
static GLOBAL_MOCK_ROOT: Mutex<Option<PathBuf>> = Mutex::new(None);

static LAST_TIER: AtomicI32 = AtomicI32::new(PressureTier::Normal as i32);
static LAST_HEADROOM_MB: AtomicU32 = AtomicU32::new(u32::MAX);

#[derive(Debug, Default, Clone, PartialEq)]
pub struct MemoryMetrics {
    pub psi_some_avg10: Option<f64>,
    pub psi_full_avg10: Option<f64>,
    pub cgroup_utilization_pct: Option<f64>,
    pub cgroup_headroom_mb: Option<u32>,
    pub host_available_pct: Option<f64>,
    pub host_available_mb: Option<u32>,
    pub darwin_pressure_level: Option<i32>,
    /// The PSI above is our own cgroup's `memory.pressure`, not the host's.
    pub psi_own_cgroup: bool,
    /// Our own resident memory (`VmRSS`), article cache included.
    pub own_rss_mb: Option<u32>,
    pub host_total_mb: Option<u32>,
}

pub fn set_mock_root(path: Option<&str>) {
    let mut guard = GLOBAL_MOCK_ROOT.lock().unwrap();
    *guard = path.filter(|s| !s.is_empty()).map(PathBuf::from);
}

pub fn set_override_tier(tier: i32) {
    OVERRIDE_TIER.store(tier, Ordering::Release);
}

pub fn get_last_tier() -> PressureTier {
    PressureTier::from_i32(LAST_TIER.load(Ordering::Acquire))
}

pub fn get_last_headroom_mb() -> Option<u32> {
    let val = LAST_HEADROOM_MB.load(Ordering::Acquire);
    if val == u32::MAX {
        None
    } else {
        Some(val)
    }
}

/// What raised a pressure tier. Logged with every tier change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PressureSource {
    None,
    /// `set_override_tier` (tests).
    Override,
    /// A cgroup `memory.max` around us is nearly used up: the kernel OOM-kills inside it.
    CgroupLimit,
    /// Our own resident memory is over the memory budget (`MemoryBudget`).
    OwnBudget,
    /// The `memory.pressure` of our own cgroup (a systemd service, a container).
    OwnPsi,
    /// The host-wide `/proc/pressure/memory` (no cgroup of our own).
    HostPsi,
    /// The host's available memory is low.
    HostAvailable,
    /// Last-resort guard: the host is about to run out of memory (available below
    /// `HOST_NEAR_OOM_PCT`, or macOS reports critical memory pressure).
    HostNearOom,
    /// macOS "warn" memory pressure level.
    Darwin,
}

impl PressureSource {
    pub fn label(self) -> &'static str {
        match self {
            PressureSource::None => "none",
            PressureSource::Override => "override",
            PressureSource::CgroupLimit => "cgroup limit",
            PressureSource::OwnBudget => "own memory over budget",
            PressureSource::OwnPsi => "own cgroup PSI",
            PressureSource::HostPsi => "host PSI",
            PressureSource::HostAvailable => "host available memory",
            PressureSource::HostNearOom => "host near OOM",
            PressureSource::Darwin => "macOS memory pressure",
        }
    }
}

/// Two answers: how hard to shed the article cache (any signal, own or host) and how
/// hard to cut download slots (only signals RustyGet itself is part of, or the
/// last-resort near-OOM guard). The slot tier never exceeds the cache tier, so the
/// cache always goes first; the monitor also waits for the slot tier to persist
/// (`SLOT_PERSIST_MS`) before cutting slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PressureDecision {
    pub cache_tier: PressureTier,
    pub cache_source: PressureSource,
    pub slot_tier: PressureTier,
    pub slot_source: PressureSource,
}

/// Host available memory below this (percent of total) shrinks the article cache.
pub const HOST_LOW_AVAILABLE_PCT: f64 = 10.0;
/// Last-resort guard: host available memory below this (percent of total) means the
/// host is about to OOM. Then the cache is flushed and, if it persists, download
/// slots are cut too, however small RustyGet is: fewer connections in flight is all
/// that is left to give back.
pub const HOST_NEAR_OOM_PCT: f64 = 5.0;
/// RustyGet is a significant part of host-wide memory trouble when its resident
/// memory is at least this share (percent) of the host's total.
pub const OWN_SIGNIFICANT_HOST_SHARE_PCT: f64 = 20.0;
/// How long a slot-cutting tier must persist, after the cache has been shed, before
/// download slots are cut.
pub const SLOT_PERSIST_MS: u32 = 10_000;
/// Memory beyond the article cache and par buffer that the automatic budget allows
/// for everything else (connections, queue, decoders, repair state).
pub const AUTO_BUDGET_BASE_MB: u32 = 1024;

static BUDGET_MB: AtomicU32 = AtomicU32::new(0);

/// The memory budget for our own resident memory, in MB (0: no budget rule).
pub fn set_budget_mb(mb: u32) {
    BUDGET_MB.store(mb, Ordering::Release);
}

pub fn budget_mb() -> u32 {
    BUDGET_MB.load(Ordering::Acquire)
}

/// `MemoryBudget` (MB): a positive value is used as is; 0 or less means automatic:
/// article cache + par buffer + `AUTO_BUDGET_BASE_MB`.
pub fn resolve_budget_mb(configured_mb: i32, article_cache_mb: i32, par_buffer_mb: i32) -> u32 {
    if configured_mb > 0 {
        return configured_mb as u32;
    }
    (article_cache_mb.max(0) as u32)
        .saturating_add(par_buffer_mb.max(0) as u32)
        .saturating_add(AUTO_BUDGET_BASE_MB)
}

fn psi_tier(some: Option<f64>, full: Option<f64>) -> PressureTier {
    let Some(some) = some else {
        return PressureTier::Normal;
    };
    if some >= 30.0 || full.unwrap_or(0.0) > 5.0 {
        PressureTier::Critical
    } else if some >= 10.0 {
        PressureTier::Constrained
    } else {
        PressureTier::Normal
    }
}

/// True when RustyGet's own memory is a significant part of the picture: its resident
/// memory is at its budget or more, or `OWN_SIGNIFICANT_HOST_SHARE_PCT` of the host.
/// (A busy daemon with a full article cache and par buffer sits well inside its budget;
/// host trouble then sheds the cache only.)
/// Unknown resident memory counts as not significant.
pub fn own_is_significant(m: &MemoryMetrics, budget_mb: u32) -> bool {
    let Some(rss) = m.own_rss_mb else {
        return false;
    };
    let rss = rss as u64;
    if budget_mb > 0 && rss >= budget_mb as u64 {
        return true;
    }
    if let Some(total) = m.host_total_mb.filter(|t| *t > 0) {
        if rss as f64 * 100.0 >= total as f64 * OWN_SIGNIFICANT_HOST_SHARE_PCT {
            return true;
        }
    }
    false
}

pub fn decide(m: &MemoryMetrics, budget_mb: u32) -> PressureDecision {
    let override_val = OVERRIDE_TIER.load(Ordering::Acquire);
    if override_val >= 0 {
        let t = PressureTier::from_i32(override_val);
        let src = if t == PressureTier::Normal {
            PressureSource::None
        } else {
            PressureSource::Override
        };
        return PressureDecision {
            cache_tier: t,
            cache_source: src,
            slot_tier: t,
            slot_source: src,
        };
    }

    let significant = own_is_significant(m, budget_mb);
    // (tier, source, may cut download slots), in priority order: own signals first
    let mut signals: [(PressureTier, PressureSource, bool); 5] =
        [(PressureTier::Normal, PressureSource::None, false); 5];

    // 1. a cgroup memory.max around us: hitting it OOM-kills inside the group, us included
    if let Some(pct) = m.cgroup_utilization_pct {
        let low_headroom = m.cgroup_headroom_mb.is_some_and(|h| h < 16) && pct > 0.0;
        let t = if pct >= 90.0 || low_headroom {
            PressureTier::Critical
        } else if pct >= 75.0 {
            PressureTier::Constrained
        } else {
            PressureTier::Normal
        };
        signals[0] = (t, PressureSource::CgroupLimit, true);
    }

    // 2. our own resident memory against the budget
    if let (Some(rss), true) = (m.own_rss_mb, budget_mb > 0) {
        let rss = rss as u64;
        let budget = budget_mb as u64;
        let t = if rss * 2 >= budget * 3 {
            PressureTier::Critical
        } else if rss >= budget {
            PressureTier::Constrained
        } else {
            PressureTier::Normal
        };
        signals[1] = (t, PressureSource::OwnBudget, true);
    }

    // 3. PSI. Our own cgroup's PSI also rises when the host reclaims from us for others,
    // so it cuts slots only while our own memory is significant; the host's PSI never does.
    let t = psi_tier(m.psi_some_avg10, m.psi_full_avg10);
    signals[2] = if m.psi_own_cgroup {
        (t, PressureSource::OwnPsi, significant)
    } else {
        (t, PressureSource::HostPsi, false)
    };

    // 4. host available memory: low sheds the cache (and slots only if we are a big part
    // of it); near OOM is the last-resort guard
    if let Some(avail) = m.host_available_pct {
        signals[3] = if avail < HOST_NEAR_OOM_PCT {
            (PressureTier::Critical, PressureSource::HostNearOom, true)
        } else if avail < HOST_LOW_AVAILABLE_PCT {
            (
                PressureTier::Constrained,
                PressureSource::HostAvailable,
                significant,
            )
        } else {
            (PressureTier::Normal, PressureSource::HostAvailable, false)
        };
    }

    // 5. macOS: level 4 (critical) is the near-OOM guard, level 2 (warn) sheds the cache
    if let Some(level) = m.darwin_pressure_level {
        signals[4] = if level >= 4 {
            (PressureTier::Critical, PressureSource::HostNearOom, true)
        } else if level == 2 {
            (
                PressureTier::Constrained,
                PressureSource::Darwin,
                significant,
            )
        } else {
            (PressureTier::Normal, PressureSource::Darwin, false)
        };
    }

    let mut d = PressureDecision {
        cache_tier: PressureTier::Normal,
        cache_source: PressureSource::None,
        slot_tier: PressureTier::Normal,
        slot_source: PressureSource::None,
    };
    for (t, src, slots) in signals {
        if (t as i32) > (d.cache_tier as i32) {
            d.cache_tier = t;
            d.cache_source = src;
        }
        if slots && (t as i32) > (d.slot_tier as i32) {
            d.slot_tier = t;
            d.slot_source = src;
        }
    }
    d
}

/// The article-cache tier for these metrics under the current budget.
pub fn evaluate_state(m: &MemoryMetrics) -> PressureTier {
    decide(m, budget_mb()).cache_tier
}

/// One line naming what raised the tier, with the numbers behind it.
pub fn describe_source(src: PressureSource, m: &MemoryMetrics, budget_mb: u32) -> String {
    let f1 = |v: Option<f64>| v.map_or_else(|| "?".to_string(), |x| format!("{x:.2}"));
    let rss = m
        .own_rss_mb
        .map_or_else(|| "?".to_string(), |r| format!("{r} MB"));
    match src {
        PressureSource::None => "no pressure".to_string(),
        PressureSource::Override => "override".to_string(),
        PressureSource::CgroupLimit => format!(
            "cgroup limit {:.1}% used, headroom {} MB",
            m.cgroup_utilization_pct.unwrap_or(0.0),
            m.cgroup_headroom_mb
                .map_or_else(|| "?".to_string(), |h| h.to_string())
        ),
        PressureSource::OwnBudget => format!("own RSS {rss} over budget {budget_mb} MB"),
        PressureSource::OwnPsi => format!(
            "own cgroup PSI some={} full={}, own RSS {rss} of budget {budget_mb} MB",
            f1(m.psi_some_avg10),
            f1(m.psi_full_avg10)
        ),
        PressureSource::HostPsi => format!(
            "host PSI some={} full={}, own RSS {rss}",
            f1(m.psi_some_avg10),
            f1(m.psi_full_avg10)
        ),
        PressureSource::HostAvailable | PressureSource::HostNearOom | PressureSource::Darwin => {
            let avail = m.host_available_pct.map_or_else(
                || "host available ?".to_string(),
                |a| {
                    format!(
                        "host available {a:.1}% ({} MB)",
                        m.host_available_mb.unwrap_or(0)
                    )
                },
            );
            let darwin = m
                .darwin_pressure_level
                .map_or_else(String::new, |l| format!(", macOS pressure level {l}"));
            format!("{}: {avail}{darwin}, own RSS {rss}", src.label())
        }
    }
}

/// Persistence gate for download-slot cuts. A higher slot tier is taken only after it
/// (or higher) was seen for `persist_samples` samples in a row, at the lowest tier seen
/// in that run; a lower one after two samples in a row, at the highest seen.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SlotGate {
    pub run_tier: i32,
    pub run_len: u32,
}

pub fn slot_persist_samples(interval_ms: i32) -> u32 {
    let iv = interval_ms.max(1) as u32;
    SLOT_PERSIST_MS.div_ceil(iv).max(2)
}

pub fn slot_gate_step(
    raw: PressureTier,
    current: PressureTier,
    gate: &mut SlotGate,
    persist_samples: u32,
) -> (PressureTier, bool) {
    let raw_i = raw as i32;
    let cur_i = current as i32;
    if raw_i == cur_i {
        *gate = SlotGate::default();
        return (current, false);
    }
    let rising = raw_i > cur_i;
    let same_direction = gate.run_len > 0 && ((gate.run_tier > cur_i) == rising);
    if same_direction {
        gate.run_tier = if rising {
            gate.run_tier.min(raw_i)
        } else {
            gate.run_tier.max(raw_i)
        };
        gate.run_len += 1;
    } else {
        gate.run_tier = raw_i;
        gate.run_len = 1;
    }
    let need = if rising { persist_samples.max(1) } else { 2 };
    if gate.run_len >= need {
        let next = PressureTier::from_i32(gate.run_tier);
        *gate = SlotGate::default();
        return (next, true);
    }
    (current, false)
}

pub fn calculate_effective_cache_limit(
    configured_mb: u32,
    tier: PressureTier,
    headroom_mb: Option<u32>,
) -> u32 {
    match tier {
        PressureTier::Normal => configured_mb,
        PressureTier::Constrained => {
            let shrunk = configured_mb / 2;
            if let Some(headroom) = headroom_mb {
                let headroom_cap = (headroom as f64 * 0.6) as u32;
                shrunk.min(headroom_cap)
            } else {
                shrunk
            }
        }
        PressureTier::Critical => 0, // Emergency bypass to disk
    }
}

pub fn calculate_effective_par_buffer(
    configured_mb: u32,
    tier: PressureTier,
    headroom_mb: Option<u32>,
) -> u32 {
    const MIN_PAR_BUFFER_MB: u32 = 16;
    if configured_mb == 0 {
        return 0;
    }
    match tier {
        PressureTier::Normal => configured_mb,
        PressureTier::Constrained => {
            let shrunk = (configured_mb / 2).max(MIN_PAR_BUFFER_MB);
            if let Some(headroom) = headroom_mb {
                let headroom_cap = ((headroom as f64 * 0.5) as u32).max(MIN_PAR_BUFFER_MB);
                shrunk.min(headroom_cap)
            } else {
                shrunk
            }
        }
        PressureTier::Critical => {
            // libpar2 rejects -m0; enforce safe 16 MB floor (or configured if smaller than 16)
            configured_mb.min(MIN_PAR_BUFFER_MB).max(8)
        }
    }
}

pub fn calculate_effective_downloads_limit(configured_limit: u32, tier: PressureTier) -> u32 {
    match tier {
        PressureTier::Normal => configured_limit,
        PressureTier::Constrained => (configured_limit / 2).max(2),
        PressureTier::Critical => (configured_limit / 4).max(1),
    }
}

pub fn sample_system_metrics(mock_root: Option<&Path>) -> MemoryMetrics {
    let mut metrics = MemoryMetrics::default();

    let root_path_buf = if mock_root.is_some() {
        None
    } else {
        let guard = GLOBAL_MOCK_ROOT.lock().unwrap();
        guard.clone()
    };

    let effective_mock_root = mock_root.or(root_path_buf.as_deref());

    let env_mock_root = if effective_mock_root.is_none() {
        std::env::var("NZBGET_MEMORY_PRESSURE_MOCK_ROOT")
            .ok()
            .or_else(|| std::env::var("NZBGET_PRESSURE_ROOT").ok())
            .map(PathBuf::from)
    } else {
        None
    };

    let final_mock_root = effective_mock_root.or(env_mock_root.as_deref());

    // 1. Linux PSI (/proc/pressure/memory)
    let custom_psi = std::env::var("NZBGET_PSI_PATH")
        .ok()
        .filter(|p| !p.is_empty());
    let psi_pinned = custom_psi.is_some();
    let psi_path = custom_psi
        .map(PathBuf::from)
        .unwrap_or_else(|| resolve_subpath(final_mock_root, "proc/pressure/memory"));

    if let Ok(content) = std::fs::read_to_string(&psi_path) {
        parse_psi(&content, &mut metrics);
    }

    // 2 & 3. Linux Cgroups v2 / v1 (hierarchy-aware via cached /proc/self/cgroup &
    // /proc/self/mountinfo resolution; skips v1 scan when cgroup v2 is active).
    // In a cgroup of its own below the cgroup root (a systemd service, a container sharing
    // the host's cgroup namespace) the PSI that counts is that cgroup's: the host's also
    // stalls on other programs' memory (a big job swapping on a shared server), and
    // shedding our cache then only cut our downloads. A process at the root of its cgroup
    // namespace keeps /proc/pressure/memory. An explicit NZBGET_PSI_PATH still wins.
    with_resolved_cgroup_layout(final_mock_root, |layout| {
        if !layout.v2_dirs.is_empty() {
            sample_cgroup_v2_dirs(&layout.v2_dirs, &mut metrics, !psi_pinned);
        }
        if !layout.v1_dirs.is_empty() {
            sample_cgroup_v1_dirs(&layout.v1_dirs, &mut metrics);
        }
    });

    // 4. Host meminfo (/proc/meminfo)
    let meminfo_path = resolve_subpath(final_mock_root, "proc/meminfo");
    if let Ok(content) = std::fs::read_to_string(&meminfo_path) {
        parse_meminfo(&content, &mut metrics);
    }

    // 4b. Our own resident memory (/proc/self/status VmRSS)
    if let Ok(content) =
        std::fs::read_to_string(resolve_subpath(final_mock_root, "proc/self/status"))
    {
        metrics.own_rss_mb = parse_status_rss_mb(&content);
    }

    // 5. Darwin Fallback (when not mocking Linux and running on macOS)
    #[cfg(target_os = "macos")]
    if final_mock_root.is_none() && psi_path.as_os_str() == "/proc/pressure/memory" {
        sample_darwin(&mut metrics);
    }

    // Update atomic cache
    let tier = evaluate_state(&metrics);
    LAST_TIER.store(tier as i32, Ordering::Release);
    let headroom = metrics
        .cgroup_headroom_mb
        .or(metrics.host_available_mb)
        .unwrap_or(u32::MAX);
    LAST_HEADROOM_MB.store(headroom, Ordering::Release);

    metrics
}

fn resolve_subpath(root: Option<&Path>, subpath: &str) -> PathBuf {
    let trimmed = subpath.trim_start_matches('/');
    if let Some(r) = root {
        r.join(trimmed)
    } else {
        PathBuf::from("/").join(trimmed)
    }
}

fn unescape_mountinfo_path(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn parse_proc_self_cgroup_paths(content: &str) -> (Option<String>, Option<String>) {
    let mut v2_path: Option<String> = None;
    let mut v1_mem_path: Option<String> = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(3, ':');
        let (Some(hier_id), Some(controllers), Some(cg_path)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if hier_id == "0" && controllers.is_empty() {
            v2_path = Some(cg_path.to_string());
        } else if controllers.split(',').any(|c| c == "memory") {
            v1_mem_path = Some(cg_path.to_string());
        }
    }
    (v2_path, v1_mem_path)
}

fn parse_mountinfo_cgroup_mounts(
    content: &str,
) -> (Option<(String, String)>, Option<(String, String)>) {
    let mut v2_mount: Option<(String, String)> = None;
    let mut v1_mem_mount: Option<(String, String)> = None;

    for line in content.lines() {
        let Some((pre, post)) = line.split_once(" - ") else {
            continue;
        };
        let pre_fields: Vec<&str> = pre.split_whitespace().collect();
        let post_fields: Vec<&str> = post.split_whitespace().collect();
        if pre_fields.len() < 5 || post_fields.is_empty() {
            continue;
        }
        let mount_root = unescape_mountinfo_path(pre_fields[3]);
        let mount_point = unescape_mountinfo_path(pre_fields[4]);
        let fs_type = post_fields[0];
        let super_opts = post_fields.get(2).copied().unwrap_or("");

        if fs_type == "cgroup2" && v2_mount.is_none() {
            v2_mount = Some((mount_root, mount_point));
        } else if fs_type == "cgroup"
            && (super_opts.split(',').any(|o| o == "memory") || mount_point.ends_with("/memory"))
            && v1_mem_mount.is_none()
        {
            v1_mem_mount = Some((mount_root, mount_point));
        }
    }

    (v2_mount, v1_mem_mount)
}

fn build_cgroup_hierarchy_dirs(
    mock_root: Option<&Path>,
    default_mount_subpath: &str,
    mount_info: Option<(String, String)>,
    proc_cgroup_path: Option<&str>,
) -> Vec<PathBuf> {
    let (mount_root_in_cg, mount_point_subpath) = match mount_info {
        Some((m_root, m_point)) => (m_root, m_point),
        None => ("/".to_string(), default_mount_subpath.to_string()),
    };

    let mount_base = resolve_subpath(mock_root, &mount_point_subpath);
    let fallback_base = resolve_subpath(mock_root, default_mount_subpath);
    let base_dir = if mount_base.exists() || !fallback_base.exists() {
        mount_base
    } else {
        fallback_base
    };

    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut push_hierarchy = |rel_str: &str| {
        let clean_rel = rel_str.trim_matches('/');
        let mut cur = if clean_rel.is_empty() {
            base_dir.clone()
        } else {
            base_dir.join(clean_rel)
        };
        loop {
            if !dirs.contains(&cur) {
                dirs.push(cur.clone());
            }
            if cur == base_dir {
                break;
            }
            match cur.parent() {
                Some(parent) if parent.starts_with(&base_dir) => cur = parent.to_path_buf(),
                _ => break,
            }
        }
    };

    if let Some(cg_path) = proc_cgroup_path {
        let norm_cg = format!("/{}", cg_path.trim_start_matches('/'));
        let norm_mount_root = format!("/{}", mount_root_in_cg.trim_matches('/'));
        if norm_mount_root != "/" {
            if let Some(stripped) = norm_cg.strip_prefix(&norm_mount_root) {
                push_hierarchy(stripped);
            }
        }
        push_hierarchy(&norm_cg);
    }

    if !dirs.contains(&base_dir) {
        dirs.push(base_dir);
    }

    dirs
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ResolvedCgroupDirs {
    v2_dirs: Vec<PathBuf>,
    v1_dirs: Vec<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    ino: u64,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = std::fs::metadata(path).ok()?;
    #[cfg(unix)]
    let ino = {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
    };
    Some(FileStamp {
        len: meta.len(),
        modified: meta.modified().ok(),
        #[cfg(unix)]
        ino,
    })
}

struct CachedMockLayout {
    root: PathBuf,
    proc_cg: Option<Vec<u8>>,
    mountinfo_stamp: Option<FileStamp>,
    layout: ResolvedCgroupDirs,
}

static REAL_CGROUP_LAYOUT: OnceLock<ResolvedCgroupDirs> = OnceLock::new();
static MOCK_CGROUP_CACHE: Mutex<Option<CachedMockLayout>> = Mutex::new(None);
#[cfg(test)]
static CGROUP_RESOLVE_COUNT: AtomicU64 = AtomicU64::new(0);

fn resolve_cgroup_layout(
    mock_root: Option<&Path>,
    preloaded_proc_cg: Option<Option<&[u8]>>,
) -> ResolvedCgroupDirs {
    #[cfg(test)]
    CGROUP_RESOLVE_COUNT.fetch_add(1, Ordering::Relaxed);

    let owned_proc_cg = if preloaded_proc_cg.is_none() {
        std::fs::read_to_string(resolve_subpath(mock_root, "proc/self/cgroup")).ok()
    } else {
        None
    };
    let proc_cg_str: Option<std::borrow::Cow<'_, str>> = match preloaded_proc_cg {
        Some(Some(bytes)) => Some(String::from_utf8_lossy(bytes)),
        Some(None) => None,
        None => owned_proc_cg.as_deref().map(std::borrow::Cow::Borrowed),
    };
    let mountinfo =
        std::fs::read_to_string(resolve_subpath(mock_root, "proc/self/mountinfo")).ok();

    let (v2_cg_path, v1_cg_path) = proc_cg_str
        .as_deref()
        .map(parse_proc_self_cgroup_paths)
        .unwrap_or((None, None));
    let (v2_mount, v1_mount) = mountinfo
        .as_deref()
        .map(parse_mountinfo_cgroup_mounts)
        .unwrap_or((None, None));

    let mut v2_dirs = build_cgroup_hierarchy_dirs(
        mock_root,
        "sys/fs/cgroup",
        v2_mount.clone(),
        v2_cg_path.as_deref(),
    );
    let v2_any_exists = v2_dirs.iter().any(|d| d.exists());
    let v2_has_memory_files = v2_any_exists
        && v2_dirs
            .iter()
            .any(|d| d.join("memory.current").exists() || d.join("memory.max").exists());
    let v2_present =
        v2_has_memory_files || (v2_any_exists && (v2_cg_path.is_some() || v2_mount.is_some()));
    let v1_declared = v1_cg_path.is_some() || v1_mount.is_some();

    if (!v2_any_exists && mock_root.is_none())
        || (v1_declared && v2_cg_path.is_none() && v2_mount.is_none() && !v2_has_memory_files)
    {
        v2_dirs.clear();
    }

    let skip_v1 = v2_has_memory_files || (v2_present && !v1_declared);
    let mut v1_dirs = if skip_v1 {
        Vec::new()
    } else {
        build_cgroup_hierarchy_dirs(
            mock_root,
            "sys/fs/cgroup/memory",
            v1_mount,
            v1_cg_path.as_deref(),
        )
    };
    if !v1_dirs.is_empty() && mock_root.is_none() && !v1_dirs.iter().any(|d| d.exists()) {
        v1_dirs.clear();
    }

    ResolvedCgroupDirs { v2_dirs, v1_dirs }
}

fn with_resolved_cgroup_layout<F: FnOnce(&ResolvedCgroupDirs)>(mock_root: Option<&Path>, f: F) {
    let Some(root) = mock_root else {
        let layout = REAL_CGROUP_LAYOUT.get_or_init(|| resolve_cgroup_layout(None, None));
        f(layout);
        return;
    };

    let proc_cg = std::fs::read(resolve_subpath(Some(root), "proc/self/cgroup")).ok();
    let mountinfo_stamp = file_stamp(&resolve_subpath(Some(root), "proc/self/mountinfo"));
    let layout = {
        let mut cache = MOCK_CGROUP_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = cache.as_ref() {
            if entry.root == root
                && entry.proc_cg == proc_cg
                && entry.mountinfo_stamp == mountinfo_stamp
            {
                entry.layout.clone()
            } else {
                let resolved = resolve_cgroup_layout(Some(root), Some(proc_cg.as_deref()));
                *cache = Some(CachedMockLayout {
                    root: root.to_path_buf(),
                    proc_cg,
                    mountinfo_stamp,
                    layout: resolved.clone(),
                });
                resolved
            }
        } else {
            let resolved = resolve_cgroup_layout(Some(root), Some(proc_cg.as_deref()));
            *cache = Some(CachedMockLayout {
                root: root.to_path_buf(),
                proc_cg,
                mountinfo_stamp,
                layout: resolved.clone(),
            });
            resolved
        }
    };
    f(&layout);
}

fn sample_cgroup_v2_dirs(dirs: &[PathBuf], m: &mut MemoryMetrics, own_psi: bool) {
    // with a cgroup path pushed, the leaf comes first and the mount's root last, so more
    // than one dir means the leaf is a cgroup below the root; its memory.pressure replaces
    // the host's PSI, both lines together (memory PSI always has "some" and "full")
    if own_psi && dirs.len() > 1 {
        if let Ok(content) = std::fs::read_to_string(dirs[0].join("memory.pressure")) {
            let mut own = MemoryMetrics::default();
            parse_psi(&content, &mut own);
            if own.psi_some_avg10.is_some() {
                m.psi_some_avg10 = own.psi_some_avg10;
                m.psi_full_avg10 = own.psi_full_avg10;
                m.psi_own_cgroup = true;
            }
        }
    }

    let mut leaf_cur: Option<u64> = None;
    let mut max_pct: Option<f64> = None;
    let mut min_headroom: Option<u32> = None;
    let mut saw_unbounded = false;

    for dir in dirs {
        // the working set, like cgroup v1 below: inactive page cache (our own finished
        // writes, mostly) is reclaimed before anything is OOM-killed
        let cur_val = std::fs::read_to_string(dir.join("memory.current"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|cur| {
                let inactive = std::fs::read_to_string(dir.join("memory.stat"))
                    .ok()
                    .map_or(0, |st| stat_value(&st, "inactive_file"));
                cur.saturating_sub(inactive)
            });
        if leaf_cur.is_none() {
            leaf_cur = cur_val;
        }
        let effective_cur = match (cur_val, leaf_cur) {
            (Some(c), Some(l)) => Some(c.max(l)),
            (Some(c), None) => Some(c),
            (None, Some(l)) => Some(l),
            (None, None) => None,
        };

        let Ok(max_str) = std::fs::read_to_string(dir.join("memory.max")) else {
            continue;
        };
        let Some(cur) = effective_cur else {
            continue;
        };

        let mut candidate = MemoryMetrics::default();
        parse_cgroup_v2(&cur.to_string(), &max_str, &mut candidate);
        if let (Some(pct), Some(headroom)) = (
            candidate.cgroup_utilization_pct,
            candidate.cgroup_headroom_mb,
        ) {
            max_pct = Some(max_pct.map_or(pct, |prev| prev.max(pct)));
            min_headroom = Some(min_headroom.map_or(headroom, |prev| prev.min(headroom)));
        } else if candidate.cgroup_utilization_pct.is_some() {
            saw_unbounded = true;
        }
    }

    if let (Some(pct), Some(headroom)) = (max_pct, min_headroom) {
        m.cgroup_utilization_pct = Some(pct);
        m.cgroup_headroom_mb = Some(headroom);
    } else if saw_unbounded {
        m.cgroup_utilization_pct = Some(0.0);
    }
}

fn sample_cgroup_v1_dirs(dirs: &[PathBuf], m: &mut MemoryMetrics) {
    let mut leaf_usage: Option<u64> = None;
    let mut leaf_stat: Option<String> = None;

    for dir in dirs {
        let usage_val = std::fs::read_to_string(dir.join("memory.usage_in_bytes"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        let stat_str = std::fs::read_to_string(dir.join("memory.stat")).ok();
        if leaf_usage.is_none() {
            leaf_usage = usage_val;
        }
        if leaf_stat.is_none() {
            leaf_stat = stat_str.clone();
        }

        let Ok(limit_str) = std::fs::read_to_string(dir.join("memory.limit_in_bytes")) else {
            continue;
        };
        let effective_usage = match (usage_val, leaf_usage) {
            (Some(u), Some(l)) => Some(u.max(l)),
            (Some(u), None) => Some(u),
            (None, Some(l)) => Some(l),
            (None, None) => None,
        };
        let Some(usage) = effective_usage else {
            continue;
        };
        let effective_stat = stat_str.as_deref().or(leaf_stat.as_deref());
        parse_cgroup_v1(&usage.to_string(), &limit_str, effective_stat, m);
    }
}

fn stat_value(stat: &str, key: &str) -> u64 {
    stat.lines()
        .find_map(|line| {
            let mut parts = line.split_whitespace();
            (parts.next() == Some(key)).then(|| parts.next()?.parse::<u64>().ok())?
        })
        .unwrap_or(0)
}

/// `VmRSS` from `/proc/<pid>/status`, in MB.
pub fn parse_status_rss_mb(content: &str) -> Option<u32> {
    content
        .lines()
        .find(|l| l.starts_with("VmRSS:"))
        .and_then(extract_meminfo_kb)
        .map(|kb| (kb / 1024) as u32)
}

pub fn parse_psi(content: &str, m: &mut MemoryMetrics) {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("some ") {
            if let Some(avg10) = extract_key_val(trimmed, "avg10=") {
                m.psi_some_avg10 = avg10.parse().ok();
            }
        } else if trimmed.starts_with("full ") {
            if let Some(avg10) = extract_key_val(trimmed, "avg10=") {
                m.psi_full_avg10 = avg10.parse().ok();
            }
        }
    }
}

pub fn parse_cgroup_v2(cur_str: &str, max_str: &str, m: &mut MemoryMetrics) {
    let cur: u64 = cur_str.trim().parse().unwrap_or(0);
    let max_trimmed = max_str.trim();
    if max_trimmed == "max" {
        m.cgroup_utilization_pct = Some(0.0);
        return;
    }
    if let Ok(max) = max_trimmed.parse::<u64>() {
        if max >= (1u64 << 62) || max == 0 {
            m.cgroup_utilization_pct = Some(0.0);
        } else {
            let pct = (cur as f64 / max as f64) * 100.0;
            let headroom = (max.saturating_sub(cur) / (1024 * 1024)) as u32;
            m.cgroup_utilization_pct = Some(pct);
            m.cgroup_headroom_mb = Some(headroom);
        }
    }
}

pub fn parse_cgroup_v1(
    usage_str: &str,
    limit_str: &str,
    stat_str: Option<&str>,
    m: &mut MemoryMetrics,
) {
    let usage: u64 = usage_str.trim().parse().unwrap_or(0);
    let limit: u64 = limit_str.trim().parse().unwrap_or(0);

    // Unbounded in v1 is >= 0x7FFFFFFFFFFFF000 (~9 exabytes)
    if limit == 0 || limit >= (1u64 << 62) {
        if m.cgroup_utilization_pct.is_none() {
            m.cgroup_utilization_pct = Some(0.0);
        }
        return;
    }

    let mut inactive_file: u64 = 0;
    if let Some(stats) = stat_str {
        for line in stats.lines() {
            let mut parts = line.split_whitespace();
            if let (Some(key), Some(val)) = (parts.next(), parts.next()) {
                if key == "total_inactive_file" || key == "inactive_file" {
                    if let Ok(parsed) = val.parse::<u64>() {
                        inactive_file = parsed;
                    }
                }
            }
        }
    }

    let working_set = usage.saturating_sub(inactive_file);
    let pct = (working_set as f64 / limit as f64) * 100.0;
    let headroom = (limit.saturating_sub(working_set) / (1024 * 1024)) as u32;

    // Adopt worst case across hierarchy/v2: max utilization pct and min headroom MB independently
    m.cgroup_utilization_pct = Some(
        m.cgroup_utilization_pct
            .map_or(pct, |existing_pct| existing_pct.max(pct)),
    );
    m.cgroup_headroom_mb = Some(
        m.cgroup_headroom_mb
            .map_or(headroom, |existing_hr| existing_hr.min(headroom)),
    );
}

pub fn parse_meminfo(content: &str, m: &mut MemoryMetrics) {
    let mut total_kb: Option<u64> = None;
    let mut avail_kb: Option<u64> = None;
    let mut free_kb: Option<u64> = None;
    let mut buffers_kb: Option<u64> = None;
    let mut cached_kb: Option<u64> = None;

    for line in content.lines() {
        if line.starts_with("MemTotal:") {
            total_kb = extract_meminfo_kb(line);
        } else if line.starts_with("MemAvailable:") {
            avail_kb = extract_meminfo_kb(line);
        } else if line.starts_with("MemFree:") {
            free_kb = extract_meminfo_kb(line);
        } else if line.starts_with("Buffers:") {
            buffers_kb = extract_meminfo_kb(line);
        } else if line.starts_with("Cached:") {
            cached_kb = extract_meminfo_kb(line);
        }
    }

    let effective_avail_kb = avail_kb.or_else(|| {
        let free = free_kb.unwrap_or(0);
        let buf = buffers_kb.unwrap_or(0);
        let cache = cached_kb.unwrap_or(0);
        if free + buf + cache > 0 {
            Some(free + buf + cache)
        } else {
            None
        }
    });

    if let (Some(total), Some(avail)) = (total_kb, effective_avail_kb) {
        if total > 0 {
            m.host_available_pct = Some((avail as f64 / total as f64) * 100.0);
            m.host_available_mb = Some((avail / 1024) as u32);
            m.host_total_mb = Some((total / 1024) as u32);
        }
    }
}

fn extract_key_val<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    line.split_whitespace().find_map(|s| s.strip_prefix(prefix))
}

fn extract_meminfo_kb(line: &str) -> Option<u64> {
    line.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(target_os = "macos")]
fn sample_darwin(m: &mut MemoryMetrics) {
    use std::ffi::{c_char, c_int, c_long, c_void};
    use std::mem::MaybeUninit;

    extern "C" {
        fn sysctlbyname(
            name: *const c_char,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *const c_void,
            newlen: usize,
        ) -> c_int;
        fn mach_host_self() -> u32;
        fn host_statistics64(
            host_priv: u32,
            flavor: i32,
            host_info_out: *mut i32,
            host_info_outCnt: *mut u32,
        ) -> i32;
        fn sysconf(name: c_int) -> c_long;
        static mach_task_self_: u32;
        fn task_info(
            target_task: u32,
            flavor: u32,
            task_info_out: *mut i32,
            task_info_out_cnt: *mut u32,
        ) -> i32;
    }

    const MACH_TASK_BASIC_INFO: u32 = 20;

    #[repr(C)]
    struct MachTaskBasicInfo {
        virtual_size: u64,
        resident_size: u64,
        resident_size_max: u64,
        user_time: [i32; 2],
        system_time: [i32; 2],
        policy: i32,
        suspend_count: i32,
    }

    const HOST_VM_INFO64: i32 = 4;
    const _SC_PAGESIZE: c_int = 29;

    #[repr(C)]
    #[derive(Default)]
    struct VmStatistics64 {
        free_count: u32,
        active_count: u32,
        inactive_count: u32,
        wire_count: u32,
        zero_fill_count: u64,
        reactivations: u64,
        pageins: u64,
        pageouts: u64,
        faults: u64,
        cow_faults: u64,
        lookups: u64,
        hits: u64,
        purges: u64,
        purgeable_count: u32,
        speculative_count: u32,
        decompressions: u64,
        compressions: u64,
        swapins: u64,
        swapouts: u64,
        compressor_page_count: u32,
        throttled_count: u32,
        external_page_count: u32,
        internal_page_count: u32,
        total_uncompressed_pages_in_compressor: u64,
    }

    unsafe {
        let mut info: MaybeUninit<MachTaskBasicInfo> = MaybeUninit::zeroed();
        let mut info_cnt =
            (std::mem::size_of::<MachTaskBasicInfo>() / std::mem::size_of::<i32>()) as u32;
        if task_info(
            mach_task_self_,
            MACH_TASK_BASIC_INFO,
            info.as_mut_ptr() as *mut i32,
            &mut info_cnt,
        ) == 0
        {
            m.own_rss_mb = Some((info.assume_init().resident_size / (1024 * 1024)) as u32);
        }

        let mut level: i32 = 0;
        let mut size = std::mem::size_of::<i32>();
        let name_level = c"kern.memorystatus_vm_pressure_level".as_ptr();
        if sysctlbyname(
            name_level,
            &mut level as *mut _ as *mut _,
            &mut size,
            std::ptr::null(),
            0,
        ) == 0
        {
            m.darwin_pressure_level = Some(level);
        }

        let mut memsize: u64 = 0;
        let mut memsize_size = std::mem::size_of::<u64>();
        let name_mem = c"hw.memsize".as_ptr();
        if sysctlbyname(
            name_mem,
            &mut memsize as *mut _ as *mut _,
            &mut memsize_size,
            std::ptr::null(),
            0,
        ) == 0
            && memsize > 0
        {
            let mut vm_stat: MaybeUninit<VmStatistics64> = MaybeUninit::uninit();
            let mut count =
                (std::mem::size_of::<VmStatistics64>() / std::mem::size_of::<i32>()) as u32;
            let host_port = mach_host_self();
            if host_statistics64(
                host_port,
                HOST_VM_INFO64,
                vm_stat.as_mut_ptr() as *mut i32,
                &mut count,
            ) == 0
            {
                let stat = vm_stat.assume_init();
                let page_size_raw = sysconf(_SC_PAGESIZE);
                let page_size = if page_size_raw > 0 {
                    page_size_raw as u64
                } else {
                    4096
                };
                let avail_bytes = (stat.free_count as u64
                    + stat.inactive_count as u64
                    + stat.speculative_count as u64)
                    * page_size;
                m.host_available_pct = Some((avail_bytes as f64 / memsize as f64) * 100.0);
                m.host_available_mb = Some((avail_bytes / (1024 * 1024)) as u32);
                m.host_total_mb = Some((memsize / (1024 * 1024)) as u32);
            }
        }
    }
}

/// Most malloc arenas glibc may create. By default it allows 8 per CPU and
/// every download or repair thread can end up with its own; each keeps the
/// memory it once held (about 2 MB apiece, 70+ MB in all on a 9-core box after
/// a few jobs), which `malloc_trim` cannot give back while small blocks stay
/// live in it. A few arenas keep allocation fast and let RSS fall to what is
/// in use. An explicit `MALLOC_ARENA_MAX` in the environment wins.
pub const MALLOC_ARENA_LIMIT: i32 = 4;

pub fn limit_malloc_arenas() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        if std::env::var_os("MALLOC_ARENA_MAX").is_some() {
            return;
        }
        // SAFETY: mallopt only changes allocator tuning; M_ARENA_MAX applies
        // to arenas created from now on.
        unsafe {
            libc::mallopt(libc::M_ARENA_MAX, MALLOC_ARENA_LIMIT);
        }
    }
}

pub fn trim_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::malloc_trim(0);
    }
    #[cfg(target_os = "macos")]
    unsafe {
        extern "C" {
            fn malloc_zone_pressure_relief(zone: *mut std::ffi::c_void, goal: usize) -> usize;
        }
        malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static MP_TEST_MUTEX: Mutex<()> = Mutex::new(());

    #[test]
    fn test_psi_parsing_and_evaluation() {
        let _guard = MP_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let psi_normal = "some avg10=1.50 avg60=0.00 avg300=0.00 total=10\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
        let mut m = MemoryMetrics::default();
        parse_psi(psi_normal, &mut m);
        assert_eq!(m.psi_some_avg10, Some(1.5));
        assert_eq!(m.psi_full_avg10, Some(0.0));
        assert_eq!(evaluate_state(&m), PressureTier::Normal);

        let psi_constrained = "some avg10=15.20 avg60=5.00 avg300=1.00 total=100\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
        let mut m2 = MemoryMetrics::default();
        parse_psi(psi_constrained, &mut m2);
        assert_eq!(m2.psi_some_avg10, Some(15.2));
        assert_eq!(evaluate_state(&m2), PressureTier::Constrained);

        let psi_critical = "some avg10=35.00 avg60=20.00 avg300=10.00 total=500\nfull avg10=8.50 avg60=4.00 avg300=2.00 total=50\n";
        let mut m3 = MemoryMetrics::default();
        parse_psi(psi_critical, &mut m3);
        assert_eq!(m3.psi_some_avg10, Some(35.0));
        assert_eq!(m3.psi_full_avg10, Some(8.5));
        assert_eq!(evaluate_state(&m3), PressureTier::Critical);
    }

    #[test]
    fn test_cgroup_v2_parsing_and_extremes() {
        let _guard = MP_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let mut m = MemoryMetrics::default();
        parse_cgroup_v2("400000000\n", "500000000\n", &mut m);
        assert_eq!(m.cgroup_utilization_pct, Some(80.0));
        assert_eq!(m.cgroup_headroom_mb, Some(95));
        assert_eq!(evaluate_state(&m), PressureTier::Constrained);

        let mut m_max = MemoryMetrics::default();
        parse_cgroup_v2("100000000\n", "max\n", &mut m_max);
        assert_eq!(m_max.cgroup_utilization_pct, Some(0.0));
        assert_eq!(evaluate_state(&m_max), PressureTier::Normal);

        let mut m_crit = MemoryMetrics::default();
        parse_cgroup_v2("475000000\n", "500000000\n", &mut m_crit);
        assert_eq!(m_crit.cgroup_utilization_pct, Some(95.0));
        assert_eq!(evaluate_state(&m_crit), PressureTier::Critical);
    }

    #[test]
    fn test_cgroup_v1_working_set_accounting() {
        let _guard = MP_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let usage = "450000000\n";
        let limit = "500000000\n";
        let stat = "cache 100000000\nrss 300000000\ninactive_file 100000000\n";
        let mut m = MemoryMetrics::default();
        parse_cgroup_v1(usage, limit, Some(stat), &mut m);
        // working_set = 450MB - 100MB = 350MB. 350 / 500 = 70.0%
        assert_eq!(m.cgroup_utilization_pct, Some(70.0));
        assert_eq!(evaluate_state(&m), PressureTier::Normal);
    }

    #[test]
    fn test_meminfo_parsing() {
        let _guard = MP_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let meminfo = "MemTotal:       16384000 kB\nMemFree:         1000000 kB\nMemAvailable:    3276800 kB\nBuffers:          500000 kB\nCached:          2000000 kB\n";
        let mut m = MemoryMetrics::default();
        parse_meminfo(meminfo, &mut m);
        assert_eq!(m.host_available_pct, Some(20.0));
        assert_eq!(m.host_available_mb, Some(3200));
        assert_eq!(m.host_total_mb, Some(16000));
        // 20% available is a busy host, not a memory problem (old rule: below 25% throttled)
        assert_eq!(evaluate_state(&m), PressureTier::Normal);
    }

    #[test]
    fn test_effective_calculations() {
        // Normal
        assert_eq!(
            calculate_effective_cache_limit(500, PressureTier::Normal, None),
            500
        );
        assert_eq!(
            calculate_effective_par_buffer(128, PressureTier::Normal, None),
            128
        );
        assert_eq!(
            calculate_effective_downloads_limit(20, PressureTier::Normal),
            20
        );

        // Constrained
        assert_eq!(
            calculate_effective_cache_limit(500, PressureTier::Constrained, Some(100)),
            60
        );
        assert_eq!(
            calculate_effective_cache_limit(500, PressureTier::Constrained, None),
            250
        );
        assert_eq!(
            calculate_effective_par_buffer(128, PressureTier::Constrained, Some(100)),
            50
        );
        assert_eq!(
            calculate_effective_par_buffer(128, PressureTier::Constrained, None),
            64
        );
        assert_eq!(
            calculate_effective_downloads_limit(20, PressureTier::Constrained),
            10
        );

        // Critical
        assert_eq!(
            calculate_effective_cache_limit(500, PressureTier::Critical, None),
            0
        );
        assert_eq!(
            calculate_effective_par_buffer(128, PressureTier::Critical, None),
            16
        );
        assert_eq!(
            calculate_effective_par_buffer(0, PressureTier::Critical, None),
            0
        );
        assert_eq!(
            calculate_effective_downloads_limit(20, PressureTier::Critical),
            5
        );
    }

    fn host(avail_pct: f64, total_mb: u32) -> MemoryMetrics {
        MemoryMetrics {
            host_available_pct: Some(avail_pct),
            host_available_mb: Some((total_mb as f64 * avail_pct / 100.0) as u32),
            host_total_mb: Some(total_mb),
            ..Default::default()
        }
    }

    #[test]
    fn test_decide_host_pressure_alone_spares_download_slots() {
        let _guard = MP_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        // 6790 (2026-12-05): 40 GB host, busy with k8s; RustyGet at 450 MB of a 3 GB budget
        let budget = resolve_budget_mb(0, 1024, 1024);
        assert_eq!(budget, 3072);

        // 28% available: nothing (old rule: Constrained, slots halved)
        let mut m = host(28.0, 40_000);
        m.own_rss_mb = Some(450);
        let d = decide(&m, budget);
        assert_eq!(d.cache_tier, PressureTier::Normal);
        assert_eq!(d.slot_tier, PressureTier::Normal);

        // 8% available: shrink the cache, keep the slots (old rule: Critical, slots quartered)
        let mut m = host(8.0, 40_000);
        m.own_rss_mb = Some(450);
        let d = decide(&m, budget);
        assert_eq!(d.cache_tier, PressureTier::Constrained);
        assert_eq!(d.cache_source, PressureSource::HostAvailable);
        assert_eq!(d.slot_tier, PressureTier::Normal);

        // host-wide PSI (no cgroup of our own) stalling hard: flush the cache, keep the slots
        let m = MemoryMetrics {
            psi_some_avg10: Some(35.0),
            psi_full_avg10: Some(8.5),
            own_rss_mb: Some(450),
            ..host(30.0, 40_000)
        };
        let d = decide(&m, budget);
        assert_eq!(d.cache_tier, PressureTier::Critical);
        assert_eq!(d.cache_source, PressureSource::HostPsi);
        assert_eq!(d.slot_tier, PressureTier::Normal);

        // our service cgroup's PSI also stalls when the host reclaims from us for others:
        // while we are small that sheds the cache only
        let m = MemoryMetrics {
            psi_own_cgroup: true,
            ..m
        };
        let d = decide(&m, budget);
        assert_eq!(d.cache_tier, PressureTier::Critical);
        assert_eq!(d.cache_source, PressureSource::OwnPsi);
        assert_eq!(d.slot_tier, PressureTier::Normal);
    }

    #[test]
    fn test_decide_own_pressure_may_cut_download_slots() {
        let _guard = MP_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let budget = 3072;

        // own cgroup PSI while we hold 20% or more of the host: slots may follow
        let m = MemoryMetrics {
            psi_some_avg10: Some(12.0),
            psi_full_avg10: Some(0.5),
            psi_own_cgroup: true,
            own_rss_mb: Some(1800),
            ..host(30.0, 8_000)
        };
        let d = decide(&m, budget);
        assert_eq!(d.cache_tier, PressureTier::Constrained);
        assert_eq!(d.slot_tier, PressureTier::Constrained);
        assert_eq!(d.slot_source, PressureSource::OwnPsi);

        // a busy daemon well inside its budget (60%, a full cache and par buffer) on a big
        // host: own PSI and low host memory shed the cache only
        let m = MemoryMetrics {
            psi_some_avg10: Some(12.0),
            psi_own_cgroup: true,
            own_rss_mb: Some(1850),
            ..host(8.0, 40_000)
        };
        assert!(!own_is_significant(&m, budget));
        let d = decide(&m, budget);
        assert_eq!(d.cache_tier, PressureTier::Constrained);
        assert_eq!(d.slot_tier, PressureTier::Normal);

        // over budget: Constrained; past 1.5x budget: Critical
        let mut m = host(40.0, 40_000);
        m.own_rss_mb = Some(3500);
        let d = decide(&m, budget);
        assert_eq!(
            (d.cache_tier, d.slot_tier),
            (PressureTier::Constrained, PressureTier::Constrained)
        );
        assert_eq!(d.slot_source, PressureSource::OwnBudget);
        m.own_rss_mb = Some(4700);
        let d = decide(&m, budget);
        assert_eq!(
            (d.cache_tier, d.slot_tier),
            (PressureTier::Critical, PressureTier::Critical)
        );

        // low host memory while we are a big part of it (>= 20% of the host)
        let mut m = host(8.0, 16_000);
        m.own_rss_mb = Some(3300);
        let d = decide(&m, 8192);
        assert_eq!(d.slot_tier, PressureTier::Constrained);
        assert_eq!(d.slot_source, PressureSource::HostAvailable);

        // a cgroup memory.max nearly used up: the kernel OOM-kills in there, us included
        let m = MemoryMetrics {
            cgroup_utilization_pct: Some(92.0),
            cgroup_headroom_mb: Some(80),
            own_rss_mb: Some(300),
            ..Default::default()
        };
        let d = decide(&m, budget);
        assert_eq!(d.slot_tier, PressureTier::Critical);
        assert_eq!(d.slot_source, PressureSource::CgroupLimit);
    }

    #[test]
    fn test_decide_near_oom_guard_and_unknown_rss() {
        let _guard = MP_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        // last resort: the host is about to OOM (6790 2026-12-05 06:09: 0-4% available)
        let mut m = host(3.0, 40_000);
        m.own_rss_mb = Some(450);
        let d = decide(&m, 3072);
        assert_eq!(d.cache_tier, PressureTier::Critical);
        assert_eq!(d.slot_tier, PressureTier::Critical);
        assert_eq!(d.slot_source, PressureSource::HostNearOom);
        assert!(describe_source(d.slot_source, &m, 3072).contains("host available 3.0%"));

        // unknown own memory never counts as significant
        let m = MemoryMetrics {
            psi_some_avg10: Some(15.0),
            psi_own_cgroup: true,
            ..host(8.0, 40_000)
        };
        assert!(!own_is_significant(&m, 3072));
        assert_eq!(decide(&m, 3072).slot_tier, PressureTier::Normal);

        // macOS: warn level sheds the cache, critical level is the near-OOM guard
        let mut m = MemoryMetrics {
            darwin_pressure_level: Some(2),
            own_rss_mb: Some(400),
            host_total_mb: Some(16_000),
            ..Default::default()
        };
        let d = decide(&m, 3072);
        assert_eq!(
            (d.cache_tier, d.slot_tier),
            (PressureTier::Constrained, PressureTier::Normal)
        );
        m.darwin_pressure_level = Some(4);
        let d = decide(&m, 3072);
        assert_eq!(
            (d.cache_tier, d.slot_tier),
            (PressureTier::Critical, PressureTier::Critical)
        );
        assert_eq!(d.slot_source, PressureSource::HostNearOom);
    }

    #[test]
    fn test_budget_resolution_and_rss_parsing() {
        assert_eq!(resolve_budget_mb(2000, 1024, 1024), 2000);
        assert_eq!(resolve_budget_mb(0, 500, 0), 1524);
        assert_eq!(resolve_budget_mb(-5, -1, 64), 1088);
        let status = "Name:\trustyget\nVmPeak:\t 900000 kB\nVmRSS:\t  471040 kB\nThreads:\t40\n";
        assert_eq!(parse_status_rss_mb(status), Some(460));
        assert_eq!(parse_status_rss_mb("Name:\tx\n"), None);
    }

    #[test]
    fn test_slot_gate_waits_for_cache_first_then_cuts() {
        let persist = slot_persist_samples(500);
        assert_eq!(persist, 20);
        assert_eq!(slot_persist_samples(60_000), 2);
        let mut gate = SlotGate::default();
        let mut cur = PressureTier::Normal;

        // a short burst (under 10 s) never cuts the slots
        for _ in 0..persist - 1 {
            let (next, changed) = slot_gate_step(PressureTier::Critical, cur, &mut gate, persist);
            assert!(!changed);
            cur = next;
        }
        let (next, changed) = slot_gate_step(PressureTier::Normal, cur, &mut gate, persist);
        assert!(!changed);
        assert_eq!(next, PressureTier::Normal);

        // sustained: cut, at the lowest tier seen in the run
        for i in 0..persist {
            let raw = if i % 2 == 0 {
                PressureTier::Critical
            } else {
                PressureTier::Constrained
            };
            let (next, changed) = slot_gate_step(raw, cur, &mut gate, persist);
            assert_eq!(changed, i == persist - 1);
            cur = next;
        }
        assert_eq!(cur, PressureTier::Constrained);

        // easing takes two samples in a row
        let (next, changed) = slot_gate_step(PressureTier::Normal, cur, &mut gate, persist);
        assert!(!changed);
        assert_eq!(next, PressureTier::Constrained);
        let (next, changed) = slot_gate_step(PressureTier::Normal, next, &mut gate, persist);
        assert!(changed);
        assert_eq!(next, PressureTier::Normal);
    }

    #[test]
    fn test_cgroup_v2_working_set_excludes_inactive_file() {
        let _guard = MP_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("nzbget_cg_ws_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let svc = tmp.join("sys/fs/cgroup/system.slice/rustyget.service");
        std::fs::create_dir_all(&svc).unwrap();
        std::fs::create_dir_all(tmp.join("proc/self")).unwrap();
        std::fs::write(
            tmp.join("proc/self/cgroup"),
            "0::/system.slice/rustyget.service\n",
        )
        .unwrap();
        std::fs::write(tmp.join("proc/self/status"), "VmRSS:\t 307200 kB\n").unwrap();
        // 900 MB charged, 600 MB of it our finished writes' page cache, limit 1000 MB
        std::fs::write(svc.join("memory.current"), "943718400\n").unwrap();
        std::fs::write(svc.join("memory.max"), "1048576000\n").unwrap();
        std::fs::write(
            svc.join("memory.stat"),
            "anon 300000000\nfile 640000000\ninactive_file 629145600\n",
        )
        .unwrap();
        let m = sample_system_metrics(Some(&tmp));
        assert_eq!(m.own_rss_mb, Some(300));
        let pct = m.cgroup_utilization_pct.unwrap();
        assert!((pct - 30.0).abs() < 0.1, "pct={pct}");
        assert_eq!(evaluate_state(&m), PressureTier::Normal);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_override_tier() {
        let _guard = MP_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let m = MemoryMetrics {
            psi_some_avg10: Some(50.0), // Critical
            ..Default::default()
        };
        assert_eq!(evaluate_state(&m), PressureTier::Critical);

        set_override_tier(0); // Force Normal
        assert_eq!(evaluate_state(&m), PressureTier::Normal);

        set_override_tier(1); // Force Constrained
        assert_eq!(evaluate_state(&m), PressureTier::Constrained);

        set_override_tier(-1); // Reset
        assert_eq!(evaluate_state(&m), PressureTier::Critical);
    }

    #[test]
    fn test_own_cgroup_psi_replaces_host_psi() {
        let _guard = MP_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("nzbget_cg_psi_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let proc_self = tmp.join("proc/self");
        let proc_pressure = tmp.join("proc/pressure");
        let cg_root = tmp.join("sys/fs/cgroup");
        let cg_service = cg_root.join("system.slice/rustyget.service");
        std::fs::create_dir_all(&proc_self).unwrap();
        std::fs::create_dir_all(&proc_pressure).unwrap();
        std::fs::create_dir_all(&cg_service).unwrap();
        // the host stalls on another program's memory (6790, 2026-11-27: full avg10=8.03)
        let host_psi = "some avg10=8.03 avg60=8.18 avg300=6.55 total=1\nfull avg10=8.03 avg60=8.16 avg300=6.52 total=1\n";
        let calm = "some avg10=0.00 avg60=0.00 avg300=0.00 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=1\n";
        std::fs::write(proc_pressure.join("memory"), host_psi).unwrap();
        std::fs::write(cg_root.join("memory.pressure"), host_psi).unwrap();
        std::fs::write(cg_service.join("memory.current"), "800000000\n").unwrap();
        std::fs::write(cg_service.join("memory.max"), "max\n").unwrap();

        // no cgroup of our own: the host's PSI counts
        std::fs::write(proc_self.join("cgroup"), "0::/\n").unwrap();
        let m_root = sample_system_metrics(Some(&tmp));
        assert_eq!(m_root.psi_full_avg10, Some(8.03));
        assert_eq!(evaluate_state(&m_root), PressureTier::Critical);

        // our own service cgroup, calm: no throttling for the host's stalls
        std::fs::write(proc_self.join("cgroup"), "0::/system.slice/rustyget.service\n").unwrap();
        std::fs::write(cg_service.join("memory.pressure"), calm).unwrap();
        let m_own = sample_system_metrics(Some(&tmp));
        assert_eq!(m_own.psi_some_avg10, Some(0.0));
        assert_eq!(m_own.psi_full_avg10, Some(0.0));
        assert_eq!(evaluate_state(&m_own), PressureTier::Normal);

        // our own cgroup stalling: critical as before
        std::fs::write(cg_service.join("memory.pressure"), host_psi).unwrap();
        assert_eq!(evaluate_state(&sample_system_metrics(Some(&tmp))), PressureTier::Critical);

        // a cgroup without memory.pressure (an old kernel): the host's PSI is kept
        std::fs::remove_file(cg_service.join("memory.pressure")).unwrap();
        assert_eq!(sample_system_metrics(Some(&tmp)).psi_full_avg10, Some(8.03));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_cgroup_hierarchy_sampling_v2_and_v1() {
        let _guard = MP_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("nzbget_cg_hier_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);

        // Root cgroup is unbounded ("max"), child service cgroup is unbounded ("max"),
        // parent slice ("system.slice") has a 500 MB finite limit, and child has 400 MB usage.
        let proc_self = tmp.join("proc/self");
        let cg_root = tmp.join("sys/fs/cgroup");
        let cg_slice = cg_root.join("system.slice");
        let cg_service = cg_slice.join("nzbget.service");
        std::fs::create_dir_all(&proc_self).unwrap();
        std::fs::create_dir_all(&cg_service).unwrap();

        std::fs::write(
            proc_self.join("cgroup"),
            "0::/system.slice/nzbget.service\n",
        )
        .unwrap();
        std::fs::write(cg_root.join("memory.current"), "900000000\n").unwrap();
        std::fs::write(cg_root.join("memory.max"), "max\n").unwrap();
        std::fs::write(cg_slice.join("memory.max"), "500000000\n").unwrap();
        std::fs::write(cg_service.join("memory.current"), "400000000\n").unwrap();
        std::fs::write(cg_service.join("memory.max"), "max\n").unwrap();

        let m = sample_system_metrics(Some(&tmp));
        assert_eq!(m.cgroup_utilization_pct, Some(80.0));
        assert_eq!(m.cgroup_headroom_mb, Some(95));
        assert_eq!(evaluate_state(&m), PressureTier::Constrained);

        // Child has 15 MiB headroom (113 MiB / 128 MiB = 88.28%) while parent slice is at 89% (890 MiB / 1000 MiB):
        // min headroom (15 MiB) and max utilization (89.0%) must be aggregated independently -> Critical.
        std::fs::write(
            cg_service.join("memory.current"),
            (113u64 * 1024 * 1024).to_string(),
        )
        .unwrap();
        std::fs::write(
            cg_service.join("memory.max"),
            (128u64 * 1024 * 1024).to_string(),
        )
        .unwrap();
        std::fs::write(
            cg_slice.join("memory.current"),
            (890u64 * 1024 * 1024).to_string(),
        )
        .unwrap();
        std::fs::write(
            cg_slice.join("memory.max"),
            (1000u64 * 1024 * 1024).to_string(),
        )
        .unwrap();

        let m_nested = sample_system_metrics(Some(&tmp));
        assert_eq!(m_nested.cgroup_utilization_pct, Some(89.0));
        assert_eq!(m_nested.cgroup_headroom_mb, Some(15));
        assert_eq!(evaluate_state(&m_nested), PressureTier::Critical);

        // Now test cgroup v1 child hierarchy
        let _ = std::fs::remove_dir_all(&tmp);
        let proc_self_v1 = tmp.join("proc/self");
        let cg_v1_root = tmp.join("sys/fs/cgroup/memory");
        let cg_v1_leaf = cg_v1_root.join("docker/container1");
        std::fs::create_dir_all(&proc_self_v1).unwrap();
        std::fs::create_dir_all(&cg_v1_leaf).unwrap();

        std::fs::write(
            proc_self_v1.join("cgroup"),
            "6:cpu,cpuacct:/docker/container1\n5:memory:/docker/container1\n",
        )
        .unwrap();
        std::fs::write(cg_v1_root.join("memory.usage_in_bytes"), "100000000\n").unwrap();
        std::fs::write(
            cg_v1_root.join("memory.limit_in_bytes"),
            "9223372036854771712\n",
        )
        .unwrap();
        std::fs::write(cg_v1_leaf.join("memory.usage_in_bytes"), "475000000\n").unwrap();
        std::fs::write(cg_v1_leaf.join("memory.limit_in_bytes"), "500000000\n").unwrap();

        let m_v1 = sample_system_metrics(Some(&tmp));
        assert_eq!(m_v1.cgroup_utilization_pct, Some(95.0));
        assert_eq!(evaluate_state(&m_v1), PressureTier::Critical);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_cgroup_layout_caching_and_v1_skip() {
        let _guard = MP_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let tmp_a =
            std::env::temp_dir().join(format!("nzbget_cg_cache_a_{}", std::process::id()));
        let tmp_b =
            std::env::temp_dir().join(format!("nzbget_cg_cache_b_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_a);
        let _ = std::fs::remove_dir_all(&tmp_b);

        // Setup pure cgroup v2 under tmp_a, plus a decoy v1 memory dir that must be skipped.
        let proc_a = tmp_a.join("proc/self");
        let cg_a_svc = tmp_a.join("sys/fs/cgroup/system.slice/svc_a");
        let cg_a_v1 = tmp_a.join("sys/fs/cgroup/memory");
        std::fs::create_dir_all(&proc_a).unwrap();
        std::fs::create_dir_all(&cg_a_svc).unwrap();
        std::fs::create_dir_all(&cg_a_v1).unwrap();
        std::fs::write(proc_a.join("cgroup"), "0::/system.slice/svc_a\n").unwrap();
        std::fs::write(
            proc_a.join("mountinfo"),
            "30 25 0:26 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n",
        )
        .unwrap();
        std::fs::write(cg_a_svc.join("memory.current"), "250000000\n").unwrap();
        std::fs::write(cg_a_svc.join("memory.max"), "500000000\n").unwrap();
        // Decoy v1 would show 98% Critical if scanned; v2 active must skip v1.
        std::fs::write(cg_a_v1.join("memory.usage_in_bytes"), "490000000\n").unwrap();
        std::fs::write(cg_a_v1.join("memory.limit_in_bytes"), "500000000\n").unwrap();

        let before = CGROUP_RESOLVE_COUNT.load(Ordering::Relaxed);
        let m1 = sample_system_metrics(Some(&tmp_a));
        let after_first = CGROUP_RESOLVE_COUNT.load(Ordering::Relaxed);
        assert_eq!(after_first, before + 1, "first call must resolve layout");
        assert_eq!(m1.cgroup_utilization_pct, Some(50.0));
        assert_eq!(evaluate_state(&m1), PressureTier::Normal);

        // Updating memory.current without touching proc/self/cgroup or mountinfo hits cache.
        std::fs::write(cg_a_svc.join("memory.current"), "400000000\n").unwrap();
        let m2 = sample_system_metrics(Some(&tmp_a));
        assert_eq!(
            CGROUP_RESOLVE_COUNT.load(Ordering::Relaxed),
            after_first,
            "second call on same mock root must reuse cached cgroup dirs"
        );
        assert_eq!(m2.cgroup_utilization_pct, Some(80.0));
        assert_eq!(evaluate_state(&m2), PressureTier::Constrained);

        // Verify v1_dirs is empty when v2 is resolved.
        with_resolved_cgroup_layout(Some(&tmp_a), |layout| {
            assert!(!layout.v2_dirs.is_empty());
            assert!(layout.v1_dirs.is_empty(), "v1 scan must be skipped on v2");
        });

        // Mutating proc/self/cgroup inside the SAME mock root invalidates the cache.
        let cg_a_other = tmp_a.join("sys/fs/cgroup/system.slice/svc_other");
        std::fs::create_dir_all(&cg_a_other).unwrap();
        std::fs::write(cg_a_other.join("memory.current"), "475000000\n").unwrap();
        std::fs::write(cg_a_other.join("memory.max"), "500000000\n").unwrap();
        std::fs::write(proc_a.join("cgroup"), "0::/system.slice/svc_other\n").unwrap();
        let m3 = sample_system_metrics(Some(&tmp_a));
        let after_mut = CGROUP_RESOLVE_COUNT.load(Ordering::Relaxed);
        assert_eq!(after_mut, after_first + 1, "changed proc/self/cgroup must re-resolve");
        assert_eq!(m3.cgroup_utilization_pct, Some(95.0));

        // Switching to a second isolated mock root (hybrid v2 unified without memory + v1 memory)
        // resolves independently and retains v1_dirs.
        let proc_b = tmp_b.join("proc/self");
        let cg_b_v2 = tmp_b.join("sys/fs/cgroup/unified/app");
        let cg_b_v1 = tmp_b.join("sys/fs/cgroup/memory/app");
        std::fs::create_dir_all(&proc_b).unwrap();
        std::fs::create_dir_all(&cg_b_v2).unwrap();
        std::fs::create_dir_all(&cg_b_v1).unwrap();
        std::fs::write(proc_b.join("cgroup"), "0::/app\n5:memory:/app\n").unwrap();
        std::fs::write(
            proc_b.join("mountinfo"),
            "30 25 0:26 / /sys/fs/cgroup/unified rw - cgroup2 cgroup2 rw\n\
             31 25 0:27 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n",
        )
        .unwrap();
        std::fs::write(cg_b_v1.join("memory.usage_in_bytes"), "450000000\n").unwrap();
        std::fs::write(cg_b_v1.join("memory.limit_in_bytes"), "500000000\n").unwrap();

        let m_b = sample_system_metrics(Some(&tmp_b));
        assert_eq!(
            CGROUP_RESOLVE_COUNT.load(Ordering::Relaxed),
            after_mut + 1,
            "switching mock root must resolve new root"
        );
        assert_eq!(m_b.cgroup_utilization_pct, Some(90.0));
        with_resolved_cgroup_layout(Some(&tmp_b), |layout| {
            assert!(!layout.v1_dirs.is_empty(), "hybrid v2-without-memory must retain v1");
        });

        let _ = std::fs::remove_dir_all(&tmp_a);
        let _ = std::fs::remove_dir_all(&tmp_b);
    }
}
