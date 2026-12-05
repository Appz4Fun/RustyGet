//! Live per-server TLS cipher inspector (`tlscipherinspectstart/status/cancel`).
//! Benchmarks local OpenSSL EVP AEAD algorithms (cached per process) and probes
//! a single news server endpoint across eligible suites without modifying
//! `rustyget.conf` or persisting credentials.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::tlscipher::{choose, throughput, Error, Protocol, Sample, Suite, Support, RECORD_BYTES, SAMPLE_NS};

const MAX_SUITES: usize = 16;
const INSPECT_DEADLINE: Duration = Duration::from_secs(60);

const PREFERRED_ORDER: &[&str] = &[
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
    "ECDHE-RSA-CHACHA20-POLY1305",
];

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn local_rates() -> &'static Mutex<BTreeMap<String, f64>> {
    static RATES: OnceLock<Mutex<BTreeMap<String, f64>>> = OnceLock::new();
    RATES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Human-readable CPU acceleration label for the host running RustyGet.
pub fn cpu_label() -> String {
    #[cfg(target_arch = "x86_64")]
    {
        let mut feats = Vec::new();
        if std::arch::is_x86_feature_detected!("vaes") {
            feats.push("VAES");
        } else if std::arch::is_x86_feature_detected!("aes") {
            feats.push("AES-NI");
        }
        if std::arch::is_x86_feature_detected!("avx512f") {
            feats.push("AVX-512");
        } else if std::arch::is_x86_feature_detected!("avx2") {
            feats.push("AVX2");
        } else if std::arch::is_x86_feature_detected!("avx") {
            feats.push("AVX");
        }
        if feats.is_empty() {
            "x86-64".into()
        } else {
            format!("x86-64 ({})", feats.join(" + "))
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut feats = Vec::new();
        if std::arch::is_aarch64_feature_detected!("aes") {
            feats.push("ARMv8 AES");
        }
        if std::arch::is_aarch64_feature_detected!("neon") {
            feats.push("NEON");
        }
        if feats.is_empty() {
            "ARM64".into()
        } else {
            format!("ARM64 ({})", feats.join(" + "))
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        std::env::consts::ARCH.to_owned()
    }
}

/// Hardware acceleration label for an OpenSSL bulk AEAD algorithm name.
pub fn hw_accel_for(algorithm: &str) -> &'static str {
    let lower = algorithm.to_ascii_lowercase();
    #[cfg(target_arch = "x86_64")]
    {
        if lower.contains("aes") {
            if std::arch::is_x86_feature_detected!("vaes") {
                return "VAES";
            }
            if std::arch::is_x86_feature_detected!("aes") {
                return "AES-NI";
            }
            return "Software";
        }
        if lower.contains("chacha") {
            if std::arch::is_x86_feature_detected!("avx512f") {
                return "AVX-512";
            }
            if std::arch::is_x86_feature_detected!("avx2") {
                return "AVX2";
            }
            return "SSE2";
        }
        "Software"
    }
    #[cfg(target_arch = "aarch64")]
    {
        if lower.contains("aes") {
            if std::arch::is_aarch64_feature_detected!("aes") {
                return "ARMv8 AES";
            }
            return "Software";
        }
        if lower.contains("chacha") {
            if std::arch::is_aarch64_feature_detected!("neon") {
                return "NEON";
            }
        }
        "Software"
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = lower;
        "Software"
    }
}

/// Estimated single-core CPU percentage needed to sustain 1 Gbps (`125_000_000 B/s`) TLS decryption.
pub fn est_cpu_at_1gbps_pct(bytes_per_sec: Option<f64>) -> Option<f64> {
    let rate = bytes_per_sec.filter(|r| r.is_finite() && *r > 0.0)?;
    Some(((125_000_000.0 / rate) * 100.0 * 10.0).round() / 10.0)
}

#[derive(Clone, Debug)]
pub struct InspectRequest {
    pub host: String,
    pub port: u16,
    pub ip_version: u8,
    pub verification: u8,
    pub username: String,
    pub password: String,
    pub address: String,
    pub force_rebench: bool,
}

#[derive(Clone, Debug)]
struct SuiteInspect {
    name: String,
    protocol: &'static str,
    algorithm: String,
    hw_accel: &'static str,
    grade: &'static str,
    local_bytes_per_sec: Option<f64>,
    est_cpu_pct: Option<f64>,
    supported: Option<bool>,
    handshake_ms: Option<f64>,
    key_exchange: String,
    message: String,
}

struct InspectReport {
    id: String,
    state: &'static str,
    message: String,
    host: String,
    port: u16,
    cpu_label: String,
    endpoint_ip: String,
    cert_subject: String,
    cert_issuer: String,
    cert_valid_days: Option<i64>,
    sni_ok: bool,
    recommended: String,
    completed_probes: u32,
    total_probes: u32,
    suites: Vec<SuiteInspect>,
}

fn quote(out: &mut String, s: &str) {
    let mut escaped = Vec::new();
    crate::escape::json_encode(s.as_bytes(), &mut escaped);
    out.push('"');
    out.push_str(&String::from_utf8_lossy(&escaped));
    out.push('"');
}

impl InspectReport {
    fn json(&self) -> String {
        let mut out = String::from("{\"Available\":true,\"JobID\":");
        quote(&mut out, &self.id);
        out.push_str(",\"State\":");
        quote(&mut out, self.state);
        out.push_str(",\"Message\":");
        quote(&mut out, &self.message);
        out.push_str(",\"Host\":");
        quote(&mut out, &self.host);
        let _ = write!(out, ",\"Port\":{},\"CpuLabel\":", self.port);
        quote(&mut out, &self.cpu_label);
        out.push_str(",\"EndpointIP\":");
        quote(&mut out, &self.endpoint_ip);
        out.push_str(",\"CertSubject\":");
        quote(&mut out, &self.cert_subject);
        out.push_str(",\"CertIssuer\":");
        quote(&mut out, &self.cert_issuer);
        match self.cert_valid_days {
            Some(d) => {
                let _ = write!(out, ",\"CertValidDays\":{d}");
            }
            None => out.push_str(",\"CertValidDays\":null"),
        }
        let _ = write!(out, ",\"SniOk\":{},\"RecommendedCipher\":", self.sni_ok);
        quote(&mut out, &self.recommended);
        let _ = write!(
            out,
            ",\"CompletedProbes\":{},\"TotalProbes\":{},\"Suites\":[",
            self.completed_probes, self.total_probes
        );
        for (i, s) in self.suites.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"Name\":");
            quote(&mut out, &s.name);
            out.push_str(",\"Protocol\":");
            quote(&mut out, s.protocol);
            out.push_str(",\"Algorithm\":");
            quote(&mut out, &s.algorithm);
            out.push_str(",\"HwAccel\":");
            quote(&mut out, s.hw_accel);
            out.push_str(",\"Grade\":");
            quote(&mut out, s.grade);
            match s.local_bytes_per_sec {
                Some(r) => {
                    let _ = write!(out, ",\"LocalBytesPerSec\":{r}");
                }
                None => out.push_str(",\"LocalBytesPerSec\":null"),
            }
            match s.est_cpu_pct {
                Some(c) => {
                    let _ = write!(out, ",\"EstCpuAt1GbpsPct\":{c}");
                }
                None => out.push_str(",\"EstCpuAt1GbpsPct\":null"),
            }
            match s.supported {
                Some(true) => out.push_str(",\"Supported\":true"),
                Some(false) => out.push_str(",\"Supported\":false"),
                None => out.push_str(",\"Supported\":null"),
            }
            match s.handshake_ms {
                Some(ms) => {
                    let _ = write!(out, ",\"HandshakeMs\":{ms}");
                }
                None => out.push_str(",\"HandshakeMs\":null"),
            }
            out.push_str(",\"KeyExchange\":");
            quote(&mut out, &s.key_exchange);
            out.push_str(",\"Message\":");
            quote(&mut out, &s.message);
            out.push('}');
        }
        out.push_str("]}");
        out
    }
}

struct RunningInspect {
    report: Arc<Mutex<InspectReport>>,
    cancel: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

#[derive(Default)]
pub struct InspectService {
    running: Mutex<Option<RunningInspect>>,
}

pub fn service() -> &'static InspectService {
    static SERVICE: OnceLock<InspectService> = OnceLock::new();
    SERVICE.get_or_init(InspectService::default)
}

impl Drop for InspectService {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn curate_suites(raw: Vec<Suite>) -> Vec<Suite> {
    let mut out = Vec::new();
    for preferred in PREFERRED_ORDER {
        if let Some(found) = raw.iter().find(|s| s.name == *preferred) {
            out.push(found.clone());
        }
    }
    for s in raw {
        if out.len() >= MAX_SUITES {
            break;
        }
        if !out.iter().any(|x| x.name == s.name) {
            out.push(s);
        }
    }
    out
}

fn measure_one_algorithm(
    algorithm: &str,
    cancel: &AtomicBool,
    deadline: Instant,
) -> Result<f64, Error> {
    let c_algo = CString::new(algorithm).map_err(|_| Error("Invalid bulk algorithm"))?;
    let ctx = unsafe { crate::tlssock::cipher::prepare(std::ptr::null_mut(), c_algo.as_ptr()) };
    if ctx.is_null() {
        return Err(Error("Decryption adapter unavailable"));
    }
    struct Guard(*mut std::ffi::c_void);
    impl Drop for Guard {
        fn drop(&mut self) {
            unsafe { crate::tlssock::cipher::free_crypto(self.0) };
        }
    }
    let _guard = Guard(ctx);

    let mut seq = 0u64;
    let measure_round = |round: u8, floor_ns: u64, seq: &mut u64| -> Result<Sample, Error> {
        let mut elapsed_ns = 0u64;
        let mut bytes = 0u64;
        while elapsed_ns < floor_ns {
            if cancel.load(Ordering::Acquire) {
                return Err(Error("Cancelled"));
            }
            if Instant::now() >= deadline {
                return Err(Error("Deadline exceeded"));
            }
            if unsafe { crate::tlssock::cipher::prepare_batch(ctx, *seq, 64) } != 1 {
                return Err(Error("Prepare batch failed"));
            }
            let start = Instant::now();
            for n in 0..64u64 {
                if unsafe { crate::tlssock::cipher::record(ctx, *seq + n) } != RECORD_BYTES as i32 {
                    return Err(Error("Validation failed"));
                }
            }
            elapsed_ns = elapsed_ns.saturating_add(start.elapsed().as_nanos() as u64);
            bytes = bytes.saturating_add(64 * RECORD_BYTES);
            *seq = seq.saturating_add(64);
        }
        Ok(Sample {
            round,
            bytes,
            elapsed_ns,
            correct: true,
        })
    };

    // Warmup
    let _ = measure_round(0, 50_000_000, &mut seq)?;
    let mut samples = Vec::with_capacity(5);
    for round in 0..5u8 {
        samples.push(measure_round(round, SAMPLE_NS, &mut seq)?);
    }
    throughput(&samples)
}

fn run_inspect(
    req: &InspectRequest,
    suites: &[Suite],
    cancel: &AtomicBool,
    report: &Mutex<InspectReport>,
) {
    let deadline = Instant::now() + INSPECT_DEADLINE;
    let algos: BTreeSet<String> = suites.iter().map(|s| s.algorithm.clone()).collect();
    let mut rates = if req.force_rebench {
        BTreeMap::new()
    } else {
        local_rates().lock().unwrap_or_else(|e| e.into_inner()).clone()
    };

    let mut missing: Vec<String> = algos
        .into_iter()
        .filter(|a| !rates.contains_key(a))
        .collect();

    if !missing.is_empty() {
        for algo in missing.drain(..) {
            if cancel.load(Ordering::Acquire) {
                let mut r = report.lock().unwrap_or_else(|e| e.into_inner());
                r.state = "cancelled";
                r.message = "Inspection cancelled.".into();
                return;
            }
            if let Ok(rate) = measure_one_algorithm(&algo, cancel, deadline) {
                rates.insert(algo.clone(), rate);
                local_rates()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(algo.clone(), rate);
            }
        }
    }

    {
        let mut r = report.lock().unwrap_or_else(|e| e.into_inner());
        for s in &mut r.suites {
            if let Some(&rate) = rates.get(&s.algorithm) {
                s.local_bytes_per_sec = Some(rate);
                s.est_cpu_pct = est_cpu_at_1gbps_pct(Some(rate));
            }
        }
        r.state = "probing";
        r.message = format!("Probing {} TLS suites on {}:{}…", suites.len(), req.host, req.port);
    }

    let resolved_addrs: Vec<String> = if !req.address.trim().is_empty() {
        if let Some(norm) = crate::addrpick::normalize(&req.address) {
            vec![norm]
        } else {
            Vec::new()
        }
    } else {
        match crate::hostlookup::resolve_all(&req.host, req.port) {
            Ok(ips) => ips
                .into_iter()
                .filter(|ip| match req.ip_version {
                    4 => ip.is_ipv4(),
                    6 => ip.is_ipv6(),
                    _ => true,
                })
                .take(16)
                .map(|ip| crate::hostlookup::shown_address(&ip))
                .collect(),
            Err(err) => {
                let mut r = report.lock().unwrap_or_else(|e| e.into_inner());
                r.state = "failed";
                r.message = err;
                return;
            }
        }
    };

    if resolved_addrs.is_empty() {
        let mut r = report.lock().unwrap_or_else(|e| e.into_inner());
        r.state = "failed";
        r.message = format!("No usable IP addresses resolved for {}.", req.host);
        return;
    }

    let srv = crate::tlscipher::job::Server {
        id: 1,
        name: req.host.clone(),
        host: req.host.clone(),
        port: req.port,
        saved_host: req.host.clone(),
        saved_port: req.port.to_string(),
        username: req.username.clone(),
        password: req.password.clone(),
        cipher: String::new(),
        ip_version: req.ip_version,
        verification: req.verification,
    };

    let mut support_map = BTreeMap::new();
    let mut fatal_msg = String::new();
    let mut probe_addrs = resolved_addrs;

    for (idx, suite) in suites.iter().enumerate() {
        if cancel.load(Ordering::Acquire) {
            let mut r = report.lock().unwrap_or_else(|e| e.into_inner());
            r.state = "cancelled";
            r.message = "Inspection cancelled.".into();
            return;
        }
        let remaining_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(10_000) as u64;
        if remaining_ms == 0 {
            fatal_msg = "Cipher inspection deadline exceeded.".into();
            break;
        }
        let (code, meta) =
            crate::tlssock::cipher::probe_detailed(&srv, suite, &probe_addrs, cancel, remaining_ms);
        if !meta.endpoint_ip.is_empty() && probe_addrs.len() > 1 {
            // Pin subsequent suite probes to the first responsive IP so latency comparisons stay apples-to-apples.
            probe_addrs = vec![meta.endpoint_ip.clone()];
        }
        let (sup, msg) = match code {
            1 => (Support::Supported, "Supported".to_owned()),
            0 => (Support::Unsupported, "Rejected by server".to_owned()),
            -2 => (Support::Unknown, "DNS resolution failed.".to_owned()),
            -3 => (Support::Unknown, "Server probe deadline exceeded.".to_owned()),
            -4 => (
                Support::Unknown,
                "Certificate verification failed. Check CertCheck / CertStore.".to_owned(),
            ),
            -5 => (Support::Unknown, "Server authentication failed.".to_owned()),
            -6 => (Support::Unknown, "Cancelled.".to_owned()),
            _ => (
                Support::Unknown,
                "TLS or NNTP compatibility could not be established.".to_owned(),
            ),
        };
        support_map.insert(suite.name.clone(), sup);
        {
            let mut r = report.lock().unwrap_or_else(|e| e.into_inner());
            r.completed_probes = (idx + 1) as u32;
            if r.endpoint_ip.is_empty() && !meta.endpoint_ip.is_empty() {
                r.endpoint_ip = meta.endpoint_ip.clone();
            }
            if r.cert_subject.is_empty() && !meta.cert_subject.is_empty() {
                r.cert_subject = meta.cert_subject.clone();
                r.cert_issuer = meta.cert_issuer.clone();
                r.cert_valid_days = meta.cert_valid_days;
                r.sni_ok = meta.sni_ok;
            }
            if let Some(entry) = r.suites.get_mut(idx) {
                entry.supported = match sup {
                    Support::Supported => Some(true),
                    Support::Unsupported => Some(false),
                    Support::Unknown => None,
                };
                entry.handshake_ms = meta.handshake_ms;
                entry.key_exchange = meta.kex;
                entry.message = msg.clone();
            }
        }
        if sup == Support::Unknown {
            fatal_msg = msg;
            break;
        }
    }

    let recommended = choose(suites, &rates, &support_map, "")
        .ok()
        .flatten()
        .map(|c| c.cipher)
        .unwrap_or_default();

    let mut r = report.lock().unwrap_or_else(|e| e.into_inner());
    if cancel.load(Ordering::Acquire) {
        r.state = "cancelled";
        r.message = "Inspection cancelled.".into();
    } else if !fatal_msg.is_empty() && recommended.is_empty() {
        r.state = "failed";
        r.message = fatal_msg;
    } else {
        r.recommended = recommended.clone();
        r.state = "completed";
        r.message = if recommended.is_empty() {
            "Probe finished; no eligible cipher was supported.".into()
        } else {
            format!("Recommended fastest supported cipher: {recommended}")
        };
    }
}

impl InspectService {
    pub fn start(&self, req: InspectRequest) -> Result<String, &'static str> {
        let host = req.host.trim().to_owned();
        if host.is_empty()
            || host.len() > 255
            || req.port == 0
            || req.verification > 2
            || !matches!(req.ip_version, 0 | 4 | 6)
        {
            return Err("Invalid server parameters for TLS cipher inspection.");
        }
        if crate::ffi::build_tls_disabled() {
            return Err("TLS cipher inspection requires a TLS-enabled build.");
        }

        let suites = curate_suites(crate::tlssock::cipher::eligible_suites());
        if suites.is_empty() {
            return Err("No eligible TLS cipher suites are available.");
        }

        let mut slot = self
            .running
            .lock()
            .map_err(|_| "Cipher inspection service unavailable.")?;
        if let Some(mut prev) = slot.take() {
            prev.cancel.store(true, Ordering::Release);
            if let Some(h) = prev.handle.take() {
                let _ = h.join();
            }
        }

        let cached_rates = if req.force_rebench {
            BTreeMap::new()
        } else {
            local_rates().lock().unwrap_or_else(|e| e.into_inner()).clone()
        };
        let needs_bench = suites
            .iter()
            .any(|s| !cached_rates.contains_key(&s.algorithm));

        let id = format!(
            "inspect-{:x}-{:x}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        );
        let initial_suites: Vec<SuiteInspect> = suites
            .iter()
            .map(|s| {
                let rate = cached_rates.get(&s.algorithm).copied();
                SuiteInspect {
                    name: s.name.clone(),
                    protocol: if s.protocol == Protocol::Tls13 {
                        "TLS 1.3"
                    } else {
                        "TLS 1.2"
                    },
                    algorithm: s.algorithm.clone(),
                    hw_accel: hw_accel_for(&s.algorithm),
                    grade: if s.protocol == Protocol::Tls13 { "A+" } else { "A" },
                    local_bytes_per_sec: rate,
                    est_cpu_pct: est_cpu_at_1gbps_pct(rate),
                    supported: None,
                    handshake_ms: None,
                    key_exchange: String::new(),
                    message: "Waiting".into(),
                }
            })
            .collect();

        let report = Arc::new(Mutex::new(InspectReport {
            id: id.clone(),
            state: if needs_bench { "measuring" } else { "probing" },
            message: if needs_bench {
                "Measuring local OpenSSL decryption speed…".into()
            } else {
                format!("Probing {} TLS suites on {}:{}…", suites.len(), host, req.port)
            },
            host: host.clone(),
            port: req.port,
            cpu_label: cpu_label(),
            endpoint_ip: String::new(),
            cert_subject: String::new(),
            cert_issuer: String::new(),
            cert_valid_days: None,
            sni_ok: false,
            recommended: String::new(),
            completed_probes: 0,
            total_probes: suites.len() as u32,
            suites: initial_suites,
        }));
        let initial_json = report.lock().unwrap().json();
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_report = report.clone();
        let worker_cancel = cancel.clone();
        let mut req_owned = req;
        req_owned.host = host;

        let handle = thread::Builder::new()
            .name("tls-cipher-inspect".into())
            .spawn(move || {
                run_inspect(&req_owned, &suites, &worker_cancel, &worker_report);
            })
            .map_err(|_| "Could not start TLS cipher inspector.")?;

        *slot = Some(RunningInspect {
            report,
            cancel,
            handle: Some(handle),
        });
        Ok(initial_json)
    }

    pub fn status(&self, id: Option<&str>) -> Result<String, &'static str> {
        let slot = self
            .running
            .lock()
            .map_err(|_| "Cipher inspection service unavailable.")?;
        match slot.as_ref() {
            Some(job) => {
                let r = job
                    .report
                    .lock()
                    .map_err(|_| "Cipher inspection state unavailable.")?;
                if id.is_some_and(|want| !want.is_empty() && want != r.id) {
                    return Err("Unknown TLS cipher inspect job.");
                }
                Ok(r.json())
            }
            None if id.is_some_and(|s| !s.is_empty()) => Err("Unknown TLS cipher inspect job."),
            None => Ok(format!(
                "{{\"Available\":true,\"JobID\":\"\",\"State\":\"idle\",\"Message\":\"\",\"Host\":\"\",\"Port\":0,\"CpuLabel\":\"{}\",\"EndpointIP\":\"\",\"CertSubject\":\"\",\"CertIssuer\":\"\",\"CertValidDays\":null,\"SniOk\":false,\"RecommendedCipher\":\"\",\"CompletedProbes\":0,\"TotalProbes\":0,\"Suites\":[]}}",
                cpu_label()
            )),
        }
    }

    pub fn cancel(&self, id: &str) -> Result<String, &'static str> {
        let slot = self
            .running
            .lock()
            .map_err(|_| "Cipher inspection service unavailable.")?;
        let job = slot.as_ref().ok_or("Unknown TLS cipher inspect job.")?;
        let r = job
            .report
            .lock()
            .map_err(|_| "Cipher inspection state unavailable.")?;
        if !id.is_empty() && r.id != id {
            return Err("Unknown TLS cipher inspect job.");
        }
        job.cancel.store(true, Ordering::Release);
        Ok(r.json())
    }

    pub fn shutdown(&self) {
        let mut slot = self.running.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut job) = slot.take() {
            job.cancel.store(true, Ordering::Release);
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

fn wrap_reply(is_json: bool, res: Result<String, &'static str>) -> (bool, Vec<u8>) {
    match res {
        Ok(json) => (
            false,
            if is_json {
                json.into_bytes()
            } else {
                crate::sysmetrics::to_xml(&json).into_bytes()
            },
        ),
        Err(msg) => {
            let err = error_json(msg);
            (
                true,
                if is_json {
                    err.into_bytes()
                } else {
                    crate::sysmetrics::to_xml(&err).into_bytes()
                },
            )
        }
    }
}

/// Executes `tlscipherinspectstart` JSON-RPC POST request.
pub fn rpc_start(is_json: bool, request: &[u8], limits: crate::json::Limits) -> (bool, Vec<u8>) {
    let Some(crate::json::Value::Array(params)) =
        crate::json::parse(request, limits).and_then(|v| v.get(b"params").cloned())
    else {
        return wrap_reply(is_json, Err("Invalid cipher inspector parameters."));
    };
    let str_at = |i: usize| -> String {
        match params.get(i) {
            Some(crate::json::Value::String(s)) => String::from_utf8_lossy(s).into_owned(),
            Some(crate::json::Value::Int(n)) => n.to_string(),
            _ => String::new(),
        }
    };
    let host = str_at(0);
    let port = match params.get(1) {
        Some(crate::json::Value::Int(n)) => u16::try_from(*n).unwrap_or(563),
        Some(crate::json::Value::String(s)) => {
            String::from_utf8_lossy(s).trim().parse::<u16>().unwrap_or(563)
        }
        _ => 563,
    };
    let ip_version = match str_at(2).trim().to_ascii_lowercase().as_str() {
        "ipv4" | "4" => 4,
        "ipv6" | "6" => 6,
        _ => 0,
    };
    let verification = match str_at(3).trim().to_ascii_lowercase().as_str() {
        "none" | "0" => 0,
        "minimal" | "1" => 1,
        _ => 2,
    };
    let username = str_at(4);
    let password = str_at(5);
    let address = str_at(6);
    let force_rebench = matches!(params.get(7), Some(crate::json::Value::Bool(true)));

    wrap_reply(
        is_json,
        service().start(InspectRequest {
            host,
            port,
            ip_version,
            verification,
            username,
            password,
            address,
            force_rebench,
        }),
    )
}

pub fn rpc_status(is_json: bool, request: &[u8], limits: crate::json::Limits) -> (bool, Vec<u8>) {
    let id = crate::json::parse(request, limits)
        .and_then(|v| match v.get(b"params") {
            Some(crate::json::Value::Array(arr)) => match arr.first() {
                Some(crate::json::Value::String(s)) => {
                    Some(String::from_utf8_lossy(s).into_owned())
                }
                _ => None,
            },
            _ => None,
        });
    wrap_reply(is_json, service().status(id.as_deref()))
}

pub fn rpc_cancel(is_json: bool, request: &[u8], limits: crate::json::Limits) -> (bool, Vec<u8>) {
    let id = crate::json::parse(request, limits)
        .and_then(|v| match v.get(b"params") {
            Some(crate::json::Value::Array(arr)) => match arr.first() {
                Some(crate::json::Value::String(s)) => {
                    Some(String::from_utf8_lossy(s).into_owned())
                }
                _ => None,
            },
            _ => None,
        })
        .unwrap_or_default();
    wrap_reply(is_json, service().cancel(&id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_pct_and_labels_are_well_formed() {
        assert!(!cpu_label().is_empty());
        assert!(!hw_accel_for("AES-128-GCM").is_empty());
        // 5.0 GB/s (5_000_000_000 B/s) for 1 Gbps (125_000_000 B/s) = 2.5%
        assert_eq!(est_cpu_at_1gbps_pct(Some(5_000_000_000.0)), Some(2.5));
        assert_eq!(est_cpu_at_1gbps_pct(None), None);
        assert_eq!(est_cpu_at_1gbps_pct(Some(0.0)), None);
    }

    #[test]
    fn report_json_escapes_untrusted_text_and_omits_credentials() {
        let r = InspectReport {
            id: "inspect-1".into(),
            state: "completed",
            message: "Done".into(),
            host: "news.example.com".into(),
            port: 563,
            cpu_label: "x86-64 (AES-NI + AVX2)".into(),
            endpoint_ip: "192.0.2.1".into(),
            cert_subject: "CN=<script>*.example.com".into(),
            cert_issuer: "DigiCert \"CA\"".into(),
            cert_valid_days: Some(200),
            sni_ok: true,
            recommended: "TLS_AES_128_GCM_SHA256".into(),
            completed_probes: 1,
            total_probes: 1,
            suites: vec![SuiteInspect {
                name: "TLS_AES_128_GCM_SHA256".into(),
                protocol: "TLS 1.3",
                algorithm: "AES-128-GCM".into(),
                hw_accel: "AES-NI",
                grade: "A+",
                local_bytes_per_sec: Some(5_000_000_000.0),
                est_cpu_pct: Some(2.5),
                supported: Some(true),
                handshake_ms: Some(28.4),
                key_exchange: "X25519".into(),
                message: "Supported".into(),
            }],
        };
        let j = r.json();
        assert!(j.contains("\\\"CA\\\""));
        assert!(j.contains("\"EstCpuAt1GbpsPct\":2.5"));
        assert!(j.contains("\"HandshakeMs\":28.4"));
        assert!(j.contains("\"KeyExchange\":\"X25519\""));
        assert!(!j.contains("password"));
    }

    #[test]
    fn rejects_invalid_inspect_requests() {
        let svc = InspectService::default();
        assert!(svc
            .start(InspectRequest {
                host: "".into(),
                port: 563,
                ip_version: 0,
                verification: 2,
                username: String::new(),
                password: String::new(),
                address: String::new(),
                force_rebench: false,
            })
            .is_err());
        assert!(svc
            .start(InspectRequest {
                host: "news.example.com".into(),
                port: 0,
                ip_version: 0,
                verification: 2,
                username: String::new(),
                password: String::new(),
                address: String::new(),
                force_rebench: false,
            })
            .is_err());
    }
}
