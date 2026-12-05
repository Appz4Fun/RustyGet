//! Usenet backbones: which servers read from the same article store.
//!
//! Subdomain, domain, and TLD rules live in `rust/data/backbones.yaml` (and
//! an optional `<config_dir>/backbones.yaml` or `RUSTYGET_BACKBONES_FILE`
//! override), layered ahead of `nntp_rs::backend::catalog` so resellers like
//! NewsgroupDirect and Frugal Usenet resolve deterministically by subdomain.
//! This module also provides runtime id interning, `rustyget.conf` persistence
//! (`ServerN.Backbone` / legacy `ServerN.Group`), and Settings RPC formatting.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub use nntp_rs::backend::catalog::{
    catalog, display_name, identify_from_greeting, normalize, Lookup, MatchKind,
};

const BUNDLED_RULES_YAML: &str = include_str!("../data/backbones.yaml");

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct RuleSet {
    exact_hosts: Vec<(String, String)>,
    subdomain_rules: Vec<(String, String)>,
    domain_defaults: Vec<(String, String)>,
    tld_defaults: Vec<(String, String)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RuleSection {
    None,
    ExactHosts,
    SubdomainRules,
    DomainDefaults,
    TldDefaults,
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn unquote_yaml(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"'))
            || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s[1..s.len() - 1].trim().to_owned()
    } else {
        s.to_owned()
    }
}

fn parse_rules_yaml(text: &str) -> RuleSet {
    let mut rules = RuleSet::default();
    let mut section = RuleSection::None;

    for raw_line in text.lines() {
        let line = strip_yaml_comment(raw_line).trim_end();
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "---" {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 0 {
            if let Some((head, tail)) = trimmed.split_once(':') {
                let tail = tail.trim();
                section = match head.trim() {
                    "exact_hosts" => RuleSection::ExactHosts,
                    "subdomain_rules" => RuleSection::SubdomainRules,
                    "domain_defaults" => RuleSection::DomainDefaults,
                    "tld_defaults" => RuleSection::TldDefaults,
                    _ => RuleSection::None,
                };
                if tail == "{}" {
                    section = RuleSection::None;
                }
            }
            continue;
        }
        if section == RuleSection::None {
            continue;
        }
        let Some((raw_k, raw_v)) = trimmed.split_once(':') else {
            continue;
        };
        let key = unquote_yaml(raw_k).trim_end_matches('.').to_ascii_lowercase();
        let val = display_name(&unquote_yaml(raw_v));
        if key.is_empty() || val.is_empty() {
            continue;
        }
        match section {
            RuleSection::ExactHosts => rules.exact_hosts.push((key, val)),
            RuleSection::SubdomainRules => rules.subdomain_rules.push((key, val)),
            RuleSection::DomainDefaults => rules.domain_defaults.push((key, val)),
            RuleSection::TldDefaults => {
                let tld = key.trim_start_matches('.').to_owned();
                if !tld.is_empty() {
                    rules.tld_defaults.push((tld, val));
                }
            }
            RuleSection::None => {}
        }
    }
    rules
}

fn bundled_rules() -> &'static RuleSet {
    static RULES: OnceLock<RuleSet> = OnceLock::new();
    RULES.get_or_init(|| parse_rules_yaml(BUNDLED_RULES_YAML))
}

#[derive(Default)]
struct OverrideCache {
    key: Option<(PathBuf, SystemTime, u64)>,
    rules: RuleSet,
}

fn override_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("RUSTYGET_BACKBONES_FILE").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(p));
    }
    let opts = crate::options::active_options()?;
    let cfg = opts.str_bytes(crate::options::OptStr::ConfigFile);
    if cfg.is_empty() {
        return None;
    }
    #[cfg(unix)]
    let cfg_path = {
        use std::os::unix::ffi::OsStrExt;
        Path::new(std::ffi::OsStr::from_bytes(cfg)).to_path_buf()
    };
    #[cfg(not(unix))]
    let cfg_path = PathBuf::from(String::from_utf8_lossy(cfg).as_ref());
    cfg_path.parent().map(|dir| dir.join("backbones.yaml"))
}

fn override_rules() -> Option<RuleSet> {
    static CACHE: OnceLock<Mutex<OverrideCache>> = OnceLock::new();
    let path = override_path()?;
    let meta = std::fs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > 1024 * 1024 {
        return None;
    }
    let stamp = (
        path.clone(),
        meta.modified().unwrap_or(UNIX_EPOCH),
        meta.len(),
    );
    let cache = CACHE.get_or_init(|| Mutex::new(OverrideCache::default()));
    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if guard.key.as_ref() == Some(&stamp) {
            return Some(guard.rules.clone());
        }
    }
    let text = std::fs::read_to_string(&path).ok()?;
    let parsed = parse_rules_yaml(&text);
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    guard.key = Some(stamp);
    guard.rules = parsed.clone();
    Some(parsed)
}

fn match_wildcard(host: &str, pattern: &str) -> bool {
    let Some((prefix, suffix)) = pattern.split_once('*') else {
        return host == pattern;
    };
    if suffix.contains('*') {
        return false;
    }
    if prefix.is_empty() && suffix.starts_with('.') {
        return host.len() > suffix.len() && host.ends_with(suffix);
    }
    host.len() >= prefix.len() + suffix.len()
        && host.starts_with(prefix)
        && host.ends_with(suffix)
}

fn match_domain(host: &str, domain: &str) -> bool {
    if host == domain {
        return true;
    }
    host.len() > domain.len() + 1
        && host.ends_with(domain)
        && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
}

fn match_ruleset(rules: &RuleSet, host: &str) -> Option<(String, String)> {
    if let Some((_, bb)) = rules.exact_hosts.iter().rev().find(|(h, _)| h == host) {
        return Some((bb.clone(), format!("exact host: {host} \u{2192} {bb}")));
    }
    if let Some((pat, bb)) = rules
        .subdomain_rules
        .iter()
        .filter(|(pat, _)| match_wildcard(host, pat))
        .max_by_key(|(pat, _)| pat.len())
    {
        return Some((bb.clone(), format!("subdomain rule: {pat} \u{2192} {bb}")));
    }
    if let Some((dom, bb)) = rules
        .domain_defaults
        .iter()
        .filter(|(dom, _)| match_domain(host, dom))
        .max_by_key(|(dom, _)| dom.len())
    {
        return Some((bb.clone(), format!("domain rule: {dom} \u{2192} {bb}")));
    }
    if let Some((tld, bb)) = rules
        .tld_defaults
        .iter()
        .filter(|(tld, _)| match_domain(host, tld) && host != tld)
        .max_by_key(|(tld, _)| tld.len())
    {
        return Some((bb.clone(), format!("TLD rule: .{tld} \u{2192} {bb}")));
    }
    None
}

/// Resolves `host` against user overrides, bundled subdomain/domain/TLD rules,
/// and `nntp_rs::backend::catalog`, returning `(Lookup, rule_description)`.
pub fn lookup_with_rule(host: &str) -> (Lookup, Option<String>) {
    let base = catalog().lookup(host);
    if base.kind == MatchKind::Skipped {
        return (base, None);
    }
    let norm = norm_host(host);
    if let Some((bb, rule)) = override_rules()
        .and_then(|r| match_ruleset(&r, &norm))
        .or_else(|| match_ruleset(bundled_rules(), &norm))
    {
        return (
            Lookup {
                kind: MatchKind::Confirmed,
                provider: base.provider,
                backbones: vec![bb],
            },
            Some(rule),
        );
    }
    match base.kind {
        MatchKind::Confirmed => {
            let rule = base
                .backbones
                .first()
                .map(|bb| format!("catalog host: {norm} \u{2192} {bb}"));
            (base, rule)
        }
        MatchKind::Suggested if base.backbones.len() == 1 => {
            let bb = base.backbones[0].clone();
            let rule = Some(format!("provider default: \u{2192} {bb}"));
            (
                Lookup {
                    kind: MatchKind::Confirmed,
                    provider: base.provider,
                    backbones: vec![bb],
                },
                rule,
            )
        }
        MatchKind::Suggested => (
            Lookup {
                kind: MatchKind::Unknown,
                provider: base.provider,
                backbones: Vec::new(),
            },
            None,
        ),
        _ => (base, None),
    }
}

/// Resolves `host` deterministically via RustyGet's subdomain/domain/TLD config.
pub fn lookup(host: &str) -> Lookup {
    lookup_with_rule(host).0
}

fn interned() -> &'static Mutex<Vec<String>> {
    static NAMES: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
    NAMES.get_or_init(|| Mutex::new(Vec::new()))
}

/// The id servers on backbone `name` share (1 and up), or 0 for an empty name
/// (an independent server). The same name always gets the same id while the
/// process runs.
pub fn intern(name: &str) -> i32 {
    let key = normalize(name);
    if key.is_empty() {
        return 0;
    }
    let Ok(mut names) = interned().lock() else {
        return 0;
    };
    if let Some(pos) = names.iter().position(|n| normalize(n) == key) {
        return pos as i32 + 1;
    }
    names.push(display_name(name));
    names.len() as i32
}

/// The name behind an id from [`intern`].
pub fn name_of(id: i32) -> Option<String> {
    if id <= 0 {
        return None;
    }
    interned().lock().ok()?.get(id as usize - 1).cloned()
}

/// The backbone of a server from its options: `Backbone` wins; without it (or
/// with it empty) an old `Group` above 0 is read as the custom backbone
/// "Group N", so servers that shared a group still count as copies of each
/// other. Settings drops `Group` when it saves, so an emptied Backbone stays empty.
pub fn server_backbone(backbone: Option<&[u8]>, group: Option<&[u8]>) -> String {
    let named = backbone
        .map(|b| display_name(&String::from_utf8_lossy(b)))
        .unwrap_or_default();
    if !named.is_empty() {
        return named;
    }
    let group = group.map_or(0, crate::feed::c_atoi_bytes);
    if group > 0 {
        format!("Group {group}")
    } else {
        String::new()
    }
}

/// What the daemon currently knows about a configured news server's backbone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveServerBackbone {
    pub id: i32,
    pub host: String,
    pub port: i32,
    pub backbone: String,
    pub persisted: bool,
}

fn intersect_candidates(sets: &[Vec<String>]) -> Vec<String> {
    let Some(first) = sets.first() else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for cand in first {
        let key = normalize(cand);
        if !key.is_empty()
            && !out.iter().any(|x| normalize(x) == key)
            && sets[1..].iter().all(|s| s.iter().any(|x| normalize(x) == key))
        {
            out.push(display_name(cand));
        }
    }
    out
}

const MAX_GREETING_CACHE: usize = 64;

fn greeting_cache() -> &'static Mutex<Vec<(String, String)>> {
    static CACHE: OnceLock<Mutex<Vec<(String, String)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(Vec::new()))
}

fn norm_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Remembers a backbone unambiguously identified from a server's NNTP greeting.
pub fn remember_greeting(host: &str, greeting: &str) -> Option<String> {
    let key = norm_host(host);
    if key.is_empty() || catalog().lookup(&key).kind == MatchKind::Skipped {
        return None;
    }
    let detected = identify_from_greeting(greeting);
    if let Ok(mut cache) = greeting_cache().lock() {
        cache.retain(|(h, _)| h != &key);
        if let Some(ref bb) = detected {
            if cache.len() >= MAX_GREETING_CACHE {
                cache.remove(0);
            }
            cache.push((key, bb.clone()));
        }
    }
    detected
}

/// Returns a backbone previously identified from `host`'s NNTP greeting, if any.
pub fn detected_for_host(host: &str) -> Option<String> {
    let key = norm_host(host);
    if key.is_empty() {
        return None;
    }
    greeting_cache()
        .lock()
        .ok()?
        .iter()
        .rev()
        .find(|(h, _)| h == &key)
        .map(|(_, b)| b.clone())
}

/// Finds the unique backbone common to a store's members using their greetings and host catalog.
pub fn common_store_backbone(hosts: &[&str], greetings: &[Option<&str>]) -> Option<String> {
    let mut sets: Vec<Vec<String>> = Vec::new();
    for (i, host) in hosts.iter().enumerate() {
        if let Some(bb) = greetings
            .get(i)
            .and_then(|g| *g)
            .and_then(identify_from_greeting)
        {
            sets.push(vec![bb]);
            continue;
        }
        let found = lookup(host);
        if !found.backbones.is_empty() {
            sets.push(found.backbones);
        }
    }
    let common = intersect_candidates(&sets);
    if common.len() == 1 {
        Some(common.into_iter().next().unwrap())
    } else {
        None
    }
}

fn json_str(out: &mut String, s: &str) {
    let mut escaped = Vec::new();
    crate::escape::json_encode(s.as_bytes(), &mut escaped);
    out.push('"');
    out.push_str(&String::from_utf8_lossy(&escaped));
    out.push('"');
}

/// `backbones(host)` RPC with optional live backend-identification state.
pub fn rpc_json_with_live(
    host: &str,
    identifying: bool,
    servers: &[LiveServerBackbone],
    detected_host: Option<&str>,
) -> String {
    let catalog = catalog();
    let mut out = String::from("{\"Backbones\":[");
    for (i, b) in catalog.backbones.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"Name\":");
        json_str(&mut out, &b.name);
        out.push_str(",\"Providers\":[");
        for (j, p) in b.providers.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            json_str(&mut out, p);
        }
        out.push_str("]}");
    }
    let _ = write!(out, "],\"Identifying\":{identifying},\"Servers\":[");
    let mut emitted_server = false;
    for srv in servers {
        if srv.backbone.trim().is_empty() {
            continue;
        }
        if emitted_server {
            out.push(',');
        }
        emitted_server = true;
        let _ = write!(out, "{{\"Id\":{},\"Host\":", srv.id);
        json_str(&mut out, &srv.host);
        let _ = write!(out, ",\"Port\":{},\"Backbone\":", srv.port);
        json_str(&mut out, &srv.backbone);
        let _ = write!(out, ",\"Persisted\":{}}}", srv.persisted);
    }
    out.push_str("],\"DetectedBackbone\":");
    match detected_host.map(str::trim).filter(|s| !s.is_empty()) {
        Some(bb) => json_str(&mut out, bb),
        None => out.push_str("null"),
    }
    let (found, rule) = lookup_with_rule(host);
    out.push_str(",\"Rule\":");
    match &rule {
        Some(r) => json_str(&mut out, r),
        None => out.push_str("null"),
    }
    out.push_str(",\"Host\":");
    json_str(&mut out, host.trim());
    let _ = write!(out, ",\"Match\":\"{}\",\"Provider\":", found.kind.as_str());
    match &found.provider {
        Some(p) => json_str(&mut out, p),
        None => out.push_str("null"),
    }
    out.push_str(",\"Matches\":[");
    for (i, b) in found.backbones.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        json_str(&mut out, b);
    }
    out.push_str("]}");
    out
}

/// `backbones(host)` RPC: the backbone names for the Settings dropdown and what
/// is known about `host` (empty for none).
#[cfg(test)]
pub fn rpc_json(host: &str) -> String {
    rpc_json_with_live(host, false, &[], None)
}

pub fn rpc_reply(is_json: bool, host: &[u8]) -> Vec<u8> {
    let host_str = String::from_utf8_lossy(host);
    let identifying = crate::nntprs_pool::identification_running();
    let servers = crate::nntprs_pool::live_server_backbones();
    let detected = detected_for_host(&host_str);
    let json = rpc_json_with_live(&host_str, identifying, &servers, detected.as_deref());
    if is_json {
        json.into_bytes()
    } else {
        crate::sysmetrics::to_xml(&json).into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_catalog_and_lookup_reexported_from_nntp_rs() {
        let c = catalog();
        assert_eq!(c.backbones.len(), 10);
        assert_eq!(c.backbones[0].name, "Omicron");
        let l = lookup("News.Eweka.NL.");
        assert_eq!(l.kind, MatchKind::Confirmed);
        assert_eq!(l.backbones, vec!["Eweka Internet Services"]);
        assert_eq!(l.provider.as_deref(), Some("Eweka"));
    }

    #[test]
    fn names_compare_loosely_and_intern_stably() {
        assert_eq!(normalize("  Its   Hosted "), "its hosted");
        assert_eq!(display_name("its hosted"), "Its Hosted");
        assert_eq!(display_name("  My  Own  "), "My Own");
        let a = intern("Uzo Reto");
        assert!(a > 0);
        assert_eq!(intern("uzo  reto"), a);
        assert_ne!(intern("Test Backbone X"), a);
        assert_eq!(intern("   "), 0);
        assert_eq!(name_of(a).as_deref(), Some("Uzo Reto"));
        assert_eq!(name_of(0), None);
    }

    #[test]
    fn legacy_group_becomes_a_custom_backbone() {
        assert_eq!(server_backbone(None, Some(b"3")), "Group 3");
        assert_eq!(server_backbone(None, Some(b"0")), "");
        assert_eq!(server_backbone(None, None), "");
        assert_eq!(server_backbone(Some(b"omicron"), Some(b"3")), "Omicron");
        assert_eq!(server_backbone(Some(b""), Some(b"3")), "Group 3");
        assert_eq!(server_backbone(Some(b"  "), None), "");
    }

    #[test]
    fn rpc_lists_backbones_and_the_host_match() {
        let j = rpc_json("news.eweka.nl");
        assert!(j.starts_with("{\"Backbones\":[{\"Name\":\"Omicron\",\"Providers\":[\"AnonyNews\""));
        assert!(j.contains(
            "\"Match\":\"confirmed\",\"Provider\":\"Eweka\",\"Matches\":[\"Eweka Internet Services\"]"
        ));
        let j = rpc_json("");
        assert!(j.ends_with("\"Host\":\"\",\"Match\":\"skipped\",\"Provider\":null,\"Matches\":[]}"));
    }

    #[test]
    fn rpc_with_live_emits_identifying_servers_and_detected_host() {
        let live = vec![LiveServerBackbone {
            id: 2,
            host: "viper.newsgroupdirect.com".into(),
            port: 563,
            backbone: "Uzo Reto".into(),
            persisted: true,
        }];
        let j = rpc_json_with_live("viper.newsgroupdirect.com", true, &live, Some("Uzo Reto"));
        assert!(j.contains("\"Identifying\":true"));
        assert!(j.contains("\"Servers\":[{\"Id\":2,\"Host\":\"viper.newsgroupdirect.com\",\"Port\":563,\"Backbone\":\"Uzo Reto\",\"Persisted\":true}]"));
        assert!(j.contains("\"DetectedBackbone\":\"Uzo Reto\""));
        assert!(j.contains("\"Match\":\"confirmed\""));
        assert!(j.contains("\"Matches\":[\"Uzo Reto\"]"));
        assert!(j.contains("\"Rule\":\"exact host: viper.newsgroupdirect.com"));
    }

    #[test]
    fn subdomain_and_domain_defaults_resolve_deterministically() {
        let cases = [
            ("viper.newsgroupdirect.com", "Uzo Reto"),
            ("ams.viper.newsgroupdirect.com", "Uzo Reto"),
            ("farm.newsgroupdirect.com", "Its Hosted"),
            ("giga.newsgroupdirect.com", "Giganews"),
            ("news.newsgroupdirect.com", "UsenetExpress"),
            ("random.newsgroupdirect.com", "UsenetExpress"),
            ("eunews.frugalusenet.com", "Abavia"),
            ("bonus.frugalusenet.com", "NetNews"),
            ("news.frugalusenet.com", "NetNews"),
            ("tweak.newshosting.com", "Base IP"),
            ("news-eu.newshosting.com", "Omicron"),
            ("viper.usenetnews.net", "Uzo Reto"),
            ("farm.usenetnews.net", "Its Hosted"),
            ("news.usenetnews.net", "UsenetExpress"),
            ("eu.usenetprime.com", "Abavia"),
            ("news.usenetprime.com", "UsenetExpress"),
        ];
        for (host, want) in cases {
            let l = lookup(host);
            assert_eq!(l.kind, MatchKind::Confirmed, "host {host} should confirm");
            assert_eq!(l.backbones, vec![want.to_string()], "host {host}");
        }
        // Unknown host never returns a multi-backbone suggested prompt
        let unk = lookup("unknown.example.invalid");
        assert_eq!(unk.kind, MatchKind::Unknown);
        assert!(unk.backbones.is_empty());
    }

    #[test]
    fn wildcard_tld_and_override_precedence_work() {
        let rules = parse_rules_yaml(
            r#"
exact_hosts:
  exact.example.net: Alpha
subdomain_rules:
  "*.eu.example.net": Beta
  "edge-*.eu.example.net": Gamma
domain_defaults:
  example.net: Delta
tld_defaults:
  nl: DutchBackbone
"#,
        );
        assert_eq!(
            match_ruleset(&rules, "exact.example.net").unwrap().0,
            "Alpha"
        );
        // edge-*.eu.example.net is longer than *.eu.example.net
        assert_eq!(
            match_ruleset(&rules, "edge-1.eu.example.net").unwrap().0,
            "Gamma"
        );
        assert_eq!(
            match_ruleset(&rules, "other.eu.example.net").unwrap().0,
            "Beta"
        );
        assert_eq!(
            match_ruleset(&rules, "other.example.net").unwrap().0,
            "Delta"
        );
        assert_eq!(
            match_ruleset(&rules, "news.custom.nl").unwrap().0,
            "DutchBackbone"
        );
        assert_eq!(match_ruleset(&rules, "nl"), None);
    }

    #[test]
    fn greeting_identifies_unambiguous_banners_and_skips_ambiguous() {
        assert_eq!(
            identify_from_greeting("200 News.GigaNews.Com").as_deref(),
            Some("Giganews")
        );
        assert_eq!(
            identify_from_greeting("200 news.vipernews.com NNRP Service Ready - support@vipernews.com").as_deref(),
            Some("Uzo Reto")
        );
        assert_eq!(
            identify_from_greeting("200 Welcome to XSNews.com").as_deref(),
            Some("Abavia")
        );
        assert_eq!(
            identify_from_greeting("200 Welcome at Usenet.Farm (fe1)").as_deref(),
            Some("Its Hosted")
        );
        assert_eq!(
            identify_from_greeting("200 Welcome to Eweka").as_deref(),
            Some("Eweka Internet Services")
        );
        assert_eq!(
            identify_from_greeting("200 Welcome to Eweka.").as_deref(),
            Some("Eweka Internet Services")
        );
        assert_eq!(
            identify_from_greeting("200 usnewswest.blocknews.net NNRP Service Ready - support@blocknews.net (posting ok)").as_deref(),
            Some("NetNews")
        );
        // Resellers of multiple backbones or generic banners stay None
        assert_eq!(
            identify_from_greeting("200 NNTP unlimited.newshosting.com Service Ready - support@newshosting.com"),
            None
        );
        assert_eq!(
            identify_from_greeting("200 news.frugalusenet.com NNRP Service Ready - support@frugalusenet.com (posting ok)"),
            None
        );
        assert_eq!(
            identify_from_greeting("200 Welcome at farm.NewsgroupDirect.com (fe4)"),
            None
        );
        assert_eq!(identify_from_greeting("200 Welcome (p03.dc1)"), None);
        assert_eq!(identify_from_greeting("200 Highwinds Media"), None);
        assert_eq!(identify_from_greeting("200 mock nntp ready"), None);
        // Conflicting signals reject rather than guess
        assert_eq!(
            identify_from_greeting("200 news.eweka.nl news.giganews.com"),
            None
        );
    }

    #[test]
    fn greeting_cache_and_common_store_intersection() {
        assert_eq!(
            remember_greeting("Viper.Example.Test.", "200 news.vipernews.com ready").as_deref(),
            Some("Uzo Reto")
        );
        assert_eq!(detected_for_host("viper.example.test").as_deref(), Some("Uzo Reto"));
        // Re-probing with an ambiguous greeting clears any stale entry
        assert_eq!(remember_greeting("viper.example.test", "200 Welcome"), None);
        assert_eq!(detected_for_host("viper.example.test"), None);
        // Skipped hosts are never cached
        assert_eq!(remember_greeting("127.0.0.1", "200 Welcome to Eweka"), None);
        assert_eq!(detected_for_host("127.0.0.1"), None);

        // NGD reseller + TheCubeNet intersect uniquely at UsenetExpress
        assert_eq!(
            common_store_backbone(
                &["news.newsgroupdirect.com", "news.thecubenet.com"],
                &[Some("200 Welcome (p03.dc1)"), Some("200 Welcome (cn06.iad1)")]
            )
            .as_deref(),
            Some("UsenetExpress")
        );
        // Disjoint store (e.g. Newshosting + Eweka) yields None
        assert_eq!(
            common_store_backbone(
                &["news.newshosting.com", "news.eweka.nl"],
                &[None, None]
            ),
            None
        );
    }
}
