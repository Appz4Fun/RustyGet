//! Usenet backbones: which servers read from the same article store.
//!
//! The bundled list (`data/backbones.yaml`, from usenet.rexum.space) maps each
//! backbone to the providers that sell access to it, each provider to its
//! website domain, and a few confirmed NNTP host names to their backbone.
//!
//! `ServerN.Backbone` names the backbone of a server. Servers with the same
//! name are copies of each other: an article one of them answers `430` for is
//! not asked of the others (see `nntp::BackboneMiss`). The name is interned to
//! the server's `group` id, which the server pool, the article downloader and
//! the duplicate health checks already use; ids stay stable for the life of
//! the process, so a reload never points an in-flight article at another
//! backbone.

use std::fmt::Write as _;
use std::sync::{Mutex, OnceLock};

use yaml_rust2::{Yaml, YamlLoader};

const DATA: &str = include_str!("../data/backbones.yaml");

/// One backbone and the providers that sell access to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backbone {
    pub name: String,
    pub providers: Vec<String>,
}

/// The parsed bundled list.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Catalog {
    pub backbones: Vec<Backbone>,
    /// provider -> website domain (lowercase)
    pub domains: Vec<(String, String)>,
    /// confirmed NNTP host (lowercase) -> backbone
    pub hosts: Vec<(String, String)>,
}

/// How a host name relates to the bundled list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchKind {
    /// The host is a confirmed NNTP host: its backbone can be filled in.
    Confirmed,
    /// The host is under a provider's website domain: its backbones are a
    /// suggestion the user confirms.
    Suggested,
    /// Nothing known about the host.
    Unknown,
    /// An IP address, `localhost` or a name without a dot (a local proxy, for
    /// example): nothing to look up.
    Skipped,
}

impl MatchKind {
    pub fn as_str(self) -> &'static str {
        match self {
            MatchKind::Confirmed => "confirmed",
            MatchKind::Suggested => "suggested",
            MatchKind::Unknown => "unknown",
            MatchKind::Skipped => "skipped",
        }
    }
}

/// The result of [`lookup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lookup {
    pub kind: MatchKind,
    pub provider: Option<String>,
    /// Backbones the host may read from, in list order. One for a confirmed
    /// host; one or more for a suggestion.
    pub backbones: Vec<String>,
}

fn yaml_str(y: &Yaml) -> Option<String> {
    match y {
        Yaml::String(s) => Some(s.trim().to_owned()),
        Yaml::Integer(i) => Some(i.to_string()),
        Yaml::Real(r) => Some(r.clone()),
        _ => None,
    }
    .filter(|s| !s.is_empty())
}

fn str_map(y: &Yaml, lower_key: bool, lower_value: bool) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    match y {
        Yaml::Hash(h) => {
            for (k, v) in h {
                let (Some(k), Some(v)) = (yaml_str(k), yaml_str(v)) else {
                    return Err(format!("bad entry {k:?}: {v:?}"));
                };
                out.push((
                    if lower_key { k.to_ascii_lowercase() } else { k },
                    if lower_value { v.to_ascii_lowercase() } else { v },
                ));
            }
        }
        Yaml::Null | Yaml::BadValue => {}
        _ => return Err("expected a map".into()),
    }
    Ok(out)
}

/// Parses the backbone list format (see `data/backbones.yaml`).
pub fn parse(text: &str) -> Result<Catalog, String> {
    let docs = YamlLoader::load_from_str(text).map_err(|e| e.to_string())?;
    let Some(doc) = docs.first() else {
        return Ok(Catalog::default());
    };
    let mut catalog = Catalog::default();
    match &doc["backbones"] {
        Yaml::Array(items) => {
            for item in items {
                let Yaml::Hash(h) = item else {
                    return Err("each backbone must be `- Name: [providers]`".into());
                };
                for (k, v) in h {
                    let name = yaml_str(k).ok_or("backbone without a name")?;
                    let providers = match v {
                        Yaml::Array(list) => list.iter().filter_map(yaml_str).collect(),
                        Yaml::Null => Vec::new(),
                        _ => return Err(format!("providers of {name} must be a list")),
                    };
                    catalog.backbones.push(Backbone { name, providers });
                }
            }
        }
        Yaml::BadValue | Yaml::Null => {}
        _ => return Err("`backbones` must be a list".into()),
    }
    catalog.domains = str_map(&doc["domains"], false, true)?;
    catalog.hosts = str_map(&doc["hosts"], true, false)?;
    Ok(catalog)
}

/// The bundled list. A broken file is a build mistake; the unit tests parse it.
pub fn catalog() -> &'static Catalog {
    static CATALOG: OnceLock<Catalog> = OnceLock::new();
    CATALOG.get_or_init(|| parse(DATA).unwrap_or_default())
}

/// The form two backbone names are compared in: trimmed, inner spaces
/// collapsed, case ignored.
pub fn normalize(name: &str) -> String {
    name.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// A name as it is stored: trimmed with spaces collapsed, and spelled as in the
/// bundled list when it names a known backbone.
pub fn display_name(name: &str) -> String {
    let key = normalize(name);
    if key.is_empty() {
        return String::new();
    }
    catalog()
        .backbones
        .iter()
        .find(|b| normalize(&b.name) == key)
        .map(|b| b.name.clone())
        .unwrap_or_else(|| name.split_whitespace().collect::<Vec<_>>().join(" "))
}

fn is_ip_literal(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.parse::<std::net::IpAddr>().is_ok()
}

impl Catalog {
    fn backbones_of(&self, provider: &str) -> Vec<String> {
        let key = normalize(provider);
        self.backbones
            .iter()
            .filter(|b| b.providers.iter().any(|p| normalize(p) == key))
            .map(|b| b.name.clone())
            .collect()
    }

    /// What is known about a news server host name.
    pub fn lookup(&self, host: &str) -> Lookup {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let none = |kind| Lookup {
            kind,
            provider: None,
            backbones: Vec::new(),
        };
        if host.is_empty() || is_ip_literal(&host) || !host.contains('.') || host == "localhost" {
            return none(MatchKind::Skipped);
        }
        if let Some((_, backbone)) = self.hosts.iter().find(|(h, _)| *h == host) {
            let provider = self
                .domains
                .iter()
                .find(|(_, d)| host == *d || host.ends_with(&format!(".{d}")))
                .map(|(p, _)| p.clone());
            return Lookup {
                kind: MatchKind::Confirmed,
                provider,
                backbones: vec![display_name(backbone)],
            };
        }
        // the longest matching domain wins (news.usenet.farm is Usenet.Farm, not a "farm" provider)
        let best = self
            .domains
            .iter()
            .filter(|(_, d)| host == *d || host.ends_with(&format!(".{d}")))
            .max_by_key(|(_, d)| d.len());
        match best {
            Some((provider, _)) => {
                let backbones = self.backbones_of(provider);
                if backbones.is_empty() {
                    return none(MatchKind::Unknown);
                }
                Lookup {
                    kind: MatchKind::Suggested,
                    provider: Some(provider.clone()),
                    backbones,
                }
            }
            None => none(MatchKind::Unknown),
        }
    }
}

/// [`Catalog::lookup`] on the bundled list.
pub fn lookup(host: &str) -> Lookup {
    catalog().lookup(host)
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
    let named = backbone.map(|b| display_name(&String::from_utf8_lossy(b))).unwrap_or_default();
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

fn compact_key(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn trim_greeting_token(tok: &str) -> &str {
    tok.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | '<' | '>' | ',' | ';' | ':' | '"' | '\'' | '!'))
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

impl Catalog {
    fn word_backbones(&self, token: &str) -> Vec<String> {
        let compact = compact_key(token);
        if compact.len() < 4 {
            return Vec::new();
        }
        let mut out: Vec<String> = Vec::new();
        for b in &self.backbones {
            if compact_key(&b.name) == compact && !out.iter().any(|x| normalize(x) == normalize(&b.name)) {
                out.push(b.name.clone());
            }
        }
        if !out.is_empty() {
            return out;
        }
        let mut matched_providers = Vec::new();
        for (p, _) in &self.domains {
            if compact_key(p) == compact {
                matched_providers.push(p.as_str());
            }
        }
        if matched_providers.len() == 1 {
            return self.backbones_of(matched_providers[0]);
        }
        Vec::new()
    }
}

/// Extracts an unambiguous backbone name from an NNTP server greeting banner.
pub fn identify_from_greeting(greeting: &str) -> Option<String> {
    let mut rest = greeting.trim();
    if rest.len() >= 3 && rest.as_bytes()[..3].iter().all(u8::is_ascii_digit) {
        let after = &rest[3..];
        if after.is_empty() || after.starts_with(char::is_whitespace) {
            rest = after.trim_start();
        }
    }
    if rest.is_empty() {
        return None;
    }

    let catalog = catalog();
    let mut sets: Vec<Vec<String>> = Vec::new();
    let mut push_host_or_domain = |candidate: &str| {
        let cleaned = trim_greeting_token(candidate).trim_end_matches('.');
        if cleaned.is_empty() {
            return;
        }
        if cleaned.contains('.') {
            let found = catalog.lookup(cleaned);
            if !found.backbones.is_empty() {
                sets.push(found.backbones);
            }
        } else {
            let found = catalog.word_backbones(cleaned);
            if !found.is_empty() {
                sets.push(found);
            }
        }
    };

    for raw_tok in rest.split_whitespace() {
        let tok = trim_greeting_token(raw_tok);
        if tok.is_empty() {
            continue;
        }
        if let Some((_, domain)) = tok.rsplit_once('@') {
            push_host_or_domain(domain);
        } else {
            push_host_or_domain(tok);
        }
    }

    let common = intersect_candidates(&sets);
    if common.len() == 1 {
        Some(common.into_iter().next().unwrap())
    } else {
        None
    }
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
    let catalog = catalog();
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
        let found = catalog.lookup(host);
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
    let found = catalog.lookup(host);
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
    fn bundled_list_parses_and_is_consistent() {
        let c = parse(DATA).expect("data/backbones.yaml parses");
        assert_eq!(c.backbones.len(), 10);
        assert_eq!(c.backbones[0].name, "Omicron");
        assert!(c.backbones[0].providers.contains(&"iLoad USENET".to_string()));
        // every provider has a domain, and every domain names a known provider
        for b in &c.backbones {
            for p in &b.providers {
                assert!(
                    c.domains.iter().any(|(dp, _)| normalize(dp) == normalize(p)),
                    "no domain for provider {p}"
                );
            }
        }
        for (p, d) in &c.domains {
            assert!(!c.backbones_of(p).is_empty(), "domain {d} for unknown provider {p}");
            assert_eq!(
                c.domains.iter().filter(|(_, d2)| d2 == d).count(),
                1,
                "domain {d} listed twice"
            );
        }
        // every confirmed host names a known backbone
        for (h, b) in &c.hosts {
            assert!(
                c.backbones.iter().any(|x| normalize(&x.name) == normalize(b)),
                "host {h} names unknown backbone {b}"
            );
        }
    }

    #[test]
    fn lookup_confirmed_suggested_unknown_skipped() {
        let c = parse(DATA).unwrap();
        let l = c.lookup("News.Eweka.NL.");
        assert_eq!(l.kind, MatchKind::Confirmed);
        assert_eq!(l.backbones, vec!["Eweka Internet Services"]);
        assert_eq!(l.provider.as_deref(), Some("Eweka"));

        // a single-backbone provider's domain is still only a suggestion
        let l = c.lookup("eu.xlned.com");
        assert_eq!(l.kind, MatchKind::Suggested);
        assert_eq!(l.backbones, vec!["Omicron"]);

        // a reseller of several backbones: all of them, in list order
        let l = c.lookup("news.newsgroupdirect.com");
        assert_eq!(l.kind, MatchKind::Suggested);
        assert_eq!(l.provider.as_deref(), Some("NewsgroupDirect"));
        assert_eq!(
            l.backbones,
            vec!["UsenetExpress", "Giganews", "Its Hosted", "Uzo Reto"]
        );

        // suffix match on a dot boundary only
        assert_eq!(c.lookup("notxlned.com").kind, MatchKind::Unknown);
        assert_eq!(c.lookup("news.usenet.farm").provider.as_deref(), Some("Usenet.Farm"));
        assert_eq!(c.lookup("news.example.org").kind, MatchKind::Unknown);

        for skipped in ["127.0.0.1", "::1", "[2001:db8::1]", "localhost", "proxy", ""] {
            assert_eq!(c.lookup(skipped).kind, MatchKind::Skipped, "{skipped}");
        }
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
        assert!(j.contains("\"Match\":\"confirmed\",\"Provider\":\"Eweka\",\"Matches\":[\"Eweka Internet Services\"]"));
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
        assert!(j.contains("\"Match\":\"suggested\""));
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
