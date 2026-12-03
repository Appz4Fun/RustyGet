//! Usenet backbones: which servers read from the same article store.
//!
//! Static catalog lookups, greeting-banner identification, and name
//! normalization live in `nntp_rs::backend::catalog`. This module adds
//! RustyGet-specific runtime id interning, `rustyget.conf` persistence
//! (`ServerN.Backbone` / legacy `ServerN.Group`), and Settings RPC formatting.

use std::fmt::Write as _;
use std::sync::{Mutex, OnceLock};

pub use nntp_rs::backend::catalog::{
    catalog, display_name, identify_from_greeting, lookup, normalize, parse, resolve_backbone,
    Backbone, Catalog, Lookup, MatchKind,
};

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

fn json_str(out: &mut String, s: &str) {
    let mut escaped = Vec::new();
    crate::escape::json_encode(s.as_bytes(), &mut escaped);
    out.push('"');
    out.push_str(&String::from_utf8_lossy(&escaped));
    out.push('"');
}

/// `backbones(host)` RPC: the backbone names for the Settings dropdown and what
/// is known about `host` (empty for none).
pub fn rpc_json(host: &str) -> String {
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
    let found = catalog.lookup(host);
    out.push_str("],\"Host\":");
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

pub fn rpc_reply(is_json: bool, host: &[u8]) -> Vec<u8> {
    let json = rpc_json(&String::from_utf8_lossy(host));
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
}
