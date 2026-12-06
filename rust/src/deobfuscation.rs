//! Deobfuscation: the file name in a usenet subject (Deobfuscate) and
//! whether a file name looks like an obfuscated hash (IsExcessivelyObfuscated).
//! It matches the C++ code: character classes are the C library's (current
//! locale) and the regular expressions, written out by hand, the ASCII ones
//! std::regex used (classic locale).

use crate::filetypes::{
    file_extension, is_parity_ext, is_rar_ext, is_rar_volume_ext, is_seven_zip_ext,
};

fn alpha(b: u8) -> bool {
    b.is_ascii_alphabetic()
}
fn alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}
fn digit(b: u8) -> bool {
    b.is_ascii_digit()
}
fn upper(b: u8) -> bool {
    b.is_ascii_uppercase()
}
fn lower(b: u8) -> bool {
    b.is_ascii_lowercase()
}

const MAX_TITLE_LEN: usize = 32;
const MAX_PLAUSIBLE_EXT_LEN: usize = 4;
const MIN_DEOBFUSCATE_SIZE: usize = 3;
const MIN_MIXED_ALNUM_HASH_LEN: usize = 10;
const MIN_ALNUM_HASH_LEN: usize = 12;
const MIN_CAPS_HASH_LEN: usize = 8;
const MIN_VOWELLESS_HASH_LEN: usize = 8;
const MIN_LOW_VOWEL_HASH_LEN: usize = 24;
const MIN_VOWEL_RATIO_DIVISOR: usize = 5;
const MAX_MOVIE_TITLE_LEN: usize = 15;
const MIN_NUMERIC_HASH_LEN: usize = 16;
const MIN_INTERIOR_CAPS_COUNT: usize = 2;
const MIN_CASE_TRANSITIONS_FOR_HASH: usize = 3;
const MIN_ALNUM_ALTERNATIONS_FOR_HASH: usize = 6;

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from > hay.len() {
        return None;
    }
    if needle.is_empty() {
        return Some(from);
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|k| from + k)
}

fn rfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.len() > hay.len() {
        return None;
    }
    (0..=hay.len() - needle.len())
        .rev()
        .find(|&k| &hay[k..k + needle.len()] == needle)
}

fn strip_one_extension(s: &[u8]) -> &[u8] {
    let Some(dot) = s.iter().rposition(|&b| b == b'.') else {
        return s;
    };
    let ext = &s[dot + 1..];
    if ext.is_empty() || ext.len() > MAX_PLAUSIBLE_EXT_LEN || !ext.iter().any(|&c| alpha(c)) {
        return s;
    }
    &s[..dot]
}

/// The extension as written, and the real one before a numeric volume
/// extension (".001" of "x.rar.001").
fn extension_info(s: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let raw = file_extension(s).to_vec();
    if raw.is_empty() {
        return (raw, Vec::new());
    }
    let mut real = raw.clone();
    if raw.len() > 1 && raw[0] == b'.' && raw[1..].iter().all(|&c| digit(c)) {
        real = file_extension(&s[..s.len() - raw.len()]).to_vec();
    }
    (raw, real)
}

fn is_vowel(c: u8) -> bool {
    b"aeiouyAEIOUY".contains(&c)
}

fn count_vowels(s: &[u8]) -> usize {
    s.iter().filter(|&&c| is_vowel(c)).count()
}

fn looks_like_camel_case_title(tok: &[u8]) -> bool {
    if tok.is_empty() {
        return false;
    }
    // all-uppercase strings are for the all-caps heuristics, not CamelCase
    if tok.iter().all(|&c| upper(c)) {
        return false;
    }
    const CONNECTORS: [&[u8]; 7] = [b"On", b"In", b"To", b"Of", b"At", b"By", b"No"];
    const ROMAN: [&[u8]; 24] = [
        b"XXX", b"XXIII", b"XXII", b"XXI", b"XX", b"XIX", b"XVIII", b"XVII", b"XVI", b"XV", b"XIV",
        b"XIII", b"XII", b"XI", b"X", b"IX", b"VIII", b"VII", b"VI", b"V", b"IV", b"III", b"II",
        b"I",
    ];
    const MAX_PRODUCT_PREFIX_LEN: usize = 3;
    const MIN_ACRONYM_SUFFIX_LEN: usize = 2;
    const MAX_ACRONYM_SUFFIX_LEN: usize = 3;
    let is_year = |s: &[u8]| s.len() == 4 && (s.starts_with(b"19") || s.starts_with(b"20"));
    let match_word = |p: usize| -> Option<usize> {
        if p >= tok.len() || !upper(tok[p]) {
            return None;
        }
        for conn in CONNECTORS {
            if tok[p..].starts_with(conn) {
                // followed by lowercase: part of a longer word ("Into", "Only")
                if p + 2 < tok.len() && lower(tok[p + 2]) {
                    break;
                }
                return Some(p + 2);
            }
        }
        let mut end = p + 1;
        while end < tok.len() && lower(tok[end]) {
            end += 1;
        }
        (end - p >= 3).then_some(end)
    };
    // a title word, or a 2-3 letter acronym ("OS", "HD", "TV")
    let match_segment = |p: usize| -> Option<usize> {
        if let Some(end) = match_word(p) {
            return Some(end);
        }
        if p + 1 < tok.len() && upper(tok[p]) && upper(tok[p + 1]) {
            let mut end = p + 2;
            if end < tok.len() && upper(tok[end]) {
                // a lowercase 4th letter: the 3rd belongs to the next word ("macOSVentura")
                if end + 1 < tok.len() && lower(tok[end + 1]) {
                    return Some(end);
                }
                end += 1;
            }
            if end == tok.len() || digit(tok[end]) || upper(tok[end]) {
                return Some(end);
            }
        }
        None
    };
    let mut pos = 0;
    if tok.starts_with(b"1080p") || tok.starts_with(b"2160p") {
        pos = 5;
    } else if tok.starts_with(b"720p") || tok.starts_with(b"480p") {
        pos = 4;
    } else if lower(tok[0]) {
        // short lowerCamelCase product prefixes ("i" of "iPhone", "e" of "eBay", "mac" of "macOS")
        let prefix = tok.iter().take_while(|&&c| lower(c)).count();
        if (1..=MAX_PRODUCT_PREFIX_LEN).contains(&prefix)
            && (prefix == 1 || count_vowels(&tok[..prefix]) > 0)
        {
            pos = prefix;
        }
    }
    // the title starts with a capitalized word, preposition or acronym
    let Some(mut pos) = match_segment(pos) else {
        return false;
    };
    while pos < tok.len() {
        let mut next = pos;
        while next < tok.len() && digit(tok[next]) {
            next += 1;
        }
        let count = next - pos;
        // only 1-2 digits or a 4-digit release year between words
        if count > 0 && !is_year(&tok[pos..next]) && count > 2 {
            break;
        }
        match match_segment(next) {
            Some(end) => pos = end,
            None => break,
        }
    }
    if pos == tok.len() {
        return true;
    }
    // optional suffix: 1-3 digits, a 4-digit year, a Roman numeral or a 2-3 letter acronym
    let tail = &tok[pos..];
    if tail.iter().all(|&c| digit(c)) && ((1..=3).contains(&tail.len()) || is_year(tail)) {
        return true;
    }
    if ROMAN.contains(&tail) {
        return true;
    }
    (MIN_ACRONYM_SUFFIX_LEN..=MAX_ACRONYM_SUFFIX_LEN).contains(&tail.len())
        && tail.iter().all(|&c| upper(c))
}

fn looks_like_hash_blob(tok: &[u8]) -> bool {
    if tok.is_empty() {
        return true;
    }
    if looks_like_camel_case_title(tok) {
        return false;
    }
    let (mut alphas, mut digits, mut uppers, mut lowers) = (0, 0, 0, 0);
    for &c in tok {
        if alpha(c) {
            alphas += 1;
            if upper(c) {
                uppers += 1;
            } else {
                lowers += 1;
            }
        }
        if digit(c) {
            digits += 1;
        }
    }
    let n = tok.len();
    let alnum_only = alphas > 0 && digits > 0 && alphas + digits == n;
    // 1. an alphanumeric token: 8+ characters starting lowercase-then-uppercase
    //    with 2+ capitals, 10+ mixed-case, or 12+ single-case
    if alnum_only {
        if n >= MIN_CAPS_HASH_LEN
            && lower(tok[0])
            && upper(tok[1])
            && uppers >= MIN_INTERIOR_CAPS_COUNT
        {
            return true;
        }
        let min_len = if lowers > 0 && uppers > 0 {
            MIN_MIXED_ALNUM_HASH_LEN
        } else {
            MIN_ALNUM_HASH_LEN
        };
        if n >= min_len {
            return true;
        }
    }
    // 2. 10+ alphanumeric characters alternating often between letters and digits
    //    (a4f9c2e1b8; hevc10bit, x264Hi10P, S01E01E02 have <= 5 transitions)
    if n >= MIN_MIXED_ALNUM_HASH_LEN && alnum_only {
        let transitions = tok
            .windows(2)
            .filter(|w| digit(w[0]) != digit(w[1]))
            .count();
        if transitions >= MIN_ALNUM_ALTERNATIONS_FOR_HASH {
            return true;
        }
    }
    // 3. 16+ digits
    if digits >= MIN_NUMERIC_HASH_LEN && digits == n {
        return true;
    }
    // 4. short all-caps titles with plausible vowels
    if n <= MAX_MOVIE_TITLE_LEN
        && alphas > 0
        && digits == 0
        && uppers == alphas
        && (n <= 3 || count_vowels(tok) * 5 >= n)
    {
        return false;
    }
    // 5. interior caps (MQHeRbSCIoPs, xKRTvErc, aBcDeFgH) or an all-caps consonant string
    let allowed = MIN_INTERIOR_CAPS_COUNT + upper(tok[0]) as usize;
    if n >= MIN_CAPS_HASH_LEN && digits == 0 && uppers >= allowed {
        if uppers == alphas {
            if count_vowels(tok) == 0 {
                return true;
            }
        } else {
            let transitions = tok
                .windows(2)
                .filter(|w| upper(w[0]) != upper(w[1]))
                .count();
            if transitions >= MIN_CASE_TRANSITIONS_FOR_HASH {
                return true;
            }
        }
    }
    // 6. 8+ letters without a vowel (bcdfghjklmnpq, BCDFGHJKLMNP)
    if n >= MIN_VOWELLESS_HASH_LEN && alphas == n && count_vowels(tok) == 0 {
        return true;
    }
    // 7. long single-case alphabetic runs with < 20% vowels
    n >= MIN_LOW_VOWEL_HASH_LEN
        && alphas == n
        && (lowers == alphas || uppers == alphas)
        && count_vowels(tok) * MIN_VOWEL_RATIO_DIVISOR < n
}

fn all(s: &[u8], f: impl Fn(u8) -> bool) -> bool {
    s.iter().all(|&c| f(c))
}

/// HASHED_RELEASES_REGEXES (ECMAScript, classic locale: ASCII classes and
/// case folding), searched in the stem.
fn hashed_release(s: &[u8]) -> bool {
    let n = s.len();
    let az09 = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    let ci = |a: &[u8], lit: &[u8]| a.eq_ignore_ascii_case(lit);
    (n >= 24 && all(&s[..24], |c| c.is_ascii_alphanumeric()))
        || ((16..=256).contains(&n) && all(s, az09))
        || (n >= 16 && all(s, |c| c.is_ascii_digit()))
        || ci(s, b"abc")
        || (n >= 7 && ci(&s[..3], b"abc") && b"-_. ".contains(&s[3]) && ci(&s[4..7], b"xyz"))
        || s == b"123"
        || ci(s, b"b00bs")
        || backup_release(s)
        || (n == 9
            && all(&s[..6], |c| c.is_ascii_digit())
            && s[6] == b'_'
            && all(&s[7..], |c| c.is_ascii_digit()))
        || (n == 14
            && all(&s[..11], |c| c.is_ascii_uppercase())
            && all(&s[11..], |c| c.is_ascii_digit()))
        || (n == 15
            && all(&s[..12], |c| c.is_ascii_lowercase())
            && all(&s[12..], |c| c.is_ascii_digit()))
}

/// ^Backup_[0-9]{5,256}S[0-9]{2}-[0-9]{2}$
fn backup_release(s: &[u8]) -> bool {
    let Some(rest) = s.strip_prefix(b"Backup_") else {
        return false;
    };
    let digits = rest.iter().take_while(|c| c.is_ascii_digit()).count();
    // the digits run then "S##-##": backtracking can't change where S is
    (5..=256).contains(&digits)
        && rest.len() == digits + 6
        && rest[digits] == b'S'
        && all(&rest[digits + 1..digits + 3], |c| c.is_ascii_digit())
        && rest[digits + 3] == b'-'
        && all(&rest[digits + 4..], |c| c.is_ascii_digit())
}

/// EXCLUDED_MULTIPART_REGEX: (part\d+\.(rar|par2)$)|(vol\d+\+\d+\.par2$),
/// case-insensitive, searched anywhere (so: a suffix).
fn excluded_multipart(s: &[u8]) -> bool {
    let lower: Vec<u8> = s.to_ascii_lowercase();
    let ends_digits_after = |head: &[u8], prefix: &[u8]| -> bool {
        let d = head.iter().rev().take_while(|c| c.is_ascii_digit()).count();
        d > 0 && head[..head.len() - d].ends_with(prefix)
    };
    for ext in [&b".rar"[..], b".par2"] {
        if let Some(head) = lower.strip_suffix(ext) {
            if ends_digits_after(head, b"part") {
                return true;
            }
        }
    }
    if let Some(head) = lower.strip_suffix(b".par2") {
        let d2 = head.iter().rev().take_while(|c| c.is_ascii_digit()).count();
        if d2 > 0 {
            let head = &head[..head.len() - d2];
            if let Some(head) = head.strip_suffix(b"+") {
                if ends_digits_after(head, b"vol") {
                    return true;
                }
            }
        }
    }
    false
}

/// Stylized release-group tags at the end of a multi-token release name
/// (such as `-FraMeSToR`, `-DePraveD`, `-LaB0RaToRY`) mix case intentionally
/// without being random hashes. Keep 8+ char pure hex strings, high digit
/// alternation, and vowel-poor blobs rejected.
fn is_stylized_group_token(tok: &[u8]) -> bool {
    const MIN_GROUP_LEN: usize = 2;
    const MAX_GROUP_LEN: usize = 12;
    const MIN_HEX_REJECT_LEN: usize = 8;
    const MAX_DIGIT_TRANSITIONS: usize = 2;
    if !(MIN_GROUP_LEN..=MAX_GROUP_LEN).contains(&tok.len()) || !tok.iter().all(|&c| alnum(c)) {
        return false;
    }
    if tok.len() >= MIN_HEX_REJECT_LEN && tok.iter().all(|&c| c.is_ascii_hexdigit()) {
        return false;
    }
    let digit_transitions = tok
        .windows(2)
        .filter(|w| digit(w[0]) != digit(w[1]))
        .count();
    digit_transitions <= MAX_DIGIT_TRANSITIONS
        && count_vowels(tok) * MIN_VOWEL_RATIO_DIVISOR >= tok.len()
}

/// Deobfuscation::IsExcessivelyObfuscated.
pub fn is_excessively_obfuscated(s: &[u8]) -> bool {
    if s.is_empty() {
        return false;
    }
    let (raw, real) = extension_info(s);
    if !real.is_empty() {
        let mut before = &s[..s.len() - raw.len()];
        if let Some(&last) = before.last() {
            if matches!(last, b'.' | b'_' | b'-' | b' ') {
                before = &before[..before.len() - 1];
            }
        }
        let (mut max_run, mut run) = (0, 0);
        for &c in before {
            run = if alnum(c) { run + 1 } else { 0 };
            max_run = max_run.max(run);
        }
        // single-part archives and parity files stay as they are
        if (16..=256).contains(&max_run)
            && (is_seven_zip_ext(&real)
                || is_rar_ext(&real)
                || is_rar_volume_ext(&real)
                || is_parity_ext(&real))
        {
            return false;
        }
    }
    // multipart archives (part01.rar, vol01+02.par2)
    if excluded_multipart(s) {
        return false;
    }
    let stem = strip_one_extension(s);
    if hashed_release(stem) {
        return true;
    }
    let mixed = |t: &[u8]| {
        let uppers = t.iter().filter(|&&c| upper(c)).count();
        let lowers = t.iter().filter(|&&c| lower(c)).count();
        // a Capitalized word ("Show", "Movie") is not a hash fragment
        uppers > 0 && lowers > 0 && !(uppers == 1 && upper(t[0]))
    };
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < stem.len() {
        if b"._- []()".contains(&stem[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < stem.len() && !b"._- []()".contains(&stem[i]) {
            i += 1;
        }
        tokens.push((start, &stem[start..i]));
    }
    let mut prev: &[u8] = &[];
    for (idx, &(start, tok)) in tokens.iter().enumerate() {
        if idx >= 2
            && idx + 2 >= tokens.len()
            && start > 0
            && stem[start - 1] == b'-'
            && is_stylized_group_token(tok)
        {
            prev = &[];
            continue;
        }
        if looks_like_hash_blob(tok) {
            return true;
        }
        if !prev.is_empty()
            && stem.len() <= MAX_TITLE_LEN
            && mixed(prev)
            && mixed(tok)
            && looks_like_hash_blob(&[prev, tok].concat())
        {
            return true;
        }
        prev = tok;
    }
    false
}

fn parse_without_quotes(sv: &[u8]) -> &[u8] {
    if let Some(end) = find(sv, b" yEnc", 0) {
        if end == 0 {
            return sv;
        }
        // find_last_of(' ', end - 1)
        let Some(start) = sv[..end].iter().rposition(|&b| b == b' ') else {
            return &sv[..end];
        };
        let start = start + 1;
        return if start < end { &sv[start..end] } else { sv };
    }
    let start = find(sv, b"Re: ", 0);
    let end = rfind(sv, b" (");
    if let Some(start) = start {
        let start = start + 4;
        return match end {
            Some(e) if start < e => &sv[start..e],
            _ => &sv[start..],
        };
    }
    match end {
        Some(e) => &sv[..e],
        None => sv,
    }
}

fn parse_private_nzb(sv: &[u8]) -> Vec<u8> {
    const SIGNATURE: &[u8] = b"[PRiVATE]-[";
    let Some(begin) = find(sv, SIGNATURE, 0) else {
        return sv.to_vec();
    };
    let Some(begin) = find(sv, b"]-[", begin + SIGNATURE.len()) else {
        return sv.to_vec();
    };
    let begin = begin + 2;
    let end = match rfind(sv, b" - \"\"") {
        Some(e) if e >= begin => e,
        _ => return sv.to_vec(),
    };
    let mut result = Vec::with_capacity(end - begin);
    let mut found = false;
    let mut depth = 0i32;
    for &ch in &sv[begin..end] {
        if ch == b'[' {
            depth += 1;
            if depth == 1 {
                continue;
            }
        }
        if ch == b']' {
            depth -= 1;
            if depth == 0 {
                continue;
            }
        }
        if found && depth == 0 {
            break;
        }
        if !found && depth == 0 {
            result.clear();
            continue;
        }
        if depth == 0 && ch == b'-' {
            continue;
        }
        if depth == 1 && (ch == b'/' || ch == b'\\') {
            result.clear();
            continue;
        }
        if depth == 1 && (ch == b'.' || alpha(ch)) {
            found = true;
        }
        result.push(ch);
    }
    result
}

/// Deobfuscation::Deobfuscate: the file name in a subject.
pub fn deobfuscate(s: &[u8]) -> Vec<u8> {
    if s.len() < MIN_DEOBFUSCATE_SIZE {
        return s.to_vec();
    }
    let Some(first) = s.iter().position(|&b| b == b'"') else {
        return parse_without_quotes(s).to_vec();
    };
    if first + 1 >= s.len() {
        return s[first + 1..].to_vec();
    }
    let Some(second) = s[first + 1..]
        .iter()
        .position(|&b| b == b'"')
        .map(|k| first + 1 + k)
    else {
        return s[first + 1..].to_vec();
    };
    if second == first + 1 {
        // empty quotes: a [PRiVATE]-[signature] release
        return parse_private_nzb(s);
    }
    s[first + 1..second].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subjects() {
        assert_eq!(
            deobfuscate(b"[1/10] - \"show.s01e01.mkv\" yEnc (1/50)"),
            b"show.s01e01.mkv"
        );
        assert_eq!(deobfuscate(b"some file.rar yEnc (1/3)"), b"file.rar");
        assert_eq!(deobfuscate(b"Re: x.nzb (1/2)"), b"x.nzb");
    }

    #[test]
    fn obfuscation() {
        assert!(is_excessively_obfuscated(
            b"5KzdcWdGVGUG83Q9jv8KXht4O2k57w.mkv"
        ));
        assert!(!is_excessively_obfuscated(b"Interstellar.2014.1080p.mkv"));
        assert!(!is_excessively_obfuscated(
            b"abcdef0123456789abcd.part01.rar"
        ));
        assert!(is_excessively_obfuscated(b"abc"));
    }

    fn obfuscated(names: &[&str], expected: bool) {
        for name in names {
            assert_eq!(
                is_excessively_obfuscated(name.as_bytes()),
                expected,
                "{name}"
            );
        }
    }

    #[test]
    fn short_mixed_hashes_and_brackets() {
        obfuscated(&["xK1RT5Ervcw.mkv", "xK1RT5Er.mkv"], true);
        // brackets and parentheses around obfuscated tokens
        obfuscated(
            &[
                "[xK1RT5Ervcw].mkv",
                "(xK1RT5Ervcw).mkv",
                "Release.[deadbeefcafe1234].mkv",
            ],
            true,
        );
        // frequent alpha-digit alternations
        obfuscated(&["a4f9c2e1b8.mkv", "k3m9p2x7q1.mkv"], true);
        // pure-alpha tokens with random case transitions, starting lowercase
        obfuscated(&["xKRTvErc.mkv", "aBcDeFgH.mkv"], true);
        // consonant-only tokens and low-vowel runs
        obfuscated(
            &[
                "bcdfghjklmnpq.mkv",
                "qwrtypsdfghjklzxc.mkv",
                "qwrtypsdfghjklzxcvbnmqwerty.mkv",
            ],
            true,
        );
    }

    #[test]
    fn release_tags_products_and_words_stay() {
        obfuscated(
            &[
                "Movie.2024.1080p.hevc10bit.mkv",
                "Movie.2024.1080p.x264bluray.mkv",
                "Show.720p.dts51audio.mkv",
                "Title.2024.webdl2024.mkv",
                "Show.2024.1080pRemux.mkv",
                "Show.2024.1080pBluRay.mkv",
            ],
            false,
        );
        // product names with case or digits
        obfuscated(
            &[
                "iPhone13Pro.mkv",
                "iPhoneSE.mkv",
                "macOSVentura.mkv",
                "eBayPlus.mkv",
            ],
            false,
        );
        // release tags and compact episode identifiers
        obfuscated(
            &[
                "Show.x264Hi10P.mkv",
                "Show.S01E01E02.mkv",
                "Show.S01E01v2.mkv",
                "Movie.1080p60fps.mkv",
                "Movie.1080p10bit.mkv",
            ],
            false,
        );
        // compound German words
        obfuscated(
            &[
                "Doku.schlittschuhschritt.mkv",
                "Doku.kraftfahrzeugpflicht.mkv",
            ],
            false,
        );
        obfuscated(
            &[
                "LIGHTSWITCH.mkv",
                "BLACKKNIGHTS.mkv",
                "PSYCHOPATHS.mkv",
                "INTERSTELLAR.mkv",
            ],
            false,
        );
        obfuscated(
            &[
                "The.Show.Name.mkv",
                "StarTrekIntoDarkness",
                "SpiderManNoWayHome.mkv",
                "MissionImpossibleIII.mkv",
            ],
            false,
        );
    }

    #[test]
    fn stylized_release_group_suffixes_stay() {
        obfuscated(
            &[
                "Noël.Fête.Hivernale.1992.BD.Remux.1080p.Custom.MULTi.FR-EN.x264.DTS-HD.E-AC3.5.1-FraMeSToR",
                "Noël.Fête.Hivernale.1992.BD.Remux.1080p.Custom.MULTi.FR-EN.x264.DTS-HD.E-AC3.5.1-FraMeSToR.mkv",
                "Feature.1992.BluRay-FraMeSToR",
                "Feature.1992.BluRay-FraMeSToR.mkv",
                "Feature.2024.1080p.WEB-DL.x264-DePraveD.mkv",
                "Feature.2024.1080p.WEB-DL.x264-MaGNeTiKo.mkv",
                "Feature.2024.1080p.BluRay.x264-BlUeBiRd.mkv",
                "Feature.2024.1080p.BluRay.x264-CrEwSaDe.mkv",
                "Feature.2024.1080p.WEB.x264-RoCKSTaR.mkv",
                "Feature.2024.2160p.UHD.x265-SpArTaCuS.mkv",
                "Feature.2024.1080p.WEB-DL.x264-LaB0RaToRY.mkv",
                "Feature.1992.BluRay-FraMeSToR.1.mkv",
                "Feature.1992.BluRay-FraMeSToR.[xpost].mkv",
            ],
            false,
        );
        obfuscated(
            &[
                "Feature.2024-0123456789ab.mkv",
                "Feature.2024-deadbeefcafe1234.mkv",
                "Feature.2024-xK1RT5Ervcw.mkv",
                "Feature.2024-xKRTvErc.mkv",
                "Feature.2024-BCDFGHJKLMNP.mkv",
                "File-0123456789ab.cafe",
                "xKRTvErc.mkv",
                "MQHeRbSCIoPs",
            ],
            true,
        );
    }

    #[test]
    fn numeric_stems() {
        // 16+ digits is a hash; shorter IDs, timestamps and ISBNs are legitimate
        obfuscated(&["18446744073709551615.mkv", "1234567890123456.mkv"], true);
        obfuscated(
            &[
                "8492017364.mkv",
                "1234567890.mkv",
                "1712345678.mkv",
                "Stream.1712345678.mkv",
                "Book.9780141036144.epub",
                "1917.mkv",
                "2012.mkv",
                "20240102.mkv",
            ],
            false,
        );
    }

    #[test]
    fn hash_blob_heuristics() {
        assert!(looks_like_hash_blob(b"MQHeRbSCIoPs"));
        assert!(looks_like_hash_blob(b"BCDFGHJKLMNP"));
        assert!(looks_like_hash_blob(b"deadbeefcafe1234"));
        assert!(!looks_like_hash_blob(b"OPPENHEIMER"));
        assert!(!looks_like_hash_blob(b"HDR"));
        assert!(!looks_like_hash_blob(b"Movie2024Extended"));
        assert!(looks_like_hash_blob(b"Movie9999Extended"));
        // the C++ counterparts keep an empty token as a hash
        assert!(looks_like_hash_blob(b""));
        assert!(looks_like_camel_case_title(b"iPhone13Pro"));
        assert!(looks_like_camel_case_title(b"1080pBluRay"));
        assert!(looks_like_camel_case_title(b"MovieHD"));
        assert!(!looks_like_camel_case_title(b"ABCDEF"));
        assert!(!looks_like_camel_case_title(b"xKRTvErc"));
    }

    #[test]
    fn deobfuscation_full_suite_port_from_cpp() {
        obfuscated(
            &[
                "2c0837e5fa42c8cfb5d5e583168a2af4.10",
                "5KzdcWdGVGUG83Q9jv8KXht4O2k57w.mkv",
                "2c0837e5fa42c8cfb5d5e583168a2af4.mkv",
                "a4c7d1f239b71a.a1c0a8b1790e65c9430d5a601037a4.7893",
                "a1b2c3d4e5f678.901234567890abcdef01234567890123.4567",
                "abc.xyz.a1b2c3d4e5f678.mkv",
                "b00bs.a1b2c3d4e5f678.mkv",
                "ac4rcq47pkqt4flatz2xfac4rcq47pkqt4flatz2xf4567",
                "yfjEpzFbQommamTW",
                "MQHeRbSCIoPs",
                "n1iY94U6fTpMVY9GPD",
                "nzqymzflnjiyztgyntcynzzytq",
                "abcdef0123456789abcdef.r000",
                "abcdef0123456789abcdef.mkv.015",
                "abcdef0123456789abcdef.015",
                "a1b2c3d4e5f6789.rar",
                "a1b2c3d4e5f6789-abc.rar",
                "a1b2c3d4e5f6789a.mkv",
                "Backup_12345S67-89",
                "Backup_1234567890S01-02.mkv",
                "123456_78",
                "987654_32.mkv",
                "File-0123456789ab.cafe",
                "HFg3BYe1unWxVw.mkv",
                "l5PcmaKxDxcUaSM",
                "abcdefghij12",
                "HFg3BYe1unWxVw-release",
                "xY7z8K9mN2pQ3rS4t-group",
                "a1b2c3d4e5f6-group",
                "HFg3BYe.1unWxVw",
                "HFg3BYe-1unWxVw",
                "HFg3BYe_1unWxVw",
                "deadbeefcafe1234",
                "1234567890123456",
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                "abcdef0123456789",
                "Movie9999Extended",
                "BCDFGHJKLMNP.mkv",
                "QWRTZPSDFGHJ.mkv",
                "tag.HFg3BYe.1unWxVw.mkv",
                "Release.1234567890123456.mkv",
                "aBcDeF1234567890abcdef1234.S01E01.mkv",
                "abcdef1234567890abcdef1234567890.1080p.x264-GROUP",
                "ABCDEF1234567890ABCDEF1234567890.S01E01.mkv",
                "ABCDEFGHIJK001.mkv",
                "abcdefghijklm001.mkv",
                "ABCDEFGHIJ01.mkv",
                "abcdefghijkl01.mkv",
                "xK1RT5Ervcw.mkv",
                "xK1RT5Er.mkv",
                "[xK1RT5Ervcw].mkv",
                "(xK1RT5Ervcw).mkv",
                "Release.[deadbeefcafe1234].mkv",
                "a4f9c2e1b8.mkv",
                "k3m9p2x7q1.mkv",
                "xKRTvErc.mkv",
                "aBcDeFgH.mkv",
                "bcdfghjklmnpq.mkv",
                "qwrtypsdfghjklzxc.mkv",
                "qwrtypsdfghjklzxcvbnmqwerty.mkv",
                "18446744073709551615.mkv",
                "1234567890123456.mkv",
                "ABC",
                "AbC-XyZ",
                "ABC-XYZ",
                "9e12c233ddf94502a46e47b1f0246f25 [10_78] _9e12c233ddf94502a46e47b1f0246f25.part09.rar_ yEnc",
                "785d61fbd43d41e8aaa751f0c2481a1c [1_64] _785d61fbd43d41e8aaa751f0c2481a1c.par2_ yEnc",
            ],
            true,
        );

        obfuscated(
            &[
                "Not.obfuscated.rar",
                "Movie2",
                "SomeMovie",
                "Movie",
                "Movie1998",
                "nameNZBGood_New_Sample_2012__DvdRip__CD1",
                "Example_Feature_1999_1080p",
                "-Abc12Abc12Abc12Abc12Abc12Abc12Abc12Abc12Abc12Abc12Abc12Abc12!",
                "a1b2c3d4e5f678.901234567890abcdef01234567890123.rar",
                "a1b2c3d4e5f678.901234567890abcdef01234567890123.r00",
                "2fpJZyw12WSJz8JunjkxpZcw0XIZKKMP.7z.15",
                "2fpJZyw12WSJz8JunjkxpZcw0XIZKKMP.7z.015",
                "a1b2c3d4e5f678.901234567890abcdef01234567890123.zip",
                "a1b2c3d4e5f678.901234567890abcdef01234567890123.par2",
                "ac4rcq47pkqt4flatz2xf.rar",
                "2fpJZyw12WSJz8JunjkxpZcw0XIZKKMP.7z.01",
                "abcdef0123456789abcdef.7z",
                "abcdef0123456789abcdef.7z.15",
                "abcdef0123456789abcdef.7z.015",
                "abcdef0123456789abcdef.rar",
                "abcdef0123456789abcdef.zip",
                "abcdef0123456789abcdef.par2",
                "abcdef0123456789abcdef.r00",
                "abcdef0123456789abcdef.RAR",
                "abcdef0123456789abcdef.PAR2",
                "abcdef0123456789abcdef.s00",
                "abcdef0123456789abcdef.z99",
                "abcdef0123456789abcdef.gz",
                "abcdef0123456789abcdef.tar",
                "abcdef0123456789abcdef.sfv",
                "a1b2c3d4e5f6789a.rar",
                "ac4rcq47pkqt4flatz2xf.z00",
                "ac4rcq47pkqt4flatz2xf.s99",
                "ac4rcq47pkqt4flatz2xf.r50",
                "Backup_1234S67-89",
                "Backup_Series.S01E01",
                "12345_78",
                "2024_2025",
                "01_02_03",
                "2012",
                "300",
                "1917",
                "9",
                "21",
                "CamelCaseTitle",
                "TigerManTwo",
                "CamelCase1999",
                "Some-Movie",
                "The-Movie",
                "Strike4Force2",
                "Strike4Force",
                "Rise4Glory",
                "Show.2024.01.02.1080p.x264-Group",
                "Show.2024.S01E01.1080p.WEB-DL.x264-Group",
                "NightHawk2022",
                "Sentinel2024",
                "Champion2000",
                "Spartan2004",
                "TigerOnTheRun",
                "BattleInBerlin",
                "ChaseToNowhere",
                "RunOfTheMill",
                "FallAtDawn",
                "TigerOnTheRun2024",
                "BattleInBerlin2023",
                "xyz",
                "The.Show.Name.mkv",
                "The_Last_Of_The_Words",
                "StarTrekIntoDarkness",
                "Movie2024Extended",
                "Rise4Glory2023Fall",
                "abcdef0123456789abcdef.part01.rar",
                "abcdef0123456789abcdef.part123.par2",
                "abcdef0123456789abcdef.vol00+01.par2",
                "abcdef0123456789abcdef.vol10+20.par2",
                "american.gangster.mkv",
                "Fahrenheit.451.mkv",
                "SpiderManNoWayHome.mkv",
                "MissionImpossibleIII.mkv",
                "INTERSTELLAR.mkv",
                "History.of.telecommunications.mkv",
                "Documentary.about.counterrevolutionary.theme.mkv",
                "Doku.kraftfahrzeugversicherung.mkv",
                "Doku.geschwindigkeitsbegrenzung.mkv",
                "Release.2024.01.02.mkv",
                "Show.2024.1080pRemux.mkv",
                "Show.2024.1080pBluRay.mkv",
                "Movie.2024.1080p.hevc10bit.mkv",
                "Movie.2024.1080p.x264bluray.mkv",
                "Show.720p.dts51audio.mkv",
                "Title.2024.webdl2024.mkv",
                "LIGHTSWITCH.mkv",
                "BLACKKNIGHTS.mkv",
                "PSYCHOPATHS.mkv",
                "CYBERCRYPTS.mkv",
                "FLIGHTPATHS.mkv",
                "iPhone13Pro.mkv",
                "iPhoneSE.mkv",
                "macOSVentura.mkv",
                "eBayPlus.mkv",
                "Show.x264Hi10P.mkv",
                "Show.S01E01E02.mkv",
                "Show.S01E01v2.mkv",
                "Movie.1080p60fps.mkv",
                "Movie.1080p10bit.mkv",
                "Doku.schlittschuhschritt.mkv",
                "Doku.kraftfahrzeugpflicht.mkv",
                "8492017364.mkv",
                "1234567890.mkv",
                "1712345678.mkv",
                "Stream.1712345678.mkv",
                "Book.9780141036144.epub",
                "1917.mkv",
                "2012.mkv",
                "20240102.mkv",
                "Sample.Show.Title.S01E05.Pies.And.Tarts.720p.WEB.h264-GRP",
                "Sample.Show.Title.S01E05.Pies.And.Tarts.720p.WEB.h264-GRP.nzb",
                "Secret.Agents.of.A.B.C.D.E.S07E03.PROPER.1080p.WEB.H264-GRP",
                "Secret.Agents.of.A.B.C.D.E.S07E03.PROPER.1080p.WEB.H264-GRP.nzb",
            ],
            false,
        );

        assert_eq!(deobfuscate(b""), b"");
        assert_eq!(deobfuscate(b"\"A\""), b"A");
        assert_eq!(deobfuscate(b"Not obfuscated"), b"Not obfuscated");
        assert_eq!(
            deobfuscate(b"\"filename.mkv yEnc (1/1)"),
            b"filename.mkv yEnc (1/1)"
        );
        assert_eq!(deobfuscate(b"filename.mkv yEnc\""), b"");
        assert_eq!(
            deobfuscate(b"Any.Show.2024.S01E01.Die.verborgene.Hand.GERMAN.5.1.DL.EAC3.2160p.WEB-DL.DV.HDR.x265-TvR.vol127+128.par2 (1/0)"),
            b"Any.Show.2024.S01E01.Die.verborgene.Hand.GERMAN.5.1.DL.EAC3.2160p.WEB-DL.DV.HDR.x265-TvR.vol127+128.par2"
        );
        assert_eq!(
            deobfuscate(b"[PRiVATE]-[WtFnZb]-[setup_app_-_reforced_161554.339115__54385_-1.bin]-[1/10] - \"\" yEnc  4288754174 (1/8377)"),
            b"setup_app_-_reforced_161554.339115__54385_-1.bin"
        );
        assert_eq!(
            deobfuscate(b"[PRiVATE]-[WtFnZb]-[1/series/Any.Show.S01E01.Pilot.1080p.DSNP.WEBRip.DDP.5.1.H.265.-EDGE2020.mkv]-[1/7] - \"\" yEnc  225628476 (1/315)"),
            b"Any.Show.S01E01.Pilot.1080p.DSNP.WEBRip.DDP.5.1.H.265.-EDGE2020.mkv"
        );
        assert_eq!(
            deobfuscate(b"[PRiVATE]-[WtFnZb]-[Movie_(1999)_DTS-HD_MA_5.1_-RELEASE_[TBoP].mkv]-[3/15] - \"\" yEnc 9876543210 (2/12345)"),
            b"Movie_(1999)_DTS-HD_MA_5.1_-RELEASE_[TBoP].mkv"
        );
        assert_eq!(
            deobfuscate(b"[PRiVATE]-[WtFnZb]-[00101.mpls]-[163/591] - \"\" yEnc (2/12345)"),
            b"00101.mpls"
        );
        assert_eq!(
            deobfuscate(b"[PRiVATE]-[WtFnZb]-[24]-[12/filename.ext] - \"\" yEnc (2/12345)"),
            b"filename.ext"
        );
        assert_eq!(
            deobfuscate(b"[PRiVATE]-[WtFnZb]-[24]-[filename] - \"\" yEnc (2/12345)"),
            b"filename"
        );
        assert_eq!(
            deobfuscate(b"[N3wZ] \\6aZWVk237607\\::[PRiVATE]-[WtFnZb]-[The.Show.S01E02.1080p.NF.WEB-DL.DDP5.1.Atmos.H.264-playWEB.mkv]-[2/8] - \"\" yEnc 2241590477 (1/3128)"),
            b"The.Show.S01E02.1080p.NF.WEB-DL.DDP5.1.Atmos.H.264-playWEB.mkv"
        );
        assert_eq!(
            deobfuscate(b"[N3wZ] _mC3M3U14246___[PRiVATE]-[EnCrYpTnZb]-[[SubsPlease].Some.file.name.-.20.(1080p).[64032D13].mkv]-[1_1] - \"\" yEnc  1454715270 (1/2030)"),
            b"[SubsPlease].Some.file.name.-.20.(1080p).[64032D13].mkv"
        );
        assert_eq!(
            deobfuscate(b"\"2c0837e5fa42c8cfb5d5e583168a2af4.10\" yEnc (1/111)"),
            b"2c0837e5fa42c8cfb5d5e583168a2af4.10"
        );
        assert_eq!(
            deobfuscate(b"[02/11] - \"Some.Show.S01E18.Terminal.EAC3.2.0.1080p.WEBRip.x265-iVy.part1.rar\" yEnc(1/144)"),
            b"Some.Show.S01E18.Terminal.EAC3.2.0.1080p.WEBRip.x265-iVy.part1.rar"
        );
        assert_eq!(
            deobfuscate(b"Re: Artist Band's The Album-Thanks much - Band, John - Artist - The Album.mp3 (2/3)"),
            b"Artist Band's The Album-Thanks much - Band, John - Artist - The Album.mp3"
        );
        assert_eq!(deobfuscate(b"Re: A (2/3)"), b"A");
        assert_eq!(deobfuscate(b"Re: A"), b"A");
        assert_eq!(deobfuscate(b"[34/44] - id.bdmv yEnc (1/1) 104"), b"id.bdmv");
    }
}
