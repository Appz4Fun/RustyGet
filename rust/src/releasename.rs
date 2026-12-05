//! ReleaseName (daemon/dupesearch/ReleaseName.cpp): release names as indexers
//! list them, parsed into the attributes the duplicate search compares.
//!
//! Parity notes. The C++ used `std::regex` (ECMAScript, the classic "C" locale:
//! ASCII `\d`, `\w` and case folding) for a few anchored patterns; they are
//! matched by hand here, trying alternatives in the order the regex engine
//! does, so the matches and captures are the same. Everything else used the C
//! library's ctype (`isalnum`, `isdigit`, `isspace`, `tolower`, `isalpha`),
//! which nzbget sets from the environment (`setlocale(LC_CTYPE, "")`); those
//! are called through libc here too.

use std::collections::BTreeSet;

fn c_alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}
fn c_alpha(b: u8) -> bool {
    b.is_ascii_alphabetic()
}
fn c_digit(b: u8) -> bool {
    b.is_ascii_digit()
}
fn c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}
pub(crate) fn c_lower(b: u8) -> u8 {
    b.to_ascii_lowercase()
}

/// Longer input is cut before any pattern sees it.
pub const MAX_NAME_LENGTH: usize = 512;

/// DupeUtil::Lower: `tolower` on every byte.
pub fn lower(text: &[u8]) -> Vec<u8> {
    text.iter().map(|&b| c_lower(b)).collect()
}

/// DupeUtil::Trim: without any of `chars` at the start and end.
pub fn trim<'a>(text: &'a [u8], chars: &[u8]) -> &'a [u8] {
    match text.iter().position(|b| !chars.contains(b)) {
        None => &[],
        Some(begin) => {
            let end = text
                .iter()
                .rposition(|b| !chars.contains(b))
                .unwrap_or(begin);
            &text[begin..=end]
        }
    }
}

fn is_digits(text: &[u8]) -> bool {
    !text.is_empty() && text.iter().all(|&b| c_digit(b))
}

// ---- the std::regex patterns, by hand (ASCII, as the classic locale) ----

fn ascii_digit(b: u8) -> bool {
    b.is_ascii_digit()
}

/// Bytes at `pos` equal `word` ignoring ASCII case (std::regex::icase).
fn eq_icase(text: &[u8], pos: usize, word: &[u8]) -> bool {
    text.len() >= pos + word.len() && text[pos..pos + word.len()].eq_ignore_ascii_case(word)
}

/// Does the extension alternation match `text[pos..]` exactly to its end
/// (`(part\d+\.rar|vol\d+\+\d+\.par2|7z\.\d{3}|r\d{2}|z\d{2}|nzb|...)$`, icase)?
fn extension_tail(text: &[u8], pos: usize) -> bool {
    let rest = &text[pos..];
    let words: [&[u8]; 19] = [
        b"nzb", b"mkv", b"mp4", b"m4v", b"avi", b"ts", b"rar", b"par2", b"7z", b"zip", b"nfo",
        b"sfv", b"srr", b"srt", b"sub", b"idx", b"jpg", b"png", b"txt",
    ];
    let digits = |s: &[u8]| s.iter().take_while(|&&b| ascii_digit(b)).count();
    // part\d+\.rar
    if eq_icase(rest, 0, b"part") {
        let n = digits(&rest[4..]);
        if n > 0 && rest.len() == 4 + n + 4 && eq_icase(rest, 4 + n, b".rar") {
            return true;
        }
    }
    // vol\d+\+\d+\.par2
    if eq_icase(rest, 0, b"vol") {
        let n = digits(&rest[3..]);
        if n > 0 && rest.get(3 + n) == Some(&b'+') {
            let m = digits(&rest[4 + n..]);
            if m > 0 && rest.len() == 4 + n + m + 5 && eq_icase(rest, 4 + n + m, b".par2") {
                return true;
            }
        }
    }
    // 7z\.\d{3}
    if rest.len() == 6 && eq_icase(rest, 0, b"7z.") && rest[3..].iter().all(|&b| ascii_digit(b)) {
        return true;
    }
    // r\d{2}, z\d{2}
    if rest.len() == 3
        && (rest[0] | 0x20 == b'r' || rest[0] | 0x20 == b'z')
        && ascii_digit(rest[1])
        && ascii_digit(rest[2])
    {
        return true;
    }
    words
        .iter()
        .any(|w| rest.len() == w.len() && rest.eq_ignore_ascii_case(w))
}

/// regex_search for `\.(alternation)$`: the leftmost '.' after which an
/// alternative fills the rest.
fn find_extension(text: &[u8]) -> Option<usize> {
    (0..text.len()).find(|&i| text[i] == b'.' && extension_tail(text, i + 1))
}

const JUNK: [&[u8]; 12] = [
    b"xpost",
    b"postbot",
    b"obfuscated",
    b"scrambled",
    b"asrequested",
    b"rp",
    b"rakuv",
    b"buymore",
    b"chamele0n",
    b"sample",
    b"repost",
    b"",
];

/// Can `([.\-_ ](xpost|...|rakuv\w*|...))+$` (icase) match from `pos` to the end?
fn junk_from(text: &[u8], pos: usize) -> bool {
    // positions after one or more repetitions; a repetition is a separator and a word
    let mut reachable = vec![false; text.len() + 1];
    let mut todo = vec![pos];
    let mut seen = vec![false; text.len() + 1];
    while let Some(p) = todo.pop() {
        if seen[p] || p >= text.len() || !matches!(text[p], b'.' | b'-' | b'_' | b' ') {
            continue;
        }
        seen[p] = true;
        let q = p + 1;
        for w in JUNK.iter().take(11) {
            if eq_icase(text, q, w) {
                let mut ends = vec![q + w.len()];
                if *w == b"rakuv" {
                    // rakuv\w*: any run of [A-Za-z0-9_] after it
                    let mut e = q + w.len();
                    while e < text.len() && (text[e].is_ascii_alphanumeric() || text[e] == b'_') {
                        e += 1;
                        ends.push(e);
                    }
                }
                for e in ends {
                    if !reachable[e] {
                        reachable[e] = true;
                        todo.push(e);
                    }
                }
            }
        }
    }
    reachable[text.len()]
}

/// regex_search for the junk pattern: the leftmost start that reaches the end.
fn find_junk(text: &[u8]) -> Option<usize> {
    (0..text.len()).find(|&i| junk_from(text, i))
}

/// ReleaseName::Clean: without extensions, volume suffixes, [tags], {tags} and indexer junk.
pub fn clean(name: &[u8]) -> Vec<u8> {
    let cut = &name[..name.len().min(MAX_NAME_LENGTH)];
    let mut text = trim(cut, b" \t\r\n").to_vec();
    loop {
        let before = text.clone();
        if let Some(pos) = find_extension(&text) {
            text.truncate(pos);
        } else if text.len() > 4
            && text[text.len() - 4] == b'.'
            && is_digits(&text[text.len() - 3..])
            && c_lower(text[text.len() - 5]) != b'h'
            && c_lower(text[text.len() - 5]) != b'x'
        {
            text.truncate(text.len() - 4); // a split volume ".001", but not the codec of "H.265"
        }
        if text == before {
            break;
        }
    }
    // [tags] and {tags}
    let mut stripped = Vec::with_capacity(text.len());
    let mut depth = 0;
    let mut closer = 0u8;
    for &ch in &text {
        if depth == 0 && (ch == b'[' || ch == b'{') {
            depth = 1;
            closer = if ch == b'[' { b']' } else { b'}' };
            stripped.push(b' ');
        } else if depth == 1 {
            if ch == closer {
                depth = 0;
            }
        } else {
            stripped.push(ch);
        }
    }
    if depth == 1 {
        stripped = text.clone(); // an unclosed bracket is no tag
    }
    let mut text = trim(&stripped, b" \t\r\n").to_vec();
    if let Some(pos) = find_junk(&text) {
        text.truncate(pos);
    }
    trim(&text, b" ._-").to_vec()
}

/// ReleaseName::Normalize: the lowercase clean name, every run of separators a dot.
pub fn normalize(name: &[u8]) -> Vec<u8> {
    let text = lower(&clean(name));
    let mut out = Vec::with_capacity(text.len());
    let mut separator = false;
    for &ch in &text {
        // strchr("._-()+,", ch) also finds the terminating NUL
        if c_space(ch) || matches!(ch, b'.' | b'_' | b'-' | b'(' | b')' | b'+' | b',' | 0) {
            separator = true;
            continue;
        }
        if separator && !out.is_empty() {
            out.push(b'.');
        }
        separator = false;
        out.push(ch);
    }
    out
}

/// `^s\d{1,3}(e\d{1,4})*$` (and its captures: the season digits and the e-groups' digits).
fn season_episode(tok: &[u8]) -> Option<(&[u8], Vec<&[u8]>)> {
    if tok.first() != Some(&b's') {
        return None;
    }
    let n = tok[1..].iter().take_while(|&&b| ascii_digit(b)).count();
    if n == 0 || n > 3 {
        return None;
    }
    let mut episodes = Vec::new();
    let mut p = 1 + n;
    while p < tok.len() {
        if tok[p] != b'e' {
            return None;
        }
        let m = tok[p + 1..].iter().take_while(|&&b| ascii_digit(b)).count();
        if m == 0 || m > 4 {
            return None;
        }
        episodes.push(&tok[p + 1..p + 1 + m]);
        p += 1 + m;
    }
    Some((&tok[1..1 + n], episodes))
}

fn is_episode_token(tok: &[u8]) -> bool {
    season_episode(tok).is_some() && tok.len() > 1
}

fn is_year_token(tok: &[u8]) -> bool {
    tok.len() == 4 && is_digits(tok) && (tok.starts_with(b"19") || tok.starts_with(b"20"))
}

/// `^(\d{3,4})[pi]$|^4k$|^uhd$|^fhd$`
fn is_resolution_token(tok: &[u8]) -> bool {
    let n = tok.len();
    (n == 4 || n == 5)
        && tok[..n - 1].iter().all(|&b| ascii_digit(b))
        && matches!(tok[n - 1], b'p' | b'i')
        || tok == b"4k"
        || tok == b"uhd"
        || tok == b"fhd"
}

/// Parses `YYYY`, `MM`, `DD` tokens as an air date when the year is `19xx`/`20xx`,
/// month is `01..=12`, and day is `01..=31`.
fn parse_date_parts(y_tok: &[u8], m_tok: &[u8], d_tok: &[u8]) -> Option<(i32, i32, i32)> {
    if !is_year_token(y_tok)
        || m_tok.len() != 2
        || d_tok.len() != 2
        || !is_digits(m_tok)
        || !is_digits(d_tok)
    {
        return None;
    }
    let y = atoi(y_tok);
    let m = atoi(m_tok);
    let d = atoi(d_tok);
    if (1..=12).contains(&m) && (1..=31).contains(&d) {
        Some((y, m, d))
    } else {
        None
    }
}

fn is_air_date_sep(sep: &[u8]) -> bool {
    sep.len() == 1 && matches!(sep[0], b'.' | b'-' | b'_' | b' ')
}

/// ReleaseName::ShortQuery: the title up to the season/episode, air date, or year plus the resolution; empty without any.
pub fn short_query(title: &[u8]) -> Vec<u8> {
    let normalized = normalize(title);
    let tokens: Vec<&[u8]> = normalized.split(|&b| b == b'.').collect();
    let Some(mut cut) = tokens
        .iter()
        .position(|t| (is_episode_token(t) && t.contains(&b'e')) || is_year_token(t))
    else {
        return Vec::new();
    };
    if !(is_episode_token(tokens[cut]) && tokens[cut].contains(&b'e')) {
        if let Some(date) = parse(title).air_date {
            if let Some(idx) = (cut.max(1)..tokens.len().saturating_sub(2))
                .find(|&i| parse_date_parts(tokens[i], tokens[i + 1], tokens[i + 2]) == Some(date))
            {
                cut = idx + 2;
            }
        }
    }
    let mut query = Vec::new();
    for (i, t) in tokens[..=cut].iter().enumerate() {
        if i > 0 {
            query.push(b' ');
        }
        query.extend_from_slice(t);
    }
    // ^(\d{3,4}p|4k|uhd)$
    let resolution = |t: &[u8]| {
        let n = t.len();
        (n == 4 || n == 5) && t[..n - 1].iter().all(|&b| ascii_digit(b)) && t[n - 1] == b'p'
            || t == b"4k"
            || t == b"uhd"
    };
    if let Some(t) = tokens[cut + 1..].iter().find(|t| resolution(t)) {
        query.push(b' ');
        query.extend_from_slice(t);
    }
    query
}

/// The attributes Parse finds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attrs {
    pub resolution: BTreeSet<Vec<u8>>,
    pub quality: BTreeSet<Vec<u8>>,
    pub codec: BTreeSet<Vec<u8>>,
    pub bit_depth: BTreeSet<Vec<u8>>,
    pub audio: BTreeSet<Vec<u8>>,
    pub channels: BTreeSet<Vec<u8>>,
    pub network: BTreeSet<Vec<u8>>,
    pub edition: BTreeSet<Vec<u8>>,
    pub hdr: BTreeSet<Vec<u8>>,
    pub title: Vec<u8>,
    pub group: Vec<u8>,
    pub seasons: Vec<i32>,
    pub episodes: Vec<i32>,
    pub year: i32,
    pub repack: bool,
    pub proper: bool,
    /// Air date `(year, month, day)` for daily / dated episodes (`YYYY.MM.DD`,
    /// also with `-`, `_`, or space separators). Appended after `proper` to
    /// preserve the existing `Attrs` / `encode` layout.
    pub air_date: Option<(i32, i32, i32)>,
}

/// C atoi on a run of at most 4 ASCII digits.
fn atoi(digits: &[u8]) -> i32 {
    digits.iter().fold(0, |n, &b| n * 10 + (b - b'0') as i32)
}

/// (end of group 1, group 2's span, group 3's span, end of the match)
type RangeMatch = (usize, (usize, usize), (usize, usize), usize);
/// After the final e-group: group 3's span and the end of the match.
type Tail<'a> = &'a dyn Fn(usize) -> Option<((usize, usize), usize)>;

/// One match of `([sS]\d{1,3}(?:[eE]\d{1,4})*[eE](\d{1,4}))-[eE]?(\d{1,4})(?![0-9A-Za-z])`
/// starting at `start`, in the regex engine's order: (end of group 1, group 2, group 3, end).
fn episode_range_at(s: &[u8], start: usize) -> Option<RangeMatch> {
    if !matches!(s.get(start), Some(b's') | Some(b'S')) {
        return None;
    }
    let run = |p: usize| {
        s[p.min(s.len())..]
            .iter()
            .take_while(|&&b| ascii_digit(b))
            .count()
    };
    let is_e = |p: usize| matches!(s.get(p), Some(b'e') | Some(b'E'));
    // after the final [eE](\d{1,4}) group: -[eE]?(\d{1,4})(?![0-9A-Za-z])
    let tail = |g1_end: usize| -> Option<((usize, usize), usize)> {
        if s.get(g1_end) != Some(&b'-') {
            return None;
        }
        let p = g1_end + 1;
        for with_e in [true, false] {
            if with_e && !is_e(p) {
                continue;
            }
            let q = p + usize::from(with_e);
            let n = run(q).min(4);
            for k in (1..=n).rev() {
                let end = q + k;
                if !s.get(end).is_some_and(|b| b.is_ascii_alphanumeric()) {
                    return Some(((q, end), end));
                }
            }
        }
        None
    };
    // (?:[eE]\d{1,4})* greedily, then [eE](\d{1,4}) and the tail: backtracking order
    fn groups(
        p: usize,
        run: &dyn Fn(usize) -> usize,
        is_e: &dyn Fn(usize) -> bool,
        tail: Tail,
    ) -> Option<RangeMatch> {
        if is_e(p) {
            let n = run(p + 1).min(4);
            // one more repetition first (greedy), digits greedy
            for k in (1..=n).rev() {
                if let Some(m) = groups(p + 1 + k, run, is_e, tail) {
                    return Some(m);
                }
            }
            // or end the repetitions here: this is the last [eE](\d{1,4})
            for k in (1..=n).rev() {
                let g1_end = p + 1 + k;
                if let Some((g3, end)) = tail(g1_end) {
                    return Some((g1_end, (p + 1, g1_end), g3, end));
                }
            }
        }
        None
    }
    let n = run(start + 1).min(3);
    for k in (1..=n).rev() {
        if let Some(m) = groups(start + 1 + k, &run, &is_e, &tail) {
            return Some(m);
        }
    }
    None
}

/// "S01E01-E03" and "S01E01-03" written as "S01E01E02E03" (a forward range of at most 50).
fn rewrite_episode_ranges(clean: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(clean.len());
    let mut rest = 0;
    let mut pos = 0;
    while pos <= clean.len() {
        let found = (pos..clean.len()).find_map(|i| episode_range_at(clean, i).map(|m| (i, m)));
        let Some((start, (g1_end, g2, g3, end))) = found else {
            break;
        };
        let first = atoi(&clean[g2.0..g2.1]);
        let last = atoi(&clean[g3.0..g3.1]);
        out.extend_from_slice(&clean[rest..start]);
        if first < last && last - first <= 50 {
            out.extend_from_slice(&clean[start..g1_end]);
            for episode in first + 1..=last {
                out.push(b'e');
                out.extend_from_slice(episode.to_string().as_bytes());
            }
        } else {
            out.extend_from_slice(&clean[start..end]);
        }
        rest = end;
        pos = end;
        if end == start {
            break;
        }
    }
    out.extend_from_slice(&clean[rest..]);
    out
}

fn not_a_group(word: &[u8]) -> bool {
    const WORDS: [&[u8]; 15] = [
        b"hd", b"ma", b"dl", b"rip", b"ray", b"dts", b"hdr", b"dv", b"ac3", b"eac3", b"dd", b"ddp",
        b"x", b"e", b"es",
    ];
    word.len() < 2 && !c_alpha(word[0]) || WORDS.contains(&word)
}

/// `^(ddpa|ddp|dd|eac3|ac3|aac|dtshd|dtsx|dtses|dts|truehd|flac|opus|mp3|lpcm|pcm)(\d?)$`: (kind, digit).
fn audio(tok: &[u8]) -> Option<(&[u8], &[u8])> {
    const KINDS: [&[u8]; 16] = [
        b"ddpa", b"ddp", b"dd", b"eac3", b"ac3", b"aac", b"dtshd", b"dtsx", b"dtses", b"dts",
        b"truehd", b"flac", b"opus", b"mp3", b"lpcm", b"pcm",
    ];
    KINDS.iter().find_map(|k| {
        let rest = tok.strip_prefix(*k)?;
        (rest.is_empty() || rest.len() == 1 && ascii_digit(rest[0]))
            .then_some((&tok[..k.len()], rest))
    })
}

/// ReleaseName::Parse.
pub fn parse(name: &[u8]) -> Attrs {
    parse_internal(name).0
}

/// Parses `name` and also reports whether `attrs.year` was inferred solely
/// from `attrs.air_date` (as opposed to an explicit standalone year token).
pub(crate) fn parse_internal(name: &[u8]) -> (Attrs, bool) {
    let mut attrs = Attrs::default();
    let mut year_from_air_date = false;
    // a copy suffix (`-FraMeSToR_3434`, ` (12)`, `_1.nzb.2.queued`) is no part
    // of the release: the name parses as it would without it
    let name = strip_copy_suffix(name);
    let clean = rewrite_episode_ranges(&clean(&name));

    // the release group follows the last hyphen (unless clean ends in an ISO
    // air date YYYY-MM-DD with no group tag after it)
    let mut body: &[u8] = &clean;
    if let Some(hyphen) = clean.iter().rposition(|&b| b == b'-') {
        let tail = trim(&clean[hyphen + 1..], b"\"' ");
        let lower_tail = lower(tail);
        let trailing_iso_date = hyphen >= 7
            && clean[hyphen - 3] == b'-'
            && (hyphen == 7 || !c_alnum(clean[hyphen - 8]))
            && parse_date_parts(&clean[hyphen - 7..hyphen - 3], &clean[hyphen - 2..hyphen], tail)
                .is_some();
        if !trailing_iso_date
            && !tail.is_empty()
            && !tail.iter().any(|b| b" .\"'".contains(b))
            && !not_a_group(&lower_tail)
        {
            attrs.group = lower_tail;
            body = &clean[..hyphen];
        } else if tail.is_empty() {
            body = &clean[..hyphen];
        }
    }

    // spellings that contain separators become one word
    let mut text = lower(body);
    const JOINS: [(&[u8], &[u8]); 19] = [
        (b"hdr10+", b"hdr10plus"),
        (b"dd+", b"ddp"),
        (b"e-ac-3", b"eac3"),
        (b"e-ac3", b"eac3"),
        (b"blu-ray", b"bluray"),
        (b"web-dl", b"webdl"),
        (b"dts-hd", b"dtshd"),
        (b"dts-x", b"dtsx"),
        (b"dts-es", b"dtses"),
        (b"ac-3", b"ac3"),
        (b"dolby vision", b"dovi"),
        (b"dolby.vision", b"dovi"),
        (b"dolby-vision", b"dovi"),
        (b"dolby_vision", b"dovi"),
        (b"dolbyvision", b"dovi"),
        (b"hdr 10", b"hdr10"),
        (b"web dl", b"webdl"),
        (b"dts hd", b"dtshd"),
        (b"blu ray", b"bluray"),
    ];
    for (from, to) in JOINS {
        let mut pos = crate::bytes::find(&text, from);
        while let Some(p) = pos {
            text.splice(p..p + from.len(), to.iter().copied());
            let next = p + to.len();
            pos = if next <= text.len() {
                crate::bytes::find(&text[next..], from).map(|q| q + next)
            } else {
                None
            };
        }
    }

    let mut token_spans: Vec<(usize, usize)> = Vec::new();
    let mut p = 0;
    while p < text.len() {
        while p < text.len() && !c_alnum(text[p]) {
            p += 1;
        }
        let start = p;
        while p < text.len() && c_alnum(text[p]) {
            p += 1;
        }
        if start < p {
            token_spans.push((start, p));
        }
    }
    let tokens: Vec<&[u8]> = token_spans.iter().map(|&(s, e)| &text[s..e]).collect();
    let set = |s: &mut BTreeSet<Vec<u8>>, v: &[u8]| {
        s.insert(v.to_vec());
    };
    const NETWORKS: [&[u8]; 22] = [
        b"amzn", b"nf", b"max", b"atvp", b"dsnp", b"hulu", b"pcok", b"pmtp", b"cr", b"stan",
        b"itv", b"bbc", b"red", b"sho", b"hbo", b"pmnt", b"ctv", b"crav", b"nbc", b"abc", b"cbs",
        b"ifc",
    ];
    const EDITIONS: [&[u8]; 9] = [
        b"extended",
        b"unrated",
        b"uncut",
        b"remastered",
        b"theatrical",
        b"imax",
        b"criterion",
        b"hybrid",
        b"dc",
    ];

    let mut title_done = false;
    let mut title: Vec<u8> = Vec::new();
    let mut last_audio: i64 = -100;
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        let next: &[u8] = tokens.get(i + 1).copied().unwrap_or(b"");
        let pre_spec = attrs.resolution.is_empty()
            && attrs.quality.is_empty()
            && attrs.codec.is_empty()
            && attrs.audio.is_empty()
            && attrs.hdr.is_empty();
        let mut marker = true;
        if let Some((season, episodes)) = season_episode(tok).filter(|_| tok.len() > 1) {
            attrs.seasons.push(atoi(season));
            attrs.episodes.extend(episodes.iter().map(|e| atoi(e)));
        } else if let Some((s, e)) = alt_episode(tok) {
            attrs.seasons.push(atoi(s));
            attrs.episodes.push(atoi(e));
        } else if is_year_token(tok) && title.is_empty() && !title_done {
            marker = false; // a title can start with a year-like number
        } else if let Some((y, m, d)) = (attrs.air_date.is_none()
            && !title.is_empty()
            && pre_spec
            && i + 2 < tokens.len()
            && is_air_date_sep(&text[token_spans[i].1..token_spans[i + 1].0])
            && text[token_spans[i].1..token_spans[i + 1].0]
                == text[token_spans[i + 1].1..token_spans[i + 2].0])
            .then(|| parse_date_parts(tok, tokens[i + 1], tokens[i + 2]))
            .flatten()
        {
            attrs.air_date = Some((y, m, d));
            if attrs.year == 0 {
                attrs.year = y;
                year_from_air_date = true;
            }
            i += 2;
        } else if is_year_token(tok) {
            if attrs.year == 0 {
                attrs.year = atoi(tok);
            } else {
                marker = false;
            }
        } else if is_resolution_token(tok) {
            match tok {
                b"4k" | b"uhd" => set(&mut attrs.resolution, b"2160p"),
                b"fhd" => set(&mut attrs.resolution, b"1080p"),
                _ => set(&mut attrs.resolution, tok),
            }
        } else if tok == b"webdl" {
            set(&mut attrs.quality, b"web");
            set(&mut attrs.quality, b"dl");
        } else if tok == b"web" || tok == b"webhd" {
            set(&mut attrs.quality, b"web");
        } else if tok == b"webrip" {
            set(&mut attrs.quality, b"webrip");
        } else if tok == b"bluray" || tok == b"bd" {
            set(&mut attrs.quality, b"bluray");
        } else if tok == b"bdrip" || tok == b"brrip" {
            set(&mut attrs.quality, b"bdrip");
        } else if matches!(tok, b"remux" | b"hdtv" | b"dvdrip" | b"hdrip" | b"hdlight") {
            set(&mut attrs.quality, tok);
        } else if matches!(tok, b"x265" | b"h265" | b"hevc") {
            set(&mut attrs.codec, b"hevc");
        } else if matches!(tok, b"x264" | b"h264" | b"avc") {
            set(&mut attrs.codec, b"avc");
        } else if (tok == b"h" || tok == b"x") && (next == b"265" || next == b"264") {
            set(
                &mut attrs.codec,
                if next == b"265" { b"hevc" } else { b"avc" },
            );
            i += 1;
        } else if matches!(tok, b"av1" | b"xvid" | b"vc1" | b"mpeg2") {
            set(&mut attrs.codec, tok);
        } else if let Some(bits) = bit_depth(tok) {
            attrs.bit_depth.insert(bits);
        } else if let Some((kind, digit)) = audio(tok) {
            match kind {
                b"ddpa" => {
                    set(&mut attrs.audio, b"ddp");
                    set(&mut attrs.audio, b"atmos");
                }
                b"ddp" | b"eac3" => set(&mut attrs.audio, b"ddp"),
                b"dd" | b"ac3" => set(&mut attrs.audio, b"dd"),
                b"dtshd" => {
                    set(&mut attrs.audio, b"dts");
                    set(&mut attrs.audio, b"hd");
                }
                _ => set(&mut attrs.audio, kind),
            }
            last_audio = i as i64;
            if !digit.is_empty() && (next == b"1" || next == b"0") {
                attrs.channels.insert([digit, b".", next].concat());
                i += 1;
            }
        } else if tok == b"atmos" {
            set(&mut attrs.audio, b"atmos");
            last_audio = i as i64;
        } else if tok == b"ma" && i as i64 - last_audio <= 2 {
            set(&mut attrs.audio, b"ma");
            last_audio = i as i64;
        } else if tok == b"hd" && i as i64 - last_audio <= 1 {
            set(&mut attrs.audio, b"hd");
            last_audio = i as i64;
        } else if matches!(tok, b"5" | b"7" | b"2" | b"6" | b"1")
            && (next == b"1" || next == b"0")
            && i as i64 - last_audio <= 3
        {
            attrs.channels.insert([tok, b".", next].concat());
            i += 1;
        } else if tok.len() == 3 && tok[1] == b'c' && tok[2] == b'h' && c_digit(tok[0]) {
            set(&mut attrs.channels, tok);
        } else if tok == b"dv" || tok == b"dovi" {
            set(&mut attrs.hdr, b"dv");
        } else if tok == b"hdr" || tok == b"hdr10" {
            set(&mut attrs.hdr, b"hdr");
        } else if tok == b"hdr10plus" || tok == b"hdr10p" {
            set(&mut attrs.hdr, b"hdr10+");
        } else if tok == b"hlg" {
            set(&mut attrs.hdr, b"hlg");
        } else if tok == b"sdr" {
            // a name without an HDR tag is SDR
        } else if word_digit(tok, &[b"repack", b"rerip"]) {
            attrs.repack = true;
        } else if word_digit(tok, &[b"proper"]) {
            attrs.proper = true;
        } else if tok == b"netflix" {
            set(&mut attrs.network, b"nf");
        } else if tok == b"amazon" {
            set(&mut attrs.network, b"amzn");
        } else if tok == b"hmax" {
            set(&mut attrs.network, b"max");
        } else if NETWORKS.contains(&tok) && title_done {
            set(&mut attrs.network, tok);
        } else if EDITIONS.contains(&tok) && title_done {
            set(&mut attrs.edition, tok);
        } else {
            marker = false;
        }
        if marker {
            title_done = true;
        } else if !title_done {
            title.extend_from_slice(tok);
        }
        i += 1;
    }
    attrs.seasons.sort();
    attrs.episodes.sort();
    attrs.title = title;
    (attrs, year_from_air_date)
}

/// `^(\d{1,2})x(\d{2,3})$`
fn alt_episode(tok: &[u8]) -> Option<(&[u8], &[u8])> {
    let x = tok.iter().position(|&b| b == b'x')?;
    let (s, e) = (&tok[..x], &tok[x + 1..]);
    ((1..=2).contains(&s.len())
        && s.iter().all(|&b| ascii_digit(b))
        && (2..=3).contains(&e.len())
        && e.iter().all(|&b| ascii_digit(b)))
    .then_some((s, e))
}

/// `^(\d{1,2})bit$|^hi10p?$`: the bit depth it names.
fn bit_depth(tok: &[u8]) -> Option<Vec<u8>> {
    if let Some(d) = tok.strip_suffix(b"bit") {
        if (1..=2).contains(&d.len()) && d.iter().all(|&b| ascii_digit(b)) {
            return Some(tok.to_vec());
        }
    }
    (tok == b"hi10" || tok == b"hi10p").then(|| b"10bit".to_vec())
}

/// `^(w1|w2)\d?$`
fn word_digit(tok: &[u8], words: &[&[u8]]) -> bool {
    words.iter().any(|w| {
        tok.strip_prefix(*w)
            .is_some_and(|rest| rest.is_empty() || rest.len() == 1 && ascii_digit(rest[0]))
    })
}

/// ReleaseName::Readable: does the name carry release information?
pub fn readable(name: &[u8]) -> bool {
    let a = parse(name);
    !a.title.is_empty() && (!a.group.is_empty() || !a.resolution.is_empty())
}

fn compatible(a: &BTreeSet<Vec<u8>>, b: &BTreeSet<Vec<u8>>) -> bool {
    a.is_empty() || b.is_empty() || a.is_subset(b) || b.is_subset(a)
}

/// Compares episode identity (`seasons`, `episodes`, `air_date`) between two
/// parsed release names:
/// - Neither has an air date: exact `seasons` and `episodes` match (movies and
///   normal `SxxEyy` names behave unchanged).
/// - Both have an air date: dates must match; if both also carry season/episode
///   numbers they must agree, while a mixed pair (one carrying `S31E134` plus
///   the date, the other carrying only the date) still matches on the shared date.
/// - Exactly one has an air date: matches only when both sides carry the same
///   concrete season and episode (`SxxEyy`), never against an undated movie,
///   season pack, or mismatched episode.
pub(crate) fn episode_identity_matches(a: &Attrs, b: &Attrs) -> bool {
    let same_se = a.seasons == b.seasons && a.episodes == b.episodes;
    let a_has_se = !a.seasons.is_empty() || !a.episodes.is_empty();
    let b_has_se = !b.seasons.is_empty() || !b.episodes.is_empty();
    let matched_by_ep = !a.seasons.is_empty() && !a.episodes.is_empty() && same_se;

    match (a.air_date, b.air_date) {
        (None, None) => same_se,
        (Some(da), Some(db)) => da == db && (!a_has_se || !b_has_se || same_se),
        (Some(_), None) | (None, Some(_)) => matched_by_ep,
    }
}

/// Returns whether two parsed release names have compatible years. Differing
/// non-zero years reject a match unless both sides match by air date or
/// concrete `SxxEyy` and at least one side's `year` was inferred solely from
/// its `air_date` (e.g. `Show.1996.2026.11.16` vs `Show.2026.11.16`, or
/// `Show.1996.S31E134` vs `Show.S31E134.2026.11.16`). Two differing explicit
/// premiere years (including `Show.2026.2026.11.16` vs `Show.2020.2026.11.16`)
/// still reject.
pub(crate) fn years_compatible(
    a: &Attrs,
    a_year_from_date: bool,
    b: &Attrs,
    b_year_from_date: bool,
) -> bool {
    if a.year == 0 || b.year == 0 || a.year == b.year {
        return true;
    }
    let same_date = a.air_date.is_some() && a.air_date == b.air_date;
    let matched_by_ep = !a.seasons.is_empty()
        && !a.episodes.is_empty()
        && a.seasons == b.seasons
        && a.episodes == b.episodes;
    (same_date || matched_by_ep) && (a_year_from_date || b_year_from_date)
}

/// ReleaseName::SameRelease.
pub fn same_release(a_name: &[u8], b_name: &[u8]) -> bool {
    let (a, a_year_from_date) = parse_internal(a_name);
    let (b, b_year_from_date) = parse_internal(b_name);
    if a.group.is_empty() {
        return normalize(a_name) == normalize(b_name); // nothing to anchor on
    }
    if a.title != b.title
        || a.group != b.group
        || !episode_identity_matches(&a, &b)
        || a.repack != b.repack
        || a.proper != b.proper
        || a.hdr != b.hdr
    {
        return false;
    }
    if !years_compatible(&a, a_year_from_date, &b, b_year_from_date) {
        return false;
    }
    compatible(&a.resolution, &b.resolution)
        && compatible(&a.quality, &b.quality)
        && compatible(&a.codec, &b.codec)
        && compatible(&a.bit_depth, &b.bit_depth)
        && compatible(&a.audio, &b.audio)
        && compatible(&a.channels, &b.channels)
        && compatible(&a.network, &b.network)
        && compatible(&a.edition, &b.edition)
}

/// The DupeKey prefix of a group of copies joined by name (see [`group_key`]).
pub const GROUP_KEY_PREFIX: &[u8] = b"dupes:";

/// Strips what download managers and the NzbDir scanner add to the file name
/// of a copy, so copies of one release compare equal (see [`group_name`]).
/// Strict, so a number that is part of a title is never taken:
///
/// - the scanner's `.queued`, `.N.queued`, `.nzb.N` and repeated `.nzb` endings;
/// - a trailing `" (N)"` (browsers), always: it is never part of a release name;
/// - a trailing `_N`, `.N` or `-N` (any number of digits) only when what is
///   left ends in a scene group tag (a last word holding a `-` followed by a
///   word with a letter: `…REMUX-FraMeSToR_3434`, `…1080p-GRP_2`) AND the
///   name carries release markers (a year or a resolution, see
///   [`has_release_markers`]). `Iron-Man-3`, `Spider-Man.2`, `Toy-Story-3`,
///   `Movie.Part.2` and `DDP5.1` have no such tag or markers, so they stay.
///
/// A group whose own tag ends in a separator and digits (`-GRP_2`) can't be
/// told from a copy of `-GRP`; a group that ends in a digit without a
/// separator (`-D3FiL3D`, `-EPSiLON2`) is never touched. The web UI mirrors
/// this rule in `webui/dupegroup.js`.
pub fn strip_copy_suffix(name: &[u8]) -> Vec<u8> {
    let cut = without_password(name);
    let mut s = trim(&cut, b" \t\r\n").to_vec();
    loop {
        let before = s.len();
        if ends_icase(&s, b".queued") {
            s.truncate(s.len() - 7);
        }
        // ".nzb.2" (the scanner's ".nzb.2.queued" without ".queued")
        let digits = trailing_digits(&s);
        if digits > 0 && s.len() > digits + 1 && s[s.len() - digits - 1] == b'.' {
            let head_len = s.len() - digits - 1;
            if ends_icase(&s[..head_len], b".nzb") {
                s.truncate(head_len);
            }
        }
        if ends_icase(&s, b".nzb") {
            s.truncate(s.len() - 4);
        }
        if s.len() == before {
            break;
        }
    }
    loop {
        let before = s.len();
        // " (N)" or "(N)"
        if s.last() == Some(&b')') {
            let inner_len = s.len() - 1;
            let digits = trailing_digits(&s[..inner_len]);
            if digits > 0 && inner_len > digits && s[inner_len - digits - 1] == b'(' {
                s.truncate(inner_len - digits - 1);
                while s.last().is_some_and(|&b| c_space(b)) {
                    s.pop();
                }
            }
        }
        // "[<optional label> copy <digits>]" (e.g. "[NZBDAV copy 01]", "[NZBgeek copy 01]")
        if let Some(open) = trailing_bracket_copy_start(&s) {
            s.truncate(open);
            while s.last().is_some_and(|&b| c_space(b)) {
                s.pop();
            }
        }
        // "_N", ".N", "-N" after a scene group tag, in a name with release markers
        let digits = trailing_digits(&s);
        if digits > 0 && s.len() > digits + 1 {
            let rest_len = s.len() - digits - 1;
            let rest = &s[..rest_len];
            if matches!(s[rest_len], b'_' | b'.' | b'-')
                && ends_in_group_tag(rest)
                && has_release_markers(rest)
            {
                s.truncate(rest_len);
            }
        }
        if s.len() == before || s.is_empty() {
            break;
        }
    }
    s
}

/// The name without any `{{password}}` in it (NZBGet's convention for an
/// archive password in a file name): a password never reaches a group key, a
/// DupeKey or a log line.
pub fn without_password(name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len());
    let mut i = 0;
    while i < name.len() {
        if name[i..].starts_with(b"{{") {
            if let Some(end) = name[i + 2..].windows(2).position(|w| w == b"}}") {
                i += 2 + end + 2;
                continue;
            }
        }
        out.push(name[i]);
        i += 1;
    }
    out
}

/// A queue or file name as log lines and replies show it: without its
/// `{{password}}` ([`without_password`]).
pub fn log_name(name: &[u8]) -> Vec<u8> {
    without_password(name)
}

/// The words of each `{{password}}` in `name`, as [`group_name`] writes
/// them (lowercase, separator runs one dot).
fn password_words(name: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = name;
    while let Some(start) = rest.windows(2).position(|w| w == b"{{") {
        let inner = &rest[start + 2..];
        let Some(end) = inner.windows(2).position(|w| w == b"}}") else {
            break;
        };
        let words = dotted(&inner[..end]);
        if !words.is_empty() {
            out.push(words);
        }
        rest = &inner[end + 2..];
    }
    out
}

/// The group key to store instead of `key` for a download named `name`, when
/// `key` is a group key an earlier build made from the name with its
/// `{{password}}` in it (its words in the key, `dupes:movie.2024.grp.s3cret`):
/// the key [`group_key`] gives the name now. None for any other key: one
/// without the password's words, a client's key, or one already right.
pub fn rebuilt_group_key(name: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    if key.len() < GROUP_KEY_PREFIX.len() || !key[..GROUP_KEY_PREFIX.len()].eq_ignore_ascii_case(GROUP_KEY_PREFIX) {
        return None;
    }
    let words = password_words(name);
    if words.is_empty() {
        return None;
    }
    let fresh = group_key(name);
    if fresh.eq_ignore_ascii_case(key) {
        return None;
    }
    let mut body = b".".to_vec();
    body.extend(key[GROUP_KEY_PREFIX.len()..].iter().map(|&b| c_lower(b)));
    body.push(b'.');
    let holds = words.iter().any(|w| {
        let mut needle = b".".to_vec();
        needle.extend_from_slice(w);
        needle.push(b'.');
        body.windows(needle.len()).any(|x| x == needle.as_slice())
    });
    holds.then_some(fresh)
}

fn trailing_digits(text: &[u8]) -> usize {
    text.iter().rev().take_while(|&&b| ascii_digit(b)).count()
}

/// If `s` ends in a strict copy tag `[<optional label> copy <digits>]` (such as
/// `[NZBDAV copy 01]`, `[NZBgeek copy 01]`, `[NZB Planet copy 12]`, `[copy 01]`),
/// returns the index of its opening `[`. Non-copy bracket tags (`[1080p]`,
/// `[720p]`, `[2024]`, `[photocopy 01]`) return `None`.
fn trailing_bracket_copy_start(s: &[u8]) -> Option<usize> {
    if s.last() != Some(&b']') {
        return None;
    }
    let open = s[..s.len() - 1].iter().rposition(|&b| b == b'[')?;
    let body = &s[open + 1..s.len() - 1];
    if body.contains(&b']') {
        return None;
    }
    let inner = trim(body, b" \t\r\n");
    let digits = trailing_digits(inner);
    if digits == 0 || inner.len() <= digits {
        return None;
    }
    let mut before_digits = &inner[..inner.len() - digits];
    let len_with_space = before_digits.len();
    while before_digits.last().is_some_and(|&b| c_space(b)) {
        before_digits = &before_digits[..before_digits.len() - 1];
    }
    if before_digits.len() == len_with_space || !ends_icase(before_digits, b"copy") {
        return None;
    }
    let before_copy = &before_digits[..before_digits.len() - 4];
    if !before_copy.is_empty() && !before_copy.last().is_some_and(|&b| c_space(b)) {
        return None;
    }
    Some(open)
}

fn ends_icase(text: &[u8], suffix: &[u8]) -> bool {
    text.len() >= suffix.len() && text[text.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

/// Does the last word of `text` (after its last `.` or space) end in a scene
/// group tag: a `-` followed by a word of letters and digits with a letter
/// (`x264-GRP`, `REMUX-FraMeSToR`)?
fn ends_in_group_tag(text: &[u8]) -> bool {
    let word = match text.iter().rposition(|&b| b == b'.' || c_space(b)) {
        Some(p) => &text[p + 1..],
        None => text,
    };
    match word.iter().rposition(|&b| b == b'-') {
        Some(p) => {
            let tag = &word[p + 1..];
            !tag.is_empty() && tag.iter().all(|&b| c_alnum(b)) && tag.iter().any(|&b| c_alpha(b))
        }
        None => false,
    }
}

/// Does `text` carry release markers: a year (1900 to 2099), a resolution
/// (`1080p`, `720p`, `2160p`, `1080i`, `4k`, `8k`, `uhd`) or a season and
/// episode (`S01E02`) as a word of its own?
pub fn has_release_markers(text: &[u8]) -> bool {
    text.split(|&b| !c_alnum(b)).any(|word| {
        let w = lower(word);
        let year = w.len() == 4
            && w.iter().all(|&b| ascii_digit(b))
            && (w.starts_with(b"19") || w.starts_with(b"20"));
        let digits = w.iter().take_while(|&&b| ascii_digit(b)).count();
        let resolution = (3..=4).contains(&digits)
            && w.len() == digits + 1
            && matches!(w[digits], b'p' | b'i');
        let named = matches!(w.as_slice(), b"4k" | b"8k" | b"uhd");
        year || resolution || named || season_episode(&w).is_some()
    })
}

/// The name copies of one release share: the name without its copy suffix
/// ([`strip_copy_suffix`]), lowercase, every run of separators (spaces and
/// `. _ - ( ) [ ] { } + , '`) one dot. Nothing else is dropped: resolution,
/// source, codec, edition and group stay, bracketed ones too (`[1080p]`), so
/// the 720p and 1080p, REPACK and original, and two groups of one title never
/// share a name. Empty when nothing is left.
pub fn group_name(name: &[u8]) -> Vec<u8> {
    dotted(&strip_copy_suffix(name))
}

/// `text` lowercase with every run of [`group_name`]'s separators one dot,
/// none at either end.
fn dotted(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut separator = false;
    for &ch in text {
        if c_space(ch)
            || matches!(ch, b'.' | b'_' | b'-' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'+' | b',' | b'\'')
        {
            separator = true;
            continue;
        }
        if separator && !out.is_empty() {
            out.push(b'.');
        }
        separator = false;
        out.push(c_lower(ch));
    }
    out
}

/// The DupeKey of the group of copies named like `name`: `dupes:` and its
/// [`group_name`], or empty when the name has nothing to group by.
pub fn group_key(name: &[u8]) -> Vec<u8> {
    let g = group_name(name);
    if g.is_empty() {
        return Vec::new();
    }
    let mut key = GROUP_KEY_PREFIX.to_vec();
    key.extend_from_slice(&g);
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same cases run in `tests/webui/dupe-group.js` against the web UI's copy.
    #[test]
    fn copy_suffixes_strip_only_after_a_group_tag() {
        let base = b"Dune.Part.Two.2024.UHD.BluRay.2160p.TrueHD.Atmos.7.1.DV.HEVC.REMUX-FraMeSToR";
        let want = group_name(base);
        assert_eq!(
            want,
            b"dune.part.two.2024.uhd.bluray.2160p.truehd.atmos.7.1.dv.hevc.remux.framestor".to_vec()
        );
        for suffix in [
            ".nzb", " (1).nzb", "(12).nzb", "_1.nzb", "_14.nzb", "_3434.nzb", "-3.nzb", ".2.nzb",
            ".nzb.queued", ".nzb.2.queued", "_5.nzb.2.queued", "_1 (1).nzb", ".nzb.nzb", " (12)",
            "_1.nzb.2.queued",
        ] {
            let mut name = base.to_vec();
            name.extend_from_slice(suffix.as_bytes());
            assert_eq!(group_name(&name), want, "{suffix}");
        }
        assert_eq!(group_key(b"X.2024.1080p-GRP_2.nzb"), b"dupes:x.2024.1080p.grp".to_vec());
        // numbers that are part of a title stay
        for (name, kept) in [
            ("Iron-Man-3", "Iron-Man-3"),
            ("Iron-Man-3.nzb", "Iron-Man-3"),
            ("Spider-Man.2", "Spider-Man.2"),
            ("Toy-Story-3", "Toy-Story-3"),
            ("Movie.Part.2", "Movie.Part.2"),
            ("Movie.2024.1080p.DDP5.1", "Movie.2024.1080p.DDP5.1"),
            ("Show.S01E01-02", "Show.S01E01-02"),
            ("Movie.2024.1080p.H-264", "Movie.2024.1080p.H-264"),
            ("Movie.2024.1080p-GRP2", "Movie.2024.1080p-GRP2"),
            ("Movie.2024.1080p-D3FiL3D", "Movie.2024.1080p-D3FiL3D"),
            ("Movie.2024.1080p-EPSiLON2.nzb", "Movie.2024.1080p-EPSiLON2"),
            ("Movie_2", "Movie_2"),
            ("Movie.2024", "Movie.2024"),
            ("Some-Group_2", "Some-Group_2"),
            ("Movie.2024.1080p-GRP_2", "Movie.2024.1080p-GRP"),
            ("Movie.2024.1080p-GRP_2 (3)", "Movie.2024.1080p-GRP"),
            ("Movie.2024.1080p-GRP.1234", "Movie.2024.1080p-GRP"),
            ("Movie.2024.1080p-GRP-2", "Movie.2024.1080p-GRP"),
            ("[Erai-raws] Show - 01 [1080p] (1)", "[Erai-raws] Show - 01 [1080p]"),
            // Bracketed copy tags strip cleanly while non-copy brackets stay intact
            ("Movie.2022.2160p-FraMeSToR [NZBDAV copy 01]", "Movie.2022.2160p-FraMeSToR"),
            ("Movie.2022.2160p-FraMeSToR [NZBgeek copy 01]", "Movie.2022.2160p-FraMeSToR"),
            ("Movie.2022.2160p-FraMeSToR [DrunkenSlug copy 02]", "Movie.2022.2160p-FraMeSToR"),
            ("Movie.2022.2160p-FraMeSToR [NZB Planet copy 12]", "Movie.2022.2160p-FraMeSToR"),
            ("Movie.2022.2160p-FraMeSToR [copy 01]", "Movie.2022.2160p-FraMeSToR"),
            ("Movie.2022.2160p-FraMeSToR [NZBgeek copy 01] (2).nzb.queued", "Movie.2022.2160p-FraMeSToR"),
            ("[Erai-raws] Show - 01 [1080p]", "[Erai-raws] Show - 01 [1080p]"),
            ("[Erai-raws] Show - 01 [720p]", "[Erai-raws] Show - 01 [720p]"),
            ("Movie.2024 [2024]", "Movie.2024 [2024]"),
            ("Movie.2024 [photocopy 01]", "Movie.2024 [photocopy 01]"),
            ("Movie.2024 [NZBgeek copy]", "Movie.2024 [NZBgeek copy]"),
            ("Movie.2024 [NZBgeek copy01]", "Movie.2024 [NZBgeek copy01]"),
        ] {
            assert_eq!(strip_copy_suffix(name.as_bytes()), kept.as_bytes().to_vec(), "{name}");
        }
        assert_eq!(
            group_key(b"Top.Gun.Maverick.2022.2160p-FraMeSToR [NZBgeek copy 01].nzb"),
            group_key(b"Top.Gun.Maverick.2022.2160p-FraMeSToR [DrunkenSlug copy 02].nzb")
        );
        assert_eq!(
            group_key(b"Top.Gun.Maverick.2022.2160p-FraMeSToR [NZBDAV copy 01].nzb"),
            group_key(b"Top.Gun.Maverick.2022.2160p-FraMeSToR [NZB Planet copy 12].nzb")
        );
        // different releases never share a group
        for (a, b) in [
            ("Dune.2021.BluRay.1080p.TrueHD.Atmos.7.1.AVC.REMUX-FraMeSToR.nzb",
             "Dune.Part.Two.2024.BluRay.1080p.TrueHD.Atmos.7.1.AVC.REMUX-FraMeSToR.nzb"),
            ("[Erai-raws] Show - 01 [1080p].nzb", "[Erai-raws] Show - 01 [720p].nzb"),
            ("Movie.2024.1080p.WEB-DL.x264-GRP.nzb", "Movie.2024.REPACK.1080p.WEB-DL.x264-GRP.nzb"),
            ("Movie.2024.1080p.WEB-DL.x264-GRP.nzb", "Movie.2024.1080p.WEB-DL.x264-OTHER.nzb"),
            ("Iron-Man-3.nzb", "Iron-Man.nzb"),
            ("Spider-Man.2.nzb", "Spider-Man.nzb"),
            ("Toy-Story-3.nzb", "Toy-Story.nzb"),
            ("Dune.Part.Two.2024.UHD.BluRay.2160p.TrueHD.Atmos.7.1.DV.HEVC.REMUX-FraMeSToR.nzb",
             "Dune.Part.Two.2024.BluRay.1080p.TrueHD.Atmos.7.1.AVC.REMUX-FraMeSToR.nzb"),
        ] {
            assert_ne!(group_key(a.as_bytes()), group_key(b.as_bytes()), "{a} vs {b}");
        }
        assert!(group_key(b"").is_empty());
        assert!(group_key(b"(1).nzb").is_empty());
        assert_eq!(
            group_key(b"Dune.2021.BluRay.1080p.TrueHD.Atmos.7.1.AVC.REMUX-FraMeSToR_3.nzb"),
            b"dupes:dune.2021.bluray.1080p.truehd.atmos.7.1.avc.remux.framestor".to_vec()
        );
    }

    /// Review C: a `{{password}}` in a file name never reaches a group key.
    #[test]
    fn a_password_in_the_name_never_reaches_the_key() {
        let key = group_key(b"Movie.2024.1080p-GRP{{s3cret}}.nzb");
        assert_eq!(key, b"dupes:movie.2024.1080p.grp".to_vec());
        assert!(!String::from_utf8_lossy(&key).contains("s3cret"));
        assert_eq!(group_key(b"Movie.2024.1080p-GRP{{s3cret}}_2.nzb"), key);
        assert_eq!(without_password(b"A{{x}}B{{y}}"), b"AB".to_vec());
        assert_eq!(without_password(b"A{{unclosed"), b"A{{unclosed".to_vec());
        assert_eq!(log_name(b"Movie.2024-GRP{{s3cret}}"), b"Movie.2024-GRP".to_vec());
        // a bare season is a release marker too (review D, as in the web UI)
        assert_eq!(strip_copy_suffix(b"Show.S01.COMPLETE-GRP_2"), b"Show.S01.COMPLETE-GRP".to_vec());
    }

    /// A group key an earlier build stored with the password's words in it
    /// (it read `{ }` as separators: `dupes:movie.2024.1080p.grp.s3cret`) is
    /// rebuilt from the name; a right key, a client's key, a key without the
    /// password, and a name without one are left alone.
    #[test]
    fn an_old_key_with_the_password_is_rebuilt() {
        let name = b"Movie.2024.1080p-GRP{{s3cret}}";
        let old = b"dupes:movie.2024.1080p.grp.s3cret";
        assert_eq!(rebuilt_group_key(name, old), Some(b"dupes:movie.2024.1080p.grp".to_vec()));
        assert_eq!(rebuilt_group_key(b"Movie.2024.1080p-GRP{{s3cret}}_2", b"DUPES:Movie.2024.1080p.GRP.S3cret"),
            Some(b"dupes:movie.2024.1080p.grp".to_vec()));
        // a password with spaces and dots, in the middle of the name
        assert_eq!(rebuilt_group_key(b"Show.S01E01.{{my pass.1}}.720p-GRP", b"dupes:show.s01e01.my.pass.1.720p.grp"),
            Some(b"dupes:show.s01e01.720p.grp".to_vec()));
        assert_eq!(rebuilt_group_key(name, b"dupes:movie.2024.1080p.grp"), None);
        assert_eq!(rebuilt_group_key(name, b"imdb:tt123.s3cret"), None);
        // another copy's key the item joined (no password words): kept
        assert_eq!(rebuilt_group_key(name, b"dupes:movie.2024.1080p.other"), None);
        assert_eq!(rebuilt_group_key(b"Movie.2024.1080p-GRP", old), None);
        // a password word only as part of another word is no match
        assert_eq!(rebuilt_group_key(b"Movie.2024-GRP{{grp}}", b"dupes:movie.2024.grpx"), None);
    }

    /// The release parser takes the group from a name with a copy suffix as
    /// from the name without it; titles with numbers keep them.
    #[test]
    fn copy_suffix_never_hides_the_group() {
        let base = parse(b"Dune.Part.Two.2024.UHD.BluRay.2160p.TrueHD.Atmos.7.1.DV.HEVC.REMUX-FraMeSToR");
        assert_eq!(base.group, b"framestor".to_vec());
        for suffix in ["_3434", " (12)", "_1.nzb.2.queued"] {
            let name = format!("Dune.Part.Two.2024.UHD.BluRay.2160p.TrueHD.Atmos.7.1.DV.HEVC.REMUX-FraMeSToR{suffix}");
            assert_eq!(parse(name.as_bytes()), base, "{suffix}");
        }
        assert_eq!(parse(b"Iron-Man-3").title, parse(b"Iron-Man-3.nzb").title);
        assert!(!parse(b"Spider-Man.2").title.is_empty());
    }

    #[test]
    fn cleans_extensions_tags_and_junk() {
        assert_eq!(
            clean(b"[01/17] \"Show.S01E02.1080p.WEB-GRP.part01.rar\" yEnc"),
            b"\"Show.S01E02.1080p.WEB-GRP.part01.rar\" yEnc".to_vec()
        );
        assert_eq!(
            clean(b"Show.S01E02.1080p.WEB-GRP.mkv"),
            b"Show.S01E02.1080p.WEB-GRP".to_vec()
        );
        assert_eq!(
            clean(b"Show.S01E02.H.265-GRP-xpost"),
            b"Show.S01E02.H.265-GRP".to_vec()
        );
        assert_eq!(
            clean(b"Show.S01E02-GRP.7z.001"),
            b"Show.S01E02-GRP".to_vec()
        );
        assert_eq!(clean(b"Show-GRP-rakuvFIN_sample"), b"Show-GRP".to_vec());
    }

    #[test]
    fn parses_attributes() {
        let a = parse(b"Show.S01E02.Title.2160p.WEB-DL.DDP5.1.Atmos.DV.H.265-GRP");
        assert_eq!(a.title, b"show".to_vec());
        assert_eq!(a.group, b"grp".to_vec());
        assert_eq!((a.seasons, a.episodes), (vec![1], vec![2]));
        assert!(a.hdr.contains(b"dv".as_slice()) && a.codec.contains(b"hevc".as_slice()));
        assert!(a.channels.contains(b"5.1".as_slice()) && a.audio.contains(b"atmos".as_slice()));
    }

    #[test]
    fn expands_episode_ranges() {
        assert_eq!(parse(b"Show.S01E01-E03.1080p-GRP").episodes, vec![1, 2, 3]);
        assert_eq!(parse(b"Show.S01E01-2023.1080p-GRP").episodes, vec![1]);
    }

    #[test]
    fn short_query_and_same_release() {
        assert_eq!(
            short_query(b"Lucifer.S02E14.Candy.Morningstar.1080p.DTS-HD.MA.5.1.AVC.REMUX-FraMeST"),
            b"lucifer s02e14 1080p".to_vec()
        );
        assert_eq!(
            short_query(b"Some.Movie.2020.Extended.2160p.UHD-GRP"),
            b"some movie 2020 2160p".to_vec()
        );
        assert_eq!(short_query(b"NoMarkers-GRP"), b"".to_vec());
        assert!(same_release(
            b"Show.S01E02.1080p.WEB.H264-GRP",
            b"Show S01E02 1080p WEB-DL x264-GRP"
        ));
        assert!(!same_release(
            b"Show.S01E02.1080p.WEB.H264-GRP",
            b"Show.S01E02.1080p.WEB.H264-OTHER"
        ));

        let short_tsv = include_str!("../../tests/testdata/dupesearch/short_query.tsv");
        for line in short_tsv.lines() {
            let fields: Vec<&str> = line.split('\t').collect();
            assert_eq!(fields.len(), 2);
            assert_eq!(short_query(fields[0].as_bytes()), fields[1].as_bytes());
        }
    }

    #[test]
    fn normalize_and_matching_vectors() {
        assert_eq!(
            normalize(b"Lucifer S02E14 1080p BluRay x264-DEFLATE.nzb"),
            b"lucifer.s02e14.1080p.bluray.x264.deflate"
        );
        assert_eq!(
            normalize(b"Some.Movie.2020.1080p.WEB-DL-GRP-xpost [nzbgeek].nzb"),
            b"some.movie.2020.1080p.web.dl.grp"
        );
        assert_eq!(normalize(b"A_B--C.mkv"), b"a.b.c");
        assert_eq!(
            normalize(b"Show.S01E01.1080p.WEB.H264-GRP"),
            b"show.s01e01.1080p.web.h264.grp"
        );
        assert_eq!(
            normalize(b"Movie.2020.1080p.WEB.DDP5.1.H.265"),
            b"movie.2020.1080p.web.ddp5.1.h.265"
        );
        assert_eq!(
            normalize(b"Movie.2020.1080p.WEB-GRP.mkv.001"),
            b"movie.2020.1080p.web.grp"
        );

        let luc = "Lucifer.S02E14.Candy.Morningstar.1080p.DTS-HD.MA.5.1.AVC.REMUX-FraMeSToR";
        assert!(same_release(
            luc.as_bytes(),
            b"Lucifer S02E14 Candy Morningstar 1080p DTS-HD MA 5 1 AVC REMUX-FraMeSToR"
        ));
        assert!(same_release(
            luc.as_bytes(),
            b"lucifer.s02e14.candy.morningstar.1080p.dts-hd.ma.5.1.avc.remux-framestor.mkv"
        ));
        assert!(!same_release(
            luc.as_bytes(),
            luc.replacen("FraMeSToR", "EPSiLON", 1).as_bytes()
        ));
        assert!(!same_release(
            luc.as_bytes(),
            luc.replacen("1080p", "2160p", 1).as_bytes()
        ));
        assert!(!same_release(
            luc.as_bytes(),
            luc.replacen("S02E14", "S02E15", 1).as_bytes()
        ));
        assert!(!same_release(
            luc.as_bytes(),
            luc.replacen("1080p", "REPACK.1080p", 1).as_bytes()
        ));
        assert!(!same_release(
            luc.as_bytes(),
            luc.replacen("DTS-HD.MA.5.1", "DDP5.1", 1).as_bytes()
        ));
        assert!(!same_release(
            b"Movie.2020.1080p.BluRay.x264-GRP",
            b"Movie.2021.1080p.BluRay.x264-GRP"
        ));
        assert!(!same_release(
            b"Show.S01E01.1080p.NF.WEB-DL.DDP5.1.H.264-GRP",
            b"Show.S01E01.1080p.AMZN.WEB-DL.DDP5.1.H.264-GRP"
        ));
        assert!(same_release(
            luc.as_bytes(),
            b"Lucifer.S02E14.1080p.BluRay.REMUX.AVC-FraMeSToR"
        ));
        assert!(!same_release(luc.as_bytes(), b"Lucifer.S02E14.1080p.REMUX"));

        let hdr_a = b"Shrinking.S02E06.2160p.ATVP.WEB-DL.DDPA5.1.HDR.DV.HEVC-NTb";
        assert!(same_release(
            hdr_a,
            b"Shrinking.S02E06.In.a.Lonely.Place.2160p.ATVP.WEB-DL.DDP5.1.DV.HDR.H.265-NTb"
        ));
        assert!(!same_release(
            hdr_a,
            b"Shrinking.S02E06.In.a.Lonely.Place.2160p.ATVP.WEB-DL.DDP5.1.H.265-NTb"
        ));
        assert!(!same_release(
            hdr_a,
            b"Shrinking.S02E06.In.a.Lonely.Place.2160p.ATVP.WEB-DL.DDP5.1.DV.H.265-NTb"
        ));
        assert!(same_release(
            b"Shrinking.S01E10.Closure.2160p.ATVP.WEB-DL.DDP5.1.DoVi.H.265-NTb",
            b"Shrinking S01E10 Closure 2160p ATVP WEB-DL DDP5 1 DV H 265-NTb"
        ));

        assert!(!same_release(
            b"Movie.2020.1080p.WEB.DDP5.1.H.264",
            b"Movie.2020.1080p.WEB.DDP5.1.H.265"
        ));
        assert!(!same_release(
            b"Movie.2020.1080p.WEB.DDP5.1.H.264-GRP",
            b"Movie.2020.1080p.WEB.DDP5.1.H.265-GRP"
        ));
        assert!(same_release(
            b"Movie.2020.1080p.WEB.DDP5.1.H.265-GRP",
            b"Movie 2020 1080p WEB DDP5 1 x265-GRP"
        ));

        assert!(readable(b"Lucifer.S02E14.1080p.WEB.H264-GRP.mkv"));
        assert!(!readable(b"53a9sd8antphskzkulcik6yrrktj1qft.7z.001"));
        assert!(!readable(b"e630b420289687dc3c66cc3274207902.part01.rar"));

        assert_eq!(
            parse(b"Show.S01E01-E02.1080p.WEB.h264-GRP").episodes,
            vec![1, 2]
        );
        assert_eq!(
            parse(b"Show.S01E01-02.1080p.WEB.h264-GRP").episodes,
            vec![1, 2]
        );
        assert!(!same_release(
            b"Show.S01E01-E02.1080p.WEB.h264-GRP",
            b"Show.S01E01.1080p.WEB.h264-GRP"
        ));
        assert!(same_release(
            b"Show.S01E01-E02.1080p.WEB.h264-GRP",
            b"Show.S01E01E02.1080p.WEB.h264-GRP"
        ));
        let yr = parse(b"Show.S01E01-2023.1080p.WEB.h264-GRP");
        assert_eq!((yr.episodes, yr.year), (vec![1], 2023));
        assert_eq!(
            parse(b"Show.S01E05-03.1080p.WEB.h264-GRP").episodes,
            vec![5]
        );
        assert_eq!(parse(b"Show.S01E01-E02").episodes, vec![1, 2]);
        assert_eq!(parse(b"Show.S01E01-E02.1080p").episodes, vec![1, 2]);

        assert!(!same_release(
            b"Show.S01E01.REPACK2.1080p.WEB.h264-GRP",
            b"Show.S01E01.1080p.WEB.h264-GRP"
        ));
        assert!(!same_release(
            b"Show.S01E01.PROPER2.1080p.WEB.h264-GRP",
            b"Show.S01E01.1080p.WEB.h264-GRP"
        ));
        assert!(parse(b"Show.S01E01.RERIP3.1080p.WEB.h264-GRP").repack);
        assert!(same_release(
            b"Show.S01E01.REPACK2.1080p.WEB.h264-GRP",
            b"Show S01E01 REPACK2 1080p WEB h264-GRP"
        ));

        for name in [
            b"Movie.2020.2160p.DolbyVision.WEB.h265-GRP".as_slice(),
            b"Movie.2020.2160p.Dolby-Vision.WEB.h265-GRP",
            b"Movie.2020.2160p.Dolby_Vision.WEB.h265-GRP",
            b"Movie 2020 2160p Dolby Vision WEB h265-GRP",
        ] {
            assert_eq!(parse(name).hdr, BTreeSet::from([b"dv".to_vec()]));
            assert!(same_release(name, b"Movie.2020.2160p.DV.WEB.h265-GRP"));
            assert!(!same_release(name, b"Movie.2020.2160p.WEB.h265-GRP"));
        }

        assert!(!same_release(
            b"2001.A.Space.Odyssey.1968.1080p.BluRay.x264-GRP",
            b"2001.Maniacs.2005.1080p.BluRay.x264-GRP"
        ));
        let odyssey = parse(b"2001.A.Space.Odyssey.1968.1080p.BluRay.x264-GRP");
        assert_eq!(
            (odyssey.title, odyssey.year),
            (b"2001aspaceodyssey".to_vec(), 1968)
        );
        let war = parse(b"1917.2019.1080p.BluRay.x264-GRP");
        assert_eq!((war.title, war.year), (b"1917".to_vec(), 2019));
        assert_eq!(parse(b"2012.1080p.BluRay.x264-GRP").title, b"2012");
        assert!(readable(b"1917.2019.1080p.BluRay.x264-GRP.mkv"));
        assert!(!same_release(
            b"1917.2019.1080p.BluRay.x264-GRP",
            b"2012.2009.1080p.BluRay.x264-GRP"
        ));
        let show = parse(b"The.Paper.2025.S01E01.1080p.WEB.h264-GRP");
        assert_eq!((show.title, show.year), (b"thepaper".to_vec(), 2025));

        assert!(!same_release(
            b"Show.S01E01.1080i.HDTV.h264-GRP",
            b"Show.S01E01.1080p.HDTV.h264-GRP"
        ));
        assert!(same_release(
            b"Show.S01E01.1080i.HDTV.h264-GRP",
            b"Show S01E01 1080i HDTV h264-GRP"
        ));

        let matching_tsv = include_str!("../../tests/testdata/dupesearch/release_matching.tsv");
        let lines: Vec<&str> = matching_tsv.lines().collect();
        assert_eq!(lines.len(), 144);
        for line in lines {
            let row: Vec<&str> = line.split('\t').collect();
            assert_eq!(row.len(), 4);
            let expected = row[2] == "1";
            assert_eq!(same_release(row[0].as_bytes(), row[1].as_bytes()), expected);
            assert_eq!(normalize(row[1].as_bytes()), row[3].as_bytes());
        }
    }

    #[test]
    fn dated_episodes_parse_match_query_and_encode() {
        let ep_a = b"The.Daily.Show.2026.11.16.Adam.Ad-Rock.Horovitz.1080p.WEB.h264-EDITH";
        let ep_b = b"The.Daily.Show.2026.11.19.Gemma.Chan.1080p.WEB.h264-EDITH";

        // Parse air_date, title, and year across '.', '-', '_', and space separators
        for variant in [
            ep_a.as_slice(),
            b"The.Daily.Show.2026-11-16.Adam.Ad-Rock.Horovitz.1080p.WEB.h264-EDITH",
            b"The_Daily_Show_2026_11_16_Adam_Ad-Rock_Horovitz_1080p_WEB_h264-EDITH",
            b"The Daily Show 2026 11 16 Adam Ad-Rock Horovitz 1080p WEB h264-EDITH",
        ] {
            let a = parse(variant);
            assert_eq!(a.title, b"thedailyshow", "{:?}", std::str::from_utf8(variant));
            assert_eq!(a.year, 2026);
            assert_eq!(a.air_date, Some((2026, 11, 16)));
            assert_eq!(a.group, b"edith");
            assert!(same_release(ep_a, variant));
            assert!(same_release(variant, ep_a));
        }

        // Bare hyphen-dated name without a group tag does not chop "-16" as a group
        let bare_iso = parse(b"The.Daily.Show.2026-11-16");
        assert_eq!(bare_iso.title, b"thedailyshow");
        assert_eq!(bare_iso.year, 2026);
        assert_eq!(bare_iso.air_date, Some((2026, 11, 16)));
        assert!(bare_iso.group.is_empty());
        assert_eq!(
            parse(b"The.Daily.Show.2026-11-16.mkv").air_date,
            Some((2026, 11, 16))
        );

        // Two different episodes of a daily show never compare equal
        assert!(!same_release(ep_a, ep_b));
        assert!(!same_release(ep_b, ep_a));
        assert!(!same_release(
            b"Show.Name.2026.11.16.1080p.WEB.h264-GRP",
            b"Show.Name.2026.11.19.1080p.WEB.h264-GRP"
        ));

        // Same dated episode with copy suffixes, different indexer spelling, or omitted guest matches
        for copy in [
            b"The.Daily.Show.2026.11.16.Adam.Ad-Rock.Horovitz.1080p.WEB.h264-EDITH_2.nzb".as_slice(),
            b"The.Daily.Show.2026.11.16.Adam.Ad-Rock.Horovitz.1080p.WEB.h264-EDITH (1).nzb",
            b"The Daily Show 2026-11-16 Adam Ad-Rock Horovitz 1080p WEB H 264-EDITH",
            b"The.Daily.Show.2026.11.16.1080p.WEB.h264-EDITH",
        ] {
            assert!(same_release(ep_a, copy), "{:?}", std::str::from_utf8(copy));
            assert!(same_release(copy, ep_a), "{:?}", std::str::from_utf8(copy));
        }

        // Mixed SxxEyy + air_date cases
        let mixed_a = b"The.Daily.Show.S31E134.2026.11.16.Adam.Ad-Rock.Horovitz.1080p.WEB.h264-EDITH";
        let mixed_a_rev = b"The.Daily.Show.2026.11.16.S31E134.Adam.Ad-Rock.Horovitz.1080p.WEB.h264-EDITH";
        let se_only_a = b"The.Daily.Show.S31E134.1080p.WEB.h264-EDITH";
        let mixed_b_date = b"The.Daily.Show.S31E134.2026.11.19.1080p.WEB.h264-EDITH";
        let mixed_b_ep = b"The.Daily.Show.S31E135.2026.11.16.1080p.WEB.h264-EDITH";
        let undated = b"The.Daily.Show.2026.1080p.WEB.h264-EDITH";
        let season_pack = b"The.Daily.Show.S31.1080p.WEB.h264-EDITH";
        let season_dated = b"The.Daily.Show.S31.2026.11.16.1080p.WEB.h264-EDITH";

        let ma = parse(mixed_a);
        assert_eq!((ma.seasons, ma.episodes, ma.air_date), (vec![31], vec![134], Some((2026, 11, 16))));
        assert!(same_release(mixed_a, ep_a));
        assert!(same_release(ep_a, mixed_a));
        assert!(same_release(mixed_a_rev, ep_a));
        assert!(same_release(mixed_a, se_only_a));
        assert!(same_release(se_only_a, mixed_a));
        assert!(!same_release(mixed_a, ep_b));
        assert!(!same_release(mixed_a, mixed_b_date));
        assert!(!same_release(mixed_a, mixed_b_ep));
        assert!(!same_release(ep_a, se_only_a));
        assert!(!same_release(se_only_a, ep_a));
        assert!(!same_release(ep_a, undated));
        assert!(!same_release(undated, ep_a));
        assert!(!same_release(season_dated, season_pack));
        assert!(!same_release(season_pack, season_dated));

        // Premiere year + air date matches date-only / mixed SxxEyy+date, while differing explicit premiere years reject
        let premiere_dated = b"The.Daily.Show.1996.2026.11.16.1080p.WEB.h264-EDITH";
        let premiere_other = b"The.Daily.Show.2020.2026.11.16.1080p.WEB.h264-EDITH";
        let premiere_se_only = b"The.Daily.Show.1996.S31E134.1080p.WEB.h264-EDITH";
        let premiere_se_dated = b"The.Daily.Show.1996.S31E134.2026.11.16.1080p.WEB.h264-EDITH";
        let premiere_other_se = b"The.Daily.Show.2020.S31E134.1080p.WEB.h264-EDITH";
        let pd = parse(premiere_dated);
        assert_eq!((pd.title, pd.year, pd.air_date), (b"thedailyshow".to_vec(), 1996, Some((2026, 11, 16))));
        assert!(same_release(premiere_dated, ep_a));
        assert!(same_release(ep_a, premiere_dated));
        assert!(same_release(premiere_se_only, mixed_a));
        assert!(same_release(mixed_a, premiere_se_only));
        assert!(!same_release(premiere_dated, premiere_other));
        assert!(!same_release(premiere_se_dated, premiere_other_se));
        assert!(!same_release(premiere_dated, ep_b));
        // Explicit premiere year numerically equal to the air-date year stays explicit
        let explicit_same_year = b"Show.2026.2026.11.16.1080p.WEB.h264-GRP";
        let explicit_diff_year = b"Show.2020.2026.11.16.1080p.WEB.h264-GRP";
        let inferred_same_year = b"Show.2026.11.16.1080p.WEB.h264-GRP";
        assert!(!parse_internal(explicit_same_year).1);
        assert!(parse_internal(inferred_same_year).1);
        assert!(!same_release(explicit_same_year, explicit_diff_year));
        assert!(!same_release(explicit_diff_year, explicit_same_year));
        assert!(same_release(explicit_same_year, inferred_same_year));
        assert!(same_release(inferred_same_year, explicit_same_year));

        // Non-date names and invalid dates must not be read as air dates
        for non_date in [
            b"Movie.2012.2009.1080p.BluRay.x264-GRP".as_slice(),
            b"2001.A.Space.Odyssey.1968.1080p.BluRay.x264-GRP",
            b"2001.01.02.Movie.1080p.BluRay.x264-GRP",
            b"Show.2026.S01E02.1080p.WEB.h264-GRP",
            b"Show.2026.1.5.1080p.WEB.h264-GRP",
            b"Movie.2020.5.1.1080p.WEB.h264-GRP",
            b"Show.2026.13.01.1080p.WEB.h264-GRP",
            b"Show.2026.00.15.1080p.WEB.h264-GRP",
            b"Show.2026.11.00.1080p.WEB.h264-GRP",
            b"Show.2026.11.32.1080p.WEB.h264-GRP",
            b"Show.2026.11-16.1080p.WEB.h264-GRP",
            b"Movie (2020) 05 12 1080p WEB h264-GRP",
            b"Movie.2020.1080p.WEB.h264.2024.05.01-GRP",
            b"The.Daily.Show.20261116.1080p.WEB.h264-EDITH",
        ] {
            assert_eq!(
                parse(non_date).air_date,
                None,
                "unexpected air_date for {:?}",
                std::str::from_utf8(non_date)
            );
        }
        assert_eq!(parse(b"Movie.2012.2009.1080p.BluRay.x264-GRP").year, 2012);
        assert_eq!(parse(b"Show.2026.S01E02.1080p.WEB.h264-GRP").year, 2026);
        assert_eq!(parse(b"Movie.2020.5.1.1080p.WEB.h264-GRP").year, 2020);

        // short_query keeps full YYYY MM DD for dated episodes (including after premiere/leading years)
        assert_eq!(
            short_query(ep_a),
            b"the daily show 2026 11 16 1080p".to_vec()
        );
        assert_eq!(
            short_query(b"The.Daily.Show.2026-11-16.Adam.Ad-Rock.Horovitz.1080p.WEB.h264-EDITH"),
            b"the daily show 2026 11 16 1080p".to_vec()
        );
        assert_eq!(
            short_query(b"The.Daily.Show.1996.2026.11.16.Adam.1080p.WEB.h264-EDITH"),
            b"the daily show 1996 2026 11 16 1080p".to_vec()
        );
        assert_eq!(
            short_query(b"2020.2026.11.16.Some.Story.1080p.WEB.h264-GRP"),
            b"2020 2026 11 16 1080p".to_vec()
        );
        assert_eq!(
            short_query(b"Show.2026.1.5.1080p.WEB.h264-GRP"),
            b"show 2026 1080p".to_vec()
        );
        assert_eq!(
            short_query(b"Movie (2020) 05 12 1080p WEB h264-GRP"),
            b"movie 2020 1080p".to_vec()
        );
        assert_eq!(
            short_query(b"Movie.2012.2009.1080p.BluRay.x264-GRP"),
            b"movie 2012 1080p".to_vec()
        );

        // group_key separates different dates, normalizes separators, and keeps bare YYYY-MM-DD intact
        assert_ne!(group_key(ep_a), group_key(ep_b));
        assert_ne!(
            group_key(b"Show.Name.2026.11.16.1080p.WEB.h264-GRP.nzb"),
            group_key(b"Show.Name.2026.11.19.1080p.WEB.h264-GRP.nzb")
        );
        assert_eq!(
            group_key(b"The.Daily.Show.2026.11.16.Adam.Ad-Rock.Horovitz.1080p.WEB.h264-EDITH.nzb"),
            group_key(b"The.Daily.Show.2026-11-16.Adam.Ad-Rock.Horovitz.1080p.WEB.h264-EDITH_2.nzb")
        );
        assert_eq!(
            group_key(b"The.Daily.Show.2026.11.16.Adam.Ad-Rock.Horovitz.1080p.WEB.h264-EDITH.nzb"),
            group_key(b"The_Daily_Show_2026_11_16_Adam_Ad-Rock_Horovitz_1080p_WEB_h264-EDITH (1).nzb")
        );
        assert_eq!(
            strip_copy_suffix(b"The.Daily.Show.2026-11-16.nzb"),
            b"The.Daily.Show.2026-11-16".to_vec()
        );
    }
}
