//! Rust port of hot-path stream repair and container content mapping logic:
//! - `DupeStreamRepair`: `IsStreamEligible`, `ComputeHoles`, `TotalSize`, `IntersectsAny`,
//!   `EstimateDonorRanges`, `SelectProbeParts`, `SubtractCovered`, `VolumeSetKey`,
//!   `DecodedSizePlausible`, `SuffixKey`, `VolumeKey`, `ExceedsDecompressCap`
//! - `ContentMap` & `ContentMapper`: `CompositeSource::ToMembers`, `HoledSource::Read` check,
//!   `ContentMap::MapToInner`, `ContentMap::MapFromInner`, `ContentMap::MapCipherRange`,
//!   `ContentMapper::GroupSets`, `ContentMapper::CoalesceRanges`,
//!   `ContentMapper::BuildZipMap`, `ContentMapper::BuildSevenZipMap`.

use crate::dupefallback::NzbgetRsByteRange;
use crate::releasename::lower as c_lower_bytes;
use crate::status::NzbParStatus;

pub const MAX_DECOMPRESS_BYTES: i64 = 16 * 1024 * 1024 * 1024;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NzbgetRsContentRun {
    pub inner_offset: i64,
    pub member_index: i32,
    pub member_offset: i64,
    pub size: i64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NzbgetRsMemberRange {
    pub member_index: i32,
    pub offset: i64,
    pub size: i64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NzbgetRsGroupedSet {
    pub format: i32,
    pub member_start: usize,
    pub member_count: usize,
}

pub const FORMAT_BARE: i32 = 0;
pub const FORMAT_SPLIT: i32 = 1;
pub const FORMAT_RAR: i32 = 2;
pub const FORMAT_ZIP: i32 = 3;
pub const FORMAT_SEVEN_ZIP: i32 = 4;

fn base_file_name(path: &[u8]) -> &[u8] {
    let off = crate::paths::base_file_name(path);
    &path[off..]
}

#[inline]
fn range_end(r: NzbgetRsByteRange) -> i64 {
    r.offset.wrapping_add(r.size)
}

#[inline]
fn ranges_intersect(r1: NzbgetRsByteRange, r2: NzbgetRsByteRange) -> bool {
    r1.offset < range_end(r2) && r2.offset < range_end(r1)
}

/// `DupeStreamRepair::IsStreamEligible`: checks whether `filename` ends with a directly
/// posted media container extension.
pub fn is_stream_eligible(filename: &[u8]) -> bool {
    if filename.is_empty() {
        return false;
    }
    let Some(dot) = filename.iter().rposition(|&b| b == b'.') else {
        return false;
    };
    let ext = c_lower_bytes(&filename[dot..]);
    const MEDIA_EXTS: &[&[u8]] = &[
        b".mkv", b".mp4", b".m4v", b".avi", b".ts", b".mov", b".wmv", b".mpg", b".mpeg", b".webm",
    ];
    MEDIA_EXTS.iter().any(|&m| ext.as_slice() == m)
}

/// A stored archive that may itself hold the media file: `ContentMapper` maps through it
/// (a file in a RAR in a 7z, and so on) to reach the payload.
pub fn is_nested_container_name(filename: &[u8]) -> bool {
    let Some(dot) = filename.iter().rposition(|&b| b == b'.') else {
        return false;
    };
    let ext = c_lower_bytes(&filename[dot..]);
    const CONTAINER_EXTS: &[&[u8]] = &[b".rar", b".7z", b".zip"];
    CONTAINER_EXTS.iter().any(|&m| ext.as_slice() == m)
}

/// Which stored file of a container a one-layer content map is built for, and what the
/// container holds. By default the biggest file is mapped and must be a media file or a
/// stored archive; `ContentMapper` sets `nested` to see every stored file (so it can follow
/// a volume set kept inside the container) and `want` to map one of them by name.
#[derive(Default, Debug)]
pub struct LayerPick {
    /// Map the file with this base name and size instead of the biggest one. The size is
    /// part of the identity: two files of one name can sit in different folders.
    pub want: Option<(Vec<u8>, i64)>,
    /// Leave the choice of what the inner file may be to the caller and fill `files`.
    pub nested: bool,
    /// Base name and size of every stored file found (when `nested`).
    pub files: Vec<(Vec<u8>, i64)>,
    /// What `files` already holds, so listing a big container stays linear.
    seen: std::collections::HashSet<(Vec<u8>, i64)>,
}

impl LayerPick {
    fn checks_name(&self) -> bool {
        !self.nested && self.want.is_none()
    }

    fn wants(&self, base_name: &[u8], size: i64) -> bool {
        self.want.as_ref().is_some_and(|(name, want_size)| {
            *want_size == size && locale_casecmp(name, base_name) == std::cmp::Ordering::Equal
        })
    }

    fn note(&mut self, base_name: &[u8], size: i64) {
        if self.nested && !base_name.is_empty() && self.seen.insert((base_name.to_vec(), size)) {
            self.files.push((base_name.to_vec(), size));
        }
    }
}

/// What a one-layer content map may name as its inner file: the media file, or a stored
/// archive that is mapped through in turn.
fn is_map_inner_eligible(filename: &[u8]) -> bool {
    is_stream_eligible(filename) || is_nested_container_name(filename)
}

/// `DupeStreamRepair::ComputeHoles`: the missing `[offset, size)` ranges in `[0, file_size)`
/// given the finished article ranges: par-rs's `damage::compute_holes` on the FFI range type.
/// Empty ranges are ignored and holes stop at `file_size`.
pub fn compute_holes(covered: &[NzbgetRsByteRange], file_size: i64) -> Vec<NzbgetRsByteRange> {
    par_rs::damage::compute_holes(&crate::dupefallback::par_ranges(covered), file_size)
        .into_iter()
        .map(Into::into)
        .collect()
}

/// `DupeStreamRepair::TotalSize`: sums `size` across `ranges`.
pub fn total_size(ranges: &[NzbgetRsByteRange]) -> i64 {
    let mut total: i64 = 0;
    for r in ranges {
        total = total.wrapping_add(r.size);
    }
    total
}

/// `DupeStreamRepair::IntersectsAny`: returns `true` if `range` intersects any element of `ranges`.
pub fn intersects_any(range: NzbgetRsByteRange, ranges: &[NzbgetRsByteRange]) -> bool {
    ranges.iter().any(|&other| ranges_intersect(range, other))
}

/// `DupeStreamRepair::EstimateDonorRanges`: scales cumulative encoded article sizes into
/// `[0, decoded_file_size)`.
pub fn estimate_donor_ranges(
    article_sizes: &[i32],
    decoded_file_size: i64,
) -> Vec<NzbgetRsByteRange> {
    let total_encoded: i64 = article_sizes.iter().map(|&s| s as i64).sum();
    if total_encoded <= 0 || decoded_file_size <= 0 {
        return Vec::new();
    }

    let mut ranges = Vec::with_capacity(article_sizes.len());
    let mut cumulative: i64 = 0;
    let mut previous_end: i64 = 0;
    for &size in article_sizes {
        cumulative = cumulative.wrapping_add(size as i64);
        let mut end =
            ((cumulative as f64) / (total_encoded as f64) * (decoded_file_size as f64)) as i64;
        end = end.min(decoded_file_size).max(previous_end);
        ranges.push(NzbgetRsByteRange {
            offset: previous_end,
            size: end - previous_end,
        });
        previous_end = end;
    }
    if let Some(last) = ranges.last_mut() {
        last.size += decoded_file_size - previous_end;
    }
    ranges
}

/// Exact article ranges for a posting cut into equal articles: every article but the last
/// decodes to `article_len` bytes. Taken only when the file size fits that count of
/// articles and the NZB's encoded sizes of all but the last article agree within 3%
/// (posters that vary the article size fail it and keep the estimate).
pub fn uniform_donor_ranges(
    article_sizes: &[i32],
    decoded_file_size: i64,
    article_len: i64,
) -> Option<Vec<NzbgetRsByteRange>> {
    let n = article_sizes.len() as i64;
    if n == 0 || article_len <= 0 || decoded_file_size <= 0 {
        return None;
    }
    if (n - 1).checked_mul(article_len)? >= decoded_file_size
        || n.checked_mul(article_len)? < decoded_file_size
    {
        return None;
    }
    let body = &article_sizes[..article_sizes.len() - 1];
    if let (Some(&lo), Some(&hi)) = (body.iter().min(), body.iter().max()) {
        if lo <= 0 || (hi as i64) * 100 > (lo as i64) * 103 {
            return None;
        }
    }
    Some(
        (0..n)
            .map(|k| NzbgetRsByteRange {
                offset: k * article_len,
                size: if k == n - 1 { decoded_file_size - k * article_len } else { article_len },
            })
            .collect(),
    )
}

/// `DupeStreamRepair::SelectProbeParts`: selects up to `probe_count` donor article indices
/// that do not intersect (and whose immediate neighbours do not intersect) `holes`.
pub fn select_probe_parts(
    donor_ranges: &[NzbgetRsByteRange],
    holes: &[NzbgetRsByteRange],
    probe_count: i32,
) -> Vec<i32> {
    if probe_count <= 0 || donor_ranges.is_empty() {
        return Vec::new();
    }

    fn classify(ranges: &[NzbgetRsByteRange]) -> (bool, bool) {
        let mut ordered = true;
        let mut previous_end: i64 = 0;
        for (i, r) in ranges.iter().enumerate() {
            if (r.size > 0 && r.offset > i64::MAX - r.size)
                || (r.size < 0 && r.offset < i64::MIN - r.size)
            {
                return (false, false);
            }
            if r.size <= 0 || (i > 0 && previous_end > r.offset) {
                ordered = false;
            }
            previous_end = range_end(*r);
        }
        (true, ordered)
    }

    let mut donor_props = (true, true);
    let mut hole_props = (true, true);
    if !holes.is_empty() {
        donor_props = classify(donor_ranges);
        if donor_props.0 {
            hole_props = classify(holes);
        }
    }
    let safe_ends = donor_props.0 && hole_props.0;

    let mut candidates = Vec::with_capacity(donor_ranges.len());
    if safe_ends {
        let mut intersects = vec![false; donor_ranges.len()];
        if donor_props.1 && hole_props.1 {
            let mut hole_idx = 0usize;
            for (i, &dr) in donor_ranges.iter().enumerate() {
                while hole_idx < holes.len() && range_end(holes[hole_idx]) <= dr.offset {
                    hole_idx += 1;
                }
                intersects[i] = hole_idx < holes.len() && ranges_intersect(dr, holes[hole_idx]);
            }
        } else {
            for (i, &dr) in donor_ranges.iter().enumerate() {
                intersects[i] = intersects_any(dr, holes);
            }
        }
        for (i, &hit) in intersects.iter().enumerate() {
            let prev_hit = i > 0 && intersects[i - 1];
            let next_hit = intersects.get(i + 1).copied().unwrap_or(false);
            if !hit && !prev_hit && !next_hit {
                candidates.push(i as i32);
            }
        }
    } else {
        for i in 0..donor_ranges.len() {
            // the range and both neighbours must stay clear of every hole
            let from = i.saturating_sub(1);
            let to = (i + 1).min(donor_ranges.len() - 1);
            if donor_ranges[from..=to]
                .iter()
                .all(|&dr| !intersects_any(dr, holes))
            {
                candidates.push(i as i32);
            }
        }
    }

    let wanted = probe_count as usize;
    if candidates.len() <= wanted {
        return candidates;
    }

    let mut probes = Vec::with_capacity(wanted);
    for k in 0..wanted {
        let idx = (candidates.len() as u128 * (2 * k + 1) as u128 / (2 * wanted) as u128) as usize;
        probes.push(candidates[idx]);
    }
    probes
}

/// `DupeStreamRepair::SubtractCovered`: subtracts `covered` from `ranges`.
pub fn subtract_covered(
    ranges: &[NzbgetRsByteRange],
    covered: NzbgetRsByteRange,
) -> Vec<NzbgetRsByteRange> {
    let mut remaining = Vec::with_capacity(ranges.len());
    let cov_end = range_end(covered);
    for &r in ranges {
        if !ranges_intersect(r, covered) {
            remaining.push(r);
            continue;
        }
        if r.offset < covered.offset {
            remaining.push(NzbgetRsByteRange {
                offset: r.offset,
                size: covered.offset.wrapping_sub(r.offset),
            });
        }
        let r_end = range_end(r);
        if cov_end < r_end {
            remaining.push(NzbgetRsByteRange {
                offset: cov_end,
                size: r_end.wrapping_sub(cov_end),
            });
        }
    }
    remaining
}

/// `DupeStreamRepair::VolumeSetKey`: returns the normalized archive volume set key
/// (`"rel.part#.rar"`, `"rel.r#"`, `"rel.z#"`, `"rel.7z.#"`, `"rel.#"`), or empty if not an archive volume.
pub fn volume_set_key(filename: &[u8]) -> Vec<u8> {
    if filename.is_empty() {
        return Vec::new();
    }
    let name: Vec<u8> = c_lower_bytes(base_file_name(filename));

    let digits_before = |end: usize| -> usize {
        let mut begin = end;
        while begin > 0 && name[begin - 1].is_ascii_digit() {
            begin -= 1;
        }
        begin
    };
    let ends_with = |tail: &[u8]| -> bool { name.len() > tail.len() && name.ends_with(tail) };

    if ends_with(b".rar") {
        let end = name.len() - 4;
        let begin = digits_before(end);
        if begin < end && begin >= 5 && &name[begin - 5..begin] == b".part" {
            let mut out = name[..begin].to_vec();
            out.extend_from_slice(b"#.rar");
            return out;
        }
        let mut out = name[..name.len() - 4].to_vec();
        out.extend_from_slice(b".r#");
        return out;
    }
    if ends_with(b".zip") {
        let mut out = name[..name.len() - 4].to_vec();
        out.extend_from_slice(b".z#");
        return out;
    }
    let begin = digits_before(name.len());
    if begin < name.len()
        && begin >= 2
        && name[begin - 1] != b'.'
        && name[begin - 2] == b'.'
        && (name[begin - 1] == b'r' || name[begin - 1] == b'z')
    {
        let mut out = name[..begin].to_vec();
        out.push(b'#');
        return out;
    }
    if name.len() - begin == 2
        && begin >= 2
        && name[begin - 2] == b'.'
        && (b's'..=b'y').contains(&name[begin - 1])
    {
        let mut out = name[..begin - 1].to_vec();
        out.extend_from_slice(b"r#");
        return out;
    }
    if begin < name.len() && name.len() - begin >= 3 && begin >= 1 && name[begin - 1] == b'.' {
        let mut out = name[..begin].to_vec();
        out.push(b'#');
        return out;
    }
    Vec::new()
}

/// `DupeStreamRepair::DecodedSizePlausible`: checks whether `decoded_file_size` is plausible for `encoded_size`.
pub fn decoded_size_plausible(decoded_file_size: i64, encoded_size: i64) -> bool {
    decoded_file_size > 0
        && encoded_size > 0
        && decoded_file_size <= encoded_size
        && decoded_file_size >= encoded_size - encoded_size / 8
}

/// `DupeStreamRepair::SuffixKey`: returns the last two dot-separated segments of `filename`, lowercased.
pub fn suffix_key(filename: &[u8]) -> Vec<u8> {
    if filename.is_empty() {
        return Vec::new();
    }
    let mut last_dot: Option<usize> = None;
    let mut prev_dot: Option<usize> = None;
    for (i, &b) in filename.iter().enumerate() {
        if b == b'.' {
            prev_dot = last_dot;
            last_dot = Some(i);
        }
    }
    let Some(ld) = last_dot else {
        return Vec::new();
    };
    let start = prev_dot.unwrap_or(ld) + 1;
    c_lower_bytes(&filename[start..])
}

/// `DupeStreamRepair::VolumeKey`: `suffix_key` with leading zeros of every digit run stripped.
pub fn volume_key(filename: &[u8]) -> Vec<u8> {
    let key = suffix_key(filename);
    let mut out = Vec::with_capacity(key.len());
    for run in key.chunk_by(|a, b| a.is_ascii_digit() == b.is_ascii_digit()) {
        if run[0].is_ascii_digit() {
            // keep at least one digit: "007" -> "7", "000" -> "0"
            let first = run
                .iter()
                .position(|&b| b != b'0')
                .unwrap_or(run.len() - 1);
            out.extend_from_slice(&run[first..]);
        } else {
            out.extend_from_slice(run);
        }
    }
    out
}

/// `DupeStreamRepair::ExceedsDecompressCap`.
pub fn exceeds_decompress_cap(
    total_bytes: i64,
    add_bytes: i64,
    total_extent: i64,
    add_extent: i64,
) -> bool {
    total_bytes.saturating_add(add_bytes) > MAX_DECOMPRESS_BYTES
        || total_extent.saturating_add(add_extent) > MAX_DECOMPRESS_BYTES
}

/// `CompositeSource::ToMembers`: maps a logical byte range across ordered members.
pub fn composite_to_members(
    member_indexes: &[i32],
    member_bases: &[i64],
    member_sizes: &[i64],
    logical_range: NzbgetRsByteRange,
) -> Vec<NzbgetRsMemberRange> {
    let mut pieces = Vec::new();
    let n = member_indexes
        .len()
        .min(member_bases.len())
        .min(member_sizes.len());
    let log_end = range_end(logical_range);
    for i in 0..n {
        let from = logical_range.offset.max(member_bases[i]);
        let to = log_end.min(member_bases[i].wrapping_add(member_sizes[i]));
        if from < to {
            pieces.push(NzbgetRsMemberRange {
                member_index: member_indexes[i],
                offset: from.wrapping_sub(member_bases[i]),
                size: to.wrapping_sub(from),
            });
        }
    }
    pieces
}

/// `HoledSource::Read` hole-intersection check: returns `true` if `[offset, offset + size)` intersects any hole.
pub fn holed_source_intersects(holes: &[NzbgetRsByteRange], offset: i64, size: i64) -> bool {
    let end = offset.wrapping_add(size);
    holes
        .iter()
        .any(|&h| offset < range_end(h) && h.offset < end)
}

/// `ContentMap::MapToInner`: maps a member range into inner stream coordinates.
pub fn content_map_to_inner(
    runs: &[NzbgetRsContentRun],
    member_index: i32,
    member_range: NzbgetRsByteRange,
) -> Vec<NzbgetRsByteRange> {
    let mut inner_ranges = Vec::new();
    let mem_end = range_end(member_range);
    for run in runs {
        if run.member_index != member_index {
            continue;
        }
        let from = member_range.offset.max(run.member_offset);
        let to = mem_end.min(run.member_offset.wrapping_add(run.size));
        if from < to {
            inner_ranges.push(NzbgetRsByteRange {
                offset: run
                    .inner_offset
                    .wrapping_add(from.wrapping_sub(run.member_offset)),
                size: to.wrapping_sub(from),
            });
        }
    }
    inner_ranges
}

/// A file a duplicate may lend beside the payload: a media file (a sample) or a small side
/// file (subtitles, an nfo), never an archive or a volume of one.
fn is_side_file_name(filename: &[u8]) -> bool {
    if is_stream_eligible(filename) {
        return true;
    }
    let Some(dot) = filename.iter().rposition(|&b| b == b'.') else {
        return false;
    };
    let ext = c_lower_bytes(&filename[dot..]);
    const SIDE_EXTS: &[&[u8]] = &[
        b".srt", b".sub", b".idx", b".ass", b".ssa", b".sup", b".vtt", b".nfo", b".txt", b".jpg",
        b".jpeg", b".png",
    ];
    SIDE_EXTS.iter().any(|&e| ext.as_slice() == e)
}

/// The parts of `member_range` of member `member_index` that no run of `runs` covers.
pub fn uncovered_by_runs(
    runs: &[NzbgetRsContentRun],
    member_index: i32,
    member_range: NzbgetRsByteRange,
) -> Vec<NzbgetRsByteRange> {
    let mut covered: Vec<(i64, i64)> = runs
        .iter()
        .filter(|r| r.member_index == member_index)
        .map(|r| (r.member_offset, r.member_offset.saturating_add(r.size)))
        .collect();
    covered.sort_unstable();
    let mut left = Vec::new();
    let mut at = member_range.offset;
    let end = range_end(member_range);
    for (s, e) in covered {
        if e <= at {
            continue;
        }
        if s >= end {
            break;
        }
        if s > at {
            left.push(NzbgetRsByteRange { offset: at, size: s - at });
        }
        at = at.max(e);
        if at >= end {
            break;
        }
    }
    if at < end {
        left.push(NzbgetRsByteRange { offset: at, size: end - at });
    }
    left
}

/// `ContentMap::MapFromInner`: maps an inner stream range into member coordinates.
pub fn content_map_from_inner(
    runs: &[NzbgetRsContentRun],
    inner_range: NzbgetRsByteRange,
) -> Vec<NzbgetRsMemberRange> {
    let mut pieces = Vec::new();
    let in_end = range_end(inner_range);
    for run in runs {
        let from = inner_range.offset.max(run.inner_offset);
        let to = in_end.min(run.inner_offset.wrapping_add(run.size));
        if from < to {
            pieces.push(NzbgetRsMemberRange {
                member_index: run.member_index,
                offset: run
                    .member_offset
                    .wrapping_add(from.wrapping_sub(run.inner_offset)),
                size: to.wrapping_sub(from),
            });
        }
    }
    pieces
}

/// `ContentMap::MapCipherRange`: maps a contiguous cipher-space range into member coordinates,
/// failing closed (`Vec::new()`) on gaps, out-of-order runs, plaintext runs, or incomplete coverage.
pub fn content_map_cipher_range(
    runs: &[NzbgetRsContentRun],
    cipher_data_offsets: &[i64],
    cipher_sizes: &[i64],
    has_crypto: &[u8],
    cipher_range: NzbgetRsByteRange,
) -> Vec<NzbgetRsMemberRange> {
    if cipher_range.offset < 0
        || cipher_range.size <= 0
        || runs.len() != cipher_data_offsets.len()
        || runs.len() != cipher_sizes.len()
        || runs.len() != has_crypto.len()
    {
        return Vec::new();
    }
    let mut pieces = Vec::new();
    let mut covered: i64 = 0;
    let c_end = range_end(cipher_range);
    // the four slices have the same length, checked above
    for (((run, &crypto), &cipher_size), &data_offset) in runs
        .iter()
        .zip(has_crypto)
        .zip(cipher_sizes)
        .zip(cipher_data_offsets)
    {
        if crypto == 0 {
            return Vec::new();
        }
        let slab_base = run.inner_offset;
        let from = cipher_range.offset.max(slab_base);
        let to = c_end.min(slab_base.wrapping_add(cipher_size));
        if from >= to {
            continue;
        }
        if from != cipher_range.offset.wrapping_add(covered) {
            return Vec::new();
        }
        pieces.push(NzbgetRsMemberRange {
            member_index: run.member_index,
            offset: data_offset.wrapping_add(from.wrapping_sub(slab_base)),
            size: to.wrapping_sub(from),
        });
        covered = covered.wrapping_add(to.wrapping_sub(from));
    }
    if covered != cipher_range.size {
        return Vec::new();
    }
    pieces
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scheme {
    None,
    RarNew,
    RarOld,
    RarOldFirst,
    ZipSpan,
    ZipFinal,
    SevenSplit,
    SevenSingle,
    Split,
}

fn all_digits(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|b| b.is_ascii_digit())
}

fn parse_c_atoi(bytes: &[u8]) -> i32 {
    let mut val: i64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            break;
        }
        val = val.wrapping_mul(10).wrapping_add((b - b'0') as i64);
    }
    val as i32
}

fn parse_member_name(name: &[u8]) -> (Scheme, Vec<u8>, i32) {
    let lowered: Vec<u8> = c_lower_bytes(name);

    if lowered.ends_with(b".rar") {
        let stem = &lowered[..lowered.len() - 4];
        if let Some(part_pos) = stem.windows(5).rposition(|w| w == b".part") {
            let digits = &stem[part_pos + 5..];
            if all_digits(digits) {
                return (
                    Scheme::RarNew,
                    stem[..part_pos].to_vec(),
                    parse_c_atoi(digits),
                );
            }
        }
        return (Scheme::RarOldFirst, stem.to_vec(), 0);
    }

    let Some(dot_pos) = lowered.iter().rposition(|&b| b == b'.') else {
        return (Scheme::None, Vec::new(), 0);
    };
    if dot_pos == 0 {
        return (Scheme::None, Vec::new(), 0);
    }
    let extension = &lowered[dot_pos + 1..];
    let stem = &lowered[..dot_pos];

    if extension.len() == 3
        && (extension[0] == b'r' || extension[0] == b's')
        && all_digits(&extension[1..])
    {
        let vol = 1 + parse_c_atoi(&extension[1..]) + if extension[0] == b's' { 100 } else { 0 };
        return (Scheme::RarOld, stem.to_vec(), vol);
    }

    if extension == b"zip" {
        return (Scheme::ZipFinal, stem.to_vec(), 0);
    }
    if extension.len() >= 3 && extension[0] == b'z' && all_digits(&extension[1..]) {
        return (
            Scheme::ZipSpan,
            stem.to_vec(),
            parse_c_atoi(&extension[1..]),
        );
    }

    if extension == b"7z" {
        return (Scheme::SevenSingle, stem.to_vec(), 0);
    }
    if all_digits(extension) && (2..=4).contains(&extension.len()) {
        if stem.ends_with(b".7z") {
            return (
                Scheme::SevenSplit,
                stem[..stem.len() - 3].to_vec(),
                parse_c_atoi(extension),
            );
        }
        if stem.contains(&b'.') {
            return (Scheme::Split, stem.to_vec(), parse_c_atoi(extension));
        }
    }

    (Scheme::None, Vec::new(), 0)
}

/// `ContentMapper::GroupSets`: groups member filenames into container sets in data order.
/// Returns `(format, member_indices)` pairs sorted deterministically by each set's minimum member index.
pub fn content_mapper_group_sets(member_names: &[&[u8]]) -> Vec<(i32, Vec<i32>)> {
    struct SetBucket {
        format: i32,
        volumes: Vec<(i32, i32)>,
        has_final: bool,
        final_member: i32,
    }

    let mut buckets: Vec<(Vec<u8>, SetBucket)> = Vec::new();
    let bucket_for =
        |buckets: &mut Vec<(Vec<u8>, SetBucket)>, key: Vec<u8>, format: i32| -> usize {
            if let Some(pos) = buckets.iter().position(|(k, _)| *k == key) {
                return pos;
            }
            buckets.push((
                key,
                SetBucket {
                    format,
                    volumes: Vec::new(),
                    has_final: false,
                    final_member: -1,
                },
            ));
            buckets.len() - 1
        };

    let mut consumed = vec![false; member_names.len()];

    for (i, &name) in member_names.iter().enumerate() {
        let (scheme, base, volume) = parse_member_name(name);
        let idx = i as i32;
        match scheme {
            Scheme::RarNew => {
                let mut key = b"rarnew:".to_vec();
                key.extend_from_slice(&base);
                let b_idx = bucket_for(&mut buckets, key, FORMAT_RAR);
                buckets[b_idx].1.volumes.push((volume, idx));
                consumed[i] = true;
            }
            Scheme::RarOldFirst => {
                let mut key = b"rarold:".to_vec();
                key.extend_from_slice(&base);
                let b_idx = bucket_for(&mut buckets, key, FORMAT_RAR);
                buckets[b_idx].1.has_final = true;
                buckets[b_idx].1.volumes.push((0, idx));
                consumed[i] = true;
            }
            Scheme::RarOld => {
                let mut key = b"rarold:".to_vec();
                key.extend_from_slice(&base);
                let b_idx = bucket_for(&mut buckets, key, FORMAT_RAR);
                buckets[b_idx].1.volumes.push((volume, idx));
                consumed[i] = true;
            }
            Scheme::ZipSpan => {
                let mut key = b"zip:".to_vec();
                key.extend_from_slice(&base);
                let b_idx = bucket_for(&mut buckets, key, FORMAT_ZIP);
                buckets[b_idx].1.volumes.push((volume, idx));
                consumed[i] = true;
            }
            Scheme::ZipFinal => {
                let mut key = b"zip:".to_vec();
                key.extend_from_slice(&base);
                let b_idx = bucket_for(&mut buckets, key, FORMAT_ZIP);
                buckets[b_idx].1.has_final = true;
                buckets[b_idx].1.final_member = idx;
                consumed[i] = true;
            }
            Scheme::SevenSingle => {
                let mut key = b"7z:".to_vec();
                key.extend_from_slice(&base);
                let b_idx = bucket_for(&mut buckets, key, FORMAT_SEVEN_ZIP);
                buckets[b_idx].1.volumes.push((1, idx));
                consumed[i] = true;
            }
            Scheme::SevenSplit => {
                let mut key = b"7zsplit:".to_vec();
                key.extend_from_slice(&base);
                let b_idx = bucket_for(&mut buckets, key, FORMAT_SEVEN_ZIP);
                buckets[b_idx].1.volumes.push((volume, idx));
                consumed[i] = true;
            }
            Scheme::Split => {
                let mut key = b"split:".to_vec();
                key.extend_from_slice(&base);
                let b_idx = bucket_for(&mut buckets, key, FORMAT_SPLIT);
                buckets[b_idx].1.volumes.push((volume, idx));
                consumed[i] = true;
            }
            Scheme::None => {}
        }
    }

    let mut sets: Vec<(i32, Vec<i32>)> = Vec::new();

    for (key, mut bucket) in buckets {
        bucket.volumes.sort_unstable();

        let mut contiguous = true;
        for i in 1..bucket.volumes.len() {
            contiguous &= bucket.volumes[i].0 == bucket.volumes[i - 1].0.wrapping_add(1);
        }
        let mut complete = contiguous
            && !bucket.volumes.is_empty()
            && (bucket.format != FORMAT_RAR
                || if key.starts_with(b"rarold:") {
                    bucket.has_final && bucket.volumes[0].0 == 0
                } else {
                    bucket.volumes[0].0 == 1
                })
            && (bucket.format != FORMAT_SPLIT || bucket.volumes[0].0 == 1)
            && (bucket.format != FORMAT_SEVEN_ZIP || bucket.volumes[0].0 == 1);

        if bucket.format == FORMAT_ZIP {
            complete = bucket.has_final
                && (bucket.volumes.is_empty() || (contiguous && bucket.volumes[0].0 == 1));
        }

        if !complete {
            continue;
        }

        let mut members: Vec<i32> = bucket.volumes.into_iter().map(|(_, m)| m).collect();
        if bucket.format == FORMAT_ZIP {
            members.push(bucket.final_member);
        }
        sets.push((bucket.format, members));
    }

    for (i, &name) in member_names.iter().enumerate() {
        let base_name = base_file_name(name);
        if !consumed[i] && (is_stream_eligible(base_name) || !base_name.contains(&b'.')) {
            sets.push((FORMAT_BARE, vec![i as i32]));
        }
    }

    sets.sort_by_key(|(_, members)| members.iter().copied().min().unwrap_or(i32::MAX));
    sets
}

/// `ContentMapper::CoalesceRanges`: sorts and merges overlapping or adjacent `ranges`.
pub fn content_mapper_coalesce_ranges(ranges: &[NzbgetRsByteRange]) -> Vec<NzbgetRsByteRange> {
    let mut sorted = ranges.to_vec();
    sorted.sort_by_key(|r| r.offset);

    let mut merged: Vec<NzbgetRsByteRange> = Vec::with_capacity(sorted.len());
    for r in sorted {
        if let Some(last) = merged.last_mut() {
            let last_end = range_end(*last);
            if r.offset <= last_end {
                let new_end = last_end.max(range_end(r));
                last.size = new_end.wrapping_sub(last.offset);
                continue;
            }
        }
        merged.push(r);
    }
    merged
}

#[inline]
fn get_le16(buf: &[u8]) -> u16 {
    u16::from_le_bytes([buf[0], buf[1]])
}

#[inline]
fn get_le32(buf: &[u8]) -> u32 {
    u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]])
}

#[inline]
fn get_le64(buf: &[u8]) -> u64 {
    u64::from_le_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ])
}

/// `ContentMapper::BuildZipMap`: builds the inner-content map for a stored/spanned ZIP set.
/// Returns `Ok((inner_name, inner_size, runs))` or `Err(skip_reason)`.
pub fn content_mapper_build_zip_map<F>(
    member_indexes: &[i32],
    member_sizes: &[i64],
    read_member: F,
) -> Result<(Vec<u8>, i64, Vec<NzbgetRsContentRun>), &'static str>
where
    F: FnMut(i32, i64, &mut [u8]) -> bool,
{
    content_mapper_build_zip_map_pick(
        member_indexes,
        member_sizes,
        read_member,
        &mut LayerPick::default(),
    )
}

/// [`content_mapper_build_zip_map`] for the file `pick` asks for.
pub fn content_mapper_build_zip_map_pick<F>(
    member_indexes: &[i32],
    member_sizes: &[i64],
    mut read_member: F,
    pick: &mut LayerPick,
) -> Result<(Vec<u8>, i64, Vec<NzbgetRsContentRun>), &'static str>
where
    F: FnMut(i32, i64, &mut [u8]) -> bool,
{
    let n = member_indexes.len().min(member_sizes.len());
    let mut disk_bases = Vec::with_capacity(n);
    let mut total_size: i64 = 0;
    for &sz in &member_sizes[..n] {
        if sz <= 0 {
            return Err("member unreadable");
        }
        disk_bases.push(total_size);
        total_size = total_size.wrapping_add(sz);
    }

    let mut logical_read = |offset: i64, buf: &mut [u8]| -> bool {
        let size = buf.len() as i64;
        if offset < 0 || size < 0 || offset.saturating_add(size) > total_size {
            return false;
        }
        let pieces = composite_to_members(
            &member_indexes[..n],
            &disk_bases,
            &member_sizes[..n],
            NzbgetRsByteRange { offset, size },
        );
        let mut cursor = 0usize;
        for piece in pieces {
            let len = piece.size as usize;
            if !read_member(
                piece.member_index,
                piece.offset,
                &mut buf[cursor..cursor + len],
            ) {
                return false;
            }
            cursor += len;
        }
        true
    };

    let window_size = total_size.min(66000) as usize;
    if window_size < 22 {
        return Err("archive directory unreadable");
    }
    let mut window = vec![0u8; window_size];
    if !logical_read(total_size - (window_size as i64), &mut window) {
        return Err("archive directory unreadable");
    }

    let mut eocd_pos: Option<usize> = None;
    for i in (0..=window_size - 22).rev() {
        if get_le32(&window[i..i + 4]) == 0x06054b50 {
            eocd_pos = Some(i);
            break;
        }
    }
    let Some(ep) = eocd_pos else {
        return Err("no zip end-of-directory record");
    };
    let eocd = &window[ep..];
    let mut entry_count = get_le16(&eocd[10..12]) as u64;
    let mut cd_disk = get_le16(&eocd[6..8]) as u32;
    let mut cd_offset = get_le32(&eocd[16..20]) as u64;

    if (cd_offset == 0xffff_ffff || entry_count == 0xffff)
        && ep >= 20
        && get_le32(&window[ep - 20..ep - 16]) == 0x07064b50
    {
        let eocd64_disk = get_le32(&window[ep - 16..ep - 12]) as usize;
        let eocd64_offset = get_le64(&window[ep - 12..ep - 4]);
        let mut eocd64 = [0u8; 56];
        if eocd64_disk >= disk_bases.len()
            || eocd64_offset > (total_size - disk_bases[eocd64_disk]) as u64
            || !logical_read(
                disk_bases[eocd64_disk] + (eocd64_offset as i64),
                &mut eocd64,
            )
            || get_le32(&eocd64[0..4]) != 0x06064b50
        {
            return Err("corrupt zip64 directory");
        }
        cd_disk = get_le32(&eocd64[20..24]);
        entry_count = get_le64(&eocd64[32..40]);
        cd_offset = get_le64(&eocd64[48..56]);
    }

    if (cd_disk as usize) >= disk_bases.len()
        || cd_offset > (total_size - disk_bases[cd_disk as usize]) as u64
    {
        return Err("corrupt zip directory");
    }
    let mut cd_pos = disk_bases[cd_disk as usize] + (cd_offset as i64);

    struct ZipEntry {
        name: Vec<u8>,
        comp_size: u64,
        uncomp_size: u64,
        local_offset: u64,
        disk: u32,
        method: u16,
        flags: u16,
    }
    let mut primary: Option<ZipEntry> = None;

    for _ in 0..entry_count {
        let mut fixed = [0u8; 46];
        if !logical_read(cd_pos, &mut fixed) || get_le32(&fixed[0..4]) != 0x02014b50 {
            return Err("corrupt zip directory");
        }
        let flags = get_le16(&fixed[8..10]);
        let method = get_le16(&fixed[10..12]);
        let mut comp_size = get_le32(&fixed[20..24]) as u64;
        let mut uncomp_size = get_le32(&fixed[24..28]) as u64;
        let name_len = get_le16(&fixed[28..30]) as usize;
        let extra_len = get_le16(&fixed[30..32]) as usize;
        let comment_len = get_le16(&fixed[32..34]) as usize;
        let mut disk = get_le16(&fixed[34..36]) as u32;
        let mut local_offset = get_le32(&fixed[42..46]) as u64;

        let mut name_buf = vec![0u8; name_len];
        if name_len > 0 && !logical_read(cd_pos + 46, &mut name_buf) {
            return Err("corrupt zip directory");
        }

        if extra_len > 0 {
            let mut extra = vec![0u8; extra_len];
            if !logical_read(cd_pos + 46 + (name_len as i64), &mut extra) {
                return Err("corrupt zip directory");
            }
            let (z64_uncomp, z64_comp) = zipview::zip64_sizes(
                &extra,
                uncomp_size.min(u32::MAX as u64) as u32,
                comp_size.min(u32::MAX as u64) as u32,
            );
            let mut field_pos = 0usize;
            while field_pos + 4 <= extra_len {
                let field_id = get_le16(&extra[field_pos..field_pos + 2]);
                let field_size = get_le16(&extra[field_pos + 2..field_pos + 4]) as usize;
                if field_id == 0x0001 {
                    let mut val_pos = field_pos + 4;
                    let field_end = (field_pos + 4 + field_size).min(extra_len);
                    if uncomp_size == 0xffff_ffff && val_pos + 8 <= field_end {
                        val_pos += 8;
                    }
                    if comp_size == 0xffff_ffff && val_pos + 8 <= field_end {
                        val_pos += 8;
                    }
                    if local_offset == 0xffff_ffff && val_pos + 8 <= field_end {
                        local_offset = get_le64(&extra[val_pos..val_pos + 8]);
                        val_pos += 8;
                    }
                    if disk == 0xffff && val_pos + 4 <= field_end {
                        disk = get_le32(&extra[val_pos..val_pos + 4]);
                    }
                }
                field_pos += 4 + field_size;
            }
            uncomp_size = z64_uncomp;
            comp_size = z64_comp;
        }

        cd_pos += 46 + (name_len as i64) + (extra_len as i64) + (comment_len as i64);

        let entry = ZipEntry {
            name: name_buf,
            comp_size,
            uncomp_size,
            local_offset,
            disk,
            method,
            flags,
        };
        let entry_base: &[u8] = match entry.name.iter().rposition(|&b| b == b'/') {
            Some(pos) => &entry.name[pos + 1..],
            None => &entry.name,
        };
        if entry.method == 0 && (entry.flags & 0x0001) == 0 {
            pick.note(entry_base, entry.uncomp_size as i64);
        }
        let better = if pick.want.is_some() {
            primary.is_none() && pick.wants(entry_base, entry.uncomp_size as i64)
        } else {
            primary
                .as_ref()
                .is_none_or(|p| entry.uncomp_size > p.uncomp_size)
        };
        if better {
            primary = Some(entry);
        }
    }

    let Some(prim) = primary else {
        return Err("empty zip directory");
    };

    let inner_name = match prim.name.iter().rposition(|&b| b == b'/') {
        Some(pos) => prim.name[pos + 1..].to_vec(),
        None => prim.name,
    };

    if prim.method != 0 {
        return Err("compressed zip entry (only stored maps)");
    }
    if (prim.flags & 0x0001) != 0 {
        return Err("encrypted zip entry");
    }
    if prim.comp_size != prim.uncomp_size {
        return Err("stored entry sizes disagree");
    }
    if pick.checks_name() && !is_map_inner_eligible(&inner_name) {
        return Err("inner file is not a media file");
    }
    if (prim.disk as usize) >= disk_bases.len() {
        return Err("corrupt zip directory");
    }

    let local_pos = disk_bases[prim.disk as usize].wrapping_add(prim.local_offset as i64);
    let mut local = [0u8; 30];
    if !logical_read(local_pos, &mut local) || get_le32(&local[0..4]) != 0x04034b50 {
        return Err("corrupt zip local header");
    }
    let data_pos =
        local_pos + 30 + (get_le16(&local[26..28]) as i64) + (get_le16(&local[28..30]) as i64);
    if data_pos > total_size || prim.uncomp_size > (total_size - data_pos) as u64 {
        return Err("implausible data run geometry");
    }

    let pieces = composite_to_members(
        &member_indexes[..n],
        &disk_bases,
        &member_sizes[..n],
        NzbgetRsByteRange {
            offset: data_pos,
            size: prim.uncomp_size as i64,
        },
    );
    let mut runs = Vec::with_capacity(pieces.len());
    let mut inner_offset: i64 = 0;
    for piece in pieces {
        runs.push(NzbgetRsContentRun {
            inner_offset,
            member_index: piece.member_index,
            member_offset: piece.offset,
            size: piece.size,
        });
        inner_offset += piece.size;
    }

    Ok((inner_name, prim.uncomp_size as i64, runs))
}

struct SevenZipReader<'a> {
    buf: &'a [u8],
    pos: usize,
    ok: bool,
}

impl<'a> SevenZipReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            ok: true,
        }
    }

    fn read_byte(&mut self) -> u8 {
        if self.pos >= self.buf.len() {
            self.ok = false;
            return 0;
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        b
    }

    fn read_number(&mut self) -> u64 {
        let first_byte = self.read_byte();
        let mut value: u64 = 0;
        let mut mask: u8 = 0x80;
        for i in 0..8 {
            if (first_byte & mask) == 0 {
                value |= ((first_byte & (mask - 1)) as u64) << (8 * i);
                return value;
            }
            value |= (self.read_byte() as u64) << (8 * i);
            mask >>= 1;
        }
        value
    }

    fn skip(&mut self, count: u64) {
        if count > (self.buf.len() - self.pos) as u64 {
            self.ok = false;
            return;
        }
        self.pos += count as usize;
    }

    fn read_bit_vector(&mut self, count: u64) -> Vec<bool> {
        if count > ((self.buf.len() - self.pos) as u64).saturating_mul(8) {
            self.ok = false;
            return Vec::new();
        }
        let mut bits = Vec::with_capacity(count as usize);
        let mut current_byte: u8 = 0;
        let mut mask: u8 = 0;
        for _ in 0..count {
            if mask == 0 {
                current_byte = self.read_byte();
                mask = 0x80;
            }
            bits.push((current_byte & mask) != 0);
            mask >>= 1;
        }
        bits
    }

    fn read_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        for byte in &mut b {
            *byte = self.read_byte();
        }
        u32::from_le_bytes(b)
    }

    fn skip_digests(&mut self, count: u64) {
        let mut defined = count;
        if self.read_byte() == 0 {
            let bits = self.read_bit_vector(count);
            defined = bits.into_iter().filter(|&b| b).count() as u64;
        }
        self.skip(defined.saturating_mul(4));
    }
}

struct SevenZipStreams {
    pack_pos: u64,
    pack_sizes: Vec<u64>,
    folder_unpack_sizes: Vec<u64>,
    folder_crc_defined: Vec<bool>,
    substream_sizes: Vec<Vec<u64>>,
    copy_only: bool,
    /// Per folder: `SZ_CODER_COPY`, `SZ_CODER_LZMA2`, `SZ_CODER_LZMA` for a single-coder
    /// folder of that method, `SZ_CODER_OTHER` for anything else.
    folder_coder: Vec<u8>,
    /// Per folder: the properties of its (single) coder.
    folder_props: Vec<Vec<u8>>,
    /// Per folder: the AES parameters when the packed stream is 7zAES-encrypted, either as
    /// the only coder (a stored, encrypted folder) or in front of the one data coder.
    folder_aes: Vec<Option<SevenZipAes>>,
    /// Per folder: the size of the decrypted stream (the AES coder's output).
    folder_aes_out_sizes: Vec<u64>,
    /// Per folder: one of its coders is 7zAES, whether or not the chain is one the map reads.
    folder_has_aes: Vec<bool>,
    /// Per folder: the CRC32 of its unpacked stream, when the archive records it.
    folder_crcs: Vec<Option<u32>>,
}

const SZ_CODER_COPY: u8 = 0;
const SZ_CODER_LZMA2: u8 = 1;
const SZ_CODER_LZMA: u8 = 2;
const SZ_CODER_AES: u8 = 3;
const SZ_CODER_OTHER: u8 = 0xff;

/// The properties of a 7zAES coder (AES-256-CBC, key from SHA-256 over salt and password).
#[derive(Clone)]
struct SevenZipAes {
    cycles_power: u8,
    salt: Vec<u8>,
    iv: [u8; 16],
    /// The last password and the key it derived (`zipfast::crypto::derive_7z_key` runs
    /// `2^cycles_power` SHA-256 rounds, so it runs once per password and salt).
    derived: std::sync::OnceLock<(Vec<u8>, Option<[u8; 32]>)>,
}

impl PartialEq for SevenZipAes {
    fn eq(&self, other: &Self) -> bool {
        self.cycles_power == other.cycles_power && self.salt == other.salt && self.iv == other.iv
    }
}

impl Eq for SevenZipAes {}

impl std::fmt::Debug for SevenZipAes {
    // leaves out the cached password and key
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SevenZipAes")
            .field("cycles_power", &self.cycles_power)
            .field("salt", &self.salt)
            .field("iv", &self.iv)
            .finish_non_exhaustive()
    }
}

impl SevenZipAes {
    fn parse(props: &[u8]) -> Option<Self> {
        let first = *props.first()?;
        let cycles_power = first & 0x3f;
        if first & 0xc0 == 0 {
            return Some(Self {
                cycles_power,
                salt: Vec::new(),
                iv: [0u8; 16],
                derived: Default::default(),
            });
        }
        let second = *props.get(1)?;
        let salt_size = (((first >> 7) & 1) + (second >> 4)) as usize;
        let iv_size = (((first >> 6) & 1) + (second & 0x0f)) as usize;
        if iv_size > 16 || props.len() < 2 + salt_size + iv_size {
            return None;
        }
        let mut iv = [0u8; 16];
        iv[..iv_size].copy_from_slice(&props[2 + salt_size..2 + salt_size + iv_size]);
        Some(Self {
            cycles_power,
            salt: props[2..2 + salt_size].to_vec(),
            iv,
            derived: Default::default(),
        })
    }

    /// The AES-256 key for `password` (UTF-8, taken as UTF-16LE by the format).
    fn derive_key(&self, password: &[u8]) -> Option<[u8; 32]> {
        if let Some((cached_pw, key)) = self.derived.get() {
            if cached_pw == password {
                return *key;
            }
        }
        let key = zipfast::crypto::derive_7z_key_utf16(
            &stream_password_utf16(password),
            &self.salt,
            self.cycles_power,
        );
        let _ = self.derived.set((password.to_vec(), key));
        key
    }

    /// Takes the key `other` already derived when both coders share salt and cycle count
    /// (7-Zip writes one salt for the header and the data).
    fn share_key_from(&self, other: &SevenZipAes) {
        if self.salt == other.salt && self.cycles_power == other.cycles_power {
            if let Some(derived) = other.derived.get() {
                let _ = self.derived.set(derived.clone());
            }
        }
    }

    fn context(&self, password: &[u8]) -> Option<RarCryptoContext> {
        RarCryptoContext::from_key_iv(&self.derive_key(password)?, self.iv)
    }
}

impl Default for SevenZipStreams {
    fn default() -> Self {
        Self {
            pack_pos: 0,
            pack_sizes: Vec::new(),
            folder_unpack_sizes: Vec::new(),
            folder_crc_defined: Vec::new(),
            substream_sizes: Vec::new(),
            copy_only: true,
            folder_coder: Vec::new(),
            folder_props: Vec::new(),
            folder_aes: Vec::new(),
            folder_aes_out_sizes: Vec::new(),
            folder_has_aes: Vec::new(),
            folder_crcs: Vec::new(),
        }
    }
}

fn parse_seven_zip_streams_info(
    reader: &mut SevenZipReader<'_>,
    streams: &mut SevenZipStreams,
) -> bool {
    let mut record_id = reader.read_number();

    if record_id == 0x06 {
        streams.pack_pos = reader.read_number();
        let pack_count = reader.read_number();
        loop {
            let id = reader.read_number();
            if !reader.ok || id == 0x00 {
                break;
            }
            if id == 0x09 {
                for _ in 0..pack_count {
                    if !reader.ok {
                        break;
                    }
                    streams.pack_sizes.push(reader.read_number());
                }
            } else if id == 0x0a {
                reader.skip_digests(pack_count);
            } else {
                return false;
            }
        }
        record_id = reader.read_number();
    }

    if record_id == 0x07 {
        if reader.read_number() != 0x0b {
            return false;
        }
        let folder_count = reader.read_number();
        if reader.read_byte() != 0 {
            return false;
        }
        let mut folder_outs: Vec<(u64, u64, u64)> = Vec::new();
        for _ in 0..folder_count {
            if !reader.ok {
                break;
            }
            let coder_count = reader.read_number();
            streams.copy_only &= coder_count == 1;
            let mut folder_kind = SZ_CODER_OTHER;
            let mut folder_props = Vec::new();
            // (kind, properties, simple) of every coder, for the two-coder AES chain below.
            let mut coders: Vec<(u8, Vec<u8>, bool)> = Vec::new();
            let mut total_in: u64 = 0;
            let mut total_out: u64 = 0;
            for _ in 0..coder_count {
                if !reader.ok {
                    break;
                }
                let flags = reader.read_byte();
                let id_size = flags & 0x0f;
                let mut copy_coder = id_size == 1 && (flags & 0x30) == 0;
                let mut coder_id: u8 = 0xff;
                let mut id_bytes = [0u8; 4];
                for i in 0..id_size {
                    coder_id = reader.read_byte();
                    if (i as usize) < id_bytes.len() {
                        id_bytes[i as usize] = coder_id;
                    }
                }
                copy_coder &= coder_count == 1 && coder_id == 0x00;
                streams.copy_only &= copy_coder;
                if (flags & 0x10) != 0 {
                    total_in = total_in.saturating_add(reader.read_number());
                    total_out = total_out.saturating_add(reader.read_number());
                } else {
                    total_in += 1;
                    total_out += 1;
                }
                let mut props: &[u8] = &[];
                if (flags & 0x20) != 0 {
                    let attr_len = reader.read_number();
                    let start = reader.pos;
                    reader.skip(attr_len);
                    if reader.ok {
                        props = &reader.buf[start..reader.pos];
                    }
                }
                let kind = match (id_size, id_bytes) {
                    (1, [0x00, ..]) => SZ_CODER_COPY,
                    (1, [0x21, ..]) => SZ_CODER_LZMA2,
                    (3, [0x03, 0x01, 0x01, _]) => SZ_CODER_LZMA,
                    (4, [0x06, 0xf1, 0x07, 0x01]) => SZ_CODER_AES,
                    _ => SZ_CODER_OTHER,
                };
                coders.push((kind, props.to_vec(), (flags & 0x10) == 0));
            }
            if total_in > 64 || total_out > 64 || total_out == 0 {
                return false;
            }
            // Bind pairs (which coder output feeds which coder input) and, when a folder
            // has several packed streams, their indexes.
            let bind_pairs = total_out - 1;
            let mut bound_out: Vec<u64> = Vec::new();
            let mut bound_in: Vec<u64> = Vec::new();
            for _ in 0..bind_pairs {
                bound_in.push(reader.read_number());
                bound_out.push(reader.read_number());
            }
            let packed_streams = total_in.saturating_sub(bind_pairs);
            if packed_streams > 1 {
                for _ in 0..packed_streams {
                    reader.read_number();
                }
            }
            let all_simple = coders.iter().all(|c| c.2);
            let mut aes: Option<SevenZipAes> = None;
            // Index of the coder output that is the folder's unpacked stream, and of the
            // AES coder's output.
            let mut main_out: u64 = 0;
            let mut aes_out: u64 = 0;
            if coders.len() == 1 && all_simple {
                if coders[0].0 == SZ_CODER_AES {
                    // Stored and encrypted: the decrypted stream is the data.
                    aes = SevenZipAes::parse(&coders[0].1);
                    folder_kind = if aes.is_some() {
                        SZ_CODER_COPY
                    } else {
                        SZ_CODER_OTHER
                    };
                } else {
                    folder_kind = coders[0].0;
                    folder_props = coders[0].1.clone();
                }
            } else if coders.len() == 2 && all_simple && packed_streams == 1 {
                let aes_idx = coders.iter().position(|c| c.0 == SZ_CODER_AES);
                if let Some(aes_idx) = aes_idx {
                    let data_idx = 1 - aes_idx;
                    let chained = bound_in.first() == Some(&(data_idx as u64))
                        && bound_out.first() == Some(&(aes_idx as u64));
                    let data_kind = coders[data_idx].0;
                    if chained
                        && matches!(data_kind, SZ_CODER_COPY | SZ_CODER_LZMA | SZ_CODER_LZMA2)
                    {
                        aes = SevenZipAes::parse(&coders[aes_idx].1);
                        if aes.is_some() {
                            folder_kind = data_kind;
                            folder_props = coders[data_idx].1.clone();
                            main_out = data_idx as u64;
                            aes_out = aes_idx as u64;
                        }
                    }
                }
            }
            streams.folder_coder.push(folder_kind);
            streams.folder_props.push(folder_props);
            streams.folder_aes.push(aes);
            streams
                .folder_has_aes
                .push(coders.iter().any(|c| c.0 == SZ_CODER_AES));
            // Remembered until the unpack sizes are read: (outputs, main output, AES output).
            streams.folder_aes_out_sizes.push(0);
            folder_outs.push((total_out, main_out, aes_out));
        }
        if reader.read_number() != 0x0c {
            return false;
        }
        for (f, &(outs, main_out, aes_out)) in folder_outs.iter().enumerate() {
            let mut main_size = 0u64;
            let mut aes_size = 0u64;
            for out in 0..outs {
                if !reader.ok {
                    break;
                }
                let size = reader.read_number();
                if out == main_out {
                    main_size = size;
                }
                if out == aes_out {
                    aes_size = size;
                }
            }
            streams.folder_unpack_sizes.push(main_size);
            if let Some(slot) = streams.folder_aes_out_sizes.get_mut(f) {
                *slot = aes_size;
            }
        }
        streams.folder_crc_defined = vec![false; folder_count as usize];
        loop {
            let id = reader.read_number();
            if !reader.ok || id == 0x00 {
                break;
            }
            if id == 0x0a {
                if reader.read_byte() == 0 {
                    streams.folder_crc_defined = reader.read_bit_vector(folder_count);
                } else {
                    streams.folder_crc_defined = vec![true; folder_count as usize];
                }
                streams.folder_crcs = streams
                    .folder_crc_defined
                    .clone()
                    .into_iter()
                    .map(|defined| defined.then(|| reader.read_u32()))
                    .collect();
            } else {
                return false;
            }
        }
        record_id = reader.read_number();
    }

    for &unpack_size in &streams.folder_unpack_sizes {
        streams.substream_sizes.push(vec![unpack_size]);
    }

    if record_id == 0x08 {
        let mut stream_counts = vec![1u64; streams.folder_unpack_sizes.len()];
        let mut id = reader.read_number();
        if id == 0x0d {
            for count in &mut stream_counts {
                *count = reader.read_number();
            }
            id = reader.read_number();
        }
        if id == 0x09 {
            streams.substream_sizes.clear();
            // `stream_counts` has one entry per folder
            for (&count, &unpack_size) in stream_counts.iter().zip(&streams.folder_unpack_sizes) {
                let mut sizes = Vec::new();
                let mut used: u64 = 0;
                let mut s = 0u64;
                while reader.ok && s + 1 < count {
                    let sz = reader.read_number();
                    sizes.push(sz);
                    used = used.wrapping_add(sz);
                    s += 1;
                }
                if count > 0 {
                    if used > unpack_size {
                        return false;
                    }
                    sizes.push(unpack_size - used);
                }
                streams.substream_sizes.push(sizes);
            }
            id = reader.read_number();
        } else if id != 0x00 && id != 0x0a {
            return false;
        } else {
            streams.substream_sizes.clear();
            for (&count, &unpack_size) in stream_counts.iter().zip(&streams.folder_unpack_sizes) {
                if count != 1 {
                    return false;
                }
                streams.substream_sizes.push(vec![unpack_size]);
            }
        }
        if id == 0x0a {
            let mut digest_count: u64 = 0;
            for (f, &count) in stream_counts.iter().enumerate() {
                let folder_covered =
                    streams.folder_crc_defined.get(f).copied().unwrap_or(false) && count == 1;
                digest_count += if folder_covered { 0 } else { count };
            }
            reader.skip_digests(digest_count);
            id = reader.read_number();
        }
        if id != 0x00 {
            return false;
        }
        record_id = reader.read_number();
    }

    reader.ok && record_id == 0x00
}

/// Where the biggest file of a 7z set lives when its folder is a single LZMA2 coder: the
/// folder's packed stream (offsets in the concatenated volume set) and the file's place in
/// the folder's unpacked stream. Used to borrow bytes from LZMA2 that stored its chunks raw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SevenZipLzma2Layout {
    pub inner_name: Vec<u8>,
    pub inner_size: i64,
    /// Offset of the file's first byte in the folder's unpacked stream.
    pub inner_offset_in_folder: i64,
    pub folder_unpack_size: i64,
    /// Offset of the folder's packed stream in the concatenated volume set.
    pub pack_offset: i64,
    pub pack_size: i64,
    /// LZMA2 dictionary size property byte.
    pub dict_prop: u8,
}

enum SevenZipInspect {
    CopyRuns(Vec<u8>, i64, Vec<NzbgetRsContentRun>),
    /// A stored, 7zAES-encrypted file: its runs, the cipher bytes of each run (offset in
    /// the member and size) and the AES-CBC context of the stream.
    EncryptedCopyRuns(SevenZipEncryptedMap),
    Lzma2(SevenZipLzma2Layout),
}

/// The inner-content map of a stored, encrypted 7z set (`SevenZipInspect::EncryptedCopyRuns`).
pub struct SevenZipEncryptedMap {
    pub inner_name: Vec<u8>,
    pub inner_size: i64,
    pub runs: Vec<NzbgetRsContentRun>,
    pub cipher_data_offsets: Vec<i64>,
    pub cipher_sizes: Vec<i64>,
    pub crypto: RarCryptoContext,
}

/// The result of mapping a Copy-mode 7z set: plain runs, or the encrypted form.
pub enum SevenZipMap {
    Plain(Vec<u8>, i64, Vec<NzbgetRsContentRun>),
    Encrypted(SevenZipEncryptedMap),
}

/// `ContentMapper::BuildSevenZipMap`: builds the inner-content map for a Copy-mode 7z set.
/// Returns `Ok((inner_name, inner_size, runs))` or `Err(skip_reason)`.
pub fn content_mapper_build_seven_zip_map<F>(
    member_indexes: &[i32],
    member_sizes: &[i64],
    read_member: F,
) -> Result<(Vec<u8>, i64, Vec<NzbgetRsContentRun>), &'static str>
where
    F: FnMut(i32, i64, &mut [u8]) -> bool,
{
    match seven_zip_inspect(
        member_indexes,
        member_sizes,
        read_member,
        false,
        None,
        &mut LayerPick::default(),
    )? {
        SevenZipInspect::CopyRuns(name, size, runs) => Ok((name, size, runs)),
        SevenZipInspect::EncryptedCopyRuns(_) => Err(ContentMapper::SKIP_ENCRYPTED_DATA),
        SevenZipInspect::Lzma2(_) => Err("non-Copy 7z coder (only copy mode maps)"),
    }
}

/// Like [`content_mapper_build_seven_zip_map`], with the archive password: a set whose
/// headers or data are 7zAES-encrypted maps too when it is stored (copy mode).
pub fn content_mapper_build_seven_zip_map_with_password<F>(
    member_indexes: &[i32],
    member_sizes: &[i64],
    read_member: F,
    password: Option<&[u8]>,
) -> Result<SevenZipMap, &'static str>
where
    F: FnMut(i32, i64, &mut [u8]) -> bool,
{
    content_mapper_build_seven_zip_map_pick(
        member_indexes,
        member_sizes,
        read_member,
        password,
        &mut LayerPick::default(),
    )
}

/// [`content_mapper_build_seven_zip_map_with_password`] for the file `pick` asks for.
pub fn content_mapper_build_seven_zip_map_pick<F>(
    member_indexes: &[i32],
    member_sizes: &[i64],
    read_member: F,
    password: Option<&[u8]>,
    pick: &mut LayerPick,
) -> Result<SevenZipMap, &'static str>
where
    F: FnMut(i32, i64, &mut [u8]) -> bool,
{
    match seven_zip_inspect(
        member_indexes,
        member_sizes,
        read_member,
        false,
        password,
        pick,
    )? {
        SevenZipInspect::CopyRuns(name, size, runs) => Ok(SevenZipMap::Plain(name, size, runs)),
        SevenZipInspect::EncryptedCopyRuns(map) => Ok(SevenZipMap::Encrypted(map)),
        SevenZipInspect::Lzma2(_) => Err("non-Copy 7z coder (only copy mode maps)"),
    }
}

/// Reads the headers of a 7z set whose biggest file sits in an LZMA2 folder and returns its
/// layout, or `Err(skip_reason)` (a Copy-mode set answers "copy-mode 7z").
pub fn content_mapper_probe_seven_zip_lzma2<F>(
    member_indexes: &[i32],
    member_sizes: &[i64],
    read_member: F,
) -> Result<SevenZipLzma2Layout, &'static str>
where
    F: FnMut(i32, i64, &mut [u8]) -> bool,
{
    match seven_zip_inspect(
        member_indexes,
        member_sizes,
        read_member,
        true,
        None,
        &mut LayerPick::default(),
    )? {
        SevenZipInspect::Lzma2(layout) => Ok(layout),
        SevenZipInspect::CopyRuns(..) | SevenZipInspect::EncryptedCopyRuns(_) => {
            Err("copy-mode 7z")
        }
    }
}

fn seven_zip_inspect<F>(
    member_indexes: &[i32],
    member_sizes: &[i64],
    mut read_member: F,
    want_lzma2: bool,
    password: Option<&[u8]>,
    pick: &mut LayerPick,
) -> Result<SevenZipInspect, &'static str>
where
    F: FnMut(i32, i64, &mut [u8]) -> bool,
{
    let n = member_indexes.len().min(member_sizes.len());
    let mut disk_bases = Vec::with_capacity(n);
    let mut total_size: i64 = 0;
    for &sz in &member_sizes[..n] {
        if sz <= 0 {
            return Err("member unreadable");
        }
        disk_bases.push(total_size);
        total_size = total_size.wrapping_add(sz);
    }

    let mut logical_read = |offset: i64, buf: &mut [u8]| -> bool {
        let size = buf.len() as i64;
        if offset < 0 || size < 0 || offset.saturating_add(size) > total_size {
            return false;
        }
        let pieces = composite_to_members(
            &member_indexes[..n],
            &disk_bases,
            &member_sizes[..n],
            NzbgetRsByteRange { offset, size },
        );
        let mut cursor = 0usize;
        for piece in pieces {
            let len = piece.size as usize;
            if !read_member(
                piece.member_index,
                piece.offset,
                &mut buf[cursor..cursor + len],
            ) {
                return false;
            }
            cursor += len;
        }
        true
    };

    const SIGNATURE: &[u8; 6] = &[b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c];
    let mut sig_hdr = [0u8; 32];
    if total_size < 32 || !logical_read(0, &mut sig_hdr) || &sig_hdr[0..6] != SIGNATURE {
        return Err("not a 7z archive");
    }
    let next_header_offset = get_le64(&sig_hdr[12..20]);
    let next_header_size = get_le64(&sig_hdr[20..28]);
    if next_header_size == 0
        || next_header_size > 16 * 1024 * 1024
        || 32u64
            .saturating_add(next_header_offset)
            .saturating_add(next_header_size)
            > (total_size as u64)
    {
        return Err("implausible 7z header");
    }

    let mut header_bytes = vec![0u8; next_header_size as usize];
    if !logical_read(32 + (next_header_offset as i64), &mut header_bytes) {
        return Err("archive header unreadable");
    }

    let mut unpacked_header = Vec::new();
    let mut reader = SevenZipReader::new(&header_bytes);
    let mut header_id = reader.read_number();
    // Set once the password has decrypted the headers into something readable.
    let mut headers_were_encrypted = false;
    // The header's 7zAES coder with its derived key, for data coders on the same salt.
    let mut header_aes_keyed: Option<SevenZipAes> = None;

    if header_id == 0x17 {
        let mut header_streams = SevenZipStreams::default();
        if !parse_seven_zip_streams_info(&mut reader, &mut header_streams)
            || header_streams.pack_sizes.len() != 1
            || header_streams.folder_coder.len() != 1
        {
            return Err("compressed 7z header");
        }
        let header_coder = header_streams.folder_coder[0];
        let header_aes = header_streams.folder_aes.first().cloned().flatten();
        if header_coder != SZ_CODER_COPY && header_coder != SZ_CODER_LZMA {
            // only a 7zAES coder makes the headers encrypted; another chain (BCJ, PPMd)
            // is merely a header compression the map does not read
            return Err(if header_streams.folder_has_aes.first() == Some(&true) {
                ContentMapper::SKIP_ENCRYPTED_HEADERS
            } else {
                "compressed 7z header"
            });
        }
        let header_crypto = match &header_aes {
            None => None,
            Some(aes) => {
                let Some(pw) = password.filter(|p| !p.is_empty()) else {
                    return Err(ContentMapper::SKIP_ENCRYPTED_HEADERS);
                };
                match aes.context(pw) {
                    Some(ctx) => Some(ctx),
                    None => return Err("archive password rejected"),
                }
            }
        };
        header_aes_keyed = header_aes;
        let pack_sz = header_streams.pack_sizes[0];
        if pack_sz == 0
            || pack_sz > 16 * 1024 * 1024
            || header_streams.pack_pos > (total_size as u64)
            || 32u64
                .saturating_add(header_streams.pack_pos)
                .saturating_add(pack_sz)
                > (total_size as u64)
        {
            return Err("implausible 7z header");
        }
        unpacked_header.resize(pack_sz as usize, 0);
        if !logical_read(32 + (header_streams.pack_pos as i64), &mut unpacked_header) {
            return Err("archive header unreadable");
        }
        if let Some(crypto) = &header_crypto {
            let plain_size = header_streams
                .folder_aes_out_sizes
                .first()
                .copied()
                .unwrap_or(0);
            if pack_sz % 16 != 0 || plain_size == 0 || plain_size > pack_sz {
                return Err("implausible 7z header");
            }
            let mut plain = vec![0u8; pack_sz as usize];
            if !crypto.decrypt_range(None, &unpacked_header, &mut plain, (pack_sz / 16) as i64) {
                return Err("archive password rejected");
            }
            plain.truncate(plain_size as usize);
            unpacked_header = plain;
        }
        if header_coder == SZ_CODER_LZMA {
            // 7-Zip packs the header with LZMA by default, whatever the data method is.
            let props = &header_streams.folder_props[0];
            let unpack_size = header_streams
                .folder_unpack_sizes
                .first()
                .copied()
                .unwrap_or(0);
            let lzma_props = props
                .first()
                .and_then(|&b| crate::archive_native::lzma::Props::from_byte(b));
            let Some(lzma_props) = lzma_props else {
                return Err("compressed 7z header");
            };
            if props.len() != 5 || unpack_size == 0 || unpack_size > 64 * 1024 * 1024 {
                return Err("compressed 7z header");
            }
            let (plain, _) = crate::archive_native::lzma::lzma(
                &unpacked_header,
                lzma_props,
                Some(unpack_size),
                unpack_size as usize,
            );
            if plain.len() as u64 != unpack_size {
                return Err(if header_crypto.is_some() {
                    "archive password rejected"
                } else {
                    "compressed 7z header"
                });
            }
            unpacked_header = plain;
        }
        if header_streams
            .folder_crcs
            .first()
            .copied()
            .flatten()
            .is_some_and(|crc| crc != crc32fast::hash(&unpacked_header))
        {
            return Err(if header_crypto.is_some() {
                "archive password rejected"
            } else {
                "archive header damaged"
            });
        }
        reader = SevenZipReader::new(&unpacked_header);
        header_id = reader.read_number();
        if header_crypto.is_some() {
            if header_id != 0x01 {
                // A wrong password decrypts to noise.
                return Err("archive password rejected");
            }
            headers_were_encrypted = true;
        }
    }
    if header_id != 0x01 {
        return Err("unsupported 7z structure");
    }

    let mut streams = SevenZipStreams::default();
    let mut names: Vec<Vec<u8>> = Vec::new();
    let mut empty_stream: Vec<bool> = Vec::new();
    let mut file_count: u64 = 0;

    loop {
        let id = reader.read_number();
        if !reader.ok || id == 0x00 {
            break;
        }
        if id == 0x02 {
            loop {
                let prop_type = reader.read_number();
                if !reader.ok || prop_type == 0x00 {
                    break;
                }
                let sz = reader.read_number();
                reader.skip(sz);
            }
        } else if id == 0x04 {
            if !parse_seven_zip_streams_info(&mut reader, &mut streams) {
                return Err("unsupported 7z structure");
            }
        } else if id == 0x05 {
            file_count = reader.read_number();
            loop {
                let prop_type = reader.read_number();
                if !reader.ok || prop_type == 0x00 {
                    break;
                }
                let prop_size = reader.read_number();
                if prop_size > (reader.buf.len() - reader.pos) as u64 {
                    return Err("unsupported 7z structure");
                }
                let prop_end = reader.pos + (prop_size as usize);
                if prop_type == 0x0e {
                    empty_stream = reader.read_bit_vector(file_count);
                } else if prop_type == 0x11 {
                    if reader.read_byte() != 0 {
                        return Err("unsupported 7z structure");
                    }
                    let mut current = Vec::new();
                    while reader.ok && reader.pos + 1 < prop_end {
                        let low = reader.read_byte();
                        let high = reader.read_byte();
                        if low == 0 && high == 0 {
                            names.push(std::mem::take(&mut current));
                        } else {
                            current.push(if high == 0 && low < 128 { low } else { b'_' });
                        }
                    }
                }
                if reader.pos > prop_end {
                    return Err("unsupported 7z structure");
                }
                reader.pos = prop_end;
            }
        } else {
            return Err("unsupported 7z structure");
        }
    }

    if !reader.ok || streams.folder_unpack_sizes.is_empty() {
        return Err("unsupported 7z structure");
    }
    if streams.folder_aes.iter().any(Option::is_some) {
        if let Some(header_aes) = &header_aes_keyed {
            for aes in streams.folder_aes.iter().flatten() {
                aes.share_key_from(header_aes);
            }
        }
        return seven_zip_inspect_encrypted(
            &streams,
            &names,
            &empty_stream,
            file_count,
            &member_indexes[..n],
            &disk_bases,
            &member_sizes[..n],
            total_size,
            &mut logical_read,
            password,
            headers_were_encrypted,
            pick,
        );
    }
    if streams.pack_sizes.len() != streams.folder_unpack_sizes.len() {
        return Err(if streams.copy_only {
            "unsupported 7z structure"
        } else {
            "non-Copy 7z coder (only copy mode maps)"
        });
    }
    if !streams.copy_only {
        if !want_lzma2 {
            return Err("non-Copy 7z coder (only copy mode maps)");
        }
        // The biggest file, its folder and its place in that folder's unpacked stream.
        let mut names_with_stream: Vec<&[u8]> = Vec::new();
        let max_names = (file_count as usize).min(names.len());
        for (i, name) in names.iter().enumerate().take(max_names) {
            let has_stream = empty_stream.is_empty() || i >= empty_stream.len() || !empty_stream[i];
            if has_stream {
                names_with_stream.push(name);
            }
        }
        let mut best: Option<(usize, i64, i64, usize)> = None; // folder, offset, size, stream no
        let mut stream_no = 0usize;
        for (f, sizes) in streams.substream_sizes.iter().enumerate() {
            let mut off: i64 = 0;
            for &sub in sizes {
                if best.is_none_or(|b| (sub as i64) > b.2) {
                    best = Some((f, off, sub as i64, stream_no));
                }
                off = off.saturating_add(sub as i64);
                stream_no += 1;
            }
        }
        let Some((folder, inner_offset_in_folder, inner_size, best_stream)) = best else {
            return Err("unsupported 7z structure");
        };
        if folder >= streams.folder_coder.len() || streams.folder_coder[folder] != SZ_CODER_LZMA2 {
            return Err("7z data is not LZMA2 (no raw chunks to borrow)");
        }
        let Some(full_name) = names_with_stream.get(best_stream) else {
            return Err("unsupported 7z structure");
        };
        let inner_name = match full_name.iter().rposition(|&b| b == b'/' || b == b'\\') {
            Some(pos) => full_name[pos + 1..].to_vec(),
            None => full_name.to_vec(),
        };
        if inner_name.is_empty() || !is_stream_eligible(&inner_name) {
            return Err("inner file is not a media file");
        }
        let mut pack_offset = 32i64.saturating_add(streams.pack_pos as i64);
        for &ps in &streams.pack_sizes[..folder] {
            pack_offset = pack_offset.saturating_add(ps as i64);
        }
        let pack_size = streams.pack_sizes[folder] as i64;
        if pack_offset < 32 || pack_size <= 0 || pack_offset.saturating_add(pack_size) > total_size
        {
            return Err("implausible data run geometry");
        }
        return Ok(SevenZipInspect::Lzma2(SevenZipLzma2Layout {
            inner_name,
            inner_size,
            inner_offset_in_folder,
            folder_unpack_size: streams.folder_unpack_sizes[folder] as i64,
            pack_offset,
            pack_size,
            dict_prop: streams.folder_props[folder].first().copied().unwrap_or(0),
        }));
    }
    for (f, &pack_size) in streams.pack_sizes.iter().enumerate() {
        if pack_size != streams.folder_unpack_sizes[f] {
            return Err("7z pack/unpack sizes disagree (not copy mode?)");
        }
    }

    let mut pack_end = streams.pack_pos;
    if pack_end > (total_size as u64) - 32 {
        return Err("implausible data run geometry");
    }
    pack_end += 32;
    for &pack_size in &streams.pack_sizes {
        if pack_size > (total_size as u64) - pack_end {
            return Err("implausible data run geometry");
        }
        pack_end += pack_size;
    }

    struct SevenZipFile {
        name: Vec<u8>,
        data_pos: i64,
        size: i64,
    }
    let mut data_files = Vec::new();
    let pack_base = 32 + (streams.pack_pos as i64);
    let mut folder_pos = pack_base;
    for (f, substreams) in streams.substream_sizes.iter().enumerate() {
        let mut file_pos = folder_pos;
        for &sub_sz in substreams {
            data_files.push(SevenZipFile {
                name: Vec::new(),
                data_pos: file_pos,
                size: sub_sz as i64,
            });
            file_pos += sub_sz as i64;
        }
        folder_pos += streams.pack_sizes[f] as i64;
    }

    let mut data_index = 0usize;
    let max_names = (file_count as usize).min(names.len());
    for i in 0..max_names {
        let has_stream = empty_stream.is_empty() || i >= empty_stream.len() || !empty_stream[i];
        if has_stream && data_index < data_files.len() {
            let base = match names[i].iter().rposition(|&b| b == b'/' || b == b'\\') {
                Some(pos) => names[i][pos + 1..].to_vec(),
                None => names[i].clone(),
            };
            data_files[data_index].name = base;
            data_index += 1;
        }
    }

    let mut primary: Option<&SevenZipFile> = None;
    for file in &data_files {
        pick.note(&file.name, file.size);
        let better = if pick.want.is_some() {
            primary.is_none() && pick.wants(&file.name, file.size)
        } else {
            primary.is_none_or(|p| file.size > p.size)
        };
        if better {
            primary = Some(file);
        }
    }
    let Some(prim) = primary else {
        return Err("unsupported 7z structure");
    };
    if prim.name.is_empty() {
        return Err("unsupported 7z structure");
    }
    if pick.checks_name() && !is_map_inner_eligible(&prim.name) {
        return Err("inner file is not a media file");
    }
    if prim.data_pos.saturating_add(prim.size) > total_size {
        return Err("implausible data run geometry");
    }

    let pieces = composite_to_members(
        &member_indexes[..n],
        &disk_bases,
        &member_sizes[..n],
        NzbgetRsByteRange {
            offset: prim.data_pos,
            size: prim.size,
        },
    );
    let mut runs = Vec::with_capacity(pieces.len());
    let mut inner_offset: i64 = 0;
    for piece in pieces {
        runs.push(NzbgetRsContentRun {
            inner_offset,
            member_index: piece.member_index,
            member_offset: piece.offset,
            size: piece.size,
        });
        inner_offset += piece.size;
    }

    Ok(SevenZipInspect::CopyRuns(
        prim.name.clone(),
        prim.size,
        runs,
    ))
}

/// The data side of [`seven_zip_inspect`] for a set with 7zAES folders: maps the biggest
/// file when its folder is stored (Copy) behind AES and holds only that file. The packed
/// stream is then one AES-256-CBC stream over the file, padded to 16 bytes.
#[allow(clippy::too_many_arguments)]
fn seven_zip_inspect_encrypted(
    streams: &SevenZipStreams,
    names: &[Vec<u8>],
    empty_stream: &[bool],
    file_count: u64,
    member_indexes: &[i32],
    disk_bases: &[i64],
    member_sizes: &[i64],
    total_size: i64,
    logical_read: &mut dyn FnMut(i64, &mut [u8]) -> bool,
    password: Option<&[u8]>,
    password_proven: bool,
    pick: &mut LayerPick,
) -> Result<SevenZipInspect, &'static str> {
    if streams.pack_sizes.len() != streams.folder_unpack_sizes.len()
        || streams.folder_aes.len() != streams.folder_unpack_sizes.len()
        || streams.folder_coder.len() != streams.folder_unpack_sizes.len()
        || streams.substream_sizes.len() != streams.folder_unpack_sizes.len()
    {
        return Err("unsupported 7z structure");
    }
    let mut names_with_stream: Vec<&[u8]> = Vec::new();
    let max_names = (file_count as usize).min(names.len());
    for (i, name) in names.iter().enumerate().take(max_names) {
        let has_stream = empty_stream.is_empty() || i >= empty_stream.len() || !empty_stream[i];
        if has_stream {
            names_with_stream.push(name);
        }
    }
    let base_of = |stream_no: usize| -> &[u8] {
        let full: &[u8] = names_with_stream.get(stream_no).copied().unwrap_or(&[]);
        match full.iter().rposition(|&b| b == b'/' || b == b'\\') {
            Some(pos) => &full[pos + 1..],
            None => full,
        }
    };
    // The biggest file (or the one asked for), its folder and its size.
    let mut best: Option<(usize, i64, usize)> = None; // folder, size, stream no
    let mut stream_no = 0usize;
    for (f, sizes) in streams.substream_sizes.iter().enumerate() {
        // A file that this function can map: alone in a stored, encrypted folder.
        let mappable = sizes.len() == 1
            && streams.folder_coder[f] == SZ_CODER_COPY
            && streams.folder_aes[f].is_some();
        for &sub in sizes {
            if mappable {
                pick.note(base_of(stream_no), sub as i64);
            }
            let better = if pick.want.is_some() {
                best.is_none() && pick.wants(base_of(stream_no), sub as i64)
            } else {
                best.is_none_or(|b| (sub as i64) > b.1)
            };
            if better {
                best = Some((f, sub as i64, stream_no));
            }
            stream_no += 1;
        }
    }
    let Some((folder, inner_size, best_stream)) = best else {
        return Err("unsupported 7z structure");
    };
    let inner_name = base_of(best_stream).to_vec();
    if inner_name.is_empty() || (pick.checks_name() && !is_map_inner_eligible(&inner_name)) {
        return Err("inner file is not a media file");
    }
    if streams.folder_coder[folder] != SZ_CODER_COPY {
        return Err("non-Copy 7z coder (only copy mode maps)");
    }
    let Some(aes) = &streams.folder_aes[folder] else {
        // The biggest file is stored in the clear next to encrypted ones: not a layout
        // 7-Zip writes for one archive, leave it alone.
        return Err("unsupported 7z structure");
    };
    if streams.substream_sizes[folder].len() != 1 {
        return Err("encrypted 7z folder with several files");
    }
    let Some(pw) = password.filter(|p| !p.is_empty()) else {
        return Err(ContentMapper::SKIP_ENCRYPTED_DATA);
    };
    let mut pack_offset = 32i64.saturating_add(streams.pack_pos as i64);
    for &ps in &streams.pack_sizes[..folder] {
        pack_offset = pack_offset.saturating_add(ps as i64);
    }
    let cipher_size = streams.pack_sizes[folder] as i64;
    if inner_size <= 0
        || cipher_size % 16 != 0
        || cipher_size != (inner_size + 15) / 16 * 16
        || (streams.folder_aes_out_sizes[folder] as i64 != inner_size
            && streams.folder_aes_out_sizes[folder] as i64 != cipher_size)
        || pack_offset < 32
        || pack_offset.saturating_add(cipher_size) > total_size
    {
        return Err("implausible data run geometry");
    }
    let Some(crypto) = aes.context(pw) else {
        return Err("archive password rejected");
    };
    if !password_proven {
        // Nothing has checked the password yet (the headers were readable without it): the
        // zero padding of the last block does, when the file does not end on a block.
        let pad = (cipher_size - inner_size) as usize;
        let mut tail = [0u8; 32];
        let have_prev = cipher_size >= 32;
        let from = if have_prev {
            cipher_size - 32
        } else {
            cipher_size - 16
        };
        let len = if have_prev { 32 } else { 16 };
        if pad == 0 || !logical_read(pack_offset + from, &mut tail[..len]) {
            return Err("archive password cannot be checked");
        }
        let mut plain = [0u8; 16];
        let ok = if have_prev {
            let prev: [u8; 16] = tail[..16].try_into().unwrap_or([0u8; 16]);
            crypto.decrypt_range(Some(&prev), &tail[16..32], &mut plain, 1)
        } else {
            crypto.decrypt_range(None, &tail[..16], &mut plain, 1)
        };
        if !ok || plain[16 - pad..].iter().any(|&b| b != 0) {
            return Err("archive password rejected");
        }
    }

    let pieces = composite_to_members(
        member_indexes,
        disk_bases,
        member_sizes,
        NzbgetRsByteRange {
            offset: pack_offset,
            size: cipher_size,
        },
    );
    let mut runs = Vec::with_capacity(pieces.len());
    let mut cipher_data_offsets = Vec::with_capacity(pieces.len());
    let mut cipher_sizes = Vec::with_capacity(pieces.len());
    let mut inner_offset: i64 = 0;
    for piece in pieces {
        let plain = piece.size.min(inner_size - inner_offset);
        if plain <= 0 {
            // Only padding of the last block lies in this member: it belongs to the
            // previous run's cipher bytes, which must stay contiguous, so give up.
            return Err("implausible data run geometry");
        }
        runs.push(NzbgetRsContentRun {
            inner_offset,
            member_index: piece.member_index,
            member_offset: piece.offset,
            size: plain,
        });
        cipher_data_offsets.push(piece.offset);
        cipher_sizes.push(piece.size);
        inner_offset += plain;
    }
    Ok(SevenZipInspect::EncryptedCopyRuns(SevenZipEncryptedMap {
        inner_name,
        inner_size,
        runs,
        cipher_data_offsets,
        cipher_sizes,
        crypto,
    }))
}

/// `ContentMap::ReadInnerDecrypted` (`ContentMap.cpp`): computes the 16-byte AES-CBC
/// block-aligned `[cipher_from, cipher_to)` bounds covering `[inner_offset, inner_offset + inner_size)`
/// and validates it against `inner_size_total` and `cipher_stream_size`.
/// Returns `(valid, empty, cipher_from, cipher_to)`.
// OPEN ITEM (zipfast): `crypto::cbc_rebuild_span` adds a trailing check block and clamps
// to the stream, where this returns the bare block-aligned span with validity flags for
// a caller-given `block_size`; zipfast has no equivalent, so this stays local.
pub fn content_map_calc_decrypt_cipher_bounds(
    inner_offset: i64,
    inner_size: i64,
    inner_size_total: i64,
    block_size: i64,
    cipher_stream_size: i64,
) -> (bool, bool, i64, i64) {
    if inner_offset < 0
        || inner_size < 0
        || block_size <= 0
        || inner_offset.saturating_add(inner_size) > inner_size_total
    {
        return (false, false, 0, 0);
    }
    if inner_size == 0 {
        return (true, true, 0, 0);
    }
    let end = inner_offset + inner_size;
    let cipher_from = (inner_offset / block_size) * block_size;
    let cipher_to = ((end + block_size - 1) / block_size) * block_size;
    if cipher_to > cipher_stream_size {
        return (false, false, cipher_from, cipher_to);
    }
    (true, false, cipher_from, cipher_to)
}

/// `ContentMapper::IsCompressibleArchive` (`ContentMap.cpp`): returns `true` if `format` is one of
/// the compressible archive formats (`FORMAT_RAR`, `FORMAT_ZIP`, or `FORMAT_SEVEN_ZIP`).
#[inline]
pub fn content_mapper_is_compressible_archive(format: i32) -> bool {
    format == FORMAT_RAR || format == FORMAT_ZIP || format == FORMAT_SEVEN_ZIP
}

/// `ContentMapper::BuildRarMap` (`ContentMap.cpp`): classifies an unreadable RAR volume (`1` = encrypted
/// headers, `2` = unreadable headers in more than one volume, `0` = first unknown volume).
#[inline]
pub fn content_mapper_classify_unreadable_rar_vol(
    has_source: bool,
    is_encrypted: bool,
    unknown_volume: i32,
) -> i32 {
    if has_source && is_encrypted {
        1
    } else if unknown_volume >= 0 {
        2
    } else {
        0
    }
}

/// Formats the `DEBUG`-build RAR volume and file-entry diagnostic lines matching
/// `ContentMapDetail::LogDebugRarVolume`.
pub fn format_rar_volume_debug_lines(
    member_name: &[u8],
    vol: &crate::rarreader::Volume,
    files: &[crate::rarreader::RarFile],
) -> Vec<Vec<u8>> {
    let member_c = &member_name[..member_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(member_name.len())];
    let mut lines = Vec::with_capacity(1 + files.len());
    let mut vol_line = format!(
        "Volume: version:{}, multi:{}, vol-no:{}, new-naming:{}, has-next:{}, encrypted:{}, file-count:{}, [",
        vol.version,
        i32::from(vol.multi_volume),
        vol.volume_no as i32,
        i32::from(vol.new_naming),
        i32::from(vol.has_next_volume),
        i32::from(vol.encrypted),
        files.len() as i32,
    )
    .into_bytes();
    vol_line.extend_from_slice(base_file_name(member_c));
    vol_line.push(b']');
    lines.push(vol_line);

    for rf in files {
        let fn_c = &rf.filename[..rf
            .filename
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(rf.filename.len())];
        let mut file_line = format!(
            "  time:{}, size:{}, attr:{}, split-before:{}, split-after:{}, [",
            rf.time as i32,
            rf.size,
            rf.attr as i32,
            i32::from(rf.split_before),
            i32::from(rf.split_after),
        )
        .into_bytes();
        file_line.extend_from_slice(fn_c);
        file_line.push(b']');
        lines.push(file_line);
    }
    lines
}

// ============================================================================
// StreamRepairController Hot-Path Helpers
// ============================================================================

/// `StreamRepairController::BuildProbeWindows`: builds present-byte probe windows
/// hugging each current hole, clipped against `original_holes`, and coalesces overlaps.
pub fn build_probe_windows(
    inner_size: i64,
    holes: &[NzbgetRsByteRange],
    original_holes: &[NzbgetRsByteRange],
    probe_count: i32,
    min_probe_compare_bytes: i64,
) -> Vec<NzbgetRsByteRange> {
    let max_windows = (probe_count.max(0) as usize).saturating_mul(2);
    let mut windows = Vec::new();
    for &hole in holes {
        if windows.len() >= max_windows {
            break;
        }
        let hole_end = range_end(hole);
        let mut low_clip: i64 = 0;
        let mut high_clip: i64 = inner_size;
        for &other in original_holes {
            let other_end = range_end(other);
            if other.offset < hole.offset {
                low_clip = low_clip.max(other_end);
            }
            if other_end > hole_end {
                high_clip = high_clip.min(other.offset);
            }
        }
        let before_from = low_clip.max(hole.offset.saturating_sub(min_probe_compare_bytes));
        if before_from < hole.offset {
            windows.push(NzbgetRsByteRange {
                offset: before_from,
                size: hole.offset - before_from,
            });
        }
        let after_to = high_clip.min(hole_end.saturating_add(min_probe_compare_bytes));
        if hole_end < after_to {
            windows.push(NzbgetRsByteRange {
                offset: hole_end,
                size: after_to - hole_end,
            });
        }
    }
    content_mapper_coalesce_ranges(&windows)
}

/// `StreamRepairController::PlainCompareFloor`: computes the required compare floor
/// for a plaintext target set (`-1` if fewer than 64 bytes are reachable).
pub fn plain_compare_floor(
    runs: &[NzbgetRsContentRun],
    original_inner_holes: &[NzbgetRsByteRange],
    windows: &[NzbgetRsByteRange],
) -> i64 {
    let mut mapped_bytes: i64 = 0;
    for run in runs {
        mapped_bytes = mapped_bytes.wrapping_add(run.size);
    }
    let present = mapped_bytes.wrapping_sub(total_size(original_inner_holes));
    let base = present.clamp(64, 16 * 1024);
    let mut achievable: i64 = 0;
    for &window in windows {
        for piece in content_map_from_inner(runs, window) {
            achievable = achievable.wrapping_add(piece.size);
        }
    }
    if achievable < 64 {
        -1
    } else {
        base.min(achievable)
    }
}

/// `VerifyEncryptedFromSource` `chainStart`: finds the first 16-byte block in `[window.offset/block_size*block_size, window_end)`
/// whose predecessor block is outside `original_holes` (or block 0).
pub fn encrypted_chain_start(
    window_offset: i64,
    window_end: i64,
    block_size: i64,
    original_holes: &[NzbgetRsByteRange],
) -> i64 {
    if block_size <= 0 {
        return window_offset;
    }
    let mut block_from = (window_offset / block_size) * block_size;
    while block_from > 0 && block_from < window_end {
        let mut prev_present = true;
        for &hole in original_holes {
            let hole_end = range_end(hole);
            prev_present &= hole_end <= block_from - block_size || hole.offset >= block_from;
        }
        if prev_present {
            break;
        }
        block_from += block_size;
    }
    block_from
}

/// Checks whether `data` contains at least two distinct byte values (non-constant run).
pub fn buffer_has_varied_data(data: &[u8]) -> bool {
    if data.len() < 2 {
        return false;
    }
    let first = data[0];
    data[1..].iter().any(|&b| b != first)
}

fn locale_casecmp(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    let la = c_lower_bytes(a);
    let lb = c_lower_bytes(b);
    for (&ca, &cb) in la.iter().zip(lb.iter()) {
        if ca != cb {
            return ca.cmp(&cb);
        }
    }
    la.len().cmp(&lb.len())
}

/// `StreamRepairController::ComputePositionalRanks` per-target rank and window size.
pub fn compute_positional_rank(
    member_names: &[&[u8]],
    member_sizes: &[i64],
    target_filename: &[u8],
    target_decoded_size: i64,
) -> (i32, i32) {
    let mut rank: i32 = 0;
    let mut window_size: i32 = 0;
    let mut self_seen = false;
    let n = member_names.len().min(member_sizes.len());
    for i in 0..n {
        let sz = member_sizes[i];
        if sz <= 0 || !crate::dupefallback::sizes_match(sz, target_decoded_size, 8) {
            continue;
        }
        window_size += 1;
        let ord = locale_casecmp(member_names[i], target_filename);
        if ord == std::cmp::Ordering::Equal {
            self_seen = true;
            continue;
        }
        if ord == std::cmp::Ordering::Less {
            rank += 1;
        }
    }
    if self_seen {
        (rank, window_size)
    } else {
        (-1, 0)
    }
}

fn ends_with_par2_ci(filename: &[u8]) -> bool {
    filename.len() >= 5 && c_lower_bytes(&filename[filename.len() - 5..]) == b".par2"
}

/// `DupeStreamRepair::SelectWholeFileDonor`: returns the unique matching donor index (`-1` if none).
#[allow(clippy::too_many_arguments)]
pub fn select_whole_file_donor(
    target_filename: &[u8],
    target_encoded_size: i64,
    target_article_count: i32,
    target_steps_hash: u64,
    donor_set: &[u8],
    donor_filenames: &[&[u8]],
    donor_sizes: &[i64],
    donor_is_par: &[u8],
    donor_has_articles: &[u8],
    donor_is_claimed: &[u8],
    donor_steps_hashes: &[u64],
) -> i32 {
    if target_filename.is_empty()
        || ends_with_par2_ci(target_filename)
        || target_encoded_size <= 0
        || target_article_count <= 0
    {
        return -1;
    }
    let n = donor_filenames
        .len()
        .min(donor_sizes.len())
        .min(donor_is_par.len())
        .min(donor_has_articles.len())
        .min(donor_is_claimed.len())
        .min(donor_steps_hashes.len());
    let mut pool = Vec::new();
    for i in 0..n {
        if donor_is_par[i] == 0
            && !ends_with_par2_ci(donor_filenames[i])
            && donor_has_articles[i] != 0
            && donor_is_claimed[i] == 0
            && (donor_set.is_empty() || volume_set_key(donor_filenames[i]) == donor_set)
            && crate::dupefallback::sizes_match(donor_sizes[i], target_encoded_size, 64)
        {
            pool.push(i);
        }
    }
    let unique = |pred: &dyn Fn(usize) -> bool| -> Option<usize> {
        let mut found = None;
        for &idx in &pool {
            if pred(idx) {
                if found.is_some() {
                    return None;
                }
                found = Some(idx);
            }
        }
        found
    };
    if target_steps_hash != 0 {
        if let Some(idx) = unique(&|i| donor_steps_hashes[i] == target_steps_hash) {
            return idx as i32;
        }
    }
    if let Some(idx) = unique(&|i| {
        locale_casecmp(donor_filenames[i], target_filename) == std::cmp::Ordering::Equal
    }) {
        return idx as i32;
    }
    let target_key = volume_key(target_filename);
    if !target_key.is_empty() {
        if let Some(idx) = unique(&|i| volume_key(donor_filenames[i]) == target_key) {
            return idx as i32;
        }
    }
    -1
}

/// `DupeStreamRepair::SelectDonorCandidates`: returns ordered candidate donor indices.
#[allow(clippy::too_many_arguments)]
pub fn select_donor_candidates(
    target_filename: &[u8],
    target_decoded_file_size: i64,
    positional_rank: i32,
    positional_window: i32,
    max_candidates: i32,
    target_steps_hash: u64,
    donor_filenames: &[&[u8]],
    donor_sizes: &[i64],
    donor_is_par: &[u8],
    donor_has_articles: &[u8],
    donor_is_claimed: &[u8],
    donor_steps_hashes: &[u64],
) -> Vec<i32> {
    if target_filename.is_empty() || ends_with_par2_ci(target_filename) || max_candidates <= 0 {
        return Vec::new();
    }
    let n = donor_filenames
        .len()
        .min(donor_sizes.len())
        .min(donor_is_par.len())
        .min(donor_has_articles.len())
        .min(donor_is_claimed.len())
        .min(donor_steps_hashes.len());
    let mut window = Vec::new();
    for i in 0..n {
        if donor_is_par[i] == 0
            && !ends_with_par2_ci(donor_filenames[i])
            && donor_has_articles[i] != 0
            && crate::dupefallback::sizes_match(donor_sizes[i], target_decoded_file_size, 8)
        {
            window.push(i);
        }
    }
    let mut candidates: Vec<i32> = Vec::new();
    let mut add = |idx: usize| {
        if (candidates.len() as i32) < max_candidates
            && donor_is_claimed[idx] == 0
            && !candidates.contains(&(idx as i32))
        {
            candidates.push(idx as i32);
        }
    };

    if target_steps_hash != 0 {
        let mut step_match: Option<usize> = None;
        let mut ambiguous = false;
        for i in 0..n {
            if donor_is_par[i] == 0
                && !ends_with_par2_ci(donor_filenames[i])
                && donor_steps_hashes[i] == target_steps_hash
            {
                ambiguous = step_match.is_some();
                step_match = Some(i);
            }
        }
        if let Some(idx) = step_match {
            if !ambiguous {
                add(idx);
            }
        }
    }

    for &idx in &window {
        if locale_casecmp(donor_filenames[idx], target_filename) == std::cmp::Ordering::Equal {
            add(idx);
        }
    }

    let target_key = volume_key(target_filename);
    if !target_key.is_empty() {
        let mut key_match: Option<usize> = None;
        let mut ambiguous = false;
        for &idx in &window {
            if volume_key(donor_filenames[idx]) == target_key {
                ambiguous = key_match.is_some();
                key_match = Some(idx);
            }
        }
        if let Some(idx) = key_match {
            if !ambiguous {
                add(idx);
            }
        }
    }

    if positional_rank >= 0
        && positional_window >= 2
        && (window.len() as i32) == positional_window
        && (positional_rank as usize) < window.len()
    {
        let mut by_name = window.clone();
        by_name.sort_by(|&a, &b| locale_casecmp(donor_filenames[a], donor_filenames[b]));
        add(by_name[positional_rank as usize]);
    }

    let mut by_size = window;
    by_size.sort_by_key(|&idx| {
        let sz = donor_sizes[idx];
        if sz >= target_decoded_file_size {
            sz.wrapping_sub(target_decoded_file_size)
        } else {
            target_decoded_file_size.wrapping_sub(sz)
        }
    });
    for idx in by_size {
        add(idx);
    }

    candidates
}

/// `StreamRepairController::ProveDonorOnIntactFile` candidate selection.
#[allow(clippy::too_many_arguments)]
pub fn select_intact_proof_candidates(
    intact_basename: &[u8],
    intact_size: i64,
    donor_set: &[u8],
    stand_in_index: i32,
    max_candidates: i32,
    donor_filenames: &[&[u8]],
    donor_sizes: &[i64],
    donor_has_articles: &[u8],
    donor_is_claimed: &[u8],
) -> Vec<i32> {
    if max_candidates <= 0 {
        return Vec::new();
    }
    let n = donor_filenames
        .len()
        .min(donor_sizes.len())
        .min(donor_has_articles.len())
        .min(donor_is_claimed.len());
    let vol_key = volume_key(intact_basename);
    let mut candidates: Vec<i32> = Vec::new();
    for pass in 0..2 {
        for i in 0..n {
            if (candidates.len() as i32) >= max_candidates {
                break;
            }
            if (i as i32) == stand_in_index
                || donor_is_claimed[i] != 0
                || donor_has_articles[i] == 0
                || volume_set_key(donor_filenames[i]) != donor_set
                || !crate::dupefallback::sizes_match(donor_sizes[i], intact_size, 8)
                || candidates.contains(&(i as i32))
            {
                continue;
            }
            let same_number = volume_key(donor_filenames[i]) == vol_key;
            if (pass == 0 && same_number) || (pass == 1 && !same_number) {
                candidates.push(i as i32);
            }
        }
    }
    candidates
}

/// `StreamRepairController::VerifyDonor` probe and reserve selection.
pub fn select_verify_donor_probes(
    donor_ranges: &[NzbgetRsByteRange],
    holes: &[NzbgetRsByteRange],
    decoded_file_size: i64,
    probe_count: i32,
) -> (Vec<i32>, Vec<i32>) {
    let mut probe_parts = select_probe_parts(donor_ranges, holes, probe_count);
    let mut reserve = Vec::new();
    if !probe_parts.is_empty() {
        for part_index in select_probe_parts(donor_ranges, holes, donor_ranges.len() as i32) {
            if !probe_parts.contains(&part_index) {
                reserve.push(part_index);
            }
        }
    } else if !donor_ranges.is_empty() && !holes.is_empty() {
        let donors: Vec<crate::streampatchparts::Range> = donor_ranges
            .iter()
            .map(|r| crate::streampatchparts::Range {
                offset: r.offset,
                size: r.size,
            })
            .collect();
        let hole_ranges: Vec<crate::streampatchparts::Range> = holes
            .iter()
            .map(|r| crate::streampatchparts::Range {
                offset: r.offset,
                size: r.size,
            })
            .collect();
        let mut pool = vec![0i32; donors.len()];
        let count = crate::streampatchparts::select(&donors, &hole_ranges, 1, &mut pool);
        pool.truncate(count);
        let mut overlaps: Vec<(i64, i32)> = Vec::new();
        for part_index in pool {
            if part_index < 0 || (part_index as usize) >= donor_ranges.len() {
                continue;
            }
            let mut present = vec![donor_ranges[part_index as usize]];
            for &hole in holes {
                present = subtract_covered(&present, hole);
            }
            let overlap = total_size(&present);
            if overlap > 0 {
                overlaps.push((overlap, part_index));
            }
        }
        overlaps.sort_by(|a, b| b.0.cmp(&a.0));
        let base = (decoded_file_size.wrapping_sub(total_size(holes))).clamp(64, 16 * 1024);
        let mut pooled: i64 = 0;
        for (overlap, part_index) in overlaps {
            let pc = probe_parts.len() as i32;
            let pool_stop =
                pc >= probe_count && (pooled >= base || pc >= probe_count.saturating_mul(2));
            if pool_stop {
                reserve.push(part_index);
            } else {
                probe_parts.push(part_index);
                pooled = pooled.wrapping_add(overlap);
            }
        }
    }
    (probe_parts, reserve)
}

/// `StreamRepairController::VerifyEncryptedFromSource` compare floor (`-1` if `< 64` bytes reachable).
pub fn encrypted_compare_floor(
    inner_size: i64,
    block_size: i64,
    runs: &[NzbgetRsContentRun],
    original_holes: &[NzbgetRsByteRange],
    windows: &[NzbgetRsByteRange],
) -> i64 {
    if block_size <= 0 {
        return -1;
    }
    let last_computable = (inner_size / block_size) * block_size;
    let mut mapped_bytes: i64 = 0;
    for run in runs {
        mapped_bytes = mapped_bytes.wrapping_add(run.size);
    }
    let base = (mapped_bytes.wrapping_sub(total_size(original_holes))).clamp(64, 16 * 1024);
    let mut achievable: i64 = 0;
    for &window in windows {
        let window_end = range_end(window).min(last_computable);
        let block_from =
            encrypted_chain_start(window.offset, window_end, block_size, original_holes);
        let from = window.offset.max(block_from);
        if window_end > from {
            achievable = achievable.wrapping_add(window_end - from);
        }
    }
    if achievable < 64 {
        -1
    } else {
        base.min(achievable)
    }
}

/// `StreamRepairController::PatchEncryptedFromSource` chunk hole/present partitioning.
pub fn partition_encrypted_chunk(
    block_from: i64,
    chunk_end: i64,
    live_holes: &[NzbgetRsByteRange],
) -> (Vec<NzbgetRsByteRange>, Vec<NzbgetRsByteRange>) {
    let mut hole_parts = Vec::new();
    for &live in live_holes {
        let from = live.offset.max(block_from);
        let to = range_end(live).min(chunk_end);
        if from < to {
            hole_parts.push(NzbgetRsByteRange {
                offset: from,
                size: to - from,
            });
        }
    }
    let mut present_parts = vec![NzbgetRsByteRange {
        offset: block_from,
        size: chunk_end - block_from,
    }];
    for &part in &hole_parts {
        present_parts = subtract_covered(&present_parts, part);
    }
    (hole_parts, present_parts)
}

/// `ContentMapper::BuildRepairSets` inner-hole mapping and sorting.
pub fn content_mapper_collect_inner_holes(
    runs: &[NzbgetRsContentRun],
    hole_member_indices: &[i32],
    holes: &[NzbgetRsByteRange],
) -> Vec<NzbgetRsByteRange> {
    let mut inner_holes = Vec::new();
    for (&member_idx, &hole) in hole_member_indices.iter().zip(holes.iter()) {
        inner_holes.extend(content_map_to_inner(runs, member_idx, hole));
    }
    inner_holes.sort_by_key(|r| r.offset);
    inner_holes
}

#[derive(Debug, Clone)]
pub struct RarFileEntryInput<'a> {
    pub volume_index: i32,
    pub filename: &'a [u8],
    pub size: i64,
    pub packed_size: i64,
    pub data_offset: i64,
    pub stored: bool,
    pub encrypted_data: bool,
    pub has_salt: bool,
    pub salt: [u8; 8],
    pub has_crypt: bool,
    pub crypt_version: i32,
    pub crypt_kdf_count: i32,
    pub crypt_salt: [u8; 16],
    pub crypt_iv: [u8; 16],
}

#[derive(Debug, Clone)]
pub struct RarMapOutput {
    pub inner_name: Vec<u8>,
    pub inner_size: i64,
    pub runs: Vec<NzbgetRsContentRun>,
    pub encrypted: bool,
    pub cipher_data_offsets: Vec<i64>,
    pub cipher_sizes: Vec<i64>,
}

/// `ContentMapper::BuildRarMap` run validation and `ContentMap` construction.
#[allow(clippy::too_many_arguments)]
pub fn content_mapper_build_rar_map<FCrypto>(
    unknown_volume: i32,
    has_password: bool,
    vol_readable: &[u8],
    vol_versions: &[i32],
    vol_member_indices: &[i32],
    vol_has_source: &[u8],
    vol_source_sizes: &[i64],
    entries: &[RarFileEntryInput<'_>],
    make_crypto: FCrypto,
) -> Result<RarMapOutput, &'static str>
where
    FCrypto: FnMut(usize, i32) -> bool,
{
    content_mapper_build_rar_map_pick(
        unknown_volume,
        has_password,
        vol_readable,
        vol_versions,
        vol_member_indices,
        vol_has_source,
        vol_source_sizes,
        entries,
        make_crypto,
        &mut LayerPick::default(),
    )
}

/// [`content_mapper_build_rar_map`] for the file `pick` asks for.
#[allow(clippy::too_many_arguments)]
pub fn content_mapper_build_rar_map_pick<FCrypto>(
    unknown_volume: i32,
    has_password: bool,
    vol_readable: &[u8],
    vol_versions: &[i32],
    vol_member_indices: &[i32],
    vol_has_source: &[u8],
    vol_source_sizes: &[i64],
    entries: &[RarFileEntryInput<'_>],
    mut make_crypto: FCrypto,
    pick: &mut LayerPick,
) -> Result<RarMapOutput, &'static str>
where
    FCrypto: FnMut(usize, i32) -> bool,
{
    let vol_count = vol_readable
        .len()
        .min(vol_versions.len())
        .min(vol_member_indices.len())
        .min(vol_has_source.len())
        .min(vol_source_sizes.len());

    // By default the biggest file of the first readable volume is mapped. Later volumes
    // are looked at only to list the files (`nested`) or to find the one asked for.
    let mut primary: Option<&RarFileEntryInput<'_>> = None;
    let mut first_volume_seen = false;
    for (v, &readable) in vol_readable.iter().take(vol_count).enumerate() {
        if readable == 0 {
            continue;
        }
        for entry in entries.iter().filter(|e| e.volume_index == v as i32) {
            if entry.stored {
                pick.note(base_file_name(entry.filename), entry.size);
            }
            if pick.want.is_some() {
                if primary.is_none() && pick.wants(base_file_name(entry.filename), entry.size) {
                    primary = Some(entry);
                }
            } else if !first_volume_seen && primary.map_or(true, |p| entry.size > p.size) {
                primary = Some(entry);
            }
        }
        first_volume_seen = true;
        if !pick.nested && (pick.want.is_none() || primary.is_some()) {
            break;
        }
    }
    let Some(primary) = primary else {
        return Err("no file entries in the first readable volume");
    };

    let inner_name = base_file_name(primary.filename).to_vec();
    let inner_size = primary.size;
    if pick.checks_name() && !is_map_inner_eligible(&inner_name) {
        return Err("inner file is not a media file");
    }

    #[derive(Clone, Default)]
    struct VolumeRun {
        entry_index: usize,
        packed_size: i64,
        data_offset: i64,
        version: i32,
        encrypted: bool,
        has_salt: bool,
        salt: [u8; 8],
        has_crypt: bool,
        crypt_version: i32,
        crypt_kdf_count: i32,
        crypt_salt: [u8; 16],
        crypt_iv: [u8; 16],
    }

    let mut runs: Vec<VolumeRun> = (0..vol_count)
        .map(|_| VolumeRun {
            data_offset: -1,
            ..Default::default()
        })
        .collect();
    let mut known_packed: i64 = 0;
    let mut any_encrypted = false;
    let mut any_plain = false;

    for i in 0..vol_count {
        if vol_readable[i] == 0 {
            continue;
        }
        for (entry_idx, entry) in entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.volume_index == i as i32)
        {
            if locale_casecmp(base_file_name(entry.filename), &inner_name)
                != std::cmp::Ordering::Equal
            {
                continue;
            }
            if !entry.stored {
                return Err("compressed archive (only store mode is mappable)");
            }
            if entry.encrypted_data {
                if !has_password {
                    return Err("encrypted archive data");
                }
                any_encrypted = true;
                runs[i].entry_index = entry_idx;
                runs[i].encrypted = true;
                runs[i].version = vol_versions[i];
                if entry.has_salt {
                    runs[i].has_salt = true;
                    runs[i].salt = entry.salt;
                }
                if entry.has_crypt {
                    runs[i].has_crypt = true;
                    runs[i].crypt_version = entry.crypt_version;
                    runs[i].crypt_kdf_count = entry.crypt_kdf_count;
                    runs[i].crypt_salt = entry.crypt_salt;
                    runs[i].crypt_iv = entry.crypt_iv;
                }
            } else {
                any_plain = true;
            }
            if entry.size != inner_size {
                return Err("inconsistent inner file size across volumes");
            }
            let src_sz = vol_source_sizes[i];
            if entry.data_offset < 0
                || entry.packed_size < 0
                || vol_has_source[i] == 0
                || entry.data_offset > src_sz
                || entry.packed_size > src_sz - entry.data_offset
            {
                return Err("implausible data run geometry");
            }
            runs[i].packed_size = entry.packed_size;
            runs[i].data_offset = entry.data_offset;
            known_packed = known_packed.wrapping_add(entry.packed_size);
        }
    }

    if any_encrypted {
        if any_plain {
            return Err("encrypted volume geometry does not fit store mode");
        }
        let enc_vols: Vec<usize> = (0..vol_count)
            .filter(|&i| runs[i].data_offset >= 0 && runs[i].encrypted)
            .collect();
        if enc_vols.is_empty() {
            return Err("encrypted volume geometry does not fit store mode");
        }
        let first = enc_vols[0];
        let version = runs[first].version;
        if version == 3 {
            if !runs[first].has_salt || !make_crypto(runs[first].entry_index, 3) {
                return Err("encrypted archive without crypto parameters");
            }
        } else if version == 5 {
            if !runs[first].has_crypt || runs[first].crypt_version != 0 {
                return Err("encrypted archive without crypto parameters");
            }
            if !make_crypto(runs[first].entry_index, 5) {
                return Err("archive password rejected");
            }
        } else {
            return Err("encrypted archive without crypto parameters");
        }

        for &v in &enc_vols[1..] {
            let vr = &runs[v];
            if vr.version != version {
                return Err("encrypted volume geometry does not fit store mode");
            }
            if version == 3 && (!vr.has_salt || vr.salt != runs[first].salt) {
                return Err("encrypted volume geometry does not fit store mode");
            }
            if version == 5
                && (!vr.has_crypt
                    || vr.crypt_version != runs[first].crypt_version
                    || vr.crypt_kdf_count != runs[first].crypt_kdf_count
                    || vr.crypt_salt != runs[first].crypt_salt
                    || vr.crypt_iv != runs[first].crypt_iv)
            {
                return Err("encrypted volume geometry does not fit store mode");
            }
        }

        let mut cipher_total: i64 = 0;
        for &v in &enc_vols {
            if runs[v].packed_size <= 0 {
                return Err("encrypted volume geometry does not fit store mode");
            }
            cipher_total = cipher_total.wrapping_add(runs[v].packed_size);
        }
        let pad = (16 - (inner_size % 16)) % 16;
        // A volume whose headers are unreadable (its first article lost, or the whole volume)
        // holds the rest of the one cipher stream: what the others leave of the padded inner
        // size. Its own bytes are not mapped; the other volumes still are (the cipher stream
        // keeps its key and IV across volumes, so their places in it hold; a hole right after
        // it has no predecessor block and is skipped, and nothing reads across it).
        // That rest places the volumes after it only when no other share is missing: the
        // volumes holding the file run from the first volume without a gap but this one, and
        // the rest is as long as another middle volume's share (the last one's is shorter),
        // and shorter than the volume itself when it is on disk.
        // OPEN ITEM (zipfast): RAR cipher-stream geometry kept in RustyGet.
        let unknown_cipher = if unknown_volume >= 0 {
            let u = unknown_volume as usize;
            let rest = inner_size.saturating_add(pad).saturating_sub(cipher_total);
            let lo = enc_vols[0].min(u);
            let hi = enc_vols[enc_vols.len() - 1].max(u);
            let contiguous = lo == 0 && (lo..=hi).all(|v| v == u || enc_vols.contains(&v));
            let middle = |v: usize| v > lo && v < hi;
            let max_share = enc_vols.iter().map(|&v| runs[v].packed_size).max().unwrap_or(0);
            let peer = enc_vols.iter().find(|&&v| middle(v)).map(|&v| runs[v].packed_size);
            let fits = match peer {
                Some(p) if middle(u) => rest == p,
                _ => rest <= max_share,
            };
            let on_disk = vol_has_source.get(u).copied().unwrap_or(0) != 0
                && vol_source_sizes.get(u).copied().unwrap_or(0) > 0;
            if rest <= 0 || !contiguous || !fits || (on_disk && rest >= vol_source_sizes[u]) {
                return Err("encrypted volume geometry does not fit store mode");
            }
            cipher_total = cipher_total.saturating_add(rest);
            rest
        } else {
            0
        };
        if inner_size <= 0
            || cipher_total < inner_size
            || cipher_total - inner_size != pad
            || cipher_total % 16 != 0
        {
            return Err("encrypted volume geometry does not fit store mode");
        }

        let mut out_runs = Vec::with_capacity(enc_vols.len());
        let mut cipher_data_offsets = Vec::with_capacity(enc_vols.len());
        let mut cipher_sizes = Vec::with_capacity(enc_vols.len());
        let mut cipher_base: i64 = 0;
        for v in 0..vol_count {
            if v as i32 == unknown_volume {
                cipher_base = cipher_base.wrapping_add(unknown_cipher);
                continue;
            }
            if !enc_vols.contains(&v) {
                continue;
            }
            let plain_chunk = runs[v].packed_size.min(inner_size - cipher_base);
            if plain_chunk <= 0 {
                return Err("encrypted volume geometry does not fit store mode");
            }
            out_runs.push(NzbgetRsContentRun {
                inner_offset: cipher_base,
                member_index: vol_member_indices[v],
                member_offset: runs[v].data_offset,
                size: plain_chunk,
            });
            cipher_data_offsets.push(runs[v].data_offset);
            cipher_sizes.push(runs[v].packed_size);
            cipher_base = cipher_base.wrapping_add(runs[v].packed_size);
        }
        return Ok(RarMapOutput {
            inner_name,
            inner_size,
            runs: out_runs,
            encrypted: true,
            cipher_data_offsets,
            cipher_sizes,
        });
    }

    if unknown_volume < 0 {
        if known_packed > inner_size {
            return Err("packed sizes exceed the inner file size");
        }
        if known_packed != inner_size {
            return Err("packed sizes do not sum to the inner file size");
        }
    } else {
        if known_packed > inner_size {
            return Err("packed sizes exceed the inner file size");
        }
        if (unknown_volume as usize) < runs.len() {
            runs[unknown_volume as usize].packed_size = inner_size - known_packed;
            runs[unknown_volume as usize].data_offset = -1;
        }
    }

    let mut out_runs = Vec::new();
    let mut inner_offset: i64 = 0;
    for i in 0..vol_count {
        if runs[i].data_offset >= 0 && runs[i].packed_size > 0 {
            out_runs.push(NzbgetRsContentRun {
                inner_offset,
                member_index: vol_member_indices[i],
                member_offset: runs[i].data_offset,
                size: runs[i].packed_size,
            });
        }
        inner_offset = inner_offset.wrapping_add(runs[i].packed_size);
    }

    Ok(RarMapOutput {
        inner_name,
        inner_size,
        runs: out_runs,
        encrypted: false,
        cipher_data_offsets: Vec::new(),
        cipher_sizes: Vec::new(),
    })
}

/// `DupeStreamRepair::SelectExtractedInner`: walks `dir` recursively without following
/// symlinks, returning `(selected_path, found_symlink)`.
pub fn select_extracted_inner(dir: &[u8], inner_size: i64, inner_name: &[u8]) -> (Vec<u8>, bool) {
    let (path, found_symlink, _) = pick_extracted_inner(dir, inner_size, inner_name);
    (path, found_symlink)
}

/// [`select_extracted_inner`], also telling whether the walk saw every extracted file: only
/// then does an empty pick mean no file has `inner_size`.
fn pick_extracted_inner(dir: &[u8], inner_size: i64, inner_name: &[u8]) -> (Vec<u8>, bool, bool) {
    if dir.is_empty() || inner_size < 0 {
        return (Vec::new(), false, false);
    }
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    const MAX_EXTRACTED_ENTRIES: usize = 10000;
    let mut entry_count: usize = 0;
    let mut extracted_bytes: i64 = 0;
    let mut matches: Vec<Vec<u8>> = Vec::new();
    let mut stack = vec![PathBuf::from(OsStr::from_bytes(dir))];
    let mut walked_all = true;

    while let Some(cur) = stack.pop() {
        let rd = match std::fs::read_dir(&cur) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                walked_all = false;
                continue;
            }
            Err(_) => {
                walked_all = false;
                break;
            }
        };
        for entry_res in rd {
            let Ok(entry) = entry_res else {
                return (Vec::new(), false, false);
            };
            entry_count += 1;
            if entry_count > MAX_EXTRACTED_ENTRIES {
                return (Vec::new(), false, false);
            }
            let path = entry.path();
            let Ok(sym_meta) = std::fs::symlink_metadata(&path) else {
                return (Vec::new(), true, false);
            };
            let ft = sym_meta.file_type();
            if ft.is_symlink() {
                return (Vec::new(), true, false);
            }
            if ft.is_dir() {
                stack.push(path);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let size = sym_meta.len() as i64;
            if size < 0
                || size > MAX_DECOMPRESS_BYTES
                || extracted_bytes > MAX_DECOMPRESS_BYTES - size
            {
                return (Vec::new(), false, false);
            }
            extracted_bytes += size;
            if size == inner_size {
                matches.push(path.as_os_str().as_bytes().to_vec());
            }
        }
    }

    if matches.is_empty() {
        return (Vec::new(), false, walked_all);
    }
    matches.sort();
    if !inner_name.is_empty() {
        for m in &matches {
            if locale_casecmp(base_file_name(m), inner_name) == std::cmp::Ordering::Equal {
                return (m.clone(), false, walked_all);
            }
        }
    }
    (matches.into_iter().next().unwrap(), false, walked_all)
}

/// Port of `DupeStreamRepair::BuildDonorKey`: builds a length-prefixed canonical key for a donor NZB
/// and password, preserving parser order of files, groups, and articles.
#[allow(clippy::too_many_arguments)]
pub fn build_donor_key(
    password: &[u8],
    file_names: &[&[u8]],
    file_sizes: &[i64],
    file_is_par: &[u8],
    file_group_counts: &[usize],
    groups: &[&[u8]],
    file_article_counts: &[usize],
    article_part_numbers: &[i32],
    article_sizes: &[i32],
    article_message_ids: &[&[u8]],
) -> Vec<u8> {
    let mut key = Vec::new();
    let append = |out: &mut Vec<u8>, val: &[u8]| {
        let len_str = val.len().to_string();
        out.extend_from_slice(len_str.as_bytes());
        out.push(b':');
        out.extend_from_slice(val);
    };
    append(&mut key, password);
    let file_count = file_names
        .len()
        .min(file_sizes.len())
        .min(file_is_par.len())
        .min(file_group_counts.len())
        .min(file_article_counts.len());
    append(&mut key, file_count.to_string().as_bytes());
    let mut grp_idx = 0usize;
    let mut art_idx = 0usize;
    for i in 0..file_count {
        append(&mut key, file_names[i]);
        append(&mut key, file_sizes[i].to_string().as_bytes());
        append(&mut key, if file_is_par[i] != 0 { b"par" } else { b"data" });
        let g_cnt = file_group_counts[i];
        append(&mut key, g_cnt.to_string().as_bytes());
        for _ in 0..g_cnt {
            if grp_idx < groups.len() {
                append(&mut key, groups[grp_idx]);
                grp_idx += 1;
            }
        }
        let a_cnt = file_article_counts[i];
        append(&mut key, a_cnt.to_string().as_bytes());
        for _ in 0..a_cnt {
            if art_idx < article_part_numbers.len()
                && art_idx < article_sizes.len()
                && art_idx < article_message_ids.len()
            {
                append(
                    &mut key,
                    article_part_numbers[art_idx].to_string().as_bytes(),
                );
                append(&mut key, article_sizes[art_idx].to_string().as_bytes());
                append(&mut key, article_message_ids[art_idx]);
                art_idx += 1;
            }
        }
    }
    key
}

/// Computes `m_memberBases` and `m_totalSize` for `CompositeSource::CompositeSource`.
pub fn composite_compute_member_bases(member_sizes: &[i64], out_bases: &mut [i64]) -> i64 {
    let n = member_sizes.len().min(out_bases.len());
    let mut total_size: i64 = 0;
    for i in 0..n {
        out_bases[i] = total_size;
        total_size = total_size.wrapping_add(member_sizes[i]);
    }
    total_size
}

/// Sums `RunCrypto::CipherSize` values for `ContentMap::GetCipherStreamSize`.
pub fn content_map_sum_cipher_sizes(cipher_sizes: &[i64]) -> i64 {
    cipher_sizes
        .iter()
        .fold(0i64, |acc, &sz| acc.wrapping_add(sz))
}

/// Extracts the inner name for `ContentMapper::BuildSplitMap`:
/// returns `first_name[..rfind('.')]` if `is_stream_eligible(inner_name)` is true, else empty.
pub fn content_mapper_split_inner_name(first_name: &[u8]) -> Vec<u8> {
    let stem = match first_name.iter().rposition(|&b| b == b'.') {
        Some(pos) => &first_name[..pos],
        None => first_name,
    };
    if is_stream_eligible(stem) {
        stem.to_vec()
    } else {
        Vec::new()
    }
}

/// Checks whether a completed member in `StreamRepairController::ProveDonorOnIntactFile` is an
/// intact non-PAR2 member of `target_set` that is not in `target_filenames`.
pub fn stream_repair_is_intact_proof_member_eligible(
    base_name: &[u8],
    member_name: &[u8],
    target_set: &[u8],
    target_filenames: &[&[u8]],
) -> bool {
    !ends_with_par2_ci(base_name)
        && volume_set_key(base_name) == target_set
        && !target_filenames
            .iter()
            .any(|t| locale_casecmp(t, member_name) == std::cmp::Ordering::Equal)
}

/// `DonorMemberSource::StoreFetched`:
/// Checks whether a fetched donor article is inconsistent with the member's
/// decoded file size or bounds. Returns `(invalid, mark_member_bad)`.
pub fn donor_check_fetched_part(
    success: bool,
    data_len: usize,
    offset: i64,
    fetched_file_size: i64,
    member_size: i64,
) -> (bool, bool) {
    if !success {
        return (false, false);
    }
    let size_mismatch = member_size >= 0 && fetched_file_size != member_size;
    let invalid = data_len == 0
        || offset < 0
        || offset.saturating_add(data_len as i64) > fetched_file_size
        || size_mismatch;
    (invalid, invalid && size_mismatch)
}

/// Resolves the estimated donor part index for `offset` corrected by `drift`
/// in `DonorMemberSource::PartForOffset` and `DonorMemberSource::Prefetch`.
pub fn donor_index_for_offset(offset: i64, drift: i64, ranges: &[NzbgetRsByteRange]) -> i32 {
    let target = offset.saturating_sub(drift);
    let mut index: usize = 0;
    while index + 1 < ranges.len()
        && ranges[index].offset.saturating_add(ranges[index].size) <= target
    {
        index += 1;
    }
    index as i32
}

/// Evaluates one resolution step in `DonorMemberSource::PartForOffset`.
/// Returns `(status, new_index)` where:
/// - `status == 0`: out of bounds (`return nullptr`)
/// - `status == 1`: step again with `index = new_index`
/// - `status == 2`: found matching part at `index`
pub fn donor_step_part_for_offset(
    offset: i64,
    fetched_offset: i64,
    fetched_len: usize,
    index: i32,
    ranges_len: usize,
) -> (i32, i32) {
    if offset < fetched_offset {
        if index <= 0 {
            (0, index)
        } else {
            (1, index - 1)
        }
    } else if offset >= fetched_offset.saturating_add(fetched_len as i64) {
        if (index + 1) as usize >= ranges_len {
            (0, index)
        } else {
            (1, index + 1)
        }
    } else {
        (2, index)
    }
}

/// How many holes from the front of `holes` make one prefetch wave: consecutive holes each
/// smaller than `chunk`, together at most `chunk`. A hole of a chunk or more is read in
/// chunks with its own batches, so it ends the wave (and alone makes a wave of one).
fn small_hole_wave(holes: &[NzbgetRsByteRange], chunk: i64) -> usize {
    let mut total = 0i64;
    let mut count = 0usize;
    for hole in holes {
        if hole.size >= chunk || total + hole.size > chunk {
            break;
        }
        total += hole.size;
        count += 1;
    }
    count.max(usize::from(!holes.is_empty()))
}

/// How many of the download's holes (`before`, per target file) a pass closed
/// completely: none of what is still missing (`after`) overlaps them. A hole
/// filled only in part is not counted; the bytes recovered count those.
pub fn holes_closed(before: &[Vec<NzbgetRsByteRange>], after: &[Vec<NzbgetRsByteRange>]) -> i32 {
    let mut closed = 0i32;
    for (t, holes) in before.iter().enumerate() {
        let left = after.get(t).map_or(&[][..], Vec::as_slice);
        for h in holes.iter().filter(|h| h.size > 0) {
            let end = h.offset.saturating_add(h.size);
            let open = left
                .iter()
                .any(|r| r.size > 0 && r.offset < end && h.offset < r.offset.saturating_add(r.size));
            if !open {
                closed = closed.saturating_add(1);
            }
        }
    }
    closed
}

/// Computes `(first, last)` inclusive prefetch part indices in `DonorMemberSource::Prefetch`.
pub fn donor_calc_prefetch_bounds(first_est: i32, last_est: i32, ranges_len: usize) -> (i32, i32) {
    let first = (first_est - 1).max(0);
    let max_last = (ranges_len as i32) - 1;
    let last = (last_est + 1).min(max_last);
    (first, last)
}

/// Computes `(from, len)` for copying a slice of a fetched donor article in `DonorMemberSource::Read`.
pub fn donor_calc_read_chunk(
    pos: i64,
    fetched_offset: i64,
    fetched_data_len: usize,
    end_offset: i64,
) -> (i64, i64) {
    let from = pos - fetched_offset;
    let avail = (fetched_data_len as i64) - from;
    let rem = end_offset - pos;
    let len = avail.min(rem);
    (from, len)
}

/// Evaluates a single watchdog tick in `StreamRepairController::StartWatchdog`.
/// Updates `*out_new_progress` and `*out_reset_last_progress`, and returns `Some(reason)`
/// when the watchdog should stop the stream-repair pass.
///
/// `fetching`: donor article bytes arrived since the last tick. A cross-packing pass
/// credits what it recovered when a donor's wave is read, so a wave still arriving over
/// a slow link is progress, not a stall (soak r0014: 35.6 MB fetched in 84 s, stopped
/// at 60 s as "nothing recovered"). So is a read of a donor volume's first or last article
/// (its archive headers) answered as gone from every server: the donor answers, it is not
/// stalled (soak r0038: a donor whose every volume lost its first article took the whole
/// pass building its payload map and the copies behind it were never asked). A timeout is
/// no answer, and a lost middle article is no progress.
///
/// `alternative_bytes`: what the download must fetch instead when this pass stops. While
/// par2 may still repair, that is about the bytes still missing (as many recovery
/// blocks); once par2 has failed it is the next whole copy, so a slow borrow is still
/// far cheaper than failing over (soak r0014: every copy's borrow was stopped because
/// its 14.7 MB would take 61 s, then par2 had no blocks and each copy failed whole).
/// 0 or less: the missing bytes.
#[allow(clippy::too_many_arguments)]
pub fn watchdog_eval_tick(
    progress_bytes: i64,
    prev_progress: i64,
    waiting: bool,
    fetching: bool,
    materializing: i32,
    since_last_progress_sec: i64,
    since_begun_sec: i64,
    since_start_sec: i64,
    elapsed_sec: f64,
    timeout_sec: i32,
    max_run_factor: i32,
    max_conn_wait_sec: i32,
    slow_repair_factor: i32,
    download_rate: i64,
    start_progress: i64,
    missing_bytes: i64,
    alternative_bytes: i64,
    out_new_progress: &mut i64,
    out_reset_last_progress: &mut bool,
) -> Option<Vec<u8>> {
    let has_activity = progress_bytes != prev_progress || waiting || fetching || materializing > 0;
    if has_activity {
        *out_new_progress = progress_bytes;
        *out_reset_last_progress = true;
    } else {
        *out_new_progress = prev_progress;
        *out_reset_last_progress = false;
        if since_last_progress_sec >= i64::from(timeout_sec) {
            return Some(format!("nothing recovered for {timeout_sec} seconds").into_bytes());
        }
    }

    let max_sec = timeout_sec.saturating_mul(max_run_factor);
    if since_begun_sec >= i64::from(max_sec.saturating_add(max_conn_wait_sec)) {
        return Some(
            format!("still waiting for news-server connections after {since_begun_sec} seconds")
                .into_bytes(),
        );
    }
    if since_start_sec >= i64::from(max_sec) {
        return Some(
            format!("still running after {max_sec} seconds, {max_run_factor} times the timeout")
                .into_bytes(),
        );
    }

    let recovered = (*out_new_progress).saturating_sub(start_progress);
    let remaining = missing_bytes.saturating_sub(recovered).max(0);
    if download_rate > 0
        && recovered > 0
        && remaining > 0
        && elapsed_sec >= (timeout_sec as f64) / 2.0
    {
        let repair_rate = (recovered as f64) / elapsed_sec;
        let repair_sec = (remaining as f64) / repair_rate;
        let instead = if alternative_bytes > 0 { alternative_bytes } else { remaining };
        let download_sec = (instead as f64) / (download_rate as f64);
        if repair_sec > (slow_repair_factor as f64) * download_sec
            && repair_sec > (timeout_sec as f64)
        {
            let repair_mb_s = repair_rate / 1024.0 / 1024.0;
            let remaining_mb = (remaining as f64) / 1024.0 / 1024.0;
            let download_mb_s = (download_rate as f64) / 1024.0 / 1024.0;
            return Some(
                format!(
                    "at {repair_mb_s:.2} MB/s the {remaining_mb:.1} MB left would take {repair_sec:.0} seconds, more than {slow_repair_factor} times a download at {download_mb_s:.2} MB/s"
                )
                .into_bytes(),
            );
        }
    }

    None
}

/// Formats the optional `" and N whole file(s)"` suffix for `StreamRepairController::StopWatchdog`.
pub fn format_whole_files_suffix(unsized_count: i32) -> Vec<u8> {
    if unsized_count > 0 {
        format!(" and {unsized_count} whole file(s)").into_bytes()
    } else {
        Vec::new()
    }
}

/// Checks whether a target file in `StreamRepairController::CollectTargets` is a `.par2` file
/// that should be excluded from stream repair targets.
pub fn is_par2_job_or_file(is_par_file: bool, filename: &[u8]) -> bool {
    is_par_file || ends_with_par2_ci(filename)
}

/// Evaluates consecutive unproductive donor outcomes in `StreamRepairController::ExecRepair`.
/// Returns `(new_consecutive_failures, should_bail)`.
pub fn eval_donor_outcome_bail(
    outcome: i32,
    ro_productive: i32,
    ro_unproductive: i32,
    donor_proven: bool,
    cur_consecutive_failures: i32,
    donor_failure_bail: i32,
    unproven_donor_bail: i32,
) -> (i32, bool) {
    if outcome == ro_productive {
        (0, false)
    } else if outcome == ro_unproductive {
        let next = cur_consecutive_failures + 1;
        let limit = if donor_proven {
            donor_failure_bail
        } else {
            unproven_donor_bail
        };
        (next, next >= limit)
    } else {
        (cur_consecutive_failures, false)
    }
}

/// Selects replacement probe parts from `reserve` in `StreamRepairController::VerifyDonor`.
pub fn select_probe_replacements(
    missing: i32,
    reserve: &[i32],
    max_probe_fetches: i32,
    attempted_len: usize,
) -> Vec<i32> {
    let budget_rem = max_probe_fetches - (attempted_len as i32);
    let replacements = missing.min(reserve.len() as i32).min(budget_rem).max(0);
    let mut batch = Vec::with_capacity(replacements as usize);
    for k in 0..replacements {
        let r_idx = if replacements <= 0 || reserve.is_empty() {
            0
        } else {
            (reserve.len() * ((2 * (k as usize)) + 1)) / (2 * (replacements as usize))
        };
        batch.push(reserve[r_idx]);
    }
    batch
}

/// Validates a fetched probe article in `StreamRepairController::CompareProbes`.
/// Returns `(is_valid, is_missing)`.
pub fn check_probe_article(
    success: bool,
    data_len: usize,
    file_size: i64,
    offset: i64,
    target_decoded_size: i64,
) -> (bool, bool) {
    if !success || data_len == 0 {
        return (false, true);
    }
    if file_size != target_decoded_size
        || offset.saturating_add(data_len as i64) > target_decoded_size
    {
        return (false, false);
    }
    (true, false)
}

/// Returns whether a fetched donor article in `PatchFromDonor` is valid and within the target's decoded size.
pub fn is_patch_article_usable(
    success: bool,
    fetched_file_size: i64,
    target_decoded_size: i64,
    data_len: usize,
    fetched_offset: i64,
) -> bool {
    if !success || fetched_file_size != target_decoded_size || data_len == 0 || fetched_offset < 0 {
        return false;
    }
    match i64::try_from(data_len)
        .ok()
        .and_then(|len| fetched_offset.checked_add(len))
    {
        Some(end) => end <= target_decoded_size,
        None => false,
    }
}

/// Clips a target hole `(hole_offset, hole_size)` against a fetched donor article `(fetched_offset, fetched_len)`.
/// Returns `Some((from, to))` when `from < to`.
pub fn clip_hole_to_fetched(
    hole_offset: i64,
    hole_size: i64,
    fetched_offset: i64,
    fetched_len: usize,
) -> Option<(i64, i64)> {
    let hole_end = hole_offset.saturating_add(hole_size);
    let fetched_end = fetched_offset.saturating_add(fetched_len as i64);
    let from = hole_offset.max(fetched_offset);
    let to = hole_end.min(fetched_end);
    if from < to {
        Some((from, to))
    } else {
        None
    }
}

/// Classifies a target at the end of `StreamRepairController::ReportRemainingHoles` and updates
/// recovered article/byte-health credits when the target is fully repaired.
#[allow(clippy::too_many_arguments)]
pub fn classify_remaining_hole_target(
    interrupted: bool,
    decoded_file_size: i64,
    holes_empty: bool,
    is_par_file: bool,
    failed_articles: i32,
    failed_size: i64,
    missed_size: i64,
    cur_recovered_articles: i32,
    cur_recovered_failed_size: i64,
    cur_recovered_failed_par_size: i64,
) -> (i32, i32, i64, i64) {
    if interrupted && (decoded_file_size <= 0 || !holes_empty) {
        return (
            1,
            cur_recovered_articles,
            cur_recovered_failed_size,
            cur_recovered_failed_par_size,
        );
    }
    if decoded_file_size <= 0 {
        return (
            2,
            cur_recovered_articles,
            cur_recovered_failed_size,
            cur_recovered_failed_par_size,
        );
    }
    if !holes_empty {
        return (
            3,
            cur_recovered_articles,
            cur_recovered_failed_size,
            cur_recovered_failed_par_size,
        );
    }
    let delta_size = failed_size.saturating_add(missed_size);
    let new_articles = cur_recovered_articles.saturating_add(failed_articles);
    let new_failed_size = cur_recovered_failed_size.saturating_add(delta_size);
    let new_failed_par_size = if is_par_file {
        cur_recovered_failed_par_size.saturating_add(delta_size)
    } else {
        cur_recovered_failed_par_size
    };
    (0, new_articles, new_failed_size, new_failed_par_size)
}

/// Returns true when the missing byte count exceeds the target's encoded size by
/// more than 10% + 1 MiB, indicating an incomplete NZB (`ReportRemainingHoles`).
pub fn is_incomplete_nzb_hole(missing: i64, encoded_size: i64) -> bool {
    missing
        > encoded_size
            .saturating_add(encoded_size / 10)
            .saturating_add(1024 * 1024)
}

/// Evaluates chunk-size backoff or piece skip when `ReadDonorInner` fails in
/// `StreamRepairController::PatchFromDonorSet`.
pub fn patch_donor_set_step_failure(
    chunk: i64,
    min_chunk: i64,
    cur_size: i64,
    cur_pos: i64,
    cur_failed_pieces: i32,
    max_failed_pieces: i32,
) -> (i32, i64, i64, i32) {
    if chunk > min_chunk {
        let new_size = min_chunk.max(chunk / 4);
        return (1, new_size, cur_pos, cur_failed_pieces);
    }
    let next_failed = cur_failed_pieces + 1;
    if next_failed >= max_failed_pieces {
        (0, cur_size, cur_pos, next_failed)
    } else {
        (2, cur_size, cur_pos.saturating_add(chunk), next_failed)
    }
}

/// Computes `(window_end, from, block_to)` for an encrypted verification window in
/// `StreamRepairController::VerifyEncryptedFromSource`, returning `None` when `from >= window_end`.
// OPEN ITEM (zipfast): no zipfast helper clips a verification window to `last_computable`
// and rounds its end up to `block_size`; `crypto::cbc_rebuild_span` adds a check block
// and has other bounds, so this stays local.
pub fn calc_encrypted_window_bounds(
    window_offset: i64,
    window_end_raw: i64,
    last_computable: i64,
    block_from: i64,
    block_size: i64,
) -> Option<(i64, i64, i64)> {
    if block_size <= 0 {
        return None;
    }
    let window_end = window_end_raw.min(last_computable);
    let from = window_offset.max(block_from);
    if from >= window_end {
        return None;
    }
    let block_to = (window_end + block_size - 1) / block_size * block_size;
    Some((window_end, from, block_to))
}

/// Computes the live remainder of an inner hole in `StreamRepairController::PatchEncryptedFromSource`,
/// clips it to `last_computable`, updates `uncomputable_tail`, and expands to cipher-block bounds.
// OPEN ITEM (zipfast): `crypto::cbc_rebuild_span` widens a hole to blocks but adds one
// intact check block after it and clamps to the stream length (fixed 16-byte blocks, u64
// offsets); this clips to live holes and `last_computable` and tracks the uncomputable
// tail for a caller-given `block_size`, so it stays local.
pub fn encrypted_clip_live_hole(
    hole_offset: i64,
    hole_size: i64,
    live_holes: &[NzbgetRsByteRange],
    last_computable: i64,
    block_size: i64,
    cur_uncomputable_tail: i64,
) -> (bool, i64, i64, i64, i64, i64) {
    let hole_end = hole_offset.saturating_add(hole_size);
    let mut hole_from: i64 = -1;
    let mut hole_to: i64 = -1;
    for live in live_holes {
        let live_end = live.offset.saturating_add(live.size);
        let from = live.offset.max(hole_offset);
        let to = live_end.min(hole_end);
        if from < to {
            if hole_from < 0 {
                hole_from = from;
            }
            hole_to = to;
        }
    }
    if hole_from < 0 {
        return (false, cur_uncomputable_tail, -1, -1, 0, 0);
    }
    let patch_to = hole_to.min(last_computable);
    let new_tail = cur_uncomputable_tail + (hole_to - patch_to.max(hole_from));
    if patch_to <= hole_from || block_size <= 0 {
        return (false, new_tail, hole_from, patch_to, 0, 0);
    }
    let block_from = (hole_from / block_size) * block_size;
    let block_to = ((patch_to + block_size - 1) / block_size) * block_size;
    (true, new_tail, hole_from, patch_to, block_from, block_to)
}

/// Checks whether the predecessor cipher block `[block_from - block_size, block_from)` is
/// completely outside all current `live_holes` in `StreamRepairController::PatchEncryptedFromSource`.
pub fn encrypted_is_prev_block_present(
    block_from: i64,
    block_size: i64,
    live_holes: &[NzbgetRsByteRange],
) -> bool {
    let prev_start = block_from - block_size;
    for live in live_holes {
        let live_end = live.offset.saturating_add(live.size);
        if !(live_end <= prev_start || live.offset >= block_from) {
            return false;
        }
    }
    true
}

/// Computes `(chunk_end, block_count)` for an encrypted patch chunk in
/// `StreamRepairController::PatchEncryptedFromSource`.
pub fn calc_encrypted_chunk_end(
    block_from: i64,
    block_to: i64,
    max_chunk: i64,
    block_size: i64,
) -> (i64, i64) {
    let chunk_end = (block_from.saturating_add(max_chunk)).min(block_to);
    let block_count = if block_size > 0 {
        (chunk_end - block_from) / block_size
    } else {
        0
    };
    (chunk_end, block_count)
}

/// Formats `"Downloading duplicate <donor_name> (volume <member_num>/<total_members>, article <delivered_articles>/<total_articles>, <mb:.1> MB)"`
/// for `StreamRepairController::MaterializeDonorSet`.
pub fn format_materialize_progress(
    donor_name: &[u8],
    member_num: i32,
    total_members: i32,
    delivered_articles: i32,
    total_articles: i32,
    total_bytes: i64,
) -> Vec<u8> {
    let mb = (total_bytes as f64) / 1024.0 / 1024.0;
    let suffix = format!(
        " (volume {member_num}/{total_members}, article {delivered_articles}/{total_articles}, {mb:.1} MB)"
    );
    let mut out = Vec::with_capacity(22 + donor_name.len() + suffix.len());
    out.extend_from_slice(b"Downloading duplicate ");
    out.extend_from_slice(donor_name);
    out.extend_from_slice(suffix.as_bytes());
    out
}

/// Validates a fetched donor article before writing it into the materialized
/// archive member file (`StreamRepairController::MaterializeDonorSet`).
pub fn materialize_article_valid(
    success: bool,
    data_len: usize,
    offset: i64,
    fetched_file_size: i64,
    member_size: i64,
) -> bool {
    success
        && data_len > 0
        && offset >= 0
        && fetched_file_size > 0
        && offset <= fetched_file_size
        && (data_len as i64) <= fetched_file_size - offset
        && (member_size < 0 || fetched_file_size == member_size)
}

/// A failed/success byte counter pair of an NZB.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SizePair {
    pub failed: i64,
    pub success: i64,
}

impl SizePair {
    /// Moves `bytes` from failed to success, never taking failed below zero.
    fn credit(&mut self, bytes: i64) {
        self.failed = self.failed.saturating_sub(bytes).max(0);
        self.success = self.success.saturating_add(bytes);
    }
}

/// The NZB byte counters a completed stream repair credits back to health.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NzbSizes {
    pub total: SizePair,
    pub current: SizePair,
    pub par: SizePair,
    pub par_current: SizePair,
}

impl NzbSizes {
    /// Credits fully repaired files back to health
    /// (`StreamRepairController::RepairCompleted`): their failed bytes count as
    /// success, and the par counters move by the repaired par bytes.
    pub fn credit_repaired(&mut self, recovered_failed_size: i64, recovered_failed_par_size: i64) {
        if recovered_failed_size <= 0 {
            return;
        }
        self.total.credit(recovered_failed_size);
        self.current.credit(recovered_failed_size);
        if recovered_failed_par_size > 0 {
            self.par.credit(recovered_failed_par_size);
            self.par_current.credit(recovered_failed_par_size);
        }
    }
}

/// Par-check and par-rename changes a completed stream repair makes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CompletionParAction {
    pub reset_par_rename: bool,
    /// the par status to store, if it changes
    pub new_par_status: Option<NzbParStatus>,
    pub force_par_full: bool,
    pub clear_request_par_check: bool,
    /// request a par check if the destination has main par files
    pub check_main_pars: bool,
}

/// Resolves post-stream-repair par-check and par-rename state transitions in
/// `StreamRepairController::RepairCompleted`.
pub fn resolve_completion_par_action(
    recovered_bytes: i64,
    holes_remain: bool,
    par_renamed: bool,
    par_status: NzbParStatus,
    manual_par_check: bool,
) -> CompletionParAction {
    let recovered = recovered_bytes > 0;
    if !recovered && !holes_remain {
        return CompletionParAction::default();
    }
    let reset_par_rename = recovered && par_renamed;
    if par_status <= NzbParStatus::Skipped {
        return CompletionParAction {
            reset_par_rename,
            force_par_full: recovered,
            check_main_pars: true,
            ..CompletionParAction::default()
        };
    }
    if !recovered {
        return CompletionParAction { reset_par_rename, ..CompletionParAction::default() };
    }
    CompletionParAction {
        reset_par_rename,
        new_par_status: Some(if manual_par_check {
            NzbParStatus::Manual
        } else {
            NzbParStatus::None
        }),
        force_par_full: true,
        clear_request_par_check: true,
        check_main_pars: false,
    }
}

/// Converts a byte count into megabytes (`bytes / 1024.0 / 1024.0`).
pub fn stream_repair_bytes_to_mb(bytes: i64) -> f64 {
    (bytes as f64) / 1024.0 / 1024.0
}

// ============================================================================
// StreamCrypto & RarCryptoContext (`daemon/postprocess/StreamCrypto.cpp`)
// ============================================================================
//
// The KDFs, SHA and AES rounds live in `zipfast::crypto`; these are thin adapters
// that keep the byte-slice password handling of the C++ port.

/// The password bytes a KDF takes: those before the first NUL.
fn stream_password_bytes(password: &[u8]) -> &[u8] {
    let nul_pos = password
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(password.len());
    &password[..nul_pos]
}

/// The password as the UTF-16 code units the RAR 3.x and 7z KDFs hash. Valid UTF-8 is
/// encoded as Rust does (surrogate pairs outside the BMP, as WinRAR and 7-Zip do); other
/// bytes go through the C++ port's lenient decoder, as before the KDFs moved to zipfast.
fn stream_password_utf16(password: &[u8]) -> Vec<u16> {
    let password = stream_password_bytes(password);
    if let Ok(text) = std::str::from_utf8(password) {
        return text.encode_utf16().collect();
    }
    let mut units = vec![0u16; password.len() * 2 + 1];
    let written = crate::util::wstring_decode_utf8_to_utf16(password, &mut units);
    units.truncate(written);
    units
}

/// `StreamCrypto::DeriveRar3`: derives the 16-byte AES-128 key and 16-byte CBC IV from UTF-8 `password` and 8-byte `salt`.
pub fn streamcrypto_derive_rar3(password: &[u8], salt: &[u8; 8]) -> Option<([u8; 16], [u8; 16])> {
    let units = stream_password_utf16(password);
    if units.is_empty() {
        return None;
    }
    Some(zipfast::crypto::derive_rar4_key_iv_utf16(&units, salt))
}

/// `StreamCrypto::DeriveRar5`: derives the 32-byte AES-256 key via PBKDF2-HMAC-SHA256
/// over the password bytes as given.
pub fn streamcrypto_derive_rar5(
    password: &[u8],
    kdf_count: u8,
    salt: &[u8; 16],
) -> Option<[u8; 32]> {
    if kdf_count > 24 {
        return None;
    }
    zipfast::crypto::derive_rar5_key_bytes(stream_password_bytes(password), kdf_count, salt, None)
}

/// `RarCryptoContext` mirroring `daemon/postprocess/StreamCrypto.h`: AES-128-CBC or
/// AES-256-CBC with padding disabled, on `zipfast::crypto::AesKey` (hardware AES where
/// the processor has it). The round keys are expanded once per context.
#[derive(Clone)]
pub struct RarCryptoContext {
    key: Vec<u8>,
    iv: [u8; 16],
    aes: zipfast::crypto::AesKey,
}

impl RarCryptoContext {
    pub const CRYPTO_BLOCK_SIZE: usize = 16;

    pub fn make_rar3(password: &[u8], salt: &[u8; 8]) -> Option<Self> {
        let (key, iv) = streamcrypto_derive_rar3(password, salt)?;
        Self::from_key_iv(&key, iv)
    }

    pub fn make_rar5(password: &[u8], crypt: &crate::rarreader::Rar5Crypt) -> Option<Self> {
        let pwd = stream_password_bytes(password);
        if pwd.is_empty() || crypt.version != 0 {
            return None;
        }
        let key = streamcrypto_derive_rar5(password, crypt.kdf_count, &crypt.salt)?;
        if crypt.has_check {
            let check = zipfast::crypto::Rar5PasswordCheck {
                kdf_count: crypt.kdf_count,
                salt: crypt.salt,
                check: crypt.check_value[..8].try_into().ok()?,
            };
            if !check.accepts_bytes(pwd) {
                return None;
            }
        }
        Self::from_key_iv(&key, crypt.iv)
    }

    pub fn decrypt_range(
        &self,
        prev_cipher_block: Option<&[u8; 16]>,
        cipher: &[u8],
        plain: &mut [u8],
        blocks: i64,
    ) -> bool {
        let Some((cipher, plain)) = Self::block_spans(cipher, plain, blocks) else {
            return false;
        };
        plain.copy_from_slice(cipher);
        let mut iv = *prev_cipher_block.unwrap_or(&self.iv);
        self.aes.decrypt_cbc_in_place(&mut iv, plain);
        true
    }

    pub fn encrypt_range(
        &self,
        prev_cipher_block: Option<&[u8; 16]>,
        plain: &[u8],
        cipher: &mut [u8],
        blocks: i64,
    ) -> bool {
        let Some((plain, cipher)) = Self::block_spans(plain, cipher, blocks) else {
            return false;
        };
        let mut cv = *prev_cipher_block.unwrap_or(&self.iv);
        for (src, dst) in plain
            .as_chunks::<16>()
            .0
            .iter()
            .zip(cipher.as_chunks_mut::<16>().0)
        {
            let mut block = *src;
            for (b, c) in block.iter_mut().zip(&cv) {
                *b ^= c;
            }
            cv = self.aes.encrypt_block(&block);
            *dst = cv;
        }
        true
    }

    /// The first `blocks` whole blocks of `input` and `output`, or None for a negative
    /// count or a buffer shorter than that.
    fn block_spans<'a, 'b>(
        input: &'a [u8],
        output: &'b mut [u8],
        blocks: i64,
    ) -> Option<(&'a [u8], &'b mut [u8])> {
        let byte_len = usize::try_from(blocks).ok()?.checked_mul(16)?;
        Some((input.get(..byte_len)?, output.get_mut(..byte_len)?))
    }

    pub fn key(&self) -> &[u8] {
        &self.key
    }

    pub fn iv(&self) -> &[u8; 16] {
        &self.iv
    }

    pub fn from_key_iv(key: &[u8], iv: [u8; 16]) -> Option<Self> {
        if key.len() != 16 && key.len() != 32 {
            return None;
        }
        Some(Self {
            key: key.to_vec(),
            iv,
            aes: zipfast::crypto::AesKey::new(key)?,
        })
    }
}

/// Why a [`ContentSource`] read could not fill the buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// The range lies outside the source, or the buffer is too small for it.
    OutOfRange,
    /// A member of the set has no source.
    NoSource,
    /// The range touches a hole or bytes the map does not cover.
    Unavailable,
    /// The archive needs decrypting and no key is known, or decryption failed.
    Crypto,
    /// The disk or the transport failed (the underlying cause is not kept).
    Io,
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::OutOfRange => "range outside the source",
            Self::NoSource => "member has no source",
            Self::Unavailable => "bytes not available",
            Self::Crypto => "decryption failed",
            Self::Io => "read failed",
        })
    }
}

impl std::error::Error for ReadError {}

/// The outcome of a content read: the whole buffer is filled, or an error says why. On
/// error the buffer may be partly written and its contents are unspecified.
pub type ReadResult = Result<(), ReadError>;

/// A readable byte stream: one member file of a posting, or a view through a map.
pub trait ContentSource {
    fn size(&self) -> i64;
    /// Fills `buf` with the bytes at `offset`, all of them or an error.
    fn read(&self, offset: i64, buf: &mut [u8]) -> ReadResult;
    /// Hint that the byte ranges `(offset, size)` are about to be read, so a source that
    /// fetches over the network can fetch them all at once. Does nothing by default.
    fn prefetch_ranges(&self, _ranges: &[(i64, i64)]) {}
    /// For a source that fetches its bytes article by article: how many bytes from its start
    /// the articles it holds already serve (its first article, once its size is known), when
    /// reading past them costs another fetch. None for a source that reads cheaply anywhere.
    fn head_extent(&self) -> Option<i64> {
        None
    }
}

/// Reads `pieces` back to back into `buf`, each from its member's source.
fn read_pieces(
    sources: &dyn ContentSourceSet,
    pieces: impl IntoIterator<Item = NzbgetRsMemberRange>,
    buf: &mut [u8],
) -> ReadResult {
    let mut filled = 0usize;
    for piece in pieces {
        let source = sources
            .get_source(piece.member_index)
            .ok_or(ReadError::NoSource)?;
        let len = usize::try_from(piece.size).map_err(|_| ReadError::OutOfRange)?;
        let dest = buf
            .get_mut(filled..filled + len)
            .ok_or(ReadError::OutOfRange)?;
        source.read(piece.offset, dest)?;
        filled += len;
    }
    Ok(())
}

/// A map read is whole only when its pieces cover every requested byte.
fn fully_covered(covered: i64, wanted: i64) -> ReadResult {
    if covered == wanted {
        Ok(())
    } else {
        Err(ReadError::Unavailable)
    }
}

/// Pure-Rust `ContentSourceSet` trait mirroring `daemon/postprocess/ContentMap.h`.
pub trait ContentSourceSet {
    fn get_source(&self, member_index: i32) -> Option<&dyn ContentSource>;

    fn aborted(&self) -> bool {
        false
    }

    /// Allows `extra` more article fetches while a map is built, where fetches are
    /// rationed: reading the headers of a volume set nested in an archive costs about one
    /// article per volume, which the allowance for the outer archive does not foresee.
    fn grant_fetches(&self, _extra: i32) {}

    /// Hints that the member ranges in `by_member` are read next (see
    /// [`ContentSource::prefetch_ranges`]). A set whose members share one fetcher fetches
    /// them as one batch.
    fn prefetch_member_ranges(&self, by_member: &[(i32, Vec<(i64, i64)>)]) {
        for (member, ranges) in by_member {
            if let Some(source) = self.get_source(*member) {
                source.prefetch_ranges(ranges);
            }
        }
    }

    /// Hints that a map is about to learn the size of every member in `heads` (a donor
    /// member learns it from its first article) and to read the end of every member in
    /// `tails` (the end header of a RAR volume, the end of a 7z or zip set). A set whose
    /// members share one fetcher fetches those articles as one batch: a split 7z of 207
    /// volumes cost 6790 207 fetches one after another, 231 s after a restart, before the
    /// repair read a byte. Only articles the map asks for anyway are fetched.
    fn prefetch_member_edges(&self, _heads: &[i32], _tails: &[i32]) {}

    /// Whether `members` were posted alike: as many articles each, of about the same encoded
    /// size, as the volumes of a split whose every volume but the last is as long as the
    /// first. Only then may [`Self::presize_member`] give them the first one's size.
    fn posted_alike(&self, _members: &[i32]) -> bool {
        false
    }

    /// Gives `member` the length `size` its siblings say it has, so that learning it fetches
    /// no article, its articles `article_len` decoded bytes each when the posting is cut
    /// evenly (0: unknown). False when the member cannot take it: a source that does not
    /// fetch its size, or one whose size is known and differs. A wrong size is caught when an
    /// article of the member is fetched, since every yEnc part carries its file's size: the
    /// member is then unreadable, never misread.
    fn presize_member(&self, _member: i32, _size: i64, _article_len: i64) -> bool {
        false
    }

    fn on_rar_volume_parsed(
        &self,
        _member_name: &[u8],
        _vol: &crate::rarreader::Volume,
        _files: &[crate::rarreader::RarFile],
    ) {
    }
}

struct ContentSourceRarAdapter<'a>(&'a dyn ContentSource);

/// A RAR volume whose first bytes (its headers) are served from `head`, rebuilt from the
/// volume's own quick-open record, and the rest from its source.
struct RebuiltHeadAdapter<'a> {
    source: &'a dyn ContentSource,
    head: Vec<u8>,
}

impl crate::rarreader::Source for RebuiltHeadAdapter<'_> {
    fn size(&mut self) -> i64 {
        self.source.size()
    }
    fn read(&mut self, offset: i64, buf: &mut [u8]) -> bool {
        let Ok(start) = usize::try_from(offset) else { return false };
        let head_len = self.head.len();
        let from_head = head_len.saturating_sub(start).min(buf.len());
        if from_head > 0 {
            buf[..from_head].copy_from_slice(&self.head[start..start + from_head]);
        }
        from_head == buf.len()
            || self
                .source
                .read(offset + from_head as i64, &mut buf[from_head..])
                .is_ok()
    }
}

/// The headers of RAR5 volume `name` rebuilt from its own quick-open record (see
/// [`crate::deadvolume::rar5_head_from_tail`]) when its first bytes cannot be read: in a
/// copy that lost every volume's first article they are gone from every volume. Smaller
/// tails are tried when a long one runs into a lost article.
fn rebuilt_rar5_head(name: &[u8], source: &dyn ContentSource) -> Option<Vec<u8>> {
    let (_, number, _, _) = rar_part_number(name)?;
    let index = number.checked_sub(1)? as usize;
    let size = u64::try_from(source.size()).ok()?;
    for scan in [crate::deadvolume::HEAD_TAIL_SCAN, 1 << 14, 1 << 10] {
        let from = size.saturating_sub(scan);
        let mut tail = vec![0u8; (size - from) as usize];
        if source.read(from as i64, &mut tail).is_ok() {
            if let Some(head) = crate::deadvolume::rar5_head_from_tail(&tail, size, index) {
                return Some(head);
            }
        }
    }
    None
}

/// The first article of a member, when it is cached (see [`ContentSource::head_extent`]) and
/// the member runs past it.
fn cached_head(source: &dyn ContentSource) -> Option<Vec<u8>> {
    let size = source.size();
    let fence = source.head_extent()?;
    if fence <= 0 || fence >= size {
        return None;
    }
    let mut head = vec![0u8; usize::try_from(fence).ok()?];
    source.read(0, &mut head).ok()?;
    Some(head)
}

/// Reads the headers of a duplicate's RAR volume from its first article alone, when that is
/// all a payload map needs (zipfast's `MemberMap::from_volume_head`): the last file it lists
/// continues into the next volume and its data runs past the first article, so nothing
/// follows it in this volume but the end block (and service records), which the map never
/// uses. None when more must be read (a volume of several files whose headers lie further
/// in, the last volume of a set, headers longer than the article): the caller reads the
/// volume as before. Soak r0001: the end blocks of a 29-volume alt, one more article per
/// volume, were 4.5 MB of a 25 MB map for 1.9 MB borrowed.
fn read_rar_head_only(
    source: &dyn ContentSource,
    has_password: bool,
    password: Option<&[u8]>,
) -> Option<(crate::rarreader::Volume, Vec<crate::rarreader::RarFile>)> {
    // (sizing a duplicate's member fetches its first article)
    let head = cached_head(source)?;
    let mut vol = crate::rarreader::Volume {
        has_password,
        ..crate::rarreader::Volume::default()
    };
    let mut files = Vec::new();
    crate::rarreader::read_head(&mut vol, &head, source.size(), password, &mut files)?;
    Some((vol, files))
}

impl crate::rarreader::Source for ContentSourceRarAdapter<'_> {
    fn size(&mut self) -> i64 {
        self.0.size()
    }
    fn read(&mut self, offset: i64, buf: &mut [u8]) -> bool {
        self.0.read(offset, buf).is_ok()
    }
}

/// A member file of a posting (`SetMember` in `ContentMap.h`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SetMember {
    pub name: Vec<u8>,
    pub size: i64,
}

impl SetMember {
    pub fn new(name: impl AsRef<[u8]>, size: i64) -> Self {
        Self {
            name: name.as_ref().to_vec(),
            size,
        }
    }
}

/// Container format for `MemberSet` (`MemberSet::EFormat` in `ContentMap.h`).
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberFormat {
    Bare = FORMAT_BARE,
    Split = FORMAT_SPLIT,
    Rar = FORMAT_RAR,
    Zip = FORMAT_ZIP,
    SevenZip = FORMAT_SEVEN_ZIP,
}

impl MemberFormat {
    pub fn from_i32(v: i32) -> Option<Self> {
        match v {
            FORMAT_BARE => Some(Self::Bare),
            FORMAT_SPLIT => Some(Self::Split),
            FORMAT_RAR => Some(Self::Rar),
            FORMAT_ZIP => Some(Self::Zip),
            FORMAT_SEVEN_ZIP => Some(Self::SevenZip),
            _ => None,
        }
    }
}

/// Member files grouped into one container set, in data order (`MemberSet` in `ContentMap.h`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberSet {
    pub format: MemberFormat,
    pub members: Vec<i32>,
}

/// Presents ordered members as one logical byte stream (`CompositeSource` in `ContentMap.h`).
pub struct CompositeSource<'a> {
    sources: &'a dyn ContentSourceSet,
    member_indexes: Vec<i32>,
    member_sizes: Vec<i64>,
    member_bases: Vec<i64>,
    total_size: i64,
}

impl<'a> CompositeSource<'a> {
    pub fn new(
        sources: &'a dyn ContentSourceSet,
        member_indexes: Vec<i32>,
        member_sizes: Vec<i64>,
    ) -> Self {
        let mut member_bases = vec![0i64; member_sizes.len()];
        let total_size = composite_compute_member_bases(&member_sizes, &mut member_bases);
        Self {
            sources,
            member_indexes,
            member_sizes,
            member_bases,
            total_size,
        }
    }

    pub fn to_members(&self, logical_range: NzbgetRsByteRange) -> Vec<NzbgetRsMemberRange> {
        composite_to_members(
            &self.member_indexes,
            &self.member_bases,
            &self.member_sizes,
            logical_range,
        )
    }
}

impl ContentSource for CompositeSource<'_> {
    fn size(&self) -> i64 {
        self.total_size
    }

    fn read(&self, offset: i64, buf: &mut [u8]) -> ReadResult {
        let size = buf.len() as i64;
        if offset < 0 || offset > self.total_size || size > self.total_size - offset {
            return Err(ReadError::OutOfRange);
        }
        read_pieces(
            self.sources,
            self.to_members(NzbgetRsByteRange { offset, size }),
            buf,
        )
    }
}

/// Wraps another `ContentSource`, refusing reads that intersect captured holes (`HoledSource` in `ContentMap.h`).
pub struct HoledSource<'a> {
    inner: &'a dyn ContentSource,
    holes: Vec<NzbgetRsByteRange>,
}

impl<'a> HoledSource<'a> {
    pub fn new(inner: &'a dyn ContentSource, holes: Vec<NzbgetRsByteRange>) -> Self {
        Self { inner, holes }
    }
}

impl ContentSource for HoledSource<'_> {
    fn size(&self) -> i64 {
        self.inner.size()
    }

    fn read(&self, offset: i64, buf: &mut [u8]) -> ReadResult {
        if holed_source_intersects(&self.holes, offset, buf.len() as i64) {
            return Err(ReadError::Unavailable);
        }
        self.inner.read(offset, buf)
    }
}

/// Per-member hole-aware view over another source set (`HoledSourceSet` in `ContentMap.h`).
pub struct HoledSourceSet<'a> {
    inner: &'a dyn ContentSourceSet,
    member_holes: Vec<Vec<NzbgetRsByteRange>>,
    wrapped: Vec<std::cell::OnceCell<Option<HoledSource<'a>>>>,
}

impl<'a> HoledSourceSet<'a> {
    pub fn new(inner: &'a dyn ContentSourceSet, member_holes: &[Vec<NzbgetRsByteRange>]) -> Self {
        let mut wrapped = Vec::with_capacity(member_holes.len());
        wrapped.resize_with(member_holes.len(), std::cell::OnceCell::new);
        Self {
            inner,
            member_holes: member_holes.to_vec(),
            wrapped,
        }
    }
}

impl ContentSourceSet for HoledSourceSet<'_> {
    fn get_source(&self, member_index: i32) -> Option<&dyn ContentSource> {
        if member_index < 0 {
            return None;
        }
        let idx = member_index as usize;
        let cell = self.wrapped.get(idx)?;
        cell.get_or_init(|| {
            let src = self.inner.get_source(member_index)?;
            Some(HoledSource::new(src, self.member_holes[idx].clone()))
        })
        .as_ref()
        .map(|h| h as &dyn ContentSource)
    }

    fn aborted(&self) -> bool {
        self.inner.aborted()
    }

    fn on_rar_volume_parsed(
        &self,
        member_name: &[u8],
        vol: &crate::rarreader::Volume,
        files: &[crate::rarreader::RarFile],
    ) {
        self.inner.on_rar_volume_parsed(member_name, vol, files);
    }
}

/// Crypto annotation for a run whose member bytes are RAR-encrypted ciphertext (`RunCrypto` in `ContentMap.h`).
#[derive(Clone)]
pub struct RunCrypto {
    pub crypto: Option<std::sync::Arc<RarCryptoContext>>,
    pub cipher_data_offset: i64,
    pub cipher_size: i64,
}

/// Where the inner content stream lives inside a member set (`ContentMap` in `ContentMap.h`).
#[derive(Clone, Default)]
pub struct ContentMap {
    inner_name: Vec<u8>,
    inner_size: i64,
    runs: Vec<NzbgetRsContentRun>,
    run_cryptos: Vec<RunCrypto>,
    /// Encrypted archives the file lies inside of, when it sits in a plain archive that is
    /// itself stored in an encrypted one: the file's bytes are then plaintext of these
    /// layers, at no fixed block position, and `runs` only says where their ciphertext is.
    plain_layers: Vec<std::sync::Arc<ContentMap>>,
    /// Per run (when `plain_layers` is not empty): the layer it lies in and where in that
    /// layer's plaintext it starts.
    run_layers: Vec<(usize, i64)>,
}

impl ContentMap {
    pub fn inner_name_bytes(&self) -> &[u8] {
        &self.inner_name
    }

    pub fn inner_name(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.inner_name)
    }

    pub fn set_inner_name_bytes(&mut self, name: &[u8]) {
        self.inner_name = name.to_vec();
    }

    pub fn set_inner_name(&mut self, name: &str) {
        self.inner_name = name.as_bytes().to_vec();
    }

    pub fn inner_size(&self) -> i64 {
        self.inner_size
    }

    pub fn set_inner_size(&mut self, size: i64) {
        self.inner_size = size;
    }

    pub fn runs(&self) -> &[NzbgetRsContentRun] {
        &self.runs
    }

    pub fn runs_mut(&mut self) -> &mut Vec<NzbgetRsContentRun> {
        &mut self.runs
    }

    pub fn run_cryptos(&self) -> &[RunCrypto] {
        &self.run_cryptos
    }

    pub fn run_cryptos_mut(&mut self) -> &mut Vec<RunCrypto> {
        &mut self.run_cryptos
    }

    pub fn run_crypto(&self, run_index: usize) -> Option<&RunCrypto> {
        self.run_cryptos
            .get(run_index)
            .filter(|rc| rc.crypto.is_some())
    }

    pub fn encrypted(&self) -> bool {
        !self.run_cryptos.is_empty()
    }

    /// The length of the cipher stream the runs lie in: where the last one ends (an encrypted
    /// RAR set with an unreadable volume has no run for that volume's share, which still
    /// counts, see `content_mapper_build_rar_map_pick`).
    pub fn cipher_stream_size(&self) -> i64 {
        if self.run_cryptos.len() == self.runs.len() {
            return self
                .runs
                .iter()
                .zip(&self.run_cryptos)
                .map(|(run, rc)| run.inner_offset.saturating_add(rc.cipher_size))
                .max()
                .unwrap_or(0);
        }
        let sizes: Vec<i64> = self.run_cryptos.iter().map(|rc| rc.cipher_size).collect();
        content_map_sum_cipher_sizes(&sizes)
    }

    pub fn map_cipher_range(&self, cipher_range: NzbgetRsByteRange) -> Vec<NzbgetRsMemberRange> {
        if cipher_range.offset < 0
            || cipher_range.size <= 0
            || self.run_cryptos.len() != self.runs.len()
        {
            return Vec::new();
        }
        let cipher_offsets: Vec<i64> = self
            .run_cryptos
            .iter()
            .map(|rc| rc.cipher_data_offset)
            .collect();
        let cipher_sizes: Vec<i64> = self.run_cryptos.iter().map(|rc| rc.cipher_size).collect();
        let has_crypto: Vec<u8> = self
            .run_cryptos
            .iter()
            .map(|rc| u8::from(rc.crypto.is_some()))
            .collect();
        content_map_cipher_range(
            &self.runs,
            &cipher_offsets,
            &cipher_sizes,
            &has_crypto,
            cipher_range,
        )
    }

    pub fn read_cipher_range(
        &self,
        sources: &dyn ContentSourceSet,
        cipher_range: NzbgetRsByteRange,
        buffer: &mut [u8],
    ) -> ReadResult {
        if cipher_range.size == 0 {
            return Ok(());
        }
        if (buffer.len() as i64) < cipher_range.size {
            return Err(ReadError::OutOfRange);
        }
        let pieces = self.map_cipher_range(cipher_range);
        if pieces.is_empty() {
            return Err(ReadError::Unavailable);
        }
        read_pieces(sources, pieces, buffer)
    }

    pub fn read_inner_decrypted(
        &self,
        sources: &dyn ContentSourceSet,
        inner_range: NzbgetRsByteRange,
        buffer: &mut [u8],
    ) -> ReadResult {
        let block_size = RarCryptoContext::CRYPTO_BLOCK_SIZE as i64;
        let (ok, empty, cipher_from, cipher_to) = content_map_calc_decrypt_cipher_bounds(
            inner_range.offset,
            inner_range.size,
            self.inner_size,
            block_size,
            self.cipher_stream_size(),
        );
        if !ok {
            return Err(ReadError::OutOfRange);
        }
        if empty {
            return Ok(());
        }
        if (buffer.len() as i64) < inner_range.size {
            return Err(ReadError::OutOfRange);
        }
        let crypto = self
            .run_crypto(0)
            .and_then(|rc| rc.crypto.as_ref())
            .ok_or(ReadError::Crypto)?;
        let mut prev = [0u8; RarCryptoContext::CRYPTO_BLOCK_SIZE];
        if cipher_from > 0 {
            self.read_cipher_range(
                sources,
                NzbgetRsByteRange {
                    offset: cipher_from - block_size,
                    size: block_size,
                },
                &mut prev,
            )?;
        }
        let total_cipher = (cipher_to - cipher_from) as usize;
        let mut cipher = vec![0u8; total_cipher];
        let mut plain = vec![0u8; total_cipher];
        self.read_cipher_range(
            sources,
            NzbgetRsByteRange {
                offset: cipher_from,
                size: cipher_to - cipher_from,
            },
            &mut cipher,
        )?;
        if !crypto.decrypt_range(
            (cipher_from > 0).then_some(&prev),
            &cipher,
            &mut plain,
            (cipher_to - cipher_from) / block_size,
        ) {
            return Err(ReadError::Crypto);
        }
        let rel = (inner_range.offset - cipher_from) as usize;
        let len = inner_range.size as usize;
        buffer[..len].copy_from_slice(&plain[rel..rel + len]);
        Ok(())
    }

    pub fn map_to_inner(
        &self,
        member_index: i32,
        member_range: NzbgetRsByteRange,
    ) -> Vec<NzbgetRsByteRange> {
        content_map_to_inner(&self.runs, member_index, member_range)
    }

    pub fn map_from_inner(&self, inner_range: NzbgetRsByteRange) -> Vec<NzbgetRsMemberRange> {
        content_map_from_inner(&self.runs, inner_range)
    }

    pub fn exclude_member(&mut self, member_index: i32) {
        // The per-run vectors run parallel to `runs` when their lengths match; drop the
        // same entries from them before `runs` itself.
        let kept = |run: &NzbgetRsContentRun| run.member_index != member_index;
        if self.run_cryptos.len() == self.runs.len() {
            self.run_cryptos = std::mem::take(&mut self.run_cryptos)
                .into_iter()
                .zip(&self.runs)
                .filter_map(|(crypto, run)| kept(run).then_some(crypto))
                .collect();
        }
        if self.run_layers.len() == self.runs.len() {
            self.run_layers = std::mem::take(&mut self.run_layers)
                .into_iter()
                .zip(&self.runs)
                .filter_map(|(layer, run)| kept(run).then_some(layer))
                .collect();
        }
        self.runs.retain(kept);
    }

    /// The file lies in a plain archive that is stored inside an encrypted one. Its bytes
    /// can be read (decrypting the outer archive) but not written in place.
    pub fn inside_encrypted(&self) -> bool {
        !self.plain_layers.is_empty()
    }

    /// Reads `inner_range` of a file that lies inside encrypted archives, decrypting them.
    fn read_inner_through_layers(
        &self,
        sources: &dyn ContentSourceSet,
        inner_range: NzbgetRsByteRange,
        buffer: &mut [u8],
    ) -> ReadResult {
        if self.run_layers.len() != self.runs.len() {
            return Err(ReadError::Unavailable);
        }
        if (buffer.len() as i64) < inner_range.size {
            return Err(ReadError::OutOfRange);
        }
        let end = inner_range.offset + inner_range.size;
        let mut covered: i64 = 0;
        for (run, &(layer, layer_offset)) in self.runs.iter().zip(&self.run_layers) {
            let from = run.inner_offset.max(inner_range.offset);
            let to = (run.inner_offset + run.size).min(end);
            if from >= to {
                continue;
            }
            let layer = self
                .plain_layers
                .get(layer)
                .ok_or(ReadError::Unavailable)?;
            let rel = (from - inner_range.offset) as usize;
            let len = (to - from) as usize;
            layer.read_inner_decrypted(
                sources,
                NzbgetRsByteRange {
                    offset: layer_offset + (from - run.inner_offset),
                    size: to - from,
                },
                &mut buffer[rel..rel + len],
            )?;
            covered += to - from;
        }
        fully_covered(covered, inner_range.size)
    }

    /// Reads donor plaintext for `inner_range` (`StreamRepairController::ReadDonorInner` in `StreamRepair.cpp`),
    /// decrypting through the donor map when the donor is encrypted.
    /// Hints the donor sources that the inner ranges `inner_ranges` are read next (see
    /// [`ContentSource::prefetch_ranges`]), member by member. An encrypted donor is hinted
    /// with the ciphertext each read decrypts, the block before it included (its IV); maps
    /// that read through encrypted layers are left alone.
    pub fn prefetch_donor_inner(
        &self,
        sources: &dyn ContentSourceSet,
        inner_ranges: &[NzbgetRsByteRange],
    ) {
        if self.inside_encrypted() {
            return;
        }
        let mut by_member: std::collections::BTreeMap<i32, Vec<(i64, i64)>> =
            std::collections::BTreeMap::new();
        for &range in inner_ranges {
            for piece in self.member_pieces_read_for(range) {
                by_member
                    .entry(piece.member_index)
                    .or_default()
                    .push((piece.offset, piece.size));
            }
        }
        let by_member: Vec<(i32, Vec<(i64, i64)>)> = by_member.into_iter().collect();
        sources.prefetch_member_ranges(&by_member);
    }

    /// The member ranges a read of `inner_range` fetches: the mapped plaintext, or for an
    /// encrypted map the ciphertext blocks covering it plus the block before them.
    fn member_pieces_read_for(&self, inner_range: NzbgetRsByteRange) -> Vec<NzbgetRsMemberRange> {
        if !self.encrypted() {
            return self.map_from_inner(inner_range);
        }
        let block_size = RarCryptoContext::CRYPTO_BLOCK_SIZE as i64;
        let (ok, empty, cipher_from, cipher_to) = content_map_calc_decrypt_cipher_bounds(
            inner_range.offset,
            inner_range.size,
            self.inner_size,
            block_size,
            self.cipher_stream_size(),
        );
        if !ok || empty {
            return Vec::new();
        }
        let from = (cipher_from - block_size).max(0);
        self.map_cipher_range(NzbgetRsByteRange {
            offset: from,
            size: cipher_to - from,
        })
    }

    pub fn read_donor_inner(
        &self,
        sources: &dyn ContentSourceSet,
        inner_range: NzbgetRsByteRange,
        buffer: &mut Vec<u8>,
    ) -> ReadResult {
        let size = usize::try_from(inner_range.size).map_err(|_| ReadError::OutOfRange)?;
        buffer.resize(size, 0);
        if self.inside_encrypted() {
            return self.read_inner_through_layers(sources, inner_range, buffer);
        }
        if self.encrypted() {
            return self.read_inner_decrypted(sources, inner_range, buffer);
        }
        let mut covered: i64 = 0;
        for piece in self.map_from_inner(inner_range) {
            let inner_pos = self.map_to_inner(
                piece.member_index,
                NzbgetRsByteRange {
                    offset: piece.offset,
                    size: piece.size,
                },
            );
            let [inner_pos] = inner_pos[..] else {
                return Err(ReadError::Unavailable);
            };
            let source = sources
                .get_source(piece.member_index)
                .ok_or(ReadError::NoSource)?;
            let rel = (inner_pos.offset - inner_range.offset) as usize;
            let len = piece.size as usize;
            source.read(piece.offset, &mut buffer[rel..rel + len])?;
            covered += piece.size;
        }
        fully_covered(covered, inner_range.size)
    }

    /// Assembles raw ciphertext of the target's contiguous cipher space from its member files on disk
    /// (`StreamRepairController::ReadTargetCipher` in `StreamRepair.cpp`).
    pub fn read_target_cipher(
        &self,
        target_files: &mut dyn TargetFileSet,
        cipher_range: NzbgetRsByteRange,
        buffer: &mut [u8],
    ) -> bool {
        let pieces = self.map_cipher_range(cipher_range);
        if pieces.is_empty() && cipher_range.size > 0 {
            return false;
        }
        if (buffer.len() as i64) < cipher_range.size {
            return false;
        }
        let mut filled = 0usize;
        for piece in pieces {
            let len = piece.size as usize;
            if target_files
                .read_file(piece.member_index, piece.offset, &mut buffer[filled..filled + len])
                .is_err()
            {
                return false;
            }
            filled += len;
        }
        true
    }

    /// Bytes of the target's video in `inner_range` when every byte of it is
    /// on disk and outside the holes still to fill (the context a borrowed
    /// range is checked against must be good), else None.
    fn read_target_good(
        &self,
        target_files: &mut dyn TargetFileSet,
        target_holes: &[Vec<NzbgetRsByteRange>],
        member_targets: &[i32],
        inner_range: NzbgetRsByteRange,
    ) -> Option<Vec<u8>> {
        if inner_range.size <= 0 || inner_range.offset < 0 {
            return None;
        }
        let mut buf = vec![0u8; usize::try_from(inner_range.size).ok()?];
        let mut covered = 0i64;
        for piece in self.map_from_inner(inner_range) {
            let piece_range = NzbgetRsByteRange {
                offset: piece.offset,
                size: piece.size,
            };
            let target_idx = *member_targets.get(piece.member_index as usize)?;
            let holes = target_holes.get(usize::try_from(target_idx).ok()?)?;
            if holes.iter().any(|h| {
                h.size > 0 && h.offset < piece.offset + piece.size && piece.offset < h.offset + h.size
            }) {
                return None;
            }
            let [inner_pos] = self.map_to_inner(piece.member_index, piece_range)[..] else {
                return None;
            };
            if !target_files.has_file(piece.member_index) {
                return None;
            }
            let rel = usize::try_from(inner_pos.offset - inner_range.offset).ok()?;
            let len = usize::try_from(piece.size).ok()?;
            target_files
                .read_file(piece.member_index, piece.offset, buf.get_mut(rel..rel + len)?)
                .ok()?;
            covered += piece.size;
        }
        (covered == inner_range.size).then_some(buf)
    }

    /// The context a borrowed range of the video is checked with (F12): the
    /// target's good bytes before it (as far back as they are good, at most
    /// [`BORROW_CONTEXT_BEFORE`], so the Cluster holding the range starts in
    /// them), the good bytes after it, and the video's first bytes for its
    /// Tracks, when held.
    fn borrow_context(
        &self,
        target_files: &mut dyn TargetFileSet,
        target_holes: &[Vec<NzbgetRsByteRange>],
        member_targets: &[i32],
        inner_range: NzbgetRsByteRange,
    ) -> (u64, Vec<u8>, Vec<u8>, Option<Vec<u8>>) {
        let mut read = |offset: i64, size: i64| {
            self.read_target_good(target_files, target_holes, member_targets, NzbgetRsByteRange { offset, size })
        };
        let mut before = (inner_range.offset.max(0) as u64, Vec::new());
        for window in [BORROW_CONTEXT_BEFORE, BORROW_CONTEXT_BEFORE / 4, BORROW_CONTEXT_BEFORE / 16] {
            let from = (inner_range.offset - window).max(0);
            if let Some(bytes) = read(from, inner_range.offset - from) {
                before = (from as u64, bytes);
                break;
            }
        }
        let end = inner_range.offset + inner_range.size;
        let mut after = Vec::new();
        for window in [BORROW_CONTEXT_AFTER, BORROW_CONTEXT_AFTER / 4, BORROW_CONTEXT_AFTER / 16] {
            if let Some(bytes) = read(end, window) {
                after = bytes;
                break;
            }
        }
        // the head up to the first Cluster: one window, a larger one if it
        // stops short of the Tracks
        let mut head = None;
        for size in [BORROW_HEAD_BYTES, BORROW_HEAD_BYTES * 16] {
            if size > inner_range.offset {
                break;
            }
            match read(0, size) {
                Some(bytes) => {
                    let truncated = matches!(
                        vidmatch::parse_head(&bytes, &vidmatch::Limits::default()),
                        Err(vidmatch::Error::Truncated { .. })
                    );
                    head = Some(bytes);
                    if !truncated {
                        break;
                    }
                }
                None => break,
            }
        }
        (before.0, before.1, after, head)
    }

    /// Writes `data` (bytes of `inner_range`) through the target map with M2 containment guards
    /// (`StreamRepairController::WriteInnerRange` in `StreamRepair.cpp`).
    /// Returns the number of bytes written, or `-1` when a write was blocked or failed.
    pub fn write_inner_range(
        &self,
        target_files: &mut dyn TargetFileSet,
        target_holes: &mut [Vec<NzbgetRsByteRange>],
        member_targets: &[i32],
        set_members: &[SetMember],
        inner_range: NzbgetRsByteRange,
        data: &[u8],
    ) -> i64 {
        // bytes borrowed by the video's offset (an alt): checked structurally
        // first, with the target's own good bytes around them as context; a
        // range the check rejects is never written, so the caller tries
        // another donor or fetches again
        let (before_at, before, after, head) =
            self.borrow_context(target_files, target_holes, member_targets, inner_range);
        let ctx = BorrowContext {
            before: (before_at, &before),
            after: &after,
            head: head.as_deref(),
        };
        if validate_borrowed_range(inner_range, data, &ctx) == RangeVerdict::Bad {
            target_files.on_message_bytes(
                TargetMessageKind::Warning,
                b"Stream repair: borrowed bytes failed the media structure check, not written",
            );
            return -1;
        }
        let mut written: i64 = 0;
        for piece in self.map_from_inner(inner_range) {
            let piece_range = NzbgetRsByteRange {
                offset: piece.offset,
                size: piece.size,
            };
            let inner_pos = self.map_to_inner(piece.member_index, piece_range);
            let has_file = target_files.has_file(piece.member_index);
            if inner_pos.len() != 1 || !has_file {
                return -1;
            }
            let member_idx = piece.member_index as usize;
            let member_name = set_members
                .get(member_idx)
                .map_or(&[][..], |m| m.name.as_slice());
            let target_idx = member_targets.get(member_idx).copied().unwrap_or(-1);
            if target_idx < 0 || (target_idx as usize) >= target_holes.len() {
                let mut msg = b"Stream repair write outside a repair target blocked for ".to_vec();
                msg.extend_from_slice(member_name);
                target_files.on_message_bytes(TargetMessageKind::Warning, &msg);
                return -1;
            }
            let holes = &mut target_holes[target_idx as usize];
            let mut remainder = vec![piece_range];
            for &th in holes.iter() {
                remainder = subtract_covered(&remainder, th);
            }
            if !remainder.is_empty() {
                let mut msg = b"Stream repair write outside a captured hole blocked for ".to_vec();
                msg.extend_from_slice(member_name);
                target_files.on_message_bytes(TargetMessageKind::Warning, &msg);
                return -1;
            }
            let rel = (inner_pos[0].offset - inner_range.offset) as usize;
            let len = piece.size as usize;
            if rel.saturating_add(len) > data.len()
                || target_files
                    .write_file(piece.member_index, piece.offset, &data[rel..rel + len])
                    .is_err()
            {
                return -1;
            }
            *holes = subtract_covered(holes, piece_range);
            written += piece.size;
        }
        written
    }
}

/// What the structural check of a borrowed range says ([`validate_borrowed_range`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangeVerdict {
    /// The range and both seams parse cleanly (structure only: headers,
    /// sizes, block headers, lacing, any CRC-32 element held whole).
    Ok,
    /// The range breaks the media structure: never written; another donor is
    /// tried or the range fetched again.
    Bad,
    /// Not checkable (too little context, no Tracks, not Matroska): written,
    /// and the final proof stays the whole-file CRC32/BLAKE2 or par2.
    Unknown,
}

/// How far back the good bytes before a borrowed range are read for its
/// check: far enough that the Cluster holding it starts in them.
pub const BORROW_CONTEXT_BEFORE: i64 = 8 << 20;
/// How far after a borrowed range the good bytes are read (to its Cluster's end).
pub const BORROW_CONTEXT_AFTER: i64 = 2 << 20;
/// The video's first bytes read for its Tracks (16 times more if they stop short).
pub const BORROW_HEAD_BYTES: i64 = 1 << 20;

/// The target's own bytes around a borrowed range (see [`validate_borrowed_range`]).
#[derive(Clone, Copy, Debug, Default)]
pub struct BorrowContext<'a> {
    /// Good bytes ending where the range starts: (video offset, bytes).
    pub before: (u64, &'a [u8]),
    /// Good bytes starting where the range ends.
    pub after: &'a [u8],
    /// The video's first bytes (offset 0), for its Tracks, when held.
    pub head: Option<&'a [u8]>,
}

/// Checks bytes borrowed from an alt by the video's offset (`inner_range` of
/// the video, `data` its bytes) that no par2 slice or archive hash covers,
/// with `vidmatch::validate` (no ffmpeg): the walk starts at the Cluster
/// holding the range (found in the good bytes before it with
/// `vidmatch::find_cluster`), checks every element through the range and its
/// seams, block headers against the Tracks (`vidmatch::parse_head` on the
/// video's head), lacing, and any CRC-32 element held whole. Bad rejects the
/// range; Unknown lets it through with the whole-file CRC32/BLAKE2 or par2 as
/// the gate; Ok proves the structure only.
pub fn validate_borrowed_range(
    inner_range: NzbgetRsByteRange,
    data: &[u8],
    ctx: &BorrowContext<'_>,
) -> RangeVerdict {
    let limits = vidmatch::Limits::default();
    if inner_range.offset < 0 || inner_range.size <= 0 || data.len() as i64 != inner_range.size {
        return RangeVerdict::Unknown;
    }
    let Some(head) = ctx.head.and_then(|h| vidmatch::parse_head(h, &limits).ok()) else {
        return RangeVerdict::Unknown;
    };
    if head.tracks.is_empty() {
        return RangeVerdict::Unknown;
    }
    let start = inner_range.offset as u64;
    let (before_at, before) = if ctx.before.0.saturating_add(ctx.before.1.len() as u64) == start {
        ctx.before
    } else {
        (start, &[][..])
    };
    // the last Cluster that starts in the good bytes before the range
    let scale = head.info.timestamp_scale;
    let mut from = 0usize;
    let mut cluster = None;
    while from < before.len() {
        let Some(hit) = vidmatch::find_cluster(&before[from..], before_at + from as u64, Some(scale), &limits) else {
            break;
        };
        if hit.offset >= start || hit.offset < before_at {
            break;
        }
        cluster = Some(hit.offset);
        from = (hit.offset - before_at) as usize + 1;
    }
    let context_at = cluster.unwrap_or(before_at);
    let skip = (context_at - before_at) as usize;
    let mut bytes = Vec::with_capacity(before.len() - skip + data.len() + ctx.after.len());
    bytes.extend_from_slice(&before[skip..]);
    bytes.extend_from_slice(data);
    bytes.extend_from_slice(ctx.after);
    match vidmatch::validate(&bytes, context_at, start..start + inner_range.size as u64, &head.tracks, &limits) {
        vidmatch::Verdict::Ok => RangeVerdict::Ok,
        vidmatch::Verdict::Bad { .. } => RangeVerdict::Bad,
        _ => RangeVerdict::Unknown,
    }
}

/// Log severity emitted by inner-space verification and patching.
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetMessageKind {
    Info = 0,
    Warning = 1,
    Error = 2,
    Detail = 3,
}

/// The set holding the most bytes, which is the media payload of a release.
fn largest_set(members: &[SetMember], sets: &[MemberSet]) -> Option<usize> {
    let set_bytes = |set: &MemberSet| -> i64 {
        set.members
            .iter()
            .map(|&i| members.get(i as usize).map_or(0, |m| m.size.max(0)))
            .sum()
    };
    (0..sets.len()).max_by_key(|&i| (set_bytes(&sets[i]), std::cmp::Reverse(i)))
}

/// Whether a donor's media payload of `donor_size` shows another video than this release's of
/// `target_size`: only when the donor's media set mapped (`all_mapped`), so its size is known.
fn media_size_differs(all_mapped: bool, donor_size: Option<i64>, target_size: Option<i64>) -> bool {
    all_mapped && donor_size.is_some() && target_size.is_some() && donor_size != target_size
}

/// A 7z set that failed to map because a coder other than Copy codes its folder.
fn is_coded_7z_skip(reason: &MapError) -> bool {
    matches!(reason, MapError::Layer(why) if why.starts_with("non-Copy 7z coder"))
}

/// The output a restarted compressed duplicate decoded (`restartlend`), as the one member of a
/// bare set: the video's bytes from the restart to its end. Bytes before the restart are not
/// there.
#[derive(Clone)]
struct RestartSource(std::sync::Arc<crate::restartlend::Restarted>);

impl ContentSource for RestartSource {
    fn size(&self) -> i64 {
        i64::try_from(self.0.size).unwrap_or(0)
    }

    fn read(&self, offset: i64, buf: &mut [u8]) -> ReadResult {
        let offset = u64::try_from(offset).map_err(|_| ReadError::OutOfRange)?;
        if self.0.read(offset, buf) {
            Ok(())
        } else {
            Err(ReadError::Unavailable)
        }
    }
}

impl ContentSourceSet for RestartSource {
    fn get_source(&self, member_index: i32) -> Option<&dyn ContentSource> {
        (member_index == 0).then_some(self as &dyn ContentSource)
    }
}

/// Whether a set failed to map only because its data is compressed (a zip entry or RAR file
/// not stored): a fact of the archive, not a failed read. A 7z is told by its LZMA2 probe, as
/// raw chunks in it can still be lent.
fn is_compressed_skip(reason: &MapError) -> bool {
    matches!(
        reason,
        MapError::Layer(
            "compressed zip entry (only stored maps)"
                | "compressed archive (only store mode is mappable)"
        )
    )
}

/// Whether `target` differs from `donor` at a byte the target holds data in: a zero byte of the
/// target may be one not written yet, so it never counts.
fn differs_where_written(target: &[u8], donor: &[u8]) -> bool {
    target.iter().zip(donor).any(|(&t, &d)| t != 0 && t != d)
}

/// What an identity probe of a donor against the target found (see
/// `RepairSetData::check_plain_from_source`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DonorCheck {
    /// The donor's bytes match the target's.
    Same,
    /// Bytes compared in full differ, or the donor's inner file has another size.
    Differs,
    /// The probe could not run in full; it says nothing.
    Inconclusive,
}

impl DonorCheck {
    fn same_or_inconclusive(same: bool) -> Self {
        if same {
            Self::Same
        } else {
            Self::Inconclusive
        }
    }
}

/// Target member files opened read-write on demand (`TargetSetFiles` in `StreamRepair.h`).
pub trait TargetFileSet {
    fn is_stopped(&self) -> bool {
        false
    }
    fn has_file(&mut self, member_index: i32) -> bool;
    fn read_file(&mut self, member_index: i32, offset: i64, buf: &mut [u8]) -> std::io::Result<()>;
    fn compare_file(&mut self, member_index: i32, offset: i64, expected: &[u8]) -> bool {
        if expected.is_empty() {
            return self.read_file(member_index, offset, &mut []).is_ok();
        }
        let mut buf = vec![0u8; expected.len().min(64 * 1024)];
        let mut pos = 0usize;
        while pos < expected.len() {
            let chunk = (expected.len() - pos).min(buf.len());
            if self
                .read_file(member_index, offset + (pos as i64), &mut buf[..chunk])
                .is_err()
            {
                return false;
            }
            if buf[..chunk] != expected[pos..pos + chunk] {
                return false;
            }
            pos += chunk;
        }
        true
    }
    fn write_file(&mut self, member_index: i32, offset: i64, data: &[u8]) -> std::io::Result<()>;
    fn on_message(&mut self, _kind: TargetMessageKind, _text: &str) {}
    fn on_message_bytes(&mut self, kind: TargetMessageKind, text: &[u8]) {
        self.on_message(kind, &String::from_utf8_lossy(text));
    }
}

/// Adapts a mapped donor to `ContentSource` (`DonorInnerPlaintextSource` in `StreamRepair.cpp`).
pub struct DonorInnerPlaintextSource<'a> {
    map: &'a ContentMap,
    sources: &'a dyn ContentSourceSet,
}

impl<'a> DonorInnerPlaintextSource<'a> {
    pub fn new(map: &'a ContentMap, sources: &'a dyn ContentSourceSet) -> Self {
        Self { map, sources }
    }
}

impl ContentSource for DonorInnerPlaintextSource<'_> {
    fn size(&self) -> i64 {
        self.map.inner_size()
    }

    fn read(&self, offset: i64, buf: &mut [u8]) -> ReadResult {
        let mut scratch = Vec::new();
        self.map.read_donor_inner(
            self.sources,
            NzbgetRsByteRange {
                offset,
                size: buf.len() as i64,
            },
            &mut scratch,
        )?;
        buf.copy_from_slice(&scratch);
        Ok(())
    }
}

/// One target-side set the repair stage can work on (`RepairSetData` in `ContentMap.h`).
pub struct RepairSetData {
    pub set: MemberSet,
    pub map: Option<ContentMap>,
    pub inner_holes: Vec<NzbgetRsByteRange>,
    pub original_inner_holes: Vec<NzbgetRsByteRange>,
    pub skip_reason: String,
    /// Another file of the set than its payload (a sample beside the movie): base name and
    /// size, which a duplicate's map looks for at any layer of its containers.
    pub want: Option<(Vec<u8>, i64)>,
}

impl RepairSetData {
    pub const PROBE_COUNT: i32 = 2;
    pub const MIN_PROBE_COMPARE_BYTES: i64 = 16 * 1024;

    /// Builds probe windows hugging each current hole, clipped against `original_inner_holes`
    /// (`StreamRepairController::BuildProbeWindows` in `StreamRepair.cpp`).
    pub fn build_probe_windows(&self) -> Vec<NzbgetRsByteRange> {
        let Some(map) = &self.map else {
            return Vec::new();
        };
        build_probe_windows(
            map.inner_size(),
            &self.inner_holes,
            &self.original_inner_holes,
            Self::PROBE_COUNT,
            Self::MIN_PROBE_COMPARE_BYTES,
        )
    }

    /// Computes the plaintext-target compare floor (`StreamRepairController::PlainCompareFloor`).
    pub fn plain_compare_floor(&self, windows: &[NzbgetRsByteRange]) -> i64 {
        let Some(map) = &self.map else {
            return -1;
        };
        plain_compare_floor(map.runs(), &self.original_inner_holes, windows)
    }

    /// Verifies a plaintext target set against a plaintext `ContentSource` over `windows`.
    pub fn verify_plain_from_source(
        &self,
        plaintext: &dyn ContentSource,
        target_files: &mut dyn TargetFileSet,
        windows: &[NzbgetRsByteRange],
    ) -> bool {
        self.check_plain_from_source(plaintext, target_files, windows) == DonorCheck::Same
    }

    /// [`Self::verify_plain_from_source`] with its verdict told apart: `Differs` only when a
    /// probe compared donor bytes that arrived in full with target bytes on disk that hold
    /// data and they differ. A probe that could not run in full (no target bytes mapped near
    /// the damage, a target volume not on disk yet or still unwritten there, a donor read cut
    /// short, too few bytes compared) is `Inconclusive`: it says nothing about the video.
    pub fn check_plain_from_source(
        &self,
        plaintext: &dyn ContentSource,
        target_files: &mut dyn TargetFileSet,
        windows: &[NzbgetRsByteRange],
    ) -> DonorCheck {
        let Some(target_map) = &self.map else {
            return DonorCheck::Inconclusive;
        };
        let required = self.plain_compare_floor(windows);
        if required < 0 {
            return DonorCheck::Inconclusive;
        }
        let mut total_compared: i64 = 0;
        let mut saw_varied_data = false;
        let mut donor_data = Vec::new();
        let mut target_data = Vec::new();

        for &window in windows {
            if target_files.is_stopped() {
                return DonorCheck::Inconclusive;
            }
            if total_compared >= required && saw_varied_data {
                break;
            }
            if window.size < 0 {
                continue;
            }
            donor_data.resize(window.size as usize, 0);
            if plaintext.read(window.offset, &mut donor_data).is_err() {
                continue;
            }
            for piece in target_map.map_from_inner(window) {
                let inner_pos = target_map.map_to_inner(
                    piece.member_index,
                    NzbgetRsByteRange {
                        offset: piece.offset,
                        size: piece.size,
                    },
                );
                let has_file = target_files.has_file(piece.member_index);
                if inner_pos.len() != 1 || !has_file {
                    return DonorCheck::Inconclusive;
                }
                let rel = (inner_pos[0].offset - window.offset) as usize;
                let len = piece.size as usize;
                let piece_data = &donor_data[rel..rel + len];
                if !target_files.compare_file(piece.member_index, piece.offset, piece_data) {
                    // Differs only at a byte the target holds data in: a file written ahead
                    // holds zeros where its articles have not arrived yet, also inside a piece
                    // that is partly written.
                    target_data.resize(len, 0);
                    let read = target_files
                        .read_file(piece.member_index, piece.offset, &mut target_data)
                        .is_ok();
                    return if read && differs_where_written(&target_data, piece_data) {
                        DonorCheck::Differs
                    } else {
                        DonorCheck::Inconclusive
                    };
                }
                total_compared += piece.size;
                if !saw_varied_data && piece.size > 1 {
                    saw_varied_data = buffer_has_varied_data(piece_data);
                }
            }
        }

        if total_compared >= required && saw_varied_data {
            DonorCheck::Same
        } else {
            DonorCheck::Inconclusive
        }
    }

    /// Encrypted-target probe in ciphertext space (`StreamRepairController::VerifyEncryptedFromSource`).
    pub fn verify_encrypted_from_source(
        &self,
        plaintext: &dyn ContentSource,
        target_files: &mut dyn TargetFileSet,
        windows: &[NzbgetRsByteRange],
    ) -> bool {
        const BLOCK_SIZE: i64 = RarCryptoContext::CRYPTO_BLOCK_SIZE as i64;
        let Some(target_map) = &self.map else {
            return false;
        };
        let Some(run_crypto) = target_map.run_crypto(0) else {
            return false;
        };
        let Some(crypto) = &run_crypto.crypto else {
            return false;
        };
        let last_computable = (target_map.inner_size() / BLOCK_SIZE) * BLOCK_SIZE;
        let required = encrypted_compare_floor(
            target_map.inner_size(),
            BLOCK_SIZE,
            target_map.runs(),
            &self.original_inner_holes,
            windows,
        );
        if required < 0 {
            return false;
        }

        let mut total_compared: i64 = 0;
        let mut saw_varied_data = false;
        let mut donor_data = Vec::new();
        let mut cipher = Vec::new();

        for &window in windows {
            if target_files.is_stopped() {
                return false;
            }
            if total_compared >= required && saw_varied_data {
                break;
            }
            let window_end_raw = range_end(window);
            let window_end_clamped = window_end_raw.min(last_computable);
            let block_from = encrypted_chain_start(
                window.offset,
                window_end_clamped,
                BLOCK_SIZE,
                &self.original_inner_holes,
            );
            let Some((window_end, from, block_to)) = calc_encrypted_window_bounds(
                window.offset,
                window_end_raw,
                last_computable,
                block_from,
                BLOCK_SIZE,
            ) else {
                continue;
            };
            let mut prev = [0u8; RarCryptoContext::CRYPTO_BLOCK_SIZE];
            if block_from > 0
                && !target_map.read_target_cipher(
                    target_files,
                    NzbgetRsByteRange {
                        offset: block_from - BLOCK_SIZE,
                        size: BLOCK_SIZE,
                    },
                    &mut prev,
                )
            {
                continue;
            }
            let block_len = (block_to - block_from) as usize;
            donor_data.resize(block_len, 0);
            if plaintext.read(block_from, &mut donor_data).is_err() {
                continue;
            }
            cipher.resize(block_len, 0);
            if !crypto.encrypt_range(
                if block_from > 0 { Some(&prev) } else { None },
                &donor_data,
                &mut cipher,
                (block_to - block_from) / BLOCK_SIZE,
            ) {
                continue;
            }
            let pieces = target_map.map_cipher_range(NzbgetRsByteRange {
                offset: from,
                size: window_end - from,
            });
            if pieces.is_empty() {
                continue;
            }
            let mut seen = 0usize;
            let rel_start = (from - block_from) as usize;
            for piece in pieces {
                if !target_files.has_file(piece.member_index) {
                    return false;
                }
                let len = piece.size as usize;
                let expected = &cipher[rel_start + seen..rel_start + seen + len];
                if !target_files.compare_file(piece.member_index, piece.offset, expected) {
                    return false;
                }
                seen += len;
            }
            total_compared += window_end - from;
            let plain_window = &donor_data[rel_start..rel_start + (window_end - from) as usize];
            if !saw_varied_data && window_end - from > 1 {
                saw_varied_data = buffer_has_varied_data(plain_window);
            }
        }

        total_compared >= required && saw_varied_data
    }

    /// M3 entry: encrypted target verified against a mapped donor (`StreamRepairController::VerifyDonorSetEncrypted`).
    pub fn verify_donor_set_encrypted(
        &self,
        donor_map: &ContentMap,
        donor_sources: &dyn ContentSourceSet,
        target_files: &mut dyn TargetFileSet,
        windows: &[NzbgetRsByteRange],
    ) -> bool {
        let plaintext = DonorInnerPlaintextSource::new(donor_map, donor_sources);
        self.verify_encrypted_from_source(&plaintext, target_files, windows)
    }

    /// [`Self::verify_donor_set`] with its verdict told apart (see
    /// [`Self::check_plain_from_source`]); an encrypted target is never told `Differs`.
    pub fn check_donor_set(
        &self,
        donor_map: &ContentMap,
        donor_sources: &dyn ContentSourceSet,
        target_files: &mut dyn TargetFileSet,
    ) -> DonorCheck {
        let Some(target_map) = &self.map else {
            return DonorCheck::Inconclusive;
        };
        if target_map.encrypted() {
            return DonorCheck::same_or_inconclusive(self.verify_donor_set(
                donor_map,
                donor_sources,
                target_files,
            ));
        }
        let windows = self.build_probe_windows();
        let plaintext = DonorInnerPlaintextSource::new(donor_map, donor_sources);
        self.check_plain_from_source(&plaintext, target_files, &windows)
    }

    /// Verifies a mapped donor set against this target set (`StreamRepairController::VerifyDonorSet`).
    pub fn verify_donor_set(
        &self,
        donor_map: &ContentMap,
        donor_sources: &dyn ContentSourceSet,
        target_files: &mut dyn TargetFileSet,
    ) -> bool {
        let Some(target_map) = &self.map else {
            return false;
        };
        let windows = self.build_probe_windows();
        if target_map.encrypted() {
            return self.verify_donor_set_encrypted(
                donor_map,
                donor_sources,
                target_files,
                &windows,
            );
        }
        let plaintext = DonorInnerPlaintextSource::new(donor_map, donor_sources);
        self.verify_plain_from_source(&plaintext, target_files, &windows)
    }

    /// Encrypted-target patch core (`StreamRepairController::PatchEncryptedFromSource`).
    #[allow(clippy::too_many_arguments)]
    pub fn patch_encrypted_from_source(
        &mut self,
        plaintext: &dyn ContentSource,
        target_files: &mut dyn TargetFileSet,
        target_holes: &mut [Vec<NzbgetRsByteRange>],
        member_targets: &[i32],
        set_members: &[SetMember],
        donor_name: &str,
    ) -> i64 {
        const BLOCK_SIZE: i64 = RarCryptoContext::CRYPTO_BLOCK_SIZE as i64;
        let Some(target_map) = self.map.clone() else {
            return 0;
        };
        let Some(run_crypto) = target_map.run_crypto(0) else {
            return 0;
        };
        let Some(crypto) = &run_crypto.crypto else {
            return 0;
        };
        let inner_name = target_map.inner_name().into_owned();
        let last_computable = (target_map.inner_size() / BLOCK_SIZE) * BLOCK_SIZE;
        let mut written: i64 = 0;
        let mut uncomputable_tail: i64 = 0;
        let mut donor_data = Vec::new();
        let mut cipher = Vec::new();

        let holes = self.inner_holes.clone();
        for hole in holes {
            if target_files.is_stopped() {
                break;
            }
            let (ok, new_tail, _hole_from, _patch_to, mut block_from, block_to) =
                encrypted_clip_live_hole(
                    hole.offset,
                    hole.size,
                    &self.inner_holes,
                    last_computable,
                    BLOCK_SIZE,
                    uncomputable_tail,
                );
            uncomputable_tail = new_tail;
            if !ok {
                continue;
            }

            let mut prev = [0u8; RarCryptoContext::CRYPTO_BLOCK_SIZE];
            let mut have_prev = false;
            if block_from > 0 {
                let prev_present =
                    encrypted_is_prev_block_present(block_from, BLOCK_SIZE, &self.inner_holes);
                if !prev_present
                    || !target_map.read_target_cipher(
                        target_files,
                        NzbgetRsByteRange {
                            offset: block_from - BLOCK_SIZE,
                            size: BLOCK_SIZE,
                        },
                        &mut prev,
                    )
                {
                    target_files.on_message(
                        TargetMessageKind::Info,
                        &format!(
                            "Skipping a hole of {inner_name} for duplicate {donor_name}: predecessor cipher block is missing"
                        ),
                    );
                    continue;
                }
                have_prev = true;
            }

            while block_from < block_to && !target_files.is_stopped() {
                let (chunk_end, block_count) =
                    calc_encrypted_chunk_end(block_from, block_to, 4 * 1024 * 1024, BLOCK_SIZE);
                let chunk_len = (chunk_end - block_from) as usize;
                donor_data.resize(chunk_len, 0);
                if plaintext.read(block_from, &mut donor_data).is_err() {
                    break;
                }
                cipher.resize(chunk_len, 0);
                if !crypto.encrypt_range(
                    if have_prev { Some(&prev) } else { None },
                    &donor_data,
                    &mut cipher,
                    block_count,
                ) {
                    break;
                }

                let (hole_parts, present_parts) =
                    partition_encrypted_chunk(block_from, chunk_end, &self.inner_holes);

                for part in present_parts {
                    let pieces = target_map.map_cipher_range(part);
                    if pieces.is_empty() {
                        target_files.on_message(
                            TargetMessageKind::Info,
                            &format!(
                                "Skipping packing of duplicate {donor_name} for {inner_name}: unmappable boundary bytes"
                            ),
                        );
                        return written;
                    }
                    let mut seen = 0usize;
                    let rel_start = (part.offset - block_from) as usize;
                    for piece in pieces {
                        let len = piece.size as usize;
                        let expected = &cipher[rel_start + seen..rel_start + seen + len];
                        if !target_files.has_file(piece.member_index)
                            || !target_files.compare_file(
                                piece.member_index,
                                piece.offset,
                                expected,
                            )
                        {
                            target_files.on_message(
                                TargetMessageKind::Info,
                                &format!(
                                    "Skipping packing of duplicate {donor_name} for {inner_name}: boundary block mismatch"
                                ),
                            );
                            return written;
                        }
                        seen += len;
                    }
                }

                for part in hole_parts {
                    let rel_start = (part.offset - block_from) as usize;
                    let part_len = part.size as usize;
                    let wrote = target_map.write_inner_range(
                        target_files,
                        target_holes,
                        member_targets,
                        set_members,
                        part,
                        &cipher[rel_start..rel_start + part_len],
                    );
                    if wrote < 0 {
                        return written;
                    }
                    written += wrote;
                    self.inner_holes = subtract_covered(&self.inner_holes, part);
                }

                prev.copy_from_slice(&cipher[chunk_len - (BLOCK_SIZE as usize)..chunk_len]);
                have_prev = true;
                block_from = chunk_end;
            }
        }

        if uncomputable_tail > 0 {
            target_files.on_message(
                TargetMessageKind::Info,
                &format!(
                    "Cross-packing repair of {inner_name}: {uncomputable_tail} byte(s) in the final partial cipher block stay for par-repair"
                ),
            );
        }
        written
    }

    /// Patches this target set from a mapped donor (`StreamRepairController::PatchFromDonorSet`
    /// and `StreamRepairController::PatchFromDonorSetEncrypted`).
    /// Returns `(written, credit_recovery)`.
    #[allow(clippy::too_many_arguments)]
    /// The set's inner holes split into runs that start in the same archive member, in order:
    /// one run per dead volume (or other damaged volume) of the set.
    pub fn holes_by_first_member(&self) -> Vec<Vec<NzbgetRsByteRange>> {
        let Some(map) = self.map.as_ref() else {
            return vec![self.inner_holes.clone()];
        };
        let mut groups: Vec<Vec<NzbgetRsByteRange>> = Vec::new();
        let mut last: Option<i32> = None;
        for &hole in &self.inner_holes {
            // A hole across consecutive dead volumes is split at each member, so every volume
            // is handed over on its own as soon as it is in.
            let pieces = map.map_from_inner(hole);
            let mut at = hole.offset;
            let end = range_end(hole);
            for (k, p) in pieces.iter().enumerate() {
                let len = if k + 1 == pieces.len() { end - at } else { p.size.min(end - at) };
                if len <= 0 {
                    continue;
                }
                let member = Some(p.member_index);
                if groups.is_empty() || member != last {
                    groups.push(Vec::new());
                }
                last = member;
                groups.last_mut().expect("pushed").push(NzbgetRsByteRange { offset: at, size: len });
                at += len;
            }
            if pieces.is_empty() {
                if groups.is_empty() || last.is_some() {
                    groups.push(Vec::new());
                }
                last = None;
                groups.last_mut().expect("pushed").push(hole);
            }
        }
        groups
    }

    pub fn patch_from_donor_set(
        &mut self,
        donor_map: &ContentMap,
        donor_sources: &dyn ContentSourceSet,
        target_files: &mut dyn TargetFileSet,
        target_holes: &mut [Vec<NzbgetRsByteRange>],
        member_targets: &[i32],
        set_members: &[SetMember],
        donor_name: &str,
    ) -> (i64, bool) {
        let Some(target_map) = self.map.clone() else {
            return (0, false);
        };
        if target_map.encrypted() {
            let plaintext = DonorInnerPlaintextSource::new(donor_map, donor_sources);
            let written = self.patch_encrypted_from_source(
                &plaintext,
                target_files,
                target_holes,
                member_targets,
                set_members,
                donor_name,
            );
            return (written, written > 0);
        }

        // One read's articles are fetched as one batch, so the chunk sets how many are in
        // flight at once: 32 MB is about 45 articles, more than the fetch workers (up to 30
        // for a live borrow), where 4 MB (6 articles) left most of them idle and borrows ran
        // at 2-3 MB/s. It stays small enough that a stop (a live pass yielding) is seen
        // within seconds.
        const FULL_CHUNK: i64 = 32 * 1024 * 1024;
        const MIN_CHUNK: i64 = 64 * 1024;
        const MAX_FAILED_PIECES: i32 = 8;

        let mut written: i64 = 0;
        let mut donor_data = Vec::new();
        let holes: Vec<NzbgetRsByteRange> = self
            .inner_holes
            .iter()
            .copied()
            .filter(|hole| {
                target_map.map_from_inner(*hole).iter().all(|piece| {
                    member_targets
                        .get(piece.member_index as usize)
                        .copied()
                        .unwrap_or(-1)
                        >= 0
                })
            })
            .collect();
        for (index, hole) in holes.iter().copied().enumerate() {
            // Hinted before every hole: each donor member fetches the next holes' articles
            // as a batch once half a wave of them is not cached yet.
            if !target_files.is_stopped() {
                let wave = small_hole_wave(&holes[index..], FULL_CHUNK);
                if wave >= 2 {
                    donor_map.prefetch_donor_inner(donor_sources, &holes[index..index + wave]);
                }
            }

            let hole_end = range_end(hole);
            let mut pos = hole.offset;
            let mut size = FULL_CHUNK;
            let mut failed_pieces = 0;
            while pos < hole_end && !target_files.is_stopped() {
                let chunk = (hole_end - pos).min(size);
                let chunk_range = NzbgetRsByteRange {
                    offset: pos,
                    size: chunk,
                };
                if donor_map.read_donor_inner(donor_sources, chunk_range, &mut donor_data).is_err() {
                    let (step_action, new_size, new_pos, new_failed) = patch_donor_set_step_failure(
                        chunk,
                        MIN_CHUNK,
                        size,
                        pos,
                        failed_pieces,
                        MAX_FAILED_PIECES,
                    );
                    size = new_size;
                    pos = new_pos;
                    failed_pieces = new_failed;
                    if step_action == 0 {
                        break;
                    }
                    continue;
                }
                failed_pieces = 0;
                size = FULL_CHUNK;
                let wrote = target_map.write_inner_range(
                    target_files,
                    target_holes,
                    member_targets,
                    set_members,
                    chunk_range,
                    &donor_data,
                );
                if wrote < 0 {
                    return (written, false);
                }
                written += wrote;
                self.inner_holes = subtract_covered(&self.inner_holes, chunk_range);
                pos += chunk;
            }
        }

        (written, written > 0)
    }

    /// M4 identity probe for a plaintext target (`StreamRepairController::VerifyDonorInnerFile`).
    pub fn verify_donor_inner_file(
        &self,
        donor_inner: &dyn ContentSource,
        donor_inner_size: i64,
        target_files: &mut dyn TargetFileSet,
    ) -> bool {
        let Some(target_map) = &self.map else {
            return false;
        };
        if target_map.encrypted() || donor_inner_size != target_map.inner_size() {
            return false;
        }
        let windows = self.build_probe_windows();
        self.verify_plain_from_source(donor_inner, target_files, &windows)
    }

    /// M4 identity probe for an encrypted target (`StreamRepairController::VerifyDonorInnerFileEncrypted`).
    pub fn verify_donor_inner_file_encrypted(
        &self,
        donor_inner: &dyn ContentSource,
        donor_inner_size: i64,
        target_files: &mut dyn TargetFileSet,
    ) -> bool {
        let Some(target_map) = &self.map else {
            return false;
        };
        if !target_map.encrypted() || donor_inner_size != target_map.inner_size() {
            return false;
        }
        let windows = self.build_probe_windows();
        self.verify_encrypted_from_source(donor_inner, target_files, &windows)
    }

    /// [`Self::verify_donor_inner`] with its verdict told apart (see
    /// [`Self::check_plain_from_source`]): an inner file of another size `Differs`; an
    /// encrypted target is never told `Differs` by its bytes.
    pub fn check_donor_inner(
        &self,
        donor_inner: &dyn ContentSource,
        donor_inner_size: i64,
        target_files: &mut dyn TargetFileSet,
    ) -> DonorCheck {
        let Some(target_map) = &self.map else {
            return DonorCheck::Inconclusive;
        };
        if donor_inner_size != target_map.inner_size() {
            return DonorCheck::Differs;
        }
        if target_map.encrypted() {
            return DonorCheck::same_or_inconclusive(self.verify_donor_inner_file_encrypted(
                donor_inner,
                donor_inner_size,
                target_files,
            ));
        }
        let windows = self.build_probe_windows();
        self.check_plain_from_source(donor_inner, target_files, &windows)
    }

    /// Unified M4 identity probe (dispatches to encrypted or plaintext verification).
    pub fn verify_donor_inner(
        &self,
        donor_inner: &dyn ContentSource,
        donor_inner_size: i64,
        target_files: &mut dyn TargetFileSet,
    ) -> bool {
        let Some(target_map) = &self.map else {
            return false;
        };
        if target_map.encrypted() {
            self.verify_donor_inner_file_encrypted(donor_inner, donor_inner_size, target_files)
        } else {
            self.verify_donor_inner_file(donor_inner, donor_inner_size, target_files)
        }
    }

    /// M4 patch for a plaintext target (`StreamRepairController::PatchFromDonorInnerFile`).
    /// Returns `(written, holes_filled, credit_recovery)`.
    #[allow(clippy::too_many_arguments)]
    pub fn patch_from_donor_inner_file(
        &mut self,
        donor_inner: &dyn ContentSource,
        target_files: &mut dyn TargetFileSet,
        target_holes: &mut [Vec<NzbgetRsByteRange>],
        member_targets: &[i32],
        set_members: &[SetMember],
    ) -> (i64, i32, bool) {
        let Some(target_map) = self.map.clone() else {
            return (0, 0, false);
        };
        let mut written: i64 = 0;
        let mut holes_filled: i32 = 0;
        let mut donor_data = Vec::new();
        let holes = self.inner_holes.clone();

        for hole in holes {
            let hole_end = range_end(hole);
            let mut pos = hole.offset;
            while pos < hole_end && !target_files.is_stopped() {
                let chunk = (hole_end - pos).min(4 * 1024 * 1024);
                donor_data.resize(chunk as usize, 0);
                if donor_inner.read(pos, &mut donor_data).is_err() {
                    break;
                }
                let chunk_range = NzbgetRsByteRange {
                    offset: pos,
                    size: chunk,
                };
                let wrote = target_map.write_inner_range(
                    target_files,
                    target_holes,
                    member_targets,
                    set_members,
                    chunk_range,
                    &donor_data,
                );
                if wrote < 0 {
                    return (written, holes_filled, false);
                }
                written += wrote;
                self.inner_holes = subtract_covered(&self.inner_holes, chunk_range);
                pos += chunk;
            }
            if pos >= hole_end {
                holes_filled += 1;
            }
        }

        (written, holes_filled, written > 0)
    }

    /// M4 patch for an encrypted target (`StreamRepairController::PatchFromDonorInnerFileEncrypted`).
    /// Returns `(written, holes_filled, credit_recovery)`.
    #[allow(clippy::too_many_arguments)]
    pub fn patch_from_donor_inner_file_encrypted(
        &mut self,
        donor_inner: &dyn ContentSource,
        target_files: &mut dyn TargetFileSet,
        target_holes: &mut [Vec<NzbgetRsByteRange>],
        member_targets: &[i32],
        set_members: &[SetMember],
        donor_name: &str,
    ) -> (i64, i32, bool) {
        let before = self.inner_holes.clone();
        let written = self.patch_encrypted_from_source(
            donor_inner,
            target_files,
            target_holes,
            member_targets,
            set_members,
            donor_name,
        );
        let mut holes_filled: i32 = 0;
        if written > 0 {
            for hole in before {
                if !intersects_any(hole, &self.inner_holes) {
                    holes_filled += 1;
                }
            }
        }
        (written, holes_filled, written > 0)
    }

    /// Unified M4 patch (dispatches to encrypted or plaintext patching).
    /// Returns `(written, holes_filled, credit_recovery)`.
    #[allow(clippy::too_many_arguments)]
    pub fn patch_from_donor_inner(
        &mut self,
        donor_inner: &dyn ContentSource,
        target_files: &mut dyn TargetFileSet,
        target_holes: &mut [Vec<NzbgetRsByteRange>],
        member_targets: &[i32],
        set_members: &[SetMember],
        donor_name: &str,
    ) -> (i64, i32, bool) {
        let encrypted = self.map.as_ref().is_some_and(ContentMap::encrypted);
        if encrypted {
            self.patch_from_donor_inner_file_encrypted(
                donor_inner,
                target_files,
                target_holes,
                member_targets,
                set_members,
                donor_name,
            )
        } else {
            self.patch_from_donor_inner_file(
                donor_inner,
                target_files,
                target_holes,
                member_targets,
                set_members,
            )
        }
    }
}

/// Turns the end-of-archive block of a middle volume into the one a final volume carries
/// (the "another volume follows" flag cleared, checksum recomputed). Understands the plain
/// RAR5 block (CRC32, size 3, type 5, flags 0, end flags) and the plain 7 byte RAR4 block.
fn final_end_block(middle: &[u8]) -> Option<Vec<u8>> {
    if middle.len() == 8 && middle[4..7] == [3, 5, 0] && middle[7] & 1 == 1 {
        let body = [3u8, 5, 0, middle[7] & !1];
        let mut out = crc32fast::hash(&body).to_le_bytes().to_vec();
        out.extend_from_slice(&body);
        return Some(out);
    }
    if middle.len() == 7 && middle[2] == 0x7b && middle[5] == 7 && middle[6] == 0 {
        let flags = u16::from_le_bytes([middle[3], middle[4]]);
        if flags & 0x0001 == 0 || flags & 0x000e != 0 {
            // Not a "next volume" block, or it carries per-volume fields.
            return None;
        }
        let mut out = middle.to_vec();
        out[3..5].copy_from_slice(&(flags & !0x0001).to_le_bytes());
        let crc = (crc32fast::hash(&out[2..7]) & 0xffff) as u16;
        out[0..2].copy_from_slice(&crc.to_le_bytes());
        return Some(out);
    }
    None
}

pub const DONOR_MAX_CACHED_PARTS: usize = 16;
/// Parts one wave of small holes fetches at once (see
/// `DonorMemberSource::prefetch_ranges_with_transport`): under the cache size, so none of
/// them is evicted before its read.
pub const DONOR_WAVE_PARTS: usize = DONOR_MAX_CACHED_PARTS - 2;
/// How close to an estimated article edge a read must come before the neighbouring article
/// is fetched with it (see `DonorMemberSource::needed_parts`).
pub const DONOR_EDGE_MARGIN: i64 = 16 * 1024;
/// A wave across members starts once this many parts are wanted, or when every member's
/// holes ahead fit: enough to keep the fetch workers busy.
pub const DONOR_MULTI_WAVE_MIN: usize = 8;
/// Most articles one read asks the batch fetcher for. They stream into the read in order
/// (see [`DonorMemberSource::fetch_part`]), so this is bounded by the batch fetcher's own
/// window and buffer, not by the cache: a read of a few tens of MB keeps every worker busy.
pub const DONOR_MAX_PREFETCH_PARTS: usize = 64;
pub const DONOR_MAX_RESOLVE_STEPS: usize = 6;

pub const DONOR_PROBE_COUNT: i32 = 2;
pub const DONOR_MAX_PROBE_FETCHES: i32 = 8;
pub const DONOR_PATCH_MARGIN_PARTS: i32 = 2;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FetchedDonorArticle {
    pub success: bool,
    pub offset: i64,
    pub file_size: i64,
    pub data: Vec<u8>,
    /// A failed fetch whose article every server answered missing (430), not a timeout or a
    /// lost connection: the article will not come on another try.
    pub missing: bool,
}

/// Transport adapter for fetching and prefetching donor member articles on demand.
pub trait DonorArticleTransport {
    fn has_prefetch_batch(&self) -> bool;
    fn fetch_part(&mut self, part_index: i32) -> Option<FetchedDonorArticle>;
    fn begin_prefetch_batch(&mut self, part_indices: &[i32]);
    fn next_prefetch_part(&mut self) -> Option<FetchedDonorArticle>;
    fn cancel_prefetch_batch(&mut self);
}

/// How a donor article came into a member's cache (see [`DonorArticleUse`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DonorFetchOrigin {
    /// One article on its own (a read past the cache, or a member's size).
    Single = 0,
    /// Part of the batch a read opened for its own range, slack around it included.
    Read = 1,
    /// Part of a wave fetched ahead for the holes still to read.
    Wave = 2,
}

/// What a donor's fetched articles were used for: by origin (single, read batch, wave), how
/// many were fetched and how many left the cache (or the borrow ended) without a byte read,
/// and how many were needed again after the cache had dropped them. A borrow that fetches
/// much more than it recovers tells here which path asks for the spare articles.
/// "Fetched" counts what reached the member, from the server or from the coordinator's memory
/// of recent articles alike: an article needed again is served from that memory while it
/// still holds it (the fetch cost line counts those apart, `taken from memory`), so it is not
/// necessarily downloaded twice (on 6790, A50's 4 such articles all came from memory).
/// Articles that came back failed count as fetched but never as "never read" (they were
/// wanted); articles a cancelled batch dropped before delivery are not counted at all.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DonorArticleUse {
    pub fetched: [u32; 3],
    pub unread: [u32; 3],
    pub again: u32,
    /// Never-read parts by position: just before a part that was read, just after one, or
    /// with no read neighbour (a wave planned for the wrong place).
    pub unread_before: u32,
    pub unread_after: u32,
    pub unread_alone: u32,
}

impl DonorArticleUse {
    pub fn add(&mut self, other: &Self) {
        for i in 0..3 {
            self.fetched[i] = self.fetched[i].saturating_add(other.fetched[i]);
            self.unread[i] = self.unread[i].saturating_add(other.unread[i]);
        }
        self.again = self.again.saturating_add(other.again);
        self.unread_before = self.unread_before.saturating_add(other.unread_before);
        self.unread_after = self.unread_after.saturating_add(other.unread_after);
        self.unread_alone = self.unread_alone.saturating_add(other.unread_alone);
    }

    pub fn total_fetched(&self) -> u32 {
        self.fetched.iter().fold(0u32, |a, &b| a.saturating_add(b))
    }

    /// `"N fetched (w wave, r read, s single), U never read (w/r/s), A needed again"`.
    pub fn summary(&self) -> String {
        let [s, r, w] = self.fetched;
        let [us, ur, uw] = self.unread;
        format!(
            "{} article(s) fetched ({w} by wave, {r} by read, {s} single), {} never read ({uw} by wave, {ur} by read, {us} single; {} just before a read part, {} just after, {} alone), {} needed again after the cache dropped them",
            self.total_fetched(),
            us.saturating_add(ur).saturating_add(uw),
            self.unread_before,
            self.unread_after,
            self.unread_alone,
            self.again,
        )
    }
}

/// Donor-side byte access to one member of a duplicate posting (`DonorMemberSource` in `StreamRepair.h`).
/// Articles are fetched and decoded on demand, offsets resolve through estimated ranges with
/// measured-drift correction, and recent articles stay cached up to `DONOR_MAX_CACHED_PARTS`.
#[derive(Debug, Default)]
pub struct DonorMemberSource {
    article_sizes: Vec<i32>,
    ranges: Vec<NzbgetRsByteRange>,
    cache: std::collections::BTreeMap<i32, FetchedDonorArticle>,
    cache_order: std::collections::VecDeque<i32>,
    served_parts: std::collections::BTreeSet<i32>,
    /// Cached parts not read since they were stored, with how each was fetched.
    unread: std::collections::BTreeMap<i32, DonorFetchOrigin>,
    /// Every part stored so far, to count the ones fetched again.
    ever_stored: std::collections::BTreeSet<i32>,
    /// Parts dropped unread, and every part read, to place the unread ones at the end.
    dropped_unread: Vec<i32>,
    ever_read: std::collections::BTreeSet<i32>,
    article_use: DonorArticleUse,
    /// Parts of the open prefetch batch not taken yet, in the order the batch delivers them.
    streaming: std::collections::VecDeque<i32>,
    size: i64,
    drift: i64,
    bad: bool,
    /// `ranges` are exact (see [`uniform_donor_ranges`]): reads need no edge margin.
    exact: bool,
    /// Last articles a batch brought before the size was known (see
    /// [`ContentSourceSet::prefetch_member_edges`]): checked against it when first served,
    /// as a single fetch at that point would have been.
    unchecked: std::collections::BTreeSet<i32>,
    /// An article of the member every server answered missing (see
    /// [`FetchedDonorArticle::missing`]).
    lost_article: bool,
    /// An article of the member came back failed for any reason, a timeout included.
    failed_read: bool,
}

impl DonorMemberSource {
    pub fn new(article_sizes: Vec<i32>) -> Self {
        Self {
            article_sizes,
            ranges: Vec::new(),
            cache: std::collections::BTreeMap::new(),
            cache_order: std::collections::VecDeque::new(),
            served_parts: std::collections::BTreeSet::new(),
            unread: std::collections::BTreeMap::new(),
            ever_stored: std::collections::BTreeSet::new(),
            dropped_unread: Vec::new(),
            ever_read: std::collections::BTreeSet::new(),
            article_use: DonorArticleUse::default(),
            streaming: std::collections::VecDeque::new(),
            size: -1,
            drift: 0,
            bad: false,
            exact: false,
            unchecked: std::collections::BTreeSet::new(),
            lost_article: false,
            failed_read: false,
        }
    }

    /// Whether an article of the member is missing on every server.
    pub fn lost_article(&self) -> bool {
        self.lost_article
    }

    /// Whether a fetch of an article of the member failed, for any reason.
    pub fn failed_read(&self) -> bool {
        self.failed_read
    }

    pub fn take_served_parts(&mut self) -> i32 {
        let count = self.served_parts.len() as i32;
        self.served_parts.clear();
        count
    }

    /// The article use so far (see [`DonorArticleUse`]), counting parts still cached and
    /// unread as never read; resets the counts.
    pub fn take_article_use(&mut self) -> DonorArticleUse {
        let mut out = std::mem::take(&mut self.article_use);
        let mut dropped = std::mem::take(&mut self.dropped_unread);
        for (part, origin) in std::mem::take(&mut self.unread) {
            out.unread[origin as usize] = out.unread[origin as usize].saturating_add(1);
            dropped.push(part);
        }
        for part in dropped {
            let slot = if self.ever_read.contains(&(part + 1)) {
                &mut out.unread_before
            } else if self.ever_read.contains(&(part - 1)) {
                &mut out.unread_after
            } else {
                &mut out.unread_alone
            };
            *slot = slot.saturating_add(1);
        }
        self.ever_read.clear();
        out
    }

    pub fn store_fetched(&mut self, part_index: i32, fetched: FetchedDonorArticle) -> bool {
        self.store_fetched_from(part_index, fetched, DonorFetchOrigin::Single)
    }

    fn store_fetched_from(
        &mut self,
        part_index: i32,
        mut fetched: FetchedDonorArticle,
        origin: DonorFetchOrigin,
    ) -> bool {
        let o = origin as usize;
        self.article_use.fetched[o] = self.article_use.fetched[o].saturating_add(1);
        self.lost_article |= !fetched.success && fetched.missing;
        self.failed_read |= !fetched.success;
        if !self.ever_stored.insert(part_index) && !self.cache.contains_key(&part_index) {
            self.article_use.again = self.article_use.again.saturating_add(1);
        }
        let (invalid, mark_bad) = donor_check_fetched_part(
            fetched.success,
            fetched.data.len(),
            fetched.offset,
            fetched.file_size,
            self.size,
        );
        if invalid {
            self.bad = mark_bad;
            fetched.success = false;
        }
        if self.cache.len() >= DONOR_MAX_CACHED_PARTS {
            if let Some(oldest) = self.cache_order.pop_front() {
                self.cache.remove(&oldest);
                if let Some(was) = self.unread.remove(&oldest) {
                    self.article_use.unread[was as usize] =
                        self.article_use.unread[was as usize].saturating_add(1);
                    self.dropped_unread.push(oldest);
                }
            }
        }
        self.cache_order.push_back(part_index);
        if fetched.success && !self.cache.contains_key(&part_index) {
            self.unread.insert(part_index, origin);
        }
        self.cache.entry(part_index).or_insert(fetched).success
    }

    pub fn fetch_part(
        &mut self,
        transport: &mut dyn DonorArticleTransport,
        part_index: i32,
    ) -> Option<&FetchedDonorArticle> {
        if self.bad || part_index < 0 || (part_index as usize) >= self.article_sizes.len() {
            return None;
        }
        if self.size >= 0 && self.unchecked.remove(&part_index) {
            let size = self.size;
            if let Some(cached) = self.cache.get_mut(&part_index) {
                let (invalid, mark_bad) = donor_check_fetched_part(
                    cached.success,
                    cached.data.len(),
                    cached.offset,
                    cached.file_size,
                    size,
                );
                if invalid {
                    cached.success = false;
                    self.bad = mark_bad;
                    return None;
                }
            }
        }
        if self.cache.contains_key(&part_index) {
            let cached = self.cache.get(&part_index)?;
            return cached.success.then_some(cached);
        }
        if self.streaming.contains(&part_index) {
            // Take the open batch up to this part. Parts it delivers first (the read's
            // slack before its first part) are cached on the way.
            while let Some(next) = self.streaming.pop_front() {
                let Some(fetched) = transport.next_prefetch_part() else {
                    self.streaming.clear();
                    break;
                };
                if !self.cache.contains_key(&next) {
                    self.store_fetched_from(next, fetched, DonorFetchOrigin::Read);
                }
                if next == part_index {
                    let cached = self.cache.get(&part_index)?;
                    return cached.success.then_some(cached);
                }
            }
        }
        let fetched = transport.fetch_part(part_index)?;
        if self.store_fetched(part_index, fetched) {
            self.cache.get(&part_index)
        } else {
            None
        }
    }

    /// The first article, when [`Self::ensure_init`] would fetch it now to learn the size.
    fn head_part_to_fetch(&self) -> Option<i32> {
        (self.size < 0 && !self.bad && !self.article_sizes.is_empty() && !self.cache.contains_key(&0))
            .then_some(0)
    }

    /// See [`ContentSource::head_extent`]: the end of the first article, once it is cached.
    fn head_extent(&self) -> Option<i64> {
        if self.size < 0 || self.bad {
            return None;
        }
        self.cache
            .get(&0)
            .filter(|first| first.success && first.offset == 0 && !first.data.is_empty())
            .map(|first| first.data.len() as i64)
    }

    /// The last article (it holds the end of the member), when not cached yet.
    fn tail_part_to_fetch(&self) -> Option<i32> {
        let last = i32::try_from(self.article_sizes.len()).ok()? - 1;
        (last >= 0 && !self.bad && !self.cache.contains_key(&last)).then_some(last)
    }

    /// Keeps an article a batch fetched for [`ContentSourceSet::prefetch_member_edges`],
    /// as the single fetch that would have asked for it does (its article use counts it as
    /// single: fetched for the map, not for a read).
    fn store_edge(&mut self, part_index: i32, fetched: FetchedDonorArticle) {
        if !self.cache.contains_key(&part_index) {
            if self.size < 0 && part_index > 0 {
                self.unchecked.insert(part_index);
            }
            self.store_fetched(part_index, fetched);
        }
    }

    pub fn ensure_init(&mut self, transport: &mut dyn DonorArticleTransport) -> bool {
        if self.size >= 0 {
            return true;
        }
        if self.bad || self.article_sizes.is_empty() {
            return false;
        }
        // The decoded length of one full article, when the posting is cut evenly: from the
        // first article, or from where the last one starts.
        let mut article_len = 0i64;
        let (first_ok, first_file_size) = match self.fetch_part(transport, 0) {
            Some(first) if first.success && first.offset == 0 => {
                article_len = first.data.len() as i64;
                (true, first.file_size)
            }
            _ => (false, 0),
        };
        // A member whose first article is gone (in some releases from every volume and in
        // every copy) still tells its size: every yEnc part carries the whole file's size, so
        // the last one is asked. Reads of the lost range fail as for any other hole.
        let (first_ok, first_file_size) = if first_ok {
            (first_ok, first_file_size)
        } else {
            let last = self.article_sizes.len() as i32 - 1;
            match (last > 0).then(|| self.fetch_part(transport, last)).flatten() {
                Some(l) if l.success && l.file_size > 0 && l.offset > 0 => {
                    if l.offset % i64::from(last) == 0 {
                        article_len = l.offset / i64::from(last);
                    }
                    (true, l.file_size)
                }
                _ => (false, 0),
            }
        };
        if !first_ok {
            self.bad = true;
            return false;
        }
        self.size = first_file_size;
        // An evenly cut posting places every article exactly: a wave fetches what the reads
        // need and no neighbour for an edge margin (A2 on 6790 fetched one spare article
        // ahead of almost every hole, its copies being cut alike).
        match uniform_donor_ranges(&self.article_sizes, self.size, article_len) {
            Some(exact) => {
                self.ranges = exact;
                self.exact = true;
            }
            None => self.ranges = estimate_donor_ranges(&self.article_sizes, self.size),
        }
        if self.ranges.is_empty() {
            self.bad = true;
            self.size = -1;
            return false;
        }
        true
    }

    /// See [`ContentSourceSet::presize_member`].
    pub fn presize(&mut self, size: i64, article_len: i64) -> bool {
        if self.size >= 0 {
            return self.size == size;
        }
        if self.bad || self.article_sizes.is_empty() || size <= 0 || !self.cache.is_empty() {
            return false;
        }
        self.size = size;
        match uniform_donor_ranges(&self.article_sizes, size, article_len) {
            Some(exact) => {
                self.ranges = exact;
                self.exact = true;
            }
            None => self.ranges = estimate_donor_ranges(&self.article_sizes, size),
        }
        if self.ranges.is_empty() {
            self.size = -1;
            return false;
        }
        true
    }

    pub fn size_with_transport(&mut self, transport: &mut dyn DonorArticleTransport) -> i64 {
        if self.ensure_init(transport) {
            self.size
        } else {
            0
        }
    }

    fn part_for_offset(
        &mut self,
        transport: &mut dyn DonorArticleTransport,
        offset: i64,
    ) -> Option<(i32, &FetchedDonorArticle)> {
        let mut index = donor_index_for_offset(offset, self.drift, &self.ranges);
        for _step in 0..DONOR_MAX_RESOLVE_STEPS {
            let (fetched_offset, fetched_len) = {
                let fetched = self.fetch_part(transport, index)?;
                (fetched.offset, fetched.data.len())
            };
            if self.exact && fetched_offset != self.ranges[index as usize].offset {
                // Not cut evenly after all: back to the estimate from the NZB's sizes, which
                // follows uneven articles (exact ranges could sit many articles off mid-file).
                self.exact = false;
                self.ranges = estimate_donor_ranges(&self.article_sizes, self.size);
                index = donor_index_for_offset(offset, 0, &self.ranges);
                continue;
            }
            self.drift = fetched_offset - self.ranges[index as usize].offset;
            let (status, new_index) = donor_step_part_for_offset(
                offset,
                fetched_offset,
                fetched_len,
                index,
                self.ranges.len(),
            );
            if status == 0 {
                return None;
            }
            if status == 1 {
                index = new_index;
            } else {
                let fetched = self.cache.get(&index)?;
                return fetched.success.then_some((index, fetched));
            }
        }
        None
    }

    fn prefetch(&mut self, transport: &mut dyn DonorArticleTransport, offset: i64, size: i64) {
        if !transport.has_prefetch_batch() || self.bad || self.ranges.is_empty() || size <= 0 {
            return;
        }
        // A wave already fetched what this read needs: its spare neighbours are not wanted.
        let (need_first, need_last) = self.needed_parts(offset, size);
        if (need_first..=need_last).all(|i| self.cache.contains_key(&i)) {
            return;
        }
        let first_est = donor_index_for_offset(offset, self.drift, &self.ranges);
        let last_est = donor_index_for_offset(offset + size - 1, self.drift, &self.ranges);
        let (first, last) = donor_calc_prefetch_bounds(first_est, last_est, self.ranges.len());
        let mut parts = Vec::new();
        let mut index = first;
        while index <= last && parts.len() < DONOR_MAX_PREFETCH_PARTS {
            if !self.cache.contains_key(&index) {
                parts.push(index);
            }
            index += 1;
        }
        if parts.len() < 2 {
            return;
        }
        // The batch stays open for the read: `fetch_part` takes each part as the read gets to
        // it while the workers fetch the ones after it. Draining it here first would make each
        // read wait for its slowest article before any of the next read's are asked for.
        transport.begin_prefetch_batch(&parts);
        self.streaming = parts.into();
    }

    /// Closes the read's batch: the batch fetcher is shared by every member of the donor, so a
    /// batch never outlives the read that opened it. The read's trailing slack part (usually
    /// fetched by now) is taken into the cache for the next read; anything more is cancelled.
    fn end_stream(&mut self, transport: &mut dyn DonorArticleTransport) {
        if self.streaming.len() == 1 {
            if let Some(next) = self.streaming.pop_front() {
                if let Some(fetched) = transport.next_prefetch_part() {
                    if !self.cache.contains_key(&next) {
                        self.store_fetched_from(next, fetched, DonorFetchOrigin::Read);
                    }
                }
            }
        }
        if !self.streaming.is_empty() {
            self.streaming.clear();
            transport.cancel_prefetch_batch();
        }
    }

    /// Fetches the articles of several upcoming reads as one batch and keeps them cached, so
    /// reads of small scattered holes (an article or two each) stop waiting on one round trip
    /// after another. At most `DONOR_WAVE_PARTS` parts, which fit the cache.
    pub fn prefetch_ranges_with_transport(
        &mut self,
        transport: &mut dyn DonorArticleTransport,
        ranges: &[(i64, i64)],
    ) {
        if !transport.has_prefetch_batch() || !self.ensure_init(transport) {
            return;
        }
        let (parts, all) = self.wave_parts(ranges);
        // Called before every hole: waits until half a wave is free (or the rest fits) so
        // each batch keeps enough articles in flight.
        if parts.len() < 2 || (!all && parts.len() < DONOR_WAVE_PARTS / 2) {
            return;
        }
        transport.begin_prefetch_batch(&parts);
        for (taken, &part) in parts.iter().enumerate() {
            let Some(fetched) = transport.next_prefetch_part() else {
                if taken + 1 < parts.len() {
                    transport.cancel_prefetch_batch();
                }
                return;
            };
            if !self.cache.contains_key(&part) {
                self.store_fetched_from(part, fetched, DonorFetchOrigin::Wave);
            }
        }
    }

    /// The uncached parts covering the longest prefix of `ranges` (with the usual one-part
    /// slack each side) whose parts, cached ones included, number at most
    /// `DONOR_WAVE_PARTS`; and whether that prefix is all of `ranges`. Counting the cached
    /// ones keeps a wave from evicting parts an earlier wave fetched for holes not read yet.
    fn wave_parts(&self, ranges: &[(i64, i64)]) -> (Vec<i32>, bool) {
        let mut held = std::collections::BTreeSet::new();
        if self.bad || self.ranges.is_empty() {
            return (Vec::new(), false);
        }
        for &(offset, size) in ranges {
            if size <= 0 || offset < 0 {
                continue;
            }
            let (first, last) = self.needed_parts(offset, size);
            let more = (first..=last).filter(|i| !held.contains(i)).count();
            if held.len() + more > DONOR_WAVE_PARTS {
                let parts = held.into_iter().filter(|i| !self.cache.contains_key(i)).collect();
                return (parts, false);
            }
            held.extend(first..=last);
        }
        let parts = held.into_iter().filter(|i| !self.cache.contains_key(i)).collect();
        (parts, true)
    }

    /// The parts a read of `size` bytes at `offset` needs: the estimated ones, plus a
    /// neighbour only where the range comes within `DONOR_EDGE_MARGIN` of an estimated
    /// article edge. A spare article on each side of every hole fetched 2.3 times the bytes
    /// A2's repair recovered on 6790.
    fn needed_parts(&self, offset: i64, size: i64) -> (i32, i32) {
        // Never more than a sixteenth of an article, so a small article is not swamped.
        let article = self.size / (self.ranges.len().max(1) as i64);
        let margin = if self.exact { 0 } else { DONOR_EDGE_MARGIN.min(article / 16) };
        let start = (offset - margin).max(0);
        let end = (offset + size - 1 + margin).min((self.size - 1).max(0));
        (
            donor_index_for_offset(start, self.drift, &self.ranges),
            donor_index_for_offset(end.max(start), self.drift, &self.ranges),
        )
    }

    /// Plans a wave for `ranges` (see [`Self::wave_parts`]) after making sure the member's
    /// size is known.
    fn plan_wave(
        &mut self,
        transport: &mut dyn DonorArticleTransport,
        ranges: &[(i64, i64)],
    ) -> (Vec<i32>, bool) {
        if !self.ensure_init(transport) {
            return (Vec::new(), true);
        }
        self.wave_parts(ranges)
    }

    pub fn read_with_transport(
        &mut self,
        transport: &mut dyn DonorArticleTransport,
        offset: i64,
        buffer: &mut [u8],
    ) -> ReadResult {
        let size = buffer.len() as i64;
        if !self.ensure_init(transport) {
            return Err(ReadError::Io);
        }
        if offset < 0 || offset > self.size || size > self.size - offset {
            return Err(ReadError::OutOfRange);
        }
        self.prefetch(transport, offset, size);
        let read = self.read_parts(transport, offset, buffer);
        self.end_stream(transport);
        read
    }

    fn read_parts(
        &mut self,
        transport: &mut dyn DonorArticleTransport,
        offset: i64,
        buffer: &mut [u8],
    ) -> ReadResult {
        let mut pos = offset;
        let end_offset = offset + buffer.len() as i64;
        let mut out_pos = 0usize;
        while pos < end_offset {
            let (part_index, fetched) = self
                .part_for_offset(transport, pos)
                .ok_or(ReadError::Io)?;
            let (from, len) =
                donor_calc_read_chunk(pos, fetched.offset, fetched.data.len(), end_offset);
            let from_usize = from as usize;
            let len_usize = len as usize;
            buffer[out_pos..out_pos + len_usize]
                .copy_from_slice(&fetched.data[from_usize..from_usize + len_usize]);
            self.served_parts.insert(part_index);
            self.unread.remove(&part_index);
            self.ever_read.insert(part_index);
            out_pos += len_usize;
            pos += len;
        }
        Ok(())
    }
}

/// Batch fetcher adapter for M1 per-file donor verification and patching.
pub trait DonorBatchClient {
    fn is_stopped(&self) -> bool;
    fn begin_batch(&mut self, part_indices: &[i32]);
    fn next_article(&mut self) -> Option<FetchedDonorArticle>;
    fn cancel_remaining(&mut self);
}

/// Target file reader for M1 per-file verification (`CompareToFile` in `StreamRepair.cpp`).
pub trait TargetFileReader {
    fn read_range(&mut self, offset: i64, buf: &mut [u8]) -> std::io::Result<()>;

    fn compare_range(&mut self, offset: i64, expected: &[u8]) -> bool {
        if expected.is_empty() {
            return self.read_range(offset, &mut []).is_ok();
        }
        const CHUNK: usize = 64 * 1024;
        let mut buf = vec![0u8; expected.len().min(CHUNK)];
        let mut done = 0usize;
        while done < expected.len() {
            let n = (expected.len() - done).min(CHUNK);
            if self.read_range(offset + done as i64, &mut buf[..n]).is_err() {
                return false;
            }
            if buf[..n] != expected[done..done + n] {
                return false;
            }
            done += n;
        }
        true
    }
}

/// Target file writer and progress/message sink for M1 per-file patching (`PatchFromDonor`).
pub trait TargetFilePatcher {
    fn write_range(&mut self, offset: i64, data: &[u8]) -> std::io::Result<()>;
    fn add_progress(&mut self, bytes: i64);
    fn emit_message_bytes(&mut self, kind: TargetMessageKind, text: &[u8]);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DonorFilePatchResult {
    pub recovered_parts: i32,
    pub recovered_bytes: i64,
    pub credit_recovery: bool,
}

/// M1 per-file donor identity verification (`StreamRepairController::VerifyDonor`
/// and `StreamRepairController::CompareProbes` in `StreamRepair.cpp`).
pub fn verify_donor_file(
    target_decoded_size: i64,
    target_holes: &[NzbgetRsByteRange],
    donor_ranges: &[NzbgetRsByteRange],
    batch_client: &mut dyn DonorBatchClient,
    target_reader: &mut dyn TargetFileReader,
) -> bool {
    let (probe_parts, mut reserve) = select_verify_donor_probes(
        donor_ranges,
        target_holes,
        target_decoded_size,
        DONOR_PROBE_COUNT,
    );
    let hole_cmp_ranges: Vec<crate::streamcompare::Range> = target_holes
        .iter()
        .map(|h| crate::streamcompare::Range {
            offset: h.offset,
            size: h.size,
        })
        .collect();
    let donor_cmp_ranges: Vec<crate::streamcompare::Range> = donor_ranges
        .iter()
        .map(|d| crate::streamcompare::Range {
            offset: d.offset,
            size: d.size,
        })
        .collect();

    let mut total_compared: i64 = 0;
    let mut saw_varied_data = false;
    let mut attempted: Vec<i32> = Vec::new();
    let mut batch = probe_parts;

    while !batch.is_empty() {
        attempted.extend_from_slice(&batch);
        batch_client.begin_batch(&batch);

        let mut missing: i32 = 0;
        while let Some(fetched) = batch_client.next_article() {
            if batch_client.is_stopped() {
                batch_client.cancel_remaining();
                return false;
            }
            let (is_valid, is_missing) = check_probe_article(
                fetched.success,
                fetched.data.len(),
                fetched.file_size,
                fetched.offset,
                target_decoded_size,
            );
            if !is_valid {
                if is_missing {
                    missing += 1;
                    continue;
                }
                // The yEnc header names the donor file's whole decoded size; another size than
                // the damaged file's (known from its own articles) is another file, as sure as
                // different bytes.
                if fetched.file_size > 0 && fetched.file_size != target_decoded_size {
                    M1_CONFIRMED_MISMATCHES.with(|c| c.set(c.get() + 1));
                    M1_SIZE_MISMATCHES.with(|c| c.set(c.get() + 1));
                }
                batch_client.cancel_remaining();
                return false;
            }

            let mut present = vec![NzbgetRsByteRange {
                offset: fetched.offset,
                size: fetched.data.len() as i64,
            }];
            for &hole in target_holes {
                present = subtract_covered(&present, hole);
            }

            for range in present {
                let rel_start = (range.offset - fetched.offset) as usize;
                let rel_end = rel_start + (range.size as usize);
                let range_data = &fetched.data[rel_start..rel_end];
                if !target_reader.compare_range(range.offset, range_data) {
                    M1_CONFIRMED_MISMATCHES.with(|c| c.set(c.get() + 1));
                    batch_client.cancel_remaining();
                    return false;
                }
                total_compared += range.size;
                if !saw_varied_data && range.size > 1 {
                    saw_varied_data = buffer_has_varied_data(range_data);
                }
            }
        }

        let required_compare = crate::streamcompare::required_compare_floor(
            target_decoded_size,
            &hole_cmp_ranges,
            &donor_cmp_ranges,
            &attempted,
        );
        if batch_client.is_stopped() {
            return false;
        }
        if total_compared >= required_compare && saw_varied_data {
            return true;
        }

        batch =
            select_probe_replacements(missing, &reserve, DONOR_MAX_PROBE_FETCHES, attempted.len());
        for &part_index in &batch {
            if let Some(pos) = reserve.iter().position(|&p| p == part_index) {
                reserve.remove(pos);
            }
        }
    }

    false
}

/// M1 per-file hole patching from a verified donor (`StreamRepairController::PatchFromDonor`).
pub fn patch_from_donor_file(
    target_filename: &[u8],
    target_decoded_size: i64,
    target_holes: &mut Vec<NzbgetRsByteRange>,
    donor_ranges: &[NzbgetRsByteRange],
    donor_name: &[u8],
    batch_client: &mut dyn DonorBatchClient,
    target_patcher: &mut dyn TargetFilePatcher,
) -> DonorFilePatchResult {
    let mut recovered_parts: i32 = 0;
    let mut recovered_bytes: i64 = 0;
    let mut drift: i64 = 0;
    let mut tried = std::collections::BTreeSet::<i32>::new();
    let donor_patch_ranges: Vec<crate::streampatchparts::Range> = donor_ranges
        .iter()
        .map(|d| crate::streampatchparts::Range {
            offset: d.offset,
            size: d.size,
        })
        .collect();

    for _pass in 0..2 {
        if target_holes.is_empty() || batch_client.is_stopped() {
            break;
        }
        let shifted_holes: Vec<crate::streampatchparts::Range> = target_holes
            .iter()
            .map(|h| crate::streampatchparts::Range {
                offset: h.offset.wrapping_sub(drift),
                size: h.size,
            })
            .collect();
        let mut patch_parts = vec![0i32; donor_patch_ranges.len()];
        let patch_count = crate::streampatchparts::select(
            &donor_patch_ranges,
            &shifted_holes,
            DONOR_PATCH_MARGIN_PARTS,
            &mut patch_parts,
        );
        patch_parts.truncate(patch_count);

        let mut request_parts = Vec::with_capacity(patch_parts.len());
        for part_index in patch_parts {
            if tried.insert(part_index) {
                request_parts.push(part_index);
            }
        }
        batch_client.begin_batch(&request_parts);

        let mut fetched_any = false;
        let mut result_index = 0usize;
        while let Some(fetched) = batch_client.next_article() {
            let part_index = request_parts[result_index];
            result_index += 1;
            if batch_client.is_stopped() || target_holes.is_empty() {
                batch_client.cancel_remaining();
                break;
            }
            if !is_patch_article_usable(
                fetched.success,
                fetched.file_size,
                target_decoded_size,
                fetched.data.len(),
                fetched.offset,
            ) {
                continue;
            }

            fetched_any = true;
            drift = fetched.offset - donor_ranges[part_index as usize].offset;

            let mut written = Vec::new();
            for &hole in target_holes.iter() {
                if let Some((from, to)) =
                    clip_hole_to_fetched(hole.offset, hole.size, fetched.offset, fetched.data.len())
                {
                    let rel_start = (from - fetched.offset) as usize;
                    let rel_end = (to - fetched.offset) as usize;
                    if target_patcher
                        .write_range(from, &fetched.data[rel_start..rel_end])
                        .is_err()
                    {
                        batch_client.cancel_remaining();
                        return DonorFilePatchResult {
                            recovered_parts,
                            recovered_bytes,
                            credit_recovery: false,
                        };
                    }
                    written.push(NzbgetRsByteRange {
                        offset: from,
                        size: to - from,
                    });
                }
            }

            for &range in &written {
                *target_holes = subtract_covered(target_holes, range);
                recovered_bytes += range.size;
                target_patcher.add_progress(range.size);
            }

            if !written.is_empty() {
                recovered_parts += 1;
            }
        }

        if !fetched_any || drift == 0 {
            break;
        }
    }

    if recovered_parts > 0 {
        let mb = stream_repair_bytes_to_mb(recovered_bytes);
        let mut msg =
            format!("Recovered {mb:.1} MB ({recovered_parts} donor article(s)) of ").into_bytes();
        msg.extend_from_slice(target_filename);
        msg.extend_from_slice(b" from duplicate ");
        msg.extend_from_slice(donor_name);
        target_patcher.emit_message_bytes(TargetMessageKind::Info, &msg);
    }

    DonorFilePatchResult {
        recovered_parts,
        recovered_bytes,
        credit_recovery: recovered_parts > 0,
    }
}

/// Probes a whole-file donor's articles (`{0, 1, count / 2, count - 1}`) to learn a plausible
/// decoded file size (`StreamRepairController::RepairWholeFile` in `StreamRepair.cpp`).
pub fn probe_whole_file_donor_size(
    article_count: usize,
    target_encoded_size: i64,
    batch_client: &mut dyn DonorBatchClient,
) -> Option<i64> {
    if article_count == 0 {
        return None;
    }
    let size_probes = [0usize, 1, article_count / 2, article_count - 1];
    let mut probed = std::collections::BTreeSet::<usize>::new();
    for index in size_probes {
        if batch_client.is_stopped() || index >= article_count || !probed.insert(index) {
            continue;
        }
        let req = [index as i32];
        batch_client.begin_batch(&req);
        let sized = batch_client
            .next_article()
            .filter(|fetched| {
                fetched.success && decoded_size_plausible(fetched.file_size, target_encoded_size)
            })
            .map(|fetched| fetched.file_size);
        batch_client.cancel_remaining();
        if let Some(file_size) = sized {
            return Some(file_size);
        }
    }
    None
}

/// Callback boundary for materializing a donor archive set on disk
/// (`StreamRepairController::MaterializeDonorSet` in `StreamRepair.cpp`).
pub trait DonorMaterializeClient {
    fn is_stopped(&mut self) -> bool;
    fn open_member(&mut self, member_index: i32) -> std::io::Result<()>;
    fn write_member(&mut self, offset: i64, data: &[u8]) -> std::io::Result<()>;
    fn close_member(&mut self);
    fn begin_member_batch(&mut self, member_index: i32);
    fn next_article(&mut self) -> Option<FetchedDonorArticle>;
    fn cancel_remaining(&mut self);
    fn update_progress(&mut self, label: &[u8], stage_progress: i32);
    fn emit_message_bytes(&mut self, kind: TargetMessageKind, text: &[u8]);
}

/// Materializes all member files of `set_members` into `temp_dir` via `client`, enforcing
/// article validity, hole coverage, and `exceeds_decompress_cap`
/// (`StreamRepairController::MaterializeDonorSet` in `StreamRepair.cpp`).
pub fn materialize_donor_set(
    set_members: &[i32],
    file_names: &[&[u8]],
    file_article_counts: &[i32],
    donor_name: &[u8],
    total_bytes: &mut i64,
    client: &mut dyn DonorMaterializeClient,
) -> bool {
    let mut total_articles: i64 = 0;
    for &member_index in set_members {
        if member_index < 0 || (member_index as usize) >= file_article_counts.len() {
            return false;
        }
        let article_count = file_article_counts[member_index as usize];
        if article_count <= 0 {
            return false;
        }
        total_articles += article_count as i64;
    }

    let mut completed_articles: i64 = 0;
    let mut total_extent: i64 = 0;
    let mut member_number: i32 = 0;
    let set_member_count = set_members.len() as i32;

    for &member_index in set_members {
        member_number += 1;
        let member_idx = member_index as usize;
        let member_name = file_names.get(member_idx).copied().unwrap_or(b"");
        let member_article_count = file_article_counts[member_idx];

        if client.open_member(member_index).is_err() {
            return false;
        }

        let mut member_extent: i64 = 0;
        let mut member_size: i64 = -1;
        let mut member_holes: Vec<NzbgetRsByteRange> = Vec::new();
        let mut delivered_articles: i32 = 0;

        let report_progress = |client: &mut dyn DonorMaterializeClient,
                               delivered: i32,
                               completed: i64,
                               bytes: i64| {
            let label = format_materialize_progress(
                donor_name,
                member_number,
                set_member_count,
                delivered,
                member_article_count,
                bytes,
            );
            let stage_progress = if total_articles > 0 {
                (completed * 1000 / total_articles) as i32
            } else {
                0
            };
            client.update_progress(&label, stage_progress);
        };

        report_progress(client, delivered_articles, completed_articles, *total_bytes);
        client.begin_member_batch(member_index);

        while let Some(fetched) = client.next_article() {
            if client.is_stopped() {
                client.cancel_remaining();
                return false;
            }
            if !materialize_article_valid(
                fetched.success,
                fetched.data.len(),
                fetched.offset,
                fetched.file_size,
                member_size,
            ) {
                client.cancel_remaining();
                let mut msg = b"Stopping download of duplicate ".to_vec();
                msg.extend_from_slice(donor_name);
                msg.extend_from_slice(
                    format!(
                        ": article {} of {} in ",
                        delivered_articles + 1,
                        member_article_count
                    )
                    .as_bytes(),
                );
                msg.extend_from_slice(member_name);
                msg.extend_from_slice(b" is unavailable or invalid");
                client.emit_message_bytes(TargetMessageKind::Info, &msg);
                return false;
            }
            if member_size < 0 {
                member_size = fetched.file_size;
                member_holes.push(NzbgetRsByteRange {
                    offset: 0,
                    size: member_size,
                });
            }
            let write_end = fetched.offset + (fetched.data.len() as i64);
            if exceeds_decompress_cap(
                *total_bytes,
                fetched.data.len() as i64,
                total_extent,
                fetched.file_size,
            ) {
                client.cancel_remaining();
                return false;
            }
            if client.write_member(fetched.offset, &fetched.data).is_err() {
                client.cancel_remaining();
                return false;
            }
            *total_bytes += fetched.data.len() as i64;
            member_extent = member_extent.max(write_end);
            member_holes = subtract_covered(
                &member_holes,
                NzbgetRsByteRange {
                    offset: fetched.offset,
                    size: fetched.data.len() as i64,
                },
            );
            delivered_articles += 1;
            completed_articles += 1;
            report_progress(client, delivered_articles, completed_articles, *total_bytes);
        }

        if client.is_stopped() {
            client.cancel_remaining();
            return false;
        }
        if member_size < 0 || !member_holes.is_empty() {
            client.cancel_remaining();
            let mut msg = b"Stopping download of duplicate ".to_vec();
            msg.extend_from_slice(donor_name);
            msg.extend_from_slice(b": ");
            msg.extend_from_slice(member_name);
            msg.extend_from_slice(b" has missing ranges after all listed articles");
            client.emit_message_bytes(TargetMessageKind::Info, &msg);
            return false;
        }
        total_extent += member_extent;
        client.close_member();
    }
    true
}

/// A stored archive inside another one, read through the outer archive's content map
/// (see [`ContentMapper::build_map_with_tls`]).
struct NestedLayerSource<'a> {
    outer: &'a ContentMap,
    sources: &'a dyn ContentSourceSet,
}

impl ContentSource for NestedLayerSource<'_> {
    fn size(&self) -> i64 {
        self.outer.inner_size()
    }

    fn read(&self, offset: i64, buf: &mut [u8]) -> ReadResult {
        if buf.is_empty() {
            return Ok(());
        }
        if self.outer.encrypted() {
            // The nested archive is the plaintext of an encrypted one.
            return self.outer.read_inner_decrypted(
                self.sources,
                NzbgetRsByteRange {
                    offset,
                    size: buf.len() as i64,
                },
                buf,
            );
        }
        let pieces = self.outer.map_from_inner(NzbgetRsByteRange {
            offset,
            size: buf.len() as i64,
        });
        fully_covered(pieces.iter().map(|p| p.size).sum(), buf.len() as i64)?;
        read_pieces(self.sources, pieces, buf)
    }
}

/// Remembers what was read from a member, so the container's headers are fetched once
/// while the map of each volume of a nested set is built from them in turn.
struct MemoSource<'a> {
    sources: &'a dyn ContentSourceSet,
    member_index: i32,
    reads: std::cell::RefCell<std::collections::HashMap<(i64, usize), Vec<u8>>>,
    held: std::cell::Cell<usize>,
}

impl MemoSource<'_> {
    /// Reads longer than this, and anything past the total, go straight to the member.
    const MAX_READ: usize = 1 << 20;
    const MAX_HELD: usize = 32 << 20;
}

impl ContentSource for MemoSource<'_> {
    fn size(&self) -> i64 {
        self.sources
            .get_source(self.member_index)
            .map_or(0, |s| s.size())
    }

    fn read(&self, offset: i64, buf: &mut [u8]) -> ReadResult {
        let key = (offset, buf.len());
        if let Some(bytes) = self.reads.borrow().get(&key) {
            buf.copy_from_slice(bytes);
            return Ok(());
        }
        self.sources
            .get_source(self.member_index)
            .ok_or(ReadError::NoSource)?
            .read(offset, buf)?;
        if buf.len() <= Self::MAX_READ && self.held.get() + buf.len() <= Self::MAX_HELD {
            self.held.set(self.held.get() + buf.len());
            self.reads.borrow_mut().insert(key, buf.to_vec());
        }
        Ok(())
    }

    fn head_extent(&self) -> Option<i64> {
        self.sources.get_source(self.member_index)?.head_extent()
    }
}

struct MemoSources<'a> {
    sources: &'a dyn ContentSourceSet,
    members: Vec<MemoSource<'a>>,
}

impl<'a> MemoSources<'a> {
    fn new(sources: &'a dyn ContentSourceSet, set: &MemberSet) -> Self {
        Self {
            sources,
            members: set
                .members
                .iter()
                .map(|&member_index| MemoSource {
                    sources,
                    member_index,
                    reads: std::cell::RefCell::new(std::collections::HashMap::new()),
                    held: std::cell::Cell::new(0),
                })
                .collect(),
        }
    }
}

impl ContentSourceSet for MemoSources<'_> {
    fn get_source(&self, member_index: i32) -> Option<&dyn ContentSource> {
        self.sources.get_source(member_index)?;
        self.members
            .iter()
            .find(|m| m.member_index == member_index)
            .map(|m| m as &dyn ContentSource)
    }

    fn aborted(&self) -> bool {
        self.sources.aborted()
    }

    fn grant_fetches(&self, extra: i32) {
        self.sources.grant_fetches(extra);
    }

    fn prefetch_member_edges(&self, heads: &[i32], tails: &[i32]) {
        self.sources.prefetch_member_edges(heads, tails);
    }

    fn posted_alike(&self, members: &[i32]) -> bool {
        self.sources.posted_alike(members)
    }

    fn presize_member(&self, member: i32, size: i64, article_len: i64) -> bool {
        self.sources.presize_member(member, size, article_len)
    }
}

/// The source set of a nested archive: one source per volume of it.
struct NestedLayerSources<'a> {
    volumes: Vec<NestedLayerSource<'a>>,
}

impl ContentSourceSet for NestedLayerSources<'_> {
    fn get_source(&self, member_index: i32) -> Option<&dyn ContentSource> {
        usize::try_from(member_index)
            .ok()
            .and_then(|m| self.volumes.get(m))
            .map(|v| v as &dyn ContentSource)
    }

    fn aborted(&self) -> bool {
        self.volumes.first().is_some_and(|v| v.sources.aborted())
    }

    fn grant_fetches(&self, extra: i32) {
        if let Some(v) = self.volumes.first() {
            v.sources.grant_fetches(extra);
        }
    }
}

/// Why [`ContentMapper`] could not map a member set to its media file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MapError {
    /// The sources were aborted (the repair stopped) while mapping.
    Aborted,
    /// The archive's data is encrypted and no password unlocked it.
    EncryptedData,
    /// The archive's headers are encrypted and no password unlocked them.
    EncryptedHeaders,
    /// The file the set holds is not a media file.
    NotMedia,
    /// A member could not be read, named when known.
    MemberUnreadable(Option<String>),
    /// Any other reason the layer could not be mapped.
    Layer(&'static str),
}

impl From<&'static str> for MapError {
    /// The layer readers report a fixed reason; the encrypted ones get their own variant.
    fn from(reason: &'static str) -> Self {
        match reason {
            ContentMapper::SKIP_ENCRYPTED_DATA => Self::EncryptedData,
            ContentMapper::SKIP_ENCRYPTED_HEADERS => Self::EncryptedHeaders,
            other => Self::Layer(other),
        }
    }
}

impl std::fmt::Display for MapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Aborted => Ok(()),
            Self::EncryptedData => f.write_str(ContentMapper::SKIP_ENCRYPTED_DATA),
            Self::EncryptedHeaders => f.write_str(ContentMapper::SKIP_ENCRYPTED_HEADERS),
            Self::NotMedia => f.write_str("inner file is not a media file"),
            Self::MemberUnreadable(None) => f.write_str("member unreadable"),
            Self::MemberUnreadable(Some(name)) => write!(f, "member {name} unreadable"),
            Self::Layer(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for MapError {}

impl MapError {
    /// The archive is encrypted (data or headers): a password may unlock it.
    pub const fn is_encrypted(&self) -> bool {
        matches!(self, Self::EncryptedData | Self::EncryptedHeaders)
    }
}

/// Pure-Rust `ContentMapper` mirroring `daemon/postprocess/ContentMap.h`.
pub struct ContentMapper;

impl ContentMapper {
    pub const SKIP_ENCRYPTED_DATA: &'static str = "encrypted archive data";
    pub const SKIP_ENCRYPTED_HEADERS: &'static str = "encrypted archive headers";

    pub fn is_compressible_archive(set: &MemberSet) -> bool {
        content_mapper_is_compressible_archive(set.format as i32)
    }

    pub fn group_sets(members: &[SetMember]) -> Vec<MemberSet> {
        let names: Vec<&[u8]> = members.iter().map(|m| m.name.as_slice()).collect();
        content_mapper_group_sets(&names)
            .into_iter()
            .filter_map(|(fmt, idxs)| {
                Some(MemberSet {
                    format: MemberFormat::from_i32(fmt)?,
                    members: idxs,
                })
            })
            .collect()
    }

    pub fn build_map(
        members: &[SetMember],
        set: &MemberSet,
        sources: &dyn ContentSourceSet,
        password: Option<&str>,
    ) -> Result<ContentMap, MapError> {
        Self::build_map_with_tls(members, set, sources, password.map(str::as_bytes), true)
    }

    /// Maps the media file of a member set to the bytes of its members, through every
    /// stored container around it: when the file a container holds is itself a stored
    /// archive (a RAR in a 7z, and so on), that archive is read through the map so far and
    /// mapped in turn, and the result addresses the media file directly. The payload is
    /// what duplicates share; the containers around it differ from post to post.
    pub fn build_map_with_tls(
        members: &[SetMember],
        set: &MemberSet,
        sources: &dyn ContentSourceSet,
        password: Option<&[u8]>,
        tls_enabled: bool,
    ) -> Result<ContentMap, MapError> {
        Self::build_map_at_depth_wanting(members, set, sources, password, tls_enabled, 0, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_map_at_depth_wanting(
        members: &[SetMember],
        set: &MemberSet,
        sources: &dyn ContentSourceSet,
        password: Option<&[u8]>,
        tls_enabled: bool,
        depth: usize,
        want: Option<&(Vec<u8>, i64)>,
    ) -> Result<ContentMap, MapError> {
        if let Some(want) = want {
            // A file posted on its own is the one asked for when its name and size are.
            if set.format == MemberFormat::Bare {
                let named = set
                    .members
                    .first()
                    .and_then(|&m| members.get(m as usize))
                    .is_some_and(|m| {
                        locale_casecmp(base_file_name(&m.name), &want.0) == std::cmp::Ordering::Equal
                    });
                if named {
                    let map = Self::build_bare_map(members, set, sources)?;
                    if map.inner_size() == want.1 {
                        return Ok(map);
                    }
                }
                return Err(MapError::NotMedia);
            }
            if set.format == MemberFormat::Split {
                return Err(MapError::NotMedia);
            }
            let mut one = LayerPick {
                want: Some(want.clone()),
                ..LayerPick::default()
            };
            if let Ok(map) =
                Self::build_layer_map(members, set, sources, password, tls_enabled, &mut one)
            {
                if map.inner_size() == want.1 {
                    return Ok(map);
                }
            }
            if sources.aborted() {
                return Err(MapError::Aborted);
            }
        }
        let mut listing = LayerPick {
            nested: true,
            ..LayerPick::default()
        };
        let primary =
            Self::build_layer_map(members, set, sources, password, tls_enabled, &mut listing)?;
        // A bare file or a raw split is the payload itself, whatever its name; in an
        // archive, a media file is.
        if matches!(set.format, MemberFormat::Bare | MemberFormat::Split)
            || is_stream_eligible(primary.inner_name_bytes())
        {
            // Not the file asked for, which is not in this layer.
            if want.is_some() {
                return Err(MapError::NotMedia);
            }
            return Ok(primary);
        }
        // Otherwise the biggest file must be a stored archive, alone or one volume of a
        // set that this container holds: find the set among the container's files.
        if depth >= Self::MAX_NESTED_LAYERS {
            return Err(MapError::NotMedia);
        }
        // One entry per name: the mapped file itself where it shares its name with files
        // in other folders of the container, otherwise the biggest of that name.
        let mut files: Vec<(Vec<u8>, i64)> = Vec::new();
        let mut index_of: std::collections::HashMap<Vec<u8>, usize> =
            std::collections::HashMap::new();
        let is_primary =
            |n: &[u8], s: i64| n == primary.inner_name_bytes() && s == primary.inner_size();
        for (name, size) in listing.files {
            match index_of.get(&name) {
                Some(&at) => {
                    let kept = &mut files[at];
                    if !is_primary(&kept.0, kept.1) && (is_primary(&name, size) || size > kept.1) {
                        kept.1 = size;
                    }
                }
                None => {
                    index_of.insert(name.clone(), files.len());
                    files.push((name, size));
                }
            }
        }
        let Some(primary_idx) = files.iter().position(|f| {
            f.0.as_slice() == primary.inner_name_bytes() && f.1 == primary.inner_size()
        }) else {
            return Err(MapError::NotMedia);
        };
        let file_names: Vec<&[u8]> = files.iter().map(|f| f.0.as_slice()).collect();
        let Some((format, volume_idxs)) = content_mapper_group_sets(&file_names)
            .into_iter()
            .filter_map(|(fmt, idxs)| Some((MemberFormat::from_i32(fmt)?, idxs)))
            .find(|(fmt, idxs)| {
                !matches!(fmt, MemberFormat::Bare) && idxs.contains(&(primary_idx as i32))
            })
        else {
            return Err(MapError::NotMedia);
        };
        if volume_idxs.len() > Self::MAX_NESTED_VOLUMES {
            return Err(MapError::Layer("too many volumes in a nested archive"));
        }
        // The map of every volume of the nested set onto the members. Each one parses the
        // container again, so what that reads is remembered.
        sources.grant_fetches(8 + (volume_idxs.len() as i32) * 4);
        let memo = MemoSources::new(sources, set);
        let mut volume_maps: Vec<ContentMap> = Vec::with_capacity(volume_idxs.len());
        let mut nested_members: Vec<SetMember> = Vec::with_capacity(volume_idxs.len());
        for &idx in &volume_idxs {
            let (name, size) = &files[idx as usize];
            if sources.aborted() {
                return Err(MapError::MemberUnreadable(None));
            }
            let volume_map = if idx as usize == primary_idx {
                primary.clone()
            } else {
                let mut one = LayerPick {
                    want: Some((name.clone(), *size)),
                    ..LayerPick::default()
                };
                Self::build_layer_map(members, set, &memo, password, tls_enabled, &mut one)?
            };
            if volume_map.inner_size() != *size {
                return Err(MapError::Layer("nested archive does not lie in mapped data"));
            }
            nested_members.push(SetMember::new(name, *size));
            volume_maps.push(volume_map);
        }
        let nested_set = MemberSet {
            format,
            members: (0..volume_idxs.len() as i32).collect(),
        };
        let layer = NestedLayerSources {
            volumes: volume_maps
                .iter()
                .map(|outer| NestedLayerSource { outer, sources })
                .collect(),
        };
        let inner = Self::build_map_at_depth_wanting(
            &nested_members,
            &nested_set,
            &layer,
            password,
            tls_enabled,
            depth + 1,
            want,
        )?;
        Self::compose_nested(&volume_maps, &inner)
    }

    /// [`Self::compose_nested`] for one plain outer archive whose map leaves parts of the
    /// nested archive out (dead volumes already handed to direct unpack keep their place but
    /// have no run): the file's bytes there get no run either, as a volume whose headers are
    /// unreadable gets none in an ordinary map. Only plain maps (no encryption, no further
    /// layers).
    fn compose_nested_over_gaps(outer: &ContentMap, inner: &ContentMap) -> Result<ContentMap, MapError> {
        const BROKEN: &str = "nested archive does not lie in mapped data";
        if outer.encrypted()
            || inner.encrypted()
            || inner.inside_encrypted()
            || !inner.plain_layers.is_empty()
            || !inner.run_layers.is_empty()
            || !outer.plain_layers.is_empty()
        {
            return Err(MapError::Layer(BROKEN));
        }
        let mut map = ContentMap::default();
        map.set_inner_name_bytes(inner.inner_name_bytes());
        map.set_inner_size(inner.inner_size());
        for run in inner.runs() {
            if run.member_index != 0 {
                return Err(MapError::Layer(BROKEN));
            }
            let (from, to) = (run.member_offset, run.member_offset + run.size);
            for o in outer.runs() {
                let (a, b) = (from.max(o.inner_offset), to.min(o.inner_offset + o.size));
                if a < b {
                    map.runs_mut().push(NzbgetRsContentRun {
                        inner_offset: run.inner_offset + (a - from),
                        member_index: o.member_index,
                        member_offset: o.member_offset + (a - o.inner_offset),
                        size: b - a,
                    });
                }
            }
        }
        map.runs_mut().sort_by_key(|r| r.inner_offset);
        Ok(map)
    }

    /// How many volumes a nested archive set may have.
    const MAX_NESTED_VOLUMES: usize = 1000;

    /// How many stored archives may sit between the members and the media file.
    const MAX_NESTED_LAYERS: usize = 4;

    /// `inner` maps a file to ranges of the volumes of a nested archive, and `outers` maps
    /// each of those volumes to the members: the composition maps the file straight to the
    /// members.
    fn compose_nested(outers: &[ContentMap], inner: &ContentMap) -> Result<ContentMap, MapError> {
        const BROKEN: &str = "nested archive does not lie in mapped data";
        let mut map = ContentMap::default();
        map.set_inner_name_bytes(inner.inner_name_bytes());
        map.set_inner_size(inner.inner_size());
        let outer_encrypted = outers.iter().filter(|o| o.encrypted()).count();
        if outer_encrypted != 0 {
            return Self::compose_inside_encrypted(outers, inner, outer_encrypted);
        }
        let encrypted = inner.encrypted();
        if encrypted && inner.run_cryptos().len() != inner.runs().len() {
            return Err(MapError::Layer(BROKEN));
        }
        for (i, run) in inner.runs().iter().enumerate() {
            // The bytes of this run inside the nested archive: its cipher bytes when the
            // nested archive is encrypted (they may run past the plaintext by the padding).
            let (from, len, crypto) = if encrypted {
                let rc = &inner.run_cryptos()[i];
                (rc.cipher_data_offset, rc.cipher_size, rc.crypto.clone())
            } else {
                (run.member_offset, run.size, None)
            };
            let Some(outer) = usize::try_from(run.member_index)
                .ok()
                .and_then(|m| outers.get(m))
            else {
                return Err(MapError::Layer(BROKEN));
            };
            let pieces = outer.map_from_inner(NzbgetRsByteRange {
                offset: from,
                size: len,
            });
            if pieces.iter().map(|p| p.size).sum::<i64>() != len {
                return Err(MapError::Layer(BROKEN));
            }
            let mut inner_offset = run.inner_offset;
            let mut plain_left = run.size;
            for piece in pieces {
                let plain = piece.size.min(plain_left);
                if plain <= 0 {
                    return Err(MapError::Layer(BROKEN));
                }
                map.runs_mut().push(NzbgetRsContentRun {
                    inner_offset,
                    member_index: piece.member_index,
                    member_offset: piece.offset,
                    size: plain,
                });
                if encrypted {
                    map.run_cryptos_mut().push(RunCrypto {
                        crypto: crypto.clone(),
                        cipher_data_offset: piece.offset,
                        cipher_size: piece.size,
                    });
                }
                if let Some(&(layer, layer_offset)) = inner.run_layers.get(i) {
                    map.run_layers
                        .push((layer, layer_offset + (inner_offset - run.inner_offset)));
                }
                inner_offset += plain;
                plain_left -= plain;
            }
            if plain_left != 0 {
                return Err(MapError::Layer(BROKEN));
            }
        }
        // Encrypted archives further in keep their place: their own maps move out with
        // the rest.
        for layer in &inner.plain_layers {
            map.plain_layers
                .push(std::sync::Arc::new(Self::compose_nested(outers, layer)?));
        }
        if map.run_layers.len()
            != if map.plain_layers.is_empty() {
                0
            } else {
                map.runs.len()
            }
        {
            return Err(MapError::Layer(BROKEN));
        }
        Ok(map)
    }

    /// [`Self::compose_nested`] when the volumes of the nested archive are encrypted: the
    /// file's bytes are then plaintext of those volumes. The runs still say where the
    /// matching ciphertext lies (CBC keeps positions), and each run remembers the volume
    /// and the place in its plaintext, which is what reading goes by.
    fn compose_inside_encrypted(
        outers: &[ContentMap],
        inner: &ContentMap,
        outer_encrypted: usize,
    ) -> Result<ContentMap, MapError> {
        const BROKEN: &str = "nested archive does not lie in mapped data";
        if outer_encrypted != outers.len() {
            return Err(MapError::Layer("nested archive volumes are only partly encrypted"));
        }
        if inner.encrypted() || inner.inside_encrypted() {
            return Err(MapError::Layer("encrypted archive inside an encrypted archive"));
        }
        let mut map = ContentMap::default();
        map.set_inner_name_bytes(inner.inner_name_bytes());
        map.set_inner_size(inner.inner_size());
        map.plain_layers = outers
            .iter()
            .map(|o| std::sync::Arc::new(o.clone()))
            .collect();
        for run in inner.runs() {
            let Some(layer) = usize::try_from(run.member_index)
                .ok()
                .filter(|&m| m < outers.len())
            else {
                return Err(MapError::Layer(BROKEN));
            };
            let pieces = outers[layer].map_from_inner(NzbgetRsByteRange {
                offset: run.member_offset,
                size: run.size,
            });
            if pieces.iter().map(|p| p.size).sum::<i64>() != run.size {
                return Err(MapError::Layer(BROKEN));
            }
            let mut done: i64 = 0;
            for piece in pieces {
                map.runs_mut().push(NzbgetRsContentRun {
                    inner_offset: run.inner_offset + done,
                    member_index: piece.member_index,
                    member_offset: piece.offset,
                    size: piece.size,
                });
                map.run_layers.push((layer, run.member_offset + done));
                done += piece.size;
            }
        }
        Ok(map)
    }

    fn build_layer_map(
        members: &[SetMember],
        set: &MemberSet,
        sources: &dyn ContentSourceSet,
        password: Option<&[u8]>,
        tls_enabled: bool,
        pick: &mut LayerPick,
    ) -> Result<ContentMap, MapError> {
        match set.format {
            MemberFormat::Bare => Self::build_bare_map(members, set, sources),
            MemberFormat::Split => Self::build_split_map(members, set, sources),
            MemberFormat::Rar => {
                Self::build_rar_map(members, set, sources, password, tls_enabled, pick)
            }
            MemberFormat::Zip => Self::build_zip_map(set, sources, pick),
            MemberFormat::SevenZip => {
                Self::build_seven_zip_map(set, sources, password.filter(|_| tls_enabled), pick)
            }
        }
    }

    /// Gives the middle volumes of a split posted alike their lengths without fetching their
    /// first articles for them ([`zipfast::map::derive_uniform_split`]): every volume of
    /// 7-Zip's `-v`, `split -b` or zip's `-s` is as long as the first but the last. A split 7z's
    /// start header (in the first article) or a split ZIP's end record (in the last volume's
    /// tail, which the map reads anyway) confirms the lengths; a plain split has only the rule,
    /// and a wrong length is caught when an article is fetched (see
    /// [`ContentSourceSet::presize_member`]). Does nothing for a set not posted alike, or one
    /// zipfast refuses.
    fn presize_uniform_split(set: &MemberSet, sources: &dyn ContentSourceSet) {
        let n = set.members.len();
        if n < 3 || !sources.posted_alike(&set.members[..n - 1]) {
            return;
        }
        let Some(first) = sources.get_source(set.members[0]) else {
            return;
        };
        let first_len = first.size();
        let Some(article_len) = first.head_extent() else {
            return;
        };
        let Some(last) = sources.get_source(set.members[n - 1]) else {
            return;
        };
        let last_len = last.size();
        let (Ok(first_len_u), Ok(last_len_u)) = (u64::try_from(first_len), u64::try_from(last_len))
        else {
            return;
        };
        let mut head = [0u8; 32];
        let mut tail = Vec::new();
        let kind = match set.format {
            MemberFormat::SevenZip => {
                if first.read(0, &mut head).is_err() {
                    return;
                }
                zipfast::map::SplitKind::SevenZip { first_head: &head }
            }
            MemberFormat::Zip => {
                tail.resize(last_len.clamp(0, 4096) as usize, 0);
                if last.read(last_len - tail.len() as i64, &mut tail).is_err() {
                    return;
                }
                zipfast::map::SplitKind::Zip { last_tail: &tail }
            }
            _ => zipfast::map::SplitKind::Bare,
        };
        let Ok(split) = zipfast::map::derive_uniform_split(kind, first_len_u, last_len_u, n as u32)
        else {
            return;
        };
        for (k, range) in split.volumes.iter().enumerate().take(n - 1).skip(1) {
            let len = (range.end - range.start) as i64;
            if !sources.presize_member(set.members[k], len, article_len) {
                return;
            }
        }
    }

    fn build_bare_map(
        members: &[SetMember],
        set: &MemberSet,
        sources: &dyn ContentSourceSet,
    ) -> Result<ContentMap, MapError> {
        let member_index = set.members[0];
        let Some(source) = sources.get_source(member_index) else {
            return Err(MapError::MemberUnreadable(None));
        };
        let sz = source.size();
        if sz <= 0 {
            return Err(MapError::MemberUnreadable(None));
        }
        let mut map = ContentMap::default();
        map.set_inner_name_bytes(&members[member_index as usize].name);
        map.set_inner_size(sz);
        map.runs_mut().push(NzbgetRsContentRun {
            inner_offset: 0,
            member_index,
            member_offset: 0,
            size: sz,
        });
        Ok(map)
    }

    fn build_split_map(
        members: &[SetMember],
        set: &MemberSet,
        sources: &dyn ContentSourceSet,
    ) -> Result<ContentMap, MapError> {
        let first_name = &members[set.members[0] as usize].name;
        let inner_bytes = content_mapper_split_inner_name(first_name);
        if inner_bytes.is_empty() {
            return Err(MapError::NotMedia);
        }
        Self::presize_uniform_split(set, sources);
        let mut map = ContentMap::default();
        map.set_inner_name_bytes(&inner_bytes);
        let mut inner_offset = 0i64;
        for (i, &member_index) in set.members.iter().enumerate() {
            let Some(source) = sources.get_source(member_index) else {
                return Err(MapError::MemberUnreadable(Some(
                    String::from_utf8_lossy(&members[member_index as usize].name).into_owned(),
                )));
            };
            let sz = source.size();
            if sz <= 0 {
                return Err(MapError::MemberUnreadable(Some(
                    String::from_utf8_lossy(&members[member_index as usize].name).into_owned(),
                )));
            };
            if i == 0 {
                // The first one read: the others' sizes in one batch (see
                // `prefetch_member_edges`).
                sources.prefetch_member_edges(&set.members[1..], &[]);
            }
            map.runs_mut().push(NzbgetRsContentRun {
                inner_offset,
                member_index,
                member_offset: 0,
                size: sz,
            });
            inner_offset += sz;
        }
        map.set_inner_size(inner_offset);
        Ok(map)
    }

    /// The middle volumes of a RAR set posted alike, derived by zipfast from the first and last
    /// volumes' headers ([`zipfast::map::derive_uniform_rar`]) instead of read, so their first
    /// articles are not fetched for the map: every volume of rar's `-v` is as long as the first
    /// but the last, and its headers follow from the last one's. zipfast checks the rule (a
    /// stored member's parts add up to its size); a wrong length is caught when an article of
    /// the volume is fetched (see [`ContentSourceSet::presize_member`]). Soak r0001: the map of
    /// a 29-volume alt read 27 first articles, 0.21x of the movie, to lend 1.9 MB. None when the
    /// set is not posted alike or zipfast refuses: the volumes are then read as before.
    fn derive_rar_middles(
        members: &[SetMember],
        set: &MemberSet,
        sources: &dyn ContentSourceSet,
        has_password: bool,
        password: Option<&[u8]>,
    ) -> Option<
        Vec<(
            usize,
            (crate::rarreader::Volume, Vec<crate::rarreader::RarFile>),
        )>,
    > {
        let n = set.members.len();
        if n < 3 || !sources.posted_alike(&set.members[..n - 1]) {
            return None;
        }
        let probe = crate::rarreader::Volume {
            has_password,
            ..crate::rarreader::Volume::default()
        };
        let first_source = sources.get_source(set.members[0])?;
        let volume_len = first_source.size();
        let first_head = cached_head(first_source)?;
        let first = crate::rarreader::head_map(&probe, &first_head, volume_len, password)?;
        let last_member = set.members[n - 1];
        // The last volume is read whole for the map anyway: its first and last articles.
        sources.prefetch_member_edges(&[last_member], &[last_member]);
        let last_source = sources.get_source(last_member)?;
        let last_len = last_source.size();
        let mut last_head =
            vec![0u8; usize::try_from(last_source.head_extent()?.min(last_len)).ok()?];
        last_source.read(0, &mut last_head).ok()?;
        let last = crate::rarreader::prefix_map(&probe, &last_head, password)?;
        let derived = zipfast::map::derive_uniform_rar(&zipfast::map::UniformRarSet {
            first: &first,
            volume_len: u64::try_from(volume_len).ok()?,
            last: &last,
            count: u32::try_from(n).ok()?,
            read: &[],
        })
        .ok()?;
        let article_len = first_head.len() as i64;
        let mut out = Vec::with_capacity(derived.len());
        for d in &derived {
            let k = d.volume as usize;
            let member_index = *set.members.get(k)?;
            if !sources.presize_member(member_index, i64::try_from(d.len).ok()?, article_len) {
                return None;
            }
            let volume = crate::rarreader::derived(has_password, &d.map);
            let member_name = members
                .get(member_index as usize)
                .map_or(&[][..], |m| m.name.as_slice());
            sources.on_rar_volume_parsed(member_name, &volume.0, &volume.1);
            out.push((k, volume));
        }
        Some(out)
    }

    fn build_rar_map(
        members: &[SetMember],
        set: &MemberSet,
        sources: &dyn ContentSourceSet,
        password: Option<&[u8]>,
        tls_enabled: bool,
        pick: &mut LayerPick,
    ) -> Result<ContentMap, MapError> {
        let mut volumes: Vec<Option<(crate::rarreader::Volume, Vec<crate::rarreader::RarFile>)>> =
            vec![None; set.members.len()];
        let mut unknown_volume: i32 = -1;
        let mut edges_fetched = false;

        for (i, &member_index) in set.members.iter().enumerate() {
            if sources.aborted() {
                return Err(MapError::Aborted);
            }
            if volumes[i].is_some() {
                // derived with the first volume (`derive_rar_middles`)
                continue;
            }
            let source = sources.get_source(member_index);
            if sources.aborted() {
                return Err(MapError::Aborted);
            }
            let mut vol = crate::rarreader::Volume {
                has_password: password.is_some_and(|pw| !pw.is_empty()),
                ..crate::rarreader::Volume::default()
            };
            let mut files = Vec::new();
            let parsed = if let Some(src) = source {
                let mut adapter = ContentSourceRarAdapter(src);
                // without TLS there is no AES: encrypted headers stay unread
                let password = password.filter(|_| tls_enabled);
                let mut ok = match read_rar_head_only(src, vol.has_password, password) {
                    Some((v, f)) => {
                        (vol, files) = (v, f);
                        true
                    }
                    None => crate::rarreader::read_from(&mut vol, &mut adapter, password, &mut files),
                };
                if sources.aborted() {
                    return Err(MapError::Aborted);
                }
                let member_name = members
                    .get(member_index as usize)
                    .map_or(&[][..], |m| m.name.as_slice());
                if !ok && files.is_empty() && !vol.encrypted {
                    if let Some(head) = rebuilt_rar5_head(member_name, src) {
                        let mut rebuilt = RebuiltHeadAdapter { source: src, head };
                        let mut v = crate::rarreader::Volume {
                            has_password: vol.has_password,
                            ..crate::rarreader::Volume::default()
                        };
                        let mut f = Vec::new();
                        let read = crate::rarreader::read_from(&mut v, &mut rebuilt, password, &mut f);
                        if read || (!f.is_empty() && !v.encrypted) {
                            (ok, vol, files) = (read, v, f);
                        }
                        if sources.aborted() {
                            return Err(MapError::Aborted);
                        }
                    }
                }
                sources.on_rar_volume_parsed(member_name, &vol, &files);
                if sources.aborted() {
                    return Err(MapError::Aborted);
                }
                ok
            } else {
                false
            };
            // The reader walks every block of a volume and fails when one it cannot read
            // follows the member data, for instance the end-of-archive block in a missing last
            // article. The member headers it already checked are all the map needs, so such a
            // volume still counts as read, also with encrypted headers (`-hp`): their files are
            // listed only once the password opened them, each header passing its checksum
            // (soak r0046: a hole over a volume's encrypted end block left the set unmapped).
            let parsed = parsed || !files.is_empty();
            if parsed {
                volumes[i] = Some((vol, files));
                if !edges_fetched {
                    // The first volume read: the headers and end-of-archive blocks of the
                    // rest in one batch, and this one's end block if not read yet (see
                    // `prefetch_member_edges`). Not before: a set that fails at its first
                    // volume (encrypted headers, no password) fetches no more than before.
                    edges_fetched = true;
                    if i == 0 {
                        let has_password = password.is_some_and(|pw| !pw.is_empty());
                        let password = password.filter(|_| tls_enabled);
                        if let Some(derived) =
                            Self::derive_rar_middles(members, set, sources, has_password, password)
                        {
                            for (k, volume) in derived {
                                volumes[k] = Some(volume);
                            }
                            continue;
                        }
                    }
                    // Only the last volume's end is fetched with them: every other volume of a
                    // split payload is read from its first article (`read_rar_head_only`), and
                    // one that is not fetches its end on its own.
                    let last = set.members.len() - 1;
                    let tails = if i == last { &set.members[i..] } else { &set.members[last..] };
                    sources.prefetch_member_edges(&set.members[i + 1..], tails);
                }
                continue;
            }
            match content_mapper_classify_unreadable_rar_vol(
                source.is_some(),
                vol.encrypted,
                unknown_volume,
            ) {
                1 => return Err(MapError::EncryptedHeaders),
                2 => return Err(MapError::Layer("unreadable headers in more than one volume")),
                _ => unknown_volume = i as i32,
            }
        }

        let mut vol_readable = vec![0u8; set.members.len()];
        let mut vol_versions = vec![0i32; set.members.len()];
        let mut vol_member_indices = vec![0i32; set.members.len()];
        let mut vol_has_source = vec![0u8; set.members.len()];
        let mut vol_source_sizes = vec![0i64; set.members.len()];
        let mut entries = Vec::new();
        let mut entry_files: Vec<&crate::rarreader::RarFile> = Vec::new();

        for (i, &member_index) in set.members.iter().enumerate() {
            let source = sources.get_source(member_index);
            vol_readable[i] = u8::from(volumes[i].is_some());
            vol_versions[i] = volumes[i].as_ref().map_or(0, |(v, _)| v.version);
            vol_member_indices[i] = member_index;
            vol_has_source[i] = u8::from(source.is_some());
            vol_source_sizes[i] = source.map_or(0, |s| s.size());
            let Some((_, files)) = &volumes[i] else {
                continue;
            };
            for rf in files {
                let (has_crypt, crypt_version, crypt_kdf_count, crypt_salt, crypt_iv) =
                    if let Some(c) = &rf.crypt {
                        (true, c.version as i32, c.kdf_count as i32, c.salt, c.iv)
                    } else {
                        (false, 0, 0, [0u8; 16], [0u8; 16])
                    };
                entries.push(RarFileEntryInput {
                    volume_index: i as i32,
                    filename: &rf.filename,
                    size: rf.size,
                    packed_size: rf.packed_size,
                    data_offset: rf.data_offset,
                    stored: rf.stored,
                    encrypted_data: rf.encrypted_data,
                    has_salt: rf.has_salt,
                    salt: rf.salt,
                    has_crypt,
                    crypt_version,
                    crypt_kdf_count,
                    crypt_salt,
                    crypt_iv,
                });
                entry_files.push(rf);
            }
        }

        let mut crypto_ctx: Option<std::sync::Arc<RarCryptoContext>> = None;
        let pw_bytes = password.unwrap_or(&[]);
        let out = content_mapper_build_rar_map_pick(
            unknown_volume,
            password.is_some(),
            &vol_readable,
            &vol_versions,
            &vol_member_indices,
            &vol_has_source,
            &vol_source_sizes,
            &entries,
            |entry_idx, version| {
                if !tls_enabled {
                    return false;
                }
                let Some(&rf) = entry_files.get(entry_idx) else {
                    return false;
                };
                if version == 3 {
                    crypto_ctx =
                        RarCryptoContext::make_rar3(pw_bytes, &rf.salt).map(std::sync::Arc::new);
                } else if version == 5 {
                    if let Some(crypt) = &rf.crypt {
                        crypto_ctx =
                            RarCryptoContext::make_rar5(pw_bytes, crypt).map(std::sync::Arc::new);
                    }
                }
                crypto_ctx.is_some()
            },
            pick,
        )
        .map_err(MapError::from)?;

        let mut map = ContentMap::default();
        map.set_inner_name_bytes(&out.inner_name);
        map.set_inner_size(out.inner_size);
        for (i, run) in out.runs.into_iter().enumerate() {
            map.runs_mut().push(run);
            if out.encrypted {
                map.run_cryptos_mut().push(RunCrypto {
                    crypto: crypto_ctx.clone(),
                    cipher_data_offset: out.cipher_data_offsets[i],
                    cipher_size: out.cipher_sizes[i],
                });
            }
        }
        Ok(map)
    }

    fn build_zip_map(
        set: &MemberSet,
        sources: &dyn ContentSourceSet,
        pick: &mut LayerPick,
    ) -> Result<ContentMap, MapError> {
        Self::presize_uniform_split(set, sources);
        let mut member_sizes = Vec::with_capacity(set.members.len());
        for &member_index in &set.members {
            let Some(source) = sources.get_source(member_index) else {
                return Err(MapError::MemberUnreadable(None));
            };
            let sz = source.size();
            if sz <= 0 {
                return Err(MapError::MemberUnreadable(None));
            }
            if member_sizes.is_empty() {
                // The first size known: the other members' sizes and the end of the set
                // (the zip central directory, the 7z end header) in one batch (see
                // `prefetch_member_edges`).
                sources.prefetch_member_edges(
                    &set.members[1..],
                    &set.members[set.members.len() - 1..],
                );
            }
            member_sizes.push(sz);
        }
        let (inner_name, inner_size, runs) = content_mapper_build_zip_map_pick(
            &set.members,
            &member_sizes,
            |member_index, offset, buf| {
                sources
                    .get_source(member_index)
                    .is_some_and(|s| s.read(offset, buf).is_ok())
            },
            pick,
        )
        .map_err(MapError::from)?;
        let mut map = ContentMap::default();
        map.set_inner_name_bytes(&inner_name);
        map.set_inner_size(inner_size);
        *map.runs_mut() = runs;
        Ok(map)
    }

    fn build_seven_zip_map(
        set: &MemberSet,
        sources: &dyn ContentSourceSet,
        password: Option<&[u8]>,
        pick: &mut LayerPick,
    ) -> Result<ContentMap, MapError> {
        Self::presize_uniform_split(set, sources);
        let mut member_sizes = Vec::with_capacity(set.members.len());
        for &member_index in &set.members {
            let Some(source) = sources.get_source(member_index) else {
                return Err(MapError::MemberUnreadable(None));
            };
            let sz = source.size();
            if sz <= 0 {
                return Err(MapError::MemberUnreadable(None));
            }
            if member_sizes.is_empty() {
                // The first size known: the other members' sizes and the end of the set
                // (the zip central directory, the 7z end header) in one batch (see
                // `prefetch_member_edges`).
                sources.prefetch_member_edges(
                    &set.members[1..],
                    &set.members[set.members.len() - 1..],
                );
            }
            member_sizes.push(sz);
        }
        let mapped = content_mapper_build_seven_zip_map_pick(
            &set.members,
            &member_sizes,
            |member_index, offset, buf| {
                sources
                    .get_source(member_index)
                    .is_some_and(|s| s.read(offset, buf).is_ok())
            },
            password,
            pick,
        )
        .map_err(MapError::from)?;
        let mut map = ContentMap::default();
        match mapped {
            SevenZipMap::Plain(inner_name, inner_size, runs) => {
                map.set_inner_name_bytes(&inner_name);
                map.set_inner_size(inner_size);
                *map.runs_mut() = runs;
            }
            SevenZipMap::Encrypted(enc) => {
                map.set_inner_name_bytes(&enc.inner_name);
                map.set_inner_size(enc.inner_size);
                let crypto = std::sync::Arc::new(enc.crypto);
                for (i, run) in enc.runs.into_iter().enumerate() {
                    map.runs_mut().push(run);
                    map.run_cryptos_mut().push(RunCrypto {
                        crypto: Some(crypto.clone()),
                        cipher_data_offset: enc.cipher_data_offsets[i],
                        cipher_size: enc.cipher_sizes[i],
                    });
                }
            }
        }
        Ok(map)
    }

    pub fn build_repair_sets(
        members: &[SetMember],
        member_holes: &[Vec<NzbgetRsByteRange>],
        sources: &dyn ContentSourceSet,
        password: Option<&str>,
    ) -> Vec<RepairSetData> {
        Self::build_repair_sets_with_tls(
            members,
            member_holes,
            sources,
            password.map(str::as_bytes),
            true,
        )
    }

    pub fn build_repair_sets_with_tls(
        members: &[SetMember],
        member_holes: &[Vec<NzbgetRsByteRange>],
        sources: &dyn ContentSourceSet,
        password: Option<&[u8]>,
        tls_enabled: bool,
    ) -> Vec<RepairSetData> {
        let mut repair_sets = Vec::new();
        for set in Self::group_sets(members) {
            let any_holes = set
                .members
                .iter()
                .any(|&idx| !member_holes[idx as usize].is_empty());
            if !any_holes {
                continue;
            }
            let mut data = RepairSetData {
                set: set.clone(),
                map: None,
                inner_holes: Vec::new(),
                original_inner_holes: Vec::new(),
                skip_reason: String::new(),
                want: None,
            };
            let mut others = Vec::new();
            match Self::build_map_with_tls(members, &set, sources, password, tls_enabled) {
                Ok(map) if map.inside_encrypted() => {
                    // Such a file can be read but not patched in place: writing a range
                    // means re-encrypting blocks that also hold bytes of the archive
                    // around it.
                    data.skip_reason = "nested archive inside an encrypted archive".to_string();
                }
                Ok(map) => {
                    if sources.aborted() {
                        break;
                    }
                    let mut hole_members = Vec::new();
                    let mut hole_ranges = Vec::new();
                    for &member_index in &set.members {
                        for &hole in &member_holes[member_index as usize] {
                            hole_members.push(member_index);
                            hole_ranges.push(hole);
                        }
                    }
                    data.inner_holes =
                        content_mapper_collect_inner_holes(map.runs(), &hole_members, &hole_ranges);
                    data.original_inner_holes = data.inner_holes.clone();
                    others = Self::other_file_repair_sets(
                        members,
                        &set,
                        sources,
                        password,
                        tls_enabled,
                        &map,
                        &hole_members,
                        &hole_ranges,
                    );
                    if data.inner_holes.is_empty() {
                        data.skip_reason =
                            "holes lie outside the mappable inner stream".to_string();
                    } else {
                        data.map = Some(map);
                    }
                }
                Err(reason) => {
                    if sources.aborted() {
                        break;
                    }
                    data.skip_reason = reason.to_string();
                }
            }
            repair_sets.push(data);
            repair_sets.extend(others);
        }
        repair_sets
    }

    /// How many other files of one set get a repair set for their holes.
    const MAX_OTHER_FILES: usize = 16;
    /// How many other files of one set are mapped while looking for holes.
    const MAX_OTHER_FILES_MAPPED: usize = 64;

    /// Repair sets for the other stored files of `set` (a sample, an nfo beside the movie)
    /// holding holes that `payload`'s map leaves out: each is mapped by its name and size, and
    /// a duplicate lends it from wherever it keeps that file.
    #[allow(clippy::too_many_arguments)]
    fn other_file_repair_sets(
        members: &[SetMember],
        set: &MemberSet,
        sources: &dyn ContentSourceSet,
        password: Option<&[u8]>,
        tls_enabled: bool,
        payload: &ContentMap,
        hole_members: &[i32],
        hole_ranges: &[NzbgetRsByteRange],
    ) -> Vec<RepairSetData> {
        let mut left_members = Vec::new();
        let mut left_ranges = Vec::new();
        for (&m, &h) in hole_members.iter().zip(hole_ranges) {
            for piece in uncovered_by_runs(payload.runs(), m, h) {
                left_members.push(m);
                left_ranges.push(piece);
            }
        }
        if left_ranges.is_empty() || set.format != MemberFormat::Rar {
            return Vec::new();
        }
        let mut listing = LayerPick {
            nested: true,
            ..LayerPick::default()
        };
        if Self::build_layer_map(members, set, sources, password, tls_enabled, &mut listing).is_err()
        {
            return Vec::new();
        }
        // Pick the candidates first, so nested volumes and the payload never use up the
        // limits. Mapping is bounded separately from the sets kept, since intact side files
        // are mapped and then dropped.
        let candidates = listing.files.into_iter().filter(|(name, size)| {
            let is_payload = locale_casecmp(name, payload.inner_name_bytes())
                == std::cmp::Ordering::Equal
                && *size == payload.inner_size();
            // Only a whole file of its own: a volume of a nested set (`x.r00`, `x.001`) holds
            // container bytes that differ from post to post.
            *size > 0 && !is_payload && is_side_file_name(name)
        });
        let mut out = Vec::new();
        for (name, size) in candidates.take(Self::MAX_OTHER_FILES_MAPPED) {
            if sources.aborted() || out.len() >= Self::MAX_OTHER_FILES {
                break;
            }
            let want = (name, size);
            let Ok(map) = Self::build_map_wanting(members, set, sources, password, tls_enabled, &want)
            else {
                continue;
            };
            if map.inside_encrypted() || map.encrypted() {
                continue;
            }
            let inner_holes = content_mapper_collect_inner_holes(map.runs(), &left_members, &left_ranges);
            if inner_holes.is_empty() {
                continue;
            }
            out.push(RepairSetData {
                set: set.clone(),
                map: Some(map),
                original_inner_holes: inner_holes.clone(),
                inner_holes,
                skip_reason: String::new(),
                want: Some(want),
            });
        }
        out
    }

    /// Maps the file `want` (base name and size) of a member set, found at any layer: in the
    /// set's own archive, or in a stored archive inside it (a duplicate keeps its sample beside
    /// a nested set, or inside it).
    pub fn build_map_wanting(
        members: &[SetMember],
        set: &MemberSet,
        sources: &dyn ContentSourceSet,
        password: Option<&[u8]>,
        tls_enabled: bool,
        want: &(Vec<u8>, i64),
    ) -> Result<ContentMap, MapError> {
        Self::build_map_at_depth_wanting(members, set, sources, password, tls_enabled, 0, Some(want))
    }

    pub fn coalesce_ranges(ranges: &[NzbgetRsByteRange]) -> Vec<NzbgetRsByteRange> {
        content_mapper_coalesce_ranges(ranges)
    }
}

/// Read-only on-disk `ContentSource` (`DiskContentSource` in `ContentMap.h`).
pub struct DiskContentSource {
    file: std::cell::RefCell<std::fs::File>,
    size: i64,
}

impl DiskContentSource {
    pub fn new(file: std::fs::File, size: i64) -> Self {
        Self {
            file: std::cell::RefCell::new(file),
            size,
        }
    }
}

impl ContentSource for DiskContentSource {
    fn size(&self) -> i64 {
        self.size
    }

    fn read(&self, offset: i64, buf: &mut [u8]) -> ReadResult {
        let size = buf.len() as i64;
        let start = io_offset(offset).map_err(|_| ReadError::OutOfRange)?;
        if offset > self.size || size > self.size - offset {
            return Err(ReadError::OutOfRange);
        }
        read_exact_at(&mut self.file.borrow_mut(), start, buf).map_err(|_| ReadError::Io)
    }
}

fn file_size_bytes(path_bytes: &[u8]) -> i64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(crate::fsops::path(path_bytes)).map_or(-1, |m| m.size() as i64)
}

/// A file offset for I/O; a negative one is `InvalidInput`.
fn io_offset(offset: i64) -> std::io::Result<u64> {
    u64::try_from(offset).map_err(|_| std::io::ErrorKind::InvalidInput.into())
}

/// Reads exactly `buf.len()` bytes of `file` starting at `offset`.
fn read_exact_at(file: &mut std::fs::File, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    if file.seek(SeekFrom::Start(offset))? != offset {
        return Err(std::io::Error::other("seek mismatch"));
    }
    if buf.is_empty() {
        return Ok(());
    }
    file.read_exact(buf)
}

fn write_error_message_bytes(err: &std::io::Error) -> Vec<u8> {
    let errno = err.raw_os_error().unwrap_or_else(crate::fsops::last_errno);
    if errno != 0 {
        let msg = crate::fsops::error_message(errno);
        if !msg.is_empty() {
            return msg;
        }
    }
    b"incomplete write (disk full?)".to_vec()
}

/// Target-side member files in `dest_dir`, opened read-only on demand (`DiskSourceSet` in `StreamRepair.h`).
pub struct DiskSourceSet<'a> {
    dest_dir: Vec<u8>,
    members: &'a [SetMember],
    entries: Vec<std::cell::OnceCell<Option<DiskContentSource>>>,
    aborted_cb: Option<&'a dyn Fn() -> bool>,
    rar_volume_cb:
        Option<&'a dyn Fn(&[u8], &crate::rarreader::Volume, &[crate::rarreader::RarFile])>,
}

impl<'a> DiskSourceSet<'a> {
    pub fn new(dest_dir: &[u8], members: &'a [SetMember]) -> Self {
        Self::with_callbacks(dest_dir, members, None, None)
    }

    pub fn with_callbacks(
        dest_dir: &[u8],
        members: &'a [SetMember],
        aborted_cb: Option<&'a dyn Fn() -> bool>,
        rar_volume_cb: Option<
            &'a dyn Fn(&[u8], &crate::rarreader::Volume, &[crate::rarreader::RarFile]),
        >,
    ) -> Self {
        let mut entries = Vec::with_capacity(members.len());
        entries.resize_with(members.len(), std::cell::OnceCell::new);
        Self {
            dest_dir: dest_dir.to_vec(),
            members,
            entries,
            aborted_cb,
            rar_volume_cb,
        }
    }
}

impl ContentSourceSet for DiskSourceSet<'_> {
    fn get_source(&self, member_index: i32) -> Option<&dyn ContentSource> {
        if member_index < 0 {
            return None;
        }
        let idx = member_index as usize;
        let cell = self.entries.get(idx)?;
        cell.get_or_init(|| {
            let member = self.members.get(idx)?;
            let path_bytes = crate::artwritercore::article_writer_format_dest_file_path(
                &self.dest_dir,
                std::path::MAIN_SEPARATOR as u8,
                &member.name,
            );
            let size = file_size_bytes(&path_bytes).max(member.size);
            if size <= 0 {
                return None;
            }
            let file = std::fs::File::open(crate::fsops::path(&path_bytes)).ok()?;
            Some(DiskContentSource::new(file, size))
        })
        .as_ref()
        .map(|s| s as &dyn ContentSource)
    }

    fn aborted(&self) -> bool {
        self.aborted_cb.is_some_and(|cb| cb())
    }

    fn on_rar_volume_parsed(
        &self,
        member_name: &[u8],
        vol: &crate::rarreader::Volume,
        files: &[crate::rarreader::RarFile],
    ) {
        if let Some(cb) = self.rar_volume_cb {
            cb(member_name, vol, files);
        }
    }
}

fn guarded_donor_write(
    file: &mut std::fs::File,
    context: &crate::parlive::SourceWriteContext,
    offset: i64,
    data: &[u8],
) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    let offset = u64::try_from(offset).map_err(|_| std::io::ErrorKind::InvalidInput)?;
    let _permit = context.descriptor_permit(file)?;
    // Borrowed bytes of a dead volume go to its scratch file, which is no file of the par2
    // set: live PAR never reads it, so writing it must not stop live PAR (it did, at every
    // borrowed article: the set was then verified again whole after the download).
    if context.names_scratch_file() {
        return file
            .seek(SeekFrom::Start(offset))
            .and_then(|position| {
                if position != offset {
                    return Err(std::io::Error::other("seek mismatch"));
                }
                file.write_all(data).and_then(|()| file.flush())
            });
    }
    // A live PAR session reading this download takes the patch in once it is on disk (it
    // re-verifies the slices the range touches); without one, or when it cannot reconcile
    // the new bytes, the file's identity changes as before and live PAR stops.
    let live = context.watched_by_live_par();
    if !live {
        context.invalidate_identity();
    }
    let result = (|| {
        file.seek(SeekFrom::Start(offset)).and_then(|position| {
            if position != offset {
                return Err(std::io::Error::other("seek mismatch"));
            }
            file.write_all(data).and_then(|()| file.flush())
        })
    })();
    if result.is_err() {
        context.invalidate();
    } else if live && !context.range_replaced(offset, data.len() as u64) {
        context.invalidate_identity();
    }
    result
}

/// Target member files in `dest_dir` opened read-write on demand for verify and patch
/// (`TargetSetFiles` in `StreamRepair.h`).
pub struct DiskTargetFileSet {
    dest_dir: Vec<u8>,
    write_root: Option<crate::parlive::SourceWriteContext>,
    files: std::collections::BTreeMap<i32, Option<std::fs::File>>,
}

impl DiskTargetFileSet {
    pub fn new(dest_dir: &[u8]) -> Self {
        Self {
            dest_dir: dest_dir.to_vec(),
            write_root: crate::parlive::donor_write_context(
                crate::fsops::path(dest_dir),
                crate::fsops::path(dest_dir),
            )
            .ok(),
            files: std::collections::BTreeMap::new(),
        }
    }

    /// Closes every file opened so far (a later access opens it again).
    pub fn close_all(&mut self) {
        self.files.clear();
    }

    pub fn get_file(
        &mut self,
        members: &[SetMember],
        member_index: i32,
    ) -> Option<&mut std::fs::File> {
        if !self.files.contains_key(&member_index) {
            let opened = if member_index >= 0 {
                members.get(member_index as usize).and_then(|member| {
                    let path_bytes = crate::artwritercore::article_writer_format_dest_file_path(
                        &self.dest_dir,
                        std::path::MAIN_SEPARATOR as u8,
                        &member.name,
                    );
                    std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(crate::fsops::path(&path_bytes))
                        .ok()
                })
            } else {
                None
            };
            self.files.insert(member_index, opened);
        }
        self.files.get_mut(&member_index).and_then(Option::as_mut)
    }
}

/// Target descriptor passed when initializing [`CrossPackRepairSession`].
#[derive(Clone, Debug)]
pub struct CrossPackTargetInput {
    pub filename: Vec<u8>,
    pub decoded_file_size: i64,
    /// Size the nzb lists for the file (0 when unknown).
    pub encoded_size: i64,
    pub patch_eligible: bool,
    pub holes: Vec<NzbgetRsByteRange>,
    /// Nothing of the file arrived (its holes cover all of it), though a file may be on disk.
    pub all_articles_failed: bool,
}

/// True when nothing of a repair job's file arrived. The host sends no article total: a file
/// of which no article arrived comes as size 0 without holes (a partly failed file of unknown
/// size gets no job at all), and holes covering the whole file say the same.
pub fn nothing_arrived(decoded_file_size: i64, holes: &[NzbgetRsByteRange]) -> bool {
    if decoded_file_size <= 0 {
        return holes.is_empty();
    }
    holes.iter().map(|h| h.size.max(0)).sum::<i64>() >= decoded_file_size
}

/// Gaps between lost stretches joined into one run by [`holes_form_one_run`]: an article that
/// came between failed ones.
const ONE_TAIL_GAP: i64 = 1 << 20;

/// True when `holes` (video offsets) form one run, gaps under [`ONE_TAIL_GAP`] joined.
fn holes_form_one_run(holes: &[crate::dupefallback::NzbgetRsByteRange]) -> bool {
    let mut runs: Vec<(i64, i64)> = holes.iter().map(|h| (h.offset, h.offset + h.size)).collect();
    runs.sort_unstable();
    let mut it = runs.into_iter();
    let Some((_, mut end)) = it.next() else {
        return false;
    };
    for (start, stop) in it {
        if start > end + ONE_TAIL_GAP {
            return false;
        }
        end = end.max(stop);
    }
    true
}

/// The decision of [`CrossPackRepairSession::dying_at_frontier`]: the download is `kept` for
/// borrowing and its lost video bytes `holes` form one run reaching `arrived_end`, the end of
/// what arrived of it.
fn holes_die_at_frontier(kept: bool, holes: &[crate::dupefallback::NzbgetRsByteRange], arrived_end: i64) -> bool {
    let hole_end = holes.iter().map(|h| h.offset + h.size).max().unwrap_or(0);
    kept && holes_form_one_run(holes) && hole_end >= arrived_end
}

/// Whether an earlier run's restart outcome for this download is reused: `restart_from` is the
/// member output offset its restart decoded from (`None`: the backup was found not
/// restartable). While downloading (`allow_decompress` false) either outcome stands. After the
/// download a refusal is not reused (the backup is extracted whole instead), and a restart only
/// when it covers every hole left (`first_hole`, the lowest hole offset; `None`: none left).
fn earlier_restart_reusable(restart_from: Option<u64>, allow_decompress: bool, first_hole: Option<i64>) -> bool {
    match restart_from {
        Some(from) => !allow_decompress || first_hole.is_none_or(|o| o >= 0 && o as u64 >= from),
        None => !allow_decompress,
    }
}

/// Host callback boundary for [`CrossPackRepairSession::process_donor`].
pub trait CrossPackDonorEnv {
    fn is_stopped(&mut self) -> bool;
    /// Set while one dead volume's holes are borrowed: a pass yielding for a newly dead volume
    /// lets that volume finish first, so its bytes are handed over instead of fetched again.
    fn set_finishing_volume(&mut self, _on: bool) {}
    /// Whether [`Self::set_finishing_volume`] is on (a restart puts back what it found).
    fn finishing_volume(&self) -> bool {
        false
    }
    fn has_batch_fetcher(&self) -> bool {
        true
    }
    fn fetch_donor_part(
        &mut self,
        member_index: i32,
        part_index: i32,
    ) -> Option<FetchedDonorArticle>;
    fn begin_donor_prefetch(&mut self, member_index: i32, part_indices: &[i32]);
    /// Begins one batch over parts of several members, `(member, part)` in delivery order.
    /// False when the env cannot (the caller then fetches member by member).
    fn begin_donor_prefetch_multi(&mut self, _parts: &[(i32, i32)]) -> bool {
        false
    }
    /// [`Self::begin_donor_prefetch_multi`] for a payload map's per-volume articles (see
    /// [`ContentSourceSet::prefetch_member_edges`]): the same batch, not counted as a wave.
    fn begin_donor_prefetch_edges(&mut self, parts: &[(i32, i32)]) -> bool {
        self.begin_donor_prefetch_multi(parts)
    }
    fn next_donor_prefetch(&mut self) -> Option<FetchedDonorArticle>;
    fn cancel_donor_prefetch(&mut self);
    fn begin_materialize_member(&mut self, member_index: i32);
    fn next_materialize_article(&mut self) -> Option<FetchedDonorArticle>;
    fn cancel_materialize_member(&mut self);
    fn set_progress(&mut self, label: &[u8], stage_progress: i32);
    fn set_materializing(&mut self, delta: i32);
    fn add_recovered(&mut self, bytes: i64, holes: i32);
    /// Bytes a pass just wrote into the download, before its credit
    /// ([`Self::add_recovered`]) at the end of the donor: the stream-repair
    /// watchdog counts them as progress, so a long borrow that is writing is
    /// never stopped for "nothing recovered" (DupeStreamTimeout).
    fn note_patched(&mut self, _bytes: i64) {}
    /// A pass that wrote but is not credited: what [`Self::note_patched`] kept
    /// for its credit is dropped, so it never shrinks a later pass's credit.
    fn drop_uncredited(&mut self) {}
    fn sync_target_holes(&mut self, _target_holes: &[Vec<NzbgetRsByteRange>]) {}
    fn emit_message_bytes(&mut self, kind: TargetMessageKind, text: &[u8]);
    fn emit_extractor_log(&mut self, kind: i32, msg: &str) {
        let target_kind = match kind {
            1 => TargetMessageKind::Error,
            2 => TargetMessageKind::Warning,
            _ => TargetMessageKind::Info,
        };
        self.emit_message_bytes(target_kind, msg.as_bytes());
    }
    fn on_rar_volume_parsed(
        &mut self,
        _member_name: &[u8],
        _vol: &crate::rarreader::Volume,
        _files: &[crate::rarreader::RarFile],
    ) {
    }
}

struct DonorSetShared<'a, 'b> {
    env: &'a std::cell::RefCell<&'b mut dyn CrossPackDonorEnv>,
    fetch_budget: std::cell::Cell<Option<i32>>,
    /// A fetch was refused because `fetch_budget` ran out: a map built then may be short.
    budget_ran_out: std::cell::Cell<bool>,
    use_batch_fetcher: std::cell::Cell<bool>,
}

struct MemberTransportAdapter<'a, 'b, 'c> {
    shared: &'c DonorSetShared<'a, 'b>,
    member_index: i32,
}

impl DonorArticleTransport for MemberTransportAdapter<'_, '_, '_> {
    fn has_prefetch_batch(&self) -> bool {
        self.shared.use_batch_fetcher.get()
            && self.shared.fetch_budget.get().is_none()
            && self.shared.env.borrow().has_batch_fetcher()
    }

    fn fetch_part(&mut self, part_index: i32) -> Option<FetchedDonorArticle> {
        if let Some(budget) = self.shared.fetch_budget.get() {
            if budget <= 0 {
                self.shared.budget_ran_out.set(true);
                return None;
            }
            self.shared.fetch_budget.set(Some(budget - 1));
        }
        self.shared
            .env
            .borrow_mut()
            .fetch_donor_part(self.member_index, part_index)
    }

    fn begin_prefetch_batch(&mut self, part_indices: &[i32]) {
        self.shared
            .env
            .borrow_mut()
            .begin_donor_prefetch(self.member_index, part_indices);
    }

    fn next_prefetch_part(&mut self) -> Option<FetchedDonorArticle> {
        self.shared.env.borrow_mut().next_donor_prefetch()
    }

    fn cancel_prefetch_batch(&mut self) {
        self.shared.env.borrow_mut().cancel_donor_prefetch();
    }
}

struct DonorSetMemberSlot<'a, 'b> {
    member_index: i32,
    shared: std::rc::Rc<DonorSetShared<'a, 'b>>,
    inner: std::cell::RefCell<DonorMemberSource>,
}

impl ContentSource for DonorSetMemberSlot<'_, '_> {
    fn size(&self) -> i64 {
        let mut adapter = MemberTransportAdapter {
            shared: &self.shared,
            member_index: self.member_index,
        };
        self.inner.borrow_mut().size_with_transport(&mut adapter)
    }

    fn read(&self, offset: i64, buf: &mut [u8]) -> ReadResult {
        let mut adapter = MemberTransportAdapter {
            shared: &self.shared,
            member_index: self.member_index,
        };
        self.inner
            .borrow_mut()
            .read_with_transport(&mut adapter, offset, buf)
    }

    fn prefetch_ranges(&self, ranges: &[(i64, i64)]) {
        let mut adapter = MemberTransportAdapter {
            shared: &self.shared,
            member_index: self.member_index,
        };
        self.inner
            .borrow_mut()
            .prefetch_ranges_with_transport(&mut adapter, ranges);
    }

    fn head_extent(&self) -> Option<i64> {
        self.inner.borrow().head_extent()
    }
}

struct DonorSetSources<'a, 'b> {
    shared: std::rc::Rc<DonorSetShared<'a, 'b>>,
    article_sizes: Vec<Vec<i32>>,
    slots: Vec<std::cell::OnceCell<DonorSetMemberSlot<'a, 'b>>>,
}

impl<'a, 'b> DonorSetSources<'a, 'b> {
    fn new(
        env: &'a std::cell::RefCell<&'b mut dyn CrossPackDonorEnv>,
        article_sizes: Vec<Vec<i32>>,
    ) -> Self {
        let mut slots = Vec::with_capacity(article_sizes.len());
        slots.resize_with(article_sizes.len(), std::cell::OnceCell::new);
        let shared = std::rc::Rc::new(DonorSetShared {
            env,
            fetch_budget: std::cell::Cell::new(None),
            budget_ran_out: std::cell::Cell::new(false),
            use_batch_fetcher: std::cell::Cell::new(true),
        });
        Self {
            shared,
            article_sizes,
            slots,
        }
    }

    fn set_fetch_budget(&self, budget: Option<i32>) {
        self.shared.fetch_budget.set(budget);
        if budget.is_some() {
            self.shared.budget_ran_out.set(false);
        }
    }

    /// Whether a fetch was refused for the budget since one was last set.
    fn budget_ran_out(&self) -> bool {
        self.shared.budget_ran_out.get()
    }

    fn take_article_use(&self) -> DonorArticleUse {
        let mut total = DonorArticleUse::default();
        for cell in &self.slots {
            if let Some(slot) = cell.get() {
                total.add(&slot.inner.borrow_mut().take_article_use());
            }
        }
        total
    }

    /// Whether an article of one of `members` is missing on every server (seen in this session).
    fn lost_article(&self, members: &[i32]) -> bool {
        self.any_member(members, DonorMemberSource::lost_article)
    }

    /// Whether a fetch of an article of one of `members` failed in this session, a timeout
    /// included: a map built then may lack a volume another try would read.
    fn failed_read(&self, members: &[i32]) -> bool {
        self.any_member(members, DonorMemberSource::failed_read)
    }

    fn any_member(&self, members: &[i32], test: fn(&DonorMemberSource) -> bool) -> bool {
        members.iter().any(|&m| {
            usize::try_from(m)
                .ok()
                .and_then(|m| self.slots.get(m))
                .and_then(|c| c.get())
                .is_some_and(|slot| test(&slot.inner.borrow()))
        })
    }

    fn take_served_parts(&self) -> i32 {
        let mut total = 0i32;
        for cell in &self.slots {
            if let Some(slot) = cell.get() {
                total += slot.inner.borrow_mut().take_served_parts();
            }
        }
        total
    }
}

impl ContentSourceSet for DonorSetSources<'_, '_> {
    fn grant_fetches(&self, extra: i32) {
        if let Some(budget) = self.shared.fetch_budget.get() {
            self.shared
                .fetch_budget
                .set(Some(budget.saturating_add(extra.max(0))));
        }
    }

    fn get_source(&self, member_index: i32) -> Option<&dyn ContentSource> {
        if member_index < 0 {
            return None;
        }
        let idx = member_index as usize;
        let cell = self.slots.get(idx)?;
        let slot = cell.get_or_init(|| DonorSetMemberSlot {
            member_index,
            shared: std::rc::Rc::clone(&self.shared),
            inner: std::cell::RefCell::new(DonorMemberSource::new(self.article_sizes[idx].clone())),
        });
        Some(slot as &dyn ContentSource)
    }

    fn aborted(&self) -> bool {
        self.shared.env.borrow_mut().is_stopped()
    }

    fn posted_alike(&self, members: &[i32]) -> bool {
        let posting = |m: i32| {
            let slot = usize::try_from(m)
                .ok()
                .and_then(|m| self.article_sizes.get(m))?;
            Some((
                slot.len(),
                slot.iter().map(|&a| i64::from(a.max(0))).sum::<i64>(),
            ))
        };
        let Some((count, bytes)) = members.first().and_then(|&m| posting(m)) else {
            return false;
        };
        // yEnc escapes a byte or two in a hundred, a little more or less in each volume.
        count > 0
            && bytes > 0
            && members.iter().all(|&m| {
                posting(m).is_some_and(|(c, b)| c == count && (b - bytes).abs() * 50 <= bytes)
            })
    }

    fn presize_member(&self, member: i32, size: i64, article_len: i64) -> bool {
        self.get_source(member).is_some()
            && self
                .slots
                .get(member as usize)
                .and_then(|c| c.get())
                .is_some_and(|slot| slot.inner.borrow_mut().presize(size, article_len))
    }

    fn prefetch_member_edges(&self, heads: &[i32], tails: &[i32]) {
        // A rationed map (`fetch_budget`) still batches these: they are the articles its
        // single fetches would ask for, and each is charged to the budget the same way.
        if !self.shared.use_batch_fetcher.get() || !self.shared.env.borrow().has_batch_fetcher() {
            return;
        }
        let mut plan: Vec<(i32, i32)> = Vec::new();
        let wanted = heads
            .iter()
            .map(|&m| (m, true))
            .chain(tails.iter().map(|&m| (m, false)));
        for (member, head) in wanted {
            if self.get_source(member).is_none() {
                continue;
            }
            let Some(slot) = self.slots.get(member as usize).and_then(|c| c.get()) else {
                continue;
            };
            let inner = slot.inner.borrow();
            let part = if head {
                inner.head_part_to_fetch()
            } else {
                inner.tail_part_to_fetch()
            };
            if let Some(part) = part {
                if !plan.contains(&(member, part)) {
                    plan.push((member, part));
                }
            }
        }
        if plan.len() < 2 {
            return;
        }
        let budget = self.shared.fetch_budget.get();
        if let Some(left) = budget {
            if usize::try_from(left).unwrap_or(0) < plan.len() {
                return;
            }
            self.shared.fetch_budget.set(Some(left - plan.len() as i32));
        }
        if !self.shared.env.borrow_mut().begin_donor_prefetch_edges(&plan) {
            self.shared.fetch_budget.set(budget);
            return;
        }
        for (taken, &(member, part)) in plan.iter().enumerate() {
            let fetched = self.shared.env.borrow_mut().next_donor_prefetch();
            let Some(fetched) = fetched else {
                if taken + 1 < plan.len() {
                    self.shared.env.borrow_mut().cancel_donor_prefetch();
                }
                // What never came is fetched one by one if still asked for, and charged then.
                if let Some(left) = self.shared.fetch_budget.get().filter(|_| budget.is_some()) {
                    self.shared.fetch_budget.set(Some(left + (plan.len() - taken) as i32));
                }
                return;
            };
            if let Some(slot) = self.slots.get(member as usize).and_then(|c| c.get()) {
                slot.inner.borrow_mut().store_edge(part, fetched);
            }
        }
    }

    fn prefetch_member_ranges(&self, by_member: &[(i32, Vec<(i64, i64)>)]) {
        let batching = self.shared.use_batch_fetcher.get()
            && self.shared.fetch_budget.get().is_none()
            && self.shared.env.borrow().has_batch_fetcher();
        if !batching {
            return;
        }
        // Plan every member's wave, then fetch them all as one batch: holes spread over many
        // volumes are a few articles each, too few alone to keep the workers busy.
        let mut plan: Vec<(i32, i32)> = Vec::new();
        let mut complete = true;
        for (member, ranges) in by_member {
            if self.get_source(*member).is_none() {
                continue;
            }
            let Some(slot) = self.slots.get(*member as usize).and_then(|c| c.get()) else {
                continue;
            };
            let mut adapter = MemberTransportAdapter {
                shared: &self.shared,
                member_index: *member,
            };
            let (parts, all) = slot.inner.borrow_mut().plan_wave(&mut adapter, ranges);
            complete &= all;
            plan.extend(parts.into_iter().map(|p| (*member, p)));
        }
        if plan.len() < 2 || (!complete && plan.len() < DONOR_MULTI_WAVE_MIN) {
            return;
        }
        if !self.shared.env.borrow_mut().begin_donor_prefetch_multi(&plan) {
            for (member, ranges) in by_member {
                if let Some(source) = self.get_source(*member) {
                    source.prefetch_ranges(ranges);
                }
            }
            return;
        }
        for (taken, &(member, part)) in plan.iter().enumerate() {
            let fetched = self.shared.env.borrow_mut().next_donor_prefetch();
            let Some(fetched) = fetched else {
                if taken + 1 < plan.len() {
                    self.shared.env.borrow_mut().cancel_donor_prefetch();
                }
                return;
            };
            if let Some(slot) = self.slots.get(member as usize).and_then(|c| c.get()) {
                let mut inner = slot.inner.borrow_mut();
                if !inner.cache.contains_key(&part) {
                    inner.store_fetched_from(part, fetched, DonorFetchOrigin::Wave);
                }
            }
        }
    }

    fn on_rar_volume_parsed(
        &self,
        member_name: &[u8],
        vol: &crate::rarreader::Volume,
        files: &[crate::rarreader::RarFile],
    ) {
        self.shared
            .env
            .borrow_mut()
            .on_rar_volume_parsed(member_name, vol, files);
    }
}

struct DiskTargetFileSetAdapter<'a, 'b, 'c> {
    files: &'a mut DiskTargetFileSet,
    members: &'a [SetMember],
    env: &'b std::cell::RefCell<&'c mut dyn CrossPackDonorEnv>,
}

impl TargetFileSet for DiskTargetFileSetAdapter<'_, '_, '_> {
    fn is_stopped(&self) -> bool {
        self.env.borrow_mut().is_stopped()
    }

    fn has_file(&mut self, member_index: i32) -> bool {
        self.files.get_file(self.members, member_index).is_some()
    }

    fn read_file(&mut self, member_index: i32, offset: i64, buf: &mut [u8]) -> std::io::Result<()> {
        let start = io_offset(offset)?;
        let file = self
            .files
            .get_file(self.members, member_index)
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
        read_exact_at(file, start, buf)
    }

    fn write_file(&mut self, member_index: i32, offset: i64, data: &[u8]) -> std::io::Result<()> {
        io_offset(offset)?;
        if self.env.borrow_mut().is_stopped() {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        let member = usize::try_from(member_index)
            .ok()
            .and_then(|index| self.members.get(index))
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
        let path = crate::fsops::path(&self.files.dest_dir).join(crate::fsops::path(&member.name));
        let context = self
            .files
            .write_root
            .as_ref()
            .map(|root| root.for_path(&path))
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::PermissionDenied))?;
        let file = self
            .files
            .get_file(self.members, member_index)
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
        let io_res = guarded_donor_write(file, &context, offset, data);
        if io_res.is_ok() {
            self.env.borrow_mut().note_patched(data.len() as i64);
        }
        if let Err(err) = &io_res {
            let err_msg = write_error_message_bytes(&err);
            let member_name = self
                .members
                .get(member_index as usize)
                .map_or(&[][..], |m| m.name.as_slice());
            let mut msg = b"Could not write to ".to_vec();
            msg.extend_from_slice(member_name);
            msg.extend_from_slice(b" during stream repair: ");
            msg.extend_from_slice(&err_msg);
            self.env
                .borrow_mut()
                .emit_message_bytes(TargetMessageKind::Error, &msg);
        }
        io_res
    }

    fn on_message(&mut self, kind: TargetMessageKind, text: &str) {
        self.env
            .borrow_mut()
            .emit_message_bytes(kind, text.as_bytes());
    }

    fn on_message_bytes(&mut self, kind: TargetMessageKind, text: &[u8]) {
        self.env.borrow_mut().emit_message_bytes(kind, text);
    }
}

struct MaterializeClientAdapter<'a, 'b, 'c> {
    temp_dir: &'a [u8],
    donor_members: &'a [SetMember],
    env: &'b std::cell::RefCell<&'c mut dyn CrossPackDonorEnv>,
    current_file: Option<std::fs::File>,
    current_path: Vec<u8>,
}

impl DonorMaterializeClient for MaterializeClientAdapter<'_, '_, '_> {
    fn is_stopped(&mut self) -> bool {
        self.env.borrow_mut().is_stopped()
    }

    fn open_member(&mut self, member_index: i32) -> std::io::Result<()> {
        let member_name = self
            .donor_members
            .get(member_index as usize)
            .map_or(&[][..], |m| m.name.as_slice());
        self.current_path = crate::artwritercore::article_writer_format_dest_file_path(
            self.temp_dir,
            std::path::MAIN_SEPARATOR as u8,
            member_name,
        );
        match std::fs::File::create(crate::fsops::path(&self.current_path)) {
            Ok(f) => {
                self.current_file = Some(f);
                Ok(())
            }
            Err(err) => {
                let errno = err.raw_os_error().unwrap_or_else(crate::fsops::last_errno);
                let err_msg = crate::fsops::error_message(errno);
                let mut msg = b"Could not create ".to_vec();
                msg.extend_from_slice(&self.current_path);
                msg.extend_from_slice(b" for donor materialization: ");
                msg.extend_from_slice(&err_msg);
                self.env
                    .borrow_mut()
                    .emit_message_bytes(TargetMessageKind::Warning, &msg);
                Err(err)
            }
        }
    }

    fn write_member(&mut self, offset: i64, data: &[u8]) -> std::io::Result<()> {
        use std::io::{Seek, SeekFrom, Write};
        let start = io_offset(offset)?;
        let file = self
            .current_file
            .as_mut()
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
        let io_res = file.seek(SeekFrom::Start(start)).and_then(|pos| {
            if pos != start {
                Err(std::io::Error::other("seek mismatch"))
            } else {
                file.write_all(data).and_then(|()| file.flush())
            }
        });
        if let Err(err) = &io_res {
            let err_msg = write_error_message_bytes(&err);
            let mut msg = b"Could not write to ".to_vec();
            msg.extend_from_slice(&self.current_path);
            msg.extend_from_slice(b" during donor materialization: ");
            msg.extend_from_slice(&err_msg);
            self.env
                .borrow_mut()
                .emit_message_bytes(TargetMessageKind::Warning, &msg);
        }
        io_res
    }

    fn close_member(&mut self) {
        self.current_file = None;
    }

    fn begin_member_batch(&mut self, member_index: i32) {
        self.env.borrow_mut().begin_materialize_member(member_index);
    }

    fn next_article(&mut self) -> Option<FetchedDonorArticle> {
        self.env.borrow_mut().next_materialize_article()
    }

    fn cancel_remaining(&mut self) {
        self.env.borrow_mut().cancel_materialize_member();
    }

    fn update_progress(&mut self, label: &[u8], stage_progress: i32) {
        self.env.borrow_mut().set_progress(label, stage_progress);
    }

    fn emit_message_bytes(&mut self, kind: TargetMessageKind, text: &[u8]) {
        self.env.borrow_mut().emit_message_bytes(kind, text);
    }
}

/// Marks the repair set that borrows dead volumes (its map is the planner's, not the mapper's).
const DEAD_VOLUME_SET: &str = "dead volumes";

/// File name part of a full path.
fn hold_path_filename_bytes(path: &[u8]) -> &[u8] {
    path.rsplit(|&b| b == b'/' || b == b'\\').next().unwrap_or(path)
}

/// `name.partNNN.rar` split into (prefix up to "part", number, digit count, suffix).
pub(crate) fn rar_part_number(name: &[u8]) -> Option<(Vec<u8>, u32, usize, Vec<u8>)> {
    let lower = name.to_ascii_lowercase();
    if !lower.ends_with(b".rar") {
        return None;
    }
    let stem = &name[..name.len() - 4];
    let digits = stem.iter().rev().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 || digits > 6 {
        return None;
    }
    let prefix = &stem[..stem.len() - digits];
    if !prefix.to_ascii_lowercase().ends_with(b".part") {
        return None;
    }
    let n: u32 = std::str::from_utf8(&stem[stem.len() - digits..]).ok()?.parse().ok()?;
    Some((prefix.to_vec(), n, digits, name[name.len() - 4..].to_vec()))
}

/// [`rar_part_number`], and old-style volume names as well (`name.rar` is 1, `name.r00` 2 up
/// to `name.r99` 101, `name.s00` 102 up to `name.s99` 201): their prefix is the name up to and
/// including its last dot, their digit count 0 and their suffix empty (see [`rar_part_name`]).
/// A bare `name.rar` is no proof of a set (an obfuscated name or a single volume ends so too):
/// the dead-volume map takes an old-style set only with its `name.r00` beside it. Soak r0029:
/// a `.rNN` volume that lost its first article was never mapped, so its holes were never
/// borrowed and the download failed over to another copy.
pub(crate) fn rar_set_number(name: &[u8]) -> Option<(Vec<u8>, u32, usize, Vec<u8>)> {
    if let Some(part) = rar_part_number(name) {
        return Some(part);
    }
    let lower = name.to_ascii_lowercase();
    let dot = name.iter().rposition(|&b| b == b'.')?;
    if dot == 0 {
        return None;
    }
    let ext = &lower[dot + 1..];
    if ext == b"rar" {
        return Some((name[..=dot].to_vec(), 1, 0, Vec::new()));
    }
    if ext.len() != 3 || !(ext[0] == b'r' || ext[0] == b's') || !ext[1..].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let nn = u32::from(ext[1] - b'0') * 10 + u32::from(ext[2] - b'0');
    let n = if ext[0] == b'r' { 2 + nn } else { 102 + nn };
    Some((name[..=dot].to_vec(), n, 0, Vec::new()))
}

/// The name of volume `n` of the set [`rar_set_number`] split a name of into `prefix`,
/// `width` and `suffix`. None for an old-style number past `.s99`.
pub(crate) fn rar_part_name(prefix: &[u8], n: u32, width: usize, suffix: &[u8]) -> Option<Vec<u8>> {
    let mut v = prefix.to_vec();
    if width > 0 {
        v.extend_from_slice(format!("{n:0width$}").as_bytes());
        v.extend_from_slice(suffix);
        return Some(v);
    }
    match n {
        1 => v.extend_from_slice(b"rar"),
        2..=101 => v.extend_from_slice(format!("r{:02}", n - 2).as_bytes()),
        102..=201 => v.extend_from_slice(format!("s{:02}", n - 102).as_bytes()),
        _ => return None,
    }
    Some(v)
}

/// `name`'s exact length as a par2 file in `dest_dir` lists it, from the smallest par2 files
/// there (lost articles leave gaps, which the parser skips). `None` when none names it.
fn par2_length_of(dest_dir: &[u8], name: &[u8]) -> Option<i64> {
    const MAX_READ: i64 = 64 << 20;
    let mut par2s: Vec<(i64, Vec<u8>)> = crate::fsops::list_dir_entries(dest_dir)
        .into_iter()
        .filter(|f| f.to_ascii_lowercase().ends_with(b".par2"))
        .map(|f| {
            let path = crate::artwritercore::article_writer_format_dest_file_path(
                dest_dir,
                std::path::MAIN_SEPARATOR as u8,
                &f,
            );
            (file_size_bytes(&path), path)
        })
        .filter(|(size, _)| *size > 0 && *size <= MAX_READ)
        .collect();
    par2s.sort();
    par2s.iter().take(3).find_map(|(_, path)| {
        let data = std::fs::read(crate::fsops::path(path)).ok()?;
        crate::twin::par2_sigs(&data).into_iter().find_map(|sig| {
            let local = crate::parrenamer::translate_filename_from_par2_to_local(&sig.name);
            local.eq_ignore_ascii_case(name).then(|| i64::try_from(sig.length).ok()).flatten()
        })
    })
}

/// What a 7-Zip set waiting for its lost end header says once no duplicate can give it back,
/// or once the borrowed headers did not make it map: it waits no longer.
const SEVEN_ZIP_END_NOT_LENT: &str = "archive header unreadable, and no duplicate gives it back";

/// A 7-Zip set of the download not mapped because its headers at the end of the archive lie in
/// a hole: a duplicate holding the same archive may give them back
/// (`CrossPackRepairSession::borrow_lost_seven_zip_ends`).
fn lost_seven_zip_end(rs: &RepairSetData) -> bool {
    rs.map.is_none()
        && rs.want.is_none()
        && rs.set.format == MemberFormat::SevenZip
        && rs.skip_reason == "archive header unreadable"
}

/// `name` as a volume of a byte split (`movie.mkv.003`, or a split 7-Zip's `x.7z.003`): its
/// stem, its number (1 the first) and whether it is a 7-Zip's.
fn split_piece_number(name: &[u8]) -> Option<(&[u8], u32, bool)> {
    let dot = name.iter().rposition(|&b| b == b'.')?;
    let digits = &name[dot + 1..];
    let stem = &name[..dot];
    let seven_zip = stem.len() > 3 && stem[stem.len() - 3..].eq_ignore_ascii_case(b".7z");
    if digits.len() < 3 || !digits.iter().all(u8::is_ascii_digit) || !(seven_zip || is_stream_eligible(stem)) {
        return None;
    }
    let n = std::str::from_utf8(digits).ok()?.parse::<u32>().ok()?;
    (n > 0).then_some((stem, n, seven_zip))
}

/// Gives a lost middle volume of a byte split of the download (`movie.mkv.003`, or a split
/// 7-Zip's `x.7z.003`, of which no article arrived) its length and a file to borrow into, so
/// the split still maps and the volume is borrowed whole from an alt's video (soak r0045:
/// a bare split that lost its seventh piece mapped nothing, "member ... unreadable", and failed
/// though an alt held the video; r0031 and r0038: a split 7-Zip copy that lost a volume, the
/// same). Every volume of `split -b` or 7-Zip's `-v` but the last is as long as the first
/// ([`zipfast::map::derive_uniform_split`] checks the rule against the first and last
/// volumes' lengths, and a 7-Zip's against the archive length its start header records): the
/// lost volume gets the first's length, a sparse file of it on disk and one hole over all of
/// it. Its bytes are taken only where an alt's video matches the download's own around
/// them, so a wrong length borrows nothing. Not for the first or the last volume (their
/// lengths are not known), nor when a volume on disk breaks the rule.
fn presize_dead_split_pieces(
    dest_dir: &[u8],
    set_members: &mut [SetMember],
    member_holes: &mut [Vec<NzbgetRsByteRange>],
    member_targets: &[i32],
    targets: &[CrossPackTargetInput],
    target_holes: &mut [Vec<NzbgetRsByteRange>],
    emit_msg: &mut dyn FnMut(TargetMessageKind, &[u8]),
) -> Vec<(Vec<u8>, usize)> {
    let mut made_files = Vec::new();
    let path_of = |name: &[u8]| {
        crate::artwritercore::article_writer_format_dest_file_path(
            dest_dir,
            std::path::MAIN_SEPARATOR as u8,
            name,
        )
    };
    let dead = |name: &[u8]| {
        targets.iter().any(|t| {
            t.filename.eq_ignore_ascii_case(name)
                && (t.all_articles_failed || (t.decoded_file_size <= 0 && t.holes.is_empty()))
        })
    };
    for m in 0..set_members.len() {
        let Some((stem, n, seven_zip)) = split_piece_number(&set_members[m].name) else {
            continue;
        };
        // (its hole must reach the job, through its repair target, or the zeros would pass
        // for the download's own bytes in a later pass)
        let Some(t) = member_targets.get(m).and_then(|&t| usize::try_from(t).ok()) else {
            continue;
        };
        if n == 1 || set_members[m].size > 0 || !dead(&set_members[m].name) || t >= target_holes.len() {
            continue;
        }
        // the pieces of this split, by number
        let pieces: Vec<(u32, usize)> = (0..set_members.len())
            .filter_map(|k| {
                let (s, kn, _) = split_piece_number(&set_members[k].name)?;
                s.eq_ignore_ascii_case(stem).then_some((kn, k))
            })
            .collect();
        let count = pieces.len() as u32;
        let last = pieces.iter().map(|&(kn, _)| kn).max().unwrap_or(0);
        if n >= last || last != count || (1..=count).any(|k| pieces.iter().all(|&(kn, _)| kn != k)) {
            continue;
        }
        let size_of = |kn: u32| pieces.iter().find(|&&(x, _)| x == kn).map_or(0, |&(_, k)| set_members[k].size);
        let (first_len, last_len) = (size_of(1), size_of(last));
        let (Ok(first_u), Ok(last_u)) = (u64::try_from(first_len), u64::try_from(last_len)) else {
            continue;
        };
        // a split 7-Zip's start header, from its first volume on disk
        let mut head = [0u8; 32];
        if seven_zip {
            let Some(first_k) = pieces.iter().find(|&&(kn, _)| kn == 1).map(|&(_, k)| k) else {
                continue;
            };
            let head_lost = member_holes[first_k].iter().any(|r| r.offset < 32 && r.size > 0);
            let read = !head_lost
                && std::fs::File::open(crate::fsops::path(&path_of(&set_members[first_k].name)))
                    .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut head))
                    .is_ok();
            if !read {
                continue;
            }
        }
        let kind = if seven_zip {
            zipfast::map::SplitKind::SevenZip { first_head: &head }
        } else {
            zipfast::map::SplitKind::Bare
        };
        if first_len <= 0
            || last_len <= 0
            || zipfast::map::derive_uniform_split(kind, first_u, last_u, count).is_err()
            // every middle piece on disk as long as the first
            || pieces
                .iter()
                .any(|&(kn, k)| kn != 1 && kn != last && set_members[k].size > 0 && set_members[k].size != first_len)
        {
            continue;
        }
        let path = path_of(&set_members[m].name);
        if file_size_bytes(&path) > 0 {
            continue;
        }
        let made = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(crate::fsops::path(&path))
            .and_then(|f| f.set_len(first_u));
        if made.is_err() {
            continue;
        }
        set_members[m].size = first_len;
        let whole = vec![NzbgetRsByteRange { offset: 0, size: first_len }];
        member_holes[m] = whole.clone();
        target_holes[t] = whole;
        made_files.push((path, t));
        let mut msg = b"Lost volume ".to_vec();
        msg.extend_from_slice(&set_members[m].name);
        msg.extend_from_slice(
            format!(" of a split taken as long as its first ({first_len} bytes), to be borrowed whole").as_bytes(),
        );
        emit_msg(TargetMessageKind::Info, &msg);
    }
    made_files
}

/// Finds whole dead volumes of stored RAR sets, plans where their inner bytes belong (see
/// [`crate::deadvolume::plan`]) and adds a repair set that borrows those bytes into scratch
/// files, one pseudo member per dead volume.
#[allow(clippy::too_many_arguments)]
fn plan_dead_fills(
    dest_dir: &[u8],
    set_members: &mut Vec<SetMember>,
    member_holes: &[Vec<NzbgetRsByteRange>],
    targets: &[CrossPackTargetInput],
    ctx: DeadVolumeContext,
    repair_sets: &mut Vec<RepairSetData>,
    member_targets: &mut Vec<i32>,
    target_holes: &mut Vec<Vec<NzbgetRsByteRange>>,
    emit_msg: &mut dyn FnMut(TargetMessageKind, &[u8]),
) -> Vec<DeadFill> {
    use crate::deadvolume::{Geometry, VolumeState};
    let path_of = |name: &[u8]| {
        crate::artwritercore::article_writer_format_dest_file_path(
            dest_dir,
            std::path::MAIN_SEPARATOR as u8,
            name,
        )
    };
    // Repair jobs for files of which nothing arrived.
    let dead_jobs: Vec<&CrossPackTargetInput> = targets
        .iter()
        .filter(|t| {
            !is_par2_job_or_file(false, &t.filename)
                && (t.all_articles_failed
                    || (t.decoded_file_size <= 0
                        && t.holes.is_empty()
                        && file_size_bytes(&path_of(&t.filename)) <= 0))
        })
        .collect();
    let is_dead_job = |name: &[u8]| dead_jobs.iter().any(|t| t.filename.eq_ignore_ascii_case(name));
    // A volume of a stored set with holes that the regular map cannot reach: while the set is
    // still downloading its packed sizes do not add up to the inner file yet, so only the
    // volumes on disk so far can place the holes. A volume that lost its headers is in the
    // regular map's set but none of its runs: the map skipped it, so its holes count too.
    let unmapped: Vec<bool> = (0..set_members.len())
        .map(|m| {
            member_holes.get(m).is_some_and(|h| !h.is_empty())
                && member_targets.get(m).is_some_and(|&t| t >= 0)
                && !repair_sets.iter().any(|r| {
                    r.map
                        .as_ref()
                        .is_some_and(|map| map.runs().iter().any(|run| run.member_index == m as i32))
                })
        })
        .collect();
    let unmapped_holes = |m: usize| unmapped.get(m).copied().unwrap_or(false);
    let any_unmapped_holes = set_members
        .iter()
        .enumerate()
        .any(|(m, member)| rar_set_number(&member.name).is_some() && unmapped_holes(m));
    if dead_jobs.is_empty() && !any_unmapped_holes {
        return Vec::new();
    }
    let all_arrived = ctx.pending_data_files == Some(0);
    let mut fills = Vec::new();
    let original_members = set_members.clone();
    // partNN sets by name, gaps included (the mapper's grouping drops sets with gaps).
    type PartKey = (Vec<u8>, usize, Vec<u8>);
    let mut buckets: Vec<(PartKey, std::collections::BTreeMap<u32, i32>)> = Vec::new();
    for (m, member) in original_members.iter().enumerate() {
        let Some((prefix, n, width, suffix)) = rar_set_number(&member.name) else {
            continue;
        };
        // A dead file may be on disk all the same (written ahead, holding nothing).
        if file_size_bytes(&path_of(&member.name)) <= 0 || is_dead_job(&member.name) {
            continue;
        }
        // Compare names case-blind: the bucket keeps the first member's spelling.
        let pos = match buckets.iter().position(|(k, _)| {
            k.0.eq_ignore_ascii_case(&prefix) && k.1 == width && k.2.eq_ignore_ascii_case(&suffix)
        }) {
            Some(p) => p,
            None => {
                buckets.push(((prefix, width, suffix), Default::default()));
                buckets.len() - 1
            }
        };
        buckets[pos].1.insert(n, m as i32);
    }
    for ((prefix, width, suffix), numbered) in buckets {
        let set = MemberSet {
            format: MemberFormat::Rar,
            members: numbered.values().copied().collect(),
        };
        if numbered.keys().next() != Some(&1) {
            continue;
        }
        // Dead volumes at the download's front come after the last one on disk.
        let max = dead_jobs
            .iter()
            .filter_map(|t| rar_set_number(&t.filename))
            .filter(|(p, _, w, s)| {
                p.eq_ignore_ascii_case(&prefix) && *w == width && s.eq_ignore_ascii_case(&suffix)
            })
            .map(|(_, n, _, _)| n)
            .chain(numbered.keys().next_back().copied())
            .max()
            .unwrap_or(1);
        // An old-style set (`x.rar`, `x.r00`, ...) is planned here only for volumes on disk
        // that lost their headers: a missing one is left to the whole-file recreation (even
        // when another volume of the set lost its headers: an OPEN ITEM). A bare `x.rar`
        // (obfuscated, or a single volume) is no set: `x.r00` must be there.
        if width == 0 && (max < 2 || (1..=max).any(|n| !numbered.contains_key(&n))) {
            continue;
        }
        // Names are matched case-blind but opened by exact path: use a volume's own name when it
        // is on disk, the dead job's name when one matches, and part 1's spelling otherwise.
        let (prefix, suffix) = rar_set_number(&original_members[numbered[&1] as usize].name)
            .map_or((prefix, suffix), |(p, _, _, s)| (p, s));
        let volume_name = |n: u32| -> Vec<u8> {
            if let Some(&m) = numbered.get(&n) {
                return original_members[m as usize].name.clone();
            }
            let v = rar_part_name(&prefix, n, width, &suffix).unwrap_or_default();
            dead_jobs
                .iter()
                .find(|t| t.filename.eq_ignore_ascii_case(&v))
                .map_or(v, |t| t.filename.clone())
        };
        // Read every volume on disk: its version and the main member's part.
        let mut inner: Option<(Vec<u8>, i64)> = None;
        let mut states = Vec::with_capacity(max as usize);
        let mut members_by_index: Vec<i32> = Vec::with_capacity(max as usize);
        let mut any_dead = false;
        let mut usable = true;
        // Why a volume counts as not there yet, for the log.
        let mut unknown_why: std::collections::BTreeMap<u32, String> = Default::default();
        // Volumes on disk whose first article (their headers) was lost, by set position, with
        // their size: rebuilt like a dead volume, but only their holes are borrowed.
        let mut head_lost: std::collections::BTreeMap<usize, i64> = Default::default();
        for n in 1..=max {
            let name = volume_name(n);
            let Some(&m) = numbered.get(&n) else {
                members_by_index.push(-1);
                let job = dead_jobs.iter().find(|t| t.filename.eq_ignore_ascii_case(&name));
                if job.is_some()
                    || all_arrived
                    || crate::postproc::direct_unpack_has_virtual(&path_of(&name))
                {
                    any_dead = true;
                    states.push(VolumeState::Dead {
                        encoded_size: job.map_or(0, |t| t.encoded_size.max(0)),
                    });
                } else {
                    unknown_why.insert(n, format!("{} is not among the finished files", String::from_utf8_lossy(&name)));
                    states.push(VolumeState::Unknown);
                }
                continue;
            };
            members_by_index.push(m);
            let path = path_of(&name);
            let size = file_size_bytes(&path);
            let file = match std::fs::File::open(crate::fsops::path(&path)) {
                Ok(f) => f,
                Err(e) => {
                    unknown_why.insert(n, format!("{} cannot be opened: {e}", String::from_utf8_lossy(&path)));
                    states.push(VolumeState::Unknown);
                    continue;
                }
            };
            let src = DiskContentSource::new(file, size);
            let mut adapter = ContentSourceRarAdapter(&src);
            let mut vol = crate::rarreader::Volume::default();
            let mut files: Vec<crate::rarreader::RarFile> = Vec::new();
            let ok = crate::rarreader::read_from(&mut vol, &mut adapter, None, &mut files);
            if vol.encrypted {
                usable = false;
                break;
            }
            if !ok && files.is_empty() {
                if n > 1 && unmapped_holes(m as usize) && head_was_lost(member_holes.get(m as usize)) {
                    head_lost.insert(states.len(), size);
                    states.push(VolumeState::Dead { encoded_size: 0 });
                    continue;
                }
                unknown_why.insert(n, format!("{} ({size} bytes) has no readable RAR headers", String::from_utf8_lossy(&name)));
                states.push(VolumeState::Unknown);
                continue;
            }
            if inner.is_none() && n == 1 {
                if let Some(f) = files.iter().max_by_key(|f| f.size) {
                    let name = base_file_name(&f.filename);
                    if !f.stored || f.encrypted_data || !(is_stream_eligible(name) || is_nested_archive_name(name)) {
                        usable = false;
                        break;
                    }
                    inner = Some((base_file_name(&f.filename).to_vec(), f.size));
                }
            }
            let Some((inner_name, inner_size)) = &inner else {
                usable = false;
                break;
            };
            match files
                .iter()
                .find(|f| base_file_name(&f.filename).eq_ignore_ascii_case(inner_name))
            {
                Some(f)
                    if f.stored
                        && !f.encrypted_data
                        && f.size == *inner_size
                        && f.data_offset >= 0
                        && f.data_offset + f.packed_size <= size =>
                {
                    states.push(VolumeState::Readable(Geometry {
                        version: vol.version,
                        size,
                        data_offset: f.data_offset,
                        packed_size: f.packed_size,
                        middle: f.split_before && f.split_after,
                    }));
                }
                // A later volume that holds other files (a sample, an nfo) but no part of the
                // inner file comes after its end: a RAR file never skips a volume. The volumes
                // from here on say nothing about the video, so the plan stops before them.
                None if n > 1 && !files.is_empty() => {
                    members_by_index.pop();
                    break;
                }
                _ => {
                    usable = false;
                    break;
                }
            }
        }
        if !usable
            && dead_jobs.iter().any(|t| {
                t.filename.len() >= prefix.len()
                    && t.filename[..prefix.len()].eq_ignore_ascii_case(&prefix)
            })
        {
            let mut msg = b"Dead volumes in ".to_vec();
            msg.extend_from_slice(&volume_name(1));
            msg.extend_from_slice(
                b" cannot be borrowed: the archive is encrypted, compressed or holds no video",
            );
            emit_msg(TargetMessageKind::Info, &msg);
        }
        let holes_here = numbered.values().any(|&m| unmapped_holes(m as usize));
        let Some((inner_name, inner_size)) = inner.filter(|_| usable && (any_dead || holes_here))
        else {
            continue;
        };
        // A dead last volume is rebuilt only when par2's length shows it ends with the inner
        // file: another member behind it would be dropped.
        let last_length = matches!(states.last(), Some(VolumeState::Dead { .. }))
            .then(|| par2_length_of(dest_dir, &volume_name(max)))
            .flatten();
        let (all_plans, stop) =
            crate::deadvolume::plan_with_last(&states, inner_size, last_length);
        let plans: Vec<crate::deadvolume::Plan> = all_plans
            .iter()
            .copied()
            .filter(|p| !crate::postproc::direct_unpack_has_virtual(&path_of(&volume_name(p.index as u32 + 1))))
            .collect();
        if plans.is_empty() && any_dead {
            let mut msg = b"Dead volumes in ".to_vec();
            msg.extend_from_slice(&volume_name(1));
            msg.extend_from_slice(b" cannot be placed yet: ");
            let why = stop.map_or_else(
                || "they are already rebuilt or none is dead".to_string(),
                |s| s.to_string(),
            );
            msg.extend_from_slice(why.as_bytes());
            // Name what keeps the first missing volume out (the plan stops at the first).
            // Only when the plan stopped at a volume of unknown state; other stops say enough.
            let stopped_on_unknown =
                matches!(stop, Some(crate::deadvolume::StopReason::NotReadable { .. }));
            if let Some(why) = unknown_why.values().next().filter(|_| stopped_on_unknown) {
                msg.extend_from_slice(b" (");
                msg.extend_from_slice(why.as_bytes());
                msg.extend_from_slice(format!("; {} of {max} volumes found)", numbered.len()).as_bytes());
            }
            emit_msg(TargetMessageKind::Info, &msg);
            if !holes_here {
                continue;
            }
        }
        // An archive stored in the volumes is read to its end (a 7-Zip's end header, a ZIP's
        // central directory lie in the last volume): not before every volume is placed.
        if !is_stream_eligible(&inner_name) && states.iter().any(|s| matches!(s, VolumeState::Unknown)) {
            if any_dead {
                let mut msg = b"Dead volumes in ".to_vec();
                msg.extend_from_slice(&volume_name(1));
                msg.extend_from_slice(b" cannot be placed yet: the archive stored in them (");
                msg.extend_from_slice(&inner_name);
                msg.extend_from_slice(b") is read only once every volume is in");
                emit_msg(TargetMessageKind::Info, &msg);
            }
            continue;
        }
        // The map: every volume up to the first one whose place is unknown.
        let mut map = ContentMap::default();
        map.set_inner_name_bytes(&inner_name);
        map.set_inner_size(inner_size);
        let mut offset = 0i64;
        let mut inner_holes = Vec::new();
        let mut readable_runs = Vec::new();
        let mut set_fills = Vec::new();
        for (i, state) in states.iter().enumerate() {
            match state {
                VolumeState::Readable(g) => {
                    let run = NzbgetRsContentRun {
                        inner_offset: offset,
                        member_index: members_by_index[i],
                        member_offset: g.data_offset,
                        size: g.packed_size,
                    };
                    map.runs_mut().push(run);
                    readable_runs.push(run);
                    offset += g.packed_size;
                }
                VolumeState::Dead { .. } => {
                    let Some(p) = all_plans
                        .iter()
                        .copied()
                        .find(|p| p.index == i)
                    else {
                        break;
                    };
                    let name = volume_name(i as u32 + 1);
                    // OPEN ITEM (zipfast): RAR volume framing knowledge kept in RustyGet (with
                    // deadvolume.rs; ~/rustyget-requests/library-migration.md Z-m/Z-p).
                    // The headers and tail are copied from the sibling: one that lost articles
                    // there cannot give them (a primary that died part way through a volume lost
                    // that volume's end block). Another sibling laid out alike (the same size,
                    // header length and part, so the same RAR5 volume-number length too) gives
                    // the same frame; the nearest whole one is taken.
                    let framing_whole = |j: usize| {
                        let (Some(&m), VolumeState::Readable(g)) = (members_by_index.get(j), &states[j])
                        else {
                            return false;
                        };
                        let data = g.data_offset..g.data_offset + g.packed_size;
                        !member_holes.get(m as usize).is_some_and(|holes| {
                            holes.iter().any(|h| {
                                h.size > 0 && (h.offset < data.start || h.offset + h.size > data.end)
                            })
                        })
                    };
                    let template_index = match &states[p.template] {
                        VolumeState::Readable(t) if !framing_whole(p.template) => {
                            let alike = |j: usize| {
                                j != p.template
                                    && matches!(&states[j], VolumeState::Readable(g2)
                                        if g2.middle
                                            && g2.version == t.version
                                            && g2.size == t.size
                                            && g2.data_offset == t.data_offset
                                            && g2.packed_size == t.packed_size)
                                    && framing_whole(j)
                            };
                            (0..states.len())
                                .filter(|&j| alike(j))
                                .min_by_key(|&j| j.abs_diff(p.template))
                                .unwrap_or(p.template)
                        }
                        _ => p.template,
                    };
                    if plans.iter().any(|q| q.index == i) {
                        let scratch = crate::deadvolume::scratch_name(&name);
                        let scratch_path = path_of(&scratch);
                        // Handed to direct unpack with holes by an earlier pass: direct unpack
                        // reads its scratch file, so it is resumed, never truncated, and only
                        // its holes are borrowed.
                        // Or borrowed whole already, kept after direct unpack ended
                        // without it: nothing is borrowed again.
                        let resumed = ctx
                            .nzb_id
                            .and_then(|id| crate::postproc::direct_unpack_borrowed(id, &path_of(&name)))
                            .filter(|v| {
                                v.data.as_path() == crate::fsops::path(&scratch_path)
                                    && v.data_len == p.packed_size as u64
                                    && std::fs::metadata(&v.data)
                                        .is_ok_and(|m| m.len() == p.packed_size as u64)
                            });
                        let left: Vec<NzbgetRsByteRange> = match &resumed {
                            Some(v) => {
                                let at = v.head.len() as u64;
                                v.holes
                                    .iter()
                                    .filter(|&&(o, _)| o >= at)
                                    .map(|&(o, l)| NzbgetRsByteRange {
                                        offset: (o - at) as i64,
                                        size: l as i64,
                                    })
                                    .collect()
                            }
                            None => {
                                let created = std::fs::File::create(crate::fsops::path(&scratch_path))
                                    .and_then(|f| f.set_len(p.packed_size as u64));
                                if created.is_err() {
                                    break;
                                }
                                let whole = vec![NzbgetRsByteRange {
                                    offset: 0,
                                    size: p.packed_size,
                                }];
                                match (head_lost.get(&i), &states[template_index]) {
                                    (Some(&size), VolumeState::Readable(t)) => seed_head_lost(
                                        &path_of(&name),
                                        size,
                                        t.size,
                                        &scratch_path,
                                        &p,
                                        member_holes.get(members_by_index[i] as usize),
                                    )
                                    .inspect(|left| {
                                        let mut msg = b"Volume ".to_vec();
                                        msg.extend_from_slice(&name);
                                        msg.extend_from_slice(
                                            format!(
                                                " lost its headers: rebuilding them from volume {} \
                                                 and borrowing its {:.1} MB of holes from duplicates",
                                                template_index + 1,
                                                stream_repair_bytes_to_mb(total_size(left))
                                            )
                                            .as_bytes(),
                                        );
                                        emit_msg(TargetMessageKind::Info, &msg);
                                    })
                                    .unwrap_or(whole),
                                    _ => whole,
                                }
                            }
                        };
                        if resumed.is_some() {
                            let mut msg = b"Resuming the borrow of dead volume ".to_vec();
                            msg.extend_from_slice(&name);
                            msg.extend_from_slice(
                                format!(
                                    ": {:.1} of {:.1} MB still to borrow",
                                    stream_repair_bytes_to_mb(left.iter().map(|h| h.size).sum()),
                                    stream_repair_bytes_to_mb(p.packed_size)
                                )
                                .as_bytes(),
                            );
                            emit_msg(TargetMessageKind::Info, &msg);
                        }
                        set_members.push(SetMember::new(&scratch, p.packed_size));
                        let member = set_members.len() as i32 - 1;
                        let target = target_holes.len();
                        member_targets.push(target as i32);
                        map.runs_mut().push(NzbgetRsContentRun {
                            inner_offset: offset,
                            member_index: member,
                            member_offset: 0,
                            size: p.packed_size,
                        });
                        inner_holes.extend(left.iter().map(|h| NzbgetRsByteRange {
                            offset: offset + h.offset,
                            size: h.size,
                        }));
                        let offered = resumed.is_some().then(|| left.iter().map(|h| h.size).sum());
                        target_holes.push(left);
                        let template = match states[template_index] {
                            VolumeState::Readable(g) => g,
                            _ => break,
                        };
                        set_fills.push(DeadFill {
                            member,
                            target,
                            volume_path: path_of(&name),
                            template_member: members_by_index[template_index],
                            template_index,
                            index: i,
                            version: template.version,
                            packed: p.packed_size,
                            last: p.last,
                            parts_before: if p.last {
                                (0..i)
                                    .map(|j| match &states[j] {
                                        VolumeState::Readable(g) => Some(WholePart::Volume {
                                            path: path_of(&volume_name(j as u32 + 1)),
                                            head_len: g.data_offset,
                                            packed: g.packed_size,
                                        }),
                                        _ => set_fills
                                            .iter()
                                            .find(|f: &&DeadFill| f.index == j)
                                            .map(|f| WholePart::Scratch {
                                                member: f.member,
                                                packed: f.packed,
                                            })
                                            .or_else(|| {
                                                let path = path_of(&volume_name(j as u32 + 1));
                                                crate::postproc::direct_unpack_has_virtual(&path)
                                                    .then_some(WholePart::Virtual { path })
                                            }),
                                    })
                                    .collect::<Option<Vec<_>>>()
                                    .unwrap_or_default()
                            } else {
                                Vec::new()
                            },
                            template_data_offset: template.data_offset,
                            template_packed: template.packed_size,
                            inner_name: inner_name.clone(),
                            done: false,
                            offered,
                            offer_failed: false,
                            // Restored exactly only in RAR5 (see `write_back_volume`).
                            on_disk_target: (template.version == 5
                                && !p.last
                                && head_lost.contains_key(&i))
                                .then(|| member_targets.get(members_by_index[i] as usize).copied())
                                .flatten()
                                .filter(|&t| t >= 0)
                                .map(|t| t as usize),
                        });
                    }
                    // A dead volume handed over earlier keeps its place in the map.
                    offset += p.packed_size;
                }
                VolumeState::Unknown => break,
            }
        }
        if set_fills.is_empty() && !holes_here {
            continue;
        }
        let existing = repair_sets.iter().position(|r| {
            r.set.format == MemberFormat::Rar && r.set.members.contains(&set.members[0])
        });
        let regular_map = existing.is_some_and(|e| repair_sets[e].map.is_some());
        {
            // The regular map could not be built: the readable volumes' holes are repaired
            // through this one. With one, only the holes of volumes it skipped are.
            let mut hole_members = Vec::new();
            let mut hole_ranges = Vec::new();
            for &m in set.members.iter().filter(|&&m| !regular_map || unmapped_holes(m as usize)) {
                for &h in member_holes.get(m as usize).map_or(&[][..], |v| v.as_slice()) {
                    hole_members.push(m);
                    hole_ranges.push(h);
                }
            }
            inner_holes.extend(content_mapper_collect_inner_holes(
                &readable_runs,
                &hole_members,
                &hole_ranges,
            ));
        }
        let inner_holes = content_mapper_coalesce_ranges(&inner_holes);
        if set_fills.is_empty() && inner_holes.is_empty() {
            continue;
        }
        // The RAR set stores an archive around the video (soak c11: a 7-Zip inside RAR5
        // volumes): the dead volumes hold bytes of that archive, which are the video's bytes
        // where the archive stores them. The map goes on through it to the video
        // (`ContentMapper::compose_nested_over_gaps`), so a twin's or alt's video lends them.
        let (mut map, inner_holes) = if is_stream_eligible(&inner_name) {
            (map, inner_holes)
        } else {
            let mut holes: Vec<Vec<NzbgetRsByteRange>> = member_holes.to_vec();
            holes.resize(set_members.len(), Vec::new());
            for d in &set_fills {
                holes[d.member as usize] = target_holes[d.target].clone();
            }
            // Every byte a dead volume still needs must be the video's: the archive's own bytes
            // (its headers, another file it stores) are in no copy's video.
            let nested = nested_dead_fill_map(dest_dir, set_members, &holes, &map, &inner_name, inner_size)
                .and_then(|composed| {
                    for d in &set_fills {
                        let mut left = target_holes[d.target].clone();
                        for r in composed.runs().iter().filter(|r| r.member_index == d.member) {
                            left = subtract_covered(
                                &left,
                                NzbgetRsByteRange { offset: r.member_offset, size: r.size },
                            );
                        }
                        if !left.is_empty() {
                            return Err(MapError::Layer(
                                "a dead volume holds bytes of the archive that are not the video's",
                            ));
                        }
                    }
                    Ok(composed)
                });
            match nested {
                Ok(composed) => {
                    let mut hole_members = Vec::new();
                    let mut hole_ranges = Vec::new();
                    let dead: Vec<i32> = set_fills.iter().map(|d| d.member).collect();
                    for (m, hs) in holes.iter().enumerate() {
                        let m = m as i32;
                        if !dead.contains(&m)
                            && !(set.members.contains(&m) && (!regular_map || unmapped_holes(m as usize)))
                        {
                            continue;
                        }
                        for &h in hs {
                            hole_members.push(m);
                            hole_ranges.push(h);
                        }
                    }
                    let holes = content_mapper_coalesce_ranges(&content_mapper_collect_inner_holes(
                        composed.runs(),
                        &hole_members,
                        &hole_ranges,
                    ));
                    (composed, holes)
                }
                Err(why) => {
                    let mut msg = b"Dead volumes in ".to_vec();
                    msg.extend_from_slice(&volume_name(1));
                    msg.extend_from_slice(b" cannot be borrowed: the archive stored in them (");
                    msg.extend_from_slice(&inner_name);
                    msg.extend_from_slice(b") does not map to a video: ");
                    msg.extend_from_slice(why.to_string().as_bytes());
                    emit_msg(TargetMessageKind::Info, &msg);
                    for d in &set_fills {
                        if d.offered.is_none() {
                            let _ = std::fs::remove_file(crate::fsops::path(&path_of(&set_members[d.member as usize].name)));
                        }
                    }
                    continue;
                }
            }
        };
        // What the dead volumes still need (all of each, unless resumed) is not a hole here.
        let dead_left: i64 = set_fills
            .iter()
            .map(|d| total_size(&target_holes[d.target]))
            .sum();
        let holed: i64 = total_size(&inner_holes) - dead_left;
        let in_map = map.runs_mut().len();
        let data = RepairSetData {
            set: set.clone(),
            map: Some(map),
            original_inner_holes: inner_holes.clone(),
            inner_holes,
            skip_reason: DEAD_VOLUME_SET.to_string(),
            want: None,
        };
        match existing {
            Some(e) if repair_sets[e].map.is_none() => repair_sets[e] = data,
            _ => repair_sets.push(data),
        }
        if holes_here && holed > 0 {
            let mut msg = b"Cross-packing repair of ".to_vec();
            msg.extend_from_slice(&volume_name(1));
            msg.extend_from_slice(
                format!(
                    ": {:.1} MB missing of inner file ",
                    stream_repair_bytes_to_mb(holed.max(0))
                )
                .as_bytes(),
            );
            msg.extend_from_slice(&inner_name);
            msg.extend_from_slice(
                format!(", placed from volumes 1 to {in_map}").as_bytes(),
            );
            emit_msg(TargetMessageKind::Info, &msg);
        }
        if set_fills.is_empty() {
            continue;
        }
        let borrowed: i64 = set_fills
            .iter()
            .map(|d| total_size(&target_holes[d.target]))
            .sum();
        let mut msg = b"Dead volumes in ".to_vec();
        msg.extend_from_slice(&volume_name(1));
        msg.extend_from_slice(
            format!(
                ": borrowing {} volume(s), {:.1} MB of ",
                set_fills.len(),
                stream_repair_bytes_to_mb(borrowed)
            )
            .as_bytes(),
        );
        msg.extend_from_slice(&inner_name);
        msg.extend_from_slice(b" from duplicates");
        emit_msg(TargetMessageKind::Info, &msg);
        fills.extend(set_fills);
    }
    fills
}

/// Whether `name` is an archive another archive may store around the video (a 7-Zip, ZIP or
/// RAR file).
fn is_nested_archive_name(name: &[u8]) -> bool {
    ContentMapper::group_sets(&[SetMember::new(name, 1)])
        .first()
        .is_some_and(|s| matches!(s.format, MemberFormat::SevenZip | MemberFormat::Zip | MemberFormat::Rar))
}

/// The map of a dead-volume repair set whose RAR stores the archive `inner_name` around the
/// video: `outer` maps that archive onto the members (the dead volumes' scratch files among
/// them), the archive is read through it (its headers must lie in bytes that arrived: holes
/// are not read), and the two maps compose into one from the video to the members.
fn nested_dead_fill_map(
    dest_dir: &[u8],
    members: &[SetMember],
    holes: &[Vec<NzbgetRsByteRange>],
    outer: &ContentMap,
    inner_name: &[u8],
    inner_size: i64,
) -> Result<ContentMap, MapError> {
    let disk = DiskSourceSet::with_callbacks(dest_dir, members, None, None);
    let holed = HoledSourceSet::new(&disk, holes);
    let nested_members = [SetMember::new(inner_name, inner_size)];
    let Some(nested_set) = ContentMapper::group_sets(&nested_members).into_iter().next() else {
        return Err(MapError::NotMedia);
    };
    let layer = NestedLayerSources { volumes: vec![NestedLayerSource { outer, sources: &holed }] };
    let inner =
        ContentMapper::build_map_at_depth_wanting(&nested_members, &nested_set, &layer, None, false, 1, None)?;
    let composed = ContentMapper::compose_nested_over_gaps(outer, &inner)?;
    if composed.encrypted() || composed.inside_encrypted() || !composed.plain_layers.is_empty() {
        return Err(MapError::EncryptedData);
    }
    Ok(composed)
}

/// Whether a volume's holes start at its first byte: the article holding its headers was lost.
fn head_was_lost(holes: Option<&Vec<NzbgetRsByteRange>>) -> bool {
    holes.is_some_and(|h| h.iter().any(|r| r.offset == 0 && r.size > 0))
}

/// Seeds the scratch file of a volume that lost its headers with the member bytes that did
/// arrive (`plan`'s data range of the volume on disk at `volume_path`) and returns what is
/// still to borrow, in scratch file offsets: the volume's holes inside that range. `None` when
/// the volume is not the size its sibling's layout gives (its data may sit elsewhere), or
/// cannot be read; the whole volume is borrowed then.
fn seed_head_lost(
    volume_path: &[u8],
    volume_size: i64,
    template_size: i64,
    scratch_path: &[u8],
    plan: &crate::deadvolume::Plan,
    holes: Option<&Vec<NzbgetRsByteRange>>,
) -> Option<Vec<NzbgetRsByteRange>> {
    use std::io::{Read, Seek, SeekFrom, Write};
    if volume_size != template_size || plan.data_offset + plan.packed_size > volume_size {
        return None;
    }
    let mut src = std::fs::File::open(crate::fsops::path(volume_path)).ok()?;
    let mut dst = std::fs::OpenOptions::new()
        .write(true)
        .open(crate::fsops::path(scratch_path))
        .ok()?;
    src.seek(SeekFrom::Start(plan.data_offset as u64)).ok()?;
    let copied = std::io::copy(&mut (&mut src).take(plan.packed_size as u64), &mut dst).ok()?;
    if copied != plan.packed_size as u64 {
        return None;
    }
    dst.flush().ok()?;
    let (start, end) = (plan.data_offset, plan.data_offset + plan.packed_size);
    let left: Vec<NzbgetRsByteRange> = holes
        .map_or(&[][..], |h| h.as_slice())
        .iter()
        .filter_map(|h| {
            let (a, b) = (h.offset.max(start), (h.offset + h.size).min(end));
            (b > a).then(|| NzbgetRsByteRange { offset: a - start, size: b - a })
        })
        .collect();
    Some(content_mapper_coalesce_ranges(&left))
}

/// What a raw-LZMA2 probe of a duplicate's 7z found that rules it out for good.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lzma2Refusal {
    /// The 7z header gives its inner file another size than the download's.
    OtherSize,
    /// No raw chunk to borrow.
    Compressed,
}

/// The payload maps of duplicates' sets ([`ContentMapper::build_map_with_tls`]), by (the
/// duplicate's NZBID, set key), and the raw-LZMA2 refusals: a duplicate's posted bytes never
/// change, so a later pass reads none of its headers again, for the same download or for the
/// copy a fleet fails over to (soak r0002: three primaries, each mapping the same donors).
#[derive(Default)]
struct DonorMapMemo {
    maps: std::collections::HashMap<(i32, Vec<u8>), Result<ContentMap, MapError>>,
    /// With the inner size of the download it was probed for: [`Lzma2Refusal::OtherSize`]
    /// holds only for that size (another download, or another set of it, may match).
    lzma2: std::collections::HashMap<(i32, Vec<u8>), (Lzma2Refusal, i64)>,
    /// Sets an article of which came back failed (see [`DonorSetSources::lost_article`]).
    lost: std::collections::HashSet<(i32, Vec<u8>)>,
}

/// More than this many sets kept (every download together) and the memo starts over.
const DONOR_MAP_MEMO_MAX: usize = 4096;

fn donor_map_memo() -> std::sync::MutexGuard<'static, DonorMapMemo> {
    static MEMO: std::sync::OnceLock<std::sync::Mutex<DonorMapMemo>> = std::sync::OnceLock::new();
    MEMO.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// The key of a duplicate's set: its queued nzb file, its set's volumes (names and sizes, in
/// order), and a digest of the password it was mapped with.
fn donor_map_key(
    donor_queued_filename: &[u8],
    donor_members: &[SetMember],
    set: &MemberSet,
    password: &[u8],
) -> Vec<u8> {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    password.hash(&mut h);
    for &m in &set.members {
        if let Some(member) = donor_members.get(m as usize) {
            member.name.hash(&mut h);
            member.size.hash(&mut h);
        }
    }
    let mut key = donor_queued_filename.to_vec();
    key.push(b'|');
    key.extend_from_slice(&(set.format as i32).to_le_bytes());
    key.extend_from_slice(&h.finish().to_le_bytes());
    key
}

fn remembered_donor_map(key: &(i32, Vec<u8>)) -> Option<Result<ContentMap, MapError>> {
    donor_map_memo().maps.get(key).cloned()
}

/// Keeps what mapping a duplicate's set gave, unless it may change on another try: a stop, or
/// a read that failed (an article not fetched now may come later, a budget ran out).
fn remember_donor_map(key: &(i32, Vec<u8>), map: Option<&ContentMap>, skip: Option<&MapError>) {
    let entry = match (map, skip) {
        (Some(map), _) => Ok(map.clone()),
        (None, Some(reason)) => match reason {
            MapError::Aborted | MapError::MemberUnreadable(_) => return,
            MapError::Layer(why) if why.contains("unreadable") => return,
            other => Err(other.clone()),
        },
        (None, None) => return,
    };
    let mut memo = donor_map_memo();
    if memo.maps.len() >= DONOR_MAP_MEMO_MAX {
        memo.maps.clear();
    }
    memo.maps.insert(key.clone(), entry);
}

fn remembered_lzma2_refusal(key: &(i32, Vec<u8>), target_inner_size: i64) -> Option<Lzma2Refusal> {
    match donor_map_memo().lzma2.get(key).copied() {
        Some((Lzma2Refusal::OtherSize, size)) if size != target_inner_size => None,
        other => other.map(|(refusal, _)| refusal),
    }
}

fn remember_lzma2_refusal(key: &(i32, Vec<u8>), refusal: Lzma2Refusal, target_inner_size: i64) {
    let mut memo = donor_map_memo();
    if memo.lzma2.len() >= DONOR_MAP_MEMO_MAX {
        memo.lzma2.clear();
    }
    memo.lzma2.insert(key.clone(), (refusal, target_inner_size));
}

fn remembered_lost_article(key: &(i32, Vec<u8>)) -> bool {
    donor_map_memo().lost.contains(key)
}

fn remember_lost_article(key: &(i32, Vec<u8>)) {
    let mut memo = donor_map_memo();
    if memo.lost.len() >= DONOR_MAP_MEMO_MAX {
        memo.lost.clear();
    }
    memo.lost.insert(key.clone());
}

/// Forgets the maps kept of duplicate `nzb_id`: it left the queue, or came back to it to
/// start over.
pub fn forget_donor_maps(nzb_id: i32) {
    let mut memo = donor_map_memo();
    memo.lost.retain(|(id, _)| *id != nzb_id);
    memo.maps.retain(|(id, _), _| *id != nzb_id);
    memo.lzma2.retain(|(id, _), _| *id != nzb_id);
}

/// Whether a split (or bare) set of `members` (first first) has more volumes among `queued`,
/// the data files still to download: grouped with them, its set grows. The set's own volumes
/// go in too, so a split whose middle pieces are done still numbers on into the queued ones
/// (soak r0005: .001 to .003 done, .004 on queued, and .001 grouped with .004 alone did not).
fn split_set_waits_for(members: &[&[u8]], queued: &[Vec<u8>]) -> bool {
    let Some(first) = members.first().map(|m| base_file_name(m)) else {
        return false;
    };
    let own: Vec<&[u8]> = members.iter().map(|m| base_file_name(m)).collect();
    let mut names: Vec<&[u8]> = own.clone();
    names.extend(queued.iter().map(|q| base_file_name(q)).filter(|q| !own.contains(q)));
    let Some(first_idx) = names.iter().position(|n| *n == first) else {
        return false;
    };
    content_mapper_group_sets(&names)
        .iter()
        .any(|(_, idxs)| idxs.contains(&(first_idx as i32)) && idxs.iter().any(|&i| i as usize >= own.len()))
}

/// Pure-Rust cross-packing (M2/M3) and decompression-assisted (M4) stream repair session
/// (`StreamRepairController::ExecCrossPackRepair` and `ExecDecompressRepair` in `StreamRepair.h`).
pub struct CrossPackRepairSession {
    dest_dir: Vec<u8>,
    set_members: Vec<SetMember>,
    member_targets: Vec<i32>,
    target_holes: Vec<Vec<NzbgetRsByteRange>>,
    repair_sets: Vec<RepairSetData>,
    target_files: DiskTargetFileSet,
    decompress_tried: std::collections::BTreeSet<(usize, Vec<u8>)>,
    tls_enabled: bool,
    /// Dead volumes whose inner bytes are borrowed into scratch files (see `deadvolume`).
    dead_fills: Vec<DeadFill>,
    dead_nzb_id: i32,
    /// See [`DeadVolumeContext::materialize`].
    materialize_dead: bool,
    /// What the donor of the last [`Self::process_donor`] call showed of the video: `Some(true)`
    /// when its content identity was confirmed, `Some(false)` when a check that compared in
    /// full did not match or its media payload has another size, `None` otherwise.
    donor_identity: Option<bool>,
    /// Set by the caller before [`Self::process_donor`]: an earlier run of this download
    /// compared the donor's video against bytes the download holds and found it the same (see
    /// [`Self::set_donor_known_same`]).
    donor_known_same: bool,
    /// See [`Self::set_donor_restartable`].
    donor_restartable: bool,
    /// The payload size the earlier confirmation was made for.
    donor_known_size: Option<i64>,
    /// A check of the video of the donor of the last [`Self::process_donor`] call differed.
    donor_differed: bool,
    /// A check of the media set of the donor of the last [`Self::process_donor`] call matched.
    video_confirmed: bool,
    /// Whether the donor of the last [`Self::process_donor`] call holds its media payload
    /// compressed, which only decompression can lend from (see [`Self::donor_compressed`]).
    donor_compressed: bool,
    /// The target is direct unpack's output completed with another copy's video (flip-continue,
    /// [`Self::set_whole_proof`]): once whole, it must match the CRC32 the donor's member
    /// records for its output.
    whole_proof: bool,
    /// The outcome of that check: `Some(true)` matched, `Some(false)` differed or could not be
    /// made.
    whole_proven: Option<bool>,
    /// The download a splice target belongs to (0: none): it owns the restarts of this run
    /// as the dead-volume download otherwise does.
    splice_nzb_id: i32,
    /// Set by `exec_lzma2_raw_repair` when the 7z it probed has no raw chunks at all.
    lzma2_compressed_throughout: bool,
    /// The last raw-LZMA2 attempt read a 7z header whose inner file has another size than the
    /// target's: the 7z holds another video.
    lzma2_other_size: bool,
    /// The repair set holding this release's media payload during the current
    /// [`Self::process_donor`] call: only checks against it tell the donor's video apart.
    media_repair_set: Option<usize>,
    /// Repair sets whose payload size is not known yet (see [`Self::set_queued_members`]): no
    /// duplicate is mapped for them in this pass.
    unsettled: Vec<bool>,
    /// The duplicate of the next [`Self::process_donor`] call, whose maps are remembered (see
    /// [`Self::set_map_memo_donor`]); none: maps are not kept.
    memo_nzb_id: Option<i32>,
    /// Every member's holes as the session began, for members that are no repair target too
    /// (`borrow_lost_seven_zip_ends` reads the download's own bytes around them).
    start_member_holes: Vec<Vec<NzbgetRsByteRange>>,
    /// Files made for lost split volumes ([`presize_dead_split_pieces`]), with their repair
    /// targets, while only a 7-Zip set waiting for its lost end header kept the session:
    /// removed again when that set ends up borrowing nothing
    /// ([`Self::drop_unborrowable_placeholders`]).
    presized: Vec<(Vec<u8>, usize)>,
    /// The repair targets whose placeholders were removed: the job restores them as they were.
    dropped_placeholders: Vec<usize>,
}

/// What live stream repair knows about the download beyond its repair jobs.
#[derive(Clone, Copy, Debug, Default)]
pub struct DeadVolumeContext {
    /// Data files (par2 left out) still queued for download. A volume of a set that is not on
    /// disk counts as dead only when this is zero, unless its own repair job names it.
    pub pending_data_files: Option<usize>,
    /// The download whose direct unpack receives the rebuilt volumes; none are planned
    /// without it.
    pub nzb_id: Option<i32>,
    /// No direct unpack reads the rebuilt volumes any more (post-processing after it ended
    /// without extracting them): each finished one is written as a real volume, so par
    /// verification and the ordinary unpack find it, and its borrowed bytes are not lost.
    pub materialize: bool,
}

impl Drop for CrossPackRepairSession {
    /// Borrowed bytes of dead volumes that were never handed to direct unpack go away with the
    /// session, so a partial scratch file never reaches the completed folder. Handed-over ones
    /// belong to direct unpack, which removes them when it forgets its holds.
    fn drop(&mut self) {
        if !self.dead_fills.is_empty() {
            // Volumes handed over (finished or with holes) keep the borrow visible through
            // direct unpack's state.
            crate::postproc::note_dead_volume_borrow(self.dead_nzb_id, false);
        }
        // A volume handed over with holes is read by direct unpack already: its scratch file
        // stays (the next pass resumes it), and direct unpack removes it with its holds.
        for d in self.dead_fills.iter().filter(|d| !d.done && d.offered.is_none()) {
            let path = self.dead_fill_data_path(d);
            if crate::deadvolume::is_scratch(crate::fsops::path(&path)) {
                let _ = std::fs::remove_file(crate::fsops::path(&path));
            }
        }
    }
}

/// One dead volume being borrowed into a scratch file.
/// One part of the inner file in front of a rebuilt last volume.
#[derive(Clone, Debug)]
enum WholePart {
    /// A volume on disk: its part checksum is in its file header (`head_len` bytes long).
    Volume { path: Vec<u8>, head_len: i64, packed: i64 },
    /// A dead volume rebuilt from borrowed bytes in this scratch member.
    Scratch { member: i32, packed: i64 },
    /// A dead volume an earlier pass rebuilt and handed to direct unpack already.
    Virtual { path: Vec<u8> },
}

#[derive(Clone, Debug)]
struct DeadFill {
    /// Pseudo member (the scratch file) in `set_members`, and its entry in `target_holes`.
    member: i32,
    target: usize,
    /// Full path of the volume the extraction will ask for.
    volume_path: Vec<u8>,
    /// Sibling member whose headers are rebuilt around the data.
    template_member: i32,
    template_index: usize,
    index: usize,
    version: i32,
    packed: i64,
    /// The set's last volume (see [`crate::deadvolume::Plan::last`]).
    last: bool,
    /// For the last volume: every part in front of its own, in order, so the whole file's
    /// CRC32 its header stores can be put together (see `whole_file_crc`). Empty otherwise,
    /// or when a part in front cannot be accounted for (the volume is then not rebuilt).
    parts_before: Vec<WholePart>,
    template_data_offset: i64,
    template_packed: i64,
    inner_name: Vec<u8>,
    done: bool,
    /// Bytes still to borrow when the volume was last handed to direct unpack with holes
    /// (see `offer_dead_fills`); `None` until it is. Once set, direct unpack reads the scratch
    /// file, so it is never removed here.
    offered: Option<i64>,
    /// Handing it over before its borrow finishes failed: not tried again.
    offer_failed: bool,
    /// For a volume on disk that lost its headers, its own repair target: once rebuilt, the
    /// volume is written back over the file on disk, so par verification and the repair's
    /// report find it whole.
    on_disk_target: Option<usize>,
}

impl CrossPackRepairSession {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        dest_dir: &[u8],
        member_names: &[&[u8]],
        targets: &[CrossPackTargetInput],
        target_password: Option<&[u8]>,
        tls_enabled: bool,
        aborted_cb: Option<&dyn Fn() -> bool>,
        emit_msg: &mut dyn FnMut(TargetMessageKind, &[u8]),
        rar_volume_cb: Option<
            &dyn Fn(&[u8], &crate::rarreader::Volume, &[crate::rarreader::RarFile]),
        >,
    ) -> Option<Self> {
        Self::new_with_dead(
            dest_dir,
            member_names,
            targets,
            target_password,
            tls_enabled,
            aborted_cb,
            emit_msg,
            rar_volume_cb,
            DeadVolumeContext::default(),
        )
    }

    /// [`Self::new`], also borrowing whole dead volumes of stored RAR sets (see
    /// [`crate::deadvolume`]).
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_dead(
        dest_dir: &[u8],
        member_names: &[&[u8]],
        targets: &[CrossPackTargetInput],
        target_password: Option<&[u8]>,
        tls_enabled: bool,
        aborted_cb: Option<&dyn Fn() -> bool>,
        emit_msg: &mut dyn FnMut(TargetMessageKind, &[u8]),
        rar_volume_cb: Option<
            &dyn Fn(&[u8], &crate::rarreader::Volume, &[crate::rarreader::RarFile]),
        >,
        dead_context: DeadVolumeContext,
    ) -> Option<Self> {
        let mut set_members = Vec::with_capacity(member_names.len());
        let mut member_holes = Vec::with_capacity(member_names.len());
        let mut member_targets = vec![-1i32; member_names.len()];
        let target_holes: Vec<Vec<NzbgetRsByteRange>> =
            targets.iter().map(|t| t.holes.clone()).collect();

        for (i, &member_name) in member_names.iter().enumerate() {
            let path_bytes = crate::artwritercore::article_writer_format_dest_file_path(
                dest_dir,
                std::path::MAIN_SEPARATOR as u8,
                member_name,
            );
            let mut size = file_size_bytes(&path_bytes);
            let mut holes_i = Vec::new();
            for (t, target) in targets.iter().enumerate() {
                if target.filename.eq_ignore_ascii_case(member_name) {
                    holes_i = target.holes.clone();
                    member_targets[i] = if target.patch_eligible { t as i32 } else { -1 };
                    size = size.max(target.decoded_file_size);
                    break;
                }
            }
            set_members.push(SetMember::new(member_name, size));
            member_holes.push(holes_i);
        }
        let mut target_holes = target_holes;
        let presized = presize_dead_split_pieces(
            dest_dir,
            &mut set_members,
            &mut member_holes,
            &member_targets,
            targets,
            &mut target_holes,
            emit_msg,
        );

        let disk_sources =
            DiskSourceSet::with_callbacks(dest_dir, &set_members, aborted_cb, rar_volume_cb);
        let holed_sources = HoledSourceSet::new(&disk_sources, &member_holes);
        let pw = target_password.filter(|p| !p.is_empty());
        let repair_sets = ContentMapper::build_repair_sets_with_tls(
            &set_members,
            &member_holes,
            &holed_sources,
            pw,
            tls_enabled,
        );

        let mut repair_sets = repair_sets;
        // A password set on the download does not stop the borrow: planning reads the archive's
        // own headers and borrows only stored, unencrypted data.
        let dead_fills = if dead_context.nzb_id.is_none() {
            Vec::new()
        } else {
            plan_dead_fills(
                dest_dir,
                &mut set_members,
                &member_holes,
                targets,
                dead_context,
                &mut repair_sets,
                &mut member_targets,
                &mut target_holes,
                emit_msg,
            )
        };
        if let (false, Some(id)) = (dead_fills.is_empty(), dead_context.nzb_id) {
            crate::postproc::note_dead_volume_borrow(id, true);
        }

        let mut any_mapped = false;
        for repair_set in &repair_sets {
            if repair_set.skip_reason == DEAD_VOLUME_SET
                || (repair_set.map.is_none()
                    && dead_fills
                        .iter()
                        .any(|d| repair_set.set.members.contains(&d.template_member)))
            {
                // The dead volumes' set: reported by the planner.
                any_mapped |= repair_set.map.is_some();
                continue;
            }
            let first_member_name = &set_members[repair_set.set.members[0] as usize].name;
            if let Some(map) = &repair_set.map {
                any_mapped = true;
                let mb = stream_repair_bytes_to_mb(total_size(&repair_set.inner_holes));
                let mut msg = b"Cross-packing repair of ".to_vec();
                msg.extend_from_slice(first_member_name);
                msg.extend_from_slice(format!(": {mb:.1} MB missing of inner file ").as_bytes());
                msg.extend_from_slice(map.inner_name_bytes());
                emit_msg(TargetMessageKind::Info, &msg);
            } else {
                let mut msg = b"Cross-packing repair of ".to_vec();
                msg.extend_from_slice(first_member_name);
                msg.extend_from_slice(b" not possible: ");
                msg.extend_from_slice(repair_set.skip_reason.as_bytes());
                msg.extend_from_slice(b"; left to par-repair");
                emit_msg(TargetMessageKind::Info, &msg);
            }
        }
        if !any_mapped && dead_fills.is_empty() && !repair_sets.iter().any(lost_seven_zip_end) {
            // nothing borrows into a lost volume given a file above: it goes again
            for (path, _) in &presized {
                let _ = std::fs::remove_file(crate::fsops::path(path));
            }
            return None;
        }
        // kept only for a 7-Zip set's lost end header: its placeholders go if it borrows none
        let presized = if any_mapped || !dead_fills.is_empty() { Vec::new() } else { presized };

        let mut session = Self {
            dest_dir: dest_dir.to_vec(),
            set_members,
            member_targets,
            target_holes,
            repair_sets,
            target_files: DiskTargetFileSet::new(dest_dir),
            decompress_tried: std::collections::BTreeSet::new(),
            tls_enabled,
            dead_fills,
            dead_nzb_id: dead_context.nzb_id.unwrap_or(0),
            materialize_dead: dead_context.materialize,
            donor_identity: None,
            donor_known_same: false,
            donor_restartable: true,
            donor_known_size: None,
            donor_differed: false,
            video_confirmed: false,
            donor_compressed: false,
            whole_proof: false,
            whole_proven: None,
            splice_nzb_id: 0,
            lzma2_compressed_throughout: false,
            lzma2_other_size: false,
            media_repair_set: None,
            unsettled: Vec::new(),
            memo_nzb_id: None,
            start_member_holes: member_holes.clone(),
            presized,
            dropped_placeholders: Vec::new(),
        };
        // A volume that lost only its headers has nothing left to borrow: rebuilt now. Extraction
        // need not wait while the other dead volumes are borrowed: they are handed over now,
        // with what is not borrowed yet as holes.
        session.finish_dead_fills_with(emit_msg);
        Some(session)
    }

    /// Tells the session which data files of the download are still queued (live: not
    /// downloaded yet). A raw split (or a bare file) whose other volumes are among them has no
    /// payload size yet: it is the sum of its volumes' sizes, so no duplicate's video can match
    /// it until they are in. Such a set is not repaired in this pass, and no duplicate is mapped
    /// for it (soak r0005: a split primary's first live passes mapped all eleven duplicates,
    /// 0.9x the movie, and none could lend, every video being "of another size").
    pub fn set_queued_members(
        &mut self,
        queued: &[Vec<u8>],
        emit_msg: &mut dyn FnMut(TargetMessageKind, &[u8]),
    ) {
        self.unsettled = vec![false; self.repair_sets.len()];
        if queued.is_empty() {
            return;
        }
        for i in 0..self.repair_sets.len() {
            let rs = &self.repair_sets[i];
            if rs.map.is_none()
                || rs.inner_holes.is_empty()
                || !matches!(rs.set.format, MemberFormat::Split | MemberFormat::Bare)
            {
                continue;
            }
            let names: Vec<&[u8]> = rs
                .set
                .members
                .iter()
                .filter_map(|&m| self.set_members.get(m as usize).map(|m| m.name.as_slice()))
                .collect();
            let Some(first_name) = names.first().map(|n| n.to_vec()) else {
                continue;
            };
            if !split_set_waits_for(&names, queued) {
                continue;
            }
            self.unsettled[i] = true;
            let mut msg = b"Cross-packing repair of ".to_vec();
            msg.extend_from_slice(&first_name);
            msg.extend_from_slice(
                b" waits for the volumes still downloading: the video's size is their sum",
            );
            emit_msg(TargetMessageKind::Info, &msg);
        }
    }

    /// Names the duplicate (its NZBID) of the next [`Self::process_donor`] call: its payload
    /// maps are kept, and the ones an earlier pass built for it are reused (see
    /// [`remembered_donor_map`]), whichever download they lend to.
    pub fn set_map_memo_donor(&mut self, donor_id: i32) {
        self.memo_nzb_id = (donor_id > 0).then_some(donor_id);
    }

    fn is_unsettled(&self, repair_set_idx: usize) -> bool {
        self.unsettled.get(repair_set_idx).copied().unwrap_or(false)
    }

    pub fn has_inner_holes(&self) -> bool {
        self.has_lost_seven_zip_end()
            || self
                .repair_sets
                .iter()
                .any(|rs| rs.map.is_some() && !rs.inner_holes.is_empty())
    }

    /// A 7-Zip set that waits for its lost end header (see `borrow_lost_seven_zip_ends`).
    fn has_lost_seven_zip_end(&self) -> bool {
        self.repair_sets.iter().any(lost_seven_zip_end)
    }

    pub fn target_holes(&self) -> &[Vec<NzbgetRsByteRange>] {
        &self.target_holes
    }

    /// Whether a donor could fill anything now: a hole whose every piece lies in a member this
    /// run may patch (the ones [`RepairSetData::patch_from_donor_set`] keeps), a dead volume waiting
    /// for its bytes, or a video dying at its frontier (a restart's case). When nothing is, no
    /// donor is mapped: a map reads the first and last article of every volume of the donor
    /// (soak r0005: every donor mapped in each of three passes whose only hole lay in a file
    /// already tried live, 110 MB for nothing).
    pub fn has_patchable_holes(&self) -> bool {
        if self.has_pending_dead_fills()
            || self.has_lost_seven_zip_end()
            || (self.dead_nzb_id > 0 && crate::frontiercut::is_cut(self.dead_nzb_id))
        {
            return true;
        }
        (0..self.repair_sets.len()).any(|i| {
            let set = &self.repair_sets[i];
            let Some(map) = &set.map else {
                return false;
            };
            if self.is_unsettled(i) {
                return false;
            }
            self.dying_at_frontier(i)
                || set.inner_holes.iter().any(|hole| {
                    map.map_from_inner(*hole).iter().all(|piece| {
                        self.member_targets
                            .get(piece.member_index as usize)
                            .copied()
                            .unwrap_or(-1)
                            >= 0
                    })
                })
        })
    }

    /// See `donor_identity`: what the donor of the last [`Self::process_donor`] call showed.
    pub fn donor_identity(&self) -> Option<bool> {
        self.donor_identity
    }

    /// Whether the next [`Self::process_donor`] call may restart the donor's compressed video
    /// near the frontier (`restartlend`): not for a copy TwinCheck labelled another video
    /// (`DupeKind=other`), nor in a splice for a copy known to miss articles. On by default.
    pub fn set_donor_restartable(&mut self, restartable: bool) {
        self.donor_restartable = restartable;
    }

    /// Tells the next [`Self::process_donor`] call that an earlier run of this download already
    /// confirmed the donor's video as the same, by comparing its bytes with bytes the download
    /// holds (`postproc::dead_volume_donor_confirmed`). A probe that then cannot run in full
    /// (`DonorCheck::Inconclusive`) still lets it lend: when a primary dies for good, every hole
    /// after the first runs to the end of the video with nothing of its own left around it to
    /// compare (failover-continue: the dead tail is borrowed to the end instead of the release
    /// being downloaded and extracted again from its first byte). A probe that compares in full
    /// and differs still refuses the donor.
    pub fn set_donor_known_same(&mut self, known: Option<i64>) {
        self.donor_known_same = known.is_some();
        self.donor_known_size = known;
    }

    /// The payload size of the video set a match of the last [`Self::process_donor`] call was
    /// for (see [`Self::video_confirmed`]). None for an encrypted download: its check compares
    /// ciphertext and never says "differs", so [`Self::donor_accepted`] never reuses a match
    /// there and none is recorded.
    pub fn video_confirmed_size(&self) -> Option<i64> {
        self.video_confirmed
            .then(|| self.video_set())
            .flatten()
            .and_then(|i| self.repair_sets.get(i)?.map.as_ref())
            .filter(|m| !m.encrypted())
            .map(ContentMap::inner_size)
    }

    /// Whether a probe verdict lets the donor lend set `repair_set_idx` (see
    /// [`Self::set_donor_known_same`]). An earlier confirmation is about the video only: it
    /// never stands in for a check of a sample, an extra or another file of the release.
    fn donor_accepted(&self, repair_set_idx: usize, check: DonorCheck) -> bool {
        check == DonorCheck::Same
            || (check == DonorCheck::Inconclusive
                && self.donor_known_same
                && !self.donor_differed
                && self.is_video_set(repair_set_idx)
                && self.repair_sets.get(repair_set_idx).and_then(|r| r.map.as_ref()).is_some_and(|m| {
                    // An encrypted download's check never says "differs" (it compares
                    // ciphertext it cannot tell apart), so nothing stands in for it there; and a
                    // confirmation is for the payload it was made for, by size.
                    !m.encrypted() && self.donor_known_size == Some(m.inner_size())
                }))
    }

    /// Whether set `repair_set_idx` is the release's video as this run found it (the media
    /// set): a confirmation is recorded for, and stands in for a check of, that set only.
    fn is_video_set(&self, repair_set_idx: usize) -> bool {
        self.video_set() == Some(repair_set_idx)
    }

    /// The set that holds the release's video: the media set this run found, else (dead volumes
    /// are borrowed through a set of scratch files of their own, which the media search does
    /// not see) the mapped set with the largest payload. A sample or side file is never the
    /// largest payload of a release.
    fn video_set(&self) -> Option<usize> {
        let usable = |r: &RepairSetData| r.want.is_none() && r.map.is_some();
        match self.media_repair_set {
            Some(media) => self.repair_sets.get(media).filter(|r| usable(r)).map(|_| media),
            None => self
                .repair_sets
                .iter()
                .enumerate()
                .filter(|(_, r)| usable(r))
                .max_by_key(|(_, r)| r.map.as_ref().map_or(0, ContentMap::inner_size))
                .map(|(i, _)| i),
        }
    }

    /// True when a check of the video set itself (not a sample or side file) matched in the last
    /// [`Self::process_donor`] call.
    pub fn video_confirmed(&self) -> bool {
        self.video_confirmed
    }

    /// True when a check of the donor of the last [`Self::process_donor`] call compared the
    /// video in full and found it different, even if another window matched: such a donor is
    /// never recorded as confirmed (see `streamrepair_coord`).
    pub fn donor_differed(&self) -> bool {
        self.donor_differed
    }

    /// True when the donor of the last [`Self::process_donor`] call ran without decompression
    /// and holds its media payload compressed (a zip or RAR not stored, or a 7z whose LZMA2 data
    /// has no raw chunks): its bytes cannot be lent until it is decompressed.
    /// Has the target, once whole, checked against the CRC32 of the donor's member (see
    /// [`Self::whole_proven`]).
    pub fn set_whole_proof(&mut self, on: bool) {
        self.whole_proof = on;
    }

    /// The download whose splice target this run fills: a compressed copy may then be
    /// restarted near its frontier, as for a dead tail.
    pub fn set_splice_owner(&mut self, nzb_id: i32) {
        self.splice_nzb_id = nzb_id;
    }

    fn restart_owner(&self) -> i32 {
        if self.dead_nzb_id > 0 {
            self.dead_nzb_id
        } else {
            self.splice_nzb_id
        }
    }

    /// Whether the whole target matched the CRC32 its donor's member records; None while no
    /// donor completed it.
    pub fn whole_proven(&self) -> Option<bool> {
        self.whole_proven
    }

    pub fn donor_compressed(&self) -> bool {
        self.donor_compressed
    }

    /// True while a dead volume of the download still waits for its borrowed bytes.
    pub fn has_pending_dead_fills(&self) -> bool {
        self.dead_fills.iter().any(|d| !d.done)
    }

    /// True when the download is dying at its frontier: the queue keeps it to borrow its lost
    /// parts (its health fell, `queuecoord::was_kept_for_borrowing`) and repair set
    /// `repair_set_idx`'s lost video bytes form one run (gaps under [`ONE_TAIL_GAP`] joined)
    /// that reaches the end of what arrived of it, the tail of a volume that died part way. A
    /// restart from there reads what a dead tail would. A lone hole in a healthy download, or
    /// one with data after it, is left to donors that lend by range and to par2.
    fn dying_at_frontier(&self, repair_set_idx: usize) -> bool {
        let set = &self.repair_sets[repair_set_idx];
        let Some(map) = &set.map else {
            return false;
        };
        let arrived_end = map.runs().iter().map(|r| r.inner_offset + r.size).max().unwrap_or(0);
        holes_die_at_frontier(
            self.dead_nzb_id > 0 && crate::queuecoord::was_kept_for_borrowing(self.dead_nzb_id),
            &set.inner_holes,
            arrived_end,
        )
    }

    /// Records a donor's identity check against repair set `repair_set_idx`: a confirmed one is
    /// never undone by another set of the same donor that did not match, and an inconclusive
    /// one records nothing. Only a check against the media payload counts: a matching sample or
    /// subs set says nothing about the movie.
    fn note_donor_identity(&mut self, repair_set_idx: usize, check: DonorCheck) {
        // A sample or other side file says nothing about the video.
        if self
            .media_repair_set
            .is_some_and(|media| media != repair_set_idx)
            || self.repair_sets.get(repair_set_idx).is_some_and(|r| r.want.is_some())
        {
            return;
        }
        if check == DonorCheck::Same && self.is_video_set(repair_set_idx) {
            self.video_confirmed = true;
        }
        match check {
            DonorCheck::Same => self.donor_identity = Some(true),
            DonorCheck::Differs => {
                self.donor_differed = true;
                if self.donor_identity.is_none() {
                    self.donor_identity = Some(false)
                }
            }
            _ => {}
        }
    }

    /// A 7-Zip set of the download whose end header (or the packed header it points to) was
    /// in a lost article cannot be mapped ("archive header unreadable", soak c08 and c11: the
    /// last article of the last volume), so nothing could be borrowed for it and, without par2
    /// recovery, the download failed. A duplicate holding the same archive (posted again as a
    /// split of other volume sizes, or stored in another container) has those bytes at the same
    /// places: they are read from it and written into the download only when the download's own
    /// checksums prove them, the end header by the CRC32 its start header keeps, a packed header
    /// by the CRC32 the end header keeps. Then the set is mapped again and borrows as usual. No
    /// container bytes are compared between the copies: the duplicate only offers bytes.
    fn borrow_lost_seven_zip_ends(
        &mut self,
        donor_members: &[SetMember],
        donor_sets: &[MemberSet],
        donor_sources: &DonorSetSources<'_, '_>,
        donor_info_name: &[u8],
        env_cell: &std::cell::RefCell<&mut dyn CrossPackDonorEnv>,
    ) {
        /// The most header bytes taken from a duplicate.
        const MAX_BORROW: i64 = 1 << 20;
        let mut borrowed_any = false;
        for rs_idx in 0..self.repair_sets.len() {
            let rs = &self.repair_sets[rs_idx];
            if !lost_seven_zip_end(rs) {
                continue;
            }
            let members = rs.set.members.clone();
            let mut sizes = Vec::with_capacity(members.len());
            let mut holes = Vec::with_capacity(members.len());
            for &m in &members {
                let size = self.set_members.get(m as usize).map_or(0, |s| s.size);
                if size <= 0 {
                    break;
                }
                // a repair target's holes as they are now, any other volume's as it began
                let t = self.member_targets.get(m as usize).copied().unwrap_or(-1);
                let h = usize::try_from(t)
                    .ok()
                    .and_then(|t| self.target_holes.get(t))
                    .or_else(|| self.start_member_holes.get(m as usize));
                sizes.push(size);
                holes.push(h.cloned().unwrap_or_default());
            }
            if sizes.len() != members.len() {
                continue;
            }
            let local: Vec<i32> = (0..members.len() as i32).collect();
            let mut bases = Vec::with_capacity(sizes.len());
            let mut total = 0i64;
            for &size in &sizes {
                bases.push(total);
                total += size;
            }
            let pieces_of = |offset: i64, size: i64| {
                composite_to_members(&local, &bases, &sizes, NzbgetRsByteRange { offset, size })
            };
            // The download's own bytes at `offset`, and which of them it has.
            let read_own = |files: &mut DiskTargetFileSet, offset: i64, buf: &mut [u8], have: &mut [bool]| {
                let mut at = 0usize;
                for piece in pieces_of(offset, buf.len() as i64) {
                    let len = piece.size as usize;
                    let m = members[piece.member_index as usize];
                    let lost = &holes[piece.member_index as usize];
                    let mut present = vec![NzbgetRsByteRange { offset: piece.offset, size: piece.size }];
                    for &h in lost {
                        present = subtract_covered(&present, h);
                    }
                    if let Some(file) = files.get_file(&self.set_members, m) {
                        for r in present {
                            let from = at + (r.offset - piece.offset) as usize;
                            let to = from + r.size as usize;
                            if read_exact_at(file, r.offset as u64, &mut buf[from..to]).is_ok() {
                                have[from..to].iter_mut().for_each(|h| *h = true);
                            }
                        }
                    }
                    at += len;
                }
            };
            let mut start = [0u8; 32];
            let mut have = [false; 32];
            read_own(&mut self.target_files, 0, &mut start, &mut have);
            const SIGNATURE: &[u8; 6] = &[b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c];
            if have.iter().any(|h| !h)
                || &start[..6] != SIGNATURE
                || crc32fast::hash(&start[12..32]) != get_le32(&start[8..12])
            {
                self.repair_sets[rs_idx].skip_reason = SEVEN_ZIP_END_NOT_LENT.to_string();
                continue;
            }
            let next_offset = get_le64(&start[12..20]) as i64;
            let next_size = get_le64(&start[20..28]) as i64;
            let next_crc = get_le32(&start[28..32]);
            let end_at = 32i64.saturating_add(next_offset);
            // the end header closes the archive
            if next_offset < 0 || next_size <= 0 || next_size > MAX_BORROW || end_at.saturating_add(next_size) != total {
                self.repair_sets[rs_idx].skip_reason = SEVEN_ZIP_END_NOT_LENT.to_string();
                continue;
            }
            let mut end = vec![0u8; next_size as usize];
            let mut end_have = vec![false; end.len()];
            read_own(&mut self.target_files, end_at, &mut end, &mut end_have);
            // Whether every byte `have` lacks of the archive at `offset` lies in a volume this
            // repair may write (a repair target): one that is not can never take them back.
            let writable = |offset: i64, have: &[bool]| {
                let mut i = 0usize;
                while i < have.len() {
                    if have[i] {
                        i += 1;
                        continue;
                    }
                    let mut j = i;
                    while j < have.len() && !have[j] {
                        j += 1;
                    }
                    let ok = pieces_of(offset + i as i64, (j - i) as i64).iter().all(|p| {
                        let m = members[p.member_index as usize];
                        self.member_targets.get(m as usize).is_some_and(|&t| t >= 0)
                    });
                    if !ok {
                        return false;
                    }
                    i = j;
                }
                true
            };
            if !writable(end_at, &end_have) {
                self.repair_sets[rs_idx].skip_reason = SEVEN_ZIP_END_NOT_LENT.to_string();
                continue;
            }

            // Every place this duplicate may hold the same archive: a 7-Zip set of the same
            // length, or a stored file of that length inside one of its archives.
            let mut offers: Vec<ContentMap> = Vec::new();
            let mut direct: Vec<usize> = Vec::new();
            for (si, dset) in donor_sets.iter().enumerate() {
                match dset.format {
                    MemberFormat::SevenZip => {
                        donor_sources.set_fetch_budget(Some(dset.members.len() as i32 + 2));
                        let len: Option<i64> = dset
                            .members
                            .iter()
                            .map(|&m| donor_sources.get_source(m).map(|s| s.size()).filter(|&s| s > 0))
                            .sum();
                        donor_sources.set_fetch_budget(None);
                        if len == Some(total) {
                            direct.push(si);
                        }
                    }
                    MemberFormat::Rar | MemberFormat::Zip => {
                        donor_sources.set_fetch_budget(Some(8 + (dset.members.len() as i32) * 4));
                        let mut listing = LayerPick { nested: true, ..LayerPick::default() };
                        let _ = ContentMapper::build_layer_map(
                            donor_members,
                            dset,
                            donor_sources,
                            None,
                            self.tls_enabled,
                            &mut listing,
                        );
                        for (name, size) in listing.files.into_iter().filter(|f| f.1 == total) {
                            if let Ok(map) = ContentMapper::build_map_wanting(
                                donor_members,
                                dset,
                                donor_sources,
                                None,
                                self.tls_enabled,
                                &(name, size),
                            ) {
                                if map.inner_size() == total && !map.encrypted() && map.plain_layers.is_empty() {
                                    offers.push(map);
                                }
                            }
                        }
                        donor_sources.set_fetch_budget(None);
                    }
                    _ => {}
                }
            }
            // Fills what `have` lacks of `buf` (at `offset` in the archive) from one offer.
            let fill = |offer: usize, offset: i64, buf: &mut [u8], have: &[bool]| -> bool {
                let mut i = 0usize;
                while i < buf.len() {
                    if have[i] {
                        i += 1;
                        continue;
                    }
                    let mut j = i;
                    while j < buf.len() && !have[j] {
                        j += 1;
                    }
                    let range = NzbgetRsByteRange { offset: offset + i as i64, size: (j - i) as i64 };
                    let ok = if offer < direct.len() {
                        let dset = &donor_sets[direct[offer]];
                        let dsizes: Vec<i64> = dset
                            .members
                            .iter()
                            .map(|&m| donor_sources.get_source(m).map_or(0, |s| s.size()))
                            .collect();
                        let mut dbases = Vec::with_capacity(dsizes.len());
                        let mut acc = 0i64;
                        for &sz in &dsizes {
                            dbases.push(acc);
                            acc += sz;
                        }
                        let pieces = composite_to_members(&dset.members, &dbases, &dsizes, range);
                        pieces.iter().map(|p| p.size).sum::<i64>() == range.size
                            && read_pieces(donor_sources, pieces, &mut buf[i..j]).is_ok()
                    } else {
                        let pieces = offers[offer - direct.len()].map_from_inner(range);
                        pieces.iter().map(|p| p.size).sum::<i64>() == range.size
                            && read_pieces(donor_sources, pieces, &mut buf[i..j]).is_ok()
                    };
                    if !ok {
                        return false;
                    }
                    i = j;
                }
                true
            };
            let first_name = self.set_members[members[0] as usize].name.clone();
            let mut patches: Vec<(i64, Vec<u8>, Vec<bool>)> = Vec::new();
            // Set when no duplicate can ever give the headers back (a structure not read here).
            let mut give_up = false;
            for offer in 0..direct.len() + offers.len() {
                let mut got = end.clone();
                if !fill(offer, end_at, &mut got, &end_have) || crc32fast::hash(&got) != next_crc {
                    continue;
                }
                let mut found = vec![(end_at, got.clone(), end_have.clone())];
                if got.first() == Some(&0x17) {
                    // An encoded header: the header itself lies packed in front of it.
                    let mut reader = SevenZipReader::new(&got[1..]);
                    let mut streams = SevenZipStreams::default();
                    if !parse_seven_zip_streams_info(&mut reader, &mut streams)
                        || streams.pack_sizes.len() != 1
                        || streams.folder_coder.len() != 1
                        || streams.folder_has_aes.first() == Some(&true)
                    {
                        give_up = true;
                        break;
                    }
                    let coder = streams.folder_coder[0];
                    let packed_at = 32i64.saturating_add(streams.pack_pos as i64);
                    let packed_len = streams.pack_sizes[0] as i64;
                    if (coder != SZ_CODER_COPY && coder != SZ_CODER_LZMA)
                        || streams.pack_pos > i64::MAX as u64
                        || packed_len <= 0
                        || packed_len > MAX_BORROW
                        || packed_at.saturating_add(packed_len) > end_at
                    {
                        give_up = true;
                        break;
                    }
                    let mut packed = vec![0u8; packed_len as usize];
                    let mut packed_have = vec![false; packed.len()];
                    read_own(&mut self.target_files, packed_at, &mut packed, &mut packed_have);
                    if !writable(packed_at, &packed_have) {
                        give_up = true;
                        break;
                    }
                    if packed_have.iter().any(|h| !h) {
                        // proven only by the CRC32 the end header keeps of the header
                        let Some(crc) = streams.folder_crcs.first().copied().flatten() else {
                            give_up = true;
                            break;
                        };
                        if !fill(offer, packed_at, &mut packed, &packed_have) {
                            continue;
                        }
                        let plain = if coder == SZ_CODER_COPY {
                            Some(packed.clone())
                        } else {
                            let props = streams.folder_props.first().cloned().unwrap_or_default();
                            let unpack = streams.folder_unpack_sizes.first().copied().unwrap_or(0);
                            props
                                .first()
                                .and_then(|&b| crate::archive_native::lzma::Props::from_byte(b))
                                .filter(|_| props.len() == 5 && unpack > 0 && unpack <= 64 * 1024 * 1024)
                                .map(|p| crate::archive_native::lzma::lzma(&packed, p, Some(unpack), unpack as usize).0)
                                .filter(|plain| plain.len() as u64 == unpack)
                        };
                        if plain.is_none_or(|plain| crc32fast::hash(&plain) != crc) {
                            continue;
                        }
                        found.push((packed_at, packed, packed_have));
                    }
                }
                patches = found;
                break;
            }
            if patches.is_empty() {
                if give_up {
                    self.repair_sets[rs_idx].skip_reason = SEVEN_ZIP_END_NOT_LENT.to_string();
                }
                continue;
            }
            // Written into the download where it lacks them, then the set is mapped again.
            let mut written = 0i64;
            let mut failed = false;
            {
                let mut adapter = DiskTargetFileSetAdapter {
                    files: &mut self.target_files,
                    members: &self.set_members,
                    env: env_cell,
                };
                'patch: for (at, bytes, own) in &patches {
                    let mut i = 0usize;
                    while i < bytes.len() {
                        if own[i] {
                            i += 1;
                            continue;
                        }
                        let mut j = i;
                        while j < bytes.len() && !own[j] {
                            j += 1;
                        }
                        let mut cursor = i;
                        for piece in pieces_of(at + i as i64, (j - i) as i64) {
                            let len = piece.size as usize;
                            let m = members[piece.member_index as usize];
                            let Some(t) = self.member_targets.get(m as usize).and_then(|&t| usize::try_from(t).ok())
                            else {
                                failed = true;
                                break 'patch;
                            };
                            if adapter.write_file(m, piece.offset, &bytes[cursor..cursor + len]).is_err() {
                                failed = true;
                                break 'patch;
                            }
                            let cut = NzbgetRsByteRange { offset: piece.offset, size: piece.size };
                            self.target_holes[t] = subtract_covered(&self.target_holes[t], cut);
                            holes[piece.member_index as usize] =
                                subtract_covered(&holes[piece.member_index as usize], cut);
                            written += piece.size;
                            cursor += len;
                        }
                        i = j;
                    }
                }
            }
            borrowed_any |= written > 0;
            if failed {
                continue;
            }
            let sub_members: Vec<SetMember> =
                members.iter().map(|&m| self.set_members[m as usize].clone()).collect();
            let disk = DiskSourceSet::with_callbacks(&self.dest_dir, &sub_members, None, None);
            let holed = HoledSourceSet::new(&disk, &holes);
            let plain = |r: &RepairSetData| {
                r.map.as_ref().is_none_or(|m| {
                    m.plain_layers.is_empty() && m.run_layers.is_empty() && m.run_cryptos().is_empty()
                })
            };
            let mut main = None;
            let mut extra = Vec::new();
            for mut r in ContentMapper::build_repair_sets_with_tls(&sub_members, &holes, &holed, None, self.tls_enabled) {
                if !plain(&r) {
                    continue;
                }
                r.set.members = r.set.members.iter().map(|&k| members[k as usize]).collect();
                if let Some(map) = r.map.as_mut() {
                    for run in map.runs_mut() {
                        run.member_index = members[run.member_index as usize];
                    }
                }
                if r.want.is_none() && r.set.format == MemberFormat::SevenZip && main.is_none() {
                    main = Some(r);
                } else {
                    extra.push(r);
                }
            }
            if written > 0 {
                let mut msg = b"Cross-packing repair: end header of ".to_vec();
                msg.extend_from_slice(&first_name);
                msg.extend_from_slice(b" borrowed from duplicate ");
                msg.extend_from_slice(donor_info_name);
                msg.extend_from_slice(
                    format!(" ({written} bytes, proven by the archive's own checksums)").as_bytes(),
                );
                env_cell.borrow_mut().emit_message_bytes(TargetMessageKind::Info, &msg);
            }
            // (none at all: the headers were the set's only holes)
            let Some(rebuilt) = main.filter(|r| r.map.is_some()) else {
                self.repair_sets[rs_idx].skip_reason = SEVEN_ZIP_END_NOT_LENT.to_string();
                continue;
            };
            let mb = stream_repair_bytes_to_mb(total_size(&rebuilt.inner_holes));
            let mut msg = b"Cross-packing repair of ".to_vec();
            msg.extend_from_slice(&first_name);
            msg.extend_from_slice(format!(": {mb:.1} MB missing of inner file ").as_bytes());
            msg.extend_from_slice(rebuilt.map.as_ref().map_or(&b""[..], |m| m.inner_name_bytes()));
            env_cell.borrow_mut().emit_message_bytes(TargetMessageKind::Info, &msg);
            self.repair_sets[rs_idx] = rebuilt;
            self.repair_sets.extend(extra);
        }
        if borrowed_any {
            env_cell.borrow_mut().sync_target_holes(&self.target_holes);
        }
        self.drop_unborrowable_placeholders();
    }

    /// Once no 7-Zip set waits for its end header any more and nothing of the download maps,
    /// the files made for its lost split volumes are removed, as they are when the session
    /// does not start ([`Self::new_with_dead`]), and their targets are reported
    /// ([`Self::dropped_placeholders`]): the job keeps them as files of which nothing arrived,
    /// not as zeros of the download's own.
    /// The repair targets whose lost-volume files were removed again
    /// ([`Self::drop_unborrowable_placeholders`]).
    pub fn dropped_placeholders(&self) -> &[usize] {
        &self.dropped_placeholders
    }

    fn drop_unborrowable_placeholders(&mut self) {
        if self.presized.is_empty()
            || self.has_lost_seven_zip_end()
            || !self.dead_fills.is_empty()
            || self.repair_sets.iter().any(|r| r.map.is_some())
        {
            return;
        }
        // (open handles closed first: nothing is written any more)
        self.target_files.close_all();
        for (path, t) in std::mem::take(&mut self.presized) {
            let _ = std::fs::remove_file(crate::fsops::path(&path));
            self.dropped_placeholders.push(t);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn process_donor(
        &mut self,
        donor_queued_filename: &[u8],
        donor_info_name: &[u8],
        donor_password: &[u8],
        donor_file_names: &[&[u8]],
        donor_file_sizes: &[i64],
        donor_article_sizes: &[Vec<i32>],
        allow_decompress: bool,
        env: &mut dyn CrossPackDonorEnv,
    ) {
        self.donor_identity = None;
        self.donor_differed = false;
        self.video_confirmed = false;
        self.donor_compressed = false;
        {
            let mut label = b"Cross-packing repair from duplicate ".to_vec();
            label.extend_from_slice(donor_info_name);
            env.set_progress(&label, 0);
        }

        let donor_members: Vec<SetMember> = donor_file_names
            .iter()
            .zip(donor_file_sizes.iter())
            .map(|(&name, &size)| SetMember::new(base_file_name(name), size))
            .collect();
        let donor_sets = ContentMapper::group_sets(&donor_members);

        let env_cell = std::cell::RefCell::new(env);
        let donor_sources = DonorSetSources::new(&env_cell, donor_article_sizes.to_vec());
        self.borrow_lost_seven_zip_ends(&donor_members, &donor_sets, &donor_sources, donor_info_name, &env_cell);

        // The media payloads (largest sets) of the donor and of this release: only they are told
        // apart by size, as a sample or extras set says nothing about the video.
        let donor_media = largest_set(&donor_members, &donor_sets);
        let target_sets = ContentMapper::group_sets(&self.set_members);
        // (A repair set of dead volumes adds their scratch files to the members, so the set is
        // found by its first volume.)
        let target_media = largest_set(&self.set_members, &target_sets).and_then(|media| {
            let first = target_sets[media].members.first()?;
            self.repair_sets
                .iter()
                .position(|r| r.map.is_some() && r.want.is_none() && r.set.members.contains(first))
        });
        self.media_repair_set = target_media;
        let mut media_extracted_unsized = false;
        let mut set_compressed: Vec<bool> = vec![false; donor_sets.len()];
        let mut set_maps: Vec<Option<ContentMap>> = vec![None; donor_sets.len()];
        let mut set_skips: Vec<Option<MapError>> = vec![None; donor_sets.len()];
        let mut set_tried: Vec<bool> = vec![false; donor_sets.len()];
        let mut want_maps: std::collections::HashMap<(usize, Vec<u8>, i64), Option<ContentMap>> =
            std::collections::HashMap::new();
        // Compressed sets whose decoder zipfast restarted near the frontier (`restartlend`):
        // their decoded output, mapped as a bare file (live only: offline repair decompresses).
        let mut restart_maps: Vec<Option<(ContentMap, RestartSource)>> = vec![None; donor_sets.len()];
        // sets whose restart failed on a read and is tried again: no verdict on the backup yet
        let mut restart_retry: Vec<bool> = vec![false; donor_sets.len()];

        for repair_set_idx in 0..self.repair_sets.len() {
            if self.repair_sets[repair_set_idx].map.is_none()
                || self.repair_sets[repair_set_idx].inner_holes.is_empty()
                || self.is_unsettled(repair_set_idx)
                || env_cell.borrow_mut().is_stopped()
            {
                continue;
            }

            for (set_index, donor_set) in donor_sets.iter().enumerate() {
                if env_cell.borrow_mut().is_stopped()
                    || self.repair_sets[repair_set_idx].inner_holes.is_empty()
                {
                    break;
                }

                let want = self.repair_sets[repair_set_idx].want.clone();
                let donor_map: &ContentMap;
                if let Some(want) = want {
                    // Another file than the payload: found by name and size at any layer of
                    // the duplicate's containers (its sample may sit beside a nested set).
                    let key = (set_index, want.0.clone(), want.1);
                    if !want_maps.contains_key(&key) {
                        donor_sources
                            .set_fetch_budget(Some(8 + (donor_set.members.len() as i32) * 4));
                        let mut map = ContentMapper::build_map_wanting(
                            &donor_members,
                            donor_set,
                            &donor_sources,
                            None,
                            self.tls_enabled,
                            &want,
                        );
                        if !donor_password.is_empty()
                            && map.as_ref().is_err_and(MapError::is_encrypted)
                        {
                            donor_sources
                                .set_fetch_budget(Some(8 + (donor_set.members.len() as i32) * 4));
                            map = ContentMapper::build_map_wanting(
                                &donor_members,
                                donor_set,
                                &donor_sources,
                                Some(donor_password),
                                self.tls_enabled,
                                &want,
                            );
                        }
                        let map = map.ok().filter(|m| m.inner_size() == want.1);
                        donor_sources.set_fetch_budget(None);
                        want_maps.insert(key.clone(), map);
                    }
                    let Some(map) = want_maps.get(&key).and_then(Option::as_ref) else {
                        continue;
                    };
                    donor_map = map;
                } else {
                    let restart_key = crate::restartlend::set_key(
                        donor_queued_filename,
                        &donor_members[donor_set.members[0] as usize].name,
                    );
                    if !set_tried[set_index] && self.is_video_set(repair_set_idx) {
                        // Restarted (or found not restartable) by an earlier run for this
                        // download: its headers are not read again, its output is lent on. After
                        // the download (decompression allowed) only a restart's output is reused:
                        // the backup is not downloaded and extracted whole for what it already
                        // decoded.
                        // (and only when it covers every hole left: holes before its restart point
                        // still take the whole extraction)
                        let first_hole = self.repair_sets[repair_set_idx]
                            .inner_holes
                            .iter()
                            .map(|h| h.offset)
                            .min();
                        // (a copy labelled another video lends no earlier restart's output either)
                        let restartable = self.donor_restartable;
                        let earlier = crate::restartlend::earlier(self.restart_owner(), &restart_key)
                            .filter(|e| {
                                (restartable || e.is_err())
                                    && earlier_restart_reusable(
                                    e.as_ref().ok().map(|r| r.from),
                                    allow_decompress,
                                    first_hole,
                                )
                            });
                        if let Some(earlier) = earlier {
                            set_tried[set_index] = true;
                            set_compressed[set_index] = earlier.is_err();
                            if let Ok(r) = earlier {
                                restart_maps[set_index] = self.restart_map(repair_set_idx, r);
                                set_compressed[set_index] = restart_maps[set_index].is_none();
                            }
                        }
                    }
                    let memo_key = self.memo_nzb_id.map(|id| {
                        (id, donor_map_key(donor_queued_filename, &donor_members, donor_set, donor_password))
                    });
                    if !set_tried[set_index] {
                        if let Some(hit) = memo_key.as_ref().and_then(remembered_donor_map) {
                            // Mapped by an earlier pass, for this download or another copy
                            // repaired from the same duplicate: its headers are not read
                            // again (soak r0003/r0005: each live pass re-read every
                            // duplicate's volume headers).
                            set_tried[set_index] = true;
                            match hit {
                                Ok(map) => set_maps[set_index] = Some(map),
                                Err(reason) => set_skips[set_index] = Some(reason),
                            }
                            set_compressed[set_index] = set_maps[set_index].is_none()
                                && set_skips[set_index].as_ref().is_some_and(is_compressed_skip);
                        }
                    }
                    if !set_tried[set_index] {
                        set_tried[set_index] = true;
                        let mapping_budget = 8 + (donor_set.members.len() as i32) * 4;
                        donor_sources.set_fetch_budget(Some(mapping_budget));
                        match ContentMapper::build_map_with_tls(
                            &donor_members,
                            donor_set,
                            &donor_sources,
                            None,
                            self.tls_enabled,
                        ) {
                            Ok(map) => set_maps[set_index] = Some(map),
                            Err(reason) => set_skips[set_index] = Some(reason),
                        }
                        if set_maps[set_index].is_none()
                            && !donor_password.is_empty()
                            && set_skips[set_index].as_ref().is_some_and(MapError::is_encrypted)
                        {
                            let retry_budget = 8 + (donor_set.members.len() as i32) * 4;
                            donor_sources.set_fetch_budget(Some(retry_budget));
                            match ContentMapper::build_map_with_tls(
                                &donor_members,
                                donor_set,
                                &donor_sources,
                                Some(donor_password),
                                self.tls_enabled,
                            ) {
                                Ok(map) => {
                                    set_maps[set_index] = Some(map);
                                    set_skips[set_index] = None;
                                }
                                Err(reason) => {
                                    let reason_text = reason.to_string();
                                    set_skips[set_index] = Some(reason);
                                    let first_donor_name =
                                        &donor_members[donor_set.members[0] as usize].name;
                                    let mut msg = b"Skipping packing ".to_vec();
                                    msg.extend_from_slice(first_donor_name);
                                    msg.extend_from_slice(b" of duplicate ");
                                    msg.extend_from_slice(donor_info_name);
                                    msg.extend_from_slice(b": ");
                                    msg.extend_from_slice(reason_text.as_bytes());
                                    env_cell
                                        .borrow_mut()
                                        .emit_message_bytes(TargetMessageKind::Info, &msg);
                                }
                            }
                        }
                        donor_sources.set_fetch_budget(None);
                        set_compressed[set_index] = set_maps[set_index].is_none()
                            && set_skips[set_index].as_ref().is_some_and(is_compressed_skip);
                        // A map built while a read failed (a timeout, a lost connection) or the
                        // budget ran out may lack a volume another try reads: keep it for this
                        // pass only.
                        if let Some(key) = memo_key
                            .as_ref()
                            .filter(|_| {
                                !donor_sources.failed_read(&donor_set.members)
                                    && !donor_sources.budget_ran_out()
                            })
                        {
                            remember_donor_map(key, set_maps[set_index].as_ref(), set_skips[set_index].as_ref());
                        }
                    }

                    let target_inner_size = self.repair_sets[repair_set_idx]
                        .map
                        .as_ref()
                        .map_or(0, ContentMap::inner_size);
                    let size_matches = set_maps[set_index]
                        .as_ref()
                        .is_some_and(|dm| dm.inner_size() == target_inner_size)
                        || restart_maps[set_index].is_some();
                    if !size_matches {
                        // A 7z whose LZMA2 coder stored the data in raw chunks holds the inner
                        // bytes in plain form: borrow just the articles around each hole.
                        self.lzma2_compressed_throughout = false;
                        self.lzma2_other_size = false;
                        // The raw-LZMA2 path has no per-volume boundary to release a yield
                        // hold at, so it never holds one.
                        env_cell.borrow_mut().set_finishing_volume(false);
                        let lzma2_refused = memo_key
                            .as_ref()
                            .and_then(|key| remembered_lzma2_refusal(key, target_inner_size));
                        if let Some(refusal) = lzma2_refused {
                            self.lzma2_other_size = refusal == Lzma2Refusal::OtherSize;
                            self.lzma2_compressed_throughout = refusal == Lzma2Refusal::Compressed;
                        }
                        let raw_filled = donor_set.format == MemberFormat::SevenZip
                            && set_maps[set_index].is_none()
                            && lzma2_refused.is_none()
                            && self.exec_lzma2_raw_repair(
                                repair_set_idx,
                                &donor_members,
                                donor_set,
                                &donor_sources,
                                donor_info_name,
                                &env_cell,
                            );
                        if let (Some(key), None) = (memo_key.as_ref(), lzma2_refused) {
                            if self.lzma2_other_size {
                                remember_lzma2_refusal(key, Lzma2Refusal::OtherSize, target_inner_size);
                            } else if self.lzma2_compressed_throughout {
                                remember_lzma2_refusal(key, Lzma2Refusal::Compressed, target_inner_size);
                            }
                        }
                        set_compressed[set_index] |= self.lzma2_compressed_throughout;
                        media_extracted_unsized |= self.lzma2_other_size
                            && donor_media == Some(set_index)
                            && target_media == Some(repair_set_idx);
                        if raw_filled && self.repair_sets[repair_set_idx].inner_holes.is_empty() {
                            // Everything is filled. Holes the raw chunks did not reach (stretches
                            // the coder compressed) are left to the decompression step below.
                            continue;
                        }
                        // Live: a compressed set is restarted near the frontier instead of
                        // being downloaded and extracted whole (failover-continue).
                        let compressed_layer = set_compressed[set_index]
                            || (donor_set.format == MemberFormat::SevenZip
                                && set_skips[set_index].as_ref().is_some_and(is_coded_7z_skip));
                        // a restart whose reads failed a moment ago waits before it is tried
                        // again, and says nothing of the backup meanwhile
                        let waiting = self.restart_owner() > 0
                            && crate::restartlend::transient_waiting(self.restart_owner(), &restart_key);
                        restart_retry[set_index] |= waiting;
                        if !allow_decompress
                            && set_maps[set_index].is_none()
                            && compressed_layer
                            && self.restart_owner() > 0
                            && self.is_video_set(repair_set_idx)
                            // only for dead volumes (a dead tail): scattered holes are left to
                            // donors that lend by range, which a restart from the first hole
                            // would read nearly whole for (donor order: twins, range alts, then
                            // restarted or whole alts)
                            // (or a primary cut at its frontier for its alt: everything past
                            // the cut is a dead tail, holes before it come from the same decode)
                            && (self.has_pending_dead_fills()
                                || self.dying_at_frontier(repair_set_idx)
                                || crate::frontiercut::is_cut(self.restart_owner())
                                // a splice target: everything past the frontier is missing
                                || self.splice_nzb_id > 0)
                            && self.donor_restartable
                            && crate::restartlend::earlier(self.restart_owner(), &restart_key).is_none()
                            && !waiting
                            && !env_cell.borrow_mut().is_stopped()
                        {
                            // a pass yielding for a newly dead volume waits for the restart to
                            // finish (its reads would fail half way and be fetched again)
                            let held = env_cell.borrow().finishing_volume();
                            env_cell.borrow_mut().set_finishing_volume(true);
                            let result = self
                                .exec_restart(
                                    repair_set_idx,
                                    &donor_members,
                                    donor_set,
                                    &donor_sources,
                                    donor_password,
                                    &env_cell,
                                )
                                .map(std::sync::Arc::new);
                            env_cell.borrow_mut().set_finishing_volume(held);
                            let mut msg = Vec::new();
                            match &result {
                                Ok(r) => {
                                    restart_maps[set_index] = self.restart_map(repair_set_idx, r.clone());
                                    msg.extend_from_slice(
                                        format!(
                                            "Restarted the {} decoder of backup ",
                                            r.layer
                                        )
                                        .as_bytes(),
                                    );
                                    msg.extend_from_slice(donor_info_name);
                                    msg.extend_from_slice(
                                        format!(
                                            " at {} (frontier {}): read {:.1} MB of it, decoded {:.1} MB, member CRC32 matches, {} ms",
                                            r.from,
                                            self.repair_sets[repair_set_idx]
                                                .inner_holes
                                                .iter()
                                                .map(|h| h.offset)
                                                .min()
                                                .unwrap_or(0),
                                            r.fetched as f64 / 1e6,
                                            (r.size - r.from) as f64 / 1e6,
                                            r.elapsed.as_millis()
                                        )
                                        .as_bytes(),
                                    );
                                }
                                Err(why) => {
                                    msg.extend_from_slice(b"Cannot restart the compressed video of backup ");
                                    msg.extend_from_slice(donor_info_name);
                                    msg.extend_from_slice(b" near the frontier: ");
                                    msg.extend_from_slice(why.as_bytes());
                                }
                            }
                            env_cell.borrow_mut().emit_message_bytes(TargetMessageKind::Info, &msg);
                            // A read that failed (an article the backup lacks, a timeout) is no
                            // verdict on the backup: a later run tries again.
                            restart_retry[set_index] = result.as_ref().is_err_and(|why| {
                                crate::restartlend::transient(why)
                                    && !crate::restartlend::transient_gave_up(self.restart_owner(), &restart_key)
                            });
                            if !restart_retry[set_index] {
                                crate::restartlend::keep(self.restart_owner(), &restart_key, result);
                            }
                            set_compressed[set_index] = restart_maps[set_index].is_none();
                        }
                        let mut can_decompress =
                            allow_decompress && ContentMapper::is_compressible_archive(donor_set);
                        // Extracting it whole stops at its first missing article: one that a
                        // read of it found missing (this pass, or an earlier one) means the
                        // whole download would be for nothing (soak r0002: 40 and 47 MB of two
                        // damaged alts fetched before "not materializable").
                        let lost = memo_key.as_ref().is_some_and(remembered_lost_article)
                            || donor_sources.lost_article(&donor_set.members);
                        if lost {
                            if let Some(key) = memo_key.as_ref() {
                                remember_lost_article(key);
                            }
                        }
                        if can_decompress && lost {
                            can_decompress = false;
                            let mut msg = b"Skipping decompression of ".to_vec();
                            msg.extend_from_slice(&donor_members[donor_set.members[0] as usize].name);
                            msg.extend_from_slice(b" of duplicate ");
                            msg.extend_from_slice(donor_info_name);
                            msg.extend_from_slice(
                                b": an article of it is missing, so it cannot be extracted whole",
                            );
                            env_cell
                                .borrow_mut()
                                .emit_message_bytes(TargetMessageKind::Info, &msg);
                        }
                        if can_decompress {
                            let first_donor_name = &donor_members[donor_set.members[0] as usize].name;
                            let mut key = Vec::with_capacity(
                                donor_queued_filename.len() + 1 + first_donor_name.len(),
                            );
                            key.extend_from_slice(donor_queued_filename);
                            key.push(b'|');
                            key.extend_from_slice(first_donor_name);
                            if self.decompress_tried.insert((repair_set_idx, key)) {
                                let none_sized = self.exec_decompress_repair(
                                    repair_set_idx,
                                    &donor_members,
                                    donor_set,
                                    donor_article_sizes,
                                    donor_info_name,
                                    donor_password,
                                    &env_cell,
                                );
                                media_extracted_unsized |= none_sized
                                    && donor_media == Some(set_index)
                                    && target_media == Some(repair_set_idx);
                            }
                        }
                        if restart_maps[set_index].is_none() {
                            continue;
                        }
                    }

                    donor_map = match &restart_maps[set_index] {
                        Some((map, _)) => map,
                        None => set_maps[set_index].as_ref().unwrap(),
                    };
                }
                // A restarted set is read through its decoded output, every other one through
                // the duplicate's articles.
                let donor_reads: &dyn ContentSourceSet = match (&self.repair_sets[repair_set_idx].want, &restart_maps[set_index]) {
                    (None, Some((_, decoded))) => decoded,
                    _ => &donor_sources,
                };
                let check = {
                    let mut target_adapter = DiskTargetFileSetAdapter {
                        files: &mut self.target_files,
                        members: &self.set_members,
                        env: &env_cell,
                    };
                    self.repair_sets[repair_set_idx].check_donor_set(
                        donor_map,
                        donor_reads,
                        &mut target_adapter,
                    )
                };
                // A restarted set's output is proven already: the whole member's CRC32 matched
                // the download's own bytes before the restart with the decoded rest, so its video
                // is the download's (a check of a dead-volume set, with none of the download's
                // bytes around its holes, cannot tell more). A check that differs still refuses.
                let check = match (check, &restart_maps[set_index]) {
                    (DonorCheck::Inconclusive, Some(_)) if self.repair_sets[repair_set_idx].want.is_none() => {
                        DonorCheck::Same
                    }
                    (c, _) => c,
                };
                self.note_donor_identity(repair_set_idx, check);
                let verified = self.donor_accepted(repair_set_idx, check);
                if !verified {
                    let first_donor_name = &donor_members[donor_set.members[0] as usize].name;
                    let inner_name = self.repair_sets[repair_set_idx]
                        .map
                        .as_ref()
                        .map_or(&[][..], ContentMap::inner_name_bytes);
                    let mut msg = b"Skipping packing ".to_vec();
                    msg.extend_from_slice(first_donor_name);
                    msg.extend_from_slice(b" of duplicate ");
                    msg.extend_from_slice(donor_info_name);
                    msg.extend_from_slice(b" for ");
                    msg.extend_from_slice(inner_name);
                    msg.extend_from_slice(b": content identity not confirmed");
                    env_cell
                        .borrow_mut()
                        .emit_message_bytes(TargetMessageKind::Info, &msg);
                    continue;
                }
                donor_sources.take_served_parts();

                let donor_info_str = String::from_utf8_lossy(donor_info_name);
                // With dead volumes to fill, one volume at a time in archive order: each is
                // handed to direct unpack complete as soon as its bytes are in (and the rest
                // re-offered with what is left), so extraction patches it while the next one is
                // borrowed instead of waiting for the whole borrow.
                // Encrypted patching checks predecessor ciphertext against the full hole
                // set, so encrypted sets keep it whole.
                let encrypted = self.repair_sets[repair_set_idx]
                    .map
                    .as_ref()
                    .is_some_and(ContentMap::encrypted);
                let groups = if self.dead_fills.is_empty() || encrypted {
                    vec![self.repair_sets[repair_set_idx].inner_holes.clone()]
                } else {
                    self.repair_sets[repair_set_idx].holes_by_first_member()
                };
                let (mut written, mut credit_recovery) = (0i64, false);
                let holes_before = self.target_holes.clone();
                let mut left_over: Vec<NzbgetRsByteRange> = Vec::new();
                for (g, group) in groups.into_iter().enumerate() {
                    if g > 0 && env_cell.borrow_mut().is_stopped() {
                        left_over.extend(group);
                        continue;
                    }
                    self.repair_sets[repair_set_idx].inner_holes = group;
                    let finishing = !self.dead_fills.is_empty();
                    if finishing {
                        env_cell.borrow_mut().set_finishing_volume(true);
                    }
                    let (w, credit) = {
                        let mut target_adapter = DiskTargetFileSetAdapter {
                            files: &mut self.target_files,
                            members: &self.set_members,
                            env: &env_cell,
                        };
                        self.repair_sets[repair_set_idx].patch_from_donor_set(
                            donor_map,
                            donor_reads,
                            &mut target_adapter,
                            &mut self.target_holes,
                            &self.member_targets,
                            &self.set_members,
                            &donor_info_str,
                        )
                    };
                    if finishing {
                        env_cell.borrow_mut().set_finishing_volume(false);
                    }
                    written += w;
                    credit_recovery |= credit;
                    left_over.extend(std::mem::take(
                        &mut self.repair_sets[repair_set_idx].inner_holes,
                    ));
                    env_cell.borrow_mut().sync_target_holes(&self.target_holes);
                    // Also for a pass that is stopping (a volume went dead meanwhile): the
                    // re-offer records what was borrowed, so the next pass resumes from there
                    // instead of from the first byte.
                    if w > 0 && !self.dead_fills.is_empty() {
                        self.finish_dead_fills(&env_cell);
                    }
                }
                self.repair_sets[repair_set_idx].inner_holes = left_over;
                if !(credit_recovery && written > 0) {
                    env_cell.borrow_mut().drop_uncredited();
                }
                if credit_recovery && written > 0 {
                    let recovered_parts = donor_sources.take_served_parts();
                    let filled = holes_closed(&holes_before, &self.target_holes);
                    env_cell.borrow_mut().add_recovered(written, filled);
                    let mb = stream_repair_bytes_to_mb(written);
                    let inner_name = self.repair_sets[repair_set_idx]
                        .map
                        .as_ref()
                        .map_or(&[][..], ContentMap::inner_name_bytes);
                    let mut msg =
                        format!("Recovered {mb:.1} MB ({recovered_parts} donor article(s)) of ")
                            .into_bytes();
                    msg.extend_from_slice(inner_name);
                    msg.extend_from_slice(b" from duplicate ");
                    msg.extend_from_slice(donor_info_name);
                    msg.extend_from_slice(b" (cross-packing)");
                    env_cell
                        .borrow_mut()
                        .emit_message_bytes(TargetMessageKind::Info, &msg);
                }
            }
        }
        if let (Some(media), Some(target)) = (donor_media, target_media) {
            // A media payload of another size is another video. Only the media set has to have
            // mapped: an extra set (subs, a sample) that did not says nothing about the video.
            let all_mapped = set_maps[media].is_some();
            let donor_size = set_maps[media].as_ref().map(ContentMap::inner_size);
            let target_size = self.repair_sets[target].map.as_ref().map(ContentMap::inner_size);
            if media_extracted_unsized || media_size_differs(all_mapped, donor_size, target_size) {
                self.note_donor_identity(target, DonorCheck::Differs);
            }
        }
        if let Some(media) = donor_media {
            // a restart to be tried again says nothing yet: a timeout is no mismatch
            self.donor_compressed = !allow_decompress && set_compressed[media] && !restart_retry[media];
        }
        self.rebuild_container_tails(&env_cell);
        self.finish_dead_fills(&env_cell);
        if let (true, None, Some(media), Some(target)) =
            (self.whole_proof, self.whole_proven, donor_media, target_media)
        {
            if self.repair_sets[target].inner_holes.is_empty() {
                let verdict = self.prove_whole(
                    target,
                    &donor_members,
                    &donor_sets[media],
                    &donor_sources,
                    donor_password,
                    &env_cell,
                );
                let mut msg = b"Whole-file check of the video completed from ".to_vec();
                msg.extend_from_slice(donor_info_name);
                match &verdict {
                    Ok(Ok(())) => msg.extend_from_slice(b": its CRC32 matches the member of the alt"),
                    Ok(Err(why)) => {
                        msg.extend_from_slice(b" failed: ");
                        msg.extend_from_slice(why.as_bytes());
                    }
                    // no verdict from this copy: another one's headers may give it
                    Err(why) => {
                        msg.extend_from_slice(b": no check from this copy (");
                        msg.extend_from_slice(why.as_bytes());
                        msg.extend_from_slice(b")");
                    }
                }
                env_cell.borrow_mut().emit_message_bytes(
                    if matches!(verdict, Ok(Ok(()))) {
                        TargetMessageKind::Info
                    } else {
                        TargetMessageKind::Warning
                    },
                    &msg,
                );
                if let Ok(v) = verdict {
                    self.whole_proven = Some(v.is_ok());
                }
            }
        }
        let article_use = donor_sources.take_article_use();
        if article_use.total_fetched() > 0 {
            // Worded without "from duplicate <name>": tests count that phrase as a repair.
            let mut msg = b"Donor ".to_vec();
            msg.extend_from_slice(donor_info_name);
            msg.extend_from_slice(b" article use: ");
            msg.extend_from_slice(article_use.summary().as_bytes());
            env_cell
                .borrow_mut()
                .emit_message_bytes(TargetMessageKind::Info, &msg);
        }
    }

    /// Checks the whole video of repair set `target` against the CRC32 the member of `donor_set`
    /// records for its output ([`crate::restartlend::member_crc`], from the donor's headers).
    /// `Err`: this copy gives no verdict (its headers unread, no CRC32, a keyed one without its
    /// password); `Ok(Err)`: refused (it differs, or the copy's set holds other files, which the
    /// download's dead volumes may hold too and a splice of one file does not restore).
    #[allow(clippy::too_many_arguments)]
    fn prove_whole(
        &mut self,
        target: usize,
        donor_members: &[SetMember],
        donor_set: &MemberSet,
        donor_sources: &DonorSetSources<'_, '_>,
        donor_password: &[u8],
        env_cell: &std::cell::RefCell<&mut dyn CrossPackDonorEnv>,
    ) -> Result<Result<(), String>, String> {
        let target_map = self.repair_sets[target]
            .map
            .clone()
            .ok_or_else(|| "the download's video is not mapped".to_string())?;
        let size = u64::try_from(target_map.inner_size()).unwrap_or(0);
        let sizes: Vec<u64> = donor_set
            .members
            .iter()
            .map(|&m| donor_members.get(m as usize).map_or(0, |d| u64::try_from(d.size).unwrap_or(0)))
            .collect();
        let first_name = donor_members
            .get(donor_set.members[0] as usize)
            .map(|d| d.name.clone())
            .unwrap_or_default();
        let password =
            (!donor_password.is_empty()).then(|| String::from_utf8_lossy(donor_password).into_owned());
        let mut read = |volume: u32, offset: u64, buf: &mut [u8]| -> bool {
            let (Some(&member), Ok(offset)) = (donor_set.members.get(volume as usize), i64::try_from(offset))
            else {
                return false;
            };
            donor_sources
                .get_source(member)
                .is_some_and(|s| s.read(offset, buf).is_ok())
        };
        let mut prefetch = |ranges: &[(u32, u64, u64)]| {
            let by_member: Vec<(i32, Vec<(i64, i64)>)> = ranges
                .iter()
                .filter_map(|&(v, o, l)| Some((*donor_set.members.get(v as usize)?, vec![(o as i64, l as i64)])))
                .collect();
            donor_sources.prefetch_member_ranges(&by_member);
        };
        donor_sources.set_fetch_budget(Some(8 + (donor_set.members.len() as i32) * 4));
        let want = crate::restartlend::member_crc(
            &mut crate::restartlend::Backup {
                first_name: &first_name,
                sizes: &sizes,
                password: password.as_deref(),
                read: &mut read,
                prefetch: &mut prefetch,
            },
            size,
        );
        donor_sources.set_fetch_budget(None);
        let want = want?;
        if want.others() > 0 {
            return Ok(Err(format!(
                "its set holds {} other file(s); the download's lost volumes may too",
                want.others()
            )));
        }
        let mut adapter = DiskTargetFileSetAdapter {
            files: &mut self.target_files,
            members: &self.set_members,
            env: env_cell,
        };
        let mut hasher = crc32fast::Hasher::new();
        let mut buf = vec![0u8; 1 << 20];
        let mut at = 0i64;
        let total = target_map.inner_size();
        while at < total {
            let len = (total - at).min(buf.len() as i64);
            for piece in target_map.map_from_inner(NzbgetRsByteRange { offset: at, size: len }) {
                let n = usize::try_from(piece.size).map_err(|_| "a piece too large".to_string())?;
                let dst = &mut buf[..n];
                adapter
                    .read_file(piece.member_index, piece.offset, dst)
                    .map_err(|e| format!("the completed video could not be read: {e}"))?;
                hasher.update(dst);
            }
            at += len;
        }
        if want.matches(hasher.finalize()) {
            Ok(Ok(()))
        } else {
            Ok(Err("the completed video does not match the CRC32 of the copy's member".into()))
        }
    }

    /// Restarts the compressed set `donor_set` of a duplicate near the first hole of the
    /// download's video (`restartlend`): the download's own output before it is the decoder's
    /// window, and only the duplicate's packed bytes from the restart on are read.
    #[allow(clippy::too_many_arguments)]
    fn exec_restart(
        &mut self,
        repair_set_idx: usize,
        donor_members: &[SetMember],
        donor_set: &MemberSet,
        donor_sources: &DonorSetSources<'_, '_>,
        donor_password: &[u8],
        env_cell: &std::cell::RefCell<&mut dyn CrossPackDonorEnv>,
    ) -> Result<crate::restartlend::Restarted, String> {
        let target_map = self.repair_sets[repair_set_idx]
            .map
            .clone()
            .ok_or_else(|| "the download's video is not mapped".to_string())?;
        if target_map.encrypted() {
            return Err("the download's own archive is encrypted (its output is not read as a window)".into());
        }
        let frontier = self.repair_sets[repair_set_idx]
            .inner_holes
            .iter()
            .map(|h| h.offset)
            .min()
            .ok_or_else(|| "nothing is missing".to_string())?;
        let size = u64::try_from(target_map.inner_size()).unwrap_or(0);
        let sizes: Vec<u64> = donor_set
            .members
            .iter()
            .map(|&m| donor_members.get(m as usize).map_or(0, |d| u64::try_from(d.size).unwrap_or(0)))
            .collect();
        let first_name = donor_members
            .get(donor_set.members[0] as usize)
            .map(|d| d.name.clone())
            .unwrap_or_default();
        let password = (!donor_password.is_empty()).then(|| String::from_utf8_lossy(donor_password).into_owned());
        let mut read = |volume: u32, offset: u64, buf: &mut [u8]| -> bool {
            let Some(&member) = donor_set.members.get(volume as usize) else {
                return false;
            };
            let Ok(offset) = i64::try_from(offset) else {
                return false;
            };
            donor_sources
                .get_source(member)
                .is_some_and(|s| s.read(offset, buf).is_ok())
        };
        let mut prefetch = |ranges: &[(u32, u64, u64)]| {
            let mut by_member: Vec<(i32, Vec<(i64, i64)>)> = Vec::new();
            for &(volume, offset, len) in ranges {
                let Some(&member) = donor_set.members.get(volume as usize) else {
                    continue;
                };
                let range = (offset as i64, len as i64);
                match by_member.iter_mut().find(|(m, _)| *m == member) {
                    Some((_, rs)) => rs.push(range),
                    None => by_member.push((member, vec![range])),
                }
            }
            donor_sources.prefetch_member_ranges(&by_member);
        };
        let mut adapter = DiskTargetFileSetAdapter {
            files: &mut self.target_files,
            members: &self.set_members,
            env: env_cell,
        };
        let mut known = |offset: u64, buf: &mut [u8]| -> bool {
            let (Ok(at), Ok(len)) = (i64::try_from(offset), i64::try_from(buf.len())) else {
                return false;
            };
            let mut filled = 0usize;
            for piece in target_map.map_from_inner(NzbgetRsByteRange { offset: at, size: len }) {
                let Ok(n) = usize::try_from(piece.size) else {
                    return false;
                };
                let Some(dst) = buf.get_mut(filled..filled + n) else {
                    return false;
                };
                if adapter.read_file(piece.member_index, piece.offset, dst).is_err() {
                    return false;
                }
                filled += n;
            }
            filled == buf.len()
        };
        donor_sources.set_fetch_budget(None);
        let mut backup = crate::restartlend::Backup {
            first_name: &first_name,
            sizes: &sizes,
            password: password.as_deref(),
            read: &mut read,
            prefetch: &mut prefetch,
        };
        crate::restartlend::restart(
            &mut backup,
            size,
            u64::try_from(frontier).unwrap_or(0),
            &mut known,
            crate::fsops::path(&self.dest_dir),
        )
    }

    /// The decoded output of a restart as a donor set: a bare file, mapped by
    /// [`ContentMapper::build_map_with_tls`] like any other payload, readable from the restart
    /// on. None when it is not of the video's size.
    fn restart_map(
        &self,
        repair_set_idx: usize,
        restarted: std::sync::Arc<crate::restartlend::Restarted>,
    ) -> Option<(ContentMap, RestartSource)> {
        let target = self.repair_sets.get(repair_set_idx)?.map.as_ref()?;
        let source = RestartSource(restarted);
        if source.size() != target.inner_size() {
            return None;
        }
        let members = [SetMember::new(target.inner_name_bytes().to_vec(), source.size())];
        let set = MemberSet { format: MemberFormat::Bare, members: vec![0] };
        let map = ContentMapper::build_map_with_tls(&members, &set, &source, None, self.tls_enabled).ok()?;
        Some((map, source))
    }

    /// Dead volumes whose borrowed data is complete: rebuild their headers and hand them to
    /// direct unpack as virtual volumes.
    fn finish_dead_fills(&mut self, env_cell: &std::cell::RefCell<&mut dyn CrossPackDonorEnv>) {
        self.finish_dead_fills_with(&mut |kind, msg| {
            env_cell.borrow_mut().emit_message_bytes(kind, msg)
        });
        // A volume written back cleared its own holes: the caller's targets see it repaired.
        env_cell.borrow_mut().sync_target_holes(&self.target_holes);
    }

    /// [`Self::finish_dead_fills`] reporting through `emit`: also run when the session starts,
    /// for a volume that lost only its headers (nothing left to borrow, so no donor pass
    /// would ever finish it).
    fn finish_dead_fills_with(&mut self, emit: &mut dyn FnMut(TargetMessageKind, &[u8])) {
        for i in 0..self.dead_fills.len() {
            let d = self.dead_fills[i].clone();
            if d.done
                || !self
                    .target_holes
                    .get(d.target)
                    .is_some_and(|h| h.is_empty())
                || (d.last && !self.parts_before_borrowed(&d))
            {
                continue;
            }
            self.dead_fills[i].done = true;
            let result = self.virtual_volume(&d, &[]);
            let name = hold_path_filename_bytes(&d.volume_path);
            match result {
                Ok(v) => {
                    let mb = stream_repair_bytes_to_mb(d.packed);
                    if let Some(t) = d.on_disk_target {
                        match self.write_back_volume(&d) {
                            Ok(()) => {
                                if let Some(h) = self.target_holes.get_mut(t) {
                                    h.clear();
                                }
                                self.note_put_back();
                                let mut msg = b"Rebuilt ".to_vec();
                                msg.extend_from_slice(name);
                                msg.extend_from_slice(b" on disk: its headers and borrowed holes are written back");
                                emit(TargetMessageKind::Info, &msg);
                            }
                            Err(e) => {
                                let mut msg = b"Cannot write rebuilt ".to_vec();
                                msg.extend_from_slice(name);
                                msg.extend_from_slice(format!(" back to disk: {e}").as_bytes());
                                emit(TargetMessageKind::Warning, &msg);
                            }
                        }
                    }
                    if self.materialize_dead && d.on_disk_target.is_none() {
                        match self.write_dead_volume(&d, &v) {
                            Ok(()) => {
                                if let Some(h) = self.target_holes.get_mut(d.target) {
                                    h.clear();
                                }
                                self.note_put_back();
                                crate::repairsummary::note_dead_volume(
                                    self.dead_nzb_id,
                                    &d.volume_path,
                                );
                                crate::postproc::direct_unpack_forget_borrowed(
                                    self.dead_nzb_id,
                                    &d.volume_path,
                                );
                                let mut msg = b"Wrote dead volume ".to_vec();
                                msg.extend_from_slice(name);
                                msg.extend_from_slice(
                                    format!(" from {mb:.1} MB borrowed from a duplicate; unpack reads it from disk")
                                        .as_bytes(),
                                );
                                emit(TargetMessageKind::Info, &msg);
                            }
                            Err(e) => {
                                // Kept as borrowed: a later pass resumes it, never refetches.
                                crate::postproc::direct_unpack_set_virtual(self.dead_nzb_id, &d.volume_path, v);
                                let mut msg = b"Cannot write dead volume ".to_vec();
                                msg.extend_from_slice(name);
                                msg.extend_from_slice(format!(": {e}").as_bytes());
                                emit(TargetMessageKind::Warning, &msg);
                            }
                        }
                        continue;
                    }
                    crate::postproc::direct_unpack_set_virtual(self.dead_nzb_id, &d.volume_path, v);
                    let mut msg = format!("Borrowed {mb:.1} MB for dead volume ").into_bytes();
                    msg.extend_from_slice(name);
                    msg.extend_from_slice(b" from a duplicate; direct unpack reads it in place");
                    emit(TargetMessageKind::Info, &msg);
                    if d.on_disk_target.is_none() {
                        let (kind, tell): (_, Vec<u8>) = match self.write_live_volume(&d) {
                            Ok(true) => (
                                TargetMessageKind::Info,
                                b" written as posted (headers rebuilt from a sibling) for live PAR to verify".to_vec(),
                            ),
                            Ok(false) => (
                                TargetMessageKind::Detail,
                                b" written as posted, but live PAR could not take it in: par-check verifies it".to_vec(),
                            ),
                            Err(e) => (
                                TargetMessageKind::Detail,
                                format!(" left as borrowed only ({e}): par-check verifies it").into_bytes(),
                            ),
                        };
                        let mut msg = b"Dead volume ".to_vec();
                        msg.extend_from_slice(name);
                        msg.extend_from_slice(&tell);
                        emit(kind, &msg);
                    }
                }
                Err(e) => {
                    // A volume handed over with holes is still read through its scratch file.
                    if d.offered.is_none() {
                        let _ =
                            std::fs::remove_file(crate::fsops::path(&self.dead_fill_data_path(&d)));
                    }
                    let mut msg = b"Cannot rebuild dead volume ".to_vec();
                    msg.extend_from_slice(name);
                    msg.extend_from_slice(b": ");
                    msg.extend_from_slice(e.as_bytes());
                    emit(TargetMessageKind::Warning, &msg);
                }
            }
        }
        self.offer_dead_fills(emit);
    }

    /// Dead volumes still being borrowed: hand them to direct unpack now, with the bytes not
    /// borrowed yet as holes, so extraction goes on past them instead of waiting; the holes are
    /// patched into the output once the borrow finishes (`finish_dead_fills`). The part
    /// checksum is unknown until every byte is borrowed: a RAR5 part goes without one, a
    /// RAR 1.5-4 part carries 0 (see `synthesize_frame`). Handed over again when more was
    /// borrowed, so an
    /// extraction that has not reached the volume yet sees fewer holes.
    fn offer_dead_fills(&mut self, emit: &mut dyn FnMut(TargetMessageKind, &[u8])) {
        for i in 0..self.dead_fills.len() {
            let d = self.dead_fills[i].clone();
            let Some(holes) = self.target_holes.get(d.target) else {
                continue;
            };
            let left: i64 = holes.iter().map(|h| h.size).sum();
            // A last volume carries the whole file's checksum, known only once it is borrowed.
            if d.done || d.last || holes.is_empty() || d.offer_failed || d.offered == Some(left) {
                continue;
            }
            let holes = holes.clone();
            let name = hold_path_filename_bytes(&d.volume_path);
            match self.virtual_volume(&d, &holes) {
                Ok(v) => {
                    crate::postproc::direct_unpack_offer_virtual(self.dead_nzb_id, &d.volume_path, v);
                    if d.offered.is_none() {
                        let msg = format!(
                            "Handing dead volume {} to direct unpack before its borrow finishes \
                             ({:.1} of {:.1} MB still to borrow): extraction goes on past it and \
                             patches it in once borrowed",
                            String::from_utf8_lossy(name),
                            stream_repair_bytes_to_mb(left),
                            stream_repair_bytes_to_mb(d.packed)
                        )
                        .into_bytes();
                        emit(TargetMessageKind::Info, &msg);
                    }
                    self.dead_fills[i].offered = Some(left);
                }
                Err(e) => {
                    let mut msg = b"Cannot hand dead volume ".to_vec();
                    msg.extend_from_slice(name);
                    msg.extend_from_slice(b" over before its borrow finishes: ");
                    msg.extend_from_slice(e.as_bytes());
                    emit(TargetMessageKind::Info, &msg);
                    // Not tried again: it is handed over once borrowed, as before. A volume
                    // handed over earlier stays offered (direct unpack still reads it).
                    self.dead_fills[i].offer_failed = true;
                }
            }
        }
    }

    /// Writes the volume that lost its headers, fill `d` (borrowed in full), back over its
    /// file: its headers and tail as the sibling's but for its number and part checksum
    /// ([`crate::deadvolume::faithful_frame`]), and the borrowed holes of its data. Only when
    /// the result has the file's size and matches every byte that arrived, so nothing on disk
    /// moves. Streams in chunks: volumes run to hundreds of MB.
    fn write_back_volume(&self, d: &DeadFill) -> Result<(), String> {
        use std::io::{Read, Seek, SeekFrom, Write};
        const CHUNK: usize = 1 << 20;
        let path_of = |m: i32| {
            crate::artwritercore::article_writer_format_dest_file_path(
                &self.dest_dir,
                std::path::MAIN_SEPARATOR as u8,
                &self.set_members[m as usize].name,
            )
        };
        if d.version != 5 {
            return Err("only RAR5 headers are restored exactly".into());
        }
        if d.packed != d.template_packed {
            return Err("its part is not the size of the sibling's".into());
        }
        fn io(what: &'static str) -> impl Fn(std::io::Error) -> String {
            move |e| format!("{what}: {e}")
        }
        let mut data = std::fs::File::open(crate::fsops::path(&path_of(d.member)))
            .map_err(io("borrowed data"))?;
        if data.metadata().map_err(io("borrowed data"))?.len() != d.packed as u64 {
            return Err("the borrowed data is not the part's size".into());
        }
        let mut buf = vec![0u8; CHUNK];
        let mut hasher = crc32fast::Hasher::new();
        loop {
            let n = data.read(&mut buf).map_err(io("borrowed data"))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let part_crc = hasher.finalize();
        let (head, tail) = self.faithful_volume_frame(d, part_crc)?;
        let at = d.template_data_offset as u64;
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(crate::fsops::path(&d.volume_path))
            .map_err(|e| e.to_string())?;
        // The same barrier as every donor write: no write to a file live PAR has sealed, and
        // its verified state is dropped before the bytes change. Held from the comparison on.
        let context = self
            .target_files
            .write_root
            .as_ref()
            .map(|root| root.for_path(crate::fsops::path(&d.volume_path)))
            .ok_or("no write permission for the volume")?;
        let _permit = context.descriptor_permit(&f).map_err(|e| e.to_string())?;
        let have = f.metadata().map_err(|e| e.to_string())?.len();
        let data_at = at;
        let tail_at = at + d.packed as u64;
        if have != tail_at + tail.len() as u64 {
            return Err(format!(
                "the file is {have} bytes, the rebuilt volume {}",
                tail_at + tail.len() as u64
            ));
        }
        let holes = d
            .on_disk_target
            .and_then(|t| self.target_holes.get(t))
            .cloned()
            .unwrap_or_default();
        // Lost bytes behind the part are rebuilt only where the tail holds nothing but the
        // quick-open copy: a recovery record there belongs to the sibling.
        if holes.iter().any(|h| h.size > 0 && h.offset + h.size > tail_at as i64)
            && !crate::deadvolume::rar5_tail_is_rebuilt(&tail)
        {
            return Err("its lost tail holds records that cannot be rebuilt".into());
        }
        let in_hole = |i: u64| {
            holes
                .iter()
                .any(|h| (i as i64) >= h.offset && (i as i64) < h.offset + h.size)
        };
        // What arrived of the volume must match the rebuilt one where both have bytes: a
        // volume laid out otherwise is left alone.
        let mut disk = vec![0u8; CHUNK];
        let mut want = vec![0u8; CHUNK];
        data.seek(SeekFrom::Start(0)).map_err(io("borrowed data"))?;
        let mut pos = 0u64;
        while pos < have {
            let n = (CHUNK as u64).min(have - pos) as usize;
            f.read_exact(&mut disk[..n]).map_err(|e| e.to_string())?;
            // The rebuilt bytes for [pos, pos+n): head, data (from the scratch file), tail.
            for k in 0..n {
                let i = pos + k as u64;
                if i < data_at {
                    want[k] = head[i as usize];
                } else if i >= tail_at {
                    want[k] = tail[(i - tail_at) as usize];
                }
            }
            let (ds, de) = (pos.max(data_at), (pos + n as u64).min(tail_at));
            if ds < de {
                let (a, b) = ((ds - pos) as usize, (de - pos) as usize);
                data.read_exact(&mut want[a..b]).map_err(io("borrowed data"))?;
            }
            if let Some(k) = (0..n).find(|&k| disk[k] != want[k] && !in_hole(pos + k as u64)) {
                return Err(format!(
                    "the rebuilt volume differs from the bytes that arrived at {}",
                    pos + k as u64
                ));
            }
            pos += n as u64;
        }
        // Headers and tail whole; of the data only its holes (the rest arrived and matched).
        context.invalidate_identity();
        let written = (|| -> std::io::Result<()> {
            f.seek(SeekFrom::Start(0))?;
            f.write_all(&head)?;
            for h in &holes {
                let s = (h.offset.max(0) as u64).max(data_at);
                let e = ((h.offset + h.size).max(0) as u64).min(tail_at);
                let mut p = s;
                while p < e {
                    let n = (CHUNK as u64).min(e - p) as usize;
                    data.seek(SeekFrom::Start(p - data_at))?;
                    data.read_exact(&mut buf[..n])?;
                    f.seek(SeekFrom::Start(p))?;
                    f.write_all(&buf[..n])?;
                    p += n as u64;
                }
            }
            f.seek(SeekFrom::Start(tail_at))?;
            f.write_all(&tail)?;
            f.sync_data()
        })();
        if written.is_err() {
            context.invalidate();
        }
        written.map_err(|e| e.to_string())
    }

    /// Writes dead volume `d`, rebuilt as `v` around its scratch file, as a real volume at
    /// its own path (replacing what arrived of it, nothing usable), then removes the scratch
    /// file. Written under a temporary name and renamed into place, so the volume is either
    /// absent or whole.
    fn write_dead_volume(
        &self,
        d: &DeadFill,
        v: &crate::deadvolume::VirtualVolume,
    ) -> Result<(), String> {
        use std::io::{Read, Write};
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let target = crate::fsops::path(&d.volume_path).to_path_buf();
        let dir = target.parent().ok_or("the volume has no folder")?;
        let leaf = target.file_name().ok_or("the volume has no name")?;
        // The same barrier as every donor write, held through the rename: no write to a
        // file live PAR has sealed (certified), none during a live repair.
        let context = self
            .target_files
            .write_root
            .as_ref()
            .map(|root| root.for_path(&target))
            .ok_or("no write permission for the volume")?;
        let _permit = context
            .try_permit()
            .map_err(|blocked| format!("the volume is not writable now ({blocked:?})"))?;
        // Leftovers of an earlier write of this volume (a crash) go first.
        if let Ok(entries) = std::fs::read_dir(dir) {
            let mut suffix = std::ffi::OsString::from("-");
            suffix.push(leaf);
            suffix.push(".tmp");
            let suffix = suffix.to_string_lossy().into_owned();
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with(".rustyget-dead-") && name.ends_with(&suffix) {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
        let mut temp_name = std::ffi::OsString::from(format!(
            ".rustyget-dead-{}-{}-",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        temp_name.push(leaf);
        temp_name.push(".tmp");
        let temp = dir.join(temp_name);
        let written = (|| -> std::io::Result<()> {
            let mut out = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp)?;
            out.write_all(&v.head)?;
            let mut data = std::fs::File::open(&v.data)?.take(v.data_len);
            let copied = std::io::copy(&mut data, &mut out)?;
            if copied != v.data_len {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "borrowed data is short",
                ));
            }
            out.write_all(&v.tail)?;
            out.sync_all()
        })();
        if let Err(e) = written {
            let _ = std::fs::remove_file(&temp);
            return Err(e.to_string());
        }
        // Live PAR drops what it knew of this file.
        context.invalidate_identity();
        if let Err(e) = std::fs::rename(&temp, &target) {
            let _ = std::fs::remove_file(&temp);
            return Err(e.to_string());
        }
        if let Ok(folder) = std::fs::File::open(dir) {
            let _ = folder.sync_all();
        }
        if crate::deadvolume::is_scratch(&v.data) {
            let _ = std::fs::remove_file(&v.data);
        }
        Ok(())
    }

    /// The exact headers and tail of RAR5 dead volume `d`, whose part has checksum `part_crc`,
    /// rebuilt from its sibling's (see [`crate::deadvolume::faithful_frame`]): the sibling's
    /// framing must all be there, and the rebuilt headers as long as the sibling's.
    fn faithful_volume_frame(&self, d: &DeadFill, part_crc: u32) -> Result<(Vec<u8>, Vec<u8>), String> {
        use std::io::{Read, Seek, SeekFrom};
        let path_of = |m: i32| {
            crate::artwritercore::article_writer_format_dest_file_path(
                &self.dest_dir,
                std::path::MAIN_SEPARATOR as u8,
                &self.set_members[m as usize].name,
            )
        };
        fn io(what: &'static str) -> impl Fn(std::io::Error) -> String {
            move |e| format!("{what}: {e}")
        }
        let at = d.template_data_offset as u64;
        let end = at + d.template_packed as u64;
        let mut sibling = std::fs::File::open(crate::fsops::path(&path_of(d.template_member)))
            .map_err(io("sibling volume"))?;
        let sibling_len = sibling.metadata().map_err(io("sibling volume"))?.len();
        if end > sibling_len || sibling_len - end > 1 << 24 {
            return Err("sibling volume changed".into());
        }
        // The sibling's framing is copied: none of it may be a hole of its own.
        let sibling_holes = self
            .member_targets
            .get(d.template_member as usize)
            .filter(|&&t| t >= 0)
            .and_then(|&t| self.target_holes.get(t as usize))
            .map_or(&[][..], |h| h.as_slice());
        if sibling_holes.iter().any(|h| {
            h.size > 0 && (h.offset < at as i64 || h.offset + h.size > end as i64)
        }) {
            return Err("the sibling's headers or tail are not all there".into());
        }
        let mut sib_head = vec![0u8; at as usize];
        sibling.read_exact(&mut sib_head).map_err(io("sibling volume"))?;
        let mut sib_tail = Vec::new();
        sibling.seek(SeekFrom::Start(end)).map_err(io("sibling volume"))?;
        sibling.read_to_end(&mut sib_tail).map_err(io("sibling volume"))?;
        let (head, tail) = crate::deadvolume::faithful_frame(
            5,
            &sib_head,
            &sib_tail,
            d.template_index,
            d.index,
            part_crc,
        )
        .map_err(|e| e.to_string())?;
        if head.len() as u64 != at {
            return Err(format!("rebuilt headers are {} bytes, the sibling's {at}", head.len()));
        }
        Ok((head, tail))
    }

    /// Writes RAR5 dead volume `d`, borrowed whole and handed to direct unpack, as the real
    /// volume at its own path, byte for byte as posted (headers and tail rebuilt exactly from
    /// its sibling's, [`Self::faithful_volume_frame`]), and hands it to the live PAR session
    /// that watches the download, which verifies its slices as if it had downloaded. Live PAR
    /// then covers the whole set and no par-check reads it again after the download; left
    /// under its scratch name only, the volume counted as missing, and the post-job par-check
    /// verified every volume (4.5-5.1 GB read again at 4 GiB) to rebuild it.
    ///
    /// Direct unpack goes on reading the stand-in (its scratch file stays until direct unpack
    /// forgets its holds): its headers may be laid out otherwise. Written under a temporary
    /// name and linked into place, so the volume is either absent or whole, and never over a
    /// file that reached the disk meanwhile (a live repair, say). The one file it is written
    /// into is the empty repair target live PAR's admission created for it (a live repair
    /// that could not run yet keeps it): filled in place under the write permit, which no
    /// live repair runs through, and emptied again if the fill fails. A crash during that
    /// fill leaves a partial volume at its name, which the par-check repairs. Refused for a sibling whose
    /// tail holds more than the quick-open copy (a recovery record). `Ok(true)` when
    /// live PAR took it in, `Ok(false)` when it could not (the par-check verifies it then).
    fn write_live_volume(&self, d: &DeadFill) -> Result<bool, String> {
        use std::io::{Read, Write};
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        const CHUNK: usize = 1 << 20;
        if d.version != 5 || d.last {
            return Err("only a RAR5 volume in front of the last is rebuilt exactly".into());
        }
        if d.packed != d.template_packed {
            return Err("its part is not the size of the sibling's".into());
        }
        let target = crate::fsops::path(&d.volume_path).to_path_buf();
        // Either nothing of the volume is on disk, or only the empty file live PAR's repair
        // admission created to rebuild it into (no slice of it was ever written).
        let empty_target = |target: &std::path::Path| -> Result<Option<std::fs::Metadata>, String> {
            match std::fs::symlink_metadata(target) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Ok(meta) if meta.file_type().is_file() && meta.len() == 0 => Ok(Some(meta)),
                _ => Err("something of it is on disk already".into()),
            }
        };
        empty_target(&target)?;
        let dir = target.parent().ok_or("the volume has no folder")?;
        let leaf = target.file_name().ok_or("the volume has no name")?;
        let context = self
            .target_files
            .write_root
            .as_ref()
            .map(|root| root.for_path(&target))
            .ok_or("no write permission for the volume")?;
        if !context.watched_by_live_par() {
            return Err("no live PAR session reads the download".into());
        }
        let data_path = crate::artwritercore::article_writer_format_dest_file_path(
            &self.dest_dir,
            std::path::MAIN_SEPARATOR as u8,
            &self.set_members[d.member as usize].name,
        );
        let mut data = std::fs::File::open(crate::fsops::path(&data_path))
            .map_err(|e| format!("borrowed data: {e}"))?;
        if data.metadata().map_err(|e| format!("borrowed data: {e}"))?.len() != d.packed as u64 {
            return Err("the borrowed data is not the part's size".into());
        }
        let mut buf = vec![0u8; CHUNK];
        let mut hasher = crc32fast::Hasher::new();
        loop {
            let n = data.read(&mut buf).map_err(|e| format!("borrowed data: {e}"))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let (head, tail) = self.faithful_volume_frame(d, hasher.finalize())?;
        // Nothing arrived of the volume to check the rebuilt frame against: only a tail that
        // holds nothing but the quick-open copy (resealed for this part) is rebuilt exactly.
        // A recovery record there belongs to the sibling.
        if !crate::deadvolume::rar5_tail_is_rebuilt(&tail) {
            return Err("the sibling's tail holds records that cannot be rebuilt".into());
        }
        // The same barrier as every donor write, held through the link and live PAR's
        // reading: no write to a file live PAR has sealed, none during a live repair (one
        // running is waited for: this is the one chance to hand the volume to live PAR).
        let _permit = context
            .permit()
            .map_err(|blocked| format!("the volume is not writable now ({blocked:?})"))?;
        // A live repair waited for may have rebuilt the volume meanwhile: it stays.
        let in_place =
            empty_target(&target).map_err(|_| "the volume reached the disk meanwhile".to_string())?;
        // Leftovers of an earlier write of this volume (a crash) go first.
        if let Ok(entries) = std::fs::read_dir(dir) {
            let mut suffix = std::ffi::OsString::from("-");
            suffix.push(leaf);
            suffix.push(".tmp");
            let suffix = suffix.to_string_lossy().into_owned();
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with(".rustyget-dead-") && name.ends_with(&suffix) {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
        let mut temp_name = std::ffi::OsString::from(format!(
            ".rustyget-dead-{}-{}-",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        temp_name.push(leaf);
        temp_name.push(".tmp");
        let temp = dir.join(temp_name);
        let total = head.len() as u64 + d.packed as u64 + tail.len() as u64;
        let mut fill = |out: &mut std::fs::File| -> std::io::Result<()> {
            use std::io::Seek;
            out.write_all(&head)?;
            data.seek(std::io::SeekFrom::Start(0))?;
            let copied = std::io::copy(&mut (&mut data).take(d.packed as u64), out)?;
            if copied != d.packed as u64 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "borrowed data is short",
                ));
            }
            out.write_all(&tail)?;
            out.sync_all()
        };
        if let Some(meta) = in_place {
            // Live PAR's own empty repair target, no live repair running while the permit is
            // held: filled where it is, never replaced, and only while it is still that empty
            // file.
            use std::os::unix::fs::MetadataExt;
            let mut out = std::fs::OpenOptions::new()
                .write(true)
                .open(&target)
                .map_err(|e| e.to_string())?;
            let now = out.metadata().map_err(|e| e.to_string())?;
            if !now.file_type().is_file()
                || now.len() != 0
                || now.dev() != meta.dev()
                || now.ino() != meta.ino()
            {
                return Err("the volume reached the disk meanwhile".into());
            }
            // A writer that wrote into the file meanwhile (permits are shared) shows as a
            // length other than the volume's: the file is then handed to the par-check.
            let filled = fill(&mut out).and_then(|()| match out.metadata()?.len() {
                len if len == total => Ok(()),
                _ => Err(std::io::Error::other("the file changed while it was filled")),
            });
            if let Err(e) = filled {
                // Back to the empty target live PAR repairs into; if even that fails, live
                // PAR stops trusting the file.
                if out.set_len(0).and_then(|()| out.sync_all()).is_err() {
                    context.invalidate();
                }
                return Err(e.to_string());
            }
            return Ok(context.range_replaced(0, total) && context.watched_by_live_par());
        }
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .and_then(|mut out| fill(&mut out));
        if let Err(e) = written {
            let _ = std::fs::remove_file(&temp);
            return Err(e.to_string());
        }
        // Nothing of the volume ever reached the disk, so live PAR knew nothing of it: the
        // new file is new data to it, not a changed source. Linked into place, never over a
        // file that appeared after all.
        let linked = std::fs::hard_link(&temp, &target);
        let _ = std::fs::remove_file(&temp);
        linked.map_err(|e| e.to_string())?;
        if let Ok(folder) = std::fs::File::open(dir) {
            let _ = folder.sync_all();
        }
        // `range_replaced` also says yes when no session is left to ask.
        Ok(context.range_replaced(0, total) && context.watched_by_live_par())
    }

    /// The scratch file a dead volume's borrowed bytes are written to.
    fn dead_fill_data_path(&self, d: &DeadFill) -> Vec<u8> {
        crate::artwritercore::article_writer_format_dest_file_path(
            &self.dest_dir,
            std::path::MAIN_SEPARATOR as u8,
            &self.set_members[d.member as usize].name,
        )
    }

    /// Whether every dead volume in front of last volume `d` this session borrows into is
    /// borrowed whole: its whole-file checksum takes in their bytes, so it waits for them.
    fn parts_before_borrowed(&self, d: &DeadFill) -> bool {
        d.parts_before.iter().all(|part| match part {
            WholePart::Scratch { member, .. } => self
                .dead_fills
                .iter()
                .find(|f| f.member == *member)
                .and_then(|f| self.target_holes.get(f.target))
                .is_some_and(|h| h.is_empty()),
            _ => true,
        })
    }

    /// The whole inner file's CRC32 for last volume `d`, whose borrowed bytes `own` holds: the
    /// part checksums the volumes in front store, with the CRC32 of the bytes borrowed into
    /// dead ones, chained. Only the borrowed bytes vouch for themselves; every hole patched
    /// into a volume on disk is checked against its original part checksum by the extraction.
    fn whole_file_crc(&self, d: &DeadFill, own: &mut std::fs::File) -> Result<u32, String> {
        use std::io::Read;
        fn hash_file(f: &mut std::fs::File, len: i64) -> Result<crc32fast::Hasher, String> {
            let mut hasher = crc32fast::Hasher::new();
            let mut buf = vec![0u8; 1 << 20];
            let mut total = 0i64;
            loop {
                let n = f.read(&mut buf).map_err(|e| format!("borrowed data: {e}"))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                total += n as i64;
            }
            if total != len {
                return Err(format!("borrowed {total} bytes, expected {len}"));
            }
            Ok(hasher)
        }
        if d.parts_before.len() != d.index {
            return Err("the parts in front of the last volume are not all known".into());
        }
        let mut whole = crc32fast::Hasher::new();
        for part in &d.parts_before {
            let next = match part {
                WholePart::Volume { path, head_len, packed } => {
                    let mut head = vec![0u8; usize::try_from(*head_len).map_err(|_| "head length")?];
                    std::fs::File::open(crate::fsops::path(path))
                        .and_then(|mut f| f.read_exact(&mut head))
                        .map_err(|e| format!("volume in front: {e}"))?;
                    let crc = crate::deadvolume::rar5_part_crc(&head)
                        .ok_or("a volume in front stores no part checksum")?;
                    crc32fast::Hasher::new_with_initial_len(crc, *packed as u64)
                }
                WholePart::Virtual { path } => {
                    let v = crate::postproc::direct_unpack_virtual(self.dead_nzb_id, path)
                        .filter(|v| v.holes.is_empty())
                        .ok_or("a volume in front rebuilt earlier is not complete")?;
                    let mut f = std::fs::File::open(&v.data)
                        .map_err(|e| format!("borrowed data in front: {e}"))?;
                    hash_file(&mut f, v.data_len as i64)?
                }
                WholePart::Scratch { member, packed } => {
                    let path = crate::artwritercore::article_writer_format_dest_file_path(
                        &self.dest_dir,
                        std::path::MAIN_SEPARATOR as u8,
                        &self.set_members[*member as usize].name,
                    );
                    let mut f = std::fs::File::open(crate::fsops::path(&path))
                        .map_err(|e| format!("borrowed data in front: {e}"))?;
                    hash_file(&mut f, *packed)?
                }
            };
            whole.combine(&next);
        }
        whole.combine(&hash_file(own, d.packed)?);
        Ok(whole.finalize())
    }

    /// Rebuilds dead volume `d` around its scratch file. `holes` are the scratch file's ranges
    /// not borrowed yet; with any, the volume is handed over early and needs a RAR5 part
    /// without a part checksum. A RAR5 volume never carries one, so a volume handed over early
    /// and the finished one share their headers (the extraction placed the data by them).
    fn virtual_volume(
        &self,
        d: &DeadFill,
        holes: &[NzbgetRsByteRange],
    ) -> Result<crate::deadvolume::VirtualVolume, String> {
        use std::io::Read;
        let path_of = |m: i32| {
            crate::artwritercore::article_writer_format_dest_file_path(
                &self.dest_dir,
                std::path::MAIN_SEPARATOR as u8,
                &self.set_members[m as usize].name,
            )
        };
        let data_path = path_of(d.member);
        let mut f = std::fs::File::open(crate::fsops::path(&data_path))
            .map_err(|e| format!("borrowed data: {e}"))?;
        // Handed over with holes, the part checksum is not known yet: a RAR5 part goes
        // without one, a RAR 1.5-4 part carries 0, which the persistent session skips
        // (`rar4_unknown_part_crc`). The member checksum in the last volume still checks
        // the whole file.
        let part_crc = if d.last {
            if !holes.is_empty() {
                return Err("a last volume is handed over only once borrowed".into());
            }
            Some(self.whole_file_crc(d, &mut f)?)
        } else if d.version == 5 || !holes.is_empty() {
            let total = f
                .metadata()
                .map_err(|e| format!("borrowed data: {e}"))?
                .len() as i64;
            if total != d.packed {
                return Err(format!("borrowed {total} bytes, expected {}", d.packed));
            }
            None
        } else {
            let mut hasher = crc32fast::Hasher::new();
            let mut buf = vec![0u8; 1 << 20];
            let mut total = 0i64;
            loop {
                let n = f.read(&mut buf).map_err(|e| format!("borrowed data: {e}"))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                total += n as i64;
            }
            if total != d.packed {
                return Err(format!("borrowed {total} bytes, expected {}", d.packed));
            }
            Some(hasher.finalize())
        };
        let template = std::fs::read(crate::fsops::path(&path_of(d.template_member)))
            .map_err(|e| format!("sibling volume: {e}"))?;
        let at = d.template_data_offset as usize;
        let end = at + d.template_packed as usize;
        if end > template.len() {
            return Err("sibling volume changed".into());
        }
        let (head, tail) = crate::deadvolume::synthesize_frame(
            d.version,
            &template[..at],
            &template[end..],
            d.template_index,
            d.index,
            d.packed as u64,
            part_crc,
            d.last,
        )
        .map_err(|e| e.to_string())?;
        crate::deadvolume::check_frame(&head, &tail, d.packed as u64, &d.inner_name, d.last)
            .map_err(|e| e.to_string())?;
        let at = head.len() as u64;
        Ok(crate::deadvolume::VirtualVolume {
            holes: {
                let mut v: Vec<(u64, u64)> = holes
                    .iter()
                    .filter(|h| h.size > 0)
                    .map(|h| (at + h.offset as u64, h.size as u64))
                    .collect();
                v.sort_unstable();
                v
            },
            head,
            data: crate::fsops::path(&data_path).to_path_buf(),
            data_len: d.packed as u64,
            tail,
        })
    }

    /// A hole that lies behind a volume's member data covers container bytes only (the
    /// end-of-archive block): no duplicate in another packing has them. In a volume set those
    /// trailing bytes are normally the same in every volume but the last, so when two other
    /// intact volumes agree on them, they are copied into the damaged volume.
    /// Notes that bytes were rebuilt into a volume (an end block from its siblings, headers
    /// from a template) that need not match the original byte for byte: par2 may count them as
    /// damage although direct unpack reads the volume fine.
    fn note_put_back(&self) {
        if self.dead_nzb_id != 0 {
            crate::postproc::note_volume_end_rebuilt(self.dead_nzb_id);
        }
    }

    fn rebuild_container_tails(
        &mut self,
        env_cell: &std::cell::RefCell<&mut dyn CrossPackDonorEnv>,
    ) {
        for set_idx in 0..self.repair_sets.len() {
            let Some(map) = self.repair_sets[set_idx].map.clone() else {
                continue;
            };
            if map.encrypted() || !self.repair_sets[set_idx].inner_holes.is_empty() {
                continue;
            }
            let members = self.repair_sets[set_idx].set.members.clone();
            if members.len() < 3 {
                continue;
            }
            // Where each member's data ends, and which member holds the end of the inner file.
            let mut data_end = std::collections::BTreeMap::<i32, i64>::new();
            let mut last_member = -1i32;
            let mut last_inner = -1i64;
            for run in map.runs() {
                let end = run.member_offset + run.size;
                let e = data_end.entry(run.member_index).or_insert(0);
                *e = (*e).max(end);
                if run.inner_offset + run.size > last_inner {
                    last_inner = run.inner_offset + run.size;
                    last_member = run.member_index;
                }
            }
            // The archive's last volume is the last member of the set (they are in data
            // order), which is not where the mapped file ends when other files follow it.
            // A map of the volumes on disk so far (the set still downloading) does not reach the
            // end of the inner file: its last member is not the archive's last volume.
            let final_member = if last_inner >= map.inner_size() {
                *members.last().unwrap_or(&-1)
            } else {
                -1
            };
            let tail_of = |this: &Self, m: i32| -> Option<(i64, i64)> {
                let size = this.set_members.get(m as usize)?.size;
                let end = *data_end.get(&m)?;
                (size > end && size - end <= 4096).then_some((end, size - end))
            };
            let holes_of = |this: &Self, m: i32| -> Vec<NzbgetRsByteRange> {
                this.member_targets
                    .get(m as usize)
                    .filter(|&&t| t >= 0)
                    .and_then(|&t| this.target_holes.get(t as usize))
                    .cloned()
                    .unwrap_or_default()
            };
            for &m in &members {
                let holes = holes_of(self, m);
                let Some((tail_at, tail_len)) = tail_of(self, m) else {
                    continue;
                };
                if holes.is_empty() || holes.iter().any(|h| h.offset < tail_at) {
                    continue;
                }
                if m == last_member && m != final_member {
                    // More of the archive follows the mapped file in this volume or a later
                    // one: what trails its data here is not just an end block.
                    continue;
                }
                // Two other intact, non-final volumes with the same tail bytes.
                let mut reference: Option<Vec<u8>> = None;
                let mut agree = false;
                for &other in &members {
                    if other == m
                        || other == last_member
                        || other == final_member
                        || !holes_of(self, other).is_empty()
                    {
                        continue;
                    }
                    let Some((o_at, o_len)) = tail_of(self, other) else {
                        continue;
                    };
                    if o_len != tail_len {
                        continue;
                    }
                    let mut buf = vec![0u8; o_len as usize];
                    let read = {
                        let mut adapter = DiskTargetFileSetAdapter {
                            files: &mut self.target_files,
                            members: &self.set_members,
                            env: env_cell,
                        };
                        adapter.read_file(other, o_at, &mut buf).is_ok()
                    };
                    if !read {
                        continue;
                    }
                    match &reference {
                        None => reference = Some(buf),
                        Some(r) => {
                            agree = *r == buf;
                            break;
                        }
                    }
                }
                let Some(mut tail) = reference.filter(|_| agree) else {
                    continue;
                };
                if m == final_member {
                    // The final volume's end block says "no volume follows".
                    match final_end_block(&tail) {
                        Some(last_tail) => tail = last_tail,
                        None => continue,
                    }
                }
                let written = {
                    let mut adapter = DiskTargetFileSetAdapter {
                        files: &mut self.target_files,
                        members: &self.set_members,
                        env: env_cell,
                    };
                    adapter.write_file(m, tail_at, &tail).is_ok()
                };
                if !written {
                    continue;
                }
                if let Some(&t) = self.member_targets.get(m as usize) {
                    if t >= 0 {
                        if let Some(h) = self.target_holes.get_mut(t as usize) {
                            h.clear();
                        }
                    }
                }
                env_cell.borrow_mut().sync_target_holes(&self.target_holes);
                self.note_put_back();
                let mut msg = b"Rebuilt the end block of ".to_vec();
                msg.extend_from_slice(&self.set_members[m as usize].name);
                msg.extend_from_slice(b" from its sibling volumes");
                env_cell
                    .borrow_mut()
                    .emit_message_bytes(TargetMessageKind::Info, &msg);
            }
        }
    }

    /// Repairs the target's inner holes from a 7z duplicate whose LZMA2 coder stored its
    /// chunks raw (see `sevenzraw`). Returns true when the donor was verified and used.
    fn exec_lzma2_raw_repair(
        &mut self,
        repair_set_idx: usize,
        donor_members: &[SetMember],
        donor_set: &MemberSet,
        donor_sources: &DonorSetSources<'_, '_>,
        donor_info_name: &[u8],
        env_cell: &std::cell::RefCell<&mut dyn CrossPackDonorEnv>,
    ) -> bool {
        let Some(target_map) = self.repair_sets[repair_set_idx].map.clone() else {
            return false;
        };
        if target_map.encrypted() {
            return false;
        }
        let first_donor_name = &donor_members[donor_set.members[0] as usize].name;
        let skip = |env: &std::cell::RefCell<&mut dyn CrossPackDonorEnv>, reason: &[u8]| {
            let mut msg = b"Not borrowing from 7z ".to_vec();
            msg.extend_from_slice(first_donor_name);
            msg.extend_from_slice(b" of duplicate ");
            msg.extend_from_slice(donor_info_name);
            msg.extend_from_slice(b": ");
            msg.extend_from_slice(reason);
            env.borrow_mut()
                .emit_message_bytes(TargetMessageKind::Info, &msg);
        };

        let mut member_sizes = Vec::with_capacity(donor_set.members.len());
        let mut member_bases = Vec::with_capacity(donor_set.members.len());
        let mut total: i64 = 0;
        for &member_index in &donor_set.members {
            let size = donor_sources
                .get_source(member_index)
                .map_or(0, ContentSource::size);
            if size <= 0 {
                return false;
            }
            member_bases.push(total);
            member_sizes.push(size);
            total += size;
        }
        donor_sources.set_fetch_budget(Some(8 + (donor_set.members.len() as i32) * 4));
        let layout = content_mapper_probe_seven_zip_lzma2(
            &donor_set.members,
            &member_sizes,
            |member_index, offset, buf| {
                donor_sources
                    .get_source(member_index)
                    .is_some_and(|src| src.read(offset, buf).is_ok())
            },
        );
        donor_sources.set_fetch_budget(None);
        let layout = match layout {
            Ok(layout) => layout,
            Err(reason) => {
                if reason != "copy-mode 7z" {
                    skip(env_cell, reason.as_bytes());
                }
                return false;
            }
        };
        if layout.inner_size != target_map.inner_size() {
            // The size comes from the 7z header, so this is as sure as a mapped size.
            self.lzma2_other_size = true;
            skip(env_cell, b"its inner file has a different size");
            return false;
        }
        let raw_layout = crate::sevenzraw::Lzma2RawLayout {
            inner_size: layout.inner_size,
            inner_offset_in_folder: layout.inner_offset_in_folder,
            folder_unpack_size: layout.folder_unpack_size,
            pack_size: layout.pack_size,
        };
        if !raw_layout.looks_raw() {
            self.lzma2_compressed_throughout = true;
            skip(
                env_cell,
                b"its LZMA2 data is compressed throughout (no raw chunks to borrow)",
            );
            return false;
        }

        let pack_offset = layout.pack_offset;
        let members = &donor_set.members;
        let source = crate::sevenzraw::Lzma2RawSource::new(
            raw_layout,
            Box::new(move |offset: i64, buf: &mut [u8]| {
                let pieces = composite_to_members(
                    members,
                    &member_bases,
                    &member_sizes,
                    NzbgetRsByteRange {
                        offset: pack_offset + offset,
                        size: buf.len() as i64,
                    },
                );
                let mut cursor = 0usize;
                for piece in pieces {
                    let len = piece.size as usize;
                    if cursor + len > buf.len()
                        || !donor_sources
                            .get_source(piece.member_index)
                            .is_some_and(|src| {
                                src.read(piece.offset, &mut buf[cursor..cursor + len]).is_ok()
                            })
                    {
                        return false;
                    }
                    cursor += len;
                }
                cursor == buf.len()
            }),
        );

        // Fix the alignment in front of every hole, using the bytes the target already has.
        let holes = self.repair_sets[repair_set_idx].inner_holes.clone();
        let original_holes = self.repair_sets[repair_set_idx]
            .original_inner_holes
            .clone();
        let target_valid = |offset: i64, len: i64| {
            !original_holes
                .iter()
                .any(|h| offset < h.offset + h.size && h.offset < offset + len)
        };
        let mut synced = 0usize;
        for hole in &holes {
            if env_cell.borrow_mut().is_stopped() {
                return false;
            }
            let mut read_target = |offset: i64, buf: &mut [u8]| -> bool {
                let mut adapter = DiskTargetFileSetAdapter {
                    files: &mut self.target_files,
                    members: &self.set_members,
                    env: env_cell,
                };
                buf.fill(0);
                let window = NzbgetRsByteRange {
                    offset,
                    size: buf.len() as i64,
                };
                for piece in target_map.map_from_inner(window) {
                    let inner_pos = target_map.map_to_inner(
                        piece.member_index,
                        NzbgetRsByteRange {
                            offset: piece.offset,
                            size: piece.size,
                        },
                    );
                    if inner_pos.len() != 1 || inner_pos[0].offset < offset {
                        return false;
                    }
                    let rel = (inner_pos[0].offset - offset) as usize;
                    let len = piece.size as usize;
                    if rel + len > buf.len() {
                        return false;
                    }
                    // A piece that cannot be read stays zero; `target_valid` keeps holes out.
                    let _ = adapter.read_file(
                        piece.member_index,
                        piece.offset,
                        &mut buf[rel..rel + len],
                    );
                }
                true
            };
            if source.sync_before(hole.offset, &mut read_target, &target_valid) {
                synced += 1;
            }
        }
        if synced == 0 {
            skip(
                env_cell,
                b"no chunk of it matches this release near the damage (different content, or compressed there)",
            );
            return false;
        }

        struct InnerSource<'s, 'a>(&'s crate::sevenzraw::Lzma2RawSource<'a>);
        impl ContentSource for InnerSource<'_, '_> {
            fn size(&self) -> i64 {
                self.0.inner_size()
            }
            fn read(&self, offset: i64, buf: &mut [u8]) -> ReadResult {
                self.0
                    .read_inner(offset, buf)
                    .then_some(())
                    .ok_or(ReadError::Unavailable)
            }
        }
        let inner_source = InnerSource(&source);

        let check = {
            let mut target_adapter = DiskTargetFileSetAdapter {
                files: &mut self.target_files,
                members: &self.set_members,
                env: env_cell,
            };
            self.repair_sets[repair_set_idx].check_donor_inner(
                &inner_source,
                layout.inner_size,
                &mut target_adapter,
            )
        };
        self.note_donor_identity(repair_set_idx, check);
        let verified = self.donor_accepted(repair_set_idx, check);
        if !verified {
            skip(env_cell, b"content identity not confirmed");
            return false;
        }
        donor_sources.take_served_parts();

        let donor_info_str = std::str::from_utf8(donor_info_name).unwrap_or("duplicate");
        let (written, holes_filled, credit_recovery) = {
            let mut target_adapter = DiskTargetFileSetAdapter {
                files: &mut self.target_files,
                members: &self.set_members,
                env: env_cell,
            };
            self.repair_sets[repair_set_idx].patch_from_donor_inner(
                &inner_source,
                &mut target_adapter,
                &mut self.target_holes,
                &self.member_targets,
                &self.set_members,
                &donor_info_str,
            )
        };
        env_cell.borrow_mut().sync_target_holes(&self.target_holes);
        if credit_recovery && written > 0 {
            let recovered_parts = donor_sources.take_served_parts();
            env_cell.borrow_mut().add_recovered(written, holes_filled);
            let mb = stream_repair_bytes_to_mb(written);
            let mut msg = format!("Recovered {mb:.1} MB ({recovered_parts} donor article(s)) of ")
                .into_bytes();
            msg.extend_from_slice(target_map.inner_name_bytes());
            msg.extend_from_slice(b" from duplicate ");
            msg.extend_from_slice(donor_info_name);
            msg.extend_from_slice(b" (7z raw chunks)");
            env_cell
                .borrow_mut()
                .emit_message_bytes(TargetMessageKind::Info, &msg);
        }
        written > 0
    }

    /// Extracts the donor set and lends from its inner file. Returns true when the extraction
    /// finished and none of the extracted files has the inner file's size: the set does not
    /// hold that file. A failed or skipped extraction returns false, as it shows nothing.
    #[allow(clippy::too_many_arguments)]
    fn exec_decompress_repair(
        &mut self,
        repair_set_idx: usize,
        donor_members: &[SetMember],
        donor_set: &MemberSet,
        donor_article_sizes: &[Vec<i32>],
        donor_info_name: &[u8],
        donor_password: &[u8],
        env_cell: &std::cell::RefCell<&mut dyn CrossPackDonorEnv>,
    ) -> bool {
        let set_name = &donor_members[donor_set.members[0] as usize].name;
        let mut main_volume: Option<&[u8]> = None;
        for &member_index in &donor_set.members {
            let member_name = &donor_members[member_index as usize].name;
            if crate::unpack::can_extract_with_zipfast(crate::fsops::path(member_name)) {
                main_volume = Some(member_name);
                break;
            }
        }
        let Some(main_volume) = main_volume else {
            let mut msg = b"Skipping decompression of ".to_vec();
            msg.extend_from_slice(set_name);
            msg.extend_from_slice(b" of duplicate ");
            msg.extend_from_slice(donor_info_name);
            msg.extend_from_slice(b": no extractable main volume");
            env_cell
                .borrow_mut()
                .emit_message_bytes(TargetMessageKind::Info, &msg);
            return false;
        };

        let mut temp_dir: Vec<u8>;
        let mut suffix: i32 = 0;
        loop {
            let candidate_name = format!(".stream-decompress.{suffix}");
            temp_dir = crate::artwritercore::article_writer_format_dest_file_path(
                &self.dest_dir,
                std::path::MAIN_SEPARATOR as u8,
                candidate_name.as_bytes(),
            );
            let mut c_temp = temp_dir.clone();
            c_temp.push(0);
            if let Ok(cstr) = std::ffi::CStr::from_bytes_with_nul(&c_temp) {
                if crate::fsops::create_directory_exclusive(cstr) {
                    break;
                }
            }
            let errno = crate::fsops::last_errno();
            if errno != libc::EEXIST {
                let err_msg = crate::fsops::error_message(errno);
                let mut msg = b"Skipping decompression of ".to_vec();
                msg.extend_from_slice(set_name);
                msg.extend_from_slice(b" of duplicate ");
                msg.extend_from_slice(donor_info_name);
                msg.extend_from_slice(b": could not create ");
                msg.extend_from_slice(&temp_dir);
                msg.extend_from_slice(b": ");
                msg.extend_from_slice(&err_msg);
                env_cell
                    .borrow_mut()
                    .emit_message_bytes(TargetMessageKind::Info, &msg);
                return false;
            }
            suffix += 1;
        }

        struct TempDirGuard {
            dir: Vec<u8>,
        }
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = crate::fsdelete::delete_directory_with_content(
                    &mut crate::fsops::PosixFsOps,
                    &self.dir,
                    std::path::MAIN_SEPARATOR as u8,
                    &mut Vec::new(),
                );
            }
        }
        let _temp_dir_guard = TempDirGuard {
            dir: temp_dir.clone(),
        };

        {
            let mut label = b"Downloading duplicate ".to_vec();
            label.extend_from_slice(donor_info_name);
            env_cell.borrow_mut().set_progress(&label, 0);
        }

        struct MaterializingGuard<'a, 'b> {
            env: &'a std::cell::RefCell<&'b mut dyn CrossPackDonorEnv>,
        }
        impl<'a, 'b> MaterializingGuard<'a, 'b> {
            fn new(env: &'a std::cell::RefCell<&'b mut dyn CrossPackDonorEnv>) -> Self {
                env.borrow_mut().set_materializing(1);
                Self { env }
            }
        }
        impl Drop for MaterializingGuard<'_, '_> {
            fn drop(&mut self) {
                self.env.borrow_mut().set_materializing(-1);
            }
        }
        let _materializing_guard = MaterializingGuard::new(env_cell);

        let file_names: Vec<&[u8]> = donor_members.iter().map(|m| m.name.as_slice()).collect();
        let file_article_counts: Vec<i32> =
            donor_article_sizes.iter().map(|v| v.len() as i32).collect();
        let mut total_bytes: i64 = 0;
        let materialized = {
            let mut client = MaterializeClientAdapter {
                temp_dir: &temp_dir,
                donor_members,
                env: env_cell,
                current_file: None,
                current_path: Vec::new(),
            };
            materialize_donor_set(
                &donor_set.members,
                &file_names,
                &file_article_counts,
                donor_info_name,
                &mut total_bytes,
                &mut client,
            )
        };
        if !materialized {
            let mut msg = b"Skipping decompression of ".to_vec();
            msg.extend_from_slice(set_name);
            msg.extend_from_slice(b" of duplicate ");
            msg.extend_from_slice(donor_info_name);
            msg.extend_from_slice(b": donor not materializable (stopped, incomplete, over the size cap or disk error)");
            env_cell
                .borrow_mut()
                .emit_message_bytes(TargetMessageKind::Info, &msg);
            return false;
        }

        if env_cell.borrow_mut().is_stopped() {
            return false;
        }
        {
            let mut label = b"Decompressing duplicate ".to_vec();
            label.extend_from_slice(donor_info_name);
            env_cell.borrow_mut().set_progress(&label, 0);
        }

        let archive_path_bytes = crate::artwritercore::article_writer_format_dest_file_path(
            &temp_dir,
            std::path::MAIN_SEPARATOR as u8,
            main_volume,
        );
        let extract_dir_bytes = crate::artwritercore::article_writer_format_dest_file_path(
            &temp_dir,
            std::path::MAIN_SEPARATOR as u8,
            b"extracted",
        );
        let archive_path = crate::fsops::path(&archive_path_bytes);
        let extract_dir = crate::fsops::path(&extract_dir_bytes);
        let can_extract = crate::unpack::can_extract_with_zipfast(archive_path);
        let extracted_ok = if can_extract {
            let pw_str = String::from_utf8_lossy(donor_password);
            let mut never_cancel = || false;
            crate::unpack::extract_single_archive_with_zipfast_cancellable(
                archive_path,
                extract_dir,
                &pw_str,
                0,
                |kind, msg| {
                    env_cell.borrow_mut().emit_extractor_log(kind, msg);
                },
                &mut never_cancel,
            )
            .is_ok()
        } else {
            false
        };
        if !extracted_ok {
            let reason: &[u8] = if can_extract {
                b"extraction failed"
            } else {
                b"no extraction tool configured"
            };
            let mut msg = b"Skipping decompression of ".to_vec();
            msg.extend_from_slice(set_name);
            msg.extend_from_slice(b" of duplicate ");
            msg.extend_from_slice(donor_info_name);
            msg.extend_from_slice(b": ");
            msg.extend_from_slice(reason);
            env_cell
                .borrow_mut()
                .emit_message_bytes(TargetMessageKind::Info, &msg);
            return false;
        }

        let (target_inner_size, target_inner_name) = {
            let Some(map) = &self.repair_sets[repair_set_idx].map else {
                return false;
            };
            (map.inner_size(), map.inner_name_bytes().to_vec())
        };
        let (inner_path_bytes, found_symlink, walked_all) =
            pick_extracted_inner(&extract_dir_bytes, target_inner_size, &target_inner_name);
        if found_symlink {
            env_cell
                .borrow_mut()
                .emit_extractor_log(0, "Stream repair: archive contains link");
        }
        if inner_path_bytes.is_empty() {
            let mut msg = b"Skipping decompression of ".to_vec();
            msg.extend_from_slice(set_name);
            msg.extend_from_slice(b" of duplicate ");
            msg.extend_from_slice(donor_info_name);
            msg.extend_from_slice(b": no extracted file matches inner file ");
            msg.extend_from_slice(&target_inner_name);
            env_cell
                .borrow_mut()
                .emit_message_bytes(TargetMessageKind::Info, &msg);
            // Every extracted file was seen and none has the inner file's size.
            return walked_all;
        }

        let Ok(inner_file) = std::fs::File::open(crate::fsops::path(&inner_path_bytes)) else {
            let mut msg = b"Skipping decompression of ".to_vec();
            msg.extend_from_slice(set_name);
            msg.extend_from_slice(b" of duplicate ");
            msg.extend_from_slice(donor_info_name);
            msg.extend_from_slice(b": could not open the extracted file");
            env_cell
                .borrow_mut()
                .emit_message_bytes(TargetMessageKind::Info, &msg);
            return false;
        };
        let inner_size = file_size_bytes(&inner_path_bytes);
        let donor_source = DiskContentSource::new(inner_file, inner_size);

        let check = {
            let mut target_adapter = DiskTargetFileSetAdapter {
                files: &mut self.target_files,
                members: &self.set_members,
                env: env_cell,
            };
            self.repair_sets[repair_set_idx].check_donor_inner(
                &donor_source,
                inner_size,
                &mut target_adapter,
            )
        };
        self.note_donor_identity(repair_set_idx, check);
        let verified = self.donor_accepted(repair_set_idx, check);
        if !verified {
            let mut msg = b"Skipping decompression of ".to_vec();
            msg.extend_from_slice(set_name);
            msg.extend_from_slice(b" of duplicate ");
            msg.extend_from_slice(donor_info_name);
            msg.extend_from_slice(b" for ");
            msg.extend_from_slice(&target_inner_name);
            msg.extend_from_slice(b": content identity not confirmed");
            env_cell
                .borrow_mut()
                .emit_message_bytes(TargetMessageKind::Info, &msg);
            return false;
        }

        let donor_info_str = String::from_utf8_lossy(donor_info_name);
        let (written, holes_filled, credit_recovery) = {
            let mut target_adapter = DiskTargetFileSetAdapter {
                files: &mut self.target_files,
                members: &self.set_members,
                env: env_cell,
            };
            self.repair_sets[repair_set_idx].patch_from_donor_inner(
                &donor_source,
                &mut target_adapter,
                &mut self.target_holes,
                &self.member_targets,
                &self.set_members,
                &donor_info_str,
            )
        };
        env_cell.borrow_mut().sync_target_holes(&self.target_holes);
        if credit_recovery && written > 0 {
            env_cell.borrow_mut().add_recovered(written, holes_filled);
            let mb = stream_repair_bytes_to_mb(written);
            let mut msg = format!("Recovered {mb:.1} MB of ").into_bytes();
            msg.extend_from_slice(&target_inner_name);
            msg.extend_from_slice(b" from duplicate ");
            msg.extend_from_slice(donor_info_name);
            msg.extend_from_slice(b" (decompressed)");
            env_cell
                .borrow_mut()
                .emit_message_bytes(TargetMessageKind::Info, &msg);
        }
        false
    }
}

/// M1 per-file repair target state (`StreamRepairController::RepairTarget` in `StreamRepair.h`).
#[derive(Clone, Debug)]
pub struct M1RepairTarget {
    pub filename: Vec<u8>,
    pub decoded_file_size: i64,
    pub holes: Vec<NzbgetRsByteRange>,
    pub encoded_size: i64,
    pub article_count: i32,
    pub recreated: bool,
    pub donor_set: Vec<u8>,
    pub patch_eligible: bool,
    pub positional_rank: i32,
    pub positional_window: i32,
    pub steps_hash: u64,
}

impl M1RepairTarget {
    #[inline]
    pub fn needs_repair(&self) -> bool {
        !self.holes.is_empty() || self.decoded_file_size <= 0
    }
}

/// Outcome of one donor's attempt at repairing a single target file (`ERepairOutcome`).
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum M1RepairOutcome {
    NoCost = 0,
    Unproductive = 1,
    Productive = 2,
}

/// Callback environment for M1 same-bytes donor repair (`StreamRepairController::ExecRepair`).
pub trait M1DonorEnv {
    fn is_stopped(&self) -> bool;
    fn refresh_live_target_name(&mut self, target_index: usize) -> Option<Vec<u8>>;
    fn begin_member_batch(&mut self, donor_file_index: i32, part_indices: &[i32]);
    fn next_article(&mut self) -> Option<FetchedDonorArticle>;
    fn cancel_remaining(&mut self);
    fn add_progress_bytes(&mut self, bytes: i64);
    fn add_recovered_bytes(&mut self, bytes: i64);
    fn emit_message_bytes(&mut self, kind: TargetMessageKind, text: &[u8]);
}

struct M1MemberBatchClient<'a> {
    env: &'a mut dyn M1DonorEnv,
    donor_file_index: i32,
}

impl DonorBatchClient for M1MemberBatchClient<'_> {
    fn is_stopped(&self) -> bool {
        self.env.is_stopped()
    }

    fn begin_batch(&mut self, part_indices: &[i32]) {
        self.env
            .begin_member_batch(self.donor_file_index, part_indices);
    }

    fn next_article(&mut self) -> Option<FetchedDonorArticle> {
        self.env.next_article()
    }

    fn cancel_remaining(&mut self) {
        self.env.cancel_remaining()
    }
}

struct DiskTargetFileReader<'a> {
    file: &'a mut std::fs::File,
}

impl TargetFileReader for DiskTargetFileReader<'_> {
    fn read_range(&mut self, offset: i64, buf: &mut [u8]) -> std::io::Result<()> {
        read_exact_at(self.file, io_offset(offset)?, buf)
    }
}

const M1_MAX_DONOR_CANDIDATES: i32 = 4;
const M1_MAX_SIBLING_CANDIDATES: i32 = 32;
const M1_MAX_INTACT_PROOF_FILES: i32 = 2;
const M1_DONOR_FAILURE_BAIL: i32 = 5;
const M1_UNPROVEN_DONOR_BAIL: i32 = 2;
/// Files of a duplicate not proven byte-identical yet that the same-bytes pass probes for one
/// damaged file once two probes found donor files of another decoded size than ours: one can
/// be a twin's last volume, two are not a twin (its other files have our sizes), so that
/// duplicate is another packing (soak r0001: 17 files probed per damaged volume of each
/// compressed alt, 76 and 87 MB fetched for nothing), whose container bytes never match; its
/// video is borrowed through the payload map instead. Files of our size that differ say
/// little (a twin under random names in another order, `repostobfuscated`, whose file at our
/// position is probed first), so for a damaged file named by its volume number up to
/// [`M1_MAX_DONOR_CANDIDATES`] of them are probed per duplicate not proven yet: a compressed
/// alt cut to our volume size has every file of our size (soak r0002: 16 files probed for each
/// of two damaged volumes, 0.4x the movie fetched for nothing). Files whose names say nothing
/// are probed up to [`M1_MAX_SIBLING_CANDIDATES`].
const M1_UNPROVEN_CANDIDATES: i32 = 2;

#[allow(clippy::too_many_arguments)]
fn patch_disk_file_from_donor(
    file: &mut std::fs::File,
    target_filename: &[u8],
    write_context: &crate::parlive::SourceWriteContext,
    target_decoded_size: i64,
    target_holes: &mut Vec<NzbgetRsByteRange>,
    donor_file_index: i32,
    donor_ranges: &[NzbgetRsByteRange],
    donor_name: &[u8],
    env: &mut dyn M1DonorEnv,
) -> i32 {
    struct EnvCellAdapter<'a, 'b, 'e> {
        env: &'a std::cell::RefCell<&'b mut (dyn M1DonorEnv + 'e)>,
        donor_file_index: i32,
    }
    impl DonorBatchClient for EnvCellAdapter<'_, '_, '_> {
        fn is_stopped(&self) -> bool {
            self.env.borrow().is_stopped()
        }
        fn begin_batch(&mut self, part_indices: &[i32]) {
            self.env
                .borrow_mut()
                .begin_member_batch(self.donor_file_index, part_indices);
        }
        fn next_article(&mut self) -> Option<FetchedDonorArticle> {
            self.env.borrow_mut().next_article()
        }
        fn cancel_remaining(&mut self) {
            self.env.borrow_mut().cancel_remaining()
        }
    }

    struct DiskPatcherAdapter<'a, 'b, 'e> {
        file: &'a mut std::fs::File,
        target_filename: &'a [u8],
        write_context: &'a crate::parlive::SourceWriteContext,
        env: &'a std::cell::RefCell<&'b mut (dyn M1DonorEnv + 'e)>,
    }
    impl TargetFilePatcher for DiskPatcherAdapter<'_, '_, '_> {
        fn write_range(&mut self, offset: i64, data: &[u8]) -> std::io::Result<()> {
            io_offset(offset)?;
            if self.env.borrow().is_stopped() {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            let io_res = guarded_donor_write(self.file, self.write_context, offset, data);
            if let Err(err) = &io_res {
                let err_msg = write_error_message_bytes(&err);
                let mut msg = b"Could not write to ".to_vec();
                msg.extend_from_slice(self.target_filename);
                msg.extend_from_slice(b" during stream repair: ");
                msg.extend_from_slice(&err_msg);
                self.env
                    .borrow_mut()
                    .emit_message_bytes(TargetMessageKind::Error, &msg);
            }
            io_res
        }

        fn add_progress(&mut self, bytes: i64) {
            self.env.borrow_mut().add_progress_bytes(bytes);
        }

        fn emit_message_bytes(&mut self, kind: TargetMessageKind, text: &[u8]) {
            self.env.borrow_mut().emit_message_bytes(kind, text);
        }
    }

    let env_cell = std::cell::RefCell::new(env);
    let mut batch_client = EnvCellAdapter {
        env: &env_cell,
        donor_file_index,
    };
    let mut patcher = DiskPatcherAdapter {
        file,
        target_filename,
        write_context,
        env: &env_cell,
    };
    let res = patch_from_donor_file(
        target_filename,
        target_decoded_size,
        target_holes,
        donor_ranges,
        donor_name,
        &mut batch_client,
        &mut patcher,
    );
    if res.credit_recovery && res.recovered_parts > 0 {
        env_cell
            .borrow_mut()
            .add_recovered_bytes(res.recovered_bytes);
    }
    res.recovered_parts
}

/// `StreamRepairController::ProveDonorOnIntactFile` (`StreamRepair.h`).
#[allow(clippy::too_many_arguments)]
pub fn prove_donor_on_intact_file(
    dest_dir: &[u8],
    whole_target_idx: usize,
    targets: &[M1RepairTarget],
    member_names: &[&[u8]],
    donor_name: &[u8],
    donor_file_names: &[&[u8]],
    donor_file_sizes: &[i64],
    donor_file_is_par: &[u8],
    donor_has_articles: &[u8],
    donor_steps_hashes: &[u64],
    donor_article_sizes: &[Vec<i32>],
    claimed: &mut [u8],
    donor_set: &[u8],
    env: &mut dyn M1DonorEnv,
) -> bool {
    let whole_target = &targets[whole_target_idx];
    let target_set = volume_set_key(&whole_target.filename);
    let stand_in_idx = select_whole_file_donor(
        base_file_name(&whole_target.filename),
        whole_target.encoded_size,
        whole_target.article_count,
        whole_target.steps_hash,
        donor_set,
        donor_file_names,
        donor_file_sizes,
        donor_file_is_par,
        donor_has_articles,
        claimed,
        donor_steps_hashes,
    );
    if target_set.is_empty() || donor_set.is_empty() || stand_in_idx < 0 {
        return false;
    }

    let target_filenames: Vec<&[u8]> = targets.iter().map(|t| t.filename.as_slice()).collect();
    let mut tried = 0;

    for &member_name in member_names {
        if env.is_stopped() || tried >= M1_MAX_INTACT_PROOF_FILES {
            break;
        }
        let base_name = base_file_name(member_name);
        if !stream_repair_is_intact_proof_member_eligible(
            base_name,
            member_name,
            &target_set,
            &target_filenames,
        ) {
            continue;
        }

        let path_bytes = crate::artwritercore::article_writer_format_dest_file_path(
            dest_dir,
            std::path::MAIN_SEPARATOR as u8,
            member_name,
        );
        let size = file_size_bytes(&path_bytes);
        if size <= 0 {
            continue;
        }
        let Ok(mut file) = std::fs::File::open(crate::fsops::path(&path_bytes)) else {
            continue;
        };
        tried += 1;

        let cand_indices = select_intact_proof_candidates(
            base_name,
            size,
            donor_set,
            stand_in_idx,
            M1_MAX_DONOR_CANDIDATES,
            donor_file_names,
            donor_file_sizes,
            donor_has_articles,
            claimed,
        );
        for cand_idx in cand_indices {
            if env.is_stopped() {
                break;
            }
            let cand_usize = cand_idx as usize;
            let donor_ranges = estimate_donor_ranges(&donor_article_sizes[cand_usize], size);
            if donor_ranges.is_empty() {
                continue;
            }
            let ok = {
                let mut batch_client = M1MemberBatchClient {
                    env,
                    donor_file_index: cand_idx,
                };
                let mut reader = DiskTargetFileReader { file: &mut file };
                verify_donor_file(size, &[], &donor_ranges, &mut batch_client, &mut reader)
            };
            if ok {
                claimed[cand_usize] = 1;
                let mut msg = b"Duplicate ".to_vec();
                msg.extend_from_slice(donor_name);
                msg.extend_from_slice(
                    b" is byte-identical to this release (verified on intact file ",
                );
                msg.extend_from_slice(member_name);
                msg.push(b')');
                env.emit_message_bytes(TargetMessageKind::Info, &msg);
                return true;
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn repair_whole_file_with_context(
    dest_dir: &[u8],
    target: &mut M1RepairTarget,
    donor_name: &[u8],
    donor_file_names: &[&[u8]],
    donor_file_sizes: &[i64],
    donor_file_is_par: &[u8],
    donor_has_articles: &[u8],
    donor_steps_hashes: &[u64],
    donor_article_sizes: &[Vec<i32>],
    claimed: &mut [u8],
    donor_proven: bool,
    env: &mut dyn M1DonorEnv,
    write_root: &crate::parlive::SourceWriteContext,
) -> M1RepairOutcome {
    if env.is_stopped() {
        return M1RepairOutcome::NoCost;
    }
    let write_context = write_root;

    if !donor_proven {
        return M1RepairOutcome::NoCost;
    }
    let donor_idx = select_whole_file_donor(
        base_file_name(&target.filename),
        target.encoded_size,
        target.article_count,
        target.steps_hash,
        &target.donor_set,
        donor_file_names,
        donor_file_sizes,
        donor_file_is_par,
        donor_has_articles,
        claimed,
        donor_steps_hashes,
    );
    if donor_idx < 0 || donor_article_sizes[donor_idx as usize].is_empty() {
        return M1RepairOutcome::NoCost;
    }

    let donor_usize = donor_idx as usize;
    let donor_filename = donor_file_names[donor_usize];
    let sized = {
        let mut batch_client = M1MemberBatchClient {
            env,
            donor_file_index: donor_idx,
        };
        probe_whole_file_donor_size(
            donor_article_sizes[donor_usize].len(),
            target.encoded_size,
            &mut batch_client,
        )
    };
    if env.is_stopped() {
        return M1RepairOutcome::NoCost;
    }
    let Some(decoded_file_size) = sized else {
        let mut msg = b"Skipping file ".to_vec();
        msg.extend_from_slice(donor_filename);
        msg.extend_from_slice(b" of duplicate ");
        msg.extend_from_slice(donor_name);
        msg.extend_from_slice(b" for ");
        msg.extend_from_slice(&target.filename);
        msg.extend_from_slice(b": could not learn the file size from it");
        env.emit_message_bytes(TargetMessageKind::Detail, &msg);
        return M1RepairOutcome::Unproductive;
    };

    let file_path = crate::artwritercore::article_writer_format_dest_file_path(
        dest_dir,
        std::path::MAIN_SEPARATOR as u8,
        &target.filename,
    );
    let os_path = crate::fsops::path(&file_path);
    let write_context = write_context.for_path(os_path);
    // A whole-file recreation is an independent source replacement, including
    // when a PAR index has not arrived yet. Preserve ordinary donor fallback.
    write_context.invalidate_identity();
    if std::fs::metadata(os_path).is_ok() {
        let existing = file_size_bytes(&file_path);
        if existing != decoded_file_size && existing != 0 {
            let mut msg = b"Could not recreate ".to_vec();
            msg.extend_from_slice(&file_path);
            msg.extend_from_slice(b": file already exists");
            env.emit_message_bytes(TargetMessageKind::Warning, &msg);
            return M1RepairOutcome::NoCost;
        }
        let mut msg = b"Recreating ".to_vec();
        msg.extend_from_slice(&file_path);
        msg.extend_from_slice(b" again: an earlier recreation was cut short");
        env.emit_message_bytes(TargetMessageKind::Info, &msg);
        if write_context
            .perform_io(|| std::fs::remove_file(os_path))
            .is_err()
        {
            return M1RepairOutcome::NoCost;
        }
    }

    let mut c_path_buf = file_path.clone();
    c_path_buf.push(0);
    let mut errmsg = Vec::new();
    let alloc_ok = write_context
        .perform_io(|| {
            if std::ffi::CStr::from_bytes_with_nul(&c_path_buf)
                .ok()
                .is_some_and(|path| {
                    crate::fsops::allocate_file(path, decoded_file_size, &mut errmsg)
                })
            {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        })
        .is_ok();
    if !alloc_ok {
        let mut msg = b"Could not recreate ".to_vec();
        msg.extend_from_slice(&file_path);
        msg.extend_from_slice(b": ");
        msg.extend_from_slice(&errmsg);
        env.emit_message_bytes(TargetMessageKind::Warning, &msg);
        return M1RepairOutcome::NoCost;
    }

    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(os_path)
    {
        Ok(f) => f,
        Err(err) => {
            let errno = err.raw_os_error().unwrap_or_else(crate::fsops::last_errno);
            let err_msg = crate::fsops::error_message(errno);
            let mut msg = b"Could not open ".to_vec();
            msg.extend_from_slice(&file_path);
            msg.extend_from_slice(b" for stream repair: ");
            msg.extend_from_slice(&err_msg);
            env.emit_message_bytes(TargetMessageKind::Warning, &msg);
            let _ = write_context.perform_io(|| std::fs::remove_file(os_path));
            return M1RepairOutcome::NoCost;
        }
    };

    {
        let mut msg = b"Recreating ".to_vec();
        msg.extend_from_slice(&target.filename);
        msg.extend_from_slice(b" (no article of the file was available) from file ");
        msg.extend_from_slice(donor_filename);
        msg.extend_from_slice(b" of duplicate ");
        msg.extend_from_slice(donor_name);
        env.emit_message_bytes(TargetMessageKind::Info, &msg);
    }

    target.decoded_file_size = decoded_file_size;
    target.holes = vec![NzbgetRsByteRange {
        offset: 0,
        size: decoded_file_size,
    }];
    claimed[donor_usize] = 1;

    let donor_ranges = estimate_donor_ranges(&donor_article_sizes[donor_usize], decoded_file_size);
    let recovered_parts = patch_disk_file_from_donor(
        &mut file,
        &target.filename,
        &write_context,
        decoded_file_size,
        &mut target.holes,
        donor_idx,
        &donor_ranges,
        donor_name,
        env,
    );
    drop(file);

    if recovered_parts == 0 {
        let _ = write_context.perform_io(|| std::fs::remove_file(os_path));
        target.decoded_file_size = 0;
        target.holes.clear();
        return M1RepairOutcome::Unproductive;
    }

    target.recreated = true;
    M1RepairOutcome::Productive
}

#[allow(clippy::too_many_arguments)]
fn repair_file_with_context(
    dest_dir: &[u8],
    live_mode: bool,
    target_idx: usize,
    targets: &mut [M1RepairTarget],
    donor_name: &[u8],
    donor_file_names: &[&[u8]],
    donor_file_sizes: &[i64],
    donor_file_is_par: &[u8],
    donor_has_articles: &[u8],
    donor_steps_hashes: &[u64],
    donor_article_sizes: &[Vec<i32>],
    claimed: &mut [u8],
    verified: &mut bool,
    donor_proven: bool,
    cap_on_other_size: bool,
    env: &mut dyn M1DonorEnv,
    write_root: &crate::parlive::SourceWriteContext,
) -> M1RepairOutcome {
    if env.is_stopped() {
        return M1RepairOutcome::NoCost;
    }
    let write_context = write_root;

    if targets[target_idx].decoded_file_size <= 0 {
        return repair_whole_file_with_context(
            dest_dir,
            &mut targets[target_idx],
            donor_name,
            donor_file_names,
            donor_file_sizes,
            donor_file_is_par,
            donor_has_articles,
            donor_steps_hashes,
            donor_article_sizes,
            claimed,
            donor_proven,
            env,
            write_root,
        );
    }

    if live_mode {
        if let Some(refreshed) = env.refresh_live_target_name(target_idx) {
            if !refreshed.is_empty() {
                targets[target_idx].filename = refreshed;
            }
        }
    }

    let file_path = crate::artwritercore::article_writer_format_dest_file_path(
        dest_dir,
        std::path::MAIN_SEPARATOR as u8,
        &targets[target_idx].filename,
    );
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(crate::fsops::path(&file_path))
    {
        Ok(f) => f,
        Err(err) => {
            let errno = err.raw_os_error().unwrap_or_else(crate::fsops::last_errno);
            let err_msg = crate::fsops::error_message(errno);
            let mut msg = b"Could not open ".to_vec();
            msg.extend_from_slice(&file_path);
            msg.extend_from_slice(b" for stream repair: ");
            msg.extend_from_slice(&err_msg);
            env.emit_message_bytes(TargetMessageKind::Warning, &msg);
            return M1RepairOutcome::NoCost;
        }
    };

    let candidates = {
        let target = &targets[target_idx];
        select_donor_candidates(
            base_file_name(&target.filename),
            target.decoded_file_size,
            target.positional_rank,
            target.positional_window,
            M1_MAX_SIBLING_CANDIDATES,
            target.steps_hash,
            donor_file_names,
            donor_file_sizes,
            donor_file_is_par,
            donor_has_articles,
            claimed,
            donor_steps_hashes,
        )
    };

    let mut patched = false;
    let mut spent_fetches = false;
    let mut probed = 0i32;
    let size_mismatches_before = m1_size_mismatches();
    // A volume named by its number (part03.rar, .003) has its counterpart at its own position,
    // probed first: past a few more, a duplicate not proven is another packing. A name that says
    // nothing (`repostobfuscated`) gives no position, so its twin may be anywhere.
    let numbered = !matches!(
        parse_member_name(base_file_name(&targets[target_idx].filename)).0,
        Scheme::None
    );

    for cand_idx in candidates {
        if env.is_stopped() || targets[target_idx].holes.is_empty() {
            break;
        }
        if *verified && probed >= M1_MAX_DONOR_CANDIDATES {
            break;
        }
        if cap_on_other_size
            && ((numbered && probed >= M1_MAX_DONOR_CANDIDATES)
                || (probed >= M1_UNPROVEN_CANDIDATES
                    && m1_size_mismatches() >= size_mismatches_before + 2))
        {
            break;
        }

        let cand_usize = cand_idx as usize;
        let decoded_file_size = targets[target_idx].decoded_file_size;
        let donor_ranges =
            estimate_donor_ranges(&donor_article_sizes[cand_usize], decoded_file_size);
        if donor_ranges.is_empty() {
            continue;
        }
        spent_fetches = true;
        probed += 1;

        let ok = {
            let mut batch_client = M1MemberBatchClient {
                env,
                donor_file_index: cand_idx,
            };
            let mut reader = DiskTargetFileReader { file: &mut file };
            verify_donor_file(
                decoded_file_size,
                &targets[target_idx].holes,
                &donor_ranges,
                &mut batch_client,
                &mut reader,
            )
        };
        if !ok {
            let kind = if probed <= M1_MAX_DONOR_CANDIDATES {
                TargetMessageKind::Info
            } else {
                TargetMessageKind::Detail
            };
            let mut msg = b"Skipping file ".to_vec();
            msg.extend_from_slice(donor_file_names[cand_usize]);
            msg.extend_from_slice(b" of duplicate ");
            msg.extend_from_slice(donor_name);
            msg.extend_from_slice(b" for ");
            msg.extend_from_slice(&targets[target_idx].filename);
            msg.extend_from_slice(b": content identity not confirmed");
            env.emit_message_bytes(kind, &msg);
            continue;
        }

        *verified = true;
        claimed[cand_usize] = 1;
        let target = &mut targets[target_idx];
        let recovered_parts = patch_disk_file_from_donor(
            &mut file,
            &target.filename,
            &write_context.for_path(crate::fsops::path(&file_path)),
            target.decoded_file_size,
            &mut target.holes,
            cand_idx,
            &donor_ranges,
            donor_name,
            env,
        );
        patched |= recovered_parts > 0;
    }

    if patched {
        M1RepairOutcome::Productive
    } else if spent_fetches {
        M1RepairOutcome::Unproductive
    } else {
        M1RepairOutcome::NoCost
    }
}

/// Duplicates found not to be byte-identical file for file, per download directory, so
/// later repair passes of the same download skip the same-bytes probes for them.
static M1_NOT_SAME_BYTES: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashSet<(Vec<u8>, Vec<u8>)>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashSet::new()));

thread_local! {
    /// Probes of the current thread that compared donor bytes against ours and found them
    /// different: a confirmed mismatch, unlike a probe that could not be fetched.
    static M1_CONFIRMED_MISMATCHES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// Those of them whose donor file has another decoded size than ours.
    static M1_SIZE_MISMATCHES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn m1_size_mismatches() -> u64 {
    M1_SIZE_MISMATCHES.with(|c| c.get())
}

fn m1_confirmed_mismatches() -> u64 {
    M1_CONFIRMED_MISMATCHES.with(|c| c.get())
}

fn m1_known_not_same_bytes(dest_dir: &[u8], donor_info_name: &[u8]) -> bool {
    M1_NOT_SAME_BYTES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&(dest_dir.to_vec(), donor_info_name.to_vec()))
}

/// Per download directory and duplicate: the damaged files whose same-bytes probes of the
/// duplicate found different bytes (see [`process_m1_donor`]), and whether a file of it was
/// proven byte-identical.
#[derive(Default)]
struct M1DonorMemo {
    mismatched: std::collections::BTreeSet<Vec<u8>>,
    same: bool,
}

static M1_DONOR_MEMO: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<(Vec<u8>, Vec<u8>), M1DonorMemo>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

fn with_m1_memo<R>(dest_dir: &[u8], donor_info_name: &[u8], f: impl FnOnce(&mut M1DonorMemo) -> R) -> R {
    let mut map = M1_DONOR_MEMO.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() > 4096 {
        map.clear();
    }
    f(map.entry((dest_dir.to_vec(), donor_info_name.to_vec())).or_default())
}

/// Records `target` as a damaged file without a byte-identical match in the duplicate; returns
/// how many such files it has now (0 once a file of it was proven byte-identical).
fn m1_note_mismatched_target(dest_dir: &[u8], donor_info_name: &[u8], target: &[u8]) -> usize {
    with_m1_memo(dest_dir, donor_info_name, |m| {
        if m.same {
            return 0;
        }
        m.mismatched.insert(target.to_vec());
        m.mismatched.len()
    })
}

fn m1_known_same_bytes(dest_dir: &[u8], donor_info_name: &[u8]) -> bool {
    M1_DONOR_MEMO
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&(dest_dir.to_vec(), donor_info_name.to_vec()))
        .is_some_and(|m| m.same)
}

fn m1_mark_same_bytes(dest_dir: &[u8], donor_info_name: &[u8]) {
    with_m1_memo(dest_dir, donor_info_name, |m| {
        m.same = true;
        m.mismatched.clear();
    });
}

fn m1_mark_not_same_bytes(dest_dir: &[u8], donor_info_name: &[u8]) {
    let mut set = M1_NOT_SAME_BYTES.lock().unwrap_or_else(|e| e.into_inner());
    if set.len() > 4096 {
        set.clear();
    }
    set.insert((dest_dir.to_vec(), donor_info_name.to_vec()));
}

/// Runs the two-round M1 same-bytes donor pass across `targets` for one duplicate posting
/// (`StreamRepairController::ExecRepair` in `StreamRepair.h`).
#[allow(clippy::too_many_arguments)]
pub fn process_m1_donor(
    dest_dir: &[u8],
    live_mode: bool,
    targets: &mut [M1RepairTarget],
    member_names: &[&[u8]],
    donor_info_name: &[u8],
    donor_file_names: &[&[u8]],
    donor_file_sizes: &[i64],
    donor_file_is_par: &[u8],
    donor_file_steps_hashes: &[u64],
    donor_article_sizes: &[Vec<i32>],
    known_twin: bool,
    env: &mut dyn M1DonorEnv,
) {
    if env.is_stopped() {
        return;
    }
    let root = crate::fsops::path(dest_dir);
    let Ok(write_root) = crate::parlive::donor_write_context(root, root) else {
        return;
    };

    let donor_has_articles: Vec<u8> = donor_article_sizes
        .iter()
        .map(|a| u8::from(!a.is_empty()))
        .collect();
    if m1_known_not_same_bytes(dest_dir, donor_info_name) {
        // An earlier pass over this download already found that this duplicate's files are
        // not byte-identical to ours (a different packing): do not probe them again, the
        // cross-packing repair uses it.
        return;
    }
    let mut claimed = vec![0u8; donor_file_names.len()];
    let mut proven_sets = std::collections::BTreeSet::<(Vec<u8>, Vec<u8>)>::new();
    let mut disproven_sets = std::collections::BTreeSet::<(Vec<u8>, Vec<u8>)>::new();
    let mut consecutive_failures = 0i32;
    // A twin (TwinCheck's label, or the same par2 file list) holds the download's files: its
    // files are probed as many as before, and its mismatches never write it off.
    let mut donor_proven = known_twin;
    let mismatches_before = m1_confirmed_mismatches();

    for round in 0..2 {
        for target_idx in 0..targets.len() {
            if env.is_stopped() {
                break;
            }
            let whole_file = targets[target_idx].decoded_file_size <= 0;
            if !targets[target_idx].patch_eligible
                || !targets[target_idx].needs_repair()
                || (whole_file != (round == 1))
            {
                continue;
            }

            let mut set_proven = false;
            if whole_file {
                let our_set = volume_set_key(&targets[target_idx].filename);
                let mut donor_sets = std::collections::BTreeSet::<Vec<u8>>::new();
                for &df_name in donor_file_names {
                    let key = volume_set_key(df_name);
                    if !key.is_empty() {
                        donor_sets.insert(key);
                    }
                }
                for their_set in donor_sets {
                    if our_set.is_empty() || env.is_stopped() {
                        break;
                    }
                    if select_whole_file_donor(
                        base_file_name(&targets[target_idx].filename),
                        targets[target_idx].encoded_size,
                        targets[target_idx].article_count,
                        targets[target_idx].steps_hash,
                        &their_set,
                        donor_file_names,
                        donor_file_sizes,
                        donor_file_is_par,
                        &donor_has_articles,
                        &claimed,
                        donor_file_steps_hashes,
                    ) < 0
                    {
                        continue;
                    }
                    let pair = (our_set.clone(), their_set.clone());
                    if disproven_sets.contains(&pair) {
                        continue;
                    }
                    if proven_sets.contains(&pair)
                        || prove_donor_on_intact_file(
                            dest_dir,
                            target_idx,
                            targets,
                            member_names,
                            donor_info_name,
                            donor_file_names,
                            donor_file_sizes,
                            donor_file_is_par,
                            &donor_has_articles,
                            donor_file_steps_hashes,
                            donor_article_sizes,
                            &mut claimed,
                            &their_set,
                            env,
                        )
                    {
                        proven_sets.insert(pair);
                        targets[target_idx].donor_set = their_set;
                        set_proven = true;
                        break;
                    }
                    disproven_sets.insert(pair);
                }
                if !set_proven {
                    continue;
                }
            }

            let claimed_before = claimed.clone();
            let mut verified = false;
            let mismatches_at_target = m1_confirmed_mismatches();
            let cap_on_other_size = !(donor_proven || m1_known_same_bytes(dest_dir, donor_info_name));
            let outcome = repair_file_with_context(
                dest_dir,
                live_mode,
                target_idx,
                targets,
                donor_info_name,
                donor_file_names,
                donor_file_sizes,
                donor_file_is_par,
                &donor_has_articles,
                donor_file_steps_hashes,
                donor_article_sizes,
                &mut claimed,
                &mut verified,
                set_proven,
                cap_on_other_size,
                env,
                &write_root,
            );
            donor_proven |= verified;
            if verified {
                m1_mark_same_bytes(dest_dir, donor_info_name);
            }
            // Damaged files whose probes of this duplicate compared different bytes count
            // across repair runs (each dead volume starts a run of its own): the second one
            // marks it a different packing for the rest of the download, as within one run.
            if outcome == M1RepairOutcome::Unproductive
                && !donor_proven
                && m1_confirmed_mismatches() > mismatches_at_target
                && m1_note_mismatched_target(dest_dir, donor_info_name, &targets[target_idx].filename)
                    >= M1_UNPROVEN_DONOR_BAIL as usize
            {
                m1_mark_not_same_bytes(dest_dir, donor_info_name);
                let mut msg = b"Skipping remaining files for duplicate ".to_vec();
                msg.extend_from_slice(donor_info_name);
                msg.extend_from_slice(b" (damaged files of this download without a byte-identical match in it)");
                env.emit_message_bytes(TargetMessageKind::Info, &msg);
                return;
            }
            if verified {
                let our_set = volume_set_key(&targets[target_idx].filename);
                if !our_set.is_empty() {
                    for (m_idx, &is_c) in claimed.iter().enumerate() {
                        if is_c != 0 && claimed_before[m_idx] == 0 {
                            let their_set = volume_set_key(donor_file_names[m_idx]);
                            if !their_set.is_empty() {
                                proven_sets.insert((our_set.clone(), their_set));
                            }
                        }
                    }
                }
            }
            let (new_failures, should_bail) = eval_donor_outcome_bail(
                outcome as i32,
                M1RepairOutcome::Productive as i32,
                M1RepairOutcome::Unproductive as i32,
                donor_proven,
                consecutive_failures,
                M1_DONOR_FAILURE_BAIL,
                M1_UNPROVEN_DONOR_BAIL,
            );
            consecutive_failures = new_failures;
            if should_bail {
                // Remember the duplicate as a different packing only when a probe really
                // compared different bytes: probes that could not be fetched prove nothing
                // and must not exclude it from later passes.
                if !donor_proven && m1_confirmed_mismatches() > mismatches_before {
                    m1_mark_not_same_bytes(dest_dir, donor_info_name);
                }
                let mut msg = b"Skipping remaining files for duplicate ".to_vec();
                msg.extend_from_slice(donor_info_name);
                msg.extend_from_slice(
                    format!(
                        " ({consecutive_failures} consecutive files without a byte-identical match)"
                    )
                    .as_bytes(),
                );
                env.emit_message_bytes(TargetMessageKind::Info, &msg);
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same-bytes pass drops a duplicate after two damaged files of the download found no
    /// byte-identical file in it, counted across repair runs; a proven match clears the count.
    #[test]
    fn m1_mismatched_files_count_across_runs_until_a_match() {
        let dest = b"/tmp/m1memo-test-dest".as_slice();
        let donor = b"Donor.Copy".as_slice();
        assert_eq!(m1_note_mismatched_target(dest, donor, b"a.part07.rar"), 1);
        assert_eq!(m1_note_mismatched_target(dest, donor, b"a.part07.rar"), 1, "the same file again");
        assert_eq!(m1_note_mismatched_target(dest, donor, b"a.part09.rar"), 2);
        assert!(!m1_known_same_bytes(dest, donor));
        m1_mark_same_bytes(dest, donor);
        assert!(m1_known_same_bytes(dest, donor));
        assert_eq!(m1_note_mismatched_target(dest, donor, b"a.part11.rar"), 0);
    }

    /// A restart for a dying download is tried only when the queue keeps it to borrow and its
    /// lost video bytes are the tail of what arrived: one run (gaps under a MiB joined) reaching
    /// the arrived end.
    #[test]
    fn dying_at_frontier_needs_kept_download_and_one_tail_run() {
        let r = |offset, size| NzbgetRsByteRange { offset, size };
        const MB: i64 = 1 << 20;
        // A volume died part way: everything from 40 MB to the arrived end (50 MB) is lost,
        // with one article that came between failed ones.
        let tail = [r(40 * MB, 4 * MB), r(44 * MB + 300_000, 6 * MB - 300_000)];
        assert!(holes_die_at_frontier(true, &tail, 50 * MB));
        // The same holes, but the queue does not keep the download to borrow: no restart.
        assert!(!holes_die_at_frontier(false, &tail, 50 * MB));
        // A lone hole with data after it is left to range donors and par2.
        assert!(!holes_die_at_frontier(true, &[r(10 * MB, MB)], 50 * MB));
        // Two runs more than a MiB apart are no tail, even when the second reaches the end.
        assert!(!holes_die_at_frontier(true, &[r(10 * MB, MB), r(45 * MB, 5 * MB)], 50 * MB));
        // No holes: nothing to restart for.
        assert!(!holes_die_at_frontier(true, &[], 50 * MB));
    }

    /// An earlier run's restart outcome is reused while downloading either way; after the
    /// download only a restart that covers every hole left is reused, and a refusal is not (the
    /// backup is downloaded and extracted whole instead).
    #[test]
    fn earlier_restart_reused_after_download_only_when_it_covers_every_hole() {
        // While downloading: a restart and a refusal both stand.
        assert!(earlier_restart_reusable(Some(1000), false, Some(10)));
        assert!(earlier_restart_reusable(None, false, Some(10)));
        // After the download: a refusal is never reused.
        assert!(!earlier_restart_reusable(None, true, Some(10)));
        assert!(!earlier_restart_reusable(None, true, None));
        // After the download: a restart from 1000 covers holes at or after 1000 only.
        assert!(earlier_restart_reusable(Some(1000), true, Some(1000)));
        assert!(earlier_restart_reusable(Some(1000), true, Some(5000)));
        assert!(earlier_restart_reusable(Some(1000), true, None));
        assert!(!earlier_restart_reusable(Some(1000), true, Some(999)));
        assert!(!earlier_restart_reusable(Some(1000), true, Some(-1)));
    }

    /// The UI showed "978 MB borrowed, 0 holes" for cross-packing passes: a
    /// hole they close completely counts, one filled in part does not.
    #[test]
    fn holes_closed_counts_only_holes_filled_completely() {
        let r = |offset, size| NzbgetRsByteRange { offset, size };
        let before = vec![vec![r(0, 10), r(20, 10), r(40, 10)], vec![r(5, 5)]];
        let after = vec![vec![r(25, 5)], vec![]];
        assert_eq!(holes_closed(&before, &after), 3, "0..10, 40..50 and the second file's hole");
        assert_eq!(holes_closed(&before, &before), 0);
        assert_eq!(holes_closed(&before, &[]), 4);
    }

    #[test]
    fn holes_across_consecutive_dead_volumes_are_handed_over_one_volume_at_a_time() {
        let mut map = ContentMap::default();
        for (m, at) in [(0, 0i64), (1, 100), (2, 200)] {
            map.runs_mut().push(NzbgetRsContentRun {
                inner_offset: at,
                member_index: m,
                member_offset: 10,
                size: 100,
            });
        }
        let r = |offset, size| NzbgetRsByteRange { offset, size };
        let data = RepairSetData {
            set: MemberSet { format: MemberFormat::Rar, members: vec![0, 1, 2] },
            map: Some(map),
            // One hole over volumes 2 and 3 (coalesced), one inside volume 1.
            inner_holes: vec![r(20, 10), r(150, 120)],
            original_inner_holes: Vec::new(),
            skip_reason: String::new(),
            want: None,
        };
        assert_eq!(
            data.holes_by_first_member(),
            vec![vec![r(20, 10)], vec![r(150, 50)], vec![r(200, 70)]]
        );
    }

    fn r(offset: i64, size: i64) -> NzbgetRsByteRange {
        NzbgetRsByteRange { offset, size }
    }

    #[test]
    fn rar_part_number_counts_old_style_volumes_and_names_them_again() {
        for (name, n) in [
            ("Show.rar", 1),
            ("Show.r00", 2),
            ("Show.R07", 9),
            ("Show.r99", 101),
            ("Show.s00", 102),
            ("Show.s99", 201),
        ] {
            assert!(rar_part_number(name.as_bytes()).is_none(), "{name}");
            let (prefix, k, width, suffix) = rar_set_number(name.as_bytes()).unwrap();
            assert_eq!((prefix.as_slice(), k, width), (b"Show.".as_slice(), n, 0), "{name}");
            let again = rar_part_name(&prefix, k, width, &suffix).unwrap();
            assert!(again.eq_ignore_ascii_case(name.as_bytes()), "{name}");
        }
        let (prefix, k, width, suffix) = rar_set_number(b"Show.part007.rar").unwrap();
        assert_eq!((prefix.as_slice(), k, width, suffix.as_slice()), (b"Show.part".as_slice(), 7, 3, b".rar".as_slice()));
        assert_eq!(rar_part_name(&prefix, 12, width, &suffix).unwrap(), b"Show.part012.rar");
        assert_eq!(rar_part_name(b"Show.", 202, 0, b""), None);
        for name in ["Show.mkv", "Show.r0", "Show.r001", "Show.t00", ".r00", ".rar", "Show.rxx"] {
            assert!(rar_set_number(name.as_bytes()).is_none(), "{name}");
        }
    }

    #[test]
    fn head_lost_only_when_a_hole_starts_the_volume() {
        assert!(head_was_lost(Some(&vec![r(0, 100), r(500, 10)])));
        assert!(head_was_lost(Some(&vec![r(500, 10), r(0, 100)])));
        assert!(!head_was_lost(Some(&vec![r(1, 100)])));
        assert!(!head_was_lost(Some(&vec![r(0, 0)])));
        assert!(!head_was_lost(None));
    }

    #[test]
    fn seed_head_lost_copies_the_data_and_leaves_its_holes() {
        let dir = std::env::temp_dir().join(format!("seed-head-lost-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let volume: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let vpath = dir.join("Show.part07.rar");
        let spath = dir.join("scratch");
        std::fs::write(&vpath, &volume).unwrap();
        let bytes = |p: &std::path::Path| p.to_str().unwrap().as_bytes().to_vec();
        let plan = crate::deadvolume::Plan {
            index: 6,
            template: 5,
            inner_offset: 6000,
            packed_size: 900,
            data_offset: 80,
            last: false,
        };
        // Lost: the headers and the data's first 20 bytes, one range in the middle, and a
        // range in the tail (not part of the data).
        let holes = vec![r(0, 100), r(400, 50), r(990, 10)];
        let fresh = |path: &std::path::Path| {
            std::fs::File::create(path).unwrap().set_len(900).unwrap();
        };
        fresh(&spath);
        let left = seed_head_lost(&bytes(&vpath), 1000, 1000, &bytes(&spath), &plan, Some(&holes))
            .expect("seeded");
        assert_eq!(left, vec![r(0, 20), r(320, 50)]);
        assert_eq!(std::fs::read(&spath).unwrap(), volume[80..980].to_vec());
        // A volume of another size than its sibling may hold its data elsewhere.
        fresh(&spath);
        assert!(seed_head_lost(&bytes(&vpath), 1000, 1004, &bytes(&spath), &plan, Some(&holes)).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Archives written by 7-Zip 23.01 with `-m0=Copy -pSecret1`: `he` also with `-mhe=on`.
    const SZ_HE: &str = "377abcaf271c0004b6f2d43ab0000000000000002e00000000000000cb975426041ccf24954be508b54a6c3b949c3d9d8c78b7284e30cd97d67a61e0675bc3d25598c57a696320fb1f934ec8321442c118a6df7927424d4505e4eb332355ad20e6d69418d4d6a36f501ac368154e9433c1009cb91344c44fad3fb385b8afaae0c4d50d7bddd1f8e0c278d5f1a4532aa2be5a02b8bf471ebccdf19f6e4783ce78b16aa1f1752e8c89b4a1ce30b7ead0de0f6640f29f781c45d22e51e09442f96a4573a7343de8f10f74e231f665a8b5e917064001097000070b0100012406f1070112530fa36177ed75b5c1f9aab2f5b0143fbd650c6a0a01022eb6280000";
    const SZ_DATA: &str = "377abcaf271c00042be7c0c240000000000000006a00000000000000e36627d27b2fedbcd27e1f170a2725d1240202c9a2dc1c8c816972debc167e0a94ec5a7e89788623b6be42fc18f136b753907df4ebc164be0b9411aa901503d9a16b3e520104060001094000070b0100022406f1070112530f03ebd43d4eb77d163944619ceb8aab85010001000c353500080a01e2524d3e0000050119030000001115006d006f007600690065002e006d006b0076000000140a010037bf87cc7a74dd01150601002080a4810000";
    const SZ_EVEN: &str = "377abcaf271c000493f47ed130000000000000006a00000000000000cd0a16875a413a24c7f0de4fa48282bbcf0a8ea169ae0b08f02c3cc6d7705f5334d3e587db7b5a075f7d044ae28ebd5b05f0d00c0104060001093000070b0100022406f1070112530f7f9efbfccbbc9233ba0daa734b94232a010001000c303000080a01d89dc93b0000050119030000001113006500760065006e002e006d006b00760000001900140a0100febf87cc7a74dd01150601002080a4810000";

    fn sz_unhex(hex: &str) -> Vec<u8> {
        (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    fn sz_map(parts: &[Vec<u8>], password: Option<&[u8]>) -> Result<SevenZipMap, &'static str> {
        let idx: Vec<i32> = (0..parts.len() as i32).collect();
        let sizes: Vec<i64> = parts.iter().map(|p| p.len() as i64).collect();
        content_mapper_build_seven_zip_map_with_password(
            &idx,
            &sizes,
            |m, off, buf| {
                let part = &parts[m as usize];
                let off = off as usize;
                if off + buf.len() > part.len() {
                    return false;
                }
                buf.copy_from_slice(&part[off..off + buf.len()]);
                true
            },
            password,
        )
    }

    fn sz_decrypt(parts: &[Vec<u8>], enc: &SevenZipEncryptedMap) -> Vec<u8> {
        let mut cipher = Vec::new();
        for (i, run) in enc.runs.iter().enumerate() {
            let from = enc.cipher_data_offsets[i] as usize;
            let part = &parts[run.member_index as usize];
            cipher.extend_from_slice(&part[from..from + enc.cipher_sizes[i] as usize]);
        }
        let mut plain = vec![0u8; cipher.len()];
        assert!(enc
            .crypto
            .decrypt_range(None, &cipher, &mut plain, (cipher.len() / 16) as i64));
        plain.truncate(enc.inner_size as usize);
        plain
    }

    #[test]
    fn seven_zip_encrypted_copy_maps_with_the_password() {
        let movie: Vec<u8> = (0..53u32).map(|i| ((i * 7 + 3) % 251) as u8).collect();
        for hex in [SZ_HE, SZ_DATA] {
            let whole = vec![sz_unhex(hex)];
            let Ok(SevenZipMap::Encrypted(enc)) = sz_map(&whole, Some(b"Secret1")) else {
                panic!("an encrypted stored 7z maps with its password");
            };
            assert_eq!(enc.inner_name, b"movie.mkv");
            assert_eq!(enc.inner_size, 53);
            assert_eq!(enc.runs.len(), 1);
            assert_eq!(enc.runs[0].member_offset, 32);
            assert_eq!(enc.runs[0].size, 53);
            assert_eq!(enc.cipher_sizes, vec![64]);
            assert_eq!(sz_decrypt(&whole, &enc), movie);
            assert_eq!(
                sz_map(&whole, Some(b"Secret2")).err(),
                Some("archive password rejected")
            );

            // The same archive as a volume set cut inside the data.
            let bytes = sz_unhex(hex);
            let split = vec![bytes[..50].to_vec(), bytes[50..].to_vec()];
            let Ok(SevenZipMap::Encrypted(enc2)) = sz_map(&split, Some(b"Secret1")) else {
                panic!("a split encrypted stored 7z maps with its password");
            };
            assert_eq!(enc2.runs.len(), 2);
            assert_eq!(enc2.cipher_sizes, vec![18, 46]);
            assert_eq!(
                (
                    enc2.runs[0].size,
                    enc2.runs[1].size,
                    enc2.runs[1].inner_offset
                ),
                (18, 35, 18)
            );
            assert_eq!(enc2.cipher_data_offsets, vec![32, 0]);
            assert_eq!(sz_decrypt(&split, &enc2), movie);
        }
        // Without the password the reason says which part is encrypted.
        assert_eq!(
            sz_map(&[sz_unhex(SZ_HE)], None).err(),
            Some(ContentMapper::SKIP_ENCRYPTED_HEADERS)
        );
        assert_eq!(
            sz_map(&[sz_unhex(SZ_DATA)], None).err(),
            Some(ContentMapper::SKIP_ENCRYPTED_DATA)
        );
        assert!(
            content_mapper_build_seven_zip_map(&[0], &[254], |_, off, buf| {
                let bytes = sz_unhex(SZ_HE);
                buf.copy_from_slice(&bytes[off as usize..off as usize + buf.len()]);
                true
            })
            .is_err()
        );
        // Readable headers and a file that ends on a block: nothing proves the password.
        assert_eq!(
            sz_map(&[sz_unhex(SZ_EVEN)], Some(b"Secret1")).err(),
            Some("archive password cannot be checked")
        );
    }

    fn run(
        inner_offset: i64,
        member_index: i32,
        member_offset: i64,
        size: i64,
    ) -> NzbgetRsContentRun {
        NzbgetRsContentRun {
            inner_offset,
            member_index,
            member_offset,
            size,
        }
    }

    #[test]
    fn nested_maps_compose_to_the_payload() {
        assert!(is_nested_container_name(b"inner.RAR"));
        assert!(is_nested_container_name(b"a.7z"));
        assert!(is_nested_container_name(b"a.zip"));
        assert!(!is_nested_container_name(b"a.mkv"));
        assert!(!is_nested_container_name(b"a.r00"));
        assert!(!is_nested_container_name(b"noext"));

        // Outer: a 300-byte archive file stored over two members, behind 40 and 10 bytes
        // of container. Inner: a 200-byte movie stored at offset 60 of that archive.
        let mut outer = ContentMap::default();
        outer.set_inner_name_bytes(b"inner.rar");
        outer.set_inner_size(300);
        *outer.runs_mut() = vec![run(0, 0, 40, 100), run(100, 1, 10, 200)];
        let mut inner = ContentMap::default();
        inner.set_inner_name_bytes(b"movie.mkv");
        inner.set_inner_size(200);
        *inner.runs_mut() = vec![run(0, 0, 60, 200)];

        let map = ContentMapper::compose_nested(std::slice::from_ref(&outer), &inner).unwrap();
        assert_eq!(map.inner_name_bytes(), b"movie.mkv");
        assert_eq!(map.inner_size(), 200);
        assert!(!map.encrypted());
        // Archive bytes 60..100 are member 0 at 100..140, bytes 100..260 member 1 at 10..170.
        assert_eq!(map.runs(), &[run(0, 0, 100, 40), run(40, 1, 10, 160)]);

        // A nested set of two volumes, each stored somewhere else in the container: the
        // movie's first 150 bytes sit at 20 in volume 0, the rest at 20 in volume 1.
        let mut vol0 = ContentMap::default();
        vol0.set_inner_size(170);
        *vol0.runs_mut() = vec![run(0, 0, 500, 170)];
        let mut vol1 = ContentMap::default();
        vol1.set_inner_size(70);
        *vol1.runs_mut() = vec![run(0, 0, 900, 30), run(30, 1, 0, 40)];
        let mut set = ContentMap::default();
        set.set_inner_name_bytes(b"movie.mkv");
        set.set_inner_size(200);
        *set.runs_mut() = vec![run(0, 0, 20, 150), run(150, 1, 20, 50)];
        let stitched = ContentMapper::compose_nested(&[vol0, vol1], &set).unwrap();
        assert_eq!(
            stitched.runs(),
            &[
                run(0, 0, 520, 150),
                run(150, 0, 920, 10),
                run(160, 1, 0, 40)
            ]
        );
        // A run in a volume that is not there is refused.
        *set.runs_mut() = vec![run(0, 2, 0, 200)];
        assert!(ContentMapper::compose_nested(std::slice::from_ref(&outer), &set).is_err());

        let mut pick = LayerPick {
            nested: true,
            ..LayerPick::default()
        };
        pick.note(b"in.part01.rar", 10);
        pick.note(b"in.part01.rar", 10);
        pick.note(b"", 3);
        assert_eq!(pick.files, vec![(b"in.part01.rar".to_vec(), 10)]);
        // The same name with another size is another file (another folder).
        pick.note(b"in.part01.rar", 25);
        assert_eq!(pick.files.len(), 2);
        assert!(!pick.checks_name());
        pick.want = Some((b"IN.PART01.RAR".to_vec(), 25));
        assert!(pick.wants(b"in.part01.rar", 25));
        assert!(!pick.wants(b"in.part01.rar", 10));
        assert!(!pick.wants(b"in.part02.rar", 25));
        assert!(LayerPick::default().checks_name());

        // A nested archive that claims bytes the outer one does not hold is refused.
        *inner.runs_mut() = vec![run(0, 0, 60, 400)];
        assert!(ContentMapper::compose_nested(std::slice::from_ref(&outer), &inner).is_err());

        // An encrypted inner archive: 200 bytes of movie in 208 bytes of cipher at 60.
        let crypto =
            std::sync::Arc::new(RarCryptoContext::from_key_iv(&[7u8; 32], [1u8; 16]).unwrap());
        *inner.runs_mut() = vec![run(0, 0, 60, 200)];
        inner.run_cryptos_mut().push(RunCrypto {
            crypto: Some(crypto),
            cipher_data_offset: 60,
            cipher_size: 208,
        });
        let enc = ContentMapper::compose_nested(std::slice::from_ref(&outer), &inner).unwrap();
        assert!(enc.encrypted());
        assert_eq!(enc.runs(), &[run(0, 0, 100, 40), run(40, 1, 10, 160)]);
        assert_eq!(enc.cipher_stream_size(), 208);
        let cipher: Vec<(i64, i64)> = enc
            .run_cryptos()
            .iter()
            .map(|rc| (rc.cipher_data_offset, rc.cipher_size))
            .collect();
        assert_eq!(cipher, vec![(100, 40), (10, 168)]);
    }

    #[test]
    fn an_encrypted_donor_hints_the_ciphertext_its_reads_decrypt() {
        struct Recording {
            seen: std::cell::RefCell<Vec<(i32, Vec<(i64, i64)>)>>,
        }
        impl ContentSourceSet for Recording {
            fn get_source(&self, _member_index: i32) -> Option<&dyn ContentSource> {
                None
            }
            fn prefetch_member_ranges(&self, by_member: &[(i32, Vec<(i64, i64)>)]) {
                self.seen.borrow_mut().extend_from_slice(by_member);
            }
        }
        // 300 bytes of movie, AES-CBC encrypted, over two members behind 40 and 8 bytes.
        let crypto =
            std::sync::Arc::new(RarCryptoContext::from_key_iv(&[9u8; 32], [3u8; 16]).unwrap());
        let mut map = ContentMap::default();
        map.set_inner_size(300);
        *map.runs_mut() = vec![run(0, 0, 40, 100), run(100, 1, 8, 200)];
        for (offset, size) in [(40, 100), (8, 204)] {
            map.run_cryptos_mut().push(RunCrypto {
                crypto: Some(crypto.clone()),
                cipher_data_offset: offset,
                cipher_size: size,
            });
        }
        let sources = Recording { seen: std::cell::RefCell::new(Vec::new()) };
        // Plaintext 90..110 decrypts from cipher blocks 80..112 with the IV block 64..80.
        map.prefetch_donor_inner(&sources, &[NzbgetRsByteRange { offset: 90, size: 20 }]);
        assert_eq!(*sources.seen.borrow(), vec![(0, vec![(104, 36)]), (1, vec![(8, 12)])]);
    }

    #[test]
    fn payload_inside_an_encrypted_archive_reads_as_plaintext() {
        // An archive of 300 bytes whose bytes 60..260 are the movie, AES-CBC encrypted
        // (304 cipher bytes) and stored over two members behind 40 and 8 bytes.
        let archive: Vec<u8> = (0..300u32).map(|i| ((i * 11 + 5) % 253) as u8).collect();
        let crypto = RarCryptoContext::from_key_iv(&[9u8; 32], [3u8; 16]).unwrap();
        let mut padded = archive.clone();
        padded.resize(304, 0);
        let mut cipher = vec![0u8; 304];
        assert!(crypto.encrypt_range(None, &padded, &mut cipher, 19));
        let mut member0 = vec![0xEEu8; 40];
        member0.extend_from_slice(&cipher[..100]);
        let mut member1 = vec![0xDDu8; 8];
        member1.extend_from_slice(&cipher[100..]);
        let mut sources = MemorySourceSet::default();
        sources.push(member0);
        sources.push(member1);

        let crypto = std::sync::Arc::new(crypto);
        let mut outer = ContentMap::default();
        outer.set_inner_name_bytes(b"inner.rar");
        outer.set_inner_size(300);
        *outer.runs_mut() = vec![run(0, 0, 40, 100), run(100, 1, 8, 200)];
        for (offset, size) in [(40, 100), (8, 204)] {
            outer.run_cryptos_mut().push(RunCrypto {
                crypto: Some(crypto.clone()),
                cipher_data_offset: offset,
                cipher_size: size,
            });
        }
        let mut inner = ContentMap::default();
        inner.set_inner_name_bytes(b"movie.mkv");
        inner.set_inner_size(200);
        *inner.runs_mut() = vec![run(0, 0, 60, 200)];

        let map = ContentMapper::compose_nested(std::slice::from_ref(&outer), &inner).unwrap();
        assert!(map.inside_encrypted());
        assert!(!map.encrypted());
        assert_eq!(map.inner_size(), 200);
        // The runs say where the matching ciphertext lies.
        assert_eq!(map.runs(), &[run(0, 0, 100, 40), run(40, 1, 8, 160)]);
        let mut got = Vec::new();
        assert!(map.read_donor_inner(
            &sources,
            NzbgetRsByteRange {
                offset: 0,
                size: 200
            },
            &mut got
        ).is_ok());
        assert_eq!(got, &archive[60..260]);
        // A range that starts and ends inside cipher blocks, across the two members.
        assert!(map.read_donor_inner(
            &sources,
            NzbgetRsByteRange {
                offset: 33,
                size: 21
            },
            &mut got
        ).is_ok());
        assert_eq!(got, &archive[93..114]);
        assert!(map.read_donor_inner(
            &sources,
            NzbgetRsByteRange {
                offset: 190,
                size: 20
            },
            &mut got
        ).is_err());

        // The nested archive itself reads as the decrypted outer one.
        let layer = NestedLayerSource {
            outer: &outer,
            sources: &sources,
        };
        let mut head = [0u8; 70];
        assert!(layer.read(0, &mut head).is_ok());
        assert_eq!(&head[..], &archive[..70]);

        // Dropping a member drops its runs and their layer notes together.
        let mut partial = map.clone();
        partial.exclude_member(0);
        assert_eq!(partial.runs(), &[run(40, 1, 8, 160)]);
        assert!(partial.read_donor_inner(
            &sources,
            NzbgetRsByteRange {
                offset: 100,
                size: 50
            },
            &mut got
        ).is_ok());
        assert_eq!(got, &archive[160..210]);

        // An encrypted archive inside an encrypted one is refused.
        let mut enc_inner = inner.clone();
        enc_inner.run_cryptos_mut().push(RunCrypto {
            crypto: Some(crypto),
            cipher_data_offset: 60,
            cipher_size: 208,
        });
        assert!(ContentMapper::compose_nested(std::slice::from_ref(&outer), &enc_inner).is_err());
    }

    #[test]
    fn seven_zip_aes_properties_and_key() {
        let aes = SevenZipAes::parse(&sz_unhex("530f03ebd43d4eb77d163944619ceb8aab85")).unwrap();
        assert_eq!(aes.cycles_power, 19);
        assert!(aes.salt.is_empty());
        assert_eq!(
            aes.iv.to_vec(),
            sz_unhex("03ebd43d4eb77d163944619ceb8aab85")
        );
        assert!(SevenZipAes::parse(&[]).is_none());
        assert!(SevenZipAes::parse(&[0x53, 0x0f, 1, 2]).is_none());
        // No salt, no iv, no hashing rounds: the key is the UTF-16LE password itself.
        let raw = SevenZipAes::parse(&[0x3f]).unwrap();
        let key = raw.derive_key(b"ab").unwrap();
        assert_eq!(&key[..4], &[b'a', 0, b'b', 0]);
        assert!(key[4..].iter().all(|&b| b == 0));
        assert!(SevenZipAes::parse(&[30])
            .unwrap()
            .derive_key(b"x")
            .is_none());
    }

    #[test]
    fn crypto_context_matches_sp800_38a_cbc_vectors() {
        let iv: [u8; 16] = sz_unhex("000102030405060708090a0b0c0d0e0f")
            .try_into()
            .unwrap();
        let plain = sz_unhex(concat!(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51",
            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"
        ));
        let vectors = [
            (
                "2b7e151628aed2a6abf7158809cf4f3c",
                concat!(
                    "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2",
                    "73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7"
                ),
            ),
            (
                "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
                concat!(
                    "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d",
                    "39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b"
                ),
            ),
        ];
        for (key, cipher) in vectors {
            let ctx = RarCryptoContext::from_key_iv(&sz_unhex(key), iv).unwrap();
            let cipher = sz_unhex(cipher);
            let mut out = vec![0u8; 64];
            assert!(ctx.encrypt_range(None, &plain, &mut out, 4));
            assert_eq!(out, cipher);
            assert!(ctx.decrypt_range(None, &cipher, &mut out, 4));
            assert_eq!(out, plain);
            // a range continued from the previous ciphertext block
            let prev: [u8; 16] = cipher[16..32].try_into().unwrap();
            let mut tail = [0u8; 32];
            assert!(ctx.decrypt_range(Some(&prev), &cipher[32..], &mut tail, 2));
            assert_eq!(tail[..], plain[32..]);
            assert!(ctx.encrypt_range(Some(&prev), &plain[32..], &mut tail, 2));
            assert_eq!(tail[..], cipher[32..]);
            // short buffers and negative counts are refused; zero blocks is a no-op
            assert!(!ctx.decrypt_range(None, &cipher[..48], &mut out, 4));
            assert!(!ctx.encrypt_range(None, &plain, &mut out[..48], 4));
            assert!(!ctx.decrypt_range(None, &cipher, &mut out, -1));
            assert!(ctx.decrypt_range(None, &[], &mut [], 0));
        }
        assert!(RarCryptoContext::from_key_iv(&[0u8; 24], iv).is_none());
    }

    #[test]
    fn non_utf8_passwords_derive_the_pre_zipfast_keys() {
        // Expected values from the local KDFs this crate had before zipfast took them over.
        let pw = b"pw\xff\xfe";
        let salt8 = [0x92u8, 0x80, 0x37, 0x09, 0x6e, 0x88, 0x92, 0xdb];
        let salt16: [u8; 16] = std::array::from_fn(|i| 0x10 + i as u8);
        let (key3, iv3) = streamcrypto_derive_rar3(pw, &salt8).unwrap();
        assert_eq!(
            key3,
            [
                0x87, 0x8a, 0xa3, 0xf7, 0xbd, 0x07, 0xdc, 0xc3, 0x80, 0x65, 0x0e, 0x1e, 0xae, 0x5c,
                0xe4, 0x45
            ]
        );
        assert_eq!(
            iv3,
            [
                0x0b, 0xe7, 0x14, 0x07, 0x7a, 0x83, 0xc2, 0x0f, 0xa0, 0x63, 0x08, 0x06, 0xe1, 0x01,
                0x30, 0xea
            ]
        );
        let key5 = [
            0x0d, 0x45, 0xcd, 0x5d, 0x7a, 0x63, 0x13, 0xa1, 0xa2, 0x53, 0x9d, 0x69, 0x46, 0xc8,
            0x1b, 0xa2, 0xcd, 0xbb, 0xbd, 0x63, 0x9c, 0xc8, 0x47, 0x62, 0x37, 0x06, 0x44, 0x83,
            0xbf, 0xe5, 0x51, 0xc8,
        ];
        assert_eq!(streamcrypto_derive_rar5(pw, 3, &salt16), Some(key5));
        let mut check_value = [0u8; 12];
        check_value[..8].copy_from_slice(&[0xf1, 0x44, 0x59, 0xf8, 0x3c, 0x01, 0xf7, 0x6e]);
        let crypt = crate::rarreader::Rar5Crypt {
            version: 0,
            flags: 1,
            kdf_count: 3,
            salt: salt16,
            iv: [5u8; 16],
            check_value,
            has_check: true,
        };
        let ctx = RarCryptoContext::make_rar5(b"pw\xff\xfe\0ignored", &crypt).unwrap();
        assert_eq!(ctx.key(), &key5[..]);
        assert!(RarCryptoContext::make_rar5(b"pw\xff", &crypt).is_none());
    }

    #[test]
    fn seven_zip_key_is_derived_once_and_shared() {
        // 7-Zip's 2^19 rounds, salt and password checked against zipfast's one-shot SHA-256
        let header = SevenZipAes::parse(&[0x40 | 0x80 | 3, 0x30, 1, 2, 3, 4, 9]).unwrap();
        assert_eq!(header.salt, [1, 2, 3, 4]);
        let mut all = Vec::new();
        for round in 0u64..8 {
            all.extend_from_slice(&header.salt);
            all.extend_from_slice(&[b'p', 0, 0xe4, 0]);
            all.extend_from_slice(&round.to_le_bytes());
        }
        let key = header.derive_key("pä".as_bytes()).unwrap();
        assert_eq!(key, zipfast::crypto::sha256(&all));
        assert_eq!(header.derive_key("pä\0ignored".as_bytes()), Some(key));
        assert_ne!(header.derive_key(b"other"), Some(key));
        // a byte that is not UTF-8 becomes the lenient decoder's unit (0xff -> 0x0007)
        let mut lenient = Vec::new();
        for round in 0u64..8 {
            lenient.extend_from_slice(&header.salt);
            lenient.extend_from_slice(&[7, 0]);
            lenient.extend_from_slice(&round.to_le_bytes());
        }
        assert_eq!(
            header.derive_key(b"\xff"),
            Some(zipfast::crypto::sha256(&lenient))
        );
        let data = SevenZipAes::parse(&[0x40 | 0x80 | 3, 0x30, 1, 2, 3, 4, 7]).unwrap();
        data.share_key_from(&header);
        assert_eq!(data.derived.get().map(|d| d.1), Some(Some(key)));
        let other_salt = SevenZipAes::parse(&[0x40 | 0x80 | 3, 0x30, 9, 2, 3, 4, 7]).unwrap();
        other_salt.share_key_from(&header);
        assert!(other_salt.derived.get().is_none());
    }

    #[test]
    fn final_end_block_clears_the_next_volume_flag() {
        // RAR5: CRC32 over (size, type, header flags, end flags)
        let mid_body = [3u8, 5, 0, 1];
        let mut mid = crc32fast::hash(&mid_body).to_le_bytes().to_vec();
        mid.extend_from_slice(&mid_body);
        let last = final_end_block(&mid).unwrap();
        assert_eq!(&last[4..], &[3, 5, 0, 0]);
        assert_eq!(last[..4], crc32fast::hash(&[3, 5, 0, 0]).to_le_bytes());
        // RAR4: 16 bit header CRC, type 0x7b, flags, size 7
        let mut r4 = vec![0u8, 0, 0x7b, 0x01, 0x40, 7, 0];
        let crc = (crc32fast::hash(&r4[2..]) & 0xffff) as u16;
        r4[..2].copy_from_slice(&crc.to_le_bytes());
        let last4 = final_end_block(&r4).unwrap();
        assert_eq!(&last4[2..], &[0x7b, 0x00, 0x40, 7, 0]);
        // per-volume fields (volume number, data CRC) are not guessed
        assert!(final_end_block(&[0, 0, 0x7b, 0x09, 0x40, 7, 0]).is_none());
        assert!(final_end_block(b"garbage!").is_none());
    }

    #[test]
    fn test_select_whole_and_donor_candidates() {
        let names: &[&[u8]] = &[b"Show.part01.rar", b"Show.part02.rar", b"Show.par2"];
        let sizes = [1000i64, 1000, 1000];
        let is_par = [0u8, 0, 1];
        let has_articles = [1u8, 1, 1];
        let is_claimed = [0u8, 0, 0];
        let hashes = [111u64, 222, 333];

        assert_eq!(
            select_whole_file_donor(
                b"Other.part02.rar",
                1000,
                5,
                0,
                b"",
                names,
                &sizes,
                &is_par,
                &has_articles,
                &is_claimed,
                &hashes
            ),
            1
        );
        let cands = select_donor_candidates(
            b"Other.part02.rar",
            980,
            -1,
            0,
            5,
            0,
            names,
            &sizes,
            &is_par,
            &has_articles,
            &is_claimed,
            &hashes,
        );
        assert_eq!(cands, vec![1, 0]);
    }

    #[test]
    fn test_stream_eligible_and_keys() {
        assert!(is_stream_eligible(b"Show.S01E01.mkv"));
        assert!(is_stream_eligible(b"Show.S01E01.MP4"));
        assert!(!is_stream_eligible(b"Show.S01E01.rar"));
        assert!(!is_stream_eligible(b"noext"));

        assert_eq!(volume_set_key(b"/tmp/Rel.part03.rar"), b"rel.part#.rar");
        assert_eq!(volume_set_key(b"Rel.rar"), b"rel.r#");
        assert_eq!(volume_set_key(b"Rel.r07"), b"rel.r#");
        assert_eq!(volume_set_key(b"Rel.s00"), b"rel.r#");
        assert_eq!(volume_set_key(b"Rel.7z.002"), b"rel.7z.#");
        assert_eq!(volume_set_key(b"Rel.z01"), b"rel.z#");
        assert_eq!(volume_set_key(b"Rel.zip"), b"rel.z#");
        assert!(volume_set_key(b"movie.mkv").is_empty());

        assert_eq!(suffix_key(b"Rel.part003.rar"), b"part003.rar");
        assert_eq!(volume_key(b"Rel.part003.rar"), b"part3.rar");
        assert_eq!(volume_key(b"X.r000"), b"r0");
        assert!(decoded_size_plausible(950, 1000));
        assert!(!decoded_size_plausible(800, 1000));
    }

    #[test]
    fn test_holes_and_probes() {
        let covered = [
            NzbgetRsByteRange {
                offset: 500,
                size: 300,
            },
            NzbgetRsByteRange {
                offset: 0,
                size: 200,
            },
        ];
        let holes = compute_holes(&covered, 1000);
        assert_eq!(
            holes,
            vec![
                NzbgetRsByteRange {
                    offset: 200,
                    size: 300
                },
                NzbgetRsByteRange {
                    offset: 800,
                    size: 200
                },
            ]
        );
        assert_eq!(total_size(&holes), 500);

        let donor = estimate_donor_ranges(&[100, 100, 100, 100, 100], 1000);
        assert_eq!(donor.len(), 5);
        assert_eq!(
            donor[0],
            NzbgetRsByteRange {
                offset: 0,
                size: 200
            }
        );
        let rem = subtract_covered(
            &holes,
            NzbgetRsByteRange {
                offset: 250,
                size: 100,
            },
        );
        assert_eq!(rem.len(), 3);
    }

    #[test]
    fn test_group_sets_and_content_map() {
        let names: &[&[u8]] = &[
            b"show.part02.rar",
            b"show.part01.rar",
            b"standalone.mkv",
            b"readme.nfo",
        ];
        let sets = content_mapper_group_sets(names);
        assert_eq!(sets.len(), 2);
        assert_eq!(sets[0], (FORMAT_RAR, vec![1, 0]));
        assert_eq!(sets[1], (FORMAT_BARE, vec![2]));

        let runs = [
            NzbgetRsContentRun {
                inner_offset: 0,
                member_index: 1,
                member_offset: 100,
                size: 500,
            },
            NzbgetRsContentRun {
                inner_offset: 500,
                member_index: 0,
                member_offset: 100,
                size: 500,
            },
        ];
        let inner = content_map_to_inner(
            &runs,
            1,
            NzbgetRsByteRange {
                offset: 200,
                size: 200,
            },
        );
        assert_eq!(
            inner,
            vec![NzbgetRsByteRange {
                offset: 100,
                size: 200
            }]
        );
        let mem = content_map_from_inner(
            &runs,
            NzbgetRsByteRange {
                offset: 400,
                size: 200,
            },
        );
        assert_eq!(mem.len(), 2);
        assert_eq!(
            mem[0],
            NzbgetRsMemberRange {
                member_index: 1,
                offset: 500,
                size: 100
            }
        );
        assert_eq!(
            mem[1],
            NzbgetRsMemberRange {
                member_index: 0,
                offset: 100,
                size: 100
            }
        );

        let key = build_donor_key(
            b"secret",
            &[b"movie.part01.rar"],
            &[1024],
            &[0],
            &[1],
            &[b"alt.binaries.test"],
            &[1],
            &[1],
            &[512],
            &[b"<msg1@news>"],
        );
        assert_eq!(
            key,
            b"6:secret1:116:movie.part01.rar4:10244:data1:117:alt.binaries.test1:11:13:51211:<msg1@news>"
        );

        let mut bases = [0i64; 3];
        assert_eq!(
            composite_compute_member_bases(&[100, 250, 50], &mut bases),
            400
        );
        assert_eq!(bases, [0, 100, 350]);

        assert_eq!(content_map_sum_cipher_sizes(&[16, 32, 64]), 112);

        assert_eq!(
            content_mapper_split_inner_name(b"movie.mkv.001"),
            b"movie.mkv"
        );
        assert!(content_mapper_split_inner_name(b"archive.rar.001").is_empty());
        let target_set = volume_set_key(b"Show.part01.rar");
        assert!(stream_repair_is_intact_proof_member_eligible(
            b"Show.part02.rar",
            b"Show.part02.rar",
            &target_set,
            &[b"Show.part01.rar"]
        ));
        assert!(!stream_repair_is_intact_proof_member_eligible(
            b"Show.part01.rar",
            b"Show.part01.rar",
            &target_set,
            &[b"Show.part01.rar"]
        ));
    }

    /// Soak r0014 (a real release in four containers): a borrow over a slow link was
    /// stopped twice in every copy, once while a donor wave was still arriving and once
    /// against a download of the missing bytes, which no server has. par2 then had no
    /// blocks and each copy failed whole, four downloads of 2.2 GB for 15-35 MB of holes.
    #[test]
    fn a_slow_borrow_is_measured_against_what_replaces_it() {
        let mb: i64 = 1024 * 1024;
        let tick = |prog: i64, fetching: bool, since_last: i64, elapsed: f64, alternative: i64| {
            let (mut new_prog, mut reset) = (0i64, false);
            watchdog_eval_tick(
                prog,
                if fetching { prog } else { 0 },
                false,
                fetching,
                0,
                since_last,
                elapsed as i64,
                elapsed as i64,
                elapsed,
                60,
                5,
                120,
                3,
                4_890_000,
                0,
                22 * mb,
                alternative,
                &mut new_prog,
                &mut reset,
            )
        };
        // a donor wave still arriving is activity: nothing recovered yet is no stall
        assert_eq!(tick(0, true, 60, 60.0, 0), None);
        assert_eq!(
            tick(0, false, 60, 60.0, 0).as_deref(),
            Some(&b"nothing recovered for 60 seconds"[..])
        );
        // 7.2 MB in 30 s, 14.7 MB left: against the missing bytes it stops (61 s against
        // 3 x 3 s), against the next whole copy (2104 MB, 430 s) it carries on
        let slow = tick(7 * mb + mb / 5, false, 0, 30.0, 0);
        assert!(slow.is_some_and(|r| r.starts_with(b"at 0.24 MB/s")));
        assert_eq!(tick(7 * mb + mb / 5, false, 0, 30.0, 2104 * mb), None);
        // a borrow slower than three whole copies still stops
        assert!(tick(mb / 100, false, 0, 30.0, 20 * mb).is_some());
    }

    #[test]
    fn test_consolidated_stream_repair_and_crypto() {
        let mut new_prog = 0i64;
        let mut reset_last = false;
        let reason = watchdog_eval_tick(
            100,
            100,
            false,
            false,
            0,
            30,
            30,
            30,
            30.0,
            30,
            4,
            120,
            4,
            0,
            0,
            1000,
            0,
            &mut new_prog,
            &mut reset_last,
        );
        assert_eq!(
            reason.as_deref(),
            Some(&b"nothing recovered for 30 seconds"[..])
        );

        assert_eq!(
            select_probe_replacements(2, &[10, 20, 30, 40, 50], 8, 4),
            vec![20, 40]
        );
        assert_eq!(check_probe_article(true, 100, 1000, 0, 1000), (true, false));
        assert!(is_patch_article_usable(true, 1000, 1000, 100, 900));
        assert_eq!(clip_hole_to_fetched(100, 200, 150, 100), Some((150, 250)));
        assert!(is_incomplete_nzb_hole(12_000_000, 9_000_000));
        assert_eq!(
            patch_donor_set_step_failure(1024, 64, 1024, 0, 0, 8),
            (1, 256, 0, 0)
        );
        assert_eq!(
            calc_encrypted_window_bounds(16, 64, 64, 16, 16),
            Some((64, 16, 64))
        );
        assert_eq!(calc_encrypted_chunk_end(16, 64, 32, 16), (48, 2));
        assert!(materialize_article_valid(true, 100, 0, 1000, -1));
    }

    struct MemSource(Vec<u8>);
    impl crate::rarreader::Source for MemSource {
        fn size(&mut self) -> i64 {
            self.0.len() as i64
        }
        fn read(&mut self, offset: i64, buf: &mut [u8]) -> bool {
            if offset < 0 {
                return false;
            }
            let Some(end) = (offset as usize).checked_add(buf.len()) else {
                return false;
            };
            let Some(slice) = self.0.get(offset as usize..end) else {
                return false;
            };
            buf.copy_from_slice(slice);
            true
        }
    }

    struct VecFiles(Vec<crate::rarreader::RarFile>);
    impl crate::rarreader::Files for VecFiles {
        fn add(&mut self, file: &crate::rarreader::RarFile) -> bool {
            self.0.push(file.clone());
            true
        }
        fn set_data_offset(&mut self, position: i64) {
            if let Some(last) = self.0.last_mut() {
                last.data_offset = position.wrapping_sub(last.packed_size);
            }
        }
    }

    fn parse_rar_bytes(
        bytes: Vec<u8>,
        password: &[u8],
    ) -> (
        bool,
        crate::rarreader::Volume,
        Vec<crate::rarreader::RarFile>,
    ) {
        let mut vol = crate::rarreader::Volume {
            has_password: !password.is_empty(),
            ..crate::rarreader::Volume::default()
        };
        let mut src = MemSource(bytes);
        let mut files = VecFiles(Vec::new());
        let ok = crate::rarreader::read_from(&mut vol, &mut src, Some(password), &mut files);
        (ok, vol, files.0)
    }

    fn put_vint(out: &mut Vec<u8>, mut value: u64) {
        loop {
            let seven = (value & 0x7f) as u8;
            value >>= 7;
            out.push(seven | if value != 0 { 0x80 } else { 0 });
            if value == 0 {
                break;
            }
        }
    }

    fn build_rar3_salt_volume(data: &[u8], name: &[u8], salt: &[u8], trailing: bool) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"Rar!\x1a\x07\x00");
        // MAIN: VOLUME | NEWNUMBERING
        out.extend_from_slice(&0u16.to_le_bytes());
        out.push(0x73);
        out.extend_from_slice(&0x0011u16.to_le_bytes());
        out.extend_from_slice(&13u16.to_le_bytes());
        out.extend_from_slice(&[0u8; 6]);

        let name_len = name.len() as u16;
        out.extend_from_slice(&0u16.to_le_bytes());
        out.push(0x74);
        out.extend_from_slice(&(0x8000u16 | 0x0400 | 0x0004).to_le_bytes());
        out.extend_from_slice(&(32 + name_len + 8).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.push(0);
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.push(29);
        out.push(0x30);
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0x20u32.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(salt);
        if !trailing {
            seal_rar_headers(&mut out);
            return out;
        }
        out.extend_from_slice(data);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.push(0x7b);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&7u16.to_le_bytes());
        seal_rar_headers(&mut out);
        out
    }

    /// Writes the header checksums of a hand-built RAR3 or RAR5 volume, as
    /// WinRAR would: the low 16 bits of each RAR3 header's CRC32 after its
    /// checksum field, the CRC32 of each RAR5 header from its size on.
    /// Headers cut short by the end of the bytes are left alone.
    fn seal_rar_headers(v: &mut [u8]) {
        fn vint(v: &[u8], at: &mut usize) -> Option<u64> {
            let mut value = 0u64;
            for shift in (0..64).step_by(7) {
                let byte = *v.get(*at)?;
                *at += 1;
                value |= u64::from(byte & 0x7f) << shift;
                if byte & 0x80 == 0 {
                    return Some(value);
                }
            }
            None
        }
        if v.starts_with(b"Rar!\x1a\x07\x01\x00") {
            let mut pos = 8;
            loop {
                let mut at = pos + 4;
                let Some(size) = vint(v, &mut at) else { return };
                let end = at + size as usize;
                if end > v.len() {
                    return;
                }
                let crc = crc32fast::hash(&v[pos + 4..end]);
                v[pos..pos + 4].copy_from_slice(&crc.to_le_bytes());
                let (Some(_), Some(flags)) = (vint(v, &mut at), vint(v, &mut at)) else {
                    return;
                };
                if flags & 1 != 0 && vint(v, &mut at).is_none() {
                    return;
                }
                let data = if flags & 2 != 0 {
                    vint(v, &mut at).unwrap_or(0)
                } else {
                    0
                };
                pos = end + data as usize;
            }
        } else if v.starts_with(b"Rar!\x1a\x07\x00") {
            let mut pos = 7;
            while pos + 7 <= v.len() {
                let flags = u16::from_le_bytes([v[pos + 3], v[pos + 4]]);
                let size = usize::from(u16::from_le_bytes([v[pos + 5], v[pos + 6]]));
                if size < 7 || pos + size > v.len() {
                    return;
                }
                let crc = crc32fast::hash(&v[pos + 2..pos + size]) as u16;
                v[pos..pos + 2].copy_from_slice(&crc.to_le_bytes());
                let add = if flags & 0x8000 != 0 {
                    u32::from_le_bytes(v[pos + 7..pos + 11].try_into().unwrap()) as usize
                } else {
                    0
                };
                pos += size + add;
            }
        }
    }

    struct Rar5CryptSpec {
        version: u64,
        flags: u64,
        kdf_count: u8,
        include_salt: bool,
        include_iv: bool,
        include_check: bool,
        record_size_override: Option<u64>,
        trailing: bool,
    }

    impl Default for Rar5CryptSpec {
        fn default() -> Self {
            Self {
                version: 0,
                flags: 0x01,
                kdf_count: 15,
                include_salt: true,
                include_iv: true,
                include_check: true,
                record_size_override: None,
                trailing: true,
            }
        }
    }

    fn build_rar5_crypt_volume(
        data: &[u8],
        name: &[u8],
        spec: &Rar5CryptSpec,
        salt: &[u8; 16],
        iv: &[u8; 16],
        check: &[u8; 12],
    ) -> (Vec<u8>, usize) {
        let mut content = Vec::new();
        put_vint(&mut content, spec.version);
        put_vint(&mut content, spec.flags);
        content.push(spec.kdf_count);
        let salt_in_content = content.len();
        if spec.include_salt {
            content.extend_from_slice(salt);
        }
        if spec.include_iv {
            content.extend_from_slice(iv);
        }
        if spec.include_check {
            content.extend_from_slice(check);
        }

        let mut record = Vec::new();
        put_vint(&mut record, 0x01);
        let salt_in_record = record.len() + salt_in_content;
        record.extend_from_slice(&content);

        let record_size = spec.record_size_override.unwrap_or(record.len() as u64);
        let mut extra = Vec::new();
        put_vint(&mut extra, record_size);
        let salt_in_extra = extra.len() + salt_in_record;
        extra.extend_from_slice(&record);

        let mut fh = Vec::new();
        put_vint(&mut fh, 2);
        put_vint(&mut fh, 0x01 | 0x02);
        put_vint(&mut fh, extra.len() as u64);
        put_vint(&mut fh, data.len() as u64);
        put_vint(&mut fh, 0);
        put_vint(&mut fh, data.len() as u64);
        put_vint(&mut fh, 0);
        put_vint(&mut fh, 0);
        put_vint(&mut fh, 0);
        put_vint(&mut fh, name.len() as u64);
        fh.extend_from_slice(name);
        let extra_in_fh = fh.len();
        fh.extend_from_slice(&extra);

        let mut out = Vec::new();
        out.extend_from_slice(b"Rar!\x1a\x07\x01\x00");
        let mut mh = Vec::new();
        put_vint(&mut mh, 1);
        put_vint(&mut mh, 0);
        put_vint(&mut mh, 0x01);
        out.extend_from_slice(&0u32.to_le_bytes());
        put_vint(&mut out, mh.len() as u64);
        out.extend_from_slice(&mh);

        out.extend_from_slice(&0u32.to_le_bytes());
        put_vint(&mut out, fh.len() as u64);
        let fh_start = out.len();
        out.extend_from_slice(&fh);
        let salt_offset = fh_start + extra_in_fh + salt_in_extra;
        out.extend_from_slice(data);

        if spec.trailing {
            let mut eh = Vec::new();
            put_vint(&mut eh, 5);
            put_vint(&mut eh, 0);
            put_vint(&mut eh, 0);
            out.extend_from_slice(&0u32.to_le_bytes());
            put_vint(&mut out, eh.len() as u64);
            out.extend_from_slice(&eh);
        }
        seal_rar_headers(&mut out);
        (out, salt_offset)
    }

    fn seed_bytes(n: usize, seed: u8) -> Vec<u8> {
        (0..n)
            .map(|i| seed.wrapping_add((i as u8).wrapping_mul(3)))
            .collect()
    }

    #[test]
    fn stream_crypto_full_suite_port_from_cpp() {
        // 1. StreamCryptoDeriveRar3VectorTest
        let salt3: [u8; 8] = [0x92, 0x80, 0x37, 0x09, 0x6e, 0x88, 0x92, 0xdb];
        let expect_key3: [u8; 16] = [
            0x56, 0xb3, 0x08, 0x9b, 0xf3, 0x26, 0x3f, 0xfa, 0x21, 0xae, 0x16, 0x43, 0x5e, 0x80,
            0x72, 0xf6,
        ];
        let expect_iv3: [u8; 16] = [
            0x8c, 0x84, 0x7e, 0xfd, 0x84, 0x80, 0xe0, 0x41, 0x95, 0x50, 0xee, 0x18, 0xb6, 0x88,
            0x61, 0xff,
        ];
        let (key3, iv3) = streamcrypto_derive_rar3(b"123", &salt3).unwrap();
        assert_eq!(key3, expect_key3);
        assert_eq!(iv3, expect_iv3);
        assert!(streamcrypto_derive_rar3(b"", &salt3).is_none());

        // 2. StreamCryptoDeriveRar5VectorTest
        let salt5: [u8; 16] = [
            0x99, 0xaa, 0x76, 0x9b, 0x5d, 0x9c, 0x20, 0x19, 0xbd, 0x73, 0xb1, 0x72, 0xb1, 0x51,
            0xcf, 0xe9,
        ];
        let expect_key5: [u8; 32] = [
            0x26, 0x53, 0xc2, 0x2b, 0xb5, 0x33, 0x32, 0xa9, 0x77, 0xc1, 0x4b, 0x7e, 0x1b, 0x9b,
            0xc0, 0xdc, 0x54, 0xb8, 0x51, 0x26, 0x3d, 0xd7, 0xf9, 0x87, 0xc1, 0xb0, 0x5f, 0x26,
            0xcd, 0x33, 0xe7, 0x00,
        ];
        let key5 = streamcrypto_derive_rar5(b"123", 15, &salt5).unwrap();
        assert_eq!(key5, expect_key5);
        assert!(streamcrypto_derive_rar5(b"123", 25, &salt5).is_none());
        assert!(streamcrypto_derive_rar5(b"123", 200, &salt5).is_none());

        // 3. RarReaderRar3SaltFieldTest & RarReaderRar3TruncatedSaltTest
        let s8: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let (ok, _, files) = parse_rar_bytes(
            build_rar3_salt_volume(&seed_bytes(48, 5), b"movie.mkv", &s8, true),
            b"",
        );
        assert!(ok);
        assert_eq!(files.len(), 1);
        assert!(files[0].has_salt);
        assert!(files[0].encrypted_data);
        assert_eq!(files[0].salt, s8);

        let (ok_trunc, _, _) = parse_rar_bytes(
            build_rar3_salt_volume(&[], b"movie.mkv", &[0x11, 0x22, 0x33], false),
            b"",
        );
        assert!(!ok_trunc);

        // 4. RarReaderRar5CryptFieldTest, NoCheckTest, ShortCryptRecordTest, TruncatedCryptRecordTest, OversizeKdfCountTest
        let salt_r5: [u8; 16] = [
            0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
            0xae, 0xaf,
        ];
        let iv_r5: [u8; 16] = [
            0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd,
            0xbe, 0xbf,
        ];
        let check_r5: [u8; 12] = [
            0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb,
        ];
        let spec = Rar5CryptSpec::default();
        let (vol_bytes, _) = build_rar5_crypt_volume(
            &seed_bytes(48, 7),
            b"movie.mkv",
            &spec,
            &salt_r5,
            &iv_r5,
            &check_r5,
        );
        let (ok, _, files) = parse_rar_bytes(vol_bytes, b"");
        assert!(ok);
        assert!(files[0].encrypted_data);
        let crypt = files[0].crypt.unwrap();
        assert_eq!(crypt.version, 0);
        assert_eq!(crypt.flags, 0x01);
        assert_eq!(crypt.kdf_count, 15);
        assert!(crypt.has_check);
        assert_eq!(crypt.salt, salt_r5);
        assert_eq!(crypt.iv, iv_r5);
        assert_eq!(crypt.check_value, check_r5);

        let spec_no_check = Rar5CryptSpec {
            flags: 0,
            include_check: false,
            ..Rar5CryptSpec::default()
        };
        let (vol_nc, _) = build_rar5_crypt_volume(
            &seed_bytes(32, 9),
            b"movie.mkv",
            &spec_no_check,
            &salt_r5,
            &iv_r5,
            &[0u8; 12],
        );
        let (ok, _, files) = parse_rar_bytes(vol_nc, b"");
        assert!(ok);
        let crypt = files[0].crypt.unwrap();
        assert!(!crypt.has_check);
        assert_eq!(crypt.flags, 0);

        let spec_short = Rar5CryptSpec {
            include_iv: false,
            include_check: false,
            ..Rar5CryptSpec::default()
        };
        let (vol_short, _) = build_rar5_crypt_volume(
            &seed_bytes(16, 11),
            b"movie.mkv",
            &spec_short,
            &salt_r5,
            &iv_r5,
            &[0u8; 12],
        );
        // a crypt record without its IV is a damaged header: zipfast lists
        // nothing from it, and the volume is not read to its end
        let (ok, _, files) = parse_rar_bytes(vol_short, b"");
        assert!(!ok);
        assert!(files.is_empty());

        let spec_trunc = Rar5CryptSpec {
            trailing: false,
            ..Rar5CryptSpec::default()
        };
        let (mut vol_trunc, salt_offset) =
            build_rar5_crypt_volume(&[], b"movie.mkv", &spec_trunc, &salt_r5, &iv_r5, &check_r5);
        vol_trunc.truncate(salt_offset + 3);
        let (ok, _, _) = parse_rar_bytes(vol_trunc, b"");
        assert!(!ok);

        let spec_oversize = Rar5CryptSpec {
            kdf_count: 200,
            ..Rar5CryptSpec::default()
        };
        let (vol_over, _) = build_rar5_crypt_volume(
            &seed_bytes(32, 13),
            b"movie.mkv",
            &spec_oversize,
            &salt_r5,
            &iv_r5,
            &check_r5,
        );
        // no key can be derived with such a KDF count: zipfast refuses the
        // header instead of listing a file that could never be decrypted
        let (ok, _, files) = parse_rar_bytes(vol_over, b"");
        assert!(!ok);
        assert!(files.is_empty());
        assert!(streamcrypto_derive_rar5(b"123", 200, &salt_r5).is_none());

        // 5. Real WinRAR testdata tests: StreamCryptoRar5PswCheckVectorTest, StreamCryptoRar5RealCiphertextCrossCheckTest,
        // StreamCryptoRar3HeaderCrossCheckTest, StreamCryptoRar3WrongPasswordTest
        let rar_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("tests/testdata/rarrenamer");

        let r5_bytes = std::fs::read(rar_dir.join("testfile5encdata.part01.rar")).unwrap();
        let (ok, _, files) = parse_rar_bytes(r5_bytes.clone(), b"");
        assert!(ok);
        let inner = &files[0];
        let crypt = inner.crypt.unwrap();
        assert!(crypt.has_check);

        let mut check = zipfast::crypto::Rar5PasswordCheck {
            kdf_count: crypt.kdf_count,
            salt: crypt.salt,
            check: crypt.check_value[..8].try_into().unwrap(),
        };
        assert!(check.accepts("123"));
        assert!(!check.accepts("456"));
        check.kdf_count = 25;
        assert!(!check.accepts("123"));

        assert!(RarCryptoContext::make_rar5(b"123", &crypt).is_some());
        assert!(RarCryptoContext::make_rar5(b"wrongpass", &crypt).is_none());
        assert!(RarCryptoContext::make_rar5(b"", &crypt).is_none());

        let ctx = RarCryptoContext::make_rar5(b"123", &crypt).unwrap();
        let data_offset = inner.data_offset as usize;
        let blocks = 16;
        let cipher_slice = &r5_bytes[data_offset..data_offset + blocks * 16];
        let mut plain = vec![0u8; blocks * 16];
        assert!(ctx.decrypt_range(None, cipher_slice, &mut plain, blocks as i64));
        let expect0: [u8; 16] = [
            0xcd, 0xf2, 0x36, 0x53, 0x40, 0x75, 0x44, 0x43, 0x33, 0x44, 0x44, 0x00, 0x57, 0x65,
            0xfb, 0x6a,
        ];
        assert_eq!(&plain[..16], &expect0);
        let mut recip = vec![0u8; blocks * 16];
        assert!(ctx.encrypt_range(None, &plain, &mut recip, blocks as i64));
        assert_eq!(recip, cipher_slice);

        // StreamCryptoRar3HeaderCrossCheckTest & WrongPasswordTest
        let r3_bytes = std::fs::read(rar_dir.join("testfile3encnam.part01.rar")).unwrap();
        let main_size = u16::from_le_bytes([r3_bytes[12], r3_bytes[13]]) as usize;
        let salt_off = 7 + main_size;
        let cipher_off = salt_off + 8;
        let salt_hdr: &[u8; 8] = r3_bytes[salt_off..salt_off + 8].try_into().unwrap();
        let ctx3 = RarCryptoContext::make_rar3(b"123", salt_hdr).unwrap();
        let mut plain3 = [0u8; 64];
        assert!(ctx3.decrypt_range(None, &r3_bytes[cipher_off..cipher_off + 64], &mut plain3, 4));
        assert_eq!(plain3[2], 0x74);
        let name_len = u16::from_le_bytes([plain3[26], plain3[27]]) as usize;
        assert_eq!(name_len, 19);
        assert_eq!(&plain3[32..32 + name_len], b"testfile3encnam.dat");

        let (ok, _, files3) = parse_rar_bytes(r3_bytes.clone(), b"123");
        assert!(ok);
        assert_eq!(files3[0].filename, b"testfile3encnam.dat");

        let wrong3 = RarCryptoContext::make_rar3(b"wrongpw", salt_hdr).unwrap();
        let mut p_right = [0u8; 16];
        let mut p_wrong = [0u8; 16];
        assert!(ctx3.decrypt_range(
            None,
            &r3_bytes[cipher_off..cipher_off + 16],
            &mut p_right,
            1
        ));
        assert!(wrong3.decrypt_range(
            None,
            &r3_bytes[cipher_off..cipher_off + 16],
            &mut p_wrong,
            1
        ));
        assert_eq!(p_right[2], 0x74);
        assert_ne!(p_right, p_wrong);
        assert!(RarCryptoContext::make_rar3(b"", salt_hdr).is_none());

        // 6. StreamCryptoRoundTripTest, MultiBatchRoundTripTest, RandomAccessConsistencyTest,
        // ZeroAndNegativeBlocksTest, MakeRar5RejectsTest
        let r3_rt = RarCryptoContext::make_rar3(b"secret", &[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        let mut crypt5 = crate::rarreader::Rar5Crypt {
            version: 0,
            flags: 0,
            kdf_count: 12,
            salt: [0; 16],
            iv: [0; 16],
            check_value: [0; 12],
            has_check: false,
        };
        for i in 0..16 {
            crypt5.salt[i] = (i + 1) as u8;
            crypt5.iv[i] = (0x40 + i) as u8;
        }
        let r5_rt = RarCryptoContext::make_rar5(b"secret", &crypt5).unwrap();

        let plain_rt: Vec<u8> = (0..5 * 16).map(|i| (i * 7 + 1) as u8).collect();
        let prev_rt: [u8; 16] = core::array::from_fn(|i| (0xA0 + i) as u8);
        for ctx in [&r3_rt, &r5_rt] {
            let mut cipher = vec![0u8; 5 * 16];
            let mut back = vec![0u8; 5 * 16];
            assert!(ctx.encrypt_range(Some(&prev_rt), &plain_rt, &mut cipher, 5));
            assert!(ctx.decrypt_range(Some(&prev_rt), &cipher, &mut back, 5));
            assert_eq!(back, plain_rt);
            assert_ne!(cipher, plain_rt);

            let mut cipher0 = vec![0u8; 5 * 16];
            let mut back0 = vec![0u8; 5 * 16];
            assert!(ctx.encrypt_range(None, &plain_rt, &mut cipher0, 5));
            assert!(ctx.decrypt_range(None, &cipher0, &mut back0, 5));
            assert_eq!(back0, plain_rt);
            assert_ne!(&cipher[..16], &cipher0[..16]);
        }

        // MultiBatchRoundTripTest (70000 blocks > 65536)
        let mut crypt_mb = crypt5;
        crypt_mb.kdf_count = 8;
        for i in 0..16 {
            crypt_mb.salt[i] = (i * 3) as u8;
            crypt_mb.iv[i] = (i * 5 + 1) as u8;
        }
        let ctx_mb = RarCryptoContext::make_rar5(b"secret", &crypt_mb).unwrap();
        let blocks_mb: usize = 70000;
        let plain_mb: Vec<u8> = (0..blocks_mb * 16).map(|i| (i * 131 + 7) as u8).collect();
        let mut cipher_mb = vec![0u8; blocks_mb * 16];
        let mut back_mb = vec![0u8; blocks_mb * 16];
        assert!(ctx_mb.encrypt_range(None, &plain_mb, &mut cipher_mb, blocks_mb as i64));
        assert!(ctx_mb.decrypt_range(None, &cipher_mb, &mut back_mb, blocks_mb as i64));
        assert_eq!(back_mb, plain_mb);
        let edge = 65536usize;
        let prev_edge: &[u8; 16] = cipher_mb[(edge - 1) * 16..edge * 16].try_into().unwrap();
        let mut one = [0u8; 16];
        assert!(ctx_mb.decrypt_range(
            Some(prev_edge),
            &cipher_mb[edge * 16..(edge + 1) * 16],
            &mut one,
            1
        ));
        assert_eq!(&one[..], &plain_mb[edge * 16..(edge + 1) * 16]);

        // RandomAccessConsistencyTest
        let start = 3;
        let mut cipher8 = vec![0u8; 8 * 16];
        let plain8: Vec<u8> = (0..8 * 16).map(|i| (i * 5 + 3) as u8).collect();
        assert!(r3_rt.encrypt_range(None, &plain8, &mut cipher8, 8));
        let prev_block: &[u8; 16] = cipher8[(start - 1) * 16..start * 16].try_into().unwrap();
        let mut part = vec![0u8; (8 - start) * 16];
        assert!(r3_rt.decrypt_range(
            Some(prev_block),
            &cipher8[start * 16..],
            &mut part,
            (8 - start) as i64
        ));
        assert_eq!(part, &plain8[start * 16..]);

        // ZeroAndNegativeBlocksTest
        let mut out16 = [0xABu8; 16];
        assert!(r3_rt.decrypt_range(None, &[0u8; 16], &mut out16, 0));
        assert!(r3_rt.encrypt_range(None, &[0u8; 16], &mut out16, 0));
        assert_eq!(out16[0], 0xAB);
        assert!(!r3_rt.decrypt_range(None, &[0u8; 16], &mut out16, -1));
        assert!(!r3_rt.encrypt_range(None, &[0u8; 16], &mut out16, -4));

        // MakeRar5RejectsTest
        let mut v1 = crypt5;
        v1.version = 1;
        assert!(RarCryptoContext::make_rar5(b"pw", &v1).is_none());
        let mut big = crypt5;
        big.kdf_count = 200;
        assert!(RarCryptoContext::make_rar5(b"pw", &big).is_none());
        assert!(RarCryptoContext::make_rar5(b"", &crypt5).is_none());
    }

    struct MemoryContentSource(Vec<u8>);

    impl ContentSource for MemoryContentSource {
        fn size(&self) -> i64 {
            self.0.len() as i64
        }
        fn read(&self, offset: i64, buf: &mut [u8]) -> ReadResult {
            let sz = buf.len() as i64;
            if offset < 0 || offset + sz > self.0.len() as i64 {
                return Err(ReadError::OutOfRange);
            }
            let start = offset as usize;
            buf.copy_from_slice(&self.0[start..start + buf.len()]);
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemorySourceSet {
        sources: Vec<Option<MemoryContentSource>>,
    }

    impl MemorySourceSet {
        fn push(&mut self, data: Vec<u8>) {
            self.sources.push(Some(MemoryContentSource(data)));
        }
        fn push_null(&mut self) {
            self.sources.push(None);
        }
    }

    impl ContentSourceSet for MemorySourceSet {
        fn get_source(&self, member_index: i32) -> Option<&dyn ContentSource> {
            if member_index < 0 {
                return None;
            }
            self.sources
                .get(member_index as usize)?
                .as_ref()
                .map(|s| s as &dyn ContentSource)
        }
    }

    fn cm_pattern(size: usize, seed: u8) -> Vec<u8> {
        (0..size)
            .map(|i| seed.wrapping_add((i as u8).wrapping_mul(7)))
            .collect()
    }

    fn cm_put_le16(out: &mut Vec<u8>, value: u16) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn cm_put_le32(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn cm_put_vint(out: &mut Vec<u8>, mut value: u64) {
        loop {
            let seven = (value & 0x7f) as u8;
            value >>= 7;
            out.push(seven | if value != 0 { 0x80 } else { 0 });
            if value == 0 {
                break;
            }
        }
    }

    fn build_rar3_store_volume(
        slice: &[u8],
        full_size: i64,
        split_before: bool,
        split_after: bool,
        inner_name: impl AsRef<[u8]>,
        method: u8,
    ) -> Vec<u8> {
        let mut out = vec![0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00];
        cm_put_le16(&mut out, 0);
        out.push(0x73);
        cm_put_le16(&mut out, 0x0011);
        cm_put_le16(&mut out, 13);
        out.extend_from_slice(&[0u8; 6]);

        let name_bytes = inner_name.as_ref();
        let name_len = name_bytes.len() as u16;
        cm_put_le16(&mut out, 0);
        out.push(0x74);
        cm_put_le16(
            &mut out,
            0x8000 | if split_before { 0x0001 } else { 0 } | if split_after { 0x0002 } else { 0 },
        );
        cm_put_le16(&mut out, 32 + name_len);
        cm_put_le32(&mut out, slice.len() as u32);
        cm_put_le32(&mut out, full_size as u32);
        out.push(0);
        cm_put_le32(&mut out, 0);
        cm_put_le32(&mut out, 0);
        out.push(29);
        out.push(method);
        cm_put_le16(&mut out, name_len);
        cm_put_le32(&mut out, 0x20);
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(slice);

        cm_put_le16(&mut out, 0);
        out.push(0x7b);
        cm_put_le16(&mut out, 0);
        cm_put_le16(&mut out, 7);
        seal_rar_headers(&mut out);
        out
    }

    fn build_rar5_store_volume(
        slice: &[u8],
        full_size: i64,
        split_before: bool,
        split_after: bool,
        inner_name: &str,
        method: u64,
    ) -> Vec<u8> {
        let mut out = vec![0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00];
        let mut main_header = Vec::new();
        cm_put_vint(&mut main_header, 1);
        cm_put_vint(&mut main_header, 0);
        cm_put_vint(&mut main_header, 0x01);
        cm_put_le32(&mut out, 0);
        cm_put_vint(&mut out, main_header.len() as u64);
        out.extend_from_slice(&main_header);

        let mut file_header = Vec::new();
        cm_put_vint(&mut file_header, 2);
        cm_put_vint(
            &mut file_header,
            0x02 | if split_before { 0x08 } else { 0 } | if split_after { 0x10 } else { 0 },
        );
        cm_put_vint(&mut file_header, slice.len() as u64);
        cm_put_vint(&mut file_header, 0);
        cm_put_vint(&mut file_header, full_size as u64);
        cm_put_vint(&mut file_header, 0);
        cm_put_vint(&mut file_header, method << 7);
        cm_put_vint(&mut file_header, 0);
        cm_put_vint(&mut file_header, inner_name.len() as u64);
        file_header.extend_from_slice(inner_name.as_bytes());
        cm_put_le32(&mut out, 0);
        cm_put_vint(&mut out, file_header.len() as u64);
        out.extend_from_slice(&file_header);
        out.extend_from_slice(slice);

        let mut end_header = Vec::new();
        cm_put_vint(&mut end_header, 5);
        cm_put_vint(&mut end_header, 0);
        cm_put_vint(&mut end_header, 0);
        cm_put_le32(&mut out, 0);
        cm_put_vint(&mut out, end_header.len() as u64);
        out.extend_from_slice(&end_header);
        seal_rar_headers(&mut out);
        out
    }

    /// A stored RAR5 volume holding several files: (data, full size, split before, split
    /// after, name) each.
    fn build_rar5_multi_volume(entries: &[(&[u8], i64, bool, bool, &str)]) -> Vec<u8> {
        let mut out = vec![0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00];
        let mut main_header = Vec::new();
        cm_put_vint(&mut main_header, 1);
        cm_put_vint(&mut main_header, 0);
        cm_put_vint(&mut main_header, 0x01);
        cm_put_le32(&mut out, 0);
        cm_put_vint(&mut out, main_header.len() as u64);
        out.extend_from_slice(&main_header);
        for &(slice, full_size, split_before, split_after, name) in entries {
            let mut file_header = Vec::new();
            cm_put_vint(&mut file_header, 2);
            cm_put_vint(
                &mut file_header,
                0x02 | if split_before { 0x08 } else { 0 } | if split_after { 0x10 } else { 0 },
            );
            cm_put_vint(&mut file_header, slice.len() as u64);
            cm_put_vint(&mut file_header, 0);
            cm_put_vint(&mut file_header, full_size as u64);
            cm_put_vint(&mut file_header, 0);
            cm_put_vint(&mut file_header, 0);
            cm_put_vint(&mut file_header, 0);
            cm_put_vint(&mut file_header, name.len() as u64);
            file_header.extend_from_slice(name.as_bytes());
            cm_put_le32(&mut out, 0);
            cm_put_vint(&mut out, file_header.len() as u64);
            out.extend_from_slice(&file_header);
            out.extend_from_slice(slice);
        }
        let mut end_header = Vec::new();
        cm_put_vint(&mut end_header, 5);
        cm_put_vint(&mut end_header, 0);
        cm_put_vint(&mut end_header, 0);
        cm_put_le32(&mut out, 0);
        cm_put_vint(&mut out, end_header.len() as u64);
        out.extend_from_slice(&end_header);
        seal_rar_headers(&mut out);
        out
    }

    #[test]
    fn a_sample_beside_the_movie_is_mapped_and_found_in_any_layer_of_a_duplicate() {
        let movie = cm_pattern(300, 3);
        let sample = cm_pattern(80, 101);
        // Target: the movie over two volumes, the sample after it in the second.
        let vol1 = build_rar5_multi_volume(&[(&movie[..200], 300, false, true, "movie.mkv")]);
        let vol2 = build_rar5_multi_volume(&[
            (&movie[200..], 300, true, false, "movie.mkv"),
            (&sample, 80, false, false, "movie-sample.mkv"),
        ]);
        let at = vol2.windows(80).position(|w| w == sample.as_slice()).unwrap() as i64;
        let members = vec![
            SetMember::new(b"t.part1.rar", vol1.len() as i64),
            SetMember::new(b"t.part2.rar", vol2.len() as i64),
        ];
        let mut sources = MemorySourceSet::default();
        sources.push(vol1);
        sources.push(vol2);
        // Holes in the movie's tail and in the sample.
        let mut movie_end = 0;
        if let Some(p) = sources.sources[1]
            .as_ref()
            .unwrap()
            .0
            .windows(100)
            .position(|w| w == &movie[200..])
        {
            movie_end = p as i64 + 100;
        }
        let holes = vec![
            Vec::new(),
            vec![
                NzbgetRsByteRange { offset: movie_end - 10, size: 10 },
                NzbgetRsByteRange { offset: at + 20, size: 30 },
            ],
        ];
        let sets = ContentMapper::build_repair_sets(&members, &holes, &sources, None);
        assert_eq!(sets.len(), 2);
        assert_eq!(sets[0].map.as_ref().unwrap().inner_name_bytes(), b"movie.mkv");
        assert!(sets[0].want.is_none());
        assert_eq!(sets[0].inner_holes, vec![NzbgetRsByteRange { offset: 290, size: 10 }]);
        let want = sets[1].want.clone().unwrap();
        assert_eq!(want, (b"movie-sample.mkv".to_vec(), 80));
        assert_eq!(sets[1].inner_holes, vec![NzbgetRsByteRange { offset: 20, size: 30 }]);

        // Duplicates: the sample beside a nested set holding the movie, or inside it.
        let read_through = |map: &ContentMap, src: &MemorySourceSet| -> Vec<u8> {
            let mut out = vec![0u8; map.inner_size() as usize];
            for r in map.runs() {
                let s = src.get_source(r.member_index).unwrap();
                let dst = r.inner_offset as usize;
                assert!(s.read(r.member_offset, &mut out[dst..dst + r.size as usize]).is_ok());
            }
            out
        };
        let one = MemberSet { format: MemberFormat::Rar, members: vec![0] };
        let donor_members = vec![SetMember::new(b"d.rar", 0)];
        let inner_movie = build_rar5_multi_volume(&[(&movie, 300, false, false, "movie.mkv")]);
        let beside = build_rar5_multi_volume(&[
            (&inner_movie, inner_movie.len() as i64, false, false, "inner.rar"),
            (&sample, 80, false, false, "movie-sample.mkv"),
        ]);
        let inner_both = build_rar5_multi_volume(&[
            (&movie, 300, false, false, "movie.mkv"),
            (&sample, 80, false, false, "movie-sample.mkv"),
        ]);
        let inside = build_rar5_multi_volume(&[(
            &inner_both,
            inner_both.len() as i64,
            false,
            false,
            "inner.rar",
        )]);
        for donor in [beside, inside] {
            let mut d = MemorySourceSet::default();
            d.push(donor);
            let map =
                ContentMapper::build_map_wanting(&donor_members, &one, &d, None, true, &want).unwrap();
            assert_eq!(map.inner_size(), 80);
            assert_eq!(read_through(&map, &d), sample);
            // The payload map is still the movie.
            let movie_map = ContentMapper::build_map(&donor_members, &one, &d, None).unwrap();
            assert_eq!(read_through(&movie_map, &d), movie);
        }
        assert!(is_side_file_name(b"x-sample.MKV") && is_side_file_name(b"x.nfo"));
        assert!(!is_side_file_name(b"x.r00") && !is_side_file_name(b"x.001"));
        assert!(!is_side_file_name(b"x.rar") && !is_side_file_name(b"x.sfv"));
        // A duplicate posting the sample as a file of its own lends it too.
        let bare_members = vec![SetMember::new(b"Movie-Sample.mkv", 80)];
        let bare = MemberSet { format: MemberFormat::Bare, members: vec![0] };
        let mut d = MemorySourceSet::default();
        d.push(sample.clone());
        let map = ContentMapper::build_map_wanting(&bare_members, &bare, &d, None, true, &want).unwrap();
        assert_eq!(read_through(&map, &d), sample);
        let other_members = vec![SetMember::new(b"other.mkv", 80)];
        assert!(ContentMapper::build_map_wanting(&other_members, &bare, &d, None, true, &want).is_err());
        // A file no layer holds is not mapped.
        let mut d = MemorySourceSet::default();
        d.push(inner_movie);
        let missing = (b"other.mkv".to_vec(), 80);
        assert!(ContentMapper::build_map_wanting(&donor_members, &one, &d, None, true, &missing).is_err());
    }

    fn build_rar3_encrypted_data_volume(slice: &[u8], full_size: i64, inner_name: &str) -> Vec<u8> {
        let mut out = vec![0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00];
        cm_put_le16(&mut out, 0);
        out.push(0x73);
        cm_put_le16(&mut out, 0x0011);
        cm_put_le16(&mut out, 13);
        out.extend_from_slice(&[0u8; 6]);

        let name_bytes = inner_name.as_bytes();
        let name_len = name_bytes.len() as u16;
        cm_put_le16(&mut out, 0);
        out.push(0x74);
        cm_put_le16(&mut out, 0x8000 | 0x0004);
        cm_put_le16(&mut out, 32 + name_len);
        cm_put_le32(&mut out, slice.len() as u32);
        cm_put_le32(&mut out, full_size as u32);
        out.push(0);
        cm_put_le32(&mut out, 0);
        cm_put_le32(&mut out, 0);
        out.push(29);
        out.push(0x30);
        cm_put_le16(&mut out, name_len);
        cm_put_le32(&mut out, 0x20);
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(slice);

        cm_put_le16(&mut out, 0);
        out.push(0x7b);
        cm_put_le16(&mut out, 0);
        cm_put_le16(&mut out, 7);
        seal_rar_headers(&mut out);
        out
    }

    fn build_rar3_encrypted_header_volume() -> Vec<u8> {
        let mut out = vec![0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00];
        cm_put_le16(&mut out, 0);
        out.push(0x73);
        cm_put_le16(&mut out, 0x0091);
        cm_put_le16(&mut out, 13);
        out.extend_from_slice(&[0u8; 6]);
        seal_rar_headers(&mut out);
        out
    }

    fn build_rar3_enc_store_volume(
        cipher: &[u8],
        full_size: i64,
        split_before: bool,
        split_after: bool,
        salt: &[u8; 8],
        inner_name: &str,
    ) -> Vec<u8> {
        let mut out = vec![0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00];
        cm_put_le16(&mut out, 0);
        out.push(0x73);
        cm_put_le16(&mut out, 0x0011);
        cm_put_le16(&mut out, 13);
        out.extend_from_slice(&[0u8; 6]);

        let name_bytes = inner_name.as_bytes();
        let name_len = name_bytes.len() as u16;
        cm_put_le16(&mut out, 0);
        out.push(0x74);
        cm_put_le16(
            &mut out,
            0x8000
                | 0x0400
                | 0x0004
                | if split_before { 0x0001 } else { 0 }
                | if split_after { 0x0002 } else { 0 },
        );
        cm_put_le16(&mut out, 32 + name_len + 8);
        cm_put_le32(&mut out, cipher.len() as u32);
        cm_put_le32(&mut out, full_size as u32);
        out.push(0);
        cm_put_le32(&mut out, 0);
        cm_put_le32(&mut out, 0);
        out.push(29);
        out.push(0x30);
        cm_put_le16(&mut out, name_len);
        cm_put_le32(&mut out, 0x20);
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(salt);
        out.extend_from_slice(cipher);

        cm_put_le16(&mut out, 0);
        out.push(0x7b);
        cm_put_le16(&mut out, 0);
        cm_put_le16(&mut out, 7);
        seal_rar_headers(&mut out);
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn build_rar5_enc_store_volume(
        cipher: &[u8],
        full_size: i64,
        split_before: bool,
        split_after: bool,
        kdf_count: u8,
        salt: &[u8; 16],
        iv: &[u8; 16],
        check: Option<&[u8; 12]>,
        inner_name: &str,
    ) -> Vec<u8> {
        let mut out = vec![0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00];
        let mut main_header = Vec::new();
        cm_put_vint(&mut main_header, 1);
        cm_put_vint(&mut main_header, 0);
        cm_put_vint(&mut main_header, 0x01);
        cm_put_le32(&mut out, 0);
        cm_put_vint(&mut out, main_header.len() as u64);
        out.extend_from_slice(&main_header);

        let mut content = Vec::new();
        cm_put_vint(&mut content, 0);
        cm_put_vint(&mut content, if check.is_some() { 0x01 } else { 0 });
        content.push(kdf_count);
        content.extend_from_slice(salt);
        content.extend_from_slice(iv);
        if let Some(chk) = check {
            content.extend_from_slice(chk);
        }
        let mut record = Vec::new();
        cm_put_vint(&mut record, 0x01);
        record.extend_from_slice(&content);
        let mut extra = Vec::new();
        cm_put_vint(&mut extra, record.len() as u64);
        extra.extend_from_slice(&record);

        let mut file_header = Vec::new();
        cm_put_vint(&mut file_header, 2);
        cm_put_vint(
            &mut file_header,
            0x01 | 0x02 | if split_before { 0x08 } else { 0 } | if split_after { 0x10 } else { 0 },
        );
        cm_put_vint(&mut file_header, extra.len() as u64);
        cm_put_vint(&mut file_header, cipher.len() as u64);
        cm_put_vint(&mut file_header, 0);
        cm_put_vint(&mut file_header, full_size as u64);
        cm_put_vint(&mut file_header, 0);
        cm_put_vint(&mut file_header, 0);
        cm_put_vint(&mut file_header, 0);
        cm_put_vint(&mut file_header, inner_name.len() as u64);
        file_header.extend_from_slice(inner_name.as_bytes());
        file_header.extend_from_slice(&extra);
        cm_put_le32(&mut out, 0);
        cm_put_vint(&mut out, file_header.len() as u64);
        out.extend_from_slice(&file_header);
        out.extend_from_slice(cipher);

        let mut end_header = Vec::new();
        cm_put_vint(&mut end_header, 5);
        cm_put_vint(&mut end_header, 0);
        cm_put_vint(&mut end_header, 0);
        cm_put_le32(&mut out, 0);
        cm_put_vint(&mut out, end_header.len() as u64);
        out.extend_from_slice(&end_header);
        seal_rar_headers(&mut out);
        out
    }

    fn build_stored_zip(files: &[(impl AsRef<[u8]>, &[u8])], method: u16, flags: u16) -> Vec<u8> {
        let mut out = Vec::new();
        let mut local_offsets = Vec::new();
        for (name, data) in files {
            let name_bytes = name.as_ref();
            local_offsets.push(out.len() as u32);
            cm_put_le32(&mut out, 0x04034b50);
            cm_put_le16(&mut out, 20);
            cm_put_le16(&mut out, flags);
            cm_put_le16(&mut out, method);
            cm_put_le16(&mut out, 0);
            cm_put_le16(&mut out, 0);
            cm_put_le32(&mut out, 0);
            cm_put_le32(&mut out, data.len() as u32);
            cm_put_le32(&mut out, data.len() as u32);
            cm_put_le16(&mut out, name_bytes.len() as u16);
            cm_put_le16(&mut out, 0);
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);
        }
        let cd_start = out.len() as u32;
        for (i, (name, data)) in files.iter().enumerate() {
            let name_bytes = name.as_ref();
            cm_put_le32(&mut out, 0x02014b50);
            cm_put_le16(&mut out, 20);
            cm_put_le16(&mut out, 20);
            cm_put_le16(&mut out, flags);
            cm_put_le16(&mut out, method);
            cm_put_le16(&mut out, 0);
            cm_put_le16(&mut out, 0);
            cm_put_le32(&mut out, 0);
            cm_put_le32(&mut out, data.len() as u32);
            cm_put_le32(&mut out, data.len() as u32);
            cm_put_le16(&mut out, name_bytes.len() as u16);
            cm_put_le16(&mut out, 0);
            cm_put_le16(&mut out, 0);
            cm_put_le16(&mut out, 0);
            cm_put_le16(&mut out, 0);
            cm_put_le32(&mut out, 0);
            cm_put_le32(&mut out, local_offsets[i]);
            out.extend_from_slice(name_bytes);
        }
        let cd_size = (out.len() as u32) - cd_start;
        cm_put_le32(&mut out, 0x06054b50);
        cm_put_le16(&mut out, 0);
        cm_put_le16(&mut out, 0);
        cm_put_le16(&mut out, files.len() as u16);
        cm_put_le16(&mut out, files.len() as u16);
        cm_put_le32(&mut out, cd_size);
        cm_put_le32(&mut out, cd_start);
        cm_put_le16(&mut out, 0);
        out
    }

    fn cm_put_7z_number(out: &mut Vec<u8>, value: u64) {
        let mut first_byte: u8 = 0;
        let mut mask: u8 = 0x80;
        let mut extra_bytes = 0usize;
        while extra_bytes < 8 && value >= (1u64 << (7 * (extra_bytes + 1))) {
            first_byte |= mask;
            mask >>= 1;
            extra_bytes += 1;
        }
        if extra_bytes < 8 {
            first_byte |= (value >> (8 * extra_bytes)) as u8;
        }
        out.push(first_byte);
        for i in 0..extra_bytes {
            out.push(((value >> (8 * i)) & 0xff) as u8);
        }
    }

    fn build_7z_copy(files: &[(&str, &[u8])], coder_id: u8) -> Vec<u8> {
        let mut header = vec![0x01, 0x04, 0x06];
        cm_put_7z_number(&mut header, 0);
        cm_put_7z_number(&mut header, files.len() as u64);
        header.push(0x09);
        for &(_, data) in files {
            cm_put_7z_number(&mut header, data.len() as u64);
        }
        header.push(0x00);
        header.push(0x07);
        header.push(0x0b);
        cm_put_7z_number(&mut header, files.len() as u64);
        header.push(0x00);
        for _ in 0..files.len() {
            cm_put_7z_number(&mut header, 1);
            header.push(0x01);
            header.push(coder_id);
        }
        header.push(0x0c);
        for &(_, data) in files {
            cm_put_7z_number(&mut header, data.len() as u64);
        }
        header.push(0x00);
        header.push(0x00);
        header.push(0x05);
        cm_put_7z_number(&mut header, files.len() as u64);
        let mut names = vec![0x00];
        for &(name, _) in files {
            for &ch in name.as_bytes() {
                names.push(ch);
                names.push(0x00);
            }
            names.push(0x00);
            names.push(0x00);
        }
        header.push(0x11);
        cm_put_7z_number(&mut header, names.len() as u64);
        header.extend_from_slice(&names);
        header.push(0x00);
        header.push(0x00);

        let mut data = Vec::new();
        for &(_, bytes) in files {
            data.extend_from_slice(bytes);
        }
        wrap_7z_header(&header, &data)
    }

    fn wrap_7z_header(header: &[u8], data: &[u8]) -> Vec<u8> {
        let mut out = vec![b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c, 0, 4];
        cm_put_le32(&mut out, 0);
        out.extend_from_slice(&(data.len() as u64).to_le_bytes());
        out.extend_from_slice(&(header.len() as u64).to_le_bytes());
        cm_put_le32(&mut out, 0);
        out.extend_from_slice(data);
        out.extend_from_slice(header);
        out
    }

    fn append_7z_single_file_info(header: &mut Vec<u8>, name: &str) {
        header.push(0x05);
        cm_put_7z_number(header, 1);
        let mut names = vec![0x00];
        for &ch in name.as_bytes() {
            names.push(ch);
            names.push(0x00);
        }
        names.push(0x00);
        names.push(0x00);
        header.push(0x11);
        cm_put_7z_number(header, names.len() as u64);
        header.extend_from_slice(&names);
        header.push(0x00);
    }

    fn encrypt_padded(ctx: &RarCryptoContext, plain: &[u8]) -> Vec<u8> {
        let padded = (plain.len() + 15) / 16 * 16;
        let mut input = vec![0u8; padded];
        input[..plain.len()].copy_from_slice(plain);
        let mut out = vec![0u8; padded];
        assert!(ctx.encrypt_range(None, &input, &mut out, (padded / 16) as i64));
        out
    }

    /// Full pure-Rust port of `tests/postprocess/ContentMap.cpp` (all 27 `BOOST_AUTO_TEST_CASE` tests).
    #[test]
    fn content_map_full_suite_port_from_cpp() {
        // 1. ContentMapModelTest
        {
            let mut map = ContentMap::default();
            map.set_inner_name("movie.mkv");
            map.set_inner_size(100);
            map.runs_mut().push(NzbgetRsContentRun {
                inner_offset: 0,
                member_index: 0,
                member_offset: 20,
                size: 60,
            });
            map.runs_mut().push(NzbgetRsContentRun {
                inner_offset: 60,
                member_index: 1,
                member_offset: 20,
                size: 40,
            });

            let inner = map.map_to_inner(
                0,
                NzbgetRsByteRange {
                    offset: 0,
                    size: 30,
                },
            );
            assert_eq!(
                inner,
                vec![NzbgetRsByteRange {
                    offset: 0,
                    size: 10
                }]
            );

            let pieces = map.map_from_inner(NzbgetRsByteRange {
                offset: 50,
                size: 20,
            });
            assert_eq!(
                pieces,
                vec![
                    NzbgetRsMemberRange {
                        member_index: 0,
                        offset: 70,
                        size: 10,
                    },
                    NzbgetRsMemberRange {
                        member_index: 1,
                        offset: 20,
                        size: 10,
                    },
                ]
            );

            assert!(map
                .map_to_inner(
                    0,
                    NzbgetRsByteRange {
                        offset: 0,
                        size: 20
                    }
                )
                .is_empty());

            map.exclude_member(0);
            assert!(map
                .map_to_inner(
                    0,
                    NzbgetRsByteRange {
                        offset: 20,
                        size: 60
                    }
                )
                .is_empty());
            let after = map.map_from_inner(NzbgetRsByteRange {
                offset: 0,
                size: 100,
            });
            assert_eq!(after.len(), 1);
            assert_eq!(after[0].member_index, 1);
        }

        // 2. CompositeSourceTest
        {
            let mut sources = MemorySourceSet::default();
            sources.push(cm_pattern(10, 1));
            sources.push(cm_pattern(20, 2));
            sources.push(cm_pattern(5, 3));

            let composite = CompositeSource::new(&sources, vec![0, 1, 2], vec![10, 20, 5]);
            assert_eq!(composite.size(), 35);

            let mut buffer = [0u8; 15];
            assert!(composite.read(5, &mut buffer).is_ok());
            let member0 = cm_pattern(10, 1);
            let member1 = cm_pattern(20, 2);
            assert_eq!(&buffer[..5], &member0[5..10]);
            assert_eq!(&buffer[5..15], &member1[..10]);

            assert!(composite.read(30, &mut buffer[..10]).is_err());

            let pieces = composite.to_members(NzbgetRsByteRange {
                offset: 8,
                size: 24,
            });
            assert_eq!(
                pieces,
                vec![
                    NzbgetRsMemberRange {
                        member_index: 0,
                        offset: 8,
                        size: 2,
                    },
                    NzbgetRsMemberRange {
                        member_index: 1,
                        offset: 0,
                        size: 20,
                    },
                    NzbgetRsMemberRange {
                        member_index: 2,
                        offset: 0,
                        size: 2,
                    },
                ]
            );
        }

        // 3. ContentMapperGroupSetsTest
        {
            let members: Vec<SetMember> = [
                "Rel.part02.rar",
                "Rel.part01.rar",
                "old.r00",
                "old.rar",
                "old.r01",
                "span.z01",
                "span.zip",
                "span.z02",
                "seven.7z.002",
                "seven.7z.001",
                "movie.mkv.001",
                "movie.mkv.002",
                "bare.mkv",
                "Rel.vol00+01.par2",
                "gap.part01.rar",
                "gap.part03.rar",
                "readme.txt",
            ]
            .into_iter()
            .map(|n| SetMember::new(n, 100))
            .collect();

            let sets = ContentMapper::group_sets(&members);
            assert_eq!(sets.len(), 6);
            assert_eq!(
                sets[0],
                MemberSet {
                    format: MemberFormat::Rar,
                    members: vec![1, 0],
                }
            );
            assert_eq!(
                sets[1],
                MemberSet {
                    format: MemberFormat::Rar,
                    members: vec![3, 2, 4],
                }
            );
            assert_eq!(
                sets[2],
                MemberSet {
                    format: MemberFormat::Zip,
                    members: vec![5, 7, 6],
                }
            );
            assert_eq!(
                sets[3],
                MemberSet {
                    format: MemberFormat::SevenZip,
                    members: vec![9, 8],
                }
            );
            assert_eq!(
                sets[4],
                MemberSet {
                    format: MemberFormat::Split,
                    members: vec![10, 11],
                }
            );
            assert_eq!(
                sets[5],
                MemberSet {
                    format: MemberFormat::Bare,
                    members: vec![12],
                }
            );
        }

        // 4. ContentMapperSplitAndBareMapTest
        {
            let members = vec![
                SetMember::new("movie.mkv.001", 0),
                SetMember::new("movie.mkv.002", 0),
                SetMember::new("bare.mkv", 0),
            ];
            let mut sources = MemorySourceSet::default();
            sources.push(cm_pattern(30, 1));
            sources.push(cm_pattern(12, 2));
            sources.push(cm_pattern(50, 3));

            let split_set = MemberSet {
                format: MemberFormat::Split,
                members: vec![0, 1],
            };
            let split_map = ContentMapper::build_map(&members, &split_set, &sources, None).unwrap();
            assert_eq!(split_map.inner_name(), "movie.mkv");
            assert_eq!(split_map.inner_size(), 42);
            assert_eq!(split_map.runs().len(), 2);
            assert_eq!(split_map.runs()[1].inner_offset, 30);
            assert_eq!(split_map.runs()[1].member_offset, 0);

            let bare_set = MemberSet {
                format: MemberFormat::Bare,
                members: vec![2],
            };
            let bare_map = ContentMapper::build_map(&members, &bare_set, &sources, None).unwrap();
            assert_eq!(bare_map.inner_name(), "bare.mkv");
            assert_eq!(bare_map.inner_size(), 50);
            assert_eq!(bare_map.runs().len(), 1);
            assert_eq!(bare_map.runs()[0].member_offset, 0);

            let mut holed = MemorySourceSet::default();
            holed.push(cm_pattern(30, 1));
            let bad_set = MemberSet {
                format: MemberFormat::Split,
                members: vec![0, 1],
            };
            assert!(ContentMapper::build_map(&members, &bad_set, &holed, None).is_err());

            let rar_set = MemberSet {
                format: MemberFormat::Rar,
                members: vec![0],
            };
            assert!(ContentMapper::build_map(&members, &rar_set, &sources, None).is_err());
        }

        // 5. ContentMapperRarStoreMapTest
        {
            let inner = cm_pattern(100, 5);
            let slice0 = &inner[..40];
            let slice1 = &inner[40..80];
            let slice2 = &inner[80..];

            let members = vec![
                SetMember::new("rel.part01.rar", 0),
                SetMember::new("rel.part02.rar", 0),
                SetMember::new("rel.part03.rar", 0),
            ];
            let mut sources = MemorySourceSet::default();
            sources.push(build_rar3_store_volume(
                slice0,
                100,
                false,
                true,
                "inner.mkv",
                0x30,
            ));
            sources.push(build_rar3_store_volume(
                slice1,
                100,
                true,
                true,
                "inner.mkv",
                0x30,
            ));
            sources.push(build_rar3_store_volume(
                slice2,
                100,
                true,
                false,
                "inner.mkv",
                0x30,
            ));

            let set = MemberSet {
                format: MemberFormat::Rar,
                members: vec![0, 1, 2],
            };
            let map = ContentMapper::build_map(&members, &set, &sources, None).unwrap();
            assert_eq!(map.inner_name(), "inner.mkv");
            assert_eq!(map.inner_size(), 100);
            assert_eq!(map.runs().len(), 3);

            let mut reassembled = vec![0u8; 100];
            for piece in map.map_from_inner(NzbgetRsByteRange {
                offset: 0,
                size: 100,
            }) {
                let source = sources.get_source(piece.member_index).unwrap();
                let inner_pos = map.map_to_inner(
                    piece.member_index,
                    NzbgetRsByteRange {
                        offset: piece.offset,
                        size: piece.size,
                    },
                );
                assert_eq!(inner_pos.len(), 1);
                let dst = inner_pos[0].offset as usize;
                assert!(source.read(
                    piece.offset,
                    &mut reassembled[dst..dst + piece.size as usize]
                ).is_ok());
            }
            assert_eq!(reassembled, inner);

            let mut sources5 = MemorySourceSet::default();
            sources5.push(build_rar5_store_volume(
                slice0,
                100,
                false,
                true,
                "inner.mkv",
                0,
            ));
            sources5.push(build_rar5_store_volume(
                slice1,
                100,
                true,
                true,
                "inner.mkv",
                0,
            ));
            sources5.push(build_rar5_store_volume(
                slice2,
                100,
                true,
                false,
                "inner.mkv",
                0,
            ));
            let map5 = ContentMapper::build_map(&members, &set, &sources5, None).unwrap();
            assert_eq!(map5.inner_size(), 100);
            assert_eq!(map5.runs().len(), 3);

            // non-UTF8 CP437 inner filename preserves exact raw bytes
            let mut non_utf8_sources = MemorySourceSet::default();
            non_utf8_sources.push(build_rar3_store_volume(
                &inner,
                100,
                false,
                false,
                b"caf\x82.mkv",
                0x30,
            ));
            let single_set = MemberSet {
                format: MemberFormat::Rar,
                members: vec![0],
            };
            let non_utf8_map =
                ContentMapper::build_map(&members, &single_set, &non_utf8_sources, None).unwrap();
            assert_eq!(non_utf8_map.inner_name_bytes(), b"caf\x82.mkv");
        }

        // 6. ContentMapperRarMapDegradationTest
        {
            let inner = cm_pattern(100, 6);
            let slice0 = &inner[..40];
            let slice1 = &inner[40..80];
            let slice2 = &inner[80..];
            let members = vec![
                SetMember::new("rel.part01.rar", 0),
                SetMember::new("rel.part02.rar", 0),
                SetMember::new("rel.part03.rar", 0),
            ];
            let set = MemberSet {
                format: MemberFormat::Rar,
                members: vec![0, 1, 2],
            };

            // one unreadable volume
            {
                let mut sources = MemorySourceSet::default();
                sources.push(build_rar3_store_volume(
                    slice0,
                    100,
                    false,
                    true,
                    "inner.mkv",
                    0x30,
                ));
                sources.push_null();
                sources.push(build_rar3_store_volume(
                    slice2,
                    100,
                    true,
                    false,
                    "inner.mkv",
                    0x30,
                ));
                let map = ContentMapper::build_map(&members, &set, &sources, None).unwrap();
                assert_eq!(map.runs().len(), 2);
                assert!(map
                    .map_from_inner(NzbgetRsByteRange {
                        offset: 40,
                        size: 40
                    })
                    .is_empty());
                assert_eq!(map.runs()[1].inner_offset, 80);
            }

            // two unreadable volumes
            {
                let mut sources = MemorySourceSet::default();
                sources.push(build_rar3_store_volume(
                    slice0,
                    100,
                    false,
                    true,
                    "inner.mkv",
                    0x30,
                ));
                sources.push_null();
                sources.push_null();
                assert!(ContentMapper::build_map(&members, &set, &sources, None).is_err());
            }

            // compressed method
            {
                let mut sources = MemorySourceSet::default();
                sources.push(build_rar3_store_volume(
                    slice0,
                    100,
                    false,
                    false,
                    "inner.mkv",
                    0x33,
                ));
                let single = MemberSet {
                    format: MemberFormat::Rar,
                    members: vec![0],
                };
                let err = ContentMapper::build_map(&members, &single, &sources, None)
                    .err()
                    .unwrap();
                assert!(err.to_string().contains("store"));
            }

            // non-media inner file
            {
                let whole = cm_pattern(40, 7);
                let mut sources = MemorySourceSet::default();
                sources.push(build_rar3_store_volume(
                    &whole,
                    40,
                    false,
                    false,
                    "inner.iso",
                    0x30,
                ));
                let single = MemberSet {
                    format: MemberFormat::Rar,
                    members: vec![0],
                };
                let err = ContentMapper::build_map(&members, &single, &sources, None)
                    .err()
                    .unwrap();
                assert_eq!(err.to_string(), "inner file is not a media file");
            }

            // packed sizes that do not sum to inner size
            {
                let mut sources = MemorySourceSet::default();
                sources.push(build_rar3_store_volume(
                    slice0,
                    100,
                    false,
                    true,
                    "inner.mkv",
                    0x30,
                ));
                sources.push(build_rar3_store_volume(
                    slice1,
                    100,
                    true,
                    true,
                    "inner.mkv",
                    0x30,
                ));
                sources.push(build_rar3_store_volume(
                    &slice2[..slice2.len() - 5],
                    100,
                    true,
                    false,
                    "inner.mkv",
                    0x30,
                ));
                let err = ContentMapper::build_map(&members, &set, &sources, None)
                    .err()
                    .unwrap();
                assert!(err.to_string().contains("sum"));
            }

            // packed sizes exceed inner size
            {
                let mut sources = MemorySourceSet::default();
                sources.push(build_rar3_store_volume(
                    &cm_pattern(60, 10),
                    100,
                    false,
                    true,
                    "inner.mkv",
                    0x30,
                ));
                sources.push_null();
                sources.push(build_rar3_store_volume(
                    &cm_pattern(60, 11),
                    100,
                    true,
                    false,
                    "inner.mkv",
                    0x30,
                ));
                let err = ContentMapper::build_map(&members, &set, &sources, None)
                    .err()
                    .unwrap();
                assert!(err.to_string().contains("exceed"));
            }

            // encrypted archive headers without password
            {
                let mut sources = MemorySourceSet::default();
                sources.push(build_rar3_encrypted_header_volume());
                let single = MemberSet {
                    format: MemberFormat::Rar,
                    members: vec![0],
                };
                let err = ContentMapper::build_map(&members, &single, &sources, None)
                    .err()
                    .unwrap();
                assert_eq!(err.to_string(), "encrypted archive headers");
            }

            // encrypted archive data without password
            {
                let mut sources = MemorySourceSet::default();
                sources.push(build_rar3_encrypted_data_volume(
                    &cm_pattern(100, 12),
                    100,
                    "inner.mkv",
                ));
                let single = MemberSet {
                    format: MemberFormat::Rar,
                    members: vec![0],
                };
                let err = ContentMapper::build_map(&members, &single, &sources, None)
                    .err()
                    .unwrap();
                assert_eq!(err.to_string(), "encrypted archive data");
            }

            // inconsistent inner file size
            {
                let mut sources = MemorySourceSet::default();
                sources.push(build_rar3_store_volume(
                    &cm_pattern(100, 13),
                    100,
                    false,
                    false,
                    "inner.mkv",
                    0x30,
                ));
                sources.push(build_rar3_store_volume(
                    &cm_pattern(30, 14),
                    90,
                    false,
                    false,
                    "inner.mkv",
                    0x30,
                ));
                let pair = MemberSet {
                    format: MemberFormat::Rar,
                    members: vec![0, 1],
                };
                let err = ContentMapper::build_map(&members, &pair, &sources, None)
                    .err()
                    .unwrap();
                assert_eq!(err.to_string(), "inconsistent inner file size across volumes");
            }
        }

        // 7. ContentMapperZipStoreMapTest
        {
            let inner = cm_pattern(90, 8);
            let nfo = cm_pattern(10, 9);
            let zip_bytes = build_stored_zip(
                &[("release/info.nfo", &nfo), ("release/movie.mkv", &inner)],
                0,
                0,
            );

            // lone .zip
            {
                let members = vec![SetMember::new("rel.zip", 0)];
                let mut sources = MemorySourceSet::default();
                sources.push(zip_bytes.clone());
                let set = MemberSet {
                    format: MemberFormat::Zip,
                    members: vec![0],
                };
                let map = ContentMapper::build_map(&members, &set, &sources, None).unwrap();
                assert_eq!(map.inner_name(), "movie.mkv");
                assert_eq!(map.inner_size(), 90);
                assert_eq!(map.runs().len(), 1);
                let mut data = vec![0u8; 90];
                let run = &map.runs()[0];
                assert!(sources
                    .get_source(0)
                    .unwrap()
                    .read(run.member_offset, &mut data)
                    .is_ok());
                assert_eq!(data, inner);
            }

            // non-UTF8 CP437 entry in .zip preserves exact raw bytes
            {
                let members = vec![SetMember::new("rel.zip", 0)];
                let mut sources = MemorySourceSet::default();
                sources.push(build_stored_zip(
                    &[(&b"release/caf\x82.mkv"[..], &inner)],
                    0,
                    0,
                ));
                let set = MemberSet {
                    format: MemberFormat::Zip,
                    members: vec![0],
                };
                let map = ContentMapper::build_map(&members, &set, &sources, None).unwrap();
                assert_eq!(map.inner_name_bytes(), b"caf\x82.mkv");
            }

            // spanned zip
            {
                let members = vec![
                    SetMember::new("rel.z01", 0),
                    SetMember::new("rel.z02", 0),
                    SetMember::new("rel.zip", 0),
                ];
                let mut sources = MemorySourceSet::default();
                sources.push(zip_bytes[..40].to_vec());
                sources.push(zip_bytes[40..95].to_vec());
                sources.push(zip_bytes[95..].to_vec());
                let set = MemberSet {
                    format: MemberFormat::Zip,
                    members: vec![0, 1, 2],
                };
                let map = ContentMapper::build_map(&members, &set, &sources, None).unwrap();
                assert_eq!(map.inner_size(), 90);

                let mut reassembled = vec![0u8; 90];
                for piece in map.map_from_inner(NzbgetRsByteRange {
                    offset: 0,
                    size: 90,
                }) {
                    let inner_pos = map.map_to_inner(
                        piece.member_index,
                        NzbgetRsByteRange {
                            offset: piece.offset,
                            size: piece.size,
                        },
                    );
                    assert_eq!(inner_pos.len(), 1);
                    let dst = inner_pos[0].offset as usize;
                    assert!(sources.get_source(piece.member_index)
                        .unwrap()
                        .read(piece.offset, &mut reassembled[dst..dst + piece.size as usize])
                        .is_ok());
                }
                assert_eq!(reassembled, inner);
            }
        }

        // 8. ContentMapperZipDegradationTest
        {
            let inner = cm_pattern(50, 10);
            let members = vec![SetMember::new("rel.zip", 0)];
            let set = MemberSet {
                format: MemberFormat::Zip,
                members: vec![0],
            };

            // compressed
            {
                let mut sources = MemorySourceSet::default();
                sources.push(build_stored_zip(&[("movie.mkv", &inner)], 8, 0));
                let err = ContentMapper::build_map(&members, &set, &sources, None)
                    .err()
                    .unwrap();
                assert!(err.to_string().contains("stored"));
            }

            // encrypted
            {
                let mut sources = MemorySourceSet::default();
                sources.push(build_stored_zip(&[("movie.mkv", &inner)], 0, 1));
                let err = ContentMapper::build_map(&members, &set, &sources, None)
                    .err()
                    .unwrap();
                assert!(err.to_string().contains("encrypted"));
            }

            // zip64 per-entry extra
            {
                let zip_bytes = build_stored_zip(&[("movie.mkv", &inner)], 0, 0);
                let eocd = zip_bytes.len() - 22;
                let cd_start =
                    u32::from_le_bytes(zip_bytes[eocd + 16..eocd + 20].try_into().unwrap())
                        as usize;
                let mut rebuilt = zip_bytes[..cd_start].to_vec();
                let mut entry = zip_bytes[cd_start..eocd].to_vec();
                entry[20..28].fill(0xff);
                entry[42..46].fill(0xff);
                entry[30] = 28;
                entry[31] = 0;
                let mut extra = Vec::new();
                cm_put_le16(&mut extra, 0x0001);
                cm_put_le16(&mut extra, 24);
                for _ in 0..2 {
                    extra.push(50);
                    extra.extend_from_slice(&[0u8; 7]);
                }
                extra.extend_from_slice(&[0u8; 8]);
                entry.extend_from_slice(&extra);
                let new_cd_size = entry.len() as u16;
                rebuilt.extend_from_slice(&entry);
                let mut trailer = zip_bytes[eocd..].to_vec();
                trailer[12] = (new_cd_size & 0xff) as u8;
                trailer[13] = (new_cd_size >> 8) as u8;
                rebuilt.extend_from_slice(&trailer);

                let mut sources = MemorySourceSet::default();
                sources.push(rebuilt);
                let map = ContentMapper::build_map(&members, &set, &sources, None).unwrap();
                assert_eq!(map.inner_size(), 50);
            }
        }

        // 9. ContentMapperSevenZipCopyMapTest
        {
            let inner = cm_pattern(90, 11);
            let nfo = cm_pattern(10, 12);
            let archive = build_7z_copy(&[("info.nfo", &nfo), ("movie.mkv", &inner)], 0x00);

            // lone .7z
            {
                let members = vec![SetMember::new("rel.7z", 0)];
                let mut sources = MemorySourceSet::default();
                sources.push(archive.clone());
                let set = MemberSet {
                    format: MemberFormat::SevenZip,
                    members: vec![0],
                };
                let map = ContentMapper::build_map(&members, &set, &sources, None).unwrap();
                assert_eq!(map.inner_name(), "movie.mkv");
                assert_eq!(map.inner_size(), 90);
                assert_eq!(map.runs().len(), 1);
                assert_eq!(map.runs()[0].member_offset, 32 + 10);
            }

            // .7z.001/.7z.002 splits
            {
                let members = vec![
                    SetMember::new("rel.7z.001", 0),
                    SetMember::new("rel.7z.002", 0),
                ];
                let mut sources = MemorySourceSet::default();
                sources.push(archive[..60].to_vec());
                sources.push(archive[60..].to_vec());
                let set = MemberSet {
                    format: MemberFormat::SevenZip,
                    members: vec![0, 1],
                };
                let map = ContentMapper::build_map(&members, &set, &sources, None).unwrap();
                assert_eq!(map.inner_size(), 90);
                let mut reassembled = vec![0u8; 90];
                for piece in map.map_from_inner(NzbgetRsByteRange {
                    offset: 0,
                    size: 90,
                }) {
                    let inner_pos = map.map_to_inner(
                        piece.member_index,
                        NzbgetRsByteRange {
                            offset: piece.offset,
                            size: piece.size,
                        },
                    );
                    assert_eq!(inner_pos.len(), 1);
                    let dst = inner_pos[0].offset as usize;
                    assert!(sources.get_source(piece.member_index)
                        .unwrap()
                        .read(piece.offset, &mut reassembled[dst..dst + piece.size as usize])
                        .is_ok());
                }
                assert_eq!(reassembled, inner);
            }
        }

        // 10. ContentMapperSevenZipDegradationTest
        {
            let inner = cm_pattern(50, 13);
            let members = vec![SetMember::new("rel.7z", 0)];
            let set = MemberSet {
                format: MemberFormat::SevenZip,
                members: vec![0],
            };

            {
                let mut sources = MemorySourceSet::default();
                sources.push(build_7z_copy(&[("movie.mkv", &inner)], 0x21));
                let err = ContentMapper::build_map(&members, &set, &sources, None)
                    .err()
                    .unwrap();
                assert!(err.to_string().contains("opy"));
            }
            {
                let mut sources = MemorySourceSet::default();
                sources.push(cm_pattern(64, 14));
                assert!(ContentMapper::build_map(&members, &set, &sources, None).is_err());
            }
            {
                let mut sources = MemorySourceSet::default();
                sources.push(build_7z_copy(&[("backup.iso", &inner)], 0x00));
                let err = ContentMapper::build_map(&members, &set, &sources, None)
                    .err()
                    .unwrap();
                assert_eq!(err.to_string(), "inner file is not a media file");
            }
        }

        // 11. ContentMapperSevenZipEncodedHeaderTest
        {
            let inner = cm_pattern(30, 15);
            let plain = build_7z_copy(&[("movie.mkv", &inner)], 0x00);
            let real_header = &plain[32 + 30..];

            let build_encoded = |header_coder_id: u8| -> Vec<u8> {
                let mut top = vec![0x17, 0x06];
                cm_put_7z_number(&mut top, 30);
                cm_put_7z_number(&mut top, 1);
                top.push(0x09);
                cm_put_7z_number(&mut top, real_header.len() as u64);
                top.push(0x00);
                top.push(0x07);
                top.push(0x0b);
                cm_put_7z_number(&mut top, 1);
                top.push(0x00);
                cm_put_7z_number(&mut top, 1);
                top.push(0x01);
                top.push(header_coder_id);
                top.push(0x0c);
                cm_put_7z_number(&mut top, real_header.len() as u64);
                top.push(0x00);
                top.push(0x00);

                let mut data = inner.clone();
                data.extend_from_slice(real_header);
                wrap_7z_header(&top, &data)
            };

            let members = vec![SetMember::new("rel.7z", 0)];
            let set = MemberSet {
                format: MemberFormat::SevenZip,
                members: vec![0],
            };

            {
                let mut sources = MemorySourceSet::default();
                sources.push(build_encoded(0x00));
                let map = ContentMapper::build_map(&members, &set, &sources, None).unwrap();
                assert_eq!(map.inner_name(), "movie.mkv");
                assert_eq!(map.inner_size(), 30);
                assert_eq!(map.runs().len(), 1);
                assert_eq!(map.runs()[0].member_offset, 32);
            }
            {
                let mut sources = MemorySourceSet::default();
                sources.push(build_encoded(0x21));
                let err = ContentMapper::build_map(&members, &set, &sources, None)
                    .err()
                    .unwrap();
                assert_eq!(err.to_string(), "compressed 7z header");
            }
        }

        // 12. ContentMapperSevenZipAdversarialTest
        {
            let members = vec![SetMember::new("rel.7z", 0)];
            let set = MemberSet {
                format: MemberFormat::SevenZip,
                members: vec![0],
            };
            let rejects = |header: &[u8], data: &[u8]| -> String {
                let mut sources = MemorySourceSet::default();
                sources.push(wrap_7z_header(header, data));
                ContentMapper::build_map(&members, &set, &sources, None)
                    .err()
                    .unwrap()
                    .to_string()
            };

            {
                let mut header = vec![0x01, 0x02, 0x03];
                cm_put_7z_number(&mut header, 1u64 << 63);
                rejects(&header, &[]);
            }
            {
                let mut header = vec![0x01, 0x04, 0x06];
                cm_put_7z_number(&mut header, 0);
                cm_put_7z_number(&mut header, 1u64 << 60);
                header.push(0x0a);
                header.push(0x00);
                rejects(&header, &[]);
            }
            {
                let mut header = vec![0x17, 0x06];
                cm_put_7z_number(&mut header, 0);
                cm_put_7z_number(&mut header, 1);
                header.push(0x09);
                cm_put_7z_number(&mut header, 1u64 << 60);
                header.push(0x00);
                header.push(0x07);
                header.push(0x0b);
                cm_put_7z_number(&mut header, 1);
                header.push(0x00);
                cm_put_7z_number(&mut header, 1);
                header.push(0x01);
                header.push(0x00);
                header.push(0x0c);
                cm_put_7z_number(&mut header, 1u64 << 60);
                header.push(0x00);
                header.push(0x00);
                rejects(&header, &[]);
            }
            {
                let mut header = vec![0x01, 0x04, 0x06];
                cm_put_7z_number(&mut header, (1u64 << 63) - 16);
                cm_put_7z_number(&mut header, 1);
                header.push(0x09);
                cm_put_7z_number(&mut header, 10);
                header.push(0x00);
                header.push(0x07);
                header.push(0x0b);
                cm_put_7z_number(&mut header, 1);
                header.push(0x00);
                cm_put_7z_number(&mut header, 1);
                header.push(0x01);
                header.push(0x00);
                header.push(0x0c);
                cm_put_7z_number(&mut header, 10);
                header.push(0x00);
                header.push(0x00);
                append_7z_single_file_info(&mut header, "movie.mkv");
                header.push(0x00);
                let err = rejects(&header, &cm_pattern(10, 17));
                assert_eq!(err, "implausible data run geometry");
            }
            {
                let mut header = vec![0x01, 0x04, 0x06];
                cm_put_7z_number(&mut header, 0);
                cm_put_7z_number(&mut header, 1);
                header.push(0x09);
                cm_put_7z_number(&mut header, 10);
                header.push(0x00);
                header.push(0x07);
                header.push(0x0b);
                cm_put_7z_number(&mut header, 1);
                header.push(0x00);
                cm_put_7z_number(&mut header, 0);
                header.push(0x0c);
                cm_put_7z_number(&mut header, 10);
                header.push(0x00);
                header.push(0x00);
                append_7z_single_file_info(&mut header, "movie.mkv");
                header.push(0x00);
                rejects(&header, &cm_pattern(10, 19));
            }
            {
                let mut header = vec![0x01, 0x04, 0x06];
                cm_put_7z_number(&mut header, 0);
                cm_put_7z_number(&mut header, 1u64 << 60);
                header.push(0x09);
                rejects(&header, &[]);
            }
            {
                let mut header = vec![0x01, 0x04, 0x06];
                cm_put_7z_number(&mut header, 0);
                cm_put_7z_number(&mut header, 1);
                header.push(0x09);
                cm_put_7z_number(&mut header, 10);
                header.push(0x00);
                header.push(0x07);
                header.push(0x0b);
                cm_put_7z_number(&mut header, 1);
                header.push(0x00);
                cm_put_7z_number(&mut header, 1);
                header.push(0x01);
                header.push(0x00);
                header.push(0x0c);
                cm_put_7z_number(&mut header, 10);
                header.push(0x00);
                header.push(0x08);
                header.push(0x0d);
                cm_put_7z_number(&mut header, 1u64 << 40);
                header.push(0x09);
                rejects(&header, &cm_pattern(10, 16));
            }
            {
                let folder_count = 4096u64;
                let mut header = vec![0x01, 0x04, 0x06];
                cm_put_7z_number(&mut header, 0);
                cm_put_7z_number(&mut header, folder_count);
                header.push(0x09);
                for _ in 0..folder_count {
                    cm_put_7z_number(&mut header, 1);
                }
                header.push(0x00);
                header.push(0x07);
                header.push(0x0b);
                cm_put_7z_number(&mut header, folder_count);
                header.push(0x00);
                for _ in 0..folder_count {
                    cm_put_7z_number(&mut header, 1);
                    header.push(0x01);
                    header.push(0x00);
                }
                header.push(0x0c);
                rejects(&header, &[]);
            }
            {
                let mut archive = build_7z_copy(&[("movie.mkv", &cm_pattern(20, 18))], 0x00);
                archive.truncate(archive.len() - 5);
                let mut sources = MemorySourceSet::default();
                sources.push(archive);
                assert!(ContentMapper::build_map(&members, &set, &sources, None).is_err());
            }
        }

        // 13. ContentMapperSevenZipSubstreamsTest
        {
            let nfo = cm_pattern(40, 24);
            let inner = cm_pattern(60, 25);
            let mut data = nfo.clone();
            data.extend_from_slice(&inner);

            let mut header = vec![0x01, 0x04, 0x06];
            cm_put_7z_number(&mut header, 0);
            cm_put_7z_number(&mut header, 1);
            header.push(0x09);
            cm_put_7z_number(&mut header, 100);
            header.push(0x00);
            header.push(0x07);
            header.push(0x0b);
            cm_put_7z_number(&mut header, 1);
            header.push(0x00);
            cm_put_7z_number(&mut header, 1);
            header.push(0x01);
            header.push(0x00);
            header.push(0x0c);
            cm_put_7z_number(&mut header, 100);
            header.push(0x00);
            header.push(0x08);
            header.push(0x0d);
            cm_put_7z_number(&mut header, 2);
            header.push(0x09);
            cm_put_7z_number(&mut header, 40);
            header.push(0x00);
            header.push(0x00);
            header.push(0x05);
            cm_put_7z_number(&mut header, 3);
            header.push(0x0e);
            cm_put_7z_number(&mut header, 1);
            header.push(0x80);
            let mut names = vec![0x00];
            for name in ["sample", "info.nfo", "movie.mkv"] {
                for &ch in name.as_bytes() {
                    names.push(ch);
                    names.push(0x00);
                }
                names.push(0x00);
                names.push(0x00);
            }
            header.push(0x11);
            cm_put_7z_number(&mut header, names.len() as u64);
            header.extend_from_slice(&names);
            header.push(0x00);
            header.push(0x00);

            let members = vec![SetMember::new("rel.7z", 0)];
            let mut sources = MemorySourceSet::default();
            sources.push(wrap_7z_header(&header, &data));
            let set = MemberSet {
                format: MemberFormat::SevenZip,
                members: vec![0],
            };
            let map = ContentMapper::build_map(&members, &set, &sources, None).unwrap();
            assert_eq!(map.inner_name(), "movie.mkv");
            assert_eq!(map.inner_size(), 60);
            assert_eq!(map.runs().len(), 1);
            assert_eq!(map.runs()[0].member_offset, 32 + 40);
            let mut reassembled = vec![0u8; 60];
            assert!(sources
                .get_source(0)
                .unwrap()
                .read(map.runs()[0].member_offset, &mut reassembled)
                .is_ok());
            assert_eq!(reassembled, inner);
        }

        // 14. ContentMapperSevenZipDigestSkipTest
        {
            let nfo = cm_pattern(20, 26);
            let notes = cm_pattern(30, 27);
            let inner = cm_pattern(60, 28);
            let mut data = nfo.clone();
            data.extend_from_slice(&notes);
            data.extend_from_slice(&inner);

            let mut header = vec![0x01, 0x04, 0x06];
            cm_put_7z_number(&mut header, 0);
            cm_put_7z_number(&mut header, 2);
            header.push(0x09);
            cm_put_7z_number(&mut header, 20);
            cm_put_7z_number(&mut header, 90);
            header.push(0x0a);
            header.push(0x00);
            header.push(0x40);
            cm_put_le32(&mut header, 0xdead_beef);
            header.push(0x00);
            header.push(0x07);
            header.push(0x0b);
            cm_put_7z_number(&mut header, 2);
            header.push(0x00);
            for _ in 0..2 {
                cm_put_7z_number(&mut header, 1);
                header.push(0x01);
                header.push(0x00);
            }
            header.push(0x0c);
            cm_put_7z_number(&mut header, 20);
            cm_put_7z_number(&mut header, 90);
            header.push(0x0a);
            header.push(0x01);
            cm_put_le32(&mut header, 0xdead_beef);
            cm_put_le32(&mut header, 0xfeed_face);
            header.push(0x00);
            header.push(0x08);
            header.push(0x0d);
            cm_put_7z_number(&mut header, 1);
            cm_put_7z_number(&mut header, 2);
            header.push(0x09);
            cm_put_7z_number(&mut header, 30);
            header.push(0x0a);
            header.push(0x01);
            cm_put_le32(&mut header, 0xdead_beef);
            cm_put_le32(&mut header, 0xfeed_face);
            header.push(0x00);
            header.push(0x00);
            header.push(0x05);
            cm_put_7z_number(&mut header, 3);
            let mut names = vec![0x00];
            for name in ["info.nfo", "notes.txt", "movie.mkv"] {
                for &ch in name.as_bytes() {
                    names.push(ch);
                    names.push(0x00);
                }
                names.push(0x00);
                names.push(0x00);
            }
            header.push(0x11);
            cm_put_7z_number(&mut header, names.len() as u64);
            header.extend_from_slice(&names);
            header.push(0x00);
            header.push(0x00);

            let members = vec![SetMember::new("rel.7z", 0)];
            let mut sources = MemorySourceSet::default();
            sources.push(wrap_7z_header(&header, &data));
            let set = MemberSet {
                format: MemberFormat::SevenZip,
                members: vec![0],
            };
            let map = ContentMapper::build_map(&members, &set, &sources, None).unwrap();
            assert_eq!(map.inner_name(), "movie.mkv");
            assert_eq!(map.inner_size(), 60);
            assert_eq!(map.runs().len(), 1);
            assert_eq!(map.runs()[0].member_offset, 32 + 20 + 30);
            let mut reassembled = vec![0u8; 60];
            assert!(sources
                .get_source(0)
                .unwrap()
                .read(map.runs()[0].member_offset, &mut reassembled)
                .is_ok());
            assert_eq!(reassembled, inner);
        }

        // 15. HoledSourceTest
        {
            let inner = MemoryContentSource(cm_pattern(100, 17));
            let holed = HoledSource::new(
                &inner,
                vec![NzbgetRsByteRange {
                    offset: 30,
                    size: 10,
                }],
            );
            let mut buf = [0u8; 100];
            assert!(holed.read(0, &mut buf[..30]).is_ok());
            assert!(holed.read(40, &mut buf[..60]).is_ok());
            assert!(holed.read(25, &mut buf[..10]).is_err());
            assert!(holed.read(35, &mut buf[..1]).is_err());
            assert!(holed.read(0, &mut buf[..100]).is_err());
            assert_eq!(holed.size(), 100);
        }

        // 16. ContentMapperBuildRepairSetsTest
        {
            let inner = cm_pattern(100, 18);
            let slice0 = &inner[..40];
            let slice1 = &inner[40..80];
            let slice2 = &inner[80..];
            let vol0 = build_rar3_store_volume(slice0, 100, false, true, "inner.mkv", 0x30);
            let vol1 = build_rar3_store_volume(slice1, 100, true, true, "inner.mkv", 0x30);
            let vol2 = build_rar3_store_volume(slice2, 100, true, false, "inner.mkv", 0x30);
            let data_start = 61i64;

            let members = vec![
                SetMember::new("rel.part01.rar", vol0.len() as i64),
                SetMember::new("rel.part02.rar", vol1.len() as i64),
                SetMember::new("rel.part03.rar", vol2.len() as i64),
                SetMember::new("bare.mkv", 50),
            ];
            let mut raw = MemorySourceSet::default();
            raw.push(vol0);
            raw.push(vol1);
            raw.push(vol2);
            raw.push(cm_pattern(50, 19));

            let member_holes = vec![
                vec![],
                vec![NzbgetRsByteRange {
                    offset: data_start + 5,
                    size: 10,
                }],
                vec![NzbgetRsByteRange {
                    offset: 0,
                    size: 20,
                }],
                vec![NzbgetRsByteRange {
                    offset: 10,
                    size: 5,
                }],
            ];
            let sources = HoledSourceSet::new(&raw, &member_holes);
            let sets = ContentMapper::build_repair_sets(&members, &member_holes, &sources, None);
            assert_eq!(sets.len(), 2);

            let m0 = sets[0].map.as_ref().unwrap();
            assert_eq!(m0.inner_size(), 100);
            assert_eq!(m0.runs().len(), 2);
            assert_eq!(
                sets[0].inner_holes,
                vec![NzbgetRsByteRange {
                    offset: 45,
                    size: 10
                }]
            );
            assert_eq!(sets[0].original_inner_holes, sets[0].inner_holes);

            let m1 = sets[1].map.as_ref().unwrap();
            assert_eq!(m1.inner_size(), 50);
            assert_eq!(
                sets[1].inner_holes,
                vec![NzbgetRsByteRange {
                    offset: 10,
                    size: 5
                }]
            );
            assert_eq!(sets[1].original_inner_holes, sets[1].inner_holes);

            // unmappable set still reports
            {
                let comp_members = vec![SetMember::new("c.rar", 0)];
                let mut comp_raw = MemorySourceSet::default();
                comp_raw.push(build_rar3_store_volume(
                    slice0,
                    100,
                    false,
                    false,
                    "inner.mkv",
                    0x33,
                ));
                let comp_holes = vec![vec![NzbgetRsByteRange {
                    offset: 70,
                    size: 5,
                }]];
                let comp_sources = HoledSourceSet::new(&comp_raw, &comp_holes);
                let comp_sets = ContentMapper::build_repair_sets(
                    &comp_members,
                    &comp_holes,
                    &comp_sources,
                    None,
                );
                assert_eq!(comp_sets.len(), 1);
                assert!(comp_sets[0].map.is_none());
                assert!(!comp_sets[0].skip_reason.is_empty());
            }

            // sets without holes never appear
            {
                let no_holes = vec![vec![]; 4];
                let clean_sources = HoledSourceSet::new(&raw, &no_holes);
                assert!(ContentMapper::build_repair_sets(
                    &members,
                    &no_holes,
                    &clean_sources,
                    None
                )
                .is_empty());
            }
        }

        // 17. ContentMapperCoalesceRangesTest
        {
            assert!(ContentMapper::coalesce_ranges(&[]).is_empty());
            let disjoint = ContentMapper::coalesce_ranges(&[
                NzbgetRsByteRange {
                    offset: 100,
                    size: 10,
                },
                NzbgetRsByteRange {
                    offset: 0,
                    size: 10,
                },
            ]);
            assert_eq!(
                disjoint,
                vec![
                    NzbgetRsByteRange {
                        offset: 0,
                        size: 10
                    },
                    NzbgetRsByteRange {
                        offset: 100,
                        size: 10,
                    },
                ]
            );
            let overlap = ContentMapper::coalesce_ranges(&[
                NzbgetRsByteRange {
                    offset: 0,
                    size: 20,
                },
                NzbgetRsByteRange {
                    offset: 10,
                    size: 30,
                },
            ]);
            assert_eq!(
                overlap,
                vec![NzbgetRsByteRange {
                    offset: 0,
                    size: 40
                }]
            );
            let adjacent = ContentMapper::coalesce_ranges(&[
                NzbgetRsByteRange {
                    offset: 0,
                    size: 10,
                },
                NzbgetRsByteRange {
                    offset: 10,
                    size: 5,
                },
                NzbgetRsByteRange { offset: 2, size: 3 },
            ]);
            assert_eq!(
                adjacent,
                vec![NzbgetRsByteRange {
                    offset: 0,
                    size: 15
                }]
            );
            let windows = ContentMapper::coalesce_ranges(&[
                NzbgetRsByteRange {
                    offset: 100000,
                    size: 40,
                },
                NzbgetRsByteRange {
                    offset: 100000,
                    size: 40,
                },
            ]);
            assert_eq!(
                windows,
                vec![NzbgetRsByteRange {
                    offset: 100000,
                    size: 40,
                }]
            );
        }

        // 18. ContentMapperRar3EncryptedStoreMapTest
        {
            let inner = cm_pattern(100, 5);
            let salt = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
            let ctx = RarCryptoContext::make_rar3(b"123", &salt).unwrap();
            let cipher = encrypt_padded(&ctx, &inner);
            assert_eq!(cipher.len(), 112);

            let members = vec![
                SetMember::new("rel.part01.rar", 0),
                SetMember::new("rel.part02.rar", 0),
                SetMember::new("rel.part03.rar", 0),
            ];
            let mut sources = MemorySourceSet::default();
            sources.push(build_rar3_enc_store_volume(
                &cipher[..48],
                100,
                false,
                true,
                &salt,
                "inner.mkv",
            ));
            sources.push(build_rar3_enc_store_volume(
                &cipher[48..96],
                100,
                true,
                true,
                &salt,
                "inner.mkv",
            ));
            sources.push(build_rar3_enc_store_volume(
                &cipher[96..],
                100,
                true,
                false,
                &salt,
                "inner.mkv",
            ));

            let set = MemberSet {
                format: MemberFormat::Rar,
                members: vec![0, 1, 2],
            };
            let map = ContentMapper::build_map(&members, &set, &sources, Some("123")).unwrap();
            assert_eq!(map.inner_name(), "inner.mkv");
            assert_eq!(map.inner_size(), 100);
            assert!(map.encrypted());
            assert_eq!(map.runs().len(), 3);
            assert_eq!(map.runs()[0].inner_offset, 0);
            assert_eq!(map.runs()[0].size, 48);
            assert_eq!(map.runs()[1].inner_offset, 48);
            assert_eq!(map.runs()[1].size, 48);
            assert_eq!(map.runs()[2].inner_offset, 96);
            assert_eq!(map.runs()[2].size, 4);

            let rc0 = map.run_crypto(0).unwrap();
            for i in 0..map.runs().len() {
                let rc = map.run_crypto(i).unwrap();
                assert!(std::sync::Arc::ptr_eq(
                    rc.crypto.as_ref().unwrap(),
                    rc0.crypto.as_ref().unwrap()
                ));
                assert_eq!(rc.cipher_data_offset, map.runs()[i].member_offset);
            }
            let mut plain_out = vec![0u8; cipher.len()];
            assert!(rc0.crypto.as_ref().unwrap().decrypt_range(
                None,
                &cipher,
                &mut plain_out,
                (cipher.len() / 16) as i64
            ));
            assert_eq!(&plain_out[..100], &inner[..]);
        }

        // 19. ContentMapperRar5EncryptedStoreMapTest
        {
            let inner = cm_pattern(50, 9);
            let salt = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf,
            ];
            let iv = [
                0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd,
                0xbe, 0xbf,
            ];
            let kdf = 12u8;
            // the RAR5 password check value of "123" for this kdf and salt
            let check8 = [0xc7u8, 0x19, 0xff, 0xed, 0x8d, 0x05, 0xc9, 0xa1];
            let mut check = [0u8; 12];
            check[..8].copy_from_slice(&check8);

            let crypt = crate::rarreader::Rar5Crypt {
                version: 0,
                flags: 1,
                kdf_count: kdf,
                salt,
                iv,
                check_value: check,
                has_check: true,
            };
            let ctx = RarCryptoContext::make_rar5(b"123", &crypt).unwrap();
            let cipher = encrypt_padded(&ctx, &inner);
            assert_eq!(cipher.len(), 64);

            let members = vec![SetMember::new("rel.part01.rar", 0)];
            let mut sources = MemorySourceSet::default();
            sources.push(build_rar5_enc_store_volume(
                &cipher,
                50,
                false,
                false,
                kdf,
                &salt,
                &iv,
                Some(&check),
                "inner.mkv",
            ));
            let set = MemberSet {
                format: MemberFormat::Rar,
                members: vec![0],
            };
            let map = ContentMapper::build_map(&members, &set, &sources, Some("123")).unwrap();
            assert_eq!(map.inner_size(), 50);
            assert!(map.encrypted());
            assert_eq!(map.runs().len(), 1);
            assert_eq!(map.runs()[0].size, 50);
            let rc = map.run_crypto(0).unwrap();
            let mut plain_out = vec![0u8; cipher.len()];
            assert!(rc.crypto.as_ref().unwrap().decrypt_range(
                None,
                &cipher,
                &mut plain_out,
                (cipher.len() / 16) as i64
            ));
            assert_eq!(&plain_out[..50], &inner[..]);
        }

        // 20. ContentMapperRarEncryptedRejectionsTest
        {
            let inner = cm_pattern(50, 3);
            let salt3 = [1, 2, 3, 4, 5, 6, 7, 8];
            let salt5 = [
                0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
                0x1e, 0x1f,
            ];
            let iv5 = [
                0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d,
                0x2e, 0x2f,
            ];
            let kdf = 11u8;
            // the RAR5 password check value of "123" for this kdf and salt
            let check8 = [0xd6u8, 0x5a, 0xaf, 0x64, 0xb1, 0x89, 0xd9, 0x9b];
            let mut check = [0u8; 12];
            check[..8].copy_from_slice(&check8);

            let ctx3 = RarCryptoContext::make_rar3(b"123", &salt3).unwrap();
            let cipher3 = encrypt_padded(&ctx3, &inner);

            let single = MemberSet {
                format: MemberFormat::Rar,
                members: vec![0],
            };
            let members = vec![SetMember::new("rel.part01.rar", 0)];

            // wrong RAR5 password
            {
                let crypt = crate::rarreader::Rar5Crypt {
                    version: 0,
                    flags: 1,
                    kdf_count: kdf,
                    salt: salt5,
                    iv: iv5,
                    check_value: check,
                    has_check: true,
                };
                let ctx5 = RarCryptoContext::make_rar5(b"123", &crypt).unwrap();
                let cipher5 = encrypt_padded(&ctx5, &inner);
                let mut sources = MemorySourceSet::default();
                sources.push(build_rar5_enc_store_volume(
                    &cipher5,
                    50,
                    false,
                    false,
                    kdf,
                    &salt5,
                    &iv5,
                    Some(&check),
                    "inner.mkv",
                ));
                let err = ContentMapper::build_map(&members, &single, &sources, Some("wrongpw"))
                    .err()
                    .unwrap();
                assert_eq!(err.to_string(), "archive password rejected");
            }

            // no password
            {
                let mut sources = MemorySourceSet::default();
                sources.push(build_rar3_enc_store_volume(
                    &cipher3,
                    50,
                    false,
                    false,
                    &salt3,
                    "inner.mkv",
                ));
                let err = ContentMapper::build_map(&members, &single, &sources, None)
                    .err()
                    .unwrap();
                assert_eq!(err.to_string(), "encrypted archive data");
            }

            // non-16-aligned non-last volume (47 + 17 = 64)
            let pair = vec![
                SetMember::new("rel.part01.rar", 0),
                SetMember::new("rel.part02.rar", 0),
            ];
            let two_vol = MemberSet {
                format: MemberFormat::Rar,
                members: vec![0, 1],
            };
            {
                let mut sources = MemorySourceSet::default();
                sources.push(build_rar3_enc_store_volume(
                    &cipher3[..47],
                    50,
                    false,
                    true,
                    &salt3,
                    "inner.mkv",
                ));
                sources.push(build_rar3_enc_store_volume(
                    &cipher3[47..],
                    50,
                    true,
                    false,
                    &salt3,
                    "inner.mkv",
                ));
                let map = ContentMapper::build_map(&pair, &two_vol, &sources, Some("123")).unwrap();
                assert_eq!(map.runs().len(), 2);
                assert_eq!(map.runs()[0].size, 47);
                assert_eq!(map.runs()[1].size, 3);
                assert_eq!(map.run_crypto(0).unwrap().cipher_size, 47);
                assert_eq!(map.run_crypto(1).unwrap().cipher_size, 17);
                assert_eq!(map.cipher_stream_size(), 64);
            }

            // slabs not totaling ceil16(innerSize)
            {
                let mut sources = MemorySourceSet::default();
                sources.push(build_rar3_enc_store_volume(
                    &cipher3[..47],
                    50,
                    false,
                    true,
                    &salt3,
                    "inner.mkv",
                ));
                sources.push(build_rar3_enc_store_volume(
                    &cipher3[47..60],
                    50,
                    true,
                    false,
                    &salt3,
                    "inner.mkv",
                ));
                let err = ContentMapper::build_map(&pair, &two_vol, &sources, Some("123"))
                    .err()
                    .unwrap();
                assert_eq!(err.to_string(), "encrypted volume geometry does not fit store mode");
            }

            // padding-only last volume (52 >= 50)
            {
                let mut sources = MemorySourceSet::default();
                sources.push(build_rar3_enc_store_volume(
                    &cipher3[..52],
                    50,
                    false,
                    true,
                    &salt3,
                    "inner.mkv",
                ));
                sources.push(build_rar3_enc_store_volume(
                    &cipher3[52..],
                    50,
                    true,
                    false,
                    &salt3,
                    "inner.mkv",
                ));
                let err = ContentMapper::build_map(&pair, &two_vol, &sources, Some("123"))
                    .err()
                    .unwrap();
                assert_eq!(err.to_string(), "encrypted volume geometry does not fit store mode");
            }

            // single volume whose packed size is not ceil16(innerSize)
            {
                let mut sources = MemorySourceSet::default();
                sources.push(build_rar3_enc_store_volume(
                    &cipher3[..60],
                    50,
                    false,
                    false,
                    &salt3,
                    "inner.mkv",
                ));
                let err = ContentMapper::build_map(&members, &single, &sources, Some("123"))
                    .err()
                    .unwrap();
                assert_eq!(err.to_string(), "encrypted volume geometry does not fit store mode");
            }
        }

        // 21. ContentMapperRarEncryptedCompositeTest
        {
            let inner = cm_pattern(100, 41);
            let salt = [0x9a, 0x8b, 0x7c, 0x6d, 0x5e, 0x4f, 0x30, 0x21];
            let ctx = RarCryptoContext::make_rar3(b"123", &salt).unwrap();
            let cipher = encrypt_padded(&ctx, &inner);
            assert_eq!(cipher.len(), 112);

            let c0 = &cipher[..45];
            let c1 = &cipher[45..82];
            let c2 = &cipher[82..];

            let members = vec![
                SetMember::new("rel.part01.rar", 0),
                SetMember::new("rel.part02.rar", 0),
                SetMember::new("rel.part03.rar", 0),
            ];
            let mut sources = MemorySourceSet::default();
            sources.push(build_rar3_enc_store_volume(
                c0,
                100,
                false,
                true,
                &salt,
                "inner.mkv",
            ));
            sources.push(build_rar3_enc_store_volume(
                c1,
                100,
                true,
                true,
                &salt,
                "inner.mkv",
            ));
            sources.push(build_rar3_enc_store_volume(
                c2,
                100,
                true,
                false,
                &salt,
                "inner.mkv",
            ));

            let set = MemberSet {
                format: MemberFormat::Rar,
                members: vec![0, 1, 2],
            };
            let map = ContentMapper::build_map(&members, &set, &sources, Some("123")).unwrap();
            assert!(map.encrypted());
            assert_eq!(map.inner_size(), 100);
            assert_eq!(map.cipher_stream_size(), 112);
            assert_eq!(map.runs().len(), 3);
            let run_sizes = [45, 37, 18];
            let slab_sizes = [45, 37, 30];
            let rc0 = map.run_crypto(0).unwrap();
            for i in 0..3 {
                let run = &map.runs()[i];
                let rc = map.run_crypto(i).unwrap();
                assert!(std::sync::Arc::ptr_eq(
                    rc.crypto.as_ref().unwrap(),
                    rc0.crypto.as_ref().unwrap()
                ));
                assert_eq!(run.size, run_sizes[i]);
                assert_eq!(rc.cipher_size, slab_sizes[i]);
                assert_eq!(rc.cipher_data_offset, run.member_offset);
            }

            let data_off0 = map.runs()[0].member_offset;
            let data_off1 = map.runs()[1].member_offset;
            let pieces = map.map_cipher_range(NzbgetRsByteRange {
                offset: 32,
                size: 32,
            });
            assert_eq!(
                pieces,
                vec![
                    NzbgetRsMemberRange {
                        member_index: 0,
                        offset: data_off0 + 32,
                        size: 13,
                    },
                    NzbgetRsMemberRange {
                        member_index: 1,
                        offset: data_off1,
                        size: 19,
                    },
                ]
            );
            assert!(map
                .map_cipher_range(NzbgetRsByteRange {
                    offset: 0,
                    size: 113
                })
                .is_empty());
            assert!(map
                .map_cipher_range(NzbgetRsByteRange {
                    offset: 112,
                    size: 16
                })
                .is_empty());
            assert!(map
                .map_cipher_range(NzbgetRsByteRange {
                    offset: -1,
                    size: 4
                })
                .is_empty());

            let mut out = vec![0u8; 100];
            assert!(map.read_inner_decrypted(
                &sources,
                NzbgetRsByteRange {
                    offset: 0,
                    size: 100
                },
                &mut out
            ).is_ok());
            assert_eq!(out, inner);
            for probe in [
                NzbgetRsByteRange {
                    offset: 40,
                    size: 10,
                },
                NzbgetRsByteRange {
                    offset: 80,
                    size: 10,
                },
                NzbgetRsByteRange {
                    offset: 95,
                    size: 5,
                },
                NzbgetRsByteRange { offset: 0, size: 1 },
                NzbgetRsByteRange {
                    offset: 99,
                    size: 1,
                },
                NzbgetRsByteRange {
                    offset: 44,
                    size: 3,
                },
            ] {
                let mut piece = vec![0u8; probe.size as usize];
                assert!(map.read_inner_decrypted(&sources, probe, &mut piece).is_ok());
                let p_off = probe.offset as usize;
                assert_eq!(piece, &inner[p_off..p_off + probe.size as usize]);
            }
            assert!(map.read_inner_decrypted(
                &sources,
                NzbgetRsByteRange {
                    offset: 50,
                    size: 0
                },
                &mut out
            ).is_ok());
            assert!(map.read_inner_decrypted(
                &sources,
                NzbgetRsByteRange {
                    offset: 96,
                    size: 10
                },
                &mut out
            ).is_err());
            assert!(map.read_inner_decrypted(
                &sources,
                NzbgetRsByteRange {
                    offset: -16,
                    size: 16
                },
                &mut out
            ).is_err());

            let mut partial = MemorySourceSet::default();
            partial.push(build_rar3_enc_store_volume(
                c0,
                100,
                false,
                true,
                &salt,
                "inner.mkv",
            ));
            partial.push_null();
            partial.push(build_rar3_enc_store_volume(
                c2,
                100,
                true,
                false,
                &salt,
                "inner.mkv",
            ));
            assert!(map.read_inner_decrypted(
                &partial,
                NzbgetRsByteRange {
                    offset: 0,
                    size: 32
                },
                &mut out
            ).is_ok());
            assert_eq!(&out[..32], &inner[..32]);
            assert!(map.read_inner_decrypted(
                &partial,
                NzbgetRsByteRange {
                    offset: 50,
                    size: 10
                },
                &mut out
            ).is_err());
            assert!(map.read_inner_decrypted(
                &partial,
                NzbgetRsByteRange {
                    offset: 0,
                    size: 48
                },
                &mut out
            ).is_err());
            assert!(map.read_inner_decrypted(
                &partial,
                NzbgetRsByteRange {
                    offset: 96,
                    size: 4
                },
                &mut out
            ).is_err());
        }

        // 22. ContentMapperRar5EncryptedNonAlignedTest
        {
            let inner = cm_pattern(60, 27);
            let salt = [
                0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd,
                0xce, 0xcf,
            ];
            let iv = [
                0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd,
                0xde, 0xdf,
            ];
            let kdf = 10u8;
            // the RAR5 password check value of "123" for this kdf and salt
            let check8 = [0xaeu8, 0xae, 0xf3, 0x3d, 0x49, 0x48, 0x3b, 0xf4];
            let mut check = [0u8; 12];
            check[..8].copy_from_slice(&check8);
            let crypt = crate::rarreader::Rar5Crypt {
                version: 0,
                flags: 1,
                kdf_count: kdf,
                salt,
                iv,
                check_value: check,
                has_check: true,
            };
            let ctx = RarCryptoContext::make_rar5(b"123", &crypt).unwrap();
            let cipher = encrypt_padded(&ctx, &inner);
            let c0 = &cipher[..23];
            let c1 = &cipher[23..];
            let members = vec![
                SetMember::new("rel.part01.rar", 0),
                SetMember::new("rel.part02.rar", 0),
            ];
            let set = MemberSet {
                format: MemberFormat::Rar,
                members: vec![0, 1],
            };
            {
                let mut sources = MemorySourceSet::default();
                sources.push(build_rar5_enc_store_volume(
                    c0,
                    60,
                    false,
                    true,
                    kdf,
                    &salt,
                    &iv,
                    Some(&check),
                    "inner.mkv",
                ));
                sources.push(build_rar5_enc_store_volume(
                    c1,
                    60,
                    true,
                    false,
                    kdf,
                    &salt,
                    &iv,
                    Some(&check),
                    "inner.mkv",
                ));
                let map = ContentMapper::build_map(&members, &set, &sources, Some("123")).unwrap();
                assert_eq!(map.runs().len(), 2);
                assert_eq!(map.runs()[0].size, 23);
                assert_eq!(map.runs()[1].size, 37);
                assert_eq!(map.run_crypto(1).unwrap().cipher_size, 41);
                let mut out = vec![0u8; 60];
                assert!(map.read_inner_decrypted(
                    &sources,
                    NzbgetRsByteRange {
                        offset: 0,
                        size: 60
                    },
                    &mut out
                ).is_ok());
                assert_eq!(out, inner);
                assert!(map.read_inner_decrypted(
                    &sources,
                    NzbgetRsByteRange {
                        offset: 20,
                        size: 10
                    },
                    &mut out
                ).is_ok());
                assert_eq!(&out[..10], &inner[20..30]);
            }
            {
                let mut other_iv = iv;
                other_iv[0] ^= 0x01;
                let mut sources = MemorySourceSet::default();
                sources.push(build_rar5_enc_store_volume(
                    c0,
                    60,
                    false,
                    true,
                    kdf,
                    &salt,
                    &iv,
                    Some(&check),
                    "inner.mkv",
                ));
                sources.push(build_rar5_enc_store_volume(
                    c1,
                    60,
                    true,
                    false,
                    kdf,
                    &salt,
                    &other_iv,
                    Some(&check),
                    "inner.mkv",
                ));
                let err = ContentMapper::build_map(&members, &set, &sources, Some("123"))
                    .err()
                    .unwrap();
                assert_eq!(err.to_string(), "encrypted volume geometry does not fit store mode");
            }
        }

        // 23. ContentMapperEncryptedRepairSetsTest
        {
            let inner = cm_pattern(50, 33);
            let salt = [8, 7, 6, 5, 4, 3, 2, 1];
            let ctx = RarCryptoContext::make_rar3(b"123", &salt).unwrap();
            let cipher = encrypt_padded(&ctx, &inner);
            let volume = build_rar3_enc_store_volume(&cipher, 50, false, false, &salt, "inner.mkv");
            let data_start = 69i64;

            let members = vec![SetMember::new("rel.part01.rar", volume.len() as i64)];
            let member_holes = vec![vec![NzbgetRsByteRange {
                offset: data_start + 20,
                size: 10,
            }]];
            let mut raw = MemorySourceSet::default();
            raw.push(volume);
            let sources = HoledSourceSet::new(&raw, &member_holes);

            let without = ContentMapper::build_repair_sets(&members, &member_holes, &sources, None);
            assert_eq!(without.len(), 1);
            assert!(without[0].map.is_none());
            assert_eq!(without[0].skip_reason, "encrypted archive data");

            let with =
                ContentMapper::build_repair_sets(&members, &member_holes, &sources, Some("123"));
            assert_eq!(with.len(), 1);
            let map = with[0].map.as_ref().unwrap();
            assert!(map.encrypted());
            assert_eq!(
                with[0].inner_holes,
                vec![NzbgetRsByteRange {
                    offset: 20,
                    size: 10
                }]
            );
        }

        // 24. ContentMapperEncryptedTargetHeaderHoleTest
        {
            let inner = cm_pattern(50, 71);
            let salt = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];
            let ctx = RarCryptoContext::make_rar3(b"123", &salt).unwrap();
            let cipher = encrypt_padded(&ctx, &inner);
            let volume = build_rar3_enc_store_volume(&cipher, 50, false, false, &salt, "inner.mkv");
            let data_start = 69i64;
            let members = vec![SetMember::new("rel.part01.rar", volume.len() as i64)];

            {
                let member_holes = vec![vec![NzbgetRsByteRange {
                    offset: 30,
                    size: 12,
                }]];
                let mut raw = MemorySourceSet::default();
                raw.push(volume.clone());
                let sources = HoledSourceSet::new(&raw, &member_holes);
                let sets = ContentMapper::build_repair_sets(
                    &members,
                    &member_holes,
                    &sources,
                    Some("123"),
                );
                assert_eq!(sets.len(), 1);
                assert!(sets[0].map.is_none());
                assert!(!sets[0].skip_reason.is_empty());
            }
            {
                let member_holes = vec![vec![NzbgetRsByteRange {
                    offset: data_start + 16,
                    size: 10,
                }]];
                let mut raw = MemorySourceSet::default();
                raw.push(volume);
                let sources = HoledSourceSet::new(&raw, &member_holes);
                let sets = ContentMapper::build_repair_sets(
                    &members,
                    &member_holes,
                    &sources,
                    Some("123"),
                );
                assert_eq!(sets.len(), 1);
                let map = sets[0].map.as_ref().unwrap();
                assert!(map.encrypted());
                assert_eq!(
                    sets[0].inner_holes,
                    vec![NzbgetRsByteRange {
                        offset: 16,
                        size: 10
                    }]
                );
            }
        }

        // 25. ContentMapperRarEncryptedHpDonorTest
        {
            let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../tests/testdata/rarrenamer");
            for file in ["testfile3encnam.part01.rar", "testfile5encnam.part01.rar"] {
                let bytes = std::fs::read(dir.join(file)).unwrap();
                assert!(bytes.len() > 100);
                let members = vec![SetMember::new(file, 0)];
                let single = MemberSet {
                    format: MemberFormat::Rar,
                    members: vec![0],
                };
                let mut no_pw = MemorySourceSet::default();
                no_pw.push(bytes.clone());
                let reason = ContentMapper::build_map(&members, &single, &no_pw, None)
                    .err()
                    .unwrap();
                assert_eq!(reason, MapError::EncryptedHeaders);

                let mut with_pw = MemorySourceSet::default();
                with_pw.push(bytes);
                let reason2 = ContentMapper::build_map(&members, &single, &with_pw, Some("123"))
                    .err()
                    .unwrap();
                assert_ne!(reason2, MapError::EncryptedHeaders);
                assert_ne!(reason2, MapError::Aborted);
            }
        }

        // 26. ContentMapperIsCompressibleArchiveTest
        {
            assert!(ContentMapper::is_compressible_archive(&MemberSet {
                format: MemberFormat::Rar,
                members: vec![0],
            }));
            assert!(ContentMapper::is_compressible_archive(&MemberSet {
                format: MemberFormat::Zip,
                members: vec![0],
            }));
            assert!(ContentMapper::is_compressible_archive(&MemberSet {
                format: MemberFormat::SevenZip,
                members: vec![0],
            }));
            assert!(!ContentMapper::is_compressible_archive(&MemberSet {
                format: MemberFormat::Bare,
                members: vec![0],
            }));
            assert!(!ContentMapper::is_compressible_archive(&MemberSet {
                format: MemberFormat::Split,
                members: vec![0, 1],
            }));
        }

        // 27. ContentMapRustBoundaryTest
        {
            let m_ids = [10i32, 20];
            let d_bases = [0i64, 100];
            let m_sizes = [100i64, 100];
            let n_comp = composite_to_members(
                &m_ids,
                &d_bases,
                &m_sizes,
                NzbgetRsByteRange {
                    offset: 50,
                    size: 100,
                },
            );
            assert_eq!(n_comp.len(), 2);

            let holes = [NzbgetRsByteRange {
                offset: 10,
                size: 20,
            }];
            assert!(holed_source_intersects(&holes, 15, 5));
            assert!(!holed_source_intersects(&holes, 0, 10));

            let runs = [NzbgetRsContentRun {
                inner_offset: 0,
                member_index: 0,
                member_offset: 100,
                size: 50,
            }];
            assert_eq!(
                content_map_to_inner(
                    &runs,
                    0,
                    NzbgetRsByteRange {
                        offset: 110,
                        size: 20,
                    },
                )
                .len(),
                1
            );
            assert_eq!(
                content_map_from_inner(
                    &runs,
                    NzbgetRsByteRange {
                        offset: 10,
                        size: 20
                    }
                )
                .len(),
                1
            );
            let c_offs = [100i64];
            let c_sizes = [64i64];
            let has_c = [1u8];
            assert_eq!(
                content_map_cipher_range(
                    &runs,
                    &c_offs,
                    &c_sizes,
                    &has_c,
                    NzbgetRsByteRange {
                        offset: 0,
                        size: 32
                    },
                )
                .len(),
                1
            );

            let grouped = content_mapper_group_sets(&[b"movie.part01.rar", b"movie.part02.rar"]);
            assert_eq!(grouped.len(), 1);

            let uncoalesced = [
                NzbgetRsByteRange {
                    offset: 0,
                    size: 10,
                },
                NzbgetRsByteRange {
                    offset: 10,
                    size: 10,
                },
            ];
            assert_eq!(content_mapper_coalesce_ranges(&uncoalesced).len(), 1);

            let member_idx = [0i32];
            let member_sz = [10i64];
            assert!(
                content_mapper_build_zip_map(&member_idx, &member_sz, |_, _, _| false).is_err()
            );
            assert!(
                content_mapper_build_seven_zip_map(&member_idx, &member_sz, |_, _, _| false)
                    .is_err()
            );

            // Verify on_rar_volume_parsed is invoked for RAR volume mapping diagnostics.
            let rar_vol = build_rar5_store_volume(&[b'M'; 64], 64, false, false, "movie.mkv", 0);
            struct RarDiagSourceSet {
                vol: MemoryContentSource,
                logged_vols: std::cell::RefCell<Vec<(String, i32, usize, String)>>,
            }
            impl ContentSourceSet for RarDiagSourceSet {
                fn get_source(&self, member_index: i32) -> Option<&dyn ContentSource> {
                    (member_index == 0).then_some(&self.vol as &dyn ContentSource)
                }
                fn on_rar_volume_parsed(
                    &self,
                    member_name: &[u8],
                    vol: &crate::rarreader::Volume,
                    files: &[crate::rarreader::RarFile],
                ) {
                    let vname = String::from_utf8_lossy(member_name).into_owned();
                    let fname = files
                        .first()
                        .map(|f| String::from_utf8_lossy(&f.filename).into_owned())
                        .unwrap_or_default();
                    self.logged_vols
                        .borrow_mut()
                        .push((vname, vol.version, files.len(), fname));
                }
            }
            let diag_sources = RarDiagSourceSet {
                vol: MemoryContentSource(rar_vol),
                logged_vols: std::cell::RefCell::new(Vec::new()),
            };
            let rar_members = [SetMember::new(b"show.rar", diag_sources.vol.size())];
            let rar_set = MemberSet {
                format: MemberFormat::Rar,
                members: vec![0],
            };
            assert!(ContentMapper::build_map_with_tls(
                &rar_members,
                &rar_set,
                &diag_sources,
                None,
                true,
            )
            .is_ok());
            assert_eq!(
                diag_sources.logged_vols.into_inner(),
                vec![("show.rar".to_string(), 5, 1, "movie.mkv".to_string())]
            );

            // Verify FFI CrossPackSession emits RAR volume and file debug diagnostics
            // for both target initialization and donor mapping.
            let inner_payload: Vec<u8> = (0..1024).map(|i| ((i * 37 + 11) & 0xff) as u8).collect();
            let donor_rar_vol =
                build_rar5_store_volume(&inner_payload, 1024, false, false, "movie.mkv", 0);
            let mut target_rar_vol = donor_rar_vol.clone();
            let hole_off = (donor_rar_vol.len() - 512) as i64;
            target_rar_vol[hole_off as usize..hole_off as usize + 128].fill(0);

            let tmp_dir = std::env::temp_dir().join(format!(
                "rustyget_rar_diag_ffi_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            std::fs::write(tmp_dir.join("target.rar"), &target_rar_vol).unwrap();

            let dest_c = std::ffi::CString::new(tmp_dir.to_string_lossy().as_bytes()).unwrap();
            let target_name_c = c"target.rar";
            let member_ptrs = [target_name_c.as_ptr()];
            let target_ptrs = [target_name_c.as_ptr()];
            let target_sizes = [target_rar_vol.len() as i64];
            let target_eligible = [1u8];
            let target_hole_counts = [1usize];
            let target_holes_flat = [NzbgetRsByteRange {
                offset: hole_off,
                size: 128,
            }];

            unsafe extern "C" fn capture_debug_line(
                ctx: *mut std::ffi::c_void,
                line: *const std::ffi::c_char,
            ) {
                let out = unsafe { &mut *(ctx as *mut Vec<String>) };
                let s = unsafe { std::ffi::CStr::from_ptr(line) }
                    .to_string_lossy()
                    .into_owned();
                out.push(s);
            }

            let mut target_debug_lines: Vec<String> = Vec::new();
            let session = unsafe {
                crate::ffi::nzbget_rs_cross_pack_session_new(
                    dest_c.as_ptr(),
                    member_ptrs.as_ptr(),
                    1,
                    target_ptrs.as_ptr(),
                    target_sizes.as_ptr(),
                    target_eligible.as_ptr(),
                    target_hole_counts.as_ptr(),
                    target_holes_flat.as_ptr(),
                    1,
                    std::ptr::null(),
                    (&mut target_debug_lines as *mut Vec<String>).cast(),
                    None,
                    None,
                    Some(capture_debug_line),
                )
            };
            assert!(!session.is_null());
            assert_eq!(
                target_debug_lines,
                vec![
                    "Volume: version:5, multi:1, vol-no:0, new-naming:1, has-next:0, encrypted:0, file-count:1, [target.rar]".to_string(),
                    "  time:0, size:1024, attr:0, split-before:0, split-after:0, [movie.mkv]".to_string(),
                ]
            );

            struct FfiDonorDiagCtx {
                donor_bytes: Vec<u8>,
                debug_lines: Vec<String>,
            }
            unsafe extern "C" fn fetch_donor_rar_part(
                ctx: *mut std::ffi::c_void,
                member_index: i32,
                part_index: i32,
                out_success: *mut std::ffi::c_int,
                out_offset: *mut i64,
                out_file_size: *mut i64,
                out_data: *mut *const u8,
                out_data_len: *mut usize,
            ) -> std::ffi::c_int {
                if member_index != 0 || part_index != 0 {
                    return 0;
                }
                let dctx = unsafe { &*(ctx as *const FfiDonorDiagCtx) };
                unsafe {
                    *out_success = 1;
                    *out_offset = 0;
                    *out_file_size = dctx.donor_bytes.len() as i64;
                    *out_data = dctx.donor_bytes.as_ptr();
                    *out_data_len = dctx.donor_bytes.len();
                }
                1
            }
            unsafe extern "C" fn capture_donor_debug_line(
                ctx: *mut std::ffi::c_void,
                line: *const std::ffi::c_char,
            ) {
                let dctx = unsafe { &mut *(ctx as *mut FfiDonorDiagCtx) };
                let s = unsafe { std::ffi::CStr::from_ptr(line) }
                    .to_string_lossy()
                    .into_owned();
                dctx.debug_lines.push(s);
            }

            let mut donor_ctx = FfiDonorDiagCtx {
                donor_bytes: donor_rar_vol.clone(),
                debug_lines: Vec::new(),
            };
            let donor_name_c = c"donor.rar";
            let donor_file_ptrs = [donor_name_c.as_ptr()];
            let donor_file_sizes = [donor_rar_vol.len() as i64];
            let donor_art_counts = [1usize];
            let donor_art_sizes = [donor_rar_vol.len() as i32];

            unsafe {
                crate::ffi::nzbget_rs_cross_pack_session_process_donor(
                    session,
                    c"".as_ptr(),
                    c"Donor.RAR".as_ptr(),
                    c"".as_ptr(),
                    donor_file_ptrs.as_ptr(),
                    donor_file_sizes.as_ptr(),
                    donor_art_counts.as_ptr(),
                    donor_art_sizes.as_ptr(),
                    1,
                    0,
                    (&mut donor_ctx as *mut FfiDonorDiagCtx).cast(),
                    None,
                    Some(fetch_donor_rar_part),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(capture_donor_debug_line),
                );
            }
            assert_eq!(
                donor_ctx.debug_lines,
                vec![
                    "Volume: version:5, multi:1, vol-no:0, new-naming:1, has-next:0, encrypted:0, file-count:1, [donor.rar]".to_string(),
                    "  time:0, size:1024, attr:0, split-before:0, split-after:0, [movie.mkv]".to_string(),
                ]
            );
            assert_eq!(
                unsafe { crate::ffi::nzbget_rs_cross_pack_session_has_inner_holes(session) },
                0
            );
            unsafe { crate::ffi::nzbget_rs_cross_pack_session_free(session) };
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }
    }

    struct MemTargetFileSet {
        files: Vec<Vec<u8>>,
        messages: Vec<(TargetMessageKind, String)>,
        stopped: bool,
    }

    impl MemTargetFileSet {
        fn new(files: Vec<Vec<u8>>) -> Self {
            Self {
                files,
                messages: Vec::new(),
                stopped: false,
            }
        }
    }

    impl TargetFileSet for MemTargetFileSet {
        fn is_stopped(&self) -> bool {
            self.stopped
        }

        fn has_file(&mut self, member_index: i32) -> bool {
            member_index >= 0 && (member_index as usize) < self.files.len()
        }

        fn read_file(
            &mut self,
            member_index: i32,
            offset: i64,
            buf: &mut [u8],
        ) -> std::io::Result<()> {
            let file = self
                .files
                .get(member_index as usize)
                .ok_or(std::io::ErrorKind::NotFound)?;
            if offset < 0 || (offset as usize).saturating_add(buf.len()) > file.len() {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            let start = offset as usize;
            buf.copy_from_slice(&file[start..start + buf.len()]);
            Ok(())
        }

        fn write_file(&mut self, member_index: i32, offset: i64, data: &[u8]) -> std::io::Result<()> {
            let file = self
                .files
                .get_mut(member_index as usize)
                .ok_or(std::io::ErrorKind::NotFound)?;
            if offset < 0 || (offset as usize).saturating_add(data.len()) > file.len() {
                return Err(std::io::ErrorKind::InvalidInput.into());
            }
            let start = offset as usize;
            file[start..start + data.len()].copy_from_slice(data);
            Ok(())
        }

        fn on_message(&mut self, kind: TargetMessageKind, text: &str) {
            self.messages.push((kind, text.to_string()));
        }
    }

    #[test]
    fn a_donor_check_counts_as_differs_only_when_it_compared_in_full() {
        let canonical: Vec<u8> = (0..512u32).map(|i| ((i * 37 + 11) & 0xff) as u8).collect();
        let mut target_disk = canonical.clone();
        target_disk[128..256].fill(0);
        let members = vec![SetMember::new(b"movie.mkv", 512)];
        let holes = vec![vec![NzbgetRsByteRange { offset: 128, size: 128 }]];
        let mut target_src = MemorySourceSet::default();
        target_src.push(target_disk.clone());
        let repair_sets = ContentMapper::build_repair_sets(&members, &holes, &target_src, None);
        let donor_members = vec![
            SetMember::new(b"movie.mkv.001", 256),
            SetMember::new(b"movie.mkv.002", 256),
        ];
        let donor_set = MemberSet { format: MemberFormat::Split, members: vec![0, 1] };
        let donor = |first: Vec<u8>| {
            let mut src = MemorySourceSet::default();
            src.push(first);
            src.push(canonical[256..].to_vec());
            src
        };
        let good = donor(canonical[..256].to_vec());
        let donor_map = ContentMapper::build_map(&donor_members, &donor_set, &good, None)
            .expect("split donor should map");
        let mut bad_first = canonical[..256].to_vec();
        bad_first[0] ^= 0xff;
        let bad = donor(bad_first);
        let check = |src: &MemorySourceSet, disk: Vec<Vec<u8>>| {
            repair_sets[0].check_donor_set(&donor_map, src, &mut MemTargetFileSet::new(disk))
        };

        assert_eq!(check(&good, vec![target_disk.clone()]), DonorCheck::Same);
        assert_eq!(check(&bad, vec![target_disk.clone()]), DonorCheck::Differs);
        // Not counted: the target volume the probe reads is not on disk yet ...
        assert_eq!(check(&bad, vec![]), DonorCheck::Inconclusive);
        // ... or is written ahead and holds nothing yet where the probe reads
        let mut unwritten = target_disk.clone();
        unwritten[..128].fill(0);
        unwritten[256..].fill(0);
        assert_eq!(check(&bad, vec![unwritten]), DonorCheck::Inconclusive);
        // ... or the donor's bytes did not arrive
        assert_eq!(check(&MemorySourceSet::default(), vec![target_disk.clone()]), DonorCheck::Inconclusive);
        // A piece partly written holds zeros where its articles have not arrived: a donor that
        // differs only there is not counted, one that differs where the target holds data is.
        let mut partly = target_disk.clone();
        partly[..64].fill(0);
        assert_eq!(check(&bad, vec![partly.clone()]), DonorCheck::Inconclusive);
        let mut bad_written = canonical[..256].to_vec();
        bad_written[100] ^= 0xff;
        assert_eq!(check(&donor(bad_written), vec![partly]), DonorCheck::Differs);
        assert!(!differs_where_written(&[0, 5, 0], &[1, 5, 9]));
        assert!(differs_where_written(&[0, 5, 0], &[0, 6, 0]));
    }

    #[test]
    fn only_the_media_payload_of_another_size_tells_another_video() {
        let members = |sizes: &[i64]| -> Vec<SetMember> {
            sizes.iter().enumerate().map(|(i, &n)| SetMember::new(format!("f{i}"), n)).collect()
        };
        let set = |m: &[i32]| MemberSet { format: MemberFormat::Split, members: m.to_vec() };
        // The video set (two volumes) outweighs a sample listed first.
        let m = members(&[300, 1000, 1000]);
        assert_eq!(largest_set(&m, &[set(&[0]), set(&[1, 2])]), Some(1));
        assert_eq!(largest_set(&m, &[]), None);

        // Another size counts only when every set of the donor mapped: an unmapped one (a
        // compressed video beside a stored sample, say) could hold the video.
        assert!(media_size_differs(true, Some(2000), Some(1999)));
        assert!(!media_size_differs(false, Some(2000), Some(1999)));
        assert!(!media_size_differs(true, Some(2000), Some(2000)));
        assert!(!media_size_differs(true, None, Some(2000)));
        assert!(!media_size_differs(true, Some(2000), None));
    }

    #[test]
    fn only_a_compressed_payload_counts_as_one_live_repair_cannot_lend() {
        assert!(is_compressed_skip(&MapError::Layer("compressed zip entry (only stored maps)")));
        assert!(is_compressed_skip(&MapError::Layer(
            "compressed archive (only store mode is mappable)"
        )));
        // A 7z is told by its LZMA2 probe (raw chunks can still be lent); a failed read or an
        // encrypted header says nothing.
        assert!(!is_compressed_skip(&MapError::Layer("non-Copy 7z coder (only copy mode maps)")));
        assert!(!is_compressed_skip(&MapError::Layer("compressed 7z header")));
        assert!(!is_compressed_skip(&MapError::EncryptedHeaders));
        assert!(!is_compressed_skip(&MapError::Aborted));
    }

    #[test]
    fn an_extraction_without_the_inner_size_is_told_only_after_a_full_walk() {
        let dir = std::env::temp_dir().join(format!("pick-extracted-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub").join("movie.mkv"), vec![1u8; 1000]).unwrap();
        let dir_bytes = dir.as_os_str().as_encoded_bytes().to_vec();
        let (path, link, walked) = pick_extracted_inner(&dir_bytes, 1000, b"movie.mkv");
        assert!(!path.is_empty() && !link && walked);
        let (path, link, walked) = pick_extracted_inner(&dir_bytes, 999, b"movie.mkv");
        assert!(path.is_empty() && !link && walked);
        let (path, _, walked) = pick_extracted_inner(&dir_bytes.iter().chain(b"-gone").copied().collect::<Vec<u8>>(), 999, b"");
        assert!(path.is_empty() && !walked);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn inner_space_plain_verify_and_patch_with_containment_guards() {
        let canonical: Vec<u8> = (0..512u32).map(|i| ((i * 37 + 11) & 0xff) as u8).collect();
        let mut target_disk = canonical.clone();
        // Zero out hole [128, 256) on target disk
        target_disk[128..256].fill(0);

        let members = vec![SetMember::new(b"movie.mkv", 512)];
        let holes = vec![vec![NzbgetRsByteRange {
            offset: 128,
            size: 128,
        }]];
        let mut target_src = MemorySourceSet::default();
        target_src.push(target_disk.clone());
        let mut repair_sets = ContentMapper::build_repair_sets(&members, &holes, &target_src, None);
        assert_eq!(repair_sets.len(), 1);

        let donor_members = vec![
            SetMember::new(b"movie.mkv.001", 256),
            SetMember::new(b"movie.mkv.002", 256),
        ];
        let mut donor_src = MemorySourceSet::default();
        donor_src.push(canonical[..256].to_vec());
        donor_src.push(canonical[256..].to_vec());
        let donor_set = MemberSet {
            format: MemberFormat::Split,
            members: vec![0, 1],
        };
        let donor_map = ContentMapper::build_map(&donor_members, &donor_set, &donor_src, None)
            .expect("split donor should map");

        let mut target_files = MemTargetFileSet::new(vec![target_disk.clone()]);
        assert!(repair_sets[0].verify_donor_set(&donor_map, &donor_src, &mut target_files));

        // Corrupt donor bytes in the probe window and verify rejection
        let mut bad_first = canonical[..256].to_vec();
        bad_first[0] ^= 0xff;
        let mut bad_donor_src = MemorySourceSet::default();
        bad_donor_src.push(bad_first);
        bad_donor_src.push(canonical[256..].to_vec());
        assert!(!repair_sets[0].verify_donor_set(&donor_map, &bad_donor_src, &mut target_files));

        // Containment guard: when target_holes does not cover the hole, write is blocked
        let mut empty_target_holes = vec![Vec::new()];
        let (wrote_blocked, credit_blocked) = repair_sets[0].patch_from_donor_set(
            &donor_map,
            &donor_src,
            &mut target_files,
            &mut empty_target_holes,
            &[0],
            &members,
            "Donor.Split",
        );
        assert_eq!(wrote_blocked, 0);
        assert!(!credit_blocked);
        assert!(target_files
            .messages
            .iter()
            .any(|(k, m)| *k == TargetMessageKind::Warning && m.contains("captured hole blocked")));

        // Valid patch fills the hole and updates both inner_holes and target_holes
        let mut live_target_holes = holes.clone();
        let (written, credit) = repair_sets[0].patch_from_donor_set(
            &donor_map,
            &donor_src,
            &mut target_files,
            &mut live_target_holes,
            &[0],
            &members,
            "Donor.Split",
        );
        assert_eq!(written, 128);
        assert!(credit);
        assert!(repair_sets[0].inner_holes.is_empty());
        assert!(live_target_holes[0].is_empty());
        assert_eq!(target_files.files[0], canonical);
    }

    #[test]
    fn inner_space_encrypted_m3_and_m4_verify_and_patch() {
        let key = [0x42u8; 16];
        let iv = [0x11u8; 16];
        let crypto = std::sync::Arc::new(
            RarCryptoContext::from_key_iv(&key, iv).expect("valid AES-128 context"),
        );

        let plain: Vec<u8> = (0..256u32).map(|i| ((i * 53 + 7) & 0xff) as u8).collect();
        let mut cipher = vec![0u8; 256];
        assert!(crypto.encrypt_range(None, &plain, &mut cipher, 16));

        let mut damaged_cipher = cipher.clone();
        // Hole at [64, 112) (3 AES blocks)
        damaged_cipher[64..112].fill(0);

        let mut target_map = ContentMap::default();
        target_map.set_inner_name("secret.bin");
        target_map.set_inner_size(256);
        target_map.runs_mut().push(NzbgetRsContentRun {
            inner_offset: 0,
            member_index: 0,
            member_offset: 0,
            size: 256,
        });
        target_map.run_cryptos_mut().push(RunCrypto {
            crypto: Some(crypto),
            cipher_data_offset: 0,
            cipher_size: 256,
        });

        let hole = NzbgetRsByteRange {
            offset: 64,
            size: 48,
        };
        let mut repair_set = RepairSetData {
            set: MemberSet {
                format: MemberFormat::Rar,
                members: vec![0],
            },
            map: Some(target_map),
            inner_holes: vec![hole],
            original_inner_holes: vec![hole],
            skip_reason: String::new(),
            want: None,
        };

        let mut donor_map = ContentMap::default();
        donor_map.set_inner_name("secret.bin");
        donor_map.set_inner_size(256);
        donor_map.runs_mut().push(NzbgetRsContentRun {
            inner_offset: 0,
            member_index: 0,
            member_offset: 0,
            size: 256,
        });
        let mut donor_src = MemorySourceSet::default();
        donor_src.push(plain.clone());

        let mut target_files = MemTargetFileSet::new(vec![damaged_cipher.clone()]);
        assert!(repair_set.verify_donor_set(&donor_map, &donor_src, &mut target_files));

        let members = vec![SetMember::new(b"secret.rar", 256)];
        let mut target_holes = vec![vec![hole]];
        let (written, credit) = repair_set.patch_from_donor_set(
            &donor_map,
            &donor_src,
            &mut target_files,
            &mut target_holes,
            &[0],
            &members,
            "Donor.Plain",
        );
        assert_eq!(written, 48);
        assert!(credit);
        assert!(repair_set.inner_holes.is_empty());
        assert!(target_holes[0].is_empty());
        assert_eq!(target_files.files[0], cipher);

        // Also test M4 (verify_donor_inner / patch_from_donor_inner) into an encrypted target
        repair_set.inner_holes = vec![hole];
        let mut target_files_m4 = MemTargetFileSet::new(vec![damaged_cipher]);
        let mut target_holes_m4 = vec![vec![hole]];
        let inner_source = MemoryContentSource(plain);
        assert!(repair_set.verify_donor_inner(&inner_source, 256, &mut target_files_m4));
        let (written_m4, holes_filled_m4, credit_m4) = repair_set.patch_from_donor_inner(
            &inner_source,
            &mut target_files_m4,
            &mut target_holes_m4,
            &[0],
            &members,
            "Donor.Decompressed",
        );
        assert_eq!(written_m4, 48);
        assert_eq!(holes_filled_m4, 1);
        assert!(credit_m4);
        assert_eq!(target_files_m4.files[0], cipher);
    }

    struct MockDonorTransport {
        parts: Vec<FetchedDonorArticle>,
        budget: Option<i32>,
        allow_prefetch: bool,
        prefetch_queue: std::collections::VecDeque<FetchedDonorArticle>,
        single_fetches: usize,
        batch_begins: usize,
    }

    impl DonorArticleTransport for MockDonorTransport {
        fn has_prefetch_batch(&self) -> bool {
            self.allow_prefetch && self.budget.is_none()
        }

        fn fetch_part(&mut self, part_index: i32) -> Option<FetchedDonorArticle> {
            if let Some(budget) = &mut self.budget {
                if *budget <= 0 {
                    return None;
                }
                *budget -= 1;
            }
            self.single_fetches += 1;
            self.parts.get(part_index as usize).cloned()
        }

        fn begin_prefetch_batch(&mut self, part_indices: &[i32]) {
            self.batch_begins += 1;
            self.prefetch_queue.clear();
            for &idx in part_indices {
                if let Some(article) = self.parts.get(idx as usize).cloned() {
                    self.prefetch_queue.push_back(article);
                }
            }
        }

        fn next_prefetch_part(&mut self) -> Option<FetchedDonorArticle> {
            self.prefetch_queue.pop_front()
        }

        fn cancel_prefetch_batch(&mut self) {
            self.prefetch_queue.clear();
        }
    }

    #[test]
    fn donor_member_source_caches_prefetches_and_resolves_drift() {
        // 20 parts of 100 bytes each (total 2000 bytes), but actual offsets are shifted
        // by +50 bytes on parts 1..19 (part 0 is 150 bytes, part 19 is 50 bytes) to test drift resolution.
        let mut parts = Vec::new();
        let mut full_data = Vec::new();
        for i in 0..20i32 {
            let (offset, len) = if i == 0 {
                (0i64, 150usize)
            } else if i == 19 {
                (1950i64, 50usize)
            } else {
                (150 + ((i - 1) as i64) * 100, 100usize)
            };
            let data: Vec<u8> = (0..len)
                .map(|b| (((offset as usize) + b) * 37 + 11) as u8)
                .collect();
            full_data.extend_from_slice(&data);
            parts.push(FetchedDonorArticle {
                success: true,
                offset,
                file_size: 2000,
                data,
                missing: false,
            });
        }
        let article_sizes = vec![110i32; 20];
        let mut src = DonorMemberSource::new(article_sizes);
        let mut transport = MockDonorTransport {
            parts,
            budget: Some(1),
            allow_prefetch: true,
            prefetch_queue: std::collections::VecDeque::new(),
            single_fetches: 0,
            batch_begins: 0,
        };

        // Size consumes the 1-article budget for part 0
        assert_eq!(src.size_with_transport(&mut transport), 2000);
        assert_eq!(transport.single_fetches, 1);

        // Reading part 5 with exhausted budget fails without poisoning cache
        let mut buf = vec![0u8; 250];
        assert!(src.read_with_transport(&mut transport, 500, &mut buf).is_err());

        // Removing budget allows prefetch + drift-corrected read across parts
        transport.budget = None;
        assert!(src.read_with_transport(&mut transport, 500, &mut buf).is_ok());
        assert_eq!(&buf[..], &full_data[500..750]);
        assert!(transport.batch_begins >= 1);
        let served = src.take_served_parts();
        assert!(served >= 3);
        assert_eq!(src.take_served_parts(), 0);
    }

    #[test]
    fn donor_member_source_streams_one_batch_per_read() {
        // 40 parts of 100 bytes: one read across 30 of them is one batch, taken in order as
        // the read gets to each part, with no single fetches and nothing left open after.
        let parts: Vec<FetchedDonorArticle> = (0..40i64)
            .map(|i| FetchedDonorArticle {
                success: true,
                offset: i * 100,
                file_size: 4000,
                data: (0..100).map(|b| ((i * 100 + b) % 251) as u8).collect(),
                missing: false,
            })
            .collect();
        let full: Vec<u8> = parts.iter().flat_map(|p| p.data.clone()).collect();
        let mut src = DonorMemberSource::new(vec![110i32; 40]);
        let mut transport = MockDonorTransport {
            parts,
            budget: None,
            allow_prefetch: true,
            prefetch_queue: std::collections::VecDeque::new(),
            single_fetches: 0,
            batch_begins: 0,
        };
        assert_eq!(src.size_with_transport(&mut transport), 4000);
        let singles = transport.single_fetches;
        let mut buf = vec![0u8; 3000];
        assert!(src.read_with_transport(&mut transport, 550, &mut buf).is_ok());
        assert_eq!(&buf[..], &full[550..3550]);
        assert_eq!(transport.batch_begins, 1);
        assert_eq!(transport.single_fetches, singles);
        // The slack part after the read is cached for the next one; nothing is left open.
        assert!(transport.prefetch_queue.is_empty());
        assert!(src.streaming.is_empty());
        let mut next = vec![0u8; 50];
        assert!(src.read_with_transport(&mut transport, 3550, &mut next).is_ok());
        assert_eq!(&next[..], &full[3550..3600]);
        assert_eq!(transport.single_fetches, singles);

        // A read that fails part-way still closes its batch.
        transport.parts[20].success = false;
        let mut src = DonorMemberSource::new(vec![110i32; 40]);
        assert_eq!(src.size_with_transport(&mut transport), 4000);
        assert!(src.read_with_transport(&mut transport, 1000, &mut buf[..2000]).is_err());
        assert!(src.streaming.is_empty());
        assert!(transport.prefetch_queue.is_empty());
    }

    #[test]
    fn scattered_small_holes_are_fetched_as_one_wave() {
        // Four one-article holes spread over 40 parts: one batch fetches them all up front and
        // every read after it is served from the cache, with no batch or fetch of its own.
        let parts: Vec<FetchedDonorArticle> = (0..40i64)
            .map(|i| FetchedDonorArticle {
                success: true,
                offset: i * 100,
                file_size: 4000,
                data: (0..100).map(|b| ((i * 100 + b) % 251) as u8).collect(),
                missing: false,
            })
            .collect();
        let full: Vec<u8> = parts.iter().flat_map(|p| p.data.clone()).collect();
        let mut src = DonorMemberSource::new(vec![110i32; 40]);
        let mut transport = MockDonorTransport {
            parts,
            budget: None,
            allow_prefetch: true,
            prefetch_queue: std::collections::VecDeque::new(),
            single_fetches: 0,
            batch_begins: 0,
        };
        assert_eq!(src.size_with_transport(&mut transport), 4000);
        let singles = transport.single_fetches;
        let holes = [(510i64, 60i64), (1210, 60), (2010, 60), (2810, 60)];
        src.prefetch_ranges_with_transport(&mut transport, &holes);
        assert_eq!(transport.batch_begins, 1);
        assert!(transport.prefetch_queue.is_empty());
        for &(offset, size) in &holes {
            let mut buf = vec![0u8; size as usize];
            assert!(src
                .read_with_transport(&mut transport, offset, &mut buf)
                .is_ok());
            assert_eq!(&buf[..], &full[offset as usize..(offset + size) as usize]);
        }
        assert_eq!(transport.batch_begins, 1);
        assert_eq!(transport.single_fetches, singles);

        // A wave never asks for more parts than the cache keeps, and the next wave comes
        // once the first holes are read: 20 holes over 40 parts take a few batches, not one
        // per hole, and every read is served from the cache.
        let many: Vec<(i64, i64)> = (0..20i64).map(|i| (i * 200 + 10, 60)).collect();
        let mut src = DonorMemberSource::new(vec![110i32; 40]);
        assert_eq!(src.size_with_transport(&mut transport), 4000);
        let (first_wave, all) = src.wave_parts(&many);
        assert!(first_wave.len() <= DONOR_WAVE_PARTS);
        assert!(!all);
        let begins = transport.batch_begins;
        let singles = transport.single_fetches;
        for index in 0..many.len() {
            src.prefetch_ranges_with_transport(&mut transport, &many[index..]);
            let (offset, size) = many[index];
            let mut buf = vec![0u8; size as usize];
            assert!(src.read_with_transport(&mut transport, offset, &mut buf).is_ok());
            assert_eq!(&buf[..], &full[offset as usize..(offset + size) as usize]);
        }
        assert_eq!(transport.single_fetches, singles);
        assert!(transport.batch_begins - begins <= 4, "{}", transport.batch_begins - begins);
    }

    #[test]
    fn donor_article_use_counts_spare_and_refetched_parts() {
        let parts: Vec<FetchedDonorArticle> = (0..40i64)
            .map(|i| FetchedDonorArticle {
                success: true,
                offset: i * 100,
                file_size: 4000,
                data: vec![i as u8; 100],
                missing: false,
            })
            .collect();
        let mut src = DonorMemberSource::new(vec![110i32; 40]);
        let mut transport = MockDonorTransport {
            parts,
            budget: None,
            allow_prefetch: true,
            prefetch_queue: std::collections::VecDeque::new(),
            single_fetches: 0,
            batch_begins: 0,
        };
        assert_eq!(src.size_with_transport(&mut transport), 4000);
        // Part 0 came for the size alone: one single, never read.
        let u = src.take_article_use();
        assert_eq!((u.fetched, u.unread, u.again), ([1, 0, 0], [1, 0, 0], 0));

        // A wave of two one-article holes, both read: nothing spare.
        let holes = [(1030i64, 40i64), (2030, 40)];
        src.prefetch_ranges_with_transport(&mut transport, &holes);
        for &(offset, size) in &holes {
            let mut buf = vec![0u8; size as usize];
            assert!(src.read_with_transport(&mut transport, offset, &mut buf).is_ok());
        }
        let u = src.take_article_use();
        assert_eq!((u.fetched, u.unread, u.again), ([0, 0, 2], [0, 0, 0], 0));

        // A read past the cache opens its own batch with a slack part each side: two spare.
        let mut buf = vec![0u8; 40];
        assert!(src.read_with_transport(&mut transport, 3030, &mut buf).is_ok());
        let u = src.take_article_use();
        assert_eq!(u.fetched[DonorFetchOrigin::Read as usize], 3);
        assert_eq!(u.unread[DonorFetchOrigin::Read as usize], 2);
        assert_eq!((u.unread_before, u.unread_after, u.unread_alone), (1, 1, 0));

        // Reading 20 parts on through a 16-part cache drops the early ones; reading part 10
        // again fetches it again.
        let mut big = vec![0u8; 2000];
        assert!(src.read_with_transport(&mut transport, 0, &mut big).is_ok());
        let mut one = vec![0u8; 10];
        assert!(src.read_with_transport(&mut transport, 1040, &mut one).is_ok());
        let u = src.take_article_use();
        assert!(u.again >= 1, "{u:?}");
        assert!(u.summary().contains("needed again after the cache dropped them"));

        // A part that comes back failed was wanted: fetched, never "never read".
        transport.parts[30].success = false;
        let mut src = DonorMemberSource::new(vec![110i32; 40]);
        assert_eq!(src.size_with_transport(&mut transport), 4000);
        src.take_article_use();
        transport.allow_prefetch = false;
        assert!(src.read_with_transport(&mut transport, 3010, &mut buf[..10]).is_err());
        let u = src.take_article_use();
        assert_eq!((u.fetched, u.unread), ([1, 0, 0], [0, 0, 0]));
    }

    #[test]
    fn evenly_cut_postings_place_articles_exactly() {
        let r = uniform_donor_ranges(&[130, 131, 129, 40], 330, 100).unwrap();
        assert_eq!(r.iter().map(|x| (x.offset, x.size)).collect::<Vec<_>>(), [(0, 100), (100, 100), (200, 100), (300, 30)]);
        // The size must fit the article count, and the NZB sizes must agree.
        assert!(uniform_donor_ranges(&[130, 131, 129, 40], 300, 100).is_none());
        assert!(uniform_donor_ranges(&[130, 131, 129, 40], 401, 100).is_none());
        assert!(uniform_donor_ranges(&[130, 90, 129, 40], 330, 100).is_none());
        assert!(uniform_donor_ranges(&[130], 70, 100).is_some());

        // A hole starting just past an article edge wants no spare article before it.
        let parts: Vec<FetchedDonorArticle> = (0..40i64)
            .map(|i| FetchedDonorArticle {
                success: true,
                offset: i * 1000,
                file_size: 39_500,
                data: vec![i as u8; if i == 39 { 500 } else { 1000 }],
                missing: false,
            })
            .collect();
        let mut src = DonorMemberSource::new(vec![1300i32; 40]);
        let mut transport = MockDonorTransport {
            parts,
            budget: None,
            allow_prefetch: true,
            prefetch_queue: std::collections::VecDeque::new(),
            single_fetches: 0,
            batch_begins: 0,
        };
        assert_eq!(src.size_with_transport(&mut transport), 39_500);
        assert!(src.exact);
        assert_eq!(src.needed_parts(5010, 1000), (5, 6));
        assert_eq!(src.needed_parts(5000, 1000), (5, 5));
        let mut buf = vec![0u8; 1000];
        assert!(src.read_with_transport(&mut transport, 5010, &mut buf).is_ok());
        assert!(src.exact);

        // Article 0 is as long as the rest, but the middle ones are not: the first article
        // found off its exact place drops the exact ranges, and the read still succeeds.
        let mut offset = 0i64;
        let parts: Vec<FetchedDonorArticle> = (0..40i64)
            .map(|i| {
                let len = if i == 0 { 1000 } else if i < 20 { 1020 } else { 980 };
                let p = FetchedDonorArticle {
                    success: true,
                    offset,
                    file_size: 0,
                    data: vec![(i % 251) as u8; len],
                    missing: false,
                };
                offset += len as i64;
                p
            })
            .collect();
        let total = offset;
        let parts: Vec<FetchedDonorArticle> =
            parts.into_iter().map(|p| FetchedDonorArticle { file_size: total, ..p }).collect();
        let mut src = DonorMemberSource::new(vec![1300i32; 40]);
        transport.parts = parts.clone();
        assert_eq!(src.size_with_transport(&mut transport), total);
        assert!(src.exact);
        let at = parts[19].offset + 5;
        assert!(src.read_with_transport(&mut transport, at, &mut buf[..10]).is_ok());
        assert_eq!(buf[..10], [19u8; 10]);
        assert!(!src.exact);
    }

    #[test]
    fn a_wave_is_the_run_of_small_holes_up_to_a_chunk() {
        let h = |size| NzbgetRsByteRange { offset: 0, size };
        assert_eq!(small_hole_wave(&[], 100), 0);
        assert_eq!(small_hole_wave(&[h(10), h(20), h(30)], 100), 3);
        assert_eq!(small_hole_wave(&[h(40), h(40), h(40)], 100), 2);
        // A big hole reads in its own batches: alone, or ending the wave before it.
        assert_eq!(small_hole_wave(&[h(100), h(10)], 100), 1);
        assert_eq!(small_hole_wave(&[h(10), h(100)], 100), 1);
    }

    struct MockBatchClient {
        articles: Vec<FetchedDonorArticle>,
        queue: std::collections::VecDeque<FetchedDonorArticle>,
        stopped: bool,
    }

    impl DonorBatchClient for MockBatchClient {
        fn is_stopped(&self) -> bool {
            self.stopped
        }

        fn begin_batch(&mut self, part_indices: &[i32]) {
            self.queue.clear();
            for &idx in part_indices {
                if let Some(a) = self.articles.get(idx as usize).cloned() {
                    self.queue.push_back(a);
                }
            }
        }

        fn next_article(&mut self) -> Option<FetchedDonorArticle> {
            self.queue.pop_front()
        }

        fn cancel_remaining(&mut self) {
            self.queue.clear();
        }
    }

    struct MockFileTarget {
        bytes: Vec<u8>,
        progress: i64,
        messages: Vec<(TargetMessageKind, Vec<u8>)>,
    }

    impl TargetFileReader for MockFileTarget {
        fn read_range(&mut self, offset: i64, buf: &mut [u8]) -> std::io::Result<()> {
            let start = io_offset(offset)? as usize;
            let end = start.saturating_add(buf.len());
            if end > self.bytes.len() {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            buf.copy_from_slice(&self.bytes[start..end]);
            Ok(())
        }
    }

    impl TargetFilePatcher for MockFileTarget {
        fn write_range(&mut self, offset: i64, data: &[u8]) -> std::io::Result<()> {
            let start = io_offset(offset)? as usize;
            let end = start.saturating_add(data.len());
            if end > self.bytes.len() {
                return Err(std::io::ErrorKind::InvalidInput.into());
            }
            self.bytes[start..end].copy_from_slice(data);
            Ok(())
        }

        fn add_progress(&mut self, bytes: i64) {
            self.progress += bytes;
        }

        fn emit_message_bytes(&mut self, kind: TargetMessageKind, text: &[u8]) {
            self.messages.push((kind, text.to_vec()));
        }
    }

    #[test]
    fn m1_verify_and_patch_donor_file_handles_missing_probes_and_drift() {
        let file_size = 100_000usize;
        let canonical: Vec<u8> = (0..file_size)
            .map(|i| ((i * 73 + 19) & 0xff) as u8)
            .collect();
        let mut damaged = canonical.clone();
        // Hole at [40_000, 50_000)
        damaged[40_000..50_000].fill(0);
        let mut holes = vec![NzbgetRsByteRange {
            offset: 40_000,
            size: 10_000,
        }];

        // 10 donor parts of 10_000 bytes each; mark first probe part missing so replacement probe is exercised
        let mut donor_ranges = Vec::new();
        let mut articles = Vec::new();
        for i in 0..10usize {
            let offset = (i * 10_000) as i64;
            donor_ranges.push(NzbgetRsByteRange {
                offset,
                size: 10_000,
            });
            articles.push(FetchedDonorArticle {
                success: i != 1, // force a missing probe to test replacement selection
                offset,
                file_size: file_size as i64,
                data: if i == 1 {
                    Vec::new()
                } else {
                    canonical[i * 10_000..(i + 1) * 10_000].to_vec()
                },
                missing: false,
            });
        }

        let mut batch_client = MockBatchClient {
            articles,
            queue: std::collections::VecDeque::new(),
            stopped: false,
        };
        let mut target = MockFileTarget {
            bytes: damaged,
            progress: 0,
            messages: Vec::new(),
        };

        assert!(verify_donor_file(
            file_size as i64,
            &holes,
            &donor_ranges,
            &mut batch_client,
            &mut target,
        ));

        let res = patch_from_donor_file(
            b"movie-\x80\xff.mkv",
            file_size as i64,
            &mut holes,
            &donor_ranges,
            b"Donor-\xfe.1080p",
            &mut batch_client,
            &mut target,
        );
        assert_eq!(res.recovered_parts, 1);
        assert_eq!(res.recovered_bytes, 10_000);
        assert!(res.credit_recovery);
        assert!(holes.is_empty());
        assert_eq!(target.bytes, canonical);
        assert_eq!(target.progress, 10_000);
        assert_eq!(target.messages.len(), 1);
        assert_eq!(
            target.messages[0].1,
            b"Recovered 0.0 MB (1 donor article(s)) of movie-\x80\xff.mkv from duplicate Donor-\xfe.1080p"
        );
    }

    fn reference_probe_parts(
        donor_ranges: &[NzbgetRsByteRange],
        holes: &[NzbgetRsByteRange],
        probe_count: i32,
    ) -> Vec<i32> {
        let mut excluded = vec![false; donor_ranges.len()];
        for (i, &dr) in donor_ranges.iter().enumerate() {
            for &hole in holes {
                if dr.offset < range_end(hole) && hole.offset < range_end(dr) {
                    excluded[i] = true;
                    if i > 0 {
                        excluded[i - 1] = true;
                    }
                    if i + 1 < donor_ranges.len() {
                        excluded[i + 1] = true;
                    }
                    break;
                }
            }
        }
        let candidates: Vec<i32> = excluded
            .iter()
            .enumerate()
            .filter_map(|(i, &ex)| (!ex).then_some(i as i32))
            .collect();
        if probe_count <= 0 {
            return Vec::new();
        }
        let wanted = probe_count as usize;
        if candidates.len() <= wanted {
            return candidates;
        }
        let mut probes = Vec::with_capacity(wanted);
        for k in 0..wanted {
            probes.push(candidates[candidates.len() * (2 * k + 1) / (2 * wanted)]);
        }
        probes
    }

    /// Full pure-Rust port of `tests/queue/DupeStreamRepair.cpp` (all `BOOST_AUTO_TEST_CASE` tests).
    #[test]
    fn dupe_stream_repair_full_suite_port_from_cpp() {
        let br = |offset: i64, size: i64| NzbgetRsByteRange { offset, size };

        // 1. StreamRepairEligibilityTest
        assert!(is_stream_eligible(b"movie.mkv"));
        assert!(is_stream_eligible(b"MOVIE.MKV"));
        assert!(is_stream_eligible(b"clip.mp4"));
        assert!(is_stream_eligible(b"show.ts"));
        assert!(!is_stream_eligible(b"release.r01"));
        assert!(!is_stream_eligible(b"archive.rar"));
        assert!(!is_stream_eligible(b"movie.par2"));
        assert!(!is_stream_eligible(b"noextension"));
        assert!(!is_stream_eligible(b""));

        // 2. StreamRepairComputeHolesTest
        let holes = compute_holes(&[br(0, 300), br(500, 300)], 1000);
        assert_eq!(holes, vec![br(300, 200), br(800, 200)]);
        assert_eq!(total_size(&holes), 400);

        // 3. StreamRepairComputeHolesLeadingHoleTest
        let leading = compute_holes(&[br(200, 400)], 600);
        assert_eq!(leading, vec![br(0, 200)]);

        // 4. StreamRepairComputeHolesCompleteAndUnknownTest
        assert!(compute_holes(&[br(0, 300), br(300, 400)], 700).is_empty());
        assert!(compute_holes(&[br(0, 300)], 0).is_empty());

        // 5. StreamRepairComputeHolesOverlapTest
        let overlap = compute_holes(&[br(500, 300), br(0, 400), br(300, 300)], 1000);
        assert_eq!(overlap, vec![br(800, 200)]);

        // 6. StreamRepairEstimateDonorRangesTest
        let uniform = estimate_donor_ranges(&[250, 250, 250, 250], 1000);
        assert_eq!(
            uniform,
            vec![br(0, 250), br(250, 250), br(500, 250), br(750, 250)]
        );
        let uneven = estimate_donor_ranges(&[300, 100, 100], 1000);
        assert_eq!(uneven, vec![br(0, 600), br(600, 200), br(800, 200)]);
        assert!(estimate_donor_ranges(&[], 1000).is_empty());
        assert!(estimate_donor_ranges(&[250, 250, 250, 250], 0).is_empty());

        // 7. StreamRepairSelectPatchPartsTest
        let pr = |offset: i64, size: i64| crate::streampatchparts::Range { offset, size };
        let donor_patch_ranges: Vec<_> = (0..10).map(|i| pr(i * 100, 100)).collect();
        let mut patch_out = vec![0i32; 10];
        let n_picks = crate::streampatchparts::select(
            &donor_patch_ranges,
            &[pr(450, 100)],
            1,
            &mut patch_out,
        );
        assert_eq!(&patch_out[..n_picks], &[3, 4, 5, 6]);
        let n_edge =
            crate::streampatchparts::select(&donor_patch_ranges, &[pr(0, 50)], 2, &mut patch_out);
        assert_eq!(&patch_out[..n_edge], &[0, 1, 2]);
        assert_eq!(
            crate::streampatchparts::select(&donor_patch_ranges, &[], 2, &mut patch_out),
            0
        );

        // 8. StreamRepairSelectProbePartsTest
        let donor_ranges: Vec<_> = (0..10).map(|i| br(i * 100, 100)).collect();
        assert_eq!(
            select_probe_parts(&donor_ranges, &[br(450, 100)], 2),
            vec![1, 8]
        );
        assert!(select_probe_parts(&donor_ranges, &[br(0, 1000)], 2).is_empty());
        assert!(select_probe_parts(&donor_ranges, &[br(0, 850)], 2).is_empty());

        // 9. StreamRepairSelectProbePartsBoundaryAndSamplingTest
        let donors5 = vec![
            br(0, 100),
            br(100, 100),
            br(200, 100),
            br(300, 100),
            br(400, 100),
        ];
        let boundary_cases: Vec<(
            Vec<NzbgetRsByteRange>,
            Vec<NzbgetRsByteRange>,
            i32,
            Vec<i32>,
        )> = vec![
            (vec![], vec![br(0, 100)], 2, vec![]),
            (vec![br(0, 100)], vec![], 2, vec![0]),
            (vec![br(0, 100)], vec![br(100, 100)], 2, vec![0]),
            (vec![br(0, 100)], vec![br(0, 100)], 2, vec![]),
            (donors5.clone(), vec![], 0, vec![]),
            (donors5.clone(), vec![], -2, vec![]),
            (donors5.clone(), vec![], 1, vec![2]),
            (donors5.clone(), vec![], 2, vec![1, 3]),
            (donors5.clone(), vec![], 5, vec![0, 1, 2, 3, 4]),
            (donors5.clone(), vec![], 8, vec![0, 1, 2, 3, 4]),
            (
                donors5.clone(),
                vec![br(-100, 100), br(500, 100)],
                5,
                vec![0, 1, 2, 3, 4],
            ),
            (
                donors5.clone(),
                vec![br(-100, 100), br(0, 50)],
                5,
                vec![2, 3, 4],
            ),
            (donors5.clone(), vec![br(100, 100)], 5, vec![3, 4]),
            (donors5.clone(), vec![br(0, 150)], 3, vec![3, 4]),
            (donors5.clone(), vec![br(400, 100)], 5, vec![0, 1, 2]),
            (donors5.clone(), vec![br(100, 0)], 5, vec![0, 1, 2, 3, 4]),
            (donors5, vec![br(150, 0)], 5, vec![3, 4]),
        ];
        for (donors, holes, count, expected) in boundary_cases {
            assert_eq!(select_probe_parts(&donors, &holes, count), expected);
        }

        // 10. StreamRepairSelectProbePartsIrregularGeometryTest
        let end = i64::MAX;
        let start = i64::MIN;
        let irregular_cases: Vec<(Vec<NzbgetRsByteRange>, Vec<NzbgetRsByteRange>, Vec<i32>)> = vec![
            (
                vec![
                    br(300, 100),
                    br(0, 100),
                    br(100, 100),
                    br(400, 100),
                    br(200, 100),
                ],
                vec![br(150, 10)],
                vec![0, 4],
            ),
            (
                vec![
                    br(0, 300),
                    br(100, 20),
                    br(500, 100),
                    br(600, 100),
                    br(700, 100),
                ],
                vec![br(250, 10)],
                vec![2, 3, 4],
            ),
            (
                vec![
                    br(0, 100),
                    br(100, 100),
                    br(200, 100),
                    br(300, 100),
                    br(400, 100),
                ],
                vec![br(140, 60), br(170, 60)],
                vec![4],
            ),
            (
                vec![
                    br(0, 100),
                    br(100, 100),
                    br(200, 100),
                    br(300, 100),
                    br(400, 100),
                    br(500, 100),
                    br(600, 100),
                    br(700, 100),
                ],
                vec![br(650, 10), br(150, 10)],
                vec![3, 4],
            ),
            (
                vec![
                    br(0, 100),
                    br(150, 0),
                    br(200, 100),
                    br(300, 100),
                    br(400, 100),
                ],
                vec![br(100, 100)],
                vec![3, 4],
            ),
            (
                vec![
                    br(0, 100),
                    br(100, 0),
                    br(200, 100),
                    br(300, 100),
                    br(400, 100),
                ],
                vec![br(100, 100)],
                vec![0, 1, 2, 3, 4],
            ),
            (
                vec![br(0, 300), br(300, 100), br(400, 100), br(500, 100)],
                vec![br(200, -100)],
                vec![2, 3],
            ),
            (
                vec![
                    br(end - 500, 100),
                    br(end - 400, 100),
                    br(end - 300, 100),
                    br(end - 200, 100),
                    br(end - 100, 100),
                ],
                vec![br(end - 300, 100)],
                vec![0, 4],
            ),
            (vec![br(end, 1), br(end, 1)], vec![], vec![0, 1]),
            (vec![br(end, 1), br(end, 1)], vec![br(0, 1)], vec![0, 1]),
            (vec![br(0, 1), br(end - 10, 20)], vec![br(0, end)], vec![]),
            (
                vec![br(start, -1), br(0, 100)],
                vec![br(start, 0)],
                vec![0, 1],
            ),
            (
                vec![br(300, 1), br(0, 1), br(end - 10, 20)],
                vec![br(0, end)],
                vec![],
            ),
            (
                vec![br(0, 100), br(50, 100), br(end - 10, 20)],
                vec![br(0, end)],
                vec![],
            ),
            (
                vec![br(0, 0), br(100, 1), br(end - 10, 20)],
                vec![br(0, end)],
                vec![],
            ),
            (
                vec![br(end - 1, 1), br(end, 0)],
                vec![br(end - 2, 1)],
                vec![0, 1],
            ),
            (
                vec![br(start + 1, -1), br(0, 100)],
                vec![br(start, 0)],
                vec![0, 1],
            ),
            (
                vec![br(start, 1), br(start, -1)],
                vec![br(start, 1)],
                vec![],
            ),
        ];
        for (donors, holes, expected) in irregular_cases {
            assert_eq!(
                select_probe_parts(&donors, &holes, donors.len() as i32),
                expected
            );
        }

        // 11. StreamRepairSelectProbePartsDifferentialTest
        let mut rng_state: u64 = 0x51ec7;
        let mut next_u32 = || -> u32 {
            rng_state = rng_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (rng_state >> 32) as u32
        };
        for iteration in 0..2000 {
            let donor_count = (next_u32() % 80) as usize;
            let hole_count = (next_u32() % 25) as usize;
            let mut donors = Vec::with_capacity(donor_count);
            let mut holes = Vec::with_capacity(hole_count);
            for i in 0..donor_count {
                donors.push(if iteration % 2 == 0 {
                    br((i as i64) * 100, 100)
                } else {
                    br(
                        (next_u32() % 1000) as i64 - 50,
                        (next_u32() % 120) as i64 - 10,
                    )
                });
            }
            for i in 0..hole_count {
                holes.push(if iteration % 3 == 0 {
                    br((i as i64) * 250 + 50, 50)
                } else {
                    br(
                        (next_u32() % 1000) as i64 - 50,
                        (next_u32() % 120) as i64 - 10,
                    )
                });
            }
            for probe_count in [0, -1, 1, 2, donor_count as i32, (donor_count as i32) + 1] {
                let expected = reference_probe_parts(&donors, &holes, probe_count);
                let actual = select_probe_parts(&donors, &holes, probe_count);
                assert_eq!(actual, expected);
            }
        }

        // 12. StreamRepairSubtractCoveredTest
        let mut sub_holes = vec![br(300, 200), br(800, 200)];
        sub_holes = subtract_covered(&sub_holes, br(350, 100));
        assert_eq!(sub_holes, vec![br(300, 50), br(450, 50), br(800, 200)]);
        sub_holes = subtract_covered(&sub_holes, br(800, 200));
        assert_eq!(sub_holes, vec![br(300, 50), br(450, 50)]);
        sub_holes = subtract_covered(&sub_holes, br(600, 100));
        assert_eq!(sub_holes, vec![br(300, 50), br(450, 50)]);

        // 15. StreamRepairDecodedSizePlausibleTest
        assert!(decoded_size_plausible(1_000_000, 1_020_000));
        assert!(decoded_size_plausible(1_020_000, 1_020_000));
        assert!(!decoded_size_plausible(1_020_001, 1_020_000));
        assert!(!decoded_size_plausible(800_000, 1_020_000));
        assert!(!decoded_size_plausible(0, 1_020_000));
        assert!(!decoded_size_plausible(1000, 0));

        // 16. StreamRepairSelectWholeFileDonorTest
        let flat = vec![768_000i32; 12];
        let twin = vec![
            770_318, 768_951, 771_402, 769_037, 770_660, 769_845, 768_590, 771_113, 769_722,
            771_000, 769_500, 398_760,
        ];
        let other = vec![
            769_211, 770_840, 768_392, 771_005, 769_930, 768_777, 770_123, 769_504, 771_288,
            770_100, 769_400, 398_760,
        ];
        let shifted =
            |sizes: &[i32], shift: i32| -> Vec<i32> { sizes.iter().map(|&s| s + shift).collect() };
        let sum_i64 = |sizes: &[i32]| -> i64 { sizes.iter().map(|&s| s as i64).sum() };

        {
            let target_hash = crate::dupefallback::article_size_steps_hash(&twin);
            assert_ne!(target_hash, 0);
            let other_shifted = shifted(&other, 27);
            let twin_shifted = shifted(&twin, 27);
            let donor_names: &[&[u8]] = &[b"aaa.bin", b"ccc.bin"];
            let donor_sizes = [sum_i64(&other_shifted), sum_i64(&twin_shifted)];
            let donor_hashes = [
                crate::dupefallback::article_size_steps_hash(&other_shifted),
                crate::dupefallback::article_size_steps_hash(&twin_shifted),
            ];
            let idx = select_whole_file_donor(
                b"Q8aZ1kLmN0pR",
                sum_i64(&twin),
                12,
                target_hash,
                b"",
                donor_names,
                &donor_sizes,
                &[0, 0],
                &[1, 1],
                &[0, 0],
                &donor_hashes,
            );
            assert_eq!(idx, 1);
            // Claimed member is skipped
            assert_eq!(
                select_whole_file_donor(
                    b"Q8aZ1kLmN0pR",
                    sum_i64(&twin),
                    12,
                    target_hash,
                    b"",
                    donor_names,
                    &donor_sizes,
                    &[0, 0],
                    &[1, 1],
                    &[0, 1],
                    &donor_hashes,
                ),
                -1
            );
        }
        {
            let flat_sum = sum_i64(&flat);
            let donor_names: &[&[u8]] = &[
                b"LN2ttWTMLC4N1DkTm.part02.rar",
                b"LN2ttWTMLC4N1DkTm.part03.rar",
                b"LN2ttWTMLC4N1DkTm.part04.rar",
                b"rel.vol00+08.par2",
            ];
            let donor_sizes = [flat_sum; 4];
            let donor_is_par = [0, 0, 0, 1];
            let donor_has_art = [1, 1, 1, 1];
            let donor_claimed = [0, 0, 0, 0];
            let donor_hashes = [0u64; 4];

            assert_eq!(
                select_whole_file_donor(
                    b"x8Tdn3e3iFf1MaWLu.part03.rar",
                    flat_sum,
                    12,
                    0,
                    b"",
                    donor_names,
                    &donor_sizes,
                    &donor_is_par,
                    &donor_has_art,
                    &donor_claimed,
                    &donor_hashes,
                ),
                1
            );
            assert_eq!(
                select_whole_file_donor(
                    b"ln2ttwtmlc4n1dktm.PART04.RAR",
                    flat_sum,
                    12,
                    0,
                    b"",
                    donor_names,
                    &donor_sizes,
                    &donor_is_par,
                    &donor_has_art,
                    &donor_claimed,
                    &donor_hashes,
                ),
                2
            );
            assert_eq!(
                select_whole_file_donor(
                    b"x8Tdn3e3iFf1MaWLu",
                    flat_sum,
                    12,
                    0,
                    b"",
                    donor_names,
                    &donor_sizes,
                    &donor_is_par,
                    &donor_has_art,
                    &donor_claimed,
                    &donor_hashes,
                ),
                -1
            );
            assert_eq!(
                select_whole_file_donor(
                    b"x8Tdn3e3iFf1MaWLu.part03.rar",
                    flat_sum,
                    20,
                    0,
                    b"",
                    donor_names,
                    &donor_sizes,
                    &donor_is_par,
                    &donor_has_art,
                    &donor_claimed,
                    &donor_hashes,
                ),
                1
            );
            assert_eq!(
                select_whole_file_donor(
                    b"x8Tdn3e3iFf1MaWLu.part03.rar",
                    flat_sum * 2,
                    12,
                    0,
                    b"",
                    donor_names,
                    &donor_sizes,
                    &donor_is_par,
                    &donor_has_art,
                    &donor_claimed,
                    &donor_hashes,
                ),
                -1
            );
            assert_eq!(
                select_whole_file_donor(
                    b"rel.vol00+08.par2",
                    flat_sum,
                    12,
                    0,
                    b"",
                    donor_names,
                    &donor_sizes,
                    &donor_is_par,
                    &donor_has_art,
                    &donor_claimed,
                    &donor_hashes,
                ),
                -1
            );
        }

        // 17. StreamRepairVolumeSetKeyTest
        assert_eq!(volume_set_key(b"Rel.part03.rar"), b"rel.part#.rar");
        assert_eq!(volume_set_key(b"REL.part1.RAR"), b"rel.part#.rar");
        assert_eq!(volume_set_key(b"Rel.r07"), b"rel.r#");
        assert_eq!(volume_set_key(b"Rel.rar"), b"rel.r#");
        assert_eq!(volume_set_key(b"Rel.s00"), b"rel.r#");
        assert_eq!(volume_set_key(b"Rel.t12"), b"rel.r#");
        assert_eq!(volume_set_key(b"Rel.7z.002"), b"rel.7z.#");
        assert_eq!(volume_set_key(b"movie.mkv.001"), b"movie.mkv.#");
        assert_eq!(volume_set_key(b"Rel.z01"), b"rel.z#");
        assert_eq!(volume_set_key(b"Rel.zip"), b"rel.z#");
        assert_eq!(
            volume_set_key(b"dir/x8Tdn3e3iFf1MaWLu.part12.rar"),
            b"x8tdn3e3iff1mawlu.part#.rar"
        );
        assert!(volume_set_key(b"Rel.nfo").is_empty());
        assert!(volume_set_key(b"Rel.sample.mkv").is_empty());
        assert!(volume_set_key(b"movie.mkv").is_empty());
        assert!(volume_set_key(b"Rel.srr").is_empty());
        assert!(volume_set_key(b"track.mp3").is_empty());
        assert!(volume_set_key(b"Rel.s001").is_empty());
        assert!(volume_set_key(b"Rel.part2").is_empty());
        assert!(volume_set_key(b"").is_empty());
        assert_ne!(
            volume_set_key(b"Rel.nfo"),
            volume_set_key(b"Rel.part01.rar")
        );

        // 18. StreamRepairVolumeKeyTest
        assert_eq!(volume_key(b"Rel.part003.rar"), b"part3.rar");
        assert_eq!(volume_key(b"Other.part03.rar"), b"part3.rar");
        assert_eq!(volume_key(b"X.r007"), b"r7");
        assert_eq!(volume_key(b"Y.R07"), b"r7");
        assert_eq!(volume_key(b"x.7z.001"), b"7z.1");
        assert_eq!(volume_key(b"x.r00"), b"r0");
        assert_eq!(volume_key(b"Rel.part10.rar"), b"part10.rar");
        assert_eq!(volume_key(b"Movie.x264.mkv"), b"x264.mkv");
        assert_ne!(volume_key(b"Rel.part10.rar"), volume_key(b"Rel.part01.rar"));
        assert!(volume_key(b"").is_empty());

        // 19. StreamRepairSuffixKeyTest
        assert_eq!(suffix_key(b"Rel.part03.rar"), b"part03.rar");
        assert_eq!(suffix_key(b"REL.R00"), b"r00");
        assert_eq!(suffix_key(b"movie.mkv"), b"mkv");
        assert_eq!(suffix_key(b"a.vol07+08.par2"), b"vol07+08.par2");
        assert_eq!(suffix_key(b"archive.7z.001"), b"7z.001");
        assert!(suffix_key(b"noextension").is_empty());
        assert!(suffix_key(b"").is_empty());

        // 20. StreamRepairRefusesParTargetCandidatesTest & StreamRepairExcludesParDonorCandidatesTest
        assert!(select_donor_candidates(
            b"release.PAR2",
            980,
            0,
            2,
            3,
            0,
            &[b"release.PAR2", b"renamed.bin"],
            &[1000, 1000],
            &[0, 0],
            &[1, 1],
            &[0, 0],
            &[0, 0],
        )
        .is_empty());
        assert_eq!(
            select_donor_candidates(
                b"release.r01",
                980,
                0,
                3,
                3,
                0,
                &[b"release.r01", b"release.PaR2", b"renamed.bin"],
                &[1000, 1000, 1000],
                &[1, 0, 0],
                &[1, 1, 1],
                &[0, 0, 0],
                &[0, 0, 0],
            ),
            vec![2]
        );

        // 21. StreamRepairStepFingerprintCandidateTest, StreamRepairSelectDonorCandidatesTest, StreamRepairObfuscatedSiblingCandidatesTest
        {
            let twin10 = [
                770_318, 768_951, 771_402, 769_037, 770_660, 769_845, 768_590, 771_113, 769_722,
                398_760,
            ];
            let other10 = [
                769_211, 770_840, 768_392, 771_005, 769_930, 768_777, 770_123, 769_504, 771_288,
                398_760,
            ];
            let third10 = [
                768_845, 771_230, 769_918, 770_402, 768_611, 771_077, 769_283, 770_936, 768_458,
                398_760,
            ];
            let target_hash = crate::dupefallback::article_size_steps_hash(&twin10);
            assert_ne!(target_hash, 0);
            let s_other = shifted(&other10, 27);
            let s_twin = shifted(&twin10, 27);
            let s_third = shifted(&third10, 27);
            let cands = select_donor_candidates(
                b"Q8aZ1kLmN0pR",
                7_300_000,
                -1,
                0,
                3,
                target_hash,
                &[b"aaa.bin", b"ccc.bin", b"bbb.bin"],
                &[sum_i64(&s_other), sum_i64(&s_twin), sum_i64(&s_third)],
                &[0, 0, 0],
                &[1, 1, 1],
                &[0, 0, 0],
                &[
                    crate::dupefallback::article_size_steps_hash(&s_other),
                    crate::dupefallback::article_size_steps_hash(&s_twin),
                    crate::dupefallback::article_size_steps_hash(&s_third),
                ],
            );
            assert_eq!(cands[0], 1);
            assert_eq!(
                crate::dupefallback::article_size_steps_hash(&vec![750_000i32; 10]),
                0
            );
        }
        {
            let repost_names: &[&[u8]] = &[
                b"rel.part01.rar",
                b"rel.part02.rar",
                b"rel.part03.rar",
                b"info.nfo",
            ];
            let repost_sizes = [1000i64, 1000, 1000, 50];
            let by_name = select_donor_candidates(
                b"rel.part02.rar",
                980,
                -1,
                0,
                3,
                0,
                repost_names,
                &repost_sizes,
                &[0; 4],
                &[1; 4],
                &[0; 4],
                &[0; 4],
            );
            assert_eq!(by_name[0], 1);
            assert!(!by_name.contains(&3));
            assert!(by_name.len() <= 3);

            let by_suffix = select_donor_candidates(
                b"other.part03.rar",
                980,
                -1,
                0,
                3,
                0,
                repost_names,
                &repost_sizes,
                &[0; 4],
                &[1; 4],
                &[0; 4],
                &[0; 4],
            );
            assert_eq!(by_suffix[0], 2);

            let obf_names: &[&[u8]] = &[b"ccc.bin", b"aaa.bin", b"bbb.bin"];
            let obf_sizes = [1000i64; 3];
            let by_rank = select_donor_candidates(
                b"zz.dat", 980, 1, 3, 3, 0, obf_names, &obf_sizes, &[0; 3], &[1; 3], &[0; 3],
                &[0; 3],
            );
            assert_eq!(by_rank[0], 2); // "bbb.bin" is rank 1 in sorted ["aaa.bin", "bbb.bin", "ccc.bin"]

            let bad_window = select_donor_candidates(
                b"zz.dat", 980, 1, 4, 3, 0, obf_names, &obf_sizes, &[0; 3], &[1; 3], &[0; 3],
                &[0; 3],
            );
            assert_eq!(bad_window.len(), 3);

            let bad_rank = select_donor_candidates(
                b"zz.dat", 980, 99, 3, 3, 0, obf_names, &obf_sizes, &[0; 3], &[1; 3], &[0; 3],
                &[0; 3],
            );
            assert_eq!(bad_rank.len(), 3);

            let bare_ext = select_donor_candidates(
                b"zzz.mkv",
                980,
                -1,
                0,
                3,
                0,
                &[b"aaa.mkv", b"bbb.mkv"],
                &[1000, 980],
                &[0, 0],
                &[1, 1],
                &[0, 0],
                &[0, 0],
            );
            assert_eq!(bare_ext, vec![1, 0]);

            let digit_ext = select_donor_candidates(
                b"zzz.mp4",
                980,
                -1,
                0,
                3,
                0,
                &[b"ep1.mp4", b"ep2.mp4"],
                &[1000, 980],
                &[0, 0],
                &[1, 1],
                &[0, 0],
                &[0, 0],
            );
            assert_eq!(digit_ext, vec![1, 0]);
        }
        {
            let obf16_owned: Vec<Vec<u8>> = (0..16u8)
                .map(|i| format!("obf{}{}", 100 + i, (b'q' - i) as char).into_bytes())
                .collect();
            let obf16_refs: Vec<&[u8]> = obf16_owned.iter().map(Vec::as_slice).collect();
            let sizes16 = [1000i64; 16];
            let all16 = select_donor_candidates(
                b"zz.dat",
                980,
                -1,
                0,
                64,
                0,
                &obf16_refs,
                &sizes16,
                &[0; 16],
                &[1; 16],
                &[0; 16],
                &[0; 16],
            );
            assert_eq!(all16.len(), 16);

            let mut claimed16 = [0u8; 16];
            claimed16[all16[0] as usize] = 1;
            claimed16[all16[5] as usize] = 1;
            let rest14 = select_donor_candidates(
                b"zz.dat",
                980,
                -1,
                0,
                64,
                0,
                &obf16_refs,
                &sizes16,
                &[0; 16],
                &[1; 16],
                &claimed16,
                &[0; 16],
            );
            assert_eq!(rest14.len(), 14);
            assert!(!rest14.contains(&all16[0]));
            assert!(!rest14.contains(&all16[5]));

            let named_idx = all16[3] as usize;
            let mut claimed_named = [0u8; 16];
            claimed_named[named_idx] = 1;
            let by_name_unclaimed = select_donor_candidates(
                obf16_refs[named_idx],
                980,
                -1,
                0,
                64,
                0,
                &obf16_refs,
                &sizes16,
                &[0; 16],
                &[1; 16],
                &claimed_named,
                &[0; 16],
            );
            assert!(!by_name_unclaimed.is_empty());
            assert_ne!(by_name_unclaimed[0], named_idx as i32);
        }

        // 22. StreamRepairRequiredCompareFloorTest
        let cr = |offset: i64, size: i64| crate::streamcompare::Range { offset, size };
        assert_eq!(
            crate::streamcompare::required_compare_floor(
                1_500_000,
                &[cr(0, 1000)],
                &[cr(0, 500_000), cr(500_000, 500_000), cr(1_000_000, 500_000)],
                &[1, 2]
            ),
            16 * 1024
        );
        assert_eq!(
            crate::streamcompare::required_compare_floor(
                80_000,
                &[cr(0, 70_000)],
                &[cr(0, 80_000)],
                &[0]
            ),
            10_000
        );
        assert_eq!(
            crate::streamcompare::required_compare_floor(
                30_000,
                &[cr(2000, 8000), cr(12_000, 8000), cr(22_000, 8000)],
                &[cr(0, 10_000), cr(10_000, 10_000), cr(20_000, 10_000)],
                &[0]
            ),
            2000
        );
        assert_eq!(
            crate::streamcompare::required_compare_floor(
                1_000_000,
                &[cr(60, 999_940)],
                &[cr(0, 500_000), cr(500_000, 500_000)],
                &[0]
            ),
            64
        );

        // 23. SelectExtractedInnerTest
        {
            use std::os::unix::ffi::OsStrExt;
            let unique_id = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let temp_dir =
                std::env::temp_dir().join(format!("nzbget_select_extracted_{unique_id}"));
            let outside_dir =
                std::env::temp_dir().join(format!("nzbget_select_outside_{unique_id}"));
            let _ = std::fs::remove_dir_all(&temp_dir);
            let _ = std::fs::remove_dir_all(&outside_dir);
            std::fs::create_dir_all(&temp_dir).unwrap();
            std::fs::create_dir_all(&outside_dir).unwrap();

            let name_match = temp_dir.join("movie.mkv");
            let other_same_size = temp_dir.join("extracted.bin");
            let wrong_size = temp_dir.join("readme.txt");
            std::fs::write(&name_match, vec![b'x'; 1000]).unwrap();
            std::fs::write(&other_same_size, vec![b'x'; 1000]).unwrap();
            std::fs::write(&wrong_size, vec![b'x'; 50]).unwrap();

            let dir_bytes = temp_dir.as_os_str().as_bytes();
            let name_match_bytes = name_match.as_os_str().as_bytes().to_vec();
            let other_same_bytes = other_same_size.as_os_str().as_bytes().to_vec();

            assert_eq!(
                select_extracted_inner(dir_bytes, 1000, b"MOVIE.MKV"),
                (name_match_bytes.clone(), false)
            );
            let expected_first = name_match_bytes.min(other_same_bytes);
            assert_eq!(
                select_extracted_inner(dir_bytes, 1000, b"nomatch.mkv"),
                (expected_first, false)
            );
            assert_eq!(
                select_extracted_inner(dir_bytes, 999_999, b"movie.mkv"),
                (Vec::new(), false)
            );

            let outside_target = outside_dir.join("secret.mkv");
            std::fs::write(&outside_target, vec![b'x'; 1000]).unwrap();
            if std::os::unix::fs::symlink(&outside_target, temp_dir.join("escape.mkv")).is_ok() {
                let (selected, found_symlink) =
                    select_extracted_inner(dir_bytes, 1000, b"escape.mkv");
                assert!(selected.is_empty());
                assert!(found_symlink);
            }

            let _ = std::fs::remove_dir_all(&outside_dir);
            let _ = std::fs::remove_dir_all(&temp_dir);
        }

        // 24. DonorPostingIdentityPreservesRepairAlternativesTest
        {
            let original = build_donor_key(
                b"",
                &[b"movie.7z"],
                &[1000],
                &[0],
                &[0],
                &[],
                &[2],
                &[1, 2],
                &[500, 500],
                &[b"donor-1@example.com", b"donor-2@example.com"],
            );
            let copy = build_donor_key(
                b"",
                &[b"movie.7z"],
                &[1000],
                &[0],
                &[0],
                &[],
                &[2],
                &[1, 2],
                &[500, 500],
                &[b"donor-1@example.com", b"donor-2@example.com"],
            );
            assert_eq!(original, copy);

            let with_pw = build_donor_key(
                b"corrected-password",
                &[b"movie.7z"],
                &[1000],
                &[0],
                &[0],
                &[],
                &[2],
                &[1, 2],
                &[500, 500],
                &[b"donor-1@example.com", b"donor-2@example.com"],
            );
            assert_ne!(original, with_pw);

            let with_grp = build_donor_key(
                b"",
                &[b"movie.7z"],
                &[1000],
                &[0],
                &[1],
                &[b"alt.binaries.other"],
                &[2],
                &[1, 2],
                &[500, 500],
                &[b"donor-1@example.com", b"donor-2@example.com"],
            );
            assert_ne!(original, with_grp);

            let with_new_msgid = build_donor_key(
                b"",
                &[b"movie.7z"],
                &[1000],
                &[0],
                &[0],
                &[],
                &[2],
                &[1, 2],
                &[500, 500],
                &[b"replacement@example.com", b"donor-2@example.com"],
            );
            assert_ne!(original, with_new_msgid);
        }

        // 25. ExceedsDecompressCapTest
        assert!(!exceeds_decompress_cap(
            MAX_DECOMPRESS_BYTES - 100,
            100,
            0,
            0
        ));
        assert!(exceeds_decompress_cap(MAX_DECOMPRESS_BYTES - 99, 100, 0, 0));
        assert!(!exceeds_decompress_cap(0, 0, MAX_DECOMPRESS_BYTES - 50, 50));
        assert!(exceeds_decompress_cap(0, 0, MAX_DECOMPRESS_BYTES - 49, 50));
        assert!(exceeds_decompress_cap(MAX_DECOMPRESS_BYTES, 1, 0, 0));
        assert!(exceeds_decompress_cap(0, 0, MAX_DECOMPRESS_BYTES, 1));
        assert!(!exceeds_decompress_cap(0, 1024, 0, 1024));

        // 26. ParDamageBlocksTouchedTest
        let block = 1000u64;
        assert_eq!(
            crate::dupefallback::blocks_touched(&[br(100, 200)], block),
            1
        );
        assert_eq!(
            crate::dupefallback::blocks_touched(&[br(900, 200)], block),
            2
        );
        assert_eq!(
            crate::dupefallback::blocks_touched(
                &[br(5300, 10), br(100, 10), br(150, 10), br(5900, 200)],
                block
            ),
            3
        );
        assert_eq!(
            crate::dupefallback::blocks_touched(&[br(0, 1000)], block),
            1
        );
        assert_eq!(
            crate::dupefallback::blocks_touched(&[br(0, 1001)], block),
            2
        );
        assert_eq!(
            crate::dupefallback::blocks_touched(&[br(0, 10_000), br(3500, 10)], block),
            10
        );
        assert_eq!(crate::dupefallback::blocks_touched(&[], block), 0);
        assert_eq!(crate::dupefallback::blocks_touched(&[br(0, 10)], 0), 0);

        // 27. StreamRepairRustBoundaryTest
        {
            assert!(is_stream_eligible(b"movie.mkv"));
            assert!(!is_stream_eligible(b"movie.par2"));
            assert!(decoded_size_plausible(980, 1000));
            assert!(!exceeds_decompress_cap(0, 1024, 0, 1024));

            assert_eq!(volume_set_key(b"Show.part01.rar"), b"show.part#.rar");
            assert_eq!(volume_key(b"Show.part01.rar"), b"part1.rar");
            assert_eq!(suffix_key(b"Show.part01.rar"), b"part01.rar");

            let r = [br(0, 100), br(200, 100)];
            assert_eq!(total_size(&r), 200);
            assert!(intersects_any(br(50, 20), &r));
            assert!(!intersects_any(br(110, 50), &r));

            let out_holes = compute_holes(&r, 300);
            assert_eq!(out_holes, vec![br(100, 100)]);

            let adv_sizes = [150i32, 150];
            assert_eq!(estimate_donor_ranges(&adv_sizes, 300).len(), 2);

            assert!(!select_probe_parts(&r, &out_holes, 2).is_empty());
            assert_eq!(subtract_covered(&r, br(0, 100)).len(), 1);
            assert!(!build_probe_windows(300, &out_holes, &out_holes, 2, 16).is_empty());

            let five_holes = [br(0, 100), br(100_000, 100), br(200_000, 100)];
            assert_eq!(
                build_probe_windows(300_000, &five_holes, &five_holes, 2, 16).len(),
                5
            );

            let runs = [NzbgetRsContentRun {
                inner_offset: 0,
                member_index: 0,
                member_offset: 0,
                size: 1_000_000,
            }];
            assert_eq!(plain_compare_floor(&runs, &out_holes, &r[..1]), 100);
            assert_eq!(encrypted_chain_start(32, 64, 16, &out_holes), 32);

            let varied = [1u8, 2, 3, 4];
            assert!(buffer_has_varied_data(&varied));

            let names: [&[u8]; 2] = [b"b.rar", b"a.rar"];
            let sizes = [1000i64, 1000];
            let (rank, window) = compute_positional_rank(&names, &sizes, b"b.rar", 980);
            assert_eq!(rank, 1);
            assert_eq!(window, 2);
        }

        // 22. probe_whole_file_donor_size and materialize_donor_set
        {
            struct MockProbeClient {
                articles: Vec<FetchedDonorArticle>,
                current: Option<FetchedDonorArticle>,
                requested: Vec<i32>,
            }
            impl DonorBatchClient for MockProbeClient {
                fn is_stopped(&self) -> bool {
                    false
                }
                fn begin_batch(&mut self, part_indices: &[i32]) {
                    self.requested.extend_from_slice(part_indices);
                    self.current = part_indices
                        .first()
                        .and_then(|&idx| self.articles.get(idx as usize).cloned());
                }
                fn next_article(&mut self) -> Option<FetchedDonorArticle> {
                    self.current.take()
                }
                fn cancel_remaining(&mut self) {}
            }

            let mut probe_client = MockProbeClient {
                articles: vec![
                    FetchedDonorArticle {
                        success: false,
                        offset: 0,
                        file_size: 0,
                        data: Vec::new(),
                        missing: false,
                    },
                    FetchedDonorArticle {
                        success: true,
                        offset: 500,
                        file_size: 970,
                        data: vec![1; 500],
                        missing: false,
                    },
                ],
                current: None,
                requested: Vec::new(),
            };
            assert_eq!(
                probe_whole_file_donor_size(2, 1000, &mut probe_client),
                Some(970)
            );
            assert_eq!(probe_client.requested, vec![0, 1]);

            struct MockMatClient {
                member_articles: Vec<Vec<FetchedDonorArticle>>,
                queue: std::collections::VecDeque<FetchedDonorArticle>,
                written: Vec<(i32, i64, Vec<u8>)>,
                cur_member: i32,
                messages: Vec<String>,
                progress: Vec<(String, i32)>,
            }
            impl DonorMaterializeClient for MockMatClient {
                fn is_stopped(&mut self) -> bool {
                    false
                }
                fn open_member(&mut self, member_index: i32) -> std::io::Result<()> {
                    self.cur_member = member_index;
                    Ok(())
                }
                fn write_member(&mut self, offset: i64, data: &[u8]) -> std::io::Result<()> {
                    self.written.push((self.cur_member, offset, data.to_vec()));
                    Ok(())
                }
                fn close_member(&mut self) {}
                fn begin_member_batch(&mut self, member_index: i32) {
                    self.queue = self.member_articles[member_index as usize]
                        .iter()
                        .cloned()
                        .collect();
                }
                fn next_article(&mut self) -> Option<FetchedDonorArticle> {
                    self.queue.pop_front()
                }
                fn cancel_remaining(&mut self) {
                    self.queue.clear();
                }
                fn update_progress(&mut self, label: &[u8], stage_progress: i32) {
                    self.progress
                        .push((String::from_utf8_lossy(label).into_owned(), stage_progress));
                }
                fn emit_message_bytes(&mut self, _kind: TargetMessageKind, text: &[u8]) {
                    self.messages
                        .push(String::from_utf8_lossy(text).into_owned());
                }
            }

            let mut mat_client = MockMatClient {
                member_articles: vec![vec![
                    FetchedDonorArticle {
                        success: true,
                        offset: 0,
                        file_size: 8,
                        data: vec![1, 2, 3, 4],
                        missing: false,
                    },
                    FetchedDonorArticle {
                        success: true,
                        offset: 4,
                        file_size: 8,
                        data: vec![5, 6, 7, 8],
                        missing: false,
                    },
                ]],
                queue: std::collections::VecDeque::new(),
                written: Vec::new(),
                cur_member: -1,
                messages: Vec::new(),
                progress: Vec::new(),
            };
            let mut total_bytes = 0i64;
            assert!(materialize_donor_set(
                &[0],
                &[b"Show.part01.rar"],
                &[2],
                b"Dupe.Show",
                &mut total_bytes,
                &mut mat_client,
            ));
            assert_eq!(total_bytes, 8);
            assert_eq!(mat_client.written.len(), 2);
            assert_eq!(mat_client.progress.last().unwrap().1, 1000);

            // Incomplete hole after all articles fails materialization and emits info message
            let mut incomplete_client = MockMatClient {
                member_articles: vec![vec![FetchedDonorArticle {
                    success: true,
                    offset: 0,
                    file_size: 8,
                    data: vec![1, 2, 3, 4],
                    missing: false,
                }]],
                queue: std::collections::VecDeque::new(),
                written: Vec::new(),
                cur_member: -1,
                messages: Vec::new(),
                progress: Vec::new(),
            };
            let mut inc_bytes = 0i64;
            assert!(!materialize_donor_set(
                &[0],
                &[b"Show.part01.rar"],
                &[1],
                b"Dupe.Show",
                &mut inc_bytes,
                &mut incomplete_client,
            ));
            assert!(incomplete_client.messages[0]
                .contains("Show.part01.rar has missing ranges after all listed articles"));
        }
    }

    #[test]
    fn an_earlier_confirmation_lends_only_the_video_and_never_over_a_mismatch() {
        let temp_root = std::env::temp_dir().join(format!("rg-known-same-{}", std::process::id()));
        std::fs::create_dir_all(&temp_root).unwrap();
        let inner: Vec<u8> = (0..32768).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
        let mut part1 = inner[..16384].to_vec();
        part1[4096..5120].fill(0);
        std::fs::write(temp_root.join("Show.mkv.001"), &part1).unwrap();
        std::fs::write(temp_root.join("Show.mkv.002"), &inner[16384..]).unwrap();
        let dest_bytes = crate::fsops::path_to_bytes(&temp_root).to_vec();
        let member_names: Vec<&[u8]> = vec![b"Show.mkv.001", b"Show.mkv.002"];
        let targets = vec![CrossPackTargetInput {
            filename: b"Show.mkv.001".to_vec(),
            decoded_file_size: 16384,
            encoded_size: 0,
            patch_eligible: true,
            holes: vec![NzbgetRsByteRange { offset: 4096, size: 1024 }],
            all_articles_failed: false,
        }];
        let mut emit = |_: TargetMessageKind, _: &[u8]| {};
        let mut session =
            CrossPackRepairSession::new(&dest_bytes, &member_names, &targets, None, true, None, &mut emit, None)
                .expect("session should map split archive");
        assert!(session.donor_accepted(0, DonorCheck::Same));
        assert!(!session.donor_accepted(0, DonorCheck::Inconclusive));
        assert!(!session.donor_accepted(0, DonorCheck::Differs));
        session.media_repair_set = Some(0);
        // A confirmation made for another payload size carries nothing.
        session.set_donor_known_same(Some(1));
        assert!(!session.donor_accepted(0, DonorCheck::Inconclusive));
        session.set_donor_known_same(Some(32768));
        // Confirmed earlier: a check that cannot run in full lends the video ...
        assert!(session.donor_accepted(0, DonorCheck::Inconclusive));
        // ... but a check that compares and differs still refuses it, and the confirmation
        // never stands in for another set's check.
        assert!(!session.donor_accepted(0, DonorCheck::Differs));
        assert!(!session.donor_accepted(1, DonorCheck::Inconclusive));
        session.media_repair_set = Some(1);
        assert!(!session.donor_accepted(0, DonorCheck::Inconclusive));
        // A run that found no media set takes the largest mapped payload (here the only one).
        session.media_repair_set = None;
        assert!(session.donor_accepted(0, DonorCheck::Inconclusive));
        session.media_repair_set = Some(0);
        // Once a check of this run found the video different, nothing lends unchecked.
        session.note_donor_identity(0, DonorCheck::Differs);
        assert!(session.donor_differed());
        assert!(!session.donor_accepted(0, DonorCheck::Inconclusive));
        // A match is recorded for the plain video's size only: an encrypted download's check
        // compares ciphertext, nothing reuses it, so nothing is recorded (review of edaa5f25).
        session.video_confirmed = true;
        assert_eq!(session.video_confirmed_size(), Some(32768));
        session.repair_sets[0].map.as_mut().unwrap().run_cryptos_mut().push(RunCrypto {
            crypto: None,
            cipher_data_offset: 0,
            cipher_size: 32768,
        });
        assert_eq!(session.video_confirmed_size(), None);
        let _ = std::fs::remove_dir_all(&temp_root);
    }

    #[test]
    fn cross_pack_repair_session_store_and_decompress() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_root = std::env::temp_dir().join(format!(
            "rustyget_cross_pack_test_{}_{}",
            std::process::id(),
            unique
        ));
        let _ = std::fs::remove_dir_all(&temp_root);
        std::fs::create_dir_all(&temp_root).unwrap();

        // Create a 32 KiB inner payload with varied bytes
        let inner: Vec<u8> = (0..32768).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();

        // Write target split archive Show.mkv.001 (16 KiB with a 1 KiB hole at 4096..5120)
        // and Show.mkv.002 (16 KiB intact)
        let mut part1 = inner[..16384].to_vec();
        part1[4096..5120].fill(0);
        let part2 = inner[16384..].to_vec();
        std::fs::write(temp_root.join("Show.mkv.001"), &part1).unwrap();
        std::fs::write(temp_root.join("Show.mkv.002"), &part2).unwrap();

        let dest_bytes = crate::fsops::path_to_bytes(&temp_root).to_vec();
        let member_names: Vec<&[u8]> = vec![b"Show.mkv.001", b"Show.mkv.002"];
        let targets = vec![CrossPackTargetInput {
            filename: b"Show.mkv.001".to_vec(),
            decoded_file_size: 16384,
            encoded_size: 0,
            patch_eligible: true,
            holes: vec![NzbgetRsByteRange {
                offset: 4096,
                size: 1024,
            }],
            all_articles_failed: false,
        }];

        let mut init_msgs = Vec::new();
        let mut emit_init = |kind: TargetMessageKind, msg: &[u8]| {
            init_msgs.push((kind, String::from_utf8_lossy(msg).into_owned()));
        };
        let mut session = CrossPackRepairSession::new(
            &dest_bytes,
            &member_names,
            &targets,
            None,
            true,
            None,
            &mut emit_init,
            None,
        )
        .expect("session should map split archive");
        assert!(session.has_inner_holes());

        struct MockDonorEnv {
            donor_bytes: Vec<u8>,
            recovered_bytes: i64,
            recovered_holes: i32,
            synced_holes: Vec<Vec<NzbgetRsByteRange>>,
            messages: Vec<String>,
        }
        impl CrossPackDonorEnv for MockDonorEnv {
            fn is_stopped(&mut self) -> bool {
                false
            }
            fn has_batch_fetcher(&self) -> bool {
                false
            }
            fn fetch_donor_part(
                &mut self,
                member_index: i32,
                part_index: i32,
            ) -> Option<FetchedDonorArticle> {
                if member_index != 0 || part_index != 0 {
                    return None;
                }
                Some(FetchedDonorArticle {
                    success: true,
                    offset: 0,
                    file_size: self.donor_bytes.len() as i64,
                    data: self.donor_bytes.clone(),
                    missing: false,
                })
            }
            fn begin_donor_prefetch(&mut self, _member_index: i32, _part_indices: &[i32]) {}
            fn next_donor_prefetch(&mut self) -> Option<FetchedDonorArticle> {
                None
            }
            fn cancel_donor_prefetch(&mut self) {}
            fn begin_materialize_member(&mut self, _member_index: i32) {}
            fn next_materialize_article(&mut self) -> Option<FetchedDonorArticle> {
                None
            }
            fn cancel_materialize_member(&mut self) {}
            fn set_progress(&mut self, _label: &[u8], _stage_progress: i32) {}
            fn set_materializing(&mut self, _delta: i32) {}
            fn add_recovered(&mut self, bytes: i64, holes: i32) {
                self.recovered_bytes += bytes;
                self.recovered_holes += holes;
            }
            fn sync_target_holes(&mut self, target_holes: &[Vec<NzbgetRsByteRange>]) {
                self.synced_holes = target_holes.to_vec();
            }
            fn emit_message_bytes(&mut self, _kind: TargetMessageKind, text: &[u8]) {
                self.messages
                    .push(String::from_utf8_lossy(text).into_owned());
            }
            fn emit_extractor_log(&mut self, _kind: i32, _text: &str) {}
        }

        // Donor is a bare file Show.mkv (different packaging from split target!)
        let mut env = MockDonorEnv {
            donor_bytes: inner.clone(),
            recovered_bytes: 0,
            recovered_holes: 0,
            synced_holes: Vec::new(),
            messages: Vec::new(),
        };
        let donor_files: Vec<&[u8]> = vec![b"Show.mkv"];
        let donor_sizes: Vec<i64> = vec![32768];
        let donor_articles: Vec<Vec<i32>> = vec![vec![32768]];

        session.process_donor(
            b"",
            b"Dupe.Bare",
            b"",
            &donor_files,
            &donor_sizes,
            &donor_articles,
            false,
            &mut env,
        );

        assert!(!session.has_inner_holes());
        assert_eq!(env.recovered_bytes, 1024);
        assert_eq!(env.synced_holes, vec![Vec::new()]);
        let repaired_part1 = std::fs::read(temp_root.join("Show.mkv.001")).unwrap();
        assert_eq!(repaired_part1, &inner[..16384]);

        let _ = std::fs::remove_dir_all(&temp_root);
    }
}

#[cfg(all(test, unix))]
mod live_donor_writer_tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt;
    #[test]
    fn borrowed_bytes_into_a_scratch_file_leave_live_par_running() {
        // prybar 4 GiB alt: every borrowed article written into a dead volume's scratch file
        // stopped live PAR ("source identity changed: ...rustyget-deadvol-...data"), so the
        // whole set was verified again after the download.
        let run = |id: i32, leaf: &[u8]| -> (bool, Vec<u8>) {
            let dir = std::env::temp_dir().join(format!(
                "rustyget-scratch-write-{}-{}",
                std::process::id(),
                -id
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).unwrap();
            let path = dir.join(std::ffi::OsStr::from_bytes(leaf));
            std::fs::write(&path, [0u8; 16]).unwrap();
            let gate = crate::parlive::download_writes(id, &dir).unwrap();
            gate.advance_generation(crate::parlive::SessionGeneration(1)).unwrap();
            let context = crate::parlive::donor_write_context(&dir, &path).unwrap();
            let mut file = std::fs::OpenOptions::new().read(true).write(true).open(&path).unwrap();
            guarded_donor_write(&mut file, &context, 4, b"borrowed").unwrap();
            let running = gate.advance_generation(crate::parlive::SessionGeneration(2)).is_ok();
            let bytes = std::fs::read(&path).unwrap();
            crate::parlive::forget_download_writes(id);
            std::fs::remove_dir_all(dir).unwrap();
            (running, bytes)
        };
        let mut want = vec![0u8; 16];
        want[4..12].copy_from_slice(b"borrowed");
        assert_eq!(run(-1900301, &crate::deadvolume::scratch_name(b"Rel.part13.rar")), (true, want.clone()));
        // A file of the download itself still stops live PAR when it cannot take the patch in.
        assert_eq!(run(-1900302, b"Rel.part13.rar"), (false, want));
    }
    #[test]
    fn live_donor_actual_descriptor_mismatch_never_writes_other_file() {
        let dir =
            std::env::temp_dir().join(format!("rustyget-donor-identity-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let source = dir.join("part40.rar");
        let other = dir.join("other.rar");
        std::fs::write(&source, b"original").unwrap();
        std::fs::write(&other, b"protected").unwrap();
        let context = crate::parlive::donor_write_context(&dir, &source).unwrap();
        // Bind the actual source root before testing the independent old FD.
        let known = std::fs::File::open(&source).unwrap();
        drop(context.descriptor_permit(&known).unwrap());
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(&other)
            .unwrap();
        let result = guarded_donor_write(&mut file, &context, 0, b"WRONG-FD");
        assert_eq!(std::fs::read(&other).unwrap(), b"protected");
        assert!(result.is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn live_donor_patch_cannot_overwrite_certified_bytes_through_an_old_descriptor() {
        let dir =
            std::env::temp_dir().join(format!("rustyget-donor-sealed-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("part40.rar");
        std::fs::write(&path, b"original").unwrap();
        let context = crate::parlive::donor_write_context(&dir, &path).unwrap();
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let gate = crate::parlive::download_writes(-1900250, &dir).unwrap();
        let generation = crate::parlive::SessionGeneration(1);
        gate.advance_generation(generation).unwrap();
        gate.begin_repair(
            generation,
            vec![crate::parlive::WriterTarget {
                file_id: 40,
                path: path.clone(),
            }],
            crate::parlive::reserve_control(-1900250, 4096, 500 << 20).unwrap(),
        )
        .unwrap()
        .publish(&[(40, 0)], || std::fs::write(&path, b"repaired").unwrap())
        .unwrap();
        assert!(guarded_donor_write(&mut file, &context, 0, b"late-old").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"repaired");
        assert!(gate.is_current_generation(generation));
        // A context captured by the old donor must stay closed after cleanup/new startup.
        crate::parlive::forget_download_writes(-1900250);
        let _new = crate::parlive::source_write_context(
            -1900250,
            40,
            &dir,
            path.file_name().unwrap().as_bytes(),
        )
        .unwrap();
        assert!(guarded_donor_write(&mut file, &context, 0, b"late-old").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"repaired");
        crate::parlive::forget_download_writes(-1900250);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn live_donor_io_failure_invalidates_the_same_root_cohort() {
        let dir = std::env::temp_dir().join(format!("rustyget-donor-error-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("part40.rar");
        std::fs::write(&path, b"original").unwrap();
        let context = crate::parlive::donor_write_context(&dir, &path).unwrap();
        let gate = crate::parlive::download_writes(-1900251, &dir).unwrap();
        let generation = crate::parlive::SessionGeneration(2);
        gate.advance_generation(generation).unwrap();
        let mut file = std::fs::File::open(&path).unwrap();
        assert!(guarded_donor_write(&mut file, &context, 0, b"new-data").is_err());
        assert!(!gate.is_current_generation(generation));
        assert_eq!(std::fs::read(&path).unwrap(), b"original");
        crate::parlive::forget_download_writes(-1900251);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(all(test, unix))]
mod dead_volume_fill_tests {
    use super::*;

    fn vint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            out.push(b | if v != 0 { 0x80 } else { 0 });
            if v == 0 {
                return;
            }
        }
    }
    fn block(kind: u64, flags: u64, fields: &[u8], data: &[u8], with_data: bool) -> Vec<u8> {
        let mut body = Vec::new();
        vint(kind, &mut body);
        vint(flags | if with_data { 2 } else { 0 }, &mut body);
        if with_data {
            vint(data.len() as u64, &mut body);
        }
        body.extend_from_slice(fields);
        let mut sized = Vec::new();
        vint(body.len() as u64, &mut sized);
        sized.extend_from_slice(&body);
        let mut out = crc32fast::hash(&sized).to_le_bytes().to_vec();
        out.extend_from_slice(&sized);
        out.extend_from_slice(data);
        out
    }
    /// A stored RAR5 set of `data` in volumes of `chunk` part bytes.
    fn rar5_set(name: &str, data: &[u8], chunk: usize) -> Vec<Vec<u8>> {
        let parts: Vec<&[u8]> = data.chunks(chunk).collect();
        let n = parts.len();
        parts.iter().enumerate().map(|(i, part)| rar5_volume(name, data, i, n, part)).collect()
    }

    /// Volume `i` of `n` of a stored RAR5 set of `data`, holding `part`.
    fn rar5_volume(name: &str, data: &[u8], i: usize, n: usize, part: &[u8]) -> Vec<u8> {
        let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
        let mut f = Vec::new();
        vint(1 | if i > 0 { 2 } else { 0 }, &mut f);
        if i > 0 {
            vint(i as u64, &mut f);
        }
        out.extend(block(1, 0, &f, &[], false));
        let last = i + 1 == n;
        let crc = if last { crc32fast::hash(data) } else { crc32fast::hash(part) };
        let mut f = Vec::new();
        vint(0x6, &mut f);
        vint(data.len() as u64, &mut f);
        vint(0o644, &mut f);
        f.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        f.extend_from_slice(&crc.to_le_bytes());
        vint(0, &mut f);
        vint(1, &mut f);
        vint(name.len() as u64, &mut f);
        f.extend_from_slice(name.as_bytes());
        let flags = if i > 0 { 0x8 } else { 0 } | if last { 0 } else { 0x10 };
        out.extend(block(2, flags, &f, part, true));
        let mut e = Vec::new();
        vint(u64::from(!last), &mut e);
        out.extend(block(5, 0, &e, &[], false));
        out
    }

    /// A stored RAR5 set of `data` whose every volume but the last is `volume_len` bytes, as
    /// rar's `-v` writes it (the first volume's part is longer: it records no volume number).
    fn rar5_uniform_set(name: &str, data: &[u8], volume_len: usize) -> Vec<Vec<u8>> {
        let mut parts = Vec::new();
        let mut at = 0;
        while at < data.len() {
            let i = parts.len();
            // the size fields barely move with the part's length: three tries settle it
            let mut len = (data.len() - at).min(volume_len);
            for _ in 0..3 {
                let v = rar5_volume(name, data, i, usize::MAX, &data[at..at + len]);
                len = (len + volume_len).saturating_sub(v.len()).min(data.len() - at);
            }
            parts.push(at..at + len);
            at += len;
        }
        let n = parts.len();
        parts.iter().enumerate().map(|(i, r)| rar5_volume(name, data, i, n, &data[r.clone()])).collect()
    }

    /// Three donor members of 20 articles of 100 bytes, fetched one by one or in batches
    /// (one member at a time, or several at once).
    struct MultiDonor {
        singles: usize,
        member_batches: usize,
        multi_batches: Vec<usize>,
        queue: std::collections::VecDeque<FetchedDonorArticle>,
    }
    impl MultiDonor {
        fn article(member: i32, part: i32) -> FetchedDonorArticle {
            FetchedDonorArticle {
                success: true,
                offset: i64::from(part) * 100,
                file_size: 2000,
                data: (0..100).map(|b| (member as u8).wrapping_mul(31).wrapping_add((part * 100 + b) as u8)).collect(),
                missing: false,
            }
        }
    }
    impl CrossPackDonorEnv for MultiDonor {
        fn is_stopped(&mut self) -> bool {
            false
        }
        fn fetch_donor_part(&mut self, member: i32, part: i32) -> Option<FetchedDonorArticle> {
            self.singles += 1;
            Some(Self::article(member, part))
        }
        fn begin_donor_prefetch(&mut self, member: i32, parts: &[i32]) {
            self.member_batches += 1;
            self.queue = parts.iter().map(|&p| Self::article(member, p)).collect();
        }
        fn begin_donor_prefetch_multi(&mut self, parts: &[(i32, i32)]) -> bool {
            self.multi_batches.push(parts.len());
            self.queue = parts.iter().map(|&(m, p)| Self::article(m, p)).collect();
            true
        }
        fn next_donor_prefetch(&mut self) -> Option<FetchedDonorArticle> {
            self.queue.pop_front()
        }
        fn cancel_donor_prefetch(&mut self) {
            self.queue.clear();
        }
        fn begin_materialize_member(&mut self, _: i32) {}
        fn next_materialize_article(&mut self) -> Option<FetchedDonorArticle> {
            None
        }
        fn cancel_materialize_member(&mut self) {}
        fn set_progress(&mut self, _: &[u8], _: i32) {}
        fn set_materializing(&mut self, _: i32) {}
        fn add_recovered(&mut self, _: i64, _: i32) {}
        fn emit_message_bytes(&mut self, _: TargetMessageKind, _: &[u8]) {}
        fn emit_extractor_log(&mut self, _: i32, _: &str) {}
    }

    #[test]
    fn holes_over_several_donor_volumes_are_fetched_as_one_batch() {
        // Two one-article holes in each of three volumes: one batch fetches all six (no spare
        // articles around them), and every read after it comes from the cache.
        let mut env = MultiDonor {
            singles: 0,
            member_batches: 0,
            multi_batches: Vec::new(),
            queue: Default::default(),
        };
        let mut env_ref: &mut dyn CrossPackDonorEnv = &mut env;
        let cell = std::cell::RefCell::new(env_ref);
        let sources = DonorSetSources::new(&cell, vec![vec![110; 20]; 3]);
        let holes: Vec<(i32, Vec<(i64, i64)>)> =
            (0..3).map(|m| (m, vec![(510, 60), (1310, 60)])).collect();
        sources.prefetch_member_ranges(&holes);
        for (member, ranges) in &holes {
            let source = sources.get_source(*member).unwrap();
            for &(offset, size) in ranges {
                let mut buf = vec![0u8; size as usize];
                source.read(offset, &mut buf).unwrap();
                let part = (offset / 100) as i32;
                let from = (offset % 100) as usize;
                assert_eq!(buf[..], MultiDonor::article(*member, part).data[from..from + size as usize]);
            }
        }
        drop(sources);
        env_ref = cell.into_inner();
        let _ = env_ref;
        assert_eq!(env.multi_batches, vec![6]);
        assert_eq!(env.member_batches, 0);
        // Only each member's first article, read to learn its size.
        assert_eq!(env.singles, 3);
    }

    /// Donor volumes cut into articles of `article` bytes, fetched one by one or in batches
    /// (only batches over several members: the map's edge articles).
    struct VolumeDonor {
        volumes: Vec<Vec<u8>>,
        article: usize,
        batching: bool,
        singles: Vec<(i32, i32)>,
        multi_batches: Vec<Vec<(i32, i32)>>,
        queue: std::collections::VecDeque<FetchedDonorArticle>,
        /// A member whose last article claims another file's size (misfiled in the NZB).
        wrong_tail: Option<i32>,
    }
    impl VolumeDonor {
        fn new(volumes: Vec<Vec<u8>>, article: usize, batching: bool) -> Self {
            Self {
                volumes,
                article,
                batching,
                singles: Vec::new(),
                multi_batches: Vec::new(),
                queue: Default::default(),
                wrong_tail: None,
            }
        }
        fn sizes(&self) -> Vec<Vec<i32>> {
            self.volumes
                .iter()
                .map(|v| v.chunks(self.article).map(|c| c.len() as i32 + 40).collect())
                .collect()
        }
        fn part(&self, member: i32, part: i32) -> FetchedDonorArticle {
            let v = &self.volumes[member as usize];
            let from = part as usize * self.article;
            let last = from + self.article >= v.len();
            FetchedDonorArticle {
                success: true,
                offset: from as i64,
                file_size: v.len() as i64 + i64::from(last && self.wrong_tail == Some(member)),
                data: v[from..(from + self.article).min(v.len())].to_vec(),
                missing: false,
            }
        }
    }
    impl CrossPackDonorEnv for VolumeDonor {
        fn is_stopped(&mut self) -> bool {
            false
        }
        fn has_batch_fetcher(&self) -> bool {
            self.batching
        }
        fn fetch_donor_part(&mut self, member: i32, part: i32) -> Option<FetchedDonorArticle> {
            self.singles.push((member, part));
            Some(self.part(member, part))
        }
        fn begin_donor_prefetch(&mut self, member: i32, parts: &[i32]) {
            self.queue = parts.iter().map(|&p| self.part(member, p)).collect();
        }
        fn begin_donor_prefetch_multi(&mut self, parts: &[(i32, i32)]) -> bool {
            self.multi_batches.push(parts.to_vec());
            self.queue = parts.iter().map(|&(m, p)| self.part(m, p)).collect();
            true
        }
        fn next_donor_prefetch(&mut self) -> Option<FetchedDonorArticle> {
            self.queue.pop_front()
        }
        fn cancel_donor_prefetch(&mut self) {
            self.queue.clear();
        }
        fn begin_materialize_member(&mut self, _: i32) {}
        fn next_materialize_article(&mut self) -> Option<FetchedDonorArticle> {
            None
        }
        fn cancel_materialize_member(&mut self) {}
        fn set_progress(&mut self, _: &[u8], _: i32) {}
        fn set_materializing(&mut self, _: i32) {}
        fn add_recovered(&mut self, _: i64, _: i32) {}
        fn emit_message_bytes(&mut self, _: TargetMessageKind, _: &[u8]) {}
        fn emit_extractor_log(&mut self, _: i32, _: &str) {}
    }

    /// Maps `names`/`volumes` as the cross-packing repair maps a donor (rationed fetches),
    /// and returns the map with the donor env that served it.
    fn map_volume_donor(names: &[String], volumes: Vec<Vec<u8>>, batching: bool) -> (ContentMap, VolumeDonor) {
        let (map, env) = try_map_volume_donor(names, volumes, batching, None);
        (map.unwrap(), env)
    }

    fn try_map_volume_donor(
        names: &[String],
        volumes: Vec<Vec<u8>>,
        batching: bool,
        wrong_tail: Option<i32>,
    ) -> (Result<ContentMap, MapError>, VolumeDonor) {
        let (map, env, _) = try_map_volume_donor_ends(names, volumes, batching, wrong_tail, false);
        (map, env)
    }

    /// [`try_map_volume_donor`], and (with `read_ends`) whether each member's last byte
    /// reads after the map.
    fn try_map_volume_donor_ends(
        names: &[String],
        volumes: Vec<Vec<u8>>,
        batching: bool,
        wrong_tail: Option<i32>,
        read_ends: bool,
    ) -> (Result<ContentMap, MapError>, VolumeDonor, Vec<bool>) {
        // Articles as long as a header read ahead (a few KB), as real ones are (~700 KB).
        let mut env = VolumeDonor::new(volumes, 10_000, batching);
        env.wrong_tail = wrong_tail;
        let members: Vec<SetMember> = names
            .iter()
            .zip(&env.volumes)
            .map(|(n, v)| SetMember::new(n.as_bytes().to_vec(), v.len() as i64))
            .collect();
        let sets = ContentMapper::group_sets(&members);
        assert_eq!(sets.len(), 1);
        let sizes = env.sizes();
        let mut env_ref: &mut dyn CrossPackDonorEnv = &mut env;
        let cell = std::cell::RefCell::new(env_ref);
        let sources = DonorSetSources::new(&cell, sizes);
        sources.set_fetch_budget(Some(8 + (sets[0].members.len() as i32) * 4));
        let map = ContentMapper::build_map_with_tls(&members, &sets[0], &sources, None, true);
        sources.set_fetch_budget(None);
        let ends = members
            .iter()
            .enumerate()
            .filter(|_| read_ends)
            .map(|(i, m)| {
                let mut b = [0u8; 1];
                sources.get_source(i as i32).is_some_and(|s| s.read(m.size - 1, &mut b).is_ok())
            })
            .collect();
        drop(sources);
        env_ref = cell.into_inner();
        let _ = env_ref;
        (map, env, ends)
    }

    #[test]
    fn a_donor_map_fetches_every_volume_edge_in_one_batch() {
        // 6790: a split 7z of 207 volumes cost 207 single fetches (one per volume, for its
        // size), 231 s one after another. Once the first volume reads, the same articles of
        // the others come in one batch, and the map is the one the single fetches built.
        // (pieces of two sizes, not posted alike: see `presize_uniform_split` for a split that is)
        let data: Vec<u8> = (0..60_000u32).map(|i| (i.wrapping_mul(2654435761) >> 11) as u8).collect();
        let mut split: Vec<Vec<u8>> = Vec::new();
        let mut rest = &data[..];
        while !rest.is_empty() {
            let take = rest.len().min(if split.len() % 2 == 0 { 2_500 } else { 2_000 });
            split.push(rest[..take].to_vec());
            rest = &rest[take..];
        }
        let split_names: Vec<String> = (1..=split.len()).map(|i| format!("Movie.mkv.{i:03}")).collect();
        let (one_by_one, env) = map_volume_donor(&split_names, split.clone(), false);
        assert_eq!(env.singles.len(), split.len());
        let (batched, env) = map_volume_donor(&split_names, split.clone(), true);
        assert_eq!(batched.runs(), one_by_one.runs());
        assert_eq!(batched.inner_size(), data.len() as i64);
        assert_eq!(env.singles, vec![(0, 0)]);
        assert_eq!(env.multi_batches.len(), 1);
        assert_eq!(env.multi_batches[0], (1..split.len() as i32).map(|m| (m, 0)).collect::<Vec<_>>());

        // A RAR set: every volume's headers and its end block, which the map reads anyway.
        let data: Vec<u8> = (0..2_000_000u32).map(|i| (i.wrapping_mul(2654435761) >> 11) as u8).collect();
        let rar = rar5_set("Movie.mkv", &data, 200_000);
        let rar_names: Vec<String> = (1..=rar.len()).map(|i| format!("Movie.part{i:02}.rar")).collect();
        let (one_by_one, env) = map_volume_donor(&rar_names, rar.clone(), false);
        let asked: std::collections::BTreeSet<(i32, i32)> = env.singles.iter().copied().collect();
        let (batched, env) = map_volume_donor(&rar_names, rar.clone(), true);
        assert_eq!(batched.runs(), one_by_one.runs());
        assert_eq!(batched.inner_size(), data.len() as i64);
        assert!(env.singles.iter().all(|&(m, _)| m == 0), "singles {:?}", env.singles);
        // The last volume's edges first, for the uniform derivation (refused here: this set's
        // first volume is shorter than the others, which rar never writes), then the rest.
        assert_eq!(env.multi_batches.len(), 2);
        let batched_parts: Vec<(i32, i32)> = env.multi_batches.concat();
        let mut fetched: std::collections::BTreeSet<(i32, i32)> = batched_parts.iter().copied().collect();
        fetched.extend(env.singles.iter().copied());
        // the batches fetch what the single fetches asked for, nothing more
        assert_eq!(fetched, asked);
        assert_eq!(fetched.len(), batched_parts.len() + env.singles.len());
        // Each volume but the last is mapped from its first article: the file it holds runs
        // on into the next volume, so its end block is never fetched (soak r0001: those were
        // 4.5 MB of a 25 MB map).
        let last = rar.len() as i32 - 1;
        let tails: Vec<(i32, i32)> = asked.iter().copied().filter(|&(_, p)| p > 0).collect();
        assert!(tails.iter().all(|&(m, _)| m == last), "tails {tails:?}");
        assert_eq!(asked.len(), rar.len() + tails.len(), "asked {asked:?}");
    }

    #[test]
    fn a_uniform_rar_donor_is_mapped_from_its_first_and_last_volumes() {
        // Soak r0001: the map of a 29-volume alt read 27 middle volumes' first articles (0.21x
        // of the movie) to lend 1.9 MB. Every volume of rar's -v is as long as the first but the
        // last: zipfast derives the middle ones' headers from the first and last volumes'.
        let data: Vec<u8> = (0..2_000_000u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 11) as u8)
            .collect();
        let rar = rar5_uniform_set("Movie.mkv", &data, 200_000);
        let n = rar.len();
        assert!(n >= 10);
        assert!(rar[..n - 1].iter().all(|v| v.len() == 200_000));
        let names: Vec<String> = (1..=n).map(|i| format!("Movie.part{i:02}.rar")).collect();
        for batching in [false, true] {
            let (map, env) = map_volume_donor(&names, rar.clone(), batching);
            assert_eq!(map.inner_size(), data.len() as i64);
            let mut fetched: std::collections::BTreeSet<(i32, i32)> =
                env.singles.iter().copied().collect();
            fetched.extend(env.multi_batches.concat());
            let last = n as i32 - 1;
            let last_parts = (rar[n - 1].len() as i32 + 9_999) / 10_000;
            let expected: std::collections::BTreeSet<(i32, i32)> =
                [(0, 0), (last, 0), (last, last_parts - 1)]
                    .into_iter()
                    .collect();
            assert_eq!(fetched, expected, "batching {batching}");
            // every byte of the movie maps to where the set holds it
            let mut at = 0i64;
            for run in map.runs() {
                assert_eq!(run.inner_offset, at);
                let volume = &rar[run.member_index as usize];
                let from = run.member_offset as usize;
                assert_eq!(
                    volume[from..from + run.size as usize],
                    data[at as usize..(at + run.size) as usize],
                    "volume {}",
                    run.member_index
                );
                at += run.size;
            }
            assert_eq!(at, data.len() as i64);
        }
    }

    #[test]
    fn a_uniform_split_donor_is_sized_from_its_first_and_last_pieces() {
        let data: Vec<u8> = (0..60_000u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 11) as u8)
            .collect();
        let split: Vec<Vec<u8>> = data.chunks(2_500).map(<[u8]>::to_vec).collect();
        let names: Vec<String> = (1..=split.len())
            .map(|i| format!("Movie.mkv.{i:03}"))
            .collect();
        let (map, env) = map_volume_donor(&names, split.clone(), true);
        assert_eq!(map.inner_size(), data.len() as i64);
        assert_eq!(env.singles, vec![(0, 0), (split.len() as i32 - 1, 0)]);
        assert!(env.multi_batches.is_empty());
        let runs: Vec<(i64, i32, i64)> = map
            .runs()
            .iter()
            .map(|r| (r.inner_offset, r.member_index, r.size))
            .collect();
        let expected: Vec<(i64, i32, i64)> = split
            .iter()
            .enumerate()
            .map(|(i, p)| (i as i64 * 2_500, i as i32, p.len() as i64))
            .collect();
        assert_eq!(runs, expected);
    }

    #[test]
    fn a_wrong_derived_size_makes_the_member_unreadable_not_misread() {
        let volumes: Vec<Vec<u8>> = (0..3u8).map(|v| vec![v; 25_000]).collect();
        let mut env = VolumeDonor::new(volumes, 10_000, false);
        let sizes = env.sizes();
        let mut env_ref: &mut dyn CrossPackDonorEnv = &mut env;
        let cell = std::cell::RefCell::new(env_ref);
        let sources = DonorSetSources::new(&cell, sizes);
        assert!(sources.posted_alike(&[0, 1, 2]));
        assert!(sources.presize_member(1, 24_000, 10_000));
        // sized now: another size is refused, the same accepted
        assert!(!sources.presize_member(1, 25_000, 10_000));
        assert!(sources.presize_member(1, 24_000, 10_000));
        let source = sources.get_source(1).unwrap();
        assert_eq!(source.size(), 24_000);
        let mut buf = [0u8; 100];
        assert!(
            source.read(15_000, &mut buf).is_err(),
            "the fetched article says 25000 bytes"
        );
        assert!(
            source.read(100, &mut buf).is_err(),
            "the member stays unreadable"
        );
        drop(sources);
        env_ref = cell.into_inner();
        let _ = env_ref;
    }

    #[test]
    fn a_7z_refusal_for_another_size_holds_only_for_that_size() {
        let key = (-7101, b"memo-7z|test".to_vec());
        remember_lzma2_refusal(&key, Lzma2Refusal::OtherSize, 1000);
        assert_eq!(remembered_lzma2_refusal(&key, 1000), Some(Lzma2Refusal::OtherSize));
        // another download (or another set of it) of another size probes the 7z again
        assert_eq!(remembered_lzma2_refusal(&key, 2000), None);
        let compressed = (-7102, b"memo-7z|test".to_vec());
        remember_lzma2_refusal(&compressed, Lzma2Refusal::Compressed, 1000);
        assert_eq!(remembered_lzma2_refusal(&compressed, 2000), Some(Lzma2Refusal::Compressed));
        forget_donor_maps(-7101);
        forget_donor_maps(-7102);
        assert_eq!(remembered_lzma2_refusal(&key, 1000), None);
    }

    #[test]
    fn a_split_waits_for_queued_pieces_past_the_ones_done() {
        let queued: Vec<Vec<u8>> = (4..=7).map(|i| format!("movie.mkv.{i:03}").into_bytes()).collect();
        let done: Vec<&[u8]> = vec![b"movie.mkv.001", b"movie.mkv.002", b"movie.mkv.003"];
        assert!(split_set_waits_for(&done, &queued), "soak r0005: .001-.003 done, .004 on queued");
        assert!(split_set_waits_for(&done[..1], &[b"movie.mkv.002".to_vec()]));
        assert!(!split_set_waits_for(&done, &[]));
        assert!(!split_set_waits_for(&done, &[b"other.mkv.004".to_vec()]));
    }

    #[test]
    fn only_an_article_missing_everywhere_counts_as_lost() {
        let mut source = DonorMemberSource::new(vec![10, 10]);
        let failed = |missing| FetchedDonorArticle {
            success: false,
            offset: 0,
            file_size: 0,
            data: Vec::new(),
            missing,
        };
        source.store_fetched_from(0, failed(false), DonorFetchOrigin::Single);
        assert!(source.failed_read());
        assert!(!source.lost_article(), "a timeout is no evidence the article is gone");
        source.store_fetched_from(1, failed(true), DonorFetchOrigin::Single);
        assert!(source.lost_article());
    }

    #[test]
    fn a_donor_rar_volume_of_several_files_is_read_past_its_first_article() {
        // The head-only read stops at the first article; a volume whose last file ends in it
        // (here a small file after the movie's last part) is read on as before, so the map
        // still finds every file.
        let movie: Vec<u8> = (0..600_000u32).map(|i| (i.wrapping_mul(2654435761) >> 11) as u8).collect();
        let subs = vec![7u8; 5_000];
        // (name, part, whole size, CRC32, split before, split after)
        let volume = |index: u64, files: &[(&str, &[u8], usize, u32, bool, bool)], more: bool| {
            let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
            let mut f = Vec::new();
            vint(1 | if index > 0 { 2 } else { 0 }, &mut f);
            if index > 0 {
                vint(index, &mut f);
            }
            out.extend(block(1, 0, &f, &[], false));
            for &(name, part, whole, crc, before, after) in files {
                let mut f = Vec::new();
                vint(0x6, &mut f);
                vint(whole as u64, &mut f);
                vint(0o644, &mut f);
                f.extend_from_slice(&1_700_000_000u32.to_le_bytes());
                f.extend_from_slice(&crc.to_le_bytes());
                vint(0, &mut f);
                vint(1, &mut f);
                vint(name.len() as u64, &mut f);
                f.extend_from_slice(name.as_bytes());
                let flags = if before { 0x8 } else { 0 } | if after { 0x10 } else { 0 };
                out.extend(block(2, flags, &f, part, true));
            }
            let mut e = Vec::new();
            vint(u64::from(more), &mut e);
            out.extend(block(5, 0, &e, &[], false));
            out
        };
        let (a, b) = movie.split_at(300_000);
        let v1 = volume(0, &[("Movie.mkv", a, movie.len(), crc32fast::hash(a), false, true)], true);
        let v2 = volume(
            1,
            &[
                ("Movie.mkv", b, movie.len(), crc32fast::hash(&movie), true, false),
                ("Movie.srt", &subs, subs.len(), crc32fast::hash(&subs), false, false),
            ],
            false,
        );
        let names = vec!["Movie.part1.rar".to_string(), "Movie.part2.rar".to_string()];
        let (map, _env) = map_volume_donor(&names, vec![v1, v2], false);
        assert_eq!(map.inner_size(), movie.len() as i64);
        assert_eq!(map.inner_name_bytes(), b"Movie.mkv");
    }

    #[test]
    fn a_donor_map_that_fails_at_its_first_volume_fetches_no_batch() {
        // Volumes whose headers cannot be read: the map gives up as before, with no batch
        // of the other volumes' articles fetched for nothing.
        let junk: Vec<Vec<u8>> = (0..6).map(|i| vec![i as u8 + 1; 30_000]).collect();
        let names: Vec<String> = (1..=junk.len()).map(|i| format!("Movie.part{i:02}.rar")).collect();
        let (alone, one_by_one) = try_map_volume_donor(&names, junk.clone(), false, None);
        let (batched, env) = try_map_volume_donor(&names, junk, true, None);
        assert!(alone.is_err());
        assert_eq!(format!("{:?}", batched.map(|m| m.runs().to_vec())), format!("{:?}", alone.map(|m| m.runs().to_vec())));
        assert!(env.multi_batches.is_empty(), "batches {:?}", env.multi_batches);
        assert_eq!(env.singles, one_by_one.singles);
    }

    #[test]
    fn a_donor_map_batched_last_article_of_another_file_marks_the_member_bad() {
        // The last article of the last volume claims another size: fetched alone after the
        // first article it marks the member bad when first used; fetched in the batch before
        // the size was known it must too, at the same point, so map and reads come out the
        // same. (Only the last volume's end is in the batch: the others are mapped from their
        // first article.)
        let data: Vec<u8> = (0..2_000_000u32).map(|i| (i.wrapping_mul(2654435761) >> 11) as u8).collect();
        let rar = rar5_set("Movie.mkv", &data, 200_000);
        let last = rar.len() - 1;
        let names: Vec<String> = (1..=rar.len()).map(|i| format!("Movie.part{i:02}.rar")).collect();
        let (alone, _, alone_ends) = try_map_volume_donor_ends(&names, rar.clone(), false, Some(last as i32), true);
        let (batched, env, batched_ends) = try_map_volume_donor_ends(&names, rar, true, Some(last as i32), true);
        assert!(env.multi_batches[0].contains(&(last as i32, 20)), "batch {:?}", env.multi_batches);
        assert_eq!(
            format!("{:?}", batched.map(|m| m.runs().to_vec())),
            format!("{:?}", alone.map(|m| m.runs().to_vec()))
        );
        assert_eq!(batched_ends, alone_ends);
        // (the wrong last article is caught: the check is exercised)
        assert!(!alone_ends[last] && alone_ends[last - 1], "{alone_ends:?}");
    }

    struct BareDonor {
        bytes: Vec<u8>,
        messages: Vec<String>,
    }
    impl CrossPackDonorEnv for BareDonor {
        fn is_stopped(&mut self) -> bool {
            false
        }
        fn has_batch_fetcher(&self) -> bool {
            false
        }
        fn fetch_donor_part(&mut self, member: i32, part: i32) -> Option<FetchedDonorArticle> {
            (member == 0 && part == 0).then(|| FetchedDonorArticle {
                success: true,
                offset: 0,
                file_size: self.bytes.len() as i64,
                data: self.bytes.clone(),
                missing: false,
            })
        }
        fn begin_donor_prefetch(&mut self, _: i32, _: &[i32]) {}
        fn next_donor_prefetch(&mut self) -> Option<FetchedDonorArticle> {
            None
        }
        fn cancel_donor_prefetch(&mut self) {}
        fn begin_materialize_member(&mut self, _: i32) {}
        fn next_materialize_article(&mut self) -> Option<FetchedDonorArticle> {
            None
        }
        fn cancel_materialize_member(&mut self) {}
        fn set_progress(&mut self, _: &[u8], _: i32) {}
        fn set_materializing(&mut self, _: i32) {}
        fn add_recovered(&mut self, _: i64, _: i32) {}
        fn emit_message_bytes(&mut self, _: TargetMessageKind, text: &[u8]) {
            self.messages.push(String::from_utf8_lossy(text).into_owned());
        }
        fn emit_extractor_log(&mut self, _: i32, _: &str) {}
    }

    struct Feed {
        nzb_id: i32,
    }
    impl crate::progressive_unpack::VolumeFeed for Feed {
        fn volume(&mut self, path: &std::path::Path) -> crate::progressive_unpack::VolumeView {
            use std::os::unix::ffi::OsStrExt;
            if let Some(v) = crate::postproc::direct_unpack_virtual(self.nzb_id, path.as_os_str().as_bytes()) {
                return crate::progressive_unpack::VolumeView::Virtual(v);
            }
            if path.is_file() {
                crate::progressive_unpack::VolumeView::Ready { holes: Vec::new() }
            } else {
                crate::progressive_unpack::VolumeView::Missing
            }
        }
    }

    #[test]
    fn obfuscated_dead_volumes_are_borrowed_and_extracted_without_restarting() {
        let root = std::env::temp_dir().join(format!("rg-deadfill-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dl = root.join("dl");
        std::fs::create_dir_all(&dl).unwrap();
        let data: Vec<u8> = (0..1_000_000u64).map(|i| (i.wrapping_mul(2654435761) >> 9) as u8).collect();
        let vols = rar5_set("Movie.2160p.mkv", &data, 100_000);
        // Mixed case, like real release names: every volume must land in one set.
        let name = |i: usize| format!("The.Set.NTb.part{:02}.rar", i + 1);
        let dead = [2usize, 5, 6];
        for (i, v) in vols.iter().enumerate() {
            if !dead.contains(&i) {
                std::fs::write(dl.join(name(i)), v).unwrap();
            }
        }
        // The dead files kept their obfuscated posted names: nothing says which part they are.
        let posted: Vec<String> = (0..dead.len()).map(|k| format!("x{k}obf.rar")).collect();
        let nzb_id = -4_242_001;
        let dest = crate::fsops::path_to_bytes(&dl).to_vec();
        for p in &posted {
            let mut full = dest.clone();
            full.push(b'/');
            full.extend_from_slice(p.as_bytes());
            crate::postproc::direct_unpack_hold(nzb_id, &full);
        }
        let mut names: Vec<Vec<u8>> = (0..vols.len())
            .filter(|i| !dead.contains(i))
            .map(|i| name(i).into_bytes())
            .collect();
        names.extend(posted.iter().map(|p| p.as_bytes().to_vec()));
        let name_refs: Vec<&[u8]> = names.iter().map(|n| n.as_slice()).collect();
        let targets: Vec<CrossPackTargetInput> = posted
            .iter()
            .map(|p| CrossPackTargetInput {
                filename: p.as_bytes().to_vec(),
                decoded_file_size: 0,
                encoded_size: 102_000,
                patch_eligible: true,
                holes: Vec::new(),
                all_articles_failed: false,
            })
            .collect();
        let mut init = Vec::new();
        let mut emit = |_: TargetMessageKind, m: &[u8]| init.push(String::from_utf8_lossy(m).into_owned());
        // While files are still queued the gaps may just not have arrived: nothing is planned.
        assert!(CrossPackRepairSession::new_with_dead(
            &dest,
            &name_refs,
            &targets,
            None,
            true,
            None,
            &mut emit,
            None,
            DeadVolumeContext { pending_data_files: Some(1), nzb_id: Some(nzb_id), materialize: false },
        )
        .is_none_or(|s| s.dead_fills.is_empty()));
        let mut session = CrossPackRepairSession::new_with_dead(
            &dest,
            &name_refs,
            &targets,
            None,
            true,
            None,
            &mut emit,
            None,
            DeadVolumeContext { pending_data_files: Some(0), nzb_id: Some(nzb_id), materialize: false },
        )
        .unwrap_or_else(|| panic!("dead volumes planned: {init:?}"));
        assert_eq!(session.dead_fills.len(), 3, "{init:?}");
        let mut env = BareDonor { bytes: data.clone(), messages: Vec::new() };
        session.process_donor(
            b"",
            b"Movie.Alt",
            b"",
            &[b"Movie.2160p.mkv"],
            &[data.len() as i64],
            &[vec![data.len() as i32]],
            false,
            &mut env,
        );
        assert!(
            env.messages.iter().filter(|m| m.starts_with("Borrowed")).count() == 3,
            "{init:?} {:?}",
            env.messages
        );
        // The archive on disk is untouched: the dead parts are still absent.
        for &i in &dead {
            assert!(!dl.join(name(i)).exists());
        }
        // Every posted dead file was released from hold.
        assert!(!crate::postproc::direct_unpack_has_holds(nzb_id));

        let out = root.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let first = dl.join(name(0));
        let req = crate::progressive_unpack::Request {
            first_volume: &first,
            dest: &out,
            password: "",
            overwrite: crate::progressive_unpack::Overwrite::Always,
            on_wait: None,
            on_boundary: None,
        };
        let mut log = Vec::new();
        let r = crate::progressive_unpack::extract(
            &req,
            Box::new(Feed { nzb_id }),
            &mut |_, m: &str| log.push(m.to_string()),
            &mut || false,
        );
        assert!(r.is_ok(), "{log:?}");
        assert_eq!(std::fs::read(out.join("Movie.2160p.mkv")).unwrap(), data);
        crate::postproc::direct_unpack_forget_holds(nzb_id);
        assert!(std::fs::read_dir(&dl).unwrap().all(|e| !crate::deadvolume::is_scratch(&e.unwrap().path())));
        // Post-processing still learns, once, that the par-check failure was borrowed around.
        assert_eq!(crate::postproc::take_dead_volumes_borrowed(nzb_id), 3);
        assert_eq!(crate::postproc::take_dead_volumes_borrowed(nzb_id), 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The S23E07 case: the set's last volume holds only a sample (and an nfo), not the video,
    /// which ends in the volume before it. That tail volume must not make the set unborrowable.
    #[test]
    fn a_tail_volume_without_the_video_does_not_block_the_borrow() {
        let root = std::env::temp_dir().join(format!("rg-deadtail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dl = root.join("dl");
        std::fs::create_dir_all(&dl).unwrap();
        let data: Vec<u8> = (0..1_000_000u64).map(|i| (i.wrapping_mul(2654435761) >> 5) as u8).collect();
        let vols = rar5_set("Movie.2160p.mkv", &data, 100_000);
        let name = |i: usize| format!("Set.part{:02}.rar", i + 1);
        // The tail volume: one whole stored sample file, no part of the video.
        let tail = {
            let i = vols.len();
            let sample: Vec<u8> = (0..5_000u32).map(|v| v as u8).collect();
            let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
            let mut f = Vec::new();
            vint(1 | 2, &mut f);
            vint(i as u64, &mut f);
            out.extend(block(1, 0, &f, &[], false));
            let fname = "Movie.2160p.sample.mkv";
            let mut f = Vec::new();
            vint(0x6, &mut f);
            vint(sample.len() as u64, &mut f);
            vint(0o644, &mut f);
            f.extend_from_slice(&1_700_000_000u32.to_le_bytes());
            f.extend_from_slice(&crc32fast::hash(&sample).to_le_bytes());
            vint(0, &mut f);
            vint(1, &mut f);
            vint(fname.len() as u64, &mut f);
            f.extend_from_slice(fname.as_bytes());
            out.extend(block(2, 0, &f, &sample, true));
            let mut e = Vec::new();
            vint(0, &mut e);
            out.extend(block(5, 0, &e, &[], false));
            out
        };
        let dead = [3usize, 4, 5];
        let mut names: Vec<Vec<u8>> = Vec::new();
        for (i, v) in vols.iter().enumerate() {
            if !dead.contains(&i) {
                std::fs::write(dl.join(name(i)), v).unwrap();
            }
            names.push(name(i).into_bytes());
        }
        std::fs::write(dl.join(name(vols.len())), &tail).unwrap();
        names.push(name(vols.len()).into_bytes());
        let dest = crate::fsops::path_to_bytes(&dl).to_vec();
        let name_refs: Vec<&[u8]> = names.iter().map(|n| n.as_slice()).collect();
        let targets: Vec<CrossPackTargetInput> = dead
            .iter()
            .map(|&i| CrossPackTargetInput {
                filename: name(i).into_bytes(),
                decoded_file_size: 0,
                encoded_size: 102_000,
                patch_eligible: true,
                holes: Vec::new(),
                all_articles_failed: true,
            })
            .collect();
        let mut init = Vec::new();
        let mut emit = |_: TargetMessageKind, m: &[u8]| init.push(String::from_utf8_lossy(m).into_owned());
        let session = CrossPackRepairSession::new_with_dead(
            &dest,
            &name_refs,
            &targets,
            None,
            true,
            None,
            &mut emit,
            None,
            DeadVolumeContext { pending_data_files: Some(0), nzb_id: Some(-4_242_077), materialize: false },
        );
        assert!(
            !init.iter().any(|m| m.contains("cannot be borrowed")),
            "{init:?}"
        );
        assert_eq!(session.map_or(0, |s| s.dead_fills.len()), 3, "{init:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The live case: the dead volume is the newest one (later ones still downloading), and the
    /// downloader left a file for it on disk holding nothing.
    #[test]
    fn a_dead_volume_at_the_download_front_is_borrowed_while_later_ones_download() {
        let root = std::env::temp_dir().join(format!("rg-deadfront-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dl = root.join("dl");
        std::fs::create_dir_all(&dl).unwrap();
        let data: Vec<u8> = (0..1_000_000u64).map(|i| (i.wrapping_mul(2654435761) >> 7) as u8).collect();
        let vols = rar5_set("Movie.2160p.mkv", &data, 100_000);
        let name = |i: usize| format!("set.part{:02}.rar", i + 1);
        let dead = 5usize;
        for (i, v) in vols.iter().enumerate().take(dead) {
            std::fs::write(dl.join(name(i)), v).unwrap();
        }
        // Written ahead with nothing in it.
        std::fs::write(dl.join(name(dead)), vec![0u8; vols[dead].len()]).unwrap();
        let nzb_id = -4_242_002;
        let dest = crate::fsops::path_to_bytes(&dl).to_vec();
        let mut dead_full = dest.clone();
        dead_full.push(b'/');
        dead_full.extend_from_slice(name(dead).as_bytes());
        crate::postproc::direct_unpack_hold(nzb_id, &dead_full);
        let names: Vec<Vec<u8>> = (0..=dead).map(|i| name(i).into_bytes()).collect();
        let name_refs: Vec<&[u8]> = names.iter().map(|n| n.as_slice()).collect();
        // As the host sends a file of which no article arrived: size 0, no holes.
        let dead_holes: Vec<NzbgetRsByteRange> = Vec::new();
        // An earlier volume lost a few articles: damaged, not dead.
        let small_hole = vec![NzbgetRsByteRange { offset: 50_000, size: 768 }];
        assert!(nothing_arrived(0, &dead_holes));
        assert!(nothing_arrived(1000, &[NzbgetRsByteRange { offset: 0, size: 1000 }]));
        assert!(!nothing_arrived(vols[3].len() as i64, &small_hole));
        let targets = vec![
            CrossPackTargetInput {
                filename: name(3).into_bytes(),
                decoded_file_size: vols[3].len() as i64,
                encoded_size: 768,
                patch_eligible: true,
                holes: small_hole.clone(),
                all_articles_failed: nothing_arrived(vols[3].len() as i64, &small_hole),
            },
            CrossPackTargetInput {
                filename: name(dead).into_bytes(),
                decoded_file_size: 0,
                encoded_size: vols[dead].len() as i64 * 102 / 100,
                patch_eligible: true,
                holes: dead_holes.clone(),
                all_articles_failed: nothing_arrived(0, &dead_holes),
            },
        ];
        let mut init = Vec::new();
        let mut emit = |_: TargetMessageKind, m: &[u8]| init.push(String::from_utf8_lossy(m).into_owned());
        let mut session = CrossPackRepairSession::new_with_dead(
            &dest,
            &name_refs,
            &targets,
            None,
            true,
            None,
            &mut emit,
            None,
            DeadVolumeContext { pending_data_files: Some(4), nzb_id: Some(nzb_id), materialize: false },
        )
        .unwrap_or_else(|| panic!("dead volume planned: {init:?}"));
        assert_eq!(session.dead_fills.len(), 1, "{init:?}");
        assert!(crate::postproc::dead_volume_borrow_underway(nzb_id), "failover waits for the borrow");
        let mut env = BareDonor { bytes: data.clone(), messages: Vec::new() };
        session.process_donor(
            b"",
            b"Movie.Alt",
            b"",
            &[b"Movie.2160p.mkv"],
            &[data.len() as i64],
            &[vec![data.len() as i32]],
            false,
            &mut env,
        );
        assert_eq!(env.messages.iter().filter(|m| m.starts_with("Borrowed")).count(), 1, "{init:?} {:?}", env.messages);
        assert!(!crate::postproc::direct_unpack_has_holds(nzb_id));
        drop(session);
        assert!(crate::postproc::dead_volume_borrow_underway(nzb_id), "the extraction reads it now");
        // The rest of the set arrives; the extraction reads the dead one rebuilt.
        for (i, v) in vols.iter().enumerate().skip(dead + 1) {
            std::fs::write(dl.join(name(i)), v).unwrap();
        }
        let out = root.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let first = dl.join(name(0));
        let req = crate::progressive_unpack::Request {
            first_volume: &first,
            dest: &out,
            password: "",
            overwrite: crate::progressive_unpack::Overwrite::Always,
            on_wait: None,
            on_boundary: None,
        };
        let mut log = Vec::new();
        let r = crate::progressive_unpack::extract(
            &req,
            Box::new(Feed { nzb_id }),
            &mut |_, m: &str| log.push(m.to_string()),
            &mut || false,
        );
        assert!(r.is_ok(), "{log:?}");
        assert_eq!(std::fs::read(out.join("Movie.2160p.mkv")).unwrap(), data);
        crate::postproc::direct_unpack_forget_holds(nzb_id);
        assert!(!crate::postproc::dead_volume_borrow_underway(nzb_id));
        let _ = crate::postproc::take_dead_volumes_borrowed(nzb_id);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A RAR5 dead volume is handed to direct unpack as soon as its borrow is planned, with
    /// everything not borrowed yet as holes. A pass that stops keeps its scratch file, and the
    /// next pass resumes it: only what is still a hole is borrowed.
    #[test]
    fn a_dead_volume_is_handed_over_before_its_borrow_finishes_and_resumed() {
        let root = std::env::temp_dir().join(format!("rg-deadoffer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dl = root.join("dl");
        std::fs::create_dir_all(&dl).unwrap();
        let data: Vec<u8> = (0..1_000_000u64).map(|i| (i.wrapping_mul(2654435761) >> 9) as u8).collect();
        let vols = rar5_set("Movie.2160p.mkv", &data, 100_000);
        let name = |i: usize| format!("set.part{:02}.rar", i + 1);
        let dead = 5usize;
        for (i, v) in vols.iter().enumerate().take(dead) {
            std::fs::write(dl.join(name(i)), v).unwrap();
        }
        std::fs::write(dl.join(name(dead)), vec![0u8; vols[dead].len()]).unwrap();
        let nzb_id = -4_242_009;
        let dest = crate::fsops::path_to_bytes(&dl).to_vec();
        let mut dead_full = dest.clone();
        dead_full.push(b'/');
        dead_full.extend_from_slice(name(dead).as_bytes());
        crate::postproc::direct_unpack_hold(nzb_id, &dead_full);
        let names: Vec<Vec<u8>> = (0..=dead).map(|i| name(i).into_bytes()).collect();
        let name_refs: Vec<&[u8]> = names.iter().map(|n| n.as_slice()).collect();
        let targets = vec![CrossPackTargetInput {
            filename: name(dead).into_bytes(),
            decoded_file_size: 0,
            encoded_size: vols[dead].len() as i64 * 102 / 100,
            patch_eligible: true,
            holes: Vec::new(),
            all_articles_failed: true,
        }];
        let ctx = DeadVolumeContext { pending_data_files: Some(4), nzb_id: Some(nzb_id), materialize: false };
        let mut init = Vec::new();
        let mut emit = |_: TargetMessageKind, m: &[u8]| init.push(String::from_utf8_lossy(m).into_owned());
        let session = CrossPackRepairSession::new_with_dead(
            &dest, &name_refs, &targets, None, true, None, &mut emit, None, ctx,
        )
        .unwrap_or_else(|| panic!("dead volume planned: {init:?}"));
        // Handed over at once, all of its part a hole, and still held.
        let offered = crate::postproc::direct_unpack_offered(nzb_id, &dead_full)
            .unwrap_or_else(|| panic!("not handed over: {init:?}"));
        assert_eq!(offered.holes, vec![(offered.head.len() as u64, offered.data_len)]);
        assert!(init.iter().any(|m| m.starts_with("Handing dead volume")), "{init:?}");
        assert!(crate::postproc::direct_unpack_has_holds(nzb_id));
        let scratch = offered.data.clone();
        // The pass stops: its scratch file stays, direct unpack reads it.
        drop(session);
        assert!(scratch.is_file());
        // The queue still sees the borrow: replacing the download would throw the extraction away.
        assert!(crate::postproc::dead_volume_borrow_underway(nzb_id));
        // Say the stopped pass had borrowed the first half: put it in and hand it over so.
        let at = offered.head.len() as u64;
        let half = offered.data_len / 2;
        let inner_start = data.len() as u64 - (vols.len() as u64 - dead as u64) * 100_000;
        let part = &data[inner_start as usize..(inner_start + offered.data_len) as usize];
        {
            use std::os::unix::fs::FileExt;
            let f = std::fs::OpenOptions::new().write(true).open(&scratch).unwrap();
            f.write_all_at(&part[..half as usize], 0).unwrap();
        }
        let mut half_done = offered.clone();
        half_done.holes = vec![(at + half, offered.data_len - half)];
        crate::postproc::direct_unpack_offer_virtual(nzb_id, &dead_full, half_done);
        let mut init = Vec::new();
        let mut emit = |_: TargetMessageKind, m: &[u8]| init.push(String::from_utf8_lossy(m).into_owned());
        let mut session = CrossPackRepairSession::new_with_dead(
            &dest, &name_refs, &targets, None, true, None, &mut emit, None, ctx,
        )
        .unwrap_or_else(|| panic!("dead volume planned again: {init:?}"));
        assert!(init.iter().any(|m| m.starts_with("Resuming the borrow of dead volume")), "{init:?}");
        let d = session.dead_fills[0].clone();
        assert_eq!(
            session.target_holes[d.target],
            vec![NzbgetRsByteRange { offset: half as i64, size: (offered.data_len - half) as i64 }]
        );
        assert_eq!(&std::fs::read(&scratch).unwrap()[..half as usize], &part[..half as usize]);
        let mut env = BareDonor { bytes: data.clone(), messages: Vec::new() };
        session.process_donor(
            b"",
            b"Movie.Alt",
            b"",
            &[b"Movie.2160p.mkv"],
            &[data.len() as i64],
            &[vec![data.len() as i32]],
            false,
            &mut env,
        );
        assert_eq!(env.messages.iter().filter(|m| m.starts_with("Borrowed")).count(), 1, "{:?}", env.messages);
        assert!(!crate::postproc::direct_unpack_has_holds(nzb_id));
        assert!(crate::postproc::direct_unpack_offered(nzb_id, &dead_full).is_none());
        drop(session);
        assert_eq!(std::fs::read(&scratch).unwrap(), part);
        for (i, v) in vols.iter().enumerate().skip(dead + 1) {
            std::fs::write(dl.join(name(i)), v).unwrap();
        }
        let out = root.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let first = dl.join(name(0));
        let req = crate::progressive_unpack::Request {
            first_volume: &first,
            dest: &out,
            password: "",
            overwrite: crate::progressive_unpack::Overwrite::Always,
            on_wait: None,
            on_boundary: None,
        };
        let mut log = Vec::new();
        let r = crate::progressive_unpack::extract(
            &req,
            Box::new(Feed { nzb_id }),
            &mut |_, m: &str| log.push(m.to_string()),
            &mut || false,
        );
        assert!(r.is_ok(), "{log:?}");
        assert_eq!(std::fs::read(out.join("Movie.2160p.mkv")).unwrap(), data);
        crate::postproc::direct_unpack_forget_holds(nzb_id);
        assert!(!scratch.exists());
        let _ = crate::postproc::take_dead_volumes_borrowed(nzb_id);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Direct unpack ends without extracting a dead volume it had borrowed: its borrowed
    /// bytes stay (they were deleted before, and post-processing fetched the whole volume
    /// again). Post-processing's stream repair resumes the borrow with nothing left to fetch
    /// and writes the volume as a real file, which the ordinary unpack reads.
    #[test]
    fn a_borrowed_dead_volume_is_never_fetched_twice_when_direct_unpack_fails() {
        let root = std::env::temp_dir().join(format!("rg-deadkeep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dl = root.join("dl");
        std::fs::create_dir_all(&dl).unwrap();
        let data: Vec<u8> = (0..1_000_000u64).map(|i| (i.wrapping_mul(2654435761) >> 9) as u8).collect();
        let vols = rar5_set("Movie.2160p.mkv", &data, 100_000);
        let name = |i: usize| format!("set.part{:02}.rar", i + 1);
        let dead = 5usize;
        for (i, v) in vols.iter().enumerate().take(dead) {
            std::fs::write(dl.join(name(i)), v).unwrap();
        }
        std::fs::write(dl.join(name(dead)), vec![0u8; vols[dead].len()]).unwrap();
        let nzb_id = -4_242_031;
        let dest = crate::fsops::path_to_bytes(&dl).to_vec();
        let mut dead_full = dest.clone();
        dead_full.push(b'/');
        dead_full.extend_from_slice(name(dead).as_bytes());
        crate::postproc::direct_unpack_hold(nzb_id, &dead_full);
        let names: Vec<Vec<u8>> = (0..=dead).map(|i| name(i).into_bytes()).collect();
        let name_refs: Vec<&[u8]> = names.iter().map(|n| n.as_slice()).collect();
        let targets = vec![CrossPackTargetInput {
            filename: name(dead).into_bytes(),
            decoded_file_size: 0,
            encoded_size: vols[dead].len() as i64 * 102 / 100,
            patch_eligible: true,
            holes: Vec::new(),
            all_articles_failed: true,
        }];
        // The live repair borrows the whole dead volume for direct unpack.
        let live = DeadVolumeContext { pending_data_files: Some(4), nzb_id: Some(nzb_id), materialize: false };
        let mut init = Vec::new();
        let mut emit = |_: TargetMessageKind, m: &[u8]| init.push(String::from_utf8_lossy(m).into_owned());
        let mut session = CrossPackRepairSession::new_with_dead(
            &dest, &name_refs, &targets, None, true, None, &mut emit, None, live,
        )
        .unwrap_or_else(|| panic!("dead volume planned: {init:?}"));
        let mut env = BareDonor { bytes: data.clone(), messages: Vec::new() };
        session.process_donor(
            b"",
            b"Movie.Alt",
            b"",
            &[b"Movie.2160p.mkv"],
            &[data.len() as i64],
            &[vec![data.len() as i32]],
            false,
            &mut env,
        );
        assert_eq!(env.messages.iter().filter(|m| m.starts_with("Borrowed")).count(), 1, "{:?}", env.messages);
        drop(session);
        let scratch = crate::postproc::direct_unpack_virtual(nzb_id, &dead_full).unwrap().data;
        // Direct unpack ends without success: the borrowed bytes stay for post-processing.
        crate::postproc::direct_unpack_forget_holds_keep_borrows(nzb_id);
        assert!(scratch.is_file(), "the borrowed dead volume was deleted");
        assert!(crate::postproc::direct_unpack_borrowed(nzb_id, &dead_full).is_some());
        // Post-processing's stream repair: nothing left to fetch, and the volume is written.
        let post = DeadVolumeContext { pending_data_files: Some(0), nzb_id: Some(nzb_id), materialize: true };
        let mut init = Vec::new();
        let mut emit = |_: TargetMessageKind, m: &[u8]| init.push(String::from_utf8_lossy(m).into_owned());
        let session = CrossPackRepairSession::new_with_dead(
            &dest, &name_refs, &targets, None, true, None, &mut emit, None, post,
        )
        .unwrap_or_else(|| panic!("dead volume planned again: {init:?}"));
        assert!(session.target_holes.iter().all(|h| h.is_empty()), "fetched again: {init:?}");
        assert!(init.iter().any(|m| m.starts_with("Wrote dead volume")), "{init:?}");
        drop(session);
        assert!(!scratch.exists());
        assert!(crate::postproc::direct_unpack_borrowed(nzb_id, &dead_full).is_none());
        // The ordinary unpack reads the set from disk.
        for (i, v) in vols.iter().enumerate().skip(dead + 1) {
            std::fs::write(dl.join(name(i)), v).unwrap();
        }
        let out = root.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let first = dl.join(name(0));
        let req = crate::progressive_unpack::Request {
            first_volume: &first,
            dest: &out,
            password: "",
            overwrite: crate::progressive_unpack::Overwrite::Always,
            on_wait: None,
            on_boundary: None,
        };
        let mut log = Vec::new();
        let r = crate::progressive_unpack::extract(
            &req,
            Box::new(crate::progressive_unpack::CompleteSet),
            &mut |_, m: &str| log.push(m.to_string()),
            &mut || false,
        );
        assert!(r.is_ok(), "{log:?}");
        assert_eq!(std::fs::read(out.join("Movie.2160p.mkv")).unwrap(), data);
        crate::postproc::direct_unpack_forget_holds(nzb_id);
        let _ = crate::postproc::take_dead_volumes_borrowed(nzb_id);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The download leaves post-processing: kept borrowed bytes go with it.
    #[test]
    fn kept_dead_volume_borrows_are_deleted_when_the_download_is_done() {
        let root = std::env::temp_dir().join(format!("rg-deadkeep2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let scratch = root.join(crate::fsops::path(&crate::deadvolume::scratch_name(b"x.part02.rar")));
        std::fs::write(&scratch, b"borrowed").unwrap();
        let nzb_id = -4_242_032;
        let full = crate::fsops::path_to_bytes(&root.join("x.part02.rar")).to_vec();
        crate::postproc::direct_unpack_set_virtual(
            nzb_id,
            &full,
            crate::deadvolume::VirtualVolume {
                head: Vec::new(),
                data: scratch.clone(),
                data_len: 8,
                tail: Vec::new(),
                holes: Vec::new(),
            },
        );
        crate::postproc::direct_unpack_forget_holds_keep_borrows(nzb_id);
        assert!(scratch.is_file());
        crate::postproc::direct_unpack_forget_holds(nzb_id);
        assert!(!scratch.exists());
        assert!(crate::postproc::direct_unpack_borrowed(nzb_id, &full).is_none());
        let _ = crate::postproc::take_dead_volumes_borrowed(nzb_id);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A volume lost a few articles while later volumes are still downloading: the packed
    /// sizes on disk do not add up to the inner file yet, so the regular map cannot be built.
    /// The volumes on disk so far still place the holes, and an alt in another packing fills
    /// them in place, without par2.
    #[test]
    fn holes_in_a_volume_are_filled_from_an_alt_while_the_set_still_downloads() {
        let root = std::env::temp_dir().join(format!("rg-livehole-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dl = root.join("dl");
        std::fs::create_dir_all(&dl).unwrap();
        let data: Vec<u8> = (0..1_000_000u64).map(|i| (i.wrapping_mul(2654435761) >> 11) as u8).collect();
        let vols = rar5_set("Movie.2160p.mkv", &data, 100_000);
        let name = |i: usize| format!("The.Set.part{:02}.rar", i + 1);
        let on_disk = 6usize;
        let holed = 3usize;
        let hole = NzbgetRsByteRange { offset: 40_000, size: 2_304 };
        for (i, v) in vols.iter().enumerate().take(on_disk) {
            let mut v = v.clone();
            if i == holed {
                v[hole.offset as usize..(hole.offset + hole.size) as usize].fill(0);
            }
            std::fs::write(dl.join(name(i)), v).unwrap();
        }
        let nzb_id = -4_242_003;
        let dest = crate::fsops::path_to_bytes(&dl).to_vec();
        let names: Vec<Vec<u8>> = (0..vols.len()).map(|i| name(i).into_bytes()).collect();
        let name_refs: Vec<&[u8]> = names.iter().map(|n| n.as_slice()).collect();
        let targets = vec![CrossPackTargetInput {
            filename: name(holed).into_bytes(),
            decoded_file_size: vols[holed].len() as i64,
            encoded_size: 2_304,
            patch_eligible: true,
            holes: vec![hole],
            all_articles_failed: false,
        }];
        let mut init = Vec::new();
        let mut emit = |_: TargetMessageKind, m: &[u8]| init.push(String::from_utf8_lossy(m).into_owned());
        let mut session = CrossPackRepairSession::new_with_dead(
            &dest,
            &name_refs,
            &targets,
            None,
            true,
            None,
            &mut emit,
            None,
            DeadVolumeContext { pending_data_files: Some(4), nzb_id: Some(nzb_id), materialize: false },
        )
        .unwrap_or_else(|| panic!("holes placed: {init:?}"));
        assert!(session.dead_fills.is_empty(), "{init:?}");
        assert!(session.has_inner_holes(), "{init:?}");
        assert!(
            init.iter().any(|m| m.contains("placed from volumes 1 to 6")),
            "{init:?}"
        );
        assert!(!init.iter().any(|m| m.contains("left to par-repair")), "{init:?}");
        let mut env = BareDonor { bytes: data.clone(), messages: Vec::new() };
        session.process_donor(
            b"",
            b"Movie.Alt",
            b"",
            &[b"Movie.2160p.mkv"],
            &[data.len() as i64],
            &[vec![data.len() as i32]],
            false,
            &mut env,
        );
        assert!(!session.has_inner_holes(), "{init:?} {:?}", env.messages);
        assert!(session.target_holes()[0].is_empty(), "{:?}", env.messages);
        assert_eq!(std::fs::read(dl.join(name(holed))).unwrap(), vols[holed]);
        assert!(!crate::postproc::dead_volume_borrow_underway(nzb_id));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The newest volume on disk lost its last articles, end block included, while later
    /// volumes download: its end block must keep saying that another volume follows.
    #[test]
    fn the_newest_volume_on_disk_keeps_its_next_volume_flag() {
        let root = std::env::temp_dir().join(format!("rg-livetail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dl = root.join("dl");
        std::fs::create_dir_all(&dl).unwrap();
        let data: Vec<u8> = (0..1_000_000u64).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        let vols = rar5_set("Movie.2160p.mkv", &data, 100_000);
        let name = |i: usize| format!("The.Set.part{:02}.rar", i + 1);
        let on_disk = 6usize;
        let newest = on_disk - 1;
        let len = vols[newest].len() as i64;
        let hole = NzbgetRsByteRange { offset: len - 3_000, size: 3_000 };
        for (i, v) in vols.iter().enumerate().take(on_disk) {
            let mut v = v.clone();
            if i == newest {
                v[hole.offset as usize..].fill(0);
            }
            std::fs::write(dl.join(name(i)), v).unwrap();
        }
        let dest = crate::fsops::path_to_bytes(&dl).to_vec();
        let names: Vec<Vec<u8>> = (0..vols.len()).map(|i| name(i).into_bytes()).collect();
        let name_refs: Vec<&[u8]> = names.iter().map(|n| n.as_slice()).collect();
        let targets = vec![CrossPackTargetInput {
            filename: name(newest).into_bytes(),
            decoded_file_size: len,
            encoded_size: 3_000,
            patch_eligible: true,
            holes: vec![hole],
            all_articles_failed: false,
        }];
        let mut init = Vec::new();
        let mut emit = |_: TargetMessageKind, m: &[u8]| init.push(String::from_utf8_lossy(m).into_owned());
        let mut session = CrossPackRepairSession::new_with_dead(
            &dest,
            &name_refs,
            &targets,
            None,
            true,
            None,
            &mut emit,
            None,
            DeadVolumeContext { pending_data_files: Some(4), nzb_id: Some(-4_242_004), materialize: false },
        )
        .unwrap_or_else(|| panic!("holes placed: {init:?}"));
        let mut env = BareDonor { bytes: data.clone(), messages: Vec::new() };
        session.process_donor(
            b"",
            b"Movie.Alt",
            b"",
            &[b"Movie.2160p.mkv"],
            &[data.len() as i64],
            &[vec![data.len() as i32]],
            false,
            &mut env,
        );
        let got = std::fs::read(dl.join(name(newest))).unwrap();
        // The payload came back; the end block is either the original one or still missing,
        // never rewritten as the archive's last.
        let mut vol = crate::rarreader::Volume::default();
        let src = DiskContentSource::new(std::fs::File::open(dl.join(name(newest))).unwrap(), len);
        let mut adapter = ContentSourceRarAdapter(&src);
        let mut files = Vec::new();
        crate::rarreader::read_from(&mut vol, &mut adapter, None, &mut files);
        let f = files.first().expect("member header");
        let data_end = (f.data_offset + f.packed_size) as usize;
        assert_eq!(&got[..data_end], &vols[newest][..data_end], "{:?}", env.messages);
        let tail = &got[data_end..];
        assert!(
            tail == &vols[newest][data_end..] || tail.iter().all(|&b| b == 0),
            "end block rewritten: {:?}",
            env.messages
        );
        if tail.iter().all(|&b| b == 0) {
            assert!(!session.target_holes()[0].is_empty(), "a hole left must stay a hole");
        } else {
            // An end block rebuilt from the siblings is noted: par2 may count it as damage.
            assert!(crate::postproc::take_volume_end_rebuilt(-4_242_004));
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod seven_zip_header_coder_tests {
    use super::*;

    /// Streams info of one packed stream and one folder with the single coder `coder`
    /// (flags byte then id bytes).
    fn one_folder(coder: &[u8]) -> SevenZipStreams {
        let mut bytes = vec![
            0x06, 0x00, 0x01, 0x09, 0x0a, 0x00, 0x07, 0x0b, 0x01, 0x00, 0x01,
        ];
        bytes.extend_from_slice(coder);
        bytes.extend_from_slice(&[0x0c, 0x10, 0x00, 0x00]);
        let mut streams = SevenZipStreams::default();
        let mut reader = SevenZipReader::new(&bytes);
        assert!(parse_seven_zip_streams_info(&mut reader, &mut streams));
        streams
    }

    #[test]
    fn only_a_7zaes_coder_counts_as_encrypted_headers() {
        // PPMd: a header compression the map does not read, not encryption
        let ppmd = one_folder(&[0x03, 0x03, 0x04, 0x01]);
        assert_eq!(ppmd.folder_coder, vec![SZ_CODER_OTHER]);
        assert_eq!(ppmd.folder_has_aes, vec![false]);
        // 7zAES whose properties the map cannot use: still encrypted
        let aes = one_folder(&[0x04, 0x06, 0xf1, 0x07, 0x01]);
        assert_eq!(aes.folder_coder, vec![SZ_CODER_OTHER]);
        assert_eq!(aes.folder_has_aes, vec![true]);
    }
}

#[cfg(test)]
mod completion_tests {
    use super::*;

    fn ebml_id(id: u32) -> Vec<u8> {
        let b = id.to_be_bytes();
        let skip = b.iter().position(|&x| x != 0).unwrap_or(3);
        b[skip..].to_vec()
    }

    fn ebml_size(n: u64) -> Vec<u8> {
        for len in 1..=8u32 {
            if n < (1u64 << (7 * len)) - 1 {
                return (n | (1u64 << (7 * len))).to_be_bytes()[8 - len as usize..].to_vec();
            }
        }
        unreachable!()
    }

    fn el(id: u32, data: &[u8]) -> Vec<u8> {
        let mut out = ebml_id(id);
        out.extend(ebml_size(data.len() as u64));
        out.extend_from_slice(data);
        out
    }

    fn uint_el(id: u32, v: u64) -> Vec<u8> {
        let b = v.to_be_bytes();
        let skip = b.iter().position(|&x| x != 0).unwrap_or(7);
        el(id, &b[skip..])
    }

    /// A Matroska file of one video track and two Clusters, each with a
    /// CRC-32 element over its children; returns the file, where its first
    /// Cluster starts, and where the payload of its second block starts.
    fn crc_mkv() -> (Vec<u8>, usize, usize) {
        let ebml = el(
            0x1A45_DFA3,
            &[uint_el(0x4286, 1), uint_el(0x42F7, 1), uint_el(0x42F2, 4), uint_el(0x42F3, 8),
              el(0x4282, b"matroska"), uint_el(0x4287, 4), uint_el(0x4285, 2)]
                .concat(),
        );
        let info = el(0x1549_A966, &[uint_el(0x2A_D7B1, 1_000_000), el(0x4D80, b"t"), el(0x5741, b"t")].concat());
        let tracks = el(
            0x1654_AE6B,
            &el(0xAE, &[uint_el(0xD7, 1), uint_el(0x73C5, 7), uint_el(0x83, 1), el(0x86, b"V_MPEG4/ISO/AVC")].concat()),
        );
        let mut payload_at = 0usize;
        let cluster = |ts: u64, seed: u8, payload_at: &mut usize| {
            let mut kids = uint_el(0xE7, ts);
            for b in 0..3u8 {
                let payload: Vec<u8> = (0..900u32).map(|i| (i as u8).wrapping_mul(31) ^ seed ^ b).collect();
                let mut block = ebml_size(1);
                block.extend((i16::from(b) * 40).to_be_bytes());
                block.push(if b == 0 { 0x80 } else { 0 });
                if b == 1 {
                    // where this block's payload starts in the children
                    *payload_at = kids.len() + 1 + ebml_size((block.len() + payload.len()) as u64).len() + block.len();
                }
                block.extend(&payload);
                kids.extend(el(0xA3, &block));
            }
            let crc = crc32fast::hash(&kids);
            let mut data = el(0xBF, &crc.to_le_bytes());
            let crc_len = data.len();
            data.extend(kids);
            *payload_at += crc_len;
            el(0x1F43_B675, &data)
        };
        let mut segment_data = info.clone();
        segment_data.extend(&tracks);
        let first_cluster_rel = segment_data.len();
        let c1 = cluster(0, 3, &mut payload_at);
        // the payload offset inside c1: Cluster ID (4) + its size + the data offset
        let c1_size_len = {
            let data_len = c1.len() - 4;
            (1..=8).find(|&l| ebml_size((data_len - l) as u64).len() == l).unwrap()
        };
        let payload_in_c1 = 4 + c1_size_len + payload_at;
        segment_data.extend(&c1);
        let mut throwaway = 0;
        segment_data.extend(cluster(2000, 9, &mut throwaway));
        let mut file = ebml;
        file.extend(ebml_id(0x1853_8067));
        file.extend(ebml_size(segment_data.len() as u64));
        let segment_start = file.len();
        file.extend(segment_data);
        (file, segment_start + first_cluster_rel, segment_start + first_cluster_rel + payload_in_c1)
    }

    /// F12: borrowed alt bytes go through vidmatch's structural check with the
    /// target's good bytes around them: a range inside a CRC-32-covered
    /// Cluster passes when it is the right bytes, a bit flipped in it is
    /// rejected, and without the video's head (no Tracks) the answer is
    /// Unknown, so the whole-file proof stays the gate.
    #[test]
    fn borrowed_ranges_pass_the_validator_hook() {
        let (file, first_cluster, payload) = crc_mkv();
        let range = NzbgetRsByteRange { offset: payload as i64 + 100, size: 300 };
        let (start, end) = (range.offset as usize, (range.offset + range.size) as usize);
        let ctx = BorrowContext {
            before: (0, &file[..start]),
            after: &file[end..],
            head: Some(&file[..first_cluster + 16]),
        };
        assert_eq!(validate_borrowed_range(range, &file[start..end], &ctx), RangeVerdict::Ok);
        let mut flipped = file[start..end].to_vec();
        flipped[150] ^= 0x10;
        assert_eq!(validate_borrowed_range(range, &flipped, &ctx), RangeVerdict::Bad);
        let headless = BorrowContext { head: None, ..ctx };
        assert_eq!(validate_borrowed_range(range, &flipped, &headless), RangeVerdict::Unknown);
        // context that does not reach the range is no context
        let detached = BorrowContext { before: (0, &file[..start - 10]), ..ctx };
        assert_ne!(validate_borrowed_range(range, &flipped, &detached), RangeVerdict::Ok);
    }

    #[test]
    fn credit_repaired_moves_failed_to_success_and_floors_at_zero() {
        let pair = |failed, success| SizePair { failed, success };
        let start = NzbSizes {
            total: pair(1000, 5000),
            current: pair(300, 700),
            par: pair(50, 100),
            par_current: pair(10, 20),
        };
        let mut sizes = start;
        sizes.credit_repaired(0, 40);
        assert_eq!(sizes, start);

        sizes.credit_repaired(400, 0);
        assert_eq!(sizes.total, pair(600, 5400));
        assert_eq!(sizes.current, pair(0, 1100));
        assert_eq!(sizes.par, start.par);
        assert_eq!(sizes.par_current, start.par_current);

        let mut sizes = start;
        sizes.credit_repaired(100, 40);
        assert_eq!(sizes.par, pair(10, 140));
        assert_eq!(sizes.par_current, pair(0, 60));
    }

    #[test]
    fn completion_par_action_transitions() {
        use NzbParStatus as P;
        let act = resolve_completion_par_action;
        assert_eq!(act(0, false, true, P::Success, false), CompletionParAction::default());
        // Already par-checked and something was repaired: check again, fully.
        assert_eq!(
            act(10, false, true, P::Success, true),
            CompletionParAction {
                reset_par_rename: true,
                new_par_status: Some(P::Manual),
                force_par_full: true,
                clear_request_par_check: true,
                check_main_pars: false,
            }
        );
        assert_eq!(act(10, false, false, P::Failure, false).new_par_status, Some(P::None));
        // Already par-checked, only holes left: nothing changes.
        assert_eq!(
            act(0, true, true, P::Success, false),
            CompletionParAction::default()
        );
        // Not par-checked yet: look for main pars, force a full check if repaired.
        assert_eq!(
            act(0, true, true, P::None, false),
            CompletionParAction { check_main_pars: true, ..CompletionParAction::default() }
        );
        assert_eq!(
            act(10, true, true, P::Skipped, false),
            CompletionParAction {
                reset_par_rename: true,
                force_par_full: true,
                check_main_pars: true,
                ..CompletionParAction::default()
            }
        );
    }
}

#[cfg(test)]
mod rar_cipher_gap_tests {
    use super::*;

    /// A RAR5 encrypted entry of `movie.mkv` (`size`) in volume `v`: `packed` cipher bytes at
    /// offset 100.
    fn entry(v: i32, size: i64, packed: i64) -> RarFileEntryInput<'static> {
        RarFileEntryInput {
            volume_index: v,
            filename: b"movie.mkv",
            size,
            packed_size: packed,
            data_offset: 100,
            stored: true,
            encrypted_data: true,
            has_salt: false,
            salt: [0; 8],
            has_crypt: true,
            crypt_version: 0,
            crypt_kdf_count: 15,
            crypt_salt: [7; 16],
            crypt_iv: [9; 16],
        }
    }

    /// Maps a five-volume set whose `shares` are the cipher bytes per volume (None: the
    /// volume's headers are unreadable), each volume's entries from `entries_of`.
    fn map(
        shares: [Option<i64>; 5],
        entries_of: impl Fn(i32, i64) -> Vec<RarFileEntryInput<'static>>,
    ) -> Result<RarMapOutput, &'static str> {
        let unknown = shares.iter().position(Option::is_none).map_or(-1, |u| u as i32);
        let readable: Vec<u8> = shares.iter().map(|s| u8::from(s.is_some())).collect();
        let entries: Vec<RarFileEntryInput<'static>> = shares
            .iter()
            .enumerate()
            .filter_map(|(v, s)| s.map(|p| entries_of(v as i32, p)))
            .flatten()
            .collect();
        content_mapper_build_rar_map(
            unknown,
            true,
            &readable,
            &[5; 5],
            &[0, 1, 2, 3, 4],
            &[1; 5],
            &[2_000_000; 5],
            &entries,
            |_, _| true,
        )
    }

    const SIZE: i64 = 4_000_000 + 5; // padded to 4_000_016
    const MID: i64 = 1_000_000;

    #[test]
    fn an_unreadable_middle_volume_keeps_the_others_in_place() {
        let out = map([Some(MID), Some(MID), None, Some(MID), Some(16)], |v, p| vec![entry(v, SIZE, p)])
            .expect("maps around the unreadable volume");
        assert!(out.encrypted);
        let offsets: Vec<(i32, i64)> = out.runs.iter().map(|r| (r.member_index, r.inner_offset)).collect();
        assert_eq!(offsets, vec![(0, 0), (1, MID), (3, 3 * MID), (4, 4 * MID)]);
        assert_eq!(out.cipher_sizes, vec![MID, MID, MID, 16]);
        // the last run's plaintext stops at the file's end
        assert_eq!(out.runs[3].size, SIZE - 4 * MID);
    }

    #[test]
    fn an_unreadable_first_or_last_volume_is_placed_too() {
        let first = map([None, Some(MID), Some(MID), Some(MID), Some(16)], |v, p| vec![entry(v, SIZE, p)])
            .expect("unreadable first volume");
        assert_eq!(first.runs[0].inner_offset, MID);
        let last = map([Some(MID), Some(MID), Some(MID), Some(MID), None], |v, p| vec![entry(v, SIZE, p)])
            .expect("unreadable last volume");
        assert_eq!(last.runs.len(), 4);
        assert_eq!(last.runs[3].inner_offset, 3 * MID);
    }

    #[test]
    fn a_rest_that_is_no_middle_share_is_refused() {
        // a middle volume's share would be 1_000_016 here, unlike its neighbours'
        let err = map([Some(MID), Some(MID), None, Some(MID), Some(0)], |v, p| {
            if p == 0 { Vec::new() } else { vec![entry(v, SIZE, p)] }
        });
        assert!(err.is_err());
    }

    #[test]
    fn a_readable_volume_without_the_file_before_the_gap_is_refused() {
        // volume 1 lists only another file (the article with the movie's header lost): its
        // share would be counted in the unreadable volume's, moving the volumes after it
        let err = map([Some(MID), Some(MID), None, Some(MID), Some(16)], |v, p| {
            if v == 1 {
                let mut other = entry(v, 5_000, p);
                other.filename = b"sample.mkv";
                vec![other]
            } else {
                vec![entry(v, SIZE, p)]
            }
        });
        assert!(err.is_err());
    }

    #[test]
    fn the_cipher_stream_counts_the_unreadable_share() {
        let out = map([Some(MID), Some(MID), None, Some(MID), Some(16)], |v, p| vec![entry(v, SIZE, p)]).unwrap();
        let mut m = ContentMap::default();
        for (i, run) in out.runs.iter().enumerate() {
            m.runs_mut().push(*run);
            m.run_cryptos_mut().push(RunCrypto {
                crypto: None,
                cipher_data_offset: out.cipher_data_offsets[i],
                cipher_size: out.cipher_sizes[i],
            });
        }
        assert_eq!(m.cipher_stream_size(), 4 * MID + 16);
    }
}

#[cfg(test)]
mod seven_zip_end_give_up_tests {
    use super::*;

    /// A 7-Zip number.
    fn number(out: &mut Vec<u8>, value: u64) {
        let mut first: u8 = 0;
        let mut mask: u8 = 0x80;
        let mut extra = 0usize;
        while extra < 8 && value >= 1u64 << (7 * (extra + 1)) {
            first |= mask;
            mask >>= 1;
            extra += 1;
        }
        if extra < 8 {
            first |= (value >> (8 * extra)) as u8;
        }
        out.push(first);
        for i in 0..extra {
            out.push((value >> (8 * i)) as u8);
        }
    }

    /// The start header in front of `body`, whose last `end_len` bytes are the end header.
    fn with_start_header(body: &[u8], end_len: usize) -> Vec<u8> {
        let end = &body[body.len() - end_len..];
        let mut out = vec![b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c, 0, 4, 0, 0, 0, 0];
        out.extend_from_slice(&((body.len() - end_len) as u64).to_le_bytes());
        out.extend_from_slice(&(end_len as u64).to_le_bytes());
        out.extend_from_slice(&crc32fast::hash(end).to_le_bytes());
        let start_crc = crc32fast::hash(&out[12..32]);
        out[8..12].copy_from_slice(&start_crc.to_le_bytes());
        out.extend_from_slice(body);
        out
    }

    /// A one-file copy-coder 7-Zip archive of `name` = `data`, its start and end header
    /// checksums set.
    fn seven_zip(name: &str, data: &[u8]) -> Vec<u8> {
        let mut h = vec![0x01, 0x04, 0x06];
        number(&mut h, 0);
        number(&mut h, 1);
        h.push(0x09);
        let mut size = Vec::new();
        // the size as a 7-Zip number of two extra bytes
        assert!(data.len() < 1 << 16);
        size.push(0xc0);
        size.extend_from_slice(&(data.len() as u16).to_le_bytes());
        h.extend_from_slice(&size);
        h.extend_from_slice(&[0x00, 0x07, 0x0b]);
        number(&mut h, 1);
        h.push(0x00);
        number(&mut h, 1);
        h.extend_from_slice(&[0x01, 0x00, 0x0c]);
        h.extend_from_slice(&size);
        h.extend_from_slice(&[0x00, 0x00, 0x05]);
        number(&mut h, 1);
        let mut names = vec![0x00];
        for &c in name.as_bytes() {
            names.extend_from_slice(&[c, 0]);
        }
        names.extend_from_slice(&[0, 0]);
        h.push(0x11);
        number(&mut h, names.len() as u64);
        h.extend_from_slice(&names);
        h.extend_from_slice(&[0x00, 0x00]);

        let mut out = vec![b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c, 0, 4, 0, 0, 0, 0];
        out.extend_from_slice(&(data.len() as u64).to_le_bytes());
        out.extend_from_slice(&(h.len() as u64).to_le_bytes());
        out.extend_from_slice(&crc32fast::hash(&h).to_le_bytes());
        let start_crc = crc32fast::hash(&out[12..32]);
        out[8..12].copy_from_slice(&start_crc.to_le_bytes());
        out.extend_from_slice(data);
        out.extend_from_slice(&h);
        out
    }

    struct Env {
        donor: Vec<u8>,
        fetches: usize,
    }
    impl CrossPackDonorEnv for Env {
        fn is_stopped(&mut self) -> bool {
            false
        }
        fn has_batch_fetcher(&self) -> bool {
            false
        }
        fn fetch_donor_part(&mut self, member_index: i32, part_index: i32) -> Option<FetchedDonorArticle> {
            self.fetches += 1;
            (member_index == 0 && part_index == 0).then(|| FetchedDonorArticle {
                success: true,
                offset: 0,
                file_size: self.donor.len() as i64,
                data: self.donor.clone(),
                missing: false,
            })
        }
        fn begin_donor_prefetch(&mut self, _member_index: i32, _part_indices: &[i32]) {}
        fn next_donor_prefetch(&mut self) -> Option<FetchedDonorArticle> {
            None
        }
        fn cancel_donor_prefetch(&mut self) {}
        fn begin_materialize_member(&mut self, _member_index: i32) {}
        fn next_materialize_article(&mut self) -> Option<FetchedDonorArticle> {
            None
        }
        fn cancel_materialize_member(&mut self) {}
        fn set_progress(&mut self, _label: &[u8], _stage_progress: i32) {}
        fn set_materializing(&mut self, _delta: i32) {}
        fn add_recovered(&mut self, _bytes: i64, _holes: i32) {}
        fn sync_target_holes(&mut self, _target_holes: &[Vec<NzbgetRsByteRange>]) {}
        fn emit_message_bytes(&mut self, _kind: TargetMessageKind, _text: &[u8]) {}
        fn emit_extractor_log(&mut self, _kind: i32, _text: &str) {}
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("rg-7zend-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    const VOL: usize = 8192;

    /// `archive` cut into `.7z.NNN` volumes of [`VOL`] bytes in `dir`, `zeroed` ranges (volume,
    /// offset, size) written as zeros; returns the volume names and bytes.
    fn write_split(dir: &std::path::Path, archive: &[u8], zeroed: &[(usize, usize, usize)]) -> Vec<(String, Vec<u8>)> {
        let vols: Vec<(String, Vec<u8>)> = archive
            .chunks(VOL)
            .enumerate()
            .map(|(i, c)| (format!("x.7z.{:03}", i + 1), c.to_vec()))
            .collect();
        for (i, (name, bytes)) in vols.iter().enumerate() {
            let mut b = bytes.clone();
            for &(v, off, size) in zeroed {
                if v == i {
                    b[off..off + size].fill(0);
                }
            }
            std::fs::write(dir.join(name), &b).unwrap();
        }
        vols
    }

    fn target(name: &str, size: usize, holes: Vec<NzbgetRsByteRange>, eligible: bool) -> CrossPackTargetInput {
        CrossPackTargetInput {
            filename: name.as_bytes().to_vec(),
            decoded_file_size: size as i64,
            encoded_size: 0,
            patch_eligible: eligible,
            holes,
            all_articles_failed: false,
        }
    }

    fn session(dir: &std::path::Path, names: &[String], targets: &[CrossPackTargetInput]) -> CrossPackRepairSession {
        let dest = crate::fsops::path_to_bytes(dir).to_vec();
        let refs: Vec<&[u8]> = names.iter().map(|n| n.as_bytes()).collect();
        let mut emit = |_: TargetMessageKind, _: &[u8]| {};
        let s = CrossPackRepairSession::new(&dest, &refs, targets, None, true, None, &mut emit, None)
            .expect("a set waiting for its end header keeps the session");
        assert!(s.has_lost_seven_zip_end());
        s
    }

    fn lend(s: &mut CrossPackRepairSession, archive: &[u8]) -> Env {
        let mut env = Env { donor: archive.to_vec(), fetches: 0 };
        let names: Vec<&[u8]> = vec![b"Dupe.7z"];
        let sizes = vec![archive.len() as i64];
        let articles = vec![vec![archive.len() as i32]];
        s.process_donor(b"", b"Dupe", b"", &names, &sizes, &articles, false, &mut env);
        env
    }

    fn movie() -> Vec<u8> {
        (0..20_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect()
    }

    #[test]
    fn an_end_header_in_a_volume_the_repair_cannot_write_is_given_up_without_reading_a_copy() {
        let dir = temp_dir("unwritable");
        let archive = seven_zip("movie.mkv", &movie());
        let last = archive.len() / VOL;
        let tail = archive.len() % VOL;
        let vols = write_split(&dir, &archive, &[(last, tail - 64, 64)]);
        let names: Vec<String> = vols.iter().map(|v| v.0.clone()).collect();
        let hole = vec![NzbgetRsByteRange { offset: (tail - 64) as i64, size: 64 }];
        // the last volume is no repair target (patch_eligible false): nothing can be written
        let mut s = session(&dir, &names, &[target(&names[last], tail, hole, false)]);
        let env = lend(&mut s, &archive);
        assert_eq!(env.fetches, 0, "no copy is read for bytes that can never be written");
        assert!(!s.has_lost_seven_zip_end());
        assert!(s.repair_sets.iter().any(|r| r.skip_reason == SEVEN_ZIP_END_NOT_LENT));
        let on_disk = std::fs::read(dir.join(&names[last])).unwrap();
        assert!(on_disk[tail - 64..].iter().all(|&b| b == 0), "nothing written");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `data` followed by an encoded end header (0x17) whose packed header comes in two
    /// streams: a structure the borrow does not read.
    fn seven_zip_two_stream_header(data: &[u8]) -> Vec<u8> {
        let mut h = vec![0x17, 0x06];
        number(&mut h, 0);
        number(&mut h, 2);
        h.push(0x09);
        number(&mut h, 16);
        number(&mut h, 16);
        h.extend_from_slice(&[0x00, 0x07, 0x0b]);
        number(&mut h, 1);
        h.push(0x00);
        number(&mut h, 1);
        h.extend_from_slice(&[0x01, 0x00, 0x0c]);
        number(&mut h, 32);
        h.extend_from_slice(&[0x00, 0x00]);
        let mut out = vec![b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c, 0, 4, 0, 0, 0, 0];
        out.extend_from_slice(&(data.len() as u64).to_le_bytes());
        out.extend_from_slice(&(h.len() as u64).to_le_bytes());
        out.extend_from_slice(&crc32fast::hash(&h).to_le_bytes());
        let start_crc = crc32fast::hash(&out[12..32]);
        out[8..12].copy_from_slice(&start_crc.to_le_bytes());
        out.extend_from_slice(data);
        out.extend_from_slice(&h);
        out
    }

    /// `data`, then the plain header of [`seven_zip`] packed with the copy coder, then an
    /// encoded end header (0x17) pointing to it with its CRC32. Returns the archive and where
    /// the packed header lies.
    fn seven_zip_encoded_header(data: &[u8]) -> (Vec<u8>, usize, usize) {
        let plain = seven_zip("movie.mkv", data);
        let packed = plain[32 + data.len()..].to_vec();
        let mut e = vec![0x17, 0x06];
        number(&mut e, data.len() as u64);
        number(&mut e, 1);
        e.push(0x09);
        number(&mut e, packed.len() as u64);
        e.extend_from_slice(&[0x00, 0x07, 0x0b]);
        number(&mut e, 1);
        e.push(0x00);
        number(&mut e, 1);
        e.extend_from_slice(&[0x01, 0x00, 0x0c]);
        number(&mut e, packed.len() as u64);
        e.extend_from_slice(&[0x0a, 0x01]);
        e.extend_from_slice(&crc32fast::hash(&packed).to_le_bytes());
        e.extend_from_slice(&[0x00, 0x00]);
        let mut body = data.to_vec();
        body.extend_from_slice(&packed);
        body.extend_from_slice(&e);
        (with_start_header(&body, e.len()), 32 + data.len(), packed.len())
    }

    #[test]
    fn a_packed_header_in_a_volume_the_repair_cannot_write_is_given_up() {
        let dir = temp_dir("packed");
        let (archive, packed_at, packed_len) = seven_zip_encoded_header(&movie());
        let last = archive.len() / VOL;
        let tail = archive.len() % VOL;
        assert_eq!(packed_at / VOL, last, "the packed header lies in the last volume");
        let at = packed_at % VOL;
        let vols = write_split(&dir, &archive, &[(last, at, packed_len)]);
        let names: Vec<String> = vols.iter().map(|v| v.0.clone()).collect();
        let hole = vec![NzbgetRsByteRange { offset: at as i64, size: packed_len as i64 }];
        // the end header arrived; the packed header lies in a volume that is no repair target
        let mut s = session(&dir, &names, &[target(&names[last], tail, hole, false)]);
        let _ = lend(&mut s, &archive);
        assert!(!s.has_lost_seven_zip_end(), "given up, not asked of the next copy again");
        assert!(s.repair_sets.iter().any(|r| r.skip_reason == SEVEN_ZIP_END_NOT_LENT));
        let env = lend(&mut s, &archive);
        assert_eq!(env.fetches, 0, "a second copy is not read");
        let on_disk = std::fs::read(dir.join(&names[last])).unwrap();
        assert!(on_disk[at..at + packed_len].iter().all(|&b| b == 0), "nothing written");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_end_header_of_a_structure_not_read_is_given_up_after_one_copy() {
        let dir = temp_dir("structure");
        let archive = seven_zip_two_stream_header(&movie());
        let last = archive.len() / VOL;
        let tail = archive.len() % VOL;
        let vols = write_split(&dir, &archive, &[(last, tail - 32, 32)]);
        let names: Vec<String> = vols.iter().map(|v| v.0.clone()).collect();
        let hole = vec![NzbgetRsByteRange { offset: (tail - 32) as i64, size: 32 }];
        let mut s = session(&dir, &names, &[target(&names[last], tail, hole, true)]);
        let _ = lend(&mut s, &archive);
        // the copy gave the end header back (its CRC32 matched), but what it points to is not
        // read here: no later copy is asked again
        assert!(!s.has_lost_seven_zip_end());
        assert!(s.repair_sets.iter().any(|r| r.skip_reason == SEVEN_ZIP_END_NOT_LENT));
        assert_eq!(lend(&mut s, &archive).fetches, 0, "a second copy is not read");
        let on_disk = std::fs::read(dir.join(&names[last])).unwrap();
        assert!(on_disk[tail - 32..].iter().all(|&b| b == 0), "nothing written");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_placeholder_for_a_lost_volume_goes_when_its_set_borrows_nothing() {
        let dir = temp_dir("placeholder");
        let archive = seven_zip("movie.mkv", &movie());
        let last = archive.len() / VOL;
        assert!(last >= 2, "a middle volume to lose");
        let tail = archive.len() % VOL;
        let vols = write_split(&dir, &archive, &[(last, tail - 64, 64)]);
        let names: Vec<String> = vols.iter().map(|v| v.0.clone()).collect();
        // the second volume never arrived: no file, every article failed
        std::fs::remove_file(dir.join(&names[1])).unwrap();
        let mut dead = target(&names[1], 0, Vec::new(), true);
        dead.all_articles_failed = true;
        let hole = vec![NzbgetRsByteRange { offset: (tail - 64) as i64, size: 64 }];
        let targets = [dead, target(&names[last], tail, hole, false)];
        let mut s = session(&dir, &names, &targets);
        assert!(dir.join(&names[1]).exists(), "the lost volume is given a file to borrow into");
        let _ = lend(&mut s, &archive);
        assert!(!s.has_lost_seven_zip_end());
        assert!(!dir.join(&names[1]).exists(), "its zeros do not stay behind");
        assert_eq!(s.dropped_placeholders(), &[0], "its target is reported for the job to restore");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod compose_over_gaps_tests {
    use super::*;

    fn run(inner_offset: i64, member_index: i32, member_offset: i64, size: i64) -> NzbgetRsContentRun {
        NzbgetRsContentRun { inner_offset, member_index, member_offset, size }
    }

    #[test]
    fn a_gap_in_the_outer_map_leaves_the_file_s_bytes_there_unmapped() {
        // the archive (1000 bytes) over three volumes; the middle one (300..600) has no run
        let mut outer = ContentMap::default();
        outer.set_inner_size(1000);
        outer.runs_mut().push(run(0, 0, 50, 300));
        outer.runs_mut().push(run(600, 2, 50, 400));
        // the file: the archive's bytes 32..932
        let mut inner = ContentMap::default();
        inner.set_inner_name_bytes(b"movie.mkv");
        inner.set_inner_size(900);
        inner.runs_mut().push(run(0, 0, 32, 900));
        let map = ContentMapper::compose_nested_over_gaps(&outer, &inner).unwrap();
        assert_eq!(map.runs(), &[run(0, 0, 82, 268), run(568, 2, 50, 332)]);
        // with no gap it is the ordinary composition
        let mut whole = outer.clone();
        whole.runs_mut().insert(1, run(300, 1, 50, 300));
        let a = ContentMapper::compose_nested_over_gaps(&whole, &inner).unwrap();
        let b = ContentMapper::compose_nested(std::slice::from_ref(&whole), &inner).unwrap();
        assert_eq!(a.runs(), b.runs());
    }
}
