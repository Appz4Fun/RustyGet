//! Hot-path Rust implementations for duplicate article fallback (`DupeArticleFallback`),
//! PAR2 block-damage estimation (`ParDamage`), early dead-posting probing (`DupeProbe`),
//! NNTP server pool level normalization/hold management (`ServerPool`), and
//! NNTP article fetch/download bounds and response classification (`ArticleFetcher`,
//! `ArticleDownloader`).

use crate::queuesubsys_host::NzbRef;
use crate::queuesubsys_host::FileRef;
use crate::status::{DeleteStatus, DirectRenameStatus, DupeMode, NzbParStatus};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

pub const PART_SIZE_TOLERANCE_DIV: i32 = 16;
pub const TOTAL_SIZE_TOLERANCE_DIV: i32 = 64;
pub const LEAD_DEMOTE_THRESHOLD: i32 = 3;
pub const MIN_STEP_FINGERPRINT_ARTICLES: usize = 8;
pub const PROJECTION_SAMPLE: i32 = 200;
pub const PAR_EDGE_MARGIN: i32 = 50;
pub const MAX_PAR2_BLOCK_SIZE: u64 = 256 * 1024 * 1024;
pub const MAX_PAR2_PACKET_BODY: u64 = 64 * 1024 * 1024;

pub const ARTICLE_STATUS_FINISHED: i32 = 2;

pub const DUPE_PROBE_EXISTS: i32 = 0;
pub const DUPE_PROBE_MISSING: i32 = 1;
pub const DUPE_PROBE_UNKNOWN: i32 = 2;
pub const DUPE_PROBE_MIN_ALIVE_SAMPLES: i32 = 2;

pub const ARTICLE_FETCH_MAX_DECODED_BYTES: i64 = 64 * 1024 * 1024;
pub const ARTICLE_FETCH_MAX_HEADER_BYTES: i64 = 64 * 1024;
pub const ARTICLE_FETCH_MAX_RAW_BYTES: i64 =
    ARTICLE_FETCH_MAX_DECODED_BYTES * 3 + ARTICLE_FETCH_MAX_HEADER_BYTES;

pub const AD_FINISHED: i32 = 3;
pub const AD_FAILED: i32 = 4;
pub const AD_NOT_FOUND: i32 = 7;
pub const AD_CONNECT_ERROR: i32 = 8;
pub const AD_TRANSIENT_ERROR: i32 = 9;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NzbgetRsArticleGeom {
    pub part_number: i32,
    pub status: i32,
    pub segment_offset: i64,
    pub segment_size: i32,
    pub fallback_round: i32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NzbgetRsByteRange {
    pub offset: i64,
    pub size: i64,
}

impl From<NzbgetRsByteRange> for par_rs::damage::ByteRange {
    fn from(r: NzbgetRsByteRange) -> Self {
        Self::new(r.offset, r.size)
    }
}

impl From<par_rs::damage::ByteRange> for NzbgetRsByteRange {
    fn from(r: par_rs::damage::ByteRange) -> Self {
        Self {
            offset: r.offset,
            size: r.size,
        }
    }
}

/// `ranges` as par-rs byte ranges.
pub(crate) fn par_ranges(ranges: &[NzbgetRsByteRange]) -> Vec<par_rs::damage::ByteRange> {
    ranges.iter().map(|&r| r.into()).collect()
}

/// Checks whether damaged data bytes (or projected damage from articles tried so far)
/// exceed available PAR2 recovery bytes.
pub fn par_cannot_cover(
    par_size: i64,
    par_failed_size: i64,
    current_failed_size: i64,
    current_success_size: i64,
    par_current_success_size: i64,
    total_size: i64,
    current_success_articles: i32,
    current_failed_articles: i32,
    with_margin: bool,
) -> bool {
    let par_available = par_size.saturating_sub(par_failed_size);
    let data_failed = current_failed_size.saturating_sub(par_failed_size);
    if data_failed <= 0 {
        return false;
    }
    if data_failed > par_available {
        return true;
    }
    let tried = current_success_articles.saturating_add(current_failed_articles);
    let data_total = total_size.saturating_sub(par_size);
    let data_tried = current_success_size
        .saturating_sub(par_current_success_size)
        .saturating_add(data_failed);
    if tried < PROJECTION_SAMPLE || data_tried <= 0 || data_total <= 0 {
        return false;
    }
    let projected_failed = (data_failed as f64) * (data_total as f64) / (data_tried as f64);
    let margin = if with_margin {
        (data_total as f64) * (PAR_EDGE_MARGIN as f64) / 1000.0
    } else {
        0.0
    };
    projected_failed + margin > (par_available as f64)
}

/// True when `filename` ends with `.` followed by 1..=4 ASCII alphanumeric characters,
/// and has at least one byte before the last `.`.
pub fn has_extension(filename: &[u8]) -> bool {
    let Some(dot_pos) = filename.iter().rposition(|&b| b == b'.') else {
        return false;
    };
    if dot_pos == 0 {
        return false;
    }
    let ext = &filename[dot_pos + 1..];
    if ext.is_empty() || ext.len() > 4 {
        return false;
    }
    ext.iter().all(|b| b.is_ascii_alphanumeric())
}

/// True when `|size1 - size2| <= max(size1, size2) / div`.
pub fn sizes_match(size1: i64, size2: i64, div: i32) -> bool {
    if div <= 0 {
        return false;
    }
    let diff = if size1 > size2 {
        (size1 as i128) - (size2 as i128)
    } else {
        (size2 as i128) - (size1 as i128)
    };
    let max_val = size1.max(size2) as i128;
    diff <= max_val / (div as i128)
}

fn parse_c_int_prefix(bytes: &[u8]) -> Option<(i32, usize)> {
    let mut idx = 0;
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    if idx >= bytes.len() {
        return None;
    }
    let mut sign: i64 = 1;
    if bytes[idx] == b'+' {
        idx += 1;
    } else if bytes[idx] == b'-' {
        sign = -1;
        idx += 1;
    }
    let start_digits = idx;
    let mut acc: i64 = 0;
    while idx < bytes.len() && bytes[idx].is_ascii_digit() {
        acc = acc
            .saturating_mul(10)
            .saturating_add((bytes[idx] - b'0') as i64);
        idx += 1;
    }
    if idx == start_digits {
        return None;
    }
    let signed = acc.saturating_mul(sign);
    let val = signed.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
    Some((val, idx))
}

/// Extracts the last `(part/count)` declared part count in a yEnc subject, matching
/// `sscanf(p, "(%d/%d%c", &part, &count, &close) == 3 && close == ')' && part >= 0 && count > 0`.
pub fn declared_parts(subject: &[u8]) -> i32 {
    let mut declared = 0;
    for (i, &b) in subject.iter().enumerate() {
        if b != b'(' {
            continue;
        }
        let rest = &subject[i + 1..];
        let Some((part, used1)) = parse_c_int_prefix(rest) else {
            continue;
        };
        let after_part = &rest[used1..];
        if after_part.first() != Some(&b'/') {
            continue;
        }
        let after_slash = &after_part[1..];
        let Some((count, used2)) = parse_c_int_prefix(after_slash) else {
            continue;
        };
        let after_count = &after_slash[used2..];
        if after_count.first() == Some(&b')') && part >= 0 && count > 0 {
            declared = count;
        }
    }
    declared
}

/// Computes FNV-1a over the article count and consecutive article size steps.
/// Returns 0 if fewer than `MIN_STEP_FINGERPRINT_ARTICLES` articles or no non-last step varies.
pub fn article_size_steps_hash(sizes: &[i32]) -> u64 {
    if sizes.len() < MIN_STEP_FINGERPRINT_ARTICLES {
        return 0;
    }
    let mut hash: u64 = 14695981039346656037;
    let mut mix = |value: i64| {
        for i in 0..8 {
            hash ^= ((value >> (i * 8)) & 0xff) as u64;
            hash = hash.wrapping_mul(1099511628211);
        }
    };
    mix(sizes.len() as i64);
    let mut varying = false;
    for i in 1..sizes.len() {
        let step = sizes[i].wrapping_sub(sizes[i - 1]);
        mix(step as i64);
        if step != 0 && i < sizes.len() - 1 {
            varying = true;
        }
    }
    if varying && hash != 0 {
        hash
    } else {
        0
    }
}

/// Checks whether two files have identical non-constant consecutive article size steps.
pub fn article_size_steps_match(target_sizes: &[i32], donor_sizes: &[i32]) -> bool {
    if target_sizes.len() < MIN_STEP_FINGERPRINT_ARTICLES || target_sizes.len() != donor_sizes.len()
    {
        return false;
    }
    let mut varying = false;
    for i in 1..target_sizes.len() {
        let target_step = target_sizes[i].wrapping_sub(target_sizes[i - 1]);
        let donor_step = donor_sizes[i].wrapping_sub(donor_sizes[i - 1]);
        if target_step != donor_step {
            return false;
        }
        if target_step != 0 && i < target_sizes.len() - 1 {
            varying = true;
        }
    }
    varying
}

/// Structural match between target and donor files, supporting both exact segment lists
/// and missing-segment gap tolerance (up to `max(1, donor_len / 16)` extra parts and `<= 1` trailing).
pub fn structure_matches(
    target_subject: &[u8],
    target_total_articles: i32,
    target_size: i64,
    target_parts: &[i32],
    target_sizes: &[i32],
    donor_subject: &[u8],
    donor_total_articles: i32,
    donor_size: i64,
    donor_parts: &[i32],
    donor_sizes: &[i32],
) -> bool {
    if target_parts.is_empty()
        || target_parts.len() != target_sizes.len()
        || donor_parts.len() != donor_sizes.len()
    {
        return false;
    }

    let target_declared = declared_parts(target_subject);
    let donor_declared = declared_parts(donor_subject);
    if target_declared > 0 && donor_declared > 0 && target_declared != donor_declared {
        return false;
    }
    if target_declared > 0 && donor_parts.iter().any(|&p| p > target_declared) {
        return false;
    }

    if target_parts.len() < donor_parts.len() {
        let extra = donor_parts.len() - target_parts.len();
        if extra > 1usize.max(donor_parts.len() / 16) {
            return false;
        }
        let mut donor_map = BTreeMap::new();
        for (&part, &size) in donor_parts.iter().zip(donor_sizes.iter()) {
            donor_map.insert(part, size);
        }
        let mut last_target_part = 0i32;
        let mut target_part_set = BTreeSet::new();
        for (&part, &size) in target_parts.iter().zip(target_sizes.iter()) {
            let Some(&d_size) = donor_map.get(&part) else {
                return false;
            };
            if !sizes_match(size as i64, d_size as i64, PART_SIZE_TOLERANCE_DIV) {
                return false;
            }
            target_part_set.insert(part);
            last_target_part = last_target_part.max(part);
        }
        let mut trailing = 0i32;
        let mut trailing_size = 0i64;
        for (&part, &size) in donor_parts.iter().zip(donor_sizes.iter()) {
            if !target_part_set.contains(&part) && part > last_target_part {
                trailing += 1;
                trailing_size = trailing_size.saturating_add(size as i64);
            }
        }
        return trailing <= 1
            && sizes_match(
                target_size.saturating_add(trailing_size),
                donor_size,
                TOTAL_SIZE_TOLERANCE_DIV,
            );
    }

    if target_parts.len() != donor_parts.len()
        || target_total_articles != donor_total_articles
        || !sizes_match(target_size, donor_size, TOTAL_SIZE_TOLERANCE_DIV)
    {
        return false;
    }

    for i in 0..target_parts.len() {
        if target_parts[i] != donor_parts[i]
            || !sizes_match(
                target_sizes[i] as i64,
                donor_sizes[i] as i64,
                PART_SIZE_TOLERANCE_DIV,
            )
        {
            return false;
        }
    }

    true
}

/// Computes the expected decoded byte offset of article at `index` from its left neighbour,
/// or `None` when the neighbour does not pin it down.
pub fn expected_segment_offset(
    index: usize,
    part_number: i32,
    prev_part_number: i32,
    prev_status: i32,
    prev_offset: i64,
    prev_size: i32,
) -> Option<i64> {
    if part_number == 1 {
        return Some(0);
    }
    (index > 0
        && prev_part_number == part_number.wrapping_sub(1)
        && prev_status == ARTICLE_STATUS_FINISHED
        && prev_size > 0)
        .then(|| prev_offset.saturating_add(i64::from(prev_size)))
        .filter(|&offset| offset >= 0)
}

/// Computes the expected decoded byte end of article at `index` from its right neighbour or
/// file size, or `None` when neither pins it down.
pub fn expected_segment_end(
    index: usize,
    count: usize,
    part_number: i32,
    decoded_file_size: i64,
    next_part_number: i32,
    next_status: i32,
    next_offset: i64,
    next_size: i32,
) -> Option<i64> {
    if index >= count {
        return None;
    }
    if index + 1 == count {
        return (decoded_file_size > 0).then_some(decoded_file_size);
    }
    (next_part_number == part_number.wrapping_add(1)
        && next_status == ARTICLE_STATUS_FINISHED
        && next_size > 0)
        .then_some(next_offset)
        .filter(|&end| end >= 0)
}

/// Checks whether a finished segment `[segment_offset, segment_offset + segment_size)` aligns
/// with its expected start and end bounds.
pub fn segment_aligned(
    segment_offset: i64,
    segment_size: i32,
    expected_offset: Option<i64>,
    expected_end: Option<i64>,
) -> bool {
    segment_size <= 0
        || (expected_offset.is_none_or(|e| segment_offset == e)
            && expected_end
                .is_none_or(|e| segment_offset.saturating_add(i64::from(segment_size)) == e))
}

/// Inspects a completed file's article list and returns the index of the first article
/// that breaks contiguous yEnc byte tiling `[0..decoded_size)`, or `None` if tiled/incomplete.
pub fn first_untiled_article(articles: &[NzbgetRsArticleGeom], decoded_size: i64) -> Option<usize> {
    if decoded_size <= 0 {
        return None;
    }
    let mut expected: i64 = 0;
    for (index, article) in articles.iter().enumerate() {
        if article.status != ARTICLE_STATUS_FINISHED || article.segment_size <= 0 {
            return None;
        }
        if article.segment_offset != expected {
            if index > 0 {
                let prev = &articles[index - 1];
                let prev_borrowed = prev.fallback_round > 0;
                let this_borrowed = article.fallback_round > 0;
                if prev_borrowed != this_borrowed {
                    return Some(if prev_borrowed { index - 1 } else { index });
                }
                let end = article
                    .segment_offset
                    .saturating_add(article.segment_size as i64);
                let placed_right = if index + 1 < articles.len() {
                    let next = &articles[index + 1];
                    next.status == ARTICLE_STATUS_FINISHED
                        && next.segment_size > 0
                        && next.segment_offset == end
                } else {
                    end == decoded_size
                };
                if article.segment_offset > expected && placed_right {
                    return Some(index - 1);
                }
            }
            return Some(index);
        }
        expected = article
            .segment_offset
            .saturating_add(article.segment_size as i64);
    }
    if expected != decoded_size {
        return articles.len().checked_sub(1);
    }
    None
}

/// Merges a newly decoded article's declared file size into the file's `decoded_file_size`.
/// Returns `(conflict, new_decoded_file_size)`.
pub fn merge_decoded_file_size(decoded_file_size: i64, article_file_size: i64) -> (bool, i64) {
    if article_file_size <= 0 || decoded_file_size < 0 || decoded_file_size == article_file_size {
        return (false, decoded_file_size);
    }
    if decoded_file_size == 0 {
        return (false, article_file_size);
    }
    (true, -1)
}

/// A file's lead-donor bookkeeping: the donor that leads round-1 fallback, its current
/// failure streak, and how often the lead has rotated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LeadState {
    pub donor_id: i32,
    pub failures: i32,
    pub switches: i32,
}

impl LeadState {
    /// A round-1 attempt counts toward the lead only when it was pinned to the current lead.
    fn pinned_to_lead(&self, fallback_round: i32, lead_snapshot: i32) -> bool {
        fallback_round == 1 && lead_snapshot != 0 && lead_snapshot == self.donor_id
    }

    /// Records a round-1 fallback failure. Returns `true` if the lead rotated to `next_lead`.
    pub fn register_failure(
        &mut self,
        fallback_round: i32,
        lead_snapshot: i32,
        donor_count: i32,
        next_lead: i32,
    ) -> bool {
        if !self.pinned_to_lead(fallback_round, lead_snapshot) {
            return false;
        }
        self.failures = self.failures.saturating_add(1);
        if self.failures >= LEAD_DEMOTE_THRESHOLD && next_lead != 0 && self.switches < donor_count
        {
            self.donor_id = next_lead;
            self.failures = 0;
            self.switches = self.switches.saturating_add(1);
            return true;
        }
        false
    }

    /// Records a round-1 fallback success: clears the failure streak, and the switch count
    /// too when both neighbours pinned the article's bounds.
    pub fn register_success(
        &mut self,
        fallback_round: i32,
        lead_snapshot: i32,
        expected_offset: Option<i64>,
        expected_end: Option<i64>,
    ) {
        if !self.pinned_to_lead(fallback_round, lead_snapshot) {
            return;
        }
        self.failures = 0;
        if expected_offset.is_some() && expected_end.is_some() {
            self.switches = 0;
        }
    }
}

fn hex_lower(bytes: &[u8]) -> [u8; 32] {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 32];
    for (i, &b) in bytes.iter().take(16).enumerate() {
        out[i * 2] = DIGITS[(b >> 4) as usize];
        out[i * 2 + 1] = DIGITS[(b & 0x0f) as usize];
    }
    out
}

#[derive(Debug, Clone, Default)]
pub struct Par2FileSums {
    pub hash16k: [u8; 32],
    pub name: Vec<u8>,
    pub length: u64,
    pub crcs: Vec<u32>,
    pub set_id: [u8; 32],
    pub block_size: u64,
}

/// Reads every PAR2 file in `dir` (par-rs, packet MD5s unchecked) and returns
/// their `file_id -> Par2FileSums` map. A file whose first bytes are not a PAR2
/// packet is skipped unread; a later file's description of a file id replaces
/// an earlier one's.
pub fn load_par2_sums(dir: &Path) -> BTreeMap<[u8; 32], Par2FileSums> {
    load_par2_sums_counted(dir).0
}

/// A DirectWrite file still downloading (`<id>.out.tmp` in the download's folder): as long
/// as the whole file, but only its arrived articles are there. A recovery volume paused
/// after its first article starts with a PAR2 packet and is zeros after it, so scanning it
/// for packets reads the whole length for nothing; its packets are in the finished par2
/// files under their own names.
fn is_direct_write_partial(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    path.file_name()
        .and_then(|leaf| leaf.as_bytes().strip_suffix(b".out.tmp"))
        .is_some_and(|id| !id.is_empty() && id.iter().all(u8::is_ascii_digit))
}

/// A PAR2 file read through par-rs's positional scan, counting the bytes read.
struct CountedPar2File {
    file: File,
    len: u64,
    read: std::cell::Cell<u64>,
}

impl par_rs::packet::PacketSource for CountedPar2File {
    fn source_len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        use std::os::unix::fs::FileExt;
        self.read.set(self.read.get() + buf.len() as u64);
        self.file.read_exact_at(buf, offset)
    }
}

/// [`load_par2_sums`], and the bytes it read: the 8-byte probe of each file plus what the
/// packet scan read of the PAR2 files. DirectWrite files still downloading are skipped
/// unread ([`is_direct_write_partial`]).
pub fn load_par2_sums_counted(dir: &Path) -> (BTreeMap<[u8; 32], Par2FileSums>, u64) {
    use par_rs::packet::{PacketSet, ScanOptions, MAGIC};
    let mut read_bytes = 0u64;
    let mut files: BTreeMap<[u8; 32], Par2FileSums> = BTreeMap::new();
    // a set's block size from whichever of its files has a Main packet
    let mut set_block_sizes: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return (files, read_bytes);
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if is_direct_write_partial(&path) {
            continue;
        }
        let mut head = [0u8; 8];
        let Ok(mut file) = File::open(&path) else {
            continue;
        };
        if file.read_exact(&mut head).is_err() || head != MAGIC {
            continue;
        }
        read_bytes += head.len() as u64;
        let Ok(len) = file.metadata().map(|m| m.len()) else {
            continue;
        };
        let src = CountedPar2File {
            file,
            len,
            read: std::cell::Cell::new(0),
        };
        let mut set = PacketSet::new();
        let loaded = set.load_source(&src, 0, ScanOptions::UNVERIFIED);
        read_bytes += src.read.get();
        if loaded.is_err() {
            continue;
        }
        let set_id = set.set_id.map(|id| hex_lower(&id.0)).unwrap_or([0; 32]);
        if let Some(block_size) = set.slice_size() {
            set_block_sizes.insert(set_id, block_size);
        }
        for (id, desc) in &set.file_descs {
            let sums = files.entry(hex_lower(&id.0)).or_default();
            sums.set_id = set_id;
            sums.hash16k = hex_lower(&desc.hash_16k);
            sums.length = desc.file_length;
            sums.name = desc.name.clone();
        }
        for (id, ifsc) in &set.ifscs {
            let sums = files.entry(hex_lower(&id.0)).or_default();
            sums.set_id = set_id;
            sums.crcs = ifsc.slices.iter().map(|slice| slice.crc32).collect();
        }
    }
    for sums in files.values_mut() {
        sums.block_size = set_block_sizes.get(&sums.set_id).copied().unwrap_or(0);
    }
    (files, read_bytes)
}

/// The IEEE CRC-32 of `bytes` (par-rs's).
pub use par_rs::crc::crc32 as crc32_ieee;

/// Computes the lower-case 32-hex-digit MD5 of the first 16 KiB of `path` (par-rs's lenient
/// form: an unopenable file hashes as empty and a read error ends the data where it happened).
pub fn hash16k_of(path: &Path) -> [u8; 32] {
    hex_lower(&par_rs::hasher::file_md5_16k_lenient(path))
}

/// `DupeArticleFallback::ListPar2Files`: returns `(name, length, block_size)` for all PAR2 entries in `dir`.
pub fn list_par2_files(dir: &Path) -> Vec<(Vec<u8>, u64, u64)> {
    list_par2_files_counted(dir).0
}

/// [`list_par2_files`], and the bytes it read ([`load_par2_sums_counted`]).
pub fn list_par2_files_counted(dir: &Path) -> (Vec<(Vec<u8>, u64, u64)>, u64) {
    let (sums, read) = load_par2_sums_counted(dir);
    let list = sums
        .into_values()
        .map(|s| (s.name, s.length, s.block_size))
        .collect();
    (list, read)
}

/// `DupeArticleFallback::BorrowedPar2Mismatches`: the borrowed articles whose fully arrived PAR2
/// blocks fail their CRC-32 (par-rs's `verify::slice_crc_matches`).
#[allow(clippy::too_many_arguments)]
pub fn borrowed_par2_mismatches(
    path: &Path,
    dest_dir: &Path,
    filename: &[u8],
    statuses: &[i32],
    donor_ids: &[i32],
    fallback_rounds: &[i32],
    segment_offsets: &[i64],
    segment_sizes: &[i32],
) -> Vec<i32> {
    let n = statuses
        .len()
        .min(donor_ids.len())
        .min(fallback_rounds.len())
        .min(segment_offsets.len())
        .min(segment_sizes.len());
    let borrowed = |i: usize| donor_ids[i] > 0 || fallback_rounds[i] > 0;
    if !(0..n).any(|i| statuses[i] == ARTICLE_STATUS_FINISHED && borrowed(i)) {
        return Vec::new();
    }
    let files = load_par2_sums(dest_dir);
    if files.is_empty() {
        return Vec::new();
    }
    let file_size = std::fs::metadata(path)
        .map(|m| m.len() as i64)
        .unwrap_or(-1);
    if file_size <= 0 {
        return Vec::new();
    }
    let hash16k = hash16k_of(path);
    let sums = files.values().find(|s| {
        s.length == (file_size as u64)
            && !s.crcs.is_empty()
            && (s.hash16k.eq_ignore_ascii_case(&hash16k) || s.name == filename)
    });
    let Some(sums) = sums else {
        return Vec::new();
    };
    let block_size = sums.block_size;
    if block_size == 0
        || block_size % 4 != 0
        || block_size > MAX_PAR2_BLOCK_SIZE
        || (sums.crcs.len() as u64) < (file_size as u64).wrapping_add(block_size - 1) / block_size
    {
        return Vec::new();
    }

    let mut arrived: Vec<(i64, i64)> = (0..n)
        .filter(|&i| statuses[i] == ARTICLE_STATUS_FINISHED && segment_sizes[i] > 0)
        // The offset comes from the article's yEnc header, so skip ranges whose end
        // overflows (par-rs `ByteRange::end` adds without a guard).
        .filter_map(|i| {
            let start = segment_offsets[i];
            start.checked_add(segment_sizes[i] as i64).map(|end| (start, end))
        })
        .collect();
    arrived.sort_unstable();
    let arrived_ranges: Vec<par_rs::damage::ByteRange> = arrived
        .into_iter()
        .map(|(start, end)| par_rs::damage::ByteRange::new(start, end - start))
        .collect();

    let mut in_file = File::open(path);
    let mut buffer = vec![0u8; block_size as usize];
    let mut verdicts: BTreeMap<i64, bool> = BTreeMap::new();
    let mut mismatches = Vec::new();
    let bs = block_size as i64;

    for i in 0..n {
        if statuses[i] != ARTICLE_STATUS_FINISHED || !borrowed(i) || segment_sizes[i] <= 0 {
            continue;
        }
        let seg_off = segment_offsets[i];
        let seg_sz = segment_sizes[i] as i64;
        if seg_off < 0 || seg_sz <= 0 {
            continue;
        }
        let first = seg_off / bs;
        let last = (seg_off.saturating_add(seg_sz).saturating_sub(1)) / bs;
        let mut bad = false;
        for block in first..=last {
            if bad {
                break;
            }
            let from = block.saturating_mul(bs);
            let to = from.saturating_add(bs).min(file_size);
            if from >= file_size
                || (block as usize) >= sums.crcs.len()
                || !par_rs::damage::range_covered(&arrived_ranges, from, to)
            {
                continue;
            }
            let ok = *verdicts.entry(block).or_insert_with(|| {
                let mut read_so_far = 0usize;
                if let Ok(ref mut f) = in_file {
                    if f.seek(SeekFrom::Start(from as u64)).is_ok() {
                        let target_read = (to - from) as usize;
                        while read_so_far < target_read {
                            match f.read(&mut buffer[read_so_far..target_read]) {
                                Ok(0) | Err(_) => break,
                                Ok(k) => read_so_far += k,
                            }
                        }
                    }
                }
                // The slice CRC covers the block zero padded to `block_size`; an unread
                // tail counts as zeros, as before.
                let expected = par_rs::packet::SliceChecksum {
                    md5: [0; 16],
                    crc32: sums.crcs[block as usize],
                };
                par_rs::verify::slice_crc_matches(&expected, &buffer[..read_so_far], block_size)
            });
            bad = !ok;
        }
        if bad {
            mismatches.push(i as i32);
        }
    }
    mismatches
}

/// Counts distinct blocks of `block_size` touched by `holes` (`ParDamage::BlocksTouched`):
/// par-rs's `damage::blocks_touched` on the FFI range type.
pub fn blocks_touched(holes: &[NzbgetRsByteRange], block_size: u64) -> i32 {
    par_rs::damage::blocks_touched(&par_ranges(holes), block_size)
}

/// Computes `ParDamage::Verdict` projection and `Certain`/`Projected` flags.
pub fn project_par_damage(
    known: bool,
    damaged_blocks: i32,
    recovery_blocks: i32,
    done_bytes: i64,
    total_bytes: i64,
) -> (i32, bool, bool) {
    let total = total_bytes.max(0);
    let projected_blocks = if done_bytes > 0 {
        let prod = (damaged_blocks as i128) * (total as i128) / (done_bytes as i128);
        prod.clamp(0, i32::MAX as i128) as i32
    } else {
        damaged_blocks
    };
    let certain = known && damaged_blocks > recovery_blocks;
    let projected = known
        && done_bytes.saturating_mul(5) >= total
        && (projected_blocks as i64).saturating_mul(4)
            > (recovery_blocks as i64).saturating_mul(5).saturating_add(8);
    (projected_blocks, certain, projected)
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NzbgetRsServerNormInput {
    pub level: i32,
    pub active: i32,
    pub max_connections: i32,
}

/// Computes normalized levels and sorted server order for `ServerPool::NormalizeLevels`.
/// Writes the sorted original indices into `out_sorted_indices`, each server's normalized
/// level (by original index) into `out_norm_levels`, and returns `max_norm_level`.
pub fn server_pool_normalize_levels(
    servers: &[NzbgetRsServerNormInput],
    out_sorted_indices: &mut [usize],
    out_norm_levels: &mut [i32],
) -> i32 {
    if servers.is_empty() {
        return 0;
    }
    for (i, slot) in out_sorted_indices.iter_mut().enumerate() {
        *slot = i;
    }
    // Stable sort by level preserves insertion order for ties
    out_sorted_indices.sort_by_key(|&i| servers[i].level);

    let min_level = servers[out_sorted_indices[0]].level;
    let mut max_norm_level = 0i32;
    let mut last_level = min_level;
    for &idx in out_sorted_indices.iter() {
        let srv = &servers[idx];
        if (srv.active != 0 && srv.max_connections > 0) || srv.level == min_level {
            if srv.level != last_level {
                max_norm_level += 1;
            }
            out_norm_levels[idx] = max_norm_level;
            last_level = srv.level;
        } else {
            out_norm_levels[idx] = -1;
        }
    }
    max_norm_level
}

/// Checks whether a server is currently blocked (`ServerPool::IsServerBlocked`).
pub fn server_pool_is_blocked(block_time: i64, cur_time: i64, retry_interval: i32) -> bool {
    if block_time == 0 {
        return false;
    }
    block_time <= cur_time && cur_time < block_time.saturating_add(retry_interval as i64)
}

/// Checks whether all open connections on a server pool level should be closed
/// (`ServerPool::CloseUnusedConnections` hold-timeout check).
pub fn server_pool_level_should_close(
    in_use: &[u8],
    connected: &[u8],
    free_times: &[i64],
    cur_time: i64,
    hold_seconds: i32,
) -> bool {
    let mut has_open = false;
    let mut inactive_time: i32 = 0;
    let n = in_use.len().min(connected.len()).min(free_times.len());
    for i in 0..n {
        if in_use[i] != 0 {
            return false;
        }
        if connected[i] != 0 {
            let tdiff = cur_time.wrapping_sub(free_times[i]) as i32;
            if !has_open || tdiff < inactive_time {
                inactive_time = tdiff;
            }
            has_open = true;
        }
    }
    has_open && inactive_time > hold_seconds
}

/// Updates `ArticleFetchLimits::AddRawBytes`.
pub fn article_fetch_add_raw_bytes(raw_bytes: &mut i64, bytes: i64) -> bool {
    if bytes < 0 || bytes > ARTICLE_FETCH_MAX_RAW_BYTES - *raw_bytes {
        return false;
    }
    *raw_bytes += bytes;
    true
}

/// Checks `ArticleFetchLimits::HeaderWithinLimit`.
pub fn article_fetch_header_within_limit(raw_bytes: i64, declared_range_known: bool) -> bool {
    declared_range_known || raw_bytes <= ARTICLE_FETCH_MAX_HEADER_BYTES
}

/// Updates `ArticleFetchLimits::AddDecodedBytes`.
pub fn article_fetch_add_decoded_bytes(
    decoded_bytes: &mut i64,
    bytes: i64,
    begin: i64,
    end: i64,
    file_size: i64,
) -> bool {
    if bytes < 0 || begin <= 0 || end < begin || file_size <= 0 || end > file_size {
        return false;
    }
    let Some(diff) = end.checked_sub(begin) else {
        return false;
    };
    let Some(declared_bytes) = diff.checked_add(1) else {
        return false;
    };
    if declared_bytes > ARTICLE_FETCH_MAX_DECODED_BYTES || bytes > declared_bytes - *decoded_bytes {
        return false;
    }
    *decoded_bytes += bytes;
    true
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Classifies a non-null NNTP response line in `ArticleDownloader::ClassifyResponse`.
pub fn article_downloader_classify_response(resp: &[u8]) -> i32 {
    if resp.starts_with(b"2") {
        return AD_FINISHED;
    }
    if resp.starts_with(b"400") || resp.starts_with(b"499") {
        return AD_CONNECT_ERROR;
    }
    if resp.starts_with(b"480")
        || resp.starts_with(b"481")
        || resp.starts_with(b"482")
        || resp.starts_with(b"502")
        || resp.starts_with(b"503")
        || contains_ascii_case_insensitive(resp, b"connection unavailable")
        || contains_ascii_case_insensitive(resp, b"pool exhausted")
    {
        return AD_TRANSIENT_ERROR;
    }
    if resp.starts_with(b"41")
        || resp.starts_with(b"42")
        || resp.starts_with(b"43")
        || resp.starts_with(b"451")
    {
        return AD_NOT_FOUND;
    }
    AD_FAILED
}

/// Classifies an NNTP command response in `ArticleDownloader::CheckResponse`.
pub fn article_downloader_check_response(response: Option<&[u8]>, auth_error: bool) -> i32 {
    let Some(resp) = response else {
        return AD_CONNECT_ERROR;
    };
    if auth_error {
        return AD_CONNECT_ERROR;
    }
    article_downloader_classify_response(resp)
}

/// Validates yEnc decoded range and duplicate-fallback expected bounds in `ArticleDownloader::Write`.
/// Return codes:
/// On success returns the article's `(offset, size)`.
pub fn article_downloader_validate_yenc(
    begin_pos: i64,
    end_pos: i64,
    article_file_size: i64,
    expected_file_size: i64,
    fallback_round: i32,
    dupe_expected_offset: Option<i64>,
    dupe_expected_end: Option<i64>,
) -> Result<(i64, i32), YencRangeError> {
    if begin_pos == 0 || end_pos == 0 {
        return Err(YencRangeError::MissingBounds);
    }
    let article_offset = begin_pos.saturating_sub(1);
    let range_size = end_pos.saturating_sub(begin_pos).saturating_add(1);
    if article_offset < 0
        || range_size <= 0
        || range_size > 1024 * 1024 * 1024
        || (article_file_size > 0 && article_offset.saturating_add(range_size) > article_file_size)
    {
        return Err(YencRangeError::Malformed);
    }
    let article_size = range_size as i32;
    if fallback_round > 0 {
        if expected_file_size > 0 && article_file_size != expected_file_size {
            return Err(YencRangeError::FileSizeMismatch);
        }
        if dupe_expected_offset.is_some_and(|e| article_offset != e) {
            return Err(YencRangeError::OffsetMismatch);
        }
        if dupe_expected_end.is_some_and(|e| article_offset.saturating_add(range_size) != e) {
            return Err(YencRangeError::EndMismatch);
        }
    }
    Ok((article_offset, article_size))
}

/// Why an article's yEnc `begin`/`end` range was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum YencRangeError {
    /// `begin` or `end` is missing.
    MissingBounds,
    /// The range is negative, empty, over 1 GiB, or runs past the file size.
    Malformed,
    /// A borrowed article declares another file size than the primary's.
    FileSizeMismatch,
    /// A borrowed article starts somewhere other than its neighbours say.
    OffsetMismatch,
    /// A borrowed article ends somewhere other than its neighbours say.
    EndMismatch,
}

impl std::fmt::Display for YencRangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::MissingBounds => "missing yEnc begin or end",
            Self::Malformed => "yEnc range out of bounds",
            Self::FileSizeMismatch => "file size mismatch",
            Self::OffsetMismatch => "decoded offset mismatch",
            Self::EndMismatch => "decoded end mismatch",
        })
    }
}

impl std::error::Error for YencRangeError {}

/// `DupeArticleFallback::IsParFile`:
/// Checks whether a file is a PAR2 file by flag, first-article content (`fcPar2`),
/// or confirmed `.par2` extension (case-insensitive on ASCII bytes).
pub fn is_par_file(
    par_file: bool,
    first_content: i32,
    fc_par2: i32,
    filename_confirmed: bool,
    filename: &[u8],
) -> bool {
    if par_file || first_content == fc_par2 {
        return true;
    }
    filename_confirmed
        && filename.len() >= 5
        && filename[filename.len() - 5..].eq_ignore_ascii_case(b".par2")
}

/// `DupeArticleFallback::TryFallback`:
/// Evaluates all entry preconditions (mode, raw article, PAR file, first-article content,
/// and file/NZB deletion/parking/force status). Returns `true` when `TryFallback` may proceed.
#[allow(clippy::too_many_arguments)]
pub fn check_try_preconditions(
    fallback_mode: i32,
    daf_none: i32,
    raw_article: bool,
    par_file: bool,
    first_content: i32,
    fc_par2: i32,
    fc_unknown: i32,
    part_number: i32,
    filename: &[u8],
    file_deleted: bool,
    nzb_deleting: bool,
    nzb_parking: bool,
    delete_status: DeleteStatus,
    dupe_mode: DupeMode,
) -> bool {
    if fallback_mode == daf_none || raw_article || par_file {
        return false;
    }
    if first_content == fc_par2
        || (first_content == fc_unknown && part_number != 1 && !has_extension(filename))
    {
        return false;
    }
    if file_deleted
        || nzb_deleting
        || nzb_parking
        || delete_status != DeleteStatus::None
        || dupe_mode == DupeMode::Force
    {
        return false;
    }
    true
}

/// `DupeArticleFallback::RotateToLead`:
/// Returns the rotation index (`1..donor_ids.len()`) when `lead_nzb_id` is found after index 0,
/// or `0` when no rotation should occur.
pub fn find_rotate_offset(donor_ids: &[i32], lead_nzb_id: i32) -> usize {
    if lead_nzb_id == 0 {
        return 0;
    }
    match donor_ids.iter().position(|&id| id == lead_nzb_id) {
        Some(idx) if idx > 0 && idx < donor_ids.len() => idx,
        _ => 0,
    }
}

/// `DupeArticleFallback::FinishPin`:
/// Computes `(lead_snapshot, next_lead, donor_count, new_file_lead_donor_id)` from `contributors`.
pub fn compute_pin_lead_state(
    contributors: &[i32],
    cur_file_lead_donor_id: i32,
) -> (i32, i32, i32, i32) {
    let mut donor_ids: Vec<i32> = Vec::new();
    for &id in contributors {
        if !donor_ids.contains(&id) {
            donor_ids.push(id);
        }
    }
    let lead_snapshot = donor_ids.first().copied().unwrap_or(0);
    let next_lead = donor_ids.get(1).copied().unwrap_or(0);
    let donor_count = donor_ids.len() as i32;
    let new_file_lead = if cur_file_lead_donor_id == 0 && !donor_ids.is_empty() {
        donor_ids[0]
    } else {
        cur_file_lead_donor_id
    };
    (lead_snapshot, next_lead, donor_count, new_file_lead)
}

/// `DupeArticleFallback::VacateGhostLead`:
/// Returns `true` when the file's current lead donor is barred or absent from `donor_ids`.
pub fn should_vacate_ghost_lead(lead_nzb_id: i32, is_barred: bool, donor_ids: &[i32]) -> bool {
    if lead_nzb_id == 0 {
        return false;
    }
    if is_barred {
        return true;
    }
    !donor_ids.contains(&lead_nzb_id)
}

/// `DupeArticleFallback::CollectDonors` / `MatchDonorFile`:
/// Checks whether both identities are non-empty and `kind` starts with `"twin"`.
pub fn is_twin_kind(own_identity: &[u8], donor_identity: &[u8], kind: &[u8]) -> bool {
    !own_identity.is_empty() && !donor_identity.is_empty() && kind.starts_with(b"twin")
}

/// What orders the duplicates asked for missing articles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DonorRank {
    /// a TWIN of the download being repaired (its articles swap one for one)
    pub twin: bool,
    /// the kind its fleet gave it (unknown when no fleet added it)
    pub kind: crate::donorkind::DonorKind,
    /// share of its articles found alive when it was checked, `-1` unknown
    pub alive_permille: i32,
    pub score: i32,
    pub id: i32,
}

/// TWINs of the download first, healthiest first; then borrowable ALTs, ALTs
/// of unknown packaging and unborrowable ALTs; within a kind by duplicate score
/// (a fleet scores its members by its own ranking) and then by id.
pub fn compare_donor_ranks(a: &DonorRank, b: &DonorRank) -> std::cmp::Ordering {
    b.twin
        .cmp(&a.twin)
        .then_with(|| {
            if a.twin {
                b.alive_permille.cmp(&a.alive_permille)
            } else {
                a.kind.cmp(&b.kind)
            }
        })
        .then_with(|| b.score.cmp(&a.score))
        .then_with(|| a.id.cmp(&b.id))
}

/// How a donor file's name matches the name the content says it has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameMatch {
    /// The same bytes.
    Exact,
    /// The same name in another case.
    CaseFolded,
}

/// `DupeArticleFallback::MatchDonorFile`: how `donor_filename` matches `by_content`, if at all.
pub fn content_name_match(donor_filename: &[u8], by_content: &[u8]) -> Option<NameMatch> {
    if donor_filename == by_content {
        Some(NameMatch::Exact)
    } else if crate::queuecoord::strcasecmp_bytes(donor_filename, by_content) {
        Some(NameMatch::CaseFolded)
    } else {
        None
    }
}

/// `DupeArticleFallback::MatchDonorFile`: the single exact-case match, else the single
/// case-folded one when there is no exact match.
fn single_named_match(exact: &[usize], folded: &[usize]) -> Option<usize> {
    match (exact, folded) {
        ([only], _) | ([], [only]) => Some(*only),
        _ => None,
    }
}

/// `DupeArticleFallback::MatchDonorFile`:
/// Checks whether a donor file's name matches either the target's current filename
/// or its original NZB filename case-insensitively.
pub fn is_donor_filename_match(
    target_filename: &[u8],
    target_nzb_filename: &[u8],
    donor_filename: &[u8],
) -> bool {
    crate::queuecoord::strcasecmp_bytes(target_filename, donor_filename)
        || (!target_nzb_filename.is_empty()
            && crate::queuecoord::strcasecmp_bytes(target_nzb_filename, donor_filename))
}

/// `DupeArticleFallback::FirstContent`: the first-content code (`FC_PAR2` or `FC_OTHER`) for
/// the first 8 bytes of a file's first article on disk, or `None` while they are all zero
/// (not flushed from the article cache yet).
pub fn first_content_of_head(head8: &[u8]) -> Option<i32> {
    let head = head8.get(..8).filter(|h| h.iter().any(|&b| b != 0))?;
    Some(if head == b"PAR2\0PKT" {
        crate::queuesubsys_host::FC_PAR2
    } else {
        crate::queuesubsys_host::FC_OTHER
    })
}

/// Whether a donor may lend par2 articles one for one: a proven twin
/// (TwinCheck `kind` "twin": every file of both par2 sets the same) whose
/// par2 recovery set id (`DupeParSet`) is this copy's. A twin by its files
/// alone may have made its par2 set with another block size: other volumes.
pub fn twin_par_allowed(kind: &[u8], own_set: &[u8], donor_set: &[u8]) -> bool {
    let own_set = own_set.trim_ascii();
    kind == b"twin" && !own_set.is_empty() && own_set == donor_set.trim_ascii()
}

/// A par2-file of the download or of a donor, for [`match_twin_par_file`].
#[derive(Debug, Clone)]
pub struct TwinParSpec<'a> {
    pub filename: &'a [u8],
    /// The name the download's nzb gives the file (empty for a donor).
    pub alt_filename: &'a [u8],
    pub size: i64,
    pub total_articles: i32,
    pub parts: &'a [i32],
    pub sizes: &'a [i32],
}

/// The donor par2-file that is the target's own in a twin's post: the same
/// name (any case) and the same layout exactly (size, article count, every
/// article's size). Another volume of the same set can share a layout but
/// holds other recovery blocks, so a name is required; several matches
/// match none.
pub fn match_twin_par_file(target: &TwinParSpec<'_>, donors: &[TwinParSpec<'_>]) -> Option<usize> {
    if target.parts.is_empty() || target.parts.len() != target.sizes.len() {
        return None;
    }
    let mut found = None;
    for (i, df) in donors.iter().enumerate() {
        let named = is_donor_filename_match(target.filename, target.alt_filename, df.filename);
        let same_layout = df.size == target.size
            && df.total_articles == target.total_articles
            && df.parts == target.parts
            && df.sizes == target.sizes;
        if named && same_layout {
            if found.is_some() {
                return None;
            }
            found = Some(i);
        }
    }
    found
}

/// Pure-Rust descriptor for a target or donor file in `match_donor_file`.
#[derive(Debug, Clone)]
pub struct DonorFileSpec<'a> {
    pub filename: &'a [u8],
    pub subject: &'a [u8],
    pub total_articles: i32,
    pub size: i64,
    pub is_par_file: bool,
    pub parts: &'a [i32],
    pub sizes: &'a [i32],
}

/// `DupeArticleFallback::MatchDonorFile`:
/// Finds the index of the donor file in `donor_files` corresponding to `target`:
/// 1. Rejects PAR2 targets or `twin_only` when `!twin_allowed`.
/// 2. Uses `by_content` (from PAR2 `FileDesc` content matching) when available.
/// 3. Falls back to structural + case-insensitive filename/NZB-filename matching,
///    and consecutive article size step-fingerprint tie-breaking.
/// Returns `None` if no candidate or multiple ambiguous candidates match.
pub fn match_donor_file(
    target: &DonorFileSpec<'_>,
    target_nzb_filename: &[u8],
    by_content: &[u8],
    twin_allowed: bool,
    twin_only: bool,
    donor_files: &[DonorFileSpec<'_>],
) -> Option<usize> {
    if target.is_par_file {
        return None;
    }
    if twin_only && !twin_allowed {
        return None;
    }
    if by_content == b"-" || (twin_only && by_content.is_empty()) {
        return None;
    }
    let check_structure = |df: &DonorFileSpec<'_>| -> bool {
        structure_matches(
            target.subject,
            target.total_articles,
            target.size,
            target.parts,
            target.sizes,
            df.subject,
            df.total_articles,
            df.size,
            df.parts,
            df.sizes,
        )
    };
    if !by_content.is_empty() {
        let mut exact = Vec::new();
        let mut folded = Vec::new();
        for (i, df) in donor_files.iter().enumerate() {
            if df.is_par_file {
                continue;
            }
            match content_name_match(df.filename, by_content) {
                Some(NameMatch::Exact) => exact.push(i),
                Some(NameMatch::CaseFolded) => folded.push(i),
                None => {}
            }
        }
        let named = single_named_match(&exact, &folded);
        if named.is_some() || twin_only {
            return named.filter(|&idx| check_structure(&donor_files[idx]));
        }
    }

    let mut structural_matches = Vec::new();
    let mut filename_match = None;
    let mut filename_ambiguous = false;

    for (i, df) in donor_files.iter().enumerate() {
        if df.is_par_file || !check_structure(df) {
            continue;
        }
        if is_donor_filename_match(target.filename, target_nzb_filename, df.filename) {
            if filename_match.is_some() {
                filename_ambiguous = true;
            } else {
                filename_match = Some(i);
            }
            continue;
        }
        structural_matches.push(i);
    }

    if filename_ambiguous {
        return None;
    }
    if filename_match.is_some() {
        return filename_match;
    }
    if let [only] = structural_matches[..] {
        return Some(only);
    }

    let mut step_match = None;
    for &idx in &structural_matches {
        if article_size_steps_match(target.sizes, donor_files[idx].sizes) {
            if step_match.is_some() {
                return None;
            }
            step_match = Some(idx);
        }
    }
    step_match
}

/// `DupeArticleFallback::FindDonorMessageId`:
/// Returns the first non-empty message-id for `part_number` in `articles`.
pub fn find_donor_message_id<'a>(
    articles: &'a [(i32, &'a [u8])],
    part_number: i32,
) -> Option<&'a [u8]> {
    articles
        .iter()
        .find(|&&(part, msg_id)| part == part_number && !msg_id.is_empty())
        .map(|&(_, msg_id)| msg_id)
}

/// `DupeArticleFallback::OrderSources`:
/// Orders the message-ids an article is tried against. Reactive (`!cutover`): donor candidates only.
/// Cut over (`cutover`): `[donor_candidates..., primary_message_id]` when `donor_candidates` is non-empty.
pub fn order_sources(
    donor_candidates: &[Vec<u8>],
    cutover: bool,
    primary_message_id: &[u8],
) -> Vec<Vec<u8>> {
    let append_primary = cutover && !donor_candidates.is_empty();
    let mut sources = Vec::with_capacity(donor_candidates.len() + usize::from(append_primary));
    sources.extend_from_slice(donor_candidates);
    if append_primary {
        sources.push(primary_message_id.to_vec());
    }
    sources
}

/// `DupeArticleFallback::RotateToLead`:
/// Rotates `donors` in-place so the donor whose ID equals `lead_nzb_id` comes first.
pub fn rotate_to_lead<T, F>(donors: &mut [T], lead_nzb_id: i32, id_fn: F)
where
    F: Fn(&T) -> i32,
{
    let donor_ids: Vec<i32> = donors.iter().map(id_fn).collect();
    let idx = find_rotate_offset(&donor_ids, lead_nzb_id);
    if idx > 0 && idx < donors.len() {
        donors.rotate_left(idx);
    }
}

/// Whether a donor in a lending relation must be a proven twin to lend article `part_number`
/// (1-based) of a file of `total` articles one for one (`Some(true)`), may lend it without that
/// proof (`Some(false)`), or must not lend it (`None`: a re-RAR's header article).
///
/// TwinCheck sampled the same bytes at the same places: it lends like a twin. With no relation
/// a copy that only shares the file's name and article layout is never assumed a twin for a
/// header article (the first, or one of the last, where a recovery record sits): a re-RAR (the
/// same files packed again) has the same names and layout, and its header articles hold other
/// bytes. Those need proof: the par2 file lists agreeing (`twin::store_kind_dir`) with this
/// file's par2 entry matched (`twin::store_match_dir`); until then they are left to the repair
/// paths (stream repair, dead volume, par2), which read the bytes they lend. A middle article
/// may still come from such a copy while TwinCheck has no verdict either way (no par2 verdict,
/// no sample; the caller refuses a copy found not to be a twin, `ruled_out`): a re-RAR's middle
/// articles are the same bytes, and par2 (required for any borrowing) checks what was lent.
/// Known limit: the header range is a heuristic for an unsampled copy. A re-RAR with a
/// recovery record on volumes under 8 articles, or a set of several members (each member
/// header is rewritten), can differ in an article counted as middle; par2 then repairs it.
///
/// `twin_only`: only proven twins lend at all now (borrowing waits for par-check).
pub(crate) fn proof_required(
    lend: crate::twinfields::Lend,
    twin_only: bool,
    part_number: i32,
    total: i32,
) -> Option<bool> {
    match lend {
        crate::twinfields::Lend::Never => None,
        crate::twinfields::Lend::LikeTwin => Some(false),
        crate::twinfields::Lend::Default => {
            Some(twin_only || unproven_header_part(part_number, total))
        }
    }
}

/// Whether article `part_number` (1-based) of a file of `total` articles may hold archive
/// headers or a recovery record: the first, the last, and in a file of 8 or more the last
/// eighth (`twinfields::middle_end`), the articles a re-RAR rewrites.
fn unproven_header_part(part_number: i32, total: i32) -> bool {
    let n = usize::try_from(total).unwrap_or(0);
    let idx = usize::try_from(part_number.saturating_sub(1)).unwrap_or(0);
    part_number <= 1 || n == 0 || idx >= crate::twinfields::middle_end(n)
}

/// How long a failed article whose only donors match it by name and layout, unproven, is held
/// for TwinCheck's proof before it fails to stream repair, the dead-volume path and par2.
/// TwinCheck runs a second after a copy joins (`twin::nudge_and_wake_active`, nudged again by
/// the hold): its proof is a par2-file per copy, or six sampled articles of a copy without
/// par2, read on light connections. On the fixtures the proof lands 1 to 3 s after the first
/// failure (soak r0002: 3 s); at half a second per request on a slow provider the par2 index
/// and a six-article sample take under 10 s. 20 s leaves that twice over while bounding how
/// long a file whose donors never get proven waits: the queue goes on with other articles
/// meanwhile, and a held article is all a file can be waiting for.
pub(crate) const PROOF_HOLD_SEC: i64 = 20;

/// Moves on whenever TwinCheck may have proven or ruled out a twin (a job ended, a label
/// changed): every held article is handed out again and checked against what is known now.
static PROOF_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// The current proof generation (see [`PROOF_GEN`]).
pub(crate) fn proof_gen() -> u64 {
    PROOF_GEN.load(std::sync::atomic::Ordering::SeqCst)
}

/// TwinCheck learned something: release every held article and wake the queue to hand them out.
pub(crate) fn bump_proof_gen() {
    PROOF_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    #[cfg(unix)]
    if let Some(qc) = crate::ffi::active_queue_coord() {
        qc.wakeup();
    }
}

/// Seconds on a monotonic clock (from the first call, starting at 1): a hold's deadline must
/// not move with the wall clock.
pub(crate) fn mono_now_sec() -> i64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START.get_or_init(std::time::Instant::now).elapsed().as_secs() as i64 + 1
}

/// Whether a hold ending at `deadline` (monotonic seconds, `mono_now_sec`; 0 never held) and waiting for the proof
/// generation to move on from `gen` still holds the article.
pub(crate) fn hold_active(deadline: i64, gen: u64) -> bool {
    hold_active_at(deadline, gen, mono_now_sec(), proof_gen())
}

fn hold_active_at(deadline: i64, gen: u64, now: i64, current_gen: u64) -> bool {
    deadline > 0 && now < deadline && gen == current_gen
}

/// The deadline of a (new or renewed) hold at `now` for an article last held until
/// `deadline` (0: never), or `None` once its time is up: a hold is renewed after a release
/// by the proof generation, never extended.
fn hold_deadline(deadline: i64, now: i64) -> Option<i64> {
    let deadline = if deadline > 0 { deadline } else { now + PROOF_HOLD_SEC };
    (now < deadline).then_some(deadline)
}

pub(crate) const CUTOVER_THRESHOLD: i32 = 3;
const MAX_CACHED_DONORS: usize = 64;
const BAD_DONOR_RETRY_SEC: i64 = 600;

#[cfg(unix)]
#[derive(Default)]
struct SharedParsedCache {
    order: VecDeque<(Vec<u8>, Vec<u8>)>,
    entries: HashMap<(Vec<u8>, Vec<u8>), ((u64, Option<SystemTime>), Arc<crate::articlefetcher::DonorParsedNzb>)>,
}

#[cfg(unix)]
fn shared_parsed_cache() -> &'static Mutex<SharedParsedCache> {
    static CACHE: std::sync::OnceLock<Mutex<SharedParsedCache>> = std::sync::OnceLock::new();
    CACHE.get_or_init(Default::default)
}

#[cfg(unix)]
fn file_stamp(path: &[u8]) -> Option<(u64, Option<SystemTime>)> {
    let meta = std::fs::metadata(crate::fsops::path(path)).ok()?;
    Some((meta.len(), meta.modified().ok()))
}

/// Process-wide 64-entry true-LRU cache of parsed donor NZB metadata shared between
/// `DonorCacheState` and `StreamRepairCoordinator`, keyed by `(queued_filename, par_ignore_ext)`
/// and validated against file size + mtime.
#[cfg(unix)]
pub(crate) fn parsed_donor_cached(
    queued_filename: &[u8],
    par_ignore_ext: &[u8],
    mut detail_log: impl FnMut(&[u8]),
) -> Option<Arc<crate::articlefetcher::DonorParsedNzb>> {
    if queued_filename.is_empty() {
        return None;
    }
    let stamp = file_stamp(queued_filename)?;
    let key = (queued_filename.to_vec(), par_ignore_ext.to_vec());
    {
        let mut cache = shared_parsed_cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some((cached_stamp, arc)) = cache.entries.get(&key) {
            if *cached_stamp == stamp {
                let arc = Arc::clone(arc);
                if let Some(pos) = cache.order.iter().position(|k| k == &key) {
                    cache.order.remove(pos);
                    cache.order.push_back(key);
                }
                return Some(arc);
            }
        }
    }
    let parsed = crate::articlefetcher::parse_donor_nzb_file(
        queued_filename,
        par_ignore_ext,
        &mut detail_log,
    )?;
    let arc = Arc::new(parsed);
    let mut cache = shared_parsed_cache().lock().unwrap_or_else(|e| e.into_inner());
    if cache.entries.contains_key(&key) {
        if let Some(pos) = cache.order.iter().position(|k| k == &key) {
            cache.order.remove(pos);
        }
    } else {
        while cache.order.len() >= MAX_CACHED_DONORS {
            if let Some(oldest) = cache.order.pop_front() {
                cache.entries.remove(&oldest);
            }
        }
    }
    cache.order.push_back(key.clone());
    cache.entries.insert(key, (stamp, Arc::clone(&arc)));
    Some(arc)
}

#[cfg(unix)]
#[derive(Default)]
pub(crate) struct DonorCacheState {
    parsed_donors: HashMap<i32, std::sync::Arc<crate::articlefetcher::DonorParsedNzb>>,
    donor_lru: VecDeque<i32>,
    bad_donors: BTreeMap<i32, i64>,
    file_parts_sizes: Option<(i32, i32, usize, Vec<i32>, Vec<i32>)>,
}

#[cfg(unix)]
impl DonorCacheState {
    fn touch_lru(&mut self, id: i32) {
        if let Some(pos) = self.donor_lru.iter().position(|&x| x == id) {
            self.donor_lru.remove(pos);
        }
        self.donor_lru.push_back(id);
    }

    pub(crate) fn get_parsed_donor(
        &mut self,
        host: &crate::queuesubsys_host::QueueSubsysHost,
        donor: &crate::queuesubsys_host::NzbSnap,
        opts: &crate::queuesubsys_host::GlobalOptsSnap,
    ) -> Option<std::sync::Arc<crate::articlefetcher::DonorParsedNzb>> {
        if let Some(&bad_ts) = self.bad_donors.get(&donor.id) {
            if opts.cur_time - bad_ts < BAD_DONOR_RETRY_SEC {
                return None;
            }
        }
        if let Some(cached) = self.parsed_donors.get(&donor.id).cloned() {
            self.touch_lru(donor.id);
            return Some(cached);
        }
        let Some(arc) = parsed_donor_cached(
            &donor.queued_filename,
            &opts.par_ignore_ext,
            |msg| host.log(crate::queuesubsys_host::MK_DETAIL, msg),
        ) else {
            self.bad_donors.insert(donor.id, opts.cur_time);
            return None;
        };
        if !self.parsed_donors.contains_key(&donor.id) {
            while self.donor_lru.len() >= MAX_CACHED_DONORS {
                if let Some(evict) = self.donor_lru.pop_front() {
                    self.parsed_donors.remove(&evict);
                }
            }
        }
        self.touch_lru(donor.id);
        self.parsed_donors
            .insert(donor.id, std::sync::Arc::clone(&arc));
        Some(arc)
    }
}

/// Spawns a one-shot per-NZB background pre-parse of fleet donor NZBs into the shared LRU
/// cache when the first permanent data-article failure lands, warming metadata before live
/// repair/unpack needs it.
#[cfg(unix)]
pub(crate) fn prewarm_donor_maps_async(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    dq_ptr: usize,
    nzb: &crate::queuesubsys_host::NzbSnap,
) {
    static WARMED: std::sync::OnceLock<Mutex<BTreeSet<i32>>> = std::sync::OnceLock::new();
    {
        let mut set = WARMED
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !set.insert(nzb.id) {
            return;
        }
        if set.len() > 1024 {
            set.clear();
            set.insert(nzb.id);
        }
    }
    let opts = host.opts();
    let donor_files: Vec<Vec<u8>> = collect_donors_host(host, dq_ptr, nzb, &opts.queue_dir)
        .into_iter()
        .filter(|d| !d.queued_filename.is_empty())
        .take(8)
        .map(|d| d.queued_filename)
        .collect();
    if donor_files.is_empty() {
        return;
    }
    let par_ignore_ext = opts.par_ignore_ext.clone();
    let _ = std::thread::Builder::new()
        .name("nzb-donor-warm".into())
        .spawn(move || {
            for qfn in donor_files {
                let _ = parsed_donor_cached(&qfn, &par_ignore_ext, |_| {});
            }
        });
}

#[cfg(unix)]
pub(crate) fn file_is_par_snap(f: &crate::queuesubsys_host::FileSnap) -> bool {
    is_par_file(
        f.par_file,
        f.first_content,
        crate::queuesubsys_host::FC_PAR2,
        f.filename_confirmed,
        &f.filename,
    )
}

/// Downloads the par2 files that are not paused (the index) ahead of the data files. The
/// checks that rely on the par2 checksums when a data file completes (borrowed articles from
/// duplicates, live par2 damage tracking) need the index on disk by then, and the file sort
/// alone does not guarantee that with several connections.
#[cfg(unix)]
pub(crate) fn prioritize_par_index_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb_ptr: NzbRef,
) {
    let flen = host.nzb_file_len(nzb_ptr);
    for i in 0..flen {
        let fp = host.nzb_file_at(nzb_ptr, i);
        let f = host.file_snap(fp);
        if !f.deleted && !f.paused && !f.extra_priority && file_is_par_snap(&f) {
            host.file_set_int(fp, crate::queuesubsys_host::FILE_INT_EXTRA_PRIORITY, 1);
        }
    }
}

/// Whether `name` is the par2 index of its collection (`name.par2`, no `.volN+M`): the file
/// [`prioritize_par_index_on_resume_host`] moves ahead of the data.
pub fn is_par_index_name(name: &[u8], confirmed: bool) -> bool {
    matches!(crate::parparser::parse_par_filename(name, confirmed), Some((_, 0)))
}

/// A resumed download (`GroupResume`) gets its par2 index ahead of the data files again, as
/// when it was added (see [`prioritize_par_index_host`]): a download added paused, or a fleet
/// copy released from its hold, had every file paused then, so its index never got that
/// priority and arrived after the data, too late for the par2 damage tracking and live par2
/// while it downloads (functional `pardamageborrow`). Only the index: `GroupResume` unpauses
/// the par2 volumes too, and they keep their place after the data (a `GroupPauseExtraPars`
/// may pause them again).
#[cfg(unix)]
pub(crate) fn prioritize_par_index_on_resume_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb_ptr: NzbRef,
) {
    let flen = host.nzb_file_len(nzb_ptr);
    for i in 0..flen {
        let fp = host.nzb_file_at(nzb_ptr, i);
        let f = host.file_snap(fp);
        if !f.deleted
            && !f.paused
            && !f.extra_priority
            && file_is_par_snap(&f)
            && is_par_index_name(&f.filename, f.filename_confirmed)
        {
            host.file_set_int(fp, crate::queuesubsys_host::FILE_INT_EXTRA_PRIORITY, 1);
        }
    }
}

#[cfg(unix)]
pub(crate) fn completed_file_is_par2_snap(cf: &crate::queuesubsys_host::CompletedFileSnap) -> bool {
    is_par_file(cf.par_file, 0, 1, true, &cf.filename)
}

#[cfg(unix)]
pub(crate) fn has_par2_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb: &crate::queuesubsys_host::NzbSnap,
) -> bool {
    if nzb.par_size > 0 {
        return true;
    }
    let flen = host.nzb_file_len(nzb.ptr);
    for i in 0..flen {
        let f = host.file_snap(host.nzb_file_at(nzb.ptr, i));
        if file_is_par_snap(&f) {
            return true;
        }
    }
    for cf in host.nzb_completed_files(nzb.ptr) {
        if completed_file_is_par2_snap(&cf) {
            return true;
        }
    }
    false
}

#[cfg(unix)]
pub(crate) fn should_defer_to_par_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb_ptr: NzbRef,
) -> bool {
    if nzb_ptr.is_none() {
        return false;
    }
    let nzb = host.nzb_snap(nzb_ptr, false);
    if crate::options::dupe_borrow_first() {
        // Live donor recovery runs alongside the par2 set; it only waits while direct rename
        // still identifies obfuscated files.
        return nzb.direct_rename_status == DirectRenameStatus::Running && !nzb.all_first;
    }
    should_defer_to_par_snap(host, &nzb)
}

#[cfg(unix)]
pub(crate) fn should_defer_to_par_snap(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb: &crate::queuesubsys_host::NzbSnap,
) -> bool {
    if nzb.ptr.is_none() {
        return false;
    }
    if nzb.direct_rename_status == DirectRenameStatus::Running && !nzb.all_first {
        return true;
    }
    if nzb.par_status == NzbParStatus::Failure {
        return false;
    }
    if nzb.par_size > 0 {
        return true;
    }
    let flen = host.nzb_file_len(nzb.ptr);
    for i in 0..flen {
        let f = host.file_snap(host.nzb_file_at(nzb.ptr, i));
        if !f.deleted && file_is_par_snap(&f) {
            return true;
        }
    }
    for cf in host.nzb_completed_files(nzb.ptr) {
        if completed_file_is_par2_snap(&cf) {
            return true;
        }
    }
    false
}

#[cfg(unix)]
pub(crate) fn par_cannot_cover_snap(
    nzb: &crate::queuesubsys_host::NzbSnap,
    with_margin: bool,
) -> bool {
    par_cannot_cover(
        nzb.par_size,
        nzb.par_current_failed_size,
        nzb.current_failed_size,
        nzb.current_success_size,
        nzb.par_current_success_size,
        nzb.size,
        nzb.current_success_articles,
        nzb.current_failed_articles,
        with_margin,
    )
}

#[cfg(unix)]
pub(crate) fn article_size_steps_hash_slice(
    articles: &[crate::queuesubsys_host::ArticleSnap],
) -> u64 {
    if articles.len() < MIN_STEP_FINGERPRINT_ARTICLES {
        return 0;
    }
    let sizes: Vec<i32> = articles.iter().map(|a| a.size).collect();
    article_size_steps_hash(&sizes)
}

#[cfg(unix)]
pub(crate) fn compute_holes_slice(
    articles: &[crate::queuesubsys_host::ArticleSnap],
    file_size: i64,
) -> Vec<NzbgetRsByteRange> {
    if file_size <= 0 {
        return Vec::new();
    }
    let mut covered = Vec::with_capacity(articles.len());
    for a in articles {
        if a.status == crate::queuesubsys_host::AI_FINISHED
            && a.segment_size > 0
            && a.segment_offset >= 0
        {
            covered.push(NzbgetRsByteRange {
                offset: a.segment_offset,
                size: i64::from(a.segment_size),
            });
        }
    }
    crate::streamrepair::compute_holes(&covered, file_size)
}

#[cfg(unix)]
pub(crate) fn build_repair_job_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    nzb: &crate::queuesubsys_host::NzbSnap,
    file: &crate::queuesubsys_host::FileSnap,
    articles: &[crate::queuesubsys_host::ArticleSnap],
    disk_basename: &[u8],
) -> bool {
    let ends_with_par2 = disk_basename.len() >= 5
        && disk_basename[disk_basename.len() - 5..].eq_ignore_ascii_case(b".par2");
    if opts.dupe_article_fallback < crate::queuesubsys_host::DAF_STREAM
        || opts.raw_article
        || file_is_par_snap(file)
        || ends_with_par2
        || disk_basename.is_empty()
        || articles.is_empty()
        || nzb.ptr.is_none()
        || nzb.has_post_info
    {
        return false;
    }
    let health_cancel = nzb.delete_status == DeleteStatus::Health;
    if !health_cancel && (nzb.deleting || nzb.parking || nzb.delete_status != DeleteStatus::None) {
        return false;
    }

    if file.success_articles == 0 {
        if file.size <= 0 {
            return false;
        }
        host.nzb_push_stream_repair_job(
            nzb.ptr,
            file.id,
            disk_basename,
            0,
            file.failed_size,
            file.missed_size,
            file.failed_articles + file.missed_articles,
            file.par_file,
            &[],
            article_size_steps_hash_slice(articles),
        );
        return true;
    }
    if file.decoded_file_size <= 0 {
        return false;
    }

    let holes = compute_holes_slice(articles, file.decoded_file_size);
    if holes.is_empty() {
        return false;
    }

    host.nzb_push_stream_repair_job(
        nzb.ptr,
        file.id,
        disk_basename,
        file.decoded_file_size,
        file.failed_size,
        file.missed_size,
        file.failed_articles + file.missed_articles,
        file.par_file,
        &holes,
        article_size_steps_hash_slice(articles),
    );
    true
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ParDamageVerdict {
    pub known: bool,
    pub block_size: u64,
    pub damaged_blocks: i32,
    pub recovery_blocks: i32,
    pub done_bytes: i64,
    pub total_bytes: i64,
    pub projected_blocks: i32,
}

#[cfg(unix)]
impl ParDamageVerdict {
    pub fn certain(&self) -> bool {
        self.known && self.damaged_blocks > self.recovery_blocks
    }
    pub fn projected(&self) -> bool {
        self.known
            && self.done_bytes.saturating_mul(5) >= self.total_bytes
            && i64::from(self.projected_blocks) * 4 > i64::from(self.recovery_blocks) * 5 + 8
    }
}

#[cfg(unix)]
pub(crate) fn par_damage_file_completed_host(
    _host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb: &crate::queuesubsys_host::NzbSnap,
    file: &crate::queuesubsys_host::FileSnap,
    articles: &[crate::queuesubsys_host::ArticleSnap],
    filename: &[u8],
) {
    let is_par = file.par_file || file_is_par_snap(file);
    let failed_plus_missed = file.failed_articles + file.missed_articles;
    let decoded_size = file.decoded_file_size;
    let holes = if !is_par && failed_plus_missed > 0 && decoded_size > 0 {
        compute_holes_slice(articles, decoded_size)
    } else {
        Vec::new()
    };
    crate::pardamage::file_completed(
        nzb.id,
        is_par,
        failed_plus_missed,
        decoded_size,
        file.success_articles,
        file.size,
        filename,
        &holes,
    );

    // Live session work is captured by QueueCoordinator and replayed after
    // releasing its global queue lock.
}

#[cfg(unix)]
pub(crate) fn par_damage_judge_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb: &crate::queuesubsys_host::NzbSnap,
) -> ParDamageVerdict {
    if !crate::pardamage::has_damage(nzb.id) {
        return ParDamageVerdict::default();
    }
    let flen = host.nzb_file_len(nzb.ptr);
    let mut q_snaps = Vec::with_capacity(flen);
    for i in 0..flen {
        q_snaps.push(host.file_snap(host.nzb_file_at(nzb.ptr, i)));
    }
    let q_candidates: Vec<crate::pardamage::QueuedParCandidate<'_>> = q_snaps
        .iter()
        .map(|f| crate::pardamage::QueuedParCandidate {
            filename: &f.filename,
            confirmed: f.filename_confirmed,
            size: f.size,
        })
        .collect();
    let c_snaps = host.nzb_completed_files(nzb.ptr);
    let c_candidates: Vec<crate::pardamage::CompletedParCandidate<'_>> = c_snaps
        .iter()
        .map(|c| crate::pardamage::CompletedParCandidate {
            filename: &c.filename,
            not_failed: c.status != crate::queuesubsys_host::CF_FAILURE,
        })
        .collect();
    let raw = crate::pardamage::judge(
        nzb.id,
        crate::fsops::path(&nzb.dest_dir),
        nzb.size,
        nzb.par_size,
        &q_candidates,
        &c_candidates,
    );
    ParDamageVerdict {
        known: raw.known != 0,
        block_size: raw.block_size,
        damaged_blocks: raw.damaged_blocks,
        recovery_blocks: raw.recovery_blocks,
        done_bytes: raw.done_bytes,
        total_bytes: raw.total_bytes,
        projected_blocks: raw.projected_blocks,
    }
}

/// Live par2: as soon as a completed file is known to be damaged, the recovery volumes that
/// cover the damage seen so far are unpaused, so they download next to the rest of the
/// collection instead of after it. Returns the number of volumes unpaused.
#[cfg(unix)]
pub(crate) fn unpause_pars_for_damage_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb: &crate::queuesubsys_host::NzbSnap,
) -> usize {
    let verdict = par_damage_judge_host(host, nzb);
    if !verdict.known || verdict.damaged_blocks <= 0 || verdict.block_size == 0 {
        return 0;
    }
    let mut have: i64 = 0;
    let mut paused: Vec<(FileRef, i32, Vec<u8>)> = Vec::new();
    let flen = host.nzb_file_len(nzb.ptr);
    for i in 0..flen {
        let f = host.file_snap(host.nzb_file_at(nzb.ptr, i));
        if f.deleted {
            continue;
        }
        let Some((_, parsed)) =
            crate::parparser::parse_par_filename(&f.filename, f.filename_confirmed)
        else {
            continue;
        };
        let blocks =
            crate::pardamage::calc_queued_volume_blocks(parsed, f.size, verdict.block_size);
        if blocks <= 0 {
            continue;
        }
        if f.paused {
            // Held by live PAR past its plan: fetched only when the planned volumes fall short.
            if crate::parchecker::streaming_session_holds_volume(nzb.id, f.id) {
                continue;
            }
            paused.push((f.ptr, blocks, f.filename.clone()));
        } else {
            have += i64::from(blocks);
        }
    }
    for cf in host.nzb_completed_files(nzb.ptr) {
        // A volume that lost articles may bring far fewer blocks than its name
        // says; counting it in full would under-fetch and leave the shortfall to
        // a second fetch after the download. Count only complete volumes.
        if cf.status != crate::queuesubsys_host::CF_SUCCESS {
            continue;
        }
        if let Some((_, blocks)) = crate::parparser::parse_par_filename(&cf.filename, true) {
            if blocks > 0 {
                have += i64::from(blocks);
            }
        }
    }
    let need = i64::from(verdict.damaged_blocks) - have;
    if need <= 0 || paused.is_empty() {
        return 0;
    }
    paused.sort_by_key(|p| p.1);
    let counts: Vec<i32> = paused.iter().map(|p| p.1).collect();
    let total: i64 = counts.iter().map(|&c| i64::from(c)).sum();
    let selected: Vec<usize> = if total <= need {
        (0..paused.len()).collect()
    } else {
        crate::postrepair::select_more_pars(&counts, need as i32).0
    };
    for &idx in &selected {
        let (ptr, blocks, ref name) = paused[idx];
        host.file_set_int(ptr, crate::queuesubsys_host::FILE_INT_PAUSED, 0);
        host.file_set_int(ptr, crate::queuesubsys_host::FILE_INT_EXTRA_PRIORITY, 1);
        let mut msg = b"Unpausing ".to_vec();
        msg.extend_from_slice(&nzb.name);
        msg.push(crate::paths::PATH_SEPARATOR);
        msg.extend_from_slice(name);
        msg.extend_from_slice(
            format!(
                " for live par-recovery ({blocks} block(s), {} damaged so far)",
                verdict.damaged_blocks
            )
            .as_bytes(),
        );
        host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_INFO, &msg);
    }
    selected.len()
}

#[cfg(unix)]
#[track_caller]
pub(crate) fn par_damage_forget_all(nzb_id: i32) {
    crate::parlive::forget_download_writes(nzb_id);
    crate::livewrite::forget(nzb_id);
    crate::postproc::direct_unpack_join_live_par_repair(nzb_id);
    crate::pardamage::forget(nzb_id);
    crate::parchecker::streaming_session_forget(nzb_id);
}

#[cfg(unix)]
pub(crate) fn expected_segment_offset_at(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    file_ptr: FileRef,
    articles_len: usize,
    index: usize,
    art: &crate::queuesubsys_host::ArticleSnap,
) -> Option<i64> {
    if index >= articles_len {
        return None;
    }
    if index == 0 {
        return (art.part_number == 1).then_some(0);
    }
    let prev = host.article_at(file_ptr, index - 1);
    (prev.part_number + 1 == art.part_number
        && prev.status == crate::queuesubsys_host::AI_FINISHED
        && prev.segment_size > 0
        && prev.segment_offset >= 0)
        .then(|| prev.segment_offset + i64::from(prev.segment_size))
}

#[cfg(unix)]
pub(crate) fn expected_segment_end_at(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    file_ptr: FileRef,
    articles_len: usize,
    index: usize,
    art: &crate::queuesubsys_host::ArticleSnap,
    decoded_file_size: i64,
) -> Option<i64> {
    if index >= articles_len {
        return None;
    }
    if index + 1 == articles_len {
        return (decoded_file_size > 0).then_some(decoded_file_size);
    }
    let next = host.article_at(file_ptr, index + 1);
    (art.part_number + 1 == next.part_number
        && next.status == crate::queuesubsys_host::AI_FINISHED
        && next.segment_size > 0
        && next.segment_offset > 0)
        .then_some(next.segment_offset)
}

#[cfg(unix)]
pub(crate) fn segment_aligned_at(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    file_ptr: FileRef,
    articles_len: usize,
    index: usize,
    art: &crate::queuesubsys_host::ArticleSnap,
    decoded_file_size: i64,
) -> bool {
    if index >= articles_len {
        return true;
    }
    let size = art.segment_size;
    if size <= 0 {
        return true;
    }
    let begin = art.segment_offset;
    if begin < 0 {
        return false;
    }
    let expected_begin = expected_segment_offset_at(host, file_ptr, articles_len, index, art);
    if expected_begin.is_some_and(|e| begin != e) {
        return false;
    }
    let expected_end =
        expected_segment_end_at(host, file_ptr, articles_len, index, art, decoded_file_size);
    expected_end.is_none_or(|e| begin + i64::from(size) == e)
}

#[cfg(unix)]
pub(crate) fn first_untiled_article_slice(
    articles: &[crate::queuesubsys_host::ArticleSnap],
    decoded_size: i64,
) -> Option<usize> {
    if decoded_size <= 0 {
        return None;
    }
    let geom: Vec<NzbgetRsArticleGeom> = articles
        .iter()
        .map(|a| NzbgetRsArticleGeom {
            part_number: a.part_number,
            status: a.status,
            segment_offset: a.segment_offset,
            segment_size: a.segment_size,
            fallback_round: a.dupe_fallback_round,
        })
        .collect();
    first_untiled_article(&geom, decoded_size).filter(|&idx| idx < articles.len())
}

#[cfg(unix)]
pub(crate) fn has_donor_articles_slice(articles: &[crate::queuesubsys_host::ArticleSnap]) -> bool {
    articles.iter().any(|a| a.dupe_fallback_round > 0)
}

#[cfg(unix)]
pub(crate) fn borrowed_par2_mismatches_slice(
    articles: &[crate::queuesubsys_host::ArticleSnap],
    path: &[u8],
    dest_dir: &[u8],
    filename: &[u8],
) -> Vec<usize> {
    if articles.is_empty() || path.is_empty() || dest_dir.is_empty() {
        return Vec::new();
    }
    let mut statuses = Vec::with_capacity(articles.len());
    let mut donor_ids = Vec::with_capacity(articles.len());
    let mut fallback_rounds = Vec::with_capacity(articles.len());
    let mut segment_offsets = Vec::with_capacity(articles.len());
    let mut segment_sizes = Vec::with_capacity(articles.len());
    for a in articles {
        statuses.push(a.status);
        donor_ids.push(a.dupe_donor_id);
        fallback_rounds.push(a.dupe_fallback_round);
        segment_offsets.push(a.segment_offset);
        segment_sizes.push(a.segment_size);
    }
    let raw = borrowed_par2_mismatches(
        crate::fsops::path(path),
        crate::fsops::path(dest_dir),
        filename,
        &statuses,
        &donor_ids,
        &fallback_rounds,
        &segment_offsets,
        &segment_sizes,
    );
    raw.into_iter()
        .filter_map(|idx| {
            if idx >= 0 && (idx as usize) < articles.len() {
                Some(idx as usize)
            } else {
                None
            }
        })
        .collect()
}

#[cfg(unix)]
pub(crate) fn merge_decoded_file_size_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    file: &mut crate::queuesubsys_host::FileSnap,
    article_file_size: i64,
) -> bool {
    let (conflict, next_size) = merge_decoded_file_size(file.decoded_file_size, article_file_size);
    if next_size != file.decoded_file_size {
        file.decoded_file_size = next_size;
        host.file_set_i64(
            file.ptr,
            crate::queuesubsys_host::FILE_I64_DECODED_FILE_SIZE,
            next_size,
        );
    }
    conflict
}

#[cfg(unix)]
pub(crate) fn first_content_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    file: &mut crate::queuesubsys_host::FileSnap,
) -> i32 {
    if file.first_content != crate::queuesubsys_host::FC_UNKNOWN {
        return file.first_content;
    }
    if file.articles_len == 0 || file.output_filename.is_empty() {
        return crate::queuesubsys_host::FC_UNKNOWN;
    }
    let a0 = host.article_at(file.ptr, 0);
    if a0.part_number != 1 || a0.status != crate::queuesubsys_host::AI_FINISHED {
        return crate::queuesubsys_host::FC_UNKNOWN;
    }
    let Ok(mut f) = File::open(crate::fsops::path(&file.output_filename)) else {
        return crate::queuesubsys_host::FC_UNKNOWN;
    };
    let mut head = [0u8; 8];
    if f.read_exact(&mut head).is_err() {
        return crate::queuesubsys_host::FC_UNKNOWN;
    }
    let Some(fc) = first_content_of_head(&head) else {
        return crate::queuesubsys_host::FC_UNKNOWN;
    };
    file.first_content = fc;
    host.file_set_int(
        file.ptr,
        crate::queuesubsys_host::FILE_INT_FIRST_CONTENT,
        fc,
    );
    fc
}

#[cfg(unix)]
pub(crate) fn register_lead_failure_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    file: &mut crate::queuesubsys_host::FileSnap,
    art: &crate::queuesubsys_host::ArticleSnap,
) -> bool {
    let mut lead = lead_state_of(file);
    let rotated = lead.register_failure(
        art.dupe_fallback_round,
        art.dupe_lead_snapshot,
        art.dupe_donor_count,
        art.dupe_next_lead,
    );
    file.dupe_lead_donor_id = lead.donor_id;
    host.file_set_int(
        file.ptr,
        crate::queuesubsys_host::FILE_INT_DUPE_LEAD_DONOR_ID,
        lead.donor_id,
    );
    store_lead_streak(host, file, lead);
    rotated
}

#[cfg(unix)]
fn lead_state_of(file: &crate::queuesubsys_host::FileSnap) -> LeadState {
    LeadState {
        donor_id: file.dupe_lead_donor_id,
        failures: file.dupe_lead_failures,
        switches: file.dupe_lead_switches,
    }
}

/// Saves the lead's failure streak and switch count to the file and its snapshot.
#[cfg(unix)]
fn store_lead_streak(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    file: &mut crate::queuesubsys_host::FileSnap,
    lead: LeadState,
) {
    file.dupe_lead_failures = lead.failures;
    file.dupe_lead_switches = lead.switches;
    host.file_set_int(
        file.ptr,
        crate::queuesubsys_host::FILE_INT_DUPE_LEAD_FAILURES,
        lead.failures,
    );
    host.file_set_int(
        file.ptr,
        crate::queuesubsys_host::FILE_INT_DUPE_LEAD_SWITCHES,
        lead.switches,
    );
}

#[cfg(unix)]
pub(crate) fn register_lead_success_at(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    file: &mut crate::queuesubsys_host::FileSnap,
    articles_len: usize,
    art_idx: usize,
    art: &crate::queuesubsys_host::ArticleSnap,
) {
    if art_idx >= articles_len {
        return;
    }
    if art.dupe_fallback_round != 1
        || art.dupe_lead_snapshot <= 0
        || art.dupe_lead_snapshot != file.dupe_lead_donor_id
    {
        return;
    }
    let exp_off = expected_segment_offset_at(host, file.ptr, articles_len, art_idx, art);
    let exp_end = expected_segment_end_at(
        host,
        file.ptr,
        articles_len,
        art_idx,
        art,
        file.decoded_file_size,
    );
    let mut lead = lead_state_of(file);
    lead.register_success(art.dupe_fallback_round, art.dupe_lead_snapshot, exp_off, exp_end);
    store_lead_streak(host, file, lead);
}

#[cfg(unix)]
pub(crate) fn twin_identity_of(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb: &crate::queuesubsys_host::NzbSnap,
) -> Vec<u8> {
    let files_param = host.nzb_get_param(nzb.ptr, b"DupeFiles");
    let posting = nzb.full_content_hash.to_string();
    crate::twin::format_identity(files_param.as_deref().unwrap_or(b""), posting.as_bytes())
}

#[cfg(unix)]
pub(crate) fn collect_donors_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    dq_ptr: usize,
    nzb: &crate::queuesubsys_host::NzbSnap,
    qdir: &[u8],
) -> Vec<crate::queuesubsys_host::NzbSnap> {
    let mut donors = Vec::new();
    if dq_ptr == 0 {
        return donors;
    }
    let qlen = host.queue_len(dq_ptr);
    for i in 0..qlen {
        let q_ptr = host.queue_at(dq_ptr, i);
        if q_ptr.is_none() || q_ptr == nzb.ptr {
            continue;
        }
        let q = host.nzb_snap(q_ptr, false);
        if q.kind == crate::queuesubsys_host::NK_NZB
            && q.dupe_mode != DupeMode::Force
            && crate::dupecoord::same_name_or_key(&q.name, &q.dupe_key, &nzb.name, &nzb.dupe_key)
        {
            donors.push(q);
        }
    }

    let hlen = host.history_len(dq_ptr);
    for i in 0..hlen {
        let hi = host.history_at(dq_ptr, i);
        if hi.kind == crate::queuesubsys_host::HK_NZB && hi.nzb().is_some() {
            let hn = host.nzb_snap(hi.nzb(), false);
            if hn.dupe_mode != DupeMode::Force
                && crate::dupecoord::same_name_or_key(
                    &hn.name,
                    &hn.dupe_key,
                    &nzb.name,
                    &nzb.dupe_key,
                )
            {
                donors.push(hn);
            }
        }
    }

    let own_identity = twin_identity_of(host, nzb);
    let mut twin_ptrs = BTreeSet::new();
    if !own_identity.is_empty() {
        for donor in &donors {
            if nzb.full_content_hash > 0 && nzb.full_content_hash == donor.full_content_hash {
                continue;
            }
            let donor_identity = twin_identity_of(host, donor);
            if !donor_identity.is_empty() {
                let kind = crate::twin::store_kind_dir(
                    qdir,
                    nzb.id,
                    &own_identity,
                    donor.id,
                    &donor_identity,
                );
                if kind.starts_with(b"twin") {
                    twin_ptrs.insert(donor.ptr);
                }
            }
        }
    }

    let ranks: std::collections::HashMap<NzbRef, DonorRank> = donors
        .iter()
        .map(|d| {
            let rank = DonorRank {
                twin: twin_ptrs.contains(&d.ptr),
                kind: crate::donorkind::DonorKind::from_param(
                    host.nzb_get_param(d.ptr, crate::donorkind::KIND_PARAM)
                        .as_deref(),
                ),
                alive_permille: crate::dupecoord::alive_permille_host(host, d.ptr),
                score: d.dupe_score,
                id: d.id,
            };
            (d.ptr, rank)
        })
        .collect();
    donors.sort_by(|d1, d2| compare_donor_ranks(&ranks[&d1.ptr], &ranks[&d2.ptr]));

    donors
}

#[cfg(unix)]
fn nzb_filename_of_host(
    cache: &mut DonorCacheState,
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    own_nzb: &crate::queuesubsys_host::NzbSnap,
    file_ptr: FileRef,
    articles_len: usize,
) -> Vec<u8> {
    if articles_len == 0 {
        return Vec::new();
    }
    let Some(parsed_own) = cache.get_parsed_donor(host, own_nzb, opts) else {
        return Vec::new();
    };
    let mut probed: Vec<Option<crate::queuesubsys_host::ArticleSnap>> = vec![None; articles_len];
    for own_file in &parsed_own.files {
        if own_file.article_parts.len() != articles_len
            || own_file.article_msg_ids.len() != articles_len
        {
            continue;
        }
        for i in 0..articles_len {
            let article = probed[i].get_or_insert_with(|| host.article_at(file_ptr, i));
            let msg_id = if !article.dupe_original_message_id.is_empty() {
                article.dupe_original_message_id.as_slice()
            } else {
                article.message_id.as_slice()
            };
            if own_file.article_parts[i] == article.part_number && !msg_id.is_empty() {
                if own_file.article_msg_ids[i].as_slice() == msg_id {
                    return own_file.filename.clone();
                }
                break;
            }
        }
    }
    Vec::new()
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn match_donor_file_parsed<'a>(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    qdir: &[u8],
    own_nzb: &crate::queuesubsys_host::NzbSnap,
    target_file: &crate::queuesubsys_host::FileSnap,
    target_parts: &[i32],
    target_sizes: &[i32],
    parsed_donor: &'a crate::articlefetcher::DonorParsedNzb,
    target_nzb_filename: &[u8],
    donor_nzb_id: i32,
    donor_print: &[u8],
    donor_par_set: &[u8],
    twin_only: bool,
) -> Option<&'a crate::articlefetcher::DonorParsedFile> {
    let own_identity = if own_nzb.ptr.is_some() {
        twin_identity_of(host, own_nzb)
    } else {
        Vec::new()
    };
    let par_target = file_is_par_snap(target_file)
        || target_file.first_content == crate::queuesubsys_host::FC_PAR2;
    if par_target {
        if donor_nzb_id == 0 || own_identity.is_empty() || donor_print.is_empty() {
            return None;
        }
        let kind =
            crate::twin::store_kind_dir(qdir, own_nzb.id, &own_identity, donor_nzb_id, donor_print);
        let own_set = host
            .nzb_get_param(own_nzb.ptr, crate::twin::PAR_SET_PARAM)
            .unwrap_or_default();
        if !twin_par_allowed(&kind, &own_set, donor_par_set) {
            return None;
        }
        let target = TwinParSpec {
            filename: &target_file.filename,
            alt_filename: target_nzb_filename,
            size: target_file.size,
            total_articles: target_file.total_articles,
            parts: target_parts,
            sizes: target_sizes,
        };
        let donors: Vec<TwinParSpec<'_>> = parsed_donor
            .files
            .iter()
            .map(|df| TwinParSpec {
                filename: &df.filename,
                alt_filename: b"",
                size: df.size,
                total_articles: df.total_articles,
                parts: &df.article_parts,
                sizes: &df.article_sizes,
            })
            .collect();
        return match_twin_par_file(&target, &donors).and_then(|i| parsed_donor.files.get(i));
    }
    let mut twin_allowed = false;
    if twin_only {
        let kind = if donor_nzb_id != 0 && !own_identity.is_empty() && !donor_print.is_empty() {
            crate::twin::store_kind_dir(qdir, own_nzb.id, &own_identity, donor_nzb_id, donor_print)
        } else {
            Vec::new()
        };
        twin_allowed = donor_nzb_id != 0
            && !own_identity.is_empty()
            && !donor_print.is_empty()
            && kind.starts_with(b"twin");
        if !twin_allowed {
            return None;
        }
    }
    let by_content = if donor_nzb_id != 0 && !own_identity.is_empty() && !donor_print.is_empty() {
        crate::twin::store_match_dir(
            qdir,
            own_nzb.id,
            &own_identity,
            &target_file.filename,
            target_nzb_filename,
            donor_nzb_id,
            donor_print,
        )
    } else {
        Vec::new()
    };

    let target_spec = DonorFileSpec {
        filename: &target_file.filename,
        subject: &target_file.subject,
        total_articles: target_file.total_articles,
        size: target_file.size,
        is_par_file: false,
        parts: target_parts,
        sizes: target_sizes,
    };

    let donor_specs: Vec<DonorFileSpec<'_>> = parsed_donor
        .files
        .iter()
        .map(|df| DonorFileSpec {
            filename: &df.filename,
            subject: &df.subject,
            total_articles: df.total_articles,
            size: df.size,
            is_par_file: is_par_file(df.par_file, 0, 1, false, &df.filename),
            parts: &df.article_parts,
            sizes: &df.article_sizes,
        })
        .collect();

    let idx = match_donor_file(
        &target_spec,
        target_nzb_filename,
        &by_content,
        twin_allowed,
        twin_only,
        &donor_specs,
    )?;
    parsed_donor.files.get(idx)
}

/// TwinCheck's par2 verdict between `nzb` and `donor` (`twin::store_kind_dir`): empty while
/// it has not compared their par2 lists (a list missing, or no par2 on one side, where only a
/// sample can prove a twin), so it may still prove one.
#[cfg(unix)]
fn par2_kind_of(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    qdir: &[u8],
    nzb: &crate::queuesubsys_host::NzbSnap,
    donor: &crate::queuesubsys_host::NzbSnap,
) -> Vec<u8> {
    let own = twin_identity_of(host, nzb);
    let theirs = twin_identity_of(host, donor);
    if own.is_empty() || theirs.is_empty() {
        return Vec::new();
    }
    crate::twin::store_kind_dir(qdir, nzb.id, &own, donor.id, &theirs)
}

/// Whether a donor is known not to be a twin: a sample with other bytes (or the same files cut
/// into other articles), a par2 verdict that is not a twin, or a TwinCheck label (`DupeKind`)
/// of another container (`alt`, `container`, `other`: from par2, a sample, the fleet intake's
/// read of the video, or a live borrow). A label set against an earlier primary may hide a
/// twin of this copy; that only costs a borrow, never lends wrong bytes.
fn ruled_out(
    relation: Option<crate::twinfields::SampleVerdict>,
    par2_kind: &[u8],
    label: &[u8],
) -> bool {
    use crate::twinfields::SampleVerdict;
    matches!(relation, Some(SampleVerdict::Alt | SampleVerdict::SameFiles))
        || (!par2_kind.is_empty() && !par2_kind.starts_with(b"twin"))
        || matches!(label.trim_ascii(), b"alt" | b"container" | b"other")
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn pin_sources_host(
    cache: &mut DonorCacheState,
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    dq_ptr: usize,
    nzb: &crate::queuesubsys_host::NzbSnap,
    file: &mut crate::queuesubsys_host::FileSnap,
    art: &mut crate::queuesubsys_host::ArticleSnap,
    twin_only: bool,
) -> i32 {
    let mut donors = collect_donors_host(host, dq_ptr, nzb, &opts.queue_dir);

    // VacateGhostLead
    if file.dupe_lead_donor_id != 0 {
        let lead_id = file.dupe_lead_donor_id;
        let barred = nzb.ptr.is_some() && host.nzb_donor_blocked(nzb.ptr, lead_id);
        let present = donors.iter().any(|d| d.id == lead_id);
        if barred || !present {
            file.dupe_lead_donor_id = 0;
            file.dupe_lead_failures = 0;
            file.dupe_lead_switches = 0;
            host.file_set_int(
                file.ptr,
                crate::queuesubsys_host::FILE_INT_DUPE_LEAD_DONOR_ID,
                0,
            );
            host.file_set_int(
                file.ptr,
                crate::queuesubsys_host::FILE_INT_DUPE_LEAD_FAILURES,
                0,
            );
            host.file_set_int(
                file.ptr,
                crate::queuesubsys_host::FILE_INT_DUPE_LEAD_SWITCHES,
                0,
            );
        }
    }

    if twin_only && file.dupe_lead_donor_id != 0 {
        let own_identity = twin_identity_of(host, nzb);
        let lead_id = file.dupe_lead_donor_id;
        let lead_identity = donors
            .iter()
            .find(|d| d.id == lead_id)
            .map(|d| twin_identity_of(host, d))
            .unwrap_or_default();
        let lead_kind = if !own_identity.is_empty() && !lead_identity.is_empty() {
            crate::twin::store_kind_dir(
                &opts.queue_dir,
                nzb.id,
                &own_identity,
                lead_id,
                &lead_identity,
            )
        } else {
            Vec::new()
        };
        if own_identity.is_empty() || lead_identity.is_empty() || !lead_kind.starts_with(b"twin") {
            file.dupe_lead_donor_id = 0;
            file.dupe_lead_failures = 0;
            file.dupe_lead_switches = 0;
            host.file_set_int(
                file.ptr,
                crate::queuesubsys_host::FILE_INT_DUPE_LEAD_DONOR_ID,
                0,
            );
            host.file_set_int(
                file.ptr,
                crate::queuesubsys_host::FILE_INT_DUPE_LEAD_FAILURES,
                0,
            );
            host.file_set_int(
                file.ptr,
                crate::queuesubsys_host::FILE_INT_DUPE_LEAD_SWITCHES,
                0,
            );
        }
    }

    rotate_to_lead(&mut donors, file.dupe_lead_donor_id, |d| d.id);

    let target_nzb_filename = if donors.is_empty() {
        Vec::new()
    } else {
        nzb_filename_of_host(cache, host, opts, nzb, file.ptr, file.articles_len)
    };

    let (target_parts, target_sizes) = if donors.is_empty() {
        (Vec::new(), Vec::new())
    } else {
        let hit = cache
            .file_parts_sizes
            .as_ref()
            .is_some_and(|c| c.0 == nzb.id && c.1 == file.id && c.2 == file.articles_len);
        if !hit {
            let mut parts = Vec::with_capacity(file.articles_len);
            let mut sizes = Vec::with_capacity(file.articles_len);
            for i in 0..file.articles_len {
                let a = host.article_at(file.ptr, i);
                parts.push(a.part_number);
                sizes.push(a.size);
            }
            cache.file_parts_sizes = Some((nzb.id, file.id, file.articles_len, parts, sizes));
        }
        let cached = cache.file_parts_sizes.as_ref().unwrap();
        (cached.3.clone(), cached.4.clone())
    };

    let part_number = art.part_number;
    let mut candidates: Vec<Vec<u8>> = Vec::new();
    let mut contributors: Vec<i32> = Vec::new();
    let mut same_posting = 0i32;
    let mut unparsed = 0i32;
    let mut unproven = 0i32;
    // unproven donors TwinCheck may still prove: no par2 verdict and no sample yet
    let mut pending = 0i32;
    // what TwinCheck sampled between this copy and each donor without par2:
    // a sampled twin lends like a twin, a re-RAR (the same files packed
    // again) lends its middle articles like a twin and never the first or
    // last article of a file, which hold the archive headers that differ
    let own_sampled = host
        .nzb_get_param(nzb.ptr, b"DupeSampled")
        .unwrap_or_default();
    let own_sampled_of = host
        .nzb_get_param(nzb.ptr, b"DupeSampledOf")
        .unwrap_or_default();
    let total_parts = if file.total_articles > 0 {
        file.total_articles
    } else {
        file.articles_len as i32
    };
    // a merged copy holds files that were never sampled: no relation
    let own_merged = nzb.queued_filename.contains(&b'|');
    let donor_samples: Vec<(Vec<u8>, Vec<u8>)> = donors
        .iter()
        .map(|d| {
            if own_merged || d.queued_filename.contains(&b'|') {
                return (Vec::new(), Vec::new());
            }
            (
                host.nzb_get_param(d.ptr, b"DupeSampled")
                    .unwrap_or_default(),
                host.nzb_get_param(d.ptr, b"DupeSampledOf")
                    .unwrap_or_default(),
            )
        })
        .collect();
    let own_sample = crate::twinfields::Sampled {
        id: nzb.id,
        sampled: if own_merged { b"" } else { &own_sampled },
        of: if own_merged { b"" } else { &own_sampled_of },
    };
    // TwinCheck samples against the fleet primary, which may be a proven twin
    // of this copy rather than this copy: twins share one identity here. A
    // merged copy proves nothing: a sample taken against it before the merge
    // saw only some of its files
    let merged_ids: BTreeSet<i32> = donors
        .iter()
        .filter(|d| d.queued_filename.contains(&b'|'))
        .map(|d| d.id)
        .chain(own_merged.then_some(nzb.id))
        .collect();
    let samples: Vec<crate::twinfields::Sampled<'_>> = std::iter::once(own_sample)
        .chain(donors.iter().zip(&donor_samples).map(|(donor, (sampled, of))| {
            crate::twinfields::Sampled {
                id: donor.id,
                sampled,
                of,
            }
        }))
        .collect();
    let mut twins = crate::twinfields::TwinClasses::from_samples(&samples, &merged_ids);
    let own_identity = twin_identity_of(host, nzb);
    for donor in &donors {
        if own_merged
            || donor.queued_filename.contains(&b'|')
            || own_identity.is_empty()
            || (nzb.full_content_hash > 0 && nzb.full_content_hash == donor.full_content_hash)
        {
            continue;
        }
        let donor_identity = twin_identity_of(host, donor);
        if !donor_identity.is_empty()
            && crate::twin::store_kind_dir(
                &opts.queue_dir,
                nzb.id,
                &own_identity,
                donor.id,
                &donor_identity,
            ) == b"twin"
        {
            // every file of both par2 sets the same; a near twin
            // ("twin:k/n") is no proof
            twins.join(nzb.id, donor.id);
        }
    }

    for (donor, (donor_sampled, donor_sampled_of)) in donors.iter().zip(&donor_samples) {
        if host.nzb_donor_blocked(nzb.ptr, donor.id) {
            continue;
        }
        if nzb.full_content_hash > 0 && nzb.full_content_hash == donor.full_content_hash {
            same_posting += 1;
            continue;
        }
        let donor_sample = crate::twinfields::Sampled {
            id: donor.id,
            sampled: donor_sampled,
            of: donor_sampled_of,
        };
        let relation = if merged_ids.contains(&nzb.id) || merged_ids.contains(&donor.id) {
            None
        } else {
            crate::twinfields::sampled_relation(&own_sample, &donor_sample, &twins)
        };
        let lend = crate::twinfields::donor_lend(relation, &donor_sample, part_number, total_parts);
        let Some(donor_twin_only) = proof_required(lend, twin_only, part_number, total_parts)
        else {
            continue;
        };
        // a copy TwinCheck found not to be a twin (a sample with other bytes, or complete par2
        // lists that disagree) lends nothing one for one, not even a middle article
        let par2_kind = if lend == crate::twinfields::Lend::Default {
            par2_kind_of(host, &opts.queue_dir, nzb, donor)
        } else {
            Vec::new()
        };
        let ruled = lend == crate::twinfields::Lend::Default
            && ruled_out(
                relation,
                &par2_kind,
                &host.nzb_get_param(donor.ptr, b"DupeKind").unwrap_or_default(),
            );
        let donor_twin_only = donor_twin_only || ruled;
        if let Some(parsed_donor) = cache.get_parsed_donor(host, donor, opts) {
            let donor_identity = twin_identity_of(host, donor);
            let donor_par_set = host
                .nzb_get_param(donor.ptr, crate::twin::PAR_SET_PARAM)
                .unwrap_or_default();
            let matched = |twin_only: bool| {
                match_donor_file_parsed(
                    host,
                    &opts.queue_dir,
                    nzb,
                    file,
                    &target_parts,
                    &target_sizes,
                    &parsed_donor,
                    &target_nzb_filename,
                    donor.id,
                    &donor_identity,
                    &donor_par_set,
                    twin_only,
                )
            };
            let found = matched(donor_twin_only);
            if found.is_none() && donor_twin_only && !twin_only && matched(false).is_some() {
                // the same name and article layout, but not proven the same post (yet)
                unproven += 1;
                if !ruled && relation.is_none() && par2_kind.is_empty() {
                    pending += 1;
                }
            }
            if let Some(df) = found {
                let mut found_msg: Option<&[u8]> = None;
                for (j, &part) in df.article_parts.iter().enumerate() {
                    if part == part_number {
                        if let Some(m) = df.article_msg_ids.get(j) {
                            if !m.is_empty() {
                                found_msg = Some(m.as_slice());
                                break;
                            }
                        }
                    }
                }
                if let Some(msg_id) = found_msg {
                    if !candidates.iter().any(|c| c.as_slice() == msg_id) {
                        candidates.push(msg_id.to_vec());
                        contributors.push(donor.id);
                    }
                }
            }
        } else {
            unparsed += 1;
        }
    }

    if !twin_only && candidates.is_empty() && !donors.is_empty() && !file.dupe_no_source_logged {
        file.dupe_no_source_logged = true;
        host.file_set_int(
            file.ptr,
            crate::queuesubsys_host::FILE_INT_DUPE_NO_SOURCE_LOGGED,
            1,
        );
        let nzb_name_disp: &[u8] = if target_nzb_filename.is_empty() {
            b"unknown"
        } else {
            &target_nzb_filename
        };
        let mut msg = b"No duplicate source for ".to_vec();
        msg.extend_from_slice(&file.filename);
        msg.extend_from_slice(
            format!(
                " [{}]: {} duplicate(s), {} same posting, {} without readable nzb-file, {} matching by name and layout but not proven twins, none with a matching file (nzb name: ",
                part_number,
                donors.len(),
                same_posting,
                unparsed,
                unproven
            )
            .as_bytes(),
        );
        msg.extend_from_slice(nzb_name_disp);
        msg.extend_from_slice(b"); not repeated for its other articles");
        host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_DETAIL, &msg);
    }

    // FinishPin
    let (lead_snapshot, next_lead, donor_count, new_file_lead) =
        compute_pin_lead_state(&contributors, file.dupe_lead_donor_id);
    file.dupe_lead_donor_id = new_file_lead;
    host.file_set_int(
        file.ptr,
        crate::queuesubsys_host::FILE_INT_DUPE_LEAD_DONOR_ID,
        new_file_lead,
    );

    let sources_empty = candidates.is_empty();
    let append_primary = file.dupe_cutover && !candidates.is_empty();
    let mut sources = candidates;
    if append_primary {
        sources.push(art.dupe_original_message_id.clone());
    }
    art.dupe_lead_snapshot = lead_snapshot;
    art.dupe_next_lead = next_lead;
    art.dupe_donor_count = donor_count;
    host.article_store_pin(
        art.ptr,
        lead_snapshot,
        next_lead,
        donor_count,
        &sources,
        &contributors,
    );
    if sources_empty { pending } else { 0 }
}

/// Holds a failed article whose only donors match it by name and layout without proof, while
/// TwinCheck may still prove them (`pending` of them), instead of failing it: no picker hands it
/// out until TwinCheck learns something or [`PROOF_HOLD_SEC`] after its first failure. It is
/// then fetched again and, failing again, borrowed from a donor proven by then or left to the
/// repair paths. TwinCheck is nudged to run now. False once the hold's time is up.
#[cfg(unix)]
fn hold_for_proof_host(
    host: &crate::queuesubsys_host::QueueSubsysHost,
    nzb: &crate::queuesubsys_host::NzbSnap,
    file: &crate::queuesubsys_host::FileSnap,
    art: &crate::queuesubsys_host::ArticleSnap,
    pending: i32,
    gen: u64,
) -> bool {
    let (deadline, _) = host.article_proof_hold(art.ptr);
    let now = mono_now_sec();
    let Some(until) = hold_deadline(deadline, now) else {
        return false;
    };
    host.article_edit(
        art.ptr,
        crate::qarticle::ArticleEdit::ProofHold { deadline: until, gen },
    );
    if deadline == 0 {
        let mut msg = b"Holding ".to_vec();
        msg.extend_from_slice(&file.filename);
        msg.extend_from_slice(
            format!(
                " [{}] for up to {} s: {} duplicate(s) match it by name and layout but are not proven twins yet; TwinCheck is asked to prove them",
                art.part_number,
                until - now,
                pending
            )
            .as_bytes(),
        );
        host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_DETAIL, &msg);
    }
    crate::twin::nudge_and_wake_active();
    true
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn try_fallback_host(
    cache: &mut DonorCacheState,
    host: &crate::queuesubsys_host::QueueSubsysHost,
    opts: &crate::queuesubsys_host::GlobalOptsSnap,
    dq_ptr: usize,
    nzb: &mut crate::queuesubsys_host::NzbSnap,
    file: &mut crate::queuesubsys_host::FileSnap,
    art_idx: usize,
    art: &mut crate::queuesubsys_host::ArticleSnap,
) -> bool {
    if art_idx >= file.articles_len {
        return false;
    }
    if opts.dupe_article_fallback == crate::queuesubsys_host::DAF_NONE || opts.raw_article {
        return false;
    }

    let content = first_content_host(host, file);
    // a par2-file borrows only from a proven twin with the same par2 set:
    // its volumes are the same bytes, article for article, and give live par
    // the recovery blocks this copy lost (see `match_twin_par_file`)
    let twin_par = file_is_par_snap(file) || content == crate::queuesubsys_host::FC_PAR2;
    if !check_try_preconditions(
        opts.dupe_article_fallback,
        crate::queuesubsys_host::DAF_NONE,
        opts.raw_article,
        false,
        if twin_par {
            crate::queuesubsys_host::FC_OTHER
        } else {
            content
        },
        crate::queuesubsys_host::FC_PAR2,
        crate::queuesubsys_host::FC_UNKNOWN,
        art.part_number,
        &file.filename,
        file.deleted,
        nzb.deleting,
        nzb.parking,
        nzb.delete_status,
        nzb.dupe_mode,
    ) {
        return false;
    }

    if !has_par2_host(host, nzb) {
        if !nzb.dupe_no_par_noted {
            nzb.dupe_no_par_noted = true;
            host.nzb_set_int(
                nzb.ptr,
                crate::queuesubsys_host::NZB_INT_DUPE_NO_PAR_NOTED,
                1,
            );
            let mut msg = b"Not borrowing articles of ".to_vec();
            msg.extend_from_slice(&nzb.name);
            msg.extend_from_slice(b" from duplicates: it has no par2 files to check them");
            host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_INFO, &msg);
        }
        return false;
    }

    let mut defer = false;
    if opts.dupe_article_fallback >= crate::queuesubsys_host::DAF_STREAM && !twin_par {
        let par_defer = opts.par_check != crate::queuesubsys_host::PC_MANUAL
            && should_defer_to_par_snap(host, nzb);
        let damage = if par_defer {
            par_damage_judge_host(host, nzb)
        } else {
            ParDamageVerdict::default()
        };
        // Option DupeBorrowFirst: a missing article is fetched from a duplicate right away
        // (a few MB, no repair pass); the par2 set stays the final check. Names are still
        // unknown while direct rename runs, so that case keeps deferring.
        let rename_pending =
            nzb.direct_rename_status == DirectRenameStatus::Running && !nzb.all_first;
        defer = par_defer
            && (rename_pending || !crate::options::dupe_borrow_first())
            && art.part_number != 1
            && nzb.dupe_par_defer_state != crate::queuesubsys_host::DP_LIFTED
            && !par_cannot_cover_snap(nzb, true)
            && !damage.certain()
            && !damage.projected();
        if par_defer && !defer && art.part_number != 1 {
            if nzb.dupe_par_defer_state == crate::queuesubsys_host::DP_DEFERRED {
                let mut msg = b"Damage of ".to_vec();
                msg.extend_from_slice(&nzb.name);
                msg.extend_from_slice(
                    b" exceeds its par2 recovery data (or will, judged by the articles tried so far), recovering missing articles from duplicates",
                );
                host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_INFO, &msg);
            }
            nzb.dupe_par_defer_state = crate::queuesubsys_host::DP_LIFTED;
            host.nzb_set_int(
                nzb.ptr,
                crate::queuesubsys_host::NZB_INT_DUPE_PAR_DEFER_STATE,
                crate::queuesubsys_host::DP_LIFTED,
            );
        }
    }

    let mut round = art.dupe_fallback_round;
    if defer {
        if round == 0 && dq_ptr == 0 {
            return false;
        }
        if round > 0 {
            let (_, source_donors) = host.article_pinned_sources(art.ptr);
            if source_donors.is_empty() {
                return false;
            }
        }
    }

    if art.dupe_original_message_id.is_empty() {
        let orig = art.message_id.clone();
        art.dupe_original_message_id = orig.clone();
        host.article_edit(
            art.ptr,
            crate::qarticle::ArticleEdit::OriginalMessageId(&orig),
        );
    }

    let mut proof_pending_donors = 0;
    // read before the donors are judged: a proof stored meanwhile releases the hold at once
    let gen_at_pin = proof_gen();
    if round == 0 {
        proof_pending_donors =
            pin_sources_host(cache, host, opts, dq_ptr, nzb, file, art, defer || twin_par);
    } else if round == 1 && register_lead_failure_host(host, file, art) {
        let mut msg = b"Switching lead duplicate collection for ".to_vec();
        msg.extend_from_slice(&file.filename);
        msg.extend_from_slice(b" (the lead duplicate is missing many articles)");
        host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_INFO, &msg);
    }

    let (sources, source_donors) = host.article_pinned_sources(art.ptr);
    let pinned_round = round;
    while round >= 0
        && (round as usize) < sources.len()
        && (round as usize) < source_donors.len()
        && host.nzb_donor_blocked(nzb.ptr, source_donors[round as usize])
    {
        round += 1;
    }

    if round < 0 || (round as usize) >= sources.len() {
        if !defer
            && !twin_par
            && opts.dupe_check
            && pinned_round == 0
            && !art.dupe_proactive
            && proof_pending_donors > 0
            && hold_for_proof_host(host, nzb, file, art, proof_pending_donors, gen_at_pin)
        {
            return true;
        }
        if defer {
            if !art.dupe_proactive
                && nzb.dupe_par_defer_state == crate::queuesubsys_host::DP_NONE
                && dq_ptr != 0
                && !collect_donors_host(host, dq_ptr, nzb, &opts.queue_dir).is_empty()
            {
                nzb.dupe_par_defer_state = crate::queuesubsys_host::DP_DEFERRED;
                host.nzb_set_int(
                    nzb.ptr,
                    crate::queuesubsys_host::NZB_INT_DUPE_PAR_DEFER_STATE,
                    crate::queuesubsys_host::DP_DEFERRED,
                );
                let mut msg = b"Deferring duplicate recovery for ".to_vec();
                msg.extend_from_slice(&nzb.name);
                msg.extend_from_slice(b" to par-check (its par2 files may cover the damage)");
                host.nzb_print_message(nzb.ptr, crate::queuesubsys_host::MK_INFO, &msg);
            }
            if pinned_round > 0 && !art.dupe_original_message_id.is_empty() {
                let orig = art.dupe_original_message_id.clone();
                art.message_id = orig.clone();
                host.article_edit(art.ptr, crate::qarticle::ArticleEdit::MessageId(&orig));
            }
        } else if pinned_round == 0 && !art.dupe_proactive && !twin_par {
            // a par2 article no twin can lend is no data lost: it never
            // counts toward failover or parking
            nzb.dupe_unsourced_articles += 1;
            host.nzb_set_int(
                nzb.ptr,
                crate::queuesubsys_host::NZB_INT_DUPE_UNSOURCED_ARTICLES,
                nzb.dupe_unsourced_articles,
            );
        } else if !art.dupe_original_message_id.is_empty() {
            let orig = art.dupe_original_message_id.clone();
            art.message_id = orig.clone();
            host.article_edit(art.ptr, crate::qarticle::ArticleEdit::MessageId(&orig));
        }
        return false;
    }

    if pinned_round == 0 && !art.dupe_proactive {
        file.dupe_attempted_articles += 1;
        nzb.dupe_attempted_articles += 1;
        host.file_set_int(
            file.ptr,
            crate::queuesubsys_host::FILE_INT_DUPE_ATTEMPTED_ARTICLES,
            file.dupe_attempted_articles,
        );
        host.nzb_set_int(
            nzb.ptr,
            crate::queuesubsys_host::NZB_INT_DUPE_ATTEMPTED_ARTICLES,
            nzb.dupe_attempted_articles,
        );
    }

    let exp_off = expected_segment_offset_at(host, file.ptr, file.articles_len, art_idx, art);
    let exp_end = expected_segment_end_at(
        host,
        file.ptr,
        file.articles_len,
        art_idx,
        art,
        file.decoded_file_size,
    );
    // the article stores an unknown bound as -1
    host.article_edit(
        art.ptr,
        crate::qarticle::ArticleEdit::ExpectedRange {
            offset: exp_off.unwrap_or(-1),
            end: exp_end.unwrap_or(-1),
        },
    );

    let chosen = sources[round as usize].clone();
    art.message_id = chosen.clone();
    art.dupe_fallback_round = round + 1;
    host.article_edit(art.ptr, crate::qarticle::ArticleEdit::MessageId(&chosen));
    host.article_edit(
        art.ptr,
        crate::qarticle::ArticleEdit::FallbackRound(round + 1),
    );
    true
}

#[cfg(unix)]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copy_twincheck_found_no_twin_lends_no_article() {
        use crate::twinfields::SampleVerdict;
        assert!(!ruled_out(None, b"", b""));
        assert!(!ruled_out(None, b"twin", b""));
        assert!(!ruled_out(None, b"twin:5/6", b"twin"));
        assert!(ruled_out(None, b"alt", b""));
        assert!(ruled_out(Some(SampleVerdict::Alt), b"", b""));
        assert!(ruled_out(Some(SampleVerdict::SameFiles), b"", b""));
        assert!(!ruled_out(Some(SampleVerdict::Twin), b"", b""));
        // TwinCheck's label of another container rules a copy out too
        assert!(ruled_out(None, b"", b"alt"));
        assert!(ruled_out(None, b"", b"container"));
        assert!(ruled_out(None, b"", b"other "));
        assert!(!ruled_out(None, b"", b"twin:3/4"));
    }

    #[test]
    fn a_hold_ends_at_its_deadline_or_when_twincheck_learns_something() {
        assert!(!hold_active_at(0, 1, 100, 1));
        assert!(hold_active_at(120, 1, 100, 1));
        assert!(!hold_active_at(120, 1, 120, 1));
        assert!(!hold_active_at(120, 1, 100, 2));
        // a first hold runs PROOF_HOLD_SEC; a renewed one keeps its deadline; then it is over
        assert_eq!(hold_deadline(0, 100), Some(100 + PROOF_HOLD_SEC));
        assert_eq!(hold_deadline(115, 105), Some(115));
        assert_eq!(hold_deadline(115, 115), None);
    }

    /// Soak r0002 (c03, a re-RAR): the last volume's first article was lent one for one by a
    /// copy that only shared its name and article layout, before c03's par2 list was in, and
    /// held other header bytes. Without a sampled relation a header article comes only from a
    /// proven twin (par2 lists agree, this file matched in them); a re-RAR never lends one.
    #[test]
    fn a_donor_lends_one_for_one_only_when_proven() {
        use crate::twinfields::{lend_rule, Lend, SampleVerdict};
        // no relation: proof is needed for the header articles (first, last, last eighth)
        assert_eq!(proof_required(Lend::Default, false, 1, 2), Some(true));
        assert_eq!(proof_required(Lend::Default, false, 2, 2), Some(true));
        assert_eq!(proof_required(Lend::Default, false, 2, 3), Some(false));
        assert_eq!(proof_required(Lend::Default, false, 7, 16), Some(false));
        assert_eq!(proof_required(Lend::Default, false, 13, 16), Some(false));
        assert_eq!(proof_required(Lend::Default, false, 14, 16), Some(true));
        assert_eq!(proof_required(Lend::Default, false, 3, 0), Some(true));
        assert_eq!(proof_required(Lend::LikeTwin, false, 1, 2), Some(false));
        assert_eq!(proof_required(Lend::Never, false, 2, 3), None);
        assert_eq!(proof_required(lend_rule(None, 1, 2), false, 1, 2), Some(true));
        let rerar = Some(SampleVerdict::Rerar { tail: 1 });
        assert_eq!(proof_required(lend_rule(rerar, 1, 2), false, 1, 2), None);
        assert_eq!(proof_required(lend_rule(rerar, 2, 2), false, 2, 2), None);
        assert_eq!(proof_required(lend_rule(rerar, 2, 3), false, 2, 3), Some(false));
        // while borrowing waits for par-check only proven twins lend, middle articles too
        assert_eq!(proof_required(Lend::Default, true, 2, 3), Some(true));
        assert_eq!(proof_required(Lend::LikeTwin, true, 2, 3), Some(false));
        // name and layout alone match, but as a proven-twin match nothing is lent without
        // this file's par2 entry
        let sizes = [400_000, 120_000];
        let parts = [1, 2];
        let spec = |name: &'static [u8]| DonorFileSpec {
            filename: name,
            subject: b"",
            total_articles: 2,
            size: 520_000,
            is_par_file: false,
            parts: &parts,
            sizes: &sizes,
        };
        let target = spec(b"Rel.part05.rar");
        let donors = [spec(b"Rel.part05.rar")];
        assert_eq!(match_donor_file(&target, b"", b"", false, false, &donors), Some(0));
        assert_eq!(match_donor_file(&target, b"", b"", true, true, &donors), None);
        assert_eq!(match_donor_file(&target, b"", b"-", true, true, &donors), None);
        assert_eq!(match_donor_file(&target, b"", b"Rel.part05.rar", true, true, &donors), Some(0));
    }

    /// prybar m0-dmg (#774): recovery volumes paused after their first article stay on disk
    /// as `<id>.out.tmp`, as long as the whole volume and zeros past that article. The damage
    /// judge's par2 listing scanned each of them whole for packets on every par2 completion
    /// (about 1 GB read on a 4 GiB set). They are skipped unread; the finished par2 files
    /// carry the same descriptions.
    #[test]
    fn par2_listing_never_scans_a_direct_write_file_still_downloading() {
        use par_rs::create::{build_set, SetOptions, VolumeScheme};
        let dir = std::env::temp_dir().join(format!("rustyget-par2-listing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let data: Vec<u8> = (0..64 * 1024u32).map(|i| (i * 7 + 3) as u8).collect();
        let built = build_set(
            "Rel",
            &[("Rel.part01.rar", &data)],
            &SetOptions {
                slice_size: 4096,
                recovery_blocks: 4,
                first_exponent: 0,
                volumes: VolumeScheme::Single,
                creator: "rustyget-test".to_string(),
                unicode_names: false,
                kernel: par_rs::Kernel::detect(),
            },
        )
        .unwrap();
        std::fs::write(dir.join("Rel.par2"), &built.index).unwrap();
        // A paused volume: its first article (a PAR2 packet) and 32 MiB of nothing after it.
        let (_, volume) = &built.volumes[0];
        let probe = &volume[..volume.len().min(2048)];
        let partial = std::fs::File::create(dir.join("47.out.tmp")).unwrap();
        std::io::Write::write_all(&mut &partial, probe).unwrap();
        partial.set_len(32 << 20).unwrap();
        drop(partial);
        let (sums, read) = load_par2_sums_counted(&dir);
        assert_eq!(sums.len(), 1);
        let sums = sums.values().next().unwrap();
        assert_eq!(sums.name, b"Rel.part01.rar");
        assert_eq!(sums.block_size, 4096);
        assert!(read <= built.index.len() as u64 + 8, "read {read} bytes");
        // A finished file named so is read as before.
        std::fs::rename(dir.join("47.out.tmp"), dir.join("47.out.tmp.par2")).unwrap();
        let (_, read) = load_par2_sums_counted(&dir);
        assert!(read > 32 << 20, "read {read} bytes");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Soak r0078p (S5): a proven twin's par2 volume was never borrowed, so
    /// live par had no recovery blocks. Only a twin with the same par2 set
    /// (same files, same set id) lends, and only the file of the same name
    /// and layout.
    #[test]
    fn a_twin_with_the_same_par2_set_lends_its_par2_volume() {
        let set = b"0123456789abcdef0123456789abcdef";
        assert!(twin_par_allowed(b"twin", set, set));
        // the same files in a par2 set of another block size: other volumes
        assert!(!twin_par_allowed(b"twin", set, b"fedcba9876543210fedcba9876543210"));
        assert!(!twin_par_allowed(b"twin", b"", b""));
        assert!(!twin_par_allowed(b"twin", set, b""));
        for kind in [&b"twin:3/4"[..], b"alt", b"container", b"other", b""] {
            assert!(!twin_par_allowed(kind, set, set));
        }

        let parts = [1, 2, 3];
        let sizes = [50_000, 50_000, 12_000];
        let other_sizes = [50_000, 50_000, 11_000];
        let spec = |filename: &'static [u8], sizes: &'static [i32]| TwinParSpec {
            filename,
            alt_filename: b"",
            size: sizes.iter().map(|&s| i64::from(s)).sum(),
            total_articles: 3,
            parts: &[1, 2, 3],
            sizes,
        };
        let target = TwinParSpec {
            filename: b"rel.vol00+04.par2",
            alt_filename: b"",
            size: 112_000,
            total_articles: 3,
            parts: &parts,
            sizes: &sizes,
        };
        const S: &[i32] = &[50_000, 50_000, 12_000];
        const O: &[i32] = &[50_000, 50_000, 11_000];
        assert_eq!(other_sizes, O);
        let donors = [
            spec(b"rel.par2", O),
            spec(b"rel.vol04+04.par2", S),
            spec(b"REL.VOL00+04.PAR2", S),
        ];
        assert_eq!(match_twin_par_file(&target, &donors), Some(2));
        // the same name in another layout is not this file
        assert_eq!(match_twin_par_file(&target, &[spec(b"rel.vol00+04.par2", O)]), None);
        // another volume of the same layout holds other blocks
        assert_eq!(match_twin_par_file(&target, &[spec(b"rel.vol04+04.par2", S)]), None);
        // two candidates: none
        assert_eq!(
            match_twin_par_file(&target, &[spec(b"rel.vol00+04.par2", S), spec(b"Rel.vol00+04.par2", S)]),
            None
        );
    }

    #[test]
    fn par_index_name_is_the_par2_without_volume_blocks() {
        // the index a resumed download fetches first; its volumes keep their place
        assert!(is_par_index_name(b"rel.par2", true));
        assert!(is_par_index_name(b"Show.S01E01.PAR2", true));
        assert!(is_par_index_name(b"rel.par2.1", false));
        assert!(!is_par_index_name(b"rel.vol0+3.par2", true));
        assert!(!is_par_index_name(b"rel.vol07+08.PAR2", true));
        assert!(!is_par_index_name(b"rel.vol00-01.par2", true));
        assert!(!is_par_index_name(b"data0.bin", true));
        assert!(!is_par_index_name(b"movie.part01.rar", false));
    }

    #[test]
    fn test_par_cannot_cover() {
        // No data failed -> false
        assert!(!par_cannot_cover(100, 0, 0, 1000, 0, 2000, 50, 0, false));
        // Direct data_failed > par_available -> true
        assert!(par_cannot_cover(100, 20, 110, 500, 0, 2000, 10, 2, false));
        // Below ProjectionSample (200) -> false
        assert!(!par_cannot_cover(200, 0, 50, 150, 0, 1200, 150, 49, false));
        // Above ProjectionSample (200): 21% failure rate vs 20% par2 -> true
        assert!(par_cannot_cover(200, 0, 42, 158, 0, 1200, 192, 8, false));
        // Edge margin (50 per mille = 5%) triggers when with_margin = true
        assert!(!par_cannot_cover(200, 0, 35, 165, 0, 1200, 192, 8, false));
        assert!(par_cannot_cover(200, 0, 35, 165, 0, 1200, 192, 8, true));
    }

    #[test]
    fn test_has_extension() {
        assert!(has_extension(b"video.mkv"));
        assert!(has_extension(b"archive.7z.001"));
        assert!(has_extension(b"part.r00"));
        assert!(!has_extension(b".hidden"));
        assert!(!has_extension(b"noext"));
        assert!(!has_extension(b"file.toolong"));
        assert!(!has_extension(b"file.a_b"));
    }

    #[test]
    fn test_declared_parts() {
        assert_eq!(
            declared_parts(b"release [01/25] - \"vol1.rar\" yEnc (1/30)"),
            30
        );
        assert_eq!(declared_parts(b"(1/10) (5/42)"), 42);
        assert_eq!(declared_parts(b"obfuscated subject without parens"), 0);
        assert_eq!(declared_parts(b"(1/0) (-1/10) (1/10x)"), 0);
    }

    #[test]
    fn test_steps_hash_and_match() {
        let a = [
            700000, 700120, 699980, 700050, 700010, 699900, 700040, 500000,
        ];
        let b = [
            700050, 700170, 700030, 700100, 700060, 699950, 700090, 500050,
        ];
        let flat = [
            700000, 700000, 700000, 700000, 700000, 700000, 700000, 500000,
        ];
        assert_ne!(article_size_steps_hash(&a), 0);
        assert_eq!(article_size_steps_hash(&a), article_size_steps_hash(&b));
        assert!(article_size_steps_match(&a, &b));
        assert_eq!(article_size_steps_hash(&flat), 0);
        assert!(!article_size_steps_match(&flat, &flat));
    }

    #[test]
    fn test_structure_matches_exact_and_gapped() {
        let parts_full = [1, 2, 3, 4];
        let sizes_full = [1000, 1000, 1000, 500];
        assert!(structure_matches(
            b"file (1/4)",
            4,
            3500,
            &parts_full,
            &sizes_full,
            b"donor (1/4)",
            4,
            3500,
            &parts_full,
            &sizes_full,
        ));
        // Target missing 1 interior segment
        let parts_gap = [1, 3, 4];
        let sizes_gap = [1000, 1000, 500];
        assert!(structure_matches(
            b"file (1/4)",
            4,
            3500,
            &parts_gap,
            &sizes_gap,
            b"donor (1/4)",
            4,
            3500,
            &parts_full,
            &sizes_full,
        ));
        // Conflicting declared part counts rejected
        assert!(!structure_matches(
            b"file (1/29)",
            4,
            3500,
            &parts_full,
            &sizes_full,
            b"donor (1/30)",
            4,
            3500,
            &parts_full,
            &sizes_full,
        ));
    }

    #[test]
    fn test_first_untiled_article() {
        let tiled = [
            NzbgetRsArticleGeom {
                part_number: 1,
                status: ARTICLE_STATUS_FINISHED,
                segment_offset: 0,
                segment_size: 100,
                fallback_round: 0,
            },
            NzbgetRsArticleGeom {
                part_number: 2,
                status: ARTICLE_STATUS_FINISHED,
                segment_offset: 100,
                segment_size: 100,
                fallback_round: 1,
            },
        ];
        assert_eq!(first_untiled_article(&tiled, 200), None);

        // Borrowed article at index 0 decoded short, leaving a gap before own article at index 1
        let short_borrowed = [
            NzbgetRsArticleGeom {
                part_number: 1,
                status: ARTICLE_STATUS_FINISHED,
                segment_offset: 0,
                segment_size: 90,
                fallback_round: 1,
            },
            NzbgetRsArticleGeom {
                part_number: 2,
                status: ARTICLE_STATUS_FINISHED,
                segment_offset: 100,
                segment_size: 100,
                fallback_round: 0,
            },
        ];
        assert_eq!(first_untiled_article(&short_borrowed, 200), Some(0));
    }

    #[test]
    fn test_blocks_touched_and_project_par_damage() {
        let holes = [
            NzbgetRsByteRange {
                offset: 0,
                size: 100,
            },
            NzbgetRsByteRange {
                offset: 50,
                size: 200,
            },
            NzbgetRsByteRange {
                offset: 1000,
                size: 10,
            },
        ];
        assert_eq!(blocks_touched(&holes, 100), 4);

        let (proj, certain, projected) = project_par_damage(true, 10, 8, 500, 1000);
        assert_eq!(proj, 20);
        assert!(certain);
        assert!(projected);
    }

    #[test]
    fn test_dupe_probe_and_server_pool() {

        let servers = [
            NzbgetRsServerNormInput {
                level: 2,
                active: 1,
                max_connections: 4,
            },
            NzbgetRsServerNormInput {
                level: 0,
                active: 0,
                max_connections: 0,
            },
            NzbgetRsServerNormInput {
                level: 5,
                active: 0,
                max_connections: 4,
            },
        ];
        let mut sorted = [0usize; 3];
        let mut norm = [0i32; 3];
        let max_norm = server_pool_normalize_levels(&servers, &mut sorted, &mut norm);
        assert_eq!(max_norm, 1);
        assert_eq!(norm, [1, 0, -1]);
    }

    #[test]
    fn test_article_fetcher_and_downloader_helpers() {
        let mut raw = 0i64;
        assert!(article_fetch_add_raw_bytes(&mut raw, 1024));
        assert!(article_fetch_header_within_limit(raw, false));
        let mut dec = 0i64;
        assert!(article_fetch_add_decoded_bytes(&mut dec, 100, 1, 100, 1000));
        assert!(!article_fetch_add_decoded_bytes(&mut dec, 1, 1, 100, 1000));

        assert_eq!(
            article_downloader_check_response(Some(b"222 body"), false),
            AD_FINISHED
        );
        assert_eq!(
            article_downloader_check_response(Some(b"451 no such"), false),
            AD_NOT_FOUND
        );
        assert_eq!(
            article_downloader_check_response(Some(b"222 body"), true),
            AD_CONNECT_ERROR
        );

        // ArticleResponsesTellMissingFromTemporary
        assert_eq!(
            article_downloader_classify_response(b"222 body follows"),
            AD_FINISHED
        );
        assert_eq!(
            article_downloader_classify_response(b"430 no such article"),
            AD_NOT_FOUND
        );
        assert_eq!(
            article_downloader_classify_response(b"423 no such article number"),
            AD_NOT_FOUND
        );
        assert_eq!(
            article_downloader_classify_response(b"411 no such group"),
            AD_NOT_FOUND
        );
        assert_eq!(
            article_downloader_classify_response(b"451 no such article"),
            AD_NOT_FOUND
        );
        for response in [
            &b"480 authentication required"[..],
            &b"481 authentication failed"[..],
            &b"482 out of sequence"[..],
            &b"502 access denied"[..],
            &b"503 temporarily unavailable"[..],
        ] {
            assert_eq!(
                article_downloader_classify_response(response),
                AD_TRANSIENT_ERROR
            );
        }
        assert_eq!(
            article_downloader_classify_response(b"436 Connection unavailable"),
            AD_TRANSIENT_ERROR
        );
        assert_eq!(
            article_downloader_classify_response(b"430 backend pool exhausted"),
            AD_TRANSIENT_ERROR
        );
        assert_eq!(
            article_downloader_classify_response(b"400 service discontinued"),
            AD_CONNECT_ERROR
        );
        assert_eq!(
            article_downloader_classify_response(b"500 command not recognized"),
            AD_FAILED
        );

        assert_eq!(
            article_downloader_validate_yenc(101, 200, 1000, 1000, 1, Some(100), Some(200)),
            Ok((100, 100))
        );
        assert_eq!(
            article_downloader_validate_yenc(101, 200, 1000, 999, 1, Some(100), Some(200)),
            Err(YencRangeError::FileSizeMismatch)
        );
        assert_eq!(
            article_downloader_validate_yenc(101, 200, 1000, 1000, 1, Some(90), Some(200)),
            Err(YencRangeError::OffsetMismatch)
        );
        assert_eq!(
            article_downloader_validate_yenc(101, 200, 1000, 1000, 1, Some(100), Some(201)),
            Err(YencRangeError::EndMismatch)
        );
        assert_eq!(
            article_downloader_validate_yenc(101, 200, 1000, 1000, 1, None, None),
            Ok((100, 100))
        );
        assert_eq!(
            article_downloader_validate_yenc(0, 200, 1000, 1000, 0, None, None),
            Err(YencRangeError::MissingBounds)
        );
        assert_eq!(
            article_downloader_validate_yenc(101, 2000, 1000, 1000, 0, None, None),
            Err(YencRangeError::Malformed)
        );
    }

    #[test]
    fn test_consolidated_dupe_fallback_domain_functions() {
        assert!(is_par_file(false, 0, 2, true, b"caf\xe9.PAR2"));
        assert!(!is_par_file(false, 0, 2, false, b"caf\xe9.PAR2"));

        assert!(check_try_preconditions(
            1,
            0,
            false,
            false,
            0,
            2,
            0,
            2,
            b"part01.rar",
            false,
            false,
            false,
            DeleteStatus::None,
            DupeMode::Score
        ));
        assert!(!check_try_preconditions(
            1,
            0,
            false,
            false,
            0,
            2,
            0,
            2,
            b"obfuscated",
            false,
            false,
            false,
            DeleteStatus::None,
            DupeMode::Score
        ));
        assert!(check_try_preconditions(
            1,
            0,
            false,
            false,
            0,
            2,
            0,
            1,
            b"obfuscated",
            false,
            false,
            false,
            DeleteStatus::None,
            DupeMode::Score
        ));

        assert_eq!(find_rotate_offset(&[10, 20, 30], 20), 1);
        assert_eq!(find_rotate_offset(&[10, 20, 30], 10), 0);
        assert_eq!(find_rotate_offset(&[10, 20, 30], 0), 0);

        assert_eq!(
            compute_pin_lead_state(&[11, 11, 22, 33], 0),
            (11, 22, 3, 11)
        );
        assert_eq!(compute_pin_lead_state(&[11], 99), (11, 0, 1, 99));

        assert!(should_vacate_ghost_lead(10, true, &[10, 20]));
        assert!(should_vacate_ghost_lead(30, false, &[10, 20]));
        assert!(!should_vacate_ghost_lead(10, false, &[10, 20]));
        assert!(is_twin_kind(b"fp1", b"fp2", b"twin 16/18"));
        assert!(!is_twin_kind(b"fp1", b"fp2", b"alt"));
        {
            use crate::donorkind::DonorKind as K;
            use std::cmp::Ordering::{Greater, Less};
            let r = |twin, kind, alive_permille, score, id| DonorRank {
                twin,
                kind,
                alive_permille,
                score,
                id,
            };
            // a twin beats a better-scored borrowable alt
            assert_eq!(
                compare_donor_ranks(
                    &r(true, K::Unknown, 500, 1, 9),
                    &r(false, K::Borrowable, 1000, 99, 1)
                ),
                Less
            );
            // twins by health before score
            assert_eq!(
                compare_donor_ranks(&r(true, K::Twin, 900, 1, 1), &r(true, K::Twin, 990, 0, 2)),
                Greater
            );
            // alts by kind before score
            assert_eq!(
                compare_donor_ranks(
                    &r(false, K::Borrowable, -1, 1, 1),
                    &r(false, K::Unborrowable, 1000, 99, 2)
                ),
                Less
            );
            assert_eq!(
                compare_donor_ranks(
                    &r(false, K::Unknown, -1, 1, 1),
                    &r(false, K::Unborrowable, -1, 99, 2)
                ),
                Less
            );
            // same kind: score, then id
            assert_eq!(
                compare_donor_ranks(
                    &r(false, K::Unknown, -1, 5, 2),
                    &r(false, K::Unknown, -1, 5, 1)
                ),
                Greater
            );
        }

        assert_eq!(content_name_match(b"Movie.rar", b"Movie.rar"), Some(NameMatch::Exact));
        assert_eq!(content_name_match(b"Movie.rar", b"movie.rar"), Some(NameMatch::CaseFolded));
        assert_eq!(content_name_match(b"Movie.rar", b"other.rar"), None);
        assert_eq!(single_named_match(&[], &[7]), Some(7));
        assert_eq!(single_named_match(&[3], &[7, 8]), Some(3));
        assert_eq!(single_named_match(&[3, 4], &[7]), None);
        assert!(is_donor_filename_match(
            b"obfuscated.bin",
            b"Movie.part01.rar",
            b"movie.part01.rar"
        ));
        assert_eq!(
            first_content_of_head(b"PAR2\0PKT"),
            Some(crate::queuesubsys_host::FC_PAR2)
        );
        assert_eq!(first_content_of_head(&[0; 8]), None);
        assert_eq!(first_content_of_head(b"Rar!\x1a\x07\x01\x00"), Some(crate::queuesubsys_host::FC_OTHER));
    }

    #[derive(Clone, Debug)]
    struct TestArticle {
        part_number: i32,
        size: i32,
        message_id: Vec<u8>,
        status: i32,
        segment_offset: i64,
        segment_size: i32,
        fallback_round: i32,
        lead_snapshot: i32,
        next_lead: i32,
        donor_count: i32,
        sources: Vec<Vec<u8>>,
        source_donors: Vec<i32>,
    }

    #[derive(Clone, Debug)]
    struct TestFile {
        filename: Vec<u8>,
        subject: Vec<u8>,
        size: i64,
        total_articles: i32,
        decoded_file_size: i64,
        par_file: bool,
        filename_confirmed: bool,
        first_content: i32,
        lead_donor_id: i32,
        lead_failures: i32,
        lead_switches: i32,
        articles: Vec<TestArticle>,
    }

    impl TestFile {
        fn build(filename: &[u8], parts: &[(i32, i32)], msg_id_prefix: &[u8]) -> Self {
            let mut size = 0i64;
            let mut articles = Vec::with_capacity(parts.len());
            for &(part_num, part_size) in parts {
                size += part_size as i64;
                let msg_id = format!(
                    "{}-{}@example.com",
                    String::from_utf8_lossy(msg_id_prefix),
                    part_num
                )
                .into_bytes();
                articles.push(TestArticle {
                    part_number: part_num,
                    size: part_size,
                    message_id: msg_id,
                    status: 0,
                    segment_offset: 0,
                    segment_size: 0,
                    fallback_round: 0,
                    lead_snapshot: 0,
                    next_lead: 0,
                    donor_count: 0,
                    sources: Vec::new(),
                    source_donors: Vec::new(),
                });
            }
            Self {
                filename: filename.to_vec(),
                subject: Vec::new(),
                size,
                total_articles: parts.len() as i32,
                decoded_file_size: 0,
                par_file: false,
                filename_confirmed: false,
                first_content: 0,
                lead_donor_id: 0,
                lead_failures: 0,
                lead_switches: 0,
                articles,
            }
        }

        fn is_par(&self) -> bool {
            is_par_file(
                self.par_file,
                self.first_content,
                1,
                self.filename_confirmed,
                &self.filename,
            )
        }

        fn parts_and_sizes(&self) -> (Vec<i32>, Vec<i32>) {
            let parts = self.articles.iter().map(|a| a.part_number).collect();
            let sizes = self.articles.iter().map(|a| a.size).collect();
            (parts, sizes)
        }

        fn finish_article(&mut self, index: usize, offset: i64, size: i32) {
            let a = &mut self.articles[index];
            a.status = ARTICLE_STATUS_FINISHED;
            a.segment_offset = offset;
            a.segment_size = size;
        }

        fn expected_offset(&self, index: usize) -> Option<i64> {
            let a = &self.articles[index];
            let prev = if index > 0 {
                Some(&self.articles[index - 1])
            } else {
                None
            };
            expected_segment_offset(
                index,
                a.part_number,
                prev.map_or(0, |p| p.part_number),
                prev.map_or(0, |p| p.status),
                prev.map_or(0, |p| p.segment_offset),
                prev.map_or(0, |p| p.segment_size),
            )
        }

        fn expected_end(&self, index: usize) -> Option<i64> {
            let a = &self.articles[index];
            let next = self.articles.get(index + 1);
            expected_segment_end(
                index,
                self.articles.len(),
                a.part_number,
                self.decoded_file_size,
                next.map_or(0, |n| n.part_number),
                next.map_or(0, |n| n.status),
                next.map_or(0, |n| n.segment_offset),
                next.map_or(0, |n| n.segment_size),
            )
        }

        fn segment_aligned(&self, index: usize) -> bool {
            let a = &self.articles[index];
            segment_aligned(
                a.segment_offset,
                a.segment_size,
                self.expected_offset(index),
                self.expected_end(index),
            )
        }

        fn first_untiled(&self) -> Option<usize> {
            let geom: Vec<NzbgetRsArticleGeom> = self
                .articles
                .iter()
                .map(|a| NzbgetRsArticleGeom {
                    part_number: a.part_number,
                    status: a.status,
                    segment_offset: a.segment_offset,
                    segment_size: a.segment_size,
                    fallback_round: a.fallback_round,
                })
                .collect();
            first_untiled_article(&geom, self.decoded_file_size)
        }

        fn merge_decoded_size(&mut self, article_file_size: i64) -> bool {
            let (conflict, new_size) =
                merge_decoded_file_size(self.decoded_file_size, article_file_size);
            self.decoded_file_size = new_size;
            conflict
        }

        fn has_donor_articles(&self) -> bool {
            self.articles.iter().any(|a| a.fallback_round > 0)
        }

        fn finish_pin(
            &mut self,
            article_idx: usize,
            candidates: &[Vec<u8>],
            contributors: &[i32],
            cutover: bool,
            primary_msg_id: &[u8],
        ) {
            let (lead_snapshot, next_lead, donor_count, new_file_lead) =
                compute_pin_lead_state(contributors, self.lead_donor_id);
            self.lead_donor_id = new_file_lead;
            let a = &mut self.articles[article_idx];
            a.lead_snapshot = lead_snapshot;
            a.next_lead = next_lead;
            a.donor_count = donor_count;
            a.sources = order_sources(candidates, cutover, primary_msg_id);
            a.source_donors = contributors.to_vec();
        }

        fn lead(&self) -> LeadState {
            LeadState {
                donor_id: self.lead_donor_id,
                failures: self.lead_failures,
                switches: self.lead_switches,
            }
        }

        fn set_lead(&mut self, lead: LeadState) {
            self.lead_donor_id = lead.donor_id;
            self.lead_failures = lead.failures;
            self.lead_switches = lead.switches;
        }

        fn register_lead_failure(&mut self, article_idx: usize) -> bool {
            let a = &self.articles[article_idx];
            let mut lead = self.lead();
            let rotated =
                lead.register_failure(a.fallback_round, a.lead_snapshot, a.donor_count, a.next_lead);
            self.set_lead(lead);
            rotated
        }

        fn register_lead_success(&mut self, article_idx: usize) {
            let exp_off = self.expected_offset(article_idx);
            let exp_end = self.expected_end(article_idx);
            let a = &self.articles[article_idx];
            let mut lead = self.lead();
            lead.register_success(a.fallback_round, a.lead_snapshot, exp_off, exp_end);
            self.set_lead(lead);
        }

        fn vacate_ghost_lead(&mut self, is_barred: bool, donor_ids: &[i32]) {
            if should_vacate_ghost_lead(self.lead_donor_id, is_barred, donor_ids) {
                self.lead_donor_id = 0;
                self.lead_failures = 0;
                self.lead_switches = 0;
            }
        }
    }

    fn match_test_donor<'a>(
        target: &TestFile,
        donor_files: &'a [TestFile],
        target_nzb_filename: &[u8],
        by_content: &[u8],
        twin_allowed: bool,
        twin_only: bool,
    ) -> Option<&'a TestFile> {
        let (t_parts, t_sizes) = target.parts_and_sizes();
        let target_spec = DonorFileSpec {
            filename: &target.filename,
            subject: &target.subject,
            total_articles: target.total_articles,
            size: target.size,
            is_par_file: target.is_par(),
            parts: &t_parts,
            sizes: &t_sizes,
        };
        let d_parts_sizes: Vec<(Vec<i32>, Vec<i32>)> =
            donor_files.iter().map(|df| df.parts_and_sizes()).collect();
        let donor_specs: Vec<DonorFileSpec<'_>> = donor_files
            .iter()
            .enumerate()
            .map(|(i, df)| DonorFileSpec {
                filename: &df.filename,
                subject: &df.subject,
                total_articles: df.total_articles,
                size: df.size,
                is_par_file: df.is_par(),
                parts: &d_parts_sizes[i].0,
                sizes: &d_parts_sizes[i].1,
            })
            .collect();
        let idx = match_donor_file(
            &target_spec,
            target_nzb_filename,
            by_content,
            twin_allowed,
            twin_only,
            &donor_specs,
        )?;
        Some(&donor_files[idx])
    }

    fn build_candidate_message_ids(
        parsed_donors: &[Vec<TestFile>],
        target: &TestFile,
        part_number: i32,
    ) -> Vec<Vec<u8>> {
        let mut candidates: Vec<Vec<u8>> = Vec::new();
        for donor_files in parsed_donors {
            let Some(matched) = match_test_donor(target, donor_files, b"", b"", false, false)
            else {
                continue;
            };
            let pairs: Vec<(i32, &[u8])> = matched
                .articles
                .iter()
                .map(|a| (a.part_number, a.message_id.as_slice()))
                .collect();
            let Some(msg_id) = find_donor_message_id(&pairs, part_number) else {
                continue;
            };
            if !candidates.iter().any(|c| c.as_slice() == msg_id) {
                candidates.push(msg_id.to_vec());
            }
        }
        candidates
    }

    #[test]
    fn dupe_article_fallback_full_suite_port_from_cpp() {
        // 1. DupeArticleFallbackRejectsDamagedPar2BlockSizeTest
        {
            let dir =
                std::env::temp_dir().join(format!("nzbget-par2-block-rs-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let data = vec![b'x'; 100];
            let f_bin = dir.join("f.bin");
            std::fs::write(&f_bin, &data).unwrap();

            let packet = |pkt_type: &[u8; 16], body: &[u8]| -> Vec<u8> {
                let mut out = Vec::from(&b"PAR2\0PKT"[..]);
                let length = (64 + body.len()) as u64;
                out.extend_from_slice(&length.to_le_bytes());
                out.extend_from_slice(&[0u8; 32]);
                out.extend_from_slice(pkt_type);
                out.extend_from_slice(body);
                out
            };
            let file_id = [1u8; 16];
            let mut desc = Vec::new();
            desc.extend_from_slice(&file_id);
            desc.extend_from_slice(&[0u8; 32]);
            desc.extend_from_slice(&(data.len() as u64).to_le_bytes());
            desc.extend_from_slice(b"f.bin\0\0\0");
            let mut ifsc = Vec::new();
            ifsc.extend_from_slice(&file_id);
            ifsc.extend_from_slice(&[0u8; 20]);

            let write_par = |block_size: u64| {
                let mut main_body = Vec::new();
                main_body.extend_from_slice(&block_size.to_le_bytes());
                main_body.extend_from_slice(&1u32.to_le_bytes());
                main_body.extend_from_slice(&file_id);
                let mut par = packet(b"PAR 2.0\0Main\0\0\0\0", &main_body);
                par.extend(packet(b"PAR 2.0\0FileDesc", &desc));
                par.extend(packet(b"PAR 2.0\0IFSC\0\0\0\0", &ifsc));
                std::fs::write(dir.join("f.par2"), par).unwrap();
            };

            write_par(100);
            let mismatches = borrowed_par2_mismatches(
                &f_bin,
                &dir,
                b"f.bin",
                &[ARTICLE_STATUS_FINISHED],
                &[1],
                &[0],
                &[0],
                &[100],
            );
            assert_eq!(mismatches, vec![0]);

            write_par(1u64 << 50);
            let mismatches = borrowed_par2_mismatches(
                &f_bin,
                &dir,
                b"f.bin",
                &[ARTICLE_STATUS_FINISHED],
                &[1],
                &[0],
                &[0],
                &[100],
            );
            assert!(mismatches.is_empty());

            let mismatches = borrowed_par2_mismatches(
                &f_bin,
                &dir,
                b"f.bin",
                &[ARTICLE_STATUS_FINISHED],
                &[1],
                &[0],
                &[400],
                &[100],
            );
            assert!(mismatches.is_empty());

            // A yEnc offset near i64::MAX must not overflow (it would abort a debug build).
            write_par(100);
            let mismatches = borrowed_par2_mismatches(
                &f_bin,
                &dir,
                b"f.bin",
                &[ARTICLE_STATUS_FINISHED, ARTICLE_STATUS_FINISHED],
                &[1, 1],
                &[0, 0],
                &[0, i64::MAX - 10],
                &[100, 100],
            );
            assert_eq!(mismatches, vec![0]);
            let _ = std::fs::remove_dir_all(&dir);
        }

        // 2. DupeArticleFallbackPar2CheckUsesTheFilesOwnSetTest
        {
            let dir =
                std::env::temp_dir().join(format!("nzbget-par2-sets-rs-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let data = vec![b'x'; 100];
            let f_bin = dir.join("f.bin");
            std::fs::write(&f_bin, &data).unwrap();

            let packet = |set_id: &[u8; 16], pkt_type: &[u8; 16], body: &[u8]| -> Vec<u8> {
                let mut out = Vec::from(&b"PAR2\0PKT"[..]);
                let length = (64 + body.len()) as u64;
                out.extend_from_slice(&length.to_le_bytes());
                out.extend_from_slice(&[0u8; 16]);
                out.extend_from_slice(set_id);
                out.extend_from_slice(pkt_type);
                out.extend_from_slice(body);
                out
            };
            let block_crc = crc32_ieee(&data);
            let file_id = [1u8; 16];
            let set_a = [b'A'; 16];
            let set_b = [b'B'; 16];

            let mut main_a = Vec::new();
            main_a.extend_from_slice(&100u64.to_le_bytes());
            main_a.extend_from_slice(&0u64.to_le_bytes());
            let mut desc_a = Vec::new();
            desc_a.extend_from_slice(&file_id);
            desc_a.extend_from_slice(&[0u8; 32]);
            desc_a.extend_from_slice(&(data.len() as u64).to_le_bytes());
            desc_a.extend_from_slice(b"f.bin\0\0\0");
            let mut ifsc_a = Vec::new();
            ifsc_a.extend_from_slice(&file_id);
            ifsc_a.extend_from_slice(&[0u8; 16]);
            ifsc_a.extend_from_slice(&block_crc.to_le_bytes());
            let mut par_a = packet(&set_a, b"PAR 2.0\0Main\0\0\0\0", &main_a);
            par_a.extend(packet(&set_a, b"PAR 2.0\0FileDesc", &desc_a));
            par_a.extend(packet(&set_a, b"PAR 2.0\0IFSC\0\0\0\0", &ifsc_a));

            let mut main_b = Vec::new();
            main_b.extend_from_slice(&200u64.to_le_bytes());
            main_b.extend_from_slice(&0u64.to_le_bytes());
            let mut desc_b = Vec::new();
            desc_b.extend_from_slice(&[2u8; 16]);
            desc_b.extend_from_slice(&[0u8; 32]);
            desc_b.extend_from_slice(&64u64.to_le_bytes());
            desc_b.extend_from_slice(b"g.bin\0\0\0");
            let mut ifsc_b = Vec::new();
            ifsc_b.extend_from_slice(&[2u8; 16]);
            ifsc_b.extend_from_slice(&[0u8; 20]);
            let mut par_b = packet(&set_b, b"PAR 2.0\0Main\0\0\0\0", &main_b);
            par_b.extend(packet(&set_b, b"PAR 2.0\0FileDesc", &desc_b));
            par_b.extend(packet(&set_b, b"PAR 2.0\0IFSC\0\0\0\0", &ifsc_b));

            for first_a in [true, false] {
                let mut combined = Vec::new();
                if first_a {
                    combined.extend_from_slice(&par_a);
                    combined.extend_from_slice(&par_b);
                } else {
                    combined.extend_from_slice(&par_b);
                    combined.extend_from_slice(&par_a);
                }
                std::fs::write(dir.join("set.par2"), combined).unwrap();
                let mismatches = borrowed_par2_mismatches(
                    &f_bin,
                    &dir,
                    b"f.bin",
                    &[ARTICLE_STATUS_FINISHED],
                    &[1],
                    &[0],
                    &[0],
                    &[100],
                );
                assert!(mismatches.is_empty());
            }
            let _ = std::fs::remove_dir_all(&dir);
        }

        // 4. DupeArticleFallbackSizesMatchTest
        assert!(sizes_match(100000, 100000, 64));
        assert!(sizes_match(100000, 101000, 64));
        assert!(!sizes_match(100000, 103000, 64));
        assert!(sizes_match(100000, 105000, 16));
        assert!(!sizes_match(100000, 110000, 16));
        assert!(sizes_match(0, 0, 64));

        // 5. DupeArticleFallbackFilenameMatchTest
        {
            let target = TestFile::build(
                b"release.r01",
                &[(1, 500000), (2, 500000), (3, 120000)],
                b"orig",
            );
            let donors = vec![
                TestFile::build(
                    b"release.r00",
                    &[(1, 500000), (2, 500000), (3, 120000)],
                    b"donor0",
                ),
                TestFile::build(
                    b"Release.R01",
                    &[(1, 500200), (2, 500200), (3, 120100)],
                    b"donor1",
                ),
            ];
            let m = match_test_donor(&target, &donors, b"", b"", false, false).unwrap();
            assert_eq!(m.filename, b"Release.R01");
        }

        // 6. DupeArticleFallbackRefusesParTargetsTest
        for flagged in [false, true] {
            let filename: &[u8] = if flagged {
                b"obfuscated.bin"
            } else {
                b"release.vol01+02.PaR2"
            };
            let mut target = TestFile::build(filename, &[(1, 500000)], b"orig");
            target.par_file = flagged;
            target.filename_confirmed = !flagged;
            let donor = vec![TestFile::build(filename, &[(1, 500000)], b"foreign-par")];
            assert!(match_test_donor(&target, &donor, b"", b"", false, false).is_none());
            assert!(build_candidate_message_ids(&[donor], &target, 1).is_empty());
        }

        // 7. DupeArticleFallbackExcludesParDonorsTest
        for flagged in [false, true] {
            let target = TestFile::build(b"release.r01", &[(1, 500000)], b"orig");
            let mut parity = TestFile::build(
                if flagged {
                    b"release.r01"
                } else {
                    b"release.PAR2"
                },
                &[(1, 500000)],
                b"foreign-par",
            );
            parity.par_file = flagged;
            parity.filename_confirmed = !flagged;
            let mut donor = vec![parity];
            assert!(match_test_donor(&target, &donor, b"", b"", false, false).is_none());

            donor.push(TestFile::build(b"renamed.bin", &[(1, 500000)], b"data"));
            let candidates = build_candidate_message_ids(&[donor], &target, 1);
            assert_eq!(candidates, vec![b"data-1@example.com".to_vec()]);
        }

        // 8. DupeArticleFallbackStopsPinnedParSourcesTest
        for flagged in [false, true] {
            let mut target = TestFile::build(
                if flagged {
                    b"obfuscated.bin"
                } else {
                    b"release.PAR2"
                },
                &[(1, 500000)],
                b"orig",
            );
            target.par_file = flagged;
            target.filename_confirmed = !flagged;
            assert!(!check_try_preconditions(
                2,
                0,
                false,
                target.is_par(),
                target.first_content,
                1,
                0,
                1,
                &target.filename,
                false,
                false,
                false,
                DeleteStatus::None,
                DupeMode::Score,
            ));
        }

        // 11. DupeArticleFallbackLiftsDeferralWhenParCannotCoverTest
        for (failed, expect_fallback) in [
            (100000i64, false),
            (479999, false),
            (480001, true),
            (2000000, true),
        ] {
            let cannot_cover = par_cannot_cover(500000, 20000, failed + 20000, 0, 0, 0, 0, 0, true);
            assert_eq!(cannot_cover, expect_fallback);
        }

        // 12. DupeArticleFallbackArticleModePreservesRecoveryWithParTest
        for kind in 0..3 {
            let mut target = TestFile::build(
                match kind {
                    0 => b"release.r01",
                    1 => b"release.PAR2",
                    _ => b"obfuscated.bin",
                },
                &[(1, 500000)],
                b"orig",
            );
            target.par_file = kind == 2;
            target.filename_confirmed = kind != 2;
            let allowed = check_try_preconditions(
                1, // dafArticle
                0,
                false,
                target.is_par(),
                target.first_content,
                1,
                0,
                1,
                &target.filename,
                false,
                false,
                false,
                DeleteStatus::None,
                DupeMode::Score,
            );
            assert_eq!(allowed, kind == 0);
        }

        // 13. DupeArticleFallbackAmbiguousFilenameMatchTest
        {
            let target = TestFile::build(b"release.r01", &[(1, 500000), (2, 500000)], b"orig");
            let donors = vec![
                TestFile::build(b"release.r01", &[(1, 500000), (2, 500000)], b"donor0"),
                TestFile::build(b"RELEASE.R01", &[(1, 500000), (2, 500000)], b"donor1"),
            ];
            assert!(match_test_donor(&target, &donors, b"", b"", false, false).is_none());
        }

        // 14. DupeArticleFallbackStructuralMatchTest
        {
            let target = TestFile::build(
                b"release.r01",
                &[(1, 500000), (2, 500000), (3, 120000)],
                b"orig",
            );
            let donors = vec![
                TestFile::build(
                    b"adf7e6b1.bin",
                    &[(1, 500100), (2, 500100), (3, 120050)],
                    b"donor0",
                ),
                TestFile::build(b"b23f98c4.bin", &[(1, 500000), (2, 300000)], b"donor1"),
            ];
            let m = match_test_donor(&target, &donors, b"", b"", false, false).unwrap();
            assert_eq!(m.filename, b"adf7e6b1.bin");
        }

        // 15. DupeArticleFallbackAmbiguousStructuralMatchTest
        {
            let target = TestFile::build(b"release.r01", &[(1, 500000), (2, 500000)], b"orig");
            let donors = vec![
                TestFile::build(b"adf7e6b1.bin", &[(1, 500000), (2, 500000)], b"donor0"),
                TestFile::build(b"b23f98c4.bin", &[(1, 500000), (2, 500000)], b"donor1"),
            ];
            assert!(match_test_donor(&target, &donors, b"", b"", false, false).is_none());
        }

        // 16. DupeArticleFallbackStepFingerprintMatchTest
        {
            const SIZES: [[i32; 10]; 4] = [
                [0; 10],
                [
                    769211, 770840, 768392, 771005, 769930, 768777, 770123, 769504, 771288, 412004,
                ],
                [
                    770318, 768951, 771402, 769037, 770660, 769845, 768590, 771113, 769722, 398760,
                ],
                [
                    768845, 771230, 769918, 770402, 768611, 771077, 769283, 770936, 768458, 405391,
                ],
            ];
            let volume = |seed: usize, shift: i32| -> Vec<(i32, i32)> {
                (1..=10)
                    .map(|i| (i as i32, SIZES[seed][i - 1] + shift))
                    .collect()
            };
            let target = TestFile::build(b"release.part02.rar", &volume(2, 0), b"orig");
            let mut donors = vec![
                TestFile::build(b"x9d0a1.bin", &volume(1, 31), b"donor1"),
                TestFile::build(b"q7c3e2.bin", &volume(2, 31), b"donor2"),
                TestFile::build(b"m2b8f4.bin", &volume(3, 31), b"donor3"),
            ];
            let m = match_test_donor(&target, &donors, b"", b"", false, false).unwrap();
            assert_eq!(m.filename, b"q7c3e2.bin");

            donors.push(TestFile::build(b"z1y2x3.bin", &volume(2, 77), b"donor4"));
            assert!(match_test_donor(&target, &donors, b"", b"", false, false).is_none());

            assert!(!article_size_steps_match(
                &[500000, 500100, 500050],
                &[500020, 500120, 500070]
            ));
            assert!(!article_size_steps_match(&[750000; 10], &[750000; 10]));
        }

        // 17. DupeArticleFallbackNzbFilenameMatchTest
        {
            let flat: Vec<(i32, i32)> = (1..=10).map(|i| (i, 716800)).collect();
            let target = TestFile::build(b"eywx5KxUK17tPqpAtlTI8cRgOZdSqZTV", &flat, b"orig");
            let donors = vec![
                TestFile::build(b"Release.part01.rar", &flat, b"donor1"),
                TestFile::build(b"Release.part02.rar", &flat, b"donor2"),
                TestFile::build(b"Release.part03.rar", &flat, b"donor3"),
            ];
            assert!(match_test_donor(&target, &donors, b"", b"", false, false).is_none());
            let m = match_test_donor(&target, &donors, b"Release.part02.rar", b"", false, false)
                .unwrap();
            assert_eq!(m.filename, b"Release.part02.rar");
        }

        // 18. DupeArticleFallbackPartCountMismatchTest
        {
            let target = TestFile::build(b"release.r01", &[(1, 500000), (2, 500000)], b"orig");
            let donors = vec![TestFile::build(
                b"release.r01",
                &[(1, 400000), (2, 400000), (3, 200000)],
                b"donor0",
            )];
            assert!(match_test_donor(&target, &donors, b"", b"", false, false).is_none());
        }

        // 19. DupeArticleFallbackTotalSizeMismatchTest
        {
            let target = TestFile::build(b"release.r01", &[(1, 500000), (2, 500000)], b"orig");
            let donors = vec![TestFile::build(
                b"release.r01",
                &[(1, 525000), (2, 525000)],
                b"donor0",
            )];
            assert!(match_test_donor(&target, &donors, b"", b"", false, false).is_none());
        }

        // 20. DupeArticleFallbackPartSizeMismatchTest
        {
            let target = TestFile::build(b"release.r01", &[(1, 100000), (2, 100000)], b"orig");
            let donors = vec![TestFile::build(
                b"release.r01",
                &[(1, 90000), (2, 110000)],
                b"donor0",
            )];
            assert!(match_test_donor(&target, &donors, b"", b"", false, false).is_none());
        }

        // 21. DupeArticleFallbackCandidateListStableAcrossRoundsTest
        {
            let mut target = TestFile::build(b"release.r01", &[(1, 500000), (2, 500000)], b"orig");
            let parsed_donors = vec![
                vec![TestFile::build(
                    b"release.r01",
                    &[(1, 500000), (2, 500000)],
                    b"donor0",
                )],
                vec![TestFile::build(
                    b"release.r01",
                    &[(1, 500100), (2, 500100)],
                    b"donor1",
                )],
            ];
            let round0 = build_candidate_message_ids(&parsed_donors, &target, 2);
            assert_eq!(
                round0,
                vec![
                    b"donor0-2@example.com".to_vec(),
                    b"donor1-2@example.com".to_vec()
                ]
            );
            target.articles[1].message_id = b"donor0-2@example.com".to_vec();
            let round1 = build_candidate_message_ids(&parsed_donors, &target, 2);
            assert_eq!(round1, round0);
        }

        // 22. DupeArticleFallbackCandidateListDedupeTest
        {
            let target = TestFile::build(b"release.r01", &[(1, 500000), (2, 500000)], b"orig");
            let parsed_donors = vec![
                vec![TestFile::build(
                    b"release.r01",
                    &[(1, 500000), (2, 500000)],
                    b"shared",
                )],
                vec![TestFile::build(
                    b"release.r01",
                    &[(1, 500000), (2, 500000)],
                    b"shared",
                )],
            ];
            let candidates = build_candidate_message_ids(&parsed_donors, &target, 1);
            assert_eq!(candidates, vec![b"shared-1@example.com".to_vec()]);
        }

        // 23–25. OrderSources (Reactive, Cutover, CutoverNoDonor)
        {
            let donors = vec![b"d0@example.com".to_vec(), b"d1@example.com".to_vec()];
            assert_eq!(
                order_sources(&donors, false, b"primary@example.com"),
                donors
            );
            let donors3 = vec![
                b"d0@example.com".to_vec(),
                b"d1@example.com".to_vec(),
                b"d2@example.com".to_vec(),
            ];
            assert_eq!(
                order_sources(&donors3, true, b"primary@example.com"),
                vec![
                    b"d0@example.com".to_vec(),
                    b"d1@example.com".to_vec(),
                    b"d2@example.com".to_vec(),
                    b"primary@example.com".to_vec(),
                ]
            );
            assert!(order_sources(&[], true, b"primary@example.com").is_empty());
        }

        // 26. DupeArticleFallbackRotateToLeadTest
        {
            let mut donors = vec![11, 21, 31];
            rotate_to_lead(&mut donors, 21, |&id| id);
            assert_eq!(donors, vec![21, 31, 11]);
            rotate_to_lead(&mut donors, 0, |&id| id);
            assert_eq!(donors, vec![21, 31, 11]);
            rotate_to_lead(&mut donors, 99, |&id| id);
            assert_eq!(donors, vec![21, 31, 11]);
        }

        // 27 & 28. FinishPinTest & FinishPinNoDonorsTest
        {
            let mut file = TestFile::build(b"release.r01", &[(1, 1000), (2, 1000)], b"orig");
            let candidates = vec![
                b"a1@example.com".to_vec(),
                b"b1@example.com".to_vec(),
                b"a2@example.com".to_vec(),
            ];
            let contributors = vec![11, 21, 11];
            file.finish_pin(0, &candidates, &contributors, false, b"primary@example.com");
            assert_eq!(file.articles[0].lead_snapshot, 11);
            assert_eq!(file.articles[0].next_lead, 21);
            assert_eq!(file.articles[0].donor_count, 2);
            assert_eq!(file.lead_donor_id, 11);
            assert_eq!(file.articles[0].sources, candidates);

            file.finish_pin(1, &candidates, &contributors, true, b"primary@example.com");
            assert_eq!(file.articles[1].sources.len(), 4);
            assert_eq!(file.articles[1].sources[3], b"primary@example.com");
            assert_eq!(file.lead_donor_id, 11);

            let mut file2 = TestFile::build(b"release.r01", &[(1, 1000)], b"orig");
            file2.finish_pin(0, &[], &[], true, b"primary@example.com");
            assert_eq!(file2.articles[0].lead_snapshot, 0);
            assert_eq!(file2.articles[0].next_lead, 0);
            assert_eq!(file2.articles[0].donor_count, 0);
            assert_eq!(file2.lead_donor_id, 0);
            assert!(file2.articles[0].sources.is_empty());
        }

        // Helper for FailedLeadArticle
        let mark_failed_lead =
            |file: &mut TestFile, idx: usize, next_lead: i32, donor_count: i32| {
                let lead = file.lead_donor_id;
                let a = &mut file.articles[idx];
                a.fallback_round = 1;
                a.lead_snapshot = lead;
                a.next_lead = next_lead;
                a.donor_count = donor_count;
            };

        // 29. DupeArticleFallbackLeadDemotionTest
        {
            let mut file = TestFile::build(
                b"release.r01",
                &[(1, 1000), (2, 1000), (3, 1000), (4, 1000)],
                b"orig",
            );
            file.lead_donor_id = 11;
            mark_failed_lead(&mut file, 0, 21, 2);
            assert!(!file.register_lead_failure(0));
            mark_failed_lead(&mut file, 1, 21, 2);
            assert!(!file.register_lead_failure(1));
            assert_eq!(file.lead_donor_id, 11);
            assert_eq!(file.lead_failures, 2);

            mark_failed_lead(&mut file, 2, 21, 2);
            file.articles[2].fallback_round = 2;
            assert!(!file.register_lead_failure(2));
            assert_eq!(file.lead_failures, 2);

            mark_failed_lead(&mut file, 3, 21, 2);
            assert!(file.register_lead_failure(3));
            assert_eq!(file.lead_donor_id, 21);
            assert_eq!(file.lead_failures, 0);
            assert_eq!(file.lead_switches, 1);
        }

        // 30. DupeArticleFallbackLeadSuccessResetsStreakTest
        {
            let mut file = TestFile::build(
                b"release.r01",
                &[(1, 1000), (2, 1000), (3, 1000), (4, 1000), (5, 1000)],
                b"orig",
            );
            file.lead_donor_id = 11;
            for i in 0..2 {
                mark_failed_lead(&mut file, i, 21, 2);
                assert!(!file.register_lead_failure(i));
            }
            mark_failed_lead(&mut file, 2, 21, 2);
            file.register_lead_success(2);
            assert_eq!(file.lead_failures, 0);
            for i in 3..5 {
                mark_failed_lead(&mut file, i, 21, 2);
                assert!(!file.register_lead_failure(i));
            }
            assert_eq!(file.lead_donor_id, 11);
        }

        // 31. DupeArticleFallbackLeadStaleSnapshotTest
        {
            let mut file = TestFile::build(
                b"release.r01",
                &[
                    (1, 1000),
                    (2, 1000),
                    (3, 1000),
                    (4, 1000),
                    (5, 1000),
                    (6, 1000),
                ],
                b"orig",
            );
            file.lead_donor_id = 11;
            mark_failed_lead(&mut file, 0, 21, 2);
            mark_failed_lead(&mut file, 1, 21, 2);
            mark_failed_lead(&mut file, 2, 21, 2);
            assert!(!file.register_lead_failure(2));
            mark_failed_lead(&mut file, 3, 21, 2);
            assert!(!file.register_lead_failure(3));
            mark_failed_lead(&mut file, 4, 21, 2);
            assert!(file.register_lead_failure(4));
            assert_eq!(file.lead_donor_id, 21);

            assert!(!file.register_lead_failure(0));
            assert!(!file.register_lead_failure(1));
            assert_eq!(file.lead_failures, 0);
            assert_eq!(file.lead_donor_id, 21);

            mark_failed_lead(&mut file, 5, 11, 2);
            assert!(!file.register_lead_failure(5));
            assert_eq!(file.lead_failures, 1);
            file.register_lead_success(0);
            assert_eq!(file.lead_failures, 1);
        }

        // 32. DupeArticleFallbackLeadSingleDonorNoDemotionTest
        {
            let mut file = TestFile::build(
                b"release.r01",
                &[(1, 1000), (2, 1000), (3, 1000), (4, 1000)],
                b"orig",
            );
            file.lead_donor_id = 11;
            for i in 0..3 {
                mark_failed_lead(&mut file, i, 0, 1);
                assert!(!file.register_lead_failure(i));
            }
            assert_eq!(file.lead_donor_id, 11);
            mark_failed_lead(&mut file, 3, 21, 2);
            assert!(file.register_lead_failure(3));
            assert_eq!(file.lead_donor_id, 21);
        }

        // 33. DupeArticleFallbackLeadRotationBoundedTest
        {
            let parts: Vec<(i32, i32)> = (1..=13).map(|i| (i, 1000)).collect();
            let mut file = TestFile::build(b"release.r01", &parts, b"orig");
            file.lead_donor_id = 11;
            let miss_streak = |f: &mut TestFile, first_idx: usize, next_lead: i32| -> bool {
                mark_failed_lead(f, first_idx, next_lead, 2);
                assert!(!f.register_lead_failure(first_idx));
                mark_failed_lead(f, first_idx + 1, next_lead, 2);
                assert!(!f.register_lead_failure(first_idx + 1));
                mark_failed_lead(f, first_idx + 2, next_lead, 2);
                f.register_lead_failure(first_idx + 2)
            };
            assert!(miss_streak(&mut file, 0, 21));
            assert_eq!(file.lead_donor_id, 21);
            assert!(miss_streak(&mut file, 3, 11));
            assert_eq!(file.lead_donor_id, 11);
            assert_eq!(file.lead_switches, 2);

            assert!(!miss_streak(&mut file, 6, 21));
            assert_eq!(file.lead_donor_id, 11);

            // Provisional success: resets failures, does NOT reset switches
            mark_failed_lead(&mut file, 9, 21, 2);
            file.register_lead_success(9);
            assert_eq!(file.lead_failures, 0);
            assert_eq!(file.lead_switches, 2);
            assert!(!miss_streak(&mut file, 10, 21));

            // Verifiable success (neighbours 8 and 10 finished): resets switches
            file.finish_article(8, 8000, 1000);
            file.finish_article(10, 10000, 1000);
            mark_failed_lead(&mut file, 9, 21, 2);
            file.register_lead_success(9);
            assert_eq!(file.lead_switches, 0);
            assert!(miss_streak(&mut file, 3, 21));
            assert_eq!(file.lead_donor_id, 21);
        }

        // 34. DupeArticleFallbackVacateGhostLeadTest
        {
            let mut file = TestFile::build(b"release.r01", &[(1, 1000)], b"orig");
            let donors = [11, 21];
            file.lead_donor_id = 21;
            file.lead_failures = 2;
            file.vacate_ghost_lead(false, &donors);
            assert_eq!(file.lead_donor_id, 21);
            assert_eq!(file.lead_failures, 2);

            file.lead_donor_id = 99;
            file.lead_switches = 2;
            file.vacate_ghost_lead(false, &donors);
            assert_eq!(file.lead_donor_id, 0);
            assert_eq!(file.lead_failures, 0);
            assert_eq!(file.lead_switches, 0);
        }

        // 35. DupeArticleFallbackFindDonorMessageIdTest
        {
            let donor = TestFile::build(b"release.r01", &[(1, 500000), (3, 120000)], b"donor");
            let pairs: Vec<(i32, &[u8])> = donor
                .articles
                .iter()
                .map(|a| (a.part_number, a.message_id.as_slice()))
                .collect();
            assert_eq!(
                find_donor_message_id(&pairs, 3),
                Some(&b"donor-3@example.com"[..])
            );
            assert_eq!(find_donor_message_id(&pairs, 2), None);
        }

        // 36. DupeArticleFallbackExpectedSegmentOffsetTest
        {
            let mut target =
                TestFile::build(b"release.r01", &[(1, 1300), (2, 1300), (3, 700)], b"orig");
            assert_eq!(target.expected_offset(0), Some(0));
            assert_eq!(target.expected_offset(1), None);
            assert_eq!(target.expected_end(1), None);
            assert_eq!(target.expected_end(2), None);

            target.finish_article(0, 0, 1000);
            target.finish_article(2, 2000, 500);
            target.decoded_file_size = 2500;
            assert_eq!(target.expected_offset(1), Some(1000));
            assert_eq!(target.expected_end(1), Some(2000));
            assert_eq!(target.expected_end(2), Some(2500));
            assert_eq!(target.expected_offset(2), None);
        }

        // 37. DupeArticleFallbackStructureGapTest (B30)
        {
            let full: Vec<(i32, i32)> = (1..=20)
                .map(|p| (p, if p == 20 { 70000 } else { 130000 }))
                .collect();
            let mut gap = full.clone();
            gap.remove(3); // part 4 missing
            let mut target = TestFile::build(b"release.r01", &gap, b"orig");
            target.size += 130000;

            let twin = vec![TestFile::build(b"other.r01", &full, b"donor")];
            assert!(match_test_donor(&target, &twin, b"", b"", false, false).is_some());

            let full_target = TestFile::build(b"release.r01", &full, b"orig");
            let lacking = vec![TestFile::build(b"other.r01", &gap, b"donor")];
            assert!(match_test_donor(&full_target, &lacking, b"", b"", false, false).is_none());

            let mut longer = full.clone();
            for p in 21..=30 {
                longer.push((p, 130000));
            }
            let other = vec![TestFile::build(b"other.r01", &longer, b"donor")];
            assert!(match_test_donor(&target, &other, b"", b"", false, false).is_none());

            let mut resized = full.clone();
            resized[10].1 = 60000;
            let different = vec![TestFile::build(b"other.r01", &resized, b"donor")];
            assert!(match_test_donor(&target, &different, b"", b"", false, false).is_none());
        }

        // 38. DupeArticleFallbackStructureGapStrictTest (B32)
        {
            let make_parts = |first: i32, last: i32, skip: &[i32]| -> Vec<(i32, i32)> {
                (first..=last)
                    .filter(|p| !skip.contains(p))
                    .map(|p| (p, 130000))
                    .collect()
            };
            let short160 = TestFile::build(b"release.r01", &make_parts(1, 160, &[]), b"orig");
            let longer = vec![TestFile::build(
                b"other.r01",
                &make_parts(1, 170, &[]),
                b"donor",
            )];
            assert!(match_test_donor(&short160, &longer, b"", b"", false, false).is_none());

            let mut gaps = TestFile::build(b"release.r01", &make_parts(1, 170, &[50, 51]), b"orig");
            gaps.size += 2 * 130000;
            assert!(match_test_donor(&gaps, &longer, b"", b"", false, false).is_some());

            let one_short = TestFile::build(b"release.r01", &make_parts(1, 169, &[]), b"orig");
            assert!(match_test_donor(&one_short, &longer, b"", b"", false, false).is_some());
            let two_short = TestFile::build(b"release.r01", &make_parts(1, 168, &[]), b"orig");
            assert!(match_test_donor(&two_short, &longer, b"", b"", false, false).is_none());
        }

        // 39. DupeArticleFallbackStructureDeclaredPartsTest (B39)
        {
            let make_parts =
                |last: i32| -> Vec<(i32, i32)> { (1..=last).map(|p| (p, 100000)).collect() };
            let donor_with = |last: i32, subject: &[u8]| -> Vec<TestFile> {
                let mut f = TestFile::build(b"Healthy.bin", &make_parts(last), b"donor");
                f.subject = subject.to_vec();
                vec![f]
            };
            let mut complete = TestFile::build(b"chB0.bin", &make_parts(29), b"orig");
            complete.subject = b"\"chB0.bin\" yEnc (1/29)".to_vec();
            let healthy = donor_with(30, b"\"Healthy.bin\" yEnc (1/30)");
            assert!(match_test_donor(&complete, &healthy, b"", b"", false, false).is_none());
            let unnamed = donor_with(30, b"abc123");
            assert!(match_test_donor(&complete, &unnamed, b"", b"", false, false).is_none());

            let mut lacking = TestFile::build(b"chB0.bin", &make_parts(29), b"orig");
            lacking.subject = b"\"chB0.bin\" yEnc (1/30)".to_vec();
            assert!(match_test_donor(&lacking, &healthy, b"", b"", false, false).is_some());

            let mut obfuscated = TestFile::build(b"chB0.bin", &make_parts(29), b"orig");
            obfuscated.subject = b"a1b2c3 [2019/2020]".to_vec();
            let plain = donor_with(30, b"d4e5f6");
            assert!(match_test_donor(&obfuscated, &plain, b"", b"", false, false).is_some());
        }

        // 40. DupeArticleFallbackExpectedSegmentGapTest (B3)
        {
            let mut target = TestFile::build(
                b"release.r01",
                &[(1, 1300), (2, 1300), (3, 1300), (5, 700)],
                b"orig",
            );
            target.finish_article(0, 0, 1000);
            target.finish_article(1, 1000, 1000);
            target.finish_article(2, 2000, 1000);
            assert_eq!(target.expected_offset(3), None);
            target.finish_article(3, 4000, 500);
            assert_eq!(target.expected_end(2), None);

            let no_first = TestFile::build(b"release.r01", &[(2, 1300), (3, 700)], b"orig");
            assert_eq!(no_first.expected_offset(0), None);
        }

        // 41. DupeArticleFallbackFirstUntiledTest (B7)
        {
            let mut target =
                TestFile::build(b"release.r01", &[(1, 1300), (2, 1300), (3, 700)], b"orig");
            target.decoded_file_size = 2500;
            target.finish_article(0, 0, 1000);
            target.finish_article(2, 2000, 500);
            target.finish_article(1, 1000, 1000);
            assert_eq!(target.first_untiled(), None);

            target.finish_article(1, 1000, 960);
            assert_eq!(target.first_untiled(), Some(1));

            target.finish_article(1, 1000, 1040);
            target.articles[1].fallback_round = 1;
            assert_eq!(target.first_untiled(), Some(1));
        }

        // 42. DupeArticleFallbackSegmentAlignedTest
        {
            let mut target =
                TestFile::build(b"release.r01", &[(1, 1300), (2, 1300), (3, 700)], b"orig");
            target.finish_article(0, 0, 1000);
            target.finish_article(2, 2000, 500);
            target.decoded_file_size = 2500;

            target.finish_article(1, 1000, 1000);
            assert!(target.segment_aligned(1));
            target.finish_article(1, 1040, 1000);
            assert!(!target.segment_aligned(1));
            target.finish_article(1, 960, 1000);
            assert!(!target.segment_aligned(1));
            target.finish_article(1, 1000, 960);
            assert!(!target.segment_aligned(1));
        }

        // 43. DupeArticleFallbackSegmentAlignedUnknownNeighborsTest
        {
            let mut target =
                TestFile::build(b"release.r01", &[(1, 1300), (2, 1300), (3, 700)], b"orig");
            target.finish_article(1, 1040, 1000);
            assert!(target.segment_aligned(1));
            target.articles[1].segment_size = 0;
            assert!(target.segment_aligned(1));

            let mut target2 =
                TestFile::build(b"release.r01", &[(1, 1300), (2, 1300), (3, 700)], b"orig");
            target2.finish_article(0, 40, 1000);
            assert!(!target2.segment_aligned(0));
            target2.finish_article(0, 0, 1000);
            assert!(target2.segment_aligned(0));

            let mut target3 =
                TestFile::build(b"release.r01", &[(1, 1300), (2, 1300), (3, 700)], b"orig");
            target3.decoded_file_size = 2500;
            target3.finish_article(2, 1960, 500);
            assert!(!target3.segment_aligned(2));
            target3.finish_article(2, 2000, 500);
            assert!(target3.segment_aligned(2));
        }

        // 44. DupeArticleFallbackFirstUntiledArticleTest
        {
            let mut file =
                TestFile::build(b"release.r01", &[(1, 1300), (2, 1300), (3, 700)], b"orig");
            file.decoded_file_size = 2500;
            file.finish_article(0, 0, 1000);
            file.finish_article(1, 1000, 1000);
            file.finish_article(2, 2000, 500);
            assert_eq!(file.first_untiled(), None);

            file.finish_article(1, 1040, 1000);
            assert_eq!(file.articles[file.first_untiled().unwrap()].part_number, 2);

            file.finish_article(0, 40, 1000);
            file.finish_article(1, 1040, 1000);
            file.finish_article(2, 2040, 500);
            assert_eq!(file.articles[file.first_untiled().unwrap()].part_number, 1);

            file.finish_article(0, 0, 1000);
            file.finish_article(1, 1000, 1000);
            file.finish_article(2, 2000, 460);
            assert_eq!(file.articles[file.first_untiled().unwrap()].part_number, 3);

            file.decoded_file_size = 0;
            file.finish_article(0, 0, 1000);
            file.finish_article(1, 0, 1000);
            file.finish_article(2, 0, 500);
            assert_eq!(file.first_untiled(), None);

            let mut incomplete =
                TestFile::build(b"release.r01", &[(1, 1300), (2, 1300), (3, 700)], b"orig");
            incomplete.decoded_file_size = 2500;
            incomplete.finish_article(0, 0, 1000);
            incomplete.finish_article(2, 2000, 500);
            assert_eq!(incomplete.first_untiled(), None);
        }

        // 45 & 46 & 47. MergeDecodedFileSizeTest, ObfuscatedSizeNotUntiledTest, HasDonorArticlesTest
        {
            let mut file = TestFile::build(b"release.r01", &[(1, 1300), (2, 700)], b"orig");
            assert!(!file.merge_decoded_size(1500));
            assert_eq!(file.decoded_file_size, 1500);
            assert!(!file.merge_decoded_size(1500));
            assert_eq!(file.decoded_file_size, 1500);
            assert!(!file.merge_decoded_size(0));
            assert_eq!(file.decoded_file_size, 1500);

            let mut obf = TestFile::build(b"release.r01", &[(1, 1300), (2, 700)], b"orig");
            assert!(!obf.merge_decoded_size(9731448));
            assert!(obf.merge_decoded_size(10894771));
            assert_eq!(obf.decoded_file_size, -1);
            assert!(!obf.merge_decoded_size(9731448));
            assert!(!obf.merge_decoded_size(7548362));
            assert_eq!(obf.decoded_file_size, -1);

            let mut vol = TestFile::build(
                b"vol.part001.rar",
                &[(1, 1300), (2, 1300), (3, 700)],
                b"orig",
            );
            vol.merge_decoded_size(9731448);
            vol.finish_article(0, 0, 1000);
            vol.merge_decoded_size(10894771);
            vol.finish_article(1, 1000, 1000);
            vol.merge_decoded_size(7548362);
            vol.finish_article(2, 2000, 500);
            assert_eq!(vol.first_untiled(), None);
            assert_eq!(vol.expected_end(2), None);
            assert!(!vol.has_donor_articles());
            vol.articles[1].fallback_round = 1;
            assert!(vol.has_donor_articles());
        }

        // 48 & 49. DupeArticleFallbackBorrowsFromOwnTwinWhileDeferringToParTest &
        //          DupeArticleFallbackBorrowsOnlyFromOwnTwinAcrossTwoTwinPairsTest
        {
            use md5::{Digest, Md5};
            let build_valid_par2_packet =
                |set_id: &[u8; 16], pkt_type: &[u8; 16], body: &[u8]| -> Vec<u8> {
                    let mut tail = Vec::with_capacity(32 + body.len());
                    tail.extend_from_slice(set_id);
                    tail.extend_from_slice(pkt_type);
                    tail.extend_from_slice(body);
                    let length = (32 + tail.len()) as u64;
                    let hash = Md5::digest(&tail);
                    let mut pkt = Vec::with_capacity(length as usize);
                    pkt.extend_from_slice(b"PAR2\0PKT");
                    pkt.extend_from_slice(&length.to_le_bytes());
                    pkt.extend_from_slice(&hash);
                    pkt.extend_from_slice(&tail);
                    pkt
                };
            let build_valid_par2_set = |specs: &[(&str, u64, u8)], block_size: u64| -> Vec<u8> {
                let set_id = [b'S'; 16];
                let mut main_body = Vec::new();
                main_body.extend_from_slice(&block_size.to_le_bytes());
                main_body.extend_from_slice(&(specs.len() as u32).to_le_bytes());
                let mut desc_packets = Vec::new();
                for (i, &(name, length, md5_fill)) in specs.iter().enumerate() {
                    let file_id = [b'A' + (i as u8); 16];
                    main_body.extend_from_slice(&file_id);
                    let mut padded = name.as_bytes().to_vec();
                    while !padded.len().is_multiple_of(4) {
                        padded.push(0);
                    }
                    let mut desc_body = Vec::new();
                    desc_body.extend_from_slice(&file_id);
                    desc_body.extend_from_slice(&[md5_fill; 16]);
                    desc_body.extend_from_slice(&[md5_fill; 16]);
                    desc_body.extend_from_slice(&length.to_le_bytes());
                    desc_body.extend_from_slice(&padded);
                    desc_packets.extend(build_valid_par2_packet(
                        &set_id,
                        b"PAR 2.0\0FileDesc",
                        &desc_body,
                    ));
                }
                let mut out =
                    build_valid_par2_packet(&set_id, b"PAR 2.0\0Main\0\0\0\0", &main_body);
                out.extend(desc_packets);
                out
            };

            let make_listed = |hash: u32, specs: &[(&str, u64, u8)]| -> crate::twin::Listed {
                let par2 = build_valid_par2_set(specs, 1000);
                let (sigs, complete) = crate::twin::par2_set(&par2);
                assert!(complete);
                let fp = crate::twin::fingerprint(&sigs);
                assert!(!fp.is_empty());
                crate::twin::Listed {
                    sigs,
                    complete,
                    print: format!("{fp}#{hash:x}"),
                }
            };

            // 48. BorrowsFromOwnTwinWhileDeferringToParTest
            let primary_listed = make_listed(
                1001,
                &[
                    ("vol1.rar", 1_000_000, b'1'),
                    ("vol2.rar", 1_000_000, b'2'),
                    ("vol3.rar", 1_000_000, b'3'),
                ],
            );
            let near_twin_listed = make_listed(
                1002,
                &[
                    ("vol1.rar", 1_000_000, b'1'),
                    ("vol2-par2only.rar", 1_000_000, b'2'),
                    ("vol3.rar", 1_000_000, b'9'),
                ],
            );
            let alt_listed = make_listed(
                1003,
                &[
                    ("vol1.rar", 1_000_000, b'1'),
                    ("vol2.rar", 1_000_000, b'8'),
                    ("vol3.rar", 1_000_000, b'7'),
                ],
            );

            let near_kind = crate::twin::kind(&primary_listed, &near_twin_listed);
            let alt_kind = crate::twin::kind(&primary_listed, &alt_listed);
            assert!(is_twin_kind(
                primary_listed.print.as_bytes(),
                near_twin_listed.print.as_bytes(),
                near_kind.as_bytes(),
            ));
            assert!(!is_twin_kind(
                primary_listed.print.as_bytes(),
                alt_listed.print.as_bytes(),
                alt_kind.as_bytes(),
            ));

            let near_donor_files = vec![
                TestFile::build(b"vol1.rar", &[(1, 500000), (2, 500000)], b"<a2-v1"),
                TestFile::build(b"vol2.rar", &[(1, 500000), (2, 500000)], b"<a2-v2"),
                TestFile::build(b"vol3.rar", &[(1, 500000), (2, 500000)], b"<a2-v3"),
            ];
            let alt_donor_files = vec![
                TestFile::build(b"vol1.rar", &[(1, 500000), (2, 500000)], b"<alt-v1"),
                TestFile::build(b"vol2.rar", &[(1, 500000), (2, 500000)], b"<alt-v2"),
                TestFile::build(b"vol3.rar", &[(1, 500000), (2, 500000)], b"<alt-v3"),
            ];

            let match_by_content_bytes = |own: &crate::twin::Listed,
                                          target_name: &str,
                                          donor: &crate::twin::Listed|
             -> Vec<u8> {
                match crate::twin::match_by_content(own, target_name, target_name, donor) {
                    Some(s) if s.is_empty() => b"-".to_vec(),
                    Some(s) => s.into_bytes(),
                    None => Vec::new(),
                }
            };

            // vol1.rar is shared with nearTwin -> borrows from nearTwin
            let vol1 = TestFile::build(b"vol1.rar", &[(1, 500000), (2, 500000)], b"a1-v1");
            let bc1 = match_by_content_bytes(&primary_listed, "vol1.rar", &near_twin_listed);
            let m1 =
                match_test_donor(&vol1, &near_donor_files, b"vol1.rar", &bc1, true, true).unwrap();
            assert_eq!(m1.filename, b"vol1.rar");

            // vol2.rar has PAR2 name "vol2-par2only.rar" in nearTwin (not in nearTwin NZB) -> twinOnly refuses fallback
            let vol2 = TestFile::build(b"vol2.rar", &[(1, 500000), (2, 500000)], b"a1-v2");
            let bc2 = match_by_content_bytes(&primary_listed, "vol2.rar", &near_twin_listed);
            assert_eq!(bc2, b"vol2-par2only.rar");
            assert!(
                match_test_donor(&vol2, &near_donor_files, b"vol2.rar", &bc2, true, true).is_none()
            );

            // vol3.rar differs in nearTwin ("-") and altDonor is not a twin (!twin_allowed) -> neither matches
            let vol3 = TestFile::build(b"vol3.rar", &[(1, 500000), (2, 500000)], b"a1-v3");
            let bc3_near = match_by_content_bytes(&primary_listed, "vol3.rar", &near_twin_listed);
            assert_eq!(bc3_near, b"-");
            assert!(
                match_test_donor(&vol3, &near_donor_files, b"vol3.rar", &bc3_near, true, true)
                    .is_none()
            );
            let bc3_alt = match_by_content_bytes(&primary_listed, "vol3.rar", &alt_listed);
            assert!(
                match_test_donor(&vol3, &alt_donor_files, b"vol3.rar", &bc3_alt, false, true)
                    .is_none()
            );

            // 49. BorrowsOnlyFromOwnTwinAcrossTwoTwinPairsTest
            let a1_listed = make_listed(
                2001,
                &[("vol1.rar", 1_000_000, b'a'), ("vol2.rar", 1_000_000, b'b')],
            );
            let a2_listed = make_listed(
                2002,
                &[("vol1.rar", 1_000_000, b'a'), ("vol2.rar", 1_000_000, b'b')],
            );
            let b1_listed = make_listed(
                2003,
                &[("vol1.rar", 1_000_000, b'k'), ("vol2.rar", 1_000_000, b'l')],
            );
            let b2_listed = make_listed(
                2004,
                &[("vol1.rar", 1_000_000, b'k'), ("vol2.rar", 1_000_000, b'l')],
            );

            // A1 sees only A2 as its twin (B1 and B2 are "alt" relative to A1)
            assert!(is_twin_kind(
                a1_listed.print.as_bytes(),
                a2_listed.print.as_bytes(),
                crate::twin::kind(&a1_listed, &a2_listed).as_bytes()
            ));
            assert!(!is_twin_kind(
                a1_listed.print.as_bytes(),
                b1_listed.print.as_bytes(),
                crate::twin::kind(&a1_listed, &b1_listed).as_bytes()
            ));
            assert!(!is_twin_kind(
                a1_listed.print.as_bytes(),
                b2_listed.print.as_bytes(),
                crate::twin::kind(&a1_listed, &b2_listed).as_bytes()
            ));

            // B1 sees only B2 as its twin (A1 and A2 are "alt" relative to B1)
            assert!(is_twin_kind(
                b1_listed.print.as_bytes(),
                b2_listed.print.as_bytes(),
                crate::twin::kind(&b1_listed, &b2_listed).as_bytes()
            ));
            assert!(!is_twin_kind(
                b1_listed.print.as_bytes(),
                a1_listed.print.as_bytes(),
                crate::twin::kind(&b1_listed, &a1_listed).as_bytes()
            ));
            assert!(!is_twin_kind(
                b1_listed.print.as_bytes(),
                a2_listed.print.as_bytes(),
                crate::twin::kind(&b1_listed, &a2_listed).as_bytes()
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn donor_cache_evicts_least_recently_used_at_capacity_64() {
        let mut cache = DonorCacheState::default();
        let dummy = std::sync::Arc::new(crate::articlefetcher::DonorParsedNzb {
            files: Vec::new(),
        });
        for id in 1..=MAX_CACHED_DONORS as i32 {
            cache.touch_lru(id);
            cache.parsed_donors.insert(id, Arc::clone(&dummy));
        }
        // Touch donor 1 so donor 2 becomes the least-recently-used entry.
        cache.touch_lru(1);
        while cache.donor_lru.len() >= MAX_CACHED_DONORS {
            if let Some(evict) = cache.donor_lru.pop_front() {
                cache.parsed_donors.remove(&evict);
            }
        }
        let new_id = (MAX_CACHED_DONORS as i32) + 1;
        cache.touch_lru(new_id);
        cache.parsed_donors.insert(new_id, Arc::clone(&dummy));

        assert!(cache.parsed_donors.contains_key(&1), "LRU touch must preserve hot donor 1");
        assert!(!cache.parsed_donors.contains_key(&2), "cold donor 2 must be evicted");
        assert!(cache.parsed_donors.contains_key(&new_id));
        assert_eq!(cache.parsed_donors.len(), MAX_CACHED_DONORS);
    }
}
