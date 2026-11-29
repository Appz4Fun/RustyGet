//! Dead RAR volumes: volumes of a stored RAR set that arrived with no article at all.
//!
//! Such a volume leaves nothing on disk, not even its headers, so neither a hole skip nor an
//! in-place patch can reach it. Its place in the inner file can still be worked out: every
//! middle volume of a set is cut to the same size and carries one stored part of the same
//! member behind the same headers, so a sibling volume tells how many inner bytes the dead
//! one held, and the volumes before it tell where those bytes start.
//!
//! [`plan`] works out that inner range. Live stream repair then fetches the bytes from a
//! verified duplicate (a twin or an alt in any packing) into a scratch file, and
//! [`synthesize_frame`] rebuilds the headers around them from the sibling, so direct unpack
//! can read the volume as a virtual one. The archive on disk is never written: the rebuilt
//! headers and the borrowed data live outside it, and the extraction's own checks (the part
//! checksum computed over the borrowed bytes, the member checksum stored in the last volume)
//! still have to pass.

use std::path::{Path, PathBuf};

/// What is known about one volume of a set, in set order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VolumeState {
    /// On disk with readable headers.
    Readable(Geometry),
    /// No article arrived: nothing of it is on disk. `encoded_size` is what the nzb lists
    /// for it (0 when unknown).
    Dead { encoded_size: i64 },
    /// Not downloaded yet, or unreadable for another reason: its place is unknown.
    Unknown,
}

/// A readable volume's layout and the inner member's part in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    /// 3 for RAR 1.5 to 4, 5 for RAR5 (as `rarreader` reports it).
    pub version: i32,
    /// Size of the volume file.
    pub size: i64,
    /// Where the member's stored part starts in the volume.
    pub data_offset: i64,
    /// Length of that part.
    pub packed_size: i64,
    /// The part continues a previous volume and goes on in the next one.
    pub middle: bool,
}

impl Geometry {
    fn tail_len(&self) -> i64 {
        self.size - self.data_offset - self.packed_size
    }
}

/// Where a dead volume's bytes belong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// The dead volume's position in the set.
    pub index: usize,
    /// The sibling volume its geometry and headers are taken from.
    pub template: usize,
    /// First inner byte the volume held.
    pub inner_offset: i64,
    /// Inner bytes it held.
    pub packed_size: i64,
    /// Where those bytes start in the volume (after its headers).
    pub data_offset: i64,
    /// The set's last volume: its part closes the file and no volume follows it.
    pub last: bool,
}

/// Bytes a RAR5 volume number takes in the main header (a vint).
fn rar5_volnum_len(index: usize) -> i64 {
    let mut v = index as u64;
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

/// Plans every dead volume whose place can be proven from the volumes before it.
///
/// A dead volume is planned when it is neither the first nor the last one of the set, every
/// volume before it is readable or planned, and a readable middle sibling gives its geometry:
/// the nearest one before it and the nearest one after it (when there is one) must agree. In
/// RAR5 a volume's number is part of its main header, so siblings whose number takes as many
/// bytes are preferred; one from the other side of that boundary is shifted by the
/// difference. When the nzb lists the dead volume's size it has to fit the sibling's (yEnc
/// adds 1 to 4 percent), which rules out a short last volume. `inner_size` bounds every range.
pub fn plan(volumes: &[VolumeState], inner_size: i64) -> Vec<Plan> {
    plan_with_stop(volumes, inner_size).0
}

/// Why [`plan_with_stop`] stopped before the end of the set. Volumes are numbered from 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// The first volume has no readable headers.
    FirstNotReadable,
    /// The volume is not on disk, or not readable yet.
    NotReadable { volume: usize },
    /// No readable middle sibling gives the dead volume's layout.
    NoTemplate { volume: usize },
    /// The dead volume may be the set's (shorter) last one.
    MaybeLast { volume: usize },
    /// The dead volume would be the set's last, and no par2 length shows it holds nothing
    /// after the inner file's end (another member behind it would be lost).
    LastNotProven { volume: usize, par2_length: Option<i64>, expected: i64 },
    /// The nzb lists a size that does not fit the sibling's layout.
    SizeMismatch { volume: usize, encoded_size: i64, expected: i64 },
    /// The dead volume would end past the inner file.
    PastInnerEnd { volume: usize },
    /// The volumes up to this one hold more than the inner file.
    Overflow { volume: usize },
}

impl std::fmt::Display for StopReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::FirstNotReadable => f.write_str("volume 1 is not readable"),
            Self::NotReadable { volume } => {
                write!(f, "volume {volume} is not on disk or not readable yet")
            }
            Self::NoTemplate { volume } => {
                write!(f, "no readable sibling gives volume {volume}'s layout")
            }
            Self::MaybeLast { volume } => write!(f, "volume {volume} may be the set's last"),
            Self::LastNotProven { volume, par2_length: None, .. } => write!(
                f,
                "volume {volume} would be the set's last, and no par2 file gives its length"
            ),
            Self::LastNotProven { volume, par2_length: Some(len), expected } => write!(
                f,
                "volume {volume} would be the set's last, but par2 lists it at {len} bytes, not \
                 {expected}: it holds more than the inner file's end"
            ),
            Self::SizeMismatch { volume, encoded_size, expected } => write!(
                f,
                "volume {volume} is listed at {encoded_size} bytes, which does not fit a \
                 {expected}-byte volume like its sibling"
            ),
            Self::PastInnerEnd { volume } => {
                write!(f, "volume {volume} would end past the inner file")
            }
            Self::Overflow { volume } => {
                write!(f, "the volumes up to {volume} hold more than the inner file")
            }
        }
    }
}

/// [`plan`], plus why planning stopped before the end of `volumes`, if it did. For the log.
/// Never plans a dead last volume: see [`plan_with_last`].
pub fn plan_with_stop(volumes: &[VolumeState], inner_size: i64) -> (Vec<Plan>, Option<StopReason>) {
    plan_with_last(volumes, inner_size, None)
}

/// Which length par2 gives a set's dead last RAR5 volume fits, rebuilt from a middle sibling
/// whose part's data starts at `data_offset` and is followed by `tail_len` bytes: zipfast's
/// [`zipfast::map::rar5_last_volume_len`] (rar 7 pads each middle volume behind its end block,
/// which the last one lacks; within its margins no other member's header fits behind the inner
/// file). None for a length that fits neither build, or no length.
fn last_volume_fit(
    data_offset: i64,
    packed: i64,
    tail_len: i64,
    last_length: Option<i64>,
) -> (zipfast::map::LastVolumeLen, Option<zipfast::map::LastVolumeFit>) {
    let u = |v: i64| u64::try_from(v).unwrap_or(0);
    let lengths = zipfast::map::rar5_last_volume_len(u(data_offset), u(packed), u(tail_len));
    let fit = last_length.and_then(|len| u64::try_from(len).ok()).and_then(|len| lengths.fit(len));
    (lengths, fit)
}

/// [`plan_with_stop`], also planning a dead last volume the inner file ends in when
/// `last_length` (the volume's exact length, from par2) shows it holds that end and nothing
/// more: a member after it would otherwise be dropped without a word.
pub fn plan_with_last(
    volumes: &[VolumeState],
    inner_size: i64,
    last_length: Option<i64>,
) -> (Vec<Plan>, Option<StopReason>) {
    let mut out = Vec::new();
    let Some(VolumeState::Readable(first)) = volumes.first() else {
        return (out, Some(StopReason::FirstNotReadable));
    };
    let last = volumes.len() - 1;
    let mut offset = first.packed_size;
    for (i, state) in volumes.iter().enumerate().skip(1) {
        let volume = i + 1;
        match state {
            VolumeState::Readable(g) => offset += g.packed_size,
            VolumeState::Unknown => return (out, Some(StopReason::NotReadable { volume })),
            VolumeState::Dead { encoded_size } => {
                let Some((template, g)) = template_for(volumes, i) else {
                    return (out, Some(StopReason::NoTemplate { volume }));
                };
                // The last volume listed holds what is left of the inner file when the file
                // ends inside it: the set's last volume, its part shorter, closing the file.
                // Only RAR5 is rebuilt so (its last part goes without a checksum); a RAR 1.5-4
                // last part must carry the whole file's checksum, which is not known.
                let closes = i == last && offset + g.packed_size >= inner_size;
                if closes && (g.version != 5 || offset >= inner_size) {
                    return (out, Some(StopReason::MaybeLast { volume }));
                }
                let packed = if closes { inner_size - offset } else { g.packed_size };
                let mut size = g.data_offset + packed + g.tail_len();
                // A set's last volume may end with just its end block: what follows a middle
                // sibling's part (a quick-open record, padding to the volume size, as rar 7
                // writes them) need not be in it. par2's length tells which: exactly that, or a
                // byte or two shorter, never longer.
                let fit = if closes {
                    let (lengths, fit) = last_volume_fit(g.data_offset, packed, g.tail_len(), last_length);
                    if fit == Some(zipfast::map::LastVolumeFit::Bare) {
                        size = lengths.bare as i64;
                    }
                    fit
                } else {
                    None
                };
                let encoded_size = *encoded_size;
                // A last volume par2 gives the length of (exactly the rebuilt one's, or within
                // its slack) is checked against that length: the rebuilt size can be a few bytes
                // over the real one (a middle sibling's padding behind its end block), and an
                // nzb that lists decoded sizes lists the real one (soak r0002: listed 685335,
                // par2 685335, rebuilt 685343).
                let listed_like = match last_length {
                    Some(len) if fit.is_some() => len,
                    _ => size,
                };
                // yEnc's own lines weigh more in a short last volume: a little slack on top.
                let slack = listed_like / 16 + if closes { 1024 } else { 0 };
                if encoded_size > 0 && (encoded_size < listed_like || encoded_size > listed_like + slack) {
                    let stop = StopReason::SizeMismatch { volume, encoded_size, expected: listed_like };
                    return (out, Some(stop));
                }
                if packed <= 0 || offset + packed > inner_size {
                    return (out, Some(StopReason::PastInnerEnd { volume }));
                }
                if closes && fit.is_none() {
                    let stop =
                        StopReason::LastNotProven { volume, par2_length: last_length, expected: size };
                    return (out, Some(stop));
                }
                out.push(Plan {
                    index: i,
                    template,
                    inner_offset: offset,
                    packed_size: packed,
                    data_offset: g.data_offset,
                    last: closes,
                });
                offset += packed;
            }
        }
        if offset > inner_size {
            // Something before does not add up: plan nothing past it.
            return (out, Some(StopReason::Overflow { volume }));
        }
    }
    (out, None)
}

/// The geometry dead volume `i` would have, from its siblings, and the sibling it came from.
fn template_for(volumes: &[VolumeState], i: usize) -> Option<(usize, Geometry)> {
    let last = volumes.len() - 1;
    let middle = |j: usize| match &volumes[j] {
        VolumeState::Readable(g) if j != 0 && j != last && g.middle => Some(*g),
        _ => None,
    };
    let version = (1..last).find_map(middle)?.version;
    // In RAR5 the volume number's length moves the data start; RAR 1.5-4 have no number there.
    let shift = |j: usize| {
        if version == 5 {
            rar5_volnum_len(i) - rar5_volnum_len(j)
        } else {
            0
        }
    };
    let adjust = |j: usize, g: Geometry| Geometry {
        data_offset: g.data_offset + shift(j),
        packed_size: g.packed_size - shift(j),
        ..g
    };
    let same_class = |j: usize| shift(j) == 0;
    let before = (1..i)
        .rev()
        .find(|&j| middle(j).is_some_and(|g| g.version == version) && same_class(j));
    let after =
        (i + 1..last).find(|&j| middle(j).is_some_and(|g| g.version == version) && same_class(j));
    let pick = |j: usize| (j, adjust(j, middle(j).unwrap_or_else(|| unreachable!())));
    let chosen = match (before, after) {
        (Some(b), Some(a)) => {
            let (gb, ga) = (pick(b).1, pick(a).1);
            if gb != ga {
                return None;
            }
            pick(b)
        }
        (Some(b), None) => pick(b),
        (None, Some(a)) => pick(a),
        (None, None) => {
            // Only siblings on the other side of a RAR5 number-length boundary: shift one.
            let j = (1..i)
                .rev()
                .chain(i + 1..last)
                .find(|&j| middle(j).is_some_and(|g| g.version == version))?;
            pick(j)
        }
    };
    (chosen.1.packed_size > 0).then_some(chosen)
}

/// Name prefix of the scratch files beside the volumes that hold borrowed data.
pub const SCRATCH_PREFIX: &str = ".rustyget-deadvol-";

/// Scratch file name (in the download directory) for dead volume `volume_name`.
pub fn scratch_name(volume_name: &[u8]) -> Vec<u8> {
    let mut name = SCRATCH_PREFIX.as_bytes().to_vec();
    name.extend_from_slice(volume_name);
    name.extend_from_slice(b".data");
    name
}

/// True for a scratch file this module made.
pub fn is_scratch(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with(SCRATCH_PREFIX) && n.ends_with(".data"))
}

/// A volume as the extraction reads it in place of a dead one: rebuilt headers around data
/// borrowed from a duplicate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualVolume {
    pub head: Vec<u8>,
    pub data: PathBuf,
    pub data_len: u64,
    pub tail: Vec<u8>,
    /// Byte ranges of this volume (offsets in the whole volume, head included) not borrowed
    /// yet, sorted and disjoint. A volume handed over before its borrow finished reads these
    /// as holes, so extraction goes past them and they are patched once borrowed.
    pub holes: Vec<(u64, u64)>,
}

impl VirtualVolume {
    pub fn len(&self) -> u64 {
        self.head.len() as u64 + self.data_len + self.tail.len() as u64
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Why [`synthesize_frame`] or [`check_frame`] refused a rebuilt volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// Only RAR 1.5-4 (3) and RAR5 (5) volumes can be rebuilt.
    UnsupportedVersion(i32),
    /// The sibling's headers cannot serve as a template.
    Sibling { format: &'static str, what: &'static str },
    /// The rebuilt headers do not read back with the header reader.
    ReadBack,
    /// The rebuilt headers read back without a file.
    NoFile,
    /// The rebuilt headers read back as something else than the expected part.
    Mismatch {
        filename: String,
        stored: bool,
        split_before: bool,
        split_after: bool,
        packed_size: i64,
        data_offset: i64,
    },
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedVersion(v) => write!(f, "RAR version {v} cannot be rebuilt"),
            Self::Sibling { format, what } => write!(f, "{format} sibling headers: {what}"),
            Self::ReadBack => f.write_str("rebuilt headers do not read back"),
            Self::NoFile => f.write_str("rebuilt headers hold no file"),
            Self::Mismatch { filename, stored, split_before, split_after, packed_size, data_offset } => {
                write!(
                    f,
                    "rebuilt headers read back as {filename} (stored {stored}, split \
                     {split_before}/{split_after}, {packed_size} bytes at {data_offset})"
                )
            }
        }
    }
}

impl std::error::Error for FrameError {}

/// Volume number `number` of sibling `template`, moved to volume `index`.
fn shifted_volume_number(number: u64, index: usize, template: usize) -> Option<u64> {
    number
        .checked_add(u64::try_from(index).ok()?)?
        .checked_sub(u64::try_from(template).ok()?)
}

/// Rebuilds the headers of dead volume `index` from those of sibling `template`.
///
/// `head` is the sibling's bytes in front of its stored part, `tail` the bytes behind it. The
/// result carries the dead volume's number, part length `packed` and part checksum
/// `part_crc` (CRC32 of the borrowed bytes), with the header checksums recomputed. Without
/// `part_crc` a RAR5 part carries no part checksum at all (the CRC32 flag is cleared): the
/// volume can then be handed over before every byte is borrowed, and the member checksum in
/// the last volume still checks the whole file. A RAR 1.5-4 header always has the field:
/// without `part_crc` it carries 0, which a persistent session opted in with
/// `ProgressiveOptions::rar4_unknown_part_crc` takes as "not known yet" for a part that
/// continues in the next volume (every rebuilt part does). With `last` the volume is the
/// set's last (RAR5 only): its part closes the file, its end header says no volume follows,
/// and `part_crc` is the whole file's CRC32, which a last part stores. Records
/// that point at other places in the sibling (RAR5's locator and quick-open data, RAR 1.5-4's
/// recovery record and archive checksum) are left out: they describe the sibling, and an
/// extraction does not need them. Encrypted parts and parts with another hash than CRC32 are
/// refused.
pub fn synthesize_frame(
    version: i32,
    head: &[u8],
    tail: &[u8],
    template: usize,
    index: usize,
    packed: u64,
    part_crc: Option<u32>,
    last: bool,
) -> Result<(Vec<u8>, Vec<u8>), FrameError> {
    match version {
        5 => rar5::frame(head, tail, template, index, packed, part_crc, last),
        3 if last => Err(FrameError::Sibling {
            format: "RAR4",
            what: "a last volume needs the whole file's checksum",
        }),
        3 => rar4::frame(
            head,
            tail,
            template,
            index,
            packed,
            // 0: not known yet, see `rar4::frame`.
            part_crc.unwrap_or(0),
        ),
        v => Err(FrameError::UnsupportedVersion(v)),
    }
}

/// The part checksum stored by the file header that ends RAR5 `head` (a volume's bytes in
/// front of a part): CRC32 of the part for a part that goes on in the next volume.
pub fn rar5_part_crc(head: &[u8]) -> Option<u32> {
    rar5::part_crc(head)
}

/// `head` with its part checksum set to `part_crc`, for a volume handed over before its
/// part checksum was known and completed since. A RAR 1.5-4 head carries 0 until then (see
/// [`synthesize_frame`]); the field has the same size either way, so the layout stays. A RAR5
/// head comes back unchanged: it goes without a part checksum.
pub fn with_part_crc(head: &[u8], part_crc: u32) -> Vec<u8> {
    let mut out = head.to_vec();
    rar4::set_part_crc(&mut out, part_crc);
    out
}

/// Where the last file's data of the RAR5 volume at `path` ends, the volume's length, whether
/// that file goes on in the next volume, and whether the volume's end block says another
/// volume follows. None when its headers cannot be read.
fn data_end(path: &[u8]) -> Option<(u64, u64, bool, bool)> {
    let (_, vol, files) = crate::rarreader::read_volume_file(path, b"", false);
    // RAR 1.5-4 end blocks carry their volume's number and checksum: not copied as they are.
    if vol.version != 5 || vol.encrypted {
        return None;
    }
    let last = files.last()?;
    let end = u64::try_from(last.data_offset.checked_add(last.packed_size)?).ok()?;
    let len = std::fs::metadata(crate::fsops::path(path)).ok()?.len();
    (end <= len).then_some((end, len, last.split_after, vol.has_next_volume))
}

/// Restores the bytes behind the file data of RAR5 volume `path` (its end block and the
/// records next to it) from `sibling`, a volume of the same set, when every lost range in
/// `holes` (`start`, `end`) lies there. Those bytes are no part of any file, so no duplicate
/// lends them and only a par2 repair could, which a damaged par2 set cannot: the volume would
/// stay damaged although every byte of its file is back. Only for a volume whose last file
/// goes on in the next volume (nothing else can follow that file in it, and another volume
/// must), from a sibling that ends alike: its file going on too, its end block saying another
/// volume follows, the same length behind its data. True when written.
pub fn restore_tail_from_sibling(path: &[u8], holes: &[(u64, u64)], sibling: &[u8]) -> bool {
    restore_tail_from_sibling_checked(path, holes, sibling).unwrap_or(false)
}

/// [`restore_tail_from_sibling`] telling a write that failed part way (`Err`: the volume may
/// hold some of the new bytes) from one that did not apply (`Ok(false)`: nothing written).
fn restore_tail_from_sibling_checked(
    path: &[u8],
    holes: &[(u64, u64)],
    sibling: &[u8],
) -> std::io::Result<bool> {
    use std::io::{Read, Seek, SeekFrom, Write};
    let Some((end, len, true, _)) = data_end(path) else {
        return Ok(false);
    };
    if holes.is_empty() || holes.iter().any(|&(s, e)| s < end || e > len || s >= e) {
        return Ok(false);
    }
    let Some((s_end, s_len, true, true)) = data_end(sibling) else {
        return Ok(false);
    };
    if s_len - s_end != len - end {
        return Ok(false);
    }
    let tail = (|| -> std::io::Result<Vec<u8>> {
        let mut f = std::fs::File::open(crate::fsops::path(sibling))?;
        f.seek(SeekFrom::Start(s_end))?;
        let mut buf = vec![0u8; (s_len - s_end) as usize];
        f.read_exact(&mut buf)?;
        Ok(buf)
    })();
    let Ok(tail) = tail else {
        return Ok(false);
    };
    (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(crate::fsops::path(path))?;
        for &(s, e) in holes {
            f.seek(SeekFrom::Start(s))?;
            f.write_all(&tail[(s - end) as usize..(e - end) as usize])?;
        }
        f.flush()
    })()
    .map(|()| true)
}

/// Checks a rebuilt volume with the regular header reader: it has to read as volume `index`
/// holding a stored middle part of `inner_name` that starts right after `head` and runs for
/// `packed` bytes.
pub fn check_frame(
    head: &[u8],
    tail: &[u8],
    packed: u64,
    inner_name: &[u8],
    last: bool,
) -> Result<(), FrameError> {
    struct Frame<'a> {
        head: &'a [u8],
        packed: u64,
        tail: &'a [u8],
    }
    impl crate::rarreader::Source for Frame<'_> {
        fn size(&mut self) -> i64 {
            (self.head.len() as u64 + self.packed + self.tail.len() as u64) as i64
        }
        fn read(&mut self, offset: i64, buf: &mut [u8]) -> bool {
            let Ok(mut at) = u64::try_from(offset) else {
                return false;
            };
            if at + buf.len() as u64 > self.size() as u64 {
                return false;
            }
            let head = self.head.len() as u64;
            for b in buf.iter_mut() {
                *b = if at < head {
                    self.head[at as usize]
                } else if at < head + self.packed {
                    0
                } else {
                    self.tail[(at - head - self.packed) as usize]
                };
                at += 1;
            }
            true
        }
    }
    let mut src = Frame { head, packed, tail };
    let mut vol = crate::rarreader::Volume::default();
    let mut files: Vec<crate::rarreader::RarFile> = Vec::new();
    let ok = crate::rarreader::read_from(&mut vol, &mut src, None, &mut files);
    if !ok && files.is_empty() {
        return Err(FrameError::ReadBack);
    }
    let Some(f) = files.first() else {
        return Err(FrameError::NoFile);
    };
    let base = |n: &[u8]| -> Vec<u8> {
        n.rsplit(|&b| b == b'/' || b == b'\\')
            .next()
            .unwrap_or(n)
            .to_vec()
    };
    if base(&f.filename) != base(inner_name)
        || !f.stored
        || f.encrypted_data
        || !f.split_before
        || f.split_after == last
        || f.packed_size != packed as i64
        || f.data_offset != head.len() as i64
    {
        return Err(FrameError::Mismatch {
            filename: String::from_utf8_lossy(&f.filename).into_owned(),
            stored: f.stored,
            split_before: f.split_before,
            split_after: f.split_after,
            packed_size: f.packed_size,
            data_offset: f.data_offset,
        });
    }
    Ok(())
}

mod rar5 {
    use super::FrameError;

    const SIG: &[u8] = b"Rar!\x1a\x07\x01\x00";
    const HFL_EXTRA: u64 = 0x01;
    const HFL_DATA: u64 = 0x02;
    const HFL_SPLIT_BEFORE: u64 = 0x08;
    const HFL_SPLIT_AFTER: u64 = 0x10;
    const MHFL_VOLNUMBER: u64 = 0x02;
    const FHFL_MTIME: u64 = 0x02;
    const FHFL_CRC32: u64 = 0x04;
    const HEAD_MAIN: u64 = 1;
    const HEAD_FILE: u64 = 2;
    const HEAD_ENDARC: u64 = 5;
    const EXTRA_CRYPT: u64 = 1;
    const EXTRA_HASH: u64 = 2;
    const EHFL_NEXTVOLUME: u64 = 0x01;

    pub(super) fn vint(b: &[u8], p: &mut usize) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let c = *b.get(*p)?;
            *p += 1;
            v |= u64::from(c & 0x7f) << shift;
            if c & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }

    pub(super) fn put_vint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let c = (v & 0x7f) as u8;
            v >>= 7;
            out.push(c | if v != 0 { 0x80 } else { 0 });
            if v == 0 {
                break;
            }
        }
    }

    /// One header block: its type, flags and the header bytes (from the type on), plus the
    /// length of the data area that follows it.
    struct Block<'a> {
        kind: u64,
        flags: u64,
        header: &'a [u8],
        data_len: u64,
        /// Offset of the first byte behind the type and flags in `header`.
        body: usize,
        extra_len: u64,
    }

    fn block<'a>(b: &'a [u8], p: &mut usize) -> Option<Block<'a>> {
        let start = *p;
        *p += 4; // header CRC
        let size = vint(b, p)? as usize;
        let h = b.get(*p..p.checked_add(size)?)?;
        let _ = start;
        *p += size;
        let mut q = 0;
        let kind = vint(h, &mut q)?;
        let flags = vint(h, &mut q)?;
        let extra_len = if flags & HFL_EXTRA != 0 {
            vint(h, &mut q)?
        } else {
            0
        };
        let data_len = if flags & HFL_DATA != 0 {
            vint(h, &mut q)?
        } else {
            0
        };
        Some(Block {
            kind,
            flags,
            header: h,
            data_len,
            body: q,
            extra_len,
        })
    }

    fn emit(out: &mut Vec<u8>, header: &[u8]) {
        let mut sized = Vec::with_capacity(header.len() + 3);
        put_vint(&mut sized, header.len() as u64);
        sized.extend_from_slice(header);
        out.extend_from_slice(&crc32fast::hash(&sized).to_le_bytes());
        out.extend_from_slice(&sized);
    }

    /// Where a file or service header's CRC32 field sits in `h` (from its type on), if it
    /// has one.
    fn crc32_field(h: &[u8], body: usize) -> Option<Option<usize>> {
        let mut q = body;
        let fflags = vint(h, &mut q)?;
        vint(h, &mut q)?; // unpacked size
        vint(h, &mut q)?; // attributes
        if fflags & FHFL_MTIME != 0 {
            q += 4;
        }
        Some((fflags & FHFL_CRC32 != 0).then_some(q).filter(|&q| q + 4 <= h.len()))
    }

    /// The CRC32 stored by the file header that ends `head` (a volume's bytes in front of a
    /// part): the part's own header, behind any other files (an nfo, say) and their data.
    pub(super) fn part_crc(head: &[u8]) -> Option<u32> {
        if !head.starts_with(SIG) {
            return None;
        }
        let mut p = SIG.len();
        while p < head.len() {
            let b = block(head, &mut p)?;
            if b.kind == HEAD_FILE && p == head.len() {
                let at = crc32_field(b.header, b.body)??;
                return Some(u32::from_le_bytes(b.header.get(at..at + 4)?.try_into().ok()?));
            }
            p = p.checked_add(usize::try_from(b.data_len).ok()?)?;
        }
        None
    }

    /// Quick-open data is a run of records, each a CRC32 over its size and body, then the
    /// size (a vint) and the body: recomputes those CRCs after a copied header in a body
    /// changed. Stops at anything that does not read as a record.
    const HEAD_SERVICE: u64 = 3;

    pub(super) fn tail_is_rebuilt(tail: &[u8]) -> bool {
        let mut p = 0;
        while p < tail.len() {
            let Some(b) = block(tail, &mut p) else { return true };
            if b.kind == HEAD_SERVICE {
                // file flags, unpacked size, attributes, [mtime], [crc32], compression, host
                // OS, then the name.
                let h = b.header;
                let mut q = b.body;
                let name = (|| {
                    let fflags = vint(h, &mut q)?;
                    vint(h, &mut q)?;
                    vint(h, &mut q)?;
                    if fflags & FHFL_MTIME != 0 {
                        q += 4;
                    }
                    if fflags & FHFL_CRC32 != 0 {
                        q += 4;
                    }
                    vint(h, &mut q)?;
                    vint(h, &mut q)?;
                    let n = vint(h, &mut q)? as usize;
                    h.get(q..q.checked_add(n)?)
                })();
                if name != Some(b"QO".as_slice()) {
                    return false;
                }
            }
            match p.checked_add(b.data_len as usize).filter(|&e| e <= tail.len()) {
                Some(e) => p = e,
                None => return false,
            }
        }
        true
    }

    fn reseal_records(data: &mut [u8]) {
        let mut p = 0;
        while p + 4 < data.len() {
            let mut q = p + 4;
            let Some(size) = vint(data, &mut q).filter(|&n| n > 0) else { return };
            let Some(end) = q.checked_add(size as usize).filter(|&e| e <= data.len()) else {
                return;
            };
            let crc = crc32fast::hash(&data[p + 4..end]);
            data[p..p + 4].copy_from_slice(&crc.to_le_bytes());
            p = end;
        }
    }

    pub(super) fn faithful_frame(
        head: &[u8],
        tail: &[u8],
        template: usize,
        index: usize,
        part_crc: u32,
    ) -> Result<(Vec<u8>, Vec<u8>), FrameError> {
        let bad = |what: &'static str| FrameError::Sibling { format: "RAR5", what };
        if !head.starts_with(SIG) {
            return Err(bad("no signature"));
        }
        let mut out = SIG.to_vec();
        let mut p = SIG.len();
        // The sibling's file header block as stored and as rebuilt: quick-open data behind
        // the part keeps a copy of it.
        let mut file_block: Option<(Vec<u8>, Vec<u8>)> = None;
        while p < head.len() {
            let start = p;
            let b = block(head, &mut p).ok_or_else(|| bad("truncated header"))?;
            let mut h = b.header.to_vec();
            match b.kind {
                HEAD_MAIN => {
                    let mut q = b.body;
                    let aflags = vint(b.header, &mut q).ok_or_else(|| bad("main header"))?;
                    if aflags & MHFL_VOLNUMBER == 0 {
                        return Err(bad("main header without a volume number"));
                    }
                    let at = q;
                    let number = vint(b.header, &mut q).ok_or_else(|| bad("volume number"))?;
                    let number = super::shifted_volume_number(number, index, template)
                        .ok_or_else(|| bad("volume number"))?;
                    let mut v = Vec::new();
                    put_vint(&mut v, number);
                    h.splice(at..q, v);
                    emit(&mut out, &h);
                }
                HEAD_FILE => {
                    if p != head.len() {
                        return Err(bad("file header does not end in front of its data"));
                    }
                    if let Some(at) = crc32_field(&h, b.body).ok_or_else(|| bad("file header"))? {
                        h[at..at + 4].copy_from_slice(&part_crc.to_le_bytes());
                    }
                    let at = out.len();
                    emit(&mut out, &h);
                    file_block = Some((head[start..p].to_vec(), out[at..].to_vec()));
                }
                _ => emit(&mut out, &h),
            }
        }
        let (old_block, new_block) = file_block.ok_or_else(|| bad("no file header"))?;
        let mut end = Vec::new();
        let mut p = 0;
        while p < tail.len() {
            let start = p;
            // Behind the last header: padding (zeros in usual sets), kept as it is.
            let Some(b) = block(tail, &mut p) else {
                end.extend_from_slice(&tail[start..]);
                break;
            };
            let Some(data_end) = p.checked_add(b.data_len as usize).filter(|&e| e <= tail.len())
            else {
                end.extend_from_slice(&tail[start..]);
                break;
            };
            let data = &tail[p..data_end];
            match data.windows(old_block.len()).position(|w| w == old_block.as_slice()) {
                Some(at) if old_block.len() == new_block.len() => {
                    let mut data = data.to_vec();
                    data[at..at + new_block.len()].copy_from_slice(&new_block);
                    reseal_records(&mut data);
                    let mut h = b.header.to_vec();
                    if let Some(c) = crc32_field(&h, b.body).flatten() {
                        h[c..c + 4].copy_from_slice(&crc32fast::hash(&data).to_le_bytes());
                    }
                    emit(&mut end, &h);
                    end.extend_from_slice(&data);
                }
                _ => end.extend_from_slice(&tail[start..data_end]),
            }
            p = data_end;
        }
        Ok((out, end))
    }

    /// A block at `at` in `b` whose header CRC checks out: its kind, its header (from the
    /// type on), the offset just behind the header and its data length.
    fn checked_block(b: &[u8], at: usize) -> Option<(Block<'_>, usize)> {
        let mut p = at;
        let blk = block(b, &mut p)?;
        let stored = u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?);
        (crc32fast::hash(b.get(at + 4..p)?) == stored).then_some((blk, p))
    }

    /// The name of a service header (`QO` for quick-open data, `RR` for a recovery record).
    fn service_name<'a>(b: &Block<'a>) -> Option<&'a [u8]> {
        let h = b.header;
        let mut q = b.body;
        let fflags = vint(h, &mut q)?;
        vint(h, &mut q)?; // unpacked size
        vint(h, &mut q)?; // attributes
        if fflags & FHFL_MTIME != 0 {
            q += 4;
        }
        if fflags & FHFL_CRC32 != 0 {
            q += 4;
        }
        vint(h, &mut q)?; // compression
        vint(h, &mut q)?; // host OS
        let n = vint(h, &mut q)? as usize;
        h.get(q..q.checked_add(n)?)
    }

    /// `v` as a vint of exactly `width` bytes (RAR pads a field it patches later this way).
    fn put_padded_vint(out: &mut Vec<u8>, mut v: u64, width: usize) -> Option<()> {
        for i in 0..width {
            let more = i + 1 < width;
            out.push((v & 0x7f) as u8 | if more { 0x80 } else { 0 });
            v >>= 7;
        }
        (v == 0).then_some(())
    }

    /// Rebuilds the first bytes of volume `index` (from 0) of a RAR5 set, its signature, main
    /// header and the header of the file its data starts with, from `tail`, the volume's last
    /// bytes (`file_size` long in all). RAR 5 and later keep a quick-open record behind the
    /// data of every volume holding an exact copy of each file header in it and where it
    /// sits, and the main header holds nothing but the volume flags, the number and where that
    /// record is. `None` unless the tail ends in a sound end block right behind a sound
    /// quick-open record (no recovery record), whose copied headers, each checked, run with
    /// their data back to back from the main header to the record.
    /// Whether a file header's compression information marks it solid.
    fn solid_file(b: &Block<'_>) -> Option<bool> {
        let h = b.header;
        let mut q = b.body;
        let file_flags = vint(h, &mut q)?;
        vint(h, &mut q)?; // unpacked size
        vint(h, &mut q)?; // attributes
        if file_flags & 0x02 != 0 {
            q += 4; // modification time
        }
        if file_flags & 0x04 != 0 {
            q += 4; // data CRC32
        }
        Some(vint(h, &mut q)? & 0x40 != 0)
    }

    /// Packed bytes of the first file part behind a head built by [`head_from_tail`].
    pub(super) fn first_data_len(head: &[u8]) -> Option<u64> {
        let mut p = SIG.len();
        while p < head.len() {
            let b = block(head, &mut p)?;
            if b.kind == HEAD_FILE {
                return Some(b.data_len);
            }
        }
        None
    }

    pub(super) fn head_from_tail(tail: &[u8], file_size: u64, index: usize) -> Option<Vec<u8>> {
        let base = file_size.checked_sub(tail.len() as u64)?;
        // The end block, then only padding.
        let end_at = (tail.len().saturating_sub(64)..tail.len()).rev().find(|&at| {
            checked_block(tail, at).is_some_and(|(b, e)| {
                b.kind == HEAD_ENDARC && tail[e..].iter().all(|&c| c == 0)
            })
        })?;
        // The quick-open service block, its data ending where the end block starts.
        let (qo_at, data) = (end_at.saturating_sub(1 << 16)..end_at).rev().find_map(|at| {
            let (b, e) = checked_block(tail, at)?;
            (b.kind == HEAD_SERVICE
                && b.flags & HFL_DATA != 0
                && e.checked_add(b.data_len as usize) == Some(end_at)
                && service_name(&b) == Some(b"QO".as_slice()))
            .then(|| (at, &tail[e..end_at]))
        })?;
        let qo_pos = base + qo_at as u64;
        // Its records: CRC32 over size and body; body = flags, offset back from the record
        // block, size, then that many bytes of a cached header block.
        let mut cached: Vec<(u64, &[u8], u64)> = Vec::new();
        let mut p = 0;
        while p < data.len() {
            let crc = u32::from_le_bytes(data.get(p..p + 4)?.try_into().ok()?);
            let mut q = p + 4;
            let size = vint(data, &mut q)? as usize;
            let end = q.checked_add(size).filter(|&e| e <= data.len())?;
            if crc32fast::hash(&data[p + 4..end]) != crc {
                return None;
            }
            vint(data, &mut q)?; // flags
            let back = vint(data, &mut q)?;
            let len = vint(data, &mut q)? as usize;
            let header = data.get(q..q.checked_add(len)?).filter(|_| q + len == end)?;
            let (b, e) = checked_block(header, 0).filter(|(_, e)| *e == header.len())?;
            // A solid archive sets a main-header flag the record does not keep: its head
            // cannot be rebuilt exactly. (A locked archive's flag is lost the same way and
            // shows nowhere; RAR's -k is rare.)
            if b.kind != HEAD_FILE || solid_file(&b)? {
                return None;
            }
            let _ = e;
            cached.push((qo_pos.checked_sub(back)?, header, b.data_len));
            p = end;
        }
        cached.sort_by_key(|c| c.0);
        let first = cached.first()?;
        // The volume number comes from the file name: only a later volume's first file goes
        // on from the volume before, so the first volume and a later one cannot be mixed up.
        let split_before = checked_block(first.1, 0)?.0.flags & HFL_SPLIT_BEFORE != 0;
        if split_before != (index > 0) {
            return None;
        }
        // Back to back: each header, its data, the next header... up to the record.
        let mut at = first.0;
        for &(pos, header, data_len) in &cached {
            if pos != at {
                return None;
            }
            at = pos.checked_add(header.len() as u64)?.checked_add(data_len)?;
        }
        if at != qo_pos {
            return None;
        }
        // The main header fills what is left in front of the first file header.
        let want = usize::try_from(first.0.checked_sub(SIG.len() as u64)?).ok()?;
        let locator = qo_pos.checked_sub(SIG.len() as u64)?;
        let main = [6usize, 1, 2, 3, 4, 5, 7, 8, 9, 10].into_iter().find_map(|width| {
            let mut rec = Vec::new();
            put_vint(&mut rec, 1); // locator record
            put_vint(&mut rec, 1); // quick-open offset present
            put_padded_vint(&mut rec, locator, width)?;
            let mut extra = Vec::new();
            put_vint(&mut extra, rec.len() as u64);
            extra.extend_from_slice(&rec);
            let mut h = Vec::new();
            put_vint(&mut h, HEAD_MAIN);
            put_vint(&mut h, HFL_EXTRA | 0x04); // extra area, skip if unknown
            put_vint(&mut h, extra.len() as u64);
            if index == 0 {
                put_vint(&mut h, 0x01); // volume
            } else {
                put_vint(&mut h, 0x01 | MHFL_VOLNUMBER);
                put_vint(&mut h, index as u64);
            }
            h.extend_from_slice(&extra);
            let mut out = Vec::new();
            emit(&mut out, &h);
            (out.len() == want).then_some(out)
        })?;
        let mut head = SIG.to_vec();
        head.extend_from_slice(&main);
        head.extend_from_slice(first.1);
        Some(head)
    }

    pub(super) fn frame(
        head: &[u8],
        tail: &[u8],
        template: usize,
        index: usize,
        packed: u64,
        part_crc: Option<u32>,
        last: bool,
    ) -> Result<(Vec<u8>, Vec<u8>), FrameError> {
        let bad = |what: &'static str| FrameError::Sibling { format: "RAR5", what };
        if !head.starts_with(SIG) {
            return Err(bad("no signature"));
        }
        let mut out = SIG.to_vec();
        let mut p = SIG.len();
        let mut have_file = false;
        while p < head.len() {
            let b = block(head, &mut p).ok_or_else(|| bad("truncated header"))?;
            match b.kind {
                HEAD_MAIN => {
                    // Main header: the archive flags and the volume number; the extra area
                    // (locator of the sibling's quick-open and recovery data) is left out.
                    let mut q = b.body;
                    let aflags = vint(b.header, &mut q).ok_or_else(|| bad("main header"))?;
                    let mut h = Vec::new();
                    put_vint(&mut h, 1);
                    put_vint(&mut h, b.flags & !(HFL_EXTRA | HFL_DATA));
                    put_vint(&mut h, aflags);
                    if aflags & MHFL_VOLNUMBER != 0 {
                        let number = vint(b.header, &mut q).ok_or_else(|| bad("volume number"))?;
                        let number = super::shifted_volume_number(number, index, template)
                            .ok_or_else(|| bad("volume number"))?;
                        put_vint(&mut h, number);
                    } else {
                        return Err(bad("main header without a volume number"));
                    }
                    emit(&mut out, &h);
                    if b.data_len != 0 {
                        return Err(bad("main header with data"));
                    }
                }
                HEAD_FILE => {
                    if p != head.len() {
                        return Err(bad("file header does not end in front of its data"));
                    }
                    let h = b.header;
                    let extra_at = h
                        .len()
                        .checked_sub(b.extra_len as usize)
                        .ok_or_else(|| bad("extra area"))?;
                    let mut q = b.body;
                    let fflags = vint(h, &mut q).ok_or_else(|| bad("file flags"))?;
                    let fields_start = q;
                    let _unpacked = vint(h, &mut q).ok_or_else(|| bad("size"))?;
                    let _attr = vint(h, &mut q).ok_or_else(|| bad("attributes"))?;
                    if fflags & FHFL_MTIME != 0 {
                        q += 4;
                    }
                    let crc_at = (fflags & FHFL_CRC32 != 0).then_some(q);
                    if crc_at.is_some() {
                        q += 4;
                    }
                    let comp_info = vint(h, &mut q).ok_or_else(|| bad("compression info"))?;
                    if (comp_info >> 7) & 7 != 0 {
                        return Err(bad("compressed part"));
                    }
                    let rest = h
                        .get(fields_start..extra_at)
                        .ok_or_else(|| bad("file header"))?;
                    let extra = &h[extra_at..];
                    let mut e = 0;
                    while e < extra.len() {
                        let size = vint(extra, &mut e).ok_or_else(|| bad("extra record"))? as usize;
                        let rec_end = e
                            .checked_add(size)
                            .filter(|&x| x <= extra.len())
                            .ok_or_else(|| bad("extra record"))?;
                        let mut r = e;
                        let kind = vint(extra, &mut r).ok_or_else(|| bad("extra record"))?;
                        match kind {
                            EXTRA_CRYPT => return Err(bad("encrypted part")),
                            EXTRA_HASH => return Err(bad("part hash other than CRC32")),
                            _ => {}
                        }
                        e = rec_end;
                    }
                    let mut rebuilt = Vec::new();
                    put_vint(&mut rebuilt, 2);
                    let split = if last {
                        HFL_SPLIT_BEFORE
                    } else {
                        HFL_SPLIT_BEFORE | HFL_SPLIT_AFTER
                    };
                    let flags = ((b.flags & !HFL_SPLIT_AFTER) | HFL_DATA | split)
                        & if extra.is_empty() {
                            !HFL_EXTRA
                        } else {
                            u64::MAX
                        };
                    put_vint(&mut rebuilt, flags);
                    if !extra.is_empty() {
                        put_vint(&mut rebuilt, extra.len() as u64);
                    }
                    put_vint(&mut rebuilt, packed);
                    let mut fields = rest.to_vec();
                    match (crc_at, part_crc) {
                        (Some(at), Some(crc)) => {
                            let at = at - fields_start;
                            fields[at..at + 4].copy_from_slice(&crc.to_le_bytes());
                            put_vint(&mut rebuilt, fflags);
                        }
                        (Some(at), None) => {
                            // No part checksum: the flag goes and so do its four bytes.
                            let at = at - fields_start;
                            fields.drain(at..at + 4);
                            put_vint(&mut rebuilt, fflags & !FHFL_CRC32);
                        }
                        (None, _) => put_vint(&mut rebuilt, fflags),
                    }
                    rebuilt.extend_from_slice(&fields);
                    rebuilt.extend_from_slice(extra);
                    emit(&mut out, &rebuilt);
                    have_file = true;
                }
                _ => {
                    if b.data_len != 0 {
                        return Err(bad("unexpected data in front of the file"));
                    }
                    // Any other header in front of the part (none in usual sets) is kept.
                    emit(&mut out, b.header);
                }
            }
        }
        if !have_file {
            return Err(bad("no file header"));
        }
        // Behind the part: only the end-of-archive header is kept (it says another volume
        // follows); service headers such as quick-open describe the sibling.
        let mut p = 0;
        let mut end = None;
        while p < tail.len() {
            let Some(b) = block(tail, &mut p) else { break };
            if b.kind == HEAD_ENDARC {
                let mut e = Vec::new();
                if last {
                    // The last volume's end header says no volume follows.
                    let mut q = b.body;
                    let end_flags = vint(b.header, &mut q).ok_or_else(|| bad("end header"))?;
                    if b.flags & (HFL_EXTRA | HFL_DATA) != 0 || q != b.header.len() {
                        return Err(bad("end header with more than its flags"));
                    }
                    let mut h = Vec::new();
                    put_vint(&mut h, HEAD_ENDARC);
                    put_vint(&mut h, b.flags);
                    put_vint(&mut h, end_flags & !EHFL_NEXTVOLUME);
                    emit(&mut e, &h);
                } else {
                    emit(&mut e, b.header);
                }
                end = Some(e);
                break;
            }
            p = p
                .checked_add(b.data_len as usize)
                .ok_or_else(|| bad("tail"))?;
        }
        let end = end.ok_or_else(|| bad("no end-of-archive header"))?;
        Ok((out, end))
    }
}

/// How many bytes at a volume's end [`rar5_head_from_tail`] looks at.
pub const HEAD_TAIL_SCAN: u64 = 1 << 17;

/// The first bytes of RAR5 volume `index` (from 0) rebuilt from its own last bytes `tail`
/// (the volume is `file_size` bytes long): its signature, main header and the header of the
/// file its data starts with, from the quick-open copy RAR 5 and later keep behind the data
/// of every volume. Lets a volume whose first article was lost in every copy (and in the
/// par2 set) be read, mapped and lent to again. `None` when the tail does not vouch for them
/// (no quick-open record, a recovery record, a comment or anything else in front).
pub fn rar5_head_from_tail(tail: &[u8], file_size: u64, index: usize) -> Option<Vec<u8>> {
    rar5::head_from_tail(tail, file_size, index)
}

/// [`restore_tail_from_sibling`] through the live-PAR write guard of the download folder
/// holding `path`, as [`restore_head_guarded`]: refused while a live repair owns the volume,
/// and a live session reading it re-checks the rewritten range from disk (otherwise the
/// file's identity changes and live PAR stops). True when written.
pub fn restore_tail_from_sibling_guarded(path: &[u8], holes: &[(u64, u64)], sibling: &[u8]) -> bool {
    let os = crate::fsops::path(path);
    let file = std::path::Path::new(&os);
    let Some(parent) = file.parent() else {
        return false;
    };
    let Ok(context) = crate::parlive::donor_write_context(parent, file) else {
        return false;
    };
    let live = context.watched_by_live_par();
    // A write that failed part way is an I/O error: `perform_io` stops live PAR for it. One
    // that did not apply wrote nothing (NotFound leaves live PAR's sources valid).
    let written = context
        .perform_io(|| match restore_tail_from_sibling_checked(path, holes, sibling)? {
            true => Ok(()),
            false => Err(std::io::ErrorKind::NotFound.into()),
        })
        .is_ok();
    if written {
        let start = holes.iter().map(|&(s, _)| s).min().unwrap_or(0);
        let end = holes.iter().map(|&(_, e)| e).max().unwrap_or(start);
        if !(live && context.range_replaced(start, end - start)) {
            context.invalidate_identity();
        }
    }
    written
}

/// Writes the first bytes of RAR5 volume `path`, number `index` (from 0), back from its own
/// quick-open record (see [`rar5_head_from_tail`]) when its first lost range in `holes`
/// (`start`, `end`, sorted) starts the file and what arrived behind the last one (at most
/// [`HEAD_TAIL_SCAN`] bytes of it) holds that record.
/// Bytes of the rebuilt head that did arrive must match. Returns the head's length when the
/// head is on disk (also when it already was): the volume's data starts there, and only
/// the rest of the first hole is part of the file it holds.
pub fn restore_head_from_tail(path: &[u8], holes: &[(u64, u64)], index: usize) -> Option<u64> {
    restore_head_and_data(path, holes, index).map(|(head, _)| head)
}

/// [`restore_head_from_tail`] through the live-PAR write guard of the download folder holding
/// `path`: refused while a live repair owns the volume, and a live session reading it re-checks
/// the rewritten range (otherwise the file's identity changes, as for any patch). Returns the
/// head's length and where the volume's first file data ends.
pub fn restore_head_guarded(path: &[u8], holes: &[(u64, u64)], index: usize) -> Option<(u64, u64)> {
    let os = crate::fsops::path(path);
    let file = std::path::Path::new(&os);
    let context = crate::parlive::donor_write_context(file.parent()?, file).ok()?;
    let live = context.watched_by_live_par();
    let (head, data_end) = context
        .perform_io(|| {
            restore_head_and_data(path, holes, index)
                .ok_or_else(|| std::io::ErrorKind::NotFound.into())
        })
        .ok()?;
    if !(live && context.range_replaced(0, head)) {
        context.invalidate_identity();
    }
    Some((head, data_end))
}

/// Largest header area read to rebuild a volume's tail: the volume's start up to its last file
/// header, with member data left as zeros (only headers are read). A volume whose last file
/// header lies further in (a large member in front of a small one) is left to its repair.
const TAIL_HEAD_MAX: u64 = 64 << 20;

/// Writes back the lost tail of RAR volume `path`: the quick-open data and end of archive
/// header behind its last file's data, which ends at `data_end`, rebuilt byte for byte by
/// zipfast (`rar5::rebuild_volume_tail`) from the volume's own headers and length. A RAR 1.5-4
/// volume's end block (`rar5::rebuild_rar4_volume_tail`) also records the CRC32 of every byte
/// in front of it, read from the volume (so none of them may be lost), and takes the set's
/// layout from an intact neighbouring volume; one whose last file ends in it is left alone
/// (whether volumes follow is then inferred, which zipfast does not call exact). Only bytes
/// inside `holes` (`offset`, `len`) are written, and only when zipfast is certain of them and
/// they agree with every tail byte that arrived. Returns the holes left (those in member data).
/// The write is announced to live PAR as a range replacement, as for a rebuilt head.
pub fn restore_tail_guarded(path: &[u8], holes: &[(u64, u64)], data_end: u64) -> Option<Vec<(u64, u64)>> {
    let os = crate::fsops::path(path);
    let file = std::path::Path::new(&os);
    let context = crate::parlive::donor_write_context(file.parent()?, file).ok()?;
    let live = context.watched_by_live_par();
    let (left, written) = context
        .perform_io(|| {
            restore_tail(file, holes, data_end).ok_or_else(|| std::io::ErrorKind::NotFound.into())
        })
        .ok()?;
    if let Some((start, len)) = written {
        if !(live && context.range_replaced(start, len)) {
            context.invalidate_identity();
        }
    }
    Some(left)
}

/// [`restore_tail_guarded`] without the live PAR bookkeeping: the holes left, and the range
/// rewritten (`offset`, `len`) when anything was.
fn restore_tail(
    file: &std::path::Path,
    holes: &[(u64, u64)],
    data_end: u64,
) -> Option<(Vec<(u64, u64)>, Option<(u64, u64)>)> {
    use std::io::{Read, Seek, SeekFrom, Write};
    use zipfast::map::{MapOptions, VolumeEnd};
    let holes = crate::progressive_unpack::merge_holes(holes);
    let mut f = std::fs::OpenOptions::new().read(true).write(true).open(file).ok()?;
    let len = f.metadata().ok()?.len();
    if data_end >= len {
        return None;
    }
    // The headers in front of the tail, read without the tail: every member piece up to the
    // last one, whose data ends at `data_end`.
    let name = file.file_name()?.to_os_string();
    let truncated = TruncatedVolume::open(&f, data_end)?;
    let map = {
        let mut builder =
            zipfast::map::VolumeMapBuilder::new(Box::new(truncated), MapOptions::new(name));
        match builder.poll_map(&mut std::task::Context::from_waker(std::task::Waker::noop())) {
            std::task::Poll::Ready(Ok(map)) => map,
            _ => return None,
        }
    };
    let rar4 = match map.format {
        zipfast::map::MapFormat::Rar5 => false,
        zipfast::map::MapFormat::Rar4 => true,
        _ => return None,
    };
    if !matches!(map.end, VolumeEnd::Truncated { offset } if offset == data_end) {
        return None;
    }
    // A RAR 1.5-4 end block records the CRC32 of every byte in front of it, data included:
    // only rebuilt when none of them is lost.
    if rar4 && holes.iter().any(|&(s, _)| s < data_end) {
        return None;
    }
    let last = map.members.last()?;
    if last.packed.end != data_end {
        return None;
    }
    // Header bytes only; holes in them would have stopped the walk above. Member data stays
    // zero: the rebuild reads only headers.
    let head_len = last.header.end;
    if head_len > TAIL_HEAD_MAX {
        return None;
    }
    let mut head = vec![0u8; usize::try_from(head_len).ok()?];
    let first_header = map.members.first()?.header.start;
    let mut regions: Vec<std::ops::Range<u64>> = vec![0..first_header];
    regions.extend(map.members.iter().map(|m| m.header.clone()));
    for r in regions {
        let (s, e) = (usize::try_from(r.start).ok()?, usize::try_from(r.end).ok()?);
        if e > head.len() || s > e {
            return None;
        }
        f.seek(SeekFrom::Start(r.start)).ok()?;
        f.read_exact(&mut head[s..e]).ok()?;
    }
    let more = last.split_after.then_some(true);
    let tail = if rar4 {
        let sibling = rar4_sibling_tail(file);
        let options = zipfast::rar5::Rar4TailOptions {
            more_volumes: more,
            volume_number: Some(rar_volume_number(file)?),
            sibling: sibling.as_deref(),
        };
        let mut data_crc = |offset: u64| -> Option<u32> {
            let mut src = std::fs::File::open(file).ok()?.take(offset);
            let mut hasher = crc32fast::Hasher::new();
            let mut buf = vec![0u8; 1 << 20];
            let mut read = 0u64;
            loop {
                let n = src.read(&mut buf).ok()?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                read += n as u64;
            }
            (read == offset).then(|| hasher.finalize())
        };
        zipfast::rar5::rebuild_rar4_volume_tail(&head, len, options, &mut data_crc).ok()?
    } else {
        zipfast::rar5::rebuild_volume_tail(&head, len, more).ok()?
    };
    let tail_len = (tail.bytes.len() as u64).checked_add(tail.padding)?;
    if !tail.exact || tail.offset != data_end || data_end.checked_add(tail_len)? != len {
        return None;
    }
    // The tail as rar wrote it: the rebuilt headers, then zeros.
    let mut rebuilt = tail.bytes;
    rebuilt.resize(usize::try_from(tail_len).ok()?, 0);
    let mut on_disk = vec![0u8; rebuilt.len()];
    f.seek(SeekFrom::Start(data_end)).ok()?;
    f.read_exact(&mut on_disk).ok()?;
    let lost = |at: u64| holes.iter().any(|&(s, l)| s <= at && at < s + l);
    // Every byte of the tail that arrived must be the rebuilt one.
    if (0..rebuilt.len()).any(|i| !lost(data_end + i as u64) && on_disk[i] != rebuilt[i]) {
        return None;
    }
    let mut written: Option<(u64, u64)> = None;
    if on_disk != rebuilt {
        for &(s, l) in &holes {
            let (from, to) = (s.max(data_end), (s + l).min(len));
            if from >= to {
                continue;
            }
            let i = (from - data_end) as usize..(to - data_end) as usize;
            f.seek(SeekFrom::Start(from)).ok()?;
            f.write_all(&rebuilt[i]).ok()?;
            written = Some(match written {
                Some((ws, wl)) => (ws.min(from), (ws + wl).max(to) - ws.min(from)),
                None => (from, to - from),
            });
        }
        f.flush().ok()?;
    }
    // The holes left are those in member data, cut at the data's end.
    let left = holes
        .iter()
        .filter(|&&(s, _)| s < data_end)
        .map(|&(s, l)| (s, l.min(data_end - s)))
        .collect();
    Some((left, written))
}

/// The zero-based place of RAR volume `file` in its set, from its name (`.partNN.rar`, or
/// `.rar` then `.r00`, `.r01`, ...). None for a name that is no volume name.
fn rar_volume_number(file: &std::path::Path) -> Option<u32> {
    zipfast::volume::next_volume(file)?;
    let mut cur = file.to_path_buf();
    let mut n = 0u32;
    while let Some(prev) = zipfast::volume::previous_volume(&cur) {
        n = n.checked_add(1).filter(|&n| n < 100_000)?;
        cur = prev;
    }
    Some(n)
}

/// The last bytes of an intact neighbour of RAR 1.5-4 volume `file` (the one before it, else the
/// one after it), through its end block: the set's end block flags and layout for
/// `rebuild_rar4_volume_tail`, which checks the block's CRC (a neighbour whose own end is lost
/// is passed over).
fn rar4_sibling_tail(file: &std::path::Path) -> Option<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let candidates = [zipfast::volume::previous_volume(file), zipfast::volume::next_volume(file)];
    candidates.into_iter().flatten().find_map(|p| {
        let mut f = std::fs::File::open(&p).ok()?;
        let len = f.metadata().ok()?.len();
        let take = len.min(64);
        f.seek(SeekFrom::Start(len - take)).ok()?;
        let mut tail = vec![0u8; take as usize];
        f.read_exact(&mut tail).ok()?;
        rar4_ends_with_end_block(&tail).then_some(tail)
    })
}

/// True when `tail` ends with a RAR 1.5-4 end of archive block whose header CRC is right.
/// OPEN ITEM (zipfast): its own check (`sibling_end`) is private; this lets the next neighbour
/// be tried when the first one's end is lost.
fn rar4_ends_with_end_block(tail: &[u8]) -> bool {
    (0..tail.len().saturating_sub(6)).rev().any(|at| {
        let h = &tail[at..];
        let size = u16::from_le_bytes([h[5], h[6]]) as usize;
        let flags = u16::from_le_bytes([h[3], h[4]]);
        // its size as its flags give it (data CRC, volume number, reserved bytes)
        let sized = 7
            + if flags & 0x0002 != 0 { 4 } else { 0 }
            + if flags & 0x0008 != 0 { 2 } else { 0 }
            + if flags & 0x0004 != 0 { 7 } else { 0 };
        h[2] == 0x7b
            && size == sized
            && size == h.len()
            && (crc32fast::hash(&h[2..]) & 0xffff) as u16 == u16::from_le_bytes([h[0], h[1]])
    })
}

/// A volume file read only up to `limit`: the walk of its headers stops there.
struct TruncatedVolume {
    file: std::fs::File,
    info: zipfast::progressive::SourceInfo,
}

impl TruncatedVolume {
    fn open(file: &std::fs::File, limit: u64) -> Option<Self> {
        let file = file.try_clone().ok()?;
        Some(Self {
            file,
            info: zipfast::progressive::SourceInfo {
                id: zipfast::progressive::SourceId(0),
                generation: 0,
                extent: limit,
                length: zipfast::progressive::SourceLength::Final(limit),
            },
        })
    }
}

impl zipfast::progressive::RangeSource for TruncatedVolume {
    fn info(&self) -> zipfast::progressive::SourceInfo {
        self.info
    }
    fn backing_files(&self) -> &[std::fs::File] {
        &[]
    }
    fn read_at(
        &mut self,
        offset: u64,
        buf: &mut [u8],
        _cx: &mut std::task::Context<'_>,
    ) -> zipfast::progressive::ProgressiveResult<zipfast::progressive::RangeRead> {
        use zipfast::progressive::{FailureKind, ProgressiveFailure, RangeRead};
        let n = buf.len().min(self.info.extent.saturating_sub(offset) as usize);
        let mut done = 0;
        while done < n {
            #[cfg(unix)]
            let got = std::os::unix::fs::FileExt::read_at(&self.file, &mut buf[done..n], offset + done as u64);
            #[cfg(not(unix))]
            let got = std::os::windows::fs::FileExt::seek_read(&self.file, &mut buf[done..n], offset + done as u64);
            match got {
                Ok(0) => break,
                Ok(k) => done += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return Err(ProgressiveFailure::new(FailureKind::Truncated)),
            }
        }
        if done == 0 {
            return Err(ProgressiveFailure::new(FailureKind::Truncated));
        }
        Ok(RangeRead::Filled { count: done })
    }
}

fn restore_head_and_data(path: &[u8], holes: &[(u64, u64)], index: usize) -> Option<(u64, u64)> {
    use std::io::{Read, Seek, SeekFrom, Write};
    let &(first_start, first_end) = holes.first()?;
    if first_start != 0 {
        return None;
    }
    let len = std::fs::metadata(crate::fsops::path(path)).ok()?.len();
    // The tail looked at: what arrived behind the last hole, at most HEAD_TAIL_SCAN bytes.
    let from = holes
        .iter()
        .map(|&(_, e)| e)
        .fold(len.saturating_sub(HEAD_TAIL_SCAN), u64::max);
    if from >= len {
        return None;
    }
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(crate::fsops::path(path))
        .ok()?;
    let mut tail = vec![0u8; (len - from) as usize];
    f.seek(SeekFrom::Start(from)).ok()?;
    f.read_exact(&mut tail).ok()?;
    let head = rar5::head_from_tail(&tail, len, index)?;
    let head_len = head.len() as u64;
    if head_len >= len {
        return None;
    }
    // Bytes behind the first hole that the head covers arrived: they must agree.
    if head_len > first_end {
        let mut got = vec![0u8; (head_len - first_end) as usize];
        f.seek(SeekFrom::Start(first_end)).ok()?;
        f.read_exact(&mut got).ok()?;
        if got != head[first_end as usize..] {
            return None;
        }
    }
    let mut on_disk = vec![0u8; head.len()];
    f.seek(SeekFrom::Start(0)).ok()?;
    f.read_exact(&mut on_disk).ok()?;
    if on_disk != head {
        f.seek(SeekFrom::Start(0)).ok()?;
        f.write_all(&head[..head_len.min(first_end) as usize]).ok()?;
        f.flush().ok()?;
    }
    let data_end = head_len.checked_add(rar5::first_data_len(&head)?)?;
    Some((head_len, data_end))
}

/// Whether every service record in RAR5 `tail` is one [`faithful_frame`] rebuilds (the
/// quick-open copy of the file header). Others, such as a recovery record, protect the
/// sibling's own bytes and cannot stand in for a volume that lost them.
pub fn rar5_tail_is_rebuilt(tail: &[u8]) -> bool {
    rar5::tail_is_rebuilt(tail)
}

/// The exact bytes a volume of a set had around its stored part, rebuilt from sibling
/// `template`'s `head` and `tail`: verbatim but for the volume number in the main header and
/// the part checksum `part_crc` in the file header and in its copy in the quick-open data
/// behind the part, with every checksum over them recomputed. Unlike [`synthesize_frame`]
/// nothing is left out, so a volume that lost only these bytes can be written back over its
/// file and verify against its par2 set; the caller checks the result against the bytes that
/// arrived. RAR5 only.
pub fn faithful_frame(
    version: i32,
    head: &[u8],
    tail: &[u8],
    template: usize,
    index: usize,
    part_crc: u32,
) -> Result<(Vec<u8>, Vec<u8>), FrameError> {
    match version {
        5 => rar5::faithful_frame(head, tail, template, index, part_crc),
        v => Err(FrameError::UnsupportedVersion(v)),
    }
}

mod rar4 {
    use super::FrameError;

    const MARK: &[u8] = b"Rar!\x1a\x07\x00";
    const LONG_BLOCK: u16 = 0x8000;
    const LHD_SPLIT_BEFORE: u16 = 0x0001;
    const LHD_SPLIT_AFTER: u16 = 0x0002;
    const LHD_PASSWORD: u16 = 0x0004;
    const LHD_LARGE: u16 = 0x0100;
    const EARC_DATACRC: u16 = 0x0002;
    const EARC_REVSPACE: u16 = 0x0004;
    const EARC_VOLNUMBER: u16 = 0x0008;
    const FILE_HEAD: u8 = 0x74;
    const ENDARC_HEAD: u8 = 0x7b;
    /// Method byte of a stored (uncompressed) file.
    const METHOD_STORE: u8 = 0x30;

    fn u16le(b: &[u8], at: usize) -> Option<u16> {
        Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
    }
    fn u32le(b: &[u8], at: usize) -> Option<u32> {
        Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
    }

    /// Sets the 16-bit header checksum (the low half of the CRC32 behind it).
    fn seal(block: &mut [u8]) {
        let crc = (crc32fast::hash(&block[2..]) & 0xffff) as u16;
        block[..2].copy_from_slice(&crc.to_le_bytes());
    }

    /// Puts `part_crc` into the file header of a RAR 1.5-4 `head` and reseals it. False when
    /// `head` is not a RAR 1.5-4 head with a file header.
    pub(super) fn set_part_crc(head: &mut [u8], part_crc: u32) -> bool {
        if !head.starts_with(MARK) {
            return false;
        }
        let mut p = MARK.len();
        while p + 7 <= head.len() {
            let (Some(size), Some(&kind)) = (u16le(head, p + 5), head.get(p + 2)) else {
                return false;
            };
            let size = size as usize;
            if size < 7 || p + size > head.len() {
                return false;
            }
            if kind == FILE_HEAD {
                let block = &mut head[p..p + size];
                if block.len() < 20 {
                    return false;
                }
                block[16..20].copy_from_slice(&part_crc.to_le_bytes());
                seal(block);
                return true;
            }
            p += size;
        }
        false
    }

    pub(super) fn frame(
        head: &[u8],
        tail: &[u8],
        template: usize,
        index: usize,
        packed: u64,
        part_crc: u32,
    ) -> Result<(Vec<u8>, Vec<u8>), FrameError> {
        let bad = |what: &'static str| FrameError::Sibling { format: "RAR4", what };
        if !head.starts_with(MARK) {
            return Err(bad("no marker"));
        }
        let mut out = MARK.to_vec();
        let mut p = MARK.len();
        let mut have_file = false;
        while p < head.len() {
            let kind = *head.get(p + 2).ok_or_else(|| bad("truncated header"))?;
            let flags = u16le(head, p + 3).ok_or_else(|| bad("truncated header"))?;
            let size = u16le(head, p + 5).ok_or_else(|| bad("truncated header"))? as usize;
            if size < 7 {
                return Err(bad("short header"));
            }
            let mut block = head
                .get(p..p + size)
                .ok_or_else(|| bad("truncated header"))?
                .to_vec();
            match kind {
                FILE_HEAD => {
                    if p + size != head.len() {
                        return Err(bad("file header does not end in front of its data"));
                    }
                    if flags & LHD_PASSWORD != 0 {
                        return Err(bad("encrypted part"));
                    }
                    if block.get(25).copied() != Some(METHOD_STORE) {
                        return Err(bad("compressed part"));
                    }
                    let mut f = flags | LHD_SPLIT_BEFORE | LHD_SPLIT_AFTER;
                    if packed > u64::from(u32::MAX) && flags & LHD_LARGE == 0 {
                        return Err(bad("part too large for the sibling's header"));
                    }
                    f |= flags & LHD_LARGE;
                    block[3..5].copy_from_slice(&f.to_le_bytes());
                    block[7..11].copy_from_slice(&(packed as u32).to_le_bytes());
                    block[16..20].copy_from_slice(&part_crc.to_le_bytes());
                    if flags & LHD_LARGE != 0 {
                        if block.len() < 40 {
                            return Err(bad("large file header"));
                        }
                        block[32..36].copy_from_slice(&((packed >> 32) as u32).to_le_bytes());
                    }
                    seal(&mut block);
                    out.extend_from_slice(&block);
                    have_file = true;
                    p += size;
                }
                _ => {
                    // Main header and anything else in front of the part, as the sibling has it.
                    let add = if flags & LONG_BLOCK != 0 {
                        u32le(head, p + 7).ok_or_else(|| bad("truncated header"))? as usize
                    } else {
                        0
                    };
                    if add != 0 {
                        return Err(bad("unexpected data in front of the file"));
                    }
                    out.extend_from_slice(&block);
                    p += size;
                }
            }
        }
        if !have_file {
            return Err(bad("no file header"));
        }
        // Behind the part: only the end-of-archive block, without the sibling's archive
        // checksum and with this volume's number.
        let mut p = 0;
        while p + 7 <= tail.len() {
            let kind = tail[p + 2];
            let flags = u16le(tail, p + 3).ok_or_else(|| bad("tail"))?;
            let size = u16le(tail, p + 5).ok_or_else(|| bad("tail"))? as usize;
            if size < 7 {
                break;
            }
            if kind == ENDARC_HEAD {
                let mut q = p + 7;
                if flags & EARC_DATACRC != 0 {
                    q += 4;
                }
                let mut end = Vec::new();
                end.extend_from_slice(&[0, 0, ENDARC_HEAD]);
                // Without the reserved space too: readers check the block's length against
                // its flags.
                let new_flags = flags & !(EARC_DATACRC | EARC_REVSPACE);
                end.extend_from_slice(&new_flags.to_le_bytes());
                end.extend_from_slice(&[0, 0]);
                if flags & EARC_VOLNUMBER != 0 {
                    let n = u16le(tail, q).ok_or_else(|| bad("end block"))?;
                    let n = super::shifted_volume_number(u64::from(n), index, template)
                        .and_then(|n| u16::try_from(n).ok())
                        .ok_or_else(|| bad("volume number"))?;
                    end.extend_from_slice(&n.to_le_bytes());
                }
                let len = end.len() as u16;
                end[5..7].copy_from_slice(&len.to_le_bytes());
                seal(&mut end);
                return Ok((out, end));
            }
            let add = if flags & LONG_BLOCK != 0 {
                u32le(tail, p + 7).unwrap_or(0) as usize
            } else {
                0
            };
            p += size + add;
        }
        Err(bad("no end-of-archive block"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(size: i64, at: i64, packed: i64) -> VolumeState {
        VolumeState::Readable(Geometry {
            version: 5,
            size,
            data_offset: at,
            packed_size: packed,
            middle: true,
        })
    }
    fn first(size: i64, at: i64, packed: i64) -> VolumeState {
        VolumeState::Readable(Geometry {
            version: 5,
            size,
            data_offset: at,
            packed_size: packed,
            middle: false,
        })
    }
    const DEAD: VolumeState = VolumeState::Dead { encoded_size: 0 };

    #[test]
    fn plans_dead_middle_volumes_from_siblings() {
        let v = vec![
            first(1000, 60, 900),
            g(1000, 61, 899),
            DEAD,
            DEAD,
            g(1000, 61, 899),
            g(500, 61, 300),
        ];
        let p = plan(&v, 900 + 899 * 4 + 300);
        assert_eq!(
            p,
            vec![
                Plan {
                    index: 2,
                    template: 1,
                    inner_offset: 1799,
                    packed_size: 899,
                    data_offset: 61,
                    last: false,
                },
                Plan {
                    index: 3,
                    template: 1,
                    inner_offset: 2698,
                    packed_size: 899,
                    data_offset: 61,
                    last: false,
                },
            ]
        );
    }

    #[test]
    fn the_part_crc_is_the_header_in_front_of_the_part_not_an_earlier_files() {
        fn vint(out: &mut Vec<u8>, mut v: u64) {
            loop {
                let c = (v & 0x7f) as u8;
                v >>= 7;
                out.push(c | if v != 0 { 0x80 } else { 0 });
                if v == 0 {
                    break;
                }
            }
        }
        fn emit(out: &mut Vec<u8>, h: &[u8]) {
            let mut sized = Vec::new();
            vint(&mut sized, h.len() as u64);
            sized.extend_from_slice(h);
            out.extend_from_slice(&crc32fast::hash(&sized).to_le_bytes());
            out.extend_from_slice(&sized);
        }
        // A stored file header with `data` bytes of data and part checksum `crc`.
        let file = |name: &[u8], data: u64, crc: u32| {
            let mut h = Vec::new();
            vint(&mut h, 2); // file header
            vint(&mut h, 0x02); // has data
            vint(&mut h, data);
            vint(&mut h, 0x04); // CRC32 present
            vint(&mut h, data); // unpacked size
            vint(&mut h, 0x20); // attributes
            h.extend_from_slice(&crc.to_le_bytes());
            vint(&mut h, 0); // stored
            vint(&mut h, 0); // Windows
            vint(&mut h, name.len() as u64);
            h.extend_from_slice(name);
            h
        };
        let mut head = b"Rar!\x1a\x07\x01\x00".to_vec();
        let mut main = Vec::new();
        vint(&mut main, 1);
        vint(&mut main, 0);
        vint(&mut main, 0x01); // volume
        emit(&mut head, &main);
        emit(&mut head, &file(b"x.nfo", 3, 0x1111_1111));
        head.extend_from_slice(b"nfo");
        emit(&mut head, &file(b"x.mkv", 1000, 0x2222_2222));
        assert_eq!(rar5_part_crc(&head), Some(0x2222_2222));
        // Bytes past the part's header: not a head that ends in front of a part.
        head.push(0);
        assert_eq!(rar5_part_crc(&head), None);
    }

    #[test]
    fn a_dead_last_volume_ends_with_its_end_block_behind_a_padded_sibling() {
        // rar 7 pads a middle volume to its exact size behind a quick-open record (here 97
        // bytes behind the part); the set's last volume ends with its 8-byte end block.
        let v = vec![first(1000, 60, 900), g(1000, 79, 824), DEAD];
        let inner = 900 + 824 + 300;
        let bare = Some(79 + 300 + 8);
        assert_eq!(
            plan_with_last(&v, inner, bare).0,
            vec![Plan {
                index: 2,
                template: 1,
                inner_offset: 1724,
                packed_size: 300,
                data_offset: 79,
                last: true,
            }]
        );
        // Size fields a byte or two shorter.
        assert_eq!(plan_with_last(&v, inner, bare.map(|l| l - zipfast::map::LastVolumeLen::BARE_SHORTER as i64)).0.len(), 1);
        // Anything longer leaves room for another member behind the inner file, and anything
        // much shorter may be a head without the sibling's locator plus such a member: kept dead.
        assert!(plan_with_last(&v, inner, bare.map(|l| l + 1)).0.is_empty());
        assert!(plan_with_last(&v, inner, bare.map(|l| l + 40)).0.is_empty());
        assert!(plan_with_last(&v, inner, bare.map(|l| l - 10)).0.is_empty());
    }

    /// Soak r0002 (c03, a RAR5 re-RAR): the dead last volume is 685335 bytes, as par2 and
    /// the nzb (decoded sizes) list it, while the one rebuilt from a middle sibling comes to
    /// 685343 (the sibling's padding behind its end block). par2's length is what the nzb's
    /// size is held against, so the volume is placed instead of failing par-check.
    #[test]
    fn a_dead_last_volume_is_checked_against_its_par2_length() {
        let listed = |encoded_size| VolumeState::Dead { encoded_size };
        // 61 header bytes, a tail of 41 (1000 - 61 - 898) in the middle sibling
        let v = |last| vec![first(1000, 60, 900), g(1000, 61, 898), last];
        let inner = 900 + 898 + 500;
        let rebuilt = 61 + 500 + 41;
        let real = rebuilt - 8;
        let (plans, stop) = plan_with_last(&v(listed(real)), inner, Some(real));
        assert_eq!(stop, None);
        assert_eq!(plans.len(), 1);
        assert!(plans[0].last && plans[0].packed_size == 500);
        // a raw (yEnc) size a few percent over the par2 length fits as before
        assert_eq!(plan_with_last(&v(listed(real + real / 50 + 200)), inner, Some(real)).0.len(), 1);
        // under par2's length, or far over it, is still a mismatch
        assert_eq!(
            plan_with_last(&v(listed(real - 1)), inner, Some(real)).1,
            Some(StopReason::SizeMismatch { volume: 3, encoded_size: real - 1, expected: real })
        );
        assert!(plan_with_last(&v(listed(real + 2000)), inner, Some(real)).0.is_empty());
        // without par2 the rebuilt size is what the listed one is held against
        assert_eq!(
            plan_with_last(&v(listed(real)), inner, None).1,
            Some(StopReason::SizeMismatch { volume: 3, encoded_size: real, expected: rebuilt })
        );
        // rar 7's padding (7 or 8 bytes) and a shorter size field: up to 10 bytes shorter
        assert_eq!(plan_with_last(&v(listed(rebuilt - 10)), inner, Some(rebuilt - 10)).0.len(), 1);
        // a par2 length off by more than the slack proves nothing: the rebuilt size stays
        assert!(plan_with_last(&v(listed(real)), inner, Some(rebuilt - 11)).0.is_empty());
        assert!(plan_with_last(&v(listed(rebuilt + 9)), inner, Some(rebuilt + 9)).0.is_empty());
    }

    #[test]
    fn stops_at_unknown_never_plans_first_and_closes_with_a_dead_last() {
        let v = vec![
            first(1000, 60, 900),
            g(1000, 61, 899),
            VolumeState::Unknown,
            DEAD,
            g(1000, 61, 899),
            g(10, 1, 1),
        ];
        assert!(plan(&v, 1 << 40).is_empty());
        // A dead volume last of those listed: while the file goes on past it, a middle
        // volume; when the file ends inside it, the set's last, holding what is left.
        let v = vec![first(1000, 60, 900), g(1000, 61, 899), DEAD];
        let last = |packed| Plan {
            index: 2,
            template: 1,
            inner_offset: 1799,
            packed_size: packed,
            data_offset: 61,
            last: true,
        };
        // The last volume's size: 61 header bytes, the part, the end header.
        let len = |packed: i64| Some(61 + packed + (1000 - 61 - 899));
        assert_eq!(plan_with_last(&v, 900 + 899 + 899, len(899)).0, vec![last(899)]);
        assert_eq!(plan_with_last(&v, 900 + 899 + 500, len(500)).0, vec![last(500)]);
        // Without par2's word, or with a length that leaves room for another member behind
        // the inner file, the last volume stays dead.
        assert!(plan(&v, 900 + 899 + 500).is_empty());
        let longer = len(500).map(|l| l + 60);
        assert_eq!(
            plan_with_last(&v, 900 + 899 + 500, longer).1,
            Some(StopReason::LastNotProven {
                volume: 3,
                par2_length: longer,
                expected: len(500).unwrap()
            })
        );
        assert_eq!(plan_with_stop(&v, 900 + 899).1, Some(StopReason::MaybeLast { volume: 3 }));
        assert_eq!(
            plan(&v, 900 + 899 + 900),
            vec![Plan {
                index: 2,
                template: 1,
                inner_offset: 1799,
                packed_size: 899,
                data_offset: 61,
                last: false,
            }]
        );
        let v = vec![DEAD, g(1000, 61, 899), g(1000, 61, 899)];
        assert!(plan(&v, 1 << 40).is_empty());
    }

    #[test]
    fn disagreeing_siblings_plan_nothing() {
        let v = vec![
            first(1000, 60, 900),
            g(1000, 61, 899),
            DEAD,
            g(1100, 61, 999),
            g(10, 1, 1),
        ];
        assert!(plan(&v, 1 << 40).is_empty());
    }

    #[test]
    fn nzb_size_must_fit_the_sibling() {
        let short = VolumeState::Dead { encoded_size: 400 };
        let v = vec![first(1000, 60, 900), g(1000, 61, 899), short, g(10, 1, 1)];
        assert!(plan(&v, 1 << 40).is_empty());
        let ok = VolumeState::Dead { encoded_size: 1020 };
        let v = vec![first(1000, 60, 900), g(1000, 61, 899), ok, g(10, 1, 1)];
        assert_eq!(plan(&v, 1 << 40).len(), 1);
    }

    #[test]
    fn rar5_volume_number_boundary_shifts_the_data() {
        // Volumes 1..=127 take one byte for their number, 128 on take two.
        let mut v = vec![first(1000, 60, 900)];
        for _ in 1..128 {
            v.push(g(1000, 61, 899));
        }
        v.push(DEAD); // 128
        v.push(g(1000, 62, 898)); // 129
        v.push(g(10, 1, 1));
        let p = plan(&v, 1 << 40);
        assert_eq!(p.len(), 1);
        assert_eq!(
            (
                p[0].index,
                p[0].template,
                p[0].data_offset,
                p[0].packed_size
            ),
            (128, 129, 62, 898)
        );
        // Without a two-byte sibling yet, a one-byte one is shifted.
        v[129] = VolumeState::Unknown;
        let p = plan(&v, 1 << 40);
        assert_eq!(
            (p[0].template, p[0].data_offset, p[0].packed_size),
            (127, 62, 898)
        );
    }

    /// Rebuilds `bytes`' head (everything in front of its first file's data) from its tail.
    fn head_back(bytes: &[u8], index: usize) -> Option<Vec<u8>> {
        let from = bytes.len().saturating_sub(HEAD_TAIL_SCAN as usize);
        rar5_head_from_tail(&bytes[from..], bytes.len() as u64, index)
    }

    #[test]
    fn rar5_head_is_rebuilt_from_the_quick_open_record_byte_for_byte() {
        for (name, index) in [
            ("rarrenamer/testfile5.part01.rar", 0),
            ("rarrenamer/testfile5.part02.rar", 1),
            ("deadvolume/out.part2.rar", 1),
            ("deadvolume/out.part3.rar", 2),
        ] {
            let b = testdata(name);
            let (_, files) = parse(&b);
            let head_len = files[0].data_offset as usize;
            let head = head_back(&b, index).unwrap_or_else(|| panic!("{name}: no head"));
            assert_eq!(head, b[..head_len], "{name}");
            // Only the tail is looked at: the head's own bytes may all be gone.
            let mut lost = b.clone();
            lost[..head_len + 100].fill(0);
            assert_eq!(head_back(&lost, index).as_deref(), Some(&b[..head_len]), "{name}");
        }
    }

    #[test]
    fn rar5_head_is_not_guessed_without_a_sound_quick_open_record() {
        // The last volume has no quick-open record; header-encrypted sets keep it encrypted;
        // RAR4 has none.
        for (name, index) in [
            ("rarrenamer/testfile5.part03.rar", 2),
            ("rarrenamer/testfile5encnam.part02.rar", 1),
            ("rarrenamer/testfile3.part02.rar", 1),
        ] {
            assert!(head_back(&testdata(name), index).is_none(), "{name}");
        }
        // A first volume taken for a later one, or the other way round: its first file
        // does or does not go on from a volume before.
        assert!(head_back(&testdata("rarrenamer/testfile5.part01.rar"), 1).is_none());
        assert!(head_back(&testdata("rarrenamer/testfile5.part02.rar"), 0).is_none());
        // A flipped byte in the copied header fails its checksum.
        let mut b = testdata("deadvolume/out.part2.rar");
        let n = b.len();
        b[n - 30] ^= 1;
        assert!(head_back(&b, 1).is_none());
    }

    #[test]
    fn a_lost_head_is_written_back_and_the_data_left_to_borrow() {
        let b = testdata("deadvolume/out.part3.rar");
        let (_, files) = parse(&b);
        let head_len = files[0].data_offset as u64;
        let dir = std::env::temp_dir().join(format!("rg_headback_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("out.part3.rar");
        let mut lost = b.clone();
        lost[..4000].fill(0);
        std::fs::write(&path, &lost).unwrap();
        let p = path.to_str().unwrap().as_bytes();
        // A hole reaching into the tail, or one that does not start the file, is left alone.
        assert_eq!(restore_head_from_tail(p, &[(0, 4000), (9990, 10000)], 2), None);
        assert_eq!(restore_head_from_tail(p, &[(10, 4000)], 2), None);
        assert_eq!(restore_head_from_tail(p, &[(0, 4000)], 2), Some(head_len));
        let now = std::fs::read(&path).unwrap();
        assert_eq!(now[..head_len as usize], b[..head_len as usize]);
        assert!(now[head_len as usize..4000].iter().all(|&c| c == 0));
        // Again: already there.
        assert_eq!(restore_head_from_tail(p, &[(0, 4000)], 2), Some(head_len));
        // A wrong volume number disagrees with bytes that arrived behind a short hole.
        assert_eq!(restore_head_from_tail(p, &[(0, 10)], 1), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn holes_are_placed_against_the_volumes_own_member_pieces() {
        use crate::progressive_unpack::{place_holes, HolePlacement};
        let b = testdata("deadvolume/out.part3.rar");
        let (_, files) = parse(&b);
        let data_start = files[0].data_offset as u64;
        let data_end = data_start + files[0].packed_size as u64;
        let len = b.len() as u64;
        assert!(data_end < len, "the volume has a tail behind its data");
        let dir = std::env::temp_dir().join(format!("rg_placeholes_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("out.part3.rar");
        std::fs::write(&path, &b).unwrap();
        // A hole a few bytes into the member's data, well inside the old 64 KiB guard: read past.
        let near_head = (data_start + 5, 1000);
        assert_eq!(place_holes(&path, &[near_head]), HolePlacement::Data(vec![near_head]));
        // One ending right at the data's end, inside the old 4 KiB tail guard: read past too.
        let near_tail = (data_end - 300, 300);
        assert_eq!(
            place_holes(&path, &[near_head, near_tail]),
            HolePlacement::Data(vec![near_head, near_tail])
        );
        // A hole in the headers in front of the data waits for the repair.
        assert_eq!(place_holes(&path, &[(data_start - 10, 20)]), HolePlacement::Header);
        // One behind the data, or running from the data into the tail, is the tail's.
        assert_eq!(place_holes(&path, &[(len - 20, 20)]), HolePlacement::Tail { data_end });
        assert_eq!(
            place_holes(&path, &[(data_end - 100, len - data_end + 100)]),
            HolePlacement::Tail { data_end }
        );
        // Without holes, nothing to place; a file that is no RAR volume says nothing.
        assert_eq!(place_holes(&path, &[]), HolePlacement::Data(Vec::new()));
        let other = dir.join("notes.txt");
        std::fs::write(&other, vec![b'x'; 5000]).unwrap();
        assert_eq!(place_holes(&other, &[(100, 10)]), HolePlacement::Unknown);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_lost_tail_is_rebuilt_byte_for_byte_from_the_volumes_own_headers() {
        let b = testdata("deadvolume/out.part3.rar");
        let (_, files) = parse(&b);
        let data_end = (files[0].data_offset + files[0].packed_size) as u64;
        let len = b.len() as u64;
        let dir = std::env::temp_dir().join(format!("rg_tailback_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("out.part3.rar");
        // The whole tail and 100 bytes of data in front of it lost (zeros on disk).
        let hole = (data_end - 100, len - data_end + 100);
        let mut lost = b.clone();
        lost[hole.0 as usize..].fill(0);
        std::fs::write(&path, &lost).unwrap();
        let (left, written) = restore_tail(&path, &[hole], data_end).unwrap();
        assert_eq!(left, vec![(data_end - 100, 100)], "the data part stays lost");
        assert_eq!(written, Some((data_end, len - data_end)));
        let now = std::fs::read(&path).unwrap();
        assert_eq!(now[data_end as usize..], b[data_end as usize..]);
        assert!(now[(data_end - 100) as usize..data_end as usize].iter().all(|&c| c == 0));
        // Again: nothing left to write.
        assert_eq!(restore_tail(&path, &[hole], data_end).unwrap().1, None);
        // Bytes of the tail that arrived and disagree with the rebuild: nothing is written.
        let mut odd = b.clone();
        let end = odd.len();
        odd[end - 5..].fill(0);
        odd[end - 30] ^= 0x55;
        std::fs::write(&path, &odd).unwrap();
        assert!(restore_tail(&path, &[(len - 5, 5)], data_end).is_none());
        assert_eq!(std::fs::read(&path).unwrap(), odd);
        // A data end that is not the last piece's: refused.
        std::fs::write(&path, &lost).unwrap();
        assert!(restore_tail(&path, &[hole], data_end - 1).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_lost_rar4_end_block_is_rebuilt_from_the_volume_and_a_neighbour() {
        let dir = std::env::temp_dir().join(format!("rg_tail4_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let names = ["testfile3.part01.rar", "testfile3.part02.rar", "testfile3.part03.rar"];
        for n in names {
            std::fs::write(dir.join(n), testdata(&format!("rarrenamer/{n}"))).unwrap();
        }
        let b = testdata("rarrenamer/testfile3.part02.rar");
        let len = b.len() as u64;
        // rar 3.0 and later end every volume with a 20-byte end block right behind the data
        let data_end = len - 20;
        let path = dir.join(names[1]);
        let mut lost = b.clone();
        lost[data_end as usize..].fill(0);
        std::fs::write(&path, &lost).unwrap();
        assert_eq!(
            crate::progressive_unpack::place_holes(&path, &[(data_end, 20)]),
            crate::progressive_unpack::HolePlacement::Tail { data_end }
        );
        let (left, written) = restore_tail(&path, &[(data_end, 20)], data_end).unwrap();
        assert!(left.is_empty());
        assert_eq!(written, Some((data_end, 20)));
        assert_eq!(std::fs::read(&path).unwrap(), b, "byte for byte as rar wrote it");
        // A byte the end block's data CRC covers is lost: refused before the CRC is read.
        let mut holed = lost.clone();
        holed[100] ^= 0xff;
        std::fs::write(&path, &holed).unwrap();
        assert!(restore_tail(&path, &[(100, 1), (data_end, 20)], data_end).is_none());
        assert_eq!(std::fs::read(&path).unwrap(), holed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn testdata(name: &str) -> Vec<u8> {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../tests/testdata")
            .join(name);
        std::fs::read(p).unwrap()
    }

    fn parse(bytes: &[u8]) -> (crate::rarreader::Volume, Vec<crate::rarreader::RarFile>) {
        struct Mem<'a>(&'a [u8]);
        impl crate::rarreader::Source for Mem<'_> {
            fn size(&mut self) -> i64 {
                self.0.len() as i64
            }
            fn read(&mut self, offset: i64, buf: &mut [u8]) -> bool {
                let o = offset as usize;
                match self.0.get(o..o + buf.len()) {
                    Some(s) => {
                        buf.copy_from_slice(s);
                        true
                    }
                    None => false,
                }
            }
        }
        let mut vol = crate::rarreader::Volume::default();
        let mut files = Vec::new();
        crate::rarreader::read_from(&mut vol, &mut Mem(bytes), None, &mut files);
        (vol, files)
    }

    /// Store-mode middle volume made from the RAR5 fixture's middle volume, method patched to
    /// stored (the fixture is compressed; headers are otherwise what WinRAR writes).
    fn stored_rar5_middle() -> (Vec<u8>, usize, usize) {
        let mut b = testdata("rarrenamer/testfile5.part02.rar");
        let (_, files) = parse(&b);
        let f = &files[0];
        let at = f.data_offset as usize;
        let len = f.packed_size as usize;
        // Rewrite the file header with comp info 0 (stored) and fix its CRC.
        let mut p = 8;
        // main header
        let mut q = p + 4;
        let size = rar5::vint(&b, &mut q).unwrap() as usize;
        p = q + size;
        let hdr_start = p;
        let mut q = p + 4;
        let size = rar5::vint(&b, &mut q).unwrap() as usize;
        let body = q;
        let mut r = body;
        rar5::vint(&b, &mut r).unwrap(); // type
        let hflags = rar5::vint(&b, &mut r).unwrap();
        if hflags & 1 != 0 {
            rar5::vint(&b, &mut r).unwrap(); // extra size
        }
        rar5::vint(&b, &mut r).unwrap(); // data size
        let ff = rar5::vint(&b, &mut r).unwrap();
        rar5::vint(&b, &mut r).unwrap();
        rar5::vint(&b, &mut r).unwrap();
        if ff & 2 != 0 {
            r += 4;
        }
        if ff & 4 != 0 {
            r += 4;
        }
        // comp info is a 2-byte vint here (0x180 -> method 3); keep its length, zero method.
        assert_eq!(b[r] & 0x80, 0x80);
        b[r] = 0x80;
        b[r + 1] = 0x00;
        let mut sized = Vec::new();
        rar5::put_vint(&mut sized, size as u64);
        sized.extend_from_slice(&b[body..body + size]);
        let crc = crc32fast::hash(&sized);
        b[hdr_start..hdr_start + 4].copy_from_slice(&crc.to_le_bytes());
        (b, at, len)
    }

    #[test]
    fn rar5_faithful_frame_rebuilds_the_next_volume_byte_for_byte() {
        // Two middle volumes of a stored RAR5 set written by rar 7 (`-m0 -ma5 -v10000b`),
        // with quick-open data behind each part that copies its file header.
        let sibling = testdata("deadvolume/out.part2.rar");
        let lost = testdata("deadvolume/out.part3.rar");
        let (_, files) = parse(&sibling);
        let (at, len) = (files[0].data_offset as usize, files[0].packed_size as usize);
        let (_, lost_files) = parse(&lost);
        assert_eq!((lost_files[0].data_offset as usize, lost_files[0].packed_size as usize), (at, len));
        let data = &lost[at..at + len];
        let (head, tail) =
            faithful_frame(5, &sibling[..at], &sibling[at + len..], 1, 2, crc32fast::hash(data))
                .unwrap();
        assert_eq!(head, lost[..at].to_vec());
        assert_eq!(tail, lost[at + len..].to_vec());
        // Its tail holds only quick-open data, which the rebuild reseals.
        assert!(rar5_tail_is_rebuilt(&tail));
        // RAR 1.5-4 has no faithful rebuild here.
        assert!(faithful_frame(3, &sibling[..at], &sibling[at + len..], 1, 2, 0).is_err());
    }

    #[test]
    fn rar5_frame_reads_back_as_the_dead_volume() {
        let (b, at, len) = stored_rar5_middle();
        let (head, tail) = (&b[..at], &b[at + len..]);
        let data: Vec<u8> = (0..len as u32).map(|i| (i * 7) as u8).collect();
        let crc = crc32fast::hash(&data);
        // Sibling is volume 1 (number 1); rebuild volume 5.
        let (h, t) = synthesize_frame(5, head, tail, 1, 5, len as u64, Some(crc), false).unwrap();
        check_frame(&h, &t, len as u64, b"testfile5.dat", false).unwrap();
        let mut whole = h.clone();
        whole.extend_from_slice(&data);
        whole.extend_from_slice(&t);
        let (vol, files) = parse(&whole);
        assert_eq!(vol.volume_no, 5);
        assert!(vol.has_next_volume);
        assert_eq!(files[0].packed_size as usize, len);
        assert_eq!(files[0].data_offset as usize, h.len());
        // Locator dropped: one byte shorter main header is fine as long as it reads.
        assert!(h.len() <= head.len());
        // The part checksum is the borrowed bytes' CRC32.
        let mut found = false;
        for w in h.windows(4) {
            found |= w == crc.to_le_bytes();
        }
        assert!(found);
    }

    #[test]
    fn rar5_frame_without_a_part_checksum_reads_back_with_the_same_layout() {
        // Handed over before the borrow finished: no part CRC (the bytes are not all known),
        // and a later rebuild with the same input must produce the same headers, because the
        // extraction already placed the data at the head's length.
        let (b, at, len) = stored_rar5_middle();
        let (head, tail) = (&b[..at], &b[at + len..]);
        let (h, t) = synthesize_frame(5, head, tail, 1, 5, len as u64, None, false).unwrap();
        check_frame(&h, &t, len as u64, b"testfile5.dat", false).unwrap();
        let (with_crc, _) = synthesize_frame(5, head, tail, 1, 5, len as u64, Some(7), false).unwrap();
        assert_eq!(h.len() + 4, with_crc.len());
        assert_eq!(synthesize_frame(5, head, tail, 1, 5, len as u64, None, false).unwrap().0, h);
        let mut whole = h.clone();
        whole.extend(std::iter::repeat_n(0u8, len));
        whole.extend_from_slice(&t);
        let (vol, files) = parse(&whole);
        assert_eq!(vol.volume_no, 5);
        assert_eq!(files[0].packed_size as usize, len);
        assert_eq!(files[0].data_offset as usize, h.len());
    }

    #[test]
    fn rar4_frame_without_a_part_checksum_carries_zero() {
        let b = testdata("rarrenamer/testfile3.part02.rar");
        let (_, files) = parse(&b);
        let f = &files[0];
        let at = f.data_offset as usize;
        let len = f.packed_size as usize;
        let mut head = b[..at].to_vec();
        head[7 + 13 + 25] = 0x30;
        let (h, t) = synthesize_frame(3, &head, &b[at + len..], 1, 4, len as u64, None, false).unwrap();
        let (h2, _) = synthesize_frame(3, &head, &b[at + len..], 1, 4, len as u64, Some(7), false).unwrap();
        // Same layout as with a checksum, so holes recorded against it stay valid.
        assert_eq!(h.len(), h2.len());
        check_frame(&h, &t, len as u64, &f.filename, false).unwrap();
        let mut whole = h.clone();
        whole.extend_from_slice(&vec![0u8; len]);
        whole.extend_from_slice(&t);
        let (_, files) = parse(&whole);
        assert_eq!(files[0].packed_size as usize, len);
        assert!(files[0].split_after);
        // Completed later, the head takes the real checksum, byte for byte as if built with it.
        assert_eq!(with_part_crc(&h, 7), h2);
    }

    #[test]
    fn a_lost_end_block_is_restored_from_a_sibling_volume() {
        let dir = std::env::temp_dir().join(format!("rg-tail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str| {
            let p = dir.join(name);
            std::fs::write(&p, testdata(&format!("rarrenamer/{name}"))).unwrap();
            p.to_str().unwrap().as_bytes().to_vec()
        };
        let one = write("testfile5.part01.rar");
        let two = write("testfile5.part02.rar");
        let last = write("testfile5.part03.rar");
        let whole = std::fs::read(crate::fsops::path(&two)).unwrap();
        let (end, len, more, next) = data_end(&two).unwrap();
        assert!(more && next && end < len);
        // Its end block lost (zeros), as when the volume's last article never arrived.
        let mut damaged = whole.clone();
        let hole = (end + 1, len);
        damaged[hole.0 as usize..].fill(0);
        std::fs::write(crate::fsops::path(&two), &damaged).unwrap();
        // Not from the last volume: it ends the set another way.
        assert!(!restore_tail_from_sibling(&two, &[hole], &last));
        // Not when a lost byte belongs to the file.
        assert!(!restore_tail_from_sibling(&two, &[(end - 1, len)], &one));
        assert!(restore_tail_from_sibling(&two, &[hole], &one));
        let restored = std::fs::read(crate::fsops::path(&two)).unwrap();
        // The file's bytes are untouched, the tail is the sibling's (its quick-open record
        // describes the sibling's part, which no extraction reads), and it reads as before.
        assert_eq!(restored[..=hole.0 as usize - 1], whole[..hole.0 as usize]);
        let sib = std::fs::read(crate::fsops::path(&one)).unwrap();
        assert_eq!(restored[hole.0 as usize..], sib[sib.len() - (len - hole.0) as usize..]);
        assert_eq!(data_end(&two), Some((end, len, true, true)));
        let (ok, _, files) = crate::rarreader::read_volume_file(&two, b"", false);
        assert!(ok && files.len() == 1);
        // The same through the live-PAR write guard (stream repair's path): written alike,
        // and a volume it does not apply to is left alone.
        std::fs::write(crate::fsops::path(&two), &damaged).unwrap();
        assert!(!restore_tail_from_sibling_guarded(&two, &[hole], &last));
        assert_eq!(std::fs::read(crate::fsops::path(&two)).unwrap(), damaged);
        assert!(restore_tail_from_sibling_guarded(&two, &[hole], &one));
        assert_eq!(std::fs::read(crate::fsops::path(&two)).unwrap(), restored);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rar5_frame_refuses_compressed_parts() {
        let b = testdata("rarrenamer/testfile5.part02.rar");
        let (_, files) = parse(&b);
        let at = files[0].data_offset as usize;
        let len = files[0].packed_size as usize;
        let err = synthesize_frame(5, &b[..at], &b[at + len..], 1, 2, len as u64, Some(0), false).unwrap_err();
        assert_eq!(err, FrameError::Sibling { format: "RAR5", what: "compressed part" });
    }

    #[test]
    fn rar4_frame_reads_back_as_the_dead_volume() {
        let b = testdata("rarrenamer/testfile3.part02.rar");
        let (_, files) = parse(&b);
        let f = &files[0];
        let at = f.data_offset as usize;
        let len = f.packed_size as usize;
        let mut head = b[..at].to_vec();
        // Make the fixture's part stored (method byte 0x30) so it qualifies.
        let fh = head.len() - (head.len() - 7 - 13);
        let file_hdr = 7 + 13; // marker + main header in these fixtures
        assert_eq!(head[file_hdr + 2], 0x74, "fixture layout {fh}");
        head[file_hdr + 25] = 0x30;
        let data = vec![0xabu8; len];
        let crc = crc32fast::hash(&data);
        let (h, t) = synthesize_frame(3, &head, &b[at + len..], 1, 4, len as u64, Some(crc), false).unwrap();
        check_frame(&h, &t, len as u64, &f.filename, false).unwrap();
        let mut whole = h.clone();
        whole.extend_from_slice(&data);
        whole.extend_from_slice(&t);
        let (_, files) = parse(&whole);
        assert_eq!(files[0].packed_size as usize, len);
        assert!(files[0].split_before && files[0].split_after);
    }
}
