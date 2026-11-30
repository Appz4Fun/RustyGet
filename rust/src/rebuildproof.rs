//! What counts as present among the bytes zipfast's `ContainerRebuilder` writes back into a
//! copy's volume (zipfast `docs/container-rebuild.md`: "Rebuilt, inferred, doubtful" and "What
//! the caller vouches for").
//!
//! - `Rebuilt` bytes are certain relative to our inputs (the map, the volume lengths, the held
//!   output, the password): written and counted present.
//! - `Inferred` bytes (RAR 5.0 `Head`/`Tail`/`Cached` headers, RAR 4.x `Sibling` headers, ZIP
//!   `Directory` fields, a final block an article CRC32 picked) are what other headers or a
//!   public yEnc CRC32 say: written, but counted present only once a par2 slice MD5 passes over
//!   them. Whoever wrote or posted the archive can make them differ.
//! - `Missing` bytes, the `Doubtful` guesses among them included, are never counted.
//!
//! The par2 proof gets in two ways: [`Par2Slices::confirm`] plugs the slice MD5s into
//! zipfast's `RebuildOptions::confirm` hook, which upgrades a call's inferred and doubtful bytes
//! to `Rebuilt(Header(Confirmed))` when the call covers whole slices that pass; or the caller
//! writes the bytes and [`Par2Slices::prove`] checks the slices around the inferred ones as they
//! read back, and [`present_len`] counts the inferred bytes inside the slices that passed.
//!
//! No RustyGet path calls `ContainerRebuilder` yet (its own RAR5 head and tail rebuilds go
//! through `zipfast::rar5` and are proven by live PAR re-checking the range they replace). The
//! ones that will (split ZIP failover, the BLAKE2sp member check, the dead RAR5 volume planner)
//! count rebuilt bytes through here.

use std::ops::Range;

use md5::{Digest, Md5};
use par_rs::packet::{PacketSet, SliceChecksum};
use zipfast::map::{ByteState, Candidate, Region};

/// The par2 slice checksums of one file: here, a volume of the copy being rebuilt.
#[derive(Clone, Copy, Debug)]
pub struct Par2Slices<'a> {
    slice_size: u64,
    file_len: u64,
    slices: &'a [SliceChecksum],
}

impl<'a> Par2Slices<'a> {
    /// The checksums `slices` of a file of `file_len` bytes cut into `slice_size`-byte slices.
    /// None unless there is exactly one checksum per slice.
    pub fn new(slice_size: u64, file_len: u64, slices: &'a [SliceChecksum]) -> Option<Self> {
        (slice_size > 0 && file_len.div_ceil(slice_size) == slices.len() as u64).then_some(Self {
            slice_size,
            file_len,
            slices,
        })
    }

    /// The checksums of the file named `name` in par2 set `set`, whose file description must
    /// give it `file_len` bytes. None when the set does not describe the file, or not so.
    pub fn from_set(set: &'a PacketSet, name: &[u8], file_len: u64) -> Option<Self> {
        let id = set.file_id_by_name(name)?;
        if set.file_descs.get(&id)?.file_length != file_len {
            return None;
        }
        Self::new(set.slice_size()?, file_len, &set.ifscs.get(&id)?.slices)
    }

    /// The file offsets of slice `i`.
    fn span(&self, i: u64) -> Range<u64> {
        let start = i.saturating_mul(self.slice_size);
        start..start.saturating_add(self.slice_size).min(self.file_len)
    }

    /// Whether `bytes` are slice `i` as par2 recorded it (zero padded to the slice size).
    fn passes(&self, i: u64, bytes: &[u8]) -> bool {
        let span = self.span(i);
        if bytes.len() as u64 != span.end - span.start {
            return false;
        }
        let mut md5 = Md5::new();
        md5.update(bytes);
        let mut pad = self.slice_size - (span.end - span.start);
        const ZEROS: [u8; 4096] = [0; 4096];
        while pad > 0 {
            let chunk = pad.min(ZEROS.len() as u64) as usize;
            md5.update(&ZEROS[..chunk]);
            pad -= chunk as u64;
        }
        let digest: [u8; 16] = md5.finalize().into();
        self.slices.get(i as usize).is_some_and(|s| s.md5 == digest)
    }

    /// Whether `bytes` at `range` are whole slices of the file, every one passing its MD5.
    pub fn verifies(&self, range: Range<u64>, bytes: &[u8]) -> bool {
        if range.start >= range.end
            || range.end > self.file_len
            || bytes.len() as u64 != range.end - range.start
            || range.start % self.slice_size != 0
            || (range.end % self.slice_size != 0 && range.end != self.file_len)
        {
            return false;
        }
        (range.start / self.slice_size..range.end.div_ceil(self.slice_size)).all(|i| {
            let span = self.span(i);
            let at = (span.start - range.start) as usize..(span.end - range.start) as usize;
            self.passes(i, &bytes[at])
        })
    }

    /// The hook for zipfast's `RebuildOptions::confirm`: a candidate passes only when its range
    /// is whole slices of the file whose MD5s all pass.
    pub fn confirm(self) -> impl FnMut(&Candidate<'_>) -> bool + 'a {
        move |c| self.verifies(c.range.clone(), c.bytes)
    }

    /// The slices around `spans` (the inferred bytes, [`inferred_spans`]) that pass their MD5,
    /// each read whole as the file now holds it by `read(offset, buf)` (false: unreadable).
    /// Call it after the rebuilt bytes are written.
    pub fn prove(
        &self,
        spans: &[Range<u64>],
        mut read: impl FnMut(u64, &mut [u8]) -> bool,
    ) -> Vec<Range<u64>> {
        let mut wanted: Vec<u64> = spans
            .iter()
            .filter(|s| s.start < s.end && s.start < self.file_len)
            .flat_map(|s| {
                s.start / self.slice_size..s.end.min(self.file_len).div_ceil(self.slice_size)
            })
            .collect();
        wanted.sort_unstable();
        wanted.dedup();
        let mut buf = Vec::new();
        wanted
            .into_iter()
            .filter_map(|i| {
                let span = self.span(i);
                buf.resize((span.end - span.start) as usize, 0);
                (read(span.start, &mut buf) && self.passes(i, &buf)).then_some(span)
            })
            .collect()
    }
}

/// The inferred runs of `regions` (a zipfast `RebuiltRange::regions`): written, not proven.
pub fn inferred_spans(regions: &[Region]) -> Vec<Range<u64>> {
    regions
        .iter()
        .filter(|r| matches!(r.state, ByteState::Inferred(_)))
        .map(|r| r.range.clone())
        .collect()
}

/// How many bytes of `regions` count as present: every rebuilt byte, and the inferred bytes
/// that lie inside `proven` (slices whose par2 MD5 passed over the written bytes,
/// [`Par2Slices::prove`]), which must not overlap one another. Doubtful guesses and other
/// missing bytes (`NoSource` headers among them) never count.
pub fn present_len(regions: &[Region], proven: &[Range<u64>]) -> u64 {
    regions
        .iter()
        .map(|r| match r.state {
            ByteState::Rebuilt(_) => r.range.end - r.range.start,
            ByteState::Inferred(_) => proven
                .iter()
                .map(|p| {
                    r.range
                        .end
                        .min(p.end)
                        .saturating_sub(r.range.start.max(p.start))
                })
                .sum(),
            _ => 0,
        })
        .sum()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use zipfast::map::{
        ContainerRebuilder, HeaderDoubt, HeaderGap, HeaderSource, HeldMembers, Inferred,
        KnownBytes, MemberMap, Missing, RebuildOptions, Rebuilt, SiblingDoubt, VolumeHeaders,
    };

    fn checksums(file: &[u8], slice_size: usize) -> Vec<SliceChecksum> {
        file.chunks(slice_size)
            .map(|c| {
                let mut s = c.to_vec();
                s.resize(slice_size, 0);
                SliceChecksum {
                    md5: Md5::digest(&s).into(),
                    crc32: crc32fast::hash(&s),
                }
            })
            .collect()
    }

    fn region(range: Range<u64>, state: ByteState) -> Region {
        Region {
            range,
            member: None,
            output: None,
            state,
        }
    }

    #[test]
    fn inferred_bytes_count_only_inside_slices_par2_proved() {
        let regions = [
            region(
                0..100,
                ByteState::Inferred(Inferred::Header(HeaderSource::Head)),
            ),
            region(100..900, ByteState::Rebuilt(Rebuilt::Plain)),
            region(
                900..950,
                ByteState::Inferred(Inferred::Crc { candidates: 4 }),
            ),
            region(
                950..1000,
                ByteState::Missing(Missing::Header(HeaderGap::Doubtful(HeaderDoubt::Sibling(
                    SiblingDoubt::Layout,
                )))),
            ),
            region(1000..1010, ByteState::Missing(Missing::NotHeld)),
            // A header with nothing to rebuild it from (zipfast's `NoSource`, which replaces `NotRar5`).
            region(
                1010..1024,
                ByteState::Missing(Missing::Header(HeaderGap::NoSource)),
            ),
        ];
        // No proof: the rebuilt bytes alone.
        assert_eq!(present_len(&regions, &[]), 800);
        assert_eq!(inferred_spans(&regions), vec![0..100, 900..950]);
        // The slice over the head passed: its inferred bytes count, the CRC pick still not.
        assert_eq!(present_len(&regions, &[0..256]), 900);
        // Every slice passed: a doubtful guess and missing bytes still never count.
        assert_eq!(present_len(&regions, &[0..1024]), 950);
        // A confirmed header (zipfast's confirm hook passed) is rebuilt.
        let confirmed = [region(
            0..100,
            ByteState::Rebuilt(Rebuilt::Header(HeaderSource::Confirmed)),
        )];
        assert_eq!(present_len(&confirmed, &[]), 100);
    }

    #[test]
    fn slices_verify_whole_and_zero_padded() {
        let file: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        let sums = checksums(&file, 256);
        assert!(Par2Slices::new(256, 1000, &sums[..3]).is_none());
        let p = Par2Slices::new(256, 1000, &sums).unwrap();
        assert!(p.verifies(0..1000, &file));
        assert!(p.verifies(256..512, &file[256..512]));
        // The last slice is short, zero padded by par2.
        assert!(p.verifies(768..1000, &file[768..]));
        // Not slice aligned: no verdict.
        assert!(!p.verifies(10..256, &file[10..256]));
        assert!(!p.verifies(0..300, &file[..300]));
        let mut bad = file.clone();
        bad[600] ^= 1;
        assert!(!p.verifies(0..1000, &bad));
        assert!(p.verifies(0..512, &bad[..512]));
        // prove reads every slice touching the spans and keeps those that pass.
        let read = |data: &[u8]| {
            let data = data.to_vec();
            move |at: u64, buf: &mut [u8]| {
                buf.copy_from_slice(&data[at as usize..at as usize + buf.len()]);
                true
            }
        };
        assert_eq!(
            p.prove(&[0..10, 500..700], read(&bad)),
            vec![0..256, 256..512]
        );
        assert_eq!(
            p.prove(&[0..10, 500..700], read(&file)),
            vec![0..256, 256..512, 512..768]
        );
        assert_eq!(p.prove(&[900..1000], read(&file)), vec![768..1000]);
        assert!(p.prove(&[0..10], |_, _| false).is_empty());
    }

    fn vint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                return;
            }
            out.push(b | 0x80);
        }
    }

    /// A RAR5 block: CRC32, size, then type, flags, the extra and data sizes, `fields`, `extra`.
    fn block(kind: u64, flags: u64, fields: &[u8], extra: &[u8], data: Option<&[u8]>) -> Vec<u8> {
        let mut body = Vec::new();
        vint(&mut body, kind);
        vint(
            &mut body,
            flags | u64::from(!extra.is_empty()) | if data.is_some() { 2 } else { 0 },
        );
        if !extra.is_empty() {
            vint(&mut body, extra.len() as u64);
        }
        if let Some(data) = data {
            vint(&mut body, data.len() as u64);
        }
        body.extend_from_slice(fields);
        body.extend_from_slice(extra);
        let mut sized = Vec::new();
        vint(&mut sized, body.len() as u64);
        sized.extend_from_slice(&body);
        let mut out = crc32fast::hash(&sized).to_le_bytes().to_vec();
        out.extend_from_slice(&sized);
        out.extend_from_slice(data.unwrap_or_default());
        out
    }

    /// The volumes of a stored RAR5 set of one member, `data` cut into parts of `chunk` bytes, as
    /// rar writes them without quick open data. With `crc`, each part's file header records the
    /// CRC32 of the part (the whole file's on the last part); the last part records `blake2sp`
    /// when it is given (`-htb` without `crc`).
    pub(crate) fn rar5_volumes(
        data: &[u8],
        chunk: usize,
        crc: bool,
        blake2sp: Option<[u8; 32]>,
    ) -> Vec<Vec<u8>> {
        let parts: Vec<&[u8]> = data.chunks(chunk).collect();
        let n = parts.len();
        parts
            .iter()
            .enumerate()
            .map(|(i, part)| {
                let last = i + 1 == n;
                let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
                let mut main = Vec::new();
                vint(&mut main, if i > 0 { 3 } else { 1 });
                if i > 0 {
                    vint(&mut main, i as u64);
                }
                out.extend(block(1, 0, &main, &[], None));
                let mut fields = Vec::new();
                vint(&mut fields, if crc { 0x4 } else { 0 });
                vint(&mut fields, data.len() as u64);
                vint(&mut fields, 0o644);
                if crc {
                    let crc = crc32fast::hash(if last { data } else { part });
                    fields.extend_from_slice(&crc.to_le_bytes());
                }
                vint(&mut fields, 0);
                vint(&mut fields, 1);
                vint(&mut fields, 5);
                fields.extend_from_slice(b"v.mkv");
                let mut extra = Vec::new();
                if let (true, Some(digest)) = (last, blake2sp) {
                    let mut record = vec![2, 0];
                    record.extend_from_slice(&digest);
                    vint(&mut extra, record.len() as u64);
                    extra.extend_from_slice(&record);
                }
                let split = if i > 0 { 0x8 } else { 0 } | if last { 0 } else { 0x10 };
                out.extend(block(2, split, &fields, &extra, Some(part)));
                let mut end = Vec::new();
                vint(&mut end, u64::from(!last));
                out.extend(block(5, 4, &end, &[], None));
                out
            })
            .collect()
    }

    /// A stored RAR5 volume rebuilt from its own start and the held output: the tail zipfast
    /// rebuilds from the start is inferred and counts only after par2 proves it, by the confirm
    /// hook or by checking the slices once written.
    #[test]
    fn rar5_tail_rebuilt_from_its_start_counts_after_par2() {
        let data: Vec<u8> = (0..40_000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let vols = rar5_volumes(&data, 15_000, true, None);
        let refs: Vec<&[u8]> = vols.iter().map(Vec::as_slice).collect();
        let map = MemberMap::from_memory(&refs, "v.part1.rar", None).unwrap();
        let v = 1u32;
        let vol = vols[v as usize].clone();
        let piece = map.members[0]
            .pieces
            .iter()
            .find(|p| p.volume == v)
            .unwrap()
            .clone();
        let head = &vol[..piece.packed.start as usize];
        let headers = VolumeHeaders {
            volume_len: vol.len() as u64,
            head: Some(head),
            more_volumes: Some(true),
            ..Default::default()
        };
        let good: Option<Vec<Range<u64>>> = None;
        let tail_range = piece.packed.end..vol.len() as u64;

        // Without a proof the tail is written but not counted.
        let mut rb = ContainerRebuilder::new(&map, None);
        let mut held = HeldMembers::new().with(0, &data, good.clone());
        let got = rb
            .rebuild(
                v,
                tail_range.clone(),
                &mut held,
                &mut RebuildOptions::new().headers(headers),
            )
            .unwrap();
        assert!(got.complete_with_inferred(), "{:?}", got.regions);
        assert_eq!(got.bytes, vol[tail_range.start as usize..]);
        assert!(got.inferred_len() > 0);
        assert_eq!(present_len(&got.regions, &[]), got.rebuilt_len());
        assert!(present_len(&got.regions, &[]) < tail_range.end - tail_range.start);

        // Written, then the slices over it pass par2: every byte counts.
        let slice = 512usize;
        let sums = checksums(&vol, slice);
        let par2 = Par2Slices::new(slice as u64, vol.len() as u64, &sums).unwrap();
        let mut written = vol.clone();
        written[tail_range.start as usize..].copy_from_slice(&got.bytes);
        let read = |file: &[u8]| {
            let file = file.to_vec();
            move |at: u64, buf: &mut [u8]| {
                buf.copy_from_slice(&file[at as usize..at as usize + buf.len()]);
                true
            }
        };
        let proven = par2.prove(&inferred_spans(&got.regions), read(&written));
        assert_eq!(
            present_len(&got.regions, &proven),
            tail_range.end - tail_range.start
        );
        // An author who wrote the tail otherwise: par2 refuses it, the inferred bytes stay out.
        let mut other = written.clone();
        let last = other.len() - 1;
        other[last] ^= 0x55;
        let proven = par2.prove(&inferred_spans(&got.regions), read(&other));
        assert!(present_len(&got.regions, &proven) < tail_range.end - tail_range.start);

        // The confirm hook over whole slices: zipfast rebuilds the inferred bytes.
        let first = tail_range.start / slice as u64 * slice as u64;
        let whole = first..vol.len() as u64;
        let known = vec![KnownBytes {
            volume: v,
            offset: 0,
            bytes: head,
        }];
        let mut confirm = par2.confirm();
        let mut held = HeldMembers::new().with(0, &data, good.clone());
        let mut options = RebuildOptions::new()
            .headers(headers)
            .known(known.clone())
            .confirm(&mut confirm);
        let got = rb
            .rebuild(v, whole.clone(), &mut held, &mut options)
            .unwrap();
        assert_eq!(got.inferred_len(), 0, "{:?}", got.regions);
        assert!(got
            .regions
            .iter()
            .any(|r| r.state == ByteState::Rebuilt(Rebuilt::Header(HeaderSource::Confirmed))));
        // A par2 set for another tail: the hook refuses, the bytes stay inferred.
        let mut other_vol = vol.clone();
        let last = other_vol.len() - 1;
        other_vol[last] ^= 0x55;
        let other_sums = checksums(&other_vol, slice);
        let mut confirm = Par2Slices::new(slice as u64, vol.len() as u64, &other_sums)
            .unwrap()
            .confirm();
        let mut held = HeldMembers::new().with(0, &data, good);
        let mut options = RebuildOptions::new()
            .headers(headers)
            .known(known)
            .confirm(&mut confirm);
        let got = rb.rebuild(v, whole, &mut held, &mut options).unwrap();
        assert!(got.inferred_len() > 0, "{:?}", got.regions);
        assert_eq!(present_len(&got.regions, &[]), got.rebuilt_len());
    }
}
