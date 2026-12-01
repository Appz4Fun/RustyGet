use super::*;

/// A tool on PATH (rar, 7z, 7zz), or None: the tests that need one skip without it.
fn tool(names: &[&str]) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        for name in names {
            let p = dir.join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Compressible bytes with incompressible stretches, as a video's headers and frames mix.
fn payload(size: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let words: Vec<Vec<u8>> = (0..500)
        .map(|_| {
            (0..(2 + next() % 8))
                .map(|_| b'a' + (next() % 26) as u8)
                .collect()
        })
        .collect();
    let mut out = Vec::with_capacity(size + 64);
    while out.len() < size {
        if next() % 7 == 0 {
            for _ in 0..(next() % 4096) {
                out.push(next() as u8);
            }
        } else {
            for _ in 0..12 {
                out.extend_from_slice(&words[(next() % 500) as usize]);
                out.push(b' ');
            }
            out.push(b'\n');
        }
    }
    out.truncate(size);
    out
}

struct Fixture {
    dir: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "rg-restartlend-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    /// The volumes `tool` wrote into the fixture, in set order (`out.partN.rar` or `out.7z.NNN`).
    fn volumes(&self, prefix: &str) -> Vec<(String, Vec<u8>)> {
        let mut names: Vec<String> = std::fs::read_dir(&self.dir)
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.starts_with(prefix))
            .collect();
        names.sort_by_key(|n| {
            n.chars()
                .filter(char::is_ascii_digit)
                .collect::<String>()
                .parse::<u64>()
                .unwrap_or(0)
        });
        names
            .into_iter()
            .map(|n| (n.clone(), std::fs::read(self.dir.join(&n)).unwrap()))
            .collect()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Restarts `vols` at `frontier` with `movie` as the download's own output; also counts the
/// volume bytes read.
fn run(
    vols: &[(String, Vec<u8>)],
    password: Option<&str>,
    movie: &[u8],
    frontier: u64,
    scratch: &Path,
) -> (Result<Restarted, String>, u64) {
    run_with(vols, password, movie, frontier, scratch, None, false)
}

/// [`run`] with the par2 proofs a hashless member may use: `backup_par2` and `target_par2`.
fn run_with(
    vols: &[(String, Vec<u8>)],
    password: Option<&str>,
    movie: &[u8],
    frontier: u64,
    scratch: &Path,
    backup_par2: Option<&[u8]>,
    target_par2: bool,
) -> (Result<Restarted, String>, u64) {
    let sizes: Vec<u64> = vols.iter().map(|(_, v)| v.len() as u64).collect();
    let mut read_bytes = 0u64;
    let mut read = |volume: u32, offset: u64, buf: &mut [u8]| -> bool {
        let Some((_, v)) = vols.get(volume as usize) else {
            return false;
        };
        let Some(src) = v.get(offset as usize..offset as usize + buf.len()) else {
            return false;
        };
        buf.copy_from_slice(src);
        read_bytes += buf.len() as u64;
        true
    };
    let mut known = |offset: u64, buf: &mut [u8]| -> bool {
        // only the output before the frontier is the download's
        if offset + buf.len() as u64 > frontier {
            return false;
        }
        buf.copy_from_slice(&movie[offset as usize..offset as usize + buf.len()]);
        true
    };
    let first = vols[0].0.clone();
    let mut backup = Backup {
        first_name: first.as_bytes(),
        sizes: &sizes,
        password,
        read: &mut read,
        prefetch: &mut |_: &[(u32, u64, u64)]| {},
    };
    let mut backup_par2_fn = || {
        let volumes: Vec<(&[u8], u64)> = vols
            .iter()
            .map(|(n, v)| (n.as_bytes(), v.len() as u64))
            .collect();
        match backup_par2 {
            Some(data) => Par2Set::new(data, &volumes),
            None => Err("it has no par2".into()),
        }
    };
    let r = restart(
        &mut backup,
        movie.len() as u64,
        frontier,
        &mut known,
        scratch,
        Proofs {
            backup_par2: &mut backup_par2_fn,
            target_par2: if target_par2 {
                Ok(())
            } else {
                Err("no download par2".into())
            },
        },
    );
    (r, read_bytes)
}

fn par2_of(vols: &[(String, Vec<u8>)], slice: usize) -> Vec<u8> {
    let files: Vec<(&[u8], &[u8])> = vols.iter().map(|(n, v)| (n.as_bytes(), v.as_slice())).collect();
    par_rs::create::create_in_memory(&files, slice, &[], par_rs::Kernel::detect())
        .expect("par2 made")
        .0
}

fn read_vint(src: &[u8], pos: &mut usize) -> u64 {
    let mut val = 0u64;
    for shift in (0..70).step_by(7) {
        let b = src[*pos];
        *pos += 1;
        val |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return val;
        }
    }
    panic!("vint overflow");
}

fn put_vint(dst: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut b = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        dst.push(b);
        if val == 0 {
            break;
        }
    }
}

/// Strips `FHFL_CRC32` (0x04) and its 4-byte CRC32 field from every RAR5 `HEAD_FILE` block in
/// `vol` (created with `-qo-`) and recomputes each modified block's header CRC32.
fn strip_rar5_file_crc32(vol: &[u8]) -> Vec<u8> {
    const SIG: &[u8; 8] = b"Rar!\x1a\x07\x01\x00";
    assert!(vol.starts_with(SIG));
    let mut out = Vec::with_capacity(vol.len());
    out.extend_from_slice(SIG);
    let mut at = 8usize;
    while at < vol.len() {
        let crc_start = at;
        at += 4; // head_crc
        let size_start = at;
        let head_size = read_vint(vol, &mut at) as usize;
        let body_start = at;
        let body_end = body_start + head_size;
        let body = &vol[body_start..body_end];
        let mut bc = 0usize;
        let kind = read_vint(body, &mut bc);
        let hflags = read_vint(body, &mut bc);
        let _extra_size = if hflags & 0x01 != 0 {
            read_vint(body, &mut bc) as usize
        } else {
            0
        };
        let data_size = if hflags & 0x02 != 0 {
            read_vint(body, &mut bc) as usize
        } else {
            0
        };
        if kind == 2 {
            let prefix_len = bc;
            let fflags = read_vint(body, &mut bc);
            if fflags & 0x04 != 0 {
                let unp = read_vint(body, &mut bc);
                let attr = read_vint(body, &mut bc);
                let mut mtime = [0u8; 4];
                let has_mtime = fflags & 0x02 != 0;
                if has_mtime {
                    mtime.copy_from_slice(&body[bc..bc + 4]);
                    bc += 4;
                }
                bc += 4; // skip stored CRC32
                let mut new_body = Vec::with_capacity(body.len());
                new_body.extend_from_slice(&body[..prefix_len]);
                put_vint(&mut new_body, fflags & !0x04);
                put_vint(&mut new_body, unp);
                put_vint(&mut new_body, attr);
                if has_mtime {
                    new_body.extend_from_slice(&mtime);
                }
                new_body.extend_from_slice(&body[bc..]);
                let mut size_and_body = Vec::new();
                put_vint(&mut size_and_body, new_body.len() as u64);
                size_and_body.extend_from_slice(&new_body);
                let hcrc = zipfast::crc32::hash(&size_and_body);
                out.extend_from_slice(&hcrc.to_le_bytes());
                out.extend_from_slice(&size_and_body);
            } else {
                out.extend_from_slice(&vol[crc_start..body_end]);
            }
        } else {
            let _ = size_start;
            out.extend_from_slice(&vol[crc_start..body_end]);
        }
        out.extend_from_slice(&vol[body_end..body_end + data_size]);
        at = body_end + data_size;
    }
    out
}

fn rar5_no_crc_volumes(fx: &Fixture, rar: &Path, movie: &[u8]) -> Vec<(String, Vec<u8>)> {
    std::fs::write(fx.dir.join("movie.mkv"), movie).unwrap();
    assert!(std::process::Command::new(rar)
        .args([
            "a",
            "-idq",
            "-m3",
            "-ma5",
            "-qo-",
            "-md1m",
            "-v1000000b",
            "nocrc.rar",
            "movie.mkv",
        ])
        .current_dir(&fx.dir)
        .status()
        .unwrap()
        .success());
    std::fs::remove_file(fx.dir.join("movie.mkv")).unwrap();
    fx.volumes("nocrc.part")
        .into_iter()
        .map(|(n, v)| (n, strip_rar5_file_crc32(&v)))
        .collect()
}

fn check_decoded(r: &Restarted, movie: &[u8], frontier: u64) {
    assert!(
        r.from <= frontier - OVERLAP,
        "restart {} not before the overlap",
        r.from
    );
    let mut got = vec![0u8; movie.len() - r.from as usize];
    assert!(r.read(r.from, &mut got));
    assert!(got == movie[r.from as usize..], "decoded output differs");
    assert!(!r.read(r.from.saturating_sub(1), &mut [0u8; 2]) || r.from == 0);
}

#[test]
fn rar5_compressed_backup_restarts_near_the_frontier_and_reads_only_the_rest() {
    let Some(rar) = tool(&["rar"]) else { return };
    let fx = Fixture::new("rar5");
    let movie = payload(6_000_000, 7);
    std::fs::write(fx.dir.join("movie.mkv"), &movie).unwrap();
    let ok = std::process::Command::new(rar)
        .args([
            "a",
            "-idq",
            "-m3",
            "-ma5",
            "-md1m",
            "-v1000000b",
            "out.rar",
            "movie.mkv",
        ])
        .current_dir(&fx.dir)
        .status()
        .unwrap()
        .success();
    assert!(ok);
    std::fs::remove_file(fx.dir.join("movie.mkv")).unwrap();
    let vols = fx.volumes("out.part");
    let total: u64 = vols.iter().map(|(_, v)| v.len() as u64).sum();
    let frontier = 4_500_000;
    let (r, read) = run(&vols, None, &movie, frontier, &fx.dir);
    let r = r.expect("restarted");
    assert_eq!(r.layer, "RAR5");
    check_decoded(&r, &movie, frontier);
    // the packed bytes from about the frontier's position less the search region, and the
    // headers: well under the whole set
    // the member from about the frontier's packed position less the search region (2 MiB),
    // and the volume headers: well under the whole set
    assert!(read <= total / 4 + 3_000_000 && read < total, "read {read} of {total}");
    assert_eq!(r.fetched, read);
    let path = r.path.clone();
    drop(r);
    assert!(
        !path.exists(),
        "the scratch file is removed with the restart"
    );
}

#[test]
fn lzma2_backup_restarts_at_a_chunk_before_the_frontier() {
    let Some(sz) = tool(&["7zz", "7z", "7za"]) else {
        return;
    };
    let fx = Fixture::new("lzma2");
    let movie = payload(14_000_000, 11);
    std::fs::write(fx.dir.join("movie.mkv"), &movie).unwrap();
    let ok = std::process::Command::new(sz)
        .args([
            "a",
            "-bd",
            "-m0=LZMA2:d=1m",
            "-v1000000b",
            "out.7z",
            "movie.mkv",
        ])
        .current_dir(&fx.dir)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(ok);
    std::fs::remove_file(fx.dir.join("movie.mkv")).unwrap();
    let vols = fx.volumes("out.7z.");
    let total: u64 = vols.iter().map(|(_, v)| v.len() as u64).sum();
    // far enough in that the restart's search region (4 MiB) leaves the chunks before it to the walk
    let frontier = 12_000_000;
    let (r, read) = run(&vols, None, &movie, frontier, &fx.dir);
    let r = r.expect("restarted");
    assert_eq!(r.layer, "LZMA2");
    check_decoded(&r, &movie, frontier);
    // never a byte read twice: at most the whole set
    assert!(read <= total, "read {read} of {total}");
}

#[test]
fn lzma2_aes_backup_restarts_inside_its_folder_from_the_block_before() {
    // 1 MiB blocks: a restart point inside the bytes first fetched; 6 MiB blocks: the nearest
    // one lies before them (zipfast's search region is 4 MiB), so they are fetched again from
    // the block before it
    // (and the plain 6 MiB case: its retry reads through the folder's spans too)
    for (tag, method, pw) in [
        ("lzma2aes1", "-m0=LZMA2:d=1m:c=1m", Some("alt pw 9")),
        ("lzma2aes6", "-m0=LZMA2:d=1m:c=6m", Some("alt pw 9")),
        ("lzma2plain6", "-m0=LZMA2:d=1m:c=6m", None),
    ] {
        let Some(sz) = tool(&["7zz", "7z", "7za"]) else {
            return;
        };
        let fx = Fixture::new(tag);
        let movie = payload(14_000_000, 13);
        std::fs::write(fx.dir.join("movie.mkv"), &movie).unwrap();
        let ok = std::process::Command::new(sz)
            .args(
                ["a", "-bd", method, "-mmt=2", "-v1000000b"]
                    .into_iter()
                    .map(String::from)
                    .chain(pw.map(|p| format!("-p{p}")))
                    .chain(["out.7z".into(), "movie.mkv".into()]),
            )
            .current_dir(&fx.dir)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok);
        std::fs::remove_file(fx.dir.join("movie.mkv")).unwrap();
        let vols = fx.volumes("out.7z.");
        let total: u64 = vols.iter().map(|(_, v)| v.len() as u64).sum();
        let frontier = 12_000_000;
        let (r, read) = run(&vols, pw, &movie, frontier, &fx.dir);
        let r = r.unwrap_or_else(|e| panic!("{tag}: not restarted: {e}"));
        assert_eq!(r.layer, "LZMA2");
        assert!(r.from > 0, "{method}: a restart inside the folder, not at its start");
        if method.ends_with("c=6m") {
            // the block start before the frontier, before the bytes fetched first: the retry
            assert_eq!(r.from, 6 << 20, "{method}: restarted at its second block");
        }
        check_decoded(&r, &movie, frontier);
        assert!(read <= total, "{method}: read {read} of {total}");
        if pw.is_some() {
            let (r, _) = run(&vols, None, &movie, frontier, &fx.dir);
            assert!(r.is_err(), "{tag}: no password, no restart");
        }
    }
}

#[test]
fn a_coder_with_no_restart_point_says_why() {
    let Some(sz) = tool(&["7zz", "7z", "7za"]) else {
        return;
    };
    let fx = Fixture::new("bzip2");
    let movie = payload(3_000_000, 13);
    std::fs::write(fx.dir.join("movie.mkv"), &movie).unwrap();
    let ok = std::process::Command::new(sz)
        .args(["a", "-bd", "-m0=BZip2", "-v1000000b", "out.7z", "movie.mkv"])
        .current_dir(&fx.dir)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(ok);
    std::fs::remove_file(fx.dir.join("movie.mkv")).unwrap();
    let vols = fx.volumes("out.7z.");
    let (r, _) = run(&vols, None, &movie, 2_000_000, &fx.dir);
    let why = r.expect_err("BZip2 restarts only at its start");
    assert!(why.contains("restarts only at its start"), "{why}");
    // nothing left behind
    assert!(fx.volumes(".rg-restart").is_empty());
}

#[test]
fn a_backup_of_another_size_is_refused_before_any_decoding() {
    let Some(rar) = tool(&["rar"]) else { return };
    let fx = Fixture::new("size");
    let movie = payload(2_000_000, 17);
    std::fs::write(fx.dir.join("movie.mkv"), &movie).unwrap();
    assert!(std::process::Command::new(rar)
        .args([
            "a",
            "-idq",
            "-m3",
            "-ma5",
            "-v1000000b",
            "out.rar",
            "movie.mkv"
        ])
        .current_dir(&fx.dir)
        .status()
        .unwrap()
        .success());
    std::fs::remove_file(fx.dir.join("movie.mkv")).unwrap();
    let vols = fx.volumes("out.part");
    let other = payload(2_000_001, 17);
    let (r, _) = run(&vols, None, &other, 1_500_000, &fx.dir);
    assert!(r
        .expect_err("no member of that size")
        .contains("no member of the video's size"));
}

#[test]
fn rar5_compressed_aes_backup_is_decrypted_on_the_way() {
    let Some(rar) = tool(&["rar"]) else { return };
    let fx = Fixture::new("rar5aes");
    let movie = payload(6_000_000, 23);
    std::fs::write(fx.dir.join("movie.mkv"), &movie).unwrap();
    assert!(std::process::Command::new(rar)
        .args(["a", "-idq", "-m3", "-ma5", "-md1m", "-hpalt pw 7", "-v1000000b", "out.rar", "movie.mkv"])
        .current_dir(&fx.dir)
        .status()
        .unwrap()
        .success());
    std::fs::remove_file(fx.dir.join("movie.mkv")).unwrap();
    let vols = fx.volumes("out.part");
    let total: u64 = vols.iter().map(|(_, v)| v.len() as u64).sum();
    let frontier = 4_500_000;
    let (r, read) = run(&vols, Some("alt pw 7"), &movie, frontier, &fx.dir);
    let r = r.expect("restarted under AES");
    check_decoded(&r, &movie, frontier);
    assert!(read <= total / 4 + 3_000_000 && read < total, "read {read} of {total}");
    let (r, _) = run(&vols, None, &movie, frontier, &fx.dir);
    assert!(r.is_err(), "no password: its headers do not even map");
}

#[test]
fn a_restart_that_fails_after_its_scratch_file_was_made_leaves_nothing() {
    let Some(rar) = tool(&["rar"]) else { return };
    let fx = Fixture::new("leak");
    let movie = payload(3_000_000, 29);
    std::fs::write(fx.dir.join("movie.mkv"), &movie).unwrap();
    assert!(std::process::Command::new(rar)
        .args(["a", "-idq", "-m3", "-ma5", "-md1m", "-v1000000b", "out.rar", "movie.mkv"])
        .current_dir(&fx.dir)
        .status()
        .unwrap()
        .success());
    std::fs::remove_file(fx.dir.join("movie.mkv")).unwrap();
    let vols = fx.volumes("out.part");
    // the download's own output differs from the backup's: the member's CRC32 refuses it
    let mut other = movie.clone();
    for b in &mut other[..200_000] {
        *b ^= 0x5a;
    }
    let (r, _) = run(&vols, None, &other, 2_000_000, &fx.dir);
    assert!(r.is_err(), "another video's prefix fails the member's CRC32");
    assert!(fx.volumes(".rg-restart").is_empty(), "the scratch file is removed");
}

/// Reads failing in back-to-back passes (one outage) are no verdict: the failure stands only
/// after [`TRANSIENT_TRIES`] tries spanning [`TRANSIENT_SPAN`].
#[test]
fn transient_failures_stand_only_over_time() {
    let id = -7281;
    let key = set_key(b"backup.nzb", b"movie.part01.rar");
    let t0 = std::time::Instant::now();
    for _ in 0..10 {
        assert!(!transient_gave_up_at(id, &key, t0));
    }
    assert!(transient_waiting_at(id, &key, t0 + TRANSIENT_GAP / 2));
    assert!(!transient_waiting_at(id, &key, t0 + TRANSIENT_GAP));
    assert!(!transient_gave_up_at(id, &key, t0 + TRANSIENT_SPAN / 2));
    assert!(transient_gave_up_at(id, &key, t0 + TRANSIENT_SPAN));
    forget(id);
    assert!(!transient_gave_up_at(id, &key, t0 + TRANSIENT_SPAN * 2));
    forget(id);
}

/// [`member_crc`] returns a [`zipfast::map::MemberCheck`] for CRC32, BLAKE2sp, or both
/// (never calling a BLAKE2sp-only member unreadable or another video).
#[test]
fn member_crc_accepts_blake2sp_and_verifies() {
    use crate::rebuildproof::tests::rar5_volumes;
    let data = b"the same video, recorded otherwise".to_vec();
    let check = |vols: Vec<Vec<u8>>| {
        let refs: Vec<&[u8]> = vols.iter().map(Vec::as_slice).collect();
        let map = zipfast::map::MemberMap::from_memory(&refs, "v.part1.rar", None).unwrap();
        map.member_check_by_size(data.len() as u64, None)
            .map_err(|e| e.to_string())
    };
    let crc = crc32fast::hash(&data);
    let mut b2 = zipfast::blake2sp::Blake2sp::new();
    b2.update(&data);
    let digest = b2.finish();
    let with_crc = check(rar5_volumes(&data, 10, true, None)).unwrap();
    assert!(with_crc.matches(crc) && !with_crc.matches(crc ^ 1));
    let both = check(rar5_volumes(&data, 10, true, Some(digest))).unwrap();
    assert!(both.verify(Some(crc), Some(&digest)));
    let blake_only = check(rar5_volumes(&data, 10, false, Some(digest))).unwrap();
    assert!(blake_only.recorded_crc32().is_none());
    assert!(blake_only.matches_blake2sp(&digest));
    assert!(blake_only.verify(None, Some(&digest)));
    assert!(!blake_only.verify(None, Some(&[digest[0] ^ 1; 32])));
}

fn rar5_htb_volumes(fx: &Fixture, rar: &Path, movie: &[u8], password: Option<&str>) -> Vec<(String, Vec<u8>)> {
    std::fs::write(fx.dir.join("movie.mkv"), movie).unwrap();
    let mut args = vec!["a", "-idq", "-m3", "-ma5", "-htb", "-md1m", "-v1000000b"];
    let pw_flag;
    if let Some(pw) = password {
        pw_flag = format!("-hp{pw}");
        args.push(&pw_flag);
    }
    args.extend(["out.rar", "movie.mkv"]);
    assert!(std::process::Command::new(rar)
        .args(args)
        .current_dir(&fx.dir)
        .status()
        .unwrap()
        .success());
    std::fs::remove_file(fx.dir.join("movie.mkv")).unwrap();
    fx.volumes("out.part")
}

#[test]
fn rar5_compressed_blake2sp_backup_restarts_and_proves() {
    let Some(rar) = tool(&["rar"]) else { return };
    let fx = Fixture::new("rar5-htb");
    let movie = payload(6_000_000, 41);
    let vols = rar5_htb_volumes(&fx, &rar, &movie, None);
    let total: u64 = vols.iter().map(|(_, v)| v.len() as u64).sum();
    let frontier = 4_500_000;
    let (r, read) = run(&vols, None, &movie, frontier, &fx.dir);
    let r = r.expect("restarted via BLAKE2sp");
    assert_eq!(r.proof, Proof::Blake2sp);
    assert!(r.proof.describe().contains("BLAKE2sp"));
    check_decoded(&r, &movie, frontier);
    assert!(read <= total / 4 + 3_000_000 && read < total, "read {read} of {total}");
}

#[test]
fn rar5_compressed_encrypted_blake2sp_backup_restarts_keyed() {
    let Some(rar) = tool(&["rar"]) else { return };
    let fx = Fixture::new("rar5-hp-htb");
    let movie = payload(6_000_000, 43);
    let vols = rar5_htb_volumes(&fx, &rar, &movie, Some("htb-pw-9"));
    let total: u64 = vols.iter().map(|(_, v)| v.len() as u64).sum();
    let frontier = 4_500_000;
    let (r, read) = run(&vols, Some("htb-pw-9"), &movie, frontier, &fx.dir);
    let r = r.expect("restarted via keyed BLAKE2sp");
    assert_eq!(r.proof, Proof::Blake2sp);
    check_decoded(&r, &movie, frontier);
    assert!(read <= total / 4 + 3_000_000 && read < total, "read {read} of {total}");
}

#[test]
fn rar5_blake2sp_bad_known_prefix_is_refused() {
    let Some(rar) = tool(&["rar"]) else { return };
    let fx = Fixture::new("rar5-htb-bad");
    let movie = payload(4_000_000, 47);
    let vols = rar5_htb_volumes(&fx, &rar, &movie, None);
    let mut bad_movie = movie.clone();
    bad_movie[123] ^= 1;
    let (r, _) = run(&vols, None, &bad_movie, 3_000_000, &fx.dir);
    let why = r.expect_err("corrupted prefix must fail BLAKE2sp");
    assert!(why.contains("BLAKE2sp"), "{why}");
    assert!(fx.volumes(".rg-restart").is_empty());
}

#[test]
fn a_member_with_no_crc_and_no_par2_is_refused() {
    let Some(rar) = tool(&["rar"]) else { return };
    let fx = Fixture::new("nocrc-none");
    let movie = payload(4_000_000, 41);
    let vols = rar5_no_crc_volumes(&fx, &rar, &movie);
    let (r, _) = run(&vols, None, &movie, 3_000_000, &fx.dir);
    let why = r.expect_err("no checksum and no par2: refused");
    assert!(refused_no_proof(&why), "{why}");
    assert!(!transient(&why), "a verdict, not transient: {why}");
    assert!(
        !transient(&format!(
            "slice 0 still has an uncovered hole (0..10): {NO_INTEGRITY_PROOF}"
        )),
        "uncovered target hole inside NO_INTEGRITY_PROOF must not look transient"
    );
    assert!(fx.volumes(".rg-restart").is_empty());
}

#[test]
fn a_member_with_no_crc_is_proven_by_the_alts_par2_and_the_overlap() {
    let Some(rar) = tool(&["rar"]) else { return };
    let fx = Fixture::new("nocrc-backup");
    let movie = payload(4_000_000, 43);
    let vols = rar5_no_crc_volumes(&fx, &rar, &movie);
    let par2 = par2_of(&vols, 65_536);
    let frontier = 3_000_000;
    let (r, read) = run_with(&vols, None, &movie, frontier, &fx.dir, Some(&par2), false);
    let r = r.expect("restarted");
    check_decoded(&r, &movie, frontier);
    match r.proof {
        Proof::BackupPar2Overlap { slices, overlap } => {
            assert!(slices > 0);
            assert!(overlap >= MIN_OVERLAP && overlap == frontier - r.from);
        }
        other => panic!("unexpected proof {other:?}"),
    }
    assert!(r.proof.describe().contains("backup par2 plus overlap"));
    assert!(!r.proof.needs_target_par2());
    assert!(r.fetched <= read + 128 * 1024);
}

#[test]
fn a_member_with_no_crc_is_refused_when_backup_par2_fails_a_data_slice() {
    let Some(rar) = tool(&["rar"]) else { return };
    let fx = Fixture::new("nocrc-bad-data");
    let movie = payload(4_000_000, 49);
    let vols = rar5_no_crc_volumes(&fx, &rar, &movie);
    let mut spoof_vols = vols.clone();
    // Corrupt the last volume well inside packed data so PAR2 fails that slice.
    let last_idx = spoof_vols.len() - 1;
    let mid = spoof_vols[last_idx].1.len() / 2;
    spoof_vols[last_idx].1[mid] ^= 0xff;
    let par2 = par2_of(&spoof_vols, 65_536);
    let (r, _) = run_with(&vols, None, &movie, 3_000_000, &fx.dir, Some(&par2), false);
    let why = r.expect_err("data slice mismatch must fail permanently");
    assert!(why.contains("fails") || why.contains("fail"), "{why}");
    assert!(!transient(&why), "{why}");
    assert!(fx.volumes(".rg-restart").is_empty());
}

#[test]
fn a_member_with_no_crc_is_refused_when_backup_par2_fails_a_header_slice() {
    let Some(rar) = tool(&["rar"]) else { return };
    let fx = Fixture::new("nocrc-bad-hdr");
    let movie = payload(4_000_000, 51);
    let vols = rar5_no_crc_volumes(&fx, &rar, &movie);
    let mut spoof_vols = vols.clone();
    // Corrupt byte 16 of volume 0 (inside the MainHeader / FileHeader slice build_map read,
    // not re-read during decode). SliceGuard::verify_held must catch it before decoding!
    spoof_vols[0].1[16] ^= 0x55;
    let par2 = par2_of(&spoof_vols, 65_536);
    let (r, _) = run_with(&vols, None, &movie, 3_000_000, &fx.dir, Some(&par2), false);
    let why = r.expect_err("header slice mismatch must fail before decode");
    assert!(why.contains("fail"), "{why}");
    assert!(!transient(&why), "{why}");
    assert!(fx.volumes(".rg-restart").is_empty());
}

#[test]
fn a_member_with_no_crc_is_refused_when_overlap_is_all_zero_or_too_short() {
    let fx = Fixture::new("nocrc-zero-overlap");
    let zeros = vec![0u8; 1 << 20];
    let mut out = OutputFile::create(&fx.dir.join("ov.out")).unwrap();
    out.put(&zeros[..256 << 10]).unwrap();
    out.finish(256 << 10).unwrap();
    let mut known_zero = |_: u64, buf: &mut [u8]| -> bool {
        buf.fill(0);
        true
    };
    let why_zero = overlap_matches(&mut out, &mut known_zero, 1_000_000, 1_256_000)
        .expect_err("all-zero overlap must be refused");
    assert!(why_zero.contains("no varied data"), "{why_zero}");

    let mut out_short = OutputFile::create(&fx.dir.join("short.out")).unwrap();
    let varied = payload(MIN_OVERLAP as usize, 53);
    out_short.put(&varied[..4096]).unwrap();
    out_short.finish(4096).unwrap();
    let mut known_varied = |off: u64, buf: &mut [u8]| -> bool {
        let a = (off - 100_000) as usize;
        buf.copy_from_slice(&varied[a..a + buf.len()]);
        true
    };
    let why_short = overlap_matches(&mut out_short, &mut known_varied, 100_000, 104_096)
        .expect_err("overlap < MIN_OVERLAP must be refused");
    assert!(why_short.contains("need at least"), "{why_short}");
}

#[test]
fn a_member_with_no_crc_is_proven_by_the_downloads_par2() {
    let Some(rar) = tool(&["rar"]) else { return };
    let fx = Fixture::new("nocrc-target");
    let movie = payload(4_000_000, 59);
    let vols = rar5_no_crc_volumes(&fx, &rar, &movie);
    let frontier = 3_000_000;
    let (r, _) = run_with(&vols, None, &movie, frontier, &fx.dir, None, true);
    let r = r.expect("restarted under target par2");
    check_decoded(&r, &movie, frontier);
    match r.proof {
        Proof::TargetPar2 { overlap } => assert!(overlap >= MIN_OVERLAP && overlap == frontier - r.from),
        other => panic!("unexpected proof {other:?}"),
    }
    assert!(r.proof.needs_target_par2());
    assert!(r.proof.describe().contains("target par2"));
}

#[test]
fn a_member_with_crc_does_not_use_backup_par2() {
    let Some(rar) = tool(&["rar"]) else { return };
    let fx = Fixture::new("crc-ignores-par2");
    let movie = payload(3_000_000, 61);
    std::fs::write(fx.dir.join("movie.mkv"), &movie).unwrap();
    assert!(std::process::Command::new(rar)
        .args(["a", "-idq", "-m3", "-ma5", "-md1m", "-v1000000b", "out.rar", "movie.mkv"])
        .current_dir(&fx.dir)
        .status()
        .unwrap()
        .success());
    std::fs::remove_file(fx.dir.join("movie.mkv")).unwrap();
    let vols = fx.volumes("out.part");
    let mut bad = vols.clone();
    for (_, v) in &mut bad {
        v.iter_mut().for_each(|b| *b = !*b);
    }
    let par2 = par2_of(&bad, 65_536);
    let (r, read) = run_with(&vols, None, &movie, 2_000_000, &fx.dir, Some(&par2), false);
    let r = r.expect("CRC32 suffices");
    assert_eq!(r.proof, Proof::Crc);
    assert_eq!(r.fetched, read);
}

/// Removes the 6-byte `ID_CRC` (`0x0a 0x01 <crc32>`) property inside `UnpackInfo` (`0x07`) of an
/// uncompressed-header (`-mhc=off`) 1-file 7z archive and recomputes NextHeaderCRC & StartHeaderCRC
/// so zipfast parses it as a genuinely hashless LZMA2 folder (`MemberCheckError::NoChecksum`).
fn strip_7z_unpack_crc(archive: &[u8]) -> Option<Vec<u8>> {
    if archive.len() < 32 || !archive.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return None;
    }
    let next_off = u64::from_le_bytes(archive[12..20].try_into().ok()?) as usize;
    let next_size = u64::from_le_bytes(archive[20..28].try_into().ok()?) as usize;
    let body_end = 32usize.checked_add(next_off)?;
    let hdr_end = body_end.checked_add(next_size)?;
    let hdr = archive.get(body_end..hdr_end)?;
    // Uncompressed Header starts with 0x01, MainStreamsInfo 0x04, ..., UnpackInfo 0x07.
    let unpack_pos = hdr.windows(2).position(|w| w == [0x07, 0x0b])?;
    let rel = &hdr[unpack_pos..];
    // Find [0x0a, 0x01, crc(4), 0x00] terminating UnpackInfo.
    let crc_rel = rel.windows(7).position(|w| w[0] == 0x0a && w[1] == 0x01 && w[6] == 0x00)?;
    let cut = unpack_pos + crc_rel;
    let mut new_hdr = Vec::with_capacity(hdr.len() - 6);
    new_hdr.extend_from_slice(&hdr[..cut]);
    new_hdr.extend_from_slice(&hdr[cut + 6..]);
    let mut out = Vec::with_capacity(archive.len() - 6);
    out.extend_from_slice(&archive[..body_end]);
    out.extend_from_slice(&new_hdr);
    out[20..28].copy_from_slice(&(new_hdr.len() as u64).to_le_bytes());
    let next_crc = zipfast::crc32::hash(&new_hdr);
    out[28..32].copy_from_slice(&next_crc.to_le_bytes());
    let start_crc = zipfast::crc32::hash(&out[12..32]);
    out[8..12].copy_from_slice(&start_crc.to_le_bytes());
    Some(out)
}

#[test]
fn lzma2_hashless_member_refuses_backup_only_par2() {
    let Some(sevenz) = tool(&["7z", "7zz"]) else { return };
    let fx = Fixture::new("lzma2-hashless-bp");
    let movie = payload(2_000_000, 67);
    std::fs::write(fx.dir.join("movie.mkv"), &movie).unwrap();
    assert!(std::process::Command::new(&sevenz)
        .args(["a", "-bd", "-mhc=off", "-m0=LZMA2:d=1m", "out.7z", "movie.mkv"])
        .current_dir(&fx.dir)
        .status()
        .unwrap()
        .success());
    std::fs::remove_file(fx.dir.join("movie.mkv")).unwrap();
    let raw = std::fs::read(fx.dir.join("out.7z")).unwrap();
    let hashless = strip_7z_unpack_crc(&raw).expect("stripped 7z UnpackInfo ID_CRC");
    let vols = vec![("out.7z.001".to_string(), hashless)];
    let par2 = par2_of(&vols, 65_536);
    let (r, _) = run_with(&vols, None, &movie, 1_500_000, &fx.dir, Some(&par2), false);
    let why = r.expect_err("hashless LZMA2 must refuse backup-only par2");
    assert!(why.contains("LZMA2"), "{why}");
    assert!(refused_no_proof(&why), "{why}");
    assert!(!transient(&why), "{why}");
}
