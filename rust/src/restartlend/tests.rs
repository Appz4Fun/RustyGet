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
    let r = restart(
        &mut backup,
        movie.len() as u64,
        frontier,
        &mut known,
        scratch,
    );
    (r, read_bytes)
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
