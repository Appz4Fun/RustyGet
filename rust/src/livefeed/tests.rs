use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn names(list: &[&str]) -> Vec<Vec<u8>> {
    list.iter().map(|n| n.as_bytes().to_vec()).collect()
}

#[test]
fn sets_are_recognised_by_their_volume_names() {
    assert!(is_live_first(b"Movie.7z.001"));
    assert!(is_live_first(b"dir/movie.zip.001"));
    assert!(is_live_first(b"movie.z01"));
    assert!(is_live_first(b"movie.mkv.001"));
    assert!(!is_live_first(b"movie.7z.002"));
    assert!(
        !is_live_first(b"movie.rar.001"),
        "a byte-split RAR is the RAR path's"
    );
    assert!(!is_live_first(b"movie.part01.rar"));
    assert!(!is_live_first(b"movie.zip"));
    assert!(!is_live_first(b"movie.7z"));
    assert!(is_live_volume(b"movie.mkv.017"));
    assert!(is_live_volume(b"movie.z12"));
    assert!(!is_live_volume(b"movie.zip"));
    assert!(!is_live_volume(b"movie.mkv"));
    assert!(!is_live_volume(b"movie.vol01+02.par2"));
}

#[test]
fn a_set_is_every_volume_from_one_without_a_gap() {
    let all = names(&[
        "a.7z.002", "a.7z.001", "a.7z.003", "a.nfo", "b.7z.001", "A.7Z.004",
    ]);
    let set = live_set(b"a.7z.001", &all).unwrap();
    assert_eq!(set.kind, SetKind::SevenZip);
    assert_eq!(
        set.volumes,
        names(&["a.7z.001", "a.7z.002", "a.7z.003", "A.7Z.004"])
    );
    assert_eq!(set.volumes.last().unwrap().as_slice(), b"A.7Z.004");
    // a gap: not a set this download carries whole
    assert!(live_set(b"a.7z.001", &names(&["a.7z.001", "a.7z.003"])).is_none());
    // one volume is no split
    assert!(live_set(b"b.7z.001", &all).is_none());
    // Info-ZIP: the .zip comes last
    let z = names(&["m.zip", "m.z02", "m.z01"]);
    let set = live_set(b"m.z01", &z).unwrap();
    assert_eq!(set.kind, SetKind::ZipSplit);
    assert_eq!(set.volumes, names(&["m.z01", "m.z02", "m.zip"]));
    assert!(
        live_set(b"m.z01", &names(&["m.z01", "m.z02"])).is_none(),
        "no .zip yet"
    );
    let s = live_set(b"x.mkv.001", &names(&["x.mkv.002", "x.mkv.001"])).unwrap();
    assert_eq!(s.kind, SetKind::Split);
}

#[test]
fn post_processing_knows_the_volumes_of_an_extracted_set() {
    let firsts: Vec<&[u8]> = vec![b"Movie.7z.001", b"m.z01", b"x.mkv.001"];
    assert!(in_extracted_set(b"movie.7z.004", &firsts));
    assert!(in_extracted_set(b"m.zip", &firsts));
    assert!(in_extracted_set(b"m.z07", &firsts));
    assert!(in_extracted_set(b"x.mkv.009", &firsts));
    assert!(!in_extracted_set(b"other.7z.002", &firsts));
    assert!(!in_extracted_set(b"x.avi.002", &firsts));
}

/// A stored ZIP of `files`, as Info-ZIP writes one without data descriptors.
fn stored_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let crc = crc32fast::hash(data);
        let at = out.len() as u32;
        let header = |sig: u32, central: bool| {
            let mut h = Vec::new();
            h.extend_from_slice(&sig.to_le_bytes());
            if central {
                h.extend_from_slice(&20u16.to_le_bytes());
            }
            h.extend_from_slice(&20u16.to_le_bytes()); // version needed
            h.extend_from_slice(&0u16.to_le_bytes()); // flags
            h.extend_from_slice(&0u16.to_le_bytes()); // stored
            h.extend_from_slice(&0u16.to_le_bytes()); // time
            h.extend_from_slice(&0x21u16.to_le_bytes()); // date
            h.extend_from_slice(&crc.to_le_bytes());
            h.extend_from_slice(&(data.len() as u32).to_le_bytes());
            h.extend_from_slice(&(data.len() as u32).to_le_bytes());
            h.extend_from_slice(&(name.len() as u16).to_le_bytes());
            h.extend_from_slice(&0u16.to_le_bytes()); // extra
            if central {
                h.extend_from_slice(&0u16.to_le_bytes()); // comment
                h.extend_from_slice(&0u16.to_le_bytes()); // disk
                h.extend_from_slice(&0u16.to_le_bytes()); // internal
                h.extend_from_slice(&0u32.to_le_bytes()); // external
                h.extend_from_slice(&at.to_le_bytes());
            }
            h.extend_from_slice(name.as_bytes());
            h
        };
        out.extend(header(0x0403_4b50, false));
        out.extend_from_slice(data);
        central.extend(header(0x0201_4b50, true));
    }
    let cd_at = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_at.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn payload(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

/// A download feed over a folder: a volume is ready once its file is there.
struct DiskFeed {
    finished: Arc<AtomicBool>,
    damaged: Vec<(PathBuf, Vec<(u64, u64)>)>,
}

impl VolumeFeed for DiskFeed {
    fn volume(&mut self, path: &Path) -> VolumeView {
        if let Some((_, holes)) = self.damaged.iter().find(|(p, _)| p == path) {
            return VolumeView::Ready {
                holes: holes.clone(),
            };
        }
        if path.is_file() {
            VolumeView::Ready { holes: Vec::new() }
        } else if self.finished.load(Ordering::Acquire) {
            VolumeView::Missing
        } else {
            VolumeView::NotYet
        }
    }
    fn download_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }
    fn set_became_final(&self) -> bool {
        self.finished.load(Ordering::Acquire) && self.damaged.is_empty()
    }
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rg-livefeed-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("dl")).unwrap();
    dir
}

/// Writes `volumes` into `dir` one after another, in `order`, while the extraction runs.
fn arrive(
    dir: PathBuf,
    volumes: Vec<(String, Vec<u8>)>,
    order: Vec<usize>,
    finished: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        for i in order {
            std::thread::sleep(Duration::from_millis(30));
            let (name, data) = &volumes[i];
            let tmp = dir.join(format!(".{name}.tmp"));
            std::fs::write(&tmp, data).unwrap();
            std::fs::rename(&tmp, dir.join(name)).unwrap();
        }
        finished.store(true, Ordering::Release);
    })
}

fn run(dir: &Path, set: &LiveSet, feed: &mut DiskFeed) -> (Outcome, Vec<String>) {
    let dest = dir.join("out");
    let mut lines = Vec::new();
    let req = Request {
        dir: &dir.join("dl"),
        set,
        password: "",
        on_progress: None,
        on_total: None,
        on_encrypted: None,
    };
    let boundaries = std::cell::Cell::new(0u32);
    let outcome = extract(
        &req,
        feed,
        &mut || Some((dest.clone(), None)),
        &mut |_, m| lines.push(m.to_string()),
        &mut || false,
        &|_| {},
        &|| boundaries.set(boundaries.get() + 1),
    );
    // (the safe points a direct unpack may give its unpack slot up at)
    lines.push(format!("safe points: {}", boundaries.get()));
    (outcome, lines)
}

#[test]
fn a_byte_split_zip_is_extracted_as_its_volumes_arrive() {
    let dir = scratch("zipbytes");
    let movie = payload(700_000, 7);
    let nfo = payload(3_000, 9);
    let zip = stored_zip(&[("movie.mkv", &movie), ("info.nfo", &nfo)]);
    let pieces: Vec<(String, Vec<u8>)> = zip
        .chunks(200_000)
        .enumerate()
        .map(|(i, c)| (format!("Movie.zip.{:03}", i + 1), c.to_vec()))
        .collect();
    let set = live_set(
        b"Movie.zip.001",
        &pieces
            .iter()
            .map(|(n, _)| n.as_bytes().to_vec())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert_eq!(set.kind, SetKind::ZipBytes);
    let finished = Arc::new(AtomicBool::new(false));
    // the last volume (the directory) first, then in order
    let mut order = vec![pieces.len() - 1];
    order.extend(0..pieces.len() - 1);
    let t = arrive(dir.join("dl"), pieces, order, finished.clone());
    let mut feed = DiskFeed {
        finished,
        damaged: Vec::new(),
    };
    let (outcome, lines) = run(&dir, &set, &mut feed);
    t.join().unwrap();
    assert_eq!(
        outcome,
        Outcome::Done {
            files: 2,
            dirs: 0,
            bytes: (movie.len() + nfo.len()) as u64
        },
        "{lines:?}"
    );
    assert_eq!(std::fs::read(dir.join("out/movie.mkv")).unwrap(), movie);
    assert_eq!(std::fs::read(dir.join("out/info.nfo")).unwrap(), nfo);
    assert!(lines
        .iter()
        .any(|l| l == "Unrar: Extracting from Movie.zip.001"));
    // each pass that wrote something is a safe point (`on_boundary`)
    assert!(
        lines.iter().any(|l| l.starts_with("safe points: ") && l != "safe points: 0"),
        "{lines:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_split_file_is_joined_as_its_pieces_arrive() {
    let dir = scratch("split");
    let movie = payload(1_050_000, 3);
    let pieces: Vec<(String, Vec<u8>)> = movie
        .chunks(250_000)
        .enumerate()
        .map(|(i, c)| (format!("movie.mkv.{:03}", i + 1), c.to_vec()))
        .collect();
    let set = live_set(
        b"movie.mkv.001",
        &pieces
            .iter()
            .map(|(n, _)| n.as_bytes().to_vec())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let finished = Arc::new(AtomicBool::new(false));
    // out of order: the last (short) piece first, then backwards
    let order: Vec<usize> = (0..pieces.len()).rev().collect();
    let t = arrive(dir.join("dl"), pieces, order, finished.clone());
    let mut feed = DiskFeed {
        finished,
        damaged: Vec::new(),
    };
    let (outcome, lines) = run(&dir, &set, &mut feed);
    t.join().unwrap();
    assert_eq!(
        outcome,
        Outcome::Done {
            files: 1,
            dirs: 0,
            bytes: movie.len() as u64
        },
        "{lines:?}"
    );
    assert_eq!(std::fs::read(dir.join("out/movie.mkv")).unwrap(), movie);
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("Joined movie.mkv from 5 pieces")),
        "{lines:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_split_with_a_piece_of_another_size_fails_and_leaves_nothing() {
    let dir = scratch("split-bad");
    let mut pieces: Vec<(String, Vec<u8>)> = (0..3)
        .map(|i| (format!("x.bin.{:03}", i + 1), payload(1000, i)))
        .collect();
    pieces[1].1.truncate(900);
    for (n, d) in &pieces {
        std::fs::write(dir.join("dl").join(n), d).unwrap();
    }
    let set = live_set(
        b"x.bin.001",
        &pieces
            .iter()
            .map(|(n, _)| n.as_bytes().to_vec())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let mut feed = DiskFeed {
        finished: Arc::new(AtomicBool::new(true)),
        damaged: Vec::new(),
    };
    let (outcome, _) = run(&dir, &set, &mut feed);
    assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
    let left: Vec<_> = std::fs::read_dir(dir.join("out")).unwrap().collect();
    assert!(left.is_empty(), "{left:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_hole_in_a_stored_member_is_read_past_and_filled_after_its_repair() {
    let dir = scratch("zip-hole");
    let movie = payload(600_000, 11);
    let zip = stored_zip(&[("movie.mkv", &movie)]);
    let pieces: Vec<(String, Vec<u8>)> = zip
        .chunks(250_000)
        .enumerate()
        .map(|(i, c)| (format!("m.zip.{:03}", i + 1), c.to_vec()))
        .collect();
    let dl = dir.join("dl");
    for (n, d) in &pieces {
        std::fs::write(dl.join(n), d).unwrap();
    }
    let set = live_set(
        b"m.zip.001",
        &pieces
            .iter()
            .map(|(n, _)| n.as_bytes().to_vec())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    // The middle volume lost 10,000 bytes, zeroed on disk, until its repair.
    let damaged = dl.join("m.zip.002");
    let mut lost = pieces[1].1.clone();
    lost[100_000..110_000].fill(0);
    std::fs::write(&damaged, &lost).unwrap();
    let finished = Arc::new(AtomicBool::new(true));
    let repaired = pieces[1].1.clone();
    let repair_path = damaged.clone();
    struct Repairing {
        inner: DiskFeed,
        polls: usize,
        repaired: Vec<u8>,
        path: PathBuf,
    }
    impl VolumeFeed for Repairing {
        fn volume(&mut self, path: &Path) -> VolumeView {
            self.polls += 1;
            if self.polls == 20 {
                std::fs::write(&self.path, &self.repaired).unwrap();
                self.inner.damaged.clear();
            }
            self.inner.volume(path)
        }
        fn download_finished(&self) -> bool {
            true
        }
        fn set_became_final(&self) -> bool {
            self.inner.set_became_final()
        }
    }
    let mut feed = Repairing {
        inner: DiskFeed {
            finished,
            damaged: vec![(damaged.clone(), vec![(100_000, 10_000)])],
        },
        polls: 0,
        repaired,
        path: repair_path,
    };
    let dest = dir.join("out");
    let req = Request {
        dir: &dl,
        set: &set,
        password: "",
        on_progress: None,
        on_total: None,
        on_encrypted: None,
    };
    let outcome = extract(
        &req,
        &mut feed,
        &mut || Some((dest.clone(), None)),
        &mut |_, _| {},
        &mut || false,
        &|_| {},
        &|| {},
    );
    assert!(
        matches!(outcome, Outcome::Done { files: 1, .. }),
        "{outcome:?}"
    );
    assert_eq!(std::fs::read(dest.join("movie.mkv")).unwrap(), movie);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A repair that releases the last held piece while a pass looks at the pieces makes the set
/// final after the pass saw the piece held: the join looks again instead of failing
/// (repairbudgetsplit soak 2026-11-29: "movie.mkv could not be joined from its pieces").
#[test]
fn a_piece_released_during_a_pass_is_joined_not_failed() {
    let dir = scratch("split-release");
    let movie = payload(1_000_000, 5);
    let pieces: Vec<(String, Vec<u8>)> = movie
        .chunks(250_000)
        .enumerate()
        .map(|(i, c)| (format!("movie.mkv.{:03}", i + 1), c.to_vec()))
        .collect();
    let dl = dir.join("dl");
    for (n, d) in &pieces {
        std::fs::write(dl.join(n), d).unwrap();
    }
    let set = live_set(
        b"movie.mkv.001",
        &pieces
            .iter()
            .map(|(n, _)| n.as_bytes().to_vec())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let damaged = dl.join("movie.mkv.002");
    let mut lost = pieces[1].1.clone();
    lost[50_000..60_000].fill(0);
    std::fs::write(&damaged, &lost).unwrap();
    struct ReleasedMidPass {
        inner: DiskFeed,
        asked: usize,
        repaired: Vec<u8>,
        path: PathBuf,
    }
    impl VolumeFeed for ReleasedMidPass {
        fn volume(&mut self, path: &Path) -> VolumeView {
            let view = self.inner.volume(path);
            if path == self.path {
                self.asked += 1;
                // The second pass (the first that places nothing) sees the piece held; the
                // repair finishes right after.
                if self.asked == 2 {
                    std::fs::write(&self.path, &self.repaired).unwrap();
                    self.inner.damaged.clear();
                }
            }
            view
        }
        fn download_finished(&self) -> bool {
            true
        }
        fn set_became_final(&self) -> bool {
            self.inner.set_became_final()
        }
    }
    let mut feed = ReleasedMidPass {
        inner: DiskFeed {
            finished: Arc::new(AtomicBool::new(true)),
            damaged: vec![(damaged.clone(), vec![(50_000, 10_000)])],
        },
        asked: 0,
        repaired: pieces[1].1.clone(),
        path: damaged,
    };
    let dest = dir.join("out");
    let req = Request {
        dir: &dl,
        set: &set,
        password: "",
        on_progress: None,
        on_total: None,
        on_encrypted: None,
    };
    let mut lines = Vec::new();
    let outcome = extract(
        &req,
        &mut feed,
        &mut || Some((dest.clone(), None)),
        &mut |_, m| lines.push(m.to_string()),
        &mut || false,
        &|_| {},
        &|| {},
    );
    assert!(feed.asked >= 3, "the released piece was looked at again: {}", feed.asked);
    assert!(
        matches!(outcome, Outcome::Done { files: 1, .. }),
        "{outcome:?} {lines:?}"
    );
    assert_eq!(std::fs::read(dest.join("movie.mkv")).unwrap(), movie);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_split_numbered_from_zero_is_left_to_post_processing() {
    let all = names(&["m.mkv.000", "m.mkv.001", "m.mkv.002"]);
    assert!(live_set(b"m.mkv.001", &all).is_none());
    let firsts: Vec<&[u8]> = vec![b"m.mkv.001"];
    assert!(
        !in_extracted_set(b"m.mkv.000", &firsts),
        "piece 0 is never another set's"
    );
    assert!(is_infozip_last(b"dir/m.zip", &names(&["m.z01", "m.z02"])));
    assert!(!is_infozip_last(b"m.zip", &names(&["other.z01"])));
    assert!(is_split_first(b"m.mkv.001") && !is_split_first(b"m.7z.001"));
}

#[test]
fn split_pieces_that_are_rar_volumes_are_not_joined() {
    let dir = scratch("split-rar");
    let mut first = b"Rar!\x1a\x07\x00".to_vec();
    first.extend(payload(1000, 1));
    std::fs::write(dir.join("dl/x.avi.001"), &first).unwrap();
    std::fs::write(dir.join("dl/x.avi.002"), payload(500, 2)).unwrap();
    let set = live_set(b"x.avi.001", &names(&["x.avi.001", "x.avi.002"])).unwrap();
    let mut feed = DiskFeed {
        finished: Arc::new(AtomicBool::new(true)),
        damaged: Vec::new(),
    };
    let (outcome, _) = run(&dir, &set, &mut feed);
    assert!(matches!(outcome, Outcome::Declined(_)), "{outcome:?}");
    assert!(
        !dir.join("out").exists(),
        "nothing prepared, nothing written"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_run_that_died_leaves_a_temp_file_the_next_run_replaces() {
    let dir = scratch("stale-temp");
    let movie = payload(300_000, 5);
    let pieces: Vec<(String, Vec<u8>)> = movie
        .chunks(100_000)
        .enumerate()
        .map(|(i, c)| (format!("m.mkv.{:03}", i + 1), c.to_vec()))
        .collect();
    for (n, d) in &pieces {
        std::fs::write(dir.join("dl").join(n), d).unwrap();
    }
    // What a killed run left in the unpack folder.
    std::fs::create_dir_all(dir.join("out/.rustyget-live")).unwrap();
    std::fs::write(dir.join("out/.rustyget-live/0.part"), b"stale").unwrap();
    let set = live_set(
        b"m.mkv.001",
        &pieces
            .iter()
            .map(|(n, _)| n.as_bytes().to_vec())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let mut feed = DiskFeed {
        finished: Arc::new(AtomicBool::new(true)),
        damaged: Vec::new(),
    };
    let (outcome, _) = run(&dir, &set, &mut feed);
    assert!(
        matches!(outcome, Outcome::Done { files: 1, .. }),
        "{outcome:?}"
    );
    let left: Vec<_> = std::fs::read_dir(dir.join("out"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, vec![std::ffi::OsString::from("m.mkv")]);
    assert_eq!(std::fs::read(dir.join("out/m.mkv")).unwrap(), movie);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_output_gives_back_what_was_written_to_it() {
    let dir = scratch("held");
    let path = dir.join("out.bin");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    let mut out = OutFile {
        file,
        written: Ranges::default(),
    };
    out.write_at(100, b"hello").unwrap();
    out.write_at(105, b" world").unwrap();
    let mut buf = [0u8; 32];
    assert_eq!(out.read_held(100, &mut buf).unwrap(), 11);
    assert_eq!(&buf[..11], b"hello world");
    assert_eq!(out.read_held(103, &mut buf[..4]).unwrap(), 4);
    assert_eq!(&buf[..4], b"lo w");
    assert_eq!(out.read_held(0, &mut buf).unwrap(), 0, "nothing written there");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_member_named_like_the_temp_folder_is_left_to_post_processing() {
    assert!(in_temp_dir(Path::new(".rustyget-live/0.part")));
    assert!(in_temp_dir(Path::new(".RustyGet-Live")));
    assert!(!in_temp_dir(Path::new("movie/.rustyget-live")));
    assert!(!in_temp_dir(Path::new("movie.mkv")));
}

/// A download feed whose volumes not on disk yet may be being written (see `crate::livewrite`).
struct WrittenDiskFeed {
    disk: DiskFeed,
    nzb_id: i32,
    handed: Vec<Arc<crate::livewrite::LiveVolume>>,
}

impl VolumeFeed for WrittenDiskFeed {
    fn volume(&mut self, path: &Path) -> VolumeView {
        self.disk.volume(path)
    }
    fn download_finished(&self) -> bool {
        self.disk.download_finished()
    }
    fn set_became_final(&self) -> bool {
        self.disk.set_became_final()
    }
    fn growing(&mut self, path: &Path) -> Option<Arc<crate::livewrite::LiveVolume>> {
        if path.is_file() {
            return None;
        }
        let live = crate::livewrite::lookup(self.nzb_id, crate::fsops::path_to_bytes(path))?;
        self.handed.push(live.clone());
        Some(live)
    }
}

#[test]
fn volumes_being_written_are_fed_article_by_article() {
    use std::os::unix::fs::FileExt;
    let dir = scratch("written");
    let dl = dir.join("dl");
    // The last piece holds the whole 64 KiB the central directory is searched in.
    let movie = payload(1_300_000, 21);
    let zip = stored_zip(&[("movie.mkv", &movie)]);
    let pieces: Vec<(String, Vec<u8>)> = zip
        .chunks(200_000)
        .enumerate()
        .map(|(i, c)| (format!("Movie.zip.{:03}", i + 1), c.to_vec()))
        .collect();
    let names: Vec<Vec<u8>> = pieces.iter().map(|(n, _)| n.as_bytes().to_vec()).collect();
    let set = live_set(b"Movie.zip.001", &names).unwrap();
    let n = pieces.len();
    // The first and the last volume (the directory) are on disk: the set maps at once.
    std::fs::write(dl.join(&pieces[0].0), &pieces[0].1).unwrap();
    std::fs::write(dl.join(&pieces[n - 1].0), &pieces[n - 1].1).unwrap();
    let nzb_id = -7_330_001;
    let finished = Arc::new(AtomicBool::new(false));
    let fin = finished.clone();
    let wdl = dl.clone();
    let middle: Vec<(String, Vec<u8>)> = pieces[1..n - 1].to_vec();
    let writer = std::thread::spawn(move || {
        for (k, (name, data)) in middle.iter().enumerate() {
            let out = wdl.join(format!("{k}.out.tmp"));
            let f = std::fs::File::create(&out).unwrap();
            f.set_len(data.len() as u64).unwrap();
            let target = wdl.join(name);
            crate::livewrite::register(
                nzb_id,
                k as i32,
                crate::fsops::path_to_bytes(&target),
                crate::fsops::path_to_bytes(&out),
                data.len() as u64,
                true,
            );
            // Articles in reverse.
            let starts: Vec<usize> = (0..data.len()).step_by(10_000).rev().collect();
            for s in starts {
                let e = (s + 10_000).min(data.len());
                f.write_all_at(&data[s..e], s as u64).unwrap();
                crate::livewrite::written(nzb_id, k as i32, s as u64, (e - s) as u64);
                std::thread::sleep(Duration::from_millis(1));
            }
            drop(f);
            std::fs::rename(&out, &target).unwrap();
        }
        crate::livewrite::forget(nzb_id);
        fin.store(true, Ordering::Release);
    });
    let mut feed = WrittenDiskFeed {
        disk: DiskFeed {
            finished,
            damaged: Vec::new(),
        },
        nzb_id,
        handed: Vec::new(),
    };
    let dest = dir.join("out");
    let mut lines = Vec::new();
    let req = Request {
        dir: &dl,
        set: &set,
        password: "",
        on_progress: None,
        on_total: None,
        on_encrypted: None,
    };
    let outcome = extract(
        &req,
        &mut feed,
        &mut || Some((dest.clone(), None)),
        &mut |_, m| lines.push(m.to_string()),
        &mut || false,
        &|_| {},
        &|| {},
    );
    writer.join().unwrap();
    assert_eq!(
        outcome,
        Outcome::Done {
            files: 1,
            dirs: 0,
            bytes: movie.len() as u64
        },
        "{lines:?}"
    );
    assert_eq!(std::fs::read(dir.join("out/movie.mkv")).unwrap(), movie);
    assert!(
        feed.handed.iter().map(|v| v.read_live()).sum::<u64>() > 0,
        "nothing was read as written"
    );
    assert!(feed.handed.iter().all(|v| !v.is_waited()), "a reader still waits after the end");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A download feed whose volumes are all being written, as the real one hands them out: a
/// volume is read as it is written once its first article is (`growing`), and the byte offsets
/// the extraction waits for are recorded (`urge`).
struct UrgedFeed {
    disk: DiskFeed,
    nzb_id: i32,
    urged: Arc<std::sync::Mutex<Vec<(PathBuf, u64)>>>,
    handed: Vec<Arc<crate::livewrite::LiveVolume>>,
}

impl VolumeFeed for UrgedFeed {
    fn volume(&mut self, path: &Path) -> VolumeView {
        self.disk.volume(path)
    }
    fn download_finished(&self) -> bool {
        self.disk.download_finished()
    }
    fn set_became_final(&self) -> bool {
        self.disk.set_became_final()
    }
    fn growing(&mut self, path: &Path) -> Option<Arc<crate::livewrite::LiveVolume>> {
        if path.is_file() {
            return None;
        }
        let live = crate::livewrite::lookup(self.nzb_id, crate::fsops::path_to_bytes(path))?;
        if live.written_end(0).is_none() {
            live.want(0);
            return None;
        }
        self.handed.push(live.clone());
        Some(live)
    }
    fn urge(&mut self, path: &Path, offset: u64) {
        self.urged.lock().unwrap().push((path.to_path_buf(), offset));
    }
}

#[test]
fn a_set_is_mapped_from_its_first_and_last_volume_while_they_are_written() {
    use std::os::unix::fs::FileExt;
    let dir = scratch("urged");
    let dl = dir.join("dl");
    let movie = payload(1_300_000, 23);
    let zip = stored_zip(&[("movie.mkv", &movie)]);
    let pieces: Vec<(String, Vec<u8>)> = zip
        .chunks(200_000)
        .enumerate()
        .map(|(i, c)| (format!("Movie.zip.{:03}", i + 1), c.to_vec()))
        .collect();
    let names: Vec<Vec<u8>> = pieces.iter().map(|(n, _)| n.as_bytes().to_vec()).collect();
    let set = live_set(b"Movie.zip.001", &names).unwrap();
    let n = pieces.len();
    let nzb_id = -7_330_002;
    // Every volume's output exists at its length; nothing is on disk.
    let outs: Vec<(PathBuf, PathBuf, std::fs::File)> = pieces
        .iter()
        .enumerate()
        .map(|(k, (name, data))| {
            let out = dl.join(format!("{k}.out.tmp"));
            let f = std::fs::File::create(&out).unwrap();
            f.set_len(data.len() as u64).unwrap();
            let target = dl.join(name);
            crate::livewrite::register(
                nzb_id,
                k as i32,
                crate::fsops::path_to_bytes(&target),
                crate::fsops::path_to_bytes(&out),
                data.len() as u64,
                true,
            );
            (out, target, f)
        })
        .collect();
    const ART: usize = 10_000;
    let write_article = |k: usize, at: usize| {
        let data = &pieces[k].1;
        let s = at / ART * ART;
        let e = (s + ART).min(data.len());
        outs[k].2.write_all_at(&data[s..e], s as u64).unwrap();
        crate::livewrite::written(nzb_id, k as i32, s as u64, (e - s) as u64);
    };
    // Only the first volume's first article is there when the extraction starts.
    write_article(0, 0);
    let urged = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mapped = Arc::new(AtomicBool::new(false));
    let finished = Arc::new(AtomicBool::new(false));
    let (fin, wurged, wmapped) = (finished.clone(), urged.clone(), mapped.clone());
    let last = dl.join(&pieces[n - 1].0);
    let (rpieces, routs, rdl, rwrite) = (&pieces, &outs, &dl, &write_article);
    let writer = std::thread::scope(|scope| {
        let handle = scope.spawn(move || {
            let (pieces, outs, dl, write_article) = (rpieces, routs, rdl, rwrite);
            // Serve what the extraction asks for until it has mapped the set.
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            let mut served_last = Vec::new();
            while !wmapped.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                let asked: Vec<(PathBuf, u64)> = std::mem::take(&mut *wurged.lock().unwrap());
                for (path, offset) in asked {
                    if let Some(k) = pieces.iter().position(|(name, _)| dl.join(name) == path) {
                        write_article(k, offset as usize);
                        if path == last {
                            served_last.push(offset);
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            let mapped_early = wmapped.load(Ordering::Acquire);
            // Then everything, in order.
            for k in 0..n {
                for at in (0..pieces[k].1.len()).step_by(ART) {
                    write_article(k, at);
                }
            }
            for (out, target, _) in outs.iter() {
                std::fs::rename(out, target).unwrap();
            }
            crate::livewrite::forget(nzb_id);
            fin.store(true, Ordering::Release);
            (mapped_early, served_last)
        });
        let mut feed = UrgedFeed {
            disk: DiskFeed {
                finished,
                damaged: Vec::new(),
            },
            nzb_id,
            urged: urged.clone(),
            handed: Vec::new(),
        };
        let dest = dir.join("out");
        let mut lines = Vec::new();
        let req = Request {
            dir: &dl,
            set: &set,
            password: "",
        on_progress: None,
        on_total: None,
        on_encrypted: None,
        };
        let outcome = extract(
            &req,
            &mut feed,
            &mut || Some((dest.clone(), None)),
            &mut |_, m| {
                if m.starts_with("Unrar: Extracting from") {
                    mapped.store(true, Ordering::Release);
                }
                lines.push(m.to_string())
            },
            &mut || false,
            &|_| {},
            &|| {},
        );
        let (mapped_early, served_last) = handle.join().unwrap();
        assert_eq!(
            outcome,
            Outcome::Done {
                files: 1,
                dirs: 0,
                bytes: movie.len() as u64
            },
            "{lines:?}"
        );
        assert!(mapped_early, "mapped only once the volumes were complete: {lines:?}");
        assert!(
            served_last.iter().any(|&o| o as usize >= pieces[n - 1].1.len() - ART),
            "the directory at the end of the last volume was not asked for: {served_last:?}"
        );
        assert!(feed.handed.iter().map(|v| v.read_live()).sum::<u64>() > 0);
        feed.handed.len()
    });
    assert!(writer >= 2, "the first and the last volume are read as written");
    assert_eq!(std::fs::read(dir.join("out/movie.mkv")).unwrap(), movie);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Option `FeedThreads`: 0 picks 4 LZMA2 workers on 8 or more cores and zipfast's `Auto`
/// below; 1 decodes on the extraction's thread alone; more is that many workers, at most 64.
#[test]
fn feed_threads_follows_the_option_and_the_core_count() {
    assert_eq!(feed_threads(0, 8), FeedThreads::Count(4));
    assert_eq!(feed_threads(0, 32), FeedThreads::Count(4));
    assert_eq!(feed_threads(0, 7), FeedThreads::Auto);
    assert_eq!(feed_threads(0, 1), FeedThreads::Auto);
    assert_eq!(feed_threads(-3, 16), FeedThreads::Count(4));
    assert_eq!(feed_threads(1, 32), FeedThreads::One);
    assert_eq!(feed_threads(2, 4), FeedThreads::Count(2));
    assert_eq!(feed_threads(8, 4), FeedThreads::Count(8));
    assert_eq!(feed_threads(500, 4), FeedThreads::Count(64));
}

/// A feed whose volume finishes while the extraction asks for it: the next `volume` call
/// first does what the article writer does at a file's completion (writes the volume's last
/// bytes into its output, reports them written, renames the output into place).
struct FinishingFeed {
    nzb_id: i32,
    out: PathBuf,
    target: PathBuf,
    tail: Arc<std::sync::Mutex<Option<(u64, Vec<u8>)>>>,
}

impl VolumeFeed for FinishingFeed {
    fn volume(&mut self, path: &Path) -> VolumeView {
        use std::os::unix::fs::FileExt;
        if path != self.target {
            return VolumeView::NotYet;
        }
        if let Some((at, bytes)) = self.tail.lock().unwrap().take() {
            let f = std::fs::OpenOptions::new().write(true).open(&self.out).unwrap();
            f.write_all_at(&bytes, at).unwrap();
            drop(f);
            crate::livewrite::written(self.nzb_id, 0, at, bytes.len() as u64);
            std::fs::rename(&self.out, &self.target).unwrap();
        }
        if path.is_file() {
            VolumeView::Ready { holes: Vec::new() }
        } else {
            VolumeView::NotYet
        }
    }
    fn growing(&mut self, path: &Path) -> Option<Arc<crate::livewrite::LiveVolume>> {
        if path.is_file() {
            return None;
        }
        crate::livewrite::lookup(self.nzb_id, crate::fsops::path_to_bytes(path))
    }
}

/// livefed7z soak (arm64, 87b2fba1): `read_back_mb=0.2`, one volume's last article read
/// from the finished volume. The extraction asked for bytes not written yet, and before it
/// looked whether the volume had finished the writer reported them and renamed the volume:
/// they were written as the reader waited, so they are read as written, not read back.
#[test]
fn bytes_written_as_the_volume_finishes_are_read_as_written() {
    use std::os::unix::fs::FileExt;
    let dir = scratch("finishing");
    let dl = dir.join("dl");
    let names = names(&["Movie.7z.001", "Movie.7z.002"]);
    let set = live_set(b"Movie.7z.001", &names).unwrap();
    let data = payload(300_000, 31);
    let half = 200_000usize;
    let nzb_id = -7_330_003;
    let target = dl.join("Movie.7z.002");
    let out = dl.join("1.out.tmp");
    let f = std::fs::File::create(&out).unwrap();
    f.set_len(data.len() as u64).unwrap();
    f.write_all_at(&data[..half], 0).unwrap();
    drop(f);
    crate::livewrite::register(
        nzb_id,
        0,
        crate::fsops::path_to_bytes(&target),
        crate::fsops::path_to_bytes(&out),
        data.len() as u64,
        true,
    );
    crate::livewrite::written(nzb_id, 0, 0, half as u64);
    let tail = Arc::new(std::sync::Mutex::new(None));
    let mut feed = FinishingFeed {
        nzb_id,
        out,
        target,
        tail: tail.clone(),
    };
    let mut vols = Volumes::new(&dl, &set, &mut feed);
    vols.expect[1] = Some(data.len() as u64);
    let mut buf = vec![0u8; 100_000];
    // Read as written while the volume downloads.
    assert!(matches!(vols.read_packed(1, 0, &mut buf), PackedRead::Data(n) if n > 0));
    let live = vols.live[1].as_ref().map(|(l, _)| l.clone()).unwrap();
    let before = live.read_live();
    // The writer completes the volume between the read of the unwritten offset and the look
    // at whether the volume finished.
    *tail.lock().unwrap() = Some((half as u64, data[half..].to_vec()));
    let n = match vols.read_packed(1, half as u64, &mut buf) {
        PackedRead::Data(n) => n,
        other => panic!("{other:?}"),
    };
    assert_eq!(&buf[..n], &data[half..half + n]);
    assert_eq!(live.read_live() - before, n as u64, "the volume's last bytes were read back");
    drop(vols);
    crate::livewrite::forget(nzb_id);
    let _ = std::fs::remove_dir_all(&dir);
}

fn put_7z_number(out: &mut Vec<u8>, value: u64) {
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

/// Minimal uncompressed (`Copy`) 7z archive holding `name` -> `data`.
fn stored_7z(name: &str, data: &[u8]) -> Vec<u8> {
    let mut header = vec![0x01, 0x04, 0x06];
    put_7z_number(&mut header, 0);
    put_7z_number(&mut header, 1);
    header.push(0x09);
    put_7z_number(&mut header, data.len() as u64);
    header.push(0x00);
    header.push(0x07);
    header.push(0x0b);
    put_7z_number(&mut header, 1);
    header.push(0x00);
    put_7z_number(&mut header, 1);
    header.push(0x01);
    header.push(0x00); // Copy
    header.push(0x0c);
    put_7z_number(&mut header, data.len() as u64);
    header.push(0x00);
    header.push(0x00);
    header.push(0x05);
    put_7z_number(&mut header, 1);
    let mut utf16 = vec![0x00];
    for &ch in name.as_bytes() {
        utf16.push(ch);
        utf16.push(0x00);
    }
    utf16.push(0x00);
    utf16.push(0x00);
    header.push(0x11);
    put_7z_number(&mut header, utf16.len() as u64);
    header.extend_from_slice(&utf16);
    header.push(0x00);
    header.push(0x00);

    let mut out = vec![b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c, 0, 4];
    let mut start = Vec::with_capacity(20);
    start.extend_from_slice(&(data.len() as u64).to_le_bytes());
    start.extend_from_slice(&(header.len() as u64).to_le_bytes());
    start.extend_from_slice(&crc32fast::hash(&header).to_le_bytes());
    out.extend_from_slice(&crc32fast::hash(&start).to_le_bytes());
    out.extend_from_slice(&start);
    out.extend_from_slice(data);
    out.extend_from_slice(&header);
    out
}

fn split_sizes(data: &[u8], sizes: &[usize]) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(sizes.len() + 1);
    let mut at = 0;
    for &sz in sizes {
        out.push(data[at..at + sz].to_vec());
        at += sz;
    }
    out.push(data[at..].to_vec());
    out
}

#[test]
fn variable_size_7z_maps_before_middle_volumes_arrive() {
    use std::os::unix::fs::FileExt;
    let dir = scratch("var_size_7z");
    let dl = dir.join("dl");
    let data = payload(56_000, 37);
    let archive = stored_7z("movie.mkv", &data);
    // Mimics `7z -v150m -v500m`: small .001, larger .002..004, tail .005.
    let pieces = split_sizes(&archive, &[4096, 16384, 16384, 16384]);
    let vol_names: Vec<String> = (0..pieces.len())
        .map(|i| format!("VarSize.7z.{:03}", i + 1))
        .collect();
    let raw_names: Vec<Vec<u8>> = vol_names.iter().map(|n| n.as_bytes().to_vec()).collect();
    let set = live_set(b"VarSize.7z.001", &raw_names).unwrap();

    // Only v1 (first) and v5 (last) are on disk initially.
    std::fs::write(dl.join(&vol_names[0]), &pieces[0]).unwrap();
    std::fs::write(dl.join(&vol_names[4]), &pieces[4]).unwrap();

    let urged = Arc::new(std::sync::Mutex::new(Vec::new()));
    let finished = Arc::new(AtomicBool::new(false));
    let mut feed = UrgedFeed {
        nzb_id: -7_330_004,
        disk: DiskFeed {
            finished: finished.clone(),
            damaged: Vec::new(),
        },
        urged: urged.clone(),
        handed: Vec::new(),
    };
    {
        let mut vols = Volumes::new(&dl, &set, &mut feed);
        // Guessed sum = 4*4096 + tail < next_header_offset: waits and urges v2 at offset 0.
        assert!(matches!(try_map(&mut vols, &set, "", None), Err(NoMap::Later)));
    }
    assert!(
        urged
            .lock()
            .unwrap()
            .iter()
            .any(|(p, off)| p == &dl.join(&vol_names[1]) && *off == 0),
        "expected try_map to urge {} at offset 0, got {:?}",
        vol_names[1],
        *urged.lock().unwrap()
    );

    // Now v2 starts downloading (growing LiveVolume with only its first article written)
    // while v3 and v4 have not arrived yet.
    let nzb_id = -7_330_004;
    let out2 = dl.join("v2.out.tmp");
    let f2 = std::fs::File::create(&out2).unwrap();
    f2.set_len(pieces[1].len() as u64).unwrap();
    f2.write_all_at(&pieces[1][..512], 0).unwrap();
    drop(f2);
    crate::livewrite::register(
        nzb_id,
        1,
        crate::fsops::path_to_bytes(&dl.join(&vol_names[1])),
        crate::fsops::path_to_bytes(&out2),
        pieces[1].len() as u64,
        true,
    );
    crate::livewrite::written(nzb_id, 1, 0, 512);

    {
        let mut vols = Volumes::new(&dl, &set, &mut feed);
        let (map, lens) = match try_map(&mut vols, &set, "", None) {
            Ok(mapped) => mapped,
            Err(NoMap::Later) => panic!("expected variable-size 7z to map once v2 started"),
            Err(NoMap::Declined(why)) => panic!("unexpected decline: {why}"),
        };
        assert!(map.complete);
        let expected_lens: Vec<Option<u64>> =
            pieces.iter().map(|p| Some(p.len() as u64)).collect();
        assert_eq!(lens, expected_lens);
    }

    crate::livewrite::forget(nzb_id);
    // Finish writing remaining volumes to disk and verify full end-to-end extraction.
    for i in 1..4 {
        std::fs::write(dl.join(&vol_names[i]), &pieces[i]).unwrap();
    }
    finished.store(true, Ordering::Release);
    let (outcome, _) = run(
        &dir,
        &set,
        &mut DiskFeed {
            finished: finished.clone(),
            damaged: Vec::new(),
        },
    );
    assert!(
        matches!(outcome, Outcome::Done { files: 1, bytes, .. } if bytes == data.len() as u64),
        "expected Done, got {outcome:?}"
    );
    assert_eq!(std::fs::read(dir.join("out/movie.mkv")).unwrap(), data);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn decreasing_variable_size_7z_waits_instead_of_declining() {
    let dir = scratch("dec_var_size_7z");
    let dl = dir.join("dl");
    let data = payload(34_000, 41);
    let archive = stored_7z("movie.mkv", &data);
    // With v1=16384 and v2=4096 missing, carry-forward guesses v2=16384 so v3 lands inside
    // v1+v2 (at offset ~1280 instead of waiting for v2), producing a header CRC error on v3.
    let pieces = split_sizes(&archive, &[16384, 4096, 4096]);
    let vol_names: Vec<String> = (0..pieces.len())
        .map(|i| format!("DecSize.7z.{:03}", i + 1))
        .collect();
    let raw_names: Vec<Vec<u8>> = vol_names.iter().map(|n| n.as_bytes().to_vec()).collect();
    let set = live_set(b"DecSize.7z.001", &raw_names).unwrap();

    // v1, v3, v4 exist; only v2 is NotYet.
    std::fs::write(dl.join(&vol_names[0]), &pieces[0]).unwrap();
    std::fs::write(dl.join(&vol_names[2]), &pieces[2]).unwrap();
    std::fs::write(dl.join(&vol_names[3]), &pieces[3]).unwrap();

    let urged = Arc::new(std::sync::Mutex::new(Vec::new()));
    let finished = Arc::new(AtomicBool::new(false));
    let mut feed = UrgedFeed {
        nzb_id: -7_330_005,
        disk: DiskFeed {
            finished: finished.clone(),
            damaged: Vec::new(),
        },
        urged: urged.clone(),
        handed: Vec::new(),
    };
    {
        let mut vols = Volumes::new(&dl, &set, &mut feed);
        match try_map(&mut vols, &set, "", None) {
            Err(NoMap::Later) => {}
            Err(NoMap::Declined(why)) => {
                panic!("decreasing split must wait rather than decline while v2 is unknown: {why}")
            }
            Ok(_) => panic!("unexpectedly mapped without v2"),
        }
    }
    assert!(
        urged
            .lock()
            .unwrap()
            .iter()
            .any(|(p, off)| p == &dl.join(&vol_names[1]) && *off == 0),
        "expected urge on missing v2"
    );

    // Once v2 arrives, mapping succeeds.
    std::fs::write(dl.join(&vol_names[1]), &pieces[1]).unwrap();
    let mut vols = Volumes::new(&dl, &set, &mut feed);
    let (map, lens) = match try_map(&mut vols, &set, "", None) {
        Ok(mapped) => mapped,
        Err(NoMap::Later) => panic!("expected DecSize set to map once v2 arrived"),
        Err(NoMap::Declined(why)) => panic!("unexpected decline once v2 arrived: {why}"),
    };
    assert!(map.complete);
    let expected_lens: Vec<Option<u64>> = pieces.iter().map(|p| Some(p.len() as u64)).collect();
    assert_eq!(lens, expected_lens);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn step_aborts_promptly_when_cancelled_mid_burst() {
    let dir = scratch("cancel_mid_burst");
    let dl = dir.join("dl");
    let data = payload(20 * 1024 * 1024, 53);
    let archive = stored_7z("movie.mkv", &data);
    let mid = archive.len() / 2;
    std::fs::write(dl.join("Burst.7z.001"), &archive[..mid]).unwrap();
    std::fs::write(dl.join("Burst.7z.002"), &archive[mid..]).unwrap();
    let raw_names = names(&["Burst.7z.001", "Burst.7z.002"]);
    let set = live_set(b"Burst.7z.001", &raw_names).unwrap();

    let cancelled = AtomicBool::new(false);
    let chunks = std::sync::atomic::AtomicUsize::new(0);
    let written = std::sync::atomic::AtomicU64::new(0);
    let on_progress = |n: u64| {
        chunks.fetch_add(1, Ordering::Relaxed);
        written.fetch_add(n, Ordering::Relaxed);
        cancelled.store(true, Ordering::Release);
    };
    let req = Request {
        dir: &dl,
        set: &set,
        password: "",
        on_progress: Some(&on_progress),
        on_total: None,
        on_encrypted: None,
    };
    let mut feed = DiskFeed {
        finished: Arc::new(AtomicBool::new(true)),
        damaged: Vec::new(),
    };
    let out_dir = dir.join("out");
    let outcome = extract(
        &req,
        &mut feed,
        &mut || Some((out_dir.clone(), None)),
        &mut |_, _| {},
        &mut || cancelled.load(Ordering::Acquire),
        &|_| {},
        &|| {},
    );
    assert_eq!(outcome, Outcome::Failed("Aborted".into()));
    assert_eq!(chunks.load(Ordering::Relaxed), 1);
    assert!(
        written.load(Ordering::Relaxed) < data.len() as u64,
        "expected abort after first chunk, wrote {}",
        written.load(Ordering::Relaxed)
    );
    assert!(!out_dir.join("movie.mkv").exists());
    assert!(!out_dir.join(LIVE_TEMP_DIR).exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn variable_size_zip_bytes_waits_instead_of_declining() {
    let dir = scratch("var_size_zip_bytes");
    let dl = dir.join("dl");
    let data = payload(100_000, 59);
    let archive = stored_zip(&[("movie.mkv", &data)]);
    // Keep the tail > 64 KiB so EOCD search stays inside v4 while v3 is NotYet.
    // Variable middle volume size causes ZipWalker::malformed (volume: 0) while v2 is guessed.
    let pieces = split_sizes(&archive, &[4096, 12288, 12288]);
    let vol_names: Vec<String> = (0..pieces.len())
        .map(|i| format!("VarZip.zip.{:03}", i + 1))
        .collect();
    let raw_names: Vec<Vec<u8>> = vol_names.iter().map(|n| n.as_bytes().to_vec()).collect();
    let set = live_set(b"VarZip.zip.001", &raw_names).unwrap();

    std::fs::write(dl.join(&vol_names[0]), &pieces[0]).unwrap();
    std::fs::write(dl.join(&vol_names[3]), &pieces[3]).unwrap();

    let urged = Arc::new(std::sync::Mutex::new(Vec::new()));
    let finished = Arc::new(AtomicBool::new(false));
    let mut feed = UrgedFeed {
        nzb_id: -7_330_006,
        disk: DiskFeed {
            finished: finished.clone(),
            damaged: Vec::new(),
        },
        urged: urged.clone(),
        handed: Vec::new(),
    };
    {
        let mut vols = Volumes::new(&dl, &set, &mut feed);
        match try_map(&mut vols, &set, "", None) {
            Err(NoMap::Later) => {}
            Err(NoMap::Declined(why)) => {
                panic!("ZipBytes must wait rather than decline while v2 is unknown: {why}")
            }
            Ok(_) => panic!("unexpectedly mapped without v2"),
        }
    }
    assert!(
        urged
            .lock()
            .unwrap()
            .iter()
            .any(|(p, off)| p == &dl.join(&vol_names[1]) && *off == 0),
        "expected urge on missing v2"
    );

    std::fs::write(dl.join(&vol_names[1]), &pieces[1]).unwrap();
    let mut vols = Volumes::new(&dl, &set, &mut feed);
    let (map, lens) = match try_map(&mut vols, &set, "", None) {
        Ok(mapped) => mapped,
        Err(NoMap::Later) => panic!("expected VarZip to map once v2 arrived"),
        Err(NoMap::Declined(why)) => panic!("unexpected decline once v2 arrived: {why}"),
    };
    assert!(map.complete);
    let expected_lens: Vec<Option<u64>> = pieces.iter().map(|p| Some(p.len() as u64)).collect();
    assert_eq!(lens, expected_lens);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn byte_split_zip_reports_exact_total_and_written_progress() {
    use std::sync::atomic::AtomicU64;

    let dir = scratch("zipbytes_progress");
    let movie = payload(600_000, 17);
    let nfo = payload(4_096, 23);
    let expected_total = (movie.len() + nfo.len()) as u64;
    let zip = stored_zip(&[("movie.mkv", &movie), ("info.nfo", &nfo)]);
    let pieces: Vec<(String, Vec<u8>)> = zip
        .chunks(180_000)
        .enumerate()
        .map(|(i, c)| (format!("Progress.zip.{:03}", i + 1), c.to_vec()))
        .collect();
    let dl = dir.join("dl");
    for (name, data) in &pieces {
        std::fs::write(dl.join(name), data).unwrap();
    }
    let set = live_set(
        b"Progress.zip.001",
        &pieces
            .iter()
            .map(|(n, _)| n.as_bytes().to_vec())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let reported_total = AtomicU64::new(0);
    let written = AtomicU64::new(0);
    let on_total = |tot: u64| {
        reported_total.store(tot, Ordering::Relaxed);
    };
    let on_progress = |delta: u64| {
        written.fetch_add(delta, Ordering::Relaxed);
    };
    let req = Request {
        dir: &dl,
        set: &set,
        password: "",
        on_progress: Some(&on_progress),
        on_total: Some(&on_total),
        on_encrypted: None,
    };
    let mut feed = DiskFeed {
        finished: Arc::new(AtomicBool::new(true)),
        damaged: Vec::new(),
    };
    let dest = dir.join("out");
    let outcome = extract(
        &req,
        &mut feed,
        &mut || Some((dest.clone(), None)),
        &mut |_, _| {},
        &mut || false,
        &|_| {},
        &|| {},
    );
    assert_eq!(
        outcome,
        Outcome::Done {
            files: 2,
            dirs: 0,
            bytes: expected_total,
        }
    );
    assert_eq!(reported_total.load(Ordering::Relaxed), expected_total);
    assert_eq!(written.load(Ordering::Relaxed), expected_total);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn join_live_streams_split_pieces_via_livewrite_before_completion() {
    use std::io::Write;
    use std::sync::atomic::AtomicU64;

    struct GrowingSplitFeed {
        nzb_id: i32,
        finished: Arc<AtomicBool>,
    }
    impl VolumeFeed for GrowingSplitFeed {
        fn writes(&self) -> u64 {
            crate::livewrite::nzb_write_count(self.nzb_id)
        }
        fn volume(&mut self, path: &Path) -> VolumeView {
            if path.is_file() {
                VolumeView::Ready { holes: Vec::new() }
            } else {
                VolumeView::NotYet
            }
        }
        fn growing(&mut self, path: &Path) -> Option<Arc<crate::livewrite::LiveVolume>> {
            let full = path.to_string_lossy().into_owned();
            let live = crate::livewrite::lookup(self.nzb_id, full.as_bytes())?;
            live.written_end(0).map(|_| live)
        }
        fn download_finished(&self) -> bool {
            self.finished.load(Ordering::Acquire)
        }
        fn set_became_final(&self) -> bool {
            self.finished.load(Ordering::Acquire)
        }
    }

    let id = -7_310_960;
    crate::livewrite::forget(id);
    crate::livewrite::forget_nzb_writes(id);
    let dir = std::env::temp_dir().join(format!("rg_join_live_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let dest = dir.join("out");

    let p1_final = dir.join("payload.bin.001");
    let p2_final = dir.join("payload.bin.002");
    let p1_tmp = dir.join("p1.out.tmp");
    let p2_tmp = dir.join("p2.out.tmp");
    let piece1: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
    let piece2: Vec<u8> = (0..64 * 1024).map(|i| ((i * 3) % 251) as u8).collect();
    {
        let mut f = File::create(&p1_tmp).unwrap();
        f.set_len(piece1.len() as u64).unwrap();
        f.write_all(&piece1).unwrap();
        let mut f2 = File::create(&p2_tmp).unwrap();
        f2.set_len(piece2.len() as u64).unwrap();
        f2.write_all(&piece2).unwrap();
    }
    crate::livewrite::register(
        id,
        1,
        p1_final.to_string_lossy().as_bytes(),
        p1_tmp.to_string_lossy().as_bytes(),
        piece1.len() as u64,
        true,
    );
    crate::livewrite::register(
        id,
        2,
        p2_final.to_string_lossy().as_bytes(),
        p2_tmp.to_string_lossy().as_bytes(),
        piece2.len() as u64,
        true,
    );
    // Write piece 1's first half right away (triggers progressive live copy before rename).
    crate::livewrite::written(id, 1, 0, 64 * 1024);

    let finished = Arc::new(AtomicBool::new(false));
    let finished_bg = finished.clone();
    let dir_bg = dir.clone();
    let p2_len = piece2.len() as u64;
    let producer = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(25));
        crate::livewrite::written(id, 1, 64 * 1024, 64 * 1024);
        std::fs::rename(dir_bg.join("p1.out.tmp"), dir_bg.join("payload.bin.001")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(25));
        crate::livewrite::written(id, 2, 0, p2_len);
        std::fs::rename(dir_bg.join("p2.out.tmp"), dir_bg.join("payload.bin.002")).unwrap();
        finished_bg.store(true, Ordering::Release);
        crate::livewrite::forget(id);
    });

    let progress = Arc::new(AtomicU64::new(0));
    let progress_cb = progress.clone();
    let req = Request {
        dir: &dir,
        set: &LiveSet {
            kind: SetKind::Split,
            volumes: vec![b"payload.bin.001".to_vec(), b"payload.bin.002".to_vec()],
        },
        password: "",
        on_progress: Some(&move |n| {
            progress_cb.fetch_add(n, Ordering::Relaxed);
        }),
        on_total: None,
        on_encrypted: None,
    };
    let mut feed = GrowingSplitFeed {
        nzb_id: id,
        finished,
    };
    let outcome = extract(
        &req,
        &mut feed,
        &mut || Some((dest.clone(), None)),
        &mut |_, _| {},
        &mut || false,
        &|_| {},
        &|| {},
    );
    producer.join().unwrap();
    let expected_size = (piece1.len() + piece2.len()) as u64;
    assert_eq!(
        outcome,
        Outcome::Done {
            files: 1,
            dirs: 0,
            bytes: expected_size,
        }
    );
    assert_eq!(progress.load(Ordering::Relaxed), expected_size);
    let mut expected_bytes = piece1;
    expected_bytes.extend_from_slice(&piece2);
    assert_eq!(std::fs::read(dest.join("payload.bin")).unwrap(), expected_bytes);
    crate::livewrite::forget_nzb_writes(id);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multi_member_background_closer_publishes_all_files_cleanly() {
    let dir = std::env::temp_dir().join(format!("rg_closer_multi_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let payload: Vec<u8> = (0..128 * 1024).map(|i| (i % 199) as u8).collect();
    let names_list: Vec<String> = (0..6).map(|i| format!("part_{i}.bin")).collect();
    let entries: Vec<(&str, &[u8])> = names_list
        .iter()
        .map(|n| (n.as_str(), payload.as_slice()))
        .collect();
    let archive_bytes = stored_zip(&entries);
    let vol_path = dir.join("multi.zip.001");
    std::fs::write(&vol_path, &archive_bytes).unwrap();

    let dest = dir.join("out");
    let req = Request {
        dir: &dir,
        set: &LiveSet {
            kind: SetKind::ZipBytes,
            volumes: vec![b"multi.zip.001".to_vec()],
        },
        password: "",
        on_progress: None,
        on_total: None,
        on_encrypted: None,
    };
    let mut feed = DiskFeed {
        finished: Arc::new(AtomicBool::new(true)),
        damaged: Vec::new(),
    };
    let outcome = extract(
        &req,
        &mut feed,
        &mut || Some((dest.clone(), None)),
        &mut |_, _| {},
        &mut || false,
        &|_| {},
        &|| {},
    );
    assert_eq!(
        outcome,
        Outcome::Done {
            files: 6,
            dirs: 0,
            bytes: (payload.len() * 6) as u64,
        }
    );
    for name in &names_list {
        assert_eq!(std::fs::read(dest.join(name)).unwrap(), payload);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
