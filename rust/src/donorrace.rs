//! Asks every copy a stream repair may borrow from (twin or alt) at once, before
//! any of them lends.
//!
//! The repair borrows from its donors one at a time, in donor order. Asking a
//! donor first costs time: whether it still exists (a sample of its articles,
//! STAT on every server) and, for a copy with the download's own files,
//! whether it still has the articles over the holes. Behind slow servers that
//! question took about 22 s per donor (soak r0071p: five servers, four of them
//! real providers with one connection each, busy with the download and fleet
//! probes; their `430` answers alone take 0.4 to 2.4 s each), and asking donor
//! after donor used the stream timeout up before a later donor, which had the
//! data, was asked.
//!
//! Here every donor is asked at the same time, each on a thread of its own
//! (its STATs over the holes beside its dead-copy check), and the serving
//! order puts the donors that answered with the data first, within the bands
//! of the donor order a donor may never be promoted out of (see
//! `streamrepair_coord::race_band`): a slow donor no longer holds up the ones
//! behind it. Only presence is asked (STAT), so a losing donor downloads
//! nothing; the STATs still open when the race settles are cancelled, and a
//! dead check still running is waited for when that donor's turn comes.
//! Nothing here records an article as missing: nntp-rs folds a `451` into its
//! presence answer, and only a `430` from every server is proof.

use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// What one donor's articles over the holes answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hole {
    /// No article of it lies over a hole (it lends by another packing, or has no
    /// file the holes are in): nothing to ask.
    NoKeys,
    /// A server has one of them.
    Present,
    /// No server has any of them (each `430` or `451`, own or the backbone's).
    Absent,
    /// No server could say (errors, timeouts, cancelled).
    Unknown,
}

/// One donor's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Answer {
    pub hole: Hole,
    /// The dead-copy check's verdict (`None`: too few articles to sample, or not done).
    pub dead: Option<bool>,
    /// How many articles the dead-copy check sampled.
    pub sample_cnt: i32,
    /// From the start of the race to this answer.
    pub took: Duration,
    /// The dead-copy check is over too (an article over the holes found present is
    /// published before it).
    pub done: bool,
}

/// What one donor is asked.
#[derive(Clone, Debug, Default)]
pub(crate) struct Ask {
    /// Its articles over the holes (message ids).
    pub keys: Vec<Vec<u8>>,
    /// The dead-copy check's samples (message id, groups); fewer than
    /// [`crate::dupeprobe::MIN_ARTICLES`] means no check.
    pub samples: Vec<(Vec<u8>, Vec<Vec<u8>>)>,
}

/// The serving class of an answer (lower is served first): an article over the holes
/// present, then answered with nothing to ask, then not answered (or could not say), then
/// every article over the holes gone, then dead.
pub(crate) fn class(answer: Option<&Answer>) -> u8 {
    match answer {
        Some(a) if a.dead == Some(true) => 4,
        Some(a) if a.hole == Hole::Present => 0,
        Some(a) if !a.done => 2,
        Some(a) => match a.hole {
            Hole::Present => 0,
            Hole::NoKeys => 1,
            Hole::Unknown => 2,
            Hole::Absent => 3,
        },
        None => 2,
    }
}

/// Whether donor `i` has answered for the passes: done, or found with an article over the
/// holes (its dead check is waited for when it lends).
pub(crate) fn answered(answer: Option<&Answer>) -> bool {
    answer.is_some_and(|a| a.done || a.hole == Hole::Present)
}

/// Whether donor `i` takes its same-bytes turn ahead of the cross-packing pass: it
/// [`answered`] with an article over the holes present, or with none to ask (it lends by
/// another packing), or dead (its turn is skipped). A donor whose articles over the holes
/// are gone everywhere, or got no answer (questions cancelled when the race settled, or no
/// server could say), would spend its turn asking them again: soak r0075p / r0078p, a twin
/// that had lost its copy of the holes too was asked again, a slow `430` from every
/// server, before the alt that held the video. It takes its turn after the cross-packing
/// pass, when holes are left.
pub(crate) fn ready_for_passes(answer: Option<&Answer>) -> bool {
    answered(answer)
        && answer.is_some_and(|a| a.dead == Some(true) || matches!(a.hole, Hole::Present | Hole::NoKeys))
}

/// The donors' serving order (indices into the donor list, which is in donor order): by
/// `bands` first (a donor is never promoted out of its band), then by [`class`], then in
/// donor order.
pub(crate) fn serving_order(answers: &[Option<Answer>], bands: &[u8]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..answers.len()).collect();
    order.sort_by_key(|&i| (bands.get(i).copied().unwrap_or(u8::MAX), class(answers[i].as_ref())));
    order
}

/// Whether the race may stop waiting: every donor answered, or one answered with the data
/// (class 0 or 1) and every donor ahead of it in donor order answered too, or `grace`
/// passed since the first such answer (`winner_at`).
pub(crate) fn settled(
    answers: &[Option<Answer>],
    winner_at: Option<Instant>,
    grace: Duration,
    now: Instant,
) -> bool {
    if answers.iter().all(|a| a.as_ref().is_some_and(|a| a.done)) {
        return true;
    }
    let Some(first) = answers.iter().position(|a| class(a.as_ref()) <= 1) else {
        return false;
    };
    answers[..first].iter().all(|a| answered(a.as_ref()))
        || winner_at.is_some_and(|t| now.saturating_duration_since(t) >= grace)
}

/// A race over the donors of one repair run.
pub(crate) struct Race {
    started: Instant,
    state: Mutex<Vec<Option<Answer>>>,
    changed: Condvar,
    /// Cancels the STATs (the race settled, or a new one started).
    cancel: nntp_rs::CancelHandle,
    /// The longest a donor's questions take: its STATs together, and its dead check.
    limit: Duration,
}

impl Race {
    /// Starts asking every donor at once (one thread each). `limit_sec` bounds a donor's
    /// STATs together and its dead check.
    pub(crate) fn start(asks: Vec<Ask>, limit_sec: i32) -> Arc<Race> {
        let limit = Duration::from_secs(u64::try_from(limit_sec.max(1)).unwrap_or(20));
        let race = Arc::new(Race {
            started: Instant::now(),
            state: Mutex::new(vec![None; asks.len()]),
            changed: Condvar::new(),
            cancel: nntp_rs::CancelHandle::new(),
            limit,
        });
        for (i, ask) in asks.into_iter().enumerate() {
            let r = Arc::clone(&race);
            let sample_cnt = i32::try_from(ask.samples.len()).unwrap_or(i32::MAX);
            let spawned = std::thread::Builder::new()
                .name("donor-race".into())
                .spawn(move || r.ask(i, &ask, limit_sec));
            if spawned.is_err() {
                // no thread: the donor's dead check runs the usual way when its turn comes
                // (no verdict, its sample count kept)
                race.publish(
                    i,
                    Answer { hole: Hole::Unknown, dead: None, sample_cnt, took: Duration::ZERO, done: true },
                );
            }
        }
        race
    }

    /// Asks donor `i`: its STATs over the holes beside its dead check (a thread of its own),
    /// an article found present published at once, the whole answer once both are over.
    fn ask(&self, i: usize, ask: &Ask, limit_sec: i32) {
        let sample_cnt = i32::try_from(ask.samples.len()).unwrap_or(i32::MAX);
        let dead = std::thread::scope(|scope| {
            let check_samples = || {
                let mut probe = crate::dupeprobe::NzbgetRsDupeProbe::new(0, false, 0);
                for (id, groups) in &ask.samples {
                    probe.add_sample(id.clone(), groups.clone());
                }
                probe.check(limit_sec)
            };
            // no thread for it: the check runs after the STATs instead
            let mut check = None;
            let mut inline = false;
            if sample_cnt >= crate::dupeprobe::MIN_ARTICLES {
                match std::thread::Builder::new().name("donor-check".into()).spawn_scoped(scope, check_samples) {
                    Ok(h) => check = Some(h),
                    Err(_) => inline = true,
                }
            }
            let hole = if ask.keys.is_empty() { Hole::NoKeys } else { self.ask_keys(&ask.keys) };
            if hole == Hole::Present {
                self.publish(
                    i,
                    Answer { hole, dead: None, sample_cnt, took: self.started.elapsed(), done: false },
                );
            }
            let dead = match check {
                Some(h) => h.join().ok(),
                None if inline => Some(check_samples()),
                None => None,
            };
            (hole, dead)
        });
        let (hole, dead) = dead;
        self.publish(i, Answer { hole, dead, sample_cnt, took: self.started.elapsed(), done: true });
    }

    /// STATs the articles over the holes, on every server (each level at once, as nntp-rs
    /// asks a presence question), until one is present, within the race's limit together.
    fn ask_keys(&self, keys: &[Vec<u8>]) -> Hole {
        let Some(shared) = crate::nntprs_pool::shared() else {
            return Hole::Unknown;
        };
        let mut absent = 0;
        for key in keys {
            let left = self.limit.saturating_sub(self.started.elapsed());
            if left.is_zero() || self.cancel.is_cancelled() {
                break;
            }
            let (work, priority) = ask_keys_work();
            let opts = nntp_rs::FetchOptions {
                cancel: Some(self.cancel.clone()),
                timeout: Some(left),
                // repair probes: download slots at top priority ahead of kind probes and bulk (#823)
                work,
                priority,
                unthrottled: true,
                ..Default::default()
            };
            let id = String::from_utf8_lossy(crate::cstr::until_nul(key)).into_owned();
            match shared.pool.exists_with(&id, &opts) {
                Ok(nntp_rs::Presence::Present) => return Hole::Present,
                Ok(nntp_rs::Presence::Absent | nntp_rs::Presence::Removed) => absent += 1,
                _ => {}
            }
        }
        if absent == keys.len() {
            Hole::Absent
        } else {
            Hole::Unknown
        }
    }

    fn publish(&self, i: usize, answer: Answer) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = st.get_mut(i) {
            *slot = Some(answer);
        }
        drop(st);
        self.changed.notify_all();
    }

    /// Waits until the race is [`settled`] (or `deadline` passes, or `stopped` says so),
    /// cancels the STATs still open (their donors are served after the ones that answered)
    /// and returns the answers so far. `grace`: how long a winner waits for the donors
    /// ahead of it.
    pub(crate) fn wait(
        &self,
        grace: Duration,
        deadline: Duration,
        stopped: &dyn Fn() -> bool,
    ) -> Vec<Option<Answer>> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut winner_at: Option<Instant> = None;
        loop {
            let now = Instant::now();
            if winner_at.is_none() && st.iter().any(|a| class(a.as_ref()) <= 1) {
                winner_at = Some(now);
            }
            let elapsed = now.saturating_duration_since(self.started);
            if settled(&st, winner_at, grace, now) || stopped() || elapsed >= deadline {
                let answers = st.clone();
                drop(st);
                self.cancel.cancel();
                return answers;
            }
            let step = (deadline - elapsed).min(Duration::from_millis(200));
            st = self
                .changed
                .wait_timeout(st, step)
                .map(|(g, _)| g)
                .unwrap_or_else(|e| e.into_inner().0);
        }
    }

    /// Donor `i`'s whole answer, waited for up to the race's limit (from its start) and a
    /// little: a dead check still running is waited for instead of asked again.
    pub(crate) fn answer_of(&self, i: usize, stopped: &dyn Fn() -> bool) -> Option<Answer> {
        let until = self.limit + Duration::from_secs(10);
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            match st.get(i)? {
                Some(a) if a.done => return Some(a.clone()),
                _ => {}
            }
            let elapsed = self.started.elapsed();
            if elapsed >= until || stopped() {
                return None;
            }
            let step = (until - elapsed).min(Duration::from_millis(200));
            st = self
                .changed
                .wait_timeout(st, step)
                .map(|(g, _)| g)
                .unwrap_or_else(|e| e.into_inner().0);
        }
    }

    /// Donor `i`'s answer so far, without waiting.
    pub(crate) fn peek(&self, i: usize) -> Option<Answer> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).get(i).cloned().flatten()
    }

    /// Whether donor `i` is [`ready_for_passes`].
    pub(crate) fn ready_for_passes(&self, i: usize) -> bool {
        ready_for_passes(self.state.lock().unwrap_or_else(|e| e.into_inner()).get(i).and_then(Option::as_ref))
    }

    /// Cancels the STATs still open. Dead checks end at their limit.
    pub(crate) fn cancel(&self) {
        self.cancel.cancel();
    }

    pub(crate) fn started(&self) -> Instant {
        self.started
    }
}

/// The message ids of a donor file's articles over `holes` of a file of `decoded_size` bytes,
/// when the donor file is a byte-identical copy (the same segmentation): each article's
/// share of the file is scaled from its posted size, and one article on each side is added,
/// as the posted sizes round. At most `max` ids.
pub(crate) fn articles_over_holes(
    article_sizes: &[i32],
    msg_ids: &[Vec<u8>],
    decoded_size: i64,
    holes: &[(i64, i64)],
    max: usize,
) -> Vec<Vec<u8>> {
    let total: i64 = article_sizes.iter().map(|&s| i64::from(s.max(0))).sum();
    let n = article_sizes.len().min(msg_ids.len());
    if total <= 0 || decoded_size <= 0 || n == 0 {
        return Vec::new();
    }
    // the articles right over a hole first, the ones beside them only when room is left
    let mut over: Vec<usize> = Vec::new();
    let mut beside: Vec<usize> = Vec::new();
    for &(off, size) in holes {
        if size <= 0 {
            continue;
        }
        let mut start = 0i64;
        for (i, &s) in article_sizes.iter().take(n).enumerate() {
            let end = start + i64::from(s.max(0));
            // [start, end) in posted bytes, scaled to decoded bytes
            let scale = |v: i64| (i128::from(v) * i128::from(decoded_size) / i128::from(total)) as i64;
            if scale(start) < off + size && off < scale(end) {
                if !over.contains(&i) {
                    over.push(i);
                }
                for j in [i.wrapping_sub(1), i + 1] {
                    if j < n && !beside.contains(&j) {
                        beside.push(j);
                    }
                }
            }
            start = end;
        }
    }
    let mut picked = over.clone();
    picked.extend(beside.into_iter().filter(|j| !over.contains(j)));
    picked.truncate(max);
    picked.into_iter().map(|j| msg_ids[j].clone()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(hole: Hole, dead: Option<bool>) -> Option<Answer> {
        Some(Answer {
            hole,
            dead,
            sample_cnt: 10,
            took: Duration::ZERO,
            done: true,
        })
    }

    fn partial(hole: Hole) -> Option<Answer> {
        Some(Answer { hole, dead: None, sample_cnt: 10, took: Duration::ZERO, done: false })
    }

    #[test]
    fn donors_that_answered_with_the_data_are_served_first_in_donor_order() {
        // donor 0 is slow (no answer), 1 lost the hole's article everywhere, 2 has it,
        // 3 lends by another packing and answered, 4 is dead, 5 has it too
        let answers = vec![
            None,
            a(Hole::Absent, Some(false)),
            a(Hole::Present, Some(false)),
            a(Hole::NoKeys, Some(false)),
            a(Hole::NoKeys, Some(true)),
            a(Hole::Present, None),
        ];
        let one_band = [0u8; 6];
        assert_eq!(serving_order(&answers, &one_band), vec![2, 5, 3, 0, 1, 4]);
        // a donor is never promoted out of its band: with 3..5 in a later band (behind a kept
        // backup, or compressed), the slow donor 0 and the dead-or-empty 1 of band 0 stay ahead
        assert_eq!(serving_order(&answers, &[0, 0, 0, 1, 1, 1]), vec![2, 0, 1, 5, 3, 4]);
        // found with an article over the holes while its dead check still runs: served first
        // (a twin answers its STATs before its sample); not done otherwise: not answered
        let early = vec![None, partial(Hole::Present)];
        assert_eq!(serving_order(&early, &[0, 0]), vec![1, 0]);
        assert!(answered(early[1].as_ref()));
        assert_eq!(class(partial(Hole::NoKeys).as_ref()), class(None));
        assert!(!answered(partial(Hole::Absent).as_ref()));
        // ahead of the cross-packing pass: only a donor that has the holes' articles, lends
        // by another packing, or is dead; one whose copy of the holes is gone or got no
        // answer (a cancelled question) waits for the pass after it
        assert!(ready_for_passes(a(Hole::Present, Some(false)).as_ref()));
        assert!(ready_for_passes(partial(Hole::Present).as_ref()));
        assert!(ready_for_passes(a(Hole::NoKeys, None).as_ref()));
        assert!(ready_for_passes(a(Hole::Absent, Some(true)).as_ref()));
        assert!(!ready_for_passes(a(Hole::Absent, Some(false)).as_ref()));
        assert!(!ready_for_passes(a(Hole::Unknown, Some(false)).as_ref()));
        assert!(!ready_for_passes(partial(Hole::NoKeys).as_ref()));
        assert!(!ready_for_passes(None));
        // everyone answered with the data: donor order unchanged
        let all = vec![
            a(Hole::Present, Some(false)),
            a(Hole::NoKeys, Some(false)),
            a(Hole::NoKeys, None),
        ];
        assert_eq!(serving_order(&all, &[0, 0, 0]), vec![0, 1, 2]);
        // could not say: served with the ones that have not answered
        assert_eq!(class(a(Hole::Unknown, Some(false)).as_ref()), class(None));
    }

    #[test]
    fn a_winner_waits_only_for_the_donors_ahead_of_it_and_only_for_the_grace() {
        let t0 = Instant::now();
        let grace = Duration::from_secs(1);
        // nobody answered: not settled
        assert!(!settled(&[None, None], None, grace, t0));
        // the first donor answered with the data: settled at once, the rest are not waited for
        assert!(settled(
            &[a(Hole::Present, Some(false)), None],
            Some(t0),
            grace,
            t0
        ));
        // a later donor won: waits for the one ahead of it, up to the grace
        let ans = [None, a(Hole::NoKeys, Some(false))];
        assert!(!settled(
            &ans,
            Some(t0),
            grace,
            t0 + Duration::from_millis(500)
        ));
        assert!(settled(&ans, Some(t0), grace, t0 + Duration::from_secs(1)));
        // an answer without the data is no winner
        assert!(!settled(
            &[None, a(Hole::Absent, Some(false))],
            None,
            grace,
            t0 + Duration::from_secs(9)
        ));
        // a twin ahead that found its article present counts as answered (dead check running)
        assert!(settled(&[partial(Hole::Present), a(Hole::NoKeys, Some(false))], Some(t0), grace, t0));
        // everyone answered: settled whatever they said
        assert!(settled(
            &[a(Hole::Absent, Some(true)), a(Hole::Absent, Some(false))],
            None,
            grace,
            t0
        ));
    }

    #[test]
    fn the_articles_over_a_hole_come_first_then_their_neighbours() {
        // four articles of 100 posted bytes each, a 400-byte file: one hole inside the third
        let sizes = [100, 100, 100, 100];
        let ids: Vec<Vec<u8>> = (0..4).map(|i| format!("<a{i}@x>").into_bytes()).collect();
        let got = articles_over_holes(&sizes, &ids, 400, &[(220, 30)], 4);
        assert_eq!(
            got,
            vec![b"<a2@x>".to_vec(), b"<a1@x>".to_vec(), b"<a3@x>".to_vec()]
        );
        // capped: the one over the hole stays
        assert_eq!(
            articles_over_holes(&sizes, &ids, 400, &[(220, 30)], 1),
            vec![b"<a2@x>".to_vec()]
        );
        // posted sizes scaled to the decoded size (yEnc overhead)
        let got = articles_over_holes(&sizes, &ids, 380, &[(0, 10)], 1);
        assert_eq!(got, vec![b"<a0@x>".to_vec()]);
        // nothing to scale: nothing asked
        assert!(articles_over_holes(&[], &[], 400, &[(0, 10)], 4).is_empty());
        assert!(articles_over_holes(&sizes, &ids, 0, &[(0, 10)], 4).is_empty());
    }

    #[test]
    fn donor_race_probes_use_next_priority() {
        assert_eq!(
            ask_keys_work(),
            (nntp_rs::Work::Download, nntp_rs::Priority::Next)
        );
    }
}

pub(crate) fn ask_keys_work() -> (nntp_rs::Work, nntp_rs::Priority) {
    (nntp_rs::Work::Download, nntp_rs::Priority::Next)
}
