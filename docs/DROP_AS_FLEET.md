# Drop as fleet: NZBs added together are one fleet

Status: built (2026-11-22), with both follow-ups: the NzbDir scanner and the
daemon-side join; F16 (fleets stay in Downloads) built 2026-11-23.

## What happened before

Dropping several NZBs of the same release on the web UI at once (or picking them in the Add dialog) sent one `append` call per file (`webui/upload.js` `fileNext`), each with an empty DupeKey. RustyGet then treated them as unrelated downloads:

- no fleet probe, so no `DupeCopyKind` and no TWIN / borrowable alt / non-borrowable alt labels
- the success clean-up of queued copies never ran (`dupecoord.rs` `nzb_completed_host` needs a non-empty DupeKey), so after one copy finished the next would start and download the release again
- dead copies were only found one at a time, as each reached the head of the queue
- names differ only by a suffix the browser or indexer added (`…FraMeSToR_5.nzb`, `…FraMeSToR (1).nzb`), so name matching (`dupecoord.rs` `same_name_or_key`, exact names when there is no DupeKey) did not join them either

Seen on 2026-11-22 with 19 copies of one UHD remux dropped together: no labels, 15 dead copies parked one by one. A direct article check showed only 2 were alive, and both carried the same MKV as the rest (sampled bytes identical at the same offsets).

The same day the user copied about 15 NZBs of `Dune.Part.Two.2024.UHD.BluRay.2160p.TrueHD.Atmos.7.1.DV.HEVC.REMUX-FraMeSToR` into NzbDir with Finder. That path goes through the NzbDir scanner, not the web UI, and showed the same faults: every copy DupeKey '' and DupeScore 0, all downloading at once, nine of them parked as FAILURE/HEALTH with "no duplicate in history to fail over to" while three siblings were still queued, and a shown health of 98.8 to 99.9% for copies judged on a projected 0%.

## Built

**NZBs added together are one fleet when they are the same release, whatever added them.**

```mermaid
flowchart LR
    D[Drop / pick N files] --> G[Group by normalized release name]
    N[NzbDir: files of one scan pass] --> G
    G -->|group of 1| A[append, as before]
    G -->|group of 2+| F[one appendfleet call<br/>DupeKey = dupes:&lt;normalized name&gt;]
    F --> P[fleet probe: alive %, twin / alt / locked]
    P --> Q[one primary downloads,<br/>rest are labelled donors]
    Q --> S[on success, remaining copies go to history as DUPE]
    J[append without DupeKey,<br/>same normalized name as an earlier copy] --> K[joins its group:<br/>DupeKey dupes:..., DupeScore 100, 99, ...]
    K --> Q
```

### The name rule

One strict rule, in Rust and mirrored exactly in JavaScript:
`releasename::group_name` (`rust/src/releasename.rs`) and
`DupeGroup.groupName` (`webui/dupegroup.js`) take the name without its copy
suffix (`strip_copy_suffix`), lowercase it and make every run of separators
(spaces and `. _ - ( ) [ ] { } + , '`) one dot. Nothing else is dropped: the
resolution, source, codec, edition and group stay, bracketed ones too
(`[1080p]`), so the 1080p and the 720p, the REPACK and the original, two groups
and the first film and its sequel never share a name. The same cases run in the
Rust unit tests `copy_suffixes_strip_only_after_a_group_tag` and
`copy_suffix_never_hides_the_group` and in `tests/webui/dupe-group.js`.

`strip_copy_suffix` removes:

- the scanner's `.queued`, `.N.queued`, `.nzb.N` and repeated `.nzb` endings;
- a trailing ` (N)` (browsers), always;
- a trailing `_N`, `.N` or `-N` (any number of digits) only when what is left
  ends in a scene group tag (a last word with a `-` and a word of letters and
  digits holding a letter) AND the name carries release markers (a year, a
  resolution or SxxEyy): `…REMUX-FraMeSToR_3434`, `…1080p-GRP_2`.

`Iron-Man-3`, `Spider-Man.2`, `Toy-Story-3`, `Movie.Part.2`, `DDP5.1` and
`Show.S01E01-02` keep their numbers. The release parser (`releasename::parse`,
`webui/releasename.js`) strips a copy suffix the same way first, so
`…-FraMeSToR_3434` parses with the group FraMeSToR.

The DupeKey of a group is `dupes:<group name>`, for example
`dupes:dune.part.two.2024.uhd.bluray.2160p.truehd.atmos.7.1.dv.hevc.remux.framestor`.

### Web UI (Add dialog)

1. **Grouping** happens in the Add dialog, before upload (`webui/upload.js`,
   `DupeGroup.plan`). Files whose group names match form one group. A group of
   one stays a plain `append`.
2. **One fleet per group:** `appendfleet` with all of the group's files, the
   dialog's category and priority, and DupeKey `dupes:<group name>`. If the user
   typed a DupeKey for one of the files, theirs is used instead. A file with a
   password goes in on its own, as a fleet has no per-copy parameters.
3. **The dialog shows the grouping** before Submit ("19 files → 1 fleet:
   Dune.Part.Two…FraMeSToR"), with the checkbox "Add copies of the same release
   as one fleet", on by default. When it's off, every file goes in on its own as
   before, with the nzb parameter `DupeJoin=no` so the daemon-side join leaves it
   alone too.
4. **Force** (the "DupeForce" box) keeps the old behaviour: every file is its
   own download in DupeMode FORCE, with no fleet and no join.
5. **Exact duplicate files** (same content) are dropped in the dialog before
   upload, so they don't cost a probe.

### NzbDir scanner (was follow-up a)

A plain `.nzb` dropped into NzbDir (not one the API wrote there) waits for the
end of the scan pass (`scanner.rs` `flush_fleet_pending`). Files of one release
(the same category and group name, `scanner::plan_fleets`) that landed in that
pass go in as one fleet through the same `appendfleet` code, on a thread of its
own, under DupeKey `dupes:<group name>`. A copy of the release that lands within
`FLEET_WINDOW_SEC` (10 s) of a fleet started from NzbDir joins that fleet the
same way (the fleet's "backup sent later" path). A file alone in its pass is
added as before. The original files are renamed `.queued` as before; the file
of each copy the fleet added is then removed, since the fleet wrote its own.
This needs `DupeCheck=yes`, and is off while a scan script is set.

### Daemon side (was follow-up b)

`dupecoord.rs` `join_copy_group_host`, called first in the duplicate check of
every new download: a download without a DupeKey, not in DupeMode FORCE and not
marked `DupeJoin=no`, joins the queued or history downloads of the same group
name that have no DupeKey either (or already have the group's key). All of them
get the DupeKey `dupes:<group name>` and a DupeScore in the order they came
(`DupePrimaryScore`, 100 by default, for the first, then 99, 98, ...;
`dupecoord::next_group_score`), and the log says "Grouping X with N other
copy(ies) of the same release". The duplicate check that follows then does what
DupeMode SCORE always did: the copy that came first downloads, the
rest wait in history as backups, and TwinCheck labels each one (it only looks at
downloads with a DupeKey).

### To the front, probed with about 1 MB each

A group goes to the front of the queue at once: a fleet with a `dupes:` key adds
its copies at the top (`dupesearch_coord.rs` `scanner_add_external`, `add_top`),
and the daemon-side join moves the queued copies of the group to the top.

The front of the queue alone is not enough: the scheduler takes the highest
priority before the queue order, so a primary released at priority 0 waited
behind items at 47-96 on 6790 (F2c). The primary is raised one above the
highest priority of the other queued items (`fleethold::primary_priority`,
never to force, 900), its own priority kept as `DupeFleetOwnPriority` and the
raise as `DupeFleetBoost`. Every refresh looks again (an item added later at a
higher priority raises it again), a failover's new primary is raised the same
way, and the old one is held with its own priority; a primary whose fleet
ends (success, or failure to history) gets its own priority back. A priority the user sets
after the raise stays theirs, and two fleets' primaries never raise each other
(each ignores the other).

Each copy is scored from a probe of about 1 MB of articles
(`dupesearch_coord.rs` `GROUP_PROBE_BYTES`), never by downloading it:

- the STAT checks spread over the whole posting cost no bytes, so a dead tail
  shows in the alive share;
- the kind probe reads two articles (the par2 file list and the head of the
  largest file: twin by par2 list, encrypted or locked headers);
- the alive share comes from STATs alone (`group_probe_body_checks` gives a
  grouped fleet no BODY checks since F16); BODY reads are kept for the few
  header and par2 articles whose content the kind probe needs, and for one or
  two par2 volume tail articles when the index is lost (F2b,
  `group_salvage_budget`);
- the payload intake, which reads an article of every volume to map the video
  inside, is skipped for such a group: copies of one release name are matched
  by TwinCheck's par2 lists instead, and an unverified copy stays in the fleet.

After the probe only the best copy downloads. The others stay as scored,
labelled backups that lend articles when the primary misses them; no backup is
downloaded in full while the primary can still finish.

### Imperfect copies stay donors

(Superseded for copies grouped by name by F16 below: their backups and kept
donors wait held in the queue, not in history. This section still describes
a fleet of a client's own key, and copies kept in history by an earlier build.)

Only the best copy downloads. Every other copy stays in the fleet as a backup
(DELETED/DUPE in history) ranked by its alive percentage, which the web UI shows
beside it ("donor · 48.0% alive"); a copy with nothing alive is shown as "dead
donor" and keeps its nzb-file. A copy that is tried and fails its health check
(parked) while its fleet is open is no longer filed FAILURE/HEALTH:
`dupecoord.rs` `keep_as_donor_host` files it as a backup too, with its measured
alive share as `DupeAlive` and `DupeParked`, keeps its files and nzb-file, and
failover never picks it again (`tried_delete_status` shows it to failover and
the duplicate check as parked on health). The fleet is open while another copy
of its key is queued or waits in history and none succeeded. The parking
message also counts the copies still queued ("N other copy(ies) of it still
queued, so it stays in their fleet as a donor"). After the primary succeeds the
remaining copies are in history as DELETED/DUPE, and nothing downloads again.

### Honest health

A download judged from a sample (dead or doomed from the articles tried so far,
or hopeless) gets the nzb parameter `DupeProjected`: the projected health in
percent. Its `Health` still counts every untried article as good, which is why
a copy projected at 0% showed 98.8% before. The web UI shows "projected health:
N%" instead of the health label for such a download, uses it in the score
badge, and shows a kept donor's `DupeParked` the same way.

### Classification rules (F6 to F10)

- **Timeouts are never evidence (F6).** The fleet's health check counts only
  articles a server said it has or lacks (`dupesearch_nzb.rs`
  `eval_fleet_member_health`); a check that timed out or failed with a
  temporary error leaves the copy unknown: Alive -1, no `DupeAlive`, never
  DEAD and never 0% alive. The intake already leaves a copy it ran out of time
  for unverified, and TwinCheck retries a sample that read too little.
- **The check budget is per copy (F7).** A grouped fleet's time limit is 60 s
  for each copy (`group_check_timeout_sec`), and its kind probe gets up to 60 s
  for each round of 16 copies, instead of one window for the whole fleet.
- **The nzb's password reads encrypted headers (F8).** The kind probe reads a
  copy's first archive article with the password from its `<meta
  type="password">` or a `{{password}}` in its name (`summary_password`,
  `summary_take_name_password`); `donorkind::rar_packing` opens encrypted RAR
  headers with it (zipfast). A 7-Zip keeps its headers at its end, so a
  passworded 7-Zip is classed encrypted from the password alone.
- **Other par2 checksums are other packing, not another video (F9).** TwinCheck
  labels such a copy `container` until the video inside both copies matches
  (`DupeInner`), or a live borrow matched its video bytes with the download's
  own (`DupeLiveVideo`), which makes it an `alt`. The web UI shows `container` as
  "unverified" (`DupeGroup.kindLabel`), never as another encode.
- **The primary is the healthy copy easiest to borrow into (F10).** After
  ranking, the healthy copy (at least 97.5% alive, not locked) with the easiest
  packing leads (`donorkind::primary_ease`, `dupesearch_nzb::lead_easiest_healthy`):
  bare or split media, then a stored archive, then a compressed archive or a
  7-Zip, then an encrypted one. Health still gates: a weak plain copy never
  leads a healthy one. The backups keep their order (twins first).
  Measuring "at least 97.5% alive" (a measurement detail, not a change of the
  rule or its order): a probe samples about 50 articles, so one dead article
  more or less is noise. From 30 answered articles a copy counts as healthy
  when its share reaches 97.5% or the one-sided 90% Wilson upper bound of its
  sample does (`dupesearch_nzb::sampled_healthy`; the smallest healthy
  samples are 29 of 30, 38 of 40, 48 of 50, 96 of 100; 47 of 50 is weak),
  and never a sample under 95% alive;
  with fewer answers the share alone decides. The intake (kind probe order,
  ranking, early lead, end-of-probe choice) and the held copies' failover
  order (`fleethold::failover_order`, from `DupeAliveSample`) measure it so;
  the backup rescore, the rescue pick from history, the watch swap and the
  NzbDir summary wording know only the share and use it alone.
  Soak r0002: the stored copies probed 48 of 50 and the RAR5 -m3 -hp copy 49
  of 50; only that one passed the bare share, led, could not be repaired, and
  the release went through three primaries. Scenario `fleetleadlender`.
- **A dead last RAR5 volume is placed by its par2 length.** The volume
  rebuilt from a middle sibling comes out a few bytes longer than the real one
  (rar 7 pads middle volumes with 7 or 8 zero bytes behind their end block),
  so the size the nzb lists is checked against par2's length of the volume
  when par2 has it (up to 10 bytes under the rebuilt size, at most 8 over:
  `deadvolume::plan_with_last`). Soak r0002 (c03): listed 685335, par2
  685335, rebuilt 685343; the volume was refused and par-check failed.
  Scenario `deadlastvolume`.

- **Alt identity without par2 (F11).** (a) A grouped fleet reads each copy's
  archive identity, the size and CRC32 of the video its last volume's header
  (RAR) or its 7z header records (`dupeintake::inner_key_copy_with`, two
  articles), with the nzb's password for encrypted headers
  (`twinfields::rar_last_volume_key_with`), and stores it as `DupeInnerCrc`;
  TwinCheck makes a container an `alt` when the keys match. F11a: the RAR key
  is read through `zipfast::map::last_volume_identity` (zipfast pinned at
  21474cf) from the last volume's first article: the final size and CRC32
  and/or BLAKE2sp of the member ending there, keyed checks (RAR 5 AES data)
  too. `twinfields::same_inner_key` compares every check both keys record;
  keyed checks only with keyed ones, and two keyed values that differ may be
  one file under two passwords, so they never make `other`.
  (c) Sizes that differ only by a header-sized amount (at most 1 MiB, such as
  an mkv without its 11,245-byte Tags tail) are a likely alt
  (`twinfields::same_inner_key` gives no verdict), so the copy stays an
  unverified container that borrows with per-range checks, never `other`.
  (b) Aligning stored copies by MKV landmarks uses only what the payload map
  gives today: `OPEN ITEM (zipfast): MKV landmark reader`.
- **Borrowed alt bytes pass a structural check (F12).** Stream repair calls
  `streamrepair::validate_borrowed_range` before it writes bytes borrowed by
  the video's offset. It runs `vidmatch::validate` (vidmatch pinned at
  636facc) over the range with the target's own good bytes around it as
  context: back to the start of the Cluster holding it (`vidmatch::find_cluster`
  in up to 8 MiB of good bytes before it) and up to 2 MiB after it, with the
  Tracks from `vidmatch::parse_head` on the video's first bytes when they are
  held. Bad: never written, another donor is tried or the range fetched
  again. Unknown (too little context, no Tracks, not Matroska): written, and
  the whole-file CRC32/BLAKE2 or par2 stays the gate. Ok proves the structure
  only (headers, sizes, block headers, lacing, any CRC-32 element held whole).
- **A lost index par2 is salvaged (F2b).** When a copy's index `.par2` cannot
  be read, the fleet probe (`dupesearch_coord::salvage_copy`) and TwinCheck
  (the "Fingerprint ... lost" case) fetch one or two articles at the tail of
  its smallest par2 volume (`par_rs::salvage::plan_critical_articles`, par-rs
  pinned at 482b936), keep the packets whose MD5 matches (`salvage_sets`,
  `best_set`) and compare copies with `compare_identity`: Twin, Different or
  Unknown, never a guess. TwinCheck stores the salvaged file list as the
  copy's fingerprint. The alive share comes only from sampled articles: a
  lost fingerprint never makes a copy dead.

Open item (F2a): par-rs #87 is merged (b2ba9e5) but not pinned here yet; the 1 MB probe is to switch to
`par_rs::probe::{plan_probe, check_probe}` (slice-verified Match, Mismatch or
Incomplete; probed slices that match the same IFSC are twin evidence). It is
marked `OPEN ITEM (par-rs)` at `GROUP_PROBE_BYTES`.

### Review fixes (4f9955b4 review)

- **Only fleet members are kept as donors.** A download that fails its health
  check is kept as a donor only when it belongs to a fleet (a `dupes:` key or
  `DupeFleet`, `dupecoord::is_fleet_member`). A plain user or client key keeps
  FAILURE/HEALTH, as before.
- **The last copy standing fails visibly.** It is kept as a donor only while
  another copy can still complete the release (queued, or an untried backup in
  history that is not dead: `dupecoord::live_fleet_copies`); otherwise it ends
  FAILURE/HEALTH.
- **The daemon join is strict.** Only the strict group name above, the same
  category and the same DupeMode, and never a copy with a DupeKey of its own;
  the queued copies move to the front only when a real fleet forms (another copy
  queued). After a restart the keyless copies are grouped by id without
  reordering the queue.
- **appendfleet for a `dupes:` key answers at once** with every member
  `PROBING`, then checks and adds the copies in the background
  (`dupesearch_coord::fleet_append_rpc`), so the Add dialog closes at once. Other
  keys (clients) are checked within the call as before.
- **NzbDir copies are never stranded.** When the fleet call did nothing (the key
  busy, the program stopping, no member through) or could not start, the copies
  get their names back and the next scan sends them again
  (`scanner::fleet_never_ran`).
- **The Add dialog** groups only `.nzb` files; with Add paused or Auto-category,
  or a file with a password or a DupeScore of its own, the files go in on their
  own, honouring those options; exact copies are reported in the file list and
  by the notification.
- **One health everywhere.** `DownloadsUI.shownHealth` is the health the lists,
  the details dialogs and the fleet panel show: `DupeProjected`/`DupeParked`, or
  for a copy that fetched nothing yet the health check's `DupeAlive`/`DupeHealth`
  (the better one). A fleet member's pill shows its place and alive share
  (`#2 · 97.0% alive`), never 100% beside dead. `DupeAlive` keeps the measured
  share also for a copy ranked dead for too few alive articles, so only 0% is
  "dead donor".

### Passwords (review C of cda2ae7d)

- **No password in a key.** `{{password}}` is cut before a name is grouped. A
  group key an earlier build stored with the password's words in it (it read
  `{ }` as separators: `dupes:movie.2024.grp.s3cret`) is rebuilt from the name
  once the queue is loaded (`releasename::rebuilt_group_key`, in the queue and
  in history); a key without the password's words is left alone.
- **No password in a log line or a reply.** Every log line of the fleet paths
  (web UI, client, NzbDir, the background checks) goes out through
  `dupesearch_coord::fleet_log`, and the grouping, keeping and rescue lines
  through `releasename::log_name`, so neither shows a `{{password}}`. The
  `PROBING` reply of a `dupes:` fleet echoes the names without it (the Add
  dialog matches them that way); a client's key keeps its reply as before.
- **A fleet written back to NzbDir keeps its options.** Its members go into the
  category's folder, with a ` (N)` suffix (one the grouping ignores) when a
  file of that name is there, and a priority other than 0 in a hidden file
  beside each (`.<name>.nzb.priority`), which the scan reads once. A failed
  write, and a check that could not start, are logged.

## F16: fleets stay in Downloads (built 2026-11-23)

The user: "you should have them all be in the downloads, but have it so it is
collapsed but you can uncollapse it and see all the nzb's attached; it
shouldn't move these duplicates to history". This overrides how F3 was built
for copies grouped by name (a `dupes:` key, DupeMode SCORE, DupeCheck on):

- **Added at once, held, probing.** `appendfleet` (and the NzbDir scanner,
  through the same code) adds every copy to the queue before the probe,
  paused at priority -100 with `DupeHeld=yes` and `DupeProbing=yes`
  (`dupesearch_coord::fleet_append`, `scanner_add_external_paused`), so the
  copies show in Downloads as "probing…" right away. The key lock is held only
  while copies are added and while what the probe found is written, not for
  the probe (a client's fleet, which adds only after its probe, keeps it
  throughout).
- **One copy downloads, the others are held.** After the probe its findings
  are written on each copy (`fleet_apply_member`: rank, kind, alive share,
  `DupeEase`, score), and `fleethold::refresh_key_host` releases the first live
  copy in failover order. Every other copy stays held: paused, priority -100,
  never downloaded in full, and still a donor (the article fallback reads
  queued copies). The duplicate check holds a copy that loses to a queued one
  instead of moving it to history (`dupecoord::nzb_found_host`).
- **Failover to the next held copy.** A primary that fails its health check
  is held as a donor (`DupeParked`, `DupeAlive`) and the next live held copy
  is released (`fleethold::park_on_health_host`, at every parking site of
  `queuecoord.rs`); `find_dupe_backup_host` returns the next held copy, and
  `return_best_dupe_host` releases it instead of returning a history item.
  A copy deleted by hand fails over the same way.
- **Only success or total failure ends it.** When the primary succeeds every
  other queued copy goes to History as DELETED/DUPE, its nzb kept
  (`fleethold::fleet_succeeded_host`, whatever the HealthCheck mode). When no
  live copy is left, the held copies go to History as FAILURE/HEALTH with the
  last one (`fleethold::fail_held_host`); a fleet whose every copy probed dead
  goes there at once (`fleet_drop_pre_added`).
- **F16a: one order.** `fleethold::failover_order` ranks the held copies:
  healthy copies (at least 97.5% alive) first, by ease of borrowing into
  (bare/split, stored RAR, compressed, encrypted: F10), twins before alts;
  then weak copies by alive share; unverified copies; then copies that miss
  more than their par2 holds and can borrow nothing, by alive share
  (`MemberFacts::unrepairable`, soak r0023); locked copies; dead and parked
  copies last. A copy is judged unrepairable when its packing is
  unborrowable, it is labelled no twin and TwinCheck found it the same files
  as no other copy (`DupeSampled` twin:hdr, rerar:, samefiles, sampled
  against the primary only), and its missing data, even at the most alive
  its sample allows (the Wilson upper bound), is more than its par2 bytes
  alive at the same share. Index and packet bytes count as recovery, and
  sampled misses in par2 articles count as data misses; a post naming only
  some of its par2 files `.par2` understates its recovery. Not judged: a copy
  whose nzb names no par2 file (obfuscated), an unverified one, and an
  encrypted 7-Zip set (its packing is not known), named as one or found one
  by the kind probe from the 7-Zip signature in its first article
  (`Packing::Encrypted7z`, kept as `DupeEncrypted7z`), so a set under
  obfuscated names is seen too unless the probe could not read its first
  article, or read another volume's (names that sort with no first volume
  first): such a set stays `unknown`, which is never judged either. Known by
  its signature, it also gets ease 3 (`DupeEase`), as a named one does, so it
  is picked as the first primary after compressed copies. The first primary's pick uses
  the same rule (`dupesearch_coord::candidate_unrepairable`): such a copy never
  leads early (`pick_lead`; no twin is known then, so a judged copy waits for
  the final ranking even if it turns out to be one), gives way if it leads
  (as a weak leader does, with its own reason), ranks after every copy that
  may complete in `rank_fleet_candidates_with`, and is never the healthy copy
  `lead_easiest_healthy` moves to the front. Within the healthy and the weak
  tier a fragile copy goes after every other (`MemberFacts::fragile`, soak
  r0038): its packing is unknown to the fleet (a 7-Zip, an encrypted or a
  nested set), its sample missed articles, its par2 files are by name an
  index only (no `.volNN+MM.par2`), and nothing proves it the same files as
  the primary (no twin, no re-RAR or same-files sample). It completes only if
  borrowed bytes reach every hole through a payload map that may not be
  built. "At least as healthy" is read as the same health tier, deliberately:
  by alive share alone r0038's 96% fragile copy would still have gone before
  its 94% stored one. So within the weak tier a fragile copy goes after every
  other weak copy, however much less alive (a compressed copy whose par2
  covers it, an encrypted-borrowable one, an unknown packing with recovery
  volumes included). It never moves to another tier (the 97.5% line is
  unchanged), so a healthy fragile copy still goes before weak stored copies;
  a copy with recovery volumes, or whose par2 names are not known (none
  named, or obfuscated), is never fragile. A post whose index is named
  `.par2` but whose recovery volumes are under obfuscated names (or not in
  its nzb) is taken for an index only (a known limit). The fragile rule orders
  failover (the next primary) only: the first primary is picked by
  `rank_fleet_candidates_with`, `lead_easiest_healthy` and the early lead,
  which do not use it.
  The repair cost forecast (`repaircost`) estimates for each copy the wire
  bytes to a repaired release: its own data still to download (bytes kept on
  disk by an earlier release not counted again) plus its holes (data times
  the missing share) by the cheapest path that covers all of them: a twin
  whose par2 file-list fingerprint (`DupeFiles`) equals its own (x1), its
  listed par2 recovery volumes when they hold enough (x1), or range borrowing
  when it is bare, split or stored and a copy measured at least 80% alive
  lends by range (x2); the copy failing over is never counted as a lender. A
  copy with holes no path covers is unverified; a twin label without a shared
  fingerprint, recovery volumes not known, a re-RAR or same-files sample, and
  a compressed or locked target give no path. An encrypted
  7-Zip, and a stored RAR set with encrypted headers whose nzb carries the
  password (its end blocks and lost-header volumes take no borrowed bytes
  yet), are neither verified nor ruled out. Within a health
  tier (never across the 97.5% line) failover puts unverified copies after
  verified ones (fragile ones after those) and orders verified copies by
  bytes in steps of a tenth of the largest copy before the keys above. The
  first primary is the easiest healthy copy with a verified path
  (`lead_easiest_healthy` on verified copies; the old choice when none has
  one), and the early lead skips a copy whose holes neither its par2 nor a
  probed range-lending copy covers. Each release of a held copy, and the
  probe's final choice, logs `Repair forecast for <key>: <copy> chosen
  (<reason>); <copy>: <MB> (own + repair by <path>), ~<s>; ...` so the soak
  can audit it; a failover lists finishing the copy it leaves first.
  A copy that borrowed before has its range borrows priced by their
  measured yield (donor bytes fetched, `DupeBorrowFetched`, per byte
  recovered, once 4 MB were fetched) instead of the assumed x2; more than
  x10 is a failing borrow, no range path. A twin's one-for-one articles
  read no maps, so no yield measured on alts prices them. A download whose
  extraction an alt patched is kept on unless finishing it costs more than
  the failover: the bytes it still misses at that yield against the
  backup's (the failover logs `Repair forecast for <copy>: finishing it is
  no longer preferred: ...`). While a download's listed par2 recovery
  covers its damage projected over its data (once 200 articles, or half of
  a smaller download, were tried) and repairs live (`LiveParRepair`), an
  alt's payload map expected to cost more than that recovery may (twice the
  holes, at least the holes and 1 MB: a recovery file holds whole slices)
  is not read. The estimate comes from the volumes' sizes and article
  sizes, before any read: none for a bare or split set, the first volume's
  first article and the last volume's edges for a RAR set posted alike,
  every volume's first article otherwise; a header already cached is not
  seen. A read that runs past the bound stops there and is not tried again
  for as much (soak r0047: 17.4 MB of volume headers read to lend 1.8 MB).
  Once par2 failed or cannot cover, the bound is the failover's bytes; with
  no par2, or a par2 repair only after the download, there is none. Hole
  positions are not an input yet.
  The user's bar is zero post-processing work: the file extracted and
  repaired when the download ends. A copy's path is the cheapest one that
  ends live (a twin or range borrow, or par2 under `LiveParRepair`), a par2
  repair after the download only when no live path is there. A copy whose
  path implies post-processing work (that par2 repair, a known 7-Zip, which
  direct unpack does not read, or any archive without `DirectUnpack`) goes
  after the copies that end live within tiers 0 and 1 (before unverified
  ones), and the audit line says `implies
  post-processing: <work>` for such a choice and `then <work>
  (post-processing)` for such an option. The first primary
  (`dupesearch_coord::lead_by_forecast`) is the healthy copy easiest to
  borrow into while the forecast covers its holes live (none, a proven twin
  or a range-lending copy lends them, or live par2 recovers them; the
  payload map's cost bound against a failover is the failover's bytes, which
  the forecast does not price per donor) and it
  ends with no post-processing work. When its holes would not be covered
  live, a healthy copy with no holes that ends as its download ends leads,
  and the audit line names the copy passed over: `<copy>, first by ease, has
  holes the forecast does not cover live (no twin or range borrow, no live
  par2)`. A copy with no holes leads then, not another copy whose holes
  are covered: a borrow can still fail live (r0071p). Otherwise the
  easiest healthy copy with a live path leads, then one with a verified
  path. An early primary (while the fleet is still probed) needs its holes
  covered live too. A byte-identical duplicate (a proven twin, or one whose
  file stream repair already proved byte-identical) lends a damaged file
  only from its counterpart (the file with its par2 hash, or its name): its other files
  hold other bytes and are not probed for it (soak r0071p: a twin that lost
  the same article had its other volumes probed, a dead first volume's lost
  articles first, until the pass's wait ran out, and the stored alts behind
  it were never asked; functional `twincounterpart`, Rust
  `streamrepair::tests::a_byte_identical_duplicate_lends_only_from_its_counterpart`).
  No step requests a par-check that would be skipped because direct unpack
  verified every file (soak r0070p; functional `deadvolumenoparcheck`). A known 7-Zip is known only when
  it is judged unrepairable (tier 3, ordered by its own keys), so for
  failover order that shows only in the audit line; a 7-Zip not known as
  one (no password) is not seen.
  The donor search and its order are not changed. The queue coordinator writes the order every second as
  `DupeFleetOrder` (0 the primary, 1 next, 2, 3, ...) and `DupeFleetPrimary`
  on every copy, and failover takes the first live copy of the same order, so
  the web UI shows exactly what failover will pick; JavaScript never re-ranks.
- **Downloads shows one row per fleet** (`webui/downloads.js`
  `DownloadsUI.buildFleets`, `buildFleetRow`): the primary with a "+N copies"
  toggle, collapsed by default, open or closed remembered per viewer in
  `localStorage` (`DownloadsFleetOpen`, inside try/catch). Opened, every copy
  in `DupeFleetOrder` with its place (primary, next, 2, 3...), its label (twin,
  alt, container, other, locked, unverified, dead, NN% alive) and its state
  (probing…, held donor, held donor (tried), downloading).
- **Probe speed.** The alive share comes from STATs; each request waits at
  most `fleetprobe::PROBE_IO_TIMEOUT_SEC` (5 s; a timeout leaves the article
  unknown, F6); while downloads run the probes take at most half of a
  server's connections (`fleetprobe::probe_share`; with downloads held they
  may take them all) and a grouped fleet no longer pauses the downloads, so
  the primary keeps the rest. Every probe request gets its connection through
  `fleetprobe::probe_connection` (STAT batches and, through
  `fleetprobe::ProbeNntpHost`, BODY reads): moving the probes to the light
  pool of branch `light-pool` (F17) changes that one function. Each copy's
  probe is logged: "Fleet probe of X: N ms, N request(s) sent, N answered (N
  present, N missing), N timed out or failed".

Review fixes (becee83b review):

- **A health failure during another submission's probe** never fails the
  copies still being probed: the failed copy is held as a donor and the
  fleet's refresh decides once the probe is over.
- **A fleet with no live copy left ends**, however its last copy failed
  (health check, post-processing, HealthCheck=Delete, a delete by hand):
  `fleethold::end_fleet_host`, run from the refresh and from the duplicate
  coordinator's completion, moves the held copies to History with their nzbs
  and files: dead ones (nothing alive) FAILURE/HEALTH, the others DELETED/DUPE
  donors (F3).
- **A release resumes only what the hold paused** (`DupeHeldFiles`): files
  the user paused and extra par2 volumes stay paused. A copy held as it was
  added resumes as a fresh copy (every file, then the extra par2 volumes
  paused again unless ParCheck is Force).
- **Exactly one copy downloads**: the primary is decided after a new copy is
  in the queue (`prepost::nzb_added`), not in the duplicate check, which runs
  before it is queued.
- A copy leaving its fleet gets its own priority back (or the user's, set
  while it was held); a copy failover refuses (locked) is never released by
  the refresh, and place 1 ("next") is always the copy failover takes, never
  one being probed, locked or dead; "Found duplicate", "Failing over" and
  "Cancelling download" lines and the Downloads list show no `{{password}}`;
  a copy sharing the primary's folder goes to History without its files
  deleted; copies already added when the program stops during a probe are
  never written back to NzbDir.

Re-review fixes (bde1b0c4 re-review):

- Ending a fleet walks its held copies by id, finding each again before it
  is deleted (a delete can complete inline and, with KeepHistory=0, free the
  copy), and a nested end or refresh of the same key does nothing
  (`fleethold::BusyKey`).
- A copy that shares the primary's folder (compared once resolved, and
  ignoring case on macOS) or that a fleet ends with is marked
  `DupeKeepFiles`: no delete mode cleans its disk.
- The web UI counts `UnpackPassFile` as a password, as the daemon does, so
  "next" and "locked" match it.

Changed expectations (functional): `dropjoin` (backups held in the queue, not
in history, until the primary succeeds), `dropkeepdonor` (the failed copy is
held in the queue as a donor, then DELETED/DUPE), `dropallfail` (both copies
end FAILURE/HEALTH), `dropallfailnonzb` (a held backup needs no nzb-file: it
completes), `dropnzbdir` (every copy queued in front of the item queued before).

## End-to-end fixes (fleet-e2e-6790, 2026-11-23)

A real drop of the Dune copies on the test server (6790, a LAN NNTP proxy
that answers a missing article only after 1.3 to 1.8 s) found these; the
branch `fleet-e2e-fixes` fixes them:

- **B1, the per-copy budget (F7) and a primary that never waits for slow
  copies.** Each copy's STAT check now runs for at most its own 60 s
  (`DonorOptions::posting_budget_ms`); what it measured by then is kept, its
  probe line says it was cut, and the copy carries `DupeAliveCut=yes` (the
  web interface shows "~N% alive (found/asked sampled, cut short)"). Each
  copy is asked several requests at once, each on a connection of its own
  (`DonorOptions::lanes`, `FLEET_PROBE_LANES` = 4), instead of one walker per
  server whose pipeline shrank to one STAT at a time. A grouped fleet adds its
  copies, reads their kinds and archive keys and samples their alive shares at
  once (`fleet_append`, the `grouped` branch); the kind probe takes the copies
  from one queue (no chunk waits for its slowest copy), healthy copies first
  and never one proven dead. As soon as a copy is proven healthy and is the
  easiest to borrow into of the copies probed so far (`pick_lead`), it is
  released as the primary (`fleet_lead_release`) while the others are still
  probed; a copy proven healthy later replaces it only when strictly easier
  to borrow into and only while the primary has downloaded less than
  `FLEET_SWITCH_MAX_BYTES` (512 MiB); otherwise it is just ranked. The nzb
  files of a fleet are parsed in parallel (150 MB of XML for that drop).
- **B2, the older backup pass.** DupeSearch/DupeWatch's "Dupes: checking the
  backups" pass leaves a fleet that stays in Downloads alone
  (`dupesearch_coord::fleet_owns_pick`): it re-sampled every copy after each
  primary change, wrote `DupeAlive=0` over a 17% donor (ranking it under a
  dead copy), demoted picks still being probed and ran for a copy just
  deleted. Its log line says "queued" for a queued backup, not "in history".
- **B3, icons.** The bundled icon subset (`webui/lib/material-symbols-rounded.*`,
  fetched from Google Fonts with the `icon_names` list in its json) lacked
  `chevron_right`, `expand_more` and `folder`, so the fleet toggle showed
  their names as text; they are in it now.
- **B4, logs.** The NzbDir fleet summary names what downloads first
  ("downloading #N; 17 cop(ies): 1 QUEUED, 13 BACKUP, 3 SAME_POSTING") and
  lists the copies over lines of at most 900 bytes instead of one line cut at
  1023 (`scanner::fleet_summary_lines`). B2b: it uses the same words as the
  copies' parameters and the web UI (`scanner::fleet_copy_outcome`): a backup
  under the healthy share is "BACKUP (weak, 29% alive)", DEAD only when none
  of its sampled articles is on the servers; the reply calls a weak copy a
  BACKUP with its share as the reason (`dupesearch_coord::fleet_added_status`),
  and a copy with any alive article is never rounded down to 0%. A grouped
  fleet whose copies are all under DupeMinAlive but not all at 0% keeps them
  as held donors (the best tried first) instead of dropping them as dead; a
  copy a fleet does not queue because none of its copies can complete is
  WEAK with its share, DEAD only at 0% (`fleet_unqueued_status`). "Error reading diskstate ...
  queue/19464" came from the failed-article recheck of a download moved to
  history: it read the article list of a file deleted with the download; it
  now skips a file whose list is gone (`diskstate_format::active_file_info_exists`).
- **B5, "next".** Place 1 (`DupeFleetOrder=1`) goes only to a copy failover
  can take now; while every held copy is still probed, locked or dead the
  places start at 2 (`fleethold::display_places`).
- **F4.** `Health` keeps NZBGet's meaning; the API page documents
  `DupeAlive`, `DupeAliveSample`, `DupeAliveCut`, `DupeProjected`,
  `DupeParked` and the fleet parameters for clients.
- **F11.** C04 and C11 got no inner key because the first article of their
  first volume is gone (430 on the proxy), and the key reader gave up before
  it read the last volume. A set named as RAR volumes is now keyed from its
  last volume's head alone, the first volume's size read from another of its
  articles. C11 lacks its last volume's head too, so it stays unkeyed (never
  a guess). zipfast `map::set_identity` (c825529) is not pinned yet:
  `OPEN ITEM (zipfast)`.
- **A paused server never stalls a probe (F6, F7).** After three failed
  exchanges in a row a server is paused for 30 s, and a check whose only
  server was paused slept through the pause inside the copy's budget. The
  fleet probe sets `DonorOptions::skip_paused`: the paused server's articles
  are unreached at once, so a copy no server answered is unverified (never
  dead). A sample the pause cut short counts as cut (`DonorHealthResult::paused`,
  `DupeAliveCut`): it needs ten real answers to settle, so a copy is never
  called dead on the few 430s it got before the pause. The background health
  check asks such a copy once more after the pause, within the fleet's
  deadline, while the primary downloads; the second check replaces the first
  only when it measured at least as many articles.
- **Ten STATs could not tell 0% from 2%.** A copy whose first ten sampled
  articles are all missing gets 30 more within its budget
  (`DonorOptions::dead_extra`) before it is called dead, and carries
  `DupeAliveSample` ("dead (0/40 sampled)").

Review fixes (76a80014 review):

- The backup pass skips only real fleets: a `dupes:` key alone is what
  DupeSearch writes onto every download it searches, so it also needs a
  fleet's own marks, its rank (`DupeFleet`), its membership
  (`DupeFleetMember=yes`, written when a fleet adds the copy and never cleared,
  so a restart in the middle of a probe keeps it) or the probe's `DupeProbing`,
  on itself or on a queued copy of its key (`pick_fleet_marked`). A plain
  `DupeHeld` is no fleet mark: the duplicate check holds ordinary DupeSearch
  backups too. Ordinary searched downloads keep their retry and re-ranks,
  with a held backup as well (functional `watchsearchedkey`).
- The 512 MiB switch guard reads the per-article counters
  (`leader_downloaded_bytes`): the finished-file sizes stay 0 for a single
  big file until it completes.
- A cut copy leads early only with at least ten answers; an early leader that
  fails its health check or is deleted during the probe hands the lead to the
  next healthy probed copy at once; the reply names a leader only when it
  succeeded (any copy of the fleet that finished during the probe), else says
  why nothing downloads; the probe's findings are written onto a copy in
  history only when its primary's success filed it or it succeeded itself
  (`fleet_history_writable`), and no copy in history keeps a hold or probe mark.
- The kind probe skips only a copy proven 0% alive: a weak donor under
  DupeMinAlive still gets its kind, lock and inner key
  (`kind_probe_skips`), so a locked one is never failed over to; its
  workers wait for the health check while only 0% copies are left, since
  the check after a pause can still find one alive.
- `DupeAliveCut=no` replaces an early leader's `yes` once a full check
  measured its sample. A fleet copy in history that the user deleted or
  that failed is not reported as added. A fleet owns its picks for the
  backup pass only while it is open (`fleet_pick_owned`): a fleet that
  ended with every copy in history is searched by DupeSearch again.
- An early primary that finished downloading or is in post-processing is
  never held again for an easier copy (`fleet_leader_switchable`); the
  easier copy is only ranked.
- A check the fleet's own deadline cut counts as cut, like one its copy's
  budget cut. The check after a pause waits until no server is paused (within
  the fleet's deadline) and does not hold the fleet check lock meanwhile; a
  pause another walker set after a walker looked is not slept through either
  (`DonorServer::ask_opts`).
- The icon subset is pinned (`revision`, `sha256`, `font_size`, checked by
  `fleet-downloads.js`) and `docs/rust-migration/dependency-sources.json`
  records its new bytes; the NzbDir summary never cuts a UTF-8 character.

## Failover continues the extraction (failover-continue, 2026-11-25)

The goal: when the primary dies part way and a twin or an alt of the same
video can take over, the extraction that runs carries on where it is. The
release is never downloaded or extracted again from its first byte, and
nothing before the frontier is fetched from the backup (see the limits for
what is still read twice).

How: the download that extracts stays the one that downloads. What it lost
from its frontier to the end is lent by the backup, which stays held (fleet)
or in history and is never downloaded as a whole:

- a twin (proven: its par2 file list agrees, or sampled articles at the same
  positions are byte-identical) lends its articles one for one through the
  article fallback;
- a copy that only shares the file names and article layout is never taken
  for a twin for a header article (the first and last articles of a file, and
  the last eighth of one of 8 or more): a re-RAR has the same names and
  layout, and other header bytes. Such an article, failed while TwinCheck may
  still prove the copy, is held up to 20 s for the proof instead of failed
  (TwinCheck is nudged at once), then lent by a proven twin or left to stream
  repair, the dead volume path and par2. OPEN ITEM (an exception to the twin
  rule, for the spec owner): a middle article of such a copy is still lent
  while TwinCheck has no verdict either way, checked by par2 afterwards;
  holding those too lost every borrow from duplicates without par2, which
  TwinCheck cannot sample. A copy TwinCheck found not to be a twin lends
  nothing one for one;
- an alt (another stored container, RAR 1.5-4 or RAR5, other volume and
  article sizes, or AES with the password from its nzb) lends the bytes of the
  video inside through the payload map (`ContentMapper::build_map_with_tls`):
  every dead volume to the end of the set is rebuilt around the borrowed bytes
  and handed to direct unpack as it is borrowed.

What made a dead tail fail before, now fixed:

- After the first borrow run checked the backup's video against the
  download's own bytes, later runs had nothing of the download's own around a
  hole to compare (the rest of the set is dead), so the backup was refused as
  "content identity not confirmed". A backup confirmed once now stays
  confirmed for that download, for its video only, only when no check of
  that run found it different, for the payload size it was made for, and
  never for an encrypted download (its check cannot tell bytes apart)
  (`postproc::dead_volume_donor_confirmed`, keyed by the backup's NZBID;
  `CrossPackRepairSession::set_donor_known_same`); a check that compares in
  full and differs still refuses it. The match itself is the proof: it
  compared the backup's video, reached through the payload map, with the
  download's own bytes at the same video offsets (a video of the download's
  exact size), the kind of proof the intake's `DupeInner` digests give. So it
  carries over whatever the backup's label, unless a label says it holds
  another video (TwinCheck `other`, or the intake's `DupeVideo=different`): a
  `container` copy (par2 checksums differ, nothing read the video inside both
  copies) is an alt once its video matched (F9). The match is recorded on the
  backup as `DupeLiveVideo=same:<NZBID>` and TwinCheck is nudged; while that
  download is its primary, TwinCheck labels a `container` backup an `alt`:
  "B is an alt of A (another container, the same video inside: a live borrow
  matched its video bytes with the download's own)" (`twin::live_alt`). A
  copy with no kind yet keeps none (it may be a twin whose sample is still
  pending). A later check that compares in full and differs takes the
  evidence back with the match, so TwinCheck labels the copy `container`
  again; a pack merge or split drops it too. The match also keeps the
  download from failing over before direct unpack starts (the queue treats a
  matched backup as lending, `queuecoord::borrow_underway_or_video_confirmed`):
  on a fast, otherwise idle 6790 the XB primary fell under its critical health
  just as direct rename finished and failed over although its backup's video
  had matched. On #715 the carry-over still
  needed a twin/alt label,
  and the real XB copy 05 on 6790 (an AES RAR5 alt labelled `container`)
  lent only the first dead volume before every later one was refused.
- A download is kept to borrow its lost parts from a backup only while that backup is a
  verified lender (a proven twin, an alt, the intake's `DupeVideo=same` on both copies, `DupeLiveVideo`, or a
  dead-volume donor whose video check passed). On a backup whose video is not verified yet
  (`container`, a fleet's `borrowable` kind) the keep lasts `queuecoord::UNVERIFIED_KEEP_SECS`
  (60 s) from the keep or the last article borrowed, or while a borrow from it is under way up
  to `UNVERIFIED_KEEP_BORROWING_SECS` (600 s), then the download fails over. A backup none of
  whose sampled articles exists on any server in two repair runs cannot lend
  (`postproc::dead_volume_donor_gone`), and a splice no repair run takes up within an hour is
  given up. Soak r0012 kept a primary 43 minutes on a `container` backup that lent nothing, and its
  extraction then waited for ever; `keepnolender` covers both.
- A dead volume's headers are rebuilt from a sibling; the nearest sibling may
  have lost its own end block (the volume the primary died in). A sibling laid
  out alike whose headers and tail all arrived is taken instead.
- A dead last RAR5 volume: rar 7 pads middle volumes to their size behind a
  quick-open record, so a sibling's tail is longer than the last volume's end
  block. par2's length of the last volume is matched against the bare end
  block too (`deadvolume::plan_with_last`).
- Donor articles one borrow run, a check or the next run fetched moments ago
  are served from memory in a batch instead of being fetched again
  (`streamrepair_coord::plan_prefetch`, for borrow, check and whole-volume
  batches; batched articles are kept apart from the archive headers so a long
  borrow never pushes those out). The memory is bounded (64 articles and 48 MB
  each for batched articles and for header singles,
  120 s, checked whenever a repair run fetches or ends), so on a large set this narrows
  refetches rather than ruling them out; the process-wide body cache of
  nntp-rs is meant to close the rest. The fetch cost line counts articles
  served from memory (`taken from memory`) apart from what the network
  served; the article-use line's `needed again` counts articles a member's
  cache dropped and needed again, which come from memory while it holds them
  (the 4 "fetched again" of the 6790 XB run A50 were all served from memory:
  each pass's batch requests were its wave and read articles less those).
- A copy whose files TwinCheck proved different (`container`, `other`, a
  near twin, or `alt` unless its samples found the same files cut into other
  article sizes) is never compared or copied as whole files (the whole-file
  pass compared such a copy's volume with a damaged volume of about its size):
  container bytes of alts never match. Fleet kinds alone prove nothing of the
  files (a repost in other article sizes is `borrowable` too), so those
  copies keep the whole-file pass, which samples before it copies.

### Compressed backups restart near the frontier (zipfast 5d16110f, 2026-11-26)

A backup whose video is compressed (RAR5 methods 1-5, with or without AES;
7z LZMA2) has no byte of the video at a fixed place, so it used to fail the
download over: the backup was downloaded and extracted from its first byte.
Now zipfast restarts its decoder near the frontier (`rust/src/restartlend.rs`,
`map::open_at` with `Seed::HeldPlaintext`, then `complete_rar5` or
`complete_lzma2`):

- the backup's member map is built from its header articles; the member of
  the video's size is planned at the first missing byte less 256 KiB;
- RAR5: only the packed bytes from the estimated position less a 2 MiB search
  region to the member's end are fetched (the search widens once to a
  guarded restart's reach when none is found); the download's own output
  before the frontier fills the decoder's window. Under AES the key is derived
  once from the member's salt and the password the backup's nzb carries, and
  the packed bytes are decrypted on the way (the block before the first one
  fetched is the IV);
- LZMA2: the chunk headers are walked from the folder's start up to the bytes
  the restart fetches (a walk is the only proof of where chunks start, so each
  article before them is read once), then the folder from the restart chunk
  to its end (`FetchFrom` and `NeedMore` handled); the download's output is
  the dictionary. zipfast decodes that rest in one buffer, so a rest over
  768 MB packed and unpacked falls back;
- before anything is lent, the decoded output is proven by the member's
  CRC32 or BLAKE2sp digest (keyed under RAR5 `-hp`/`-p`, streamed across
  the download's own prefix before the restart and the decoded rest so `-htb`
  restarts directly at wire cost too), or for a genuinely hashless member by
  par2 (`restartlend::Proof`):
  - backup par2 plus overlap: the alt's own `.par2` verifies every packed
    byte read (both the header slices read while mapping and every packed
    slice fed to the decoder), the RAR5 restart uses `Seed::HeldPlaintext {
    strict: true }` (widening once to `Seed::Checked` up to 16 MiB dict),
    LZMA2 is refused under backup-only par2, and at least 16 KiB of varied
    output decoded again before the frontier matches the download's own;
  - target par2: decoupled from `LiveParRepair=yes`, loads `.par2` directly
    from the destination directory (refusing dead-volume scratch files and
    splices) and pre-verifies every touched slice in memory (intact disk
    bytes + donor overlay + any verified sibling container end-block) BEFORE
    writing a byte to disk;
  - with none of these, lending is refused (`no integrity proof covers the
    decoded output`) in both `restartlend` and whole-archive decompression
    (`failcont_m3htb`, `failcont_m3htbnone`, `failcont_nocrc_bp`,
    `failcont_nocrc_tp`, `failcont_nocrc_none`, `restartlend` unit tests).
  The decoded rest is kept in a scratch file beside the download and mapped as
  a bare file by `ContentMapper::build_map_with_tls`, so the dead-volume
  borrow lends the video's bytes from it exactly as from a stored alt. Each
  restart is tried once per download and backup set; later borrow runs lend
  from the same scratch file.

7zAES over LZMA2 restarts the same way (zipfast #352): the chunk headers are
walked through the password (`Lzma2IndexBuilder::for_folder_decrypted`), the
restart's packed bytes are fetched from an AES block boundary and decrypted
with the 16 bytes in front of them as the CBC IV (the folder's own IV at its
start); a restart point before the bytes first fetched is fetched from the
block before its own (`failcont_lzma2aes`, `restartlend` unit tests with 1 and
6 MiB blocks). `failcont_lzma2aes` restarts at 7.2 MB of 15 (frontier 7.5 MB)
and decodes only the rest; it still serves B whole (ratio 1.500,
`farm-val-2c678cd5-179598036350dh`), as plain LZMA2 does: its video-like
payload is stored in 64 KiB chunks, so every article before the fetch holds a
chunk header the walk must read once.

A coder with no restart point inside the member (RAR 1.5-4 compressed: every
block after the first codes its Huffman tables as deltas of the ones before,
so no block decodes without its predecessors; ZIP Deflate, 7z BZip2/PPMd/...),
a later member of a RAR solid stream or a member without a CRC32 is refused
with its reason, and the download fails over as before.

A splice (soak r0046) does not read a compressed copy known to miss articles
(`DupeAlive` under 1000 per mille, from the fleet probe or the articles a parked
copy downloaded, or a `DupeAliveSample` with fewer present than answered): a restart decodes from the frontier to the
end, so one lost article past it stops the restart after its fetch has been
paid. Such a copy labelled `unborrowable` (it lends by no range) is skipped before
its headers are read ("Skipping copy ... for the splice"), unless the splice is
already filled and waits for a copy's checksum (its headers give that without a
restart); one of unknown packing that turns out compressed while it is mapped is
not restarted. A compressed copy with no missing articles measured still restarts
(`failcont_paesm3`; `failcont_paesm3damaged` checks the skip). The measurement
does not say where the missing articles lie, so this is a heuristic: a copy
whose only holes lie before the frontier is skipped too, though its restart
would have run to the end (OPEN ITEM: the fleet probe would have to record the
positions of the articles it found missing).

zipfast #288's `fill_lost` is not used: no RustyGet path holds plaintext for a
lost range of a feed-decoded member that is not the repaired volume's own
bytes (repairs patch packed bytes, which a stored layer reads once more and a
compressed one must decode anyway). It becomes useful once a compressed 7z
download's dead tail can take an alt's plaintext (OPEN ITEM: stream repair maps
no compressed target). #289's `set_open_iv` and `FeedKeys` are not needed
either: an AES twin's articles swap in one for one (nothing before the
frontier is read, `failcont_aestwin`), and a restart derives its key once.
#291 (`replace_placed_links`) and #286 (`restart_from_first_volume`) stay off:
RustyGet always starts a RAR set at its first volume, and 7z extraction keeps
7-Zip's refusal of a link placed over a link. #292 (`keep_broken`,
`attempt_continued_members`) stays off.

When the backup cannot continue a running extraction, the download fails
over as before, and the log says why first: "Backup B cannot continue the
extraction of A: <reason>; failing over starts it from its first byte"
(its video failed the check, it cannot be restarted near the frontier with
zipfast's reason, live borrowing off, nothing showing it is the same video).

### A weak primary continues at its frontier (frontiercut)

The fleet's weak-primary switch (#724) failed a weak primary over to a held
alt of the same video while little of it came, which threw away what the
primary had downloaded and extracted and fetched it again from the alt. When
the primary's extraction runs and the alt can lend live (stored, AES store,
or compressed where zipfast restarts), the switch now cuts the primary at its
frontier instead (`rust/src/frontiercut.rs`): every data article it has not
fetched yet is answered "not found" at once, without a server, its remaining
volumes go dead, and the alt lends them from the frontier to the end
(failover-continue). The log says "Continuing A at its frontier from alt B".
A cut primary is kept by the dead-download, health and par-damage checks while
the alt can lend; one the alt turns out unable to lend (a check finds its
video different, or its restart is refused) fails over as before.

Tests: functional `failcont_{twin,alt,aes}{25,50,90}` (the primary dies at
25, 50 and 90% of its data), `failcont_fleet{twin,alt,aes}` (the backup held
in the queue by its fleet), `failcont_twinlabel` (a twin known only from
TwinCheck's label), `failcont_othervideo` (another video labelled
`container` never lends a byte), `failcont_aescontainer` (the 6790 XB case:
an AES RAR5 alt with the password only in its nzb, labelled `container`, lends
ten dead tail volumes and the holes, and ends labelled `alt`), `failcont_compressed` (a backup a fleet
labelled unborrowable: the clean fallback), `failcont_rar5m3` and
`failcont_rar5m3aes` (a RAR5 -m3 alt, plain and with `-hp`, restarted near
the frontier), `failcont_lzma2` and `failcont_lzma2aes` (a 7z LZMA2 alt, plain and
7zAES), `failcont_norestart` (a 7z
BZip2 alt: no restart point, the fallback with its reason), `failcont_aestwin`
(an AES download with an AES twin) and `failcont_aesalt` (an AES download
with an AES alt: the fallback, see the limits), and `weakswitch{alt,aes,m3}`
(a weak fleet primary continued at its frontier from a stored, AES or -m3
alt; the bytes fetched stay under what a switch from zero costs).
Each continuing scenario checks the movie's bytes, that direct unpack of the
primary succeeded and was used (never cancelled, never run for the backup),
that no data article was fetched twice, that a twin served no article before
the frontier, and that the backup served at most what lies past the frontier
plus its headers and two articles. The fallback scenarios check the release
completes from the backup and, for another video, that nothing was lent.

Limits: an alt whose video the intake did not read (labelled `container`)
must match once, while the download's own bytes still border a hole, before
it lends the rest of the dead tail;
an encrypted download's dead volumes are not rebuilt from an alt, and a
compressed download's dead tail takes no alt's plaintext (OPEN ITEMs, see
"Flip-continue" below; an AES twin lends one for one, and a plain download
takes an AES alt); a compressed alt is
restarted at the download's first missing byte, so scattered holes before the
frontier make it read about whole (still never twice, and the download's
extraction is kept); TwinCheck still reads the download's own par2 index from
the server once more.

### Flip-continue: a primary whose own container cannot take the alt's bytes (2026-11-29)

The user's rule: when a primary dies part way, the copy that takes over continues it, whatever
either copy is packed in ("if it was primary on an encrypted nzb it should be able to flip midway
through to a compressed one"), and nothing is downloaded twice. Failover-continue above keeps the
primary A and rebuilds its dead volumes around the alt B's video bytes. That needs A's container
to be rebuildable from plaintext, which it is not when A is encrypted (`-p`, `-hp`) or
compressed; and a dead last volume of a RAR 1.5-4 A needed the whole file's checksum. Before
this work every such A failed over and B was downloaded whole: measured on the farm (x86_64,
15 MB movie, A dying at 50 %, 90 % for the RAR4 case; rg-farm job
`farm-val-dc85ca72-1795948248mw3p`, each scenario's `ratio=`), downloaded / movie size:

| scenario | A (primary) | B (alt) | before | after |
|---|---|---|---|---|
| `failcont_paesstore` | RAR5 store, `-p` (AES data, plain headers) | RAR 1.5-4 store | 1.500 | 1.080 (phase 2b, splice) |
| `failcont_paesm3` | RAR5 store, `-p` | RAR5 `-m3` | 1.502 | 1.209 (phase 2c, splice from a restart) |
| `failcont_hpstore` | RAR5 store, `-hp` | RAR 1.5-4 store | 1.500 | 1.053 (phase 2a, splice) |
| `failcont_aesalt` | RAR5 store, `-hp` | RAR5 store, `-hp`, other password | 1.500 | 1.033 (phase 2a, splice) |
| `failcont_m3store` | RAR5 `-m3` | RAR 1.5-4 store | 1.500 | 1.053 (phase 2a, splice; 1.253 before zipfast emitted the decoded output at the stop) |
| `failcont_rar4last` | RAR 1.5-4 store, last volume dead | RAR 1.5-4 store | 1.900 | 1.080 (phase 2a, splice at the dead volume once the end block in front of it is rebuilt; 1.113 before) |

(`failcont_alt50`, a stored A and a stored B, is 1.053 for reference: B serves only what lies
past the frontier, plus its headers. The phase 2a "after" ratios: rg-farm job
`farm-val-22b06729-1795953206jitf`, x86_64; `failcont_rar4last` 1.080: `farm-val-b54470eb-1795977642clti`.)

**What can avoid fetching anything twice, per combination.** A keeps everything it extracted
up to its frontier F in every row; the question is only what B must serve.

| B (alt) | B must serve | refetch avoided |
|---|---|---|
| stored, plain or AES with its password (RAR 1.5-4, RAR5, 7z Copy, ZIP store) | its packed bytes for video `F..end`, its headers (and the AES block before F) | yes: about `1 - F` of B |
| compressed with a restart point (RAR5 methods 1-5 with or without AES; 7z LZMA2, plain or 7zAES) | from F's packed position less zipfast's search region (RAR5, 2 MiB) or the chunk headers before F and the folder from the restart chunk (LZMA2), to the end (`restartlend`) | yes, but a few MB over `1 - F` (RAR5) and every article holding a chunk header before F once (LZMA2) |
| compressed without a restart point (RAR 1.5-4 LZ/PPMd, ZIP Deflate, 7z BZip2/PPMd, a later member of a solid stream) | the whole member: its decoder state at F comes only from decoding its packed bytes before F, which are not output and cannot be computed from A's output | no for B: B is fetched whole (A is still never fetched again). The minimum here: RAR 1.5-4 has no sound restart point (its tables after the first block are deltas), so zipfast refuses one |
| encrypted without a password | nothing: it cannot lend | the fallback as before |

A copy holding another video (`other`) is no alt and never lends; a `container` copy lends only
once its video matched the download's (failover-continue above).

Decoding B from its start while skipping the articles whose output A already holds is
impossible for any compressed B (solid or not): B's packed bytes before F are its decoder's
input, not output, so A's output never stands in for them; a restart seeded with A's output (the
rows above) is the only way to skip them. A's own side:

| A (primary) | how B's bytes get in | phase |
|---|---|---|
| stored plain (RAR5, RAR 1.5-4), middle volumes | its dead volumes rebuilt around them (failover-continue) | done |
| RAR5, a middle volume on disk that lost its header article | its headers, quick-open copy and end header rebuilt exactly from a sibling by zipfast (`rar5::rebuild_volume_headers`, #345: volume number, locator, split flags, data size, part CRC32 and with `-htb` BLAKE2sp), its holes borrowed, and the volume written back over its file byte for byte, so par verification finds it whole; with `-htb` no stand-in can be handed to direct unpack, and the volume is written back all the same (`headlostvolumehtb`). A dead last volume's exact frame (the whole file's hash) is not rebuilt this way yet: OPEN ITEM | done |
| raw split (`.001`, ...) or split 7-Zip (Copy), a middle volume lost whole | the volume is taken as long as the first one (zipfast `derive_uniform_split` confirms the geometry; a 7z by its start header's archive length) and borrowed whole (`presize_dead_split_pieces`; soak r0045 c12, c08) | done |
| 7-Zip (Copy), the article holding the end header lost (soak c08, c11) | the end header, and the LZMA-packed header it points to, are read from a duplicate holding the same archive (posted again as a split, or stored in another container) and written in only when the download's own CRC32s prove them: the end header's in the start header, the packed header's in the end header (`borrow_lost_seven_zip_ends`); then the set maps and borrows as usual. A header byte the download lacks in a volume the repair may not write (no repair target), the end header's or the packed header's, gives up at once instead of asking every copy again, as a header structure not read here does after the first copy; a file made for a lost split volume of that set is removed again when the set ends up borrowing nothing, and its job keeps it as a file of which nothing arrived (unit tests `seven_zip_end_give_up_tests`). zipfast reads and checks the start and end headers (`zipfast::sevenzip::header`, #356: `StartHeader::parse` with its StartHeaderCRC, `check_next_header`, and `verify_next_header` decoding a borrowed packed header, checking its CRC32 and parsing it; only a header it verifies whole is written). An encrypted (`-mhe`) header is borrowed with the download's NZB password (`verify_next_header_with_password`, proven by the CRC32 its 7zAES folder keeps; `lost7zendmhe`). When the password does not decrypt a copy's packed header (the end header proven by its CRC32), nothing is written and that copy (by its queued nzb, not its name: a fleet's copies often share one) is not asked again while the download is in the queue. Once it fails on the download's own packed header, or on two copies whose own start headers state the download's next header (so their bytes at the headers are the download's; a re-packed alt under another 7zAES salt and IV fails under the right password too and does not count), the set's encrypted headers are given up: said once in the log as "wrong password, or the header is damaged" (without the password), and no copy is asked. The memo goes with the rest of what was found of the download's donors (it leaves the queue, starts over, or its direct unpack ends, also at a fleet hold's stop: then a later pass asks each copy once more), and a password set again is tried afresh (`lost7zendmhewrong`, unit tests in `seven_zip_end_give_up_tests`). OPEN ITEM: a stored 7z's encrypted headers in dead RAR volumes are not borrowed (the nested dead-volume map takes no password). OPEN ITEM: a password that is not UTF-8 borrows no encrypted header (zipfast's `verify_next_header_with_password` takes `&str`). A packed header whose coder or size zipfast does not decode gives up after the first copy. OPEN ITEM (zipfast#357): zipfast reports a malformed catalogue the same way before and after the decoded header's CRC32 is checked, so such a copy is passed over and the next one asked. The content map still walks the 7z catalogue with RustyGet's own reader: OPEN ITEM (needs zipfast to hand back the catalogue's folders, coders and 7zAES parameters). A 7z (or another stored archive) in RAR volumes that lost a whole outer volume: the dead-volume rebuild maps on through the archive to the video (`ContentMapper::compose_nested_over_gaps`), so the dead volume's bytes are borrowed from a twin's or alt's video where the archive stores it and the volume is rebuilt (soak c11, `nested7zdeadouter`). Limits: the archive is read only once every volume is in (its end header or central directory lies in the last one), so nothing is rebuilt while the set still downloads; when a stored 7-Zip's headers lie in a dead volume (always so in a dead last volume: its end header closes the archive), the set waits for a duplicate holding the same archive (a twin, or an alt posted as 7z volumes of another size or stored in another container): the end header and the packed header are borrowed into the dead volume's scratch file as above, proven by the download's own CRC32s, then the archive maps to the video and the dead volumes are borrowed and rebuilt (`NestedHeaderWait`; `nested7zdeadlast`, `nested7zdeadlastrar`, `nested7zdeadlastother`, unit tests in `seven_zip_end_give_up_tests`); a header byte in no volume of the map gives up at once and the scratch files go. A dead last volume needs par2's length, as any dead last volume. A ZIP's central directory in a dead volume is not borrowed yet, and a dead volume that also holds other bytes that are not the video's (another file the archive stores) is not rebuilt, with the rest of its set (OPEN ITEM: borrow such a set's other dead volumes) | done |
| RAR 1.5-4 stored, dead last volume | payload splice, at the dead volume: the volume in front of it, which lost its data's end and its end block, gets the data borrowed and the block rebuilt by zipfast (`rar5::rebuild_rar4_volume_tail`, #353: its flags from an intact neighbour, its volume number from its name, its data CRC32 read from the volume once the data is whole; `deadvolume::restore_tail`), so extraction reads through it (`.partNN.rar` names only: stream repair's tail rebuilds do not read `.rar`/`.rNN` sets yet, OPEN ITEM). Rebuilding the dead last volume itself needs the whole file's CRC32 in its header; `ContainerRebuilder` rebuilds RAR5 headers only (`HeaderGap::NotRar5`), so that stays an OPEN ITEM (zipfast) | 2 |
| RAR5 AES stored, `-p` | payload splice (below). A container rebuild was evaluated (option a: zipfast `ContainerRebuilder` encrypts held output into A's CBC stream): possible for the data, but a dead last volume needs A's keyed whole-file hash and the frame code would copy crypt records; it gives nothing the splice does not | 2 |
| RAR5 `-hp` | payload splice. A container rebuild is impossible today: every encrypted header has a random IV and would have to be encrypted again (`Missing::Header(HeaderGap::Encrypted)` in zipfast). Holes in its data are borrowed into it in place with the nzb's password (the borrowed video encrypted into its CBC stream), also in a volume whose encrypted end block lies in a hole (its member headers decrypted and checked are enough; the end block itself stays for par2: OPEN ITEM, zipfast, rebuild an encrypted RAR5 end block) and around one volume whose headers were lost (that volume's place in the cipher stream is what the others leave; it stays for par2): soak r0046 c05, `xcrypt_hpendblock`, `xcrypt_hpheadlost` (`xcrypt_hptarget` the plain case) | 2 |
| compressed (RAR5, RAR 1.5-4, 7z) | payload splice only: compressed data cannot be computed from plaintext. A's frontier is where its decoder stopped (its first unrepaired hole); packed bytes A downloaded past that hole are lost to it | 2 |

Earlier work: branch `handover-keep-held` (d3e49731, never merged) kept a failed copy's
persistent partial for its duplicates and counted the backup's articles `ContainerRebuilder`
could rebuild from it (the "flip": B becomes the download, its articles before F computed
locally). It is not taken up: it needs B's whole container (a compressed B has no rebuildable
articles, so it needs the splice anyway), a final AES block's random padding found per article,
and B extracted from its first byte again. The splice below needs none of that.

**Payload splice (phase 2, option b).** The level everything above already shares is the video
file itself, so the splice works there and A's container is never rebuilt:

1. A's direct unpack keeps its output when the download ends inside a member: a dead volume ends
   the zipfast session with `MissingVolume`, and the member's retained artifact
   (`ArtifactAftermath::RetainProvisional`) holds the output to F (`produced_extent`). Instead of
   discarding it, the extraction copies it into a splice file of the member's size beside the
   volumes (local disk only) and holds the job (the queue keeps A, as for a dead volume being
   borrowed).
2. That file is the repair target: a bare file whose bytes before F are A's own plaintext and
   whose hole is `F..end` (plus any hole before F). The cross-pack repair fills it from B through
   the one payload map, `ContentMapper::build_map_with_tls` (B stored or AES: range reads; B
   compressed: `restartlend`'s scratch file, mapped as a bare file, restarted at F with A's
   output as the window). Nothing new maps B.
3. Proof before anything is published: the repair's same-video check compares B's video with A's
   own output around F. That output is plaintext, so the check now tells bytes apart also when A
   is encrypted or compressed (the container-level check cannot); and the joined file's CRC32
   must equal B's member CRC32 where B's headers carry one (zipfast checks the keyed hash of an
   AES B through `restartlend`) or A's where A's own headers carry it; a member hashed with
   BLAKE2sp only is checked by that hash instead. With no whole-file hash from either copy the
   splice is refused. A mismatch drops the splice file and A fails over as before, with the
   reason logged.
4. The joined file is published as A's directly unpacked member; post-processing uses it as for
   a set with borrowed volumes (A's par2 check is not asked to vouch for dead volumes). The log
   says "Spliced the video of Backup B into Primary A at <F> (<bytes> from the backup)".

The persistent direct unpack (Linux, stored RAR5 plain or `-p`, RAR 1.5-4 stored) uses
`PartialFile::abandon_tail(supplied checks)` to end an interrupted member at its committed output
and streams B's plaintext directly into the same `PartialFile` (and inode) via
`PartialFileSink` / `PartialFile::fill_from`, verified in place by `poll_verify` without re-reading
the prefix or re-extracting (`restarts = 0`). Completed holed members (where direct unpack read past
skippable holes before repairs gave up) likewise splice in place through `PartialFileSink` without
leaving the persistent path.

Phases: 1 the design, the scenarios and their baseline; 2a the splice on the progressive path
from a stored B (done: `failcont_hpstore`, `failcont_aesalt`, `failcont_m3store`,
`failcont_rar4last`); 2b the splice on the persistent path (done: `failcont_paesstore`); 2c a
restartable compressed B (done: `failcont_paesm3`): the splice run restarts B's RAR5 or LZMA2
decoder near the frontier (`restartlend`, the download's own output before it as the window; the
splice download owns the restart as a dead-volume download does) and never decompresses B whole,
which the fallback would download anyway.

How 2a runs: post-processing finds the dead volumes not repaired and, when the download has
other copies, keeps the extraction thread instead of abandoning it (`direct_unpack_abandon_for_splice`).
The volumes it waited on answer missing, so the session stops inside the member; the extraction
copies the member's output to its frontier into the splice file (`splice_member`) and waits
(`VolumeFeed::splice`). Post-processing takes the job back and runs a stream repair whose only
target is that bare file (`run_splice`); the cross-pack session fills it through the one payload
map and, once it is whole, checks it against the CRC32 the donor's member header records
(zipfast `MemberMap::member_check_by_size`, keyed under RAR5 AES with the donor's password; `prove_whole`). Only a
match moves the file into place as the directly unpacked member (a copy whose headers give no
check, unread or keyed with a password it does not carry, leaves the check to the next copy's
headers; the matching copy is recorded as an alt, `DupeLiveVideo=same:<id>`); post-processing then sets the par
result to success ("verified the video spliced from an alt"). Any failure drops the file and
A fails over as before. The splice belongs to A's own post-processing, before any failover: no
copy waits on it, and a copy its fleet holds (`fleethold::hold_host` stops the held copy's
extraction, which `has_active_dupe` does not count) never starts one; held while one waits, its
extraction ends, the wait ends as cancelled and the splice file is dropped; a repair run already
filling it stops at its next check (`direct_unpack_splice_dropped`), so a promoted backup is not
kept waiting (`promotedbackupholes`). The splice file has its own name (`movie.rgsplice.mkv`),
never a member's: one a crash left behind is removed when the copy splices again. OPEN ITEM: the frontier file is not kept for a held
copy that is released again later; it extracts from its start then.

OPEN ITEMs: rows not marked done still fail over and download B whole, with nothing of A fetched
twice (a compressed A's frontier is
the output its decoder settled at the stop: zipfast emits every whole block decoded, short of a
filter still open, instead of its last 4 MiB emit); the
splice restores one file: it is refused when the alt's set holds other files too, but a download
whose lost volumes hold files after the video that the alt does not pack is not told apart (the
lost headers are the only record of them); a compressed A's packed bytes past its first hole are
not used (zipfast `FeedDecoder` can skip a RAR5 hole with held output, `fill_lost`, not wired
into direct unpack).

Tests: `failcont_{paesstore,paesm3,hpstore,m3store,rar4last,lzma2aes,splicelivepar,splicelivepar_slow,splicedeadslow}` and `failcont_aesalt` (each reports `ratio=`, the bytes
fetched from A and B over the movie's size). A combination not continued yet asserts the
fallback (the movie byte-identical, nothing of A or B fetched twice, the ratio at most
`1 + die` and a little for headers); once continued (`FLIP_CONTINUE`
in the harness) it asserts what every continuing scenario does: A's direct unpack used, no
failover, B serving at most what lies past the frontier plus its headers and a few articles (a
restart: its search region).

Live splice protection & frontier cut (`#810` Parts 1–2, `#811`): once held damaged volumes of
an unrebuildable set — or, once every data file has arrived (`pending_data_files == 0`), any
remaining held volumes that live repair could not fill — fail to lend and par2 cannot cover them,
`LiveRepairRunner::splice_live` waits for direct unpack to finish reading past skippable holes
into `wait_repaired` when applicable, then starts the splice live during the download (`pp_work=0`,
live PAR uninterrupted) and cuts the primary's remaining archive volumes via `frontiercut::cut_for_splice`
so slow dead articles are dropped. `direct_unpack_splice_in_progress_or_placed` and
`splice_covers_lost_articles` protect active and placed splices against premature health,
dead-download, dupe-probe, par-damage, and failover aborts, while `should_skip_straggler_restart`
and `known_missing_everywhere` short-circuits bound repeated asks for articles already 430 on every
server. Part 2 (`#810`) eliminates redundant splice disk I/O across both unpack paths: `SpliceLedger`
maintains 1 MiB prefix CRC32 checkpoints and a 256 KiB RAM tail window for `restartlend` and
`prove_whole`, `place_file` moves completed outputs in O(1) via `std::fs::rename` on the same
filesystem, and `PartialFileSink` splices Linux persistent `PartialFile`s in place via
`abandon_tail` + `fill_from`. Remaining OPEN ITEMs: live split ZIP local-header splice (`#812`)
and direct BLAKE2sp verification (`#817`).

### Every donor asked at once (2026-11-29)

Soak r0071p ended in a par repair after the download: stream repair asked its donors one at a
time, in donor order, and each question took about 22 s, so the 60 s `DupeStreamTimeout` ran out
before the alts behind the twin were asked. Measured on the soak's servers: a missing article
costs each real provider 0.4 to 0.55 s (xsnews about 2.4 s) per `430`, and pipelining does not
help (30 pipelined STATs of missing articles took 12 to 16 s, xsnews 57 s); the five servers
asked in turn give 3.5 to 5 s, so most of the 22 s was the wait for the one connection each
provider has, held by the download and by fleet kind probes (44 s and 21 s ones ran at the same
time). Probe lines now carry that split ("N s waiting for a connection, answered in M s").

Each repair run now asks every donor at once (`donorrace.rs`, `streamrepair_coord::race_donors`),
the first 12 in donor order, a thread each: whether it still exists (the dead-copy sample it was
asked one at a time before) and, for a copy with the download's own files, whether it still has
the articles over the holes (STAT on every server, each level at once, beside the dead check; an
article found present counts at once). The donors that answered with the data are served
first, but only within a band of the donor order (`race_band`): twins, a band of their own
(AGENTS.md: twins first; until 2026-11-30 they shared the next band, so an alt that answered
first could rank ahead of a twin still out), then the other copies that lend by range (copies
labelled the same video, stored and encrypted stored copies) up to the kept backup, then the
range copies behind it, then copies of an unknown packing, then compressed
ones, then the ones whose video already failed the dead-volume check. Within a band: an article
over the holes present, then answered with nothing to ask (another packing), then not answered
yet or could not tell, then every article over the holes gone, then dead; each in donor order.
A donor that answered waits for the ones ahead of it at most 1.5 s, then the STATs still open
are cancelled. Only presence is asked, so a losing donor downloads nothing. Nothing is recorded
as missing everywhere from these answers (nntp-rs folds a `451` into them; only a `430` from
every server is proof). A donor still out takes its same-bytes turn after the cross-packing
pass (when holes are left). One already found with an article over the holes lends at once,
alive for that run (its unfinished check never feeds the dead-volume decision); otherwise its
dead check, still running, is waited for (up to 30 s from the race's start) instead of started
again. Each pass after a yield asks again and cancels the earlier race's STATs, keeping the
dead checks it finished.
A batched first or last volume article answered gone from every server counts as donor activity
for the stream-repair watchdog when its answer arrives, not when the reader reaches it in order
behind a slower article (headlessdonorfirst: the watchdog idled to its 10 s limit in 10 of 32
runs on main and 20 of 32 with the race; with arrival counting at most 6 s in 32 of 32). The run logs "Asked N copies at once in S s: ...; serving order: ...".

Tests: Rust `donorrace::tests::*`, `streamrepair_coord::tests::a_donor_that_answers_first_is_promoted_only_within_its_band`;
functional `slowtwin` (a twin first in donor order with none of its articles left, five servers
each answering a missing article after 2 s, two stored alts with the data): the first alt lends
3 s after the repair starts, 21 s before (the twin's dead check alone took 19 s), and the second
alt serves no byte (farm runs `farm-val-c7dfdd86`, before, and `farm-val-87ad6f7b`, after).

### A twin that lost the holes too never holds up the alts (2026-11-30)

Soaks r0075p and r0078p left holes to a par repair after the download: the twin, first in
donor order, had lost its own copy of the holes (its whole last volume), and the repair spent
`DupeStreamTimeout` on it before the alts that held the video were asked. Four things changed:

- A twin lends one for one, in the same-bytes pass: it is never cross-packed while the
  download's volumes all arrived (a dead volume of the download, also one a live run tried
  before, still borrows from it through the cross-packing pass, and so does a splice). Before,
  the pass swept the twin's volume headers and asked its lost articles of every server again.
- A proven twin's file (the same par2 file list, or TwinCheck's `twin`) is not probed for its
  identity before it lends: its counterpart is the download's file.
- A donor whose articles over the holes the race found gone everywhere, or left without an
  answer (questions cancelled when the race settled, or no server could say), takes its
  pass of the copies that lend by range or of a packing not known yet, and before the copies
  read only extracted whole (compressed ones, or ones whose video failed a check), when holes
  are left (`donorrace::ready_for_passes`): a twin whose question was only cancelled still comes
  before a copy decompressed whole. Before, a cancelled question counted as an answer and the
  donor went first.
- Each donor has its own time budget: when nothing was recovered for `DupeStreamTimeout` and
  another donor follows in the run (in its pass, or a later pass of the run), the repair moves
  on ("Moving on from duplicate X: nothing recovered from it for N seconds (option
  DupeStreamTimeout)") instead of ending the run. The last donor still ends the run as before.

A copy with other par2 files (another container, its video not verified) is never compared
container byte for container byte with the download: one with other par2 files and no `twin`
label is cross-packed only.

Tests: Rust `donorrace::tests::*` (`ready_for_passes`),
`streamrepair_coord::tests::a_stalled_donor_gives_way_only_when_another_follows`; functional
`failcont_twindeadlast` (a RAR5 store set losing two articles of its last volume, a twin that
lost that whole volume, an alt of unknown packing behind it, a RAR 1.5-4 repack with its own
par2 files, five servers answering a missing article after 3 s): the alt lends 2 s after the
repair starts, 5 s before; the twin is neither cross-packed nor probed, the repack is never
compared (farm runs `farm-val-a3fe108e`, before, and `farm-val-62242531`, after).

### Repair and donor probes outrank fleet probes and bulk downloads (#823, 2026-11-30)

When a provider has one connection, `nntp-rs` `Priority::Next` (0) beats `Repair` (1), `Ahead` (2) and
`Bulk` (3), and `Work::Light` previously borrowed idle download slots even while `Next` or `Repair`
requests were waiting. Fleet and kind probes (`fleetprobe::PROBE_HOST`, `dupeprobe::probe_checkout_work`,
`dupesearch_coord::donor_exchange_work`, and `articlefetcher::LIGHT_HOST`) previously used
`Priority::Next`, queueing repair traffic (`NativeNntpHost` and `donorrace::ask_keys`, both at
`Priority::Repair`) behind concurrent kind probes.

- Live repair reads (`articlefetcher::NativeNntpHost::shared_work`), live repair single-article light
  header reads (`articlefetcher::REPAIR_LIGHT_HOST` at `(Work::Light, Priority::Next)`), and
  donor race STATs (`donorrace::ask_keys_work`) now rank at `Priority::Next`.
- Fleet and kind probes (`fleetprobe::PROBE_HOST`, `dupeprobe`, `dupesearch_coord`, `LIGHT_HOST`)
  now use `Priority::Ahead` so they stay ahead of `Bulk` downloads without starving `Next` / repair,
  and `pooled_donor_exchange` releases its connection between `stat_many` and each per-body check so
  waiting urgent repair traffic can preempt between bodies.
- `nntp-rs` (`28aa6b05`) yields `Work::Light` download-slot borrowing on saturated / 1-connection
  servers while stricter `Next` / `Repair` waiters exist, arms `WaitTicket` for urgent `Work::Light`
  (`Next` / `Repair`) callers, ranks `stat_staggered` / `stat_many` waiters via `WaitTicket`, and
  aborts orphaned staggered STAT tasks on early hit or cancellation.

Tests: Rust unit tests in `fleetprobe::tests`, `dupeprobe::tests`, `dupesearch_coord::tests`,
`donorrace::tests`, and `articlefetcher::tests`; functional `failcont_repairprio` (`Server1.Connections=1`,
`LightConnections=0`, 12 concurrent fleet probes: `max_wait <= 1.0 s`, `pp_work=0`).

## Done when (acceptance tests)

| Done when | Test |
|---|---|
| Dropping 3+ copies of one release creates a single fleet: one item downloading, the others labelled TWIN / borrowable alt / non-borrowable alt in Downloads. | functional `dropnzbdir` (NzbDir drop of 5 copies plus an exact copy: one primary, every other copy DupeKey `dupes:…`, DupeScore > 0, the partly alive copy `DupeKind=twin`, the dead ones `DupeAlive=0`); web UI `tests/webui/dupe-group.js` "suffixed copies form one fleet" |
| After the primary succeeds, the other copies go to history as DELETED/DUPE, and nothing re-downloads. | functional `dropnzbdir` (one SUCCESS, the other copies DELETED/DUPE, no article tried by any backup), `dropjoin` |
| Dropping copies of two different releases at once creates two fleets. | functional `dropnzbdir` (second release, its own key and one SUCCESS); web UI `dupe-group.js` "two releases form two fleets"; Rust `scanner::tests::nzbdir_copies_of_one_release_form_one_fleet` |
| A partially alive copy (for example 19 of 40 sampled articles) stays queued as a low-priority donor with its alive % shown. It is not marked FAILURE/HEALTH, and the primary borrows from it. | functional `dropnzbdir` (19 of 30 alive: DELETED/DUPE with its DupeAlive, labelled a twin by TwinCheck, the primary recovers its 2 missing articles from it); `dropkeepdonor` (a tried copy that fails its health check is kept as a donor, DELETED/DUPE, not FAILURE/HEALTH) |
| A copy with nothing alive is labelled dead, stays in history with its nzb, and is never deleted. | functional `dropnzbdir` (`DupeAlive=0`, nzb-file still in NzbDir), `dropkeepdonor` (`DupeParked` near 0, nzb-file kept) |
| Exact duplicate files are dropped before upload. | web UI `dupe-group.js` "exact duplicate files are dropped before upload"; functional `dropnzbdir` (the exact copy in NzbDir is SAME_POSTING, not added) |
| With the checkbox off, or with Force on, behaviour is exactly as today. | web UI `dupe-group.js` "box off or Force on: every file on its own, as before"; functional `dropjoin` (`DupeJoin=no` and DupeMode FORCE copies keep no DupeKey and each downloads) |
| Web UI tests cover the grouping (suffix stripping, two releases, a single file, a user-supplied DupeKey). | `tests/webui/dupe-group.js`; Playwright `tests/webui/drop-fleet.js` (the Add dialog's preview, box on by default, box off and Force as plain appends, two releases as two fleets; Downloads: one primary, twin, alt and unverified backups, projected health; History: donors never FAILURE/HEALTH, DELETED/DUPE after the primary succeeds; no console errors) |
| The NzbDir scanner treats files of one release in one scan pass as one fleet. | functional `dropnzbdir`; Rust `scanner::tests::nzbdir_copies_of_one_release_form_one_fleet` |
| Items with no DupeKey and the same normalized name join one group, whatever added them. | functional `dropjoin`, `dropjoinrestart` (keyless copies already queued join once after a restart; the sequel stays apart); Rust `dupecoord::tests::group_scores_follow_the_order_copies_came` |
| A group goes to the front of the queue, and each backup sends at most about 1 to 2 MB during intake. | functional `dropnzbdir` (queue order with an item queued before the drop; nserv request log: bytes served per backup copy at most 2 MB, borrowed articles included), `dropjoin` (the joined copy moves in front of an item queued before it); Rust `dupesearch_coord::tests::grouped_fleets_sample_alive_by_stat_only` |
| The shown health is the one a copy was judged on. | functional `dropkeepdonor` (Health above 90%, DupeProjected under 10%) |
| F6: a copy whose checks timed out is unverified, never dead. | Rust `dupesearch_nzb::tests::timeouts_leave_a_fleet_copy_unverified`; functional `fleettimeoutunverified` |
| F7: the check budget is per copy. | Rust `dupesearch_coord::tests::grouped_fleets_check_each_copy_for_a_minute` |
| F8: encrypted headers are read with the nzb's password. | Rust `dupesearch_coord::tests::fleet_copies_carry_the_nzb_password`, `donorkind::tests::header_encrypted_rar_with_its_password_is_borrowable_encrypted`; functional `fleetnzbpassword` (RAR5 -hp fixture, password only in the nzb meta: borrowable-encrypted; missing password locked; never DEAD), `fleetencryptedpassword` (needs `rar`) |
| F9: another container shows unverified until the video inside matches. | Rust `twin::tests::par2_differences_alone_never_make_an_alt`, `twin::tests::live_video_match_makes_a_container_an_alt_of_that_download`, `streamrepair_coord::tests::only_a_label_of_another_video_stops_a_confirmation_carrying`; functional `failcont_aescontainer` (a live video match makes the container an alt and lends the whole dead tail); web UI `dupe-group.js` "F9: another container is unverified" |
| F11: alt identity without par2; a header-sized difference is a likely alt, never other. | Rust `twinfields::tests` (same_inner_key: an 11,245-byte shorter video gives no verdict, a difference over 1 MiB is another file), `dupeintake::tests` (inner keys); functional `dropdune` (the shorter bare mkv stays a container) |
| F12: borrowed alt bytes pass a structural check before use. | Rust `streamrepair` test `borrowed_ranges_pass_the_validator_hook` (vidmatch: the right bytes in a CRC-32-covered Cluster are Ok, one bit flipped is Bad, no Tracks is Unknown) |
| F16: every copy stays in Downloads (held, lowest priority, lending) until the primary succeeds or every copy failed; copies show "probing…" at once. | functional `fleetstaysqueued` (all copies queued and probing within seconds, none in History while open, held copies PAUSED at -100, the primary borrows 2 articles from a held copy that never downloads, DELETED/DUPE after success, nzb-files kept), `dropjoin`, `dropkeepdonor`, `dropallfail`, `dropallfailnonzb`; Rust `fleethold::tests`; Playwright `tests/webui/fleet-downloads.js` |
| F16: one collapsible row per fleet, collapsed by default, remembered per viewer, members with label and state. | Playwright `tests/webui/fleet-downloads.js` (light/dark, desktop/phone, no console errors) |
| F16a: members in the daemon's failover order; the UI order is the order failover picks. | Rust `fleethold::tests::failover_order_follows_the_fleet_rules`, `fleethold::tests::a_copy_that_cannot_be_repaired_is_tried_last` (r0023's probed copies); functional `fleetfailoverorder` (deleting the primary releases the copy at place 1, the others move up), `fleetunrepairablelast` (an 80% alive RAR5 -m3 copy with an index only goes after a 70% alive stored alt), `fleetunrepairablelead` (a 98% alive RAR5 -m3 copy with an index only never becomes the primary over a 75% alive stored copy), `fleetfragilelast` (a 90% alive 7-Zip split with an index only goes after a 69% alive bare-split alt), `fleetencrypted7zobfuscated` (an 80% alive encrypted 7-Zip under obfuscated names with an index only, known by its signature, is not judged and goes ahead of a 70% alive stored alt), `forecastwholefirst` (a whole RAR5 -m3 copy, not a bare split with one lost article and nothing to fill it, is the primary: the soak's no_overdownload, every byte served at most 1.25 times the movie, and the data at most 1.15 times it); Rust `streamrepair::dead_volume_fill_tests::a_donor_map_costing_more_than_lending_saves_is_not_read`; Rust `repaircost::tests`, `fleethold::tests::forecast_puts_a_verified_path_first_within_its_tier`; Rust `fleethold::tests::a_copy_that_may_not_borrow_and_has_no_recovery_goes_last_in_its_tier`, `fleethold::tests::par_recovery_is_read_from_the_par2_names`; Rust `dupesearch_coord::tests::a_copy_that_cannot_be_repaired_never_leads`, `donorkind::tests` (the 7-Zip signature under an obfuscated name); Playwright `fleet-downloads.js` (shuffled list, DupeFleetOrder followed) |
| Probe speed: STAT sampling, short timeouts, a bounded share of connections, a log line per copy. | Rust `fleetprobe::tests::probes_take_at_most_half_of_the_connections`, `dupesearch_coord::tests::grouped_fleets_sample_alive_by_stat_only`; functional `fleetstaysqueued` (probe log per copy; the held partial copy is read by BODY at most 8 times in all), `fleettimeoutunverified` |
| Key lock only while adding. | functional `fleetstaysqueued` (a copy sent while the first fleet probes: no KEY_BUSY) |
| Review 1: a health failure during another submission's probe fails no copy being probed. | functional `fleetprobehealthfail` |
| Review 2: a fleet with no live copy ends (par failure, delete by hand). | functional `fleetendnolive`; Rust `fleethold::tests::a_fleet_ends_only_without_a_live_copy` |
| Review 3: a release resumes only what the hold paused. | functional `fleetholdfiles` (a user-paused file and the extra par2 stay paused; a copy held as added resumes with its extra par2 paused) |
| Review 4: a copy with a higher score takes over, exactly one downloads. | functional `fleetholdfiles` |
| Review nits: priority back, "next" only on failover's pick, no password shown, no NzbDir write-back at shutdown. | Rust `fleethold::tests::a_released_copy_keeps_the_users_priority`, `next_is_the_copy_failover_takes`, `scanner::tests` (`fleet_never_ran`); functional `fleetholdfiles`; Playwright `fleet-downloads.js` |
| Re-review 1: ending a fleet survives copies freed inline (KeepHistory=0); a nested end does nothing. | functional `fleetendkeephistory0`; Rust `fleethold::tests::a_busy_key_is_not_entered_twice` |
| Re-review nits: shared folders keep their files; UnpackPassFile counts as a password in the web UI. | Rust `fleethold::tests::shared_folders_are_found`; Playwright `fleet-downloads.js` ("next" with UnpackPassFile) |
| F2b: a lost index par2 is salvaged from a volume's tail. | Rust `twinfields::tests::a_lost_index_is_salvaged_from_a_volume_tail`; functional `fleetsalvage` (two copies with dead indexes: twins, the same salvaged fingerprint, never dead) |
| F11a: keyed checks compare only with keyed ones (zipfast last_volume_identity). | Rust `twinfields::tests::keyed_checks_compare_only_with_keyed`, `twinfields::tests` RAR fixtures |
| F10: the primary is the healthy copy easiest to borrow into. | Rust `dupesearch_coord::tests::the_easiest_copy_leads_unless_its_holes_are_not_covered_live` (unless its holes are not covered live: then a live copy with no holes), `donorkind::tests::primary_ease_orders_bare_stored_compressed_encrypted`, `dupesearch_nzb::tests::the_primary_is_the_healthy_copy_easiest_to_borrow_into`; functional `fleetprimaryease`; functional `dropdune` (the Dune drop in small: stored RAR primary over a healthy header-encrypted RAR5 with the nzb password, twins, repacked and shorter copies as unverified containers, dead copies kept with their nzb, the 1080p release apart) |
| Review 1-2: plain keys keep FAILURE; the last copy standing fails visibly. | functional `dupefailover`, `dupehopeless` (FAILURE/HEALTH again), `dropallfail` |
| Review 3-5: strict joins, no reorder after a restart. | functional `dropjoinstrict`, `dropjoinrestart`; Rust `releasename::tests::copy_suffixes_strip_only_after_a_group_tag`; web UI `dupe-group.js` |
| Review 6-7: the dialog honours paused, auto-category, password, DupeScore; archives are not grouped. | Playwright `drop-fleet.js` ("Add paused", "archives are not grouped"); web UI `dupe-group.js` ("only nzb-files are grouped") |
| Review 8: NzbDir copies are never stranded. | Rust `scanner::tests::nzbdir_copies_of_one_release_form_one_fleet` (`fleet_never_ran`) |
| Review 9: appendfleet returns at once for grouped copies, labels come after. | functional `dropfleetasync`; Playwright `drop-fleet.js` ("13 copies: the dialog closes within 3 s") |
| Review 10 / F15: honest, consistent health; dead only at 0%. | Playwright `drop-fleet.js` (the 17% copy is a donor, "#6 · 17.0% alive", the list and the detail agree) |
| Review C: no password in a key, a log line or a reply; write-back keeps category and priority. | Rust `releasename::tests::an_old_key_with_the_password_is_rebuilt`, `a_password_in_the_name_never_reaches_the_key`, `dupesearch_coord::tests::a_fleet_that_never_ran_keeps_its_uploads_for_the_next_scan`, `scanner::tests::a_kept_priority_is_hidden_and_read_once`; functional `dropjoinrestart` (an old key with the password rebuilt), `droppasswordlogs` (web and NzbDir fleets) |
| The release parser finds the group behind a copy suffix. | Rust `releasename::tests::copy_suffix_never_hides_the_group`; Playwright `release-names.js` |
| The name rule strips only a copy suffix. | Rust `releasename::tests::copy_suffixes_strip_only_after_a_group_tag`; web UI `dupe-group.js` (the same cases) |
| B1: no copy's check exceeds its 60 s; behind a server slow on missing articles the healthy copy downloads within seconds; a cut copy keeps its share. | functional `fleetslowprobe` (nserv `-x 2000`: primary released under 15 s, every probe line at most 61 s, the mostly missing copy cut with `DupeAliveCut`); Rust `dupesearch_nzb::tests::slow_servers_are_asked_in_lanes_within_the_posting_budget`, `dupesearch_coord::tests::the_first_healthy_copy_leads_while_the_others_are_probed`, `a_copy_check_is_cut_only_at_its_budget` |
| B2: after a failover the probe's alive shares and the failover order stay. | functional `fleetfailoverkeepsalive` (a 27% donor keeps its share and its place above the dead copy, no backup pass); Rust `dupesearch_coord::tests::the_backup_pass_leaves_held_fleets_alone` |
| B3: the fleet toggle shows an icon. | Playwright `fleet-downloads.js` ("the toggle shows an icon, not its name": both glyphs in the subset, icon-sized) |
| B4: the NzbDir summary is split, never cut, and names what downloads. | Rust `scanner::tests::a_fleet_summary_is_split_never_cut` |
| B2b: the summary and the reply call weak donors weak, never DEAD; any alive article is never 0%; an all-weak fleet keeps its copies. | Rust `scanner::tests::a_fleet_summary_calls_weak_donors_weak_never_dead`, `dupesearch_nzb::tests::a_copy_with_any_alive_article_is_never_zero_percent`; functional `fleetallweak`, `fleetmostlydead` (WEAK with its share), `fleettimeoutunverified` |
| F2c: the primary downloads before every other queued item, whatever their priority, also after a failover. | Rust `fleethold::tests::the_primary_goes_above_every_queued_priority`; functional `fleetprimaryfirst` (an item at 96 queued: the primary at 97, its own 0 kept, held copies at -100, a failover's new primary raised, its articles fetched first) |
| In Downloads the fleet pill shows the live place ("primary" after a failover), not the probe's rank ("#2"). | Playwright `fleet-downloads.js` ("the primary pill shows its live place, not the probe rank") |
| Probe speed: a copy's reads run at once (its par2 list with its head, its archive key beside them, shared reads once), within the light connections (#703); a read is handed over without a 20 ms poll; recheck probes pipeline their STATs. | functional `fleetprobespeed` (per-copy "Fleet kind probe" times); Rust `dupesearch_coord::tests::a_copy_reads_each_article_once_however_many_ask`, `light_pool::tests::read_slots_hold_the_limit_and_wake_a_waiter`, `dupesearch_nzb::tests::a_fetched_article_is_handed_over_at_once`, `dupeprobe::tests::a_probe_pipelines_its_stats` |
| B5: a copy being probed is never "next". | Rust `fleethold::tests::next_is_the_copy_failover_takes`; functional `fleetslowprobe` |
| F11: a RAR set whose first article is gone is keyed from its last volume. | Rust `dupeintake::tests::a_rar_set_gets_its_key_from_the_last_volume` |
| A paused server never stalls a copy's check; a sample it cut short is never dead on its few answers and is checked again after the pause. | Rust `dupesearch_nzb::tests::a_paused_server_never_stalls_a_fleet_probe`, `dupesearch_coord::tests::a_copy_a_pause_cut_short_is_checked_again_after_it` |
| More samples before "dead". | functional `fleetslowprobe` (`DupeAliveSample` 0/N with N > 10); Playwright `fleet-downloads.js` ("dead (0/40 sampled)") |
| A slow donor first in donor order never holds up the donors behind it: every donor is asked at once, the ones that answered with the data first. | Rust `donorrace::tests::*`; functional `slowtwin` |
| A twin that lost its copy of the holes never holds up the alts: never cross-packed while every volume arrived, a proven twin's file not probed, a donor whose hole articles are gone or unanswered served after the cross-packing pass, each donor its own time budget; another container never compared byte for byte. | Rust `donorrace::tests::*`, `streamrepair_coord::tests::a_stalled_donor_gives_way_only_when_another_follows`; functional `failcont_twindeadlast` |

Run the web UI test with `node tests/webui/dupe-group.js` (plain Node, no
browser, no daemon) and the functional ones with
`python3 tests/functional/dupefallback/harness.py --nzbget build/debug/rustyget --scenario dropnzbdir,dropjoin,dropkeepdonor`.
