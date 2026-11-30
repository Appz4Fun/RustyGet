rustyget (unreleased)
  - Important notes (upgrading):
    - A second SIGINT or SIGTERM while RustyGet is shutting down now ends it
      at once (Ctrl-C twice), instead of being ignored until the shutdown
      finishes. The first one still shuts down cleanly.
    - Without a real password (ControlPassword empty, the stock "tegbzn6789",
      or an address let in by AuthorizedIP), an API call made by a web
      browser (it sends Origin, Referer or Sec-Fetch-* headers) must name this
      computer's address, localhost, ControlIP or a name in the new option
      ControlHostnames (in Host and in X-Forwarded-Host / Forwarded), and must
      show that it comes from RustyGet's own page. Other web sites can no
      longer control RustyGet through your browser, including by DNS
      rebinding. API tools that send none of those headers, such as Sonarr or
      Radarr calling http://rustyget:6789/jsonrpc, work exactly as before.
    - If you open RustyGet in a browser without a password through a host
      name or a reverse proxy (for example nginx's default proxy_pass, which
      sends Host: 127.0.0.1 while the browser is on nzb.example.com), the page
      may now answer 403 and says why: set a password (Settings > Security),
      or add the name to ControlHostnames. A proxy that rewrites Host without
      X-Forwarded-Host can't be told apart from another site behind the same
      proxy, so RustyGet behind a reverse proxy should always have a password.
      X-Forwarded-Host and Forwarded can only make a call stricter (a page
      can set them itself); behind a proxy, list the browser's host name in
      ControlHostnames. Refusals are logged at most once per 10 seconds, with
      a count of the ones suppressed.
    - Known limits without a password: an old browser that sends no
      Sec-Fetch-* headers, or a browser set to send no Referer, can't always
      be told apart from RustyGet's own page. Set a password to be fully
      protected.
    - With no configuration file, "rustyget -s" / "-D" writes
      ~/.config/rustyget/rustyget.conf with a random password, printed once on
      the console (in a container: in docker logs; there it listens on all
      interfaces). "-c <missing file>" creates that file with a warning.
    - A configuration file that exists but can't be read stops RustyGet, as
      before; a file with broken content starts on the defaults for the bad
      lines, with one warning per line.
    - Settings checks every value before saving, backs the file up
      (rustyget.conf.bak-<date>-<time>, the newest 10 and the first kept) and
      asks before removing lines that are not settings.
    - InterDir can be changed with downloads queued: those with nothing on
      disk yet download into the new InterDir, and those already started
      finish in the old one and are still unpacked and moved to their final
      folder (before, they stayed in the old InterDir as if finished there).
    - LiveParRepair has a new default, "auto": every download with par2
      files gets live par2 repair from its index par2 on (the index is
      fetched first when its name is a recognisable par2 name), damaged
      or not. Each article is checked against its
      par2 slice (CRC32 and MD5) and folded into the recovery memory as it
      is written, so a clean download is verified without a par-check in
      post-processing, damage (even late in a large release) is repaired
      while the rest arrives, normally with nothing read back from disk.
      Exceptions: after a crash (or kill) the bytes already written are
      read once, and each read-back line says why; a clean stop writes each
      session's state to QueueDir (livepar-<id>.ckpt) and the restarted
      session carries on from it with nothing read back; damage beyond the recovery blocks prepared up front (up to 16)
      reads the verified data once more; a download whose session waits
      for ParBuffer (held by another job's session, or lowered by memory
      pressure) reads back what it wrote past the pre-session store; a
      release whose par2 blocks need
      more than ParBuffer is repaired in post-processing. "yes" is
      now the same as "auto"; "no" hashes nothing and repairs in
      post-processing.
    - Existing installations keep repairing in post-processing: the
      configuration template of earlier versions wrote "LiveParRepair=no"
      into rustyget.conf, and an explicit "no" is kept. Change it to "auto"
      (Settings > Check and repair > Repair while downloading) to get the new
      behaviour. Only a configuration without the line gets "auto".
    - Direct unpack of a compressed RAR set (-m1 to -m5) no longer gives up
      at a lost article: it waits at that volume until live PAR repairs it,
      then goes on from where it stopped. Before, it failed with "DataHole"
      and post-processing extracted the whole set again after the download.
    - When a volume part of a stored RAR set fails its own check (an article
      with wrong bytes but a good yEnc checksum), direct unpack now reads back
      only the slices live PAR repaired (3.84 MB in a 4 GiB test) instead of
      the whole part (102 MB). Rollback note: the direct unpack state of a job
      interrupted in that window is written in a newer format that an older
      RustyGet refuses; it then extracts that set again from the start.
