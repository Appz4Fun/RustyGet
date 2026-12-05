// Dual progress bars (Download + Extraction) on the main Downloads screen and
// in the download details panel. Offline (details-fixture): committed assets,
// real startup and renderers, synthetic RPC replies; nothing reaches a daemon.
// Usage: node tests/webui/dual-progress.js http://127.0.0.1:17999/
// Optional screenshots: NZBGET_UI_CAPTURE_DIR=/some/dir
const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const path = require('node:path');
const { fixtureURL } = require('./workspace-fixture');
const { installDetailsFixture } = require('./details-fixture');

const MB = 1048576;
const FLEET_KEY = 'dupes:ocean.currents.2025.2160p.web.dl.exmpl';

function splitBytes(prefix, mb) {
  const bytes = Math.round(mb * MB);
  return {
    [prefix + 'Lo']: bytes % 4294967296,
    [prefix + 'Hi']: Math.floor(bytes / 4294967296),
    [prefix + 'MB']: Math.round(mb)
  };
}

function splitUnpack(prefix, mb) {
  const bytes = Math.round(mb * MB);
  return {
    [prefix + 'Lo']: bytes % 4294967296,
    [prefix + 'Hi']: Math.floor(bytes / 4294967296)
  };
}

function params(map) {
  return Object.entries(map).map(([Name, Value]) => ({ Name, Value }));
}

function makeGroup(base, id, name, extra) {
  const g = JSON.parse(JSON.stringify(base));
  return Object.assign(g, {
    NZBID: id, FirstID: id * 10, LastID: id * 10 + 9, Kind: 'NZB', URL: '',
    NZBName: name, NZBNicename: name, NZBFilename: name + '.nzb',
    Category: 'Movies', Status: 'QUEUED', ActiveDownloads: 0,
    MinPriority: 0, MaxPriority: 0, LiveRepairing: false,
    ParStatus: 'NONE', ExParStatus: 'NONE', UnpackStatus: 'NONE',
    MoveStatus: 'NONE', ScriptStatus: 'NONE', DeleteStatus: 'NONE',
    DupeKey: '', DupeScore: 0, DupeMode: 'SCORE',
    SuccessArticles: 0, FailedArticles: 0, Health: 1000, CriticalHealth: 950,
    PostInfoText: 'NONE', PostStageProgress: 0, PostStageTimeSec: 0,
    DirectUnpackStatus: 'NONE', UnpackState: 'QUEUED', UnpackProgress: 0,
    UnpackDoneLo: 0, UnpackDoneHi: 0, UnpackTotalLo: 0, UnpackTotalHi: 0,
    Parameters: params({ '*Unpack:': 'yes' })
  }, extra);
}

function dualProgressQueue(groups) {
  const base = groups[0];
  return [
    // (a) Downloading + DirectUnpack concurrent (> 4 GiB to exercise 64-bit Hi/Lo math)
    makeGroup(base, 101, 'Alpine.Horizon.2025.2160p.WEB-DL.DDP5.1.H.265-EXMPL', {
      Status: 'DOWNLOADING', ActiveDownloads: 16, Category: 'Movies',
      ...splitBytes('FileSize', 4800), ...splitBytes('RemainingSize', 1536), ...splitBytes('PausedSize', 0),
      ...splitBytes('DownloadedSize', 3264),
      DirectUnpackStatus: 'RUNNING', UnpackState: 'RUNNING', UnpackProgress: 620,
      ...splitUnpack('UnpackDone', 2976), ...splitUnpack('UnpackTotal', 4800),
      // held to its direct unpack's speed (UnpackPacing) while the next download gets the connections
      UnpackPaced: true, UnpackPaceRate: 45 * MB, UnpackPaceYield: true
    }),
    // (b) Download at 100% while extraction finishes (UNPACKING)
    makeGroup(base, 102, 'Coastal.Chronicles.S03E04.1080p.BluRay.x264-EXMPL', {
      Status: 'UNPACKING', Category: 'TV',
      ...splitBytes('FileSize', 2400), ...splitBytes('RemainingSize', 0), ...splitBytes('PausedSize', 0),
      ...splitBytes('DownloadedSize', 2400),
      DirectUnpackStatus: 'RUNNING', UnpackState: 'RUNNING', UnpackProgress: 840,
      ...splitUnpack('UnpackDone', 2016), ...splitUnpack('UnpackTotal', 2400),
      PostInfoText: 'Unpacking coastal.s03e04.mkv', PostStageProgress: 840, PostStageTimeSec: 21
    }),
    // (c1) DirectUnpack already finished (100% done) while MOVING (non-unpack PP stage)
    makeGroup(base, 103, 'Solar.Drift.2024.2160p.REMUX.HEVC-EXMPL', {
      Status: 'MOVING', Category: 'Movies',
      ...splitBytes('FileSize', 6400), ...splitBytes('RemainingSize', 0), ...splitBytes('PausedSize', 0),
      ...splitBytes('DownloadedSize', 6400),
      DirectUnpackStatus: 'SUCCESS', UnpackStatus: 'SUCCESS', UnpackState: 'DONE', UnpackProgress: 1000,
      ...splitUnpack('UnpackDone', 6400), ...splitUnpack('UnpackTotal', 6400),
      PostInfoText: 'Moving Solar.Drift.2024', PostStageProgress: 450, PostStageTimeSec: 9
    }),
    // (c2) DirectUnpack aborted -> REPAIRING (after repair)
    makeGroup(base, 104, 'Desert.Echoes.2025.1080p.WEB-DL.x265-EXMPL', {
      Status: 'REPAIRING', Category: 'Movies',
      ...splitBytes('FileSize', 1800), ...splitBytes('RemainingSize', 0), ...splitBytes('PausedSize', 0),
      ...splitBytes('DownloadedSize', 1800),
      DirectUnpackStatus: 'FAILURE', UnpackState: 'QUEUED', UnpackProgress: 0,
      PostInfoText: 'Repairing desert.part12.rar', PostStageProgress: 400, PostStageTimeSec: 12
    }),
    // (d1) Non-archive bare .mkv (UnpackState NONE, UnpackProgress -1)
    makeGroup(base, 105, 'Northern.Lights.2025.2160p.WEB-DL.H.265-EXMPL', {
      Status: 'DOWNLOADING', ActiveDownloads: 8, Category: 'TV',
      ...splitBytes('FileSize', 1200), ...splitBytes('RemainingSize', 360), ...splitBytes('PausedSize', 0),
      ...splitBytes('DownloadedSize', 840),
      DirectUnpackStatus: 'NONE', UnpackState: 'NONE', UnpackProgress: -1
    }),
    // (d2) Partially downloaded & PAUSED (must show 42%, never 100% or NaN%)
    makeGroup(base, 106, 'Mountain.Pass.2024.1080p.BluRay.x264-EXMPL', {
      Status: 'PAUSED', Category: 'Movies',
      ...splitBytes('FileSize', 2000), ...splitBytes('RemainingSize', 1160), ...splitBytes('PausedSize', 1160),
      ...splitBytes('DownloadedSize', 840),
      DirectUnpackStatus: 'RUNNING', UnpackState: 'WAITING', UnpackProgress: 380,
      ...splitUnpack('UnpackDone', 760), ...splitUnpack('UnpackTotal', 2000)
    }),
    // (d3) Fully PAUSED at 0% + Unpack disabled (DISABLED -> off)
    makeGroup(base, 107, 'Harbor.Fog.2023.1080p.WEB-DL-EXMPL', {
      Status: 'PAUSED', Category: 'Movies',
      ...splitBytes('FileSize', 950), ...splitBytes('RemainingSize', 950), ...splitBytes('PausedSize', 950),
      ...splitBytes('DownloadedSize', 0),
      DirectUnpackStatus: 'NONE', UnpackState: 'DISABLED', UnpackProgress: -1,
      Parameters: params({ '*Unpack:': 'no' })
    }),
    // (d4) Terminal extraction failure (FAILED)
    makeGroup(base, 108, 'Cipher.Vault.2025.1080p.WEB-DL-EXMPL', {
      Status: 'PP_QUEUED', Category: 'Movies',
      ...splitBytes('FileSize', 1500), ...splitBytes('RemainingSize', 0), ...splitBytes('PausedSize', 0),
      ...splitBytes('DownloadedSize', 1500),
      DirectUnpackStatus: 'NONE', UnpackStatus: 'PASSWORD', UnpackState: 'FAILED', UnpackProgress: 0
    }),
    // (e) Fleet primary (downloading + DirectUnpack WAITING) + held twin
    makeGroup(base, 109, 'Ocean.Currents.2025.2160p.WEB-DL-EXMPL', {
      Status: 'DOWNLOADING', ActiveDownloads: 4, Category: 'Movies',
      DupeKey: FLEET_KEY, DupeScore: 100,
      ...splitBytes('FileSize', 3200), ...splitBytes('RemainingSize', 2240), ...splitBytes('PausedSize', 0),
      ...splitBytes('DownloadedSize', 960),
      DirectUnpackStatus: 'RUNNING', UnpackState: 'WAITING', UnpackProgress: 250,
      ...splitUnpack('UnpackDone', 800), ...splitUnpack('UnpackTotal', 3200),
      Parameters: params({ '*Unpack:': 'yes', DupeFleetOrder: '0', DupeFleetPrimary: '109', DupeAlive: '99', DupeFleet: '1' })
    }),
    makeGroup(base, 110, 'Ocean.Currents.2025.2160p.WEB-DL-EXMPL_1', {
      Status: 'PAUSED', Category: 'Movies', MaxPriority: -100, MinPriority: -100,
      DupeKey: FLEET_KEY, DupeScore: 95,
      ...splitBytes('FileSize', 3200), ...splitBytes('RemainingSize', 3200), ...splitBytes('PausedSize', 3200),
      DirectUnpackStatus: 'NONE', UnpackState: 'QUEUED', UnpackProgress: 0,
      Parameters: params({ '*Unpack:': 'yes', DupeHeld: 'yes', DupeFleetOrder: '1', DupeFleetPrimary: '109', DupeKind: 'twin', DupeAlive: '98', DupeFleet: '2' })
    })
  ];
}

// Compute WCAG 2.1 contrast ratio in the page for every progress text element.
async function checkProgressContrast(page, selector) {
  return page.evaluate(sel => {
    function parseRGBA(str) {
      const m = /rgba?\((\d+(?:\.\d+)?),\s*(\d+(?:\.\d+)?),\s*(\d+(?:\.\d+)?)(?:,\s*(\d+(?:\.\d+)?))?\)/.exec(str || '');
      if (!m) return null;
      return [parseFloat(m[1]), parseFloat(m[2]), parseFloat(m[3]), m[4] === undefined ? 1 : parseFloat(m[4])];
    }
    function blend(fg, bg) {
      const a = fg[3];
      return [
        fg[0] * a + bg[0] * (1 - a),
        fg[1] * a + bg[1] * (1 - a),
        fg[2] * a + bg[2] * (1 - a),
        1
      ];
    }
    function effectiveBg(el) {
      const stack = [];
      for (let cur = el; cur; cur = cur.parentElement) {
        const c = parseRGBA(getComputedStyle(cur).backgroundColor);
        if (c && c[3] > 0) stack.push(c);
        if (c && c[3] >= 0.999) break;
      }
      let out = [255, 255, 255, 1];
      for (let i = stack.length - 1; i >= 0; i--) out = blend(stack[i], out);
      return out;
    }
    function lum(c) {
      const ch = c.slice(0, 3).map(v => {
        const s = v / 255;
        return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
      });
      return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2];
    }
    function ratio(a, b) {
      const la = lum(a), lb = lum(b);
      return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
    }
    const issues = [];
    for (const el of document.querySelectorAll(sel)) {
      const text = (el.textContent || '').trim();
      if (!text) continue;
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      const cs = getComputedStyle(el);
      const bg = effectiveBg(el);
      const fgRaw = parseRGBA(cs.color);
      if (!fgRaw) continue;
      const fg = blend([fgRaw[0], fgRaw[1], fgRaw[2], fgRaw[3] * parseFloat(cs.opacity || '1')], bg);
      const cr = ratio(fg, bg);
      if (cr < 4.5) {
        issues.push({ text, ratio: Number(cr.toFixed(2)), color: cs.color, bg: bg.slice(0, 3).map(Math.round) });
      }
    }
    return issues;
  }, selector);
}

(async () => {
  const base = fixtureURL(process.argv[2] || 'http://127.0.0.1:17999/');
  const capture = process.env.NZBGET_UI_CAPTURE_DIR;
  const browser = await chromium.launch(process.env.NZBGET_CHROME_CHANNEL === 'none' ? {} : { channel: process.env.NZBGET_CHROME_CHANNEL || 'chrome' })
    .catch(() => chromium.launch());
  const failures = [];
  let cases = 0;

  try {
    for (const theme of ['light', 'dark']) {
      for (const [width, height] of [[1440, 900], [1280, 800], [768, 900], [390, 844], [320, 640]]) {
        const context = await browser.newContext({ viewport: { width, height } });
        await context.addInitScript(t => {
          localStorage.setItem('Theme', t);
          localStorage.setItem('DownloadsRecordsPerPage', '20');
        }, theme);
        const page = await context.newPage();
        const errors = [], writes = [];
        const state = { postPaused: false };
        page.on('pageerror', e => errors.push(e.message));
        page.on('console', m => {
          if (m.type() === 'error' && !/\/favicon\.ico$/.test(m.location().url)) {
            errors.push(m.text() + ' @' + m.location().url);
          }
        });
        await installDetailsFixture(page, base, writes, {
          patchReply: (method, result) => {
            if (method === 'listgroups') return dualProgressQueue(result);
            if (method === 'status') {
              result.PostPaused = state.postPaused;
              result.PostJobCount = 3;
              return result;
            }
            return result;
          }
        });

        await page.goto(base.href);
        await page.locator('#DownloadsTable tbody tr').first().waitFor();
        await page.evaluate(() => document.fonts.ready);

        const tag = `${theme}-${width}`;
        const check = async (label, action) => {
          cases++;
          try { await action(); } catch (error) { failures.push(`${tag}/${label}: ${error.message}`); }
        };

        const rowFor = id => page.locator(`#DownloadsTable tbody tr:has(a[data-nzbid="${id}"])`);

        await check('9 visible rows (fleet folded) with 2 progress bars each and zero NaN', async () => {
          assert.equal(await page.locator('#DownloadsTable tbody tr').count(), 9, '9 rows (fleet 109+110 folded into 1)');
          assert.equal(await page.locator('#DownloadsTable tbody .progress-block.progress-dual').count(), 9);
          assert.equal(await page.locator('#DownloadsTable tbody .progress-lane-download').count(), 9);
          assert.equal(await page.locator('#DownloadsTable tbody .progress-lane-extract').count(), 9);
          const html = await page.locator('#DownloadsTable tbody').innerHTML();
          assert.doesNotMatch(html, /\bNaN\b/i, 'never renders NaN%');
        });

        await check('state (a): concurrent download + DirectUnpack (64-bit >4GiB)', async () => {
          const r = rowFor(101);
          const dl = r.locator('.progress-lane-download');
          const ex = r.locator('.progress-lane-extract');
          assert.match(await dl.innerText(), /Download\s+68%/);
          assert.match(await dl.innerText(), /4\.69 GB · 1\.50 GB/);
          assert.equal(await dl.locator('.progress-track').getAttribute('aria-valuenow'), '68');
          assert.equal(await dl.locator('.progress-fill').evaluate(e => e.style.width), '68%');
          assert(await dl.evaluate(e => e.classList.contains('is-dl-active')));

          assert.match(await ex.innerText(), /Extract\s+62%/);
          assert.match(await ex.innerText(), /direct · 2\.91 GB/);
          assert.equal(await ex.locator('.progress-track').getAttribute('aria-valuenow'), '62');
          assert.equal(await ex.locator('.progress-fill').evaluate(e => e.style.width), '62%');
          assert(await ex.evaluate(e => e.classList.contains('is-extract-active')));
        });

        await check('state (a): paced to unpack badge, bar note and tooltip (UnpackPacing)', async () => {
          const r = rowFor(101);
          const badge = r.locator('.dl-unpack-paced');
          assert.equal(await badge.count(), 1);
          assert.equal((await badge.innerText()).trim(), 'paced to unpack (45.0 MB/s)');
          assert.match(await badge.getAttribute('title'), /next download in the queue gets the connections.*not slow/);
          const dl = r.locator('.progress-lane-download');
          assert.match(await dl.innerText(), /paced to unpack \(45\.0 MB\/s\)/);
          // nothing else is paced
          assert.equal(await page.locator('#DownloadsTable .dl-unpack-paced').count(), 1);
        });

        await check('state (b): download 100% while UNPACKING catches up', async () => {
          const r = rowFor(102);
          const dl = r.locator('.progress-lane-download');
          const ex = r.locator('.progress-lane-extract');
          assert.match(await dl.innerText(), /Download\s+100%/);
          assert.match(await dl.innerText(), /2\.34 GB/);
          assert(await dl.evaluate(e => e.classList.contains('is-dl-done')));
          assert.match(await ex.innerText(), /Extract\s+84%/);
          assert.match(await ex.innerText(), /1\.97 GB \/ 2\.34 GB/);
          assert(await ex.evaluate(e => e.classList.contains('is-extract-active')));
        });

        await check('state (c1): DirectUnpack DONE during MOVING preserves Extract 100% and surfaces Moving %', async () => {
          const r = rowFor(103);
          assert.match(await r.locator('.progress-lane-download').innerText(), /Download\s+100%/);
          const ex = r.locator('.progress-lane-extract');
          assert.match(await ex.innerText(), /Extract\s+100%/);
          assert.match(await ex.innerText(), /6\.25 GB · done/);
          assert(await ex.evaluate(e => e.classList.contains('is-extract-done')));
          assert.match(await r.locator('.label-inline').innerText(), /Moving Solar\.Drift\.2024 · 45%/);
        });

        await check('state (c2): DirectUnpack aborted -> REPAIRING shows after repair (amber) + Repairing %', async () => {
          const r = rowFor(104);
          assert.match(await r.locator('.progress-lane-download').innerText(), /Download\s+100%/);
          const ex = r.locator('.progress-lane-extract');
          assert.match(await ex.innerText(), /Extract\s+0%/);
          assert.match(await ex.innerText(), /after repair/);
          assert(await ex.evaluate(e => e.classList.contains('is-paused')));
          assert.match(await r.locator('.label-inline').innerText(), /Repairing desert\.part12\.rar · 40%/);
        });

        await check('state (d1): non-archive bare .mkv shows no archive without misleading 0%', async () => {
          const r = rowFor(105);
          assert.match(await r.locator('.progress-lane-download').innerText(), /Download\s+70%/);
          const ex = r.locator('.progress-lane-extract');
          const txt = await ex.innerText();
          assert.match(txt, /Extract/);
          assert.match(txt, /no archive/);
          assert.doesNotMatch(txt, /0%/, 'N/A extract lane omits misleading 0%');
          assert(await ex.evaluate(e => e.classList.contains('is-na')));
          assert.equal(await ex.locator('.progress-track').getAttribute('aria-valuenow'), null);
          assert.equal(await ex.locator('.progress-track').getAttribute('aria-valuetext'), 'No archive to extract');
        });

        await check('state (d2-d4): partial paused (42%), 0% paused + off, and terminal FAILED', async () => {
          const r106 = rowFor(106);
          assert.match(await r106.locator('.progress-lane-download').innerText(), /Download\s+42%/);
          assert(await r106.locator('.progress-lane-download').evaluate(e => e.classList.contains('is-paused')));
          assert.match(await r106.locator('.progress-lane-extract').innerText(), /Extract\s+38%[\s\S]*paused/);
          assert(await r106.locator('.progress-lane-extract').evaluate(e => e.classList.contains('is-paused')));

          const r107 = rowFor(107);
          assert.match(await r107.locator('.progress-lane-download').innerText(), /Download\s+0%/);
          assert.match(await r107.locator('.progress-lane-extract').innerText(), /Extract[\s\S]*off/);
          assert.doesNotMatch(await r107.locator('.progress-lane-extract').innerText(), /0%/);
          assert(await r107.locator('.progress-lane-extract').evaluate(e => e.classList.contains('is-na')));

          const r108 = rowFor(108);
          assert.match(await r108.locator('.progress-lane-download').innerText(), /Download\s+100%/);
          assert.match(await r108.locator('.progress-lane-extract').innerText(), /Extract\s+0%[\s\S]*failed/);
          assert(await r108.locator('.progress-lane-extract').evaluate(e => e.classList.contains('is-failed')));
        });

        // Capture clean full-window screenshot before interactive clicks scroll or hover rows
        if (capture && (width === 1440 || width === 390)) {
          await page.mouse.move(0, 0);
          await page.evaluate(() => {
            window.scrollTo(0, 0);
            document.querySelectorAll('#DownloadsTab, #MainTabContent, .tab-content').forEach(el => { el.scrollTop = 0; });
          });
          await page.waitForTimeout(300);
          const layout = width >= 768 ? 'desktop' : 'phone';
          await page.screenshot({
            path: path.join(capture, `dual-progress-${layout}-${theme}-${width}.jpg`),
            type: 'jpeg',
            quality: 90
          });
        }

        await check('state (e): fleet row tracks primary and expands without sub-row bars', async () => {
          const r109 = rowFor(109);
          assert.match(await r109.locator('.progress-lane-download').innerText(), /Download\s+30%/);
          assert.match(await r109.locator('.progress-lane-extract').innerText(), /Extract\s+25%[\s\S]*waiting/);
          assert(await r109.locator('.progress-lane-extract').evaluate(e => e.classList.contains('is-extract-waiting')));
          const toggle = r109.locator(`a.fleet-toggle[data-fleet-key="${FLEET_KEY}"]`);
          await toggle.click();
          await r109.locator('.fleet-sublist .fleet-sub').first().waitFor();
          assert.equal(await r109.locator('.fleet-sublist .progress-dual').count(), 0);
          await toggle.click();
          await page.waitForFunction(() => !document.querySelector('#DownloadsTable .fleet-sublist'));
        });

        await check('geometry: aligned 6px tracks, no clipping, no horizontal page scroll', async () => {
          assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false,
            'no horizontal page scroll');
          const geom = await page.locator('#DownloadsTable tbody .progress-block.progress-dual').evaluateAll(blocks =>
            blocks.map(b => {
              const dl = b.querySelector('.progress-lane-download .progress-track').getBoundingClientRect();
              const ex = b.querySelector('.progress-lane-extract .progress-track').getBoundingClientRect();
              return {
                dlW: Math.round(dl.width), exW: Math.round(ex.width),
                dlH: Math.round(dl.height), exH: Math.round(ex.height),
                leftDiff: Math.abs(dl.left - ex.left),
                gap: ex.top - dl.bottom
              };
            })
          );
          for (const g of geom) {
            assert(g.dlW >= 120 && g.exW >= 120, `track width too narrow: ${JSON.stringify(g)}`);
            assert.equal(g.dlH, 6, `download track must be 6px (got ${g.dlH})`);
            assert.equal(g.exH, 6, `extract track must be 6px (got ${g.exH})`);
            assert(g.leftDiff <= 1, `tracks misaligned horizontally: ${JSON.stringify(g)}`);
            assert(g.gap > 0, `tracks overlap vertically: ${JSON.stringify(g)}`);
          }
          if (width >= 768) {
            assert.equal(await page.locator('#DownloadsTable thead tr').first().locator('th').count(), 8,
              'desktop keeps 8 columns');
          }
        });

        await check('WCAG AA contrast >= 4.5:1 (normal and checked row)', async () => {
          const issues = await checkProgressContrast(page,
            '#DownloadsTable .progress-label, #DownloadsTable .progress-pct, #DownloadsTable .progress-meta, #DownloadsTable .progress-eta');
          assert.deepEqual(issues, [], `contrast failures: ${JSON.stringify(issues)}`);
          // Also check contrast on a selected/checked row (--accent-soft background)
          await rowFor(101).locator('.check').click();
          await rowFor(104).locator('.check').click();
          await rowFor(108).locator('.check').click();
          const checkedIssues = await checkProgressContrast(page,
            '#DownloadsTable tr.checked .progress-label, #DownloadsTable tr.checked .progress-pct, #DownloadsTable tr.checked .progress-meta');
          assert.deepEqual(checkedIssues, [], `checked-row contrast failures: ${JSON.stringify(checkedIssues)}`);
          await rowFor(101).locator('.check').click();
          await rowFor(104).locator('.check').click();
          await rowFor(108).locator('.check').click();
        });

        await check('post-paused switches active UNPACKING extract bar to amber paused', async () => {
          state.postPaused = true;
          await page.evaluate(() => Refresher.update());
          await page.waitForFunction(() => {
            const r = document.querySelector('#DownloadsTable tbody tr a[data-nzbid="102"]');
            const ex = r && r.closest('tr').querySelector('.progress-lane-extract');
            return ex && ex.classList.contains('is-paused');
          }, null, { timeout: 5000 });
          assert.match(await rowFor(102).locator('.progress-lane-extract').innerText(), /Extract\s+84%[\s\S]*paused/);
          state.postPaused = false;
          await page.evaluate(() => Refresher.update());
          await page.waitForFunction(() => {
            const r = document.querySelector('#DownloadsTable tbody tr a[data-nzbid="102"]');
            const ex = r && r.closest('tr').querySelector('.progress-lane-extract');
            return ex && ex.classList.contains('is-extract-active');
          }, null, { timeout: 5000 });
        });

        await check('details side panel mirrors compact 4px dual bars', async () => {
          await page.locator('#DownloadsTable tbody a[data-nzbid="101"]').first().click();
          const panel = page.locator('#DownloadsEditDialog');
          await panel.waitFor({ state: 'visible' });
          await page.waitForTimeout(200);
          const dual = panel.locator('#DownloadsEdit_Summary .details-progress-dual');
          assert.equal(await dual.count(), 1);
          assert.match(await dual.locator('.details-progress-lane-download').innerText(), /Download\s+68%/);
          assert.match(await dual.locator('.details-progress-lane-extract').innerText(), /Extract\s+62% · direct/);
          const heights = await dual.locator('.details-progress').evaluateAll(els => els.map(e => Math.round(e.getBoundingClientRect().height)));
          assert.deepEqual(heights, [4, 4]);
          const panelContrast = await checkProgressContrast(page,
            '#DownloadsEdit_Summary .details-progress-label, #DownloadsEdit_Summary .details-progress-val');
          assert.deepEqual(panelContrast, [], `details panel contrast failures: ${JSON.stringify(panelContrast)}`);
          await panel.locator('.close').first().click();
          await panel.waitFor({ state: 'hidden' });
        });

        await check('legacy RPC fallback when UnpackState/UnpackProgress are absent', async () => {
          const res = await page.evaluate(() => {
            const mk = extra => Object.assign({
              Kind: 'NZB', Status: 'QUEUED', FileSizeMB: 1000, RemainingSizeMB: 1000, PausedSizeMB: 0,
              UnpackStatus: 'NONE', PostStageProgress: 0, Parameters: [{ Name: '*Unpack:', Value: 'yes' }]
            }, extra);
            return {
              url: DownloadsUI.extractProgress(mk({ Kind: 'URL', Status: 'FETCHING' })),
              disabled: DownloadsUI.extractProgress(mk({ Parameters: [{ Name: '*Unpack:', Value: 'no' }] })),
              done: DownloadsUI.extractProgress(mk({ Status: 'MOVING', UnpackStatus: 'SUCCESS' })),
              failed: DownloadsUI.extractProgress(mk({ Status: 'PP_QUEUED', UnpackStatus: 'FAILURE' })),
              unpacking: DownloadsUI.extractProgress(mk({ Status: 'UNPACKING', PostStageProgress: 520 })),
              queued: DownloadsUI.extractProgress(mk({ Status: 'QUEUED' })),
              pausedZero: DownloadsUI.downloadProgress(mk({ Status: 'PAUSED', PausedSizeMB: 1000 })),
              pausedPart: DownloadsUI.downloadProgress(mk({ Status: 'PAUSED', RemainingSizeMB: 580, PausedSizeMB: 580 }))
            };
          });
          assert.equal(res.url.na, true);
          assert.equal(res.url.statusText, 'n/a');
          assert.equal(res.disabled.na, true);
          assert.equal(res.disabled.statusText, 'off');
          assert.equal(res.done.percent, 100);
          assert.equal(res.done.cls, 'is-extract-done');
          assert.equal(res.failed.cls, 'is-failed');
          assert.equal(res.unpacking.percent, 52);
          assert.equal(res.unpacking.cls, 'is-extract-active');
          assert.equal(res.queued.percent, 0);
          assert.equal(res.pausedZero.percent, 0);
          assert.equal(res.pausedPart.percent, 42);
        });

        await check('64-bit >4GiB boundary with paused par2 never shows negative remaining, and 0% QS stays idle', async () => {
          const res = await page.evaluate(() => {
            const GiB = 1073741824;
            const split = (prefix, gib) => {
              const bytes = Math.round(gib * GiB);
              return {
                [prefix + 'Hi']: Math.floor(bytes / 4294967296),
                [prefix + 'Lo']: bytes % 4294967296,
                [prefix + 'MB']: Math.floor(bytes / 1048576)
              };
            };
            const remux = Object.assign({
              NZBID: 901, Kind: 'NZB', Status: 'DOWNLOADING', ActiveDownloads: 16,
              FileCount: 80, RemainingFileCount: 9, RemainingParCount: 8,
              TotalArticles: 100000, SuccessArticles: 90000, FailedArticles: 0,
              Health: 1000, CriticalHealth: 950, ServerStats: [],
              UnpackStatus: 'NONE', DirectUnpackStatus: 'RUNNING', UnpackState: 'RUNNING', UnpackProgress: 960,
              PostStageProgress: 0, Parameters: [{ Name: '*Unpack:', Value: 'yes' }]
            }, split('FileSize', 74), split('RemainingSize', 8.1), split('PausedSize', 7.4));
            const leftStr = DownloadsUI.formatRemaining(remux);
            const dl = DownloadsUI.downloadProgress(remux, '74.0 GB', leftStr);
            const tableHtml = DownloadsUI.buildProgress(remux, '74.0 GB', leftStr, '18s');
            const summaryHtml = DetailsPanel.summary(remux, 'DownloadsEdit');
            const qs = Object.assign({
              Kind: 'NZB', Status: 'QS_EXECUTING', ActiveDownloads: 0,
              UnpackStatus: 'NONE', DirectUnpackStatus: 'NONE', UnpackState: 'QUEUED', UnpackProgress: 0,
              PostStageProgress: 0, Parameters: [{ Name: '*Unpack:', Value: 'yes' }]
            }, split('FileSize', 2), split('RemainingSize', 2), split('PausedSize', 0));
            const qsDl = DownloadsUI.downloadProgress(qs);
            return { leftStr, metaText: dl.metaText, percent: dl.percent, tableHtml, summaryHtml, qsCls: qsDl.cls, qsPct: qsDl.percent };
          });
          assert.equal(res.leftStr, '716 MB');
          assert.equal(res.percent, 99);
          assert.equal(res.metaText, '74.0 GB · 716 MB');
          assert.match(res.tableHtml, /74\.0 GB · 716 MB/);
          assert.doesNotMatch(res.tableHtml, /-\d/);
          assert.match(res.summaryHtml, /716 MB left/);
          assert.doesNotMatch(res.summaryHtml, /-\d/);
          assert.equal(res.qsPct, 0);
          assert.equal(res.qsCls, 'is-idle');
        });

        await check('no console or page errors', async () => assert.deepEqual(errors, []));
        console.log(`${tag}: ok`);
        await context.close();
      }
    }
  } finally {
    await browser.close();
  }

  if (failures.length) {
    throw new Error(`${failures.length} failure(s) of ${cases} checks:\n` + failures.join('\n'));
  }
  console.log(`Dual progress checks (${cases}): PASS`);
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
