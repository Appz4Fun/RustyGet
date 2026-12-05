// Download and history details open as a side panel beside the list, show the
// dupe fleet, and fit without scrolling on a desktop window. Offline: committed
// assets, real startup and renderers, synthetic RPC replies; writes intercepted.
const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const path = require('node:path');
const { fixtureURL } = require('./workspace-fixture');
const { installDetailsFixture } = require('./details-fixture');

(async () => {
  const base = fixtureURL(process.argv[2] || 'http://127.0.0.1:17999/');
  const browser = await chromium.launch(process.env.NZBGET_CHROME_CHANNEL === 'none' ? {} : { channel: process.env.NZBGET_CHROME_CHANNEL || 'chrome' })
    .catch(() => chromium.launch());
  const failures = [];
  const capture = process.env.NZBGET_UI_CAPTURE_DIR;
  try {
    for (const theme of ['light', 'dark']) for (const [width, height] of [[1440, 900], [1280, 800], [768, 1024], [390, 844], [320, 640]]) {
      const context = await browser.newContext({ viewport: { width, height } });
      await context.addInitScript(t => localStorage.setItem('Theme', t), theme);
      const page = await context.newPage();
      const errors = [], writes = [];
      const fixture = {};
      page.on('pageerror', e => errors.push(e.message));
      await installDetailsFixture(page, base, writes, fixture);
      await page.goto(base.href);
      await page.locator('#DownloadsTable tbody tr').first().waitFor();
      // late-reply checks wait until the page has run a held reply's callback
      await page.evaluate(() => {
        window.__rpcHandled = [];
        const call = RPC.call;
        RPC.call = function(method, params, done, ...rest) {
          if (typeof done !== 'function') return call.call(this, method, params, done, ...rest);
          return call.call(this, method, params, function(result) {
            try { return done(result); } finally {
              window.__rpcHandled.push(method + ':' + (method === 'listfiles' ? params[2] : params && params[0]));
            }
          }, ...rest);
        };
      });
      const check = async (label, action) => {
        try { await action(); } catch (error) { failures.push(`${theme}/${width}/${label}: ${error.message}`); }
      };
      const panel = page.locator('#DownloadsEditDialog');

      await page.locator('#DownloadsTable tbody a[data-nzbid="41"]').first().click();
      await panel.waitFor({ state: 'visible' });
      await page.waitForTimeout(250);

      await check('side panel', async () => {
        const box = await panel.boundingBox();
        assert(Math.abs(box.y) <= 1 && Math.abs(box.y + box.height - height) <= 1, 'Panel spans the window height');
        assert(Math.abs(box.x + box.width - width) <= 1, 'Panel is docked to the right edge');
        if (width >= 1280) assert(box.width <= 600, 'The list stays visible beside the panel');
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false, 'No horizontal page scroll');
      });

      await check('fits without scrolling', async () => {
        if (width < 768 || height < 900) return;
        const body = page.locator('#DownloadsEditDialog .modal-body');
        const { scroll, client } = await body.evaluate(e => ({ scroll: e.scrollHeight, client: e.clientHeight }));
        assert(scroll <= client + 1, `Details fit the panel (${scroll} > ${client})`);
      });

      await check('summary and fleet', async () => {
        assert.match(await page.locator('#DownloadsEdit_Summary').innerText(), /1\.69 GB[\s\S]*97\.0%[\s\S]*2466/);
        assert.equal(await page.locator('#DownloadsEdit_Summary .details-password').count(), 0, 'No password strip when *Unpack:Password is absent');
        const roles = await page.locator('#DownloadsEdit_Fleet .fleet-member .fleet-role').allInnerTexts();
        assert.deepEqual(roles.map(r => r.toLowerCase()), ['primary', 'twin', 'alt', 'primary'], 'Copies in donor priority, history last');
        assert.match(await page.locator('#DownloadsEdit_Fleet .fleet-members').innerText(), /borrowable/i);
        const stats = await page.locator('#DownloadsEdit_Fleet .fleet-stat').allInnerTexts();
        assert.equal(stats.length, 4, 'Four borrow stats');
        assert.match(stats[0], /Articles borrowed\s+41\b/i);
        assert.match(stats[1], /Par2 borrowed\s+6\s+articles in 2 par2 files/i);
        assert.match(stats[2], /Bytes patched\s+29\.4 MB\s+3 holes/i);
        assert.match(stats[3], /Can borrow from\s+2 verified\s+twins 1 · alts 1/i, 'The twin and the checked borrowable alt; not the history copy');
        assert.equal(await page.locator('#DownloadsEdit_Fleet .fleet-member.is-current').count(), 1);
        const health = await page.locator('#DownloadsEdit_Fleet .fleet-member-health').allInnerTexts();
        assert.deepEqual(health, ['97.0%', '99.4%', '88.1%', '97.0%'], 'Sampled DupeHealth/DupeAlive percentages render as percentages');
        for (const row of await page.locator('#DownloadsEdit_Fleet .fleet-member').all()) {
          const b = await row.boundingBox(), p = await panel.boundingBox();
          assert(b.x >= p.x && b.x + b.width <= p.x + p.width + 1, 'Fleet rows stay inside the panel');
        }
      });

      if (capture && [1440, 390].includes(width)) {
        await page.screenshot({ path: path.join(capture, `details-download-${theme}-${width}.jpg`), type: 'jpeg', quality: 90 });
      }

      await check('donor counting rules', async () => {
        const r = await page.evaluate(() => {
          const g = id => Downloads.groups.find(x => x.NZBID === id);
          const withParam = (item, name, value) => Object.assign({}, item, { Parameters: item.Parameters.map(p => p.Name === name ? { Name: name, Value: value } : p) });
          const run = (self, groups) => {
            const keep = Downloads.groups;
            Downloads.groups = groups;
            try { return DetailsPanel.donors(self, DetailsPanel.members(self), 'queue'); } finally { Downloads.groups = keep; }
          };
          const all = Downloads.groups.slice();
          const unchecked = all.map(x => x.NZBID === 43 ? withParam(x, 'DupeVideo', 'unverified') : x);
          const dead = all.map(x => x.NZBID === 42 ? Object.assign({}, x, { SuccessArticles: 0, FailedArticles: 10, Health: 0 }) : x);
          const hist = History.items.find(x => x.NZBID === 31);
          return {
            fromPrimary: run(g(41), all),
            fromHistoryCopy: (() => {
              const keep = Downloads.groups;
              try { return DetailsPanel.donors(hist, DetailsPanel.members(hist), 'history'); } finally { Downloads.groups = keep; }
            })(),
            fromAlt: run(g(43), all),
            fromTwin: run(g(42), all),
            unchecked: run(g(41), unchecked),
            dead: run(g(41), dead),
            different: run(g(41), all.map(x => x.NZBID === 43 ? withParam(x, 'DupeVideo', 'different') : x)),
            unrelated: (() => {
              // an older release under the same dupe key: its own print, its own post
              // (an old fleet's primary, so it carries DupeFleet) and an old twin of it
              const other = Object.assign({}, withParam(hist, 'DupeFiles', '0123456789abcdef-12'), { NZBID: 99, NZBFilename: 'other.release.nzb' });
              other.Parameters = other.Parameters.concat([{ Name: 'DupeFleet', Value: '1' }]);
              const otherTwin = Object.assign({}, other, { NZBID: 98, NZBFilename: 'other.release.copy02.nzb',
                Parameters: other.Parameters.concat([{ Name: 'DupeKind', Value: 'twin' }]) });
              const keepH = History.items;
              History.items = keepH.concat([other, otherTwin]);
              try { return { primary: run(g(41), all), alt: run(g(43), all) }; } finally { History.items = keepH; }
            })(),
            // a dead queued copy keeps its earlier try in history from counting
            deadPrimary: run(g(43), all.map(x => x.NZBID === 41 ? Object.assign({}, x, { SuccessArticles: 0, FailedArticles: 10, Health: 0 }) : x)),
            // a queued twin whose par2 set was lost, and an old history twin with the same placeholder
            lostPrint: (() => {
              const lost = all.map(x => x.NZBID === 42 ? withParam(x, 'DupeFiles', 'lost') : x);
              const oldTwin = Object.assign({}, withParam(hist, 'DupeFiles', 'lost'), { NZBID: 97, NZBFilename: 'old.release.nzb',
                Parameters: withParam(hist, 'DupeFiles', 'lost').Parameters.concat([{ Name: 'DupeKind', Value: 'twin' }]) });
              const keepH = History.items;
              History.items = keepH.concat([oldTwin]);
              try { return run(g(41), lost); } finally { History.items = keepH; }
            })(),
            // a near twin (another packing of the same files) parked in history
            nearTwin: (() => {
              const near = Object.assign({}, withParam(hist, 'DupeFiles', 'fedcba9876543210-30'), { NZBID: 96, NZBFilename: 'near.copy.nzb',
                Parameters: withParam(hist, 'DupeFiles', 'fedcba9876543210-30').Parameters.concat([{ Name: 'DupeKind', Value: 'twin:29/30' }]) });
              const keepH = History.items;
              History.items = keepH.concat([near]);
              try { return run(g(41), all); } finally { History.items = keepH; }
            })(),
            // clients name copies freely: a queued twin sharing the primary's name
            sameName: run(g(41), all.map(x => x.NZBID === 42 ? Object.assign({}, x, { NZBFilename: g(41).NZBFilename }) : x)),
            // a download already running when the fleet came: no DupeFleet, no twins
            plainPrimary: run(g(43), all.filter(x => x.NZBID !== 42).map(x => x.NZBID === 41 ?
              Object.assign({}, x, { Parameters: x.Parameters.filter(p => p.Name !== 'DupeFleet') }) : x))
          };
        });
        assert.deepEqual(r.fromPrimary, { twins: 1, alts: 1, unverified: 0 }, 'The primary skips the history try of its own post');
        assert.deepEqual(r.fromHistoryCopy, { twins: 1, alts: 1, unverified: 0 }, 'The history try skips the queued copy of its own post');
        assert.deepEqual(r.fromAlt, { twins: 2, alts: 0, unverified: 0 }, 'An alt counts the primary and its twin alike, the history try once');
        assert.deepEqual(r.fromTwin, { twins: 1, alts: 1, unverified: 0 }, 'A twin borrows from its primary post (once, not again for its history copy) and the checked alt');
        assert.deepEqual(r.unchecked, { twins: 1, alts: 0, unverified: 1 }, 'An alt the intake could not check is unverified');
        assert.deepEqual(r.dead, { twins: 0, alts: 1, unverified: 0 }, 'A dead copy is no donor');
        assert.deepEqual(r.different, { twins: 1, alts: 0, unverified: 0 }, 'An alt found to carry another video is no donor');
        assert.deepEqual(r.unrelated.primary, { twins: 1, alts: 1, unverified: 0 }, 'Another release under the same key is no twin of the primary');
        assert.deepEqual(r.unrelated.alt, { twins: 2, alts: 0, unverified: 0 }, 'Another release under the same key is no twin seen from an alt');
        assert.deepEqual(r.deadPrimary, { twins: 1, alts: 0, unverified: 0 }, 'A dead queued copy hides its own earlier try');
        assert.deepEqual(r.lostPrint, { twins: 1, alts: 1, unverified: 0 }, 'A queued twin without a print counts; a history twin without one does not');
        assert.deepEqual(r.nearTwin, { twins: 2, alts: 1, unverified: 0 }, 'A near twin parked in history counts while its release is queued');
        assert.deepEqual(r.sameName, { twins: 1, alts: 1, unverified: 0 }, 'Two queued copies sharing a name are still two posts');
        assert.deepEqual(r.plainPrimary, { twins: 1, alts: 0, unverified: 0 }, 'An alt borrows from a primary that was downloading before the fleet came');
      });

      await check('critical health wins over the fixed threshold', async () => {
        const cls = await page.evaluate(() => {
          const g = Object.assign({}, Downloads.groups.find(x => x.NZBID === 41), { Health: 970, CriticalHealth: 990 });
          const div = document.createElement('div'); div.innerHTML = DetailsPanel.summary(g, 'DownloadsEdit');
          return div.querySelectorAll('.details-tile-value')[2].className;
        });
        assert.match(cls, /is-bad/, 'Health below critical is shown as failing');
      });

      await check('switch to twin', async () => {
        await page.locator('#DownloadsEdit_Fleet a.fleet-member[data-fleet-id="42"]').click();
        await page.waitForFunction(() => /copy 02/.test(document.getElementById('DownloadsEdit_Title').textContent));
        assert(await panel.isVisible());
        assert.match(await page.locator('#DownloadsEdit_Fleet .fleet-member.is-current').innerText(), /copy 02/);
      });

      await check('files page widens the panel', async () => {
        if (width < 768) return;
        const before = (await panel.boundingBox()).width;
        await page.locator('#DownloadsEdit_File').click();
        await page.locator('#DownloadsEdit_FileTab').waitFor({ state: 'visible' });
        assert((await panel.boundingBox()).width > before, 'Files get a wider panel');
        await page.locator('#DownloadsEdit_Back').click();
        await page.locator('#DownloadsEdit_GeneralTab').waitFor({ state: 'visible' });
        assert(Math.abs((await panel.boundingBox()).width - before) <= 1, 'Back restores the panel width');
      });

      await check('fleet stays on the copy while its save is in flight', async () => {
        let release;
        fixture.holdMutation = () => new Promise(resolve => { release = resolve; });
        try {
          await page.locator('#DownloadsEdit_NZBName').fill('Held copy 02');
          await page.locator('#DownloadsEdit_Save').click();
          await page.waitForFunction(() => document.getElementById('DownloadsEditDialog').classList.contains('is-saving'));
          await page.locator('#DownloadsEdit_Fleet a.fleet-member[data-fleet-id="43"]').dispatchEvent('click');
          assert.match(await page.locator('#DownloadsEdit_Title').innerText(), /copy 02/, 'No switch while saving');
          await page.locator('.modal-backdrop').last().dispatchEvent('click');
          assert(await panel.isVisible(), 'A click beside the panel does not interrupt a save');
        } finally {
          fixture.holdMutation = undefined;
          if (release) release();
        }
        await panel.waitFor({ state: 'hidden' });
        assert(writes.every(w => w.method !== 'editqueue' || w.params[2][0] === 42), 'Every edit went to the copy being saved');
        await page.locator('#DownloadsTable tbody a[data-nzbid="42"]').first().click();
        await panel.waitFor({ state: 'visible' });
      });

      await check('log for a copy with nothing logged yet', async () => {
        assert(await page.locator('#DownloadsEdit_Log').isVisible(), 'Every download offers its log');
        await page.locator('#DownloadsEdit_Log').click();
        await page.locator('#DownloadsEdit_LogTab').waitFor({ state: 'visible' });
        await page.locator('#DownloadsEdit_LogEmpty').waitFor({ state: 'visible' });
        await page.locator('#DownloadsEdit_Back').click();
        await page.locator('#DownloadsEdit_GeneralTab').waitFor({ state: 'visible' });
      });

      await check('save still edits the shown copy', async () => {
        await page.locator('#DownloadsEdit_NZBName').fill('Renamed copy 02');
        await page.locator('#DownloadsEdit_Save').click();
        await panel.waitFor({ state: 'hidden' });
        assert(writes.some(w => w.method === 'editqueue' && w.params[0] === 'GroupSetName' && w.params[1] === 'Renamed copy 02' && w.params[2][0] === 42));
      });

      await check('history copy from the fleet', async () => {
        await page.locator('#DownloadsTable tbody a[data-nzbid="41"]').first().click();
        await panel.waitFor({ state: 'visible' });
        await page.locator('#DownloadsEdit_Fleet a.fleet-member[data-fleet-source="history"]').click();
        await page.locator('#HistoryEditDialog').waitFor({ state: 'visible' });
        assert.equal(await panel.isVisible(), false);
        assert.match(await page.locator('#HistoryEdit_Status').innerText(), /PAR: FAILURE/i);
        assert.match(await page.locator('#HistoryEdit_Summary').innerText(), /1\.69 GB/);
        if (width >= 768 && height >= 900) {
          const { scroll, client } = await page.locator('#HistoryEditDialog .modal-body').evaluate(e => ({ scroll: e.scrollHeight, client: e.clientHeight }));
          assert(scroll <= client + 1, `History details fit the panel (${scroll} > ${client})`);
        }
        if (capture && [1440, 390].includes(width)) {
          await page.screenshot({ path: path.join(capture, `details-history-${theme}-${width}.jpg`), type: 'jpeg', quality: 90 });
        }
        await page.keyboard.press('Escape');
        await page.locator('#HistoryEditDialog').waitFor({ state: 'hidden' });
        assert.equal(await page.evaluate(() => Refresher.isPaused()), false, 'Closing resumes list updates');
      });

      await check('downloading copy log', async () => {
        await page.locator('#DownloadsTable tbody a[data-nzbid="41"]').first().click();
        await panel.waitFor({ state: 'visible' });
        await page.locator('#DownloadsEdit_Log').click();
        await page.locator('#DownloadsEdit_LogTab').waitFor({ state: 'visible' });
        await page.waitForFunction(() => /borrowed from twin copy 02/.test(document.getElementById('DownloadsEdit_LogTable').textContent));
        assert.equal(await page.locator('#DownloadsEdit_LogEmpty').isVisible(), false);
        await page.keyboard.press('Escape');
        await panel.waitFor({ state: 'hidden' });
      });

      await check('late log reply for a copy the panel left is dropped', async () => {
        let release;
        await page.evaluate(() => { window.__rpcHandled = []; });
        const asked = new Promise(resolve => {
          fixture.holdLoadlog = () => { resolve(); return new Promise(r => { release = r; }); };
        });
        try {
          await page.locator('#DownloadsTable tbody a[data-nzbid="41"]').first().click();
          await panel.waitFor({ state: 'visible' });
          await page.locator('#DownloadsEdit_Log').click();
          await asked;
          fixture.holdLoadlog = undefined;
          await page.keyboard.press('Escape');
          await panel.waitFor({ state: 'hidden' });
          await page.locator('#DownloadsTable tbody a[data-nzbid="42"]').first().click();
          await panel.waitFor({ state: 'visible' });
          await page.locator('#DownloadsEdit_Log').click();
          await page.locator('#DownloadsEdit_LogEmpty').waitFor({ state: 'visible' });
        } finally {
          fixture.holdLoadlog = undefined;
          if (release) release();
        }
        // the held copy 01 reply must have reached the page before copy 02 is checked
        await page.waitForFunction(k => window.__rpcHandled.includes(k), 'loadlog:41');
        assert.doesNotMatch(await page.locator('#DownloadsEdit_LogTable').innerText(), /copy 01/, "Copy 01's late log stays out of copy 02");
        assert(await page.locator('#DownloadsEdit_LogEmpty').isVisible());
        assert.equal(await page.locator('#DownloadsEditDialog .loading-block:visible').count(), 0, 'No stuck spinner');
        await page.keyboard.press('Escape');
        await panel.waitFor({ state: 'hidden' });
      });

      await check('late files reply for a copy the panel left is dropped', async () => {
        let release;
        await page.evaluate(() => { window.__rpcHandled = []; });
        const asked = new Promise(resolve => {
          fixture.holdListfiles = () => { resolve(); return new Promise(r => { release = r; }); };
        });
        try {
          await page.locator('#DownloadsTable tbody a[data-nzbid="41"]').first().click();
          await panel.waitFor({ state: 'visible' });
          await page.locator('#DownloadsEdit_File').click();
          await asked;
          fixture.holdListfiles = undefined;
          await page.keyboard.press('Escape');
          await panel.waitFor({ state: 'hidden' });
          await page.locator('#DownloadsTable tbody a[data-nzbid="42"]').first().click();
          await panel.waitFor({ state: 'visible' });
        } finally {
          fixture.holdListfiles = undefined;
          if (release) release();
        }
        // the held copy 01 reply must have reached the page before copy 02 is checked
        await page.waitForFunction(k => window.__rpcHandled.includes(k), 'listfiles:41');
        await page.locator('#DownloadsEdit_File').click();
        await page.waitForFunction(() => /copy02\.7z\.001/.test(document.getElementById('DownloadsEdit_FileTable').textContent));
        assert.doesNotMatch(await page.locator('#DownloadsEdit_FileTable').innerText(), /copy01/, "Copy 01's late files stay out of copy 02");
        await page.keyboard.press('Escape');
        await panel.waitFor({ state: 'hidden' });
      });

      await check('files reply arriving after the panel closed is dropped', async () => {
        let release;
        await page.evaluate(() => { window.__rpcHandled = []; });
        const asked = new Promise(resolve => {
          fixture.holdListfiles = () => { resolve(); return new Promise(r => { release = r; }); };
        });
        try {
          await page.locator('#DownloadsTable tbody a[data-nzbid="41"]').first().click();
          await panel.waitFor({ state: 'visible' });
          await page.locator('#DownloadsEdit_File').click();
          await asked;
          fixture.holdListfiles = undefined;
          await page.keyboard.press('Escape');
          await panel.waitFor({ state: 'hidden' });
        } finally {
          fixture.holdListfiles = undefined;
          if (release) release();
        }
        await page.waitForFunction(k => window.__rpcHandled.includes(k), 'listfiles:41');
        assert.doesNotMatch(await page.locator('#DownloadsEdit_FileTable').textContent(), /copy01/, 'A closed panel takes no file list');
      });

      await check('closing one panel keeps the other panel log', async () => {
        await page.locator('#DownloadsTable tbody a[data-nzbid="41"]').first().click();
        await panel.waitFor({ state: 'visible' });
        await page.locator('#DownloadsEdit_Log').click();
        await page.waitForFunction(() => /Downloading copy 01/.test(document.getElementById('DownloadsEdit_LogTable').textContent));
        // the history panel's close handler runs while the downloads panel shows its log
        await page.evaluate(() => { LogTab.reset('History'); });
        const saved = await page.evaluate(() => {
          let out = null;
          const keep = Util.saveToLocalFile;
          Util.saveToLocalFile = (text, type, name) => { out = { text, name }; return true; };
          try { LogTab.export(); } finally { Util.saveToLocalFile = keep; }
          return out;
        });
        assert(saved && /Downloading copy 01/.test(saved.text), 'The downloads log can still be saved');
        await page.keyboard.press('Escape');
        await panel.waitFor({ state: 'hidden' });
      });

      await check('a confirm opened from the panel keeps both open on a click beside them', async () => {
        if (width < 768) return;
        const history = page.locator('#HistoryEditDialog');
        await page.locator('#HistoryTabLink').click();
        await page.locator('#HistoryTable tbody a[data-nzbid="32"]').first().click();
        await history.waitFor({ state: 'visible' });
        await page.evaluate(() => ConfirmDialog.showModal('HistoryEditRedownloadConfirmDialog', function() {}));
        await page.locator('#ConfirmDialog').waitFor({ state: 'visible' });
        await page.mouse.click(12, Math.round(height / 2));
        await page.waitForTimeout(300);
        assert(await history.isVisible(), 'Panel stays open behind its confirm');
        assert(await page.locator('#ConfirmDialog').isVisible(), 'Confirm stays open');
        await page.evaluate(() => $('#ConfirmDialog').modal('hide'));
        await page.locator('#ConfirmDialog').waitFor({ state: 'hidden' });
        await page.mouse.click(12, Math.round(height / 2));
        await history.waitFor({ state: 'hidden' });
        await page.locator('#DownloadsTabLink').click();
      });

      await check('history log and click beside the panel closes it', async () => {
        const history = page.locator('#HistoryEditDialog');
        await page.locator('#HistoryTabLink').click();
        await page.locator('#HistoryTable tbody a[data-nzbid="32"]').first().click();
        await history.waitFor({ state: 'visible' });
        assert(await page.locator('#HistoryEdit_Log').isVisible(), 'A finished download offers its log even with MessageCount 0');
        await page.locator('#HistoryEdit_Log').click();
        await page.locator('#HistoryEdit_LogTab').waitFor({ state: 'visible' });
        await page.waitForFunction(() => /Unpack for Example\.Completed\.Release successful/.test(document.getElementById('HistoryEdit_LogTable').textContent));
        assert.equal(await page.locator('#HistoryEdit_LogEmpty').isVisible(), false);
        if (width < 768) {
          await page.keyboard.press('Escape');
        } else {
          await page.mouse.click(12, Math.round(height / 2));
        }
        await history.waitFor({ state: 'hidden' });
        assert.equal(await page.evaluate(() => Refresher.isPaused()), false, 'Closing resumes list updates');
      });

      await check('indexer tags, prefix trimming, encrypted gating, and side-panel password strip', async () => {
        const gating = await page.evaluate(() => {
          const p = map => Object.entries(map).map(([Name, Value]) => ({ Name, Value }));
          const cases = [
            ['password only', { Kind: 'NZB', Parameters: p({ '*Unpack:Password': 'secret' }) }, false],
            ['no archive + pw', { Kind: 'NZB', UnpackState: 'NONE', Parameters: p({ '*Unpack:Password': 'secret' }) }, false],
            ['borrowable + pw', { Kind: 'NZB', Parameters: p({ '*Unpack:Password': 'secret', DupeCopyKind: 'borrowable' }) }, false],
            ['explicit false wins', { Kind: 'NZB', Encrypted: false, Parameters: p({ '*Unpack:Password': 'secret', DupeCopyKind: 'borrowable-encrypted' }) }, false],
            ['ArchiveEncrypted=no', { Kind: 'NZB', Parameters: p({ ArchiveEncrypted: 'no', '*Unpack:Password': 'secret' }) }, false],
            ['URL ignored', { Kind: 'URL', Encrypted: true, Parameters: p({ '*Unpack:Password': 'secret' }) }, false],
            ['explicit true', { Kind: 'NZB', Encrypted: true, Parameters: p({ '*Unpack:Password': 'secret123' }) }, true],
            ['ArchiveEncrypted=yes', { Kind: 'NZB', Parameters: p({ ArchiveEncrypted: 'yes' }) }, true],
            ['borrowable-encrypted', { Kind: 'NZB', Parameters: p({ DupeCopyKind: 'borrowable-encrypted' }) }, true],
            ['DupeLocked=yes', { Kind: 'NZB', Parameters: p({ DupeLocked: 'yes' }) }, true],
            ['DupeEncrypted7z=yes', { Kind: 'NZB', Parameters: p({ DupeEncrypted7z: 'yes' }) }, true],
            ['UnpackStatus=PASSWORD', { Kind: 'NZB', UnpackStatus: 'PASSWORD', Parameters: [] }, true],
            ['WARNING/PASSWORD', { Kind: 'NZB', Status: 'WARNING/PASSWORD', Parameters: [] }, true],
          ];
          const results = cases.map(([name, item, want]) => ({ name, got: DownloadsUI.isEncrypted(item), want }));
          const badgeHtml = DownloadsUI.buildEncryptedLabel({ Kind: 'NZB', Encrypted: true, Parameters: p({ '*Unpack:Password': 'secret123' }) });
          const plainHtml = DownloadsUI.buildEncryptedLabel({ Kind: 'NZB', UnpackState: 'NONE', Encrypted: false, Parameters: p({ '*Unpack:Password': 'secret123' }) });
          return { results, badgeHtml, plainHtml };
        });
        for (const r of gating.results) assert.equal(r.got, r.want, `isEncrypted(${r.name})`);
        assert.match(gating.badgeHtml, /encrypted/i);
        assert.doesNotMatch(gating.badgeHtml, /secret123/, 'Queue badge tooltip does not leak raw password');
        assert.equal(gating.plainHtml, '', 'Unencrypted item gets no encrypted badge');

        const rel = require('./details-fixture').RELEASE;
        const setParam = (item, Name, Value) => {
          item.Parameters = (item.Parameters || []).filter(p => p.Name.toLowerCase() !== Name.toLowerCase());
          item.Parameters.push({ Name, Value });
        };
        fixture.patchReply = (method, result) => {
          if (method === 'listgroups') {
            const g41 = result.find(x => x.NZBID === 41);
            const g42 = result.find(x => x.NZBID === 42);
            const g43 = result.find(x => x.NZBID === 43);
            const g44 = result.find(x => x.NZBID === 44);
            g41.NZBName = g41.NZBNicename = `${rel} [NZBDAV copy 01]`;
            g41.UnpackState = 'NONE'; g41.UnpackProgress = -1; g41.Encrypted = false;
            setParam(g41, 'Indexer', 'NZBgeek');
            setParam(g41, '*Unpack:Password', 'k9xP2mQ7rT4vW8zN1bC5fH3jL6nR0sU2');
            setParam(g41, 'DupeCopyKind', 'borrowable');
            g42.NZBName = g42.NZBNicename = `${rel} [NZBDAV copy 02]`;
            setParam(g42, 'Indexer', 'NZBgeek');
            g43.NZBName = g43.NZBNicename = `${rel} [NZBDAV copy 03]`;
            g43.Encrypted = true;
            setParam(g43, 'Indexer', 'NZB Finder');
            setParam(g43, 'DupeCopyKind', 'borrowable-encrypted');
            setParam(g43, '*Unpack:Password', 'encPass99');
            g44.UnpackState = 'QUEUED'; g44.UnpackProgress = 0; g44.Encrypted = false;
            setParam(g44, '*Unpack:Password', 'plainRarPw');
          }
          if (method === 'history') {
            const h31 = result.find(x => x.NZBID === 31);
            h31.NZBName = h31.NZBNicename = h31.Name = `${rel} [NZBDAV copy 01]`;
            h31.Encrypted = false;
            setParam(h31, 'Indexer', 'NZBgeek');
            setParam(h31, '*Unpack:Password', 'histPw123');
          }
          return result;
        };
        try {
        await page.locator('#DownloadsTabLink').click();
        await page.evaluate(() => Refresher.update());
        await page.waitForFunction(() => {
          const el = document.querySelector('#DownloadsTable tbody .release-original');
          return el && /\[NZBgeek copy 01\]/.test(el.textContent);
        }, null, { timeout: 10000 });

        // Downloads rows: [NZBgeek copy 01] shown, no false encrypted badge on #41/#44, true encrypted badge on #43
        const row41 = page.locator('#DownloadsTable tbody tr', { has: page.locator('a[data-nzbid="41"]') }).first();
        assert.match(await row41.locator('.release-original').innerText(), /\[NZBgeek copy 01\]/);
        assert.doesNotMatch(await row41.innerText(), /\bNZBDAV\b/);
        assert.equal(await row41.locator('.label-info', { hasText: /encrypted/i }).count(), 0, 'Unencrypted #41 has no encrypted badge');
        const row44 = page.locator('#DownloadsTable tbody tr', { has: page.locator('a[data-nzbid="44"]') }).first();
        assert.equal(await row44.locator('.label-info', { hasText: /encrypted/i }).count(), 0, 'Unencrypted #44 has no encrypted badge');
        const row43 = page.locator('#DownloadsTable tbody tr', { has: page.locator('a[data-nzbid="43"]') }).first();
        assert.equal(await row43.locator('.label-info', { hasText: /encrypted/i }).count(), 1, 'Encrypted #43 shows encrypted badge');
        assert.doesNotMatch(await row43.locator('.label-info', { hasText: /encrypted/i }).getAttribute('title'), /encPass99/);

        // Open side panel on #41
        await page.locator('#DownloadsTable tbody a[data-nzbid="41"]').first().click();
        await panel.waitFor({ state: 'visible' });
        await page.waitForTimeout(200);
        const title41 = await page.locator('#DownloadsEdit_Title').innerText();
        assert.match(title41, /\[NZBgeek copy 01\]/);
        assert.doesNotMatch(title41, /\bNZBDAV\b/);
        assert.match(await page.locator('#DownloadsEdit_NZBName').inputValue(), /\[NZBDAV copy 01\]/, 'Editable NZBName keeps raw value');

        // DUPE FLEET prefix trimming keeps full bracketed indexer tag (never "...01]")
        const fleetNames = await page.locator('#DownloadsEdit_Fleet .fleet-member-name').allInnerTexts();
        assert.deepEqual(fleetNames, ['\u2026[NZBgeek copy 01]', '\u2026[NZBgeek copy 02]', '\u2026[NZB Finder copy 03]', '\u2026[NZBgeek copy 01]']);
        // Homogeneous all-NZBgeek fleet also keeps "...[NZBgeek copy NN]"
        const sameIdxNames = await page.evaluate(() => {
          const g41 = Downloads.groups.find(x => x.NZBID === 41);
          const g43 = Downloads.groups.find(x => x.NZBID === 43);
          const idxParam = g43.Parameters.find(p => p.Name === 'Indexer');
          const orig = idxParam.Value;
          idxParam.Value = 'NZBgeek';
          try {
            const div = document.createElement('div');
            div.innerHTML = DetailsPanel.fleet(g41, 'queue');
            return [...div.querySelectorAll('.fleet-member-name')].map(e => e.textContent);
          } finally { idxParam.Value = orig; }
        });
        assert.deepEqual(sameIdxNames, ['\u2026[NZBgeek copy 01]', '\u2026[NZBgeek copy 02]', '\u2026[NZBgeek copy 03]', '\u2026[NZBgeek copy 01]']);
        // Fleet member without Indexer renders "...[copy 02]" (no NZBDAV, no "...02]")
        const noIdxCheck = await page.evaluate(() => {
          const g41 = Downloads.groups.find(x => x.NZBID === 41);
          const g42 = Downloads.groups.find(x => x.NZBID === 42);
          const g43 = Downloads.groups.find(x => x.NZBID === 43);
          const h31 = History.items.find(x => x.NZBID === 31);
          const saved = [g41, g42, g43, h31].map(x => x.Parameters);
          const stripIdx = ps => ps.filter(p => p.Name.toLowerCase() !== 'indexer');
          try {
            g42.Parameters = stripIdx(g42.Parameters);
            const div1 = document.createElement('div');
            div1.innerHTML = DetailsPanel.fleet(g41, 'queue');
            const mixed = [...div1.querySelectorAll('.fleet-member-name')].map(e => e.textContent);
            g41.Parameters = stripIdx(g41.Parameters);
            g43.Parameters = stripIdx(g43.Parameters);
            h31.Parameters = stripIdx(h31.Parameters);
            const div2 = document.createElement('div');
            div2.innerHTML = DetailsPanel.fleet(g41, 'queue');
            const allBare = [...div2.querySelectorAll('.fleet-member-name')].map(e => e.textContent);
            return { mixed, allBare };
          } finally {
            [g41, g42, g43, h31].forEach((x, i) => { x.Parameters = saved[i]; });
          }
        });
        assert.deepEqual(noIdxCheck.mixed, ['\u2026[NZBgeek copy 01]', '\u2026[copy 02]', '\u2026[NZB Finder copy 03]', '\u2026[NZBgeek copy 01]']);
        assert.deepEqual(noIdxCheck.allBare, ['\u2026[copy 01]', '\u2026[copy 02]', '\u2026[copy 03]', '\u2026[copy 01]']);

        // Password strip visible even though #41 is not encrypted (UnpackState: NONE)
        const pwStrip = page.locator('#DownloadsEdit_Summary .details-password');
        await pwStrip.waitFor({ state: 'visible' });
        assert(await pwStrip.evaluate(e => e.classList.contains('is-no-archive')));
        assert.equal(await pwStrip.locator('.details-password-value').innerText(), 'k9xP2mQ7rT4vW8zN1bC5fH3jL6nR0sU2');
        assert.equal(await pwStrip.locator('.details-password-note').innerText(), 'no archive');
        const keyIcon = await pwStrip.locator('.details-password-label .material-icon').boundingBox();
        assert(keyIcon.width > 0 && keyIcon.width < 40, `key icon renders as single glyph (${keyIcon.width}px)`);
        const pwBox = await pwStrip.boundingBox();
        const pwValBox = await pwStrip.locator('.details-password-value').boundingBox();
        const panelBox = await panel.boundingBox();
        assert(pwBox.x >= panelBox.x && pwBox.x + pwBox.width <= panelBox.x + panelBox.width + 1, 'Password strip stays inside panel');
        assert(pwValBox.x >= pwBox.x && pwValBox.x + pwValBox.width <= pwBox.x + pwBox.width - 1, 'Password value fits inside strip borders');
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false, 'No horizontal overflow with password strip');
        if (width >= 768 && height >= 900) {
          const { scroll, client } = await page.locator('#DownloadsEditDialog .modal-body').evaluate(e => ({ scroll: e.scrollHeight, client: e.clientHeight }));
          assert(scroll <= client + 1, `Details with password strip fit panel (${scroll} > ${client})`);
        }

        // WCAG AA (>= 4.5:1) contrast for password strip text in light & dark themes
        const contrast = await page.evaluate(() => {
          const parseRGBA = s => {
            const m = s.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)/);
            return m ? [+m[1], +m[2], +m[3], m[4] === undefined ? 1 : +m[4]] : [0, 0, 0, 0];
          };
          const blend = (fg, bg) => [0, 1, 2].map(i => fg[i] * fg[3] + bg[i] * (1 - fg[3]));
          const effBg = el => {
            const layers = [];
            for (let cur = el; cur; cur = cur.parentElement) {
              const c = parseRGBA(getComputedStyle(cur).backgroundColor);
              if (c[3] > 0) layers.unshift(c);
            }
            return layers.reduce((acc, c) => blend(c, acc), [255, 255, 255]);
          };
          const lum = rgb => rgb.map(v => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); })
            .reduce((a, v, i) => a + v * [0.2126, 0.7152, 0.0722][i], 0);
          const ratio = (el) => {
            const bg = effBg(el);
            const fg = blend(parseRGBA(getComputedStyle(el).color), bg);
            const l1 = lum(fg), l2 = lum(bg);
            return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
          };
          return ['#DownloadsEdit_Summary .details-password-label', '#DownloadsEdit_Summary .details-password-value',
            '#DownloadsEdit_Summary .details-password-note', '#DownloadsEdit_Summary .details-password-copy']
            .map(sel => ({ sel, ratio: ratio(document.querySelector(sel)) }));
        });
        for (const c of contrast) assert(c.ratio >= 4.5, `${c.sel} contrast ${c.ratio.toFixed(2)} < 4.5`);

        if (capture && [1440, 390].includes(width)) {
          await page.screenshot({ path: path.join(capture, `meta-sidepanel-${theme}-${width}.jpg`), type: 'jpeg', quality: 90 });
        }

        // Copy button works via plain-HTTP execCommand('copy') fallback
        const copied = await page.evaluate(() => {
          let captured = '';
          const origClip = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
          Object.defineProperty(navigator, 'clipboard', { configurable: true, get: () => undefined });
          const origExec = document.execCommand;
          document.execCommand = cmd => {
            if (cmd === 'copy') { captured = document.activeElement ? document.activeElement.value : ''; return true; }
            return origExec.call(document, cmd);
          };
          try {
            document.querySelector('#DownloadsEdit_Summary .details-password-copy').click();
            const btn = document.querySelector('#DownloadsEdit_Summary .details-password-copy');
            return { captured, isCopied: btn.classList.contains('is-copied'), text: btn.innerText };
          } finally {
            document.execCommand = origExec;
            if (origClip) Object.defineProperty(navigator, 'clipboard', origClip);
            else delete navigator.clipboard;
          }
        });
        assert.equal(copied.captured, 'k9xP2mQ7rT4vW8zN1bC5fH3jL6nR0sU2', 'Copy button copies exact password via HTTP fallback');
        assert.equal(copied.isCopied, true, 'Copy button enters copied state');
        assert.match(copied.text, /copied/i);

        // Switch to encrypted #43: password strip shows without "no archive"/"not encrypted" note
        await page.locator('#DownloadsEdit_Fleet a.fleet-member[data-fleet-id="43"]').click();
        await page.waitForFunction(() => /\[NZB Finder copy 03\]/.test(document.getElementById('DownloadsEdit_Title').textContent));
        assert(await pwStrip.evaluate(e => e.classList.contains('is-encrypted')));
        assert.equal(await pwStrip.locator('.details-password-value').innerText(), 'encPass99');
        assert.equal(await pwStrip.locator('.details-password-note').count(), 0);
        await page.keyboard.press('Escape');
        await panel.waitFor({ state: 'hidden' });

        // Unencrypted archive #44: password strip shows "not encrypted"
        await page.locator('#DownloadsTable tbody a[data-nzbid="44"]').first().click();
        await panel.waitFor({ state: 'visible' });
        assert(await pwStrip.evaluate(e => e.classList.contains('is-unencrypted')));
        assert.equal(await pwStrip.locator('.details-password-value').innerText(), 'plainRarPw');
        assert.equal(await pwStrip.locator('.details-password-note').innerText(), 'not encrypted');
        await page.keyboard.press('Escape');
        await panel.waitFor({ state: 'hidden' });

        // History row #31 & #HistoryEditDialog: [NZBgeek copy 01], no false encrypted badge, password strip visible & fits
        const history = page.locator('#HistoryEditDialog');
        await page.locator('#HistoryTabLink').click();
        const hRow31 = page.locator('#HistoryTable tbody tr', { has: page.locator('a[data-nzbid="31"]') }).first();
        assert.match(await hRow31.innerText(), /\[NZBgeek copy 01\]/);
        assert.equal(await hRow31.locator('.label-info', { hasText: /encrypted/i }).count(), 0, 'Unencrypted history #31 has no encrypted badge');
        await page.locator('#HistoryTable tbody a[data-nzbid="31"]').first().click();
        await history.waitFor({ state: 'visible' });
        assert.match(await page.locator('#HistoryEdit_Title').innerText(), /\[NZBgeek copy 01\]/);
        assert.match(await page.locator('#HistoryEdit_NZBName').inputValue(), /\[NZBDAV copy 01\]/);
        const hPw = page.locator('#HistoryEdit_Summary .details-password');
        await hPw.waitFor({ state: 'visible' });
        assert.equal(await hPw.locator('.details-password-value').innerText(), 'histPw123');
        assert.equal(await hPw.locator('.details-password-note').innerText(), 'not encrypted');
        if (width >= 768 && height >= 900) {
          const { scroll, client } = await page.locator('#HistoryEditDialog .modal-body').evaluate(e => ({ scroll: e.scrollHeight, client: e.clientHeight }));
          assert(scroll <= client + 1, `History details with password strip fit panel (${scroll} > ${client})`);
        }
        await page.keyboard.press('Escape');
        await history.waitFor({ state: 'hidden' });
        } finally {
          fixture.patchReply = undefined;
        }
      });

      if (errors.length) failures.push(`${theme}/${width}: page errors: ${errors.join('; ')}`);
      await context.close();
    }
  } finally {
    await browser.close();
  }
  if (failures.length) {
    console.error(failures.join('\n'));
    process.exit(1);
  }
  console.log('download-details: all checks passed');
})();
