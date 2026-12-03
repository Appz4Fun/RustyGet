// Settings live hot reload, restart-required persistence, mode auto-reveal,
// ? hover/focus tooltips, concise collapsible documentation drawers, and
// GitHub Pages option anchor links against an isolated live daemon.
// Usage: node tests/webui/settings-hot-reload.js build/debug/rustyget [/path/to/options.html]
const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');

const root = path.resolve(__dirname, '..', '..');

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(err => err ? reject(err) : resolve(port));
    });
    srv.on('error', reject);
  });
}

async function rpc(base, method, params = []) {
  const res = await fetch(new URL('jsonrpc', base), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ method, params }),
  });
  const body = await res.json();
  if (body.error) throw new Error(`${method}: ${body.error.message}`);
  return body.result;
}

async function waitFor(fn, timeout, what) {
  const deadline = Date.now() + timeout;
  for (;;) {
    try {
      const v = await fn();
      if (v) return v;
    } catch {}
    if (Date.now() > deadline) throw new Error('timed out waiting for ' + what);
    await new Promise(r => setTimeout(r, 200));
  }
}

function writeConfig(file, port, work) {
  const main = path.join(work, 'main');
  for (const sub of ['dst', 'inter', 'nzb', 'queue', 'tmp', 'queue2']) {
    fs.mkdirSync(path.join(main, sub), { recursive: true });
  }
  const replace = {
    MainDir: main,
    DestDir: path.join(main, 'dst'),
    InterDir: path.join(main, 'inter'),
    NzbDir: path.join(main, 'nzb'),
    QueueDir: path.join(main, 'queue'),
    TempDir: path.join(main, 'tmp'),
    LogFile: path.join(work, 'rustyget.log'),
    LockFile: path.join(work, 'rustyget.lock'),
    WebDir: path.join(root, 'webui'),
    ConfigTemplate: path.join(root, 'rustyget.conf'),
    ControlIP: '127.0.0.1',
    ControlPort: String(port),
    ControlUsername: '',
    ControlPassword: '',
    UpdateCheck: 'none',
    'Server1.Active': 'yes',
    'Server1.Name': 'Primary',
    'Server1.Host': '127.0.0.1',
    'Server1.Port': '1',
    'Server1.Encryption': 'no',
    'Server1.Connections': '4',
    'Category1.Name': 'Movies',
    'Category1.DestDir': path.join(main, 'dst', 'movies'),
    'Feed1.Name': 'Releases',
    'Feed1.URL': 'http://127.0.0.1:1/rss',
    'Feed1.Interval': '0',
    'Task1.Time': '12:00',
    'Task1.WeekDays': '1-7',
    'Task1.Command': 'PauseDownload',
    'Task1.Param': '',
  };
  const text = fs.readFileSync(path.join(root, 'rustyget.conf'), 'utf8')
    .split('\n')
    .map(line => {
      const m = /^([A-Za-z0-9.]+)=/.exec(line);
      return m && m[1] in replace ? `${m[1]}=${replace[m[1]]}` : line;
    })
    .join('\n');
  fs.writeFileSync(file, text);
}

(async () => {
  const bin = path.resolve(process.argv[2] || path.join(root, 'build', 'debug', 'rustyget'));
  const optionsHtmlPath = process.argv[3] ? path.resolve(process.argv[3]) : '';
  const port = await freePort();
  const base = new URL(`http://127.0.0.1:${port}/`);
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'rustyget-hotreload-ui-'));
  const conf = path.join(work, 'rustyget.conf');
  writeConfig(conf, port, work);

  const out = fs.openSync(path.join(work, 'daemon.out'), 'w');
  const daemon = spawn(bin, ['-c', conf, '-s', '-o', 'OutputMode=log'], { stdio: ['ignore', out, out] });
  const browser = await chromium.launch(process.env.NZBGET_CHROME_CHANNEL === 'none' ? {} : { channel: process.env.NZBGET_CHROME_CHANNEL || 'chrome' })
    .catch(() => chromium.launch());
  const failures = [];
  let cases = 0;
  const check = async (label, fn) => {
    cases++;
    try {
      await fn();
    } catch (err) {
      failures.push(`${label}: ${err.message}`);
    }
  };

  try {
    await waitFor(() => rpc(base, 'version'), 20000, 'daemon startup');

    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    await context.addInitScript(() => localStorage.setItem('SettingsMode', 'simple'));
    const page = await context.newPage();
    const errors = [];
    let reloading = false;
    page.on('pageerror', e => errors.push('pageerror: ' + e.message));
    page.on('console', m => {
      if (m.type() !== 'error') return;
      if (reloading && /ERR_CONNECTION_REFUSED|ERR_EMPTY_RESPONSE|ERR_CONNECTION_RESET/.test(m.text())) return;
      errors.push('console: ' + m.text());
    });

    await page.goto(base.href);
    await page.locator('#ConfigTabLink').click();
    await page.locator('#ConfigMode').waitFor({ state: 'visible', timeout: 15000 });

    await check('nothing in Settings is collapsible except option docs', async () => {
      assert.equal(await page.locator('#ConfigTab details').count(), 0, 'zero <details> elements in #ConfigTab');
      await page.evaluate(() => Config.setMode('expert'));
      assert.equal(await page.locator('#ConfigTab details').count(), 0, 'still zero <details> in Expert');
    });

    await check('Simple -> Advanced -> Expert auto-reveals rows without dropdowns', async () => {
      await page.evaluate(() => {
        Config.setMode('simple');
        Config.showSection('DOWNLOAD_QUEUE', false);
      });
      const row = name => page.locator('#S_' + name).locator('xpath=ancestor::div[contains(@class,"control-group")][1]');
      assert.equal(await row('ArticleCache').isVisible(), false, 'ArticleCache hidden in Simple');
      assert.equal(await row('RawArticle').isVisible(), false, 'RawArticle hidden in Simple');
      await page.locator('#ConfigMode button[data-mode="advanced"]').click();
      assert.equal(await row('ArticleCache').isVisible(), true, 'ArticleCache auto-appears in Advanced');
      assert.equal(await row('RawArticle').isVisible(), false, 'RawArticle still hidden in Advanced');
      await page.locator('#ConfigMode button[data-mode="expert"]').click();
      assert.equal(await row('RawArticle').isVisible(), true, 'RawArticle auto-appears in Expert');
    });

    await check('? tooltip appears on hover/focus and drawer opens doc link', async () => {
      await page.evaluate(() => Config.showSection('CONNECTION', false));
      const row = page.locator('#S_DownloadRate').locator('xpath=ancestor::div[contains(@class,"control-group")][1]');
      const btn = row.locator('.config-help-toggle');
      const tip = row.locator('.config-help-tooltip');
      const drawer = row.locator('.help-block');
      assert.equal(await drawer.isVisible(), false, 'Drawer starts collapsed');
      await btn.hover();
      await waitFor(async () => await tip.evaluate(el => getComputedStyle(el).visibility === 'visible' && parseFloat(getComputedStyle(el).opacity) > 0.5), 3000, 'tooltip visible on hover');
      const box = await tip.boundingBox();
      assert(box && box.width > 40 && (box.x + box.width) <= 1440, 'Tooltip fits viewport: ' + JSON.stringify(box));
      await btn.click();
      assert.equal(await drawer.isVisible(), true, 'Clicking ? opens concise drawer');
      const href = await drawer.locator('.config-help-doc-link').getAttribute('href');
      assert.equal(href, 'https://rustyget.xbmc4lyfe.com/options.html#downloadrate');
      await btn.click();
      assert.equal(await drawer.isVisible(), false, 'Clicking ? collapses drawer again');
    });

    await check('every option in Settings has ?, tooltip, and GitHub Pages doc link', async () => {
      const report = await page.evaluate(() => {
        const missing = [];
        const links = [];
        document.querySelectorAll('#ConfigData .control-group.config-option-tile').forEach(el => {
          if (el.classList.contains('config-https-tools') || el.classList.contains('config-ca-tools')) return;
          const toggle = el.querySelector('.config-help-toggle');
          const tip = el.querySelector('.config-help-tooltip');
          const doc = el.querySelector('.config-help-doc-link');
          const key = (el.querySelector('.config-key')?.textContent || el.querySelector('.control-label')?.textContent || el.id || 'unknown').trim();
          if (!toggle || !tip || !doc) missing.push(`${key}: toggle=${!!toggle} tip=${!!tip} doc=${!!doc}`);
          else {
            if (!tip.textContent.trim()) missing.push(`${key}: empty tooltip`);
            const href = doc.getAttribute('href') || '';
            if (!href.startsWith('https://rustyget.xbmc4lyfe.com/options.html#')) missing.push(`${key}: bad href ${href}`);
            links.push(href.split('#')[1]);
          }
        });
        return { missing, linksCount: links.length, uniqueSlugs: Array.from(new Set(links)) };
      });
      assert.deepEqual(report.missing, [], 'Missing help controls: ' + report.missing.join('; '));
      assert(report.linksCount > 100, `expected >100 option rows, got ${report.linksCount}`);
      assert(report.uniqueSlugs.includes('activityanimation'), 'WebUI prefs covered');
      assert(report.uniqueSlugs.includes('renaming'), 'Synthetic Renaming covered');
      if (optionsHtmlPath && fs.existsSync(optionsHtmlPath)) {
        const html = fs.readFileSync(optionsHtmlPath, 'utf8');
        const htmlIds = new Set(Array.from(html.matchAll(/id="([^"]+)"/g), m => m[1]));
        const broken = report.uniqueSlugs.filter(slug => !htmlIds.has(slug));
        assert.deepEqual(broken, [], 'Broken GitHub Pages anchors: ' + broken.join(', '));
      }
    });

    await check('quiet hot reload applies DownloadRate and Server1.Active without restart', async () => {
      const stBefore = await rpc(base, 'status');
      assert.equal(stBefore.ConfigGeneration, 1);
      assert.deepEqual(stBefore.RestartRequired, []);

      await page.evaluate(() => Config.showSection('CONNECTION', false));
      await page.locator('#S_DownloadRate').fill('512');
      await page.locator('#S_DownloadRate').dispatchEvent('change');
      await page.evaluate(() => Config.showSection('NEWS-SERVERS', false));
      await page.locator('.config-list-row.NEWS-SERVERS.multiid1 .config-list-edit').click();
      await page.locator('#S_Server1_Active').click();

      await page.locator('#ConfigSaveBar_Save').click();
      await page.locator('#ConfigHotToast').waitFor({ state: 'visible', timeout: 8000 });
      assert.match(await page.locator('#ConfigHotToast').textContent(), /Saved and applied/);
      assert.equal(await page.locator('#ConfigContent').isVisible(), true, 'Settings stays open during quiet save');
      assert.equal(await page.locator('#ConfigSaved').isVisible(), false, 'Old ConfigSaved gate is never shown');
      await waitFor(async () => await page.locator('#ConfigSaveBar').isHidden(), 5000, 'save bar hides after hot save');

      const stAfter = await rpc(base, 'status');
      assert(stAfter.ConfigGeneration > stBefore.ConfigGeneration, `ConfigGeneration incremented (${stBefore.ConfigGeneration} -> ${stAfter.ConfigGeneration})`);
      assert.deepEqual(stAfter.RestartRequired, []);
      assert.equal(stAfter.DownloadLimit, 512 * 1024, 'DownloadRate applied live');
      assert.equal(stAfter.NewsServers[0].Active, false, 'Server1 toggled inactive live');

      // Toast fades out cleanly on its own
      await waitFor(async () => await page.locator('#ConfigHotToast').isHidden(), 6000, 'toast fades out');

      // Re-enable Server1 live so at least one active server remains for subsequent tests
      await page.locator('#S_Server1_Active').click();
      await page.locator('#ConfigSaveBar_Save').click();
      await page.locator('#ConfigHotToast').waitFor({ state: 'visible', timeout: 8000 });
      const stRe = await rpc(base, 'status');
      assert.equal(stRe.NewsServers[0].Active, true, 'Server1 re-enabled live');
      await waitFor(async () => await page.locator('#ConfigSaveBar').isHidden(), 5000, 'save bar hides after re-enable');
    });

    await check('RowSelect browser preference updates existing Fasttable instances live without reload', async () => {
      const before = await page.evaluate(() => ({
        dl: $('#DownloadsTable').data('fasttable').config.rowSelect,
        hist: $('#HistoryTable').data('fasttable').config.rowSelect,
        msg: $('#MessagesTable').data('fasttable').config.rowSelect,
      }));
      assert.equal(before.dl, false);
      assert.equal(before.hist, false);
      assert.equal(before.msg, false);

      await page.evaluate(() => {
        var opt = Config.findOptionByName('RowSelect');
        if (!opt) throw new Error('RowSelect option not found');
        Config.setMode && Config.setMode('expert');
        Config.showSection('WEB-INTERFACE', false);
      });
      await page.locator('#S_RowSelect').click();
      await page.locator('#ConfigSaveBar_Save').click();
      await page.locator('#ConfigHotToast').waitFor({ state: 'visible', timeout: 8000 });
      await waitFor(async () => await page.locator('#ConfigSaveBar').isHidden(), 5000, 'save bar hides after RowSelect enable');

      const enabled = await page.evaluate(() => ({
        ui: UISettings.rowSelect,
        dl: $('#DownloadsTable').data('fasttable').config.rowSelect,
        hist: $('#HistoryTable').data('fasttable').config.rowSelect,
        msg: $('#MessagesTable').data('fasttable').config.rowSelect,
      }));
      assert.equal(enabled.ui, true);
      assert.equal(enabled.dl, true, 'DownloadsTable rowSelect updated live');
      assert.equal(enabled.hist, true, 'HistoryTable rowSelect updated live');
      assert.equal(enabled.msg, false, 'MessagesTable stays non-row-selectable');

      await page.locator('#S_RowSelect').click();
      await page.locator('#ConfigSaveBar_Save').click();
      await waitFor(async () => await page.locator('#ConfigSaveBar').isHidden(), 5000, 'save bar hides after RowSelect disable');
      const disabled = await page.evaluate(() => ({
        dl: $('#DownloadsTable').data('fasttable').config.rowSelect,
        hist: $('#HistoryTable').data('fasttable').config.rowSelect,
      }));
      assert.equal(disabled.dl, false);
      assert.equal(disabled.hist, false);
    });

    await check('structural change triggers persistent RestartRequired banner until Restart now', async () => {
      const stBefore = await rpc(base, 'status');
      await page.evaluate(() => Config.showSection('PATHS', false));
      const queue2 = path.join(work, 'main', 'queue2');
      await page.locator('#S_QueueDir').fill(queue2);
      await page.locator('#S_QueueDir').dispatchEvent('change');
      await page.locator('#ConfigSaveBar_Save').click();

      await waitFor(async () => {
        const toast = page.locator('#ConfigHotToast');
        return (await toast.isVisible()) && /restart required/i.test((await toast.textContent()) || '');
      }, 8000, 'toast updates to restart required');
      await page.locator('#ConfigRestartBanner').waitFor({ state: 'visible', timeout: 5000 });
      assert.match(await page.locator('#ConfigRestartBanner_List').textContent(), /QueueDir/);

      // Banner persists across page reload before daemon restart
      await page.reload();
      await page.locator('#ConfigTabLink').click();
      await page.locator('#ConfigRestartBanner').waitFor({ state: 'visible', timeout: 8000 });
      assert.match(await page.locator('#ConfigRestartBanner_List').textContent(), /QueueDir/);

      reloading = true;
      await page.locator('#ConfigRestartNow').click();
      await page.waitForURL(base.href + '**', { timeout: 30000 });
      await waitFor(async () => {
        const st = await rpc(base, 'status');
        return st && st.RestartRequired.length === 0 && st.ConfigGeneration === 1 && st.UpTimeSec <= stBefore.UpTimeSec + 5;
      }, 30000, 'daemon restarted and RestartRequired cleared');
      reloading = false;
      await page.locator('#ConfigTabLink').click();
      await page.locator('#ConfigMode').waitFor({ state: 'visible', timeout: 10000 });
      assert.equal(await page.locator('#ConfigRestartBanner').isHidden(), true, 'Restart banner gone after restart');
    });

    if (errors.length) failures.push('console/page errors: ' + errors.join('; '));
    await context.close();
  } finally {
    await browser.close();
    daemon.kill('SIGTERM');
    await new Promise(r => setTimeout(r, 800));
    try { daemon.kill('SIGKILL'); } catch {}
    fs.rmSync(work, { recursive: true, force: true });
  }

  if (failures.length) {
    console.error(`settings-hot-reload: ${failures.length} of ${cases} failed:\n` + failures.join('\n'));
    process.exit(1);
  }
  console.log(`settings-hot-reload: ${cases} cases passed`);
})();
