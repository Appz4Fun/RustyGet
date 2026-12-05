// Per-Server SSL Cipher & Optimize Inspector — Option A ("Cipher Mini-Window").
// Usage: node tests/webui/settings-cipher-inspect.js http://127.0.0.1:17999/
const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const { fixtureURL } = require('./workspace-fixture');
const { installDetailsFixture } = require('./details-fixture');

(async () => {
  const base = fixtureURL(process.argv[2] || 'http://127.0.0.1:17999/');
  const browser = await chromium.launch(process.env.NZBGET_CHROME_CHANNEL === 'none' ? {} : { channel: process.env.NZBGET_CHROME_CHANNEL || 'chrome' })
    .catch(() => chromium.launch());
  const failures = [];
  let cases = 0;
  try {
    for (const theme of ['light', 'dark']) for (const width of [1280, 390]) {
      const context = await browser.newContext({ viewport: { width, height: 900 } });
      await context.addInitScript(t => localStorage.setItem('Theme', t), theme);
      await context.addInitScript(() => localStorage.setItem('SettingsMode', 'expert'));
      const page = await context.newPage();
      const errors = [], inspectCalls = [];
      let statusStep = 0;
      page.on('pageerror', e => errors.push(e.message));
      await installDetailsFixture(page, base, [], { patchReply: (method, result) => {
        if (method === 'config' || method === 'loadconfig') {
          const set = (name, value) => { const o = result.find(x => x.Name === name); if (o) o.Value = value; else result.push({ Name: name, Value: value }); };
          set('Server1.Host', 'news.newshosting.com');
          set('Server1.Encryption', 'yes');
          set('Server1.Cipher', '');
        }
        return result;
      } });

      const baseSuites = [
        { Name: 'TLS_AES_128_GCM_SHA256', Protocol: 'TLS 1.3', Algorithm: 'AES-128-GCM', HwAccel: 'AES-NI', Grade: 'A+', LocalBytesPerSec: 5420000000, EstCpuAt1GbpsPct: 2.3, Supported: true, HandshakeMs: 28.4, KeyExchange: 'X25519', Message: 'Supported' },
        { Name: 'TLS_AES_256_GCM_SHA384', Protocol: 'TLS 1.3', Algorithm: 'AES-256-GCM', HwAccel: 'AES-NI', Grade: 'A+', LocalBytesPerSec: 4180000000, EstCpuAt1GbpsPct: 3.0, Supported: false, HandshakeMs: null, KeyExchange: '', Message: 'Rejected by server' },
        { Name: 'TLS_CHACHA20_POLY1305_SHA256', Protocol: 'TLS 1.3', Algorithm: 'CHACHA20-POLY1305', HwAccel: 'AVX2', Grade: 'A+', LocalBytesPerSec: 2310000000, EstCpuAt1GbpsPct: 5.4, Supported: true, HandshakeMs: 29.1, KeyExchange: 'X25519', Message: 'Supported' }
      ];

      await page.route(/\/jsonrpc/, async route => {
        const rpc = route.request().method() === 'POST' ? route.request().postDataJSON() : null;
        if (!rpc || !rpc.method.startsWith('tlscipherinspect')) return route.fallback();
        inspectCalls.push({ method: rpc.method, params: rpc.params });
        if (rpc.method === 'tlscipherinspectstart') {
          statusStep = 0;
          return route.fulfill({ contentType: 'application/json', json: { id: rpc.id, result: {
            Available: true, JobID: 'inspect-42', State: 'probing',
            Message: 'Probing 3 TLS suites on news.newshosting.com:563…',
            Host: 'news.newshosting.com', Port: 563, CpuLabel: 'x86-64 (AES-NI + AVX2)',
            EndpointIP: '', CertSubject: '', CertIssuer: '', CertValidDays: null, SniOk: false,
            RecommendedCipher: '', CompletedProbes: 0, TotalProbes: 3,
            Suites: baseSuites.map(s => ({ ...s, Supported: null, HandshakeMs: null, KeyExchange: '', Message: 'Waiting' }))
          } } });
        }
        if (rpc.method === 'tlscipherinspectcancel') {
          return route.fulfill({ contentType: 'application/json', json: { id: rpc.id, result: {
            Available: true, JobID: 'inspect-42', State: 'cancelled', Message: 'Cancelled', Suites: []
          } } });
        }
        statusStep++;
        return route.fulfill({ contentType: 'application/json', json: { id: rpc.id, result: {
          Available: true, JobID: 'inspect-42', State: 'completed',
          Message: 'Recommended fastest supported cipher: TLS_AES_128_GCM_SHA256',
          Host: 'news.newshosting.com', Port: 563, CpuLabel: 'x86-64 (AES-NI + AVX2)',
          EndpointIP: '85.12.62.214', CertSubject: 'CN=*.newshosting.com <img src=x>',
          CertIssuer: 'DigiCert Inc', CertValidDays: 241, SniOk: true,
          RecommendedCipher: 'TLS_AES_128_GCM_SHA256', CompletedProbes: 3, TotalProbes: 3,
          Suites: baseSuites
        } } });
      });

      await page.goto(base.href);
      await page.locator('#DownloadsTable tbody tr').first().waitFor();
      await page.evaluate(() => $('a[href="#ConfigTab"]').first().click());
      await page.waitForFunction(() => document.querySelector('#ConfigMode'));
      await page.evaluate(() => Config.showSection('NEWS-SERVERS', false));
      await page.waitForTimeout(200);
      await page.locator('.config-list-row.NEWS-SERVERS.multiid1 .config-list-edit').click();
      await page.waitForTimeout(150);

      const check = async (label, action) => {
        cases++;
        try { await action(); } catch (error) { failures.push(`${theme}/${width}/${label}: ${error.message}`); }
      };
      const modal = page.locator('#ServerCipherDialog');

      await check('inline cipher row shows Auto Fastest badge and opens Option A Cipher Mini-Window', async () => {
        const cipherWrap = page.locator('#S_Server1_Cipher').locator('xpath=..');
        assert.equal(await cipherWrap.locator('.config-cipher__badge').textContent(), 'Auto Fastest');
        await cipherWrap.locator('.config-cipher__optimize').click();
        await modal.waitFor({ state: 'visible' });
        await page.waitForFunction(() => /Recommended fastest/.test($('#ServerCipherMessage').text()) && $('#ServerCipherKpiHs').text().includes('28.4 ms'), null, { timeout: 5000 });
        assert.equal(await modal.locator('#ServerCipherDropdown').inputValue(), 'TLS_AES_128_GCM_SHA256');
        assert.match(await modal.locator('#ServerCipherKpiAccel').textContent(), /Accel: AES-NI/);
        assert.match(await modal.locator('#ServerCipherKpiHs').textContent(), /28\.4 ms/);
        assert.match(await modal.locator('#ServerCipherKpiKex').textContent(), /TLS 1\.3 · KEX X25519/);
        assert.match(await modal.locator('#ServerCipherKpiCpu').textContent(), /~2\.3% core/);
        assert.match(await modal.locator('#ServerCipherKpiGrade').textContent(), /Security grade A\+/);
        assert.match(await modal.locator('#ServerCipherKpiTarget').textContent(), /85\.12\.62\.214:563/);
        assert.match(await modal.locator('#ServerCipherKpiCert').textContent(), /DigiCert Inc · valid 241d · SNI OK/);
        assert.equal(await modal.locator('img,script').count(), 0, 'Cert subject is XSS-escaped');
      });

      await check('clicking another table row updates KPIs, and unsupported suites disable Pin Selected', async () => {
        await modal.locator('tr[data-pick-suite="TLS_AES_256_GCM_SHA384"]').click();
        assert.equal(await modal.locator('#ServerCipherDropdown').inputValue(), 'TLS_AES_256_GCM_SHA384');
        assert.equal(await modal.locator('#ServerCipherKpiHs').textContent(), 'Rejected');
        assert.equal(await modal.locator('#ServerCipherPinBtn').isDisabled(), true);

        await modal.locator('tr[data-pick-suite="TLS_CHACHA20_POLY1305_SHA256"]').click();
        assert.equal(await modal.locator('#ServerCipherPinBtn').isDisabled(), false);
        assert.match(await modal.locator('#ServerCipherKpiCpu').textContent(), /~5\.4% core/);

        await modal.locator('#ServerCipherPinBtn').click();
        assert.equal(await page.evaluate(() => Config.getOptionValue(Config.findOptionByName('Server1.Cipher'))), 'TLS_CHACHA20_POLY1305_SHA256');
        const cipherWrap = page.locator('#S_Server1_Cipher').locator('xpath=..');
        assert.equal(await cipherWrap.locator('.config-cipher__badge').textContent(), 'Pinned');
        assert.match(await cipherWrap.locator('.config-cipher__strip').textContent(), /2\.31 GB\/s local \(AVX2\)/);

        await modal.locator('#ServerCipherAutoBtn').click();
        assert.equal(await page.evaluate(() => Config.getOptionValue(Config.findOptionByName('Server1.Cipher'))), '');
        assert.equal(await cipherWrap.locator('.config-cipher__badge').textContent(), 'Auto Fastest');

        // Re-run Optimize sends force_rebench=true
        await modal.locator('#ServerCipherReprobeBtn').click();
        await page.waitForFunction(() => !$('#ServerCipherReprobeBtn').prop('disabled') && /Recommended fastest/.test($('#ServerCipherMessage').text()), null, { timeout: 5000 });
        const lastStart = inspectCalls.filter(x => x.method === 'tlscipherinspectstart').pop();
        assert.equal(lastStart.params[7], true);

        const bounds = await modal.boundingBox();
        assert(bounds.x >= -1 && bounds.x + bounds.width <= width + 1, 'Cipher Mini-Window fits viewport');
        await modal.locator('#ServerCipherClose').click();
        await modal.waitFor({ state: 'hidden' });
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
  console.log(`settings-cipher-inspect: ${cases} cases passed`);
})();
