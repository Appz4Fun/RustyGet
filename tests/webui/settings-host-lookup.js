// News server host lookup + Split Route Atlas (Option B):
// - Inline Active Route card shows the actively-pinned or Auto-fastest IP immediately,
//   with latency, hop count (from background traceroute), GeoIP City/State/Country,
//   ASN/Org, and reachable summary.
// - "Inspect IPs & Route" opens the Split Route Atlas modal with left endpoint cards,
//   default selection on the active IP, live active traceroute (hop #, IP, PTR, ASN +
//   handoff marker, GeoIP City/State/Country, latency bar), Check Logins, Re-trace,
//   and Auto vs Pin Selected.
// Usage: node tests/webui/settings-host-lookup.js http://127.0.0.1:17999/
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
    for (const theme of ['light', 'dark']) for (const [width, height] of [[1440, 900], [390, 844]]) {
      const context = await browser.newContext({ viewport: { width, height } });
      await context.addInitScript(t => localStorage.setItem('Theme', t), theme);
      await context.addInitScript(() => localStorage.removeItem('SettingsMode'));
      const page = await context.newPage();
      const errors = [], lookups = [], tests = [], traces = [];
      let geoip = true;
      page.on('pageerror', e => errors.push(e.message));
      await installDetailsFixture(page, base, [], { patchReply: (method, result) => {
        if (method === 'config' || method === 'loadconfig') {
          const set = (name, value) => { const o = result.find(x => x.Name === name); if (o) o.Value = value; else result.push({ Name: name, Value: value }); };
          set('Server1.Encryption', 'yes'); set('Server1.CertVerification', 'strict');
          set('Server2.Host', 'news.example.com'); set('Server2.Port', '563'); set('Server2.Encryption', 'yes');
        }
        return result;
      } });
      const sampleTrace = (ip) => ({
        JobID: 'trace-' + ip,
        TargetIP: ip,
        Family: ip.indexOf(':') !== -1 ? 6 : 4,
        State: 'completed',
        Tool: 'mtr',
        Error: '',
        Reached: true,
        HopCount: 3,
        Hops: [
          { Hop: 1, IP: '192.168.1.1', PTR: 'gw.lan', LatencyMs: 0.4, ASN: 0, Org: 'Private LAN', City: 'Local', State: '', Country: '', CountryName: '' },
          { Hop: 2, IP: '12.122.138.94', PTR: 'cr2.dlstx.att.net', LatencyMs: 13.8, ASN: 7018, Org: 'AT&T Services <img src=x>', City: 'Dallas', State: 'TX', Country: 'US', CountryName: 'United States' },
          { Hop: 3, IP: ip, PTR: 'edge1.example.nl', LatencyMs: 22.1, ASN: 64500, Org: 'Example Net', City: 'Amsterdam', State: 'NH', Country: 'NL', CountryName: 'Netherlands' }
        ]
      });
      await page.route(/\/jsonrpc/, async route => {
        const rpc = route.request().method() === 'POST' ? route.request().postDataJSON() : null;
        if (rpc && rpc.method === 'testserver') {
          tests.push(rpc.params);
          await new Promise(r => setTimeout(r, 30));
          return route.fulfill({ contentType: 'application/json', json: { id: rpc.id, result: rpc.params[8] === '192.0.2.10' ? '' : 'Authentication failed for user' } });
        }
        if (rpc && rpc.method === 'hosttracestart') {
          const ip = rpc.params[0];
          traces.push(ip);
          return route.fulfill({ contentType: 'application/json', json: { id: rpc.id, result: sampleTrace(ip) } });
        }
        if (rpc && (rpc.method === 'hosttracestatus' || rpc.method === 'hosttracecancel')) {
          return route.fulfill({ contentType: 'application/json', json: { id: rpc.id, result: sampleTrace('192.0.2.10') } });
        }
        if (!rpc || rpc.method !== 'hostlookup') return route.fallback();
        lookups.push(rpc.params);
        const [host, port] = rpc.params;
        if (host === 'slow.example.com') {
          await new Promise(r => setTimeout(r, 300));
          return route.fulfill({ contentType: 'application/json', json: { id: rpc.id, result: {
            Host: host, Port: port, Error: '', GeoIP: geoip, ActiveIP: '198.51.100.7', ActiveMode: 'auto', FastestIP: '198.51.100.7',
            Addresses: [{ IP: '198.51.100.7', Family: 4, City: '', State: '', StateName: '', Country: '', CountryName: '', ASN: 0, Org: '', PTR: '', Hops: null, LatencyMs: 5, Active: true }]
          } } });
        }
        if (host === 'mixed.example.com') {
          return route.fulfill({ contentType: 'application/json', json: { id: rpc.id, result: {
            Host: host, Port: port, Error: '', GeoIP: geoip, ActiveIP: '::ffff:192.0.2.1', ActiveMode: 'auto', FastestIP: '::ffff:192.0.2.1',
            Addresses: [{ IP: '::ffff:192.0.2.1', Family: 6, City: '', State: '', StateName: '', Country: '', CountryName: '', ASN: 0, Org: '', PTR: '', Hops: null, LatencyMs: 3, Active: true }]
          } } });
        }
        const addrs = [
          { IP: '192.0.2.10', Family: 4, City: geoip ? 'Amsterdam' : '', State: geoip ? 'NH' : '', StateName: geoip ? 'North Holland' : '', Country: geoip ? 'NL' : '', CountryName: geoip ? 'Netherlands' : '', ASN: geoip ? 64500 : 0, Org: geoip ? 'Example Net' : '', PTR: 'edge1.example.nl', Hops: null, LatencyMs: 12.4, Active: true },
          { IP: '2001:db8::10', Family: 6, City: '', State: '', StateName: '', Country: '', CountryName: '', ASN: 0, Org: '', PTR: '', Hops: null, LatencyMs: null, Active: false }
        ].filter(a => host === 'news.example.com' || host === '192.0.2.10' || a.IP === host);
        const result = host === 'nowhere.invalid'
          ? { Host: host, Port: port, Error: 'Could not resolve nowhere.invalid', GeoIP: geoip, ActiveIP: '', ActiveMode: 'auto', FastestIP: '', Addresses: [] }
          : { Host: host, Port: port, Error: '', GeoIP: geoip, ActiveIP: addrs[0] ? addrs[0].IP : '', ActiveMode: 'auto', FastestIP: addrs[0] ? addrs[0].IP : '', Addresses: addrs };
        return route.fulfill({ contentType: 'application/json', json: { id: rpc.id, result } });
      });

      await page.goto(base.href);
      await page.locator('#DownloadsTable tbody tr').first().waitFor();
      await page.evaluate(() => $('a[href="#ConfigTab"]').first().click());
      await page.waitForFunction(() => document.querySelector('#ConfigMode'));
      await page.evaluate(() => Config.showSection('NEWS-SERVERS', false));
      await page.waitForTimeout(200);

      const check = async (label, action) => {
        cases++;
        try { await action(); } catch (error) { failures.push(`${theme}/${width}/${label}: ${error.message}`); }
      };
      const host = page.locator('#S_Server1_Host');
      const box = page.locator('.config-host-lookup[data-multiid="1"]');
      const modal = page.locator('#HostRouteDialog');
      const address = (n = 1) => page.evaluate(n => Config.getOptionValue(Config.findOptionByName('Server' + n + '.Address')), n);
      const certValue = () => page.evaluate(() => String(Config.getOptionValue(Config.findOptionByName('Server1.CertVerification'))).toLowerCase());

      await check('Simple mode exposes Route button on saved row, auto-loads lookup on Edit, and shows Cipher Optimize', async () => {
        assert.equal(await page.evaluate(() => Config.mode()), 'simple');
        const routeBtn2 = page.locator('.config-list-row.NEWS-SERVERS.multiid2 .config-list-route');
        assert(await routeBtn2.isVisible(), 'Row Route button visible for saved server');
        await routeBtn2.click();
        await modal.waitFor({ state: 'visible' });
        await page.waitForFunction(() => /192\.0\.2\.10/.test($('#HostRouteRail').text()), null, { timeout: 5000 });
        await page.waitForFunction(() => /edge1\.example\.nl/.test($('#HostRouteTrace').text()), null, { timeout: 5000 });
        await modal.locator('#HostRouteClose').click();
        await modal.waitFor({ state: 'hidden' });

        await page.locator('.config-list-row.NEWS-SERVERS.multiid2 .config-list-edit').click();
        await page.waitForFunction(() => /Auto \u2192 192\.0\.2\.10/.test($('.config-host-lookup[data-multiid="2"]').text()), null, { timeout: 5000 });
        assert(await page.locator('.config-host-lookup[data-multiid="2"] .config-host-lookup__open').isVisible(), 'Host lookup opens without retyping Host');
        assert(await page.locator('#S_Server2_Cipher').locator('xpath=..').locator('.config-cipher__optimize').isVisible(), 'Cipher Optimize visible in Simple mode');
        if (width >= 1180) await page.locator('#ConfigServerPane .config-pane__close').click();
        else await page.locator('.config-list-row.NEWS-SERVERS.multiid2 .config-list-edit').click();
        await page.waitForTimeout(150);
        await page.locator('#ConfigMode button[data-mode="expert"]').click();
        await page.waitForTimeout(150);
        await page.locator('.config-list-row.NEWS-SERVERS.multiid1 .config-list-edit').click();
        await page.waitForTimeout(150);
      });

      await check('typing a host shows compact Active Route summary with immediate Auto IP & hops', async () => {
        await host.fill('news.example.com');
        await page.waitForFunction(() => /Auto \u2192 192\.0\.2\.10/.test($('.config-host-lookup[data-multiid="1"]').text()), null, { timeout: 5000 });
        await page.waitForFunction(() => /3 hops/.test($('.config-host-lookup[data-multiid="1"]').text()), null, { timeout: 5000 });
        assert.deepEqual(lookups.pop(), ['news.example.com', 563, 1]);
        const text = await box.textContent();
        assert.match(text, /2 addresses for news\.example\.com/);
        assert.match(text, /192\.0\.2\.10/);
        assert.match(text, /12\.4 ms/);
        assert.match(text, /Amsterdam, NH, NL/);
        assert.match(text, /AS64500 Example Net/);
        assert.match(text, /1\/2 IPs reachable/);
        assert.match(text, /IP location data by DB-IP/);
        assert.equal(await box.locator('.config-host-lookup__open').count(), 1);
      });

      await check('Split Route Atlas modal defaults to active IP, shows traceroute, Check Logins, and Pin/Auto', async () => {
        await box.locator('.config-host-lookup__open').click();
        await modal.waitFor({ state: 'visible' });
        assert.equal(await modal.locator('.host-route__ep.is-selected').getAttribute('data-select-ip'), '192.0.2.10');
        assert.equal(await modal.locator('.host-route__ep').count(), 2);
        // Active traceroute shows PTR, ASN, handoff pill, GeoIP, latency bar, zero XSS HTML elements
        await page.waitForFunction(() => /edge1\.example\.nl/.test($('#HostRouteTrace').text()), null, { timeout: 5000 });
        assert.equal(await modal.locator('img,script').count(), 0, 'Untrusted Org stays plain text');
        assert.match(await modal.locator('#HostRouteTrace').textContent(), /cr2\.dlstx\.att\.net/);
        assert.match(await modal.locator('#HostRouteTrace').textContent(), /handoff/);
        assert.match(await modal.locator('#HostRouteTrace').textContent(), /Dallas, TX, US/);

        // Check logins across endpoints
        tests.length = 0;
        await modal.locator('#HostRouteLoginBtn').click();
        await page.waitForFunction(() => /Authentication failed/.test($('#HostRouteRail').text()), null, { timeout: 5000 });
        assert.deepEqual(tests.map(t => t[8]), ['192.0.2.10', '2001:db8::10']);
        assert.equal(tests[0][0], 'news.example.com', 'host name preserved for TLS');

        // Pin selected endpoint
        const addrWrap = page.locator('#S_Server1_Address').locator('xpath=..');
        assert(await addrWrap.locator('.config-address__inspect').isVisible(), 'Expert Address field has Inspect IPs & Route button');
        assert.equal(await addrWrap.locator('.config-address__badge').textContent(), 'Auto Fastest');
        await modal.locator('#HostRoutePinBtn').click();
        await page.waitForFunction(() => Config.getOptionValue(Config.findOptionByName('Server1.Address')) === '192.0.2.10', null, { timeout: 5000 });
        assert.equal(await addrWrap.locator('.config-address__badge').textContent(), 'Pinned');
        assert.equal(await host.inputValue(), 'news.example.com');
        assert.equal(await certValue(), 'strict');

        // Viewport bounds check (no horizontal overflow)
        const bounds = await modal.boundingBox();
        assert(bounds.x >= -1 && bounds.x + bounds.width <= width + 1, 'Split Route Atlas fits viewport');

        // Revert to Auto and close modal
        await modal.locator('#HostRouteAutoBtn').click();
        await page.waitForFunction(() => Config.getOptionValue(Config.findOptionByName('Server1.Address')) === '', null, { timeout: 5000 });
        assert.equal(await addrWrap.locator('.config-address__badge').textContent(), 'Auto Fastest');
        await modal.locator('#HostRouteClose').click();
        await modal.waitFor({ state: 'hidden' });
      });

      await check('an address in Host (the old pin) moves to Address with "Use the name again"', async () => {
        await host.fill('192.0.2.10');
        await page.waitForFunction(() => /Host is an address \(news\.example\.com\)/.test($('.config-host-lookup[data-multiid="1"]').text()), null, { timeout: 5000 });
        await box.locator('.config-host-lookup__use-name').click();
        await page.waitForFunction(() => $('#S_Server1_Host').val() === 'news.example.com', null, { timeout: 5000 });
        assert.equal(await address(), '192.0.2.10');
        await page.waitForFunction(() => /Pinned: 192\.0\.2\.10/.test($('.config-host-lookup[data-multiid="1"]').text()), null, { timeout: 5000 });
        await box.locator('.config-host-lookup__open').click();
        await modal.waitFor({ state: 'visible' });
        await modal.locator('#HostRouteAutoBtn').click();
        await page.waitForFunction(() => Config.getOptionValue(Config.findOptionByName('Server1.Address')) === '', null, { timeout: 5000 });
        await modal.locator('#HostRouteClose').click();
        await modal.waitFor({ state: 'hidden' });
      });

      await check('a pinned address the host no longer has warns and offers Switch to Auto', async () => {
        await page.evaluate(() => Config.setOptionValue(Config.findOptionByName('Server1.Address'), '203.0.113.9'));
        await host.fill('slow.example.com');
        await page.waitForFunction(() => /slow\.example\.com/.test($('.config-host-lookup[data-multiid="1"]').text()), null, { timeout: 5000 });
        await host.fill('news.example.com');
        await page.waitForFunction(() => /Not an address of this host now/.test($('.config-host-lookup[data-multiid="1"]').text()), null, { timeout: 5000 });
        await box.locator('.config-host-lookup__switch-auto').click();
        await page.waitForFunction(() => Config.getOptionValue(Config.findOptionByName('Server1.Address')) === '', null, { timeout: 5000 });
      });

      await check('a name that does not resolve says so, and no location files says so', async () => {
        await host.fill('nowhere.invalid');
        await page.waitForFunction(() => /Could not resolve/.test($('.config-host-lookup[data-multiid="1"]').text()), null, { timeout: 5000 });
        geoip = false;
        await host.fill('news.example.com');
        await page.waitForFunction(() => /DB-IP Lite files/.test($('.config-host-lookup[data-multiid="1"]').text()), null, { timeout: 5000 });
        assert.doesNotMatch(await box.textContent(), /AS64500/);
        geoip = true;
      });

      await check('a new port and turning encryption on look up again cleanly', async () => {
        await host.fill('news.example.com');
        await page.waitForFunction(() => /2 addresses/.test($('.config-host-lookup[data-multiid="1"]').text()), null, { timeout: 5000 });
        await page.locator('#S_Server1_Port').fill('119');
        await page.waitForTimeout(900);
        assert.deepEqual(lookups[lookups.length - 1].slice(0, 2), ['news.example.com', 119]);
        const encryption = v => page.evaluate(v => Config.switchClick($('#S_Server1_Encryption .btn').filter(function() { return String($(this).attr('data-value')).toLowerCase() === v; })[0]), v);
        await encryption('no');
        await encryption('yes');
        assert.equal(await page.inputValue('#S_Server1_Port'), '563');
        await page.waitForFunction(n => n.length && n[n.length - 1][1] === 563, lookups, { timeout: 5000 });
      });

      await check('typing again makes a pending reply stale at once', async () => {
        await host.fill('slow.example.com');
        await page.waitForFunction(() => /Looking up slow/.test($('.config-host-lookup[data-multiid="1"]').text()), null, { timeout: 5000 });
        await host.fill('news.example.com');
        await page.waitForTimeout(450);
        assert.doesNotMatch(await box.textContent(), /198\.51\.100\.7/);
        await page.waitForFunction(() => /2 addresses for news/.test($('.config-host-lookup[data-multiid="1"]').text()), null, { timeout: 5000 });
      });

      await check('picking another family IP via modal sets IpVersion to Automatic', async () => {
        const ipVersion = v => page.evaluate(v => Config.switchClick($('#S_Server1_IpVersion .btn').filter(function() { return String($(this).attr('data-value')).toLowerCase() === v; })[0]), v);
        await ipVersion('ipv6');
        await page.waitForFunction(() => /1 address for news/.test($('.config-host-lookup[data-multiid="1"]').text()), null, { timeout: 5000 });
        assert.doesNotMatch(await box.textContent(), /192\.0\.2\.10/);
        await ipVersion('auto');
        await page.waitForFunction(() => /2 addresses for news/.test($('.config-host-lookup[data-multiid="1"]').text()), null, { timeout: 5000 });
        await host.fill('mixed.example.com');
        await page.waitForFunction(() => /1 address for mixed/.test($('.config-host-lookup[data-multiid="1"]').text()), null, { timeout: 5000 });
        await page.evaluate(() => Config.pickHostInspectAddress($('#S_Server1_Host').siblings('.config-host-lookup'), '::ffff:192.0.2.1'));
        await page.waitForFunction(() => Config.getOptionValue(Config.findOptionByName('Server1.Address')) === '::ffff:192.0.2.1', null, { timeout: 5000 });
        await page.evaluate(() => Config.pickHostInspectAddress($('#S_Server1_Host').siblings('.config-host-lookup'), ''));
        await page.waitForFunction(() => Config.getOptionValue(Config.findOptionByName('Server1.Address')) === '', null, { timeout: 5000 });
        await host.fill('news.example.com');
        await page.waitForFunction(() => /2 addresses for news/.test($('.config-host-lookup[data-multiid="1"]').text()), null, { timeout: 5000 });
      });

      await check('moving a server keeps its lookup with it', async () => {
        await page.evaluate(() => Config.moveSet($('<a data-multiid="1"></a>')[0], 'Server', 'NEWS-SERVERS', 'down'));
        await page.waitForTimeout(200);
        assert.equal(await page.inputValue('#S_Server2_Host'), 'news.example.com');
        assert.equal(await page.evaluate(() => $('#S_Server2_Host').siblings('.config-host-lookup').attr('data-multiid')), '2');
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
  console.log(`settings-host-lookup: ${cases} cases passed`);
})();
