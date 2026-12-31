// Browser checks for the Ragnar-Rocket dashboard.
// Runs the real UI in headless Chromium at a desktop viewport and at narrow
// Android-sized viewports, with the API served locally (desktop fetch style
// and the synchronous RocketAndroid bridge style).
const http = require('http');
const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

const UI = path.join(__dirname, '..', 'internal', 'desktop', 'ui');
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
};

const PROFILE = {
  id: 'p1',
  name: 'Ragnar-hesham-TROJAN',
  mode: 'slowdns-xray',
  proto: 'trojan',
  serverHost: 'fares.cc.cd',
  serverPort: 443,
  uuid: 'password-123',
  network: 'websocket',
  path: '/',
  security: 'tls',
  tls: 'tls',
  sni: 'fares.cc.cd',
  dnsTunnel: 'slowdns',
  ns: 'n.fares.cc.cd',
  pubkey: 'db6710a1d0ab317f2bf0fe181' + '0'.repeat(42),
  resolver: '188.31.250.128:53',
  sessions: 8,
  udpRelay: 'off',
  allowInsecure: false,
  mux: false,
  tfo: false,
  fragment: 'off',
};

function statusIdle(over = {}) {
  return {
    version: '0.5.4', windows: false, admin: false, state: 'idle', error: '', seconds: 0, port: 0,
    mode: '', sessions: 0, vpn: true, active: '',
    stats: { up: 0, down: 0, active: 0, running: false, udpEnabled: false, lanes: [], online: 0, reconnecting: 0, standby: 0, autoPing: false },
    ...over,
  };
}

function statusOnline(over = {}) {
  return {
    version: '0.5.4', windows: false, admin: false, state: 'online', error: '', seconds: 5, port: 1080,
    mode: 'slowdns-xray', sessions: 8, vpn: true, active: 'p1',
    stats: {
      up: 0, down: 0, active: 1, running: true, udpEnabled: false,
      lanes: [{ id: 1, state: 'online', resolver: '188.31.250.128:53', pingMs: null, up: 0, down: 0, active: 1 }],
      online: 1, reconnecting: 0, standby: 0, autoPing: false,
    },
    ...over,
  };
}

function startServer() {
  const server = http.createServer((req, res) => {
    const clean = decodeURIComponent(req.url.split('?')[0]).replace(/^\/+/, '') || 'index.html';
    const file = path.join(UI, clean);
    if (!file.startsWith(UI) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
      res.writeHead(404);
      res.end('not found');
      return;
    }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    fs.createReadStream(file).pipe(res);
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}

let failures = 0;
function assert(cond, msg) {
  if (cond) console.log('ok -', msg);
  else {
    failures += 1;
    console.error('ASSERT FAILED:', msg);
  }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function openPage(browser, base, viewport, { api, initScript } = {}) {
  const context = await browser.newContext({ viewport, locale: 'en-US' });
  const page = await context.newPage();
  const pageErrors = [];
  page.on('pageerror', (err) => pageErrors.push(String(err)));
  if (initScript) await page.addInitScript(initScript);
  const calls = [];
  if (api) {
    await page.route('**/api/**', async (route) => {
      const op = route.request().url().split('/api/')[1];
      let data = {};
      try { data = JSON.parse(route.request().postData() || '{}'); } catch {}
      calls.push([op, data]);
      const reply = await api(op, data, calls);
      if (reply === 'ABORT') return route.abort('failed');
      return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(reply) });
    });
  }
  await page.goto(base + '/index.html#testtoken');
  return { context, page, pageErrors, calls };
}

const visible = (box, width, height) => box && box.width > 0 && box.height > 0 && box.x >= -1 && box.x + box.width <= width + 1 && box.y >= -1 && box.y + box.height <= height + 1;

async function boxes(page, selector) {
  return page.locator(selector).evaluateAll((els) =>
    els.map((el) => {
      const r = el.getBoundingClientRect();
      return { x: r.x, y: r.y, width: r.width, height: r.height, top: r.top, bottom: r.bottom, left: r.left, right: r.right };
    }),
  );
}

(async () => {
  const server = await startServer();
  const base = 'http://127.0.0.1:' + server.address().port;
  const browser = await chromium.launch({ headless: true });

  // ---------------------------------------------------------------- desktop
  {
    const W = 1280, H = 900;
    const { context, page, pageErrors } = await openPage(browser, base, { width: W, height: H }, {
      api: (op) => {
        if (op === 'status') return statusOnline();
        if (op === 'profiles') return [PROFILE, { ...PROFILE, id: 'p2', name: 'Second profile' }];
        return {};
      },
    });
    await sleep(2600); // three 1s polls with online session lanes

    assert((await page.textContent('#state')) === 'VPN running', `desktop: online polling with session lanes keeps "VPN running" (got ${await page.textContent('#state')})`);
    assert((await page.textContent('#action')) === 'Disconnect', 'desktop: action stays Disconnect');
    assert(!(await page.isVisible('#notice')) || !(await page.textContent('#notice')).includes('Cannot reach'), 'desktop: no false "Cannot reach the local app"');
    assert((await page.locator('#lanes li').count()) === 1, 'desktop: session lane row rendered');
    assert(pageErrors.length === 0, 'desktop: no uncaught JS errors ' + pageErrors.join('; '));
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), 'desktop: no horizontal overflow');

    const svgInfo = await page.evaluate(() => [...document.querySelectorAll('svg')].map((el) => ({
      box: el.getBoundingClientRect().width + 'x' + el.getBoundingClientRect().height,
      children: el.childElementCount,
    })));
    assert(svgInfo.length >= 8, `desktop: icons exist (${svgInfo.length} svg) `);
    assert(svgInfo.every((s) => s.children > 0), 'desktop: every SVG icon has inline shapes');
    assert(await page.locator('#profiles svg').evaluate((el) => el.getBoundingClientRect().width > 0 && el.childElementCount > 0), 'desktop: toolbar icon visible');
    const title = await page.locator('.configsTitle').evaluate((el) => el.scrollWidth <= el.clientWidth + 1);
    assert(title, 'desktop: Configurations title is not truncated');
    const actionBoxes = await boxes(page, '.configRow .rowActions button');
    assert(actionBoxes.length === 6 && actionBoxes.every((b) => visible(b, W, H)), 'desktop: Edit/Share/Delete buttons visible');
    const rowLayout = await page.locator('.configRow').first().evaluate((row) => {
      const main = row.querySelector('.configMain').getBoundingClientRect();
      const actions = row.querySelector('.rowActions').getBoundingClientRect();
      return actions.left >= main.right - 1;
    });
    assert(rowLayout, 'desktop: actions sit beside the row content');
    await context.close();
  }

  // --------------------------------------------------- narrow Android viewports
  for (const [W, H] of [[390, 844], [360, 740]]) {
    const { context, page, pageErrors, calls } = await openPage(browser, base, { width: W, height: H }, {
      api: (op, data) => {
        if (op === 'status') return statusIdle();
        if (op === 'profiles') return [PROFILE];
        if (op === 'save') return [data];
        if (op === 'export') return { link: 'trojan://pw@fares.cc.cd:443#Ragnar-hesham-TROJAN' };
        return {};
      },
    });
    await sleep(1300);
    const tag = `narrow ${W}px`;

    assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1 && document.body.scrollWidth <= window.innerWidth + 1), `${tag}: no horizontal overflow`);
    assert((await page.textContent('#state')) === 'Disconnected', `${tag}: status renders idle normally`);

    const head = await page.evaluate(() => {
      const label = document.querySelector('.configsHead .sectionLabel').getBoundingClientRect();
      const title = document.querySelector('.configsTitle');
      const r = title.getBoundingClientRect();
      return { stacked: r.top >= label.bottom - 2, fits: title.scrollWidth <= title.clientWidth + 1, right: r.right };
    });
    assert(head.stacked, `${tag}: section label and Configurations title stack vertically`);
    assert(head.fits && head.right <= W - 8, `${tag}: Configurations title is not truncated`);

    const row = await page.evaluate(() => {
      const main = document.querySelector('.configRow .configMain');
      const actions = document.querySelector('.configRow .rowActions');
      const strong = document.querySelector('.configRow .configText strong');
      const mr = main.getBoundingClientRect();
      const ar = actions.getBoundingClientRect();
      const rr = document.querySelector('.configRow').getBoundingClientRect();
      return { below: ar.top >= mr.bottom - 2, rowRight: rr.right, nameFits: strong.scrollWidth <= strong.clientWidth + 1, arRight: ar.right };
    });
    assert(row.below, `${tag}: action bar sits below the profile text`);
    assert(row.rowRight <= W - 8 && row.arRight <= W - 8, `${tag}: profile row and action bar stay inside the viewport`);
    assert(row.nameFits, `${tag}: full profile name wraps without truncation`);

    const actionBoxes = await boxes(page, '.configRow .rowActions button');
    assert(actionBoxes.length === 3, `${tag}: Edit, Share and Delete buttons exist`);
    assert(actionBoxes.every((b) => visible(b, W, H) && b.width >= 36 && b.height >= 36), `${tag}: Edit/Share/Delete are visible and tappable`);

    const iconsOk = await page.evaluate(() =>
      [...document.querySelectorAll('svg')].every((el) => el.childElementCount > 0) &&
      document.querySelector('#help svg').getBoundingClientRect().width > 0 &&
      document.querySelector('#power svg').getBoundingClientRect().width > 0 &&
      document.querySelector('#routeLabel svg').getBoundingClientRect().width > 0);
    assert(iconsOk, `${tag}: visible inline SVG icons render`);

    // --- editor dialog ---
    await page.click('#addConfig');
    await page.click('#addManual');
    await page.waitForSelector('#editorDialog[open]');
    assert(await page.locator('#typeRow svg').evaluate((el) => el.getBoundingClientRect().width > 0 && el.childElementCount > 0), `${tag}: Type row chevron icon visible`);
    assert(await page.locator('button[data-reveal="uuid"] svg').evaluate((el) => el.getBoundingClientRect().width > 0 && el.childElementCount > 0), `${tag}: password reveal eye icon visible`);

    // SlowDNS hints must be padded off the card border.
    await page.click('#dnsTunnelRow');
    await page.locator('#pickerList .pickerRow', { hasText: 'SlowDNS' }).first().click();
    assert((await page.inputValue('#sessions')) === '4', `${tag}: choosing SlowDNS offers the 4-session default`);
    assert((await page.textContent('#sessionsHint')).includes('one resolver'), `${tag}: SlowDNS sessions hint mentions one resolver`);
    assert(await page.locator('#mux').isDisabled(), `${tag}: muxing is disabled while SlowDNS is selected`);
    assert(!(await page.locator('#mux').isChecked()), `${tag}: muxing is turned off for SlowDNS`);
    assert(await page.isVisible('#muxHint'), `${tag}: SlowDNS mux hint is shown`);
    assert((await page.textContent('#slowdnsHint')).includes('plain WebSocket'), `${tag}: SlowDNS hint recommends plain WebSocket`);
    const hint = await page.evaluate(() => {
      const group = document.querySelector('#dnsGroup').getBoundingClientRect();
      const out = {};
      for (const id of ['resolverHint', 'slowdnsHint']) {
        const el = document.getElementById(id);
        const r = el.getBoundingClientRect();
        out[id] = { pad: parseFloat(getComputedStyle(el).paddingLeft), offset: r.left - group.left };
      }
      return out;
    });
    assert(hint.resolverHint.pad >= 10 && hint.resolverHint.offset >= 8, `${tag}: resolver hint is padded (${JSON.stringify(hint.resolverHint)})`);
    assert(hint.slowdnsHint.pad >= 10 && hint.slowdnsHint.offset >= 8, `${tag}: SlowDNS hint is padded (${JSON.stringify(hint.slowdnsHint)})`);

    assert(await page.evaluate(() => {
      const body = document.querySelector('#editorDialog .editorBody');
      return body.scrollWidth <= body.clientWidth + 1;
    }), `${tag}: editor body has no horizontal overflow`);

    // Scroll to the bottom: Share Server / Export must be clean full-width rows, not clipped.
    const footer = await page.evaluate(() => {
      const body = document.querySelector('#editorDialog .editorBody');
      body.scrollTop = body.scrollHeight;
      const bodyRect = body.getBoundingClientRect();
      const quick = document.querySelector('#quickActions').getBoundingClientRect();
      const share = document.querySelector('#shareServer').getBoundingClientRect();
      const exp = document.querySelector('#exportProfile').getBoundingClientRect();
      const value = document.querySelector('#exportProfile .rowValue');
      const vr = value.getBoundingClientRect();
      // The rowValue holds "Link or JSON" plus the chevron; it must stay on one line.
      const textNode = [...value.childNodes].find((n) => n.nodeType === Node.TEXT_NODE);
      const range = document.createRange();
      range.selectNodeContents(textNode || value);
      const lines = Math.round(range.getBoundingClientRect().height);
      return {
        quickInside: quick.bottom <= bodyRect.bottom + 1 && quick.top >= bodyRect.top,
        quickWidth: quick.width,
        shareWidth: share.width, expWidth: exp.width,
        stacked: share.bottom <= exp.top + 2,
        valueLines: vr.height, valueTextHeight: lines, valueFits: value.scrollWidth <= value.clientWidth + 1,
        expRight: exp.right,
        padBottom: parseFloat(getComputedStyle(body).paddingBottom),
      };
    });
    assert(footer.quickInside, `${tag}: Share/Export section is fully visible when scrolled to the bottom`);
    assert(footer.shareWidth >= footer.quickWidth * 0.85 && footer.expWidth >= footer.quickWidth * 0.85, `${tag}: Share Server and Export are full-width rows`);
    assert(footer.stacked, `${tag}: Share Server and Export stack as separate rows`);
    assert(footer.valueLines <= 30 && footer.valueTextHeight <= 24 && footer.valueFits, `${tag}: "Link or JSON" stays on one line (${footer.valueLines}px, text ${footer.valueTextHeight}px)`);
    assert(footer.padBottom >= 26, `${tag}: dialog body has clean bottom padding (${footer.padBottom}px)`);
    assert(footer.expRight <= W - 8, `${tag}: export row stays inside the viewport`);

    // Locale digits (٤٤٣ / ٨) must still parse as integers, and Save sends numbers.
    const parsed = await page.evaluate(() => [window.toInt('٤٤٣', 0), window.toInt('٨', 1), window.toInt('443', 0), window.toInt('', 22)]);
    assert(JSON.stringify(parsed) === JSON.stringify([443, 8, 443, 22]), `${tag}: Arabic-Indic digits parse as integers (${JSON.stringify(parsed)})`);
    await page.fill('#serverHost', 'fares.cc.cd');
    await page.fill('#serverPort', '443');
    await page.fill('#uuid', 'password-123');
    await page.fill('#name', 'Layout Test');
    const pickMode = async (mode) => {
      await page.click('#sessionModeRow');
      await page.locator('#pickerList .pickerRow', { hasText: mode }).first().click();
    };
    assert(await page.textContent('#sessionModeValue') === 'Adaptive' && !await page.isVisible('#sessionTuning'), `${tag}: Adaptive by default`);
    await page.click('#dnsSettings summary');
    const toggleDNS = key => page.locator(`#${key}Row .switch`).click();
    await toggleDNS('dnsQuic');
    assert(await page.isVisible('#certRow') && !await page.isVisible('#keyRow'), `${tag}: QUIC certificate replaces KCP key`);
    await toggleDNS('dnsQuic');
    await page.click('#quickPoll');
    await page.fill('#resolver', 'dns.example:53');
    await page.click('#resolverTypeRow');
    await page.locator('#pickerList .pickerRow', { hasText: 'TLS (DoT)' }).click();
    await pickMode('RagnarDNS');
    assert(await page.isVisible('#sessionTuning') && !await page.isVisible('#bondRow'), `${tag}: manual settings replace bonding`);
    await page.fill('#kcpWindow', '256');
    await page.fill('#qnameLimit', '190');
    await page.fill('#ednsSize', '200');
    await page.click('#save');
    assert(!calls.some(([op]) => op === 'save'), `${tag}: invalid EDNS rejected`);
    await page.fill('#ednsSize', '1232');
    await pickMode('Adaptive');
    assert(await page.isVisible('#bondRow') && !await page.isVisible('#sessionTuning'), `${tag}: restore adaptive controls`);
    await pickMode('RagnarDNS');
    await page.locator('#editorDialog .editorBody').evaluate((el) => { el.scrollTop = 0; });
    await page.click('#save');
    await page.waitForFunction(() => !document.querySelector('#editorDialog').open);
    const saved = calls.filter(([op]) => op === 'save').pop();
    assert(saved && saved[1].serverPort === 443 && typeof saved[1].serverPort === 'number', `${tag}: saved serverPort is the number 443 (${saved && JSON.stringify(saved[1].serverPort)})`);
    assert(saved && saved[1].sessionMode === 'tunnelkit' && !saved[1].bond && saved[1].kcpWindow === 256 && saved[1].qnameLimit === 190 && saved[1].ednsSize === 1232, `${tag}: manual settings saved as numbers`);
    assert(saved && saved[1].sessions === 4 && typeof saved[1].sessions === 'number', `${tag}: saved SlowDNS sessions is the number 4 (${saved && JSON.stringify(saved[1].sessions)})`);
    assert(saved && saved[1].mux === false, `${tag}: saved SlowDNS profile keeps muxing off (${saved && JSON.stringify(saved[1].mux)})`);
    await page.locator('.configRow .rowActions button').first().click();
    await page.waitForSelector('#editorDialog[open]');
    assert(await page.textContent('#sessionModeValue') === 'RagnarDNS' && await page.inputValue('#ednsSize') === '1232', `${tag}: saved mode and tuning reopen`);
    assert(await page.locator('#editorDialog .editorBody').evaluate(el => el.scrollWidth <= el.clientWidth + 1), `${tag}: tuning fits the viewport`);
    await pickMode('Adaptive');
    await page.click('#dnsSettings summary');
    await toggleDNS('adaptivePoll');
    await toggleDNS('rankDns');
    await toggleDNS('autoEdns');
    assert(await page.isDisabled('#ednsSize'), `${tag}: EDNS manual field inactive while learning`);
    await page.click('#save');
    await page.waitForFunction(() => !document.querySelector('#editorDialog').open);
    const restored = calls.filter(([op]) => op === 'save').pop()[1];
    assert(restored.rankDns && restored.adaptivePoll && restored.autoEdns && !restored.sessionMode && restored.kcpWindow === undefined && restored.ednsSize === 1232 && restored.pollMs === 120 && restored.pollMaxMs === 1000 && restored.resolver === 'tls://dns.example', `${tag}: switching back preserves shared DNS tuning only`);
    await page.click('#tabOpenVPN');
    assert(await page.isVisible('#importOpenVPN') && !await page.isVisible('#addConfig') && await page.isDisabled('#power'), `${tag}: OpenVPN handoff is separate from Ragnar VPN`);
    await page.click('#tabXray');
    assert(await page.isVisible('#addConfig') && !await page.isVisible('#openvpnPanel'), `${tag}: return to Xray`);
    assert(pageErrors.length === 0, `${tag}: no uncaught JS errors ` + pageErrors.join('; '));
    await context.close();
  }

  // A dashboard pin and imported SSH credentials survive editing without appearing in the form.
  {
    const ssh = {
      id: 'p1', name: 'SSH test', mode: 'slowdns', username: 'demo', sessions: 2,
      privateKey: 'test key', keyPassphrase: 'test passphrase', ns: 'n.example.org',
      pubkey: 'a'.repeat(64), resolver: 'dns.example.org', sessionMode: 'tunnelkit',
    };
    const online = statusOnline({ mode: 'slowdns' });
    const pin = 'SHA256:' + 'A'.repeat(43);
    online.stats.lanes[0].hostKey = pin;
    let status = online;
    const { context, page, pageErrors, calls } = await openPage(browser, base, { width: 360, height: 740 }, {
      api: (op, data) => {
        if (op === 'profiles') return [ssh];
        if (op === 'status') return status;
        if (op === 'save') { status = statusIdle(); return [data]; }
        return {};
      },
    });
    await page.click('#pinHostKey');
    await page.click('.configRow button[title="Edit"]');
    assert(await page.isVisible('#password') && await page.isVisible('#pubkey') &&
      !await page.locator('#privateKey, #keyPassphrase, #fingerprint').count(), 'SSH: password and SlowDNS public key remain, SSH key fields removed');
    assert(await page.textContent('#sessionModeValue') === 'RagnarDNS', 'SSH: legacy session mode opens as RagnarDNS');
    await page.fill('#name', 'Edited SSH');
    await page.click('#save');
    await page.waitForSelector('#editorDialog[open]', { state: 'detached' });
    const edited = calls.filter(([op]) => op === 'save').pop()[1];
    assert(edited.name === 'Edited SSH' && edited.fingerprint === pin && edited.privateKey === ssh.privateKey &&
      edited.keyPassphrase === ssh.keyPassphrase, 'SSH: saving edits preserves dashboard pin and imported keys');
    await page.click('#addConfig');
    await page.click('#addManual');
    await page.fill('#name', 'New SSH');
    await page.fill('#host', 'ssh.example.org');
    await page.fill('#username', 'demo');
    await page.fill('#password', 'demo');
    await page.click('#save');
    await page.waitForSelector('#editorDialog[open]', { state: 'detached' });
    const fresh = calls.filter(([op]) => op === 'save').pop()[1];
    assert(fresh.name === 'New SSH' && !fresh.fingerprint && !fresh.privateKey && !fresh.keyPassphrase, 'SSH: new profiles do not inherit previous credentials');
    assert(!pageErrors.length, 'SSH: no uncaught JS errors ' + pageErrors.join('; '));
    await context.close();
  }

  // ------------------------------------------- Android bridge status polling
  {
    const W = 390, H = 844;
    const initScript = () => {
      const profile = {
        id: 'p1', name: 'Ragnar-hesham-TROJAN', mode: 'slowdns-xray', proto: 'trojan', serverHost: 'fares.cc.cd',
        serverPort: 443, uuid: 'pw', network: 'websocket', security: 'tls', dnsTunnel: 'slowdns', sessions: 8,
      };
      window.RocketAndroid = {
        call(op) {
          if (op === 'profiles') return JSON.stringify({ value: [profile] });
          if (op === 'status') {
            // Same shape RocketService.status() sends: no windows/admin keys, Go stats with lanes.
            return JSON.stringify({
              value: {
                state: 'online', mode: 'slowdns-xray', port: 1080, sessions: 8, vpn: true, seconds: 5,
                version: '0.5.4', error: '',
                stats: {
                  up: 0, down: 0, active: 1, running: true, udpEnabled: false,
                  lanes: [{ id: 1, state: 'online', resolver: '188.31.250.128:53', pingMs: null, up: 0, down: 0, active: 1 }],
                  online: 1, reconnecting: 0, standby: 0, autoPing: false,
                },
                active: 'p1',
              },
            });
          }
          return JSON.stringify({ value: {} });
        },
      };
    };
    const { context, page, pageErrors } = await openPage(browser, base, { width: W, height: H }, { initScript });
    await sleep(2600);
    assert((await page.textContent('#state')) === 'VPN running', `android bridge: stays "VPN running" after repeated polls (got ${await page.textContent('#state')})`);
    assert((await page.locator('#lanes li').count()) === 1, 'android bridge: session lane row rendered');
    assert(!(await page.isVisible('#notice')) || !(await page.textContent('#notice')).includes('Cannot reach'), 'android bridge: no false App unavailable notice');
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), 'android bridge: no horizontal overflow');
    assert(pageErrors.length === 0, 'android bridge: no uncaught JS errors ' + pageErrors.join('; '));
    await context.close();
  }

  // --------------------------------- transient blips vs sustained failures
  {
    const W = 1280, H = 900;
    let mode = 'blip';
    let statusCalls = 0;
    const { context, page, pageErrors } = await openPage(browser, base, { width: W, height: H }, {
      api: (op) => {
        if (op === 'status') {
          statusCalls += 1;
          if (mode === 'blip' && statusCalls <= 2) return 'ABORT';
          if (mode === 'down') return 'ABORT';
          return statusOnline();
        }
        if (op === 'profiles') return [PROFILE];
        return {};
      },
    });
    await page.waitForFunction(() => document.querySelector('#state').textContent === 'VPN running', null, { timeout: 4000 });
    await sleep(2600);
    assert((await page.textContent('#state')) === 'VPN running', 'blips: two aborted status fetches retried without going offline');
    mode = 'down';
    await page.waitForFunction(() => document.querySelector('#state').textContent === 'App unavailable', null, { timeout: 6000 });
    assert((await page.textContent('#action')) === 'Offline', 'blips: sustained failures show Offline');
    assert((await page.textContent('#notice')).includes('Cannot reach the local app'), 'blips: sustained failures show the reach error');
    assert(pageErrors.length === 0, 'blips: no uncaught JS errors ' + pageErrors.join('; '));
    await context.close();
  }

  await browser.close();
  server.close();
  if (failures) {
    console.error(`UI TEST FAILED (${failures} assertions)`);
    process.exit(1);
  }
  console.log('UI TEST PASSED');
})().catch((e) => {
  console.error('UI TEST CRASH', e);
  process.exit(1);
});
