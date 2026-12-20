#!/usr/bin/env node
// Read-only mobile layout and network check. Requires an existing playwright-core
// installation and Chromium. No package or browser downloads are attempted.
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '..');
const pages = {
  nomad: ['/', '/import', '/mandate', '/search', '/stay', '/stay/access', '/stay/checkout',
    '/stay/dispute', '/stay/receipt'],
  host: ['/listings', '/calendar', '/stays', '/modules', '/earnings'],
  publisher: ['/'],
  control: ['/'],
  owner: ['/inbox'],
  inspector: ['/', '/ledger/accounts', '/ledger/journal', '/blocks', '/effects', '/hooks'],
};

function origins(run) {
  if (!/^[a-z][a-z0-9-]{0,23}$/.test(run)) throw Error('Invalid run ID');
  const lines = fs.readFileSync(path.join(root, 'run', run + '.env'), 'utf8').trim().split(/\r?\n/);
  const config = Object.fromEntries(lines.map(line => line.split('=')));
  if (!new RegExp('^wwaa-act1-' + run + '-[0-9a-f]{12}$').test(config.WWAA_RUN_PROJECT))
    throw Error('Run ID does not match the managed project');
  const rows = JSON.parse(fs.readFileSync(path.join(root, 'deploy/services.manifest.json'))).published_ports;
  const result = {};
  const ports = new Set();
  for (const { env, alias } of rows) {
    const port = config[env];
    const role = env.slice('WWAA_PORT_'.length).toLowerCase();
    if (!/^[a-z]+$/.test(role) || alias !== role + '.localhost' || !/^\d+$/.test(port)
        || +port < 1024 || +port > 65535 || ports.has(+port)) throw Error('Invalid managed origin');
    ports.add(+port);
    result[role] = 'http://' + alias + ':' + Number(port);
  }
  if (Object.keys(pages).some(role => !result[role])) throw Error('Missing demo origin');
  return result;
}

// This function runs in the document. Only layout measurements and element
// positions are returned, never text, form values, tokens or screenshots.
function measure() {
  const width = document.documentElement.clientWidth;
  const documentWidth = Math.max(document.body.scrollWidth, document.documentElement.scrollWidth);
  const issues = [];
  let controls = 0;
  const targets = 'a[href],button,summary,input:not([type=hidden]),select,textarea,[role=button]';
  for (const [index, el] of [...document.querySelectorAll('body *')].entries()) {
    if (!(el instanceof HTMLElement) || !el.getClientRects().length) continue;
    const rect = el.getBoundingClientRect();
    const css = getComputedStyle(el);
    if (!rect.width || !rect.height || css.visibility !== 'visible' || css.opacity === '0') continue;
    const target = el.matches(targets);
    // Mobile tables keep column names for screen readers in a fully clipped
    // header. Its text is not a scroller. Still measure any interactive children.
    if (!target && el.matches('thead') && css.position === 'absolute'
        && rect.width <= 1 && rect.height <= 1 && css.clipPath === 'inset(50%)'
        && css.overflowX === 'hidden') continue;
    const problems = [];
    if (target) {
      controls++;
      if (rect.width < 44 || rect.height < 44) problems.push('under 44px');
      if (rect.left < -1 || rect.right > width + 1) problems.push('past viewport');
      for (let p = el.parentElement; p && p !== document.body; p = p.parentElement) {
        const clip = getComputedStyle(p);
        if (clip.overflowX === 'visible' && clip.overflowY === 'visible') continue;
        const parent = p.getBoundingClientRect();
        if ((clip.overflowX !== 'visible' && (rect.left < parent.left - 1 || rect.right > parent.right + 1))
            || (['hidden', 'clip'].includes(clip.overflowY) &&
                (rect.top < parent.top - 1 || rect.bottom > parent.bottom + 1))) {
          problems.push('clipped by container');
          break;
        }
      }
    }
    // A long value scrolling inside a field is native editing behavior.
    if (!el.matches('input,select,textarea') && el.clientWidth > 0 && el.scrollWidth > el.clientWidth + 1
        && (target || css.overflowX !== 'visible')) problems.push('horizontal container overflow');
    if (problems.length) issues.push({
      index, tag: el.localName, left: Math.round(rect.left), top: Math.round(rect.top + scrollY),
      width: +rect.width.toFixed(2), height: +rect.height.toFixed(2), problems,
    });
  }
  if (documentWidth > width) issues.push({ problems: ['document overflow'] });
  return { width, documentWidth, controls, issues };
}

async function audit(browser, urls, viewport) {
  const allowed = new Set(Object.values(urls));
  const summary = { browser: browser.version(), viewport, requests: 0, failures: [], states: [] };
  for (const [role, paths] of Object.entries(pages)) {
    const context = await browser.newContext({
      viewport, deviceScaleFactor: 1, isMobile: true, hasTouch: true,
      serviceWorkers: 'block', acceptDownloads: false,
    });
    let route = '';
    function fail(problem) { summary.failures.push({ role, route, problem }); }
    await context.route('**/*', intercepted => {
      const req = intercepted.request();
      summary.requests++;
      if (!allowed.has(new URL(req.url()).origin) || !['GET', 'HEAD'].includes(req.method())) {
        fail('blocked external request or write');
        return intercepted.abort();
      }
      return intercepted.continue();
    });
    // No URL strings from network traffic are included in the report.
    context.on('response', response => {
      if (response.status() >= 400) fail('HTTP ' + response.status());
    });
    context.on('requestfailed', request => {
      if (request.failure()?.errorText !== 'net::ERR_ABORTED') fail('request failed');
    });
    const page = await context.newPage();
    page.on('pageerror', () => fail('script exception'));
    const pending = [...paths];
    let block = null;
    for (const suffix of pending) {
      route = suffix;
      try {
        const response = await page.goto(urls[role] + suffix, { timeout: 60000, waitUntil: 'load' });
        if (!response?.ok()) continue;
        if (new URL(page.url()).origin !== urls[role]) {
          fail('unexpected navigation');
          continue;
        }
        await page.evaluate(() => document.fonts.ready.then(() => true));
        const layout = await page.evaluate(measure);
        summary.states.push({ role, route, ...layout });
        if (layout.width !== viewport.width) fail('mobile viewport mismatch');
        if (role !== 'inspector') continue;
        if (route === '/') {
          const links = await page.locator('a[href]').evaluateAll(nodes => nodes.map(n => n.getAttribute('href')));
          const readings = new Set(links.filter(href => /^\/(flow|spine)\/[a-z0-9-]+$/.test(href)));
          if (readings.size !== 8) fail('missing node flow or memory page');
          pending.push(...readings);
          block = links.find(href => /^\/blocks\/\d+$/.test(href));
          if (!block) fail('missing latest checkpoint');
          else pending.push(block, block + '/verify?tampered=true&mode=body',
            block + '/verify?tampered=true&mode=vote', block + '/verify');
        } else if (route === '/ledger/journal') {
          const fee = page.locator('a[href^="/royalty/"]').first();
          const href = await fee.count() ? await fee.getAttribute('href') : '';
          if (/^\/royalty\/[a-z0-9._:-]+$/.test(href)) pending.push(href);
        } else if (block && route.startsWith(block + '/verify')) {
          const expected = route.endsWith('mode=body') ? 'fail' : 'pass';
          if (route.endsWith('mode=vote')) {
            if (await page.locator('.rejected-votes').count() !== 1) fail('altered vote not rejected');
          } else if (await page.locator('#verify-result.' + expected).count() !== 1) {
            fail('unexpected checkpoint verification result');
          }
        }
      } catch (error) {
        fail(error.name === 'TimeoutError' ? 'navigation timeout' : 'page measurement failed');
      }
    }
    await context.close();
  }
  summary.pages = summary.states.length;
  summary.controls = summary.states.reduce((sum, state) => sum + state.controls, 0);
  summary.layoutIssues = summary.states.reduce((sum, state) => sum + state.issues.length, 0);
  summary.ok = !summary.failures.length && !summary.layoutIssues;
  return summary;
}

async function main() {
  const [run, cssWidth = '375'] = process.argv.slice(2);
  if (!run || run === '--help') {
    console.log('Usage: node tools/mobile_audit.cjs RUN_ID [width]  # 360-430 CSS px, defaults to 375');
    console.log('Use NODE_PATH for an existing playwright-core and WWAA_CHROMIUM for a local Chromium executable.');
    process.exitCode = run ? 0 : 2;
    return;
  }
  const width = Number(cssWidth);
  if (!Number.isInteger(width) || width < 360 || width > 430) throw Error('Expected mobile width 360-430');
  const urls = origins(run);
  const { chromium } = require('playwright-core');
  const browser = await chromium.launch({
    headless: true, executablePath: process.env.WWAA_CHROMIUM || undefined,
    args: ['--host-resolver-rules=MAP *.localhost 127.0.0.1', '--no-proxy-server'],
  });
  try {
    const report = await audit(browser, urls, { width, height: 812 });
    console.log(JSON.stringify(report, null, 2));
    if (!report.ok) process.exitCode = 1;
  } finally {
    await browser.close();
  }
}

main().catch(error => {
  console.error('Mobile audit setup failed:', error.message.split('\n')[0]);
  process.exitCode = 2;
});
