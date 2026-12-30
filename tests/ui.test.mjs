#!/usr/bin/env node
// Drives the app's page in a real browser against a throwaway vault.
//
//   node tests/ui.test.mjs
//
// Needs Playwright (`npm i --no-save playwright`, or a global install) and
// either its Chromium (`npx playwright install chromium`) or Google Chrome.
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const envkeep = join(root, 'envkeep');

function loadPlaywright() {
  const places = [root, process.cwd()];
  try { places.push(join(execFileSync('npm', ['root', '-g'], { encoding: 'utf8' }).trim(), '..')); } catch { /* no npm */ }
  const nvm = join(homedir(), '.nvm', 'versions', 'node');
  if (existsSync(nvm)) for (const v of readdirSync(nvm)) places.push(join(nvm, v, 'lib'));
  for (const place of places) {
    try { return createRequire(join(place, 'x.js'))('playwright'); } catch { /* next */ }
  }
  throw new Error('Playwright was not found. Run `npm i --no-save playwright`.');
}

const work = mkdtempSync(join(tmpdir(), 'envkeep-ui-'));
const env = {
  ...process.env, XDG_CONFIG_HOME: join(work, 'cfg'), ENVKEEP_NO_TTY: '1',
  ENVKEEP_KEYCHAIN_SERVICE: `envkeep-ui-${process.pid}`, ENVKEEP_NO_AUTO_BACKUP: '1',
};
const cli = (args, input) => execFileSync('python3', [envkeep, ...args], { env, input, encoding: 'utf8' });

let server, browser, failed = 0;
const problems = [];
const check = (ok, what) => { console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`); if (!ok) failed++; };

try {
  cli(['init', '--vault-dir', join(work, 'vault')]);
  cli(['set', 'storefront/API_KEY'], 'ui-test-value-1');
  cli(['set', 'storefront/DB_URL'], 'postgres://u:p@h/db');

  server = spawn('python3', [envkeep, 'gui', '--no-open', '--port', '0'], { env, stdio: ['ignore', 'pipe', 'inherit'] });
  const url = await new Promise((resolve, reject) => {
    let buf = '';
    server.stdout.on('data', (d) => { buf += d; const m = /http:\/\/127\.0\.0\.1:\d+\/\?token=\S+/.exec(buf); if (m) resolve(m[0]); });
    setTimeout(() => reject(new Error('the server did not print its URL')), 15000);
  });

  const { chromium } = loadPlaywright();
  try { browser = await chromium.launch(); } catch { browser = await chromium.launch({ channel: 'chrome' }); }
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`));
  page.on('console', (m) => { if (m.type() === 'error' && !/status of 403/.test(m.text())) problems.push(`console: ${m.text()}`); });
  // 403 is expected exactly once per tokenless page load (the way back in after
  // a reload); anywhere else it is a bug.
  const refused = [];
  page.on('response', (r) => { if (r.status() >= 400) refused.push(`${r.status()} ${new URL(r.url()).pathname}`); });

  await page.goto(url);
  await page.waitForSelector('.row');
  check(!page.url().includes('token='), 'the token is removed from the address bar');
  check((await page.locator('.row').count()) === 2, 'both secrets are listed');
  check(!(await page.content()).includes('ui-test-value-1'), 'no value is in the page before a reveal');

  await page.locator('.row', { hasText: 'API_KEY' }).click();
  await page.locator('.strip button[title^="Reveal"]').click();
  await page.waitForSelector('.strip.open');
  check((await page.locator('#stripVal').innerText()) === 'ui-test-value-1', 'reveal shows the value');

  await page.keyboard.press('Escape');
  await page.locator('button[title^="New secret"]').click();
  await page.fill('#f_folder', 'storefront');
  await page.fill('#f_name', 'NEW_ONE');
  await page.fill('#f_value', 'line one\nline two');
  await page.click('#f_save');
  await page.waitForSelector('.row:has-text("NEW_ONE")');
  check(cli(['get', 'storefront/NEW_ONE']).trimEnd() === 'line one\nline two', 'a multi-line secret saved from the form reads back exactly');

  await page.locator('.pane-head .btn', { hasText: 'Edit' }).click();
  await page.fill('#f_value', 'changed');
  await page.selectOption('#f_rotate', '90');
  await page.click('#f_save');
  await page.waitForSelector('.sect:has-text("Earlier values")');
  check((await page.locator('.sect', { hasText: 'History' }).innerText()).includes('Every 90 days'), 'history and the rotation reminder show after an edit');

  await page.locator('.pane-head button[title="Delete"]').click();
  await page.locator('.dialog .btn.danger').click();
  await page.waitForSelector('.nav-item:has-text("Recently deleted")');
  check((await page.locator('.row').count()) === 2, 'a deleted secret leaves the list');
  await page.locator('.nav-item', { hasText: 'Recently deleted' }).click();
  await page.locator('.pane.page .btn', { hasText: 'Restore' }).click();
  await page.waitForSelector('h1.title:has-text("NEW_ONE")');
  check(cli(['get', 'storefront/NEW_ONE']).trimEnd() === 'changed', 'restore brings it back with its value');

  await page.reload();
  await page.waitForSelector('.row');
  check((await page.locator('#app').isVisible()), 'a reload gets back in without the token in the URL');

  await page.locator('.nav-item', { hasText: 'Settings' }).click();
  await page.waitForSelector('.settings section');
  const sections = await page.locator('.settings section h2').allInnerTexts();
  check(sections.length === 7 && sections.some((t) => t.startsWith('Machine keys')), `settings shows its 7 sections (${sections.length})`);

  await page.locator('.nav-item', { hasText: 'Activity' }).click();
  await page.waitForSelector('table.log tr');
  await page.fill('.pane-head input.filter', 'the app');
  check((await page.locator('table.log tr:not(.day)').count()) > 0, 'activity lists and filters entries');

  await page.setViewportSize({ width: 480, height: 800 });
  await page.locator('.nav-item', { hasText: 'All secrets' }).click().catch(() => {});
  check(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth), 'a narrow window does not scroll sideways');

  const unexpected = refused.filter((r) => r !== '403 /');
  check(unexpected.length === 0 && refused.length <= 1, `no request is refused except the reload's own (${refused.join(', ') || 'none'})`);
  check(problems.length === 0, `no script errors or blocked resources${problems.length ? ': ' + problems.join(' | ') : ''}`);
} catch (e) {
  failed++;
  console.error('FAIL', e.message || e);
  if (problems.length) console.error(problems.join('\n'));
} finally {
  if (browser) await browser.close();
  if (server) server.kill();
  rmSync(work, { recursive: true, force: true });
}
console.log(failed ? `ui: ${failed} check(s) failed` : 'ui: all checks passed');
process.exit(failed ? 1 : 0);
