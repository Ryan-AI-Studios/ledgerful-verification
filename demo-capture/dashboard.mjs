// Pictures of the local dashboard of the sample project: node dashboard.mjs EXE OUT
// Runs after capture.py. The session token stays in memory; nothing but the loopback server is contacted.
import { spawn } from 'node:child_process';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { join, resolve } from 'node:path';
import { chromium } from 'playwright-core';

const [exe, out] = process.argv.slice(2).map((p) => resolve(p));
const project = join(out, 'project');
const origin = 'http://127.0.0.1:52001';
const env = Object.fromEntries(Object.entries(process.env).filter(([k]) =>
  !/^(LEDGERFUL|GIT_|XDG_|GEMINI|OLLAMA|OPENROUTER|OPENAI)/i.test(k)));
Object.assign(env, { HOME: join(out, 'home'), USERPROFILE: join(out, 'home'),
  LEDGERFUL_CONFIG_HOME: join(out, 'home', 'config'), LEDGERFUL_NON_INTERACTIVE: '1' });
const wait = (ms) => new Promise((done) => setTimeout(done, ms));
const PAGES = [['home', '/'], ['changes', '/changes'], ['hotspots', '/hotspots'], ['graph', '/graph'],
  ['ledger', '/ledger'], ['verify', '/verify'], ['trends', '/trends'], ['compliance', '/compliance'], ['status', '/status']];

const server = spawn(exe, ['web', 'start', '--bind', '127.0.0.1', '--port', '52001'], { cwd: project, env, stdio: 'ignore' });
let browser;
try {
  let up = false;
  for (let i = 0; i < 150 && !up; i += 1) {
    up = await fetch(origin + '/health').then((r) => r.ok, () => false);
    if (!up) await wait(200);
  }
  if (!up) throw new Error('the dashboard did not start');
  await wait(500);
  const token = (await readFile(join(project, '.ledgerful', 'web-session-token'), 'utf8')).trim();
  browser = await chromium.launch();
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2,
    colorScheme: 'dark', reducedMotion: 'reduce' });
  const blocked = [];
  await context.route('**/*', (route) => {
    const url = new URL(route.request().url());
    if (url.origin === origin) return route.continue();
    blocked.push(url.origin); return route.abort();
  });
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', (e) => errors.push(String(e).slice(0, 200)));
  await page.goto(origin + '/changes', { waitUntil: 'load' });
  await page.locator('input[type="password"]').first().fill(token);
  await page.getByRole('button', { name: /^\s*sign in\s*$/i }).first().click();
  await page.getByRole('main').first().waitFor({ state: 'visible', timeout: 15000 });
  await mkdir(join(out, 'dashboard'), { recursive: true });
  const records = [];
  for (const [name, path] of PAGES) {
    // Client-side navigation keeps the session; a reload would ask for the token again.
    const link = page.locator(`a[href="${path}"], a[href="${path}/"]`).first();
    if (await link.count() === 0) { records.push({ name, path, missing: true }); continue; }
    await link.click();
    await page.waitForLoadState('networkidle', { timeout: 8000 }).catch(() => {});
    await wait(1200);
    const text = await page.getByRole('main').first().innerText();
    if (text.includes(token)) throw new Error('token on page ' + name);
    const data = await page.screenshot();
    await writeFile(join(out, 'dashboard', name + '.png'), data);
    await writeFile(join(out, 'dashboard', name + '.txt'), text);
    records.push({ name, path, url: page.url().replace(origin, ''), file: `dashboard/${name}.png`, sha256: createHash('sha256').update(data).digest('hex') });
  }
  await writeFile(join(out, 'dashboard.json'), JSON.stringify({ records, blocked, errors }, null, 2) + '\n');
  console.log(JSON.stringify({ records: records.map((r) => [r.name, r.url ?? 'missing']), blocked, errors }));
} finally {
  await browser?.close();
  server.kill('SIGTERM');
}
