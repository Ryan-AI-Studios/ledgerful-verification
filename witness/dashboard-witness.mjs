import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { closeSync, openSync } from 'node:fs';
import { lstat, mkdir, mkdtemp, readFile, readdir, readlink, realpath, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

const release = {
  tag: 'v0.2.24',
  commit: 'f03a71ad8c9acae16a7b80fabb8cf9f0232c3f03',
  frontendPin: '102e3c94fe74313d7a3662fde60378cf86bf38b6',
  archive: 'ledgerful-x86_64-unknown-linux-gnu.tar.gz',
  archiveSha256: 'a4244b85a0d905b4d967a6ba0c32554417b4a4af0e06688fe14d7170cb952a7d',
  sidecarSha256: '53b58531f482f131e773c2ed8b67c40526e2ebdcfa2eb91b9011b89055aed618',
  expectedExecutableSha256: '056638655ae226d1bac3a9dc6376f5388433917bf2c3bd7d422d8a3aa679d0be',
  executableSha256: null,
};
const fixture = 'published-v0.2.24-synthetic-invoice-service-demo';
const origin = 'http://127.0.0.1:52001';
const homePage = origin + '/';
const hexToken = /^[a-f0-9]{64}$/;
const waits = { cli: 30_000, fixture: 180_000, ready: 20_000, browser: 15_000 };
const hosted = process.platform === 'linux' && process.arch === 'x64'
  && process.env.GITHUB_ACTIONS === 'true' && process.env.RUNNER_ENVIRONMENT === 'github-hosted'
  && process.env.RUNNER_TEMP?.startsWith('/');
if (!hosted) {
  console.error('This witness requires a GitHub-hosted Linux x64 runner.');
  process.exit(1);
}
const receiptPath = join(process.env.RUNNER_TEMP, 'ledgerful-0663-dashboard-witness.json');
const checks = {};
const running = new Set();
const controller = new AbortController();

let scratch, repo, bin, env, browser;
let number = 0;
let failed = false;
let proofRevision = null;

function expect(value) {
  if (!value) throw new Error('Witness assertion failed');
}

async function check(name, action) {
  try {
    controller.signal.throwIfAborted();
    await action();
    checks[name] = 'pass';
  } catch {
    checks[name] = 'fail';
    throw new Error('Witness check failed');
  }
}

function digest(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function terminateGroup(pid, signal) {
  if (!pid) return;
  try {
    process.kill(-pid, signal);
  } catch (error) {
    if (error.code !== 'ESRCH') throw error;
  }
}

function start(command, args, options = {}) {
  const stem = join(scratch, 'command-' + (++number));
  const outFile = stem + '.out';
  const errFile = stem + '.err';
  const stdout = openSync(outFile, 'wx', 0o600);
  try {
    const stderr = openSync(errFile, 'wx', 0o600);
    try {
      const child = spawn(command, args, {
        cwd: options.cwd ?? repo,
        env: { ...env, ...options.env },
        detached: true,
        stdio: ['ignore', stdout, stderr],
      });
      running.add(child);
      // The Unix background child inherits output descriptors. Wait for the
      // starter's exit event, without waiting for daemon-owned streams to close.
      const exit = new Promise((resolve) => {
        child.once('error', () => resolve(null));
        child.once('exit', (code) => resolve(code));
      }).then((code) => {
        running.delete(child);
        return code;
      });
      return {
        exit,
        pid: child.pid,
        async output() {
          return {
            stdout: await readFile(outFile, 'utf8'),
            stderr: await readFile(errFile, 'utf8'),
          };
        },
      };
    } finally {
      closeSync(stderr);
    }
  } finally {
    closeSync(stdout);
  }
}

async function run(command, args, options = {}) {
  controller.signal.throwIfAborted();
  const child = start(command, args, options);
  const timer = setTimeout(() => terminateGroup(child.pid, 'SIGKILL'), options.timeout ?? waits.cli);
  try {
    expect(await child.exit === 0);
    controller.signal.throwIfAborted();
    return await child.output();
  } finally {
    clearTimeout(timer);
  }
}

async function eventually(predicate, timeout = waits.ready, signal = controller.signal) {
  const deadline = Date.now() + timeout;
  do {
    signal?.throwIfAborted();
    if (await predicate()) return;
    await delay(150);
  } while (Date.now() < deadline);
  throw new Error('Witness condition timed out');
}

async function endpoint(path, token = null) {
  return fetch(origin + path, {
    headers: token ? { Authorization: 'Bearer ' + token } : {},
    redirect: 'error',
    signal: AbortSignal.timeout(1_000),
  });
}

async function healthy() {
  try {
    const reply = await endpoint('/health');
    await reply.body?.cancel();
    return reply.status === 200;
  } catch {
    return false;
  }
}

async function portClosed() {
  try {
    const reply = await endpoint('/health');
    await reply.body?.cancel();
    return false;
  } catch (error) {
    return error.cause?.code === 'ECONNREFUSED';
  }
}

async function status(expected) {
  const { stdout } = await run(bin, ['web', 'status', '--json']);
  const result = JSON.parse(stdout);
  expect(result.schemaVersion === 1 && result.state === expected);
  expect(result.pidFile === join(repo, '.ledgerful', 'tmp', 'web.pid'));
  expect(result.next === 'ledgerful web ' + (expected === 'running' ? 'stop' : 'start'));
  return result;
}

async function livePid(pid) {
  try {
    const [executable, cwd] = await Promise.all([
      readlink('/proc/' + pid + '/exe'), readlink('/proc/' + pid + '/cwd'),
    ]);
    return executable === bin && cwd === repo;
  } catch (error) {
    if (!['ENOENT', 'ESRCH', 'EACCES', 'EPERM'].includes(error.code)) throw error;
    return false;
  }
}

async function ownDaemons() {
  if (!bin || !repo) return [];
  const candidates = (await readdir('/proc')).filter((name) => /^[1-9][0-9]*$/.test(name));
  const results = await Promise.all(candidates.map(async (pid) => await livePid(pid) ? Number(pid) : null));
  return results.filter(Boolean);
}

async function stop(pid, foreground = null) {
  expect(await livePid(pid));
  await run(bin, ['web', 'stop']);
  await eventually(async () => !await livePid(pid) && await portClosed());
  if (foreground) await foreground.exit;
  await status('noPidFile');
}

async function readToken() {
  const path = join(repo, '.ledgerful', 'web-session-token');
  const metadata = await lstat(path);
  expect(metadata.isFile() && metadata.uid === process.getuid() && (metadata.mode & 0o777) === 0o600);
  const token = await readFile(path, 'utf8');
  expect(hexToken.test(token));
  return { path, token };
}

async function checkStartup(out, path, token, expected) {
  const lines = out.stdout.split(/\r?\n/);
  expect(lines.includes(expected + homePage));
  expect(lines.includes('Auth token written to ' + path));
  expect(!out.stdout.includes(token) && !out.stderr.includes(token));
  expect(!out.stdout.includes('#c=') && !out.stderr.includes('#c='));
}

async function unauthenticatedApi() {
  const reply = await endpoint('/api/ledger');
  expect(reply.status === 403);
  await reply.body?.cancel();
}

function responseFor(page, path, method = 'GET') {
  const pending = page.waitForResponse((reply) => {
    const url = new URL(reply.url());
    return url.origin === origin && url.pathname === path && reply.request().method() === method;
  }, { timeout: waits.browser });
  // The user action may fail before the caller awaits its response.
  pending.catch(() => {});
  return pending;
}

async function newPage(action) {
  const context = await browser.newContext({ serviceWorkers: 'block' });
  try {
    await context.route('**/*', (route) => {
      return new URL(route.request().url()).origin === origin ? route.continue() : route.abort();
    });
    const page = await context.newPage();
    page.setDefaultTimeout(waits.browser);
    page.setDefaultNavigationTimeout(waits.browser);
    await action(page);
  } finally {
    await context.close();
  }
}

function prompt(page) {
  return page.getByRole('heading', { name: 'Sign in', exact: true });
}

async function provePopulatedLedger(page, token) {
  const ledgerLink = page.getByRole('navigation', { name: 'Main', exact: true })
    .getByRole('link', { name: 'Ledger', exact: true });
  await page.getByRole('note').filter({ hasText: 'Demo repository.' }).waitFor({ state: 'visible' });
  const response = responseFor(page, '/api/ledger');
  await ledgerLink.click();
  const ledger = await response;
  expect(ledger.status() === 200);
  expect(await ledger.request().headerValue('authorization') === 'Bearer ' + token);
  const entries = await ledger.json();
  expect(Array.isArray(entries) && entries.length >= 5);
  const entry = entries.find((item) => typeof item.summary === 'string'
    && item.summary.includes('fix rounding error in tax calculation'));
  expect(typeof entry?.tx_id === 'string' && entry.tx_id.length > 0);
  const row = page.getByRole('row').filter({ hasText: entry.summary });
  await row.waitFor({ state: 'visible' });
  expect(!await prompt(page).isVisible());
}

async function proveManual(page, token) {
  let exchanges = 0;
  page.on('request', (req) => {
    if (new URL(req.url()).pathname === '/api/session/exchange') exchanges++;
  });
  expect((await page.goto(homePage)).status() === 200);
  await prompt(page).waitFor({ state: 'visible' });
  expect(new URL(page.url()).hash === '');
  const input = page.locator('input[type=password][name=token]');
  expect(await input.inputValue() === '');
  await input.fill(token);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await provePopulatedLedger(page, token);
  expect(exchanges === 0);
}

async function prepare() {
  const base = 'https://github.com/Ryan-AI-Studios/Ledgerful/releases/download/' + release.tag + '/';
  const archive = join(scratch, release.archive);
  const sidecar = archive + '.sha256';
  const download = ['--fail', '--silent', '--location', '--proto', '=https', '--proto-redir', '=https'];
  for (const file of [archive, sidecar]) {
    await run('curl', [...download, '--output', file, base + file.split('/').at(-1)], {
      cwd: scratch,
      timeout: 120_000,
    });
  }
  const sidecarBytes = await readFile(sidecar);
  expect(digest(sidecarBytes) === release.sidecarSha256);
  expect(sidecarBytes.toString('utf8').trim() === release.archiveSha256 + '  dist/' + release.archive);
  expect(digest(await readFile(archive)) === release.archiveSha256);

  const member = 'ledgerful-x86_64-unknown-linux-gnu/ledgerful';
  await run('tar', ['-xzf', archive, '-C', scratch, '--', member], { cwd: scratch });
  bin = await realpath(join(scratch, member));
  expect(bin === join(scratch, member));
  const info = await lstat(bin);
  expect(info.isFile() && (info.mode & 0o111) !== 0);
  const binary = await readFile(bin);
  expect(digest(binary) === release.expectedExecutableSha256);
  // ELF64 little-endian, EM_X86_64.
  expect(binary.subarray(0, 6).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1])));
  expect(binary.readUInt16LE(18) === 62);
  const { stdout } = await run(bin, ['--version'], { cwd: scratch });
  expect(stdout.trim() === 'ledgerful 0.2.24 (' + release.commit.slice(0, 12) + ')');
  release.executableSha256 = digest(binary);
  env.PATH = join(scratch, 'ledgerful-x86_64-unknown-linux-gnu') + ':' + env.PATH;
}

const proofRepository = 'Ryan-AI-Studios/ledgerful-verification';
const proofRepositoryId = 1493979590;
const proofRef = 'refs/heads/proof/0663-dashboard-witness-diagnostic';

function admittedProofRevision(runtime, event, head) {
  const revision = runtime.GITHUB_SHA;
  expect(runtime.GITHUB_REPOSITORY === proofRepository
    && runtime.GITHUB_REPOSITORY_ID === String(proofRepositoryId)
    && runtime.GITHUB_EVENT_NAME === 'push'
    && runtime.GITHUB_REF === proofRef
    && runtime.GITHUB_RUN_ATTEMPT === '1');
  expect(event.repository?.full_name === proofRepository
    && event.repository.id === proofRepositoryId
    && event.repository.private === false
    && event.ref === proofRef
    && event.created === true && event.deleted === false && event.forced === false);
  expect(/^[a-f0-9]{40}$/.test(revision ?? '')
    && event.after === revision
    && runtime.GITHUB_WORKFLOW_SHA === revision
    && head === revision);
  return revision;
}

async function witness() {
  await check('admitted_public_proof_revision', async () => {
    const event = JSON.parse(await readFile(process.env.GITHUB_EVENT_PATH, 'utf8'));
    const head = execFileSync('/usr/bin/git', ['rev-parse', '--verify', 'HEAD'], {
      cwd: new URL('../', import.meta.url),
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 5_000,
    }).trim();
    proofRevision = admittedProofRevision(process.env, event, head);
  });
  await check('isolated_linux_runner_and_unused_default_port', async () => {
    expect(await portClosed());
    process.umask(0o077);
    scratch = await mkdtemp(join(await realpath(process.env.RUNNER_TEMP), 'lf-0663-'));
    repo = join(scratch, 'invoice-demo');
    const home = join(scratch, 'home');
    const temporary = join(scratch, 'tmp');
    await mkdir(home);
    await mkdir(temporary);
    env = {
      PATH: '/usr/bin:/bin',
      HOME: home,
      USERPROFILE: home,
      XDG_CONFIG_HOME: join(home, 'config'),
      XDG_DATA_HOME: join(home, 'data'),
      XDG_CACHE_HOME: join(home, 'cache'),
      LEDGERFUL_CONFIG_HOME: join(home, 'ledgerful-config'),
      TMPDIR: temporary,
      LEDGERFUL_NO_NETWORK: '1',
      LEDGERFUL_NON_INTERACTIVE: '1',
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_TERMINAL_PROMPT: '0',
      LANG: 'C.UTF-8',
    };
  });
  await check('official_sidecar_archive_and_x64_executable', prepare);
  await check('published_demo_initialized', async () => {
    await run(bin, ['demo', '--keep', '--output', repo], { cwd: scratch, timeout: waits.fixture });
    expect(JSON.parse(await readFile(join(repo, '.ledgerful', 'DEMO_MARKER'), 'utf8')).demo === true);
    const git = await run('git', ['rev-list', '--count', 'HEAD']);
    expect(Number(git.stdout.trim()) > 1);
    await status('noPidFile');
  });
  await check('embedded_dashboard_browser_ready', async () => {
    const { chromium } = await import('playwright-core');
    browser = await chromium.launch({ headless: true, timeout: waits.browser, env });
  });

  let first, firstPid, openedUrl, firstToken;
  await check('foreground_open_default_origin_and_private_handoff', async () => {
    const sink = join(scratch, 'foreground-open');
    first = start(bin, ['web', 'start', '--open'], { env: { LEDGERFUL_WEB_OPEN_URL_FILE: sink } });
    await eventually(async () => await exists(sink) && await healthy());
    const { pid } = await status('running');
    expect(pid === first.pid && await livePid(pid));
    firstPid = pid;

    openedUrl = (await readFile(sink, 'utf8')).trim();
    const handoff = new URL(openedUrl);
    expect(handoff.href === homePage + handoff.hash && /^#c=[a-f0-9]{64}$/.test(handoff.hash));
    const secret = await readToken();
    firstToken = secret.token;
    expect(handoff.hash.slice(3) !== firstToken);
    const out = await first.output();
    expect(out.stdout.includes('Starting ledgerful web at ' + homePage));
    expect(!out.stdout.includes('Auth token written to ') && !out.stdout.includes(secret.path));
    expect(out.stdout.includes('signing in automatically.'));
    expect([out.stdout, out.stderr].every((stream) => !stream.includes(firstToken)
      && !stream.includes(handoff.hash.slice(3))));
    await unauthenticatedApi();
  });
  await check('automatic_browser_context', () => newPage(async (page) => {
    const exchangeDeadline = performance.now() + waits.browser;
    const requestPending = page.waitForRequest((request) => {
      const url = new URL(request.url());
      return url.origin === origin && url.pathname === '/api/session/exchange'
        && request.method() === 'POST';
    }, { timeout: waits.browser });
    // Keep the response bound to the observed POST and the original wait budget.
    const pending = requestPending.then((request) => Promise.race([
      request.response(),
      delay(Math.max(0, exchangeDeadline - performance.now()), null, { ref: false }),
    ])).catch(() => null);
    await check('automatic_navigation', async () => {
      expect((await page.goto(openedUrl)).status() === 200);
    });
    await check('automatic_exchange_post_observed', async () => {
      await requestPending;
    });
    let exchange;
    await check('automatic_exchange_response', async () => {
      exchange = await pending;
      expect(exchange?.status() === 200);
    });
    await check('automatic_exchange_contract', async () => {
      const request = new URL(exchange.request().url());
      expect(request.search === '' && request.hash === '');
      expect(await exchange.request().headerValue('authorization') === null);
      expect(exchange.request().postDataJSON()?.code === new URL(openedUrl).hash.slice(3));
      expect((await exchange.json()).token === firstToken);
    });
    await check('automatic_fragment_cleanup', async () => {
      await page.waitForFunction(() => location.hash === '');
    });
    let ledger;
    await check('automatic_ledger_navigation_and_response', async () => {
      const ledgerLink = page.getByRole('navigation', { name: 'Main', exact: true })
        .getByRole('link', { name: 'Ledger', exact: true });
      await page.getByRole('note').filter({ hasText: 'Demo repository.' }).waitFor({ state: 'visible' });
      const response = responseFor(page, '/api/ledger');
      await ledgerLink.click();
      ledger = await response;
    });
    let entry;
    await check('automatic_ledger_api', async () => {
      expect(ledger.status() === 200);
      expect(await ledger.request().headerValue('authorization') === 'Bearer ' + firstToken);
      const entries = await ledger.json();
      expect(Array.isArray(entries) && entries.length >= 5);
      entry = entries.find((item) => typeof item.summary === 'string'
        && item.summary.includes('fix rounding error in tax calculation'));
      expect(typeof entry?.tx_id === 'string' && entry.tx_id.length > 0);
    });
    await check('automatic_ledger_render', async () => {
      const row = page.getByRole('row').filter({ hasText: entry.summary });
      await row.waitFor({ state: 'visible' });
      expect(!await prompt(page).isVisible());
    });
    await check('automatic_reload_prompt', async () => {
      // Reloading the actual ledger page discards the in-memory bearer.
      await page.reload();
      await prompt(page).waitFor({ state: 'visible' });
    });
  }));
  await check('consumed_handoff_returns_403_and_shows_sign_in', () => newPage(async (page) => {
    const pending = responseFor(page, '/api/session/exchange', 'POST');
    expect((await page.goto(openedUrl)).status() === 200);
    expect((await pending).status() === 403);
    await prompt(page).waitFor({ state: 'visible' });
    await page.getByTestId('handoff-failed-message').waitFor({ state: 'visible' });
    expect(new URL(page.url()).hash === '');
  }));
  await check('stop_automatic_launch_for_documented_recovery', () => stop(firstPid, first));

  let plain, plainPid, plainToken;
  await check('plain_foreground_prints_path_and_uses_fresh_token', async () => {
    const sink = join(scratch, 'plain-open');
    plain = start(bin, ['web', 'start'], { env: { LEDGERFUL_WEB_OPEN_URL_FILE: sink } });
    await eventually(healthy);
    const { pid } = await status('running');
    expect(pid === plain.pid && await livePid(pid));
    plainPid = pid;
    const secret = await readToken();
    plainToken = secret.token;
    expect(plainToken !== firstToken && !await exists(sink));
    await checkStartup(await plain.output(), secret.path, plainToken, 'Starting ledgerful web at ');
    const oldBearer = await endpoint('/api/ledger', firstToken);
    expect(oldBearer.status === 403);
    await oldBearer.body?.cancel();
    await unauthenticatedApi();
  });
  await check('plain_manual_recovery_loads_demo_ledger', () => newPage((page) => proveManual(page, plainToken)));
  await check('stop_plain_launch', () => stop(plainPid, plain));

  let backgroundPid, backgroundToken;
  const backgroundSink = join(scratch, 'background-open');
  await check('background_open_prints_path_without_handoff_and_reports_running', async () => {
    const out = await run(bin, ['web', 'start', '--background', '--open'], {
      env: { LEDGERFUL_WEB_OPEN_URL_FILE: backgroundSink },
    });
    await eventually(healthy);
    const { pid } = await status('running');
    expect(await livePid(pid));
    backgroundPid = pid;
    const secret = await readToken();
    backgroundToken = secret.token;
    expect(backgroundToken !== firstToken && backgroundToken !== plainToken);
    expect(!await exists(backgroundSink));
    await checkStartup(out, secret.path, backgroundToken, 'Starting ledgerful web in the background at ');
    await unauthenticatedApi();
  });
  await check('background_manual_sign_in_loads_demo_ledger', () => newPage((page) => proveManual(page, backgroundToken)));
  await check('stop_background_without_creating_handoff', async () => {
    await stop(backgroundPid);
    expect(!await exists(backgroundSink));
  });
}

async function exists(path) {
  try {
    await lstat(path);
    return true;
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    return false;
  }
}

async function cleanup() {
  if (!scratch) return;
  // Only signal processes whose Linux executable and cwd match this fixture,
  // plus the exact process groups spawned by this script.
  for (const child of running) terminateGroup(child.pid, 'SIGKILL');
  const browserClosed = browser?.close().then(() => true, () => false);
  try {
    let clearScans = 0;
    await eventually(async () => {
      const pids = await ownDaemons();
      for (const pid of pids) {
        try {
          if (await livePid(pid)) process.kill(pid, 'SIGKILL');
        } catch (error) {
          if (error.code !== 'ESRCH') throw error;
        }
      }
      clearScans = pids.length === 0 && await portClosed() ? clearScans + 1 : 0;
      return clearScans >= 3;
    }, 8_000, null);
    expect(await Promise.race([browserClosed ?? true, delay(5_000, false, { ref: false })]));
  } finally {
    await rm(scratch, { recursive: true, force: true });
    expect(!await exists(scratch));
  }
}

function cancel() {
  controller.abort();
  for (const child of running) terminateGroup(child.pid, 'SIGKILL');
  browser?.close().catch(() => {});
}
process.once('SIGINT', cancel);
process.once('SIGTERM', cancel);

try {
  await witness();
} catch {
  failed = true;
} finally {
  try {
    await cleanup();
    checks.cleanup = 'pass';
  } catch {
    checks.cleanup = 'fail';
    failed = true;
  }
  const pass = !failed && !controller.signal.aborted;
  const result = { schemaVersion: 3, proofRevision, release, fixture, checks, result: pass ? 'pass' : 'fail' };
  // Never print exceptions, CLI output, browser logs or response bodies.
  try {
    await writeFile(receiptPath, JSON.stringify(result, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
  } catch {
    console.log('Could not write redacted witness receipt.');
    process.exitCode = 1;
  }
  console.log(JSON.stringify({ checks, result: result.result }));
  if (!pass) process.exitCode = 1;
}
