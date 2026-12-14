import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { lstat, mkdir, mkdtemp, readFile, readlink, rm, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { chromium } from 'playwright-core';
import { digest, expect, fileManifest, pinned, proofRevision } from './check-export.mjs';

const origin = 'http://127.0.0.1:52001';
const graphPath = '/api/knowledge-graph?limit=200';
const receipt = { schema: 1, pins: pinned, checks: {}, verdict: 'fail' };
const browserTimeout = 18_000;
let scratch, server, serverExit, browser;

async function check(name, action) {
  receipt.checks[name] = 'fail';
  const result = await action();
  receipt.checks[name] = 'pass';
  return result;
}

function localGet(path) {
  return fetch(origin + path, { redirect: 'error', signal: AbortSignal.timeout(1_000) });
}

async function waitForServer(bin, fixture) {
  for (let attempt = 0; attempt < 80; attempt += 1) {
    expect(server.exitCode === null && server.signalCode === null, 'daemon_alive');
    const health = await localGet('/health').catch(() => null);
    if (health?.status === 200) {
      await health.body?.cancel();
      expect(await readlink('/proc/' + server.pid + '/exe') === bin
        && await readlink('/proc/' + server.pid + '/cwd') === fixture, 'daemon_identity');
      return;
    }
    await health?.body?.cancel();
    await delay(150);
  }
  throw new Error('daemon_timeout');
}

async function fixtureRepo(bin, fixture, env) {
  const git = (...args) => cli('/usr/bin/git', args, fixture, env);
  await mkdir(join(fixture, 'src'), { recursive: true });
  await Promise.all([
    writeFile(join(fixture, '.gitignore'), '.ledgerful/\n'),
    writeFile(join(fixture, 'src', 'lib.rs'), [
      'mod prices;', 'pub fn quote() -> u32 { surcharge() + prices::base() }',
      'fn surcharge() -> u32 { 2 }', '',
    ].join('\n')),
    writeFile(join(fixture, 'src', 'prices.rs'), 'pub fn base() -> u32 { 40 }\n'),
  ]);
  git('init', '-q', '--initial-branch=main');
  git('add', '.gitignore', 'src/lib.rs', 'src/prices.rs');
  git('-c', 'user.name=Generated Graph fixture', '-c', 'user.email=fixture@example.invalid',
    'commit', '-qm', 'Seed generated Graph fixture');
  receipt.fixtureCommit = git('rev-parse', 'HEAD').trim();
  cli(bin, ['init'], fixture, env);
  cli(bin, ['index', '--full', '--analyze-graph'], fixture, env, 120_000);
}

function cli(command, args, cwd, env, timeout = 25_000) {
  return execFileSync(command, args, { cwd, env, timeout, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}

async function proveCsp(page) {
  const doc = await page.goto(origin + '/graph', { waitUntil: 'load' });
  expect(doc?.status() === 200 && doc.url() === origin + '/graph', 'graph_document');
  const body = await doc.body();
  const expected = (await fileManifest()).get('graph.html');
  expect(body.length === expected.size && digest(body) === expected.sha256, 'graph_document_export_bytes');
  const csp = await doc.headerValue('content-security-policy');
  const parsed = csp?.split(';').map((value) => {
    const [key, ...tokens] = value.trim().split(/\s+/);
    return [key, tokens];
  });
  const directives = new Map(parsed);
  expect(parsed?.length === directives.size, 'unique_csp_directives');
  const scripts = directives.get('script-src');
  expect(scripts?.[0] === "'self'" && scripts.length > 1
    && scripts.slice(1).every((token) => /^'sha256-[A-Za-z0-9+/]{43}='$/.test(token))
    && directives.get('default-src')?.join(' ') === "'self'"
    && directives.get('connect-src')?.join(' ') === "'self'"
    && directives.get('object-src')?.join(' ') === "'none'"
    && directives.get('frame-ancestors')?.join(' ') === "'none'"
    && !directives.has('script-src-elem'), 'strict_hash_csp');
  const inline = await page.locator('script:not([src])').evaluateAll((items) =>
    items.map((item) => item.textContent).filter(Boolean));
  expect(inline.length > 0 && inline.every((source) =>
    scripts.includes("'sha256-" + createHash('sha256').update(source).digest('base64') + "'")),
  'graph_inline_script_hashes');
  receipt.inlineScriptCount = inline.length;
}

async function proveGraph(page, token) {
  // This browser request must carry the daemon token. Never inject a global header.
  const response = page.waitForResponse(async (reply) => {
    if (reply.url() !== origin + graphPath || reply.request().method() !== 'GET') return false;
    return await reply.request().headerValue('authorization') === 'Bearer ' + token;
  }, { timeout: browserTimeout });
  response.catch(() => {});
  await page.getByRole('heading', { name: 'Sign in', exact: true }).waitFor({ state: 'visible' });
  await page.locator('input[type=password][name=token]').fill(token);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  const reply = await response;
  expect(reply.ok() && reply.status() === 200, 'canonical_graph_api_status');
  const graph = await reply.json();
  expect(Array.isArray(graph.nodes) && graph.nodes.length >= 2 && graph.nodes.length <= 200
    && Array.isArray(graph.edges) && graph.edges.length > 0, 'populated_graph');
  const ids = new Set(graph.nodes.map((node) => node.id));
  expect(ids.size === graph.nodes.length && ids.has('urn:ledgerful:file:src/lib.rs')
    && ids.has('urn:ledgerful:file:src/prices.rs') && graph.edges.every((edge) =>
      ids.has(edge.source) && ids.has(edge.target) && typeof edge.relation === 'string'), 'fixture_graph_identity');

  const main = page.getByRole('main');
  await main.getByRole('heading', { name: 'Knowledge Graph', exact: true }).waitFor({ state: 'visible' });
  const live = main.locator('[aria-label="Data source: live"]');
  await live.waitFor({ state: 'visible' });
  expect((await live.innerText()).trim() === 'Live', 'live_source_label');
  const counts = graph.nodes.length + ' nodes · ' + graph.edges.length + ' edges';
  await main.getByText(counts, { exact: true }).waitFor({ state: 'visible' });
  const drawnEdges = main.locator('svg line[marker-end]');
  await drawnEdges.first().waitFor({ state: 'attached' });
  expect(await drawnEdges.count() === graph.edges.length, 'drawn_edge_count');
  receipt.graph = { apiStatus: reply.status(), source: 'Live', nodes: graph.nodes.length, edges: graph.edges.length };
}

async function witness() {
  receipt.proofRevision = await check('public_proof_revision', proofRevision);
  const bin = resolve(process.env.CARGO_TARGET_DIR, 'release', 'ledgerful');
  const binary = await readFile(bin);
  const binarySha256 = digest(binary);
  await check('built_linux_x64_binary', async () => {
    const info = await lstat(bin);
    expect(info.isFile() && (info.mode & 0o111) !== 0
      && binary.subarray(0, 6).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1]))
      && binary.readUInt16LE(18) === 62 && binarySha256 === process.env.ENGINE_BINARY_SHA256,
    'binary_binding');
    receipt.binarySha256 = binarySha256;
  });

  process.umask(0o077);
  scratch = await mkdtemp(join(process.env.RUNNER_TEMP, 'lf-829-'));
  const home = join(scratch, 'home');
  const tmp = join(scratch, 'tmp');
  const fixture = join(scratch, 'fixture');
  await Promise.all([mkdir(home), mkdir(tmp)]);
  const env = {
    PATH: dirname(bin) + ':/usr/bin:/bin',
    HOME: home, USERPROFILE: home, TMPDIR: tmp,
    XDG_CONFIG_HOME: join(home, 'config'), XDG_DATA_HOME: join(home, 'data'),
    XDG_CACHE_HOME: join(home, 'cache'), LEDGERFUL_CONFIG_HOME: join(home, 'ledgerful-config'),
    LEDGERFUL_NO_NETWORK: '1', LEDGERFUL_NON_INTERACTIVE: '1', LANG: 'C.UTF-8',
    GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_TERMINAL_PROMPT: '0',
    GIT_AUTHOR_DATE: '2026-01-02T00:00:00Z', GIT_COMMITTER_DATE: '2026-01-02T00:00:00Z',
  };
  await check('binary_source_version', () => {
    expect(cli(bin, ['--version'], scratch, env).trim() === 'ledgerful 0.2.24 (' + pinned.engine.slice(0, 12) + ')',
    'binary_revision');
  });
  await check('generated_committed_fixture_indexed', () => fixtureRepo(bin, fixture, env));
  await check('loopback_foreground_daemon', async () => {
    const portUnused = await localGet('/health').then(async (reply) => {
      await reply.body?.cancel();
      return false;
    }, (error) => error.cause?.code === 'ECONNREFUSED');
    expect(portUnused, 'unused_loopback_port');
    server = spawn(bin, ['web', 'start', '--bind', '127.0.0.1', '--port', '52001'], {
      cwd: fixture, env, stdio: 'ignore',
    });
    serverExit = once(server, 'exit').catch(() => null);
    await waitForServer(bin, fixture);
    const anonymous = await localGet(graphPath);
    expect(anonymous.status === 403, 'anonymous_graph_denied');
    await anonymous.body?.cancel();
  });
  const tokenPath = join(fixture, '.ledgerful', 'web-session-token');
  const token = await check('private_token_file', async () => {
    const file = await lstat(tokenPath);
    const bearer = await readFile(tokenPath, 'utf8');
    expect(file.isFile() && file.uid === process.getuid() && (file.mode & 0o777) === 0o600
      && /^[a-f0-9]{64}$/.test(bearer), 'private_token');
    return bearer;
  });

  browser = await chromium.launch({ headless: true, timeout: browserTimeout, env });
  const context = await browser.newContext({ serviceWorkers: 'block', viewport: { width: 1280, height: 720 } });
  await context.route('**/*', (route) => new URL(route.request().url()).origin === origin
    ? route.continue() : route.abort());
  await context.addInitScript(() => {
    window.__graphWitnessCspViolations = 0;
    window.addEventListener('securitypolicyviolation', () => { window.__graphWitnessCspViolations += 1; });
  });
  const page = await context.newPage();
  page.setDefaultTimeout(browserTimeout);
  page.setDefaultNavigationTimeout(browserTimeout);
  const errors = { page: 0, console: 0, legacyGraphRequests: 0, csp: null };
  page.on('pageerror', () => { errors.page += 1; });
  page.on('console', (message) => {
    if (message.type() === 'error' || /hydrat|content.security.policy|refused to execute/i.test(message.text())) {
      errors.console += 1;
    }
  });
  page.on('request', (request) => {
    if (request.method() === 'GET' && new URL(request.url()).pathname === '/api/graph') {
      errors.legacyGraphRequests += 1;
    }
  });
  await check('served_exact_graph_document_and_enforced_csp', () => proveCsp(page));
  await check('authenticated_live_graph_and_visible_counts', () => proveGraph(page, token));
  await check('browser_clean', async () => {
    errors.csp = await page.evaluate(() => window.__graphWitnessCspViolations);
    receipt.browserErrors = errors;
    expect(Object.values(errors).every((count) => count === 0), 'browser_error_count');
  });
  await check('binary_unchanged_after_browser', async () =>
    expect(digest(await readFile(bin)) === binarySha256, 'binary_byte_drift'));
}

if (process.env.RUNNER_ENVIRONMENT !== 'github-hosted' || !process.env.RUNNER_TEMP?.startsWith('/')) {
  throw new Error('Graph witness requires a GitHub-hosted Linux runner');
}

try {
  await witness();
  receipt.verdict = 'pass';
} catch {
  process.exitCode = 1;
  console.error('Graph witness failed. Inspect the redacted check statuses.');
} finally {
  await browser?.close().catch(() => { process.exitCode = 1; });
  if (server?.pid && server.exitCode === null && server.signalCode === null) {
    server.kill('SIGKILL');
    await serverExit;
  }
  if (scratch) await rm(scratch, { recursive: true, force: true }).catch(() => { process.exitCode = 1; });
  if (process.exitCode) receipt.verdict = 'fail';
  await writeFile(join(process.env.RUNNER_TEMP, 'ledgerful-829-graph-witness.json'),
    JSON.stringify(receipt, null, 2) + '\n', { mode: 0o600 });
}
