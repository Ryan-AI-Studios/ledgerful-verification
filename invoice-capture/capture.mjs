import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { lstat, mkdir, mkdtemp, readFile, readlink, realpath, rm, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { captureDashboard } from './dashboard.mjs';

const release = {
  tag: 'v0.2.24',
  commit: 'f03a71ad8c9acae16a7b80fabb8cf9f0232c3f03',
  frontend: '102e3c94fe74313d7a3662fde60378cf86bf38b6',
  archive: 'ledgerful-x86_64-unknown-linux-gnu.tar.gz',
  archiveSha256: 'a4244b85a0d905b4d967a6ba0c32554417b4a4af0e06688fe14d7170cb952a7d',
  sidecarSha256: '53b58531f482f131e773c2ed8b67c40526e2ebdcfa2eb91b9011b89055aed618',
  executableSha256: '056638655ae226d1bac3a9dc6376f5388433917bf2c3bd7d422d8a3aa679d0be',
};
const proofRepo = 'Ryan-AI-Studios/ledgerful-verification';
const proofRef = 'refs/heads/proof/0664-invoice-capture';
const origin = 'http://127.0.0.1:52001';
const packageArgs = ['test', '--locked', '--offline', '--test', 'invoice_rounding'];
const packageCommand = 'cargo ' + packageArgs.join(' ');
const caseName = 'invoice_half_cent_rounds_up_through_checkout';
const testInputs = { subtotalCents: 1005, taxBasisPoints: 1000, expectedTotalCents: 1106 };
const baselineName = 'invoice-parent';
const fixture = JSON.parse(await readFile(new URL('./fixture/pins.json', import.meta.url), 'utf8'));
const receipt = {
  schemaVersion: 1, kind: 'generated-invoice-capture', release, fixture, testInputs,
  observedAt: new Date().toISOString(), platform: 'linux-x64',
  verdict: 'fail', checks: {}, commands: {}, privateRawStreams: {},
};
let scratch, repo, bin, env, raw, token, daemon, daemonExit;
const runner = process.env;
if (process.platform !== 'linux' || process.arch !== 'x64'
  || runner.GITHUB_ACTIONS !== 'true' || runner.RUNNER_ENVIRONMENT !== 'github-hosted'
  || !runner.RUNNER_TEMP?.startsWith('/')) {
  throw new Error('Capture requires GitHub-hosted Linux x64');
}
const output = join(runner.RUNNER_TEMP, 'ledgerful-0664-invoice-capture');

function expect(value, code = 'assertion') {
  if (!value) throw new Error(code);
}

async function check(name, fn) {
  receipt.checks[name] = 'fail';
  const result = await fn();
  receipt.checks[name] = 'pass';
  return result;
}

function sha256(bytes) { return createHash('sha256').update(bytes).digest('hex'); }

function processResult(command, args, { cwd = repo, childEnv = env, timeout = 35_000 } = {}) {
  const record = spawnSync(command, args, {
    cwd, env: childEnv, encoding: 'buffer', stdio: ['ignore', 'pipe', 'pipe'],
    timeout, maxBuffer: 2 * 1024 * 1024,
  });
  expect(!record.error && record.signal === null && Number.isInteger(record.status), 'process_exit');
  return record;
}

function git(args, metadata = {}) {
  const run = processResult('/usr/bin/git', ['-c', 'core.autocrlf=false', '-c', 'commit.gpgsign=false', ...args], {
    childEnv: { ...env, ...metadata },
  });
  expect(run.status === 0, 'git_exit');
  return run.stdout.toString().trim();
}

async function retain(name, bytes) {
  expect(/^[a-z0-9.-]+$/.test(name), 'raw_file_name');
  await writeFile(join(raw, name), bytes, { mode: 0o600, flag: 'wx' });
  receipt.privateRawStreams[name] = { size: bytes.length, sha256: sha256(bytes) };
}

async function capture(name, label, args, expectedExit = 0) {
  const executable = label === 'ledgerful' ? bin : join(env.CARGO_HOME, 'bin', 'cargo');
  const run = processResult(executable, args, { timeout: 140_000 });
  const stdout = name + '.stdout';
  const stderr = name + '.stderr';
  await retain(stdout, run.stdout);
  await retain(stderr, run.stderr);
  const command = { command: label, args, exitCode: run.status, head: git(['rev-parse', 'HEAD']), privateStreams: { stdout, stderr } };
  receipt.commands[name] = command;
  const text = run.stdout.toString();
  if (name === 'baseline-attest' || name === 'baseline-prepare' || name.startsWith('verify-')) {
    try {
      const parsed = JSON.parse(text);
      const ack = name.startsWith('verify-') ? parsed.changeEvidenceCapture : parsed;
      const codes = ack?.reasonCodes ?? (ack?.reasonCode ? [ack.reasonCode] : []);
      if (Array.isArray(codes) && codes.length <= 16 && codes.every((code) => /^[a-z0-9-]{1,60}$/.test(code))) command.reasonCodes = codes;
    } catch {
      // Preserve the raw bytes and exit code for a non-JSON diagnostic.
    }
  }
  expect(run.status === expectedExit, 'unexpected_cli_exit');
  return text;
}

function assertCheckout(revision) {
  expect(git(['rev-parse', 'HEAD']) === revision.oid
    && git(['rev-parse', 'HEAD^{tree}']) === revision.tree
    && git(['status', '--porcelain']) === '', 'fixture_revision');
}

async function proofGuard() {
  const event = JSON.parse(await readFile(runner.GITHUB_EVENT_PATH, 'utf8'));
  const sha = runner.GITHUB_SHA;
  const proof = processResult('/usr/bin/git', ['rev-parse', 'HEAD'], {
    cwd: dirname(fileURLToPath(import.meta.url)), childEnv: { PATH: '/usr/bin:/bin' },
  });
  expect(proof.status === 0 && proof.stdout.toString().trim() === sha
    && /^[a-f0-9]{40}$/.test(sha) && sha === runner.GITHUB_WORKFLOW_SHA
    && runner.GITHUB_REPOSITORY === proofRepo && runner.GITHUB_REPOSITORY_ID === '1493979590'
    && runner.GITHUB_EVENT_NAME === 'push' && runner.GITHUB_REF === proofRef && runner.GITHUB_RUN_ATTEMPT === '1'
    && event.repository?.id === 1493979590 && event.repository.full_name === proofRepo
    && event.repository.private === false && event.ref === proofRef && event.after === sha
    && event.created === true && event.deleted === false && event.forced === false, 'proof_revision');
  receipt.proofRevision = sha;
  receipt.hostedRun = { id: runner.GITHUB_RUN_ID, attempt: 1 };
}

async function prepareFixture() {
  const commit = (revision) => {
    const name = 'Ledgerful Fixture';
    const email = 'invoice-fixture@example.invalid';
    git(['commit', '--quiet', '-m', revision.message], {
      GIT_AUTHOR_NAME: name, GIT_AUTHOR_EMAIL: email, GIT_AUTHOR_DATE: revision.date,
      GIT_COMMITTER_NAME: name, GIT_COMMITTER_EMAIL: email, GIT_COMMITTER_DATE: revision.date,
    });
    assertCheckout(revision);
  };
  const copy = async (record) => {
    const [side, ...parts] = record.split('/');
    const target = join(repo, ...parts);
    const bytes = await readFile(new URL('./fixture/' + record, import.meta.url));
    expect(sha256(bytes) === fixture.files[record], 'fixture_file_digest');
    await mkdir(dirname(target), { recursive: true });
    await writeFile(target, bytes);
  };
  await mkdir(repo);
  for (const path of Object.keys(fixture.files).filter((path) => path.startsWith('parent/'))) {
    await copy(path);
  }
  git(['init', '-q', '--initial-branch=main', '--object-format=sha1', '--template=']);
  git(['add', '--', '.gitignore', 'Cargo.lock', 'Cargo.toml', 'src', 'tests']);
  commit(fixture.parent);
  await copy('child/src/invoice.rs');
  git(['add', '--', 'src/invoice.rs']);
  commit(fixture.child);
  expect(git(['rev-parse', 'HEAD^']) === fixture.parent.oid
    && git(['diff', '--name-only', fixture.parent.oid, fixture.child.oid]) === 'src/invoice.rs',
  'single_invoice_edit');
  git(['checkout', '--quiet', '--detach', fixture.parent.oid]);
  assertCheckout(fixture.parent);
}

async function installRelease() {
  const archive = join(scratch, release.archive);
  const download = 'https://github.com/Ryan-AI-Studios/Ledgerful/releases/download/' + release.tag + '/' + release.archive;
  for (const suffix of ['', '.sha256']) {
    const result = processResult('/usr/bin/curl', [
      '--fail', '--silent', '--location', '--proto', '=https', '--proto-redir', '=https',
      '--output', archive + suffix, download + suffix,
    ], { cwd: scratch, timeout: 120_000 });
    expect(result.status === 0, 'release_asset_download');
  }
  const sidecar = await readFile(archive + '.sha256');
  expect(sha256(sidecar) === release.sidecarSha256
    && sidecar.toString().trim() === release.archiveSha256 + '  dist/' + release.archive
    && sha256(await readFile(archive)) === release.archiveSha256, 'official_archive_and_sidecar');
  const member = 'ledgerful-x86_64-unknown-linux-gnu/ledgerful';
  expect(processResult('/usr/bin/tar', ['-xzf', archive, '-C', scratch, '--', member]).status === 0, 'release_asset_extract');
  bin = join(scratch, member);
  const binary = await readFile(bin);
  expect(await realpath(bin) === bin && (await lstat(bin)).isFile()
    && binary.subarray(0, 6).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1]))
    && binary.readUInt16LE(18) === 62 && sha256(binary) === release.executableSha256, 'official_executable');
  env.PATH = dirname(bin) + ':' + env.PATH;
}

async function packageRun(name, fail = false) {
  const stdout = await capture(name, 'cargo', packageArgs, fail ? 101 : 0);
  const testMarker = 'test ' + caseName + ' ... ' + (fail ? 'FAILED' : 'ok');
  expect(stdout.split(/\r?\n/).includes(testMarker)
    && stdout.includes(fail ? 'left: 1105' : '1 passed; 0 failed')
    && (!fail || stdout.includes('right: 1106')), 'named_test_and_result');
  return {
    case: caseName, status: fail ? 'failed' : 'passed', exitCode: fail ? 101 : 0, marker: testMarker,
    observedTotalCents: fail ? 1105 : 1106, observation: fail ? 'assertion-failure-values' : 'passing-fixed-assertion',
  };
}

function parseAck(text, kind) {
  const result = JSON.parse(text);
  const ack = result.changeEvidenceCapture;
  expect(result.schemaVersion === 1 && ack?.schemaVersion === 1 && ack.status === 'recorded'
    && ack.attemptKind === kind && /^[0-9a-f-]{36}$/.test(ack.attemptId)
    && (kind === 'executed' ? Number.isInteger(ack.runId) && ack.runId > 0 : ack.runId === undefined),
  'revision_bound_attempt');
  const steps = result.selectionEvidence?.steps;
  expect(Array.isArray(steps) && steps.length === 1 && steps[0].command === packageCommand
    && steps[0].kind === 'unknown' && steps[0].state === (kind === 'executed' ? 'passed' : 'planned'),
  'typed_manual_step');
  const projected = {
    schemaVersion: ack.schemaVersion,
    status: 'recorded', attemptKind: kind, attemptId: ack.attemptId,
    step: { command: packageCommand, kind: steps[0].kind, state: steps[0].state },
  };
  if (kind === 'executed') projected.runId = ack.runId;
  return projected;
}

async function collectTerminal() {
  const version = await capture('version', 'ledgerful', ['--version']);
  expect(version.trim() === 'ledgerful 0.2.24 (' + release.commit.slice(0, 12) + ')', 'version');
  receipt.terminal = { version: version.trim() };
  await capture('init-project', 'ledgerful', ['init', '--force']);
  assertCheckout(fixture.parent);
  await capture('parent-index', 'ledgerful', ['index', '--full', '--analyze-graph', '--json']);
  await capture('baseline-create', 'ledgerful', ['baseline', 'create', baselineName, '--json']);
  const attest = JSON.parse(await capture('baseline-attest', 'ledgerful', [
    'change-evidence', 'attest-baseline', baselineName, '--json',
  ]));
  expect(attest.schemaVersion === 1 && attest.status === 'attested' && attest.base === fixture.parent.oid
    && attest.baselineName === baselineName && /^blake3:[0-9a-f]{64}$/.test(attest.baselineDigest), 'parent_attestation');
  receipt.parentTest = await packageRun('parent-package', true);
  assertCheckout(fixture.parent);

  git(['checkout', '--quiet', '--detach', fixture.child.oid]);
  assertCheckout(fixture.child);
  await capture('child-index', 'ledgerful', ['index', '--full', '--analyze-graph', '--json']);
  await capture('child-index-check', 'ledgerful', ['index', '--check', '--json']);
  const doctor = JSON.parse(await capture('doctor', 'ledgerful', ['doctor', '--json']));
  const health = JSON.parse(await capture('verify-health', 'ledgerful', ['verify', '--health', '--json']));
  expect(doctor.schemaVersion === 1 && Array.isArray(doctor.findings) && doctor.findings.length <= 100
    && health.schemaVersion === 1 && health.kind === 'verifyHealth' && typeof health.ok === 'boolean'
    && typeof health.ledger?.clean === 'boolean' && Number.isInteger(health.ledger.unauditedCount),
  'diagnostic_shapes');
  receipt.terminal.doctor = {
    findings: Object.fromEntries(['block', 'warn', 'info'].map((severity) =>
      [severity, doctor.findings.filter((finding) => finding.severity === severity).length])),
    total: doctor.findings.length,
  };
  receipt.terminal.verifyHealth = {
    ok: health.ok, clean: health.ledger.clean, unauditedCount: health.ledger.unauditedCount,
  };
  const prepared = JSON.parse(await capture('baseline-prepare', 'ledgerful', [
    'change-evidence', 'prepare', baselineName, '--json',
  ]));
  expect(prepared.schemaVersion === 1 && prepared.status === 'prepared'
    && prepared.baselineName === baselineName && prepared.base === fixture.parent.oid && prepared.head === fixture.child.oid
    && /^[0-9a-f-]{36}$/.test(prepared.repoScope) && prepared.repoScope === attest.repoScope
    && prepared.baselineDigest === attest.baselineDigest, 'prepared_exact_pair');

  receipt.childTest = await packageRun('child-package');
  const verify = ['verify', '--scope', 'full', '--capture-change-evidence', '--json'];
  const dryRun = parseAck(await capture('verify-plan', 'ledgerful', [...verify, '--dry-run', packageCommand]), 'dry-run');
  const executed = parseAck(await capture('verify-executed', 'ledgerful', [...verify, packageCommand]), 'executed');
  expect(dryRun.attemptId !== executed.attemptId, 'distinct_attempts');
  receipt.attempts = { dryRun, executed };
  assertCheckout(fixture.child);
  return prepared;
}

function get(path, auth, timeout = 6_000) {
  return fetch(origin + path, {
    headers: auth ? { Authorization: 'Bearer ' + auth } : {},
    redirect: 'error', signal: AbortSignal.timeout(timeout),
  });
}

async function startDaemon() {
  const unused = await get('/health', null, 900).then(async (reply) => {
    await reply.body?.cancel();
    return false;
  }, (error) => error.cause?.code === 'ECONNREFUSED');
  expect(unused, 'unused_loopback_port');
  daemon = spawn(bin, ['web', 'start', '--bind', '127.0.0.1', '--port', '52001'], { cwd: repo, env, stdio: 'ignore' });
  daemonExit = once(daemon, 'exit').catch(() => null);
  for (let attempt = 0; attempt < 100; attempt += 1) {
    expect(daemon.exitCode === null && daemon.signalCode === null, 'daemon_running');
    const reply = await get('/health', null, 900).catch(() => null);
    if (reply) {
      await reply.body?.cancel();
      if (reply.status === 200) {
        expect(await readlink('/proc/' + daemon.pid + '/exe') === bin
          && await readlink('/proc/' + daemon.pid + '/cwd') === repo, 'daemon_scope');
        const file = join(repo, '.ledgerful', 'web-session-token');
        const info = await lstat(file);
        const value = await readFile(file, 'utf8');
        expect(info.isFile() && info.uid === process.getuid() && (info.mode & 0o777) === 0o600
          && /^[0-9a-f]{64}$/.test(value), 'token_file');
        return value;
      }
    }
    await delay(120);
  }
  throw new Error('daemon_timeout');
}

async function api(name, path) {
  const reply = await get(path, token);
  expect(reply.status === 200, 'api_status');
  const bytes = Buffer.from(await reply.arrayBuffer());
  expect(bytes.length <= 256 * 1024, 'api_body_limit');
  await retain(name + '.json', bytes);
  return JSON.parse(bytes);
}

async function captureApi(prepared) {
  const key = {
    repoScope: prepared.repoScope, head: prepared.head, base: prepared.base,
    baselineName, baselineDigest: prepared.baselineDigest,
  };
  const exactPath = '/api/change-evidence?' + new URLSearchParams(key);
  const publicReply = await get(exactPath, null);
  expect(publicReply.status === 403, 'anonymous_evidence_denied');
  await publicReply.body?.cancel();
  const graph = await api('knowledge-graph', '/api/knowledge-graph?limit=200');
  const caller = graph.nodes.find((node) => node.label === 'checkout_total_cents' && node.file_path === 'src/checkout.rs');
  const callee = graph.nodes.find((node) => node.label === 'tax_cents' && node.file_path === 'src/invoice.rs');
  expect(caller && callee && graph.edges.some((edge) => edge.source === caller.id && edge.target === callee.id
    && edge.relation === 'calls'), 'real_cross_file_edge');
  receipt.edge = { caller: caller.label, callerPath: caller.file_path, callee: callee.label, calleePath: callee.file_path };

  const packet = await api('change-evidence', exactPath);
  expect(packet.schemaVersion === 1 && Object.entries(key).every(([name, value]) => packet[name] === value)
    && packet.git?.status === 'ready' && packet.git.total === 1 && packet.git.omitted === 0
    && packet.git.files?.length === 1 && packet.git.files[0].path === 'src/invoice.rs'
    && packet.comparison?.status === 'comparable' && packet.verification?.status === 'recorded',
  'exact_authenticated_comparison');
  const plan = packet.verification.attempts.find(({ attemptId }) => attemptId === receipt.attempts.dryRun.attemptId);
  const run = packet.verification.attempts.find(({ attemptId }) => attemptId === receipt.attempts.executed.attemptId);
  expect(plan?.attemptKind === 'dry-run' && plan.state === 'planned' && plan.runId === undefined
    && !plan.outcomes?.length && run?.attemptKind === 'executed' && run.state === 'recorded'
    && run.runId === receipt.attempts.executed.runId && run.outcomes?.length === 1
    && run.outcomes[0].exitCode === 0 && run.outcomes[0].timedOut === false,
  'attempt_readback');
  // v0.2.24 counts unchanged edges but does not include them in the delta item list.
  const comparison = packet.comparison;
  expect(comparison.sample?.complete === true && comparison.items?.length === 0
    && comparison.regression === 'none' && Number.isInteger(comparison.counts?.unchanged)
    && comparison.counts.unchanged > 0, 'unchanged_comparison_counts');
  receipt.comparison = {
    ...key, changedFiles: ['src/invoice.rs'], state: 'comparable',
    unchangedResolvedRelationships: comparison.counts.unchanged,
  };
  return key;
}

async function runCapture() {
  await proofGuard();
  process.umask(0o077);
  scratch = await mkdtemp('/tmp/ledgerful-0664-');
  repo = join(scratch, 'invoice-fixture');
  const home = join(scratch, 'home');
  const tmpdir = join(scratch, 'tmp');
  raw = join(scratch, 'raw');
  await Promise.all([mkdir(home), mkdir(tmpdir), mkdir(raw)]);
  const cargoHome = runner.CARGO_HOME ?? join(homedir(), '.cargo');
  env = {
    PATH: join(cargoHome, 'bin') + ':/usr/bin:/bin',
    CARGO_HOME: cargoHome, RUSTUP_HOME: runner.RUSTUP_HOME ?? join(homedir(), '.rustup'), RUSTUP_TOOLCHAIN: '1.98.1',
    CARGO_TARGET_DIR: join(scratch, 'target'), CARGO_NET_OFFLINE: 'true', CARGO_TERM_COLOR: 'never',
    HOME: home, USERPROFILE: home, TMPDIR: tmpdir, NO_COLOR: '1', LANG: 'C.UTF-8',
    GIT_TERMINAL_PROMPT: '0', LEDGERFUL_NO_NETWORK: '1', LEDGERFUL_NON_INTERACTIVE: '1',
  };
  await check('published_source_fixture', prepareFixture);
  await check('official_release_executable', installRelease);
  const prepared = await check('terminal_package_and_revision_capture', collectTerminal);
  token = await check('local_daemon_readiness', startDaemon);
  const key = await check('authenticated_exact_edge_and_evidence', () => captureApi(prepared));
  const screenshot = await check('authenticated_dashboard_capture', async () => {
    const forbiddenText = [token, scratch, runner.RUNNER_TEMP, runner.GITHUB_WORKSPACE, cargoHome, homedir()]
      .filter((value) => typeof value === 'string' && value.length >= 8);
    return captureDashboard({ origin, token, env, key, fixture, forbiddenText });
  });
  await check('publishable_generated_projection', async () => {
    const serialized = JSON.stringify(receipt);
    expect(!serialized.includes(token) && !serialized.includes(scratch) && !serialized.includes(cargoHome),
      'projection_has_no_secrets_or_worker_paths');
    expect(screenshot.length <= 8 * 1024 * 1024, 'screenshot_byte_limit');
    receipt.screenshot = { path: 'dashboard.png', size: screenshot.length, sha256: sha256(screenshot) };
    await writeFile(join(output, 'dashboard.png'), screenshot, { mode: 0o600, flag: 'wx' });
  });
}

await mkdir(output);
try {
  await runCapture();
  receipt.verdict = 'pass';
} catch {
  process.exitCode = 1;
  console.error('Invoice capture failed. See the typed receipt for recorded check statuses.');
} finally {
  if (daemon?.pid && daemon.exitCode === null && daemon.signalCode === null) {
    daemon.kill('SIGKILL');
    await daemonExit;
  }
  if (scratch) {
    await rm(scratch, { recursive: true, force: true }).catch(() => { process.exitCode = 1; });
  }
  if (process.exitCode) {
    receipt.verdict = 'fail';
    delete receipt.screenshot;
    await rm(join(output, 'dashboard.png'), { force: true });
  }
  await writeFile(join(output, 'receipt.json'), JSON.stringify(receipt, null, 2) + '\n', { mode: 0o600 });
}
