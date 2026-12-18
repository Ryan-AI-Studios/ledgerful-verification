import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import {
  appendFile, chmod, copyFile, lstat, mkdir, mkdtemp, readdir, readFile, readlink, realpath, rm, writeFile,
} from 'node:fs/promises';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { captureDashboard } from './dashboard.mjs';
import {
  extractZipEntry, findHygieneLeaks, parseJson, scrubHygiene, stripAnsi,
  summarizeDryRun, summarizeScanImpact, summarizeSearch, validateComparison, validateDoctor,
  validateExecuted, validateExport, validateKnowledgeGraphEdge, validateProjects,
  validateSidebarStatus, validateSignatures, validateVerifyHealth, validateVersion,
} from './lib.mjs';

const release = {
  tag: 'v0.2.25',
  commit: 'f9ae8007a75681b1c7e32e1ba68f944c8e7cb939',
  frontend: '92714f21d1372060db691f65e1068a6096aae302',
  archive: 'ledgerful-x86_64-unknown-linux-gnu.tar.gz',
  archiveSha256: '5bbcf88be828f307d8fbfb0b1e88ef0da5ec90185f2aee1e4012d7def342f76e',
  sidecarSha256: 'c6785835cc051e73ab38db6ee842954d5ac7f706a544cacd4e6d9e13c55697df',
  executableSha256: '1ddb77520ef67c5ce7477cf8a46eaa2989c0d129330f074cbbbe920eeed20b70',
};
const proofRepo = 'Ryan-AI-Studios/ledgerful-verification';
const proofRef = 'refs/heads/proof/0664-invoice-capture-v3';
const origin = 'http://127.0.0.1:52001';
const baselineName = 'invoice-parent';
const workRoot = '/tmp/invoice-service';
const homeRoot = '/tmp/invoice-service-home';
const tmpRoot = '/tmp/invoice-service-tmp';
const binRoot = '/tmp/invoice-service-bin';
const evidenceZip = '/tmp/invoice-service-evidence.zip';
const fixtureDir = new URL('./fixture/', import.meta.url);
const fixture = parseJson(await readFile(new URL('./fixture/pins.json', import.meta.url), 'utf8'), 'pins.json');
const requiredRawFiles = [
  'version.txt', 'doctor.txt', 'doctor-json.json', 'verify-health.json', 'scan-impact.txt',
  'verify-dry-run.json', 'verify-executed.json', 'baseline-compare.json',
  'change-evidence-api.json', 'verify-signatures.txt', 'export-manifest.json', 'ledger.csv',
  'verify-against-export.txt', 'search.txt',
];
const receipt = {
  schemaVersion: 2,
  kind: 'generated-invoice-capture-v2',
  release,
  fixture: {
    name: fixture.name,
    language: fixture.language,
    historyCommits: fixture.historyCommits,
    workRoot,
    baseRef: baselineName,
    parent: {
      ...fixture.parent,
      oid: null,
      tree: null,
      pinnedOid: fixture.parent.oid,
      pinnedTree: fixture.parent.tree,
      oidMatches: null,
      treeMatches: null,
    },
    child: {
      ...fixture.child,
      oid: null,
      tree: null,
      pinnedOid: fixture.child.oid,
      pinnedTree: fixture.child.tree,
      oidMatches: null,
      treeMatches: null,
    },
    parentCommit: null,
    childCommit: null,
    files: { ...fixture.files },
  },
  observedAt: new Date().toISOString(),
  platform: 'linux-x64',
  host: { node: process.version, platform: process.platform, arch: process.arch },
  verdict: 'fail',
  warnings: [],
  checks: {},
  assertions: {},
  rawFiles: {},
  commands: {},
  privateRawStreams: {},
  dashboard: {
    viewport: { width: 1440, height: 900, deviceScaleFactor: 2 },
    sidebarStatusText: null,
    sidebarStatus: null,
    screenshots: {},
    warnings: [],
    blockedRequests: [],
    nonLoopbackRequests: [],
    consoleErrors: [],
    pageErrors: [],
    cspViolations: 0,
    networkIdle: [],
    framing: {},
    pages: {},
    diagnostics: {},
  },
  dashboardApi: {},
  verification: {},
  comparison: {},
  edge: null,
  evidenceZip: null,
};

const runner = process.env;
if (process.platform !== 'linux' || process.arch !== 'x64'
  || runner.GITHUB_ACTIONS !== 'true' || runner.RUNNER_ENVIRONMENT !== 'github-hosted'
  || !runner.RUNNER_TEMP?.startsWith('/')) {
  throw new Error('Capture requires GitHub-hosted Linux x64');
}
// Rehearsal-only override: point at the already verified local release tarball
// instead of downloading it. The pinned sidecar/archive/executable SHA-256
// checks below still run. The workflow never sets this variable.
const rehearsalOnlyArchivePath = runner.REHEARSAL_ONLY_ARCHIVE_PATH ?? '';
const nodeVersion = process.versions.node.split('.').map(Number);
if (nodeVersion[0] < 22 || (nodeVersion[0] === 22 && nodeVersion[1] < 18)) {
  throw new Error(`Capture requires Node.js >= 22.18 (found ${process.version})`);
}
const output = join(runner.RUNNER_TEMP, 'ledgerful-0664-invoice-capture-v2');

let scratch, raw, bin, env, token, daemon, daemonExit, publicKey;
let actualParentOid, actualChildOid, prepared, dryRunCapture, executedCapture;
let privateRules = [];

function expect(value, code = 'assertion') {
  if (!value) throw new Error(code);
}

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

async function check(name, fn) {
  receipt.checks[name] = 'fail';
  const result = await fn();
  receipt.checks[name] = 'pass';
  return result;
}

function processResult(executable, args, { cwd = workRoot, childEnv = env, timeout = 35_000 } = {}) {
  const record = spawnSync(executable, args, {
    cwd, env: childEnv, encoding: 'buffer', stdio: ['ignore', 'pipe', 'pipe'],
    timeout, maxBuffer: 8 * 1024 * 1024,
  });
  if (record.error || record.signal !== null || !Number.isInteger(record.status)) {
    throw new Error(`process_failed: ${executable} ${args.join(' ')} (${record.error?.code ?? record.signal ?? 'no-exit'})`);
  }
  return record;
}

async function retainPrivate(name, bytes) {
  expect(/^[a-z0-9.-]+$/.test(name), 'private_file_name');
  await writeFile(join(raw, name), bytes, { mode: 0o600, flag: 'wx' });
  receipt.privateRawStreams[name] = { size: bytes.length, sha256: sha256(bytes) };
}

async function retainArtifact(name, bytes) {
  expect(/^[a-z0-9.-]+$/.test(name), 'artifact_file_name');
  await writeFile(join(output, name), bytes, { mode: 0o600, flag: 'wx' });
  receipt.rawFiles[name] = { size: bytes.length, sha256: sha256(bytes) };
}

async function retainScreenshot(key, name, bytes, meta = {}) {
  await writeFile(join(output, name), bytes, { mode: 0o600, flag: 'wx' });
  const record = { file: name, size: bytes.length, sha256: sha256(bytes) };
  if (typeof meta?.emptyState === 'boolean') record.emptyState = meta.emptyState;
  receipt.dashboard.screenshots[key] = record;
}

function safeHead() {
  try {
    return git(['rev-parse', 'HEAD']);
  } catch {
    return null;
  }
}

const gitConfig = [
  '-c', 'user.name=Ledgerful Demo',
  '-c', 'user.email=demo@ledgerful.example',
  '-c', 'commit.gpgsign=false',
  '-c', 'core.autocrlf=false',
  '-c', 'core.filemode=true',
];

function git(args, metadata = {}, { hooks = false } = {}) {
  const prefix = hooks ? [...gitConfig] : [...gitConfig, '-c', 'core.hooksPath=/dev/null'];
  const run = processResult('/usr/bin/git', [...prefix, ...args], {
    cwd: workRoot, childEnv: { ...env, ...metadata }, timeout: 120_000,
  });
  if (run.status !== 0) {
    throw new Error(`git_exit: git ${args.slice(0, 5).join(' ')} -> ${run.status}: ${run.stderr.toString().trim().slice(0, 300)}`);
  }
  return run.stdout.toString().trim();
}

async function capture(name, label, args, {
  expectedExit = 0, timeout = 140_000, cwd = workRoot, childEnv = env,
  executable = label === 'ledgerful' ? bin : label, stdoutName = name + '.txt',
} = {}) {
  const run = processResult(executable, args, { cwd, childEnv, timeout });
  const stripped = stripAnsiText(run.stdout);
  const stdoutBytes = Buffer.from(stripped, 'utf8');
  await retainArtifact(stdoutName, stdoutBytes);
  const stderrName = name + '.stderr';
  await retainPrivate(stderrName, run.stderr);
  const command = {
    command: label,
    executable,
    argv: [executable, ...args],
    exitCode: run.status,
    timeoutMs: timeout,
    stdout: { file: stdoutName, size: stdoutBytes.length, sha256: sha256(stdoutBytes) },
    stderr: { size: run.stderr.length, sha256: sha256(run.stderr), private: true },
    head: safeHead(),
  };
  receipt.commands[name] = command;
  if (run.status !== expectedExit) {
    throw new Error(`${name}: expected exit ${expectedExit}, got ${run.status} (stdout in ${stdoutName})`);
  }
  return stripped;
}

function stripAnsiText(buffer) {
  // The raw file is verbatim stdout with ANSI escape sequences removed only.
  return stripAnsi(buffer.toString('utf8'));
}

async function proofGuard() {
  const event = JSON.parse(await readFile(runner.GITHUB_EVENT_PATH, 'utf8'));
  const sha = runner.GITHUB_SHA;
  const proof = processResult('/usr/bin/git', ['rev-parse', 'HEAD'], {
    cwd: dirname(fileURLToPath(import.meta.url)), childEnv: { PATH: '/usr/bin:/bin' }, timeout: 15_000,
  });
  expect(proof.status === 0 && proof.stdout.toString().trim() === sha
    && /^[a-f0-9]{40}$/.test(sha) && sha === runner.GITHUB_WORKFLOW_SHA
    && runner.GITHUB_REPOSITORY === proofRepo && runner.GITHUB_REPOSITORY_ID === '1493979590'
    && runner.GITHUB_REPOSITORY_OWNER_ID === '156494218'
    && runner.GITHUB_EVENT_NAME === 'push' && runner.GITHUB_REF === proofRef && runner.GITHUB_RUN_ATTEMPT === '1'
    && event.repository?.id === 1493979590 && event.repository.full_name === proofRepo
    && event.repository.private === false && event.repository.owner?.id === 156494218
    && event.ref === proofRef && event.after === sha
    && event.created === true && event.deleted === false && event.forced === false, 'proof_revision');
  receipt.proofRevision = sha;
  receipt.hostedRun = { id: runner.GITHUB_RUN_ID, attempt: 1 };
}

async function prepareFixture() {
  expect(fixture.name === 'invoice-service' && fixture.historyCommits === 12
    && fixture.author?.name === 'Ledgerful Demo' && fixture.author?.email === 'demo@ledgerful.example'
    && /^[a-f0-9]{40}$/.test(fixture.parent?.oid ?? '')
    && /^[a-f0-9]{40}$/.test(fixture.child?.oid ?? ''), 'fixture_pins_shape');
  const sources = new Map();
  for (const [record, digest] of Object.entries(fixture.files)) {
    expect(/^(base|child)\/[A-Za-z0-9._/-]+$/.test(record), 'fixture_file_name');
    const bytes = await readFile(new URL(record, fixtureDir));
    expect(sha256(bytes) === digest, `fixture_file_digest:${record}`);
    sources.set(record, bytes);
  }
  for (const fixed of [workRoot, homeRoot, tmpRoot, binRoot, evidenceZip]) {
    await rm(fixed, { recursive: true, force: true });
  }
  await mkdir(workRoot);
  await mkdir(homeRoot);
  await mkdir(tmpRoot);
  const copy = async (record, target = record.replace(/^(base|child)\//, '')) => {
    const targetPath = join(workRoot, target);
    await mkdir(dirname(targetPath), { recursive: true });
    await writeFile(targetPath, sources.get(record));
    // capture.sh copied the fixture from an NTFS mount where every file was
    // 0755, so the recorded WSL Git trees carry mode 100755. Preserve it.
    await chmod(targetPath, 0o755);
  };
  for (const record of Object.keys(fixture.files)) {
    if (record.startsWith('base/')) await copy(record);
  }
  const commitNoHooks = (message, date) => {
    git(['add', '-A']);
    git(['commit', '-q', '-m', message], {
      GIT_AUTHOR_DATE: date, GIT_COMMITTER_DATE: date,
    });
  };
  git(['init', '-q', '--object-format=sha1', '-b', 'main', '--template=', '.']);
  commitNoHooks('Initial invoice service', '2026-11-01T10:00:00Z');
  for (let index = 1; index <= 12; index += 1) {
    const date = `2026-11-${String(index + 1).padStart(2, '0')}T10:00:00Z`;
    let message;
    if ([2, 4, 6, 8, 10, 12].includes(index)) {
      await appendFile(join(workRoot, 'src/tax.ts'), `// rev ${index}: band table reviewed\n`);
      await appendFile(join(workRoot, 'src/invoice.ts'), `// rev ${index}: totals follow tax table\n`);
      message = `Adjust tax bands and invoice totals (${index})`;
    } else if ([3, 7, 11].includes(index)) {
      await appendFile(join(workRoot, 'src/tax.ts'), `// rev ${index}: rounding note\n`);
      await appendFile(join(workRoot, 'tests/invoice.test.ts'), `// rev ${index}: extra rounding case documented\n`);
      message = `Document tax rounding with a test (${index})`;
    } else {
      await appendFile(join(workRoot, 'src/report.ts'), `// rev ${index}: report layout\n`);
      message = `Tidy monthly report (${index})`;
    }
    commitNoHooks(message, date);
  }
  await appendFile(join(workRoot, 'README.md'), '\nRelease 1.4.0: discount rules prepared for the next change.\n');
  commitNoHooks('Release invoice-service 1.4.0', '2026-11-16T10:00:00Z');
  actualParentOid = git(['rev-parse', 'HEAD']);
  const parentTree = git(['rev-parse', 'HEAD^{tree}']);
  // File digests are the hard pin; commit ids can legitimately differ with Git
  // version or file modes, so record actual ids and whether they match the pins.
  expect(Number(git(['rev-list', '--count', 'HEAD'])) === 14, 'fixture_history_commits');
  expect(git(['status', '--porcelain']) === '', 'fixture_parent_clean');
  receipt.fixture.parent = {
    ...receipt.fixture.parent,
    oid: actualParentOid,
    tree: parentTree,
    oidMatches: actualParentOid === fixture.parent.oid,
    treeMatches: parentTree === fixture.parent.tree,
  };
  receipt.fixture.parentCommit = actualParentOid;
  return { copy };
}

async function installRelease() {
  const archive = join(scratch, release.archive);
  const download = 'https://github.com/Ryan-AI-Studios/Ledgerful/releases/download/' + release.tag + '/' + release.archive;
  if (rehearsalOnlyArchivePath) {
    expect(rehearsalOnlyArchivePath.startsWith('/'), 'rehearsal_archive_path');
    try {
      await copyFile(rehearsalOnlyArchivePath, archive);
      await copyFile(rehearsalOnlyArchivePath + '.sha256', archive + '.sha256');
    } catch {
      throw new Error('rehearsal_archive_read');
    }
    receipt.releaseSource = { kind: 'rehearsal_only_local_archive', pinnedSha256Enforced: true };
  } else {
    for (const suffix of ['', '.sha256']) {
      const result = processResult('/usr/bin/curl', [
        '--fail', '--silent', '--location', '--proto', '=https', '--proto-redir', '=https',
        '--output', archive + suffix, download + suffix,
      ], { cwd: scratch, timeout: 120_000 });
      expect(result.status === 0, 'release_asset_download');
    }
    receipt.releaseSource = { kind: 'github_release_https_download', pinnedSha256Enforced: true };
  }
  const sidecar = await readFile(archive + '.sha256');
  expect(sidecar.toString().trim() === release.archiveSha256 + '  dist/' + release.archive
    && sha256(sidecar) === release.sidecarSha256
    && sha256(await readFile(archive)) === release.archiveSha256, 'official_archive_and_sidecar');
  const member = 'ledgerful-x86_64-unknown-linux-gnu/ledgerful';
  await mkdir(binRoot);
  const extract = processResult('/usr/bin/tar', ['-xzf', archive, '-C', binRoot, '--', member], {
    cwd: scratch, timeout: 90_000,
  });
  expect(extract.status === 0, 'release_asset_extract');
  bin = join(binRoot, member);
  const binary = await readFile(bin);
  expect(await realpath(bin) === bin && (await lstat(bin)).isFile()
    && binary.subarray(0, 6).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1]))
    && binary.readUInt16LE(18) === 62 && sha256(binary) === release.executableSha256, 'official_executable');
  await chmod(bin, 0o755);
  env.PATH = dirname(bin) + ':' + env.PATH;
}

async function collectTerminal() {
  const copy = async (record) => {
    const bytes = await readFile(new URL(record, fixtureDir));
    expect(sha256(bytes) === fixture.files[record], `fixture_file_digest:${record}`);
    const target = join(workRoot, record.replace(/^child\//, ''));
    await mkdir(dirname(target), { recursive: true });
    await writeFile(target, bytes);
    await chmod(target, 0o755);
  };

  await capture('version', 'ledgerful', ['--version'], { stdoutName: 'version.txt' });
  await capture('init', 'ledgerful', ['init'], { stdoutName: 'init.txt', timeout: 120_000 });

  const identityText = await capture('identity', 'ledgerful', ['ledger', 'export-provenance'], {
    stdoutName: 'identity.json', timeout: 120_000,
  });
  const identity = parseJson(identityText, 'identity.json');
  publicKey = Array.isArray(identity) ? identity.find((entry) => /^[0-9a-f]+$/.test(entry?.public_key ?? ''))?.public_key : null;
  expect(publicKey, 'signing_public_key');

  await capture('config-pin', 'ledgerful', [
    'config', 'set', `intent.trusted_public_keys=["${publicKey}"]`,
  ], { stdoutName: 'config-pin.txt' });
  await capture('config-minsig', 'ledgerful', [
    'config', 'set', 'intent.min_sig_version=2',
  ], { stdoutName: 'config-minsig.txt' });

  await capture('parent-index', 'ledgerful', ['index', '--full', '--analyze-graph', '--json'], {
    stdoutName: 'parent-index.json', timeout: 180_000,
  });
  await capture('baseline-create', 'ledgerful', ['baseline', 'create', baselineName, '--json'], {
    stdoutName: 'baseline-create.json',
  });
  const attestText = await capture('attest-baseline', 'ledgerful', [
    'change-evidence', 'attest-baseline', baselineName, '--json',
  ], { stdoutName: 'attest-baseline.json' });
  const attestation = parseJson(attestText, 'attest-baseline.json');
  expect(attestation.schemaVersion === 1 && attestation.status === 'attested'
    && attestation.baselineName === baselineName && attestation.base === actualParentOid
    && /^blake3:[0-9a-f]{64}$/.test(attestation.baselineDigest ?? ''), 'parent_attestation');

  await copy('child/src/invoice.ts');
  await copy('child/tests/invoice.test.ts');
  git(['add', '-A']);
  await capture('child-commit', 'git', [
    ...gitConfig, 'commit', '-q', '-m', 'Apply invoice discount in total',
  ], {
    executable: '/usr/bin/git', stdoutName: 'child-commit.txt', timeout: 240_000,
    childEnv: {
      ...env, GIT_AUTHOR_DATE: '2026-11-20T10:00:00Z', GIT_COMMITTER_DATE: '2026-11-20T10:00:00Z',
    },
  });
  actualChildOid = git(['rev-parse', 'HEAD']);
  const childTree = git(['rev-parse', 'HEAD^{tree}']);
  expect(git(['rev-parse', 'HEAD^']) === actualParentOid, 'fixture_child_parent');
  expect(git(['status', '--porcelain']) === '', 'fixture_child_clean');
  receipt.fixture.child = {
    ...receipt.fixture.child,
    oid: actualChildOid,
    tree: childTree,
    oidMatches: actualChildOid === fixture.child.oid,
    treeMatches: childTree === fixture.child.tree,
  };
  receipt.fixture.childCommit = actualChildOid;

  await capture('child-index', 'ledgerful', ['index', '--full', '--analyze-graph', '--json'], {
    stdoutName: 'child-index.json', timeout: 180_000,
  });
  await capture('scan-impact', 'ledgerful', ['scan', '--impact', '--base-ref', 'HEAD^'], {
    stdoutName: 'scan-impact.txt',
  });
  await capture('doctor', 'ledgerful', ['doctor'], { stdoutName: 'doctor.txt' });
  await capture('doctor-json', 'ledgerful', ['doctor', '--json'], { stdoutName: 'doctor-json.json' });
  await capture('verify-health', 'ledgerful', ['verify', '--health', '--json'], {
    stdoutName: 'verify-health.json',
  });
  const dryRunText = await capture('verify-dry-run', 'ledgerful', [
    'verify', '--scope', 'full', '--capture-change-evidence', '--json', '--dry-run',
  ], { stdoutName: 'verify-dry-run.json' });
  const dryRunJson = parseJson(dryRunText, 'verify-dry-run.json');
  expect(dryRunJson.kind === 'verifyDryRun' && dryRunJson.changeEvidenceCapture?.attemptKind === 'dry-run',
    'verify_dry_run_shape');
  dryRunCapture = dryRunJson.changeEvidenceCapture;
  await capture('verify-dry', 'ledgerful', ['verify', '--scope', 'full', '--dry-run'], {
    stdoutName: 'verify-dry.txt',
  });
  const executedText = await capture('verify-executed', 'ledgerful', [
    'verify', '--scope', 'full', '--capture-change-evidence', '--json',
  ], { stdoutName: 'verify-executed.json', timeout: 420_000 });
  const executedJson = parseJson(executedText, 'verify-executed.json');
  expect(executedJson.ok === true && executedJson.changeEvidenceCapture?.attemptKind === 'executed',
    'verify_executed_shape');
  executedCapture = executedJson.changeEvidenceCapture;

  await capture('tests', 'ledgerful', ['tests', 'src/invoice.ts'], { stdoutName: 'tests.txt' });
  await capture('endpoints', 'ledgerful', ['endpoints'], { stdoutName: 'endpoints.txt' });
  await capture('search', 'ledgerful', ['search', 'discountFor'], { stdoutName: 'search.txt' });
  const prepareText = await capture('prepare', 'ledgerful', [
    'change-evidence', 'prepare', baselineName, '--json',
  ], { stdoutName: 'prepare.json' });
  prepared = parseJson(prepareText, 'prepare.json');
  expect(prepared.schemaVersion === 1 && prepared.status === 'prepared'
    && prepared.baselineName === baselineName && prepared.base === actualParentOid
    && prepared.head === actualChildOid && /^[0-9a-f-]{36}$/.test(prepared.repoScope ?? '')
    && prepared.repoScope === attestation.repoScope
    && prepared.baselineDigest === attestation.baselineDigest
    && /^blake3:[0-9a-f]{64}$/.test(prepared.baselineDigest ?? ''), 'prepared_exact_pair');
  await capture('baseline-compare', 'ledgerful', [
    'baseline', 'compare', baselineName, '--json',
  ], { stdoutName: 'baseline-compare.json' });
  await capture('verify-signatures', 'ledgerful', ['verify', '--signatures'], {
    stdoutName: 'verify-signatures.txt',
  });
  await capture('export-provenance', 'ledgerful', ['ledger', 'export-provenance'], {
    stdoutName: 'export-provenance.json',
  });
  await capture('export-evidence', 'ledgerful', [
    'export', 'evidence', '-o', evidenceZip, '--force',
  ], { stdoutName: 'export-evidence.txt', timeout: 120_000 });
  const zipBytes = await readFile(evidenceZip);
  await retainArtifact('export-manifest.json', extractZipEntry(zipBytes, 'manifest.json'));
  await retainArtifact('ledger.csv', extractZipEntry(zipBytes, 'ledger.csv'));
  receipt.evidenceZip = { path: evidenceZip, size: zipBytes.length, sha256: sha256(zipBytes) };
  await capture('verify-against-export', 'ledgerful', [
    'verify', '--signatures', '--against-export', evidenceZip,
  ], { stdoutName: 'verify-against-export.txt' });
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
  }, (error) => error?.cause?.code === 'ECONNREFUSED'
    || error?.cause?.code === 'UND_ERR_CONNECT_TIMEOUT'
    || error?.name === 'TimeoutError');
  expect(unused, 'unused_loopback_port');
  daemon = spawn(bin, ['web', 'start', '--bind', '127.0.0.1', '--port', '52001'], {
    cwd: workRoot, env, stdio: 'ignore',
  });
  daemonExit = once(daemon, 'exit').catch(() => null);
  for (let attempt = 0; attempt < 150; attempt += 1) {
    expect(daemon.exitCode === null && daemon.signalCode === null, 'daemon_running');
    const reply = await get('/health', null, 900).catch(() => null);
    if (reply) {
      await reply.body?.cancel();
      if (reply.status === 200) {
        expect(await readlink('/proc/' + daemon.pid + '/exe') === bin
          && await readlink('/proc/' + daemon.pid + '/cwd') === workRoot, 'daemon_scope');
        const file = join(workRoot, '.ledgerful', 'web-session-token');
        for (let attemptToken = 0; attemptToken < 50; attemptToken += 1) {
          try {
            const info = await lstat(file);
            const value = (await readFile(file, 'utf8')).trim();
            if (info.isFile() && info.uid === process.getuid() && (info.mode & 0o777) === 0o600
              && /^[0-9a-f]{64}$/.test(value)) return value;
          } catch {
            // The daemon may create the token just after /health succeeds.
          }
          await delay(100);
        }
        throw new Error('token_file');
      }
    }
    await delay(200);
  }
  throw new Error('daemon_timeout');
}

async function api(rawName, path) {
  const reply = await get(path, token);
  expect(reply.status === 200, `api_status:${path}:${reply.status}`);
  const bytes = Buffer.from(await reply.arrayBuffer());
  expect(bytes.length <= 256 * 1024, 'api_body_limit');
  await retainArtifact(rawName, bytes);
  return parseJson(bytes.toString('utf8'), rawName);
}

async function captureApi(preparedPair) {
  const key = {
    repoScope: preparedPair.repoScope, head: preparedPair.head, base: preparedPair.base,
    baselineName, baselineDigest: preparedPair.baselineDigest,
  };
  const exactPath = '/api/change-evidence?' + new URLSearchParams(key);
  const publicReply = await get(exactPath, null);
  expect(publicReply.status === 403, 'anonymous_evidence_denied');
  await publicReply.body?.cancel();

  const packet = await api('change-evidence-api.json', exactPath);
  expect(packet.schemaVersion === 1 && Object.entries(key).every(([name, value]) => packet[name] === value),
    'change_evidence_identity');
  const filePaths = packet.git?.files?.map((file) => file.path) ?? [];
  expect(packet.git?.status === 'ready' && packet.git.total === 2 && packet.git.omitted === 0
    && filePaths.includes('src/invoice.ts') && filePaths.includes('tests/invoice.test.ts')
    && packet.verification?.status === 'recorded', 'change_evidence_packet');
  expect(packet.comparison?.status === 'comparable', 'change_evidence_comparable');
  const plan = packet.verification.attempts.find(({ attemptId }) => attemptId === dryRunCapture.attemptId);
  const run = packet.verification.attempts.find(({ attemptId }) => attemptId === executedCapture.attemptId);
  expect(plan?.attemptKind === 'dry-run' && plan.state === 'planned' && plan.runId === undefined
    && !plan.outcomes?.length, 'attempt_plan_readback');
  expect(run?.attemptKind === 'executed' && run.state === 'recorded'
    && run.runId === executedCapture.runId && run.outcomes?.length === 4
    && run.outcomes.every((outcome) => outcome.exitCode === 0 && outcome.timedOut === false),
  'attempt_run_readback');
  receipt.dashboardApi.changeEvidence = {
    file: 'change-evidence-api.json',
    repoScope: packet.repoScope,
    head: packet.head,
    base: packet.base,
    baselineName: packet.baselineName,
    baselineDigest: packet.baselineDigest,
  };

  await api('knowledge-graph.json', '/api/knowledge-graph?limit=200');
  await api('api-status.json', '/api/status');
  await api('api-projects.json', '/api/projects');
  await api('api-compliance-summary.json', '/api/compliance/summary');
  return key;
}

async function artifactText(name) {
  const bytes = await readFile(join(output, name));
  const ref = receipt.rawFiles[name];
  if (!ref) throw new Error(`raw file is not referenced in receipt: ${name}`);
  if (ref.sha256 !== sha256(bytes) || ref.size !== bytes.length) {
    throw new Error(`raw file digest mismatch: ${name}`);
  }
  return bytes.toString('utf8');
}

async function runAssertions() {
  const assertions = [
    ['required_raw_files', async () => {
      for (const name of requiredRawFiles) {
        if (!receipt.rawFiles[name]) throw new Error(`missing required raw file reference: ${name}`);
        const bytes = await readFile(join(output, name));
        const ref = receipt.rawFiles[name];
        if (ref.sha256 !== sha256(bytes) || ref.size !== bytes.length) {
          throw new Error(`required raw file does not match receipt: ${name}`);
        }
      }
    }],
    ['fixture_file_digests', async () => {
      for (const [record, digest] of Object.entries(fixture.files)) {
        expect(/^(base|child)\/[A-Za-z0-9._/-]+$/.test(record), 'fixture_file_name');
        const bytes = await readFile(new URL(record, fixtureDir));
        if (sha256(bytes) !== digest) throw new Error(`fixture_file_digest:${record}`);
      }
    }],
    ['fixture_commit_ids', async () => {
      const parentMatches = actualParentOid === fixture.parent.oid;
      const childMatches = actualChildOid === fixture.child.oid;
      receipt.fixture.parent.oid = actualParentOid;
      receipt.fixture.parent.tree = git(['rev-parse', 'HEAD~1^{tree}']);
      receipt.fixture.parent.oidMatches = parentMatches;
      receipt.fixture.parent.treeMatches = receipt.fixture.parent.tree === fixture.parent.tree;
      receipt.fixture.child.oid = actualChildOid;
      receipt.fixture.child.tree = git(['rev-parse', 'HEAD^{tree}']);
      receipt.fixture.child.oidMatches = childMatches;
      receipt.fixture.child.treeMatches = receipt.fixture.child.tree === fixture.child.tree;
      receipt.fixture.parentCommit = actualParentOid;
      receipt.fixture.childCommit = actualChildOid;
      receipt.fixture.commitIdMatches = { parent: parentMatches, child: childMatches };
      if (!parentMatches || !childMatches) {
        receipt.warnings.push('fixture_commit_ids_differ_from_pins');
      }
      return {
        matchesPins: parentMatches && childMatches,
        parent: { actual: actualParentOid, pinned: fixture.parent.oid, matches: parentMatches },
        child: { actual: actualChildOid, pinned: fixture.child.oid, matches: childMatches },
      };
    }],
    ['version_line', async () => {
      const version = validateVersion(await artifactText('version.txt'));
      receipt.version = version;
      receipt.terminal = { ...(receipt.terminal ?? {}), version };
    }],
    ['verify_health_clean', async () => {
      const verifyHealth = validateVerifyHealth(await artifactText('verify-health.json'));
      receipt.verifyHealth = verifyHealth;
      receipt.terminal = { ...(receipt.terminal ?? {}), verifyHealth };
    }],
    ['doctor_clean', async () => {
      const doctor = validateDoctor(
        await artifactText('doctor.txt'),
        await artifactText('doctor-json.json'),
      );
      receipt.doctor = doctor;
      receipt.terminal = { ...(receipt.terminal ?? {}), doctor: receipt.doctor };
    }],
    ['comparison_added_relationship', async () => {
      const cli = parseJson(await artifactText('baseline-compare.json'), 'baseline-compare.json');
      const cliSummary = validateComparison(cli, 'baseline-compare.json');
      const packet = parseJson(await artifactText('change-evidence-api.json'), 'change-evidence-api.json');
      const apiSummary = validateComparison(packet.comparison, 'change-evidence-api.json comparison');
      const gitFiles = (packet.git?.files ?? []).map(({ kind, path, additions, deletions, isBinary }) => ({
        kind, path, additions, deletions, isBinary,
      }));
      receipt.comparison = {
        baselineName,
        status: cliSummary.status,
        regression: cliSummary.regression,
        counts: cliSummary.counts,
        items: cliSummary.items.map((item) => ({
          srcPath: item.srcPath,
          dstPath: item.dstPath,
          source: item.srcPath,
          target: item.dstPath,
          class: item.class,
          baselineWeight: item.baselineWeight,
          currentWeight: item.currentWeight,
        })),
        changedFiles: gitFiles.map((file) => file.path),
        gitFiles,
        unchangedResolvedRelationships: cliSummary.counts.unchanged,
        baselineDigest: cli.baseline?.payloadDigest ?? prepared?.baselineDigest ?? null,
        api: {
          status: apiSummary.status,
          regression: apiSummary.regression,
          counts: apiSummary.counts,
          items: apiSummary.items,
        },
      };
    }],
    ['edge_cross_file_calls', async () => {
      const edge = validateKnowledgeGraphEdge(
        await artifactText('knowledge-graph.json'),
        { caller: 'invoiceTotal', callerPath: 'src/invoice.ts', callee: 'discountFor', calleePath: 'src/discount.ts' },
      );
      receipt.edge = edge;
    }],
    ['verify_dry_run_planned', async () => {
      const dryRun = summarizeDryRun(await artifactText('verify-dry-run.json'));
      if (dryRun.steps.length !== 4) {
        throw new Error(`verify-dry-run: expected 4 planned steps, got ${dryRun.steps.length}`);
      }
      receipt.verification = { ...receipt.verification, dryRun };
    }],
    ['verify_executed_four_exit_zero', async () => {
      const executed = validateExecuted(await artifactText('verify-executed.json'));
      receipt.verification = { ...receipt.verification, executed };
      const captureInfo = executed.changeEvidenceCapture;
      receipt.attempts = {
        ...(receipt.attempts ?? {}),
        executed: {
          attemptId: captureInfo.attemptId,
          attemptKind: captureInfo.attemptKind,
          runId: captureInfo.runId,
          status: captureInfo.status,
        },
      };
    }],
    ['verify_signatures_all_valid', async () => {
      const signatures = validateSignatures(await artifactText('verify-signatures.txt'));
      receipt.signatures = signatures;
    }],
    ['export_verifies', async () => {
      const exported = validateExport({
        manifestText: await artifactText('export-manifest.json'),
        ledgerCsv: await artifactText('ledger.csv'),
        verifyAgainstText: await artifactText('verify-against-export.txt'),
        exportCommandExit: receipt.commands['export-evidence']?.exitCode ?? 1,
      });
      const verifyCommandExit = receipt.commands['verify-against-export']?.exitCode ?? 1;
      if (verifyCommandExit !== 0) {
        throw new Error(`verify-against-export exited ${verifyCommandExit}`);
      }
      receipt.export = { ...exported, zip: receipt.evidenceZip };
    }],
    ['api_projects_healthy', async () => {
      const projects = validateProjects(await artifactText('api-projects.json'));
      const status = parseJson(await artifactText('api-status.json'), 'api-status.json');
      const compliance = parseJson(await artifactText('api-compliance-summary.json'), 'api-compliance-summary.json');
      receipt.dashboardApi = {
        ...receipt.dashboardApi,
        projectStatus: projects.status,
        projectStatusHealthy: projects.healthy,
        healthScore: projects.healthScore,
        projects: projects.projects,
        status,
        compliance: {
          totalSigned: compliance.totalSigned ?? null,
          validityPercent: compliance.validityPercent ?? null,
        },
      };
      if (!projects.healthy) {
        const warning = `api_projects_status:${projects.status}`;
        receipt.warnings.push(warning);
        receipt.dashboard.warnings.push(warning);
      }
    }],
    ['sidebar_not_critical', async () => {
      const text = validateSidebarStatus(receipt.dashboard.sidebarStatusText ?? '');
      receipt.dashboard.sidebarStatusText = text;
      receipt.dashboard.sidebarStatus = text.replace(/^Status\s*/i, '').trim();
    }],
  ];
  const failures = [];
  for (const [name, fn] of assertions) {
    receipt.assertions[name] = { status: 'fail' };
    try {
      const result = await fn();
      receipt.assertions[name] = { status: 'pass', ...(result ?? {}) };
    } catch (error) {
      const message = scrubHygiene(error?.message ?? String(error), privateRules);
      receipt.assertions[name] = { status: 'fail', message };
      failures.push(`${name}: ${message}`);
    }
  }
  // Supporting structured fields parsed from raw files for the website.
  try {
    receipt.scanImpact = summarizeScanImpact(await artifactText('scan-impact.txt'));
  } catch (error) {
    receipt.scanImpact = { parseError: scrubHygiene(error.message, privateRules) };
  }
  try {
    receipt.search = summarizeSearch(await artifactText('search.txt'), 'discountFor');
  } catch (error) {
    receipt.search = { parseError: scrubHygiene(error.message, privateRules) };
  }
  try {
    receipt.verification.dryRun = summarizeDryRun(await artifactText('verify-dry-run.json'));
  } catch {
    // The verify_dry_run_planned assertion records any parse failure.
  }
  if (!receipt.attempts?.dryRun && dryRunCapture) {
    receipt.attempts = {
      ...(receipt.attempts ?? {}),
      dryRun: {
        attemptId: dryRunCapture.attemptId,
        attemptKind: dryRunCapture.attemptKind,
        status: dryRunCapture.status,
      },
    };
  }
  if (failures.length > 0) {
    throw new Error('assertion_failed: ' + failures.join('; '));
  }
}

async function runProjectionHygiene() {
  const needles = [...new Set([
    ...privateRules.map(([needle]) => needle),
    token,
    scratch,
  ].filter((value) => typeof value === 'string' && value.length >= 8))];
  const deletedFiles = [];
  const files = (await readdir(output).catch(() => [])).filter((file) => file !== 'receipt.json');
  for (const file of files) {
    let bytes;
    try {
      bytes = await readFile(join(output, file));
    } catch {
      continue;
    }
    if (findHygieneLeaks(bytes.toString('utf8'), needles).length > 0) {
      await rm(join(output, file), { force: true });
      deletedFiles.push(file);
    }
  }
  const serialized = JSON.stringify(receipt);
  const receiptLeaks = findHygieneLeaks(serialized, needles).length > 0;
  return {
    status: deletedFiles.length > 0 || receiptLeaks ? 'fail' : 'pass',
    scannedFiles: files.length,
    deletedFiles,
    receiptLeaks,
    forbiddenNeedleCount: needles.length,
  };
}

function addDashboardWarning(message) {
  receipt.warnings.push(message);
  receipt.dashboard.warnings.push(message);
}

async function runCapture() {
  await proofGuard();
  process.umask(0o077);
  scratch = await mkdtemp('/tmp/ledgerful-0664-');
  raw = join(scratch, 'raw');
  await mkdir(raw);
  const nodeBinDir = dirname(process.execPath);
  env = {
    PATH: `${nodeBinDir}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`,
    HOME: homeRoot, USERPROFILE: homeRoot, TMPDIR: tmpRoot, TMP: tmpRoot, TEMP: tmpRoot,
    NO_COLOR: '1', TERM: 'dumb', LANG: 'C.UTF-8', TZ: 'UTC',
    GIT_TERMINAL_PROMPT: '0', GIT_CONFIG_NOSYSTEM: '1',
    LEDGERFUL_NO_NETWORK: '1', LEDGERFUL_NON_INTERACTIVE: '1',
    NPM_CONFIG_UPDATE_NOTIFIER: 'false', NPM_CONFIG_FUND: 'false', NPM_CONFIG_AUDIT: 'false',
    NO_UPDATE_NOTIFIER: '1',
    GIT_AUTHOR_NAME: 'Ledgerful Demo', GIT_AUTHOR_EMAIL: 'demo@ledgerful.example',
    GIT_COMMITTER_NAME: 'Ledgerful Demo', GIT_COMMITTER_EMAIL: 'demo@ledgerful.example',
  };
  privateRules = [
    [scratch, '<SCRATCH>'],
    [runner.RUNNER_TEMP, '<RUNNER_TEMP>'],
    [runner.GITHUB_WORKSPACE ?? '', '<WORKSPACE>'],
    [homedir(), '<RUNNER_HOME>'],
  ].filter(([needle]) => typeof needle === 'string' && needle.length >= 8);
  await check('published_source_fixture', prepareFixture);
  await check('official_release_executable', installRelease);
  await check('terminal_package_and_revision_capture', collectTerminal);
  token = await check('local_daemon_readiness', startDaemon);
  privateRules.push([token, '<TOKEN>']);
  const key = await check('authenticated_exact_edge_and_evidence', () => captureApi(prepared));
  await check('authenticated_dashboard_capture', async () => {
    const forbiddenText = [
      token, scratch, runner.RUNNER_TEMP, runner.GITHUB_WORKSPACE, homedir(),
    ].filter((value) => typeof value === 'string' && value.length >= 8);
    await captureDashboard({
      origin, token, env, key, fixture,
      forbiddenText,
      onSidebarStatus(text) {
        receipt.dashboard.sidebarStatusText = text;
        receipt.dashboard.sidebarStatus = text.replace(/^Status\s*/i, '').trim();
      },
      async onScreenshot(keyName, name, bytes, meta) {
        await retainScreenshot(keyName, name, bytes, meta);
      },
      onWarning(message) {
        addDashboardWarning(message);
      },
      onDiagnostic(keyName, value) {
        receipt.dashboard[keyName] = value;
      },
    });
  });
  await check('publishable_generated_projection', async () => {
    const expected = {
      changes: 'dashboard-changes.png',
      dependency: 'dashboard-dependency.png',
      full: 'dashboard-full.png',
      hotspots: 'dashboard-hotspots.png',
      verify: 'dashboard-verify.png',
    };
    for (const [keyName, name] of Object.entries(expected)) {
      const meta = receipt.dashboard.screenshots[keyName];
      expect(meta && meta.file === name && meta.size > 0, `dashboard_screenshot:${keyName}`);
      expect(typeof meta.emptyState === 'boolean', `dashboard_screenshot_empty_state:${keyName}`);
      expect(meta.size <= 8 * 1024 * 1024, `screenshot_byte_limit:${keyName}`);
      const bytes = await readFile(join(output, name));
      expect(bytes.length === meta.size && sha256(bytes) === meta.sha256, `dashboard_screenshot_digest:${keyName}`);
    }
  });
  receipt.checks.content_assertions = 'fail';
  await runAssertions();
  receipt.checks.content_assertions = 'pass';
}

privateRules = [
  [runner.RUNNER_TEMP, '<RUNNER_TEMP>'],
  [runner.GITHUB_WORKSPACE ?? '', '<WORKSPACE>'],
  [homedir(), '<RUNNER_HOME>'],
].filter(([needle]) => typeof needle === 'string' && needle.length >= 8);

await mkdir(output);
try {
  await runCapture();
  receipt.verdict = 'pass';
} catch (error) {
  const message = scrubHygiene(error?.message ?? String(error), privateRules);
  receipt.error = message;
  process.exitCode = 1;
  console.error('Invoice capture v2 failed: ' + message);
} finally {
  try {
    if (daemon?.pid && daemon.exitCode === null && daemon.signalCode === null) {
      daemon.kill('SIGKILL');
      await daemonExit;
    }
  } catch {
    // The daemon may already have exited.
  }
  if (process.exitCode) receipt.verdict = 'fail';
  let hygiene;
  try {
    hygiene = await runProjectionHygiene();
  } catch (error) {
    hygiene = {
      status: 'fail',
      scannedFiles: 0,
      deletedFiles: [],
      receiptLeaks: false,
      error: scrubHygiene(error?.message ?? String(error), privateRules),
    };
  }
  receipt.hygiene = hygiene;
  receipt.checks.publishable_projection_hygiene = hygiene.status;
  if (hygiene.status === 'fail') {
    receipt.verdict = 'fail';
    process.exitCode = 1;
    const named = [...(hygiene.deletedFiles ?? []), ...(hygiene.receiptLeaks ? ['receipt.json'] : [])];
    const message = 'hygiene_leak: ' + (named.join(', ') || hygiene.error || 'scan_failed');
    if (!receipt.error) receipt.error = message;
    console.error('Invoice capture v2 failed: ' + message);
  }
  if (hygiene.receiptLeaks) {
    receipt.hygiene = { ...hygiene, receiptFieldsScrubbed: true };
  }
  let serialized = JSON.stringify(receipt, null, 2) + '\n';
  if (hygiene.receiptLeaks) serialized = scrubHygiene(serialized, privateRules);
  await writeFile(join(output, 'receipt.json'), serialized, { mode: 0o600 });
  if (scratch) {
    await rm(scratch, { recursive: true, force: true }).catch(() => { process.exitCode = 1; });
  }
  for (const fixed of [workRoot, homeRoot, tmpRoot, binRoot, evidenceZip]) {
    await rm(fixed, { recursive: true, force: true }).catch(() => {});
  }
}
