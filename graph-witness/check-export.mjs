import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { lstat, readFile, readdir } from 'node:fs/promises';
import { join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

export const workspace = fileURLToPath(new URL('../', import.meta.url));
export const pinned = Object.freeze({
  engine: 'd66d2288d2a68566c384c59ed29f460d479ec517',
  engineBase: '6a331ec53b412f102656d086c82f448812e942af',
  engineTree: 'bc7f42de87c3ff54d6f12a6ed70bf0a8e1851f9d',
  testedMerge: '347b97622dbfca4d062c619be2d187027a81b728',
  frontend: '816342814233fae118042f3bbe51e7b9414d5bfa',
  frontendTree: 'b8ccc6a00684d185587cae8d2e01fb427e425ab0',
  ciRun: 49191273237,
  exportJob: 151326913621,
  pairTestJob: 151327427982,
  artifactId: 16708303680,
  artifactSize: 1038350,
  artifactSha256: 'e28037dcb451c3b58aae24a6cf35bd17636d3a7b992737e6afc8e57d8f126aa9',
  fileManifestSha256: 'c58f924dcb410cc2637fbff5caf98ede0aec7521ea8faae60f6342abcb891346',
});
const engineRepo = 'Ryan-AI-Studios/Ledgerful';
const engineRepoId = 1283227332;

export function expect(condition, check) {
  if (!condition) throw new Error(check ?? 'assertion_failed');
}

export function digest(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export async function fileManifest() {
  const bytes = await readFile(new URL('frontend-export-manifest.json', import.meta.url));
  expect(digest(bytes) === pinned.fileManifestSha256, 'manifest_hash');
  const { files } = JSON.parse(bytes);
  const byPath = new Map(files.map((file) => [file.path, file]));
  expect(files.length === 119 && byPath.size === files.length && byPath.has('graph.html'), 'manifest_roster');
  return byPath;
}

function git(directory, ...args) {
  return execFileSync('git', args, {
    cwd: join(workspace, directory),
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
    timeout: 8_000,
  }).trim();
}

export async function proofRevision() {
  const repo = 'Ryan-AI-Studios/ledgerful-verification';
  const ref = 'refs/heads/proof/829-live-dashboard-graph-v2';
  const env = process.env;
  const sha = env.GITHUB_SHA;
  const event = JSON.parse(await readFile(env.GITHUB_EVENT_PATH, 'utf8'));
  expect(process.platform === 'linux' && process.arch === 'x64'
    && env.GITHUB_ACTIONS === 'true' && env.RUNNER_ENVIRONMENT === 'github-hosted'
    && env.GITHUB_REPOSITORY === repo && env.GITHUB_REPOSITORY_ID === '1493979590'
    && env.GITHUB_EVENT_NAME === 'push' && env.GITHUB_REF === ref && env.GITHUB_RUN_ATTEMPT === '1'
    && event.repository?.full_name === repo && event.repository.id === 1493979590
    && event.repository.private === false
    && event.ref === ref && event.created === true && event.deleted === false && event.forced === false
    && /^[a-f0-9]{40}$/.test(sha) && sha === event.after && sha === env.GITHUB_WORKFLOW_SHA
    && sha === git('.', 'rev-parse', 'HEAD'), 'public_proof_revision');
  return sha;
}

function verifyCheckout(directory, commit, tree) {
  expect(git(directory, 'rev-parse', 'HEAD') === commit
    && git(directory, 'rev-parse', 'HEAD^{tree}') === tree
    && git(directory, 'status', '--porcelain', '--untracked-files=no') === '', 'source_checkout');
}

async function publicMetadata(route) {
  const reply = await fetch('https://api.github.com/repos/' + engineRepo + '/' + route, {
    headers: { Accept: 'application/vnd.github+json' },
    redirect: 'error',
    signal: AbortSignal.timeout(12_000),
  });
  expect(reply.ok, 'public_provider_metadata');
  return reply.json();
}

async function custody() {
  const { ciRun, artifactId, testedMerge, engine, engineBase, engineTree } = pinned;
  const runPath = 'actions/runs/' + ciRun + '/attempts/1';
  const [run, jobs, artifact, merge] = await Promise.all([
    publicMetadata(runPath),
    publicMetadata(runPath + '/jobs?per_page=100'),
    publicMetadata('actions/artifacts/' + artifactId),
    publicMetadata('git/commits/' + testedMerge),
  ]);
  expect(run.id === ciRun && run.event === 'pull_request' && run.run_attempt === 1
    && run.path === '.github/workflows/ci.yml' && run.workflow_id === 303740755
    && run.head_sha === engine && run.status === 'completed' && run.conclusion === 'success'
    && run.repository?.id === engineRepoId && run.repository.private === false
    && run.head_repository?.id === engineRepoId, 'exact_green_engine_ci');
  const requiredJobs = [
    [pinned.exportJob, 'web-build / Windows frontend export'],
    [pinned.pairTestJob, 'web-build / Release-mode embedded dashboard tests'],
  ];
  for (const [id, name] of requiredJobs) {
    expect(jobs.jobs?.some((job) => job.id === id && job.name === name && job.run_id === ciRun
      && job.run_attempt === 1 && job.head_sha === engine && job.conclusion === 'success'), 'exact_embed_pair_job');
  }
  expect(merge.sha === testedMerge && merge.tree?.sha === engineTree
    && merge.parents?.length === 2 && merge.parents[0].sha === engineBase && merge.parents[1].sha === engine,
  'provider_merge_tree');
  expect(artifact.id === artifactId && artifact.name === 'ledgerful-web-spa' && artifact.expired === false
    && artifact.size_in_bytes === pinned.artifactSize && artifact.digest === 'sha256:' + pinned.artifactSha256
    && artifact.workflow_run?.id === ciRun && artifact.workflow_run?.head_sha === engine
    && artifact.workflow_run?.repository_id === engineRepoId
    && artifact.workflow_run?.head_repository_id === engineRepoId, 'windows_artifact_metadata');
}

async function matchExport() {
  const entries = await fileManifest();
  const out = join(workspace, 'ledgerful-frontend', 'out');
  expect((await lstat(out)).isDirectory(), 'export_root');
  const actual = await readdir(out, { recursive: true, withFileTypes: true });
  for (const entry of actual) {
    if (entry.isDirectory()) continue;
    expect(entry.isFile(), 'export_regular_files');
    const path = join(entry.parentPath, entry.name);
    const key = relative(out, path).split(sep).join('/');
    const expected = entries.get(key);
    expect(expected, 'Unexpected export path: ' + key);
    const bytes = await readFile(path);
    expect(bytes.length === expected.size && digest(bytes) === expected.sha256, 'Export bytes differ: ' + key);
    entries.delete(key);
  }
  expect(entries.size === 0, 'Missing export paths: ' + [...entries.keys()].slice(0, 5).join(', '));
}

async function main() {
  await proofRevision();
  verifyCheckout('ledgerful-engine', pinned.engine, pinned.engineTree);
  verifyCheckout('ledgerful-frontend', pinned.frontend, pinned.frontendTree);
  const pin = await readFile(join(workspace, 'ledgerful-engine', '.github', 'frontend-pin.sha'), 'utf8');
  expect(pin.trim() === pinned.frontend, 'engine_frontend_pin');
  const phase = process.argv[2];
  expect(phase === 'custody' || phase === 'match', 'verification_phase');
  if (phase === 'custody') {
    await fileManifest();
    await custody();
  } else {
    await matchExport();
  }
  console.log(phase + ' verification passed');
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main().catch((error) => {
    console.error('Graph proof input verification failed:', error.message);
    process.exitCode = 1;
  });
}
