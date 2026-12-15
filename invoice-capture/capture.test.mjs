import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { deflateRawSync } from 'node:zlib';
import {
  EXPECTED_VERSION, extractZipEntry, findHygieneLeaks, pageEmptyState, scrubHygiene, stripAnsi,
  summarizeDryRun, summarizeScanImpact, summarizeSearch, validateComparison, validateDoctor,
  validateExecuted, validateExport, validateKnowledgeGraphEdge, validateProjects,
  validateSidebarStatus, validateSignatures, validateVerifyHealth, validateVersion,
} from './lib.mjs';

const sample = (name) => readFileSync(new URL('./testdata/' + name, import.meta.url), 'utf8');

test('stripAnsi removes CSI and OSC escapes only', () => {
  assert.equal(stripAnsi('\u001b[31mred\u001b[0m plain'), 'red plain');
  assert.equal(stripAnsi('\u001b[2K\u001b[1Gok ✓ · 1 optional\n'), 'ok ✓ · 1 optional\n');
  assert.equal(stripAnsi('\u001b]8;;https://example.invalid\u0007link\u001b]8;;\u0007'), 'link');
});

test('scrubHygiene replaces longest runner paths and secrets', () => {
  const rules = [
    ['/tmp/scratch-123', '<SCRATCH>'],
    ['/tmp/scratch-123/sub', '<SUB>'],
    ['secret-token-abcdef', '<TOKEN>'],
  ];
  assert.equal(
    scrubHygiene('at /tmp/scratch-123/sub and /tmp/scratch-123 with secret-token-abcdef', rules),
    'at <SUB> and <SCRATCH> with <TOKEN>',
  );
  assert.equal(scrubHygiene('fixed /tmp/invoice-service', rules), 'fixed /tmp/invoice-service');
  assert.deepEqual(findHygieneLeaks('a secret-token-abcdef b', ['secret-token-abcdef', 'short', 'absent-12345']),
    ['secret-token-abcdef']);
});

test('extractZipEntry reads stored and deflated entries', () => {
  function buildZip(name, data, method) {
    const nameBytes = Buffer.from(name, 'utf8');
    const compressed = method === 8 ? deflateRawSync(data) : data;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(compressed.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBytes.length, 26);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(nameBytes.length, 28);
    central.writeUInt32LE(0, 42);
    const centralOffset = local.length + nameBytes.length + compressed.length;
    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(1, 8);
    eocd.writeUInt16LE(1, 10);
    eocd.writeUInt32LE(central.length + nameBytes.length, 12);
    eocd.writeUInt32LE(centralOffset, 16);
    return Buffer.concat([local, nameBytes, compressed, central, nameBytes, eocd]);
  }
  const data = Buffer.from('{"entryCount":2}\n');
  assert.equal(extractZipEntry(buildZip('manifest.json', data, 0), 'manifest.json').toString(), data.toString());
  assert.equal(extractZipEntry(buildZip('manifest.json', data, 8), 'manifest.json').toString(), data.toString());
  assert.throws(() => extractZipEntry(buildZip('manifest.json', data, 8), 'missing.csv'), /not found/);
});

test('fixture pins carry the deterministic TypeScript history', () => {
  const pins = JSON.parse(readFileSync(new URL('./fixture/pins.json', import.meta.url), 'utf8'));
  assert.equal(pins.name, 'invoice-service');
  assert.equal(pins.historyCommits, 12);
  assert.equal(pins.parent.oid, '1d2754638618c0da302a2eeb4a76883d6c0e4e49');
  assert.equal(pins.child.oid, 'eb6e198b9b0f2af5b65e9d2a5bf9c5b07549c1c2');
  for (const [record, digest] of Object.entries(pins.files)) {
    const bytes = readFileSync(new URL('./fixture/' + record, import.meta.url));
    assert.equal(bytes.toString('utf8').includes('\r\n'), false, record);
    assert.match(digest, /^[a-f0-9]{64}$/);
  }
});

test('pageEmptyState reads populated and empty dashboard pages from DOM state', () => {
  assert.equal(pageEmptyState('changes', {
    headings: ['Changes'], rows: 2, text: 'Apply invoice discount in total', expectedRowVisible: true,
  }), false);
  assert.equal(pageEmptyState('changes', {
    headings: ['Dashboard'], rows: 0, text: 'No data yet', hasNoDataHeading: true,
  }), true);
  assert.equal(pageEmptyState('hotspots', {
    headings: ['Hotspots (9)'], rows: 9, text: 'src/tax.ts',
  }), false);
  assert.equal(pageEmptyState('hotspots', {
    headings: ['Hotspots (0)'], rows: 0, text: 'No entries found.',
  }), true);
  assert.equal(pageEmptyState('verify', {
    headings: ['Verification History'], rows: 4, text: 'Verification healthy 4 Steps Tracked',
  }), false);
  assert.equal(pageEmptyState('verify', {
    headings: ['Verification History'], rows: 0, text: 'No verification data yet No trend data available',
  }), true);
  assert.equal(pageEmptyState('verify', {
    headings: ['Verification History'], rows: 1, text: 'Failed to load Could not load verification data.',
  }), true);
});

test('version output assertion matches recorded WSL sample output', () => {
  assert.equal(validateVersion(sample('version.txt')), EXPECTED_VERSION);
  assert.throws(() => validateVersion('ledgerful 0.2.23 (f03a71ad8c9a)\n'), /version/);
});

test('doctor assertion records actual counts and rejects blocking or non-optional warnings', () => {
  const doctor = validateDoctor(sample('doctor.txt'), sample('doctor-json.json'));
  assert.equal(doctor.firstLine, '✓ Doctor: ready for publish env · 1 optional');
  assert.equal(doctor.readyForPublish, true);
  assert.equal(doctor.blocking, 0);
  assert.equal(doctor.optional, 1);
  assert.equal(doctor.warnings, 1);
  assert.equal(doctor.warnOptional, 1);
  assert.equal(doctor.warnAction, 0);

  const optionalCount = JSON.parse(sample('doctor-json.json'));
  optionalCount.summary.warnOptional = 2;
  assert.equal(validateDoctor(sample('doctor.txt'), optionalCount).warnOptional, 2);

  const blocking = JSON.parse(sample('doctor-json.json'));
  blocking.summary.block = 2;
  assert.throws(() => validateDoctor(sample('doctor.txt'), blocking), /summary\.block/);

  const actionWarning = JSON.parse(sample('doctor-json.json'));
  actionWarning.summary.warnAction = 1;
  assert.throws(() => validateDoctor(sample('doctor.txt'), actionWarning), /non-optional warning/);

  assert.throws(() => validateDoctor('✗ Doctor: ready for publish env · 2 warning(s)\n'), /non-optional warning/);
  assert.throws(() => validateDoctor('✗ Doctor: blocked · 3 blocking\n'), /blocking/);
  assert.throws(() => validateDoctor('✗ Doctor: not ready\n'), /ready-for-publish/);
});

test('verify health, comparison, executed verification and signatures assertions', () => {
  const health = validateVerifyHealth(sample('verify-health.json'));
  assert.deepEqual(health, {
    ok: true, clean: true, unauditedCount: 0, stalePending: false, noImpactReport: false,
  });
  assert.throws(() => validateVerifyHealth('{"ok":true,"ledger":{"clean":false}}'), /verify-health/);

  const comparison = validateComparison(sample('baseline-compare.json'), 'sample');
  assert.equal(comparison.counts.added, 1);
  assert.ok(comparison.items.some((item) => item.srcPath === 'src/invoice.ts'
    && item.dstPath === 'src/discount.ts' && item.class === 'added'));
  assert.throws(() => validateComparison({
    status: 'comparable', counts: { added: 0 }, items: [],
  }, 'mutated'), /counts\.added/);

  const executed = validateExecuted(sample('verify-executed.json'));
  assert.equal(executed.steps.length, 4);
  assert.ok(executed.steps.every((step) => step.exitCode === 0));
  assert.ok(executed.steps.some((step) => step.command === 'npm run test:ci'));
  const badExecuted = JSON.parse(sample('verify-executed.json'));
  badExecuted.steps[2].exitCode = 1;
  assert.throws(() => validateExecuted(badExecuted), /exit 0/);
  const shortExecuted = JSON.parse(sample('verify-executed.json'));
  shortExecuted.steps.pop();
  assert.throws(() => validateExecuted(shortExecuted), /expected 4 results/);

  const signatures = validateSignatures(sample('verify-signatures.txt'));
  assert.equal(signatures.valid, 2);
  assert.equal(signatures.invalid, 0);
  assert.throws(() => validateSignatures(
    'Signature verification summary: 1 valid, 1 invalid, 0 skipped, 0 federated-skip.\nAll signature validations passed successfully!',
  ), /all valid/);
});

test('knowledge graph edge validator reads symbol nodes and calls edge', () => {
  const graph = {
    nodes: [
      { id: 'n1', label: 'invoiceTotal', file_path: 'src/invoice.ts' },
      { id: 'n2', label: 'discountFor', file_path: 'src/discount.ts' },
    ],
    edges: [{ source: 'n1', target: 'n2', relation: 'calls' }],
  };
  assert.deepEqual(validateKnowledgeGraphEdge(graph), {
    caller: 'invoiceTotal',
    callerPath: 'src/invoice.ts',
    callee: 'discountFor',
    calleePath: 'src/discount.ts',
    relation: 'calls',
    source: 'knowledge-graph.json',
  });
  assert.throws(() => validateKnowledgeGraphEdge({ nodes: graph.nodes, edges: [] }), /no calls edge/);
  assert.throws(() => validateKnowledgeGraphEdge({ nodes: [], edges: [] }), /caller node/);
});

test('export, projects, sidebar, scan, search and dry-run assertions on recorded sample outputs', () => {
  const exported = validateExport({
    manifestText: sample('export-manifest.json'),
    ledgerCsv: sample('ledger.csv'),
    verifyAgainstText: sample('verify-against-export.txt'),
    exportCommandExit: 0,
  });
  assert.equal(exported.entryCount, 2);
  assert.equal(exported.ledgerRows, 2);
  assert.equal(exported.verifyAgainstExport.entries, 2);
  assert.throws(() => validateExport({
    manifestText: sample('export-manifest.json'),
    ledgerCsv: sample('ledger.csv'),
    verifyAgainstText: 'Chain verified: 1 linked entries from genesis a to head b.\n',
    exportCommandExit: 0,
  }), /manifest entryCount/);

  const projects = validateProjects(sample('api-projects.json'));
  assert.equal(projects.status, 'healthy');
  assert.equal(projects.healthy, true);
  const degraded = validateProjects('[{"path":"/tmp/invoice-service","status":"degraded","health_score":80}]');
  assert.equal(degraded.status, 'degraded');
  assert.equal(degraded.healthy, false);
  assert.throws(() => validateProjects('[{"path":"/tmp/invoice-service","status":"critical"}]'), /Critical/);

  assert.equal(validateSidebarStatus('Status healthy'), 'Status healthy');
  assert.throws(() => validateSidebarStatus('Status Critical'), /Critical/);

  const impact = summarizeScanImpact(sample('scan-impact.txt'));
  assert.equal(impact.branch, 'main');
  assert.equal(impact.overallRisk, 'HIGH');
  assert.equal(impact.hotspots.length, 5);
  assert.deepEqual(impact.mustTouchFiles, ['src/report.ts', 'src/server.ts']);
  assert.equal(impact.couplings.length, 2);
  assert.equal(impact.flowStatus, 'available');
  assert.equal(impact.flowCount, 1);
  assert.equal(impact.flows[0].route, 'POST /invoices');

  const search = summarizeSearch(sample('search.txt'), 'discountFor');
  assert.equal(search.hitCount, 4);
  assert.ok(search.files.includes('src/discount.ts') && search.files.includes('src/invoice.ts'));

  const dryRun = summarizeDryRun(sample('verify-dry-run.json'));
  assert.equal(dryRun.steps.length, 4);
  assert.equal(dryRun.planSource, 'auto-policy');
  assert.equal(dryRun.changeEvidenceCapture.attemptKind, 'dry-run');
});
