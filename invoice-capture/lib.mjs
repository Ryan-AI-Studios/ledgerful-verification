import { inflateRawSync } from 'node:zlib';

export const EXPECTED_VERSION = 'ledgerful 0.2.24 (f03a71ad8c9a)';

/** Remove ANSI escape sequences while leaving every other character untouched. */
export function stripAnsi(text) {
  return String(text)
    .replace(/\u001b\][^\u0007]*(?:\u0007|\u001b\\)/g, '')
    .replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, '')
    .replace(/\u001b[@-_]/g, '');
}

/**
 * Replace runner-specific paths, tokens and other private needles with stable
 * placeholders. Longest needles are replaced first so a temp root does not
 * partially rewrite a longer path beneath it.
 */
export function scrubHygiene(text, rules = []) {
  let value = String(text);
  const entries = Array.isArray(rules) ? rules : Object.entries(rules);
  const ordered = entries
    .filter(([needle, replacement]) => typeof needle === 'string' && needle.length > 0
      && typeof replacement === 'string')
    .sort((a, b) => b[0].length - a[0].length);
  for (const [needle, replacement] of ordered) value = value.split(needle).join(replacement);
  return value;
}

/** Return the forbidden needles that occur in text (ignores needles shorter than 8 chars). */
export function findHygieneLeaks(text, forbidden = []) {
  const haystack = String(text);
  return forbidden.filter((needle) => typeof needle === 'string' && needle.length >= 8
    && haystack.includes(needle));
}

export function parseJson(text, label) {
  try {
    return JSON.parse(text);
  } catch (error) {
    throw new Error(`${label}: invalid JSON (${error.message})`);
  }
}

export function validateVersion(text) {
  const value = stripAnsi(text).trim();
  if (value !== EXPECTED_VERSION) {
    throw new Error(`version: expected ${JSON.stringify(EXPECTED_VERSION)}, got ${JSON.stringify(value)}`);
  }
  return value;
}

export function validateDoctor(text, doctorJson) {
  const plain = stripAnsi(text).replace(/\r\n/g, '\n');
  const lines = plain.split('\n');
  const firstLine = (lines[0] ?? '').trim();
  const literalBlocking = firstLine.match(/(\d+)\s+block(?:ing)?/i);
  if (literalBlocking && Number(literalBlocking[1]) !== 0) {
    throw new Error(`doctor: first line reports blocking findings: ${JSON.stringify(firstLine)}`);
  }
  const warningMatch = firstLine.match(/\b(\d+)\s+(?:non-optional\s+)?warning(?:\(s\)|s)?\b/i);
  if (warningMatch && Number(warningMatch[1]) > 0) {
    throw new Error(`doctor: first line reports ${warningMatch[1]} non-optional warning(s): ${JSON.stringify(firstLine)}`);
  }
  const optionalMatch = firstLine.match(/\b(\d+)\s+optional\b/i);
  let summary;
  let readyForPublish;
  let doctorSource = 'doctor.txt';
  if (doctorJson !== undefined && doctorJson !== null) {
    const obj = typeof doctorJson === 'string' ? parseJson(doctorJson, 'doctor-json.json') : doctorJson;
    if (!obj || typeof obj !== 'object') throw new Error('doctor-json.json: not an object');
    if (obj.readyForPublish !== true) {
      throw new Error(`doctor-json.json: readyForPublish is ${JSON.stringify(obj.readyForPublish)}`);
    }
    const raw = obj.summary ?? {};
    const block = Number(raw.block);
    if (!Number.isFinite(block) || block !== 0) {
      throw new Error(`doctor-json.json: summary.block is ${JSON.stringify(raw.block)} (expected 0)`);
    }
    const warn = Number.isFinite(Number(raw.warn)) ? Number(raw.warn) : null;
    const warnAction = Number.isFinite(Number(raw.warnAction)) ? Number(raw.warnAction) : null;
    const warnOptional = Number.isFinite(Number(raw.warnOptional)) ? Number(raw.warnOptional) : null;
    const nonOptionalWarnings = warnAction !== null
      ? warnAction
      : (warn !== null && warnOptional !== null ? Math.max(0, warn - warnOptional) : 0);
    if (nonOptionalWarnings > 0) {
      throw new Error(`doctor-json.json: reports ${nonOptionalWarnings} non-optional warning(s) (warn=${JSON.stringify(raw.warn)}, warnAction=${JSON.stringify(raw.warnAction)})`);
    }
    summary = {
      block,
      warn,
      warnAction,
      warnOptional,
      nonOptionalWarnings,
      info: Number.isFinite(Number(raw.info)) ? Number(raw.info) : null,
    };
    readyForPublish = true;
    doctorSource = 'doctor-json.json+doctor.txt';
  } else {
    if (!/ready for publish env/i.test(firstLine)) {
      throw new Error(`doctor: first line is not the ready-for-publish line: ${JSON.stringify(firstLine)}`);
    }
    summary = {
      block: 0,
      warn: null,
      warnAction: null,
      warnOptional: optionalMatch ? Number(optionalMatch[1]) : null,
      nonOptionalWarnings: 0,
      info: null,
    };
    readyForPublish = true;
  }
  const optional = optionalMatch ? Number(optionalMatch[1]) : (summary.warnOptional ?? null);
  return {
    firstLine,
    readyForPublish,
    blocking: summary.block,
    warnings: summary.warn,
    warnAction: summary.warnAction,
    warnOptional: summary.warnOptional,
    optional,
    info: summary.info,
    nonOptionalWarnings: summary.nonOptionalWarnings,
    counts: summary,
    source: doctorSource,
  };
}

export function validateVerifyHealth(input) {
  const obj = typeof input === 'string' ? parseJson(input, 'verify-health') : input;
  if (!obj || typeof obj !== 'object' || obj.ok !== true || obj.ledger?.clean !== true) {
    throw new Error(
      `verify-health: expected ok:true and ledger.clean:true, got ok=${JSON.stringify(obj?.ok)} clean=${JSON.stringify(obj?.ledger?.clean)}`,
    );
  }
  return {
    ok: true,
    clean: true,
    unauditedCount: obj.ledger.unauditedCount,
    stalePending: obj.ledger.stalePending,
    noImpactReport: obj.ledger.noImpactReport,
  };
}

export function validateComparison(input, label = 'comparison') {
  const obj = typeof input === 'string' ? parseJson(input, label) : input;
  if (!obj || typeof obj !== 'object') throw new Error(`${label}: not an object`);
  if (obj.status !== 'comparable') {
    throw new Error(`${label}: expected status comparable, got ${JSON.stringify(obj.status)}`);
  }
  if (obj.counts?.added !== 1) {
    throw new Error(`${label}: expected counts.added === 1, got ${JSON.stringify(obj.counts?.added)}`);
  }
  const items = Array.isArray(obj.items) ? obj.items : [];
  const added = items.find((item) => item?.class === 'added'
    && item.edgeKey?.srcPath === 'src/invoice.ts'
    && item.edgeKey?.dstPath === 'src/discount.ts');
  if (!added) {
    throw new Error(`${label}: missing added relationship src/invoice.ts -> src/discount.ts`);
  }
  return {
    status: obj.status,
    regression: obj.regression ?? null,
    counts: {
      added: obj.counts.added,
      removed: obj.counts.removed,
      worsened: obj.counts.worsened,
      improved: obj.counts.improved,
      unchanged: obj.counts.unchanged,
    },
    items: items.map((item) => ({
      srcPath: item.edgeKey?.srcPath ?? null,
      dstPath: item.edgeKey?.dstPath ?? null,
      class: item.class,
      baselineWeight: item.baselineWeight ?? null,
      currentWeight: item.currentWeight ?? null,
    })),
  };
}

export function validateKnowledgeGraphEdge(input, expected = {}) {
  const callerName = expected.caller ?? 'invoiceTotal';
  const callerPath = expected.callerPath ?? 'src/invoice.ts';
  const calleeName = expected.callee ?? 'discountFor';
  const calleePath = expected.calleePath ?? 'src/discount.ts';
  const graph = typeof input === 'string' ? parseJson(input, 'knowledge-graph.json') : input;
  const nodes = Array.isArray(graph?.nodes) ? graph.nodes : [];
  const edges = Array.isArray(graph?.edges) ? graph.edges : [];
  const nodeLabel = (node) => node?.label ?? node?.name ?? node?.title ?? null;
  const nodePath = (node) => node?.file_path ?? node?.filePath ?? node?.path ?? null;
  const callerNode = nodes.find((node) => nodeLabel(node) === callerName && nodePath(node) === callerPath);
  const calleeNode = nodes.find((node) => nodeLabel(node) === calleeName && nodePath(node) === calleePath);
  if (!callerNode) {
    throw new Error(`knowledge-graph: caller node ${callerName}@${callerPath} not found`);
  }
  if (!calleeNode) {
    throw new Error(`knowledge-graph: callee node ${calleeName}@${calleePath} not found`);
  }
  const edge = edges.find((candidate) => candidate?.source === callerNode.id
    && candidate?.target === calleeNode.id
    && /call/i.test(String(candidate?.relation ?? candidate?.type ?? candidate?.kind ?? '')));
  if (!edge) {
    throw new Error(`knowledge-graph: no calls edge ${callerName} -> ${calleeName}`);
  }
  return {
    caller: nodeLabel(callerNode),
    callerPath: nodePath(callerNode),
    callee: nodeLabel(calleeNode),
    calleePath: nodePath(calleeNode),
    relation: edge.relation ?? edge.type ?? edge.kind ?? null,
    source: 'knowledge-graph.json',
  };
}

export function validateExecuted(input) {
  const obj = typeof input === 'string' ? parseJson(input, 'verify-executed') : input;
  if (!obj || obj.ok !== true) {
    throw new Error(`verify-executed: expected ok:true, got ${JSON.stringify(obj?.ok)}`);
  }
  const steps = Array.isArray(obj.steps) ? obj.steps : [];
  if (steps.length !== 4) {
    throw new Error(`verify-executed: expected 4 results, got ${steps.length}`);
  }
  const badExits = steps.filter((step) => step?.exitCode !== 0);
  if (badExits.length > 0) {
    throw new Error(`verify-executed: expected all 4 results exit 0, failures: ${JSON.stringify(
      badExits.map((step) => ({ command: step?.command, exitCode: step?.exitCode })),
    )}`);
  }
  if (!steps.some((step) => step?.command === 'npm run test:ci' || step?.name === 'npm run test:ci')) {
    throw new Error('verify-executed: missing npm run test:ci result');
  }
  if (obj.executionAssurance?.planSource !== 'auto-policy') {
    throw new Error(`verify-executed: expected auto-policy planSource, got ${JSON.stringify(obj.executionAssurance?.planSource)}`);
  }
  if (obj.changeEvidenceCapture?.attemptKind !== 'executed') {
    throw new Error(`verify-executed: expected executed change-evidence capture, got ${JSON.stringify(obj.changeEvidenceCapture?.attemptKind)}`);
  }
  return {
    ok: true,
    scopeRequested: obj.scopeRequested,
    scopeExecuted: obj.scopeExecuted,
    steps: steps.map((step) => ({
      name: step.name,
      command: step.command,
      status: step.status,
      exitCode: step.exitCode,
    })),
    executionAssurance: {
      planSource: obj.executionAssurance.planSource,
      execution: obj.executionAssurance.execution,
      plannedSteps: obj.executionAssurance.plannedSteps,
      recordedSteps: obj.executionAssurance.recordedSteps,
      passedSteps: obj.executionAssurance.passedSteps,
      failedSteps: obj.executionAssurance.failedSteps,
    },
    prediction: obj.selectionEvidence?.prediction ? {
      state: obj.selectionEvidence.prediction.state,
      warningCount: obj.selectionEvidence.prediction.warningCount,
      impactFreshnessStatus: obj.selectionEvidence.prediction.impactFreshness?.status ?? null,
      impactFreshnessReason: obj.selectionEvidence.prediction.impactFreshness?.reason ?? null,
    } : null,
    selectionSteps: Array.isArray(obj.selectionEvidence?.steps)
      ? obj.selectionEvidence.steps.map((step) => ({
        index: step.index, command: step.command, kind: step.kind, state: step.state,
      }))
      : [],
    changeEvidenceCapture: {
      status: obj.changeEvidenceCapture.status,
      schemaVersion: obj.changeEvidenceCapture.schemaVersion,
      attemptId: obj.changeEvidenceCapture.attemptId,
      attemptKind: obj.changeEvidenceCapture.attemptKind,
      runId: obj.changeEvidenceCapture.runId,
    },
  };
}

export function summarizeDryRun(input) {
  const obj = typeof input === 'string' ? parseJson(input, 'verify-dry-run') : input;
  const steps = Array.isArray(obj?.steps) ? obj.steps : [];
  if (obj?.kind !== 'verifyDryRun' || steps.length === 0) {
    throw new Error('verify-dry-run: not a verifyDryRun with planned steps');
  }
  return {
    schemaVersion: obj.schemaVersion,
    kind: obj.kind,
    scopeRequested: obj.scopeRequested,
    scopeExecuted: obj.scopeExecuted,
    executed: obj.executed,
    planSource: obj.executionAssurance?.planSource ?? null,
    execution: obj.executionAssurance?.execution ?? null,
    plannedSteps: obj.executionAssurance?.plannedSteps ?? steps.length,
    steps: steps.map((step) => ({
      name: step.name, command: step.command, status: step.status, timeoutSecs: step.timeoutSecs,
    })),
    prediction: obj.selectionEvidence?.prediction ? {
      state: obj.selectionEvidence.prediction.state,
      warningCount: obj.selectionEvidence.prediction.warningCount,
    } : null,
    changeEvidenceCapture: obj.changeEvidenceCapture ? {
      status: obj.changeEvidenceCapture.status,
      attemptId: obj.changeEvidenceCapture.attemptId,
      attemptKind: obj.changeEvidenceCapture.attemptKind,
    } : null,
  };
}

export function validateSignatures(text) {
  const plain = stripAnsi(text).replace(/\r\n/g, '\n');
  const match = plain.match(
    /Signature verification summary:\s+(\d+)\s+valid,\s+(\d+)\s+invalid,\s+(\d+)\s+skipped,\s+(\d+)\s+federated-skip\./,
  );
  if (!match) throw new Error('verify-signatures: summary line not found');
  const [valid, invalid, skipped, federatedSkip] = match.slice(1).map(Number);
  if (!(valid > 0 && invalid === 0 && skipped === 0 && federatedSkip === 0)) {
    throw new Error(
      `verify-signatures: expected all valid signatures, got ${valid} valid, ${invalid} invalid, ${skipped} skipped, ${federatedSkip} federated-skip`,
    );
  }
  if (!plain.includes('All signature validations passed successfully!')) {
    throw new Error('verify-signatures: missing all-validations-passed line');
  }
  return { entries: valid, valid, invalid, skipped, federatedSkip, allValid: true };
}

export function parseCsvLine(line) {
  const fields = [];
  let value = '';
  let quoted = false;
  for (let index = 0; index < line.length; index += 1) {
    const character = line[index];
    if (quoted) {
      if (character === '"' && line[index + 1] === '"') {
        value += '"';
        index += 1;
      } else if (character === '"') {
        quoted = false;
      } else {
        value += character;
      }
    } else if (character === '"') {
      quoted = true;
    } else if (character === ',') {
      fields.push(value);
      value = '';
    } else {
      value += character;
    }
  }
  fields.push(value);
  return fields;
}

export function parseLedgerCsv(text) {
  const lines = stripAnsi(text).replace(/\r\n/g, '\n').split('\n').filter((line) => line.length > 0);
  if (lines.length === 0) throw new Error('ledger.csv: empty file');
  const headers = parseCsvLine(lines[0]);
  return lines.slice(1).map((line, row) => {
    const fields = parseCsvLine(line);
    if (fields.length !== headers.length) {
      throw new Error(`ledger.csv: row ${row + 2} has ${fields.length} fields, expected ${headers.length}`);
    }
    return Object.fromEntries(headers.map((header, index) => [header, fields[index]]));
  });
}

export function validateExport({ manifestText, ledgerCsv, verifyAgainstText, exportCommandExit = 0 }) {
  if (exportCommandExit !== 0) {
    throw new Error(`export: export evidence exited ${exportCommandExit}`);
  }
  const manifest = parseJson(manifestText, 'export-manifest');
  if (!Number.isInteger(manifest.entryCount) || manifest.entryCount < 1) {
    throw new Error(`export-manifest: expected positive entryCount, got ${JSON.stringify(manifest.entryCount)}`);
  }
  const files = Array.isArray(manifest.files) ? manifest.files : [];
  if (!files.some((file) => file?.name === 'ledger.csv' && /^[0-9a-f]{64}$/.test(file.sha256 ?? ''))) {
    throw new Error('export-manifest: missing ledger.csv entry with sha256');
  }
  if (!files.some((file) => file?.name === 'chain_head.json' && /^[0-9a-f]{64}$/.test(file.sha256 ?? ''))) {
    throw new Error('export-manifest: missing chain_head.json entry with sha256');
  }
  const rows = parseLedgerCsv(ledgerCsv);
  if (rows.length !== manifest.entryCount) {
    throw new Error(`ledger.csv: ${rows.length} rows != manifest entryCount ${manifest.entryCount}`);
  }
  if (!rows.every((row) => row.signed === 'yes')) {
    throw new Error('ledger.csv: not every exported entry is signed');
  }
  const chain = stripAnsi(verifyAgainstText).replace(/\r\n/g, '\n')
    .match(/Chain verified:\s+(\d+)\s+linked entries\b/);
  if (!chain) throw new Error('verify-against-export: Chain verified line not found');
  const chainEntries = Number(chain[1]);
  if (chainEntries !== manifest.entryCount) {
    throw new Error(
      `verify-against-export: verified ${chainEntries} linked entries, manifest entryCount is ${manifest.entryCount}`,
    );
  }
  return {
    entryCount: manifest.entryCount,
    files: files.map((file) => ({ name: file.name, sha256: file.sha256, size: file.size })),
    ledgerRows: rows.length,
    ledgerEntries: rows.map((row) => ({
      tx_id: row.tx_id,
      category: row.category,
      entity: row.entity,
      change_type: row.change_type,
      summary: row.summary,
      reason: row.reason,
      committed_at: row.committed_at,
      signed: row.signed,
    })),
    verifyAgainstExport: { entries: chainEntries, verified: true },
  };
}

export function validateProjects(input) {
  const list = typeof input === 'string' ? parseJson(input, 'api-projects') : input;
  if (!Array.isArray(list) || list.length === 0) throw new Error('/api/projects: expected a non-empty array');
  const primary = list.find((project) => project?.path === '/tmp/invoice-service') ?? list[0];
  const status = typeof primary?.status === 'string' ? primary.status : '';
  if (!status || /^critical$/i.test(status)) {
    throw new Error(`/api/projects: project status is Critical (${JSON.stringify(primary?.status)})`);
  }
  return {
    status: primary.status,
    healthy: /^healthy$/i.test(status),
    healthScore: primary.health_score,
    validationWarnings: primary.validation_warnings ?? [],
    projects: list.map((project) => ({
      id: project.id, name: project.name, path: project.path, status: project.status,
      health_score: project.health_score, validation_warnings: project.validation_warnings ?? [],
    })),
  };
}

export function validateSidebarStatus(text) {
  const value = String(text).replace(/\s+/g, ' ').trim();
  if (!value) throw new Error('dashboard sidebar status text is empty');
  if (/\bcritical\b/i.test(value)) {
    throw new Error(`dashboard sidebar status must not be Critical: ${JSON.stringify(value)}`);
  }
  return value;
}

/**
 * Decide whether a captured dashboard page is showing its empty state, using
 * only information read from the rendered DOM (headings, text and populated
 * table rows).
 */
export function pageEmptyState(page, raw = {}) {
  const text = String(raw?.text ?? '');
  const headings = Array.isArray(raw?.headings) ? raw.headings.map((value) => String(value ?? '')) : [];
  const headingText = headings.join('\n');
  if (raw?.hasNoDataHeading || /^\s*No data yet\s*$/im.test(headingText)) return true;
  if (/Failed to load|Could not load/i.test(text)) return true;
  const rows = Number.isFinite(Number(raw?.rows)) ? Number(raw.rows) : 0;
  if (page === 'changes') {
    if (raw?.expectedRowVisible) return false;
    return rows === 0 || /No changes(?: in the last 7 days)?|No changes yet/i.test(text);
  }
  if (page === 'hotspots') {
    return rows === 0 || /No entries found\./i.test(text) || /Hotspots\s*\(0\)/i.test(headingText);
  }
  if (page === 'verify') {
    return rows === 0
      || /No verification data yet|No trend data available|No verification steps found\.|None recorded yet/i.test(text);
  }
  return false;
}

export function summarizeScanImpact(text) {
  const plain = stripAnsi(text).replace(/\r\n/g, '\n');
  const first = (pattern) => plain.match(pattern)?.[1]?.trim() ?? null;
  const mustTouchMatch = plain.match(/Must-touch files:\n((?:[ \t]+- .*\n?)+)/);
  const mustTouch = mustTouchMatch
    ? [...mustTouchMatch[1].matchAll(/^\s+-\s+(.+?)\s*$/gm)].map((match) => match[1])
    : [];
  const hotspots = [...plain.matchAll(
    /^│\s*(\d+)\s+┆\s+([\d.]+)\s+┆\s+([\d.]+)\s+┆\s+(\d+)\s+┆\s+(\S+)/gm,
  )].map((match) => ({
    rank: Number(match[1]), display: Number(match[2]), frequency: Number(match[3]),
    complexity: Number(match[4]), path: match[5],
  }));
  const couplings = [...plain.matchAll(
    /^│\s*(\d+%)\s+┆\s+(\S+)\s+┆\s+(\S+)/gm,
  )].map((match) => ({ strength: match[1], fileA: match[2], fileB: match[3] }));
  const flows = [...plain.matchAll(
    /^\s+-\s+((?:GET|POST|PUT|DELETE|PATCH)\s+\S+)\s+\[([^\]]+)\]\s+\(([^)]+)\)/gm,
  )].map((match) => ({ route: match[1], framework: match[2], handler: match[3] }));
  return {
    branch: first(/^Branch:\s*(.+)$/m),
    head: first(/^HEAD:\s*(.+)$/m),
    state: first(/^State:\s*(.+)$/m),
    overallRisk: first(/OVERALL RISK\s*[┆|]\s*([A-Z]+)/),
    pathMode: first(/\bpathMode=(\S+)/),
    analysisMode: first(/\banalysisMode=(\S+)/),
    demotedTemporal: Number(first(/\bdemotedTemporal=(\d+)/) ?? NaN),
    hotspots,
    mustTouchFiles: mustTouch,
    couplings,
    testGapsStatus: first(/Test gaps:\s*(\w+)/),
    flowStatus: first(/Status:\s*(\w+)\s+flowCount=\d+/),
    flowCount: Number(first(/Status:\s*\w+\s+flowCount=(\d+)/) ?? NaN),
    flows,
  };
}

export function summarizeSearch(text, query) {
  const plain = stripAnsi(text).replace(/\r\n/g, '\n');
  const hits = [...plain.matchAll(
    /^\[(Regex|BM25)\]\s+([^:\n]+):(\d+)\s+\[score:\s*([\d.]+)\]/gm,
  )].map((match) => ({
    mode: match[1], file: match[2], line: Number(match[3]), score: Number(match[4]),
  }));
  return {
    query,
    hitCount: hits.length,
    files: [...new Set(hits.map((hit) => hit.file))],
    hits,
  };
}

/** Read one entry from a standard ZIP archive without external tools. */
export function extractZipEntry(zipBytes, wantedName) {
  const buffer = Buffer.isBuffer(zipBytes) ? zipBytes : Buffer.from(zipBytes);
  let eocd = -1;
  const lowerBound = Math.max(0, buffer.length - 22 - 0xffff);
  for (let offset = buffer.length - 22; offset >= lowerBound; offset -= 1) {
    if (buffer.readUInt32LE(offset) === 0x06054b50) { eocd = offset; break; }
  }
  if (eocd < 0) throw new Error('zip: end of central directory not found');
  const totalEntries = buffer.readUInt16LE(eocd + 10);
  const centralOffset = buffer.readUInt32LE(eocd + 16);
  let cursor = centralOffset;
  for (let entry = 0; entry < totalEntries; entry += 1) {
    if (buffer.readUInt32LE(cursor) !== 0x02014b50) throw new Error('zip: invalid central directory header');
    const method = buffer.readUInt16LE(cursor + 10);
    const compressedSize = buffer.readUInt32LE(cursor + 20);
    const uncompressedSize = buffer.readUInt32LE(cursor + 24);
    const nameLength = buffer.readUInt16LE(cursor + 28);
    const extraLength = buffer.readUInt16LE(cursor + 30);
    const commentLength = buffer.readUInt16LE(cursor + 32);
    const localOffset = buffer.readUInt32LE(cursor + 42);
    const name = buffer.subarray(cursor + 46, cursor + 46 + nameLength).toString('utf8');
    if (name === wantedName || name.endsWith('/' + wantedName)) {
      if (buffer.readUInt32LE(localOffset) !== 0x04034b50) throw new Error('zip: invalid local header');
      const localNameLength = buffer.readUInt16LE(localOffset + 26);
      const localExtraLength = buffer.readUInt16LE(localOffset + 28);
      const dataStart = localOffset + 30 + localNameLength + localExtraLength;
      const compressed = buffer.subarray(dataStart, dataStart + compressedSize);
      let data;
      if (method === 0) data = Buffer.from(compressed);
      else if (method === 8) data = inflateRawSync(compressed);
      else throw new Error(`zip: unsupported compression method ${method}`);
      if (uncompressedSize !== 0xffffffff && data.length !== uncompressedSize) {
        throw new Error(`zip: size mismatch for ${name}`);
      }
      return data;
    }
    cursor += 46 + nameLength + extraLength + commentLength;
  }
  throw new Error(`zip: entry not found: ${wantedName}`);
}
