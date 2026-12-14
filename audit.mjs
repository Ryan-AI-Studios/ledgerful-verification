import { parse } from "./acorn.mjs";

const nodeBuiltins = new Set([
  "assert", "assert/strict", "buffer", "crypto", "events", "http", "https",
  "net", "os", "path", "process", "punycode", "querystring", "stream",
  "stream/web", "string_decoder", "tls", "url", "util", "zlib",
]);
const optionalAddons = new Set(["bufferutil", "utf-8-validate"]);
const nativeNames = new Set(["dlopen", "_load", "_resolveFilename", "binding", "_linkedBinding"]);
const evaluationNames = new Set(["eval", "Function", "Worker", "SharedWorker", "importScripts"]);

function walk(root, visitor, parent = null, key = "") {
  visitor(root, parent, key);
  for (const [field, value] of Object.entries(root)) {
    if (Array.isArray(value)) {
      for (const child of value) {
        if (child?.type) walk(child, visitor, root, field);
      }
    } else if (value?.type) {
      walk(value, visitor, root, field);
    }
  }
}

function nameOf(node) {
  if (node?.type === "Identifier") return node.name;
  if (node?.type === "Literal" && typeof node.value === "string") return node.value;
  return null;
}

function literalString(node) {
  return node?.type === "Literal" && typeof node.value === "string" ? node.value : null;
}

function isImportMetaUrl(node) {
  return node?.type === "MemberExpression" && !node.computed &&
    node.object.type === "MetaProperty" && node.object.meta.name === "import" &&
    node.object.property.name === "meta" && node.property.name === "url";
}

function audit(source) {
  const tree = parse(source, { ecmaVersion: "latest", sourceType: "module" });
  const bridgeBindings = new Set();
  const requireBindings = new Set();
  const bridgeDeclarations = new Set();
  const exports = [];
  const findings = new Map();
  const builtins = new Set();
  const counts = {
    static_module_sources: 0,
    dynamic_import_expressions: 0,
    require_calls: 0,
    create_require_calls: 0,
  };

  // This is an intentionally conservative inventory of recognizable loaders.
  // It cannot certify arbitrary computed data flow or runtime behavior.
  function add(kind, position, value = null) {
    const identity = JSON.stringify([kind, position, value]);
    findings.set(identity, { kind, position, value });
  }

  function requireName(name) {
    return typeof name === "string" &&
      (requireBindings.has(name) || /^(?:require|__require\d*)$/.test(name));
  }

  function bridgeName(name) {
    return typeof name === "string" &&
      (bridgeBindings.has(name) || /^(?:createRequire|__deno_internal_createRequire\d*)$/.test(name));
  }

  function moduleTarget(target, node, kind) {
    if (target === null) {
      add("computed-module-specifier", node.start);
      return;
    }
    if (optionalAddons.has(target)) {
      add("optional-native-addon", node.start, target);
      return;
    }
    if (target.endsWith(".node")) {
      add("native-addon-specifier", node.start, target);
      return;
    }
    const prefixed = target.startsWith("node:");
    const name = prefixed ? target.slice(5) : target;
    if (nodeBuiltins.has(name) && (prefixed || kind === "require")) {
      builtins.add("node:" + name);
      return;
    }
    add("unreviewed-module-specifier", node.start, target);
  }

  for (const declaration of tree.body) {
    if (declaration.type !== "ImportDeclaration" || declaration.source.value !== "node:module") continue;
    if (declaration.specifiers.length > 0 && declaration.specifiers.every(
      (specifier) => specifier.type === "ImportSpecifier" && nameOf(specifier.imported) === "createRequire"
    )) {
      bridgeDeclarations.add(declaration);
      for (const specifier of declaration.specifiers) bridgeBindings.add(specifier.local.name);
    }
  }
  walk(tree, (node) => {
    if (node.type === "VariableDeclarator" && node.id.type === "Identifier" &&
        node.init?.type === "CallExpression" && node.init.callee.type === "Identifier" &&
        bridgeBindings.has(node.init.callee.name)) {
      requireBindings.add(node.id.name);
    }
  });

  const allowedUses = new Set();
  walk(tree, (node, parent, key) => {
    if (node.type === "ImportDeclaration" || node.type === "ExportNamedDeclaration" ||
        node.type === "ExportAllDeclaration") {
      if (node.source) {
        counts.static_module_sources++;
        if (!bridgeDeclarations.has(node)) {
          moduleTarget(literalString(node.source), node, "esm");
        } else {
          builtins.add("node:module");
          for (const specifier of node.specifiers) {
            allowedUses.add(specifier.local);
            allowedUses.add(specifier.imported);
          }
        }
      }
      if (node.type === "ExportNamedDeclaration") {
        for (const specifier of node.specifiers) exports.push(nameOf(specifier.exported));
        if (node.declaration) add("unexpected-inline-export", node.start);
      }
      if (node.type === "ExportAllDeclaration") add("unexpected-star-export", node.start);
    }
    if (node.type === "ExportDefaultDeclaration") add("unexpected-default-export", node.start);
    if (node.type === "ImportExpression") {
      counts.dynamic_import_expressions++;
      moduleTarget(literalString(node.source), node, "esm");
    }
    if (node.type === "CallExpression" && node.callee.type === "Identifier") {
      const name = node.callee.name;
      if (bridgeName(name)) {
        allowedUses.add(node.callee);
        counts.create_require_calls++;
        if (bridgeBindings.has(name) && node.arguments.length === 1 &&
            isImportMetaUrl(node.arguments[0]) && parent?.type === "VariableDeclarator" &&
            key === "init" && requireBindings.has(parent.id.name)) {
          allowedUses.add(parent.id);
        } else {
          add("unverified-create-require", node.start);
        }
      } else if (requireName(name)) {
        allowedUses.add(node.callee);
        counts.require_calls++;
        if (!requireBindings.has(name)) add("unverified-require-binding", node.start);
        moduleTarget(node.arguments.length === 1 ? literalString(node.arguments[0]) : null, node, "require");
      }
    }
    if (node.type === "MemberExpression") {
      const property = node.computed ? literalString(node.property) : nameOf(node.property);
      if (requireName(property) || bridgeName(property) || nativeNames.has(property) ||
          evaluationNames.has(property)) {
        add("member-loader-or-evaluator", node.start);
        allowedUses.add(node.property);
      }
    }
    if (node.type === "CallExpression" && node.callee.type === "MemberExpression" &&
        node.callee.object.type === "Identifier" && node.callee.object.name === "Reflect" &&
        nameOf(node.callee.property) === "get") {
      const property = literalString(node.arguments[1]);
      if (requireName(property) || bridgeName(property) || nativeNames.has(property) ||
          evaluationNames.has(property)) {
        add("member-loader-or-evaluator", node.start);
      }
    }
    if ((node.type === "CallExpression" || node.type === "NewExpression") &&
        node.callee.type === "Identifier" && evaluationNames.has(node.callee.name)) {
      add("dynamic-code-or-worker-construction", node.start);
      allowedUses.add(node.callee);
    }
  });
  walk(tree, (node, parent, key) => {
    if (node.type !== "Identifier" || allowedUses.has(node)) return;
    // In { require: value } and obj.require the key alone is not an identifier use.
    if (parent?.type === "Property" && key === "key" && !parent.computed && !parent.shorthand) return;
    if (parent?.type === "MemberExpression" && key === "property" && !parent.computed) return;
    if (requireName(node.name) || bridgeName(node.name)) add("escaped-or-unknown-loader-binding", node.start);
    if (evaluationNames.has(node.name)) add("escaped-or-unknown-code-evaluator", node.start);
  });
  if (exports.length !== 1 || exports[0] !== "createClient") add("unexpected-module-exports", 0);
  return { counts, builtins: [...builtins].sort(), findings: [...findings.values()] };
}

function testAudit() {
  const sample = (body) => audit(body + "\nconst createClient = () => 1;\nexport { createClient };");
  const bridge = 'import { createRequire as bridge } from "node:module"; const load = bridge(import.meta.url); ';
  const guards = [
    [bridge + 'load("node:fs")', "unreviewed-module-specifier"],
    [bridge + 'load("node:events")', null],
    [bridge + 'load("bufferutil")', "optional-native-addon"],
    [bridge + 'const alias = load; alias(path)', "escaped-or-unknown-loader-binding"],
    ['import(value)', "computed-module-specifier"],
    ['import("https://example.com/external.js")', "unreviewed-module-specifier"],
    ['import("npm:external@1.0.0")', "unreviewed-module-specifier"],
    ['import("./external.mjs")', "unreviewed-module-specifier"],
    ['export { x } from "some-external";', "unreviewed-module-specifier"],
    ['module.require("utf-8-validate")', "member-loader-or-evaluator"],
    ['process["dlopen"](handle, path)', "member-loader-or-evaluator"],
    ['Reflect.get(process, "dlopen")(handle, path)', "member-loader-or-evaluator"],
    ['new Function(value)', "dynamic-code-or-worker-construction"],
    ['require("node:buffer")', "unverified-require-binding"],
  ];
  for (const [syntax, expected] of guards) {
    const results = sample(syntax).findings;
    if (expected === null ? results.length !== 0 : !results.some((item) => item.kind === expected)) {
      throw new Error("Loader audit self-check failed");
    }
  }
}

async function redact(finding) {
  const report = { kind: finding.kind, source_utf16_offset: finding.position };
  if (finding.value !== null) {
    if (optionalAddons.has(finding.value)) {
      report.specifier = finding.value;
    } else {
      const encoded = new TextEncoder().encode(finding.value);
      const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", encoded));
      report.specifier_sha256 = [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
    }
  }
  return report;
}

testAudit();
if (Deno.args.length !== 1) throw new Error("Expected exactly one bundle path");
const source = await Deno.readTextFile(Deno.args[0]);
const result = audit(source);
const reportedFindings = await Promise.all(result.findings.slice(0, 100).map(redact));
console.log(JSON.stringify({
  parser_self_checks_passed: true,
  coverage: "syntax-inventory-only",
  computed_loader_data_flow: "not-proven",
  runtime_builtin_compatibility: "not-tested",
  inspected_output_executed: false,
  counts: result.counts,
  referenced_builtin_modules: result.builtins,
  findings_total: result.findings.length,
  findings: reportedFindings,
  output_assessment: result.findings.length ? "hold-observed-loader-findings" : "hold-runtime-and-data-flow-unverified",
}));
