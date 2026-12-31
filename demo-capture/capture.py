#!/usr/bin/env python3
"""Build the sample shop project and capture what `ledgerful` prints about one change.

    python capture.py --exe PATH/ledgerful[.exe] --out NEW_FOLDER

Needs git and Node 18+ on PATH. Standard library only. No network, no npm install.
--keep-going is for development: it records unexpected exit codes instead of stopping.
"""
import argparse, hashlib, json, os, shutil, subprocess, sys
from pathlib import Path

from project_files import HISTORY, RULES, EDIT_BROKEN, EDIT_FIXED, EDIT_TEST, ADR_DOC

TIMEOUT = 180
AUTHOR = ("Sam Rivera", "sam@example.com")


def fail(msg):
    sys.exit("capture.py: " + msg)


class Run:
    def __init__(self, exe, out, keep_going):
        self.exe, self.out, self.keep_going = exe, out, keep_going
        self.project, self.captures = out / "shop", out / "captures"
        self.records, self.unexpected = [], []
        home = out / "home"
        for d in (self.project, self.captures, home / "config"):
            d.mkdir(parents=True)
        env = {k: v for k, v in os.environ.items()
               if not k.upper().startswith(("LEDGERFUL", "GIT_", "XDG_", "GEMINI", "OLLAMA", "OPENROUTER", "OPENAI"))}
        env.update(HOME=str(home), USERPROFILE=str(home), LEDGERFUL_CONFIG_HOME=str(home / "config"),
                   LEDGERFUL_NON_INTERACTIVE="1", LEDGERFUL_NO_NETWORK="1", NO_COLOR="1",
                   LEDGERFUL_TABLE_STYLE="ascii",  # else Linux prints icons of a special font
                   GIT_AUTHOR_NAME=AUTHOR[0], GIT_AUTHOR_EMAIL=AUTHOR[1],
                   GIT_COMMITTER_NAME=AUTHOR[0], GIT_COMMITTER_EMAIL=AUTHOR[1])
        # The git hooks call `ledgerful` by name: the program under test must come first.
        env["PATH"] = str(exe.parent) + os.pathsep + env.get("PATH", "")
        # Not GIT_CONFIG_GLOBAL / GIT_CONFIG_NOSYSTEM: with them set, `architecture propose`
        # answers DISCOVERY_FAILED (see notes.md). HOME already moves the global file.
        (home / ".gitconfig").write_bytes(b"[core]\n\tautocrlf = false\n\tpager = cat\n[init]\n\tdefaultBranch = main\n")
        self.env = env
        self.day = 1

    def date(self, stamp):
        self.env["GIT_AUTHOR_DATE"] = self.env["GIT_COMMITTER_DATE"] = stamp

    def raw(self, argv, stdin=None):
        kw = {"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}
        try:
            return subprocess.run(argv, cwd=self.project, env=self.env, timeout=TIMEOUT,
                                  capture_output=True, **kw)
        except subprocess.TimeoutExpired:
            fail("timed out: " + " ".join(argv))

    def git(self, *args):
        p = self.raw(["git", *args])
        if p.returncode:
            fail("git %s failed (%d): %s" % (" ".join(args), p.returncode, p.stderr.decode("utf-8", "replace")))
        return p.stdout.decode("utf-8").strip()

    def write(self, rel, text):
        path = self.project / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))

    def record(self, name, command, code, expected, stdout, stderr):
        nn = "%02d-%s" % (len(self.records) + 1, name)
        entry = {"step": nn, "command": command, "exitCode": code}
        for key, data, suffix in (("", stdout, ".txt"), ("stderr", stderr, ".stderr.txt")):
            if key and not data:
                continue
            (self.captures / (nn + suffix)).write_bytes(data)
            entry[key + "File" if key else "file"] = "captures/" + nn + suffix
            entry[key + "Sha256" if key else "sha256"] = hashlib.sha256(data).hexdigest()
        self.records.append(entry)
        if code != expected:
            msg = "step %s: `%s` exited %d, expected %d" % (nn, command, code, expected)
            if not self.keep_going:
                self.save()
                fail(msg + " (see %s)" % self.captures)
            self.unexpected.append(msg)

    def step(self, name, command, expect=0, shown=None, stdin=None, also=()):
        """command is a list; a leading 'ledgerful' is replaced by the program under test."""
        argv = [str(self.exe) if command[0] == "ledgerful" else command[0], *command[1:]]
        p = self.raw(argv, stdin)
        self.record(name, shown or " ".join(quote(a) for a in command), p.returncode, expect, p.stdout, p.stderr)
        return p

    def show(self, name, rel):
        self.record(name, "cat " + rel, 0, 0, (self.project / rel).read_bytes(), b"")

    def save(self):
        (self.out / "captures.json").write_bytes((json.dumps(self.records, indent=2) + "\n").encode("utf-8"))


def quote(a):
    return '"%s"' % a if (" " in a or a == "") else a


def build_history(r):
    r.git("init", "-q")
    r.git("config", "core.autocrlf", "false")
    files = {}
    for day, (message, changes) in enumerate(HISTORY, start=1):
        for rel, change in changes.items():
            if isinstance(change, list):          # edits of the version committed before
                for old, new in change:
                    if old not in files[rel]:
                        fail("history '%s': text not found in %s: %r" % (message, rel, old))
                    files[rel] = files[rel].replace(old, new, 1)
            else:
                files[rel] = change
            r.write(rel, files[rel])
        r.date("2026-11-%02dT10:00:00+00:00" % day)
        r.git("add", "-A")
        r.git("commit", "-q", "-m", message)
    return files


def apply(r, files, rel, edits):
    for old, new in edits:
        if old not in files[rel]:
            fail("edit: text not found in %s: %r" % (rel, old))
        files[rel] = files[rel].replace(old, new, 1)
    r.write(rel, files[rel])


def mcp_requests(calls):
    msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                        "clientInfo": {"name": "demo-client", "version": "1.0"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"}]
    for i, (tool, args) in enumerate(calls, start=2):
        msgs.append({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": tool, "arguments": args}})
    return "".join(json.dumps(m) + "\n" for m in msgs).encode("utf-8")


def steps(r, files):
    L = "ledgerful"
    r.date("2026-12-01T09:00:00+00:00")
    r.step("version", [L, "--version"])
    r.step("git-log", ["git", "log", "--format=%h %ad %s", "--date=short"])

    # Set up
    r.step("init", [L, "init"])
    # The rules stay untracked (.ledgerful/ is ignored): committed, they make
    # `architecture propose` answer CONTENT_DRIFT (see notes.md).
    for rel, text in RULES.items():
        r.write(rel, text)
    r.show("policy-file", ".ledgerful/policy.toml")
    r.show("architecture-file", ".ledgerful/architecture.toml")
    r.step("index", [L, "index", "--analyze-graph"])
    r.step("config-contracts", [L, "config", "set", 'contracts.spec_paths=["openapi.yaml"]'])
    r.step("index-contracts", [L, "index", "--contracts"])
    r.step("doctor", [L, "doctor"])

    # Get to know the code
    r.step("surfaces", [L, "surfaces"])
    r.step("hotspots", [L, "hotspots"])
    r.step("hotspots-explain", [L, "hotspots", "explain", "src/pricing.js"])
    r.step("search", [L, "search", "priceOrder"])
    r.step("search-regex", [L, "search", "--regex", "coupon.*Cents"])
    r.step("symbols", [L, "symbols", "--path", "src", "--pub"])
    r.step("endpoints", [L, "endpoints", "--auth"])
    r.step("ask-callers", [L, "ask", "what calls priceOrder"])
    r.step("ask-question", [L, "ask", "why is shipping free from 50.00"])
    r.step("tests", [L, "tests", "src/pricing.js"])
    r.step("dead-code", [L, "dead-code"])
    r.step("data-models", [L, "data-models", "list"])
    r.step("dependencies", [L, "dependencies", "list"], expect=1)
    r.step("security-boundaries", [L, "security", "boundaries"])
    r.step("ci", [L, "ci", "list"])
    r.step("graph-path", [L, "graph", "path", "--from", "createOrder", "--to", "roundCents"])
    r.step("graph-export", [L, "graph", "export", "--format", "graphml", "--entity", "priceOrder", "--depth", "1"])
    r.step("viz", [L, "viz", "--output", "graph.html"])
    if (r.project / "graph.html").exists():
        (r.project / "graph.html").replace(r.out / "graph.html")
    r.step("architecture-check", [L, "architecture", "check"])
    r.step("architecture-check-fail", [L, "architecture", "check", "--fail"], expect=1)
    r.step("architecture-check-json", [L, "architecture", "check", "--json"])
    r.step("index-full", [L, "index", "--full"])
    head = r.git("rev-parse", "HEAD")
    propose = [L, "architecture", "propose", "--from", "src/pricing.js", "--to", "src/routes/cart.js",
               "--kind", "fileCall", "--head", head]
    prepared = r.step("architecture-propose-prepare", propose)
    token = json.loads(prepared.stdout).get("observedContext", {}).get("token")
    if token:
        r.step("architecture-propose", propose + ["--context", token])
    elif not r.keep_going:
        fail("architecture propose gave no context token")
    r.step("baseline-create", [L, "baseline", "create", "before-change"])
    r.step("attest-baseline", [L, "change-evidence", "attest-baseline", "before-change", "--json"])

    # The change
    r.date("2026-12-02T09:00:00+00:00")
    r.step("ledger-start", [L, "ledger", "start", "src/pricing.js", "-c", "FEATURE", "-m",
                            "Judge free shipping on the subtotal after the coupon"])
    apply(r, files, "src/pricing.js", EDIT_BROKEN)
    apply(r, files, "test/pricing.test.js", EDIT_TEST)
    r.step("diff", ["git", "diff"])
    r.step("change-context", [L, "change-context"])
    r.step("change-context-json", [L, "change-context", "--json"])
    r.step("scan-impact", [L, "scan", "--impact"])
    r.step("endpoints-changed", [L, "endpoints", "--changed"])
    r.step("symbols-changed", [L, "symbols", "--changed"])
    r.step("impact-summary", [L, "impact", "--summary"])
    r.step("security-impact", [L, "security", "impact"])
    r.step("data-models-impact", [L, "data-models", "impact"])
    r.step("verify-plan", [L, "verify", "--scope", "fast", "--dry-run"])
    r.step("verify-fail", [L, "verify", "--scope", "fast"], expect=1)
    apply(r, files, "src/pricing.js", EDIT_FIXED)
    r.step("diff-fix", ["git", "diff", "--", "src/pricing.js"])
    r.step("verify-pass", [L, "verify", "--scope", "fast"])
    r.step("session", [L, "session"])

    # For coding agents
    requests = mcp_requests([("change_context", {}), ("endpoints_changed", {})])
    (r.out / "mcp-requests.jsonl").write_bytes(requests)
    r.step("mcp", [L, "mcp"], stdin=requests, shown="ledgerful mcp < ../mcp-requests.jsonl")

    # Record it
    r.git("add", "-A")
    r.step("ledger-commit", [L, "ledger", "commit", "--summary", "Free shipping is judged after the coupon",
                             "--reason", "A coupon could leave an order under 50.00 and still ship it free",
                             "--with-git"])
    r.date("2026-12-02T11:00:00+00:00")
    r.step("git-log-after", ["git", "log", "-3", "--format=%h %s"])
    # Review the commit (change-evidence needs HEAD to be the child of the baseline commit)
    r.step("index-after", [L, "index", "--full"])
    r.step("baseline-compare", [L, "baseline", "compare", "before-change"])
    r.step("review", [L, "review", "HEAD~1..HEAD"])
    r.step("review-json", [L, "review", "HEAD~1..HEAD", "--json"])
    r.step("scan-pr", [L, "scan", "--pr", "HEAD~1...HEAD", "--format", "text"])
    r.step("policy-check", [L, "policy", "check", "--pr", "HEAD~1...HEAD",
                            "--policy", ".ledgerful/policy.toml"])
    r.step("change-evidence-capture", [L, "verify", "--scope", "full", "--capture-change-evidence", "--json"])
    r.step("change-evidence-prepare", [L, "change-evidence", "prepare", "before-change", "--json"])
    # A decision, then the evidence for someone else
    r.step("ledger-start-adr", [L, "ledger", "start", "README.md", "-c", "ARCHITECTURE", "-m",
                                "Money is integer cents everywhere"])
    r.write("README.md", files["README.md"] + ADR_DOC)
    r.git("add", "-A")
    r.step("ledger-commit-adr", [L, "ledger", "commit", "--summary", "Keep money as integer cents",
                                 "--reason", "Floating point totals drifted by a cent; cents are exact",
                                 "--with-git"])
    r.step("adr-list", [L, "ledger", "adr", "list"])
    r.step("adr-export", [L, "ledger", "adr", "export"])
    adr = sorted((r.project / "docs" / "adr").glob("*.md")) if (r.project / "docs").exists() else []
    if adr:
        r.show("adr-file", adr[-1].relative_to(r.project).as_posix())
    r.step("ledger-status", [L, "ledger", "status", "--all"])
    r.step("status", [L, "status", "--compact"])
    r.step("ledger-search", [L, "ledger", "search", "shipping"])
    found = r.raw([str(r.exe), "ledger", "search", "shipping", "--json"])
    tx = json.loads(found.stdout)[0]["tx_id"]
    r.step("ledger-graph", [L, "ledger", "graph", tx])
    r.step("verify-signatures", [L, "verify", "--signatures"])
    r.step("verify-chain", [L, "verify", "--signatures", "--chain"])
    r.step("ledger-diagnose", [L, "ledger", "diagnose"])
    r.step("audit", [L, "audit"])

    r.step("export-evidence", [L, "export", "evidence", "--out", "../evidence.zip"])
    r.step("verify-export", [L, "verify", "--signatures", "--against-export", "../evidence.zip"])
    r.step("export-public", [L, "ledger", "export-public", "--output", "../public-bundle", "--sign"])
    r.step("export-head", [L, "export", "head", "--out", "../chain-head.json"])

    # The rest
    r.step("federate-export", [L, "federate", "export", "--dry-run"])
    r.step("federate-status", [L, "federate"])
    r.step("federate-scan", [L, "federate", "scan"])
    r.step("verify-health", [L, "verify", "--health"])
    r.step("hotspots-trend", [L, "hotspots", "trend"])
    r.step("hotspots-budget", [L, "hotspots", "budget"])
    r.step("gate-mode", [L, "gate", "mode"])
    r.step("config-verify", [L, "config", "verify"])
    r.step("timings", [L, "timings", "--top", "5"])
    r.step("sync-status", [L, "sync", "status"])
    r.step("configure", [L, "configure"])

    # The dashboard shows the last saved report: leave a clean, committed project behind.
    r.git("add", "-A")
    if r.git("status", "--porcelain"):
        r.git("commit", "-q", "-m", "Keep the exported decision")
    for args in (["index", "--full"], ["scan", "--impact"], ["verify", "--scope", "full"], ["doctor"]):
        p = r.raw([str(r.exe), *args])
        if p.returncode:
            fail("%s before the pictures exited %d" % (" ".join(args), p.returncode))


def check_no_keys(r):
    secrets = []
    for key in (r.out / "home").rglob("*"):
        if key.is_file() and ("private" in key.name or key.suffix == ".key"):
            data = key.read_bytes().strip()
            lines = [l for l in data.splitlines() if len(l) > 20 and not l.startswith(b"-----")]
            secrets += lines or [data]
            secrets += [data.hex().encode()] if len(data) <= 128 else []
    if not secrets:
        fail("no private key found under %s; the isolation of HOME did not hold" % (r.out / "home"))
    for f in list(r.captures.iterdir()) + [r.out / "captures.json"]:
        blob = f.read_bytes()
        if any(s in blob for s in secrets):
            fail("private key material in " + f.name)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--keep-going", action="store_true")
    a = ap.parse_args()
    exe, out = Path(a.exe).resolve(), Path(a.out).resolve()
    if not exe.is_file() or exe.stem != "ledgerful":
        fail("--exe must be a file named ledgerful or ledgerful.exe: %s" % exe)
    if out.exists():
        fail("--out must not exist yet: %s" % out)
    for tool in ("git", "node", "npm"):
        if not shutil.which(tool):
            fail(tool + " is not on PATH")
    out.mkdir(parents=True)
    r = Run(exe, out, a.keep_going)
    files = build_history(r)
    count = len(r.git("ls-files").splitlines()) + len(RULES)
    if count >= 25:
        fail("project has %d files, the limit is under 25" % count)
    steps(r, files)
    r.save()
    check_no_keys(r)
    for e in r.records:
        print(e["step"], e["exitCode"], (out / e["file"]).stat().st_size,
              (out / e["stderrFile"]).stat().st_size if "stderrFile" in e else 0)
    print("steps: %d, project files: %d" % (len(r.records), count))
    if r.unexpected:
        print("\n".join(r.unexpected))
        sys.exit(1)


if __name__ == "__main__":
    main()
