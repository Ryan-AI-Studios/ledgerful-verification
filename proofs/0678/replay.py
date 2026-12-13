"""Offline black-box check. No builds. Requires Python 3, Git, rg and a trusted CLI."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

PINNED_HEAD = "b2ec44c2303ce09ed75536071325e60c42cd7b0c"
PINNED_CONTROLS = (
    ("query_scoped_test_files", 6, ("docs/verify-performance.md", 39)),
    ("LEDGERFUL_STATE_DIR", 74, ("CHANGELOG.md", 134)),
)


def command(repo, env, *argv):
    return subprocess.run(argv, cwd=repo, env=env, capture_output=True,
                          timeout=90, check=True).stdout.decode("utf-8")


def pinned_replay(repo, env, exe, expectation):
    def run(*argv):
        return command(repo, env, *argv)

    status_args = ("git", "status", "--porcelain=v1", "--untracked-files=all")
    if run("git", "rev-parse", "--show-prefix").strip():
        raise SystemExit("Use the pinned checkout root")
    if run("git", "rev-parse", "HEAD").strip() != PINNED_HEAD or run(*status_args).strip():
        raise SystemExit(f"Pinned replay requires a clean checkout at {PINNED_HEAD}")
    print(PINNED_HEAD, run(str(exe), "--version").strip(), run("rg", "--version").splitlines()[0])
    for pattern, count, affected_miss in PINNED_CONTROLS:
        ref = run("rg", "-n", "--no-heading", "--with-filename", "--path-separator", "/", pattern, ".")
        pairs = set()
        for row in ref.splitlines():
            path, line, _ = row.split(":", 2)
            pairs.add((path.removeprefix("./"), int(line)))
        hit_data = json.loads(run(str(exe), "search", "--regex", "--json", "--limit", "10000", pattern))
        hits = hit_data["results"]
        hit_pairs = {(h["path"].replace("\\", "/").removeprefix("./"), h["line"]) for h in hits}
        missing = pairs - hit_pairs
        extra = hit_pairs - pairs
        print(json.dumps({"pattern": pattern, "reference": sorted(pairs), "ledgerful": sorted(hit_pairs),
                          "missing": sorted(missing), "extra": sorted(extra),
                          "truncated": hit_data["truncated"]}))
        expected_missing = {affected_miss} if expectation == "affected" else set()
        if (len(pairs) != count or affected_miss not in pairs or missing != expected_missing or extra
                or hit_data["schemaVersion"] != 1 or hit_data["mode"] != "regex"
                or hit_data["truncated"] is not False
                or hit_data["resultCount"] != len(hits) or len(hit_pairs) != len(hits)):
            raise SystemExit(f"Pinned replay did not match the {expectation} control for {pattern}")
    if run(*status_args).strip() or run("git", "rev-parse", "HEAD").strip() != PINNED_HEAD:
        raise SystemExit("Pinned checkout changed during replay")
    print("PASS pinned", expectation)


parser = argparse.ArgumentParser()
parser.add_argument("binary", help="absolute executable path or ledgerful for PATH resolution")
parser.add_argument("--expect", required=True, choices=["affected", "fixed"])
parser.add_argument("--pinned-checkout", type=Path, help="clean checkout of the two original omissions")
args = parser.parse_args()
exe = Path(shutil.which(args.binary) or args.binary).resolve(strict=True)
digest = hashlib.sha256()
with exe.open("rb") as binary:
    for chunk in iter(lambda: binary.read(1024 * 1024), b""):
        digest.update(chunk)
print(exe, digest.hexdigest())
env = {k: v for k, v in os.environ.items()
       if not k.upper().startswith(("LEDGERFUL_", "GIT_", "RIPGREP_"))}
token = "LfLongProbe"
lines = []
for size, start, pad in [(999, True, "a"), (1000, False, "a"), (1001, True, "a"),
                         (1001, False, "a"), (1000, True, "é"), (1001, True, "é"),
                         (5350, False, "a")]:
    count, extra = divmod(size - len(token) - 4, len(pad.encode()))
    fill = pad * count + "b" * extra
    line = "// " + (token + " " + fill if start else fill + " " + token)
    if len(line.encode()) != size:
        raise ValueError("wrong fixture size")
    lines.append(line)
with tempfile.TemporaryDirectory(prefix="lf0678-check-") as tmp:
    base = Path(tmp)
    repo = base / "repo"
    repo.mkdir()
    (base / "state" / "state").mkdir(parents=True)
    env.update(LEDGERFUL_STATE_DIR=str(base / "state"),
               LEDGERFUL_CONFIG_HOME=str(base / "config"),
               LEDGERFUL_NO_NETWORK="1", LEDGERFUL_NON_INTERACTIVE="1",
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               RAYON_NUM_THREADS="2")

    if args.pinned_checkout:
        pinned_replay(args.pinned_checkout.resolve(strict=True), env, exe, args.expect)
        raise SystemExit(0)

    def run(*argv):
        return command(repo, env, *argv)

    print(run(str(exe), "--version").strip(), run("rg", "--version").splitlines()[0])
    run("git", "init", "--quiet")
    names = ("sample.rs", "notes.md")
    for name in names:
        (repo / name).write_bytes(("\r\n".join(lines) + "\r\n").encode())
    (repo / "lib.rs").write_bytes(
        b"pub fn AloneLongTarget() { /*" + b"x" * 1200 + b"*/ }\nfn short_control() {}\n")
    run("git", "add", *names, "lib.rs")
    ref = run("rg", "--no-config", "-n", "-H", "-o", "-F", token, *names)
    expected = {(p, i) for p in names for i in range(1, 8)}
    if set(ref.splitlines()) != {f"{p}:{i}:{token}" for p, i in expected}:
        raise ValueError("ripgrep control failed")
    affected = args.expect == "affected"
    failures = []
    for query, flags in [(token, ["--regex"]), (token, []), (token, ["--hybrid"]),
                         ("AloneLongTarget", ["--regex"]), ("short_control", ["--regex"])]:
        data = json.loads(run(str(exe), "search", query, "--json", "--limit", "100", *flags))
        hits = data["results"]
        pairs = {(h["path"], h.get("line")) for h in hits}
        print(query, flags, data["mode"], "count", len(hits), "truncated", data["truncated"],
              sorted(pairs))
        want = expected
        if query == token and affected:
            want = {(p, i) for p, i in expected if i in (1, 2, 5)}
        if query == "AloneLongTarget":
            want = set() if affected else {("lib.rs", 1)}
        if query == "short_control":
            want = {("lib.rs", 2)}
        check_preview = "--regex" in flags or (not affected and query == token)
        lost_late_marker = (not affected and query == token
                            and any(h["line"] == 7 and not h["content"].startswith("…") for h in hits))
        if (pairs != want or len(hits) != len(want) or data["resultCount"] != len(hits)
                or data["truncated"] is not False or data["schemaVersion"] != 1
                or data["mode"] != ("regex" if "--regex" in flags else "hybrid")
                or lost_late_marker or (check_preview and any(h["kind"] != "regex_match" or
                    query not in h["content"] or len(h["content"].encode()) > 1000 for h in hits))):
            failures.append((query, flags))
    if failures:
        raise SystemExit(f"Unexpected results for {args.expect}: {failures}")
    print("PASS", args.expect)
