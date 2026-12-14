"""Acquire, authenticate and independently read original Rust publisher archives."""

from hashlib import sha256
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile
from time import monotonic
import tomllib

from archive_reader import (
    CHUNK, MAX_ARCHIVE, ROLES, TARGET, VERSION, archive_name, canonical, need, read_seekable,
)


HOST = "static.rust-lang.org"
DATE = "2026-09-03"
DIST = f"/dist/{DATE}/"
MANIFEST = DIST + f"channel-rust-{VERSION}.toml"
KEY = "/rust-key.gpg.ascii"
METADATA = {
    MANIFEST: (2_500_000, "a7c8774a5fd8441c997d94c029776cbc5eb111e9d72ab5d256fa69866644347e"),
    MANIFEST + ".asc": (16_384, "a9fed69b47daaaf29a6207af9df13aedb66d502ab0acc4ea557602edf87fd1aa"),
    KEY: (65_536, "e54b09a439647e006b4831eec9785cbaaf3e07ab371c3a6ee6a68e1bdb9fbc6b"),
}
SIGNER = "108F66205EAEB0AAA8DD5E1C85AB96E6FA1BE5FE"
ARCHIVE_HASHES = {
    "cargo": "ea1de9f9e23107d97ee2b41a72c552f34064a593da503789218387aee59f3ba4",
    "rustc": "e974f036b28565f37c0f3bd92ddefa809bee16c04f9dcf07b9ed96e05aaaf7c4",
    "rust-std": "fa3ff450172a16c026944030230c5069947af93c728d9179971d44e5e0cfb561",
}
ARCHIVE_PATHS = {DIST + archive_name(role): ARCHIVE_HASHES[role] for role in ROLES}
PKG_VERSION = {"cargo": "0.99.0 (797e8a9bc 2026-08-05)", "rustc": "1.98.1 (48a229cea 2026-09-01)",
               "rust-std": "1.98.1 (48a229cea 2026-09-01)"}
BINARIES = {"rust/bin/cargo": "da77c8b33849312255ccde3179198ada4c8deb370488d050286146b1d1b27e14",
            "rust/bin/rustc": "859254978c0a0402c32f949f6de0d99aee73be8d15f45aac00ae1448aac51e74"}


REPO = "Ryan-AI-Studios/ledgerful-verification"
REPO_ID = 1493979590
OWNER = 156494218
BRANCH = "proof/0550-independent-rust-archive-v1"
REF = f"refs/heads/{BRANCH}"
WORKFLOW = ".github/workflows/0550-independent-rust-archive.yml"
OUTPUT = "0550-independent-rust-archive"
SCHEMA = "ledgerful-0550-independent-rust-archive-v1"
PRODUCER = {"run_id": 49363539782, "run_attempt": 1, "job_id": 151916880342, "artifact_id": 16795534146,
            "commit": "c0f22a8fc58453c9d1eb4400ce502abf04aa535f", "tree": "1b234ed09454722e72fee70cdbd221a9c41f00d2",
            "zip_sha256": "b7af189b410d3e1501a360f0a7389bff268e59577abc293e69f681656a6e9a80",
            "receipt_sha256": "dadb54ca7a3155081a50838275a5b57df0fd0b0860c7441ac71b7ae78aa26995"}
# Independently verified receipt commitments, compared only after fresh publisher readback.
COMPARISON = {
    "cargo": (11662108, 68, "e7df4c877743bc4bb54fdd3bfd00af45313c5cd620ebf3f4e04080585533d090", 44,
              "28de9c1f7cd2002ea1aa2924af70e57baf04cbd93483bff8b4825a0484422e86"),
    "rustc": (79727616, 69, "54167a4cdf245e218e7f8eac3e0e041c11343a6014406a17379cb0b809e758c5", 40,
              "c5d2e719770a21748528d0446c461682ef8a39e7565e7a516061f3cfc5a466ab"),
    "rust-std": (30715684, 81, "d854a9928eb90131da9423f1a7f5be9239b28698af1498b335341b65700c18a8", 62,
                 "c489ea95ee82d6d3bd9ed310c08bfb81ac0e37a2d731a55212d55b5040a9eff2"),
}
COMPARISON_FIELDS = ("archive_bytes", "member_count", "member_roster_sha256", "staged_files", "projected_rows_sha256")
DECIMAL = re.compile(r"[1-9][0-9]{0,19}", re.ASCII)
SHA1 = re.compile(r"[0-9a-f]{40}", re.ASCII)
FINGERPRINT = re.compile(rb"[A-F0-9]{40}")


def download(path, output, deadline, *, connect=HTTPSConnection):
    need(path in METADATA or path in ARCHIVE_PATHS)
    limit, expected = METADATA[path] if path in METADATA else (MAX_ARCHIVE, ARCHIVE_PATHS[path])
    remaining = deadline - monotonic()
    need(remaining > 0)
    connection = connect(HOST, timeout=min(15, remaining))
    try:
        connection.request("GET", path, headers={"Accept-Encoding": "identity", "User-Agent": "Ledgerful-Rust-readback"})
        with connection.getresponse() as response:
            need(type(response.status) is int and response.status == 200)
            lengths = response.headers.get_all("Content-Length", [])
            need(response.headers.get_all("Content-Encoding", []) in ([], ["identity"])
                 and len(lengths) <= 1 and (not lengths or DECIMAL.fullmatch(lengths[0]) and int(lengths[0]) <= limit))
            digest = sha256()
            size = 0
            while True:
                need(monotonic() < deadline)
                block = response.read1(min(CHUNK, limit - size + 1))
                if not block:
                    break
                size += len(block)
                need(size <= limit and output.write(block) == len(block))
                digest.update(block)
            need(size > 0 and (not lengths or size == int(lengths[0])) and digest.hexdigest() == expected)
    finally:
        connection.close()


def verify_channel_manifest(raw):
    need(sha256(raw).hexdigest() == METADATA[MANIFEST][1])
    channel = tomllib.loads(raw.decode("utf-8"))
    need(channel["manifest-version"] == "2" and channel["date"] == DATE
         and channel["profiles"]["minimal"] == ["rustc", "cargo", "rust-std", "rust-mingw"])
    for role in ROLES:
        package = channel["pkg"][role]
        target = package["target"][TARGET]
        need(package["version"] == PKG_VERSION[role] and target["available"] is True
             and target["xz_url"] == f"https://{HOST}{DIST}{archive_name(role)}"
             and target["xz_hash"] == ARCHIVE_HASHES[role])


def run_tool(argv, env, deadline):
    remain = deadline - monotonic()
    need(remain > 0)
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env=env, check=False, timeout=min(30, remain))
    need(result.returncode == 0 and len(result.stdout) <= 16_384)
    return result.stdout


def check_gpg_status(output):
    rejected = {b"BADSIG", b"EXPSIG", b"EXPKEYSIG", b"REVKEYSIG", b"ERRSIG", b"NO_PUBKEY", b"KEYREVOKED",
                b"KEYEXPIRED", b"SIGEXPIRED", b"FAILURE", b"ERROR", b"NODATA"}
    primary = []
    need(type(output) is bytes and 0 < len(output) <= 16_384)
    for row in output.splitlines():
        fields = row.split()
        need(len(fields) >= 2 and fields[0] == b"[GNUPG:]" and fields[1] not in rejected)
        if fields[1] == b"VALIDSIG":
            need(len(fields) in (11, 12) and FINGERPRINT.fullmatch(fields[2]) and FINGERPRINT.fullmatch(fields[-1] if len(fields) == 12 else fields[2]))
            primary.append(fields[-1] if len(fields) == 12 else fields[2])
    need(primary == [SIGNER.encode("ascii")])


def acquire_signed_channel(scratch, env, deadline):
    local_files = (scratch / "manifest", scratch / "signature", scratch / "public-key")
    for path, local in zip(METADATA, local_files, strict=True):
        with local.open("xb") as stream:
            download(path, stream, deadline)
    manifest, detached, key = map(str, local_files)
    home = scratch / "gnupg"
    home.mkdir(mode=0o700)
    gpg = ("/usr/bin/gpg", "--no-options", "--homedir", str(home), "--batch", "--no-tty",
           "--no-auto-key-retrieve", "--no-auto-key-locate")
    run_tool((*gpg, "--import", key), env, deadline)
    status = run_tool((*gpg, "--status-fd", "1", "--verify", detached, manifest), env, deadline)
    check_gpg_status(status)
    verify_channel_manifest(local_files[0].read_bytes())


def source_identity(env, event, raw_commit):
    fixed = {"GITHUB_EVENT_NAME": "push", "GITHUB_REPOSITORY": REPO, "GITHUB_ACTOR_ID": str(OWNER),
             "GITHUB_REPOSITORY_ID": str(REPO_ID), "GITHUB_REPOSITORY_OWNER_ID": str(OWNER),
             "GITHUB_RUN_ATTEMPT": "1", "GITHUB_REF": REF, "GITHUB_ACTIONS": "true",
             "GITHUB_WORKFLOW_REF": f"{REPO}/{WORKFLOW}@{REF}", "RUNNER_OS": "Linux",
             "RUNNER_ARCH": "X64", "RUNNER_ENVIRONMENT": "github-hosted"}
    need(all(env.get(field) == value for field, value in fixed.items()))
    commit, run_id = env["GITHUB_SHA"], env["GITHUB_RUN_ID"]
    need(SHA1.fullmatch(commit) and DECIMAL.fullmatch(run_id) and env["GITHUB_WORKFLOW_SHA"] == commit
         and commit != PRODUCER["commit"] and int(run_id) != PRODUCER["run_id"])
    repository = event["repository"]
    need(event["ref"] == REF and event["before"] == "0" * 40 and event["after"] == commit
         and event["created"] is True and event["forced"] is False and event["deleted"] is False
         and type(repository["id"]) is int and repository["id"] == REPO_ID and repository["full_name"] == REPO
         and repository["private"] is False and type(repository["owner"]["id"]) is int
         and repository["owner"]["id"] == OWNER and type(event["sender"]["id"]) is int and event["sender"]["id"] == OWNER)
    headers, separation, _ = raw_commit.partition(b"\n\n")
    headers = headers.splitlines()
    need(separation and headers and headers[0].startswith(b"tree ") and not any(x.startswith(b"parent ") for x in headers))
    tree = headers[0][5:].decode("ascii")
    need(SHA1.fullmatch(tree) and tree != PRODUCER["tree"])
    return {"repository": REPO, "repository_id": REPO_ID, "owner_id": OWNER, "actor_id": OWNER,
            "branch": BRANCH, "workflow": WORKFLOW, "commit": commit, "tree": tree,
            "run_id": int(run_id), "run_attempt": 1, "runner_label": "ubuntu-24.04"}


def _identity(stream):
    info = os.fstat(stream.fileno())
    need(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) & 0o077 == 0)
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def verify_comparison(observations, stage_files):
    need(tuple(item["role"] for item in observations) == ROLES)
    for item in observations:
        role = item["role"]
        need(item["name"] == archive_name(role) and item["archive_sha256"] == ARCHIVE_HASHES[role]
             and tuple(item[field] for field in COMPARISON_FIELDS) == COMPARISON[role])
    by_path = {item["path"]: item for item in stage_files}
    need(len(by_path) == len(stage_files) and len(by_path) == sum(item["staged_files"] for item in observations))
    for path, digest in BINARIES.items():
        item = by_path[path]
        need(item["sha256"] == digest and item["executable"] is True and item["size"] > 0)


def main():
    stage = "host and original source"
    deadline = monotonic() + 720
    try:
        os.umask(0o077)
        runner = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
        need(runner.is_dir())
        with TemporaryDirectory(dir=runner, prefix="0550-independent-rust-") as temporary:
            scratch = Path(temporary)
            home = scratch / "home"
            home.mkdir(mode=0o700)
            env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
            git_env = {**env, "GIT_CONFIG_NOSYSTEM": "1", "GIT_NO_REPLACE_OBJECTS": "1"}
            git = ("/usr/bin/git", "-C", os.environ["GITHUB_WORKSPACE"])
            head = run_tool((*git, "rev-parse", "--verify", "HEAD"), git_env, deadline)
            need(head == (os.environ["GITHUB_SHA"] + "\n").encode("ascii"))
            commit = run_tool((*git, "cat-file", "commit", "HEAD"), git_env, deadline)
            with Path(os.environ["GITHUB_EVENT_PATH"]).open("rb") as payload:
                event = payload.read(CHUNK + 1)
            need(0 < len(event) <= CHUNK)
            source = source_identity(os.environ, json.loads(event), commit)
            stage = "Rust signed channel"
            acquire_signed_channel(scratch, env, deadline)
            observations, staged = [], []
            for role in ROLES:
                stage = f"{role} publisher archive"
                with TemporaryFile(dir=scratch, mode="w+b") as stream:
                    download(DIST + archive_name(role), stream, deadline)
                    stream.flush()
                    before = _identity(stream)
                    row, files = read_seekable(role, stream, ARCHIVE_HASHES[role], lambda: need(monotonic() < deadline))
                    need(_identity(stream) == before and row["archive_bytes"] == before[2])
                observations.append(row)
                staged.extend(files)
            stage = "original archive receipt comparison"
            verify_comparison(observations, staged)
            result = {"schema": SCHEMA, "source": source, "producer": PRODUCER,
                      "rust": {"version": VERSION, "target": TARGET, "date": DATE, "primary_fingerprint": SIGNER,
                               "manifest_sha256": METADATA[MANIFEST][1], "signature_sha256": METADATA[MANIFEST + ".asc"][1],
                               "key_sha256": METADATA[KEY][1]}, "archives": observations}
        stage = "canonical generated receipt"
        receipt = canonical(result) + b"\n"
        need(0 < len(receipt) <= 16_384 and monotonic() < deadline)
        directory = runner / OUTPUT
        directory.mkdir(mode=0o700)
        with (directory / "rust-archive-readback.json").open("xb") as file:
            need(file.write(receipt) == len(receipt))
        print("Three independently read Rust archives match the original publisher receipt.")
        return 0
    except Exception:
        print(f"Independent Rust archive readback refused at {stage}.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
