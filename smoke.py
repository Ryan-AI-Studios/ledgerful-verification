"""Compare protected stdin readback and direct file hashing on generated data."""

from contextlib import closing
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys


def load_reader():
    name = "expression_blake3_readback"
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def tool_custody(tool):
    runtime_root = Path("/usr")
    protected_parent = runtime_root / "lib"
    require(tool.parent.parent == protected_parent, "tool outside protected parent")
    paths = (Path("/"), runtime_root, protected_parent, tool.parent, tool)
    labels = ("root", "runtime-root", "parent", "tool-directory", "executable")
    for label, path in zip(labels, paths, strict=True):
        info = path.lstat()
        expected_type = stat.S_ISREG if path == tool else stat.S_ISDIR
        require(info.st_uid == 0 and info.st_gid == 0, f"{label} ownership differs")
        require(not info.st_mode & 0o022 and expected_type(info.st_mode), f"{label} type or permissions differ")
    require(not os.access(tool, os.W_OK), "unprivileged user can write the tool")
    require(not os.statvfs(tool).f_flag & os.ST_NOEXEC and os.access(tool, os.X_OK),
            "protected tool is on a non-executable path")
    return True


def create_fixture(path):
    with closing(sqlite3.connect(path)) as db:
        require(db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",), "WAL mode unavailable")
        db.execute("CREATE TABLE observation (label TEXT PRIMARY KEY, value INTEGER NOT NULL)")
        db.executemany("INSERT INTO observation VALUES (?, ?)", (("alpha", 5), ("beta", 8)))
        db.commit()
        require(db.execute("PRAGMA main.wal_checkpoint(TRUNCATE)").fetchone() == (0, 0, 0), "checkpoint failed")
    for suffix in ("-wal", "-shm", "-journal"):
        require(not path.with_name(path.name + suffix).exists(), "unexpected SQLite sidecar")


def main(work, tool):
    require(os.geteuid() != 0 and tool_custody(tool), "invalid unprivileged tool custody")
    reader = load_reader()
    path = work / "generated.db"
    create_fixture(path)
    raw = path.read_bytes()
    output = reader.read_index_blake3(raw, tool=tool, protected_checkpoint=tool_custody)
    direct = subprocess.run(
        (str(tool), "--no-names", str(path)), cwd=tool.parent, env={"LC_ALL": "C"},
        stdin=subprocess.DEVNULL, capture_output=True, timeout=20, check=True,
    )
    require(not direct.stderr and direct.stdout == (output.blake3 + "\n").encode("ascii"), "file and stdin digests differ")
    require(output.size == len(raw) and output.physical_sha256 == sha256(raw).hexdigest()
            and path.read_bytes() == raw and tool_custody(tool), "captured bytes or custody changed")
    result = {
        "schema": "generated-sqlite-blake3-readback-v1",
        "run": int(os.environ["GITHUB_RUN_ID"]),
        "attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
        "source": os.environ["GITHUB_SHA"],
        "sqlite": sqlite3.sqlite_version,
        "bytes": output.size,
        "physical_sha256": output.physical_sha256,
        "blake3": output.blake3,
        "tool_sha256": output.tool_sha256,
        "known_answers": ["empty", "abc"],
        "file_and_stdin_match": True,
    }
    with Path("proof-result.json").open("x", encoding="ascii", newline="\n") as summary:
        summary.write(json.dumps(result, sort_keys=True) + "\n")


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))
