"""Load one reviewed generated proof in a clean, hosted root process."""

import argparse
from contextlib import ExitStack
from dataclasses import asdict
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time

MAX_FILE = 4 * 1024 * 1024
MAX_TOTAL = 8 * 1024 * 1024
SCHEMA = "ledgerful-0550-native-install-v1"
UNIT = "ledgerful-0550-generated-index.service"
CGROUP = Path("/sys/fs/cgroup/system.slice") / UNIT


class BootstrapError(RuntimeError):
    pass


def _require(condition, message):
    if not condition:
        raise BootstrapError(message)


def _unique(pairs):
    values = {}
    for name, value in pairs:
        _require(name not in values, "duplicate bootstrap field")
        values[name] = value
    return values


def _path_parts(value):
    _require(type(value) is str, "non-text bootstrap path")
    path = PurePosixPath(value)
    _require(path.as_posix() == value and 0 < len(path.parts) <= 8
             and all(re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", part) and part not in (".", "..")
                     for part in path.parts), "unsafe bootstrap path")
    return path.parts


def _dir_flags():
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _read_at(root_fd, parts, limit):
    with ExitStack() as held:
        parent = root_fd
        for name in parts[:-1]:
            parent = os.open(name, _dir_flags(), dir_fd=parent)
            held.callback(os.close, parent)
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(parts[-1], flags, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            _require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit,
                     "bootstrap source has invalid type or length")
            data = stream.read(limit + 1)
            _require(len(data) == info.st_size, "bootstrap source length changed")
            return data


def _records(manifest, digest):
    _require(type(manifest) is bytes and 0 < len(manifest) <= 32768
             and sha256(manifest).hexdigest() == digest, "unreviewed bootstrap closure")
    spec = json.loads(manifest.decode("ascii"), object_pairs_hook=_unique)
    _require(type(spec) is dict and set(spec) == {"schema", "files"} and spec["schema"] == SCHEMA
             and type(spec["files"]) is dict and 0 < len(spec["files"]) <= 64,
             "invalid bootstrap closure roster")
    total = 0
    result = []
    for target, entry in spec["files"].items():
        destination = _path_parts(target)
        _require(type(entry) is dict and set(entry) == {"source", "bytes", "sha256"}
                 and type(entry["bytes"]) is int and 0 < entry["bytes"] <= MAX_FILE
                 and type(entry["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]),
                 "invalid bootstrap member pin")
        source = _path_parts(entry["source"])
        _require(source[0] == "assay" and len(source) >= 2, "bootstrap source outside assay")
        total += entry["bytes"]
        result.append((destination, source, entry["bytes"], entry["sha256"]))
    _require(total <= MAX_TOTAL, "bootstrap closure exceeds total byte bound")
    return result


def _stage_imports(source_fd, temporary, manifest, digest):
    for destination, source, size, expected in _records(manifest, digest):
        data = _read_at(source_fd, source, size)
        _require(len(data) == size and sha256(data).hexdigest() == expected,
                 "bootstrap member digest differs from the reviewed roster")
        output = temporary.joinpath(*destination)
        output.parent.mkdir(mode=0o700, exist_ok=True, parents=True)
        with output.open("xb") as file:
            _require(file.write(data) == size, "short bootstrap write")
            os.fchmod(file.fileno(), 0o400)


def _wait_for_failure_settlement(helper_pid):
    # Retain launcher resources until the fixed service has stopped. The
    # hosted job watchdog still owns termination if the manager is lost.
    deadline = time.monotonic() + 179
    helper_settled = helper_pid is None
    while time.monotonic() < deadline:
        if not helper_settled:
            try:
                helper_settled = os.waitpid(helper_pid, os.WNOHANG)[0] == helper_pid
            except ChildProcessError:
                helper_settled = True
            except InterruptedError:
                pass
        try:
            state = subprocess.run(
                ["/usr/bin/systemctl", "--system", "--no-pager", "--property=ActiveState",
                 "--property=MainPID", "--property=ControlPID", "show", UNIT],
                timeout=3, stdin=subprocess.DEVNULL, capture_output=True, check=False,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            )
            values = state.stdout.splitlines()
            if (helper_settled and len(values) == 3 and b"MainPID=0" in values and b"ControlPID=0" in values
                    and (b"ActiveState=inactive" in values or b"ActiveState=failed" in values)
                    and not os.path.lexists(CGROUP)):
                return
        except (OSError, subprocess.SubprocessError):
            pass
        time.sleep(0.1)
    while True:
        signal.pause()


def _public_summary_bytes(proof):
    # The caller verifies the original journal identity before this projection.
    payload = {
        "schema": "ledgerful-0550-protected-index-summary-v1",
        "source_head": proof.source_head,
        "source_tree": proof.source_tree,
        "indexed_head": proof.indexed_head,
        "db_bytes": proof.db_bytes,
        "db_sha256": proof.db_sha256,
        "symbols": [asdict(row) for row in proof.symbols],
        "wal_header_normalized": proof.wal_header_normalized,
    }
    encoded = (json.dumps(payload, ensure_ascii=True, separators=(",", ":"), sort_keys=True) + "\n").encode("ascii")
    _require(len(encoded) <= 4096, "generated proof exceeds public summary byte bound")
    return encoded


def main():
    _require(sys.platform == "linux" and sys.flags.isolated and sys.flags.no_site
             and sys.flags.dont_write_bytecode and os.getresuid() == os.getresgid() == (0, 0, 0)
             and set(os.environ) <= {"PATH", "LC_ALL", "LANG", "TZ"},
             "bootstrap requires an isolated, clean hosted root interpreter")
    parser = argparse.ArgumentParser()
    for name in ("source-root", "input-root", "closure-sha256", "provider-sha256", "provenance-sha256",
                 "source-sha", "source-tree", "image-version"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    with ExitStack() as custody:
        source_fd = os.open(args.source_root, _dir_flags())
        custody.callback(os.close, source_fd)
        input_fd = os.open(args.input_root, _dir_flags())
        custody.callback(os.close, input_fd)
        manifest = _read_at(source_fd, ("assay", "source-closure.json"), 32768)
        temporary = Path(custody.enter_context(tempfile.TemporaryDirectory(prefix="ledgerful-0550-import-", dir="/run")))
        _stage_imports(source_fd, temporary, manifest, args.closure_sha256)
        sys.path.insert(0, str(temporary / "host"))
        from assay.host_entry import run_host
        from assay.namespace_release import ReleaseHelperUnsettled

        try:
            proof = run_host(
                source_fd=source_fd, input_fd=input_fd, source_manifest=manifest,
                source_manifest_sha256=args.closure_sha256, provider_sha256=args.provider_sha256,
                provenance_sha256=args.provenance_sha256, source_sha=args.source_sha,
                source_tree=args.source_tree, image_version=args.image_version, custody=custody,
            )
        except BaseException as error:
            sys.stderr.write("Protected generated index refused. Waiting for manager settlement.\n")
            helper_pid = error.pid if isinstance(error, ReleaseHelperUnsettled) else None
            _wait_for_failure_settlement(helper_pid)
            raise SystemExit(1) from None
        sys.stdout.buffer.write(_public_summary_bytes(proof))


if __name__ == "__main__":
    main()
