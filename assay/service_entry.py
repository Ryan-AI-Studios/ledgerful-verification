"""Fixed systemd entry for the generated index proof."""

from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys

INSTALL_ROOT = Path("/run/ledgerful-0550-code")
MANIFEST = "closure.json"
SCHEMA = "ledgerful-0550-native-closure-v1"
RESULT_PREFIX = b"LF0550-RESULT-v1 "
MAX_CLOSURE_FILE = 4 * 1024 * 1024


class EntryError(RuntimeError):
    pass


def _require(condition, message):
    if not condition:
        raise EntryError(message)


def _unique(pairs):
    value = {}
    for key, item in pairs:
        _require(key not in value, "duplicate closure field")
        value[key] = item
    return value


def _manifest_files(raw):
    manifest = json.loads(raw.decode("ascii"), object_pairs_hook=_unique)
    _require(type(manifest) is dict and set(manifest) == {"schema", "files"}
             and manifest["schema"] == SCHEMA, "invalid closure manifest")
    files = manifest["files"]
    _require(type(files) is dict and 0 < len(files) <= 64
             and "service_entry.py" in files and MANIFEST not in files, "invalid closure roster")
    for name, item in files.items():
        parts = PurePosixPath(name).parts
        _require(0 < len(parts) <= 6 and PurePosixPath(name).as_posix() == name
                 and all(re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", part) and part not in (".", "..")
                         for part in parts)
                 and type(item) is dict and set(item) == {"bytes", "sha256"}
                 and type(item["bytes"]) is int and 0 < item["bytes"] <= MAX_CLOSURE_FILE
                 and type(item["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", item["sha256"]),
                 "invalid closure pin")
    return files


def _read_file(path, maximum):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                 and info.st_uid == info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o444
                 and 0 < info.st_size <= maximum, "unprotected installed closure file")
        data = file.read(maximum + 1)
        named = path.lstat()
        _require(len(data) == info.st_size and os.path.samestat(info, named)
                 and (info.st_mode, info.st_mtime_ns, info.st_ctime_ns)
                 == (named.st_mode, named.st_mtime_ns, named.st_ctime_ns),
                 "installed closure file changed")
        return data


def _walk_error(error):
    raise EntryError("could not inspect the installed closure") from error


def verify_installed_closure(expected_sha256):
    """Verify the complete read-only import tree before extending sys.path."""
    _require(re.fullmatch(r"[0-9a-f]{64}", expected_sha256), "invalid closure manifest hash")
    for directory in (Path("/run"), INSTALL_ROOT):
        info = directory.lstat()
        _require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                 and not info.st_mode & 0o022, "unprotected closure parent directory")
    root_info = INSTALL_ROOT.lstat()
    _require(os.statvfs(INSTALL_ROOT).f_flag & os.ST_RDONLY, "installed closure is writable")
    raw = _read_file(INSTALL_ROOT / MANIFEST, 16 * 1024)
    _require(hashlib.sha256(raw).hexdigest() == expected_sha256, "closure manifest hash differs")
    files = _manifest_files(raw)
    allowed_dirs = {str(parent) for name in files for parent in PurePosixPath(name).parents}
    visited = set()
    for directory, subdirectories, members in os.walk(INSTALL_ROOT, onerror=_walk_error, followlinks=False):
        base = Path(directory)
        for child in subdirectories:
            child_path = base / child
            info = child_path.lstat()
            _require(child_path.relative_to(INSTALL_ROOT).as_posix() in allowed_dirs
                     and stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                     and not info.st_mode & 0o022 and info.st_dev == root_info.st_dev
                     and os.statvfs(child_path).f_flag & os.ST_RDONLY, "unexpected closure directory")
        for member in members:
            path = base / member
            relative = path.relative_to(INSTALL_ROOT).as_posix()
            _require(relative == MANIFEST or relative in files, "unexpected installed closure file")
            if relative != MANIFEST:
                pin = files[relative]
                data = _read_file(path, pin["bytes"])
                _require(path.lstat().st_dev == root_info.st_dev and len(data) == pin["bytes"]
                         and hashlib.sha256(data).hexdigest() == pin["sha256"],
                         "installed closure file hash differs")
                visited.add(relative)
    _require(visited == files.keys(), "installed closure is missing an exact file")


def _emit_result(result):
    summary = {
        "schema": "ledgerful-0550-protected-index-result-v1",
        "source_head": result.expected_source_head,
        "source_tree": result.expected_source_tree,
        "indexed_head": result.indexed_head,
        "db_bytes": result.ledger_db_bytes,
        "db_sha256": result.ledger_db_sha256,
        "symbols": [[row.file_path, row.qualified_name, row.symbol_name, row.symbol_kind]
                    for row in result.symbols],
        "wal_header_normalized": result.wal_header_normalized,
    }
    raw = RESULT_PREFIX + json.dumps(summary, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"
    _require(len(raw) <= 2048 and os.write(1, raw) == len(raw), "bounded result could not be written")


def main():
    _require(sys.platform == "linux" and sys.flags.isolated and sys.flags.no_site
             and sys.flags.dont_write_bytecode and Path(__file__) == INSTALL_ROOT / "service_entry.py"
             and os.getresuid() == os.getresgid() == (0, 0, 0), "unexpected service entry")
    verify_installed_closure(os.environ["LF0550_CLOSURE_SHA256"])
    sys.path.insert(0, str(INSTALL_ROOT / "host"))
    from assay.pinned_runtime import verify_live_runtime

    with ExitStack() as native_runtime:
        verify_live_runtime(native_runtime, expected_image_version=os.environ["LF0550_IMAGE_VERSION"])
        from assay.protected_service import run_protected_service
        from assay.service_inputs import prepare_index

        result = run_protected_service(
            launcher_pid=int(os.environ["LF0550_LAUNCHER_PID"]),
            source_sha=os.environ["LF0550_SOURCE_SHA"], source_tree=os.environ["LF0550_SOURCE_TREE"],
            prepare_index=prepare_index,
        )
        _emit_result(result)


if __name__ == "__main__":
    main()
