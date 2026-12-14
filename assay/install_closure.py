"""Stage the reviewed code and fixture files on a fresh root tmpfs."""

from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import PurePosixPath
import re
import stat
import sys

from .service_entry import INSTALL_ROOT, MANIFEST, MAX_CLOSURE_FILE, SCHEMA, _manifest_files, _unique

SOURCE_SCHEMA = "ledgerful-0550-native-install-v1"
MAX_TOTAL = 8 * 1024 * 1024


class ClosureError(RuntimeError):
    pass


def _require(condition, message):
    if not condition:
        raise ClosureError(message)


def _source_parts(path):
    _require(type(path) is str, "non-text closure source")
    parsed = PurePosixPath(path)
    parts = parsed.parts
    _require(parsed.as_posix() == path and 2 <= len(parts) <= 8 and parts[0] == "assay"
             and all(re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", part) and part not in (".", "..")
                     for part in parts), "unreviewable closure source path")
    return parts


def _pins(raw, expected_sha256):
    _require(type(raw) is bytes and 0 < len(raw) <= 32 * 1024 and sha256(raw).hexdigest() == expected_sha256,
             "source closure manifest differs from its reviewed digest")
    data = json.loads(raw.decode("ascii"), object_pairs_hook=_unique)
    _require(type(data) is dict and set(data) == {"schema", "files"} and data["schema"] == SOURCE_SCHEMA
             and type(data["files"]) is dict, "invalid source closure manifest")
    members = {}
    files = {}
    for installed, record in data["files"].items():
        _require(type(record) is dict and set(record) == {"source", "bytes", "sha256"},
                 "invalid source closure record")
        members[installed] = _source_parts(record["source"])
        files[installed] = {k: record[k] for k in ("bytes", "sha256")}
    manifest = (json.dumps({"files": files, "schema": SCHEMA}, sort_keys=True, separators=(",", ":")) + "\n").encode()
    _manifest_files(manifest)
    _require(sum(record["bytes"] for record in files.values()) <= MAX_TOTAL, "source closure exceeds byte bound")
    return members, files, manifest


def _directory_flags():
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _read_member(source_fd, parts, pin):
    with ExitStack() as stack:
        directory = source_fd
        for name in parts[:-1]:
            directory = os.open(name, _directory_flags(), dir_fd=directory)
            stack.callback(os.close, directory)
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        fd = os.open(parts[-1], flags, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            meta = os.fstat(stream.fileno())
            _require(stat.S_ISREG(meta.st_mode) and meta.st_size == pin["bytes"]
                     and meta.st_size <= MAX_CLOSURE_FILE, "closure source file framing differs")
            raw = stream.read(pin["bytes"] + 1)
    _require(len(raw) == pin["bytes"] and sha256(raw).hexdigest() == pin["sha256"],
             "closure source file bytes differ")
    return raw


def _write_member(directories, installed, raw):
    parts = PurePosixPath(installed).parts
    parent = ()
    for part in parts[:-1]:
        child = (*parent, part)
        if child not in directories:
            os.mkdir(part, 0o755, dir_fd=directories[parent])
            directory = os.open(part, _directory_flags(), dir_fd=directories[parent])
            directories[child] = directory
            os.fchmod(directory, 0o755)
        parent = child
    flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    fd = os.open(parts[-1], flags, 0o400, dir_fd=directories[parent])
    with os.fdopen(fd, "wb") as stream:
        _require(stream.write(raw) == len(raw), "short installed closure write")
        stream.flush()
        os.fchmod(stream.fileno(), 0o444)
        os.fsync(stream.fileno())


def install_closure(*, source_fd, code_root_fd, source_manifest, expected_sha256):
    """Return the installed manifest digest for the launcher to bind.

    The launcher supplies the original fresh private tmpfs and seals the
    filesystem read-only once this function closes its writers.
    """
    _require(sys.platform == "linux" and os.getresuid() == os.getresgid() == (0, 0, 0),
             "installation requires the hosted Linux root launcher")
    _require(source_fd != code_root_fd
             and all(type(fd) is int and fd > 2 and not os.get_inheritable(fd)
                     for fd in (source_fd, code_root_fd)), "invalid closure anchor descriptors")
    fixed = os.stat(INSTALL_ROOT, follow_symlinks=False)
    held = os.fstat(code_root_fd)
    _require(stat.S_ISDIR(held.st_mode) and held.st_uid == held.st_gid == 0
             and stat.S_IMODE(held.st_mode) == 0o755 and os.path.samestat(fixed, held)
             and not os.listdir(code_root_fd), "closure tmpfs is unprotected or occupied")
    members, pins, manifest = _pins(source_manifest, expected_sha256)
    directories = {(): code_root_fd}
    try:
        for installed, source in members.items():
            _write_member(directories, installed, _read_member(source_fd, source, pins[installed]))
        _write_member(directories, MANIFEST, manifest)
        _require(os.path.samestat(os.fstat(code_root_fd), os.stat(INSTALL_ROOT, follow_symlinks=False)),
                 "installed closure root name changed")
    finally:
        for path, fd in reversed(tuple(directories.items())):
            if path:
                os.close(fd)
    return sha256(manifest).hexdigest()
