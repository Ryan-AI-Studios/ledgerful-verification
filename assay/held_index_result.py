"""Bind the closed generated index to the lease's pre-teardown readback."""

from hashlib import sha256
from math import isfinite
import os
from pathlib import Path
import stat
from time import monotonic


ARM = "expression-exact"
STATE_PARTS = ("fixtures", ARM, "state", "state")
DB = "ledger.db"
SIDECARS = (DB + "-wal", DB + "-shm", DB + "-journal")
CHUNK_BYTES = 1024 * 1024
SOURCE_HEAD = "ad3d1c7c0a0c1ce692cbc6abde7e05892ff044c7"
SOURCE_TREE = "a09e2f52e50dfe8ae57edd685fcd3993d0ed478d"
# Derived from the pinned UTF-8 fixture blobs with the verified b3sum 1.8.9
# executable. v0.2.20 hashes decoded file contents, identical for these files.
SOURCE_CONTENT_HASHES = (
    ("src/lib.rs", "d1a413d57062ee668f1e49033d1eb4d620c32194244d2a656f6ebf1d3e74a33d"),
    ("src/operations.rs", "df0aa2fef8af8809a8244c59510c52e955327337a07f33e1c5c1c1d2b93addef"),
)


class HeldIndexError(RuntimeError):
    pass


def _require(condition, reason):
    if not condition:
        raise HeldIndexError(reason)


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _assert_absent(directory, name):
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise HeldIndexError("generated index has a SQLite sidecar")


def _read_held(fd, size, deadline):
    chunks = []
    offset = 0
    while offset < size:
        _require(monotonic() < deadline, "held index byte read expired")
        chunk = os.pread(fd, min(CHUNK_BYTES, size - offset), offset)
        _require(bool(chunk), "held index bytes truncated")
        chunks.append(chunk)
        offset += len(chunk)
    _require(not os.pread(fd, 1, offset), "held index bytes grew")
    return b"".join(chunks)


class HeldIndexResult:
    """One use as IndexLease.finish's consume_result callback.

    The authenticated issuer supplies the original reservation fd, the exact
    reviewed reader and mount-ID function, and a live check of the settled
    lease, original reservation, provider/manager binding and fixture. The
    issuer owns writer exclusion through readback and teardown.
    """

    def __init__(self, *, reservation, reservation_fd, uid, gid,
                 verify_settled_scope, mount_id, read_snapshot, max_bytes):
        _require(isinstance(reservation, Path)
                 and reservation.is_absolute() and type(reservation_fd) is int
                 and reservation_fd > 2 and type(uid) is int and uid > 0
                 and type(gid) is int and gid > 0 and type(max_bytes) is int
                 and 512 <= max_bytes <= 16 * 1024 * 1024
                 and all(callable(check) for check in (verify_settled_scope, mount_id, read_snapshot)),
                 "invalid held index setup")
        self._reservation = reservation
        self._reservation_fd = reservation_fd
        self._uid, self._gid = uid, gid
        self._verify_settled_scope = verify_settled_scope
        self._mount_id = mount_id
        self._read_snapshot, self._max_bytes = read_snapshot, max_bytes
        self._used = False
        self.result = None

    def __call__(self, reservation, reservation_fd, deadline):
        _require(not self._used, "held index callback already used")
        self._used = True
        _require(reservation == self._reservation and reservation_fd == self._reservation_fd
                 and type(deadline) in (int, float) and isfinite(deadline),
                 "held index callback reservation differs")
        dirs = []
        file_fd = None
        mount = self._mount_id(reservation_fd)
        read_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK

        def check_named_mount(parent, name, flags, held):
            fresh = os.open(name, flags, dir_fd=parent)
            try:
                _require(os.path.samestat(os.fstat(fresh), held)
                         and self._mount_id(fresh) == mount,
                         "generated index name changed or crossed the reservation mount")
            finally:
                os.close(fresh)

        def live_scope():
            _require(monotonic() < deadline and self._verify_settled_scope() is True,
                     "settled index scope no longer held")
            _require(self._mount_id(reservation_fd) == mount, "reservation mount changed")

        def check_directory(parent, part, fd):
            named = os.stat(part, dir_fd=parent, follow_symlinks=False)
            actual = os.fstat(fd)
            owner = (0, 0) if part != "state" else (self._uid, self._gid)
            _require(stat.S_ISDIR(actual.st_mode) and os.path.samestat(actual, named)
                     and (actual.st_uid, actual.st_gid) == owner
                     and named.st_uid == actual.st_uid and named.st_gid == actual.st_gid
                     and named.st_mode == actual.st_mode
                     and not actual.st_mode & 0o022 and self._mount_id(fd) == mount,
                     "held index directory identity or permissions differ")
            check_named_mount(parent, part, read_flags | os.O_DIRECTORY, actual)

        try:
            live_scope()
            parent = reservation_fd
            for part in STATE_PARTS:
                fd = os.open(part, read_flags | os.O_DIRECTORY, dir_fd=parent)
                dirs.append((parent, part, fd))
                check_directory(parent, part, fd)
                parent = fd
            for sidecar in SIDECARS:
                _assert_absent(parent, sidecar)
            file_fd = os.open(DB, read_flags, dir_fd=parent)
            initial = os.fstat(file_fd)
            _require(stat.S_ISREG(initial.st_mode) and initial.st_nlink == 1
                     and (initial.st_uid, initial.st_gid) == (self._uid, self._gid)
                     and not initial.st_mode & 0o022 and not os.get_inheritable(file_fd)
                     and 512 <= initial.st_size <= self._max_bytes
                     and not {"system.posix_acl_access", "security.capability"}.intersection(
                         os.listxattr(file_fd)),
                     "generated index file type, ownership or size differs")

            def check_file():
                live_scope()
                for source, name, fd in dirs:
                    check_directory(source, name, fd)
                for sidecar in SIDECARS:
                    _assert_absent(parent, sidecar)
                with_fd = os.fstat(file_fd)
                named = os.stat(DB, dir_fd=parent, follow_symlinks=False)
                _require(_stamp(with_fd) == _stamp(named) == _stamp(initial)
                         and self._mount_id(file_fd) == mount,
                         "generated index file changed or crossed the reservation mount")
                check_named_mount(parent, DB, read_flags, initial)

            check_file()
            raw = _read_held(file_fd, initial.st_size, deadline)
            expected = sha256(raw).hexdigest()
            phases = []

            def checkpoint(phase, evidence):
                _require((tuple(phases), phase) in (((), "before"), (("before",), "after")),
                         "unexpected index readback checkpoint")
                _require(evidence.source_head == SOURCE_HEAD and evidence.source_tree == SOURCE_TREE
                         and evidence.ledger_db_sha256 == expected
                         and evidence.ledger_db_bytes == len(raw)
                         and evidence.source_content_hashes == SOURCE_CONTENT_HASHES,
                         "readback evidence differs from held fixture")
                check_file()
                _require(sha256(_read_held(file_fd, initial.st_size, deadline)).hexdigest() == expected,
                         "generated index bytes changed while held")
                check_file()
                phases.append(phase)
                return True

            result = self._read_snapshot(raw, expected, SOURCE_CONTENT_HASHES, checkpoint)
            _require(phases == ["before", "after"] and result.indexed_head == SOURCE_HEAD
                     and result.ledger_db_bytes == len(raw) and result.ledger_db_sha256 == expected,
                     "generated index readback incomplete")
            check_file()
            self.result = result
            return True
        finally:
            if file_fd is not None:
                os.close(file_fd)
            for _, _, fd in reversed(dirs):
                os.close(fd)
