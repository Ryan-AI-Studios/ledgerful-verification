"""Private terminal teardown for the one fixed Linux generated reservation."""

from contextlib import ExitStack
from dataclasses import dataclass
import os
from pathlib import Path
import stat
import time

from generated_checkouts import CustodyError
from linux_checkout_settlement import _boundary


_ANCHOR = Path("/var/lib/ledgerful-0549/checkout")
_LEAF_NAME = "0549-worker"
_ROOT_NAMES = frozenset({
    "cleared-comment-evaluation", "cleared-comment-listing",
    "uncertain-include-evaluation", "uncertain-include-listing",
})
_BUNDLE_NAMES = frozenset({"cleared-comment.bundle", "uncertain-include.bundle"})
_SCRATCH_NAMES = _ROOT_NAMES | _BUNDLE_NAMES | {"empty"}
_ENTRY_LIMIT = 512
_DEPTH_LIMIT = 20


@dataclass(frozen=True)
class _Entry:
    parent: int
    name: str
    fd: int
    identity: os.stat_result


def _before(deadline):
    if time.monotonic() >= deadline:
        raise CustodyError("0549 teardown deadline expired")


def _mount_id(fd):
    with (Path("/proc/self/fdinfo") / str(fd)).open("r", encoding="ascii") as info:
        mount_ids = [line.partition(":")[2].strip() for line in info
                     if line.startswith("mnt_id:")]
    if len(mount_ids) != 1 or not mount_ids[0].isdigit():
        raise CustodyError("0549 teardown mount identity unavailable")
    return int(mount_ids[0])


def _check_named_fd(fd, identity, name, *, parent=None):
    actual = os.stat(name, dir_fd=parent, follow_symlinks=False)
    held = os.fstat(fd)
    if (not identity.st_ino or not os.path.samestat(identity, held)
            or not os.path.samestat(identity, actual)
            or stat.S_IFMT(identity.st_mode) != stat.S_IFMT(actual.st_mode)
            or held.st_uid != actual.st_uid):
        raise CustodyError("0549 teardown entry identity changed")
    flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
    named = os.open(name, flags, dir_fd=parent)
    try:
        if not os.path.samestat(held, os.fstat(named)) or _mount_id(fd) != _mount_id(named):
            raise CustodyError("0549 teardown named mount changed")
    finally:
        os.close(named)
    return actual


def _absent(name, parent):
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise CustodyError("0549 teardown entry still present")


def _names(fd, deadline):
    names = []
    with os.scandir(fd) as entries:
        for entry in entries:
            _before(deadline)
            if len(names) == _ENTRY_LIMIT:
                raise CustodyError("0549 teardown directory entry limit exceeded")
            names.append(entry.name)
    return sorted(names)


def _plan_contents(stack, scratch, *, uid, mount, deadline):
    """Pin one bounded generated tree and return a postorder removal plan."""
    seen = 0
    removal = []

    def visit(parent, name, depth):
        nonlocal seen
        _before(deadline)
        seen += 1
        if seen > _ENTRY_LIMIT or depth > _DEPTH_LIMIT:
            raise CustodyError("0549 teardown tree limit exceeded")
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        directory = stat.S_ISDIR(info.st_mode)
        if (info.st_uid != uid
                or not (directory or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1))
                or (depth == 1 and directory != (name in _ROOT_NAMES or name == "empty"))):
            raise CustodyError("0549 teardown refuses unexpected generated entry")
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        if directory:
            flags |= os.O_DIRECTORY
        fd = os.open(name, flags, dir_fd=parent)
        stack.callback(os.close, fd)
        checked = _check_named_fd(fd, info, name, parent=parent)
        if _mount_id(fd) != mount or checked.st_uid != uid:
            raise CustodyError("0549 teardown refuses a mount transition or ownership change")
        if directory:
            children = _names(fd, deadline)
            if depth == 1 and name == "empty" and children:
                raise CustodyError("0549 Git helper directory is no longer empty")
            for child in children:
                visit(fd, child, depth + 1)
        removal.append(_Entry(parent, name, fd, info))

    names = _names(scratch, deadline)
    if set(names) != _SCRATCH_NAMES:
        raise CustodyError("0549 teardown generated roster differs")
    for name in names:
        visit(scratch, name, 1)
    return removal


def _remove_content(entry, uid, deadline):
    _before(deadline)
    current = _check_named_fd(entry.fd, entry.identity, entry.name, parent=entry.parent)
    if current.st_uid != uid:
        raise CustodyError("0549 teardown content ownership changed")
    if stat.S_ISDIR(current.st_mode):
        os.rmdir(entry.name, dir_fd=entry.parent)
    elif stat.S_ISREG(current.st_mode) and current.st_nlink == 1:
        os.unlink(entry.name, dir_fd=entry.parent)
    else:
        raise CustodyError("0549 teardown content type or linkage changed")
    _absent(entry.name, entry.parent)


def _natural_completion(attempt):
    result = attempt.settlement
    return (result is not None and result.disposition == "natural-success"
            and result.reason == "exited-zero" and result.exit_code == 0
            and result.stdout_eof and result.stderr_eof and result.payload_empty
            and not result.kill_attempted)


def _finish_natural_checkout(attempt, deadline):
    """Remove the exact parked checkout and leaf or leave controls for recovery."""
    if (not _natural_completion(attempt) or attempt.teardown_started
            or len(attempt.directories) != 3 or attempt.leaf is None
            or attempt.delegation_identity is None or attempt.worker is None):
        return False
    scope = attempt.scope
    anchor, parent, scratch = attempt.directories
    root = attempt.host.delegation_fd
    leaf = attempt.leaf
    try:
        _before(deadline)
        if (scope.anchor != _ANCHOR or scope.parent.parent != _ANCHOR
                or not scope.parent.name.startswith("0549-supervisor-")
                or scope.scratch != scope.parent / "0549-generated"
                or attempt.pid != attempt.worker.pid or attempt.worker.poll() != 0):
            raise CustodyError("0549 teardown fixed scope or direct worker changed")
        scope.preflight()
        anchor_info = _check_named_fd(anchor, scope.anchor_id, scope.anchor)
        parent_info = _check_named_fd(parent, scope.parent_id, scope.parent.name, parent=anchor)
        scratch_info = _check_named_fd(scratch, scope.scratch_id, scope.scratch.name, parent=parent)
        if (anchor_info.st_uid != 0 or parent_info.st_uid != 0
                or scratch_info.st_uid != attempt.host.uid):
            raise CustodyError("0549 teardown reservation ownership changed")
        mount = _mount_id(scratch)
        if _mount_id(parent) != mount or _mount_id(anchor) != mount:
            raise CustodyError("0549 teardown reservation mount changed")
        leaf_identity = os.fstat(leaf.descriptor)
        if (not os.path.samestat(attempt.delegation_identity, os.fstat(root))
                or leaf_identity.st_uid != 0 or not stat.S_ISDIR(leaf_identity.st_mode)
                or leaf.membership != attempt.host.membership + "/" + _LEAF_NAME
                or _mount_id(root) != _mount_id(leaf.descriptor)):
            raise CustodyError("0549 teardown delegation identity changed")
        _check_named_fd(leaf.descriptor, leaf_identity, _LEAF_NAME, parent=root)
        control = _boundary()
        if control.populated(leaf.control_path):
            raise CustodyError("0549 teardown leaf is repopulated")

        with ExitStack() as plan_resources:
            plan = _plan_contents(plan_resources, scratch, uid=attempt.host.uid,
                                  mount=mount, deadline=deadline)
            _before(deadline)
            _check_named_fd(scratch, scope.scratch_id, scope.scratch.name, parent=parent)
            _check_named_fd(leaf.descriptor, leaf_identity, _LEAF_NAME, parent=root)
            if control.populated(leaf.control_path):
                raise CustodyError("0549 teardown leaf is repopulated")
            attempt.teardown_started = True
            attempt.teardown_stage = "contents"
            for entry in plan:
                _remove_content(entry, attempt.host.uid, deadline)

        _before(deadline)
        attempt.teardown_stage = "scratch"
        _check_named_fd(scratch, scope.scratch_id, scope.scratch.name, parent=parent)
        os.rmdir(scope.scratch.name, dir_fd=parent)
        _absent(scope.scratch.name, parent)

        _before(deadline)
        attempt.teardown_stage = "parent"
        _check_named_fd(parent, scope.parent_id, scope.parent.name, parent=anchor)
        os.rmdir(scope.parent.name, dir_fd=anchor)
        _absent(scope.parent.name, anchor)

        _before(deadline)
        attempt.teardown_stage = "leaf"
        _check_named_fd(leaf.descriptor, leaf_identity, _LEAF_NAME, parent=root)
        if control.populated(leaf.control_path):
            raise CustodyError("0549 teardown leaf is repopulated")
        os.rmdir(_LEAF_NAME, dir_fd=root)
        _absent(_LEAF_NAME, root)
        _check_named_fd(anchor, scope.anchor_id, scope.anchor)
        _absent(scope.parent.name, anchor)
        if not os.path.samestat(attempt.delegation_identity, os.fstat(root)):
            raise CustodyError("0549 teardown delegation root changed")
        attempt.namespace_absent = True
        attempt.teardown_stage = "namespace-absent"
        _before(deadline)
    except (CustodyError, OSError, ValueError):
        return False

    # ExitStack drains callbacks even when one raises. From this point on
    # descriptor numbers are historical and unsafe to reuse for recovery.
    attempt.teardown_stage = "release-incomplete"
    try:
        attempt.resources.close()
    except Exception as failure:
        attempt.release_error = type(failure).__name__
        return False
    attempt.teardown_stage = "complete"
    return True
