"""Descriptor-relative retirement of one settled generated expression index scope."""
from contextlib import ExitStack
from dataclasses import dataclass
from math import isfinite
from pathlib import Path, PurePosixPath
import os
import re
import stat
import sys
from time import monotonic

from linux_checkout_teardown import _absent, _check_named_fd, _mount_id, _names
from linux_native_supervisor import _OwnedLeaf
from protected_index_owner import ARMS, Refusal, _leaf_empty
from protected_index_staging import CHECKOUT_ANCHOR


LEAF_NAME = "0549-worker"
MAX_ENTRIES = 512
MAX_DEPTH = 20


def require(condition, message):
    if not condition:
        raise Refusal(message)


def _before(deadline):
    require(monotonic() < deadline, "generated index teardown deadline expired")


@dataclass(frozen=True)
class _Node:
    parent: int
    name: str
    fd: int
    identity: os.stat_result
    children: tuple[str, ...] | None


def _open_tree(stack, reservation, arm, uid, mount, deadline):
    """Preflight the complete bounded tree before unlinking a name."""
    plan = []
    seen = 0
    arm_root = ("fixtures", arm)
    shape = {
        (): {"fixtures"},
        ("fixtures",): {arm},
        arm_root: {"checkout", "home", "tmp", "state"},
    }
    fixed_directories = {("fixtures",), arm_root, arm_root + ("checkout", ".git"),
                         arm_root + ("state", "state")}
    fixed_directories.update(arm_root + (part,) for part in shape[arm_root])
    db = arm_root + ("state", "state", "ledger.db")
    required_paths = fixed_directories | {db}

    def visit(parent, name, parts):
        nonlocal seen
        _before(deadline)
        seen += 1
        require(seen <= MAX_ENTRIES and len(parts) <= MAX_DEPTH, "generated index tree exceeds teardown bounds")
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        is_directory = stat.S_ISDIR(info.st_mode)
        require((is_directory or stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
                and info.st_uid in (0, uid) and not info.st_mode & 0o022,
                "generated index entry has unexpected type, linkage or ownership")
        flags = os.O_NOFOLLOW | os.O_CLOEXEC
        flags |= (os.O_RDONLY | os.O_DIRECTORY) if is_directory else os.O_PATH
        fd = os.open(name, flags, dir_fd=parent)
        stack.callback(os.close, fd)
        checked = _check_named_fd(fd, info, name, parent=parent)
        require(_mount_id(fd) == mount and _node_stamp(checked) == _node_stamp(info),
                "generated index entry changed or crossed a mount")
        require(parts not in fixed_directories or is_directory, "fixed generated directory differs")
        require(parts != db or not is_directory, "generated database is not a regular file")
        names = tuple(_names(fd, deadline)) if is_directory else None
        if parts in shape:
            require(names is not None and set(names) == shape[parts], "generated index directory roster differs")
        for required in required_paths:
            if required[:-1] == parts:
                require(names is not None and required[-1] in names, "required generated index entry is missing")
        if names is not None:
            for child in names:
                visit(fd, child, parts + (child,))
        plan.append(_Node(parent, name, fd, info, names))

    require(set(_names(reservation, deadline)) == shape[()], "generated index reservation roster differs")
    visit(reservation, "fixtures", ("fixtures",))
    return plan


def _node_stamp(info):
    return info.st_uid, info.st_gid, stat.S_IFMT(info.st_mode), stat.S_IMODE(info.st_mode)


def _check_node(node, mount, deadline):
    _before(deadline)
    actual = _check_named_fd(node.fd, node.identity, node.name, parent=node.parent)
    require(_mount_id(node.fd) == mount and _node_stamp(actual) == _node_stamp(node.identity)
            and (node.children is not None or actual.st_nlink == 1),
            "planned index teardown entry changed")


def _remove_node(node, mount, deadline):
    _check_node(node, mount, deadline)
    _before(deadline)
    if node.children is None:
        os.unlink(node.name, dir_fd=node.parent)
    else:
        # A directory that acquired an unplanned name must fail rmdir.
        os.rmdir(node.name, dir_fd=node.parent)
    _absent(node.name, node.parent)


def _native():
    return sys.platform == "linux" and os.geteuid() == 0 and hasattr(os, "O_PATH")


class IndexTeardown:
    """One-use remove_scope hook for an authenticated, exclusive index reservation.

    Build this under the issuer's original directory and cgroup custody.
    IndexLease.finish supplies the already-settled leaf after the separate
    input stack has closed. The issuer must prevent writers, cgroup admission
    or namespace replacement during plan verification and removal.
    """

    def __init__(self, *, host, arm, reservation, anchor_fd, reservation_fd):
        require(_native(), "generated index teardown requires the Linux issuer")
        require(type(host.uid) is int and host.uid > 0 and arm in ARMS
                and reservation.parent == CHECKOUT_ANCHOR
                and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}", reservation.name) is not None,
                "invalid generated index teardown scope")
        membership = PurePosixPath(host.membership)
        require(membership.anchor == "/" and len(membership.parts) > 1 and ".." not in membership.parts
                and str(membership) == host.membership, "invalid held delegation membership")
        self._membership = host.membership
        self._uid = host.uid
        self._delegation_path = Path("/sys/fs/cgroup").joinpath(*membership.parts[1:])
        self._arm = arm
        self._reservation = reservation
        self._anchor_fd = anchor_fd
        self._reservation_fd = reservation_fd
        self._delegation_fd = host.delegation_fd
        fds = (anchor_fd, reservation_fd, self._delegation_fd)
        require(all(type(fd) is int and fd > 2 for fd in fds) and len(set(fds)) == 3,
                "teardown custody descriptors alias or are invalid")
        self._anchor, self._reservation_id, self._delegation = tuple(os.fstat(fd) for fd in fds)
        self._mount = _mount_id(anchor_fd)
        self._cgroup_mount = _mount_id(self._delegation_fd)
        self._used = False
        self._check_anchors()
        self._check_reservation()

    def _check_reservation(self):
        current = _check_named_fd(self._reservation_fd, self._reservation_id, self._reservation.name,
                                  parent=self._anchor_fd)
        require(stat.S_ISDIR(current.st_mode) and current.st_uid in (0, self._uid)
                and not current.st_mode & 0o022 and _mount_id(self._reservation_fd) == self._mount,
                "held generated reservation ownership or mount differs")

    def _check_anchors(self):
        anchor = _check_named_fd(self._anchor_fd, self._anchor, CHECKOUT_ANCHOR)
        current = _check_named_fd(self._delegation_fd, self._delegation, self._delegation_path)
        require(stat.S_ISDIR(anchor.st_mode) and anchor.st_uid == 0 and not anchor.st_mode & 0o022
                and _mount_id(self._anchor_fd) == self._mount
                and stat.S_ISDIR(current.st_mode) and current.st_uid == 0 and not current.st_mode & 0o022
                and _mount_id(self._delegation_fd) == self._cgroup_mount,
                "original expression or cgroup anchor changed")

    def _check_leaf(self, leaf, identity):
        current = _check_named_fd(leaf.descriptor, identity, LEAF_NAME, parent=self._delegation_fd)
        require(stat.S_ISDIR(current.st_mode) and current.st_uid == 0 and not current.st_mode & 0o022
                and _mount_id(leaf.descriptor) == self._cgroup_mount and _leaf_empty(leaf),
                "original index leaf is substituted, populated or unproven")

    def __call__(self, reservation, anchor_fd, reservation_fd, leaf, deadline):
        require(not self._used, "generated index teardown already attempted")
        self._used = True
        require(type(deadline) in (int, float) and isfinite(deadline), "invalid index teardown deadline")
        _before(deadline)
        require(reservation == self._reservation and anchor_fd == self._anchor_fd
                and reservation_fd == self._reservation_fd and type(leaf) is _OwnedLeaf
                and type(leaf.descriptor) is int and leaf.descriptor > 2
                and leaf.descriptor not in (anchor_fd, reservation_fd, self._delegation_fd)
                and leaf.membership == self._membership + "/" + LEAF_NAME,
                "supplied generated index teardown scope differs")
        identity = os.fstat(leaf.descriptor)
        self._check_anchors()
        self._check_reservation()
        self._check_leaf(leaf, identity)

        with ExitStack() as held:
            plan = _open_tree(held, reservation_fd, self._arm, self._uid, self._mount, deadline)
            for node in plan:
                _check_node(node, self._mount, deadline)
                if node.children is not None:
                    require(tuple(_names(node.fd, deadline)) == node.children,
                            "generated index tree changed before removal")
            require(tuple(_names(reservation_fd, deadline)) == ("fixtures",),
                    "generated index reservation changed before removal")
            self._check_anchors()
            self._check_reservation()
            self._check_leaf(leaf, identity)
            for node in plan:
                _remove_node(node, self._mount, deadline)

        self._check_anchors()
        self._check_reservation()
        self._check_leaf(leaf, identity)
        _before(deadline)
        os.rmdir(reservation.name, dir_fd=anchor_fd)
        _absent(reservation.name, anchor_fd)
        self._check_leaf(leaf, identity)
        _before(deadline)
        os.rmdir(LEAF_NAME, dir_fd=self._delegation_fd)
        _absent(LEAF_NAME, self._delegation_fd)
        self._check_anchors()
        _absent(reservation.name, anchor_fd)
        _before(deadline)
        return True
