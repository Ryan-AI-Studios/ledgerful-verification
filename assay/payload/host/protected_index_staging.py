"""Read-only, descriptor-held staging for the fixed generated expression index."""
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from hashlib import sha256
from math import isfinite
import os
from pathlib import Path
import re
import stat
import sys
from time import monotonic

RELEASE_ROOT = Path("/run/ledgerful-0550-release")
RELEASE_PARTS = ("v0.2.20", "linux-x86_64", "ledgerful")
INDEXER_PATH = RELEASE_ROOT.joinpath(*RELEASE_PARTS)
CHECKOUT_ANCHOR = Path("/var/lib/ledgerful-0550/expression")
ARMS = ("expression-exact", "expression-pending")
INDEXER_BYTES = 99390488
INDEXER_SHA256 = "7f41ee93d573c663c08a1255251720776a77bb0c9a6f20aa53a8df53c951fa49"
CHUNK_SIZE = 1024 * 1024
ACCESS_XATTRS = {"system.posix_acl_access", "system.posix_acl_default", "security.capability"}


class StagingError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise StagingError(message)


@dataclass(frozen=True)
class HeldIndexInputs:
    """Borrowed file descriptors valid only inside hold_index_inputs."""

    executable_fd: int
    cwd_fd: int
    indexer: Path
    checkout: Path


@dataclass(frozen=True)
class _Held:
    fd: int
    parent: int | None
    name: str
    facts: tuple
    mount: int
    directory: bool
    delegated: bool


def _linux():
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() == 0,
            "index staging requires the protected Linux x86-64 supervisor")


def _hold(stack, fd):
    stack.callback(os.close, fd)
    return fd


def _directory_facts(info):
    # Unrelated root-owned directory entries may change above the held stage.
    return info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid


def _file_facts(info):
    return (*_directory_facts(info), info.st_nlink, info.st_size, info.st_ctime_ns, info.st_mtime_ns)


def _mode_for(info, uid, gid):
    shift = 6 if info.st_uid == uid else 3 if info.st_gid == gid else 0
    return (info.st_mode >> shift) & 0o7


def _protected_node(info, fd, uid, gid, *, directory, delegated=False):
    owners = {0, uid} if delegated else {0}
    groups = {0, gid} if delegated else {0}
    require(info.st_uid in owners and info.st_gid in groups and not info.st_mode & 0o022,
            "index staging path owner or write policy differs")
    require(not ACCESS_XATTRS.intersection(os.listxattr(fd)),
            "index staging path has ACL or capability attributes")
    if directory:
        require(stat.S_ISDIR(info.st_mode) and _mode_for(info, uid, gid) & 0o1,
                "index staging directory is not traversable by the worker")
    else:
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_size == INDEXER_BYTES and not info.st_mode & 0o6000
                and _mode_for(info, uid, gid) & 0o5 == 0o5,
                "released indexer type, length, links or worker access differs")


def _mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", "rb") as stream:
        raw = stream.read(8193)
    found = [line.split()[1:] for line in raw.splitlines() if line.startswith(b"mnt_id:")]
    require(len(raw) <= 8192 and len(found) == 1 and len(found[0]) == 1
            and found[0][0].isdigit() and int(found[0][0]) > 0,
            "index staging mount could not be established")
    return int(found[0][0])


def _named_stat(parent, name):
    if parent is None:
        return os.lstat(name)
    return os.stat(name, dir_fd=parent, follow_symlinks=False)


def _open_node(stack, parent, name, uid, gid, *, directory, delegated=False):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    flags |= os.O_DIRECTORY if directory else os.O_NONBLOCK
    named = _named_stat(parent, name)
    fd = _hold(stack, os.open(name, flags, dir_fd=parent))
    actual = os.fstat(fd)
    _protected_node(actual, fd, uid, gid, directory=directory, delegated=delegated)
    facts = _directory_facts if directory else _file_facts
    require(facts(named) == facts(actual) == facts(_named_stat(parent, name))
            and not os.get_inheritable(fd), "index staging name or descriptor changed at open")
    return _Held(fd, parent, name, facts(actual), _mount_id(fd), directory, delegated)


def _checkpoint(nodes, uid, gid):
    for node in nodes:
        actual = os.fstat(node.fd)
        _protected_node(actual, node.fd, uid, gid, directory=node.directory, delegated=node.delegated)
        facts = _directory_facts if node.directory else _file_facts
        # A bind of the same inode can keep stat identity while changing
        # mount identity. Check a newly opened name as well as the held fd.
        with ExitStack() as transient:
            named = _open_node(transient, node.parent, node.name, uid, gid,
                               directory=node.directory, delegated=node.delegated)
            require(facts(actual) == node.facts == named.facts
                    and _mount_id(node.fd) == node.mount == named.mount and not os.get_inheritable(node.fd),
                    "index staging path or original descriptor changed")


def _extend(stack, chain, parts, uid, gid, *, file_last=False, delegated=False):
    for index, name in enumerate(parts):
        chain.append(_open_node(stack, chain[-1].fd, name, uid, gid,
                                directory=not (file_last and index == len(parts) - 1),
                                delegated=delegated))


def _verify_borrowed(node, fd):
    require(type(fd) is int and fd >= 3 and _directory_facts(os.fstat(fd)) == node.facts
            and _mount_id(fd) == node.mount, "held anchor does not match the fixed path")


def _release_mount(nodes):
    mount = nodes[0].mount
    for node in nodes:
        flags = os.fstatvfs(node.fd).f_flag
        require(node.mount == mount and flags & os.ST_RDONLY and not flags & os.ST_NOEXEC,
                "release stage must be one read-only executable mount")


def _verify_bytes(fd, cutoff):
    digest = sha256()
    offset = 0
    while offset < INDEXER_BYTES:
        require(monotonic() < cutoff, "released indexer byte check exceeded deadline")
        count = min(CHUNK_SIZE, INDEXER_BYTES - offset)
        data = os.pread(fd, count, offset)
        require(0 < len(data) <= count, "short or invalid released indexer read")
        digest.update(data)
        offset += len(data)
    require(not os.pread(fd, 1, offset) and digest.hexdigest() == INDEXER_SHA256
            and monotonic() < cutoff, "released indexer bytes differ from custody pin")


@contextmanager
def hold_index_inputs(
    *, release_anchor_fd: int, reservation: Path, reservation_fd: int,
    arm: str, uid: int, gid: int, cutoff: float,
):
    """Hold the release and checkout until the trusted launch owner has settled."""
    _linux()
    require(type(uid) is int and type(gid) is int and uid > 0 and gid > 0,
            "index staging requires a dedicated non-root worker")
    require(type(cutoff) in (int, float) and isfinite(cutoff) and monotonic() < cutoff,
            "index staging deadline expired")
    require(arm in ARMS and reservation.parent == CHECKOUT_ANCHOR
            and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}", reservation.name) is not None,
            "index staging reservation or arm differs from the fixed scope")

    with ExitStack() as stack:
        filesystem = _open_node(stack, None, "/", uid, gid, directory=True)
        release = [filesystem]
        _extend(stack, release, RELEASE_ROOT.parts[1:], uid, gid)
        release_start = len(release) - 1
        _verify_borrowed(release[-1], release_anchor_fd)
        _extend(stack, release, RELEASE_PARTS, uid, gid, file_last=True)
        _release_mount(release[release_start:])
        checkout = [filesystem]
        _extend(stack, checkout, CHECKOUT_ANCHOR.parts[1:], uid, gid)
        _extend(stack, checkout, (reservation.name,), uid, gid, delegated=True)
        checkout_start = len(checkout) - 1
        _verify_borrowed(checkout[-1], reservation_fd)
        checkout_parts = ("fixtures", arm, "checkout")
        _extend(stack, checkout, checkout_parts, uid, gid, delegated=True)

        def check():
            _checkpoint(release, uid, gid)
            _checkpoint(checkout, uid, gid)
            _verify_borrowed(release[release_start], release_anchor_fd)
            _verify_borrowed(checkout[checkout_start], reservation_fd)
            _release_mount(release[release_start:])
            require(all(node.mount == checkout[checkout_start].mount for node in checkout[checkout_start - 1:]),
                    "generated checkout crossed its reservation mount")

        check()
        _verify_bytes(release[-1].fd, cutoff)
        check()
        try:
            yield HeldIndexInputs(release[-1].fd, checkout[-1].fd, INDEXER_PATH,
                                  reservation.joinpath(*checkout_parts))
        finally:
            check()
