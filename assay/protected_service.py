"""Service-side custody for one protected generated index handoff."""

from array import array
from contextlib import ExitStack
from dataclasses import dataclass
import os
from pathlib import Path
import re
import signal
import socket
import stat
import struct
import sys
from time import monotonic

from generated_index_issuer import IndexScope, _valid_launch, read_launch_receipt
from protected_index_lease import IndexLease

from .complete_index import complete_index
from .held_index_result import ARM
from .launch_receipt import CGROUP, HANDOFF_PROGRESS_PREFIX, _observe_manager, current_boot_id, monotonic_us
from .mount_custody import ReleaseMount


CONTROL = Path("/run/ledgerful-0550-generated-index/control.sock")
SUPERVISOR_GROUP = CGROUP + "/supervisor"
SYSTEMD = Path("/usr/lib/systemd/systemd")
READY = b"LF0550-READY-v1"
GRANT_TAG = b"LF0550-GRANT-v1\0"
RETIRED = b"LF0550-RETIRED-v1"
GRANT = struct.Struct("!64sQQ")
PEER = struct.Struct("=iii")
STARTUP_SECONDS = 45
INDEX_SECONDS = 120
_STARTED = False


class ServiceRefusal(RuntimeError):
    """The handoff or service custody could not be established."""


@dataclass(frozen=True)
class IndexInputs:
    """Already-admitted native host and original protected reservation."""

    host: object
    reservation: Path
    anchor_fd: int
    reservation_fd: int
    git_directory: Path


def _require(condition, reason):
    if not condition:
        raise ServiceRefusal(reason)


def _local_manager():
    _require(sys.platform == "linux" and os.uname().machine == "x86_64"
             and os.getresuid() == os.getresgid() == (0, 0, 0)
             and os.getgroups() in ([], [0]) and os.getppid() == 1,
             "service is not a direct root Linux manager child")
    manager = os.stat(SYSTEMD, follow_symlinks=False)
    _require(stat.S_ISREG(manager.st_mode) and manager.st_uid == manager.st_gid == 0
             and not manager.st_mode & 0o022 and os.path.samestat(manager, os.stat("/proc/1/exe")),
             "PID one differs from the installed system manager")
    with open("/proc/self/cgroup", "rb") as membership:
        _require(membership.read(256) == f"0::{SUPERVISOR_GROUP}\n".encode("ascii"),
                 "service is outside the fixed supervisor cgroup")
    return current_boot_id(), os.environ.get("INVOCATION_ID"), os.getpid()


def _control_name():
    for directory, mode in ((CONTROL.parent.parent, None), (CONTROL.parent, 0o700)):
        info = os.stat(directory, follow_symlinks=False)
        _require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                 and not info.st_mode & 0o022 and (mode is None or stat.S_IMODE(info.st_mode) == mode),
                 "handoff directory custody differs")
    info = os.stat(CONTROL, follow_symlinks=False)
    _require(stat.S_ISSOCK(info.st_mode) and info.st_uid == info.st_gid == 0
             and stat.S_IMODE(info.st_mode) == 0o600, "handoff socket custody differs")
    return info


def _peer(channel, launcher_pid):
    identity = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEER.size)
    _require(PEER.unpack(identity) == (launcher_pid, 0, 0), "handoff peer differs from root launcher")


def _timeout(channel, until):
    remaining = until - monotonic()
    _require(remaining > 0, "service handoff or completion deadline expired")
    channel.settimeout(remaining)


def _read_only(fd):
    import fcntl

    return fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY


def _receive(channel, custody):
    rights = array("i")
    capacity = socket.CMSG_SPACE(2 * rights.itemsize)
    raw, ancillary, flags, _ = channel.recvmsg(
        len(GRANT_TAG) + GRANT.size, capacity, socket.MSG_CMSG_CLOEXEC,
    )
    malformed = False
    for level, kind, data in ancillary:
        if (level, kind) != (socket.SOL_SOCKET, socket.SCM_RIGHTS):
            malformed = True
            continue
        usable = len(data) - len(data) % rights.itemsize
        rights.frombytes(data[:usable])
        malformed |= usable != len(data)
    # Own every descriptor delivered by the kernel, including malformed grants.
    for fd in rights:
        custody.callback(os.close, fd)
    _require(not malformed and len(ancillary) == 1 and len(rights) == 2
             and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
             and len(raw) == len(GRANT_TAG) + GRANT.size and raw.startswith(GRANT_TAG)
             and all(fd > 2 and not os.get_inheritable(fd) and _read_only(fd) for fd in rights)
             and len(set(rights)) == 2, "handoff grant or descriptor roster differs")
    digest, mount_id, requested_us = GRANT.unpack(raw[len(GRANT_TAG):])
    _require(re.fullmatch(rb"[0-9a-f]{64}", digest) is not None
             and 0 < mount_id < 2**63 and 0 <= monotonic_us() - requested_us <= STARTUP_SECONDS * 1_000_000
             and requested_us > 0, "handoff grant values differ or expired")
    return digest.decode("ascii"), mount_id, requested_us, *rights


def _park():
    # The fixed systemd deadline and KillMode=control-group own termination.
    try:
        os.write(2, b"generated index service retained custody\n")
    except OSError:
        pass
    while True:
        signal.pause()


def _diagnostic_stage(stage):
    try:
        os.write(2, HANDOFF_PROGRESS_PREFIX + stage + b"\n")
    except OSError:
        pass


def run_protected_service(*, launcher_pid, source_sha, source_tree, prepare_index):
    """Run once from the pinned entry. The trusted factory owns fixture admission.

    The factory runs after grant validation and registers owned resources on
    the supplied stack. It returns IndexInputs with reviewed native host
    admission, protected fixture staging and original reservation ownership.
    It also owns writer and cgroup admission exclusion. A failed attempt
    remains with the service until the manager terminates the whole unit.
    """
    global _STARTED
    _require(not _STARTED and type(launcher_pid) is int and 1 < launcher_pid < 2**31
             and all(type(value) is str and re.fullmatch(r"[0-9a-f]{40}", value)
                     and value != "0" * 40 for value in (source_sha, source_tree))
             and callable(prepare_index), "invalid fixed service inputs or already used")
    _STARTED = True
    startup_until = monotonic() + STARTUP_SECONDS
    local = _local_manager()
    with ExitStack() as custody:
        named = _control_name()
        channel = custody.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET))
        _timeout(channel, startup_until)
        channel.connect(str(CONTROL))
        _peer(channel, launcher_pid)
        _require(os.path.samestat(named, _control_name()), "handoff socket name changed")
        _timeout(channel, startup_until)
        _require(channel.send(READY) == len(READY), "handoff ready packet was truncated")
        _timeout(channel, startup_until)
        digest, mount_id, requested_us, release_fd, receipt_fd = _receive(channel, custody)
        _diagnostic_stage(b"grant-decoded")
        _peer(channel, launcher_pid)
        _diagnostic_stage(b"peer-verified")

        def observe_launch(_phase):
            launch = read_launch_receipt(receipt_fd, digest)
            _require(_valid_launch(launch, source_sha, source_tree)
                     and _local_manager() == local == (launch.boot_id, launch.invocation_id, launch.main_pid)
                     and _observe_manager(launch.boot_id, requested_us) == (launch.invocation_id, launch.main_pid),
                     "launch receipt or live manager binding differs")
            return launch

        expected = observe_launch("admission")
        _diagnostic_stage(b"receipt-verified")
        release_mount = ReleaseMount(release_fd, mount_id)
        release_mount.verify()
        _diagnostic_stage(b"mount-verified")
        _require(monotonic() < startup_until, "service startup expired before fixture admission")
        cutoff = monotonic() + INDEX_SECONDS
        try:
            inputs = prepare_index(custody)
            _require(type(inputs) is IndexInputs and inputs.host.membership == CGROUP,
                     "factory did not provide the fixed protected index inputs")
            scope = IndexScope(expected=expected, source_sha=source_sha, source_tree=source_tree,
                               observe_launch=observe_launch, reservation=inputs.reservation,
                               anchor_fd=inputs.anchor_fd, reservation_fd=inputs.reservation_fd,
                               uid=inputs.host.uid, gid=inputs.host.gid, cutoff=cutoff, stack=custody)
            lease = IndexLease(host=inputs.host, arm=ARM, reservation=inputs.reservation,
                               anchor_fd=inputs.anchor_fd, reservation_fd=inputs.reservation_fd,
                               release_anchor_fd=release_mount.fd, git_directory=inputs.git_directory,
                               cutoff=cutoff, verify_scope=scope)
            result = complete_index(lease=lease, scope=scope, release_mount=release_mount)
            _diagnostic_stage(b"index-verified")
            _peer(channel, launcher_pid)
            _timeout(channel, lease.deadline)
            _require(channel.send(RETIRED) == len(RETIRED) and monotonic() < lease.deadline,
                     "retired service status was truncated or late")
            return result
        except BaseException:
            _park()
            raise
