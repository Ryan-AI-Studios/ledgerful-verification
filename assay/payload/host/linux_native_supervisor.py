"""Private Linux authority primitives for the fixed 0549 supervisor.

The checked-in assembly has no fixed child bootstrap. The supervisor entry
fails before mutation until that bootstrap and its native launch owner exist.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import ctypes
import errno
import os
import select
import signal
import stat
import sys
import time

from generated_checkouts import CustodyError
from linux_checkout_settlement import Settlement, _boundary, _settle_admitted_payload


_WORKER_ENDPOINT_FD = 9


def _install_worker_endpoint(endpoint):
    """Install the only inherited private capability in the fixed exec slot."""
    source = endpoint.fileno()
    if source == _WORKER_ENDPOINT_FD:
        os.set_inheritable(source, True)
        return
    try:
        os.fstat(_WORKER_ENDPOINT_FD)
    except OSError as err:
        if err.errno != errno.EBADF:
            raise
    else:
        raise CustodyError("0549 worker exec slot is already occupied")
    os.dup2(source, _WORKER_ENDPOINT_FD, inheritable=True)
    endpoint.close()


def _require_native_linux_supervisor():
    if sys.platform != "linux":
        raise CustodyError("0549 native supervisor requires Linux")
    raise CustodyError("0549 fixed native child recipe and launch owner are unavailable")


def _delegate_reservation(scope, directories, *, uid, gid):
    """Apply checkout rights through the three held reservation descriptors."""
    if any(type(identity) is not int or identity <= 0 for identity in (uid, gid)):
        raise CustodyError("0549 requires a dedicated non-root worker identity")
    scope.preflight(unused=True)
    anchor, parent, scratch = directories
    expected = (scope.anchor_id, scope.parent_id, scope.scratch_id)
    for descriptor, identity in zip(directories, expected, strict=True):
        current = os.fstat(descriptor)
        if (not os.path.samestat(current, identity)
                or not stat.S_ISDIR(current.st_mode)
                or current.st_uid != 0 or current.st_mode & 0o022):
            raise CustodyError("0549 reservation is not exclusively rooted")
    if stat.S_IMODE(os.fstat(parent).st_mode) != 0o700:
        raise CustodyError("0549 reservation parent must start private")
    if stat.S_IMODE(os.fstat(scratch).st_mode) != 0o700:
        raise CustodyError("0549 reservation scratch must start private")

    # The path-based materializer must be able to open and traverse the
    # anchor. Protected ancestors prevent replacement by a non-root worker.
    for path in (scope.anchor, *scope.anchor.parents):
        current = path.lstat()
        required = 0o005 if path == scope.anchor else 0o001
        if (not stat.S_ISDIR(current.st_mode) or current.st_uid != 0
                or current.st_mode & 0o022 or current.st_mode & required != required):
            raise CustodyError("0549 reservation ancestors are not stable and traversable")
    if not os.path.samestat(scope.anchor.lstat(), os.fstat(anchor)):
        raise CustodyError("0549 reservation anchor changed")

    # Keep parent private until scratch has the exact worker rights. The
    # worker gains no ability to replace the scratch name in its parent.
    os.fchown(scratch, uid, gid)
    os.fchmod(scratch, 0o700)
    os.fchmod(parent, 0o755)
    given = os.fstat(scratch)
    retained = os.fstat(parent)
    if ((given.st_uid, given.st_gid, stat.S_IMODE(given.st_mode)) != (uid, gid, 0o700)
            or (retained.st_uid, stat.S_IMODE(retained.st_mode)) != (0, 0o755)):
        raise CustodyError("0549 reservation permissions did not take effect")
    scope.preflight(unused=True)


class _OwnedDirectWorker:
    """Pidfd-backed direct child and its exclusive readable capture pipes."""

    def __init__(self, pid, pidfd, stdout, stderr):
        self.pid = pid
        self._pidfd = pidfd
        self.stdout = stdout
        self.stderr = stderr
        self._exit = None

    def _observe(self, *, reap):
        if self._exit is not None:
            return self._exit
        options = os.WEXITED | os.WNOHANG
        if not reap:
            options |= os.WNOWAIT
        event = os.waitid(os.P_PIDFD, self._pidfd, options)
        if event is None:
            return None
        if event.si_pid != self.pid:
            raise CustodyError("0549 direct worker wait identity changed")
        if event.si_code == os.CLD_EXITED:
            result = event.si_status
        elif event.si_code in (os.CLD_KILLED, os.CLD_DUMPED):
            result = -event.si_status
        else:
            raise CustodyError("0549 direct worker wait was not terminal")
        if reap:
            self._exit = result
        return result

    def poll(self):
        return self._observe(reap=True)

    def _require_live(self, cutoff):
        if time.monotonic() >= cutoff or self._observe(reap=False) is not None:
            raise CustodyError("0549 direct worker exited or exceeded launch cutoff")

    def _kill_gated(self, deadline):
        """Terminate a direct child still blocked before the recipe can run."""
        if time.monotonic() >= deadline:
            return False
        if self._observe(reap=False) is None:
            try:
                signal.pidfd_send_signal(self._pidfd, signal.SIGKILL)
            except ProcessLookupError:
                pass
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        poller = select.poll()
        poller.register(self._pidfd, select.POLLIN)
        ready = poller.poll(min(int(remaining * 1000), 2_147_483_647))
        return bool(ready and time.monotonic() < deadline and self.poll() is not None)

@contextmanager
def _own_direct_worker(pid, stdout, stderr):
    """Own the direct wait handle after a future guarded fork.

    The fixed owner must disable competing child reaping before the fork and
    retain both capture streams for the entire context, including partial
    settlement. The child stays gated through initial placement.
    """
    if type(pid) is not int or pid <= 1:
        raise CustodyError("0549 requires an owned direct child")
    import fcntl

    descriptors = [stream.fileno() for stream in (stdout, stderr)]
    captures = [os.fstat(descriptor) for descriptor in descriptors]
    if (not all(stat.S_ISFIFO(info.st_mode) for info in captures)
            or os.path.samestat(*captures)
            or any(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY
                   for fd in descriptors)):
        raise CustodyError("0549 requires two separate capture pipes")
    pidfd = os.pidfd_open(pid)
    try:
        worker = _OwnedDirectWorker(pid, pidfd, stdout, stderr)
        # A live or waitable child is required. A nonchild pidfd produces
        # ECHILD even when a process with that PID is live.
        worker._observe(reap=False)
        yield worker
    finally:
        os.close(pidfd)


def _drop_worker_credentials(boundary, uid, gid):
    """Drop credentials in the trusted pre-recipe child after placement."""
    if any(type(identity) is not int or identity <= 0 for identity in (uid, gid)):
        raise CustodyError("0549 requires a dedicated non-root worker identity")
    os.setgroups([])
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)
    if boundary.LIBC.prctl(boundary.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number))
    if (os.getresuid() != (uid,) * 3 or os.getresgid() != (gid,) * 3
            or os.getgroups()):
        raise CustodyError("0549 worker credential drop did not take effect")


def _place_gated_worker(leaf, worker, cutoff):
    """Move a still-gated child through the owned leaf's pinned control path."""
    worker._require_live(cutoff)
    _boundary().populate_file(leaf.control_path / "cgroup.procs", worker.pid)
    worker._require_live(cutoff)
    _verify_placement(leaf, worker)


def _verify_placement(leaf, worker):
    proc = Path("/proc") / str(worker.pid)
    membership = (proc / "cgroup").read_text(encoding="ascii").splitlines()
    members = (leaf.control_path / "cgroup.procs").read_text(encoding="ascii").splitlines()
    if membership != ["0::" + leaf.membership] or members != [str(worker.pid)]:
        raise CustodyError("0549 direct worker is not alone in the dedicated leaf")
    if (Path("/proc/self/cgroup").read_text(encoding="ascii").splitlines()
            == membership):
        raise CustodyError("0549 supervisor entered the payload leaf")


def _verify_ready_worker(leaf, worker, *, uid, gid, cutoff):
    """Read kernel state while the owned direct child remains unreaped."""
    worker._require_live(cutoff)
    _verify_placement(leaf, worker)
    proc = Path("/proc") / str(worker.pid)
    try:
        status = dict(line.split(":", 1) for line in
                      (proc / "status").read_text(encoding="ascii").splitlines())
        capabilities = tuple(int(status[field], 16)
                             for field in ("CapInh", "CapPrm", "CapEff", "CapAmb"))
    except (KeyError, ValueError) as err:
        raise CustodyError("0549 cannot read kernel worker credentials") from err
    if (status.get("PPid", "").split() != [str(os.getpid())]
            or status.get("Uid", "").split() != [str(uid)] * 4
            or status.get("Gid", "").split() != [str(gid)] * 4
            or status.get("Groups", "?").split()
            or status.get("NoNewPrivs", "").split() != ["1"]
            or any(capabilities)):
        raise CustodyError("0549 kernel worker credentials do not match admission")
    for namespace in ("pid", "user", "cgroup", "mnt"):
        if not os.path.samestat((proc / "ns" / namespace).stat(),
                                (Path("/proc/self/ns") / namespace).stat()):
            raise CustodyError("0549 worker left the trusted supervisor namespaces")
    worker._require_live(cutoff)
    return worker.pid, uid, gid


@dataclass(frozen=True)
class _OwnedLeaf:
    descriptor: int
    membership: str

    @property
    def control_path(self):
        return Path("/proc/self/fd") / str(self.descriptor)


@contextmanager
def _own_empty_leaf(root, *, membership):
    """Create one fresh leaf relative to a held private delegation root.

    The fixed service launch owner must establish and retain root custody,
    genuine procfs and unified cgroupfs, and sole authority to admit or move
    tasks. The leaf remains on disk for the outer owner to settle and remove.
    """
    name = "0549-worker"
    if not membership.startswith("/") or membership.endswith("/"):
        raise CustodyError("0549 dedicated leaf requires the fixed component")
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_RDONLY
    root_info = os.fstat(root)
    if (not stat.S_ISDIR(root_info.st_mode)
            or root_info.st_uid != 0 or root_info.st_mode & 0o022):
        raise CustodyError("0549 delegated root is not exclusively owned")
    os.mkdir(name, mode=0o755, dir_fd=root)
    leaf_fd = os.open(name, flags, dir_fd=root)
    try:
        leaf = _OwnedLeaf(leaf_fd, membership + "/" + name)
        control = leaf.control_path
        if ((control / "cgroup.type").read_text(encoding="ascii").strip() != "domain"
                or not (control / "cgroup.kill").is_file()
                or _boundary().populated(control)):
            raise CustodyError("0549 requires an empty cgroup v2 domain leaf with kill control")
        yield leaf
    finally:
        os.close(leaf_fd)


def _settle_partial_worker(leaf, worker, *, recipe_gated, deadline, capture_limit):
    """Settle a failed launch and preserve retain on incomplete proof."""
    started = time.monotonic()
    try:
        if recipe_gated and not worker._kill_gated(deadline):
            return Settlement("retain", "gated-worker-reap-unproven")
        return _settle_admitted_payload(
            leaf.control_path, worker, started, deadline,
            stdout_limit=capture_limit, stderr_limit=capture_limit,
        )
    except (OSError, ValueError, CustodyError):
        return Settlement("retain", "partial-worker-control-error")
