"""One fixed expression index launch under an already authenticated Linux issuer."""
from contextlib import ExitStack, contextmanager
from math import isfinite
from pathlib import Path
import os
import signal
import stat
import sys
from time import monotonic

from fixed_linux_checkout_service import (
    _close_child_fds, _own, _pipe, _send_byte, _stop_unadopted_child, _take_byte,
)
from linux_checkout_settlement import _boundary
from linux_native_supervisor import (
    _drop_worker_credentials, _own_direct_worker, _own_empty_leaf,
    _place_gated_worker, _settle_partial_worker, _verify_ready_worker,
)
from protected_index_owner import (
    ARMS, MAX_STREAM, Refusal, _fixed_recipe, _leaf_empty, exec_fixed_child, run_released_index,
)
from protected_index_staging import CHECKOUT_ANCHOR, INDEXER_PATH, hold_index_inputs


CLEANUP_SECONDS = 8
MAX_NATURAL_SECONDS = 180


def require(condition, message):
    if not condition:
        raise Refusal(message)


def _child(recipe, inputs, gate, ready, stdout, stderr, null, boundary, uid, gid, cutoff):
    for target, handle in enumerate((null, stdout, stderr)):
        os.dup2(handle.fileno(), target, inheritable=True)
    _close_child_fds({0, 1, 2, gate.fileno(), ready.fileno(), inputs.executable_fd, inputs.cwd_fd})
    _take_byte(gate, b"P", cutoff)
    _drop_worker_credentials(boundary, uid, gid)
    os.umask(0o077)
    _send_byte(ready, b"R", cutoff)
    ready.close()
    _take_byte(gate, b"X", cutoff)
    gate.close()
    exec_fixed_child(recipe, inputs.executable_fd, inputs.cwd_fd)


class _Gated:
    def __init__(self, lease, handles, gate, cutoff):
        self.lease = lease
        self.worker = lease.worker
        self.leaf = lease.leaf
        self.executable_fd = handles.executable_fd
        self.cwd_fd = handles.cwd_fd
        self.gate = gate
        self.cutoff = cutoff
        self.phase = "ready"
        self.peer = (self.worker.pid, lease.host.uid, lease.host.gid)

    def verify_placement_and_credentials(self, cutoff):
        require(cutoff == self.cutoff and self.phase in ("ready", "released"),
                "unexpected index placement observation")
        # The qualified helper checks the live pidfd, direct parent, credentials,
        # namespaces and dedicated leaf. It makes no argv or executable claim.
        peer = _verify_ready_worker(self.leaf, self.worker, uid=self.lease.host.uid,
                                    gid=self.lease.host.gid, cutoff=cutoff)
        require(peer == self.peer, "placed index worker identity changed")
        self.phase = "pre-exec-verified" if self.phase == "ready" else "exec-stop-verified"

    def release_exec(self, cutoff):
        require(cutoff == self.cutoff and self.phase == "pre-exec-verified",
                "the fixed index exec gate is unavailable")
        # Treat a failed or interrupted send as potentially released.
        self.lease.released = True
        self.phase = "released"
        _send_byte(self.gate, b"X", cutoff)
        self.gate.close()


def _eof_after_settle(reader):
    fd = reader.fileno()
    os.set_blocking(fd, False)
    try:
        return os.read(fd, 1) == b""
    except BlockingIOError:
        return False


class IndexLease:
    """The issuer must retain this object and its borrowed anchors until retirement.

    The caller establishes provider/fixture provenance and owns supervisor,
    reserved names, and work/state permissions. verify_scope reads that trusted
    state and authenticates the requested arm and phase. A refused or uncertain
    lease is consumed. If cleanup cannot prove settlement, the issuer must park
    with this object retained until the service manager stops the entire unit.
    """

    def __init__(self, *, host, arm, reservation, anchor_fd, reservation_fd,
                 release_anchor_fd, git_directory, cutoff, verify_scope):
        require(arm in ARMS and reservation.parent == CHECKOUT_ANCHOR
                and callable(verify_scope), "invalid fixed index lease")
        require(type(cutoff) in (int, float) and isfinite(cutoff)
                and monotonic() < cutoff <= monotonic() + MAX_NATURAL_SECONDS,
                "invalid index lease deadline")
        require(_is_native(), "index lease requires the qualified Linux supervisor")
        self.host = host
        self.arm = arm
        self.reservation = reservation
        self.anchor_fd = anchor_fd
        self.reservation_fd = reservation_fd
        self.release_anchor_fd = release_anchor_fd
        self.git_directory = git_directory
        self.cutoff = cutoff
        self.deadline = cutoff + CLEANUP_SECONDS
        self.verify_scope = verify_scope
        self.phase = "unused"
        self.released = False
        self.settled = False
        self.pid = self.worker = self.leaf = None
        self.inputs = ExitStack()
        self.resources = ExitStack()

    def _verify_reservation(self):
        anchor = os.fstat(self.anchor_fd)
        reservation = os.fstat(self.reservation_fd)
        require(stat.S_ISDIR(anchor.st_mode) and anchor.st_uid == 0 and not anchor.st_mode & 0o022
                and stat.S_ISDIR(reservation.st_mode)
                and os.path.samestat(anchor, os.stat(CHECKOUT_ANCHOR, follow_symlinks=False))
                and os.path.samestat(reservation, os.stat(self.reservation.name, dir_fd=self.anchor_fd,
                                                         follow_symlinks=False)),
                "held expression reservation or anchor changed")

    def checkpoint(self, arm, phase):
        expected = {"starting": "before-index", "collected": "after-index"}.get(self.phase)
        require(arm == self.arm and expected == phase and monotonic() < self.cutoff,
                "unexpected index lease checkpoint")
        self._verify_reservation()
        require(self.verify_scope(arm, phase) is True, "protected index scope refused")
        self.phase = "authorized" if phase == "before-index" else "observed"
        return True

    def run(self):
        require(self.phase == "unused", "index lease is already used")
        self.phase = "starting"
        try:
            return run_released_index(self, arm=self.arm, root=self.reservation, indexer=INDEXER_PATH,
                                      git_directory=self.git_directory, cutoff=self.cutoff)
        except BaseException:
            self.phase = "failed"
            raise

    @contextmanager
    def gated_index(self, recipe, cutoff):
        require(self.phase == "authorized" and self.cutoff == cutoff
                and recipe == _fixed_recipe(self.arm, self.reservation, INDEXER_PATH, self.git_directory),
                "unexpected fixed index gate request")
        self.phase = "launching"
        gate_write = None
        try:
            handles = self.inputs.enter_context(hold_index_inputs(
                release_anchor_fd=self.release_anchor_fd, reservation=self.reservation,
                reservation_fd=self.reservation_fd, arm=self.arm, uid=self.host.uid,
                gid=self.host.gid, cutoff=cutoff,
            ))
            require(handles.indexer == INDEXER_PATH and handles.checkout == recipe.cwd,
                    "held executable or checkout differs from the index recipe")
            self.leaf = self.resources.enter_context(
                _own_empty_leaf(self.host.delegation_fd, membership=self.host.membership)
            )
            gate_read, gate_write = _pipe(self.resources)
            ready_read, ready_write = _pipe(self.resources)
            out_read, out_write = _pipe(self.resources)
            err_read, err_write = _pipe(self.resources)
            null = _own(self.resources, os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC))
            ends = (gate_read, gate_write, ready_read, ready_write,
                    out_read, out_write, err_read, err_write, null)
            descriptors = {handle.fileno() for handle in ends} | {handles.executable_fd, handles.cwd_fd}
            require(len(descriptors) == len(ends) + 2 and min(descriptors) > 2
                    and max(out_read.fileno(), err_read.fileno()) < 1024
                    and monotonic() < cutoff, "invalid owned launch descriptors or cutoff")
            boundary = _boundary()
            self.pid = os.fork()
            if self.pid == 0:
                try:
                    _child(recipe, handles, gate_read, ready_write, out_write, err_write, null,
                           boundary, self.host.uid, self.host.gid, cutoff)
                finally:
                    os._exit(1)

            for handle in (gate_read, ready_write, out_write, err_write, null):
                handle.close()
            self.worker = self.resources.enter_context(_own_direct_worker(self.pid, out_read, err_read))
            require(self.worker.pid == self.pid and self.worker.stdout is out_read
                    and self.worker.stderr is err_read, "direct worker or capture ownership differs")
            _place_gated_worker(self.leaf, self.worker, cutoff)
            _send_byte(gate_write, b"P", cutoff)
            _take_byte(ready_read, b"R", cutoff)
            ready_read.close()
            gated = _Gated(self, handles, gate_write, cutoff)
            yield gated
            require(gated.phase == "exec-stop-verified" and self.worker.poll() == 0
                    and _leaf_empty(self.leaf) and _eof_after_settle(out_read)
                    and _eof_after_settle(err_read) and monotonic() < cutoff,
                    "indexer return lacks verified process and capture settlement")
            self.settled = True
            self.phase = "collected"
        except BaseException:
            try:
                if gate_write is not None:
                    gate_write.close()
            finally:
                self._settle_failure()
            raise

    def _settle_failure(self):
        deadline = min(self.deadline, monotonic() + CLEANUP_SECONDS)
        if self.worker is not None:
            result = _settle_partial_worker(self.leaf, self.worker, recipe_gated=not self.released,
                                            deadline=deadline, capture_limit=MAX_STREAM)
            self.settled = (result.disposition == "negative-settled" and result.payload_empty
                            and result.stdout_eof and result.stderr_eof and result.exit_code is not None)
        elif self.pid is not None:
            # P has not been sent and the child cannot run the recipe. The sole
            # reaper owns the unreaped PID even if pidfd admission failed.
            self.settled = _stop_unadopted_child(self.pid, deadline) and _leaf_empty(self.leaf)
        else:
            self.settled = self.leaf is None or _leaf_empty(self.leaf)

    def finish(self, *, consume_result, remove_scope):
        """Read the DB while held, close input names, then verify exact teardown.

        I/O callbacks belong to the authenticated issuer. consume_result must
        read back the settled database and assert the fixed fixture HEAD.
        remove_scope owns identity-bound descriptor-relative teardown and must
        remove only the exact reservation and dedicated empty leaf, by deadline.
        """
        require(self.phase == "observed" and self.settled and self.leaf is not None,
                "only a successful settled index can finish")
        self.phase = "finishing"
        self._verify_reservation()
        require(monotonic() < self.deadline and consume_result(self.reservation, self.reservation_fd,
                                                               self.deadline) is True,
                "held index readback refused")
        # The stager's final named-path checkpoint must precede any unlink.
        self.inputs.close()
        self._verify_reservation()
        require(monotonic() < self.deadline and _leaf_empty(self.leaf)
                and remove_scope(self.reservation, self.anchor_fd, self.reservation_fd,
                                 self.leaf, self.deadline) is True,
                "expression scope teardown refused")
        require(_absent_at(self.anchor_fd, self.reservation.name)
                and _absent_at(self.host.delegation_fd, Path(self.leaf.membership).name)
                and os.path.samestat(os.fstat(self.anchor_fd),
                                     os.stat(CHECKOUT_ANCHOR, follow_symlinks=False))
                and monotonic() < self.deadline, "expression scope remains or cleanup expired")
        self.resources.close()
        self.phase = "retired"


def _absent_at(directory, name):
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return True
    return False


def _is_native():
    return (sys.platform == "linux" and os.uname().machine == "x86_64" and hasattr(os, "pidfd_open") and hasattr(os, "P_PIDFD")
            and hasattr(os, "CLD_TRAPPED") and hasattr(signal, "pidfd_send_signal")
            and os.execve in os.supports_fd and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
            and os.getresuid() == os.getresgid() == (0, 0, 0))
