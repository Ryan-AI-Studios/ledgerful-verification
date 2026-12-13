"""Fixed private parent splice. Attached to the fixed private Linux host issuer."""

from contextlib import ExitStack
from dataclasses import dataclass, replace
from hashlib import sha256
from pathlib import Path
import os
import select
import signal
import stat
import time

from linux_host_issuer import _require_attested_service
from generated_checkouts import CustodyError, _reserve_supervisor_workspace
from linux_checkout_settlement import Settlement, _boundary, _settle_admitted_payload
from linux_native_supervisor import (
    _WORKER_ENDPOINT_FD, _delegate_reservation, _drop_worker_credentials,
    _install_worker_endpoint, _own_direct_worker, _own_empty_leaf,
    _place_gated_worker, _settle_partial_worker, _verify_ready_worker,
)
from linux_checkout_teardown import _ANCHOR, _finish_natural_checkout
from linux_workspace_handoff import (
    _new_private_endpoints, _offer_reserved_workspace, _open_reservation,
)


_INTERPRETER = Path("/usr/bin/python3.12")
_WORKER = Path("/run/ledgerful-0549-code/checkout/fixed_linux_checkout_worker.py")
_WORKER_SIZE = 6332
_WORKER_SHA256 = "9290c77b3e5606eb9bdd3bf966a01d94f669b13dc1962ab4bb493bb23cdb8b5d"
_ARGV = ("/usr/bin/python3", "-I", "-B", "-S", _WORKER.as_posix())
_ENV = {"LC_ALL": "C"}
_NATURAL_SECONDS = 120
_CLEANUP_SECONDS = 3
_HANDOFF_SECONDS = 1.0
_CAPTURE_LIMIT = 64 * 1024
_CUSTODY = None


@dataclass(frozen=True)
class _Run:
    disposition: str
    settlement: Settlement


@dataclass
class _Attempt:
    host: object
    scope: object
    resources: ExitStack
    leaf: object = None
    pid: int | None = None
    worker: object = None
    captures: tuple = ()
    recipe_gated: bool = True
    directories: tuple = ()
    delegation_identity: os.stat_result | None = None
    settlement: Settlement | None = None
    teardown_started: bool = False
    teardown_stage: str = "pending"
    namespace_absent: bool = False
    release_error: str | None = None


class _Fd:
    def __init__(self, descriptor):
        self._descriptor = descriptor

    def fileno(self):
        return self._descriptor

    def close(self):
        if self._descriptor >= 0:
            descriptor, self._descriptor = self._descriptor, -1
            os.close(descriptor)


def _own(stack, descriptor):
    handle = _Fd(descriptor)
    stack.callback(handle.close)
    return handle


def _pipe(stack):
    read, write = os.pipe2(os.O_CLOEXEC)
    return _own(stack, read), _own(stack, write)


def _open_protected(stack, path, size, digest, *, executable=False):
    for ancestor in path.parents:
        info = ancestor.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise CustodyError("0549 fixed exec ancestor is not protected")
    if type(size) is not int or not 0 < size <= 32 * 1024 * 1024:
        raise CustodyError("0549 fixed exec size attestation is invalid")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    handle = _own(stack, os.open(path, flags))
    info = os.fstat(handle.fileno())
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
            or info.st_size != size or (executable and not info.st_mode & 0o001)):
        raise CustodyError("0549 fixed exec file is not protected")
    with os.fdopen(os.dup(handle.fileno()), "rb") as source:
        raw = source.read(size + 1)
    if len(raw) != size or sha256(raw).hexdigest() != digest:
        raise CustodyError("0549 fixed exec bytes differ from attestation")
    return handle


def _take_byte(handle, token, cutoff):
    poller = select.poll()
    poller.register(handle.fileno(), select.POLLIN)
    remaining = cutoff - time.monotonic()
    if remaining <= 0 or not poller.poll(int(remaining * 1000)):
        raise CustodyError("0549 launch gate deadline expired")
    if os.read(handle.fileno(), 1) != token or time.monotonic() >= cutoff:
        raise CustodyError("0549 launch gate token or deadline differs")


def _send_byte(handle, token, cutoff):
    if time.monotonic() >= cutoff or os.write(handle.fileno(), token) != 1:
        raise CustodyError("0549 launch gate token could not be sent")


def _close_child_fds(keep):
    # The attested service supplies genuine procfs. The enumeration itself
    # closes its directory FD, so EBADF from that entry is harmless.
    import errno

    descriptors = {int(name) for name in os.listdir("/proc/self/fd")}
    for descriptor in descriptors - keep:
        try:
            os.close(descriptor)
        except OSError as error:
            if error.errno != errno.EBADF:
                raise


def _exec_placed_child(gate, ready, out, err, endpoint, interpreter, null, boundary,
                       fcntl, uid, gid, cutoff):
    # Before either token, only this reviewed parent-owned setup can run.
    def high(descriptor):
        return fcntl.fcntl(descriptor, fcntl.F_DUPFD_CLOEXEC, _WORKER_ENDPOINT_FD + 1)

    gate = _Fd(high(gate.fileno()))
    ready = _Fd(high(ready.fileno()))
    interpreter = _Fd(high(interpreter.fileno()))
    endpoint_copy = endpoint.dup()
    # All launch descriptors must originate above the attested stdio.
    for fd, stream in enumerate((null, out, err)):
        os.dup2(stream.fileno(), fd, inheritable=True)
    _close_child_fds({0, 1, 2, gate.fileno(), ready.fileno(),
                      interpreter.fileno(), endpoint_copy.fileno()})
    _take_byte(gate, b"P", cutoff)
    _drop_worker_credentials(boundary, uid, gid)
    _install_worker_endpoint(endpoint_copy)
    os.chdir("/")
    os.umask(0o077)
    _send_byte(ready, b"R", cutoff)
    ready.close()
    _take_byte(gate, b"X", cutoff)
    gate.close()
    os.execve(interpreter.fileno(), _ARGV, _ENV)


def _stop_unadopted_child(pid, deadline):
    """Recover only the returned direct child before any gate release."""
    while time.monotonic() < deadline:
        waited, _ = os.waitpid(pid, os.WNOHANG)
        if waited == pid:
            return True
        # The attested service is the sole reaper. An unreaped child PID
        # remains reserved, so this signal cannot target a reused identity.
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        time.sleep(max(0, min(0.01, deadline - time.monotonic())))
    return False


def _offer(supervisor, scope, peer, cutoff):
    remaining = cutoff - time.monotonic()
    if remaining <= 0:
        raise CustodyError("0549 handoff deadline expired")
    supervisor.settimeout(min(_HANDOFF_SECONDS, remaining / 2))
    with _offer_reserved_workspace(supervisor, scope, admitted_peer=peer):
        return time.monotonic() < cutoff


def _supervise_fixed_checkout_service():
    # The issuer must establish the private service lifetime before any
    # reservation, leaf, descriptor or child is created by this splice.
    host = _require_attested_service()
    return _run_attested_checkout_service(host)


def _run_attested_checkout_service(host):
    global _CUSTODY
    if _CUSTODY is not None:
        raise CustodyError("0549 service already owns a checkout attempt")
    if (os.execve not in os.supports_fd or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL
            or os.getresuid() != (0, 0, 0) or os.getresgid() != (0, 0, 0)):
        raise CustodyError("0549 fixed service cannot establish direct child ownership")

    cutoff = time.monotonic() + _NATURAL_SECONDS
    deadline = cutoff + _CLEANUP_SECONDS
    with ExitStack() as lifetime:
        interpreter = _open_protected(lifetime, _INTERPRETER, host.interpreter_size,
                                      host.interpreter_sha256, executable=True)
        _open_protected(lifetime, _WORKER, _WORKER_SIZE, _WORKER_SHA256)
        boundary = _boundary()
        scope = _reserve_supervisor_workspace(_ANCHOR)
        attempt = _Attempt(host, scope, lifetime)
        _CUSTODY = attempt
        try:
            settlement = _launch_and_settle(attempt, interpreter, boundary,
                                            cutoff, deadline)
            try:
                scope.preflight()
            except CustodyError:
                settlement = replace(settlement, disposition="retain", reason="reservation-custody-lost")
            attempt.settlement = settlement
        finally:
            # Keep handles and the one-run identity in service custody until
            # trusted teardown or recovery. Even an exception parks custody.
            attempt.resources = lifetime.pop_all()
    if settlement.disposition != "natural-success":
        return _Run(settlement.disposition, settlement)
    if not _finish_natural_checkout(attempt, deadline):
        disposition = ("namespace-absent-release-incomplete"
                       if attempt.teardown_stage == "release-incomplete" else "retain")
        return _Run(disposition, settlement)
    _CUSTODY = None
    return _Run("checkout-complete-and-torn-down", settlement)


def _launch_and_settle(attempt, interpreter, boundary, cutoff, deadline):
    lifetime, host, scope = attempt.resources, attempt.host, attempt.scope
    directories = _open_reservation(scope, lifetime)
    attempt.directories = directories
    _delegate_reservation(scope, directories, uid=host.uid, gid=host.gid)
    attempt.delegation_identity = os.fstat(host.delegation_fd)
    leaf = lifetime.enter_context(_own_empty_leaf(host.delegation_fd, membership=host.membership))
    attempt.leaf = leaf
    supervisor, endpoint = _new_private_endpoints(_HANDOFF_SECONDS)
    lifetime.enter_context(supervisor)
    lifetime.enter_context(endpoint)
    gate_read, gate_write = _pipe(lifetime)
    ready_read, ready_write = _pipe(lifetime)
    out_read, out_write = _pipe(lifetime)
    err_read, err_write = _pipe(lifetime)
    attempt.captures = (out_read, err_read)
    null = _own(lifetime, os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC))
    launch_handles = (gate_read, gate_write, ready_read, ready_write, out_read, out_write,
                      err_read, err_write, null, interpreter, supervisor, endpoint)
    if any(handle.fileno() <= 2 for handle in launch_handles) or time.monotonic() >= cutoff:
        raise CustodyError("0549 launch descriptors or deadline are unavailable")
    import fcntl

    pid = os.fork()
    if pid == 0:
        try:
            _exec_placed_child(gate_read, ready_write, out_write, err_write, endpoint,
                               interpreter, null, boundary, fcntl, host.uid, host.gid, cutoff)
        finally:
            os._exit(1)

    attempt.pid = pid
    try:
        for handle in (gate_read, ready_write, out_write, err_write, null, endpoint):
            handle.close()
        worker = lifetime.enter_context(_own_direct_worker(pid, out_read, err_read))
        attempt.worker = worker
    except BaseException:
        try:
            if not _stop_unadopted_child(pid, deadline):
                raise CustodyError("0549 unadopted child cleanup deadline expired")
            attempt.pid = None
        finally:
            gate_write.close()
            supervisor.close()
        raise

    offered = False
    try:
        _place_gated_worker(leaf, worker, cutoff)
        _send_byte(gate_write, b"P", cutoff)
        _take_byte(ready_read, b"R", cutoff)
        ready_read.close()
        peer = _verify_ready_worker(leaf, worker, uid=host.uid, gid=host.gid, cutoff=cutoff)
        attempt.recipe_gated = False
        _send_byte(gate_write, b"X", cutoff)
        gate_write.close()
        offered = _offer(supervisor, scope, peer, cutoff)
    except (OSError, CustodyError):
        pass
    finally:
        try:
            with ExitStack() as channels:
                channels.callback(supervisor.close)
                channels.callback(gate_write.close)
        finally:
            if offered:
                settlement = _settle_admitted_payload(
                    leaf.control_path, worker, cutoff, deadline, stdout_limit=_CAPTURE_LIMIT,
                    stderr_limit=_CAPTURE_LIMIT, require_checkout_marker=True,
                )
            else:
                settlement = _settle_partial_worker(leaf, worker, recipe_gated=attempt.recipe_gated,
                                                    deadline=deadline, capture_limit=_CAPTURE_LIMIT)
    return settlement
