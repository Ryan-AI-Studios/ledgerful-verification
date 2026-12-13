"""Private Linux wire increment for the fixed 0549 checkout worker."""

import array
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import socket
import stat
import struct
import sys

from generated_checkouts import CustodyError, _checkout_context, _SupervisorWorkspace

_HELLO = b"ledgerful-0549-worker-v1"
_RESERVATION = b"ledgerful-0549-reservation-v1"
_CREDENTIALS = struct.Struct("=iII")
_INT_BYTES = array.array("i").itemsize
_DIRECTORY_COUNT = 3


def _arm(endpoint):
    if (sys.platform != "linux" or endpoint.family != socket.AF_UNIX
            or endpoint.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_SEQPACKET
            or endpoint.gettimeout() is None or endpoint.gettimeout() <= 0):
        raise CustodyError("0549 handoff requires a bounded Linux private packet socket")
    endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)


def _new_private_endpoints(timeout):
    """Arm both endpoints before the platform can launch or send any packet."""
    if sys.platform != "linux":
        raise CustodyError("0549 Linux handoff is unavailable on this platform")
    supervisor, worker = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        for endpoint in (supervisor, worker):
            endpoint.settimeout(timeout)
            _arm(endpoint)
    except BaseException:
        supervisor.close()
        worker.close()
        raise
    return supervisor, worker


def _receive(endpoint, expected_payload, expected_peer, directory_count, lifetime):
    # Reserve enough room to collect all delivered descriptors even on rejection.
    ancillary_size = socket.CMSG_SPACE(_CREDENTIALS.size)
    ancillary_size += socket.CMSG_SPACE(_DIRECTORY_COUNT * _INT_BYTES)
    payload, ancillary, flags, _ = endpoint.recvmsg(
        len(expected_payload) + 1, ancillary_size, socket.MSG_CMSG_CLOEXEC
    )
    credentials = []
    descriptors = []
    malformed = False
    for level, kind, data in ancillary:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            received = array.array("i")
            remainder = len(data) % _INT_BYTES
            received.frombytes(data[:len(data) - remainder])
            for descriptor in received:
                lifetime.callback(os.close, descriptor)
                descriptors.append(descriptor)
            malformed |= bool(remainder) or not received
        elif (level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS
                and len(data) == _CREDENTIALS.size):
            credentials.append(_CREDENTIALS.unpack(data))
        else:
            malformed = True
    if (malformed or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            or payload != expected_payload or credentials != [expected_peer]
            or len(descriptors) != directory_count):
        raise CustodyError("0549 handoff packet failed credential or capability checks")
    return descriptors


def _send(endpoint, payload, directories=()):
    ancillary = []
    if directories:
        ancillary.append((socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", directories)))
    if endpoint.sendmsg([payload], ancillary) != len(payload):
        raise CustodyError("0549 handoff packet was not sent in full")


def _open_reservation(scope, lifetime):
    scope.preflight(unused=True)
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_RDONLY
    anchor = os.open(scope.anchor, flags)
    lifetime.callback(os.close, anchor)
    parent = os.open(scope.parent.name, flags, dir_fd=anchor)
    lifetime.callback(os.close, parent)
    scratch = os.open(scope.scratch.name, flags, dir_fd=parent)
    lifetime.callback(os.close, scratch)
    directories = (anchor, parent, scratch)
    expected = (scope.anchor_id, scope.parent_id, scope.scratch_id)
    for descriptor, identity in zip(directories, expected, strict=True):
        if not os.path.samestat(os.fstat(descriptor), identity):
            raise CustodyError("0549 handoff directory changed before transfer")
    return directories


@contextmanager
def _offer_reserved_workspace(endpoint, scope, *, admitted_peer):
    """Offer once to the fixed worker while retaining the opened reservation."""
    with endpoint, ExitStack() as lifetime:
        try:
            _arm(endpoint)
            pid, uid, gid = admitted_peer
            if ((os.getuid(), os.geteuid(), os.getgid(), os.getegid()) != (0, 0, 0, 0)
                    or pid <= 1 or uid <= 0 or gid <= 0):
                raise CustodyError("0549 handoff requires separate supervisor and worker identities")
            _receive(endpoint, _HELLO, (pid, uid, gid), 0, lifetime)
            _send(endpoint, _RESERVATION, _open_reservation(scope, lifetime))
        except OSError as err:
            raise CustodyError("0549 supervisor handoff failed") from err
        endpoint.close()
        yield


def _scope_from_directories(descriptors):
    anchor, parent, scratch = (Path(os.readlink(f"/proc/self/fd/{fd}")) for fd in descriptors)
    anchor_id, parent_id, scratch_id = (os.fstat(fd) for fd in descriptors)
    if not all(stat.S_ISDIR(identity.st_mode) and identity.st_ino
               for identity in (anchor_id, parent_id, scratch_id)):
        raise CustodyError("0549 handoff requires identifiable directory handles")
    scope = _SupervisorWorkspace(anchor, anchor_id, parent, parent_id, scratch_id)
    if not anchor.is_absolute() or scratch != scope.scratch:
        raise CustodyError("0549 handoff directory layout is invalid")
    scope.preflight(unused=True)
    return scope


@contextmanager
def _accept_reserved_workspace(endpoint):
    """Consume the fixed bootstrap endpoint once and hold directory handles."""
    with endpoint, ExitStack() as lifetime:
        try:
            _arm(endpoint)
            supervisor_pid = os.getppid()
            if (supervisor_pid <= 1 or os.getuid() <= 0 or os.geteuid() <= 0
                    or os.getgid() <= 0 or os.getegid() <= 0):
                raise CustodyError("0549 worker requires a separate direct supervisor")
            _send(endpoint, _HELLO)
            directories = _receive(endpoint, _RESERVATION, (supervisor_pid, 0, 0),
                                   _DIRECTORY_COUNT, lifetime)
            if os.getppid() != supervisor_pid:
                raise CustodyError("0549 supervisor changed during handoff")
            scope = _scope_from_directories(directories)
        except OSError as err:
            raise CustodyError("0549 worker handoff failed") from err
        endpoint.close()
        yield scope


@contextmanager
def _prepare_fixed_linux_worker_checkouts(endpoint, *, git_pin):
    """Fixed bootstrap entry into the existing supervised materializer."""
    with _accept_reserved_workspace(endpoint) as scope:
        with _checkout_context(scope.parent, git_pin, supervision=scope) as checkout:
            yield checkout
