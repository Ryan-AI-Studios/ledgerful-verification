"""Provision one release mount inside the authenticated parked service namespace."""

from array import array
from contextlib import ExitStack
import ctypes
import errno
import math
import os
import select
import signal
import socket
import stat
import struct
import sys
from time import monotonic

from protected_index_release_provision import VerifiedProvenance, provision_release

from .launch_control import ParkedService
from .mount_custody import (
    RELEASE_MOUNT, RELEASE_SOURCE, ReleaseMount, _fd_mount_id, _open_release_name, parse_mountinfo,
)


_READY = b"LF0550-SEALED-v1\0"
_MOUNT_ID = struct.Struct("!Q")
_MAX_SECONDS = 39
_MAX_BUNDLE = 4 * 1024 * 1024
_MS_RDONLY = 1
_MS_NOSUID = 2
_MS_NODEV = 4
_MS_REMOUNT = 32
_PR_SET_PDEATHSIG = 1
_TMPFS_OPTIONS = b"size=128m,mode=0755,uid=0,gid=0"
_SAFE_ENVIRONMENT = {"PATH", "LC_ALL", "LANG", "TZ"}


class NamespaceReleaseError(RuntimeError):
    """Refuse release handoff and leave uncertain mount custody to the launcher."""


class ReleaseHelperUnsettled(NamespaceReleaseError):
    """The launcher remains sole reaper of this signaled direct child."""

    def __init__(self, pid):
        super().__init__("launcher must retain and reap the signaled release helper")
        self.pid = pid


def _require(condition, reason):
    if not condition:
        raise NamespaceReleaseError(reason)


def _remaining(deadline):
    remaining = deadline - monotonic()
    _require(remaining > 0, "release namespace provisioning timed out")
    return remaining


def _native_parent():
    _require(sys.platform == "linux" and os.uname().machine == "x86_64"
             and os.getresuid() == os.getresgid() == (0, 0, 0)
             and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
             and os.listdir("/proc/self/task") == [str(os.getpid())]
             and set(os.environ) <= _SAFE_ENVIRONMENT,
             "release provisioning needs the isolated credential-free root launcher")


def _read_only(fd):
    import fcntl

    return fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY


def _mount_at(fd, flags, *, source=None, filesystem=None, options=None):
    mount = ctypes.CDLL(None, use_errno=True).mount
    mount.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p)
    mount.restype = ctypes.c_int
    if mount(source, f"/proc/thread-self/fd/{fd}".encode("ascii"), filesystem, flags, options) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def _hold(stack, fd):
    stack.callback(os.close, fd)
    return fd


def _mounts():
    with open("/proc/thread-self/mountinfo", "rb") as handle:
        data = handle.read(512 * 1024 + 1)
    _require(len(data) <= 512 * 1024, "release namespace mountinfo exceeded its bound")
    return parse_mountinfo(data.decode("utf-8", errors="surrogateescape"))


def _build_mount(stack, *, mountpoint_identity, archive_fd, provenance, retained_bundle, deadline):
    parent = _hold(stack, os.open("/run", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC))
    original = _hold(stack, _open_release_name())
    info = os.fstat(original)
    original_mount_id = _fd_mount_id(original)
    mounts = _mounts()
    mount_parent = mounts.get(original_mount_id)
    _require((info.st_dev, info.st_ino) == mountpoint_identity and info.st_uid == info.st_gid == 0
             and stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o755
             and not os.listdir(original) and _fd_mount_id(parent) == original_mount_id
             and mount_parent is not None and not mount_parent.propagation
             and not any(item.point == RELEASE_MOUNT or item.point.startswith(RELEASE_MOUNT + "/")
                         for item in mounts.values()),
             "fresh root release mountpoint or its private parent differs")
    _remaining(deadline)
    _mount_at(original, _MS_NODEV | _MS_NOSUID, source=RELEASE_SOURCE.encode("ascii"),
              filesystem=b"tmpfs", options=_TMPFS_OPTIONS)
    release_fd = _hold(stack, _open_release_name())
    mount_id = _fd_mount_id(release_fd)
    mounted = _mounts().get(mount_id)
    _require(mounted is not None and mount_id != original_mount_id and mounted.parent_id == original_mount_id
             and (mounted.root, mounted.point, mounted.filesystem, mounted.source) ==
             ("/", RELEASE_MOUNT, "tmpfs", RELEASE_SOURCE)
             and not mounted.propagation and {"rw", "nodev", "nosuid"} <= mounted.options
             and "rw" in mounted.super_options and "noexec" not in mounted.options,
             "fresh private release tmpfs identity differs")
    _remaining(deadline)
    provisioned = provision_release(archive_fd=archive_fd, release_anchor_fd=release_fd,
                                    provenance=provenance, retained_bundle=retained_bundle)
    _require(provisioned.mount_id == mount_id and _fd_mount_id(release_fd) == mount_id,
             "provisioned executable is outside the held release mount")
    _remaining(deadline)
    # The provisioner has closed its writer handles. Remount the original superblock.
    _mount_at(release_fd, _MS_REMOUNT | _MS_RDONLY | _MS_NODEV | _MS_NOSUID)
    held = ReleaseMount(release_fd, mount_id)
    held.verify()
    _require(_read_only(release_fd) and not os.get_inheritable(release_fd),
             "sealed release descriptor does not have read-only custody")
    _remaining(deadline)
    return held


def _child(parent_pid, channel, namespace_fd, namespace_identity, archive_fd, mountpoint_identity,
           provenance, retained_bundle, deadline):
    # Die with the original launcher. No command interpreter or environment crosses setns.
    libc = ctypes.CDLL(None, use_errno=True)
    _require(libc.prctl(_PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0) == 0 and os.getppid() == parent_pid,
             "release helper parent disappeared")
    keep = {0, 1, 2, channel.fileno(), namespace_fd, archive_fd}
    for name in os.listdir("/proc/self/fd"):
        fd = int(name)
        if fd not in keep:
            try:
                os.close(fd)
            except OSError as exc:
                # The completed listdir may contain its own now-closed lookup fd.
                if exc.errno != errno.EBADF:
                    raise
    os.environ.clear()
    _remaining(deadline)
    os.setns(namespace_fd, os.CLONE_NEWNS)
    _require(os.path.samestat(os.stat("/proc/thread-self/ns/mnt"), namespace_identity),
             "release helper entered a different mount namespace")
    with ExitStack() as opened:
        held = _build_mount(opened, mountpoint_identity=mountpoint_identity, archive_fd=archive_fd,
                            provenance=provenance, retained_bundle=retained_bundle, deadline=deadline)
        message = _READY + _MOUNT_ID.pack(held.expected_mount_id)
        channel.settimeout(_remaining(deadline))
        _require(channel.sendmsg([message], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                              array("i", [held.fd]))]) == len(message),
                 "sealed release handoff was truncated")


def _receive(channel, temporary, deadline):
    rights = array("i")
    size = len(_READY) + _MOUNT_ID.size
    channel.settimeout(_remaining(deadline))
    raw, controls, flags, _ = channel.recvmsg(size, socket.CMSG_SPACE(rights.itemsize), socket.MSG_CMSG_CLOEXEC)
    malformed = False
    for level, kind, data in controls:
        if (level, kind) != (socket.SOL_SOCKET, socket.SCM_RIGHTS):
            malformed = True
            continue
        whole = len(data) - len(data) % rights.itemsize
        rights.frombytes(data[:whole])
        malformed |= whole != len(data)
    for fd in rights:
        _hold(temporary, fd)
    _require(not malformed and len(controls) == len(rights) == 1
             and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
             and len(raw) == size and raw.startswith(_READY),
             "release helper did not return one sealed descriptor")
    mount_id, = _MOUNT_ID.unpack(raw[len(_READY):])
    fd = rights[0]
    info = os.fstat(fd)
    mount_flags = os.fstatvfs(fd).f_flag
    _require(mount_id > 0 and fd > 2 and not os.get_inheritable(fd) and _read_only(fd)
             and stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
             and stat.S_IMODE(info.st_mode) == 0o755 and _fd_mount_id(fd) == mount_id
             and mount_flags & os.ST_RDONLY and not mount_flags & os.ST_NOEXEC,
             "received sealed release descriptor identity differs")
    return ReleaseMount(fd, mount_id)


def provision_namespace_release(*, parked_service, mountpoint_identity, archive_fd,
                                provenance, retained_bundle, deadline, custody):
    """Return the original sealed release FD held by the caller's custody stack.

    The launcher must keep the parked service, its namespace and the original
    root 0755 directory exclusively controlled. On any uncertainty, do not
    grant, reuse or unmount the target here. Keep it until manager termination.
    A child stuck past the deadline is signaled and must be supervised by the
    launcher, which is its sole reaper.
    """
    _native_parent()
    _require(type(parked_service) is ParkedService and type(provenance) is VerifiedProvenance
             and type(retained_bundle) is bytes and 0 < len(retained_bundle) <= _MAX_BUNDLE
             and type(mountpoint_identity) is tuple and len(mountpoint_identity) == 2
             and all(type(value) is int and value >= 0 for value in mountpoint_identity)
             and mountpoint_identity[1] > 0 and type(archive_fd) is int and archive_fd > 2
             and not os.get_inheritable(archive_fd) and _read_only(archive_fd)
             and type(deadline) in (int, float) and math.isfinite(deadline),
             "invalid release namespace inputs")
    deadline = min(deadline, monotonic() + _MAX_SECONDS)
    namespace_fd = parked_service.mount_namespace_fd
    _require(namespace_fd > 2 and archive_fd != namespace_fd and not os.get_inheritable(namespace_fd),
             "invalid held mount namespace descriptor")
    namespace_identity = os.fstat(namespace_fd)
    _require(not os.path.samestat(namespace_identity, os.stat("/proc/thread-self/ns/mnt")),
             "service mount namespace must differ from the root launcher's namespace")
    _remaining(deadline)
    parent_pid = os.getpid()
    receive, deliver = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with receive, deliver:
        pid = os.fork()
        if pid == 0:
            try:
                receive.close()
                _child(parent_pid, deliver, namespace_fd, namespace_identity, archive_fd,
                       mountpoint_identity, provenance, retained_bundle, deadline)
            except BaseException:
                os._exit(1)
            os._exit(0)

        deliver.close()
        reaped = False
        with ExitStack() as helper, ExitStack() as received:
            try:
                pidfd = _hold(helper, os.pidfd_open(pid))
                held = _receive(receive, received, deadline)
                poller = select.poll()
                poller.register(pidfd, select.POLLIN)
                _require(poller.poll(max(1, math.ceil(_remaining(deadline) * 1_000))),
                         "release helper did not exit by its deadline")
                observed, status = os.waitpid(pid, os.WNOHANG)
                reaped = observed == pid
                _require(reaped and os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0,
                         "release helper did not exit successfully")
                _require(parked_service.mount_namespace_fd == namespace_fd
                         and os.path.samestat(os.fstat(namespace_fd), namespace_identity),
                         "parked service mount namespace changed before release handoff")
                _remaining(deadline)
                custody.enter_context(received.pop_all())
                return held
            finally:
                if not reaped:
                    # No other reaper can recycle this child PID while it is owned here.
                    observed, _ = os.waitpid(pid, os.WNOHANG)
                    if observed != pid:
                        try:
                            os.kill(pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        observed, _ = os.waitpid(pid, os.WNOHANG)
                        if observed != pid:
                            raise ReleaseHelperUnsettled(pid)
