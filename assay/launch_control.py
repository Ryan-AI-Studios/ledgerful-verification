"""Launcher side of the fixed protected index handoff."""

from array import array
from contextlib import ExitStack, contextmanager
import ctypes
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import select
import socket
import stat
import struct
import subprocess
import sys
import time

from . import launch_receipt, mount_custody

CONTROL_DIRECTORY = Path("/run/ledgerful-0550-generated-index")
CONTROL_SOCKET = CONTROL_DIRECTORY / "control.sock"
SYSTEMD_LIBRARY = "/usr/lib/x86_64-linux-gnu/libsystemd.so.0"
SUPERVISOR = launch_receipt.CGROUP + "/supervisor"
READY = b"LF0550-READY-v1"
GRANT = b"LF0550-GRANT-v1\0"
RETIRED = b"LF0550-RETIRED-v1"
TERMINAL = {
    "Id": launch_receipt.UNIT, "LoadState": "loaded", "ActiveState": "inactive", "SubState": "dead",
    "Result": "success", "MainPID": "0", "ControlPID": "0", "NRestarts": "0", "ExecMainCode": "1",
    "ExecMainStatus": "0",
}
REPORT_FIELDS = (*TERMINAL, "InvocationID", "ExecMainPID", "ExecMainStartTimestampMonotonic",
                 "ExecMainExitTimestampMonotonic")


class ControlError(RuntimeError):
    pass


def _require(condition, message):
    if not condition:
        raise ControlError(message)


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    _require(0 < remaining <= 180, "invalid or expired control deadline")
    return remaining


def _receive(channel, expected, deadline):
    channel.settimeout(_remaining(deadline))
    data, ancillary, flags, _ = channel.recvmsg(len(expected) + 1, 0)
    _require(data == expected and not ancillary and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC),
             "unexpected service control packet")


def _terminal_snapshot(deadline):
    run = subprocess.run(
        ["/usr/bin/systemctl", "--system", "--no-pager", "--all",
         "--property=" + ",".join(REPORT_FIELDS), "show", launch_receipt.UNIT],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="strict",
        check=True, timeout=min(3, _remaining(deadline)), env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    )
    values = {}
    for line in run.stdout.splitlines():
        name, separator, value = line.partition("=")
        _require(separator and name in REPORT_FIELDS and name not in values,
                 "unexpected terminal manager field")
        values[name] = value
    _require(values.keys() == set(REPORT_FIELDS), "missing terminal manager field")
    print("generated-index-stage: terminal-manager-snapshot-read", file=sys.stderr, flush=True)
    return values


def _exit_time(snapshot, task, boot, observed):
    mismatches = [field for field, value in TERMINAL.items() if snapshot.get(field) != value]
    for field in mismatches:
        print("generated-index-terminal-mismatch: " + field, file=sys.stderr, flush=True)
    if (snapshot["ExecMainPID"] == "0" and snapshot["ExecMainStartTimestampMonotonic"] in ("", "0")
            and snapshot["ExecMainExitTimestampMonotonic"] in ("", "0")):
        print("generated-index-stage: terminal-execution-record-empty", file=sys.stderr, flush=True)
    if snapshot["Result"] == "exit-code" and snapshot["ExecMainCode"] == "1":
        print("generated-index-stage: terminal-service-exit-code", file=sys.stderr, flush=True)
    _require(not mismatches, "authenticated service did not retire normally")
    started = launch_receipt._positive_decimal(snapshot["ExecMainStartTimestampMonotonic"])
    ended = launch_receipt._positive_decimal(snapshot["ExecMainExitTimestampMonotonic"])
    checks = (
        ("boot", boot == task.boot),
        ("invocation", snapshot["InvocationID"] in ("", "0" * 32, task.invocation)),
        ("process", snapshot["ExecMainPID"] == str(task.pid)),
        ("started", started == task.started),
        ("interval", task.earliest_start <= started <= ended <= observed),
    )
    for name, valid in checks:
        if not valid:
            print("generated-index-terminal-mismatch: " + name, file=sys.stderr, flush=True)
    _require(all(valid for _, valid in checks), "terminal manager does not bind the original attempt")
    return ended


def _verify_names(directory_fd, socket_identity=None):
    actual = os.fstat(directory_fd)
    named = os.stat(CONTROL_DIRECTORY, follow_symlinks=False)
    _require(not os.get_inheritable(directory_fd) and os.path.samestat(actual, named)
             and stat.S_ISDIR(actual.st_mode) and actual.st_uid == actual.st_gid == 0
             and stat.S_IMODE(actual.st_mode) == 0o700, "protected control directory changed")
    if socket_identity is not None:
        named = CONTROL_SOCKET.lstat()
        _require(os.path.samestat(socket_identity, named) and stat.S_ISSOCK(named.st_mode)
                 and named.st_uid == named.st_gid == 0 and stat.S_IMODE(named.st_mode) == 0o600,
                 "protected control socket changed")


def _retain_manager_unit(stack):
    """Keep the exact unit alive until original terminal readback is complete."""
    library = ctypes.CDLL(SYSTEMD_LIBRARY)
    pointer = ctypes.c_void_p
    string = ctypes.c_char_p
    library.sd_bus_open_system.argtypes = (ctypes.POINTER(pointer),)
    library.sd_bus_open_system.restype = ctypes.c_int
    library.sd_bus_close_unref.argtypes = (pointer,)
    library.sd_bus_close_unref.restype = pointer
    library.sd_bus_set_method_call_timeout.argtypes = (pointer, ctypes.c_uint64)
    library.sd_bus_set_method_call_timeout.restype = ctypes.c_int
    library.sd_bus_get_fd.argtypes = (pointer,)
    library.sd_bus_get_fd.restype = ctypes.c_int
    library.sd_bus_call_method.argtypes = (pointer, string, string, string, string, pointer,
                                         ctypes.POINTER(pointer), string)
    library.sd_bus_call_method.restype = ctypes.c_int
    library.sd_bus_message_unref.argtypes = (pointer,)
    library.sd_bus_message_unref.restype = pointer

    bus = pointer()
    _require(library.sd_bus_open_system(ctypes.byref(bus)) >= 0 and bus,
             "could not open the system bus for terminal custody")
    stack.callback(library.sd_bus_close_unref, bus)
    fd = library.sd_bus_get_fd(bus)
    _require(fd > 2 and not os.get_inheritable(fd), "system bus descriptor is not held")
    _require(library.sd_bus_set_method_call_timeout(bus, 3_000_000) >= 0,
             "could not set the terminal custody timeout")
    reply = pointer()
    try:
        _require(library.sd_bus_call_method(
            bus, b"org.freedesktop.systemd1", b"/org/freedesktop/systemd1",
            b"org.freedesktop.systemd1.Manager", b"RefUnit", None, ctypes.byref(reply),
            b"s", string(launch_receipt.UNIT.encode("ascii")),
        ) >= 0 and reply, "system manager refused the unit reference")
    finally:
        if reply:
            library.sd_bus_message_unref(reply)
    print("generated-index-stage: terminal-manager-reference-held", file=sys.stderr, flush=True)


@dataclass(frozen=True)
class _ServiceTask:
    pid: int
    invocation: str
    boot: str
    earliest_start: int
    started: int
    pidfd: int
    proc_fd: int
    namespace_fd: int

    def verify(self, deadline):
        _remaining(deadline)
        monitor = select.poll()
        monitor.register(self.pidfd, select.POLLIN)
        _require(not monitor.poll(0), "protected service process has exited")
        manager = launch_receipt._observe_manager(self.boot, self.earliest_start)
        _require(manager == (self.invocation, self.pid), "systemd invocation changed")
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        with os.fdopen(os.open("cgroup", flags, dir_fd=self.proc_fd), "rb") as source:
            _require(source.read(4097) == f"0::{SUPERVISOR}\n".encode(),
                     "service is outside the fixed supervisor subgroup")
        _require(os.path.samestat(os.fstat(self.namespace_fd), os.stat("ns/mnt", dir_fd=self.proc_fd))
                 and not monitor.poll(0), "protected service namespace or lifetime changed")
        _remaining(deadline)


def _pin_task(stack, pid, invocation, boot, earliest_start, started, deadline):
    pidfd = os.pidfd_open(pid)
    stack.callback(os.close, pidfd)
    proc_fd = os.open(f"/proc/{pid}", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    stack.callback(os.close, proc_fd)
    # Open the kernel namespace link while the pidfd and proc directory
    # continue to identify the task independently of the numeric lookup.
    namespace_fd = os.open("ns/mnt", os.O_RDONLY | os.O_CLOEXEC, dir_fd=proc_fd)
    stack.callback(os.close, namespace_fd)
    _require(not os.path.samestat(os.fstat(namespace_fd), os.stat("/proc/self/ns/mnt")),
             "protected service shares the launcher mount namespace")
    task = _ServiceTask(pid, invocation, boot, earliest_start, started, pidfd, proc_fd, namespace_fd)
    task.verify(deadline)
    return task


def _open_receipt(stack, directory_fd, expected_digest):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(launch_receipt.RECEIPT_NAME, flags, dir_fd=directory_fd)
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    _require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
             and stat.S_IMODE(info.st_mode) == 0o400 and info.st_nlink == 1
             and 0 < info.st_size <= 16384 and not os.get_inheritable(fd),
             "unprotected launch receipt descriptor")
    raw = os.pread(fd, info.st_size + 1, 0)
    _require(len(raw) == info.st_size and hashlib.sha256(raw).hexdigest() == expected_digest,
             "launch receipt bytes differ from the authenticated write")
    return fd


class ParkedService:
    """The launch caller retains both granted descriptors through completion."""

    def __init__(self, channel, task, receipt_fd, receipt_sha256, startup_deadline, deadline):
        self._channel = channel
        self._task = task
        self._receipt_fd = receipt_fd
        self._receipt_sha256 = receipt_sha256
        self._startup_deadline = startup_deadline
        self._deadline = deadline
        self._phase = "parked"

    @property
    def mount_namespace_fd(self):
        _require(self._phase == "parked", "service is no longer parked")
        self._task.verify(self._startup_deadline)
        return self._task.namespace_fd

    @property
    def journal_identity(self):
        return self._task.boot, self._task.invocation, self._task.pid

    @property
    def startup_deadline(self):
        return self._startup_deadline

    def verify_live(self):
        self._task.verify(self._deadline)

    def grant(self, release_fd, expected_mount_id):
        _require(self._phase == "parked", "service grant already attempted")
        self._phase = "refused"
        self._task.verify(self._startup_deadline)
        _require(release_fd != self._receipt_fd and release_fd > 2
                 and not os.get_inheritable(release_fd)
                 and type(expected_mount_id) is int and 0 < expected_mount_id < 2**63
                 and mount_custody._fd_mount_id(release_fd) == expected_mount_id,
                 "release mount descriptor differs from the original preparation")
        digest = bytes.fromhex(self._receipt_sha256)
        _require(len(digest) == 32, "invalid receipt digest")
        message = GRANT + struct.pack("!64sQQ", digest.hex().encode("ascii"),
                                      expected_mount_id, self._task.earliest_start)
        descriptors = array("i", [release_fd, self._receipt_fd])
        self._channel.settimeout(_remaining(self._startup_deadline))
        sent = self._channel.sendmsg([message], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, descriptors)])
        _require(sent == len(message), "incomplete service grant")
        self._phase = "granted"

    def wait_for_retirement(self):
        """Require the acknowledgement and terminal records for the original task."""
        _require(self._phase == "granted", "no grant to retire")
        self._phase = "refused"
        _receive(self._channel, RETIRED, self._deadline)
        print("generated-index-stage: retirement-acknowledged", file=sys.stderr, flush=True)
        monitor = select.poll()
        monitor.register(self._task.pidfd, select.POLLIN)
        _require(monitor.poll(int(_remaining(self._deadline) * 1000)), "service process did not exit")
        print("generated-index-stage: original-service-exited", file=sys.stderr, flush=True)
        while True:
            status = _terminal_snapshot(self._deadline)
            if status["ActiveState"] not in ("active", "deactivating"):
                break
            _require(status["ExecMainPID"] == str(self._task.pid)
                     and status["InvocationID"] == self._task.invocation,
                     "systemd replaced the original service during retirement")
            time.sleep(min(0.02, _remaining(self._deadline)))
        end = _exit_time(status, self._task, launch_receipt.current_boot_id(), launch_receipt.monotonic_us())
        self._phase = "retired"
        return self._task.started, end


@contextmanager
def start_parked_service(
    custody_fd, provider_raw, *, expected_provider_sha256, expected_source_sha,
    expected_source_tree, expected_image_version, deadline,
):
    """Start an already validated unit, including its protected environment file.

    The caller owns terminal manager checks and cleanup after the start request,
    including when any later authentication step raises.
    """
    _require(sys.platform == "linux" and os.geteuid() == os.getegid() == 0,
             "control requires the hosted Linux root launcher")
    _verify_names(custody_fd)
    provider_options = dict(expected_provider_sha256=expected_provider_sha256,
                            expected_source_sha=expected_source_sha,
                            expected_source_tree=expected_source_tree,
                            expected_image_version=expected_image_version)
    launch_receipt.validate_provider_input(provider_raw, **provider_options)
    with ExitStack() as stack:
        _retain_manager_unit(stack)
        before = launch_receipt._manager_properties()
        _require(before["Id"] == launch_receipt.UNIT and before["LoadState"] == "loaded"
                 and before["ActiveState"] == "inactive" and before["NRestarts"] == "0"
                 and before["MainPID"] == before["ExecMainPID"] == "0"
                 and before["InvocationID"] in ("", "0" * 32)
                 and before["ExecMainStartTimestampMonotonic"] == "0",
                 "systemd unit did not begin idle and unused")
        listener = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET))
        listener.bind(os.fspath(CONTROL_SOCKET))
        os.chmod(CONTROL_SOCKET, 0o600)
        socket_identity = CONTROL_SOCKET.lstat()
        _verify_names(custody_fd, socket_identity)
        listener.listen(1)
        boot = launch_receipt.current_boot_id()
        earliest_start = launch_receipt.monotonic_us()
        startup_deadline = min(deadline, time.monotonic() + 40)
        subprocess.run(["/usr/bin/systemctl", "--system", "--no-block", "--job-mode=fail",
                        "start", launch_receipt.UNIT],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       check=True, timeout=min(5, _remaining(startup_deadline)),
                       env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        listener.settimeout(_remaining(startup_deadline))
        channel, _ = listener.accept()
        stack.enter_context(channel)
        _verify_names(custody_fd, socket_identity)
        invocation, pid = launch_receipt._observe_manager(boot, earliest_start)
        credentials = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("=iII"))
        _require(struct.unpack("=iII", credentials) == (pid, 0, 0),
                 "control peer differs from the authenticated service process")
        observed = launch_receipt._manager_properties()
        started = launch_receipt._positive_decimal(observed["ExecMainStartTimestampMonotonic"])
        _require(observed["InvocationID"] == invocation and observed["ExecMainPID"] == str(pid)
                 and earliest_start <= started <= launch_receipt.monotonic_us(),
                 "service start timestamp does not bind the protected peer")
        task = _pin_task(stack, pid, invocation, boot, earliest_start, started, startup_deadline)
        _receive(channel, READY, startup_deadline)
        task.verify(startup_deadline)
        digest = launch_receipt.write_launch_receipt(
            custody_fd, provider_raw, request_boot_id=boot, requested_monotonic_us=earliest_start,
            **provider_options,
        )
        receipt_fd = _open_receipt(stack, custody_fd, digest)
        task.verify(startup_deadline)
        yield ParkedService(channel, task, receipt_fd, digest, startup_deadline, deadline)
