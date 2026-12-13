"""Private root entry for one generated 0549 Linux checkout attempt."""

import ast
from contextlib import ExitStack
import ctypes
from dataclasses import dataclass
import errno
from hashlib import sha256
import os
from pathlib import Path
import signal
import socket
import stat
import sys
import time
from types import ModuleType


_UNIT_NAME = "ledgerful-0549-generated-checkout.service"
_MEMBERSHIP = "/system.slice/" + _UNIT_NAME
_SUPERVISOR = "supervisor"
_HOST_STAGE = Path("/run/ledgerful-0549-code/host")
_WORKER_STAGE = _HOST_STAGE.with_name("checkout")
_ENTRY = _HOST_STAGE / "linux_host_issuer.py"
_UNIT_FILE = Path("/etc/systemd/system") / _UNIT_NAME
_PYTHON = Path("/usr/bin/python3.12")
_SYSTEMD = Path("/usr/lib/systemd/systemd")
_CGROUP = Path("/sys/fs/cgroup")
_PROC = Path("/proc")
_ANCHOR = Path("/var/lib/ledgerful-0549/checkout")
_ACCOUNT = b"ledgerful-0549-worker"
_UID = _GID = 60549
_PYTHON_PIN = (8020928, "e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f")
_GIT_PIN = (4640384, "08ca4d2ee4d8915e86f1faaa52603752507c57af1d16d451dec9992bc9b6d801")
_UNIT_PIN = (892, "f25ad1c9c157795a0cdbab7003c1d131414183cf62d4ee9e19c501b065887f14")
_WORKER_PIN = (6332, "9290c77b3e5606eb9bdd3bf966a01d94f669b13dc1962ab4bb493bb23cdb8b5d")
_BOUNDARY_PIN = (17132, "958b49227c6f758f139bb0cd160373cfc6465e70e49c2e08e49c744a65c73cc4")
_PARENT_MODULES = (
    ("material_custody", 6295, "973f55247604cc5e851b7b8adcb644ec656ca3e6d57f94fc861d27c0f7028538"),
    ("generated_checkouts", 15163, "9b6b9af2e31081029f71ee4dcf5c16ab46035ecc2670155b7be148ff77542d5a"),
    ("linux_checkout_settlement", 5114, "6ab712ba17afb473e2770fcb66c87fedafe27d0d8fcbbd04a433f8314bc8da49"),
    ("linux_native_supervisor", 12188, "3b9b9ca74e9df172abbebb50ee23cf0066513d5a84dd36de128c692fd68de2b8"),
    ("linux_workspace_handoff", 6921, "05b02ca3d2110d0b1130b9ffaec0908b5bcdc0d2e584cfa81965db6c089f67fb"),
    ("linux_checkout_teardown", 10054, "ee1b735a5b344e6200beeb78620470efc1eff5396380ab9efc3ec159639b8889"),
    ("fixed_linux_checkout_service", 12294, "755200583cf09ede71f5615e5a9be97b8be719c7067b6186e56aab9d57a1795b"),
)
# These are the exact observed amd64 runtime bytes from public readback
# 49069636690, attempt 1, ubuntu24 image 20261129.29.1.
_LIB = Path("/usr/lib/x86_64-linux-gnu")
_LIB_PINS = (
    ("ld-linux-x86-64.so.2", 236616, "5fc0940888e9d2e1a00e66d6b1a559c36364ee867683652e1074fa576952cc3f"),
    ("libc.so.6", 2129424, "755a371e86cc9f564ab54f66140747700fb0a103f698f659f2060f707897e09a"),
    ("libexpat.so.1", 190728, "072ae554df205fdea5da6491ad04d431253b6c311610a039a9293e8c3c50f717"),
    ("libm.so.6", 952616, "5dcc4d25466e29ca390ed6fabb371c69b65dff6fa4e91c34561057a020d6994a"),
    ("libpcre2-8.so.0", 625344, "6075a70c30fd7216b9214ae50f2def0ce835092b034088ed9bd64c6a376c740f"),
    ("libz.so.1", 113000, "f61677c7bdb7c2aa2a243ea781bfd16afcb361cede7b4ef76127a9d8eb9a5242"),
)
_CAPABILITIES = sum(1 << bit for bit in (0, 1, 3, 5, 6, 7, 19))
_PROC_MAGIC = 0x9FA0
_CGROUP2_MAGIC = 0x63677270
_ADMISSION_SECONDS = 8
_PARENT_SECONDS = 123
_HOST = None
_ISSUED = False
_STARTUP_PHASE = None


class _AdmissionError(RuntimeError):
    pass


@dataclass(frozen=True)
class _Host:
    delegation_fd: int
    membership: str = _MEMBERSHIP
    uid: int = _UID
    gid: int = _GID
    interpreter_size: int = _PYTHON_PIN[0]
    interpreter_sha256: str = _PYTHON_PIN[1]


def _require(condition, reason):
    if not condition:
        raise _AdmissionError(reason)


def _hold(stack, fd):
    stack.callback(os.close, fd)
    return fd


def _trusted(info):
    return info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022


def _open_directory(stack, path):
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    with ExitStack() as walk:
        fd = _hold(walk, os.open("/", flags))
        _require(_trusted(os.fstat(fd)), "unprotected filesystem root")
        for part in path.parts[1:]:
            fd = _hold(walk, os.open(part, flags, dir_fd=fd))
            _require(_trusted(os.fstat(fd)), "unprotected directory")
        return _hold(stack, os.dup(fd))


def _read_only(fd):
    return bool(os.fstatvfs(fd).f_flag & os.ST_RDONLY)


def _open_file(stack, directory, name):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    return _hold(stack, os.open(name, flags, dir_fd=directory))


def _read_fd(fd, maximum):
    with os.fdopen(os.dup(fd), "rb") as stream:
        raw = stream.read(maximum + 1)
    _require(len(raw) <= maximum, "input size exceeds the bound")
    return raw


def _checked_pin(raw, pin):
    _require((len(raw), sha256(raw).hexdigest()) == pin, "fixed bytes differ")


def _pin(stack, path, pin, *, executable=False):
    directory = _open_directory(stack, path.parent)
    fd = _open_file(stack, directory, path.name)
    info = os.fstat(fd)
    _require(_read_only(directory) and _read_only(fd) and _trusted(info)
             and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
             and info.st_size == pin[0]
             and (not executable or info.st_mode & 0o6001 == 0o001),
             "fixed file is mutable, unprotected, or has the wrong type")
    raw = _read_fd(fd, pin[0])
    _checked_pin(raw, pin)
    return raw, fd


def _fs_type(fd):
    # Linux amd64 ABI. Aligned storage exceeds the native struct statfs size.
    data = (ctypes.c_long * 32)()
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fstatfs.argtypes = (ctypes.c_int, ctypes.c_void_p)
    libc.fstatfs.restype = ctypes.c_int
    if libc.fstatfs(fd, ctypes.byref(data)) != 0:
        raise OSError(ctypes.get_errno(), "0549 native host observation failed")
    return data[0]


def _read_at(directory, name, maximum=8192):
    with ExitStack() as opened:
        return _read_fd(_open_file(opened, directory, name), maximum)


def _fields(raw, delimiter):
    entries = [line.split(delimiter, 1) for line in raw.splitlines()]
    _require(all(len(entry) == 2 for entry in entries), "invalid kernel record")
    fields = {key: value.strip() for key, value in entries}
    _require(len(fields) == len(entries), "duplicate kernel field")
    return fields


def _mount_id(proc, pid, fd):
    raw = _read_at(proc, f"{pid}/fdinfo/{fd}")
    value = _fields(raw, b":").get(b"mnt_id", b"")
    _require(value.isdigit(), "mount identity unavailable")
    return int(value)


def _mount(mountinfo, *, match, path, fs):
    location = os.fsencode(path.as_posix())
    selected = []
    for line in mountinfo.splitlines():
        before, after = line.split(b" - ", 1)
        head, tail = before.split(), after.split()
        if int(head[0]) == match:
            selected.append((head[3], head[4], tail[0]))
        prefix = location + b"/"
        if head[4].startswith(prefix):
            component = head[4][len(prefix):].split(b"/", 1)[0]
            # Standard proc mounts such as sys/fs/binfmt_misc are outside
            # every task, magic link and fdinfo path this proof uses.
            task_path = component.isdigit() or component in (b"self", b"thread-self")
            _require(fs == b"proc" and not task_path, "kernel custody tree contains a submount")
    _require(selected == [(b"/", location, fs)], "kernel mount is not the exact filesystem root")


def _member(path):
    return ("0::" + path + "\n").encode("ascii")


def _protected_control(stack, directory, name):
    flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = _hold(stack, os.open(name, flags, dir_fd=directory))
    info = os.fstat(fd)
    _require(stat.S_ISREG(info.st_mode) and _trusted(info), "delegation control is not root-owned")
    if name in ("cgroup.procs", "cgroup.kill"):
        _require(info.st_mode & 0o200, "delegation control is not writable by its owner")


def _same_name(directory, name, fd):
    return os.path.samestat(os.fstat(fd), os.stat(name, dir_fd=directory, follow_symlinks=False))


def _child_directories(fd):
    with os.scandir(fd) as entries:
        return sorted(entry.name for entry in entries if entry.is_dir(follow_symlinks=False))


def _verify_cgroups(proc, pid, cgroup, root, supervisor):
    procs = str(pid).encode("ascii") + b"\n"
    _require(_same_name(cgroup, _MEMBERSHIP.lstrip("/"), root)
             and _same_name(root, _SUPERVISOR, supervisor)
             and _read_at(proc, f"{pid}/cgroup") == _member(_MEMBERSHIP + "/" + _SUPERVISOR)
             and _read_at(root, "cgroup.procs") == b""
             and _read_at(supervisor, "cgroup.procs") == procs
             and _read_at(supervisor, "cgroup.threads") == procs
             and _child_directories(root) == [_SUPERVISOR]
             and _child_directories(supervisor) == [],
             "fixed unit or sole supervisor membership differs")
    for fd in (root, supervisor):
        events = _fields(_read_at(fd, "cgroup.events"), b" ")
        _require(_read_at(fd, "cgroup.type") == b"domain\n" and events.get(b"populated") == b"1",
                 "fixed unit is not a populated cgroup domain")


def _kernel_tree(stack, pid):
    proc = _open_directory(stack, _PROC)
    cgroup = _open_directory(stack, _CGROUP)
    _require(_fs_type(proc) == _PROC_MAGIC and _fs_type(cgroup) == _CGROUP2_MAGIC
             and not _read_only(cgroup), "procfs or writable unified cgroupfs unavailable")
    mountinfo = _read_at(proc, f"{pid}/mountinfo", 512 * 1024)
    _mount(mountinfo, match=_mount_id(proc, pid, proc), path=_PROC, fs=b"proc")
    _mount(mountinfo, match=_mount_id(proc, pid, cgroup), path=_CGROUP, fs=b"cgroup2")
    root = _open_directory(stack, _CGROUP / _MEMBERSHIP.lstrip("/"))
    supervisor = _open_directory(stack, _CGROUP / _MEMBERSHIP.lstrip("/") / _SUPERVISOR)
    _require(os.getxattr(root, "user.delegate") == b"1"
             and _mount_id(proc, pid, cgroup) == _mount_id(proc, pid, root)
             == _mount_id(proc, pid, supervisor), "systemd delegation is absent or substituted")
    for directory in (root, supervisor):
        with ExitStack() as opened:
            for name in ("cgroup.procs", "cgroup.threads", "cgroup.subtree_control",
                         "cgroup.events", "cgroup.type", "cgroup.kill"):
                _protected_control(opened, directory, name)
    _verify_cgroups(proc, pid, cgroup, root, supervisor)
    return proc, cgroup, root, supervisor


def _initial_task():
    _require(sys.platform == "linux", "requires Linux")
    import resource

    _require(os.uname().machine == "x86_64"
             and sys.version_info[:2] == (3, 12)
             and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
             and sys.argv == [str(_ENTRY)] and Path.cwd() == Path("/")
             and os.getresuid() == os.getresgid() == (0, 0, 0)
             and os.getgroups() in ([], [0]) and os.getppid() == 1
             and os.execve in os.supports_fd and hasattr(os, "pidfd_open")
             and hasattr(os, "P_PIDFD") and hasattr(signal, "pidfd_send_signal")
             and resource.getrlimit(resource.RLIMIT_NOFILE)[0] == 4096,
             "requires the fixed private service invocation")
    _require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
             and not signal.pthread_sigmask(signal.SIG_BLOCK, []),
             "service cannot own child reaping")
    # Normalize native sigaction flags before the first child can exist.
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    _require(not any(name.startswith(("LD_", "PYTHON")) for name in os.environ),
             "service environment contains a runtime override")
    return os.getpid()


def _supervisor_probe(label, evaluate):
    global _STARTUP_PHASE
    _STARTUP_PHASE = label
    return evaluate()


_REQUESTED_CAPABILITIES = {
    0: "chown", 1: "dac-override", 3: "fowner", 5: "kill",
    6: "setgid", 7: "setuid", 19: "sys-ptrace",
}


def _setuid_bit(fields, key):
    raw = fields.get(key)
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= 16 or any(
        byte not in b"0123456789abcdefABCDEF" for byte in raw
    ):
        return "unknown"
    return "present" if int(raw, 16) & (1 << 7) else "missing"


def _setuid_provenance(proc, status):
    try:
        manager = _fields(_read_at(proc, "1/status", 32768), b":")
    except Exception:
        manager = {}
    return "-p1b-" + _setuid_bit(manager, b"CapBnd") + "-p1p-" + _setuid_bit(manager, b"CapPrm") \
        + "-sb-" + _setuid_bit(status, b"CapBnd") + "-se-" + _setuid_bit(status, b"CapEff")


def _capability_probe(field, raw, proc, status):
    global _STARTUP_PHASE
    name = {b"CapPrm": "prm", b"CapEff": "eff", b"CapBnd": "bnd"}[field]
    _STARTUP_PHASE = "supervisor-cap-" + name + "-malformed"
    value = int(raw, 16)
    missing = bool(_CAPABILITIES & ~value)
    extra = bool(value & ~_CAPABILITIES)
    relation = "both" if missing and extra else "missing" if missing else "extra" if extra else "equal"
    _STARTUP_PHASE = "supervisor-cap-" + name + "-" + relation
    if missing:
        absent = [label for bit, label in _REQUESTED_CAPABILITIES.items() if not value & (1 << bit)]
        _STARTUP_PHASE += "-" + (absent[0] if len(absent) == 1 else "multiple")
        if field == b"CapPrm" and absent == ["setuid"] and not extra:
            _STARTUP_PHASE += _setuid_provenance(proc, status)
    return value


def _verify_pid1_and_supervisor(stack, proc, pid):
    global _STARTUP_PHASE
    _STARTUP_PHASE = "supervisor-open-systemd"
    systemd = _open_file(stack, _open_directory(stack, _SYSTEMD.parent), _SYSTEMD.name)
    # procfs magic links are intentional here, only after authenticating procfs.
    _require(_supervisor_probe("supervisor-pid1-exe", lambda: (os.path.samestat(os.fstat(systemd), os.stat("1/exe", dir_fd=proc))))
             and _supervisor_probe("supervisor-pid1-trust", lambda: (_trusted(os.fstat(systemd)))) and _supervisor_probe("supervisor-pid1-file-type", lambda: (stat.S_ISREG(os.fstat(systemd).st_mode)))
             and _supervisor_probe("supervisor-pid1-readonly", lambda: (_read_only(systemd))) and _supervisor_probe("supervisor-pid1-comm", lambda: (_read_at(proc, "1/comm") == b"systemd\n"))
             and _supervisor_probe("supervisor-pid1-cgroup", lambda: (_read_at(proc, "1/cgroup") == _member("/init.scope")))
             and _supervisor_probe("supervisor-pid1-root", lambda: (os.path.samestat(os.stat("1/root", dir_fd=proc), os.stat("/")))),
             "PID 1 is not the installed system manager")
    expected_map = [b"0", b"0", b"4294967295"]
    _STARTUP_PHASE = "supervisor-status-read"
    status = _fields(_read_at(proc, f"{pid}/status", 32768), b":")
    _require(_supervisor_probe("supervisor-parent-pid", lambda: (status.get(b"PPid") == b"1")) and _supervisor_probe("supervisor-thread-count", lambda: (status.get(b"Threads") == b"1"))
             and _supervisor_probe("supervisor-no-new-privileges", lambda: (status.get(b"NoNewPrivs") == b"1")) and _supervisor_probe("supervisor-seccomp", lambda: (status.get(b"Seccomp") == b"2"))
             and _supervisor_probe("supervisor-sigign-present", lambda: (status.get(b"SigIgn", b""))) and _supervisor_probe("supervisor-sigchld-not-ignored", lambda: (not int(status[b"SigIgn"], 16) & (1 << (signal.SIGCHLD - 1))))
             and _supervisor_probe("supervisor-sigcgt-present", lambda: (status.get(b"SigCgt", b""))) and _supervisor_probe("supervisor-sigchld-not-caught", lambda: (not int(status[b"SigCgt"], 16) & (1 << (signal.SIGCHLD - 1))))
             and _supervisor_probe("supervisor-ambient-capabilities", lambda: (not int(status.get(b"CapAmb", b"1"), 16))) and _supervisor_probe("supervisor-inheritable-capabilities", lambda: (not int(status.get(b"CapInh", b"1"), 16)))
             and _supervisor_probe("supervisor-capability-sets", lambda: (all(_capability_probe(field, status.get(field, b"0"), proc, status) == _CAPABILITIES
                     for field in (b"CapPrm", b"CapEff", b"CapBnd"))))
             and _supervisor_probe("supervisor-uid-map", lambda: (_read_at(proc, f"{pid}/uid_map").split() == expected_map))
             and _supervisor_probe("supervisor-gid-map", lambda: (_read_at(proc, f"{pid}/gid_map").split() == expected_map))
             and _supervisor_probe("supervisor-children-empty", lambda: (_read_at(proc, f"{pid}/task/{pid}/children") == b"")),
             "supervisor task, privilege or reaper state differs")
    for name in ("pid", "user", "cgroup"):
        _STARTUP_PHASE = "supervisor-namespace-same-" + name
        _require(os.path.samestat(os.stat(f"1/ns/{name}", dir_fd=proc),
                                  os.stat(f"{pid}/ns/{name}", dir_fd=proc)),
                 "supervisor is outside the system manager namespaces")
    for name in ("mnt", "net"):
        _STARTUP_PHASE = "supervisor-namespace-private-" + name
        _require(not os.path.samestat(os.stat(f"1/ns/{name}", dir_fd=proc),
                                      os.stat(f"{pid}/ns/{name}", dir_fd=proc)),
                 "service requires private mount and network namespaces")


def _verify_stdio_and_inheritance(proc, pid, known):
    import fcntl

    # Opened attestation descriptors must all be CLOEXEC. A duplicate of
    # the proc-fd directory can appear in its own now-closed listing.
    with ExitStack() as temporary:
        flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
        fd_dir = _hold(temporary, os.open(f"{pid}/fd", flags, dir_fd=proc))
        observed = set()
        for item in os.listdir(fd_dir):
            fd = int(item)
            try:
                os.fstat(fd)
            except OSError as error:
                if error.errno != errno.EBADF:
                    raise
            else:
                observed.add(fd)
        _require(observed == {0, 1, 2, fd_dir, *known}
                 and all(not os.get_inheritable(fd) for fd in known),
                 "unexpected live or inherited descriptor")
    null = os.stat("/dev/null", follow_symlinks=False)
    _require(stat.S_ISCHR(null.st_mode) and null.st_uid == null.st_gid == 0
             and (os.major(null.st_rdev), os.minor(null.st_rdev)) == (1, 3)
             and os.path.samestat(null, os.fstat(0))
             and fcntl.fcntl(0, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
             and all(stat.S_ISSOCK(os.fstat(fd).st_mode)
                     and fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY
                     for fd in (1, 2)), "stdio is not the fixed systemd journal and null input")


def _account_id(raw):
    _require(0 < len(raw) <= 10 and raw.isdigit(), "local account ID is invalid")
    value = int(raw, 10)
    _require(value < (1 << 32) - 1, "local account ID is out of range")
    return value


def _verify_account(passwd, group, shadow):
    expected_uid = str(_UID).encode("ascii")
    expected_gid = str(_GID).encode("ascii")
    user_records = [line.split(b":") for line in passwd.splitlines()]
    group_records = [line.split(b":") for line in group.splitlines()]
    shadow_records = [line.split(b":") for line in shadow.splitlines()]
    _require(all(len(record) == 7 for record in user_records)
             and all(len(record) == 4 for record in group_records)
             and all(len(record) == 9 for record in shadow_records),
             "local account records are invalid")
    users = []
    for record in user_records:
        uid, gid = map(_account_id, record[2:4])
        if record[0] == _ACCOUNT or uid == _UID or gid == _GID:
            users.append(record)
    groups = []
    for record in group_records:
        gid = _account_id(record[2])
        if record[0] == _ACCOUNT or gid == _GID:
            groups.append(record)
    secrets = [record[1] for record in shadow_records if record[0] == _ACCOUNT]
    _require(len(users) == len(groups) == len(secrets) == 1
             and users[0][:4] == [_ACCOUNT, b"x", expected_uid, expected_gid]
             and users[0][5:] == [b"/nonexistent", b"/usr/sbin/nologin"]
             and groups[0] == [_ACCOUNT, b"x", expected_gid, b""]
             and secrets[0].startswith((b"!", b"*"))
             and all(_ACCOUNT not in record[3].split(b",") for record in group_records),
             "fixed worker identity is not isolated in local account records")

def _account_inputs(stack):
    etc = _open_directory(stack, Path("/etc"))
    data = []
    for name in ("passwd", "group", "shadow"):
        fd = _open_file(stack, etc, name)
        info = os.fstat(fd)
        # Ubuntu gives the root-owned shadow file the dedicated shadow GID.
        _require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
                 and info.st_nlink == 1 and _read_only(etc) and _read_only(fd),
                 "local account database is not protected")
        data.append(_read_fd(fd, 128 * 1024))
    _verify_account(*data)


def _worker_pins(raw):
    # The known bootstrap already describes the reviewed worker stage.
    # Read its literal values only after it passes its own exact pin.
    names = {"_MODULES", "_DATA"}
    values = {node.targets[0].id: ast.literal_eval(node.value)
              for node in ast.parse(raw).body
              if isinstance(node, ast.Assign) and len(node.targets) == 1
              and isinstance(node.targets[0], ast.Name) and node.targets[0].id in names}
    for name, size, digest in values["_MODULES"]:
        yield name + ".py", (size, digest)
    for name, size, digest in values["_DATA"]:
        yield name, (size, digest)


def _pin_runtime(stack, proc, pid):
    _, python = _pin(stack, _PYTHON, _PYTHON_PIN, executable=True)
    _require(os.path.samestat(os.fstat(python), os.stat(f"{pid}/exe", dir_fd=proc))
             and _read_at(proc, f"{pid}/cmdline") == b"\0".join(
                 map(os.fsencode, (_PYTHON, "-I", "-B", "-S", _ENTRY, ""))),
             "running interpreter or native invocation differs")
    _pin(stack, Path("/usr/bin/git"), _GIT_PIN, executable=True)
    for name, size, digest in _LIB_PINS:
        alias = _LIB / name
        canonical = alias.resolve(strict=True)
        _require(canonical.parent == _LIB and alias.lstat().st_uid == 0,
                 "protected runtime library alias differs")
        _pin(stack, canonical, (size, digest))
    _require(Path("/lib64/ld-linux-x86-64.so.2").resolve(strict=True)
             == _LIB / "ld-linux-x86-64.so.2"
             and not os.path.lexists("/etc/ld.so.preload"), "system loader path differs")


def _stage(stack):
    # PID 1 must initially execute the independently verified installed
    # issuer. The read-only fixed entry is held after that trust boundary.
    entry_dir = _open_directory(stack, _HOST_STAGE)
    entry = _open_file(stack, entry_dir, _ENTRY.name)
    entry_info = os.fstat(entry)
    _require(stat.S_ISREG(entry_info.st_mode) and _trusted(entry_info)
             and entry_info.st_nlink == 1 and _read_only(entry_dir)
             and _read_only(entry), "issuer entry is not protected")
    _pin(stack, _UNIT_FILE, _UNIT_PIN)
    _pin(stack, _HOST_STAGE / "linux_inventory_boundary.py", _BOUNDARY_PIN)
    raw, _ = _pin(stack, _WORKER_STAGE / "fixed_linux_checkout_worker.py", _WORKER_PIN)
    for name, pin in _worker_pins(raw):
        _pin(stack, _WORKER_STAGE / name, pin)
    return {name: _pin(stack, _HOST_STAGE / (name + ".py"), (size, digest))[0]
            for name, size, digest in _PARENT_MODULES}


def _load_parent(sources):
    names = ("linux_host_issuer", *sources)
    _require(not any(name in sys.modules for name in names), "private module slot already loaded")
    sys.modules["linux_host_issuer"] = sys.modules[__name__]
    try:
        for name, raw in sources.items():
            module = ModuleType(name)
            module.__file__ = str(_HOST_STAGE / (name + ".py"))
            sys.modules[name] = module
            exec(compile(raw, module.__file__, "exec"), module.__dict__)
    except BaseException:
        for name in names:
            sys.modules.pop(name, None)
        raise
    return sys.modules["fixed_linux_checkout_service"]


def _require_attested_service():
    global _ISSUED
    _require(_HOST is not None and not _ISSUED, "attested service is unavailable or used")
    _ISSUED = True
    return _HOST


def _park():
    # The original issuer and parent custody stays live during this wait.
    # The fixed manager deadline terminates the entire unit if proof failed.
    try:
        os.write(2, b"0549 generated checkout custody retained\n")
    except OSError:
        pass
    while True:
        signal.pause()


def _publish_completion(deadline):
    completed = b"0549 generated checkout complete and torn down\n"
    _require(time.monotonic() < deadline, "completion deadline expired after release")
    # Borrow the verified journald socket without changing its shared flags.
    output = socket.socket(fileno=1)
    try:
        _require(output.family == socket.AF_UNIX and output.type == socket.SOCK_STREAM
                 and output.gettimeout() is None, "completion requires the fixed journal stream")
        _require(output.getpeername() == "/run/systemd/journal/stdout",
                 "completion requires the fixed journal peer")
        _require(time.monotonic() < deadline, "completion deadline expired before send")
        count = output.send(completed, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
    finally:
        output.detach()
    _require(count == len(completed), "completion record was truncated")
    _require(time.monotonic() < deadline, "completion deadline expired during send")


def _service():
    global _HOST, _STARTUP_PHASE
    admitted_by = time.monotonic() + _ADMISSION_SECONDS
    complete_by = admitted_by + _PARENT_SECONDS
    _STARTUP_PHASE = "initial-task"
    pid = _initial_task()
    with ExitStack() as custody:
        # Check inherited fds before accumulating protected file handles.
        _STARTUP_PHASE = "stdio-inherited-fd"
        with ExitStack() as startup:
            proc = _open_directory(startup, _PROC)
            _require(_fs_type(proc) == _PROC_MAGIC, "procfs unavailable")
            _verify_stdio_and_inheritance(proc, pid, (proc,))
        _STARTUP_PHASE = "kernel-cgroup"
        proc, cgroup, root, supervisor = _kernel_tree(custody, pid)
        _STARTUP_PHASE = "supervisor"
        _verify_pid1_and_supervisor(custody, proc, pid)
        _STARTUP_PHASE = "runtime-binding"
        _pin_runtime(custody, proc, pid)
        _STARTUP_PHASE = "account-input"
        with ExitStack() as accounts:
            _account_inputs(accounts)
        _STARTUP_PHASE = "anchor"
        anchor = _open_directory(custody, _ANCHOR)
        _require(stat.S_IMODE(os.fstat(anchor).st_mode) == 0o755 and not _read_only(anchor),
                 "fixed workspace anchor is not writable and traversable")
        _require(not os.listdir(anchor), "checkout anchor contains earlier custody")
        _STARTUP_PHASE = "staged-modules"
        parent = _load_parent(_stage(custody))
        _verify_cgroups(proc, pid, cgroup, root, supervisor)
        _STARTUP_PHASE = "startup-deadline"
        _require(time.monotonic() < admitted_by, "fixed startup budget exhausted")
        _STARTUP_PHASE = None

        _HOST = _Host(root)
        try:
            result = parent._supervise_fixed_checkout_service()
            _require(_ISSUED and result.disposition == "checkout-complete-and-torn-down",
                     "retained parent could not prove teardown")
            _verify_cgroups(proc, pid, cgroup, root, supervisor)
            _require(_same_name(None, _ANCHOR, anchor) and not os.listdir(anchor)
                     and time.monotonic() < complete_by,
                     "fixed workspace or completion deadline differs")
        except Exception:
            _park()
        finally:
            _HOST = None
    _publish_completion(complete_by)


if __name__ == "__main__":
    try:
        _service()
    except Exception:
        if _STARTUP_PHASE is not None:
            os.write(2, ("0549 issuer refused:" + _STARTUP_PHASE + "\n").encode("ascii"))
        os.write(2, b"0549 generated checkout service refused\n")
        raise SystemExit(1) from None
