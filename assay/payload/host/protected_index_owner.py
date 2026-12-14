"""Protected, fixed generated-only released Linux index command."""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from time import monotonic, sleep
from typing import ContextManager, Protocol
import ctypes
import os
import select
import signal
import stat
import sys

ARMS = ("expression-exact", "expression-pending")
INDEXER_SIZE = 99390488
INDEXER_SHA = "7f41ee93d573c663c08a1255251720776a77bb0c9a6f20aa53a8df53c951fa49"
MAX_STREAM = 1024 * 1024
MAX_PROC = 65536
PTRACE_SEIZE = 0x4206
PTRACE_O_TRACEEXEC = 0x10
PTRACE_O_EXITKILL = 0x00100000
PTRACE_EVENT_EXEC = 4
PTRACE_DETACH = 17
WAIT_ALL = 0x40000000


class Refusal(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise Refusal(message)


@dataclass(frozen=True)
class Recipe:
    argv: tuple[bytes, ...]
    cwd: Path
    environment: tuple[bytes, ...]


@dataclass(frozen=True)
class ExecFacts:
    pid: int
    argv: tuple[bytes, ...]
    cwd: Path
    environment: tuple[bytes, ...]
    image_identity: tuple[int, int]
    cwd_identity: tuple[int, int]


@dataclass(frozen=True)
class IndexObservation:
    arm: str
    exec: ExecFacts
    indexer_sha256: str
    exit_code: int
    stdout: bytes
    stderr: bytes
    stdout_eof: bool
    stderr_eof: bool
    stdout_overflow: bool
    stderr_overflow: bool


class GatedIndex(Protocol):
    """Existing 0549 direct-worker and held leaf, plus this recipe's gate."""

    worker: object  # pid, _pidfd, stdout, stderr, poll()
    leaf: object  # protected membership, control_path, descriptor
    executable_fd: int
    cwd_fd: int

    def verify_placement_and_credentials(self, cutoff: float) -> None:
        """Use the pinned 0549 _verify_ready_worker on the still-stopped child."""

    def release_exec(self, cutoff: float) -> None:
        """Release once, from the proven pre-exec gate."""


class ProtectedLease(Protocol):
    def checkpoint(self, arm: str, phase: str) -> bool:
        """Verify provider grant, exact Git material, source, bounds and exclusive scope."""

    def gated_index(self, recipe: Recipe, cutoff: float) -> ContextManager[GatedIndex]:
        """Create through the 0549 gated lifecycle and retire or retain on exit.

        Enter with a placed, credential-dropped direct child at the exec gate.
        On every exceptional exit, collect or kill and reap the whole leaf
        with a separate cleanup reserve. Keep the lease unusable after any
        unsuccessful settlement. Never make a provisional result public.
        """


def _canonical_directory(path):
    require(path.is_absolute() and path.resolve(strict=True) == path and path.is_dir(),
            "generated index directory must be canonical")


def _fixed_recipe(arm, root, indexer, git_directory):
    require(arm in ARMS and indexer.name == "ledgerful" and indexer.is_absolute()
            and indexer.resolve(strict=True) == indexer, "generated index coordinates differ")
    work = root / "fixtures" / arm
    cwd = work / "checkout"
    for directory in (cwd, work / "home", work / "tmp", work / "state" / "state", git_directory):
        _canonical_directory(directory)
    database = work / "state" / "state" / "ledger.db"
    for suffix in ("", "-wal", "-shm", "-journal"):
        candidate = database.with_name(database.name + suffix)
        require(not os.path.lexists(candidate), "generated index destination is occupied")
    pairs = {
        "HOME": str(work / "home"), "TMPDIR": str(work / "tmp"),
        "PATH": str(git_directory), "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0", "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_LFS_SKIP_SMUDGE": "1", "LEDGERFUL_STATE_DIR": str(work / "state"),
        "PHASE0_RESOLVER": "off", "PHASE0_O2": "off",
    }
    argv = tuple(os.fsencode(arg) for arg in (indexer, "-C", cwd, "index", "--full", "-q"))
    environment = tuple(os.fsencode(f"{key}={value}") for key, value in sorted(pairs.items()))
    return Recipe(argv, cwd, environment)


def exec_fixed_child(recipe, executable_fd, cwd_fd):
    """Trusted child endpoint, called once after drops, stdio and gate setup."""
    require(recipe.argv[3:] == (b"index", b"--full", b"-q")
            and recipe.argv[1:3] == (b"-C", os.fsencode(recipe.cwd)),
            "invalid fixed index recipe")
    os.fchdir(cwd_fd)
    # Both descriptors must be close-on-exec. A script or incompatible exec
    # backend must fail instead of falling back to a path-mediated launch.
    os.set_inheritable(executable_fd, False)
    os.set_inheritable(cwd_fd, False)
    os.execve(executable_fd, recipe.argv, dict(pair.split(b"=", 1) for pair in recipe.environment))


def _identity(info):
    return info.st_dev, info.st_ino


def _stamp(info):
    return _identity(info), info.st_size, info.st_ctime_ns, info.st_mtime_ns, info.st_mode, info.st_nlink


def _inspect_indexer(fd, path, cutoff):
    before = os.fstat(fd)
    require(stat.S_ISREG(before.st_mode) and before.st_uid == 0 and before.st_nlink == 1
            and before.st_size == INDEXER_SIZE and not before.st_mode & 0o022
            and _stamp(path.lstat()) == _stamp(before), "released indexer descriptor differs")
    digest = sha256()
    offset = 0
    while offset < INDEXER_SIZE:
        require(monotonic() < cutoff, "indexer attestation exceeded cutoff")
        block = os.pread(fd, min(1024 * 1024, INDEXER_SIZE - offset), offset)
        require(block, "short read from released indexer")
        digest.update(block)
        offset += len(block)
    require(digest.hexdigest() == INDEXER_SHA and _stamp(before) == _stamp(os.fstat(fd))
            and _stamp(before) == _stamp(path.lstat()), "released indexer bytes changed or differ")
    return _stamp(before)


def _ptrace(request, pid, data=0):
    # Linux x86-64 ABI; no shell or external observer launcher.
    call = ctypes.CDLL(None, use_errno=True).ptrace
    call.argtypes = [ctypes.c_uint, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
    call.restype = ctypes.c_long
    if call(request, pid, None, ctypes.c_void_p(data)) == -1:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def _wait_exec(worker, cutoff):
    while monotonic() < cutoff:
        # Observe the transition without consuming terminal state from the
        # 0549 pidfd reaper. Only this supervisor may consume ptrace waits.
        event = os.waitid(os.P_PIDFD, worker._pidfd, os.WSTOPPED | os.WEXITED | os.WNOWAIT | os.WNOHANG)
        if event is None:
            sleep(0.002)
            continue
        require(event.si_pid == worker.pid and event.si_code == os.CLD_TRAPPED
                and event.si_status == ((PTRACE_EVENT_EXEC << 8) | signal.SIGTRAP),
                "child did not reach the expected kernel exec stop")
        pid, status = os.waitpid(worker.pid, WAIT_ALL | os.WUNTRACED | os.WNOHANG)
        require(pid == worker.pid and os.WIFSTOPPED(status)
                and os.WSTOPSIG(status) == signal.SIGTRAP and status >> 16 == PTRACE_EVENT_EXEC,
                "could not consume the exact ptrace exec stop")
        return
    raise Refusal("indexer exec observation exceeded cutoff")


def _read_proc(proc_fd, name):
    fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=proc_fd)
    with os.fdopen(fd, "rb") as stream:
        raw = stream.read(MAX_PROC + 1)
    require(0 < len(raw) <= MAX_PROC and raw.endswith(b"\x00"), "invalid bounded proc snapshot")
    return tuple(raw[:-1].split(b"\x00"))


def _snapshot(pid):
    # Open the real proc directory only while the child is held at exec-stop.
    proc_fd = os.open(f"/proc/{pid}", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        return ExecFacts(pid, _read_proc(proc_fd, "cmdline"), Path(os.readlink("cwd", dir_fd=proc_fd)),
                         tuple(sorted(_read_proc(proc_fd, "environ"))),
                         _identity(os.stat("exe", dir_fd=proc_fd)), _identity(os.stat("cwd", dir_fd=proc_fd)))
    finally:
        os.close(proc_fd)


def _require_observed(facts, recipe, image, cwd, pid):
    require(facts.pid == pid and facts.argv == recipe.argv and facts.cwd == recipe.cwd
            and facts.environment == recipe.environment
            and facts.image_identity == image and facts.cwd_identity == cwd,
            "actual indexer exec differs from the fixed recipe")


def _leaf_empty(leaf):
    # Read via the held descriptor path provided by the reviewed _OwnedLeaf.
    with (leaf.control_path / "cgroup.events").open("rb") as stream:
        raw = stream.read(1025)
    rows = raw.splitlines()
    values = [row for row in rows if row.startswith(b"populated ")]
    require(len(raw) <= 1024 and values in ([b"populated 0"], [b"populated 1"]),
            "owned cgroup population is unproven")
    return values == [b"populated 0"]


def _collect(worker, leaf, cutoff):
    fds = (worker.stdout.fileno(), worker.stderr.fileno())
    require(fds[0] != fds[1], "index capture streams alias")
    buffers = {fd: bytearray() for fd in fds}
    remaining = set(fds)
    while monotonic() < cutoff:
        ready, _, _ = select.select(list(remaining), [], [], min(0.025, max(0, cutoff - monotonic())))
        for fd in ready:
            buffer = buffers[fd]
            data = os.read(fd, min(65536, MAX_STREAM - len(buffer) + 1))
            require(len(buffer) + len(data) <= MAX_STREAM, "index capture overflow")
            if data:
                buffer.extend(data)
            else:
                remaining.remove(fd)
        code = worker.poll()
        if code is not None and not remaining and _leaf_empty(leaf):
            require(code == 0 and monotonic() < cutoff, "index command failed or exceeded cutoff")
            return code, bytes(buffers[fds[0]]), bytes(buffers[fds[1]])
    raise Refusal("index command exit, EOF and empty cgroup were not established")


def _require_native():
    require(sys.platform == "linux" and os.uname().machine == "x86_64"
            and os.geteuid() == 0 and os.execve in os.supports_fd,
            "native protected Linux x86-64 is required")


def run_released_index(lease: ProtectedLease, *, arm, root, indexer, git_directory, cutoff):
    """Observe one fixed command under the already authenticated host lease."""
    _require_native()
    require(type(cutoff) in (int, float) and monotonic() < cutoff <= monotonic() + 180,
            "invalid index natural cutoff")
    require(arm in ARMS and lease.checkpoint(arm, "before-index") is True,
            "protected generated-index lease refused")
    recipe = _fixed_recipe(arm, root, indexer, git_directory)
    observed = None
    with lease.gated_index(recipe, cutoff) as gated:
        worker = gated.worker
        original = _inspect_indexer(gated.executable_fd, indexer, cutoff)
        directory = _identity(os.fstat(gated.cwd_fd))
        require(directory == _identity(recipe.cwd.stat()), "held checkout directory differs")
        gated.verify_placement_and_credentials(cutoff)
        _ptrace(PTRACE_SEIZE, worker.pid, PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL)
        gated.release_exec(cutoff)
        _wait_exec(worker, cutoff)
        gated.verify_placement_and_credentials(cutoff)
        facts = _snapshot(worker.pid)
        _require_observed(facts, recipe, original[0], directory, worker.pid)
        require(monotonic() < cutoff, "indexer exec observation exceeded cutoff")
        _ptrace(PTRACE_DETACH, worker.pid)
        code, stdout, stderr = _collect(worker, gated.leaf, cutoff)
        require(_inspect_indexer(gated.executable_fd, indexer, cutoff) == original,
                "indexer image custody changed")
        observed = IndexObservation(arm, facts, INDEXER_SHA, code, stdout, stderr,
                                    stdout_eof=True, stderr_eof=True,
                                    stdout_overflow=False, stderr_overflow=False)
    require(observed is not None and lease.checkpoint(arm, "after-index") is True and monotonic() < cutoff,
            "protected generated-index settlement or custody refused")
    return observed
