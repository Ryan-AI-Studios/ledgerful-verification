"""Materialize and inspect the two fixed 0549 generated controls."""

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
from threading import Event, Thread
from time import monotonic

from material_custody import (
    ARMS,
    INPUTS,
    CheckoutObservation,
    CustodyError,
    _authored,
    _plain,
    _read_pin,
    check_checkpoint,
)

_COMMAND_SECONDS = 15
_DIRECT_REAP_SECONDS = 1
_MAX_CAPTURE = 64 * 1024
_MAX_GIT_BYTES = 128 * 1024 * 1024
_GIT_INDIRECTIONS = (
    "commondir", "config.worktree", "shallow", "objects/info/alternates",
    "objects/info/http-alternates", "refs/replace",
)


@dataclass(frozen=True)
class GitPin:
    executable: Path
    sha256: str
    version: str


@dataclass(frozen=True)
class CheckoutRoots:
    arm: str
    evaluation: Path
    listing: Path


class CheckoutProcessError(CustodyError):
    """External process-tree supervision must resolve uncertain Git termination."""


@dataclass(frozen=True)
class _SupervisorWorkspace:
    anchor: Path
    anchor_id: os.stat_result
    parent: Path
    parent_id: os.stat_result
    scratch_id: os.stat_result

    @property
    def scratch(self):
        return self.parent / "0549-generated"

    def preflight(self, *, unused=False):
        """Verify the outer reservation without granting cleanup authority."""
        if self.parent.parent != self.anchor:
            raise CustodyError("supervised checkout escaped its reserved anchor")
        try:
            for path, expected in (
                (self.anchor, self.anchor_id),
                (self.parent, self.parent_id),
                (self.scratch, self.scratch_id),
            ):
                current = _plain(path, stat.S_IFDIR)
                if (not expected.st_ino or not os.path.samestat(expected, current)
                        or path.resolve(strict=True) != path):
                    raise CustodyError("supervised checkout reservation changed identity")
            with os.scandir(self.parent) as entries:
                first = next(entries, None)
                if first is None or first.name != self.scratch.name or next(entries, None) is not None:
                    raise CustodyError("supervised checkout parent is not exclusive")
            if unused:
                with os.scandir(self.scratch) as entries:
                    if next(entries, None) is not None:
                        raise CustodyError("supervised checkout reservation was already used")
        except OSError as err:
            raise CustodyError("supervised checkout reservation is unavailable") from err


def _reserve_supervisor_workspace(anchor):
    """Reserve exact directory identities from the future outer supervisor."""
    anchor_id = _plain(anchor, stat.S_IFDIR)
    if not anchor_id.st_ino or not anchor.is_absolute() or anchor.resolve(strict=True) != anchor:
        raise CustodyError("supervised checkout requires an identifiable canonical anchor")
    parent = Path(tempfile.mkdtemp(prefix="0549-supervisor-", dir=anchor))
    parent_id = _plain(parent, stat.S_IFDIR)
    scratch = parent / "0549-generated"
    scratch.mkdir(mode=0o700)
    scope = _SupervisorWorkspace(anchor, anchor_id, parent, parent_id, _plain(scratch, stat.S_IFDIR))
    scope.preflight(unused=True)
    return scope


def _require_live_supervisor_workspace():
    raise CustodyError("supervised checkout requires an authenticated process-tree handoff")


def _file_bytes(path, bound):
    info = _plain(path, stat.S_IFREG)
    if info.st_nlink != 1 or info.st_size > bound:
        raise CustodyError(f"linked or oversized file: {path.name}")
    with path.open("rb") as stream:
        data = stream.read(bound + 1)
    if len(data) != info.st_size:
        raise CustodyError(f"file changed while reading: {path.name}")
    return data


def _git_digest(path):
    info = _plain(path, stat.S_IFREG)
    if info.st_size > _MAX_GIT_BYTES:
        raise CustodyError("Git executable exceeds size bound")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _run_capture(executable, cwd, env, args, operation):
    # A single bounded stream works on Windows and Linux. Successful commands
    # have exact machine-readable output, so unexpected diagnostics also fail.
    captured = []
    failure = []
    drained = Event()
    deadline = monotonic() + _COMMAND_SECONDS
    child = subprocess.Popen(
        [str(executable), "--no-pager", "--no-optional-locks", *args],
        cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )

    def read_output():
        # Only this thread may close the pipe. The caller must not block on its
        # buffered read if a Git helper inherits the writer and stays alive.
        try:
            with child.stdout as output:
                captured.append(output.read(_MAX_CAPTURE + 1))
                if len(captured[0]) > _MAX_CAPTURE:
                    child.kill()
        except OSError as err:
            failure.append(err)
        finally:
            drained.set()

    def stop_direct_child():
        try:
            child.kill()
            child.wait(timeout=_DIRECT_REAP_SECONDS)
        except (OSError, subprocess.TimeoutExpired):
            # The outer supervisor must terminate and reap the whole tree.
            pass

    try:
        Thread(target=read_output, daemon=True).start()
    except RuntimeError as err:
        child.stdout.close()
        stop_direct_child()
        raise CheckoutProcessError(f"Git capture could not start during {operation}") from err
    try:
        exit_code = child.wait(timeout=max(0, deadline - monotonic()))
        if not drained.wait(timeout=max(0, deadline - monotonic())):
            raise CheckoutProcessError(f"Git output pipe stayed open during {operation}")
    except subprocess.TimeoutExpired as err:
        stop_direct_child()
        raise CheckoutProcessError(f"Git timed out during {operation}") from err
    except KeyboardInterrupt:
        stop_direct_child()
        raise
    if captured and len(captured[0]) > _MAX_CAPTURE:
        raise CheckoutProcessError(f"Git output exceeded bound during {operation}")
    if failure or not captured:
        raise CheckoutProcessError(f"Git capture failed during {operation}")
    if exit_code != 0:
        raise CustodyError(f"Git exited {exit_code} during {operation}")
    return captured[0]


def _git_runner(pin, scratch):
    if (not pin.executable.is_absolute()
            or not re.fullmatch(r"[0-9a-f]{64}", pin.sha256)
            or not re.fullmatch(r"git version [A-Za-z0-9.() _+-]+", pin.version)):
        raise CustodyError("Git requires an absolute executable and reviewed digest/version")
    executable = pin.executable.resolve(strict=True)
    empty = scratch / "empty"
    empty.mkdir()
    empty_id = _plain(empty, stat.S_IFDIR)
    quarantined = False
    env = {
        key: os.environ[key] for key in ("SystemRoot", "WINDIR")
        if key in os.environ
    }
    env.update(
        LC_ALL="C",
        GIT_ATTR_NOSYSTEM="1",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_SYSTEM=os.devnull,
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_EXEC_PATH=str(empty),
        GIT_TEMPLATE_DIR=str(empty),
        GIT_TERMINAL_PROMPT="0",
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_ALLOW_PROTOCOL="",
    )

    def git(operation, *args, root=None):
        nonlocal quarantined
        if quarantined:
            raise CheckoutProcessError("generated checkout is quarantined after Git capture failure")
        opts = [
            "-c", "core.autocrlf=false",
            "-c", "core.hooksPath=" + str(empty),
            "-c", "core.fsmonitor=false",
        ]
        if root is not None:
            opts += [f"--git-dir={root / '.git'}", f"--work-tree={root}"]
        try:
            return _run_capture(executable, root or scratch, env, [*opts, *args], operation)
        except (CheckoutProcessError, KeyboardInterrupt):
            quarantined = True
            raise

    def verify_git():
        if not os.path.samestat(empty_id, _plain(empty, stat.S_IFDIR)) or any(empty.iterdir()):
            raise CustodyError("empty Git helper directory changed")
        if _git_digest(executable) != pin.sha256:
            raise CustodyError("Git executable digest mismatch")
        if git("version", "--version") != (pin.version + "\n").encode("ascii"):
            raise CustodyError("Git executable version mismatch")

    return git, verify_git, lambda: quarantined


def _write_new(path, data):
    with path.open("xb") as stream:
        stream.write(data)


def _prepare_root(git, root, bundle, child):
    if git(
        "init", "init", "--quiet", "--object-format=sha1",
        "--initial-branch=fixture", str(root),
    ):
        raise CustodyError("unexpected output from Git init")
    expected_ref = f"{child} refs/heads/fixture\n{child} HEAD\n".encode("ascii")
    if git("unbundle", "bundle", "unbundle", str(bundle), root=root) != expected_ref:
        raise CustodyError("generated bundle ref differs from pinned child")
    if git("checkout", "checkout", "--quiet", "--detach", child, root=root):
        raise CustodyError("unexpected output from Git checkout")
    return _plain(root, stat.S_IFDIR), _file_bytes(root / ".git" / "config", _MAX_CAPTURE)


def _observe(git, root, child, prepared):
    root_id, config = prepared
    if not os.path.samestat(root_id, _plain(root, stat.S_IFDIR)):
        raise CustodyError("generated checkout changed identity")
    metadata = root / ".git"
    _plain(metadata, stat.S_IFDIR)
    _plain(metadata / "objects", stat.S_IFDIR)
    _plain(metadata / "objects" / "info", stat.S_IFDIR)
    _plain(metadata / "objects" / "pack", stat.S_IFDIR)
    _plain(metadata / "refs", stat.S_IFDIR)
    if any(os.path.lexists(metadata / rel) for rel in _GIT_INDIRECTIONS):
        raise CustodyError("unexpected Git metadata indirection")
    if _file_bytes(metadata / "config", _MAX_CAPTURE) != config:
        raise CustodyError("generated Git configuration changed")
    if _file_bytes(metadata / "HEAD", 64) != (child + "\n").encode("ascii"):
        raise CustodyError("generated checkout left its detached child")

    def observe(*args):
        return git(args[0], *args, root=root)

    return CheckoutObservation(
        root=root,
        parent_commit=observe("cat-file", "commit", "HEAD^"),
        child_commit=observe("cat-file", "commit", "HEAD"),
        parent_tree=observe("ls-tree", "-rz", "--full-tree", "HEAD^"),
        child_tree=observe("ls-tree", "-rz", "--full-tree", "HEAD"),
        name_status=observe(
            "diff", "--name-status", "-z", "--no-renames", "--no-ext-diff",
            "--no-textconv", "HEAD^", "HEAD", "--",
        ),
        status=observe(
            "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignored=matching",
        ),
    )


def _remove_scratch(scratch):
    def remove_readonly(func, path, error):
        if os.name != "nt" or func is not os.unlink or not isinstance(error, PermissionError):
            raise error
        candidate = Path(path)
        info = _plain(candidate, stat.S_IFREG)
        if (info.st_nlink != 1 or info.st_mode & stat.S_IWRITE
                or not candidate.resolve(strict=True).is_relative_to(scratch)):
            raise error
        candidate.chmod(stat.S_IREAD | stat.S_IWRITE)
        func(path)

    shutil.rmtree(scratch, onexc=remove_readonly)


def prepare_checkouts(scratch_parent: Path, *, git_pin: GitPin):
    """Yield the fixed roots and an argument-free live checkpoint function."""
    return _checkout_context(scratch_parent, git_pin)


def _prepare_supervised_checkouts(*, git_pin: GitPin):
    """Use the outer reservation and leave all teardown to that supervisor."""
    scope = _require_live_supervisor_workspace()
    return _checkout_context(scope.parent, git_pin, supervision=scope)


@contextmanager
def _checkout_context(scratch_parent, git_pin, *, supervision=None):
    parent = scratch_parent.absolute()
    if supervision is None:
        _plain(parent, stat.S_IFDIR)
        if parent.resolve(strict=True) != parent:
            raise CustodyError("scratch parent must be a canonical runner-owned directory")
        scratch = Path(tempfile.mkdtemp(prefix="0549-generated-", dir=parent))
        scratch_id = _plain(scratch, stat.S_IFDIR)
    else:
        supervision.preflight(unused=True)
        scratch = supervision.scratch
    active = True
    is_quarantined = None

    def verify_scratch():
        if supervision is not None:
            supervision.preflight()
            return
        current = _plain(scratch, stat.S_IFDIR)
        if (not os.path.samestat(scratch_id, current)
                or scratch.resolve(strict=True) != scratch or scratch.parent != parent):
            raise CustodyError("runner-owned scratch directory changed identity")

    try:
        git, verify_git, is_quarantined = _git_runner(git_pin, scratch)
        verify_git()
        identities = {}
        configs = {}
        roots = []
        lock = _read_pin("Cargo.lock")
        for arm in ARMS:
            identity, _, _ = _authored(arm)
            child = identity["child"]
            identities[arm] = child
            name = f"{arm}.bundle"
            source = _file_bytes(INPUTS / name, _MAX_CAPTURE)
            if hashlib.sha256(source).hexdigest() != identity["bundle_sha256"]:
                raise CustodyError(f"generated bundle digest mismatch: {arm}")
            bundle = scratch / name
            _write_new(bundle, source)
            pair = CheckoutRoots(arm, scratch / f"{arm}-evaluation", scratch / f"{arm}-listing")
            roots.append(pair)
            for root in (pair.evaluation, pair.listing):
                configs[root] = _prepare_root(git, root, bundle, child)
            _write_new(pair.listing / "Cargo.lock", lock)

        fixed_roots = tuple(roots)

        class GeneratedCheckouts:
            @property
            def roots(self):
                return fixed_roots

            def checkpoint(self):
                if not active:
                    raise CustodyError("checkout checkpoint requires an open context")
                verify_scratch()
                verify_git()
                for pair in fixed_roots:
                    child = identities[pair.arm]
                    evaluation = _observe(git, pair.evaluation, child, configs[pair.evaluation])
                    listing = _observe(git, pair.listing, child, configs[pair.listing])
                    check_checkpoint(pair.arm, evaluation, listing)

        checkouts = GeneratedCheckouts()
        checkouts.checkpoint()
        yield checkouts
        checkouts.checkpoint()
    finally:
        active = False
        if supervision is not None:
            supervision.preflight()
        elif is_quarantined is None or not is_quarantined():
            verify_scratch()
            _remove_scratch(scratch)
