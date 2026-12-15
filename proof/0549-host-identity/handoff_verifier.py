"""Connect the generated Windows handoff gate to its pinned GitHub verifier."""

import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from tempfile import mkdtemp
from threading import Thread
from time import monotonic_ns
from typing import Callable

from attestation_binding import MAX_VERIFIER_OUTPUT, ObserverPin, validate_result, verifier_args
from handoff_admission import MAX_SIGNATURE_BYTES
from setup_handoff import MAX_PAYLOAD_BYTES


SUBJECT_NAME = "handoff.json"
BUNDLE_NAME = "bundle.json"
_REPARSE = 0x400
_SETTLE_SECONDS = 2


class HandoffVerifierError(RuntimeError):
    """The exact generated evidence could not be verified."""


class _Unsettled(HandoffVerifierError):
    """Retain the private files if the verifier or its reader cannot settle."""


def _remaining(deadline_ns):
    if type(deadline_ns) is not int or not 0 < deadline_ns < (1 << 63):
        raise HandoffVerifierError("invalid local verifier deadline")
    remaining = deadline_ns - monotonic_ns()
    if remaining <= 0:
        raise HandoffVerifierError("local verifier deadline elapsed")
    return remaining / 1_000_000_000


def _ordinary(path, kind):
    info = path.lstat()
    return kind(info.st_mode) and not getattr(info, "st_file_attributes", 0) & _REPARSE


def _resolved(path, kind):
    return (isinstance(path, Path) and path.is_absolute() and _ordinary(path, kind)
            and path.resolve(strict=True) == path)


def _matches(path, expected):
    if not _ordinary(path, stat.S_ISREG):
        return False
    with path.open("rb") as stream:
        return stream.read(len(expected) + 1) == expected


def _private_directory(directory, parent):
    if directory.parent != parent or not _resolved(directory, stat.S_ISDIR):
        raise HandoffVerifierError("unbound private verifier directory")


def _environment(directory, token):
    env = {
        "GH_TOKEN": token,
        "GH_HOST": "github.com",
        "GH_PROMPT_DISABLED": "1",
        "GH_NO_UPDATE_NOTIFIER": "1",
        "GH_NO_EXTENSION_UPDATE_NOTIFIER": "1",
        "GH_TELEMETRY": "false",
        "GH_CONFIG_DIR": str(directory / "gh-config"),
        "NO_COLOR": "1",
        "HOME": str(directory),
        "USERPROFILE": str(directory),
        "TEMP": str(directory),
        "TMP": str(directory),
        "TMPDIR": str(directory),
    }
    tracking = os.environ.get("RUNNER_TRACKING_ID", "")
    if 0 < len(tracking) <= 80 and tracking.isascii() and all(
            character.isalnum() or character in "_-" for character in tracking):
        env["RUNNER_TRACKING_ID"] = tracking
    if os.name == "nt":
        system_root = os.environ.get("SystemRoot")
        if not system_root or not Path(system_root).is_absolute():
            raise HandoffVerifierError("Windows system directory is unavailable")
        env.update(SystemRoot=system_root, WINDIR=system_root)
    return env


def _read_bounded_stdout(stream, result):
    data = bytearray()
    try:
        while len(data) <= MAX_VERIFIER_OUTPUT:
            chunk = stream.read(min(8192, MAX_VERIFIER_OUTPUT + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
    except Exception:
        result.append(None)
    else:
        result.append(bytes(data))


def _settle(process, reader):
    try:
        if process.poll() is None:
            try:
                process.kill()
            except OSError:
                if process.poll() is None:
                    raise
            process.wait(timeout=_SETTLE_SECONDS)
        if process.poll() is None:
            raise _Unsettled("attestation verifier did not settle")
        if reader is not None:
            reader.join(timeout=_SETTLE_SECONDS)
            if reader.is_alive():
                raise _Unsettled("attestation verifier output did not settle")
        if process.stdout is not None:
            process.stdout.close()
    except (OSError, subprocess.SubprocessError):
        raise _Unsettled("attestation verifier settlement failed") from None


def _verify_process(args, directory, env, deadline_ns, *, stdin=subprocess.DEVNULL):
    _remaining(deadline_ns)
    process = subprocess.Popen(
        args, cwd=directory, env=env, stdin=stdin, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, shell=False, close_fds=True, bufsize=0,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    reader = None
    try:
        result = []
        candidate = Thread(target=_read_bounded_stdout, args=(process.stdout, result), daemon=True)
        candidate.start()
        reader = candidate
        reader.join(timeout=_remaining(deadline_ns))
        if reader.is_alive():
            raise HandoffVerifierError("local verifier deadline elapsed")
        if len(result) != 1 or result[0] is None or len(result[0]) > MAX_VERIFIER_OUTPUT:
            raise HandoffVerifierError("attestation verifier output is invalid or exceeds its bound")
        try:
            exit_code = process.wait(timeout=_remaining(deadline_ns))
        except subprocess.TimeoutExpired:
            raise HandoffVerifierError("local verifier deadline elapsed") from None
        _remaining(deadline_ns)
        return exit_code, result[0]
    finally:
        # A cleanup timeout can only delay refusal, never extend admission.
        _settle(process, reader)


def make_handoff_verifier(*, gh: Path, pin: ObserverPin, scratch: Path,
                          github_token: str) -> Callable[[bytes, bytes, int], bool]:
    """Create a signature seam under a separately trusted hosted CLI and scratch root.

    Windows uses Python 3.13+ so the exclusive 0700 staging directory receives
    an owner/admin ACL. The caller retains custody of the executable, all path
    ancestors, the runner identity, and the originating downloaded byte strings.
    The verifier supervises the direct, pinned gh process and its stdout pipe.
    """
    if (type(pin) is not ObserverPin or pin.subject_name != SUBJECT_NAME
            or type(github_token) is not str or not 0 < len(github_token) <= 4096
            or any(not 33 <= ord(character) <= 126 for character in github_token)
            or (os.name == "nt" and sys.version_info < (3, 13))):
        raise HandoffVerifierError("invalid independent verifier inputs")
    try:
        if not _resolved(gh, stat.S_ISREG) or not _resolved(scratch, stat.S_ISDIR):
            raise HandoffVerifierError("unbound verifier executable or scratch root")
    except OSError:
        raise HandoffVerifierError("unbound verifier executable or scratch root") from None

    def verify(raw, bundle, deadline_ns):
        _remaining(deadline_ns)
        if (type(raw) is not bytes or not 0 < len(raw) <= MAX_PAYLOAD_BYTES
                or type(bundle) is not bytes or not 0 < len(bundle) <= MAX_SIGNATURE_BYTES):
            raise HandoffVerifierError("invalid detached handoff byte bound")
        try:
            directory = Path(mkdtemp(prefix="handoff-verifier-", dir=scratch))
            _private_directory(directory, scratch)
            settled = True
            try:
                subject_path = directory / SUBJECT_NAME
                bundle_path = directory / BUNDLE_NAME
                with subject_path.open("xb") as stream:
                    stream.write(raw)
                with bundle_path.open("xb") as stream:
                    stream.write(bundle)
                args = verifier_args(gh, subject_path, pin, bundle=bundle_path)
                exit_code, stdout = _verify_process(args, directory, _environment(directory, github_token),
                                                    deadline_ns)
                if not _matches(subject_path, raw) or not _matches(bundle_path, bundle):
                    raise HandoffVerifierError("staged detached handoff bytes changed")
                validate_result(exit_code=exit_code, stdout=stdout, subject=raw, pin=pin)
            except _Unsettled:
                settled = False
                raise
            finally:
                if settled:
                    _private_directory(directory, scratch)
                    shutil.rmtree(directory)
        except HandoffVerifierError:
            raise
        except Exception:
            raise HandoffVerifierError("detached attestation verification failed") from None
        _remaining(deadline_ns)
        return True

    return verify
