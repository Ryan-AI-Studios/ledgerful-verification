"""Run the generated System32 reader after same-job host authentication."""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryFile
import time

from handoff_scope import canonical, require
from handoff_verifier import _verify_process
from publisher_roster import match_system_candidate
from setup_handoff import HandoffError
from setup_transport import unique_object
from system_file_projection import IDENTITY_CLASS, MAX_FILE_BYTES, ROLES


PROJECTION_LIMIT = 4096
SCHEMA = "ledgerful-0549-generated-system-file-publisher-v1"


def _environment(directory):
    windows = os.environ.get("SystemRoot", "")
    require(windows.casefold() == r"c:\windows", "system file reader has no verified system root")
    env = {
        "SystemRoot": windows, "WINDIR": windows, "SystemDrive": "C:",
        "PATH": windows + r"\System32", "HOME": str(directory),
        "USERPROFILE": str(directory), "TEMP": str(directory), "TMP": str(directory),
    }
    tracking = os.environ.get("RUNNER_TRACKING_ID", "")
    if tracking and len(tracking) <= 128 and tracking.isascii() and tracking.isprintable():
        env["RUNNER_TRACKING_ID"] = tracking
    return env


def _public_projection(raw, host):
    require(type(raw) is bytes and 0 < len(raw) <= PROJECTION_LIMIT,
            "system file projection exceeds its bound")
    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=unique_object)
        verified = json.loads(host.decode("ascii"), object_pairs_hook=unique_object)
        image = verified["provider_image"]
        servicing_kb = verified["cim"]["installed_servicing_kb"]
    except (KeyError, TypeError, ValueError, RecursionError):
        raise HandoffError("system file projection has invalid encoding") from None
    require(type(value) is dict and set(value) == {
        "schema", "host_readback_sha256", "candidates", "publisher_csv_sha256",
    } and value["schema"] == SCHEMA and value["host_readback_sha256"] == sha256(host).hexdigest()
            and type(value["candidates"]) is list and len(value["candidates"]) == len(ROLES),
            "system file projection does not match the verified host")
    for role, candidate in zip(ROLES, value["candidates"], strict=True):
        require(type(candidate) is dict and set(candidate) == {
            "role", "pe_machine", "bytes", "sha256", "identity_class", "file_version",
        } and candidate["role"] == role and candidate["pe_machine"] == "AMD64"
                and candidate["identity_class"] == IDENTITY_CLASS
                and type(candidate["bytes"]) is int and 0 < candidate["bytes"] <= MAX_FILE_BYTES
                and type(candidate["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", candidate["sha256"]),
                "system file projection contains unexpected file facts")
        try:
            publisher = match_system_candidate(
                image["image_version"], image["published_nt_build"], servicing_kb,
                image["release_commit"], role, 0x8664, 0x20B,
                candidate["file_version"], candidate["bytes"], candidate["sha256"],
            )
        except ValueError:
            raise HandoffError("system file projection does not match the publisher roster") from None
        require(value["publisher_csv_sha256"] == publisher, "system file projection has the wrong publisher CSV digest")
    require(canonical(value) == raw, "system file projection is not canonical")
    return raw


def capture_system_files(host, directory, wait_deadline_ns):
    """Publish only the allowlisted projection after the isolated reader settles."""
    require(type(host) is bytes and 0 < len(host) <= PROJECTION_LIMIT,
            "system file reader input exceeds its bound")
    host_sha256 = sha256(host).hexdigest()
    executable = Path(sys.executable).resolve(strict=True)
    script = Path(__file__).resolve(strict=True).with_name("run_system_file_reader.py")
    require(executable.is_file() and script.is_file() and not script.is_symlink(),
            "system file reader entry point is unavailable")
    directory.mkdir(mode=0o700)
    directory = directory.resolve(strict=True)
    deadline = min(wait_deadline_ns, time.monotonic_ns() + 35 * 1_000_000_000)
    args = [str(executable), "-E", "-s", "-B", str(script), host_sha256]
    with TemporaryFile(mode="w+b", dir=directory) as stdin:
        stdin.write(host)
        stdin.seek(0)
        code, output = _verify_process(args, directory, _environment(directory), deadline, stdin=stdin)
    if code != 0:
        raise HandoffError(f"system file discovery refused with exit code {code}")
    require(time.monotonic_ns() < deadline, "system file discovery exceeded its deadline")
    return _public_projection(output, host)
