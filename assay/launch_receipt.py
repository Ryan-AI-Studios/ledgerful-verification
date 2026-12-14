"""Bridge authenticated provider bytes and the current manager to launch custody.

The protected launcher supplies the independently authenticated byte pin for
this one provider attempt and the boot/monotonic timestamp it captured just
before its successful service start request. The provider JSON cannot establish
its own provenance. Receipt publication does not start or release the service.
"""

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import time


SCHEMA = "ledgerful-0550-public-generated-index-provider-v1"
UNIT = "ledgerful-0550-generated-index.service"
CGROUP = "/system.slice/" + UNIT
RECEIPT_NAME = "launch-receipt.json"
BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
HANDOFF_PROGRESS_PREFIX = b"LF0550-HANDOFF-v1 "
HANDOFF_PROGRESS = (
    b"grant-decoded", b"peer-verified", b"receipt-verified", b"mount-verified",
    b"index-verified",
)
PROVIDER_CONSTANTS = {
    "repository": "Ryan-AI-Studios/ledgerful-verification",
    "repository_id": 1493979590,
    "attempt": 1,
    "workflow_path": ".github/workflows/generated-index-v020-protected.yml",
    "branch": "refs/heads/proof/generated-index-v020-terminal-diagnostic",
    "event": "push",
    "first_public_push": True,
}
PROVIDER_ID_FIELDS = {"run_id", "job_id", "workflow_id"}
MANAGER_FIELDS = (
    "Id", "LoadState", "ActiveState", "InvocationID", "MainPID", "ExecMainPID",
    "NRestarts", "ControlGroup", "ExecMainStartTimestampMonotonic",
)
_OID = re.compile("[0-9a-f]{40}")
_DIGEST = re.compile("[0-9a-f]{64}")
_IMAGE = re.compile(r"[0-9]{8}\.[0-9]{1,4}\.[0-9]{1,4}")
_BOOT_ID = re.compile("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_INVOCATION_ID = re.compile("[0-9a-f]{32}")
_DECIMAL = re.compile("[1-9][0-9]{0,18}")


class LaunchReceiptError(RuntimeError):
    """The protected launcher cannot establish launch custody."""


def _unique_object(pairs):
    value = {}
    for name, entry in pairs:
        if name in value:
            raise LaunchReceiptError("Duplicate provider input field")
        value[name] = entry
    return value


def _matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def validate_provider_input(
    raw, *, expected_provider_sha256, expected_source_sha, expected_source_tree,
    expected_image_version
):
    """Validate the exact provider-input.json bytes before starting the service."""
    if (
        type(raw) is not bytes or not 0 < len(raw) <= 16384
        or not _matches(_DIGEST, expected_provider_sha256)
        or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected_provider_sha256)
    ):
        raise LaunchReceiptError("Authenticated provider input bytes differ")
    if (
        not _matches(_OID, expected_source_sha)
        or not _matches(_OID, expected_source_tree)
        or not _matches(_IMAGE, expected_image_version)
    ):
        raise LaunchReceiptError("Expected provider source or image binding is invalid")
    expected = {
        **PROVIDER_CONSTANTS,
        "source_sha": expected_source_sha,
        "source_tree": expected_source_tree,
        "image_version": expected_image_version,
    }
    try:
        provider = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise LaunchReceiptError("Malformed provider input JSON") from exc
    if type(provider) is not dict or provider.keys() != expected.keys() | PROVIDER_ID_FIELDS:
        raise LaunchReceiptError("Provider input field roster differs")
    for key, value in expected.items():
        if type(provider[key]) is not type(value) or provider[key] != value:
            raise LaunchReceiptError(f"Provider input differs at {key}")
    for key in PROVIDER_ID_FIELDS:
        if type(provider[key]) is not int or not 0 < provider[key] < 2**63:
            raise LaunchReceiptError(f"Invalid provider ID at {key}")
    return provider


def current_boot_id():
    with BOOT_ID_PATH.open("rb") as boot:
        raw = boot.read(38)
    if re.fullmatch(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n", raw) is None:
        raise LaunchReceiptError("Malformed kernel boot ID")
    boot_id = raw[:-1].decode("ascii")
    if boot_id == "00000000-0000-0000-0000-000000000000":
        raise LaunchReceiptError("Kernel boot ID is zero")
    return boot_id


def monotonic_us():
    return time.monotonic_ns() // 1000


def _manager_properties():
    result = subprocess.run(
        ["/usr/bin/systemctl", "--system", "--no-pager", "--all",
         "--property=" + ",".join(MANAGER_FIELDS), "show", UNIT],
        check=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=10,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, encoding="utf-8", errors="strict",
    )
    return parse_manager_properties(result.stdout)


def parse_manager_properties(output):
    properties = {}
    for row in output.splitlines():
        name, separator, value = row.partition("=")
        if not separator or name not in MANAGER_FIELDS or name in properties:
            raise LaunchReceiptError("Unexpected system manager property")
        properties[name] = value
    if properties.keys() != set(MANAGER_FIELDS):
        raise LaunchReceiptError("Missing system manager properties")
    return properties


def _positive_decimal(value):
    if not _matches(_DECIMAL, value) or int(value) >= 2**63:
        raise LaunchReceiptError("Malformed system manager numeric value")
    return int(value)


def _observe_manager(request_boot_id, requested_monotonic_us):
    if (
        not _matches(_BOOT_ID, request_boot_id)
        or type(requested_monotonic_us) is not int or requested_monotonic_us <= 0
        or current_boot_id() != request_boot_id
    ):
        raise LaunchReceiptError("Start request is not bound to the current boot")
    snapshot = _manager_properties()
    seen = monotonic_us()
    if current_boot_id() != request_boot_id:
        raise LaunchReceiptError("Boot changed during the system manager observation")
    if (
        snapshot["Id"] != UNIT
        or snapshot["LoadState"] != "loaded"
        or snapshot["ActiveState"] not in {"active", "activating"}
        or snapshot["NRestarts"] != "0"
        or snapshot["ControlGroup"] != CGROUP
    ):
        raise LaunchReceiptError("System manager unit identity or active state differs")
    invocation_id = snapshot["InvocationID"]
    main_pid = _positive_decimal(snapshot["MainPID"])
    started = _positive_decimal(snapshot["ExecMainStartTimestampMonotonic"])
    if (
        not _matches(_INVOCATION_ID, invocation_id) or invocation_id == "0" * 32
        or main_pid <= 1 or _positive_decimal(snapshot["ExecMainPID"]) != main_pid
        or not requested_monotonic_us <= started <= seen
    ):
        raise LaunchReceiptError("System manager invocation is stale or inconsistent")
    return invocation_id, main_pid


def _write_once(directory_fd, raw):
    info = os.fstat(directory_fd)
    if (
        not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise LaunchReceiptError("Receipt custody directory must be root-owned and mode 0700")
    temporary = ".launch-receipt-" + secrets.token_hex(16)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(temporary, flags, 0o400, dir_fd=directory_fd)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchown(stream.fileno(), 0, 0)
            os.fchmod(stream.fileno(), 0o400)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        # A hard link publishes complete bytes and fails if any entry already
        # exists at the receipt name. Handoff happens after the temporary link
        # is removed so the consumer observes exactly one link.
        os.link(temporary, RECEIPT_NAME, src_dir_fd=directory_fd, dst_dir_fd=directory_fd,
                follow_symlinks=False)
    finally:
        os.unlink(temporary, dir_fd=directory_fd)
    os.fsync(directory_fd)


def write_launch_receipt(
    custody_dir_fd, provider_raw, *, expected_provider_sha256, expected_source_sha,
    expected_source_tree, expected_image_version, request_boot_id, requested_monotonic_us
):
    """Publish the exact Launch field roster and return its SHA-256 pin.

    Keep the already verified custody directory descriptor open through
    handoff. The service must wait for the handoff and read its own sealed
    receipt via a protected, non-inheritable descriptor.
    """
    provider = validate_provider_input(
        provider_raw, expected_provider_sha256=expected_provider_sha256,
        expected_source_sha=expected_source_sha, expected_source_tree=expected_source_tree,
        expected_image_version=expected_image_version,
    )
    try:
        invocation_id, main_pid = _observe_manager(request_boot_id, requested_monotonic_us)
        del provider["image_version"]
        raw = (json.dumps(
            dict(provider, schema=SCHEMA, manager_unit=UNIT, boot_id=request_boot_id,
                 invocation_id=invocation_id, main_pid=main_pid),
            sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        ) + "\n").encode("ascii")
        _write_once(custody_dir_fd, raw)
    except FileExistsError as exc:
        raise LaunchReceiptError("The launch receipt already exists") from exc
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise LaunchReceiptError("Could not bind or publish the protected launch receipt") from exc
    return hashlib.sha256(raw).hexdigest()
