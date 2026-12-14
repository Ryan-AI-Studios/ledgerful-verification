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
from held_embedded_binding import FINGERPRINT_LIMITS, PATH_REFUSALS, REFUSAL_STAGES
from publisher_roster import match_system_candidate
from setup_handoff import HandoffError
from setup_transport import unique_object
from system_file_projection import IDENTITY_CLASS, MAX_FILE_BYTES, ROLES


HOST_LIMIT = 4096
PROJECTION_LIMIT = 16384
MAX_EMBEDDED_ENTRIES = 16
MAX_CERTIFICATE_TABLE_BYTES = 1024 * 1024
SCHEMA = "ledgerful-0549-generated-embedded-provider-v1"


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


def _check_embedded_entries(entries):
    require(type(entries) is list and len(entries) <= MAX_EMBEDDED_ENTRIES,
            "embedded certificate records exceed their bound")
    total = 0
    for entry in entries:
        require(type(entry) is dict and set(entry) == {
            "revision", "certificate_type", "declared_bytes", "aligned_bytes", "entry_sha256",
        } and type(entry["revision"]) is int and entry["revision"] == 0x200
                and type(entry["certificate_type"]) is int and entry["certificate_type"] == 2
                and type(entry["declared_bytes"]) is int and entry["declared_bytes"] > 8
                and type(entry["aligned_bytes"]) is int
                and entry["aligned_bytes"] == ((entry["declared_bytes"] + 7) & ~7)
                and type(entry["entry_sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", entry["entry_sha256"]),
                "embedded certificate record has unexpected facts")
        total += entry["aligned_bytes"]
    require(total <= MAX_CERTIFICATE_TABLE_BYTES, "embedded certificate records exceed their byte bound")


def _check_primary_binding(binding, entries):
    fields = {"entry_sha256", "provider_status", "verified_signature_index", "provider_secondary_signature_count"}
    fields.update(f"{name}_{suffix}" for name in FINGERPRINT_LIMITS for suffix in ("sha256", "bytes"))
    require(type(binding) is dict and set(binding) == fields and len(entries) == 1
            and binding["entry_sha256"] == entries[0]["entry_sha256"]
            and type(binding["provider_status"]) is int and binding["provider_status"] == 0
            and type(binding["verified_signature_index"]) is int and binding["verified_signature_index"] == 0
            and type(binding["provider_secondary_signature_count"]) is int
            and 0 <= binding["provider_secondary_signature_count"] <= 64,
            "primary provider binding is invalid")
    for name, limit in FINGERPRINT_LIMITS.items():
        digest, size = binding[f"{name}_sha256"], binding[f"{name}_bytes"]
        require(type(digest) is str and re.fullmatch(r"[0-9a-f]{64}", digest)
                and type(size) is int and 0 < size <= limit, "invalid primary provider fingerprint")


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
        "schema", "host_readback_sha256", "candidates", "publisher_csv_sha256", "path_refusals",
    } and value["schema"] == SCHEMA and value["host_readback_sha256"] == sha256(host).hexdigest()
            and type(value["candidates"]) is list and len(value["candidates"]) == len(ROLES),
            "system file projection does not match the verified host")
    refusals = value["path_refusals"]
    require(type(refusals) is dict and set(refusals) == set(PATH_REFUSALS)
            and all(refusals[name] is True for name in PATH_REFUSALS),
            "path mismatch refusals are missing")
    for role, candidate in zip(ROLES, value["candidates"], strict=True):
        require(type(candidate) is dict and set(candidate) == {
            "role", "pe_machine", "bytes", "sha256", "identity_class", "file_version",
            "catalog_lookup_sha256", "embedded_entries", "primary_binding",
        } and candidate["role"] == role and candidate["pe_machine"] == "AMD64"
                and candidate["identity_class"] == IDENTITY_CLASS
                and type(candidate["bytes"]) is int and 0 < candidate["bytes"] <= MAX_FILE_BYTES
                and type(candidate["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", candidate["sha256"])
                and type(candidate["catalog_lookup_sha256"]) is str
                and re.fullmatch(r"[0-9a-f]{64}", candidate["catalog_lookup_sha256"]),
                "system file projection contains unexpected file facts")
        _check_embedded_entries(candidate["embedded_entries"])
        _check_primary_binding(candidate["primary_binding"], candidate["embedded_entries"])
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


def _refusal_message(code, output):
    stage = REFUSAL_STAGES.get(code)
    if stage is None:
        return f"system file discovery refused with exit code {code}"
    message = f"system file discovery refused at {stage}"
    if code == 16 and type(output) is bytes and 0 < len(output) <= 32:
        try:
            status = json.loads(output.decode("ascii"), object_pairs_hook=unique_object)
        except ValueError:
            return message
        if (type(status) is dict and set(status) == {"status_u32"} and type(status["status_u32"]) is int
                and 0 < status["status_u32"] < 1 << 32):
            return f"{message} (0x{status['status_u32']:08x})"
    return message


def capture_system_files(host, directory, wait_deadline_ns):
    """Publish only the allowlisted projection after the isolated reader settles."""
    require(type(host) is bytes and 0 < len(host) <= HOST_LIMIT,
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
        raise HandoffError(_refusal_message(code, output))
    require(time.monotonic_ns() < deadline, "system file discovery exceeded its deadline")
    return _public_projection(output, host)
