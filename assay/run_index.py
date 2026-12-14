"""Coordinate one authenticated generated index run and read its bounded result."""

from dataclasses import dataclass
import json
import math
import re
import subprocess
import sys
from time import monotonic, sleep

from .launch_control import start_parked_service
from .launch_receipt import HANDOFF_PROGRESS, HANDOFF_PROGRESS_PREFIX, UNIT, monotonic_us
from .namespace_release import provision_namespace_release
from readback_public_index import (
    EXPECTED_SYMBOLS, MAX_LEDGER_DB_BYTES, MIN_LEDGER_DB_BYTES, SOURCE_HEAD, SOURCE_TREE, SymbolIdentity,
)
from .service_entry import RESULT_PREFIX


_RESULT_PREFIX = RESULT_PREFIX.decode("ascii")
_RESULT_SCHEMA = "ledgerful-0550-protected-index-result-v1"
_RESULT_FIELDS = (
    "schema", "source_head", "source_tree", "indexed_head", "db_bytes", "db_sha256",
    "symbols", "wal_header_normalized",
)
_BOOT = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_INVOCATION = re.compile(r"[0-9a-f]{32}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_MICROSECONDS = re.compile(r"[1-9][0-9]{0,18}")
_RECEIPT_LAG_US = 2_000_000
_JOURNAL_BYTES = 32 * 1024
_JOURNAL_WAIT = 3
_JOURNAL_FIELDS = ("MESSAGE", "_LINE_BREAK", "_SOURCE_MONOTONIC_TIMESTAMP")


class IndexRunError(RuntimeError):
    """The original run did not yield exactly one verified result."""


@dataclass(frozen=True)
class IndexProof:
    boot_id: str
    invocation_id: str
    service_pid: int
    journal_receipt_us: int
    source_head: str
    source_tree: str
    indexed_head: str
    db_bytes: int
    db_sha256: str
    symbols: tuple[SymbolIdentity, ...]
    wal_header_normalized: bool


def _require(condition, reason):
    if not condition:
        raise IndexRunError(reason)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, "duplicate generated index evidence field")
        result[key] = value
    return result


def _json(raw):
    try:
        return json.loads(raw, object_pairs_hook=_unique)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise IndexRunError("malformed generated index evidence JSON") from None


def _stamp(value):
    _require(type(value) is str and _MICROSECONDS.fullmatch(value) and int(value) < 2**63,
             "invalid journal monotonic timestamp")
    return int(value)


def _journal_match(identity):
    boot, invocation, pid = identity
    _require(type(boot) is str and _BOOT.fullmatch(boot) and boot != "00000000-0000-0000-0000-000000000000"
             and type(invocation) is str and _INVOCATION.fullmatch(invocation) and invocation != "0" * 32
             and type(pid) is int and 1 < pid < 2**31, "invalid original service journal identity")
    return {
        "_BOOT_ID": boot.replace("-", ""),
        "_SYSTEMD_INVOCATION_ID": invocation,
        "_SYSTEMD_UNIT": UNIT,
        "_PID": str(pid),
        "_UID": "0",
        "_TRANSPORT": "stdout",
    }


def _proof(raw, identity, started, ended, observed):
    _require(type(raw) is bytes and 0 < len(raw) <= _JOURNAL_BYTES, "journal result output exceeds its bound")
    rows = raw.splitlines()
    _require(len(rows) == 1, "expected exactly one original service result record")
    entry = _json(rows[0])
    _require(type(entry) is dict and all(entry.get(key) == value for key, value in _journal_match(identity).items())
             and "_LINE_BREAK" not in entry, "journal result differs from the original complete service stream")
    stamp = _stamp(entry.get("__MONOTONIC_TIMESTAMP"))
    # Journald stamps receipt, which can lag the unit's exit. If it also supplies
    # a trusted source timestamp, require that timestamp inside the exact lifetime.
    _require(0 < started <= ended <= observed and started <= stamp <= min(ended + _RECEIPT_LAG_US, observed),
             "journal result receipt is outside the bounded original invocation")
    if "_SOURCE_MONOTONIC_TIMESTAMP" in entry:
        _require(started <= _stamp(entry["_SOURCE_MONOTONIC_TIMESTAMP"]) <= min(ended, stamp),
                 "journal result source timestamp is outside the original invocation")
    message = entry.get("MESSAGE")
    _require(type(message) is str and message.isascii() and message.startswith(_RESULT_PREFIX)
             and len(message) + 1 <= 2048, "journal result message is absent or outside its bound")
    payload = message[len(_RESULT_PREFIX):]
    result = _json(payload)
    expected_symbols = [[path, name, name, "Function"] for path, name in EXPECTED_SYMBOLS]
    _require(type(result) is dict and tuple(result) == _RESULT_FIELDS
             and result["schema"] == _RESULT_SCHEMA and result["source_head"] == SOURCE_HEAD
             and result["source_tree"] == SOURCE_TREE and result["indexed_head"] == SOURCE_HEAD
             and type(result["db_bytes"]) is int and MIN_LEDGER_DB_BYTES <= result["db_bytes"] <= MAX_LEDGER_DB_BYTES
             and type(result["db_sha256"]) is str and _SHA256.fullmatch(result["db_sha256"])
             and result["symbols"] == expected_symbols and type(result["wal_header_normalized"]) is bool,
             "generated index result differs from the pinned fixture or bounded DB result")
    _require(payload == json.dumps(result, separators=(",", ":"), ensure_ascii=True),
             "generated index result bytes are not canonical")
    return IndexProof(*identity, stamp, SOURCE_HEAD, SOURCE_TREE, SOURCE_HEAD,
                      result["db_bytes"], result["db_sha256"],
                      tuple(SymbolIdentity(*row) for row in expected_symbols), result["wal_header_normalized"])


def _read_bound_result(identity, started, ended, deadline):
    match = _journal_match(identity)
    command = ["/usr/bin/journalctl", "--system", "--quiet", "--no-pager", "--output=json",
               "--output-fields=" + ",".join((*match, *_JOURNAL_FIELDS)), "--lines=2", "--case-sensitive=yes",
               "--grep=^" + _RESULT_PREFIX, *(f"{field}={value}" for field, value in match.items())]
    until = min(deadline, monotonic() + _JOURNAL_WAIT)
    while (remaining := until - monotonic()) > 0:
        try:
            queried = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, timeout=remaining,
                                     env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        except (OSError, subprocess.SubprocessError):
            raise IndexRunError("bounded service journal query failed") from None
        observed = monotonic_us()
        _require(monotonic() < until, "bounded service journal query expired")
        # journalctl may return one with empty stdout for a grep with no matches.
        _require(queried.returncode == 0 or (queried.returncode == 1 and not queried.stdout),
                 "service journal did not return a successful bounded projection")
        if queried.stdout:
            return _proof(queried.stdout, identity, started, ended, observed)
        sleep(max(0, min(0.05, until - monotonic())))
    raise IndexRunError("original service did not produce a bounded journal result")


def _handoff_diagnostics(identity):
    if identity is None:
        return
    match = _journal_match(identity)
    prefix = HANDOFF_PROGRESS_PREFIX.decode("ascii")
    stages = "|".join(stage.decode("ascii") for stage in HANDOFF_PROGRESS)
    command = [
        "/usr/bin/journalctl", "--system", "--quiet", "--no-pager", "--output=cat",
        "--case-sensitive=yes", f"--lines={len(HANDOFF_PROGRESS) + 1}",
        f"--grep=^{prefix}({stages})$", *(f"{field}={value}" for field, value in match.items()),
    ]
    observed = subprocess.run(
        command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        check=False, timeout=2, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    )
    if observed.returncode != 0 or len(observed.stdout) > 512:
        return
    lines = observed.stdout.splitlines()
    expected = [HANDOFF_PROGRESS_PREFIX + stage for stage in HANDOFF_PROGRESS]
    if lines != expected[:len(lines)]:
        return
    for stage in HANDOFF_PROGRESS[:len(lines)]:
        print("generated-index-service-stage: " + stage.decode("ascii"), file=sys.stderr, flush=True)


def run_index(*, custody, custody_fd, provider_raw, expected_provider_sha256, expected_source_sha,
              expected_source_tree, expected_image_version, archive_fd, provenance, retained_bundle,
              mountpoint_identity, deadline):
    """Complete one installed proof while the outer launcher keeps custody.

    The caller owns authenticated inputs, fixed unit/runtime installation,
    account and directory custody, error handling, and final anchor/release
    path absence. Keep the supplied stack open until that cleanup is complete.
    """
    _require(type(deadline) in (int, float) and math.isfinite(deadline) and 0 < deadline - monotonic() <= 180,
             "invalid original protected run deadline")
    parked = custody.enter_context(start_parked_service(
        custody_fd, provider_raw, expected_provider_sha256=expected_provider_sha256,
        expected_source_sha=expected_source_sha, expected_source_tree=expected_source_tree,
        expected_image_version=expected_image_version, deadline=deadline,
    ))
    print("generated-index-stage: service-parked", file=sys.stderr, flush=True)
    identity = None
    try:
        identity = parked.journal_identity
        _journal_match(identity)
        release = provision_namespace_release(
            parked_service=parked, mountpoint_identity=mountpoint_identity, archive_fd=archive_fd,
            provenance=provenance, retained_bundle=retained_bundle, deadline=min(deadline, parked.startup_deadline),
            custody=custody,
        )
        print("generated-index-stage: release-mounted", file=sys.stderr, flush=True)
        parked.grant(release.fd, release.expected_mount_id)
        print("generated-index-stage: service-granted", file=sys.stderr, flush=True)
        started, ended = parked.wait_for_retirement()
        print("generated-index-stage: service-retired", file=sys.stderr, flush=True)
    except BaseException as failure:
        try:
            _handoff_diagnostics(identity)
        except (OSError, subprocess.SubprocessError, IndexRunError):
            pass
        try:
            parked.verify_live()
        except Exception:
            failure.add_note("Original protected service could not be reverified; retain launcher custody.")
        raise
    return _read_bound_result(identity, started, ended, deadline)
