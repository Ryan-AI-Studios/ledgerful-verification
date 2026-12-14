"""Project three fixed held System32 candidates through a trusted caller seam."""

from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import json
import re
from struct import unpack_from


ROLES = ("kernel32.dll", "kernelbase.dll", "ntdll.dll")
MAX_FILE_BYTES = 32 * 1024 * 1024
READ_SIZE = 64 * 1024
IDENTITY_CLASS = "ntfs-file-id-info-128"


class CandidateRefused(ValueError):
    pass


@dataclass(frozen=True)
class HeldIdentity:
    """Private facts from FileIdInfo and the same held handle's size readback."""

    volume_serial: int
    file_id: bytes
    size: int


def _require(condition):
    if not condition:
        raise CandidateRefused("invalid held system file evidence")


def _canonical(value):
    return (json.dumps(value, allow_nan=False, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def _check_host(raw, expected_sha256):
    _require(type(raw) is bytes and 0 < len(raw) <= 4096
             and type(expected_sha256) is str and re.fullmatch(r"[0-9a-f]{64}", expected_sha256)
             and sha256(raw).hexdigest() == expected_sha256)
    record = json.loads(raw.decode("ascii"))
    _require(type(record) is dict and set(record) == {"schema", "provider_image", "registry", "cim", "runtime"}
             and record["schema"] == "ledgerful-0549-public-host-discovery-v1"
             and type(record["runtime"]) is dict and _canonical(record) == raw)
    runtime = record["runtime"]
    _require(runtime.get("os_architecture") == runtime.get("process_architecture") == "X64"
             and runtime.get("windows_directory_role") == "windows-default"
             and runtime.get("system_directory_role") == "system32-default")


def _check_identity(identity):
    _require(type(identity) is HeldIdentity and type(identity.volume_serial) is int
             and 0 < identity.volume_serial < 1 << 64 and type(identity.file_id) is bytes
             and len(identity.file_id) == 16 and any(identity.file_id)
             and type(identity.size) is int and 0 < identity.size <= MAX_FILE_BYTES)


def _pe_machine(header):
    _require(len(header) >= 64 and header[:2] == b"MZ")
    offset = unpack_from("<I", header, 60)[0]
    _require(64 <= offset <= len(header) - 26 and header[offset:offset + 4] == b"PE\0\0")
    machine = unpack_from("<H", header, offset + 4)[0]
    optional_size, characteristics, magic = unpack_from("<HHH", header, offset + 20)
    _require(machine == 0x8664 and characteristics & 0x2002 == 0x2002 and magic == 0x20B
             and 112 <= optional_size <= len(header) - offset - 24)
    return "AMD64"


def _measure(role, reader, original):
    digest = sha256()
    header = bytearray()
    remaining = original.size
    while remaining:
        limit = min(READ_SIZE, remaining)
        chunk = reader.read(limit)
        _require(type(chunk) is bytes and len(chunk) == limit)
        digest.update(chunk)
        if len(header) < READ_SIZE:
            header.extend(chunk[:READ_SIZE - len(header)])
        remaining -= len(chunk)
    end = reader.read(1)
    _require(type(end) is bytes and not end)
    return {"role": role, "pe_machine": _pe_machine(header), "bytes": original.size,
            "sha256": digest.hexdigest(), "identity_class": IDENTITY_CLASS}


def project_candidates(host_json, host_sha256, open_held):
    """Use a same-job authenticated host payload and a reviewed native adapter.

    open_held takes a fixed role and supplies a context manager. Its reader
    offers read(count), initially at offset zero, and identity(). See README.
    A result is returned only after all reads, private rechecks and closures.
    """
    try:
        _check_host(host_json, host_sha256)
        with ExitStack() as leases:
            readers = []
            for role in ROLES:
                lease = open_held(role)
                reader = lease.__enter__()
                # Register cleanup without granting the adapter suppression authority.
                leases.callback(lease.__exit__, None, None, None)
                readers.append(reader)
            original = [reader.identity() for reader in readers]
            for identity in original:
                _check_identity(identity)
            _require(len({identity.volume_serial for identity in original}) == 1
                     and len({identity.file_id for identity in original}) == len(ROLES))
            candidates = [_measure(role, reader, identity)
                          for role, reader, identity in zip(ROLES, readers, original, strict=True)]
            for reader, identity in zip(readers, original, strict=True):
                observed = reader.identity()
                _check_identity(observed)
                _require(observed == identity)
        return _canonical({"schema": "ledgerful-0549-generated-system-file-candidates-v1",
                           "host_readback_sha256": host_sha256, "candidates": candidates})
    except Exception:
        raise CandidateRefused("held System32 candidate discovery refused") from None
