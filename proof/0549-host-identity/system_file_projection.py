"""Project signature discovery facts for three publisher-matched held files."""

from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import json
import re

from held_catalog_digest import calculate_held_catalog_digest
from held_embedded_binding import (
    ALL_HELD_MESSAGES_MATCH_OBSERVED, ALL_SELECTED_CHAINS_MATCH_OBSERVED, HELD_MESSAGE_MATCH_OBSERVED,
    MIXED_HELD_MESSAGE_OBSERVATIONS, MIXED_SELECTED_CHAIN_OBSERVATIONS, SELECTED_CHAIN_MATCH_OBSERVED,
    EmbeddedBindingRefused, observe_primary_binding, verify_path_refusals,
)
from held_embedded_observation import observe_embedded_certificates
from held_pe_version import read_fixed_file_version
from host_dispatch import _public_receipt as _check_public_host_receipt
from host_roster import select_host_release
from publisher_roster import match_system_candidate
from setup_handoff import RunnerRelease


ROLES = ("kernel32.dll", "kernelbase.dll", "ntdll.dll")
MAX_FILE_BYTES = 32 * 1024 * 1024
READ_SIZE = 64 * 1024
IDENTITY_CLASS = "ntfs-file-id-info-128"
EMBEDDED_PROVIDER_SCHEMA = "ledgerful-0549-generated-embedded-provider-v1"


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
    _require(type(record) is dict and type(record.get("provider_image")) is dict)
    selected = select_host_release(RunnerRelease(**record["provider_image"]))
    _require(_check_public_host_receipt(raw, selected.release, selected.servicing_kb) == raw)
    return selected


def _check_identity(identity):
    _require(type(identity) is HeldIdentity and type(identity.volume_serial) is int
             and 0 < identity.volume_serial < 1 << 64 and type(identity.file_id) is bytes
             and len(identity.file_id) == 16 and any(identity.file_id)
             and type(identity.size) is int and 0 < identity.size <= MAX_FILE_BYTES)


def _measure(role, reader, original, selected):
    digest = sha256()
    remaining = original.size
    while remaining:
        limit = min(READ_SIZE, remaining)
        chunk = reader.read(limit)
        _require(type(chunk) is bytes and len(chunk) == limit)
        digest.update(chunk)
        remaining -= len(chunk)
    end = reader.read(1)
    _require(type(end) is bytes and not end)
    file_version = read_fixed_file_version(reader, original.size)
    file_sha256 = digest.hexdigest()
    # The fixed-version reader requires these exact PE machine and magic values.
    release = selected.release
    publisher_csv = match_system_candidate(
        release.image_version, release.published_nt_build, selected.servicing_kb,
        release.release_commit, role, 0x8664, 0x20B, file_version, original.size, file_sha256,
    )
    embedded = observe_embedded_certificates(reader, original.size)
    _require(len(embedded) == 1)
    observation = None
    try:
        binding = observe_primary_binding(reader, original, role, embedded[0])
    except EmbeddedBindingRefused as error:
        if error.code not in (HELD_MESSAGE_MATCH_OBSERVED, SELECTED_CHAIN_MATCH_OBSERVED):
            raise
        observation = error.code
        binding = None
    lookup_digest = calculate_held_catalog_digest(reader, original)
    _require(type(lookup_digest) is bytes and len(lookup_digest) == 32)
    return ({
        "role": role, "pe_machine": "AMD64", "file_version": file_version,
        "bytes": original.size, "sha256": file_sha256, "identity_class": IDENTITY_CLASS,
        "embedded_entries": [
            {"revision": entry.revision, "certificate_type": entry.certificate_type,
             "declared_bytes": entry.declared_bytes, "aligned_bytes": entry.aligned_bytes,
             "entry_sha256": entry.entry_sha256}
            for entry in embedded
        ],
        "catalog_lookup_sha256": lookup_digest.hex(),
        "primary_binding": binding,
    }, publisher_csv, observation)


def _settled_observation(observations):
    if SELECTED_CHAIN_MATCH_OBSERVED in observations:
        if observations.count(SELECTED_CHAIN_MATCH_OBSERVED) == len(ROLES):
            return ALL_SELECTED_CHAINS_MATCH_OBSERVED
        return MIXED_SELECTED_CHAIN_OBSERVATIONS
    if len(observations) == len(ROLES):
        return ALL_HELD_MESSAGES_MATCH_OBSERVED
    return MIXED_HELD_MESSAGE_OBSERVATIONS


def project_candidates(host_json, host_sha256, open_held):
    """Use a same-job authenticated host payload and a reviewed native adapter.

    open_held takes a fixed role and supplies a context manager. Its reader
    offers read(count), initially at offset zero, seek(offset), and identity().
    The caller supplies already-authenticated canonical host bytes. The result
    is returned after publisher matching, signature discovery observations,
    private rechecks and closures.
    """
    try:
        selected = _check_host(host_json, host_sha256)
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
            path_refusals = verify_path_refusals(readers[0], original[0], ROLES[0], readers[1], ROLES[1])
            candidates = []
            observations = []
            publisher_csvs = set()
            for role, reader, identity in zip(ROLES, readers, original, strict=True):
                candidate, publisher_csv, observation = _measure(role, reader, identity, selected)
                candidates.append(candidate)
                publisher_csvs.add(publisher_csv)
                if observation is not None:
                    observations.append(observation)
            _require(len(publisher_csvs) == 1)
            for reader, identity in zip(readers, original, strict=True):
                observed = reader.identity()
                _check_identity(observed)
                _require(observed == identity)
        if observations:
            raise EmbeddedBindingRefused(_settled_observation(observations))
        return _canonical({"schema": EMBEDDED_PROVIDER_SCHEMA, "host_readback_sha256": host_sha256,
                           "publisher_csv_sha256": publisher_csvs.pop(), "path_refusals": path_refusals,
                           "candidates": candidates})
    except EmbeddedBindingRefused:
        raise
    except Exception:
        raise CandidateRefused("held System32 candidate discovery refused") from None
