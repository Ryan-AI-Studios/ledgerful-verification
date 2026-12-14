"""Seekable readback of the three original Rust archives. No member extraction."""

from hashlib import sha256
import json
from lzma import FORMAT_XZ, LZMAFile
import re
import tarfile


ROLES = ("cargo", "rustc", "rust-std")
VERSION = "1.98.1"
TARGET = "x86_64-unknown-linux-gnu"
BLOCK = 512
CHUNK = 1024 * 1024
MAX_ARCHIVE = 256 * CHUNK
MAX_MEMBER = 512 * CHUNK
MAX_PAYLOAD = 2048 * CHUNK
MAX_TAR = MAX_PAYLOAD + 32 * CHUNK
MAX_ENTRIES = 4096
MAX_END_PADDING = CHUNK
PATH_PART = re.compile(r"[A-Za-z0-9_+@.=-]{1,160}", re.ASCII)


class Refused(ValueError):
    """Input did not meet the generated readback scope."""


def need(condition):
    if not condition:
        raise Refused("generated readback constraint")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def archive_name(role):
    need(role in ROLES)
    return f"{role}-{VERSION}-{TARGET}.tar.xz"


def fingerprint_compressed(stream, check):
    need(stream.seek(0) == 0)
    count = 0
    digest = sha256()
    while True:
        check()
        part = stream.read(CHUNK)
        if not part:
            break
        count += len(part)
        need(count <= MAX_ARCHIVE)
        digest.update(part)
    need(count > 0 and stream.seek(0) == 0)
    return count, digest.hexdigest()


def _relative_path(name, root):
    parts = name.split("/")
    need(0 < len(name) <= 512 and len(parts) <= 24 and parts[0] == root
         and all(part not in {".", ".."} and PATH_PART.fullmatch(part) for part in parts))
    return parts[1:]


def _scan_metadata(decoded, root, check):
    entries = {}
    last_end = 0
    payload = 0
    with tarfile.open(fileobj=decoded, mode="r:") as index:
        while True:
            check()
            info = index.next()
            if info is None:
                break
            parts = _relative_path(info.name, root)
            is_directory = info.isdir()
            need(len(entries) < MAX_ENTRIES and info.name not in entries
                 and (is_directory or info.isreg()) and not info.issparse()
                 and info.mode & 0o7000 == 0 and 0 <= info.size <= MAX_MEMBER)
            need(info.offset_data % BLOCK == 0 and info.offset_data >= last_end + BLOCK)
            last_end = info.offset_data + ((info.size + BLOCK - 1) // BLOCK) * BLOCK
            payload += info.size
            need(last_end <= MAX_TAR and payload <= MAX_PAYLOAD and (not is_directory or info.size == 0))
            entries[info.name] = (parts, is_directory, info.offset_data, info.size, bool(info.mode & 0o111))
    need(bool(entries) and decoded.seek(last_end) == last_end)
    check()
    terminal = decoded.read(MAX_END_PADDING + 1)
    need(2 * BLOCK <= len(terminal) <= MAX_END_PADDING and len(terminal) % BLOCK == 0 and not any(terminal))
    return entries


def _payload_digest(decoded, offset, count, check):
    need(decoded.seek(offset) == offset)
    digest = sha256()
    while count:
        check()
        step = min(CHUNK, count)
        part = decoded.read(step)
        need(len(part) == step)
        digest.update(part)
        count -= step
    return digest.hexdigest()


def read_seekable(role, stream, expected_hash, check):
    """Authenticate the held XZ and seek through its complete logical TAR roster."""
    name = archive_name(role)
    original = fingerprint_compressed(stream, check)
    need(original[1] == expected_hash)
    component = f"rust-std-{TARGET}" if role == "rust-std" else role
    members = []
    staged = {}
    with LZMAFile(stream, mode="rb", format=FORMAT_XZ) as decoded:
        entries = _scan_metadata(decoded, name.removesuffix(".tar.xz"), check)
        for source, (parts, directory, offset, length, executable) in entries.items():
            if directory:
                members.append((source, "dir", 0, "", False))
                continue
            digest = _payload_digest(decoded, offset, length, check)
            members.append((source, "file", length, digest, executable))
            if len(parts) > 1 and parts[0] == component and parts[1:] != ["manifest.in"]:
                path = "rust/" + "/".join(parts[1:])
                need(path not in staged)
                staged[path] = {"path": path, "size": length, "sha256": digest, "executable": executable}
    need(bool(staged) and fingerprint_compressed(stream, check) == original)
    staged_rows = [staged[path] for path in sorted(staged)]
    return {
        "role": role, "name": name, "archive_bytes": original[0], "archive_sha256": original[1],
        "member_count": len(members), "member_roster_sha256": sha256(canonical(sorted(members))).hexdigest(),
        "staged_files": len(staged_rows), "projected_rows_sha256": sha256(canonical(staged_rows)).hexdigest(),
    }, staged_rows
