"""Strict in-memory ZIP admission for the generated Windows setup handoff."""

from dataclasses import dataclass
import hashlib
import io
import re
import stat
import struct
import zipfile
import zlib


REQUEST_ZIP_LIMIT = 8192
DELIVERY_ZIP_LIMIT = 65536
REQUEST_JSON_LIMIT = 4096
HANDOFF_JSON_LIMIT = 4096
BUNDLE_JSON_LIMIT = 32768
EOCD = struct.Struct("<4s4H2IH")
LOCAL_HEADER = struct.Struct("<4s5H3I2H")
DESCRIPTOR = struct.Struct("<3I")
DESCRIPTOR_FLAG = 0x0008
UTF8_FLAG = 0x0800


class ArchiveAdmissionError(ValueError):
    """The supplied provider metadata or ZIP did not meet admission."""


@dataclass(frozen=True)
class ArtifactPin:
    artifact_id: int
    name: str
    repository_id: int
    head_repository_id: int
    run_id: int
    head_sha: str
    head_branch: str


@dataclass(frozen=True)
class RequestArchive:
    artifact_id: int
    archive_sha256: str
    request_json: bytes


@dataclass(frozen=True)
class DeliveryArchive:
    artifact_id: int
    archive_sha256: str
    handoff_json: bytes
    bundle_json: bytes


def _require(condition, reason):
    if not condition:
        raise ArchiveAdmissionError(reason)


def _number(value):
    return type(value) is int and 1 <= value <= (1 << 63) - 1


def _value(record, key, expected):
    return type(record.get(key)) is type(expected) and record[key] == expected


def _metadata(metadata, pin, limit):
    _require(type(pin) is ArtifactPin and type(metadata) is dict, "invalid artifact pin or metadata")
    _require(all(_number(value) for value in (
        pin.artifact_id, pin.repository_id, pin.head_repository_id, pin.run_id,
    )), "invalid numeric artifact pin")
    _require(type(pin.name) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", pin.name)
             and type(pin.head_sha) is str and re.fullmatch(r"[0-9a-f]{40}", pin.head_sha)
             and type(pin.head_branch) is str
             and re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_./-]{0,159}", pin.head_branch)
             and not any(part in ("", ".", "..") for part in pin.head_branch.split("/")),
             "invalid artifact name or source pin")
    _require(_value(metadata, "id", pin.artifact_id) and _value(metadata, "name", pin.name)
             and metadata.get("expired") is False, "artifact identity or expiry mismatch")
    size = metadata.get("size_in_bytes")
    digest = metadata.get("digest")
    _require(_number(size) and size <= limit and type(digest) is str
             and re.fullmatch(r"sha256:[0-9a-f]{64}", digest), "invalid provider ZIP size or digest")
    run = metadata.get("workflow_run")
    _require(type(run) is dict and all(_value(run, key, expected) for key, expected in (
        ("id", pin.run_id), ("repository_id", pin.repository_id),
        ("head_repository_id", pin.head_repository_id), ("head_sha", pin.head_sha),
        ("head_branch", pin.head_branch),
    )), "artifact repository, head or run binding mismatch")
    return size, digest[7:]


def _central_offset(data, count):
    _require(len(data) >= LOCAL_HEADER.size + EOCD.size, "ZIP is truncated")
    magic, disk, central_disk, on_disk, total, size, offset, comment = EOCD.unpack_from(
        data, len(data) - EOCD.size
    )
    _require(magic == b"PK\x05\x06" and disk == central_disk == comment == 0
             and on_disk == total == count and offset > 0 and size > 0
             and offset + size == len(data) - EOCD.size, "unexpected ZIP directory framing")
    return offset

def _member_bytes(data, member, offset, next_offset, name, limit):
    _require(member.header_offset == offset and offset + LOCAL_HEADER.size <= next_offset,
             "ZIP local member layout mismatch")
    _require(member.orig_filename == member.filename == name and not member.is_dir()
             and stat.S_IFMT(member.external_attr >> 16) in (0, stat.S_IFREG)
             and not member.external_attr & 0x0410 and not member.extra and not member.comment
             and not member.flag_bits & ~(DESCRIPTOR_FLAG | UTF8_FLAG)
             and member.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
             and 0 < member.file_size <= limit and 0 < member.compress_size <= len(data),
             "unexpected ZIP member type, size or flags")

    fields = LOCAL_HEADER.unpack_from(data, offset)
    magic, _version, flags, method, _time, _date, crc, compressed, expanded, name_len, extra_len = fields
    _require(magic == b"PK\x03\x04" and flags == member.flag_bits and method == member.compress_type
             and not extra_len and name_len == len(name), "ZIP local header differs from directory")
    name_offset = offset + LOCAL_HEADER.size
    start = name_offset + name_len
    end = start + member.compress_size
    _require(data[name_offset:start] == name.encode("ascii") and end <= next_offset,
             "ZIP local name or compressed length mismatch")

    sizes = (member.CRC, member.compress_size, member.file_size)
    if flags & DESCRIPTOR_FLAG:
        trailer = data[end:next_offset]
        if len(trailer) == DESCRIPTOR.size + 4:
            _require(trailer[:4] == b"PK\x07\x08", "invalid ZIP descriptor signature")
            trailer = trailer[4:]
        _require((crc, compressed, expanded) in ((0, 0, 0), sizes)
                 and len(trailer) == DESCRIPTOR.size and DESCRIPTOR.unpack(trailer) == sizes,
                 "ZIP descriptor or sizes differ from directory")
    else:
        _require((crc, compressed, expanded) == sizes and end == next_offset,
                 "ZIP local sizes or record layout differ from directory")

    packed = data[start:end]
    if method == zipfile.ZIP_STORED:
        result = packed
    else:
        inflater = zlib.decompressobj(-zlib.MAX_WBITS)
        result = inflater.decompress(packed, member.file_size + 1)
        _require(inflater.eof and not inflater.unused_data and not inflater.unconsumed_tail,
                 "ZIP deflate stream does not end at its declared boundary")
    _require(len(result) == member.file_size and zlib.crc32(result) == member.CRC,
             "ZIP expanded size or CRC mismatch")
    return result


def _admit(metadata, pin, raw, zip_limit, members):
    size, digest = _metadata(metadata, pin, zip_limit)
    _require(type(raw) is bytes and len(raw) == size
             and hashlib.sha256(raw).hexdigest() == digest, "provider ZIP size or digest mismatch")
    central = _central_offset(raw, len(members))
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            entries = sorted(archive.infolist(), key=lambda item: item.header_offset)
            _require(len(entries) == len(members)
                     and {entry.orig_filename for entry in entries} == members.keys(),
                     "unexpected or duplicate ZIP member name")
            offset = 0
            accepted = {}
            for index, entry in enumerate(entries):
                following = entries[index + 1].header_offset if index + 1 < len(entries) else central
                name = entry.orig_filename
                accepted[name] = _member_bytes(raw, entry, offset, following, name, members[name])
                offset = following
    except ArchiveAdmissionError:
        raise
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, struct.error, zlib.error):
        raise ArchiveAdmissionError("invalid ZIP structure or compression") from None
    return digest, accepted


def admit_request(metadata, pin, raw):
    """Return exact request member bytes after provider ZIP admission."""
    digest, members = _admit(metadata, pin, raw, REQUEST_ZIP_LIMIT, {"request.json": REQUEST_JSON_LIMIT})
    return RequestArchive(pin.artifact_id, digest, members["request.json"])


def admit_delivery(metadata, pin, raw):
    """Return exact payload and bundle bytes for the separately trusted verifier."""
    digest, members = _admit(metadata, pin, raw, DELIVERY_ZIP_LIMIT, {
        "handoff.json": HANDOFF_JSON_LIMIT,
        "bundle.json": BUNDLE_JSON_LIMIT,
    })
    return DeliveryArchive(pin.artifact_id, digest, members["handoff.json"], members["bundle.json"])
