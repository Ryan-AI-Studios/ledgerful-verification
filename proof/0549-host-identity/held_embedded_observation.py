"""Observe bounded PE certificate table entries through an already-held cursor."""

from dataclasses import dataclass
from hashlib import sha256
from struct import unpack_from


MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_CERTIFICATE_TABLE_BYTES = 1024 * 1024
MAX_CERTIFICATE_ENTRIES = 16
READ_SIZE = 64 * 1024
CERTIFICATE_DIRECTORY = 4
DIRECTORY_OFFSET = 112
WIN_CERT_HEADER_BYTES = 8
WIN_CERT_REVISION_2_0 = 0x0200
WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002


class EmbeddedObservationRefused(ValueError):
    """The held bytes did not establish a supported certificate table."""


@dataclass(frozen=True)
class EmbeddedEntry:
    revision: int
    certificate_type: int
    declared_bytes: int
    aligned_bytes: int
    entry_sha256: str


def _require(condition):
    if not condition:
        raise EmbeddedObservationRefused("held PE embedded certificate observation refused")


def _fits(offset, length, bound):
    return 0 <= offset <= bound and 0 <= length <= bound - offset


def _certificate_table(read_at, file_size):
    dos = read_at(0, 64)
    _require(dos[:2] == b"MZ")
    pe_offset = unpack_from("<I", dos, 60)[0]
    _require(64 <= pe_offset <= READ_SIZE - 24)
    header = read_at(pe_offset, 24)
    machine, section_count = unpack_from("<HH", header, 4)
    optional_size, flags = unpack_from("<HH", header, 20)
    _require(header[:4] == b"PE\0\0" and machine == 0x8664 and flags & 0x2002 == 0x2002
             and 1 <= section_count <= 96 and DIRECTORY_OFFSET <= optional_size <= 512)

    optional = read_at(pe_offset + 24, optional_size)
    _require(unpack_from("<H", optional)[0] == 0x20B)
    size_of_headers = unpack_from("<I", optional, 60)[0]
    directory_count = unpack_from("<I", optional, 108)[0]
    _require(directory_count <= (optional_size - DIRECTORY_OFFSET) // 8)
    section_start = pe_offset + 24 + optional_size
    section_bytes = 40 * section_count
    _require(_fits(section_start, section_bytes, size_of_headers) and size_of_headers <= file_size)

    sections = read_at(section_start, section_bytes)
    raw_ranges = []
    for section in range(0, section_bytes, 40):
        raw_size, raw_offset = unpack_from("<II", sections, section + 16)
        if raw_size:
            _require(raw_offset >= size_of_headers and _fits(raw_offset, raw_size, file_size))
            raw_ranges.append((raw_offset, raw_offset + raw_size))
    raw_ranges.sort()
    _require(all(left[1] <= right[0] for left, right in zip(raw_ranges, raw_ranges[1:])))

    directory = DIRECTORY_OFFSET + 8 * CERTIFICATE_DIRECTORY
    if directory_count <= CERTIFICATE_DIRECTORY:
        _require(not any(optional[directory:directory + 8]))
        return 0, 0
    # The certificate directory holds a disk offset, unlike other PE directories.
    start, length = unpack_from("<II", optional, directory)
    if start == 0 and length == 0:
        return 0, 0
    last_section_end = raw_ranges[-1][1] if raw_ranges else size_of_headers
    _require(start >= last_section_end and start % 8 == 0 and length % 8 == 0
             and WIN_CERT_HEADER_BYTES < length <= MAX_CERTIFICATE_TABLE_BYTES
             and _fits(start, length, file_size) and start + length == file_size)
    return start, length


def _observe_entries(read_at, start, length):
    entries = []
    offset = start
    end = start + length
    while offset < end:
        _require(len(entries) < MAX_CERTIFICATE_ENTRIES and _fits(offset, WIN_CERT_HEADER_BYTES, end))
        header = read_at(offset, WIN_CERT_HEADER_BYTES)
        declared, revision, certificate_type = unpack_from("<IHH", header)
        aligned = (declared + 7) & ~7
        _require(declared > WIN_CERT_HEADER_BYTES and _fits(offset, aligned, end)
                 and revision == WIN_CERT_REVISION_2_0 and certificate_type == WIN_CERT_TYPE_PKCS_SIGNED_DATA)

        digest = sha256(header)
        for position in range(WIN_CERT_HEADER_BYTES, declared, READ_SIZE):
            digest.update(read_at(offset + position, min(READ_SIZE, declared - position)))
        outside_padding = read_at(offset + declared, aligned - declared) if aligned != declared else b""
        _require(not any(outside_padding))
        digest.update(outside_padding)
        entries.append(EmbeddedEntry(revision, certificate_type, declared, aligned, digest.hexdigest()))
        offset += aligned
    return tuple(entries)


def observe_embedded_certificates(reader, file_size):
    """Return on-disk entry facts only. The caller retains identity and cursor custody."""
    def read_at(offset, length):
        _require(_fits(offset, length, file_size))
        result = reader.seek(offset)
        _require(type(result) is int and result == offset)
        raw = reader.read(length)
        _require(type(raw) is bytes and len(raw) == length)
        return raw

    try:
        _require(type(file_size) is int and 0 < file_size <= MAX_FILE_BYTES)
        return _observe_entries(read_at, *_certificate_table(read_at, file_size))
    except Exception:
        raise EmbeddedObservationRefused("held PE embedded certificate observation refused") from None
