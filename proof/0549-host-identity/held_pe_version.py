"""Read a fixed numeric version from an already-held AMD64 PE32+ DLL."""

from io import BytesIO
from struct import iter_unpack, unpack_from


MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_PE_OFFSET = 64 * 1024 - 24
MAX_SECTIONS = 96
MAX_DIRECTORY_ENTRIES = 256
MAX_LANGUAGES = 16
MAX_VERSION_BLOCK = 64 * 1024
PE_RVA_LIMIT = 1 << 32
RESOURCE_DIRECTORY = 0x80000000
RT_VERSION = 16
VERSION_KEY = "VS_VERSION_INFO\0".encode("utf-16-le")
FIXED_INFO_SIZE = 13 * 4


class VersionRefused(ValueError):
    """The held bytes did not establish one fixed file version."""


def _require(condition):
    if not condition:
        raise VersionRefused("held PE fixed file version refused")


def _fits(offset, count, limit):
    return 0 <= offset <= limit and 0 <= count <= limit - offset


def _disjoint(ranges):
    ordered = sorted(ranges)
    _require(all(right[0] >= left[1] for left, right in zip(ordered, ordered[1:])))


def _locate_resources(read_at, file_size):
    dos = read_at(0, 64)
    _require(dos[:2] == b"MZ")
    pe_offset = unpack_from("<I", dos, 60)[0]
    _require(64 <= pe_offset <= MAX_PE_OFFSET)
    header = read_at(pe_offset, 24)
    machine, section_count = unpack_from("<HH", header, 4)
    optional_size, flags = unpack_from("<HH", header, 20)
    _require(header[:4] == b"PE\0\0" and machine == 0x8664 and flags & 0x2002 == 0x2002
             and 0 < section_count <= MAX_SECTIONS and 136 <= optional_size <= 512)

    optional = read_at(pe_offset + 24, optional_size)
    _require(unpack_from("<H", optional)[0] == 0x20B)
    header_size = unpack_from("<I", optional, 60)[0]
    directory_count = unpack_from("<I", optional, 108)[0]
    _require(3 <= directory_count <= (optional_size - 112) // 8)
    resource_rva, resource_size = unpack_from("<II", optional, 128)
    section_offset = pe_offset + 24 + optional_size
    section_length = 40 * section_count
    _require(_fits(section_offset, section_length, header_size) and header_size <= file_size
             and resource_rva % 4 == 0 and resource_rva >= header_size and resource_size >= 16
             and _fits(resource_rva, resource_size, PE_RVA_LIMIT))

    sections = read_at(section_offset, section_length)
    raw_ranges, virtual_ranges, roots = [], [], []
    for offset in range(0, section_length, 40):
        virtual_size, virtual_rva, raw_size, raw_offset = unpack_from("<IIII", sections, offset + 8)
        virtual_extent = max(virtual_size, raw_size)
        if virtual_extent:
            _require(virtual_rva >= header_size and _fits(virtual_rva, virtual_extent, PE_RVA_LIMIT))
            virtual_ranges.append((virtual_rva, virtual_rva + virtual_extent))
        if raw_size:
            _require(raw_offset >= header_size and _fits(raw_offset, raw_size, file_size))
            raw_ranges.append((raw_offset, raw_offset + raw_size))
            delta = resource_rva - virtual_rva
            if _fits(delta, resource_size, min(virtual_size, raw_size)):
                roots.append(raw_offset + delta)
    _disjoint(raw_ranges)
    _disjoint(virtual_ranges)
    _require(len(roots) == 1)
    return roots[0], resource_rva, resource_size


def _fixed_version(raw):
    _require(len(raw) >= 6 + len(VERSION_KEY))
    length, value_length, value_type = unpack_from("<HHH", raw)
    key_end = 6 + len(VERSION_KEY)
    value_offset = (key_end + 3) & ~3
    _require(raw[6:key_end] == VERSION_KEY and not any(raw[key_end:value_offset])
             and value_type == 0 and value_length == FIXED_INFO_SIZE
             and value_offset + FIXED_INFO_SIZE <= length <= len(raw)
             and len(raw) - length <= 3 and not any(raw[length:]))
    signature, structure_version, ms, ls = unpack_from("<IIII", raw, value_offset)
    _require(signature == 0xFEEF04BD and structure_version == 0x00010000)
    return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"


def _read_version_tree(read_at, resource_offset, resource_rva, resource_size):
    claimed = []

    def read_claim(relative, length, kind):
        _require(_fits(relative, length, resource_size))
        span = (relative, relative + length, kind)
        for previous in claimed:
            overlap = span[0] < previous[1] and previous[0] < span[1]
            _require(not overlap or (kind in ("data", "version") and span == previous))
        if span not in claimed:
            claimed.append(span)
        return read_at(resource_offset + relative, length)

    def read_directory(relative, cap, children_are_directories, *, numeric_only):
        _require(relative % 4 == 0 and _fits(relative, 16, resource_size))
        offset = resource_offset + relative
        named_count, id_count = unpack_from("<HH", read_at(offset, 16), 12)
        total = named_count + id_count
        _require(0 < total <= cap and (not numeric_only or named_count == 0))
        table = read_claim(relative, 16 + 8 * total, "directory")
        _require(unpack_from("<HH", table, 12) == (named_count, id_count))
        identifiers = {}
        previous_id = -1
        for index, (name, target) in enumerate(iter_unpack("<II", table[16:])):
            pointer = target & ~RESOURCE_DIRECTORY
            _require(bool(target & RESOURCE_DIRECTORY) == children_are_directories
                     and pointer % 4 == 0 and _fits(pointer, 16, resource_size))
            if index < named_count:
                name_offset = name & ~RESOURCE_DIRECTORY
                _require(name & RESOURCE_DIRECTORY and name_offset % 2 == 0
                         and _fits(name_offset, 2, resource_size))
                chars = unpack_from("<H", read_at(resource_offset + name_offset, 2))[0]
                _require(0 < chars <= 256 and _fits(name_offset + 2, 2 * chars, resource_size))
                read_claim(name_offset, 2 + 2 * chars, "name")
            else:
                _require(previous_id < name <= 0xFFFF)
                identifiers[name] = pointer
                previous_id = name
        return identifiers

    types = read_directory(0, MAX_DIRECTORY_ENTRIES, True, numeric_only=False)
    _require(RT_VERSION in types)
    names = read_directory(types[RT_VERSION], 1, True, numeric_only=True)
    languages = read_directory(next(iter(names.values())), MAX_LANGUAGES, False, numeric_only=True)

    versions = set()
    for pointer in languages.values():
        rva, length, _, reserved = unpack_from("<IIII", read_claim(pointer, 16, "data"))
        _require(rva % 4 == 0 and 0 < length <= MAX_VERSION_BLOCK and reserved == 0)
        version = read_claim(rva - resource_rva, length, "version")
        versions.add(_fixed_version(version))
    _require(len(versions) == 1)
    return versions.pop()


def read_fixed_file_version(reader, file_size):
    """Read through a synchronous seek/read cursor with an independently observed size."""
    def read_at(offset, length):
        _require(_fits(offset, length, file_size))
        _require(reader.seek(offset) == offset)
        raw = reader.read(length)
        _require(type(raw) is bytes and len(raw) == length)
        return raw

    try:
        _require(type(file_size) is int and 0 < file_size <= MAX_FILE_BYTES)
        return _read_version_tree(read_at, *_locate_resources(read_at, file_size))
    except Exception:
        raise VersionRefused("held PE fixed file version refused") from None


def fixed_file_version_from_bytes(raw):
    """Inspect an in-memory copy made by the same held-reader caller."""
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_FILE_BYTES)
    return read_fixed_file_version(BytesIO(raw), len(raw))
