"""Bind a primary PKCS#7 signature value to the same held PE record."""

import ctypes as C
from dataclasses import dataclass
from hashlib import sha256
import os
from struct import unpack_from

from held_embedded_observation import (
    EmbeddedEntry, MAX_FILE_BYTES, READ_SIZE, WIN_CERT_HEADER_BYTES,
    WIN_CERT_REVISION_2_0, WIN_CERT_TYPE_PKCS_SIGNED_DATA, _certificate_table, _fits,
)


MAX_SIGNATURE_VALUE_BYTES = 16 * 1024
SIGNED_DATA_OID = bytes.fromhex("06092a864886f70d010702")
LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x0800
ASN_ENCODING = 0x00010001  # X509_ASN_ENCODING | PKCS_7_ASN_ENCODING
CMSG_SIGNED = 2
CMSG_TYPE_PARAM = 1
CMSG_SIGNER_COUNT_PARAM = 5
CMSG_ENCRYPTED_DIGEST = 27


class PrimaryBindingRefused(ValueError):
    """The held record did not establish one primary signature value."""


@dataclass(frozen=True)
class EmbeddedPrimarySignature:
    entry_sha256: str
    signature_value_sha256: str
    signature_value_bytes: int


def _require(condition):
    if not condition:
        raise PrimaryBindingRefused("held embedded primary signature binding refused")


def _handle(value):
    return type(value) is int and 0 < value < 1 << 63


def _tlv(data, start, end, tag):
    _require(_fits(start, 2, end) and data[start] == tag)
    first_length = data[start + 1]
    start += 2
    if first_length < 128:
        size = first_length
    else:
        length_bytes = first_length & 0x7F
        _require(1 <= length_bytes <= 3 and _fits(start, length_bytes, end) and data[start] != 0)
        size = int.from_bytes(data[start:start + length_bytes], "big")
        _require(size >= 128)
        start += length_bytes
    _require(size > 0 and _fits(start, size, end))
    return start, start + size


def _signed_data_frame(record, declared):
    outer_start, outer_end = _tlv(record, WIN_CERT_HEADER_BYTES, declared, 0x30)
    tag_end = outer_start + len(SIGNED_DATA_OID)
    _require(tag_end <= outer_end and record[outer_start:tag_end] == SIGNED_DATA_OID)
    explicit_start, explicit_end = _tlv(record, tag_end, outer_end, 0xA0)
    _, signed_end = _tlv(record, explicit_start, explicit_end, 0x30)
    _require(signed_end == explicit_end == outer_end and declared in (outer_end, len(record))
             and len(record) == ((outer_end + 7) & ~7) and not any(record[outer_end:]))
    return memoryview(record)[WIN_CERT_HEADER_BYTES:outer_end]


def _read_exact_record(read_at, file_size, expected_entry):
    _require(type(expected_entry) is EmbeddedEntry)
    start, length = _certificate_table(read_at, file_size)
    _require(length > WIN_CERT_HEADER_BYTES and length == expected_entry.aligned_bytes)
    header = read_at(start, WIN_CERT_HEADER_BYTES)
    declared, revision, certificate_type = unpack_from("<IHH", header)
    _require(declared > WIN_CERT_HEADER_BYTES and length == ((declared + 7) & ~7)
             and revision == WIN_CERT_REVISION_2_0 and certificate_type == WIN_CERT_TYPE_PKCS_SIGNED_DATA
             and (declared, revision, certificate_type) == (
                 expected_entry.declared_bytes, expected_entry.revision, expected_entry.certificate_type,
             ))
    record = bytearray(length)
    record[:WIN_CERT_HEADER_BYTES] = header
    for offset in range(WIN_CERT_HEADER_BYTES, length, READ_SIZE):
        count = min(READ_SIZE, length - offset)
        record[offset:offset + count] = read_at(start + offset, count)
    _require(sha256(record).hexdigest() == expected_entry.entry_sha256)
    return _signed_data_frame(record, declared)


def observe_primary_signature(reader, original_identity, expected_entry, *, api=None):
    """Return a digest of the sole primary signature value, without claiming trust."""
    try:
        reader.check_deadline()
        handle = reader.handle
        file_size = original_identity.size
        _require(_handle(handle) and type(file_size) is int and 0 < file_size <= MAX_FILE_BYTES
                 and reader.identity() == original_identity)

        def read_at(offset, size):
            reader.check_deadline()
            _require(reader.handle == handle and _fits(offset, size, file_size))
            position = reader.seek(offset)
            _require(type(position) is int and position == offset)
            raw = reader.read(size)
            _require(type(raw) is bytes and len(raw) == size)
            return raw

        der = _read_exact_record(read_at, file_size, expected_entry)
        reader.check_deadline()
        _require(reader.handle == handle and reader.identity() == original_identity)
        if api is None:
            api = _CryptMessage()
        message = api.open()
        _require(_handle(message))
        try:
            reader.check_deadline()
            api.decode(message, der)
            message_type = api.message_type(message)
            signer_count = api.signer_count(message)
            _require(type(message_type) is int and message_type == CMSG_SIGNED
                     and type(signer_count) is int and signer_count == 1)
            signature = api.signature_value(message)
            _require(type(signature) is bytes and 0 < len(signature) <= MAX_SIGNATURE_VALUE_BYTES)
            bound = EmbeddedPrimarySignature(expected_entry.entry_sha256, sha256(signature).hexdigest(), len(signature))
        finally:
            api.close(message)
        reader.check_deadline()
        _require(reader.handle == handle and reader.identity() == original_identity)
        return bound
    except Exception:
        raise PrimaryBindingRefused("held embedded primary signature binding refused") from None


DWORD = C.c_uint32
BOOL = C.c_int32
BYTE = C.c_uint8
HANDLE = C.c_void_p


def _bind(dll, name, result, *arguments):
    function = getattr(dll, name)
    function.restype = result
    function.argtypes = arguments
    return function


class _CryptMessage:
    def __init__(self):
        _require(os.name == "nt" and C.sizeof(HANDLE) == 8 and C.sizeof(C.c_wchar) == 2)
        dll = C.WinDLL("crypt32.dll", winmode=LOAD_LIBRARY_SEARCH_SYSTEM32)
        self._open = _bind(dll, "CryptMsgOpenToDecode", HANDLE,
                           DWORD, DWORD, DWORD, C.c_size_t, C.c_void_p, C.c_void_p)
        self._decode = _bind(dll, "CryptMsgUpdate", BOOL, HANDLE, C.POINTER(BYTE), DWORD, BOOL)
        self._param = _bind(dll, "CryptMsgGetParam", BOOL, HANDLE, DWORD, DWORD,
                            C.c_void_p, C.POINTER(DWORD))
        self._close = _bind(dll, "CryptMsgClose", BOOL, HANDLE)

    def open(self):
        return self._open(ASN_ENCODING, 0, 0, 0, None, None)

    def decode(self, message, der):
        buffer = (BYTE * len(der)).from_buffer(der)
        _require(self._decode(message, buffer, len(der), 1))

    def _number_param(self, message, param):
        value = DWORD()
        size = DWORD(C.sizeof(value))
        _require(self._param(message, param, 0, C.byref(value), C.byref(size))
                 and size.value == C.sizeof(value))
        return value.value

    def message_type(self, message):
        return self._number_param(message, CMSG_TYPE_PARAM)

    def signer_count(self, message):
        return self._number_param(message, CMSG_SIGNER_COUNT_PARAM)

    def signature_value(self, message):
        size = DWORD()
        _require(self._param(message, CMSG_ENCRYPTED_DIGEST, 0, None, C.byref(size))
                 and 0 < size.value <= MAX_SIGNATURE_VALUE_BYTES)
        buffer = (BYTE * size.value)()
        _require(self._param(message, CMSG_ENCRYPTED_DIGEST, 0, buffer, C.byref(size))
                 and size.value == len(buffer))
        return bytes(buffer)

    def close(self, message):
        _require(self._close(message))
