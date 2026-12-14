"""Read comparable CMS context from the exact held Authenticode record."""

import ctypes as C
from dataclasses import dataclass
from hashlib import sha256

from held_pkcs7_binding import (
    ASN_ENCODING, BOOL, BYTE, CMSG_SIGNED, DWORD, HANDLE, LOAD_LIBRARY_SEARCH_SYSTEM32,
    MAX_FILE_BYTES, MAX_SIGNATURE_VALUE_BYTES, _CryptMessage, _bind, _fits,
    _handle, _read_exact_record, _tlv,
)


AUTHENTICODE_INDIRECT_OID = "1.3.6.1.4.1.311.2.1.4"
PE_IMAGE_DATA_OID = bytes.fromhex("060a2b06010401823702010f")
CMSG_CONTENT_PARAM = 2
CMSG_INNER_CONTENT_TYPE_PARAM = 4
CMSG_SIGNER_CERT_INFO_PARAM = 7
CMSG_CERT_COUNT_PARAM = 11
CMSG_ENCODED_SIGNER = 28
CMSG_SIGNER_CERT_ID_PARAM = 38
CERT_ID_ISSUER_SERIAL_NUMBER = 1
CERT_STORE_PROV_MSG = 1
CERT_STORE_READONLY_FLAG = 0x8000
CERT_CLOSE_STORE_CHECK_FLAG = 2
CERT_FIND_SUBJECT_CERT = 11 << 16
CRYPT_E_NOT_FOUND = 0x80092004
MAX_ENCODED_SIGNER_BYTES = 512 * 1024
MAX_SIGNED_CONTENT_BYTES = 64 * 1024
MAX_LEAF_DER_BYTES = 64 * 1024
MAX_SIGNER_SELECTOR_BYTES = 32 * 1024
MAX_MESSAGE_CERTIFICATES = 32


class CmsContextRefused(ValueError):
    """The held Authenticode message did not establish a single comparable context."""


@dataclass(frozen=True)
class HeldCmsContext:
    entry_sha256: str
    content_type: str
    encoded_signer_sha256: str
    encoded_signer_bytes: int
    signed_content_sha256: str
    signed_content_bytes: int
    leaf_der_sha256: str
    leaf_der_bytes: int
    signature_value_sha256: str
    signature_value_bytes: int


def _require(condition):
    if not condition:
        raise CmsContextRefused("held Authenticode CMS context refused")


def _one_sequence(raw, limit):
    _require(type(raw) is bytes and 0 < len(raw) <= limit)
    start, end = _tlv(raw, 0, len(raw), 0x30)
    _require(end == len(raw))
    return start, end


def _indirect_pe_content(raw):
    start, end = _one_sequence(raw, MAX_SIGNED_CONTENT_BYTES)
    data_start, data_end = _tlv(raw, start, end, 0x30)
    oid_end = data_start + len(PE_IMAGE_DATA_OID)
    _require(oid_end <= data_end and raw[data_start:oid_end] == PE_IMAGE_DATA_OID)
    if oid_end < data_end:
        tag = raw[oid_end]
        _require(tag in (0x30, 0xA0))
        _, value_end = _tlv(raw, oid_end, data_end, tag)
        _require(value_end == data_end)
    digest_start, digest_end = _tlv(raw, data_end, end, 0x30)
    algorithm_start, algorithm_end = _tlv(raw, digest_start, digest_end, 0x30)
    _, algorithm_oid_end = _tlv(raw, algorithm_start, algorithm_end, 0x06)
    _require(raw[algorithm_oid_end:algorithm_end] in (b"", b"\x05\x00"))
    _, digest_value_end = _tlv(raw, algorithm_end, digest_end, 0x04)
    _require(digest_value_end == digest_end == end)


def _extract(api, message, entry_sha256):
    message_type = api.message_type(message)
    signer_count = api.signer_count(message)
    _require(type(message_type) is int and message_type == CMSG_SIGNED
             and type(signer_count) is int and signer_count == 1)
    content_type = api.content_type(message)
    _require(type(content_type) is bytes and content_type == AUTHENTICODE_INDIRECT_OID.encode("ascii") + b"\0")

    signer = api.encoded_signer(message)
    _one_sequence(signer, MAX_ENCODED_SIGNER_BYTES)
    content = api.signed_content(message)
    _indirect_pe_content(content)
    signature = api.signature_value(message)
    _require(type(signature) is bytes and 0 < len(signature) <= MAX_SIGNATURE_VALUE_BYTES)
    leaf = api.unique_signer_leaf_der(message)
    _one_sequence(leaf, MAX_LEAF_DER_BYTES)
    return HeldCmsContext(
        entry_sha256=entry_sha256, content_type=AUTHENTICODE_INDIRECT_OID,
        encoded_signer_sha256=sha256(signer).hexdigest(), encoded_signer_bytes=len(signer),
        signed_content_sha256=sha256(content).hexdigest(), signed_content_bytes=len(content),
        leaf_der_sha256=sha256(leaf).hexdigest(), leaf_der_bytes=len(leaf),
        signature_value_sha256=sha256(signature).hexdigest(), signature_value_bytes=len(signature),
    )


def observe_held_cms_context(reader, original_identity, expected_entry, *, api=None):
    """Return only comparison facts from one decoded message and its own certificate store."""
    try:
        reader.check_deadline()
        handle = reader.handle
        size = original_identity.size
        _require(_handle(handle) and type(size) is int and 0 < size <= MAX_FILE_BYTES
                 and reader.identity() == original_identity)

        def read_at(offset, length):
            reader.check_deadline()
            _require(reader.handle == handle and _fits(offset, length, size))
            position = reader.seek(offset)
            _require(type(position) is int and position == offset)
            raw = reader.read(length)
            _require(type(raw) is bytes and len(raw) == length)
            return raw

        der = _read_exact_record(read_at, size, expected_entry)
        reader.check_deadline()
        _require(reader.handle == handle and reader.identity() == original_identity)
        if api is None:
            api = _ContextMessage()
        message = api.open()
        _require(_handle(message))
        try:
            reader.check_deadline()
            api.decode(message, der)
            context = _extract(api, message, expected_entry.entry_sha256)
        finally:
            api.close(message)
        reader.check_deadline()
        _require(reader.handle == handle and reader.identity() == original_identity)
        return context
    except Exception:
        raise CmsContextRefused("held Authenticode CMS context refused") from None


class _Blob(C.Structure):
    _fields_ = [("size", DWORD), ("data", C.c_void_p)]


class _Algorithm(C.Structure):
    _fields_ = [("oid", C.c_void_p), ("parameters", _Blob)]


class _SelectorPrefix(C.Structure):
    # CryptMsg supplies the complete CERT_INFO. Only these two blobs are valid.
    _fields_ = [("version", DWORD), ("serial", _Blob), ("signature", _Algorithm), ("issuer", _Blob)]


class _CertContext(C.Structure):
    _fields_ = [("encoding", DWORD), ("der", C.c_void_p), ("size", DWORD),
                ("info", C.c_void_p), ("store", HANDLE)]


class _ContextMessage(_CryptMessage):
    def __init__(self):
        super().__init__()
        _require(C.sizeof(_SelectorPrefix) == 64 and _SelectorPrefix.serial.offset == 8
                 and _SelectorPrefix.issuer.offset == 48 and C.sizeof(_CertContext) == 40)
        dll = C.WinDLL("crypt32.dll", use_last_error=True, winmode=LOAD_LIBRARY_SEARCH_SYSTEM32)
        self._store = _bind(dll, "CertOpenStore", HANDLE,
                            C.c_void_p, DWORD, C.c_size_t, DWORD, HANDLE)
        self._find_leaf = _bind(dll, "CertFindCertificateInStore", C.POINTER(_CertContext),
                                HANDLE, DWORD, DWORD, DWORD, C.c_void_p, C.POINTER(_CertContext))
        self._free_leaf = _bind(dll, "CertFreeCertificateContext", BOOL, C.POINTER(_CertContext))
        self._close_store = _bind(dll, "CertCloseStore", BOOL, HANDLE, DWORD)
        self._set_last_error = C.set_last_error
        self._last_error = C.get_last_error

    def _buffer_param(self, message, parameter, limit):
        size = DWORD()
        _require(self._param(message, parameter, 0, None, C.byref(size)) and 0 < size.value <= limit)
        buffer = (BYTE * size.value)()
        _require(self._param(message, parameter, 0, buffer, C.byref(size)) and size.value == len(buffer))
        return buffer

    def content_type(self, message):
        return bytes(self._buffer_param(message, CMSG_INNER_CONTENT_TYPE_PARAM, 64))

    def encoded_signer(self, message):
        return bytes(self._buffer_param(message, CMSG_ENCODED_SIGNER, MAX_ENCODED_SIGNER_BYTES))

    def signed_content(self, message):
        return bytes(self._buffer_param(message, CMSG_CONTENT_PARAM, MAX_SIGNED_CONTENT_BYTES))

    def _selector(self, message):
        identifier = self._buffer_param(message, CMSG_SIGNER_CERT_ID_PARAM, MAX_SIGNER_SELECTOR_BYTES)
        _require(len(identifier) >= C.sizeof(DWORD)
                 and DWORD.from_buffer(identifier).value == CERT_ID_ISSUER_SERIAL_NUMBER)
        buffer = self._buffer_param(message, CMSG_SIGNER_CERT_INFO_PARAM, MAX_SIGNER_SELECTOR_BYTES)
        _require(len(buffer) >= C.sizeof(_SelectorPrefix))
        info = _SelectorPrefix.from_buffer(buffer)
        start = C.addressof(buffer)
        for blob in (info.serial, info.issuer):
            _require(blob.data is not None and 0 < blob.size <= len(buffer)
                     and C.sizeof(info) <= blob.data - start
                     and _fits(blob.data - start, blob.size, len(buffer)))
        return buffer

    def _unique_leaf_from_store(self, store, selector):
        context = self._find_leaf(store, ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, selector, None)
        _require(bool(context))
        try:
            leaf = context.contents
            _require(leaf.encoding & 1 and leaf.der is not None
                     and 0 < leaf.size <= MAX_LEAF_DER_BYTES)
            der = C.string_at(leaf.der, leaf.size)

            # The second find consumes the first context whether it finds a peer or not.
            self._set_last_error(0)
            first, context = context, None
            context = self._find_leaf(store, ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, selector, first)
            _require(not context and (self._last_error() & 0xFFFFFFFF) == CRYPT_E_NOT_FOUND)
            return der
        finally:
            if context:
                _require(self._free_leaf(context))

    def unique_signer_leaf_der(self, message):
        _require(1 <= self._number_param(message, CMSG_CERT_COUNT_PARAM) <= MAX_MESSAGE_CERTIFICATES)
        selector = self._selector(message)
        store = self._store(CERT_STORE_PROV_MSG, ASN_ENCODING, 0, CERT_STORE_READONLY_FLAG, message)
        _require(_handle(store))
        try:
            return self._unique_leaf_from_store(store, selector)
        finally:
            _require(self._close_store(store, CERT_CLOSE_STORE_CHECK_FLAG))
