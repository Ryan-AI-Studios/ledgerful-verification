"""Fingerprint message and leaf evidence borrowed from live WinTrust state."""

import ctypes as C
from dataclasses import dataclass
from hashlib import sha256
import os
import re

from held_wintrust_observation import (
    BOOL, BYTE_PTR, DWORD, HANDLE, LOAD_LIBRARY_SEARCH_SYSTEM32, WSS_VERIFY_SPECIFIC,
    WTD_CHOICE_FILE, WTD_STATEACTION_VERIFY, _Algorithm, _Blob, _MessageSigner,
    _ProviderDataPrefix, _ProviderSigner, _SignatureSettings, _TrustData, _bind,
)


CMSG_TYPE_PARAM = 1
CMSG_CONTENT_PARAM = 2
CMSG_INNER_CONTENT_TYPE_PARAM = 4
CMSG_SIGNER_COUNT_PARAM = 5
CMSG_SIGNER_INFO_PARAM = 6
CMSG_ENCODED_SIGNER = 28
CMSG_SIGNED = 2
AUTHENTICODE_INDIRECT_DATA = b"1.3.6.1.4.1.311.2.1.4\x00"
SGNR_TYPE_TIMESTAMP = 0x10
X509_ASN_ENCODING = 1
MAX_CONTEXT_BYTES = 1024 * 1024
MAX_CERTIFICATE_BYTES = 64 * 1024
MAX_SIGNATURE_BYTES = 16 * 1024
MAX_ISSUER_BYTES = 16 * 1024
MAX_SERIAL_BYTES = 256
MAX_OID_BYTES = 128
MAX_ATTRIBUTE_COUNT = 32
MAX_ATTRIBUTE_VALUES = 16
MAX_CHAIN_CERTIFICATES = 64


class ProviderContextRefused(ValueError):
    """Live provider state did not establish one corroborated context."""


@dataclass(frozen=True)
class ProviderContextFingerprint:
    encoded_signer_sha256: str
    encoded_signer_bytes: int
    signed_content_sha256: str
    signed_content_bytes: int
    leaf_der_sha256: str
    leaf_der_bytes: int
    signature_value_sha256: str
    signature_value_bytes: int


class _ProviderDataWithSigners(C.Structure):
    # CRYPT_PROVIDER_DATA through pasSigners. cbStruct covers the full object.
    _fields_ = [*_ProviderDataPrefix._fields_, ("signers", C.POINTER(_ProviderSigner))]


class _CertificateInfoPrefix(C.Structure):
    # CERT_INFO through Issuer.
    _fields_ = [("version", DWORD), ("serial", _Blob), ("signature_algorithm", _Algorithm), ("issuer", _Blob)]


class _CertificateContext(C.Structure):
    _fields_ = [("encoding", DWORD), ("encoded", BYTE_PTR), ("encoded_size", DWORD),
                ("info", C.POINTER(_CertificateInfoPrefix)), ("store", HANDLE)]


class _ProviderCertificatePrefix(C.Structure):
    # CRYPT_PROVIDER_CERT through pCert.
    _fields_ = [("size", DWORD), ("certificate", C.POINTER(_CertificateContext))]


class _Attribute(C.Structure):
    _fields_ = [("oid", C.c_void_p), ("count", DWORD), ("values", C.POINTER(_Blob))]


@dataclass(frozen=True)
class _Signer:
    version: int
    issuer: bytes
    serial: bytes
    digest_algorithm: tuple[bytes, bytes]
    signature_algorithm: tuple[bytes, bytes]
    signature: bytes
    authenticated_attributes: tuple


def _require(condition):
    if not condition:
        raise ProviderContextRefused("embedded WinTrust provider context refused")


def _address(pointer):
    return C.cast(pointer, C.c_void_p).value


def _check_range(address, size, owned):
    _require(type(address) is int and 0 < address and 0 < size and address + size <= 1 << 63)
    if owned is not None:
        start, stop = owned
        _require(start <= address < stop and address + size <= stop)


def _blob(value, maximum, owned=None, *, allow_empty=False):
    size = value.size
    _require(0 <= size <= maximum)
    if size == 0:
        _require(allow_empty)
        return b""
    address = _address(value.bytes)
    _check_range(address, size, owned)
    return C.string_at(address, size)


def _oid(address, owned):
    _check_range(address, 1, owned)
    raw = bytearray()
    for offset in range(MAX_OID_BYTES):
        _check_range(address + offset, 1, owned)
        octet = C.c_uint8.from_address(address + offset).value
        if octet == 0:
            _require(re.fullmatch(rb"[0-2](?:\.(?:0|[1-9][0-9]*))+", raw) is not None)
            return bytes(raw)
        raw.append(octet)
    raise ProviderContextRefused("embedded WinTrust provider context refused")


def _algorithm(value, owned):
    return _oid(value.oid, owned), _blob(value.parameters, MAX_ISSUER_BYTES, owned, allow_empty=True)


def _authenticated_attributes(value, owned):
    _require(value.count <= MAX_ATTRIBUTE_COUNT)
    if value.count == 0:
        return ()
    _check_range(value.attributes, C.sizeof(_Attribute) * value.count, owned)
    attributes = C.cast(value.attributes, C.POINTER(_Attribute))
    total = 0
    copied = []
    for index in range(value.count):
        attribute = attributes[index]
        _require(0 < attribute.count <= MAX_ATTRIBUTE_VALUES)
        _check_range(_address(attribute.values), C.sizeof(_Blob) * attribute.count, owned)
        values = []
        for item in range(attribute.count):
            value = _blob(attribute.values[item], MAX_CONTEXT_BYTES - total, owned)
            total += len(value)
            values.append(value)
        copied.append((_oid(attribute.oid, owned), tuple(sorted(values))))
    return tuple(sorted(copied))


def _signer(value, owned=None):
    return _Signer(
        value.version,
        _blob(value.issuer, MAX_ISSUER_BYTES, owned),
        _blob(value.serial, MAX_SERIAL_BYTES, owned),
        _algorithm(value.hash_algorithm, owned),
        _algorithm(value.signature_algorithm, owned),
        _blob(value.encrypted_hash, MAX_SIGNATURE_BYTES, owned),
        _authenticated_attributes(value.authenticated, owned),
    )


def _active_primary(provider, selected):
    _require(bool(provider) and bool(selected) and provider.contents.size >= C.sizeof(_ProviderDataWithSigners))
    state = C.cast(provider, C.POINTER(_ProviderDataWithSigners)).contents
    _require(state.opened_file == 0 and bool(state.trust_data) and state.signer_count == 1
             and _address(state.signers) == _address(selected))
    trust = state.trust_data.contents
    _require(trust.size >= C.sizeof(_TrustData) and trust.choice == WTD_CHOICE_FILE
             and trust.state_action == WTD_STATEACTION_VERIFY and bool(trust.signature_settings))
    settings = trust.signature_settings.contents
    _require(settings.size >= C.sizeof(_SignatureSettings) and settings.index == settings.verified_index == 0
             and bool(settings.flags & WSS_VERIFY_SPECIFIC))
    _check_range(state.message, 1, None)
    signer = selected.contents
    _require(signer.size >= C.sizeof(_ProviderSigner) and signer.error == 0
             and not signer.signer_type & SGNR_TYPE_TIMESTAMP and bool(signer.signer)
             and 1 <= signer.certificate_count <= MAX_CHAIN_CERTIFICATES and bool(signer.certificate_chain))
    return state.message, _signer(signer.signer.contents)


def _leaf_der(certificate, expected):
    _require(bool(certificate) and certificate.contents.size >= C.sizeof(_ProviderCertificatePrefix))
    leaf = certificate.contents.certificate
    _require(bool(leaf))
    context = leaf.contents
    _require(context.encoding & X509_ASN_ENCODING and bool(context.info))
    info = context.info.contents
    _require((_blob(info.issuer, MAX_ISSUER_BYTES), _blob(info.serial, MAX_SERIAL_BYTES))
             == (expected.issuer, expected.serial))
    _require(0 < context.encoded_size <= MAX_CERTIFICATE_BYTES)
    address = _address(context.encoded)
    _check_range(address, context.encoded_size, None)
    return C.string_at(address, context.encoded_size)


def observe_provider_context(provider, selected, *, api=None):
    """Observe only within the caller's successful, live VERIFY/CLOSE scope."""
    try:
        message, primary = _active_primary(provider, selected)
        if api is None:
            api = _WindowsProviderContext()
        kind = api.number(message, CMSG_TYPE_PARAM)
        count = api.number(message, CMSG_SIGNER_COUNT_PARAM)
        _require(type(kind) is int and kind == CMSG_SIGNED and type(count) is int and count == 1
                 and api.read(message, CMSG_INNER_CONTENT_TYPE_PARAM, MAX_OID_BYTES) == AUTHENTICODE_INDIRECT_DATA
                 and api.signer(message) == primary)
        encoded_signer = api.read(message, CMSG_ENCODED_SIGNER, MAX_CONTEXT_BYTES)
        signed_content = api.read(message, CMSG_CONTENT_PARAM, MAX_CONTEXT_BYTES)
        leaf = _leaf_der(api.leaf(selected), primary)
        _require(type(encoded_signer) is bytes and 0 < len(encoded_signer) <= MAX_CONTEXT_BYTES
                 and type(signed_content) is bytes and 0 < len(signed_content) <= MAX_CONTEXT_BYTES
                 and _active_primary(provider, selected) == (message, primary))
        return ProviderContextFingerprint(
            sha256(encoded_signer).hexdigest(), len(encoded_signer),
            sha256(signed_content).hexdigest(), len(signed_content),
            sha256(leaf).hexdigest(), len(leaf),
            sha256(primary.signature).hexdigest(), len(primary.signature),
        )
    except Exception:
        raise ProviderContextRefused("embedded WinTrust provider context refused") from None


def _check_x64_layout():
    _require(tuple(C.sizeof(item) for item in (_ProviderDataWithSigners, _ProviderCertificatePrefix,
                                                _CertificateContext, _CertificateInfoPrefix, _Attribute))
             == (136, 16, 40, 64, 24)
             and (_ProviderDataWithSigners.message.offset, _ProviderDataWithSigners.signers.offset,
                  _ProviderCertificatePrefix.certificate.offset, _CertificateContext.encoded.offset,
                  _CertificateContext.info.offset, _CertificateInfoPrefix.issuer.offset)
             == (112, 128, 8, 8, 24, 48))


class _WindowsProviderContext:
    def __init__(self):
        _require(os.name == "nt" and C.sizeof(HANDLE) == 8 and C.sizeof(C.c_wchar) == 2)
        _check_x64_layout()
        crypt32 = C.WinDLL("crypt32.dll", winmode=LOAD_LIBRARY_SEARCH_SYSTEM32)
        wintrust = C.WinDLL("wintrust.dll", winmode=LOAD_LIBRARY_SEARCH_SYSTEM32)
        self._parameter = _bind(crypt32, "CryptMsgGetParam", BOOL, HANDLE, DWORD, DWORD,
                                C.c_void_p, C.POINTER(DWORD))
        self._certificate = _bind(wintrust, "WTHelperGetProvCertFromChain", C.POINTER(_ProviderCertificatePrefix),
                                  C.POINTER(_ProviderSigner), DWORD)

    def _buffer(self, message, param, maximum):
        size = DWORD()
        _require(self._parameter(message, param, 0, None, C.byref(size)) and 0 < size.value <= maximum)
        storage = C.create_string_buffer(size.value)
        _require(self._parameter(message, param, 0, storage, C.byref(size)) and size.value == C.sizeof(storage))
        return storage

    def number(self, message, param):
        number = DWORD()
        size = DWORD(C.sizeof(number))
        _require(self._parameter(message, param, 0, C.byref(number), C.byref(size))
                 and size.value == C.sizeof(number))
        return number.value

    def read(self, message, param, maximum):
        return self._buffer(message, param, maximum).raw

    def signer(self, message):
        storage = self._buffer(message, CMSG_SIGNER_INFO_PARAM, MAX_CONTEXT_BYTES)
        start = C.addressof(storage)
        _require(C.sizeof(storage) >= C.sizeof(_MessageSigner))
        return _signer(_MessageSigner.from_buffer(storage), (start, start + C.sizeof(storage)))

    def leaf(self, selected):
        return self._certificate(selected, 0)
