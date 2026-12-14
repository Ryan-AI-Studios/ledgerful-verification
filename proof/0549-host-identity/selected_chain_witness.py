"""Diagnostic comparison of the live WinTrust provider's first chain entry."""

import ctypes as C
from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
from hmac import compare_digest
import os

from held_cms_context import MAX_ENCODED_SIGNER_BYTES, MAX_LEAF_DER_BYTES, _CertContext, _one_sequence
from held_wintrust_observation import (
    BOOL, DWORD, HANDLE, LOAD_LIBRARY_SEARCH_SYSTEM32, MAX_SIGNATURE_BYTES, MAX_SIGNATURE_COUNT,
    _MessageSigner, _ProviderSigner, _bind,
)
from provider_message_witness import (
    MessageWitness, PrimaryMessageSnapshot, _BorrowedPrimaryMessage, _check_live_request, _valid_context,
    observe_live_message_witness,
)
from provider_signature_state import _ProviderData, _x64_layout, capture_primary_message_snapshot, copy_current_process_bytes


CMSG_SIGNER_INFO_PARAM = 6
MAX_ISSUER_BYTES = 16 * 1024
MAX_SERIAL_BYTES = 256
X509_ASN_ENCODING = 1
PKCS_7_ASN_ENCODING = 0x10000
SGNR_TYPE_TIMESTAMP = 0x10


class ChainWitness(Enum):
    MATCH = "selected-chain-leaf-and-signer-match"
    SCOPE_UNAVAILABLE = "selected-chain-scope-unavailable"
    SCOPE_CHANGED = "selected-chain-scope-changed"
    HELD_MESSAGE_UNCONFIRMED = "held-primary-message-unconfirmed"
    SIGNER_IDENTITY_MISMATCH = "selected-signer-identity-mismatch"
    SIGNATURE_MISMATCH = "selected-signer-signature-mismatch"
    LEAF_MISMATCH = "selected-chain-leaf-mismatch"


CHAIN_WITNESS_CODES = {
    ChainWitness.MATCH: 219,
    ChainWitness.SCOPE_UNAVAILABLE: 222,
    ChainWitness.SCOPE_CHANGED: 223,
    ChainWitness.HELD_MESSAGE_UNCONFIRMED: 224,
    ChainWitness.SIGNER_IDENTITY_MISMATCH: 225,
    ChainWitness.SIGNATURE_MISMATCH: 226,
    ChainWitness.LEAF_MISMATCH: 227,
}
CHAIN_WITNESS_DIAGNOSTICS = {
    code: f"WinTrust caller index unreported, {witness.value.replace('-', ' ')}"
    for witness, code in CHAIN_WITNESS_CODES.items()
}


class _Refused(ValueError):
    pass


def _require(condition):
    if not condition:
        raise _Refused("selected WinTrust chain witness refused")


class _ProviderCertificate(C.Structure):
    # SDK CRYPT_PROVIDER_CERT, through the current pChainElement tail.
    _fields_ = [
        ("size", DWORD), ("certificate", C.c_void_p), ("commercial", BOOL), ("trusted_root", BOOL),
        ("self_signed", BOOL), ("test_certificate", BOOL), ("revoked_reason", DWORD), ("confidence", DWORD),
        ("error", DWORD), ("trust_list", C.c_void_p), ("trust_list_signer", BOOL), ("ctl", C.c_void_p),
        ("ctl_error", DWORD), ("cyclic", BOOL), ("chain_element", C.c_void_p),
    ]


@dataclass(frozen=True, repr=False)
class _ProviderScope:
    primary: PrimaryMessageSnapshot
    provider: int


@dataclass(frozen=True, repr=False)
class _Signer:
    version: int
    issuer: bytes
    serial: bytes
    signature: bytes


@dataclass(frozen=True, repr=False)
class _Chain:
    scope: _ProviderScope
    signer: _Signer
    leaf: bytes
    snapshots: tuple


def _layout():
    return _x64_layout() and (
        C.sizeof(_ProviderSigner), _ProviderSigner.certificate_chain.offset, _ProviderSigner.signer.offset,
        C.sizeof(_ProviderCertificate), _ProviderCertificate.certificate.offset, _ProviderCertificate.chain_element.offset,
        C.sizeof(_MessageSigner), _MessageSigner.issuer.offset, _MessageSigner.serial.offset,
        _MessageSigner.encrypted_hash.offset, C.sizeof(_CertContext), _CertContext.der.offset,
        _CertContext.size.offset, _ProviderData.signers.offset,
    ) == (64, 16, 32, 88, 8, 80, 136, 8, 24, 88, 40, 8, 16, 128)


def _range(address, size, limit):
    return type(address) is int and type(size) is int and 0 < size <= limit and 0 < address <= (1 << 63) - size


def _pointer(value):
    return C.cast(value, C.c_void_p).value


def _struct(read, address, layout, *, sized=False):
    size = C.sizeof(layout)
    _require(_range(address, size, size) and address % C.alignment(layout) == 0)
    if sized:
        _require(int.from_bytes(read(address, C.sizeof(DWORD), C.sizeof(DWORD)), "little") == size)
    copied = layout.from_buffer_copy(read(address, size, size))
    _require(not sized or copied.size == size)
    return copied


def _signer(info, read):
    return _Signer(info.version, read(_pointer(info.issuer.bytes), info.issuer.size, MAX_ISSUER_BYTES),
                   read(_pointer(info.serial.bytes), info.serial.size, MAX_SERIAL_BYTES),
                   read(_pointer(info.encrypted_hash.bytes), info.encrypted_hash.size, MAX_SIGNATURE_BYTES))


def _owned_message_signer(storage):
    length = C.sizeof(storage)
    header = C.sizeof(_MessageSigner)
    _require(header <= length <= MAX_ENCODED_SIGNER_BYTES)
    data, start = bytes(storage), C.addressof(storage)
    info = _MessageSigner.from_buffer_copy(data)

    def read(address, size, limit):
        _require(_range(address, size, limit) and start + header <= address <= start + length - size)
        offset = address - start
        return data[offset:offset + size]

    return _signer(info, read)


def _capture(reader, original_identity, request, api):
    state, file = _check_live_request(reader, original_identity, request)
    scope = api.primary(request)
    _require(type(scope) is _ProviderScope and type(scope.primary) is PrimaryMessageSnapshot
             and _range(scope.provider, 1, 1)
             and (scope.primary.state_handle, scope.primary.file_handle) == (state, file)
             and _range(scope.primary.message_handle, 1, 1)
             and scope.primary.message_handle == scope.primary.primary_message_handle
             and type(scope.primary.first_attempt) is int and scope.primary.first_attempt == 1
             and type(scope.primary.current_index) is int and scope.primary.current_index == 0)
    snapshots = []

    def read(address, size, limit):
        reader.check_deadline()
        _require(_range(address, size, limit))
        raw = api.copy(address, size)
        _require(type(raw) is bytes and len(raw) == size)
        snapshots.append((address, raw))
        return raw

    provider = _struct(read, scope.provider, _ProviderData, sized=True)
    _require(provider.opened_file == 0 and provider.message == scope.primary.message_handle
             and provider.signer_count == 1 and _range(provider.signers, 1, 1)
             and _check_live_request(reader, original_identity, request) == (state, file))
    # Read the original array entry before passing the provider/helper result on.
    signer = _struct(read, provider.signers, _ProviderSigner, sized=True)
    _require(signer.error == 0 and not signer.signer_type & SGNR_TYPE_TIMESTAMP
             and 1 <= signer.certificate_count <= MAX_SIGNATURE_COUNT and _range(signer.certificate_chain, 1, 1))
    selected = api.selected_signer(scope.provider, 0, 0, 0)
    _require(type(selected) is int and selected == provider.signers)
    certificate = _struct(read, signer.certificate_chain, _ProviderCertificate, sized=True)
    _require(certificate.error == 0 and _range(certificate.certificate, 1, 1))
    selected_certificate = api.selected_certificate(selected, 0)
    _require(type(selected_certificate) is int and selected_certificate == signer.certificate_chain)
    cert = _struct(read, certificate.certificate, _CertContext)
    _require(cert.encoding in (X509_ASN_ENCODING, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING)
             and _range(cert.info, 1, 1))
    leaf = read(cert.der, cert.size, MAX_LEAF_DER_BYTES)
    _one_sequence(leaf, MAX_LEAF_DER_BYTES)
    signer_info = _struct(read, _pointer(signer.signer), _MessageSigner)
    signer_bytes = _signer(signer_info, read)
    _require(_check_live_request(reader, original_identity, request) == (state, file))
    return _Chain(scope, signer_bytes, leaf, tuple(snapshots))


def _matches(raw, length, digest):
    return len(raw) == length and compare_digest(sha256(raw).hexdigest(), digest)


def observe_selected_chain_witness(reader, original_identity, request, held, *, api=None):
    """Return an internal diagnostic inside a successful original VERIFY scope.

    The caller has a successful status, a bound full path and an unreported
    caller-visible index. The caller still owns all original refusal and CLOSE
    behavior. This function never returns a handle, raw data, or signer result.
    """
    try:
        _require(_layout() and _valid_context(held))
        _check_live_request(reader, original_identity, request)
        if api is None:
            api = _Win32SelectedChain(reader.check_deadline)
        before = _capture(reader, original_identity, request, api)
    except Exception:
        return ChainWitness.SCOPE_UNAVAILABLE
    result = ChainWitness.HELD_MESSAGE_UNCONFIRMED
    try:
        def capture_primary(active_request):
            scope = api.primary(active_request)
            _require(type(scope) is _ProviderScope and scope == before.scope)
            return scope.primary

        if api.message_witness(reader, original_identity, request, held, capture_primary) is MessageWitness.MATCH:
            cms = api.message_signer(before.scope.primary.message_handle)
            _require(type(cms) is _Signer)
            actual = before.signer
            if (actual.version, actual.issuer, actual.serial) != (cms.version, cms.issuer, cms.serial):
                result = ChainWitness.SIGNER_IDENTITY_MISMATCH
            elif (not compare_digest(actual.signature, cms.signature)
                  or not _matches(actual.signature, held.signature_value_bytes, held.signature_value_sha256)):
                result = ChainWitness.SIGNATURE_MISMATCH
            elif not _matches(before.leaf, held.leaf_der_bytes, held.leaf_der_sha256):
                result = ChainWitness.LEAF_MISMATCH
            else:
                result = ChainWitness.MATCH
    except Exception:
        result = ChainWitness.HELD_MESSAGE_UNCONFIRMED
    try:
        after = _capture(reader, original_identity, request, api)
        if after != before:
            return ChainWitness.SCOPE_CHANGED
    except Exception:
        return ChainWitness.SCOPE_CHANGED
    return result


class _Win32SelectedChain:
    def __init__(self, check_deadline):
        _require(os.name == "nt" and C.sizeof(C.c_wchar) == 2 and _layout())
        self._checkpoint = check_deadline
        wintrust = C.WinDLL("wintrust.dll", winmode=LOAD_LIBRARY_SEARCH_SYSTEM32)
        kernel = C.WinDLL("kernel32.dll", winmode=LOAD_LIBRARY_SEARCH_SYSTEM32)
        self._provider = _bind(wintrust, "WTHelperProvDataFromStateData", C.c_void_p, HANDLE)
        self.selected_signer = _bind(wintrust, "WTHelperGetProvSignerFromChain", C.c_void_p, C.c_void_p, DWORD, BOOL, DWORD)
        self.selected_certificate = _bind(wintrust, "WTHelperGetProvCertFromChain", C.c_void_p, C.c_void_p, DWORD)
        self._read = _bind(kernel, "ReadProcessMemory", BOOL, HANDLE, C.c_void_p, C.c_void_p, C.c_size_t,
                           C.POINTER(C.c_size_t))
        self._message = _BorrowedPrimaryMessage(check_deadline)

    def primary(self, request):
        providers = []

        def provider_from_state(state):
            self._checkpoint()
            provider = self._provider(state)
            providers.append((state, provider))
            return provider

        def copy(address, size):
            self._checkpoint()
            return copy_current_process_bytes(self._read, address, size)

        primary = capture_primary_message_snapshot(request, provider_from_state, copy)
        _require(type(primary) is PrimaryMessageSnapshot and len(providers) == 2 and providers[0] == providers[1]
                 and providers[0][0] == primary.state_handle and _range(providers[0][1], 1, 1))
        return _ProviderScope(primary, providers[0][1])

    def copy(self, address, size):
        self._checkpoint()
        _require(_range(address, size, MAX_LEAF_DER_BYTES))
        data = (C.c_uint8 * size)()
        copied = C.c_size_t()
        _require(self._read(HANDLE(-1), C.c_void_p(address), C.byref(data), size, C.byref(copied)) and copied.value == size)
        return bytes(data)

    def message_witness(self, reader, original_identity, request, held, capture_primary):
        return observe_live_message_witness(reader, original_identity, request, held, capture_primary, api=self._message)

    def message_signer(self, message):
        self._checkpoint()
        return _owned_message_signer(self._message._buffer_param(message, CMSG_SIGNER_INFO_PARAM, MAX_ENCODED_SIGNER_BYTES))
