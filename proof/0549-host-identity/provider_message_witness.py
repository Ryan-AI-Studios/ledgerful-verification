"""Compare one borrowed WinTrust primary message with the original held CMS."""

import ctypes as C
from dataclasses import dataclass
from enum import IntEnum
from hmac import compare_digest
import re

from held_cms_context import (
    AUTHENTICODE_INDIRECT_OID, CMSG_CERT_COUNT_PARAM, HeldCmsContext, MAX_ENCODED_SIGNER_BYTES,
    MAX_LEAF_DER_BYTES, MAX_MESSAGE_CERTIFICATES, MAX_SIGNED_CONTENT_BYTES, _CertContext,
    _ContextMessage, _extract, _one_sequence, _require,
)
from held_pkcs7_binding import (
    BOOL, BYTE, DWORD, LOAD_LIBRARY_SEARCH_SYSTEM32, MAX_SIGNATURE_VALUE_BYTES, _bind, _handle,
)
from held_wintrust_observation import UNREPORTED_SIGNATURE_OUTPUT, WTD_STATEACTION_VERIFY


CMSG_CERT_PARAM = 12
X509_ASN_ENCODING = 1


@dataclass(frozen=True, repr=False)
class PrimaryMessageSnapshot:
    """Private facts supplied by a fresh, safely copied caller-side V5 readback."""

    state_handle: int
    file_handle: int
    message_handle: int
    primary_message_handle: int
    first_attempt: int
    current_index: int


class MessageWitness(IntEnum):
    MATCH = 209
    LIVE_SCOPE_UNAVAILABLE = 212
    LIVE_SCOPE_CHANGED = 213
    MESSAGE_CONTEXT_UNAVAILABLE = 214
    ENCODED_SIGNER_MISMATCH = 215
    SIGNED_CONTENT_MISMATCH = 216
    EMBEDDED_MESSAGE_LEAF_MISMATCH = 217
    SIGNATURE_VALUE_MISMATCH = 218


MESSAGE_WITNESS_DIAGNOSTICS = {
    MessageWitness.MATCH.value: "WinTrust caller index unreported, live primary message matches held CMS",
    MessageWitness.LIVE_SCOPE_UNAVAILABLE.value: "WinTrust caller index unreported, live primary message scope unavailable",
    MessageWitness.LIVE_SCOPE_CHANGED.value: "WinTrust caller index unreported, live primary message scope changed",
    MessageWitness.MESSAGE_CONTEXT_UNAVAILABLE.value: "WinTrust caller index unreported, live primary message context unavailable",
    MessageWitness.ENCODED_SIGNER_MISMATCH.value: "WinTrust caller index unreported, encoded message signer mismatch",
    MessageWitness.SIGNED_CONTENT_MISMATCH.value: "WinTrust caller index unreported, signed message content mismatch",
    MessageWitness.EMBEDDED_MESSAGE_LEAF_MISMATCH.value: "WinTrust caller index unreported, embedded message leaf mismatch",
    MessageWitness.SIGNATURE_VALUE_MISMATCH.value: "WinTrust caller index unreported, message signature value mismatch",
}


_FIELDS = (
    ("encoded_signer", MAX_ENCODED_SIGNER_BYTES, MessageWitness.ENCODED_SIGNER_MISMATCH),
    ("signed_content", MAX_SIGNED_CONTENT_BYTES, MessageWitness.SIGNED_CONTENT_MISMATCH),
    ("leaf_der", MAX_LEAF_DER_BYTES, MessageWitness.EMBEDDED_MESSAGE_LEAF_MISMATCH),
    ("signature_value", MAX_SIGNATURE_VALUE_BYTES, MessageWitness.SIGNATURE_VALUE_MISMATCH),
)


def _sha256_text(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _valid_context(expected):
    if (type(expected) is not HeldCmsContext or expected.content_type != AUTHENTICODE_INDIRECT_OID
            or not _sha256_text(expected.entry_sha256)):
        return False
    for field, cap, _ in _FIELDS:
        length = getattr(expected, f"{field}_bytes")
        if type(length) is not int or not 0 < length <= cap or not _sha256_text(getattr(expected, f"{field}_sha256")):
            return False
    return True


def _check_live_request(reader, original_identity, request):
    reader.check_deadline()
    _require(original_identity is not None and _handle(request.handle) and reader.handle == request.handle
             and reader.identity() == original_identity and _handle(request.data.state)
             and request.data.state_action == WTD_STATEACTION_VERIFY
             and request.signature.verified_index == UNREPORTED_SIGNATURE_OUTPUT)
    return request.data.state, request.handle


def _capture(reader, original_identity, request, capture_primary):
    active_state, file_handle = _check_live_request(reader, original_identity, request)
    snapshot = capture_primary(request)
    _require(type(snapshot) is PrimaryMessageSnapshot
             and _handle(snapshot.state_handle) and snapshot.state_handle == active_state
             and _handle(snapshot.file_handle) and snapshot.file_handle == file_handle
             and _handle(snapshot.message_handle) and _handle(snapshot.primary_message_handle)
             and snapshot.message_handle == snapshot.primary_message_handle
             and type(snapshot.first_attempt) is int and snapshot.first_attempt == 1
             and type(snapshot.current_index) is int and snapshot.current_index == 0
             and _check_live_request(reader, original_identity, request) == (active_state, file_handle))
    return snapshot


def _comparison(actual, expected):
    result = MessageWitness.MATCH
    for field, _, mismatch in _FIELDS:
        same_digest = compare_digest(getattr(actual, f"{field}_sha256"), getattr(expected, f"{field}_sha256"))
        same_length = getattr(actual, f"{field}_bytes") == getattr(expected, f"{field}_bytes")
        if result == MessageWitness.MATCH and not (same_digest and same_length):
            result = mismatch
    return result


def observe_live_message_witness(reader, original_identity, request, expected, capture_primary, *, api=None):
    """Return only a diagnostic. Caller owns the successful VERIFY scope and CLOSE.

    The caller checks the WinTrust status, full held path and provider/file binding.
    Each callback call must independently copy and validate live V5 provider data,
    returning a fresh PrimaryMessageSnapshot. The expected context comes from that
    same original held file. Handles and raw CMS artifacts stay in memory.
    """
    if not _valid_context(expected):
        return MessageWitness.MESSAGE_CONTEXT_UNAVAILABLE
    try:
        before = _capture(reader, original_identity, request, capture_primary)
    except Exception:
        return MessageWitness.LIVE_SCOPE_UNAVAILABLE
    try:
        if api is None:
            api = _BorrowedPrimaryMessage(reader.check_deadline)
        # The provider does not yield the outer WIN_CERTIFICATE record digest.
        # _extract carries the held digest for its result shape; it is never compared.
        actual = _extract(api, before.message_handle, expected.entry_sha256)
        result = _comparison(actual, expected)
    except Exception:
        result = MessageWitness.MESSAGE_CONTEXT_UNAVAILABLE
    try:
        after = _capture(reader, original_identity, request, capture_primary)
        if after is before or after != before:
            return MessageWitness.LIVE_SCOPE_CHANGED
    except Exception:
        return MessageWitness.LIVE_SCOPE_CHANGED
    return result


class _BorrowedPrimaryMessage(_ContextMessage):
    def __init__(self, check_deadline):
        super().__init__()
        self._check_deadline = check_deadline
        dll = C.WinDLL("crypt32.dll", winmode=LOAD_LIBRARY_SEARCH_SYSTEM32)
        self._create_certificate = _bind(dll, "CertCreateCertificateContext", C.POINTER(_CertContext),
                                         DWORD, C.POINTER(BYTE), DWORD)
        self._compare_certificate = _bind(dll, "CertCompareCertificate", BOOL, DWORD, C.c_void_p, C.c_void_p)

    def _certificate_der(self, message, index):
        size = DWORD()
        _require(self._param(message, CMSG_CERT_PARAM, index, None, C.byref(size))
                 and 0 < size.value <= MAX_LEAF_DER_BYTES)
        buffer = (BYTE * size.value)()
        _require(self._param(message, CMSG_CERT_PARAM, index, buffer, C.byref(size)) and size.value == len(buffer))
        return bytes(buffer)

    def _matches_selector(self, encoded, selector):
        _one_sequence(encoded, MAX_LEAF_DER_BYTES)
        buffer = (BYTE * len(encoded)).from_buffer_copy(encoded)
        context = self._create_certificate(X509_ASN_ENCODING, buffer, len(buffer))
        _require(bool(context))
        try:
            certificate = context.contents
            _require(certificate.encoding == X509_ASN_ENCODING and certificate.size == len(buffer)
                     and _handle(certificate.info))
            # This compares issuer/serial only. The caller separately compares
            # the fingerprint of the exact DER returned by CryptMsgGetParam.
            return bool(self._compare_certificate(X509_ASN_ENCODING, selector, certificate.info))
        finally:
            _require(self._free_leaf(context))

    def unique_signer_leaf_der(self, message):
        self._check_deadline()
        count = self._number_param(message, CMSG_CERT_COUNT_PARAM)
        _require(type(count) is int and 1 <= count <= MAX_MESSAGE_CERTIFICATES)
        selector = self._selector(message)
        leaf = None
        # Enumerate exact message entries, so even duplicate DER counts as a
        # second issuer/serial match and cannot collapse through a store.
        for index in range(count):
            self._check_deadline()
            encoded = self._certificate_der(message, index)
            if self._matches_selector(encoded, selector):
                _require(leaf is None)
                leaf = encoded
        self._check_deadline()
        _require(leaf is not None and self._number_param(message, CMSG_CERT_COUNT_PARAM) == count)
        return leaf
