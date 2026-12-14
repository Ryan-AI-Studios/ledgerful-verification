"""Observe Authenticode provider state for a caller-bound System32 lease."""

import ctypes as C
from dataclasses import dataclass
from enum import IntEnum
from hmac import compare_digest
import os
import re


PATHS = tuple("C:\\Windows\\System32\\" + name for name in ("kernel32.dll", "kernelbase.dll", "ntdll.dll"))
MAX_SIGNATURE_BYTES = 16 * 1024
MAX_SIGNATURE_COUNT = 64
CONTEXT_FIELDS = ("encoded_signer", "signed_content", "leaf_der", "signature_value")
WTD_UI_NONE = 2
WTD_REVOKE_WHOLECHAIN = 1
WTD_CHOICE_FILE = 1
WTD_STATEACTION_VERIFY = 1
WTD_STATEACTION_CLOSE = 2
WTD_REVOCATION_CHECK_CHAIN = 0x0040
WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000
WTD_DISABLE_MD2_MD4 = 0x2000
WSS_VERIFY_SPECIFIC = 1
WSS_GET_SECONDARY_SIG_COUNT = 2
UNREPORTED_SIGNATURE_OUTPUT = 0xFFFFFFFF
LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x0800


class PrimaryContextRefusal(IntEnum):
    STATE_HANDLE_INVALID = 21
    VERIFIED_INDEX_UNREPORTED = 22
    VERIFIED_INDEX_NOT_PRIMARY = 23
    SECONDARY_COUNT_UNREPORTED = 24
    SECONDARY_COUNT_OUTSIDE_BOUND = 25
    PROVIDER_DATA_UNAVAILABLE = 26
    PROVIDER_DATA_SHORT = 27
    PROVIDER_OPENED_FILE = 28
    PROVIDER_SIGNER_COUNT_OUTSIDE_BOUND = 29
    PROVIDER_TRUST_DATA_UNAVAILABLE = 30
    TRUST_DATA_SIZE_MISMATCH = 31
    TRUST_SUBJECT_NOT_FILE = 32
    TRUST_FILE_INFO_UNAVAILABLE = 33
    TRUST_FILE_INFO_SIZE_MISMATCH = 34
    TRUST_FILE_HANDLE_MISMATCH = 35
    PRIMARY_SIGNER_UNAVAILABLE = 36
    PRIMARY_SIGNER_STRUCT_SHORT = 37
    PRIMARY_SIGNER_ERROR = 38
    PRIMARY_SIGNER_INFO_UNAVAILABLE = 39
    RETURNED_SECONDARY_COUNT_INVALID = 40


class _CallerIndex(IntEnum):
    UNREPORTED = 0
    PRIMARY = 1
    OTHER_INDEX = 2


class _ReturnedSettings(IntEnum):
    ALIAS_CALLER = 0
    ABSENT = 1
    DISTINCT_INVALID = 2
    DISTINCT_INDEX_UNREPORTED = 3
    DISTINCT_PRIMARY_INDEX = 4
    DISTINCT_OTHER_INDEX = 5


_PLAIN_SETTINGS_CASES = len(_CallerIndex) * len(_ReturnedSettings)
_PLAIN_VERIFY_REFUSED = _PLAIN_SETTINGS_CASES
_PLAIN_STATE_UNAVAILABLE = _PLAIN_SETTINGS_CASES + 1
_PLAIN_CASES = _PLAIN_SETTINGS_CASES + 2


def _plain_settings_case(caller, returned):
    return caller.value * len(_ReturnedSettings) + returned.value


def _export_code(reported_ex, plain_case):
    return 41 + reported_ex.value * _PLAIN_CASES + plain_case


def _label(value):
    return value.name.lower().replace("_", " ")


_PLAIN_LABELS = {
    _plain_settings_case(caller, returned): f"caller index {_label(caller)}, returned settings {_label(returned)}"
    for caller in _CallerIndex for returned in _ReturnedSettings
}
_PLAIN_LABELS.update({
    _PLAIN_VERIFY_REFUSED: "verification refused",
    _PLAIN_STATE_UNAVAILABLE: "state unavailable",
})
EXPORT_DIAGNOSTICS = {
    _export_code(reported_ex, case): (
        f"WinVerifyTrustEx caller index unreported, returned settings {_label(reported_ex)}, "
        f"WinVerifyTrust {label}"
    )
    for reported_ex in _ReturnedSettings for case, label in _PLAIN_LABELS.items()
}


class WintrustObservationRefused(ValueError):
    """The embedded provider observation did not satisfy its checks."""

    def __init__(self, stage=15, status=None):
        super().__init__("embedded WinTrust observation refused")
        self.stage = stage
        self.status = status


@dataclass(frozen=True)
class EmbeddedProviderObservation:
    provider_status: int
    signature_value_sha256: str
    signature_value_bytes: int
    provider_secondary_signature_count: int


def _require(condition):
    if not condition:
        raise ValueError("embedded WinTrust observation refused")


def _require_primary(condition, reason):
    if not condition:
        raise WintrustObservationRefused(reason.value)


def _zero(value):
    return type(value) is int and value == 0


def _valid_handle(handle):
    return type(handle) is int and 0 < handle < 1 << 63


def _same_lease(reader, handle, identity):
    _require(_valid_handle(reader.handle) and reader.handle == handle and reader.identity() == identity)


def _sha256_text(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def observe_embedded_provider(reader, original_identity, verified_full_path, primary, *, api=None):
    """Corroborate the selected provider message with the held PKCS#7.

    The caller binds the full path to the original lease and reads primary
    from that same lease. Keep the file handle open throughout this call.
    """
    stage = 15
    reported_ex = None
    try:
        reader.check_deadline()
        handle = reader.handle
        _require(_valid_handle(handle) and original_identity is not None
                 and type(verified_full_path) is str and verified_full_path in PATHS)
        expected_digest = primary.signature_value_sha256
        expected_size = primary.signature_value_bytes
        _require(_sha256_text(primary.entry_sha256) and _sha256_text(expected_digest)
                 and type(expected_size) is int and 0 < expected_size <= MAX_SIGNATURE_BYTES)
        _same_lease(reader, handle, original_identity)
        _require(_zero(reader.seek(0)))
        if api is None:
            api = _Wintrust()
        request = api.request(verified_full_path, handle)
        reader.check_deadline()
        try:
            status = api.verify(request)
            if not _zero(status):
                _require(type(status) is int and -(1 << 31) <= status < (1 << 31))
                raise WintrustObservationRefused(16, status & 0xffffffff)
            reader.check_deadline()
            stage = 17
            try:
                context, secondary_count = api.primary_context(request)
            except WintrustObservationRefused as error:
                if (error.stage == PrimaryContextRefusal.VERIFIED_INDEX_UNREPORTED.value
                        and request.signature.verified_index == UNREPORTED_SIGNATURE_OUTPUT
                        and _valid_handle(request.data.state)):
                    try:
                        reported_ex = _returned_settings(request, api)
                    except Exception:
                        # Preserve the original refusal when observation is unavailable.
                        pass
                raise
            _require_primary(type(secondary_count) is int and 0 <= secondary_count <= MAX_SIGNATURE_COUNT,
                             PrimaryContextRefusal.RETURNED_SECONDARY_COUNT_INVALID)
            stage = 18
            for field in CONTEXT_FIELDS:
                digest = getattr(context, f"{field}_sha256")
                length = getattr(context, f"{field}_bytes")
                _require(_sha256_text(digest) and type(length) is int and length > 0
                         and length == getattr(primary, f"{field}_bytes")
                         and compare_digest(digest, getattr(primary, f"{field}_sha256")))
        finally:
            try:
                _require(_zero(api.close(request)))
            except Exception:
                raise WintrustObservationRefused(19) from None
        stage = 15
        reader.check_deadline()
        _same_lease(reader, handle, original_identity)
        _require(_zero(reader.seek(0)))
        reader.check_deadline()
        return EmbeddedProviderObservation(status, expected_digest, expected_size, secondary_count)
    except WintrustObservationRefused as error:
        if error.stage == PrimaryContextRefusal.VERIFIED_INDEX_UNREPORTED.value and reported_ex is not None:
            diagnostic = _probe_plain(reader, handle, original_identity, verified_full_path, api, reported_ex)
            if diagnostic is not None:
                raise WintrustObservationRefused(diagnostic) from None
        raise
    except Exception:
        raise WintrustObservationRefused(stage) from None


DWORD = C.c_uint32
BOOL = C.c_int32
LONG = C.c_int32
HANDLE = C.c_void_p
BYTE_PTR = C.POINTER(C.c_uint8)


class _Guid(C.Structure):
    _fields_ = [("data1", DWORD), ("data2", C.c_uint16), ("data3", C.c_uint16), ("data4", C.c_uint8 * 8)]


class _FileInfo(C.Structure):
    _fields_ = [("size", DWORD), ("file_path", C.c_wchar_p), ("file_handle", HANDLE), ("known_subject", C.POINTER(_Guid))]


class _SignatureSettings(C.Structure):
    _fields_ = [("size", DWORD), ("index", DWORD), ("flags", DWORD), ("secondary_count", DWORD),
                ("verified_index", DWORD), ("strong_sign_policy", C.c_void_p)]


class _TrustData(C.Structure):
    # Every subject union arm is a pointer. This binding uses only pFile.
    _fields_ = [("size", DWORD), ("policy_callback_data", C.c_void_p), ("sip_client_data", C.c_void_p),
                ("ui_choice", DWORD), ("revocation_checks", DWORD), ("choice", DWORD),
                ("file", C.POINTER(_FileInfo)), ("state_action", DWORD), ("state", HANDLE),
                ("url_reference", C.c_wchar_p), ("provider_flags", DWORD), ("ui_context", DWORD),
                ("signature_settings", C.POINTER(_SignatureSettings))]


class _Blob(C.Structure):
    _fields_ = [("size", DWORD), ("bytes", BYTE_PTR)]


class _Algorithm(C.Structure):
    _fields_ = [("oid", C.c_void_p), ("parameters", _Blob)]


class _Attributes(C.Structure):
    _fields_ = [("count", DWORD), ("attributes", C.c_void_p)]


class _MessageSigner(C.Structure):
    _fields_ = [("version", DWORD), ("issuer", _Blob), ("serial", _Blob), ("hash_algorithm", _Algorithm),
                ("signature_algorithm", _Algorithm), ("encrypted_hash", _Blob),
                ("authenticated", _Attributes), ("unauthenticated", _Attributes)]


class _FileTime(C.Structure):
    _fields_ = [("low", DWORD), ("high", DWORD)]


class _ProviderSigner(C.Structure):
    _fields_ = [("size", DWORD), ("verify_as_of", _FileTime), ("certificate_count", DWORD),
                ("certificate_chain", C.c_void_p), ("signer_type", DWORD), ("signer", C.POINTER(_MessageSigner)),
                ("error", DWORD), ("countersigner_count", DWORD), ("countersigners", C.c_void_p),
                ("chain_context", C.c_void_p)]


class _ProviderDataPrefix(C.Structure):
    # Documented prefix through CRYPT_PROVIDER_DATA.csSigners.
    _fields_ = [("size", DWORD), ("trust_data", C.POINTER(_TrustData)), ("opened_file", BOOL),
                ("parent_window", HANDLE), ("action", C.POINTER(_Guid)), ("crypto_provider", C.c_size_t),
                ("error", DWORD), ("security_settings", DWORD), ("policy_settings", DWORD),
                ("functions", C.c_void_p), ("trust_step_count", DWORD), ("step_errors", C.c_void_p),
                ("store_count", DWORD), ("stores", C.c_void_p), ("encoding", DWORD),
                ("message", HANDLE), ("signer_count", DWORD)]


def _check_x64_layout():
    _require(tuple(C.sizeof(item) for item in (_Guid, _FileInfo, _SignatureSettings, _TrustData, _Blob,
                                                _MessageSigner, _ProviderSigner, _ProviderDataPrefix)) ==
             (16, 32, 32, 88, 16, 136, 64, 128)
             and (_TrustData.file.offset, _TrustData.state.offset, _TrustData.signature_settings.offset,
                  _MessageSigner.encrypted_hash.offset, _ProviderSigner.signer.offset,
                  _ProviderDataPrefix.opened_file.offset, _ProviderDataPrefix.signer_count.offset) ==
             (40, 56, 80, 88, 32, 16, 120))


class _Request:
    def __init__(self, path, handle):
        self.handle = handle
        # WINTRUST_ACTION_GENERIC_VERIFY_V2.
        self.action = _Guid(0xaac56b, 0xcd44, 0x11d0, (C.c_uint8 * 8)(0x8c, 0xc2, 0, 0xc0, 0x4f, 0xc2, 0x95, 0xee))
        self.file = _FileInfo(C.sizeof(_FileInfo), path, handle, None)
        self.signature = _SignatureSettings(C.sizeof(_SignatureSettings), 0,
                                             WSS_VERIFY_SPECIFIC | WSS_GET_SECONDARY_SIG_COUNT,
                                             UNREPORTED_SIGNATURE_OUTPUT, UNREPORTED_SIGNATURE_OUTPUT, None)
        self.data = _TrustData(C.sizeof(_TrustData), None, None, WTD_UI_NONE, WTD_REVOKE_WHOLECHAIN,
                               WTD_CHOICE_FILE, C.pointer(self.file), WTD_STATEACTION_VERIFY, None, None,
                               WTD_REVOCATION_CHECK_CHAIN | WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4,
                               0, C.pointer(self.signature))


def _caller_index(value):
    if value == UNREPORTED_SIGNATURE_OUTPUT:
        return _CallerIndex.UNREPORTED
    if value == 0:
        return _CallerIndex.PRIMARY
    return _CallerIndex.OTHER_INDEX


def _returned_settings(request, api):
    returned = request.data.signature_settings
    if not returned:
        return _ReturnedSettings.ABSENT
    address = C.cast(returned, C.c_void_p).value
    if address == C.addressof(request.signature):
        return _ReturnedSettings.ALIAS_CALLER
    # This provider address can be unreadable. Inspect only private local copies.
    if not _valid_handle(address) or address % C.alignment(_SignatureSettings) != 0:
        return _ReturnedSettings.DISTINCT_INVALID
    header_size = C.sizeof(DWORD)
    structure_size = C.sizeof(_SignatureSettings)
    header = api.copy_current_settings_bytes(address, header_size)
    if type(header) is not bytes or len(header) != header_size or int.from_bytes(header, "little") != structure_size:
        return _ReturnedSettings.DISTINCT_INVALID
    body = api.copy_current_settings_bytes(address, structure_size)
    if type(body) is not bytes or len(body) != structure_size:
        return _ReturnedSettings.DISTINCT_INVALID
    settings = _SignatureSettings.from_buffer_copy(body)
    if (settings.size != structure_size or settings.index != 0
            or settings.flags != (WSS_VERIFY_SPECIFIC | WSS_GET_SECONDARY_SIG_COUNT)):
        return _ReturnedSettings.DISTINCT_INVALID
    if settings.verified_index == UNREPORTED_SIGNATURE_OUTPUT:
        return _ReturnedSettings.DISTINCT_INDEX_UNREPORTED
    if settings.verified_index == 0:
        return _ReturnedSettings.DISTINCT_PRIMARY_INDEX
    return _ReturnedSettings.DISTINCT_OTHER_INDEX


def _probe_plain(reader, handle, identity, path, api, reported_ex):
    # The Ex state has already closed. The alternate can only report a refusal.
    try:
        reader.check_deadline()
        _same_lease(reader, handle, identity)
        _require(_zero(reader.seek(0)))
        plain = api.plain_verifier()
        request = _Request(path, handle)
        reader.check_deadline()
    except Exception:
        return None
    try:
        if not _zero(plain(request)):
            case = _PLAIN_VERIFY_REFUSED
        elif not _valid_handle(request.data.state):
            case = _PLAIN_STATE_UNAVAILABLE
        else:
            reader.check_deadline()
            _same_lease(reader, handle, identity)
            case = _plain_settings_case(_caller_index(request.signature.verified_index), _returned_settings(request, api))
    except Exception:
        return None
    finally:
        try:
            request.data.state_action = WTD_STATEACTION_CLOSE
            _require(_zero(plain(request)))
        except Exception:
            raise WintrustObservationRefused(19) from None
    try:
        reader.check_deadline()
        _same_lease(reader, handle, identity)
        _require(_zero(reader.seek(0)))
        reader.check_deadline()
    except Exception:
        return None
    return _export_code(reported_ex, case)


def _bind(dll, name, result, *arguments):
    function = getattr(dll, name)
    function.restype = result
    function.argtypes = arguments
    return function


def _copy_current_settings_bytes(read, address, size):
    _require(size in (C.sizeof(DWORD), C.sizeof(_SignatureSettings)))
    buffer = (C.c_uint8 * size)()
    copied = C.c_size_t()
    # -1 is the current-process pseudo-handle. The only variable pointer is the
    # provider's source address. Never dereference it through ctypes directly.
    if not read(HANDLE(-1), C.c_void_p(address), C.byref(buffer), size, C.byref(copied)) or copied.value != size:
        return None
    return bytes(buffer)


class _Wintrust:
    def __init__(self):
        _require(os.name == "nt" and C.sizeof(HANDLE) == 8 and C.sizeof(C.c_wchar) == 2)
        _check_x64_layout()
        dll = C.WinDLL("wintrust.dll", winmode=LOAD_LIBRARY_SEARCH_SYSTEM32)
        self._dll = dll
        self._verify = _bind(dll, "WinVerifyTrustEx", LONG, HANDLE, C.POINTER(_Guid), C.POINTER(_TrustData))
        self._provider = _bind(dll, "WTHelperProvDataFromStateData", C.POINTER(_ProviderDataPrefix), HANDLE)
        self._signer = _bind(dll, "WTHelperGetProvSignerFromChain", C.POINTER(_ProviderSigner),
                             C.POINTER(_ProviderDataPrefix), DWORD, BOOL, DWORD)
        self._read_self = None

    def request(self, path, handle):
        return _Request(path, handle)

    def plain_verifier(self):
        call = _bind(self._dll, "WinVerifyTrust", LONG, HANDLE, C.POINTER(_Guid), C.c_void_p)

        def verify_or_close(request):
            return call(HANDLE(-1), C.byref(request.action), C.byref(request.data))

        return verify_or_close

    def copy_current_settings_bytes(self, address, size):
        if self._read_self is None:
            kernel = C.WinDLL("kernel32.dll", winmode=LOAD_LIBRARY_SEARCH_SYSTEM32)
            self._read_self = _bind(kernel, "ReadProcessMemory", BOOL, HANDLE, C.c_void_p, C.c_void_p,
                                   C.c_size_t, C.POINTER(C.c_size_t))
        return _copy_current_settings_bytes(self._read_self, address, size)

    def verify(self, request):
        return self._verify(HANDLE(-1), C.byref(request.action), C.byref(request.data))

    def close(self, request):
        request.data.state_action = WTD_STATEACTION_CLOSE
        return self._verify(HANDLE(-1), C.byref(request.action), C.byref(request.data))

    def primary_context(self, request):
        from provider_context import ProviderContextRefused, observe_provider_context

        _require_primary(_valid_handle(request.data.state), PrimaryContextRefusal.STATE_HANDLE_INVALID)
        _require_primary(request.signature.verified_index != UNREPORTED_SIGNATURE_OUTPUT,
                         PrimaryContextRefusal.VERIFIED_INDEX_UNREPORTED)
        _require_primary(request.signature.verified_index == 0, PrimaryContextRefusal.VERIFIED_INDEX_NOT_PRIMARY)
        _require_primary(request.signature.secondary_count != UNREPORTED_SIGNATURE_OUTPUT,
                         PrimaryContextRefusal.SECONDARY_COUNT_UNREPORTED)
        _require_primary(request.signature.secondary_count <= MAX_SIGNATURE_COUNT,
                         PrimaryContextRefusal.SECONDARY_COUNT_OUTSIDE_BOUND)
        provider = self._provider(request.data.state)
        _require_primary(bool(provider), PrimaryContextRefusal.PROVIDER_DATA_UNAVAILABLE)
        data = provider.contents
        _require_primary(data.size >= C.sizeof(_ProviderDataPrefix), PrimaryContextRefusal.PROVIDER_DATA_SHORT)
        _require_primary(data.opened_file == 0, PrimaryContextRefusal.PROVIDER_OPENED_FILE)
        _require_primary(1 <= data.signer_count <= MAX_SIGNATURE_COUNT,
                         PrimaryContextRefusal.PROVIDER_SIGNER_COUNT_OUTSIDE_BOUND)
        _require_primary(bool(data.trust_data), PrimaryContextRefusal.PROVIDER_TRUST_DATA_UNAVAILABLE)
        trust_data = data.trust_data.contents
        _require_primary(trust_data.size == C.sizeof(_TrustData), PrimaryContextRefusal.TRUST_DATA_SIZE_MISMATCH)
        _require_primary(trust_data.choice == WTD_CHOICE_FILE, PrimaryContextRefusal.TRUST_SUBJECT_NOT_FILE)
        _require_primary(bool(trust_data.file), PrimaryContextRefusal.TRUST_FILE_INFO_UNAVAILABLE)
        file = trust_data.file.contents
        _require_primary(file.size == C.sizeof(_FileInfo), PrimaryContextRefusal.TRUST_FILE_INFO_SIZE_MISMATCH)
        _require_primary(file.file_handle == request.handle, PrimaryContextRefusal.TRUST_FILE_HANDLE_MISMATCH)
        selected = self._signer(provider, 0, 0, 0)
        _require_primary(bool(selected), PrimaryContextRefusal.PRIMARY_SIGNER_UNAVAILABLE)
        selected_signer = selected.contents
        _require_primary(selected_signer.size >= C.sizeof(_ProviderSigner),
                         PrimaryContextRefusal.PRIMARY_SIGNER_STRUCT_SHORT)
        _require_primary(selected_signer.error == 0, PrimaryContextRefusal.PRIMARY_SIGNER_ERROR)
        _require_primary(bool(selected_signer.signer), PrimaryContextRefusal.PRIMARY_SIGNER_INFO_UNAVAILABLE)
        try:
            context = observe_provider_context(provider, selected)
        except ProviderContextRefused:
            raise WintrustObservationRefused(20) from None
        return context, request.signature.secondary_count
