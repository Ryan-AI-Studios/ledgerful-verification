"""Observe Authenticode provider state for a caller-bound System32 lease."""

import ctypes as C
from dataclasses import dataclass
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
LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x0800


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
            context, secondary_count = api.primary_context(request)
            _require(type(secondary_count) is int and 0 <= secondary_count <= MAX_SIGNATURE_COUNT)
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
    except WintrustObservationRefused:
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
                                             0xffffffff, 0xffffffff, None)
        self.data = _TrustData(C.sizeof(_TrustData), None, None, WTD_UI_NONE, WTD_REVOKE_WHOLECHAIN,
                               WTD_CHOICE_FILE, C.pointer(self.file), WTD_STATEACTION_VERIFY, None, None,
                               WTD_REVOCATION_CHECK_CHAIN | WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4,
                               0, C.pointer(self.signature))


def _bind(dll, name, result, *arguments):
    function = getattr(dll, name)
    function.restype = result
    function.argtypes = arguments
    return function


class _Wintrust:
    def __init__(self):
        _require(os.name == "nt" and C.sizeof(HANDLE) == 8 and C.sizeof(C.c_wchar) == 2)
        _check_x64_layout()
        dll = C.WinDLL("wintrust.dll", winmode=LOAD_LIBRARY_SEARCH_SYSTEM32)
        self._verify = _bind(dll, "WinVerifyTrustEx", LONG, HANDLE, C.POINTER(_Guid), C.POINTER(_TrustData))
        self._provider = _bind(dll, "WTHelperProvDataFromStateData", C.POINTER(_ProviderDataPrefix), HANDLE)
        self._signer = _bind(dll, "WTHelperGetProvSignerFromChain", C.POINTER(_ProviderSigner),
                             C.POINTER(_ProviderDataPrefix), DWORD, BOOL, DWORD)

    def request(self, path, handle):
        return _Request(path, handle)

    def verify(self, request):
        return self._verify(HANDLE(-1), C.byref(request.action), C.byref(request.data))

    def close(self, request):
        request.data.state_action = WTD_STATEACTION_CLOSE
        return self._verify(HANDLE(-1), C.byref(request.action), C.byref(request.data))

    def primary_context(self, request):
        from provider_context import ProviderContextRefused, observe_provider_context

        _require(_valid_handle(request.data.state) and request.signature.verified_index == 0
                 and request.signature.secondary_count <= MAX_SIGNATURE_COUNT)
        provider = self._provider(request.data.state)
        _require(bool(provider))
        data = provider.contents
        _require(data.size >= C.sizeof(_ProviderDataPrefix) and data.opened_file == 0
                 and 1 <= data.signer_count <= MAX_SIGNATURE_COUNT and bool(data.trust_data))
        trust_data = data.trust_data.contents
        _require(trust_data.size == C.sizeof(_TrustData) and trust_data.choice == WTD_CHOICE_FILE and bool(trust_data.file))
        file = trust_data.file.contents
        _require(file.size == C.sizeof(_FileInfo) and file.file_handle == request.handle)
        selected = self._signer(provider, 0, 0, 0)
        _require(bool(selected) and selected.contents.size >= C.sizeof(_ProviderSigner)
                 and selected.contents.error == 0 and bool(selected.contents.signer))
        try:
            context = observe_provider_context(provider, selected)
        except ProviderContextRefused:
            raise WintrustObservationRefused(20) from None
        return context, request.signature.secondary_count
