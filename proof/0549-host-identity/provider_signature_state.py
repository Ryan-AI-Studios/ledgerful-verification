"""Classify the live WinTrust provider's primary-message state for diagnostics."""

import ctypes as C
from dataclasses import dataclass
from enum import IntEnum
from itertools import product

from held_wintrust_observation import (
    BOOL, DWORD, HANDLE, UNREPORTED_SIGNATURE_OUTPUT, WSS_GET_SECONDARY_SIG_COUNT,
    WSS_VERIFY_SPECIFIC, WTD_CHOICE_FILE, WTD_STATEACTION_VERIFY,
    _FileInfo, _FileTime, _ProviderDataPrefix, _SignatureSettings, _TrustData,
)


# Published Windows SDK WinTrust.h, WSS_OUTPUT_FLAG_MASK.
WSS_SEALING_OUTPUT_MASK = 0xe0000000


class _ProviderState(IntEnum):
    UNAVAILABLE = 0
    INVALID = 1
    HELD_FILE_BINDING_INVALID = 2
    SIGNATURE_STATE_ABSENT = 3
    SIGNATURE_STATE_INVALID = 4
    CHANGED = 5


class _ProviderSettings(IntEnum):
    UNAVAILABLE = 0
    ABSENT = 1
    ALIAS_CALLER = 2
    DISTINCT_INVALID = 3
    DISTINCT_INDEX_UNREPORTED = 4
    DISTINCT_INDEX_ZERO = 5
    DISTINCT_INDEX_OTHER = 6


class _Index(IntEnum):
    UNREPORTED = 0
    ZERO = 1
    OTHER = 2


class _Message(IntEnum):
    UNAVAILABLE = 0
    MATCHES_PRIMARY = 1
    DIFFERS_FROM_PRIMARY = 2


@dataclass(frozen=True)
class _PrimaryMessages:
    state: int
    message: int | None = None
    primary: int | None = None


def _label(value):
    return value.name.lower().replace("_", " ")


def _state_case(attempt, index, message):
    return len(_ProviderState) + (attempt * len(_Index) + index.value) * len(_Message) + message.value


def _diagnostic_code(state, settings):
    return 41 + state * len(_ProviderSettings) + settings.value


_PRIMARY_MESSAGE_STATE = _state_case(1, _Index.ZERO, _Message.MATCHES_PRIMARY)
_OBSERVABLE_SETTINGS = frozenset(_ProviderSettings) - {
    _ProviderSettings.DISTINCT_INVALID, _ProviderSettings.DISTINCT_INDEX_OTHER,
}
PRIMARY_MESSAGE_CASES = frozenset(_diagnostic_code(_PRIMARY_MESSAGE_STATE, settings)
                                  for settings in _OBSERVABLE_SETTINGS)


_STATE_LABELS = {state.value: _label(state) for state in _ProviderState}
_STATE_LABELS.update({
    _state_case(attempt, index, message):
        f"first attempt {'made' if attempt else 'not made'}, current index {_label(index)}, message {_label(message)}"
    for attempt, index, message in product((0, 1), _Index, _Message)
})
SIGNATURE_STATE_DIAGNOSTICS = {
    _diagnostic_code(state, settings):
        f"WinTrust caller index unreported, provider {label}, provider settings {_label(settings)}"
    for (state, label), settings in product(_STATE_LABELS.items(), _ProviderSettings)
}


class _ProviderData(C.Structure):
    # WinTrust.h CRYPT_PROVIDER_DATA through the Win8 signature-state tail.
    _fields_ = [*_ProviderDataPrefix._fields_, ("signers", C.c_void_p), ("private_data_count", DWORD),
                ("private_data", C.c_void_p), ("subject_choice", DWORD), ("subject_data", C.c_void_p),
                ("usage_oid", C.c_void_p), ("recall_with_state", BOOL), ("system_time", _FileTime),
                ("signer_usage_oid", C.c_void_p), ("flags", DWORD), ("final_error", DWORD),
                ("request_usage", C.c_void_p), ("trust_publisher_settings", DWORD), ("ui_state", DWORD),
                ("signature_state", C.c_void_p), ("signature_settings", C.c_void_p)]


class _SignatureState(C.Structure):
    # WinTrust.h CRYPT_PROVIDER_SIGSTATE with the WinBlue and later tail.
    _fields_ = [("size", DWORD), ("secondary_messages", C.c_void_p), ("primary_message", HANDLE),
                ("first_attempt", BOOL), ("no_more_signatures", BOOL), ("secondary_count", DWORD),
                ("current_index", DWORD), ("supports_multiple", BOOL), ("crypto_policy_support", DWORD),
                ("attempt_count", DWORD), ("checked_sealing", BOOL), ("sealing_signature", C.c_void_p)]


def _x64_layout():
    return (C.sizeof(DWORD), C.sizeof(HANDLE), C.sizeof(_ProviderData), C.sizeof(_SignatureState),
            _ProviderData.message.offset, _ProviderData.signature_state.offset, _ProviderData.signature_settings.offset,
            _SignatureState.primary_message.offset, _SignatureState.first_attempt.offset, _SignatureState.current_index.offset,
            C.sizeof(_TrustData), _TrustData.state.offset, C.sizeof(_FileInfo), _FileInfo.file_handle.offset,
            C.sizeof(_SignatureSettings), _SignatureSettings.verified_index.offset) == (
                4, 8, 240, 64, 112, 224, 232, 16, 24, 36, 88, 56, 32, 16, 32, 16)


_COPY_SIZES = frozenset(C.sizeof(layout) for layout in (
    DWORD, _ProviderData, _SignatureState, _TrustData, _FileInfo, _SignatureSettings,
))


def _address(pointer):
    return C.cast(pointer, C.c_void_p).value


def _valid_address(address, size):
    return type(address) is int and 0 < address <= (1 << 63) - size


def copy_current_process_bytes(read, address, size):
    """Copy only one of the fixed SDK sizes using the current-process pseudo-handle."""
    if not _x64_layout() or size not in _COPY_SIZES or not _valid_address(address, size):
        return None
    storage = (C.c_uint8 * size)()
    copied = C.c_size_t()
    if not read(HANDLE(-1), C.c_void_p(address), C.byref(storage), size, C.byref(copied)) or copied.value != size:
        return None
    return bytes(storage)


def _read_structure(copy, address, layout):
    size = C.sizeof(layout)
    if not _valid_address(address, size) or address % C.alignment(layout) != 0:
        return None
    header = copy(address, C.sizeof(DWORD))
    if type(header) is not bytes or len(header) != C.sizeof(DWORD) or int.from_bytes(header, "little") != size:
        return None
    body = copy(address, size)
    if type(body) is not bytes or len(body) != size:
        return None
    result = layout.from_buffer_copy(body)
    return result if result.size == size else None


def _index(value):
    if value == UNREPORTED_SIGNATURE_OUTPUT:
        return _Index.UNREPORTED
    return _Index.ZERO if value == 0 else _Index.OTHER


def _settings(copy, address, request):
    if address is None:
        return _ProviderSettings.ABSENT
    if address == C.addressof(request.signature):
        return _ProviderSettings.ALIAS_CALLER
    settings = _read_structure(copy, address, _SignatureSettings)
    if (settings is None or settings.index != 0 or settings.strong_sign_policy is not None
            or (settings.flags & ~WSS_SEALING_OUTPUT_MASK) != (WSS_VERIFY_SPECIFIC | WSS_GET_SECONDARY_SIG_COUNT)):
        return _ProviderSettings.DISTINCT_INVALID
    return {
        _Index.UNREPORTED: _ProviderSettings.DISTINCT_INDEX_UNREPORTED,
        _Index.ZERO: _ProviderSettings.DISTINCT_INDEX_ZERO,
        _Index.OTHER: _ProviderSettings.DISTINCT_INDEX_OTHER,
    }[_index(settings.verified_index)]


def _state(copy, provider):
    if provider.signature_state is None:
        return _PrimaryMessages(_ProviderState.SIGNATURE_STATE_ABSENT.value)
    state = _read_structure(copy, provider.signature_state, _SignatureState)
    if state is None or state.first_attempt not in (0, 1):
        return _PrimaryMessages(_ProviderState.SIGNATURE_STATE_INVALID.value)
    if not _valid_address(provider.message, 1) or not _valid_address(state.primary_message, 1):
        message = _Message.UNAVAILABLE
    else:
        message = _Message.MATCHES_PRIMARY if provider.message == state.primary_message else _Message.DIFFERS_FROM_PRIMARY
    return _PrimaryMessages(_state_case(state.first_attempt, _index(state.current_index), message),
                            provider.message, state.primary_message)


def _classify(request, address, copy):
    provider = _read_structure(copy, address, _ProviderData)
    if provider is None:
        return (_PrimaryMessages(_ProviderState.INVALID.value), _ProviderSettings.UNAVAILABLE)
    trust = _read_structure(copy, _address(provider.trust_data), _TrustData)
    if (provider.opened_file != 0 or trust is None or trust.choice != WTD_CHOICE_FILE
            or trust.state_action != WTD_STATEACTION_VERIFY or trust.state not in (None, request.data.state)):
        return (_PrimaryMessages(_ProviderState.HELD_FILE_BINDING_INVALID.value), _ProviderSettings.UNAVAILABLE)
    file = _read_structure(copy, _address(trust.file), _FileInfo)
    if file is None or file.file_handle != request.handle:
        return (_PrimaryMessages(_ProviderState.HELD_FILE_BINDING_INVALID.value), _ProviderSettings.UNAVAILABLE)
    return (_state(copy, provider), _settings(copy, provider.signature_settings, request))


def _snapshot(request, address, copy):
    # Recheck the exact private copies, including pointer identity, not just their labels.
    reads = []

    def capture(source, size):
        data = copy(source, size)
        reads.append((source, size, data))
        return data

    result = _classify(request, address, capture)
    return result, reads


def _stable_observation(request, provider_from_state, copy):
    active_state = request.data.state
    if (not _x64_layout() or request.signature.verified_index != UNREPORTED_SIGNATURE_OUTPUT
            or request.data.state_action != WTD_STATEACTION_VERIFY or not _valid_address(active_state, 1)):
        return None
    provider = _address(provider_from_state(active_state))
    if provider is None:
        return (_PrimaryMessages(_ProviderState.UNAVAILABLE.value), _ProviderSettings.UNAVAILABLE)
    before = _snapshot(request, provider, copy)
    if (request.data.state != active_state
            or request.data.state_action != WTD_STATEACTION_VERIFY
            or request.signature.verified_index != UNREPORTED_SIGNATURE_OUTPUT
            or _address(provider_from_state(active_state)) != provider
            or _snapshot(request, provider, copy) != before
            or request.data.state != active_state
            or request.data.state_action != WTD_STATEACTION_VERIFY
            or request.signature.verified_index != UNREPORTED_SIGNATURE_OUTPUT):
        return (_PrimaryMessages(_ProviderState.CHANGED.value), _ProviderSettings.UNAVAILABLE)
    return before[0]


def observe_provider_signature_state(request, provider_from_state, copy):
    """Return a fixed diagnostic code while the original successful VERIFY state is live."""
    observation = _stable_observation(request, provider_from_state, copy)
    if observation is None:
        return None
    primary, settings = observation
    return _diagnostic_code(primary.state, settings)


def capture_primary_message_snapshot(request, provider_from_state, copy):
    """Return private message handles only after two equal held-file state snapshots."""
    from provider_message_witness import PrimaryMessageSnapshot

    observation = _stable_observation(request, provider_from_state, copy)
    if observation is None:
        return None
    primary, settings = observation
    if primary.state != _PRIMARY_MESSAGE_STATE or settings not in _OBSERVABLE_SETTINGS:
        return None
    return PrimaryMessageSnapshot(request.data.state, request.handle, primary.message, primary.primary, 1, 0)
