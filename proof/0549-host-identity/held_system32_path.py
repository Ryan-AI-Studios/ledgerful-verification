"""Bind an original held System32 reader to a separately opened DOS path."""

import ctypes as C
import os
import re
from types import MappingProxyType


SYSTEM32_PATHS = MappingProxyType({
    role: "C:\\Windows\\System32\\" + role for role in ("kernel32.dll", "kernelbase.dll", "ntdll.dll")
})
DOS_PREFIX = "\\\\?\\"
SYSTEM_DRIVE = "C:\\"
VOLUME_PATTERN = re.compile(re.escape(DOS_PREFIX) + r"Volume\{[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}\\")
FILE_NAME_NORMALIZED = 0
VOLUME_NAME_DOS = 0
VOLUME_NAME_GUID = 1
GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x0001
OPEN_EXISTING = 3
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
FILE_ATTRIBUTE_DIRECTORY = 0x0010
FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
FILE_TYPE_DISK = 1
LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x0800
MAX_FILE_BYTES = 32 * 1024 * 1024


class HeldPathRefused(ValueError):
    """The held file and fixed DOS path could not be bound."""


class HeldPathMismatch(HeldPathRefused):
    """A fixed pre-action comparison failed on available evidence."""

    def __init__(self, reason):
        self.reason = reason
        super().__init__("held System32 path binding mismatch")


class _PreflightMismatch(Exception):
    pass


def _require(condition):
    if not condition:
        raise HeldPathRefused("held System32 path binding refused")


def _match(condition, reason):
    if not condition:
        if reason is not None:
            raise _PreflightMismatch(reason)
        _require(False)


def _valid_handle(value):
    return type(value) is int and 0 < value < 1 << 63


def _valid_identity(identity):
    return (type(identity.volume_serial) is int and 0 < identity.volume_serial < 1 << 64
            and type(identity.file_id) is bytes and len(identity.file_id) == 16 and any(identity.file_id)
            and type(identity.size) is int and 0 < identity.size <= MAX_FILE_BYTES)


def _same_text(actual, expected):
    return type(actual) is str and actual.isascii() and actual.lower() == expected.lower()


def _system_volume(api):
    volume = api.system_volume()
    _require(type(volume) is str and VOLUME_PATTERN.fullmatch(volume) is not None)
    return volume


def _check_handle_paths(api, handle, path, volume, reason):
    dos = api.final_path(handle, VOLUME_NAME_DOS)
    _match(_same_text(dos, DOS_PREFIX + path), reason)
    guid = api.final_path(handle, VOLUME_NAME_GUID)
    _match(_same_text(guid, volume + path[len(SYSTEM_DRIVE):]), reason)


def _check_original(reader, api, handle, identity, path, volume, *, preflight):
    reader.check_deadline()
    _require(_valid_handle(reader.handle) and reader.handle == handle)
    observed = reader.identity()
    _require(_valid_identity(observed))
    _match(observed == identity, "original-handle-identity" if preflight else None)
    _check_handle_paths(api, handle, path, volume, "original-handle-path" if preflight else None)


def _check_confirmation(reader, api, handle, identity, path, volume, *, preflight):
    reader.check_deadline()
    # Reuse the existing native reader's handle-based information classes.
    facts = reader.api.facts(handle)
    _require(_valid_identity(facts.identity) and facts.file_type == FILE_TYPE_DISK and facts.handle_flags == 0
             and facts.directory is False and facts.delete_pending is False and facts.reparse_tag == 0
             and not facts.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
    _match(facts.identity == identity, "confirming-handle-identity" if preflight else None)
    _check_handle_paths(api, handle, path, volume, "confirming-handle-path" if preflight else None)


def observe_with_bound_system32_path(reader, original_identity, role, requested_full_path, action, *, api=None):
    """Call action(path) with a verified path while both file handles are held.

    The caller owns the original reader and all authenticated parent directory
    handles throughout the call. The action returns in-memory evidence only.
    The caller supervises the hard process deadline for blocking Windows I/O.
    """
    action_started = False
    try:
        reader.check_deadline()
        handle = reader.handle
        _require(_valid_handle(handle) and _valid_identity(original_identity)
                 and type(role) is str and role in SYSTEM32_PATHS and type(requested_full_path) is str
                 and requested_full_path in SYSTEM32_PATHS.values() and callable(action))
        _match(requested_full_path == SYSTEM32_PATHS[role], "requested-role-path")
        if api is None:
            api = _Win32Path()
        volume = _system_volume(api)
        _check_original(reader, api, handle, original_identity, requested_full_path, volume, preflight=True)
        reader.check_deadline()
        confirming = api.open_confirmation(requested_full_path)
        _require(_valid_handle(confirming) and confirming != handle)
        try:
            _check_confirmation(reader, api, confirming, original_identity, requested_full_path, volume, preflight=True)
            _check_original(reader, api, handle, original_identity, requested_full_path, volume, preflight=True)
            _require(_same_text(_system_volume(api), volume))
            reader.check_deadline()
            action_started = True
            try:
                result = action(requested_full_path)
            finally:
                _check_original(reader, api, handle, original_identity, requested_full_path, volume, preflight=False)
                _check_confirmation(reader, api, confirming, original_identity, requested_full_path, volume, preflight=False)
                _require(_same_text(_system_volume(api), volume))
        finally:
            api.close_confirmation(confirming)
        reader.check_deadline()
        return result
    except _PreflightMismatch as error:
        if not action_started:
            try:
                reader.check_deadline()
            except Exception:
                raise HeldPathRefused("held System32 path binding refused") from None
            raise HeldPathMismatch(str(error)) from None
        raise HeldPathRefused("held System32 path binding refused") from None
    except Exception:
        raise HeldPathRefused("held System32 path binding refused") from None


DWORD = C.c_uint32
BOOL = C.c_int32
HANDLE = C.c_void_p
WCHAR_OUT = C.POINTER(C.c_wchar)


def _bind(dll, name, result, *arguments):
    function = getattr(dll, name)
    function.restype = result
    function.argtypes = arguments
    return function


class _Win32Path:
    def __init__(self):
        _require(os.name == "nt" and C.sizeof(HANDLE) == 8 and C.sizeof(C.c_wchar) == 2)
        dll = C.WinDLL("kernel32.dll", winmode=LOAD_LIBRARY_SEARCH_SYSTEM32)
        self._volume = _bind(dll, "GetVolumeNameForVolumeMountPointW", BOOL, C.c_wchar_p, WCHAR_OUT, DWORD)
        self._final_path = _bind(dll, "GetFinalPathNameByHandleW", DWORD, HANDLE, WCHAR_OUT, DWORD, DWORD)
        self._open = _bind(dll, "CreateFileW", HANDLE, C.c_wchar_p, DWORD, DWORD, C.c_void_p, DWORD, DWORD, HANDLE)
        self._close = _bind(dll, "CloseHandle", BOOL, HANDLE)

    def system_volume(self):
        buffer = C.create_unicode_buffer(64)
        _require(self._volume(SYSTEM_DRIVE, buffer, len(buffer)))
        return buffer.value

    def final_path(self, handle, mode):
        _require(mode in (VOLUME_NAME_DOS, VOLUME_NAME_GUID))
        buffer = C.create_unicode_buffer(260)
        count = self._final_path(handle, buffer, len(buffer), FILE_NAME_NORMALIZED | mode)
        _require(0 < count < len(buffer) and len(buffer.value) == count)
        return buffer.value

    def open_confirmation(self, path):
        _require(path in SYSTEM32_PATHS.values())
        handle = self._open(path, GENERIC_READ, FILE_SHARE_READ, None,
                            OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, None)
        _require(_valid_handle(handle))
        return handle

    def close_confirmation(self, handle):
        _require(self._close(handle))
