"""Compute a fixed catalog lookup digest through an already retained file lease."""

import ctypes as C
import os


SHA256 = "SHA256"
SHA256_BYTES = 32
LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x0800


class CatalogObservationRefused(ValueError):
    """The held-file catalog digest could not be established."""


def _require(condition):
    if not condition:
        raise CatalogObservationRefused("held catalog member digest refused")


def _valid_handle(value):
    return type(value) is int and 0 < value < 1 << 63


def _require_same_lease(reader, handle, expected_identity):
    _require(_valid_handle(reader.handle) and reader.handle == handle
             and reader.identity() == expected_identity)


def _rewind(reader):
    position = reader.seek(0)
    _require(type(position) is int and position == 0)


def calculate_held_catalog_digest(reader, expected_identity, *, api=None):
    """Return 32 bytes from the exact retained, previously measured handle.

    The caller owns the file lease and its hard process deadline. The reader
    implements handle, identity(), seek(), and check_deadline(). The result
    belongs to Windows' catalog hashing API and is suitable as a lookup key.
    """
    try:
        reader.check_deadline()
        handle = reader.handle
        _require(_valid_handle(handle) and expected_identity is not None)
        _require_same_lease(reader, handle, expected_identity)
        _rewind(reader)
        if api is None:
            api = _Wintrust()
        reader.check_deadline()
        admin = api.acquire()
        _require(_valid_handle(admin))
        try:
            reader.check_deadline()
            _require_same_lease(reader, handle, expected_identity)
            digest = api.hash_file(admin, handle)
            _require(type(digest) is bytes and len(digest) == SHA256_BYTES)
        finally:
            api.release(admin)
        reader.check_deadline()
        _require_same_lease(reader, handle, expected_identity)
        _rewind(reader)
        reader.check_deadline()
        return digest
    except Exception:
        raise CatalogObservationRefused("held catalog member digest refused") from None


DWORD = C.c_uint32
BOOL = C.c_int32
HANDLE = C.c_void_p
BYTE = C.c_uint8


class _Guid(C.Structure):
    _fields_ = [("data1", DWORD), ("data2", C.c_uint16), ("data3", C.c_uint16), ("data4", BYTE * 8)]


def _bind(dll, name, result, *arguments):
    function = getattr(dll, name)
    function.restype = result
    function.argtypes = arguments
    return function


class _Wintrust:
    def __init__(self):
        _require(os.name == "nt" and C.sizeof(HANDLE) == 8 and C.sizeof(C.c_wchar) == 2 and C.sizeof(_Guid) == 16)
        wintrust = C.WinDLL("wintrust.dll", winmode=LOAD_LIBRARY_SEARCH_SYSTEM32)
        self._acquire = _bind(wintrust, "CryptCATAdminAcquireContext2", BOOL, C.POINTER(HANDLE),
                              C.POINTER(_Guid), C.c_wchar_p, C.c_void_p, DWORD)
        self._hash = _bind(wintrust, "CryptCATAdminCalcHashFromFileHandle2", BOOL, HANDLE, HANDLE,
                           C.POINTER(DWORD), C.POINTER(BYTE), DWORD)
        self._release = _bind(wintrust, "CryptCATAdminReleaseContext", BOOL, HANDLE, DWORD)

    def acquire(self):
        # DRIVER_ACTION_VERIFY identifies the subsystem for OS components.
        subsystem = _Guid(0xf750e6c3, 0x38ee, 0x11d1, (BYTE * 8)(0x85, 0xe5, 0, 0xc0, 0x4f, 0xc2, 0x95, 0xee))
        admin = HANDLE()
        _require(self._acquire(C.byref(admin), C.byref(subsystem), SHA256, None, 0)
                 and _valid_handle(admin.value))
        return admin.value

    def hash_file(self, admin, handle):
        digest = (BYTE * SHA256_BYTES)()
        size = DWORD(len(digest))
        _require(self._hash(admin, handle, C.byref(size), digest, 0) and size.value == SHA256_BYTES)
        return bytes(digest)

    def release(self, admin):
        _require(self._release(admin, 0))
