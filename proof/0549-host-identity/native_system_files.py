"""Native held-open adapter for the generated System32 file projection."""

from contextlib import ExitStack, contextmanager
import ctypes as C
from dataclasses import dataclass
import os
import re
from time import monotonic_ns
from typing import Callable

from held_embedded_binding import (
    ALL_HELD_MESSAGES_MATCH_OBSERVED, MIXED_HELD_MESSAGE_OBSERVATIONS, EmbeddedBindingRefused,
)
from system_file_projection import (
    CandidateRefused, HeldIdentity, MAX_FILE_BYTES, READ_SIZE, ROLES, _check_host, project_candidates,
)


FILE_READ_DATA = 0x0001
FILE_READ_EA = 0x0008
FILE_TRAVERSE = 0x0020
FILE_READ_ATTRIBUTES = 0x0080
READ_CONTROL = 0x00020000
SYNCHRONIZE = 0x00100000
DIRECTORY_READ = FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE
# SetFilePointerEx requires the generic read rights on the leaf handle.
FILE_READ = FILE_READ_DATA | FILE_READ_EA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE
FILE_BEGIN = 0
FILE_SHARE_READ = 0x0001
FILE_OPEN = 0x0001
FILE_OPENED = 0x0001
FILE_SYNCHRONOUS_IO_NONALERT = 0x0020
FILE_OPEN_REPARSE_POINT = 0x00200000
OPEN_OPTIONS = FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT
OBJ_CASE_INSENSITIVE = 0x0040
FILE_ATTRIBUTE_DIRECTORY = 0x0010
FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
FILE_TYPE_DISK = 1
FILE_STANDARD_INFO = 1
FILE_ATTRIBUTE_TAG_INFO = 9
FILE_ID_INFO = 18
DRIVE_FIXED = 3
IMAGE_FILE_MACHINE_AMD64 = 0x8664
VOLUME_NAME_GUID = 0x0001
ERROR_HANDLE_EOF = 38
LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x0800
NATIVE_BUDGET_NS = 30_000_000_000
SYSTEM_DRIVE = "C:\\"
SYSTEM_DIRECTORY = r"C:\Windows\System32"
VOLUME_PREFIX = "\\\\?\\Volume{"
VOLUME_SUFFIX = "}\\"
GUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


def _require(condition):
    if not condition:
        raise CandidateRefused("native system file custody refused")


def _volume_guid(value):
    _require(type(value) is str and value.startswith(VOLUME_PREFIX) and value.endswith(VOLUME_SUFFIX)
             and GUID.fullmatch(value[len(VOLUME_PREFIX):-len(VOLUME_SUFFIX)]) is not None)
    return value


@dataclass(frozen=True)
class HandleFacts:
    identity: HeldIdentity
    attributes: int
    reparse_tag: int
    directory: bool
    delete_pending: bool
    handle_flags: int
    file_type: int


def _identity(api, handle, *, directory, volume_serial=None):
    facts = api.facts(handle)
    identity = facts.identity
    _require(facts.file_type == FILE_TYPE_DISK and facts.handle_flags == 0 and not facts.delete_pending
             and facts.directory is directory and bool(facts.attributes & FILE_ATTRIBUTE_DIRECTORY) is directory
             and not facts.attributes & FILE_ATTRIBUTE_REPARSE_POINT and facts.reparse_tag == 0
             and 0 < identity.volume_serial < 1 << 64 and len(identity.file_id) == 16 and any(identity.file_id)
             and (volume_serial is None or identity.volume_serial == volume_serial))
    return identity


def _open(stack, api, parent, name, access):
    handle = api.open(parent, name, access, FILE_SHARE_READ, FILE_OPEN, OPEN_OPTIONS)
    stack.callback(api.close, handle)
    return handle


@dataclass(frozen=True)
class _Reader:
    api: object
    handle: int
    volume_serial: int
    check_deadline: Callable[[], None]

    def identity(self):
        self.check_deadline()
        return _identity(self.api, self.handle, directory=False, volume_serial=self.volume_serial)

    def read(self, size):
        self.check_deadline()
        _require(type(size) is int and 1 <= size <= READ_SIZE)
        return self.api.read(self.handle, size)

    def seek(self, offset):
        _require(type(offset) is int and 0 <= offset <= MAX_FILE_BYTES)
        size = self.identity().size
        _require(type(size) is int and 0 < size <= MAX_FILE_BYTES and offset <= size)
        self.check_deadline()
        observed = self.api.seek(self.handle, offset)
        self.check_deadline()
        _require(type(observed) is int and observed == offset)
        return observed


def collect_native_candidates(host_json, host_sha256, *, api=None, clock=monotonic_ns):
    """Collect from a caller-authenticated same-job host projection.

    A supplied API is the fabricated test seam. The real adapter is created
    only at this entry point, after the upstream shape and digest check.
    The caller supervises the process deadline for blocking synchronous I/O.
    """
    try:
        deadline_ns = clock() + NATIVE_BUDGET_NS
        _check_host(host_json, host_sha256)

        def check_deadline():
            _require(clock() < deadline_ns)

        check_deadline()
        if api is None:
            api = _Win32()
        volume_name = _volume_guid(api.system_volume())
        diagnostic = None
        with ExitStack() as directories:
            check_deadline()
            root = _open(directories, api, None, volume_name, DIRECTORY_READ)
            root_id = _identity(api, root, directory=True)
            _require(api.file_system(root) == "NTFS" and api.volume_root_name(root).casefold() == volume_name.casefold())
            volume_serial = root_id.volume_serial
            check_deadline()
            windows = _open(directories, api, root, "Windows", DIRECTORY_READ)
            windows_id = _identity(api, windows, directory=True, volume_serial=volume_serial)
            check_deadline()
            system = _open(directories, api, windows, "System32", DIRECTORY_READ)
            system_id = _identity(api, system, directory=True, volume_serial=volume_serial)
            directory_ids = {root_id.file_id, windows_id.file_id, system_id.file_id}
            _require(len(directory_ids) == 3)

            @contextmanager
            def open_held(role):
                check_deadline()
                _require(role in ROLES)
                with ExitStack() as file:
                    handle = _open(file, api, system, role, FILE_READ)
                    reader = _Reader(api, handle, volume_serial, check_deadline)
                    _require(reader.identity().file_id not in directory_ids)
                    yield reader

            try:
                receipt = project_candidates(host_json, host_sha256, open_held)
            except EmbeddedBindingRefused as error:
                if error.code not in (ALL_HELD_MESSAGES_MATCH_OBSERVED, MIXED_HELD_MESSAGE_OBSERVATIONS):
                    raise
                diagnostic = error.code
            for handle, original in ((root, root_id), (windows, windows_id), (system, system_id)):
                check_deadline()
                observed = _identity(api, handle, directory=True, volume_serial=volume_serial)
                _require(observed.file_id == original.file_id)
            _require(_volume_guid(api.system_volume()).casefold() == volume_name.casefold()
                     and api.volume_root_name(root).casefold() == volume_name.casefold()
                     and api.file_system(root) == "NTFS")
        check_deadline()
        if diagnostic is not None:
            raise EmbeddedBindingRefused(diagnostic) from None
        return receipt
    except EmbeddedBindingRefused:
        raise
    except Exception:
        raise CandidateRefused("native system file custody refused") from None


DWORD = C.c_uint32
BOOL = C.c_int32
USHORT = C.c_uint16
HANDLE = C.c_void_p
WCHAR_OUT = C.POINTER(C.c_wchar)
DWORD_OUT = C.POINTER(DWORD)


class _UnicodeString(C.Structure):
    _fields_ = [("length", USHORT), ("maximum", USHORT), ("buffer", WCHAR_OUT)]


class _ObjectAttributes(C.Structure):
    _fields_ = [("length", DWORD), ("root", HANDLE), ("name", C.POINTER(_UnicodeString)),
                ("attributes", DWORD), ("security", C.c_void_p), ("qos", C.c_void_p)]


class _IoStatus(C.Union):
    _fields_ = [("status", C.c_int32), ("pointer", C.c_void_p)]


class _IoStatusBlock(C.Structure):
    _fields_ = [("result", _IoStatus), ("information", C.c_size_t)]


class _StandardInfo(C.Structure):
    _fields_ = [("allocation_size", C.c_int64), ("end_of_file", C.c_int64), ("links", DWORD),
                ("delete_pending", C.c_uint8), ("directory", C.c_uint8)]


class _AttributeTag(C.Structure):
    _fields_ = [("attributes", DWORD), ("tag", DWORD)]


class _FileId(C.Structure):
    _fields_ = [("volume_serial", C.c_uint64), ("id", C.c_uint8 * 16)]


def _bind(dll, name, result, *arguments):
    function = getattr(dll, name)
    function.restype = result
    function.argtypes = arguments
    return function


class _Win32:
    def __init__(self):
        _require(os.name == "nt" and C.sizeof(HANDLE) == 8 and C.sizeof(C.c_wchar) == 2
                 and tuple(C.sizeof(item) for item in (_UnicodeString, _ObjectAttributes, _IoStatusBlock,
                                                     _StandardInfo, _AttributeTag, _FileId)) == (16, 48, 16, 24, 8, 24))
        kernel = C.WinDLL("kernel32.dll", use_last_error=True, winmode=LOAD_LIBRARY_SEARCH_SYSTEM32)
        native = C.WinDLL("ntdll.dll", winmode=LOAD_LIBRARY_SEARCH_SYSTEM32)
        self._nt_open = _bind(native, "NtCreateFile", C.c_int32, C.POINTER(HANDLE), DWORD,
                              C.POINTER(_ObjectAttributes), C.POINTER(_IoStatusBlock), C.POINTER(C.c_int64),
                              DWORD, DWORD, DWORD, DWORD, C.c_void_p, DWORD)
        self._current_process = _bind(kernel, "GetCurrentProcess", HANDLE)
        self._architecture = _bind(kernel, "IsWow64Process2", BOOL, HANDLE, C.POINTER(USHORT), C.POINTER(USHORT))
        self._system_directory = _bind(kernel, "GetSystemDirectoryW", DWORD, WCHAR_OUT, DWORD)
        self._drive_type = _bind(kernel, "GetDriveTypeW", DWORD, C.c_wchar_p)
        self._volume_name = _bind(kernel, "GetVolumeNameForVolumeMountPointW", BOOL, C.c_wchar_p, WCHAR_OUT, DWORD)
        self._by_handle_path = _bind(kernel, "GetFinalPathNameByHandleW", DWORD, HANDLE, WCHAR_OUT, DWORD, DWORD)
        self._volume_info = _bind(kernel, "GetVolumeInformationByHandleW", BOOL, HANDLE, WCHAR_OUT, DWORD,
                                  DWORD_OUT, DWORD_OUT, DWORD_OUT, WCHAR_OUT, DWORD)
        self._file_type = _bind(kernel, "GetFileType", DWORD, HANDLE)
        self._handle_flags = _bind(kernel, "GetHandleInformation", BOOL, HANDLE, DWORD_OUT)
        self._info = _bind(kernel, "GetFileInformationByHandleEx", BOOL, HANDLE, C.c_int32, C.c_void_p, DWORD)
        self._read = _bind(kernel, "ReadFile", BOOL, HANDLE, C.c_void_p, DWORD, DWORD_OUT, C.c_void_p)
        # The x64 ABI passes the 64-bit LARGE_INTEGER value as an integer.
        self._set_file_pointer = _bind(kernel, "SetFilePointerEx", BOOL, HANDLE,
                                       C.c_int64, C.POINTER(C.c_int64), DWORD)
        self._close = _bind(kernel, "CloseHandle", BOOL, HANDLE)

    def system_volume(self):
        process_machine, native_machine = USHORT(), USHORT()
        _require(self._architecture(self._current_process(), C.byref(process_machine), C.byref(native_machine))
                 and process_machine.value == 0 and native_machine.value == IMAGE_FILE_MACHINE_AMD64)
        directory = C.create_unicode_buffer(260)
        size = self._system_directory(directory, len(directory))
        _require(0 < size < len(directory) and directory.value.casefold() == SYSTEM_DIRECTORY.casefold()
                 and self._drive_type(SYSTEM_DRIVE) == DRIVE_FIXED)
        volume = C.create_unicode_buffer(64)
        _require(self._volume_name(SYSTEM_DRIVE, volume, len(volume)))
        return _volume_guid(volume.value)

    def open(self, parent, name, access, share, disposition, options):
        if parent is None:
            name = "\\??\\" + _volume_guid(name)[4:]
        else:
            _require(name in ("Windows", "System32", *ROLES))
        # A single final component is opened as-is. The caller verifies its
        # returned directory and reparse attributes before opening any child.
        name_buffer = C.create_unicode_buffer(name)
        length = len(name) * C.sizeof(C.c_wchar)
        string = _UnicodeString(length, C.sizeof(name_buffer), name_buffer)
        attrs = _ObjectAttributes(C.sizeof(_ObjectAttributes), parent, C.pointer(string), OBJ_CASE_INSENSITIVE, None, None)
        handle, iosb = HANDLE(), _IoStatusBlock()
        status = self._nt_open(C.byref(handle), access, C.byref(attrs), C.byref(iosb), None,
                               0, share, disposition, options, None, 0)
        valid = handle.value not in (None, HANDLE(-1).value)
        if status != 0 or iosb.result.status != 0 or iosb.information != FILE_OPENED or not valid:
            if valid:
                self.close(handle.value)
            raise CandidateRefused("native system file open refused")
        return handle.value

    def file_system(self, handle):
        name = C.create_unicode_buffer(32)
        _require(self._volume_info(handle, None, 0, None, None, None, name, len(name)))
        return name.value

    def volume_root_name(self, handle):
        name = C.create_unicode_buffer(64)
        size = self._by_handle_path(handle, name, len(name), VOLUME_NAME_GUID)
        _require(0 < size < len(name))
        return _volume_guid(name.value)

    def facts(self, handle):
        flags = DWORD()
        _require(self._handle_flags(handle, C.byref(flags)))
        file_type = self._file_type(handle)
        _require(file_type == FILE_TYPE_DISK)
        tag, standard, file_id = _AttributeTag(), _StandardInfo(), _FileId()
        for info_class, info in ((FILE_ATTRIBUTE_TAG_INFO, tag), (FILE_STANDARD_INFO, standard), (FILE_ID_INFO, file_id)):
            _require(self._info(handle, info_class, C.byref(info), C.sizeof(info)))
        _require(standard.directory in (0, 1) and standard.delete_pending in (0, 1) and standard.links > 0)
        return HandleFacts(HeldIdentity(file_id.volume_serial, bytes(file_id.id), standard.end_of_file),
                           tag.attributes, tag.tag, bool(standard.directory), bool(standard.delete_pending),
                           flags.value, file_type)

    def read(self, handle, size):
        buffer = C.create_string_buffer(size)
        count = DWORD()
        if not self._read(handle, buffer, size, C.byref(count), None):
            _require(C.get_last_error() == ERROR_HANDLE_EOF and count.value == 0)
            return b""
        _require(count.value <= size)
        return buffer.raw[:count.value]

    def seek(self, handle, offset):
        _require(type(offset) is int and 0 <= offset <= MAX_FILE_BYTES)
        position = C.c_int64(-1)
        _require(self._set_file_pointer(handle, offset, C.byref(position), FILE_BEGIN) and position.value == offset)
        return position.value

    def close(self, handle):
        _require(self._close(handle))
