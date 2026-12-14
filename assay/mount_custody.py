"""Read-only observer for the issuer's sealed release tmpfs.

The trusted issuer establishes the original mount and isolated ownership before
handoff. Procfs describes the calling thread's visible mount topology. This
observer cannot attest to aliases in other namespaces, prior mount operations,
or future privileged changes.
"""

import os
import re
import stat
import sys
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path


RELEASE_MOUNT = "/run/ledgerful-0550-release"
RELEASE_SOURCE = "ledgerful-0550-release"
PROC_THREAD = Path("/proc/thread-self")
_NUMBER = re.compile(r"[1-9][0-9]*")
_ESCAPED = re.compile(r"\\(040|011|012|134)")


class MountCustodyError(RuntimeError):
    """The service cannot establish the required release mount custody."""


def _mount_id(value):
    if type(value) not in (int, str) or not _NUMBER.fullmatch(str(value)):
        raise MountCustodyError("Expected a positive decimal mount ID")
    return int(value)


def _unescape(field):
    return _ESCAPED.sub(lambda match: chr(int(match[1], 8)), field)


@dataclass(frozen=True)
class Mount:
    mount_id: int
    parent_id: int
    device: tuple[int, int]
    root: str
    point: str
    options: frozenset[str]
    propagation: tuple[str, ...]
    filesystem: str
    source: str
    super_options: frozenset[str]


def parse_mountinfo(contents):
    mounts = {}
    for line in contents.split("\n"):
        if not line:
            continue
        left, separator, right = line.partition(" - ")
        fields = left.split(" ")
        filesystem = right.split(" ")
        if not separator or len(fields) < 6 or len(filesystem) != 3:
            raise MountCustodyError("Malformed mountinfo record")
        if not all(fields) or not all(filesystem):
            raise MountCustodyError("Empty mountinfo field")
        if not re.fullmatch(r"[0-9]+:[0-9]+", fields[2]):
            raise MountCustodyError("Malformed mountinfo device")
        major, minor = map(int, fields[2].split(":"))
        mount = Mount(
            _mount_id(fields[0]),
            _mount_id(fields[1]),
            (major, minor),
            _unescape(fields[3]),
            _unescape(fields[4]),
            frozenset(fields[5].split(",")),
            tuple(fields[6:]),
            filesystem[0],
            _unescape(filesystem[1]),
            frozenset(filesystem[2].split(",")),
        )
        if mount.mount_id in mounts:
            raise MountCustodyError("Duplicate mountinfo ID")
        mounts[mount.mount_id] = mount
    return mounts


def parse_fd_mount_id(contents):
    ids = []
    for line in contents.splitlines():
        key, separator, value = line.partition(":")
        if separator and key == "mnt_id":
            ids.append(_mount_id(value.strip()))
    if len(ids) != 1:
        raise MountCustodyError("Expected one fdinfo mount ID")
    return ids[0]


def _read_proc(path):
    return (PROC_THREAD / path).read_text(encoding="utf-8", errors="surrogateescape")


def _fd_mount_id(fd):
    return parse_fd_mount_id(_read_proc(f"fdinfo/{fd}"))


def _open_release_name():
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    parent, name = RELEASE_MOUNT.rsplit("/", 1)
    parent_fd = os.open(parent, flags)
    try:
        return os.open(name, flags, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)


def _read_only(options):
    return "ro" in options and "rw" not in options


def verify_mountinfo(mounts, expected_mount_id, device):
    mount = mounts.get(expected_mount_id)
    if mount is None or mount.device != device:
        raise MountCustodyError("Original mount ID and device are absent from mountinfo")
    if (mount.root, mount.point, mount.filesystem, mount.source) != (
        "/", RELEASE_MOUNT, "tmpfs", RELEASE_SOURCE
    ):
        raise MountCustodyError("Unexpected release tmpfs root, target, type or source")

    parent = mounts.get(mount.parent_id)
    if (
        mount.propagation
        or parent is None
        or parent.propagation
        or not RELEASE_MOUNT.startswith(parent.point.rstrip("/") + "/")
    ):
        raise MountCustodyError("Release mount and its parent must be private")
    if not _read_only(mount.options) or not _read_only(mount.super_options):
        raise MountCustodyError("Release mount and its superblock must both be read-only")
    if "noexec" in mount.options or "noexec" in mount.super_options:
        raise MountCustodyError("Release mount must permit execution")
    if not {"nodev", "nosuid"} <= mount.options:
        raise MountCustodyError("Release mount must be nodev and nosuid")

    for other in mounts.values():
        if other.mount_id == mount.mount_id:
            continue
        if other.point == RELEASE_MOUNT or other.point.startswith(RELEASE_MOUNT + "/"):
            raise MountCustodyError("Unexpected mount at or beneath the release directory")
        if other.device == device and (
            not _read_only(other.options) or not _read_only(other.super_options)
        ):
            raise MountCustodyError("Same release filesystem has a writable mount alias")


@dataclass(frozen=True)
class ReleaseMount:
    fd: int
    expected_mount_id: int

    def verify(self):
        """Recheck the pinned descriptor and a fresh lookup of the fixed name."""
        try:
            named_fd = _open_release_name()
            try:
                if _fd_mount_id(self.fd) != self.expected_mount_id:
                    raise MountCustodyError("Held descriptor is on the wrong mount")
                if _fd_mount_id(named_fd) != self.expected_mount_id:
                    raise MountCustodyError("Release name resolves to the wrong mount")

                held = os.fstat(self.fd)
                named = os.fstat(named_fd)
                if (
                    not stat.S_ISDIR(held.st_mode)
                    or (held.st_dev, held.st_ino) != (named.st_dev, named.st_ino)
                    or (held.st_uid, held.st_gid) != (0, 0)
                    or held.st_mode & 0o022
                ):
                    raise MountCustodyError("Held descriptor is not the protected release root")
                device = (os.major(held.st_dev), os.minor(held.st_dev))
                verify_mountinfo(
                    parse_mountinfo(_read_proc("mountinfo")), self.expected_mount_id, device
                )
            finally:
                os.close(named_fd)
        except (OSError, ValueError) as exc:
            raise MountCustodyError("Could not observe protected release mount custody") from exc


@contextmanager
def open_release_mount(expected_mount_id, *, original_fd=None):
    """Hold the verified root fd until the caller has finished using the mount.

    The issuer may pass its pinned root fd as original_fd. Otherwise the issuer
    must keep the original alive through acquisition at the fixed name because
    the legacy numeric mount ID may be reused after unmount.
    """
    if sys.platform != "linux":
        raise MountCustodyError("Release mount custody requires Linux")
    expected_mount_id = _mount_id(expected_mount_id)
    try:
        fd = _open_release_name() if original_fd is None else os.dup(original_fd)
    except (OSError, ValueError) as exc:
        raise MountCustodyError("Could not acquire the protected release root") from exc
    try:
        mount = ReleaseMount(fd, expected_mount_id)
        mount.verify()
        yield mount
    finally:
        os.close(fd)
