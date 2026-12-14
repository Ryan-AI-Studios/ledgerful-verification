"""Provision the one pinned public v0.2.20 indexer on the issuer's fresh mount."""
from contextlib import ExitStack
from dataclasses import dataclass
import gzip
from hashlib import sha256
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys
import tarfile

from protected_index_staging import INDEXER_PATH, RELEASE_PARTS, RELEASE_ROOT, _mount_id


CUSTODY = Path(__file__).resolve().parents[1] / "0549-public-v020-indexer-input-custody/release-custody.json"
CUSTODY_SHA256 = "098f69fb51323b193d4617259f808a0ac0317ae991cd30577d1b59c23d7d2c74"
CHUNK = 1024 * 1024
TAR_LIMIT = 128 * CHUNK
# The pinned v0.2.20 Linux x86-64 archive has 161 tar members.
MAX_MEMBERS = 161
MAX_BUNDLE = 4 * CHUNK
TEMP_NAME = ".ledgerful-provisioning"


class Refusal(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Refusal(message)


@dataclass(frozen=True)
class VerifiedProvenance:
    """Normalized evidence supplied by the issuer's independent provider verifier."""

    asset_name: str
    asset_id: int
    subject_sha256: str
    bundle_sha256: str
    source_commit: str
    source_ref: str
    certificate_identity: str
    oidc_issuer: str
    runner_environment: str
    build_invocation: str
    build_job_id: int
    release_run_id: int
    release_completed_attempt: int


@dataclass(frozen=True)
class Provisioned:
    path: Path
    archive_sha256: str
    executable_sha256: str
    device: int
    inode: int
    mount_id: int


def _custody():
    with CUSTODY.open("rb") as source:
        raw = source.read(128 * 1024 + 1)
    require(len(raw) <= 128 * 1024 and sha256(raw).hexdigest() == CUSTODY_SHA256,
            "retained release custody manifest differs")
    custody = json.loads(raw)
    return custody, custody["targets"]["linux-x86_64"]


def _verify_provenance(record, bundle, custody, target):
    expected = VerifiedProvenance(
        target["asset"], target["asset_id"], target["archive_sha256"], target["bundle_sha256"],
        custody["source_commit"], custody["source_ref"], custody["signer_certificate_identity"],
        custody["oidc_issuer"], custody["runner_environment"], target["attested_build_invocation"],
        target["provider_build_job_id"], custody["provider_release_run_id"],
        custody["provider_release_completed_attempt"],
    )
    require(type(record) is VerifiedProvenance and record == expected
            and type(bundle) is bytes and 0 < len(bundle) <= MAX_BUNDLE
            and sha256(bundle).hexdigest() == expected.bundle_sha256,
            "verified provenance or retained bundle differs from public Linux release custody")


def _file_stamp(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_uid,
            info.st_gid, info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)


class _Archive(io.RawIOBase):
    """Bounded positional reads of the issuer-held original descriptor."""

    def __init__(self, fd, size):
        super().__init__()
        self.fd = fd
        self.size = size
        self.position = 0

    def readable(self):
        return True

    def readinto(self, output):
        count = min(len(output), self.size - self.position, CHUNK)
        if not count:
            return 0
        raw = os.pread(self.fd, count, self.position)
        require(raw, "public archive shortened during read")
        output[:len(raw)] = raw
        self.position += len(raw)
        return len(raw)


class _BoundedTar:
    """Count inflated bytes, including skipped members and metadata."""

    def __init__(self, source):
        self.source = source
        self.count = 0

    def read(self, count):
        require(type(count) is int and count >= 0 and count <= TAR_LIMIT - self.count,
                "inflated archive exceeds its fixed bounds")
        raw = self.source.read(count)
        self.count += len(raw)
        return raw


def _hash(source):
    result = sha256()
    while data := source.read(CHUNK):
        result.update(data)
    return result.hexdigest()


def _stream_member(source, target, destination):
    found = False
    expected = target["executable_member"]
    seen = set()
    with gzip.GzipFile(fileobj=source, mode="rb") as inflated:
        bounded = _BoundedTar(inflated)
        with tarfile.open(fileobj=bounded, mode="r|") as archive:
            for member in archive:
                name = PurePosixPath(member.name)
                require(len(seen) < MAX_MEMBERS and not name.is_absolute() and ".." not in name.parts
                        and str(name) == member.name and member.name not in seen,
                        "archive name, duplicate or member bound differs")
                seen.add(member.name)
                require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE)
                        and not member.issparse() and not member.linkname,
                        "release archive contains a linked, sparse or special member")
                if member.name != expected:
                    continue
                require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                        and member.size == target["executable_bytes"],
                        "exact release member type or size differs")
                digest = sha256()
                remaining = member.size
                with archive.extractfile(member) as executable:
                    while remaining:
                        data = executable.read(min(CHUNK, remaining))
                        require(data, "exact release member shortened during read")
                        require(destination.write(data) == len(data), "short release staging write")
                        digest.update(data)
                        remaining -= len(data)
                require(digest.hexdigest() == target["executable_sha256"], "release executable SHA-256 differs")
                found = True
        # Complete gzip verification, including the trailer, even when tar
        # stops reading after end-of-archive padding.
        while bounded.read(min(CHUNK, max(1, TAR_LIMIT - bounded.count))):
            pass
    require(found, "expected public Linux executable is absent")


def _open_dir(stack, name, *, parent=None):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(name, flags, dir_fd=parent)
    stack.callback(os.close, fd)
    return fd


def _check_dir(fd, mount):
    info = os.fstat(fd)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
            and not info.st_mode & 0o022 and _mount_id(fd) == mount,
            "release staging directory identity or protection differs")
    return info


def _publish_member(directory, archive_fd, archive_stamp, target):
    require(not os.listdir(directory), "fixed release destination is occupied")
    fd = os.open(TEMP_NAME, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as output:
        try:
            with io.BufferedReader(_Archive(archive_fd, target["archive_bytes"])) as original:
                _stream_member(original, target, output)
            require(_file_stamp(os.fstat(archive_fd)) == archive_stamp
                    and not os.pread(archive_fd, 1, target["archive_bytes"]),
                    "public archive changed during staging")
            output.flush()
            os.fchmod(output.fileno(), 0o555)
            os.fsync(output.fileno())
            installed = os.fstat(output.fileno())
            require(stat.S_ISREG(installed.st_mode) and installed.st_uid == installed.st_gid == 0
                    and installed.st_nlink == 1 and installed.st_size == target["executable_bytes"],
                    "staged release executable is not a protected regular file")
            os.link(TEMP_NAME, RELEASE_PARTS[-1], src_dir_fd=directory, dst_dir_fd=directory,
                    follow_symlinks=False)
        finally:
            os.unlink(TEMP_NAME, dir_fd=directory)
        current = os.stat(RELEASE_PARTS[-1], dir_fd=directory, follow_symlinks=False)
        require(os.path.samestat(installed, current) and current.st_nlink == 1
                and stat.S_IMODE(current.st_mode) == 0o555
                and set(os.listdir(directory)) == {RELEASE_PARTS[-1]},
                "published release executable identity or name roster differs")
        os.fsync(directory)
        return current


def provision_release(*, archive_fd, release_anchor_fd, provenance, retained_bundle):
    """Verify and publish the one public input on the issuer's writable staging mount.

    Both descriptors are borrowed. Only call before starting the service and
    before admitting any dropped worker. The issuer must make the original
    mount read-only and executable before handing its anchor to the stager.
    """
    require(sys.platform == "linux" and os.geteuid() == 0, "release provisioning requires the Linux issuer")
    require(all(type(fd) is int and fd > 2 for fd in (archive_fd, release_anchor_fd))
            and archive_fd != release_anchor_fd, "invalid issuer-held input descriptors")
    custody, target = _custody()
    _verify_provenance(provenance, retained_bundle, custody, target)
    archive = os.fstat(archive_fd)
    archive_stamp = _file_stamp(archive)
    require(stat.S_ISREG(archive.st_mode) and archive.st_uid == 0 and archive.st_nlink == 1
            and not archive.st_mode & 0o022 and archive.st_size == target["archive_bytes"],
            "public release archive is not the expected held regular input")
    with io.BufferedReader(_Archive(archive_fd, target["archive_bytes"])) as original:
        require(_hash(original) == target["archive_sha256"] and not os.pread(archive_fd, 1, archive.st_size)
                and _file_stamp(os.fstat(archive_fd)) == archive_stamp, "public release archive bytes differ")

    with ExitStack() as stack:
        parent = _open_dir(stack, RELEASE_ROOT.parent)
        root = _open_dir(stack, RELEASE_ROOT.name, parent=parent)
        mount = _mount_id(release_anchor_fd)
        root_info = _check_dir(root, mount)
        flags = os.fstatvfs(root).f_flag
        require(mount != _mount_id(parent) and os.path.samestat(root_info, os.fstat(release_anchor_fd))
                and stat.S_IMODE(root_info.st_mode) == 0o755
                and not flags & (os.ST_RDONLY | os.ST_NOEXEC) and not os.listdir(root),
                "issuer release anchor is not the fresh writable executable mount")
        directories = [root]
        for name in RELEASE_PARTS[:-1]:
            os.mkdir(name, mode=0o700, dir_fd=directories[-1])
            directory = _open_dir(stack, name, parent=directories[-1])
            _check_dir(directory, mount)
            os.fchmod(directory, 0o755)
            directories.append(directory)
        result = _publish_member(directories[-1], archive_fd, archive_stamp, target)
        for directory, name in zip(directories, RELEASE_PARTS, strict=True):
            require(os.listdir(directory) == [name], "release staging roster differs after publication")
        for ancestor, directory, name in zip(directories[:-1], directories[1:], RELEASE_PARTS[:-1], strict=True):
            named = _open_dir(stack, name, parent=ancestor)
            require(os.path.samestat(_check_dir(named, mount), _check_dir(directory, mount)),
                    "named release staging directory changed")
        for directory in reversed(directories):
            os.fsync(directory)
        named_root = _open_dir(stack, RELEASE_ROOT.name, parent=parent)
        require(os.path.samestat(_check_dir(named_root, mount), root_info),
                "named release mount changed during publication")
    return Provisioned(INDEXER_PATH, target["archive_sha256"], target["executable_sha256"],
                       result.st_dev, result.st_ino, mount)
