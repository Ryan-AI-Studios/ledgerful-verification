"""Read-only public Ubuntu runtime byte observations."""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from urllib.request import urlopen


_PACKAGE_URL = ("https://ppa.launchpadcontent.net/git-core/ppa/ubuntu/pool/main/g/git/"
                "git_2.56.1-0ppa1~ubuntu24.04.1_amd64.deb")
_PACKAGE_SIZE = 7_786_016
_PACKAGE_SHA256 = "393c26f55ca46ac58b8bdc193f254c0922ea690a98ebe96b3811295f7a10d754"
_GIT_SIZE = 4_640_384
_GIT_SHA256 = "08ca4d2ee4d8915e86f1faaa52603752507c57af1d16d451dec9992bc9b6d801"
_EXPECTED_IMAGE = "20261129.29.1"
_SYSTEM = Path("/usr/lib/x86_64-linux-gnu")
_RUNTIME = {
    "python": Path("/usr/bin/python3.12"),
    "loader": Path("/lib64/ld-linux-x86-64.so.2"),
    "libc.so.6": _SYSTEM / "libc.so.6",
    "libexpat.so.1": _SYSTEM / "libexpat.so.1",
    "libm.so.6": _SYSTEM / "libm.so.6",
    "libpcre2-8.so.0": _SYSTEM / "libpcre2-8.so.0",
    "libz.so.1": _SYSTEM / "libz.so.1",
}


def _archive_member(archive):
    if not archive.startswith(b"!<arch>\n"):
        raise ValueError("archive header")
    offset = 8
    candidate = None
    while offset < len(archive):
        header = archive[offset:offset + 60]
        if len(header) != 60 or header[58:] != bytes((96, 10)):
            raise ValueError("member header")
        size = int(header[48:58])
        name = header[:16].rstrip().rstrip(b"/")
        offset += 60
        end = offset + size
        if size < 0 or end > len(archive):
            raise ValueError("member length")
        if name == b"data.tar.zst":
            if candidate is not None:
                raise ValueError("duplicate data")
            candidate = archive[offset:end]
        offset = end + size % 2
    if candidate is None or offset != len(archive):
        raise ValueError("missing data")
    return candidate


def _vendor_git():
    with urlopen(_PACKAGE_URL, timeout=12) as response:
        if response.geturl() != _PACKAGE_URL:
            raise ValueError("package origin")
        archive = response.read(_PACKAGE_SIZE + 1)
    if len(archive) != _PACKAGE_SIZE or sha256(archive).hexdigest() != _PACKAGE_SHA256:
        raise ValueError("package digest")
    result = subprocess.run(
        ["/usr/bin/tar", "--zstd", "-xOf", "-", "./usr/bin/git"],
        input=_archive_member(archive), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"}, timeout=12, check=True,
    )
    if (result.stderr or len(result.stdout) != _GIT_SIZE
            or sha256(result.stdout).hexdigest() != _GIT_SHA256):
        raise ValueError("member digest")


def _root_controlled(info):
    return info.st_uid == 0 and not info.st_mode & 0o022


def _read_elf(path):
    # Root-controlled aliases such as /lib64 are permitted. Verify both
    # the visible chain and the canonical installed target's ancestors.
    canonical = path.resolve(strict=True)
    for parent in set(path.parents) | set(canonical.parents):
        target = parent.stat()
        if parent.lstat().st_uid != 0 or not _root_controlled(target):
            raise ValueError("directory ownership")
        if not stat.S_ISDIR(target.st_mode):
            raise ValueError("directory type")
    if path.lstat().st_uid != 0:
        raise ValueError("entry ownership")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    with open(canonical, "rb", opener=lambda name, _: os.open(name, flags)) as stream:
        before = os.fstat(stream.fileno())
        if (not _root_controlled(before) or not stat.S_ISREG(before.st_mode)
                or not 0 < before.st_size <= 32 * 1024 * 1024):
            raise ValueError("file ownership or size")
        header = stream.read(20)
        if header[:6] != b"\x7fELF\x02\x01" or header[18:20] != b"\x3e\x00":
            raise ValueError("expected amd64 ELF")
        stream.seek(0)
        raw = stream.read(before.st_size + 1)
        if len(raw) != before.st_size:
            raise ValueError("file length changed")
        digest = sha256(raw).hexdigest()
        after = os.fstat(stream.fileno())
        if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise ValueError("file changed")
    if not os.path.samestat(before, canonical.stat()) or path.resolve(strict=True) != canonical:
        raise ValueError("path changed")
    return {"bytes": before.st_size, "sha256": digest}


def _runtime_report():
    if (sys.platform != "linux" or os.geteuid() == 0
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
            or os.environ.get("RUNNER_OS") != "Linux"
            or os.environ.get("RUNNER_ARCH") != "X64"
            or os.environ.get("ImageOS") != "ubuntu24"):
        raise ValueError("unexpected runner")
    image = os.environ.get("ImageVersion", "")
    if not re.fullmatch(r"[0-9]{8}\.[0-9]{1,4}\.[0-9]{1,4}", image):
        image = None
    _vendor_git()
    runtime = {name: _read_elf(path) for name, path in _RUNTIME.items()}
    git = _read_elf(Path("/usr/bin/git"))
    return {
        "schema": "ubuntu-runtime-readback-v1",
        "image_version": image,
        "expected_image_version": _EXPECTED_IMAGE,
        "image_status": ("unknown" if image is None else
                         "match" if image == _EXPECTED_IMAGE else "different"),
        "git_vendor_package_verified": True,
        "git_installed_matches_vendor": git == {"bytes": _GIT_SIZE, "sha256": _GIT_SHA256},
        "git_installed": git,
        "protected_runtime": runtime,
    }


if __name__ == "__main__":
    try:
        print(json.dumps(_runtime_report(), sort_keys=True, separators=(",", ":")))
    except (OSError, ValueError, subprocess.SubprocessError):
        print('{"schema":"ubuntu-runtime-readback-v1","status":"readback-failed"}')
        raise SystemExit(1) from None
