"""Read BLAKE3 over the exact bytes of one closed generated index."""
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import Callable

MAX_INDEX = 32 * 1024 * 1024
ASSET_NAME = "b3sum_linux_x64_bin"
ASSET_SIZE = 1580472
ASSET_SHA256 = "485254ddd11d29ec6c395f71e022f4a481e73868f531accb5f92391994503305"
VERSION = b"b3sum 1.8.9\n"
KNOWN_ANSWERS = (
    (b"", "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"),
    (b"abc", "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"),
)


class ReadbackError(ValueError):
    """The pinned executable did not establish this byte digest."""


@dataclass(frozen=True)
class Blake3Readback:
    size: int
    physical_sha256: str
    blake3: str
    tool_sha256: str


def _linux_x64():
    return sys.platform == "linux" and os.uname().machine == "x86_64"


def _regular(info):
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == ASSET_SIZE


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns, info.st_mtime_ns, info.st_mode)


def _inspect(tool):
    if not tool.is_absolute() or tool.name != ASSET_NAME or tool.resolve(strict=True) != tool:
        raise ReadbackError("b3sum requires the absolute canonical Linux asset path")
    path_before = tool.lstat()
    if not _regular(path_before):
        raise ReadbackError("b3sum is not the pinned regular asset size or has extra links")
    # The Linux call uses the no-follow and nonblocking flags. The fallbacks
    # allow this inspector to be exercised with small stand-in files in tests.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(tool, flags), "rb") as stream:
        before = os.fstat(stream.fileno())
        if not _regular(before) or _identity(before)[:3] != _identity(path_before)[:3]:
            raise ReadbackError("b3sum descriptor differs from its canonical path")
        raw = stream.read(ASSET_SIZE + 1)
        if len(raw) != ASSET_SIZE or sha256(raw).hexdigest() != ASSET_SHA256:
            raise ReadbackError("b3sum official asset bytes differ")
        if _identity(os.fstat(stream.fileno())) != _identity(before):
            raise ReadbackError("b3sum descriptor changed while reading")
    if _identity(tool.lstat()) != _identity(path_before):
        raise ReadbackError("b3sum path changed while reading")
    return _identity(path_before)


def _command(tool, argv, stdin, timeout):
    result = subprocess.run(
        (str(tool), *argv), cwd=tool.parent, env={"LC_ALL": "C"}, input=stdin,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, close_fds=True,
        shell=False, check=False,
    )
    if (type(result.returncode) is not int or result.returncode != 0
            or type(result.stdout) is not bytes or type(result.stderr) is not bytes or result.stderr):
        raise ReadbackError("b3sum did not exit cleanly")
    return result.stdout


def _hash(tool, raw):
    stdout = _command(tool, ("--no-names", "-"), raw, 20)
    if re.fullmatch(rb"[0-9a-f]{64}\n", stdout) is None:
        raise ReadbackError("b3sum stdout differs from the exact digest format")
    return stdout[:-1].decode("ascii")


def read_index_blake3(
    raw: bytes, *, tool: Path, protected_checkpoint: Callable[[Path], bool],
) -> Blake3Readback:
    """Read bytes with the pinned tool while an independent owner guards its path."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_INDEX:
        raise ReadbackError("generated index bytes outside supported bounds")
    if not _linux_x64():
        raise ReadbackError("b3sum readback requires Linux x86-64")
    if not isinstance(tool, Path) or not callable(protected_checkpoint):
        raise ReadbackError("b3sum readback requires a protected tool and checkpoint")

    def guard():
        if protected_checkpoint(tool) is not True:
            raise ReadbackError("independent b3sum tool custody check failed")

    try:
        guard()
        initial = _inspect(tool)
        try:
            if _command(tool, ("--version",), b"", 10) != VERSION:
                raise ReadbackError("b3sum official version differs")
            for data, expected in KNOWN_ANSWERS:
                if _hash(tool, data) != expected:
                    raise ReadbackError("b3sum known-answer check failed")
            digest = _hash(tool, raw)
        finally:
            guard()
            if _inspect(tool) != initial:
                raise ReadbackError("b3sum tool identity changed during readback")
    except (OSError, subprocess.SubprocessError) as error:
        raise ReadbackError("b3sum protected readback failed") from error
    return Blake3Readback(len(raw), sha256(raw).hexdigest(), digest, ASSET_SHA256)
