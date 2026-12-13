"""Materialize and remove only the fixed generated checkout roots."""

from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import sys
from tempfile import mkdtemp
import time
from types import ModuleType


_IMAGE = "20261129.29.1"
_GIT = Path("/usr/bin/git")
_PYTHON = Path("/usr/bin/python3.12")
_LIB = Path("/usr/lib/x86_64-linux-gnu")
_RUNTIME = {
    _GIT: (4640384, "08ca4d2ee4d8915e86f1faaa52603752507c57af1d16d451dec9992bc9b6d801"),
    _PYTHON: (8020928, "e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f"),
    Path("/lib64/ld-linux-x86-64.so.2"): (
        236616, "5fc0940888e9d2e1a00e66d6b1a559c36364ee867683652e1074fa576952cc3f",
    ),
    _LIB / "libc.so.6": (2129424, "755a371e86cc9f564ab54f66140747700fb0a103f698f659f2060f707897e09a"),
    _LIB / "libexpat.so.1": (190728, "072ae554df205fdea5da6491ad04d431253b6c311610a039a9293e8c3c50f717"),
    _LIB / "libm.so.6": (952616, "5dcc4d25466e29ca390ed6fabb371c69b65dff6fa4e91c34561057a020d6994a"),
    _LIB / "libpcre2-8.so.0": (625344, "6075a70c30fd7216b9214ae50f2def0ce835092b034088ed9bd64c6a376c740f"),
    _LIB / "libz.so.1": (113000, "f61677c7bdb7c2aa2a243ea781bfd16afcb361cede7b4ef76127a9d8eb9a5242"),
}
_SOURCES = {
    "material_custody.py": (6295, "973f55247604cc5e851b7b8adcb644ec656ca3e6d57f94fc861d27c0f7028538"),
    "generated_checkouts.py": (11990, "766ef2090df5f56545543f0dacd9be7b88760244fad0b3e5ece99275fe7cb808"),
    "inputs/Cargo.lock": (82, "06bbab8b87ccdf7bfd0054aebf33b6756535df1020e23600a5e662806b196b96"),
    "inputs/cleared-comment.bundle": (1502, "f30ce1448a26cf7b402323e68d766e59441ba181a89d23a3d739514fb65e5fa3"),
    "inputs/uncertain-include.bundle": (1552, "9e55fc179883990ead9191c1f3677d310fca9f81abe7e46e278e0eed8ed9ba68"),
    "inputs/fixtures.zip": (6668, "05160627aa39c199d59949aa66635074956de146b1a76940e1047e537c910ea4"),
    "inputs/git-identities.json": (711, "b84ddaf57dcd3beda3f333804f4c83faeac7cfe37fc4b7e9a0db0746df238f38"),
    "inputs/manifest.json": (3964, "20546ac8b0f6dbbd9412547aea8eb3959694f53ac87a1c4e3995a7cf8a8a09f4"),
}
_ARMS = ("cleared-comment", "uncertain-include")
_GIT_VERSION = "git version 2.56.1"
_SCHEMA = "generated-linux-checkout-assay-v1"


def _require(condition):
    if not condition:
        raise RuntimeError("fixed generated checkout assay gate failed")


def _pinned_file(path, pin, owner):
    size, digest = pin
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    with open(path, "rb", opener=lambda name, _: os.open(name, flags)) as stream:
        before = os.fstat(stream.fileno())
        _require(stat.S_ISREG(before.st_mode) and before.st_uid == owner
                 and not before.st_mode & 0o022 and before.st_size == size)
        body = stream.read(size + 1)
        after = os.fstat(stream.fileno())
    _require((before.st_size, before.st_mtime_ns, before.st_ctime_ns)
             == (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
             and os.path.samestat(before, path.lstat())
             and len(body) == size and sha256(body).hexdigest() == digest)
    return body


def _verify_runtime():
    _require(sys.platform == "linux" and os.geteuid() > 0
             and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
             and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
             and os.environ.get("RUNNER_OS") == "Linux"
             and os.environ.get("RUNNER_ARCH") == "X64"
             and os.environ.get("ImageOS") == "ubuntu24"
             and os.environ.get("ImageVersion") == _IMAGE
             and os.path.samefile("/proc/self/exe", _PYTHON))
    for path, pin in _RUNTIME.items():
        canonical = path.resolve(strict=True)
        for directory in set(path.parents) | set(canonical.parents):
            info = directory.stat()
            _require(directory.lstat().st_uid == 0 and info.st_uid == 0
                     and stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022)
        _require(path.lstat().st_uid == 0)
        raw = _pinned_file(canonical, pin, 0)
        _require(raw[:6] == b"\x7fELF\x02\x01" and raw[18:20] == b"\x3e\x00"
                 and path.resolve(strict=True) == canonical)


def _read_sources(stage):
    for directory in (stage, stage / "inputs"):
        info = directory.lstat()
        _require(directory.resolve(strict=True) == directory
                 and stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                 and not info.st_mode & 0o022)
    _require({item.name for item in (stage / "inputs").iterdir()} ==
             {Path(name).name for name in _SOURCES if name.startswith("inputs/")})
    return {name: _pinned_file(stage / name, pin, os.geteuid()) for name, pin in _SOURCES.items()}


def _load_checkout(stage, sources):
    names = ("material_custody", "generated_checkouts")
    _require(all(name not in sys.modules for name in names))
    for name in names:
        filename = name + ".py"
        module = ModuleType(name)
        module.__file__ = str(stage / filename)
        sys.modules[name] = module
        exec(compile(sources[filename], module.__file__, "exec"), module.__dict__)
    return sys.modules["generated_checkouts"]


def _check_roots(roots, parent):
    _require(tuple(pair.arm for pair in roots) == _ARMS)
    scratch = roots[0].evaluation.parent
    _require(scratch.parent == parent and scratch.name.startswith("0549-generated-")
             and scratch.resolve(strict=True) == scratch)
    for pair in roots:
        _require(pair.evaluation == scratch / (pair.arm + "-evaluation")
                 and pair.listing == scratch / (pair.arm + "-listing"))


def _materialize(checkout, cutoff):
    anchor = Path(os.environ["RUNNER_TEMP"])
    info = anchor.lstat()
    _require(anchor.is_absolute() and anchor.resolve(strict=True) == anchor
             and stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
             and not info.st_mode & 0o022)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    anchor_fd = os.open(anchor, flags)
    try:
        _require(os.path.samestat(info, os.fstat(anchor_fd)))
        parent = Path(mkdtemp(prefix="generated-checkout-assay-", dir=anchor))
        parent_fd = os.open(parent.name, flags, dir_fd=anchor_fd)
        try:
            parent_info = os.fstat(parent_fd)
            _require(os.path.samestat(parent_info, parent.lstat())
                     and parent_info.st_uid == os.geteuid()
                     and stat.S_IMODE(parent_info.st_mode) == 0o700)
            pin = checkout.GitPin(_GIT, _RUNTIME[_GIT][1], _GIT_VERSION)
            with checkout.prepare_checkouts(parent, git_pin=pin) as checkouts:
                _check_roots(checkouts.roots, parent)
                checkouts.checkpoint()
            _require(time.monotonic() < cutoff
                     and os.path.samestat(parent_info, parent.lstat())
                     and os.path.samestat(info, anchor.lstat()))
            with os.scandir(parent_fd) as entries:
                _require(next(entries, None) is None)
            os.rmdir(parent.name, dir_fd=anchor_fd)
            try:
                os.stat(parent.name, dir_fd=anchor_fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                _require(False)
        finally:
            os.close(parent_fd)
    finally:
        os.close(anchor_fd)


def _run():
    deadline = time.monotonic() + 145
    _require(len(sys.argv) == 1)
    stage = Path(__file__).absolute().parent
    _verify_runtime()
    sources = _read_sources(stage)
    _materialize(_load_checkout(stage, sources), deadline)
    _verify_runtime()
    _require(_read_sources(stage) == sources and time.monotonic() < deadline)
    return {
        "schema": _SCHEMA, "scope": "generated-materialization-and-cleanup",
        "image_version": _IMAGE, "git_version": _GIT_VERSION,
        "evaluation_roots": 2, "listing_roots": 2,
        "checkpoints": "passed", "cleanup": "verified",
    }


if __name__ == "__main__":
    try:
        print(json.dumps(_run(), sort_keys=True, separators=(",", ":")))
    except Exception:
        print('{"schema":"generated-linux-checkout-assay-v1","status":"failed"}')
        raise SystemExit(1) from None
