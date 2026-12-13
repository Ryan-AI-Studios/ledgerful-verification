"""Private, fixed Linux generated-checkout worker body."""

from hashlib import sha256
from pathlib import Path
from types import ModuleType
import os
import stat
import sys


_STAGE = Path("/run/ledgerful-0549-code/checkout")
_BOOTSTRAP = _STAGE / "fixed_linux_checkout_worker.py"
_GIT = Path("/usr/bin/git")
_GIT_SHA256 = "08ca4d2ee4d8915e86f1faaa52603752507c57af1d16d451dec9992bc9b6d801"
_GIT_SIZE = 4_640_384
_GIT_VERSION = "git version 2.56.1"
_SLOT = 9
_ARMS = ("cleared-comment", "uncertain-include")
_COMPLETED = b"ledgerful-0549-checkouts-complete-v1\n"

# Ordered imports from the exact assembly sources and the reconstructed
# supervised checkout patch postimage. These modules are private to this exec.
_MODULES = (
    ("material_custody", 6295, "973f55247604cc5e851b7b8adcb644ec656ca3e6d57f94fc861d27c0f7028538"),
    ("generated_checkouts", 15163, "9b6b9af2e31081029f71ee4dcf5c16ab46035ecc2670155b7be148ff77542d5a"),
    ("linux_checkout_settlement", 4129, "9ebc71cdb7cc7f4a913181b90cef2268532728832c9890e4663953a1fd047cc4"),
    ("linux_native_supervisor", 12188, "3b9b9ca74e9df172abbebb50ee23cf0066513d5a84dd36de128c692fd68de2b8"),
    ("linux_workspace_handoff", 6921, "05b02ca3d2110d0b1130b9ffaec0908b5bcdc0d2e584cfa81965db6c089f67fb"),
    ("linux_supervisor_wiring", 5225, "99f8410d55533cf5710b2b77de0fae3306f8cbd1823b05a60c2367559af1dfa6"),
)
_DATA = (
    ("linux_inventory_boundary.py", 17132, "958b49227c6f758f139bb0cd160373cfc6465e70e49c2e08e49c744a65c73cc4"),
    ("inputs/Cargo.lock", 82, "06bbab8b87ccdf7bfd0054aebf33b6756535df1020e23600a5e662806b196b96"),
    ("inputs/cleared-comment.bundle", 1502, "f30ce1448a26cf7b402323e68d766e59441ba181a89d23a3d739514fb65e5fa3"),
    ("inputs/uncertain-include.bundle", 1552, "9e55fc179883990ead9191c1f3677d310fca9f81abe7e46e278e0eed8ed9ba68"),
    ("inputs/fixtures.zip", 6668, "05160627aa39c199d59949aa66635074956de146b1a76940e1047e537c910ea4"),
    ("inputs/git-identities.json", 711, "b84ddaf57dcd3beda3f333804f4c83faeac7cfe37fc4b7e9a0db0746df238f38"),
    ("inputs/manifest.json", 3964, "20546ac8b0f6dbbd9412547aea8eb3959694f53ac87a1c4e3995a7cf8a8a09f4"),
)


class _BootstrapError(RuntimeError):
    pass


def _require_protected_directory(directory):
    for path in (directory, *directory.parents):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise _BootstrapError("fixed 0549 source or tool directory is not protected")


def _read_pinned(path, size, digest, *, executable=False):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with open(path, "rb", opener=lambda name, _: os.open(name, flags)) as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                or info.st_size != size or info.st_nlink != 1
                or (executable and not info.st_mode & 0o001)):
            raise _BootstrapError("fixed 0549 source or tool file is not protected")
        raw = stream.read(size + 1)
    if len(raw) != size or sha256(raw).hexdigest() != digest:
        raise _BootstrapError("fixed 0549 source or tool bytes differ from the pin")
    return raw


def _verified_sources():
    _require_protected_directory(_STAGE / "inputs")
    _require_protected_directory(_GIT.parent)
    sources = {}
    for name, size, digest in _MODULES:
        sources[name] = _read_pinned(_STAGE / (name + ".py"), size, digest)
    for relative, size, digest in _DATA:
        _read_pinned(_STAGE / relative, size, digest)
    _read_pinned(_GIT, _GIT_SIZE, _GIT_SHA256, executable=True)
    return sources


def _load_verified_modules(sources):
    if any(name in sys.modules for name, _, _ in _MODULES):
        raise _BootstrapError("fixed 0549 private module name is already loaded")
    loaded = {}
    try:
        for name, _, _ in _MODULES:
            module = ModuleType(name)
            module.__file__ = str(_STAGE / (name + ".py"))
            sys.modules[name] = loaded[name] = module
            exec(compile(sources[name], module.__file__, "exec"), module.__dict__)
        return loaded
    except BaseException:
        for name in loaded:
            sys.modules.pop(name, None)
        raise


def _check_four_roots(roots):
    if tuple(pair.arm for pair in roots) != _ARMS:
        raise _BootstrapError("fixed 0549 checkout arms differ")
    parent = roots[0].evaluation.parent
    for pair in roots:
        if (pair.evaluation != parent / (pair.arm + "-evaluation")
                or pair.listing != parent / (pair.arm + "-listing")):
            raise _BootstrapError("fixed 0549 checkout root roster differs")


def _run_fixed_checkout_worker():
    if (sys.platform != "linux" or not sys.flags.isolated or not sys.flags.no_site
            or not sys.flags.dont_write_bytecode or sys.argv != [str(_BOOTSTRAP)]):
        raise _BootstrapError("fixed 0549 worker requires the private isolated exec")
    uid, gid = os.getuid(), os.getgid()
    if (uid <= 0 or gid <= 0 or os.getresuid() != (uid,) * 3
            or os.getresgid() != (gid,) * 3 or os.getgroups()):
        raise _BootstrapError("fixed 0549 worker requires dropped credentials")

    # Close the inheritance window before loading retained source. The
    # retained context wraps and authenticates this same endpoint.
    os.set_inheritable(_SLOT, False)
    modules = _load_verified_modules(_verified_sources())
    checkout = modules["generated_checkouts"]
    wiring = modules["linux_supervisor_wiring"]
    if wiring._WORKER_ENDPOINT_FD != _SLOT:
        raise _BootstrapError("fixed 0549 worker slot does not match the retained handoff")

    git_pin = checkout.GitPin(_GIT, _GIT_SHA256, _GIT_VERSION)
    with wiring._fixed_linux_worker_checkouts(git_pin=git_pin) as checkouts:
        _check_four_roots(checkouts.roots)
        checkouts.checkpoint()
    # The retained context has run its exit checkpoint and closed handoff
    # custody. Report worker completion, leaving settlement to the parent.
    if os.write(1, _COMPLETED) != len(_COMPLETED):
        raise _BootstrapError("fixed 0549 completion record was not written in full")


if __name__ == "__main__":
    try:
        _run_fixed_checkout_worker()
    except Exception:
        raise SystemExit(1) from None
