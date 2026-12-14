"""Fixed file-byte custody only; caller must authenticate image and mappings.

The caller supplies an authenticated image observation and keeps the passed
ExitStack open throughout protected use. Only the fixed interpreter and SQLite
closure is mapped; unrelated Python extension modules are outside the claim.
"""
from hashlib import sha256
import importlib
import os
import re
import sys
from pathlib import Path
import stat

IMAGE = '20261129.29.1'
LIB = '/usr/lib/x86_64-linux-gnu/'
PINS = {
    '/usr/bin/git': (4640384, '08ca4d2ee4d8915e86f1faaa52603752507c57af1d16d451dec9992bc9b6d801'),
    '/usr/bin/python3.12': (8020928, 'e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f'),
    '/usr/lib/python3.12/lib-dynload/_sqlite3.cpython-312-x86_64-linux-gnu.so': (144792, 'ecf54958b24c533f5c8dc67ca82cdce236aeb322864140bfe93eb8a69b729f4d'),
    LIB + 'libgcc_s.so.1': (183024, 'd93224d2b0dab4247598be683adca02f5cf00586f99c187579cd7e92058fb7cb'),
    LIB + 'libsqlite3.so.0.8.6': (1468440, 'cd3e4e63e95dad04bbfb8e4ad5cc632eda97a8ed61bef8ab7fb945a5bf3e722a'),
    LIB + 'ld-linux-x86-64.so.2': (236616, '5fc0940888e9d2e1a00e66d6b1a559c36364ee867683652e1074fa576952cc3f'),
    LIB + 'libc.so.6': (2129424, '755a371e86cc9f564ab54f66140747700fb0a103f698f659f2060f707897e09a'),
    LIB + 'libm.so.6': (952616, '5dcc4d25466e29ca390ed6fabb371c69b65dff6fa4e91c34561057a020d6994a'),
    LIB + 'libpcre2-8.so.0.11.2': (625344, '6075a70c30fd7216b9214ae50f2def0ce835092b034088ed9bd64c6a376c740f'),
    LIB + 'libexpat.so.1.9.1': (190728, '072ae554df205fdea5da6491ad04d431253b6c311610a039a9293e8c3c50f717'),
    LIB + 'libz.so.1.3': (113000, 'f61677c7bdb7c2aa2a243ea781bfd16afcb361cede7b4ef76127a9d8eb9a5242'),
}
ALIASES = {
    LIB + 'libpcre2-8.so.0': LIB + 'libpcre2-8.so.0.11.2',
    LIB + 'libsqlite3.so.0': LIB + 'libsqlite3.so.0.8.6',
    LIB + 'libexpat.so.1': LIB + 'libexpat.so.1.9.1',
    LIB + 'libz.so.1': LIB + 'libz.so.1.3',
    '/lib64/ld-linux-x86-64.so.2': LIB + 'ld-linux-x86-64.so.2',
}


class RuntimeRefusal(RuntimeError):
    pass


def _require(condition):
    if not condition:
        raise RuntimeRefusal('runtime file verification refused')


def _trusted(info, kind):
    return (kind(info.st_mode) and info.st_uid == 0 and info.st_gid == 0
            and not info.st_mode & 0o022)


def _pin(stack, path, size, digest):
    """Open each component without following links and retain file descriptor."""
    dirs = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    files = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    parts = Path(path).parts
    _require(parts[0] == '/' and all(part not in ('', '.', '..') for part in parts[1:]))
    fd = os.open('/', dirs)
    stack.callback(os.close, fd)
    _require(_trusted(os.fstat(fd), stat.S_ISDIR))
    for part in parts[1:-1]:
        fd = os.open(part, dirs, dir_fd=fd)
        stack.callback(os.close, fd)
        _require(_trusted(os.fstat(fd), stat.S_ISDIR))
    file_fd = os.open(parts[-1], files, dir_fd=fd)
    stack.callback(os.close, file_fd)
    before = os.fstat(file_fd)
    _require(_trusted(before, stat.S_ISREG) and before.st_nlink == 1 and before.st_size == size)
    hasher = sha256()
    remaining = size
    while remaining:
        data = os.read(file_fd, min(131072, remaining))
        _require(bool(data))
        hasher.update(data)
        remaining -= len(data)
    _require(not os.read(file_fd, 1) and hasher.hexdigest() == digest)
    after = os.fstat(file_fd)
    current = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
    _require(os.path.samestat(before, after) and os.path.samestat(after, current)
             and (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
             == (after.st_size, after.st_mtime_ns, after.st_ctime_ns))
    return file_fd


def _alias(path, target, target_fd):
    alias = Path(path)
    info = alias.lstat()
    _require(info.st_uid == 0 and alias.resolve(strict=True) == Path(target))
    _require(os.path.samestat(alias.stat(), os.fstat(target_fd)))


def verify_runtime_files(stack, *, expected_image_version):
    """Return canonical path -> held fd, valid while caller keeps stack open.

    This verifies a supplied image identifier and file bytes only. An
    authenticated image observation, protected alias parents, current process
    mappings, environment and SQLite behavior are separate caller duties.
    """
    _require(expected_image_version == IMAGE)
    held = {path: _pin(stack, path, *pin) for path, pin in PINS.items()}
    for alias, target in ALIASES.items():
        _alias(alias, target, held[target])
    return held


PYTHON = '/usr/bin/python3.12'
SQLITE = '/usr/lib/python3.12/lib-dynload/_sqlite3.cpython-312-x86_64-linux-gnu.so'
REQUIRED_MAPPED = (PYTHON, SQLITE, LIB + 'libsqlite3.so.0.8.6',
                   LIB + 'ld-linux-x86-64.so.2', LIB + 'libc.so.6',
                   LIB + 'libm.so.6', LIB + 'libexpat.so.1.9.1', LIB + 'libz.so.1.3')


def _protected_alias_parents(path):
    # Check both the visible directory chain and the resolved physical chain.
    # Symlink ownership is checked independently from its resolved directory.
    for directory in (Path(path).parent, *Path(path).parent.parents):
        link = directory.lstat()
        _require(link.st_uid == 0 and link.st_gid == 0)
        if not stat.S_ISLNK(link.st_mode):
            _require(_trusted(link, stat.S_ISDIR))
        resolved = directory.resolve(strict=True)
        for physical in (resolved, *resolved.parents):
            _require(_trusted(physical.lstat(), stat.S_ISDIR))


def _verify_maps(text, identities):
    """Compare only the required closure; do not claim unrelated DSOs."""
    _require(isinstance(text, str) and len(text) <= 4 * 1024 * 1024)
    found = set()
    aliases = {**{p: p for p in REQUIRED_MAPPED},
               **{a: target for a, target in ALIASES.items() if target in REQUIRED_MAPPED}}
    # Recognize same basenames elsewhere as conflicts, not as a valid substitute.
    names = {Path(name).name for name in aliases}
    for line in text.splitlines():
        fields = line.split(None, 5)
        _require(len(fields) >= 5 and re.fullmatch(r'[0-9a-f]+:[0-9a-f]+', fields[3])
                 and fields[4].isdigit())
        if len(fields) < 6 or not fields[5].startswith('/'):
            continue
        path = fields[5]
        deleted = path.endswith(' (deleted)')
        bare = path[:-10] if deleted else path
        major, minor = (int(x, 16) for x in fields[3].split(':'))
        same_identity = any(int(fields[4]) == info.st_ino
                            and major == os.major(info.st_dev) and minor == os.minor(info.st_dev)
                            for info in identities.values())
        if bare not in aliases and Path(bare).name not in names and not same_identity:
            continue
        _require(not deleted and bare in aliases)
        canonical = aliases[bare]
        info = identities[canonical]
        _require(int(fields[4]) == info.st_ino
                 and major == os.major(info.st_dev) and minor == os.minor(info.st_dev))
        found.add(canonical)
    _require(found == set(REQUIRED_MAPPED))


def verify_live_runtime(stack, *, expected_image_version):
    """Hold byte pins and check this process's interpreter and SQLite closure.

    The caller must supply the image version from the authenticated launch
    chain, maintain its protected mount namespace, and keep stack alive.
    Unrelated dynamically loaded Python modules are outside this check.
    """
    _require(not any(name.startswith('LD_') for name in os.environ))
    _require(not os.path.lexists('/etc/ld.so.preload'))
    for alias in ALIASES:
        _protected_alias_parents(alias)
    held = verify_runtime_files(stack, expected_image_version=expected_image_version)
    _require(os.path.samestat(os.stat('/proc/self/exe'), os.fstat(held[PYTHON])))
    extension = sys.modules.get('_sqlite3')
    if extension is None:
        extension = importlib.import_module('_sqlite3')
    _require(getattr(extension, '__file__', None) == SQLITE
             and os.path.samestat(os.stat(SQLITE), os.fstat(held[SQLITE]))
             and getattr(extension, 'sqlite_version', None) == '3.45.1'
             and callable(getattr(getattr(extension, 'Connection', None), 'deserialize', None)))
    with open('/proc/self/maps', encoding='ascii') as maps:
        text = maps.read(4 * 1024 * 1024 + 1)
    _verify_maps(text, {path: os.fstat(held[path]) for path in REQUIRED_MAPPED})
    return held
