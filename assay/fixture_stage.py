"""Provision the fixed public-index fixture beneath a caller-held reservation.

Linux root only. Caller authenticates the reservation, mount identity, worker,
manager and teardown; this module neither launches nor authenticates a process.
A failure leaves a partial reservation for caller-controlled teardown: never retry
in place. All created paths are fixed names and created relative to held fds.
"""
from __future__ import annotations

import hashlib
import os
import stat
import struct
import sys
import zlib
from contextlib import ExitStack

HEAD = 'ad3d1c7c0a0c1ce692cbc6abde7e05892ff044c7'
TREE = 'a09e2f52e50dfe8ae57edd685fcd3993d0ed478d'
SRC_TREE = '08e86ee77a5cb89dcdae563cde82d5edca39a0b2'
ARM = 'expression-exact'
FIXTURE = {
 '.gitattributes': ('fcadb2cf97913f58a2523f535336e725c6b59d1f','a79691a93b46e49ce460c26ef22afcc03d6eca1e63bf2edbc20e96159510f6c9'),
 'Cargo.lock': ('201e76ca8ead89a4db54e4ee914900b8b0a5fa77','a95e442d5d1132f176f03bc761c3c20cb824c8ff4fe795a2fc0cb9ca795646dd'),
 'Cargo.toml': ('ff8b54a02750c52d5f49bc98068ae029e7d8e309','ae175eaa2e4052e6b5a394d0d615d39cb2b94f0e56e6047f63740505072bb0cd'),
 'LICENSE': ('bd003e97181cdc2df103e7a33f6cca2aa36f7d05','f59787145eedf3d2962eef0aa29d73807f9a26307416e237ccc8c0abf7431da6'),
 'README.md': ('6c349bc8c40d3c830a56dfb96a9cc0106d47c5af','f5f03e39b492a3f8a5805ab0dc997cb86be45044d583956be677efbd50185621'),
 'src/lib.rs': ('5418b422e218eec56ea8b7df3e679621b6e86a1e','da3f787db2099cfca5b0d6628779a7b00826e5214e7df76f2f7a756b8664e6fa'),
 'src/operations.rs': ('7bb6101e0c162a9c399f9c8f9120124adfa26571','e6237a9f5bab046eb1c492553980e415f958488545ca075f9b970be15a5478f1'),
}
CONFIG = b'[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n'

class StageError(RuntimeError):
    pass

def _object(kind, data):
    raw = kind.encode('ascii') + b' ' + str(len(data)).encode('ascii') + b'\0' + data
    return hashlib.sha1(raw).hexdigest(), zlib.compress(raw)

def _tree(entries):
    return b''.join(mode + b' ' + name.encode('ascii') + b'\0' + bytes.fromhex(oid) for mode,name,oid in entries)

def build_checkout(files):
    """Return deterministic protected checkout file bytes from exact pinned bytes."""
    if type(files) is not dict or set(files) != set(FIXTURE):
        raise StageError('fixture roster differs')
    out = dict(files)
    objects = {}
    for name, (oid, digest) in FIXTURE.items():
        data = files[name]
        if type(data) is not bytes or hashlib.sha256(data).hexdigest() != digest:
            raise StageError('fixture bytes differ: ' + name)
        actual, packed = _object('blob', data)
        if actual != oid:
            raise StageError('fixture blob differs: ' + name)
        objects[oid] = packed
    src = _tree([(b'100644', name.split('/')[1], FIXTURE[name][0]) for name in FIXTURE if name.startswith('src/')])
    oid, packed = _object('tree', src)
    if oid != SRC_TREE: raise StageError('source tree differs')
    objects[oid] = packed
    root = _tree([(b'100644', name, FIXTURE[name][0]) for name in FIXTURE if '/' not in name] + [(b'40000','src',SRC_TREE)])
    oid, packed = _object('tree', root)
    if oid != TREE: raise StageError('root tree differs')
    objects[oid] = packed
    commit = (f'tree {TREE}\nauthor Ledgerful Public Fixture <fixture@example.invalid> 1797120000 +0000\n'
              'committer Ledgerful Public Fixture <fixture@example.invalid> 1797120000 +0000\n\n'
              'Add ordinary public index fixture\n').encode('ascii')
    oid, packed = _object('commit', commit)
    if oid != HEAD: raise StageError('commit differs')
    objects[oid] = packed
    index = b'DIRC' + struct.pack('>II', 2, len(FIXTURE))
    for name, (oid, _) in FIXTURE.items():
        path = name.encode('ascii')
        entry = struct.pack('>10I', 0,0,0,0,0,0,0o100644,0,0,0) + bytes.fromhex(oid) + struct.pack('>H', len(path)) + path
        index += entry + bytes(8 - len(entry) % 8)
    index += hashlib.sha1(index).digest()
    out.update({'.git/HEAD': b'ref: refs/heads/main\n', '.git/config': CONFIG,
                '.git/refs/heads/main': HEAD.encode('ascii') + b'\n', '.git/index': index})
    out.update({f'.git/objects/{oid[:2]}/{oid[2:]}': data for oid,data in objects.items()})
    return out

def _mount_id(fd):
    with open(f'/proc/self/fdinfo/{fd}', 'rb') as stream:
        rows = [line.split()[1:] for line in stream.read(8193).splitlines() if line.startswith(b'mnt_id:')]
    if len(rows) != 1 or len(rows[0]) != 1 or not rows[0][0].isdigit() or int(rows[0][0]) <= 0:
        raise StageError('mount identity unavailable')
    return int(rows[0][0])

def provision(reservation_fd, uid, gid, files):
    """Create fixtures/expression-exact/{checkout,home,tmp,state/state}.

    reservation_fd is borrowed, a root-owned protected directory on the
    authenticated reservation mount. uid/gid identify the non-root worker.
    Fixture input bytes must already be read from an authenticated source. The
    caller must revalidate its mount/lease and use IndexScope before launch.
    """
    if sys.platform != 'linux' or not hasattr(os, 'O_NOFOLLOW') or os.geteuid() != 0:
        raise StageError('requires Linux-style root dirfd operations')
    if type(reservation_fd) is not int or reservation_fd < 3 or type(uid) is not int or uid <= 0 or type(gid) is not int or gid <= 0:
        raise StageError('invalid reservation or worker')
    data = build_checkout(files)
    info = os.fstat(reservation_fd)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) & 0o022 or not info.st_mode & 0o001:
        raise StageError('reservation is not root protected')
    if os.listdir(reservation_fd): raise StageError('reservation is not empty')
    if any(n in ('system.posix_acl_access','system.posix_acl_default') for n in os.listxattr(reservation_fd)):
        raise StageError('reservation has ACL overrides')
    rootdev = info.st_dev
    mount = _mount_id(reservation_fd)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    with ExitStack() as stack:
        def directory(parent, name, owner=0, group=0, mode=0o755):
            os.mkdir(name, mode, dir_fd=parent)
            fd = os.open(name, flags, dir_fd=parent); stack.callback(os.close, fd)
            os.fchown(fd, owner, group); os.fchmod(fd, mode)
            st = os.fstat(fd)
            named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if (named.st_dev, named.st_ino) != (st.st_dev, st.st_ino) or _mount_id(fd) != mount:
                raise StageError('created directory name or mount differs')
            if st.st_dev != rootdev or (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode)) != (owner,group,mode) or os.listxattr(fd):
                raise StageError('created directory identity or ACL differs')
            return fd
        fixtures = directory(reservation_fd, 'fixtures')
        work = directory(fixtures, ARM, mode=0o700)
        checkout = directory(work, 'checkout')
        for name in ('home','tmp'):
            directory(work, name, uid, gid, 0o700)
        state = directory(work, 'state', uid, gid, 0o700)
        directory(state, 'state', uid, gid, 0o700)
        dirs = {'': checkout}
        required = {'src','.git','.git/refs','.git/refs/heads','.git/objects','.git/objects/info','.git/objects/pack'}
        for name in data:
            parts = name.split('/')[:-1]
            required.update('/'.join(parts[:i]) for i in range(1,len(parts)+1))
        for path in sorted(required, key=lambda x:(x.count('/'),x)):
            parent, _, leaf = path.rpartition('/')
            dirs[path] = directory(dirs[parent], leaf)
        for path, raw in data.items():
            parent, _, leaf = path.rpartition('/')
            fd = os.open(leaf, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644, dir_fd=dirs[parent])
            try:
                os.fchown(fd,0,0); os.fchmod(fd,0o644)
                view = memoryview(raw)
                while view:
                    written = os.write(fd,view)
                    if written <= 0: raise StageError('short fixture write')
                    view = view[written:]
                os.lseek(fd, 0, os.SEEK_SET)
                observed = bytearray()
                while len(observed) < len(raw):
                    chunk = os.read(fd, len(raw) - len(observed))
                    if not chunk: break
                    observed.extend(chunk)
                if bytes(observed) != raw:
                    raise StageError('created fixture member bytes differ')
                st = os.fstat(fd)
                named = os.stat(leaf, dir_fd=dirs[parent], follow_symlinks=False)
                if (named.st_dev, named.st_ino) != (st.st_dev, st.st_ino):
                    raise StageError('created fixture member name changed')
                if _mount_id(fd) != mount or st.st_dev != rootdev or st.st_nlink != 1 or (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode)) != (0,0,0o644) or st.st_size != len(raw) or os.listxattr(fd):
                    raise StageError('created fixture member identity differs')
            finally:
                os.close(fd)
        # Do not expose worker-owned directories until every member is written.
        if _mount_id(reservation_fd) != mount:
            raise StageError('reservation mount changed')
        os.fchmod(work, 0o755)
        if stat.S_IMODE(os.fstat(work).st_mode) != 0o755:
            raise StageError('work directory exposure differs')
    return {'head':HEAD,'tree':TREE,'worker_uid':uid,'worker_gid':gid,'checkout':'fixtures/'+ARM+'/checkout'}
