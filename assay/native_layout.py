"""Create and seal the fixed 0550 host layout; never start or clean it up.

Caller authenticates a fresh disposable host, owns the ExitStack, source-byte
provenance, install_closure, eventual service start, failure parking and cleanup.
A refusal can leave created account, files or mounts; never retry in place.
A shared/slave parent may propagate a blank bind mount; the caller must retain
all held descriptors and separately settle any blank peer mounts at teardown.
"""
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys

from . import mount_custody

CONTROL = Path('/run/ledgerful-0550-generated-index')
RELEASE = Path('/run/ledgerful-0550-release')
CODE = Path('/run/ledgerful-0550-code')
BASE = Path('/var/lib/ledgerful-0550')
ANCHOR = BASE / 'expression'
UNIT = 'ledgerful-0550-generated-index.service'
UNIT_DIR = Path('/run/systemd/system')
UNIT_SHA256 = '346a9eac7c73c18122087e3ce1bb0a06d7bb966c381ecdfe0dbeb52f9042791d'
ACCOUNT = b'ledgerful-0550-worker'
UID = GID = 60550
SOURCE = 'ledgerful-0550-code'
BAD_XATTR = {'system.posix_acl_access','system.posix_acl_default','security.capability'}

class LayoutRefusal(RuntimeError):
    pass

@dataclass(frozen=True)
class Layout:
    control_fd: int
    release_directory_fd: int
    release_device: int
    release_inode: int
    anchor_fd: int
    code_root_fd: int
    code_mount_id: int
    code_device: tuple[int,int]
    code_underlay_device: int
    code_underlay_inode: int
    code_underlay_fd: int
    code_parent_mount_id: int
    code_leaf_fd: int | None
    code_leaf_mount_id: int | None

    @property
    def release_identity(self):
        return (self.release_device, self.release_inode)

@dataclass(frozen=True)
class ActivatedLayout:
    layout: Layout
    unit_path: Path
    unit_sha256: str
    closure_sha256: str


def _require(ok, why):
    if not ok: raise LayoutRefusal(why)

def _held(stack, fd):
    stack.callback(os.close, fd)
    _require(fd > 2 and not os.get_inheritable(fd), 'invalid held descriptor')
    return fd

def _trusted(fd):
    info = os.fstat(fd)
    _require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
             and not info.st_mode & 0o6022 and not BAD_XATTR.intersection(os.listxattr(fd)), 'directory custody differs')
    return info

def _directory(stack, path):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    parent = _held(stack,os.open('/',flags)); _trusted(parent)
    for name in path.parts[1:]:
        current = _held(stack,os.open(name,flags,dir_fd=parent))
        actual = _trusted(current)
        _require(os.path.samestat(actual,os.stat(name,dir_fd=parent,follow_symlinks=False)), 'directory name differs')
        parent = current
    return parent

def _mkdir(stack, parent, name, mode):
    os.mkdir(name,mode,dir_fd=parent)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = _held(stack,os.open(name,flags,dir_fd=parent))
    os.fchown(fd,0,0); os.fchmod(fd,mode)
    info = _trusted(fd)
    _require(stat.S_IMODE(info.st_mode) == mode and os.path.samestat(info,os.stat(name,dir_fd=parent,follow_symlinks=False))
             and not os.listdir(fd), 'created directory differs or is occupied')
    return fd

def _run(args, *, timeout=10):
    _require(type(args) is list and args and args[0] in ('/usr/bin/mount','/usr/bin/systemctl','/usr/sbin/groupadd','/usr/sbin/useradd'), 'unexpected command')
    result = subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                            check=True,timeout=timeout,env={'PATH':'/usr/sbin:/usr/bin','LC_ALL':'C','HOME':'/nonexistent'})
    _require(len(result.stdout) <= 65536 and len(result.stderr) <= 65536, 'command output exceeds bound')
    return result.stdout

def _read_file(parent, name, maximum):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    fd = os.open(name,flags,dir_fd=parent)
    try:
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o6022
                 and info.st_nlink == 1 and 0 < info.st_size <= maximum
                 and not BAD_XATTR.intersection(os.listxattr(fd))
                 and os.path.samestat(info,os.stat(name,dir_fd=parent,follow_symlinks=False)), 'protected file differs')
        data = os.pread(fd,maximum + 1,0)
        after = os.fstat(fd)
        _require(len(data) == info.st_size and (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)
                 == (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns), 'protected file changed')
        return data
    finally: os.close(fd)

def _assert_no_account(passwd, group, shadow):
    users = [line.split(b':') for line in passwd.splitlines()]
    groups = [line.split(b':') for line in group.splitlines()]
    secrets_rows = [line.split(b':') for line in shadow.splitlines()]
    _require(all(len(x)==7 and x[2].isdigit() and x[3].isdigit() for x in users)
             and all(len(x)==4 and x[2].isdigit() for x in groups) and all(len(x)==9 for x in secrets_rows), 'account database malformed')
    _require(not any(x[0]==ACCOUNT or int(x[2])==UID or int(x[3])==GID for x in users)
             and not any(x[0]==ACCOUNT or int(x[2])==GID or ACCOUNT in x[3].split(b',') for x in groups)
             and not any(x[0]==ACCOUNT for x in secrets_rows), 'worker identity already exists')

def _accounts(etc):
    return tuple(_read_file(etc,name,128*1024) for name in ('passwd','group','shadow'))

def _mounts():
    with open('/proc/thread-self/mountinfo','rb') as stream:
        raw = stream.read(512*1024+1)
    _require(len(raw) <= 512*1024, 'mount table exceeds bound')
    return mount_custody.parse_mountinfo(raw.decode('utf-8','surrogateescape'))

def _mount_id(fd):
    return mount_custody._fd_mount_id(fd)

def _parent_mount(fd, mounts):
    entry = mounts.get(_mount_id(fd))
    _require(entry is not None and all(re.fullmatch(r'(?:shared|master|propagate_from):[1-9][0-9]*', x)
                                     for x in entry.propagation),
             'parent mount propagation is unsupported')
    return entry

def _leaf_check(mounts, parent_id, leaf_id, leaf_fd, underlay_fd, *, private):
    parent, leaf = mounts.get(parent_id), mounts.get(leaf_id)
    _require(parent is not None and leaf is not None and leaf_id != parent_id
             and leaf.mount_id == leaf_id and leaf.parent_id == parent_id and leaf.point == str(CODE),
             'empty leaf mount identity or parent differs')
    try:
        relative = PurePosixPath(CODE.as_posix()).relative_to(PurePosixPath(parent.point))
    except ValueError as exc:
        raise LayoutRefusal('code leaf is outside the parent mount') from exc
    expected_root = str(PurePosixPath(parent.root) / relative)
    _require(leaf.root == expected_root and leaf.device == parent.device
             and leaf.filesystem == parent.filesystem and leaf.source == parent.source
             and (not private or not leaf.propagation), 'empty leaf origin or propagation differs')
    underlay, held = _trusted(underlay_fd), _trusted(leaf_fd)
    _require(_mount_id(underlay_fd) == parent_id and _mount_id(leaf_fd) == leaf_id
             and os.path.samestat(underlay,held) and stat.S_IMODE(held.st_mode) == 0o755
             and not os.listdir(underlay_fd) and not os.listdir(leaf_fd), 'empty leaf inode or contents differ')

def _code_mount(fd, expected_id, *, readonly, parent_id, leaf_id, leaf_fd, underlay_fd):
    mounts = _mounts()
    parent = mounts.get(parent_id)
    _require(parent is not None, 'code parent mount is missing')
    if leaf_id is None:
        _require(leaf_fd is None and not parent.propagation and _mount_id(underlay_fd) == parent_id,
                 'private-parent code underlay differs')
        expected_parent = parent_id
        layers = {expected_id}
    else:
        _require(leaf_fd is not None, 'private leaf descriptor is missing')
        _leaf_check(mounts,parent_id,leaf_id,leaf_fd,underlay_fd,private=True)
        expected_parent = leaf_id
        layers = {leaf_id,expected_id}
    entry = mounts.get(expected_id)
    _require(_mount_id(fd) == expected_id and entry is not None and entry.parent_id == expected_parent
             and entry.point == str(CODE) and entry.root == '/' and entry.filesystem == 'tmpfs'
             and entry.source == SOURCE and not entry.propagation
             and entry.device == (os.major(os.fstat(fd).st_dev),os.minor(os.fstat(fd).st_dev)),
             'original code tmpfs or its parent differs')
    _require({m.mount_id for m in mounts.values() if m.point == str(CODE)} == layers,
             'unexpected same-name code mount layer')
    _require(('ro' in entry.options and 'ro' in entry.super_options) if readonly else
             ('rw' in entry.options and 'rw' in entry.super_options), 'code tmpfs access differs')
    _require({'nodev','nosuid','noexec'} <= entry.options and
             all(m.mount_id == expected_id or (m.device != entry.device and not m.point.startswith(str(CODE)+'/'))
                 for m in mounts.values()), 'code tmpfs alias or nested mount differs')
    _require(bool(os.fstatvfs(fd).f_flag & os.ST_RDONLY) == readonly, 'code mount access flag differs')
    return entry

def _layout_code_mount(layout, *, readonly):
    return _code_mount(layout.code_root_fd,layout.code_mount_id,readonly=readonly,
                       parent_id=layout.code_parent_mount_id,leaf_id=layout.code_leaf_mount_id,
                       leaf_fd=layout.code_leaf_fd,underlay_fd=layout.code_underlay_fd)

def _named(fd, path):
    _require(os.path.samestat(os.fstat(fd),os.stat(path,follow_symlinks=False)), 'held layout name changed')

def _check_layout(layout, *, initial):
    for path, fd, mode in ((CONTROL,layout.control_fd,0o700),
                           (RELEASE,layout.release_directory_fd,0o755),
                           (ANCHOR,layout.anchor_fd,0o755)):
        info = _trusted(fd)
        _require(stat.S_IMODE(info.st_mode) == mode, 'held layout directory mode changed')
        _named(fd,path)
        with ExitStack() as opened:
            again = _directory(opened,path)
            _require(os.path.samestat(info,os.fstat(again)) and _mount_id(fd) == _mount_id(again),
                     'held layout directory mount or name changed')
    _require((os.fstat(layout.release_directory_fd).st_dev,os.fstat(layout.release_directory_fd).st_ino)
             == layout.release_identity, 'release directory identity changed')
    if initial:
        _require(not os.listdir(layout.control_fd) and not os.listdir(layout.release_directory_fd)
                 and not os.listdir(layout.anchor_fd), 'fresh layout is no longer empty')

def _write_once(parent, name, raw, mode):
    fd = os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode,dir_fd=parent)
    try:
        os.fchown(fd,0,0); os.fchmod(fd,mode)
        view = memoryview(raw)
        while view:
            written = os.write(fd,view)
            _require(written > 0, 'short layout write')
            view = view[written:]
        os.fsync(fd)
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                 and stat.S_IMODE(info.st_mode) == mode and info.st_nlink == 1 and info.st_size == len(raw)
                 and not BAD_XATTR.intersection(os.listxattr(fd))
                 and os.path.samestat(info,os.stat(name,dir_fd=parent,follow_symlinks=False)), 'written layout file differs')
    finally: os.close(fd)
    _require(_read_file(parent,name,len(raw)) == raw, 'written layout bytes differ')

def prepare_native_layout(custody_stack):
    """Create fresh fixed directories/account and retain the writable code tmpfs."""
    _require(type(custody_stack) is ExitStack and sys.platform == 'linux'
             and os.getresuid() == os.getresgid() == (0,0,0), 'requires authenticated Linux root host')
    stack = custody_stack
    _require(_manager_show() == {'Id':UNIT,'LoadState':'not-found','ActiveState':'inactive',
                                'FragmentPath':'','DropInPaths':'','NeedDaemonReload':'no'},
             'fixed unit already exists or manager needs reload')
    run = _directory(stack,Path('/run')); run_parent = _parent_mount(run,_mounts())
    etc = _directory(stack,Path('/etc')); _assert_no_account(*_accounts(etc))
    from .service_inputs import _account, _fs_type, _no_worker_process
    proc = _directory(stack,Path('/proc'))
    _require(_fs_type(proc) == 0x9fa0, 'procfs unavailable')
    _no_worker_process(proc)
    lib = _directory(stack,Path('/var/lib'))
    control = _mkdir(stack,run,CONTROL.name,0o700)
    release = _mkdir(stack,run,RELEASE.name,0o755)
    code_underlay = _mkdir(stack,run,CODE.name,0o755)
    base = _mkdir(stack,lib,BASE.name,0o755)
    anchor = _mkdir(stack,base,ANCHOR.name,0o755)
    _run(['/usr/sbin/groupadd','--gid',str(GID),ACCOUNT.decode('ascii')])
    _run(['/usr/sbin/useradd','--system','--uid',str(UID),'--gid',str(GID),'--home-dir','/nonexistent',
          '--shell','/usr/sbin/nologin','--no-create-home','--no-user-group','--password','!',ACCOUNT.decode('ascii')])
    _account(*_accounts(etc))
    _no_worker_process(proc)
    print("generated-index-stage: layout-account-ready", file=sys.stderr, flush=True)
    run_mount = _mount_id(run)
    _require(_mount_id(code_underlay) == run_mount and _mount_id(release) == run_mount, 'fresh mountpoints already mounted')
    old = os.fstat(code_underlay)
    _require(not os.listdir(code_underlay) and not any(m.point == str(CODE) or m.point.startswith(str(CODE) + '/')
                                                      for m in _mounts().values()), 'fresh code leaf is occupied')
    leaf = leaf_id = None
    if run_parent.propagation:
        # This bind may propagate as an EMPTY underlay. No code bytes are present.
        _run(['/usr/bin/mount','--bind',str(CODE),str(CODE)])
        leaf = _directory(stack,CODE)
        leaf_id = _mount_id(leaf)
        observed = _mounts()
        _require({m.mount_id for m in observed.values() if m.point == str(CODE)} == {leaf_id}
                 and not any(m.point.startswith(str(CODE) + '/') for m in observed.values()),
                 'unexpected mount on empty bind leaf')
        _leaf_check(observed,run_mount,leaf_id,leaf,code_underlay,private=False)
        _run(['/usr/bin/mount','--make-private',str(CODE)])
        again = _directory(stack,CODE)
        _require(_mount_id(again) == leaf_id and os.path.samestat(os.fstat(leaf),os.fstat(again)),
                 'private leaf name changed')
        observed = _mounts()
        _require({m.mount_id for m in observed.values() if m.point == str(CODE)} == {leaf_id}
                 and not any(m.point.startswith(str(CODE) + '/') for m in observed.values()),
                 'private leaf mount stack differs')
        _leaf_check(observed,run_mount,leaf_id,leaf,code_underlay,private=True)
    else:
        _require(not _parent_mount(run,_mounts()).propagation, 'parent propagation changed')
    print("generated-index-stage: layout-underlay-verified", file=sys.stderr, flush=True)
    _run(['/usr/bin/mount','-t','tmpfs','-o','rw,nodev,nosuid,noexec,size=16m,mode=0755,uid=0,gid=0',SOURCE,str(CODE)])
    code = _directory(stack,CODE)
    code_id = _mount_id(code)
    _require(code_id not in (run_mount,leaf_id) and stat.S_IMODE(_trusted(code).st_mode) == 0o755 and not os.listdir(code), 'fresh code mount differs')
    mount = _code_mount(code,code_id,readonly=False,parent_id=run_mount,leaf_id=leaf_id,leaf_fd=leaf,underlay_fd=code_underlay)
    rel = os.fstat(release)
    return Layout(control,release,rel.st_dev,rel.st_ino,anchor,code,code_id,mount.device,old.st_dev,old.st_ino,
                  code_underlay,run_mount,leaf,leaf_id)

def _env(launcher_pid, source_sha, source_tree, closure_sha256, image_version):
    _require(type(launcher_pid) is int and 1 < launcher_pid < 2**31
             and all(type(v) is str and re.fullmatch(r'[0-9a-f]{40}',v) and v != '0'*40 for v in (source_sha,source_tree))
             and type(closure_sha256) is str and re.fullmatch(r'[0-9a-f]{64}',closure_sha256)
             and type(image_version) is str and re.fullmatch(r'[0-9]{8}\.[0-9]{1,4}\.[0-9]{1,4}',image_version), 'invalid service environment bindings')
    return (f'LF0550_LAUNCHER_PID={launcher_pid}\nLF0550_SOURCE_SHA={source_sha}\nLF0550_SOURCE_TREE={source_tree}\n'
            f'LF0550_CLOSURE_SHA256={closure_sha256}\nLF0550_IMAGE_VERSION={image_version}\n').encode('ascii')

def _manager_show():
    raw = _run(['/usr/bin/systemctl','--system','--no-pager','--all',
                '--property=Id,LoadState,ActiveState,FragmentPath,DropInPaths,NeedDaemonReload','show',UNIT])
    rows = [line.split('=',1) for line in raw.decode('utf-8','strict').splitlines()]
    _require(all(len(row)==2 for row in rows), 'manager output malformed')
    data = dict(rows)
    _require(len(data)==len(rows) and set(data)=={'Id','LoadState','ActiveState','FragmentPath','DropInPaths','NeedDaemonReload'}, 'manager properties differ')
    return data

def activate_layout(layout, *, launcher_pid, source_sha, source_tree, closure_sha256, image_version, unit_bytes):
    """Seal original installed code tmpfs, write env and install inactive unit.

    Caller must finish install_closure and close all code writers before entry;
    it independently authenticates unit bytes and closure digest. Checks cover
    this mount namespace; caller must exclude writable aliases in other namespaces.
    """
    _require(type(layout) is Layout and type(unit_bytes) is bytes and 0 < len(unit_bytes) <= 16384
             and sha256(unit_bytes).hexdigest() == UNIT_SHA256, 'unit bytes or layout differ')
    _require(launcher_pid == os.getpid(), 'launcher pid does not name the current process')
    env = _env(launcher_pid,source_sha,source_tree,closure_sha256,image_version)
    _require(_manager_show() == {'Id':UNIT,'LoadState':'not-found','ActiveState':'inactive',
                                'FragmentPath':'','DropInPaths':'','NeedDaemonReload':'no'},
             'fixed unit was introduced before activation')
    _check_layout(layout,initial=True)
    _named(layout.code_root_fd,CODE)
    _layout_code_mount(layout,readonly=False)
    _require(sha256(_read_file(layout.code_root_fd,'closure.json',16384)).hexdigest() == closure_sha256,
             'installed closure manifest differs')
    _run(['/usr/bin/mount','-o','remount,ro,nodev,nosuid,noexec',str(CODE)])
    _named(layout.code_root_fd,CODE); _layout_code_mount(layout,readonly=True)
    from .service_entry import verify_installed_closure
    verify_installed_closure(closure_sha256)
    print("generated-index-stage: layout-closure-sealed", file=sys.stderr, flush=True)
    _write_once(layout.control_fd,'service.env',env,0o400)
    with ExitStack() as stack:
        unitdir = _directory(stack,UNIT_DIR)
        _write_once(unitdir,UNIT,unit_bytes,0o444)
        _run(['/usr/bin/systemctl','--system','daemon-reload'])
        data = _manager_show()
        _require(data == {'Id':UNIT,'LoadState':'loaded','ActiveState':'inactive',
                          'FragmentPath':str(UNIT_DIR/UNIT),'DropInPaths':'','NeedDaemonReload':'no'},
                 'loaded unit or overrides differ')
        _require(_read_file(unitdir,UNIT,len(unit_bytes)) == unit_bytes, 'loaded unit bytes changed')
    _check_layout(layout,initial=False)
    _named(layout.code_root_fd,CODE); _layout_code_mount(layout,readonly=True)
    return ActivatedLayout(layout,UNIT_DIR/UNIT,UNIT_SHA256,closure_sha256)
