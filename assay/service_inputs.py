"""Fixed service input admission after the authenticated grant.

The installer must supply a read-only /run/ledgerful-0550-code/host mount,
including this package and its fixture, and a root-owned 0755 empty expression
anchor. The fixed 60550 account and manager unit/cgroup must already exist.
The service entry has authenticated the provider grant and must retain the
ExitStack, park on failure, enforce deadlines, and own teardown. This factory
never launches a worker or removes a failed reservation.
"""
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import ctypes
import errno
import os
from pathlib import Path
import secrets
import signal
import stat
import sys

from . import fixture_stage

UID = GID = 60550
ACCOUNT = b'ledgerful-0550-worker'
ANCHOR = Path('/var/lib/ledgerful-0550/expression')
FIXTURE = Path('/run/ledgerful-0550-code/host/assay/fixture')
GIT_DIRECTORY = Path('/usr/bin')
INTERPRETER = Path('/usr/bin/python3.12')
INTERPRETER_PIN = (8020928, 'e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f')
CGROUP = '/system.slice/ledgerful-0550-generated-index.service'
SUPERVISOR = CGROUP + '/supervisor'
_BAD_XATTR = {'system.posix_acl_access', 'system.posix_acl_default', 'security.capability'}

class InputRefusal(RuntimeError):
    pass

@dataclass(frozen=True)
class Host:
    delegation_fd: int
    membership: str
    uid: int
    gid: int
    interpreter_size: int
    interpreter_sha256: str

def _require(ok, reason):
    if not ok: raise InputRefusal(reason)

def _held(stack, fd):
    stack.callback(os.close, fd)
    _require(fd > 2 and not os.get_inheritable(fd), 'descriptor inheritance differs')
    return fd

def _safe(info, fd):
    return (info.st_uid == info.st_gid == 0 and not info.st_mode & 0o6022
            and not _BAD_XATTR.intersection(os.listxattr(fd)))

def _dir(stack, path):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = _held(stack, os.open('/', flags))
    _require(_safe(os.fstat(fd), fd), 'unprotected root directory')
    for component in path.parts[1:]:
        parent = fd
        fd = _held(stack, os.open(component, flags, dir_fd=parent))
        before = os.stat(component, dir_fd=parent, follow_symlinks=False)
        _require(stat.S_ISDIR(before.st_mode) and os.path.samestat(before, os.fstat(fd))
                 and _safe(before, fd), 'protected directory name or mode differs')
    return fd

def _read(stack, parent, name, limit, *, readonly=False, shadow=False):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    fd = _held(stack, os.open(name, flags, dir_fd=parent))
    before = os.fstat(fd)
    named = os.stat(name, dir_fd=parent, follow_symlinks=False)
    protected = (_safe(before, fd) if not shadow else before.st_uid == 0
                 and stat.S_IMODE(before.st_mode) in (0o600,0o640)
                 and not _BAD_XATTR.intersection(os.listxattr(fd)))
    _require(stat.S_ISREG(before.st_mode) and protected and before.st_nlink == 1
             and os.path.samestat(before, named) and 0 < before.st_size <= limit
             and (not readonly or os.fstatvfs(fd).f_flag & os.ST_RDONLY), 'protected file differs')
    raw = os.pread(fd, limit + 1, 0)
    after = os.fstat(fd)
    _require(len(raw) == before.st_size and (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)
             == (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
             and os.path.samestat(after, os.stat(name, dir_fd=parent, follow_symlinks=False)), 'protected file changed')
    return raw, fd

def _fs_type(fd):
    data = (ctypes.c_long * 32)()
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fstatfs.argtypes = (ctypes.c_int, ctypes.c_void_p)
    libc.fstatfs.restype = ctypes.c_int
    if libc.fstatfs(fd, ctypes.byref(data)) != 0: raise OSError(ctypes.get_errno(), 'fstatfs failed')
    return data[0]

def _read_kernel(parent, name, maximum=8192):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=parent)
    try:
        chunks = bytearray()
        while len(chunks) <= maximum:
            part = os.read(fd, min(65536, maximum + 1 - len(chunks)))
            if not part: break
            chunks.extend(part)
        _require(len(chunks) <= maximum, 'kernel record exceeds bound')
        return bytes(chunks)
    finally: os.close(fd)

def _fields(raw):
    rows = [line.split(b':', 1) for line in raw.splitlines()]
    _require(all(len(row) == 2 for row in rows), 'malformed status')
    result = {key: value.strip() for key, value in rows}
    _require(len(rows) == len(result), 'duplicate status field')
    return result

def _mounts(proc, cgroup):
    pid = os.getpid()
    _require(_fs_type(proc) == 0x9fa0 and _fs_type(cgroup) == 0x63677270
             and not os.fstatvfs(cgroup).f_flag & os.ST_RDONLY, 'kernel filesystems differ')
    raw = _read_kernel(proc, f'{pid}/mountinfo', 512 * 1024)
    for fd, point, fs in ((proc,b'/proc',b'proc'),(cgroup,b'/sys/fs/cgroup',b'cgroup2')):
        mid = fixture_stage._mount_id(fd)
        hits = []
        for line in raw.splitlines():
            left, separator, right = line.partition(b' - ')
            _require(separator, 'mountinfo malformed')
            a, b = left.split(), right.split()
            _require(len(a) >= 6 and len(b) >= 3, 'mountinfo malformed')
            if a[0] == str(mid).encode():
                options = set(a[5].split(b',')) | set(b[2].split(b','))
                _require(not any(x.startswith((b'hidepid=',b'subset=')) for x in options),
                         'kernel mount hides process visibility')
                hits.append((a[3],a[4],b[0]))
            if a[4].startswith(point+b'/'):
                component = a[4][len(point)+1:].split(b'/',1)[0]
                _require(fs == b'proc' and not (component.isdigit() or component in (b'self',b'thread-self')),
                         'kernel custody subtree contains a mount')
        _require(hits == [(b'/',point,fs)], 'kernel mount root differs')

def _local_supervisor(proc):
    from . import protected_service
    protected_service._local_manager()
    with ExitStack() as checked:
        systemd_dir = _dir(checked, Path('/usr/lib/systemd'))
        _, systemd_fd = _read(checked, systemd_dir, 'systemd', 32*1024*1024, readonly=True)
        _require(os.fstat(systemd_fd).st_mode & 0o111
                 and os.path.samestat(os.fstat(systemd_fd), os.stat('1/exe',dir_fd=proc)),
                 'PID 1 executable custody differs')
    pid = os.getpid()
    status = _fields(_read_kernel(proc, f'{pid}/status', 32768))
    _require(status.get(b'PPid') == b'1' and status.get(b'Threads') == b'1'
             and status.get(b'NoNewPrivs') == b'1' and status.get(b'Seccomp') == b'2'
             and int(status.get(b'CapAmb', b'1'),16) == 0 and int(status.get(b'CapInh', b'1'),16) == 0,
             'supervisor task protections differ')
    required = sum(1 << bit for bit in (0,1,3,5,6,7,19))
    _require(all(int(status.get(key,b'0'),16) == required for key in (b'CapPrm',b'CapEff',b'CapBnd'))
             and not int(status.get(b'SigIgn',b'0'),16) & (1 << (signal.SIGCHLD - 1))
             and not int(status.get(b'SigCgt',b'0'),16) & (1 << (signal.SIGCHLD - 1))
             and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
             and not signal.pthread_sigmask(signal.SIG_BLOCK, []),
             'supervisor capabilities unavailable')
    _require(_read_kernel(proc, f'{pid}/uid_map').split() == [b'0',b'0',b'4294967295']
             and _read_kernel(proc, f'{pid}/gid_map').split() == [b'0',b'0',b'4294967295']
             and _read_kernel(proc, f'{pid}/task/{pid}/children') == b'', 'supervisor mapping or children differ')
    for ns in ('pid','user','cgroup'):
        _require(os.path.samestat(os.stat(f'1/ns/{ns}',dir_fd=proc),os.stat(f'{pid}/ns/{ns}',dir_fd=proc)), 'manager namespace differs')
    for ns in ('mnt','net'):
        _require(not os.path.samestat(os.stat(f'1/ns/{ns}',dir_fd=proc),os.stat(f'{pid}/ns/{ns}',dir_fd=proc)), 'private namespace unavailable')
    _require(_read_kernel(proc,'1/comm') == b'systemd\n' and _read_kernel(proc,'1/cgroup') == b'0::/init.scope\n'
             and os.path.samestat(os.stat('1/root',dir_fd=proc),os.stat('/')), 'PID 1 custody differs')

def _children(fd):
    with os.scandir(fd) as items: return sorted(x.name for x in items if x.is_dir(follow_symlinks=False))

def _cgroup_check(root, supervisor):
    pid = str(os.getpid()).encode() + b'\n'
    _require(os.getxattr(root,'user.delegate') == b'1' and _read_kernel(root,'cgroup.procs') == b''
             and _read_kernel(supervisor,'cgroup.procs') == pid and _read_kernel(supervisor,'cgroup.threads') == pid
             and _children(root) == ['supervisor'] and _children(supervisor) == [], 'delegation membership differs')
    for fd in (root, supervisor):
        _require(_read_kernel(fd,'cgroup.type') == b'domain\n' and b'populated 1' in _read_kernel(fd,'cgroup.events').splitlines(), 'delegation state differs')
        for name in ('cgroup.procs','cgroup.threads','cgroup.subtree_control','cgroup.events','cgroup.type','cgroup.kill'):
            control = os.open(name,os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,dir_fd=fd)
            try:
                info = os.fstat(control)
                _require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022
                         and (name not in ('cgroup.procs','cgroup.kill') or info.st_mode & 0o200), 'delegation control differs')
            finally: os.close(control)

def _account(passwd, group, shadow):
    users = [x.split(b':') for x in passwd.splitlines()]
    groups = [x.split(b':') for x in group.splitlines()]
    secrets_rows = [x.split(b':') for x in shadow.splitlines()]
    _require(all(len(x)==7 and x[2].isdigit() and x[3].isdigit() for x in users)
             and all(len(x)==4 and x[2].isdigit() for x in groups) and all(len(x)==9 for x in secrets_rows), 'account files malformed')
    match = [x for x in users if x[0] == ACCOUNT or int(x[2]) == UID or int(x[3]) == GID]
    gm = [x for x in groups if x[0] == ACCOUNT or int(x[2]) == GID]
    sec = [x for x in secrets_rows if x[0] == ACCOUNT]
    _require(len(match)==len(gm)==len(sec)==1 and match[0][:4] == [ACCOUNT,b'x',b'60550',b'60550']
             and match[0][5:] == [b'/nonexistent',b'/usr/sbin/nologin']
             and gm[0] == [ACCOUNT,b'x',b'60550',b''] and sec[0][1].startswith((b'!',b'*'))
             and all(ACCOUNT not in x[3].split(b',') for x in groups), 'worker account is not exclusive and locked')

def _no_worker_process(proc):
    for name in os.listdir(proc):
        if not name.isdigit():
            continue
        try:
            raw = _read_kernel(proc, f'{name}/status', 32768)
        except OSError as error:
            if error.errno not in (errno.ENOENT, errno.ESRCH):
                raise
            # A task can exit after procfs enumeration. A missing status for a
            # task that still occupies the numeric name is a refusal.
            try:
                os.stat(name, dir_fd=proc, follow_symlinks=False)
            except OSError as lookup:
                if lookup.errno in (errno.ENOENT, errno.ESRCH):
                    continue
                raise
            raise
        status = _fields(raw)
        uids = status.get(b'Uid', b'').split()
        gids = status.get(b'Gid', b'').split()
        groups = status.get(b'Groups', b'').split()
        _require(len(uids) == len(gids) == 4 and all(x.isdigit() for x in uids + gids + groups)
                 and str(UID).encode() not in uids and str(GID).encode() not in gids + groups,
                 'worker identity is already active or process status unavailable')

def _fixtures(stack):
    root = _dir(stack, FIXTURE)
    _require(os.fstatvfs(root).f_flag & os.ST_RDONLY, 'fixture mount is not read-only')
    _require(set(os.listdir(root)) == {'.gitattributes','Cargo.lock','Cargo.toml','LICENSE','README.md','src'}, 'fixture roster differs')
    src = _held(stack, os.open('src', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root))
    _require(_safe(os.fstat(src),src) and set(os.listdir(src)) == {'lib.rs','operations.rs'}
             and fixture_stage._mount_id(src) == fixture_stage._mount_id(root), 'fixture source directory differs')
    result = {}
    for name in fixture_stage.FIXTURE:
        parent, leaf = (src,name[4:]) if name.startswith('src/') else (root,name)
        result[name], fd = _read(stack,parent,leaf,16384,readonly=True)
        _require(fixture_stage._mount_id(fd) == fixture_stage._mount_id(root), 'fixture member crossed mount')
    fixture_stage.build_checkout(result)
    return result

def prepare_index(custody_stack):
    """Admit one service cgroup and reserve the fixed fixture; no launch.

    The caller has validated the service grant, provider/manager binding and
    release mount. This function owns fds through custody_stack, and a failed
    reservation is intentionally left for service-manager/root cleanup.
    """
    _require(type(custody_stack) is ExitStack and sys.platform == 'linux' and os.uname().machine == 'x86_64'
             and os.getresuid() == os.getresgid() == (0,0,0), 'requires the fixed root service')
    stack = custody_stack
    proc = _dir(stack, Path('/proc')); cg = _dir(stack, Path('/sys/fs/cgroup'))
    _mounts(proc,cg); _local_supervisor(proc)
    delegation = _dir(stack, Path('/sys/fs/cgroup' + CGROUP))
    supervisor = _dir(stack, Path('/sys/fs/cgroup' + SUPERVISOR))
    _require(fixture_stage._mount_id(cg) == fixture_stage._mount_id(delegation) == fixture_stage._mount_id(supervisor), 'delegation crossed mount')
    _cgroup_check(delegation, supervisor)
    etc = _dir(stack,Path('/etc'))
    records = [_read(stack,etc,n,128*1024,shadow=(n == 'shadow'))[0] for n in ('passwd','group','shadow')]
    _account(*records)
    _no_worker_process(proc)
    binarydir = _dir(stack,GIT_DIRECTORY)
    py, pyfd = _read(stack,binarydir,INTERPRETER.name,INTERPRETER_PIN[0],readonly=True)
    _require((len(py),sha256(py).hexdigest()) == INTERPRETER_PIN and os.fstat(pyfd).st_mode & 0o111, 'interpreter differs')
    _, gitfd = _read(stack,binarydir,'git',16*1024*1024,readonly=True)
    _require(os.fstat(gitfd).st_mode & 0o111, 'git is not executable')
    source = _fixtures(stack)
    anchor = _dir(stack,ANCHOR)
    _require(stat.S_IMODE(os.fstat(anchor).st_mode) == 0o755 and not os.fstatvfs(anchor).f_flag & os.ST_RDONLY
             and not os.listdir(anchor), 'checkout anchor is not fresh and writable')
    leaf = 'attempt-' + secrets.token_hex(16)
    os.mkdir(leaf,0o755,dir_fd=anchor)
    reservation = _held(stack,os.open(leaf,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=anchor))
    os.fchown(reservation,0,0); os.fchmod(reservation,0o755)
    st = os.fstat(reservation)
    _require(os.path.samestat(st,os.stat(leaf,dir_fd=anchor,follow_symlinks=False)) and _safe(st,reservation)
             and fixture_stage._mount_id(anchor) == fixture_stage._mount_id(reservation), 'reservation custody differs')
    fixture_stage.provision(reservation,UID,GID,source)
    _cgroup_check(delegation,supervisor)
    _local_supervisor(proc)
    _no_worker_process(proc)
    for path, original in ((ANCHOR,anchor), (Path('/sys/fs/cgroup' + CGROUP),delegation),
                           (Path('/sys/fs/cgroup' + SUPERVISOR),supervisor)):
        reopened = _dir(stack,path)
        _require(os.path.samestat(os.fstat(original),os.fstat(reopened))
                 and fixture_stage._mount_id(original) == fixture_stage._mount_id(reopened),
                 'held directory name or mount changed during staging')
    reopened = _held(stack,os.open(leaf,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=anchor))
    _require(os.path.samestat(os.fstat(reservation),os.fstat(reopened)) and _safe(os.fstat(reopened),reopened)
             and fixture_stage._mount_id(anchor) == fixture_stage._mount_id(reservation) == fixture_stage._mount_id(reopened),
             'held reservation name or mount changed during staging')
    from .protected_service import IndexInputs
    return IndexInputs(Host(delegation,CGROUP,UID,GID,*INTERPRETER_PIN), ANCHOR/leaf, anchor, reservation, GIT_DIRECTORY)
