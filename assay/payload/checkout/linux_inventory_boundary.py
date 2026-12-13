#!/usr/bin/env python3
"""Synthetic cgroup-v2 proof for a dedicated, root-owned systemd service."""

import ctypes
import hashlib
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import time


CGROUP = Path('/sys/fs/cgroup')
UNIT = '/system.slice/ledgerful-inventory-boundary.service'
CAPTURE_UNIT = '/system.slice/ledgerful-inventory-capture.service'
STDOUT_LIMIT = 64 * 1024 * 1024
STDERR_LIMIT = 64 * 1024
CLEANUP_RESERVE = 3.0
MODES = ('exact', 'overflow', 'exit-94', 'timeout', 'expired')
SCRIPT = Path(__file__).resolve()
PR_SET_NO_NEW_PRIVS = 38
LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.prctl.argtypes = (ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
                      ctypes.c_ulong, ctypes.c_ulong)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def membership():
    matches = [line.removeprefix('0::') for line in
               Path('/proc/self/cgroup').read_text().splitlines() if line.startswith('0::')]
    require(len(matches) == 1, 'missing unified cgroup membership')
    return matches[0]


def populate_file(path, value):
    path.write_text(f'{value}\n', encoding='ascii')


def populated(group):
    fields = dict(line.split() for line in (group / 'cgroup.events').read_text().splitlines())
    require(fields.get('populated') in {'0', '1'}, 'missing populated state')
    return fields['populated'] == '1'


def remaining(deadline):
    return max(0, deadline - time.monotonic())


def await_state(group, expected, deadline):
    while remaining(deadline) > 0:
        if populated(group) == expected:
            return
        time.sleep(min(0.01, remaining(deadline)))
    raise TimeoutError(f'group {group.name} did not reach populated={int(expected)}')


def fixture(mode):
    if mode == 'descendant':
        if os.fork() != 0:
            return
        os.setsid()
        if os.fork() != 0:
            os._exit(0)
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines())
    report = {'uid': os.getuid(), 'gid': os.getgid(), 'groups': os.getgroups(),
              'cgroup': membership(), 'no_new_privs': status['NoNewPrivs'].strip(),
              'cap_eff': int(status['CapEff'], 16), 'cap_prm': int(status['CapPrm'], 16),
              'detached': mode == 'descendant'}
    os.write(sys.stdout.fileno(), (json.dumps(report) + '\n').encode('ascii'))
    if mode == 'descendant':
        # Keep the inherited stdout pipe open until the cgroup is killed.
        time.sleep(60)
        os._exit(92)


def enter_then_drop(leaf, uid, gid):
    # The supervisor is single-threaded, and only trusted setup runs before exec.
    populate_file(leaf / 'cgroup.procs', os.getpid())
    os.setgroups([])
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)
    if LIBC.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number))
    require(os.getresuid() == (uid,) * 3 and os.getresgid() == (gid,) * 3
            and not os.getgroups() and membership() == '/' + str(leaf.relative_to(CGROUP)),
            'fixture did not enter its unprivileged payload cgroup')


def probe(group, mode, uid, gid, launch_deadline, deadline):
    require(remaining(launch_deadline) > 0, 'shared launch deadline exhausted')
    group.mkdir(mode=0o755)
    leaf = group / 'payload'
    leaf.mkdir(mode=0o755)
    require((group / 'cgroup.type').read_text().strip() == 'domain', 'expected a domain cgroup')
    require((group / 'cgroup.kill').is_file(), 'kernel cgroup.kill is unavailable')
    process = None

    try:
        process = subprocess.Popen(
            [sys.executable, '-I', str(SCRIPT), '--fixture', mode],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd='/', env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'},
            close_fds=True, preexec_fn=lambda: enter_then_drop(leaf, uid, gid),
        )
        require(process.wait(timeout=remaining(launch_deadline)) == 0, 'fixture parent failed')
        ready, _, _ = select.select([process.stdout], [], [], remaining(launch_deadline))
        require(ready, 'fixture did not report before the launch deadline')
        # Each fixture writes exactly one short, atomic pipe record.
        report = json.loads(os.read(process.stdout.fileno(), 4096))
        if mode == 'descendant':
            # The nested leaf is populated after the direct process is reaped.
            require(populated(group), 'detached descendant escaped the boundary')
            populate_file(group / 'cgroup.kill', 1)
        await_state(group, False, deadline)
        output, errors = process.communicate(timeout=remaining(deadline))
        require(not output and not errors, 'fixture reported unexpected pipe output')
        require(report == {'uid': uid, 'gid': gid, 'groups': [],
                           'cgroup': '/' + str(leaf.relative_to(CGROUP)),
                           'no_new_privs': '1', 'cap_eff': 0, 'cap_prm': 0,
                           'detached': mode == 'descendant'},
                'first executable did not see expected credentials and cgroup')
        require(remaining(deadline) > 0, 'proof exceeded the shared deadline')
        return report
    finally:
        if populated(group):
            populate_file(group / 'cgroup.kill', 1)
            await_state(group, False, deadline)
        if process is not None:
            process.wait(timeout=remaining(deadline))
            process.stdout.close()
            process.stderr.close()
        leaf.rmdir()
        group.rmdir()


def prepare_supervisor(uid, gid, unit):
    require(sys.platform == 'linux' and os.geteuid() == 0, 'requires Linux system service')
    require(uid > 0 and gid > 0, 'fixture requires a non-root uid and gid')
    require(Path('/proc/1/comm').read_text().strip() == 'systemd', 'PID 1 is not systemd')
    mounts = [line.split(' - ', 1) for line in Path('/proc/self/mountinfo').read_text().splitlines()]
    require(any(left.split()[3:5] == ['/', str(CGROUP)] and right.split()[0] == 'cgroup2'
                for left, right in mounts), 'root-mounted unified cgroup v2 is unavailable')
    require(membership() == unit, 'unexpected or missing dedicated service cgroup')
    root = CGROUP / unit.lstrip('/')
    require(os.getxattr(root, 'user.delegate') == b'1', 'systemd cgroup delegation missing')
    require(root.stat().st_uid == 0, 'service cgroup is not root-owned')
    supervisor = root / 'supervisor'
    supervisor.mkdir(mode=0o755)
    populate_file(supervisor / 'cgroup.procs', os.getpid())
    return root


def main(uid, gid):
    root = prepare_supervisor(uid, gid, UNIT)
    start = time.monotonic()
    launch_deadline, deadline = start + 6, start + 8
    normal = probe(root / 'normal', 'normal', uid, gid, launch_deadline, deadline)
    detached = probe(root / 'detached', 'descendant', uid, gid, launch_deadline, deadline)
    require(membership() == f'{UNIT}/supervisor', 'supervisor moved into payload boundary')
    # Exercise the launch guard with an exhausted deadline before creating a group.
    denied = root / 'expired'
    try:
        probe(denied, 'normal', uid, gid, start, deadline)
    except RuntimeError as error:
        require(str(error) == 'shared launch deadline exhausted' and not denied.exists(),
                'expired launch did not fail closed')
    else:
        raise RuntimeError('expired launch unexpectedly succeeded')
    print(json.dumps({'result': 'pass', 'kernel': os.uname().release,
                      'normal': normal, 'detached': detached, 'expired_launch': 'denied',
                      'elapsed_seconds': round(time.monotonic() - start, 3)}), flush=True)


class Capture:
    """Hash the exact bounded retained prefix. Track EOF independently."""

    def __init__(self, limit):
        self.limit = limit
        self.retained = 0
        self.sha = hashlib.sha256()
        self.overflow = False
        self.eof = False

    def consume(self, fd):
        available = self.limit - self.retained
        chunk = os.read(fd, 65536 if self.overflow else min(65536, available + 1))
        if not chunk:
            self.eof = True
            return
        if not self.overflow:
            self.sha.update(chunk[:available])
            self.retained += min(available, len(chunk))
            self.overflow = len(chunk) > available

    def receipt(self):
        return {'limit': self.limit, 'bytes_retained': self.retained,
                'bytes_observed_at_least': self.retained + int(self.overflow),
                'sha256': self.sha.hexdigest(), 'overflow': self.overflow, 'eof': self.eof}


def pipe_tick(pipes, cutoff):
    if not pipes:
        time.sleep(min(0.01, remaining(cutoff)))
        return
    ready, _, _ = select.select(pipes, [], [], min(0.01, remaining(cutoff)))
    for fd in ready:
        capture = pipes[fd]
        capture.consume(fd)
        if capture.eof:
            del pipes[fd]


def bounded_capture(root, mode, uid, gid, cutoff, deadline):
    """Only fixed synthetic commands are admissible under the dedicated service."""
    require(mode in MODES and membership() == f'{CAPTURE_UNIT}/supervisor',
            'unknown fixture or untrusted launch boundary')
    started = time.monotonic()
    require(cutoff <= deadline - CLEANUP_RESERVE, 'cleanup reserve is missing')
    stdout, stderr = Capture(STDOUT_LIMIT), Capture(STDERR_LIMIT)
    argv = [sys.executable, '-I', str(SCRIPT), '--capture-fixture', mode]
    group = root / mode
    leaf = group / 'payload'
    process = None
    exit_code = None
    pipes = {}
    terminal = 'deadline-exhausted'
    cleanup = 'not-started'
    empty = None
    had_descendant = False
    if remaining(cutoff) > 0:
        group.mkdir(mode=0o755)
        try:
            leaf.mkdir(mode=0o755)
            require((group / 'cgroup.type').read_text().strip() == 'domain'
                    and (group / 'cgroup.kill').is_file(), 'domain kernel kill boundary missing')
            if remaining(cutoff) > 0:
                process = subprocess.Popen(
                    argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    cwd='/', env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'},
                    close_fds=True, preexec_fn=lambda: enter_then_drop(leaf, uid, gid),
                )
                terminal = 'timeout'
                pipes = {process.stdout.fileno(): stdout, process.stderr.fileno(): stderr}
                while remaining(cutoff) > 0:
                    exit_code = process.poll()
                    if exit_code is not None:
                        active = populated(group)
                        had_descendant |= active
                        if not pipes and not active:
                            terminal = 'success' if exit_code == 0 else 'process-failed'
                            break
                    pipe_tick(pipes, cutoff)
                    if stdout.overflow or stderr.overflow:
                        terminal = 'stdout-overflow' if stdout.overflow else 'stderr-overflow'
                        break
        except (OSError, RuntimeError, subprocess.SubprocessError):
            terminal = 'collector-error'
        finally:
            try:
                if populated(group):
                    populate_file(group / 'cgroup.kill', 1)
                while remaining(deadline) > 0:
                    exit_code = process.poll() if process is not None else None
                    empty = not populated(group)
                    if empty and not pipes and (process is None or exit_code is not None):
                        leaf.rmdir()
                        group.rmdir()
                        cleanup = 'observed'
                        break
                    pipe_tick(pipes, deadline)
                else:
                    cleanup = 'unproven'
            except (OSError, RuntimeError):
                cleanup = 'unproven'
            finally:
                if process is not None:
                    process.stdout.close()
                    process.stderr.close()
    return {'mode': mode, 'argv': argv, 'result': 'cleanup-unproven' if cleanup == 'unproven' else terminal,
            'command_result': terminal, 'exit_code': exit_code, 'cleanup': cleanup,
            'kernel_populated': None if empty is None else int(not empty),
            'descendant_after_parent_exit': had_descendant,
            'stdout': stdout.receipt(), 'stderr': stderr.receipt(),
            'seconds': round(time.monotonic() - started, 6)}


def capture_fixture(mode):
    if mode in ('exact', 'overflow'):
        chunk = b'x' * 65536
        for _ in range(STDOUT_LIMIT // len(chunk)):
            sys.stdout.buffer.write(chunk)
        if mode == 'overflow':
            sys.stdout.buffer.write(b'y')
        sys.stdout.buffer.flush()
    elif mode == 'exit-94':
        sys.stderr.buffer.write(b'native fixture exit 94\n')
        sys.stderr.buffer.flush()
        raise SystemExit(94)
    elif mode == 'timeout':
        fixture('descendant')
    else:
        raise RuntimeError('admission-denial fixture was launched')


def capture_main(uid, gid):
    root = prepare_supervisor(uid, gid, CAPTURE_UNIT)
    start = time.monotonic()
    deadline = start + 14
    cutoff = deadline - CLEANUP_RESERVE
    records = {}
    for mode in ('exact', 'overflow', 'exit-94', 'expired', 'timeout'):
        records[mode] = bounded_capture(root, mode, uid, gid, start if mode == 'expired' else cutoff, deadline)
        # Retain each typed record even when a subsequent synthetic assertion fails.
        print(json.dumps(records[mode]), flush=True)
    for mode in ('exact', 'overflow', 'exit-94', 'timeout'):
        record = records[mode]
        require(record['cleanup'] == 'observed' and record['kernel_populated'] == 0
                and record['stdout']['eof'] and record['stderr']['eof']
                and not (root / mode).exists(), f'{mode}: cleanup and EOF were not proved')
    exact, overflow, failed = (records[mode] for mode in ('exact', 'overflow', 'exit-94'))
    expected = hashlib.sha256()
    block = b'x' * 65536
    for _ in range(STDOUT_LIMIT // len(block)):
        expected.update(block)
    for record in (exact, overflow):
        require(record['stdout']['bytes_retained'] == STDOUT_LIMIT
                and record['stdout']['sha256'] == expected.hexdigest()
                and record['stderr']['bytes_retained'] == 0, 'bounded raw prefix differs')
    require(exact['result'] == 'success' and exact['exit_code'] == 0
            and not exact['stdout']['overflow'], 'exact 64 MiB fixture did not succeed')
    require(overflow['result'] == 'stdout-overflow' and overflow['stdout']['overflow']
            and overflow['stdout']['bytes_observed_at_least'] == STDOUT_LIMIT + 1,
            '64 MiB + 1 fixture did not prove overflow')
    error = b'native fixture exit 94\n'
    require(failed['result'] == 'process-failed' and failed['exit_code'] == 94
            and failed['stderr']['sha256'] == hashlib.sha256(error).hexdigest()
            and failed['stderr']['bytes_retained'] == len(error), 'native exit 94 evidence differs')
    expired = records['expired']
    require(expired['result'] == 'deadline-exhausted' and expired['cleanup'] == 'not-started'
            and not (root / 'expired').exists(), 'expired fixture was admitted')
    timed = records['timeout']
    timed_report = {'uid': uid, 'gid': gid, 'groups': [],
                    'cgroup': f'{CAPTURE_UNIT}/timeout/payload',
                    'no_new_privs': '1', 'cap_eff': 0, 'cap_prm': 0, 'detached': True}
    timed_raw = (json.dumps(timed_report) + '\n').encode('ascii')
    require(timed['result'] == 'timeout' and timed['descendant_after_parent_exit'] and timed['exit_code'] == 0
            and timed['stdout']['sha256'] == hashlib.sha256(timed_raw).hexdigest()
            and timed['stdout']['bytes_retained'] == len(timed_raw),
            'detached inherited-pipe timeout was not proved')
    require(remaining(deadline) > 0 and membership() == f'{CAPTURE_UNIT}/supervisor',
            'typed suite exceeded shared deadline or supervisor moved')
    print(json.dumps({'result': 'pass', 'shared_deadline_seconds': 14, 'cleanup_reserve_seconds': 3}),
          flush=True)


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--capture-suite':
        capture_main(int(sys.argv[2]), int(sys.argv[3]))
    elif len(sys.argv) == 3 and sys.argv[1] == '--capture-fixture':
        require(sys.argv[2] in MODES and os.geteuid() > 0 and membership().startswith(CAPTURE_UNIT + '/'),
                'capture fixture requires the hosted unprivileged payload')
        capture_fixture(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == '--fixture':
        require(sys.argv[2] in {'normal', 'descendant'}, 'unknown fixture')
        fixture(sys.argv[2])
    else:
        require(len(sys.argv) == 3, 'supply fixture uid and gid')
        main(int(sys.argv[1]), int(sys.argv[2]))
