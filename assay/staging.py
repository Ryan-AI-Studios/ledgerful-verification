"""Root provisioning for the fixed generated native checkout proof."""

import json
import os
from pathlib import Path
import platform
import re
import runpy
import stat
import subprocess
import sys


CLOSURE = runpy.run_path(str(Path(__file__).with_name("closure.py")))
ISSUER_SHA256 = "0ad58b473ab9dfaf5e73136e4c08bd4069ed5c99d215b5b06fe542dee50861f6"
CLOSURE_SHA256 = "7094651819b07ffc595cc67c124a6081a5efd649e8cd09b446fc6a245aac935f"
REPOSITORY = "Ryan-AI-Studios/ledgerful-verification"
REF = "refs/heads/proof/0549-linux-public-native-invocation-diagnostic"
WORKFLOW_REF = REPOSITORY + "/.github/workflows/native-0549-linux-checkout.yml@" + REF
IMAGE = "20261129.29.1"
PROVIDER_READBACK = 49069636690
WORKER_ID = 60549
ACCOUNT = "ledgerful-0549-worker"
UNIT = CLOSURE["UNIT"]
UNIT_PATH = Path("/etc/systemd/system") / UNIT
INSTALL_ROOT = Path("/run/ledgerful-0549-code")
ENTRY = INSTALL_ROOT / CLOSURE["ISSUER"]
ANCHOR = Path("/var/lib/ledgerful-0549/checkout")
CGROUP = Path("/sys/fs/cgroup/system.slice") / UNIT
PYTHON = Path("/usr/bin/python3.12")
GIT = Path("/usr/bin/git")
LIB = Path("/usr/lib/x86_64-linux-gnu")
SYSTEMCTL = "/usr/bin/systemctl"
ENV = {"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C", "HOME": "/nonexistent",
       "SYSTEMD_COLORS": "0", "SYSTEMD_PAGER": "cat"}
RUNTIME_PINS = {
    PYTHON: (8020928, "e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f"),
    GIT: (4640384, "08ca4d2ee4d8915e86f1faaa52603752507c57af1d16d451dec9992bc9b6d801"),
    LIB / "ld-linux-x86-64.so.2": (
        236616, "5fc0940888e9d2e1a00e66d6b1a559c36364ee867683652e1074fa576952cc3f"),
    LIB / "libc.so.6": (
        2129424, "755a371e86cc9f564ab54f66140747700fb0a103f698f659f2060f707897e09a"),
    LIB / "libexpat.so.1": (
        190728, "072ae554df205fdea5da6491ad04d431253b6c311610a039a9293e8c3c50f717"),
    LIB / "libm.so.6": (
        952616, "5dcc4d25466e29ca390ed6fabb371c69b65dff6fa4e91c34561057a020d6994a"),
    LIB / "libpcre2-8.so.0": (
        625344, "6075a70c30fd7216b9214ae50f2def0ce835092b034088ed9bd64c6a376c740f"),
    LIB / "libz.so.1": (
        113000, "f61677c7bdb7c2aa2a243ea781bfd16afcb361cede7b4ef76127a9d8eb9a5242"),
}


class Refusal(RuntimeError):
    pass


def require(condition, reason):
    if not condition:
        raise Refusal(reason)


def command(*argv, result_codes=(0,), timeout=5):
    result = subprocess.run(
        argv, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=timeout, check=False,
    )
    require(result.returncode in result_codes, Path(argv[0]).name + " command failed")
    return result.stdout.decode("utf-8", "strict")


def decimal(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9]+", value), "invalid numeric evidence")
    return int(value, 10)


def absent(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    return False


def protected_directory(path, *, exact_mode=None, diagnostic_parent=None):
    for index, item in enumerate((path, *path.parents)):
        if diagnostic_parent and index < 2:
            os.write(2, f"0549-stage:fresh-parent-{diagnostic_parent}-{'leaf' if index == 0 else 'ancestor'}\n".encode("ascii"))
        try:
            info = item.lstat()
        except OSError:
            if diagnostic_parent:
                os.write(2, b"0549-reason:missing-or-lookup-error\n")
            raise
        if diagnostic_parent:
            if not stat.S_ISDIR(info.st_mode):
                os.write(2, b"0549-reason:non-directory\n")
            elif info.st_uid != 0 or info.st_gid != 0:
                os.write(2, b"0549-reason:owner-or-group\n")
            elif info.st_mode & 0o022:
                os.write(2, b"0549-reason:group-or-other-write\n")
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                and not info.st_mode & 0o022, "unprotected directory")
    if exact_mode is not None:
        require(stat.S_IMODE(path.lstat().st_mode) == exact_mode, "directory mode differs")


def read_protected(path, size):
    protected_directory(path.parent)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as stream:
        first = os.fstat(stream.fileno())
        require(stat.S_ISREG(first.st_mode) and first.st_uid == first.st_gid == 0
                and not first.st_mode & 0o022 and first.st_nlink == 1 and first.st_size == size,
                "unprotected file")
        raw = stream.read(size + 1)
        last = os.fstat(stream.fileno())
        require(len(raw) == size and os.path.samestat(first, last) and first.st_size == last.st_size
                and first.st_mtime_ns == last.st_mtime_ns and first.st_ctime_ns == last.st_ctime_ns
                and os.path.samestat(last, path.lstat()), "file changed during verification")
    return raw


def verify_workflow():
    env = os.environ
    sha = env.get("GITHUB_SHA", "")
    run_id = env.get("GITHUB_RUN_ID", "")
    tree = env.get("LEDGERFUL_0549_PROOF_TREE", "")
    require(sys.platform == "linux" and os.geteuid() == 0 and platform.machine() == "x86_64"
            and env.get("RUNNER_ENVIRONMENT") == "github-hosted" and env.get("RUNNER_OS") == "Linux"
            and env.get("RUNNER_ARCH") == "X64" and env.get("GITHUB_REPOSITORY") == REPOSITORY
            and env.get("GITHUB_REF") == REF and env.get("GITHUB_EVENT_NAME") == "push"
            and env.get("GITHUB_RUN_ATTEMPT") == "1" and env.get("GITHUB_WORKFLOW_SHA") == sha
            and env.get("GITHUB_WORKFLOW_REF") == WORKFLOW_REF and re.fullmatch("[0-9a-f]{40}", sha)
            and re.fullmatch("[0-9a-f]{40}", tree) and re.fullmatch("[1-9][0-9]*", run_id),
            "public hosted workflow differs")
    event = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_bytes())
    require(event["repository"]["private"] is False
            and event["repository"]["full_name"] == REPOSITORY and event["ref"] == REF
            and event["created"] is True and event["forced"] is False and event["deleted"] is False
            and event["before"] == "0" * 40 and event["after"] == sha, "initial public push differs")
    return sha, tree, int(run_id, 10)


def verify_cgroup_mount():
    rows = []
    for line in Path("/proc/self/mountinfo").read_text(encoding="ascii").splitlines():
        front, _, back = line.partition(" - ")
        fields = front.split()
        if len(fields) > 5 and fields[4] == "/sys/fs/cgroup":
            rows.append((fields, back.split()))
    require(len(rows) == 1, "host cgroup mount is ambiguous")
    fields, source = rows[0]
    require(fields[3] == "/" and "rw" in fields[5].split(",") and len(source) == 3
            and source[0] == "cgroup2" and "rw" in source[2].split(","), "host cgroup2 differs")
    protected_directory(CGROUP.parent)
    return fields[0]


def verify_runtime():
    version = os.environ.get("ImageVersion", "")
    if os.environ.get("ImageOS") != "ubuntu24" or version != IMAGE:
        observed = version if re.fullmatch(r"[0-9]{8}\.[0-9]{1,4}\.[0-9]{1,4}", version) else "unknown"
        raise Refusal("approved Ubuntu image differs (observed " + observed + ")")
    release = Path("/usr/lib/os-release").read_text(encoding="ascii").splitlines()
    require("ID=ubuntu" in release and 'VERSION_ID="24.04"' in release, "Ubuntu release differs")
    for path, (size, digest) in RUNTIME_PINS.items():
        canonical = path.resolve(strict=True)
        require(canonical.parent == path.parent and path.lstat().st_uid == 0
                and (path not in {PYTHON, GIT} or canonical == path), "runtime alias differs")
        require(CLOSURE["digest"](read_protected(canonical, size)) == digest,
                "installed runtime digest differs at " + path.name)
    require(Path("/lib64/ld-linux-x86-64.so.2").resolve(strict=True) == LIB / "ld-linux-x86-64.so.2"
            and absent(Path("/etc/ld.so.preload")), "runtime loader path differs")
    require(command(str(GIT), "--version") == "git version 2.56.1\n", "installed Git version differs")
    version = command(SYSTEMCTL, "--system", "--no-pager", "--property=Version", "--value", "show")
    match = re.match(r"^([0-9]+)\b", version)
    require(match is not None and int(match[1]) >= 255, "manager lacks systemd 255 support")
    return int(match[1]), verify_cgroup_mount()



def accounts():
    passwd, group, shadow = (
        Path("/etc", name).read_text(encoding="utf-8").splitlines()
        for name in ("passwd", "group", "shadow")
    )
    users = [row.split(":") for row in passwd]
    groups = [row.split(":") for row in group]
    secrets = [row.split(":") for row in shadow]
    require(all(len(row) == 7 for row in users) and all(len(row) == 4 for row in groups)
            and all(len(row) == 9 for row in secrets), "local account records differ")
    owners = [row for row in users if row[0] == ACCOUNT
              or WORKER_ID in (decimal(row[2]), decimal(row[3]))]
    group_owners = [row for row in groups if row[0] == ACCOUNT or decimal(row[2]) == WORKER_ID]
    secrets = [row for row in secrets if row[0] == ACCOUNT]
    require(all(ACCOUNT not in row[3].split(",") for row in groups), "supplementary reservation exists")
    return owners, group_owners, secrets


def verify_no_worker_tasks():
    for process in Path("/proc").iterdir():
        if not process.name.isdecimal():
            continue
        try:
            for task in (process / "task").iterdir():
                try:
                    lines = (task / "status").read_text(encoding="utf-8", errors="replace").splitlines()
                except FileNotFoundError:
                    continue
                for prefix in ("Uid:", "Gid:", "Groups:"):
                    values = [line.split()[1:] for line in lines if line.startswith(prefix)]
                    require(len(values) == 1 and (prefix == "Groups:" or len(values[0]) == 4)
                            and WORKER_ID not in map(decimal, values[0]), "live worker ID collision")
        except FileNotFoundError:
            continue


def verify_fresh():
    os.write(2, b"0549-stage:fresh-path-vacancy\n")
    for path in (INSTALL_ROOT, ANCHOR.parent, UNIT_PATH, CGROUP, Path("/nonexistent")):
        require(absent(path), "fixed path already exists")
    os.write(2, b"0549-stage:fresh-protected-parents\n")
    for parent, label in ((INSTALL_ROOT.parent, "install"), (ANCHOR.parent.parent, "state"),
                          (UNIT_PATH.parent, "service")):
        protected_directory(parent, diagnostic_parent=label)
    os.write(2, b"0549-stage:fresh-local-accounts\n")
    require(not any(accounts()), "local worker name or numeric ID already exists")
    os.write(2, b"0549-stage:fresh-nss\n")
    for database in ("passwd", "group"):
        for key in (ACCOUNT, str(WORKER_ID)):
            result = command("/usr/bin/getent", database, key, result_codes=(0, 2))
            require(result == "", "NSS worker name or numeric ID already exists")
    os.write(2, b"0549-stage:fresh-task-identity\n")
    verify_no_worker_tasks()
    os.write(2, b"0549-stage:fresh-systemd-unit-absence\n")
    before = command(SYSTEMCTL, "--system", "--no-pager", "--property=LoadState", "show",
                     UNIT, result_codes=(0, 1))
    require(before == "LoadState=not-found\n", "manager already sees a unit")


def write_fixed(path, raw, mode):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    with os.fdopen(os.open(path, flags, mode), "wb") as stream:
        stream.write(raw)
    require(stat.S_IMODE(path.lstat().st_mode) == mode and read_protected(path, len(raw)) == raw,
            "installed fixed file differs")


def stage(files):
    os.umask(0o022)
    for path in (INSTALL_ROOT, INSTALL_ROOT / "host", INSTALL_ROOT / "checkout",
                 INSTALL_ROOT / "checkout/inputs", ANCHOR.parent, ANCHOR):
        path.mkdir(mode=0o755)
        protected_directory(path, exact_mode=0o755)
    for relative, raw in files.items():
        if relative != UNIT:
            write_fixed(INSTALL_ROOT / relative, raw, 0o444)
    command("/usr/sbin/groupadd", "--gid", str(WORKER_ID), ACCOUNT)
    command("/usr/sbin/useradd", "--system", "--no-log-init", "--no-create-home", "--no-user-group",
            "--uid", str(WORKER_ID), "--gid", str(WORKER_ID), "--home-dir", "/nonexistent",
            "--shell", "/usr/sbin/nologin", "--password", "!", ACCOUNT)
    users, groups, secrets = accounts()
    require(len(users) == len(groups) == len(secrets) == 1
            and users[0][:4] == [ACCOUNT, "x", str(WORKER_ID), str(WORKER_ID)]
            and users[0][5:] == ["/nonexistent", "/usr/sbin/nologin"]
            and groups[0] == [ACCOUNT, "x", str(WORKER_ID), ""]
            and secrets[0][1].startswith(("!", "*"))
            and os.getgrouplist(ACCOUNT, WORKER_ID) == [WORKER_ID], "worker identity differs")
    verify_no_worker_tasks()
    write_fixed(UNIT_PATH, files[UNIT], 0o644)
    command(SYSTEMCTL, "--system", "daemon-reload", timeout=20)
