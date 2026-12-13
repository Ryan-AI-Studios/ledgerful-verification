"""Observe one natural 0549 service invocation and report only verified completion."""

import os
import sys
os.write(2, b"0549-stage:trial-entry\n")

import argparse
from contextlib import contextmanager
import ctypes
import json
import os
from pathlib import Path
import re
import runpy
import select
import stat
import subprocess
import sys
import time
from types import SimpleNamespace


host = SimpleNamespace(**runpy.run_path(str(Path(__file__).with_name("staging.py"))))
require, command, decimal = host.require, host.command, host.decimal
UNIT, CGROUP, ANCHOR, SYSTEMCTL = host.UNIT, host.CGROUP, host.ANCHOR, host.SYSTEMCTL
MANAGER = "org.freedesktop.systemd1"
MANAGER_PATH = "/org/freedesktop/systemd1"
JOURNALCTL = "/usr/bin/journalctl"
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
CONTROL_SNAPSHOT = Path("/run/ledgerful-0549-assay-controls")
CONTROL_NAMES = {"closure.py", "staging.py", "trial.py"}
PROOF_US = 131_000_000
COMPLETION = "0549 generated checkout complete and torn down"
MANAGER_SETTINGS = {
    "Id": UNIT, "LoadState": "loaded", "FragmentPath": str(host.UNIT_PATH),
    "DropInPaths": "", "NeedDaemonReload": "no", "Transient": "no", "Slice": "system.slice",
    "Delegate": "yes", "DelegateSubgroup": "supervisor", "Type": "exec", "ExitType": "main",
    "User": "root", "Group": "root", "WorkingDirectory": "/",
    "Restart": "no", "RemainAfterExit": "no",
    "KillMode": "control-group", "SendSIGKILL": "yes", "SendSIGHUP": "no",
    "TimeoutStopFailureMode": "terminate", "ProtectSystem": "strict", "ProtectHome": "yes",
    "PrivateNetwork": "yes", "NoNewPrivileges": "yes", "RestrictNamespaces": "yes",
    "StandardInput": "null", "StandardOutput": "journal", "StandardError": "journal",
}
EXEC_SIGNATURE = "a(sasbttttuii)"
MANAGER_TYPED = {
    "RuntimeMaxUSec": ("t", 140_000_000), "TimeoutStopUSec": ("t", 2_000_000),
    "RuntimeRandomizedExtraUSec": ("t", 0), "KillSignal": ("i", 15), "FinalKillSignal": ("i", 9),
    "ReadOnlyPaths": ("as", [str(host.INSTALL_ROOT), "/usr", "/etc"]),
    "ReadWritePaths": ("as", ["/sys/fs/cgroup", str(ANCHOR)]),
    "Environment": ("as", ["LC_ALL=C"]),
    "UnsetEnvironment": ("as", ["LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "PYTHONPATH",
                                "PYTHONHOME", "PYTHONSTARTUP"]),
    "RestrictAddressFamilies": ("(bas)", [True, ["AF_UNIX"]]),
    "CapabilityBoundingSet": ("t", sum(1 << value for value in (0, 1, 3, 5, 6, 7, 19))),
    "AmbientCapabilities": ("t", 0), "LimitNOFILE": ("t", 4096), "LimitNOFILESoft": ("t", 4096),
    "UMask": ("u", 0o077),
    **{name: (EXEC_SIGNATURE, []) for name in ("ExecCondition", "ExecStartPre", "ExecStartPost",
                                                "ExecStop", "ExecStopPost", "ExecReload")},
}
STATES = ("ActiveState", "SubState", "InvocationID", "MainPID", "ControlPID", "NRestarts",
          "Result", "ExecMainPID", "ExecMainCode", "ExecMainStatus", "ExecMainStartTimestampMonotonic",
          "ExecMainExitTimestampMonotonic", "ControlGroup")


def mono_us():
    return time.monotonic_ns() // 1000


def properties(names):
    output = command(SYSTEMCTL, "--system", "--no-pager", "--all",
                     "--property=" + ",".join(names), "show", UNIT)
    values = {}
    for row in output.splitlines():
        name, separator, value = row.partition("=")
        require(separator and name in names and name not in values, "manager property output differs")
        values[name] = value
    require(set(values) == set(names), "manager properties missing")
    return values


def service_property(name):
    object_path = MANAGER_PATH + "/unit/" + "".join(
        char if char.isalnum() else f"_{ord(char):02x}" for char in UNIT
    )
    message = json.loads(command("/usr/bin/busctl", "--system", "--json=short", "get-property",
                                 MANAGER, object_path, MANAGER + ".Service", name))
    require(set(message) == {"type", "data"}, "typed manager property output differs")
    return message["type"], message["data"]


def verify_manager(files):
    values = properties(MANAGER_SETTINGS)
    for key, expected in MANAGER_SETTINGS.items():
        require(values[key] == expected, "loaded manager property differs at " + key)
    for key, expected in MANAGER_TYPED.items():
        require(service_property(key) == expected, "typed manager property differs at " + key)
    signature, commands = service_property("ExecStart")
    python = str(host.PYTHON)
    require(signature == EXEC_SIGNATURE and len(commands) == 1 and len(commands[0]) == 10
            and commands[0][:3] == [python, [python, "-I", "-B", "-S", str(host.ENTRY)], False],
            "loaded exact invocation differs")
    for relative, raw in files.items():
        path = host.UNIT_PATH if relative == UNIT else host.INSTALL_ROOT / relative
        require(host.read_protected(path, len(raw)) == raw, "installed closure differs")


@contextmanager
def reference_unit():
    # Hold the manager's terminal exec status without changing unit settings.
    lib_path = host.LIB / "libsystemd.so.0"
    canonical = lib_path.resolve(strict=True)
    host.protected_directory(canonical.parent)
    require(canonical.parent == host.LIB and lib_path.lstat().st_uid == 0
            and canonical.is_file() and canonical.lstat().st_uid == 0
            and not canonical.lstat().st_mode & 0o022, "system bus library lacks host custody")
    lib = ctypes.CDLL(str(canonical))
    opaque = ctypes.c_void_p
    text = ctypes.c_char_p
    lib.sd_bus_open_system.argtypes = [ctypes.POINTER(opaque)]
    lib.sd_bus_set_method_call_timeout.argtypes = [opaque, ctypes.c_uint64]
    lib.sd_bus_call_method.argtypes = [opaque, text, text, text, text, opaque, opaque, text]
    lib.sd_bus_flush_close_unref.argtypes = [opaque]
    lib.sd_bus_flush_close_unref.restype = opaque
    bus = opaque()
    require(lib.sd_bus_open_system(ctypes.byref(bus)) >= 0 and bus, "system bus open failed")
    try:
        require(lib.sd_bus_set_method_call_timeout(bus, 3_000_000) >= 0, "system bus timeout failed")
        require(lib.sd_bus_call_method(bus, MANAGER.encode(), MANAGER_PATH.encode(),
                                      (MANAGER + ".Manager").encode(), b"RefUnit",
                                      None, None, b"s", UNIT.encode()) >= 0,
                "manager unit reference failed")
        yield
    finally:
        lib.sd_bus_flush_close_unref(bus)


def system_boot_id():
    value = BOOT_ID.read_text(encoding="ascii").strip()
    require(re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value), "boot ID differs")
    return value.replace("-", "")


def prove_executed_controls(expected):
    require(Path(__file__).parent == CONTROL_SNAPSHOT
            and isinstance(expected, dict) and expected.keys() == CONTROL_NAMES,
            "control snapshot path or roster differs")
    host.protected_directory(CONTROL_SNAPSHOT, exact_mode=0o700)
    require({path.name for path in CONTROL_SNAPSHOT.iterdir()} == CONTROL_NAMES,
            "control snapshot contains unexpected files")
    controls = {}
    for name in sorted(CONTROL_NAMES):
        path = CONTROL_SNAPSHOT / name
        info = path.lstat()
        require(stat.S_IMODE(info.st_mode) == 0o400 and 0 < info.st_size <= 64 * 1024,
                "control snapshot file mode or size differs")
        controls[name] = host.CLOSURE["digest"](host.read_protected(path, info.st_size))
    require(controls == expected, "control snapshot digest differs")
    return controls


def live_binding(snapshot, floor, seen):
    invocation = snapshot["InvocationID"]
    pid = decimal(snapshot["MainPID"])
    start = decimal(snapshot["ExecMainStartTimestampMonotonic"])
    expected_cgroup = "/" + CGROUP.relative_to("/sys/fs/cgroup").as_posix()
    if (snapshot["ActiveState"] in {"activating", "active"}
            and re.fullmatch("[0-9a-f]{32}", invocation) and invocation != "0" * 32
            and pid > 1 and decimal(snapshot["ExecMainPID"]) == pid and floor <= start <= seen
            and snapshot["ControlGroup"] == expected_cgroup):
        return invocation, pid, start, floor
    return None


def natural_run():
    os.write(2, b"0549-stage:invocation-initial-state\n")
    snapshot = properties(STATES)
    require(snapshot["ActiveState"] == "inactive" and snapshot["SubState"] == "dead"
            and snapshot["InvocationID"] in {"", "0" * 32} and snapshot["MainPID"] == "0"
            and snapshot["ExecMainPID"] == "0" and snapshot["ExecMainStartTimestampMonotonic"] == "0"
            and snapshot["NRestarts"] == "0" and host.absent(CGROUP), "prior service state exists")
    os.write(2, b"0549-stage:invocation-start-request\n")
    floor = mono_us()
    command(SYSTEMCTL, "--system", "--no-block", "--job-mode=fail", "start", UNIT)
    binding = None
    os.write(2, b"0549-stage:invocation-live-poll\n")
    while mono_us() < floor + 155_000_000:
        snapshot = properties(STATES)
        seen = mono_us()
        current = live_binding(snapshot, floor, seen)
        if current is not None:
            require(binding is None or binding == current, "service live binding changed")
            binding = current
        if snapshot["ActiveState"] in {"inactive", "failed"} and (
            decimal(snapshot["ExecMainExitTimestampMonotonic"]) >= floor
            or snapshot["ActiveState"] == "failed"
        ):
            return binding, snapshot
        time.sleep(0.01)
    raise host.Refusal("service terminal state was not observed")


def prove_terminal(binding, snapshot, boot_id):
    if not (snapshot["ActiveState"] == "inactive" and snapshot["SubState"] == "dead"
            and snapshot["Result"] == "success" and snapshot["MainPID"] == "0"
            and snapshot["ControlPID"] == "0" and snapshot["NRestarts"] == "0"
            and snapshot["ExecMainCode"] == "1" and snapshot["ExecMainStatus"] == "0"):
        result, code, status = snapshot.get("Result"), snapshot.get("ExecMainCode"), snapshot.get("ExecMainStatus")
        category = "terminal-other"
        if result == "timeout":
            category = "terminal-timeout"
        elif result in {"signal", "core-dump"} and code in {"2", "3"}:
            category = "terminal-signal"
        elif result == "exit-code" and code == "1" and isinstance(status, str) and status.isascii() and status.isdecimal() and len(status) <= 3:
            value = int(status)
            if 1 <= value <= 199:
                category = "terminal-child-nonzero"
            elif 200 <= value <= 255:
                category = "terminal-possible-manager-pre-exec"
        os.write(2, ("0549-reason:" + category + "\n").encode("ascii"))
    elif binding is None:
        os.write(2, b"0549-reason:terminal-live-binding-missing\n")
    require(snapshot["ActiveState"] == "inactive" and snapshot["SubState"] == "dead"
            and snapshot["Result"] == "success" and snapshot["MainPID"] == "0"
            and snapshot["ControlPID"] == "0" and snapshot["NRestarts"] == "0"
            and snapshot["ExecMainCode"] == "1" and snapshot["ExecMainStatus"] == "0",
            "service did not exit successfully")
    require(binding is not None, "live invocation, PID and monotonic start were not observed")
    invocation, pid, start, request = binding
    exit_time = decimal(snapshot["ExecMainExitTimestampMonotonic"])
    observed = mono_us()
    require(snapshot["InvocationID"] in {"", "0" * 32, invocation}
            and decimal(snapshot["ExecMainPID"]) == pid
            and decimal(snapshot["ExecMainStartTimestampMonotonic"]) == start
            and start <= exit_time <= observed,
            "terminal service binding differs")
    return {
        "boot_id": boot_id, "invocation_id": invocation, "main_pid": pid,
        "pre_request_monotonic_us": request, "start_monotonic_us": start,
        "exit_monotonic_us": exit_time, "terminal_observed_monotonic_us": observed,
        "exec_code": decimal(snapshot["ExecMainCode"]),
        "exit_status": decimal(snapshot["ExecMainStatus"]), "result": snapshot["Result"],
        "active_state": snapshot["ActiveState"], "sub_state": snapshot["SubState"],
    }


ISSUER_STAGES = {"initial-task", "stdio-inherited-fd", "kernel-cgroup", "supervisor",
                 "runtime-binding", "account-input", "anchor", "staged-modules", "startup-deadline",
                 'supervisor-pid1-exe',
                 'supervisor-pid1-trust',
                 'supervisor-pid1-file-type',
                 'supervisor-pid1-readonly',
                 'supervisor-pid1-comm',
                 'supervisor-pid1-cgroup',
                 'supervisor-pid1-root',
                 'supervisor-parent-pid',
                 'supervisor-thread-count',
                 'supervisor-no-new-privileges',
                 'supervisor-seccomp',
                 'supervisor-sigign-present',
                 'supervisor-sigchld-not-ignored',
                 'supervisor-sigcgt-present',
                 'supervisor-sigchld-not-caught',
                 'supervisor-ambient-capabilities',
                 'supervisor-inheritable-capabilities',
                 'supervisor-capability-sets',
                 'supervisor-cap-prm-malformed',
                 'supervisor-cap-prm-missing',
                 'supervisor-cap-prm-extra',
                 'supervisor-cap-prm-both',
                 'supervisor-cap-eff-malformed',
                 'supervisor-cap-eff-missing',
                 'supervisor-cap-eff-extra',
                 'supervisor-cap-eff-both',
                 'supervisor-cap-bnd-malformed',
                 'supervisor-cap-bnd-missing',
                 'supervisor-cap-bnd-extra',
                 'supervisor-cap-bnd-both',
                 'supervisor-uid-map',
                 'supervisor-gid-map',
                 'supervisor-children-empty',
                 'supervisor-open-systemd',
                 'supervisor-status-read',
                 'supervisor-namespace-same-pid',
                 'supervisor-namespace-same-user',
                 'supervisor-namespace-same-cgroup',
                 'supervisor-namespace-private-mnt',
                 'supervisor-namespace-private-net'}
ISSUER_STAGES |= {
    "supervisor-cap-" + field + "-" + relation + "-" + missing
    for field in ("prm", "eff", "bnd") for relation in ("missing", "both")
    for missing in ("chown", "dac-override", "fowner", "kill", "setgid", "setuid", "sys-ptrace", "multiple")
}

ISSUER_STAGES |= {
    "supervisor-cap-prm-missing-setuid-p1b-" + p1b + "-p1p-" + p1p + "-sb-" + sb + "-se-" + se
    for p1b in ("present", "missing", "unknown") for p1p in ("present", "missing", "unknown")
    for sb in ("present", "missing", "unknown") for se in ("present", "missing", "unknown")
}

ISSUER_PREFIX = "0549 issuer refused:"


def failure_journal_label(raw, boot_id, binding, exit_time, observed):
    if len(raw) > 65536:
        return "unknown"
    invocation, pid, start, floor = binding
    if not (floor <= start <= exit_time <= observed):
        return "unknown"
    matches = []
    generic = 0
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate journal field")
            result[key] = value
        return result
    try:
        lines = raw.splitlines()
        if not lines or len(lines) > 32:
            return "unknown"
        for line in lines:
            row = json.loads(line, object_pairs_hook=unique_object)
            if not isinstance(row, dict) or row.get("_SYSTEMD_UNIT") != UNIT or row.get("_BOOT_ID") != boot_id \
                    or row.get("_SYSTEMD_INVOCATION_ID") != invocation or row.get("_PID") != str(pid) \
                    or row.get("_TRANSPORT") != "stdout" or "_LINE_BREAK" in row:
                return "unknown"
            timestamp = decimal(row.get("__MONOTONIC_TIMESTAMP"))
            if not start <= timestamp <= observed:
                return "unknown"
            message = row.get("MESSAGE")
            if not isinstance(message, str):
                return "unknown"
            if message.startswith(ISSUER_PREFIX):
                label = message[len(ISSUER_PREFIX):]
                if label not in ISSUER_STAGES:
                    return "unknown"
                matches.append(label)
            elif message == "0549 generated checkout service refused":
                generic += 1
            else:
                return "unknown"
    except (KeyError, ValueError, TypeError, host.Refusal):
        return "unknown"
    return matches[0] if len(matches) == 1 and generic == 1 else "unknown"


def bounded_failure_journal(boot_id, binding, snapshot):
    if binding is None:
        return "live-binding-unobserved"
    invocation, pid, start, floor = binding
    try:
        exit_time = decimal(snapshot["ExecMainExitTimestampMonotonic"])
        observed = mono_us()
        if not (snapshot["InvocationID"] in {"", "0" * 32, invocation}
                and decimal(snapshot["ExecMainPID"]) == pid
                and decimal(snapshot["ExecMainStartTimestampMonotonic"]) == start
                and floor <= start <= exit_time <= observed):
            return "unknown"
        args = [JOURNALCTL, "--system", "--quiet", "--no-pager", "--output=json",
                "--output-fields=MESSAGE,_SYSTEMD_UNIT,_SYSTEMD_INVOCATION_ID,_BOOT_ID,_PID,_TRANSPORT,_LINE_BREAK",
                "_SYSTEMD_UNIT=" + UNIT, "_BOOT_ID=" + boot_id,
                "_SYSTEMD_INVOCATION_ID=" + invocation, "_PID=" + str(pid)]
        process = subprocess.Popen(args, env=host.ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 3
            data = bytearray()
            try:
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not select.select([process.stdout], [], [], remaining)[0]:
                        return "unknown"
                    chunk = os.read(process.stdout.fileno(), min(4096, 65537 - len(data)))
                    if not chunk:
                        break
                    data.extend(chunk)
                    if len(data) > 65536:
                        return "unknown"
                if process.wait(timeout=max(0.001, deadline - time.monotonic())) != 0:
                    return "unknown"
            finally:
                if process.poll() is None:
                    process.kill()
                    try:
                        process.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        pass
        finally:
            process.stdout.close()
        return failure_journal_label(bytes(data), boot_id, binding, exit_time, mono_us())
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, host.Refusal):
        return "unknown"


def journal_evidence(output, boot_id, binding, observed):
    invocation, pid, start, request = binding
    complete = [
        entry for row in output.splitlines()
        if (entry := json.loads(row)).get("MESSAGE") == COMPLETION
    ]
    require(len(complete) == 1, "journal completion record missing or duplicated")
    entry = complete[0]
    require(entry.get("_SYSTEMD_UNIT") == UNIT and entry.get("_SYSTEMD_INVOCATION_ID") == invocation
            and entry.get("_BOOT_ID") == boot_id and entry.get("_PID") == str(pid)
            and entry.get("_TRANSPORT") == "stdout" and "_LINE_BREAK" not in entry,
            "trusted completion journal identity differs")
    delivered = decimal(entry.get("__MONOTONIC_TIMESTAMP"))
    # systemd can record its execution timestamp after spawning the process.
    require(start <= delivered < request + PROOF_US and delivered <= observed,
            "journal completion delivery is outside the proof interval")
    return {
        "unit": entry["_SYSTEMD_UNIT"], "boot_id": entry["_BOOT_ID"],
        "invocation_id": entry["_SYSTEMD_INVOCATION_ID"], "pid": decimal(entry["_PID"]),
        "transport": entry["_TRANSPORT"], "delivery_monotonic_us": delivered,
        "observed_monotonic_us": observed,
    }


def prove_journal(boot_id, binding):
    command(JOURNALCTL, "--sync", timeout=8)
    invocation, _, _, _ = binding
    output = command(
        JOURNALCTL, "--system", "--quiet", "--no-pager", "--output=json",
        "--output-fields=MESSAGE,_SYSTEMD_UNIT,_SYSTEMD_INVOCATION_ID,_BOOT_ID,_PID,_TRANSPORT,_LINE_BREAK",
        "_SYSTEMD_UNIT=" + UNIT, "_BOOT_ID=" + boot_id, "_SYSTEMD_INVOCATION_ID=" + invocation,
        timeout=8,
    )
    return journal_evidence(output, boot_id, binding, mono_us())


def prove_anchor(fd):
    before = os.fstat(fd)
    host.protected_directory(ANCHOR, exact_mode=0o755)
    current = ANCHOR.lstat()
    entries = len(os.listdir(fd))
    require(os.path.samestat(before, current) and entries == 0, "original anchor differs")
    require(not os.fstatvfs(fd).f_flag & os.ST_RDONLY, "host anchor is read-only")
    return {"device": current.st_dev, "inode": current.st_ino, "entries": entries}


def prove_cleanup(fd, original_anchor, mount_id, boot_id):
    final_anchor = prove_anchor(fd)
    observed_boot = system_boot_id()
    observed_mount = host.verify_cgroup_mount()
    require(final_anchor == original_anchor, "anchor identity or emptiness changed")
    require(observed_boot == boot_id and observed_mount == mount_id,
            "host boot or cgroup mount changed")
    require(host.absent(CGROUP), "service cgroup has residue")
    return {
        "boot_id": observed_boot, "anchor_before": original_anchor, "anchor_after": final_anchor,
        "cgroup_mount_before": decimal(mount_id), "cgroup_mount_after": decimal(observed_mount),
        "service_cgroup": str(CGROUP), "service_cgroup_absent": True,
    }


def run(payload, expected_controls):
    phase = "public generated workflow"
    os.write(2, b"0549-stage:public-generated-workflow\n")
    try:
        sha, tree, run_id = host.verify_workflow()
        phase = "executed control snapshot"
        os.write(2, b"0549-stage:executed-control-snapshot\n")
        controls = prove_executed_controls(expected_controls)
        phase = "reviewed closure"
        os.write(2, b"0549-stage:reviewed-closure\n")
        files = host.CLOSURE["read_payload"](payload, host.ISSUER_SHA256, host.CLOSURE_SHA256)
        phase = "Ubuntu runtime preflight"
        os.write(2, b"0549-stage:ubuntu-runtime-preflight\n")
        version, mount_id = host.verify_runtime()
        boot_id = system_boot_id()
        phase = "fresh host and worker identity"
        os.write(2, b"0549-stage:fresh-host-and-worker-identity\n")
        host.verify_fresh()
        phase = "fixed staging"
        os.write(2, b"0549-stage:fixed-staging\n")
        host.stage(files)
        phase = "loaded manager"
        os.write(2, b"0549-stage:loaded-manager\n")
        with reference_unit():
            verify_manager(files)
            fd = os.open(ANCHOR, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                original_anchor = prove_anchor(fd)
                phase = "natural invocation"
                os.write(2, b"0549-stage:natural-invocation\n")
                binding, snapshot = natural_run()
                os.write(2, b"0549-stage:invocation-terminal-readback\n")
                if binding is None or snapshot.get("Result") != "success":
                    issuer_label = bounded_failure_journal(boot_id, binding, snapshot)
                    os.write(2, ("0549-issuer:" + issuer_label + "\n").encode("ascii"))
                manager = prove_terminal(binding, snapshot, boot_id)
                phase = "timestamp-bounded journal"
                os.write(2, b"0549-stage:timestamp-bounded-journal\n")
                journal = prove_journal(boot_id, binding)
                phase = "original anchor and cgroup"
                os.write(2, b"0549-stage:original-anchor-and-cgroup\n")
                prove_cleanup(fd, original_anchor, mount_id, boot_id)
                phase = "manager and closure recheck"
                os.write(2, b"0549-stage:manager-and-closure-recheck\n")
                verify_manager(files)
                cleanup = prove_cleanup(fd, original_anchor, mount_id, boot_id)
            finally:
                os.close(fd)
        return {
            "schema": "0549-linux-native-generated-checkout-v2",
            "result": "checkout-complete-and-torn-down",
            "source_sha": sha, "source_tree": tree, "run_id": run_id, "run_attempt": 1,
            "issuer_sha256": host.ISSUER_SHA256, "closure_sha256": host.CLOSURE_SHA256,
            "unit_sha256": host.CLOSURE["STAGE"][UNIT][1],
            "ubuntu_image": host.IMAGE, "provider_readback_run_id": host.PROVIDER_READBACK,
            "systemd_major": version, "executed_control_sha256": controls,
            "corroboration": {
                "proof_interval_us": PROOF_US, "manager": manager, "journal": journal, "cleanup": cleanup,
            },
        }
    except host.Refusal as error:
        print(f"0549 trial failed at {phase} ({error})", file=sys.stderr)
        return None
    except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as error:
        print(f"0549 trial failed at {phase} ({type(error).__name__})", file=sys.stderr)
        return None


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payload", type=Path, required=True)
    parser.add_argument("--verified-control-digests", type=json.loads, required=True)
    args = parser.parse_args()
    receipt = run(args.payload, args.verified_control_digests)
    if receipt is None:
        raise SystemExit(1)
    print(json.dumps(receipt, sort_keys=True, separators=(",", ":")))
