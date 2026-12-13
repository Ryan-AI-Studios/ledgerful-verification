"""Reduce bounded, untrusted runner diagnostics to a fixed stage label."""
import json
import sys

MAX_BYTES = 65536
PREFIX = b"0549-stage:"
REASON_PREFIX = b"0549-reason:"
ISSUER_PREFIX = b"0549-issuer:"
ISSUER_LABELS = {"unknown", "live-binding-unobserved", "initial-task", "stdio-inherited-fd",
                 "kernel-cgroup", "supervisor", "runtime-binding", "account-input",
                 "anchor", "staged-modules", "startup-deadline",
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
REASONS = {"missing-or-lookup-error", "non-directory", "owner-or-group", "group-or-other-write"}
TERMINAL_REASONS = {"terminal-other", "terminal-timeout", "terminal-signal",
                    "terminal-child-nonzero", "terminal-possible-manager-pre-exec",
                    "terminal-live-binding-missing"}
STAGES = (
    "bootstrap-start", "snapshot-verified", "pre-exec", "trial-entry",
    "public-generated-workflow", "executed-control-snapshot", "reviewed-closure",
    "ubuntu-runtime-preflight", "fresh-host-and-worker-identity",
    "fresh-path-vacancy", "fresh-protected-parents",
    "fresh-parent-install-leaf", "fresh-parent-install-ancestor",
    "fresh-parent-state-leaf", "fresh-parent-state-ancestor",
    "fresh-parent-service-leaf", "fresh-parent-service-ancestor", "fresh-local-accounts",
    "fresh-nss", "fresh-task-identity", "fresh-systemd-unit-absence", "fixed-staging",
    "loaded-manager", "natural-invocation", "invocation-initial-state",
    "invocation-start-request", "invocation-live-poll", "invocation-terminal-readback",
    "timestamp-bounded-journal",
    "original-anchor-and-cgroup", "manager-and-closure-recheck",
)
ISSUER_LABELS |= {
    "supervisor-cap-" + field + "-" + relation + "-" + missing
    for field in ("prm", "eff", "bnd") for relation in ("missing", "both")
    for missing in ("chown", "dac-override", "fowner", "kill", "setgid", "setuid", "sys-ptrace", "multiple")
}

ISSUER_LABELS |= {
    "supervisor-cap-prm-missing-setuid-p1b-" + p1b + "-p1p-" + p1p + "-sb-" + sb + "-se-" + se
    for p1b in ("present", "missing", "unknown") for p1p in ("present", "missing", "unknown")
    for sb in ("present", "missing", "unknown") for se in ("present", "missing", "unknown")
}



def classify(raw):
    if len(raw) > MAX_BYTES:
        return "unknown"
    markers = []
    reasons = []
    issuers = []
    for line in raw.splitlines():
        if ISSUER_PREFIX in line:
            if not line.startswith(ISSUER_PREFIX) or reasons:
                return "unknown"
            try:
                issuers.append(line[len(ISSUER_PREFIX):].decode("ascii"))
            except UnicodeDecodeError:
                return "unknown"
        if REASON_PREFIX in line:
            if not line.startswith(REASON_PREFIX):
                return "unknown"
            try:
                reasons.append(line[len(REASON_PREFIX):].decode("ascii"))
            except UnicodeDecodeError:
                return "unknown"
        if PREFIX in line:
            if reasons or issuers:
                return "unknown"
            if not line.startswith(PREFIX):
                return "unknown"
            try:
                markers.append(line[len(PREFIX):].decode("ascii"))
            except UnicodeDecodeError:
                return "unknown"
    if not markers or tuple(markers) != STAGES[:len(markers)]:
        return "unknown"
    if issuers and (len(issuers) != 1 or issuers[0] not in ISSUER_LABELS
                    or markers[-1] != "invocation-terminal-readback" or not reasons):
        return "unknown"
    if reasons:
        if len(reasons) != 1:
            return "unknown"
        parent_reason = markers[-1].startswith("fresh-parent-") and reasons[0] in REASONS
        terminal_reason = markers[-1] == "invocation-terminal-readback" and reasons[0] in TERMINAL_REASONS
        if not (parent_reason or terminal_reason):
            return "unknown"
        return markers[-1] + ":" + reasons[0] + ((":" + issuers[0]) if issuers else "")
    return markers[-1]


if __name__ == "__main__":
    raw = sys.stdin.buffer.read(MAX_BYTES + 1)
    print(json.dumps({"schema": "0549-public-native-diagnostic-v1", "stage": classify(raw)},
                     sort_keys=True, separators=(",", ":")))
