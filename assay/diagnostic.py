"""Reduce bounded, untrusted runner diagnostics to a fixed stage label."""
import json
import sys

MAX_BYTES = 65536
PREFIX = b"0549-stage:"
REASON_PREFIX = b"0549-reason:"
ISSUER_PREFIX = b"0549-issuer:"
ISSUER_LABELS = {"unknown", "live-binding-unobserved", "initial-task", "stdio-inherited-fd",
                 "kernel-cgroup", "supervisor", "runtime-binding", "account-input",
                 "anchor", "staged-modules", "startup-deadline"}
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
