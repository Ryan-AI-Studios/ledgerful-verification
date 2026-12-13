"""Reduce bounded, untrusted runner diagnostics to a fixed stage label."""
import json
import sys

MAX_BYTES = 65536
PREFIX = b"0549-stage:"
REASON_PREFIX = b"0549-reason:"
REASONS = {"missing-or-lookup-error", "non-directory", "owner-or-group", "group-or-other-write"}
STAGES = (
    "bootstrap-start", "snapshot-verified", "pre-exec", "trial-entry",
    "public-generated-workflow", "executed-control-snapshot", "reviewed-closure",
    "ubuntu-runtime-preflight", "fresh-host-and-worker-identity",
    "fresh-path-vacancy", "fresh-protected-parents",
    "fresh-parent-install-leaf", "fresh-parent-install-ancestor",
    "fresh-parent-state-leaf", "fresh-parent-state-ancestor",
    "fresh-parent-service-leaf", "fresh-parent-service-ancestor", "fresh-local-accounts",
    "fresh-nss", "fresh-task-identity", "fresh-systemd-unit-absence", "fixed-staging",
    "loaded-manager", "natural-invocation", "timestamp-bounded-journal",
    "original-anchor-and-cgroup", "manager-and-closure-recheck",
)


def classify(raw):
    if len(raw) > MAX_BYTES:
        return "unknown"
    markers = []
    reasons = []
    for line in raw.splitlines():
        if REASON_PREFIX in line:
            if not line.startswith(REASON_PREFIX):
                return "unknown"
            try:
                reasons.append(line[len(REASON_PREFIX):].decode("ascii"))
            except UnicodeDecodeError:
                return "unknown"
        if PREFIX in line:
            if reasons:
                return "unknown"
            if not line.startswith(PREFIX):
                return "unknown"
            try:
                markers.append(line[len(PREFIX):].decode("ascii"))
            except UnicodeDecodeError:
                return "unknown"
    if not markers or tuple(markers) != STAGES[:len(markers)]:
        return "unknown"
    if reasons:
        if len(reasons) != 1 or reasons[0] not in REASONS or not markers[-1].startswith("fresh-parent-"):
            return "unknown"
        return markers[-1] + ":" + reasons[0]
    return markers[-1]


if __name__ == "__main__":
    raw = sys.stdin.buffer.read(MAX_BYTES + 1)
    print(json.dumps({"schema": "0549-public-native-diagnostic-v1", "stage": classify(raw)},
                     sort_keys=True, separators=(",", ":")))
