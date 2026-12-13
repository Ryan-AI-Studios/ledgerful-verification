"""Reduce bounded, untrusted runner diagnostics to a fixed stage label."""
import json
import sys

MAX_BYTES = 65536
PREFIX = b"0549-stage:"
STAGES = (
    "bootstrap-start", "snapshot-verified", "pre-exec", "trial-entry",
    "public-generated-workflow", "executed-control-snapshot", "reviewed-closure",
    "ubuntu-runtime-preflight", "fresh-host-and-worker-identity",
    "fresh-path-vacancy", "fresh-protected-parents", "fresh-local-accounts",
    "fresh-nss", "fresh-task-identity", "fresh-systemd-unit-absence", "fixed-staging",
    "loaded-manager", "natural-invocation", "timestamp-bounded-journal",
    "original-anchor-and-cgroup", "manager-and-closure-recheck",
)


def classify(raw):
    if len(raw) > MAX_BYTES:
        return "unknown"
    markers = []
    for line in raw.splitlines():
        if PREFIX in line:
            if not line.startswith(PREFIX):
                return "unknown"
            try:
                markers.append(line[len(PREFIX):].decode("ascii"))
            except UnicodeDecodeError:
                return "unknown"
    if not markers or tuple(markers) != STAGES[:len(markers)]:
        return "unknown"
    return markers[-1]


if __name__ == "__main__":
    raw = sys.stdin.buffer.read(MAX_BYTES + 1)
    print(json.dumps({"schema": "0549-public-native-diagnostic-v1", "stage": classify(raw)},
                     sort_keys=True, separators=(",", ":")))
