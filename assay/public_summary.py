"""Reduce a private runner-local observation to a fixed public verdict."""
import json
import os
import re
import sys


# The bootstrap and the summary verify the same pinned controls.
CONTROL_PINS = {
    "closure.py": "fc55de988fa94a0d2e5285cd55d49381fa03887b422683055f7e16a463150229",
    "staging.py": "f63df2cb5330bb8feb7746bf767e606e779de2b0359c2780f4a6e84fa4483300",
    "trial.py": "ef08d726b935c986db87554e45677e6e0e3dc367c45e30be0063563cf36b44db",
}
ISSUER_PIN = "0ad58b473ab9dfaf5e73136e4c08bd4069ed5c99d215b5b06fe542dee50861f6"
CLOSURE_PIN = "7094651819b07ffc595cc67c124a6081a5efd649e8cd09b446fc6a245aac935f"
UNIT_PIN = "d3d4cffc3091b9fb2b78f153d4808f64f2cec8a5e027e588f3a95c3103dd3fe7"


def summarize(receipt, expected):
    assert all(re.fullmatch(r"[0-9a-f]{64}", v) for v in CONTROL_PINS.values())
    assert re.fullmatch(r"[0-9a-f]{40}", expected["sha"])
    assert re.fullmatch(r"[0-9a-f]{40}", expected["tree"])
    assert re.fullmatch(r"[1-9][0-9]*", expected["run_id"])
    assert receipt["source_sha"] == expected["sha"] and receipt["source_tree"] == expected["tree"]
    assert type(receipt["run_id"]) is int and str(receipt["run_id"]) == expected["run_id"]
    assert receipt["issuer_sha256"] == ISSUER_PIN and receipt["closure_sha256"] == CLOSURE_PIN
    assert receipt["unit_sha256"] == UNIT_PIN and receipt["executed_control_sha256"] == CONTROL_PINS
    c = receipt["corroboration"]
    m, j, k = c["manager"], c["journal"], c["cleanup"]
    assert receipt["schema"] == "0549-linux-native-generated-checkout-v2"
    assert receipt["result"] == "checkout-complete-and-torn-down"
    assert type(receipt["run_attempt"]) is int and receipt["run_attempt"] == 1
    assert receipt["ubuntu_image"] == "20261129.29.1"
    assert m["boot_id"] == j["boot_id"] == k["boot_id"]
    assert m["invocation_id"] == j["invocation_id"] and m["main_pid"] == j["pid"]
    assert m["result"] == "success" and m["active_state"] == "inactive" and m["sub_state"] == "dead"
    assert m["exec_code"] == 1 and m["exit_status"] == 0 and j["transport"] == "stdout"
    assert m["pre_request_monotonic_us"] <= m["start_monotonic_us"] <= m["exit_monotonic_us"] <= m["terminal_observed_monotonic_us"]
    assert c["proof_interval_us"] == 131000000
    assert m["start_monotonic_us"] <= j["delivery_monotonic_us"] < m["pre_request_monotonic_us"] + c["proof_interval_us"]
    assert j["delivery_monotonic_us"] <= j["observed_monotonic_us"]
    assert k["anchor_before"] == k["anchor_after"] and k["anchor_before"]["entries"] == 0
    assert k["cgroup_mount_before"] == k["cgroup_mount_after"] and k["service_cgroup_absent"] is True
    return {
        "schema": "0549-public-native-checkout-v1",
        "result": "checkout-complete-and-torn-down",
        "source_sha": expected["sha"],
        "source_tree": expected["tree"],
        "run_id": receipt["run_id"],
        "run_attempt": 1,
        "image": "20261129.29.1",
        "manager_journal_binding": "verified",
        "cleanup": "verified",
    }


if __name__ == "__main__":
    try:
        print(json.dumps(summarize(json.load(sys.stdin), {"sha": os.environ["GITHUB_SHA"], "tree": os.environ["LEDGERFUL_0549_PROOF_TREE"], "run_id": os.environ["GITHUB_RUN_ID"]}), sort_keys=True, separators=(",", ":")))
    except (AssertionError, KeyError, TypeError, ValueError):
        print('{"schema":"0549-public-native-checkout-v1","result":"verification-failed"}')
        sys.exit(1)
