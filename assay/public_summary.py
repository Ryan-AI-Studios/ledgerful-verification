"""Reduce a private runner-local observation to a fixed public verdict."""
import json
import os
import re
import sys


# The bootstrap and the summary verify the same pinned controls.
CONTROL_PINS = {
    "closure.py": "8c4cc4675338a8f6c74a264bc6c85167b354e3efd2a14d483a9ca332fc76860f",
    "staging.py": "39218878e65072281775f9a99470109794ba8e89ffd4802e9901cb93cf7d59df",
    "trial.py": "0659a1ba5be876088a1145a39e0ff5098107957bc8f7c738b055cb6e56f702ee",
}
ISSUER_PIN = "ddc1356d660ea41289e1ce9d5ad17cd3fdb7029dd179783e474e1ab71a069d76"
CLOSURE_PIN = "b29989d3ed848ff7c566d9b9f2ee06130ede5cd07a8123fe25a67e13babaf659"
UNIT_PIN = "f25ad1c9c157795a0cdbab7003c1d131414183cf62d4ee9e19c501b065887f14"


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
