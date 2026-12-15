"""Read the live Windows setup and stage one generated attestation subject."""

from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import time

from handoff_admission import MAX_SIGNATURE_BYTES
from handoff_provider import find_artifact, find_job, find_peer, find_workflow
from handoff_scope import (
    OBSERVER_JOB, OBSERVER_LABEL, OBSERVER_WORKFLOW, OWNER_ID, POLICY, REF, UPLOAD_REQUEST,
    WAIT_JOB, WAIT_STEP, WAIT_WORKFLOW, WINDOWS_LABEL, artifact_name, context, pin, provider,
    require, until_visible, utc_ms, verify_request, waiting_job,
)
from host_roster import observe_roster_setup
from setup_handoff import reconstruct_payload
from setup_transport import unique_object


def await_wait_step(client, peer_pin, node):
    row = find_job(client, peer_pin, node.run_id, WAIT_JOB, WINDOWS_LABEL)
    if row is None:
        return None
    require(row["status"] in ("queued", "in_progress"), "Windows job ended before active observation")
    waits = [step for step in row.get("steps", []) if step.get("number") == POLICY.wait_step_number]
    require(len(waits) <= 1, "waiting step is ambiguous")
    if not waits:
        return None
    wait = waits[0]
    require(wait.get("name") == WAIT_STEP and wait.get("status") != "completed",
            "Windows waiting step identity or state changed")
    return row if wait.get("status") == "in_progress" else None


def observe():
    ctx = context(OBSERVER_WORKFLOW, "observe")
    deadline = time.monotonic() + 660
    client = provider(deadline)
    own_workflow = until_visible(deadline, lambda: find_workflow(client, Path(OBSERVER_WORKFLOW).name))
    own = pin(OBSERVER_WORKFLOW, own_workflow, ctx)
    original = until_visible(deadline, lambda: find_peer(client, own))
    require(original.run_id == ctx.run_id, "observer is not the unique original run")
    own_job = until_visible(deadline, lambda: find_job(client, own, ctx.run_id, OBSERVER_JOB, OBSERVER_LABEL))
    require(own_job["status"] == "in_progress", "observer job is not active")

    target_workflow = until_visible(deadline, lambda: find_workflow(client, Path(WAIT_WORKFLOW).name))
    windows = pin(WAIT_WORKFLOW, target_workflow, ctx)
    target = until_visible(deadline, lambda: find_peer(client, windows))
    require(target.run_id != ctx.run_id, "Windows role must have a separate workflow invocation")
    request = until_visible(deadline, lambda: find_artifact(
        client, windows, target.run_id, WAIT_JOB, WINDOWS_LABEL, artifact_name("request", target.run_id),
        UPLOAD_REQUEST, "request",
    ))
    row = until_visible(deadline, lambda: await_wait_step(client, windows, target))
    job = waiting_job(ctx, windows.workflow_id, target.run_id, row["id"])
    request_pin = verify_request(request.request_json, job, request.artifact_id, request.archive_sha256)
    request_verified_ms = utc_ms()

    pin_row, observed = observe_roster_setup(client, request_pin, POLICY, expected_ref=REF, owner_id=OWNER_ID,
                                             expected_job_name=WAIT_JOB, windows_label=WINDOWS_LABEL,
                                             request_verified_ms=request_verified_ms)
    issued_ms = utc_ms()
    handoff = reconstruct_payload(request_pin, pin_row.release, observed, POLICY, issued_ms=issued_ms,
                                  expires_ms=issued_ms + POLICY.max_validity_ms)
    outbound = ctx.temporary / "0549-delivery"
    outbound.mkdir(mode=0o700)
    with (outbound / "handoff.json").open("xb") as target_file:
        target_file.write(handoff)
    digest = sha256(handoff).hexdigest()
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8", newline="\n") as output:
        output.write(f"subject-digest=sha256:{digest}\n")
    print(f"Observed the setup step while Windows job {job.job_id} was waiting", flush=True)


def package_bundle():
    ctx = context(OBSERVER_WORKFLOW, "observe")
    outbound = ctx.temporary / "0549-delivery"
    subject = (outbound / "handoff.json").read_bytes()
    require(os.environ.get("SIGNED_SUBJECT_DIGEST") == "sha256:" + sha256(subject).hexdigest(),
            "attested handoff subject changed")
    claims = json.loads(subject, object_pairs_hook=unique_object)
    timestamps = claims["observer_utc_ms"]
    require(timestamps["issued"] <= utc_ms() < timestamps["expires"],
            "observer signing or bundle packaging exceeded its issuance window")
    path = Path(os.environ["ATTESTATION_BUNDLE_PATH"])
    require(path.is_absolute() and path.resolve(strict=True).is_relative_to(ctx.temporary.resolve(strict=True))
            and path.is_file() and not path.is_symlink(), "attestation bundle is not a runner-temporary file")
    with path.open("rb") as source:
        bundle = source.read(MAX_SIGNATURE_BYTES + 1)
    require(0 < len(bundle) <= MAX_SIGNATURE_BYTES, "generated bundle exceeds the Windows verifier limit")
    with (outbound / "bundle.json").open("xb") as artifact:
        artifact.write(bundle)


if __name__ == "__main__":
    if sys.argv[1:] == ["observe"]:
        observe()
    elif sys.argv[1:] == ["package-bundle"]:
        package_bundle()
    else:
        raise SystemExit("expected observe or package-bundle")
