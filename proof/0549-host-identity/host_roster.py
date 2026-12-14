"""Exact two-release roster for generated 0549 Windows host discovery."""

from dataclasses import dataclass
from hashlib import sha256
from secrets import token_hex

from setup_handoff import (
    HandoffError,
    HandoffPolicy,
    JobReadback,
    MAX_SETUP_LOG_BYTES,
    ObserverReadback,
    RunnerRelease,
    SetupReadback,
    VerifiedRequest,
    WaitStepReadback,
    _job as validate_job_binding,
    _release as validate_release,
)
from setup_transport import (
    METADATA_LIMIT,
    ProviderHttpError,
    _match_setup_image,
    _setup_image_fields,
    _snapshot,
    require,
)


@dataclass(frozen=True)
class HostReleasePin:
    release: RunnerRelease
    servicing_kb: str


ROSTER = (
    HostReleasePin(
        RunnerRelease(
            "windows-2025-vs2026", "20261207.335.1", "win25-vs2026/20261207.335",
            "d7269aebcabad5f421566ae9484af8a22566dc81", False, "10.0.26100.33828",
        ),
        "KB5136489",
    ),
    HostReleasePin(
        RunnerRelease(
            "windows-2025-vs2026", "20261213.340.1", "win25-vs2026/20261213.340",
            "e0e698c0069024388ecf0f892e63270d337dc4ca", True, "10.0.26100.34034",
        ),
        "KB5143580",
    ),
)

def select_host_release(release):
    """Admit a typed release from an independently authenticated handoff."""
    validate_release(release)
    matches = [pin for pin in ROSTER if pin.release == release]
    require(len(matches) == 1, "authenticated release is outside the host roster")
    return matches[0]


def _select_setup_release(log):
    require(type(log) is bytes and 0 < len(log) <= MAX_SETUP_LOG_BYTES,
            "setup log is outside reviewed bounds")
    fields = _setup_image_fields(log)
    matches = [pin for pin in ROSTER if pin.release.image_version == fields["Version"]]
    require(len(matches) == 1, "setup log version is outside the reviewed host roster")
    pin = matches[0]
    _match_setup_image(fields, pin.release)
    return pin


def _verify_public_release(client, pin):
    # Product build and KB come from the reviewed roster. These fresh readbacks
    # confirm the pin's public GitHub tag and release identity.
    release = pin.release
    root = "/repos/actions/runner-images"
    tag = release.release_tag
    paths = (
        ("tag reference", f"{root}/git/ref/tags/{tag}"),
        ("release record", f"{root}/releases/tags/{tag.replace('/', '%2F')}"),
    )
    read_id = token_hex(8)
    records = []
    for label, path in paths:
        try:
            body, _ = client._api(f"{path}?proof_read={read_id}", 200, METADATA_LIMIT)
        except ProviderHttpError as error:
            raise HandoffError(f"runner {label} read returned HTTP {error.status}") from None
        records.append(client._json(body))
    git_ref, record = records
    target = git_ref.get("object")
    require(git_ref.get("ref") == f"refs/tags/{tag}"
            and type(target) is dict and target.get("type") == "commit"
            and target.get("sha") == release.release_commit
            and record.get("tag_name") == tag
            and record.get("target_commitish") == release.release_commit
            and record.get("draft") is False and record.get("prerelease") is release.release_prerelease,
            "pinned runner image release changed")


def observe_roster_setup(client, request, policy, *, expected_ref, owner_id,
                         expected_job_name, windows_label, request_verified_ms):
    """Observe one active Windows job and return its selected pin and canonical facts."""
    require(type(request) is VerifiedRequest and type(policy) is HandoffPolicy,
            "missing independently verified request or policy")
    job = request.job
    validate_job_binding(job)
    require(job.repository == "Ryan-AI-Studios/ledgerful-verification" and job.repository_id == 1493979590
            and type(owner_id) is int and owner_id == 156494218 and job.ref == expected_ref
            and job.run_attempt == 1 and job.workflow_commit == job.source_commit
            and windows_label == "windows-2025" and type(expected_job_name) is str
            and bool(expected_job_name) and type(policy.wait_step_number) is int
            and policy.wait_step_number >= 2 and type(policy.wait_step_name) is str
            and bool(policy.wait_step_name) and policy.wait_step_name != "Set up job"
            and type(policy.max_acquisition_ms) is int and policy.max_acquisition_ms > 0
            and type(request_verified_ms) is int and request_verified_ms > 0,
            "input is outside the original generated Windows host proof scope")

    hosts = client.storage_hosts()
    before, seen_before = _snapshot(client, job, policy, owner_id, expected_job_name, windows_label)
    route = f"/repos/{job.repository}/actions/jobs/{job.job_id}/steps/{before[0]}/logs"
    log = client.setup_log(route, hosts)
    pin = _select_setup_release(log)
    seen_log = client.now_ms()
    _verify_public_release(client, pin)
    after, seen_after = _snapshot(client, job, policy, owner_id, expected_job_name, windows_label)
    require(before == after, "provider setup or waiting step changed during observation")
    require(request_verified_ms <= seen_before <= seen_log <= seen_after
            and seen_before < seen_after and seen_after - request_verified_ms <= policy.max_acquisition_ms,
            "observer acquisition chronology exceeds the frozen policy")

    wait = WaitStepReadback(policy.wait_step_number, policy.wait_step_name, "in_progress")
    observed = ObserverReadback(
        request_verified_ms, JobReadback(job, "in_progress", seen_before, wait),
        SetupReadback(job, before[0], "Set up job", "completed", "success",
                      sha256(log).hexdigest(), len(log), seen_log, pin.release),
        JobReadback(job, "in_progress", seen_after, wait),
    )
    return pin, observed
