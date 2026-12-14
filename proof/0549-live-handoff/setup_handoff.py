"""Canonical bytes for the generated Windows setup observation handoff."""

from dataclasses import asdict, dataclass
import json
import re


SCHEMA = "ledgerful-0549-windows-setup-handoff-v1"
MAX_PAYLOAD_BYTES = 4096
MAX_SETUP_LOG_BYTES = 131072
MAX_INTEGER = (1 << 63) - 1
SHA1 = r"[0-9a-f]{40}"
SHA256 = r"[0-9a-f]{64}"


class HandoffError(ValueError):
    """The generated handoff cannot be admitted."""


@dataclass(frozen=True)
class JobBinding:
    repository: str
    repository_id: int
    workflow_id: int
    workflow_path: str
    ref: str
    workflow_commit: str
    source_commit: str
    source_tree: str
    run_id: int
    run_attempt: int
    job_id: int


@dataclass(frozen=True)
class VerifiedRequest:
    job: JobBinding
    nonce: str
    artifact_id: int
    artifact_sha256: str
    member_sha256: str


@dataclass(frozen=True)
class RunnerRelease:
    name: str
    image_version: str
    release_tag: str
    release_commit: str
    release_prerelease: bool
    published_nt_build: str


@dataclass(frozen=True)
class WaitStepReadback:
    number: int
    name: str
    status: str


@dataclass(frozen=True)
class JobReadback:
    job: JobBinding
    state: str
    seen_ms: int
    wait_step: WaitStepReadback


@dataclass(frozen=True)
class SetupReadback:
    job: JobBinding
    step_number: int
    step_name: str
    status: str
    conclusion: str
    log_sha256: str
    log_size: int
    downloaded_ms: int
    release: RunnerRelease


@dataclass(frozen=True)
class ObserverReadback:
    request_verified_ms: int
    before: JobReadback
    setup: SetupReadback
    after: JobReadback


@dataclass(frozen=True)
class HandoffPolicy:
    wait_step_number: int
    wait_step_name: str
    max_acquisition_ms: int
    max_validity_ms: int


def _require(condition, reason):
    if not condition:
        raise HandoffError(reason)


def _text(value, pattern, name):
    _require(type(value) is str and re.fullmatch(pattern, value) is not None,
             f"invalid {name}")


def _integer(value, name, limit=MAX_INTEGER):
    _require(type(value) is int and 1 <= value <= limit, f"invalid {name}")


def _job(value):
    _require(type(value) is JobBinding, "invalid job binding")
    _text(value.repository, r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}", "repository")
    _text(value.workflow_path, r"\.github/workflows/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,95}\.ya?ml",
          "workflow path")
    _text(value.ref, r"refs/heads/proof/[A-Za-z0-9_-][A-Za-z0-9_/-]{0,95}", "proof ref")
    _require(not value.ref.endswith("/") and "//" not in value.ref, "invalid proof ref")
    for name in ("repository_id", "workflow_id", "run_id", "run_attempt", "job_id"):
        _integer(getattr(value, name), name)
    for name in ("workflow_commit", "source_commit", "source_tree"):
        _text(getattr(value, name), SHA1, name)


def _release(value):
    _require(type(value) is RunnerRelease, "invalid runner release")
    _text(value.name, r"windows-[0-9a-z-]{1,60}", "runner image name")
    _text(value.image_version, r"[0-9]{8}(\.[0-9]{1,10}){1,3}", "runner image version")
    _text(value.release_tag, r"[a-z0-9-]+/[0-9]{8}(\.[0-9]{1,10}){1,3}", "release tag")
    _text(value.release_commit, SHA1, "release commit")
    _require(type(value.release_prerelease) is bool, "invalid release prerelease flag")
    _text(value.published_nt_build, r"10\.0\.[1-9][0-9]{3,8}\.[0-9]{1,9}",
          "published NT build")

def _validate_inputs(request, pin, observer, policy):
    _require(type(request) is VerifiedRequest, "invalid verified request")
    _job(request.job)
    _text(request.nonce, SHA256, "request nonce")
    _require(request.nonce != "0" * 64, "invalid request nonce")
    _integer(request.artifact_id, "request artifact ID")
    _text(request.artifact_sha256, SHA256, "request archive digest")
    _text(request.member_sha256, SHA256, "request member digest")
    _release(pin)
    _require(type(observer) is ObserverReadback, "invalid observer readback")
    _require(type(policy) is HandoffPolicy, "invalid handoff policy")
    _integer(policy.wait_step_number, "pinned wait step number")
    _text(policy.wait_step_name, r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,119}", "pinned wait step name")
    _require(policy.wait_step_name != "Set up job", "setup and wait steps must be distinct")
    _integer(policy.max_acquisition_ms, "acquisition bound")
    _integer(policy.max_validity_ms, "validity bound")
    _integer(observer.request_verified_ms, "request observation time")
    for job in (observer.before, observer.after):
        _require(type(job) is JobReadback, "missing independent job readback")
        _job(job.job)
        _require(job.job == request.job, "job binding mismatch")
        _require(job.state == "in_progress", "job is not active")
        _integer(job.seen_ms, "job observation time")
        wait = job.wait_step
        _require(type(wait) is WaitStepReadback, "missing verified wait step")
        _integer(wait.number, "observed wait step number")
        _require((wait.number, wait.name, wait.status) ==
                 (policy.wait_step_number, policy.wait_step_name, "in_progress"),
                 "pinned wait step is not active")
    setup = observer.setup
    _require(type(setup) is SetupReadback, "missing independent setup readback")
    _job(setup.job)
    _require(setup.job == request.job, "setup binding mismatch")
    _integer(setup.step_number, "setup step number")
    _require(setup.step_number < policy.wait_step_number, "setup and wait steps must be distinct and ordered")
    _require((setup.step_name, setup.status, setup.conclusion) ==
             ("Set up job", "completed", "success"), "setup step is not complete and successful")
    _text(setup.log_sha256, SHA256, "setup log digest")
    _integer(setup.log_size, "setup log size", MAX_SETUP_LOG_BYTES)
    _integer(setup.downloaded_ms, "setup log observation time")
    _release(setup.release)
    _require(setup.release == pin, "runner image pin mismatch")


def reconstruct_payload(request, pin, observer, policy, *, issued_ms, expires_ms):
    """Encode reviewed inputs. All chronology uses the observer's UTC clock."""
    _validate_inputs(request, pin, observer, policy)
    _integer(issued_ms, "issuance time")
    _integer(expires_ms, "expiry time")
    _require(observer.request_verified_ms <= observer.before.seen_ms
             <= observer.setup.downloaded_ms <= observer.after.seen_ms <= issued_ms
             and observer.before.seen_ms < observer.after.seen_ms,
             "observer chronology mismatch")
    _require(issued_ms - observer.request_verified_ms <= policy.max_acquisition_ms,
             "acquisition window expired")
    _require(0 < expires_ms - issued_ms <= policy.max_validity_ms, "invalid validity window")

    payload = {
        "schema": SCHEMA,
        "job": asdict(request.job),
        "request": {
            "artifact_id": request.artifact_id,
            "artifact_sha256": request.artifact_sha256,
            "member_sha256": request.member_sha256,
            "nonce": request.nonce,
        },
        "setup": {
            "step_number": observer.setup.step_number,
            "log_sha256": observer.setup.log_sha256,
            "log_size": observer.setup.log_size,
            "runner_release": asdict(pin),
        },
        "wait": {
            "step_number": policy.wait_step_number,
            "step_name": policy.wait_step_name,
            "status": "in_progress",
        },
        "observer_utc_ms": {
            "request_verified": observer.request_verified_ms,
            "job_before": observer.before.seen_ms,
            "log_downloaded": observer.setup.downloaded_ms,
            "job_after": observer.after.seen_ms,
            "issued": issued_ms,
            "expires": expires_ms,
        },
    }
    encoded = (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)
               + "\n").encode("ascii")
    _require(len(encoded) <= MAX_PAYLOAD_BYTES, "payload exceeds byte bound")
    return encoded


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, "duplicate payload field")
        result[key] = value
    return result


def _reject_constant(_value):
    raise HandoffError("invalid JSON numeric constant")


def validate_payload(raw, request, pin, observer, policy, *, observer_now_ms):
    """Observer-side byte oracle using independently verified inputs and clock."""
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_PAYLOAD_BYTES, "invalid payload byte bound")
    _integer(observer_now_ms, "observer validation time")
    try:
        payload = json.loads(raw.decode("ascii"), object_pairs_hook=_unique_object,
                             parse_constant=_reject_constant)
        validity = payload["observer_utc_ms"]
        issued_ms, expires_ms = validity["issued"], validity["expires"]
    except HandoffError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError, TypeError, KeyError):
        raise HandoffError("invalid payload shape") from None
    expected = reconstruct_payload(request, pin, observer, policy, issued_ms=issued_ms,
                                   expires_ms=expires_ms)
    _require(raw == expected, "payload differs from canonical reconstruction")
    _require(issued_ms <= observer_now_ms < expires_ms, "payload is not currently valid")
