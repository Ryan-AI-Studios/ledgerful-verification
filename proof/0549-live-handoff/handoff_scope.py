"""Fixed identity and request wire format for the generated 0549 pair."""

from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from secrets import token_hex
import subprocess
import time

from peer_run import PeerPin
from setup_handoff import HandoffError, HandoffPolicy, JobBinding, RunnerRelease, VerifiedRequest
from setup_transport import API_HEADERS, API_HOST, METADATA_LIMIT, ReadOnlyGitHub, unique_object


REPO = "Ryan-AI-Studios/ledgerful-verification"
REPO_ID = 1493979590
OWNER_ID = 156494218
BRANCH = "proof/0549-live-handoff-v2"
REF = f"refs/heads/{BRANCH}"
WAIT_WORKFLOW = ".github/workflows/0549-windows-handoff-wait.yml"
OBSERVER_WORKFLOW = ".github/workflows/0549-windows-handoff-observe.yml"
WAIT_JOB = "Generated Windows handoff"
OBSERVER_JOB = "Generated independent observer"
WINDOWS_LABEL = "windows-2025"
OBSERVER_LABEL = "ubuntu-24.04"
UPLOAD_REQUEST = "Upload generated request"
UPLOAD_DELIVERY = "Upload signed handoff"
WAIT_STEP = "Wait for reviewed handoff"
POLICY = HandoffPolicy(6, WAIT_STEP, 60_000, 120_000)
RELEASE = RunnerRelease("windows-2025-vs2026", "20261207.335.1", "win25-vs2026/20261207.335",
                        "d7269aebcabad5f421566ae9484af8a22566dc81", False, "10.0.26100.33828")
SETUP_STEP = 1
REQUEST_SCHEMA = "ledgerful-0549-generated-request-v1"


@dataclass(frozen=True)
class Context:
    commit: str
    tree: str
    run_id: int
    temporary: Path


def require(condition, reason):
    if not condition:
        raise HandoffError(reason)


def sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{40}", value) is not None


def number(value):
    return type(value) is int and 1 <= value <= (1 << 63) - 1


def context(workflow, job_key):
    expected = {
        "GITHUB_REPOSITORY": REPO, "GITHUB_REPOSITORY_ID": str(REPO_ID),
        "GITHUB_REPOSITORY_OWNER_ID": str(OWNER_ID), "GITHUB_ACTOR_ID": str(OWNER_ID),
        "GITHUB_EVENT_NAME": "push", "GITHUB_REF": REF, "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_WORKFLOW_REF": f"{REPO}/{workflow}@{REF}", "GITHUB_JOB": job_key,
    }
    for key, value in expected.items():
        require(os.environ.get(key) == value, "workflow launch context mismatch")
    commit = os.environ.get("GITHUB_SHA", "")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    temporary = Path(os.environ.get("RUNNER_TEMP", ""))
    require(sha(commit) and os.environ.get("GITHUB_WORKFLOW_SHA") == commit
            and re.fullmatch(r"[1-9][0-9]{0,18}", run_id) is not None
            and number(int(run_id)) and temporary.is_absolute() and temporary.is_dir(),
            "workflow launch coordinates are invalid")
    event_path = Path(os.environ.get("GITHUB_EVENT_PATH", ""))
    require(event_path.is_absolute() and event_path.is_file(), "missing provider push event")
    with event_path.open("rb") as event_file:
        event_bytes = event_file.read(1024 * 1024 + 1)
    require(len(event_bytes) <= 1024 * 1024, "provider push event exceeded its bound")
    event = json.loads(event_bytes, object_pairs_hook=unique_object)
    require(type(event) is dict and event.get("ref") == REF and event.get("before") == "0" * 40
            and event.get("after") == commit and event.get("created") is True
            and event.get("deleted") is False and event.get("forced") is False
            and type(event.get("sender")) is dict and event["sender"].get("id") == OWNER_ID,
            "proof accepts only the original owner creation push")
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], encoding="ascii", timeout=12).strip()
    # Inspect the raw commit headers. Shallow Git history can omit a real
    # parent from a regular log, even though the commit object still has it.
    headers = subprocess.check_output(["git", "cat-file", "-p", "HEAD"], timeout=12).partition(b"\n\n")[0]
    root = headers.splitlines()
    tree = root[0].removeprefix(b"tree ").decode("ascii") if root and root[0].startswith(b"tree ") else ""
    require(head == commit and sha(tree) and not any(line.startswith(b"parent ") for line in root),
            "checked out proof source is not the exact parentless root")
    return Context(commit, tree, int(run_id), temporary)


def utc_ms():
    return time.time_ns() // 1_000_000


def provider(deadline):
    # WORKFLOW_READ_TOKEN is set only on steps which need a read-only API or verifier.
    return ReadOnlyGitHub(os.environ.get("WORKFLOW_READ_TOKEN", ""), now_ms=utc_ms, deadline=deadline)


def until_visible(deadline, read):
    while (remaining := deadline - time.monotonic()) > 0:
        result = read()
        if result is not None:
            require(time.monotonic() < deadline, "proof input was visible after the deadline")
            return result
        time.sleep(min(4, remaining))
    raise HandoffError("required peer or artifact did not become visible")


def pin(workflow, workflow_id, ctx):
    require(number(workflow_id), "workflow ID is not pinned")
    return PeerPin(REPO, REPO_ID, OWNER_ID, workflow_id, workflow, BRANCH, ctx.commit, OWNER_ID)


def waiting_job(ctx, workflow_id, run_id, job_id):
    require(all(number(value) for value in (workflow_id, run_id, job_id)), "invalid waiting job identity")
    return JobBinding(REPO, REPO_ID, workflow_id, WAIT_WORKFLOW, REF, ctx.commit,
                      ctx.commit, ctx.tree, run_id, 1, job_id)


def artifact_name(role, run_id):
    require(role in ("request", "delivery") and number(run_id), "unknown artifact role")
    return f"0549-{role}-{run_id}-1"


def canonical(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def request_bytes(job, nonce):
    require(type(nonce) is str and re.fullmatch(r"[0-9a-f]{64}", nonce) is not None
            and nonce != "0" * 64, "invalid generated request nonce")
    return canonical({"schema": REQUEST_SCHEMA, "job": asdict(job), "nonce": nonce})


def verify_request(raw, job, artifact_id, artifact_sha256):
    try:
        nonce = json.loads(raw.decode("ascii"), object_pairs_hook=unique_object)["nonce"]
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise HandoffError("malformed generated request") from None
    require(raw == request_bytes(job, nonce) and number(artifact_id)
            and type(artifact_sha256) is str and re.fullmatch(r"[0-9a-f]{64}", artifact_sha256) is not None,
            "generated request identity mismatch")
    return VerifiedRequest(job, nonce, artifact_id, artifact_sha256, sha256(raw).hexdigest())


def require_runner_release(client):
    # The inventory/NT-build pin was read from the reviewed runner-image release.
    # Refuse drift rather than deriving a replacement build from the job's log.
    root = "/repos/actions/runner-images"
    encoded_tag = RELEASE.release_tag.replace("/", "%2F")
    paths = (f"{root}/git/ref/tags/{RELEASE.release_tag}", f"{root}/releases/tags/{encoded_tag}")
    # A unique query keeps anonymous edge caches from returning an old Date
    # even when the caller requested revalidation. The release itself stays pinned.
    read_id = token_hex(8)
    git_ref, release = (client._json(client._get(
        API_HOST, f"{path}?proof_read={read_id}", dict(API_HEADERS), 200, METADATA_LIMIT, fresh_api=True,
    )[0]) for path in paths)
    require(git_ref.get("ref") == f"refs/tags/{RELEASE.release_tag}"
            and type(git_ref.get("object")) is dict and git_ref["object"].get("type") == "commit"
            and git_ref["object"].get("sha") == RELEASE.release_commit
            and release.get("tag_name") == RELEASE.release_tag
            and release.get("target_commitish") == RELEASE.release_commit
            and release.get("draft") is False and release.get("prerelease") is RELEASE.release_prerelease,
            "pinned runner image release changed")
    return RELEASE
