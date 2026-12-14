"""Bounded read-only peer and artifact discovery for the owned generated handoff."""

from email.utils import parsedate_to_datetime
import http.client
import re
from urllib.parse import urlsplit

from handoff_archive import (
    ArtifactPin, DELIVERY_ZIP_LIMIT, REQUEST_ZIP_LIMIT, admit_delivery, admit_request,
)
from peer_run import PeerPin, PeerRunError, peer_route, select_peer_run
from setup_handoff import HandoffError
from setup_transport import API_HEADERS, API_HOST, DATE_SKEW_MS, METADATA_LIMIT, STORAGE_HOST, ProviderHttpError


REPOSITORY = "Ryan-AI-Studios/ledgerful-verification"
REPOSITORY_ID = 1493979590
OWNER_ID = 156494218
BRANCH = "proof/0549-system-signature-discovery-v1"
API = f"/repos/{REPOSITORY}"
ACTIONS = f"{API}/actions"
WORKFLOWS = ("0549-host-identity-wait.yml", "0549-host-identity-observe.yml")
ROLES = {
    "request": (WORKFLOWS[0], "Upload generated request", REQUEST_ZIP_LIMIT, admit_request),
    "delivery": (WORKFLOWS[1], "Upload signed handoff", DELIVERY_ZIP_LIMIT, admit_delivery),
}
PENDING = ("requested", "pending", "waiting", "queued")
GITHUB_STAMP = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?Z "


def _require(condition, message):
    if not condition:
        raise HandoffError(message)


def _number(value):
    return type(value) is int and 0 < value <= (1 << 63) - 1


def _exact_number(row, key, expected):
    return _number(row.get(key)) and row[key] == expected


def _pin(pin):
    _require(type(pin) is PeerPin and pin.repository == REPOSITORY
             and _exact_number(vars(pin), "repository_id", REPOSITORY_ID)
             and _exact_number(vars(pin), "owner_id", OWNER_ID)
             and _number(pin.workflow_id) and _number(pin.push_actor_id)
             and pin.source_branch == BRANCH and type(pin.source_commit) is str
             and re.fullmatch(r"[0-9a-f]{40}", pin.source_commit)
             and pin.workflow_path in tuple(".github/workflows/" + name for name in WORKFLOWS),
             "generated peer pin is outside the owned proof scope")

def _registration(client, path):
    # The shared client admits one exact status per call. This narrowly scoped
    # GET preserves its bounded no-follow transport while admitting 404 as pending.
    remaining = client._deadline - client._monotonic()
    _require(remaining > 0, "workflow registration deadline exceeded")
    headers = {**API_HEADERS, "Authorization": f"Bearer {client._read_token}"}
    try:
        conn = client._connection(API_HOST, timeout=min(10, remaining))
        try:
            started = client.now_ms()
            conn.request("GET", path, headers=headers)
            response = conn.getresponse()
            status = response.status
            _require(status in (200, 404), "workflow registration HTTP status mismatch")
            date = response.headers.get_all("Date")
            _require(response.headers.get_all("Age") in (None, ["0"])
                     and response.headers.get_all("Content-Encoding") in (None, ["identity"])
                     and date is not None and len(date) == 1,
                     "missing fresh workflow registration date")
            body = response.read(METADATA_LIMIT + 1) if status == 200 else b""
            completed = client.now_ms()
            _require(len(body) <= METADATA_LIMIT and started <= completed
                     and client._monotonic() <= client._deadline, "workflow registration exceeded bounds")
        finally:
            conn.close()
    except (OSError, http.client.HTTPException):
        raise HandoffError("workflow registration HTTPS transport failed") from None
    try:
        instant = parsedate_to_datetime(date[0])
        _require(instant.utcoffset() is not None and instant.utcoffset().total_seconds() == 0,
                 "invalid workflow registration date")
        stamp = int(instant.timestamp() * 1000)
    except (TypeError, ValueError, OverflowError) as exc:
        if isinstance(exc, HandoffError):
            raise
        raise HandoffError("invalid workflow registration date") from None
    _require(started - DATE_SKEW_MS <= stamp <= completed + DATE_SKEW_MS,
             "workflow registration date outside freshness bound")
    return None if status == 404 else client._json(body)


def find_workflow(client, workflow_filename):
    """Return the exact active workflow ID, or None while it is unregistered."""
    _require(workflow_filename in WORKFLOWS, "unexpected generated workflow filename")
    repo = client.metadata(API)
    _require(_exact_number(repo, "id", REPOSITORY_ID) and repo.get("full_name") == REPOSITORY
             and repo.get("private") is False and type(repo.get("owner")) is dict
             and _exact_number(repo["owner"], "id", OWNER_ID), "owned proof repository binding mismatch")
    row = _registration(client, f"{ACTIONS}/workflows/{workflow_filename}")
    if row is None:
        return None
    _require(_exact_number(row, "id", row.get("id")) and row.get("state") == "active"
             and row.get("path") == f".github/workflows/{workflow_filename}",
             "workflow registration does not match the pinned active path")
    return row["id"]


def _select(response, pin):
    try:
        return select_peer_run(response, pin)
    except PeerRunError as exc:
        raise HandoffError(str(exc)) from None


def _runs(client, pin, run_id):
    _require(_number(run_id), "invalid original peer run ID")
    route = f"{ACTIONS}/runs/{run_id}"
    current = None
    for path in (route, f"{route}/attempts/1"):
        row = client.metadata(path)
        current = _select({"total_count": 1, "workflow_runs": [row]}, pin)
        _require(current is not None and current.run_id == run_id, "original peer run ID mismatch")
    return current


def find_peer(client, pin):
    """Find exactly one peer and check its current and original attempt records."""
    _pin(pin)
    peer = _select(client.metadata(peer_route(pin), complete_list=True), pin)
    return _runs(client, pin, peer.run_id) if peer is not None else None


def _job(row, pin, run_id, job_name, label):
    _require(type(row) is dict and _number(row.get("id"))
             and _exact_number(row, "run_id", run_id) and _exact_number(row, "run_attempt", 1)
             and row.get("head_sha") == pin.source_commit and row.get("name") == job_name
             and row.get("labels") == [label], "original producer job identity mismatch")
    status, conclusion = row.get("status"), row.get("conclusion")
    _require("conclusion" in row and "completed_at" in row
             and ((status in (*PENDING, "in_progress") and conclusion is None and row["completed_at"] is None)
                  or (status == "completed" and conclusion == "success" and type(row["completed_at"]) is str)),
             "producer job cannot deliver valid evidence")
    return row


def find_job(client, pin, run_id, job_name, label):
    """Locate the one exact job in attempt one, including before upload starts."""
    _pin(pin)
    _require(type(job_name) is str and 0 < len(job_name) <= 100
             and type(label) is str and re.fullmatch(r"[A-Za-z0-9._-]{1,60}", label),
             "invalid generated job name or label pin")
    run = _runs(client, pin, run_id)
    doc = client.metadata(f"{ACTIONS}/runs/{run_id}/attempts/1/jobs?per_page=100", complete_list=True)
    rows = doc.get("jobs")
    _require(type(rows) is list and type(doc.get("total_count")) is int
             and doc["total_count"] == len(rows) <= 1, "producer job roster is incomplete or ambiguous")
    if not rows:
        _require(run.status != "completed", "completed run lacks its exact producer job")
        return None
    listed = _job(rows[0], pin, run_id, job_name, label)
    direct = _job(client.metadata(f"{ACTIONS}/jobs/{listed['id']}"), pin, run_id, job_name, label)
    _require(direct["id"] == listed["id"], "listed and direct producer job disagree")
    return direct


def _upload_step(job, expected_name):
    steps = job.get("steps")
    _require(type(steps) is list and len(steps) <= 100 and all(type(step) is dict for step in steps),
             "invalid producer step roster")
    named = [step for step in steps if step.get("name") == expected_name]
    _require(len(named) <= 1, "producer upload step is ambiguous")
    if not named:
        _require(job["status"] != "completed", "completed producer lacks approved upload step")
        return None
    step = named[0]
    _require(_number(step.get("number"))
             and sum(other.get("number") == step["number"] for other in steps) == 1,
             "producer upload step number is ambiguous")
    if step.get("status") in (*PENDING, "in_progress") and step.get("conclusion") is None:
        _require(job["status"] != "completed", "completed producer upload is pending")
        return None
    _require(step.get("status") == "completed" and step.get("conclusion") == "success"
             and type(step.get("completed_at")) is str
             and re.fullmatch(GITHUB_STAMP.strip(), step["completed_at"]),
             "approved upload did not complete successfully")
    return step["number"], step["completed_at"]


def _artifact_row(client, run_id, name):
    value = client.metadata(f"{ACTIONS}/runs/{run_id}/artifacts?per_page=100", complete_list=True)
    rows = value.get("artifacts")
    count = value.get("total_count")
    _require(type(rows) is list and len(rows) <= 100 and type(count) is int
             and 0 <= count <= 100, "original run artifact inventory is outside bounds")
    _require(count <= 1 and len(rows) <= 1,
             f"original run artifact inventory is inconsistent ({count} reported, {len(rows)} listed)")
    # Admission needs agreement between the count and the exact singleton.
    if not rows:
        return None
    row = rows[0]
    _require(type(row) is dict and row.get("name") == name and _number(row.get("id"))
             and row.get("expired") is False, "listed artifact name, ID or expiry mismatch")
    return row if count == 1 else None


def _artifact_binding(row, pin, limit):
    _require(type(row) is dict and _exact_number(row, "id", pin.artifact_id)
             and row.get("name") == pin.name and row.get("expired") is False,
             "artifact identity or expiry mismatch")
    workflow = row.get("workflow_run")
    _require(type(workflow) is dict and _exact_number(workflow, "id", pin.run_id)
             and _exact_number(workflow, "repository_id", pin.repository_id)
             and _exact_number(workflow, "head_repository_id", pin.head_repository_id)
             and workflow.get("head_sha") == pin.head_sha
             and workflow.get("head_branch") == pin.head_branch, "artifact workflow run binding mismatch")
    size, digest = row.get("size_in_bytes"), row.get("digest")
    _require(_number(size) and size <= limit and type(digest) is str
             and re.fullmatch(r"sha256:[0-9a-f]{64}", digest), "artifact exceeds size or digest policy")
    return size, digest


def _require_upload_log(log, pin, size, digest):
    try:
        lines = log.decode("utf-8-sig").splitlines()
    except UnicodeError:
        raise HandoffError("invalid producer upload log encoding") from None
    announced, hashes = [], []
    for line in lines:
        lead = re.fullmatch(GITHUB_STAMP + r"(.*)", line)
        if not lead:
            continue
        content = lead[1]
        if content.startswith("Artifact ") and "has been successfully uploaded!" in content:
            announced.append(content)
        if content.startswith("SHA256 digest of uploaded artifact is "):
            hashes.append(content.removeprefix("SHA256 digest of uploaded artifact is "))
    expected = (f"Artifact {pin.name} has been successfully uploaded! Final size is {size} bytes. "
                f"Artifact ID is {pin.artifact_id}")
    _require(announced == [expected] and len(hashes) == 1 and hashes[0] in (digest, digest[7:]),
             "publisher log does not bind exact artifact ID, size and digest")

def _download_archive(client, route, hosts, size):
    _, fields = client._api(route, 302, 0)
    locations = fields["Location"]
    _require(locations is not None and len(locations) == 1, "missing unique artifact redirect")
    url = locations[0]
    _require(type(url) is str and 0 < len(url) <= 8192 and url.isascii()
             and not re.search(r"[\x00-\x20\x7f\\]", url), "invalid artifact storage redirect")
    try:
        location = urlsplit(url)
    except ValueError:
        raise HandoffError("invalid artifact storage redirect") from None
    host = location.netloc
    _require(location.scheme == "https" and url.startswith(f"https://{host}/")
             and re.fullmatch(STORAGE_HOST, host) and host in hosts
             and location.path.startswith("/") and not location.path.startswith("//")
             and bool(location.query) and "#" not in url, "artifact redirect is outside approved storage")
    body, _ = client._get(host, f"{location.path}?{location.query}", {}, 200, size)
    _require(len(body) == size, "artifact storage size differs from provider metadata")
    return body


def _read_visible_artifact(read):
    # A listed artifact's direct record and upload log can appear on different
    # provider reads. The next poll starts at job and list admission again.
    try:
        return read()
    except ProviderHttpError as error:
        if error.github_api and error.status == 404:
            return None
        raise


def find_artifact(client, pin, run_id, job_name, label, artifact_name, upload_step_name, role):
    """Admit the immutable role ZIP after binding its exact publisher and upload."""
    _pin(pin)
    _require(role in ROLES and type(artifact_name) is str
             and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", artifact_name),
             "invalid generated artifact role or name")
    workflow, approved_step, limit, admit = ROLES[role]
    _require(pin.workflow_path == f".github/workflows/{workflow}" and upload_step_name == approved_step,
             "artifact role does not match approved publisher workflow and step")
    job = find_job(client, pin, run_id, job_name, label)
    if job is None:
        return None
    step = _upload_step(job, upload_step_name)
    if step is None:
        return None
    listed = _artifact_row(client, run_id, artifact_name)
    if listed is None:
        return None
    selection = ArtifactPin(listed["id"], artifact_name, pin.repository_id, pin.repository_id,
                            run_id, pin.source_commit, pin.source_branch)
    route = f"{ACTIONS}/artifacts/{selection.artifact_id}"
    bound = _artifact_binding(listed, selection, limit)
    direct = _read_visible_artifact(lambda: client.metadata(route))
    if direct is None:
        return None
    _require(_artifact_binding(direct, selection, limit) == bound, "listed and direct artifact disagree")

    hosts = client.storage_hosts()
    upload_log = _read_visible_artifact(lambda: client.setup_log(f"{ACTIONS}/jobs/{job['id']}/steps/{step[0]}/logs", hosts))
    if upload_log is None:
        return None
    _require_upload_log(upload_log, selection, *bound)
    raw = _read_visible_artifact(lambda: _download_archive(client, f"{route}/zip", hosts, bound[0]))
    if raw is None:
        return None

    reread = _read_visible_artifact(lambda: client.metadata(route))
    if reread is None:
        return None
    _require(_artifact_binding(reread, selection, limit) == bound,
             "artifact identity changed during download")
    listed_again = _artifact_row(client, run_id, artifact_name)
    if listed_again is None:
        return None
    _require(_artifact_binding(listed_again, selection, limit) == bound,
             "artifact identity changed during download")
    publisher = find_job(client, pin, run_id, job_name, label)
    _require(publisher is not None and publisher["id"] == job["id"]
             and _upload_step(publisher, upload_step_name) == step,
             "publisher job or upload changed during download")
    return admit(reread, selection, raw)
