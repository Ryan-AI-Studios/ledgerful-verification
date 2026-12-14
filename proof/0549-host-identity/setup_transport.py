"""Read-only GitHub REST adapter for the generated Windows setup handoff."""

from datetime import datetime
from email.utils import parsedate_to_datetime
import hashlib
import http.client
import json
import re
import time
from urllib.parse import unquote, urlsplit

from setup_handoff import (
    HandoffError, HandoffPolicy, JobBinding, JobReadback, MAX_SETUP_LOG_BYTES,
    ObserverReadback, RunnerRelease, SetupReadback, VerifiedRequest, WaitStepReadback,
)


API_HOST = "api.github.com"
STORAGE_HOST = r"productionresultssa[0-9]{1,5}\.blob\.core\.windows\.net"
METADATA_LIMIT = 512 * 1024
API_HEADERS = {
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2026-03-10",
    "User-Agent": "ledgerful-generated-windows-setup-observer",
    "Cache-Control": "no-cache",
}
DATE_SKEW_MS = 5000


class ProviderHttpError(HandoffError):
    def __init__(self, origin, status, expected):
        self.github_api = origin == API_HOST
        self.status = status
        super().__init__(f"provider HTTP status mismatch ({status}, expected {expected})")


def require(condition, reason):
    if not condition:
        raise HandoffError(reason)


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate provider JSON field")
    return result


def reject_numeric_constant(_value):
    raise HandoffError("invalid provider JSON constant")


class ReadOnlyGitHub:
    """The caller supplies the short-lived read credential and observer clocks."""

    def __init__(self, read_token, *, now_ms, deadline, monotonic=time.monotonic,
                 connection=http.client.HTTPSConnection):
        # GitHub App installation credentials include variable-length stateless
        # tokens. Keep the header alphabet constrained without imposing the old length.
        require(type(read_token) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,4096}", read_token),
                "invalid observer credential input")
        self._read_token = read_token
        self.now_ms = now_ms
        self._deadline = deadline
        self._monotonic = monotonic
        self._connection = connection

    def _get(self, host, path, headers, status, limit, *, fresh_api=False):
        remaining = self._deadline - self._monotonic()
        require(remaining > 0, "observer deadline exceeded")
        try:
            conn = self._connection(host, timeout=min(10, remaining))
            try:
                started = self.now_ms()
                conn.request("GET", path, headers=headers)
                response = conn.getresponse()
                if response.status != status:
                    raise ProviderHttpError(host, response.status, status)
                fields = {name: response.headers.get_all(name) for name in
                          ("Location", "Link", "Content-Encoding", "Age", "Date")}
                require(fields["Content-Encoding"] in (None, ["identity"]), "unexpected response encoding")
                body = response.read(limit + 1) if status == 200 else b""
                completed = self.now_ms()
                require(len(body) <= limit and started <= completed
                        and self._monotonic() <= self._deadline, "observer response exceeded bounds")
            finally:
                conn.close()
        except (OSError, http.client.HTTPException):
            raise HandoffError("observer HTTPS transport failed") from None

        if fresh_api:
            require(fields["Age"] in (None, ["0"]) and fields["Date"] is not None
                    and len(fields["Date"]) == 1, "missing fresh provider date")
            try:
                date = parsedate_to_datetime(fields["Date"][0])
                require(date.utcoffset() is not None and date.utcoffset().total_seconds() == 0,
                        "invalid provider date")
                date_ms = int(date.timestamp() * 1000)
            except (ValueError, TypeError, OverflowError):
                raise HandoffError("invalid provider date") from None
            require(started - DATE_SKEW_MS <= date_ms <= completed + DATE_SKEW_MS,
                    "provider response date outside existing freshness bound")
        return body, fields

    def _api(self, path, status, limit):
        headers = {**API_HEADERS, "Authorization": f"Bearer {self._read_token}"}
        return self._get(API_HOST, path, headers, status, limit, fresh_api=True)

    @staticmethod
    def _json(raw):
        try:
            value = json.loads(raw, object_pairs_hook=unique_object,
                               parse_constant=reject_numeric_constant)
        except HandoffError:
            raise
        except (ValueError, RecursionError):
            raise HandoffError("invalid provider JSON") from None
        require(type(value) is dict, "invalid provider document")
        return value

    def metadata(self, path, *, complete_list=False):
        body, fields = self._api(path, 200, METADATA_LIMIT)
        require(not complete_list or fields["Link"] is None, "provider job listing is incomplete")
        return self._json(body)

    def storage_hosts(self):
        headers = {**API_HEADERS, "Authorization": f"Bearer {self._read_token}"}
        body, _ = self._get(API_HOST, "/meta", headers, 200, METADATA_LIMIT)
        domains = self._json(body).get("domains")
        actions = domains.get("actions") if type(domains) is dict else None
        require(type(actions) is list and 0 < len(actions) <= 4096
                and all(type(name) is str and re.fullmatch(r"[!-~]{1,253}", name) for name in actions)
                and len(actions) == len(set(actions)), "invalid Actions storage inventory")
        eligible = frozenset(name for name in actions if re.fullmatch(STORAGE_HOST, name))
        require(bool(eligible), "no exact storage hosts in Actions inventory")
        return eligible

    def setup_log(self, path, storage_hosts):
        _, fields = self._api(path, 302, 0)
        locations = fields["Location"]
        require(locations is not None and len(locations) == 1, "missing unique setup log redirect")
        url = locations[0]
        require(type(url) is str and 0 < len(url) <= 8192 and url.isascii()
                and not re.search(r"[\x00-\x20\x7f\\]", url),
                "invalid setup log redirect")
        try:
            target = urlsplit(url)
        except ValueError:
            raise HandoffError("invalid setup log redirect") from None
        host = target.netloc
        require(target.scheme == "https" and host in storage_hosts and url.startswith(f"https://{host}/")
                and target.path.startswith("/") and not target.path.startswith("//")
                and bool(target.query) and not target.fragment and "#" not in url,
                "setup log redirect is outside admitted storage")
        body, _ = self._get(host, f"{target.path}?{target.query}", {}, 200, MAX_SETUP_LOG_BYTES)
        require(bool(body), "empty setup log")
        return body


def _bound_number(row, key, expected):
    return type(row.get(key)) is int and row[key] == expected


def _repository(row, job, owner_id):
    require(type(row) is dict and _bound_number(row, "id", job.repository_id)
            and row.get("full_name") == job.repository and row.get("private") is False
            and type(row.get("owner")) is dict and _bound_number(row["owner"], "id", owner_id),
            "provider repository binding mismatch")


def _active(row):
    return (row.get("status") == "in_progress"
            and "conclusion" in row and row["conclusion"] is None)


def _run(row, job, owner_id):
    branch = job.ref.removeprefix("refs/heads/")
    require(all(_bound_number(row, key, value) for key, value in (
        ("id", job.run_id), ("workflow_id", job.workflow_id), ("run_attempt", job.run_attempt),
    )) and row.get("head_sha") == job.source_commit and row.get("head_branch") == branch
        and row.get("path") in (job.workflow_path, f"{job.workflow_path}@{branch}",
                                f"{job.workflow_path}@{job.ref}")
        and row.get("event") == "push" and _active(row), "provider run binding mismatch")
    _repository(row.get("repository"), job, owner_id)
    _repository(row.get("head_repository"), job, owner_id)


def _provider_time(value):
    require(type(value) is str and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?Z", value
    ), "invalid provider step timestamp")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise HandoffError("invalid provider step timestamp") from None


def _job(row, job, policy, expected_job_name, windows_label):
    require(type(row) is dict and all(_bound_number(row, key, value) for key, value in (
        ("id", job.job_id), ("run_id", job.run_id), ("run_attempt", job.run_attempt),
    )) and row.get("head_sha") == job.source_commit and row.get("name") == expected_job_name
        and row.get("labels") == [windows_label] and _active(row)
        and "completed_at" in row and row["completed_at"] is None, "provider Windows job binding mismatch")
    steps = row.get("steps")
    require(type(steps) is list and 1 <= len(steps) <= 100
            and all(type(s) is dict and type(s.get("number")) is int and s["number"] > 0
                    and type(s.get("name")) is str for s in steps)
            and len({s["number"] for s in steps}) == len(steps), "ambiguous provider step roster")
    setup_rows = [s for s in steps if s["name"] == "Set up job"]
    wait_rows = [s for s in steps if s["name"] == policy.wait_step_name
                 or s["number"] == policy.wait_step_number]
    require(len(setup_rows) == len(wait_rows) == 1, "setup or waiting step is missing or ambiguous")
    setup, wait = setup_rows[0], wait_rows[0]
    require(setup["number"] < wait["number"] and setup.get("status") == "completed"
            and setup.get("conclusion") == "success", "setup step is not complete and successful")
    require(wait["number"] == policy.wait_step_number and wait["name"] == policy.wait_step_name
            and _active(wait) and "completed_at" in wait and wait["completed_at"] is None
            and sum(s.get("status") == "in_progress" for s in steps) == 1,
            "exact waiting step is not still active")
    require(all(s.get("status") in ("queued", "pending")
                and all(key in s and s[key] is None for key in ("started_at", "completed_at", "conclusion"))
                for s in steps if s["number"] > wait["number"]),
            "a step after the wait has moved")
    require(_provider_time(row.get("started_at")) <= _provider_time(setup.get("started_at"))
            <= _provider_time(setup.get("completed_at")) <= _provider_time(wait.get("started_at")),
            "provider step chronology mismatch")
    return setup["number"], setup["started_at"], setup["completed_at"], wait["started_at"]


def _snapshot(client, job, policy, owner_id, expected_job_name, windows_label):
    base = f"/repos/{job.repository}/actions"
    run = f"{base}/runs/{job.run_id}"
    attempt = f"{run}/attempts/{job.run_attempt}"
    _run(client.metadata(run), job, owner_id)
    _run(client.metadata(attempt), job, owner_id)
    doc = client.metadata(f"{attempt}/jobs?per_page=100", complete_list=True)
    rows = doc.get("jobs")
    require(type(rows) is list and 1 <= len(rows) <= 100
            and _bound_number(doc, "total_count", len(rows))
            and all(type(row) is dict and type(row.get("labels")) is list
                    and all(type(label) is str for label in row["labels"]) for row in rows),
            "provider job listing is incomplete")
    windows = [row for row in rows if any(label.startswith("windows-") for label in row["labels"])]
    exact = [row for row in rows if row.get("id") == job.job_id or row.get("name") == expected_job_name]
    require(len(windows) == len(exact) == 1 and windows[0] is exact[0],
            "provider does not identify one registered Windows job")
    listed = _job(exact[0], job, policy, expected_job_name, windows_label)
    direct = _job(client.metadata(f"{base}/jobs/{job.job_id}"), job, policy,
                  expected_job_name, windows_label)
    require(listed == direct, "listed and direct job step observations disagree")
    return direct, client.now_ms()

def _setup_image_fields(log):
    try:
        lines = log.decode("utf-8-sig").splitlines()
    except UnicodeError:
        raise HandoffError("invalid setup log encoding") from None
    stamp = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z "
    values = []
    for line in lines:
        match = re.fullmatch(stamp + r"(.*)", line)
        if match:
            values.append(match[1])
    starts = [index for index, value in enumerate(values) if value == "##[group]Runner Image"]
    require(len(starts) == 1, "missing unique provider Runner Image group")
    fields = {}
    closed = False
    for value in values[starts[0] + 1:]:
        if value == "##[endgroup]":
            closed = True
            break
        require(not value.startswith("##[group]"), "nested provider Runner Image group")
        for field in ("Image", "Version", "Image Release"):
            prefix = field + ": "
            if value.startswith(prefix):
                require(field not in fields, "duplicate provider image field")
                fields[field] = value[len(prefix):]
    require(closed and fields.keys() == {"Image", "Version", "Image Release"},
            "provider Runner Image group is incomplete")
    return fields


def _match_setup_image(fields, release):
    require(fields["Image"] == release.name and fields["Version"] == release.image_version,
            "setup log runner image does not match pinned release")
    url = fields.get("Image Release", "")
    prefix = "https://github.com/actions/runner-images/releases/tag/"
    require(url.startswith(prefix) and not re.search(r"[\x00-\x20\x7f\\?#]", url)
            and unquote(url[len(prefix):]) == release.release_tag,
            "setup log release reference does not match pinned release")


def _setup_image(log, release):
    _match_setup_image(_setup_image_fields(log), release)


def observe_setup(client, request, policy, expected_release, verified_release, *,
                  owner_id, expected_job_name, windows_label, request_verified_ms):
    """Obtain typed facts for the observer-side canonical payload constructor."""
    require(type(request) is VerifiedRequest and type(request.job) is JobBinding
            and type(policy) is HandoffPolicy and type(expected_release) is RunnerRelease
            and type(verified_release) is RunnerRelease, "missing independently verified input")
    job = request.job
    require(type(job.repository) is str
            and re.fullmatch(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}", job.repository)
            and type(job.ref) is str and re.fullmatch(r"refs/heads/proof/[A-Za-z0-9_/-]+", job.ref)
            and all(type(getattr(job, name)) is int and getattr(job, name) > 0
                    for name in ("run_id", "run_attempt", "job_id", "workflow_id", "repository_id"))
            and job.run_attempt == 1 and job.workflow_commit == job.source_commit
            and type(policy.wait_step_number) is int and policy.wait_step_number >= 2
            and type(policy.wait_step_name) is str and policy.wait_step_name != "Set up job"
            and bool(policy.wait_step_name)
            and type(owner_id) is int and owner_id > 0
            and type(expected_job_name) is str and bool(expected_job_name)
            and windows_label in ("windows-2025", "windows-2025-vs2026", "windows-latest"),
            "input is outside the original generated Windows proof scope")
    require(type(verified_release.release_prerelease) is bool
            and type(expected_release.release_prerelease) is bool and verified_release == expected_release,
            "independently verified runner release differs from frozen pin")
    hosts = client.storage_hosts()
    before, seen_before = _snapshot(client, job, policy, owner_id, expected_job_name, windows_label)
    route = f"/repos/{job.repository}/actions/jobs/{job.job_id}/steps/{before[0]}/logs"
    log = client.setup_log(route, hosts)
    digest = hashlib.sha256(log).hexdigest()
    _setup_image(log, verified_release)
    seen_log = client.now_ms()
    after, seen_after = _snapshot(client, job, policy, owner_id, expected_job_name, windows_label)
    require(before == after, "provider setup or waiting step changed during observation")
    require(type(request_verified_ms) is int and 0 < request_verified_ms <= seen_before
            <= seen_log <= seen_after and seen_before < seen_after
            and type(policy.max_acquisition_ms) is int
            and seen_after - request_verified_ms <= policy.max_acquisition_ms,
            "observer acquisition chronology exceeds the frozen policy")
    wait = WaitStepReadback(policy.wait_step_number, policy.wait_step_name, "in_progress")
    return ObserverReadback(
        request_verified_ms, JobReadback(job, "in_progress", seen_before, wait),
        SetupReadback(job, before[0], "Set up job", "completed", "success", digest,
                      len(log), seen_log, verified_release),
        JobReadback(job, "in_progress", seen_after, wait),
    )
