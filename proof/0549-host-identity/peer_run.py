"""Select the unique original generated proof peer in an exact GitHub response."""

from dataclasses import dataclass
from urllib.parse import urlencode


@dataclass(frozen=True)
class PeerPin:
    repository: str
    repository_id: int
    owner_id: int
    workflow_id: int
    workflow_path: str
    source_branch: str
    source_commit: str
    push_actor_id: int


@dataclass(frozen=True)
class PeerRun:
    run_id: int
    status: str


class PeerRunError(ValueError):
    """The original authorized peer is absent, duplicate or inconsistent."""


def peer_route(pin: PeerPin):
    query = urlencode({"head_sha": pin.source_commit, "branch": pin.source_branch,
                       "event": "push", "per_page": 100})
    return f"/repos/{pin.repository}/actions/workflows/{pin.workflow_id}/runs?{query}"


def select_peer_run(response: dict, pin: PeerPin):
    """Check one authenticated, no-pagination response from the exact peer route."""
    if type(response) is not dict:
        raise PeerRunError("invalid peer listing")
    rows, count = response.get("workflow_runs"), response.get("total_count")
    if type(rows) is not list or type(count) is not int or count != len(rows) or count > 100:
        raise PeerRunError("incomplete peer listing")
    if not rows:
        return None
    if count != 1 or type(rows[0]) is not dict:
        raise PeerRunError("peer run is ambiguous")
    row = rows[0]
    expected = {"workflow_id": pin.workflow_id, "path": pin.workflow_path,
                "head_branch": pin.source_branch, "head_sha": pin.source_commit,
                "event": "push", "run_attempt": 1}
    for key, value in expected.items():
        if type(row.get(key)) is not type(value) or row[key] != value:
            raise PeerRunError("peer run identity mismatch")

    for key in ("repository", "head_repository"):
        repo = row.get(key)
        if (type(repo) is not dict or type(repo.get("id")) is not int or repo["id"] != pin.repository_id
                or repo.get("full_name") != pin.repository or repo.get("private") is not False
                or type(repo.get("owner")) is not dict or type(repo["owner"].get("id")) is not int
                or repo["owner"]["id"] != pin.owner_id):
            raise PeerRunError("peer repository identity mismatch")
    for key in ("actor", "triggering_actor"):
        actor = row.get(key)
        if type(actor) is not dict or type(actor.get("id")) is not int or actor["id"] != pin.push_actor_id:
            raise PeerRunError("peer actor identity mismatch")

    run_id = row.get("id")
    if type(run_id) is not int or run_id <= 0:
        raise PeerRunError("invalid peer run ID")
    if "conclusion" not in row:
        raise PeerRunError("missing peer run conclusion")
    status, conclusion = row.get("status"), row["conclusion"]
    if status in ("requested", "pending", "waiting", "queued", "in_progress") and conclusion is None:
        return PeerRun(run_id, status)
    if status == "completed" and conclusion == "success":
        return PeerRun(run_id, status)
    raise PeerRunError("peer run cannot deliver valid proof")
