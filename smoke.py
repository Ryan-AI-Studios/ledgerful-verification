"""Hosted-only smoke of the exact public telemetry function on an owned Docker stack."""

from contextlib import contextmanager
from datetime import datetime
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tomllib
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener, urlopen
from uuid import uuid4


BRANCH = "refs/heads/proof/telemetry-edge-runtime-local-smoke"
REPOSITORY = "Ryan-AI-Studios/ledgerful-verification"
PROJECT_LABEL = "com.supabase.cli.project"
NETWORK_LABEL = "org.ledgerful.telemetry-proof"
RELEASE_URL = ("https://github.com/supabase/cli/releases/download/v3.6.0/"
               "supabase_3.6.0_linux_amd64.tar.gz")
CLI_SHA256 = "cbba6a39960ff3b4ca8c8052c0ae41dd150d15f0fa50fe1d86e29e2e96890327"
CLI_BYTES = 65_809_130
EDGE_TAG = "supabase/edge-runtime:v1.81.0"
EDGE_MANIFEST = "sha256:bf2db6a6a1924ed3d5d56ea884387736bc563037402df06b5e724cfc894368e9"
EDGE_IMAGE = "sha256:8ffacc001ced2752e694a9dc074decc6f5983b4857ac3a5703b1aa49a3786bf4"
EXCLUDES = "gotrue,mailpit,realtime,storage-api,imgproxy,postgres-meta,studio,logflare,vector,supavisor"
FUNCTION = "telemetry-ingest"
FIXTURE_PATH = f"supabase/functions/{FUNCTION}/"


class ProofError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise ProofError(message)


def run(args, *, cwd=None, env=None, timeout=20, allow_failure=False):
    # Capture logs privately. The CLI's output includes synthetic local credentials.
    with tempfile.TemporaryFile() as log:
        with subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                              stdout=log, stderr=log, start_new_session=True) as process:
            try:
                result = process.wait(timeout=timeout)
            except BaseException:
                if process.poll() is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                process.wait()
                raise
        if result == 0:
            log.seek(0)
            output = log.read(1_048_577)
            require(len(output) <= 1_048_576, "Unexpected command output size")
            return output.strip()
        require(allow_failure, f"Command failed with exit code {result}")
        return None


def bind_run():
    sha = os.environ["GITHUB_SHA"]
    run_id = os.environ["GITHUB_RUN_ID"]
    require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("GITHUB_REPOSITORY") == REPOSITORY
            and os.environ.get("GITHUB_REPOSITORY_ID") == "1493979590"
            and os.environ.get("GITHUB_RUN_ATTEMPT") == "1"
            and os.environ.get("GITHUB_REF") == BRANCH
            and platform.system() == "Linux" and platform.machine() == "x86_64"
            and re.fullmatch(r"[0-9a-f]{40}", sha) and re.fullmatch(r"[1-9][0-9]{0,19}", run_id),
            "Unexpected hosted proof identity")
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    require((event["before"], event["after"], event["ref"], event["created"],
             event["forced"], event["deleted"]) == ("0" * 40, sha, BRANCH, True, False, False),
            "Not the original branch-creation event")
    head = run(["git", "rev-parse", "HEAD"]).decode()
    commit = run(["git", "cat-file", "commit", head])
    headers = commit.partition(b"\n\n")[0].splitlines()
    require(head == sha and not any(line.startswith(b"parent ") for line in headers),
            "Unexpected original proof commit")
    return run_id, sha


def prepare_product(source, workdir):
    manifest = json.loads(Path("frontend-inputs.json").read_bytes())
    require(run(["git", "rev-parse", "HEAD"], cwd=source).decode() == manifest["commit"]
            and run(["git", "rev-parse", "HEAD^{tree}"], cwd=source).decode() == manifest["tree"]
            and not run(["git", "status", "--porcelain"], cwd=source),
            "Frontend source identity or clean state differs")
    product_config = None
    for relpath, pin in manifest["files"].items():
        path = Path(relpath)
        require(relpath == "supabase/config.toml" or
                ((relpath.startswith(FIXTURE_PATH) or relpath.startswith("supabase/migrations/"))
                 and not path.is_absolute() and ".." not in path.parts), "Invalid product input scope")
        origin = source / path
        require(origin.is_file() and not origin.is_symlink(), "Non-regular product input")
        data = origin.read_bytes()
        require((len(data), hashlib.sha256(data).hexdigest()) == (pin["bytes"], pin["sha256"]),
                "Frontend input digest differs")
        if relpath == "supabase/config.toml":
            product_config = tomllib.loads(data.decode())
            continue
        destination = workdir / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        destination.chmod(0o644)
    require(product_config is not None
            and product_config["functions"][FUNCTION] == {
                "enabled": True, "verify_jwt": False,
                "import_map": f"./functions/{FUNCTION}/deno.json",
                "entrypoint": f"./functions/{FUNCTION}/index.ts",
            } and product_config["edge_runtime"]["policy"] == "per_worker"
            and product_config["edge_runtime"]["deno_version"] == 2
            and product_config["db"]["major_version"] == 17
            and product_config["api"]["schemas"] == ["public", "graphql_public"],
            "Unexpected product function or runtime settings")
    return manifest


def install_cli(directory):
    path = directory / "supabase.tar.gz"
    digest = hashlib.sha256()
    size = 0
    with urlopen(RELEASE_URL, timeout=30) as response, path.open("xb") as output:
        endpoint = urlsplit(response.geturl())
        require(endpoint.scheme == "https"
                and endpoint.hostname in {"github.com", "release-assets.githubusercontent.com"},
                "Unexpected release asset destination")
        while chunk := response.read(128 * 1024):
            size += len(chunk)
            require(size <= CLI_BYTES, "Oversize Supabase CLI archive")
            digest.update(chunk)
            output.write(chunk)
    require(size == CLI_BYTES and digest.hexdigest() == CLI_SHA256, "Supabase CLI digest differs")
    binary = directory / "supabase-cli"
    with tarfile.open(path, "r:gz") as archive:
        members = [member for member in archive if member.name in {"supabase", "./supabase"}]
        require(len(members) == 1 and members[0].isfile() and not members[0].issparse()
                and 0 < members[0].size <= 350 * 1024 * 1024, "Unexpected CLI archive member")
        with archive.extractfile(members[0]) as cli_source, binary.open("xb") as output:
            while chunk := cli_source.read(128 * 1024):
                output.write(chunk)
    binary.chmod(0o700)
    env = {**os.environ, "SUPABASE_TELEMETRY_DISABLED": "1", "SUPABASE_NO_UPDATE_NOTIFIER": "1"}
    require(run([str(binary), "--version"], env=env).decode().splitlines()[0] == "3.6.0",
            "Unexpected Supabase CLI runtime version")
    return str(binary)


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def write_config(workdir, project, api_port, db_port, quota_url, credential, quota_key):
    path = workdir / "supabase/config.toml"
    # All literals below are generated here or pinned by the verified product config.
    with path.open("x", encoding="utf-8") as config:
        config.write(f'''project_id = "{project}"
[api]
enabled = true
port = {api_port}
schemas = ["public", "graphql_public"]
[db]
port = {db_port}
major_version = 17
[db.seed]
enabled = false
[auth]
enabled = true
site_url = "http://127.0.0.1:{api_port}"
jwt_secret = "{secrets.token_urlsafe(48)}"
[edge_runtime]
enabled = true
deno_version = 2
policy = "per_worker"
[edge_runtime.secrets]
TELEMETRY_INGEST_TOKEN = "{credential}"
TELEMETRY_REQUIRE_TOKEN = "true"
LEDGERFUL_TELEMETRY_STRICT = "true"
UPSTASH_REDIS_REST_URL = "{quota_url}"
UPSTASH_REDIS_REST_TOKEN = "{quota_key}"
[functions.telemetry-ingest]
enabled = true
verify_jwt = false
import_map = "./functions/telemetry-ingest/deno.json"
entrypoint = "./functions/telemetry-ingest/index.ts"
''')
    path.chmod(0o600)


class RedisFixture(BaseHTTPRequestHandler):
    timeout = 5

    def log_message(self, *_):
        pass

    def handle_one_request(self):
        # Count before parsing so a rejected or malformed request is still evidence.
        with self.server.fixture_lock:
            self.server.fixture_attempts += 1
        super().handle_one_request()

    def do_GET(self):
        expect = "Bearer " + self.server.fixture_token
        given = self.headers.get("Authorization", "")
        result = 0
        status = 401
        with self.server.fixture_lock:
            if hmac.compare_digest(given.encode(), expect.encode()):
                bits = urlsplit(self.path).path.split("/")
                operation = bits[1] if len(bits) > 1 else ""
                key = unquote(bits[2]) if len(bits) > 2 else ""
                status = 400
                if key.startswith(("tel:g:min:", "tel:g:day:", "tel:ip:min:")):
                    if self.server.fixture_failure:
                        status = 503
                    elif operation == "incr" and len(bits) == 3:
                        self.server.fixture_counts[key] = self.server.fixture_counts.get(key, 0) + 1
                        result = self.server.fixture_counts[key]
                        status = 200
                    elif operation == "expire" and len(bits) == 4 and bits[3] in {"120", "90000"}:
                        result = int(key in self.server.fixture_counts)
                        status = 200
            body = json.dumps({"result": result}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
            if status == 503:
                self.server.fixture_unavailable_responses += 1


@contextmanager
def limiter(address, quota_key):
    with ThreadingHTTPServer((address, 0), RedisFixture) as server:
        server.fixture_attempts = 0
        server.fixture_counts = {}
        server.fixture_failure = False
        server.fixture_unavailable_responses = 0
        server.fixture_lock = threading.Lock()
        server.fixture_token = quota_key
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=5)
            require(not thread.is_alive(), "Synthetic limiter listener did not stop")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(endpoint, payload=None, token=None):
    opener = build_opener(ProxyHandler({}), NoRedirect())
    headers = {"Content-Type": "application/json"}
    if token:
        headers["x-ledgerful-telemetry-token"] = token
    req = Request(endpoint, data=json.dumps(payload).encode() if payload is not None else None,
                  headers=headers)
    try:
        response = opener.open(req, timeout=12)
    except HTTPError as error:
        response = error
    with response:
        body = response.read(4097)
        require(len(body) <= 4096, "Unexpected smoke response size")
        return response.code, body


def wait_for_runtime(endpoint):
    deadline = time.monotonic() + 100
    while time.monotonic() < deadline:
        try:
            status, body = request(endpoint)
            if status == 405 and json.loads(body) == {"error": "Method not allowed"}:
                return
        except (URLError, TimeoutError, ValueError):
            pass
        time.sleep(2)
    raise ProofError("Edge Runtime did not produce the expected function readiness response")


def validate_requests(endpoint, database_name, server, credential):
    accepted, refused, limiter_blocked = [str(uuid4()) for _ in range(3)]
    payload = {
        "schema_version": 1, "anonymous_id": accepted, "client_version": "generated-edge-smoke",
        "platform": "generated-linux", "sent_at": "2026-12-11T00:00:00Z",
        "window_start": "2026-12-10T00:00:00Z", "window_end": "2026-12-11T00:00:00Z",
        "command_counts": {"generated": 2}, "features_enabled": ["generated"],
        "active_days_in_window": 1,
    }
    status, body = request(endpoint, {**payload, "anonymous_id": refused})
    with server.fixture_lock:
        require(status == 401 and json.loads(body) == {"error": "unauthorized"}
                and server.fixture_attempts == 0,
                "Unauthorized request did not fail before any quota HTTP attempt")
    status, body = request(endpoint, payload, credential)
    require(status == 204 and not body, "Authorized generated insert did not return 204")
    with server.fixture_lock:
        require(any(key.startswith("tel:g:min:") for key in server.fixture_counts)
                and any(key.startswith("tel:g:day:") for key in server.fixture_counts),
                "Authorized request did not traverse the generated quota fixture")
        attempts_before_failure = server.fixture_attempts
        require(server.fixture_unavailable_responses == 0, "Unexpected earlier limiter refusal")
        server.fixture_failure = True
    status, body = request(endpoint, {**payload, "anonymous_id": limiter_blocked}, credential)
    require(status == 503 and json.loads(body) == {"error": "rate limiter unavailable"},
            "Unhealthy limiter was not enforced")
    with server.fixture_lock:
        require(server.fixture_attempts == attempts_before_failure + 1
                and server.fixture_unavailable_responses == 1,
                "Blocked request was not bound to an actual synthetic limiter 503 response")

    # The query uses only the three UUIDs made in this process.
    identifiers = ",".join(f"'{value}'::uuid" for value in (accepted, refused, limiter_blocked))
    query = (
        "select coalesce(jsonb_agg(to_jsonb(t) - 'id' - 'received_at'), '[]'::jsonb) "
        f"from public.telemetry_events t where anonymous_id in ({identifiers})"
    )
    rows = json.loads(run(["docker", "exec", database_name, "psql", "-XAtq",
                           "-U", "postgres", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-c", query]))
    require(isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict),
            "Synthetic readback did not contain exactly one row")
    row = rows[0]
    for field in ("sent_at", "window_start", "window_end"):
        require(datetime.fromisoformat(row[field]) == datetime.fromisoformat(payload[field]),
                "Synthetic row timestamp differs")
        row[field] = payload[field]
    require(row == payload, "Synthetic readback was not exactly one authorized payload")


def scoped_docker_resources(project):
    expression = f"label={PROJECT_LABEL}={project}"
    return [run(["docker", kind, "ls", "-q", *options, "--filter", expression])
            for kind, options in (("container", ["--all"]), ("volume", []))]


def matching_networks(network_name, network_id=None):
    output = run(["docker", "network", "ls", "--no-trunc", "--format", "{{.ID}}\t{{.Name}}"])
    entries = []
    for row in output.decode().splitlines():
        observed_id, observed_name = row.split("\t")
        require(re.fullmatch(r"[0-9a-f]{64}", observed_id), "Invalid Docker network identity")
        if observed_name == network_name or observed_id == network_id:
            entries.append((observed_id, observed_name))
    return entries


def owned_network(network_name, network_id, project):
    entries = matching_networks(network_name, network_id)
    if not entries:
        return None
    require(len(entries) == 1 and entries[0][1] == network_name
            and (network_id is None or entries[0][0] == network_id),
            "Refusing cleanup of an unexpected Docker network")
    resolved_id = entries[0][0]
    network = json.loads(run(["docker", "network", "inspect", resolved_id]))[0]
    require(network["Id"] == resolved_id and network["Labels"].get(NETWORK_LABEL) == project,
            "Refusing cleanup of a network outside proof ownership")
    return network


def verify_migrations(database_name, versions):
    require(all(re.fullmatch(r"[0-9]{14}", version) for version in versions),
            "Unexpected generated migration identities")
    version_list = ",".join(f"'{value}'" for value in versions)
    query = ("select version from supabase_migrations.schema_migrations "
             f"where version in ({version_list}) order by version")
    applied = run(["docker", "exec", database_name, "psql", "-XAtq", "-U", "postgres",
                   "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-c", query])
    require(applied.decode().splitlines() == versions, "Expected public migrations are not recorded")


def cleanup(cli, workdir, child_env, network_name, network_id, project, launched):
    network = owned_network(network_name, network_id, project)
    if network is not None:
        network_id = network["Id"]
    if launched:
        try:
            run([cli, "stop", "--project-id", project, "--no-backup"],
                cwd=workdir, env=child_env, timeout=100, allow_failure=True)
        except (subprocess.TimeoutExpired, ProofError):
            pass
    containers, volumes = scoped_docker_resources(project)
    for resource in containers.decode().splitlines():
        require(re.fullmatch(r"[a-f0-9]{12,64}", resource), "Unexpected scoped container identifier")
        run(["docker", "container", "rm", "--force", resource])
    for resource in volumes.decode().splitlines():
        require(re.fullmatch(r"[A-Za-z0-9_.-]+", resource), "Unexpected scoped volume identifier")
        run(["docker", "volume", "rm", resource])
    require(not any(scoped_docker_resources(project)), "Proof containers or volumes remain")
    network = owned_network(network_name, network_id, project)
    if network is not None:
        run(["docker", "network", "rm", network["Id"]])
    require(not matching_networks(network_name, network_id),
            "Proof network remains")


def exercise(cli, workdir, run_id, migration_versions):
    project = f"lf-edge-proof-{run_id}-{secrets.token_hex(4)}"
    network_name = f"supabase_network_{project}"
    require(not any(scoped_docker_resources(project)) and not matching_networks(network_name),
            "A local Docker resource already occupies the proof scope")
    credential, quota_key = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    child_env = {key: value for key, value in os.environ.items()
                 if not key.upper().startswith(("SUPABASE_", "UPSTASH_", "TELEMETRY_"))}
    child_env.update(SUPABASE_HOME=str(workdir / "local-state"),
                     SUPABASE_EXPERIMENTAL_STACK_ENABLED="0", SUPABASE_USE_SLIM_IMAGES="0",
                     SUPABASE_INTERNAL_IMAGE_REGISTRY="docker.io",
                     SUPABASE_TELEMETRY_DISABLED="1", SUPABASE_NO_UPDATE_NOTIFIER="1",
                     SUPABASE_NETWORK_ID=network_name)
    launched = False
    network_id = None
    try:
        edge_pin = "supabase/edge-runtime@" + EDGE_MANIFEST
        run(["docker", "pull", "--platform", "linux/amd64", edge_pin], timeout=180)
        require(run(["docker", "image", "inspect", "--format", "{{.Id}}", edge_pin]).decode()
                == EDGE_IMAGE, "Pulled Edge Runtime image identity differs")
        run(["docker", "tag", edge_pin, EDGE_TAG])
        network_id = run(["docker", "network", "create", "--driver", "bridge", "--label",
                          f"{NETWORK_LABEL}={project}", network_name]).decode()
        require(re.fullmatch(r"[0-9a-f]{64}", network_id), "Missing Docker network creation identity")
        network = owned_network(network_name, network_id, project)
        require(network is not None, "Owned Docker bridge was not listed after creation")
        gateway = ipaddress.ip_address(network["IPAM"]["Config"][0]["Gateway"])
        require(network["Driver"] == "bridge" and network["Labels"][NETWORK_LABEL] == project
                and gateway.version == 4 and gateway.is_private and not gateway.is_loopback,
                "Unexpected owned bridge network")
        api_port, db_port = free_port(), free_port()
        require(api_port != db_port, "Temporary port selections collide")
        with limiter(str(gateway), quota_key) as server:
            write_config(workdir, project, api_port, db_port,
                         f"http://{gateway}:{server.server_port}", credential, quota_key)
            launched = True
            run([cli, "start", "--exclude", EXCLUDES], cwd=workdir, env=child_env, timeout=700)
            expected_names = [f"supabase_{name}_{project}" for name in ("db", "rest", "kong", "edge_runtime")]
            database_name, _, gateway_name, edge_name = expected_names
            for name in expected_names:
                inspected = json.loads(run(["docker", "inspect", name]))[0]
                require(inspected["State"]["Running"] and
                        inspected["Config"]["Labels"][PROJECT_LABEL] == project and
                        inspected["NetworkSettings"]["Networks"][network_name]["NetworkID"] == network["Id"],
                        "Unexpected local stack service ownership")
                if name == edge_name:
                    require(inspected["Image"] == EDGE_IMAGE, "Running Edge Runtime image differs")
                if name == gateway_name:
                    bindings = inspected["NetworkSettings"]["Ports"].values()
                    require(any(item["HostPort"] == str(api_port) for value in bindings if value
                                for item in value), "Local gateway port belongs to a different service")
            endpoint = f"http://127.0.0.1:{api_port}/functions/v1/{FUNCTION}"
            wait_for_runtime(endpoint)
            print("Owned Edge Runtime served the expected function readiness response", flush=True)
            verify_migrations(database_name, migration_versions)
            validate_requests(endpoint, database_name, server, credential)
            print("Authorized row and both no-write controls verified", flush=True)
    finally:
        try:
            cleanup(cli, workdir, child_env, network_name, network_id, project, launched)
        finally:
            (workdir / "supabase/config.toml").unlink(missing_ok=True)


def main():
    os.umask(0o077)
    source = Path(sys.argv[1]).resolve(strict=True)
    run_id, commit = bind_run()
    runner_temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    workspace = Path(tempfile.mkdtemp(dir=runner_temp, prefix="lf-telemetry-edge-"))
    frontend = prepare_product(source, workspace)
    print("Original proof event and exact public frontend inputs verified", flush=True)
    cli = install_cli(workspace)
    print("Pinned Supabase CLI release bytes and version verified", flush=True)
    migration_versions = sorted(Path(path).name.split("_", 1)[0] for path in frontend["files"]
                                if path.startswith("supabase/migrations/"))
    require(len(migration_versions) == 5, "Unexpected public migration roster")
    exercise(cli, workspace, run_id, migration_versions)
    print("Generated stack and network removed", flush=True)
    receipt = {
        "schema": "ledgerful-generated-telemetry-edge-runtime-v1",
        "proof_commit": commit,
        "run_id": int(run_id),
        "run_attempt": 1,
        "frontend_commit": frontend["commit"],
        "frontend_tree": frontend["tree"],
        "deno_lock_sha256": frontend["files"][FIXTURE_PATH + "deno.lock"]["sha256"],
        "cli_version": "3.6.0",
        "cli_archive_sha256": CLI_SHA256,
        "edge_manifest": EDGE_MANIFEST,
        "edge_running_image": EDGE_IMAGE,
        "ready_status": 405,
        "authorized_status": 204,
        "unauthorized_status": 401,
        "limiter_unavailable_status": 503,
        "authorized_rows": 1,
        "unauthorized_rows": 0,
        "limiter_unavailable_rows": 0,
        "unauthorized_limiter_http_attempts": 0,
        "unavailable_limiter_http_responses": 1,
        "migrations_verified": len(migration_versions),
        "scoped_resources_removed": True,
    }
    with (runner_temp / "generated-telemetry-edge-runtime-smoke.json").open("x", encoding="utf-8") as output:
        output.write(json.dumps(receipt, indent=2) + "\n")


def interrupt(*_):
    raise ProofError("Hosted smoke was interrupted")


if __name__ == "__main__":
    signal.signal(signal.SIGINT, interrupt)
    signal.signal(signal.SIGTERM, interrupt)
    try:
        main()
    except ProofError as error:
        raise SystemExit(str(error)) from None
    except Exception as error:
        raise SystemExit(f"Hosted smoke failed: {type(error).__name__}") from None
