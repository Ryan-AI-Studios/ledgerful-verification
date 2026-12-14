"""Acquire the fixed public publisher archives and emit one bounded receipt."""

from dataclasses import asdict
from datetime import date
from hashlib import sha256
from http.client import HTTPSConnection
from io import BytesIO
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from urllib.parse import urlsplit

import publisher_inputs as pins


REPOSITORY = "Ryan-AI-Studios/ledgerful-verification"
REPOSITORY_ID = "1493979590"
OWNER_ID = "156494218"
BRANCH = "proof/0550-generated-tool-archive-v2"
REF = f"refs/heads/{BRANCH}"
WORKFLOW = ".github/workflows/0550-generated-tool-archive.yml"
INPUT_TREE = "09a3aa15263a4b33e27bbf19eb3bcb90e7db5f2a"
INPUT_SHA256 = "fa66a46274816674f5cd6408e36eb50fdc225c04cddf88146b5a13c067440702"
KEY_URL = "https://static.rust-lang.org/rust-key.gpg.ascii"
API = f"https://api.github.com/repos/{pins.NEXTEST_REPO}"
NEXTEST_METADATA = (
    ("repository", API),
    ("release", f"{API}/releases/tags/{pins.NEXTEST_TAG}"),
    ("tag reference", f"{API}/git/ref/tags/{pins.NEXTEST_TAG}"),
    ("tag object", f"{API}/git/tags/{pins.NEXTEST_TAG_OBJECT}"),
)
NEXTEST_METADATA_URLS = frozenset(url for _role, url in NEXTEST_METADATA)
RUST_URLS = frozenset((KEY_URL, pins.CHANNEL, pins.CHANNEL + ".asc", *(asset.url for asset in pins.ASSETS[:3])))
API_HOST = "api.github.com"
RUST_HOST = "static.rust-lang.org"
TOKEN = re.compile(r"[A-Za-z0-9._~+/-]+={0,2}", re.ASCII)
STORAGE = "release-assets.githubusercontent.com"
STORAGE_PATH = re.compile(
    rf"/github-production-release-asset/{pins.NEXTEST_REPO_ID}/"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)
SHA1 = re.compile(r"[0-9a-f]{40}")
FINGERPRINT = re.compile(r"[0-9A-F]{40}")
NUMBER = re.compile(r"[1-9][0-9]{0,23}")
MAX_JSON = 1_048_576
MAX_RECEIPT = 4_194_304
SCHEMA = "ledgerful-0550-generated-tool-archive-readback-v1"
OUTPUT = "0550-tool-archive-readback"
GH = "/usr/bin/gh"
MIN_GH = (2, 93, 0)
GH_RELEASE_VERSION = re.compile(
    rb"gh version (?P<version>(?:0|[1-9][0-9]{0,3})\.(?:0|[1-9][0-9]{0,3})\.(?:0|[1-9][0-9]{0,3}))"
    rb" \((?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2})\)\n"
    rb"https://github.com/cli/cli/releases/tag/v(?P=version)\n"
)


class Refused(ValueError):
    """One of the fixed publisher readback gates refused."""


def require(condition, gate):
    if not condition:
        raise Refused(gate)


def checkpoint(deadline):
    require(monotonic() < deadline, "deadline")
    return True


def parse_url(url, host):
    require(type(url) is str and 0 < len(url) <= 8192
            and all(32 < ord(char) < 127 for char in url), "HTTPS URL")
    parts = urlsplit(url)
    require(parts.scheme == "https" and parts.netloc == host and parts.path.startswith("/")
            and not parts.path.startswith("//") and "#" not in url, "HTTPS origin")
    return parts


def nextest_storage(location):
    parts = parse_url(location, STORAGE)
    require(STORAGE_PATH.fullmatch(parts.path) is not None and bool(parts.query), "storage location")
    return parts


def single_header(response, key):
    values = response.headers.get_all(key, [])
    require(len(values) <= 1, "HTTP header cardinality")
    return values[0] if values else None


def stream_response(response, destination, limit, deadline, *, exact_size=None):
    encoding = single_header(response, "Content-Encoding")
    require(encoding in (None, "identity"), "HTTP content encoding")
    length = single_header(response, "Content-Length")
    if length is not None:
        require(NUMBER.fullmatch(length) is not None and int(length) <= limit, "HTTP length")
        require(exact_size is None or int(length) == exact_size, "HTTP exact length")
    digest = sha256()
    total = 0
    while checkpoint(deadline):
        block = response.read1(min(pins.CHUNK, limit - total + 1))
        if not block:
            break
        total += len(block)
        require(total <= limit, "HTTP stream limit")
        require(destination.write(block) == len(block), "HTTP stream write")
        digest.update(block)
    require(0 < total and (length is None or total == int(length))
            and (exact_size is None or total == exact_size), "HTTP stream length")
    return total, digest.hexdigest()


def check_token(token):
    require(type(token) is str and 0 < len(token) <= 4096 and TOKEN.fullmatch(token) is not None,
            "GitHub read token format")


def check_http_status(status):
    require(type(status) is int and 100 <= status <= 599, "invalid HTTP status")
    require(status == 200, f"HTTP {status}")


def fetch(url, host, destination, limit, deadline, *, github_asset=False, exact_size=None, metadata_token=None):
    """Use direct HTTPS. Only fixed Nextest metadata may receive a bearer token."""
    parts = parse_url(url, host)
    require(not parts.query, "initial URL query")
    headers = {"User-Agent": "Ledgerful-public-archive-readback/1", "Accept-Encoding": "identity"}
    if metadata_token is not None:
        require(host == API_HOST and url in NEXTEST_METADATA_URLS and not github_asset and exact_size is None,
                "authenticated metadata scope")
        check_token(metadata_token)
        headers.update({"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
                        "Authorization": f"Bearer {metadata_token}"})
    elif github_asset:
        require(host == "github.com" and url == pins.ASSETS[-1].url, "release download scope")
    else:
        require(host == RUST_HOST and url in RUST_URLS, "anonymous Rust download scope")

    redirected = False
    while checkpoint(deadline):
        origin = STORAGE if redirected else host
        resource = parts.path + ("?" + parts.query if parts.query else "")
        connection = HTTPSConnection(origin, timeout=min(12, max(1, deadline - monotonic())))
        try:
            connection.request("GET", resource, headers=headers)
            with connection.getresponse() as response:
                if type(response.status) is int and response.status == 302 and github_asset and not redirected:
                    parts = nextest_storage(single_header(response, "Location"))
                    redirected = True
                    continue
                check_http_status(response.status)
                return stream_response(response, destination, limit, deadline, exact_size=exact_size)
        finally:
            connection.close()


def get_bytes(url, host, limit, deadline, *, metadata_token=None):
    output = BytesIO()
    fetch(url, host, output, limit, deadline, metadata_token=metadata_token)
    return output.getvalue()


def unique_object(items):
    result = {}
    for name, value in items:
        require(name not in result, "JSON duplicate field")
        result[name] = value
    return result


def decode_object(raw):
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    require(type(value) is dict, "JSON object")
    return value


def get_nextest_asset(deadline, token):
    records = []
    for role, url in NEXTEST_METADATA:
        try:
            records.append(decode_object(get_bytes(url, API_HOST, MAX_JSON, deadline, metadata_token=token)))
        except Refused as error:
            raise Refused(f"{role}: {error}") from None
    return pins.check_nextest_release(*records)


def run_tool(args, deadline, *, ceiling, env, capture=False):
    checkpoint(deadline)
    completed = subprocess.run(
        args, check=False, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE if capture else subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env=env, timeout=min(ceiling, max(0.1, deadline - monotonic())),
    )
    require(completed.returncode == 0, "publisher verification command")
    checkpoint(deadline)
    if capture:
        require(type(completed.stdout) is bytes and len(completed.stdout) <= 16_384, "command output bound")
        return completed.stdout


def detached_signer(status, expected):
    """Check GnuPG's machine status, including the primary signing identity."""
    invalid = {"BADSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "ERRSIG", "NO_PUBKEY",
               "KEYREVOKED", "KEYEXPIRED", "SIGEXPIRED", "FAILURE", "ERROR"}
    if type(status) is not bytes or not 0 < len(status) <= 16_384:
        return False
    signatures = []
    for line in status.decode("ascii", errors="replace").splitlines():
        fields = line.split()
        if len(fields) < 2 or fields[0] != "[GNUPG:]" or fields[1] in invalid:
            return False
        if fields[1] == "VALIDSIG":
            if (len(fields) not in (11, 12) or not FINGERPRINT.fullmatch(fields[2])
                    or not FINGERPRINT.fullmatch(fields[-1] if len(fields) == 12 else fields[2])):
                return False
            signatures.append(fields[-1] if len(fields) == 12 else fields[2])
    return signatures == [expected]


def rust_assets(scratch, deadline, env):
    raw = get_bytes(pins.CHANNEL, "static.rust-lang.org", 2_500_000, deadline)
    signature = get_bytes(pins.CHANNEL + ".asc", "static.rust-lang.org", 16_384, deadline)
    public_key = get_bytes(KEY_URL, "static.rust-lang.org", 65_536, deadline)

    def verify(channel_bytes, signature_bytes, key_bytes, expected):
        home = scratch / "gpg"
        home.mkdir(mode=0o700)
        channel, detached, key = [scratch / name for name in ("channel.toml", "channel.toml.asc", "rust-key.asc")]
        for file, value in zip((channel, detached, key), (channel_bytes, signature_bytes, key_bytes), strict=True):
            with file.open("xb") as stream:
                require(stream.write(value) == len(value), "Rust verification staging")
        gpg = ("/usr/bin/gpg", "--no-options", "--homedir", str(home), "--batch", "--no-tty",
               "--no-auto-key-retrieve", "--no-auto-key-locate")
        run_tool((*gpg, "--import", str(key)), deadline, ceiling=45, env=env)
        status = run_tool((*gpg, "--status-fd", "1", "--verify", str(detached), str(channel)),
                          deadline, ceiling=45, env=env, capture=True)
        return detached_signer(status, expected)

    return pins.authenticate_rust_channel(raw, signature, public_key, verify)


def check_host_gh(deadline, env):
    """Refuse unpatched and unrecognized CLI builds before loading a token."""
    token_free = {key: env[key] for key in ("HOME", "PATH", "LANG", "LC_ALL")}
    token_free.update(GH_NO_UPDATE_NOTIFIER="1", GH_NO_EXTENSION_UPDATE_NOTIFIER="1", GH_PROMPT_DISABLED="1")
    output = run_tool((GH, "--version"), deadline, ceiling=15, env=token_free, capture=True)
    match = GH_RELEASE_VERSION.fullmatch(output) if type(output) is bytes and len(output) <= 200 else None
    require(match is not None, "GitHub CLI official release version format")
    version = match["version"].decode("ascii")
    require(tuple(map(int, version.split("."))) >= MIN_GH, "GitHub CLI pre-patch release")
    try:
        date.fromisoformat(match["date"].decode("ascii"))
    except ValueError:
        raise Refused("GitHub CLI release date") from None
    return version


def nextest_attestation(file, token, deadline, env, scratch):
    config = scratch / "gh-private"
    config.mkdir(mode=0o700)
    check_token(token)
    gh_env = {**env, "GH_CONFIG_DIR": str(config), "GH_HOST": "github.com", "GH_TOKEN": token,
              "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1", "GH_NO_EXTENSION_UPDATE_NOTIFIER": "1"}
    try:
        run_tool((GH, "release", "verify-asset", pins.NEXTEST_TAG, str(file),
                  "--repo", f"github.com/{pins.NEXTEST_REPO}"), deadline, ceiling=120, env=gh_env)
    except (Refused, OSError, subprocess.SubprocessError):
        raise Refused("Nextest immutable release attestation") from None


def file_identity(value):
    require(stat.S_ISREG(value.st_mode) and value.st_nlink == 1, "archive file type")
    return value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns, value.st_mode


def acquire_archive(asset, scratch, deadline, token, env):
    file = scratch / asset.name
    is_nextest = asset.role == "nextest"
    with file.open("x+b") as stream:
        total, digest = fetch(asset.url, "github.com" if is_nextest else "static.rust-lang.org",
                              stream, pins.MAX_ARCHIVE, deadline, github_asset=is_nextest,
                              exact_size=pins.NEXTEST_ASSET_SIZE if is_nextest else None)
        require(digest == asset.sha256, "archive checksum")
        stream.flush()
        initial = file_identity(os.fstat(stream.fileno()))
        require(initial == file_identity(file.lstat()) and initial[2] == total, "archive file identity")
        if is_nextest:
            nextest_attestation(file, token, deadline, env, scratch)
        result = pins.read_archive(asset, stream, checkpoint=lambda: checkpoint(deadline))
        require(initial == file_identity(os.fstat(stream.fileno())) == file_identity(file.lstat())
                and result.archive_bytes == total, "archive file recheck")
    return result


def source_identity(env, event, commit_bytes):
    expected = {
        "GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "push", "GITHUB_REF": REF,
        "GITHUB_REPOSITORY": REPOSITORY, "GITHUB_REPOSITORY_ID": REPOSITORY_ID,
        "GITHUB_REPOSITORY_OWNER_ID": OWNER_ID, "GITHUB_ACTOR_ID": OWNER_ID,
        "GITHUB_RUN_ATTEMPT": "1", "GITHUB_WORKFLOW_REF": f"{REPOSITORY}/{WORKFLOW}@{REF}",
        "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64", "RUNNER_ENVIRONMENT": "github-hosted",
    }
    require(all(env.get(key) == value for key, value in expected.items()), "runner source identity")
    commit, run = env.get("GITHUB_SHA", ""), env.get("GITHUB_RUN_ID", "")
    require(SHA1.fullmatch(commit) is not None and NUMBER.fullmatch(run) is not None
            and env.get("GITHUB_WORKFLOW_SHA") == commit, "run binding")
    repository, sender = event.get("repository"), event.get("sender")
    require(type(repository) is dict and type(sender) is dict and type(repository.get("owner")) is dict,
            "push payload")
    require(event.get("ref") == REF and event.get("before") == "0" * 40 and event.get("after") == commit
            and event.get("created") is True and event.get("deleted") is False and event.get("forced") is False
            and type(repository.get("id")) is int and repository["id"] == int(REPOSITORY_ID)
            and repository.get("full_name") == REPOSITORY and repository.get("private") is False
            and type(repository["owner"].get("id")) is int and repository["owner"]["id"] == int(OWNER_ID)
            and type(sender.get("id")) is int and sender["id"] == int(OWNER_ID), "push scope")
    header, sep, _message = commit_bytes.partition(b"\n\n")
    headers = header.splitlines()
    require(sep and headers and headers[0].startswith(b"tree ") and
            not any(line.startswith(b"parent ") for line in headers), "parentless source")
    tree = headers[0][5:].decode("ascii")
    require(SHA1.fullmatch(tree) is not None, "source tree")
    return {
        "repository": REPOSITORY, "repository_id": int(REPOSITORY_ID), "owner_id": int(OWNER_ID),
        "actor_id": int(OWNER_ID), "branch": BRANCH, "workflow": WORKFLOW,
        "commit": commit, "tree": tree, "run_id": int(run), "run_attempt": 1,
        "runner_label": "ubuntu-24.04",
    }


def receipt(source, entries, gh_version):
    require(tuple(item.asset for item in entries) == pins.ASSETS, "archive roster")
    staged = [row for entry in entries for row in entry.stage_files]
    by_path = {row.path: row for row in staged}
    require(len(by_path) == len(staged) and all(
        path in by_path and by_path[path].sha256 == digest
        and by_path[path].size > 0 and by_path[path].executable
        for path, digest in pins.BINARY_PINS.items()
    ), "staged publisher binary pins")
    value = {
        "schema": SCHEMA,
        "source": source,
        "publisher_input_tree": INPUT_TREE,
        "publisher_input_sha256": INPUT_SHA256,
        "rust": {"version": pins.RUST, "date": pins.DATE, "host": pins.HOST,
                 "manifest_sha256": pins.CHANNEL_SHA256, "signature_sha256": pins.SIGNATURE_SHA256,
                 "key_sha256": pins.KEY_SHA256, "signed_by": pins.SIGNER},
        "nextest": {"repository": pins.NEXTEST_REPO, "repository_id": pins.NEXTEST_REPO_ID,
                    "tag": pins.NEXTEST_TAG, "tag_object": pins.NEXTEST_TAG_OBJECT,
                    "commit": pins.NEXTEST_COMMIT, "release_id": pins.NEXTEST_RELEASE_ID,
                    "asset_id": pins.NEXTEST_ASSET_ID, "immutable_release_asset_verified": True,
                    "github_cli_version": gh_version},
        "archives": [
            {"role": entry.asset.role, "name": entry.asset.name, "archive_sha256": entry.asset.sha256,
             "archive_bytes": entry.archive_bytes, "member_count": entry.member_count,
             "member_roster_sha256": entry.roster_sha256,
             "stage_files": [asdict(row) for row in entry.stage_files]} for entry in entries
        ],
    }
    raw = (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")
    require(0 < len(raw) <= MAX_RECEIPT, "receipt size")
    return raw


def main():
    gate = "source"
    deadline = monotonic() + 720
    try:
        os.umask(0o077)
        runner = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
        require(runner.is_dir() and sha256(Path(pins.__file__).read_bytes()).hexdigest() == INPUT_SHA256,
                "frozen publisher input source")
        with Path(os.environ["GITHUB_EVENT_PATH"]).open("rb") as stream:
            event = stream.read(MAX_JSON + 1)
        require(0 < len(event) <= MAX_JSON, "event bounds")
        with TemporaryDirectory(dir=runner, prefix="0550-publisher-archives-") as raw_scratch:
            scratch = Path(raw_scratch)
            home = scratch / "home"
            home.mkdir(mode=0o700)
            tool_env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
            git_env = {**tool_env, "GIT_NO_REPLACE_OBJECTS": "1", "GIT_CONFIG_NOSYSTEM": "1"}
            git = ("/usr/bin/git", "-C", os.environ["GITHUB_WORKSPACE"])
            head = run_tool((*git, "rev-parse", "--verify", "HEAD"), deadline,
                            ceiling=15, env=git_env, capture=True)
            require(head == (os.environ["GITHUB_SHA"] + "\n").encode("ascii"), "checkout head")
            original = run_tool((*git, "cat-file", "commit", "HEAD"), deadline,
                                ceiling=15, env=git_env, capture=True)
            source = source_identity(os.environ, decode_object(event), original)
            gate = "GitHub CLI version preflight"
            gh_version = check_host_gh(deadline, tool_env)
            gate = "Rust manifest signature"
            rust = rust_assets(scratch, deadline, tool_env)
            gate = "Nextest release metadata"
            token = os.environ["GH_TOKEN"]
            nextest = get_nextest_asset(deadline, token)
            entries = []
            for asset in (*rust, nextest):
                gate = f"{asset.role} original archive or publisher authentication"
                archive_token = token if asset.role == "nextest" else None
                entries.append(acquire_archive(asset, scratch, deadline, archive_token, tool_env))
            gate = "archive receipt"
            content = receipt(source, entries, gh_version)
        output = runner / OUTPUT
        output.mkdir(mode=0o700)
        with (output / "archive-readback.json").open("xb") as stream:
            require(stream.write(content) == len(content) and checkpoint(deadline), "receipt write")
        print("Verified four original public tool archives and wrote one generated receipt.")
    except Refused as error:
        # Refused messages are authored fixed labels.
        print(f"Generated publisher archive readback refused at {gate} ({error}).", file=sys.stderr)
        return 1
    except Exception:
        # Network exceptions can carry signed URLs or provider payload snippets.
        print(f"Generated publisher archive readback refused at {gate}.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
