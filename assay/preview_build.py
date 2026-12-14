"""Build the pinned public website candidate against a local rejecting API."""

from collections import Counter
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread

REPOSITORY = "Ryan-AI-Studios/ledgerful-verification"
REF = "refs/heads/proof/web-preview-build-only"
SOURCE = "6e35bdc541bc925f3cc602b2d31575e3023d5d77"
CLI_VERSION = "58.1.0"

PROJECT = {
    "orgId": "team_build_only",
    "projectId": "prj_build_only",
    "settings": {
        "createdAt": 1782510180886,
        "framework": "nextjs",
        "nodeVersion": "24.x",
        "rootDirectory": None,
        "outputDirectory": None,
        "installCommand": None,
        "buildCommand": None,
        "devCommand": None,
        "directoryListing": False,
    },
}


class RejectAPI(BaseHTTPRequestHandler):
    def reject(self):
        category = "account" if self.command == "GET" and self.path == "/v2/user" else "other"
        self.server.requests[category] += 1
        body = b'{"error":{"code":"forbidden","message":"Build proof API sink"}}'
        self.send_response(403)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = reject

    def log_message(self, _format, *_args):
        pass


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*argv, env):
    subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, check=True)


def build(env):
    # The CLI's project API resolver points at this rejecting loopback endpoint.
    with ThreadingHTTPServer(("127.0.0.1", 0), RejectAPI) as server:
        server.requests = Counter()
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            api = f"http://127.0.0.1:{server.server_port}"
            run("vercel", "--api", api, "build", env=env)
        finally:
            server.shutdown()
            thread.join()
        require(server.requests["account"] > 0, "startup account check did not reach the API sink")
        require(server.requests["other"] == 0, "CLI attempted an additional project API call")
        return server.requests["account"]


def main():
    proof_commit = os.environ["GITHUB_SHA"]
    require(
        os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("GITHUB_REPOSITORY") == REPOSITORY
        and os.environ.get("GITHUB_REF") == REF
        and os.environ.get("GITHUB_EVENT_NAME") == "push"
        and re.fullmatch(r"[0-9a-f]{40}", proof_commit),
        "wrong hosted proof context",
    )
    with TemporaryDirectory(prefix="ledgerful-preview-home-") as home:
        env = {
            "PATH": os.environ["PATH"],
            "HOME": home,
            "XDG_CONFIG_HOME": str(Path(home) / ".config"),
            "XDG_STATE_HOME": str(Path(home) / ".local" / "state"),
            "CI": "1",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GITHUB_SHA": SOURCE,
            "VERCEL_ENV": "preview",
            "VERCEL_GIT_COMMIT_SHA": SOURCE,
            "NEXT_PUBLIC_ALLOW_INDEXING": "false",
            "NEXT_PUBLIC_SITE_URL": "https://www.ledgerful.dev",
            "VERCEL_TELEMETRY_DISABLED": "1",
            "NEXT_TELEMETRY_DISABLED": "1",
            "NO_UPDATE_NOTIFIER": "1",
        }
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], env=env, text=True).strip()
        require(head == SOURCE, "website checkout differs from pinned source")
        run("git", "diff", "--exit-code", "HEAD", env=env)
        version = subprocess.check_output(
            ["vercel", "--version"], env=env, stderr=subprocess.STDOUT, text=True
        )
        require(re.search(rf"(?<![\d.]){re.escape(CLI_VERSION)}(?![\d.])", version), "wrong CLI version")

        project = Path(".vercel/project.json")
        project.parent.mkdir()
        project_bytes = (json.dumps(PROJECT, sort_keys=True) + "\n").encode("ascii")
        with project.open("xb") as stream:
            stream.write(project_bytes)

        context = ("node", "scripts/verify-indexing-artifact.mjs", "--target", "preview",
                   "--build-context", "preview-proof-context.json",
                   "--allow-indexing-source", "readable")
        run(*context, "--context-only", env=env)
        account_probes = build(env)
        require(project.read_bytes() == project_bytes, "build rewrote the supplied settings")
        require(not any(project.parent.glob(".env*")), "build populated provider environment files")
        config = Path(".vercel/output/config.json").read_bytes()
        require(json.loads(config)["version"] == 3, "unexpected prebuilt output schema")
        require(Path(".next/BUILD_ID").read_text(encoding="utf-8").strip() == SOURCE,
                "Next build ID differs from the candidate commit")
        run(*context, env=env)
        run("node", "scripts/check-csp-output.mjs", "--style-mode", "strict", env=env)
        # These are structural checks on the in-place build, before trusted packaging.
        run("node", "scripts/check-deployment-artifacts.mjs", "--sha", SOURCE,
            "--package", ".vercel/output", "--style-mode", "strict", env=env)

        receipt = {
            "proof_commit": proof_commit,
            "source_commit": SOURCE,
            "cli_version": CLI_VERSION,
            "settings_sha256": sha256(project_bytes).hexdigest(),
            "output_config_sha256": sha256(config).hexdigest(),
            "startup_account_probes_denied": account_probes,
            "other_cli_project_api_requests": 0,
            "preview_indexing_and_csp": "passed",
            "prebuilt_structure": "passed",
        }
        print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
