"""Fabricated controls for the public archive reader's pure boundaries."""

from dataclasses import replace
from email.message import Message
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch

import archive_proof as proof
import publisher_inputs as pins


class Reply:
    def __init__(self, data=b"", *, status=200, headers=()):
        self.data = BytesIO(data)
        self.status = status
        self.headers = Message()
        for key, value in headers:
            self.headers[key] = value

    def read1(self, count):
        return self.data.read(count)

    def __enter__(self):
        return self

    def __exit__(self, *_error):
        pass


class FabricatedTransport:
    def __init__(self, replies):
        self.replies = iter(replies)
        self.requests = []
        self.closed = []

    def connection(self, host, *, timeout):
        outer = self

        class Connection:
            def request(self, method, resource, *, headers):
                outer.requests.append((host, method, resource, headers, timeout))

            def getresponse(self):
                return next(outer.replies)

            def close(self):
                outer.closed.append(host)

        return Connection()


def storage_url(host=proof.STORAGE, repo=str(pins.NEXTEST_REPO_ID)):
    return f"https://{host}/github-production-release-asset/{repo}/12345678-abcd-1234-abcd-123456789abc?synthetic=yes"


def gate_values():
    commit = "a" * 40
    tree = "b" * 40
    env = {
        "GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "push", "GITHUB_REF": proof.REF,
        "GITHUB_REPOSITORY": proof.REPOSITORY, "GITHUB_REPOSITORY_ID": proof.REPOSITORY_ID,
        "GITHUB_REPOSITORY_OWNER_ID": proof.OWNER_ID, "GITHUB_ACTOR_ID": proof.OWNER_ID,
        "GITHUB_RUN_ATTEMPT": "1", "GITHUB_WORKFLOW_REF": f"{proof.REPOSITORY}/{proof.WORKFLOW}@{proof.REF}",
        "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64", "RUNNER_ENVIRONMENT": "github-hosted",
        "GITHUB_SHA": commit, "GITHUB_WORKFLOW_SHA": commit, "GITHUB_RUN_ID": "24680",
    }
    event = {
        "ref": proof.REF, "after": commit, "before": "0" * 40,
        "created": True, "deleted": False, "forced": False,
        "repository": {"id": int(proof.REPOSITORY_ID), "owner": {"id": int(proof.OWNER_ID)},
                       "full_name": proof.REPOSITORY, "private": False},
        "sender": {"id": int(proof.OWNER_ID)},
    }
    git = (f"tree {tree}\nauthor Synthetic <fiction@example.invalid> 0 +0000\n"
           "committer Synthetic <fiction@example.invalid> 0 +0000\n\nGenerated proof\n").encode()
    return env, event, git


class ArchiveProofTests(unittest.TestCase):
    def test_input_parser_exact_original_source(self):
        self.assertEqual(sha256(Path(pins.__file__).read_bytes()).hexdigest(), proof.INPUT_SHA256)

    def test_download_original_nextest_asset_egress_is_credential_free(self):
        token_free = FabricatedTransport([
            Reply(status=302, headers=[("Location", storage_url())]),
            Reply(b"abc", headers=[("Content-Length", "3")]),
        ])
        destination = BytesIO()
        with patch.object(proof, "HTTPSConnection", token_free.connection):
            bytes_and_digest = proof.fetch(pins.ASSETS[-1].url, "github.com", destination, 3,
                                           monotonic() + 30, github_asset=True, exact_size=3)
        self.assertEqual(destination.getvalue(), b"abc")
        self.assertEqual(bytes_and_digest, (3, sha256(b"abc").hexdigest()))
        self.assertEqual(token_free.closed, ["github.com", proof.STORAGE])
        for host, method, _resource, headers, timeout in token_free.requests:
            self.assertIn(host, ("github.com", proof.STORAGE))
            self.assertEqual(method, "GET")
            self.assertEqual(headers, {"User-Agent": "Ledgerful-public-archive-readback/1",
                                       "Accept-Encoding": "identity"})
            self.assertGreater(timeout, 0)

    def test_blocks_alternate_storage_second_redirect_and_redirect_on_rust(self):
        addresses = (storage_url("attacker.invalid"), storage_url(f"{proof.STORAGE}.attacker.invalid"),
                     storage_url(f"attacker.invalid@{proof.STORAGE}"), storage_url(f"{proof.STORAGE}:443"),
                     storage_url(repo="9999"), storage_url().replace("https:", "http:"),
                     storage_url().replace("https:", ""), storage_url().replace("?synthetic=yes", ""),
                     storage_url() + "#other", storage_url() + "\n")
        for address in addresses:
            with self.subTest(address=address), self.assertRaises(proof.Refused):
                proof.nextest_storage(address)
        channels = (
            (pins.CHANNEL, "static.rust-lang.org", False,
             [Reply(status=302, headers=[("Location", storage_url())])], 1),
            (pins.ASSETS[-1].url, "github.com", True,
             [Reply(status=302, headers=[("Location", storage_url())])] * 2, 2),
            (pins.ASSETS[-1].url, "github.com", True,
             [Reply(status=302, headers=[("Location", storage_url())] * 2)], 1),
        )
        for url, host, release, replies, count in channels:
            with self.subTest(host=host, count=count):
                client = FabricatedTransport(replies)
                with patch.object(proof, "HTTPSConnection", client.connection), self.assertRaises(proof.Refused):
                    proof.fetch(url, host, BytesIO(), 10, monotonic() + 30, github_asset=release)
                self.assertEqual(len(client.requests), count)
                self.assertEqual(len(client.closed), count)

    def test_http_stream_bounds_metadata_and_encoding(self):
        cases = (
            (b"", [], None), (b"abcd", [], None), (b"abc", [("Content-Length", "4")], None),
            (b"ab", [("Content-Length", "3")], None), (b"abc", [], 2),
            (b"abc", [("Content-Length", "-3")], None), (b"abc", [("Content-Encoding", "gzip")], None),
            (b"abc", [("Content-Length", "3")] * 2, None),
        )
        for data, headers, expected in cases:
            with self.subTest(data=data, headers=headers, expected=expected), self.assertRaises(proof.Refused):
                proof.stream_response(Reply(data, headers=headers), BytesIO(), 3, monotonic() + 30,
                                      exact_size=expected)
        with self.assertRaisesRegex(proof.Refused, "deadline"):
            proof.stream_response(Reply(b"abc"), BytesIO(), 3, monotonic() - 1)

    def test_metadata_bearer_is_sent_to_only_the_four_exact_api_endpoints(self):
        token = "fabricated-v2-job-token"
        transport = FabricatedTransport([Reply(b'{"name":"nextest"}') for _ in proof.NEXTEST_METADATA])
        with (patch.object(proof, "HTTPSConnection", transport.connection),
              patch.object(pins, "check_nextest_release", return_value=pins.ASSETS[-1]) as checked):
            self.assertEqual(proof.get_nextest_asset(monotonic() + 30, token), pins.ASSETS[-1])
        checked.assert_called_once_with(*({"name": "nextest"},) * 4)
        self.assertEqual([proof.API_HOST] * 4, transport.closed)
        for request, (_role, url) in zip(transport.requests, proof.NEXTEST_METADATA, strict=True):
            host, method, resource, headers, _timeout = request
            self.assertEqual((host, method, f"https://{host}{resource}"), (proof.API_HOST, "GET", url))
            self.assertEqual(headers["Authorization"], f"Bearer {token}")
            self.assertEqual(headers["Accept"], "application/vnd.github+json")

    def test_metadata_credentials_never_cross_scope_or_follow_redirects(self):
        token = "fabricated-redirect-token"
        refused = (
            (pins.CHANNEL, proof.RUST_HOST, token, {}),
            (pins.ASSETS[-1].url, "github.com", token, {"github_asset": True}),
            (storage_url(), proof.STORAGE, token, {}),
            (proof.API + "/releases/assets/745393873", proof.API_HOST, token, {}),
            (proof.API + "?arbitrary=yes", proof.API_HOST, token, {}),
            (proof.API + "/", proof.API_HOST, token, {}),
            (proof.API, proof.API_HOST, token, {"github_asset": True}),
            (proof.API, proof.API_HOST, token, {"exact_size": 10}),
            (proof.API, proof.API_HOST, None, {}),
            (proof.API, proof.API_HOST, "injected\r\nX-Test: value", {}),
        )
        for url, host, auth, opts in refused:
            with self.subTest(host=host, opts=opts):
                transport = FabricatedTransport([])
                with patch.object(proof, "HTTPSConnection", transport.connection), self.assertRaises(proof.Refused):
                    proof.fetch(url, host, BytesIO(), 10, monotonic() + 30, metadata_token=auth, **opts)
                self.assertEqual(transport.requests, [])

        for location in (storage_url(), proof.API, "https://other.invalid/hide-auth"):
            with self.subTest(location=location):
                transport = FabricatedTransport([Reply(status=302, headers=[("Location", location)])])
                with (patch.object(proof, "HTTPSConnection", transport.connection),
                      self.assertRaisesRegex(proof.Refused, r"^repository: HTTP 302$")):
                    proof.get_nextest_asset(monotonic() + 30, token)
                self.assertEqual(len(transport.requests), 1)
                self.assertEqual(transport.closed, [proof.API_HOST])

    def test_rust_request_never_has_bearer_credentials(self):
        transport = FabricatedTransport([Reply(b"rust-manifest")])
        with patch.object(proof, "HTTPSConnection", transport.connection):
            self.assertEqual(proof.get_bytes(pins.CHANNEL, proof.RUST_HOST, 50, monotonic() + 30), b"rust-manifest")
        self.assertNotIn("Authorization", transport.requests[0][3])

    def test_metadata_classifies_only_fixed_status_and_ignores_body_and_location(self):
        token = "fabricated-status-token"
        for status in (401, 403, 404, 429, 500, 503, 999, "403"):
            label = f"HTTP {status}" if type(status) is int and status <= 599 else "invalid HTTP status"
            with self.subTest(status=status):
                failure = Reply(b"private-ish provider diagnostic", status=status,
                                headers=[("Location", "https://example.invalid/do-not-expose-this")])
                transport = FabricatedTransport([Reply(b"{}"), failure])
                with (patch.object(proof, "HTTPSConnection", transport.connection),
                      patch.object(failure, "read1", side_effect=AssertionError("read failure body")),
                      self.assertRaisesRegex(proof.Refused, rf"^release: {label}$")):
                    proof.get_nextest_asset(monotonic() + 30, token)
                self.assertEqual(len(transport.requests), 2)

    def test_provider_json_rejects_duplicates_and_wrong_top_level(self):
        for poison in (b'{"id":1,"\\u0069d":1}', b'{"x":{"id":1,"id":1}}', b"[]"):
            with self.subTest(poison=poison), self.assertRaises(proof.Refused):
                proof.decode_object(poison)

    def test_rust_status_requires_one_valid_signature_on_exact_primary(self):
        signer, subkey = pins.SIGNER.encode(), b"B" * 40
        primary = b"[GNUPG:] VALIDSIG " + signer + b" 2026-09-03 1 0 4 0 1 10 00\n"
        sub = b"[GNUPG:] VALIDSIG " + subkey + b" 2026-09-03 1 0 4 0 1 10 00 " + signer + b"\n"
        self.assertTrue(proof.detached_signer(primary, pins.SIGNER))
        self.assertTrue(proof.detached_signer(sub, pins.SIGNER))
        for poison in (b"", sub.replace(signer, subkey), primary + sub, primary + b"[GNUPG:] BADSIG token\n",
                       primary + b"[GNUPG:] EXPKEYSIG token\n", primary + b"spurious raw text\n",
                       primary.replace(b" 10 00", b""), primary * 1000):
            with self.subTest(length=len(poison)):
                self.assertFalse(proof.detached_signer(poison, pins.SIGNER))

    def test_first_owner_push_and_raw_parentless_commit_guard(self):
        env, event, git = gate_values()
        source = proof.source_identity(env, event, git)
        self.assertEqual((source["run_id"], source["run_attempt"]), (24680, 1))
        for name, value in (("GITHUB_ACTOR_ID", "1"), ("GITHUB_RUN_ATTEMPT", "2"),
                            ("GITHUB_WORKFLOW_SHA", "c" * 40), ("GITHUB_REF", "refs/heads/main"),
                            ("RUNNER_ENVIRONMENT", "self-hosted"), ("RUNNER_ARCH", "ARM64")):
            with self.subTest(env=name), self.assertRaises(proof.Refused):
                proof.source_identity({**env, name: value}, event, git)
        for name, value in (("created", 1), ("forced", True), ("before", "c" * 40),
                            ("repository", {**event["repository"], "private": True}),
                            ("sender", {"id": 1})):
            with self.subTest(event=name), self.assertRaises(proof.Refused):
                proof.source_identity(env, {**event, name: value}, git)
        for spoof in (b"parent " + b"c" * 40 + b"\n", b"not-a-tree\n"):
            with self.subTest(commit_header=spoof), self.assertRaises(proof.Refused):
                with_parent = git.replace(b"\nauthor", b"\n" + spoof + b"author")
                if spoof.startswith(b"not"):
                    with_parent = spoof + git
                proof.source_identity(env, event, with_parent)

    def test_hosted_gh_version_query_has_no_authentication_environment(self):
        dirty = {"HOME": "/fabricated/home", "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                 "GH_TOKEN": "fabricated", "GITHUB_TOKEN": "fabricated", "GH_ENTERPRISE_TOKEN": "fabricated"}
        for version in (b"2.93.0", b"2.100.0", b"3.0.0"):
            with self.subTest(version=version):
                banner = b"gh version " + version + b" (2026-05-27)\nhttps://github.com/cli/cli/releases/tag/v" + version + b"\n"
                cutoff = monotonic() + 30
                with patch.object(proof, "run_tool", return_value=banner) as tool:
                    self.assertEqual(proof.check_host_gh(cutoff, dirty), version.decode())
                tool.assert_called_once_with(("/usr/bin/gh", "--version"), cutoff, ceiling=15, capture=True,
                                             env={"HOME": dirty["HOME"], "PATH": dirty["PATH"],
                                                  "LANG": dirty["LANG"], "LC_ALL": dirty["LC_ALL"],
                                                  "GH_NO_UPDATE_NOTIFIER": "1",
                                                  "GH_NO_EXTENSION_UPDATE_NOTIFIER": "1",
                                                  "GH_PROMPT_DISABLED": "1"})

    def test_hosted_gh_blocks_stale_unstamped_or_unrecognized_builds(self):
        valid = b"gh version 2.93.0 (2026-05-27)\nhttps://github.com/cli/cli/releases/tag/v2.93.0\n"
        cases = (
            valid.replace(b"2.93.0", b"2.92.9"), valid.replace(b"2.93.0", b"2.93.0-dev"),
            valid.replace(b"2.93.0", b"02.93.0"), valid.replace(b" (2026-05-27)", b""),
            valid.replace(b"2026-05-27", b"2026-99-27"), valid.replace(b"tag/v2.93.0", b"tag/v2.92.9"),
            valid.splitlines(keepends=True)[0], valid.replace(b"https://", b"http://"), valid + b"extra\n",
            valid.replace(b"github.com", b"example.invalid"), b"\xff" + valid, valid.decode(), b"",
        )
        env = dict.fromkeys(("HOME", "PATH", "LANG", "LC_ALL"), "/fabricated")
        for banner in cases:
            with self.subTest(banner=banner), patch.object(proof, "run_tool", return_value=banner):
                with self.assertRaises(proof.Refused):
                    proof.check_host_gh(monotonic() + 30, env)

    def test_immutable_release_verification_is_still_required(self):
        with TemporaryDirectory() as temporary, patch.object(proof, "run_tool") as tool:
            root = Path(temporary)
            artifact = root / pins.ASSETS[-1].name
            proof.nextest_attestation(artifact, "fabricated-job-token", monotonic() + 30, {"HOME": temporary}, root)
            args, _deadline = tool.call_args.args
            self.assertEqual(args, ("/usr/bin/gh", "release", "verify-asset", pins.NEXTEST_TAG, str(artifact),
                                    "--repo", f"github.com/{pins.NEXTEST_REPO}"))
            self.assertEqual(tool.call_args.kwargs["env"]["GH_TOKEN"], "fabricated-job-token")

    def test_receipt_selects_retained_pins_and_exact_projected_archive_rows(self):
        source = proof.source_identity(*gate_values())
        archive_paths = ("rust/bin/cargo", "rust/bin/rustc",
                         f"rust/lib/rustlib/{pins.HOST}/lib/libstd-example.rlib", "nextest/bin/cargo-nextest")
        entries = tuple(pins.Readback(
            asset, pins.NEXTEST_ASSET_SIZE if asset.role == "nextest" else 65536, 2, "f" * 64,
            (pins.File(path, 30, pins.BINARY_PINS.get(path, "a" * 64), path in pins.BINARY_PINS),),
        ) for asset, path in zip(pins.ASSETS, archive_paths, strict=True))
        raw = proof.receipt(source, entries, "2.93.0")
        self.assertEqual(raw, proof.receipt(source, entries, "2.93.0"))
        result = proof.decode_object(raw)
        self.assertEqual(result["schema"], proof.SCHEMA)
        self.assertEqual(result["source"], source)
        self.assertEqual(result["nextest"]["github_cli_version"], "2.93.0")
        self.assertEqual([entry["stage_files"][0]["path"] for entry in result["archives"]], list(archive_paths))
        self.assertEqual([entry["archive_sha256"] for entry in result["archives"]], [a.sha256 for a in pins.ASSETS])
        self.assertNotIn(b"https:", raw)
        self.assertNotIn(b"synthetic=yes", raw)
        with self.assertRaisesRegex(proof.Refused, "archive roster"):
            proof.receipt(source, entries[::-1], "2.93.0")
        bad_pin = replace(entries[0], stage_files=(replace(entries[0].stage_files[0], executable=False),))
        with self.assertRaisesRegex(proof.Refused, "binary pins"):
            proof.receipt(source, (bad_pin, *entries[1:]), "2.93.0")


if __name__ == "__main__":
    unittest.main()
