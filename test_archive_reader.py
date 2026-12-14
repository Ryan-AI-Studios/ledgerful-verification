"""Tiny process-free controls for the separate seekable readback."""

from email.message import Message
from hashlib import sha256
from io import BytesIO
from lzma import compress, decompress
import tarfile
from time import monotonic
import unittest
from unittest.mock import patch

import archive_reader as reader
import run_readback as run


def item(name, payload=b"", kind=tarfile.REGTYPE, mode=0o644):
    info = tarfile.TarInfo(name)
    info.type = kind
    info.size = len(payload)
    info.mode = mode
    if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
        info.linkname = "untrusted"
    return info, payload


def archive(rows):
    result = BytesIO()
    with tarfile.open(fileobj=result, mode="w:xz", format=tarfile.PAX_FORMAT) as output:
        for info, payload in rows:
            output.addfile(info, BytesIO(payload))
    return result.getvalue()


class SeekableArchiveTests(unittest.TestCase):
    def setUp(self):
        self.root = reader.archive_name("cargo").removesuffix(".tar.xz")
        self.outer = item(self.root, kind=tarfile.DIRTYPE)
        self.binary = item(self.root + "/cargo/bin/cargo", b"binary", mode=0o755)

    def read(self, original, expected=None):
        return reader.read_seekable("cargo", BytesIO(original), expected or sha256(original).hexdigest(), lambda: None)

    def test_roster_includes_every_entry_and_stage_omits_metadata(self):
        extra = item(self.root + "/metadata", b"information")
        stage_manifest = item(self.root + "/cargo/manifest.in", b"paths")
        long_name = item(self.root + "/cargo/share/" + "a" * 150, b"long name")
        original = archive((self.outer, self.binary, extra, stage_manifest, long_name))
        result, files = self.read(original)
        expected = [(self.root, "dir", 0, "", False)]
        for info, payload in (self.binary, extra, stage_manifest, long_name):
            expected.append((info.name, "file", len(payload), sha256(payload).hexdigest(), bool(info.mode & 0o111)))
        self.assertEqual(result["member_count"], 5)
        self.assertEqual(result["member_roster_sha256"], sha256(reader.canonical(sorted(expected))).hexdigest())
        self.assertEqual(result["archive_bytes"], len(original))
        self.assertEqual([row["path"] for row in files], ["rust/bin/cargo", "rust/share/" + "a" * 150])
        self.assertEqual(result["projected_rows_sha256"], sha256(reader.canonical(files)).hexdigest())
        self.assertEqual(files[0], {"path": "rust/bin/cargo", "size": 6,
                                    "sha256": sha256(b"binary").hexdigest(), "executable": True})

    def test_rejects_links_paths_duplicate_set_id_and_separate_tree(self):
        for row in (item(self.root + "/cargo/link", kind=tarfile.SYMTYPE),
                    item(self.root + "/cargo/link", kind=tarfile.LNKTYPE),
                    item(self.root + "/../outside", b"x"), item("different/root", b"x"),
                    self.binary, item(self.root + "/cargo/setid", b"x", mode=0o4755)):
            with self.subTest(name=row[0].name, kind=row[0].type, mode=row[0].mode):
                with self.assertRaises(reader.Refused):
                    self.read(archive((self.outer, self.binary, row)))

    def test_requires_compressed_hash_complete_end_and_no_hidden_tail(self):
        original = archive((self.outer, self.binary))
        with self.assertRaises(reader.Refused):
            self.read(original, "0" * 64)
        decoded = decompress(original)
        # Next record begins after directory header, file header, and padded payload.
        for altered in (decoded[:1536], decoded[:2048], decoded[:-512] + b"H" + bytes(511)):
            with self.subTest(length=len(altered)):
                with self.assertRaises((reader.Refused, tarfile.TarError)):
                    self.read(compress(altered))

    def test_enforces_member_payload_count_and_deadline(self):
        original = archive((self.outer, self.binary))
        for cap, value in (("MAX_MEMBER", 5), ("MAX_PAYLOAD", 5), ("MAX_ENTRIES", 1), ("MAX_TAR", 1535)):
            with self.subTest(cap=cap), patch.object(reader, cap, value), self.assertRaises(reader.Refused):
                self.read(original)
        with self.assertRaises(TimeoutError):
            reader.read_seekable("cargo", BytesIO(original), sha256(original).hexdigest(), self.expired)

    @staticmethod
    def expired():
        raise TimeoutError("fabricated")


class Reply:
    def __init__(self, body, status):
        self.body = BytesIO(body)
        self.status = status
        self.headers = Message()
        self.headers["Content-Length"] = str(len(body))

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read1(self, size):
        return self.body.read(size)


class DownloadFixture:
    def __init__(self, body, status=200):
        self.reply = Reply(body, status)
        self.requests = []
        self.closed = False

    def connect(self, host, timeout):
        self.host = host
        return self

    def request(self, method, path, headers):
        self.requests.append((method, path, headers))

    def getresponse(self):
        return self.reply

    def close(self):
        self.closed = True


class PublisherTests(unittest.TestCase):
    def test_fixed_anonymous_download_and_redirect_refusal(self):
        body = b"fabricated"
        fixture = DownloadFixture(body)
        with patch.dict(run.METADATA, {run.KEY: (10, sha256(body).hexdigest())}):
            output = BytesIO()
            run.download(run.KEY, output, monotonic() + 2, connect=fixture.connect)
            self.assertEqual(output.getvalue(), body)
            self.assertEqual(fixture.host, run.HOST)
            method, path, headers = fixture.requests[0]
            self.assertEqual((method, path), ("GET", run.KEY))
            self.assertNotIn("Authorization", headers)
            self.assertTrue(fixture.closed)
        for path, mode in ((run.KEY, 302), (run.KEY + "?auth=yes", 200), (run.KEY, 404)):
            fixture = DownloadFixture(body, mode)
            fixture.reply.headers["Location"] = "https://example.invalid/ignored"
            with self.subTest(path=path, mode=mode), self.assertRaises(reader.Refused):
                run.download(path, BytesIO(), monotonic() + 2, connect=fixture.connect)
            self.assertEqual(len(fixture.requests), int(path == run.KEY))

    def test_download_requires_exact_checksum_length_and_encoding(self):
        for mode in ("digest", "long", "duplicate", "encoding"):
            with self.subTest(mode=mode):
                body = b"data"
                fixture = DownloadFixture(body)
                digest = sha256(body if mode != "digest" else b"wrong").hexdigest()
                if mode == "duplicate":
                    fixture.reply.headers["Content-Length"] = "4"
                if mode == "encoding":
                    fixture.reply.headers["Content-Encoding"] = "gzip"
                with patch.dict(run.METADATA, {run.KEY: (3 if mode == "long" else 8, digest)}):
                    with self.assertRaises(reader.Refused):
                        run.download(run.KEY, BytesIO(), monotonic() + 2, connect=fixture.connect)

    def test_signed_manifest_must_name_all_three_exact_targets(self):
        import json

        manifest = [f'date = "{run.DATE}"', 'manifest-version = "2"', '[profiles]',
                    'minimal = ["rustc", "cargo", "rust-std", "rust-mingw"]']
        for role in reader.ROLES:
            manifest.extend((f'[pkg.{role}]', f'version = "{run.PKG_VERSION[role]}"',
                             f'[pkg.{role}.target.{reader.TARGET}]', 'available = true',
                             f'xz_url = "https://{run.HOST}{run.DIST}{reader.archive_name(role)}"',
                             f'xz_hash = {json.dumps(run.ARCHIVE_HASHES[role])}'))
        original = "\n".join(manifest).encode()
        for raw, accept in ((original, True), (original.replace(b"available = true", b"available = false", 1), False),
                            (original.replace(b"static.rust-lang.org", b"static.example.test", 1), False)):
            with patch.dict(run.METADATA, {run.MANIFEST: (1024, sha256(raw).hexdigest())}):
                if accept:
                    run.verify_channel_manifest(raw)
                else:
                    with self.assertRaises(reader.Refused):
                        run.verify_channel_manifest(raw)

    def test_gpg_requires_one_valid_signature_from_exact_primary(self):
        valid = b"[GNUPG:] VALIDSIG " + b"A" * 40 + b" 1 2 3 4 5 6 7 8 " + run.SIGNER.encode()
        run.check_gpg_status(valid)
        for raw in (valid + b"\n" + valid, valid.replace(run.SIGNER.encode(), b"B" * 40),
                    valid + b"\n[GNUPG:] REVKEYSIG refusal", b"unexpected" + valid, b""):
            with self.assertRaises(reader.Refused):
                run.check_gpg_status(raw)

    def test_original_source_requires_owner_first_push_and_parentless_root(self):
        head, tree = "b" * 40, "c" * 40
        env = {"GITHUB_EVENT_NAME": "push", "GITHUB_REPOSITORY": run.REPO, "GITHUB_ACTOR_ID": str(run.OWNER),
               "GITHUB_REPOSITORY_ID": str(run.REPO_ID), "GITHUB_REPOSITORY_OWNER_ID": str(run.OWNER),
               "GITHUB_RUN_ATTEMPT": "1", "GITHUB_REF": run.REF, "GITHUB_ACTIONS": "true",
               "GITHUB_WORKFLOW_REF": f"{run.REPO}/{run.WORKFLOW}@{run.REF}", "RUNNER_OS": "Linux",
               "RUNNER_ARCH": "X64", "RUNNER_ENVIRONMENT": "github-hosted", "GITHUB_SHA": head,
               "GITHUB_RUN_ID": "1001", "GITHUB_WORKFLOW_SHA": head}
        event = {"ref": run.REF, "before": "0" * 40, "after": head, "created": True, "forced": False, "deleted": False,
                 "repository": {"id": run.REPO_ID, "full_name": run.REPO, "private": False, "owner": {"id": run.OWNER}},
                 "sender": {"id": run.OWNER}}
        commit = f"tree {tree}\n\nroot".encode()
        self.assertEqual(run.source_identity(env, event, commit)["tree"], tree)
        for env_delta, event_delta, raw in (({"GITHUB_RUN_ATTEMPT": "2"}, {}, commit),
                                            ({"GITHUB_ACTOR_ID": "2"}, {}, commit),
                                            ({}, {"forced": True}, commit),
                                            ({}, {}, f"tree {tree}\nparent {head}\n\nchild".encode())):
            with self.assertRaises(reader.Refused):
                run.source_identity(env | env_delta, event | event_delta, raw)


if __name__ == "__main__":
    unittest.main()
