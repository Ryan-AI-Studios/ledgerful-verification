"""Test proof admission predicates with fabricated records and no network."""

import json
from pathlib import Path
import tempfile
import unittest

from verified_registry import (
    SDK_ID, TAMPERED_SRI, archive_route, packument_route, registry_response, sri, verify_reports, write_json,
)


class VerifiedRegistryTests(unittest.TestCase):
    def test_exact_registry_route(self):
        packument = packument_route("@supabase/supabase-js")
        archive = archive_route("@supabase/supabase-js", "2.49.1")
        self.assertEqual(packument, "/@supabase%2fsupabase-js")
        self.assertEqual(archive, "/@supabase/supabase-js/-/supabase-js-2.49.1.tgz")
        routes = {packument: b"verified metadata", archive: b"verified archive"}
        host = ["127.0.0.1:4873"]
        self.assertEqual(registry_response(routes, f"GET {packument} HTTP/1.1", host), routes[packument])
        self.assertEqual(registry_response(routes, f"GET {archive} HTTP/1.1", host), routes[archive])
        for route in (f"/{packument}", f"{archive}?ignored=1", "http://127.0.0.1:4873" + archive):
            self.assertIsNone(registry_response(routes, f"GET {route} HTTP/1.1", host))
        self.assertIsNone(registry_response(routes, f"POST {archive} HTTP/1.1", host))
        self.assertIsNone(registry_response(routes, f"GET {archive} HTTP/1.1", ["registry.npmjs.org"]))

    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        self.good_sri = sri(b"archive bytes")
        write_json(self.root / "index.json", [{"id": SDK_ID, "integrity": self.good_sri}])
        ready = {"kind": "ready"}
        packument = {"kind": "packument", "id": SDK_ID}
        self.archive = {"kind": "archive", "id": SDK_ID}
        self.write_log("positive", ready, packument, self.archive)
        self.write_log("negative", ready, packument)
        self.diagnostic = (
            f'Integrity check failed for package: "npm:{SDK_ID}".\n'
            f'Actual: {self.good_sri}\nExpected: {TAMPERED_SRI}\n'
        )
        (self.root / "error").write_text(self.diagnostic, encoding="utf-8")

    def write_log(self, filename, *events):
        (self.root / filename).write_text(
            "".join(json.dumps(event) + "\n" for event in events), encoding="utf-8",
        )

    def verify_fixture(self):
        verify_reports(self.root, *(self.root / name for name in ("positive", "negative", "error", "receipt")))

    def test_package_specific_negative_passes(self):
        self.verify_fixture()
        receipt = json.loads((self.root / "receipt").read_text(encoding="utf-8"))
        self.assertEqual(receipt["negative_package_id"], SDK_ID)
        self.assertEqual(receipt["positive_archive_ids"], [SDK_ID])

    def test_missing_metadata_or_unexpected_request_refused(self):
        for event in (self.archive, {"kind": "denied"}):
            self.write_log("positive", {"kind": "ready"}, event)
            with self.assertRaisesRegex(ValueError, "complete lock|Unexpected registry request"):
                self.verify_fixture()

    def test_negative_archive_download_or_generic_failure_refused(self):
        self.write_log("negative", {"kind": "ready"}, {"kind": "packument", "id": SDK_ID}, self.archive)
        with self.assertRaisesRegex(ValueError, "Unexpected registry request"):
            self.verify_fixture()
        self.write_log("negative", {"kind": "ready"}, {"kind": "packument", "id": SDK_ID})
        (self.root / "error").write_text("connection refused\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "package-specific"):
            self.verify_fixture()
