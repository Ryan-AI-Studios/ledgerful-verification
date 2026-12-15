import hashlib
import json
import unittest
from unittest.mock import patch

from inspect_eszip import SDK, Reader, inspect, read_headers, verify_module_data, verify_snapshot


def uint(number):
    return number.to_bytes(4, "big")


def string(value):
    raw = value.encode()
    return uint(len(raw)) + raw


def section(data):
    return uint(len(data)) + data + hashlib.sha256(data).digest()


def fixture(target=1, payload=b"opaque"):
    options = section(b"\x00\x01\x01\x20")
    roots = string(SDK) + b"\x02" + uint(0)
    module = string("vfs://0") + b"\x00" + uint(0) + uint(len(payload)) + uint(0) + uint(0) + b"\x03"
    npm = string(SDK) + uint(1) + string("test-dep") + uint(target) + string("test-dep@1.0.0") + uint(0)
    sources = payload + hashlib.sha256(payload).digest() if payload else b""
    return b"ESZIP2.3" + options + section(roots + module) + section(npm) + uint(len(sources)) + sources + uint(0)


class SnapshotTests(unittest.TestCase):
    lock = {"npm": {SDK: {"dependencies": ["test-dep"]}, "test-dep@1.0.0": {}}}

    def verify(self, raw):
        bundle = Reader(raw)
        modules, roots = read_headers(bundle)
        result = verify_snapshot(bundle, roots, self.lock)
        verify_module_data(bundle, modules, 0)
        verify_module_data(bundle, modules, 2)
        self.assertTrue(bundle.done())
        return result

    def test_expected_snapshot_and_checksummed_payload(self):
        self.assertEqual(self.verify(fixture())[0], {"id": SDK, "dependency_ids": ["test-dep@1.0.0"]})

    def test_different_edge_with_valid_section_digest(self):
        with self.assertRaisesRegex(ValueError, "snapshot edges differ"):
            self.verify(fixture(target=0))

    def test_invalid_dependency_index(self):
        with self.assertRaisesRegex(ValueError, "dependency index"):
            self.verify(fixture(target=2))

    def test_tampered_payload(self):
        tampered = fixture().replace(b"opaque", b"framed")
        with self.assertRaisesRegex(ValueError, "payload checksum mismatch"):
            self.verify(tampered)

    def test_inventory_requires_checksummed_vfs_payload(self):
        lock_bytes = json.dumps(self.lock).encode("utf-8")
        with patch("inspect_eszip.LOCK_SHA256", hashlib.sha256(lock_bytes).hexdigest()):
            self.assertEqual(inspect(fixture(), lock_bytes)["checksummed_vfs_blob_count"], 1)
            with self.assertRaisesRegex(ValueError, "No checksummed managed npm VFS blobs"):
                inspect(fixture(payload=b""), lock_bytes)
