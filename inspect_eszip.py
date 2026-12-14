"""Read the pinned Supabase ESZIP 2.3 envelope and npm snapshot without executing it."""

import hashlib
import json
from pathlib import Path
import re
import sys


SDK = "@supabase/supabase-js@2.49.1"
LOCK_SHA256 = "f62debdde2440725c8cc0f407ec15c030402c096a9f89cbfa16aad29ab3b7846"
PACKAGE_ID = re.compile(r"(?:@[a-z0-9-]+/)?[a-z0-9][a-z0-9-]*@[0-9]+\.[0-9]+\.[0-9]+")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


class Reader:
    def __init__(self, contents):
        self.contents = contents
        self.offset = 0

    def take(self, count):
        end = self.offset + count
        require(0 <= count and end <= len(self.contents), "Truncated ESZIP section")
        value = self.contents[self.offset:end]
        self.offset = end
        return value

    def uint(self):
        return int.from_bytes(self.take(4), "big")

    def string(self):
        count = self.uint()
        require(0 < count <= 4096, "Invalid ESZIP string length")
        return self.take(count).decode("utf-8")

    def done(self):
        return self.offset == len(self.contents)

    def checked_section(self, maximum):
        count = self.uint()
        require(0 < count <= maximum, "Invalid ESZIP checked section length")
        data = self.take(count)
        require(self.take(32) == hashlib.sha256(data).digest(), "ESZIP section checksum mismatch")
        return Reader(data)


def read_headers(bundle):
    require(bundle.take(8) == b"ESZIP2.3", "Unknown ESZIP version")
    options = bundle.checked_section(4)
    require(options.contents == b"\x00\x01\x01\x20", "Expected pinned SHA-256 options")
    header = bundle.checked_section(2 * 1024 * 1024)
    modules = {}
    roots = {}
    seen = set()
    while not header.done():
        name = header.string()
        require(name not in seen and len(seen) < 20000, "Duplicate or oversized module header")
        seen.add(name)
        kind = header.take(1)[0]
        if kind == 0:
            boundaries = tuple(header.uint() for _ in range(4))
            module_kind = header.take(1)[0]
            require(module_kind < 5, "Unknown ESZIP module type")
            modules[name] = (boundaries, module_kind)
        elif kind == 1:
            header.string()
        elif kind == 2:
            roots[name] = header.uint()
        else:
            raise ValueError("Unknown ESZIP header entry")
    return modules, roots


def verify_snapshot(bundle, roots, lock):
    snapshot = bundle.checked_section(64 * 1024)
    entries = []
    while not snapshot.done():
        name = snapshot.string()
        require(PACKAGE_ID.fullmatch(name) and len(entries) < 32, "Unknown npm snapshot entry")
        size = snapshot.uint()
        require(size <= 32, "Unexpected npm dependency count")
        deps = {}
        for _ in range(size):
            edge = snapshot.string()
            require(edge not in deps, "Duplicate npm dependency edge")
            deps[edge] = snapshot.uint()
        entries.append((name, deps))
    ids = [name for name, _ in entries]
    require(len(ids) == len(set(ids)) and set(ids) == set(lock["npm"]), "npm package sets differ")
    require(roots == {SDK: ids.index(SDK)}, "Unexpected npm snapshot roots")
    by_name = {identity.rsplit("@", 1)[0]: identity for identity in ids}
    require(len(by_name) == len(ids), "Expected a single exact version for each package")

    result = []
    for name, deps in entries:
        locked = {key: by_name[key] for key in lock["npm"][name].get("dependencies", [])}
        require(all(index < len(ids) for index in deps.values()), "Invalid npm dependency index")
        actual = {key: ids[index] for key, index in deps.items()}
        require(actual == locked, "npm snapshot edges differ from lock")
        result.append({"id": name, "dependency_ids": sorted(actual.values())})
    return sorted(result, key=lambda entry: entry["id"])


def verify_module_data(bundle, modules, start_index):
    segment = Reader(bundle.take(bundle.uint()))
    ranges = []
    for name, (boundaries, _) in modules.items():
        offset, size = boundaries[start_index:start_index + 2]
        if size:
            ranges.append((offset, size, name))
        else:
            require(offset == 0, "Unexpected empty ESZIP module offset")
    for offset, size, _ in sorted(ranges):
        require(offset == segment.offset, "ESZIP module offsets overlap or leave a gap")
        data = segment.take(size)
        require(segment.take(32) == hashlib.sha256(data).digest(), "ESZIP module payload checksum mismatch")
    require(segment.done(), "Trailing module data")


def inspect(bundle_bytes, lock_bytes):
    require(hashlib.sha256(lock_bytes).hexdigest() == LOCK_SHA256, "Unexpected product lock digest")
    lock = json.loads(lock_bytes)
    bundle = Reader(bundle_bytes)
    modules, roots = read_headers(bundle)
    packages = verify_snapshot(bundle, roots, lock)
    verify_module_data(bundle, modules, 0)
    verify_module_data(bundle, modules, 2)
    require(bundle.done(), "Trailing ESZIP data")
    vfs_count = sum(
        name.startswith("vfs://") and kind == 3 and boundaries[1] > 0
        for name, (boundaries, kind) in modules.items()
    )
    require(vfs_count > 0, "No checksummed managed npm VFS blobs were found")
    return {
        "eszip_sha256": hashlib.sha256(bundle_bytes).hexdigest(),
        "eszip_bytes": len(bundle_bytes),
        "npm_root": SDK,
        "npm_snapshot": packages,
        "checksummed_vfs_blob_count": vfs_count,
        "vfs_package_path_membership": "unverified",
    }


if __name__ == "__main__":
    bundle_path, lock_path, result_path = map(Path, sys.argv[1:])
    with bundle_path.open("rb") as source:
        data = source.read(32 * 1024 * 1024 + 1)
    require(0 < len(data) <= 32 * 1024 * 1024, "Unexpected ESZIP size")
    with lock_path.open("rb") as source:
        lock_bytes = source.read(8193)
    require(0 < len(lock_bytes) <= 8192, "Unexpected lock size")
    result_path.write_text(json.dumps(inspect(data, lock_bytes), indent=2) + "\n", encoding="utf-8")
