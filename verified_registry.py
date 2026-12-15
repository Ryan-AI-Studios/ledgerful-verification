"""Acquire exact audited npm archives and serve their bytes through loopback only."""

import base64
from collections import Counter
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


REGISTRY = "https://registry.npmjs.org"
LOOPBACK = "http://127.0.0.1:4873"
LOCK_SHA = "f62debdde2440725c8cc0f407ec15c030402c096a9f89cbfa16aad29ab3b7846"
SDK_ID = "@supabase/supabase-js@2.49.1"
TAMPERED_SRI = "sha512-" + base64.b64encode(bytes(64)).decode("ascii")
ALLOW_LEGACY = {
    "@supabase/supabase-js@2.49.1", "@supabase/auth-js@2.68.0",
    "@supabase/functions-js@2.4.4", "@supabase/realtime-js@2.11.2",
    "@supabase/postgrest-js@1.19.2", "@supabase/storage-js@2.7.1",
    "@supabase/node-fetch@2.6.15", "whatwg-url@5.0.0", "tr46@0.0.3",
    "webidl-conversions@3.0.1",
}
LEGACY_KEY = "SHA256:jl3bwswu80PjjokCgh0o2w5c2U4LhQAE57gj9cz1kzA"
CURRENT_KEY = "SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U"
KEYS = {
    LEGACY_KEY: Path(__file__).with_name("npm-registry-legacy.pem"),
    CURRENT_KEY: Path(__file__).with_name("npm-registry-current.pem"),
}
SRI = re.compile(r"sha512-[A-Za-z0-9+/]{86}==")
PACKAGE_ID = re.compile(
    r"(?P<name>(?:@[a-z0-9-]+/)?[a-z0-9][a-z0-9-]*)@"
    r"(?P<major>0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
)
NATIVE_SUFFIX = re.compile(r"\.(?:node|dll|so(?:\.[0-9.]+)?|dylib|exe|wasm)$")
NATIVE_HEADERS = {b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                  b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\x00asm"}
INSTALL_SCRIPTS = {"preinstall", "install", "postinstall"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_pairs(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "Duplicate JSON key")
    return result


def parse_json(raw):
    return json.loads(raw, object_pairs_hook=unique_pairs)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def read_registry(path, limit):
    request = Request(REGISTRY + path, headers={"Accept-Encoding": "identity"})
    with OPENER.open(request, timeout=15) as response:
        require(response.status == 200 and response.geturl() == request.full_url,
                "Unexpected registry response")
        raw = response.read(limit + 1)
    require(0 < len(raw) <= limit, "Unexpected registry response length")
    return raw


def verify_signature(package_id, dist, scratch):
    message = f"{package_id}:{dist['integrity']}".encode("utf-8")
    trusted_keys = {CURRENT_KEY, LEGACY_KEY} if package_id in ALLOW_LEGACY else {CURRENT_KEY}
    for signature in dist["signatures"]:
        key_id = signature["keyid"]
        if key_id not in trusted_keys:
            continue
        signature_file = scratch / "npm-registry.sig"
        signature_file.write_bytes(base64.b64decode(signature["sig"], validate=True))
        verify = subprocess.run([
            "openssl", "dgst", "-sha256", "-verify", str(KEYS[key_id]),
            "-signature", str(signature_file),
        ], input=message, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5, check=False)
        if verify.returncode == 0:
            return key_id
    raise ValueError(f"No acceptable npm registry signature: {package_id}")


def inspect_archive(raw, name, version, registry_metadata):
    manifest = None
    total = 0
    seen = set()
    roots = {"package", name.removeprefix("@types/")} if name.startswith("@types/") else {"package"}
    archive_root = None
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r|gz") as archive:
        for member in archive:
            filename = member.name
            path = PurePosixPath(filename)
            parts = filename.split("/")
            if archive_root is None:
                archive_root = parts[0]
            require(archive_root in roots and parts[0] == archive_root
                    and not set(parts) & {"", ".", ".."}
                    and not set(filename) & {"\\", ":"} and filename not in seen
                    and (member.isdir() or member.isfile()) and not member.issparse(),
                    "Unexpected npm archive member")
            seen.add(filename)
            total += member.size
            require(total <= 64 * 1024 * 1024 and len(seen) <= 4_096
                    and path.name.lower() != "binding.gyp"
                    and not NATIVE_SUFFIX.search(path.name.lower()),
                    "Oversize npm archive or native addon member")
            if member.isfile():
                with archive.extractfile(member) as content:
                    if parts == [archive_root, "package.json"]:
                        require(member.size <= 128 * 1024, "Oversize package manifest")
                        manifest = parse_json(content.read())
                    else:
                        header = content.read(4)
                        require(header not in NATIVE_HEADERS and not header.startswith(b"MZ"),
                                "Unexpected native executable header in npm archive")
    require(manifest is not None and (manifest["name"], manifest["version"]) == (name, version)
            and not manifest.get("gypfile") and not INSTALL_SCRIPTS & manifest.get("scripts", {}).keys(),
            "Unexpected package manifest or npm install lifecycle hooks")
    for field in ("dependencies", "optionalDependencies", "peerDependencies", "peerDependenciesMeta"):
        require((manifest.get(field) or {}) == (registry_metadata.get(field) or {}),
                "npm registry dependencies disagree with the archive manifest")


def read_bounded(path, limit=128 * 1024):
    with path.open("rb") as source:
        raw = source.read(limit + 1)
    require(0 < len(raw) <= limit, "Proof input exceeds its bounds")
    return raw


OPENER = build_opener(ProxyHandler({}), NoRedirect())


def sri(raw):
    return "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode("ascii")


def packument_route(name):
    # deno_npm_cache 0.2.0 percent-encodes scoped separators in lower case.
    return "/" + quote(name, safe="@").replace("%2F", "%2f")


def archive_route(name, version):
    return f"/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"


def registry_response(routes, request_line, hosts):
    request = request_line.split()
    if len(request) != 3 or request[0] != "GET" or hosts != ["127.0.0.1:4873"]:
        return None
    return routes.get(request[1])


def write_json(path, value):
    with path.open("x", encoding="utf-8", newline="\n") as output:
        json.dump(value, output, indent=2)
        output.write("\n")


def acquire(lock_path, store, negative_path):
    lock_raw = read_bounded(lock_path)
    require(hashlib.sha256(lock_raw).hexdigest() == LOCK_SHA, "Unexpected input lock SHA-256")
    lock = parse_json(lock_raw)
    require(lock["version"] == "5" and lock["specifiers"] == {"npm:" + SDK_ID: "2.49.1"},
            "Unexpected lock version or exact npm alias")
    packages = lock["npm"]
    require(len(packages) == 15 and ALLOW_LEGACY <= packages.keys(), "Unexpected frozen package set")
    names = set()
    receipts = []
    store.mkdir()
    with tempfile.TemporaryDirectory(prefix="registry-signatures-") as temporary:
        for number, (identity, row) in enumerate(sorted(packages.items())):
            require(PACKAGE_ID.fullmatch(identity) and set(row) <= {"integrity", "dependencies"}
                    and SRI.fullmatch(row["integrity"]), "Unsupported package identity, SRI or metadata")
            name, version = identity.rsplit("@", 1)
            require(name not in names, "Multiple versions for the same package")
            names.add(name)
            metadata = parse_json(read_registry(f"/{name}/{version}", 128 * 1024))
            dist = metadata["dist"]
            tar_path = archive_route(name, version)
            require((metadata["name"], metadata["version"]) == (name, version)
                    and dist["integrity"] == row["integrity"] and dist["tarball"] == REGISTRY + tar_path,
                    f"Registry identity, tarball URL or SRI differs for {identity}")
            key = verify_signature(identity, dist, Path(temporary))
            raw = read_registry(tar_path, 16 * 1024 * 1024)
            require(sri(raw) == row["integrity"] and hashlib.sha1(raw).hexdigest() == dist["shasum"],
                    f"Registry archive differs for {identity}")
            inspect_archive(raw, name, version, metadata)
            metadata["dist"]["tarball"] = LOOPBACK + tar_path
            document = {"name": name, "dist-tags": {}, "versions": {version: metadata}}
            metadata_file = store / f"{number}.json"
            write_json(metadata_file, document)
            (store / f"{number}.tgz").write_bytes(raw)
            receipts.append({
                "id": identity, "integrity": row["integrity"], "archive_bytes": len(raw),
                "registry_key": key, "packument_sha256": hashlib.sha256(metadata_file.read_bytes()).hexdigest(),
            })
    write_json(store / "index.json", receipts)
    original = lock["npm"][SDK_ID]["integrity"].encode("ascii")
    tampered = TAMPERED_SRI.encode("ascii")
    require(original != tampered and lock_raw.count(original) == 1, "Invalid tampering fixture")
    mutated_bytes = lock_raw.replace(original, tampered, 1)
    lock["npm"][SDK_ID]["integrity"] = TAMPERED_SRI
    require(parse_json(mutated_bytes) == lock, "Tampered fixture changed other lock data")
    with negative_path.open("xb") as output:
        output.write(mutated_bytes)


def read_routes(store):
    receipts = parse_json(read_bounded(store / "index.json", 12 * 1024))
    require(len(receipts) == 15, "Unexpected registry snapshot size")
    routes = {}
    for number, record in enumerate(receipts):
        identity = record["id"]
        require(PACKAGE_ID.fullmatch(identity), "Unexpected registry route identity")
        name, version = identity.rsplit("@", 1)
        pack_path, tar_path = packument_route(name), archive_route(name, version)
        require(pack_path not in routes and tar_path not in routes, "Duplicate registry route")
        document = read_bounded(store / f"{number}.json", 192 * 1024)
        archive = read_bounded(store / f"{number}.tgz", 16 * 1024 * 1024)
        require(hashlib.sha256(document).hexdigest() == record["packument_sha256"]
                and len(archive) == record["archive_bytes"] and sri(archive) == record["integrity"],
                "Registry snapshot bytes changed")
        versions = parse_json(document)["versions"]
        require(set(versions) == {version} and versions[version]["dist"]["tarball"] == LOOPBACK + tar_path,
                "Unexpected lock-only packument version or tarball origin")
        routes[pack_path] = (identity, "packument", "application/json", document)
        routes[tar_path] = (identity, "archive", "application/octet-stream", archive)
    return routes


def serve(store):
    routes = read_routes(store)

    class RegistryHandler(BaseHTTPRequestHandler):
        def log_message(self, _format, *_args):
            pass

        def send_error(self, code, message=None, explain=None):
            print(json.dumps({"kind": "denied"}), flush=True)
            super().send_error(code)

        def do_GET(self):
            response = registry_response(routes, self.requestline, self.headers.get_all("Host"))
            if response is None:
                print(json.dumps({"kind": "denied"}), flush=True)
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            identity, kind, media_type, raw = response
            try:
                self.send_response(200)
                self.send_header("Content-Type", media_type)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            except (BrokenPipeError, ConnectionResetError):
                # A failed resolution can cancel pending packument lookups.
                kind += "-aborted"
            print(json.dumps({"kind": kind, "id": identity}), flush=True)

    with ThreadingHTTPServer(("127.0.0.1", 4873), RegistryHandler) as server:
        print(json.dumps({"kind": "ready"}), flush=True)
        server.serve_forever()


def verify_reports(store, positive_log, negative_log, negative_error, report_path):
    receipts = parse_json(read_bounded(store / "index.json", 12 * 1024))
    ids = {row["id"] for row in receipts}

    def summarize(path, allowed_kinds):
        events = [parse_json(line) for line in read_bounded(path, 32 * 1024).splitlines()]
        require(events[0] == {"kind": "ready"}, "Registry did not announce readiness")
        requests = Counter()
        for event in events[1:]:
            require(set(event) == {"kind", "id"} and event["kind"] in allowed_kinds
                    and event["id"] in ids, "Unexpected registry request")
            requests[event["kind"], event["id"]] += 1
        return requests

    positive = summarize(positive_log, {"packument", "archive"})
    require({identity for kind, identity in positive if kind == "packument"} == ids,
            "Positive bundle did not resolve the complete lock via the isolated registry")
    archives = {identity for kind, identity in positive if kind == "archive"}
    require(SDK_ID in archives, "Positive bundle did not obtain the exact SDK from the registry")
    negative = summarize(negative_log, {"packument", "packument-aborted"})
    require(negative["packument", SDK_ID] > 0,
            "Negative bundle did not stop during registry metadata integrity validation")
    actual_sdk_sri = next(row["integrity"] for row in receipts if row["id"] == SDK_ID)
    diagnostics = read_bounded(negative_error, 32 * 1024).decode("utf-8")
    require(f'Integrity check failed for package: "npm:{SDK_ID}"' in diagnostics
            and f"Actual: {actual_sdk_sri}" in diagnostics
            and f"Expected: {TAMPERED_SRI}" in diagnostics,
            "Negative run did not report the expected package-specific lock integrity mismatch")
    write_json(report_path, {
        "scope": "loopback-only",
        "packages": receipts,
        "positive_packument_ids": sorted(ids),
        "positive_archive_ids": sorted(archives),
        "negative_package_id": SDK_ID,
        "negative_result": "locked-integrity-mismatch-before-archive-download",
    })


if __name__ == "__main__":
    operation, *arguments = sys.argv[1:]
    {"acquire": acquire, "serve": serve, "verify": verify_reports}[operation](*map(Path, arguments))
