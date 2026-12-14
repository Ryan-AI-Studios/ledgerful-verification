"""Verify the generated lock and inspect npm archives without loading their code."""

import base64
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


REGISTRY = "https://registry.npmjs.org"
STD = "https://deno.land/std@0.224.0/"
SDK = "npm:@supabase/supabase-js@2.49.1"
SDK_MODULE = "npm:/@supabase/supabase-js@2.49.1"
FUNCTION_TYPES = "jsr:@supabase/functions-js@2.4.5"
LEGACY_KEY = "SHA256:jl3bwswu80PjjokCgh0o2w5c2U4LhQAE57gj9cz1kzA"
CURRENT_KEY = "SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U"
KEYS = {
    LEGACY_KEY: Path(__file__).with_name("npm-registry-legacy.pem"),
    CURRENT_KEY: Path(__file__).with_name("npm-registry-current.pem"),
}
# Exact registry identities corroborated before the generated lock is acquired.
# The expired registry key is eligible only for these already pinned packages.
FIXED = {
    "@supabase/supabase-js@2.49.1": "sha512-lKaptKQB5/juEF5+jzmBeZlz69MdHZuxf+0f50NwhL+IE//m4ZnOeWlsKRjjsM0fVayZiQKqLvYdBn0RLkhGiQ==",
    "@supabase/auth-js@2.68.0": "sha512-odG7nb7aOmZPUXk6SwL2JchSsn36Ppx11i2yWMIc/meUO2B2HK9YwZHPK06utD9Ql9ke7JKDbwGin/8prHKxxQ==",
    "@supabase/functions-js@2.4.4": "sha512-WL2p6r4AXNGwop7iwvul2BvOtuJ1YQy8EbOd0dhG1oN1q8el/BIRSFCFnWAMM/vJJlHWLi4ad22sKbKr9mvjoA==",
    "@supabase/realtime-js@2.11.2": "sha512-u/XeuL2Y0QEhXSoIPZZwR6wMXgB+RQbJzG9VErA3VghVt7uRfSVsjeqd7m5GhX3JR6dM/WRmLbVR8URpDWG4+w==",
    "@supabase/postgrest-js@1.19.2": "sha512-MXRbk4wpwhWl9IN6rIY1mR8uZCCG4MZAEji942ve6nMwIqnBgBnZhZlON6zTTs6fgveMnoCILpZv1+K91jN+ow==",
    "@supabase/storage-js@2.7.1": "sha512-asYHcyDR1fKqrMpytAS1zjyEfvxuOIp1CIXX7ji4lHHcJKqyk+sLl/Vxgm4sN6u8zvuUtae9e4kDxQP2qrwWBA==",
    "@supabase/node-fetch@2.6.15": "sha512-1ibVeYUacxWYi9i0cf5efil6adJ9WRyZBLivgjs+AUpewx1F3xPi7gLgaASI2SmIQxPoCEjAsLAzKPgMJVgOUQ==",
    "whatwg-url@5.0.0": "sha512-saE57nupxk6v3HY35+jzBwYa0rKSy0XR8JSxZPwgLr7ys0IBzhGviA1/TUGJLmSVqs8pb9AnvICXEuOHLprYTw==",
    "tr46@0.0.3": "sha512-N3WMsuqV66lT30CrXNbEjx4GEwlow3v6rr4mCcv6prnfwhS01rkgyFdjPNBYd9br7LpXV1+Emh01fHnq2Gdgrw==",
    "webidl-conversions@3.0.1": "sha512-2JAn3z8AR6rjK8Sm8orRC0h/bcl/DqL7tRPdGZ4I1CjdF+EaMLmYxBHyXuKL849eucPFhvBoxMsflfOb8kxaeQ==",
}
VARIABLE = {
    "ws": {8},
    "@types/ws": {8},
    "@types/phoenix": {1},
    "@types/node": {24, 25, 26},
    "undici-types": {6, 7, 8},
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


OPENER = build_opener(NoRedirect())


def read_registry(path, limit):
    request = Request(REGISTRY + path, headers={"Accept-Encoding": "identity"})
    with OPENER.open(request, timeout=15) as response:
        require(response.status == 200 and response.geturl() == request.full_url,
                "Unexpected registry response")
        raw = response.read(limit + 1)
    require(0 < len(raw) <= limit, "Unexpected registry response length")
    return raw


def std_url(url):
    parsed = urlsplit(url)
    return (url.startswith(STD) and not parsed.query and not parsed.fragment
            and ".." not in parsed.path.split("/") and "%" not in parsed.path)


def validate_lock(lock):
    require(lock["version"] == "5" and lock["specifiers"].get(SDK) == "2.49.1",
            "Expected a Deno v5 lock and the exact SDK request")
    require(set(lock) <= {"version", "specifiers", "npm", "remote", "redirects", "workspace"},
            "Unexpected lock section")
    workspace = lock["workspace"]
    dependencies = workspace["dependencies"]
    require(set(workspace) == {"dependencies"}
            and sorted(dependencies) == sorted([SDK, FUNCTION_TYPES]),
            "Unexpected standalone workspace dependencies")

    packages = lock["npm"]
    require(FIXED.keys() <= packages.keys() and len(packages) <= 18,
            "Basic pinned npm graph is incomplete or exceeds its bound")
    for package_id, pkg in packages.items():
        parsed_id = PACKAGE_ID.fullmatch(package_id)
        require(parsed_id is not None, "Unexpected npm package identity or peer suffix")
        if package_id in FIXED:
            require(pkg["integrity"] == FIXED[package_id], "Changed preverified npm digest")
        else:
            permitted_majors = VARIABLE.get(parsed_id["name"], set())
            require(int(parsed_id["major"]) in permitted_majors, "Unexpected registry package/version")
        require(SRI.fullmatch(pkg["integrity"]) and not pkg.get("scripts")
                and not any(pkg.get(field) for field in ("os", "cpu")),
                "Unsupported npm integrity, scripts, or platform-specific package")
    for request, version in lock["specifiers"].items():
        name, separator, _ = request.removeprefix("npm:").rpartition("@")
        require(request.startswith("npm:") and separator and f"{name}@{version}" in packages,
                "Unresolved or unexpected lock specifier")

    remote = lock["remote"]
    require(STD + "assert/mod.ts" in remote and len(remote) <= 192,
            "Unexpected pinned test standard-library scope")
    require(all(std_url(url) and re.fullmatch(r"[0-9a-f]{64}", digest)
                for url, digest in remote.items()), "Unexpected HTTP dependency or digest")
    require(all(std_url(start) and std_url(end)
                for start, end in lock.get("redirects", {}).items()), "Unexpected redirect")
    return packages, len(remote)


def validate_graph(graph, packages):
    root = Path.cwd().resolve()
    entry = (root / "index.ts").as_uri()
    handler = (root / "handler.ts").as_uri()
    npm_packages = graph["npmPackages"]
    require(graph["version"] == 1 and graph["roots"] == [entry]
            and SDK.removeprefix("npm:") in npm_packages
            and npm_packages.keys() <= packages.keys(),
            "Unexpected standalone production graph identity")
    redirects = graph.get("redirects", {})
    modules = {module["specifier"]: module for module in graph["modules"]}
    require(isinstance(redirects, dict) and not {entry, handler} & redirects.keys()
            and len(modules) == len(graph["modules"]) and modules[entry]["kind"] == "esm"
            and modules[handler]["kind"] == "esm" and not modules[handler].get("dependencies"),
            "Unexpected production root or generated handler")
    imports = modules[entry]["dependencies"]
    require(len(imports) == 2 and any(
        dep["specifier"] == "./handler.ts" and dep["code"]["specifier"] == handler
        for dep in imports
    ), "Unexpected effective production imports")
    sdk_import = next((dep for dep in imports if dep["specifier"] == "@supabase/supabase-js"), {})
    sdk_request = (sdk_import.get("code") or {}).get("specifier")
    require(sdk_request in (SDK, SDK_MODULE), "Missing exact resolved npm request for the SDK import alias")
    sdk_module = resolve_npm_module(sdk_request, redirects, modules)
    require(sdk_module is not None and sdk_module["specifier"] == SDK_MODULE
            and sdk_module["kind"] == "npm" and sdk_module.get("npmPackage") == SDK.removeprefix("npm:"),
            "SDK alias did not resolve to the pinned npm module")
    require(all(sp in (entry, handler) or
                (row["kind"] == "npm" and row["npmPackage"] in npm_packages)
                for sp, row in modules.items()), "Non-npm module reached by the production root")
    require(all(pkg["registryUrl"] == REGISTRY + "/" for pkg in npm_packages.values()),
            "Unexpected production npm registry")
    return len(npm_packages)


def resolve_npm_module(specifier, redirects, modules):
    # The npmPackage field belongs to the resolved module for a bare import.
    visited = set()
    for _ in range(9):
        if not isinstance(specifier, str) or not specifier.startswith("npm:") or specifier in visited:
            return None
        if specifier not in redirects:
            return modules.get(specifier)
        visited.add(specifier)
        specifier = redirects[specifier]
    return None


def verify_signature(package_id, dist, scratch):
    message = f"{package_id}:{dist['integrity']}".encode("utf-8")
    trusted_keys = {CURRENT_KEY, LEGACY_KEY} if package_id in FIXED else {CURRENT_KEY}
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


def verify_package(package_id, pkg, scratch):
    name, version = package_id.rsplit("@", 1)
    packument = parse_json(read_registry(f"/{name}/{version}", 128 * 1024))
    dist = packument["dist"]
    tar_path = f"/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"
    canonical_url = REGISTRY + tar_path
    require((packument["name"], packument["version"]) == (name, version)
            and dist["integrity"] == pkg["integrity"]
            and dist["tarball"] == canonical_url
            and pkg.get("tarball", canonical_url) == canonical_url,
            f"npm metadata, URL or SRI disagrees with the lock: {package_id}")
    key_id = verify_signature(package_id, dist, scratch)
    raw = read_registry(tar_path, 16 * 1024 * 1024)
    expected_sri = "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode("ascii")
    require(expected_sri == pkg["integrity"] and hashlib.sha1(raw).hexdigest() == dist["shasum"],
            f"npm archive digest mismatch: {package_id}")
    inspect_archive(raw, name, version, packument)
    return {"id": package_id, "integrity": expected_sri, "archive_bytes": len(raw), "registry_key": key_id}


def read_bounded(path, limit=128 * 1024):
    with path.open("rb") as source:
        raw = source.read(limit + 1)
    require(0 < len(raw) <= limit, "Proof input exceeds its bounds")
    return raw


def write_report(path, data):
    with path.open("x", encoding="utf-8", newline="\n") as output:
        output.write(json.dumps(data, indent=2) + "\n")


def verify_inputs(lock_path, graph_path, receipt_path):
    raw = read_bounded(lock_path)
    packages, remote_count = validate_lock(parse_json(raw))
    graph = read_bounded(graph_path)
    production_count = validate_graph(parse_json(graph), packages)
    with tempfile.TemporaryDirectory(prefix="telemetry-registry-signatures-") as temporary:
        scratch = Path(temporary)
        verified = [verify_package(package_id, pkg, scratch)
                    for package_id, pkg in sorted(packages.items())]
    receipt = {
        "lock_sha256": hashlib.sha256(raw).hexdigest(),
        "lock_bytes": len(raw),
        "graph_sha256": hashlib.sha256(graph).hexdigest(),
        "std_module_count": remote_count,
        "production_npm_package_count": production_count,
        "npm_packages": verified,
    }
    write_report(receipt_path, receipt)


def seal_receipt(lock_path, graph_path, audited_path, receipt_path, initial_cache, frozen_cache,
                 generated_sha, frozen_sha):
    lock, graph, audited, output = map(Path, (lock_path, graph_path, audited_path, receipt_path))
    lock_bytes = read_bounded(lock)
    digest = hashlib.sha256(lock_bytes).hexdigest()
    intermediate = parse_json(read_bounded(audited, 8 * 1024))
    require(set(intermediate) == {"lock_sha256", "lock_bytes", "graph_sha256", "std_module_count",
                                  "production_npm_package_count", "npm_packages"}
            and intermediate["lock_bytes"] == len(lock_bytes)
            and digest == intermediate["lock_sha256"] == generated_sha == frozen_sha
            and hashlib.sha256(read_bounded(graph)).hexdigest() == intermediate["graph_sha256"],
            "Lock or graph changed across verified acquisition and frozen verification")

    runner_temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    initial = Path(initial_cache).resolve(strict=True)
    frozen = Path(frozen_cache).resolve(strict=True)
    require(initial != frozen and initial.parent == frozen.parent == runner_temp
            and initial.is_dir() and frozen.is_dir()
            and any(initial.iterdir()) and any(frozen.iterdir())
            and Path(os.environ["DENO_DIR"]).resolve(strict=True) == frozen,
            "Second cache does not belong to the current frozen verification")

    repository = os.environ["GITHUB_REPOSITORY"]
    sha = os.environ["GITHUB_SHA"]
    ref = os.environ["GITHUB_REF"]
    run_id = os.environ["GITHUB_RUN_ID"]
    attempt = os.environ["GITHUB_RUN_ATTEMPT"]
    require(repository == "Ryan-AI-Studios/ledgerful-verification"
            and os.environ["GITHUB_REPOSITORY_ID"] == "1493979590"
            and ref == "refs/heads/proof/telemetry-registry-lock-generation"
            and re.fullmatch(r"[0-9a-f]{40}", sha)
            and re.fullmatch(r"[1-9][0-9]{0,19}", run_id) and attempt == "1",
            "Unexpected original GitHub Actions run")

    write_report(output, {
        "schema": "ledgerful-generated-telemetry-lock-v2",
        "commit": sha,
        "repository_id": 1493979590,
        "ref": ref,
        "run_id": int(run_id),
        "run_attempt": 1,
        "caches": [
            {"mode": "generation", "id_sha256": hashlib.sha256(initial.name.encode()).hexdigest(),
             "lock_sha256": generated_sha},
            {"mode": "frozen", "id_sha256": hashlib.sha256(frozen.name.encode()).hexdigest(),
             "lock_sha256": frozen_sha},
        ],
        **intermediate,
    })


if __name__ == "__main__":
    if sys.argv[1] == "--seal":
        seal_receipt(*sys.argv[2:])
    else:
        verify_inputs(*map(Path, sys.argv[1:]))
