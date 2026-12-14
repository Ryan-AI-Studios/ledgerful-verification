#!/usr/bin/env python3
"""Measure the frozen SDK Shim without deploying or executing the output."""

import base64
import errno
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import zipfile


PRODUCT = "5eb9559a8ccd238c519847ef35960b6b3478fbca"
PRODUCT_TREE = "25940f293c292e8eebd8c6eb7b4e6673c8d141f8"
PRODUCT_REPO = "https://github.com/Ryan-AI-Studios/ledgerful-frontend.git"
PRODUCT_PATH = "supabase/functions/telemetry-ingest"
PRODUCT_BLOBS = {
    ".npmrc": "48c6388638017e4edf6ef0263b42d4425fbb5adc",
    "deno.json": "7bb2f27fc27d7428a42a03989ce7a633c322378d",
    "deno.lock": "4cb719d0a7c0f46240e9d48cb1568a975df4691f",
    "handler.ts": "80a15e8f337988c7c715ee3562aad0909fb2f711",
    "handler_test.ts": "d31cbe92cef4931a81c7cdde3dba85c45a34dff2",
    "index.ts": "5c86b86bc4815ce2fa380c3d275085949fc7fcb3",
}
LOCK = "f62debdde2440725c8cc0f407ec15c030402c096a9f89cbfa16aad29ab3b7846"
DENO_VERSION = "2.9.3"
DENO_ZIP = "8101865641cbede56f08ad19c0a67a87df84bce127fee0d3e3e1f7467717ffa6"
ESBUILD_VERSION = "0.25.5"
ESBUILD_TAR = "sha512-uhj8N2obKTE6pSZ+aMUbqq+1nXxNjZIIjCjGLfsWvVpy7gKCOL6rsY1MhRh9zLtUtAI7vpgLMK6DxjO8Qm9lJw=="
ESBUILD_BIN = "3331e0b23c99d93d9a39e436a4838de40ca1c95ac3bcbd9874ba169d8545b634"
ACORN_VERSION = "8.15.0"
ACORN_TAR = "sha512-NZyJarBfL7nWwIq+FDL6Zp/yHEhePMNnnJ0y3qfieCrmNvYct8uvtiV41UvlSe6apAfk0fY1FbWx+NwfmpvtTg=="
PROOF_REPOSITORY = "Ryan-AI-Studios/ledgerful-verification"
PROOF_REPOSITORY_ID = 1493979590
PROOF_REF = "refs/heads/proof/telemetry-vendor-shim-v2"
DOCKER = "/usr/bin/docker"
OFFLINE_IMAGE = ("docker.io/library/python@"
                 "sha256:42f1689d6d6b906c7e829f9d9ec38491550344ac9adc01e464ff9a08df1ffb48")
OFFLINE_IMAGE_CONFIG = "sha256:5265ced2e36c835ba9c04ed8be4eea1ec30d9523da97c7797bbc6d9a4b3fcfcb"
OFFLINE_FAILURE_PREFIX = b"LEDGERFUL_OFFLINE_FAILURE="
OFFLINE_FAILURE_CODES = {
    "namespace-identity-mismatch", "non-loopback-interface", "network-route-present",
    "outside-route-not-refused", "outside-route-probe-failed", "offline-bundle-command-failed",
    "offline-cache-or-network-resolution-miss", "offline-import-resolution-failed",
    "offline-binary-libraries-unavailable",
    "offline-child-os-error", "offline-child-timeout", "missing-or-unexpected-bundle",
    "product-source-changed", "product-lock-changed", "shim-source-changed",
    "unexpected-bundle-output-files",
}
NPM = "https://registry.npmjs.org"
SHIM = b'export { createClient } from "@supabase/supabase-js";\n'
PACKAGE_ID = re.compile(r"(@[a-z0-9._-]+/)?[a-z0-9._-]+@[0-9]+\.[0-9]+\.[0-9]+")


class ProofFailure(Exception):
    """A fixed public diagnostic, with detailed output retained in runner scratch."""


def require(condition, code):
    if not condition:
        raise ProofFailure(code)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def sri(data):
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode("ascii")


def capture(args, env, log, *, cwd=None, timeout=120):
    result = subprocess.run(
        args, cwd=cwd, env=env, capture_output=True, timeout=timeout, check=False
    )
    with log.open("ab") as stream:
        stream.write(result.stdout)
        stream.write(result.stderr)
    return result


def run(args, env, log, *, cwd=None, timeout=120, code="command-failed"):
    result = capture(args, env, log, cwd=cwd, timeout=timeout)
    require(result.returncode == 0, code)
    return result.stdout


def bind_event():
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    git = ("git", "-c", "core.autocrlf=false")
    head = subprocess.check_output((*git, "rev-parse", "HEAD"), text=True).strip()
    commit = subprocess.check_output((*git, "cat-file", "commit", head))
    tree = subprocess.check_output((*git, "rev-parse", "HEAD^{tree}"), text=True).strip()
    expected = ("0" * 40, head, PROOF_REF, True, False, False, PROOF_REPOSITORY_ID, False)
    actual = (event["before"], event["after"], event["ref"], event["created"],
              event["forced"], event["deleted"], event["repository"]["id"],
              event["repository"]["private"])
    require(
        expected == actual
        and head == os.environ["GITHUB_SHA"]
        and PROOF_REF == os.environ["GITHUB_REF"]
        and PROOF_REPOSITORY == os.environ["GITHUB_REPOSITORY"]
        and str(PROOF_REPOSITORY_ID) == os.environ["GITHUB_REPOSITORY_ID"]
        and os.environ["GITHUB_RUN_ATTEMPT"] == "1"
        and os.environ["GITHUB_EVENT_NAME"] == "push"
        and b"\nparent " not in commit.partition(b"\n\n")[0],
        "unexpected-proof-event",
    )
    require(
        platform.system() == "Linux"
        and platform.machine() == "x86_64"
        and os.getuid() != 0,
        "unexpected-runner",
    )
    return {
        "schema": "ledgerful-telemetry-vendor-shim-feasibility-v2",
        "proof_repository_id": PROOF_REPOSITORY_ID,
        "proof_ref": PROOF_REF,
        "proof_commit": head,
        "proof_tree": tree,
        "run_id": os.environ["GITHUB_RUN_ID"],
        "run_attempt": 1,
        "product_commit": PRODUCT,
        "product_tree": PRODUCT_TREE,
        "product_source_blobs": PRODUCT_BLOBS,
        "product_lock_sha256": LOCK,
        "shim_sha256": sha256(SHIM),
        "offline_edge_insert_replay": "not-run",
        "managed_provider_acceptance": "not-run",
        "redistribution_notice_review": "pending",
        "deployment_admission": "hold",
        "previous_measurement_run_id": "49311102606",
    }


def archive_files(path):
    files = {}
    with tarfile.open(path, "r:gz") as tar:
        root_name = None
        for entry in tar:
            parts = PurePosixPath(entry.name).parts
            require(
                bool(parts) and parts[0] not in {"/", ".", ".."} and ".." not in parts,
                "unsafe-archive-path",
            )
            root_name = root_name or parts[0]
            require(parts[0] == root_name, "multiple-archive-roots")
            if entry.isdir():
                continue
            name = "/".join(parts[1:])
            require(
                bool(name) and name not in files and entry.isfile()
                and not entry.issparse() and 0 <= entry.size <= 32 * 1024 * 1024,
                "unexpected-archive-member",
            )
            with tar.extractfile(entry) as handle:
                files[name] = handle.read()
    require(bool(files), "empty-archive")
    return files


def get_url(url, path, env, log):
    run(
        ["/usr/bin/curl", "--fail", "--silent", "--show-error", "--location",
         "--proto", "=https", "--proto-redir", "=https", "--max-time", "120",
         "--max-filesize", "60000000", "--output", str(path), url],
        env, log, code="verified-input-download-failed",
    )


def npm_archive(name, version, expected, download, env, log):
    leaf = name.rsplit("/", 1)[-1]
    get_url(f"{NPM}/{name}/-/{leaf}-{version}.tgz", download, env, log)
    require(sri(download.read_bytes()) == expected, "npm-archive-integrity-mismatch")
    return archive_files(download)


def acquire_inputs(work, env, log):
    source = work / "source"
    source.mkdir()
    repo = work / "product.git"
    git = ["/usr/bin/git", f"--git-dir={repo}"]
    run([*git, "init", "--bare", "--quiet"], env, log)
    run([*git, "fetch", "--no-tags", "--depth=1", PRODUCT_REPO, PRODUCT], env, log)
    identity = run([*git, "rev-parse", "FETCH_HEAD", "FETCH_HEAD^{tree}"], env, log)
    require(identity.decode().splitlines() == [PRODUCT, PRODUCT_TREE], "product-tree-mismatch")
    for name, blob in PRODUCT_BLOBS.items():
        observed = run([*git, "rev-parse", f"{PRODUCT}:{PRODUCT_PATH}/{name}"], env, log)
        require(observed.decode().strip() == blob, "product-blob-mismatch")
        value = subprocess.check_output([*git, "cat-file", "blob", blob], env=env)
        (source / name).write_bytes(value)
    verify_source(source)
    (source / "sdk-shim.ts").write_bytes(SHIM)
    return source


def verify_source(source):
    for name, blob in PRODUCT_BLOBS.items():
        data = (source / name).read_bytes()
        observed = hashlib.sha1(f"blob {len(data)}\0".encode("ascii") + data).hexdigest()
        require(observed == blob, "product-source-changed")
    require(sha256((source / "deno.lock").read_bytes()) == LOCK, "product-lock-changed")


def read_package_manifests(source, work, env, log):
    lock = json.loads((source / "deno.lock").read_bytes())
    packages = lock["npm"]
    require(
        lock["version"] == "5"
        and lock["specifiers"] == {"npm:@supabase/supabase-js@2.49.1": "2.49.1"}
        and len(packages) == 15
        and sum(len(item.get("dependencies", [])) for item in packages.values()) == 19,
        "lock-graph-mismatch",
    )
    manifests = {}
    for identity, details in sorted(packages.items()):
        require(PACKAGE_ID.fullmatch(identity) is not None, "unexpected-package-identity")
        name, version = identity.rsplit("@", 1)
        files = npm_archive(name, version, details["integrity"], work / "package.tgz", env, log)
        metadata = json.loads(files["package.json"])
        require(
            metadata["name"] == name and metadata["version"] == version,
            "npm-package-identity-mismatch",
        )
        require(not any(path.endswith(".node") for path in files), "native-addon-in-lock-input")
        manifests[(name, version)] = {path: sha256(data) for path, data in files.items()}
    return manifests, {identity: details["integrity"] for identity, details in sorted(packages.items())}


def acquire_tools(work, env, log):
    tools = work / "tools"
    tools.mkdir()
    deno_archive = work / "deno.zip"
    get_url(
        f"https://github.com/denoland/deno/releases/download/v{DENO_VERSION}/"
        "deno-x86_64-unknown-linux-gnu.zip", deno_archive, env, log,
    )
    require(sha256(deno_archive.read_bytes()) == DENO_ZIP, "deno-release-digest-mismatch")
    with zipfile.ZipFile(deno_archive) as archive:
        require(archive.namelist() == ["deno"], "deno-release-layout-mismatch")
        deno_binary = archive.read("deno")
    deno = tools / "deno"
    deno.write_bytes(deno_binary)
    deno.chmod(0o700)
    esbuild = npm_archive("@esbuild/linux-x64", ESBUILD_VERSION, ESBUILD_TAR,
                         work / "esbuild.tgz", env, log)["bin/esbuild"]
    require(sha256(esbuild) == ESBUILD_BIN, "esbuild-binary-digest-mismatch")
    acorn = npm_archive("acorn", ACORN_VERSION, ACORN_TAR, work / "acorn.tgz", env, log)
    (tools / "acorn.mjs").write_bytes(acorn["dist/acorn.mjs"])
    shutil.copyfile(Path(__file__).with_name("audit.mjs"), tools / "audit.mjs")
    return deno, esbuild, {
        "deno_version": DENO_VERSION,
        "deno_archive_sha256": DENO_ZIP,
        "deno_binary_sha256": sha256(deno_binary),
        "esbuild_version": ESBUILD_VERSION,
        "esbuild_archive_sri": ESBUILD_TAR,
        "esbuild_binary_sha256": ESBUILD_BIN,
        "audit_parser_version": ACORN_VERSION,
        "audit_parser_archive_sri": ACORN_TAR,
        "audit_parser_module_sha256": sha256(acorn["dist/acorn.mjs"]),
    }


def validate_cache(cache, manifests):
    registries = cache / "npm"
    registry = registries / "registry.npmjs.org"
    require(
        registry.is_dir() and not registry.is_symlink()
        and {entry.name for entry in registries.iterdir() if entry.is_dir()} == {registry.name},
        "unexpected-npm-registry-cache",
    )
    names = set()
    for pattern in ("*/*/package.json", "@*/*/*/package.json"):
        for package_json in registry.glob(pattern):
            package_parts = package_json.parent.relative_to(registry).parts
            names.add(("/".join(package_parts[:-1]), package_parts[-1]))
    require(names == manifests.keys(), "npm-cache-package-set-mismatch")
    for (name, version), expected in manifests.items():
        package = registry / name / version
        actual = {}
        require(not any(parent.is_symlink() for parent in (package, *package.parents)), "symlink-npm-cache")
        for entry in package.rglob("*"):
            require(not entry.is_symlink(), "symlink-npm-input")
            if entry.is_file():
                actual[entry.relative_to(package).as_posix()] = sha256(entry.read_bytes())
            else:
                require(entry.is_dir(), "nonregular-npm-input")
        require(actual == expected, "npm-cache-file-identity-mismatch")
    canonical = {f"{name}@{version}": files for (name, version), files in manifests.items()}
    return sha256(json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode())


def offline():
    deno, source, out, outside_namespace, runner_uid, runner_gid = sys.argv[2:]
    inside = os.readlink("/proc/self/ns/net")
    require(
        inside != outside_namespace and os.getuid() == os.geteuid() == int(runner_uid) != 0
        and os.getgid() == os.getegid() == int(runner_gid) != 0,
        "namespace-identity-mismatch",
    )
    interface_lines = Path("/proc/net/dev").read_text().splitlines()[2:]
    interfaces = {line.partition(":")[0].strip() for line in interface_lines}
    require(interfaces == {"lo"}, "non-loopback-interface")
    routes = Path("/proc/net/route").read_text().splitlines()[1:]
    require(not routes, "network-route-present")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        # UDP connect checks routing without sending a datagram. TEST-NET-1 is reserved.
        try:
            probe.connect(("192.0.2.1", 9))
        except OSError as exc:
            require(exc.errno == errno.ENETUNREACH, "outside-route-probe-failed")
        else:
            raise ProofFailure("outside-route-not-refused")
    source = Path(source)
    target = Path(out)
    env = dict(os.environ)
    logs = target.parent / "offline.log"
    result = capture(
        [deno, "bundle", "--frozen", "--config=deno.json", "--lock=deno.lock",
         "--format=esm", "--platform=deno", "--packages=bundle",
         "--output", str(target), "sdk-shim.ts"],
        env, logs, cwd=source,
    )
    if result.returncode != 0:
        errors = result.stderr.lower()
        if b"error while loading shared libraries" in errors or b"version `glibc" in errors:
            raise ProofFailure("offline-binary-libraries-unavailable")
        if b"network is unreachable" in errors:
            raise ProofFailure("offline-cache-or-network-resolution-miss")
        if b"could not resolve" in errors or b"failed to resolve" in errors:
            raise ProofFailure("offline-import-resolution-failed")
        raise ProofFailure("offline-bundle-command-failed")
    require(target.is_file() and not target.is_symlink() and 0 < target.stat().st_size <= 16 * 1024 * 1024,
            "missing-or-unexpected-bundle")
    verify_source(source)
    require((source / "sdk-shim.ts").read_bytes() == SHIM, "shim-source-changed")
    require({path.name for path in target.parent.iterdir()} == {target.name, logs.name},
            "unexpected-bundle-output-files")
    print(json.dumps({
        "schema": "ledgerful-vendor-offline-stage-v2",
        "network_namespace_distinct": True,
        "network_interfaces": ["lo"],
        "ipv4_routes": 0,
        "outside_ipv4_route": "ENETUNREACH",
        "runner_uid_preserved": True,
        "bundle_bytes": target.stat().st_size,
        "bundle_sha256": sha256(target.read_bytes()),
    }))


def pull_offline_image(env, log):
    run([DOCKER, "pull", "--platform", "linux/amd64", OFFLINE_IMAGE], env, log,
        timeout=180, code="offline-image-pull-failed")
    image = run([DOCKER, "image", "inspect", "--format", "{{.Id}} {{.Os}} {{.Architecture}}",
                 OFFLINE_IMAGE], env, log, code="offline-image-inspect-failed")
    require(image.decode().split() == [OFFLINE_IMAGE_CONFIG, "linux", "amd64"],
            "offline-image-identity-mismatch")


def run_offline_container(deno, source, cache, target, env, log):
    runner_user = f"{os.getuid()}:{os.getgid()}"
    mounts = {
        source: True,
        cache: False,
        target.parent: False,
        deno.parent: True,
        Path(env["HOME"]): True,
        Path(__file__).resolve(): True,
    }
    config = [DOCKER, "create", "--pull", "never", "--platform", "linux/amd64",
              "--network", "none", "--user", runner_user, "--cap-drop", "ALL",
              "--security-opt", "no-new-privileges", "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev",
              "--workdir", str(source), "--entrypoint", "/usr/local/bin/python3"]
    for path, readonly in mounts.items():
        mode = ",readonly" if readonly else ""
        config.extend(["--mount", f"type=bind,src={path},dst={path}{mode}"])
    for key, value in env.items():
        if key in {"HOME", "LANG", "NO_COLOR", "DENO_DIR", "DENO_NO_PACKAGE_JSON", "NPM_CONFIG_REGISTRY"}:
            config.extend(["--env", f"{key}={value}"])
    config.extend([OFFLINE_IMAGE, "-I", "-B", str(Path(__file__).resolve()), "--offline",
                   str(deno), str(source), str(target), os.readlink("/proc/self/ns/net"),
                   str(os.getuid()), str(os.getgid())])
    created = run(config, env, log, code="offline-container-create-failed")
    container = created.decode().strip()
    require(re.fullmatch(r"[0-9a-f]{64}", container) is not None, "offline-container-id-invalid")
    try:
        raw = run([DOCKER, "inspect", container], env, log, code="offline-container-inspect-failed")
        [details] = json.loads(raw)
        host = details["HostConfig"]
        binds = {mount["Destination"]: (mount["Source"], mount["RW"])
                 for mount in details["Mounts"] if mount["Type"] == "bind"}
        require(details["Image"] == OFFLINE_IMAGE_CONFIG and host["NetworkMode"] == "none"
                and host["ReadonlyRootfs"] is True and host["Privileged"] is False
                and host["CapDrop"] == ["ALL"] and details["Config"]["User"] == runner_user
                and any(option in {"no-new-privileges", "no-new-privileges=true"}
                        for option in host["SecurityOpt"])
                and binds == {str(path): (str(path), not readonly) for path, readonly in mounts.items()},
                "offline-container-policy-mismatch")
        execution = capture([DOCKER, "start", "--attach", container], env, log, timeout=150)
        stated_exit = run([DOCKER, "inspect", "--format", "{{.State.ExitCode}}", container],
                          env, log, code="offline-container-state-unavailable")
        if execution.returncode != 0 or stated_exit.strip() != b"0":
            for line in execution.stderr.splitlines():
                if line.startswith(OFFLINE_FAILURE_PREFIX):
                    code = line[len(OFFLINE_FAILURE_PREFIX):].decode("ascii", errors="replace")
                    if code in OFFLINE_FAILURE_CODES:
                        raise ProofFailure(code)
            raise ProofFailure("offline-container-start-or-exit-failed")
        return json.loads(execution.stdout)
    finally:
        run([DOCKER, "rm", "--force", container], env, log, code="offline-container-cleanup-failed")


def measure(work, report):
    home = work / "home"
    home.mkdir()
    log = work / "commands.log"
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(home),
        "LANG": "C.UTF-8",
        "NO_COLOR": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "DENO_NO_PACKAGE_JSON": "1",
        "NPM_CONFIG_REGISTRY": f"{NPM}/",
    }
    report["stage"] = "product-input"
    source = acquire_inputs(work, env, log)
    report["stage"] = "npm-archives"
    manifests, archive_integrity = read_package_manifests(source, work, env, log)
    report["locked_npm_archive_sri"] = archive_integrity
    report["stage"] = "tool-inputs"
    deno, esbuild, report["tools"] = acquire_tools(work, env, log)
    report["stage"] = "offline-container-image"
    pull_offline_image(env, log)
    report["offline_container"] = {"image": OFFLINE_IMAGE, "config_digest": OFFLINE_IMAGE_CONFIG,
                                   "platform": "linux/amd64", "network_mode": "none"}
    active = work / "active"
    observations = []
    report["offline_builds"] = observations
    for trial in (1, 2):
        attempt_source = active / "function"
        shutil.copytree(source, attempt_source)
        cache = active / "cache"
        cache.mkdir()
        out = active / "output"
        out.mkdir()
        target = out / "supabase-create-client.mjs"
        attempt_env = {**env, "DENO_DIR": str(cache)}
        report["stage"] = f"frozen-cache-{trial}"
        require(not list(cache.iterdir()), "nonempty-initial-deno-cache")
        version = run([str(deno), "--version"], attempt_env, log, cwd=attempt_source)
        require(version.splitlines()[0].split()[:2] == [b"deno", DENO_VERSION.encode()],
                "deno-version-mismatch")
        run(
            [str(deno), "cache", "--frozen", "--config=deno.json", "--lock=deno.lock",
             "index.ts", "handler_test.ts", "sdk-shim.ts"],
            attempt_env, log, cwd=attempt_source, code="frozen-product-cache-failed",
        )
        verify_source(attempt_source)
        cache_before = validate_cache(cache, manifests)
        helper = cache / "dl" / f"esbuild-{ESBUILD_VERSION}" / "esbuild-linux-x64"
        helper.parent.mkdir(parents=True, exist_ok=True)
        with helper.open("xb") as handle:
            handle.write(esbuild)
        helper.chmod(0o700)
        report["stage"] = f"offline-bundle-{trial}"
        result = run_offline_container(deno, attempt_source, cache, target, attempt_env, log)
        require(result["bundle_sha256"] == sha256(target.read_bytes()), "built-file-identity-mismatch")
        cache_after = validate_cache(cache, manifests)
        require(cache_before == cache_after and sha256(helper.read_bytes()) == ESBUILD_BIN,
                "offline-input-mutation")
        observations.append({
            **result, "trial": trial, "initial_cache_empty": True,
            "verified_npm_files_sha256": cache_before,
        })
        active.rename(work / f"trial-{trial}")
    report["stage"] = "reproducibility"
    require(observations[0]["bundle_sha256"] == observations[1]["bundle_sha256"], "bundle-not-reproducible")
    report["reproducible_bundle"] = True
    report["stage"] = "emitted-loader-audit"
    bundle = work / "trial-2" / "output" / "supabase-create-client.mjs"
    command = [str(deno), "run", "--no-config", "--no-lock", "--cached-only", "--no-prompt",
               f"--allow-read={bundle}", str(work / "tools" / "audit.mjs"), str(bundle)]
    parsed_output = run(command, {**env, "DENO_DIR": str(work / "audit-cache")}, log, cwd=work,
                        code="loader-audit-failed")
    report["loader_audit"] = json.loads(parsed_output)
    report["stage"] = "measurement-complete"
    report["result"] = "reproducible-offline-vendor-measurement"


def main():
    if sys.argv[1:] and sys.argv[1] == "--offline":
        try:
            offline()
        except ProofFailure as exc:
            print(OFFLINE_FAILURE_PREFIX.decode("ascii") + str(exc), file=sys.stderr)
            raise SystemExit(1) from None
        except subprocess.TimeoutExpired:
            print(OFFLINE_FAILURE_PREFIX.decode("ascii") + "offline-child-timeout", file=sys.stderr)
            raise SystemExit(1) from None
        except OSError:
            print(OFFLINE_FAILURE_PREFIX.decode("ascii") + "offline-child-os-error", file=sys.stderr)
            raise SystemExit(1) from None
        return
    report = bind_event()
    runner_temp = Path(os.environ["RUNNER_TEMP"])
    os.umask(0o077)
    receipt_dir = Path(tempfile.mkdtemp(prefix="vendor-receipt-", dir=runner_temp))
    receipt = receipt_dir / "receipt.json"
    with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as variables:
        variables.write(f"TELEMETRY_VENDOR_RECEIPT={receipt}\n")
    success = False
    try:
        with tempfile.TemporaryDirectory(prefix="vendor-work-", dir=runner_temp) as work:
            measure(Path(work).resolve(), report)
        success = True
    except ProofFailure as exc:
        report["failure"] = str(exc)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, tarfile.TarError,
            zipfile.BadZipFile) as exc:
        report["failure"] = type(exc).__name__
    finally:
        if not success:
            report["result"] = "unverified"
        with receipt.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2, sort_keys=True)
            stream.write("\n")
    if not success:
        raise SystemExit(f'Measurement stopped at {report.get("stage")}: {report["failure"]}')


if __name__ == "__main__":
    main()
