"""Invoke the allowlisted host reader after the generated handoff is authenticated."""

from dataclasses import asdict
import json
import os
from pathlib import Path
import re
import shutil
from tempfile import TemporaryFile
import time

from handoff_scope import canonical, require
from handoff_verifier import _verify_process
from setup_handoff import HandoffError
from setup_transport import unique_object


HOST_LIMIT = 4096
HOST_SCHEMA = "ledgerful-0549-public-host-discovery-v1"


def _reader_environment(directory, pwsh):
    windows = Path(os.environ.get("SystemRoot", ""))
    require(windows.is_absolute() and windows.is_dir(), "native Windows system root is unavailable")
    system32 = windows / "System32"
    provider_modules = system32 / "WindowsPowerShell" / "v1.0" / "Modules"
    env = {
        "SystemRoot": str(windows), "WINDIR": str(windows), "SystemDrive": windows.drive,
        "PATH": str(system32), "PSModulePath": os.pathsep.join((str(pwsh.parent / "Modules"), str(provider_modules))),
        "HOME": str(directory), "USERPROFILE": str(directory), "TEMP": str(directory), "TMP": str(directory),
        "POWERSHELL_TELEMETRY_OPTOUT": "1", "POWERSHELL_UPDATECHECK": "Off",
    }
    tracking = os.environ.get("RUNNER_TRACKING_ID", "")
    if tracking and len(tracking) <= 128 and tracking.isascii() and tracking.isprintable():
        env["RUNNER_TRACKING_ID"] = tracking
    return env


def _public_receipt(stdout, release, servicing_kb):
    require(type(stdout) is bytes and 0 < len(stdout) <= HOST_LIMIT, "native host output exceeds its public bound")
    try:
        receipt = json.loads(stdout.decode("utf-8-sig"), object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        raise HandoffError("native host output is not a public receipt") from None
    require(type(receipt) is dict and set(receipt) == {"schema", "provider_image", "registry", "cim", "runtime"}
            and receipt["schema"] == HOST_SCHEMA and receipt["provider_image"] == asdict(release)
            and type(receipt["provider_image"]["release_prerelease"]) is bool,
            "native public receipt differs from the signed image binding")

    # Permit only the existing allowlisted projection to reach the artifact.
    build, ubr = (int(part) for part in release.published_nt_build.split(".")[-2:])
    version = f"10.0.{build}"
    registry = receipt["registry"]
    require(type(registry) is dict and set(registry) == {
        "major", "minor", "build", "ubr", "build_lab_ex", "build_branch", "edition_id", "installation_type",
    } and type(registry["build_lab_ex"]) is str and type(registry["build_branch"]) is str,
        "native registry projection is invalid")
    branch_pattern = r"ge_release(?:_svc_(?:prod[1-9]|ltp))?"
    require(re.fullmatch(branch_pattern, registry["build_branch"])
            and re.fullmatch(rf"{build}\.[0-9]{{1,9}}\.amd64fre\.{branch_pattern}\.[0-9]{{6}}-[0-9]{{4}}",
                             registry["build_lab_ex"]), "native registry contains a nonpublic release identifier")
    require(all(type(registry[key]) is int for key in ("major", "minor", "build", "ubr"))
            and (registry["major"], registry["minor"], registry["build"], registry["ubr"],
             registry["edition_id"], registry["installation_type"]) == (10, 0, build, ubr, "ServerDatacenter", "Server"),
            "native registry build disagrees with the signed image")
    require(receipt["cim"] == {"nt_version": version, "build": build, "sku": 8, "product_type": 3,
                               "installed_servicing_kb": servicing_kb}
            and all(type(receipt["cim"][key]) is int for key in ("build", "sku", "product_type"))
            and receipt["runtime"] == {"nt_version": version, "os_architecture": "X64", "process_architecture": "X64",
                                       "windows_directory_role": "windows-default", "system_directory_role": "system32-default"},
            "native CIM or runtime disagrees with the signed image")
    return canonical(receipt)


def capture_host(admitted, selected, directory, wait_deadline_ns):
    """The selected roster row came from the exact authenticated release."""
    require(admitted.release == selected.release, "host selection differs from the authenticated handoff")
    executable = shutil.which("pwsh.exe")
    require(executable is not None, "hosted native PowerShell is unavailable")
    pwsh = Path(executable).resolve(strict=True)
    script = Path(__file__).resolve(strict=True).with_name("InvokeHostDiscovery.ps1")
    require(script.is_file() and not script.is_symlink(), "native host bridge file is unavailable")
    directory.mkdir(mode=0o700)
    directory = directory.resolve(strict=True)
    scope = canonical({"expected_runner_release": asdict(selected.release),
                       "verified_runner_release": asdict(admitted.release)})
    args = [str(pwsh), "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(script),
            "-ExpectedServicingKb", selected.servicing_kb]
    deadline = min(wait_deadline_ns, time.monotonic_ns() + 45 * 1_000_000_000)
    with TemporaryFile(mode="w+b", dir=directory) as stdin:
        stdin.write(scope)
        stdin.seek(0)
        code, stdout = _verify_process(args, directory, _reader_environment(directory, pwsh), deadline, stdin=stdin)
    if code != 0:
        raise HandoffError(f"native host discovery refused with exit code {code}")
    require(time.monotonic_ns() < deadline, "native host discovery exceeded its deadline")
    return _public_receipt(stdout, selected.release, selected.servicing_kb)
