"""Generate an offline byte roster for the exact protected installation."""

from hashlib import sha256
import json
from pathlib import Path
import sys

from assay.install_closure import SOURCE_SCHEMA, _pins

NATIVE_MODULES = (
    "fixed_linux_checkout_service", "generated_checkouts", "generated_index_issuer",
    "linux_checkout_settlement", "linux_checkout_teardown", "linux_host_issuer",
    "linux_inventory_boundary",
    "linux_native_supervisor", "linux_workspace_handoff", "material_custody",
    "protected_index_lease", "protected_index_owner", "protected_index_release_provision",
    "protected_index_staging", "protected_index_teardown",
)
ASSAY_MODULES = (
    "__init__", "complete_index", "fixture_stage", "held_index_result", "host_entry", "install_closure",
    "launch_control", "launch_receipt", "mount_custody", "namespace_release", "native_layout",
    "pinned_runtime", "protected_service", "run_index", "service_entry", "service_inputs",
)
FIXTURE_FILES = (
    ".gitattributes", "Cargo.lock", "Cargo.toml", "LICENSE", "README.md",
    "src/lib.rs", "src/operations.rs",
)
CUSTODY = "0549-public-v020-indexer-input-custody"
UNIT = "ledgerful-0550-generated-index.service"


def source_roster():
    paths = {
        "service_entry.py": "assay/service_entry.py",
        UNIT: f"assay/payload/{UNIT}",
        "host/readback_public_index.py": "assay/readback_public_index.py",
    }
    for name in NATIVE_MODULES:
        paths[f"host/{name}.py"] = f"assay/payload/host/{name}.py"
    for name in ASSAY_MODULES:
        paths[f"host/assay/{name}.py"] = f"assay/{name}.py"
    for name in FIXTURE_FILES:
        paths[f"host/assay/fixture/{name}"] = f"assay/fixture/{name}"
    for name in ("release-custody.json", "linux-x86_64.github-provenance.bundle.json"):
        paths[f"{CUSTODY}/{name}"] = f"assay/payload/{CUSTODY}/{name}"
    return paths


def build_manifest(root):
    files = {}
    roster = source_roster()
    provenance = json.loads((root / "assay/payload/native-source-provenance.json").read_bytes())
    native = {row["path"]: (row["size"], row["sha256"]) for row in provenance}
    if set(native) != {f"host/{name}.py" for name in NATIVE_MODULES}:
        raise ValueError("native Git source roster differs")
    for installed, source in sorted(roster.items()):
        path = root / source
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"missing exact closure source: {source}")
        data = path.read_bytes()
        pin = len(data), sha256(data).hexdigest()
        if installed in native and pin != native[installed]:
            raise ValueError(f"native Git source bytes differ: {source}")
        files[installed] = dict(source=source, bytes=pin[0], sha256=pin[1])
    raw = (json.dumps(dict(schema=SOURCE_SCHEMA, files=files), indent=2, sort_keys=True) + "\n").encode("ascii")
    _pins(raw, sha256(raw).hexdigest())
    return raw


if __name__ == "__main__":
    sys.stdout.buffer.write(build_manifest(Path(__file__).resolve().parents[1]))
