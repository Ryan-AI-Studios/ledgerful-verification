"""Reviewed generated-only roster shared by offline assembly and hosted admission."""

from hashlib import sha256
from pathlib import Path
import argparse
import re
import stat
import sys


UNIT = "ledgerful-0549-generated-checkout.service"
ISSUER = "host/linux_host_issuer.py"

# Each entry pins the exact bytes installed in the generated-only rehearsal.
STAGE = {
    "checkout/fixed_linux_checkout_worker.py": (6332, "9290c77b3e5606eb9bdd3bf966a01d94f669b13dc1962ab4bb493bb23cdb8b5d"),
    "checkout/generated_checkouts.py": (15163, "9b6b9af2e31081029f71ee4dcf5c16ab46035ecc2670155b7be148ff77542d5a"),
    "checkout/inputs/Cargo.lock": (82, "06bbab8b87ccdf7bfd0054aebf33b6756535df1020e23600a5e662806b196b96"),
    "checkout/inputs/cleared-comment.bundle": (1502, "f30ce1448a26cf7b402323e68d766e59441ba181a89d23a3d739514fb65e5fa3"),
    "checkout/inputs/fixtures.zip": (6668, "05160627aa39c199d59949aa66635074956de146b1a76940e1047e537c910ea4"),
    "checkout/inputs/git-identities.json": (711, "b84ddaf57dcd3beda3f333804f4c83faeac7cfe37fc4b7e9a0db0746df238f38"),
    "checkout/inputs/manifest.json": (3964, "20546ac8b0f6dbbd9412547aea8eb3959694f53ac87a1c4e3995a7cf8a8a09f4"),
    "checkout/inputs/uncertain-include.bundle": (1552, "9e55fc179883990ead9191c1f3677d310fca9f81abe7e46e278e0eed8ed9ba68"),
    "checkout/linux_checkout_settlement.py": (4129, "9ebc71cdb7cc7f4a913181b90cef2268532728832c9890e4663953a1fd047cc4"),
    "checkout/linux_inventory_boundary.py": (17132, "958b49227c6f758f139bb0cd160373cfc6465e70e49c2e08e49c744a65c73cc4"),
    "checkout/linux_native_supervisor.py": (12188, "3b9b9ca74e9df172abbebb50ee23cf0066513d5a84dd36de128c692fd68de2b8"),
    "checkout/linux_supervisor_wiring.py": (5225, "99f8410d55533cf5710b2b77de0fae3306f8cbd1823b05a60c2367559af1dfa6"),
    "checkout/linux_workspace_handoff.py": (6921, "05b02ca3d2110d0b1130b9ffaec0908b5bcdc0d2e584cfa81965db6c089f67fb"),
    "checkout/material_custody.py": (6295, "973f55247604cc5e851b7b8adcb644ec656ca3e6d57f94fc861d27c0f7028538"),
    "host/fixed_linux_checkout_service.py": (12294, "755200583cf09ede71f5615e5a9be97b8be719c7067b6186e56aab9d57a1795b"),
    "host/generated_checkouts.py": (15163, "9b6b9af2e31081029f71ee4dcf5c16ab46035ecc2670155b7be148ff77542d5a"),
    "host/linux_checkout_settlement.py": (5114, "6ab712ba17afb473e2770fcb66c87fedafe27d0d8fcbbd04a433f8314bc8da49"),
    "host/linux_checkout_teardown.py": (10054, "ee1b735a5b344e6200beeb78620470efc1eff5396380ab9efc3ec159639b8889"),
    "host/linux_inventory_boundary.py": (17132, "958b49227c6f758f139bb0cd160373cfc6465e70e49c2e08e49c744a65c73cc4"),
    "host/linux_native_supervisor.py": (12188, "3b9b9ca74e9df172abbebb50ee23cf0066513d5a84dd36de128c692fd68de2b8"),
    "host/linux_workspace_handoff.py": (6921, "05b02ca3d2110d0b1130b9ffaec0908b5bcdc0d2e584cfa81965db6c089f67fb"),
    "host/material_custody.py": (6295, "973f55247604cc5e851b7b8adcb644ec656ca3e6d57f94fc861d27c0f7028538"),
    "ledgerful-0549-generated-checkout.service": (892, "f25ad1c9c157795a0cdbab7003c1d131414183cf62d4ee9e19c501b065887f14"),
}
TRACKED = {
    ".gitattributes",
    ".github/workflows/native-0549-linux-checkout.yml",
    "LICENSE",
    "README.md",
    "assay/closure.py",
    "assay/diagnostic.py",
    "assay/public_summary.py",
    "assay/staging.py",
    "assay/trial.py",
} | {"assay/payload/" + name for name in set(STAGE) | {ISSUER}}


def verify_commit(raw, tree):
    header, separator, _ = raw.partition(b"\n\n")
    lines = header.splitlines()
    if (not re.fullmatch("[0-9a-f]{40}", tree) or not separator or not lines
            or lines[0] != b"tree " + tree.encode("ascii")
            or any(line.startswith(b"parent ") for line in lines[1:])):
        raise ValueError("expected approved tree in a parentless commit")


def verify_tree(raw):
    records = raw.split(b"\0")
    if records.pop() != b"":
        raise ValueError("unterminated Git tree record")
    paths = set()
    for record in records:
        metadata, separator, name = record.partition(b"\t")
        path = name.decode("ascii")
        if (not separator or not re.fullmatch(rb"100644 blob [0-9a-f]{40}", metadata)
                or path not in TRACKED or path in paths):
            raise ValueError("unapproved Git tree entry")
        paths.add(path)
    if paths != TRACKED:
        raise ValueError("Git tree roster differs")


def digest(raw):
    return sha256(raw).hexdigest()


def valid_digest(value):
    return bool(re.fullmatch("[0-9a-f]{64}", value)) and value != "0" * 64


def verify_bytes(files, issuer_sha256):
    if not valid_digest(issuer_sha256):
        raise ValueError("approved issuer digest is invalid")
    if set(files) != set(STAGE) | {ISSUER}:
        raise ValueError("staged file roster differs")
    if not 0 < len(files[ISSUER]) <= 64 * 1024 or digest(files[ISSUER]) != issuer_sha256:
        raise ValueError("approved issuer bytes differ")
    for path, (size, sha256) in STAGE.items():
        if len(files[path]) != size or digest(files[path]) != sha256:
            raise ValueError("fixed stage bytes differ at " + path)


def digest_inventory(files):
    rows = (f"{digest(raw)} {len(raw)} {path}\n" for path, raw in sorted(files.items()))
    return digest("".join(rows).encode("ascii"))


def read_payload(directory, issuer_sha256, expected_closure):
    if not valid_digest(expected_closure):
        raise ValueError("approved closure digest is invalid")
    allowed_files = set(STAGE) | {ISSUER}
    allowed_dirs = {Path(file).parent.as_posix() for file in allowed_files} | {"."}
    files = {}

    def read_directory(root):
        relative_root = root.relative_to(directory).as_posix()
        if relative_root not in allowed_dirs or not stat.S_ISDIR(root.lstat().st_mode):
            raise ValueError("unapproved directory in closure")
        for path in root.iterdir():
            info = path.lstat()
            relative = path.relative_to(directory).as_posix()
            if stat.S_ISDIR(info.st_mode):
                read_directory(path)
                continue
            if relative not in allowed_files or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("unapproved file in closure")
            maximum = STAGE[relative][0] if relative in STAGE else 64 * 1024
            with path.open("rb") as stream:
                files[relative] = stream.read(maximum + 1)

    read_directory(directory)
    verify_bytes(files, issuer_sha256)
    if digest_inventory(files) != expected_closure:
        raise ValueError("approved closure bytes differ")
    return files


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verify the generated-only topic object roster")
    controls = parser.add_mutually_exclusive_group(required=True)
    controls.add_argument("--verify-commit")
    controls.add_argument("--verify-tree", action="store_true")
    args = parser.parse_args()
    raw = sys.stdin.buffer.read(64 * 1024 + 1)
    try:
        if len(raw) > 64 * 1024:
            raise ValueError("Git object evidence is too large")
        if args.verify_tree:
            verify_tree(raw)
        else:
            verify_commit(raw, args.verify_commit)
    except ValueError as exc:
        parser.exit(1, str(exc) + "\n")
