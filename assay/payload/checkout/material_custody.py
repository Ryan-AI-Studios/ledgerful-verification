"""Check checkout custody at one checkpoint for the two fixed generated arms."""

from dataclasses import dataclass
import hashlib
import io
import json
from pathlib import Path
import stat
from zipfile import ZipFile

INPUTS = Path(__file__).with_name("inputs")
PINS = {
    "fixtures.zip": "05160627aa39c199d59949aa66635074956de146b1a76940e1047e537c910ea4",
    "manifest.json": "20546ac8b0f6dbbd9412547aea8eb3959694f53ac87a1c4e3995a7cf8a8a09f4",
    "git-identities.json": "b84ddaf57dcd3beda3f333804f4c83faeac7cfe37fc4b7e9a0db0746df238f38",
    "Cargo.lock": "06bbab8b87ccdf7bfd0054aebf33b6756535df1020e23600a5e662806b196b96",
}
ARMS = ("cleared-comment", "uncertain-include")
TRACKED_CHANGE = b"M\0docs/contract.md\0"
LISTING_STATUS = b"?? Cargo.lock\0"


class CustodyError(ValueError):
    """A checkpoint does not match the pinned authored inputs."""


@dataclass(frozen=True)
class CheckoutObservation:
    root: Path
    parent_commit: bytes
    child_commit: bytes
    parent_tree: bytes
    child_tree: bytes
    name_status: bytes
    status: bytes


def _read_pin(name):
    with (INPUTS / name).open("rb") as stream:
        data = stream.read(65_537)
    if len(data) > 65_536 or hashlib.sha256(data).hexdigest() != PINS[name]:
        raise CustodyError(f"authored input pin mismatch: {name}")
    return data


def _authored(arm):
    manifest = json.loads(_read_pin("manifest.json"))["file_sha256"]
    identity = json.loads(_read_pin("git-identities.json"))[arm]
    with ZipFile(io.BytesIO(_read_pin("fixtures.zip"))) as archive:
        if archive.namelist() != sorted(manifest) or len(manifest) != 32:
            raise CustodyError("authored archive roster mismatch")
        files = {name: archive.read(name) for name in manifest}
    if any(hashlib.sha256(data).hexdigest() != manifest[name] for name, data in files.items()):
        raise CustodyError("authored file digest mismatch")
    parent_prefix, child_prefix = f"{arm}/parent/", f"{arm}/child/"
    parent = {name.removeprefix(parent_prefix): data for name, data in files.items()
              if name.startswith(parent_prefix)}
    child = {name.removeprefix(child_prefix): data for name, data in files.items()
             if name.startswith(child_prefix)}
    return identity, parent, child


def _git_id(kind, data):
    return hashlib.sha1(f"{kind} {len(data)}\0".encode("ascii") + data).hexdigest()


def _tree_listing(files):
    return b"".join(
        f"100644 blob {_git_id('blob', data)}\t{name}\0".encode("ascii")
        for name, data in sorted(files.items())
    )


def _check_git(observation, identity, parent_files, child_files, expected_status):
    if (_git_id("commit", observation.parent_commit) != identity["parent"]
            or _git_id("commit", observation.child_commit) != identity["child"]):
        raise CustodyError("parent or child commit bytes changed")
    commit_header = observation.child_commit.split(b"\n\n", 1)[0].splitlines()
    ancestry = [line for line in commit_header if line.startswith((b"tree ", b"parent "))]
    expected_ancestry = [f"tree {identity['tree']}".encode(), f"parent {identity['parent']}".encode()]
    if ancestry != expected_ancestry:
        raise CustodyError("child tree or sole parent mismatch")
    if (observation.parent_tree != _tree_listing(parent_files)
            or observation.child_tree != _tree_listing(child_files)):
        raise CustodyError("tracked path, mode or blob identity mismatch")
    if observation.name_status != TRACKED_CHANGE:
        raise CustodyError("expected exact tracked document modification")
    if observation.status != expected_status:
        raise CustodyError("unexpected checkout status, including ignored paths")


def _plain(path, kind):
    info = path.lstat()
    if getattr(info, "st_file_attributes", 0) & 0x400 or stat.S_IFMT(info.st_mode) != kind:
        raise CustodyError(f"unexpected file type or reparse point: {path.name}")
    return info


def _check_files(root, files):
    _plain(root, stat.S_IFDIR)
    directories = {parent.as_posix() for name in files for parent in Path(name).parents}
    remaining = set(files)

    def visit(folder):
        for entry in folder.iterdir():
            path = entry.relative_to(root).as_posix()
            if path == ".git":
                _plain(entry, stat.S_IFDIR)
            elif path in directories:
                _plain(entry, stat.S_IFDIR)
                visit(entry)
            elif path in remaining:
                info = _plain(entry, stat.S_IFREG)
                if info.st_nlink != 1 or info.st_size != len(files[path]):
                    raise CustodyError(f"linked or changed checkout file: {path}")
                with entry.open("rb") as stream:
                    actual = stream.read(len(files[path]) + 1)
                if actual != files[path]:
                    raise CustodyError(f"changed checkout bytes: {path}")
                remaining.remove(path)
            else:
                raise CustodyError(f"unexpected checkout path: {path}")

    _plain(root / ".git", stat.S_IFDIR)
    visit(root)
    if remaining:
        raise CustodyError(f"missing checkout path: {min(remaining)}")


def check_checkpoint(arm: str, evaluation: CheckoutObservation, listing: CheckoutObservation) -> None:
    """Compare two source observations, before or after a generated control."""
    if arm not in ARMS:
        raise CustodyError("unknown fixed generated arm")
    identity, parent, child = _authored(arm)
    try:
        _plain(evaluation.root, stat.S_IFDIR)
        _plain(listing.root, stat.S_IFDIR)
        eval_path = evaluation.root.resolve(strict=True)
        list_path = listing.root.resolve(strict=True)
        if (eval_path.is_relative_to(list_path) or list_path.is_relative_to(eval_path)
                or eval_path.samefile(list_path)):
            raise CustodyError("evaluation and listing require distinct, non-nested roots")
        _check_git(evaluation, identity, parent, child, b"")
        _check_git(listing, identity, parent, child, LISTING_STATUS)
        _check_files(evaluation.root, child)
        _check_files(listing.root, {**child, "Cargo.lock": _read_pin("Cargo.lock")})
    except OSError as exc:
        raise CustodyError("checkout custody could not be read") from exc
