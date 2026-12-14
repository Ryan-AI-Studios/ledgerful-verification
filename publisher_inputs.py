"""Generated Linux inventory input pins and archive-only readback draft."""

from dataclasses import dataclass
from hashlib import sha256
import json
import re
import tarfile
import tomllib


HOST = "x86_64-unknown-linux-gnu"
RUST = "1.98.1"
DATE = "2026-09-03"
DIST = f"https://static.rust-lang.org/dist/{DATE}/"
CHANNEL = DIST + f"channel-rust-{RUST}.toml"
CHANNEL_SHA256 = "a7c8774a5fd8441c997d94c029776cbc5eb111e9d72ab5d256fa69866644347e"
SIGNATURE_SHA256 = "a9fed69b47daaaf29a6207af9df13aedb66d502ab0acc4ea557602edf87fd1aa"
KEY_SHA256 = "e54b09a439647e006b4831eec9785cbaaf3e07ab371c3a6ee6a68e1bdb9fbc6b"
SIGNER = "108F66205EAEB0AAA8DD5E1C85AB96E6FA1BE5FE"
NEXTEST_REPO = "nextest-rs/nextest"
NEXTEST_REPO_ID = 456728202
NEXTEST_TAG = "cargo-nextest-0.9.152"
NEXTEST_TAG_OBJECT = "033154e57a206cbaa379239b2eec6e2fa4d98874"
NEXTEST_COMMIT = "26ebeda79b9ae1d008cf64ddb01984bcaa6e1239"
NEXTEST_RELEASE_ID = 444793874
NEXTEST_ASSET_ID = 745393873
NEXTEST_ASSET_SIZE = 12_393_262
MAX_ARCHIVE = 256 * 1024 * 1024
MAX_MEMBER = 512 * 1024 * 1024
MAX_MEMBER_COUNT = 4096
MAX_PAYLOAD = 2 * 1024 * 1024 * 1024
CHUNK = 1024 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)
PATH_PART = re.compile(r"[A-Za-z0-9_+@.=-]{1,160}", re.ASCII)


class Refused(ValueError):
    """An input failed the fixed generated proof scope."""


@dataclass(frozen=True)
class Asset:
    role: str
    name: str
    url: str
    sha256: str
    compression: str


def _rust_asset(role, digest):
    name = f"{role}-{RUST}-{HOST}.tar.xz"
    return Asset(role, name, DIST + name, digest, "xz")


_NEXT_NAME = f"{NEXTEST_TAG}-{HOST}.tar.gz"
ASSETS = (
    _rust_asset("cargo", "ea1de9f9e23107d97ee2b41a72c552f34064a593da503789218387aee59f3ba4"),
    _rust_asset("rustc", "e974f036b28565f37c0f3bd92ddefa809bee16c04f9dcf07b9ed96e05aaaf7c4"),
    _rust_asset("rust-std", "fa3ff450172a16c026944030230c5069947af93c728d9179971d44e5e0cfb561"),
    Asset("nextest", _NEXT_NAME, f"https://github.com/{NEXTEST_REPO}/releases/download/{NEXTEST_TAG}/{_NEXT_NAME}",
          "d039b43c3e0958441b6ad0a39c8884d018b3d2e8fb9928f209074b1100b5e17a", "gz"),
)
BINARY_PINS = {
    "rust/bin/cargo": "da77c8b33849312255ccde3179198ada4c8deb370488d050286146b1d1b27e14",
    "rust/bin/rustc": "859254978c0a0402c32f949f6de0d99aee73be8d15f45aac00ae1448aac51e74",
    "nextest/bin/cargo-nextest": "eae075c1f810a15aa3ffa31d774d2a9e3dbbbab3d0a1b8c3abad4f2cdb64c2b3",
}
PKG_VERSIONS = {"cargo": "0.99.0 (797e8a9bc 2026-08-05)",
                "rustc": "1.98.1 (48a229cea 2026-09-01)", "rust-std": "1.98.1 (48a229cea 2026-09-01)"}


def _require(condition):
    if not condition:
        raise Refused("generated Linux tool input refused")


def _pinned_bytes(raw, limit, digest):
    _require(type(raw) is bytes and 0 < len(raw) <= limit and sha256(raw).hexdigest() == digest)


def authenticate_rust_channel(raw, signature, public_key, verify_signature):
    """Bind exact original bytes to a verifier for the pinned Rust signing key."""
    _pinned_bytes(raw, 2_500_000, CHANNEL_SHA256)
    _pinned_bytes(signature, 16_384, SIGNATURE_SHA256)
    _pinned_bytes(public_key, 65_536, KEY_SHA256)
    _require(verify_signature(raw, signature, public_key, SIGNER) is True)
    try:
        channel = tomllib.loads(raw.decode("utf-8"))
        _require(channel["manifest-version"] == "2" and channel["date"] == DATE
                 and channel["profiles"]["minimal"] == ["rustc", "cargo", "rust-std", "rust-mingw"])
        for asset in ASSETS[:3]:
            package = channel["pkg"][asset.role]
            platform = package["target"][HOST]
            _require(package["version"] == PKG_VERSIONS[asset.role] and platform["available"] is True
                     and (platform["xz_url"], platform["xz_hash"]) == (asset.url, asset.sha256))
    except (KeyError, TypeError, UnicodeError, tomllib.TOMLDecodeError):
        raise Refused("generated Linux tool input refused") from None
    return ASSETS[:3]


def check_nextest_release(repository, release, tag_ref, tag_object):
    """Check fixed facts from the public GitHub API. Asset attestation is separate."""
    asset = ASSETS[-1]
    try:
        _require(type(repository["id"]) is int and repository["id"] == NEXTEST_REPO_ID
                 and repository["full_name"] == NEXTEST_REPO and repository["private"] is False
                 and type(release["id"]) is int and release["id"] == NEXTEST_RELEASE_ID
                 and release["tag_name"] == NEXTEST_TAG and release["immutable"] is True
                 and release["draft"] is False and release["prerelease"] is False
                 and tag_ref["ref"] == f"refs/tags/{NEXTEST_TAG}" and tag_ref["object"]["type"] == "tag"
                 and tag_ref["object"]["sha"] == tag_object["sha"] == NEXTEST_TAG_OBJECT
                 and tag_object["tag"] == NEXTEST_TAG and tag_object["object"]["type"] == "commit"
                 and tag_object["object"]["sha"] == NEXTEST_COMMIT)
        rows = release["assets"]
        _require(type(rows) is list and 0 < len(rows) <= 128 and all(type(row) is dict for row in rows))
        candidates = [row for row in rows if row.get("id") == NEXTEST_ASSET_ID or row.get("name") == asset.name]
        _require(len(candidates) == 1)
        row = candidates[0]
        _require(type(row["id"]) is int and row["id"] == NEXTEST_ASSET_ID and row["name"] == asset.name
                 and type(row["size"]) is int and row["size"] == NEXTEST_ASSET_SIZE and row["state"] == "uploaded"
                 and row["browser_download_url"] == asset.url and row["digest"] == "sha256:" + asset.sha256)
    except (KeyError, TypeError):
        raise Refused("generated Linux tool input refused") from None
    return asset


@dataclass(frozen=True, order=True)
class File:
    path: str
    size: int
    sha256: str
    executable: bool


@dataclass(frozen=True)
class Readback:
    asset: Asset
    archive_bytes: int
    member_count: int
    roster_sha256: str
    stage_files: tuple[File, ...]


def _parts(path):
    _require(type(path) is str and 0 < len(path) <= 512)
    parts = tuple(path.split("/"))
    _require(len(parts) <= 24 and all(part not in (".", "..") and PATH_PART.fullmatch(part) for part in parts))
    return parts


def _digest(reader, limit, checkpoint):
    total, digest = 0, sha256()
    while True:
        _require(checkpoint() is True)
        block = reader.read(min(CHUNK, limit - total + 1))
        _require(type(block) is bytes)
        if not block:
            return total, digest.hexdigest()
        total += len(block)
        _require(total <= limit)
        digest.update(block)


def _destination(asset, parts):
    if asset.role == "nextest":
        return "nextest/bin/cargo-nextest" if parts == ("cargo-nextest",) else None
    root = asset.name.removesuffix(".tar.xz")
    _require(parts[0] == root)
    component = f"rust-std-{HOST}" if asset.role == "rust-std" else asset.role
    if len(parts) < 3 or parts[1] != component or parts[2:] == ("manifest.in",):
        return None
    return "rust/" + "/".join(parts[2:])


def _roster_hash(rows):
    canonical = json.dumps(sorted(rows), separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return sha256(canonical).hexdigest()


def read_archive(asset, stream, *, checkpoint):
    """Read an authenticated, caller-held, seekable binary stream without extraction.

    The issuer establishes descriptor immutability and acquisition authenticity.
    For Nextest the issuer also verifies the publisher release attestation.
    """
    _require(type(asset) is Asset and asset in ASSETS and callable(checkpoint))
    _require(stream.seek(0) == 0)
    original = _digest(stream, MAX_ARCHIVE, checkpoint)
    _require(original[0] > 0 and original[1] == asset.sha256
             and (asset.role != "nextest" or original[0] == NEXTEST_ASSET_SIZE) and stream.seek(0) == 0)
    files, roster, seen = [], [], set()
    payload = 0
    try:
        with tarfile.open(fileobj=stream, mode="r|" + asset.compression) as archive:
            for member in archive:
                _require(checkpoint() is True and len(seen) < MAX_MEMBER_COUNT)
                parts = _parts(member.name)
                _require(member.name not in seen and (member.isdir() or member.isreg()) and not member.issparse()
                         and not member.mode & 0o7000 and 0 <= member.size <= MAX_MEMBER)
                seen.add(member.name)
                destination = _destination(asset, parts)
                if member.isdir():
                    _require(member.size == 0)
                    roster.append((member.name, "dir", 0, "", False))
                    continue
                payload += member.size
                _require(payload <= MAX_PAYLOAD)
                with archive.extractfile(member) as reader:
                    size, digest = _digest(reader, member.size, checkpoint)
                _require(size == member.size)
                executable = bool(member.mode & 0o111)
                roster.append((member.name, "file", size, digest, executable))
                if destination is not None:
                    files.append(File(destination, size, digest, executable))
    except (OSError, tarfile.TarError, EOFError, ValueError):
        raise Refused("generated Linux tool input refused") from None
    _require(bool(files) and stream.seek(0) == 0 and _digest(stream, MAX_ARCHIVE, checkpoint) == original)
    return Readback(asset, original[0], len(seen), _roster_hash(roster), tuple(sorted(files)))


def _valid_file(row):
    _require(type(row) is File and type(row.size) is int and 0 <= row.size <= MAX_MEMBER
             and type(row.executable) is bool and type(row.sha256) is str and SHA256.fullmatch(row.sha256))
    _parts(row.path)


def compare_stage(producer, independent, installed, installed_directories):
    """Compare readbacks already bound to their distinct original invocations.

    The installed rows and directory paths come from exhaustive descriptor-relative
    readback of the held, root-owned stage. The issuer keeps that custody afterward.
    """
    _require(type(producer) is tuple and type(independent) is tuple and len(producer) == len(independent) == len(ASSETS)
             and all(type(entry) is Readback for entry in producer) and producer == independent
             and type(installed) is tuple and type(installed_directories) is tuple)
    staged, paths = [], set()
    binary_roles = ("rust/bin/cargo", "rust/bin/rustc", None, "nextest/bin/cargo-nextest")
    for asset, entry, binary in zip(ASSETS, independent, binary_roles, strict=True):
        _require(type(entry) is Readback and entry.asset == asset and type(entry.archive_bytes) is int
                 and 0 < entry.archive_bytes <= MAX_ARCHIVE and type(entry.member_count) is int
                 and type(entry.stage_files) is tuple and 0 < len(entry.stage_files) <= entry.member_count <= MAX_MEMBER_COUNT
                 and type(entry.roster_sha256) is str and SHA256.fullmatch(entry.roster_sha256))
        role_paths = set()
        for row in entry.stage_files:
            _valid_file(row)
            _require(row.path not in paths and row.path.startswith("nextest/" if asset.role == "nextest" else "rust/"))
            paths.add(row.path)
            role_paths.add(row.path)
            staged.append(row)
        _require(binary is None or binary in role_paths)
        if asset.role == "nextest":
            _require(role_paths == {binary} and entry.archive_bytes == NEXTEST_ASSET_SIZE)
        if asset.role == "rustc":
            _require(any(path.startswith("rust/lib/librustc_driver-") and path.endswith(".so") for path in role_paths))
    by_path = {row.path: row for row in staged}
    for name, digest in BINARY_PINS.items():
        _require(name in by_path and by_path[name].size > 0 and by_path[name].executable and by_path[name].sha256 == digest)
    std_prefix = f"rust/lib/rustlib/{HOST}/lib/"
    _require(any(row.path.startswith(std_prefix + "libstd-") and row.path.endswith(".rlib")
                 for row in independent[2].stage_files))
    directories = {"/".join(parts[:index]) for path in paths for parts in (_parts(path),)
                   for index in range(1, len(parts))}
    _require(len(installed) == len(staged) and all(type(path) is str for path in installed_directories))
    for row in installed:
        _valid_file(row)
    _require(not (paths & directories) and installed == tuple(sorted(staged))
             and installed_directories == tuple(sorted(directories)))
    return _roster_hash((row.path, row.size, row.sha256, row.executable) for row in staged)
