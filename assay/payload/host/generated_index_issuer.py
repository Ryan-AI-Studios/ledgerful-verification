"""Single-use scope check for the public generated index issuer."""
from contextlib import ExitStack
from dataclasses import dataclass, fields
from hashlib import sha1, sha256
import json
from math import isfinite
import os
import re
import stat
from time import monotonic
import zlib

import protected_index_staging as staging

SCHEMA = "ledgerful-0550-public-generated-index-provider-v1"
REPOSITORY_ID = 1493979590
REPOSITORY = "Ryan-AI-Studios/ledgerful-verification"
BRANCH = "refs/heads/proof/generated-index-v020-terminal-diagnostic"
WORKFLOW = ".github/workflows/generated-index-v020-protected.yml"
UNIT = "ledgerful-0550-generated-index.service"
ARM = "expression-exact"
HEAD = "ad3d1c7c0a0c1ce692cbc6abde7e05892ff044c7"
TREE = "a09e2f52e50dfe8ae57edd685fcd3993d0ed478d"
SRC_TREE = "08e86ee77a5cb89dcdae563cde82d5edca39a0b2"
FIXTURE = {
    ".gitattributes": ("fcadb2cf97913f58a2523f535336e725c6b59d1f", "a79691a93b46e49ce460c26ef22afcc03d6eca1e63bf2edbc20e96159510f6c9"),
    "Cargo.lock": ("201e76ca8ead89a4db54e4ee914900b8b0a5fa77", "a95e442d5d1132f176f03bc761c3c20cb824c8ff4fe795a2fc0cb9ca795646dd"),
    "Cargo.toml": ("ff8b54a02750c52d5f49bc98068ae029e7d8e309", "ae175eaa2e4052e6b5a394d0d615d39cb2b94f0e56e6047f63740505072bb0cd"),
    "LICENSE": ("bd003e97181cdc2df103e7a33f6cca2aa36f7d05", "f59787145eedf3d2962eef0aa29d73807f9a26307416e237ccc8c0abf7431da6"),
    "README.md": ("6c349bc8c40d3c830a56dfb96a9cc0106d47c5af", "f5f03e39b492a3f8a5805ab0dc997cb86be45044d583956be677efbd50185621"),
    "src/lib.rs": ("5418b422e218eec56ea8b7df3e679621b6e86a1e", "da3f787db2099cfca5b0d6628779a7b00826e5214e7df76f2f7a756b8664e6fa"),
    "src/operations.rs": ("7bb6101e0c162a9c399f9c8f9120124adfa26571", "e6237a9f5bab046eb1c492553980e415f958488545ca075f9b970be15a5478f1"),
}
CONFIG = b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n"
MAX_FILE = 16384
PHASES = ("before-index", "after-index")


class ScopeError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise ScopeError(message)


@dataclass(frozen=True)
class Launch:
    """One exact provider and manager observation authenticated by the host."""

    schema: str
    repository: str
    repository_id: int
    run_id: int
    attempt: int
    job_id: int
    workflow_id: int
    workflow_path: str
    branch: str
    source_sha: str
    source_tree: str
    event: str
    first_public_push: bool
    manager_unit: str
    boot_id: str
    invocation_id: str
    main_pid: int


def _valid_launch(launch, source_sha, source_tree):
    return (type(launch) is Launch
            and (launch.schema, launch.repository, launch.repository_id, launch.workflow_path,
                 launch.branch, launch.event, launch.manager_unit, launch.source_sha, launch.source_tree)
            == (SCHEMA, REPOSITORY, REPOSITORY_ID, WORKFLOW, BRANCH, "push", UNIT, source_sha, source_tree)
            and all(type(value) is int and 0 < value < 2**63 for value in
                    (launch.repository_id, launch.run_id, launch.attempt, launch.job_id,
                     launch.workflow_id, launch.main_pid))
            and launch.attempt == 1 and launch.first_public_push is True and launch.main_pid > 1
            and type(launch.boot_id) is str and type(launch.invocation_id) is str
            and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", launch.boot_id) is not None
            and re.fullmatch(r"[0-9a-f]{32}", launch.invocation_id) is not None)


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate authenticated launch field")
        result[key] = value
    return result


def read_launch_receipt(fd, expected_sha256):
    """Decode exact protected receipt bytes already authenticated by the issuer."""
    require(type(fd) is int and fd > 2 and type(expected_sha256) is str
            and re.fullmatch(r"[0-9a-f]{64}", expected_sha256), "missing protected launch receipt pin")
    before = os.fstat(fd)
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and before.st_uid == before.st_gid == 0 and not before.st_mode & 0o022
            and 0 < before.st_size <= MAX_FILE and not os.get_inheritable(fd),
            "unsafe protected launch descriptor")
    raw = os.pread(fd, MAX_FILE + 1, 0)
    require(len(raw) == before.st_size and sha256(raw).hexdigest() == expected_sha256
            and staging._file_facts(os.fstat(fd)) == staging._file_facts(before),
            "authenticated launch receipt bytes differ")
    document = json.loads(raw, object_pairs_hook=_unique_pairs)
    require(type(document) is dict and set(document) == {field.name for field in fields(Launch)},
            "authenticated launch receipt roster differs")
    return Launch(**document)


def _live_manager():
    with open("/proc/sys/kernel/random/boot_id", "rb") as boot:
        raw = boot.read(38)
    require(len(raw) == 37 and raw.endswith(b"\n") and os.getppid() == 1,
            "issuer is not the checked live system manager child")
    return raw[:-1].decode("ascii"), os.environ.get("INVOCATION_ID"), os.getpid()


def _object(read, oid, kind):
    raw = read(f".git/objects/{oid[:2]}/{oid[2:]}")
    inflate = zlib.decompressobj()
    data = inflate.decompress(raw, MAX_FILE + 1)
    require(len(data) <= MAX_FILE and inflate.eof and not inflate.unused_data
            and not inflate.unconsumed_tail and sha1(data).hexdigest() == oid,
            "fixture loose object bytes differ")
    header, marker, payload = data.partition(b"\x00")
    require(marker and header == f"{kind} {len(payload)}".encode("ascii"),
            "fixture loose object framing differs")
    return payload


def _verify_git_index(raw):
    """Validate the fixed Git v2 index roster without executing repository code."""
    count = len(FIXTURE)
    require(raw[:12] == b"DIRC\x00\x00\x00\x02" + count.to_bytes(4, "big")
            and sha1(raw[:-20]).digest() == raw[-20:], "fixture Git index header or checksum differs")
    entries = raw[:-20]
    offset = 12
    for name, (oid, _) in FIXTURE.items():
        path = name.encode("ascii")
        end = offset + 62 + len(path)
        next_entry = offset + (62 + len(path) + 8) // 8 * 8
        require(entries[offset + 24:offset + 28] == (0o100644).to_bytes(4, "big")
                and entries[offset + 40:offset + 60] == bytes.fromhex(oid)
                and entries[offset + 60:offset + 62] == len(path).to_bytes(2, "big")
                and entries[offset + 62:end] == path and next_entry <= len(entries)
                and entries[end:next_entry] == bytes(next_entry - end),
                "fixture Git index entry, stage flags or padding differs")
        offset = next_entry
    cache = b"\x00" + f"{count} 1\n".encode() + bytes.fromhex(TREE) + b"src\x002 0\n" + bytes.fromhex(SRC_TREE)
    require(entries[offset:] in (b"", b"TREE" + len(cache).to_bytes(4, "big") + cache),
            "fixture Git index has unexpected extensions")


def _verify_fixture(read, names):
    require(names("") == {".git", "src", *(p for p in FIXTURE if "/" not in p)}
            and names("src") == {"lib.rs", "operations.rs"},
            "fixture working tree roster differs")
    require({"HEAD", "config", "objects", "refs", "index"} <= names(".git")
            <= {"HEAD", "config", "objects", "refs", "index", "description", "info", "hooks", "logs", "ORIG_HEAD"},
            "fixture Git metadata roster differs")
    refs = names(".git/refs")
    require({"heads"} <= refs <= {"heads", "tags"} and names(".git/refs/heads") == {"main"}
            and ("tags" not in refs or not names(".git/refs/tags")), "fixture ref roster differs")
    require(not names(".git/objects/info") and not names(".git/objects/pack"),
            "fixture allows object alternates or packs")
    if "info" in names(".git"):
        require(names(".git/info") <= {"exclude"}, "fixture Git info contains overrides")
    if "hooks" in names(".git"):
        require(all(name.endswith(".sample") for name in names(".git/hooks")),
                "fixture Git hooks are active")
    require(read(".git/config") == CONFIG and read(".git/HEAD") == b"ref: refs/heads/main\n"
            and read(".git/refs/heads/main") == HEAD.encode() + b"\n",
            "fixture Git config or HEAD differs")
    _verify_git_index(read(".git/index"))
    commit = _object(read, HEAD, "commit")
    headers = commit.partition(b"\n\n")[0].splitlines()
    require(headers and headers[0] == b"tree " + TREE.encode()
            and not any(row.startswith(b"parent ") for row in headers),
            "fixture is not the pinned parentless commit")
    _object(read, TREE, "tree")
    _object(read, SRC_TREE, "tree")
    for name, (oid, expected) in FIXTURE.items():
        raw = read(name)
        require(sha256(raw).hexdigest() == expected and _object(read, oid, "blob") == raw,
                f"fixture source or object differs: {name}")


def _names(fd):
    result = set()
    with os.scandir(fd) as listing:
        for entry in listing:
            require(len(result) < 64, "fixture directory roster exceeds bounds")
            result.add(entry.name)
    return result


def _read_file(directory, name, mount):
    before = os.stat(name, dir_fd=directory, follow_symlinks=False)
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_uid == before.st_gid == 0
            and not before.st_mode & 0o6022 and before.st_mode & 0o004 and 0 < before.st_size <= MAX_FILE,
            "fixture file is not a bounded protected readable member")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=directory), "rb") as stream:
        fd = stream.fileno()
        facts = staging._file_facts
        require(facts(os.fstat(fd)) == facts(before) and staging._mount_id(fd) == mount
                and not staging.ACCESS_XATTRS.intersection(os.listxattr(fd)), "fixture member identity differs")
        raw = stream.read(MAX_FILE + 1)
        require(len(raw) == before.st_size and facts(os.fstat(fd)) == facts(before)
                and facts(os.stat(name, dir_fd=directory, follow_symlinks=False)) == facts(before),
                "fixture member changed while reading")
    return raw


class IndexScope:
    """Call as IndexLease.verify_scope. The held attempt owns this object's stack."""

    def __init__(self, *, expected, source_sha, source_tree, observe_launch, reservation, anchor_fd,
                 reservation_fd, uid, gid, cutoff, stack):
        staging._linux()
        require(all(type(value) is str and re.fullmatch(r"[0-9a-f]{40}", value)
                    and value != "0" * 40 for value in (source_sha, source_tree)),
                "frozen workflow source is missing")
        require(_valid_launch(expected, source_sha, source_tree) and callable(observe_launch),
                "authenticated public provider launch differs")
        require(reservation.parent == staging.CHECKOUT_ANCHOR
                and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}", reservation.name)
                and type(uid) is int and uid > 0 and type(gid) is int and gid > 0,
                "invalid protected reservation or worker")
        self.expected, self.observe_launch = expected, observe_launch
        self.anchor_fd, self.reservation_fd = anchor_fd, reservation_fd
        self.uid, self.gid, self.cutoff = uid, gid, cutoff
        self.phase = 0
        require(type(cutoff) in (int, float) and isfinite(cutoff) and monotonic() < cutoff,
                "protected scope expired")
        with ExitStack() as opened:
            root = staging._open_node(opened, None, "/", uid, gid, directory=True)
            chain = [root]
            staging._extend(opened, chain, staging.CHECKOUT_ANCHOR.parts[1:], uid, gid)
            self.anchor = chain[-1]
            staging._verify_borrowed(self.anchor, anchor_fd)
            staging._extend(opened, chain, (reservation.name,), uid, gid)
            self.reservation = chain[-1]
            staging._verify_borrowed(self.reservation, reservation_fd)
            staging._extend(opened, chain, ("fixtures", ARM), uid, gid)
            self.work = chain[-1]
            staging._extend(opened, chain, ("checkout",), uid, gid)
            self.checkout = chain[-1]
            self.chain = tuple(chain)
            self.state = []
            for parts in (("home",), ("tmp",), ("state", "state")):
                path = [self.work]
                staging._extend(opened, path, parts, uid, gid, delegated=True)
                self.state.extend(path[1:])
            self.db_parent = self.state[-1]
            owned = opened.pop_all()
        stack.callback(owned.close)

    def _fixture_path(self, stack, parts):
        nodes = [self.checkout]
        staging._extend(stack, nodes, parts, self.uid, self.gid)
        require(all(node.mount == self.checkout.mount for node in nodes), "fixture path changed mounts")
        return nodes

    def _read(self, name):
        *parts, leaf = name.split("/")
        with ExitStack() as opened:
            nodes = self._fixture_path(opened, tuple(parts))
            raw = _read_file(nodes[-1].fd, leaf, self.checkout.mount)
            staging._checkpoint(nodes, self.uid, self.gid)
            return raw

    def _names(self, name):
        with ExitStack() as opened:
            nodes = self._fixture_path(opened, tuple(name.split("/")) if name else ())
            result = _names(nodes[-1].fd)
            staging._checkpoint(nodes, self.uid, self.gid)
            return result

    def _check_paths(self, phase):
        staging._checkpoint(self.chain + tuple(self.state), self.uid, self.gid)
        staging._verify_borrowed(self.anchor, self.anchor_fd)
        staging._verify_borrowed(self.reservation, self.reservation_fd)
        start = self.chain.index(self.anchor)
        require(all(node.mount == self.anchor.mount for node in self.chain[start:] + tuple(self.state)),
                "fixture or workstate crossed reservation mount")
        for node in self.state:
            info = os.fstat(node.fd)
            require((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (self.uid, self.gid, 0o700),
                    "worker HOME, TMP or state permissions differ")
        if phase == PHASES[0]:
            require(not _names(self.db_parent.fd), "reserved index state directory is not empty")
        else:
            db = os.stat("ledger.db", dir_fd=self.db_parent.fd, follow_symlinks=False)
            require(stat.S_ISREG(db.st_mode) and db.st_nlink == 1 and db.st_size > 0
                    and (db.st_uid, db.st_gid) == (self.uid, self.gid), "produced index name is not the worker file")

    def _check_scope(self, phase):
        seen = self.observe_launch(phase)
        require(_valid_launch(seen, self.expected.source_sha, self.expected.source_tree)
                and seen == self.expected
                and _live_manager() == (seen.boot_id, seen.invocation_id, seen.main_pid),
                "protected provider or live manager identity changed")
        self._check_paths(phase)
        _verify_fixture(self._read, self._names)
        self._check_paths(phase)
        require(monotonic() < self.cutoff, "fixture scope checkpoint expired")

    def __call__(self, arm, phase):
        try:
            require(self.phase is not None and self.phase < len(PHASES)
                    and arm == ARM and phase == PHASES[self.phase]
                    and monotonic() < self.cutoff, "invalid fixture scope checkpoint")
            self._check_scope(phase)
            self.phase += 1
            return True
        except BaseException:
            self.phase = None
            raise

    def verify_settled_scope(self):
        """Recheck issuer scope during result readback after a successful after-index check."""
        try:
            require(self.phase == len(PHASES) and monotonic() < self.cutoff,
                    "settled fixture scope unavailable")
            self._check_scope(PHASES[-1])
            return True
        except BaseException:
            self.phase = None
            raise
