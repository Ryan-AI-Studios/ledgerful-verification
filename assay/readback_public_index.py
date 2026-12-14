"""Read the two pinned fixture functions from held v0.2.20 ledger.db bytes."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
import sqlite3
from time import monotonic
from typing import Callable

SOURCE_HEAD = "ad3d1c7c0a0c1ce692cbc6abde7e05892ff044c7"
SOURCE_TREE = "a09e2f52e50dfe8ae57edd685fcd3993d0ed478d"
SOURCE_FILES = (
    ("src/lib.rs", "da3f787db2099cfca5b0d6628779a7b00826e5214e7df76f2f7a756b8664e6fa"),
    ("src/operations.rs", "e6237a9f5bab046eb1c492553980e415f958488545ca075f9b970be15a5478f1"),
)
EXPECTED_SYMBOLS = (
    ("src/lib.rs", "public_root"),
    ("src/operations.rs", "increment"),
)
MAX_LEDGER_DB_BYTES = 16 * 1024 * 1024
MIN_LEDGER_DB_BYTES = 512
MAX_CELL_BYTES = 256 * 1024
MAX_SCHEMA_OBJECTS = 512
MAX_COLUMNS = 256
MAX_SQL_SECONDS = 5
RELEASE_USER_VERSION = 63
_LOWER_HEX_64 = re.compile(r"[0-9a-f]{64}\Z")


class ReadbackError(ValueError):
    """The held database bytes do not prove the pinned fixture rows."""


@dataclass(frozen=True)
class CheckpointEvidence:
    source_head: str
    source_tree: str
    source_files: tuple[tuple[str, str], ...]
    source_content_hashes: tuple[tuple[str, str], ...]
    ledger_db_bytes: int
    ledger_db_sha256: str


@dataclass(frozen=True)
class SymbolIdentity:
    file_path: str
    qualified_name: str
    symbol_name: str
    symbol_kind: str


@dataclass(frozen=True)
class FixtureReadback:
    expected_source_head: str
    expected_source_tree: str
    indexed_head: str
    ledger_db_bytes: int
    ledger_db_sha256: str
    source_content_hashes: tuple[tuple[str, str], ...]
    symbols: tuple[SymbolIdentity, ...]
    wal_header_normalized: bool


Checkpoint = Callable[[str, CheckpointEvidence], object]


def _checkpoint(callback: Checkpoint, phase: str, evidence: CheckpointEvidence) -> None:
    try:
        accepted = callback(phase, evidence)
    except Exception as exc:
        raise ReadbackError(f"protected checkpoint {phase} raised") from exc
    if accepted is not True:
        raise ReadbackError(f"protected checkpoint {phase} was not affirmatively accepted")


def _deserialize_image(raw: bytes) -> tuple[bytes, bool]:
    if type(raw) is not bytes or not MIN_LEDGER_DB_BYTES <= len(raw) <= MAX_LEDGER_DB_BYTES:
        raise ReadbackError("ledger.db image is outside the supported byte bound")
    if raw[:16] != b"SQLite format 3\x00":
        raise ReadbackError("ledger.db image has no SQLite header")
    page_size = int.from_bytes(raw[16:18], "big")
    if page_size == 1:
        page_size = 65536
    if not 512 <= page_size <= 65536 or page_size & (page_size - 1):
        raise ReadbackError("ledger.db image has an invalid SQLite page size")
    page_count = int.from_bytes(raw[28:32], "big")
    if raw[24:28] != raw[92:96] or page_count * page_size != len(raw):
        raise ReadbackError("SQLite header does not frame the supplied main image")
    if raw[18:20] == b"\x01\x01":
        return raw, False
    if raw[18:20] == b"\x02\x02":
        # SQLite deserialize cannot directly open a WAL-marked main image.
        # The caller must prove the writer is closed and all sidecars absent.
        # Normalize only the format bytes on a private copy; hash raw separately.
        image = raw[:18] + b"\x01\x01" + raw[20:]
        if len(image) != len(raw) or image[:18] != raw[:18] or image[20:] != raw[20:]:
            raise ReadbackError("WAL header normalization changed bytes outside its marker")
        return image, True
    raise ReadbackError("SQLite header has unsupported write/read versions")


def _required_columns(conn: sqlite3.Connection, table: str, required: set[str]) -> None:
    columns = conn.execute("PRAGMA main.table_list").fetchmany(MAX_SCHEMA_OBJECTS + 1)
    if len(columns) > MAX_SCHEMA_OBJECTS:
        raise ReadbackError("SQLite schema object count exceeds its bound")
    ordinary = {row[1] for row in columns if row[0] == "main" and row[2] == "table"}
    if table not in ordinary:
        raise ReadbackError(f"required ordinary SQLite table is missing: {table}")
    details = conn.execute(f"PRAGMA main.table_xinfo({table})").fetchmany(MAX_COLUMNS + 1)
    if len(details) > MAX_COLUMNS or any(row[6] != 0 for row in details):
        raise ReadbackError(f"SQLite table has excess or generated columns: {table}")
    columns = {row[1] for row in details}
    if not required <= columns:
        raise ReadbackError(f"required SQLite columns are missing from {table}")


def _check_deadline(deadline: float) -> None:
    if monotonic() >= deadline:
        raise ReadbackError("SQLite read exceeded its time bound")


def _read_symbols(
    db_bytes: bytes,
    source_content_hashes: tuple[tuple[str, str], ...],
) -> tuple[str, tuple[SymbolIdentity, ...]]:
    deadline = monotonic() + MAX_SQL_SECONDS
    conn = sqlite3.connect(":memory:")
    try:
        conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_CELL_BYTES)
        conn.set_progress_handler(lambda: int(monotonic() >= deadline), 1000)
        conn.deserialize(db_bytes)
        _check_deadline(deadline)
        conn.execute("PRAGMA query_only = ON")
        conn.execute("PRAGMA trusted_schema = OFF")
        conn.execute("PRAGMA temp_store = MEMORY")
        if conn.execute("PRAGMA query_only").fetchone() != (1,):
            raise ReadbackError("SQLite query-only mode is unavailable")
        if conn.execute("PRAGMA trusted_schema").fetchone() != (0,):
            raise ReadbackError("SQLite trusted-schema control is unavailable")
        if conn.execute("PRAGMA main.user_version").fetchone() != (RELEASE_USER_VERSION,):
            raise ReadbackError("ledger.db migration version does not match v0.2.20")
        _required_columns(
            conn, "project_files", {"id", "file_path", "content_hash", "language", "parse_status"}
        )
        _required_columns(
            conn,
            "project_symbols",
            {"file_id", "qualified_name", "symbol_name", "symbol_kind"},
        )
        _required_columns(conn, "index_metadata", {"key", "value"})
        if conn.execute("PRAGMA main.integrity_check").fetchmany(2) != [("ok",)]:
            raise ReadbackError("ledger.db integrity check failed")
        head_rows = conn.execute(
            "SELECT key, value FROM main.index_metadata "
            "WHERE key COLLATE NOCASE = 'head_hash'"
        ).fetchmany(2)
        if head_rows != [("head_hash", SOURCE_HEAD)]:
            raise ReadbackError("ledger.db HEAD is missing, stale or ambiguous")
        indexed_head = head_rows[0][1]
        found: list[SymbolIdentity] = []
        expected_hashes = dict(source_content_hashes)
        for file_path, symbol_name in EXPECTED_SYMBOLS:
            file_rows = conn.execute(
                "SELECT id, file_path, content_hash, language, parse_status "
                "FROM main.project_files WHERE file_path COLLATE BINARY = ?",
                (file_path,),
            ).fetchmany(2)
            if len(file_rows) != 1 or type(file_rows[0][0]) is not int:
                raise ReadbackError(f"fixture file path is missing or ambiguous: {file_path}")
            if file_rows[0][1] != file_path:
                raise ReadbackError(f"fixture file path differs exactly: {file_path}")
            if file_rows[0][2] != expected_hashes[file_path]:
                raise ReadbackError(f"fixture source content hash is stale: {file_path}")
            if file_rows[0][3] != "Rust" or file_rows[0][4] != "OK":
                raise ReadbackError(f"fixture file is not successfully indexed Rust: {file_path}")
            symbol_rows = conn.execute(
                "SELECT qualified_name, symbol_name, symbol_kind "
                "FROM main.project_symbols WHERE file_id = ? "
                "AND qualified_name COLLATE BINARY = ? AND symbol_kind COLLATE BINARY = ?",
                (file_rows[0][0], symbol_name, "Function"),
            ).fetchmany(2)
            expected = [(symbol_name, symbol_name, "Function")]
            if symbol_rows != expected:
                raise ReadbackError(f"fixture function row is missing or stale: {file_path}:{symbol_name}")
            found.append(SymbolIdentity(file_path, *symbol_rows[0]))
        _check_deadline(deadline)
        return indexed_head, tuple(found)
    except sqlite3.Error as exc:
        if monotonic() >= deadline:
            raise ReadbackError("SQLite read exceeded its time bound") from exc
        raise
    finally:
        conn.close()


def read_public_index_snapshot(
    db_bytes: bytes,
    attested_sha256: str,
    source_content_hashes: tuple[tuple[str, str], ...],
    protected_checkpoint: Checkpoint,
) -> FixtureReadback:
    """Read exact held ledger.db bytes without reopening any pathname.

    The caller must authenticate the SHA-256 receipt and per-file BLAKE3
    content hashes and, for both checkpoint calls, prove the lease's protection
    plus the unchanged pinned source HEAD, tree, and source-file SHA-256 values.
    It must also prove the writer is closed, the main image is checkpointed, and
    no ``-wal``, ``-shm``, or ``-journal`` sidecar remains.
    """
    if type(db_bytes) is not bytes:
        raise ReadbackError("ledger.db input must be the exact held bytes object")
    if not MIN_LEDGER_DB_BYTES <= len(db_bytes) <= MAX_LEDGER_DB_BYTES:
        raise ReadbackError("ledger.db byte length is outside the supported bound")
    if type(attested_sha256) is not str or _LOWER_HEX_64.fullmatch(attested_sha256) is None:
        raise ReadbackError("an attested lowercase SHA-256 is required")
    digest = hashlib.sha256(db_bytes).hexdigest()
    if digest != attested_sha256:
        raise ReadbackError("held ledger.db bytes do not match the attested SHA-256")
    expected_paths = tuple(path for path, _ in EXPECTED_SYMBOLS)
    if type(source_content_hashes) is not tuple or len(source_content_hashes) != len(expected_paths):
        raise ReadbackError("source BLAKE3 content hashes must match the fixed paths")
    if any(type(entry) is not tuple or len(entry) != 2 for entry in source_content_hashes):
        raise ReadbackError("source BLAKE3 content hashes must match the fixed paths")
    if tuple(entry[0] for entry in source_content_hashes) != expected_paths or any(
        type(entry[1]) is not str or _LOWER_HEX_64.fullmatch(entry[1]) is None
        for entry in source_content_hashes
    ):
        raise ReadbackError("source BLAKE3 content hashes must match the fixed paths")
    if not callable(protected_checkpoint):
        raise ReadbackError("a protected checkpoint callback is required")

    evidence = CheckpointEvidence(
        SOURCE_HEAD, SOURCE_TREE, SOURCE_FILES, source_content_hashes, len(db_bytes), digest
    )
    _checkpoint(protected_checkpoint, "before", evidence)

    result: tuple[str, tuple[SymbolIdentity, ...]] | None = None
    wal_header_normalized = False
    failure: Exception | None = None
    try:
        if not hasattr(sqlite3.Connection, "deserialize"):
            raise ReadbackError("SQLite in-memory deserialization is unavailable")
        image, wal_header_normalized = _deserialize_image(db_bytes)
        result = _read_symbols(image, source_content_hashes)
    except Exception as exc:
        failure = exc

    checkpoint_failure: Exception | None = None
    try:
        _checkpoint(protected_checkpoint, "after", evidence)
    except Exception as exc:
        checkpoint_failure = exc

    if checkpoint_failure is not None:
        raise ReadbackError("post-read protected checkpoint failed") from checkpoint_failure
    if failure is not None:
        if isinstance(failure, ReadbackError):
            raise failure
        raise ReadbackError("held SQLite bytes could not be read safely") from failure
    if result is None:
        raise ReadbackError("fixture symbols were not read")
    return FixtureReadback(
        SOURCE_HEAD, SOURCE_TREE, result[0], len(db_bytes), digest,
        source_content_hashes, result[1], wal_header_normalized,
    )
