"""The append-only, hash-chained audit log.

Every event the change-control service reports (tool calls, state changes,
refusals, post-check results, rollbacks) becomes one row in a SQLite table::

    seq | at | kind | actor | change_id | detail | prev_hash | hash

``hash`` is the SHA-256 of the row's canonical JSON, and that JSON includes
``prev_hash``, the hash of the row before it. The first row's ``prev_hash`` is 64
zeros. Change one character of any row and its hash no longer matches, which
``acc audit verify`` reports.

SQLite triggers refuse ``UPDATE`` and ``DELETE``, so the code can only ever append.
Someone with direct access to the file can drop the triggers, but the chain still
shows what they changed.

The MCP server and the ``acc`` CLI run as separate processes and both write here.
Each append runs in a ``BEGIN IMMEDIATE`` transaction, so two writers never take
the same sequence number or link to the same previous row.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

from acc.adapters.base import canonical_json
from acc.events import Event

GENESIS_HASH = "0" * 64
SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS entries (
    seq        INTEGER PRIMARY KEY,
    at         TEXT    NOT NULL,
    kind       TEXT    NOT NULL,
    actor      TEXT    NOT NULL,
    change_id  TEXT,
    detail     TEXT    NOT NULL,
    prev_hash  TEXT    NOT NULL,
    hash       TEXT    NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS entries_change_id ON entries (change_id);
CREATE TRIGGER IF NOT EXISTS entries_no_update BEFORE UPDATE ON entries
BEGIN
    SELECT RAISE(ABORT, 'the audit log is append-only');
END;
CREATE TRIGGER IF NOT EXISTS entries_no_delete BEFORE DELETE ON entries
BEGIN
    SELECT RAISE(ABORT, 'the audit log is append-only');
END;
"""

APPEND_ONLY_TRIGGERS = frozenset({"entries_no_update", "entries_no_delete"})


class AuditError(Exception):
    """Raised when the audit log cannot be opened or written."""


def entry_hash(
    *,
    seq: int,
    at: str,
    kind: str,
    actor: str,
    change_id: str | None,
    detail: dict[str, Any],
    prev_hash: str,
) -> str:
    """The SHA-256 that links one entry to the one before it."""
    body = {
        "seq": seq,
        "at": at,
        "kind": kind,
        "actor": actor,
        "change_id": change_id,
        "detail": detail,
        "prev_hash": prev_hash,
    }
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AuditEntry:
    """One row of the audit log, as stored."""

    seq: int
    at: str
    kind: str
    actor: str
    change_id: str | None
    detail_json: str  # exactly as stored, so verify can parse it itself
    prev_hash: str
    hash: str

    @property
    def detail(self) -> dict[str, Any]:
        return json.loads(self.detail_json)

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "at": self.at,
            "kind": self.kind,
            "actor": self.actor,
            "change_id": self.change_id,
            "detail": self.detail,
            "prev_hash": self.prev_hash,
            "hash": self.hash,
        }


class AuditLog:
    """An ``EventSink`` that appends every event to the hash-chained table."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                # Only a new file gets the schema. Re-creating it on every open would quietly
                # put back triggers that someone removed, and verify should report that.
                conn.executescript(_SCHEMA)
                conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            elif version != SCHEMA_VERSION:
                raise AuditError(f"{self.path} has schema version {version}, expected 1")

    def _connect(self) -> _Connection:
        return _Connection(self.path)

    # --- writing ---------------------------------------------------------

    def record(self, event: Event) -> AuditEntry:
        """Append one event, chained to the entry before it, and return the new row."""
        detail_json = canonical_json(event.detail)
        at = event.at.isoformat()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                last = conn.execute(
                    "SELECT seq, hash FROM entries ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                seq, prev_hash = (last[0] + 1, last[1]) if last else (1, GENESIS_HASH)
                digest = entry_hash(
                    seq=seq,
                    at=at,
                    kind=event.kind,
                    actor=event.actor,
                    change_id=event.change_id,
                    detail=json.loads(detail_json),
                    prev_hash=prev_hash,
                )
                conn.execute(
                    "INSERT INTO entries "
                    "(seq, at, kind, actor, change_id, detail, prev_hash, hash) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        seq,
                        at,
                        event.kind,
                        event.actor,
                        event.change_id,
                        detail_json,
                        prev_hash,
                        digest,
                    ),
                )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        return AuditEntry(
            seq, at, event.kind, event.actor, event.change_id, detail_json, prev_hash, digest
        )

    # --- reading ---------------------------------------------------------

    def entries(self, change_id: str | None = None) -> Iterator[AuditEntry]:
        """Every entry in order, or only those about one change."""
        query = "SELECT seq, at, kind, actor, change_id, detail, prev_hash, hash FROM entries"
        params: tuple[Any, ...] = ()
        if change_id is not None:
            query += " WHERE change_id = ?"
            params = (change_id,)
        with self._connect() as conn:
            rows = conn.execute(query + " ORDER BY seq", params).fetchall()
        for row in rows:
            yield AuditEntry(*row)

    def head(self) -> AuditEntry | None:
        """The newest entry, or ``None`` for an empty log."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT seq, at, kind, actor, change_id, detail, prev_hash, hash "
                "FROM entries ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        return AuditEntry(*row) if row else None

    def triggers(self) -> set[str]:
        """The append-only triggers that are still in place."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'entries'"
            ).fetchall()
        return {r[0] for r in rows} & APPEND_ONLY_TRIGGERS

    def find_transition(
        self, change_id: str, *, to_state: str, actor: str, diff_hash: str, created_at: str
    ) -> AuditEntry | None:
        """The logged move of one change into ``to_state`` by ``actor``, for this exact diff."""
        for entry in self.entries(change_id):
            if entry.kind != "transition" or entry.actor != actor:
                continue
            try:
                detail = entry.detail
            except json.JSONDecodeError:
                continue
            if (
                detail.get("to_state") == to_state
                and detail.get("diff_hash") == diff_hash
                and detail.get("created_at") == created_at
            ):
                return entry
        return None

    def export_jsonl(self, out: IO[str]) -> int:
        """Write every entry as one JSON line, oldest first. Returns how many."""
        count = 0
        for entry in self.entries():
            out.write(json.dumps(entry.to_dict(), sort_keys=True, ensure_ascii=False))
            out.write("\n")
            count += 1
        return count


class _Connection:
    """A short-lived SQLite connection that the caller manages transactions on."""

    def __init__(self, path: Path) -> None:
        try:
            self.conn = sqlite3.connect(path, timeout=10, isolation_level=None)
        except sqlite3.Error as exc:  # pragma: no cover - depends on the filesystem
            raise AuditError(f"cannot open audit log {path}: {exc}") from exc

    def __enter__(self) -> sqlite3.Connection:
        return self.conn

    def __exit__(self, *exc: object) -> None:
        self.conn.close()
