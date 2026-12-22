"""The audit log: append-only rows, each hash-chained to the one before."""

import io
import json
import multiprocessing
import sqlite3

import pytest

from acc.audit.log import GENESIS_HASH, AuditError, AuditLog, entry_hash
from acc.audit.verify import verify_chain
from acc.events import Event


def fill(log, n=3, change_id="CHG-0001"):
    return [
        log.record(
            Event(
                kind="transition",
                actor="human:alice",
                change_id=change_id,
                detail={"to_state": "approved", "n": i},
            )
        )
        for i in range(n)
    ]


def test_entries_are_numbered_and_chained(audit):
    first, second, third = fill(audit)
    assert [first.seq, second.seq, third.seq] == [1, 2, 3]
    assert first.prev_hash == GENESIS_HASH
    assert second.prev_hash == first.hash
    assert third.prev_hash == second.hash


def test_hash_covers_every_field(audit):
    (entry,) = fill(audit, 1)
    assert entry.hash == entry_hash(
        seq=entry.seq,
        at=entry.at,
        kind=entry.kind,
        actor=entry.actor,
        change_id=entry.change_id,
        detail=entry.detail,
        prev_hash=entry.prev_hash,
    )
    changed = entry_hash(
        seq=entry.seq,
        at=entry.at,
        kind=entry.kind,
        actor="human:mallory",
        change_id=entry.change_id,
        detail=entry.detail,
        prev_hash=entry.prev_hash,
    )
    assert changed != entry.hash


def test_detail_key_order_does_not_change_the_hash():
    common = dict(seq=1, at="t", kind="k", actor="a", change_id=None, prev_hash=GENESIS_HASH)
    assert entry_hash(detail={"a": 1, "b": 2}, **common) == entry_hash(
        detail={"b": 2, "a": 1}, **common
    )


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE entries SET actor = 'human:mallory' WHERE seq = 1",
        "DELETE FROM entries WHERE seq = 1",
    ],
    ids=["update", "delete"],
)
def test_rows_cannot_be_changed_through_sqlite(audit, sql):
    fill(audit, 2)
    conn = sqlite3.connect(audit.path)
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        conn.execute(sql)
    conn.close()
    assert len(list(audit.entries())) == 2


def test_entries_can_be_read_per_change(audit):
    fill(audit, 2, change_id="CHG-0001")
    fill(audit, 1, change_id="CHG-0002")
    assert [e.seq for e in audit.entries("CHG-0002")] == [3]
    assert len(list(audit.entries())) == 3
    assert audit.head().seq == 3


def test_empty_log_has_no_head(audit):
    assert audit.head() is None
    assert list(audit.entries()) == []


def test_reopening_keeps_the_chain(audit):
    fill(audit, 2)
    again = AuditLog(audit.path)
    entry = again.record(Event(kind="tool_call", actor="agent:x"))
    assert entry.seq == 3
    assert verify_chain(again).ok


def test_export_jsonl_writes_one_entry_per_line(audit):
    written = fill(audit, 3)
    out = io.StringIO()
    assert audit.export_jsonl(out) == 3
    lines = [json.loads(line) for line in out.getvalue().splitlines()]
    assert [line["hash"] for line in lines] == [e.hash for e in written]
    assert lines[0]["detail"] == {"n": 0, "to_state": "approved"}
    assert lines[1]["prev_hash"] == lines[0]["hash"]


def test_find_transition_needs_every_detail_to_match(audit):
    audit.record(
        Event(
            kind="transition",
            actor="human:alice",
            change_id="CHG-0001",
            detail={"to_state": "approved", "diff_hash": "abc", "created_at": "t1"},
        )
    )
    match = dict(to_state="approved", actor="human:alice", diff_hash="abc", created_at="t1")
    assert audit.find_transition("CHG-0001", **match) is not None
    for key, value in [
        ("actor", "human:bob"),
        ("diff_hash", "abd"),
        ("created_at", "t2"),
        ("to_state", "rejected"),
    ]:
        assert audit.find_transition("CHG-0001", **{**match, key: value}) is None
    assert audit.find_transition("CHG-0002", **match) is None


def test_a_newer_schema_is_refused(audit):
    conn = sqlite3.connect(audit.path)
    conn.execute("PRAGMA user_version = 99")
    conn.close()
    with pytest.raises(AuditError, match="schema version 99"):
        AuditLog(audit.path)


def _append_many(path, worker, n):
    log = AuditLog(path)
    for i in range(n):
        log.record(Event(kind="tool_call", actor=f"agent:w{worker}", detail={"i": i}))


def test_two_processes_writing_at_once_keep_one_chain(audit):
    # The MCP server and the acc CLI are separate processes writing the same file.
    ctx = multiprocessing.get_context("spawn")
    workers = [ctx.Process(target=_append_many, args=(audit.path, w, 25)) for w in range(4)]
    for p in workers:
        p.start()
    for p in workers:
        p.join(timeout=60)
        assert p.exitcode == 0
    result = verify_chain(audit)
    assert result.ok, result.problems
    assert result.count == 100
