"""``verify_chain``: every way to tamper with the log shows up."""

import pytest

from acc.audit.log import entry_hash
from acc.audit.verify import Anchor, verify_chain
from acc.events import Event

from .audit_helpers import tamper


def fill(log, n=5):
    return [
        log.record(
            Event(
                kind="transition",
                actor="human:alice",
                change_id="CHG-0001",
                detail={"to_state": "approved", "n": i},
            )
        )
        for i in range(n)
    ]


def test_empty_log_verifies(audit):
    result = verify_chain(audit)
    assert result.ok and result.count == 0


def test_intact_chain_verifies(audit):
    entries = fill(audit)
    result = verify_chain(audit)
    assert result.ok
    assert (result.count, result.head_seq, result.head_hash) == (5, 5, entries[-1].hash)
    assert result.warnings == []


def test_a_hand_edited_row_is_caught(audit):
    fill(audit)
    tamper(audit.path, "UPDATE entries SET actor = 'human:mallory' WHERE seq = 3")
    result = verify_chain(audit)
    assert not result.ok
    assert [p.seq for p in result.problems] == [3]
    assert "edited after it was written" in str(result.first_problem)


def test_an_edited_detail_is_caught(audit):
    fill(audit)
    tamper(
        audit.path, """UPDATE entries SET detail = '{"n":2,"to_state":"rejected"}' WHERE seq = 3"""
    )
    assert [p.seq for p in verify_chain(audit).problems] == [3]


def test_detail_that_is_not_json_is_caught(audit):
    fill(audit)
    tamper(audit.path, "UPDATE entries SET detail = 'not json' WHERE seq = 2")
    assert "not valid JSON" in str(verify_chain(audit).first_problem)


def test_a_deleted_row_is_caught(audit):
    fill(audit)
    tamper(audit.path, "DELETE FROM entries WHERE seq = 2")
    messages = [str(p) for p in verify_chain(audit).problems]
    assert any("entries are missing" in m for m in messages)
    assert any("does not link" in m for m in messages)


def test_swapped_rows_are_caught(audit):
    fill(audit, 3)
    tamper(audit.path, "UPDATE entries SET seq = 99 WHERE seq = 2")
    tamper(audit.path, "UPDATE entries SET seq = 2 WHERE seq = 3")
    tamper(audit.path, "UPDATE entries SET seq = 3 WHERE seq = 99")
    assert not verify_chain(audit).ok


def test_removed_triggers_give_a_warning(audit):
    fill(audit, 1)
    tamper(audit.path, "SELECT 1")  # drops both triggers and changes nothing else
    result = verify_chain(audit)
    assert result.ok
    assert "append-only triggers were removed" in result.warnings[0]


def rewrite_from(audit, seq):
    """Edit an entry and recompute every hash after it, the way a careful forger would."""
    entries = list(audit.entries())
    prev = entries[seq - 2].hash if seq > 1 else entries[0].prev_hash
    for entry in entries[seq - 1 :]:
        actor = "human:mallory" if entry.seq == seq else entry.actor
        digest = entry_hash(
            seq=entry.seq,
            at=entry.at,
            kind=entry.kind,
            actor=actor,
            change_id=entry.change_id,
            detail=entry.detail,
            prev_hash=prev,
        )
        tamper(
            audit.path,
            "UPDATE entries SET actor = ?, prev_hash = ?, hash = ? WHERE seq = ?",
            (actor, prev, digest, entry.seq),
        )
        prev = digest


def test_an_anchor_catches_a_rewritten_chain(audit):
    entries = fill(audit)
    anchor = Anchor(5, entries[-1].hash[:16])
    rewrite_from(audit, 3)
    assert verify_chain(audit).ok  # the chain alone cannot see a full rewrite
    result = verify_chain(audit, anchor=anchor)
    assert "the log was rewritten" in str(result.first_problem)


def test_an_anchor_catches_a_cut_log(audit):
    entries = fill(audit)
    tamper(audit.path, "DELETE FROM entries WHERE seq >= 4")
    assert verify_chain(audit).ok
    result = verify_chain(audit, anchor=Anchor(5, entries[-1].hash))
    assert "the anchored entry is gone" in str(result.first_problem)


def test_an_anchor_that_still_holds_passes(audit):
    entries = fill(audit)
    fill(audit, 2)
    assert verify_chain(audit, anchor=Anchor(5, entries[-1].hash[:12])).ok


def test_anchor_parse():
    assert Anchor.parse("42:3F9A1C2E7B4D") == Anchor(42, "3f9a1c2e7b4d")
    for bad in ["42", "x:3f9a1c2e7b4d", "42:3f9a", ":3f9a1c2e7b4d"]:
        with pytest.raises(ValueError, match="anchor looks like"):
            Anchor.parse(bad)
