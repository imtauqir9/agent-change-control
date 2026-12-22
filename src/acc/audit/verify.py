"""``acc audit verify``: walk the chain and report every place it breaks.

For each entry, in order, it checks that:

1. the sequence numbers run 1, 2, 3 ... with no gap (a deleted row leaves one),
2. ``prev_hash`` is the hash of the entry before it (a reordered or inserted row
   breaks this),
3. ``hash`` is what the entry's own contents hash to (an edited row breaks this).

A chain can also be rewritten from an edited row onward, with every later hash
recomputed, or cut short at the end. The chain alone cannot show that, so
``verify`` takes an optional anchor: a ``seq`` and ``hash`` you noted earlier
(``acc audit verify`` prints the head every time). If the anchored entry is gone
or its hash changed, the log was rewritten.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from acc.audit.log import APPEND_ONLY_TRIGGERS, GENESIS_HASH, AuditLog, entry_hash


@dataclass(frozen=True)
class Anchor:
    """An entry you saw earlier and expect to still be there, unchanged."""

    seq: int
    hash: str

    @classmethod
    def parse(cls, text: str) -> Anchor:
        """Read ``SEQ:HASH``, where HASH may be a prefix of 12 or more characters."""
        seq_text, sep, digest = text.partition(":")
        if not sep or not seq_text.isdigit() or len(digest) < 12:
            raise ValueError("an anchor looks like 42:3f9a1c2e7b4d (seq, then 12+ hash characters)")
        return cls(int(seq_text), digest.lower())


@dataclass(frozen=True)
class Problem:
    seq: int
    message: str

    def __str__(self) -> str:
        return f"entry {self.seq}: {self.message}"


@dataclass
class VerifyResult:
    count: int = 0
    head_seq: int = 0
    head_hash: str = GENESIS_HASH
    problems: list[Problem] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems

    @property
    def first_problem(self) -> Problem | None:
        return self.problems[0] if self.problems else None


def verify_chain(log: AuditLog, anchor: Anchor | None = None) -> VerifyResult:
    """Check every entry of ``log``. Nothing is changed."""
    result = VerifyResult()
    prev_hash = GENESIS_HASH
    expected_seq = 1
    anchor_seen = False

    for entry in log.entries():
        result.count += 1
        if entry.seq != expected_seq:
            result.problems.append(
                Problem(entry.seq, f"expected entry {expected_seq} here, so entries are missing")
            )
        if entry.prev_hash != prev_hash:
            result.problems.append(
                Problem(entry.seq, "does not link to the entry before it (rows removed or moved)")
            )
        try:
            detail = json.loads(entry.detail_json)
        except json.JSONDecodeError:
            result.problems.append(Problem(entry.seq, "detail is not valid JSON"))
        else:
            recomputed = entry_hash(
                seq=entry.seq,
                at=entry.at,
                kind=entry.kind,
                actor=entry.actor,
                change_id=entry.change_id,
                detail=detail,
                prev_hash=entry.prev_hash,
            )
            if recomputed != entry.hash:
                result.problems.append(
                    Problem(
                        entry.seq, "contents do not match its hash (edited after it was written)"
                    )
                )
        if anchor is not None and entry.seq == anchor.seq:
            anchor_seen = True
            if not entry.hash.startswith(anchor.hash):
                result.problems.append(
                    Problem(entry.seq, "hash is not the one you anchored (the log was rewritten)")
                )
        prev_hash = entry.hash
        expected_seq = entry.seq + 1
        result.head_seq, result.head_hash = entry.seq, entry.hash

    if anchor is not None and not anchor_seen:
        result.problems.append(
            Problem(anchor.seq, "the anchored entry is gone (the log was cut short or rewritten)")
        )
    missing = APPEND_ONLY_TRIGGERS - log.triggers()
    if missing:
        result.warnings.append("append-only triggers were removed: " + ", ".join(sorted(missing)))
    return result
