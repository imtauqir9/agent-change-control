"""The change request and its life cycle.

Every change moves through a fixed set of states::

    proposed -> checked -> auto_approved ----------------> executing -> verified
                        -> pending_approval -> approved -> executing -> rolled_back
                                            -> rejected
    proposed -> blocked   (a failed pre-check)

Only the moves in ``TRANSITIONS`` are allowed. ``rejected``, ``blocked``,
``verified`` and ``rolled_back`` are final.

``diff_hash`` is the SHA-256 of the diff's canonical JSON. An ``Approval`` records
that hash at the moment a human (or a standard-change policy) approved the change,
so a diff edited after approval no longer matches and the gate refuses it.
"""

from __future__ import annotations

import copy
import hashlib
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from acc.adapters.base import Diff, canonical_json

CHANGE_ID = re.compile(r"^CHG-\d{4,}$")


class ChangeState(StrEnum):
    PROPOSED = "proposed"
    CHECKED = "checked"
    AUTO_APPROVED = "auto_approved"
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTING = "executing"
    VERIFIED = "verified"
    ROLLED_BACK = "rolled_back"
    BLOCKED = "blocked"


class RiskClass(StrEnum):
    STANDARD = "standard"  # approved by policy alone
    NORMAL = "normal"  # needs a human
    BLOCKED = "blocked"  # never runs


TRANSITIONS: dict[ChangeState, frozenset[ChangeState]] = {
    ChangeState.PROPOSED: frozenset({ChangeState.CHECKED, ChangeState.BLOCKED}),
    ChangeState.CHECKED: frozenset({ChangeState.AUTO_APPROVED, ChangeState.PENDING_APPROVAL}),
    ChangeState.AUTO_APPROVED: frozenset({ChangeState.EXECUTING}),
    ChangeState.PENDING_APPROVAL: frozenset({ChangeState.APPROVED, ChangeState.REJECTED}),
    ChangeState.APPROVED: frozenset({ChangeState.EXECUTING}),
    ChangeState.EXECUTING: frozenset({ChangeState.VERIFIED, ChangeState.ROLLED_BACK}),
    ChangeState.REJECTED: frozenset(),
    ChangeState.VERIFIED: frozenset(),
    ChangeState.ROLLED_BACK: frozenset(),
    ChangeState.BLOCKED: frozenset(),
}

TERMINAL_STATES = frozenset(state for state, nexts in TRANSITIONS.items() if not nexts)

# A state that can only be entered when the change carries a given risk class.
_REQUIRED_RISK: dict[ChangeState, RiskClass] = {
    ChangeState.AUTO_APPROVED: RiskClass.STANDARD,
    ChangeState.PENDING_APPROVAL: RiskClass.NORMAL,
}


class InvalidTransition(Exception):
    """Raised when a change is moved to a state it is not allowed to reach."""


def compute_diff_hash(diff: Diff) -> str:
    """SHA-256 hex digest of a diff. Key order and whitespace do not change it."""
    return hashlib.sha256(canonical_json(diff).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Transition:
    """One recorded move between states."""

    from_state: ChangeState
    to_state: ChangeState
    actor: str
    at: datetime
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "from_state": self.from_state.value,
            "to_state": self.to_state.value,
            "actor": self.actor,
            "at": self.at.isoformat(),
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Transition:
        return cls(
            from_state=ChangeState(data["from_state"]),
            to_state=ChangeState(data["to_state"]),
            actor=data["actor"],
            at=datetime.fromisoformat(data["at"]),
            reason=data.get("reason", ""),
        )


@dataclass(frozen=True)
class Approval:
    """Who approved a change, when, and the exact diff hash they approved."""

    diff_hash: str
    actor: str
    at: datetime
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "diff_hash": self.diff_hash,
            "actor": self.actor,
            "at": self.at.isoformat(),
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Approval:
        return cls(
            diff_hash=data["diff_hash"],
            actor=data["actor"],
            at=datetime.fromisoformat(data["at"]),
            reason=data.get("reason", ""),
        )


@dataclass
class ChangeRequest:
    """A proposed change: why, what exactly, and how to undo it."""

    id: str
    intent: str
    diff: Diff
    rollback_plan: str
    risk_class: RiskClass | None = None
    state: ChangeState = ChangeState.PROPOSED
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    history: list[Transition] = field(default_factory=list)
    proposed_by: str = ""
    findings: list[str] = field(default_factory=list)
    approval: Approval | None = None
    snapshot_id: str | None = None  # the config taken just before execution

    def __post_init__(self) -> None:
        if not CHANGE_ID.match(self.id):
            raise ValueError(f"change id must look like CHG-0001, got {self.id!r}")
        if not self.intent.strip():
            raise ValueError("intent must not be empty")
        if not self.rollback_plan.strip():
            raise ValueError("rollback_plan must not be empty")
        if not isinstance(self.diff, list) or not self.diff:
            raise ValueError("diff must be a non-empty list of operations")
        self.diff = copy.deepcopy(self.diff)
        self.state = ChangeState(self.state)
        if self.risk_class is not None:
            self.risk_class = RiskClass(self.risk_class)

    @property
    def diff_hash(self) -> str:
        return compute_diff_hash(self.diff)

    @property
    def is_terminal(self) -> bool:
        return self.state in TERMINAL_STATES

    def can_transition(self, to_state: ChangeState | str) -> bool:
        target = ChangeState(to_state)
        if target not in TRANSITIONS[self.state]:
            return False
        if target is ChangeState.CHECKED:
            return self.risk_class in {RiskClass.STANDARD, RiskClass.NORMAL}
        required = _REQUIRED_RISK.get(target)
        return required is None or self.risk_class is required

    def transition(
        self, to_state: ChangeState | str, *, actor: str, reason: str = ""
    ) -> Transition:
        """Move to ``to_state`` if allowed, record who did it, and return the record."""
        target = ChangeState(to_state)
        if not actor.strip():
            raise ValueError("actor must not be empty")
        if not self.can_transition(target):
            raise InvalidTransition(self._why_not(target))
        record = Transition(
            from_state=self.state,
            to_state=target,
            actor=actor,
            at=datetime.now(UTC),
            reason=reason,
        )
        self.state = target
        self.history.append(record)
        return record

    def _why_not(self, target: ChangeState) -> str:
        if target not in TRANSITIONS[self.state]:
            allowed = ", ".join(sorted(s.value for s in TRANSITIONS[self.state])) or "none"
            return (
                f"{self.id}: cannot move from {self.state.value} to {target.value} "
                f"(allowed: {allowed})"
            )
        risk = self.risk_class.value if self.risk_class else "unset"
        if target is ChangeState.CHECKED:
            return f"{self.id}: needs a standard or normal risk class to pass checks, has {risk}"
        return (
            f"{self.id}: {target.value} needs risk class {_REQUIRED_RISK[target].value}, has {risk}"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "intent": self.intent,
            "diff": copy.deepcopy(self.diff),
            "diff_hash": self.diff_hash,
            "rollback_plan": self.rollback_plan,
            "risk_class": self.risk_class.value if self.risk_class else None,
            "state": self.state.value,
            "created_at": self.created_at.isoformat(),
            "history": [t.to_dict() for t in self.history],
            "proposed_by": self.proposed_by,
            "findings": list(self.findings),
            "approval": self.approval.to_dict() if self.approval else None,
            "snapshot_id": self.snapshot_id,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ChangeRequest:
        change = cls(
            id=data["id"],
            intent=data["intent"],
            diff=data["diff"],
            rollback_plan=data["rollback_plan"],
            risk_class=RiskClass(data["risk_class"]) if data.get("risk_class") else None,
            state=ChangeState(data["state"]),
            created_at=datetime.fromisoformat(data["created_at"]),
            history=[Transition.from_dict(t) for t in data.get("history", [])],
            proposed_by=data.get("proposed_by", ""),
            findings=list(data.get("findings", [])),
            approval=Approval.from_dict(data["approval"]) if data.get("approval") else None,
            snapshot_id=data.get("snapshot_id"),
        )
        stored = data.get("diff_hash")
        if stored is not None and stored != change.diff_hash:
            raise ValueError(f"{change.id}: stored diff_hash does not match its diff")
        return change
