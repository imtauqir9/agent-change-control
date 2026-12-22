"""The hook the audit log plugs into.

Every tool call and every state change is reported as an event to an
``EventSink``. M2 ships a sink that drops events and one that keeps them in
memory for tests. The M3 audit log (``acc.audit.log.AuditLog``) is a sink too:
it appends each event to a hash-chained SQLite table. ``ChangeControl`` takes it
as ``audit=``, writes every event there first, and checks approvals against it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol


@dataclass(frozen=True)
class Event:
    """One thing that happened: who did what to which change."""

    kind: str  # for example "tool_call", "transition", "refused"
    actor: str
    change_id: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)
    at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "actor": self.actor,
            "change_id": self.change_id,
            "detail": dict(self.detail),
            "at": self.at.isoformat(),
        }


class EventSink(Protocol):
    def record(self, event: Event) -> None: ...


class NullEventSink:
    """Drops every event. The default when no other sink is given."""

    def record(self, event: Event) -> None:
        return None


class MemoryEventSink:
    """Keeps events in a list, so tests can check what was recorded."""

    def __init__(self) -> None:
        self.events: list[Event] = []

    def record(self, event: Event) -> None:
        self.events.append(event)

    def kinds(self) -> list[str]:
        return [e.kind for e in self.events]
