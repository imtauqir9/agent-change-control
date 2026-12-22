"""The interface every device adapter implements.

The change-control server only ever touches a device through these four calls:
take a snapshot, apply a diff, read the config back, and restore a snapshot.
v1 has one adapter (the mock firewall); containerlab and real devices come later.
"""

from __future__ import annotations

import copy
import hashlib
import json
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

Config = dict[str, Any]
"""A device config as plain JSON-compatible data."""

Diff = list[dict[str, Any]]
"""An ordered list of operations, for example ``[{"op": "remove_rule", "rule_id": "R20"}]``."""


class AdapterError(Exception):
    """Raised when a diff cannot be applied or a config cannot be read or restored."""


def canonical_json(data: Any) -> str:
    """Serialize data the same way every time, so equal data gives equal hashes."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def config_hash(config: Config) -> str:
    """Return the SHA-256 hex digest of a config's canonical JSON form."""
    return hashlib.sha256(canonical_json(config).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Snapshot:
    """A point-in-time copy of a device config, used to undo a change."""

    config: Config
    snapshot_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    taken_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def __post_init__(self) -> None:
        # Keep a private copy so later edits to the caller's dict cannot change the snapshot.
        object.__setattr__(self, "config", copy.deepcopy(self.config))

    @property
    def sha256(self) -> str:
        return config_hash(self.config)

    def to_dict(self) -> dict[str, Any]:
        return {
            "snapshot_id": self.snapshot_id,
            "taken_at": self.taken_at.isoformat(),
            "sha256": self.sha256,
            "config": copy.deepcopy(self.config),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Snapshot:
        snapshot = cls(
            config=data["config"],
            snapshot_id=data["snapshot_id"],
            taken_at=datetime.fromisoformat(data["taken_at"]),
        )
        expected = data.get("sha256")
        if expected is not None and expected != snapshot.sha256:
            raise AdapterError(f"snapshot {snapshot.snapshot_id} does not match its hash")
        return snapshot


class DeviceAdapter(ABC):
    """What the change-control server needs from any device."""

    @abstractmethod
    def snapshot(self) -> Snapshot:
        """Capture the current config so it can be restored later."""

    @abstractmethod
    def apply(self, diff: Diff) -> Config:
        """Apply every operation in the diff, or none of them, and return the new config."""

    @abstractmethod
    def read_back(self) -> Config:
        """Read the config as the device has it now, not as the adapter last wrote it."""

    @abstractmethod
    def restore(self, snapshot: Snapshot) -> Config:
        """Put the device back to the snapshot's config and return what was read back."""
