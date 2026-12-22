"""Where change requests live between the agent's calls and the human's.

The MCP server and the ``acc`` CLI run as separate processes, so they share
changes through a folder on disk::

    <state_dir>/
      changes/CHG-0001.json     one file per change
      snapshots/<id>.json       configs taken just before a change ran
      .lock                     held while a change is read and written

Every write goes to a temp file first and is then swapped in, and every
read-modify-write holds the lock, so the agent and the approver never see a
half-written change.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, TypeVar

from acc.adapters.base import Snapshot
from acc.models import CHANGE_ID, ChangeRequest

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows has no fcntl
    fcntl = None  # type: ignore[assignment]

T = TypeVar("T")

_FILE_ID = re.compile(r"^CHG-(\d{4,})\.json$")


class ChangeNotFound(KeyError):
    """Raised when no change has the given id."""

    def __str__(self) -> str:
        return f"no change with id {self.args[0]!r}"


class ChangeStore:
    """Change requests and snapshots kept as JSON files in one folder."""

    def __init__(self, root: str | os.PathLike[str]) -> None:
        self.root = Path(root)
        self.changes_dir = self.root / "changes"
        self.snapshots_dir = self.root / "snapshots"
        self.changes_dir.mkdir(parents=True, exist_ok=True)
        self.snapshots_dir.mkdir(parents=True, exist_ok=True)
        self._lock_path = self.root / ".lock"

    @contextlib.contextmanager
    def locked(self) -> Iterator[None]:
        """Hold the store's lock, so only one process changes it at a time."""
        with self._lock_path.open("a") as fh:
            if fcntl is not None:
                fcntl.flock(fh, fcntl.LOCK_EX)
            try:
                yield
            finally:
                if fcntl is not None:
                    fcntl.flock(fh, fcntl.LOCK_UN)

    def next_id(self) -> str:
        """The next unused id, such as CHG-0003. Call it while holding the lock."""
        numbers = [
            int(m.group(1)) for p in self.changes_dir.iterdir() if (m := _FILE_ID.match(p.name))
        ]
        return f"CHG-{max(numbers, default=0) + 1:04d}"

    def create(self, build: Callable[[str], ChangeRequest]) -> ChangeRequest:
        """Give ``build`` a fresh id, save the change it returns, and return it."""
        with self.locked():
            change = build(self.next_id())
            self._write(self._change_path(change.id), change.to_dict())
            return change

    def get(self, change_id: str) -> ChangeRequest:
        path = self._change_path(change_id)
        if not path.is_file():
            raise ChangeNotFound(change_id)
        with path.open(encoding="utf-8") as fh:
            return ChangeRequest.from_dict(json.load(fh))

    def save(self, change: ChangeRequest) -> None:
        self._write(self._change_path(change.id), change.to_dict())

    def update(self, change_id: str, mutate: Callable[[ChangeRequest], T]) -> T:
        """Load a change, let ``mutate`` change it, save it, all under the lock.

        If ``mutate`` raises, nothing is saved.
        """
        with self.locked():
            change = self.get(change_id)
            result = mutate(change)
            self.save(change)
            return result

    def list(self) -> list[ChangeRequest]:
        paths = sorted(p for p in self.changes_dir.iterdir() if _FILE_ID.match(p.name))
        return [self.get(p.stem) for p in paths]

    def save_snapshot(self, snapshot: Snapshot) -> None:
        self._write(self.snapshots_dir / f"{snapshot.snapshot_id}.json", snapshot.to_dict())

    def get_snapshot(self, snapshot_id: str) -> Snapshot:
        if not re.fullmatch(r"[0-9a-f]{32}", snapshot_id):
            raise ValueError(f"bad snapshot id {snapshot_id!r}")
        with (self.snapshots_dir / f"{snapshot_id}.json").open(encoding="utf-8") as fh:
            return Snapshot.from_dict(json.load(fh))

    def _change_path(self, change_id: str) -> Path:
        if not CHANGE_ID.match(change_id):
            raise ChangeNotFound(change_id)
        return self.changes_dir / f"{change_id}.json"

    @staticmethod
    def _write(path: Path, data: dict[str, Any]) -> None:
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2)
                fh.write("\n")
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
