"""A firewall whose ACL lives in a JSON file.

It stands in for a real device in v1, so the whole change flow runs on a laptop.
The file looks like::

    {
      "device": "edge-fw-01",
      "rules": [
        {"id": "R10", "action": "permit", "protocol": "tcp",
         "sources": ["10.20.30.10/32"], "destinations": ["10.10.1.0/24"],
         "ports": ["443"], "description": "Monitoring to web tier"}
      ]
    }

Rules are evaluated top to bottom, so their order matters. A diff is a list of
operations, each a dict with an ``op`` key:

- ``add_rule``: ``{"op": "add_rule", "rule": {...}, "before": "R999"}``
  (``before`` is optional; without it the rule is appended)
- ``remove_rule``: ``{"op": "remove_rule", "rule_id": "R20"}``
- ``update_rule``: ``{"op": "update_rule", "rule_id": "R10", "set": {"description": "..."}}``
- ``add_source``: ``{"op": "add_source", "rule_id": "R10", "source": "10.20.30.15/32"}``
- ``remove_source``: ``{"op": "remove_source", "rule_id": "R10", "source": "10.20.30.15/32"}``

A diff is applied as a whole: if any operation fails, the file is left untouched.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import os
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from acc.adapters.base import AdapterError, Config, DeviceAdapter, Diff, Snapshot

ANY = "any"
ACTIONS = frozenset({"permit", "deny"})
PROTOCOLS = frozenset({"ip", "tcp", "udp", "icmp"})
RULE_FIELDS = frozenset(
    {"id", "action", "protocol", "sources", "destinations", "ports", "description", "protected"}
)


def _check_address(value: Any) -> str:
    if value == ANY:
        return ANY
    if not isinstance(value, str):
        raise AdapterError(f"address must be a string, got {value!r}")
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise AdapterError(f"invalid address {value!r}: {exc}") from exc
    return str(network)


def _check_port(value: Any) -> str:
    if value == ANY:
        return ANY
    text = str(value)
    low, _, high = text.partition("-")
    try:
        start, end = int(low), int(high or low)
    except ValueError as exc:
        raise AdapterError(f"invalid port {value!r}") from exc
    if not (1 <= start <= end <= 65535):
        raise AdapterError(f"port out of range: {value!r}")
    return text if high else str(start)


def _check_list(name: str, values: Any, check: Callable[[Any], str]) -> list[str]:
    if not isinstance(values, list) or not values:
        raise AdapterError(f"{name} must be a non-empty list")
    checked = [check(v) for v in values]
    if len(set(checked)) != len(checked):
        raise AdapterError(f"{name} has duplicates: {checked}")
    if ANY in checked and len(checked) > 1:
        raise AdapterError(f"{name} cannot mix 'any' with other values")
    return checked


@dataclass
class Rule:
    """One ACL entry."""

    id: str
    action: str
    protocol: str
    sources: list[str]
    destinations: list[str]
    ports: list[str] = field(default_factory=lambda: [ANY])
    description: str = ""
    protected: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not self.id.strip():
            raise AdapterError("rule id must be a non-empty string")
        if self.action not in ACTIONS:
            raise AdapterError(f"rule {self.id}: action must be one of {sorted(ACTIONS)}")
        if self.protocol not in PROTOCOLS:
            raise AdapterError(f"rule {self.id}: protocol must be one of {sorted(PROTOCOLS)}")
        self.sources = _check_list(f"rule {self.id} sources", self.sources, _check_address)
        self.destinations = _check_list(
            f"rule {self.id} destinations", self.destinations, _check_address
        )
        self.ports = _check_list(f"rule {self.id} ports", self.ports, _check_port)
        if self.protocol in {"ip", "icmp"} and self.ports != [ANY]:
            raise AdapterError(f"rule {self.id}: ports only apply to tcp and udp")
        if not isinstance(self.description, str):
            raise AdapterError(f"rule {self.id}: description must be a string")
        if not isinstance(self.protected, bool):
            raise AdapterError(f"rule {self.id}: protected must be true or false")

    @classmethod
    def from_dict(cls, data: Any) -> Rule:
        if not isinstance(data, dict):
            raise AdapterError(f"rule must be an object, got {data!r}")
        unknown = set(data) - RULE_FIELDS
        if unknown:
            raise AdapterError(f"rule has unknown fields: {sorted(unknown)}")
        try:
            return cls(**data)
        except TypeError as exc:
            raise AdapterError(f"rule is missing fields: {exc}") from exc

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "action": self.action,
            "protocol": self.protocol,
            "sources": list(self.sources),
            "destinations": list(self.destinations),
            "ports": list(self.ports),
            "description": self.description,
            "protected": self.protected,
        }


def _parse_rules(config: Any) -> list[Rule]:
    if not isinstance(config, dict) or not isinstance(config.get("rules"), list):
        raise AdapterError("config must be an object with a 'rules' list")
    rules = [Rule.from_dict(r) for r in config["rules"]]
    ids = [r.id for r in rules]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        raise AdapterError(f"duplicate rule ids: {duplicates}")
    return rules


def _index(rules: list[Rule], rule_id: Any) -> int:
    for i, rule in enumerate(rules):
        if rule.id == rule_id:
            return i
    raise AdapterError(f"no rule with id {rule_id!r}")


def _require(op: dict[str, Any], *keys: str) -> None:
    missing = [k for k in keys if k not in op]
    if missing:
        raise AdapterError(f"{op.get('op')!r} is missing {missing}")


def apply_diff(config: Config, diff: Diff) -> Config:
    """Return a new config with the diff applied. The input config is not changed."""
    if not isinstance(diff, list) or not diff:
        raise AdapterError("diff must be a non-empty list of operations")
    rules = _parse_rules(copy.deepcopy(config))

    for n, op in enumerate(diff, start=1):
        if not isinstance(op, dict):
            raise AdapterError(f"operation {n} must be an object")
        kind = op.get("op")
        if kind == "add_rule":
            _require(op, "rule")
            rule = Rule.from_dict(op["rule"])
            if any(r.id == rule.id for r in rules):
                raise AdapterError(f"rule {rule.id} already exists")
            position = _index(rules, op["before"]) if "before" in op else len(rules)
            rules.insert(position, rule)
        elif kind == "remove_rule":
            _require(op, "rule_id")
            del rules[_index(rules, op["rule_id"])]
        elif kind == "update_rule":
            _require(op, "rule_id", "set")
            changes = op["set"]
            if not isinstance(changes, dict) or not changes:
                raise AdapterError("update_rule 'set' must be a non-empty object")
            if "id" in changes:
                raise AdapterError("update_rule cannot change a rule's id")
            i = _index(rules, op["rule_id"])
            rules[i] = Rule.from_dict({**rules[i].to_dict(), **changes})
        elif kind == "add_source":
            _require(op, "rule_id", "source")
            i = _index(rules, op["rule_id"])
            source = _check_address(op["source"])
            if source in rules[i].sources:
                raise AdapterError(f"rule {rules[i].id} already has source {source}")
            rules[i] = Rule.from_dict(
                {**rules[i].to_dict(), "sources": [*rules[i].sources, source]}
            )
        elif kind == "remove_source":
            _require(op, "rule_id", "source")
            i = _index(rules, op["rule_id"])
            source = _check_address(op["source"])
            if source not in rules[i].sources:
                raise AdapterError(f"rule {rules[i].id} has no source {source}")
            remaining = [s for s in rules[i].sources if s != source]
            rules[i] = Rule.from_dict({**rules[i].to_dict(), "sources": remaining})
        else:
            raise AdapterError(f"operation {n} has unknown op {kind!r}")

    new_config = copy.deepcopy(config)
    new_config["rules"] = [r.to_dict() for r in rules]
    return new_config


class MockFirewall(DeviceAdapter):
    """A firewall backed by one JSON file on disk."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        if not self.path.is_file():
            raise AdapterError(f"no firewall config at {self.path}")
        _parse_rules(self.read_back())  # fail early on a broken file

    def read_back(self) -> Config:
        try:
            with self.path.open(encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            raise AdapterError(f"cannot read {self.path}: {exc}") from exc
        if not isinstance(data, dict):
            raise AdapterError(f"{self.path} must hold a JSON object")
        return data

    def rules(self) -> list[Rule]:
        return _parse_rules(self.read_back())

    def get_rule(self, rule_id: str) -> Rule | None:
        return next((r for r in self.rules() if r.id == rule_id), None)

    def snapshot(self) -> Snapshot:
        return Snapshot(config=self.read_back())

    def apply(self, diff: Diff) -> Config:
        new_config = apply_diff(self.read_back(), diff)
        self._write(new_config)
        return self.read_back()

    def restore(self, snapshot: Snapshot) -> Config:
        _parse_rules(snapshot.config)
        self._write(snapshot.config)
        restored = self.read_back()
        if Snapshot(config=restored).sha256 != snapshot.sha256:
            raise AdapterError(f"restore of snapshot {snapshot.snapshot_id} did not read back")
        return restored

    def _write(self, config: Config) -> None:
        # Write to a temp file in the same folder, then swap it in, so a crash
        # never leaves a half-written config behind.
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=f".{self.path.name}.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(config, fh, indent=2)
                fh.write("\n")
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
