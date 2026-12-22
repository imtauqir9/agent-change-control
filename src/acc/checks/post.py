"""Post-checks: run right after a change is applied, before it counts as done.

A post-check gets the change, the config just before it and the config read back
just after it. It returns ``None`` if all is well, or a reason. Any reason rolls
the change back: the snapshot is restored and the change ends ``rolled_back``.

Two checks ship with v1:

- ``read_back_matches``: the device holds exactly what the diff should produce.
- ``FlowCheck``: flows that must keep working (load balancer health checks,
  monitoring, management access) are still permitted. On a real device this
  would be a live probe; on the mock firewall it walks the ACL top down, first
  match wins, the way the firewall would.

``FlowCheck`` is differential: it only fails a change for a flow that was
permitted before the change and is denied after it, so a flow that was already
broken does not roll back every unrelated change.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Any

import yaml

from acc.adapters.base import AdapterError, Config, config_hash
from acc.adapters.mock_firewall import ANY, Rule, apply_diff
from acc.models import ChangeRequest

PostCheck = Callable[[ChangeRequest, Config, Config], str | None]
"""``check(change, before, after)`` returns ``None`` if all is well, or a reason."""

DEFAULT_FLOWS = resources.files("acc.checks").joinpath("flows.yaml")
"""The required-flows file that ships with the package (the demo's flows)."""

PROTOCOLS = frozenset({"tcp", "udp", "icmp"})


class FlowError(Exception):
    """Raised when a flows file is missing or malformed."""


def check_name(check: PostCheck) -> str:
    """A readable name for a post-check, for the audit log."""
    return getattr(check, "name", None) or getattr(check, "__name__", type(check).__name__)


def read_back_matches(change: ChangeRequest, before: Config, after: Config) -> str | None:
    """The device now holds exactly what the diff should make."""
    expected = apply_diff(before, change.diff)
    if config_hash(after) != config_hash(expected):
        return "config read back from the device is not what the diff should have produced"
    return None


# --- flows ---------------------------------------------------------------------


@dataclass(frozen=True)
class Flow:
    """One flow that must keep working, such as a health check."""

    name: str
    protocol: str
    source: str
    destination: str
    port: int | None = None
    description: str = ""

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise FlowError("a flow needs a name")
        if self.protocol not in PROTOCOLS:
            raise FlowError(f"flow {self.name}: protocol must be one of {sorted(PROTOCOLS)}")
        for value in (self.source, self.destination):
            try:
                ipaddress.ip_address(value)
            except ValueError as exc:
                raise FlowError(f"flow {self.name}: {value!r} is not one address") from exc
        if self.protocol == "icmp":
            if self.port is not None:
                raise FlowError(f"flow {self.name}: icmp has no port")
        elif not isinstance(self.port, int) or not 1 <= self.port <= 65535:
            raise FlowError(f"flow {self.name}: needs a port from 1 to 65535")

    @classmethod
    def from_dict(cls, data: Any) -> Flow:
        if not isinstance(data, dict):
            raise FlowError(f"a flow must be a mapping, got {data!r}")
        unknown = set(data) - {"name", "protocol", "source", "destination", "port", "description"}
        if unknown:
            raise FlowError(f"flow has unknown fields: {sorted(unknown)}")
        try:
            return cls(
                name=str(data["name"]),
                protocol=str(data["protocol"]),
                source=str(data["source"]),
                destination=str(data["destination"]),
                port=data.get("port"),
                description=str(data.get("description", "")),
            )
        except KeyError as exc:
            raise FlowError(f"flow is missing {exc.args[0]!r}") from exc

    def __str__(self) -> str:
        port = f":{self.port}" if self.port is not None else ""
        return f"{self.name} ({self.protocol} {self.source} -> {self.destination}{port})"


def _address_matches(entries: Iterable[str], address: str) -> bool:
    ip = ipaddress.ip_address(address)
    for entry in entries:
        if entry == ANY:
            return True
        network = ipaddress.ip_network(entry)
        if network.version == ip.version and ip in network:
            return True
    return False


def _port_matches(entries: Iterable[str], port: int | None) -> bool:
    for entry in entries:
        if entry == ANY:
            return True
        if port is None:
            continue
        low, _, high = entry.partition("-")
        if int(low) <= port <= int(high or low):
            return True
    return False


def _rule_matches(rule: Rule, flow: Flow) -> bool:
    if rule.protocol not in {"ip", flow.protocol}:
        return False
    if not _address_matches(rule.sources, flow.source):
        return False
    if not _address_matches(rule.destinations, flow.destination):
        return False
    return rule.protocol in {"ip", "icmp"} or _port_matches(rule.ports, flow.port)


def evaluate(config: Config, flow: Flow) -> tuple[str, str | None]:
    """What the ACL does with ``flow``: ``(action, rule_id)``, first match wins.

    With no matching rule the firewall denies, and ``rule_id`` is ``None``.
    """
    rules = config.get("rules") if isinstance(config, dict) else None
    if not isinstance(rules, list):
        raise AdapterError("config has no rules list")
    for data in rules:
        rule = Rule.from_dict(data)
        if _rule_matches(rule, flow):
            return rule.action, rule.id
    return "deny", None


class FlowCheck:
    """Fails a change that stops a required flow from being permitted."""

    name = "required_flows"

    def __init__(self, flows: Iterable[Flow]) -> None:
        self.flows = list(flows)

    @classmethod
    def load(cls, path: str | Path | Traversable = DEFAULT_FLOWS) -> FlowCheck:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, FileNotFoundError) as exc:
            raise FlowError(f"cannot read flows file {path}: {exc}") from exc
        data = yaml.safe_load(text)
        if not isinstance(data, dict) or data.get("version") != 1:
            raise FlowError("flows file must be a mapping with version: 1")
        flows = data.get("must_permit")
        if flows is None:
            flows = []
        if not isinstance(flows, list):
            raise FlowError("must_permit must be a list of flows")
        parsed = [Flow.from_dict(f) for f in flows]
        names = [f.name for f in parsed]
        if len(set(names)) != len(names):
            raise FlowError("flow names must be unique")
        return cls(parsed)

    def __call__(self, change: ChangeRequest, before: Config, after: Config) -> str | None:
        broken = []
        for flow in self.flows:
            was, was_rule = evaluate(before, flow)
            now, now_rule = evaluate(after, flow)
            if was == "permit" and now != "permit":
                by = f"rule {now_rule}" if now_rule else "the implicit deny"
                broken.append(f"{flow} was permitted by rule {was_rule} and is now denied by {by}")
        if broken:
            return "required flow broken: " + "; ".join(broken)
        return None
