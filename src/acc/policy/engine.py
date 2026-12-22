"""Turn "is this change safe?" into rules people can read and review.

The engine loads ``policies.yaml`` and runs every rule against a proposed diff and
the device's current config. The result is one risk class:

- ``blocked``: a block rule matched, or the diff does not apply. It never runs.
- ``standard``: one standard rule covers the whole diff. It is approved by policy.
- ``normal``: everything else. A human has to approve it.

The engine is the only code that decides a change's risk class. Each rule's logic
lives in a small Python class below; the YAML file turns rules on and sets their
parameters, so a reviewer can see the whole policy in one place.
"""

from __future__ import annotations

import copy
import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass, field
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Any, ClassVar

import yaml

from acc.adapters.base import AdapterError, Config, Diff
from acc.adapters.mock_firewall import ANY, apply_diff
from acc.models import RiskClass

DEFAULT_POLICIES = resources.files("acc.policy").joinpath("policies.yaml")
"""The policies file that ships with the package."""

BLOCK = "block"
STANDARD = "standard"


class PolicyError(Exception):
    """Raised when a policies file is missing, malformed or names an unknown rule kind."""


@dataclass(frozen=True)
class Step:
    """One operation of a diff, with the config just before and just after it."""

    index: int
    op: dict[str, Any]
    before: Config
    after: Config

    def rule_before(self, rule_id: Any) -> dict[str, Any] | None:
        return _find_rule(self.before, rule_id)

    def rule_after(self, rule_id: Any) -> dict[str, Any] | None:
        return _find_rule(self.after, rule_id)

    def touched_rule_id(self) -> Any:
        if self.op.get("op") == "add_rule":
            rule = self.op.get("rule")
            return rule.get("id") if isinstance(rule, dict) else None
        return self.op.get("rule_id")


def _find_rule(config: Config, rule_id: Any) -> dict[str, Any] | None:
    return next((r for r in config.get("rules", []) if r.get("id") == rule_id), None)


@dataclass(frozen=True)
class Finding:
    """Why a rule matched, tied to the operation that triggered it (1-based)."""

    rule_id: str
    message: str
    op_index: int | None = None

    def __str__(self) -> str:
        where = f" (operation {self.op_index})" if self.op_index else ""
        return f"{self.rule_id}: {self.message}{where}"


@dataclass(frozen=True)
class PolicyResult:
    """The engine's verdict on one diff."""

    risk_class: RiskClass
    findings: list[Finding] = field(default_factory=list)
    standard_rule: str | None = None

    @property
    def messages(self) -> list[str]:
        return [str(f) for f in self.findings]


class PolicyRule:
    """Base class for one kind of rule. Subclasses register themselves by ``kind``."""

    kind: ClassVar[str]
    effect: ClassVar[str]
    registry: ClassVar[dict[str, type[PolicyRule]]] = {}

    def __init__(self, rule_id: str, description: str = "", **params: Any) -> None:
        if params:
            raise PolicyError(f"rule {rule_id}: unknown settings {sorted(params)}")
        self.id = rule_id
        self.description = description

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        PolicyRule.registry[cls.kind] = cls

    def violations(self, steps: list[Step]) -> Iterable[Finding]:
        """For block rules: every way the diff breaks this rule."""
        return ()

    def covers(self, steps: list[Step]) -> bool:
        """For standard rules: whether this rule alone covers the whole diff."""
        return False


ALL_ADDRESSES = frozenset({ANY, "0.0.0.0/0", "::/0"})


def covers_everything(addresses: Any) -> bool:
    """True if a source or destination list matches every address.

    ``any`` is not the only way to say it: ``0.0.0.0/0`` and ``::/0`` match every
    address too, and one of them anywhere in the list is enough.
    """
    return isinstance(addresses, list) and any(a in ALL_ADDRESSES for a in addresses)


class NoAnyAny(PolicyRule):
    """A permit rule may not let every source reach every destination."""

    kind = "no_any_any"
    effect = BLOCK

    def violations(self, steps: list[Step]) -> Iterable[Finding]:
        for step in steps:
            rule = step.rule_after(step.touched_rule_id())
            if rule is None or rule.get("action") != "permit":
                continue
            if covers_everything(rule.get("sources")) and covers_everything(
                rule.get("destinations")
            ):
                yield Finding(
                    self.id,
                    f"rule {rule['id']} would permit any source to any destination",
                    step.index,
                )


class ProtectedRules(PolicyRule):
    """No operation may remove or change a rule that is marked protected."""

    kind = "protected_rules"
    effect = BLOCK

    def violations(self, steps: list[Step]) -> Iterable[Finding]:
        for step in steps:
            if step.op.get("op") == "add_rule":
                continue  # adding a new rule never edits an existing one
            rule = step.rule_before(step.op.get("rule_id"))
            if rule is not None and rule.get("protected") is True:
                yield Finding(
                    self.id, f"{step.op.get('op')} touches protected rule {rule['id']}", step.index
                )


class SingleHostAddition(PolicyRule):
    """A diff that only adds one host to one existing, unprotected permit rule."""

    kind = "single_host_addition"
    effect = STANDARD

    def __init__(
        self, rule_id: str, description: str = "", source_within: list[str] | None = None
    ) -> None:
        super().__init__(rule_id, description)
        if source_within is not None and not isinstance(source_within, list):
            raise PolicyError(f"rule {rule_id}: source_within must be a list of networks")
        try:
            self.source_within = [ipaddress.ip_network(n) for n in source_within or []]
        except (TypeError, ValueError) as exc:
            raise PolicyError(f"rule {rule_id}: bad network in source_within: {exc}") from exc

    def covers(self, steps: list[Step]) -> bool:
        if len(steps) != 1:
            return False
        step = steps[0]
        if step.op.get("op") != "add_source" or set(step.op) != {"op", "rule_id", "source"}:
            return False
        rule = step.rule_before(step.op["rule_id"])
        if rule is None or rule.get("protected") or rule.get("action") != "permit":
            return False
        try:
            host = ipaddress.ip_network(step.op["source"], strict=True)
        except (TypeError, ValueError):
            return False
        if host.prefixlen != host.max_prefixlen:
            return False
        if not self.source_within:
            return True
        return any(
            host.version == net.version and host.subnet_of(net) for net in self.source_within
        )


class PolicyEngine:
    """Loads a policies file and classifies diffs against a device config."""

    def __init__(self, rules: list[PolicyRule]) -> None:
        ids = [r.id for r in rules]
        duplicates = sorted({i for i in ids if ids.count(i) > 1})
        if duplicates:
            raise PolicyError(f"duplicate policy rule ids: {duplicates}")
        self.rules = rules

    @classmethod
    def load(cls, path: str | Path | Traversable | None = None) -> PolicyEngine:
        """Load a policies file. Without a path, load the one shipped with the package."""
        source = DEFAULT_POLICIES if path is None else path
        if isinstance(source, str):
            source = Path(source)
        try:
            data = yaml.safe_load(source.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise PolicyError(f"cannot read policies from {source}: {exc}") from exc
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: Any) -> PolicyEngine:
        if not isinstance(data, dict) or data.get("version") != 1:
            raise PolicyError("policies must be a mapping with version: 1")
        entries = data.get("rules")
        if not isinstance(entries, list) or not entries:
            raise PolicyError("policies must have a non-empty 'rules' list")
        rules: list[PolicyRule] = []
        for entry in entries:
            if not isinstance(entry, dict):
                raise PolicyError(f"policy rule must be a mapping, got {entry!r}")
            settings = dict(entry)
            rule_id = settings.pop("id", None)
            kind = settings.pop("kind", None)
            effect = settings.pop("effect", None)
            if not isinstance(rule_id, str) or not rule_id.strip():
                raise PolicyError(f"policy rule needs an id: {entry!r}")
            rule_cls = PolicyRule.registry.get(kind)
            if rule_cls is None:
                known = ", ".join(sorted(PolicyRule.registry))
                raise PolicyError(f"rule {rule_id}: unknown kind {kind!r} (known: {known})")
            if effect != rule_cls.effect:
                raise PolicyError(
                    f"rule {rule_id}: kind {kind} has effect {rule_cls.effect}, not {effect!r}"
                )
            description = settings.pop("description", "")
            try:
                rules.append(rule_cls(rule_id, description, **settings))
            except TypeError as exc:
                raise PolicyError(f"rule {rule_id}: {exc}") from exc
        return cls(rules)

    def evaluate(self, diff: Diff, config: Config) -> PolicyResult:
        """Classify ``diff`` against ``config``. Neither argument is changed."""
        try:
            steps = _steps(diff, config)
        except AdapterError as exc:
            return PolicyResult(
                RiskClass.BLOCKED, [Finding("pre-check", f"diff does not apply: {exc}")]
            )

        findings = [
            f for rule in self.rules if rule.effect == BLOCK for f in rule.violations(steps)
        ]
        if findings:
            return PolicyResult(RiskClass.BLOCKED, findings)

        for rule in self.rules:
            if rule.effect == STANDARD and rule.covers(steps):
                return PolicyResult(
                    RiskClass.STANDARD,
                    [Finding(rule.id, "standard change, approved by policy")],
                    standard_rule=rule.id,
                )
        return PolicyResult(
            RiskClass.NORMAL, [Finding("risk", "no standard rule covers it, a human must approve")]
        )


def _steps(diff: Diff, config: Config) -> list[Step]:
    """Apply the diff one operation at a time, keeping the config around each step."""
    if not isinstance(diff, list) or not diff:
        raise AdapterError("diff must be a non-empty list of operations")
    steps: list[Step] = []
    current = copy.deepcopy(config)
    for n, op in enumerate(diff, start=1):
        try:
            after = apply_diff(current, [op])
        except AdapterError as exc:
            raise AdapterError(f"operation {n}: {exc}") from exc
        steps.append(Step(n, copy.deepcopy(op), current, after))
        current = after
    return steps
