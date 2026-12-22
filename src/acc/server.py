"""The change-control MCP server: the only way the agent can reach the device.

It exposes four tools and nothing else:

- ``get_config``: read the firewall's current config.
- ``propose_change``: submit an intent, a diff and a rollback plan. Policy runs at once.
- ``get_change``: see a change's state, risk class, findings and approval.
- ``execute_change``: run a change. Refused unless it is approved and its diff is
  the exact diff that was approved.

There is deliberately no approve tool. Approval comes from a human running
``acc approve`` in another terminal.

Run it over stdio with ``acc-server`` (or ``python -m acc.server``). Settings come
from the environment:

- ``ACC_FIREWALL``: path to the firewall JSON file (default ``demo/firewall.json``)
- ``ACC_STATE_DIR``: where changes are kept (default ``.acc``)
- ``ACC_POLICIES``: a policies file (default: the one shipped with the package)
- ``ACC_AGENT_ID``: the agent's identity (default ``agent:mcp``)
- ``ACC_AUDIT_DB``: the audit log (default ``<ACC_STATE_DIR>/audit.db``)
- ``ACC_FLOWS``: flows that must keep working after a change (default: the demo's)
- ``ACC_LOG_LEVEL``: the server's log level on standard error (default ``INFO``)
- ``ACC_APPROVAL_MAX_AGE``: refuse approvals older than this many seconds (default: no limit)

Every tool call, state change, refusal and post-check result is appended to the
hash-chained audit log, and ``execute_change`` refuses an approval that is not in it.
"""

from __future__ import annotations

import os
from datetime import timedelta
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from acc.adapters.base import AdapterError
from acc.adapters.mock_firewall import MockFirewall
from acc.audit.log import AuditLog
from acc.checks.post import FlowCheck, read_back_matches
from acc.gate import ChangeControl, GateRefused, RollbackFailed, is_agent
from acc.policy.engine import PolicyEngine
from acc.store import ChangeNotFound, ChangeStore

INSTRUCTIONS = """\
You can read the firewall config and propose changes to it. Every change needs an
intent (why), a diff (an ordered list of operations) and a rollback plan (how to undo it).
The policy engine classifies each change: standard changes are approved by policy,
normal changes wait for a human, blocked changes never run. You cannot approve a change.
Only call execute_change on a change whose state is approved or auto_approved.
"""

TOOL_NAMES = ("get_config", "propose_change", "get_change", "execute_change")


LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")


def build_server(
    control: ChangeControl, agent_id: str = "agent:mcp", log_level: str = "INFO"
) -> MCPServer:
    """Wire the four agent tools to a ``ChangeControl``."""
    if not is_agent(agent_id):
        raise ValueError(f"agent id must look like agent:name, got {agent_id!r}")
    level = log_level.upper()
    if level not in LOG_LEVELS:
        raise ValueError(f"log level must be one of {', '.join(LOG_LEVELS)}, got {log_level!r}")

    server = MCPServer(name="agent-change-control", instructions=INSTRUCTIONS, log_level=level)

    @server.tool(description="Read the firewall's current config (rules are evaluated top down).")
    def get_config() -> dict[str, Any]:
        return _guard(lambda: control.get_config(agent_id))

    @server.tool(
        description=(
            "Propose a change. diff is an ordered list of operations, applied top down: "
            '{"op": "add_rule", "rule": {"id", "action", "protocol", "sources", '
            '"destinations", "ports", "description"}, "before": "<rule id>"}, '
            '{"op": "remove_rule", "rule_id": "R20"}, '
            '{"op": "update_rule", "rule_id": "R10", "set": {...}}, '
            '{"op": "add_source", "rule_id": "R10", "source": "10.20.30.15/32"} or '
            '{"op": "remove_source", "rule_id": "R10", "source": "..."}. '
            "Returns the change with its id, risk class, state and policy findings."
        )
    )
    def propose_change(
        intent: str, diff: list[dict[str, Any]], rollback_plan: str
    ) -> dict[str, Any]:
        return _guard(
            lambda: control.propose(
                intent=intent, diff=diff, rollback_plan=rollback_plan, actor=agent_id
            ).to_dict()
        )

    @server.tool(description="Get one change by id, such as CHG-0001.")
    def get_change(change_id: str) -> dict[str, Any]:
        return _guard(lambda: control.get_change(change_id, agent_id).to_dict())

    @server.tool(
        description=(
            "Execute an approved change. Refused if the change is not approved or "
            "auto_approved, or if its diff is not the exact diff that was approved."
        )
    )
    def execute_change(change_id: str) -> dict[str, Any]:
        return _guard(lambda: control.execute(change_id, actor=agent_id).to_dict())

    return server


def _guard(call: Any) -> Any:
    """Turn the errors an agent can cause into tool errors it can read."""
    try:
        return call()
    except GateRefused as exc:
        raise ToolError(f"refused: {exc}") from exc
    except RollbackFailed as exc:
        raise ToolError(f"rollback failed, a human must check the device: {exc}") from exc
    except (ChangeNotFound, ValueError, AdapterError) as exc:
        raise ToolError(str(exc)) from exc


def control_from_env() -> ChangeControl:
    """Build a ``ChangeControl`` from the ACC_* environment variables."""
    policies = os.environ.get("ACC_POLICIES")
    flows = os.environ.get("ACC_FLOWS")
    state_dir = Path(os.environ.get("ACC_STATE_DIR", ".acc"))
    return ChangeControl(
        store=ChangeStore(state_dir),
        engine=PolicyEngine.load(policies) if policies else PolicyEngine.load(),
        adapter=MockFirewall(os.environ.get("ACC_FIREWALL", "demo/firewall.json")),
        post_checks=(
            read_back_matches,
            FlowCheck.load(Path(flows)) if flows else FlowCheck.load(),
        ),
        audit=AuditLog(os.environ.get("ACC_AUDIT_DB") or state_dir / "audit.db"),
        approval_max_age=approval_max_age_from_env(),
    )


def approval_max_age_from_env() -> timedelta | None:
    """``ACC_APPROVAL_MAX_AGE`` in seconds, or ``None`` when it is unset or empty."""
    raw = os.environ.get("ACC_APPROVAL_MAX_AGE", "").strip()
    if not raw:
        return None
    try:
        seconds = float(raw)
    except ValueError as exc:
        raise ValueError(f"ACC_APPROVAL_MAX_AGE must be a number of seconds, got {raw!r}") from exc
    if seconds <= 0:
        raise ValueError(f"ACC_APPROVAL_MAX_AGE must be positive, got {raw!r}")
    return timedelta(seconds=seconds)


def main() -> None:
    agent_id = os.environ.get("ACC_AGENT_ID", "agent:mcp")
    log_level = os.environ.get("ACC_LOG_LEVEL", "INFO")
    build_server(control_from_env(), agent_id=agent_id, log_level=log_level).run("stdio")


if __name__ == "__main__":
    main()
