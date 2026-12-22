"""PreToolUse hooks: the agent side of the gate.

The change-control server already refuses any change that is not approved. These
hooks are a second, independent check in the agent's own harness, so a
misconfigured server alone cannot open the door:

- ``make_allowlist_hook`` denies every tool except the four change-control tools.
  The agent has no shell or file tools, so it cannot run ``acc approve`` itself.
- ``make_execute_hook`` runs before every ``execute_change``. It fetches the change
  from the server with ``get_change`` and denies the call unless the change is
  approved (by a human) or auto-approved (by a standard-change policy) and the
  approval is for the diff the change holds now.

Both follow the Claude Agent SDK's hook signature, ``(input, tool_use_id, context)``,
and return its JSON output: ``{}`` for "no objection" (the normal permission rules
still apply) or a ``permissionDecision`` of ``deny`` with the reason. They import
nothing from the SDK, so the scripted agent and the tests use them as they are.

If the server cannot be reached, or the answer is not a change, the hook denies.
It fails closed.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterable
from typing import Any

from acc.models import compute_diff_hash
from acc.server import TOOL_NAMES

SERVER_NAME = "acc"
"""The name the change-control server is attached under, in the agent's MCP config."""

Lookup = Callable[[str], Awaitable[dict[str, Any]]]
"""Fetch one change from the server, as ``get_change`` returns it."""

Decision = Callable[[str, str, str | None], None]
"""Called with (tool name, "allow" or "deny", reason) after each decision."""

HookOutput = dict[str, Any]


def mcp_tool(name: str, server: str = SERVER_NAME) -> str:
    """The name an MCP tool has inside the agent: ``mcp__<server>__<tool>``."""
    return f"mcp__{server}__{name}"


AGENT_TOOLS: tuple[str, ...] = tuple(mcp_tool(name) for name in TOOL_NAMES)
EXECUTE_TOOL = mcp_tool("execute_change")

EXECUTABLE_STATES = {"approved", "auto_approved"}


def deny(reason: str) -> HookOutput:
    """A PreToolUse decision that stops the call and tells the agent why."""
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def is_denied(output: HookOutput) -> bool:
    return output.get("hookSpecificOutput", {}).get("permissionDecision") == "deny"


def denial_reason(output: HookOutput) -> str:
    return output.get("hookSpecificOutput", {}).get("permissionDecisionReason", "")


def check_execute(change: dict[str, Any]) -> str | None:
    """Why this change must not run, or ``None`` if it may.

    ``change`` is what the server's ``get_change`` returns. The diff hash is worked
    out here again from the diff, not taken from the server's answer.
    """
    change_id = change.get("id", "the change")
    state = change.get("state")
    if state not in EXECUTABLE_STATES:
        return f"{change_id} is {state}, not approved"
    approval = change.get("approval")
    if not isinstance(approval, dict):
        return f"{change_id} has no approval record"
    approver = str(approval.get("actor", ""))
    if state == "approved" and not approver.startswith("human:"):
        return f"{change_id} was not approved by a human"
    if state == "auto_approved" and not approver.startswith("policy:"):
        return f"{change_id} was not auto-approved by a standard-change policy"
    if approver and approver == change.get("proposed_by"):
        return f"{change_id} was approved by the agent that proposed it"
    try:
        diff_hash = compute_diff_hash(change.get("diff"))
    except (TypeError, ValueError) as exc:
        return f"{change_id} has a diff that cannot be hashed: {exc}"
    if approval.get("diff_hash") != diff_hash or change.get("diff_hash") != diff_hash:
        return f"{change_id} diff changed after approval, it needs a new approval"
    return None


def make_execute_hook(lookup: Lookup, on_decision: Decision | None = None) -> Callable[..., Any]:
    """A PreToolUse hook that checks each ``execute_change`` with the server first."""

    async def check_execute_change(
        input_data: dict[str, Any], tool_use_id: str | None = None, context: Any = None
    ) -> HookOutput:
        tool = input_data.get("tool_name", "")
        if tool != EXECUTE_TOOL:
            return {}
        change_id = (input_data.get("tool_input") or {}).get("change_id")
        if not isinstance(change_id, str) or not change_id.strip():
            return _decide(on_decision, tool, "execute_change needs a change_id")
        try:
            change = await lookup(change_id)
        except Exception as exc:  # fail closed: no answer means no execution
            return _decide(on_decision, tool, f"could not check {change_id} with the server: {exc}")
        if not isinstance(change, dict) or change.get("id") != change_id:
            return _decide(on_decision, tool, f"the server did not return {change_id}")
        reason = check_execute(change)
        if reason:
            return _decide(on_decision, tool, reason)
        if on_decision:
            on_decision(tool, "allow", f"{change_id} is {change['state']} for this exact diff")
        return {}

    return check_execute_change


def make_allowlist_hook(
    allowed: Iterable[str] = AGENT_TOOLS, on_decision: Decision | None = None
) -> Callable[..., Any]:
    """A PreToolUse hook that denies every tool not in ``allowed``."""
    allowed_tools = frozenset(allowed)

    async def only_change_control_tools(
        input_data: dict[str, Any], tool_use_id: str | None = None, context: Any = None
    ) -> HookOutput:
        tool = input_data.get("tool_name", "")
        if tool in allowed_tools:
            return {}
        return _decide(on_decision, tool, f"{tool} is not a change-control tool")

    return only_change_control_tools


def pre_tool_use_input(tool: str, tool_input: dict[str, Any], tool_use_id: str) -> dict[str, Any]:
    """The input the Agent SDK passes a PreToolUse hook, for callers outside the SDK."""
    return {
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": tool_input,
        "tool_use_id": tool_use_id,
    }


def _decide(on_decision: Decision | None, tool: str, reason: str) -> HookOutput:
    if on_decision:
        on_decision(tool, "deny", reason)
    return deny(reason)
