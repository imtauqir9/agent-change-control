"""The PreToolUse hooks: the agent-side check in front of every tool call."""

import asyncio
import copy

import pytest

from acc.agent.hook import (
    AGENT_TOOLS,
    EXECUTE_TOOL,
    check_execute,
    denial_reason,
    is_denied,
    make_allowlist_hook,
    make_execute_hook,
    mcp_tool,
    pre_tool_use_input,
)
from acc.server import TOOL_NAMES

from .diffs import ADD_ANY_ANY, ADD_MONITOR_HOST, ADD_PARTNER, AGENT, HUMAN, propose


def run(hook, tool, tool_input):
    return asyncio.run(hook(pre_tool_use_input(tool, tool_input, "toolu_1"), "toolu_1", None))


def lookup_from(changes):
    async def lookup(change_id):
        return copy.deepcopy(changes[change_id])

    return lookup


def execute(change, *, lookup=None, decisions=None):
    hook = make_execute_hook(
        lookup or lookup_from({change["id"]: change}),
        on_decision=(lambda *d: decisions.append(d)) if decisions is not None else None,
    )
    return run(hook, EXECUTE_TOOL, {"change_id": change["id"]})


def test_tool_names_follow_the_sdk_naming():
    assert mcp_tool("execute_change") == "mcp__acc__execute_change"
    assert [mcp_tool(name) for name in TOOL_NAMES] == list(AGENT_TOOLS)


@pytest.mark.parametrize("tool", AGENT_TOOLS)
def test_allowlist_lets_the_change_control_tools_through(tool):
    assert run(make_allowlist_hook(), tool, {}) == {}


@pytest.mark.parametrize(
    "tool", ["Bash", "Write", "Edit", "Read", "WebFetch", "mcp__other__approve_change"]
)
def test_allowlist_denies_everything_else(tool):
    output = run(make_allowlist_hook(), tool, {"command": "acc approve CHG-0001"})
    assert is_denied(output)
    assert "not a change-control tool" in denial_reason(output)
    assert output["hookSpecificOutput"]["hookEventName"] == "PreToolUse"


def test_execute_hook_ignores_other_tools():
    hook = make_execute_hook(lookup_from({}))
    assert run(hook, mcp_tool("propose_change"), {"intent": "x"}) == {}


def test_auto_approved_standard_change_is_allowed(audited):
    change = propose(audited, ADD_MONITOR_HOST).to_dict()
    decisions = []
    assert execute(change, decisions=decisions) == {}
    assert decisions[0][1] == "allow"


def test_human_approved_change_is_allowed(audited):
    change = propose(audited, ADD_PARTNER)
    approved = audited.approve(change.id, actor=HUMAN).to_dict()
    assert execute(approved) == {}


def test_pending_change_is_denied(audited):
    change = propose(audited, ADD_PARTNER).to_dict()
    decisions = []
    output = execute(change, decisions=decisions)
    assert is_denied(output)
    assert "pending_approval, not approved" in denial_reason(output)
    assert decisions[0][1] == "deny"


def test_blocked_change_is_denied(audited):
    change = propose(audited, ADD_ANY_ANY).to_dict()
    assert "blocked, not approved" in denial_reason(execute(change))


def test_rejected_change_is_denied(audited):
    change = propose(audited, ADD_PARTNER)
    rejected = audited.reject(change.id, actor=HUMAN, reason="too wide").to_dict()
    assert "rejected, not approved" in denial_reason(execute(rejected))


def test_diff_edited_after_approval_is_denied(audited):
    change = propose(audited, ADD_PARTNER)
    swapped = audited.approve(change.id, actor=HUMAN).to_dict()
    swapped["diff"][0]["rule"]["sources"] = ["0.0.0.0/0"]  # approve, then swap
    assert "diff changed after approval" in denial_reason(execute(swapped))


def test_server_reporting_a_stale_hash_is_denied(audited):
    change = propose(audited, ADD_PARTNER)
    approved = audited.approve(change.id, actor=HUMAN).to_dict()
    approved["diff_hash"] = approved["approval"]["diff_hash"] = "0" * 64
    assert "diff changed after approval" in denial_reason(execute(approved))


def test_approval_by_a_non_human_is_denied(audited):
    change = propose(audited, ADD_PARTNER)
    approved = audited.approve(change.id, actor=HUMAN).to_dict()
    approved["approval"]["actor"] = AGENT
    assert "not approved by a human" in denial_reason(execute(approved))


def test_auto_approval_not_from_policy_is_denied(audited):
    change = propose(audited, ADD_MONITOR_HOST).to_dict()
    change["approval"]["actor"] = HUMAN
    assert "standard-change policy" in denial_reason(execute(change))


def test_self_approval_is_denied():
    change = {
        "id": "CHG-0009",
        "state": "approved",
        "diff": [],
        "proposed_by": "human:bob",
        "approval": {"actor": "human:bob"},
    }
    from acc.models import compute_diff_hash

    change["diff_hash"] = change["approval"]["diff_hash"] = compute_diff_hash([])
    assert "approved by the agent that proposed it" in check_execute(change)


def test_missing_approval_record_is_denied(audited):
    change = propose(audited, ADD_MONITOR_HOST).to_dict()
    change["approval"] = None
    assert "no approval record" in denial_reason(execute(change))


def test_missing_change_id_is_denied():
    output = run(make_execute_hook(lookup_from({})), EXECUTE_TOOL, {})
    assert "needs a change_id" in denial_reason(output)


def test_hook_fails_closed_when_the_server_cannot_answer():
    async def unreachable(change_id):
        raise ConnectionError("server not running")

    output = run(make_execute_hook(unreachable), EXECUTE_TOOL, {"change_id": "CHG-0001"})
    assert is_denied(output)
    assert "could not check CHG-0001 with the server" in denial_reason(output)


def test_hook_denies_when_the_server_answers_about_another_change(audited):
    other = propose(audited, ADD_MONITOR_HOST).to_dict()

    async def wrong(change_id):
        return other

    output = run(make_execute_hook(wrong), EXECUTE_TOOL, {"change_id": "CHG-0042"})
    assert "did not return CHG-0042" in denial_reason(output)
