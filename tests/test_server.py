"""The MCP server, driven by an in-process MCP client the way an agent would."""

import asyncio
import json

import pytest
from mcp import Client

from acc.gate import ChangeControl
from acc.models import ChangeState
from acc.server import TOOL_NAMES, build_server, control_from_env

from .diffs import ADD_ANY_ANY, ADD_MONITOR_HOST, ADD_PARTNER, HUMAN


def call(control: ChangeControl, *calls: tuple[str, dict]) -> list:
    """Make tool calls in order over one MCP session and return the results."""

    async def run() -> list:
        async with Client(build_server(control, agent_id="agent:claude")) as client:
            return [await client.call_tool(name, args) for name, args in calls]

    return asyncio.run(run())


def body(result) -> dict:
    assert not result.is_error, result.content[0].text
    return json.loads(result.content[0].text)


def error(result) -> str:
    assert result.is_error
    return result.content[0].text


def proposal(diff):
    return ("propose_change", {"intent": "test", "diff": diff, "rollback_plan": "undo it"})


def test_the_agent_gets_four_tools_and_no_way_to_approve(control):
    async def names() -> list[str]:
        async with Client(build_server(control)) as client:
            return [t.name for t in (await client.list_tools()).tools]

    tools = asyncio.run(names())
    assert tools == list(TOOL_NAMES)
    assert not any("approve" in t or "reject" in t for t in tools)


def test_get_config_returns_the_firewall(control, firewall):
    (result,) = call(control, ("get_config", {}))
    assert body(result) == firewall.read_back()


def test_propose_then_get_change(control):
    proposed, fetched = call(
        control, proposal(ADD_PARTNER), ("get_change", {"change_id": "CHG-0001"})
    )
    change = body(proposed)
    assert change["state"] == "pending_approval"
    assert change["risk_class"] == "normal"
    assert change["proposed_by"] == "agent:claude"
    assert body(fetched) == change


def test_unapproved_execute_is_refused_over_mcp(control, firewall):
    before = firewall.read_back()
    _, result = call(control, proposal(ADD_PARTNER), ("execute_change", {"change_id": "CHG-0001"}))
    assert "refused: CHG-0001 is pending_approval, not approved" in error(result)
    assert firewall.read_back() == before


def test_blocked_change_cannot_be_executed_over_mcp(control):
    proposed, result = call(
        control, proposal(ADD_ANY_ANY), ("execute_change", {"change_id": "CHG-0001"})
    )
    assert body(proposed)["state"] == "blocked"
    assert "refused" in error(result)


def test_approved_change_executes_over_mcp(control, firewall):
    (proposed,) = call(control, proposal(ADD_PARTNER))
    control.approve(body(proposed)["id"], actor=HUMAN)  # the human, through the CLI's code path
    (result,) = call(control, ("execute_change", {"change_id": "CHG-0001"}))
    assert body(result)["state"] == "verified"
    assert firewall.get_rule("R60") is not None


def test_approved_then_swapped_change_is_refused_over_mcp(control, firewall):
    (proposed,) = call(control, proposal(ADD_PARTNER))
    control.approve(body(proposed)["id"], actor=HUMAN)

    def swap(c):
        c.diff[0]["rule"]["destinations"] = ["10.10.0.0/16"]

    control.store.update("CHG-0001", swap)
    (result,) = call(control, ("execute_change", {"change_id": "CHG-0001"}))
    assert "diff changed after approval" in error(result)
    assert firewall.get_rule("R60") is None


def test_standard_change_runs_without_a_human_over_mcp(control):
    _, result = call(
        control, proposal(ADD_MONITOR_HOST), ("execute_change", {"change_id": "CHG-0001"})
    )
    assert body(result)["state"] == ChangeState.VERIFIED.value


@pytest.mark.parametrize(
    ("name", "args", "message"),
    [
        ("get_change", {"change_id": "CHG-0099"}, "no change with id"),
        ("get_change", {"change_id": "../../etc/passwd"}, "no change with id"),
        ("execute_change", {"change_id": "CHG-0099"}, "no change with id"),
        ("propose_change", {"intent": " ", "diff": ADD_PARTNER, "rollback_plan": "x"}, "intent"),
    ],
)
def test_bad_calls_come_back_as_tool_errors(control, name, args, message):
    (result,) = call(control, (name, args))
    assert message in error(result)


def test_agent_id_must_be_an_agent_identity(control):
    with pytest.raises(ValueError, match="agent:name"):
        build_server(control, agent_id="human:alice")


def test_control_from_env(monkeypatch, tmp_path, firewall_path):
    monkeypatch.setenv("ACC_FIREWALL", str(firewall_path))
    monkeypatch.setenv("ACC_STATE_DIR", str(tmp_path / "s"))
    control = control_from_env()
    assert control.get_config("agent:x")["device"] == "edge-fw-01"
    assert control.store.root == tmp_path / "s"


def test_log_level_is_checked(control):
    build_server(control, log_level="warning")
    with pytest.raises(ValueError, match="log level"):
        build_server(control, log_level="chatty")
