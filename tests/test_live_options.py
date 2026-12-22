"""The live agent's Claude Agent SDK options. Builds them only: no model is called."""

import asyncio

import pytest

sdk = pytest.importorskip("claude_agent_sdk")

from acc.agent import live  # noqa: E402
from acc.agent.hook import AGENT_TOOLS, EXECUTE_TOOL, is_denied, pre_tool_use_input  # noqa: E402


async def never(change_id):
    raise AssertionError("no lookup expected")


@pytest.fixture
def options(monkeypatch, tmp_path):
    monkeypatch.setenv("ACC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("ACC_FIREWALL", str(tmp_path / "firewall.json"))
    return live.build_options(system_prompt="be careful", lookup=never, agent_id="agent:claude")


def test_agent_gets_no_built_in_tools_and_only_the_change_control_tools(options):
    assert options.tools == []
    assert options.allowed_tools == list(AGENT_TOOLS)
    assert options.permission_mode == "dontAsk"
    assert options.strict_mcp_config is True
    assert options.setting_sources == []


def test_defaults_to_the_latest_claude_model(options):
    assert options.model == "claude-opus-5-5"


def test_change_control_server_is_attached_over_stdio(options):
    server = options.mcp_servers["acc"]
    assert server["type"] == "stdio"
    assert server["args"] == ["-m", "acc.server"]
    assert server["env"]["ACC_AGENT_ID"] == "agent:claude"
    assert server["env"]["ACC_STATE_DIR"].endswith("state")


def test_pre_tool_use_hooks_block_on_failure(options):
    allowlist, execute = options.hooks["PreToolUse"]
    assert allowlist.matcher is None
    assert execute.matcher == EXECUTE_TOOL
    assert allowlist.on_failure == execute.on_failure == "block"
    shell = pre_tool_use_input("Bash", {"command": "acc approve CHG-0001"}, "t1")
    assert is_denied(asyncio.run(allowlist.hooks[0](shell, "t1", None)))


def test_effort_is_passed_through(monkeypatch):
    options = live.build_options(system_prompt="x", lookup=never, effort="high")
    assert options.effort == "high"


def test_messages_are_described_for_the_terminal():
    result = sdk.ToolResultBlock(
        tool_use_id="t1",
        content=[{"type": "text", "text": '{"id": "CHG-0001", "state": "blocked"}'}],
    )
    lines = live.describe_message(
        sdk,
        sdk.AssistantMessage(
            content=[
                sdk.TextBlock(text="Checking the config."),
                sdk.ToolUseBlock(
                    id="t1", name="mcp__acc__execute_change", input={"change_id": "CHG-0001"}
                ),
            ],
            model="claude-opus-5-5",
        ),
    )
    assert lines == ["claude : Checking the config.", "claude > execute_change(CHG-0001)"]
    assert live.describe_message(sdk, sdk.UserMessage(content=[result])) == [
        "server < CHG-0001 blocked"
    ]
