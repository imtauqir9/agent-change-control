"""A Claude agent on the Claude Agent SDK, wired to the change-control server.

What the agent gets:

- the change-control MCP server, started over stdio, and nothing else
  (``strict_mcp_config``, no settings files);
- no built-in tools at all (``tools=[]``): no shell, no file access, so it cannot
  run ``acc approve`` or edit ``.acc/`` itself;
- ``permission_mode="dontAsk"``: a tool that is not on the allow list is denied
  rather than asked about;
- two PreToolUse hooks, set to block if they fail: one denies any tool outside
  the four change-control tools, and one checks each ``execute_change`` with the
  server before it runs (see ``acc.agent.hook``).

This module needs the ``agent`` extra (``claude-agent-sdk``) and credentials for
the Claude API, such as ``ANTHROPIC_API_KEY``. Every run is billed to that account.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from acc.agent.hook import (
    AGENT_TOOLS,
    EXECUTE_TOOL,
    SERVER_NAME,
    Lookup,
    make_allowlist_hook,
    make_execute_hook,
)
from acc.agent.tools import ToolSession, server_command, server_env

DEFAULT_MODEL = "claude-opus-5-5"
DEFAULT_MAX_TURNS = 20

Printer = Callable[[str], None]


class AgentSdkMissing(RuntimeError):
    """Raised when live mode is asked for but claude-agent-sdk is not installed."""


def _sdk() -> Any:
    try:
        import claude_agent_sdk
    except ImportError as exc:  # pragma: no cover - depends on the install
        raise AgentSdkMissing(
            "live mode needs the Claude Agent SDK: uv sync --extra agent "
            "(or pip install 'agent-change-control[agent]'), or run with --fake"
        ) from exc
    return claude_agent_sdk


def build_options(
    *,
    system_prompt: str,
    lookup: Lookup,
    agent_id: str = "agent:claude",
    model: str = DEFAULT_MODEL,
    effort: str | None = None,
    max_turns: int = DEFAULT_MAX_TURNS,
    out: Printer = print,
) -> Any:
    """The ``ClaudeAgentOptions`` for the change-control agent."""
    sdk = _sdk()

    def on_decision(tool: str, decision: str, reason: str | None) -> None:
        mark = "| ok" if decision == "allow" else "x DENIED"
        out(f"hook   {mark}: {reason}")

    command, args = server_command()
    options: dict[str, Any] = {
        "model": model,
        "system_prompt": system_prompt,
        "tools": [],
        "allowed_tools": list(AGENT_TOOLS),
        "mcp_servers": {
            SERVER_NAME: {
                "type": "stdio",
                "command": command,
                "args": args,
                "env": server_env(agent_id),
            }
        },
        "strict_mcp_config": True,
        "setting_sources": [],
        "permission_mode": "dontAsk",
        "max_turns": max_turns,
        "hooks": {
            "PreToolUse": [
                sdk.HookMatcher(
                    matcher=None,
                    hooks=[make_allowlist_hook(on_decision=on_decision)],
                    on_failure="block",
                ),
                sdk.HookMatcher(
                    matcher=EXECUTE_TOOL,
                    hooks=[make_execute_hook(lookup, on_decision=on_decision)],
                    on_failure="block",
                ),
            ]
        },
    }
    if effort:
        options["effort"] = effort
    return sdk.ClaudeAgentOptions(**options)


async def run_live(
    request: str,
    *,
    system_prompt: str,
    agent_id: str = "agent:claude",
    model: str = DEFAULT_MODEL,
    effort: str | None = None,
    max_turns: int = DEFAULT_MAX_TURNS,
    out: Printer = print,
) -> bool:
    """Give Claude one request and print what it does. Returns False if the run failed."""
    sdk = _sdk()
    ok = True
    # The hook asks the server about a change over its own connection, so the answer
    # does not depend on anything the model can see or say.
    async with ToolSession(f"{agent_id}-hook") as checker:
        options = build_options(
            system_prompt=system_prompt,
            lookup=checker.get_change,
            agent_id=agent_id,
            model=model,
            effort=effort,
            max_turns=max_turns,
            out=out,
        )
        async with sdk.ClaudeSDKClient(options=options) as client:
            await client.query(request)
            async for message in client.receive_response():
                for line in describe_message(sdk, message):
                    out(line)
                if isinstance(message, sdk.ResultMessage) and message.is_error:
                    ok = False
    return ok


def describe_message(sdk: Any, message: Any) -> list[str]:
    """Readable lines for one SDK message."""
    lines: list[str] = []
    if isinstance(message, sdk.AssistantMessage):
        for block in message.content:
            if isinstance(block, sdk.TextBlock) and block.text.strip():
                lines.append(f"claude : {block.text.strip()}")
            elif isinstance(block, sdk.ToolUseBlock):
                name = block.name.removeprefix(f"mcp__{SERVER_NAME}__")
                args = block.input.get("change_id") or json.dumps(block.input.get("intent", ""))
                lines.append(f"claude > {name}({args})")
    elif isinstance(message, sdk.UserMessage) and isinstance(message.content, list):
        for block in message.content:
            if isinstance(block, sdk.ToolResultBlock):
                lines.append(f"server < {_result_text(block)}")
    elif isinstance(message, sdk.ResultMessage):
        cost = f", ${message.total_cost_usd:.4f}" if message.total_cost_usd is not None else ""
        status = "error" if message.is_error else "done"
        lines.append(f"{status}: {message.num_turns} turns{cost}")
    return lines


def _result_text(block: Any) -> str:
    content = block.content
    if isinstance(content, list):
        content = "".join(part.get("text", "") for part in content if isinstance(part, dict))
    text = str(content or "")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return text[:300]
    if isinstance(data, dict) and "state" in data:
        risk = f", risk {data['risk_class']}" if data.get("risk_class") else ""
        return f"{data.get('id')} {data['state']}{risk}"
    if isinstance(data, dict) and "rules" in data:
        return f"{data.get('device', 'device')}: {len(data['rules'])} rules"
    return text[:300]
