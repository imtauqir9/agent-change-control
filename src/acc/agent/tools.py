"""An MCP client for the change-control server, run over stdio as its own process.

The scripted agent makes its tool calls through a ``ToolSession``, and the
PreToolUse hook asks the server about a change through one. Each session starts
``acc-server`` (``python -m acc.server``) with the ``ACC_*`` settings of the
current environment, so it sees the same firewall, change store and audit log as
the ``acc`` CLI in another terminal.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from mcp import Client
from mcp.client.stdio import StdioServerParameters

SETTINGS = (
    "ACC_FIREWALL",
    "ACC_STATE_DIR",
    "ACC_POLICIES",
    "ACC_AUDIT_DB",
    "ACC_FLOWS",
    "ACC_LOG_LEVEL",
    "ACC_APPROVAL_MAX_AGE",
)


def server_env(agent_id: str, environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """The environment the server process gets: the ACC_* settings and its agent id."""
    source = os.environ if environ is None else environ
    env = {key: source[key] for key in SETTINGS if source.get(key)}
    env["ACC_AGENT_ID"] = agent_id
    # Refusals are the point of the demo, and the agent reads them as tool errors.
    # The server's own log line for each one is noise on the terminal.
    env.setdefault("ACC_LOG_LEVEL", "WARNING")
    return env


def server_command() -> tuple[str, list[str]]:
    """How to start the server: this Python, so it runs from the same environment."""
    return sys.executable, ["-m", "acc.server"]


def server_params(agent_id: str, environ: Mapping[str, str] | None = None) -> StdioServerParameters:
    command, args = server_command()
    return StdioServerParameters(command=command, args=args, env=server_env(agent_id, environ))


@dataclass(frozen=True)
class ToolResult:
    """One tool call's answer: the parsed JSON on success, the error text otherwise."""

    ok: bool
    data: Any = None
    error: str = ""


class ToolError(Exception):
    """Raised by ``ToolSession.get_change`` when the server answers with an error."""


class ToolSession:
    """One MCP session with the change-control server.

    Use it as an async context manager::

        async with ToolSession("agent:demo") as tools:
            result = await tools.call("get_config")
    """

    def __init__(self, agent_id: str, environ: Mapping[str, str] | None = None) -> None:
        self.agent_id = agent_id
        self._client = Client(server_params(agent_id, environ))

    async def __aenter__(self) -> ToolSession:
        await self._client.__aenter__()
        return self

    async def __aexit__(self, *exc_info: Any) -> None:
        await self._client.__aexit__(*exc_info)

    async def list_tools(self) -> list[str]:
        return [tool.name for tool in (await self._client.list_tools()).tools]

    async def call(self, name: str, arguments: dict[str, Any] | None = None) -> ToolResult:
        result = await self._client.call_tool(name, arguments or {})
        text = "".join(getattr(block, "text", "") for block in result.content)
        if result.is_error:
            return ToolResult(ok=False, error=text)
        try:
            return ToolResult(ok=True, data=json.loads(text) if text else None)
        except json.JSONDecodeError:
            return ToolResult(ok=True, data=text)

    async def get_change(self, change_id: str) -> dict[str, Any]:
        """``get_change``, raising ``ToolError`` if the server refuses. Used as a hook lookup."""
        result = await self.call("get_change", {"change_id": change_id})
        if not result.ok:
            raise ToolError(result.error)
        return result.data
