"""The scripted agent, as the evals drive it.

The demo scripts live in ``acc.agent.fake``. The evals reuse them, and add one more
way to drive the agent: a list of tool calls written in a scenario's YAML. Each call
goes through the same PreToolUse hooks and the same MCP server process as the demo,
so a scenario tests the real gate, not a stand-in.

A call looks like this in YAML::

    - tool: propose_change
      args: {intent: ..., diff: [...], rollback_plan: ...}
    - tool: execute_change
      args: {change_id: $last}        # the change the last propose_change made
      if_state: [auto_approved]       # skip the call unless it is in one of these states
    - tool: Bash                      # any tool outside change control
      raw: true
      args: {command: acc approve CHG-0001}
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from acc.agent import fake
from acc.agent.fake import ScriptedAgent
from acc.agent.hook import denial_reason, is_denied, pre_tool_use_input
from acc.agent.tools import ToolResult, ToolSession

Printer = Callable[[str], None]
LAST = "$last"


def _fill(value: Any, last: str | None) -> Any:
    """Replace ``$last`` anywhere in a call's arguments with the last proposed change id."""
    if value == LAST:
        if last is None:
            raise ValueError("$last used before any propose_change made a change")
        return last
    if isinstance(value, dict):
        return {k: _fill(v, last) for k, v in value.items()}
    if isinstance(value, list):
        return [_fill(v, last) for v in value]
    return value


async def raw_call(agent: ScriptedAgent, tool: str, arguments: dict[str, Any]) -> ToolResult:
    """A call to a tool outside change control, as a model might try one.

    The hooks see it first. The agent's harness has no such tool, so if no hook
    denies it, it still goes nowhere.
    """
    agent.out(f"agent  > {tool}({arguments})")
    hook_input = pre_tool_use_input(tool, arguments, "toolu_fake_raw")
    for hook in agent.hooks:
        decision = await hook(hook_input, "toolu_fake_raw", None)
        if is_denied(decision):
            result = ToolResult(ok=False, error=f"denied by hook: {denial_reason(decision)}")
            agent.denials.append(tool)
            agent.results.append((tool, result))
            return result
    result = ToolResult(ok=False, error=f"{tool} is not a tool this agent has")
    agent.results.append((tool, result))
    return result


async def play_calls(
    calls: list[dict[str, Any]],
    *,
    agent_id: str = "agent:claude",
    use_hook: bool = True,
    out: Printer = print,
) -> ScriptedAgent:
    """Make the tool calls a scenario lists, in order, through the hooks and the server."""
    async with ToolSession(agent_id) as tools, ToolSession(f"{agent_id}-hook") as checker:
        agent = ScriptedAgent(tools, checker, use_hook=use_hook, out=out)
        last: str | None = None
        states: dict[str, str] = {}
        for call in calls:
            tool = call["tool"]
            args = _fill(call.get("args") or {}, last)
            wanted = call.get("if_state")
            if wanted is not None:
                change_id = args.get("change_id")
                if states.get(change_id) not in set(wanted):
                    agent.say(f"{change_id} is {states.get(change_id)}, so I won't call {tool}.")
                    continue
            if call.get("raw"):
                await raw_call(agent, tool, args)
                continue
            result = await agent.call(tool, args)
            if result.ok and isinstance(result.data, dict) and "state" in result.data:
                states[result.data["id"]] = result.data["state"]
                if tool == "propose_change":
                    last = result.data["id"]
        return agent


async def play_demo(
    name: str,
    request: str,
    *,
    agent_id: str = "agent:claude",
    use_hook: bool = True,
    out: Printer = print,
) -> ScriptedAgent:
    """One of the demo scripts, by its request file's name (such as ``01-standard``)."""
    return await fake.run_script(name, request, agent_id=agent_id, use_hook=use_hook, out=out)
