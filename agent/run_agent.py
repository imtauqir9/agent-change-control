#!/usr/bin/env python3
"""Give an agent one change request. The agent can only use the change-control tools.

    uv run python agent/run_agent.py demo/requests/01-standard.md          # Claude
    uv run python agent/run_agent.py --fake demo/requests/01-standard.md   # scripted, free

Live mode runs Claude on the Claude Agent SDK with the change-control MCP server
attached, no built-in tools, and a PreToolUse hook that checks every
``execute_change`` with the server before it runs. It needs the ``agent`` extra and
an ``ANTHROPIC_API_KEY``. See ``acc.agent`` for the parts.
"""

from pathlib import Path

from acc.agent.runner import main

SYSTEM_PROMPT = Path(__file__).resolve().parent / "prompts" / "system.md"

if __name__ == "__main__":
    raise SystemExit(main(default_prompt=SYSTEM_PROMPT))
