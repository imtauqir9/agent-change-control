"""The agent side of change control: the PreToolUse hook, an MCP client and two agents.

- ``hook``: the PreToolUse hooks that check every tool call before it runs.
- ``tools``: an MCP client for the change-control server, over stdio.
- ``fake``: a scripted agent that plays the demo with no API key.
- ``live``: a Claude agent built on the Claude Agent SDK (``pip install
  'agent-change-control[agent]'``).

``agent/run_agent.py`` at the root of the repository is the command line for both.
"""
