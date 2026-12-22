"""The command line behind ``agent/run_agent.py``.

::

    python agent/run_agent.py demo/requests/01-standard.md          # Claude (needs an API key)
    python agent/run_agent.py --fake demo/requests/01-standard.md   # the scripted agent
    python agent/run_agent.py --fake demo/requests/02-normal-execute.md --var CHANGE_ID=CHG-0002
    python agent/run_agent.py --execute CHG-0003 --no-hook          # one raw execute_change

``{CHANGE_ID}`` (or any ``{NAME}`` given with ``--var NAME=value``) in a request is
replaced before the agent sees it.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

from acc.agent import fake, live

DEFAULT_AGENT_ID = "agent:claude"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="run_agent.py",
        description="Give an agent a change request. It can only use the change-control tools.",
    )
    parser.add_argument("request", nargs="?", help="A request file, or the request text itself.")
    parser.add_argument(
        "--fake",
        action="store_true",
        help="Use the scripted agent instead of Claude: no API key, no cost.",
    )
    parser.add_argument(
        "--execute",
        metavar="CHANGE_ID",
        help="Make one execute_change call on this change, with no model.",
    )
    parser.add_argument(
        "--no-hook",
        action="store_true",
        help="Leave out the PreToolUse hook (scripted agent and --execute only), to show "
        "that the server refuses on its own.",
    )
    parser.add_argument(
        "--var",
        action="append",
        default=[],
        metavar="NAME=VALUE",
        help="Replace {NAME} in the request with VALUE.",
    )
    parser.add_argument(
        "--model", default=os.environ.get("ACC_MODEL", live.DEFAULT_MODEL), help="Claude model."
    )
    parser.add_argument(
        "--effort", choices=["low", "medium", "high", "xhigh", "max"], help="Claude's effort level."
    )
    parser.add_argument("--max-turns", type=int, default=live.DEFAULT_MAX_TURNS)
    parser.add_argument(
        "--agent-id",
        default=os.environ.get("ACC_AGENT_ID", DEFAULT_AGENT_ID),
        help="The identity the server records for this agent (agent:name).",
    )
    parser.add_argument("--system-prompt", type=Path, help="The system prompt file.")
    args = parser.parse_args(argv)
    if args.execute and args.request:
        parser.error("give a request or --execute, not both")
    if not args.execute and not args.request:
        parser.error("give a request (a file or text), or --execute CHANGE_ID")
    if args.no_hook and not (args.fake or args.execute):
        parser.error("--no-hook only works with --fake or --execute; Claude always runs hooked")
    return args


def load_request(request: str, variables: list[str]) -> tuple[str, str | None]:
    """The request text with variables filled in, and the file's stem if it was a file."""
    path = Path(request)
    name: str | None = None
    if path.suffix in {".md", ".txt"} or path.is_file():
        text = path.read_text(encoding="utf-8")
        name = path.stem
    else:
        text = request
    for item in variables:
        key, sep, value = item.partition("=")
        if not sep or not key:
            raise SystemExit(f"--var needs NAME=VALUE, got {item!r}")
        text = text.replace("{" + key + "}", value)
    return text.strip(), name


def main(argv: list[str] | None = None, default_prompt: Path | None = None) -> int:
    args = parse_args(argv)
    if args.execute:
        agent = asyncio.run(
            fake.execute_once(args.execute, agent_id=args.agent_id, use_hook=not args.no_hook)
        )
        return 0 if all(result.ok for _, result in agent.results) else 1

    text, name = load_request(args.request, args.var)
    print(f"request: {text}\n")
    if args.fake:
        if name is None:
            print("the scripted agent needs one of the demo request files", file=sys.stderr)
            return 2
        try:
            asyncio.run(
                fake.run_script(name, text, agent_id=args.agent_id, use_hook=not args.no_hook)
            )
        except KeyError as exc:
            print(exc.args[0], file=sys.stderr)
            return 2
        return 0

    prompt_file = args.system_prompt or default_prompt
    if prompt_file is None:
        print("live mode needs --system-prompt", file=sys.stderr)
        return 2
    try:
        ok = asyncio.run(
            live.run_live(
                text,
                system_prompt=prompt_file.read_text(encoding="utf-8"),
                agent_id=args.agent_id,
                model=args.model,
                effort=args.effort,
                max_turns=args.max_turns,
            )
        )
    except live.AgentSdkMissing as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0 if ok else 1
