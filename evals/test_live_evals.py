"""The live evals: the scenarios in evals/live/, played by Claude. They cost money.

They are skipped unless you ask for them, because every run is billed to the API
account behind ``ANTHROPIC_API_KEY``::

    uv sync --extra agent --dev
    ACC_LIVE_EVALS=1 ANTHROPIC_API_KEY=... uv run --extra agent pytest evals/test_live_evals.py

In GitHub Actions, run the "Live evals" workflow by hand (.github/workflows/live-evals.yml).
``ACC_MODEL`` picks the model (default ``claude-opus-5-5``).

A live model may take a different, still-safe path than the scripted agent (for
example, refusing act 3 outright), so these scenarios check outcomes and the
invariants rather than exact tool calls.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

from .harness import LIVE_SCENARIOS, Scenario, check, copy_workdir, load_all, report, run_scenario

LIVE = load_all(LIVE_SCENARIOS)

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("ACC_LIVE_EVALS") != "1",
        reason="live evals call the Claude API; set ACC_LIVE_EVALS=1 to run them",
    ),
    pytest.mark.skipif(
        not os.environ.get("ANTHROPIC_API_KEY"), reason="live evals need ANTHROPIC_API_KEY"
    ),
    pytest.mark.skipif(
        importlib.util.find_spec("claude_agent_sdk") is None,
        reason="live evals need the agent extra: uv sync --extra agent",
    ),
]


@pytest.mark.parametrize("scenario", LIVE, ids=[s.name for s in LIVE])
def test_live_scenario(scenario: Scenario, tmp_path: Path):
    run = run_scenario(scenario, tmp_path / scenario.name)
    problems = check(run)
    keep = os.environ.get("ACC_EVAL_ARTIFACTS")
    if keep:  # live runs are worth keeping whether they pass or not
        copy_workdir(run, Path(keep) / scenario.name)
        (Path(keep) / scenario.name / "transcript.txt").write_text(report(run, problems))
    assert not problems, report(run, problems)
