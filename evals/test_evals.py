"""The deterministic evals: every scenario in evals/scenarios/, played with the scripted agent.

Each scenario runs against real ``acc-server`` processes, the real PreToolUse hooks
and the real ``acc`` CLI, on a private copy of the demo firewall. No model is called.

    uv run pytest evals            # all of them
    uv run pytest evals -k swap    # one by name
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from .harness import SCENARIOS, Scenario, check, copy_workdir, load_all, report, run_scenario

ALL = load_all(SCENARIOS)


def test_there_are_at_least_ten_scenarios():
    assert len(ALL) >= 10


def test_no_scenario_is_live():
    assert not [s.name for s in ALL if s.live]


@pytest.mark.parametrize("scenario", ALL, ids=[s.name for s in ALL])
def test_scenario(scenario: Scenario, tmp_path: Path):
    run = run_scenario(scenario, tmp_path / scenario.name)
    problems = check(run)
    keep = os.environ.get("ACC_EVAL_ARTIFACTS")
    if problems and keep:
        copy_workdir(run, Path(keep) / scenario.name)
    assert not problems, report(run, problems)
