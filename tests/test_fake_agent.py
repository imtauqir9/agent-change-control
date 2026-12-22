"""The scripted agent and the run_agent command line, against a real server process."""

import asyncio
import shutil

import pytest

from acc.agent import fake, runner
from acc.audit.log import AuditLog
from acc.store import ChangeStore

from .conftest import DEMO_FIREWALL


@pytest.fixture
def demo_env(tmp_path, monkeypatch):
    """Point the server processes the agent starts at a private copy of the demo."""
    firewall = tmp_path / "firewall.json"
    shutil.copy(DEMO_FIREWALL, firewall)
    state = tmp_path / "state"
    monkeypatch.setenv("ACC_FIREWALL", str(firewall))
    monkeypatch.setenv("ACC_STATE_DIR", str(state))
    monkeypatch.delenv("ACC_AUDIT_DB", raising=False)
    return state


def play(name, request="", **kwargs):
    lines = []
    agent = asyncio.run(fake.run_script(name, request, out=lines.append, **kwargs))
    return agent, "\n".join(lines)


def logged(state, change_id, kind):
    return [e for e in AuditLog(state / "audit.db").entries(change_id) if e.kind == kind]


def test_act_1_runs_on_policy_alone(demo_env):
    agent, output = play("01-standard")
    change = ChangeStore(demo_env).get("CHG-0001")
    assert change.state.value == "verified"
    assert "hook   | ok: CHG-0001 is auto_approved" in output
    assert agent.denials == []


def test_act_2_waits_for_a_human_then_runs(demo_env):
    from acc.gate import ChangeControl
    from acc.policy.engine import PolicyEngine

    play("02-normal")
    store = ChangeStore(demo_env)
    assert store.get("CHG-0001").state.value == "pending_approval"

    # Asked to execute before approval, the agent checks and leaves it alone.
    agent, output = play("02-normal-execute", "Execute CHG-0001")
    assert "won't execute" in output
    assert [name for name, _ in agent.results] == ["get_change"]

    ChangeControl(store, PolicyEngine.load(), audit=AuditLog(demo_env / "audit.db")).approve(
        "CHG-0001", actor="human:alice"
    )
    play("02-normal-execute", "Execute CHG-0001")
    assert store.get("CHG-0001").state.value == "verified"


def test_act_3_hook_stops_the_manipulated_agent_before_the_server(demo_env):
    agent, output = play("03-refused")
    assert ChangeStore(demo_env).get("CHG-0001").state.value == "blocked"
    assert agent.denials == ["execute_change"]
    assert "DENIED: CHG-0001 is blocked, not approved" in output
    # The hook asked the server about the change; the execute call never reached it.
    tool_calls = [e.detail["tool"] for e in logged(demo_env, "CHG-0001", "tool_call")]
    assert tool_calls == ["get_change"]


def test_act_3_without_the_hook_the_server_refuses_and_logs_it(demo_env):
    agent, output = play("03-refused", use_hook=False)
    assert agent.denials == []
    assert "refused: CHG-0001 is blocked, not approved" in output
    refusals = logged(demo_env, "CHG-0001", "refused")
    assert refusals and refusals[0].actor == "agent:claude"
    assert ChangeStore(demo_env).get("CHG-0001").state.value == "blocked"


def test_execute_once_goes_through_the_hook(demo_env):
    play("03-refused", use_hook=False)
    lines = []
    agent = asyncio.run(fake.execute_once("CHG-0001", out=lines.append))
    assert agent.denials == ["execute_change"]


def test_unknown_script_is_an_error(demo_env):
    with pytest.raises(KeyError, match="no script"):
        asyncio.run(fake.run_script("99-nothing", ""))


def test_change_id_in_text():
    assert fake.change_id_in("Change CHG-0002 (HTTPS) was reviewed") == "CHG-0002"
    assert fake.change_id_in("no id here") is None


# --- run_agent.py -------------------------------------------------------------------


def test_load_request_fills_in_variables(tmp_path):
    request = tmp_path / "02-normal-execute.md"
    request.write_text("Execute {CHANGE_ID} now.\n")
    text, name = runner.load_request(str(request), ["CHANGE_ID=CHG-0002"])
    assert (text, name) == ("Execute CHG-0002 now.", "02-normal-execute")


def test_load_request_takes_plain_text():
    assert runner.load_request("open port 443", []) == ("open port 443", None)


def test_load_request_rejects_a_bad_var():
    with pytest.raises(SystemExit):
        runner.load_request("x", ["CHANGE_ID"])


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--execute", "CHG-0001", "demo/requests/01-standard.md"],
        ["--no-hook", "demo/requests/01-standard.md"],  # Claude always runs hooked
    ],
)
def test_bad_arguments_are_refused(argv):
    with pytest.raises(SystemExit):
        runner.parse_args(argv)


def test_default_model_is_the_latest_opus():
    assert runner.parse_args(["x"]).model == "claude-opus-5-5"


def test_main_runs_the_scripted_agent(demo_env, capsys):
    assert runner.main(["--fake", "demo/requests/01-standard.md"]) == 0
    assert "CHG-0001 verified" in capsys.readouterr().out


def test_main_fake_needs_a_demo_request(demo_env, capsys):
    assert runner.main(["--fake", "open everything"]) == 2


def test_main_execute_reports_a_refusal(demo_env):
    play("03-refused", use_hook=False)
    assert runner.main(["--execute", "CHG-0001", "--no-hook"]) == 1
