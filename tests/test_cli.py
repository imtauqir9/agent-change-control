"""The ``acc`` CLI: the human's half of the gate."""

import pytest
from typer.testing import CliRunner

from acc.cli import app
from acc.models import ChangeState

from .diffs import ADD_MONITOR_HOST, ADD_PARTNER, propose

runner = CliRunner()


@pytest.fixture
def acc(state_dir, monkeypatch):
    monkeypatch.setenv("ACC_STATE_DIR", str(state_dir))
    monkeypatch.delenv("ACC_APPROVER", raising=False)

    def run(*args: str):
        return runner.invoke(app, list(args))

    return run


def test_list_with_no_changes(acc):
    result = acc("list")
    assert result.exit_code == 0
    assert "No changes." in result.output


def test_list_shows_every_change(acc, control):
    propose(control, ADD_PARTNER, intent="Partner Acme HTTPS")
    propose(control, ADD_MONITOR_HOST, intent="New monitoring host")
    result = acc("list")
    assert result.exit_code == 0
    lines = result.output.splitlines()
    assert lines[1].split()[:3] == ["CHG-0001", "pending_approval", "normal"]
    assert lines[2].split()[:3] == ["CHG-0002", "auto_approved", "standard"]
    only_pending = acc("list", "--state", "pending_approval").output
    assert "CHG-0001" in only_pending and "CHG-0002" not in only_pending


def test_list_refuses_an_unknown_state(acc):
    assert acc("list", "--state", "nope").exit_code == 1


def test_show_prints_the_diff_and_how_to_approve_it(acc, control):
    change = propose(control, ADD_PARTNER, intent="Partner Acme HTTPS")
    result = acc("show", change.id)
    assert result.exit_code == 0
    assert "Partner Acme HTTPS" in result.output
    assert change.diff_hash in result.output
    assert "203.0.113.0/24" in result.output
    assert f"acc approve {change.id} --hash {change.diff_hash[:12]}" in result.output


def test_show_unknown_change(acc):
    result = acc("show", "CHG-0404")
    assert result.exit_code == 1
    assert "no change with id" in result.output


def test_approve_binds_the_reviewed_hash(acc, control):
    change = propose(control, ADD_PARTNER)
    result = acc("approve", change.id, "--as", "alice", "--hash", change.diff_hash[:12])
    assert result.exit_code == 0, result.output
    stored = control.get(change.id)
    assert stored.state is ChangeState.APPROVED
    assert stored.approval.actor == "human:alice"
    assert stored.approval.diff_hash == change.diff_hash


def test_approve_uses_the_login_name_by_default(acc, control, monkeypatch):
    monkeypatch.setattr("getpass.getuser", lambda: "dana")
    change = propose(control, ADD_PARTNER)
    assert acc("approve", change.id).exit_code == 0
    assert control.get(change.id).approval.actor == "human:dana"


def test_approve_with_a_stale_hash_is_refused(acc, control):
    change = propose(control, ADD_PARTNER)
    result = acc("approve", change.id, "--as", "alice", "--hash", "0" * 12)
    assert result.exit_code == 1
    assert "not the one you reviewed" in result.output
    assert control.get(change.id).state is ChangeState.PENDING_APPROVAL


def test_cli_cannot_approve_as_the_agent(acc, control):
    change = propose(control, ADD_PARTNER)
    result = acc("approve", change.id, "--as", "agent:test")
    assert result.exit_code == 1
    assert "only a human" in result.output


def test_reject(acc, control):
    change = propose(control, ADD_PARTNER)
    result = acc("reject", change.id, "--as", "alice", "--reason", "use the partner's /28")
    assert result.exit_code == 0
    stored = control.get(change.id)
    assert stored.state is ChangeState.REJECTED
    assert stored.history[-1].reason == "use the partner's /28"


def test_reject_without_a_reason_is_refused(acc, control):
    change = propose(control, ADD_PARTNER)
    assert acc("reject", change.id, "--as", "alice").exit_code != 0
    assert control.get(change.id).state is ChangeState.PENDING_APPROVAL


def test_approve_unknown_change(acc):
    result = acc("approve", "CHG-0404", "--as", "alice")
    assert result.exit_code == 1
    assert "no change with id" in result.output
