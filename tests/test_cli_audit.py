"""``acc audit``: verify, log and export, plus approvals landing in the log."""

import json

import pytest
from typer.testing import CliRunner

from acc.cli import app
from acc.models import ChangeState

from .audit_helpers import tamper
from .diffs import ADD_PARTNER, AGENT, propose

runner = CliRunner()


@pytest.fixture
def acc(state_dir, monkeypatch):
    monkeypatch.setenv("ACC_STATE_DIR", str(state_dir))
    monkeypatch.delenv("ACC_APPROVER", raising=False)
    monkeypatch.delenv("ACC_AUDIT_DB", raising=False)

    def run(*args: str):
        return runner.invoke(app, list(args))

    return run


def test_verify_an_empty_log(acc):
    result = acc("audit", "verify")
    assert result.exit_code == 0
    assert "intact: 0 entries" in result.output


def test_cli_approval_is_logged_and_lets_the_change_run(acc, audited, audit):
    change = propose(audited, ADD_PARTNER)
    result = acc("approve", change.id, "--hash", change.diff_hash[:12], "--as", "alice")
    assert result.exit_code == 0, result.output
    approvals = [
        e
        for e in audit.entries(change.id)
        if e.kind == "transition" and e.detail["to_state"] == "approved"
    ]
    assert [e.actor for e in approvals] == ["human:alice"]
    assert audited.execute(change.id, actor=AGENT).state is ChangeState.VERIFIED


def test_verify_catches_a_hand_edited_row(acc, audited, audit):
    propose(audited, ADD_PARTNER)
    ok = acc("audit", "verify")
    assert ok.exit_code == 0
    assert "Head: 4:" in ok.output

    tamper(audit.path, "UPDATE entries SET actor = 'human:mallory' WHERE seq = 3")
    broken = acc("audit", "verify")
    assert broken.exit_code == 1
    assert "BROKEN" in broken.output
    assert "entry 3: contents do not match its hash" in broken.output
    assert "append-only triggers were removed" in broken.output


def test_verify_with_an_anchor(acc, audited, audit):
    propose(audited, ADD_PARTNER)
    head = audit.head()
    assert acc("audit", "verify", "--anchor", f"{head.seq}:{head.hash[:12]}").exit_code == 0
    tamper(audit.path, f"DELETE FROM entries WHERE seq = {head.seq}")
    assert acc("audit", "verify").exit_code == 0
    cut = acc("audit", "verify", "--anchor", f"{head.seq}:{head.hash[:12]}")
    assert cut.exit_code == 1
    assert "anchored entry is gone" in cut.output
    assert acc("audit", "verify", "--anchor", "nope").exit_code == 1


def test_log_prints_entries_for_one_change(acc, audited):
    first = propose(audited, ADD_PARTNER)
    propose(audited, ADD_PARTNER, intent="again")
    result = acc("audit", "log", "--change", first.id)
    assert result.exit_code == 0
    assert "pending_approval" in result.output
    assert "CHG-0002" not in result.output
    assert "No entries." in acc("audit", "log", "--change", "CHG-0099").output


def test_export_writes_jsonl(acc, audited, tmp_path):
    propose(audited, ADD_PARTNER)
    out = tmp_path / "audit.jsonl"
    result = acc("audit", "export", "--out", str(out))
    assert result.exit_code == 0
    rows = [json.loads(line) for line in out.read_text().splitlines()]
    assert [r["seq"] for r in rows] == [1, 2, 3, 4]
    assert rows[1]["kind"] == "proposed"
    to_stdout = acc("audit", "export")
    assert len(to_stdout.output.splitlines()) == 4


def test_db_option_points_at_another_log(acc, audited, tmp_path):
    propose(audited, ADD_PARTNER)
    other = tmp_path / "elsewhere.db"
    result = acc("audit", "verify", "--db", str(other))
    assert "intact: 0 entries" in result.output
