"""The MCP server with the M3 audit log and post-checks, as ``acc-server`` runs it."""

import pytest

from acc.audit.verify import verify_chain
from acc.checks.post import FlowCheck
from acc.models import ChangeState
from acc.server import control_from_env

from .diffs import HUMAN, REMOVE_HEALTH_CHECKS
from .test_server import body, call, proposal


@pytest.fixture
def from_env(monkeypatch, tmp_path, firewall_path):
    monkeypatch.setenv("ACC_FIREWALL", str(firewall_path))
    monkeypatch.setenv("ACC_STATE_DIR", str(tmp_path / "s"))
    monkeypatch.delenv("ACC_AUDIT_DB", raising=False)
    monkeypatch.delenv("ACC_FLOWS", raising=False)
    return control_from_env


def test_control_from_env_has_an_audit_log_and_flow_check(from_env, tmp_path):
    control = from_env()
    assert control.audit.path == tmp_path / "s" / "audit.db"
    assert any(isinstance(c, FlowCheck) for c in control.post_checks)


def test_audit_db_and_flows_can_be_set(from_env, monkeypatch, tmp_path):
    flows = tmp_path / "flows.yaml"
    flows.write_text("version: 1\nmust_permit: []\n")
    monkeypatch.setenv("ACC_AUDIT_DB", str(tmp_path / "elsewhere" / "log.db"))
    monkeypatch.setenv("ACC_FLOWS", str(flows))
    control = from_env()
    assert control.audit.path == tmp_path / "elsewhere" / "log.db"
    assert [c.flows for c in control.post_checks if isinstance(c, FlowCheck)] == [[]]


def test_act4_over_mcp_rolls_back_and_logs_every_call(from_env, firewall):
    control = from_env()
    (proposed,) = call(control, proposal(REMOVE_HEALTH_CHECKS))
    change_id = body(proposed)["id"]
    control.approve(change_id, actor=HUMAN)

    fetched, executed = call(
        control,
        ("get_change", {"change_id": change_id}),
        ("execute_change", {"change_id": change_id}),
    )
    assert body(fetched)["state"] == "approved"
    assert body(executed)["state"] == ChangeState.ROLLED_BACK.value
    assert firewall.get_rule("R20") is not None

    tools = [e.detail["tool"] for e in control.audit.entries() if e.kind == "tool_call"]
    assert tools == ["propose_change", "get_change", "execute_change"]
    assert {e.actor for e in control.audit.entries() if e.kind == "tool_call"} == {"agent:claude"}
    assert verify_chain(control.audit).ok
