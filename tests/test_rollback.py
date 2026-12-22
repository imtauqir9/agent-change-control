"""M3 end to end: post-checks roll back, and the gate trusts only approvals in the log."""

import json

import pytest

from acc.adapters.base import AdapterError, config_hash
from acc.audit.verify import verify_chain
from acc.gate import ChangeControl, GateRefused, RollbackFailed
from acc.models import ChangeState
from acc.policy.engine import PolicyEngine
from acc.store import ChangeStore

from .audit_helpers import tamper
from .diffs import (
    ADD_MONITOR_HOST,
    ADD_PARTNER,
    AGENT,
    HUMAN,
    REMOVE_HEALTH_CHECKS,
    propose,
)


def approve(control, diff, intent="test change"):
    change = propose(control, diff, intent=intent)
    return control.approve(change.id, actor=HUMAN, expected_diff_hash=change.diff_hash[:12])


def logged(audit, change_id, kind):
    return [e for e in audit.entries(change_id) if e.kind == kind]


# --- demo act 4: an approved change that breaks health checks -----------------------------


def test_act4_failed_post_check_restores_the_snapshot(audited, audit, firewall):
    before = config_hash(firewall.read_back())
    change = approve(audited, REMOVE_HEALTH_CHECKS, intent="Remove unused web tier rule")
    assert change.state is ChangeState.APPROVED  # a human said yes; policy did not object

    done = audited.execute(change.id, actor=AGENT)

    assert done.state is ChangeState.ROLLED_BACK
    assert "lb-health-check" in done.history[-1].reason
    assert config_hash(firewall.read_back()) == before
    assert firewall.get_rule("R20") is not None
    assert audited.get(change.id).state is ChangeState.ROLLED_BACK

    checks = {e.detail["check"]: e.detail["passed"] for e in logged(audit, change.id, "post_check")}
    assert checks == {"read_back_matches": True, "required_flows": False}
    (rolled,) = [
        e for e in logged(audit, change.id, "transition") if e.detail["to_state"] == "rolled_back"
    ]
    assert rolled.detail["snapshot_id"] == done.snapshot_id
    assert rolled.detail["config_sha256"] == before
    assert rolled.detail["failed_config_sha256"] != before
    assert verify_chain(audit).ok


def test_a_passing_change_is_verified_and_logged(audited, audit, firewall):
    change = approve(audited, ADD_PARTNER)
    done = audited.execute(change.id, actor=AGENT)
    assert done.state is ChangeState.VERIFIED
    assert firewall.get_rule("R60") is not None
    checks = [e.detail["passed"] for e in logged(audit, change.id, "post_check")]
    assert checks == [True, True]
    (verified,) = [
        e for e in logged(audit, change.id, "transition") if e.detail["to_state"] == "verified"
    ]
    assert verified.detail["config_sha256"] == config_hash(firewall.read_back())


def test_a_standard_change_runs_with_the_policy_approval_in_the_log(audited, firewall):
    change = propose(audited, ADD_MONITOR_HOST)
    assert change.state is ChangeState.AUTO_APPROVED
    assert audited.execute(change.id, actor=AGENT).state is ChangeState.VERIFIED


def test_a_crashing_post_check_rolls_back(state_dir, firewall, audit):
    def boom(change, before, after):
        raise RuntimeError("probe timed out")

    control = ChangeControl(
        ChangeStore(state_dir), PolicyEngine.load(), firewall, post_checks=[boom], audit=audit
    )
    before = config_hash(firewall.read_back())
    done = control.execute(approve(control, ADD_PARTNER).id, actor=AGENT)
    assert done.state is ChangeState.ROLLED_BACK
    assert "post-check boom crashed: probe timed out" in done.history[-1].reason
    assert config_hash(firewall.read_back()) == before


class BrokenRestore:
    def __init__(self, firewall):
        self.fw = firewall

    def __getattr__(self, name):
        return getattr(self.fw, name)

    def restore(self, snapshot):
        raise AdapterError("device unreachable")


def test_a_failed_restore_leaves_the_change_executing(state_dir, firewall, audit):
    def fail(change, before, after):
        return "health checks failing"

    control = ChangeControl(
        ChangeStore(state_dir),
        PolicyEngine.load(),
        BrokenRestore(firewall),
        post_checks=[fail],
        audit=audit,
    )
    change = approve(control, ADD_PARTNER)
    with pytest.raises(RollbackFailed, match="could not be restored: device unreachable"):
        control.execute(change.id, actor=AGENT)
    assert control.get(change.id).state is ChangeState.EXECUTING  # not falsely rolled_back
    (failed,) = logged(audit, change.id, "rollback_failed")
    assert failed.detail["reason"] == "health checks failing"


# --- every tool call and state change lands in the log ------------------------------------


def test_every_tool_call_and_state_change_is_logged(audited, audit):
    audited.get_config(AGENT)
    change = approve(audited, ADD_PARTNER)
    audited.get_change(change.id, AGENT)
    audited.execute(change.id, actor=AGENT)

    tools = [e.detail["tool"] for e in audit.entries() if e.kind == "tool_call"]
    assert tools == ["get_config", "propose_change", "get_change", "execute_change"]
    states = [e.detail["to_state"] for e in audit.entries() if e.kind == "transition"]
    assert states == ["checked", "pending_approval", "approved", "executing", "verified"]
    (proposed,) = logged(audit, change.id, "proposed")
    assert proposed.detail["diff"] == ADD_PARTNER
    assert verify_chain(audit).ok


def test_refusals_are_logged(audited, audit):
    change = propose(audited, ADD_PARTNER)
    with pytest.raises(GateRefused):
        audited.execute(change.id, actor=AGENT)
    (refused,) = logged(audit, change.id, "refused")
    assert "not approved" in refused.detail["reason"]


# --- the M2 gap: an approval written straight into the change file ---------------------


def forge_approval(control, change):
    """What someone with write access to .acc could do: hand-write an approval."""
    path = control.store.changes_dir / f"{change.id}.json"
    data = json.loads(path.read_text())
    at = data["history"][-1]["at"]
    data["state"] = "approved"
    data["history"].append(
        {
            "from_state": "pending_approval",
            "to_state": "approved",
            "actor": HUMAN,
            "at": at,
            "reason": "looks fine",
        }
    )
    data["approval"] = {"diff_hash": data["diff_hash"], "actor": HUMAN, "at": at, "reason": ""}
    path.write_text(json.dumps(data))


def test_an_approval_that_is_not_in_the_log_is_refused(audited, audit, firewall):
    before = config_hash(firewall.read_back())
    change = propose(audited, ADD_PARTNER)
    forge_approval(audited, change)
    assert audited.get(change.id).state is ChangeState.APPROVED  # the file alone looks fine

    with pytest.raises(GateRefused, match="approval is not in the audit log"):
        audited.execute(change.id, actor=AGENT)
    assert config_hash(firewall.read_back()) == before
    assert logged(audit, change.id, "refused")


def test_an_old_approval_cannot_be_replayed_onto_a_new_change(audited, firewall, state_dir):
    # Approve CHG-0001, then wipe the change files and propose the same diff again. The new
    # CHG-0001 has the same id and diff hash; a copied approval must still not count.
    old = approve(audited, ADD_PARTNER)
    for path in audited.store.changes_dir.iterdir():
        path.unlink()
    new = propose(audited, ADD_PARTNER)
    assert (new.id, new.diff_hash) == (old.id, old.diff_hash)
    forge_approval(audited, new)
    with pytest.raises(GateRefused, match="approval is not in the audit log"):
        audited.execute(new.id, actor=AGENT)


def test_a_broken_audit_chain_stops_every_execution(audited, audit, firewall):
    change = approve(audited, ADD_PARTNER)
    tamper(audit.path, "UPDATE entries SET actor = 'human:mallory' WHERE seq = 2")
    with pytest.raises(GateRefused, match="audit log failed verification: entry 2"):
        audited.execute(change.id, actor=AGENT)
    assert firewall.get_rule("R60") is None


def test_without_an_audit_log_the_m2_gate_is_unchanged(control):
    # The M2 setup has no log, so it cannot check one. The CLI and server always pass one.
    change = propose(control, ADD_PARTNER)
    forge_approval(control, change)
    assert control.execute(change.id, actor=AGENT).state is ChangeState.VERIFIED
