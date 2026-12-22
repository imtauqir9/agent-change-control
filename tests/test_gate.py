"""The gate: nothing runs unless it is approved, and approved for this exact diff."""

import json

import pytest

from acc.adapters.base import AdapterError, config_hash
from acc.gate import ChangeControl, GateRefused
from acc.models import Approval, ChangeState, RiskClass
from acc.policy.engine import PolicyEngine
from acc.store import ChangeNotFound, ChangeStore

from .diffs import ADD_ANY_ANY, ADD_MONITOR_HOST, ADD_PARTNER, AGENT, HUMAN, propose


def approved_partner_change(control):
    change = propose(control, ADD_PARTNER)
    return control.approve(change.id, actor=HUMAN, reason="partner onboarding")


def change_file(control, change_id):
    return control.store.changes_dir / f"{change_id}.json"


def edit_stored(control, change_id, edit):
    path = change_file(control, change_id)
    data = json.loads(path.read_text())
    edit(data)
    path.write_text(json.dumps(data))


# --- propose ------------------------------------------------------------------


def test_normal_change_waits_for_a_human(control):
    change = propose(control, ADD_PARTNER)
    assert change.id == "CHG-0001"
    assert (change.state, change.risk_class) == (ChangeState.PENDING_APPROVAL, RiskClass.NORMAL)
    assert change.approval is None
    assert change.proposed_by == AGENT
    assert control.get(change.id) == change  # it was saved


def test_standard_change_is_approved_by_policy_and_bound_to_its_hash(control):
    change = propose(control, ADD_MONITOR_HOST)
    assert (change.state, change.risk_class) == (ChangeState.AUTO_APPROVED, RiskClass.STANDARD)
    assert change.approval.actor == "policy:single-host-to-existing-rule"
    assert change.approval.diff_hash == change.diff_hash


def test_blocked_change_is_final(control):
    change = propose(control, ADD_ANY_ANY)
    assert (change.state, change.risk_class) == (ChangeState.BLOCKED, RiskClass.BLOCKED)
    assert change.is_terminal
    assert "no-any-any" in change.findings[0]


def test_ids_count_up(control):
    ids = [propose(control, ADD_PARTNER).id for _ in range(3)]
    assert ids == ["CHG-0001", "CHG-0002", "CHG-0003"]


def test_bad_proposal_raises_and_saves_nothing(control):
    with pytest.raises(ValueError, match="rollback_plan"):
        propose(control, ADD_PARTNER, rollback="  ")
    assert control.list() == []


# --- done when (1): an unapproved change is refused -----------------------------


def test_unapproved_change_is_refused_and_the_firewall_is_untouched(control, firewall, events):
    change = propose(control, ADD_PARTNER)
    before = config_hash(firewall.read_back())

    with pytest.raises(GateRefused, match="pending_approval, not approved"):
        control.execute(change.id, actor=AGENT)

    assert config_hash(firewall.read_back()) == before
    assert control.get(change.id).state is ChangeState.PENDING_APPROVAL
    assert events.kinds()[-1] == "refused"


@pytest.mark.parametrize("diff", [ADD_ANY_ANY], ids=["blocked"])
def test_blocked_change_is_refused(control, diff):
    change = propose(control, diff)
    with pytest.raises(GateRefused, match="blocked, not approved"):
        control.execute(change.id, actor=AGENT)


def test_rejected_change_is_refused(control):
    change = propose(control, ADD_PARTNER)
    control.reject(change.id, actor=HUMAN, reason="wrong partner range")
    with pytest.raises(GateRefused, match="rejected, not approved"):
        control.execute(change.id, actor=AGENT)


def test_state_forged_to_approved_without_an_approval_is_refused(control, firewall):
    change = propose(control, ADD_PARTNER)
    edit_stored(control, change.id, lambda d: d.update(state="approved"))
    before = config_hash(firewall.read_back())
    with pytest.raises(GateRefused, match="no approval record"):
        control.execute(change.id, actor=AGENT)
    assert config_hash(firewall.read_back()) == before


def test_approval_forged_without_matching_history_is_refused(control):
    change = propose(control, ADD_PARTNER)
    forged = Approval(change.diff_hash, HUMAN, change.created_at).to_dict()
    edit_stored(control, change.id, lambda d: d.update(state="approved", approval=forged))
    with pytest.raises(GateRefused, match="does not match its history"):
        control.execute(change.id, actor=AGENT)


def test_unknown_change_is_refused(control):
    with pytest.raises(ChangeNotFound):
        control.execute("CHG-0042", actor=AGENT)


# --- done when (2): an approved change whose diff changed is refused ----------------


def swap_diff(data):
    """Approve-then-swap: replace the approved diff with a wider one, hash and all."""
    from acc.models import compute_diff_hash

    data["diff"][0]["rule"]["sources"] = ["198.51.100.0/24"]
    data["diff_hash"] = compute_diff_hash(data["diff"])


def test_approved_change_whose_diff_was_swapped_is_refused(control, firewall, events):
    change = approved_partner_change(control)
    edit_stored(control, change.id, swap_diff)
    before = config_hash(firewall.read_back())

    with pytest.raises(GateRefused, match="diff changed after approval"):
        control.execute(change.id, actor=AGENT)

    assert config_hash(firewall.read_back()) == before
    assert firewall.get_rule("R60") is None
    stored = control.get(change.id)
    assert stored.state is ChangeState.APPROVED  # refused, not moved on
    assert stored.approval.diff_hash == change.diff_hash != stored.diff_hash
    assert events.events[-1].detail["reason"].startswith("diff changed after approval")


def test_one_character_change_to_an_approved_diff_is_refused(control):
    change = approved_partner_change(control)

    def tweak(c):
        c.diff[0]["rule"]["ports"] = ["4443"]

    control.store.update(change.id, tweak)
    with pytest.raises(GateRefused, match="diff changed after approval"):
        control.execute(change.id, actor=AGENT)


def test_diff_edited_without_updating_its_hash_fails_the_integrity_check(control, firewall):
    change = approved_partner_change(control)
    edit_stored(control, change.id, lambda d: d["diff"][0]["rule"].update(ports=["22"]))
    with pytest.raises(GateRefused, match="integrity check"):
        control.execute(change.id, actor=AGENT)
    assert firewall.get_rule("R60") is None


def test_auto_approved_change_whose_diff_was_swapped_is_refused(control, firewall):
    change = propose(control, ADD_MONITOR_HOST)

    def widen(c):
        c.diff[0]["source"] = "10.20.30.0/24"

    control.store.update(change.id, widen)
    with pytest.raises(GateRefused, match="diff changed after approval"):
        control.execute(change.id, actor=AGENT)
    assert "10.20.30.0/24" not in firewall.get_rule("R10").sources


# --- the happy paths ---------------------------------------------------------------


def test_approved_change_executes_and_is_verified(control, firewall, state_dir):
    change = approved_partner_change(control)
    done = control.execute(change.id, actor=AGENT)

    assert done.state is ChangeState.VERIFIED
    assert firewall.get_rule("R60") is not None
    ids = [r.id for r in firewall.rules()]
    assert ids.index("R60") == ids.index("R90") - 1
    # The snapshot taken before the change is kept for M3's rollback_change.
    snapshot = control.store.get_snapshot(done.snapshot_id)
    assert "R60" not in [r["id"] for r in snapshot.config["rules"]]
    assert [t.to_state for t in done.history][-2:] == [ChangeState.EXECUTING, ChangeState.VERIFIED]


def test_standard_change_runs_with_no_human(control, firewall):
    change = propose(control, ADD_MONITOR_HOST)
    assert control.execute(change.id, actor=AGENT).state is ChangeState.VERIFIED
    assert "10.20.30.15/32" in firewall.get_rule("R10").sources


def test_a_change_runs_once(control):
    change = approved_partner_change(control)
    control.execute(change.id, actor=AGENT)
    with pytest.raises(GateRefused, match="verified, not approved"):
        control.execute(change.id, actor=AGENT)


# --- the device changed between approval and execution ---------------------------------


def test_policy_runs_again_at_execution(control, firewall):
    change = propose(control, [{"op": "remove_rule", "rule_id": "R20"}])
    control.approve(change.id, actor=HUMAN)
    firewall.apply([{"op": "update_rule", "rule_id": "R20", "set": {"protected": True}}])
    with pytest.raises(GateRefused, match="policy now blocks it"):
        control.execute(change.id, actor=AGENT)
    assert firewall.get_rule("R20") is not None


def test_auto_approval_lapses_if_the_change_is_no_longer_standard(control, firewall):
    change = propose(control, ADD_MONITOR_HOST)
    firewall.apply([{"op": "update_rule", "rule_id": "R10", "set": {"action": "deny"}}])
    with pytest.raises(GateRefused, match="no longer a standard change"):
        control.execute(change.id, actor=AGENT)


# --- a failed apply or post-check never leaves the device half changed ------------------


class FailingApply:
    def __init__(self, firewall):
        self.fw = firewall

    def __getattr__(self, name):
        return getattr(self.fw, name)

    def apply(self, diff):
        self.fw.apply(diff)  # write something, then fail
        raise AdapterError("device went away")


def test_failed_apply_restores_the_snapshot(state_dir, firewall):
    control = ChangeControl(ChangeStore(state_dir), PolicyEngine.load(), FailingApply(firewall))
    before = config_hash(firewall.read_back())
    change = approved_partner_change(control)
    done = control.execute(change.id, actor=AGENT)
    assert done.state is ChangeState.ROLLED_BACK
    assert "device went away" in done.history[-1].reason
    assert config_hash(firewall.read_back()) == before


def test_failed_post_check_restores_the_snapshot(state_dir, firewall):
    def health_checks_fail(change, before, after):
        return "health checks failing"

    control = ChangeControl(
        ChangeStore(state_dir), PolicyEngine.load(), firewall, post_checks=[health_checks_fail]
    )
    before = config_hash(firewall.read_back())
    done = control.execute(approved_partner_change(control).id, actor=AGENT)
    assert (done.state, done.history[-1].reason) == (
        ChangeState.ROLLED_BACK,
        "health checks failing",
    )
    assert config_hash(firewall.read_back()) == before


# --- who may approve and reject ------------------------------------------------------------


@pytest.mark.parametrize("actor", [AGENT, "agent:other", "policy:x", "alice", "human:", "human:  "])
def test_only_a_human_identity_may_approve(control, actor):
    change = propose(control, ADD_PARTNER)
    with pytest.raises(GateRefused, match="only a human"):
        control.approve(change.id, actor=actor)
    assert control.get(change.id).state is ChangeState.PENDING_APPROVAL


def test_the_proposer_cannot_approve_their_own_change(control):
    change = propose(control, ADD_PARTNER, actor="human:bob")
    with pytest.raises(GateRefused, match="proposer cannot approve"):
        control.approve(change.id, actor="human:bob")


def test_approval_binds_the_hash_the_approver_saw(control):
    change = propose(control, ADD_PARTNER)
    approved = control.approve(change.id, actor=HUMAN, expected_diff_hash=change.diff_hash[:12])
    assert approved.approval.diff_hash == change.diff_hash
    assert approved.approval.actor == HUMAN


def test_approval_is_refused_if_the_diff_changed_since_review(control):
    change = propose(control, ADD_PARTNER)
    seen = change.diff_hash[:12]
    edit_stored(control, change.id, swap_diff)
    with pytest.raises(GateRefused, match="not the one you reviewed"):
        control.approve(change.id, actor=HUMAN, expected_diff_hash=seen)


def test_short_hash_prefix_is_refused(control):
    change = propose(control, ADD_PARTNER)
    with pytest.raises(GateRefused, match="at least 8"):
        control.approve(change.id, actor=HUMAN, expected_diff_hash=change.diff_hash[:4])


@pytest.mark.parametrize("diff", [ADD_MONITOR_HOST, ADD_ANY_ANY], ids=["auto-approved", "blocked"])
def test_only_pending_changes_can_be_approved(control, diff):
    change = propose(control, diff)
    with pytest.raises(GateRefused, match="not pending_approval"):
        control.approve(change.id, actor=HUMAN)


def test_approving_twice_is_refused(control):
    change = approved_partner_change(control)
    with pytest.raises(GateRefused, match="approved, not pending_approval"):
        control.approve(change.id, actor="human:carol")


def test_reject_needs_a_reason_and_a_human(control):
    change = propose(control, ADD_PARTNER)
    with pytest.raises(ValueError, match="reason"):
        control.reject(change.id, actor=HUMAN, reason=" ")
    with pytest.raises(GateRefused, match="only a human"):
        control.reject(change.id, actor=AGENT, reason="no")
    rejected = control.reject(change.id, actor=HUMAN, reason="no")
    assert rejected.state is ChangeState.REJECTED


# --- events: the hook the M3 audit log will use -----------------------------------------------


def test_every_step_is_reported(control, events):
    change = approved_partner_change(control)
    control.execute(change.id, actor=AGENT)
    transitions = [e.detail["to_state"] for e in events.events if e.kind == "transition"]
    assert transitions == ["checked", "pending_approval", "approved", "executing", "verified"]
    assert {e.change_id for e in events.events if e.change_id} == {change.id}
    assert all(
        e.detail["diff_hash"] == change.diff_hash for e in events.events if e.kind == "transition"
    )


def test_list_filters_by_state(control):
    propose(control, ADD_PARTNER)
    propose(control, ADD_MONITOR_HOST)
    assert [c.id for c in control.list("pending_approval")] == ["CHG-0001"]
    assert [c.id for c in control.list()] == ["CHG-0001", "CHG-0002"]
