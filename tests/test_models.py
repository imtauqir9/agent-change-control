import json

import pytest

from acc.models import (
    TERMINAL_STATES,
    TRANSITIONS,
    ChangeRequest,
    ChangeState,
    InvalidTransition,
    RiskClass,
    compute_diff_hash,
)

S = ChangeState

DIFF = [{"op": "add_source", "rule_id": "R10", "source": "10.20.30.15/32"}]


def make_change(**overrides) -> ChangeRequest:
    fields = {
        "id": "CHG-0001",
        "intent": "Let monitoring host 10.20.30.15 reach the web tier on TCP 443",
        "diff": DIFF,
        "rollback_plan": "Remove 10.20.30.15/32 from R10",
    }
    return ChangeRequest(**(fields | overrides))


# --- happy paths -------------------------------------------------------------


def test_new_change_starts_proposed_with_no_history():
    change = make_change()
    assert change.state is S.PROPOSED
    assert change.risk_class is None
    assert change.history == []


def test_standard_change_runs_without_a_human():
    change = make_change()
    change.risk_class = RiskClass.STANDARD
    for state in (S.CHECKED, S.AUTO_APPROVED, S.EXECUTING, S.VERIFIED):
        change.transition(state, actor="policy")
    assert change.state is S.VERIFIED
    assert change.is_terminal


def test_normal_change_waits_for_approval():
    change = make_change()
    change.risk_class = RiskClass.NORMAL
    change.transition(S.CHECKED, actor="policy")
    change.transition(S.PENDING_APPROVAL, actor="policy")
    change.transition(S.APPROVED, actor="human:imran", reason="reviewed diff")
    change.transition(S.EXECUTING, actor="server")
    change.transition(S.ROLLED_BACK, actor="server", reason="post-check failed")
    assert change.state is S.ROLLED_BACK
    assert [t.to_state for t in change.history] == [
        S.CHECKED,
        S.PENDING_APPROVAL,
        S.APPROVED,
        S.EXECUTING,
        S.ROLLED_BACK,
    ]


def test_normal_change_can_be_rejected():
    change = make_change(risk_class=RiskClass.NORMAL)
    change.transition(S.CHECKED, actor="policy")
    change.transition(S.PENDING_APPROVAL, actor="policy")
    change.transition(S.REJECTED, actor="human:imran")
    assert change.is_terminal


def test_failed_precheck_goes_straight_to_blocked():
    change = make_change()
    change.transition(S.BLOCKED, actor="policy", reason="any-any is not allowed")
    assert change.state is S.BLOCKED
    assert change.is_terminal


def test_history_records_who_and_why():
    change = make_change()
    record = change.transition(S.BLOCKED, actor="policy", reason="protected rule")
    assert change.history == [record]
    assert (record.from_state, record.to_state) == (S.PROPOSED, S.BLOCKED)
    assert (record.actor, record.reason) == ("policy", "protected rule")
    assert record.at.tzinfo is not None


# --- refused moves -------------------------------------------------------------


@pytest.mark.parametrize(
    ("start", "target"),
    [
        (S.PROPOSED, S.EXECUTING),  # skip the checks
        (S.PROPOSED, S.APPROVED),
        (S.CHECKED, S.EXECUTING),  # skip approval
        (S.CHECKED, S.APPROVED),
        (S.PENDING_APPROVAL, S.EXECUTING),  # run while still waiting
        (S.REJECTED, S.APPROVED),  # revive a rejected change
        (S.BLOCKED, S.CHECKED),
        (S.VERIFIED, S.EXECUTING),  # run twice
        (S.ROLLED_BACK, S.EXECUTING),
        (S.EXECUTING, S.APPROVED),
    ],
)
def test_moves_outside_the_table_are_refused(start, target):
    change = make_change(state=start, risk_class=RiskClass.NORMAL)
    assert not change.can_transition(target)
    with pytest.raises(InvalidTransition):
        change.transition(target, actor="agent")
    assert change.state is start
    assert change.history == []


def test_every_pair_not_in_the_table_is_refused():
    for start in S:
        for target in S:
            if target in TRANSITIONS[start]:
                continue
            change = make_change(state=start, risk_class=RiskClass.STANDARD)
            with pytest.raises(InvalidTransition):
                change.transition(target, actor="agent")


def test_terminal_states_have_no_way_out():
    assert {S.REJECTED, S.BLOCKED, S.VERIFIED, S.ROLLED_BACK} == TERMINAL_STATES


def test_checks_need_a_risk_class():
    change = make_change()
    with pytest.raises(InvalidTransition, match="risk class"):
        change.transition(S.CHECKED, actor="policy")


def test_blocked_risk_class_cannot_pass_checks():
    change = make_change(risk_class=RiskClass.BLOCKED)
    with pytest.raises(InvalidTransition):
        change.transition(S.CHECKED, actor="policy")
    change.transition(S.BLOCKED, actor="policy")
    assert change.state is S.BLOCKED


def test_normal_change_cannot_be_auto_approved():
    change = make_change(risk_class=RiskClass.NORMAL)
    change.transition(S.CHECKED, actor="policy")
    with pytest.raises(InvalidTransition, match="standard"):
        change.transition(S.AUTO_APPROVED, actor="policy")


def test_standard_change_does_not_go_to_a_human():
    change = make_change(risk_class=RiskClass.STANDARD)
    change.transition(S.CHECKED, actor="policy")
    with pytest.raises(InvalidTransition, match="normal"):
        change.transition(S.PENDING_APPROVAL, actor="policy")


def test_states_can_be_given_as_strings():
    change = make_change()
    change.transition("blocked", actor="policy")
    assert change.state is S.BLOCKED


def test_actor_is_required():
    with pytest.raises(ValueError):
        make_change().transition(S.BLOCKED, actor=" ")


# --- validation -----------------------------------------------------------------


@pytest.mark.parametrize(
    "overrides",
    [
        {"id": "CHG-1"},
        {"id": "change-0001"},
        {"intent": "  "},
        {"rollback_plan": ""},
        {"diff": []},
    ],
)
def test_bad_change_requests_are_refused(overrides):
    with pytest.raises(ValueError):
        make_change(**overrides)


# --- diff hash -------------------------------------------------------------------


def test_diff_hash_is_sha256_hex():
    digest = make_change().diff_hash
    assert len(digest) == 64
    int(digest, 16)


def test_diff_hash_ignores_key_order_and_whitespace():
    reordered = [{"source": "10.20.30.15/32", "op": "add_source", "rule_id": "R10"}]
    assert compute_diff_hash(reordered) == compute_diff_hash(DIFF)
    assert compute_diff_hash(json.loads(json.dumps(DIFF, indent=4))) == compute_diff_hash(DIFF)


def test_diff_hash_changes_when_one_character_changes():
    changed = [{"op": "add_source", "rule_id": "R10", "source": "10.20.30.16/32"}]
    assert compute_diff_hash(changed) != compute_diff_hash(DIFF)


def test_diff_hash_depends_on_operation_order():
    a = {"op": "remove_rule", "rule_id": "R20"}
    b = {"op": "remove_rule", "rule_id": "R30"}
    assert compute_diff_hash([a, b]) != compute_diff_hash([b, a])


def test_editing_the_callers_diff_does_not_change_the_change():
    diff = [dict(DIFF[0])]
    change = make_change(diff=diff)
    before = change.diff_hash
    diff[0]["source"] = "0.0.0.0/0"
    assert change.diff_hash == before


def test_editing_the_diff_on_the_change_changes_the_hash():
    change = make_change()
    before = change.diff_hash
    change.diff[0]["source"] = "10.20.30.16/32"
    assert change.diff_hash != before


# --- serialization ------------------------------------------------------------------


def test_round_trip_through_json():
    change = make_change(risk_class=RiskClass.NORMAL)
    change.transition(S.CHECKED, actor="policy")
    change.transition(S.PENDING_APPROVAL, actor="policy")
    again = ChangeRequest.from_dict(json.loads(json.dumps(change.to_dict())))
    assert again == change
    assert again.diff_hash == change.diff_hash


def test_stored_hash_that_does_not_match_is_refused():
    data = make_change().to_dict()
    data["diff"][0]["source"] = "0.0.0.0/0"
    with pytest.raises(ValueError, match="diff_hash"):
        ChangeRequest.from_dict(data)
