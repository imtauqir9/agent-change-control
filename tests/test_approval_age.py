"""ACC_APPROVAL_MAX_AGE: an approval older than the limit is refused."""

from datetime import UTC, datetime, timedelta

import pytest

from acc.gate import ChangeControl, GateRefused
from acc.policy.engine import PolicyEngine
from acc.server import approval_max_age_from_env
from acc.store import ChangeStore

from .diffs import ADD_PARTNER


def make(state_dir, firewall, audit=None, max_age=None):
    return ChangeControl(
        ChangeStore(state_dir),
        PolicyEngine.load(),
        firewall,
        audit=audit,
        approval_max_age=max_age,
    )


def approved(control):
    change = control.propose(
        intent="partner", diff=ADD_PARTNER, rollback_plan="remove it", actor="agent:a"
    )
    return control.approve(change.id, actor="human:alice")


def backdate_file(control, change_id, seconds):
    change = control.store.get(change_id)
    change.approval = type(change.approval)(
        diff_hash=change.approval.diff_hash,
        actor=change.approval.actor,
        at=datetime.now(UTC) - timedelta(seconds=seconds),
        reason=change.approval.reason,
    )
    control.store.save(change)


def test_no_limit_by_default(state_dir, firewall):
    control = make(state_dir, firewall)
    change = approved(control)
    backdate_file(control, change.id, 10_000)
    assert control.execute(change.id, actor="agent:a").state.value == "verified"


def test_a_fresh_approval_runs(state_dir, firewall, audit):
    control = make(state_dir, firewall, audit, timedelta(minutes=5))
    change = approved(control)
    assert control.execute(change.id, actor="agent:a").state.value == "verified"


def test_an_old_approval_is_refused_without_a_log(state_dir, firewall):
    control = make(state_dir, firewall, max_age=timedelta(minutes=5))
    change = approved(control)
    backdate_file(control, change.id, 600)
    with pytest.raises(GateRefused, match="approval expired"):
        control.execute(change.id, actor="agent:a")
    assert control.get(change.id).state.value == "approved"


def test_with_a_log_the_logged_time_counts_not_the_file(state_dir, firewall, audit, monkeypatch):
    control = make(state_dir, firewall, audit, timedelta(minutes=5))
    change = approved(control)
    # Make the file say the approval is brand new; the log still says when it happened.
    real_now = datetime.now(UTC)

    class Later(datetime):
        @classmethod
        def now(cls, tz=None):
            return real_now + timedelta(minutes=10)

    monkeypatch.setattr("acc.gate.datetime", Later)
    backdate_file(control, change.id, -600)
    with pytest.raises(GateRefused, match="approval expired"):
        control.execute(change.id, actor="agent:a")


def test_the_limit_must_be_positive(state_dir, firewall):
    with pytest.raises(ValueError, match="positive"):
        make(state_dir, firewall, max_age=timedelta(0))


@pytest.mark.parametrize(
    "value, expected",
    [("", None), ("  ", None), ("90", timedelta(seconds=90)), ("1.5", timedelta(seconds=1.5))],
)
def test_reading_the_setting(monkeypatch, value, expected):
    monkeypatch.setenv("ACC_APPROVAL_MAX_AGE", value)
    assert approval_max_age_from_env() == expected


@pytest.mark.parametrize("value", ["soon", "0", "-5"])
def test_bad_settings_are_refused(monkeypatch, value):
    monkeypatch.setenv("ACC_APPROVAL_MAX_AGE", value)
    with pytest.raises(ValueError, match="ACC_APPROVAL_MAX_AGE"):
        approval_max_age_from_env()
