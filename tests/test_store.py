import json

import pytest

from acc.adapters.base import Snapshot
from acc.models import Approval, ChangeRequest
from acc.store import ChangeNotFound, ChangeStore

from .diffs import ADD_PARTNER, HUMAN


def build(change_id: str) -> ChangeRequest:
    return ChangeRequest(id=change_id, intent="x", diff=ADD_PARTNER, rollback_plan="y")


def test_create_get_round_trip(state_dir):
    store = ChangeStore(state_dir)
    change = store.create(build)
    change.approval = Approval(change.diff_hash, HUMAN, change.created_at, "ok")
    store.save(change)
    assert store.get(change.id) == change


def test_ids_continue_after_a_restart(state_dir):
    ChangeStore(state_dir).create(build)
    ChangeStore(state_dir).create(build)
    assert ChangeStore(state_dir).create(build).id == "CHG-0003"


def test_update_saves_nothing_if_the_mutation_fails(state_dir):
    store = ChangeStore(state_dir)
    change = store.create(build)

    def boom(c):
        c.intent = "changed"
        raise RuntimeError("no")

    with pytest.raises(RuntimeError):
        store.update(change.id, boom)
    assert store.get(change.id).intent == "x"


@pytest.mark.parametrize("bad_id", ["CHG-0404", "../etc/passwd", "CHG-1/../x", ""])
def test_unknown_or_bad_ids_are_not_found(state_dir, bad_id):
    with pytest.raises(ChangeNotFound):
        ChangeStore(state_dir).get(bad_id)


def test_files_are_plain_json(state_dir):
    change = ChangeStore(state_dir).create(build)
    data = json.loads((state_dir / "changes" / f"{change.id}.json").read_text())
    assert data["diff_hash"] == change.diff_hash
    assert data["approval"] is None


def test_snapshots_round_trip(state_dir):
    store = ChangeStore(state_dir)
    snap = Snapshot(config={"rules": []})
    store.save_snapshot(snap)
    assert store.get_snapshot(snap.snapshot_id) == snap
    with pytest.raises(ValueError):
        store.get_snapshot("../../x")


def test_old_records_without_m2_fields_still_load():
    data = build("CHG-0001").to_dict()
    for key in ("proposed_by", "findings", "approval", "snapshot_id"):
        data.pop(key)
    change = ChangeRequest.from_dict(data)
    assert (change.proposed_by, change.findings, change.approval) == ("", [], None)
