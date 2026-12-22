import ipaddress
import json
from pathlib import Path

import pytest

from acc.adapters.base import AdapterError, Snapshot, config_hash
from acc.adapters.mock_firewall import MockFirewall, Rule, apply_diff

from .conftest import DEMO_FIREWALL

NEW_RULE = {
    "id": "R60",
    "action": "permit",
    "protocol": "tcp",
    "sources": ["203.0.113.0/24"],
    "destinations": ["10.10.1.0/24"],
    "ports": ["443"],
    "description": "Partner Acme to web tier (HTTPS)",
}


def rule_ids(fw: MockFirewall) -> list[str]:
    return [r.id for r in fw.rules()]


# --- the demo ACL ---------------------------------------------------------

ALLOWED_RANGES = [
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",  # RFC 1918
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",  # RFC 5737
    )
]


def test_demo_acl_loads_and_uses_only_private_and_documentation_ranges():
    fw = MockFirewall(DEMO_FIREWALL)
    for rule in fw.rules():
        for addr in [*rule.sources, *rule.destinations]:
            if addr == "any":
                continue
            net = ipaddress.ip_network(addr)
            assert any(net.subnet_of(r) for r in ALLOWED_RANGES), f"{rule.id}: {addr}"


def test_demo_acl_has_the_health_check_rule_the_rollback_act_needs():
    rule = MockFirewall(DEMO_FIREWALL).get_rule("R20")
    assert rule is not None
    assert "health check" in rule.description.lower()
    assert rule.action == "permit"
    assert rule.ports == ["8080"]
    # Act 4 removes this rule by mistake, so policy must not refuse it as protected.
    assert rule.protected is False


def test_demo_acl_ends_with_a_protected_default_deny():
    last = MockFirewall(DEMO_FIREWALL).rules()[-1]
    assert (last.action, last.sources, last.destinations) == ("deny", ["any"], ["any"])
    assert last.protected is True


# --- apply ------------------------------------------------------------------


def test_add_source_to_an_existing_rule(firewall: MockFirewall):
    firewall.apply([{"op": "add_source", "rule_id": "R10", "source": "10.20.30.15/32"}])
    assert firewall.get_rule("R10").sources == ["10.20.30.10/32", "10.20.30.15/32"]


def test_add_rule_before_the_default_deny(firewall: MockFirewall):
    firewall.apply([{"op": "add_rule", "rule": NEW_RULE, "before": "R999"}])
    ids = rule_ids(firewall)
    assert ids[-2:] == ["R60", "R999"]
    assert firewall.get_rule("R60").sources == ["203.0.113.0/24"]


def test_add_rule_without_position_appends(firewall: MockFirewall):
    firewall.apply([{"op": "add_rule", "rule": NEW_RULE}])
    assert rule_ids(firewall)[-1] == "R60"


def test_remove_rule(firewall: MockFirewall):
    firewall.apply([{"op": "remove_rule", "rule_id": "R20"}])
    assert firewall.get_rule("R20") is None
    assert "R30" in rule_ids(firewall)


def test_update_rule(firewall: MockFirewall):
    firewall.apply([{"op": "update_rule", "rule_id": "R30", "set": {"ports": ["8443", "9443"]}}])
    assert firewall.get_rule("R30").ports == ["8443", "9443"]


def test_remove_source(firewall: MockFirewall):
    firewall.apply([{"op": "remove_source", "rule_id": "R20", "source": "10.10.0.6/32"}])
    assert firewall.get_rule("R20").sources == ["10.10.0.5/32"]


def test_several_operations_apply_in_order(firewall: MockFirewall):
    firewall.apply(
        [
            {"op": "add_rule", "rule": NEW_RULE, "before": "R999"},
            {"op": "add_source", "rule_id": "R60", "source": "192.0.2.0/24"},
        ]
    )
    assert firewall.get_rule("R60").sources == ["203.0.113.0/24", "192.0.2.0/24"]


def test_apply_returns_what_is_on_disk(firewall: MockFirewall, firewall_path: Path):
    result = firewall.apply([{"op": "remove_rule", "rule_id": "R40"}])
    assert result == json.loads(firewall_path.read_text())


def test_apply_keeps_top_level_fields(firewall: MockFirewall):
    firewall.apply([{"op": "remove_rule", "rule_id": "R40"}])
    assert firewall.read_back()["device"] == "edge-fw-01"


def test_read_back_sees_changes_made_outside_the_adapter(firewall_path: Path):
    fw = MockFirewall(firewall_path)
    data = json.loads(firewall_path.read_text())
    data["rules"] = data["rules"][1:]
    firewall_path.write_text(json.dumps(data))
    assert fw.get_rule("R10") is None


@pytest.mark.parametrize(
    "diff",
    [
        [],
        [{"op": "rename_everything"}],
        [{"op": "remove_rule", "rule_id": "R404"}],
        [{"op": "remove_rule"}],
        [{"op": "add_rule", "rule": {**NEW_RULE, "id": "R10"}}],
        [{"op": "add_rule", "rule": {**NEW_RULE, "sources": ["10.20.30.15/24"]}}],
        [{"op": "add_rule", "rule": {**NEW_RULE, "sources": ["999.1.1.1/32"]}}],
        [{"op": "add_rule", "rule": {**NEW_RULE, "ports": ["70000"]}}],
        [{"op": "add_rule", "rule": {**NEW_RULE, "action": "allow"}}],
        [{"op": "add_rule", "rule": {**NEW_RULE, "colour": "red"}}],
        [{"op": "add_rule", "rule": {**NEW_RULE, "sources": ["any", "10.0.0.0/8"]}}],
        [{"op": "add_rule", "rule": NEW_RULE, "before": "R404"}],
        [{"op": "update_rule", "rule_id": "R10", "set": {"id": "R11"}}],
        [{"op": "update_rule", "rule_id": "R10", "set": {"protocol": "icmp"}}],
        [{"op": "add_source", "rule_id": "R10", "source": "10.20.30.10/32"}],
        [{"op": "remove_source", "rule_id": "R10", "source": "10.20.30.99/32"}],
        [{"op": "remove_source", "rule_id": "R10", "source": "10.20.30.10/32"}],
    ],
    ids=lambda d: d[0]["op"] if d else "empty",
)
def test_bad_diffs_are_refused(firewall: MockFirewall, diff):
    with pytest.raises(AdapterError):
        firewall.apply(diff)


def test_a_failing_operation_leaves_the_file_untouched(firewall: MockFirewall, firewall_path: Path):
    before = firewall_path.read_bytes()
    with pytest.raises(AdapterError):
        firewall.apply(
            [
                {"op": "remove_rule", "rule_id": "R20"},  # valid
                {"op": "remove_rule", "rule_id": "R404"},  # fails
            ]
        )
    assert firewall_path.read_bytes() == before
    assert list(firewall_path.parent.glob(".firewall.json.*")) == []


def test_apply_diff_does_not_change_its_input():
    config = json.loads(DEMO_FIREWALL.read_text())
    original = json.loads(DEMO_FIREWALL.read_text())
    apply_diff(config, [{"op": "add_source", "rule_id": "R10", "source": "10.20.30.15/32"}])
    assert config == original


def test_port_ranges_are_accepted():
    rule = Rule.from_dict({**NEW_RULE, "ports": ["8000-8100"]})
    assert rule.ports == ["8000-8100"]


def test_missing_config_file_is_an_error(tmp_path: Path):
    with pytest.raises(AdapterError):
        MockFirewall(tmp_path / "nope.json")


def test_broken_config_file_is_an_error(tmp_path: Path):
    path = tmp_path / "fw.json"
    path.write_text("{not json")
    with pytest.raises(AdapterError):
        MockFirewall(path)


# --- snapshot and restore ---------------------------------------------------------


def test_restore_undoes_a_change(firewall: MockFirewall):
    snap = firewall.snapshot()
    firewall.apply([{"op": "remove_rule", "rule_id": "R20"}])
    assert firewall.get_rule("R20") is None

    restored = firewall.restore(snap)

    assert firewall.get_rule("R20") is not None
    assert config_hash(restored) == snap.sha256
    assert firewall.read_back() == snap.config


def test_restore_undoes_several_changes(firewall: MockFirewall):
    snap = firewall.snapshot()
    firewall.apply([{"op": "add_rule", "rule": NEW_RULE, "before": "R999"}])
    firewall.apply([{"op": "add_source", "rule_id": "R10", "source": "10.20.30.15/32"}])
    firewall.apply([{"op": "remove_rule", "rule_id": "R20"}])
    firewall.restore(snap)
    assert firewall.read_back() == snap.config


def test_restore_puts_back_a_hand_edited_file(firewall: MockFirewall, firewall_path: Path):
    snap = firewall.snapshot()
    firewall_path.write_text(json.dumps({"device": "edge-fw-01", "rules": []}))
    firewall.restore(snap)
    assert firewall.read_back() == snap.config


def test_snapshot_is_a_private_copy(firewall: MockFirewall):
    snap = firewall.snapshot()
    expected = snap.sha256
    firewall.apply([{"op": "remove_rule", "rule_id": "R20"}])
    leaked = firewall.read_back()
    leaked["rules"].clear()
    assert snap.sha256 == expected
    assert any(r["id"] == "R20" for r in snap.config["rules"])


def test_snapshot_round_trips_through_a_dict(firewall: MockFirewall):
    snap = firewall.snapshot()
    again = Snapshot.from_dict(json.loads(json.dumps(snap.to_dict())))
    assert again == snap
    assert again.sha256 == snap.sha256


def test_tampered_snapshot_is_refused(firewall: MockFirewall):
    data = firewall.snapshot().to_dict()
    data["config"]["rules"].pop()
    with pytest.raises(AdapterError):
        Snapshot.from_dict(data)


def test_restoring_an_invalid_snapshot_is_refused(firewall: MockFirewall, firewall_path: Path):
    before = firewall_path.read_bytes()
    bad = Snapshot(config={"rules": [{"id": "X"}]})
    with pytest.raises(AdapterError):
        firewall.restore(bad)
    assert firewall_path.read_bytes() == before
