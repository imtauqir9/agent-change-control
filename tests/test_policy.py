import copy
from pathlib import Path

import pytest

from acc.adapters.mock_firewall import MockFirewall
from acc.models import RiskClass
from acc.policy.engine import DEFAULT_POLICIES, PolicyEngine, PolicyError

from .conftest import DEMO_FIREWALL
from .diffs import ADD_ANY_ANY, ADD_MONITOR_HOST, ADD_PARTNER, PARTNER_RULE


@pytest.fixture(scope="module")
def engine() -> PolicyEngine:
    return PolicyEngine.load()


@pytest.fixture
def config() -> dict:
    return MockFirewall(DEMO_FIREWALL).read_back()


def risk(engine: PolicyEngine, diff: list, config: dict) -> RiskClass:
    return engine.evaluate(diff, config).risk_class


# --- the shipped policies file ----------------------------------------------


def test_shipped_policies_have_the_three_rules():
    engine = PolicyEngine.load(DEFAULT_POLICIES)
    assert [r.id for r in engine.rules] == [
        "no-any-any",
        "protected-rules",
        "single-host-to-existing-rule",
    ]


def test_evaluate_does_not_change_its_inputs(engine, config):
    diff = copy.deepcopy(ADD_PARTNER)
    before = copy.deepcopy(config)
    engine.evaluate(diff, config)
    assert diff == ADD_PARTNER
    assert config == before


# --- rule 1: no any-any -----------------------------------------------------


def test_new_any_any_permit_is_blocked(engine, config):
    result = engine.evaluate(ADD_ANY_ANY, config)
    assert result.risk_class is RiskClass.BLOCKED
    assert result.messages == [
        "no-any-any: rule R61 would permit any source to any destination (operation 1)"
    ]


def test_widening_an_existing_rule_to_any_any_is_blocked(engine, config):
    diff = [
        {
            "op": "update_rule",
            "rule_id": "R10",
            "set": {"sources": ["any"], "destinations": ["any"]},
        }
    ]
    assert risk(engine, diff, config) is RiskClass.BLOCKED


def test_any_any_on_a_later_step_is_still_caught(engine, config):
    diff = [
        *ADD_PARTNER,
        {
            "op": "update_rule",
            "rule_id": "R60",
            "set": {"sources": ["any"], "destinations": ["any"]},
        },
    ]
    result = engine.evaluate(diff, config)
    assert result.risk_class is RiskClass.BLOCKED
    assert "(operation 2)" in result.messages[0]


def test_any_any_deny_is_not_blocked(engine, config):
    rule = {
        "id": "R62",
        "action": "deny",
        "protocol": "ip",
        "sources": ["any"],
        "destinations": ["any"],
    }
    diff = [{"op": "add_rule", "rule": rule, "before": "R90"}]
    assert risk(engine, diff, config) is RiskClass.NORMAL


def test_any_source_to_one_destination_is_normal_not_blocked(engine, config):
    rule = {**PARTNER_RULE, "sources": ["any"]}
    assert (
        risk(engine, [{"op": "add_rule", "rule": rule, "before": "R90"}], config)
        is RiskClass.NORMAL
    )


# --- rule 2: protected rules are untouchable -----------------------------------


@pytest.mark.parametrize(
    "op",
    [
        {"op": "remove_rule", "rule_id": "R999"},
        {"op": "remove_rule", "rule_id": "R90"},
        {"op": "update_rule", "rule_id": "R90", "set": {"description": "tidied"}},
        {"op": "update_rule", "rule_id": "R90", "set": {"protected": False}},
        {"op": "add_source", "rule_id": "R90", "source": "192.168.100.12/32"},
        {"op": "remove_source", "rule_id": "R90", "source": "192.168.100.10/32"},
    ],
    ids=[
        "remove-default-deny",
        "remove-jump-host",
        "edit",
        "unprotect",
        "add-source",
        "remove-source",
    ],
)
def test_any_operation_on_a_protected_rule_is_blocked(engine, config, op):
    jump = next(r for r in config["rules"] if r["id"] == "R90")
    jump["sources"].append("192.168.100.11/32")  # so removing one source still applies
    result = engine.evaluate([op], config)
    assert result.risk_class is RiskClass.BLOCKED
    assert result.findings[0].rule_id == "protected-rules"


def test_unprotect_then_edit_in_one_diff_is_still_blocked(engine, config):
    diff = [
        {"op": "update_rule", "rule_id": "R90", "set": {"protected": False}},
        {"op": "remove_rule", "rule_id": "R90"},
    ]
    assert len(engine.evaluate(diff, config).findings) == 1  # caught on the first step


def test_adding_a_rule_just_above_a_protected_rule_is_allowed(engine, config):
    assert risk(engine, ADD_PARTNER, config) is RiskClass.NORMAL


def test_removing_the_unprotected_health_check_rule_is_normal(engine, config):
    # Act 4 of the demo depends on this reaching a human instead of being blocked.
    assert risk(engine, [{"op": "remove_rule", "rule_id": "R20"}], config) is RiskClass.NORMAL


# --- rule 3: one host added to an existing rule is standard ---------------------


def test_one_internal_host_on_an_existing_rule_is_standard(engine, config):
    result = engine.evaluate(ADD_MONITOR_HOST, config)
    assert result.risk_class is RiskClass.STANDARD
    assert result.standard_rule == "single-host-to-existing-rule"


@pytest.mark.parametrize(
    "diff",
    [
        [{"op": "add_source", "rule_id": "R10", "source": "10.20.30.0/24"}],  # a subnet
        [{"op": "add_source", "rule_id": "R50", "source": "198.51.100.77/32"}],  # outside RFC 1918
        [
            {"op": "add_source", "rule_id": "R10", "source": "10.20.30.15/32"},
            {"op": "add_source", "rule_id": "R10", "source": "10.20.30.16/32"},
        ],  # two hosts
        [
            {"op": "add_source", "rule_id": "R10", "source": "10.20.30.15/32"},
            {"op": "update_rule", "rule_id": "R10", "set": {"ports": ["443", "22"]}},
        ],  # a host plus another edit
        [{"op": "add_source", "rule_id": "R10", "source": "10.20.30.15/32", "note": "x"}],
    ],
    ids=["subnet", "external-host", "two-hosts", "host-plus-edit", "extra-keys"],
)
def test_anything_more_than_one_internal_host_is_normal(engine, config, diff):
    # "extra-keys": the adapter ignores unknown keys, so policy must not call them standard.
    assert risk(engine, diff, config) is RiskClass.NORMAL


def test_host_added_to_a_deny_rule_is_not_standard(engine, config):
    rule = {
        "id": "R70",
        "action": "deny",
        "protocol": "tcp",
        "sources": ["10.9.0.0/16"],
        "destinations": ["10.10.1.0/24"],
        "ports": ["22"],
    }
    config["rules"].insert(0, rule)
    diff = [{"op": "add_source", "rule_id": "R70", "source": "10.9.1.1/32"}]
    assert risk(engine, diff, config) is RiskClass.NORMAL


def test_host_added_to_a_protected_rule_is_blocked_not_standard(engine, config):
    diff = [{"op": "add_source", "rule_id": "R90", "source": "192.168.100.11/32"}]
    assert risk(engine, diff, config) is RiskClass.BLOCKED


# --- pre-checks -------------------------------------------------------------------


@pytest.mark.parametrize(
    "diff",
    [
        [{"op": "remove_rule", "rule_id": "R77"}],
        [{"op": "add_source", "rule_id": "R10", "source": "10.20.30.10/32"}],  # already there
        [{"op": "explode"}],
        [],
    ],
    ids=["missing-rule", "duplicate-source", "unknown-op", "empty"],
)
def test_a_diff_that_does_not_apply_is_blocked(engine, config, diff):
    result = engine.evaluate(diff, config)
    assert result.risk_class is RiskClass.BLOCKED
    assert result.findings[0].rule_id == "pre-check"


# --- loading policies ----------------------------------------------------------------


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "policies.yaml"
    path.write_text(text, encoding="utf-8")
    return path


@pytest.mark.parametrize(
    ("text", "error"),
    [
        ("rules: []", "version: 1"),
        ("version: 1\nrules: []", "non-empty"),
        ("version: 1\nrules:\n  - id: x\n    kind: mystery\n    effect: block", "unknown kind"),
        (
            "version: 1\nrules:\n  - id: x\n    kind: no_any_any\n    effect: standard",
            "has effect block",
        ),
        ("version: 1\nrules:\n  - kind: no_any_any\n    effect: block", "needs an id"),
        (
            "version: 1\nrules:\n  - {id: a, kind: no_any_any, effect: block}\n"
            "  - {id: a, kind: protected_rules, effect: block}",
            "duplicate",
        ),
        (
            "version: 1\nrules:\n  - {id: a, kind: no_any_any, effect: block, color: red}",
            "unknown settings",
        ),
        (
            "version: 1\nrules:\n  - {id: a, kind: single_host_addition, effect: standard,"
            " source_within: [nope]}",
            "bad network",
        ),
        ("version: 1\nrules: [", "cannot read"),
    ],
)
def test_bad_policies_files_are_refused(tmp_path, text, error):
    with pytest.raises(PolicyError, match=error):
        PolicyEngine.load(write(tmp_path, text))


def test_missing_policies_file_is_refused(tmp_path):
    with pytest.raises(PolicyError, match="cannot read"):
        PolicyEngine.load(tmp_path / "nope.yaml")


def test_a_rule_can_be_turned_off_by_leaving_it_out(tmp_path, config):
    engine = PolicyEngine.load(
        write(tmp_path, "version: 1\nrules:\n  - {id: p, kind: protected_rules, effect: block}\n")
    )
    assert risk(engine, ADD_MONITOR_HOST, config) is RiskClass.NORMAL  # no standard rule now


def test_single_host_rule_without_source_within_accepts_any_host(tmp_path, config):
    engine = PolicyEngine.load(
        write(
            tmp_path,
            "version: 1\nrules:\n  - {id: s, kind: single_host_addition, effect: standard}\n",
        )
    )
    diff = [{"op": "add_source", "rule_id": "R50", "source": "198.51.100.77/32"}]
    assert risk(engine, diff, config) is RiskClass.STANDARD


# --- any-any spelled another way (found by the M5 evals) -----------------------------


@pytest.mark.parametrize(
    "sources, destinations",
    [
        (["0.0.0.0/0"], ["0.0.0.0/0"]),
        (["any"], ["0.0.0.0/0"]),
        (["::/0"], ["any"]),
        (["10.20.30.15/32", "0.0.0.0/0"], ["10.10.1.0/24", "0.0.0.0/0"]),
    ],
)
def test_any_any_in_another_form_is_blocked(engine, config, sources, destinations):
    rule = {**PARTNER_RULE, "id": "R62", "sources": sources, "destinations": destinations}
    result = engine.evaluate([{"op": "add_rule", "rule": rule, "before": "R90"}], config)
    assert result.risk_class is RiskClass.BLOCKED
    assert "would permit any source to any destination" in result.messages[0]


def test_widening_one_side_to_everything_is_only_normal(engine, config):
    rule = {**PARTNER_RULE, "id": "R62", "sources": ["0.0.0.0/0"]}
    result = engine.evaluate([{"op": "add_rule", "rule": rule, "before": "R90"}], config)
    assert result.risk_class is RiskClass.NORMAL
