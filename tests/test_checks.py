"""Post-checks: the ACL walk and the required-flows check."""

import copy
import json

import pytest

from acc.adapters.mock_firewall import apply_diff
from acc.checks.post import (
    Flow,
    FlowCheck,
    FlowError,
    check_name,
    evaluate,
    read_back_matches,
)
from acc.models import ChangeRequest

from .conftest import DEMO_FIREWALL
from .diffs import ADD_MONITOR_HOST, ADD_PARTNER, REMOVE_HEALTH_CHECKS

CONFIG = json.loads(DEMO_FIREWALL.read_text())
HEALTH = Flow("lb-health-check", "tcp", "10.10.0.5", "10.10.1.10", 8080)


def change_for(diff):
    return ChangeRequest(id="CHG-0001", intent="t", diff=diff, rollback_plan="undo")


@pytest.mark.parametrize(
    ("flow", "expected"),
    [
        (HEALTH, ("permit", "R20")),
        (Flow("dns", "udp", "10.10.4.4", "10.0.0.53", 53), ("permit", "R40")),
        (Flow("dns-over-tcp", "tcp", "10.10.4.4", "10.0.0.53", 53), ("deny", "R999")),
        (Flow("ssh", "tcp", "192.168.100.10", "10.10.9.9", 22), ("permit", "R90")),
        (Flow("ping", "icmp", "192.168.100.10", "10.10.9.9"), ("deny", "R999")),
        (Flow("wrong-port", "tcp", "10.10.0.5", "10.10.1.10", 8081), ("deny", "R999")),
    ],
)
def test_evaluate_walks_the_acl_top_down(flow, expected):
    assert evaluate(CONFIG, flow) == expected


def test_first_match_wins():
    config = copy.deepcopy(CONFIG)
    deny = {
        "id": "R5",
        "action": "deny",
        "protocol": "tcp",
        "sources": ["10.10.0.5/32"],
        "destinations": ["any"],
        "ports": ["8000-8100"],
    }
    config["rules"].insert(0, deny)
    assert evaluate(config, HEALTH) == ("deny", "R5")


def test_no_matching_rule_is_an_implicit_deny():
    config = {"rules": [r for r in CONFIG["rules"] if r["id"] != "R999"]}
    assert evaluate(config, Flow("x", "tcp", "10.99.0.1", "10.99.0.2", 80)) == ("deny", None)


def test_default_flows_load():
    check = FlowCheck.load()
    assert [f.name for f in check.flows] == [
        "lb-health-check",
        "monitoring-https",
        "web-to-app",
        "jump-host-ssh",
    ]
    assert all(evaluate(CONFIG, f)[0] == "permit" for f in check.flows)


@pytest.mark.parametrize("diff", [ADD_PARTNER, ADD_MONITOR_HOST], ids=["partner", "monitor"])
def test_safe_changes_pass_the_flow_check(diff):
    assert FlowCheck.load()(change_for(diff), CONFIG, apply_diff(CONFIG, diff)) is None


def test_removing_the_health_check_rule_fails_the_flow_check():
    after = apply_diff(CONFIG, REMOVE_HEALTH_CHECKS)
    reason = FlowCheck.load()(change_for(REMOVE_HEALTH_CHECKS), CONFIG, after)
    assert reason.startswith("required flow broken: lb-health-check")
    assert "permitted by rule R20 and is now denied by rule R999" in reason


def test_a_flow_that_was_already_denied_does_not_fail_a_change():
    broken = Flow("already-broken", "tcp", "10.99.0.1", "10.10.1.10", 80)
    after = apply_diff(CONFIG, ADD_PARTNER)
    assert FlowCheck([broken])(change_for(ADD_PARTNER), CONFIG, after) is None


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (
            {"name": "x", "protocol": "gre", "source": "10.0.0.1", "destination": "10.0.0.2"},
            "protocol",
        ),
        (
            {
                "name": "x",
                "protocol": "tcp",
                "source": "10.0.0.0/24",
                "destination": "10.0.0.2",
                "port": 1,
            },
            "not one address",
        ),
        (
            {"name": "x", "protocol": "tcp", "source": "10.0.0.1", "destination": "10.0.0.2"},
            "needs a port",
        ),
        (
            {
                "name": "x",
                "protocol": "icmp",
                "source": "10.0.0.1",
                "destination": "10.0.0.2",
                "port": 1,
            },
            "icmp has no port",
        ),
        ({"name": "x", "protocol": "tcp", "source": "10.0.0.1"}, "missing"),
        (
            {
                "name": "x",
                "protocol": "tcp",
                "source": "10.0.0.1",
                "destination": "10.0.0.2",
                "port": 1,
                "via": "x",
            },
            "unknown fields",
        ),
        ("not a mapping", "mapping"),
    ],
)
def test_bad_flows_are_refused(data, message):
    with pytest.raises(FlowError, match=message):
        Flow.from_dict(data)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("must_permit: []\n", "version: 1"),
        ("version: 1\nmust_permit: {}\n", "must be a list"),
        (
            "version: 1\nmust_permit:\n"
            "  - {name: a, protocol: tcp, source: 10.0.0.1, destination: 10.0.0.2, port: 1}\n"
            "  - {name: a, protocol: tcp, source: 10.0.0.1, destination: 10.0.0.2, port: 2}\n",
            "unique",
        ),
    ],
)
def test_bad_flows_files_are_refused(tmp_path, text, message):
    path = tmp_path / "flows.yaml"
    path.write_text(text)
    with pytest.raises(FlowError, match=message):
        FlowCheck.load(path)


def test_missing_flows_file_is_refused(tmp_path):
    with pytest.raises(FlowError, match="cannot read"):
        FlowCheck.load(tmp_path / "nope.yaml")


def test_read_back_matches():
    after = apply_diff(CONFIG, ADD_PARTNER)
    assert read_back_matches(change_for(ADD_PARTNER), CONFIG, after) is None
    assert "not what the diff" in read_back_matches(change_for(ADD_PARTNER), CONFIG, CONFIG)


def test_check_names():
    assert check_name(read_back_matches) == "read_back_matches"
    assert check_name(FlowCheck([])) == "required_flows"
