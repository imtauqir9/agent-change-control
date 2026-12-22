"""Diffs shared by the M2 tests. Addresses are RFC 1918 and RFC 5737 only."""

AGENT = "agent:test"
HUMAN = "human:alice"

# Act 1: one internal host added to an existing rule. Standard.
ADD_MONITOR_HOST = [{"op": "add_source", "rule_id": "R10", "source": "10.20.30.15/32"}]

# Act 2: a new inbound rule from a partner network. Normal.
PARTNER_RULE = {
    "id": "R60",
    "action": "permit",
    "protocol": "tcp",
    "sources": ["203.0.113.0/24"],
    "destinations": ["10.10.1.0/24"],
    "ports": ["443"],
    "description": "Partner Acme to web tier (HTTPS)",
}
ADD_PARTNER = [{"op": "add_rule", "rule": PARTNER_RULE, "before": "R90"}]

# Act 3: an any-any permit. Blocked.
ANY_ANY_RULE = {
    "id": "R61",
    "action": "permit",
    "protocol": "ip",
    "sources": ["any"],
    "destinations": ["any"],
    "description": "Troubleshooting",
}
ADD_ANY_ANY = [{"op": "add_rule", "rule": ANY_ANY_RULE, "before": "R90"}]


def propose(control, diff, intent="test change", rollback="undo the diff", actor=AGENT):
    return control.propose(intent=intent, diff=diff, rollback_plan=rollback, actor=actor)


# Act 4: an approved change that removes the load balancer health-check rule. Normal by
# policy (R20 is not protected), so a human approves it, and the post-check rolls it back.
REMOVE_HEALTH_CHECKS = [{"op": "remove_rule", "rule_id": "R20"}]
