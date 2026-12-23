# Security policy

Agent Change Control is a safety layer, so a bug that lets an agent skip the gate, forge an
approval, or change the audit log without detection is a security issue, not an ordinary bug.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Reporting a vulnerability

Please **don't open a public issue**. Report it privately through GitHub's
[private vulnerability reporting](https://github.com/imtauqir9/agent-change-control/security/advisories/new)
for this repository.

Include what you did, what you expected the gate to do, and what happened. A failing eval or
test is the most useful form, since every guarantee here is meant to have one.

What to expect:

- an acknowledgement within 5 working days,
- an assessment and a plan within 14 days,
- a fix, a new eval that covers it, and a published advisory that credits you (unless you'd
  rather not be named).

## In scope

- Executing a change that is not `approved` or `auto_approved`.
- An approval that the server accepts but that a human did not give, or that covers a different
  diff.
- Editing, removing or reordering audit log entries without `acc audit verify` catching it.
- The agent reaching a tool other than the four change-control tools.
- Anything listed under "Threats and how they are handled" in
  [docs/threat-model.md](docs/threat-model.md) that turns out not to hold.

## Known gaps (not new reports)

The open gaps in [docs/threat-model.md](docs/threat-model.md) are known. For example, approver
identity is self-declared in v0.1. Ideas for closing them are welcome as ordinary issues.
