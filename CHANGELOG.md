# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/).

## Unreleased

### Fixed

- **The README demo command works on a fresh clone.** `demo/run_demo.sh` is now executable, so
  `uv run demo/run_demo.sh` no longer fails with "Permission denied". A test checks the exec bit.

## 0.1.0 - 2026-12-23

The first release: change control for AI agents on a mock firewall, runnable on a laptop with
no cloud account and no network gear.

### Added

- **Project governance and security policy.** GOVERNANCE.md, MAINTAINERS.md, SECURITY.md with
  private vulnerability reporting, CONTRIBUTING.md, a Code of Conduct, issue and pull request
  templates, and Dependabot for GitHub Actions and Python dependencies.
- **Mock firewall and change model (M1).** A device adapter interface (snapshot, apply, read
  back, restore), a firewall whose ACL lives in a JSON file, and `ChangeRequest` with its states
  and allowed transitions. `demo/firewall.json` is the starting ACL.
- **Policy and the gate (M2).** `policies.yaml` with three rules (no any-any, protected rules
  untouchable, one internal host added to an existing rule is standard), the policy engine, the
  `ChangeControl` gate, the MCP server with `get_config`, `propose_change`, `get_change` and
  `execute_change`, the JSON change store and the `acc` CLI (`list`, `show`, `approve`,
  `reject`).
- **Audit log and rollback (M3).** An append-only, hash-chained SQLite audit log;
  `acc audit verify` (with `--anchor`), `log` and `export`; post-checks for read-back and
  required flows; automatic restore of the snapshot when an apply or post-check fails.
- **The agent and the demo (M4).** A Claude agent on the Claude Agent SDK (the `agent` extra)
  with no built-in tools, two PreToolUse hooks (allow list and execute check), a scripted agent
  for runs with no API key, `agent/run_agent.py` and `demo/run_demo.sh` with the four acts and
  the closing shot.
- **Evals (M5).** Sixteen deterministic scenarios in `evals/scenarios/`, played with the
  scripted agent against real server processes, the real hooks and the real CLI, with four
  invariants checked after each. Five live-model scenarios in `evals/live/`, run by hand through
  the `Live evals` workflow.
- `ACC_APPROVAL_MAX_AGE`: optionally refuse approvals older than a number of seconds, timed from
  the audit log.
- CI runs lint, format check, unit tests and the deterministic evals on Python 3.12 and 3.13 on
  every pull request, without the large agent extra. A job on pushes to `main` checks the Agent
  SDK options.
- Docs: `docs/architecture.md`, `docs/change-lifecycle.md`, `docs/threat-model.md`.
- Apache-2.0 license.

### Fixed

- The no-any-any policy rule now treats `0.0.0.0/0` and `::/0` like `any`, so an any-any permit
  can't get past policy by spelling it differently (found while writing eval 16).

### Known gaps

- The approver's identity is self-declared.
- Someone who can write to both the change store and the audit log can append a correctly
  chained fake approval.
- There is no `rollback_change` for a change that already verified.

See `docs/threat-model.md` for the full list.

