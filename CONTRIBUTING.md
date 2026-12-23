# Contributing

Thanks for helping. Issues, reviews, new eval scenarios and pull requests are all welcome.

## Before you start

- For a bug, open an issue with the steps, what you expected and what happened.
- For a change to the gate, the policy rules or the audit log, open an issue first. These change
  what the project promises, so they follow the extra steps in [GOVERNANCE.md](GOVERNANCE.md).
- Security problems go through [SECURITY.md](SECURITY.md), never a public issue.

## Set up and check your change

You need [uv](https://docs.astral.sh/uv/) and Python 3.12 or newer.

```bash
uv sync --dev
uv run ruff check .
uv run ruff format --check .
uv run pytest            # unit tests and the deterministic evals
```

## Rules for changes

- New gate behaviour comes with an eval scenario in `evals/`.
- Don't weaken or delete an existing eval or test to make a change pass. If one is wrong, say
  why in the pull request.
- Keep addresses in private and documentation ranges (RFC 1918, RFC 5737).
- The tests never call the Claude API. Live evals run only in the separate `live-evals` workflow.
- Update [CHANGELOG.md](CHANGELOG.md) under the next release.

## Good first contributions

- A new eval scenario for an attack the [threat model](docs/threat-model.md) doesn't cover yet.
- A second device adapter alongside the mock firewall.
- Docs: clearer setup steps for a specific MCP client.

By contributing you agree that your work is licensed under the
[Apache License 2.0](LICENSE), the project's license, and that you'll follow the
[Code of Conduct](CODE_OF_CONDUCT.md).
