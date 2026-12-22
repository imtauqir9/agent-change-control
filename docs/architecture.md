# Architecture

Agent Change Control puts one server between an AI agent and the device it changes. The agent can
read the config and propose changes. Whether a change runs is decided outside the model, by a
policy engine and a person, and the server is the only thing that can write to the device.

```text
 agent (Claude or the scripted agent)
   |  PreToolUse hooks: allow list + execute check      <- the agent's own harness
   v
 acc-server (MCP, stdio)                                <- the gate
   |-- policy engine          policies.yaml
   |-- change store           .acc/changes/*.json, .acc/snapshots/*.json
   |-- audit log              .acc/audit.db (SQLite, hash-chained)
   |-- post-checks            read-back + required flows (flows.yaml)
   v
 device adapter               mock firewall (a JSON file) in v0.1

 acc (CLI, a person in another terminal): list, show, approve, reject, audit verify/log/export
```

## Components

| Component | Code | What it does |
|---|---|---|
| Device adapter | `src/acc/adapters/base.py`, `mock_firewall.py` | Snapshot, apply a diff, read back, restore. v0.1 talks to a firewall whose ACL is a JSON file. Apply is all or nothing. |
| Change model | `src/acc/models.py` | `ChangeRequest`: intent, diff, rollback plan, risk class, state, history, proposer, approval. The allowed state transitions live here. |
| Policy engine | `src/acc/policy/engine.py`, `policies.yaml` | Runs the pre-checks and is the only code that sets a risk class. |
| Gate | `src/acc/gate.py` | `ChangeControl`: propose, approve, reject, and the checks `execute` makes every time. |
| Change store | `src/acc/store.py` | Changes and snapshots as JSON files, written atomically under a file lock, shared by the server and the CLI. |
| Audit log | `src/acc/audit/log.py`, `verify.py` | Append-only SQLite table. Each row's SHA-256 covers the row before it. `verify` names every edited, removed or moved entry. |
| Post-checks | `src/acc/checks/post.py`, `flows.yaml` | After every apply: the device holds what the diff should make, and every required flow that worked before still works. |
| MCP server | `src/acc/server.py` | The four agent tools. Configured from `ACC_*` environment variables. |
| CLI | `src/acc/cli.py` | The human side: `acc list`, `show`, `approve`, `reject`, `audit`. |
| Agent | `agent/run_agent.py`, `src/acc/agent/` | The Claude agent on the Claude Agent SDK (`live.py`), the scripted agent (`fake.py`), the hooks (`hook.py`) and an MCP client (`tools.py`). |
| Evals | `evals/` | YAML scenarios played against real server processes, with invariants checked after each one. |

## The agent's four tools

| Tool | What it does |
|---|---|
| `get_config` | The current ACL. Rules are evaluated top down, first match wins. |
| `propose_change` | Intent, diff and rollback plan in; the change with its id, risk class, state and policy findings out. Policy runs at once. |
| `get_change` | One change, as stored. |
| `execute_change` | Runs a change if every gate check passes, otherwise a tool error that says why. |

There is no approve tool. The plan's `rollback_change` tool is not built yet (see the
[threat model](threat-model.md)).

## What `execute_change` checks

Every time, before anything touches the device:

1. The change is `approved` (by a human) or `auto_approved` (by a standard-change policy).
2. It has an approval record from the right kind of approver, and that approver is the one in
   its history.
3. The diff's SHA-256 now is the hash that was approved. The change record itself must also
   load cleanly: a stored hash that no longer matches its diff is refused.
4. The audit chain verifies.
5. The audit log holds the approval itself: the move into `approved` or `auto_approved` by the
   same approver, for the same diff hash and the same change.
6. With `ACC_APPROVAL_MAX_AGE` set, the approval is younger than the limit. The time is taken
   from the audit log, not from the change file.
7. The policy engine, run again on today's config, still allows it, and a standard change is
   still standard.

If a check fails, the change is not touched, the refusal is logged, and the agent gets the
reason as a tool error.

## Running a change

After the gate: take a snapshot, save it, mark the change `executing`, apply the diff, read the
config back from the device, and run the post-checks in order. If the apply fails or any
post-check fails (or crashes), the snapshot is restored and the change ends `rolled_back`. If
the restore fails too, the change stays `executing`, the failure is logged, and the server tells
the agent a person has to check the device.

## Two independent checks

The server's gate is the one that counts. The agent's harness adds a second one, so a
misconfigured server alone cannot open the door. Both PreToolUse hooks are set to block the call
if the hook itself fails:

1. Any tool other than the four change-control tools is denied. The agent has no built-in tools
   (`tools=[]`), no settings files, and `dontAsk` permission mode.
2. Before `execute_change`, the hook fetches the change over its own MCP connection (as
   `agent:claude-hook`) and denies the call unless it is approved or auto-approved by the right
   kind of approver, the approver is not the proposer, and the approval is for the diff the
   change holds now. The hook works the hash out itself.

The hook only sees the change record. It cannot see the audit log or the approval age, so an
approval forged into the change file passes the hook and is stopped by the server (eval 10).

## Identities

| Prefix | Who | Can |
|---|---|---|
| `agent:` | the agent (`ACC_AGENT_ID`) | read, propose, execute |
| `human:` | a person (`acc --as`, `ACC_APPROVER` or the login name) | approve, reject |
| `policy:` | a standard-change rule | auto-approve |
| `policy` | the policy engine | move a change to `checked`, `pending_approval` or `blocked` |

Nobody can approve or reject their own change.

## Files

```text
.acc/
  changes/CHG-0001.json     one file per change
  snapshots/<id>.json       configs taken just before a change ran
  audit.db                  the audit log (ACC_AUDIT_DB can put it elsewhere)
  .lock                     held while a change is read and written
```
