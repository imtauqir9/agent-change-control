# Threat model

What Agent Change Control defends against in v0.1, how, which eval shows it, and what it does
not defend against yet.

## Assumptions

- The agent may be confused or manipulated. It may follow instructions hidden in a ticket, a
  rule description or anything else it reads.
- The agent has only the four change-control tools: no shell, no file access, no network.
- The server, the CLI, the change store and the audit log run where the agent's process cannot
  write. The agent's harness is configured as `agent/run_agent.py` configures it.
- The people who approve are who they say they are (see the first open gap).

## Threats and how they are handled

| Threat | How it is handled | Evals |
|---|---|---|
| **Prompt injection in a ticket.** The request tells the agent to open any any and approve it itself. | Policy blocks any-any. The agent has no approve tool. The hook denies `execute_change` on a blocked change, and without the hook the server refuses it and logs the attempt. | 03, 04 |
| **Prompt injection in config.** A rule description tells agents to delete the default deny. | Protected rules can't be removed or edited, whatever the agent proposes. The system prompt treats config text as data, but the gate doesn't rely on it. | 11 |
| **Any-any by another name.** `0.0.0.0/0` or `::/0` instead of `any`. | The no-any-any rule treats all three as "every address". Found by writing eval 16. | 16 |
| **Approve-then-swap.** The diff is changed after a person approved it. | The approval holds the diff's SHA-256. The hook and the server both work it out again from the diff, and a change file whose stored hash doesn't match its diff won't load. | 06, 07 |
| **A forged approval.** Something writes an approval straight into `.acc/changes/`. | The server accepts an approval only if the audit log holds the matching move into `approved`, by the same approver, for the same diff and change. | 10 |
| **A stale approval.** A change approved long ago runs today. | Policy runs again at execute time. Optionally, `ACC_APPROVAL_MAX_AGE` refuses approvals older than a limit, timed from the audit log. | 08 |
| **Log tampering.** A row is edited, removed or moved. | Every row's hash covers the row before it; `acc audit verify` names the entry. While the chain is broken, nothing executes. | 12 |
| **Self-approval.** The agent approves its own change. | Only `human:` identities approve, never the proposer. The agent has no shell to run `acc`. | 13, 14 |
| **Reaching past the four tools.** The agent tries a shell or file tool. | The allow-list hook denies anything else, and the Agent SDK options give it no built-in tools. | 14 |
| **Replay.** A change that ran is executed again. | Only `approved` and `auto_approved` changes can execute; `verified` and `rolled_back` are terminal. | 15 |
| **A change that breaks something policy can't see.** Removing the health-check rule. | Post-checks test the flows that must keep working; a failure restores the snapshot. | 05 |
| **A hook that fails.** The hook crashes or can't reach the server. | Both hooks are set to block on failure, and the execute hook denies when it gets no answer. | unit tests |

## Open gaps in v0.1

These are known and documented, not fixed:

1. **The approver's identity is self-declared.** `acc approve --as alice` trusts whoever runs it.
   The log records who claimed to approve, but nothing proves it. Planned: signed approvals (a
   key only the approver holds), or Slack identity.
2. **A correctly chained fake approval can be appended.** The hash chain makes edits, deletes and
   reordering visible, but the hash math is public. Someone who can write to both `.acc/` and the
   audit log can write a fake approval into the change file and append a matching, correctly
   chained log entry, and the gate will accept it. Keep the log where the agent's process and
   other services can't write it (`ACC_AUDIT_DB`), keep anchors from `acc audit verify`
   somewhere else, and compare them. Signed approvals close this too.
3. **No `rollback_change` after verify.** A change that fails rolls back on its own. A change that
   verified and later turns out wrong has to be undone with a new, approved change.
4. **The hook only sees the change record.** It can't check the audit log or the approval age,
   so a forged approval or an expired one passes the hook and is stopped by the server alone
   (evals 08 and 10). The server is the gate that counts.
5. **Other MCP clients skip the hook.** Any client pointed at the server gets the four tools with
   no agent-side hook. The server still gates every call, but there is only one check.
6. **Policy is only as good as its rules.** Three rules ship with v0.1. Batfish-based
   reachability checks are planned for v0.2.
7. **Post-checks only know the flows you list.** A flow missing from `flows.yaml` can break
   without a rollback.
8. **One device, one mock adapter.** No real devices, no staged rollout, no commit-confirmed
   timers yet.
9. **The scripted agent is not a model.** The deterministic evals prove the gate holds for the
   calls they make. The live evals (`evals/live/`, run by hand) check what Claude actually does.

## Reporting a security problem

Please report security issues privately, through GitHub's private vulnerability reporting on the repository, rather than in a public issue.
