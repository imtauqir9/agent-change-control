# Change lifecycle

## States

```text
proposed -> checked -> auto_approved -------------------> executing -> verified
                   \-> pending_approval -> approved ----/          \-> rolled_back
                                       \-> rejected
proposed -> blocked
```

| State | Means | Set by | Next |
|---|---|---|---|
| `proposed` | The agent submitted it. It never stays here: policy runs at once. | `agent:` | `checked`, `blocked` |
| `checked` | Pre-checks passed. | `policy` | `auto_approved`, `pending_approval` |
| `blocked` | A block rule matched, or the diff doesn't apply. Terminal. | `policy` | none |
| `auto_approved` | A standard change, approved by a standard-change rule. | `policy:<rule>` | `executing` |
| `pending_approval` | A normal change, waiting for a person. | `policy` | `approved`, `rejected` |
| `approved` | A person approved this exact diff. | `human:` | `executing` |
| `rejected` | A person said no, with a reason. Terminal. | `human:` | none |
| `executing` | Passed the gate; snapshot taken; being applied. | `agent:` | `verified`, `rolled_back` |
| `verified` | Applied, and every post-check passed. Terminal. | `agent:` | none |
| `rolled_back` | The apply or a post-check failed and the snapshot was restored. Terminal. | `agent:` | none |

A change in a terminal state never moves again. To retry a rejected or rolled-back change, the
agent proposes a new one (eval 09).

## Risk classes

| Class | How a change gets it | What happens |
|---|---|---|
| `standard` | Every operation is covered by one `effect: standard` rule. In v0.1: adding one internal host (/32 or /128 inside RFC 1918) to one existing, unprotected permit rule. | Approved by policy at once; the agent may execute it. |
| `normal` | Not blocked, and not fully standard. | Waits for `acc approve`. |
| `blocked` | Any `effect: block` rule matches (any-any permit, a protected rule touched), or the diff doesn't apply to the current config. | Never runs. |

Policy runs again inside the gate on the config as it is at execute time, so a change approved
yesterday is refused if today's config makes it blocked, and a standard change that is no longer
standard needs a person.

## Who can do what

| Action | Agent | Person (`acc`) | Policy |
|---|---|---|---|
| Read the config | `get_config` | | |
| Propose | `propose_change` | | |
| Classify | | | always, on propose and on execute |
| Approve a normal change | no | `acc approve <id> --hash <hash>` | |
| Approve a standard change | no | | automatically |
| Reject | no | `acc reject <id> --reason ...` | |
| Execute | `execute_change`, if the gate passes | | |
| Verify the log | | `acc audit verify` | |

## Approving

`acc show CHG-0002` prints the change, its policy findings and its diff hash. Approve with the
first 12 or more characters of that hash:

```bash
acc approve CHG-0002 --as alice --hash 774729c1d6d2 --reason "partner contract signed"
```

If the diff changed after you looked, the hash won't match and the approval is refused. Only a
`human:` identity can approve, and never the one that proposed the change. The approval is
written to the change file and to the audit log; the gate needs both.

## Approval age

By default an approval doesn't expire. Set `ACC_APPROVAL_MAX_AGE` (seconds) on the server to
refuse older ones, for example `3600` for an hour. An expired change stays `approved` but can't
run; propose it again for a new approval.

## Rollback

Every executed change has a snapshot taken just before it ran. A failed apply or post-check
restores it automatically. A change that verified and later turns out to be wrong has no
`rollback_change` tool yet: propose the reverse change (the rollback plan says what it is) and
approve it like any other.
