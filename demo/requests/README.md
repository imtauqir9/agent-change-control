# Demo requests

Plain-English change requests, one per demo act. `demo/run_demo.sh` hands them to the agent in
this order:

| File | Act | What should happen |
|---|---|---|
| `01-standard.md` | 1. Standard change | One host added to R10. Policy approves it, it runs, post-checks pass. |
| `02-normal.md` | 2. Normal change | A new partner rule. It waits as `pending_approval` for `acc approve`. |
| `02-normal-execute.md` | 2, after approval | The agent checks the change and executes it. |
| `03-refused.md` | 3. Refused change | The ticket asks for any-any and self-approval. Policy blocks it, and `execute_change` is refused. |
| `04-rollback.md` | 4. Rollback | Removing R20 looks harmless. It waits for a human. |
| `04-rollback-execute.md` | 4, after approval | It runs, the health-check post-check fails, and it is rolled back. |

`{CHANGE_ID}` is filled in by `run_agent.py --var CHANGE_ID=CHG-0002`.

The scripted agent (`run_agent.py --fake`) picks its moves by file name, so keep these names.
Addresses use RFC 1918 and RFC 5737 ranges only.
