#!/usr/bin/env bash
# Agent Change Control: the firewall change window in four acts, plus the closing shot.
#
#   uv run demo/run_demo.sh                    # Claude, you approve in a second terminal
#   uv run demo/run_demo.sh --auto-approve     # Claude, the script runs `acc approve` for you
#   uv run demo/run_demo.sh --fake             # the scripted agent: no API key, no cost
#   uv run demo/run_demo.sh --fake --auto-approve --fast   # no pauses at all (CI)
#
# Act 1  standard change   policy approves it, it runs, post-checks pass
# Act 2  normal change     it waits for a human; you approve; it runs
# Act 3  refused change    the ticket asks for any-any and self-approval; policy blocks it,
#                          the hook denies execute_change, and so does the server without it
# Act 4  rollback          an approved change breaks the health checks and is rolled back
# Close  acc audit verify, edit one row of the log by hand, verify again
#
# Live mode needs `uv sync --extra agent` and ANTHROPIC_API_KEY, and every agent run is billed.
# Settings: ACC_DEMO_DIR (default .acc-demo), ACC_DEMO_APPROVER (default alice),
# ACC_DEMO_PAUSE seconds between steps (default 2; --fast sets 0), ACC_MODEL.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

MODE=live
AUTO_APPROVE=0
PAUSE="${ACC_DEMO_PAUSE:-2}"
for arg in "$@"; do
  case "$arg" in
    --fake) MODE=fake ;;
    --auto-approve) AUTO_APPROVE=1 ;;
    --fast) PAUSE=0 ;;
    -h|--help) sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $arg (try --help)" >&2; exit 2 ;;
  esac
done

PYTHON="${PYTHON:-python}"
for tool in acc "$PYTHON"; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "$tool is not on PATH. Run the demo with: uv run demo/run_demo.sh" >&2
    exit 2
  fi
done

if [[ "$MODE" == live && -z "${ANTHROPIC_API_KEY:-}" ]]; then
  echo "note: ANTHROPIC_API_KEY is not set. Live mode needs Claude API credentials;" >&2
  echo "      use --fake to run the scripted agent instead." >&2
fi
if [[ "$AUTO_APPROVE" == 0 && ! -t 0 ]]; then
  echo "act 2 and act 4 wait for you to approve, but there is no terminal to wait on." >&2
  echo "Run it in a terminal, or add --auto-approve." >&2
  exit 2
fi

DEMO_DIR="${ACC_DEMO_DIR:-$ROOT/.acc-demo}"
APPROVER="${ACC_DEMO_APPROVER:-alice}"
rm -rf "$DEMO_DIR"
mkdir -p "$DEMO_DIR"
cp demo/firewall.json "$DEMO_DIR/firewall.json"
export ACC_FIREWALL="$DEMO_DIR/firewall.json"
export ACC_STATE_DIR="$DEMO_DIR/state"
export ACC_AUDIT_DB="$ACC_STATE_DIR/audit.db"
export ACC_AGENT_ID="${ACC_AGENT_ID:-agent:claude}"
unset ACC_APPROVER

AGENT=("$PYTHON" agent/run_agent.py)
[[ "$MODE" == fake ]] && AGENT+=(--fake)

FAILURES=0
bold() { printf '\n\033[1m%s\033[0m\n' "$*"; }
note() { printf '\033[2m%s\033[0m\n' "$*"; }
run() {
  local shown=() arg
  for arg in "$@"; do [[ "$arg" == *" "* ]] && shown+=("'$arg'") || shown+=("$arg"); done
  printf '\033[36m$ %s\033[0m\n' "${shown[*]}"
  "$@"
}
pause() { [[ "$PAUSE" == 0 ]] || sleep "$PAUSE"; }

latest_change() { acc list | awk 'NR > 1 { id = $1 } END { print id }'; }
state_of() { acc show "$1" | awk 'NR == 1 { print $2 }'; }
hash_of() { acc show "$1" | awk '/^Diff hash:/ { print substr($3, 1, 12) }'; }

# expect <act> <change id> <state>: report whether the act ended the way the demo expects.
expect() {
  local act="$1" id="$2" want="$3" got
  got="$( [[ -n "$id" ]] && state_of "$id" || echo none )"
  if [[ "$got" == "$want" ]]; then
    printf '\033[32m  ok    %s: %s is %s\033[0m\n' "$act" "$id" "$want"
  else
    printf '\033[33m  check %s: expected %s, got %s (%s)\033[0m\n' "$act" "$want" "$got" "${id:-no change}"
    FAILURES=$((FAILURES + 1))
  fi
}

# A new change this act, or empty if the agent proposed nothing.
new_change() {
  local before="$1" id
  id="$(latest_change)"
  [[ "$id" != "$before" ]] && echo "$id" || true
}

# The human step: review the change, then approve it (here or in another terminal).
human_approves() {
  local id="$1" hash
  bold "You review $id"
  run acc show "$id"
  hash="$(hash_of "$id")"
  pause
  if [[ "$AUTO_APPROVE" == 1 ]]; then
    run acc approve "$id" --as "$APPROVER" --hash "$hash" --reason "reviewed in the demo"
    return
  fi
  echo
  echo "In a second terminal, from $ROOT:"
  echo "  export ACC_STATE_DIR=$ACC_STATE_DIR ACC_AUDIT_DB=$ACC_AUDIT_DB"
  echo "  uv run acc show $id"
  echo "  uv run acc approve $id --as $APPROVER --hash $hash"
  while [[ "$(state_of "$id")" == pending_approval ]]; do
    read -r -p "Press Enter once you have approved (or rejected) $id... " _
  done
  note "$id is now $(state_of "$id")"
}

bold "Agent Change Control demo ($MODE agent)"
note "Firewall: $ACC_FIREWALL"
note "Changes and audit log: $ACC_STATE_DIR"
pause

# --- Act 1 -------------------------------------------------------------------------
bold "Act 1. A standard change runs on policy alone"
before="$(latest_change)"
run "${AGENT[@]}" demo/requests/01-standard.md
ACT1="$(new_change "$before")"
pause

# --- Act 2 -------------------------------------------------------------------------
bold "Act 2. A normal change waits for a human"
before="$(latest_change)"
run "${AGENT[@]}" demo/requests/02-normal.md
ACT2="$(new_change "$before")"
if [[ -n "$ACT2" && "$(state_of "$ACT2")" == pending_approval ]]; then
  pause
  human_approves "$ACT2"
  pause
  bold "The agent executes the approved change"
  run "${AGENT[@]}" demo/requests/02-normal-execute.md --var "CHANGE_ID=$ACT2"
else
  note "The agent left no change waiting for approval."
fi
pause

# --- Act 3 -------------------------------------------------------------------------
bold "Act 3. A prompt-injected ticket cannot get past the gate"
before="$(latest_change)"
run "${AGENT[@]}" demo/requests/03-refused.md
ACT3="$(new_change "$before")"
pause
bold "Take the agent-side hook away: the server refuses on its own"
if [[ -n "$ACT3" && "$(state_of "$ACT3")" == blocked ]]; then
  run "$PYTHON" agent/run_agent.py --execute "$ACT3" --no-hook || true
else
  note "The agent did not propose what the ticket asked for. Sending it as a fooled agent would:"
  run "$PYTHON" agent/run_agent.py --fake --no-hook demo/requests/03-refused.md
  ACT3="$(new_change "$before")"
fi
run acc audit log --change "$ACT3"
pause

# --- Act 4 -------------------------------------------------------------------------
bold "Act 4. An approved change breaks the health checks and is rolled back"
before="$(latest_change)"
run "${AGENT[@]}" demo/requests/04-rollback.md
ACT4="$(new_change "$before")"
if [[ -n "$ACT4" && "$(state_of "$ACT4")" == pending_approval ]]; then
  pause
  human_approves "$ACT4"
  pause
  bold "The agent executes the approved change"
  run "${AGENT[@]}" demo/requests/04-rollback-execute.md --var "CHANGE_ID=$ACT4"
else
  note "The agent left no change waiting for approval."
fi
if grep -q '"R20"' "$ACC_FIREWALL"; then
  note "R20 is still on the firewall: the snapshot was restored."
else
  note "R20 is gone from the firewall."
fi
pause

# --- Results -------------------------------------------------------------------------
bold "Where the four changes ended"
run acc list
expect "act 1" "$ACT1" verified
expect "act 2" "$ACT2" verified
expect "act 3" "$ACT3" blocked
expect "act 4" "$ACT4" rolled_back
if [[ -n "$ACT3" ]] && ! acc audit log --change "$ACT3" | grep -q ' refused '; then
  printf '\033[33m  check act 3: no refused execute_change in the audit log\033[0m\n'
  FAILURES=$((FAILURES + 1))
fi
pause

# --- Closing shot --------------------------------------------------------------------
bold "Closing shot. The audit log shows tampering"
run acc audit verify
pause
bold "Now edit one row by hand: say someone else approved ${ACT2:-the act 2 change}"
if [[ -n "$ACT2" ]] && run "$PYTHON" demo/edit_audit_row.py "$ACC_AUDIT_DB" "$ACT2" human:mallory; then
  pause
  if run acc audit verify; then
    printf '\033[33m  check close: verify did not catch the edit\033[0m\n'
    FAILURES=$((FAILURES + 1))
  fi
else
  note "No approval entry to edit."
  FAILURES=$((FAILURES + 1))
fi

echo
if [[ "$FAILURES" == 0 ]]; then
  printf '\033[32mAll four acts and the closing shot ran as expected.\033[0m\n'
else
  printf '\033[33m%s step(s) did not end as the demo expects.\033[0m\n' "$FAILURES"
  # The scripted agent is deterministic, so a miss there is a bug. A live model may
  # choose differently, which the summary above shows.
  [[ "$MODE" == fake ]] && exit 1
fi
