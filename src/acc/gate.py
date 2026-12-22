"""The change-control service: propose, approve, reject and the execution gate.

Both front ends call this class. The MCP server gives the agent ``get_config``,
``propose_change``, ``get_change`` and ``execute_change``; the ``acc`` CLI gives a
human ``list``, ``show``, ``approve`` and ``reject``. The agent has no way to
approve, and ``execute`` checks, every time, that:

1. the change is ``approved`` or ``auto_approved``,
2. it carries an approval from the right kind of approver (a human for a normal
   change, a standard-change policy for a standard one),
3. the diff's hash today is the hash that was approved, and
4. the policy engine, run again on today's config, still allows it.

When the service has an audit log (M3), every event lands there, and ``execute``
also checks that

5. the audit chain verifies, and
6. the log holds the approval itself: the move into ``approved`` or
   ``auto_approved`` by the same approver, for the same diff hash.

So an approval written straight into a change file, with no matching log entry,
is refused.

With ``approval_max_age`` set (``ACC_APPROVAL_MAX_AGE`` on the server), an
approval older than that many seconds is refused too, and the change needs a new
one. The age is taken from the audit log's entry when there is a log, so editing
the time in a change file does not make an approval young again.

If any check fails the change is not touched and ``GateRefused`` is raised.

After the gate, the change runs: snapshot, apply, post-checks. If the apply fails
or any post-check returns a reason, the snapshot is restored and the change ends
``rolled_back``. If even the restore fails, the change stays ``executing``,
``RollbackFailed`` is raised, and a human has to look.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, NoReturn

from acc.adapters.base import AdapterError, Config, DeviceAdapter, Diff, Snapshot, config_hash
from acc.audit.log import AuditEntry, AuditLog
from acc.audit.verify import verify_chain
from acc.checks.post import PostCheck, check_name, read_back_matches
from acc.events import Event, EventSink, NullEventSink
from acc.models import Approval, ChangeRequest, ChangeState, RiskClass
from acc.policy.engine import PolicyEngine, PolicyResult
from acc.store import ChangeStore

AGENT_PREFIX = "agent:"
HUMAN_PREFIX = "human:"
POLICY_PREFIX = "policy:"
POLICY_ACTOR = "policy"

__all__ = [
    "AGENT_PREFIX",
    "HUMAN_PREFIX",
    "POLICY_PREFIX",
    "ChangeControl",
    "GateRefused",
    "PostCheck",
    "RollbackFailed",
    "is_agent",
    "is_human",
    "read_back_matches",
]


class GateRefused(Exception):
    """Raised when a change may not move on. The message says why."""


class RollbackFailed(Exception):
    """Raised when a change failed and its snapshot could not be restored either."""


def is_human(actor: str) -> bool:
    return actor.startswith(HUMAN_PREFIX) and bool(actor[len(HUMAN_PREFIX) :].strip())


def is_agent(actor: str) -> bool:
    return actor.startswith(AGENT_PREFIX) and bool(actor[len(AGENT_PREFIX) :].strip())


class ChangeControl:
    """Every rule about who may do what to a change lives here."""

    def __init__(
        self,
        store: ChangeStore,
        engine: PolicyEngine,
        adapter: DeviceAdapter | None = None,
        events: EventSink | None = None,
        post_checks: Sequence[PostCheck] = (read_back_matches,),
        audit: AuditLog | None = None,
        approval_max_age: timedelta | None = None,
    ) -> None:
        if approval_max_age is not None and approval_max_age <= timedelta(0):
            raise ValueError("approval_max_age must be positive")
        self.store = store
        self.engine = engine
        self._adapter = adapter
        self.events = events or NullEventSink()
        self.post_checks = list(post_checks)
        self.audit = audit
        self.approval_max_age = approval_max_age

    @property
    def adapter(self) -> DeviceAdapter:
        if self._adapter is None:
            raise RuntimeError("this ChangeControl has no device adapter")
        return self._adapter

    # --- reading ---------------------------------------------------------

    def get_config(self, actor: str) -> Config:
        self._event("tool_call", actor, detail={"tool": "get_config"})
        return self.adapter.read_back()

    def get(self, change_id: str) -> ChangeRequest:
        return self.store.get(change_id)

    def get_change(self, change_id: str, actor: str) -> ChangeRequest:
        """``get``, as a logged tool call."""
        self._event("tool_call", actor, change_id, {"tool": "get_change"})
        return self.store.get(change_id)

    def list(self, state: ChangeState | str | None = None) -> list[ChangeRequest]:
        changes = self.store.list()
        if state is not None:
            changes = [c for c in changes if c.state is ChangeState(state)]
        return changes

    # --- the agent's side ------------------------------------------------

    def propose(self, *, intent: str, diff: Diff, rollback_plan: str, actor: str) -> ChangeRequest:
        """Record a new change, run the pre-checks and move it as far as policy allows."""
        _require_actor(actor)
        self._event("tool_call", actor, detail={"tool": "propose_change"})
        config = self.adapter.read_back()

        def build(change_id: str) -> ChangeRequest:
            change = ChangeRequest(
                id=change_id,
                intent=intent,
                diff=diff,
                rollback_plan=rollback_plan,
                proposed_by=actor,
            )
            self._classify(change, self.engine.evaluate(change.diff, config))
            return change

        change = self.store.create(build)
        self._event(
            "proposed",
            actor,
            change.id,
            {
                "diff_hash": change.diff_hash,
                "intent": change.intent,
                "diff": change.diff,
                "rollback_plan": change.rollback_plan,
                "created_at": change.created_at.isoformat(),
            },
        )
        for record in change.history:
            self._transition_event(change, record.to_state, record.actor, record.reason)
        return change

    def _classify(self, change: ChangeRequest, result: PolicyResult) -> None:
        """The only place a risk class is set: straight from the policy engine's result."""
        change.risk_class = result.risk_class
        change.findings = result.messages
        reason = "; ".join(change.findings)
        if result.risk_class is RiskClass.BLOCKED:
            change.transition(ChangeState.BLOCKED, actor=POLICY_ACTOR, reason=reason)
            return
        change.transition(ChangeState.CHECKED, actor=POLICY_ACTOR, reason="pre-checks passed")
        if result.risk_class is RiskClass.STANDARD:
            approver = f"{POLICY_PREFIX}{result.standard_rule}"
            change.approval = Approval(
                diff_hash=change.diff_hash, actor=approver, at=datetime.now(UTC), reason=reason
            )
            change.transition(ChangeState.AUTO_APPROVED, actor=approver, reason=reason)
        else:
            change.transition(ChangeState.PENDING_APPROVAL, actor=POLICY_ACTOR, reason=reason)

    # --- the human's side ------------------------------------------------

    def approve(
        self,
        change_id: str,
        *,
        actor: str,
        reason: str = "",
        expected_diff_hash: str | None = None,
    ) -> ChangeRequest:
        """Approve a pending change and bind the approval to its diff hash.

        ``expected_diff_hash`` is the hash the approver saw with ``acc show``; if the
        diff changed since then, the approval is refused.
        """

        def mutate(change: ChangeRequest) -> ChangeRequest:
            self._check_approver(change, actor, "approve")
            if change.state is not ChangeState.PENDING_APPROVAL:
                self._refuse(change, actor, f"is {change.state.value}, not pending_approval")
            if expected_diff_hash is not None:
                if len(expected_diff_hash) < 8:
                    self._refuse(change, actor, "give at least 8 characters of the diff hash")
                if not change.diff_hash.startswith(expected_diff_hash.lower()):
                    self._refuse(change, actor, "diff hash is not the one you reviewed")
            change.transition(ChangeState.APPROVED, actor=actor, reason=reason)
            change.approval = Approval(
                diff_hash=change.diff_hash, actor=actor, at=datetime.now(UTC), reason=reason
            )
            return change

        change = self.store.update(change_id, mutate)
        self._transition_event(change, ChangeState.APPROVED, actor, reason)
        return change

    def reject(self, change_id: str, *, actor: str, reason: str) -> ChangeRequest:
        if not reason.strip():
            raise ValueError("a rejection needs a reason")

        def mutate(change: ChangeRequest) -> ChangeRequest:
            self._check_approver(change, actor, "reject")
            if change.state is not ChangeState.PENDING_APPROVAL:
                self._refuse(change, actor, f"is {change.state.value}, not pending_approval")
            change.transition(ChangeState.REJECTED, actor=actor, reason=reason)
            return change

        change = self.store.update(change_id, mutate)
        self._transition_event(change, ChangeState.REJECTED, actor, reason)
        return change

    def _check_approver(self, change: ChangeRequest, actor: str, verb: str) -> None:
        if not is_human(actor):
            self._refuse(change, actor, f"only a human identity ({HUMAN_PREFIX}name) may {verb}")
        if actor == change.proposed_by:
            self._refuse(change, actor, f"the proposer cannot {verb} their own change")

    # --- the gate ----------------------------------------------------------

    def execute(self, change_id: str, *, actor: str) -> ChangeRequest:
        """Run an approved change, if and only if every gate check passes."""
        _require_actor(actor)
        self._event("tool_call", actor, change_id, {"tool": "execute_change"})
        with self.store.locked():
            try:
                change = self.store.get(change_id)
            except ValueError as exc:
                # The stored diff no longer matches its own stored hash: someone edited it.
                self._event("refused", actor, change_id, {"reason": str(exc)})
                raise GateRefused(f"{change_id}: change record failed its integrity check") from exc
            self._gate(change, actor)
            return self._run(change, actor)

    def _gate(self, change: ChangeRequest, actor: str) -> None:
        if change.state not in {ChangeState.APPROVED, ChangeState.AUTO_APPROVED}:
            self._refuse(change, actor, f"is {change.state.value}, not approved")
        approval = change.approval
        if approval is None:
            self._refuse(change, actor, "has no approval record")
        if change.state is ChangeState.APPROVED and not is_human(approval.actor):
            self._refuse(change, actor, "was not approved by a human")
        if change.state is ChangeState.AUTO_APPROVED and not approval.actor.startswith(
            POLICY_PREFIX
        ):
            self._refuse(change, actor, "was not auto-approved by a standard-change policy")
        entered = next((t for t in reversed(change.history) if t.to_state is change.state), None)
        if entered is None or entered.actor != approval.actor:
            self._refuse(change, actor, "approval record does not match its history")
        if approval.diff_hash != change.diff_hash:
            self._refuse(change, actor, "diff changed after approval, it needs a new approval")
        logged = self._check_audit(change, actor)
        self._check_age(change, actor, logged.at if logged is not None else None)

        result = self.engine.evaluate(change.diff, self.adapter.read_back())
        if result.risk_class is RiskClass.BLOCKED:
            self._refuse(change, actor, "policy now blocks it: " + "; ".join(result.messages))
        if (
            change.state is ChangeState.AUTO_APPROVED
            and result.risk_class is not RiskClass.STANDARD
        ):
            self._refuse(change, actor, "is no longer a standard change, it needs a human")

    def _check_audit(self, change: ChangeRequest, actor: str) -> AuditEntry | None:
        """With an audit log, the approval must be in it, and the chain must hold."""
        if self.audit is None:
            return None
        approval = change.approval
        assert approval is not None  # checked by _gate first
        result = verify_chain(self.audit)
        if not result.ok:
            self._refuse(change, actor, f"audit log failed verification: {result.first_problem}")
        logged = self.audit.find_transition(
            change.id,
            to_state=change.state.value,
            actor=approval.actor,
            diff_hash=change.diff_hash,
            created_at=change.created_at.isoformat(),
        )
        if logged is None:
            self._refuse(change, actor, "approval is not in the audit log")
        return logged

    def _check_age(self, change: ChangeRequest, actor: str, logged_at: str | None) -> None:
        """With ``approval_max_age`` set, an approval older than that is refused."""
        if self.approval_max_age is None:
            return
        approval = change.approval
        assert approval is not None  # checked by _gate first
        approved_at = datetime.fromisoformat(logged_at) if logged_at else approval.at
        if approved_at.tzinfo is None:
            approved_at = approved_at.replace(tzinfo=UTC)
        age = datetime.now(UTC) - approved_at
        if age > self.approval_max_age:
            limit = int(self.approval_max_age.total_seconds())
            self._refuse(
                change,
                actor,
                f"approval expired ({int(age.total_seconds())}s old, the limit is {limit}s), "
                "it needs a new approval",
            )

    def _run(self, change: ChangeRequest, actor: str) -> ChangeRequest:
        snapshot = self.adapter.snapshot()
        self.store.save_snapshot(snapshot)
        change.snapshot_id = snapshot.snapshot_id
        change.transition(ChangeState.EXECUTING, actor=actor, reason="gate checks passed")
        self.store.save(change)  # if we crash mid-apply, the record says it was running
        self._transition_event(change, ChangeState.EXECUTING, actor, snapshot.snapshot_id)

        failure: str | None = None
        after: Config | None = None
        try:
            self.adapter.apply(change.diff)
            after = self.adapter.read_back()  # what the device holds now, not what we sent
        except AdapterError as exc:
            failure = f"apply failed: {exc}"
        if after is not None:
            failure = self._post_check(change, snapshot.config, after, actor)

        if failure:
            self._roll_back(change, snapshot, actor, failure, after)
        else:
            change.transition(ChangeState.VERIFIED, actor=actor, reason="post-checks passed")
            self.store.save(change)
            self._transition_event(
                change, ChangeState.VERIFIED, actor, "post-checks passed", config_sha256=_sha(after)
            )
        return change

    def _post_check(
        self, change: ChangeRequest, before: Config, after: Config, actor: str
    ) -> str | None:
        """Run each post-check in order, log each result, stop at the first failure."""
        for check in self.post_checks:
            name = check_name(check)
            try:
                failure = check(change, before, after)
            except Exception as exc:  # a broken check must not leave a change applied
                failure = f"post-check {name} crashed: {exc}"
            self._event(
                "post_check",
                actor,
                change.id,
                {"check": name, "passed": failure is None, "reason": failure or ""},
            )
            if failure:
                return failure
        return None

    def _roll_back(
        self,
        change: ChangeRequest,
        snapshot: Snapshot,
        actor: str,
        failure: str,
        after: Config | None,
    ) -> None:
        try:
            restored = self.adapter.restore(snapshot)
        except AdapterError as exc:
            self._event(
                "rollback_failed",
                actor,
                change.id,
                {"reason": failure, "error": str(exc), "snapshot_id": snapshot.snapshot_id},
            )
            raise RollbackFailed(
                f"{change.id} failed ({failure}) and snapshot {snapshot.snapshot_id} could not "
                f"be restored: {exc}. It is left executing for a human to fix."
            ) from exc
        change.transition(ChangeState.ROLLED_BACK, actor=actor, reason=failure)
        self.store.save(change)
        self._transition_event(
            change,
            ChangeState.ROLLED_BACK,
            actor,
            failure,
            snapshot_id=snapshot.snapshot_id,
            failed_config_sha256=_sha(after),
            config_sha256=_sha(restored),
        )

    # --- helpers -------------------------------------------------------------

    def _refuse(self, change: ChangeRequest, actor: str, why: str) -> NoReturn:
        self._event("refused", actor, change.id, {"reason": why, "state": change.state.value})
        raise GateRefused(f"{change.id} {why}")

    def _transition_event(
        self,
        change: ChangeRequest,
        to_state: ChangeState,
        actor: str,
        reason: str,
        **extra: Any,
    ) -> None:
        detail = {
            "to_state": to_state.value,
            "reason": reason,
            "diff_hash": change.diff_hash,
            "created_at": change.created_at.isoformat(),
        }
        detail.update({k: v for k, v in extra.items() if v is not None})
        self._event("transition", actor, change.id, detail)

    def _event(
        self,
        kind: str,
        actor: str,
        change_id: str | None = None,
        detail: dict[str, Any] | None = None,
    ) -> None:
        event = Event(kind=kind, actor=actor, change_id=change_id, detail=detail or {})
        if self.audit is not None:
            self.audit.record(event)
        self.events.record(event)


def _sha(config: Config | None) -> str | None:
    return config_hash(config) if config is not None else None


def _require_actor(actor: str) -> None:
    if not isinstance(actor, str) or not actor.strip():
        raise ValueError("actor must not be empty")
