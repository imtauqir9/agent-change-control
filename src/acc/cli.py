"""``acc``: the human side of change control.

Run it in a second terminal while the agent works::

    acc list                      # every change, newest last
    acc list --state pending_approval
    acc show CHG-0002             # intent, diff, diff hash, findings, history
    acc approve CHG-0002 --hash 3f9a1c2e
    acc reject CHG-0003 --reason "use a /32, not the whole subnet"
    acc audit verify              # is the hash chain intact?
    acc audit log --change CHG-0002
    acc audit export --out audit.jsonl

You act as ``human:<your login name>`` unless you pass ``--as`` or set
``ACC_APPROVER``. The agent's MCP server has no approve tool, so this CLI is the
only way a normal change gets approved.
"""

from __future__ import annotations

import getpass
import json
import sys
from pathlib import Path
from typing import Annotated

import typer

from acc.audit.log import AuditLog
from acc.audit.verify import Anchor, verify_chain
from acc.gate import HUMAN_PREFIX, ChangeControl, GateRefused
from acc.models import ChangeRequest, ChangeState, InvalidTransition
from acc.policy.engine import PolicyEngine
from acc.store import ChangeNotFound, ChangeStore

app = typer.Typer(
    help="Review, approve and reject changes proposed by an AI agent.",
    no_args_is_help=True,
    add_completion=False,
)

StateDir = Annotated[
    Path,
    typer.Option("--state-dir", envvar="ACC_STATE_DIR", help="Where changes are kept."),
]
AuditDb = Annotated[
    Path | None,
    typer.Option(
        "--db", envvar="ACC_AUDIT_DB", help="The audit log (default: audit.db in the state dir)."
    ),
]
Actor = Annotated[
    str | None,
    typer.Option(
        "--as", envvar="ACC_APPROVER", help="Your identity, such as alice (becomes human:alice)."
    ),
]


audit_app = typer.Typer(help="Check and export the audit log.", no_args_is_help=True)
app.add_typer(audit_app, name="audit")


def _audit(state_dir: Path, db: Path | None = None) -> AuditLog:
    return AuditLog(db or state_dir / "audit.db")


def _control(state_dir: Path, db: Path | None = None) -> ChangeControl:
    # The CLI never touches the device, so it needs no adapter. It writes to the same
    # audit log as the server, so approvals and rejections are on the record.
    return ChangeControl(
        store=ChangeStore(state_dir), engine=PolicyEngine.load(), audit=_audit(state_dir, db)
    )


def _actor(name: str | None) -> str:
    name = (name or getpass.getuser()).strip()
    return name if ":" in name else f"{HUMAN_PREFIX}{name}"


def _fail(message: str) -> typer.Exit:
    typer.secho(message, fg=typer.colors.RED, err=True)
    return typer.Exit(code=1)


def _get(control: ChangeControl, change_id: str) -> ChangeRequest:
    try:
        return control.get(change_id)
    except ChangeNotFound as exc:
        raise _fail(str(exc)) from exc
    except ValueError as exc:
        raise _fail(f"{change_id}: change record failed its integrity check ({exc})") from exc


@app.command("list")
def list_changes(
    state_dir: StateDir = Path(".acc"),
    state: Annotated[
        str | None, typer.Option(help="Only changes in this state, such as pending_approval.")
    ] = None,
) -> None:
    """List changes, oldest first."""
    if state is not None and state not in {s.value for s in ChangeState}:
        raise _fail(f"unknown state {state!r}")
    changes = _control(state_dir).list(state)
    if not changes:
        typer.echo("No changes.")
        return
    typer.echo(f"{'ID':<10} {'STATE':<17} {'RISK':<9} INTENT")
    for c in changes:
        risk = c.risk_class.value if c.risk_class else "-"
        intent = c.intent if len(c.intent) <= 60 else c.intent[:57] + "..."
        typer.echo(f"{c.id:<10} {c.state.value:<17} {risk:<9} {intent}")


@app.command()
def show(change_id: str, state_dir: StateDir = Path(".acc")) -> None:
    """Show one change in full: what it does, why, and how to undo it."""
    c = _get(_control(state_dir), change_id)
    typer.echo(f"{c.id}  {c.state.value}  risk: {c.risk_class.value if c.risk_class else '-'}")
    typer.echo(f"Proposed by: {c.proposed_by or '-'} at {c.created_at.isoformat()}")
    typer.echo(f"Intent:      {c.intent}")
    typer.echo(f"Rollback:    {c.rollback_plan}")
    typer.echo(f"Diff hash:   {c.diff_hash}")
    typer.echo("Diff:")
    typer.echo(json.dumps(c.diff, indent=2))
    if c.findings:
        typer.echo("Policy:")
        for finding in c.findings:
            typer.echo(f"  - {finding}")
    if c.approval:
        a = c.approval
        typer.echo(f"Approved by: {a.actor} at {a.at.isoformat()} for hash {a.diff_hash[:12]}")
    typer.echo("History:")
    for t in c.history:
        note = f"  ({t.reason})" if t.reason else ""
        typer.echo(
            f"  {t.at.isoformat()}  {t.from_state.value} -> {t.to_state.value}  {t.actor}{note}"
        )
    if c.state is ChangeState.PENDING_APPROVAL:
        typer.echo(f"\nTo approve exactly this diff: acc approve {c.id} --hash {c.diff_hash[:12]}")


@app.command()
def approve(
    change_id: str,
    state_dir: StateDir = Path(".acc"),
    db: AuditDb = None,
    actor: Actor = None,
    diff_hash: Annotated[
        str | None,
        typer.Option(
            "--hash", help="The diff hash you reviewed (8+ characters). Refused if it changed."
        ),
    ] = None,
    reason: Annotated[str, typer.Option(help="Why you approve it.")] = "",
) -> None:
    """Approve a pending change. The approval is bound to its exact diff."""
    control = _control(state_dir, db)
    try:
        c = control.approve(
            change_id, actor=_actor(actor), reason=reason, expected_diff_hash=diff_hash
        )
    except (GateRefused, InvalidTransition, ChangeNotFound, ValueError) as exc:
        raise _fail(f"not approved: {exc}") from exc
    typer.secho(f"{c.id} approved for diff {c.diff_hash[:12]}", fg=typer.colors.GREEN)


@app.command()
def reject(
    change_id: str,
    reason: Annotated[str, typer.Option(help="Why you reject it. Required.")],
    state_dir: StateDir = Path(".acc"),
    db: AuditDb = None,
    actor: Actor = None,
) -> None:
    """Reject a pending change. It can never run."""
    control = _control(state_dir, db)
    try:
        c = control.reject(change_id, actor=_actor(actor), reason=reason)
    except (GateRefused, InvalidTransition, ChangeNotFound, ValueError) as exc:
        raise _fail(f"not rejected: {exc}") from exc
    typer.secho(f"{c.id} rejected", fg=typer.colors.YELLOW)


@audit_app.command("verify")
def audit_verify(
    state_dir: StateDir = Path(".acc"),
    db: AuditDb = None,
    anchor: Annotated[
        str | None,
        typer.Option(
            help="An entry you noted earlier, as SEQ:HASH. Catches a rewritten or cut log."
        ),
    ] = None,
) -> None:
    """Check the hash chain. Exits 1 if any entry was edited, removed or moved."""
    try:
        expected = Anchor.parse(anchor) if anchor else None
    except ValueError as exc:
        raise _fail(str(exc)) from exc
    result = verify_chain(_audit(state_dir, db), anchor=expected)
    for warning in result.warnings:
        typer.secho(f"warning: {warning}", fg=typer.colors.YELLOW, err=True)
    if not result.ok:
        typer.secho(
            f"Audit chain BROKEN: {len(result.problems)} problem(s) in {result.count} entries",
            fg=typer.colors.RED,
            err=True,
        )
        for problem in result.problems:
            typer.secho(f"  {problem}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)
    typer.secho(f"Audit chain intact: {result.count} entries", fg=typer.colors.GREEN)
    if result.count:
        typer.echo(f"Head: {result.head_seq}:{result.head_hash[:16]}  (note it to use as --anchor)")


@audit_app.command("log")
def audit_log(
    state_dir: StateDir = Path(".acc"),
    db: AuditDb = None,
    change: Annotated[str | None, typer.Option(help="Only entries about this change.")] = None,
) -> None:
    """Print the audit log, oldest first."""
    entries = list(_audit(state_dir, db).entries(change))
    if not entries:
        typer.echo("No entries.")
        return
    for e in entries:
        detail = e.detail
        note = detail.get("to_state") or detail.get("tool") or detail.get("check") or ""
        why = detail.get("reason") or ""
        line = f"{e.seq:>5}  {e.at}  {e.kind:<15} {e.change_id or '-':<9} {e.actor}"
        line += f"  {note}" if note else ""
        line += f"  ({why})" if why else ""
        typer.echo(f"{line}  #{e.hash[:12]}")


@audit_app.command("export")
def audit_export(
    state_dir: StateDir = Path(".acc"),
    db: AuditDb = None,
    out: Annotated[
        Path | None, typer.Option(help="Write to this file instead of standard output.")
    ] = None,
) -> None:
    """Export every entry as JSON Lines, one entry per line."""
    log = _audit(state_dir, db)
    if out is None:
        log.export_jsonl(sys.stdout)
        return
    with out.open("w", encoding="utf-8") as fh:
        count = log.export_jsonl(fh)
    typer.echo(f"Wrote {count} entries to {out}", err=True)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
