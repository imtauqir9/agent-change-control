"""Edit one row of the audit log by hand, the way someone with the file could.

Used by the demo's closing shot. It drops the append-only triggers (anyone with
write access to the file can) and rewrites who approved a change, then
``acc audit verify`` shows the break.

    python demo/edit_audit_row.py .acc/audit.db CHG-0002 human:mallory
"""

import sqlite3
import sys


def main(db: str, change_id: str, new_actor: str) -> int:
    conn = sqlite3.connect(db)
    try:
        row = conn.execute(
            "SELECT seq, actor FROM entries WHERE kind = 'transition' AND change_id = ? "
            "AND json_extract(detail, '$.to_state') = 'approved' ORDER BY seq LIMIT 1",
            (change_id,),
        ).fetchone()
        if row is None:
            print(f"no approval entry for {change_id} in {db}", file=sys.stderr)
            return 1
        seq, old_actor = row
        conn.execute("DROP TRIGGER IF EXISTS entries_no_update")
        conn.execute("UPDATE entries SET actor = ? WHERE seq = ?", (new_actor, seq))
        conn.commit()
    finally:
        conn.close()
    print(f"UPDATE entries SET actor = '{new_actor}' WHERE seq = {seq};  -- was {old_actor}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print(__doc__, file=sys.stderr)
        raise SystemExit(2)
    raise SystemExit(main(*sys.argv[1:]))
