"""Ways to tamper with an audit log by hand, the way someone with the file would."""

import sqlite3


def tamper(db_path, sql, params=()):
    """Drop the append-only triggers, then run ``sql`` straight against the file."""
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("DROP TRIGGER IF EXISTS entries_no_update")
        conn.execute("DROP TRIGGER IF EXISTS entries_no_delete")
        conn.execute(sql, params)
        conn.commit()
    finally:
        conn.close()
