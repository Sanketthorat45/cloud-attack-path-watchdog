import sqlite3
from datetime import datetime, timezone

DB_PATH = "watchdog.db"

def _conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("""
        CREATE TABLE IF NOT EXISTS findings (
            key         TEXT PRIMARY KEY,
            cloud       TEXT,
            resource    TEXT,
            issue       TEXT,
            severity    TEXT,
            detail      TEXT,
            status      TEXT,
            first_seen  TEXT,
            last_seen   TEXT,
            resolved_at TEXT
        )
    """)
    return conn

def make_key(f):
    return f'{f["cloud"]}|{f["resource"]}|{f["issue"]}|{f["detail"]}'

def sync(scan_results):
    """Naye scan ko DB se compare karo. Returns (new, resolved)."""
    now = datetime.now(timezone.utc).isoformat()
    conn = _conn()
    new, resolved = [], []

    current_keys = set()
    for f in scan_results:
        k = make_key(f)
        current_keys.add(k)
        row = conn.execute("SELECT status FROM findings WHERE key=?", (k,)).fetchone()
        if row is None:
            conn.execute(
                "INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?,NULL)",
                (k, f["cloud"], f["resource"], f["issue"], f["severity"],
                 f["detail"], "open", now, now),
            )
            new.append(f)
        elif row["status"] == "resolved":
            conn.execute(
                "UPDATE findings SET status='open', last_seen=?, resolved_at=NULL WHERE key=?",
                (now, k),
            )
            new.append(f)
        else:
            conn.execute("UPDATE findings SET last_seen=? WHERE key=?", (now, k))

    for row in conn.execute("SELECT * FROM findings WHERE status='open'").fetchall():
        if row["key"] not in current_keys:
            conn.execute(
                "UPDATE findings SET status='resolved', resolved_at=? WHERE key=?",
                (now, row["key"]),
            )
            resolved.append(dict(row))

    conn.commit()
    conn.close()
    return new, resolved