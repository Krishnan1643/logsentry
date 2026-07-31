"""
storage.py

Every scan gets written to a small SQLite database at
~/.logsentry/history.db so `logsentry history` can show trends over
time instead of every scan being a one-off, throwaway result.
"""

import sqlite3
from datetime import datetime, timezone

from .config import DB_FILE, CONFIG_DIR


SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ran_at TEXT NOT NULL,
    source TEXT NOT NULL,
    total_events INTEGER,
    total_failed INTEGER,
    flagged_count INTEGER
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    ip TEXT NOT NULL,
    failed_attempts INTEGER,
    first_seen TEXT,
    last_seen TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans (id)
);
"""


def _connect():
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_FILE)
    conn.executescript(SCHEMA)
    _migrate_if_needed(conn)
    return conn


def _migrate_if_needed(conn):
    """
    Older versions of this database had a 'log_format' column on
    'scans' (back when you could pick --format manually). If that
    column is still present, the table is from before that flag was
    removed - rebuild it with the current schema. Scan *history* is
    small, local, and easy to regenerate, so this favors a clean
    schema over carrying that column around forever.
    """
    cur = conn.cursor()
    cur.execute("PRAGMA table_info(scans)")
    columns = {row[1] for row in cur.fetchall()}
    if "log_format" in columns:
        cur.executescript("DROP TABLE IF EXISTS alerts; DROP TABLE IF EXISTS scans;")
        conn.executescript(SCHEMA)
        conn.commit()


def save_scan(source: str, result: dict) -> int:
    conn = _connect()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO scans (ran_at, source, total_events, total_failed, flagged_count) "
        "VALUES (?, ?, ?, ?, ?)",
        (
            datetime.now(timezone.utc).isoformat(),
            source,
            result["total_events"],
            result["total_failed"],
            len(result["findings"]),
        ),
    )
    scan_id = cur.lastrowid

    for f in result["findings"]:
        cur.execute(
            "INSERT INTO alerts (scan_id, ip, failed_attempts, first_seen, last_seen) "
            "VALUES (?, ?, ?, ?, ?)",
            (scan_id, f.ip, f.count, f.first_seen, f.last_seen),
        )

    conn.commit()
    conn.close()
    return scan_id


def get_history(limit: int = 20):
    conn = _connect()
    cur = conn.cursor()
    cur.execute(
        "SELECT id, ran_at, source, total_events, total_failed, flagged_count "
        "FROM scans ORDER BY id DESC LIMIT ?",
        (limit,),
    )
    rows = cur.fetchall()
    conn.close()
    return rows


def get_repeat_offenders(min_scans: int = 2, limit: int = 10):
    """IPs / sources that have been flagged across more than one separate scan run."""
    conn = _connect()
    cur = conn.cursor()
    cur.execute(
        "SELECT ip, COUNT(DISTINCT scan_id) AS scans, SUM(failed_attempts) AS total_fails "
        "FROM alerts GROUP BY ip HAVING scans >= ? ORDER BY scans DESC, total_fails DESC LIMIT ?",
        (min_scans, limit),
    )
    rows = cur.fetchall()
    conn.close()
    return rows
