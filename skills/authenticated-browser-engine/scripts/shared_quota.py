"""Cross-process task HTTP-request reservations shared with ARTEX Go HTTP clients.

One SQLite INSERT...ON CONFLICT...RETURNING atomically counts each browser
request before forwarding. This is a cooperative adapter, NOT an OS firewall:
other tools and unmediated sockets must separately be gated at the boundary.
"""
from __future__ import annotations

import os
import sqlite3
from pathlib import Path

DB_ENV = "ARTEX_NETWORK_QUOTA_DB"
LIMIT_ENV = "ARTEX_NETWORK_QUOTA_LIMIT"
TASK_ENV = "ARTEX_NETWORK_QUOTA_TASK_ID"


class SharedQuota:
    def __init__(self, db: Path, limit: int, task: int):
        if (not db.is_absolute() or db.is_symlink() or
                not db.parent.is_dir() or db.parent.is_symlink() or
                not 1 <= limit <= 10_000_000 or not 1 <= task <= 2**63 - 1):
            raise ValueError("invalid_shared_quota_config")
        self.db, self.limit, self.task = db, limit, task

    @classmethod
    def from_env(cls, environment=None):
        env = os.environ if environment is None else environment
        path = env.get(DB_ENV, "")
        limit = env.get(LIMIT_ENV, "")
        task = env.get(TASK_ENV, "")
        if not path and not limit and not task:
            return None
        if not (path and limit and task):
            raise ValueError("shared_quota_partial_config")
        try:
            return cls(Path(path), int(limit), int(task))
        except (ValueError, TypeError) as exc:
            raise ValueError("shared_quota_invalid_config") from exc

    def reserve(self) -> bool:
        try:
            with sqlite3.connect(str(self.db), timeout=5, isolation_level=None) as con:
                con.execute("PRAGMA busy_timeout=5000")
                con.execute("PRAGMA journal_mode=WAL")
                con.execute("""CREATE TABLE IF NOT EXISTS request_quota (
                    task_id INTEGER PRIMARY KEY,
                    used INTEGER NOT NULL CHECK(used >= 0)
                )""")
                row = con.execute("""
                    INSERT INTO request_quota(task_id, used) VALUES(?, 1)
                    ON CONFLICT(task_id) DO UPDATE SET used = request_quota.used + 1
                    WHERE request_quota.used < ?
                    RETURNING used
                    """, (self.task, self.limit)).fetchone()
                if self.db.exists():
                    os.chmod(self.db, 0o600)
                return row is not None
        except (sqlite3.Error, OSError):
            # Fail-closed: a broken shared ledger must not turn the cap off.
            return False
