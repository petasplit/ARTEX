"""Bounded, privacy-safe progress checkpoints for authenticated browser runs."""
from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import os
from pathlib import Path
import json
import tempfile


STAGES = frozenset({
    "run_started", "role_started", "session_restored",
    "login_verified", "role_blocked", "route_visited",
    "session_expired", "session_reauth_started", "session_reauthenticated",
    "role_completed", "run_finished", "run_interrupted",
})


class ProgressRecorder:
    def __init__(self, path: Path):
        self.path = path
        self.events = deque(maxlen=32)
        self.seq = 0

    def record(self, role: str, stage: str, *, requests: int,
               discovered: int, visited: int, blocker: str = "") -> None:
        if stage not in STAGES:
            raise ValueError("unknown browser progress stage")
        if not isinstance(role, str) or len(role) > 40 or not all(
            c.isalnum() or c in "_-" for c in role
        ):
            if role != "system":
                raise ValueError("invalid progress role")
        for value in (requests, discovered, visited):
            if type(value) is not int or value < 0 or value > 100000:
                raise ValueError("invalid progress counter")
        self.seq += 1
        self.events.append({
            "sequence": self.seq, "role": role, "stage": stage,
            "requests": requests, "routes_discovered": discovered,
            "routes_visited": visited,
            # Only a bounded known blocker reason, not exception/user content.
            "blocker": blocker[:60] if blocker and blocker.replace("_", "").isalnum() else "",
        })
        document = {
            "schema": 1,
            "runner": "artex-playwright-python-v1",
            "state": "finished" if stage == "run_finished" else "interrupted" if stage == "run_interrupted" else "running",
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "sequence": self.seq,
            "events": list(self.events),
        }
        if self.path.is_symlink() or self.path.parent.is_symlink():
            raise ValueError("refusing progress symlink")
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, name = tempfile.mkstemp(prefix="." + self.path.name + ".",
                                     suffix=".tmp", dir=str(self.path.parent))
        tmp = Path(name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(document, f, separators=(",", ":"))
                f.write("\n")
            if self.path.is_symlink():
                raise ValueError("refusing progress symlink")
            os.replace(tmp, self.path)
        finally:
            tmp.unlink(missing_ok=True)
