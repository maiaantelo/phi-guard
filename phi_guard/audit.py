"""Tamper-evident audit log (HIPAA 164.312(b) audit controls).

Each JSON line stores the SHA-256 of the previous line, so editing or deleting
any past entry breaks the chain and verify() reports where. The log never
stores raw PHI: only finding types, counts, scores and a hash of the prompt.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

GENESIS = "0" * 64


def _digest(entry: dict) -> str:
    return hashlib.sha256(json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class AuditLog:
    """Append-only, hash-chained JSONL log."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._last = self._tail_hash()

    def _tail_hash(self) -> str:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return GENESIS
        last_line = self.path.read_text().strip().splitlines()[-1]
        return json.loads(last_line)["hash"]

    def append(self, event: str, **fields) -> dict:
        """Write one event and return the stored entry."""
        entry = {"ts": round(time.time(), 3), "event": event, **fields, "prev": self._last}
        entry["hash"] = _digest(entry)
        with self.path.open("a") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
        self._last = entry["hash"]
        return entry

    def verify(self) -> tuple[bool, int | None]:
        """Check the whole chain. Returns (ok, first_bad_line_number)."""
        prev = GENESIS
        if not self.path.exists():
            return True, None
        for lineno, line in enumerate(self.path.read_text().splitlines(), start=1):
            entry = json.loads(line)
            stored = entry.pop("hash")
            if entry["prev"] != prev or _digest(entry) != stored:
                return False, lineno
            prev = stored
        return True, None
