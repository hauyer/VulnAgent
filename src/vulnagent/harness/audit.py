"""Action audit trail for the research harness (section 7.2 audit.py).

Every kernel action and observation is appended to an audit ledger so a
third party can replay what happened, when, and with which budget
consumption. No business logic depends on the audit file; it is write-only
from the harness perspective.
"""

from __future__ import annotations

import json
from pathlib import Path
from datetime import datetime, timezone
from typing import Any


class AuditLedger:
    """Append-only JSONL ledger for one session."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(
        self,
        *,
        session_id: str,
        op: str,
        detail: dict[str, Any] | None = None,
    ) -> None:
        stamp = datetime.now(timezone.utc).isoformat()
        row = {
            "ts": stamp,
            "session_id": session_id,
            "op": op,
            **(detail or {}),
        }
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")

    def read(self, limit: int = 200) -> list[dict[str, Any]]:
        """Return the most recent ledger rows (for debugging/trace)."""
        if not self.path.is_file():
            return []
        rows: list[dict[str, Any]] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue
        return rows[-limit:]
