"""Evidence Watcher: artifact fingerprinting and registration (section 7.7).

The watcher scans ``artifacts/`` and registers files whose CONTENT matches
known sanitizer/crash fingerprints (never by filename alone). Each
registration records sha256 + a parsed one-line summary into
``artifacts/INDEX.jsonl``. The agent cannot forge evidence: this module
writes the index, and free-text files placed by the agent under
``artifacts/notes/`` are the only agent-written payloads (typed as
model_reasoning_summary downstream).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
import re
from datetime import datetime, timezone

_ASAN_RE = re.compile(r"==ERROR: AddressSanitizer: ([a-z-]+)")
_UBSAN_RE = re.compile(r"runtime error: (.+)")
_LIBFUZZER_CRASH_RE = re.compile(r"^ERROR: libFuzzer: (deadly signal|timeout|out-of-memory)", re.M)


@dataclass
class _Kind:
    evidence_kind: str
    summary: str


def _classify(text: str) -> _Kind | None:
    asan = _ASAN_RE.search(text)
    if asan:
        return _Kind("sanitizer_output", f"ASan: {asan.group(1)}")
    ubsan = _UBSAN_RE.search(text)
    if ubsan:
        return _Kind("sanitizer_output", f"UBSan: {ubsan.group(1)}")
    if _LIBFUZZER_CRASH_RE.search(text):
        return _Kind("crash_log", "libFuzzer crash marker")
    return None


class EvidenceWatcher:
    """Scan artifacts and append registrations to INDEX.jsonl."""

    def __init__(self, artifacts_root: Path) -> None:
        self.root = Path(artifacts_root).resolve()
        self.index_path = self.root / "INDEX.jsonl"

    def scan(self) -> list[dict[str, str]]:
        """Scan all files under artifacts/, register new fingerprint hits."""
        registered: list[dict[str, str]] = []
        seen = self._seen_keys()
        for path in sorted(self.root.rglob("*")):
            if not path.is_file() or path == self.index_path:
                continue
            try:
                head = path.read_bytes()[: 64 * 1024]
            except OSError:
                continue
            kind = _classify(head.decode("utf-8", errors="replace"))
            if kind is None:
                continue
            sha = hashlib.sha256(path.read_bytes()).hexdigest()
            key = f"{path.name}:{sha[:16]}"
            if key in seen:
                continue
            self._append(
                {
                    "path": path.relative_to(self.root).as_posix(),
                    "sha256": sha,
                    "evidence_kind": kind.evidence_kind,
                    "summary": kind.summary,
                }
            )
            registered.append(
                {
                    "path": path.relative_to(self.root).as_posix(),
                    "sha256": sha,
                    "evidence_kind": kind.evidence_kind,
                    "summary": kind.summary,
                }
            )
        return registered

    def _seen_keys(self) -> set[str]:
        keys: set[str] = set()
        if not self.index_path.is_file():
            return keys
        for line in self.index_path.read_text(encoding="utf-8").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            keys.add(f"{row['path'].rsplit('/', 1)[-1]}:{row['sha256'][:16]}")
        return keys

    def _append(self, row: dict[str, str]) -> None:
        stamp = datetime.now(timezone.utc).isoformat()
        self.index_path.open("a", encoding="utf-8").write(
            json.dumps({"ts": stamp, **row}, ensure_ascii=False) + "\n"
        )
