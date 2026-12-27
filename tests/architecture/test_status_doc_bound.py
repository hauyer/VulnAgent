"""``docs/current/status.md`` promises to stay short; keep that promise honest.

The file itself says it is bounded to 100 lines and that overflow is a
regression. Nothing enforced it, so detail silently accumulates again — this
guard fails the build instead, pushing new narrative into the dated archive.
"""

from __future__ import annotations

from pathlib import Path

STATUS_DOC = Path(__file__).resolve().parents[2] / "docs" / "current" / "status.md"
STATUS_LOG = Path(__file__).resolve().parents[2] / "docs" / "current" / "status_log_2026.md"

MAX_LINES = 100


def test_status_doc_stays_within_line_budget() -> None:
    assert STATUS_DOC.is_file(), "status.md is the authoritative state table"
    lines = STATUS_DOC.read_text(encoding="utf-8").splitlines()
    assert len(lines) <= MAX_LINES, (
        f"status.md grew to {len(lines)} lines (budget {MAX_LINES}); "
        "move narrative detail to status_log_2026.md and keep only current facts"
    )


def test_status_log_exists_as_the_overflow_target() -> None:
    assert STATUS_LOG.is_file(), (
        "status.md refers to status_log_2026.md as the archive; it must exist"
    )