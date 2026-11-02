"""Stage E CLI: import previously-produced course artifacts into the formal
shared repository (not just JSON snapshots).

This entry is intentionally thin.  All real work is split into two layers:

* ``vulnagent.cases.course_import_adapter`` -- pure read-only parsing of
  existing manifests / logs / crash inputs (no writes, no external calls);
* ``vulnagent.cases.course_import_service`` -- writes adapter products into
  the injected shared repositories (Task/Evidence/Context) plus the single
  canonical course case ledger, with per-import ``import_id`` and
  idempotent re-runs.

Honesty rules (unchanged from the 2026-10-19 ledger): every imported case
stays ``review_status=pending`` / local-only; old local-judge runs are
never renamed into a VerificationAgent run and never promoted to CONFIRMED.

Usage
-----
    .\\.venv\\Scripts\\python.exe -m vulnagent.automation --import-course-materials
    .\\.venv\\Scripts\\python.exe -m experiments.course.import_existing_cases_to_ledger  # compatibility wrapper

Standalone imports must set ``STORAGE_BACKEND=sqlite`` and point
``SQLITE_PATH`` at the same database used by the API. The in-process caller
may instead pass its already composed ApplicationServices instance.

Outputs
-------
* ``artifacts/course_cases_ledger.json`` -- the single canonical course case ledger;
* ``artifacts/case_import/import_report.json`` -- structured per-import result
                             (imported / already_present / pending / blocked
                             counts and per-case reasons);
* ``artifacts/case_import/import_summary.txt`` -- human-readable projection.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
for p in (str(ROOT), str(SRC)):
    if p not in sys.path:
        sys.path.insert(0, p)

from vulnagent.bootstrap import build_research_application  # noqa: E402
from vulnagent.automation.cli import run_pipeline  # noqa: E402
from vulnagent.cases.case_ledger import CaseLedger  # noqa: E402
from vulnagent.cases.course_import_service import (  # noqa: E402
    CATEGORY_ALREADY_PRESENT,
    CATEGORY_BLOCKED,
    CATEGORY_IMPORTED,
    CATEGORY_PENDING,
)

OUT_DIR = ROOT / "artifacts" / "case_import"
LEDGER_PATH = ROOT / "artifacts" / "course_cases_ledger.json"

def build_service(services=None):
    """Assemble the import service from the bootstrap ApplicationServices.

    G5: the script no longer self-builds a dedicated SQLite DB; it uses the
    same repositories the formal API/CLI/ApplicationServices hold, so the
    imported Task/Evidence/Context rows are visible to the formal report
    endpoint without a parallel DB.
    """
    standalone = services is None
    services = services or build_research_application()
    if services.course_import_service is None:
        raise RuntimeError("course import service is unavailable in this application")
    if standalone and services.settings.storage_backend.strip().casefold() != "sqlite":
        raise RuntimeError(
            "standalone course import requires STORAGE_BACKEND=sqlite so imported "
            "Tasks, Evidence and Context survive process exit; configure SQLITE_PATH "
            "to the database used by the API, or invoke build_service with an "
            "already composed ApplicationServices instance"
        )
    return services.course_import_service


def render_text_summary(ledger: CaseLedger, report) -> str:
    """Compatibility formatter; the formal CLI owns current output rendering."""
    counts = report.to_dict()["counts"]
    lines = [
        "Course case import summary (Stage E: formal repository import)",
        "=" * 64,
        f"import id      : {report.import_id}",
        f"imported       : {counts[CATEGORY_IMPORTED]}",
        f"already_present: {counts[CATEGORY_ALREADY_PRESENT]} (idempotent re-run)",
        f"pending        : {counts[CATEGORY_PENDING]}",
        f"blocked        : {counts[CATEGORY_BLOCKED]}",
        f"ledger entries : {len(ledger)} (canonical: {LEDGER_PATH.name})",
        f"course-eligible: {ledger.count_course_eligible()} "
        f"(required {CaseLedger.REQUIRED_INDEPENDENT_HIGH_RISK})",
        "",
        "Per-case outcomes:",
    ]
    for o in report.outcomes:
        lines.append(f"  - {o.case_id:<34} {o.category:<16} {o.reason}")
        if o.task_id:
            lines.append(f"      task_id={o.task_id}")
    return "\n".join(lines)


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    # Keep this historical entry point as a thin compatibility wrapper. The
    # formal automation CLI owns parsing, shared-service composition, output,
    # and exit semantics for both callers.
    return run_pipeline([
        "--import-course-materials",
        "--materials-root",
        str(ROOT),
        "--import-out",
        str(OUT_DIR),
    ])


if __name__ == "__main__":
    raise SystemExit(main())
