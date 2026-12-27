"""Read-only CLI for the course case evidence audit.

Example::

    python experiments/course/audit_case_evidence.py

The default output stays under the project's ignored ``artifacts/`` tree.  The
ledger and delivery manifest are only read; no case is promoted and no file is
substituted.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from vulnagent.cases.case_ledger import CaseLedger  # noqa: E402
from vulnagent.cases.course_evidence_audit import (  # noqa: E402
    audit_case_evidence,
    audit_to_json,
    render_markdown,
)


def _load_json(path: Path) -> dict | None:
    if not path.is_file():
        return None
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--ledger",
        type=Path,
        default=ROOT / "artifacts/course_cases_ledger.json",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=ROOT / "artifacts/course_delivery/manifest.json",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=ROOT / "artifacts/experiments/capability-audit-20261213/case_evidence_audit",
    )
    args = parser.parse_args()

    if not args.ledger.is_file():
        parser.error(f"ledger not found: {args.ledger}")
    ledger = CaseLedger.load_json(args.ledger)
    ledger.validate()
    manifest = _load_json(args.manifest)
    audit = audit_case_evidence(ledger, ROOT, manifest=manifest)

    out_dir = args.out
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "case_evidence_audit.json").write_text(
        audit_to_json(audit), encoding="utf-8", newline="\n")
    (out_dir / "case_evidence_audit.md").write_text(
        render_markdown(audit), encoding="utf-8", newline="\n")
    print(json.dumps(audit["counts"], ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
