"""WP7: snapshot edge coverage for all holdout fuzz runs.

Reads each target's fuzz logs (root run + episode runs) and writes
artifacts/holdout/coverage_snapshot.json so the loop has a machine-readable
answer to "did edge coverage grow, and where did it saturate?".
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from vulnagent.harness.libfuzzer_cov import snapshot_log_file  # noqa: E402

WORK = REPO / "artifacts" / "holdout" / "work"
TARGETS = ("cjson-1.7.18", "miniz-3.0.2", "pugixml-1.14")
OUT = REPO / "artifacts" / "holdout" / "coverage_snapshot.json"


def main() -> int:
    snapshot: dict[str, object] = {"targets": {}}
    for target in TARGETS:
        root = WORK / target
        logs: list[dict[str, object]] = []
        for candidate in (
            root / "fuzz.log",
            root / "ep-runs" / "ep1" / target / "fuzz.log",
            root / "ep-runs" / "ep2" / target / "fuzz.log",
            root / "ep-runs" / "ep3" / target / "fuzz.log",
        ):
            if candidate.exists():
                logs.append(snapshot_log_file(candidate))
        snapshot["targets"][target] = {
            "logs": logs,
            "max_cov": max((log.get("cov") or 0 for log in logs), default=0),
            "max_ft": max((log.get("ft") or 0 for log in logs), default=0),
            "total_units": sum(
                int(log.get("executed_units") or 0) for log in logs
            ),
            "saturated": any(bool(log.get("saturated")) for log in logs),
        }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(
        json.dumps(snapshot, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print("wrote", OUT)
    for name, t in snapshot["targets"].items():
        print(
            f"{name}: max_cov={t['max_cov']} max_ft={t['max_ft']} "
            f"total_units={t['total_units']} saturated={t['saturated']}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
