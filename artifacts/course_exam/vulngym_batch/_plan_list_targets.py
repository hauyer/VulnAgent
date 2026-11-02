"""Offline selector: list Python verify=1 candidate advisories (metadata only).

This is a planning script, not part of the model path. It reads entries.jsonl
but only prints public metadata + the task-level selection keys (verify,
critical_operation extension used solely to filter Python advisories as the
course brief instructs). The per-entry redacted spec built by the batch runner
never contains any label field.
"""
from __future__ import annotations

import collections
import json
from pathlib import Path

ENTRIES = Path(r"D:\课程设计小学期\20261013课程材料\assessment\vendor\VulnGym\data\entries.jsonl")


def main() -> None:
    rows = [json.loads(l) for l in ENTRIES.read_text(encoding="utf-8").splitlines() if l.strip()]
    py = [e for e in rows if e.get("verify") == 1
          and str(e["critical_operation"]["file"]).endswith(".py")]
    by_report: "collections.OrderedDict[str, list[dict]]" = collections.OrderedDict()
    for e in py:
        by_report.setdefault(e["report_id"], []).append(e)
    print(f"python verify=1 entries: {len(py)} reports: {len(by_report)}")
    for rid, es in by_report.items():
        e0 = es[0]
        exts = sorted({str(e["critical_operation"]["file"]).rsplit(".", 1)[-1] for e in es})
        line = (f"{rid} | {e0['project']:20s} | {e0['repo_url']} | "
                f"{e0['commit'][:10]} | n={len(es)} | ext={exts} | "
                f"{e0['vuln_category_l1']}/{e0['vuln_category_l2']}")
        print(line)
        print(f"    title: {e0['vuln_title'][:100]}")


if __name__ == "__main__":
    main()
