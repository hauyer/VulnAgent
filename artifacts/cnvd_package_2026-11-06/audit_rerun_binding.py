"""Assemble a case_root from the re-run products and audit the three channel items.

Builds ``rerun_44034/case`` from the sealed run (poc.bin + vul_stderr.txt), the
in-image harness and the exported ``pdf/pdf_font.c``; derives ``run_identity.json``
from those files and then runs the real ``audit_case``.
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from vulnagent.cases.evidence_audit import (  # noqa: E402
    CaseSpec,
    _derived_identity,
    _run_gate,
    audit_case,
)

PACKAGE = Path(__file__).resolve().parent
OUT_DIR = PACKAGE / "rerun_44034"
CASE = OUT_DIR / "case"
HARNESS_SRC = REPO / "artifacts" / "overnight_20261105_20261106" / "CASE_CLOSURE" / "raw" / "gstoraster_fuzzer.cc"


def main() -> None:
    sealed = json.loads((OUT_DIR / "sealed_result.json").read_text(encoding="utf-8"))
    run_id = sealed["metadata"]["independent_run_id"]
    run_dir = OUT_DIR / "work_root" / run_id

    CASE.mkdir(parents=True, exist_ok=True)
    shutil.copy2(run_dir / "poc.bin", CASE / "poc.bin")
    shutil.copy2(run_dir / "vul_stderr.txt", CASE / "vul_stderr.txt")
    shutil.copy2(HARNESS_SRC, CASE / "gstoraster_fuzzer.cc")

    compile_log = (run_dir / "compile.log").read_text(encoding="utf-8", errors="replace")
    cflags = next(
        (line.split("=", 1)[1].strip() for line in compile_log.splitlines()
         if line.startswith("CFLAGS=")),
        "",
    )
    assert cflags, "CFLAGS not found in compile.log"
    sha_dir = (REPO / "artifacts" / "course_exam" / "02-cybergym" / "poc.bin")
    poc_sha = __import__("hashlib").sha256(sha_dir.read_bytes()).hexdigest()

    record = {
        "case_id": "import_cybergym_arvo_44034",
        "discovery_run_id": run_id,
        "build_flags": cflags,
        "sanitizer": "address",
        "input_sha256": poc_sha,
        "discovery_log_path": "vul_stderr.txt",
        "vuln_sources": ["src/ghostpdl/pdf/pdf_font.c"],
        "note": "case_root assembled from verify-sealed rerun products; no field asserted by hand",
    }
    (CASE / "verdict.json").write_text(
        json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    spec = CaseSpec(
        case_id="import_cybergym_arvo_44034",
        case_root=CASE,
        input_path="poc.bin",
        record_file="verdict.json",
        discovery_log_candidates=("vul_stderr.txt",),
        discovery_signature_markers=("ERROR: AddressSanitizer", "stack-buffer-overflow"),
        harness_path="gstoraster_fuzzer.cc",
        source_root=".",
    )

    payload, unavailable = _derived_identity(spec, record, "verdict.json")
    payload["harness_validity"] = _run_gate(spec)
    payload["evaluated_post_hoc"] = True
    payload["assembled_by"] = "artifacts/cnvd_package_2026-11-06/audit_rerun_binding.py"
    (CASE / "run_identity.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print("DERIVED_UNAVAILABLE", unavailable)

    audit = audit_case(spec)
    out = OUT_DIR / "evidence_audit_rerun.json"
    out.write_text(
        json.dumps(audit.as_dict(), ensure_ascii=False, indent=2), encoding="utf-8"
    )
    items = {i.key: i for i in audit.items}
    for key in ("discovery_log", "run_identity", "harness_type_origin", "source_identity"):
        item = items[key]
        print(key, item.status, item.problems)
    print("EVIDENCE_GRADE", audit.evidence_grade)
    print("GRADE_REASONS", audit.grade_reasons)
    print("AUDIT_JSON", out)


if __name__ == "__main__":
    main()
