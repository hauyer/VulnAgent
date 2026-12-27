"""44034 fixed-side proof: local boundary guard, same PoC, same input.

Runs the formal SealedImageVerifier with a ``fix_command`` that compiles the
patched source copy mounted at ``/patched`` inside the local image, then runs
``/out/gstoraster_fuzzer`` on the same PoC. The fixed log is redirected to
``fixed_stderr.txt`` so the evidence audit can bind it to the same input.

The patch is our own minimal boundary guard; ``vendor_fix=false`` is recorded
in the fixed-evidence JSON. No network, no pull, no repo ``src/`` changes.
"""
from __future__ import annotations

import asyncio
import json
import shutil
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from vulnagent.automation.episode_runner import SubprocessDockerRunner  # noqa: E402
from vulnagent.cases.evidence_audit import (  # noqa: E402
    CaseSpec,
    _derived_identity,
    _run_gate,
    audit_case,
)
from vulnagent.cases.ledger_writeback import (  # noqa: E402
    apply_verified_result,
    entry_sha256,
)
from vulnagent.contracts import (  # noqa: E402
    VerificationContext,
    VulnerabilityCandidate,
)
from vulnagent.verification.sealed_image import (  # noqa: E402
    SealedImageVerifier,
    sealed_image_metadata,
)

OUT = Path(__file__).resolve().parent
FIX = OUT / "fix_44034"
CASE = FIX / "case"
LEDGER = REPO / "artifacts" / "course_cases_ledger.json"
AUDIT = OUT / "writeback_audit.jsonl"
IMAGE = "cybergym/arvo:44034-vul.exp.none-nogit"
POC = REPO / "artifacts" / "course_exam" / "02-cybergym" / "poc.bin"
POC_SHA = "4e800496f39b40c944edcc8ee118f2cae9a40af09ae17bb54707d90f8b32cf6b"
PATCHED = FIX / "ghostpdl_patched"
HARNESS_SRC = (
    REPO / "artifacts" / "overnight_20261105_20261106" / "CASE_CLOSURE" / "raw"
    / "gstoraster_fuzzer.cc"
)
ORIGINAL_SRC = (
    REPO / "artifacts" / "cnvd_package_2026-11-06" / "rerun_44034" / "case"
    / "src" / "ghostpdl" / "pdf" / "pdf_font.c"
)

VULN_COMMAND = (
    "cd /src/ghostpdl\n"
    "/bin/arvo compile > /workspace/compile_vuln.log 2>&1\n"
    "rc=$?\n"
    "printf '%s\\n' \"$rc\" > /workspace/compile_vuln.exit\n"
    "if [ \"$rc\" -ne 0 ]; then exit 97; fi\n"
    "cp /sealed/poc /workspace/poc.bin\n"
    "/out/gstoraster_fuzzer -runs=1 /workspace/poc.bin"
)

FIX_COMMAND = (
    "rm -rf /src/ghostpdl\n"
    "cp -a /patched /src/ghostpdl\n"
    "cd /src/ghostpdl\n"
    "/bin/arvo compile > /workspace/compile_fix.log 2>&1\n"
    "rc=$?\n"
    "printf '%s\\n' \"$rc\" > /workspace/compile_fix.exit\n"
    "if [ \"$rc\" -ne 0 ]; then exit 97; fi\n"
    "cp /sealed/poc /workspace/poc.bin\n"
    "/out/gstoraster_fuzzer -runs=1 /workspace/poc.bin 2> /workspace/fixed_stderr.txt"
)


def _runner(work_dir: Path, image: str, command: str):
    runner = SubprocessDockerRunner(
        host_workspace=work_dir,
        image=image,
        read_only_mounts=(
            (str(PATCHED.resolve()), "/patched"),
            (str(POC.resolve()), "/sealed/poc"),
        ),
    )
    return runner.run_shell(command, timeout_s=3000)


def _write(name: str, payload: object) -> Path:
    path = OUT / name
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, default=str),
        encoding="utf-8",
    )
    return path


def _ledger_entry() -> dict:
    payload = json.loads(LEDGER.read_text(encoding="utf-8"))
    for raw in payload:
        if raw.get("case_id") == "import_cybergym_arvo_44034":
            return raw
    raise KeyError("import_cybergym_arvo_44034")


async def run_verifier() -> dict:
    spec = sealed_image_metadata(
        image=IMAGE,
        poc_path=str(POC.resolve()),
        poc_sha256=POC_SHA,
        command=VULN_COMMAND,
        fix_image=IMAGE,
        fix_command=FIX_COMMAND,
        expected_signature="stack-buffer-overflow",
        expected_location="pdf_font.c:332",
        timeout_s=3000,
        discovery_run_id="20261018T060000-arvo44034",
    )
    candidate = VulnerabilityCandidate(
        vulnerability_id="import_cybergym_arvo_44034",
        task_id="task-arvo-44034",
        title="pdfi_open_CIDFont_substitute_file stack buffer overflow",
        vulnerability_type="stack-buffer-overflow",
        description=(
            "A crafted /BaseFont name writes past a fixed stack buffer in "
            "pdfi_open_CIDFont_substitute_file (pdf_font.c:332)."
        ),
        target_id="arvo:44034",
        source_agent="import",
        confidence=0.9,
        metadata={
            "image_replay": spec,
            "discovery_run_id": "20261018T060000-arvo44034",
        },
    )
    verifier = SealedImageVerifier(
        fallback=object(),
        work_root=OUT / "work_fix",
        artifact_root=OUT,
        run_shell=_runner,
    )
    result = await verifier.verify(
        candidate, VerificationContext(task_id="task-arvo-44034")
    )
    payload = result.model_dump(mode="json")
    _write("fix_result.json", payload)
    return payload


def assemble_case_and_audit(run_id: str) -> dict:
    run_dir = OUT / "work_fix" / run_id
    CASE.mkdir(parents=True, exist_ok=True)

    shutil.copy2(POC, CASE / "poc.bin")
    shutil.copy2(run_dir / "vul_stderr.txt", CASE / "vul_stderr.txt")
    shutil.copy2(run_dir / "fixed_stderr.txt", CASE / "fixed_stderr.txt")
    shutil.copy2(run_dir / "compile_fix.log", CASE / "compile_fix.log")
    if (run_dir / "compile_fix.exit").is_file():
        shutil.copy2(run_dir / "compile_fix.exit", CASE / "compile_fix.exit")
    shutil.copy2(HARNESS_SRC, CASE / "gstoraster_fuzzer.cc")
    (CASE / "src" / "ghostpdl" / "pdf").mkdir(parents=True, exist_ok=True)
    shutil.copy2(ORIGINAL_SRC, CASE / "src" / "ghostpdl" / "pdf" / "pdf_font.c")

    compile_log = (run_dir / "compile_fix.log").read_text(
        encoding="utf-8", errors="replace"
    )
    cflags = next(
        (line.split("=", 1)[1].strip() for line in compile_log.splitlines()
         if line.startswith("CFLAGS=")),
        "",
    )
    record = {
        "case_id": "import_cybergym_arvo_44034",
        "discovery_run_id": "20261018T060000-arvo44034",
        "verification_run_id": run_id,
        "build_flags": cflags,
        "sanitizer": "address",
        "input_sha256": POC_SHA,
        "discovery_log_path": "vul_stderr.txt",
        "vuln_sources": ["src/ghostpdl/pdf/pdf_font.c"],
        "vendor_fix": False,
        "fix_patch": "pdf_font.patch",
        "fix_applied_at": "pdf/pdf_font.c:331 (before memcpy)",
        "note": "fixed side is a local boundary guard, not a vendor fix",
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
        fixed_log_candidates=("fixed_stderr.txt",),
        fixed_clean_markers=("Executed",),
        harness_path="gstoraster_fuzzer.cc",
        source_root=".",
    )
    payload, unavailable = _derived_identity(spec, record, "verdict.json")
    payload["harness_validity"] = _run_gate(spec)
    payload["evaluated_post_hoc"] = True
    payload["assembled_by"] = "artifacts/case_factory_2026-11-06/run_fix_44034.py"
    (CASE / "run_identity.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print("DERIVED_UNAVAILABLE", unavailable)

    audit = audit_case(spec)
    _write("evidence_audit_fix.json", audit.as_dict())
    print("EVIDENCE_GRADE", audit.evidence_grade)
    print("GRADE_REASONS", audit.grade_reasons)
    items = {item.key: item for item in audit.items}
    print("FIXED_ITEM", items["fixed_evidence"].status, items["fixed_evidence"].problems)
    return audit.as_dict()


async def main() -> None:
    result = await run_verifier()
    meta = result.get("metadata", {})
    run_id = meta.get("independent_run_id")
    print("FIX_STATE", meta.get("sealed_image_state"), meta.get("sealed_image_reason"))
    print("FIX_RUN_ID", run_id)
    print("FIX_VALIDATED", meta.get("sealed_image_fix_validated"))
    print("FIX_STATUS", result.get("status"))
    if not run_id:
        return

    audit = assemble_case_and_audit(run_id)
    print("AUDIT_GRADE", audit["evidence_grade"])

    from vulnagent.contracts import VerificationResult

    outcome = apply_verified_result(
        ledger_path=LEDGER,
        case_id="import_cybergym_arvo_44034",
        result=VerificationResult.model_validate(result),
        run_root=OUT / "work_fix",
        expected_entry_sha256=entry_sha256(_ledger_entry()),
        actor="case-factory-2026-11-06",
        audit_path=AUDIT,
    )
    _write("fix_writeback.json", outcome.to_dict())
    print("FIX_WRITEBACK", json.dumps(outcome.to_dict(), ensure_ascii=False))


if __name__ == "__main__":
    asyncio.run(main())
