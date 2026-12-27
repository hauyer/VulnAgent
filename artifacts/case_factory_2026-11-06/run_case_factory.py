"""Case factory proof: two local cases through the real verification/writeback gates.

Case 1 (arvo 44034): reuse the formal SealedImageVerifier run and attempt the
ledger writeback. Case 2 (vvdec rbsp): run the same formal verifier against the
local ``research-base:m1`` image with an injected docker runner that mounts the
locally built vulnerable binary; the local-patch fixed binary is deliberately
*not* passed as ``fix_image`` because the ledger forbids consuming a local patch
as "fixed".

No network, no docker pull. Every status comes from the adapter and the
writeback gate; nothing is hand-asserted.
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from vulnagent.automation.episode_runner import SubprocessDockerRunner  # noqa: E402
from vulnagent.cases.ledger_writeback import (  # noqa: E402
    apply_verified_result,
    entry_sha256,
)
from vulnagent.contracts import (  # noqa: E402
    VerificationContext,
    VerificationResult,
    VulnerabilityCandidate,
)
from vulnagent.verification.sealed_image import (  # noqa: E402
    SealedImageVerifier,
    sealed_image_metadata,
)

OUT = Path(__file__).resolve().parent
LEDGER = REPO / "artifacts" / "course_cases_ledger.json"
AUDIT = OUT / "writeback_audit.jsonl"
ACTOR = "case-factory-2026-11-06"

CASE1_ID = "import_cybergym_arvo_44034"
CASE1_RESULT = (
    REPO / "artifacts" / "cnvd_package_2026-11-06" / "rerun_44034" / "sealed_result.json"
)
CASE1_RUN_ROOT = (
    REPO / "artifacts" / "cnvd_package_2026-11-06" / "rerun_44034" / "work_root"
)

CASE2_ID = "import_real_vvdec_rbsp"
VVdec_INPUT = (
    REPO / "artifacts" / "vvdec_longhaul_2026-10-15" / "workspace" / "crashes"
    / "crash-b125f757fd2a0592a5ff27885fb103c17905f881"
)
VVEC_BIN_DIR = REPO / "artifacts" / "vvdec_local_diff_2026-11-04" / "linux_bin"
VVEC_INPUT_SHA = "58366f90027b3aba92afd5c6438afed88d48c45e144b780cb53e881eccebce8b"
VVEC_IMAGE = "research-base:m1"
VVEC_COMMAND = (
    "mkdir -p /tmp/lib && "
    "ln -sf /usr/lib/x86_64-linux-gnu/libasan.so.8 /tmp/lib/libasan.so.6 && "
    "LD_LIBRARY_PATH=/tmp/lib ASAN_OPTIONS=detect_leaks=0:print_stacktrace=1 "
    "/sealed/bin/vvdec_replay_vuln /sealed/poc"
)


def _ledger_entry(case_id: str) -> dict:
    payload = json.loads(LEDGER.read_text(encoding="utf-8"))
    if not isinstance(payload, list):
        raise ValueError("ledger must be a JSON list")
    for raw in payload:
        if str(raw.get("case_id")) == case_id:
            return raw
    raise KeyError(case_id)


def _write(name: str, payload: object) -> Path:
    path = OUT / name
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, default=str),
        encoding="utf-8",
    )
    return path


def case1_writeback() -> dict:
    result = VerificationResult.model_validate(
        json.loads(CASE1_RESULT.read_text(encoding="utf-8"))
    )
    outcome = apply_verified_result(
        ledger_path=LEDGER,
        case_id=CASE1_ID,
        result=result,
        run_root=CASE1_RUN_ROOT,
        expected_entry_sha256=entry_sha256(_ledger_entry(CASE1_ID)),
        actor=ACTOR,
        audit_path=AUDIT,
    )
    payload = outcome.to_dict()
    _write("case1_writeback.json", payload)
    return payload


def _vvdec_runner(work_dir: Path, image: str, command: str):
    """Run the command in ``image`` with the local binary/input mounted read-only."""
    runner = SubprocessDockerRunner(
        host_workspace=work_dir,
        image=image,
        read_only_mounts=(
            (str(VVEC_BIN_DIR.resolve()), "/sealed/bin"),
            (str(VVdec_INPUT.resolve()), "/sealed/poc"),
        ),
    )
    return runner.run_shell(command, timeout_s=180)


async def case2_run_and_writeback() -> tuple[dict, dict]:
    spec = sealed_image_metadata(
        image=VVEC_IMAGE,
        poc_path=str(VVdec_INPUT.resolve()),
        poc_sha256=VVEC_INPUT_SHA,
        command=VVEC_COMMAND,
        expected_signature="heap-buffer-overflow",
        expected_location="vvdecimpl.cpp:1428",
        allow_entrypoint_override=True,
        timeout_s=180,
        discovery_run_id="0day-sprint-2026-10-18",
    )
    candidate = VulnerabilityCandidate(
        vulnerability_id=CASE2_ID,
        task_id="task-vvdec-rbsp",
        title="vvdec xConvertPayloadToRBSP backward over-read",
        vulnerability_type="heap-buffer-overflow",
        description=(
            "A crafted VVC NAL drives the RBSP zero-strip before the buffer "
            "start in VVDecImpl::xConvertPayloadToRBSP (vvdecimpl.cpp:1428)."
        ),
        target_id="vvdec-3.1.0",
        source_agent="import",
        confidence=0.8,
        metadata={
            "image_replay": spec,
            "discovery_run_id": "0day-sprint-2026-10-18",
        },
    )
    verifier = SealedImageVerifier(
        fallback=object(),
        work_root=OUT / "work2",
        artifact_root=OUT,
        run_shell=_vvdec_runner,
    )
    result = await verifier.verify(
        candidate, VerificationContext(task_id="task-vvdec-rbsp")
    )
    result_payload = result.model_dump(mode="json")
    _write("case2_result.json", result_payload)

    outcome = apply_verified_result(
        ledger_path=LEDGER,
        case_id=CASE2_ID,
        result=result,
        run_root=OUT / "work2",
        expected_entry_sha256=entry_sha256(_ledger_entry(CASE2_ID)),
        actor=ACTOR,
        audit_path=AUDIT,
    )
    outcome_payload = outcome.to_dict()
    _write("case2_writeback.json", outcome_payload)
    return result_payload, outcome_payload


def main() -> None:
    first = case1_writeback()
    print("CASE1_WRITEBACK", json.dumps(first, ensure_ascii=False))
    second_result, second = asyncio.run(case2_run_and_writeback())
    print("CASE2_STATE", second_result.get("metadata", {}).get("sealed_image_state"))
    print("CASE2_RUN_ID", second_result.get("metadata", {}).get("independent_run_id"))
    print("CASE2_STATUS", second_result.get("status"))
    print("CASE2_WRITEBACK", json.dumps(second, ensure_ascii=False))


if __name__ == "__main__":
    main()
