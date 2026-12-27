"""步骤 3：用现有 65393-vul 镜像跑正式 SealedImageVerifier，并记录发现日志。"""

from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from vulnagent.contracts import VulnerabilityCandidate  # noqa: E402
from vulnagent.contracts import VerificationContext  # noqa: E402
from vulnagent.verification.sealed_image import (  # noqa: E402
    SealedImageVerifier,
    sealed_image_metadata,
)

CASE = Path(__file__).resolve().parent / "new_case_65393"
IMAGE = "docker.1ms.run/n132/arvo:65393-vul"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


async def main() -> int:
    identity = json.loads((CASE / "run_identity.json").read_text(encoding="utf-8"))
    poc = CASE / "poc.bin"
    meta = sealed_image_metadata(
        image=IMAGE,
        poc_path=str(poc),
        poc_sha256=sha256_file(poc),
        command="/out/fuzz_eval /sealed/poc",
        expected_signature="AddressSanitizer: heap-use-after-free",
        expected_location="list.h:51",
        fix_image="",
        allow_entrypoint_override=True,
        timeout_s=180,
        discovery_run_id=identity["run_id"],
    )
    candidate = VulnerabilityCandidate(
        vulnerability_id="audit_replay_65393_v2",
        task_id="audit-65393-v2",
        title="quickjs heap-use-after-free write (ARVO 65393)",
        vulnerability_type="CWE-416",
        description="Known OSS-Fuzz issue replayed from the ARVO image /tmp/poc.",
        target_id="arvo:65393",
        source_agent="reference_repro",
        confidence=0.8,
        metadata={"image_replay": meta},
    )
    verifier = SealedImageVerifier(
        fallback=object(),
        work_root=CASE / "work",
        artifact_root=CASE,
    )
    result = await verifier.verify(
        candidate, VerificationContext(task_id="audit-65393-v2")
    )
    run_manifest = sorted((CASE / "work").rglob("run_manifest.json"))
    if not run_manifest:
        print("NO_RUN_MANIFEST")
        return 2
    run_dir = run_manifest[-1].parent
    vul_stderr = run_dir / "vul_stderr.txt"
    shutil.copyfile(vul_stderr, CASE / "vul_stderr.txt")
    verdict = {
        "input_sha256": sha256_file(poc),
        "discovery_run_id": identity["run_id"],
        "discovery_log_path": "vul_stderr.txt",
        "sanitizer": "address",
        "build_flags": identity["build_config"],
        "vuln_sources": ["src/quickjs/list.h"],
        "vuln_sources_sha256": {
            "src/quickjs/list.h": identity["vuln_sources_sha256"]["src/quickjs/list.h"],
        },
    }
    (CASE / "verdict.json").write_text(
        json.dumps(verdict, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps({
        "run_dir": str(run_dir),
        "status": result.status.value,
        "fix_validated": result.metadata.get("fix_validated"),
        "evidence_ids": list(result.evidence_ids),
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
