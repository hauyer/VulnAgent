"""步骤 3 准备：在新案例的 build 阶段落源码快照哈希与身份锚点（不回填历史案例）。"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from vulnagent.automation.harness_validity import static_harness_validity  # noqa: E402
from vulnagent.research.run_identity import collect_vuln_source_snapshot  # noqa: E402

CASE = Path(__file__).resolve().parent / "new_case_65393"
SOURCE = CASE / "source"
HARNESS = SOURCE / "src" / "fuzz_eval.c"
BUILD_FLAGS = (
    "-O1 -fno-omit-frame-pointer -gline-tables-only "
    "-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION -fsanitize=address "
    "-fsanitize-address-use-after-scope -fsanitize=fuzzer-no-link"
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    poc = CASE / "poc.bin"
    snapshot = collect_vuln_source_snapshot(SOURCE)
    harness_sha = sha256_file(HARNESS)
    validity = static_harness_validity(
        HARNESS.read_text(encoding="utf-8", errors="replace"),
        known_entries=frozenset(),
    )
    run_id = "audit-65393-v2-" + datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
    identity = {
        "run_id": run_id,
        "episode_id": run_id,
        "target_hash": snapshot["tree_hash"],
        "harness_hash": harness_sha,
        "build_config": BUILD_FLAGS,
        "sanitizer": "address",
        "seed_corpus_hash": "",
        "timestamp": datetime.now(UTC).isoformat(),
        "trigger_input_sha256": sha256_file(poc),
        "trigger_input_size": poc.stat().st_size,
        # Build-phase anchor (written before any execution).
        "vuln_sources_sha256": snapshot["files"],
        "vuln_source_identity_status": snapshot["status"],
        "vuln_source_identity_reason": snapshot["reason"],
        "harness_validity": {
            "state": "evaluated",
            "type_origin": validity.type_origin,
            "reasons": list(validity.reasons),
            "gate_source": "static_harness_validity",
            "evaluated_at": datetime.now(UTC).isoformat(),
            "harness_path": "source/src/fuzz_eval.c",
            "harness_sha256": harness_sha,
            "preconditions_ok": validity.preconditions_ok,
            "input_reached_entry": validity.input_reached_entry,
            "input_reach_state": validity.input_reach,
        },
        "derived_from": ["collect_vuln_source_snapshot(source)", "sha256(poc.bin)"],
    }
    (CASE / "run_identity.json").write_text(
        json.dumps(identity, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps({
        "run_id": run_id,
        "snapshot_status": snapshot["status"],
        "file_count": snapshot["file_count"],
        "tree_hash": snapshot["tree_hash"],
        "harness_type_origin": validity.type_origin,
        "harness_reasons": list(validity.reasons),
        "poc_sha256": identity["trigger_input_sha256"],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
