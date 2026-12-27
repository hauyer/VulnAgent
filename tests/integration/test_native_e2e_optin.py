"""T13: opt-in real-toolchain end-to-end native campaign.

This test is NOT part of the default suite. It compiles the real libarchive
7-Zip reader (134 translation units) with the pinned clang/MSVC/ASan
toolchain and runs a short libFuzzer campaign through ``NativeCampaignEngine``.

It asserts the CHAIN, not a vulnerability result:

    preflight -> source snapshot -> build -> gate -> campaign statistics
    -> Evidence / replay_context persistence -> code_tree_hash unchanged

Run explicitly with::

    VULNAGENT_NATIVE_E2E=1 python -m pytest \
        tests/integration/test_native_e2e_optin.py -q -s

A crash is not required. When libFuzzer happens to observe one, the test
additionally requires the candidate, the gate's allow decision and the
hash-bound ``replay_context``; when it observes none, it requires an empty
candidate list instead of inventing one.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import time
from pathlib import Path
from uuid import uuid4

import pytest

from vulnagent.contracts import FuzzRequest
from vulnagent.core.checkpoint import _application_code_tree_hash
from vulnagent.fuzz.engines.native_campaign import NativeCampaignEngine
from vulnagent.fuzz.native_spec import NATIVE_SPEC_SCHEMA
from vulnagent.settings import Settings

REPO_ROOT = Path(__file__).resolve().parents[2]
HARNESS_ROOT = REPO_ROOT / "artifacts" / "libarchive_harness_2026-11-03"
SOURCE_ROOT = (
    REPO_ROOT
    / "artifacts"
    / "research_runs"
    / "libarchive-real-docker-2026-10-22"
    / "runs"
    / "5adced4d7d0d4bc78f20"
    / "workspace"
    / "src"
)

#: Wall-clock budget for the campaign itself (spec floor: 60-120 s).
CAMPAIGN_SECONDS = 90
MAX_LEN = 4096

pytestmark = pytest.mark.skipif(
    os.environ.get("VULNAGENT_NATIVE_E2E") != "1",
    reason=(
        "opt-in real toolchain e2e; set VULNAGENT_NATIVE_E2E=1 to compile "
        "libarchive and run a bounded campaign"
    ),
)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _manifest() -> dict[str, tuple[int, str]]:
    """Content manifest of the checkout, keyed by posix path.

    Kept per file (not only the aggregate hash) so a concurrent writer
    touching ``docs/`` can be attributed instead of silently failing the
    isolation assertion.
    """
    from vulnagent.research.content_manifest import build_content_manifest

    manifest = build_content_manifest(REPO_ROOT)
    return {
        item["path"]: (item["size"], item["sha256"])
        for item in manifest["files"]
    }


def _stage_target(tmp_path: Path) -> Path:
    """Copy the real sources/harness into a short-path staging tree."""

    staging = tmp_path / "native_target"
    shutil.copytree(SOURCE_ROOT / "libarchive", staging / "libarchive")
    shutil.copytree(HARNESS_ROOT / "harness", staging / "harness")
    staged = staging / "harness" / "7z_fuzzer.c"
    canonical = HARNESS_ROOT / "harness" / "7z_fuzzer.c"
    assert _sha256(staged) == _sha256(canonical), (
        "staged harness bytes differ from the bound artifacts harness"
    )
    return staging


def _request(staging: Path, run_id: str) -> FuzzRequest:
    source_files = sorted(
        path.relative_to(staging).as_posix()
        for path in (staging / "libarchive").glob("*.c")
    )
    seeds = sorted((HARNESS_ROOT / "corpus" / "7z").glob("*.7z"))
    return FuzzRequest(
        task_id="task-native-e2e",
        target_id="target-native-e2e",
        target_path=str(staging),
        authorized=True,
        time_budget_seconds=CAMPAIGN_SECONDS + 30,
        metadata={
            "task_run_id": run_id,
            "native_campaign": {
                "schema": NATIVE_SPEC_SCHEMA,
                "source_root": ".",
                "source_files": source_files,
                "include_dirs": ["libarchive"],
                "defines": {},
                "compiler_flags": [],
                "harness": {
                    "dir": "harness",
                    "files": ["7z_fuzzer.c"],
                    "entry": "7z_fuzzer.c",
                    "entry_functions": [
                        {
                            "name": "LLVMFuzzerTestOneInput",
                            "signature": (
                                "int LLVMFuzzerTestOneInput("
                                "const uint8_t *data, size_t size)"
                            ),
                            "returns_void": False,
                        }
                    ],
                },
                "binary_name": "7z_fuzzer.exe",
                "mode": "time_bounded",
                "max_total_time_s": CAMPAIGN_SECONDS,
                "seed": 1,
                "workers": 1,
                "max_len": MAX_LEN,
                "format": "7z",
                "seed_corpus": [str(path) for path in seeds],
                "config_header": "sealed",
            },
        },
    )


def _settings() -> Settings:
    return Settings().model_copy(
        update={"native_run_root": str(REPO_ROOT / "artifacts" / "native_fuzz")}
    )


def test_real_toolchain_chain(tmp_path):
    assert SOURCE_ROOT.is_dir(), f"missing libarchive sources: {SOURCE_ROOT}"
    staging = _stage_target(tmp_path)
    run_id = uuid4().hex[:20]

    _application_code_tree_hash.cache_clear()
    before_hash = _application_code_tree_hash()
    before_tree = _manifest()
    started = time.monotonic()
    result = asyncio.run(
        NativeCampaignEngine(_settings()).run(_request(staging, run_id))
    )
    elapsed = time.monotonic() - started
    after_tree = _manifest()
    _application_code_tree_hash.cache_clear()
    after_hash = _application_code_tree_hash()

    run_root = REPO_ROOT / "artifacts" / "native_fuzz" / run_id
    metadata = result.metadata

    # --- 1. chain reached the campaign (not a refusal) -------------------
    assert result.executed is True, metadata
    assert metadata["failed"] is False, metadata

    # --- 2. source snapshot exists under the run root --------------------
    assert (run_root / "src" / "libarchive").is_dir()
    assert (run_root / "harness" / "7z_fuzzer.c").is_file()
    assert (run_root / "config" / "libarchive_3_9_windows_msvc.h").is_file()

    # --- 3. build really produced an instrumented binary -----------------
    binary = run_root / "build" / "bin" / "7z_fuzzer.exe"
    assert binary.is_file(), metadata.get("build_binary_sha256")
    assert metadata["compiled_units"] >= 100
    assert metadata["build_binary_sha256"] == _sha256(binary)
    assert (run_root / "build" / "build.log").is_file()

    # --- 4. gate evaluated with a clean harness --------------------------
    gate = metadata["gate"]
    assert gate["type_origin"] == "clean"
    assert gate["validity"] == "valid"
    assert gate["smoke"] == "smoke_ok"

    # --- 5. campaign statistics complete ---------------------------------
    assert metadata["stats_complete"] is True
    assert metadata["executions"] > 0
    assert metadata["coverage"] >= 0
    assert metadata["execs_per_sec"] > 0
    assert (run_root / "logs" / "smoke.log").is_file()
    assert (run_root / "logs" / "campaign.log").is_file()

    # --- 6. Evidence + identity persisted --------------------------------
    types = {item.evidence_type.value for item in result.evidence}
    assert {"tool_result", "runtime_trace", "coverage"} <= types
    identity_path = run_root / "native_run_identity.json"
    assert identity_path.is_file()
    identity = json.loads(identity_path.read_text(encoding="utf-8"))
    assert identity["run_id"] == run_id
    assert identity["campaign"]["mode"] == "time_bounded"
    assert identity["result"]["stats_complete"] is True
    assert "metrics_incomplete" not in identity["limitations"]
    assert metadata["checkpoint_identity"], "checkpoint identity must be recorded"

    # --- 7. crash is optional; the candidate/replay chain must agree -----
    crash_records = [
        item for item in result.evidence
        if item.evidence_type.value == "crash_log"
    ]
    if metadata["observed_crashes"] == 1:
        assert metadata["crash_candidates"], "observed crash needs a candidate"
        assert gate["candidates_allowed"] is True, gate
        assert len(crash_records) == 1
        replay_context = crash_records[0].data["replay_context"]
        for key in (
            "vuln_sources",
            "harness_dir",
            "harness_files_sha256",
            "input_path",
            "input_sha256",
            "binary_sha256",
            "build_id",
            "source_snapshot_id",
            "harness_validity",
        ):
            assert replay_context.get(key), (key, replay_context)
        assert Path(replay_context["input_path"]).is_file()
        candidate = metadata["crash_candidates"][0]
        assert candidate["metadata"]["replay_context"] == replay_context
        assert "project_replay" not in candidate["metadata"]
    else:
        assert metadata["crash_candidates"] == []
        assert crash_records == []

    # --- 8. products never move the application code tree hash -----------
    changed = sorted(
        path
        for path in set(before_tree) | set(after_tree)
        if before_tree.get(path) != after_tree.get(path)
    )
    if before_hash == after_hash:
        assert changed == [], changed
    else:
        # The only permitted drift is a concurrent writer outside the code
        # tree (this session does not own docs/). Code paths must stay fixed.
        assert changed, "code_tree_hash changed without any changed file"
        assert not any(
            path.startswith(("src/", "tests/")) for path in changed
        ), f"native run changed code files: {changed}"

    # Diagnostics for the operator reading the opt-in run.
    print(
        "\n[native-e2e] run_root=%s\n"
        "[native-e2e] elapsed=%.1fs execs=%s cov=%s exec/s=%s crashes=%s\n"
        "[native-e2e] code_tree_hash before=%s after=%s drift=%s"
        % (
            run_root,
            elapsed,
            metadata["executions"],
            metadata["coverage"],
            metadata["execs_per_sec"],
            metadata["observed_crashes"],
            before_hash,
            after_hash,
            changed,
        )
    )
