"""Golden zero-drift guard for the ``_discover`` stage pipeline.

The 2026-12 architecture debt work moves ``build_and_smoke`` and
``fuzz_execution`` out of ``AutomationDiscoveryEngine._discover``.  Those two
blocks sit next to the task budget ledger, the longhaul checkpoint identity and
the evidence recorder, so a careless extraction can silently double-charge a
budget or reorder evidence while every behavioural test still passes.

This module pins the observable contract of a complete offline discovery run:

* the set of ``metadata["stages"]`` keys,
* the per-stage ``status`` values,
* the ordered ``(evidence_type, source, stage)`` sequence,
* the structural task-budget ledger counters and reservations (wall-clock
  observables are excluded: sub-millisecond timings are not reproducible),
* the runner ``checkpoint_identity()`` payload the ledger/checkpoint paths see.

Nothing here touches Docker, the network or a model: the container runner is a
fake, so the comparison is exact rather than tolerance-based.  Regenerate the
baseline with ``VULNAGENT_UPDATE_GOLDEN=1`` only when an intentional contract
change is being reviewed in the same commit.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

import pytest

from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.automation.episode_runner import ExecResult
from vulnagent.contracts import FuzzRequest
from vulnagent.fuzz.mock import MockFuzzEngine

BASELINE = Path(__file__).resolve().parents[1] / "golden" / "discovery_stage_snapshot.json"

CRASH_LOG = (
    "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n"
    "#0 0x41b2c0 in x_parse /workspace/src/libx.c:42:13\n"
    "#1 0x41a000 in x_open /workspace/src/libx.c:10:5\n"
    "SUMMARY: AddressSanitizer: heap-buffer-overflow libx.c:42:13\n"
)

CLEAN_LOG = (
    "DONE cov: 20 ft: 60 exec/s: 205\n"
    "stat::number_of_executed_units: 12345\n"
    "stat::new_units_added: 3\n"
)

_RUN_ID = re.compile(r"\b[0-9a-f]{20}\b")
_ISO_TS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?\+00:00")
#: Per-run identity suffix on generated coverage stages (e.g. ``coverage_ab12…``).
_STAGE_ID = re.compile(r"^(coverage)_[0-9a-f]{16}$")


def _stage_name(value: Any) -> Any:
    if isinstance(value, str):
        match = _STAGE_ID.match(value)
        if match:
            return f"{match.group(1)}_<id>"
    return value


class GoldenRunner:
    """Deterministic container runner: build, smoke, coverage and one crash."""

    def __init__(self, workspace: Path, *, crashes_per_round: dict[int, list[str]] | None = None) -> None:
        self.ws = Path(workspace)
        self.crashes_per_round = crashes_per_round or {}
        self.visible_crashes: set[str] = set()

    def checkpoint_identity(self) -> dict[str, object]:
        return {
            "adapter": "golden-fake-runner/1",
            "workspace": str(self.ws.resolve()),
            "image": "synthetic-test-image",
        }

    def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
        if inner_cmd == "sh /workspace/harness/build.sh":
            return ExecResult(0, "BUILD_OK\n", "")
        if inner_cmd.startswith(("test -x ", "test -s ")):
            return ExecResult(0, "", "")
        if "-runs=1" in inner_cmd and "/workspace/build/" in inner_cmd:
            return ExecResult(0, CLEAN_LOG, "")
        if "llvm-cov" in inner_cmd or "cov_sets" in inner_cmd:
            return ExecResult(0, '{"status":"unavailable"}', "")
        if "sha256sum" in inner_cmd:
            if "/workspace/build/" in inner_cmd:
                return ExecResult(0, f"{'a' * 64}  /workspace/build/libx_fuzzer\n", "")
            match = re.search(r"sha256sum\s+([A-Za-z0-9_.-]+)", inner_cmd)
            if match:
                crash_input = self.ws / "crashes" / match.group(1)
                if crash_input.is_file():
                    digest = hashlib.sha256(crash_input.read_bytes()).hexdigest()
                    return ExecResult(0, f"{digest}  {match.group(1)}\n", "")
            return ExecResult(0, "", "")
        if "-minimize_crash=1" in inner_cmd:
            return ExecResult(0, "minimized\n", "")

        round_match = re.search(r"round_(\d+)", inner_cmd)
        if round_match and "LLVMFuzzerTestOneInput" not in inner_cmd:
            index = int(round_match.group(1))
            (self.ws / "rounds").mkdir(parents=True, exist_ok=True)
            crashes = self.crashes_per_round.get(index, [])
            if crashes:
                (self.ws / "crashes").mkdir(parents=True, exist_ok=True)
                for name in crashes:
                    (self.ws / "crashes" / name).write_bytes(b"\x00\x29\x16")
                (self.ws / "rounds" / f"round_{index}.log").write_text(
                    CRASH_LOG, encoding="utf-8")
                self.visible_crashes.update(crashes)
                return ExecResult(0, f"round_{index}_exit=77\n", "")
            (self.ws / "rounds" / f"round_{index}.log").write_text(
                CLEAN_LOG, encoding="utf-8")
            return ExecResult(0, f"round_{index}_exit=0\n", "")

        chunk_match = re.search(r"> /workspace/rounds/chunk_(\d+)\.log", inner_cmd)
        if chunk_match:
            index = int(chunk_match.group(1))
            (self.ws / "rounds").mkdir(parents=True, exist_ok=True)
            (self.ws / "rounds" / f"chunk_{index}.log").write_text(
                CLEAN_LOG, encoding="utf-8")
            return ExecResult(0, f"chunk_{index}_exit=0\n", "")

        return ExecResult(0, "", "")

    def list_crash_files(self, timeout_s: float = 60) -> list[str]:
        return sorted(self.visible_crashes)

    def read_file(self, path: str, timeout_s: float = 60) -> str:
        candidate = self.ws / "rounds" / Path(path).name
        return candidate.read_text(encoding="utf-8") if candidate.is_file() else ""


def _target(tmp_path: Path) -> Path:
    project = tmp_path / "libx"
    (project / "include").mkdir(parents=True)
    (project / "src").mkdir()
    (project / "include" / "libx.h").write_text(
        "x_ctx *x_open(const uint8_t *d, size_t s);\n"
        "int x_parse(x_ctx *c, const uint8_t *b, size_t l);\n",
        encoding="utf-8")
    (project / "src" / "libx.c").write_text(
        "int x_parse(void *c,const void *b,int l){return 0;}\n", encoding="utf-8")
    (project / "CMakeLists.txt").write_text("project(libx C)\n", encoding="utf-8")
    return project


def _run_once(tmp_path: Path) -> tuple[Any, GoldenRunner]:
    runner_holder: list[GoldenRunner] = []

    def factory(workspace: Path, image: str) -> GoldenRunner:
        runner = GoldenRunner(workspace, crashes_per_round={1: ["crash-0"]})
        runner_holder.append(runner)
        return runner

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "golden-ws",
        fallback=MockFuzzEngine(),
        runner_factory=factory,
    )
    request = FuzzRequest(
        task_id="task-golden", target_id="libx",
        target_path=str(_target(tmp_path)), authorized=True,
        time_budget_seconds=600,
        metadata={
            "analysis_mode": "research", "execute": True, "local_authorized": True,
            "dynamic_validation": True, "generate_harness": True,
            "rounds": [10], "image": "research-base:m1", "time_budget_seconds": 600,
        },
    )
    return asyncio.run(engine.run(request)), runner_holder[0]


def _scrub(value: Any, ws: Path) -> Any:
    """Replace run-specific values so the comparison stays exact."""
    if isinstance(value, str):
        text = value.replace(str(ws), "<ws>")
        text = _RUN_ID.sub("<run>", text)
        return _ISO_TS.sub("<ts>", text)
    if isinstance(value, list):
        return [_scrub(item, ws) for item in value]
    if isinstance(value, dict):
        return {key: _scrub(item, ws) for key, item in sorted(value.items())}
    return value


#: Ledger keys carrying wall-clock observables.  They are recorded but bucketed
#: to ``"<timing>"``; every counter and reservation below stays exact.
_TIMING_KEYS = {
    "elapsed_wall_seconds", "wall_offset_seconds", "elapsed_offset_seconds",
    "wall_seconds", "snapshot_at", "stage_wall", "elapsed_before_resume_seconds",
    "spent_seconds_before_resume", "wall_seconds_before_resume", "available",
}


def _ledger_shape(ledger: dict[str, Any]) -> dict[str, Any]:
    shaped: dict[str, Any] = {}
    for key, value in sorted(ledger.items()):
        if key in _TIMING_KEYS:
            shaped[key] = "<timing>"
        elif key == "campaign" and isinstance(value, dict):
            shaped[key] = {
                inner: ("<timing>" if inner.endswith(("_seconds", "_offset_seconds")) else item)
                for inner, item in sorted(value.items())
            }
        else:
            shaped[key] = value
    return shaped


def _snapshot(result: Any, runner: GoldenRunner, ws: Path) -> dict[str, Any]:
    stages = result.metadata.get("stages", {})
    evidence = result.evidence
    return {
        "stages_keys": sorted(stages),
        "stage_status": {
            name: (payload.get("status") if isinstance(payload, dict) else type(payload).__name__)
            for name, payload in sorted(stages.items())
        },
        "evidence_sequence": [
            [item.evidence_type.value, item.source, _stage_name(item.data.get("stage"))]
            for item in evidence
        ],
        "evidence_sources": sorted({item.source for item in evidence}),
        "ledger": _ledger_shape(stages.get("campaign", {}).get("cost_ledger") or {}),
        "checkpoint_identity": _scrub(runner.checkpoint_identity(), ws),
        "failed": bool(result.metadata.get("failed")),
        "reason": _scrub(result.metadata.get("reason"), ws),
    }


def test_discover_stage_pipeline_matches_golden_snapshot(tmp_path: Path) -> None:
    result, runner = _run_once(tmp_path)
    snapshot = _snapshot(result, runner, tmp_path)

    if os.environ.get("VULNAGENT_UPDATE_GOLDEN") == "1":
        BASELINE.parent.mkdir(parents=True, exist_ok=True)
        BASELINE.write_text(
            json.dumps(snapshot, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        pytest.skip("golden baseline rewritten")

    assert BASELINE.is_file(), f"missing golden baseline: {BASELINE}"
    expected = json.loads(BASELINE.read_text(encoding="utf-8"))

    # Compare section by section so a failure names the drifted contract.
    for key in expected:
        assert snapshot[key] == expected[key], (
            f"discovery stage contract drifted: {key}\n"
            f"expected={expected[key]!r}\nactual={snapshot[key]!r}"
        )
