"""Mechanism-level ablation attribution for the discovery stages (4.1 / D-2).

Runs the real ``AutomationDiscoveryEngine`` through six arms on **one** fixed
target with **one** fixed budget:

    all_on
    all_on - reachability
    all_on - taint
    all_on - pre_execution_hypotheses
    all_on - seed_corpus
    all_on - direction_triage

Every arm is the same pipeline with exactly one stage switched off through the
production ``--ablate`` path (``metadata["ablated_stages"]``), so a difference
between two arms can only come from that stage's decision, never from a
different code path.

Two modes:

``offline``
    Deterministic in-process runner (no Docker, no model, no network). The
    runner answers the container shell protocol with fixed stats, so execution
    *volume* fields (executions / coverage / features) are pinned by the fixture
    and carry no mechanism signal. What **is** real in this mode: the stage
    payloads, the stage statuses, and every decision the production pipeline
    makes from them. Rows therefore differ only where the pipeline itself
    differs, and the report says so instead of pretending a delta.

``docker``
    The production ``SubprocessDockerRunner`` against the locally present image
    (default ``research-base:m1``): a real build and a real libFuzzer run on the
    same generated C fixture. This is where execution/cov/crash deltas become
    observable. It is n=1 per arm with a fixed seed, so a delta is a *reported
    observation*, never a significance claim.

Usage (offline, the reproducible default):

    python -m experiments.run_discovery_stage_ablation
    python -m experiments.run_discovery_stage_ablation --mode docker --image research-base:m1

Outputs ``results.json`` and ``summary.md`` under ``--out``.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import platform
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.automation.episode_runner import ExecResult
from vulnagent.automation.stages.ablation import ABLATABLE_STAGES
from vulnagent.contracts import FuzzRequest
from vulnagent.fuzz.mock import MockFuzzEngine

LOGGER = logging.getLogger("experiments.discovery_stage_ablation")

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = REPO_ROOT / "artifacts" / "ablation_table_2026-12"
CONTRACT = "discovery-stage-ablation/1"

#: Order matters: ``all_on`` is the reference arm every delta is taken against.
ARMS: tuple[tuple[str, str | None], ...] = (
    ("all_on", None),
    ("no_reachability", "reachability"),
    ("no_taint", "taint"),
    ("no_pre_execution_hypotheses", "pre_execution_hypotheses"),
    ("no_seed_corpus", "seed_corpus"),
    ("no_direction_triage", "direction_triage"),
)

#: Numeric fields compared against ``all_on`` (timing is reported separately).
DELTA_FIELDS = (
    "executed", "crashes", "candidates", "rounds", "round_executions",
    "round_coverage", "round_features", "model_calls",
)

#: Fields a mechanism is supposed to move. Everything else that can differ
#: between two 15s fuzz rounds (how many inputs a fixed wall clock allowed) is
#: throughput, and a throughput-only difference at identical coverage proves
#: nothing about the mechanism.
OUTCOME_FIELDS = frozenset({
    "executed", "crashes", "candidates", "round_coverage", "round_features",
})

#: Keys that carry per-run identity rather than a decision fact; comparing them
#: across arms only shows that two runs are two runs. Suffix based on purpose:
#: a bare ``path``/``*_path`` is identity, while ``path_count`` is a decision.
_VOLATILE_SUFFIXES = (
    "_id", "_digest", "_sha256", "_sha", "_path", "_snapshot", "_artifact",
    "_identity", "_ref", "_refs",
)
_VOLATILE_EXACT = frozenset({
    "id", "path", "digest", "sha256", "sha", "artifact", "identity", "snapshot",
    "run_id",
})


# --------------------------------------------------------------------------
# Fixture: a tiny C target with one reachable call chain and one real sink
# --------------------------------------------------------------------------

FIXTURE_FILES: dict[str, str] = {
    "CMakeLists.txt": (
        "cmake_minimum_required(VERSION 3.16)\n"
        "project(libx C)\n"
        "add_library(libx STATIC src/libx.c)\n"
        "target_include_directories(libx PUBLIC include)\n"
    ),
    "include/libx.h": (
        "#ifndef LIBX_H\n#define LIBX_H\n"
        "#include <stddef.h>\n#include <stdint.h>\n"
        "typedef struct x_ctx x_ctx;\n"
        "x_ctx *x_open(const uint8_t *data, size_t size);\n"
        "int x_parse(x_ctx *ctx, const uint8_t *data, size_t len);\n"
        "#endif\n"
    ),
    "src/libx.c": (
        "#include <stdlib.h>\n#include <string.h>\n#include \"libx.h\"\n"
        "struct x_ctx { uint8_t buf[64]; };\n"
        "int x_parse(x_ctx *ctx, const uint8_t *data, size_t len) {\n"
        "    if (len > 4096) return -1;\n"
        "    memcpy(ctx->buf, data, len);\n"
        "    return (int)ctx->buf[0];\n"
        "}\n"
        "x_ctx *x_open(const uint8_t *data, size_t size) {\n"
        "    x_ctx *ctx = (x_ctx *)calloc(1, sizeof(x_ctx));\n"
        "    if (ctx == NULL) return NULL;\n"
        "    if (size >= 8) x_parse(ctx, data, size);\n"
        "    return ctx;\n"
        "}\n"
    ),
}


def write_fixture(root: Path, files: dict[str, str] | None = None) -> Path:
    """Materialise the deterministic C target under ``root`` and return it."""
    root = Path(root)
    for rel, text in (files or FIXTURE_FILES).items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def fixture_digest(files: dict[str, str] | None = None) -> str:
    payload = "\n".join(
        f"{name}\0{text}" for name, text in sorted((files or FIXTURE_FILES).items())
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------
# Deterministic in-process runner (offline mode)
# --------------------------------------------------------------------------

CLEAN_LOG = (
    "DONE cov: 20 ft: 60 exec/s: 205\n"
    "stat::number_of_executed_units: 12345\n"
    "stat::new_units_added: 3\n"
)

CRASH_LOG = (
    "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n"
    "#0 0x41b2c0 in x_parse /workspace/src/libx.c:6:5\n"
    "#1 0x41a000 in x_open /workspace/src/libx.c:12:5\n"
    "SUMMARY: AddressSanitizer: heap-buffer-overflow libx.c:6\n"
)


class ScriptedRunner:
    """Answers the container shell protocol deterministically.

    Deliberately independent of ``tests/``: the experiment must be runnable
    from a clean checkout without importing test helpers.
    """

    def __init__(self, workspace: Path, *,
                 crashes_per_round: dict[int, list[str]] | None = None,
                 clean_log: str = CLEAN_LOG,
                 crash_log: str = CRASH_LOG,
                 cov_blob: str | None = None) -> None:
        self.ws = Path(workspace)
        self.crashes_per_round = crashes_per_round or {}
        self.clean_log = clean_log
        self.crash_log = crash_log
        self.cov_blob = cov_blob
        self.visible_crashes: set[str] = set()
        self.commands: list[str] = []

    def checkpoint_identity(self) -> dict[str, object]:
        return {
            "adapter": "discovery-stage-ablation-scripted-runner/1",
            "workspace": str(self.ws.resolve()),
            "image": "scripted-offline",
        }

    def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
        self.commands.append(inner_cmd)

        if inner_cmd == "sh /workspace/harness/build.sh":
            return ExecResult(0, "BUILD_OK\n", "")
        if inner_cmd.startswith("test -x ") or inner_cmd.startswith("test -s "):
            return ExecResult(0, "", "")
        if "-runs=1" in inner_cmd and "/workspace/build/" in inner_cmd:
            return ExecResult(0, self.clean_log, "")
        if "llvm-cov" in inner_cmd or "cov_sets" in inner_cmd:
            return ExecResult(0, self.cov_blob or '{"status":"unavailable"}', "")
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

        match = re.search(r"round_(\d+)", inner_cmd)
        if match and "LLVMFuzzerTestOneInput" not in inner_cmd:
            index = int(match.group(1))
            (self.ws / "rounds").mkdir(parents=True, exist_ok=True)
            crashes = self.crashes_per_round.get(index, [])
            if crashes:
                (self.ws / "crashes").mkdir(parents=True, exist_ok=True)
                for name in crashes:
                    (self.ws / "crashes" / name).write_bytes(b"\x00\x29\x16")
                (self.ws / "rounds" / f"round_{index}.log").write_text(
                    self.crash_log, encoding="utf-8")
                self.visible_crashes.update(crashes)
                return ExecResult(0, f"round_{index}_exit=77\n", "")
            (self.ws / "rounds" / f"round_{index}.log").write_text(
                self.clean_log, encoding="utf-8")
            return ExecResult(0, f"round_{index}_exit=0\n", "")

        match = re.search(r"> /workspace/rounds/chunk_(\d+)\.log", inner_cmd)
        if match:
            index = int(match.group(1))
            (self.ws / "rounds").mkdir(parents=True, exist_ok=True)
            (self.ws / "rounds" / f"chunk_{index}.log").write_text(
                self.clean_log, encoding="utf-8")
            return ExecResult(0, f"chunk_{index}_exit=0\n", "")

        return ExecResult(0, "", "")

    def list_crash_files(self, timeout_s: float = 60) -> list[str]:
        return sorted(self.visible_crashes)

    def read_file(self, path: str, timeout_s: float = 60) -> str:
        target = self.ws / "rounds" / Path(path).name
        return target.read_text(encoding="utf-8") if target.is_file() else ""


# --------------------------------------------------------------------------
# Stage wall-time attribution (publish-boundary interval, no production edit)
# --------------------------------------------------------------------------

@dataclass
class PublishClock:
    """Records ``DiscoveryContext.publish`` boundaries for one arm.

    ``publish`` is called once per stage at the end of that stage's work, so the
    interval between two boundaries is that stage's wall cost (plus its own
    pre-work, minus post-publish teardown). Nothing in production is modified:
    the class method is wrapped for the duration of the arm and restored.

    It also keeps the real ``StageArtifact`` status for the stages that publish
    one, which is *not* the same thing as the payload's own ``status`` key.
    """

    marks: list[tuple[str, float]] = field(default_factory=list)
    artifacts: dict[str, dict[str, Any]] = field(default_factory=dict)

    def reset(self) -> None:
        self.marks.clear()
        self.artifacts.clear()

    def attribution(self) -> dict[str, float]:
        """stage -> wall seconds, from consecutive publish boundaries."""
        out: dict[str, float] = {}
        previous = None
        for name, at in self.marks:
            if previous is not None:
                out[name] = round(max(0.0, at - previous), 4)
            previous = at
        return out


class _PublishProbe:
    """Context manager that wraps ``DiscoveryContext.publish`` while active."""

    def __init__(self, clock: PublishClock) -> None:
        self.clock = clock
        self._original: Callable[..., Any] | None = None

    def __enter__(self) -> "_PublishProbe":
        from vulnagent.automation.stages.context import DiscoveryContext

        self._original = DiscoveryContext.publish
        clock = self.clock
        original = self._original

        def publish(context, stage_name, payload, **kwargs):  # type: ignore[no-untyped-def]
            clock.marks.append((str(stage_name), time.perf_counter()))
            artifact = original(context, stage_name, payload, **kwargs)
            clock.artifacts[str(stage_name)] = {
                "status": getattr(artifact, "status", None),
                "elapsed_seconds": round(
                    float(getattr(artifact, "elapsed_seconds", 0.0) or 0.0), 6),
            }
            return artifact

        DiscoveryContext.publish = publish  # type: ignore[method-assign]
        return self

    def __exit__(self, *exc_info: object) -> None:
        from vulnagent.automation.stages.context import DiscoveryContext

        if self._original is not None:
            DiscoveryContext.publish = self._original  # type: ignore[method-assign]


# --------------------------------------------------------------------------
# Metrics extraction
# --------------------------------------------------------------------------

def _stage_payloads(result: Any) -> dict[str, Any]:
    stages = (result.metadata or {}).get("stages") or {}
    return {str(k): v for k, v in stages.items()}


def _payload_digests(stages: dict[str, Any]) -> dict[str, str]:
    return {
        name: hashlib.sha256(
            json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()[:16]
        for name, payload in stages.items()
    }


def _episode_totals(stages: dict[str, Any]) -> dict[str, Any]:
    episodes = stages.get("episodes") or {}
    rounds = episodes.get("rounds") if isinstance(episodes, dict) else None
    rounds = rounds or []
    executions = [r.get("executed") for r in rounds]
    coverages = [r.get("cov") for r in rounds]
    features = [r.get("ft") for r in rounds]
    return {
        "rounds": len(rounds),
        "round_executions": sum(v for v in executions if isinstance(v, int)),
        "round_coverage": max((v for v in coverages if isinstance(v, int)), default=None),
        "round_features": max((v for v in features if isinstance(v, int)), default=None),
    }


def _model_calls(result: Any) -> int:
    calls = sum(
        1 for item in (result.evidence or [])
        if (item.data or {}).get("stage") == "model_call"
    )
    sealed = ((_stage_payloads(result).get("campaign_final") or {}).get("model_call_count"))
    return max(calls, int(sealed or 0))


def _stage_status(stages: dict[str, Any], name: str) -> str:
    payload = stages.get(name)
    if payload is None:
        return "not_published"
    if isinstance(payload, dict):
        status = payload.get("status")
        if status:
            return str(status)
        if payload.get("ablated_by_request") is True:
            return "ablated"
        return "published"
    return "published"


def _is_volatile_key(key: str) -> bool:
    low = key.lower()
    if low in _VOLATILE_EXACT:
        return True
    return any(low.endswith(suffix) or f"{suffix}_" in low
               for suffix in _VOLATILE_SUFFIXES)


def stage_facts(payload: Any) -> dict[str, Any]:
    """Scalar decision facts of one stage payload, identity keys removed."""
    if not isinstance(payload, dict):
        return {}
    facts: dict[str, Any] = {}
    for key, value in payload.items():
        if _is_volatile_key(key):
            continue
        if isinstance(value, bool) or isinstance(value, (int, float)):
            facts[key] = value
        elif isinstance(value, str) and len(value) <= 120:
            facts[key] = value
        elif isinstance(value, (list, tuple)) and len(value) <= 8 and all(
            isinstance(item, (str, int, float, bool)) for item in value
        ):
            facts[key] = list(value)
    return facts


def facts_view(stages: dict[str, Any], names: Iterable[str]) -> dict[str, Any]:
    return {
        name: {"status": _stage_status(stages, name), **stage_facts(stages.get(name))}
        for name in names
    }


def workspace_facts(artifact_directory: str | None) -> dict[str, Any]:
    """What the stage left behind on disk, for the arms where that differs.

    Corpus inventory is the one mechanism outcome the scripted runner cannot
    fabricate: it is written by the pipeline, not answered by the shell stub.
    """
    if not artifact_directory:
        return {}
    root = Path(artifact_directory)
    workspace = root / "workspace"
    if not workspace.is_dir():
        return {}
    corpus = workspace / "corpus"
    crashes = workspace / "crashes"
    rounds = workspace / "rounds"
    return {
        "corpus_files": (
            sum(1 for path in corpus.rglob("*") if path.is_file())
            if corpus.is_dir() else None
        ),
        "seed_files": (
            sum(1 for path in corpus.glob("seed-*") if path.is_file())
            if corpus.is_dir() else None
        ),
        "crash_files": (
            sum(1 for path in crashes.glob("*") if path.is_file())
            if crashes.is_dir() else None
        ),
        "round_logs": (
            sum(1 for path in rounds.glob("*.log") if path.is_file())
            if rounds.is_dir() else None
        ),
    }


def evidence_stage_seconds(result: Any) -> dict[str, float]:
    """Per-stage wall interval from consecutive *evidence* records.

    Every stage records Evidence when it finishes, so the gap between one
    stage's last record and the next stage's last record is that stage's wall
    cost. Derived from production records only -- nothing is instrumented.
    """
    latest: dict[str, Any] = {}
    for item in result.evidence or []:
        stage = str((item.data or {}).get("stage") or "")
        stamp = getattr(item, "created_at", None)
        if not stage or stamp is None:
            continue
        if stage not in latest or stamp > latest[stage]:
            latest[stage] = stamp
    out: dict[str, float] = {}
    previous = None
    for stage, stamp in sorted(latest.items(), key=lambda pair: pair[1]):
        if previous is not None:
            out[stage] = round((stamp - previous).total_seconds(), 4)
        previous = stamp
    return out


def arm_metrics(
    result: Any,
    *,
    arm: str,
    ablated: str | None,
    wall_seconds: float,
    stage_elapsed: dict[str, float] | None = None,
    stage_artifacts: dict[str, dict[str, Any]] | None = None,
    mode: str = "offline",
) -> dict[str, Any]:
    """Structured row for one arm. Only observed values, no inference."""
    stages = _stage_payloads(result)
    episodes = _episode_totals(stages)
    row = {
        "arm": arm,
        "ablated_stage": ablated,
        "mode": mode,
        "failed": bool((result.metadata or {}).get("failed")),
        "reason": (result.metadata or {}).get("reason"),
        "executed": bool(result.executed),
        "crashes": int(result.crashes or 0),
        "coverage": result.coverage,
        "candidates": len((result.metadata or {}).get("crash_candidates") or []),
        "model_calls": _model_calls(result),
        "wall_seconds": round(wall_seconds, 3),
        **episodes,
        "stage_status": {
            name: _stage_status(stages, name) for name in sorted(stages)
        },
        "ablatable_status": {
            name: _stage_status(stages, name) for name in sorted(ABLATABLE_STAGES)
        },
        "facts": facts_view(stages, ABLATABLE_STAGES),
        "workspace_facts": workspace_facts((result.metadata or {}).get("artifact_directory")),
        "stage_elapsed_seconds": evidence_stage_seconds(result),
        #: Stages that publish through ``DiscoveryContext`` and therefore have a
        #: real StageArtifact status; the rest only expose their payload status.
        "stage_artifact_status": dict(sorted((stage_artifacts or {}).items())),
        "publish_interval_seconds": dict(sorted((stage_elapsed or {}).items())),
        "stage_payload_digests": _payload_digests(stages),
        "artifact_directory": (result.metadata or {}).get("artifact_directory"),
    }
    return row


def facts_delta(baseline: dict[str, Any], row: dict[str, Any]) -> list[dict[str, Any]]:
    """Decision facts that moved, as ``stage/key/before/after`` rows."""
    changes: list[dict[str, Any]] = []
    base_facts = baseline.get("facts") or {}
    row_facts = row.get("facts") or {}
    for stage in sorted(set(base_facts) | set(row_facts)):
        before = base_facts.get(stage) or {}
        after = row_facts.get(stage) or {}
        for key in sorted(set(before) | set(after)):
            if before.get(key) != after.get(key):
                changes.append({
                    "stage": stage,
                    "key": key,
                    "before": before.get(key),
                    "after": after.get(key),
                })
    return changes


def workspace_delta(baseline: dict[str, Any], row: dict[str, Any]) -> list[dict[str, Any]]:
    """Workspace inventory differences against ``all_on``."""
    before = baseline.get("workspace_facts") or {}
    after = row.get("workspace_facts") or {}
    changes = []
    for key in sorted(set(before) | set(after)):
        if before.get(key) != after.get(key):
            changes.append({"key": key, "before": before.get(key), "after": after.get(key)})
    return changes


def delta_row(baseline: dict[str, Any], row: dict[str, Any]) -> dict[str, Any]:
    """Difference against ``all_on``: numeric fields, facts, wall time."""
    numeric: dict[str, Any] = {}
    for name in DELTA_FIELDS:
        before, after = baseline.get(name), row.get(name)
        if isinstance(before, bool) or isinstance(after, bool):
            numeric[name] = None if before == after else int(bool(after)) - int(bool(before))
        elif isinstance(before, (int, float)) and isinstance(after, (int, float)):
            numeric[name] = round(after - before, 4)
        else:
            numeric[name] = None

    timing = {
        "total": round(float(row.get("wall_seconds") or 0.0)
                       - float(baseline.get("wall_seconds") or 0.0), 4),
        "per_stage": {},
    }
    base_timing = baseline.get("stage_elapsed_seconds") or {}
    for name, seconds in (row.get("stage_elapsed_seconds") or {}).items():
        if name in base_timing:
            timing["per_stage"][name] = round(
                float(seconds) - float(base_timing[name]), 4)

    return {
        "numeric": numeric,
        "facts_changed": facts_delta(baseline, row),
        "workspace_changed": workspace_delta(baseline, row),
        "timing": timing,
    }


def classify_marginal(
    baseline: dict[str, Any],
    row: dict[str, Any],
    delta: dict[str, Any],
    *,
    mode: str,
) -> dict[str, Any]:
    """Honest label for one arm; an unmeasured arm is never reported as zero."""
    stage = row.get("ablated_stage")
    if row.get("failed"):
        return {"label": "run_failed", "detail": row.get("reason"),
                "measured": False, "facts_changed": []}

    base_status = (baseline.get("ablatable_status") or {}).get(stage or "", "not_published")
    status = (row.get("ablatable_status") or {}).get(stage or "", "not_published")
    if base_status == "not_published":
        return {
            "label": "not_exercised_on_target",
            "detail": (
                f"stage {stage!r} is never published for this target (all_on: "
                "not_published), so switching it off cannot change anything here; "
                "its marginal effect is unmeasured, not zero"
            ),
            "measured": False,
            "facts_changed": [],
        }
    if status != "ablated":
        return {
            "label": "ablation_not_applied",
            "detail": f"stage {stage!r} reports status {status!r}",
            "measured": False,
            "facts_changed": [],
        }

    changed = delta.get("facts_changed") or []
    downstream = [item for item in changed if item["stage"] != stage]
    own = [item for item in changed if item["stage"] == stage]
    own_text = ", ".join(
        f"{item['key']} {item['before']!r}->{item['after']!r}" for item in own
    )
    if downstream:
        detail = "; ".join(
            f"{item['stage']}.{item['key']} {item['before']!r}->{item['after']!r}"
            for item in downstream
        )
        return {
            "label": "downstream_facts_changed",
            "detail": f"ablating {stage} also moved: {detail}"
                      + (f" (own: {own_text})" if own_text else ""),
            "measured": True,
            "facts_changed": changed,
        }

    numeric = delta.get("numeric") or {}
    moved = {name: value for name, value in numeric.items() if value not in (None, 0)}
    workspace_changes = delta.get("workspace_changed") or []
    if workspace_changes:
        detail = ", ".join(
            f"{item['key']} {item['before']!r}->{item['after']!r}"
            for item in workspace_changes
        )
        return {
            "label": "outcome_delta_observed",
            "detail": f"on-disk outcome moved: {detail}"
                      + (f"; metrics: {', '.join(f'{k}={v:+g}' for k, v in sorted(moved.items()))}"
                         if moved else "; outcome metrics unchanged"),
            "measured": True,
            "facts_changed": changed,
        }
    if mode == "offline":
        if moved:
            return {
                "label": "structural_delta",
                "detail": f"changed: {', '.join(f'{k}={v:+g}' for k, v in sorted(moved.items()))}",
                "measured": False,
                "facts_changed": changed,
            }
        return {
            "label": "labelling_only",
            "detail": (
                f"only the ablated stage's own facts moved ({own_text or 'status only'}); "
                "execution volume is pinned by the scripted runner, so no gain is "
                "measurable in this mode"
            ),
            "measured": False,
            "facts_changed": changed,
        }

    if moved:
        outcome_moved = {name: value for name, value in moved.items()
                         if name in OUTCOME_FIELDS}
        if not outcome_moved:
            return {
                "label": "throughput_noise_only",
                "detail": (
                    "only throughput moved ("
                    + ", ".join(f"{k}={v:+g}" for k, v in sorted(moved.items()))
                    + "); coverage/features/crashes/candidates are identical, so this "
                    "is how many inputs one 15s round allowed, not a mechanism effect"
                ),
                "measured": True,
                "facts_changed": changed,
            }
        return {
            "label": "marginal_delta_observed",
            "detail": f"changed: {', '.join(f'{k}={v:+g}' for k, v in sorted(moved.items()))}",
            "measured": True,
            "facts_changed": changed,
        }
    per_stage = (delta.get("timing") or {}).get("per_stage") or {}
    negative = sorted(name for name, value in per_stage.items() if value < 0)
    if negative:
        return {
            "label": "negative_time_only",
            "detail": "no outcome metric moved; faster stage wall time in: "
                      f"{', '.join(negative)} (n=1 noise)",
            "measured": True,
            "facts_changed": changed,
        }
    return {
        "label": "zero_gain_observed",
        "detail": "no outcome metric and no downstream fact moved",
        "measured": True,
        "facts_changed": changed,
    }


# --------------------------------------------------------------------------
# One arm
# --------------------------------------------------------------------------

def build_target_metadata(*, ablated: Iterable[str], image: str,
                          round_seconds: int, budget_seconds: int,
                          seed: int | None = None) -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "analysis_mode": "research",
        "execute": True,
        "local_authorized": True,
        "dynamic_validation": True,
        "generate_harness": True,
        "rounds": [round_seconds],
        "image": image,
        "time_budget_seconds": budget_seconds,
    }
    if seed is not None:
        metadata["research_random_seed"] = int(seed)
    stages = tuple(ablated)
    if stages:
        metadata["ablated_stages"] = list(stages)
    return metadata


def run_arm(
    *,
    arm: str,
    ablated: str | None,
    mode: str,
    target: Path,
    workspace_root: Path,
    image: str,
    round_seconds: int,
    budget_seconds: int,
    runner_factory: Callable[[Path, str], Any] | None,
    seed: int | None = None,
) -> dict[str, Any]:
    """Execute one arm and return its metrics row (never raises on run failure)."""
    clock = PublishClock()
    engine = AutomationDiscoveryEngine(
        workspace_root=workspace_root,
        fallback=MockFuzzEngine(),
        llm=None,
        runner_factory=runner_factory,
    )
    request = FuzzRequest(
        task_id=f"ablate-{arm}",
        target_id="libx-ablation",
        target_path=str(target),
        authorized=True,
        time_budget_seconds=budget_seconds,
        metadata=build_target_metadata(
            ablated=(ablated,) if ablated else (),
            image=image,
            round_seconds=round_seconds,
            budget_seconds=budget_seconds,
            seed=seed,
        ),
    )
    started = time.perf_counter()
    failure: str | None = None
    result = None
    loop = asyncio.new_event_loop()
    try:
        with _PublishProbe(clock):
            result = loop.run_until_complete(engine.run(request))
    except Exception as exc:  # noqa: BLE001 - an arm failure is data, not a crash
        failure = f"{type(exc).__name__}: {exc}"
        LOGGER.warning("arm %s failed: %s", arm, failure)
    finally:
        loop.close()
    wall = time.perf_counter() - started

    if result is None:
        return {
            "arm": arm,
            "ablated_stage": ablated,
            "mode": mode,
            "failed": True,
            "reason": failure,
            "executed": False,
            "crashes": 0,
            "coverage": None,
            "candidates": 0,
            "model_calls": 0,
            "wall_seconds": round(wall, 3),
            "rounds": 0,
            "round_executions": 0,
            "round_coverage": None,
            "round_features": None,
            "stage_status": {},
            "ablatable_status": {},
            "facts": {},
            "workspace_facts": {},
            "stage_artifact_status": {},
            "stage_elapsed_seconds": {},
            "publish_interval_seconds": dict(sorted(clock.attribution().items())),
            "stage_payload_digests": {},
            "artifact_directory": None,
        }
    return arm_metrics(
        result, arm=arm, ablated=ablated, wall_seconds=wall,
        stage_elapsed=clock.attribution(), stage_artifacts=clock.artifacts,
        mode=mode,
    )


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------

def build_report(rows: list[dict[str, Any]], *, mode: str, image: str,
                 round_seconds: int, budget_seconds: int,
                 seed: int | None = None,
                 work_dirs_retained: bool = False,
                 arms: tuple[tuple[str, str | None], ...] = ARMS) -> dict[str, Any]:
    baseline = next((row for row in rows if row["arm"] == "all_on"), None)
    if baseline is None:
        raise ValueError("all_on arm missing: deltas are undefined")
    table = []
    for row in rows:
        if row["arm"] == "all_on":
            table.append({**row, "delta_vs_all_on": None,
                          "verdict": {"label": "baseline", "detail": "", "measured": True}})
            continue
        delta = delta_row(baseline, row)
        table.append({
            **row,
            "delta_vs_all_on": delta,
            "verdict": classify_marginal(baseline, row, delta, mode=mode),
        })
    return {
        "experiment": "discovery_stage_ablation",
        "contract": CONTRACT,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mode": mode,
        "image": image if mode == "docker" else None,
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "repo_root": str(REPO_ROOT),
        },
        "fixture": {
            "name": "libx-callmemcpy",
            "files": sorted(FIXTURE_FILES),
            "digest": fixture_digest(),
            "note": (
                "x_open -> x_parse -> memcpy(ctx->buf[64]) gives the pipeline one "
                "reachable call chain and one memory sink; it is a synthetic local "
                "test target, not a CVE reproduction"
            ),
        },
        "budget": {
            "round_seconds": round_seconds,
            "budget_seconds": budget_seconds,
            "rounds": 1,
            "model": None,
            "research_random_seed": seed,
            "runs_per_arm": 1,
            "work_dirs_retained": bool(work_dirs_retained),
        },
        "arms": [arm for arm, _ in arms],
        "table": table,
        "honesty": honesty_notes(mode, work_dirs_retained),
    }


def honesty_notes(mode: str, work_dirs_retained: bool = False) -> list[str]:
    notes = [
        "n=1 per arm, fixed seed, one target: every delta is a reported observation, "
        "not a significance claim.",
        "Only marginal differences actually observed are reported; no field is "
        "interpolated or back-filled.",
        "stage_elapsed_seconds is the evidence-record interval (gap between one "
        "stage's last Evidence record and the next); stage_artifact_status is the "
        "real StageArtifact status, available only for stages that publish one.",
    ]
    if not work_dirs_retained:
        notes.append(
            "Per-arm work directories were pruned after the run, so every "
            "artifact_directory value is historical and no longer resolvable on disk; "
            "re-run with --keep-workspaces to keep them."
        )
    if mode == "offline":
        notes.extend([
            "The offline runner answers the container protocol with constant stats, so "
            "executed/crashes/candidates/round_executions/round_coverage/round_features "
            "are pinned by the fixture and cannot show mechanism gain.",
            "What the offline rows do establish: which stage payloads and statuses move "
            "when a mechanism is switched off, and that the run still completes.",
            "pre_execution_hypotheses and direction_triage are model/target gated; "
            "without a model and a focused archive target their marginal effect is "
            "unmeasured here, not zero.",
        ])
    else:
        notes.append(
            "Docker mode runs the production SubprocessDockerRunner on the generated "
            "fixture; wall-time deltas of a single 15s round are noise-dominated and "
            "are labelled as such."
        )
        notes.append(
            "A difference confined to round_executions at identical coverage/features/"
            "crashes is labelled throughput_noise_only: 15s of wall clock admits a "
            "varying number of inputs, which is not evidence that a mechanism helped."
        )
    return notes


def render_summary(report: dict[str, Any]) -> str:
    lines: list[str] = []
    title = "Discovery stage ablation (4.1) — mechanism attribution"
    lines.append(f"# {title}")
    lines.append("")
    lines.append(f"- mode: `{report['mode']}`"
                 + (f" / image `{report['image']}`" if report.get("image") else ""))
    lines.append(f"- fixture: `{report['fixture']['name']}` "
                 f"(digest `{report['fixture']['digest'][:16]}`)")
    lines.append(f"- budget: 1 round x {report['budget']['round_seconds']}s, "
                 f"task budget {report['budget']['budget_seconds']}s, "
                 f"runs per arm {report['budget']['runs_per_arm']}, "
                 f"seed {report['budget']['research_random_seed']}, "
                 f"work dirs {'kept' if report['budget']['work_dirs_retained'] else 'pruned'}")
    lines.append("")
    lines.append("| arm | ablated | stage status | executed | rounds | execs | cov | "
                 "crashes | cands | corpus files | models | wall (s) | Δwall | verdict |")
    lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for row in report["table"]:
        delta = row.get("delta_vs_all_on") or {}
        wall_delta = (delta.get("timing") or {}).get("total")
        verdict = row["verdict"]
        lines.append(
            "| {arm} | {abl} | {status} | {ex} | {rounds} | {execs} | {cov} | {cr} | "
            "{cand} | {corpus} | {models} | {wall} | {dwall} | {label} |".format(
                arm=row["arm"],
                abl=row.get("ablated_stage") or "—",
                status=(row.get("ablatable_status") or {}).get(
                    row.get("ablated_stage") or "", "—"),
                ex="yes" if row.get("executed") else "no",
                rounds=row.get("rounds"),
                execs=row.get("round_executions"),
                cov=row.get("round_coverage"),
                cr=row.get("crashes"),
                cand=row.get("candidates"),
                corpus=(row.get("workspace_facts") or {}).get("corpus_files"),
                models=row.get("model_calls"),
                wall=row.get("wall_seconds"),
                dwall="—" if wall_delta is None else f"{wall_delta:+g}",
                label=verdict["label"],
            )
        )
    lines.append("")
    lines.append("## Verdicts")
    for row in report["table"]:
        verdict = row["verdict"]
        if row["arm"] == "all_on":
            continue
        detail = f" — {verdict['detail']}" if verdict.get("detail") else ""
        lines.append(f"- `{row['arm']}`: **{verdict['label']}**{detail}")
    lines.append("")
    lines.append("## Decision facts that moved")
    for row in report["table"]:
        if row["arm"] == "all_on":
            continue
        delta = row.get("delta_vs_all_on") or {}
        changed = [
            item for item in (delta.get("facts_changed") or [])
            if item["before"] is not None and item["after"] is not None
        ]
        workspace = delta.get("workspace_changed") or []
        parts = [
            f"`{item['stage']}.{item['key']}` {item['before']!r} → {item['after']!r}"
            for item in changed
        ]
        parts.extend(
            f"`workspace.{item['key']}` {item['before']!r} → {item['after']!r}"
            for item in workspace
        )
        lines.append(f"- `{row['arm']}`: " + (", ".join(parts) if parts else
                                              "status only (ablated payload is a stub)"))
    lines.append("")
    lines.append("## Stage wall time (evidence-recorded interval, seconds)")
    lines.append("")
    lines.append("Only the ablatable stages plus the eight slowest stages of "
                 "`all_on` are listed; the full per-stage table is in `results.json`.")
    lines.append("")
    baseline_row = next(row for row in report["table"] if row["arm"] == "all_on")
    base_seconds = baseline_row.get("stage_elapsed_seconds") or {}
    slowest = [name for name, _ in sorted(
        base_seconds.items(), key=lambda pair: pair[1], reverse=True)[:8]]
    selected = [name for name in slowest]
    for stage in sorted(ABLATABLE_STAGES):
        if stage not in selected:
            selected.append(stage)
    lines.append("| stage | " + " | ".join(r["arm"] for r in report["table"]) + " |")
    lines.append("|---" * (len(report["table"]) + 1) + "|")
    for stage in selected:
        cells = [str((row.get("stage_elapsed_seconds") or {}).get(stage, "—"))
                 for row in report["table"]]
        lines.append(f"| {stage} | " + " | ".join(cells) + " |")
    lines.append("")
    lines.append("## Honesty notes")
    for note in report["honesty"]:
        lines.append(f"- {note}")
    lines.append("")
    lines.append(f"Reproduce: `python -m experiments.run_discovery_stage_ablation "
                 f"--mode {report['mode']}`")
    lines.append("")
    return "\n".join(lines)


def write_outputs(report: dict[str, Any], out_dir: Path) -> tuple[Path, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    results = out_dir / "results.json"
    summary = out_dir / "summary.md"
    results.write_text(
        json.dumps(report, indent=2, ensure_ascii=False, default=str) + "\n",
        encoding="utf-8",
    )
    summary.write_text(render_summary(report), encoding="utf-8")
    return results, summary


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def _docker_available(image: str) -> tuple[bool, str]:
    if shutil.which("docker") is None:
        return False, "docker CLI not found"
    try:
        info = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True, text=True, timeout=60, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"docker info failed: {exc}"
    if info.returncode != 0:
        return False, (info.stderr or info.stdout or "docker daemon not reachable").strip()
    images = subprocess.run(
        ["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
        capture_output=True, text=True, timeout=60, check=False,
    )
    if image not in (images.stdout or "").splitlines():
        return False, f"image {image!r} not present locally (no pull allowed)"
    return True, f"docker {info.stdout.strip()}"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("offline", "docker"), default="offline")
    parser.add_argument("--image", default="research-base:m1")
    parser.add_argument("--round-seconds", type=int, default=15)
    parser.add_argument("--budget-seconds", type=int, default=300)
    parser.add_argument("--seed", type=int, default=12345,
                        help="research_random_seed forwarded to every arm")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--arms", nargs="*", default=None,
                        help="subset of arm names (default: all six)")
    parser.add_argument("--keep-workspaces", action="store_true")
    parser.add_argument("--from-results", type=Path, default=None,
                        help="re-derive results/summary from a completed results.json "
                             "without executing any arm")
    return parser.parse_args(argv)


def rebuild_from_results(path: Path, out_dir: Path) -> int:
    """Re-render the table from a finished run (no execution, no new claims)."""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    rows = [
        {key: value for key, value in row.items()
         if key not in ("delta_vs_all_on", "verdict")}
        for row in payload["table"]
    ]
    budget = payload.get("budget") or {}
    report = build_report(
        rows,
        mode=payload["mode"],
        image=payload.get("image") or "",
        round_seconds=int(budget.get("round_seconds") or 0),
        budget_seconds=int(budget.get("budget_seconds") or 0),
        seed=budget.get("research_random_seed"),
        arms=tuple((row["arm"], row["ablated_stage"]) for row in rows),
        work_dirs_retained=bool(budget.get("work_dirs_retained")),
    )
    report["docker"] = payload.get("docker", {"available": payload["mode"] == "docker",
                                              "image": payload.get("image")})
    results, summary = write_outputs(report, out_dir)
    print(f"rewrote {results}")
    print(f"rewrote {summary}")
    return 0


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    args = parse_args(argv)
    if args.from_results is not None:
        return rebuild_from_results(args.from_results, args.out)
    arms = tuple((name, stage) for name, stage in ARMS
                 if args.arms is None or name in set(args.arms))
    if not any(name == "all_on" for name, _ in arms):
        print("error: arm 'all_on' is required as the reference", file=sys.stderr)
        return 2

    runner_factory = None
    image = args.image
    if args.mode == "docker":
        ok, detail = _docker_available(args.image)
        if not ok:
            print(f"error: docker mode unavailable: {detail}", file=sys.stderr)
            return 3
        LOGGER.info("docker mode: %s", detail)
    else:
        image = "scripted-offline"

    work_root = Path(args.out) / "work" / args.mode
    fixture_root = write_fixture(Path(args.out) / "fixture" / "libx")
    rows: list[dict[str, Any]] = []
    for index, (arm, stage) in enumerate(arms, start=1):
        workspace_root = work_root / arm
        if workspace_root.exists():
            shutil.rmtree(workspace_root)
        workspace_root.mkdir(parents=True, exist_ok=True)
        factory = runner_factory
        if args.mode == "offline":
            factory = lambda ws, _image: ScriptedRunner(ws)  # noqa: E731
        LOGGER.info("[%d/%d] arm %s (ablated=%s)", index, len(arms), arm, stage)
        row = run_arm(
            arm=arm, ablated=stage, mode=args.mode, target=fixture_root,
            workspace_root=workspace_root, image=image,
            round_seconds=args.round_seconds, budget_seconds=args.budget_seconds,
            runner_factory=factory, seed=args.seed,
        )
        rows.append(row)
        LOGGER.info("  -> failed=%s executed=%s rounds=%s execs=%s wall=%.1fs",
                    row["failed"], row["executed"], row["rounds"],
                    row["round_executions"], row["wall_seconds"])

    report = build_report(
        rows, mode=args.mode, image=image,
        round_seconds=args.round_seconds, budget_seconds=args.budget_seconds, arms=arms,
        seed=args.seed, work_dirs_retained=args.keep_workspaces,
    )
    report["docker"] = {"available": args.mode == "docker", "image": image}
    results, summary = write_outputs(report, args.out)
    if not args.keep_workspaces:
        shutil.rmtree(work_root, ignore_errors=True)
    print(f"wrote {results}")
    print(f"wrote {summary}")

    failed = [row["arm"] for row in rows if row["failed"]]
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())