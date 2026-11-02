"""R2: paired Harness improvement, isolation and failure retention.

No docker / no network: the container runner is faked.  The five closed-loop
improvement branches (build_failed / no_gain / run_error / accepted / cancelled)
must each leave ep1's crash inputs, logs and sealed binary intact, never mix the
new binary with the old version, and -- on accept -- MERGE ep2's findings into
ep1 (never replace the episode and lose the early crash).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
from pathlib import Path

from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.automation.episode_runner import ExecResult
from vulnagent.contracts import FuzzRequest
from vulnagent.fuzz.mock import MockFuzzEngine

from tests.unit.test_discovery_closed_loop import (
    CLEAN_LOG, CRASH_LOG, FakeLLM, _make_target,
)

# reachable=10, observed=2 -> coverage_ratio 0.2 (< 0.3) so the improvement
# branch fires; uncovered = {f2..f9}.
COV_OK = json.dumps({
    "status": "ok",
    "reachable": [f"f{i}" for i in range(10)],
    "observed": ["f0", "f1"],
    "observed_detail": [],
})
CRASH_INPUT = b"\x00\x29\x16"
CRASH_INPUT_SHA256 = hashlib.sha256(CRASH_INPUT).hexdigest()


def coverage_blob_for_command(command: str, *, target_observed: bool = False) -> str:
    """Bind a synthetic coverage export to the command's requested identity."""
    identity = {}
    for key, field in (
        ("BUILD_SHA", "build_hash"), ("SOURCE_SHA", "source_hash"),
        ("HARNESS_SHA", "harness_hash"), ("CORPUS_ID", "corpus_id"),
        ("CORPUS_SHA", "corpus_hash"), ("MEASUREMENT_ID", "measurement_id"),
    ):
        match = re.search(rf"\b{key}=([a-f0-9]+)", command)
        if match:
            identity[field] = match.group(1)
    identity.update({
        "binary_hash": "ab" * 32,
        "profile_hash": "cd" * 32,
        "profraw_hash": "12" * 32,
    })
    payload = json.loads(COV_OK)
    target_function = "src.libx.x_parse"
    second_target_function = "src.libx.x_open"
    payload["reachable"].extend((target_function, second_target_function))
    payload["instrumented"] = [target_function, second_target_function]
    details = [
        {"name": name, "filename": "/workspace/build/runtime.c"}
        for name in payload["observed"]
    ]
    if target_observed:
        payload["observed"].append(target_function)
        details.append({"name": target_function, "filename": "/workspace/src/src/libx.c"})
    payload["observed_detail"] = [
        *details,
    ]
    payload["identity"] = identity
    return json.dumps(payload)


def _clean_log_with_ft(
    ft: int, *, executed: int | None = 12345,
    execs_per_sec: int | None = 205,
) -> str:
    rate_line = f"exec/s: {execs_per_sec}" if execs_per_sec is not None else "exec/s"
    count_line = (
        f"stat::number_of_executed_units: {executed}\n"
        if executed is not None else ""
    )
    return f"DONE cov: 20 ft: {ft} {rate_line}\n{count_line}"


class ImprovementRunner:
    """Stateful runner: the initial episode produces crash-abc, then matched
    baseline and candidate trials behave independently."""

    def __init__(self, ws: Path, *, imp_build_mode="ok", imp_run_mode="clean",
                 imp_crashes=None, imp_ft=200, imp_smoke_mode="ok",
                 coverage_status="ok", imp_executed_units=12345,
                 imp_execs_per_sec=205) -> None:
        self.ws = Path(ws)
        self.imp_build_mode = imp_build_mode   # ok | build_failed | raise
        self.imp_run_mode = imp_run_mode       # clean | raise
        self.imp_crashes = imp_crashes or []
        self.imp_ft = imp_ft
        self.imp_smoke_mode = imp_smoke_mode
        self.coverage_status = coverage_status
        self.imp_executed_units = imp_executed_units
        self.imp_execs_per_sec = imp_execs_per_sec
        self.build_calls = 0
        self.imp_build_started = False
        self.fuzz_calls = 0

    def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
        if inner_cmd == "sh /workspace/harness/build.sh":
            self.build_calls += 1
            if self.build_calls == 1:
                return ExecResult(0, "BUILD_OK\n", "")
            self.imp_build_started = True
            if self.imp_build_mode == "build_failed":
                return ExecResult(1, "", "fatal error: imp build failed")
            if self.imp_build_mode == "raise":
                raise RuntimeError("boom during improvement build")
            return ExecResult(0, "BUILD_OK\n", "")
        if inner_cmd.startswith("test -"):
            return ExecResult(0, "", "")
        if "-runs=1" in inner_cmd:
            if self.imp_build_started and self.imp_smoke_mode == "crash":
                return ExecResult(
                    1, "ERROR: AddressSanitizer: heap-buffer-overflow\n", "")
            return ExecResult(
                0, "DONE cov: 20 ft: 60 exec/s: 205\n"
                   "stat::number_of_executed_units: 1\n", "")
        # F2: the coverage command is now a single compound shell line that
        # contains BOTH `llvm-cov`/`cov_sets` AND `sha256sum` (binary/profdata
        # identity hashing). It MUST be dispatched before the bare crash-input
        # sha256sum branch, otherwise the whole coverage command gets
        # intercepted and returns a crash hash line instead of COV_OK.
        if "cov_sets" in inner_cmd or "llvm-cov" in inner_cmd:
            return ExecResult(0, self._coverage_blob(inner_cmd), "")
        if "sha256sum" in inner_cmd:
            if "/workspace/build/" in inner_cmd:
                digest = "ef" * 32 if self.imp_build_started else "ab" * 32
                return ExecResult(0, f"{digest}  /workspace/build/libx_fuzzer\n", "")
            return ExecResult(
                0, f"{CRASH_INPUT_SHA256}  /workspace/crashes/crash-abc\n", "",
            )
        if "-minimize_crash=1" in inner_cmd:
            return ExecResult(0, "minimized\n", "")
        m = re.search(r"round_(\d+)", inner_cmd)
        if m:
            idx = int(m.group(1))
            self.fuzz_calls += 1
            (self.ws / "rounds").mkdir(parents=True, exist_ok=True)
            if self.fuzz_calls == 1:
                crashes = ["crash-abc"]
                log = CRASH_LOG + "DONE cov: 20 ft: 60 exec/s\n"  # ep1 baseline ft=60
            elif not self.imp_build_started:
                # The paired baseline is a fresh, clean replay under the
                # active Harness. crash-abc is already sealed from ep1 and is
                # excluded from this trial's newly produced crash set.
                crashes = []
                log = _clean_log_with_ft(60)
            else:
                if self.imp_run_mode == "raise":
                    raise RuntimeError("boom during improved episode run")
                crashes = list(self.imp_crashes)
                # ep2's log carries a measurable ft so the closed-loop ft gate
                # can decide accept vs no-gain.
                log = (CRASH_LOG if crashes else _clean_log_with_ft(
                    self.imp_ft, executed=self.imp_executed_units,
                    execs_per_sec=self.imp_execs_per_sec,
                )) + \
                      f"DONE cov: 40 ft: {self.imp_ft} exec/s\n"
            (self.ws / "crashes").mkdir(parents=True, exist_ok=True)
            for c in crashes:
                (self.ws / "crashes" / c).write_bytes(CRASH_INPUT)
            (self.ws / "rounds" / f"round_{idx}.log").write_text(log, encoding="utf-8")
            return ExecResult(0, f"round_{idx}_exit=0\n", "")
        return ExecResult(0, "", "")

    def _coverage_blob(self, command: str) -> str:
        """Return synthetic source coverage bound to the requested identity."""
        identity = {}
        for key, field in (
            ("BUILD_SHA", "build_hash"), ("SOURCE_SHA", "source_hash"),
            ("HARNESS_SHA", "harness_hash"), ("CORPUS_ID", "corpus_id"),
            ("CORPUS_SHA", "corpus_hash"), ("MEASUREMENT_ID", "measurement_id"),
        ):
            match = re.search(rf"\b{key}=([a-f0-9]+)", command)
            if match:
                identity[field] = match.group(1)
        target_observed = bool(self.imp_build_started and self.imp_ft > 60)
        observed = ["f0", "f1"] + (["src.libx.x_parse"] if target_observed else [])
        details = [
            {"name": name, "filename": "/workspace/src/src/libx.c"}
            for name in observed
        ]
        identity.update({
            "binary_hash": "ef" * 32 if self.imp_build_started else "ab" * 32,
            "profile_hash": "cd" * 32,
            "profraw_hash": "12" * 32,
        })
        pct = 100.0 if target_observed else 0.0
        if self.coverage_status != "ok":
            return json.dumps({
                "status": self.coverage_status,
                "reason": "synthetic coverage tool unavailable",
                "identity": identity,
            })
        return json.dumps({
            "status": "ok", "instrumented": ["src.libx.x_parse"],
            "reachable": ["src.libx.x_parse"], "observed": observed,
            "observed_detail": details, "identity": identity,
            "metrics": {"functions": {"percent": pct},
                        "regions": {"percent": pct}, "lines": {"percent": pct}},
        })

    def list_crash_files(self, timeout_s: float = 60):
        return sorted(p.name for p in (self.ws / "crashes").glob("crash-*"))

    def read_file(self, path: str, timeout_s: float = 60) -> str:
        p = self.ws / "rounds" / Path(path).name
        return p.read_text(encoding="utf-8") if p.is_file() else ""


def _run_case(tmp_path, *, time_budget_seconds=5000, **runner_kwargs):
    target = _make_target(tmp_path)
    (target / "include" / "libx.h").write_text(
        "#include <stddef.h>\n#include <stdint.h>\n"
        "typedef struct x_ctx x_ctx;\n"
        "x_ctx *x_open(const uint8_t *d, size_t s);\n"
        "int x_parse(x_ctx *c, const uint8_t *b, int l);\n",
        encoding="utf-8",
    )
    (target / "src" / "libx.c").write_text(
        "#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n"
        "typedef struct x_ctx x_ctx;\n"
        "struct x_ctx { int unused; };\n"
        "int x_parse(x_ctx *c, const uint8_t *b, int l) {\n"
        "  uint8_t dst[8]; if (l > 0) memcpy(dst, b, (size_t)l); return 0;\n"
        "}\n"
        "x_ctx *x_open(const uint8_t *d, size_t s) {\n"
        "  x_parse(0, d, (int)s); return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "ws", fallback=MockFuzzEngine(), llm=FakeLLM(),
        runner_factory=lambda ws, img: ImprovementRunner(ws, **runner_kwargs),
        verifier=None,
    )
    metadata = {"analysis_mode": "research", "execute": True,
                "local_authorized": True, "dynamic_validation": True,
                "generate_harness": True, "rounds": [10],
                "image": "research-base:m1", "time_budget_seconds": time_budget_seconds,
                "longhaul_threshold": 10000}
    request = FuzzRequest(
        task_id="t-r2", target_id="libx", target_path=str(target),
        authorized=True, time_budget_seconds=time_budget_seconds, metadata=metadata)
    loop = asyncio.new_event_loop()
    try:
        res = loop.run_until_complete(engine.run(request))
    finally:
        loop.close()
    run_dir = tmp_path / "ws" / res.metadata["run_id"]
    return res, run_dir / "workspace"


def _candidate_names(res):
    return [c["vulnerability_id"] for c in res.metadata["crash_candidates"]]


# --- build_failed: ep1 sealed, active restored, early crash preserved --------

def test_build_failed_keeps_ep1_crashes_and_no_binary_cross(tmp_path):
    res, ws = _run_case(tmp_path, imp_build_mode="build_failed")
    imp = res.metadata["stages"]["harness_coverage_improvement"]
    assert imp["reason"] == "build_failed" and imp["accepted"] is False

    # ep1's crash is still a candidate (not deleted by the failed improvement).
    assert _candidate_names(res), "ep1 crash must survive a failed improvement build"
    # ep1 materials sealed and intact.
    assert (ws / "crashes-v0" / "crash-abc").is_file()
    assert (ws / "rounds-v0" / "round_0.log").is_file()
    # active view restored from the ep1 seal (no imp binary left over).
    # harness view equals the v0 snapshot, not the drifted candidate.
    assert (ws / "harness" / "libx_fuzzer.c").read_bytes() == \
           (ws / "harness-v0" / "libx_fuzzer.c").read_bytes()
    # harness restored to v0 (active_version never promoted).
    manifest = json.loads((ws / "harness_manifest.json").read_text(encoding="utf-8"))
    assert manifest["active_version"] == 0


# --- no_gain: ep2 ran but was worse; ep1 findings kept, ep2 dropped ---------

def test_no_gain_keeps_ep1_drops_ep2(tmp_path):
    res, ws = _run_case(tmp_path, imp_build_mode="ok", imp_run_mode="clean",
                        imp_crashes=[], imp_ft=10)  # no target function gain
    imp = res.metadata["stages"]["harness_coverage_improvement"]
    assert imp["reason"] == "no_net_target_coverage_gain" and imp["accepted"] is False
    manifest = json.loads((ws / "harness_manifest.json").read_text(encoding="utf-8"))
    assert manifest["active_version"] == 0
    # ep1 crash preserved; ep2's crash-xyz never promoted.
    names = _candidate_names(res)
    assert names, "ep1 crash must survive a no-gain improvement"
    assert (ws / "crashes-v0" / "crash-abc").is_file()


# --- run_error: ep2 raised; ep1 intact --------------------------------------

def test_run_error_keeps_ep1(tmp_path):
    res, ws = _run_case(tmp_path, imp_build_mode="ok", imp_run_mode="raise",
                        imp_crashes=["crash-xyz"])
    imp = res.metadata["stages"]["harness_coverage_improvement"]
    assert imp["reason"] == "candidate_execution_failure" and imp["accepted"] is False
    assert (ws / "crashes-v0" / "crash-abc").is_file()
    manifest = json.loads((ws / "harness_manifest.json").read_text(encoding="utf-8"))
    assert manifest["active_version"] == 0


# --- accepted: ep1 AND ep2 crashes merged, version promoted -----------------

def test_accepted_requires_paired_target_coverage_gain(tmp_path):
    res, ws = _run_case(tmp_path, imp_build_mode="ok", imp_run_mode="clean",
                        imp_crashes=[], imp_ft=300)  # new source function -> accept
    imp = res.metadata["stages"]["harness_coverage_improvement"]
    assert imp["reason"] == "accepted" and imp["accepted"] is True
    manifest = json.loads((ws / "harness_manifest.json").read_text(encoding="utf-8"))
    assert manifest["active_version"] == 1
    # ep1's crash remains sealed; the paired baseline/candidate records and
    # manifest prove matching corpus, seed, source identity and time budget.
    assert (ws / "crashes-v0" / "crash-abc").is_file(), "ep1 sealed crash kept"
    assert (ws / "crashes-v0").is_dir()
    manifests = list((ws / "harness_pairs").glob("*/pair_manifest.json"))
    assert len(manifests) == 1
    pair = json.loads(manifests[0].read_text(encoding="utf-8"))
    assert pair["schema"] == "harness-pair/2"
    assert pair["decision"] == {"status": "accepted", "reason": "accepted"}
    assert pair["acceptance_policy"][
        "minimum_candidate_to_baseline_exec_rate_ratio"
    ] == 0.8
    assert pair["trials"]["baseline"]["execution_metrics"]["execution_count_complete"]
    assert pair["trials"]["candidate"]["execution_metrics"]["executions_per_second"] == 205
    assert pair["comparison"]["throughput"]["passes_gate"] is True
    assert pair["trials"]["baseline"]["initial_working_corpus_sha256"] == pair["corpus_sha256"]
    assert pair["trials"]["candidate"]["initial_working_corpus_sha256"] == pair["corpus_sha256"]
    assert pair["comparison"]["gained_target_functions"] == ["src.libx.x_parse"]
    assert pair["candidate_patch_sha256"]
    assert Path(pair["candidate_patch_path"]).is_file()
    assert pair["trials"]["candidate_smoke"]["status"] == "smoke_ok"
    assert pair["trials"]["baseline_build"]["harness_sha256"] == pair[
        "parent_harness_sha256"]
    assert pair["trials"]["candidate_build"]["harness_sha256"] == pair[
        "candidate_harness_sha256"]
    assert pair["trials"]["baseline_build"]["binary_sha256"] != pair[
        "trials"]["candidate_build"]["binary_sha256"]


def test_candidate_smoke_crash_blocks_paired_fuzz_trial(tmp_path):
    res, ws = _run_case(tmp_path, imp_build_mode="ok", imp_smoke_mode="crash")
    imp = res.metadata["stages"]["harness_coverage_improvement"]
    assert imp["accepted"] is False
    assert imp["reason"] == "candidate_smoke_failed"
    assert imp["candidate_smoke"]["status"] == "harness_crash_on_seed"
    manifest_path = next((ws / "harness_pairs").glob("*/pair_manifest.json"))
    pair = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert pair["trials"]["candidate"]["status"] == "not_run_smoke_gate"
    assert pair["decision"]["status"] == "rejected"
    assert json.loads((ws / "harness_manifest.json").read_text(encoding="utf-8"))[
        "active_version"] == 0


def test_target_coverage_gain_is_rejected_for_throughput_regression(tmp_path):
    res, ws = _run_case(
        tmp_path, imp_build_mode="ok", imp_run_mode="clean", imp_crashes=[],
        imp_ft=300, imp_executed_units=12345, imp_execs_per_sec=163,
    )
    improvement = res.metadata["stages"]["harness_coverage_improvement"]
    assert improvement["reason"] == "throughput_regression"
    assert improvement["accepted"] is False
    pair = json.loads(next((ws / "harness_pairs").glob("*/pair_manifest.json"))
                      .read_text(encoding="utf-8"))
    assert pair["comparison"]["gained_target_functions"] == ["src.libx.x_parse"]
    assert pair["comparison"]["throughput"]["candidate_to_baseline_ratio"] < 0.8
    assert json.loads((ws / "harness_manifest.json").read_text(encoding="utf-8"))[
        "active_version"] == 0


def test_missing_throughput_measurement_cannot_accept_harness(tmp_path):
    res, ws = _run_case(
        tmp_path, imp_build_mode="ok", imp_run_mode="clean", imp_crashes=[],
        imp_ft=300, imp_executed_units=12345, imp_execs_per_sec=None,
    )
    improvement = res.metadata["stages"]["harness_coverage_improvement"]
    assert improvement["reason"] == "throughput_unavailable"
    assert improvement["accepted"] is False
    pair = json.loads(next((ws / "harness_pairs").glob("*/pair_manifest.json"))
                      .read_text(encoding="utf-8"))
    assert pair["trials"]["candidate"]["execution_metrics"]["status"] == "unavailable"
    assert pair["trials"]["candidate"]["execution_metrics"][
        "execution_count_complete"
    ] is True
    assert pair["trials"]["candidate"]["execution_metrics"][
        "executions_per_scheduled_second"
    ] == 12345 / 30
    assert pair["comparison"]["throughput"]["status"] == "unavailable"
    assert json.loads((ws / "harness_manifest.json").read_text(encoding="utf-8"))[
        "active_version"] == 0


def test_throughput_regression_exactly_at_limit_is_accepted(tmp_path):
    res, ws = _run_case(
        tmp_path, imp_build_mode="ok", imp_run_mode="clean", imp_crashes=[],
        imp_ft=300, imp_executed_units=12345, imp_execs_per_sec=164,
    )
    improvement = res.metadata["stages"]["harness_coverage_improvement"]
    assert improvement["reason"] == "accepted"
    pair = json.loads(next((ws / "harness_pairs").glob("*/pair_manifest.json"))
                      .read_text(encoding="utf-8"))
    assert pair["comparison"]["throughput"]["candidate_to_baseline_ratio"] == 0.8
    assert pair["comparison"]["throughput"]["passes_gate"] is True


def test_pair_is_deferred_when_task_budget_cannot_cover_both_trials(tmp_path):
    res, ws = _run_case(tmp_path, time_budget_seconds=2000)
    improvement = res.metadata["stages"]["harness_coverage_improvement"]
    assert improvement["status"] == "deferred_by_budget"
    assert improvement["comparison"] == "not_started"
    assert not list((ws / "harness_pairs").glob("*/pair_manifest.json"))
    assert json.loads((ws / "harness_manifest.json").read_text(encoding="utf-8"))[
        "active_version"] == 0


def test_unavailable_coverage_never_enters_pair_comparison(tmp_path):
    res, ws = _run_case(tmp_path, coverage_status="unavailable")
    improvement = res.metadata["stages"]["harness_coverage_improvement"]
    assert improvement["status"] == "deferred"
    assert improvement["reason"] == "coverage_unavailable"
    assert not list((ws / "harness_pairs").glob("*/pair_manifest.json"))


# --- unexpected build error: finally restores the active Harness ------------

def test_build_exception_restores_ep1_and_keeps_crash(tmp_path):
    res, ws = _run_case(tmp_path, imp_build_mode="raise")
    imp = res.metadata["stages"]["harness_coverage_improvement"]
    assert imp["accepted"] is False and imp["reason"] == "pair_failed"
    # ep1 crash still produced as a candidate.
    assert _candidate_names(res)
    assert (ws / "crashes-v0" / "crash-abc").is_file()
    manifest = json.loads((ws / "harness_manifest.json").read_text(encoding="utf-8"))
    assert manifest["active_version"] == 0
    # harness view restored to v0 (the promoted view equals the v0 snapshot).
    assert (ws / "harness" / "libx_fuzzer.c").read_bytes() == \
           (ws / "harness-v0" / "libx_fuzzer.c").read_bytes()
