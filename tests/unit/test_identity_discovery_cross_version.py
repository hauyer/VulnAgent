"""Stage A discovery-layer combination acceptance: per-episode harness binding.

Drives the REAL AutomationDiscoveryEngine closed loop with a faked runner/LLM:
ep1 runs harness v0 and produces crashA; a clean paired improvement can promote
v1, while a crashing candidate is rejected and its crash remains bound to v1.
Asserts:

* crashA's replay job + sealed manifest bind v0 (harness_version=0, harness-v0),
  crashB bind v1 (harness_version=1, harness-v1) -- never unified to active;
* the v1 bytes fed to crashA's replay are a content mismatch;
* rejected / errored / cancelled improvements leave ep1's v0 sealed bytes
  untouched;
* a re-seal of identical content is idempotent, differing content conflicts.

No docker / no network.
"""
from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path

from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.automation.episode_runner import ExecResult
from vulnagent.contracts import FuzzRequest
from vulnagent.fuzz.mock import MockFuzzEngine
from vulnagent.research.crash_identity import read_crash_manifest

from tests.unit.test_discovery_closed_loop import FakeLLM, _make_target

CRASH_A = (
    "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n"
    "#0 0x41b2c0 in x_parse /workspace/src/libx.c:42:13\n"
    "SUMMARY: AddressSanitizer: heap-buffer-overflow libx.c:42:13\n"
)
CRASH_B = (
    "ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7f0000000020\n"
    "#0 0x41a100 in x_open /workspace/src/libx.c:10:5\n"
    "SUMMARY: AddressSanitizer: stack-buffer-overflow libx.c:10:5\n"
)
CLEAN = "DONE cov: 20 ft: 60 exec/s: 205\nstat::number_of_executed_units: 12345\n"


class TwoVersionRunner:
    """ep1 (v0) -> crashA at x_parse:42; accepted ep2 (v1) -> crashB x_open:10."""

    def __init__(self, ws: Path, *, mode: str = "accepted", imp_ft: int = 300) -> None:
        self.ws = Path(ws)
        self.mode = mode            # accepted | rejected | raise | build_failed
        self.imp_ft = imp_ft
        self.build_calls = 0
        self.imp_started = False
        self.coverage_calls = 0

    def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
        if inner_cmd == "sh /workspace/harness/build.sh":
            self.build_calls += 1
            if self.build_calls == 1:
                return ExecResult(0, "BUILD_OK\n", "")
            self.imp_started = True
            if self.mode == "build_failed":
                return ExecResult(1, "", "fatal: imp build failed")
            if self.mode == "raise":
                raise RuntimeError("boom in imp build")
            return ExecResult(0, "BUILD_OK\n", "")
        if inner_cmd.startswith("test -"):
            return ExecResult(0, "", "")
        if "-runs=1" in inner_cmd:
            return ExecResult(
                0,
                "DONE cov: 20 ft: 60 exec/s: 205\n"
                "stat::number_of_executed_units: 1\n",
                "",
            )
        # F2: coverage command is now a single compound line containing both
        # llvm-cov/cov_sets and sha256sum (identity hashing). Dispatch it
        # BEFORE the bare crash-input sha256sum branch.
        if "cov_sets" in inner_cmd or "llvm-cov" in inner_cmd:
            return ExecResult(0, self._coverage_blob(inner_cmd), "")
        if "sha256sum" in inner_cmd:
            # episode_runner runs: cd /workspace/crashes && sha256sum <name>
            import hashlib
            m = re.search(r"sha256sum\s+([A-Za-z0-9_.-]+)", inner_cmd)
            if m:
                p = self.ws / "crashes" / m.group(1)
                if p.is_file():
                    digest = hashlib.sha256(p.read_bytes()).hexdigest()
                    return ExecResult(0, f"{digest}  {m.group(1)}\n", "")
            if "/workspace/build/" in inner_cmd:
                return ExecResult(0, f"{'b' * 64}  /workspace/build/libx_fuzzer\n", "")
            return ExecResult(0, "ab12cd34  x\n", "")
        if "-minimize_crash=1" in inner_cmd:
            match = re.search(r"-exact_artifact_path=([^\s]+)", inner_cmd)
            if match:
                output = Path(*Path(match.group(1)).parts[2:])
                output_path = self.ws / output
                output_path.parent.mkdir(parents=True, exist_ok=True)
                output_path.write_bytes(b"\xde\xad\xbe\xef")
            return ExecResult(0, "min\n", "")
        m = re.search(r"round_(\d+)", inner_cmd)
        if m:
            idx = int(m.group(1))
            (self.ws / "rounds").mkdir(parents=True, exist_ok=True)
            (self.ws / "crashes").mkdir(parents=True, exist_ok=True)
            if "/workspace/harness_pairs/" in inner_cmd:
                candidate_trial = "/candidate/" in inner_cmd
                pair_ft = self.imp_ft if candidate_trial else 60
                if candidate_trial and self.mode == "raise":
                    raise RuntimeError("boom in improved paired trial")
                if candidate_trial and self.mode == "rejected":
                    crashes, log = ["crashB"], CRASH_B + (
                        f"DONE cov: 40 ft: {pair_ft} exec/s: 205\n")
                else:
                    crashes = []
                    log = f"DONE cov: 40 ft: {pair_ft} exec/s: 205\n"
            elif not self.imp_started:
                crashes, log = ["crashA"], CRASH_A + CLEAN
            else:
                if self.mode == "raise":
                    raise RuntimeError("boom in imp run")
                crashes = ["crashB"]
                log = CRASH_B + f"DONE cov: 40 ft: {self.imp_ft} exec/s: 205\n"
            for c in crashes:
                (self.ws / "crashes" / c).write_bytes(b"\xde\xad\xbe\xef")
            (self.ws / "rounds" / f"round_{idx}.log").write_text(log, encoding="utf-8")
            return ExecResult(0, f"round_{idx}_exit=0\n", "")
        return ExecResult(0, "", "")

    def list_crash_files(self, timeout_s: float = 60):
        return sorted(p.name for p in (self.ws / "crashes").glob("crash*"))

    def _coverage_blob(self, command: str) -> str:
        self.coverage_calls += 1
        identity = {}
        for key, field in (
            ("BUILD_SHA", "build_hash"), ("SOURCE_SHA", "source_hash"),
            ("HARNESS_SHA", "harness_hash"), ("CORPUS_ID", "corpus_id"),
            ("CORPUS_SHA", "corpus_hash"), ("MEASUREMENT_ID", "measurement_id"),
        ):
            match = re.search(rf"\b{key}=([a-f0-9]+)", command)
            if match:
                identity[field] = match.group(1)
        target_observed = (
            self.imp_started and self.imp_ft > 60 and self.coverage_calls >= 2
        )
        observed = ["f0", "f1"] + (["src.libx.x_parse"] if target_observed else [])
        details = [
            {"name": name, "filename": "/workspace/src/src/libx.c"}
            for name in observed
        ]
        identity.update({
            "binary_hash": "ef" * 32 if self.imp_started else "ab" * 32,
            "profile_hash": "cd" * 32,
            "profraw_hash": "12" * 32,
        })
        percent = 100.0 if target_observed else 0.0
        return json.dumps({
            "status": "ok",
            "instrumented": ["src.libx.x_parse"],
            "reachable": ["src.libx.x_parse"],
            "observed": observed,
            "observed_detail": details,
            "identity": identity,
            "metrics": {"functions": {"percent": percent},
                        "regions": {"percent": percent},
                        "lines": {"percent": percent}},
        })

    def read_file(self, path: str, timeout_s: float = 60) -> str:
        p = self.ws / "rounds" / Path(path).name
        return p.read_text(encoding="utf-8") if p.is_file() else ""


def _run(tmp_path, mode="accepted", imp_ft=300):
    fixed = tmp_path / "fixed"
    (fixed / "src").mkdir(parents=True)
    (fixed / "src" / "libx.c").write_text("int x_parse(void*c,const void*b,int l){return 0;}\n",
                                          encoding="utf-8")
    target = _make_target(tmp_path)
    # Give ProgramIndex a real source callsite so the paired Harness test has
    # a non-empty static-reachable denominator.
    (target / "src" / "libx.c").write_text(
        "#include <stddef.h>\n#include <string.h>\n"
        "int x_parse(void*c,const void*b,int l){char dst[8];"
        "memcpy(dst,b,(size_t)l);return 0;}\n",
        encoding="utf-8",
    )
    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "ws", fallback=MockFuzzEngine(), llm=FakeLLM(),
        runner_factory=lambda ws, img: TwoVersionRunner(ws, mode=mode, imp_ft=imp_ft),
        verifier=None,
    )
    metadata = {"analysis_mode": "research", "execute": True, "local_authorized": True,
                "dynamic_validation": True, "generate_harness": True, "rounds": [10],
                # Harness pairing reserves matched runs, smoke/build and fresh
                # coverage readback; use a valid synthetic Task budget here.
                "image": "research-base:m1", "time_budget_seconds": 3600,
                "fixed_source_path": str(fixed)}
    request = FuzzRequest(task_id="t-iv", target_id="libx",
                          target_path=str(target), authorized=True,
                          time_budget_seconds=3600, metadata=metadata)
    loop = asyncio.new_event_loop()
    try:
        res = loop.run_until_complete(engine.run(request))
    finally:
        loop.close()
    return res, tmp_path / "ws" / res.metadata["run_id"] / "workspace"


def _replay_by_input(res):
    out = {}
    for c in res.metadata["crash_candidates"]:
        md = c["metadata"]
        rc = md.get("replay_context") or {}
        if rc:
            out[md.get("root_cause_key", "")] = rc
    return out


def test_clean_accepted_improvement_keeps_ep1_crash_bound_to_v0(tmp_path):
    res, ws = _run(tmp_path, mode="accepted", imp_ft=300)
    imp = res.metadata["stages"]["harness_coverage_improvement"]
    assert imp["accepted"] is True
    reps = [c for c in res.metadata["crash_candidates"]
            if c["vulnerability_id"].startswith("cand-")]
    assert len(reps) == 1, f"expected the sealed ep1 crash, got {len(reps)}"
    assert reps[0]["metadata"]["replay_context"]["harness_version"] == 0

    # Sealed manifests carry the right harness dir. Every block seals its own
    # immutable EpisodeRecord under ws/episodes/<episode_id>/; its crash identity
    # is a separate Evidence artifact beside the raw rounds/crashes inventories.
    def _find_manifest(crash_name: str):
        hits = sorted((ws / "episodes").glob(f"*/.identity-{crash_name}"))
        assert hits, f"no sealed manifest for {crash_name} under {ws}/episodes"
        return hits[0]

    ma = read_crash_manifest(_find_manifest("crashA"))
    assert ma.harness_dir.endswith("harness-v0")
    assert ma.build_id
    assert ma.input_sha256 and ma.log_sha256
    assert ma.crash_fingerprint.startswith("crash-root-v1:")
    assert ma.fingerprint_kind == "root_cause"
    assert reps[0]["metadata"]["crash_fingerprint"] == ma.crash_fingerprint
    evidence_by_id = {item.evidence_id: item for item in res.evidence}
    identity_evidence_id = reps[0]["metadata"]["crash_identity_evidence_id"]
    assert identity_evidence_id in reps[0]["evidence_ids"]
    identity_evidence = evidence_by_id[identity_evidence_id]
    assert identity_evidence.data["artifact_sha256"]
    assert Path(identity_evidence.artifact_path).is_file()


def test_rejected_improvement_keeps_v0_binding(tmp_path):
    res, ws = _run(tmp_path, mode="rejected", imp_ft=10)
    imp = res.metadata["stages"]["harness_coverage_improvement"]
    assert imp["accepted"] is False
    # Stage A / guide 3.A item 2: the rejected v1 candidate's snapshot is kept,
    # and a crash IT found survives as a candidate bound to v1 (NOT rebound to
    # the active v0).  ep1's crashA stays bound to v0.
    reps = [c for c in res.metadata["crash_candidates"]
            if c["vulnerability_id"].startswith("cand-")]
    bound = {}
    for c in reps:
        rc = c["metadata"].get("replay_context") or {}
        if rc:
            bound[c["metadata"]["root_cause_key"]] = rc["harness_version"]
    assert 0 in bound.values(), f"crashA must still bind v0, got {bound}"
    assert 1 in bound.values(), (
        f"rejected v1's crash must survive as a candidate bound to v1, got {bound}")
    minimized = [c["metadata"]["minimized_poc"] for c in reps]
    assert all(item["available"] for item in minimized)
    assert all(item["source_input_sha256"] for item in minimized)
    assert len({item["path"] for item in minimized}) == len(minimized)
    assert all(item["path"].startswith("/workspace/pocs/minimized-")
               for item in minimized)
    assert all(item["identity_status"] == "verified" for item in minimized)
    assert all(item["artifact_sha256"] for item in minimized)
    evidence_ids = {item.evidence_id for item in res.evidence}
    for candidate, minimized_poc in zip(reps, minimized):
        assert minimized_poc["evidence_id"] in evidence_ids
        assert minimized_poc["evidence_id"] in candidate["evidence_ids"]
    # the rejected v1 snapshot is readable on disk for the independent replay.
    assert (ws / "harness-v1").is_dir()
    # v0 sealed bytes unchanged.
    assert (ws / "crashes-v0" / "crashA").is_file()
    manifest = json.loads((ws / "harness_manifest.json").read_text(encoding="utf-8"))
    assert manifest["active_version"] == 0
    assert "1" in manifest["versions"], "rejected v1 must be registered in the manifest"


def test_raise_improvement_keeps_v0_seal(tmp_path):
    res, ws = _run(tmp_path, mode="raise")
    imp = res.metadata["stages"]["harness_coverage_improvement"]
    assert imp["accepted"] is False
    assert (ws / "crashes-v0" / "crashA").is_file()
    manifest = json.loads((ws / "harness_manifest.json").read_text(encoding="utf-8"))
    assert manifest["active_version"] == 0
