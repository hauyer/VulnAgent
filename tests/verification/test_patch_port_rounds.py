"""Bounded multi-round patch loop: real observed feedback drives the next diff."""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

from vulnagent.contracts.patch_verification import PatchVerificationRequest
from vulnagent.verification.patch_generator import PatchResult
from vulnagent.verification.patch_port import ContainerPatchVerificationAdapter

_VULN = "1" * 64
_FIXED = "2" * 64
_DIFF_1 = "--- a/src/x.c\n+++ b/src/x.c\n@@ -1 +1 @@\n-a\n+b\n"
_DIFF_2 = "--- a/src/x.c\n+++ b/src/x.c\n@@ -1 +1 @@\n-a\n+c\n"


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


class _FakeGenerator:
    def __init__(self, diffs: list[str]) -> None:
        self.diffs = list(diffs)
        self.previous: list[object] = []

    async def generate_llm_diff(self, **kwargs: object) -> PatchResult:
        self.previous.append(kwargs.get("previous_attempt"))
        index = min(len(self.previous) - 1, len(self.diffs) - 1)
        return PatchResult(
            diff_text=self.diffs[index],
            applies_cleanly=False,
            fixes_crash=False,
            introduces_regressions=False,
            verified=False,
            simulated=False,
            note=f"round {len(self.previous)}",
        )


class _FakeValidator:
    def __init__(self, successes: list[bool]) -> None:
        self.successes = list(successes)
        self.calls: list[dict[str, object]] = []

    def validate(self, **kwargs: object):
        index = len(self.calls)
        self.calls.append(dict(kwargs))
        success = self.successes[min(index, len(self.successes) - 1)]
        out_dir = Path(str(kwargs["out_dir"]))
        out_dir.mkdir(parents=True, exist_ok=True)
        for name, text in (
            ("apply.log", "apply ok\n"),
            ("compile.log", "compile ok\n"),
            ("poc_after.log", "poc still triggers\n" if not success else "clean\n"),
            ("regression.log", "regression failed\n" if not success else "regression ok\n"),
        ):
            (out_dir / name).write_text(text, encoding="utf-8")
        patch = str(kwargs["patch_text"])
        poc = Path(str(kwargs["poc"]))
        cert = {
            "candidate_id": str(kwargs["candidate_id"]),
            "poc_sha256": _sha(poc.read_bytes()),
            "patch_sha256": _sha((patch.rstrip("\n") + "\n").encode("utf-8")),
            "vuln_build_sha256": _VULN,
            "patched_build_sha256": _FIXED,
            "verified": success,
            "fix_validated": success,
            "compile_rc_ok": True,
            "baseline_confirmed": True,
            "regression_exit_code": 0 if success else 1,
            "replay_clean": success,
            "regression_gates": {"behavior": success},
            "behavior_regression": {"status": "verified" if success else "unverified"},
            "build_identity_changed": True,
            "poc_exit_code_before": 1,
            "leak_check_status": "not_run",
            "semantic_audit": {"passed": True, "flags": []},
            "notes": "round ok" if success else "round failed",
        }
        (out_dir / "patch_certificate.json").write_text(
            json.dumps(cert), encoding="utf-8")
        return SimpleNamespace(
            certificate=cert,
            artifact_paths={
                "apply_log": str(out_dir / "apply.log"),
                "compile_log": str(out_dir / "compile.log"),
                "poc_after_log": str(out_dir / "poc_after.log"),
                "regression_log": str(out_dir / "regression.log"),
                "certificate": str(out_dir / "patch_certificate.json"),
            },
            vuln_build_sha256=_VULN,
            patched_build_sha256=_FIXED,
            applies_cleanly=True,
            verified=success,
            poc_no_longer_triggers=success,
            regression=SimpleNamespace(fix_validated=success),
            poc_exit_code=0 if success else 1,
            ft_baseline=0.5,
            ft_fixed=0.6,
            notes="round ok" if success else "round failed",
        )


def _request(tmp_path: Path, *, rounds: int = 3) -> PatchVerificationRequest:
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"crash")
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    return PatchVerificationRequest(
        candidate_id="candidate-1", project="demo", image="demo:latest",
        fuzzer="demo_fuzzer", poc_path=str(poc), corpus_dir=str(corpus),
        crash_log="ASan crash", crash_frame="frame", root_cause="demo::oob",
        patch_text="", out_dir=str(tmp_path / "out"), max_rounds=rounds,
    )


def test_multi_round_uses_observed_failure_and_stops_on_success(tmp_path: Path) -> None:
    generator = _FakeGenerator([_DIFF_1, _DIFF_2])
    validator = _FakeValidator([False, True])
    adapter = ContainerPatchVerificationAdapter(
        validator=validator, patch_generator=generator)
    outcome = asyncio.run(adapter.verify_and_patch(
        _request(tmp_path), llm=object(), context=SimpleNamespace(
            task=SimpleNamespace(task_id="task-1"))))
    assert outcome.verified is True
    assert outcome.fix_validated is True
    assert outcome.rounds_attempted == 2
    assert len(outcome.round_summaries) == 2
    assert outcome.round_summaries[0]["reasons"] == [
        "poc_still_triggers", "regression_gate_failed"]
    assert "poc still triggers" in outcome.round_summaries[0]["feedback"]
    assert generator.previous[1] is not None
    assert "poc still triggers" in generator.previous[1].feedback
    assert Path(outcome.logs["rounds"]).is_file()


def test_multi_round_stops_at_declared_budget(tmp_path: Path) -> None:
    generator = _FakeGenerator([_DIFF_1])
    validator = _FakeValidator([False, False, False])
    adapter = ContainerPatchVerificationAdapter(
        validator=validator, patch_generator=generator)
    outcome = asyncio.run(adapter.verify_and_patch(
        _request(tmp_path, rounds=3), llm=object(), context=None))
    assert outcome.verified is False
    assert outcome.rounds_attempted == 3
    assert len(validator.calls) == 3
    assert len(generator.previous) == 3


def test_single_round_keeps_legacy_layout(tmp_path: Path) -> None:
    validator = _FakeValidator([True])
    adapter = ContainerPatchVerificationAdapter(
        validator=validator, patch_generator=_FakeGenerator([_DIFF_1]))
    outcome = asyncio.run(adapter.verify_and_patch(
        _request(tmp_path, rounds=1), llm=object(), context=None))
    assert outcome.rounds_attempted == 1
    assert (tmp_path / "out" / "apply.log").is_file()
    assert not (tmp_path / "out" / "round-1" / "apply.log").exists()
