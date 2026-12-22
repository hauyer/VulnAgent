"""Offline contract tests for PatchBeamEngine and Stage-3 diagnosis wiring in run_patch_loop."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.verification.test_wave1_patch_loop_contract import _base_args, _install_fakes


def test_beam_width_2_expands_orthogonal_leak_strategies_and_selects_strict(
    monkeypatch, tmp_path: Path,
) -> None:
    calls = {"n": 0}

    def outcome_factory(_index: int, sha: str) -> SimpleNamespace:
        calls["n"] += 1
        # Call 1 (round 1): PoC cleared, LSan leak detected
        if calls["n"] == 1:
            return SimpleNamespace(
                applied=True, patched_build_sha256=sha,
                vuln_build_sha256="a" * 64, poc_exit_code_after=0,
                ft_baseline=500, ft_fixed=500,
                fix_validated=False, verified=False,
                leak_check_status="leak_detected", semantic_audit={},
                reasons=["leak_detected"], notes="leak", certificate_path="",
                certificate={}, logs={},
            )
        # Call 2 (round 2 branch 0 - lsan_ownership_lifetime): still leaks
        if calls["n"] == 2:
            return SimpleNamespace(
                applied=True, patched_build_sha256=sha,
                vuln_build_sha256="a" * 64, poc_exit_code_after=0,
                ft_baseline=500, ft_fixed=500,
                fix_validated=False, verified=False,
                leak_check_status="leak_detected", semantic_audit={},
                reasons=["leak_detected"], notes="still leaks", certificate_path="",
                certificate={}, logs={},
            )
        # Call 3 (round 2 branch 1 - entry_boundary_validation): strict clean!
        return SimpleNamespace(
            applied=True, patched_build_sha256=sha,
            vuln_build_sha256="a" * 64, poc_exit_code_after=0,
            ft_baseline=500, ft_fixed=500,
            fix_validated=True, verified=True,
            leak_check_status="clean", semantic_audit={},
            reasons=[], notes="strict clean", certificate_path="cert.json",
            certificate={}, logs={},
        )

    state: dict = {"outcome_factory": outcome_factory}
    loop, state = _install_fakes(monkeypatch, tmp_path, state=state)
    # Give each branch a distinct diff so dedup does not drop branch 1.
    diff_counter = {"k": 0}
    orig_gen = loop.PatchGenerator
    from vulnagent.verification import patch_investigator as pi

    fake_inv_cls = pi.InvestigatorPatchGenerator
    orig_generate = fake_inv_cls.generate_llm_diff

    async def distinct_generate(self, **kwargs):
        diff_counter["k"] += 1
        res = await orig_generate(self, **kwargs)
        res.diff_text = (
            f"--- a/code.c\n+++ b/code.c\n@@ -1 +1 @@\n"
            f"-int x = 1;\n+int x = {100 + diff_counter['k']};\n"
        )
        return res

    monkeypatch.setattr(fake_inv_cls, "generate_llm_diff", distinct_generate)

    args = _base_args(
        tmp_path, arm="beam-leak", generator="investigator",
        max_rounds=3, planner_model="fast",
    )
    args.beam_width = 2
    args.planner_round = 4
    rc = asyncio.run(loop.main_async(args))
    assert rc == 0
    summary = json.loads(
        (Path(args.out_dir) / "summary.json").read_text(encoding="utf-8")
    )
    assert summary["beam_width"] == 2
    assert summary["strict_verified"] is True
    strategies = [item["strategy"] for item in summary["beam_trace"]]
    assert "lsan_ownership_lifetime" in strategies
    assert "entry_boundary_validation" in strategies
    assert summary["beam_best"]["evaluation"]["strict_verified"] is True
    assert summary["root_cause_scope"]["scope"] in {"library", "harness", "unknown"}


def test_diagnosis_json_seeds_round1_and_blocks_dirty_denylist(
    monkeypatch, tmp_path: Path,
) -> None:
    diag_file = tmp_path / "diagnosis.json"
    diag_file.write_text(
        json.dumps({
            "arvo_1": {
                "target_id": "arvo_1",
                "status": "found",
                "fuzzer_name": "fuzz_demo",
                "harness_file": "fuzz/fuzz_demo.cc",
                "harness_symbol": "LLVMFuzzerTestOneInput",
                "target_file": "src/code.c",
                "target_symbol": "read_one",
                "call_path": ["LLVMFuzzerTestOneInput", "read_one"],
                "cwe": "CWE-787",
                "failed_invariant": "Out-of-bounds read on untrusted length.",
                "affected_data": ["buf", "len"],
                "repair_preconditions": ["Preserve normal parser paths."],
                "answers_denylist_clean": True,
            }
        }),
        encoding="utf-8",
    )
    state: dict = {}
    loop, state = _install_fakes(monkeypatch, tmp_path, state=state)
    args = _base_args(
        tmp_path, arm="diag-clean", generator="investigator",
        max_rounds=1, planner_model="fast",
    )
    args.diagnosis_json = str(diag_file)
    rc = asyncio.run(loop.main_async(args))
    assert rc == 0
    round1_obs = state["generator_kwargs"][0]["prior_observation"]
    assert "UPSTREAM ROOT-CAUSE DIAGNOSIS" in round1_obs
    assert "LLVMFuzzerTestOneInput -> read_one" in round1_obs
    assert "CWE-787" in round1_obs

    # Fail-closed when answers_denylist_clean is not True
    dirty_file = tmp_path / "dirty_diag.json"
    dirty_file.write_text(
        json.dumps({"arvo_1": {"target_id": "arvo_1", "answers_denylist_clean": False}}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="answers_denylist_clean"):
        loop.load_diagnosis_context(dirty_file, target_id="arvo:1")
