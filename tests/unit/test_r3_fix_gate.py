"""R3 / P0-D: fix-validity gate -- a normal PoV exit is NOT a genuine fix.

* without any legal regression sample the verdict stays UNCERTAIN (never
  CONFIRMED / genuine=True);
* a patch that early-returns (harness_return) or rejects all input (reject_all
  / entry_bail) is detected as a pseudo-fix and never credited;
* legal samples run in their OWN work dir so the PoV replay.log is never
  overwritten.
"""
from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from vulnagent.contracts import (
    VerificationContext, VulnerabilityStatus,
)
from vulnagent.verification.replay_verifier import ReplayVerifier, RunOutcome

from tests.unit.test_replay_verifier import (
    ASAN_CRASH, _Compiles, _Runs, _candidate,
)


_WORK_ROOT: Path | None = None


@pytest.fixture(autouse=True)
def _isolated_replay_work_root(tmp_path: Path) -> None:
    """Point replay scratch at pytest's out-of-worktree tmp root."""
    global _WORK_ROOT
    _WORK_ROOT = tmp_path


def _verify(*, cfg, runs=None):
    cand = _candidate()
    context = VerificationContext(task_id="t1", metadata={"replay_config": cfg})
    verifier = ReplayVerifier(compile_fn=_Compiles(), run_fn=runs or _Runs(),
                              work_root=_WORK_ROOT)
    return asyncio.run(verifier.verify(cand, context))


def _base_cfg(tmp_path, fixed_text="int x_parse(void*c,const void*b,int l){return 1;}\n"):
    vuln = tmp_path / "vuln.c"; vuln.write_text("vuln", encoding="utf-8")
    fix = tmp_path / "fix.c"; fix.write_text(fixed_text, encoding="utf-8")
    inp = tmp_path / "trigger.bin"; inp.write_bytes(b"\x41" * 40)
    return {
        "vuln_sources": [str(vuln)], "fixed_sources": [str(fix)],
        "input_path": str(inp), "expected_signature": "heap-buffer-overflow",
        "expected_access": "write", "expected_location": "vuln.c:12",
        # Stage D: valid sourced harness + declared behavior oracle on fix.
        "harness_validity": {
            "build_valid": True, "preconditions_ok": True,
            "input_reached_entry": True, "smoke": "smoke_ok",
        },
        "behavior_oracles": [
            {"oracle_type": "exit_code", "allowed_codes": [0]},
        ],
    }


def test_normal_pov_exit_without_legal_samples_is_uncertain(tmp_path):
    # Stage D: fixed exits normally but NO executable behavior oracle declared
    # -> the fix stays UNKNOWN (never a default pass).
    cfg = _base_cfg(tmp_path)  # NO legal_inputs
    cfg = {**cfg, "behavior_oracles": []}  # and NO behavior oracle declared
    runs = _Runs({
        "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
        "fixed": RunOutcome(True, False, 0, "clean"),
    })
    res = _verify(cfg=cfg, runs=runs)
    # fixed exits normally but no normal-function evidence -> UNCERTAIN,
    # never CONFIRMED, never genuine.
    assert res.status is VulnerabilityStatus.UNCERTAIN
    leg = res.metadata["w6_review"]["fix_legitimacy"]
    assert leg["genuine"] is False
    assert leg["legal_inputs_checked"] is False
    assert res.metadata["replay"]["fix_confirmed"] is None


def test_legal_samples_present_and_clean_confirms(tmp_path):
    cfg = _base_cfg(tmp_path)
    legal = tmp_path / "legal.bin"; legal.write_bytes(b"legal")
    cfg = {**cfg, "legal_inputs": [str(legal)]}
    runs = _Runs({
        "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
        "fixed": RunOutcome(True, False, 0, "clean"),
    })
    res = _verify(cfg=cfg, runs=runs)
    assert res.status is VulnerabilityStatus.CONFIRMED, res.rationale
    assert res.metadata["w6_review"]["fix_legitimacy"]["genuine"] is True


def test_direct_return_pseudo_fix_not_genuine(tmp_path):
    # Fixed harness immediately returns at the fuzzer entry -- a pseudo-fix even
    # though legal runs exit cleanly.
    pseudo = (
        '#include <stdint.h>\n#include <stddef.h>\n'
        'int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n){\n'
        '  return 0;\n}\n'
    )
    cfg = _base_cfg(tmp_path, fixed_text=pseudo)
    legal = tmp_path / "legal.bin"; legal.write_bytes(b"legal")
    cfg = {**cfg, "legal_inputs": [str(legal)]}
    runs = _Runs({
        "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
        "fixed": RunOutcome(True, False, 0, "clean"),
    })
    res = _verify(cfg=cfg, runs=runs)
    assert res.status is VulnerabilityStatus.UNCERTAIN
    leg = res.metadata["w6_review"]["fix_legitimacy"]
    assert leg["genuine"] is False
    assert leg["kind"] == "pseudo_harness_return"


def test_reject_all_legal_inputs_not_genuine(tmp_path):
    # fixed build exits 0 on PoV but rc!=0 on legal input -> reject-all.
    cfg = _base_cfg(tmp_path)
    legal = tmp_path / "legal.bin"; legal.write_bytes(b"legal")
    cfg = {**cfg, "legal_inputs": [str(legal)]}

    class _RejectLegal(_Runs):
        def __call__(self, binary, input_path, work_dir):
            super().__call__(binary, input_path, work_dir)
            if input_path.name == "legal.bin":
                return RunOutcome(True, False, 1, "rejected")
            return self.outcomes.get(binary.parent.name, RunOutcome(False, False, 0, ""))

    runs = _RejectLegal({
        "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
        "fixed": RunOutcome(True, False, 0, "clean"),
    })
    res = _verify(cfg=cfg, runs=runs)
    assert res.status is VulnerabilityStatus.UNCERTAIN
    leg = res.metadata["w6_review"]["fix_legitimacy"]
    assert leg["genuine"] is False
    assert leg["kind"] == "pseudo_reject_all_input"


def test_legal_sample_uses_independent_log_dir(tmp_path):
    cfg = _base_cfg(tmp_path)
    legal = tmp_path / "legal.bin"; legal.write_bytes(b"legal")
    cfg = {**cfg, "legal_inputs": [str(legal)]}
    seen_dirs: list[Path] = []

    class _Capture(_Runs):
        def __call__(self, binary, input_path, work_dir):
            seen_dirs.append(Path(work_dir))
            return super().__call__(binary, input_path, work_dir)

    runs = _Capture({
        "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
        "fixed": RunOutcome(True, False, 0, "clean"),
    })
    _verify(cfg=cfg, runs=runs)
    # The PoV fixed replay and the legal sample must use DIFFERENT work dirs so
    # the legal run cannot overwrite the original PoV replay log.
    fixed_dirs = [d for d in seen_dirs if d.name == "fixed" or "fixed" in d.parts]
    legal_dirs = [d for d in seen_dirs if "legal" in d.parts]
    assert legal_dirs, "legal sample should run in its own work dir"
    pov_fixed = [d for d in fixed_dirs if "legal" not in d.parts]
    assert pov_fixed, "PoV fixed replay work dir should exist"
    assert legal_dirs[0] != pov_fixed[0]
