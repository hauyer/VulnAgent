"""P2-1: agent-evolution benchmark integrity and metrics."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

BENCH_ROOT = Path(__file__).resolve().parents[2] / "benchmarks" / "agent_evolution"
RUNNER = BENCH_ROOT / "runner.py"

# Rule-direct samples (conservative rule auditor fires on the intended sink).
RULE_DIRECT_IDS = {
    "cwe_125_oob_read",
    "cwe_787_oob_write",
    "cwe_416_use_after_free",
    "cwe_476_null_deref",
    "cwe_119_stack_buffer_overflow",
    "cwe_89_sql_injection",
    "cwe_190_integer_overflow",
    "cwe_120_heap_overflow",
    "cwe_78_command_injection",
    "cwe_415_double_free",
    "cwe_369_divide_by_zero",
}

# Semantic samples the conservative rule auditor misses (indirection/call
# boundaries); only a deeper reasoning pass can recover them.
SEMANTIC_IDS = {
    "semantic_obfuscated_copy",
    "semantic_null_through_call",
    "semantic_split_command",
}


def load_manifest() -> list[dict]:
    with (BENCH_ROOT / "manifest.json").open(encoding="utf-8") as handle:
        return json.load(handle)["samples"]


def test_manifest_has_fifteen_samples_with_files_and_ground_truth() -> None:
    samples = load_manifest()
    assert len(samples) == 15
    vulnerable = 0
    for sample in samples:
        assert sample["id"]
        assert sample["file"]
        assert (BENCH_ROOT / sample["file"]).exists(), sample["file"]
        for truth in sample.get("ground_truth", []):
            assert truth["cwe_id"].startswith("CWE-")
            assert truth["function"]
            assert truth["sink"]
            vulnerable += 1
    assert vulnerable == 14  # one clean baseline
    assert any(not item.get("ground_truth") for item in samples)


def test_rule_auditor_matches_ground_truth() -> None:
    sys.path.insert(0, str(BENCH_ROOT))
    try:
        from runner import BuiltinRuleAuditor  # type: ignore
    finally:
        sys.path.pop(0)
    auditor = BuiltinRuleAuditor()
    for sample in load_manifest():
        text = (BENCH_ROOT / sample["file"]).read_text(encoding="utf-8")
        detected = auditor.audit_text(text)
        truth = {item["cwe_id"] for item in sample.get("ground_truth", [])}
        if sample["id"] in RULE_DIRECT_IDS:
            assert detected == truth, sample["id"]
        elif sample["id"] in SEMANTIC_IDS:
            # The conservative rule auditor must *not* recover the true CWE of
            # these samples (it may fire on an unrelated pattern); they exist
            # to give the reasoning knob a measurable margin.
            assert not (detected & truth), sample["id"]
        else:
            assert detected == set(), sample["id"]  # clean baseline stays silent


def test_metrics_confusion_and_f1() -> None:
    from benchmarks.agent_evolution.metrics import Confusion, evaluate_run

    samples = load_manifest()
    # All vulnerable detected, clean reported empty -> perfect.
    detections = {
        sample["id"]: {item["cwe_id"] for item in sample.get("ground_truth", [])}
        for sample in samples
    }
    confusion, verdicts = evaluate_run(samples=samples, detections=detections)
    assert confusion.tp == 14
    assert confusion.fp == 0
    assert confusion.fn == 0
    assert confusion.precision == 1.0
    assert confusion.recall == 1.0
    assert confusion.f1 == 1.0
    assert verdicts["clean_sample"] == "TN"

    # Clean reported as vulnerable -> one false positive.
    detections["clean_sample"] = {"CWE-125"}
    confusion, _ = evaluate_run(samples=samples, detections=detections)
    assert confusion.fp == 1
    assert confusion.precision == pytest.approx(14 / 15)


def test_mock_runner_produces_four_group_comparison() -> None:
    result = subprocess.run(
        [sys.executable, str(RUNNER), "--profile", "mock"],
        capture_output=True,
        text=True,
        cwd=str(BENCH_ROOT.parents[1]),
        timeout=120,
    )
    assert result.returncode == 0, result.stderr

    output = BENCH_ROOT / "output"
    results = json.loads((output / "results.json").read_text(encoding="utf-8"))
    assert results["profile"] == "mock"
    assert len(results["runs"]) == 4
    assert {run["key"] for run in results["runs"]} == {
        "A=off_B=plain",
        "A=off_B=hints",
        "A=on_B=plain",
        "A=on_B=hints",
    }
    comparison = (output / "comparison.md").read_text(encoding="utf-8")
    assert "| run (thinking x CWE hints) |" in comparison
    assert "| thinking=on, hints=yes |" in comparison


def test_stub_runner_shows_thinking_margin_and_fanout_flag() -> None:
    result = subprocess.run(
        [sys.executable, str(RUNNER), "--profile", "stub", "--max-concurrency", "2"],
        capture_output=True,
        text=True,
        cwd=str(BENCH_ROOT.parents[1]),
        timeout=120,
    )
    assert result.returncode == 0, result.stderr

    output = BENCH_ROOT / "output"
    results = json.loads((output / "results.json").read_text(encoding="utf-8"))
    assert results["profile"] == "stub"
    assert len(results["runs"]) == 4
    assert results["fanout"] == {"max_concurrency": 2, "max_depth": 1}

    by_key = {run["key"]: run for run in results["runs"]}
    off = by_key["A=off_B=plain"]
    on = by_key["A=on_B=plain"]
    # Stub simulates the P0-1 knob: thinking=on recovers the 3 semantic
    # samples the rule baseline misses.
    assert off["detected_count"] == 11
    assert off["recall"] == pytest.approx(11 / 14)
    assert on["detected_count"] == 14
    assert on["recall"] == 1.0
    # hints only changes estimated token cost, never detections (stub).
    assert off["est_tokens"] < by_key["A=off_B=hints"]["est_tokens"]

    comparison = (output / "comparison.md").read_text(encoding="utf-8")
    assert "| thinking=on, hints=no |" in comparison


def test_ast_auditor_recovers_all_samples_and_stays_silent_on_clean() -> None:
    """U3: the function-level tree-sitter engine reaches 14/14 with the
    clean baseline silent (precision 1.00)."""
    sys.path.insert(0, str(BENCH_ROOT))
    try:
        from ast_auditor import AstRuleAuditor  # type: ignore
    finally:
        sys.path.pop(0)
    auditor = AstRuleAuditor()
    for sample in load_manifest():
        text = (BENCH_ROOT / sample["file"]).read_text(encoding="utf-8")
        detected = auditor.audit_text(text)
        truth = {item["cwe_id"] for item in sample.get("ground_truth", [])}
        if truth:
            assert detected & truth, (
                f"{sample['id']}: AST auditor missed {sorted(truth)} "
                f"(got {sorted(detected)})"
            )
        else:
            assert detected == set(), sample["id"]


def test_evidence_windows_anchor_semantic_samples_to_ast_facts() -> None:
    """U2: evidence windows expose call-boundary / alias clues for the three
    semantic samples the regex baseline misses."""
    sys.path.insert(0, str(BENCH_ROOT))
    try:
        from ast_auditor import AstRuleAuditor  # type: ignore
    finally:
        sys.path.pop(0)
    auditor = AstRuleAuditor()

    obf = (BENCH_ROOT / "samples" / "semantic_obfuscated_copy.c").read_text(
        encoding="utf-8"
    )
    ev = auditor.evidence(obf)
    assert "CWE-120" in ev
    assert any("alias" in clue for clue in ev["CWE-120"])

    nul = (BENCH_ROOT / "samples" / "semantic_null_through_call.c").read_text(
        encoding="utf-8"
    )
    ev = auditor.evidence(nul)
    assert "CWE-476" in ev
    assert any("NULL-capable" in clue for clue in ev["CWE-476"])


def test_mock_runner_with_ast_auditor_reaches_14_14() -> None:
    """U3 wiring: `--auditor ast` in the offline profile recovers all 14
    vulnerable samples in all four runs."""
    result = subprocess.run(
        [sys.executable, str(RUNNER), "--profile", "mock", "--auditor", "ast"],
        capture_output=True,
        text=True,
        cwd=str(BENCH_ROOT.parents[1]),
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    results = json.loads(
        (BENCH_ROOT / "output" / "results.json").read_text(encoding="utf-8")
    )
    assert len(results["runs"]) == 4
    for run in results["runs"]:
        assert run["detected_count"] == 14, run["key"]
        assert run["recall"] == 1.0
