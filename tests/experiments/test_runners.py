"""Small end-to-end checks for the reproducible experiment runners."""

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]

from experiments.run_fuzz_ablation import (
    build_experiment_protocol,
    _row as fuzz_result_row,
    run_suite as run_fuzz_suite,
)
import experiments.run_fuzz_ablation as fuzz_ablation_module
from experiments.research.experiment_report import validate_experiment
from experiments.run_source_ablation import run_suite as run_source_suite

# tests/integration holds the P0-3 gated replay-confirmation harness.
sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "integration")
)
from _gated_replay import install_gated_replay_confirmer  # noqa: E402


def _sample(sample_id: str, path: str) -> dict[str, object]:
    return {
        "sample_id": sample_id,
        "family_id": "source-runner-family",
        "difficulty": "hard",
        "path": path,
        "source": "self-authored test",
        "language": "python",
        "target_type": "source",
        "ground_truth": "vulnerable",
        "cwe": ["CWE-95"],
        "expected_findings": ["dynamic_code_execution"],
        "authorization": "local self-authored fixture; controlled execution explicitly allowed",
        "run_command": "pytest",
    }


@pytest.mark.asyncio
async def test_source_ablation_runs_both_real_arms(tmp_path: Path) -> None:
    target = tmp_path / "source-case"
    target.mkdir()
    (target / "app.py").write_text("value = eval(input())\n", encoding="utf-8")
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps({"samples": [_sample("source-case", "source-case")]}),
        encoding="utf-8",
    )

    # P0-3: the formal "full" arm needs an independent second execution to CONFIRM
    # a rule-layer verdict; stand up the gated replay harness on its services.
    rows = await run_source_suite(
        manifest, repo_root=tmp_path, services_hook=install_gated_replay_confirmer
    )

    assert [item["method"] for item in rows] == [
        "vulnagent_verification_off",
        "vulnagent_verification_on",
        "vulnagent_full",
    ]
    assert all(item["observed"] == "vulnerable" for item in rows)
    assert all(item["family_id"] == "source-runner-family" for item in rows)
    assert all(item["difficulty"] == "hard" for item in rows)
    assert rows[0]["confirmed_findings"] == 0
    assert rows[1]["confirmed_findings"] == 1
    assert rows[2]["confirmed_findings"] == 1


@pytest.mark.asyncio
async def test_fuzz_ablation_keeps_equal_budget_and_guidance_wins(
    tmp_path: Path,
) -> None:
    target_dir = tmp_path / "fuzz-case"
    target_dir.mkdir()
    target = target_dir / "target.py"
    target.write_text(
        "import sys\n"
        "def marker():\n    return eval(input())\n"
        "if sys.stdin.buffer.read() == b'VULNAGENT_CODE_MARKER':\n"
        "    raise SystemExit(7)\n",
        encoding="utf-8",
    )
    seeds = target_dir / "seeds"
    seeds.mkdir()
    (seeds / "seed").write_bytes(b"ordinary")
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps({"samples": [_sample("fuzz-case", "fuzz-case/target.py")]}),
        encoding="utf-8",
    )

    started: list[tuple[int, str]] = []
    finished: list[dict] = []
    rows = await run_fuzz_suite(
        manifest,
        repo_root=tmp_path,
        trials=1,
        mutation_count=2,
        on_arm_started=lambda trial, arm: started.append((trial, arm)),
        on_arm_result=finished.append,
    )

    by_method = {item["method"]: item for item in rows}
    assert by_method["traditional_random_fuzz"]["attempts"] == 2
    assert by_method["agent_guided_fuzz"]["attempts"] == 2
    assert by_method["traditional_random_fuzz"]["crashes"] == 0
    assert by_method["agent_guided_fuzz"]["crashes"] == 1
    assert [arm for _, arm in started] == ["traditional_random_fuzz", "agent_guided_fuzz"]
    assert all(row["status"] == "completed" for row in finished)
    assert len({row["trial"] for row in finished}) == 1
    profiles = by_method["agent_guided_fuzz"]["sandbox_profiles"]
    assert profiles
    assert profiles[0]["network_isolation_enforced"] is False


def test_fuzz_protocol_is_predeclared_and_binds_pair_identity(tmp_path: Path) -> None:
    target_dir = tmp_path / "fuzz-case"
    target_dir.mkdir()
    target = target_dir / "target.py"
    target.write_text("print('synthetic')\n", encoding="utf-8")
    seeds = target_dir / "seeds"
    seeds.mkdir()
    (seeds / "seed").write_bytes(b"seed")
    manifest = tmp_path / "manifest.json"
    sample = _sample("fuzz-case", "fuzz-case/target.py")
    manifest.write_text(json.dumps({"samples": [sample]}), encoding="utf-8")

    protocol = build_experiment_protocol(
        manifest_path=manifest, sample=sample, target_path=target,
        seed_dir=seeds, trials=2, mutation_count=7,
        experiment_id="synthetic-preflight",
    )
    validated = validate_experiment(protocol)

    assert validated["protocol"]["design"] == "paired"
    assert len(validated["runs"]) == 4
    for trial in (0, 1):
        pair = [run for run in validated["runs"] if run["pair_id"] == f"trial-{trial:03d}"]
        assert {run["arm"] for run in pair} == {"traditional_random_fuzz", "agent_guided_fuzz"}
        assert {run["budget"]["seed"] for run in pair} == {trial}
        assert {run["budget"]["mutation_count"] for run in pair} == {7}
        assert len({run["identity"]["target_sha256"] for run in pair}) == 1
    assert protocol["case_ledger"][0]["post_status"] == "selected"


def test_fuzz_cli_persists_protocol_and_report_without_real_runner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = REPO_ROOT / "benchmarks" / "fuzz" / "manifest.json"
    output_root = tmp_path / "experiments"

    async def fake_run_suite(
        manifest_path: Path, *, trials: int, mutation_count: int,
        on_arm_started, on_arm_result,
    ) -> list[dict]:
        rows = []
        for trial in range(trials):
            for arm, coverage in (
                ("traditional_random_fuzz", 0.1 + trial / 100),
                ("agent_guided_fuzz", 0.8 + trial / 100),
            ):
                on_arm_started(trial, arm)
                row = fuzz_result_row(
                    method=arm, trial=trial, elapsed=0.01,
                    crashes=0, coverage=coverage,
                    metadata={"attempts": mutation_count},
                    evidence_complete=True, agent_steps=1,
                )
                on_arm_result(row)
                rows.append(row)
        return rows

    monkeypatch.setattr(fuzz_ablation_module, "run_suite", fake_run_suite)
    monkeypatch.setattr(sys, "argv", [
        "run_fuzz_ablation", "--manifest", str(manifest),
        "--output-dir", str(output_root), "--trials", "10",
        "--mutation-count", "8",
    ])
    fuzz_ablation_module.main()

    experiment_dirs = list(output_root.iterdir())
    assert len(experiment_dirs) == 1
    experiment_dir = experiment_dirs[0]
    protocol = json.loads((experiment_dir / "experiment_protocol.json").read_text(encoding="utf-8"))
    report = json.loads((experiment_dir / "experiment_report.json").read_text(encoding="utf-8"))
    assert protocol["termination"]["status"] == "completed"
    assert protocol["case_ledger"][0]["post_status"] == "consumed"
    assert all(run["status"] == "completed" for run in protocol["runs"])
    assert all(run["artifact_sha256"] for run in protocol["runs"])
    assert report["comparison"]["matched_pairs_with_metric"] == 10
    assert report["causal_comparison_eligible"] is True
