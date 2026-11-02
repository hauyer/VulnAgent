"""Synthetic acceptance tests for the formal four-arm helper experiment."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "experiments" / "research"))

import run_helper_ablation as ablation  # noqa: E402
_inspect_local_helper_models = ablation.inspect_local_helper_models
from run_helper_ablation import (  # noqa: E402
    ARM_CONFIGS,
    _load_call_records,
    _pair_protocol,
    _primary_model_identity_fingerprint,
    _target_tree_hash,
    arm_settings,
    collect_run_result,
    create_fresh_case_record,
    run_four_arm_ablation,
    _usage_metrics,
)
from vulnagent.settings import Settings  # noqa: E402
from vulnagent.llm.base import normalize_provider_identity  # noqa: E402
from vulnagent.llm.observability import ModelCallRecorder  # noqa: E402


@pytest.fixture(autouse=True)
def _local_helper_inventory_for_synthetic_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Keep formal-runner tests independent of an installed Ollama service."""
    def inventory(settings: Settings) -> dict[str, object]:
        endpoint_by_role = {
            "fact_extraction": (
                settings.research_fact_base_url
                or settings.research_assistant_base_url
                or settings.ollama_base_url
            ),
            "critic_review": (
                settings.research_assistant_base_url or settings.ollama_base_url
            ),
        }
        roles: dict[str, object] = {}
        for role, model, digest, size in (
            ("fact_extraction", settings.research_fact_model, "1", 1_900_000_000),
            ("critic_review", settings.research_assistant_model, "2", 4_600_000_000),
        ):
            endpoint = ablation.validate_ollama_base_url(endpoint_by_role[role])
            roles[role] = {
                "provider": "ollama",
                "model": model,
                "manifest_digest": "sha256:" + digest * 64,
                "size_bytes": size,
                "endpoint_sha256": hashlib.sha256(endpoint.encode("utf-8")).hexdigest(),
            }
        return {
            "schema": ablation.LOCAL_HELPER_INVENTORY_SCHEMA,
            "status": "verified",
            "roles": roles,
            "runtime_request": {
                "num_gpu": settings.research_helper_num_gpu,
                "cpu_threads": settings.research_helper_cpu_threads,
                "fact_timeout_seconds": settings.research_fact_timeout_seconds,
                "critic_timeout_seconds": settings.research_assistant_timeout_seconds,
            },
        }

    monkeypatch.setattr(ablation, "inspect_local_helper_models", inventory)


def _fresh_case_record(path: Path, target: Path, case_id: str = "fresh-fixture") -> Path:
    path.write_text(
        json.dumps({
            "schema_version": "vulnagent.case-ledger-entry/1",
            "case_id": case_id,
            "target_tree_hash": _target_tree_hash(target),
            "prior_status": "unseen",
            "authorization_status": "authorized",
            "selected": True,
            "authorization_evidence": "local-course-authorization-2026-10-22",
        }),
        encoding="utf-8",
    )
    return path


def _write_vulngym_selection(path: Path, *, case_id: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    entry_ids = [case_id] if case_id.startswith("entry-") else []
    report_ids = [case_id] if not entry_ids else []
    path.write_text(
        json.dumps({
            "schema": "vulngym-case-selection/1",
            "selected_entry_ids": entry_ids,
            "selected_report_ids": report_ids,
            "prior_used_entry_ids": [],
            "prior_used_report_ids": [],
            "excluded_repeated_entry_ids": [],
            "excluded_repeated_report_ids": [],
        }),
        encoding="utf-8",
    )
    return path


def _write_formal_outputs(
    arm_root: Path,
    *,
    target_hash: str,
    arm_index: int,
    seed: int,
    image: str,
    target_input_constraints_identity: dict[str, str] | None = None,
    helper_calls: list[dict[str, object]] | None = None,
    episode: bool = True,
) -> None:
    run_dir = arm_root / "runs" / f"formal-run-{arm_index}"
    run_dir.mkdir(parents=True)
    workspace = run_dir / "workspace"
    workspace.mkdir()
    (workspace / "campaign_summary.json").write_text(json.dumps({
        "stopped_reason": "campaign_complete",
        "summary": {"episode_count": 1, "crashes": 0},
        "cost_ledger": {
            "llm_calls": 1,
            "stage_calls": {"model": 1},
            "stage_tokens": {"model": 12},
            "stage_tokens_unknown": [],
            "stage_wall": {"model": 0.025},
        },
    }), encoding="utf-8")
    if episode:
        episode_dir = workspace / "episodes" / "ep-actual"
        episode_dir.mkdir(parents=True)
        (episode_dir / "episode_record.json").write_text(json.dumps({
            "run_id": f"formal-run-{arm_index}",
            "task_id": f"task-{arm_index}",
            "episode_record": {"episode_id": "ep-actual"},
            "episode_observation": {
                "status": "completed", "coverage_status": "unavailable",
                "crash_count": 0, "round_count": 1,
                "rounds": [{
                    "round_index": 0, "executions": 25,
                    "execution_count_complete": True, "crashed": False,
                }],
            },
        }), encoding="utf-8")
    identity = {
        "target_tree_hash": target_hash,
        "image_digest": "sha256:" + "a" * 64,
        "image": image,
        "code_manifest_tree_hash": "c" * 64,
        "code_commit": "f" * 40,
        "code_tree_hash": "1234567890abcdef",
        "harness_hash": str(arm_index) * 64,
        "seed_corpus_hash": "2" * 64,
        "build_config": "harness-v0",
        "sanitizer": "address,undefined,fuzzer",
        "toolchain": ["clang 18.1.3"],
        "model_generation_enabled": False,
        "harness_generation_requested": False,
        "harness_model_call_count": 0,
        "llm_seed_generation_enabled": False,
        "llm_seed_generation_call_count": 0,
        "runner_identity_sha256": "e" * 64,
        "llm_provider": "deepseek",
        "llm_model": "deepseek-flash",
        "research_random_seed": seed,
        "target_input_constraints_status": (
            target_input_constraints_identity["status"]
            if target_input_constraints_identity is not None else "absent"
        ),
        "target_input_constraints_sha256": (
            target_input_constraints_identity["sha256"]
            if target_input_constraints_identity is not None else
            ablation.collect_target_input_constraints_identity(None)["sha256"]
        ),
    }
    (run_dir / "run_identity.json").write_text(
        json.dumps(identity), encoding="utf-8",
    )
    task_id = f"task-{arm_index}"
    run_id = f"formal-run-{arm_index}"
    recorder = ModelCallRecorder()
    evidence: list[dict[str, object]] = []
    calls = [{
        "purpose": "research_action",
        "status": "validated_success",
        "provider": "deepseek",
        "model": "deepseek-flash",
        "usage_status": "available",
        "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12},
        "duration_ms": 25,
    }, *(helper_calls or [])]
    for call_index, call in enumerate(calls, start=1):
        call_record = {
            "call_id": f"call-{arm_index}-{call_index}",
            "task_id": task_id,
            "run_id": run_id,
            "purpose": "research_action",
            "provider": "deepseek",
            "model": "deepseek-flash",
            "attempt": 1,
            "status": "validated_success",
            "started_at": "2026-10-26T12:00:00+00:00",
            "input_sha256": "b" * 64,
            **call,
        }
        call_ref = recorder.record_call(run_dir, call_record)
        evidence.append({
            "task_id": task_id,
            "artifact_path": str(run_dir / str(call_ref["artifact_path"])),
            "data": {
                "stage": "model_call",
                "run_id": run_id,
                "call_id": call_ref["call_id"],
                "record_sha256": call_ref["record_sha256"],
                "artifact_sha256": call_ref["artifact_sha256"],
                "context_manifest_id": call_record.get("context_manifest_id"),
                "purpose": call_record.get("purpose"),
            },
        })
    (arm_root / "evidence.json").write_text(
        json.dumps(evidence), encoding="utf-8",
    )
    verdict = {
        "task_id": task_id,
        "task_status": "completed",
        "run_id": run_id,
        "artifact_directory": str(run_dir),
        "report": {"content": {"summary": {"finding_count": arm_index}}},
    }
    (arm_root / "verdict.json").write_text(
        json.dumps(verdict), encoding="utf-8",
    )
    (arm_root / "task.json").write_text("{}", encoding="utf-8")
    (arm_root / "context.json").write_text("{}", encoding="utf-8")
    (arm_root / "report.json").write_text("{}", encoding="utf-8")
    (arm_root / "conclusion.md").write_text("synthetic", encoding="utf-8")


def test_arm_settings_only_change_the_declared_helper_switches(tmp_path: Path) -> None:
    base = Settings()
    expected = {
        "main_only": (False, False, False),
        "plus_3b_facts": (True, False, False),
        "plus_7b_critic": (False, False, True),
        "gated_3b_7b": (True, False, True),
    }
    for arm, (fact, assistant, critic) in expected.items():
        actual = arm_settings(
            base, arm=arm, arm_root=tmp_path / arm,
            primary_provider="deepseek", primary_model="deepseek-flash",
        )
        assert (
            actual.research_fact_enabled,
            actual.research_assistant_enabled,
            actual.research_critic_enabled,
        ) == (fact, assistant, critic)
        assert actual.llm_provider == actual.reasoner_provider == "deepseek"
        assert actual.deepseek_model == "deepseek-flash"


def test_default_application_factory_uses_keyword_only_bootstrap_contract(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = object()
    seen: list[Settings] = []

    def factory(*, settings: Settings) -> object:
        seen.append(settings)
        return marker

    settings = Settings(_env_file=None)
    monkeypatch.setattr(ablation, "build_research_application", factory)

    assert ablation._build_research_application(settings) is marker
    assert seen == [settings]


def test_legacy_adapter_class_name_matches_canonical_provider_identity() -> None:
    assert normalize_provider_identity("DeepSeekAdapter") == "deepseek"
    assert normalize_provider_identity("ollama-light") == "ollama"


def test_local_helper_preflight_rejects_empty_model_size_before_registration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeOllamaClient:
        def __init__(self, **_: object) -> None:
            pass

        async def list_model_inventory(self) -> list[object]:
            return [
                ablation.OllamaModelInfo(
                    name="qwen2.5:3b-instruct-q4_K_M",
                    digest="sha256:" + "a" * 64,
                    size_bytes=0,
                ),
                ablation.OllamaModelInfo(
                    name="qwen2.5:7b-instruct-q4_K_M",
                    digest="sha256:" + "b" * 64,
                    size_bytes=4_600_000_000,
                ),
            ]

    monkeypatch.setattr(ablation, "OllamaLocalClient", FakeOllamaClient)

    with pytest.raises(RuntimeError, match="manifest_identity_missing"):
        _inspect_local_helper_models(Settings(_env_file=None))


def test_cli_defaults_cover_the_fuzz_gate_and_reject_underfunded_runs_before_registration(
    tmp_path: Path,
) -> None:
    defaults = ablation.build_parser().parse_args([
        "--target", str(tmp_path / "target"), "--case-id", "fresh-fixture",
        "--output-root", str(tmp_path / "results"), "--random-seed", "7",
    ])
    assert defaults.rounds == "60,60,120,960"
    assert defaults.max_total_seconds == 4_800

    target = tmp_path / "target"
    target.mkdir()
    (target / "parser.c").write_text("int parse(void) { return 0; }\n", encoding="utf-8")
    output_root = tmp_path / "results"
    with pytest.raises(SystemExit, match="at least 1200 seconds per Task"):
        ablation.main([
            "--target", str(target), "--case-id", "underfunded-case",
            "--output-root", str(output_root), "--authorization-evidence", "local test",
            "--rounds", "60,60,90,120", "--random-seed", "7",
            "--fresh-case-confirmed", "--execute",
        ])
    assert not (output_root / "case_records").exists()


def test_helper_cli_rejects_recipe_inside_target_before_case_registration(
    tmp_path: Path,
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "parser.c").write_text(
        "int parse(void) { return 0; }\n", encoding="utf-8",
    )
    constraints_path = target / "recipes.json"
    constraints_path.write_text(json.dumps({
        "default": "json_field=data; capacity=32; length_unit=utf8_bytes",
    }), encoding="utf-8")
    output_root = tmp_path / "results"

    with pytest.raises(SystemExit, match="must be outside the target tree"):
        ablation.main([
            "--target", str(target), "--case-id", "recipe-in-target",
            "--output-root", str(output_root), "--authorization-evidence", "local test",
            "--rounds", "1200", "--random-seed", "7",
            "--fresh-case-confirmed", "--execute",
            "--target-input-constraints", str(constraints_path),
        ])
    assert not (output_root / "case_records").exists()
    assert not (output_root / ".case_registry").exists()


def test_case_record_can_be_created_only_after_explicit_attestation(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "parser.c").write_text("int parse(void) { return 0; }\n", encoding="utf-8")
    output_root = tmp_path / "results"

    with pytest.raises(ValueError, match="explicit fresh-case and execute authorization"):
        create_fresh_case_record(
            target=target, case_id="fresh-fixture", output_root=output_root,
            authorization_evidence="local-record", fresh_case_confirmed=False,
            execute_authorized=True,
        )

    record_path = create_fresh_case_record(
        target=target, case_id="fresh-fixture", output_root=output_root,
        authorization_evidence="local-record", fresh_case_confirmed=True,
        execute_authorized=True, artifact_roots=(),
        case_registry_root=tmp_path / "case-ledger",
    )
    record = json.loads(record_path.read_text(encoding="utf-8"))
    assert record["target_tree_hash"] == _target_tree_hash(target)
    assert record["authorization_evidence"] == "local-record"
    assert record["fresh_case_confirmed"] is True
    assert record["execution_authorized"] is True
    assert record["attestation_source"] == "explicit_cli_confirmation"
    with pytest.raises(ValueError, match="already exists"):
        create_fresh_case_record(
            target=target, case_id="fresh-fixture", output_root=output_root,
            authorization_evidence="local-record", fresh_case_confirmed=True,
            execute_authorized=True, artifact_roots=(),
            case_registry_root=tmp_path / "case-ledger",
        )


@pytest.mark.parametrize(
    "case_id",
    ["entry-used", "GHSA-used", "entry-prior", "CVE-prior", "entry-excluded"],
)
def test_case_record_rejects_ids_in_public_vulngym_history(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case_id: str,
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "parser.c").write_text("int parse(void) { return 0; }\n", encoding="utf-8")
    monkeypatch.setattr(ablation, "REPO_ROOT", tmp_path)
    history_path = tmp_path / "artifacts" / "course_exam" / "case_selections" / "run" / "case_selection.json"
    selection = {
        "schema": "vulngym-case-selection/1",
        "selected_entry_ids": ["entry-used"],
        "selected_report_ids": ["GHSA-used"],
        "prior_used_entry_ids": ["entry-prior"],
        "prior_used_report_ids": ["CVE-prior"],
        "excluded_repeated_entry_ids": ["entry-excluded"],
        "excluded_repeated_report_ids": [],
    }
    history_path.parent.mkdir(parents=True)
    history_path.write_text(json.dumps(selection), encoding="utf-8")

    with pytest.raises(ValueError, match="already appears in VulnGym selection history"):
        create_fresh_case_record(
            target=target, case_id=case_id, output_root=tmp_path / "results",
            authorization_evidence="local-course-authorization",
            fresh_case_confirmed=True, execute_authorized=True,
            artifact_roots=(), case_registry_root=tmp_path / "registry",
        )


def test_case_history_corruption_fails_closed_before_case_registration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "parser.c").write_text("int parse(void) { return 0; }\n", encoding="utf-8")
    monkeypatch.setattr(ablation, "REPO_ROOT", tmp_path)
    history_path = tmp_path / "artifacts" / "course_exam" / "run" / "case_selection.json"
    history_path.parent.mkdir(parents=True)
    history_path.write_text(json.dumps({"schema": "unknown"}), encoding="utf-8")

    with pytest.raises(ValueError, match="unknown VulnGym case selection schema"):
        create_fresh_case_record(
            target=target, case_id="entry-new", output_root=tmp_path / "results",
            authorization_evidence="local-course-authorization",
            fresh_case_confirmed=True, execute_authorized=True,
            artifact_roots=(), case_registry_root=tmp_path / "registry",
        )
    assert not (tmp_path / "results" / "case_records").exists()


def test_ablation_rechecks_course_history_before_reserving_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "parser.c").write_text("int parse(void) { return 0; }\n", encoding="utf-8")
    monkeypatch.setattr(ablation, "REPO_ROOT", tmp_path)
    output_root = tmp_path / "results"
    case_record = create_fresh_case_record(
        target=target, case_id="fresh-fixture", output_root=output_root,
        authorization_evidence="local-course-authorization",
        fresh_case_confirmed=True, execute_authorized=True,
        artifact_roots=(), case_registry_root=tmp_path / "registry",
    )
    _write_vulngym_selection(
        tmp_path / "artifacts" / "course_exam" / "run" / "case_selection.json",
        case_id="fresh-fixture",
    )

    with pytest.raises(ValueError, match="already appears in VulnGym selection history"):
        run_four_arm_ablation(
            target=target, case_id="fresh-fixture", fresh_case_record=case_record,
            output_root=output_root, rounds=[1], seed=7,
            image="research-base:m1", primary_provider="deepseek",
            primary_model="deepseek-flash", fresh_case_confirmed=True,
            execute_authorized=True, artifact_roots=(),
            case_registry_root=tmp_path / "registry",
            pipeline_runner=lambda *args, **kwargs: pytest.fail("known case must not run"),
        )
    assert not (tmp_path / "registry" / ".case_registry").exists()


def test_cli_creates_case_record_and_forwards_it_to_the_runner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    record_path = tmp_path / "case.json"
    record_path.write_text("{}", encoding="utf-8")
    observed: dict[str, object] = {}

    def fake_create_case_record(**kwargs: object) -> Path:
        observed["registration"] = kwargs
        return record_path

    def fake_run(**kwargs: object) -> Path:
        observed["run"] = kwargs
        return tmp_path / "result"

    monkeypatch.setattr(ablation, "create_fresh_case_record", fake_create_case_record)
    monkeypatch.setattr(ablation, "run_four_arm_ablation", fake_run)
    result = ablation.main([
        "--target", str(target), "--case-id", "fresh-fixture",
        "--fresh-case-confirmed", "--execute",
        "--authorization-evidence", "local-record",
        "--output-root", str(tmp_path / "results"),
        "--rounds", "60,60,120,960", "--random-seed", "7",
    ])

    assert result == 0
    assert observed["registration"]["authorization_evidence"] == "local-record"
    assert observed["run"]["fresh_case_record"] == record_path
    assert observed["run"]["fresh_case_confirmed"] is True
    assert observed["run"]["execute_authorized"] is True
    assert observed["run"]["helper_model_inventory"]["status"] == "verified"


def test_cli_inventory_failure_does_not_register_or_reserve_a_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "parser.c").write_text("int parse(void) { return 0; }\n", encoding="utf-8")
    output_root = tmp_path / "results"

    def unavailable(_: Settings) -> dict[str, object]:
        raise RuntimeError("local test inventory unavailable")

    monkeypatch.setattr(ablation, "inspect_local_helper_models", unavailable)
    with pytest.raises(SystemExit, match="local test inventory unavailable"):
        ablation.main([
            "--target", str(target), "--case-id", "inventory-unavailable",
            "--output-root", str(output_root), "--authorization-evidence", "local test",
            "--rounds", "1200", "--random-seed", "7",
            "--fresh-case-confirmed", "--execute",
        ])

    assert not (output_root / "case_records").exists()
    assert not (output_root / ".case_registry").exists()


def test_runner_inventory_drift_fails_the_arm_and_stops_before_the_next_task(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "parser.c").write_text("int parse(void) { return 0; }\n", encoding="utf-8")
    case_record = _fresh_case_record(
        tmp_path / "case.json", target, case_id="helper-digest-drift",
    )
    settings = Settings(_env_file=None)
    inventory = ablation.inspect_local_helper_models(settings)
    changed = json.loads(json.dumps(inventory))
    changed["roles"]["critic_review"]["manifest_digest"] = "sha256:" + "9" * 64
    calls = 0
    inspections = 0

    def inspect(_: Settings) -> dict[str, object]:
        nonlocal inspections
        inspections += 1
        return inventory if inspections == 1 else changed

    def fake_pipeline(argv: list[str], *, services: object) -> int:
        nonlocal calls
        calls += 1
        _write_formal_outputs(
            Path(argv[argv.index("--out") + 1]),
            target_hash=_target_tree_hash(target), arm_index=1,
            seed=int(argv[argv.index("--random-seed") + 1]),
            image=argv[argv.index("--image") + 1],
        )
        return 0

    monkeypatch.setattr(ablation, "inspect_local_helper_models", inspect)
    result_root = run_four_arm_ablation(
        target=target, case_id="helper-digest-drift",
        fresh_case_record=case_record, output_root=tmp_path / "results",
        rounds=[1], seed=7, image="research-base:m1",
        primary_provider="deepseek", primary_model="deepseek-flash",
        fresh_case_confirmed=True, execute_authorized=True,
        base_settings=settings,
        services_factory=lambda value: SimpleNamespace(settings=value),
        pipeline_runner=fake_pipeline, artifact_roots=(),
        case_registry_root=tmp_path / "case-ledger",
    )

    assert inspections == 2
    assert calls == 1
    manifest = json.loads((result_root / "experiment.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "failed_arm"
    assert manifest["case"]["post_status"] == "consumed"
    assert manifest["runs"][0]["result"]["failure_class"] == "helper_model_identity_changed"
    assert manifest["runs"][0]["result"]["failure_stage"] == "helper_model_identity_postcheck"
    assert manifest["runs"][0]["result"]["helper_model_inventory_check"]["status"] == "identity_changed"
    assert [item["status"] for item in manifest["runs"]] == [
        "failed", "skipped", "skipped", "skipped",
    ]
    assert manifest["protocol"]["local_helper_model_inventory_sha256"].startswith("sha256:")


def test_unknown_usage_is_counted_per_call_not_per_missing_token_field() -> None:
    metrics = _usage_metrics([{
        "usage_status": "available",
        "usage": {"prompt_tokens": 10, "completion_tokens": None},
    }, {
        "usage_status": "unknown",
        "usage": None,
    }])

    assert metrics["unknown_usage_count"] == 2
    assert metrics["known_call_count"] == 0
    assert metrics["prompt_tokens"] == 10
    assert metrics["token_consistency_status"] == "partial"


def test_usage_with_inconsistent_totals_is_not_reported_as_known() -> None:
    metrics = _usage_metrics([{
        "usage_status": "available",
        "usage": {"prompt_tokens": 20, "completion_tokens": 5, "total_tokens": 30},
    }, {
        "usage_status": "available",
        "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12},
    }])

    assert metrics["known_call_count"] == 1
    assert metrics["inconsistent_usage_count"] == 1
    assert metrics["token_consistency_status"] == "inconsistent"


def test_model_call_and_run_identity_artifacts_cannot_escape_arm_root(
    tmp_path: Path,
) -> None:
    arm_root = tmp_path / "arm"
    arm_root.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"purpose": "secret"}), encoding="utf-8")
    evidence_path = arm_root / "evidence.json"
    evidence_path.write_text(json.dumps([{
        "artifact_path": str(outside),
        "data": {"stage": "model_call", "purpose": "research_action"},
    }]), encoding="utf-8")
    records, unresolved = _load_call_records(evidence_path, allowed_root=arm_root)
    assert records == []
    assert unresolved == 1

    external_run_dir = tmp_path / "external-run"
    external_run_dir.mkdir()
    (external_run_dir / "run_identity.json").write_text(
        json.dumps({"target_tree_hash": "should-not-be-read"}), encoding="utf-8",
    )
    (arm_root / "verdict.json").write_text(json.dumps({
        "artifact_directory": str(external_run_dir),
    }), encoding="utf-8")
    (arm_root / "evidence.json").write_text("[]", encoding="utf-8")

    result = collect_run_result(arm_root, wall_seconds=0)
    assert result["run_identity"] == {}
    assert result["run_identity_status"] == "outside_arm_root"
    assert result["model_calls"]["trace_status"] == "complete"


def test_model_call_summary_includes_early_budgeted_calls_when_detail_trace_is_partial(
    tmp_path: Path,
) -> None:
    arm_root = tmp_path / "arm"
    arm_root.mkdir()
    _write_formal_outputs(
        arm_root, target_hash="a" * 64, arm_index=1,
        seed=13, image="research-base:m1",
    )
    run_dir = arm_root / "runs" / "formal-run-1"
    summary_path = run_dir / "workspace" / "campaign_summary.json"
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps({
        "cost_ledger": {
            "llm_calls": 2,
            "stage_calls": {"model": 2},
            "stage_tokens": {"model": 42},
            "stage_tokens_unknown": [],
            "stage_wall": {"model": 3.5},
        },
    }), encoding="utf-8")

    result = collect_run_result(arm_root, wall_seconds=1.0)

    assert result["model_calls"]["count"] == 2
    assert result["model_calls"]["detail_count"] == 1
    assert result["model_calls"]["detail_coverage"] == "partial"
    assert result["model_calls"]["execution_aggregate"] == {
        "source": "workspace/campaign_summary.json/cost_ledger",
        "total_tokens": 42,
        "wall_seconds": 3.5,
        "token_status": "available",
    }


def test_tampered_model_call_artifact_is_excluded_from_identity_and_metrics(
    tmp_path: Path,
) -> None:
    arm_root = tmp_path / "arm"
    arm_root.mkdir()
    _write_formal_outputs(
        arm_root, target_hash="a" * 64, arm_index=1,
        seed=13, image="research-base:m1",
    )
    evidence = json.loads((arm_root / "evidence.json").read_text(encoding="utf-8"))
    call_path = Path(evidence[0]["artifact_path"])
    call_record = json.loads(call_path.read_text(encoding="utf-8"))
    call_record["provider_fingerprint"] = "forged-after-evidence"
    call_path.write_text(json.dumps(call_record), encoding="utf-8")

    result = collect_run_result(arm_root, wall_seconds=1.0)

    assert result["model_calls"]["detail_count"] == 0
    assert result["model_calls"]["unresolved_artifact_count"] == 1
    assert result["model_calls"][
        "primary_model_backend_fingerprint_status"
    ] == "unavailable"


def test_model_call_summary_prefers_identity_bound_final_task_ledger(
    tmp_path: Path,
) -> None:
    arm_root = tmp_path / "arm"
    arm_root.mkdir()
    _write_formal_outputs(
        arm_root, target_hash="a" * 64, arm_index=1,
        seed=13, image="research-base:m1",
    )
    run_dir = arm_root / "runs" / "formal-run-1"
    workspace = run_dir / "workspace"
    snapshot_path = workspace / "campaign_summary.json"
    snapshot_path.write_text(json.dumps({
        "stopped_reason": "candidate_handoff",
        "summary": {"episode_count": 1, "crashes": 1},
        "cost_ledger": {
            "llm_calls": 0,
            "stage_calls": {"model": 0},
            "stage_tokens": {"model": 0},
            "stage_tokens_unknown": [],
            "stage_wall": {"model": 0},
        },
    }), encoding="utf-8")
    final_summary = {
        "schema": "research-campaign-summary-final/1",
        "run_id": "formal-run-1",
        "task_id": "task-1",
        "campaign_snapshot_sha256": hashlib.sha256(
            snapshot_path.read_bytes(),
        ).hexdigest(),
        "stopped_reason": "candidate_handoff",
        "summary": {"episode_count": 1, "crashes": 1},
        "cost_ledger": {
            "llm_calls": 1,
            "stage_calls": {"model": 1},
            "stage_tokens": {"model": 12},
            "stage_tokens_unknown": [],
            "stage_wall": {"model": 0.25},
        },
    }
    (workspace / "campaign_summary_final.json").write_text(
        json.dumps(final_summary), encoding="utf-8",
    )

    result = collect_run_result(arm_root, wall_seconds=1.0)

    assert result["model_calls"]["count"] == 1
    assert result["model_calls"]["detail_count"] == 1
    assert result["model_calls"]["detail_coverage"] == "complete"
    assert result["model_calls"]["execution_aggregate"] == {
        "source": "workspace/campaign_summary_final.json/cost_ledger",
        "total_tokens": 12,
        "wall_seconds": 0.25,
        "token_status": "available",
    }
    assert "campaign_summary_final.json" in result["artifact_sha256"]


def test_invalid_final_campaign_summary_does_not_fall_back_to_stale_snapshot(
    tmp_path: Path,
) -> None:
    arm_root = tmp_path / "arm"
    arm_root.mkdir()
    _write_formal_outputs(
        arm_root, target_hash="a" * 64, arm_index=1,
        seed=13, image="research-base:m1",
    )
    run_dir = arm_root / "runs" / "formal-run-1"
    workspace = run_dir / "workspace"
    (workspace / "campaign_summary_final.json").write_text(json.dumps({
        "schema": "research-campaign-summary-final/1",
        "run_id": "foreign-run",
        "task_id": "task-1",
        "campaign_snapshot_sha256": "0" * 64,
        "cost_ledger": {"llm_calls": 9, "stage_calls": {"model": 9}},
    }), encoding="utf-8")

    result = collect_run_result(arm_root, wall_seconds=1.0)

    assert result["model_calls"]["count"] == 1
    assert result["model_calls"]["execution_aggregate"]["source"] is None


def test_episode_record_is_authoritative_when_campaign_counter_is_zero(
    tmp_path: Path,
) -> None:
    arm_root = tmp_path / "arm"
    arm_root.mkdir()
    _write_formal_outputs(
        arm_root, target_hash="a" * 64, arm_index=1,
        seed=13, image="research-base:m1",
    )
    run_dir = arm_root / "runs" / "formal-run-1"
    workspace = run_dir / "workspace"
    (workspace / "campaign_summary.json").write_text(json.dumps({
        "stopped_reason": "no_signal",
        "summary": {"episode_count": 0, "crashes": 0},
    }), encoding="utf-8")
    episode_dir = workspace / "episodes" / "ep-actual"
    (episode_dir / "episode_record.json").write_text(json.dumps({
        "episode_id": "ep-actual",
        "episode_observation": {
            "status": "completed",
            "coverage_status": "unavailable",
            "crash_count": 0,
            "round_count": 1,
            "rounds": [{
                "round_index": 0,
                "executed": 1234,
                "execution_count_complete": True,
                "crashed": False,
            }],
        },
    }), encoding="utf-8")

    result = collect_run_result(arm_root, wall_seconds=1.0)

    assert result["execution"]["measurement_status"] == "dynamic_observation"
    assert result["execution"]["campaign_episode_count"] == 0
    assert result["execution"]["episode_record_count"] == 1
    assert result["execution"]["episode_count"] == 1
    assert result["execution"]["episode_records"][0]["episode_id"] == "ep-actual"
    assert result["execution"]["episode_records"][0]["record_identity_status"] == "missing"
    assert result["execution"]["episode_records"][0]["record_relative_path"].endswith(
        "episode_record.json"
    )
    assert len(result["execution"]["episode_records"][0]["record_sha256"]) == 64
    assert result["execution"]["execution_count"] == 1234
    assert result["execution"]["execution_count_unknown_rounds"] == 0


def test_episode_artifact_inventory_is_verified_before_dynamic_counts_are_used(
    tmp_path: Path,
) -> None:
    arm_root = tmp_path / "arm"
    arm_root.mkdir()
    _write_formal_outputs(
        arm_root, target_hash="a" * 64, arm_index=1,
        seed=13, image="research-base:m1",
    )
    run_dir = arm_root / "runs" / "formal-run-1"
    episode_dir = run_dir / "workspace" / "episodes" / "ep-actual"
    log_path = episode_dir / "rounds" / "round_0.log"
    log_path.parent.mkdir()
    log_path.write_bytes(b"executed=25\n")
    record_path = episode_dir / "episode_record.json"
    record = json.loads(record_path.read_text(encoding="utf-8"))
    record["file_inventory_schema"] = "content-file-inventory/2"
    record["files"] = [{
        "path": "rounds/round_0.log",
        "size_bytes": log_path.stat().st_size,
        "sha256": hashlib.sha256(log_path.read_bytes()).hexdigest(),
    }]
    record_path.write_text(json.dumps(record), encoding="utf-8")

    verified = collect_run_result(arm_root, wall_seconds=1.0)
    assert verified["execution"]["episode_count"] == 1
    assert verified["execution"]["episode_records"][0][
        "artifact_inventory_status"
    ] == "verified"
    assert verified["execution"]["episode_records"][0][
        "artifact_inventory_file_count"
    ] == 1

    log_path.write_bytes(b"tampered\n")
    rejected = collect_run_result(arm_root, wall_seconds=1.0)
    assert rejected["execution"]["episode_count"] is None
    assert rejected["execution"]["rejected_episode_artifact_record_count"] == 1


def test_campaign_offline_counts_do_not_fabricate_dynamic_observations(
    tmp_path: Path,
) -> None:
    arm_root = tmp_path / "arm"
    arm_root.mkdir()
    _write_formal_outputs(
        arm_root, target_hash="a" * 64, arm_index=1,
        seed=13, image="research-base:m1", episode=False,
    )
    run_dir = arm_root / "runs" / "formal-run-1"
    (run_dir / "workspace" / "campaign_summary.json").write_text(json.dumps({
        "stopped_reason": "campaign_complete",
        "summary": {"episode_count": 7, "crashes": 3},
    }), encoding="utf-8")

    result = collect_run_result(arm_root, wall_seconds=1.0)

    assert result["execution"]["measurement_status"] == "no_dynamic_observation"
    assert result["execution"]["episode_count"] is None
    assert result["execution"]["crash_count"] is None
    assert result["execution"]["campaign_offline_mutation_count"] == 7
    assert result["execution"]["campaign_crash_count"] == 3


def test_local_helper_calls_are_counted_by_provider_and_role(tmp_path: Path) -> None:
    arm_root = tmp_path / "arm"
    arm_root.mkdir()
    _write_formal_outputs(
        arm_root, target_hash="a" * 64, arm_index=1,
        seed=13, image="research-base:m1", helper_calls=[
            {"purpose": "fact_extract", "provider": "OllamaLocalLLM",
             "status": "validated_success"},
            {"purpose": "critic", "provider": "ollama",
             "status": "provider_error"},
            {"purpose": "fact_extract", "provider": "deepseek",
             "status": "validated_success"},
        ],
    )

    result = collect_run_result(arm_root, wall_seconds=1.0)

    assert result["model_calls"]["local_fact_helper_call_count"] == 1
    assert result["model_calls"]["local_fact_helper_validated_count"] == 1
    assert result["model_calls"]["local_critic_helper_call_count"] == 1
    assert result["model_calls"]["local_critic_helper_validated_count"] == 0


def test_helper_delivery_counts_only_hash_bound_context_and_primary_use(
    tmp_path: Path,
) -> None:
    arm_root = tmp_path / "arm"
    arm_root.mkdir()
    manifest_path = arm_root / "context_manifests" / "manifest-1.json"
    manifest_path.parent.mkdir()
    manifest = {
        "context_manifest_id": "manifest-1",
        "run_id": "run-1",
        "task_id": "task-1",
        "purpose": "action_select",
        "fact_compaction": {"status": "applied"},
        "local_fact_extract": {"status": "validated_success"},
        "local_critic": {
            "status": "validated_success", "advisory": {"experiment_action": "probe_seed"},
        },
    }
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    manifest_sha256 = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    (arm_root / "evidence.json").write_text(json.dumps([
        {
            "task_id": "task-1",
            "artifact_path": str(manifest_path),
            "data": {
                "stage": "model_context_manifest", "run_id": "run-1",
                "context_manifest_id": "manifest-1",
                "artifact_sha256": manifest_sha256,
            },
        },
        {
            "task_id": "task-1",
            "data": {
                "stage": "turn_decision", "run_id": "run-1",
                "steps": [{"facts": {"focus_action_reasoning": {
                    "context_manifest_ref": {
                        "context_manifest_id": "manifest-1",
                    },
                    "helper_disposition": "used",
                }}}],
            },
        },
    ]), encoding="utf-8")

    metrics = ablation._collect_helper_delivery_metrics(
        arm_root / "evidence.json", allowed_root=arm_root,
        expected_run_id="run-1", expected_task_id="task-1",
    )
    assert metrics["local_fact_projection_applied_count"] == 1
    assert metrics["local_fact_helper_consumed_count"] == 1
    assert metrics["local_critic_validated_context_count"] == 1
    assert metrics["local_critic_helper_consumed_count"] == 1
    assert metrics["helper_bundle_disposition_used_count"] == 1

    manifest_path.write_text(json.dumps({**manifest, "fact_compaction": {
        "status": "projection_rejected",
    }}), encoding="utf-8")
    tampered = ablation._collect_helper_delivery_metrics(
        arm_root / "evidence.json", allowed_root=arm_root,
        expected_run_id="run-1", expected_task_id="task-1",
    )
    assert tampered["helper_context_manifest_unverified_count"] == 1
    assert tampered["local_fact_projection_applied_count"] == 0


def test_helper_delivery_metrics_keep_fact_use_when_critic_is_rejected(
    tmp_path: Path,
) -> None:
    arm_root = tmp_path / "mixed-helper-arm"
    arm_root.mkdir()
    manifest_path = arm_root / "context-manifest.json"
    manifest = {
        "context_manifest_id": "manifest-mixed",
        "run_id": "run-mixed",
        "task_id": "task-mixed",
        "purpose": "action_select",
        "fact_compaction": {"status": "applied"},
        "local_fact_extract": {"status": "validated_success"},
        "local_critic": {
            "status": "validated_success",
            "advisory": {"experiment_action": "probe_seed"},
        },
    }
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    (arm_root / "evidence.json").write_text(json.dumps([
        {
            "task_id": "task-mixed",
            "artifact_path": str(manifest_path),
            "data": {
                "stage": "model_context_manifest",
                "run_id": "run-mixed",
                "context_manifest_id": "manifest-mixed",
                "artifact_sha256": hashlib.sha256(
                    manifest_path.read_bytes()
                ).hexdigest(),
            },
        },
        {
            "task_id": "task-mixed",
            "data": {
                "stage": "turn_decision",
                "run_id": "run-mixed",
                "steps": [{"facts": {"focus_action_reasoning": {
                    "context_manifest_ref": {
                        "context_manifest_id": "manifest-mixed",
                    },
                    "helper_disposition": "mixed",
                    "helper_dispositions": [
                        {
                            "role": "fact_extraction",
                            "disposition": "used",
                            "reason": "The source selection narrowed the lead.",
                        },
                        {
                            "role": "critic_review",
                            "disposition": "rejected",
                            "reason": "The advisory lacked evidence.",
                        },
                    ],
                }} }],
            },
        },
    ]), encoding="utf-8")

    metrics = ablation._collect_helper_delivery_metrics(
        arm_root / "evidence.json",
        allowed_root=arm_root,
        expected_run_id="run-mixed",
        expected_task_id="task-mixed",
    )

    assert metrics["local_fact_projection_applied_count"] == 1
    assert metrics["local_fact_helper_consumed_count"] == 1
    assert metrics["local_critic_validated_context_count"] == 1
    assert metrics["local_critic_helper_consumed_count"] == 0
    assert metrics["helper_bundle_disposition_mixed_count"] == 1
    assert metrics["helper_bundle_disposition_used_count"] == 0
    assert metrics["helper_bundle_disposition_rejected_count"] == 0
    assert metrics["helper_context_manifest_unverified_count"] == 0


def test_pair_protocol_binds_complete_post_identity_and_helper_delivery() -> None:
    identity = {
        "target_tree_hash": "a" * 64,
        "image_digest": "sha256:" + "b" * 64,
        "image": "research-base:m1",
        "code_manifest_tree_hash": "c" * 64,
        "code_commit": "f" * 40,
        "code_tree_hash": "1234567890abcdef",
        "harness_hash": "1" * 64,
        "seed_corpus_hash": "2" * 64,
        "build_config": "harness-v0",
        "sanitizer": "address,undefined,fuzzer",
        "toolchain": ["clang 18.1.3"],
        "model_generation_enabled": False,
        "harness_generation_requested": False,
        "harness_model_call_count": 0,
        "llm_seed_generation_enabled": False,
        "llm_seed_generation_call_count": 0,
        "model_digest": "sha256:" + "d" * 64,
        "llm_provider": "deepseek",
        "llm_model": "deepseek-flash",
        "research_random_seed": 71,
        "runner_identity_sha256": "e" * 64,
        "target_input_constraints_status": "absent",
        "target_input_constraints_sha256": (
            ablation.collect_target_input_constraints_identity(None)["sha256"]
        ),
    }
    baseline = {
        "run_id": "control-run", "return_status": "completed",
        "task_status": "completed", "run_identity": identity,
        "finding_count": 0,
        "model_calls": {"count": 2}, "execution": {"episode_count": 1},
        "artifact_sha256": {"verdict.json": "f" * 64},
    }
    treatment = {
        **baseline,
        "run_id": "treatment-run",
        "model_calls": {
            "count": 3, "local_fact_helper_call_count": 1,
            "local_fact_helper_validated_count": 1,
            "local_fact_projection_applied_count": 1,
            "local_fact_helper_consumed_count": 1,
        },
    }

    protocol = _pair_protocol(
        experiment_id="fresh-helper-case", case_id="fresh-case",
        prior_status="unseen", authorization_status="authorized",
        baseline=baseline, treatment=treatment,
        treatment_arm="plus_3b_facts", pair_id="pair-0", seed=71,
        rounds=[300, 300, 600], image="research-base:m1",
        local_helper_model_inventory_sha256="sha256:" + "a" * 64,
    )

    control_run, treatment_run = protocol["runs"]
    assert control_run["post_identity"] == control_run["identity"]
    assert treatment_run["post_identity"] == treatment_run["identity"]
    assert treatment_run["identity"]["runner_config_hash"] == "e" * 64
    for field in (
        "identity.harness_hash", "identity.seed_corpus_hash",
        "identity.build_config", "identity.sanitizer", "identity.toolchain",
        "identity.model_identity_fingerprint",
    ):
        assert field in protocol["protocol"]["controlled_fields"]
    assert control_run["identity"]["model_identity_fingerprint"] == {
        "kind": "model_content_digest", "value": "sha256:" + "d" * 64,
    }
    assert protocol["protocol"]["treatment_delivery_gate"]["required_metrics"] == {
        "local_fact_helper_validated_count": 1,
        "local_fact_projection_applied_count": 1,
        "local_fact_helper_consumed_count": 1,
    }
    report = ablation.build_experiment_report(protocol)
    assert report["identity_comparable"] is True
    assert report["treatment_delivery"]["status"] == "delivered"

    mismatched_treatment = {
        **treatment,
        "run_identity": {**identity, "harness_hash": "9" * 64},
    }
    mismatched_protocol = ablation._pair_protocol(
        experiment_id="fresh-helper-case", case_id="fresh-case",
        prior_status="unseen", authorization_status="authorized",
        baseline=baseline, treatment=mismatched_treatment,
        treatment_arm="plus_3b_facts", pair_id="pair-harness-mismatch",
        seed=71, rounds=[300, 300, 600], image="research-base:m1",
        local_helper_model_inventory_sha256="sha256:" + "a" * 64,
    )
    mismatched_report = ablation.build_experiment_report(mismatched_protocol)
    assert mismatched_report["identity_comparable"] is False
    assert any(
        "identity.harness_hash' differs" in reason
        for reason in mismatched_report["comparison_eligibility_reasons"]
    )


def test_gated_treatment_requires_independent_consumption_of_both_roles() -> None:
    identity = {
        "target_tree_hash": "a" * 64,
        "image_digest": "sha256:" + "b" * 64,
        "image": "research-base:m1",
        "code_manifest_tree_hash": "c" * 64,
        "code_commit": "f" * 40,
        "code_tree_hash": "1234567890abcdef",
        "harness_hash": "1" * 64,
        "seed_corpus_hash": "2" * 64,
        "build_config": "harness-v0",
        "sanitizer": "address,undefined,fuzzer",
        "toolchain": ["clang 18.1.3"],
        "model_generation_enabled": False,
        "harness_generation_requested": False,
        "harness_model_call_count": 0,
        "llm_seed_generation_enabled": False,
        "llm_seed_generation_call_count": 0,
        "model_digest": "sha256:" + "d" * 64,
        "llm_provider": "deepseek",
        "llm_model": "deepseek-flash",
        "research_random_seed": 71,
        "runner_identity_sha256": "e" * 64,
    }
    baseline = {
        "run_id": "control-run",
        "return_status": "completed",
        "task_status": "completed",
        "run_identity": identity,
        "finding_count": 0,
        "model_calls": {"count": 1},
        "execution": {"episode_count": 1},
        "artifact_sha256": {"verdict.json": "f" * 64},
    }
    shared = {
        "count": 3,
        "local_fact_helper_call_count": 1,
        "local_fact_helper_validated_count": 1,
        "local_fact_projection_applied_count": 1,
        "local_fact_helper_consumed_count": 1,
        "local_critic_helper_call_count": 1,
        "local_critic_helper_validated_count": 1,
        "local_critic_validated_context_count": 1,
        "local_critic_helper_consumed_count": 0,
        "helper_bundle_disposition_rejected_count": 1,
    }
    rejected_protocol = ablation._pair_protocol(
        experiment_id="fresh-helper-case",
        case_id="fresh-case",
        prior_status="unseen",
        authorization_status="authorized",
        baseline=baseline,
        treatment={
            **baseline,
            "run_id": "gated-rejected-run",
            "model_calls": shared,
        },
        treatment_arm="gated_3b_7b",
        pair_id="pair-gated-rejected",
        seed=71,
        rounds=[300, 300, 600],
        image="research-base:m1",
    )
    required = rejected_protocol["protocol"]["treatment_delivery_gate"][
        "required_metrics"
    ]
    assert required["local_fact_helper_consumed_count"] == 1
    assert required["local_critic_helper_consumed_count"] == 1
    assert "helper_bundle_disposition_used_count" not in required
    rejected_report = ablation.build_experiment_report(rejected_protocol)
    assert rejected_report["treatment_delivery"]["status"] == "not_delivered"

    both_consumed = {
        **shared,
        "local_critic_helper_consumed_count": 1,
    }
    delivered_protocol = ablation._pair_protocol(
        experiment_id="fresh-helper-case",
        case_id="fresh-case",
        prior_status="unseen",
        authorization_status="authorized",
        baseline=baseline,
        treatment={
            **baseline,
            "run_id": "gated-consumed-run",
            "model_calls": both_consumed,
        },
        treatment_arm="gated_3b_7b",
        pair_id="pair-gated-consumed",
        seed=71,
        rounds=[300, 300, 600],
        image="research-base:m1",
    )
    delivered_report = ablation.build_experiment_report(delivered_protocol)
    assert delivered_report["treatment_delivery"]["status"] == "delivered"


def test_hosted_primary_model_identity_uses_observed_backend_fingerprint() -> None:
    identity = {
        "llm_provider": "deepseek",
        "llm_model": "deepseek-flash",
        "model_digest": "unavailable:provider_does_not_expose_local_digest",
    }
    calls = [
        {
            "provider": "DeepSeekAdapter",
            "model": "deepseek-flash",
            "provider_fingerprint": "backend-a1b2",
        },
        {
            "provider": "deepseek",
            "model": "deepseek-flash",
            "provider_fingerprint": "backend-a1b2",
        },
    ]

    fingerprint, status, observed = _primary_model_identity_fingerprint(
        identity, calls,
    )

    assert fingerprint == {
        "kind": "provider_backend_fingerprint", "value": "backend-a1b2",
    }
    assert status == "single_provider_fingerprint"
    assert observed == ["backend-a1b2"]

    mixed_fingerprint, mixed_status, mixed = _primary_model_identity_fingerprint(
        identity,
        [*calls, {**calls[0], "provider_fingerprint": "backend-c3d4"}],
    )
    assert mixed_fingerprint is None
    assert mixed_status == "mixed_provider_fingerprints"
    assert mixed == ["backend-a1b2", "backend-c3d4"]

    unavailable, unavailable_status, _ = _primary_model_identity_fingerprint(
        identity,
        [{key: value for key, value in calls[0].items()
          if key != "provider_fingerprint"}],
    )
    assert unavailable is None
    assert unavailable_status == "unavailable"


def test_four_arm_runner_uses_formal_cli_and_writes_paired_reports(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "parser.c").write_text("int parse(void) { return 0; }\n", encoding="utf-8")
    case_record = _fresh_case_record(tmp_path / "case.json", target)
    output_root = tmp_path / "results"
    target_input_constraints = {
        "default": "json_field=data; capacity=32; length_unit=utf8_bytes",
        "src/parser.c:12": (
            "binary_length_field_offset=2; width=1; endian=little; "
            "capacity=8; payload_offset=3; magic_hex=5243; length_unit=bytes"
        ),
    }
    observed: list[tuple[list[str], object, Settings]] = []

    def make_services(settings: Settings) -> object:
        return SimpleNamespace(settings=settings)

    def fake_pipeline(argv: list[str], *, services: object) -> int:
        out = Path(argv[argv.index("--out") + 1])
        arm_index = len(observed) + 1
        observed.append((list(argv), services, services.settings))
        constraints_identity = None
        if "--target-input-constraints" in argv:
            constraints_path = Path(
                argv[argv.index("--target-input-constraints") + 1]
            )
            constraints_identity = ablation.collect_target_input_constraints_identity(
                ablation.load_target_input_constraints(constraints_path),
            )
        _write_formal_outputs(
            out,
            target_hash=_target_tree_hash(target),
            arm_index=arm_index,
            seed=int(argv[argv.index("--random-seed") + 1]),
            image=argv[argv.index("--image") + 1],
            target_input_constraints_identity=constraints_identity,
        )
        return 0

    result_root = run_four_arm_ablation(
        target=target,
        case_id="fresh-fixture",
        fresh_case_record=case_record,
        output_root=output_root,
        rounds=[3, 4],
        seed=741,
        image="research-base:m1",
        primary_provider="deepseek",
        primary_model="deepseek-flash",
        fresh_case_confirmed=True,
        execute_authorized=True,
        target_input_constraints=target_input_constraints,
        base_settings=Settings(),
        services_factory=make_services,
        pipeline_runner=fake_pipeline,
        artifact_roots=(),
        case_registry_root=tmp_path / "case-ledger",
    )

    assert len(observed) == 4
    assert [settings for _, _, settings in observed] == [
        arm_settings(
            Settings(), arm=arm, arm_root=result_root / arm,
            primary_provider="deepseek", primary_model="deepseek-flash",
        )
        for arm in ARM_CONFIGS
    ]
    for argv, _, _ in observed:
        assert "--execute" in argv
        assert "--no-generate-harness" in argv
        assert "--no-llm-guided-seeds" in argv
        assert argv[argv.index("--provider") + 1] == "deepseek"
        assert argv[argv.index("--rounds") + 1] == "3,4"
        assert argv[argv.index("--random-seed") + 1] == "741"
        assert argv[argv.index("--image") + 1] == "research-base:m1"
        assert argv[argv.index("--model") + 1] == "deepseek-flash"
        assert "--target-input-constraints" in argv
        constraints_path = Path(
            argv[argv.index("--target-input-constraints") + 1]
        )
        assert constraints_path == result_root / "target_input_constraints.json"
    assert len({argv[argv.index("--out") + 1] for argv, _, _ in observed}) == 4

    manifest = json.loads((result_root / "experiment.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "completed"
    assert manifest["protocol"]["harness_generation_enabled"] is False
    assert manifest["protocol"]["local_helper_model_inventory_sha256"].startswith("sha256:")
    constraints_manifest = manifest["protocol"]["target_input_constraints"]
    assert constraints_manifest["status"] == "available"
    assert constraints_manifest["artifact_path"] == "target_input_constraints.json"
    assert constraints_manifest["artifact_sha256"] == ablation._sha256(
        result_root / "target_input_constraints.json"
    )
    assert manifest["case"]["post_status"] == "consumed"
    assert manifest["case"]["record_sha256"]
    assert [item["status"] for item in manifest["runs"]] == ["completed"] * 4
    assert all(
        item["result"]["identity_check"]["status"] == "no_known_mismatch"
        for item in manifest["runs"]
    )
    assert all(
        item["result"]["run_identity"]["target_input_constraints_sha256"]
        == constraints_manifest["sha256"]
        for item in manifest["runs"]
    )
    assert manifest["runs"][0]["result"]["model_calls"]["count"] == 1
    assert manifest["runs"][0]["result"]["model_calls"]["usage"]["total_tokens"] == 12
    assert manifest["runs"][0]["result"]["model_calls"]["usage"]["known_call_count"] == 1
    for pair in manifest["pairwise_reports"].values():
        report = json.loads((result_root / pair["report"]).read_text(encoding="utf-8"))
        assert report["causal_comparison_eligible"] is False
        pair_protocol = json.loads((result_root / pair["protocol"]).read_text(encoding="utf-8"))
        assert "identity.target_input_constraints_sha256" in pair_protocol[
            "protocol"
        ]["controlled_fields"]
        assert "identity.local_helper_model_inventory_sha256" in pair_protocol[
            "protocol"
        ]["controlled_fields"]
        assert all(
            run["identity"]["local_helper_model_inventory_sha256"]
            == manifest["protocol"]["local_helper_model_inventory_sha256"]
            for run in pair_protocol["runs"]
        )
    fact_pair = manifest["pairwise_reports"]["plus_3b_facts"]
    fact_report = json.loads((result_root / fact_pair["report"]).read_text(encoding="utf-8"))
    assert any(
        "identity.harness_hash' differs" in reason
        for reason in fact_report["comparison_eligibility_reasons"]
    )
    reservation = json.loads(
        next((tmp_path / "case-ledger" / ".case_registry").glob("*.json")).read_text(encoding="utf-8")
    )
    assert reservation["status"] == "consumed"
    with pytest.raises(ValueError, match="already registered"):
        run_four_arm_ablation(
            target=target, case_id="fresh-fixture", fresh_case_record=case_record,
            output_root=output_root, rounds=[3, 4], seed=741,
            image="research-base:m1", primary_provider="deepseek",
            primary_model="deepseek-flash", fresh_case_confirmed=True,
            execute_authorized=True, base_settings=Settings(),
            services_factory=make_services,
            pipeline_runner=lambda *args, **kwargs: pytest.fail("consumed case must not rerun"),
            artifact_roots=(), case_registry_root=tmp_path / "case-ledger",
        )


def test_four_arm_runner_rejects_formal_run_identity_without_recipe_hash(
    tmp_path: Path,
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "parser.c").write_text(
        "int parse(void) { return 0; }\n", encoding="utf-8",
    )
    case_record = _fresh_case_record(
        tmp_path / "case.json", target, case_id="recipe-identity-missing",
    )
    constraints = {
        "default": "json_field=data; capacity=32; length_unit=utf8_bytes",
    }
    calls = 0

    def fake_pipeline(argv: list[str], *, services: object) -> int:
        nonlocal calls
        calls += 1
        _write_formal_outputs(
            Path(argv[argv.index("--out") + 1]),
            target_hash=_target_tree_hash(target), arm_index=1,
            seed=int(argv[argv.index("--random-seed") + 1]),
            image=argv[argv.index("--image") + 1],
        )
        return 0

    result_root = run_four_arm_ablation(
        target=target, case_id="recipe-identity-missing",
        fresh_case_record=case_record, output_root=tmp_path / "results",
        rounds=[1], seed=23, image="research-base:m1",
        primary_provider="deepseek", primary_model="deepseek-flash",
        fresh_case_confirmed=True, execute_authorized=True,
        target_input_constraints=constraints,
        base_settings=Settings(),
        services_factory=lambda settings: SimpleNamespace(settings=settings),
        pipeline_runner=fake_pipeline, artifact_roots=(),
        case_registry_root=tmp_path / "case-ledger",
    )

    manifest = json.loads((result_root / "experiment.json").read_text(encoding="utf-8"))
    assert calls == 1
    assert manifest["status"] == "failed_arm"
    assert manifest["runs"][0]["result"]["identity_check"]["mismatches"] == [
        "target_input_constraints",
    ]
    assert [item["status"] for item in manifest["runs"]] == [
        "failed", "skipped", "skipped", "skipped",
    ]
    assert manifest["case"]["post_status"] == "consumed"


def test_four_arm_runner_stops_when_shared_recipe_snapshot_changes(
    tmp_path: Path,
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "parser.c").write_text(
        "int parse(void) { return 0; }\n", encoding="utf-8",
    )
    case_record = _fresh_case_record(
        tmp_path / "case.json", target, case_id="recipe-snapshot-drift",
    )
    constraints = {
        "default": "json_field=data; capacity=32; length_unit=utf8_bytes",
    }
    calls = 0

    def fake_pipeline(argv: list[str], *, services: object) -> int:
        nonlocal calls
        calls += 1
        recipe_path = Path(
            argv[argv.index("--target-input-constraints") + 1]
        )
        identity = ablation.collect_target_input_constraints_identity(
            ablation.load_target_input_constraints(recipe_path),
        )
        _write_formal_outputs(
            Path(argv[argv.index("--out") + 1]),
            target_hash=_target_tree_hash(target), arm_index=1,
            seed=int(argv[argv.index("--random-seed") + 1]),
            image=argv[argv.index("--image") + 1],
            target_input_constraints_identity=identity,
        )
        recipe_path.write_text(json.dumps({
            "default": "json_field=data; capacity=64; length_unit=utf8_bytes",
        }), encoding="utf-8")
        return 0

    result_root = run_four_arm_ablation(
        target=target, case_id="recipe-snapshot-drift",
        fresh_case_record=case_record, output_root=tmp_path / "results",
        rounds=[1], seed=29, image="research-base:m1",
        primary_provider="deepseek", primary_model="deepseek-flash",
        fresh_case_confirmed=True, execute_authorized=True,
        target_input_constraints=constraints,
        base_settings=Settings(),
        services_factory=lambda settings: SimpleNamespace(settings=settings),
        pipeline_runner=fake_pipeline, artifact_roots=(),
        case_registry_root=tmp_path / "case-ledger",
    )

    manifest = json.loads((result_root / "experiment.json").read_text(encoding="utf-8"))
    assert calls == 1
    assert manifest["status"] == "failed_arm"
    assert manifest["runs"][0]["result"]["failure_class"] == "RuntimeError"
    assert manifest["runs"][0]["result"]["failure_stage"] == "formal_task_cli"
    assert [item["status"] for item in manifest["runs"]] == [
        "failed", "skipped", "skipped", "skipped",
    ]
    assert manifest["case"]["post_status"] == "consumed"


def test_first_arm_failure_consumes_case_and_skips_the_remaining_arms(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "parser.c").write_text("int parse(void) { return 0; }\n", encoding="utf-8")
    case_record = _fresh_case_record(tmp_path / "case.json", target)
    calls = 0

    def fake_pipeline(argv: list[str], *, services: object) -> int:
        nonlocal calls
        calls += 1
        return 3

    result_root = run_four_arm_ablation(
        target=target,
        case_id="fresh-fixture",
        fresh_case_record=case_record,
        output_root=tmp_path / "results",
        rounds=[1], seed=17, image="research-base:m1",
        primary_provider="deepseek", primary_model="deepseek-flash",
        fresh_case_confirmed=True, execute_authorized=True,
        base_settings=Settings(),
        services_factory=lambda settings: SimpleNamespace(settings=settings),
        pipeline_runner=fake_pipeline, artifact_roots=(),
        case_registry_root=tmp_path / "case-ledger",
    )

    manifest = json.loads((result_root / "experiment.json").read_text(encoding="utf-8"))
    assert calls == 1
    assert manifest["status"] == "failed_arm"
    assert manifest["case"]["post_status"] == "consumed"
    assert [item["status"] for item in manifest["runs"]] == [
        "failed", "skipped", "skipped", "skipped",
    ]


def test_exception_result_records_the_formal_stage_without_raw_exception_text(
    tmp_path: Path,
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "parser.c").write_text("int parse(void) { return 0; }\n", encoding="utf-8")
    case_record = _fresh_case_record(tmp_path / "case.json", target)

    result_root = run_four_arm_ablation(
        target=target, case_id="fresh-fixture", fresh_case_record=case_record,
        output_root=tmp_path / "results", rounds=[1], seed=19,
        image="research-base:m1", primary_provider="deepseek",
        primary_model="deepseek-flash", fresh_case_confirmed=True,
        execute_authorized=True, base_settings=Settings(_env_file=None),
        services_factory=lambda settings: SimpleNamespace(settings=settings),
        pipeline_runner=lambda *args, **kwargs: (_ for _ in ()).throw(TypeError("diagnostic")),
        artifact_roots=(), case_registry_root=tmp_path / "case-ledger",
    )

    manifest = json.loads((result_root / "experiment.json").read_text(encoding="utf-8"))
    failure = manifest["runs"][0]["result"]
    assert failure["failure_class"] == "TypeError"
    assert failure["failure_stage"] == "formal_task_cli"
    assert "diagnostic" not in failure


def test_budget_deferred_arm_is_not_counted_as_a_completed_ablation(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "parser.c").write_text("int parse(void) { return 0; }\n", encoding="utf-8")
    case_record = _fresh_case_record(tmp_path / "case.json", target)
    calls = 0

    def budget_deferred_pipeline(argv: list[str], *, services: object) -> int:
        nonlocal calls
        calls += 1
        arm_root = Path(argv[argv.index("--out") + 1])
        _write_formal_outputs(
            arm_root, target_hash=_target_tree_hash(target), arm_index=calls,
            seed=int(argv[argv.index("--random-seed") + 1]),
            image=argv[argv.index("--image") + 1],
            episode=False,
        )
        run_dir = arm_root / "runs" / f"formal-run-{calls}"
        (run_dir / "workspace" / "campaign_summary.json").write_text(json.dumps({
            "stopped_reason": "budget_exhausted",
            "summary": {"episode_count": 0, "crashes": 0},
            "cost_ledger": {"stage_calls": {"model": 1}},
        }), encoding="utf-8")
        return 0

    result_root = run_four_arm_ablation(
        target=target, case_id="fresh-fixture", fresh_case_record=case_record,
        output_root=tmp_path / "results", rounds=[1], seed=23,
        image="research-base:m1", primary_provider="deepseek",
        primary_model="deepseek-flash", fresh_case_confirmed=True,
        execute_authorized=True, base_settings=Settings(_env_file=None),
        services_factory=lambda settings: SimpleNamespace(settings=settings),
        pipeline_runner=budget_deferred_pipeline,
        artifact_roots=(), case_registry_root=tmp_path / "case-ledger",
    )

    manifest = json.loads((result_root / "experiment.json").read_text(encoding="utf-8"))
    first = manifest["runs"][0]
    assert calls == 1
    assert manifest["status"] == "failed_arm"
    assert first["status"] == "failed"
    assert first["result"]["task_status"] == "completed"
    assert first["result"]["execution"]["measurement_status"] == "budget_deferred"
    assert first["result"]["failure_class"] == "dynamic_measurement_deferred_by_budget"
    assert [item["status"] for item in manifest["runs"]] == [
        "failed", "skipped", "skipped", "skipped",
    ]


def test_stale_or_unseen_unconfirmed_case_record_blocks_before_formal_task(
    tmp_path: Path,
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "parser.c").write_text("int parse(void) { return 0; }\n", encoding="utf-8")
    case_record = _fresh_case_record(tmp_path / "case.json", target)
    record = json.loads(case_record.read_text(encoding="utf-8"))
    record["prior_status"] = "consumed"
    case_record.write_text(json.dumps(record), encoding="utf-8")

    with pytest.raises(ValueError, match="stale, consumed, unauthorized"):
        run_four_arm_ablation(
            target=target, case_id="fresh-fixture", fresh_case_record=case_record,
            output_root=tmp_path / "results", rounds=[1], seed=1,
            image="research-base:m1", primary_provider="deepseek",
            primary_model="deepseek-flash", fresh_case_confirmed=True,
            execute_authorized=True, base_settings=Settings(),
            services_factory=lambda settings: SimpleNamespace(settings=settings),
            pipeline_runner=lambda *args, **kwargs: pytest.fail("formal task must not start"),
            artifact_roots=(), case_registry_root=tmp_path / "case-ledger",
        )


def test_aggregate_budget_cap_blocks_before_reserving_or_starting_a_task(
    tmp_path: Path,
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "parser.c").write_text("int parse(void) { return 0; }\n", encoding="utf-8")
    case_record = _fresh_case_record(tmp_path / "case.json", target)
    registry = tmp_path / "case-ledger"

    with pytest.raises(ValueError, match="exceeds cap"):
        run_four_arm_ablation(
            target=target, case_id="fresh-fixture", fresh_case_record=case_record,
            output_root=tmp_path / "results", rounds=[3_600] * 8, seed=1,
            image="research-base:m1", primary_provider="deepseek",
            primary_model="deepseek-flash", fresh_case_confirmed=True,
            execute_authorized=True, base_settings=Settings(),
            services_factory=lambda settings: SimpleNamespace(settings=settings),
            pipeline_runner=lambda *args, **kwargs: pytest.fail("over-budget task must not start"),
            artifact_roots=(), case_registry_root=registry,
        )

    assert not registry.exists()
