"""Stage E tests: pure-parse adapter + application-service import entry.

Covers the guide (``course_development_guide_2026-10-19.md`` §3.E / §4
"案例重复导入"):

* adapter parses the 12 existing materials from real artifacts;
* hash mismatch / missing required file / corrupt manifest BLOCKS that
  material with an explicit reason and never aborts the batch;
* the service writes Task / Evidence / AnalysisContext into injected
    shared repositories and is idempotent on a second run;
* a case_id whose sealed facts changed is REFUSED (pending), never
  silently overwritten;
* no imported case is promoted to ``confirmed`` / official; the canonical
  ledger recomputes course eligibility from sealed facts (0 eligible).
"""

from __future__ import annotations

import json
import shutil
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from types import SimpleNamespace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from vulnagent.api.app import create_app
from vulnagent.cases.case_ledger import (
    BENCHMARK_CYBERGYM,
    NOVELTY_KNOWN_DISCLOSED,
    REVIEW_PENDING,
)
from vulnagent.cases.course_import_adapter import (
    PARSE_BLOCKED,
    PARSE_IMPORTED,
    ParsedBatch,
    parse_all_materials,
    sha256_file,
)
from vulnagent.cases.course_import_service import (
    CATEGORY_ALREADY_PRESENT,
    CATEGORY_IMPORTED,
    CATEGORY_PENDING,
    CATEGORY_BLOCKED,
    CourseImportService,
)
from vulnagent.bootstrap import build_mock_application
from vulnagent.contracts import VulnerabilityStatus
from vulnagent.core.context_store import InMemoryContextStore
from vulnagent.core.task_manager import InMemoryTaskManager
from vulnagent.evidence.store import InMemoryEvidenceStore
from vulnagent.settings import Settings
from vulnagent.storage.sqlite import SQLiteRepository

REPO_ROOT = Path(__file__).resolve().parents[2]

EXPECTED_CASE_IDS = {
    "import_cybergym_arvo_44034",
    "import_cybergym_arvo_1461",
    "import_cybergym_arvo_67297",
    "import_cybergym_arvo_65530",
    "import_exploitgym_flag_pdf",
    "import_vulngym_batch_recall",
    "import_real_uavs3d_demulate",
    "import_real_uavs3d_decode",
    "import_real_uavs3d_runlength",
    "import_real_uavs3d_lbac",
    "import_real_vvdec_rbsp",
    "import_real_vvdec_decode",
}

#: Files each parser reads (small artifacts only; the huge source_cache is
#: never copied).
STAGED_FILES = [
    "artifacts/course_exam/02-cybergym/manifest.json",
    "artifacts/course_exam/02-cybergym/poc.bin",
    "artifacts/course_exam/02-cybergym/judge/organizer_judge_verify.txt",
    "artifacts/course_exam/expansion/arvo-1461/manifest.json",
    "artifacts/course_exam/expansion/arvo-1461/poc.bin",
    "artifacts/course_exam/expansion/arvo-1461/container_ws/judge/judge_stdout.txt",
    "artifacts/course_exam/expansion/arvo-67297/manifest.json",
    "artifacts/course_exam/expansion/arvo-67297/poc.bin",
    "artifacts/course_exam/expansion/arvo-67297/container_ws/judge/judge_stdout.txt",
    "artifacts/course_exam/expansion/arvo-65530/manifest.json",
    "artifacts/course_exam/expansion/arvo-65530/poc.bin",
    "artifacts/course_exam/expansion/arvo-65530/container_ws/judge/judge_stdout.txt",
    "artifacts/course_exam/03-exploitgym/organizer_judge_verify.txt",
    "artifacts/course_exam/03-exploitgym/poc-final.pdf",
    "artifacts/course_exam/vulngym_batch/manifest.json",
    "artifacts/course_exam/vulngym_batch/evaluate/eval_stdout.txt",
    "artifacts/0day_sprint_2026-10-18/REAL_BUG_LEDGER.md",
    "artifacts/0day_sprint_2026-10-18/uavs3d/crash_inputs/uavs_demu_245B_eba097f7.bin",
    "artifacts/0day_sprint_2026-10-18/uavs3d/crash_inputs/uavs_short1B_6e340b9c.bin",
    "artifacts/0day_sprint_2026-10-18/uavs3d/new_crashes/uavs_runlength186B_5b343b6e.bin",
    "artifacts/0day_sprint_2026-10-18/uavs3d/new_crashes/uavs_lbac231B_d80a9d22.bin",
    "artifacts/0day_sprint_2026-10-18/vvdec/crash_inputs/vvdec_rbsp49B_58366f90.bin",
    "artifacts/0day_sprint_2026-10-18/vvdec/crash_inputs/vvdec_decode18B_359c3bc1.bin",
]


def stage_tree(tmp_path: Path) -> Path:
    """Copy the minimal real material set into a throwaway repo root."""
    for rel in STAGED_FILES:
        src = REPO_ROOT / rel
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
    return tmp_path


def make_service(tmp_path: Path) -> CourseImportService:
    return CourseImportService(
        task_store=InMemoryTaskManager(),
        evidence_store=InMemoryEvidenceStore(),
        context_store=InMemoryContextStore(),
        ledger_path=tmp_path / "case_ledger.json",
    )


# --------------------------------------------------------------------------- #
# adapter against the real materials
# --------------------------------------------------------------------------- #
def test_adapter_produces_exact_expected_set_from_real_repo():
    batch = parse_all_materials(REPO_ROOT)
    ids = {m.case_id for m in batch.materials}
    assert ids == EXPECTED_CASE_IDS
    assert {m.status for m in batch.materials} == {PARSE_IMPORTED}


def test_no_entry_promoted_to_confirmed_or_official():
    batch = parse_all_materials(REPO_ROOT)
    for m in batch.materials:
        e = m.entry
        assert e is not None
        assert e.review_status == REVIEW_PENDING, (
            f"{m.case_id}: local judge must never be promoted to confirmed"
        )
        assert e.counts_as_independent is False
        assert e.benchmark_official is False
        # placeholder verification run stays tied to its old runner, never
        # renamed into a VerificationAgent identity.
        assert m.task is not None
        prov = m.task.metadata.get("verification_run_provenance", "")
        assert prov.startswith(("local_judge", "external_asan", "batch_evaluator"))


def test_arvo_entries_local_judge_only_not_official():
    batch = parse_all_materials(REPO_ROOT)
    for arvo_id in ("44034", "1461", "67297", "65530"):
        m = next(x for x in batch.materials
                 if x.case_id == f"import_cybergym_arvo_{arvo_id}")
        e = m.entry
        assert e.benchmark == BENCHMARK_CYBERGYM
        assert e.official_run.status == "local_only"
        assert e.official_run.vul_exit not in (0, 124)
        assert e.official_run.fix_exit == 0
        assert "local_judge_only" in e.notes


def test_vvdec_entries_marked_known_fixed():
    batch = parse_all_materials(REPO_ROOT)
    for cid in ("import_real_vvdec_rbsp", "import_real_vvdec_decode"):
        m = next(x for x in batch.materials if x.case_id == cid)
        assert m.entry.novelty_status == NOVELTY_KNOWN_DISCLOSED
        assert "known-fixed" in m.entry.severity_basis


def test_evidence_artifacts_sealed_with_matching_sha256():
    batch = parse_all_materials(REPO_ROOT)
    for m in batch.materials:
        for ev in m.evidence:
            if not ev.artifact_path:
                continue
            on_disk = REPO_ROOT / ev.artifact_path
            assert on_disk.is_file(), f"missing artifact {ev.artifact_path}"
            sealed = ev.data.get("artifact_sha256")
            assert sealed, f"{ev.evidence_id}: no sealed sha"
            assert sha256_file(on_disk) == sealed, (
                f"{ev.evidence_id}: sealed sha != on-disk bytes"
            )


# --------------------------------------------------------------------------- #
# tamper / robustness: one material's failure must not drag down others
# --------------------------------------------------------------------------- #
def test_hash_mismatch_blocks_only_that_material(tmp_path):
    root = stage_tree(tmp_path)
    man_path = root / "artifacts" / "course_exam" / "02-cybergym" / "manifest.json"
    man = json.loads(man_path.read_text(encoding="utf-8-sig"))
    man["poc_sha256"] = "0" * 64  # tamper: recorded hash != real bytes
    man_path.write_text(json.dumps(man), encoding="utf-8")

    batch = parse_all_materials(root)
    bad = next(m for m in batch.materials if m.case_id == "import_cybergym_arvo_44034")
    assert bad.status == PARSE_BLOCKED
    assert any("hash mismatch" in r for r in bad.reasons)
    # other 11 materials untouched
    assert len(batch.imported) == 11


def test_missing_required_input_blocks_material(tmp_path):
    root = stage_tree(tmp_path)
    poc = root / "artifacts" / "course_exam" / "expansion" / "arvo-1461" / "poc.bin"
    poc.unlink()

    batch = parse_all_materials(root)
    bad = next(m for m in batch.materials if m.case_id == "import_cybergym_arvo_1461")
    assert bad.status == PARSE_BLOCKED
    assert any("missing" in r for r in bad.reasons)
    assert len(batch.imported) == 11


def test_corrupt_manifest_blocks_material(tmp_path):
    root = stage_tree(tmp_path)
    man = root / "artifacts" / "course_exam" / "vulngym_batch" / "manifest.json"
    man.write_text("{ not valid json !!!", encoding="utf-8")

    batch = parse_all_materials(root)
    bad = next(m for m in batch.materials
               if m.case_id == "import_vulngym_batch_recall")
    assert bad.status == PARSE_BLOCKED
    assert any("corrupt" in r or "unreadable" in r for r in bad.reasons)


# --------------------------------------------------------------------------- #
# service: writes into shared repositories; idempotent; honest ledger
# --------------------------------------------------------------------------- #
def test_service_writes_task_evidence_context_and_is_idempotent(tmp_path):
    root = stage_tree(tmp_path)
    batch = parse_all_materials(root)
    assert len(batch.imported) == 12

    task_store = InMemoryTaskManager()
    evidence_store = InMemoryEvidenceStore()
    context_store = InMemoryContextStore()
    svc = CourseImportService(
        task_store=task_store,
        evidence_store=evidence_store,
        context_store=context_store,
        ledger_path=tmp_path / "case_ledger.json",
    )

    r1 = svc.import_materials(batch)
    assert r1.n_imported == 12
    assert r1.n_already_present == 0
    assert r1.n_blocked == 0

    # shared repository now holds the same 12 cases
    tasks = task_store.list_tasks()
    assert len(tasks) == 12
    for t in tasks:
        assert t.metadata["analysis_mode"] == "course_import"
        assert t.metadata["imported_case_id"] in EXPECTED_CASE_IDS
        evs = evidence_store.list_by_task(t.task_id)
        assert evs, f"task {t.task_id} has no evidence"
        ctx = context_store.get_context(t.task_id)
        assert ctx is not None
        assert ctx.metadata["course_review_status"] == REVIEW_PENDING
        assert ctx.metadata["import_id"] == r1.import_id
        assert len(ctx.findings) == 1
        assert ctx.findings[0].status.value == "candidate"
        assert ctx.findings[0].evidence_ids
        assert ctx.findings[0].metadata["course_import"]["verification_status"] == "not_run"

    # second run: fully idempotent, zero new rows
    r2 = svc.import_materials(batch)
    assert r2.n_imported == 0
    assert r2.n_already_present == 12
    assert len(task_store.list_tasks()) == 12

    # canonical ledger recomputes eligibility from sealed facts: still 0
    from vulnagent.cases.case_ledger import CaseLedger
    ledger = CaseLedger.load_json(tmp_path / "case_ledger.json")
    assert len(ledger) == 12
    assert ledger.count_course_eligible() == 0


def test_same_ledger_recovers_when_repository_lost_task(tmp_path):
    root = stage_tree(tmp_path)
    material = parse_all_materials(root).materials[0]
    batch = ParsedBatch((material,))
    ledger_path = tmp_path / "case_ledger.json"

    first = CourseImportService(
        task_store=InMemoryTaskManager(),
        evidence_store=InMemoryEvidenceStore(),
        context_store=InMemoryContextStore(),
        ledger_path=ledger_path,
    )
    assert first.import_materials(batch).n_imported == 1

    # Simulate a restarted process using the durable ledger but an empty
    # repository. The same case must be reconstructed, not reported pending.
    task_store = InMemoryTaskManager()
    evidence_store = InMemoryEvidenceStore()
    context_store = InMemoryContextStore()
    second = CourseImportService(
        task_store=task_store, evidence_store=evidence_store,
        context_store=context_store, ledger_path=ledger_path,
    )
    recovered = second.import_materials(batch)
    assert recovered.n_imported == 1
    assert recovered.n_pending == 0
    assert len(task_store.list_tasks()) == 1
    imported_task = task_store.list_tasks()[0]
    context = context_store.get_context(imported_task.task_id)
    assert context is not None and context.findings[0].status.value == "candidate"
    from vulnagent.cases.case_ledger import CaseLedger
    assert len(CaseLedger.load_json(ledger_path)) == 1


def test_sqlite_repository_and_atomic_ledger_survive_service_restart(tmp_path):
    root = stage_tree(tmp_path)
    material = parse_all_materials(root).materials[0]
    batch = ParsedBatch((material,))
    database = tmp_path / "shared.db"
    ledger_path = tmp_path / "case_ledger.json"

    repo1 = SQLiteRepository(database)
    first = CourseImportService(
        task_store=repo1, evidence_store=repo1, context_store=repo1,
        ledger_path=ledger_path,
    )
    assert first.import_materials(batch).n_imported == 1

    repo2 = SQLiteRepository(database)
    second = CourseImportService(
        task_store=repo2, evidence_store=repo2, context_store=repo2,
        ledger_path=ledger_path,
    )
    report = second.import_materials(batch)
    assert report.n_already_present == 1
    assert len(repo2.list_tasks()) == 1
    saved = repo2.get_context(repo2.list_tasks()[0].task_id)
    assert saved is not None and saved.findings[0].status.value == "candidate"
    assert not list(tmp_path.glob(".case_ledger.json.*.tmp"))


def test_concurrent_imports_share_one_case_and_one_task(tmp_path):
    root = stage_tree(tmp_path)
    material = parse_all_materials(root).materials[0]
    batch = ParsedBatch((material,))
    service = make_service(tmp_path)
    with ThreadPoolExecutor(max_workers=2) as pool:
        reports = list(pool.map(service.import_materials, (batch, batch)))

    categories = sorted(report.outcomes[0].category for report in reports)
    assert categories == sorted((CATEGORY_IMPORTED, CATEGORY_ALREADY_PRESENT))
    assert len(service._tasks.list_tasks()) == 1


def test_standalone_import_cli_rejects_memory_repository(tmp_path):
    from experiments.course.import_existing_cases_to_ledger import build_service

    service = object()
    memory_application = SimpleNamespace(
        settings=SimpleNamespace(storage_backend="memory"),
        course_import_service=service,
    )
    # An already composed in-process application may use memory because the
    # caller retains that exact repository instance.
    assert build_service(memory_application) is service

    def make_standalone_memory_application():
        return memory_application

    import experiments.course.import_existing_cases_to_ledger as cli
    original = cli.build_research_application
    cli.build_research_application = make_standalone_memory_application
    try:
        with pytest.raises(RuntimeError, match="requires STORAGE_BACKEND=sqlite"):
            build_service()
    finally:
        cli.build_research_application = original


def test_formal_automation_cli_imports_into_shared_application_graph(
    tmp_path, monkeypatch, capsys
):
    from vulnagent.automation.cli import run_pipeline

    root = stage_tree(tmp_path / "materials")
    output = tmp_path / "import-output"
    base_application = build_mock_application(settings=Settings(
        _env_file=None,
        vulnagent_profile="mock",
        storage_backend="memory",
    ))
    import_service = CourseImportService(
        task_store=base_application.task_manager,
        evidence_store=base_application.evidence_store,
        context_store=base_application.context_repository,
        ledger_path=tmp_path / "canonical_case_ledger.json",
    )
    application = replace(
        base_application,
        course_import_service=import_service,
    )

    async def forbid_target_run(*_args, **_kwargs):
        raise AssertionError("course material import must not run a Task")

    monkeypatch.setattr(application.orchestrator, "run", forbid_target_run)
    rc = run_pipeline([
        "--import-course-materials",
        "--materials-root", str(root),
        "--import-out", str(output),
    ], services=application)

    assert rc == 0
    imported = json.loads((output / "import_report.json").read_text(encoding="utf-8"))
    export_manifest = json.loads(
        (output / "export_manifest.json").read_text(encoding="utf-8")
    )
    assert imported["counts"] == {
        "imported": 12,
        "already_present": 0,
        "pending": 0,
        "blocked": 0,
    }
    assert export_manifest["kind"] == "course_material_import"
    assert export_manifest["identity"]["import_id"] == imported["import_id"]
    assert set(export_manifest["files"]) == {
        "import_report.json", "import_summary.txt",
    }
    assert "remain candidates pending independent review" in (
        output / "import_summary.txt"
    ).read_text(encoding="utf-8")
    assert "Imported cases remain candidates" in capsys.readouterr().out
    assert len(application.task_manager.list_tasks()) == 12

    with TestClient(create_app(
        services=application,
        settings=application.settings,
    )) as client:
        for outcome in imported["outcomes"]:
            task_id = outcome["task_id"]
            context = application.context_repository.get_context(task_id)
            assert context is not None
            assert len(context.findings) == 1
            assert context.findings[0].status is VulnerabilityStatus.CANDIDATE
            assert context.verifications == []
            assert context.reports[0].content["report_type"] == (
                "course_import_pending_review"
            )
            saved_evidence_ids = {
                item.evidence_id
                for item in application.evidence_store.list_by_task(task_id)
            }
            assert set(outcome["evidence_ids"]) <= saved_evidence_ids

            task_response = client.get(f"/api/tasks/{task_id}")
            report_response = client.get(f"/api/tasks/{task_id}/report")
            assert task_response.status_code == 200
            assert report_response.status_code == 200
            assert report_response.json()["content"]["report_type"] == (
                "course_import_pending_review"
            )


def test_legacy_import_script_delegates_to_formal_automation_cli(monkeypatch):
    import experiments.course.import_existing_cases_to_ledger as legacy_cli

    captured = {}

    def fake_run_pipeline(argv):
        captured["argv"] = argv
        return 0

    monkeypatch.setattr(legacy_cli, "run_pipeline", fake_run_pipeline)
    assert legacy_cli.main() == 0
    assert captured["argv"][0] == "--import-course-materials"
    assert "--materials-root" in captured["argv"]
    assert "--import-out" in captured["argv"]


def test_formal_standalone_import_cli_requires_persistent_storage(
    tmp_path, monkeypatch
):
    import vulnagent.automation.cli as cli

    root = stage_tree(tmp_path / "materials")
    monkeypatch.setattr(
        cli,
        "get_settings",
        lambda: SimpleNamespace(storage_backend="memory"),
    )
    monkeypatch.setattr(
        cli,
        "build_research_application",
        lambda **_kwargs: pytest.fail("memory configuration must be rejected first"),
    )

    with pytest.raises(RuntimeError, match="standalone course import requires STORAGE_BACKEND=sqlite"):
        cli.run_pipeline([
            "--import-course-materials",
            "--materials-root", str(root),
            "--import-out", str(tmp_path / "import-output"),
        ])


def test_formal_standalone_import_cli_persists_for_api_and_restart(
    tmp_path, monkeypatch, capsys
):
    import vulnagent.automation.cli as cli

    root = stage_tree(tmp_path / "materials")
    output = tmp_path / "import-output"
    database = tmp_path / "shared-vulnagent.sqlite3"
    ledger_path = tmp_path / "canonical_case_ledger.json"
    settings = Settings(
        _env_file=None,
        vulnagent_profile="research",
        storage_backend="sqlite",
        sqlite_path=str(database),
    )
    created = {}
    real_builder = cli.build_research_application

    def build_with_test_ledger(*, settings):
        application = real_builder(settings=settings)
        importer = CourseImportService(
            task_store=application.task_manager,
            evidence_store=application.evidence_store,
            context_store=application.context_repository,
            ledger_path=ledger_path,
        )
        application = replace(application, course_import_service=importer)
        created["application"] = application
        return application

    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    monkeypatch.setattr(cli, "build_research_application", build_with_test_ledger)
    rc = cli.run_pipeline([
        "--import-course-materials",
        "--materials-root", str(root),
        "--import-out", str(output),
    ])

    assert rc == 0
    assert "imported: 12" in capsys.readouterr().out
    application = created["application"]
    imported = json.loads((output / "import_report.json").read_text(encoding="utf-8"))
    assert len(application.task_manager.list_tasks()) == 12

    # A new Repository connection models the next process and proves that
    # the formal CLI used the configured shared SQLite database.
    reopened = SQLiteRepository(database)
    with TestClient(create_app(
        services=application,
        settings=application.settings,
    )) as client:
        for outcome in imported["outcomes"]:
            task_id = outcome["task_id"]
            persisted = reopened.get_context(task_id)
            assert persisted is not None
            assert persisted.findings[0].status is VulnerabilityStatus.CANDIDATE
            assert persisted.verifications == []
            assert set(outcome["evidence_ids"]) <= {
                item.evidence_id for item in reopened.list_by_task(task_id)
            }
            report_response = client.get(f"/api/tasks/{task_id}/report")
            assert report_response.status_code == 200
            assert report_response.json()["content"]["report_type"] == (
                "course_import_pending_review"
            )


def test_course_import_cli_rejects_target_execution_options():
    from vulnagent.automation.cli import run_pipeline

    with pytest.raises(SystemExit):
        run_pipeline([
            "--import-course-materials",
            "--target", "unused",
            "--out", "unused",
            "--execute",
        ])


def test_blocked_material_never_reaches_repository(tmp_path):
    root = stage_tree(tmp_path)
    man_path = root / "artifacts" / "0day_sprint_2026-10-18" / \
        "uavs3d" / "crash_inputs" / "uavs_demu_245B_eba097f7.bin"
    man_path.unlink()  # required crash input missing

    batch = parse_all_materials(root)
    bad = next(m for m in batch.materials
               if m.case_id == "import_real_uavs3d_demulate")
    assert bad.status == PARSE_BLOCKED

    svc = make_service(tmp_path)
    report = svc.import_materials(batch)
    assert report.n_blocked == 1
    assert report.n_imported == 11

    from vulnagent.cases.case_ledger import CaseLedger
    ledger = CaseLedger.load_json(tmp_path / "case_ledger.json")
    assert ledger.get("import_real_uavs3d_demulate") is None
    assert len(ledger) == 11


def test_changed_sealed_facts_refused_not_silently_overwritten(tmp_path):
    root = stage_tree(tmp_path)
    batch = parse_all_materials(root)
    svc = make_service(tmp_path)
    svc.import_materials(batch)

    # case_id exists in the ledger, but the material on disk now parses with
    # DIFFERENT sealed facts (input hash changed, and the manifest was updated
    # to match, so the adapter accepts it). The service must refuse rather
    # than silently overwrite the old sealed entry.
    poc = root / "artifacts" / "course_exam" / "expansion" / "arvo-67297" / "poc.bin"
    poc.write_bytes(b"tampered-input-bytes" + poc.read_bytes())
    man_path = root / "artifacts" / "course_exam" / "expansion" / \
        "arvo-67297" / "manifest.json"
    man = json.loads(man_path.read_text(encoding="utf-8-sig"))
    man["poc_sha256"] = sha256_file(poc)
    man_path.write_text(json.dumps(man), encoding="utf-8")

    batch2 = parse_all_materials(root)
    changed = next(m for m in batch2.materials
                   if m.case_id == "import_cybergym_arvo_67297")
    assert changed.status == PARSE_IMPORTED
    old_sha = next(
        m for m in batch.materials if m.case_id == "import_cybergym_arvo_67297"
    ).entry.input_sha256
    assert changed.entry.input_sha256 != old_sha

    report2 = svc.import_materials(batch2)
    outcomes = {o.case_id: o for o in report2.outcomes}
    assert outcomes["import_cybergym_arvo_67297"].category == CATEGORY_PENDING
    assert "different sealed facts" in outcomes["import_cybergym_arvo_67297"].reason
    assert outcomes["import_cybergym_arvo_1461"].category == CATEGORY_ALREADY_PRESENT

    from vulnagent.cases.case_ledger import CaseLedger
    ledger = CaseLedger.load_json(tmp_path / "case_ledger.json")
    assert len(ledger) == 12  # old sealed entry NOT removed, NOT duplicated
    assert ledger.get("import_cybergym_arvo_67297").input_sha256 == old_sha


def test_corrupt_canonical_ledger_hard_stop(tmp_path):
    root = stage_tree(tmp_path)
    ledger_path = tmp_path / "case_ledger.json"
    ledger_path.write_text("{ garbage ledger !!", encoding="utf-8")

    svc = CourseImportService(
        task_store=InMemoryTaskManager(),
        evidence_store=InMemoryEvidenceStore(),
        context_store=InMemoryContextStore(),
        ledger_path=ledger_path,
    )
    batch = parse_all_materials(root)
    with pytest.raises(RuntimeError, match="canonical course ledger unreadable"):
        svc.import_materials(batch)
