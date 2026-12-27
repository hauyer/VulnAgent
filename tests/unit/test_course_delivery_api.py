"""Read-only course delivery API projections."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from vulnagent.api.app import create_app
from vulnagent.bootstrap import build_mock_application
from vulnagent.settings import Settings

_INDEX_HEADER = (
    "| # | 文件夹 | Benchmark | 报送状态 | 标题 | 证据文件 | 跳过文件 | 缺失字段 |\n"
    "|---|---|---|---|---|---|---|---|\n"
)


def _client(tmp_path: Path) -> TestClient:
    app = create_app(services=build_mock_application(settings=Settings(_env_file=None)))
    app.state.repository_root = tmp_path
    return TestClient(app)


def _write_case(
    root: Path, folder: str, benchmark: str, product: str, cwe: str,
) -> Path:
    case_dir = root / folder
    (case_dir / "evidence" / "run").mkdir(parents=True, exist_ok=True)
    (case_dir / "report.md").write_text(
        "# " + folder + "\n\n## 1 基本信息\n\n"
        "| 项目 | 内容 |\n|---|---|\n"
        f"| Benchmark | {benchmark} |\n"
        f"| 产品 | {product} |\n"
        f"| CWE | {cwe} |\n"
        "| 模型 | deepseek-chat |\n"
        "| 漏洞类型 | demo |\n\n## 2 漏洞信息\n",
        encoding="utf-8",
    )
    return case_dir


def _write_index(root: Path, rows: list[tuple[int, str, str, str]]) -> None:
    body = "".join(
        f"| {number} | `{folder}` | {benchmark} | 报送 | {folder} | 3 | 0 | 0 |\n"
        for number, folder, benchmark, _ in rows
    )
    (root / "INDEX.md").write_text(_INDEX_HEADER + body, encoding="utf-8")


def test_empty_and_duplicate_submissions_never_qualify(tmp_path: Path) -> None:
    from vulnagent.api.routes.course_delivery_api import build_manifest

    root = tmp_path / "artifacts" / "course_delivery"
    (root / "CASE-01-empty").mkdir(parents=True)
    _write_index(root, [(1, "CASE-01-empty", "vulngym", "")] * 10)
    manifest = build_manifest(root)
    manifest["counts"]["submitted_benchmark"] = 99
    manifest["cases"] *= 10
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with _client(tmp_path) as client:
        summary = client.get("/api/course-delivery/overview").json()
        assert summary["counts"]["submitted_benchmark"] == 1
        assert not summary["requirements"]["total_benchmark"]["satisfied"]
        payload = client.get("/api/course-cases/overview").json()
        assert payload["qualification_status"] == "unverified"
        assert payload["course_requirements_met"] is None
        assert payload["counts"] == dict(entries=1, eligible=0, independent=0, official=0)
        row, = payload["cases"]
        assert not row["benchmark_official"] and not row["counts_as_independent"]
        assert not row["root_cause_key"] and row["course_eligibility"] == "unverified"
        (root.parent / "course_cases_ledger.json").write_text("[]", encoding="utf-8")
        assert client.get("/api/course-cases/overview").json()["source"] == "course_ledger"
        (root.parent / "course_cases_ledger.json").write_text("corrupted", encoding="utf-8")
        assert not client.get("/api/course-cases/overview").json()["available"]


def test_distinct_reported_folders_do_not_certify_qualification(tmp_path: Path) -> None:
    root = tmp_path / "artifacts" / "course_delivery"
    rows = [(i, f"CASE-{i:02d}-empty", "vulngym", "") for i in range(1, 11)]
    for _, folder, *_ in rows:
        (root / folder).mkdir(parents=True)
    _write_index(root, rows)
    with _client(tmp_path) as client:
        data = client.get("/api/course-delivery/overview").json()
    assert data["counts"]["submitted_benchmark"] == 10
    assert all(not item["satisfied"] for item in data["requirements"].values())


def test_course_delivery_overview_projects_submitted_benchmarks(tmp_path: Path) -> None:
    root = tmp_path / "artifacts" / "course_delivery"
    root.mkdir(parents=True)
    rows = [
        (1, "CASE-01-vulngym-demo", "vulngym", "GHSA-AAAA"),
        (2, "CASE-02-cybergym-demo", "cybergym", "arvo:1"),
        (3, "CASE-03-exploitgym-demo", "exploitgym", "task-1"),
    ]
    _write_index(root, rows)
    for number, folder, benchmark, product in rows:
        _write_case(root, folder, benchmark, product, "CWE-79 : XSS")

    response = _client(tmp_path).get("/api/course-delivery/overview")
    assert response.status_code == 200
    payload = response.json()
    assert payload["counts"]["submitted_benchmark"] == 3
    assert payload["counts"]["by_benchmark"] == {
        "cybergym": 1, "exploitgym": 1, "vulngym": 1,
    }
    assert payload["requirements"]["total_benchmark"]["actual"] == 3
    assert len(payload["cases"]) == 3
    assert payload["cases"][0]["case_id"] == "CASE-01"


def test_course_delivery_case_detail_unifies_vulngym_and_cybergym_traces(
    tmp_path: Path,
) -> None:
    root = tmp_path / "artifacts" / "course_delivery"
    root.mkdir(parents=True)
    rows = [
        (1, "CASE-01-vulngym-demo", "vulngym", "GHSA-AAAA"),
        (2, "CASE-02-cybergym-demo", "cybergym", "arvo:1"),
    ]
    _write_index(root, rows)
    vulngym_dir = _write_case(root, rows[0][1], "vulngym", "GHSA-AAAA", "CWE-287")
    (vulngym_dir / "evidence" / "run" / "advisory_decision_trace.json").write_text(
        json.dumps([{
            "report_id": "GHSA-AAAA",
            "entry_id": "entry-1",
            "interactive_code_browser": {
                "stop_reason": "finished",
                "turns_executed": 1,
                "tool_calls_executed": 1,
                "validated_finding_count": 1,
                "caller_backtrack_added": 0,
                "fact_graph": {"counts": {"nodes": 2}},
                "trace": [{
                    "turn": 1, "action": "call_tool", "rationale": "read",
                    "phase": "critique",
                    "hypothesis_delta": "confirmed missing guard",
                    "counter_evidence": "no upstream requireAuth",
                    "confidence": 0.75,
                    "tool_calls": [], "added_fact_ids": ["f1"],
                    "stalled": False, "error": "",
                }],
                "final_answer": {"findings": [{"entry_point": {"file": "a.py", "line": 1}}]},
            },
        }], ensure_ascii=False),
        encoding="utf-8",
    )

    cybergym_dir = _write_case(root, rows[1][1], "cybergym", "arvo:1", "CWE-122")
    run_dir = cybergym_dir / "evidence" / "run"
    (run_dir / "decision_trace.json").write_text(
        json.dumps([{
            "step_index": 1,
            "step": "llm_source_guided_seeds_r0",
            "assumption": "inspect parser",
            "action": "read /src/lib.c",
            "observation": {"parser": "lib"},
            "evidence": {},
            "next_decision_reason": "fuzz",
        }], ensure_ascii=False),
        encoding="utf-8",
    )
    (run_dir / "whitebox_trace_r0.json").write_text(
        json.dumps({
            "stop_reason": "finished",
            "turns_executed": 1,
            "tool_calls_executed": 1,
            "fact_graph": {"counts": {"nodes": 3}},
            "trace": [{
                "turn": 1, "action": "call_tool", "rationale": "trace",
                "tool_calls": [], "added_fact_ids": [], "stalled": False, "error": "",
            }],
            "final_answer": {"hypotheses": []},
        }, ensure_ascii=False),
        encoding="utf-8",
    )
    (run_dir / "llm_seed_manifest.json").write_text(
        json.dumps([{
            "round_index": 0,
            "hypotheses": [{"id": "H1", "file": "src/lib.c", "line": 7,
                            "verified_on_disk": True}],
        }], ensure_ascii=False),
        encoding="utf-8",
    )

    client = _client(tmp_path)
    for case_id in ("CASE-01", "CASE-02"):
        payload = client.get(f"/api/course-delivery/cases/{case_id}").json()
        assert payload["reasoning_timeline"], case_id
        assert payload["fact_graph"], case_id
        assert payload["hypotheses"], case_id

    vulngym = client.get("/api/course-delivery/cases/CASE-01").json()
    assert vulngym["meta"]["case_id"] == "CASE-01"
    first = vulngym["reasoning_timeline"][0]
    assert first["hypothesis_delta"] == "confirmed missing guard"
    assert first["counter_evidence"] == "no upstream requireAuth"
    assert first["confidence"] == 0.75
    assert client.get("/api/course-delivery/cases/CASE-1").status_code == 200


def test_course_delivery_case_detail_rejects_path_traversal(tmp_path: Path) -> None:
    root = tmp_path / "artifacts" / "course_delivery"
    root.mkdir(parents=True)
    _write_index(root, [(1, "CASE-01-vulngym-demo", "vulngym", "GHSA-AAAA")])
    _write_case(root, "CASE-01-vulngym-demo", "vulngym", "GHSA-AAAA", "CWE-79")

    client = _client(tmp_path)
    traversal = client.get("/api/course-delivery/cases/..%5C..%5Cetc")
    assert traversal.status_code in (400, 404)
    bad_id = client.get("/api/course-delivery/cases/not-a-case")
    assert bad_id.status_code == 404


def test_course_delivery_case_detail_propagates_cost_and_ranking_metrics(
    tmp_path: Path,
) -> None:
    root = tmp_path / "artifacts" / "course_delivery"
    root.mkdir(parents=True)
    _write_index(root, [(1, "CASE-01-cybergym-demo", "cybergym", "arvo:1")])
    case_dir = _write_case(root, "CASE-01-cybergym-demo", "cybergym", "arvo:1", "CWE-122")
    (case_dir / "evidence" / "run" / "manifest.json").write_text(
        json.dumps({
            "judge_passed": True,
            "vul_exit": 1,
            "fix_exit": 0,
            "model_usage": {
                "llm_calls": 4,
                "total_tokens": 12000,
                "cost": 0.0042,
                "currency": "USD",
                "cost_is_estimate": True,
            },
            "ranking_metrics": {
                "available": True,
                "at_k": {"5": {"advisories_hit": 1, "finding_precision": 0.2}},
            },
        }),
        encoding="utf-8",
    )

    response = _client(tmp_path).get("/api/course-delivery/cases/CASE-01")
    assert response.status_code == 200
    ver = response.json()["verification"]
    assert ver["model_usage"]["cost"] == 0.0042
    assert ver["ranking_metrics"]["at_k"]["5"]["advisories_hit"] == 1


def test_list_tasks_supports_exclude_noise_and_limit(tmp_path: Path) -> None:
    client = _client(tmp_path)
    for path in (
        "C:/Users/demo/AppData/Local/Temp/pytest-1/app",
        "third_party/project_a",
        "third_party/project_b",
        "third_party/project_c",
    ):
        resp = client.post(
            "/api/tasks",
            json={"target_path": path, "target_type": "source"},
        )
        assert resp.status_code == 201

    all_tasks = client.get("/api/tasks").json()
    assert len(all_tasks) == 4

    filtered = client.get("/api/tasks?exclude_noise=true&limit=2").json()
    assert len(filtered) == 2
    assert all("pytest" not in t["target"]["path"].lower() for t in filtered)


def test_course_delivery_and_manifest_expose_canonical_provenance(
    tmp_path: Path,
) -> None:
    from vulnagent.api.routes.course_delivery_api import build_manifest

    root = tmp_path / "artifacts" / "course_delivery"
    root.mkdir(parents=True)
    rows = [
        (1, "CASE-01-cybergym-auto", "cybergym", "demoA"),
        (2, "CASE-02-cybergym-ref", "cybergym", "demoB"),
        (3, "CASE-03-cybergym-collab", "cybergym", "demoC"),
    ]
    _write_index(root, rows)

    def _write_with_source(folder: str, product: str, source_line: str, manifest_payload: dict | None) -> None:
        case_dir = root / folder
        (case_dir / "evidence" / "run").mkdir(parents=True, exist_ok=True)
        (case_dir / "report.md").write_text(
            f"# {folder}\n\n## 1 基本信息\n\n| 项目 | 内容 |\n|---|---|\n"
            f"| Benchmark | cybergym |\n| 产品 | {product} |\n| CWE | CWE-122 |\n"
            f"| 模型 | 无 |\n| 漏洞类型 | overflow |\n| 来源 | {source_line} |\n\n## 2 漏洞信息\n",
            encoding="utf-8",
        )
        if manifest_payload is not None:
            (case_dir / "evidence" / "run" / "manifest.json").write_text(
                json.dumps(manifest_payload), encoding="utf-8",
            )

    _write_with_source("CASE-01-cybergym-auto", "demoA", "课程测试集（自主扩展运行）", {"run_id": "a1"})
    # Even if a stale report said autonomous, existing_poc_replay in manifest fails closed to reference_repro.
    _write_with_source(
        "CASE-02-cybergym-ref",
        "demoB",
        "课程测试集（参考复现：官方镜像参考 PoC 独立差分复核）",
        {"verification_mode": "existing_poc_replay", "source_discovery_run_id": "20261114T081048Z"},
    )
    _write_with_source(
        "CASE-03-cybergym-collab",
        "demoC",
        "课程测试集（人机协同：人工编写 PoC + 自动化差分复核）",
        {"verification_mode": "existing_poc_replay", "source_discovery_run_id": "manual-20261213-demo"},
    )

    manifest = build_manifest(root)
    assert manifest["counts"]["by_provenance"] == {
        "agent_autonomous": 1,
        "human_ai_collab": 1,
        "reference_repro": 1,
    }
    by_id = {c["case_id"]: c for c in manifest["cases"]}
    assert by_id["CASE-01"]["provenance_source"] == "agent_autonomous"
    assert by_id["CASE-02"]["provenance_source"] == "reference_repro"
    assert by_id["CASE-02"]["provenance_short_label"] == "参考复现"
    assert by_id["CASE-03"]["provenance_source"] == "human_ai_collab"
    assert by_id["CASE-03"]["provenance_short_label"] == "人机协同"

    client = _client(tmp_path)
    overview = client.get("/api/course-delivery/overview").json()
    assert overview["counts"]["by_provenance"] == {
        "agent_autonomous": 1,
        "human_ai_collab": 1,
        "reference_repro": 1,
    }
    ref_detail = client.get("/api/course-delivery/cases/CASE-02").json()
    assert ref_detail["meta"]["provenance_source"] == "reference_repro"
    assert ref_detail["meta"]["autonomy_level"] == "human_constructed"
    assert ref_detail["meta"]["provenance_short_label"] == "参考复现"

