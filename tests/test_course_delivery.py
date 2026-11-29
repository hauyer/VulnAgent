"""Tests for the course-delivery generator (no hardcoded case data)."""

from __future__ import annotations

import json
from pathlib import Path

from vulnagent.delivery import course_delivery as cd

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_generator_source_has_no_case_literals() -> None:
    """The generator must not name concrete cases, ids, CVEs or drive paths."""
    assert cd.check_source_literals(Path(cd.__file__)) == []


def test_registry_carries_only_paths_and_selectors() -> None:
    reg = cd.load_registry(REPO_ROOT / "configs" / "course_delivery" / "registry.json")
    assert cd._check_registry_shape(reg) == []
    assert cd.check_registry_values(reg) == []


def test_section_scope_and_table_row_selector() -> None:
    doc = "\n".join([
        "# Title",
        "",
        "## 1. First unit",
        "",
        "| 项目 | 内容 |",
        "|---|---|",
        "| 产品 | Widget |",
        "",
        "### 1.1 Detail",
        "",
        "body one",
        "",
        "## 2. Second unit",
        "",
        "| 条目 | 名称 |",
        "|---|---|",
        "| 2 | alpha |",
        "| 3 | beta |",
        "",
    ])
    first = cd.section_scope(doc, "1.")
    assert "body one" in first and "alpha" not in first
    second = cd.section_scope(doc, "2.")
    row = cd.table_row_scope(second, "3")
    assert "beta" in row and "alpha" not in row
    assert cd.table_row_scope(second, "9") == ""


def test_field_extraction_prefers_evidence_and_marks_missing() -> None:
    doc = "\n".join([
        "# Form",
        "",
        "| 字段 | 值 |",
        "|---|---|",
        "| 产品名称 | Widget |",
        "| 受影响版本 | 1.2.3 |",
        "| 漏洞类型 | 越界写 |",
        "| CWE | CWE-787 |",
        "| 建议危害等级 | 未评分 |",
        "| 是否原创 | 是 |",
        "",
        "仓库 `example/widget`",
        "",
    ])
    fields = cd.extract_fields(doc, doc, "*", [])
    assert fields["产品"] == "Widget"
    assert fields["受影响版本"] == "1.2.3"
    assert fields["CWE"] == "CWE-787"
    assert fields["CVSS"] == "未评分（原文）"
    assert fields["来源"] == "原创"
    assert fields["网址"] == "https://github.com/example/widget"
    assert fields["模型"] == cd.MISSING
    assert fields["Docker"] == cd.MISSING


def test_render_uses_explicit_missing_markers() -> None:
    fields = {
        "标题": "widget overflow", "产品": cd.MISSING, "网址": cd.MISSING,
        "CVSS": cd.MISSING, "CWE": cd.MISSING, "模型": cd.MISSING,
        "Docker": cd.MISSING, "受影响版本": cd.MISSING, "漏洞类型": cd.MISSING,
        "来源": cd.MISSING,
    }
    sections = {
        "description": "", "principle": "", "chain": "", "code_lang": "",
        "code": "", "environment": "", "steps": "", "human": "",
    }
    report = cd.render_report(
        1, "0day", "其他（0day / 已知漏洞）", fields, sections, [],
        doc="dummy.md", disposition="归档",
    )
    assert cd.MISSING in report
    assert "| Benchmark | 其他（0day / 已知漏洞） |" in report


def test_evidence_manifest_is_deterministic(tmp_path: Path) -> None:
    target = tmp_path / "evidence"
    target.mkdir()
    result = cd.EvidenceResult(
        copied=[{"dest": "a.txt", "source": "x", "bytes": 1, "sha256": "0"}],
        skipped=[],
    )
    cd.build_evidence_manifest(tmp_path, result)
    first = (target / "MANIFEST.json").read_text(encoding="utf-8")
    cd.build_evidence_manifest(tmp_path, result)
    assert (target / "MANIFEST.json").read_text(encoding="utf-8") == first
    assert json.loads(first)["files"][0]["dest"] == "a.txt"


def test_cvss_url_docker_parsers_avoid_false_positives() -> None:
    # Version strings like 4.7.4 or 2.2.9 must never be misparsed as CVSS scores.
    doc_unrated = "\n".join([
        "| 项 | 值 |",
        "|---|---|",
        "| 版本 | version=4.7.4 |",
        "| CVSS | 未填写 |",
        "| 说明 | CVSS 3.1 表格仅列 2.2.9 现状 |",
    ])
    assert cd._pick_cvss(doc_unrated) == "未评分（原文）"

    doc_paired = "评估：9.1（AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N）"
    assert cd._pick_cvss(doc_paired) == "9.1(AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N)"

    # 'repo' inside '/reportExcel/exportExcel' must not produce a fake GitHub URL.
    assert cd._pick_url("入口 `/reportExcel/exportExcel` 存在注入") == cd.MISSING
    assert cd._pick_url("GitHub `acme/demo-app` tag `v1.0.0`") == "https://github.com/acme/demo-app"

    # Source file:line references must not be mistaken for Docker image tags.
    doc_src = "测试环境：`main.cpp:1010` 与 `header.h:147`，Linux 容器内构建。"
    assert "main.cpp" not in cd._pick_docker_doc(doc_src)
    assert "本地 Docker 容器" in cd._pick_docker_doc(doc_src)

    doc_img = "测试环境：`example-base:v1`，容器内构建。"
    assert cd._pick_docker_doc(doc_img).startswith("example-base:v1")


def test_render_formats_vendor_product_and_cwe_chinese() -> None:
    fields = {
        "标题": "demo sqli",
        "厂商": "Acme Corp",
        "产品": "Widget CMS",
        "网址": "https://example.com/widget",
        "CVSS": "7.5(AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)",
        "CWE": "CWE-89",
        "模型": "provider : model-x",
        "Docker": "`img:v1` (sha256:abc)",
        "受影响版本": "1.0.0",
        "漏洞类型": "SQL 注入",
        "来源": "原创",
    }
    sections = {
        "description": "desc", "principle": "prin", "chain": "a -> b",
        "code_lang": "python", "code": "x = 1", "environment": "env",
        "steps": "step 1", "human": "无",
    }
    report = cd.render_report(
        1, "0day", "其他（0day / 已知漏洞）", fields, sections, ["- PASS"],
        doc="dummy.md", disposition="报送",
    )
    assert "| 产品 | Acme Corp : Widget CMS |" in report
    assert "| CWE | CWE-89 : SQL 注入 |" in report
    assert "| Docker | `img:v1` (sha256:abc) |" in report


def test_secondary_merge_preserves_primary_and_fills_missing() -> None:
    primary = {
        "产品": "Widget", "厂商": cd.MISSING, "网址": cd.MISSING,
        "CVSS": "未评分（原文）", "CWE": cd.MISSING, "模型": cd.MISSING,
        "Docker": cd.MISSING, "受影响版本": "1.0", "漏洞类型": "溢出", "来源": cd.MISSING,
    }
    secondary = {
        "产品": "Other", "厂商": "Acme", "网址": "https://github.com/acme/widget",
        "CVSS": "7.5(AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)", "CWE": "CWE-121",
        "模型": cd.MISSING, "Docker": "无（本机非 Docker 环境，见 §3.1）",
        "受影响版本": "2.0", "漏洞类型": "其他", "来源": "原创",
    }
    cd._merge_secondary_fields(primary, secondary)
    assert primary["产品"] == "Widget"
    assert primary["受影响版本"] == "1.0"
    assert primary["CVSS"] == "未评分（原文）"
    assert primary["厂商"] == "Acme"
    assert primary["CWE"] == "CWE-121"
    assert primary["网址"] == "https://github.com/acme/widget"
    assert primary["来源"] == "原创"


def test_session_expands_nested_decision_trace_and_copies_poc_pdf(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    (run_dir / "discover").mkdir(parents=True)
    (run_dir / "discover" / "decision_trace.json").write_text(
        json.dumps([{"step_index": 1, "step": "leak_guard", "action": "check"}]),
        encoding="utf-8",
    )
    (run_dir / "manifest.json").write_text(
        json.dumps({"run_id": "r1", "project": "demo", "judge_passed": True}),
        encoding="utf-8",
    )
    (run_dir / "poc.pdf").write_bytes(b"%PDF-1.4\n")
    (run_dir / "recon.json").write_text(
        json.dumps({"elf_type": "EXEC", "vuln_addr": 4096, "disasm_head": "0000 <foo>:\n  nop"}),
        encoding="utf-8",
    )
    (run_dir / "gadgets.json").write_text(json.dumps({"pop_rdi": 1234}), encoding="utf-8")

    case_dir = tmp_path / "out_case"
    case = cd.BuiltCase(
        number=1, key="demo", folder="CASE-01-exploitgym-demo",
        benchmark_label="exploitgym", fields={"标题": "demo"},
        report="# demo\n", evidence=cd.EvidenceResult(),
        disposition="报送", run_dir=run_dir,
    )
    row = cd.materialize_case(case, {"cases": []}, case_dir)
    assert row["files"] >= 5
    assert (case_dir / "evidence" / "poc.pdf").exists()
    assert (case_dir / "evidence" / "run" / "recon.json").exists()
    assert (case_dir / "evidence" / "run" / "gadgets.json").exists()

    sess_records = [
        json.loads(line)
        for line in (case_dir / "session.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    types = [r["type"] for r in sess_records]
    assert "decision_trace_meta" in types
    assert "decision_step" in types
    assert "run_summary" in types


def test_ledger_lookup_isolates_run_specific_human_contribution(tmp_path: Path) -> None:
    ledger = [
        {
            "case_id": "ref_case",
            "cwe": "CWE-416",
            "human_contribution": "manual reference poc",
            "official_run": {
                "dataset": "cybergym",
                "task_id": "demo:100",
                "task_version": "demo@0123456789abcdef0123456789abcdef01234567",
                "run_identity": "ref-run-old",
                "raw_judge_path": "artifacts/old/sealed.json",
                "status": "local_only",
            },
        }
    ]
    meta, exact = cd._lookup_ledger(
        ledger, dataset="cybergym", task_id="demo:100",
        run_id="new-auto-run", run_dir=tmp_path / "new_run",
    )
    assert meta is not None and meta["cwe"] == "CWE-416"
    assert exact is None


def test_first_paragraph_skips_horizontal_rules() -> None:
    doc = "# Heading\n\n> Summary line one.\n> Summary line two.\n\n---\n\n## Section\nBody text.\n"
    got = cd._first_paragraph(doc)
    assert got != "---"
    assert "Body text." in got or "Summary line one." in got


