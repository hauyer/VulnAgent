"""Suite, campaign, and doc case builders plus incremental bundle generator."""

from __future__ import annotations

from pathlib import Path
import shutil
import tempfile
from typing import Iterable

from vulnagent.cases.case_ledger import SOURCE_AGENT_AUTONOMOUS, resolve_case_provenance
from vulnagent.delivery.benchmark_extract import (
    _benchmark_sections,
    _dataset_task_dir,
    benchmark_result_lines,
    build_benchmark_fields,
    iter_suite_runs,
    pick_latest_completed,
    run_history,
)
from vulnagent.delivery.constants import (
    BuiltCase,
    COMMIT_RE,
    EvidenceResult,
    MISSING,
    _read_json,
    _read_text,
    _slug,
    get_repo_root,
)
from vulnagent.delivery.markdown_extract import (
    _clean_title,
    _merge_secondary_fields,
    _merge_secondary_sections,
    _vendor_from_url,
    doc_result_lines,
    extract_fields,
    extract_sections,
    section_scope,
    table_row_scope,
)
from vulnagent.delivery.registry_ids import (
    _load_image_inventory,
    _load_ledger,
    apply_stable_ids,
    assign_stable_ids,
    dirs_equal,
    load_stable_ids,
    save_stable_ids,
    stable_ids_path,
)
from vulnagent.delivery.rendering import (
    _existing_row,
    materialize_case,
    render_index,
    render_readme,
    render_report,
)
from vulnagent.delivery.vulngym_cases import (
    _build_vulngym_advisory_case,
    _load_scoped_advisory_entries,
    _patch_section_text,
    _read_eval_stdout,
    _select_patch_round,
    _vulngym_dedup_plan,
    _vulngym_excluded_reports,
)


def _collect_suite_repo_map(runs: list[dict]) -> dict[tuple[str, str], str]:
    """Map ``(project_lower, commit_40hex) -> repo_url`` across suite runs."""
    mapping: dict[tuple[str, str], str] = {}
    for run in runs:
        for ds in ("vulngym", "cybergym", "exploitgym"):
            td = _dataset_task_dir(run, ds)
            if not td:
                continue
            inp = _read_json(td / "input.json")
            if not isinstance(inp, dict):
                continue
            proj = str(inp.get("project") or "").strip().lower()
            commit = str(inp.get("commit") or "").strip()
            repo = str(inp.get("repo_url") or "").strip()
            if proj and COMMIT_RE.fullmatch(commit) and repo:
                mapping[(proj, commit)] = repo
    return mapping


def build_benchmark_cases(
    reg: dict,
    start_number: int,
    *,
    ledger: list[dict] | None = None,
    image_inventory: dict[str, str] | None = None,
) -> list[BuiltCase]:
    root = get_repo_root() / reg["benchmarks"]["root"]
    runs = iter_suite_runs(root)
    repo_map = _collect_suite_repo_map(runs)
    bench_notes = reg["benchmarks"].get("notes") or {}
    cases: list[BuiltCase] = []
    number = start_number
    for dataset in reg["benchmarks"]["datasets"]:
        run, result = pick_latest_completed(runs, dataset)
        if run is None:
            folder = f"CASE-{number:02d}-{dataset}-未运行"
            fields = {
                "标题": "未运行", "产品": MISSING, "厂商": MISSING, "网址": MISSING,
                "CVSS": MISSING, "CWE": MISSING, "模型": MISSING, "Docker": MISSING,
                "受影响版本": MISSING, "漏洞类型": MISSING, "来源": "课程测试集",
            }
            sections = {
                "description": f"{MISSING}：该测试集在盘上没有任何 completed 运行。",
                "principle": MISSING, "chain": "", "code_lang": "", "code": "",
                "environment": MISSING,
                "steps": "未运行；原因见运行历史表。",
                "human": "未记录（缺失）",
            }
            report = render_report(
                number, dataset, dataset, fields, sections, [],
                doc=reg["benchmarks"]["root"], disposition="未运行",
                history=run_history(runs, dataset),
            )
            cases.append(BuiltCase(
                number=number, key=f"{dataset}-not-run", folder=folder,
                benchmark_label=dataset, fields=fields, report=report,
                evidence=EvidenceResult(), disposition="未运行",
                session_note="该测试集在盘上没有任何 completed 运行，未产生 Agent 会话日志。",
            ))
            number += 1
            continue

        info = build_benchmark_fields(
            dataset, run, result,
            ledger=ledger,
            image_inventory=image_inventory,
            repo_by_commit=repo_map,
        )
        fields = info["fields"]
        suite_provenance = resolve_case_provenance(
            manifest=info.get("manifest"),
            ledger_entry=info.get("run_ledger"),
            default_autonomous=True,
        )
        if suite_provenance.source != SOURCE_AGENT_AUTONOMOUS:
            fields["来源"] = suite_provenance.report_source
        sections = _benchmark_sections(dataset, info)
        results = benchmark_result_lines(dataset, info)
        folder = f"CASE-{number:02d}-{dataset}-{_slug(fields['标题'])}"
        doc = f"{reg['benchmarks']['root']}/{run['_dir'].name}/{dataset}"
        report = render_report(
            number, dataset, dataset, fields, sections, results,
            doc=doc, disposition="报送",
            history=run_history(runs, dataset),
        )
        cases.append(BuiltCase(
            number=number, key=f"{dataset}:{fields['标题']}", folder=folder,
            benchmark_label=dataset, fields=fields, report=report,
            evidence=EvidenceResult(), disposition="报送",
            run_dir=info["run_dir"], session_note="",
            note=str(bench_notes.get(dataset, "")),
        ))
        number += 1
    return cases


def build_campaign_cases(
    reg: dict,
    start_number: int,
    *,
    ledger: list[dict] | None = None,
    image_inventory: dict[str, str] | None = None,
) -> list[BuiltCase]:
    repo_root = get_repo_root()
    cases: list[BuiltCase] = []
    number = start_number
    campaign_items = reg.get("campaign_runs", [])
    dedup_plan = _vulngym_dedup_plan(campaign_items)
    globally_excluded = _vulngym_excluded_reports(reg)
    for item_index, item in enumerate(campaign_items):
        dataset = item["dataset"]
        run_dir = repo_root / item["run_dir"]
        if not run_dir.exists():
            continue
        pseudo_run: dict = {"preflight": {}}
        pseudo_res: dict = {"out_dir": str(run_dir)}
        raw_manifest = _read_json(run_dir / "manifest.json")
        manifest = raw_manifest if isinstance(raw_manifest, dict) else {}
        covered = [
            rid for rid in (manifest.get("covered_report_ids") or [])
            if isinstance(rid, str) and rid.strip()
        ]
        per_report = manifest.get("per_report")
        per_report = per_report if isinstance(per_report, dict) else {}
        if dataset == "vulngym" and covered and per_report:
            base_info = build_benchmark_fields(
                dataset, pseudo_run, pseudo_res,
                ledger=None,
                image_inventory=image_inventory,
            )
            scoped_index = _load_scoped_advisory_entries(run_dir, manifest)
            eval_text = _read_eval_stdout(run_dir)
            excluded = globally_excluded | {
                str(rid).strip().upper()
                for rid in (item.get("exclude_reports") or [])
                if str(rid).strip()
            }
            for report_id in covered:
                report_key = report_id.upper()
                if report_key in excluded or dedup_plan.get(report_key) != item_index:
                    continue
                per_entry = per_report.get(report_key) or per_report.get(report_id) or {}
                scoped_entry = scoped_index.get(report_key) or {}
                cases.append(_build_vulngym_advisory_case(
                    dataset=dataset, run_dir=run_dir, manifest=manifest,
                    report_id=report_key,
                    per_report_entry=per_entry if isinstance(per_entry, dict) else {},
                    scoped_entry=scoped_entry,
                    base_info=base_info, eval_text=eval_text,
                    number=number, disposition=item["disposition"],
                    dataset_doc=item["run_dir"], image_inventory=image_inventory,
                ))
                number += 1
            continue

        digest_dirs = (
            [repo_root / item["digest_run_dir"]] if item.get("digest_run_dir") else None
        )
        info = build_benchmark_fields(
            dataset, pseudo_run, pseudo_res,
            ledger=ledger,
            image_inventory=image_inventory,
            digest_run_dirs=digest_dirs,
        )
        fields = info["fields"]
        provenance = resolve_case_provenance(
            manifest=manifest,
            ledger_entry=info.get("run_ledger"),
            default_autonomous=True,
        )
        fields["来源"] = provenance.report_source
        if dataset == "cybergym" and fields["模型"] == MISSING:
            fields["模型"] = provenance.cybergym_model_fallback
        sections = _benchmark_sections(dataset, info)
        results = benchmark_result_lines(dataset, info)
        patch_selected: dict | None = None
        if item.get("patch_run_dir"):
            patch_selected = _select_patch_round(repo_root / item["patch_run_dir"])
            if patch_selected is not None:
                sections["patch"] = _patch_section_text(patch_selected)
        folder = f"CASE-{number:02d}-{dataset}-{_slug(fields['标题'])}"
        report = render_report(
            number, dataset, dataset, fields, sections, results,
            doc=item["run_dir"], disposition=item["disposition"],
        )
        cases.append(BuiltCase(
            number=number, key=item["key"], folder=folder,
            benchmark_label=dataset, fields=fields, report=report,
            evidence=EvidenceResult(), disposition=item["disposition"],
            run_dir=run_dir, session_note="",
            patch_dir=patch_selected["dir"] if patch_selected else None,
            note=str(item.get("note") or ""),
        ))
        number += 1
    return cases


def build_doc_cases(reg: dict, start_number: int) -> list[BuiltCase]:
    repo_root = get_repo_root()
    cases: list[BuiltCase] = []
    number = start_number
    for spec in reg["cases"]:
        doc_path = repo_root / spec["doc"]
        doc_text = _read_text(doc_path)
        sec_texts = [
            _read_text(repo_root / sd)
            for sd in spec.get("secondary_docs", [])
            if (repo_root / sd).exists()
        ]
        selectors = spec["units"][spec["group_by"]]
        for selector in selectors:
            prefix = selector["heading"]
            unit_scope = section_scope(doc_text, prefix)
            if prefix != "*" and not unit_scope:
                raise ValueError(f"{spec['key']}: heading '{prefix}' not found in {spec['doc']}")
            if selector.get("table_row"):
                row = table_row_scope(unit_scope, selector["table_row"])
                if not row:
                    raise ValueError(
                        f"{spec['key']}: table row '{selector['table_row']}' not found"
                    )
                unit_scope = row
            context = [
                section_scope(doc_text, item) for item in selector.get("context", [])
            ]
            fields = extract_fields(doc_text, unit_scope, prefix, context)
            if selector.get("table_row"):
                cells = [
                    c.strip() for c in unit_scope.splitlines()[-1].strip("|").split("|")
                ]
                if len(cells) >= 2 and cells[1]:
                    fields["标题"] = _clean_title(cells[1].replace("`", "")) or fields["标题"]
            sections = extract_sections(doc_text, unit_scope)

            for stext in sec_texts:
                if not stext:
                    continue
                sec_fields = extract_fields(stext, stext, "*", [])
                _merge_secondary_fields(fields, sec_fields)
                sec_sections = extract_sections(stext, stext)
                _merge_secondary_sections(sections, sec_sections)

            if fields["厂商"] == MISSING and fields["网址"] != MISSING:
                inferred_vendor = _vendor_from_url(fields["网址"])
                if inferred_vendor:
                    fields["厂商"] = inferred_vendor

            if not sections["steps"]:
                refs = "、".join(f"`{item['path']}`" for item in spec["evidence"])
                sections["steps"] = (
                    f"{MISSING}：原文未内嵌逐步复现；复现入口与原始日志见 {refs}，"
                    f"字段与说明见 `{spec['doc']}`。"
                )
            if not sections["human"]:
                sections["human"] = (
                    f"- 本案例为人工源码审计与本地脚本复现（无 Agent 自动会话日志），"
                    f"完整复现记录与边界说明见 `{spec['doc']}`。"
                )

            folder = f"CASE-{number:02d}-0day-{_slug(fields['标题'])}"
            doc_ref = spec["doc"]
            if spec.get("secondary_docs"):
                doc_ref = f"{spec['doc']}（并参考 {len(spec['secondary_docs'])} 份同案补充文档）"
            report = render_report(
                number, "0day", "其他（0day / 已知漏洞）", fields, sections,
                doc_result_lines(spec, unit_scope),
                doc=doc_ref, disposition=spec["disposition"],
            )
            cases.append(BuiltCase(
                number=number, key=spec["key"], folder=folder,
                benchmark_label="其他（0day / 已知漏洞）", fields=fields,
                report=report, evidence=EvidenceResult(),
                disposition=spec["disposition"],
                session_note=(
                    "该案例为人工/脚本复现，盘上无 Agent 会话日志；"
                    f"证据与复现记录见 {spec['doc']} 与 evidence/ 目录。"
                ),
            ))
            number += 1
    return cases


def generate(reg: dict, out_dir: Path, *, force: bool = False,
             only: Iterable[str] | None = None, prune: bool = False,
             prune_dry_run: bool = False,
             write_docs: bool = True,
             lock_ids: bool = True) -> dict:
    """Create or incrementally update the long-lived delivery directory."""
    ledger = _load_ledger(reg)
    image_inventory = _load_image_inventory(reg)
    bench_cases = build_benchmark_cases(
        reg, 1, ledger=ledger, image_inventory=image_inventory
    )
    doc_cases = build_doc_cases(reg, len(bench_cases) + 1)
    campaign_cases = build_campaign_cases(
        reg, len(bench_cases) + len(doc_cases) + 1,
        ledger=ledger, image_inventory=image_inventory,
    )
    cases = bench_cases + doc_cases + campaign_cases
    only_set = set(only or [])
    out_dir.mkdir(parents=True, exist_ok=True)
    lock_path = stable_ids_path(reg)
    ids, id_problems = assign_stable_ids(cases, load_stable_ids(lock_path))
    apply_stable_ids(cases, ids)
    if lock_ids:
        save_stable_ids(lock_path, ids)
    pruned: list[str] = []
    if prune or prune_dry_run:
        expected = {case.folder for case in cases}
        for stale in sorted(out_dir.glob("CASE-*")):
            if stale.is_dir() and stale.name not in expected:
                pruned.append(stale.name)
                if prune:
                    shutil.rmtree(stale)
    rows: list[dict] = []
    for case in cases:
        case_dir = out_dir / case.folder
        selected = not only_set or case.key in only_set or case.folder in only_set
        if selected:
            with tempfile.TemporaryDirectory() as td:
                tmp_case = Path(td) / case.folder
                row = materialize_case(case, reg, tmp_case)
                if case_dir.exists() and not force and dirs_equal(tmp_case, case_dir):
                    row["status"] = "unchanged"
                else:
                    if case_dir.exists():
                        shutil.rmtree(case_dir)
                    shutil.copytree(tmp_case, case_dir)
                    row["status"] = "written"
        else:
            row = _existing_row(case, case_dir)
            row["status"] = "untouched" if case_dir.exists() else "missing"
        rows.append(row)
    summary = {"cases": rows, "stable_ids": ids, "id_problems": id_problems,
               "pruned": pruned, "prune_dry_run": prune_dry_run}
    if write_docs:
        (out_dir / "README.md").write_text(render_readme(reg, summary), encoding="utf-8")
        (out_dir / "INDEX.md").write_text(render_index(summary), encoding="utf-8")
    return summary
