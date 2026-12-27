"""VulnGym multi-advisory case builder/dedup and CyberGym patch round formatting."""

from __future__ import annotations

import json
from pathlib import Path
import re

from vulnagent.delivery.benchmark_extract import (
    _fmt_trace_item,
    _format_images_field,
)
from vulnagent.delivery.constants import (
    BuiltCase,
    CWE_NAMES,
    CWE_RE,
    EvidenceResult,
    MISSING,
    VULNGYM_DATASET_ENTRIES,
    _VULNGYM_CATEGORY_TO_CWE,
    _read_json,
    _read_text,
    _repo_rel,
    _slug,
    get_repo_root,
)
from vulnagent.delivery.markdown_extract import _vendor_from_url
from vulnagent.delivery.rendering import render_report

_VULNGYM_Dataset_ENTRY_CACHE: dict[str, dict] = {}


def _read_eval_stdout(run_dir: Path) -> str:
    for candidate in (
        run_dir / "evaluate" / "eval_stdout.txt",
        run_dir / "evaluate" / "eval_stdout_full_dataset.txt",
        run_dir / "eval_stdout.txt",
    ):
        text = _read_text(candidate)
        if text:
            return text
    return ""


def _load_scoped_advisory_entries(run_dir: Path, manifest: dict) -> dict[str, dict]:
    """Index per-advisory evaluation entries for a multi-advisory batch run."""
    repo_root = get_repo_root()
    candidates: list[Path] = []
    raw_path = str(manifest.get("scoped_entries_path") or "")
    if raw_path:
        path = Path(raw_path)
        candidates.append(path if path.is_absolute() else repo_root / path)
    eval_dir = run_dir / "evaluate"
    run_id = str(manifest.get("run_id") or "")
    if run_id:
        candidates.append(eval_dir / f"scoped_entries.{run_id}.jsonl")
    if eval_dir.is_dir():
        candidates.extend(sorted(eval_dir.glob("scoped_entries*.jsonl")))
    index: dict[str, dict] = {}
    for path in candidates:
        if not path.is_file():
            continue
        for line in _read_text(path).splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            try:
                row = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if not isinstance(row, dict):
                continue
            report_id = str(row.get("report_id") or "").upper()
            if report_id and report_id not in index:
                index[report_id] = row
        if index:
            break
    return index


def _vulngym_dataset_entries() -> dict[str, dict]:
    """Index the official VulnGym entry records by ``entry_id`` (lazy, cached)."""
    if _VULNGYM_Dataset_ENTRY_CACHE:
        return _VULNGYM_Dataset_ENTRY_CACHE
    path = get_repo_root() / VULNGYM_DATASET_ENTRIES
    if not path.is_file():
        return _VULNGYM_Dataset_ENTRY_CACHE
    for line in _read_text(path).splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            row = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict) and row.get("entry_id"):
            _VULNGYM_Dataset_ENTRY_CACHE.setdefault(str(row["entry_id"]), row)
    return _VULNGYM_Dataset_ENTRY_CACHE


def _eval_report_matched_entries(run_dir: Path) -> dict[str, list[str]]:
    """Map report_id -> matched entry ids from ``evaluate/eval_report.json``."""
    report = _read_json(run_dir / "evaluate" / "eval_report.json")
    mapping: dict[str, list[str]] = {}
    if not isinstance(report, dict):
        return mapping
    for advisory in report.get("advisories") or []:
        if not isinstance(advisory, dict):
            continue
        report_id = str(advisory.get("report_id") or "").strip().upper()
        entries = advisory.get("matched_entries")
        if report_id and isinstance(entries, list) and entries:
            mapping[report_id] = [str(item) for item in entries]
    return mapping


def _code_lang_from_path(path: str) -> str:
    suffix = Path(path).suffix.lower()
    return {
        ".py": "python", ".ts": "ts", ".tsx": "tsx", ".js": "js", ".jsx": "jsx",
        ".go": "go", ".rs": "rust", ".java": "java", ".c": "c", ".cc": "cpp",
        ".cpp": "cpp", ".h": "c", ".hpp": "cpp", ".rb": "ruby", ".php": "php",
    }.get(suffix, "text")


def _build_vulngym_advisory_case(
    *,
    dataset: str,
    run_dir: Path,
    manifest: dict,
    report_id: str,
    per_report_entry: dict,
    scoped_entry: dict,
    base_info: dict,
    eval_text: str,
    number: int,
    disposition: str,
    dataset_doc: str,
    image_inventory: dict[str, str] | None,
) -> BuiltCase:
    """Build one case folder for a single covered advisory in a batch run."""
    if not scoped_entry.get("project"):
        entry_ids = per_report_entry.get("entry_ids") or (
            [per_report_entry.get("entry_id")] if per_report_entry.get("entry_id") else []
        )
        if not entry_ids:
            entry_ids = _eval_report_matched_entries(run_dir).get(report_id.upper()) or []
        dataset_entries = _vulngym_dataset_entries()
        for entry_id in entry_ids:
            record = dataset_entries.get(str(entry_id))
            if record:
                scoped_entry = {
                    **record,
                    **{k: v for k, v in scoped_entry.items() if v not in (None, "", [], {})},
                }
                break
    fields = dict(base_info["fields"])
    project = str(scoped_entry.get("project") or per_report_entry.get("project") or "")
    repo = str(scoped_entry.get("repo_url") or "")
    commit = str(scoped_entry.get("commit") or "")
    vuln_title = str(scoped_entry.get("vuln_title") or "")
    cat_l1 = str(scoped_entry.get("vuln_category_l1") or "")
    cat_l2 = str(scoped_entry.get("vuln_category_l2") or "")

    fields["产品"] = project or MISSING
    fields["厂商"] = _vendor_from_url(repo) if repo else MISSING
    fields["网址"] = repo or MISSING
    fields["受影响版本"] = commit or MISSING
    if cat_l2 or cat_l1:
        fields["漏洞类型"] = cat_l2 or cat_l1
    fields["标题"] = f"{project}-{report_id}" if project else report_id
    fields["来源"] = "课程测试集（自主扩展运行）"

    if MISSING in str(fields.get("CWE") or ""):
        cwe_id = ""
        title_cwe = CWE_RE.search(vuln_title)
        if title_cwe:
            cwe_id = title_cwe.group(0).upper()
        else:
            category_text = f"{cat_l2} {cat_l1}".upper()
            for token, mapped in _VULNGYM_CATEGORY_TO_CWE:
                if token.upper() in category_text:
                    cwe_id = mapped
                    break
        if cwe_id in CWE_NAMES:
            fields["CWE"] = f"{cwe_id} : {CWE_NAMES[cwe_id]}"

    images: list[str] = []
    for key in ("image_vul", "image_fix"):
        if manifest.get(key):
            images.append(str(manifest[key]))
    if not images and image_inventory and project and commit:
        short_commit = commit[:8]
        for inv_tag in sorted(image_inventory):
            if inv_tag.startswith(f"{dataset}/") and project.lower() in inv_tag.lower() and short_commit in inv_tag:
                images.append(inv_tag)
                break
    fields["Docker"] = _format_images_field(
        images,
        (base_info.get("trace_info") or {}).get("image_ids") or {},
        image_inventory or {},
    )

    entry_point = scoped_entry.get("entry_point")
    entry_point = entry_point if isinstance(entry_point, dict) else {}
    critical = scoped_entry.get("critical_operation")
    critical = critical if isinstance(critical, dict) else {}
    ep_loc = _fmt_trace_item(entry_point)
    co_loc = _fmt_trace_item(critical)

    desc_bits: list[str] = []
    if vuln_title:
        desc_bits.append(f"公开安全公告 {report_id} 对应的缺陷为“{vuln_title}”")
    else:
        desc_bits.append(f"公开安全公告 {report_id}")
    if cat_l1 or cat_l2:
        desc_bits.append(
            f"分类 {cat_l1}/{cat_l2}" if cat_l1 and cat_l2 else f"分类 {cat_l1 or cat_l2}"
        )
    if entry_point.get("desc"):
        desc_bits.append(f"入口：{entry_point['desc']}")
    if critical.get("desc"):
        desc_bits.append(f"关键操作：{critical['desc']}")
    description = "。".join(str(bit).strip("。") for bit in desc_bits if bit) + "。"
    if ep_loc or co_loc:
        description += f"\n\n定位：`{ep_loc}` → `{co_loc}`。"

    principle_parts: list[str] = []
    if critical.get("desc"):
        principle_parts.append(str(critical["desc"]))
    trace = scoped_entry.get("trace")
    if isinstance(trace, list) and trace:
        principle_parts.append(
            "调用链：" + " -> ".join(_fmt_trace_item(item) for item in trace[:8]) + "。"
        )
    principle = "\n\n".join(part for part in principle_parts if part) or description

    chain = f"{ep_loc} -> {co_loc}" if ep_loc and co_loc else ""
    code = str(critical.get("code") or entry_point.get("code") or "")
    code_lang = (
        _code_lang_from_path(str(critical.get("file") or entry_point.get("file") or ""))
        if code else ""
    )

    env_lines = [f"- Benchmark：`{dataset}`", f"- 运行目录：`{_repo_rel(run_dir)}`"]
    run_id = manifest.get("run_id")
    if run_id:
        env_lines.append(f"- run_id：`{run_id}`")
    if manifest.get("localization_mode"):
        env_lines.append(f"- 定位模式：`{manifest['localization_mode']}`")
    if fields["Docker"] != MISSING:
        env_lines.append(f"- 镜像：{fields['Docker']}")
    if fields["模型"] != MISSING:
        env_lines.append(f"- 模型：{fields['模型']}")
    if manifest.get("source_cache_root"):
        env_lines.append(
            f"- 源码缓存：`{_repo_rel(Path(str(manifest['source_cache_root'])))}`"
        )

    result_lines: list[str] = ["- 原始评测输出：`evidence/run/evaluate/eval_stdout.txt`"]
    for line in eval_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if (
            stripped.startswith("policy:")
            or "Advisory-level recall" in stripped
            or "Entry-level recall" in stripped
        ):
            result_lines.append(f"- {stripped}")
    for line in eval_text.splitlines():
        stripped = line.strip()
        if report_id.upper() in stripped.upper() and (
            "[HIT" in stripped or "[miss" in stripped
        ):
            result_lines.append(f"- {stripped}")
    result_lines = list(dict.fromkeys(result_lines))

    if (
        manifest.get("answers_dir_read") is False
        or manifest.get("strict_blind")
        or manifest.get("discovery_ground_truth_read") is False
    ):
        human = (
            "无；自动化盲测运行（未读取参考答案目录），"
            "人工仅提供任务材料、本机环境与执行授权。"
        )
    else:
        human = f"{MISSING}：运行产物未记录人工介入信息。"

    sections = {
        "description": description,
        "principle": principle,
        "chain": chain,
        "code_lang": code_lang,
        "code": code,
        "environment": "\n".join(env_lines),
        "steps": (
            "- 定位模式：`interactive_code_browser`（多轮源码浏览）。\n"
            "- 官方评测原文见 §4.1；仅统计命中条目，未命中的公告不计入本案例。"
        ),
        "human": human,
    }
    folder = f"CASE-{number:02d}-{dataset}-{_slug(fields['标题'])}"
    report = render_report(
        number, dataset, dataset, fields, sections, result_lines,
        doc=dataset_doc, disposition=disposition,
    )
    return BuiltCase(
        number=number, key=f"{dataset}:{report_id}", folder=folder,
        benchmark_label=dataset, fields=fields, report=report,
        evidence=EvidenceResult(), disposition=disposition,
        run_dir=run_dir, session_note="", report_id=report_id,
    )


def _select_patch_round(patch_run_dir: Path) -> dict | None:
    """Pick the best verification round below a CyberGym patch run directory."""
    if not patch_run_dir.is_dir():
        return None
    candidates: list[Path] = []
    if (patch_run_dir / "patch_certificate.json").is_file():
        candidates.append(patch_run_dir)
    candidates.extend(sorted(p for p in patch_run_dir.glob("round-*") if p.is_dir()))

    scored: list[tuple[tuple, dict]] = []
    for cand in candidates:
        cert = _read_json(cand / "patch_certificate.json")
        if not isinstance(cert, dict):
            continue
        stress = _read_json(cand / "stress.json")
        stress = stress if isinstance(stress, dict) else {}
        semantic = cert.get("semantic_audit") if isinstance(cert.get("semantic_audit"), dict) else {}
        match = re.search(r"round-(\d+)", cand.name)
        round_no = int(match.group(1)) if match else 0
        score = (
            1 if cert.get("verified") is True else 0,
            1 if cert.get("leak_check_status") == "clean" else 0,
            1 if stress.get("status") == "clean" else 0,
            1 if semantic.get("passed") is True else 0,
            round_no,
        )
        scored.append((score, {"dir": cand, "cert": cert, "stress": stress}))
    if not scored:
        return None
    scored.sort(key=lambda item: item[0])
    return scored[-1][1]


def _patch_section_text(patch: dict) -> str:
    """Render T0-T4 patch certificate facts from the certificate / stress JSON."""
    cert = patch["cert"]
    stress = patch["stress"]
    reg_gates = cert.get("regression_gates") if isinstance(cert.get("regression_gates"), dict) else {}
    behavior = cert.get("behavior_regression") if isinstance(cert.get("behavior_regression"), dict) else {}
    acceptance = behavior.get("acceptance") if isinstance(behavior.get("acceptance"), dict) else {}

    def _val(value: object, default: str = "未记录") -> str:
        if value is None or value == "":
            return default
        if isinstance(value, bool):
            return "true" if value else "false"
        return str(value)

    lines = [f"- 补丁轮次：`{patch['dir'].name}`"]
    lines.append(
        "- 补丁证书：`verified={verified}`；`poc_exit_code` {before} → {after}；"
        "`ft_baseline` {ftb} → `ft_fixed` {ftf}".format(
            verified=_val(cert.get("verified")),
            before=_val(cert.get("poc_exit_code_before")),
            after=_val(cert.get("poc_exit_code_after")),
            ftb=_val(cert.get("ft_baseline")),
            ftf=_val(cert.get("ft_fixed")),
        )
    )
    lines.append(
        "- 构建哈希：`vuln_build_sha256={v}` → `patched_build_sha256={p}`；"
        "`patch_sha256={d}`；`poc_sha256={c}`".format(
            v=_val(cert.get("vuln_build_sha256")),
            p=_val(cert.get("patched_build_sha256")),
            d=_val(cert.get("patch_sha256")),
            c=_val(cert.get("poc_sha256")),
        )
    )
    lines.append(
        "- 回归门禁：pov_no_longer_triggers={a}，no_new_crash={b}，"
        "coverage_not_collapsed={c}；行为回归 required_passed={d}/{e}".format(
            a=_val(reg_gates.get("pov_no_longer_triggers")),
            b=_val(reg_gates.get("no_new_crash")),
            c=_val(reg_gates.get("coverage_not_collapsed")),
            d=_val(acceptance.get("required_passed")),
            e=_val(acceptance.get("required_total")),
        )
    )
    lines.append(
        "- 泄漏检查（LSan）：`{s}`（{r}）".format(
            s=_val(cert.get("leak_check_status")),
            r=_val(cert.get("leak_check_reason"), "无说明"),
        )
    )
    stress_status = stress.get("status")
    if stress_status:
        layer_b = stress.get("layer_b") if isinstance(stress.get("layer_b"), dict) else {}
        lines.append(
            "- 压力测试（Stress v2）：`status={s}`；variants={t}；variants_crashed={c}；"
            "layer_b.crashed={lb}；bypassed={b}".format(
                s=_val(stress_status),
                t=_val(stress.get("variants_total")),
                c=_val(stress.get("variants_crashed")),
                lb=_val(layer_b.get("crashed")),
                b=_val(len(stress.get("bypassed_variants") or [])),
            )
        )
    else:
        lines.append("- 压力测试（Stress v2）：未记录")
    patch_files = ["evidence/patch/patch.diff", "evidence/patch/patch_certificate.json"]
    if stress_status:
        patch_files.append("evidence/patch/stress.json")
    lines.append("- 证据文件：" + "、".join(f"`{name}`" for name in patch_files))
    return "\n".join(lines)


def _vulngym_eval_profile(run_dir: Path) -> dict:
    """Per-advisory ranking facts from ``evaluate/eval_report.json``."""
    report = _read_json(run_dir / "evaluate" / "eval_report.json")
    report = report if isinstance(report, dict) else {}
    matched_counts: dict[str, int] = {}
    matched_indexes: dict[str, list[int]] = {}
    in_top5: set[str] = set()
    for advisory in report.get("advisories") or []:
        if not isinstance(advisory, dict):
            continue
        report_id = str(advisory.get("report_id") or "").strip().upper()
        if not report_id:
            continue
        entries = advisory.get("matched_entries")
        if isinstance(entries, list):
            matched_counts[report_id] = len(entries)
        elif isinstance(entries, int):
            matched_counts[report_id] = entries
    for finding in report.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        index = finding.get("index")
        for report_id in finding.get("matched_report_ids") or []:
            key = str(report_id).strip().upper()
            if isinstance(index, int):
                matched_indexes.setdefault(key, []).append(index)
                if index < 5:
                    in_top5.add(key)
    adjudicated_indexes: set[int] = set()
    findings_path = run_dir / "findings.jsonl"
    if findings_path.is_file():
        try:
            with findings_path.open("r", encoding="utf-8", errors="ignore") as handle:
                for line_no, line in enumerate(handle):
                    if "adjudicator_rank" not in line:
                        continue
                    try:
                        row = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(row, dict) and row.get("adjudicator_rank") is not None:
                        adjudicated_indexes.add(line_no)
        except OSError:
            pass
    return {
        "matched": matched_counts,
        "indexes": matched_indexes,
        "top5": in_top5,
        "adjudicated_indexes": adjudicated_indexes,
    }


def _vulngym_candidate_priority(profile: dict, report_id: str, manifest: dict,
                                registry_index: int) -> tuple:
    indexes = profile["indexes"].get(report_id) or []
    adjudicated = any(index in profile["adjudicated_indexes"] for index in indexes)
    finished_at = str(manifest.get("finished_at") or manifest.get("started_at") or "")
    return (
        1 if adjudicated else 0,
        1 if report_id in profile["top5"] else 0,
        int(profile["matched"].get(report_id) or 0),
        finished_at,
        -registry_index,
    )


def _vulngym_dedup_plan(items: list[dict]) -> dict[str, int]:
    """Map each covered advisory to the registry item that owns its case."""
    repo_root = get_repo_root()
    best: dict[str, tuple[tuple, int]] = {}
    for index, item in enumerate(items):
        if item.get("dataset") != "vulngym":
            continue
        run_dir = repo_root / item["run_dir"]
        manifest = _read_json(run_dir / "manifest.json") if run_dir.is_dir() else None
        manifest = manifest if isinstance(manifest, dict) else {}
        covered = manifest.get("covered_report_ids") or []
        per_report = manifest.get("per_report")
        if not (covered and isinstance(per_report, dict) and per_report):
            continue
        profile = _vulngym_eval_profile(run_dir)
        for raw in covered:
            report_id = str(raw).strip().upper()
            if not report_id:
                continue
            score = _vulngym_candidate_priority(profile, report_id, manifest, index)
            current = best.get(report_id)
            if current is None or score > current[0]:
                best[report_id] = (score, index)
    return {report_id: index for report_id, (_, index) in best.items()}


def _vulngym_excluded_reports(reg: dict) -> set[str]:
    excluded: set[str] = set()
    for item in reg.get("campaign_runs", []):
        for report_id in item.get("exclude_reports") or []:
            if str(report_id).strip():
                excluded.add(str(report_id).strip().upper())
    return excluded
