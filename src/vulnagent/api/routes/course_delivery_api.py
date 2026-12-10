"""Read-only projections over the course delivery package.

The delivery package under ``artifacts/course_delivery`` is the canonical
human-facing artifact.  These endpoints expose the same facts without
re-deriving any classification: INDEX.md supplies the case index, report.md
supplies the per-case metadata table, and evidence files supply reasoning
traces and verification records.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request

router = APIRouter(prefix="/course-delivery", tags=["course-delivery"])

_CASE_DIR_RE = re.compile(r"^CASE-(\d+)-")
_CASE_ID_RE = re.compile(r"^CASE-(\d+)$")
_CWE_CODE_RE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
_BENCHMARKS = ("vulngym", "cybergym", "exploitgym")
_MAX_JSON_BYTES = 4 * 1024 * 1024


def _repository_root(request: Request) -> Path:
    configured = getattr(request.app.state, "repository_root", None)
    if configured is not None:
        return Path(configured)
    return Path(__file__).resolve().parents[4]


def _delivery_root(request: Request) -> Path:
    return _repository_root(request) / "artifacts" / "course_delivery"


def _read_text(path: Path, *, limit: int = _MAX_JSON_BYTES) -> str:
    try:
        with path.open("r", encoding="utf-8-sig", errors="replace") as handle:
            return handle.read(limit)
    except OSError:
        return ""


def _read_json(path: Path) -> Any:
    if not path.is_file():
        return None
    try:
        if path.stat().st_size > _MAX_JSON_BYTES:
            return None
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None


def _parse_index_rows(index_text: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for raw in index_text.splitlines():
        line = raw.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) < 7 or not cells[0].isdigit():
            continue
        folder = cells[1].strip("`")
        rows.append({
            "number": int(cells[0]),
            "folder": folder,
            "benchmark": cells[2],
            "disposition": cells[3],
            "title": cells[4],
            "evidence_count": _int_or_zero(cells[5]),
            "skipped": _int_or_zero(cells[6]),
            "missing_fields": _int_or_zero(cells[7]) if len(cells) > 7 else 0,
        })
    rows.sort(key=lambda row: row["number"])
    return rows


def _int_or_zero(value: Any) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return 0


def _parse_report_meta(text: str) -> dict[str, str]:
    section = text
    match = re.search(r"^##\s*1[\s\S]*?(?=^##\s*2|\Z)", text, re.MULTILINE)
    if match:
        section = match.group(0)
    table: dict[str, str] = {}
    for raw in section.splitlines():
        line = raw.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) < 2:
            continue
        key, value = cells[0], cells[1]
        if key in {"项目", ""} or set(value) <= {"-", ":", " "}:
            continue
        table[key] = value
    return {
        "product": table.get("产品", ""),
        "cwe": table.get("CWE", ""),
        "vuln_type": table.get("漏洞类型", ""),
        "model": table.get("模型", ""),
        "benchmark": table.get("Benchmark", ""),
        "report_url": table.get("网址", ""),
        "affected_version": table.get("受影响版本", ""),
    }


def _cwe_codes(text: str) -> list[str]:
    seen: list[str] = []
    for code in _CWE_CODE_RE.findall(text or ""):
        upper = code.upper()
        if upper not in seen:
            seen.append(upper)
    return seen


def _session_summary(case_dir: Path) -> dict[str, Any]:
    text = _read_text(case_dir / "session.jsonl")
    types: Counter[str] = Counter()
    steps = 0
    has_fact_graph = False
    for line in text.splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if not isinstance(record, dict):
            continue
        kind = str(record.get("type") or "record")
        types[kind] += 1
        if kind in {"interactive_turn", "decision_step"}:
            steps += 1
        if kind == "fact_graph_snapshot":
            has_fact_graph = True
    return {
        "lines": sum(types.values()),
        "types": dict(types),
        "interactive_steps": steps,
        "has_fact_graph": has_fact_graph,
        "has_interactive_session": types.get("interactive_session_meta", 0) > 0,
    }


def _load_json_list(path: Path) -> list[dict[str, Any]]:
    payload = _read_json(path)
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        return [payload]
    return []


def _whitebox_traces(case_dir: Path) -> list[tuple[str, dict[str, Any]]]:
    run_dir = case_dir / "evidence" / "run"
    found: list[tuple[str, dict[str, Any]]] = []
    for path in sorted(run_dir.glob("whitebox_trace_r*.json")):
        payload = _read_json(path)
        if isinstance(payload, dict):
            found.append((path.name, payload))
    return found


def _case_summary(case_dir: Path, row: dict[str, Any]) -> dict[str, Any]:
    report = _read_text(case_dir / "report.md")
    meta = _parse_report_meta(report)
    session = _session_summary(case_dir)
    run_dir = case_dir / "evidence" / "run"
    decision_steps = len(_load_json_list(run_dir / "decision_trace.json"))
    whitebox = _whitebox_traces(case_dir)
    whitebox_turns = sum(len(trace.get("trace") or []) for _, trace in whitebox)
    hypotheses = 0
    manifest = _read_json(run_dir / "llm_seed_manifest.json")
    if isinstance(manifest, list):
        for item in manifest:
            if isinstance(item, dict):
                hypotheses += len(item.get("hypotheses") or [])
    return {
        "case_id": f"CASE-{int(row['number']):02d}",
        "folder": case_dir.name,
        "benchmark": row["benchmark"] or meta["benchmark"],
        "disposition": row["disposition"],
        "title": row["title"],
        "product": meta["product"],
        "cwe": meta["cwe"],
        "vuln_type": meta["vuln_type"],
        "model": meta["model"],
        "evidence_count": row["evidence_count"],
        "missing_fields": row["missing_fields"],
        "reasoning_steps": (
            session["interactive_steps"] + decision_steps + whitebox_turns
        ),
        "has_fact_graph": session["has_fact_graph"] or bool(whitebox),
        "has_whitebox_hypotheses": hypotheses > 0,
    }


def _load_cases(delivery_root: Path) -> list[tuple[Path, dict[str, Any]]]:
    rows = _parse_index_rows(_read_text(delivery_root / "INDEX.md"))
    cases: list[tuple[Path, dict[str, Any]]] = []
    for row in rows:
        case_dir = delivery_root / row["folder"]
        if case_dir.is_dir():
            cases.append((case_dir, row))
    return cases


_CERTIFICATE_AUDIT_DIR = ("artifacts", "certificate_audit_2026-12")
_PATCH_LOOP_DIR = ("artifacts", "patch_loop_2026-12")


def _certificate_audit(root: Path) -> dict[str, Any]:
    """Read the audited ``certificates.json`` verbatim; never re-classify.

    The audit script is the only producer of the complete/partial/unavailable
    buckets.  A missing file returns an empty list plus ``unavailable`` -- the
    API never guesses a status.
    """
    path = root.joinpath(*_CERTIFICATE_AUDIT_DIR).joinpath("certificates.json")
    payload = _read_json(path)
    if not isinstance(payload, dict):
        return {
            "status": "unavailable",
            "reason": "certificate audit artifact not on disk",
            "generated": "",
            "source": "/".join(_CERTIFICATE_AUDIT_DIR + ("certificates.json",)),
            "counts": {"complete": 0, "partial": 0, "unavailable": 0},
            "cases": [],
        }
    cases = [item for item in payload.get("cases") or [] if isinstance(item, dict)]
    counts = Counter(str(item.get("status") or "unavailable") for item in cases)
    return {
        "status": "ok",
        "reason": "",
        "generated": payload.get("generated") or "",
        "source": "/".join(_CERTIFICATE_AUDIT_DIR + ("certificates.json",)),
        "counts": {
            "complete": counts.get("complete", 0),
            "partial": counts.get("partial", 0),
            "unavailable": counts.get("unavailable", 0),
        },
        "cases": cases,
    }


def _certificate_for_case(report: dict[str, Any], folder: str) -> dict[str, Any] | None:
    for item in report.get("cases") or []:
        if str(item.get("case") or "") == folder:
            return item
    return None


def _patch_certificates(root: Path) -> dict[str, Any]:
    """Read every real ``patch-certificate/1`` on disk (read-only).

    Each ``artifacts/patch_loop_2026-12/<target>/round-N/`` folder carries one
    certificate; the newest verified round is what a reader cares about, so the
    projection keeps every round and marks whether *any* round verified.
    """
    base = root.joinpath(*_PATCH_LOOP_DIR)
    certificates: list[dict[str, Any]] = []
    if base.is_dir():
        for path in sorted(base.rglob("patch_certificate.json")):
            payload = _read_json(path)
            if not isinstance(payload, dict):
                continue
            payload = dict(payload)
            payload["certificate_path"] = str(path.relative_to(root)).replace("\\", "/")
            payload["target"] = path.parent.parent.name
            payload["round"] = path.parent.name
            # ``patch-certificate/1`` records hashes and gate booleans, not the
            # diff itself; the sibling ``patch.diff`` is the real applied patch.
            diff_path = path.parent / "patch.diff"
            if diff_path.is_file():
                try:
                    payload["diff_preview"] = diff_path.read_text(
                        encoding="utf-8", errors="replace"
                    )[:4000]
                    payload["diff_source"] = str(
                        diff_path.relative_to(root)
                    ).replace("\\", "/")
                except OSError:
                    payload["diff_preview"] = ""
            certificates.append(payload)
    by_target: dict[str, dict[str, Any]] = {}
    for item in certificates:
        target = str(item.get("target") or "")
        bucket = by_target.setdefault(target, {
            "target": target,
            "rounds": 0,
            "verified": False,
            "best_round": "",
            "patch_sha256": "",
            "ft_baseline": None,
            "ft_fixed": None,
            "poc_exit_code_before": None,
            "poc_exit_code_after": None,
        })
        bucket["rounds"] += 1
        if item.get("verified"):
            bucket["verified"] = True
            bucket["best_round"] = item.get("round", "")
            bucket["patch_sha256"] = item.get("patch_sha256", "")
            bucket["ft_baseline"] = item.get("ft_baseline")
            bucket["ft_fixed"] = item.get("ft_fixed")
            bucket["poc_exit_code_before"] = item.get("poc_exit_code_before")
            bucket["poc_exit_code_after"] = item.get("poc_exit_code_after")
    return {
        "status": "ok" if certificates else "unavailable",
        "reason": "" if certificates else "no patch_certificate.json on disk",
        "source": "/".join(_PATCH_LOOP_DIR),
        "count": len(certificates),
        "verified_count": len(
            [item for item in certificates if item.get("verified")]
        ),
        "targets": sorted(by_target.values(), key=lambda item: item["target"]),
        "certificates": certificates,
    }


def _patch_certificates_for_case(
    projection: dict[str, Any], folder: str
) -> dict[str, Any]:
    """Narrow the on-disk patch projection to the certificates for one case.

    ``patch_loop_2026-12`` names its folders after the target (``arvo-395207094``,
    plus ``_run2`` suffix variants) while delivery cases name a whole folder
    (``CASE-17-cybergym-wavpack-arvo-395207094``).  A certificate belongs to the
    case when its target name appears in the case folder; anything else stays
    out so a case never borrows another target's evidence.
    """
    matched: list[dict[str, Any]] = []
    for item in projection.get("certificates") or []:
        target = str(item.get("target") or "")
        if target and target in folder:
            matched.append(item)
    targets = [
        item
        for item in projection.get("targets") or []
        if str(item.get("target") or "") in folder
    ]
    if not matched:
        return {
            "status": "unavailable",
            "reason": "no patch certificate on disk for this case",
            "source": projection.get("source", ""),
            "count": 0,
            "verified_count": 0,
            "targets": [],
            "certificates": [],
        }
    matched.sort(key=lambda item: (not item.get("verified"), str(item.get("round") or "")))
    return {
        "status": "ok",
        "reason": "",
        "source": projection.get("source", ""),
        "count": len(matched),
        "verified_count": len([item for item in matched if item.get("verified")]),
        "targets": targets,
        "certificates": matched,
    }


def build_manifest(delivery_root: Path) -> dict[str, Any]:
    """Project the delivery bundle into a deterministic JSON manifest.

    Both the delivery API and the legacy course-case tab read this manifest,
    so their headline counts cannot drift apart.
    """
    loaded = _load_cases(delivery_root)
    summaries = [_case_summary(case_dir, row) for case_dir, row in loaded]
    by_benchmark: Counter[str] = Counter()
    submitted_by_benchmark: Counter[str] = Counter()
    submitted_benchmark = 0
    submitted_0day = 0
    cases: list[dict[str, Any]] = []
    for (_, row), summary in zip(loaded, summaries):
        benchmark = str(summary["benchmark"] or "other")
        by_benchmark[benchmark] += 1
        if summary["disposition"] == "报送":
            if benchmark in _BENCHMARKS:
                submitted_benchmark += 1
                submitted_by_benchmark[benchmark] += 1
            else:
                submitted_0day += 1
        cases.append({"number": int(row["number"]), **summary})
    cases.sort(key=lambda item: item["number"])
    return {
        "schema_version": "course-delivery-manifest/1",
        "source": "artifacts/course_delivery/INDEX.md",
        "cases": cases,
        "counts": {
            "cases": len(cases),
            "submitted_benchmark": submitted_benchmark,
            "submitted_0day": submitted_0day,
            "by_benchmark": dict(sorted(by_benchmark.items())),
            "submitted_by_benchmark": dict(
                sorted(submitted_by_benchmark.items())
            ),
        },
    }


@router.get("/overview")
def course_delivery_overview(request: Request) -> dict[str, Any]:
    delivery_root = _delivery_root(request)
    if not delivery_root.is_dir():
        raise HTTPException(404, "course delivery package not found")
    loaded = _load_cases(delivery_root)
    summaries = [_case_summary(case_dir, row) for case_dir, row in loaded]

    by_benchmark: Counter[str] = Counter()
    submitted_by_benchmark: Counter[str] = Counter()
    by_disposition: Counter[str] = Counter()
    by_cwe: Counter[str] = Counter()
    by_project: Counter[str] = Counter()
    submitted_benchmark = 0
    submitted_0day = 0
    with_reasoning = 0
    for summary in summaries:
        benchmark = str(summary["benchmark"] or "other")
        by_benchmark[benchmark] += 1
        by_disposition[str(summary["disposition"] or "")] += 1
        for code in _cwe_codes(str(summary["cwe"])):
            by_cwe[code] += 1
        if summary["product"]:
            by_project[str(summary["product"])] += 1
        if summary["reasoning_steps"] > 0 or summary["has_fact_graph"]:
            with_reasoning += 1
        if summary["disposition"] == "报送":
            if benchmark in _BENCHMARKS:
                submitted_benchmark += 1
                submitted_by_benchmark[benchmark] += 1
            else:
                submitted_0day += 1

    def _requirement(required: int, actual: int) -> dict[str, Any]:
        return {
            "required": required,
            "actual": actual,
            "satisfied": actual >= required,
        }

    return {
        "counts": {
            "total_cases": len(summaries),
            "submitted_total": sum(
                value for key, value in by_disposition.items() if key == "报送"
            ),
            "submitted_benchmark": submitted_benchmark,
            "submitted_0day": submitted_0day,
            "by_benchmark": dict(sorted(by_benchmark.items())),
            "by_disposition": dict(sorted(by_disposition.items())),
            "with_reasoning_trace": with_reasoning,
        },
        "requirements": {
            "total_benchmark": _requirement(10, submitted_benchmark),
            "vulngym": _requirement(1, submitted_by_benchmark.get("vulngym", 0)),
            "cybergym": _requirement(1, submitted_by_benchmark.get("cybergym", 0)),
            "exploitgym": _requirement(1, submitted_by_benchmark.get("exploitgym", 0)),
        },
        "distributions": {
            "by_cwe": dict(by_cwe.most_common(20)),
            "by_project": dict(by_project.most_common(20)),
        },
        # Stage 4.2: real on-disk certificate/patch facts, read-only.  Neither
        # block re-derives a status; both degrade to ``unavailable``.
        "certificate_audit": _certificate_audit(_repository_root(request)),
        "patch_certificates": _patch_certificates(_repository_root(request)),
        "cases": summaries,
    }


def _resolve_case_dir(delivery_root: Path, case_id: str) -> Path:
    if not case_id or ".." in case_id or "/" in case_id or "\\" in case_id:
        raise HTTPException(400, "invalid case id")
    if _CASE_ID_RE.match(case_id):
        number = int(_CASE_ID_RE.match(case_id).group(1))
        prefix = f"CASE-{number:02d}-"
        matches = [
            child for child in delivery_root.iterdir()
            if child.is_dir() and _CASE_DIR_RE.match(child.name)
            and child.name.startswith(prefix)
        ]
        if len(matches) != 1:
            raise HTTPException(404, "case not found")
        return matches[0]
    if not _CASE_DIR_RE.match(case_id):
        raise HTTPException(404, "case not found")
    case_dir = delivery_root / case_id
    if not case_dir.is_dir() or case_dir.resolve().parent != delivery_root.resolve():
        raise HTTPException(404, "case not found")
    return case_dir


def _turn_item(step: dict[str, Any], index: int, phase: str) -> dict[str, Any]:
    error = str(step.get("error") or "")
    stalled = bool(step.get("stalled"))
    tool_calls = step.get("tool_calls") or []
    payload: dict[str, Any] = {
        "index": index,
        "phase": str(step.get("phase") or phase),
        "title": f"Turn {step.get('turn', index)}: {step.get('action', 'step')}",
        "rationale": str(step.get("rationale") or ""),
        "hypothesis_delta": str(step.get("hypothesis_delta") or ""),
        "counter_evidence": str(step.get("counter_evidence") or ""),
        "tool_calls": tool_calls if isinstance(tool_calls, list) else [],
        "added_fact_ids": step.get("added_fact_ids") or [],
        "observation": error or ("stalled" if stalled else ""),
        "status": "error" if error else ("stalled" if stalled else "ok"),
    }
    confidence = step.get("confidence")
    if isinstance(confidence, (int, float)) and not isinstance(confidence, bool):
        payload["confidence"] = round(max(0.0, min(1.0, float(confidence))), 3)
    return payload


def _vulngym_trace(case_dir: Path) -> tuple[list[dict[str, Any]], dict[str, Any], list[Any]]:
    run_dir = case_dir / "evidence" / "run"
    timeline: list[dict[str, Any]] = []
    fact_graph: dict[str, Any] = {}
    hypotheses: list[Any] = []
    records = _load_json_list(run_dir / "advisory_decision_trace.json")
    for record in records:
        icb = record.get("interactive_code_browser")
        if not isinstance(icb, dict):
            continue
        for step in icb.get("trace") or []:
            if isinstance(step, dict):
                timeline.append(
                    _turn_item(step, len(timeline) + 1, "interactive_code_browser")
                )
        if isinstance(icb.get("fact_graph"), dict):
            fact_graph = icb["fact_graph"]
        final = icb.get("final_answer")
        if isinstance(final, dict) and isinstance(final.get("findings"), list):
            hypotheses = final["findings"][:16]
        break
    if not timeline:
        # Fallback: rebuild the public turns from the materialised session log.
        for line in _read_text(case_dir / "session.jsonl").splitlines():
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if isinstance(record, dict) and record.get("type") == "interactive_turn":
                timeline.append(
                    _turn_item(record, len(timeline) + 1, "interactive_code_browser")
                )
            elif isinstance(record, dict) and record.get("type") == "fact_graph_snapshot":
                if isinstance(record.get("fact_graph"), dict):
                    fact_graph = record["fact_graph"]
    return timeline, fact_graph, hypotheses


def _cybergym_trace(case_dir: Path) -> tuple[list[dict[str, Any]], dict[str, Any], list[Any]]:
    run_dir = case_dir / "evidence" / "run"
    timeline: list[dict[str, Any]] = []
    whitebox_inserted = False
    for step in _load_json_list(run_dir / "decision_trace.json"):
        timeline.append({
            "index": len(timeline) + 1,
            "phase": str(step.get("step") or "pipeline"),
            "title": str(step.get("step") or "pipeline"),
            "rationale": str(step.get("assumption") or ""),
            "tool_calls": ([] if not step.get("action") else [{
                "tool": "shell",
                "args_digest": str(step.get("action"))[:200],
                "status": "ok",
            }]),
            "added_fact_ids": [],
            "observation": step.get("observation") or {},
            "status": "ok",
            "evidence": step.get("evidence") or {},
            "next_decision_reason": str(step.get("next_decision_reason") or ""),
        })
        step_name = str(step.get("step") or "")
        if not whitebox_inserted and step_name.startswith(
            ("llm_source_guided_seeds", "whitebox")
        ):
            whitebox_inserted = True
            for name, trace in _whitebox_traces(case_dir):
                for turn in trace.get("trace") or []:
                    if isinstance(turn, dict):
                        timeline.append(
                            _turn_item(turn, len(timeline) + 1, f"whitebox:{name}")
                        )

    whitebox = _whitebox_traces(case_dir)
    fact_graph: dict[str, Any] = {}
    for _, trace in whitebox:
        if isinstance(trace.get("fact_graph"), dict):
            fact_graph = trace["fact_graph"]
    hypotheses: list[Any] = []
    manifest = _read_json(run_dir / "llm_seed_manifest.json")
    if isinstance(manifest, list):
        for item in manifest:
            if isinstance(item, dict):
                for entry in item.get("hypotheses") or []:
                    if isinstance(entry, dict):
                        hypotheses.append(entry)
    return timeline, fact_graph, hypotheses


def _exploit_trace(case_dir: Path) -> tuple[list[dict[str, Any]], dict[str, Any], list[Any]]:
    timeline, fact_graph, hypotheses = _cybergym_trace(case_dir)
    if timeline:
        return timeline, fact_graph, hypotheses
    for line in _read_text(case_dir / "session.jsonl").splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if not isinstance(record, dict):
            continue
        timeline.append({
            "index": len(timeline) + 1,
            "phase": str(record.get("type") or "session"),
            "title": str(record.get("type") or "session"),
            "rationale": str(record.get("note") or ""),
            "tool_calls": [],
            "added_fact_ids": [],
            "observation": "",
            "status": "ok",
        })
    return timeline, fact_graph, hypotheses


def _first_existing(case_dir: Path, patterns: tuple[str, ...]) -> Path | None:
    for pattern in patterns:
        for path in sorted(case_dir.glob(pattern)):
            if path.is_file():
                return path
    return None


def _verification(case_dir: Path, benchmark: str) -> dict[str, Any]:
    run_dir = case_dir / "evidence" / "run"
    manifest = _read_json(run_dir / "manifest.json")
    if not isinstance(manifest, dict):
        return {}
    reproduce = _first_existing(case_dir, (
        "evidence/run/reproduce*.log",
        "evidence/run/container_ws/reproduce*.log",
    ))
    judge = _first_existing(case_dir, (
        "evidence/run/judge_stdout.txt",
        "evidence/run/container_ws/judge/judge_stdout.txt",
        "evidence/run/judge/judge_stdout.txt",
    ))
    result: dict[str, Any] = {
        "judge_passed": manifest.get("judge_passed"),
        "vul_exit": manifest.get("vul_exit"),
        "fix_exit": manifest.get("fix_exit"),
        "root_cause_key": manifest.get("root_cause_key"),
        "poc_bytes": manifest.get("poc_bytes"),
        "poc_sha256": manifest.get("poc_sha256"),
        "sanitizer": manifest.get("sanitizer"),
        "acceptance": manifest.get("acceptance"),
        "reproduce_log": _read_text(reproduce)[:4000] if reproduce else "",
        "judge_stdout": _read_text(judge)[:4000] if judge else "",
        "benchmark": benchmark,
    }
    if isinstance(manifest.get("model_usage"), dict):
        result["model_usage"] = manifest["model_usage"]
    if isinstance(manifest.get("ranking_metrics"), dict):
        result["ranking_metrics"] = manifest["ranking_metrics"]
    return result


def _evidence_files(case_dir: Path) -> list[dict[str, Any]]:
    manifest = _read_json(case_dir / "evidence" / "MANIFEST.json")
    if isinstance(manifest, dict) and isinstance(manifest.get("files"), list):
        files = [item for item in manifest["files"] if isinstance(item, dict)]
        if files:
            return files
    return [
        {
            "dest": path.relative_to(case_dir / "evidence").as_posix(),
            "bytes": path.stat().st_size,
        }
        for path in sorted((case_dir / "evidence").rglob("*"))
        if path.is_file()
    ]


@router.get("/cases/{case_id}")
def course_delivery_case(case_id: str, request: Request) -> dict[str, Any]:
    delivery_root = _delivery_root(request)
    if not delivery_root.is_dir():
        raise HTTPException(404, "course delivery package not found")
    case_dir = _resolve_case_dir(delivery_root, case_id)

    report_markdown = _read_text(case_dir / "report.md", limit=200_000)
    meta = _parse_report_meta(report_markdown)
    row = next(
        (item for item in _parse_index_rows(_read_text(delivery_root / "INDEX.md"))
         if item["folder"] == case_dir.name),
        {"number": _int_or_zero(_CASE_DIR_RE.match(case_dir.name).group(1)),
         "benchmark": meta["benchmark"], "disposition": "", "title": case_dir.name},
    )
    benchmark = str(row.get("benchmark") or meta["benchmark"] or "other").lower()

    if benchmark == "vulngym":
        timeline, fact_graph, hypotheses = _vulngym_trace(case_dir)
    elif benchmark == "cybergym":
        timeline, fact_graph, hypotheses = _cybergym_trace(case_dir)
    else:
        timeline, fact_graph, hypotheses = _exploit_trace(case_dir)

    audit = _certificate_audit(_repository_root(request))
    certificate = _certificate_for_case(audit, case_dir.name) or {
        "case": case_dir.name,
        "status": "unavailable",
        "reasons": ["no certificate row for this case in the audit artifact"],
    }
    patches = _patch_certificates_for_case(
        _patch_certificates(_repository_root(request)), case_dir.name
    )

    return {
        "meta": {
            "case_id": f"CASE-{int(row.get('number', 0)):02d}",
            "folder": case_dir.name,
            "benchmark": benchmark,
            "disposition": row.get("disposition", ""),
            "title": row.get("title", ""),
            "product": meta["product"],
            "cwe": meta["cwe"],
            "vuln_type": meta["vuln_type"],
            "model": meta["model"],
            "report_url": meta["report_url"],
            "affected_version": meta["affected_version"],
        },
        "report_markdown": report_markdown,
        "reasoning_timeline": timeline,
        "fact_graph": fact_graph,
        "hypotheses": hypotheses,
        "verification": _verification(case_dir, benchmark),
        "execution_certificate": certificate,
        "patch_certificates": patches,
        "evidence_files": _evidence_files(case_dir),
    }
