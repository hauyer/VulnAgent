"""AUD-14: 证据完整性审计器（longhaul 案例目录的机器可核验门禁）。

目的：把"报告能出"与"证据可核验"分开。审计器逐项检查历史案例目录里的
原始产物，给出 ``ok / missing / mismatch / undetermined``，并据此判定
``evidence_grade``（沿用既有 ``complete / incomplete / unknown`` 语义，不新增
第四值、不放宽门槛）。

两条边界（见 ``.trae/specs/AUD-14-evidence-integrity-audit/spec.md``）：

* **推导**：只有当现有产物里存在可逐一指认的事实（完整哈希实测、日志里的签到
  串与输入绑定、记录里的 run_id/构建参数）时才允许补全，且必须写入
  ``derived_from``。16-hex 前缀只有在与实测 64-hex 前缀逐字符一致时才可补全。
* **伪造**：不复制/改名/拼接日志冒充原始产物，不给丢失的日志编造摘要，不把
  引用 ``_run.bin`` 之类无内容摘要的日志绑定到某个 PoC，不原地改写历史文件。

历史案例目录只读：所有修复写入审计输出目录的 ``repairs/<case_id>/``，审计器按
overlay 视图重新读取。

入口::

    python -m vulnagent.cases.evidence_audit --cases <cases.json> --out <dir> [--repair]
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from vulnagent.automation.harness_validity import (
    TYPE_ORIGIN_CONFUSED,
    TYPE_ORIGIN_UNDETERMINED,
    static_harness_validity,
)
from vulnagent.cases.case_ledger import _is_sha256
from vulnagent.research.content_manifest import sha256_file
from vulnagent.research.run_identity import RunIdentity

__all__ = [
    "GRADE_COMPLETE",
    "GRADE_INCOMPLETE",
    "GRADE_UNKNOWN",
    "STATUS_OK",
    "STATUS_MISSING",
    "STATUS_MISMATCH",
    "STATUS_UNDETERMINED",
    "CaseSpec",
    "CaseEvidenceAudit",
    "EvidenceItem",
    "audit_case",
    "load_case_specs",
    "main",
    "repair_case",
    "write_case_report",
]

logger = logging.getLogger(__name__)

SCHEMA_VERSION = "evidence-audit/1"
CASES_SCHEMA_VERSION = "evidence-audit-cases/1"
DERIVED_IDENTITY_SCHEMA = "evidence-audit-derived-run-identity/1"

STATUS_OK = "ok"
STATUS_MISSING = "missing"
STATUS_MISMATCH = "mismatch"
STATUS_UNDETERMINED = "undetermined"

GRADE_COMPLETE = "complete"
GRADE_INCOMPLETE = "incomplete"
GRADE_UNKNOWN = "unknown"

GATE_SOURCE = "static_harness_validity"

ITEM_ORDER: tuple[str, ...] = (
    "input_file",
    "input_sha256",
    "discovery_log",
    "run_identity",
    "harness_type_origin",
    "fixed_evidence",
    "source_identity",
)

#: run_identity 必须能给出这组字段，否则判 missing（不可得即缺失，不补造）。
IDENTITY_REQUIRED_FIELDS: tuple[str, ...] = (
    "run_id",
    "target_hash",
    "harness_hash",
    "build_config",
    "sanitizer",
    "trigger_input_sha256",
)

_RUNNING_RE = re.compile(r"^\s*Running:\s*(\S+)\s*$", re.MULTILINE)
_WRITTEN_RE = re.compile(r"Test unit written to\s+(\S+)")
_ASAN_FAULT_RE = re.compile(r"ERROR: AddressSanitizer", re.IGNORECASE)

#: 可变占位输入（先写临时文件再运行）。日志引用这类路径**不能**绑定到任何具体
#: 输入：文件内容随时会被覆盖，路径本身不含内容摘要。
_SCRATCH_INPUT_BASENAMES = frozenset({"_run.bin", "_input.bin"})


# ---------------------------------------------------------------------------
# 数据结构
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CaseSpec:
    """一个案例目录的审计描述（来自 cases.json，不硬编码在代码里）。"""

    case_id: str
    case_root: Path
    input_path: str
    record_file: str = "verdict.json"
    record_pointer: str = ""
    override_input_sha256: str = ""
    recorded_input_sha256_source: str = ""
    discovery_log_candidates: tuple[str, ...] = ()
    discovery_signature_markers: tuple[str, ...] = ()
    discovery_input_markers: tuple[str, ...] = ()
    fixed_log_candidates: tuple[str, ...] = ()
    fixed_signature_markers: tuple[str, ...] = ()
    fixed_clean_markers: tuple[str, ...] = ("Executed",)
    harness_path: str = ""
    harness_known_entries: tuple[str, ...] = ()
    harness_non_void_entries: tuple[str, ...] = ()
    harness_entry_signatures: Mapping[str, str] = field(default_factory=dict)
    source_root: str = ""
    fixed_source_root: str = ""
    recorded_source_sha256: Mapping[str, str] = field(default_factory=dict)
    source_archive_path: str = ""
    recorded_source_archive_sha256: str = ""


@dataclass(frozen=True)
class EvidenceItem:
    key: str
    status: str
    required: bool = True
    recorded: str = ""
    resolved: str = ""
    detail: str = ""
    repaired: bool = False
    problems: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "status": self.status,
            "required": self.required,
            "recorded": self.recorded,
            "resolved": self.resolved,
            "detail": self.detail,
            "repaired": self.repaired,
            "problems": list(self.problems),
        }


@dataclass(frozen=True)
class CaseEvidenceAudit:
    case_id: str
    case_root: str
    audited_at: str
    evidence_grade: str
    grade_reasons: tuple[str, ...]
    items: tuple[EvidenceItem, ...]
    repairs: tuple[dict[str, Any], ...] = ()
    repairable_candidates: Mapping[str, Any] = field(default_factory=dict)

    def _keys(self, status: str) -> tuple[str, ...]:
        return tuple(
            item.key for item in self.items if item.required and item.status == status
        )

    @property
    def missing(self) -> tuple[str, ...]:
        return self._keys(STATUS_MISSING)

    @property
    def mismatch(self) -> tuple[str, ...]:
        return self._keys(STATUS_MISMATCH)

    @property
    def undetermined(self) -> tuple[str, ...]:
        return self._keys(STATUS_UNDETERMINED)

    @property
    def repaired_items(self) -> tuple[str, ...]:
        return tuple(item.key for item in self.items if item.repaired)

    @property
    def still_missing(self) -> tuple[str, ...]:
        return tuple(
            key for key in self.missing + self.mismatch + self.undetermined
        )

    def item(self, key: str) -> EvidenceItem:
        for entry in self.items:
            if entry.key == key:
                return entry
        raise KeyError(key)

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "case_id": self.case_id,
            "case_root": self.case_root,
            "audited_at": self.audited_at,
            "evidence_grade": self.evidence_grade,
            "grade_reasons": list(self.grade_reasons),
            "items": [item.as_dict() for item in self.items],
            "missing": list(self.missing),
            "mismatch": list(self.mismatch),
            "undetermined": list(self.undetermined),
            "repaired_items": list(self.repaired_items),
            "still_missing": list(self.still_missing),
            "repairs": list(self.repairs),
            "repairable_candidates": dict(self.repairable_candidates),
        }


# ---------------------------------------------------------------------------
# 描述文件加载
# ---------------------------------------------------------------------------


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _tuple(value: Any) -> tuple[str, ...]:
    if not value:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(str(item) for item in value)


def load_case_specs(path: str | Path, *, repo_root: str | Path | None = None) -> list[CaseSpec]:
    """读取 cases.json；``case_root`` 相对路径按 ``repo_root`` 解析。"""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if payload.get("schema_version", CASES_SCHEMA_VERSION) != CASES_SCHEMA_VERSION:
        raise ValueError(
            f"unsupported cases schema: {payload.get('schema_version')!r}"
        )
    base = Path(repo_root) if repo_root else Path.cwd()
    specs: list[CaseSpec] = []
    for raw in payload.get("cases", []):
        case_root = Path(str(raw["case_root"]))
        if not case_root.is_absolute():
            case_root = base / case_root
        specs.append(
            CaseSpec(
                case_id=str(raw["case_id"]),
                case_root=case_root.resolve(),
                input_path=str(raw["input_path"]),
                record_file=str(raw.get("record_file", "verdict.json")),
                record_pointer=str(raw.get("record_pointer", "")),
                override_input_sha256=str(raw.get("override_input_sha256", "")),
                recorded_input_sha256_source=str(
                    raw.get("recorded_input_sha256_source", "")
                ),
                discovery_log_candidates=_tuple(raw.get("discovery_log_candidates")),
                discovery_signature_markers=_tuple(raw.get("discovery_signature_markers")),
                discovery_input_markers=_tuple(raw.get("discovery_input_markers")),
                fixed_log_candidates=_tuple(raw.get("fixed_log_candidates")),
                fixed_signature_markers=_tuple(raw.get("fixed_signature_markers")),
                fixed_clean_markers=_tuple(raw.get("fixed_clean_markers") or ("Executed",)),
                harness_path=str(raw.get("harness_path", "")),
                harness_known_entries=_tuple(raw.get("harness_known_entries")),
                harness_non_void_entries=_tuple(raw.get("harness_non_void_entries")),
                harness_entry_signatures=dict(raw.get("harness_entry_signatures") or {}),
                source_root=str(raw.get("source_root", "")),
                fixed_source_root=str(raw.get("fixed_source_root", "")),
                recorded_source_sha256=dict(raw.get("recorded_source_sha256") or {}),
                source_archive_path=str(raw.get("source_archive_path", "")),
                recorded_source_archive_sha256=str(
                    raw.get("recorded_source_archive_sha256", "")
                ),
            )
        )
    return specs


# ---------------------------------------------------------------------------
# 记录读取与路径解析
# ---------------------------------------------------------------------------


def _load_record(spec: CaseSpec) -> tuple[dict[str, Any], str]:
    """返回 (记录对象, 记录来源标签)。指针无效时返回空记录。"""
    record_path = spec.case_root / spec.record_file
    if not record_path.is_file():
        return {}, f"{spec.record_file}:absent"
    payload = json.loads(record_path.read_text(encoding="utf-8"))
    node: Any = payload
    for part in [p for p in spec.record_pointer.split(".") if p]:
        if not isinstance(node, Mapping) or part not in node:
            return {}, f"{spec.record_file}:{spec.record_pointer}:absent"
        node = node[part]
    if not isinstance(node, Mapping):
        return {}, f"{spec.record_file}:{spec.record_pointer}:not_object"
    label = f"{spec.record_file}:{spec.record_pointer}" if spec.record_pointer else spec.record_file
    return dict(node), label


def _resolve(case_root: Path, rel: str | Path) -> Path:
    path = Path(rel)
    return path if path.is_absolute() else case_root / path


def _resolve_recorded(case_root: Path, rel: str) -> Path | None:
    """记录里的路径可能是相对案例根或相对 workspace；两种都试，命中即返回。"""
    if not rel:
        return None
    direct = _resolve(case_root, rel)
    if direct.is_file():
        return direct
    workspace = case_root / "workspace" / rel
    if workspace.is_file():
        return workspace
    return None


def _pick(record: Mapping[str, Any], *keys: str) -> str:
    for key in keys:
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _run_paths(text: str) -> tuple[str, ...]:
    found = [m.group(1) for m in _RUNNING_RE.finditer(text)]
    found.extend(m.group(1) for m in _WRITTEN_RE.finditer(text))
    return tuple(found)


# ---------------------------------------------------------------------------
# 单项检查
# ---------------------------------------------------------------------------


def _item(
    key: str,
    status: str,
    *,
    recorded: str = "",
    resolved: str = "",
    detail: str = "",
    repaired: bool = False,
    problems: Iterable[str] = (),
) -> EvidenceItem:
    return EvidenceItem(
        key=key,
        status=status,
        recorded=recorded,
        resolved=resolved,
        detail=detail,
        repaired=repaired,
        problems=tuple(problems),
    )


def _check_input_file(spec: CaseSpec) -> EvidenceItem:
    path = _resolve(spec.case_root, spec.input_path)
    if not path.is_file():
        return _item(
            "input_file",
            STATUS_MISSING,
            recorded=spec.input_path,
            resolved=str(path),
            problems=("input_file_not_found",),
        )
    return _item(
        "input_file",
        STATUS_OK,
        recorded=spec.input_path,
        resolved=str(path),
        detail=f"size={path.stat().st_size}",
    )


def _check_input_sha256(
    spec: CaseSpec,
    recorded: str,
    source: str,
    sha_repair: Mapping[str, Any] | None,
) -> EvidenceItem:
    path = _resolve(spec.case_root, spec.input_path)
    if not path.is_file():
        return _item(
            "input_sha256",
            STATUS_MISSING,
            recorded=recorded,
            problems=("input_missing_cannot_hash",),
        )
    computed = sha256_file(path)
    if _is_sha256(recorded):
        return _item(
            "input_sha256",
            STATUS_OK if recorded.lower() == computed else STATUS_MISMATCH,
            recorded=recorded,
            resolved=computed,
            problems=() if recorded.lower() == computed else ("sha256_mismatch",),
            detail=f"source={source}" if source else "",
        )
    if recorded and sha_repair:
        repaired_full = str(sha_repair.get("full_sha256", "")).lower()
        prefix_ok = bool(sha_repair.get("prefix_matches"))
        if _is_sha256(repaired_full) and prefix_ok and repaired_full == computed:
            return _item(
                "input_sha256",
                STATUS_OK,
                recorded=recorded,
                resolved=computed,
                repaired=True,
                problems=(f"recorded_prefix_only:{len(recorded)}hex",),
                detail=f"derived_from={sha_repair.get('derived_from', '')}",
            )
    if recorded:
        return _item(
            "input_sha256",
            STATUS_MISMATCH,
            recorded=recorded,
            resolved=computed,
            problems=(f"recorded_not_full_sha256:{len(recorded)}hex",),
        )
    return _item(
        "input_sha256",
        STATUS_MISSING,
        recorded="",
        resolved=computed,
        problems=("no_recorded_input_sha256",),
    )


def _same_input(computed_sha256: str, recorded: str) -> bool:
    """记录值可能是完整摘要，也可能是前缀；都按"逐字符相同"比较。"""
    if not recorded:
        return False
    if _is_sha256(recorded):
        return computed_sha256.lower() == recorded.lower()
    return computed_sha256.startswith(recorded.lower())


def _bind_log(
    text: str,
    *,
    recorded_input_path: str,
    input_markers: tuple[str, ...],
    case_root: Path,
    recorded_input_sha256: str,
) -> tuple[str, tuple[str, ...], str, str]:
    """判断日志能否绑定到记录输入。

    返回 ``(status, 绑定的引用串, 问题, 绑定到的实际文件路径)``。绑定只认
    ``Running:`` / ``Test unit written to`` 引用的**稳定路径**，且该路径当前字节
    必须与记录输入一致。仅出现文件名的日志（或 ``_run.bin`` 这类可变占位路径）
    不足以绑定 → undetermined。
    """
    refs = _run_paths(text)
    resolved_any = False
    for ref in refs:
        rel = ref.split("/workspace/", 1)[1] if "/workspace/" in ref else ref
        if Path(rel).name in _SCRATCH_INPUT_BASENAMES:
            continue
        target = _resolve_recorded(case_root, rel)
        if target is None:
            continue
        resolved_any = True
        if target.resolve() == _resolve(case_root, recorded_input_path).resolve():
            return STATUS_OK, (ref,), "", str(target)
        if recorded_input_sha256 and _same_input(
            sha256_file(target), recorded_input_sha256
        ):
            return STATUS_OK, (ref,), "", str(target)
        if recorded_input_sha256:
            return STATUS_MISMATCH, (), f"log_bound_to_other_input:{ref}", str(target)
    markers = tuple(marker for marker in input_markers if marker in text)
    note = "marker_mentioned_but_input_not_bound" if markers else "log_does_not_bind_input"
    if resolved_any:
        note = "referenced_path_does_not_match_recorded_input"
    return STATUS_UNDETERMINED, markers, note, ""


def _check_discovery_log(
    spec: CaseSpec,
    recorded: str,
    pointer_repair: Mapping[str, Any] | None,
    recorded_input_sha256: str,
) -> tuple[EvidenceItem, str]:
    """返回 (item, 可修复候选的说明)。"""
    resolved_str = ""
    text = ""
    candidates_detail: dict[str, Any] = {}

    if recorded:
        found = _resolve_recorded(spec.case_root, recorded)
        if found is not None:
            text = found.read_text(encoding="utf-8", errors="replace")
            resolved_str = str(found)
    if pointer_repair:
        new_path = _resolve(spec.case_root, str(pointer_repair.get("new_path", "")))
        if new_path.is_file():
            text = new_path.read_text(encoding="utf-8", errors="replace")
            resolved_str = str(new_path)

    if text:
        missing_markers = [
            marker for marker in spec.discovery_signature_markers if marker not in text
        ]
        status, bound, bind_problem, bound_path = _bind_log(
            text,
            recorded_input_path=spec.input_path,
            input_markers=spec.discovery_input_markers,
            case_root=spec.case_root,
            recorded_input_sha256=recorded_input_sha256,
        )
        problems: list[str] = []
        if missing_markers:
            problems.append(f"signature_not_in_log:{','.join(missing_markers)}")
        if bind_problem:
            problems.append(bind_problem)
        repaired = bool(pointer_repair)
        if pointer_repair:
            problems.append(
                f"recorded_pointer_not_found:{recorded}"
                if recorded
                else "no_recorded_log_pointer"
            )
        if problems and (missing_markers or status == STATUS_MISMATCH):
            final = STATUS_MISMATCH
        elif problems and status == STATUS_UNDETERMINED:
            final = STATUS_UNDETERMINED
        else:
            final = STATUS_OK
        return (
            _item(
                "discovery_log",
                final,
                recorded=recorded,
                resolved=resolved_str,
                repaired=repaired,
                problems=tuple(problems),
                detail=f"input_markers={','.join(bound)}" if bound else "",
            ),
            candidates_detail,
        )

    # 未找到可用日志：给出候选的机器判定（供"是否可修复"落盘）。
    for candidate in spec.discovery_log_candidates:
        path = _resolve(spec.case_root, candidate)
        if not path.is_file():
            candidates_detail[candidate] = {"exists": False}
            continue
        candidate_text = path.read_text(encoding="utf-8", errors="replace")
        missing_markers = [
            marker for marker in spec.discovery_signature_markers
            if marker not in candidate_text
        ]
        status, bound, bind_problem, bound_path = _bind_log(
            candidate_text,
            recorded_input_path=spec.input_path,
            input_markers=spec.discovery_input_markers,
            case_root=spec.case_root,
            recorded_input_sha256=recorded_input_sha256,
        )
        candidates_detail[candidate] = {
            "exists": True,
            "sha256": sha256_file(path),
            "signature_missing": missing_markers,
            "binding": status,
            "binding_problem": bind_problem,
            "binding_markers": list(bound),
            "bound_input_path": bound_path,
            "bound_input_sha256": sha256_file(Path(bound_path)) if bound_path else "",
            "acceptable": not missing_markers and status == STATUS_OK,
        }
    problems = ["recorded_pointer_not_found" if recorded else "no_recorded_log_pointer"]
    problems.extend(
        f"candidate_rejected:{name}:{info.get('binding_problem') or 'signature_or_binding'}"
        if info.get("exists")
        else f"candidate_absent:{name}"
        for name, info in candidates_detail.items()
    )
    return (
        _item(
            "discovery_log",
            STATUS_MISSING,
            recorded=recorded,
            problems=tuple(problems),
        ),
        candidates_detail,
    )


def _derived_identity(
    spec: CaseSpec, record: Mapping[str, Any], label: str
) -> tuple[dict[str, Any], tuple[str, ...]]:
    """从记录推导运行身份；返回 (payload, 不可得字段)。"""
    field_sources: dict[str, str] = {}
    unavailable: list[str] = []

    def take(field_name: str, *keys: str) -> str:
        value = _pick(record, *keys)
        if value:
            field_sources[field_name] = f"{label}.{keys[0]}"
        return value

    run_id = take("run_id", "discovery_run_id", "run_id", "replay_job_id")
    episode_id = take("episode_id", "discovery_run_id", "run_id", "replay_job_id")
    task_id = take("task_id", "task_id")
    target_id = take("target_name", "target_id", "target")
    target_version = take("target_version", "target_version")
    build_config = take("build_config", "build_flags")
    sanitizer = take("sanitizer", "sanitizer")
    if not sanitizer and build_config:
        match = re.search(r"-fsanitize=([A-Za-z0-9_,\-]+)", build_config)
        if match:
            sanitizer = match.group(1)
            field_sources["sanitizer"] = f"{field_sources.get('build_config', label)}.sanitizer"
    image = take("image", "image")
    network = take("network", "network")
    authorization = take("authorization", "authorization")

    input_path = spec.input_path
    input_file = _resolve(spec.case_root, input_path)
    if input_file.is_file():
        trigger_sha = sha256_file(input_file)
        field_sources["trigger_input_sha256"] = f"sha256({input_path})"
        trigger_size = input_file.stat().st_size
    else:
        trigger_sha = ""
        trigger_size = 0
        unavailable.append("trigger_input_sha256")

    recorded_sha = spec.override_input_sha256 or _pick(record, "input_sha256")
    prefix_matches = bool(recorded_sha) and trigger_sha.startswith(recorded_sha.lower())

    harness_hash = ""
    harness_path = ""
    if spec.harness_path:
        harness_file = _resolve(spec.case_root, spec.harness_path)
        if harness_file.is_file():
            harness_hash = sha256_file(harness_file)
            harness_path = str(harness_file)
            field_sources["harness_hash"] = f"sha256({spec.harness_path})"
    if not harness_hash:
        unavailable.append("harness_hash")

    vuln_source_sha: dict[str, str] = {}
    vuln_source_root = (
        _resolve(spec.case_root, spec.source_root) if spec.source_root else None
    )
    for rel in _tuple(record.get("vuln_sources")):
        if not vuln_source_root:
            break
        path = _resolve(vuln_source_root, rel)
        if path.is_file():
            vuln_source_sha[rel] = sha256_file(path)
    if vuln_source_sha:
        field_sources["target_hash"] = "sha256(vuln_sources on disk)"
        target_hash = _aggregate_hash(vuln_source_sha)
    elif spec.recorded_source_archive_sha256 and _is_sha256(
        spec.recorded_source_archive_sha256
    ):
        # 记录里给出的是归档摘要（如 vvdec tarball）：沿用记录值，不重算、不伪造。
        field_sources["target_hash"] = f"{label}.source_sha256"
        target_hash = spec.recorded_source_archive_sha256.lower()
    else:
        target_hash = ""
        unavailable.append("target_hash")

    fixed_source_sha: dict[str, str] = {}
    fixed_source_root = (
        _resolve(spec.case_root, spec.fixed_source_root) if spec.fixed_source_root else None
    )
    for rel in _tuple(record.get("fixed_sources")):
        if not fixed_source_root:
            break
        path = _resolve(fixed_source_root, rel)
        if path.is_file():
            fixed_source_sha[rel] = sha256_file(path)

    for name, value in (
        ("run_id", run_id),
        ("build_config", build_config),
        ("sanitizer", sanitizer),
    ):
        if not value and name not in unavailable:
            unavailable.append(name)

    payload = RunIdentity(
        run_id=run_id,
        episode_id=episode_id,
        target_hash=target_hash,
        harness_hash=harness_hash,
        build_config=build_config,
        sanitizer=sanitizer,
        seed_corpus_hash="",
        timestamp=_now(),
        target_name=target_id,
        target_version=target_version,
        image=image,
        network_enabled=(network.lower() not in {"none", "disabled"}) if network else False,
        authorization_source=authorization,
        task_id=task_id,
    )
    extras = {
        "schema_version": DERIVED_IDENTITY_SCHEMA,
        "harness_path": harness_path,
        "recorded_network": network,
        "target_archive_path": spec.source_archive_path,
        "target_archive_sha256": spec.recorded_source_archive_sha256,
        "trigger_input_path": input_path,
        "trigger_input_sha256": trigger_sha,
        "trigger_input_size": trigger_size,
        "trigger_input_recorded_sha256": recorded_sha,
        "trigger_input_recorded_prefix_matches": prefix_matches,
        "vuln_source_sha256": vuln_source_sha,
        "fixed_source_sha256": fixed_source_sha,
        "field_sources": field_sources,
        "unavailable_fields": unavailable,
        "derivation_notes": [
            "只有字段来源已写入 field_sources 的值才是推导值；未列出的字段一律视为不可得。",
            "derived_from 列出全部推导依据，读取方必须据此复算。",
        ],
    }
    payload_dict = _identity_as_dict(payload)
    payload_dict.update(extras)
    payload_dict["derived_from"] = sorted(set(field_sources.values()))
    return payload_dict, tuple(unavailable)


def _identity_as_dict(identity: RunIdentity) -> dict[str, Any]:
    from dataclasses import asdict

    data = asdict(identity)
    data["toolchain"] = list(identity.toolchain)
    return data


def _aggregate_hash(source_hashes: Mapping[str, str]) -> str:
    canonical = json.dumps(
        {name: digest for name, digest in sorted(source_hashes.items())},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    import hashlib

    return hashlib.sha256(
        b"vulnagent-evidence-audit-target-identity/1\0" + canonical
    ).hexdigest()


def _check_run_identity(
    spec: CaseSpec,
    record: Mapping[str, Any],
    label: str,
    identity_repair: Mapping[str, Any] | None,
) -> tuple[EvidenceItem, dict[str, Any] | None, tuple[str, ...]]:
    """返回 (item, 实际存在的身份 payload, 推导缺口字段)。

    只有"磁盘上存在"的身份才算 ok：案例目录里的 ``run_identity.json``，或
    ``--repair`` 落盘的 overlay 身份。仅有可推导依据但未落盘 → missing。
    """
    existing = spec.case_root / "run_identity.json"
    if existing.is_file():
        payload: dict[str, Any] | None = json.loads(existing.read_text(encoding="utf-8"))
        resolved = str(existing)
        derived_state = payload.get("derived_from")
        repaired = False
    elif identity_repair:
        payload = dict(identity_repair)
        resolved = "derived"
        derived_state = payload.get("derived_from")
        repaired = True
    else:
        derived, unavailable = _derived_identity(spec, record, label)
        return (
            _item(
                "run_identity",
                STATUS_MISSING,
                problems=(
                    "run_identity_json_absent",
                    *(f"not_derivable:{name}" for name in unavailable),
                ),
            ),
            None,
            unavailable,
        )

    absent = [
        name for name in IDENTITY_REQUIRED_FIELDS if not str(payload.get(name, "")).strip()
    ]
    problems: list[str] = []
    if not derived_state:
        problems.append("derived_identity_without_derived_from")
    if absent:
        problems.append("not_derivable:" + ",".join(absent))
    status = STATUS_MISSING if (absent or not derived_state) else STATUS_OK
    if derived_state:
        problems.append(f"derived_from:{','.join(str(item) for item in derived_state)}")
    return (
        _item(
            "run_identity",
            status,
            recorded="run_identity.json" if existing.is_file() else "",
            resolved=resolved,
            repaired=repaired,
            problems=tuple(problems),
        ),
        payload,
        tuple(absent),
    )


def _run_gate(spec: CaseSpec) -> dict[str, Any]:
    """对现有 harness 实跑静态类型来源门禁。"""
    harness = _resolve(spec.case_root, spec.harness_path) if spec.harness_path else None
    if harness is None or not harness.is_file():
        return {
            "state": "harness_missing",
            "type_origin": "",
            "reasons": ["harness_file_not_found"],
            "gate_source": GATE_SOURCE,
            "evaluated_at": _now(),
            "harness_path": spec.harness_path,
            "harness_sha256": "",
        }
    text = harness.read_text(encoding="utf-8", errors="replace")
    validity = static_harness_validity(
        text,
        known_entries=frozenset(spec.harness_known_entries),
        non_void_entries=frozenset(spec.harness_non_void_entries),
        entry_signatures=dict(spec.harness_entry_signatures),
    )
    return {
        "state": "evaluated",
        "type_origin": validity.type_origin,
        "reasons": list(validity.reasons),
        "gate_source": GATE_SOURCE,
        "evaluated_at": _now(),
        "harness_path": spec.harness_path,
        "harness_sha256": sha256_file(harness),
        "preconditions_ok": validity.preconditions_ok,
        "input_reached_entry": validity.input_reached_entry,
        "input_reach_state": validity.input_reach,
    }


def _check_harness_type_origin(
    gate: Mapping[str, Any],
    identity: Mapping[str, Any] | None,
    *,
    metadata_from_repair: bool = False,
) -> EvidenceItem:
    if gate.get("state") != "evaluated":
        return _item(
            "harness_type_origin",
            STATUS_MISSING,
            problems=tuple(gate.get("reasons") or ("harness_missing",)),
        )
    type_origin = str(gate.get("type_origin", ""))
    recorded_block = (identity or {}).get("harness_validity") or {}
    problems: list[str] = []
    if type_origin == TYPE_ORIGIN_CONFUSED:
        problems.append("type_confusion_proven")
    elif type_origin == TYPE_ORIGIN_UNDETERMINED:
        problems.append("type_origin_undetermined")
    if (
        not recorded_block
        or recorded_block.get("gate_source") != GATE_SOURCE
        or not recorded_block.get("evaluated_at")
        or not recorded_block.get("type_origin")
    ):
        problems.append("type_origin_not_in_run_metadata")
    if type_origin == TYPE_ORIGIN_CONFUSED:
        status = STATUS_MISMATCH
    elif type_origin == TYPE_ORIGIN_UNDETERMINED:
        status = STATUS_UNDETERMINED
    elif problems:
        status = STATUS_MISSING
    else:
        status = STATUS_OK
    return _item(
        "harness_type_origin",
        status,
        recorded=str(recorded_block.get("type_origin", "")),
        resolved=type_origin,
        repaired=metadata_from_repair,
        problems=tuple(problems),
        detail=f"reasons={','.join(gate.get('reasons') or [])}",
    )


def _check_fixed_evidence(
    spec: CaseSpec, recorded_input_sha256: str
) -> EvidenceItem:
    checked: dict[str, Any] = {}
    for candidate in spec.fixed_log_candidates:
        path = _resolve(spec.case_root, candidate)
        if not path.is_file():
            checked[candidate] = {"exists": False}
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        missing_markers = [
            marker for marker in spec.fixed_signature_markers if marker not in text
        ]
        clean_missing = [
            marker for marker in spec.fixed_clean_markers if marker not in text
        ]
        asan = bool(_ASAN_FAULT_RE.search(text))
        binding, _bound, bind_problem, bound_path = _bind_log(
            text,
            recorded_input_path=spec.input_path,
            input_markers=(),
            case_root=spec.case_root,
            recorded_input_sha256=recorded_input_sha256,
        )
        checked[candidate] = {
            "exists": True,
            "sha256": sha256_file(path),
            "signature_missing": missing_markers,
            "clean_markers_missing": clean_missing,
            "asan_error": asan,
            "binding": binding,
            "binding_problem": bind_problem,
            "acceptable": (
                not missing_markers and not clean_missing and not asan
                and binding == STATUS_OK
            ),
        }
    acceptable = [name for name, info in checked.items() if info.get("acceptable")]
    if acceptable:
        return _item(
            "fixed_evidence",
            STATUS_OK,
            resolved=acceptable[0],
            detail=f"checked={list(checked)}",
        )
    if checked:
        # 日志存在但无法绑定到记录输入 → 未判定；有 ASan 或绑定到不同输入 → mismatch。
        proven_bad = [
            name for name, info in checked.items()
            if info.get("asan_error") or info.get("binding") == STATUS_MISMATCH
        ]
        status = STATUS_MISMATCH if proven_bad else STATUS_UNDETERMINED
        problems = [
            f"fixed_log_not_acceptable:{name}" for name in checked
        ]
        return _item(
            "fixed_evidence",
            status,
            recorded=spec.fixed_log_candidates[0] if spec.fixed_log_candidates else "",
            problems=tuple(problems),
        )
    return _item(
        "fixed_evidence",
        STATUS_MISSING,
        problems=("no_fixed_side_artifact",),
    )


def _load_identity_anchor(spec: CaseSpec) -> Mapping[str, Any]:
    """Read the run-time identity anchor (never written by the auditor)."""
    path = spec.case_root / "run_identity.json"
    if not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, Mapping) else {}


def _check_source_identity(
    spec: CaseSpec,
    record: Mapping[str, Any],
    label: str,
    recorded_hashes: Mapping[str, str],
    sha_repairs: Mapping[str, Mapping[str, Any]],
) -> EvidenceItem:
    root = _resolve(spec.case_root, spec.source_root) if spec.source_root else None
    sources = _tuple(record.get("vuln_sources"))
    if not sources and spec.recorded_source_archive_sha256:
        # 记录身份是源码归档摘要：只认归档本身，缺失快照不能替代。
        archive = (
            _resolve(spec.case_root, spec.source_archive_path)
            if spec.source_archive_path
            else None
        )
        if archive is not None and archive.is_file():
            computed = sha256_file(archive)
            same = _same_input(computed, spec.recorded_source_archive_sha256)
            return _item(
                "source_identity",
                STATUS_OK if same else STATUS_MISMATCH,
                recorded=f"{spec.source_archive_path}:{spec.recorded_source_archive_sha256}",
                resolved=computed,
                problems=() if same else ("source_archive_sha256_mismatch",),
                detail=f"record={label}",
            )
        return _item(
            "source_identity",
            STATUS_MISSING,
            recorded=f"{spec.source_archive_path}:{spec.recorded_source_archive_sha256}",
            problems=("source_archive_absent:recorded_archive_sha256_has_no_artifact",),
            detail=f"record={label}",
        )
    if not sources or root is None:
        return _item(
            "source_identity",
            STATUS_MISSING,
            problems=("no_recorded_vuln_sources",),
        )
    if not recorded_hashes:
        # Build-phase anchor: only new runs write this block. Historical
        # cases without it keep the legacy ``no_recorded_source_hash``
        # undetermined semantics (no retroactive backfill).
        anchor = _load_identity_anchor(spec)
        anchor_status = str(anchor.get("vuln_source_identity_status") or "")
        if anchor_status == "missing":
            reason = str(anchor.get("vuln_source_identity_reason") or "unknown")
            return _item(
                "source_identity",
                STATUS_MISSING,
                recorded=f"run_identity.json:vuln_source_identity_status=missing:{reason}",
                problems=(f"vuln_source_identity_missing:{reason}",),
                detail=f"record={label}",
            )
        anchor_hashes = anchor.get("vuln_sources_sha256")
        if isinstance(anchor_hashes, Mapping) and anchor_hashes:
            recorded_hashes = {
                str(key): str(value) for key, value in anchor_hashes.items()
            }
    problems: list[str] = []
    repaired_any = False
    resolved: list[str] = []
    statuses: list[str] = []
    for rel in sources:
        path = _resolve(root, rel)
        if not path.is_file():
            statuses.append(STATUS_MISSING)
            problems.append(f"source_snapshot_missing:{rel}")
            continue
        computed = sha256_file(path)
        resolved.append(f"{rel}={computed}")
        recorded = recorded_hashes.get(rel) or ""
        if _is_sha256(recorded):
            statuses.append(
                STATUS_OK if recorded.lower() == computed else STATUS_MISMATCH
            )
            if recorded.lower() != computed:
                problems.append(f"source_sha256_mismatch:{rel}")
            continue
        repair = sha_repairs.get(rel)
        if recorded and repair:
            repaired_full = str(repair.get("full_sha256", "")).lower()
            if (
                _is_sha256(repaired_full)
                and repair.get("prefix_matches")
                and repaired_full == computed
            ):
                statuses.append(STATUS_OK)
                repaired_any = True
                problems.append(f"recorded_prefix_only:{rel}:{len(recorded)}hex")
                continue
        # 记录里没有该文件的哈希：快照存在但无可比对的记录身份 → 未判定。
        statuses.append(STATUS_UNDETERMINED)
        problems.append(f"no_recorded_source_hash:{rel}")
    if STATUS_MISMATCH in statuses:
        status = STATUS_MISMATCH
    elif STATUS_MISSING in statuses:
        status = STATUS_MISSING
    elif STATUS_UNDETERMINED in statuses:
        status = STATUS_UNDETERMINED
    else:
        status = STATUS_OK
    return _item(
        "source_identity",
        status,
        recorded=", ".join(f"{k}:{(recorded_hashes.get(k) or 'absent')}" for k in sources),
        resolved="; ".join(resolved),
        repaired=repaired_any,
        problems=tuple(problems),
        detail=f"record={label}",
    )


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _grade(items: Iterable[EvidenceItem]) -> tuple[str, tuple[str, ...]]:
    required = [item for item in items if item.required]
    mismatch = [item.key for item in required if item.status == STATUS_MISMATCH]
    missing = [item.key for item in required if item.status == STATUS_MISSING]
    undetermined = [item.key for item in required if item.status == STATUS_UNDETERMINED]
    if mismatch or missing:
        reasons = [f"mismatch:{key}" for key in mismatch] + [
            f"missing:{key}" for key in missing
        ]
        return GRADE_INCOMPLETE, tuple(reasons)
    if undetermined:
        return GRADE_UNKNOWN, tuple(f"undetermined:{key}" for key in undetermined)
    return GRADE_COMPLETE, ()


# ---------------------------------------------------------------------------
# 审计与修复
# ---------------------------------------------------------------------------


def _load_repairs(out_dir: Path | None, case_id: str) -> dict[str, Any]:
    if out_dir is None:
        return {}
    root = out_dir / "repairs" / case_id
    result: dict[str, Any] = {}
    for name in ("pointer_repair", "run_identity", "sha256_repair", "source_sha256_repair"):
        path = root / f"{name}.json"
        if path.is_file():
            result[name] = json.loads(path.read_text(encoding="utf-8"))
    return result


def audit_case(spec: CaseSpec, *, repairs: Mapping[str, Any] | None = None) -> CaseEvidenceAudit:
    """逐项审计一个案例；``repairs`` 为 overlay 修复视图（只读，不写历史）。"""
    repairs = dict(repairs or {})
    record, label = _load_record(spec)
    recorded_sha = spec.override_input_sha256 or _pick(record, "input_sha256")
    sha_repair = repairs.get("sha256_repair")
    input_sha_item = _check_input_sha256(spec, recorded_sha, label, sha_repair)
    identity_repair = repairs.get("run_identity")
    run_item, identity_payload, unavailable = _check_run_identity(
        spec, record, label, identity_repair
    )
    gate = _run_gate(spec)
    items = [
        _check_input_file(spec),
        input_sha_item,
    ]
    discovery_item, candidates_detail = _check_discovery_log(
        spec,
        _pick(record, "discovery_log_path"),
        repairs.get("pointer_repair"),
        sha_repair.get("full_sha256", "") if sha_repair else recorded_sha,
    )
    items.append(discovery_item)
    items.append(run_item)
    items.append(_check_harness_type_origin(
        gate, identity_payload, metadata_from_repair=identity_repair is not None
    ))
    items.append(
        _check_fixed_evidence(
            spec, sha_repair.get("full_sha256", "") if sha_repair else recorded_sha
        )
    )
    source_repair = repairs.get("source_sha256_repair") or {}
    items.append(
        _check_source_identity(
            spec,
            record,
            label,
            dict(spec.recorded_source_sha256) or dict(record.get("vuln_sources_sha256") or {}),
            dict(source_repair.get("sources") or {}),
        )
    )
    grade, reasons = _grade(items)
    repaired_items = tuple(item.key for item in items if item.repaired)
    return CaseEvidenceAudit(
        case_id=spec.case_id,
        case_root=str(spec.case_root),
        audited_at=_now(),
        evidence_grade=grade,
        grade_reasons=reasons,
        items=tuple(items),
        repairs=tuple(
            {"kind": name}
            for name in repairs
            if not name.startswith("_")
        ),
        repairable_candidates={
            "discovery_log": candidates_detail,
            "run_identity_unavailable_fields": list(unavailable),
        },
    )


def _accepted_candidates(spec: CaseSpec, audit: CaseEvidenceAudit) -> list[str]:
    detail = audit.repairable_candidates.get("discovery_log") or {}
    return [
        name for name, info in detail.items() if isinstance(info, Mapping) and info.get("acceptable")
    ]


def repair_case(spec: CaseSpec, audit: CaseEvidenceAudit, out_dir: Path) -> tuple[bool, dict[str, Any]]:
    """写 overlay 修复产物；不修改案例目录。返回 (是否产生修复, 摘要)。"""
    root = out_dir / "repairs" / spec.case_id
    root.mkdir(parents=True, exist_ok=True)
    summary: dict[str, Any] = {"case_id": spec.case_id, "writes": [], "rejected": []}

    record, label = _load_record(spec)
    accepted = _accepted_candidates(spec, audit)
    recorded_pointer = _pick(record, "discovery_log_path")
    if accepted:
        if len(accepted) > 1:
            summary["rejected"].append(
                {"kind": "pointer", "reason": "ambiguous_candidates", "candidates": accepted}
            )
        else:
            new_path = accepted[0]
            detail = audit.repairable_candidates["discovery_log"][new_path]
            payload = {
                "kind": "pointer_repair",
                "case_id": spec.case_id,
                "recorded_pointer": recorded_pointer,
                "recorded_pointer_exists": bool(
                    recorded_pointer and _resolve(spec.case_root, recorded_pointer).is_file()
                ),
                "new_path": new_path,
                "new_sha256": detail.get("sha256", ""),
                "binding_markers": detail.get("binding_markers", []),
                "bound_input_path": detail.get("bound_input_path", ""),
                "bound_input_sha256": detail.get("bound_input_sha256", ""),
                "derived_from": [new_path],
                "assumption": (
                    "历史目录只读：指针以 overlay 落盘，审计器按 overlay-first 解析；"
                    "未改写 verdict.json。"
                ),
                "written_at": _now(),
            }
            path = root / "pointer_repair.json"
            path.write_text(
                json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            summary["writes"].append(str(path))
    else:
        detail = audit.repairable_candidates.get("discovery_log") or {}
        for name, info in detail.items():
            if isinstance(info, Mapping) and not info.get("acceptable"):
                summary["rejected"].append(
                    {
                        "kind": "pointer",
                        "candidate": name,
                        "reason": info.get("binding_problem")
                        or ("signature_missing" if info.get("signature_missing") else "unusable"),
                    }
                )

    # 16-hex 前缀 → 仅在实测前缀一致时补全为 64-hex。
    recorded_sha = spec.override_input_sha256 or _pick(record, "input_sha256")
    input_file = _resolve(spec.case_root, spec.input_path)
    if recorded_sha and not _is_sha256(recorded_sha) and input_file.is_file():
        computed = sha256_file(input_file)
        prefix_matches = computed.startswith(recorded_sha.lower())
        payload = {
            "kind": "sha256_repair",
            "case_id": spec.case_id,
            "recorded_prefix": recorded_sha,
            "prefix_len": len(recorded_sha),
            "full_sha256": computed,
            "prefix_matches": prefix_matches,
            "derived_from": [spec.input_path],
            "note": (
                "禁止把前缀补零成 64-hex；只有实测前缀逐字符一致才允许记录完整摘要。"
            ),
            "written_at": _now(),
        }
        path = root / "sha256_repair.json"
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        summary["writes"].append(str(path))

    # 源码记录前缀（libmspack 的 vuln_sources_sha256 等）。
    recorded_sources = dict(spec.recorded_source_sha256) or dict(
        record.get("vuln_sources_sha256") or {}
    )
    if spec.source_root and recorded_sources:
        source_root = _resolve(spec.case_root, spec.source_root)
        repairs: dict[str, Any] = {}
        for rel, recorded in recorded_sources.items():
            if not recorded or _is_sha256(recorded):
                continue
            path = _resolve(source_root, rel)
            if not path.is_file():
                continue
            computed = sha256_file(path)
            repairs[rel] = {
                "recorded_prefix": recorded,
                "prefix_len": len(recorded),
                "full_sha256": computed,
                "prefix_matches": computed.startswith(recorded.lower()),
                "derived_from": [f"{spec.source_root}/{rel}"],
            }
        if repairs:
            out_path = root / "source_sha256_repair.json"
            out_path.write_text(
                json.dumps(
                    {"kind": "source_sha256_repair", "case_id": spec.case_id,
                     "sources": repairs, "written_at": _now()},
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )
            summary["writes"].append(str(out_path))

    # 推导运行身份（含实跑静态门禁的 type_origin）。
    gate = _run_gate(spec)
    payload, unavailable = _derived_identity(spec, record, label)
    payload["harness_validity"] = gate
    payload["identity_complete"] = all(
        str(payload.get(name, "")).strip() for name in IDENTITY_REQUIRED_FIELDS
    )
    if payload["derived_from"]:
        path = root / "run_identity.json"
        path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        summary["writes"].append(str(path))
    else:
        summary["rejected"].append(
            {"kind": "run_identity", "reason": "no_derivation_basis"}
        )
    return bool(summary["writes"]), summary


# ---------------------------------------------------------------------------
# 落盘与汇总
# ---------------------------------------------------------------------------


SUMMARY_COLUMNS = ("case_id", "grade", "missing", "mismatch", "undetermined",
                   "repaired", "still_missing")


def _summary_row(audit: CaseEvidenceAudit) -> dict[str, Any]:
    return {
        "case_id": audit.case_id,
        "grade": audit.evidence_grade,
        "items": {item.key: item.status for item in audit.items},
        "missing": list(audit.missing),
        "mismatch": list(audit.mismatch),
        "undetermined": list(audit.undetermined),
        "repaired": list(audit.repaired_items),
        "still_missing": list(audit.still_missing),
    }


def _render_markdown(rows: list[dict[str, Any]], audits: Mapping[str, CaseEvidenceAudit]) -> str:
    lines = [
        "# 证据完整性审计汇总（AUD-14）",
        "",
        f"生成时间：{_now()}",
        "",
        "| 案例 | grade | 缺失项 (missing) | 矛盾项 (mismatch) | 未判定 | 已修复 | 仍缺 |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in rows:
        lines.append(
            "| {case} | {grade} | {missing} | {mismatch} | {undetermined} | {repaired} | {still} |".format(
                case=row["case_id"],
                grade=row["grade"],
                missing=", ".join(row["missing"]) or "-",
                mismatch=", ".join(row["mismatch"]) or "-",
                undetermined=", ".join(row["undetermined"]) or "-",
                repaired=", ".join(row["repaired"]) or "-",
                still=", ".join(row["still_missing"]) or "-",
            )
        )
    lines.extend(["", "## 逐项状态", ""])
    for row in rows:
        audit = audits[row["case_id"]]
        lines.append(f"### {row['case_id']} — {row['grade']}")
        for item in audit.items:
            flag = "（已修复）" if item.repaired else ""
            problems = f"；{'; '.join(item.problems)}" if item.problems else ""
            lines.append(f"- `{item.key}`: **{item.status}**{flag}{problems}")
        if audit.repairable_candidates:
            lines.append(
                f"- 可修复候选：`{json.dumps(audit.repairable_candidates, ensure_ascii=False)}`"
            )
        lines.append("")
    lines.append("## grade 规则")
    lines.append(
        "- `complete`：7 个必需项全部 ok（被修复项保留原始缺陷记录）；"
        "`incomplete`：任一 missing/mismatch；`unknown`：无 missing/mismatch 但有 undetermined。"
    )
    return "\n".join(lines) + "\n"


def write_case_report(audit: CaseEvidenceAudit, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(audit.as_dict(), ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return path


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _exit_code(audits: Iterable[CaseEvidenceAudit]) -> int:
    grades = [audit.evidence_grade for audit in audits]
    if any(grade == GRADE_INCOMPLETE for grade in grades):
        return 2
    if any(grade == GRADE_UNKNOWN for grade in grades):
        return 3
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m vulnagent.cases.evidence_audit",
        description="AUD-14 evidence-integrity auditor for longhaul case directories.",
    )
    parser.add_argument("--cases", required=True, help="cases.json")
    parser.add_argument("--out", required=True, help="audit output directory")
    parser.add_argument(
        "--repair",
        action="store_true",
        help="write overlay repairs under <out>/repairs/<case_id>/ and re-audit",
    )
    parser.add_argument(
        "--repo-root", default="", help="base for relative case_root (default: cwd)"
    )
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    specs = load_case_specs(args.cases, repo_root=args.repo_root or None)

    audits: dict[str, CaseEvidenceAudit] = {}
    rows: list[dict[str, Any]] = []
    for spec in specs:
        raw = audit_case(spec)
        if args.repair:
            write_case_report(raw, out_dir / "pre_repair" / f"{spec.case_id}.json")
            produced, repair_summary = repair_case(spec, raw, out_dir)
            logger.info(
                "repair %s: writes=%d rejected=%d",
                spec.case_id,
                len(repair_summary.get("writes") or []),
                len(repair_summary.get("rejected") or []),
            )
            repairs = _load_repairs(out_dir, spec.case_id)
            audit = audit_case(spec, repairs=repairs)
            audit = CaseEvidenceAudit(
                case_id=audit.case_id,
                case_root=audit.case_root,
                audited_at=audit.audited_at,
                evidence_grade=audit.evidence_grade,
                grade_reasons=audit.grade_reasons,
                items=audit.items,
                repairs=tuple(
                    {"kind": kind, "path": str(out_dir / "repairs" / spec.case_id / f"{kind}.json")}
                    for kind in repairs
                ),
                repairable_candidates=audit.repairable_candidates,
            )
            if not produced:
                logger.info("repair %s: nothing repairable", spec.case_id)
        else:
            audit = raw
        audits[spec.case_id] = audit
        write_case_report(audit, out_dir / f"{spec.case_id}.json")
        rows.append(_summary_row(audit))

    summary_payload = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": _now(),
        "cases_file": str(Path(args.cases)),
        "repair_mode": args.repair,
        "grade_rule": {
            "complete": "all required items ok (repaired items keep their original defect note)",
            "incomplete": "any missing or mismatch",
            "unknown": "no missing/mismatch but at least one undetermined",
        },
        "rows": rows,
    }
    (out_dir / "summary.json").write_text(
        json.dumps(summary_payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (out_dir / "summary.md").write_text(
        _render_markdown(rows, audits), encoding="utf-8"
    )
    return _exit_code(audits.values())


if __name__ == "__main__":  # pragma: no cover - CLI shim
    sys.exit(main())
