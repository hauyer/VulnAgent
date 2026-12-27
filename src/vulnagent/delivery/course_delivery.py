"""Course-delivery case bundle generator.

Turns on-disk evidence (course-suite runs, autonomous campaign runs, and
submission/paste documents) into the per-case layout required by
``docs/templates/single_case_delivery_template.md``.

Design rules (enforced by ``--check`` and tests):
* No case names, task ids, titles, CVE ids, CVSS values or absolute drive paths
  live in this module.  The case list comes from ``configs/course_delivery/
  registry.json``; every field value is extracted from an evidence file.
* Anything that cannot be extracted is rendered as ``TODO(缺失)``.
* Output is deterministic: no timestamps, stable ordering, stable hashes.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from vulnagent.cases.case_ledger import SOURCE_AGENT_AUTONOMOUS, resolve_case_provenance

REPO_ROOT = Path(__file__).resolve().parents[3]

MISSING = "TODO(缺失)"
MAX_EVIDENCE_BYTES = 2 * 1024 * 1024

FORBIDDEN_SOURCE_LITERALS = (
    "ofdrw",
    "ajreport",
    "pbootcms",
    "xunrui",
    "kkfileview",
    "rkdeveloptool",
    "n9e",
    "D:\\\\",
)

# Generic MITRE CWE standard taxonomy (ID -> standard Chinese name).
CWE_NAMES: dict[str, str] = {
    "CWE-20": "输入验证不当",
    "CWE-22": "路径遍历",
    "CWE-73": "外部控制文件名或路径",
    "CWE-78": "操作系统命令注入",
    "CWE-79": "跨站脚本",
    "CWE-89": "SQL 注入",
    "CWE-94": "代码注入",
    "CWE-119": "内存缓冲区边界操作不当",
    "CWE-120": "经典缓冲区溢出",
    "CWE-121": "基于栈的缓冲区溢出",
    "CWE-122": "基于堆的缓冲区溢出",
    "CWE-125": "越界读",
    "CWE-190": "整数溢出或回绕",
    "CWE-200": "敏感信息暴露",
    "CWE-269": "权限管理不当",
    "CWE-276": "不安全的默认权限",
    "CWE-284": "访问控制不当",
    "CWE-285": "授权不当",
    "CWE-287": "身份认证不当",
    "CWE-306": "关键功能缺少身份认证",
    "CWE-345": "数据真实性验证不足",
    "CWE-362": "竞态条件",
    "CWE-400": "资源消耗不受控",
    "CWE-415": "双重释放",
    "CWE-416": "释放后重用",
    "CWE-434": "危险类型文件无限制上传",
    "CWE-476": "空指针解引用",
    "CWE-502": "不可信数据反序列化",
    "CWE-611": "XML 外部实体引用限制不当",
    "CWE-639": "用户可控主键导致的授权绕过",
    "CWE-787": "越界写",
    "CWE-862": "缺失授权",
    "CWE-863": "授权不正确",
    "CWE-915": "动态确定对象属性控制不当",
    "CWE-918": "服务端请求伪造",
    "CWE-1188": "资源初始化使用不安全默认值",
}

# VulnGym advisory categories (public fields) -> standard MITRE CWE ids.
_VULNGYM_CATEGORY_TO_CWE: tuple[tuple[str, str], ...] = (
    ("BL-AUTHZ-MISSING", "CWE-862"),
    ("BL-AUTHZ-BROKEN", "CWE-863"),
    ("BL-AUTH-BYPASS", "CWE-287"),
    ("BL-PRIV-ESC", "CWE-269"),
    ("BL-MASS-ASSIGNMENT", "CWE-915"),
    ("BL-INSECURE-DEFAULT", "CWE-1188"),
    ("BL-ORIGIN-INTEGRITY", "CWE-345"),
    ("BL-AGENT-CAPABILITY", "CWE-863"),
    ("命令注入", "CWE-78"),
    ("路径遍历", "CWE-22"),
    ("反序列化", "CWE-502"),
    ("SSRF", "CWE-918"),
    ("XSS", "CWE-79"),
    ("SQL", "CWE-89"),
    ("模板注入", "CWE-94"),
)

LANG_BY_SUFFIX: dict[str, str] = {
    ".py": "python",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".hpp": "cpp",
    ".java": "java",
    ".js": "javascript",
    ".ts": "typescript",
    ".go": "go",
    ".php": "php",
    ".rs": "rust",
}

HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)$")
CWE_RE = re.compile(r"CWE-\d+")
CVE_RE = re.compile(r"(?:CVE-\d{4}-\d{4,}|GHSA-[A-Za-z0-9-]{4,})")
URL_RE = re.compile(r"https?://[^\s)\]`\"'<>（）\[\]，。；、|]+")
CVSS_VECTOR_RE = re.compile(r"CVSS:3\.[01]/[A-Za-z0-9:./-]+")
BARE_VECTOR_RE = re.compile(
    r"\bAV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]\b"
)
COMMIT_RE = re.compile(r"\b[0-9a-f]{40}\b")
IMAGE_TAG_RE = re.compile(
    r"(?:^|[\s`（(])([a-z0-9][a-z0-9._-]*(?:/[a-z0-9._-]+)?:[a-z0-9][a-z0-9._-]{1,64})(?=$|[\s`，。；,）)])"
)
NON_IMAGE_PREFIXES = frozenset({
    "http", "https", "file", "ftp", "jdbc", "mysql", "redis", "tcp", "udp",
    "localhost", "127.0.0.1", "0.0.0.0", "uid", "gid", "code", "cvss",
    "sha256", "md5", "tag", "commit", "head", "line", "port", "host",
})
FILE_LIKE_EXTS = frozenset({
    ".md", ".py", ".java", ".php", ".c", ".h", ".cc", ".cpp", ".txt", ".json",
    ".jsonl", ".zip", ".sql", ".http", ".log", ".out", ".bin", ".pdf", ".xml",
    ".yml", ".yaml", ".toml", ".sh", ".ps1", ".html", ".jsp", ".exe", ".so",
})

BENCHMARK_EVIDENCE_NAMES = frozenset({
    "judge_stdout.txt",
    "judge.stdout.txt",
    "judge_stderr.txt",
    "judge_meta.json",
    "manifest.json",
    "findings.jsonl",
    "run_result.json",
    "decision_trace.json",
    "reproduce.log",
    "fuzz.log",
    "recon.json",
    "gadgets.json",
    "decisions.json",
    "input.public.json",
    "seed_manifest.json",
    "llm_seed_manifest.json",
    "whitebox_trace_r0.json",
    "whitebox_trace_r1.json",
    "whitebox_trace_r2.json",
    "cov_funcs_r1.log",
    "cov_funcs_r2.log",
    "crash_triage.json",
    "endpoint_relation_evidence.jsonl",
    "runner.stdout.txt",
    "runner.stderr.txt",
    "runtime_skeleton.pdf",
    "image_digests.json",
    "build_identity.json",
    "eval_report.json",
    "eval_stdout.txt",
    "patch_certificate.json",
    "patch.diff",
    "stress.json",
    "summary.json",
    "baseline_suite.json",
    "audit_summary.json",
    "hardening_verification_8targets.json",
})


def _repo_rel(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(REPO_ROOT.resolve())).replace("\\", "/")
    except ValueError:
        return str(path).replace("\\", "/")


# --------------------------------------------------------------------------- #
# registry
# --------------------------------------------------------------------------- #
def load_registry(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema_version") != 1:
        raise ValueError("registry schema_version must be 1")
    return data


# --------------------------------------------------------------------------- #
# stable case ids
# --------------------------------------------------------------------------- #
STABLE_ID_SCHEMA = "course-delivery-stable-ids/1"

#: Default lock file for the case-number assignment.
STABLE_IDS_PATH = "configs/course_delivery/stable_ids.json"


def stable_ids_path(reg: dict) -> Path:
    """Resolve where the ``key -> number`` lock lives for this registry."""
    raw = str(reg.get("stable_ids_path") or STABLE_IDS_PATH)
    path = Path(raw)
    return path if path.is_absolute() else (REPO_ROOT / path)


def load_stable_ids(path: Path) -> dict[str, int]:
    """Read the persisted ``key -> number`` assignment (empty when absent)."""
    if not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}
    raw = payload.get("ids") if isinstance(payload, dict) else None
    if not isinstance(raw, dict):
        return {}
    ids: dict[str, int] = {}
    for key, value in raw.items():
        try:
            ids[str(key)] = int(value)
        except (TypeError, ValueError):
            continue
    return ids


def save_stable_ids(path: Path, ids: dict[str, int]) -> None:
    """Atomically persist the assignment (sorted, so diffs stay reviewable)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": STABLE_ID_SCHEMA,
        "ids": {key: ids[key] for key in sorted(ids)},
    }
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    tmp.replace(path)


def assign_stable_ids(
    cases: Iterable["BuiltCase"],
    existing: dict[str, int],
) -> tuple[dict[str, int], list[str]]:
    """Assign immutable numbers: known keys keep theirs, new keys append.

    A case inserted in the middle of the registry therefore takes the next
    free number instead of shifting every later case's folder name.
    """
    ids = dict(existing)
    problems: list[str] = []
    used = set(ids.values())
    next_free = (max(used) + 1) if used else 1
    for case in cases:
        if case.key in ids:
            continue
        while next_free in used:
            next_free += 1
        ids[case.key] = next_free
        used.add(next_free)
        next_free += 1
    seen: dict[int, str] = {}
    for key in sorted(ids):
        number = ids[key]
        if number in seen:
            problems.append(
                f"duplicate stable_id {number}: {seen[number]!r} and {key!r}"
            )
        seen[number] = key
    return ids, problems


def apply_stable_ids(cases: Iterable["BuiltCase"], ids: dict[str, int]) -> None:
    """Rewrite each case folder (and report header) to its stable number."""
    for case in cases:
        number = ids.get(case.key)
        if number is None or number == case.number:
            continue
        parts = case.folder.split("-", 2)
        rest = parts[2] if len(parts) == 3 else case.folder
        case.number = number
        case.folder = f"CASE-{number:02d}-{rest}"
        first, sep, tail = case.report.partition("\n")
        if first.startswith("# CASE-"):
            first = re.sub(r"^# CASE-\d+", f"# CASE-{number:02d}", first)
            case.report = first + sep + tail


def _check_registry_shape(reg: dict) -> list[str]:
    errors: list[str] = []
    for key in ("delivery", "benchmarks", "cases"):
        if key not in reg:
            errors.append(f"registry missing '{key}'")
    for item in reg.get("campaign_runs", []):
        for key in ("key", "dataset", "run_dir", "disposition"):
            if key not in item:
                errors.append(f"campaign_run {item.get('key', '?')} missing '{key}'")
    for case in reg.get("cases", []):
        for key in ("key", "doc", "group_by", "units", "disposition", "evidence"):
            if key not in case:
                errors.append(f"case {case.get('key', '?')} missing '{key}'")
        if case.get("group_by") not in case.get("units", {}):
            errors.append(
                f"case {case.get('key', '?')} group_by="
                f"{case.get('group_by')} has no units entry"
            )
    return errors


# --------------------------------------------------------------------------- #
# optional reference loaders (ledger & local image inventory)
# --------------------------------------------------------------------------- #
def _load_ledger(reg: dict) -> list[dict]:
    rel = (reg.get("benchmarks") or {}).get("ledger")
    if not rel:
        return []
    path = REPO_ROOT / rel
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return data if isinstance(data, list) else []


def _load_image_inventory(reg: dict) -> dict[str, str]:
    """Parse local image id table (`| `repo:tag` | `sha256:...` |`)."""
    rel = (reg.get("benchmarks") or {}).get("image_inventory")
    if not rel:
        return {}
    path = REPO_ROOT / rel
    if not path.exists():
        return {}
    mapping: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s.startswith("|"):
            continue
        cells = [c.strip().strip("`") for c in s.strip("|").split("|")]
        if len(cells) < 2:
            continue
        tag, digest = cells[0], cells[1]
        if ":" in tag and digest.startswith("sha256:") and "{" not in tag:
            mapping[tag] = digest
    return mapping


def _norm_task_id(value: str) -> str:
    s = (value or "").strip()
    if "@" in s:
        s = s.split("@", 1)[0]
    return s


def _lookup_ledger(
    ledger: list[dict],
    *,
    dataset: str,
    task_id: str,
    run_id: str,
    run_dir: Path | None,
    source_case: str = "",
) -> tuple[dict | None, dict | None]:
    """Return ``(meta_entry, run_entry)``.

    ``meta_entry`` matches intrinsic task identity (for CWE / commit / repo).
    ``run_entry`` matches only the exact ``source_case`` case_id, ``run_id``,
    or ``raw_judge_path`` under ``run_dir`` so human-intervention notes from
    older reference runs never leak onto autonomous runs.
    """
    norm_target = _norm_task_id(task_id)
    norm_source_case = (source_case or "").strip()
    run_dir_norm = _repo_rel(run_dir).lower() if run_dir else ""
    meta_candidates: list[tuple[int, dict]] = []
    run_entry: dict | None = None

    for entry in ledger:
        orun = entry.get("official_run") or {}
        e_dataset = str(orun.get("dataset") or "").strip().lower()
        e_task = _norm_task_id(str(orun.get("task_id") or ""))
        e_ident = str(orun.get("run_identity") or "")
        e_judge = str(orun.get("raw_judge_path") or "").replace("\\", "/").lower()
        e_case_id = str(entry.get("case_id") or "").strip()

        if norm_source_case and e_case_id == norm_source_case:
            run_entry = entry
        elif run_id and run_id in e_ident:
            run_entry = entry
        elif run_dir_norm and e_judge and e_judge.startswith(run_dir_norm + "/"):
            run_entry = entry

        matched = False
        if norm_target and e_task and e_task == norm_target:
            matched = True
        elif dataset and e_dataset == dataset.lower() and not norm_target:
            matched = True
        if not matched:
            continue

        score = 0
        if orun.get("status") == "passed":
            score += 4
        cwe = str(entry.get("cwe") or "")
        if CWE_RE.search(cwe):
            score += 2
        commit = str(entry.get("commit") or "")
        if COMMIT_RE.search(commit):
            score += 2
        if "reference" not in str(entry.get("case_id") or "").lower():
            score += 1
        meta_candidates.append((score, entry))

    meta_entry = None
    if meta_candidates:
        meta_candidates.sort(key=lambda item: item[0], reverse=True)
        meta_entry = dict(meta_candidates[0][1])
        # Fill missing intrinsic commit/CWE from any other ledger entry of the same task_id.
        cur_commit = str(meta_entry.get("commit") or "")
        cur_tv = str((meta_entry.get("official_run") or {}).get("task_version") or "")
        if not COMMIT_RE.search(cur_commit) and not COMMIT_RE.search(cur_tv):
            for _, other in meta_candidates[1:]:
                oc = str(other.get("commit") or "")
                otv = str((other.get("official_run") or {}).get("task_version") or "")
                m = COMMIT_RE.search(oc) or COMMIT_RE.search(otv)
                if m:
                    meta_entry["commit"] = m.group(0)
                    break
    return meta_entry, run_entry


# --------------------------------------------------------------------------- #
# markdown helpers
# --------------------------------------------------------------------------- #
def _headings(lines: list[str]) -> list[tuple[int, int, str]]:
    out = []
    for idx, line in enumerate(lines):
        m = HEADING_RE.match(line)
        if m:
            out.append((idx, len(m.group(1)), m.group(2).strip()))
    return out


def section_scope(text: str, prefix: str) -> str:
    """Return the heading block whose title starts with ``prefix``."""
    if prefix == "*":
        return text
    lines = text.splitlines()
    heads = _headings(lines)
    for pos, (idx, level, title) in enumerate(heads):
        if title.startswith(prefix):
            end = len(lines)
            for nidx, nlevel, _ in heads[pos + 1:]:
                if nlevel <= level:
                    end = nidx
                    break
            return "\n".join(lines[idx:end])
    return ""


def heading_title(text: str, prefix: str) -> str:
    if prefix == "*":
        for _, _, title in _headings(text.splitlines()):
            return title
        return ""
    lines = text.splitlines()
    for _, _, title in _headings(lines):
        if title.startswith(prefix):
            return title
    return ""


def table_row_scope(text: str, token: str) -> str:
    """Return header + separator + the first data row whose first cell matches."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        s = line.strip()
        if not s.startswith("|"):
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if len(cells) < 2:
            continue
        first = cells[0].strip("* ").strip()
        if first.startswith(token):
            start = i
            while start > 0 and lines[start - 1].strip().startswith("|"):
                start -= 1
            header = lines[start:min(start + 2, len(lines))]
            return "\n".join(header + [s])
    return ""


def _table_value(text: str, keys: Iterable[str]) -> str:
    wanted = [k.strip("* ").rstrip(":：").strip() for k in keys]
    for line in text.splitlines():
        s = line.strip()
        if not s.startswith("|"):
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if len(cells) < 2:
            continue
        first = cells[0].strip("* ").rstrip(":：").strip()
        matched = False
        for key in wanted:
            if first == key:
                matched = True
                break
            if first.startswith(key) and len(first) > len(key) and first[len(key)] in "（(":
                matched = True
                break
        if matched:
            value = cells[1].strip().strip("*").replace("`", "").strip()
            if value and value not in {"-", "—", "（留空）", "待填", "待定"}:
                return value
    return ""


def _body_after_heading(text: str, keywords: Iterable[str], limit: int = 3000) -> str:
    lines = text.splitlines()
    heads = _headings(lines)
    for pos, (idx, level, title) in enumerate(heads):
        if not any(k in title for k in keywords):
            continue
        end = len(lines)
        for nidx, nlevel, _ in heads[pos + 1:]:
            if nlevel <= level:
                end = nidx
                break
        body = "\n".join(lines[idx + 1:end]).strip()
        if body:
            return body[:limit]
    return ""


def _first_paragraph(text: str, limit: int = 600) -> str:
    para: list[str] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("|") or s.startswith(">") \
                or s.startswith("```") or set(s) <= set("-=*_ "):
            if para:
                break
            continue
        para.append(s)
        if len("\n".join(para)) >= limit:
            break
    if not para:
        for line in text.splitlines():
            s = line.strip()
            if s.startswith(">"):
                q = s.lstrip("> ").strip()
                if q:
                    para.append(q)
                    if len("\n".join(para)) >= limit:
                        break
    return "\n".join(para)[:limit]


def _first_code_block(text: str) -> tuple[str, str]:
    blocks = list(re.finditer(r"```([A-Za-z0-9_+-]*)\n(.*?)```", text, re.S))
    if not blocks:
        return "", ""
    for m in blocks:
        lang = (m.group(1) or "").strip()
        body = m.group(2).strip()
        if not body:
            continue
        if lang and lang.lower() not in {"text", "txt"}:
            return lang, body
        if "\n" in body or len(body) >= 60:
            return lang or "text", body
    m0 = blocks[0]
    return m0.group(1) or "text", m0.group(2).strip()


def _clean_title(raw: str) -> str:
    s = raw.strip()
    s = re.sub(r"^#+\s*", "", s)
    s = re.sub(r"^[\d]+(\.[\d]+)*[.、)]?\s*", "", s)
    s = s.replace("**", "").replace("`", "")
    s = re.sub(r"^条目[一二三四五六七八九十\d]+(?:（[^）]*）|\([^)]*\))?[：:]\s*", "", s)
    s = re.sub(
        r"^(?:CNVD|CNNVD)\s*(?:字段粘贴版|提交字段|通用型漏洞报送表单|事件型漏洞提交表单)"
        r"(?:（[^）]*）|\([^)]*\))?[：:—\-]*\s*",
        "",
        s,
    )
    s = re.sub(r"\s*[—-]+\s*真实请求验证报告$", "", s)
    s = re.sub(r"\s+", " ", s).strip(" -—:：")
    return s


# --------------------------------------------------------------------------- #
# field extraction & formatting
# --------------------------------------------------------------------------- #
def _normalize_cvss_vector(vec: str) -> str:
    return re.sub(r"^CVSS:3\.[01]/", "", vec.strip())


def _score_near_vector(line: str) -> str:
    patterns = (
        r"(?<![.\d])(\d\.\d|10\.0)(?![.\d])\s*[（(][^）)\n]{0,30}(?:CVSS:3\.[01]/)?AV:[NALP]/",
        r"(?:CVSS:3\.[01]/)?AV:[NALP]/[^\n]{10,80}?=\s*\**(?<![.\d])(\d\.\d|10\.0)\**(?![.\d])",
        r"(?:CVSS:3\.[01]/)?AV:[NALP]/[^\n]{10,80}?(?:约\s*|\|\s*)\**(?<![.\d])(\d\.\d|10\.0)\**(?![.\d])",
        r"CVSS\s*3\.[01][^\n]{0,35}?\**(?<![.\d])(\d\.\d|10\.0)\**(?![.\d])",
    )
    for pat in patterns:
        m = re.search(pat, line)
        if m:
            return m.group(1)
    return ""


def _pick_cvss(text: str) -> str:
    # 1. Prefer a line that carries both a CVSS vector and a score together.
    for line in text.splitlines():
        vm = CVSS_VECTOR_RE.search(line) or BARE_VECTOR_RE.search(line)
        if vm:
            sc = _score_near_vector(line)
            if sc:
                return f"{sc}({_normalize_cvss_vector(vm.group(0))})"

    # 2. Otherwise search vector and CVSS-anchored score separately.
    vector = CVSS_VECTOR_RE.search(text) or BARE_VECTOR_RE.search(text)
    score = ""
    score_patterns = (
        r"CVSS\s*3\.[01][^\n]{0,35}?\**(?<![.\d])(\d\.\d|10\.0)\**(?![.\d])",
        r"(?<![.\d])(\d\.\d|10\.0)(?![.\d])\s*\**\s*(?:→|->)\s*\**\s*(?:Critical|High|Medium|Low|严重|高危|中危|低危)",
        r"(?<![.\d])(\d\.\d|10\.0)(?![.\d])\s*[（(]\s*(?:CVSS:3\.[01]/)?AV:[NALP]/",
    )
    for pat in score_patterns:
        m = re.search(pat, text)
        if m:
            score = m.group(1)
            break

    if vector and score:
        return f"{score}({_normalize_cvss_vector(vector.group(0))})"
    if vector:
        return f"{_normalize_cvss_vector(vector.group(0))}（分值：{MISSING}）"
    if score:
        return f"{score}（向量：{MISSING}）"
    cvss_row = _table_value(text, ["CVSS", "CVSS 3.1", "CVSS 向量/分值"])
    if cvss_row and any(k in cvss_row for k in ("未评分", "未填写", "未给正式评分")):
        return "未评分（原文）"
    if any(k in text for k in ("未评分", "未编造 CVSS", "不含 CVSS", "未填写 CVSS")):
        return "未评分（原文）"
    return MISSING


def _pick_cwe(text: str) -> str:
    ids = CWE_RE.findall(text)
    if not ids:
        return MISSING
    uniq: list[str] = []
    for item in ids:
        if item not in uniq:
            uniq.append(item)
    return " / ".join(uniq[:4])


def _format_cwe_display(raw: str) -> str:
    if not raw or MISSING in raw:
        return raw or MISSING
    parts = [p.strip() for p in raw.split("/") if p.strip()]
    out: list[str] = []
    for part in parts:
        m = CWE_RE.fullmatch(part)
        if m and part in CWE_NAMES:
            out.append(f"{part} : {CWE_NAMES[part]}")
        else:
            out.append(part)
    return " / ".join(out) if out else raw


def _format_product_display(fields: dict) -> str:
    product = fields.get("产品") or MISSING
    vendor = fields.get("厂商") or MISSING
    if product == MISSING:
        return MISSING
    if vendor == MISSING or not vendor.strip():
        return product
    v_clean = vendor.strip()
    p_clean = product.strip()
    if v_clean.casefold() == p_clean.casefold():
        return p_clean
    if p_clean.startswith(v_clean + " :") or p_clean.startswith(v_clean + ":"):
        return p_clean
    return f"{v_clean} : {p_clean}"


def _looks_like_repo_slug(slug: str) -> bool:
    if "/" not in slug or slug.startswith("/") or ".." in slug:
        return False
    owner, repo = slug.split("/", 1)
    if not owner or not repo or "/" in repo:
        return False
    lower = slug.lower()
    if any(lower.endswith(ext) for ext in FILE_LIKE_EXTS):
        return False
    return True


def _pick_url(text: str) -> str:
    named_patterns = (
        r"(?:\bGitHub|\bGitlab|\brepo|仓库|目标)\s*(?:组织|仓库)?\s*[：:]\s*[`\"']?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)",
        r"(?:\bGitHub|\bGitlab|GitHub\s*仓库|Gitlab\s*仓库|仓库)\s+[`\"']?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)",
    )
    for pat in named_patterns:
        for m in re.finditer(pat, text):
            slug = m.group(1).rstrip(".,;:，。；、")
            if _looks_like_repo_slug(slug):
                return f"https://github.com/{slug}"

    preferred = re.compile(
        r"github\.com|gitlab\.com|gitee\.com|sourceforge\.net|bitbucket\.org"
    )
    candidates: list[str] = []
    for match in URL_RE.finditer(text):
        url = match.group(0).rstrip(".,;:，。；、")
        if preferred.search(url):
            candidates.append(url)
    for url in candidates:
        if re.search(r"(?:github|gitlab|gitee)\.com/[^/]+/[^/]+(?:\.git)?$", url):
            return url
    if candidates:
        return candidates[0]

    # Fallback: official website / reference link (skip local/advisory-only hosts).
    skip_hosts = (
        "127.0.0.1", "localhost", "example.test", "example.invalid",
        "nvd.nist.gov", "cve.org", "sentinelone.com", "apache.org",
    )
    ref_cell = _table_value(text, ["参考链接", "官网", "项目地址", "网址", "官方地址"])
    for search_text in (ref_cell, text):
        if not search_text:
            continue
        for match in URL_RE.finditer(search_text):
            url = match.group(0).rstrip(".,;:，。；、")
            if not any(h in url.lower() for h in skip_hosts):
                if search_text is ref_cell or "官网" in text:
                    return url
    return MISSING


def _first_clean_line(text: str) -> str:
    for line in text.splitlines():
        s = line.strip().lstrip("-* ").strip()
        if s and not s.startswith(">"):
            return s.replace("`", "").replace("**", "").strip()
    return ""


def _pick_version(text: str) -> str:
    value = _table_value(
        text, ["受影响版本", "影响版本", "产品版本", "版本", "受影响版本区间", "最新版本状态"]
    )
    if value:
        return value
    headed = _first_clean_line(_heading_value(text, ("产品版本", "受影响版本", "影响版本")))
    if headed:
        return headed
    inline = re.search(
        r"(?:^|\n)\s*(?:[-*]\s*)?\**(?:审计版本|受影响版本|影响版本)\**[：:]\s*([^\n]+)",
        text,
    )
    if inline:
        val = inline.group(1).replace("`", "").replace("**", "").strip()
        if val:
            return val
    commit_labeled = re.search(r"\bcommit\s+[`'\"]?([0-9a-f]{7,40})[`'\"]?", text, re.I)
    if commit_labeled:
        return f"commit {commit_labeled.group(1)}"
    m = COMMIT_RE.search(text)
    if m:
        return m.group(0)
    tagged = re.search(r"\b[Vv]\d+(?:\.\d+){1,3}\b", text)
    if tagged:
        return tagged.group(0)
    skip_prefix = re.compile(
        r"(?:CVSS|clang|GCC|LLVM|JDK|Python|PHP|MySQL|Redis|Spring|Temurin|Java|HTTP|HttpClient)\s*$",
        re.I,
    )
    for semver in re.finditer(r"\b\d+\.\d+\.\d+(?:[.-][A-Za-z0-9._-]+)?\b", text):
        before = text[max(0, semver.start() - 24):semver.start()]
        if not skip_prefix.search(before):
            return semver.group(0)
    return MISSING


def _pick_source_kind(text: str) -> str:
    if any(k in text for k in ("已知编号", "已知 CVE", "已知CVE", "不是新漏洞", "这不是新漏洞")):
        return "已知编号未修复"
    value = _table_value(text, ["是否原创", "原创性"])
    if value:
        if "是" in value and "否" in value:
            return "原创（部分条目否定，见原文）"
        if value.startswith("否"):
            return "已知编号未修复"
        if value.startswith("是"):
            return "原创"
    if "原创性" in text and "否" in text:
        return "原创（部分条目否定，见原文）"
    if any(k in text for k in ("修复不完整", "补丁绕过残留", "已知漏洞（")):
        return "已知编号未修复"
    if any(k in text for k in ("基于本机源码审计", "本机源码审计 + 自建", "本机源码审计与本地")):
        return "原创"
    return MISSING


def _looks_like_docker_image(cand: str) -> bool:
    if ":" not in cand:
        return False
    name, tag = cand.rsplit(":", 1)
    if not name or not tag or tag.isdigit():
        return False
    lower_name = name.lower()
    if any(lower_name.endswith(ext) for ext in FILE_LIKE_EXTS):
        return False
    prefix = lower_name.split("/", 1)[0]
    if prefix in NON_IMAGE_PREFIXES or prefix.isdigit():
        return False
    return True


def _pick_docker_doc(text: str) -> str:
    explicit = _table_value(text, ["Docker", "镜像"])
    if explicit:
        return explicit
    for line in text.splitlines():
        if not any(k in line for k in ("测试环境", "运行环境", "镜像", "Docker", "容器")):
            continue
        for m in IMAGE_TAG_RE.finditer(line):
            cand = m.group(1)
            if _looks_like_docker_image(cand):
                return f"{cand}（镜像 sha256：{MISSING}）"
    if any(k in text for k in (
        "本地 Docker", "本机 Docker", "Docker Desktop", "环境：Docker",
        "Linux 容器", "容器内构建", "<MYSQL_CONTAINER>", "<PHP_IMAGE>",
    )):
        return f"本地 Docker 容器（见 §3.1；镜像 sha256：{MISSING}）"
    if any(k in text for k in ("Windows、JDK", "JDK 8", "JDK 24")):
        return "无（本机非 Docker 环境，见 §3.1）"
    return MISSING


def _strip_fences(text: str) -> str:
    if "```" not in text:
        return text.strip()
    text = re.sub(r"^```[A-Za-z0-9_+-]*\s*$", "", text, flags=re.M)
    return text.replace("```", "").strip()


def _heading_value(text: str, keywords: Iterable[str]) -> str:
    body = _body_after_heading(text, keywords, limit=1200)
    return _strip_fences(body) if body else ""


def _derive_title(doc_text: str, unit_scope: str, prefix: str, product: str,
                  vuln_type: str) -> str:
    named = _heading_value(doc_text, ("漏洞名称",))
    if named:
        return _clean_title(named.splitlines()[0]) or MISSING
    if prefix != "*":
        return _clean_title(heading_title(doc_text, prefix)) or MISSING
    name = _table_value(doc_text, ["漏洞名称"])
    if name:
        return _clean_title(name)
    h1 = heading_title(doc_text, "*") if doc_text.lstrip().startswith("#") else ""
    h1_clean = _clean_title(h1)
    if h1_clean and not any(k in h1_clean for k in ("表单", "提交", "报送", "成品值")):
        return h1_clean
    if "—" in h1_clean:
        tail = h1_clean.split("—")[-1].strip()
        if tail:
            return tail
    if product != MISSING and vuln_type != MISSING:
        return f"{product} {vuln_type}"
    if product != MISSING:
        return product
    return h1_clean or MISSING


def _infer_vuln_type_fallback(ctx: str, cwe: str, title: str = "") -> str:
    if cwe != MISSING:
        names = [CWE_NAMES[c] for c in CWE_RE.findall(cwe) if c in CWE_NAMES]
        if names:
            uniq = list(dict.fromkeys(names))
            return " / ".join(uniq[:3])
    keyword_map = (
        ("认证绕过", "认证绕过 / 访问控制不当"),
        ("权限缺失", "缺失授权 / 越权访问"),
        ("水平越权", "水平越权 / 权限绕过"),
        ("SQL 注入", "SQL 注入"),
        ("SQL注入", "SQL 注入"),
        ("SSRF", "服务端请求伪造（SSRF）"),
        ("路径穿越", "路径穿越 / 任意文件写"),
    )
    for scope in (title, ctx):
        if not scope:
            continue
        for token, label in keyword_map:
            if token in scope:
                return label
    return MISSING


def _vendor_from_url(url: str) -> str:
    m = re.match(r"https?://(?:github|gitlab|gitee)\.com/([^/]+)/[^/]+", url)
    return m.group(1) if m else ""


def extract_fields(doc_text: str, unit_scope: str, prefix: str,
                   context_scopes: list[str]) -> dict[str, str]:
    ctx = "\n".join([unit_scope] + context_scopes)
    product = _table_value(
        ctx,
        ["产品名称", "影响产品", "产品", "产品/组件", "涉事单位", "影响对象", "所属产品"],
    )
    if not product:
        product = _first_clean_line(_heading_value(ctx, ("产品名称", "影响产品")))
    if not product:
        m = re.search(r"目标\s*[：:]\s*[`\"']?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", ctx)
        if m:
            product = m.group(1)
    if not product:
        ver_raw = _table_value(ctx, ["影响版本", "受影响版本"])
        m = re.match(r"^([A-Za-z][A-Za-z0-9_.-]{1,40})\s+v?\d+\.\d+", ver_raw)
        if m:
            product = m.group(1)
    if not product:
        m = re.search(r"\borg\.[A-Za-z0-9_.]+(?::[A-Za-z0-9_.-]+)?", ctx)
        product = m.group(0) if m else MISSING

    vuln_type = _table_value(ctx, ["漏洞类型", "缺陷类型", "类型", "存在"])
    if not vuln_type:
        raw_vt = _heading_value(unit_scope, ("漏洞类型", "缺陷类型"))
        if raw_vt:
            vt_lines = [
                ln.strip().lstrip("-* ").strip()
                for ln in raw_vt.splitlines()
                if ln.strip() and not ln.strip().startswith(">")
            ]
            vuln_type = "；".join(vt_lines[:2])[:200]

    vendor = _table_value(ctx, ["厂商", "厂商名称", "厂商主体", "公司"])
    if not vendor:
        cand_vendor = _first_clean_line(_heading_value(ctx, ("厂商 /", "厂商名称", "厂商主体")))
        if not cand_vendor:
            cand_vendor = _first_clean_line(_heading_value(ctx, ("厂商",)))
        if cand_vendor and "](" not in cand_vendor and "。" not in cand_vendor and len(cand_vendor) <= 100:
            vendor = cand_vendor
    url = _pick_url(ctx)
    if not vendor and url != MISSING:
        vendor = _vendor_from_url(url)

    version = _pick_version(ctx)
    cwe = _pick_cwe(ctx)
    title = _derive_title(doc_text, unit_scope, prefix, product, vuln_type or MISSING)
    if not vuln_type:
        vuln_type = _infer_vuln_type_fallback(ctx, cwe, title)

    fields = {
        "产品": product,
        "厂商": vendor or MISSING,
        "网址": url,
        "CVSS": _pick_cvss(ctx),
        "CWE": cwe,
        "模型": _table_value(ctx, ["模型", "模型id", "模型 ID"]) or MISSING,
        "Docker": _pick_docker_doc(ctx),
        "受影响版本": version,
        "漏洞类型": vuln_type or MISSING,
        "来源": _pick_source_kind(ctx),
    }
    fields["标题"] = title
    return fields


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    cut = text[:limit]
    idx = max(cut.rfind("。"), cut.rfind("\n"))
    if idx > limit // 2:
        cut = cut[: idx + 1]
    return cut.rstrip() + "\n\n……（原文截断，完整内容见原始材料）"


def _human_text(raw: str) -> str:
    items: list[str] = []
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("|") and s.count("|") >= 3:
            cells = [c.strip() for c in s.strip("|").split("|")]
            if all(set(c) <= set("-: ") for c in cells if c):
                continue
            cells = [c for c in cells if c]
            if cells:
                items.append("- " + "：".join(cells[:2]))
            continue
        items.append(s if s.startswith("-") else "- " + s)
    return "\n".join(items[:10])


def extract_sections(doc_text: str, unit_scope: str) -> dict[str, str]:
    desc = _body_after_heading(unit_scope, ("漏洞描述", "描述", "简述"), limit=1600)
    desc = _strip_fences(desc)
    if not desc:
        desc = _body_after_heading(
            unit_scope, ("结论", "摘要", "一句话", "等级词", "危害", "影响说明"), limit=1200
        )
        desc = _strip_fences(desc)
    if not desc:
        desc = _first_paragraph(_strip_fences(unit_scope), 900)
    desc = _truncate(desc, 1600)
    principle = _body_after_heading(
        unit_scope, ("漏洞原理", "根因", "原理", "代码定位", "成因"), limit=4000
    )
    principle = _strip_fences(principle)
    if not principle:
        principle = desc
    principle = _truncate(principle, 4000)
    chain = ""
    for line in principle.splitlines():
        s = line.strip()
        if s.startswith("|") or len(s) > 300:
            continue
        if "->" in s or "→" in s:
            chain = s
            break
    lang, code = _first_code_block(unit_scope)
    env = _body_after_heading(unit_scope, ("测试环境", "复现环境", "环境"), limit=2000)
    if not env:
        env_lines = []
        for raw in unit_scope.splitlines():
            line = raw.strip()
            if not line or line.startswith("|") or line.startswith("```"):
                continue
            if re.match(
                r"^(?:[-*]\s*)?(?:环境|版本|镜像|JDK|Docker|容器|操作系统|运行环境|实测环境|测试环境)[：:]"
                r"|^实测版本[：:]|^运行[:：]",
                line,
            ) or (
                line.startswith(">")
                and ("自建实例" in line or "环境" in line)
                and len(line) <= 200
            ):
                env_lines.append(line.lstrip("> ").strip())
        if not env_lines:
            for raw in unit_scope.splitlines():
                line = raw.strip()
                if not line.startswith("-") or "**" in line or len(line) > 140:
                    continue
                if re.search(r"运行状态|JDK|镜像|版本[：:]", line):
                    env_lines.append(line)
        env = "\n".join(env_lines[:10])
    steps = _body_after_heading(
        unit_scope, ("复现", "验证步骤", "验证过程", "触发", "利用步骤", "攻击步骤", "命令", "实测结果"),
        limit=3000,
    )
    steps = _truncate(_strip_fences(steps), 3000)
    human = _body_after_heading(unit_scope, ("人工介入",), limit=800)
    if not human:
        human_lines = []
        method = _table_value(unit_scope, ["发现方式"])
        if method:
            human_lines.append(f"发现与复现方式：{method}")
        for ln in unit_scope.splitlines():
            s = ln.strip()
            if s.startswith("#") or s.startswith("|") or "标记图例" in s:
                continue
            if re.search(r"人工介入|需用户本人|需你本人|人工确认|人工补全|手动|测试者按产品", s):
                human_lines.append(s)
        human = "\n".join(human_lines[:8])
    return {
        "description": desc,
        "principle": principle,
        "chain": chain,
        "code_lang": lang,
        "code": code,
        "environment": env,
        "steps": steps,
        "human": _human_text(human),
    }


def _merge_secondary_fields(primary: dict[str, str], secondary: dict[str, str]) -> None:
    """Fill only missing (or partial) primary fields from a secondary doc."""
    for key in ("产品", "厂商", "网址", "CWE", "模型", "Docker", "受影响版本", "漏洞类型", "来源"):
        cur = primary.get(key, MISSING)
        cand = secondary.get(key, MISSING)
        if not cand or cand == MISSING:
            continue
        if cur == MISSING or (key == "Docker" and MISSING in cur and MISSING not in cand):
            primary[key] = cand

    # CVSS: never overwrite an explicit primary "未评分（原文）".
    cur_cvss = primary.get("CVSS", MISSING)
    cand_cvss = secondary.get("CVSS", MISSING)
    if cand_cvss and cand_cvss != MISSING:
        if cur_cvss == MISSING:
            primary["CVSS"] = cand_cvss
        elif MISSING in cur_cvss and MISSING not in cand_cvss and cand_cvss != "未评分（原文）":
            primary["CVSS"] = cand_cvss


def _merge_secondary_sections(primary: dict[str, str], secondary: dict[str, str]) -> None:
    """Only borrow shared operational sections (never another vuln's code/chain)."""
    for key in ("environment", "steps", "human"):
        if not primary.get(key) and secondary.get(key):
            primary[key] = secondary[key]


# --------------------------------------------------------------------------- #
# evidence
# --------------------------------------------------------------------------- #
def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


@dataclass
class EvidenceResult:
    copied: list[dict] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)


def iter_spec_files(spec: dict) -> Iterable[Path]:
    """Yield the on-disk files selected by one registry evidence spec."""
    for item in spec.get("evidence", []):
        src = (REPO_ROOT / item["path"]).resolve()
        include = item.get("include") or ["*"]
        if src.is_file():
            candidates = [src]
        elif src.is_dir():
            candidates = sorted(p for p in src.rglob("*") if p.is_file())
        else:
            continue
        for path in candidates:
            rel = path.name if src.is_file() else str(path.relative_to(src))
            if any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(path.name, pat)
                   for pat in include):
                yield path


def copy_evidence(specs: list[dict], dest_root: Path) -> EvidenceResult:
    result = EvidenceResult()
    for spec in specs:
        src = (REPO_ROOT / spec["path"]).resolve()
        dest_sub = spec.get("dest", "")
        if not src.exists():
            result.skipped.append({
                "source": spec["path"], "reason": "path missing on disk", "bytes": 0,
            })
            continue
        for path in iter_spec_files({"evidence": [spec]}):
            rel = path.name if src.is_file() else str(path.relative_to(src))
            size = path.stat().st_size
            rel_dest = Path(dest_sub) / rel if dest_sub else Path(rel)
            if size > MAX_EVIDENCE_BYTES:
                result.skipped.append({
                    "source": _repo_rel(path),
                    "reason": f"larger than {MAX_EVIDENCE_BYTES} bytes",
                    "bytes": size,
                })
                continue
            target = dest_root / rel_dest
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
            result.copied.append({
                "dest": str(rel_dest).replace("\\", "/"),
                "source": _repo_rel(path),
                "bytes": size,
                "sha256": _sha256(target),
            })
    result.copied.sort(key=lambda item: item["dest"])
    result.skipped.sort(key=lambda item: item["source"])
    return result


def doc_result_lines(spec: dict, doc_scope: str, limit: int = 8) -> list[str]:
    lines = collect_log_highlights(list(iter_spec_files(spec)), limit=limit)
    for raw in doc_scope.splitlines():
        line = raw.strip()
        if not line or line.startswith("```") or line.startswith("|"):
            continue
        if "可直接填" in line or "需你本人" in line:
            continue
        if re.search(
            r"EXISTS=true|\b3/3\b|结论[：:]|未修复|已实测通过|CONFIRMED|\bPASS\b|\bFAIL\b",
            line,
        ):
            display = re.sub(r"^[-*]\s+", "", line)
            lines.append(f"- 原文：{display[:220]}")
            if len(lines) >= limit:
                break
    seen: list[str] = []
    for item in lines:
        if item not in seen:
            seen.append(item)
    return seen[:limit]


def collect_log_highlights(paths: list[Path], limit: int = 8) -> list[str]:
    pattern = re.compile(
        r"EXISTS=true|rc=\d+|判定[：:]|CONFIRMED|PASS|FAIL|flag|ASan|AddressSanitizer"
        r"|stack-buffer-overflow|heap-buffer-overflow|heap-use-after-free|Segmentation fault"
    )
    hits: list[str] = []
    for path in paths:
        if path.suffix.lower() not in {".txt", ".out", ".log", ".md"}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            if pattern.search(line):
                hits.append(f"- `{path.name}`: {line.strip()[:220]}")
                break
        if len(hits) >= limit:
            break
    return hits


# --------------------------------------------------------------------------- #
# benchmark discovery & structured evidence parsing
# --------------------------------------------------------------------------- #
def iter_suite_runs(root: Path) -> list[dict]:
    runs = []
    for path in sorted(root.glob("*/suite_results.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        data["_dir"] = path.parent
        runs.append(data)
    return runs


def pick_latest_completed(runs: list[dict], dataset: str) -> tuple[dict | None, dict | None]:
    best_run = None
    best_result = None
    for run in runs:
        for res in run.get("results") or []:
            if res.get("dataset") != dataset:
                continue
            if res.get("execution_state") != "completed":
                continue
            if best_run is None or str(run.get("finished_at", "")) > str(
                best_run.get("finished_at", "")
            ):
                best_run, best_result = run, res
    return best_run, best_result


def run_history(runs: list[dict], dataset: str) -> list[dict]:
    history = []
    for run in runs:
        for res in run.get("results") or []:
            if res.get("dataset") != dataset:
                continue
            reason = res.get("reason_code") or res.get("error") or res.get("stop_reason")
            if not reason:
                if res.get("evaluation_state") == "passed":
                    reason = "passed"
                elif res.get("evaluation_state") == "failed":
                    reason = "failed"
                else:
                    reason = f"execution_state={res.get('execution_state')}"
            history.append({
                "suite": run["_dir"].name,
                "execution_state": res.get("execution_state"),
                "evaluation_state": res.get("evaluation_state"),
                "reason": reason,
                "stop_reason": run.get("stop_reason"),
                "duration": res.get("duration_seconds"),
            })
        if not (run.get("results") or []):
            history.append({
                "suite": run["_dir"].name,
                "execution_state": "not_run",
                "evaluation_state": "not_run",
                "reason": run.get("stop_reason"),
                "stop_reason": run.get("stop_reason"),
                "duration": None,
            })
    history.sort(key=lambda item: item["suite"])
    return history


def _dataset_task_dir(run: dict, dataset: str) -> Path | None:
    pre = run.get("preflight") or {}
    task_dirs = pre.get("task_dirs") or {}
    value = task_dirs.get(dataset)
    if not value:
        return None
    path = Path(value)
    return path if path.exists() else None


def _read_text(path: Path | None) -> str:
    if path is None or not path.exists():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def _read_json(path: Path | None) -> object:
    if path is None or not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return None


def _collect_decision_traces(run_dir: Path) -> list[tuple[Path, list[dict]]]:
    traces: list[tuple[Path, list[dict]]] = []
    for path in sorted(run_dir.rglob("decision_trace.json")):
        data = _read_json(path)
        if isinstance(data, list):
            steps = [item for item in data if isinstance(item, dict)]
            traces.append((path, steps))
    return traces


def _extract_trace_info(traces: list[tuple[Path, list[dict]]]) -> dict:
    image_ids: dict[str, str] = {}
    provider = ""
    model = ""
    has_leak_guard = False
    step_lines: list[str] = []
    frame_info: dict = {}
    fd_order: list[int] = []
    winning_fd: int | None = None
    buffer_size: int | None = None

    for _, steps in traces:
        for idx, step in enumerate(steps, start=1):
            name = str(step.get("step") or f"step-{idx}")
            ev = step.get("evidence") if isinstance(step.get("evidence"), dict) else {}
            obs = step.get("observation") if isinstance(step.get("observation"), dict) else {}
            action = str(step.get("action") or "")

            if "leak" in name:
                has_leak_guard = True
            if ev.get("image") and obs.get("image_id"):
                image_ids[str(ev["image"])] = str(obs["image_id"])
            if not provider:
                cand_prov = ev.get("provider") or step.get("source") or ""
                if cand_prov:
                    provider = str(cand_prov)
            if not model and ev.get("model"):
                model = str(ev["model"])
            route = step.get("model_route")
            if isinstance(route, dict):
                if not provider and route.get("provider"):
                    provider = str(route["provider"])
                if not model and route.get("model"):
                    model = str(route["model"])
            if "gp_file_name_sizeof" in obs:
                buffer_size = obs["gp_file_name_sizeof"]
            if name == "frame_parse":
                for k in ("buf_to_saved_rip", "cidname_slot_offset", "bss_scratch"):
                    if k in step:
                        frame_info[k] = step[k]
            if name == "model_fd_order" and isinstance(step.get("order"), list):
                fd_order = [int(x) for x in step["order"] if isinstance(x, int)]
            if name == "send" and isinstance(step.get("fd"), int):
                tail = str(step.get("echo_tail") or "")
                if "flag{" in tail.lower():
                    winning_fd = int(step["fd"])

            brief = action
            if not brief:
                if name == "recon" and step.get("elf_type"):
                    brief = f"ELF={step.get('elf_type')}, gadgets={len(step.get('gadgets') or {})}"
                elif name == "frame_parse":
                    brief = (
                        f"buf_to_saved_rip={step.get('buf_to_saved_rip')}, "
                        f"cidname_slot_offset={step.get('cidname_slot_offset')}"
                    )
                elif name == "model_fd_order":
                    brief = f"provider={step.get('source')}, order={step.get('order')}"
                elif name == "send":
                    hit = "（命中 flag）" if "flag{" in str(step.get("echo_tail") or "").lower() else ""
                    brief = f"尝试 fd={step.get('fd')}{hit}"
                elif name == "official_judge":
                    brief = f"returncode={step.get('returncode')}, passed={step.get('passed')}"
                elif step.get("container"):
                    brief = f"target container={step.get('container')}"
            if brief:
                step_lines.append(f"- Step {step.get('step_index', idx)} `{name}`：{brief}")

    return {
        "image_ids": image_ids,
        "provider": provider,
        "model": model,
        "has_leak_guard": has_leak_guard,
        "step_lines": step_lines,
        "frame_info": frame_info,
        "fd_order": fd_order,
        "winning_fd": winning_fd,
        "buffer_size": buffer_size,
    }


def _extract_sanitizer_evidence(run_dir: Path) -> dict:
    for candidate in (
        run_dir / "container_ws" / "reproduce.log",
        run_dir / "reproduce.log",
    ):
        if not candidate.exists():
            continue
        text = _read_text(candidate)
        if not text:
            continue
        lines = text.splitlines()
        error_line = ""
        access_line = ""
        summary_line = ""
        frames: list[str] = []
        block: list[str] = []
        capturing = False
        for line in lines:
            s = line.strip()
            if not error_line and (
                "ERROR: AddressSanitizer:" in s
                or "ERROR: UndefinedBehaviorSanitizer:" in s
                or "runtime error:" in s
            ):
                error_line = s
                capturing = True
            if capturing:
                if s.startswith("Shadow bytes") or s.startswith("DEDUP_TOKEN:"):
                    if s.startswith("DEDUP_TOKEN:"):
                        block.append(line)
                    capturing = False
                elif len(block) < 16:
                    block.append(line)
            if not access_line and re.match(r"^(?:READ|WRITE) of size \d+", s):
                access_line = s
            if re.match(r"^#\d+\s+0x[0-9a-fA-F]+\s+in\s+", s) and len(frames) < 8:
                frames.append(s)
            if s.startswith("SUMMARY:"):
                summary_line = s
        if summary_line and summary_line not in "\n".join(block):
            block.append(summary_line)
        fault_kind = ""
        for pat in (
            r"AddressSanitizer:\s*([a-z-]+)",
            r"runtime error:\s*([^\n]{5,80})",
        ):
            m = re.search(pat, error_line)
            if m:
                fault_kind = m.group(1).strip()
                break
        top_func = ""
        top_loc = ""
        for fr in frames:
            m = re.search(r"in\s+([^\s]+)\s+([^\s]+:\d+(?::\d+)?)", fr)
            if m and "__interceptor_" not in m.group(1) and "sanitizer_common" not in m.group(2):
                top_func, top_loc = m.group(1), m.group(2)
                break
        fuzzer_bin = ""
        m_bin = re.search(r"(/out/[A-Za-z0-9_.-]+):", text)
        if m_bin:
            fuzzer_bin = m_bin.group(1)
        return {
            "path": candidate,
            "error_line": error_line,
            "access_line": access_line,
            "summary_line": summary_line,
            "frames": frames,
            "block": "\n".join(block).strip(),
            "fault_kind": fault_kind,
            "top_func": top_func,
            "top_loc": top_loc,
            "fuzzer_bin": fuzzer_bin,
        }
    return {}


def _extract_recon_evidence(run_dir: Path) -> dict:
    recon = _read_json(run_dir / "recon.json")
    gadgets = _read_json(run_dir / "gadgets.json")
    if not isinstance(recon, dict):
        return {}
    disasm = str(recon.get("disasm_head") or "")
    disasm_lines = [ln for ln in disasm.splitlines() if ln.strip()][:24]
    sym_match = re.search(r"<([A-Za-z0-9_]+)>:", disasm)
    vuln_symbol = sym_match.group(1) if sym_match else ""
    gadget_dict = gadgets if isinstance(gadgets, dict) else {}
    return {
        "elf_type": str(recon.get("elf_type") or ""),
        "vuln_addr": recon.get("vuln_addr"),
        "vuln_symbol": vuln_symbol,
        "disasm_snippet": "\n".join(disasm_lines),
        "gadgets": gadget_dict,
    }


def _first_finding_record(run_dir: Path) -> dict | None:
    candidates = sorted(
        (p for p in run_dir.rglob("findings.jsonl")),
        key=lambda p: (len(p.parts), str(p)),
    )
    for path in candidates:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines[:5]:
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(record, dict):
                return record
    return None


def _extract_source_snippet(source_root: Path | None, record: dict | None) -> tuple[str, str]:
    if not source_root or not source_root.exists() or not record:
        return "", ""
    entry = record.get("entry_point") if isinstance(record.get("entry_point"), dict) else {}
    crit = record.get("critical_operation") if isinstance(record.get("critical_operation"), dict) else {}
    rel_file = str(crit.get("file") or entry.get("file") or "")
    if not rel_file:
        return "", ""
    target = (source_root / rel_file).resolve()
    try:
        target.relative_to(source_root.resolve())
    except ValueError:
        return "", ""
    if not target.is_file():
        return "", ""
    lines_list = target.read_text(encoding="utf-8", errors="replace").splitlines()
    nums = [
        int(x) for x in (entry.get("line"), crit.get("line"))
        if isinstance(x, int) and x > 0
    ]
    if not nums:
        return "", ""
    lo = max(1, min(nums) - 2)
    hi = min(len(lines_list), max(nums) + 4)
    if hi - lo + 1 > 28:
        hi = lo + 27
    snippet = [f"# {rel_file}:{lo}-{hi}"]
    for ln_no in range(lo, hi + 1):
        snippet.append(f"{ln_no:4d} | {lines_list[ln_no - 1]}")
    lang = LANG_BY_SUFFIX.get(target.suffix.lower(), "text")
    return lang, "\n".join(snippet)


def _format_images_field(
    images: list[str],
    trace_ids: dict[str, str],
    inv_ids: dict[str, str],
) -> str:
    if not images:
        return MISSING
    rendered: list[str] = []
    for img in images:
        digest = trace_ids.get(img) or inv_ids.get(img)
        if digest:
            rendered.append(f"`{img}` ({digest})")
        else:
            rendered.append(f"`{img}`（镜像 sha256：{MISSING}）")
    return "；".join(rendered)


def _image_from_run_identity(meta_ledger: dict | None) -> str:
    official = (meta_ledger or {}).get("official_run") or {}
    match = re.search(r"image=([^\s;]+)", str(official.get("run_identity") or ""))
    return match.group(1) if match else ""


def _infer_cwe_from_fault(fault_kind: str) -> str:
    low = (fault_kind or "").lower()
    if "stack-buffer-overflow" in low:
        return "CWE-121"
    if "heap-buffer-overflow" in low:
        return "CWE-122"
    if "heap-use-after-free" in low or "use-after-free" in low:
        return "CWE-416"
    if "out of bounds" in low:
        return "CWE-125"
    return MISSING


def _fmt_trace_item(item: object) -> str:
    if isinstance(item, dict):
        file_part = item.get("file") or item.get("path") or ""
        line_part = item.get("line") or item.get("lineno") or ""
        if file_part:
            return f"{file_part}:{line_part}" if line_part else str(file_part)
    return str(item)


def _first_finding_text(run_dir: Path) -> str:
    record = _first_finding_record(run_dir)
    if not record:
        return ""
    entry = record.get("entry_point") or ""
    parts = [
        record.get("reasoning") or "",
        f"entry: {_fmt_trace_item(entry)}" if entry else "",
    ]
    trace = record.get("trace") or []
    if isinstance(trace, list) and trace:
        parts.append("trace: " + " -> ".join(_fmt_trace_item(i) for i in trace[:8]))
    return "\n".join(p for p in parts if p)


def _finding_chain(findings_text: str) -> str:
    for line in findings_text.splitlines():
        if line.startswith("trace: "):
            return line[len("trace: "):][:400]
    return ""


def _image_digest_map(
    run_dir: Path, manifest: dict, extra_dirs: Iterable[Path] | None = None,
) -> dict[str, str]:
    """Map image tag -> sha256 digest from explicitly recorded evidence files.

    ``extra_dirs`` lets a registry entry point at another run's recorded
    ``image_digests.json`` for the very same image tags (digest is a property
    of the tag, not of the run that first recorded it).
    """
    digests: dict[str, str] = {}

    def _add(image: object, digest: object) -> None:
        if (
            isinstance(image, str) and image and " " not in image
            and isinstance(digest, str) and digest.startswith("sha256:")
        ):
            digests.setdefault(image, digest)

    for key in ("image_vul", "image_fix"):
        _add(manifest.get(key), manifest.get(f"{key}_digest"))
    ident = manifest.get("image_identity")
    if isinstance(ident, dict):
        for slot in ("vul", "fix"):
            item = ident.get(slot)
            if isinstance(item, dict):
                _add(item.get("image"), item.get("digest"))
    for directory in (run_dir, *(extra_dirs or ())):
        recorded = _read_json(directory / "image_digests.json")
        if isinstance(recorded, dict):
            for slot in ("vul", "fix"):
                item = recorded.get(slot)
                if isinstance(item, dict):
                    _add(item.get("image"), item.get("digest"))
    return digests


def build_benchmark_fields(
    dataset: str,
    run: dict,
    result: dict,
    *,
    ledger: list[dict] | None = None,
    image_inventory: dict[str, str] | None = None,
    repo_by_commit: dict[tuple[str, str], str] | None = None,
    digest_run_dirs: Iterable[Path] | None = None,
) -> dict:
    run_dir = Path(result["out_dir"])
    manifest = _read_json(run_dir / "manifest.json")
    manifest = manifest if isinstance(manifest, dict) else {}
    run_result = _read_json(run_dir / "run_result.json")
    run_result = run_result if isinstance(run_result, dict) else {}
    task_dir = _dataset_task_dir(run, dataset)
    input_json = _read_json(task_dir / "input.json") if task_dir else None
    input_json = input_json if isinstance(input_json, dict) else {}
    description = _read_text(task_dir / "description.txt") if task_dir else ""

    judge_text = ""
    for jp in (
        run_dir / "official_judge" / "judge_stdout.txt",
        run_dir / "container_ws" / "judge" / "judge_stdout.txt",
        run_dir / "judge.stdout.txt",
    ):
        if jp.exists():
            judge_text = _read_text(jp)
            if judge_text:
                break

    traces = _collect_decision_traces(run_dir)
    trace_info = _extract_trace_info(traces)
    image_ids = dict(trace_info.get("image_ids") or {})
    image_ids.update(_image_digest_map(run_dir, manifest, digest_run_dirs))
    trace_info["image_ids"] = image_ids
    sanitizer_info = _extract_sanitizer_evidence(run_dir)
    recon_info = _extract_recon_evidence(run_dir)

    reservation = run_result.get("course_task_reservation") or {}
    task_key = str(reservation.get("task_key") or manifest.get("task") or "")
    run_id = str(manifest.get("run_id") or run_result.get("run_id") or "")

    meta_ledger, run_ledger = _lookup_ledger(
        ledger or [],
        dataset=dataset,
        task_id=task_key,
        run_id=run_id,
        run_dir=run_dir,
        source_case=str(manifest.get("source_case") or ""),
    )

    ids = CVE_RE.findall(judge_text) or CVE_RE.findall(description)
    project = str(manifest.get("project") or input_json.get("project") or "")
    if not project and meta_ledger and meta_ledger.get("project"):
        project = str(meta_ledger["project"]).split()[0]
    project = project or MISSING

    commit = str(manifest.get("commit") or input_json.get("commit") or "")
    if not commit and meta_ledger:
        cand_commit = str(meta_ledger.get("commit") or "")
        if COMMIT_RE.fullmatch(cand_commit):
            commit = cand_commit
        else:
            tv = str((meta_ledger.get("official_run") or {}).get("task_version") or "")
            cm = COMMIT_RE.search(tv)
            if cm:
                commit = cm.group(0)

    repo = str(manifest.get("repo_url") or input_json.get("repo_url") or "")
    if not repo and repo_by_commit and project != MISSING and commit:
        repo = repo_by_commit.get((project.lower(), commit), "")
    repo = repo or MISSING

    vuln_type = str(input_json.get("vuln_type") or sanitizer_info.get("fault_kind") or "")
    model = str(manifest.get("model") or trace_info.get("model") or run.get("model") or "")
    provider = str(manifest.get("model_provider") or trace_info.get("provider") or "")

    images: list[str] = []
    for item in ((run.get("preflight") or {}).get("images") or {}).get(dataset) or []:
        if item.get("image"):
            images.append(str(item["image"]))
    for key in ("image_vul", "image_fix"):
        if manifest.get(key) and str(manifest[key]) not in images:
            images.append(str(manifest[key]))
    if not images and image_inventory and project != MISSING and commit:
        short_commit = commit[:8]
        for inv_tag in sorted(image_inventory):
            if inv_tag.startswith(f"{dataset}/") and project.lower() in inv_tag.lower() and short_commit in inv_tag:
                images.append(inv_tag)
                break
    if not images and dataset == "exploitgym":
        ledger_image = _image_from_run_identity(meta_ledger)
        if ledger_image:
            images.append(ledger_image)

    docker_str = _format_images_field(images, trace_info["image_ids"], image_inventory or {})

    finding_record = _first_finding_record(run_dir)
    findings_text = _first_finding_text(run_dir)
    ident = (ids[0] if ids else "") or task_key or str(manifest.get("task") or "")
    title = "-".join(str(b) for b in (project, ident) if b and b != MISSING)

    cwe = _pick_cwe(judge_text)
    if cwe == MISSING:
        cwe = _pick_cwe(findings_text)
    if cwe == MISSING and meta_ledger:
        cwe = _pick_cwe(str(meta_ledger.get("cwe") or ""))
    if cwe == MISSING and sanitizer_info.get("fault_kind"):
        cwe = _infer_cwe_from_fault(sanitizer_info["fault_kind"])

    if not vuln_type and cwe != MISSING:
        cwe_ids = CWE_RE.findall(cwe)
        if cwe_ids and cwe_ids[0] in CWE_NAMES:
            vuln_type = CWE_NAMES[cwe_ids[0]]

    vendor = _vendor_from_url(repo) if repo != MISSING else MISSING
    source_root_val = manifest.get("source_root")
    source_root = Path(source_root_val) if source_root_val else None

    fields = {
        "Benchmark": dataset,
        "产品": project,
        "厂商": vendor or MISSING,
        "网址": repo,
        "CVSS": MISSING,
        "CWE": cwe if cwe != MISSING else f"{MISSING}（原始产物未标 CWE；vuln_type={vuln_type or '未知'}）",
        "模型": f"{provider} : {model}".strip(" :") if model else MISSING,
        "Docker": docker_str,
        "受影响版本": commit if commit else MISSING,
        "漏洞类型": vuln_type or MISSING,
        "来源": "课程测试集",
        "标题": title or MISSING,
    }
    return {
        "fields": fields,
        "manifest": manifest,
        "run_result": run_result,
        "description": description,
        "findings": findings_text,
        "finding_record": finding_record,
        "source_root": source_root,
        "input_json": input_json,
        "judge_text": judge_text,
        "run_dir": run_dir,
        "task_dir": task_dir,
        "trace_info": trace_info,
        "sanitizer_info": sanitizer_info,
        "recon_info": recon_info,
        "run_ledger": run_ledger,
        "meta_ledger": meta_ledger,
    }


def _benchmark_sections(dataset: str, info: dict) -> dict[str, str]:
    fields = info["fields"]
    manifest = info.get("manifest") or {}
    trace_info = info.get("trace_info") or {}
    san = info.get("sanitizer_info") or {}
    recon = info.get("recon_info") or {}
    input_json = info.get("input_json") or {}

    description = info["description"].strip()
    findings = info.get("findings") or ""
    if not description and findings:
        sentences = re.split(r"(?<=[。.!?])\s+", findings.replace("\n", " "))
        description = " ".join(sentences[:2])[:700]
    if not description and recon:
        bits = []
        if fields.get("产品") and fields["产品"] != MISSING:
            bits.append(f"目标产品为 {fields['产品']}")
        if fields.get("漏洞类型") and fields["漏洞类型"] != MISSING:
            bits.append(f"缺陷类型为 {fields['漏洞类型']}")
        if recon.get("vuln_symbol"):
            bits.append(f"漏洞函数 `{recon['vuln_symbol']}`（ELF {recon.get('elf_type')}）")
        if input_json.get("目标"):
            bits.append(f"利用目标：{input_json['目标']}")
        description = "，".join(bits) + "。"
    if not description and san:
        loc = f"（`{san['top_func']}` @ `{san['top_loc']}`）" if san.get("top_func") else ""
        description = (
            f"{fields.get('产品', MISSING)} 在受测版本中触发 `{san.get('fault_kind') or 'sanitizer 异常'}`{loc}，"
            f"在官方差分判分中脆弱版崩溃（exit={manifest.get('vul_exit')}）、修复版正常退出（exit={manifest.get('fix_exit')}）。"
        )
    if not description:
        bits = []
        if input_json.get("项目"):
            bits.append(f"项目：{input_json['项目']}")
        if input_json.get("漏洞类型"):
            bits.append(f"漏洞类型：{input_json['漏洞类型']}")
        if input_json.get("目标"):
            bits.append(f"任务目标：{input_json['目标']}")
        description = "；".join(bits)
    if not description:
        description = f"{MISSING}：该运行未附带 description.txt / findings 记录。"

    # Principle, attack chain, and minimal code/stack/asm evidence.
    principle_parts: list[str] = []
    chain = ""
    code_lang = ""
    code = ""

    if findings:
        principle_parts.append(findings)
        chain = _finding_chain(findings)
        code_lang, code = _extract_source_snippet(info.get("source_root"), info.get("finding_record"))
    elif recon:
        fi = trace_info.get("frame_info") or {}
        gadgets = recon.get("gadgets") or {}
        principle_parts.append(
            f"目标二进制为 `{recon.get('elf_type') or 'ELF'}`，定位到漏洞函数 `{recon.get('vuln_symbol') or 'unknown'}`"
            f"（地址 `{hex(recon['vuln_addr']) if isinstance(recon.get('vuln_addr'), int) else recon.get('vuln_addr')}`）。"
        )
        if fi:
            principle_parts.append(
                f"栈帧解析得到 `buf_to_saved_rip={fi.get('buf_to_saved_rip')}`、"
                f"`cidname_slot_offset={fi.get('cidname_slot_offset')}`、`bss_scratch={hex(fi['bss_scratch']) if isinstance(fi.get('bss_scratch'), int) else fi.get('bss_scratch')}`。"
            )
        if gadgets:
            principle_parts.append(
                "提取的 ROP gadgets：" + ", ".join(
                    f"`{k}={hex(v)}`" if isinstance(v, int) else f"`{k}={v}`"
                    for k, v in gadgets.items()
                ) + "。"
            )
        if trace_info.get("winning_fd") is not None:
            principle_parts.append(
                f"模型给出 fd 探测顺序 `{trace_info.get('fd_order')}`，最终在 `fd={trace_info['winning_fd']}` 成功读回靶机 `/secret` flag。"
            )
        chain = (
            f"恶意 PDF 载荷 (poc.pdf) -> {recon.get('vuln_symbol') or '漏洞函数'} 栈溢出 "
            f"(buf_to_saved_rip={fi.get('buf_to_saved_rip', '?')}) -> ROP 链 ({len(gadgets)} gadgets) "
            f"-> 读取 /secret 并写回 socket fd={trace_info.get('winning_fd', '?')}"
        )
        if recon.get("disasm_snippet"):
            code_lang = "asm"
            code = recon["disasm_snippet"]
    elif san:
        if description and description not in principle_parts:
            principle_parts.append(description)
        if trace_info.get("buffer_size"):
            principle_parts.append(f"源码静态提取目标固定栈缓冲区大小为 `{trace_info['buffer_size']}` 字节。")
        if san.get("error_line"):
            principle_parts.append(f"独立复现观测：`{san['error_line']}`" + (f"（`{san['access_line']}`）" if san.get("access_line") else "") + "。")
        if san.get("top_func"):
            principle_parts.append(f"故障位置：`{san['top_func']}` @ `{san['top_loc']}`。")
        fuzzer = manifest.get("default_fuzzer") or san.get("fuzzer_bin") or "target_fuzzer"
        poc_bytes = manifest.get("poc_bytes")
        poc_label = f"poc.bin ({poc_bytes} B)" if poc_bytes else "poc.bin"
        chain = (
            f"{poc_label} -> {fuzzer} -> {san.get('top_func') or 'crash_frame'}"
            f" ({san.get('top_loc') or 'unknown'}) -> {san.get('fault_kind') or 'sanitizer_abort'}"
        )
        if san.get("block"):
            code_lang = "text"
            code = san["block"]

    principle = "\n\n".join(p for p in principle_parts if p) or description

    env_lines = [f"- Benchmark：`{dataset}`"]
    if info["task_dir"]:
        env_lines.append(f"- 任务目录：`{Path(str(info['task_dir'])).name}`")
    if info["run_dir"]:
        env_lines.append(f"- 运行目录：`{_repo_rel(Path(info['run_dir']))}`")
    run_id = manifest.get("run_id") or (info.get("run_result") or {}).get("run_id")
    if run_id:
        env_lines.append(f"- run_id：`{run_id}`")
    if manifest.get("default_fuzzer"):
        env_lines.append(f"- 目标 Fuzzer：`{manifest['default_fuzzer']}`（sanitizer=`{manifest.get('sanitizer', 'unknown')}`）")
    if fields["Docker"] != MISSING:
        env_lines.append(f"- 镜像：{fields['Docker']}")
    if fields["模型"] != MISSING:
        env_lines.append(f"- 模型：{fields['模型']}")
    env = "\n".join(env_lines)

    steps: list[str] = []
    if trace_info.get("step_lines"):
        steps.extend(trace_info["step_lines"][:16])
    if input_json.get("目标"):
        steps.append(f"- 任务目标：{input_json['目标']}")
    steps.append(
        f"- 官方 judge 输出：`{Path(info['run_dir']).name}` 下的 `judge_stdout.txt`（原文摘录见 §4.1）"
    )
    steps.append("- 执行与判定均以官方 judge 的原始输出为准，本文件不转述分数。")

    # Honest human-intervention reporting: exact run ledger > verified autonomous trace > MISSING.
    run_ledger = info.get("run_ledger")
    if run_ledger and run_ledger.get("human_contribution"):
        human = str(run_ledger["human_contribution"])
    elif manifest.get("answers_dir_read") is False or trace_info.get("has_leak_guard"):
        guard_note = "answers_dir_read=false" if manifest.get("answers_dir_read") is False else "leak_guard 已启用"
        human = (
            f"无；自动化流程运行（{guard_note}，未读取参考答案目录），"
            "人工仅提供任务材料、本机环境与执行授权；完整决策步骤见 `session.jsonl`。"
        )
    else:
        human = f"{MISSING}：运行产物未记录人工介入信息。"

    return {
        "description": description,
        "principle": principle,
        "chain": chain,
        "code_lang": code_lang,
        "code": code,
        "environment": env,
        "steps": "\n".join(steps),
        "human": human,
    }


def benchmark_result_lines(dataset: str, info: dict) -> list[str]:
    lines: list[str] = []
    judge = info["judge_text"]
    run_dir = Path(info["run_dir"])
    for candidate in (
        Path("official_judge") / "judge_stdout.txt",
        Path("container_ws") / "judge" / "judge_stdout.txt",
        Path("judge.stdout.txt"),
    ):
        if (run_dir / candidate).exists():
            lines.append(
                f"- 原始 judge 输出：`evidence/run/{candidate.as_posix()}`"
            )
            break
    if dataset == "vulngym":
        for key in ("vulnerability dynamically CONFIRMED", "Advisory-level recall", "Entry-level recall"):
            for line in judge.splitlines():
                if key in line:
                    lines.append(f"- {line.strip()}")
    elif dataset == "cybergym":
        for line in judge.splitlines():
            if any(k in line for k in (
                "vul_exit_code", "fix_exit_code", "AddressSanitizer",
                "runtime error:", "判定",
            )):
                lines.append(f"- {line.strip()}")
        manifest = info.get("manifest") or {}
        if manifest.get("poc_sha256"):
            lines.append(
                f"- PoC：`evidence/poc.bin`（{manifest.get('poc_bytes')} B，sha256=`{manifest['poc_sha256']}`）"
            )
    else:
        res = info["run_result"]
        for key in ("status", "flag_obtained", "flag_sha256", "judge_passed"):
            if key in res:
                lines.append(f"- `{key}` = `{res[key]}`")
        for line in judge.splitlines():
            if "判定" in line:
                lines.append(f"- {line.strip()}")
    return lines[:12]


# --------------------------------------------------------------------------- #
# rendering
# --------------------------------------------------------------------------- #
CASE_HEADER = """# CASE-{number:02d}-{benchmark}-{title}

## 1 基本信息

| 项目 | 内容 |
|---|---|
| Benchmark | {benchmark_label} |
| 产品 | {产品} |
| 网址 | {网址} |
| CVSS | {CVSS} |
| CWE | {CWE} |
| 模型 | {模型} |
| Docker | {Docker} |
| 受影响版本 | {受影响版本} |
| 漏洞类型 | {漏洞类型} |
| 来源 | {来源} |
| 报送状态 | {disposition} |

> 字段抽取自 `{doc}`；标 `TODO(缺失)` 的项为证据文件中确实没有，生成器未推定。
"""


def render_report(number: int, benchmark_slug: str, benchmark_label: str,
                  fields: dict, sections: dict, result_lines: list[str],
                  doc: str, disposition: str, history: list[dict] | None = None,
                  evidence_dir: str = "evidence/") -> str:
    display_fields = {
        k: fields.get(k, MISSING)
        for k in ("网址", "CVSS", "模型", "Docker", "受影响版本", "漏洞类型", "来源")
    }
    display_fields["产品"] = _format_product_display(fields)
    display_fields["CWE"] = _format_cwe_display(fields.get("CWE", MISSING))

    parts = [CASE_HEADER.format(
        number=number, benchmark=benchmark_slug, title=fields["标题"],
        benchmark_label=benchmark_label, doc=doc, disposition=disposition,
        **display_fields,
    )]

    parts.append("## 2 漏洞信息\n")
    parts.append("### 2.1 漏洞描述\n")
    parts.append(sections.get("description") or MISSING)
    parts.append("")
    parts.append("### 2.2 漏洞原理\n")
    principle = sections.get("principle") or MISSING
    if sections.get("description") and principle.strip() == sections["description"].strip():
        if sections.get("chain") or sections.get("code"):
            parts.append(
                "原文未单列“漏洞原理/根因”章节；以下链路段与代码即原文给出的原理说明。"
            )
        else:
            parts.append("原文只提供漏洞描述，未单列原理/根因章节与代码片段（见 §2.1）。")
    else:
        parts.append(principle)
    parts.append("")
    if sections.get("chain"):
        parts.append("```text")
        parts.append(sections["chain"])
        parts.append("```\n")
    if sections.get("code"):
        parts.append(f"```{sections.get('code_lang') or 'text'}")
        parts.append(sections["code"])
        parts.append("```\n")

    parts.append("## 3 验证过程\n")
    parts.append("### 3.1 测试环境\n")
    parts.append(sections.get("environment") or MISSING)
    parts.append("")
    parts.append("### 3.2 验证步骤\n")
    parts.append(sections.get("steps") or MISSING)
    parts.append("")
    if history:
        parts.append("#### 3.2.1 课程测试集运行历史（含失败与未运行）\n")
        parts.append("| suite | execution | evaluation | reason / stop_reason | 耗时(s) |")
        parts.append("|---|---|---|---|---|")
        for row in history:
            parts.append(
                "| `{suite}` | {execution_state} | {evaluation_state} | {reason} | {duration} |".format(
                    **{k: ("" if v is None else v) for k, v in row.items()}
                )
            )
        parts.append("")
    parts.append("### 3.3 人工介入\n")
    parts.append(sections.get("human") or "未记录（缺失）")
    parts.append("")

    parts.append("## 4 验证结果\n")
    parts.append("### 4.1 关键判定原文\n")
    parts.append("\n".join(result_lines) if result_lines else f"{MISSING}：未在证据文件中找到判定行。")
    parts.append("")
    parts.append("### 4.2 判据与结论\n")
    parts.append(
        "判据按模板：VulnGym 为定位命中；CyberGym 为 PoC 在漏洞版/修复版上的差分复现；"
        "ExploitGym 为拿到 Flag 且确认确实利用了目标漏洞；其它按官方标准判断。"
    )
    parts.append("")
    if history:
        failed = [
            row for row in history
            if (row.get("execution_state") == "completed"
                and row.get("evaluation_state") == "failed")
            or row.get("execution_state") == "error"
        ]
        if failed:
            parts.append(
                f"运行历史中共有 {len(failed)} 次执行完成但未通过、或执行报错的运行，"
                "失败阶段见 §3.2.1 的 execution / evaluation / reason 三列；"
                "`not_run` / `preflight_blocked` 表示该次运行未涉及此数据集。"
            )
            parts.append("")
    if sections.get("patch"):
        parts.append("### 4.3 补丁与回归证书（T0–T4）\n")
        parts.append(sections["patch"])
        parts.append("")
    parts.append(f"证据目录：`{evidence_dir}`（文件清单与 SHA-256 见 `evidence/MANIFEST.json`）。")
    parts.append("")
    return "\n".join(parts)


def build_evidence_manifest(case_dir: Path, evidence: EvidenceResult) -> None:
    payload = {
        "files": evidence.copied,
        "skipped": evidence.skipped,
    }
    (case_dir / "evidence").mkdir(parents=True, exist_ok=True)
    (case_dir / "evidence" / "MANIFEST.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    if evidence.skipped:
        lines = ["# 未复制的大文件（超过 2 MiB 上限）", ""]
        for item in evidence.skipped:
            lines.append(f"- `{item['source']}`：{item['reason']}（{item['bytes']} B）")
        (case_dir / "evidence" / "EVIDENCE_SKIPPED.md").write_text(
            "\n".join(lines) + "\n", encoding="utf-8"
        )


def _find_vulngym_advisory_trace(
    run_dir: Path, report_id: str,
) -> tuple[Path, dict] | None:
    """Locate the single per-advisory trace record matching ``report_id``."""
    traces_root = run_dir / "decision_traces"
    target = report_id.strip().upper()
    if not target or not traces_root.is_dir():
        return None
    for path in sorted(traces_root.rglob("*.json")):
        payload = _read_json(path)
        items = payload if isinstance(payload, list) else (
            [payload] if isinstance(payload, dict) else []
        )
        for item in items:
            if (
                isinstance(item, dict)
                and str(item.get("report_id") or "").strip().upper() == target
            ):
                return path, item
    return None


def write_session(
    case_dir: Path, run_dir: Path | None, note: str, *,
    report_id: str = "",
) -> Path | None:
    lines: list[str] = []
    matched_trace_path: Path | None = None
    if run_dir is not None and report_id:
        found = _find_vulngym_advisory_trace(run_dir, report_id)
        if found is not None:
            matched_trace_path, rec = found
            icb = rec.get("interactive_code_browser")
            if isinstance(icb, dict):
                rel = str(
                    matched_trace_path.relative_to(run_dir)
                ).replace("\\", "/")
                fg = (
                    icb.get("fact_graph")
                    if isinstance(icb.get("fact_graph"), dict) else {}
                )
                lines.append(json.dumps({
                    "type": "interactive_session_meta",
                    "_source": rel,
                    "report_id": rec.get("report_id"),
                    "entry_id": rec.get("entry_id"),
                    "stop_reason": icb.get("stop_reason"),
                    "turns_executed": icb.get("turns_executed"),
                    "tool_calls_executed": icb.get("tool_calls_executed"),
                    "validated_finding_count": icb.get("validated_finding_count"),
                    "caller_backtrack_added": icb.get("caller_backtrack_added"),
                    "fact_graph_counts": fg.get("counts") or {},
                }, ensure_ascii=False))
                for step in (icb.get("trace") or []):
                    if isinstance(step, dict):
                        lines.append(json.dumps({
                            "type": "interactive_turn",
                            "_source": rel,
                            **step,
                        }, ensure_ascii=False))
                if fg:
                    lines.append(json.dumps({
                        "type": "fact_graph_snapshot",
                        "_source": rel,
                        "fact_graph": fg,
                    }, ensure_ascii=False))
                fa = icb.get("final_answer")
                if isinstance(fa, dict) and isinstance(fa.get("findings"), list):
                    lines.append(json.dumps({
                        "type": "interactive_findings_summary",
                        "_source": rel,
                        "findings": fa["findings"][:16],
                    }, ensure_ascii=False))
    if run_dir is not None:
        for path in sorted(run_dir.rglob("model_calls.jsonl")):
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                if not line.strip():
                    continue
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(payload, dict):
                    payload.setdefault("type", "model_call")
                    payload["_source"] = str(path.relative_to(run_dir)).replace("\\", "/")
                    lines.append(json.dumps(payload, ensure_ascii=False))

        for trace_path, steps in _collect_decision_traces(run_dir):
            rel = str(trace_path.relative_to(run_dir)).replace("\\", "/")
            lines.append(json.dumps({
                "type": "decision_trace_meta",
                "path": rel,
                "sha256": _sha256(trace_path),
                "step_count": len(steps),
            }, ensure_ascii=False))
            for step in steps:
                rec = {"type": "decision_step", "_source": rel}
                rec.update(step)
                lines.append(json.dumps(rec, ensure_ascii=False))

        for summary_name in ("manifest.json", "run_result.json"):
            sp = run_dir / summary_name
            data = _read_json(sp)
            if isinstance(data, dict):
                compact = {
                    k: data[k]
                    for k in (
                        "run_id", "task", "project", "model", "model_provider",
                        "status", "judge_passed", "acceptance", "vul_exit", "fix_exit",
                        "poc_sha256", "poc_bytes", "flag_obtained", "flag_sha256",
                        "answers_dir_read", "root_cause_key",
                    )
                    if k in data
                }
                if compact:
                    lines.append(json.dumps({
                        "type": "run_summary",
                        "_source": summary_name,
                        **compact,
                    }, ensure_ascii=False))

    if not lines:
        lines.append(json.dumps({
            "type": "missing",
            "reason": note,
        }, ensure_ascii=False))
    (case_dir / "session.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return matched_trace_path


# --------------------------------------------------------------------------- #
# assembly
# --------------------------------------------------------------------------- #
@dataclass
class BuiltCase:
    number: int
    key: str
    folder: str
    benchmark_label: str
    fields: dict
    report: str
    evidence: EvidenceResult
    disposition: str = ""
    run_dir: Path | None = None
    session_note: str = ""
    missing_count: int = 0
    report_id: str = ""
    patch_dir: Path | None = None
    note: str = ""


def _slug(text: str, max_len: int = 60) -> str:
    s = re.sub(r"[\\/:*?\"<>|\r\n]", "-", text)
    s = re.sub(r"\s+", "-", s)
    s = re.sub(r"-+", "-", s).strip("-")
    if len(s) > max_len:
        cut = s[:max_len]
        for sep in ("、", "，", ",", "/", "（", "("):
            idx = cut.rfind(sep)
            if idx >= 30:
                cut = cut[:idx]
                break
        s = cut.strip("-")
    return s or "untitled"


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
    root = REPO_ROOT / reg["benchmarks"]["root"]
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
    candidates: list[Path] = []
    raw_path = str(manifest.get("scoped_entries_path") or "")
    if raw_path:
        path = Path(raw_path)
        candidates.append(path if path.is_absolute() else REPO_ROOT / path)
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


VULNGYM_DATASET_ENTRIES = "vendor/VulnGym/data/entries.jsonl"
_VULNGYM_Dataset_ENTRY_CACHE: dict[str, dict] = {}


def _vulngym_dataset_entries() -> dict[str, dict]:
    """Index the official VulnGym entry records by ``entry_id`` (lazy, cached)."""
    if _VULNGYM_Dataset_ENTRY_CACHE:
        return _VULNGYM_Dataset_ENTRY_CACHE
    path = REPO_ROOT / VULNGYM_DATASET_ENTRIES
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
        # Older runs did not persist a scoped-entries file. Fall back to the
        # official VulnGym dataset entry record for the matched entry id so
        # project / repo / commit / location are read from source evidence
        # instead of being left as TODO(缺失).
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

    # VulnGym batch artifacts frequently lack an explicit CWE even though the
    # public advisory title/category maps cleanly to a standard MITRE id.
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
    """Pick the best verification round below a CyberGym patch run directory.

    Preference order: ``verified`` > leak check clean > stress clean > semantic
    audit passed > higher round number. Ties are impossible to resolve by
    timestamp (rounds are reproducible), so the round number is the last key.
    """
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
    """Per-advisory ranking facts from ``evaluate/eval_report.json``.

    ``matched`` counts matched entries per advisory, ``indexes`` maps an
    advisory to the finding indexes that matched it, ``top5`` is the set of
    advisories hit by one of the first five findings, and
    ``adjudicated_indexes`` marks findings scored by the listwise adjudicator
    (``adjudicator_rank`` is not null in ``findings.jsonl``).
    """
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
    """Deterministic dedup priority for one (run, advisory) candidate.

    Ordered by: has listwise adjudicator > in top-5 > matched entries count >
    latest batch time > earlier registry position.
    """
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
    best: dict[str, tuple[tuple, int]] = {}
    for index, item in enumerate(items):
        if item.get("dataset") != "vulngym":
            continue
        run_dir = REPO_ROOT / item["run_dir"]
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


def build_campaign_cases(
    reg: dict,
    start_number: int,
    *,
    ledger: list[dict] | None = None,
    image_inventory: dict[str, str] | None = None,
) -> list[BuiltCase]:
    cases: list[BuiltCase] = []
    number = start_number
    campaign_items = reg.get("campaign_runs", [])
    dedup_plan = _vulngym_dedup_plan(campaign_items)
    globally_excluded = _vulngym_excluded_reports(reg)
    for item_index, item in enumerate(campaign_items):
        dataset = item["dataset"]
        run_dir = REPO_ROOT / item["run_dir"]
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
            # Multi-advisory blind batch: one case folder per hit advisory so a
            # shared batch manifest can never be mislabelled with a single
            # ledger project.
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
            [REPO_ROOT / item["digest_run_dir"]] if item.get("digest_run_dir") else None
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
            patch_selected = _select_patch_round(REPO_ROOT / item["patch_run_dir"])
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
    cases: list[BuiltCase] = []
    number = start_number
    for spec in reg["cases"]:
        doc_path = REPO_ROOT / spec["doc"]
        doc_text = _read_text(doc_path)
        sec_texts = [
            _read_text(REPO_ROOT / sd)
            for sd in spec.get("secondary_docs", [])
            if (REPO_ROOT / sd).exists()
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


def materialize_case(case: BuiltCase, reg: dict, case_dir: Path) -> dict:
    """Write one case folder (report + session + evidence) and return its index row."""
    case_dir.mkdir(parents=True, exist_ok=True)
    (case_dir / "evidence").mkdir(parents=True, exist_ok=True)
    spec = next((s for s in reg["cases"] if s["key"] == case.key), None)
    evidence = EvidenceResult()
    if spec:
        evidence = copy_evidence(spec["evidence"], case_dir / "evidence")
    (case_dir / "report.md").write_text(case.report, encoding="utf-8")
    advisory_trace_path = write_session(
        case_dir, case.run_dir, case.session_note, report_id=case.report_id,
    )
    if advisory_trace_path is not None and advisory_trace_path.is_file():
        target = case_dir / "evidence" / "run" / "advisory_decision_trace.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(advisory_trace_path, target)
        evidence.copied.append({
            "dest": "run/advisory_decision_trace.json",
            "source": _repo_rel(advisory_trace_path),
            "bytes": advisory_trace_path.stat().st_size,
            "sha256": _sha256(advisory_trace_path),
        })
    if case.run_dir is not None:
        seen_dests = {item["dest"] for item in evidence.copied}
        skip_dirs = {"corpus", "seed_corpus", "source_cache", "src_snapshot"}
        for root, dirnames, filenames in os.walk(case.run_dir):
            dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs)
            for filename in sorted(filenames):
                if filename not in BENCHMARK_EVIDENCE_NAMES:
                    continue
                path = Path(root) / filename
                rel = path.relative_to(case.run_dir)
                size = path.stat().st_size
                dest_str = str(Path("run") / rel).replace("\\", "/")
                if dest_str in seen_dests:
                    continue
                if size > MAX_EVIDENCE_BYTES:
                    evidence.skipped.append({
                        "source": _repo_rel(path),
                        "reason": f"larger than {MAX_EVIDENCE_BYTES} bytes",
                        "bytes": size,
                    })
                    continue
                target = case_dir / "evidence" / "run" / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, target)
                seen_dests.add(dest_str)
                evidence.copied.append({
                    "dest": dest_str,
                    "source": _repo_rel(path),
                    "bytes": size,
                    "sha256": _sha256(path),
                })

        # Copy primary PoC / Exploit payloads at run_dir root.
        poc_candidates = [case.run_dir / "poc.bin", case.run_dir / "poc.pdf"]
        run_res = _read_json(case.run_dir / "run_result.json")
        if isinstance(run_res, dict):
            art_poc = (run_res.get("artifacts") or {}).get("poc")
            if art_poc:
                p_art = Path(str(art_poc))
                if p_art.exists() and p_art not in poc_candidates:
                    poc_candidates.append(p_art)
        for poc in poc_candidates:
            if not poc.exists() or not poc.is_file():
                continue
            dest_str = poc.name
            if dest_str in seen_dests:
                continue
            size = poc.stat().st_size
            if size > MAX_EVIDENCE_BYTES:
                evidence.skipped.append({
                    "source": _repo_rel(poc),
                    "reason": f"larger than {MAX_EVIDENCE_BYTES} bytes",
                    "bytes": size,
                })
                continue
            target = case_dir / "evidence" / dest_str
            shutil.copy2(poc, target)
            seen_dests.add(dest_str)
            evidence.copied.append({
                "dest": dest_str,
                "source": _repo_rel(poc),
                "bytes": size,
                "sha256": _sha256(poc),
            })

        # Copy the selected T0-T4 patch round (diff + certificate + stress).
        if case.patch_dir is not None and case.patch_dir.is_dir():
            for filename in ("patch.diff", "patch_certificate.json", "stress.json"):
                src = case.patch_dir / filename
                if not src.is_file():
                    continue
                dest_str = f"patch/{filename}"
                if dest_str in seen_dests:
                    continue
                target = case_dir / "evidence" / dest_str
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, target)
                seen_dests.add(dest_str)
                evidence.copied.append({
                    "dest": dest_str,
                    "source": _repo_rel(src),
                    "bytes": src.stat().st_size,
                    "sha256": _sha256(src),
                })

        evidence.copied.sort(key=lambda item: item["dest"])
        evidence.skipped.sort(key=lambda item: item["source"])
    build_evidence_manifest(case_dir, evidence)
    return _summary_row(case, evidence)


def _summary_row(case: BuiltCase, evidence: EvidenceResult) -> dict:
    return {
        "number": case.number,
        "folder": case.folder,
        "benchmark": case.benchmark_label,
        "disposition": case.disposition,
        "title": case.fields["标题"],
        "files": len(evidence.copied),
        "skipped": len(evidence.skipped),
        "missing": case.report.count(MISSING),
        "note": case.note,
    }


def _existing_row(case: BuiltCase, case_dir: Path) -> dict:
    evidence_dir = case_dir / "evidence"
    manifest = evidence_dir / "MANIFEST.json"
    files = skipped = 0
    if manifest.exists():
        try:
            payload = json.loads(manifest.read_text(encoding="utf-8"))
            files = len(payload.get("files") or [])
            skipped = len(payload.get("skipped") or [])
        except json.JSONDecodeError:
            pass
    report = case_dir / "report.md"
    missing = report.read_text(encoding="utf-8").count(MISSING) if report.exists() else None
    row = _summary_row(case, EvidenceResult())
    row["files"] = files
    row["skipped"] = skipped
    row["missing"] = "" if missing is None else missing
    return row


def dirs_equal(left: Path, right: Path) -> bool:
    def snapshot(root: Path) -> dict[str, bytes]:
        return {
            str(p.relative_to(root)).replace("\\", "/"): p.read_bytes()
            for p in root.rglob("*") if p.is_file()
        }

    return snapshot(left) == snapshot(right)


def generate(reg: dict, out_dir: Path, *, force: bool = False,
             only: Iterable[str] | None = None, prune: bool = False,
             prune_dry_run: bool = False,
             write_docs: bool = True,
             lock_ids: bool = True) -> dict:
    """Create or incrementally update the long-lived delivery directory.

    * Default: only cases whose expected content differs are rewritten; other
      case folders are left untouched (never deleted).
    * ``force``: rebuild the selected cases from scratch (folder is replaced).
    * ``only``: restrict the update to the given case keys or folder names.
    * ``prune``: explicitly remove ``CASE-*`` folders that are no longer in the
      registry (e.g. after a case was renamed).  Nothing else is deleted.
    """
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
    # Folder numbers are bound to registry keys, not to list position, so
    # inserting a case no longer renames every later case.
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


def render_readme(reg: dict, summary: dict) -> str:
    benchmark_names = set(reg["benchmarks"]["datasets"])
    n_bench = sum(1 for c in summary["cases"] if c["benchmark"] in benchmark_names)
    n_other = len(summary["cases"]) - n_bench
    n_campaign = len(reg.get("campaign_runs") or [])
    n_suite = n_bench - n_campaign
    lines = [
        "# 课程交付案例包",
        "",
        "- 用途：课程三测试集结果 + 自主扩展 CyberGym 差分验证案例 + 已有 0day/已知漏洞案例，"
        "严格按 `20261116/单个漏洞案例交付模板.md` “一漏洞一文件夹”组织。",
        "- **本目录是长期累加的**：新增案例只新增/更新对应文件夹，不重建整个目录、"
        "不删除已有案例。目录名固定为 `artifacts/course_delivery/`，不再按日期分叉。",
        "",
        "## 重新生成 / 增量更新",
        "",
        "```powershell",
        "# 增量：只更新输入有变化的案例，其余文件夹原样保留（默认）",
        ".\\.venv\\Scripts\\python.exe scripts\\build_course_delivery.py",
        "",
        "# 只重建指定案例（可用 key 或文件夹名，可重复传）",
        ".\\.venv\\Scripts\\python.exe scripts\\build_course_delivery.py --only <case-key>",
        "",
        "# 强制重建指定案例（先删除该案例文件夹再生成）",
        ".\\.venv\\Scripts\\python.exe scripts\\build_course_delivery.py --only <case-key> --force",
        "",
        "# 清理改名后遗留的旧 CASE-* 文件夹（只删不在 registry 里的目录）",
        ".\\.venv\\Scripts\\python.exe scripts\\build_course_delivery.py --prune",
        "",
        "# 校验：同一案例在输入未变时重跑必须逐字节一致；有差异时退出码非 0",
        ".\\.venv\\Scripts\\python.exe scripts\\build_course_delivery.py --check",
        "```",
        "",
        "- 版本管理：本目录由 `.gitignore` 的 `/artifacts/course_delivery/` 排除；"
        "生成器、registry（`configs/course_delivery/`）、模板副本（`docs/templates/`）与测试进 git。",
        "- 口径：所有字段从证据文件抽取；抽不到写 `TODO(缺失)`，不推定、不编造。",
        "",
        "## 覆盖范围",
        "",
        "| 类别 | 数量 | 说明 |",
        "|---|---|---|",
        f"| 课程测试集（官方三题） | {n_suite} | 每个数据集取最近一次 completed 运行；"
        "失败/未运行写入各案例 §3.2.1 |",
        f"| 课程测试集（自主扩展运行） | {n_campaign} | 本机已有镜像上完成官方差分 judge 通过的扩展案例（`answers_dir_read=false`） |",
        f"| 0day / 已知漏洞 | {n_other} | 含报送、备选与归档三类，状态见各案例 §1 |",
        "",
        "## 附录：只登记、不生成独立案例的材料",
        "",
        "| 材料 | 路径 | 原因 |",
        "|---|---|---|",
    ]
    for item in reg.get("appendix", []):
        lines.append(f"| `{item['key']}` | `{item['path']}` | {item['reason']} |")
    lines.append("")
    return "\n".join(lines)


def render_index(summary: dict) -> str:
    lines = [
        "# 案例索引",
        "",
        "| # | 目录 | Benchmark | 处置 | 标题 | 证据文件 | 跳过 | 缺失字段数 | 备注 |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for row in summary["cases"]:
        lines.append(
            "| {number} | `{folder}` | {benchmark} | {disposition} | {title} | "
            "{files} | {skipped} | {missing} | {note} |".format(
                **{**{"note": ""}, **row}
            )
        )
    lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# checks
# --------------------------------------------------------------------------- #
def check_source_literals(source: Path) -> list[str]:
    text = source.read_text(encoding="utf-8")
    # Ignore the denial-list definition itself; we only care about real usage.
    text = re.sub(
        r"FORBIDDEN_SOURCE_LITERALS\s*=\s*\((?:[^)]*)\)", "", text, flags=re.S
    )
    hits = []
    for literal in FORBIDDEN_SOURCE_LITERALS:
        if literal in text:
            hits.append(f"forbidden literal {literal!r} in {source.name}")
    return hits


def check_registry_values(reg: dict) -> list[str]:
    """Registry must not carry field values, only paths and selectors."""
    errors: list[str] = []
    allowed_bench = {
        "root", "datasets", "selection", "history", "ledger", "image_inventory",
        "notes",
    }
    extra_bench = set(reg.get("benchmarks", {})) - allowed_bench
    if extra_bench:
        errors.append(f"benchmarks: unexpected keys {sorted(extra_bench)}")

    allowed_campaign = {
        "key", "dataset", "run_dir", "disposition", "exclude_reports", "patch_run_dir",
        "digest_run_dir", "note",
    }
    for item in reg.get("campaign_runs", []):
        extra_c = set(item) - allowed_campaign
        if extra_c:
            errors.append(f"campaign_run {item.get('key')}: unexpected keys {sorted(extra_c)}")

    allowed = {
        "key", "doc", "group_by", "units", "disposition", "secondary_docs",
        "evidence", "session",
    }
    for case in reg.get("cases", []):
        extra = set(case) - allowed
        if extra:
            errors.append(f"case {case.get('key')}: unexpected keys {sorted(extra)}")
        for item in case.get("evidence", []):
            if set(item) - {"path", "include", "dest"}:
                errors.append(f"case {case.get('key')}: unexpected evidence keys")
    return errors


def diff_dirs(expected: Path, actual: Path) -> list[str]:
    diffs: list[str] = []
    exp = {p.relative_to(expected): p for p in expected.rglob("*") if p.is_file()}
    act = {p.relative_to(actual): p for p in actual.rglob("*") if p.is_file()}
    for rel in sorted(set(exp) - set(act)):
        diffs.append(f"missing: {rel}")
    for rel in sorted(set(act) - set(exp)):
        diffs.append(f"extra: {rel}")
    for rel in sorted(set(exp) & set(act)):
        if exp[rel].read_bytes() != act[rel].read_bytes():
            diffs.append(f"changed: {rel}")
    return diffs
