"""Shared constants, dataclasses, and path/file helpers for course delivery."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import sys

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

STABLE_ID_SCHEMA = "course-delivery-stable-ids/1"
STABLE_IDS_PATH = "configs/course_delivery/stable_ids.json"
VULNGYM_DATASET_ENTRIES = "vendor/VulnGym/data/entries.jsonl"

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


@dataclass
class EvidenceResult:
    copied: list[dict] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)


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


def get_repo_root() -> Path:
    """Resolve current repository root (honors ``course_delivery.REPO_ROOT`` patches)."""
    facade = sys.modules.get("vulnagent.delivery.course_delivery")
    if facade is not None:
        candidate = getattr(facade, "REPO_ROOT", None)
        if isinstance(candidate, Path):
            return candidate
    return REPO_ROOT


def _repo_rel(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(get_repo_root().resolve())).replace("\\", "/")
    except ValueError:
        return str(path).replace("\\", "/")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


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
