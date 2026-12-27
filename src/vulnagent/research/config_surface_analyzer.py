"""Deterministic trust-boundary and configuration audit surface.

Covers the non-injection / non-route defect families seen in VulnGym: GitHub
Actions expression injection, insecure defaults (``CWE-1188``), recursive
property merge / prototype pollution (``CWE-915``) and template/expression
sandbox misconfiguration.  All checks are bounded regular-expression scans
over a repository snapshot and emit auditable ``ConfigPacket`` records.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
from typing import Any, Iterable

__all__ = [
    "ConfigPacket",
    "ConfigSurfaceAnalyzer",
    "ConfigSurfaceReport",
    "analyze_config_surface",
]

_MAX_FILE_BYTES = 1024 * 1024
_MAX_FILES = 1500
_MAX_TOTAL_BYTES = 8 * 1024 * 1024
_MAX_LINE_CHARS = 2000
_MAX_PACKETS = 300
_SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
    "dist", "build", "vendor", "third_party", "_external", "artifacts",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", "coverage", "site-packages",
}
_CODE_SUFFIXES = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rb",
    ".java", ".kt", ".php", ".cs", ".c", ".cc", ".cpp", ".h", ".hpp",
    ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".env", ".sh",
    ".bash", ".ps1",
}
_TEXT_SUFFIXES = _CODE_SUFFIXES | {".json", ".md", ""}
_WORKFLOW_SUFFIXES = {".yml", ".yaml"}

_WORKFLOW_UNTRUSTED_EXPR = re.compile(
    r"\$\{\{[^}\n]*\b(?:"
    r"github\.event\.(?:issue|pull_request|pull_request_target|comment|review|"
    r"discussion|workflow_run)\.(?:title|body|head\.ref|head\.sha|"
    r"pull_request\.head\.ref|pull_request\.head\.sha)|"
    r"github\.head_ref|head_ref|"
    r"github\.event\.inputs|inputs\.[A-Za-z0-9_-]+"
    r")\b[^}\n]*\}\}",
    re.IGNORECASE,
)
_WORKFLOW_SINK_LINE = re.compile(
    r"^\s*(?:-\s*)?(?:run|script|command|cmd)\s*:|^\s*-\s*run\s*:",
    re.IGNORECASE,
)
_WORKFLOW_USES_LINE = re.compile(
    r"^\s*(?:-\s*)?uses\s*:\s*['\"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([A-Za-z0-9_.-]+)['\"]?",
    re.IGNORECASE,
)
_QUERY_ACTION_REF_RE = re.compile(
    r"([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)@([0-9a-fA-F]{7,40}|v?\d+(?:\.\d+)*|[A-Za-z0-9_.-]{2,32})"
)
_SHA40_RE = re.compile(r"\b([0-9a-fA-F]{40})\b")

_INSECURE_DEFAULT_RULES: tuple[tuple[str, re.Pattern[str], str, float], ...] = (
    (
        "debug_enabled",
        re.compile(r"\bDEBUG\s*[:=]\s*True\b|\bdebug\s*:\s*true\b", re.IGNORECASE),
        "CWE-1188",
        1.0,
    ),
    (
        "cors_wildcard",
        re.compile(
            r"CORS_ALLOW_ALL_ORIGINS\s*[:=]\s*True|"
            r"(?:CORS_?ORIGINS|ALLOW_?ORIGINS|allow_origins|allowed_origins)\s*[:=]\s*"
            r"\[\s*['\"]\*['\"]\s*\]|"
            r"Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]\*['\"]|"
            r"cors\(\s*\{[^}]*origin\s*:\s*['\"]\*['\"]",
            re.IGNORECASE,
        ),
        "CWE-1188",
        3.0,
    ),
    (
        "tls_verification_disabled",
        re.compile(
            r"\bverify\s*=\s*False\b|\brejectUnauthorized\s*:\s*false\b|"
            r"\bssl_verify\s*=\s*False\b|\bInsecureSkipVerify\s*:\s*true\b|"
            r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0",
            re.IGNORECASE,
        ),
        "CWE-295",
        3.0,
    ),
    (
        "auth_default_allow",
        re.compile(
            r"\b(?:require_auth|auth_required|authentication_required|login_required)\s*"
            r"[:=]\s*False\b|\b(?:allow_anonymous|default_allow|allow_all)\s*[:=]\s*True\b",
            re.IGNORECASE,
        ),
        "CWE-1188",
        3.5,
    ),
    (
        "empty_secret_default",
        re.compile(
            r"\b(?:SECRET_KEY|JWT_SECRET|API_KEY|PASSWORD|AUTH_TOKEN)\s*[:=]\s*"
            r"['\"]\s*['\"]",
            re.IGNORECASE,
        ),
        "CWE-1188",
        3.5,
    ),
    (
        "weak_default_secret",
        re.compile(
            r"\b(?:SECRET_KEY|JWT_SECRET|API_KEY|PASSWORD|AUTH_TOKEN)\s*[:=]\s*"
            r"['\"](?:secret|changeme|password|123456|admin|dev|development|test)['\"]",
            re.IGNORECASE,
        ),
        "CWE-1188",
        3.0,
    ),
)

_MERGE_RULES: tuple[tuple[str, re.Pattern[str], str, float], ...] = (
    (
        "prototype_merge_call",
        re.compile(
            r"(?:Object\.assign|\.merge|deepMerge|deepAssign|mergeDeep|merge)\s*\("
            r"[^\n)]*(?:req\.body|request\.body|ctx\.request\.body|"
            r"req\.query|request\.query|user_?input|body|payload|params|input)"
            r"[^\n)]*\)",
            re.IGNORECASE,
        ),
        "CWE-915",
        3.0,
    ),
    (
        "proto_key_copy",
        re.compile(
            r"for\s*\(\s*(?:const|let|var)\s+\w+\s+in\s+"
            r"(?:req\.body|request\.body|user_?input|payload|body)\b",
            re.IGNORECASE,
        ),
        "CWE-915",
        2.5,
    ),
)

_TEMPLATE_RULES: tuple[tuple[str, re.Pattern[str], str, float], ...] = (
    (
        "autoescape_disabled",
        re.compile(r"\bautoescape\s*[:=]\s*False\b", re.IGNORECASE),
        "CWE-1336",
        3.0,
    ),
    (
        "dynamic_expression_eval",
        re.compile(
            r"\b(?:eval|new\s+Function|vm\.runInNewContext|vm\.runInThisContext)\s*\("
            r"[^\n)]*(?:req\.|request\.|user_?input|body|payload|input)",
            re.IGNORECASE,
        ),
        "CWE-95",
        3.5,
    ),
    (
        "user_template_render",
        re.compile(
            r"\brender_template_string\s*\([^\n)]*(?:request\.|input|args|"
            r"form|payload|body)",
            re.IGNORECASE,
        ),
        "CWE-1336",
        3.5,
    ),
)

_COMMENT_PREFIXES = ("#", "//", "/*", "*")

# Cheap lowercase substring prefilters applied before the regex rule packs.
# Most production code lines contain none of these tokens, avoiding millions
# of regex searches on large repositories.
_RULE_PACK_KEYWORDS: dict[str, tuple[str, ...]] = {
    "insecure_default": (
        "debug", "cors", "origin", "verify", "rejectunauthorized",
        "ssl_verify", "skipverify", "tls_reject", "require_auth",
        "auth_required", "authentication_required", "login_required",
        "allow_anonymous", "default_allow", "allow_all", "secret",
        "api_key", "password", "auth_token",
    ),
    "prototype_merge": (
        "object.assign", "merge", "extend", "req.body", "request.body",
        "ctx.request.body", "req.query", "request.query", "user_input",
        "userinput", "payload", "params", "for (", "for(",
    ),
    "template_sandbox": (
        "autoescape", "eval", "function", "vm.", "runinnewcontext",
        "runinthiscontext", "render_template_string",
    ),
}


@dataclass(frozen=True, slots=True)
class ConfigPacket:
    """One deterministic configuration/trust-boundary finding."""

    packet_id: str
    kind: str
    rule: str
    title: str
    file: str
    line: int
    cwe_guess: str
    score: float
    evidence: str
    reason: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "packet_id": self.packet_id,
            "kind": self.kind,
            "rule": self.rule,
            "title": self.title,
            "file": self.file,
            "line": self.line,
            "cwe_guess": self.cwe_guess,
            "score": self.score,
            "evidence": self.evidence,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class ConfigSurfaceReport:
    root: str
    packets: tuple[ConfigPacket, ...] = ()
    scanned_files: int = 0
    workflow_files: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "packet_count": len(self.packets),
            "scanned_files": self.scanned_files,
            "workflow_files": self.workflow_files,
            "packets": [packet.as_dict() for packet in self.packets],
        }


def _packet_id(kind: str, rule: str, rel: str, line: int, evidence: str) -> str:
    seed = f"{kind}|{rule}|{rel}|{line}|{evidence}".encode("utf-8")
    return "config-" + hashlib.sha256(seed).hexdigest()[:16]


def _iter_repo_files(root: Path) -> list[Path]:
    # Same production-path admission and single walker as MultiLangProgramGraph,
    # with CI workflow YAML explicitly admitted under ``.github/workflows``.
    from vulnagent.research.program_graph import iter_production_files

    paths = iter_production_files(
        root,
        suffixes=_CODE_SUFFIXES,
        max_files=_MAX_FILES,
        max_file_bytes=_MAX_FILE_BYTES,
        allow_ci=True,
    )
    return [path for _rel, path in paths]


def _read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def _evidence(lines: list[str], index: int, radius: int = 2) -> str:
    start = max(0, index - radius)
    end = min(len(lines), index + radius + 1)
    return "\n".join(lines[start:end])[:1400]


class ConfigSurfaceAnalyzer:
    """Scan CI workflows, defaults, merge logic and template sandboxes."""

    def __init__(self, root: str | Path, *, query_text: str = "") -> None:
        self.root = Path(root).resolve()
        self.query_text = str(query_text or "")

    def _query_action_hints(self) -> tuple[set[str], set[str], bool]:
        """Extract referenced GitHub Action names, commit SHAs, and supply-chain intent."""
        q = self.query_text
        if not q:
            return set(), set(), False
        qlow = q.lower()
        action_names: set[str] = set()
        refs: set[str] = set()
        for m in _QUERY_ACTION_REF_RE.finditer(q):
            act = m.group(1).lower()
            ref = m.group(2).lower()
            action_names.add(act)
            if "/" in act:
                action_names.add(act.rsplit("/", 1)[-1])
            refs.add(ref)
        for sm in _SHA40_RE.finditer(q):
            refs.add(sm.group(1).lower())
        supply_intent = any(
            kw in qlow
            for kw in ("supply chain", "supply-chain", "供应链", "action.yml", "workflow", "github actions", "恶意代码")
        )
        return action_names, refs, supply_intent

    def _workflow_packets(self, path: Path) -> list[ConfigPacket]:
        lines = _read_lines(path)
        rel = path.relative_to(self.root).as_posix()
        packets: list[ConfigPacket] = []
        in_run_block = False
        run_indent = 0
        q_actions, q_refs, supply_intent = self._query_action_hints()
        is_release_wf = any(
            tok in rel.lower() for tok in ("release", "publish", "deploy", "build", "dist")
        )
        for index, line in enumerate(lines):
            if len(line) > _MAX_LINE_CHARS:
                continue
            stripped = line.strip()
            indent = len(line) - len(line.lstrip(" "))
            if _WORKFLOW_SINK_LINE.match(line):
                in_run_block = True
                run_indent = indent
            elif in_run_block and stripped and indent <= run_indent and not stripped.startswith("-"):
                in_run_block = False
            um = _WORKFLOW_USES_LINE.match(line)
            if um and (q_actions or q_refs or supply_intent):
                act_full = um.group(1).lower()
                act_leaf = act_full.rsplit("/", 1)[-1]
                ref = um.group(2).lower()
                act_hit = act_full in q_actions or act_leaf in q_actions
                ref_hit = ref in q_refs
                unpinned_tag = not bool(re.fullmatch(r"[0-9a-f]{40}", ref))
                sc = 0.0
                if act_hit and ref_hit:
                    sc = 9.5 + (0.5 if is_release_wf else 0.0)
                elif ref_hit:
                    sc = 9.0 + (0.5 if is_release_wf else 0.0)
                elif act_hit:
                    sc = 7.0 + (0.8 if is_release_wf else 0.0) + (0.4 if unpinned_tag else 0.0)
                elif supply_intent and unpinned_tag and is_release_wf:
                    sc = 4.2
                if sc > 0:
                    evidence = _evidence(lines, index)
                    rule = "workflow_supply_chain_action"
                    packets.append(ConfigPacket(
                        packet_id=_packet_id("ci_workflow", rule, rel, index + 1, evidence),
                        kind="ci_workflow",
                        rule=rule,
                        title="Third-party GitHub Action supply-chain reference",
                        file=rel,
                        line=index + 1,
                        cwe_guess="CWE-829",
                        score=round(sc, 2),
                        evidence=evidence,
                        reason=f"workflow invokes external action {um.group(1)}@{um.group(2)}",
                    ))
            if "${{" not in line:
                continue
            if not (_WORKFLOW_SINK_LINE.match(line) or in_run_block):
                continue
            match = _WORKFLOW_UNTRUSTED_EXPR.search(line)
            if match is None:
                continue
            evidence = _evidence(lines, index)
            rule = "workflow_expression_injection"
            packets.append(ConfigPacket(
                packet_id=_packet_id("ci_workflow", rule, rel, index + 1, evidence),
                kind="ci_workflow",
                rule=rule,
                title="Untrusted GitHub context interpolated into run script",
                file=rel,
                line=index + 1,
                cwe_guess="CWE-78",
                score=5.0,
                evidence=evidence,
                reason=(
                    "untrusted expression "
                    f"{match.group(0)} is evaluated directly in a workflow run script"
                ),
            ))
        return packets

    def _line_rule_packets(
        self,
        path: Path,
        *,
        kind: str,
        rules: Iterable[tuple[str, re.Pattern[str], str, float]],
        title: str,
        lines: list[str] | None = None,
    ) -> list[ConfigPacket]:
        rel = path.relative_to(self.root).as_posix()
        if path.suffix.lower() not in _CODE_SUFFIXES or path.suffix.lower() in _WORKFLOW_SUFFIXES:
            if path.suffix.lower() not in {".json", ".md", ""}:
                return []
        if lines is None:
            lines = _read_lines(path)
        packets: list[ConfigPacket] = []
        keywords = _RULE_PACK_KEYWORDS.get(kind, ())
        for index, line in enumerate(lines):
            if len(line) > _MAX_LINE_CHARS:
                continue
            stripped = line.strip()
            if not stripped or stripped.startswith(_COMMENT_PREFIXES):
                continue
            lowered: str | None = None
            if keywords:
                lowered = line.lower()
                if not any(token in lowered for token in keywords):
                    continue
            for rule, pattern, cwe, score in rules:
                match = pattern.search(line)
                if match is None:
                    continue
                evidence = _evidence(lines, index)
                packets.append(ConfigPacket(
                    packet_id=_packet_id(kind, rule, rel, index + 1, match.group(0)),
                    kind=kind,
                    rule=rule,
                    title=title,
                    file=rel,
                    line=index + 1,
                    cwe_guess=cwe,
                    score=score,
                    evidence=evidence,
                    reason=f"matched {rule}: {match.group(0)}",
                ))
                break
        return packets

    def analyze(self, *, top_n: int | None = None) -> ConfigSurfaceReport:
        if not self.root.is_dir():
            return ConfigSurfaceReport(root=str(self.root))
        files = _iter_repo_files(self.root)
        packets: list[ConfigPacket] = []
        workflow_files = 0
        bytes_scanned = 0
        for path in files:
            if len(packets) >= _MAX_PACKETS:
                break
            try:
                file_bytes = path.stat().st_size
            except OSError:
                continue
            if bytes_scanned + file_bytes > _MAX_TOTAL_BYTES:
                break
            bytes_scanned += file_bytes
            rel = path.relative_to(self.root).as_posix()
            if rel.startswith(".github/workflows/") and path.suffix.lower() in _WORKFLOW_SUFFIXES:
                workflow_files += 1
                packets.extend(self._workflow_packets(path))
                continue
            file_lines = _read_lines(path)
            if not file_lines:
                continue
            packets.extend(self._line_rule_packets(
                path,
                kind="insecure_default",
                rules=_INSECURE_DEFAULT_RULES,
                title="Insecure default configuration",
                lines=file_lines,
            ))
            if path.suffix.lower() in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
                packets.extend(self._line_rule_packets(
                    path,
                    kind="prototype_merge",
                    rules=_MERGE_RULES,
                    title="Prototype-pollution-prone property merge",
                    lines=file_lines,
                ))
                packets.extend(self._line_rule_packets(
                    path,
                    kind="template_sandbox",
                    rules=_TEMPLATE_RULES,
                    title="Unsafe template/expression evaluation",
                    lines=file_lines,
                ))
            elif path.suffix.lower() == ".py":
                # Python template/expression sinks (Jinja string templates,
                # eval) are relevant even though prototype pollution is JS-only.
                packets.extend(self._line_rule_packets(
                    path,
                    kind="template_sandbox",
                    rules=_TEMPLATE_RULES,
                    title="Unsafe template/expression evaluation",
                    lines=file_lines,
                ))
        # Remove exact duplicates (same rule/file/line) while preserving order.
        deduped: list[ConfigPacket] = []
        seen: set[tuple[str, str, int, str]] = set()
        for packet in packets:
            key = (packet.kind, packet.file, packet.line, packet.rule)
            if key in seen:
                continue
            seen.add(key)
            deduped.append(packet)
        deduped.sort(
            key=lambda item: (
                -item.score,
                item.kind,
                item.file,
                item.line,
                item.rule,
            )
        )
        if top_n is not None:
            deduped = deduped[: max(0, int(top_n))]
        return ConfigSurfaceReport(
            root=str(self.root),
            packets=tuple(deduped),
            scanned_files=len(files),
            workflow_files=workflow_files,
        )

    def find_config_packets(self, *, top_n: int | None = None) -> list[ConfigPacket]:
        return list(self.analyze(top_n=top_n).packets)


def analyze_config_surface(
    root: str | Path,
    *,
    top_n: int | None = None,
    query_text: str = "",
) -> ConfigSurfaceReport:
    return ConfigSurfaceAnalyzer(root, query_text=query_text).analyze(top_n=top_n)