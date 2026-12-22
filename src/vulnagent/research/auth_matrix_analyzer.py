"""Deterministic route-differential authorization audit (0 tokens).

The analyzer builds a ``Route x Middleware x Auth x Ownership x SensitiveOp``
matrix from :class:`MultiLangProgramGraph` routes and emits ``AuthGapPacket``
records for endpoints that lack authentication or resource-ownership checks
while sibling endpoints on the same router/file are protected.

It is intentionally conservative: every fact is derived from source text at
the endpoint handler (plus one hop of resolved helper calls), and sibling
comparisons are reported alongside the packet so a reviewer can inspect the
reference implementation.  No LLM or network access is involved.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
from typing import Any, Iterable

from vulnagent.research.program_graph import (
    MultiLangProgramGraph,
    RouteSpec,
    SymbolNode,
    build_program_graph,
)

__all__ = [
    "AuthGapPacket",
    "AuthMatrix",
    "AuthMatrixAnalyzer",
    "EndpointAuthFacts",
]

_MAX_SOURCE_BYTES = 2 * 1024 * 1024
_MAX_SNIPPET_CHARS = 1800

_AUTH_RE = re.compile(
    r"\b(?:require_auth|requireAuth|auth_required|authenticate|authenticated|"
    r"isAuthenticated|login_required|loginRequired|verify_token|verify_jwt|"
    r"verifyJwt|get_current_user|getCurrentUser|current_user|req\.user|"
    r"request\.user|passport|jwt|bearer|api[_-]?key|session|authorization|"
    r"check_auth|ensure_auth|ensureAuth|protect|authGuard|auth_guard|"
    r"AllowAny|IsAuthenticated|OAuth2PasswordBearer|HTTPBearer)\b",
    re.IGNORECASE,
)
_ROLE_RE = re.compile(
    r"\b(?:role|roles|admin|is_admin|isAdmin|permission|permissions|"
    r"hasPermission|has_permission|can\(|authorize|authorise|rbac|acl|"
    r"require_admin|requireAdmin|require_role|requireRole|scope)\b",
    re.IGNORECASE,
)
_OWNERSHIP_RE = re.compile(
    r"\b(?:owner|owner_id|ownerId|user_id|userId|account_id|accountId|"
    r"tenant_id|tenantId|tenant|org_id|orgId|workspace_id|workspaceId|"
    r"check_owner|checkOwner|verify_owner|verifyOwner|can_access|canAccess|"
    r"belongs_to|belongsTo|is_owner|isOwner|ownership|scope_to_user|"
    r"filter_by_user|filterByUser|req\.user\.id|request\.user\.id|"
    r"current_user\.id|get_object_or_404|WHERE\s+user_id|user_id\s*=)\b",
    re.IGNORECASE,
)
_SENSITIVE_RE = re.compile(
    r"\b(?:delete|remove|destroy|update|edit|create|write|set_|config|"
    r"settings|admin|exec|eval|subprocess|os\.system|shell|open\(|"
    r"readFile|writeFile|send_file|sendFile|fetch\(|requests\.|httpx\.|"
    r"axios|proxy|upload|secret|password|token|role|permission|"
    r"execute\(|cursor\.|session|cookie|redirect)\b",
    re.IGNORECASE,
)
_PATH_PARAM_RE = re.compile(r"(?:\{[^/}]+\}|<[^/]+>|:[A-Za-z_][A-Za-z0-9_]*)")
_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


@dataclass(frozen=True, slots=True)
class EndpointAuthFacts:
    """Deterministic facts extracted for one route endpoint."""

    route: RouteSpec
    has_auth: bool
    has_role_check: bool
    has_ownership_check: bool
    auth_signals: tuple[str, ...] = ()
    ownership_signals: tuple[str, ...] = ()
    sensitive_ops: tuple[str, ...] = ()
    helper_nodes: tuple[str, ...] = ()
    requires_ownership: bool = False
    handler_line: int = 0
    source_sha256: str = ""
    snippet: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "route": self.route.as_dict(),
            "has_auth": self.has_auth,
            "has_role_check": self.has_role_check,
            "has_ownership_check": self.has_ownership_check,
            "auth_signals": list(self.auth_signals),
            "ownership_signals": list(self.ownership_signals),
            "sensitive_ops": list(self.sensitive_ops),
            "helper_nodes": list(self.helper_nodes),
            "requires_ownership": self.requires_ownership,
            "handler_line": self.handler_line,
            "source_sha256": self.source_sha256,
            "snippet": self.snippet,
        }


@dataclass(frozen=True, slots=True)
class AuthGapPacket:
    """An endpoint with a sibling-contrasted auth/ownership gap."""

    packet_id: str
    route: RouteSpec
    framework: str
    router_group: str
    missing_auth: bool
    missing_ownership: bool
    has_auth: bool
    has_role_check: bool
    has_ownership_check: bool
    requires_ownership: bool
    sensitive_ops: tuple[str, ...]
    sibling_count: int
    sibling_auth_coverage: float
    sibling_ownership_coverage: float
    score: float
    cwe_guess: str
    reason: str
    endpoint_snippet: str
    endpoint_source_sha256: str
    handler_line: int = 0
    sibling_reference: dict[str, Any] | None = None
    signals: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "packet_id": self.packet_id,
            "route": self.route.as_dict(),
            "framework": self.framework,
            "router_group": self.router_group,
            "missing_auth": self.missing_auth,
            "missing_ownership": self.missing_ownership,
            "has_auth": self.has_auth,
            "has_role_check": self.has_role_check,
            "has_ownership_check": self.has_ownership_check,
            "requires_ownership": self.requires_ownership,
            "sensitive_ops": list(self.sensitive_ops),
            "sibling_count": self.sibling_count,
            "sibling_auth_coverage": self.sibling_auth_coverage,
            "sibling_ownership_coverage": self.sibling_ownership_coverage,
            "score": self.score,
            "cwe_guess": self.cwe_guess,
            "reason": self.reason,
            "endpoint_snippet": self.endpoint_snippet,
            "endpoint_source_sha256": self.endpoint_source_sha256,
            "handler_line": self.handler_line,
            "sibling_reference": self.sibling_reference,
            "signals": list(self.signals),
        }


@dataclass(frozen=True, slots=True)
class AuthMatrix:
    """Full matrix plus ranked gap packets."""

    root: str
    endpoints: tuple[EndpointAuthFacts, ...] = ()
    gaps: tuple[AuthGapPacket, ...] = ()
    router_groups: dict[str, tuple[str, ...]] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "endpoint_count": len(self.endpoints),
            "gap_count": len(self.gaps),
            "endpoints": [item.as_dict() for item in self.endpoints],
            "gaps": [item.as_dict() for item in self.gaps],
            "router_groups": {
                key: list(value) for key, value in self.router_groups.items()
            },
        }


def _read_text(path: Path, max_bytes: int = _MAX_SOURCE_BYTES) -> str:
    try:
        raw = path.read_bytes()[:max_bytes]
    except OSError:
        return ""
    return raw.decode("utf-8", errors="replace")


def _line_number(text: str, position: int) -> int:
    return text.count("\n", 0, max(0, position)) + 1


def _unique(items: Iterable[str]) -> tuple[str, ...]:
    out: list[str] = []
    for item in items:
        if item and item not in out:
            out.append(item)
    return tuple(out)


def _snippet(text: str, start_line: int, end_line: int) -> str:
    lines = text.splitlines()
    start = max(1, int(start_line or 1))
    end = max(start, int(end_line or start))
    chunk = "\n".join(lines[start - 1:end])
    if len(chunk) > _MAX_SNIPPET_CHARS:
        chunk = chunk[:_MAX_SNIPPET_CHARS]
    return chunk


def _symbol_text(root: Path, node: SymbolNode) -> str:
    path = (root / node.file).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        return ""
    text = _read_text(path)
    lines = text.splitlines()
    start = max(1, int(node.start_line or 1))
    end = max(start, int(node.end_line or start))
    return "\n".join(lines[start - 1:end])


def _symbol_header(node: SymbolNode) -> str:
    chunks = [" ".join(node.decorators), node.signature]
    return "\n".join(item for item in chunks if item)


class AuthMatrixAnalyzer:
    """Build authorization facts and auth-gap packets for a repository."""

    def __init__(self, graph: MultiLangProgramGraph) -> None:
        self.graph = graph
        self.root = Path(graph.root).resolve()

    def _route_source(self, route: RouteSpec) -> tuple[str, str, str]:
        path = (self.root / route.file).resolve()
        if not path.is_relative_to(self.root) or not path.is_file():
            return "", "", ""
        raw = path.read_bytes()[: _MAX_SOURCE_BYTES + 1]
        digest = hashlib.sha256(raw).hexdigest() if len(raw) <= _MAX_SOURCE_BYTES else ""
        text = raw[:_MAX_SOURCE_BYTES].decode("utf-8", errors="replace")
        return text, digest, path.name

    def _endpoint_facts(self, route: RouteSpec) -> EndpointAuthFacts:
        file_text, digest, _ = self._route_source(route)
        handler = self.graph.get_symbol(route.handler_id)
        body_parts: list[str] = [handler.signature if handler else ""]
        if handler is not None:
            body_parts.append(_symbol_text(self.root, handler))
        helper_ids: list[str] = []
        if handler is not None:
            for successor in sorted(str(item) for item in self.graph.graph.successors(handler.id)):
                node = self.graph.get_symbol(successor)
                if node is None or node.kind == "external":
                    continue
                if node.kind not in {"function", "method"}:
                    continue
                helper_ids.append(node.id)
                body_parts.append(_symbol_text(self.root, node))
                if len(helper_ids) >= 4:
                    break
        # Signature-level dependencies (e.g. FastAPI Depends(require_auth)) are
        # part of the handler facts even when they are not route.middlewares.
        combined = "\n".join(part for part in body_parts if part)
        middleware_text = " ".join(route.middlewares)
        decorator_text = " ".join([*route.decorators, *(handler.decorators if handler else ())])
        auth_text = "\n".join([middleware_text, decorator_text, combined])
        auth_signals = _unique(match.group(0) for match in _AUTH_RE.finditer(auth_text))
        role_signals = _unique(match.group(0) for match in _ROLE_RE.finditer(auth_text))
        ownership_signals = _unique(match.group(0) for match in _OWNERSHIP_RE.finditer(auth_text))
        sensitive_ops = _unique(match.group(0).lower() for match in _SENSITIVE_RE.finditer(combined))
        if route.method.upper() in _WRITE_METHODS:
            sensitive_ops = _unique([*sensitive_ops, route.method.lower()])
        has_auth = bool(auth_signals) or bool(middleware_text.strip())
        has_role = bool(role_signals)
        has_ownership = bool(ownership_signals)
        path_has_param = bool(_PATH_PARAM_RE.search(route.path))
        admin_path = bool(re.search(r"/(?:admin|internal|manage|debug)\b", route.path, re.I))
        requires_ownership = bool(
            path_has_param
            or route.method.upper() in _WRITE_METHODS
            or admin_path
            or any(
                op in {"config", "settings", "admin", "secret", "password", "role", "permission", "proxy"}
                for op in sensitive_ops
            )
        )
        if handler is not None:
            endpoint_snippet = _snippet(file_text, handler.start_line, handler.end_line)
        else:
            endpoint_snippet = _snippet(file_text, route.line, route.line + 1)
        return EndpointAuthFacts(
            route=route,
            has_auth=has_auth,
            has_role_check=has_role,
            has_ownership_check=has_ownership,
            auth_signals=auth_signals,
            ownership_signals=ownership_signals,
            sensitive_ops=tuple(sensitive_ops[:20]),
            helper_nodes=tuple(helper_ids),
            requires_ownership=requires_ownership,
            handler_line=int(handler.start_line) if handler is not None else route.line,
            source_sha256=digest,
            snippet=endpoint_snippet,
        )

    @staticmethod
    def _group_key(route: RouteSpec) -> str:
        return f"{route.framework}:{route.file}"

    def _stats(
        self,
        facts: EndpointAuthFacts,
        siblings: list[EndpointAuthFacts],
    ) -> tuple[int, float, float, EndpointAuthFacts | None]:
        if not siblings:
            return 0, 0.0, 0.0, None
        auth_count = sum(1 for item in siblings if item.has_auth)
        own_count = sum(
            1 for item in siblings
            if item.has_auth and item.has_ownership_check
        )

        def ref_sort(item: EndpointAuthFacts) -> tuple[int, int, str, str]:
            return (
                0 if (item.has_auth and item.has_ownership_check) else 1,
                0 if item.has_role_check else 1,
                item.route.path,
                item.route.method,
            )

        reference = sorted(siblings, key=ref_sort)[0] if siblings else None
        return (
            len(siblings),
            round(auth_count / len(siblings), 4),
            round(own_count / len(siblings), 4),
            reference,
        )

    @staticmethod
    def _sibling_reference(facts: EndpointAuthFacts) -> dict[str, Any] | None:
        if facts is None:
            return None
        return {
            "route": facts.route.as_dict(),
            "has_auth": facts.has_auth,
            "has_role_check": facts.has_role_check,
            "has_ownership_check": facts.has_ownership_check,
            "requires_ownership": facts.requires_ownership,
            "auth_signals": list(facts.auth_signals),
            "ownership_signals": list(facts.ownership_signals),
            "snippet": facts.snippet,
            "source_sha256": facts.source_sha256,
        }

    @staticmethod
    def _packet_id(facts: EndpointAuthFacts, cwe: str) -> str:
        seed = "|".join([
            cwe,
            facts.route.framework,
            facts.route.method,
            facts.route.path,
            facts.route.file,
            str(facts.route.line),
        ])
        return "authgap-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]

    def analyze(self, *, top_n: int | None = None) -> AuthMatrix:
        routes = sorted(
            self.graph.extract_routes(),
            key=lambda item: (item.framework, item.file, item.line, item.path, item.method, item.handler),
        )
        facts_list = [self._endpoint_facts(route) for route in routes]
        groups: dict[str, list[EndpointAuthFacts]] = {}
        for facts in facts_list:
            groups.setdefault(self._group_key(facts.route), []).append(facts)
        gaps: list[AuthGapPacket] = []
        for facts in facts_list:
            group_key = self._group_key(facts.route)
            siblings = [item for item in groups.get(group_key, []) if item is not facts]
            if not siblings:
                # Fall back to same framework + first path segment so split
                # router files still get a cohort when possible.
                first = facts.route.path.strip("/").split("/", 1)[0]
                siblings = [
                    item for item in facts_list
                    if item is not facts
                    and item.route.framework == facts.route.framework
                    and item.route.path.strip("/").split("/", 1)[0] == first
                ]
            sibling_count, auth_cov, own_cov, reference = self._stats(facts, siblings)
            path_has_param = bool(_PATH_PARAM_RE.search(facts.route.path))
            admin_path = bool(re.search(r"/(?:admin|internal|manage|debug)\b", facts.route.path, re.I))
            write_method = facts.route.method.upper() in _WRITE_METHODS
            sensitive = bool(facts.sensitive_ops) or write_method
            missing_auth = not facts.has_auth
            missing_ownership = bool(
                facts.has_auth and facts.requires_ownership and not facts.has_ownership_check
            )
            # A missing-auth endpoint only becomes a packet when it has a
            # sensitive operation, a write method, a resource path, or protected
            # siblings to contrast against.
            auth_gap = missing_auth and bool(
                sensitive or path_has_param or admin_path or sibling_count > 0
            )
            ownership_gap = missing_ownership and bool(
                write_method or path_has_param or own_cov > 0 or auth_cov > 0
            )
            if not auth_gap and not ownership_gap:
                continue
            if missing_auth:
                cwe = "CWE-862"
            else:
                cwe = "CWE-863"
            score = 0.0
            reasons: list[str] = []
            if missing_auth:
                score += 3.0 + 3.0 * auth_cov
                reasons.append("missing authentication/authorization guard")
                if facts.has_role_check:
                    score += 0.5
            else:
                score += 2.0 + 2.0 * own_cov
                reasons.append("authenticated endpoint lacks resource ownership/tenant check")
            if write_method:
                score += 2.0
                reasons.append(f"sensitive HTTP method {facts.route.method}")
            if path_has_param:
                score += 1.5
                reasons.append("object identifier in route path")
            if admin_path:
                score += 2.0
                reasons.append("admin/internal route")
            if sibling_count:
                score += 1.5 * auth_cov
                reasons.append(
                    f"{int(round(auth_cov * sibling_count))}/{sibling_count} siblings require auth"
                )
            if facts.sensitive_ops:
                score += min(2.0, 0.35 * len(facts.sensitive_ops))
                reasons.append("sensitive operations: " + ", ".join(facts.sensitive_ops[:5]))
            packet = AuthGapPacket(
                packet_id=self._packet_id(facts, cwe),
                route=facts.route,
                framework=facts.route.framework,
                router_group=group_key,
                missing_auth=missing_auth,
                missing_ownership=missing_ownership,
                has_auth=facts.has_auth,
                has_role_check=facts.has_role_check,
                has_ownership_check=facts.has_ownership_check,
                requires_ownership=facts.requires_ownership,
                sensitive_ops=facts.sensitive_ops,
                sibling_count=sibling_count,
                sibling_auth_coverage=auth_cov,
                sibling_ownership_coverage=own_cov,
                score=round(score, 4),
                cwe_guess=cwe,
                reason="; ".join(reasons),
                endpoint_snippet=facts.snippet,
                endpoint_source_sha256=facts.source_sha256,
                handler_line=int(facts.handler_line or facts.route.line),
                sibling_reference=self._sibling_reference(reference) if reference else None,
                signals=facts.auth_signals or facts.ownership_signals,
            )
            gaps.append(packet)
        gaps.sort(key=lambda item: (-item.score, item.route.path, item.route.method, item.route.line))
        if top_n is not None:
            gaps = gaps[: max(0, int(top_n))]
        return AuthMatrix(
            root=str(self.root),
            endpoints=tuple(facts_list),
            gaps=tuple(gaps),
            router_groups={
                key: tuple(
                    sorted(f"{item.route.method} {item.route.path}" for item in values)
                )
                for key, values in sorted(groups.items())
            },
        )

    def find_auth_gaps(self, *, top_n: int | None = None) -> list[AuthGapPacket]:
        return list(self.analyze(top_n=top_n).gaps)


def analyze_auth_matrix(
    root: str | Path,
    *,
    graph: MultiLangProgramGraph | None = None,
    top_n: int | None = None,
) -> AuthMatrix:
    """Convenience wrapper used by batch adapters and offline tests."""

    resolved = graph if graph is not None else build_program_graph(root)
    return AuthMatrixAnalyzer(resolved).analyze(top_n=top_n)