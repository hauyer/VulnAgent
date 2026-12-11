"""Function-level semantic index over an admitted source tree.

Why this exists
---------------
VulnGym failures on 2k-60k file monorepos are dominated by *discovery*, not
reasoning: the agent spends its turns ``grep``-ing for a token it does not
know. A dense index over production functions lets the explorer jump straight
to ``relpath:start-end`` anchors that are semantically close to the public
advisory, and a cross-encoder then decides which of those anchors deserve the
Top-12 slots.

Contract
--------
* Chunks are **functions/classes/routes only** (never whole files), 15-80 lines,
  from production paths (tests/examples/vendor excluded by
  :meth:`WorkspaceCodeBrowser.warm_file_index`).
* Vectors are cached per repository fingerprint under
  ``_external/semantic_cache/`` (git-ignored). A second run reuses them with
  zero embedding calls.
* Every failure is fail-open: ``status`` becomes ``unavailable``/``degraded``
  with a machine-readable ``reason`` and callers keep their heuristic path.
* The index never reads VulnGym labels; queries come from public advisory text
  supplied by the caller.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence

from vulnagent.llm.retrieval_client import NeuralRetrievalClient, RetrievalError
from vulnagent.research.code_browser import (
    WorkspaceCodeBrowser,
    is_example_path,
    is_test_path,
)
from vulnagent.research.symbol_outline import extract_symbol_outline
from vulnagent.utils.digest import sha256_bytes

LOGGER = logging.getLogger(__name__)

INDEX_SCHEMA = "semantic-code-index/3"
MIN_CHUNK_LINES = 15
MAX_CHUNK_LINES = 80
MAX_CHUNK_CHARS = 1200
# The encoder sees ``path :: symbol`` plus body; keep the whole thing inside the
# client's per-text truncation so nothing is silently cut mid-identifier.
EMBED_INPUT_CHARS = 1900

# Only real source code is indexed. The first measured build on Flowise put
# ``docker/docker-compose*.yml`` at the top of a *code* query (a 0.43 rerank
# score for a YAML service block), because infrastructure manifests are neither
# tests nor docs and slipped through the browser's production filter. Anchor
# quality matters more than breadth, so the extension list is explicit.
CODE_SUFFIXES = frozenset({
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
    ".py", ".go", ".java", ".kt", ".kts", ".scala",
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh",
    ".cs", ".rb", ".php", ".rs", ".swift",
})

# Files whose path or body suggests external reachability / dangerous effects
# are indexed first: a 30k-file monorepo cannot be fully embedded inside a
# benchmark budget, and the cap must drop *uninteresting* code, not handlers.
_HIGH_VALUE_TOKENS = (
    "route", "router", "handler", "controller", "endpoint", "api", "server",
    "middleware", "auth", "permission", "policy", "token", "session",
    "exec", "spawn", "child_process", "system", "eval", "deserialize",
    "unserialize", "yaml", "xml", "parse", "template", "render",
    "upload", "download", "file", "path", "fs", "stream", "socket",
    "sql", "query", "database", "db", "mongo", "redis", "orm",
    "webhook", "command", "shell", "sandbox", "vm", "proxy", "fetch",
)


def _score_text(haystack: str) -> int:
    low = haystack.lower()
    return sum(1 for token in _HIGH_VALUE_TOKENS if token in low)


@dataclass(frozen=True)
class CodeChunk:
    """One indexable unit: a function/method/route body."""

    relpath: str
    symbol: str
    start_line: int
    end_line: int
    text: str
    priority: int

    @property
    def anchor(self) -> str:
        return f"{self.relpath}:{self.start_line}-{self.end_line}"

    @property
    def embed_input(self) -> str:
        """What the encoder/reranker sees: path + symbol *then* the body.

        Body-only text underperforms badly on real monorepos: measured on
        Flowise, the SSRF-guard function ``isDeniedIP`` carried 0.51 cosine and
        recall rank 142/4000 for an SSRF query, because a bare function body
        never names the feature or the file. Grey-area retrieval work
        consistently finds a ``path::symbol`` header worth several points of
        recall, and it costs nothing at query time.
        """
        header = f"{self.relpath} :: {self.symbol}".strip()
        body = self.text[: EMBED_INPUT_CHARS - len(header) - 2]
        return f"{header}\n{body}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "relpath": self.relpath,
            "symbol": self.symbol,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "text": self.text,
            "priority": self.priority,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "CodeChunk":
        return cls(
            relpath=str(payload.get("relpath") or ""),
            symbol=str(payload.get("symbol") or ""),
            start_line=int(payload.get("start_line") or 0),
            end_line=int(payload.get("end_line") or 0),
            text=str(payload.get("text") or ""),
            priority=int(payload.get("priority") or 0),
        )


def chunk_file(relpath: str, raw_lines: Sequence[str]) -> list[CodeChunk]:
    """Split one source file into 15-80 line function/class chunks."""
    lines = list(raw_lines)
    if not lines:
        return []
    try:
        symbols = extract_symbol_outline(relpath, lines, max_symbols=400)
    except Exception:  # noqa: BLE001 - outline is best-effort by design
        return []
    chunks: list[CodeChunk] = []
    for sym in symbols:
        kind = str(sym.get("kind") or "")
        if kind not in {"function", "method", "route", "constructor", "class"}:
            continue
        start = int(sym.get("decorator_start_line") or sym.get("start_line") or 0)
        end = int(sym.get("end_line") or 0)
        if start < 1 or end < start:
            continue
        # Clamp to the 80-line ceiling: a 900-line class body is not a useful
        # embedding unit, and the top of it usually holds the interesting bits.
        end = min(end, start + MAX_CHUNK_LINES - 1, len(lines))
        # Grow sub-15-line snippets with following context so the vector sees a
        # complete statement rather than a lone signature.
        if end - start + 1 < MIN_CHUNK_LINES:
            deficit = MIN_CHUNK_LINES - (end - start + 1)
            end = min(len(lines), start + MIN_CHUNK_LINES - 1)
            if end - start + 1 < MIN_CHUNK_LINES:
                # Tail of the file: borrow preceding context instead of
                # pretending a 7-line fragment is a full unit.
                start = max(1, start - deficit)
        body = "\n".join(lines[start - 1 : end])
        text = body[:MAX_CHUNK_CHARS]
        if len(text.strip()) < 40:
            continue
        parent = str(sym.get("parent_name") or "")
        name = f"{parent}.{sym.get('name')}" if parent else str(sym.get("name") or "")
        chunks.append(
            CodeChunk(
                relpath=relpath,
                symbol=name,
                start_line=start,
                end_line=end,
                text=text,
                priority=_score_text(relpath + "\n" + text),
            )
        )
    return chunks


def _select_within_budget(per_file: list[list[CodeChunk]], budget: int) -> list[CodeChunk]:
    """Pick at most ``budget`` chunks with **coverage before depth**.

    A pure global top-N by priority silently deletes whole files from the index
    on a monorepo — measured on Flowise: 1,586 production files produced more
    chunks than the 4,000 cap, and the vulnerable component file (a ``vm``
    sandbox node) was cut because its path carries no route/db/exec token. That
    recreates the very failure this stage exists to fix ("the file was never a
    candidate"), so the budget is spent breadth-first: every file keeps its best
    chunk, and only the surplus is allocated by priority.
    """
    budget = max(1, int(budget))
    best: list[CodeChunk] = []
    surplus: list[CodeChunk] = []
    for chunks in per_file:
        ranked = sorted(chunks, key=lambda c: (-c.priority, c.start_line))
        best.append(ranked[0])
        surplus.extend(ranked[1:])
    if len(best) > budget:
        best.sort(key=lambda c: (-c.priority, c.relpath, c.start_line))
        return best[:budget]
    surplus.sort(key=lambda c: (-c.priority, c.relpath, c.start_line))
    return best + surplus[: budget - len(best)]


def repo_fingerprint(files: Iterable[tuple[str, Path]]) -> str:
    """Cheap content fingerprint over ``(relpath, size)`` pairs.

    Snapshot tarballs are immutable during a run, so path+size identifies the
    corpus without re-reading every file twice. A same-size edit inside a
    cached snapshot would not invalidate the cache; that trade is documented in
    the stage report rather than hidden behind a full re-hash on every run.
    """
    parts: list[str] = [INDEX_SCHEMA]
    for rel, path in files:
        try:
            size = path.stat().st_size
        except OSError:
            size = -1
        parts.append(f"{rel}\x00{size}")
    return sha256_bytes("\n".join(parts).encode("utf-8"))[:32]


class SemanticCodeIndex:
    """Two-stage (dense recall -> cross-encoder) index over production chunks."""

    def __init__(
        self,
        source_root: str | Path,
        browser: WorkspaceCodeBrowser,
        client: NeuralRetrievalClient,
        *,
        cache_dir: str | Path = "_external/semantic_cache",
        max_chunks: int = 4_000,
        # Dense recall is the binding constraint, not the cross-encoder: measured
        # on Flowise, the SSRF guard chunk sat at cosine rank 58/4000 for an SSRF
        # query, so a 40-deep pool would have handed the reranker nothing to
        # promote. 80 costs three rerank calls (~4 s) instead of two.
        recall_k: int = 80,
        model_tag: str | None = None,
        embed_batch_size: int = 32,
    ) -> None:
        self.source_root = Path(source_root).resolve()
        self.browser = browser
        self.client = client
        self.cache_dir = Path(cache_dir)
        if not self.cache_dir.is_absolute():
            # Relative cache paths resolve against the repository root (the
            # cache lives inside the project, never at a drive root).
            self.cache_dir = (Path(__file__).resolve().parents[3] / self.cache_dir)
        self.max_chunks = max(1, int(max_chunks))
        self.recall_k = max(1, int(recall_k))
        # Larger batches keep the request count (the gateway's limiting unit)
        # low; the gateway hard-caps 32 inputs per call, so 64 is not possible.
        self.embed_batch_size = max(1, min(32, int(embed_batch_size)))
        self.model_tag = model_tag or getattr(client, "model_tag", "unknown")
        self._chunks: list[CodeChunk] = []
        self._matrix: Any = None
        self._fingerprint = ""
        self._built = False
        self._status = "not_built"
        self._reason = ""
        self.telemetry: dict[str, Any] = {
            "schema": INDEX_SCHEMA,
            "status": "not_built",
            "cache_hit": False,
            "chunks": 0,
            "files_scanned": 0,
            "build_seconds": 0.0,
            "embed_calls": 0,
            "search_calls": 0,
            "tool_calls": 0,
            "prebrief_calls": 0,
            "reason": "",
        }

    # ------------------------------------------------------------------ cache
    def _cache_paths(self, fingerprint: str) -> tuple[Path, Path]:
        stem = f"{fingerprint}_{self.model_tag}"
        return self.cache_dir / f"{stem}.vectors.npz", self.cache_dir / f"{stem}.chunks.json"

    def _candidate_files(self) -> list[tuple[str, Path]]:
        files = [
            (rel, path)
            for rel, path in self.browser.warm_file_index()
            if not is_test_path(rel)
            and not is_example_path(rel)
            and Path(rel).suffix.lower() in CODE_SUFFIXES
        ]
        # Highest-value files first so the chunk cap keeps handlers and sinks.
        files.sort(key=lambda item: (-_score_text(item[0]), item[0]))
        return files

    # ------------------------------------------------------------------ build
    def ensure_indexed(self) -> dict[str, Any]:
        """Build or load the index once; returns the telemetry snapshot."""
        if self._built:
            return dict(self.telemetry)
        began = time.perf_counter()
        files = self._candidate_files()
        self.telemetry["files_scanned"] = len(files)
        if not files:
            return self._fail("no_source_files")
        self._fingerprint = repo_fingerprint(files)
        vectors_path, chunks_path = self._cache_paths(self._fingerprint)
        if self._load_cache(vectors_path, chunks_path):
            self._built = True
            self._status = "ready"
            self.telemetry.update({
                "status": "ready",
                "cache_hit": True,
                "chunks": len(self._chunks),
                "build_seconds": round(time.perf_counter() - began, 3),
                "repo_fingerprint": self._fingerprint,
            })
            return dict(self.telemetry)

        per_file: list[list[CodeChunk]] = []
        for rel, path in files:
            try:
                raw = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            file_chunks = chunk_file(rel, raw)
            if file_chunks:
                per_file.append(file_chunks)
        if not per_file:
            return self._fail("no_chunks")
        chunks = _select_within_budget(per_file, self.max_chunks)
        chunks.sort(key=lambda c: (c.relpath, c.start_line))
        try:
            raw_vectors = self.client.embed_texts(
                [c.embed_input for c in chunks], batch_size=self.embed_batch_size)
        except RetrievalError as exc:
            return self._fail(exc.reason, detail=exc.detail)
        except Exception as exc:  # noqa: BLE001 - fail-open by contract
            return self._fail("embedding_error", detail=type(exc).__name__)
        if len(raw_vectors) != len(chunks):
            return self._fail(
                "vector_count_mismatch",
                detail=f"{len(raw_vectors)} != {len(chunks)}",
            )
        self._chunks = chunks
        self._matrix = _stack(raw_vectors)
        self._built = True
        self._status = "ready"
        wrote = self._write_cache(vectors_path, chunks_path)
        self.telemetry.update({
            "status": "ready",
            "cache_hit": False,
            "chunks": len(chunks),
            "build_seconds": round(time.perf_counter() - began, 3),
            "cache_written": wrote,
            "repo_fingerprint": self._fingerprint,
        })
        return dict(self.telemetry)

    def _fail(self, reason: str, *, detail: str = "") -> dict[str, Any]:
        self._built = True
        self._status = "unavailable"
        self._reason = reason
        self._chunks = []
        self._matrix = None
        self.telemetry.update({
            "status": "unavailable",
            "reason": reason,
            "detail": detail,
        })
        return dict(self.telemetry)

    def _load_cache(self, vectors_path: Path, chunks_path: Path) -> bool:
        if not vectors_path.is_file() or not chunks_path.is_file():
            return False
        try:
            payload = json.loads(chunks_path.read_text(encoding="utf-8"))
            if payload.get("schema") != INDEX_SCHEMA:
                return False
            if str(payload.get("model") or "") != self.model_tag:
                return False
            chunks = [CodeChunk.from_dict(item) for item in payload.get("chunks") or []]
            matrix = _load_matrix(vectors_path)
        except Exception as exc:  # noqa: BLE001 - a corrupt cache is a miss
            LOGGER.warning("semantic cache unreadable, rebuilding: %s", exc)
            return False
        if matrix is None or getattr(matrix, "shape", (0, 0))[0] != len(chunks):
            return False
        self._chunks = chunks
        self._matrix = matrix
        return True

    def _write_cache(self, vectors_path: Path, chunks_path: Path) -> bool:
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            _save_matrix(vectors_path, self._matrix)
            payload = {
                "schema": INDEX_SCHEMA,
                "model": self.model_tag,
                "embedding_model": getattr(self.client, "embedding_model", ""),
                "repo_fingerprint": self._fingerprint,
                "chunk_count": len(self._chunks),
                "chunks": [chunk.to_dict() for chunk in self._chunks],
            }
            chunks_path.write_text(
                json.dumps(payload, ensure_ascii=False), encoding="utf-8")
            return True
        except OSError as exc:
            LOGGER.warning("semantic cache write failed: %s", exc)
            return False

    # ----------------------------------------------------------------- search
    def search(self, query: str, *, top_k: int = 12) -> dict[str, Any]:
        """Dense recall then cross-encoder rerank; returns anchors with lines."""
        text = str(query or "").strip()
        if not text:
            return {"status": "empty_query", "results": [], "telemetry": self.telemetry_snapshot()}
        self.ensure_indexed()
        if self._status != "ready" or not self._chunks:
            return {
                "status": "unavailable",
                "reason": self._reason,
                "results": [],
                "telemetry": self.telemetry_snapshot(),
            }
        self.telemetry["search_calls"] += 1
        recall_k = min(self.recall_k, len(self._chunks))
        began = time.perf_counter()
        try:
            query_vector = self.client.embed_texts([text])[0]
        except Exception as exc:  # noqa: BLE001 - fail-open
            return {
                "status": "embedding_failed",
                "reason": type(exc).__name__,
                "results": [],
                "telemetry": self.telemetry_snapshot(),
            }
        scored = _cosine_top_k(self._matrix, query_vector, recall_k)
        recall_seconds = time.perf_counter() - began
        candidates = [self._chunks[idx] for idx, _ in scored]
        vector_scores = {idx: score for idx, score in scored}
        rerank_began = time.perf_counter()
        rerank_status = "ok"
        rerank_reason = ""
        try:
            order = self.client.rerank(
                text, [chunk.embed_input for chunk in candidates],
                top_n=max(1, int(top_k)))
            ranked = [(candidates[idx], score) for idx, score in order]
        except Exception as exc:  # noqa: BLE001 - degrade to vector order
            rerank_status = "unavailable"
            rerank_reason = type(exc).__name__
            ranked = [(chunk, vector_scores.get(index, 0.0))
                      for index, chunk in enumerate(candidates)][: max(1, int(top_k))]
        rerank_seconds = time.perf_counter() - rerank_began
        results = [
            {
                "relpath": chunk.relpath,
                "symbol": chunk.symbol,
                "start_line": chunk.start_line,
                "end_line": chunk.end_line,
                "anchor": f"{chunk.relpath}:{chunk.start_line}-{chunk.end_line}",
                "rerank_score": round(float(score), 6),
                "excerpt": _excerpt(chunk.text),
            }
            for chunk, score in ranked
        ]
        telemetry = self.telemetry_snapshot()
        telemetry.update({
            "recall_seconds": round(recall_seconds, 3),
            "rerank_seconds": round(rerank_seconds, 3),
            "rerank_status": rerank_status,
            "rerank_reason": rerank_reason,
        })
        return {
            "status": "ok",
            "query": text[:400],
            "results": results,
            "telemetry": telemetry,
        }

    # ---------------------------------------------------------------- prebrief
    def prebrief(
        self,
        public: dict[str, Any],
        *,
        top_k: int = 10,
        max_chars: int = 2600,
    ) -> tuple[str, list[str], dict[str, Any]]:
        """Turn-0 anchors from two complementary public-advisory queries.

        Query A targets the externally reachable handler, query B the dangerous
        sink. Only public fields (title/category/component) are used — no
        labels, no answers, no patch diff.
        """
        title = str(public.get("vuln_title") or "").strip()
        project = str(public.get("project") or "").strip()
        category = " / ".join(
            part for part in (
                str(public.get("vuln_category_l1") or ""),
                str(public.get("vuln_category_l2") or ""),
            ) if part
        )
        if not title:
            return "", [], {"status": "no_public_title"}
        self.telemetry["prebrief_calls"] += 1
        query_a = (
            f"{project} {title}. Locate the HTTP route, API handler, "
            "controller, or CLI entry point that reaches this vulnerable code."
        )
        query_b = (
            f"{project} {title}. Locate the dangerous sink: file write, command "
            "execution, deserialization, path handling, SQL query, or missing "
            "authorization check described by this advisory."
        )
        merged: dict[str, dict[str, Any]] = {}
        per_query: list[dict[str, Any]] = []
        for tag, query in (("entry", query_a), ("sink", query_b)):
            outcome = self.search(query, top_k=max(1, int(top_k)))
            per_query.append({
                "query": tag,
                "status": outcome.get("status"),
                "reason": outcome.get("reason", ""),
                "hits": len(outcome.get("results") or []),
            })
            for item in outcome.get("results") or []:
                key = item["anchor"]
                existing = merged.get(key)
                if existing is None or item["rerank_score"] > existing["rerank_score"]:
                    merged[key] = {**item, "query": tag}
        if not merged:
            return "", [], {
                "status": "unavailable",
                "per_query": per_query,
                "telemetry": self.telemetry_snapshot(),
            }
        ordered = sorted(merged.values(), key=lambda item: -item["rerank_score"])[:top_k]
        lines = [
            "SEMANTIC PREBRIEF (bge-m3 recall -> bge-reranker-v2-m3, public "
            "advisory text only):",
        ]
        used = len(lines[0])
        files: list[str] = []
        for item in ordered:
            line = (
                f"- {item['anchor']} {item['symbol']} ({item['query']}, "
                f"score={item['rerank_score']:.3f}) :: {item['excerpt']}"
            )
            if used + len(line) + 1 > max_chars:
                break
            lines.append(line)
            used += len(line) + 1
            if item["relpath"] not in files:
                files.append(item["relpath"])
        return "\n".join(lines), files, {
            "status": "ok",
            "per_query": per_query,
            "selected": len(files),
            "telemetry": self.telemetry_snapshot(),
        }

    def tool_result(self, query: str, *, top_k: int = 10) -> dict[str, Any]:
        """Payload returned to the agent loop for ``code.semantic_search``."""
        self.telemetry["tool_calls"] += 1
        outcome = self.search(query, top_k=max(1, min(int(top_k), 20)))
        results = outcome.get("results") or []
        text = "\n".join(
            f"{item['anchor']} {item['symbol']} score={item['rerank_score']:.3f} :: "
            f"{item['excerpt']}"
            for item in results
        )
        return {
            "status": outcome.get("status"),
            "reason": outcome.get("reason", ""),
            "hits": len(results),
            "results_text": text,
            "telemetry": outcome.get("telemetry", self.telemetry_snapshot()),
        }

    def telemetry_snapshot(self) -> dict[str, Any]:
        payload = dict(self.telemetry)
        payload["chunks"] = len(self._chunks)
        return payload


def _excerpt(text: str, *, limit: int = 160) -> str:
    compact = " ".join(line.strip() for line in text.splitlines() if line.strip())
    return compact[:limit]


def _stack(vectors: Sequence[Sequence[float]]) -> Any:
    import numpy as np

    matrix = np.asarray(vectors, dtype="float32")
    norms = np.linalg.norm(matrix, axis=1, keepdims=True)
    norms[norms == 0.0] = 1.0
    return matrix / norms


def _cosine_top_k(matrix: Any, query: Sequence[float], k: int) -> list[tuple[int, float]]:
    import numpy as np

    if matrix is None or getattr(matrix, "size", 0) == 0:
        return []
    vector = np.asarray([float(value) for value in query], dtype="float32")
    norm = float(np.linalg.norm(vector)) or 1.0
    scores = matrix @ (vector / norm)
    k = max(1, min(int(k), scores.shape[0]))
    # Deterministic tie-break on index keeps cached runs reproducible.
    order = np.argsort(-scores, kind="stable")[:k]
    return [(int(idx), float(scores[idx])) for idx in order]


def _save_matrix(path: Path, matrix: Any) -> None:
    import numpy as np

    np.savez_compressed(path, vectors=np.asarray(matrix, dtype="float32"))


def _load_matrix(path: Path) -> Any:
    import numpy as np

    with np.load(path) as data:
        return np.asarray(data["vectors"], dtype="float32")


__all__ = [
    "CodeChunk",
    "INDEX_SCHEMA",
    "SemanticCodeIndex",
    "chunk_file",
    "repo_fingerprint",
]