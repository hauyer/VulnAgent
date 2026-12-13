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
import math
import os
import re
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Iterable, Sequence

from vulnagent.llm.remote_policy import RemoteCallDenied
from vulnagent.llm.retrieval_client import NeuralRetrievalClient, RetrievalError
from vulnagent.llm.spend_ledger import SpendBlocked
from vulnagent.research.chunk_vector_cache import (
    ChunkCacheError,
    ChunkVectorCache,
    identity_for,
)
from vulnagent.research.code_browser import (
    WorkspaceCodeBrowser,
    is_example_path,
    is_test_path,
)
from vulnagent.research.symbol_outline import extract_symbol_outline
from vulnagent.utils.digest import sha256_bytes

LOGGER = logging.getLogger(__name__)

# Bumped because the cache now records its own identity (chunk digest, vector
# digest, dimension, format). A v3 cache is *reported* as a schema mismatch and
# left untouched; it is never silently rebuilt into paid embedding calls.
INDEX_SCHEMA = "semantic-code-index/4"
INDEX_FORMAT = "chunks+vectors/2"
DIGEST_CACHE_NAME = "_file_digests.json"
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


_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_WORD_RE = re.compile(r"[A-Za-z0-9]+|[\u4e00-\u9fff]")


def _bm25_tokens(text: str) -> list[str]:
    expanded = _CAMEL_RE.sub(" ", str(text or "")).replace("_", " ").replace("-", " ")
    return [token.lower() for token in _WORD_RE.findall(expanded)]


def _bm25_prefilter_chunks(
    chunks: Sequence[CodeChunk],
    query: str,
    top_k: int,
) -> list[CodeChunk]:
    """Pure-stdlib BM25 top-k before paid embedding (0 network, 0 model).

    The query is public advisory text.  The score uses the chunk's existing
    ``embed_input`` (path + symbol + body), so a moved or renamed function still
    ranks by the same content the dense encoder sees.  Ties keep corpus order.
    """
    cap = int(top_k)
    if cap <= 0 or len(chunks) <= cap:
        return list(chunks)
    query_terms = list(dict.fromkeys(_bm25_tokens(query)))
    if not query_terms:
        return list(chunks[:cap])
    tokenized = [_bm25_tokens(chunk.embed_input) for chunk in chunks]
    doc_count = len(tokenized)
    avg_len = sum(len(tokens) for tokens in tokenized) / max(1, doc_count)
    doc_freq = {
        term: sum(1 for tokens in tokenized if term in tokens)
        for term in query_terms
    }
    k1, b = 1.5, 0.75
    scored: list[tuple[float, int, CodeChunk]] = []
    for index, (chunk, tokens) in enumerate(zip(chunks, tokenized)):
        length = len(tokens)
        frequencies: dict[str, int] = {}
        for token in tokens:
            if token in doc_freq:
                frequencies[token] = frequencies.get(token, 0) + 1
        score = 0.0
        for term in query_terms:
            tf = frequencies.get(term, 0)
            if not tf:
                continue
            df = doc_freq.get(term, 0)
            idf = math.log(1.0 + (doc_count - df + 0.5) / (df + 0.5))
            denom = tf + k1 * (1.0 - b + b * length / max(1.0, avg_len))
            score += idf * tf * (k1 + 1.0) / denom
        scored.append((score, index, chunk))
    scored.sort(key=lambda item: (-item[0], item[1]))
    return [chunk for _score, _index, chunk in scored[:cap]]



def repo_fingerprint(
    files: Iterable[tuple[str, Path]],
    *,
    digest_cache: dict[str, list[Any]] | None = None,
) -> str:
    """Content fingerprint over the admitted corpus.

    The previous version hashed ``(relpath, size)`` only, so a same-size edit
    left the cache key unchanged: the index could answer from vectors built for
    different code. Identity now comes from the file bytes, with a stat-keyed
    digest cache so a warm run hashes only files whose size/mtime changed.

    ``digest_cache`` maps ``relpath`` to ``[size, mtime_ns, sha256]`` and is
    updated in place; callers persist it next to the index cache.
    """
    parts: list[str] = [INDEX_SCHEMA]
    for rel, path in files:
        digest = "-1"
        try:
            stat = path.stat()
        except OSError:
            parts.append(f"{rel}\x00{digest}")
            continue
        cached = (digest_cache or {}).get(rel)
        if (
            isinstance(cached, list)
            and len(cached) >= 3
            and int(cached[0]) == stat.st_size
            and int(cached[1]) == stat.st_mtime_ns
            and isinstance(cached[2], str)
        ):
            digest = cached[2]
        else:
            try:
                digest = sha256_bytes(path.read_bytes())
            except OSError:
                digest = "-1"
            if digest_cache is not None:
                digest_cache[rel] = [stat.st_size, stat.st_mtime_ns, digest]
        parts.append(f"{rel}\x00{digest}")
    return sha256_bytes("\n".join(parts).encode("utf-8"))[:32]


def legacy_repo_fingerprints(
    files: Iterable[tuple[str, Path]],
) -> list[str]:
    """Fingerprints produced by schema-3 and earlier cache keys.

    Schema 3 used ``(relpath, size)`` pairs prefixed with its own schema string;
    a schema bump changes that prefix, so the old corpus file survives under an
    older name. Without this probe a schema bump would look like an ordinary
    miss and silently rebuild the whole corpus with paid embedding calls.
    """

    pairs: list[str] = []
    for rel, path in files:
        try:
            size = path.stat().st_size
        except OSError:
            size = -1
        pairs.append(f"{rel}\x00{size}")
    body = "\n".join(pairs).encode("utf-8")
    variants = ["semantic-code-index/3", ""]
    return [sha256_bytes(f"{prefix}\n".encode("utf-8") + body)[:32]
            if prefix else sha256_bytes(body)[:32]
            for prefix in variants]


class CacheStatus(str, Enum):
    """Why a cache is (not) usable. Only ``VALID`` avoids a rebuild question."""

    VALID = "valid"
    MISSING = "missing"
    CORRUPT = "corrupt"
    SCHEMA_MISMATCH = "schema_mismatch"
    MODEL_MISMATCH = "model_mismatch"
    IDENTITY_UNKNOWN = "identity_unknown"
    ACCESS_DENIED = "access_denied"


def _chunks_digest(chunk_payload: Sequence[dict[str, Any]]) -> str:
    """Full SHA-256 over the canonical chunk list (the actual model input)."""

    canonical = json.dumps(
        list(chunk_payload), ensure_ascii=False, sort_keys=True,
        separators=(",", ":"),
    )
    return sha256_bytes(canonical.encode("utf-8"))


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
        prefilter_query: str = "",
        bm25_prefilter_top_k: int = 0,
    ) -> None:
        self.source_root = Path(source_root).resolve()
        self.browser = browser
        self.client = client
        self.cache_dir = Path(cache_dir)
        self.prefilter_query = str(prefilter_query or "")
        self.bm25_prefilter_top_k = max(0, int(bm25_prefilter_top_k))
        self._prefilter_active = bool(
            self.prefilter_query.strip() and self.bm25_prefilter_top_k > 0)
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
        # A model *name* is not a deployment version. Record the distinction
        # explicitly instead of implying that ``bge-m3`` pins the weights.
        self.model_deployment = str(
            getattr(client, "deployment_identity", "") or "unknown")
        self._block_cache_identity = identity_for(
            self.model_tag, self.model_deployment)
        self._block_cache_path = (
            self.cache_dir / f"blocks-{self._block_cache_identity[:16]}.sqlite3")
        self._chunks: list[CodeChunk] = []
        self._matrix: Any = None
        self._fingerprint = ""
        self._cache_identity: dict[str, Any] = {}
        self._built = False
        self._status = "not_built"
        self._reason = ""
        self.telemetry: dict[str, Any] = {
            "schema": INDEX_SCHEMA,
            "input_format": INDEX_FORMAT,
            "status": "not_built",
            "cache_hit": False,
            "cache_status": None,
            "cache_identity": {},
            "requires_rebuild": False,
            "chunks": 0,
            "chunks_before_bm25": 0,
            "chunks_after_bm25": 0,
            "files_scanned": 0,
            "build_seconds": 0.0,
            "embed_calls": 0,
            "block_cache_hits": 0,
            "block_cache_misses": 0,
            "block_embed_texts": 0,
            "search_calls": 0,
            "tool_calls": 0,
            "prebrief_calls": 0,
            "bm25_prefilter": None,
            "reason": "",
        }

    # ------------------------------------------------------------------ cache
    def _cache_paths(self, fingerprint: str) -> tuple[Path, Path]:
        stem = f"{fingerprint}_{self.model_tag}"
        if self._prefilter_active:
            query_tag = sha256_bytes(self.prefilter_query.encode("utf-8"))[:12]
            stem += f"_bm25-{query_tag}-{self.bm25_prefilter_top_k}"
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
        """Build or load the index once; returns the telemetry snapshot.

        Only a *missing* cache may be built here. A corrupt cache, a schema or
        model change, or an unknown identity is reported and left alone: the
        audit's rule is that an anomaly must never silently turn into paid
        embedding calls.
        """
        if self._built:
            return dict(self.telemetry)
        began = time.perf_counter()
        files = self._candidate_files()
        self.telemetry["files_scanned"] = len(files)
        if not files:
            return self._fail("no_source_files")
        digests = self._load_digest_cache()
        self._fingerprint = repo_fingerprint(files, digest_cache=digests)
        self._save_digest_cache(digests)
        vectors_path, chunks_path = self._cache_paths(self._fingerprint)
        status = self._load_cache(vectors_path, chunks_path)
        self.telemetry["cache_status"] = status.value
        if status is CacheStatus.VALID:
            self._built = True
            self._status = "ready"
            self.telemetry.update({
                "status": "ready",
                "cache_hit": True,
                "chunks": len(self._chunks),
                "build_seconds": round(time.perf_counter() - began, 3),
                "repo_fingerprint": self._fingerprint,
                "cache_identity": dict(self._cache_identity),
            })
            return dict(self.telemetry)
        if status is not CacheStatus.MISSING:
            self.telemetry["requires_rebuild"] = True
            return self._fail(
                f"cache_{status.value}",
                detail=str(chunks_path.name),
                cache_status=status,
            )
        legacy = self._probe_legacy_cache(files)
        if legacy is not None:
            legacy_status, legacy_path = legacy
            # A schema-3 corpus under the old filename is *not* a miss: rebuilding
            # it would re-embed every chunk at full price. Report and stop.
            self.telemetry["requires_rebuild"] = True
            self.telemetry["legacy_cache"] = {
                "schema": legacy_status.value,
                "file": legacy_path.name,
            }
            return self._fail(
                f"cache_{legacy_status.value}",
                detail=f"legacy:{legacy_path.name}",
                cache_status=legacy_status,
            )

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
        chunks_before = len(chunks)
        if self._prefilter_active:
            # Record the selection even when the corpus is already smaller than
            # the cap: ``before == after`` is a real observation, not "BM25 was
            # never configured". The old telemetry left this ``None`` and made
            # manifests look like the prefilter had not run.
            if chunks_before > self.bm25_prefilter_top_k:
                chunks = _bm25_prefilter_chunks(
                    chunks, self.prefilter_query, self.bm25_prefilter_top_k)
            self.telemetry["bm25_prefilter"] = {
                "query_sha256": sha256_bytes(
                    self.prefilter_query.encode("utf-8")),
                "top_k": self.bm25_prefilter_top_k,
                "before": chunks_before,
                "after": len(chunks),
                "active": True,
            }
        self.telemetry["chunks_before_bm25"] = chunks_before
        self.telemetry["chunks_after_bm25"] = len(chunks)
        chunks.sort(key=lambda c: (c.relpath, c.start_line))
        try:
            with ChunkVectorCache(
                self._block_cache_path,
                identity=self._block_cache_identity,
            ) as block_cache:
                raw_vectors, block_stats = block_cache.embed_missing(
                    [(c.embed_input, c.embed_input) for c in chunks],
                    self.client,
                    batch_size=self.embed_batch_size,
                    client_kwargs={"contains_source": True},
                )
        except ChunkCacheError as exc:
            return self._fail(
                f"block_cache_{exc.reason}", detail=exc.detail)
        except (RemoteCallDenied, SpendBlocked) as exc:
            return self._fail(
                "source_upload_denied" if isinstance(exc, RemoteCallDenied)
                else "spend_blocked",
                detail=str(getattr(exc, "reason", type(exc).__name__)),
            )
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
            "embed_calls": 1 if block_stats["block_embed_texts"] else 0,
            **block_stats,
        })
        return dict(self.telemetry)

    def _fail(
        self,
        reason: str,
        *,
        detail: str = "",
        cache_status: CacheStatus | None = None,
    ) -> dict[str, Any]:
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
        if cache_status is not None:
            self.telemetry["cache_status"] = cache_status.value
        return dict(self.telemetry)

    # ------------------------------------------------------------ digest cache
    def _digest_cache_path(self) -> Path:
        return self.cache_dir / DIGEST_CACHE_NAME

    def _load_digest_cache(self) -> dict[str, list[Any]]:
        try:
            payload = json.loads(
                self._digest_cache_path().read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        if not isinstance(payload, dict):
            return {}
        return {
            str(key): value for key, value in payload.items()
            if isinstance(value, list)
        }

    def _save_digest_cache(self, digests: dict[str, list[Any]]) -> None:
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            self._digest_cache_path().write_text(
                json.dumps(digests, ensure_ascii=False), encoding="utf-8")
        except OSError:
            # The digest cache only saves work; losing it costs hashing time,
            # never correctness.
            return

    def _probe_legacy_cache(
        self, files: list[tuple[str, Path]],
    ) -> tuple[CacheStatus, Path] | None:
        """Look for this corpus cached under an older schema-3 filename.

        Only a fingerprint match counts: the cache directory holds many corpora
        that share one model tag, so scanning by tag alone would mislabel another
        repository's cache as ours and block a legitimate first build.
        """

        for fingerprint in legacy_repo_fingerprints(files):
            _vectors, chunks = self._cache_paths(fingerprint)
            if not chunks.is_file():
                continue
            try:
                payload = json.loads(chunks.read_text(encoding="utf-8"))
            except PermissionError:
                return CacheStatus.ACCESS_DENIED, chunks
            except (OSError, ValueError):
                return CacheStatus.CORRUPT, chunks
            if not isinstance(payload, dict):
                return CacheStatus.CORRUPT, chunks
            schema = payload.get("schema")
            if isinstance(schema, str) and schema != INDEX_SCHEMA:
                return CacheStatus.SCHEMA_MISMATCH, chunks
            return CacheStatus.IDENTITY_UNKNOWN, chunks
        return None

    # ------------------------------------------------------------------- cache
    def _load_cache(self, vectors_path: Path, chunks_path: Path) -> CacheStatus:
        """Validate the cache and classify *why* it is unusable.

        Returning a status (instead of a bool) is the fix for COST-12: a corrupt
        cache used to be indistinguishable from an absent one, so the next step
        silently rebuilt it with paid embedding calls.
        """

        if not chunks_path.is_file():
            return CacheStatus.MISSING
        if not vectors_path.is_file():
            # The chunk manifest is written last; its presence without vectors
            # is a half-published pair, not an ordinary miss.
            return CacheStatus.CORRUPT
        try:
            payload = json.loads(chunks_path.read_text(encoding="utf-8"))
        except PermissionError:
            return CacheStatus.ACCESS_DENIED
        except (OSError, ValueError) as exc:
            LOGGER.warning("semantic cache unreadable: %s", type(exc).__name__)
            return CacheStatus.CORRUPT
        if not isinstance(payload, dict):
            return CacheStatus.CORRUPT
        if payload.get("schema") != INDEX_SCHEMA:
            return CacheStatus.SCHEMA_MISMATCH
        if payload.get("input_format") != INDEX_FORMAT:
            return CacheStatus.IDENTITY_UNKNOWN
        if str(payload.get("model") or "") != self.model_tag:
            return CacheStatus.MODEL_MISMATCH
        # A model name is not a deployment version: only an exact match (or
        # unknown == unknown) may reuse embeddings built by another run.
        if str(payload.get("model_deployment") or "unknown") != self.model_deployment:
            return CacheStatus.MODEL_MISMATCH
        raw_chunks = payload.get("chunks")
        if not isinstance(raw_chunks, list):
            return CacheStatus.CORRUPT
        recorded_digest = payload.get("input_digest")
        recorded_vectors = payload.get("vectors_sha256")
        if not isinstance(recorded_digest, str) or not isinstance(recorded_vectors, str):
            return CacheStatus.IDENTITY_UNKNOWN
        if _chunks_digest(raw_chunks) != recorded_digest:
            return CacheStatus.CORRUPT
        try:
            if sha256_bytes(vectors_path.read_bytes()) != recorded_vectors:
                return CacheStatus.CORRUPT
            matrix = _load_matrix(vectors_path)
        except PermissionError:
            return CacheStatus.ACCESS_DENIED
        except Exception as exc:  # noqa: BLE001 - a corrupt cache is not a miss
            LOGGER.warning("semantic vectors unreadable: %s", type(exc).__name__)
            return CacheStatus.CORRUPT
        chunks = []
        try:
            chunks = [CodeChunk.from_dict(item) for item in raw_chunks]
        except (TypeError, ValueError, KeyError):
            return CacheStatus.CORRUPT
        shape = getattr(matrix, "shape", (0, 0))
        if shape[0] != len(chunks) or shape[1] != payload.get("vector_dim"):
            return CacheStatus.CORRUPT
        self._chunks = chunks
        self._matrix = matrix
        self._cache_identity = {
            "input_digest": recorded_digest,
            "vectors_sha256": recorded_vectors,
            "vector_dim": int(shape[1]),
            "vector_dtype": str(payload.get("vector_dtype") or "unknown"),
            "model_deployment": str(payload.get("model_deployment") or "unknown"),
            "created_at": payload.get("created_at"),
        }
        # A cache hit must expose the same build telemetry as the original
        # build. Otherwise a manifest silently reports 0 BM25/block-cache
        # activity merely because the vectors came from disk.
        build = payload.get("build_telemetry")
        if isinstance(build, dict):
            for key in (
                "chunks_before_bm25",
                "chunks_after_bm25",
                "bm25_prefilter",
                "block_cache_hits",
                "block_cache_misses",
                "block_embed_texts",
            ):
                if key in build:
                    self.telemetry[key] = build[key]
        if not self.telemetry.get("chunks_before_bm25"):
            self.telemetry["chunks_before_bm25"] = len(chunks)
        if not self.telemetry.get("chunks_after_bm25"):
            self.telemetry["chunks_after_bm25"] = len(chunks)
        return CacheStatus.VALID

    def _write_cache(self, vectors_path: Path, chunks_path: Path) -> bool:
        """Publish the pair with the chunk manifest as the commit marker.

        The vectors land first (via ``os.replace``), the manifest last. A crash
        between the two leaves a visible half-pair that :meth:`_load_cache`
        classifies as ``CORRUPT`` instead of an innocent ``MISSING``, so the
        next run reports it rather than silently paying for a rebuild.
        """
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            vectors_tmp = vectors_path.with_name(
                vectors_path.name[: -len(".npz")] + ".tmp.npz")
            _save_matrix(vectors_tmp, self._matrix)
            os.replace(vectors_tmp, vectors_path)
            chunk_payload = [chunk.to_dict() for chunk in self._chunks]
            shape = getattr(self._matrix, "shape", (0, 0))
            payload = {
                "schema": INDEX_SCHEMA,
                "input_format": INDEX_FORMAT,
                "model": self.model_tag,
                "embedding_model": getattr(self.client, "embedding_model", ""),
                "model_deployment": self.model_deployment,
                "repo_fingerprint": self._fingerprint,
                "input_digest": _chunks_digest(chunk_payload),
                "vector_dim": int(shape[1]) if len(shape) > 1 else 0,
                "vector_dtype": "float32",
                "vectors_sha256": sha256_bytes(vectors_path.read_bytes()),
                "vectors_bytes": vectors_path.stat().st_size,
                "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "chunk_count": len(self._chunks),
                # Build-time cost/prefilter facts are part of the cache identity
                # payload: a later cache hit can then report the true BM25 and
                # block-cache numbers instead of zeros.
                "build_telemetry": {
                    "chunks_before_bm25": int(
                        self.telemetry.get("chunks_before_bm25") or len(self._chunks)),
                    "chunks_after_bm25": int(
                        self.telemetry.get("chunks_after_bm25") or len(self._chunks)),
                    "bm25_prefilter": self.telemetry.get("bm25_prefilter"),
                    "block_cache_hits": int(self.telemetry.get("block_cache_hits") or 0),
                    "block_cache_misses": int(self.telemetry.get("block_cache_misses") or 0),
                    "block_embed_texts": int(self.telemetry.get("block_embed_texts") or 0),
                },
                "chunks": chunk_payload,
            }
            chunks_tmp = chunks_path.with_name(chunks_path.name + ".tmp")
            chunks_tmp.write_text(
                json.dumps(payload, ensure_ascii=False), encoding="utf-8")
            os.replace(chunks_tmp, chunks_path)
            self._cache_identity = {
                "input_digest": payload["input_digest"],
                "vectors_sha256": payload["vectors_sha256"],
                "vector_dim": payload["vector_dim"],
                "vector_dtype": payload["vector_dtype"],
                "model_deployment": payload["model_deployment"],
                "created_at": payload["created_at"],
            }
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
            # The query is public advisory text, not target source: it gets its
            # own export decision at the client boundary.
            query_vector = self.client.embed_texts(
                [text], contains_source=False)[0]
        except (RemoteCallDenied, SpendBlocked) as exc:
            return {
                "status": "remote_denied",
                "reason": str(getattr(exc, "reason", type(exc).__name__)),
                "results": [],
                "telemetry": self.telemetry_snapshot(),
            }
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
                top_n=max(1, int(top_k)), contains_source=True)
            ranked = [(candidates[idx], score) for idx, score in order]
        except (RemoteCallDenied, SpendBlocked) as exc:
            # A denied rerank still has usable vector order, but the trace must
            # say "blocked", not "unavailable": the two have different owners.
            rerank_status = "blocked"
            rerank_reason = str(getattr(exc, "reason", type(exc).__name__))
            ranked = [(chunk, vector_scores.get(index, 0.0))
                      for index, chunk in enumerate(candidates)][: max(1, int(top_k))]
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
    "CacheStatus",
    "CodeChunk",
    "INDEX_FORMAT",
    "INDEX_SCHEMA",
    "SemanticCodeIndex",
    "chunk_file",
    "repo_fingerprint",
]