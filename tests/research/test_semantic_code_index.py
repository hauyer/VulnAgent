"""Offline tests for the semantic code index, the browser tool and the neural
candidate reranker.

No gateway is contacted: both the index and the reranker accept duck-typed
clients, so the tests inject deterministic fakes and assert on the *contract*
(chunking, cache reuse, anchors, RRF ordering, fail-open behaviour).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from vulnagent.research.code_browser import WorkspaceCodeBrowser
from vulnagent.research.neural_candidate_reranker import (
    NeuralCandidateReranker,
    build_card_text,
)
from vulnagent.research.semantic_code_index import (
    MAX_CHUNK_LINES,
    MIN_CHUNK_LINES,
    CodeChunk,
    SemanticCodeIndex,
    _bm25_prefilter_chunks,
    chunk_file,
    legacy_repo_fingerprints,
    repo_fingerprint,
)

PY_SOURCE = '''
import os
import subprocess

UPLOAD_DIR = "/srv/uploads"


def _log(message):
    print(message)


def run_command(cmd):
    """Execute a shell command from user input."""
    _log("running")
    return subprocess.check_output(cmd, shell=True)


def safe_join(base, name):
    joined = os.path.join(base, name)
    return os.path.normpath(joined)


def read_config(path):
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()
'''.strip("\n").splitlines()

TS_SOURCE = '''
import { Router } from "express";
const router = Router();

router.get("/files/:name", async (req, res) => {
  const target = path.join(UPLOAD_DIR, req.params.name);
  const body = await fs.readFile(target, "utf8");
  res.send(body);
});

export function handleUpload(req, res) {
  const dest = path.join(UPLOAD_DIR, req.body.filename);
  fs.writeFileSync(dest, req.body.content);
  res.json({ ok: true });
}
'''.strip("\n").splitlines()

GO_SOURCE = '''
package handler

import (
	"os"
)

// LoadConfig reads an arbitrary path supplied by the caller.
func LoadConfig(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func WriteLog(dest string, body []byte) error {
	return os.WriteFile(dest, body, 0o644)
}
'''.strip("\n").splitlines()


class FakeRetrieval:
    """Deterministic stand-in for :class:`NeuralRetrievalClient`."""

    embedding_model = "bge-m3"
    model_tag = "bge-m3"

    def __init__(self, *, fail_embed: bool = False, fail_rerank: bool = False) -> None:
        self.embed_calls = 0
        self.rerank_calls = 0
        self.embedded_texts: list[str] = []
        self.fail_embed = fail_embed
        self.fail_rerank = fail_rerank

    @staticmethod
    def _vector(text: str) -> list[float]:
        low = text.lower()
        return [
            float(len(text) % 97),
            float(low.count("exec") + low.count("subprocess") + low.count("shell")),
            float(low.count("path") + low.count("file") + low.count("read")),
            float(low.count("router") + low.count("route") + low.count("handler")),
            1.0,
        ]

    def embed_texts(self, texts, *, batch_size: int = 32, **kwargs):
        from vulnagent.llm.retrieval_client import RetrievalError

        if self.fail_embed:
            raise RetrievalError("timeout", "fake")
        self.embed_calls += 1
        self.embedded_texts.extend(texts)
        return [self._vector(text) for text in texts]

    def rerank(self, query, documents, *, top_n=None, **kwargs):
        from vulnagent.llm.retrieval_client import RetrievalError

        if self.fail_rerank:
            raise RetrievalError("server_error", "fake", status=503)
        self.rerank_calls += 1
        scored = []
        for index, document in enumerate(documents):
            low = document.lower()
            score = 0.0
            for token in ("exec", "subprocess", "shell", "write", "read", "path"):
                if token in low:
                    score += 0.1
            if "def " in low or "function" in low:
                score += 0.05
            scored.append((index, round(score, 4)))
        scored.sort(key=lambda item: (-item[1], item[0]))
        return scored[:top_n] if top_n else scored


def _make_repo(root: Path) -> Path:
    (root / "src").mkdir(parents=True)
    (root / "src" / "runner.py").write_text("\n".join(PY_SOURCE) + "\n", encoding="utf-8")
    (root / "src" / "routes.ts").write_text("\n".join(TS_SOURCE) + "\n", encoding="utf-8")
    (root / "src" / "config.go").write_text("\n".join(GO_SOURCE) + "\n", encoding="utf-8")
    (root / "src" / "runner_test.py").write_text(
        "def test_exec():\n    assert True\n", encoding="utf-8")
    return root


def test_chunk_file_splits_functions_in_three_languages() -> None:
    py_chunks = chunk_file("src/runner.py", PY_SOURCE)
    assert {chunk.symbol for chunk in py_chunks} >= {"run_command", "safe_join"}
    for chunk in py_chunks:
        span = chunk.end_line - chunk.start_line + 1
        assert MIN_CHUNK_LINES <= span <= MAX_CHUNK_LINES
        assert chunk.relpath == "src/runner.py"
        assert chunk.text.strip()

    ts_chunks = chunk_file("src/routes.ts", TS_SOURCE)
    assert ts_chunks, "TypeScript functions must be chunked"
    assert any("Upload" in chunk.symbol or "handle" in chunk.symbol.lower()
               for chunk in ts_chunks)

    go_chunks = chunk_file("src/config.go", GO_SOURCE)
    assert any(chunk.symbol == "LoadConfig" for chunk in go_chunks)


def test_repo_fingerprint_tracks_paths_and_sizes(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    files = sorted((p.relative_to(repo).as_posix(), p) for p in repo.rglob("*.py"))
    first = repo_fingerprint(files)
    assert first == repo_fingerprint(files)
    (repo / "src" / "runner.py").write_text("\n".join(PY_SOURCE) + "\n# extra\n",
                                            encoding="utf-8")
    assert repo_fingerprint(files) != first


def test_changed_file_reuses_unchanged_chunk_vectors(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "repo")
    cache = tmp_path / "cache"
    first_client = FakeRetrieval()
    first = SemanticCodeIndex(
        repo, WorkspaceCodeBrowser(repo), first_client,
        cache_dir=cache, max_chunks=50)
    initial = first.ensure_indexed()
    assert initial["status"] == "ready"

    runner = repo / "src" / "runner.py"
    runner.write_text(
        runner.read_text(encoding="utf-8").replace(
            "return os.path.normpath(joined)",
            "return os.path.normpath(joined)  # changed body",
        ),
        encoding="utf-8",
    )
    second_client = FakeRetrieval()
    second = SemanticCodeIndex(
        repo, WorkspaceCodeBrowser(repo), second_client,
        cache_dir=cache, max_chunks=50)
    rebuilt = second.ensure_indexed()
    assert rebuilt["status"] == "ready"
    assert rebuilt["block_cache_hits"] > 0
    assert rebuilt["block_cache_misses"] >= 1
    assert second_client.embed_calls == 1
    assert len(second_client.embedded_texts) < initial["chunks"]
    assert list(cache.glob("blocks-*.sqlite3"))


def test_index_builds_then_reuses_disk_cache(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "repo")
    cache = tmp_path / "cache"
    client = FakeRetrieval()
    browser = WorkspaceCodeBrowser(repo)
    index = SemanticCodeIndex(repo, browser, client, cache_dir=cache, max_chunks=50)
    telemetry = index.ensure_indexed()

    assert telemetry["status"] == "ready"
    assert telemetry["cache_hit"] is False
    assert telemetry["chunks"] >= 3
    assert client.embed_calls == 1
    # Test files are never indexed.
    assert all("_test.py" not in chunk.relpath for chunk in index._chunks)
    assert list(cache.glob("*.vectors.npz")) and list(cache.glob("*.chunks.json"))

    # A second index over the same repo must not embed again.
    client2 = FakeRetrieval()
    index2 = SemanticCodeIndex(repo, WorkspaceCodeBrowser(repo), client2,
                               cache_dir=cache, max_chunks=50)
    telemetry2 = index2.ensure_indexed()
    assert telemetry2["cache_hit"] is True
    assert client2.embed_calls == 0
    assert telemetry2["chunks"] == telemetry["chunks"]


def test_index_corrupt_cache_is_reported_not_rebuilt(tmp_path: Path) -> None:
    """A damaged cache must never silently turn into paid embedding calls."""
    repo = _make_repo(tmp_path / "repo")
    cache = tmp_path / "cache"
    client = FakeRetrieval()
    index = SemanticCodeIndex(repo, WorkspaceCodeBrowser(repo), client,
                              cache_dir=cache, max_chunks=50)
    index.ensure_indexed()
    for chunks_file in cache.glob("*.chunks.json"):
        chunks_file.write_text("{not json", encoding="utf-8")
    client2 = FakeRetrieval()
    index2 = SemanticCodeIndex(repo, WorkspaceCodeBrowser(repo), client2,
                               cache_dir=cache, max_chunks=50)
    telemetry = index2.ensure_indexed()
    assert telemetry["status"] == "unavailable"
    assert telemetry["reason"] == "cache_corrupt"
    assert telemetry["cache_status"] == "corrupt"
    assert telemetry["requires_rebuild"] is True
    assert telemetry["cache_hit"] is False
    assert client2.embed_calls == 0


def test_legacy_schema_corpus_is_reported_not_rebuilt(tmp_path: Path) -> None:
    """A schema-3 corpus lives under an older filename: it is not a miss."""

    import hashlib
    import json

    repo = _make_repo(tmp_path / "repo")
    cache = tmp_path / "cache"
    index = SemanticCodeIndex(repo, WorkspaceCodeBrowser(repo), FakeRetrieval(),
                              cache_dir=cache, max_chunks=50)
    index.ensure_indexed()

    # Rebuild the schema-3 key exactly as the previous release did.
    files = index._candidate_files()
    pairs = [f"{rel}\x00{path.stat().st_size}" for rel, path in files]
    legacy_body = "\n".join(pairs)
    legacy_fp = hashlib.sha256(
        ("semantic-code-index/3\n" + legacy_body).encode("utf-8")
    ).hexdigest()[:32]
    assert legacy_fp in legacy_repo_fingerprints(files)

    for chunks_file in cache.glob("*.chunks.json"):
        payload = json.loads(chunks_file.read_text(encoding="utf-8"))
        payload["schema"] = "semantic-code-index/3"
        chunks_file.write_text(json.dumps(payload), encoding="utf-8")
        chunks_file.rename(cache / f"{legacy_fp}_{index.model_tag}.chunks.json")
    for vectors_file in cache.glob("*.vectors.npz"):
        vectors_file.rename(cache / f"{legacy_fp}_{index.model_tag}.vectors.npz")

    client = FakeRetrieval()
    probe = SemanticCodeIndex(repo, WorkspaceCodeBrowser(repo), client,
                              cache_dir=cache, max_chunks=50)
    telemetry = probe.ensure_indexed()
    assert telemetry["status"] == "unavailable"
    assert telemetry["cache_status"] == "schema_mismatch"
    assert telemetry["reason"] == "cache_schema_mismatch"
    assert telemetry["requires_rebuild"] is True
    assert client.embed_calls == 0


def test_search_on_a_cache_hit_still_spends_remote_requests(tmp_path: Path) -> None:
    """T25: a cache hit only saves the *index build*; queries still cost."""

    repo = _make_repo(tmp_path / "repo")
    cache = tmp_path / "cache"
    client = FakeRetrieval()
    SemanticCodeIndex(repo, WorkspaceCodeBrowser(repo), client,
                      cache_dir=cache, max_chunks=50).ensure_indexed()
    assert client.embed_calls == 1

    warm_client = FakeRetrieval()
    warm = SemanticCodeIndex(repo, WorkspaceCodeBrowser(repo), warm_client,
                             cache_dir=cache, max_chunks=50)
    telemetry = warm.ensure_indexed()
    assert telemetry["cache_hit"] is True
    assert warm_client.embed_calls == 0
    assert warm_client.rerank_calls == 0

    outcome = warm.search("shell command execution from user input", top_k=3)
    assert outcome["status"] == "ok"
    # Index reuse did not skip the query embedding or the rerank call.
    assert warm_client.embed_calls == 1
    assert warm_client.rerank_calls == 1


class _DeployedRetrieval(FakeRetrieval):
    """Fake client with an explicit deployment identity (COST-10)."""

    def __init__(self, deployment: str) -> None:
        super().__init__()
        self.deployment_identity = deployment


def test_same_model_name_with_another_deployment_is_a_mismatch(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "repo")
    cache = tmp_path / "cache"
    SemanticCodeIndex(repo, WorkspaceCodeBrowser(repo),
                      _DeployedRetrieval("image@sha256:aaa"), cache_dir=cache,
                      max_chunks=50).ensure_indexed()

    other = _DeployedRetrieval("image@sha256:bbb")
    index = SemanticCodeIndex(repo, WorkspaceCodeBrowser(repo), other,
                              cache_dir=cache, max_chunks=50)
    telemetry = index.ensure_indexed()
    assert telemetry["cache_status"] == "model_mismatch"
    assert telemetry["requires_rebuild"] is True
    assert other.embed_calls == 0


def test_search_returns_anchors_and_rerank_scores(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "repo")
    index = SemanticCodeIndex(repo, WorkspaceCodeBrowser(repo), FakeRetrieval(),
                              cache_dir=tmp_path / "cache", max_chunks=50)
    outcome = index.search("shell command execution from user input", top_k=3)
    assert outcome["status"] == "ok"
    results = outcome["results"]
    assert 1 <= len(results) <= 3
    top = results[0]
    assert top["anchor"].startswith(top["relpath"])
    assert ":" in top["anchor"] and "-" in top["anchor"]
    assert "run_command" in top["symbol"] or top["relpath"].endswith(".py")
    assert outcome["telemetry"]["search_calls"] == 1


def test_search_fails_open_on_embedding_error(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "repo")
    index = SemanticCodeIndex(repo, WorkspaceCodeBrowser(repo),
                              FakeRetrieval(fail_embed=True),
                              cache_dir=tmp_path / "cache", max_chunks=50)
    outcome = index.search("anything")
    assert outcome["status"] == "unavailable"
    assert outcome["results"] == []
    assert index.telemetry_snapshot()["status"] == "unavailable"


def test_search_degrades_to_vector_order_when_rerank_fails(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "repo")
    index = SemanticCodeIndex(repo, WorkspaceCodeBrowser(repo),
                              FakeRetrieval(fail_rerank=True),
                              cache_dir=tmp_path / "cache", max_chunks=50)
    outcome = index.search("shell command execution", top_k=3)
    assert outcome["status"] == "ok"
    assert outcome["telemetry"]["rerank_status"] == "unavailable"
    assert outcome["results"]


def test_prebrief_uses_public_fields_only_and_skips_tests(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "repo")
    index = SemanticCodeIndex(repo, WorkspaceCodeBrowser(repo), FakeRetrieval(),
                              cache_dir=tmp_path / "cache", max_chunks=50)
    public = {
        "vuln_title": "OS command injection in Runner via cmd parameter",
        "project": "demo",
        "vuln_category_l1": "CWE-78",
        "vuln_category_l2": "OS Command Injection",
    }
    text, files, meta = index.prebrief(public, top_k=5)
    assert "SEMANTIC PREBRIEF" in text
    assert files
    assert all("_test.py" not in rel for rel in files)
    assert meta["status"] == "ok"
    assert [item["query"] for item in meta["per_query"]] == ["entry", "sink"]


def test_browser_tool_only_exists_when_wired(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "repo")
    browser = WorkspaceCodeBrowser(repo)

    assert "code.semantic_search" not in browser.tool_schemas()
    assert "code.semantic_search" not in browser.tool_descriptions()
    assert "code.semantic_search" not in browser.as_async_tools()

    index = SemanticCodeIndex(repo, browser, FakeRetrieval(),
                              cache_dir=tmp_path / "cache", max_chunks=50)
    browser.semantic_index = index

    assert "code.semantic_search" in browser.tool_schemas(include_semantic=True)
    assert "code.semantic_search" in browser.tool_descriptions(include_semantic=True)
    tools = browser.as_async_tools(include_semantic=True)
    assert "code.semantic_search" in tools

    payload = asyncio.run(tools["code.semantic_search"](query="run shell command", top_k=3))
    assert payload["status"] == "ok"
    assert payload["hits"] >= 1
    assert "runner.py" in payload["results_text"]
    assert index.telemetry_snapshot()["tool_calls"] == 1


def test_browser_tool_reports_unavailable_without_index(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "repo")
    browser = WorkspaceCodeBrowser(repo)
    assert browser.semantic_search("q")["status"] == "unavailable"


def test_card_text_carries_real_windows_and_budget() -> None:
    card = build_card_text(
        entry_file="src/routes.ts",
        entry_line=5,
        sink_file="src/store.ts",
        sink_line=42,
        origin="interactive_code_browser:dual_consensus",
        entry_window="5 router.get('/files/:name'",
        sink_window="42 fs.writeFileSync(dest, body)",
        route_slice="path_traversal",
        guard_summary="none",
    )
    assert "src/routes.ts:5" in card
    assert "SINK (src/store.ts)" in card
    assert "guards=none" in card
    assert len(card) <= 1500


def _records() -> list[dict[str, object]]:
    return [
        {"key": ("src/routes.ts", 4, "src/store.ts", 8), "origin": "dual_consensus"},
        {"key": ("src/routes.ts", 12, "src/store.ts", 8), "origin": "dual_consensus"},
        {"key": ("src/util.ts", 3, "src/store.ts", 8), "origin": "ast_sink_anchor"},
    ]


def test_neural_reranker_is_lossless_and_records_ranks(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "repo")
    client = FakeRetrieval()
    reranker = NeuralCandidateReranker(client, repo)
    records = _records()

    ordered, telemetry = reranker.rerank(records, "path traversal upload write")
    assert telemetry["status"] == "ok"
    assert telemetry["scored"] == 3
    assert len(ordered) == len(records)
    assert {tuple(rec["key"]) for rec in ordered} == {tuple(rec["key"]) for rec in records}
    for rec in ordered:
        assert rec["neural_rank"] is not None
        assert rec["heuristic_rank"] is not None
        assert isinstance(rec["neural_rerank_score"], float)
    assert telemetry["score_max"] >= telemetry["score_min"]


def test_neural_reranker_fails_open(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "repo")
    reranker = NeuralCandidateReranker(FakeRetrieval(fail_rerank=True), repo)
    records = _records()
    ordered, telemetry = reranker.rerank(records, "query")
    assert telemetry["status"] == "unavailable"
    assert ordered == records


def test_neural_reranker_fusions_are_deterministic(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "repo")
    reranker = NeuralCandidateReranker(FakeRetrieval(), repo)
    first, _ = reranker.rerank(_records(), "path traversal")
    second, _ = reranker.rerank(_records(), "path traversal")
    assert [tuple(rec["key"]) for rec in first] == [tuple(rec["key"]) for rec in second]


def test_neural_reranker_reorders_finding_dicts(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "repo")
    reranker = NeuralCandidateReranker(FakeRetrieval(), repo)
    findings = [
        {
            "origin": "interactive_code_browser",
            "entry_point": {"file": "src/routes.ts", "line": 4},
            "critical_operation": {"file": "src/store.ts", "line": 8},
        },
        {
            "origin": "interactive_code_browser:verifier",
            "entry_point": {"file": "src/util.ts", "line": 3},
            "critical_operation": {"file": "src/store.ts", "line": 8},
        },
    ]
    ordered = reranker.rerank_findings(findings, "query")
    assert len(ordered) == 2
    assert {item["entry_point"]["file"] for item in ordered} == {"src/routes.ts", "src/util.ts"}
    assert reranker.last_telemetry["status"] == "ok"


def test_embed_input_carries_path_and_symbol_header() -> None:
    """The encoder must see ``path :: symbol``; body-only text loses recall."""
    chunks = chunk_file("packages/components/src/httpSecurity.ts", TS_SOURCE)
    assert chunks
    text = chunks[0].embed_input
    assert text.startswith("packages/components/src/httpSecurity.ts :: ")
    assert chunks[0].text in text
    assert len(text) <= 1900
    assert chunks[0].anchor == (
        f"packages/components/src/httpSecurity.ts:"
        f"{chunks[0].start_line}-{chunks[0].end_line}")


def test_index_ignores_non_code_files(tmp_path: Path) -> None:
    """YAML/JSON manifests must never compete with source code for a code query."""
    repo = _make_repo(tmp_path / "repo")
    (repo / "docker").mkdir()
    (repo / "docker" / "docker-compose.yml").write_text(
        "\n".join(f"services:\n  app{i}:\n    image: x\n    ports: ['1:1']"
                  for i in range(20)), encoding="utf-8")
    (repo / "package.json").write_text('{"scripts": {"start": "node x"}}', encoding="utf-8")
    index = SemanticCodeIndex(repo, WorkspaceCodeBrowser(repo), FakeRetrieval(),
                              cache_dir=tmp_path / "cache", max_chunks=50)
    index.ensure_indexed()
    relpaths = {chunk.relpath for chunk in index._chunks}
    assert not any(rel.endswith((".yml", ".yaml", ".json", ".md")) for rel in relpaths)
    assert "src/runner.py" in relpaths


def test_budget_keeps_one_chunk_per_file_before_depth() -> None:
    """A tight cap must not evict a whole file (the Flowise failure mode)."""
    from vulnagent.research.semantic_code_index import _select_within_budget

    low_value = chunk_file("packages/components/nodes/tools/CustomFunction/CustomFunction.ts",
                           TS_SOURCE)
    high_value = chunk_file("src/runner.py", PY_SOURCE)
    assert low_value and high_value

    selected = _select_within_budget([low_value, high_value], budget=2)
    relpaths = {chunk.relpath for chunk in selected}
    assert relpaths == {low_value[0].relpath, high_value[0].relpath}

    # With room left over the surplus is allocated by priority, not by file order.
    wider = _select_within_budget([low_value, high_value], budget=4)
    assert len(wider) == 4
    assert len({chunk.relpath for chunk in wider}) == 2


def test_index_cache_file_is_json_metadata_plus_vectors(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "repo")
    cache = tmp_path / "cache"
    index = SemanticCodeIndex(repo, WorkspaceCodeBrowser(repo), FakeRetrieval(),
                              cache_dir=cache, max_chunks=50)
    index.ensure_indexed()
    payload = json.loads(next(cache.glob("*.chunks.json")).read_text(encoding="utf-8"))
    assert payload["schema"] == "semantic-code-index/4"
    assert payload["input_format"] == "chunks+vectors/2"
    assert payload["model"] == "bge-m3"
    assert payload["chunk_count"] == len(payload["chunks"])
    # Identity is recorded, not implied: chunk digest, vector digest, dimension.
    assert len(payload["input_digest"]) == 64
    assert len(payload["vectors_sha256"]) == 64
    assert payload["vector_dim"] == 5
    assert payload["vector_dtype"] == "float32"
    assert payload["model_deployment"] == "unknown"
    assert next(cache.glob("*.vectors.npz")).is_file()


@pytest.mark.parametrize("bad", ["", "   "])
def test_empty_query_short_circuits(tmp_path: Path, bad: str) -> None:
    repo = _make_repo(tmp_path / "repo")
    index = SemanticCodeIndex(repo, WorkspaceCodeBrowser(repo), FakeRetrieval(),
                              cache_dir=tmp_path / "cache", max_chunks=50)
    assert index.search(bad)["status"] == "empty_query"


def _chunk(index: int, symbol: str, text: str, relpath: str = "") -> CodeChunk:
    return CodeChunk(
        relpath=relpath or f"src/module_{index}.py",
        symbol=symbol,
        start_line=1,
        end_line=20,
        text=text,
        priority=0,
    )


def test_bm25_prefilter_reduces_4000_chunks_to_250_and_keeps_target() -> None:
    chunks = [
        _chunk(index, f"helper_{index}", "def helper(): return None")
        for index in range(3999)
    ]
    target = _chunk(
        9999, "upload_handler",
        "def upload_handler(req):\n    return open(req.params.name)",
        relpath="src/routes/upload.py")
    chunks.append(target)
    selected = _bm25_prefilter_chunks(
        chunks, "path traversal in upload handler req.params.name", 250)
    assert len(selected) == 250
    assert target in selected
    assert selected.index(target) < 20


def test_settings_default_bm25_prefilter_is_250() -> None:
    from vulnagent.settings import Settings

    assert Settings().semantic_bm25_prefilter_top_k == 250
    assert Settings().enable_observation_compaction is True
    # P0-4: zero-growth early stop is opt-in; the default must be off.
    assert Settings().early_stop_zero_growth_turns == 0


def test_bm25_prefilter_disabled_is_a_noop() -> None:
    chunks = [_chunk(index, f"f{index}", "def f(): pass") for index in range(20)]
    assert _bm25_prefilter_chunks(chunks, "anything", 0) == chunks
    assert _bm25_prefilter_chunks(chunks, "", 5) == chunks[:5]


def test_index_records_real_bm25_prefilter_telemetry(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "repo")
    index = SemanticCodeIndex(
        repo, WorkspaceCodeBrowser(repo), FakeRetrieval(),
        cache_dir=tmp_path / "cache", max_chunks=50,
        prefilter_query="shell command execution from user input",
        bm25_prefilter_top_k=2,
    )
    telemetry = index.ensure_indexed()
    assert telemetry["status"] == "ready"
    bm25 = telemetry["bm25_prefilter"]
    assert bm25["before"] > 2
    assert bm25["after"] == 2
    assert telemetry["chunks_before_bm25"] == bm25["before"]
    assert telemetry["chunks_after_bm25"] == 2
    assert telemetry["chunks"] == 2
    assert len(index._chunks) == 2

    # A cache hit must replay the BM25/build facts instead of reporting zero.
    cached = SemanticCodeIndex(
        repo, WorkspaceCodeBrowser(repo), FakeRetrieval(),
        cache_dir=tmp_path / "cache", max_chunks=50,
        prefilter_query="shell command execution from user input",
        bm25_prefilter_top_k=2,
    )
    telemetry2 = cached.ensure_indexed()
    assert telemetry2["cache_hit"] is True
    assert telemetry2["chunks_before_bm25"] == bm25["before"]
    assert telemetry2["chunks_after_bm25"] == 2
    assert telemetry2["bm25_prefilter"]["after"] == 2
