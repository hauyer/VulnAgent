"""Unit tests for the autonomous VulnGym localization engine.

The localizer must consume only public advisory fields (never ground-truth
entry_point / critical_operation) and produce candidate (entry, sink) pairs
from a deterministic static pass plus whatever the local model returns.
"""

from __future__ import annotations

import sys
import hashlib
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[2] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from vulnagent.benchmark.course_vulngym_localize import (  # noqa: E402
    FileHit,
    _diversify_candidates,
    _program_facts_for_prompt_files,
    _read_windows_with_manifest,
    build_localization_prompt_with_manifest,
    classify_category,
    parse_model_locations,
    scan_tree,
    synthesize_findings,
    title_file_hints,
)
from vulnagent.research.program_model import (  # noqa: E402
    ProgramMap,
    RepoSnapshot,
    SymbolRef,
)


# ---------------------------------------------------------------------------
# Category classification
# ---------------------------------------------------------------------------

def test_ssrf_beats_generic_path_keyword():
    # "SSRF/路径穿越辅助 SSRF" must resolve to the SSRF knowledge (URL sinks),
    # not the generic path-traversal family which only matches open()/join.
    kn = classify_category("SSRF/路径穿越辅助 SSRF")
    joined = " ".join(kn.sink)
    assert "http" in joined or "requests" in joined or "url" in joined


def test_diversify_candidates_keeps_distinct_basenames():
    """Regression: six different index.ts files were selected into one prompt
    (Flowise), so only one module was actually visible to the model."""
    hits = [FileHit(f"packages/m{i}/index.ts", [], [], 100 - i) for i in range(6)]
    hits.append(FileHit("packages/server/src/documentstore/router.ts", [], [], 1))
    picked = _diversify_candidates(hits, 4)
    names = [Path(h.relpath).name for h in picked]
    assert "router.ts" in names, names
    assert names.count("index.ts") < 4


def test_diversify_candidates_backfills_when_few_files():
    hits = [FileHit("a/only.py", [], [], 10), FileHit("b/other.py", [], [], 9)]
    picked = _diversify_candidates(hits, 6)
    assert [h.relpath for h in picked] == ["a/only.py", "b/other.py"]


def test_anchor_from_advisory_token_reaches_late_lines(tmp_path):
    root = tmp_path / "r"; root.mkdir()
    lines = [f"const v{i} = {i};" for i in range(1, 601)]
    lines[449] = 'export function evaluateExpression(expr) { return eval(expr); }'
    (root / "expression.ts").write_text("\n".join(lines), encoding="utf-8")
    hit = FileHit("expression.ts", [5, 6], [10])
    _ex, m = _read_windows_with_manifest(
        root, hit, advisory_tokens=["evaluateExpression"])
    cov = {n for r in m["included_line_ranges"]
           for n in range(r["start_line"], r["end_line"] + 1)}
    assert 450 in cov
    assert m["window_selection"]["strategy"] == "advisory_signal"
    advisory = [a for a in m["window_selection"]["anchors"]
                if a["reason"] == "advisory_token:evaluateExpression"]
    assert advisory and advisory[0]["line"] == 450
    assert advisory[0]["anchor_kind"] == "symbol"
    assert advisory[0]["matched_symbol"] == "evaluateExpression"


def test_anchor_at_end_of_file_is_visible(tmp_path):
    root = tmp_path / "r"; root.mkdir()
    lines = [f"line {i}" for i in range(1, 501)]
    lines[-1] = "callTemplate(tpl)"
    (root / "a.ts").write_text("\n".join(lines), encoding="utf-8")
    _ex, m = _read_windows_with_manifest(
        root, FileHit("a.ts", [], []), advisory_tokens=["callTemplate"])
    cov = {n for r in m["included_line_ranges"]
           for n in range(r["start_line"], r["end_line"] + 1)}
    assert 500 in cov


def test_anchor_uses_first_match_and_respects_budget(tmp_path):
    root = tmp_path / "r"; root.mkdir()
    lines = [f"x{i} = 1" for i in range(1, 401)]
    lines[99] = "resolvePath(p)"
    lines[299] = "resolvePath(q)"
    (root / "b.ts").write_text("\n".join(lines), encoding="utf-8")
    _ex, m = _read_windows_with_manifest(
        root, FileHit("b.ts", [1] * 20), advisory_tokens=["resolvePath"],
        max_lines=120)
    advisory = [(a["line"], a["reason"])
                for a in m["window_selection"]["anchors"]
                if a["reason"].startswith("advisory_token")]
    assert advisory == [(100, "advisory_token:resolvePath")]
    assert m["shown_line_count"] <= 120


def test_no_advisory_signal_degrades_to_structural_anchors(tmp_path):
    root = tmp_path / "r"; root.mkdir()
    (root / "c.ts").write_text("\n".join(f"l{i}" for i in range(1, 301)),
                               encoding="utf-8")
    _ex, m = _read_windows_with_manifest(
        root, FileHit("c.ts", [250], []), advisory_tokens=[])
    assert m["window_selection"]["strategy"] == "sink_lines"
    cov = {n for r in m["included_line_ranges"]
           for n in range(r["start_line"], r["end_line"] + 1)}
    assert 250 in cov


def test_windows_span_whole_file_not_first_sinks(tmp_path):
    """Regression: with sinks only near the top, every excerpt window landed in
    the first ~130 lines, so lines 360/427 of expression.ts were never shown
    even though the file was selected into the prompt."""
    root = tmp_path / "repo"
    root.mkdir()
    (root / "big.ts").write_text(
        "\n".join(f"const v{i} = {i};" for i in range(1, 901)), encoding="utf-8")
    hit = FileHit("big.ts", [5, 6, 7], [10])
    _excerpt, manifest = _read_windows_with_manifest(root, hit)
    ranges = manifest["included_line_ranges"]
    covered = {n for r in ranges
               for n in range(r["start_line"], r["end_line"] + 1)}
    assert max(covered) > 750, ranges
    assert len(ranges) > 2, ranges


def test_command_injection_detects_go_stdio_command():
    kn = classify_category("命令注入 OS 命令注入")
    joined = " ".join(kn.sink)
    assert "NewStdio" in joined
    assert r"exec\.Command" in joined


def test_authz_and_code_injection_distinct():
    authz = classify_category("访问控制不当/缺少鉴权 Missing Authentication")
    code = classify_category("代码注入 任意代码执行 Code Injection")
    assert authz is not code
    assert "eval" in " ".join(code.sink)


def test_title_file_hints_extract_names():
    hints = title_file_hints("RCE in oauth_proxy.py and agent_loader.py")
    assert "oauth_proxy.py" in hints
    assert "agent_loader.py" in hints


# ---------------------------------------------------------------------------
# Static scan on a synthetic tree
# ---------------------------------------------------------------------------

def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _tree(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    # Same-file SSRF: handler entry is the public function, sink is the fetch.
    _write(root / "web_fetch.go", """
package tools

func (t *WebFetchTool) Execute(ctx context.Context, args json.RawMessage) error {
    var input WebFetchInput
    _ = json.Unmarshal(args, &input)
    targetURL := input.URL
    resp, err := http.Get(targetURL)
    _ = resp
    return err
}
""")
    # Command injection sink reached from a handler in another file.
    _write(root / "mcp" / "client.go", """
package mcp

func NewClient(cfg Config) (Client, error) {
    return client.NewStdioMCPClientWithOptions(cfg.StdioConfig.Command, nil, nil)
}
""")
    _write(root / "handler" / "mcp_service.go", """
package handler

func (h *Handler) CreateService(c *gin.Context) {
    var service Config
    if err := c.ShouldBindJSON(&service); err != nil {
        return
    }
    _, _ = mcp.NewClient(service)
}
""")
    return root


def test_scan_tree_finds_ssrf_sink(tmp_path):
    root = _tree(tmp_path)
    kn = classify_category("SSRF 服务端请求伪造")
    ranked = scan_tree(root, kn, ["web_fetch.go"])
    by = {h.relpath: h for h in ranked}
    assert "web_fetch.go" in by
    assert by["web_fetch.go"].sink_lines  # http.Get(targetURL) found
    assert by["web_fetch.go"].hint_tier is True


def test_scan_tree_finds_go_stdio_command_sink(tmp_path):
    root = _tree(tmp_path)
    kn = classify_category("命令注入 OS 命令注入")
    ranked = scan_tree(root, kn, [])
    client = next(h for h in ranked if h.relpath.endswith("mcp/client.go"))
    assert client.sink_lines  # NewStdioMCPClientWithOptions(...Command)


def test_scan_tree_does_not_follow_source_symlinks(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("import os\nos.system(input())\n", encoding="utf-8")
    try:
        (root / "linked.py").symlink_to(outside)
    except OSError as exc:
        pytest.skip(f"symlink creation is unavailable: {exc}")

    ranked = scan_tree(root, classify_category("命令注入"), [])

    assert all(hit.relpath != "linked.py" for hit in ranked)


def test_scan_tree_skips_symlinked_file_when_creation_is_unavailable(
    tmp_path, monkeypatch,
):
    root = tmp_path / "repo"
    outside = root / "linked.py"
    _write(outside, "import os\nos.system(input())\n")
    original_is_symlink = Path.is_symlink

    def pretend_symlink(path):
        if path == outside:
            return True
        return original_is_symlink(path)

    monkeypatch.setattr(Path, "is_symlink", pretend_symlink)

    ranked = scan_tree(root, classify_category("命令注入"), [])

    assert all(hit.relpath != "linked.py" for hit in ranked)


def test_localization_context_manifest_binds_functions_and_callsite_ids(
    tmp_path: Path,
) -> None:
    root = tmp_path / "repo"
    source = "def handler(request):\n    value = request.args\n    os.system(value)\n"
    _write(root / "app.py", source)
    digest = hashlib.sha256((root / "app.py").read_bytes()).hexdigest()
    snapshot_id = "source-tree-identity"
    program_map = ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id=snapshot_id,
            project_identity="https://example.test/project",
            commit="abc123",
            target_dir=str(root),
            files=("app.py",),
            file_hashes={"app.py": digest[:16]},
            full_file_hashes={"app.py": digest},
            scanned=True,
        ),
        symbols=(SymbolRef(
            name="handler",
            qualified_name="handler",
            kind="function",
            file="app.py",
            line_start=1,
            line_end=3,
            file_hash=digest[:16],
        ),),
        call_facts=({
            "kind": "call",
            "callee": "os.system",
            "file": "app.py",
            "file_hash": digest[:16],
            "line": 3,
            "column": 4,
            "qualified_function": "handler",
            "arguments": ["value"],
        },),
    )
    public = {
        "project": "project",
        "repo_url": "https://example.test/project",
        "commit": "abc123",
        "vuln_title": "",
        "vuln_category_l1": "命令注入",
        "vuln_category_l2": "OS command injection",
    }

    _, _, manifest = build_localization_prompt_with_manifest(
        public,
        [FileHit(
            relpath="app.py",
            sink_lines=[3],
            source_lines=[1],
            score=4,
            hint_tier=True,
            entry_surface=True,
            entry_surface_lines=[1],
        )],
        root,
        context_identity={
            "source_tree_sha256": snapshot_id,
            "repo_url": public["repo_url"],
            "commit": public["commit"],
        },
        program_map=program_map,
    )

    program_facts = manifest["program_facts"]
    assert program_facts["status"] == "available"
    assert program_facts["source_snapshot_id"] == snapshot_id
    file_facts = program_facts["files"][0]
    assert file_facts["functions"][0]["qualified_name"] == "handler"
    assert file_facts["functions"][0]["line_start"] == 1
    assert file_facts["callsites"][0]["callee"] == "system"
    assert file_facts["callsites"][0]["line"] == 3
    assert file_facts["callsites"][0]["source_snapshot_id"] == snapshot_id
    assert file_facts["callsites"][0]["callsite_id"].startswith("cs-")


def test_localization_context_manifest_rejects_stale_program_map(
    tmp_path: Path,
) -> None:
    root = tmp_path / "repo"
    source = "def handler():\n    return 1\n"
    _write(root / "app.py", source)
    digest = hashlib.sha256((root / "app.py").read_bytes()).hexdigest()
    program_map = ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id="old-source-tree",
            project_identity="https://example.test/project",
            commit="abc123",
            target_dir=str(root),
            files=("app.py",),
            full_file_hashes={"app.py": digest},
            scanned=True,
        ),
    )
    public = {
        "project": "project",
        "repo_url": "https://example.test/project",
        "commit": "abc123",
        "vuln_title": "",
        "vuln_category_l1": "service",
        "vuln_category_l2": "http service",
    }

    _, _, manifest = build_localization_prompt_with_manifest(
        public,
        [FileHit(relpath="app.py", score=1)],
        root,
        context_identity={
            "source_tree_sha256": "current-source-tree",
            "repo_url": public["repo_url"],
            "commit": public["commit"],
        },
        program_map=program_map,
    )

    assert manifest["program_facts"]["status"] == "identity_mismatch"
    assert manifest["program_facts"]["files"] == []


def test_program_facts_manifest_keeps_unresolved_graph_edges_for_shown_function(
    tmp_path: Path,
) -> None:
    root = tmp_path / "repo"
    source = "def handler(request):\n    os.system(request.args)\n"
    _write(root / "app.py", source)
    digest = hashlib.sha256((root / "app.py").read_bytes()).hexdigest()
    snapshot_id = "python-call-graph-snapshot"
    program_map = ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id=snapshot_id,
            project_identity="https://example.test/project",
            commit="abc123",
            target_dir=str(root),
            files=("app.py",),
            file_hashes={"app.py": digest[:16]},
            full_file_hashes={"app.py": digest},
            scanned=True,
        ),
        symbols=(SymbolRef(
            name="handler",
            qualified_name="app.handler",
            kind="function",
            file="app.py",
            line_start=1,
            line_end=2,
            file_hash=digest[:16],
        ),),
        # Python's function graph has no source location. Keep repeated edges
        # deterministically distinct while normalizing the qualified callee.
        call_graph={"app.handler": ("os.system", "os.system")},
    )
    shown_file = {
        "file": "app.py",
        "sha256": digest,
        "included_line_ranges": [{"start_line": 1, "end_line": 2}],
    }

    facts = _program_facts_for_prompt_files(
        program_map,
        [shown_file],
        expected_source_snapshot_id=snapshot_id,
        expected_project_identity="https://example.test/project",
        expected_commit="abc123",
    )

    file_facts = facts["files"][0]
    assert file_facts["callsite_count"] == 2
    assert file_facts["unresolved_callsite_count"] == 2
    sites = file_facts["callsites"]
    assert {site["callee"] for site in sites} == {"system"}
    assert {site["resolution_status"] for site in sites} == {"unresolved"}
    assert {site["line"] for site in sites} == {None}
    assert {
        site["context_match"] for site in sites
    } == {"enclosing_function_definition_shown"}
    assert all(site["callsite_id"].startswith("cs-") for site in sites)
    assert len({site["callsite_id"] for site in sites}) == 2

    hidden_function_facts = _program_facts_for_prompt_files(
        program_map,
        [{
            **shown_file,
            "included_line_ranges": [{"start_line": 2, "end_line": 2}],
        }],
        expected_source_snapshot_id=snapshot_id,
        expected_project_identity="https://example.test/project",
        expected_commit="abc123",
    )
    assert hidden_function_facts["files"][0]["callsite_count"] == 0

    _write(root / "other.py", source)
    duplicate_program_map = ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id=snapshot_id,
            project_identity="https://example.test/project",
            commit="abc123",
            target_dir=str(root),
            files=("app.py", "other.py"),
            file_hashes={"app.py": digest[:16], "other.py": digest[:16]},
            full_file_hashes={"app.py": digest, "other.py": digest},
            scanned=True,
        ),
        symbols=(
            SymbolRef(
                name="handler", qualified_name="app.handler",
                kind="function", file="app.py", line_start=1, line_end=2,
                file_hash=digest[:16],
            ),
            SymbolRef(
                name="handler", qualified_name="app.handler",
                kind="function", file="other.py", line_start=1, line_end=2,
                file_hash=digest[:16],
            ),
        ),
        # A merged graph cannot prove which duplicate definition owns an edge.
        call_graph={"app.handler": ("os.system",)},
    )
    duplicate_name_facts = _program_facts_for_prompt_files(
        duplicate_program_map,
        [shown_file],
        expected_source_snapshot_id=snapshot_id,
        expected_project_identity="https://example.test/project",
        expected_commit="abc123",
    )
    assert duplicate_name_facts["files"][0]["callsite_count"] == 0


def test_scan_tree_prunes_symlinked_directory(
    tmp_path, monkeypatch,
):
    root = tmp_path / "repo"
    linked_dir = root / "linked_dir"
    _write(linked_dir / "source.py", "import os\nos.system(input())\n")
    original_is_symlink = Path.is_symlink

    def pretend_symlink(path):
        if path == linked_dir:
            return True
        return original_is_symlink(path)

    monkeypatch.setattr(Path, "is_symlink", pretend_symlink)

    ranked = scan_tree(root, classify_category("命令注入"), [])

    assert all(not hit.relpath.startswith("linked_dir/") for hit in ranked)


def test_synthesize_samefile_funccluster_pair(tmp_path):
    root = _tree(tmp_path)
    kn = classify_category("SSRF 服务端请求伪造")
    ranked = scan_tree(root, kn, ["web_fetch.go"])
    pub = {
        "entry_id": "entry-x", "repo_url": "u", "commit": "c",
        "vuln_title": "SSRF via web_fetch.go",
        "vuln_category_l1": "SSRF", "vuln_category_l2": "SSRF",
    }
    findings = synthesize_findings(pub, ranked, {"entry_point": [],
                                                 "critical_operation": []}, root)
    # An entry (Execute def) is paired with the http.Get sink in the same file.
    assert any(
        f["entry_point"]["file"] == "web_fetch.go"
        and f["critical_operation"]["file"] == "web_fetch.go"
        for f in findings
    )
    assert len(findings) <= 1400  # bounded output


def test_synthesize_crossfile_pair(tmp_path):
    root = _tree(tmp_path)
    kn = classify_category("命令注入 OS 命令注入")
    ranked = scan_tree(root, kn, [])
    pub = {
        "entry_id": "entry-y", "repo_url": "u", "commit": "c",
        "vuln_title": "Command injection via stdio config",
        "vuln_category_l1": "命令注入", "vuln_category_l2": "OS 命令注入",
    }
    findings = synthesize_findings(pub, ranked, {"entry_point": [],
                                                 "critical_operation": []}, root)
    # handler entry x client sink cross-file pair exists.
    assert any(
        f["entry_point"]["file"].endswith("handler/mcp_service.go")
        and f["critical_operation"]["file"].endswith("mcp/client.go")
        for f in findings
    )


# ---------------------------------------------------------------------------
# Model output parsing + model picks take precedence
# ---------------------------------------------------------------------------

def test_parse_model_locations_strict_json():
    text = ('noise {"entry_point":[{"file":"src/a.py","line":10}],'
            '"critical_operation":[{"file":"src/b.py","line":200}]} tail')
    parsed = parse_model_locations(text)
    assert parsed["entry_point"] == [{"file": "src/a.py", "line": 10}]
    assert parsed["critical_operation"] == [{"file": "src/b.py", "line": 200}]


def test_parse_model_locations_ignores_bad_json():
    parsed = parse_model_locations("no json here at all")
    assert parsed == {"entry_point": [], "critical_operation": []}


def test_parse_model_locations_reports_validation_statuses():
    from vulnagent.benchmark.course_vulngym_localize import (
        parse_model_locations_with_status,
    )

    assert parse_model_locations_with_status("")[1] == "empty_response"
    assert parse_model_locations_with_status("not json")[1] == "invalid_json"
    assert parse_model_locations_with_status("[]")[1] == "invalid_schema"
    picks, status, issues = parse_model_locations_with_status(
        '{"entry_point":[{"file":"src/a.py","line":7}],'
        '"critical_operation":[]}'
    )
    assert status == "valid_with_picks"
    assert picks["entry_point"] == [{"file": "src/a.py", "line": 7}]
    assert issues == []


def test_parse_model_location_inclusive_ranges_uses_validated_start_line():
    from vulnagent.benchmark.course_vulngym_localize import (
        parse_model_locations_with_status,
    )

    picks, status, issues = parse_model_locations_with_status(
        '{"entry_point":[{"file":"src/a.py","line":"150-153"}],'
        '"critical_operation":[{"file":"src/b.py","line":"200 – 204"}]}'
    )
    assert status == "valid_with_picks"
    assert issues == []
    assert picks["entry_point"] == [{"file": "src/a.py", "line": 150}]
    assert picks["critical_operation"] == [{"file": "src/b.py", "line": 200}]

    reversed_range = parse_model_locations_with_status(
        '{"entry_point":[{"file":"src/a.py","line":"153-150"}],'
        '"critical_operation":[]}'
    )
    assert reversed_range[1] == "partial_or_invalid_schema"
    assert "invalid_entry_point_line" in reversed_range[2]


def test_localization_context_manifest_names_only_prompted_ranges(tmp_path):
    import hashlib
    import json

    from vulnagent.benchmark.course_vulngym_localize import (
        FileHit, build_localization_prompt_with_manifest,
    )

    root = tmp_path / "source"
    root.mkdir()
    first_text = "def handler():\n    return parse()\n"
    second_text = "def parse():\n    return open('x')\n"
    (root / "handler.py").write_text(first_text, encoding="utf-8")
    (root / "parse.py").write_text(second_text, encoding="utf-8")
    public = {
        "entry_id": "entry-manifest", "repo_url": "https://example.test/repo",
        "commit": "a" * 40, "project": "demo",
        "vuln_title": "path traversal", "vuln_category_l1": "path",
        "vuln_category_l2": "traversal",
    }
    ranked = [
        FileHit("parse.py", [2], [1], 10, hint_tier=False),
        FileHit("handler.py", [], [1], 9, hint_tier=True),
    ]

    _system, user, manifest = build_localization_prompt_with_manifest(
        public, ranked, root, max_files=2,
        context_identity={"run_id": "run-1", "snapshot_sha256": "b" * 64},
    )

    assert manifest["source_excerpt_text_persisted"] is False
    assert manifest["user_prompt_sha256"]
    assert manifest["context_identity"]["snapshot_sha256"] == "b" * 64
    assert [item["file"] for item in manifest["files_selected"]] == [
        "handler.py", "parse.py",
    ]
    assert manifest["files_selected"][0]["sha256"] == hashlib.sha256(
        (root / "handler.py").read_bytes()
    ).hexdigest()
    assert manifest["files_selected"][0]["included_line_ranges"] == [
        {"start_line": 1, "end_line": 2},
    ]
    assert "def handler" in user and "def parse" in user
    assert "def handler" not in json.dumps(manifest)


def test_localization_manifest_records_candidate_order_and_max_files_omission(
    tmp_path,
):
    from vulnagent.benchmark.course_vulngym_localize import (
        FileHit, build_localization_prompt_with_manifest,
    )

    root = tmp_path / "source"
    root.mkdir()
    (root / "handler.py").write_text("def handler():\n    return 1\n")
    (root / "parse.py").write_text("def parse():\n    return 2\n")
    (root / "fallback.py").write_text("def fallback():\n    return 3\n")
    public = {
        "entry_id": "entry-ledger", "project": "demo",
        "vuln_title": "test", "vuln_category_l1": "test",
        "vuln_category_l2": "test",
    }
    ranked = [
        FileHit("parse.py", [2], [1], 10, hint_tier=False),
        FileHit("handler.py", [], [1], 9, hint_tier=True),
        FileHit("fallback.py", [], [1], 2, hint_tier=False),
    ]

    _system, _user, manifest = build_localization_prompt_with_manifest(
        public, ranked, root, max_files=1,
    )

    ledger = manifest["candidate_selection_ledger"]
    assert ledger["candidate_count"] == 3
    assert ledger["entries_truncated_count"] == 0
    assert ledger["all_entries_sha256"]
    assert [row["file"] for row in ledger["entries"]] == [
        "handler.py", "parse.py", "fallback.py",
    ]
    assert ledger["entries"][0]["input_rank"] == 2
    assert ledger["entries"][0]["prompt_rank"] == 1
    assert ledger["entries"][0]["decision"] == "selected"
    assert ledger["entries"][1]["input_rank"] == 1
    assert ledger["entries"][1]["reason"] == "max_files"
    assert ledger["entries"][1]["source_status"] == "not_read"
    assert "sha256" not in ledger["entries"][1]
    assert manifest["ranked_files_not_considered"] == 2


def test_localization_manifest_keeps_identity_for_character_budget_omission(
    tmp_path,
):
    import hashlib

    from vulnagent.benchmark.course_vulngym_localize import (
        FileHit, build_localization_prompt_with_manifest,
    )

    root = tmp_path / "source"
    root.mkdir()
    first = root / "first.py"
    second = root / "second.py"
    first.write_text("def first():\n    return 1\n", encoding="utf-8")
    second.write_text("def second():\n    return 2\n", encoding="utf-8")
    public = {
        "entry_id": "entry-char-budget", "project": "demo",
        "vuln_title": "test", "vuln_category_l1": "test",
        "vuln_category_l2": "test",
    }
    preamble = "\n".join([
        "Project: demo", "Advisory: test", "Vulnerability category: test / test", "",
    ])
    first_block = (
        "\n===== FILE: first.py =====\n"
        "    1| def first():\n    2|     return 1\n"
    )
    ranked = [
        FileHit("first.py", [], [1], 2),
        FileHit("second.py", [], [1], 1),
    ]

    _system, user, manifest = build_localization_prompt_with_manifest(
        public, ranked, root, max_files=2,
        max_chars=len(preamble) + len(first_block),
    )

    assert "first.py" in user and "second.py" not in user
    omitted = next(
        item for item in manifest["files_omitted"]
        if item["file"] == "second.py"
    )
    assert omitted["reason"] == "prompt_character_budget"
    assert omitted["sha256"] == hashlib.sha256(second.read_bytes()).hexdigest()
    assert omitted["included_line_ranges"] == [
        {"start_line": 1, "end_line": 2},
    ]
    ledger_row = next(
        row for row in manifest["candidate_selection_ledger"]["entries"]
        if row["file"] == "second.py"
    )
    assert ledger_row["decision"] == "omitted"
    assert ledger_row["reason"] == "prompt_character_budget"
    assert ledger_row["sha256"] == omitted["sha256"]


def test_localization_excerpt_manifest_explains_long_file_anchor(tmp_path):
    from vulnagent.benchmark.course_vulngym_localize import (
        FileHit, _read_windows_with_manifest,
    )

    root = tmp_path / "source"
    root.mkdir()
    (root / "long.py").write_text(
        "\n".join(f"line_{number}" for number in range(1, 21)),
        encoding="utf-8",
    )

    _excerpt, sink_context = _read_windows_with_manifest(
        root, FileHit("long.py", sink_lines=[10], source_lines=[3]),
        around=0, max_lines=3,
    )
    _excerpt, source_context = _read_windows_with_manifest(
        root, FileHit("long.py", source_lines=[7]), around=0, max_lines=3,
    )
    _excerpt, fallback_context = _read_windows_with_manifest(
        root, FileHit("long.py"), around=0, max_lines=3,
    )

    ws = sink_context["window_selection"]
    assert ws["strategy"] == "sink_lines"
    assert ws["anchors"] == [{"line": 10, "reason": "sink_line"}]
    assert ws["around_lines"] == 0 and ws["max_excerpt_lines"] == 3
    assert "per_anchor" in ws["budget_rule"]
    assert source_context["window_selection"]["strategy"] == "source_lines"
    assert [a["line"] for a in source_context["window_selection"]["anchors"]] == [7]
    assert fallback_context["window_selection"]["strategy"] == "fallback_center"
    assert [a["line"] for a in
            fallback_context["window_selection"]["anchors"]] == [1]


def test_localization_candidate_ledger_is_bounded_and_digest_covers_full_order(
    tmp_path,
):
    import json
    import re

    from vulnagent.benchmark.course_vulngym_localize import (
        FileHit, build_localization_prompt_with_manifest,
    )

    root = tmp_path / "source"
    root.mkdir()
    (root / "f000.py").write_text(
        "def f000():\n    return 'SOURCE_BODY_SENTINEL'\n", encoding="utf-8",
    )
    ranked = [
        FileHit(f"f{number:03}.py", [], [1], score=200 - number)
        for number in range(130)
    ]
    public = {
        "entry_id": "entry-bounded-ledger", "project": "demo",
        "vuln_title": "test", "vuln_category_l1": "test",
        "vuln_category_l2": "test",
    }

    _system, _user, manifest = build_localization_prompt_with_manifest(
        public, ranked, root, max_files=1,
    )

    ledger = manifest["candidate_selection_ledger"]
    assert ledger["candidate_count"] == 130
    assert len(ledger["entries"]) == 128
    assert ledger["entries_truncated_count"] == 2
    assert re.fullmatch(r"[0-9a-f]{64}", ledger["all_entries_sha256"])
    assert "SOURCE_BODY_SENTINEL" not in json.dumps(manifest)
    assert len(json.dumps(manifest)) < 40_000


def test_localization_manifest_rejects_source_changed_after_prompt(tmp_path):
    from vulnagent.benchmark.course_vulngym_localize import (
        FileHit, build_localization_prompt_with_manifest,
        validate_localization_manifest_sources,
    )

    root = tmp_path / "source"
    root.mkdir()
    source = root / "handler.py"
    source.write_text("def handler():\n    return 0\n", encoding="utf-8")
    public = {
        "entry_id": "entry-change", "repo_url": "https://example.test/repo",
        "commit": "a" * 40, "project": "demo", "vuln_title": "test",
    }
    _system, _user, manifest = build_localization_prompt_with_manifest(
        public, [FileHit("handler.py", [], [1], 1, hint_tier=True)], root,
    )
    assert validate_localization_manifest_sources(root, manifest) == (True, [])
    source.write_text("def handler():\n    return 1\n", encoding="utf-8")
    valid, issues = validate_localization_manifest_sources(root, manifest)
    assert valid is False
    assert issues == ["selected_file_hash_mismatch"]


def test_model_picks_included(tmp_path):
    root = _tree(tmp_path)
    kn = classify_category("SSRF 服务端请求伪造")
    ranked = scan_tree(root, kn, ["web_fetch.go"])
    pub = {"entry_id": "entry-z", "repo_url": "u", "commit": "c",
           "vuln_title": "t", "vuln_category_l1": "SSRF",
           "vuln_category_l2": "SSRF"}
    picks = {"entry_point": [{"file": "web_fetch.go", "line": 3}],
             "critical_operation": [{"file": "web_fetch.go", "line": 6}]}
    findings = synthesize_findings(pub, ranked, picks, root)
    assert findings[0]["origin"] == "llm"
    assert findings[0]["entry_point"]["line"] == 3
    assert findings[0]["critical_operation"]["line"] == 6


@pytest.mark.parametrize("model_file", [
    "../../outside.py", "C:/private/secret.py", "/private/secret.py",
    "not-scanned.py",
])
def test_model_picks_cannot_escape_or_invent_source_files(tmp_path, model_file):
    root = tmp_path / "repo"
    _write(root / "plain.py", "def main():\n    return None\n")
    outside = tmp_path / "outside.py"
    outside.write_text("secret = 'do not read'\n", encoding="utf-8")
    ranked = [FileHit("plain.py", [], [1], score=1, hint_tier=True)]
    public = {
        "entry_id": "entry-safe", "repo_url": "https://example.invalid/repo",
        "commit": "a" * 40, "vuln_title": "test",
    }

    findings = synthesize_findings(
        public, ranked,
        {
            "entry_point": [{"file": model_file, "line": 1}],
            "critical_operation": [{"file": model_file, "line": 1}],
        },
        root,
    )

    assert findings == []


# ---------------------------------------------------------------------------
# Ground-truth isolation
# ---------------------------------------------------------------------------

def test_public_fields_exclude_ground_truth():
    # Imported from the CLI module; the allow-list must never contain the
    # hidden fields the evaluator uses.
    from experiments.course.run_course_vulngym_localize import PUBLIC_FIELDS

    assert "entry_point" not in PUBLIC_FIELDS
    assert "critical_operation" not in PUBLIC_FIELDS
    assert "trace" not in PUBLIC_FIELDS
    assert "verify" not in PUBLIC_FIELDS
    assert "repo_url" in PUBLIC_FIELDS and "commit" in PUBLIC_FIELDS


# ---------------------------------------------------------------------------
# Two-stage localization: structural outline + on-demand span fetch
# ---------------------------------------------------------------------------

def test_symbol_outline_extracts_ts_ranges_without_imports_or_comments(
    tmp_path,
):
    from vulnagent.benchmark.course_vulngym_localize import (
        extract_symbol_outline,
    )

    source = "\n".join([
        "// function commentedOut() { return eval(x) }",
        "import { evaluateExpression } from './expression-evaluator'",
        "import {",
        "  fakeSymbol,",
        "} from './other'",
        "export function outerHandler(req: Request) {",
        "  const inner = async (value: string) => {",
        "    return evaluateExpression(value)",
        "  }",
        "  return inner(req.body)",
        "}",
        "class Runner {",
        "  private runExpression(expr: string) {",
        "    return evaluateExpression(expr)",
        "  }",
        "}",
        "app.post('/api/run', outerHandler)",
    ])
    outline = extract_symbol_outline("packages/workflow/expression.ts",
                                     source.splitlines())
    names = {item["name"]: item for item in outline}
    assert "outerHandler" in names
    assert names["outerHandler"]["start_line"] == 6
    assert names["outerHandler"]["end_line"] == 11
    assert names["outerHandler"]["exported"] is True
    assert "runExpression" in names
    assert "commentedOut" not in names
    assert "evaluateExpression" not in names
    assert "fakeSymbol" not in names
    assert any(item["kind"] == "route" and "/api/run" in item["name"]
               for item in outline)


def test_symbol_outline_python_def_and_class_ranges(tmp_path):
    from vulnagent.benchmark.course_vulngym_localize import (
        extract_symbol_outline,
    )

    source = "\n".join([
        "import os",
        "# def commented(): pass",
        "class Handler:",
        "    def run(self, value):",
        "        return os.system(value)",
        "",
        "def _private_helper():",
        "    return 1",
        "@app.post('/api/run')",
        "def public_entry(request):",
        "    return Handler().run(request.args['x'])",
    ])
    outline = extract_symbol_outline("app.py", source.splitlines())
    by_name = {item["name"]: item for item in outline}
    assert by_name["Handler"]["start_line"] == 3
    assert by_name["Handler"]["end_line"] == 5
    assert by_name["run"]["start_line"] == 4
    assert by_name["public_entry"]["start_line"] == 10
    assert by_name["public_entry"]["exported"] is True
    assert by_name["_private_helper"]["exported"] is False
    assert "commented" not in by_name


def test_scan_tree_keep_thin_retains_zero_signal_route_module(tmp_path):
    root = tmp_path / "repo"
    _write(root / "src" / "routes" / "users" / "index.ts",
           "export { default } from './controller'\n")
    _write(root / "src" / "controller.ts",
           "export function listUsers(req) { return req }\n")

    default_ranked = scan_tree(root, classify_category("授权缺失"), [])
    assert all(hit.relpath != "src/routes/users/index.ts"
               for hit in default_ranked)

    ranked = scan_tree(root, classify_category("授权缺失"), [], keep_thin=True)
    thin = [hit for hit in ranked if hit.relpath == "src/routes/users/index.ts"]
    assert thin and thin[0].thin_module is True and thin[0].score == 0


def test_outline_makes_late_truth_line_visible(tmp_path):
    from vulnagent.benchmark.course_vulngym_localize import (
        build_symbol_outline_with_manifest,
    )

    root = tmp_path / "repo"
    root.mkdir()
    lines = [f"const filler{i} = {i};" for i in range(1, 457)]
    lines[353:425] = [
        "  resolveSimpleParameterValue(",
        "    parameterValue: NodeParameterValue,",
        "    data: IWorkflowDataProxyData,",
        "  ): NodeParameterValue {",
    ] + [f"    const step{j} = {j};" for j in range(4, 72)] + ["  }"]
    lines[426:445] = [
        "  private renderExpression(expression: string) {",
    ] + [f"    const inner{j} = {j};" for j in range(0, 16)] + [
        "    return eval(expression)",
        "  }",
    ]
    (root / "expression.ts").write_text("\n".join(lines), encoding="utf-8")
    ranked = scan_tree(root, classify_category("代码注入"),
                       ["expression.ts"], keep_thin=True)
    public = {
        "project": "n8n", "vuln_title": "Expression Sandbox Escape - expression.ts",
        "vuln_category_l1": "代码注入", "vuln_category_l2": "expression",
    }
    _system, user, manifest = build_symbol_outline_with_manifest(
        public, ranked, root, max_files=8, max_thin_files=4)
    selected = {item["file"]: item for item in manifest["files_selected"]}
    assert "expression.ts" in selected
    ranges = selected["expression.ts"]["visible_ranges"]
    covered = {n for item in ranges
               for n in range(item["start_line"], item["end_line"] + 1)}
    assert 360 in covered and 427 in covered
    assert "resolveSimpleParameterValue" in user
    assert manifest["outline_characters"] == len(
        user[user.index("CANDIDATE OUTLINE"):])
    assert manifest["source_excerpt_text_persisted"] is False


def test_span_fetch_returns_requested_excerpt_and_records_budget(tmp_path):
    from vulnagent.benchmark.course_vulngym_localize import (
        build_symbol_outline_with_manifest, fetch_outline_spans,
    )

    root = tmp_path / "repo"
    root.mkdir()
    lines = [f"const v{i} = {i};" for i in range(1, 301)]
    lines[199] = "export function handler(req) { return eval(req.body) }"
    (root / "handler.ts").write_text("\n".join(lines), encoding="utf-8")
    ranked = scan_tree(root, classify_category("代码注入"), ["handler.ts"])
    public = {"project": "demo", "vuln_title": "code injection",
              "vuln_category_l1": "代码注入", "vuln_category_l2": ""}
    _system, _user, outline = build_symbol_outline_with_manifest(
        public, ranked, root)

    excerpt, fetch = fetch_outline_spans(root, outline, [
        {"file": "handler.ts", "start_line": 195, "end_line": 205,
         "reason": "entry"},
        {"file": "not/shown.ts", "start_line": 1, "end_line": 2,
         "reason": "invented"},
    ])
    assert "export function handler" in excerpt
    assert fetch["strategy"] == "model_request"
    assert fetch["included_line_ranges"]["handler.ts"] == [
        {"start_line": 195, "end_line": 205},
    ]
    assert any(item["reason"] == "file_not_in_outline"
               for item in fetch["spans_unfulfilled"])

    _tiny, tiny = fetch_outline_spans(
        root, outline,
        [{"file": "handler.ts", "start_line": 1, "end_line": 160,
          "reason": "too big"}],
        char_budget=100,
    )
    assert tiny["spans_unfulfilled"][0]["reason"] == "char_budget"
    assert tiny["shown_line_count"] == 0


def test_span_fetch_falls_back_to_advisory_anchors_without_request(tmp_path):
    from vulnagent.benchmark.course_vulngym_localize import (
        build_symbol_outline_with_manifest, fetch_outline_spans,
    )

    root = tmp_path / "repo"
    root.mkdir()
    lines = [f"const v{i} = {i};" for i in range(1, 301)]
    lines[249] = "export function evaluateExpression(expr) { return eval(expr) }"
    (root / "expression.ts").write_text("\n".join(lines), encoding="utf-8")
    ranked = scan_tree(root, classify_category("代码注入"),
                       ["expression.ts"])
    public = {
        "project": "n8n",
        "vuln_title": "Sandbox escape - evaluateExpression",
        "vuln_category_l1": "代码注入", "vuln_category_l2": "",
    }
    _system, _user, outline = build_symbol_outline_with_manifest(
        public, ranked, root)
    excerpt, fetch = fetch_outline_spans(root, outline, [])
    assert fetch["strategy"] == "advisory_anchor_fallback"
    assert "evaluateExpression(expr)" in excerpt
    assert any(item["reason"] == "no_model_request_fallback"
               for item in fetch["spans_fulfilled"])


def test_advisory_anchor_matches_symbol_before_import_line(tmp_path):
    from vulnagent.benchmark.course_vulngym_localize import (
        extract_symbol_outline,
    )

    root = tmp_path / "r"
    root.mkdir()
    lines = ["import { evaluateExpression } from './evaluator'"]
    lines += [f"const filler{i} = {i};" for i in range(1, 301)]
    lines[249] = "export function evaluateExpression(expr) { return eval(expr) }"
    (root / "expression.ts").write_text("\n".join(lines), encoding="utf-8")
    symbols = extract_symbol_outline("expression.ts", lines)
    _ex, manifest = _read_windows_with_manifest(
        root, FileHit("expression.ts", [5], []),
        advisory_tokens=["evaluateExpression"])
    anchor = next(item for item in manifest["window_selection"]["anchors"]
                  if item["reason"] == "advisory_token:evaluateExpression")
    assert anchor["line"] == 250
    assert anchor["anchor_kind"] == "symbol"
    assert all(item["start_line"] != 1 for item in symbols)


def test_parse_span_requests_accepts_point_and_range():
    from vulnagent.benchmark.course_vulngym_localize import (
        parse_span_requests_with_status,
    )

    requests, status, issues = parse_span_requests_with_status(
        '{"spans":[{"file":"a.ts","start_line":10,"end_line":20},'
        '{"file":"b.ts","start_line":"30-40"}]}')
    assert status == "ok" and issues == []
    assert requests[0]["end_line"] == 20
    assert requests[1]["start_line"] == 30 and requests[1]["end_line"] == 40
    empty, status, _ = parse_span_requests_with_status("{}")
    assert empty == [] and status == "invalid_schema"


def test_structural_pairing_is_truth_blind_and_uses_data_flow(tmp_path):
    import inspect

    from vulnagent.benchmark.course_vulngym_localize import (
        structural_span_findings,
    )

    root = tmp_path / "repo"
    root.mkdir()
    lines = [
        "export function handle(req) {",
        "  const body = req.body;",
        "  if (body.command) {",
        "    return eval(body.command);",
        "  }",
        "  return null;",
        "}",
    ]
    (root / "handler.ts").write_text("\n".join(lines), encoding="utf-8")
    public = {
        "entry_id": "entry-x", "repo_url": "https://example/repo",
        "commit": "a" * 40, "vuln_title": "code injection",
        "vuln_category_l1": "代码注入", "vuln_category_l2": "",
    }
    findings, stats = structural_span_findings(
        public, root, {"handler.ts": [{"start_line": 1, "end_line": 7}]},
        knowledge=classify_category("代码注入"),
    )
    assert any(
        item["entry_point"]["line"] == 3
        and item["critical_operation"]["line"] == 4
        for item in findings
    ), findings
    assert stats["structural_pair_findings"] == len(findings)
    # Truth-blind contract: the pairer cannot receive label positions.
    parameters = set(inspect.signature(structural_span_findings).parameters)
    assert not parameters & {
        "entry_point", "critical_operation", "truth", "labels",
        "entry_point_line", "critical_operation_line",
    }


def test_structural_pairing_pairs_module_bindings(tmp_path):
    from vulnagent.benchmark.course_vulngym_localize import (
        structural_span_findings,
    )

    root = tmp_path / "repo"
    root.mkdir()
    (root / "constants.py").write_text(
        "BUILTINS_DENY = 'eval,exec'\nBLOCKED_ATTRIBUTES = {'__globals__'}\n"
        "def helper():\n    return None\n",
        encoding="utf-8",
    )
    public = {
        "entry_id": "entry-y", "repo_url": "https://example/repo",
        "commit": "b" * 40, "vuln_title": "sandbox",
        "vuln_category_l1": "代码注入", "vuln_category_l2": "",
    }
    findings, _stats = structural_span_findings(
        public, root, {"constants.py": [{"start_line": 1, "end_line": 2}]},
        knowledge=classify_category("代码注入"),
    )
    assert any(
        {item["entry_point"]["line"], item["critical_operation"]["line"]}
        == {1, 2}
        for item in findings
    ), findings


def test_fallback_fetch_reports_incremental_cost_and_content(tmp_path):
    from vulnagent.benchmark.course_vulngym_localize import (
        build_symbol_outline_with_manifest, fetch_outline_spans,
    )

    root = tmp_path / "repo"
    root.mkdir()
    (root / "a.ts").write_text(
        "export function handler(req) {\n  return eval(req.body)\n}\n",
        encoding="utf-8",
    )
    filler = [f"const v{i} = {i};" for i in range(1, 31)]
    (root / "b.ts").write_text(
        "\n".join(filler + ["export function helper(x) { return x }"]),
        encoding="utf-8",
    )
    ranked = scan_tree(root, classify_category("代码注入"),
                       ["a.ts", "b.ts"], keep_thin=True)
    public = {
        "entry_id": "entry-z", "repo_url": "https://example/repo",
        "commit": "c" * 40, "vuln_title": "code injection",
        "vuln_category_l1": "代码注入", "vuln_category_l2": "",
    }
    _s, _u, outline = build_symbol_outline_with_manifest(
        public, ranked, root, max_files=6, max_thin_files=2)

    excerpt, fetch = fetch_outline_spans(
        root, outline,
        [{"file": "a.ts", "start_line": 1, "end_line": 3}],
        include_fallback=True,
    )
    assert fetch["fallback"]["spans"] >= 1
    assert fetch["fallback"]["characters"] > 0
    assert "b.ts" in fetch["fallback"]["files"]
    assert any(line.startswith("    1|") for line in excerpt.splitlines())
    assert fetch["budget"]["used_characters"] == fetch["excerpt_characters"]

    _excerpt, no_fill = fetch_outline_spans(
        root, outline,
        [{"file": "a.ts", "start_line": 1, "end_line": 3}],
        include_fallback=False,
    )
    assert no_fill["fallback"]["spans"] == 0
    assert no_fill["fallback"]["characters"] == 0


def test_parse_span_plan_accepts_entry_sink_pairs():
    from vulnagent.benchmark.course_vulngym_localize import (
        parse_span_plan_with_status,
    )

    spans, pairs, status, issues = parse_span_plan_with_status(
        '{"spans":[{"file":"a.ts","start_line":1,"end_line":5}],'
        '"pairs":[{"entry":{"file":"a.ts","start_line":1,"end_line":5},'
        '"sink":{"file":"b.ts","start_line":"9-12"},"reason":"flow"}]}'
    )
    assert status == "ok" and issues == []
    assert spans[0]["end_line"] == 5
    assert pairs[0]["sink"]["start_line"] == 9
    assert pairs[0]["sink"]["end_line"] == 12
    _spans, no_pairs, status, _ = parse_span_plan_with_status(
        '{"spans":[{"file":"a.ts","start_line":1}]}')
    assert no_pairs == [] and status == "ok"


def test_pair_lifecycle_and_adoption_count_three_stages():
    from vulnagent.benchmark.course_vulngym_batch import (
        pair_adoption, pair_fetch_lifecycle,
    )

    pairs = [
        {"entry": {"file": "a.ts", "start_line": 3, "end_line": 3},
         "sink": {"file": "b.ts", "start_line": 9, "end_line": 12}},
        {"entry": {"file": "a.ts", "start_line": 1, "end_line": 2},
         "sink": {"file": "c.ts", "start_line": 5, "end_line": 6}},
    ]
    fetch = {
        "spans_fulfilled": [
            {"file": "a.ts", "start_line": 1, "end_line": 5},
            {"file": "b.ts", "start_line": 9, "end_line": 12},
        ],
        "spans_unfulfilled": [
            {"file": "c.ts", "reason": "char_budget"},
        ],
    }
    details = pair_fetch_lifecycle(pairs, fetch)
    assert [item["fetched"] for item in details] == [True, False]
    assert details[1]["reason"] == "char_budget"
    # Only the entry half of the second pair is visible in findings.
    findings = [
        {"entry_point": {"file": "a.ts", "line": 3},
         "critical_operation": {"file": "b.ts", "line": 10}},
        {"entry_point": {"file": "a.ts", "line": 1},
         "critical_operation": {"file": "z.ts", "line": 50}},
    ]
    counts = pair_adoption(details, findings)
    assert counts["pairs_proposed"] == 2
    assert counts["pairs_fetched"] == 1
    assert counts["pairs_adopted"] == 1
    assert counts["pairs_proposed_not_fetched"] == 1


def test_priority_bindings_keep_policy_tables_in_sample(tmp_path):
    from vulnagent.benchmark.course_vulngym_localize import (
        structural_span_findings,
    )

    root = tmp_path / "repo"
    root.mkdir()
    lines = [
        "BUILTINS_DENY_DEFAULT = \"eval,exec,compile,open,input,getattr,"
        "object,type,vars,setattr,delattr,hasattr,dir,memoryview\"",
        "BLOCKED_NAMES = {\"__loader__\", \"__builtins__\", \"__globals__\"}",
    ]
    lines += [f"LOG_VALUE_{index} = 'filler {index}'" for index in range(1, 41)]
    lines.append("def helper():")
    lines.append("    return None")
    (root / "constants.py").write_text("\n".join(lines), encoding="utf-8")
    public = {
        "entry_id": "entry-c", "repo_url": "https://example/repo",
        "commit": "d" * 40, "vuln_title": "expression sandbox escape",
        "vuln_category_l1": "代码注入", "vuln_category_l2": "",
    }
    findings, _stats = structural_span_findings(
        public, root,
        {"constants.py": [{"start_line": 1, "end_line": len(lines)}]},
        knowledge=classify_category("代码注入"),
    )
    assert any(
        {item["entry_point"]["line"], item["critical_operation"]["line"]}
        == {1, 2}
        for item in findings
    ), findings


def test_reference_chain_pairs_entry_with_imported_callee_method(tmp_path):
    from vulnagent.benchmark.course_vulngym_localize import (
        structural_span_findings,
    )

    root = tmp_path / "repo"
    root.mkdir()
    (root / "a.ts").write_text(
        "import { sanitize } from './b';\n"
        "\n"
        "export function resolve(value) {\n"
        "  if (value) {\n"
        "    const output = sanitize(value);\n"
        "    return output;\n"
        "  }\n"
        "  return null;\n"
        "}\n",
        encoding="utf-8",
    )
    (root / "b.ts").write_text(
        "export const sanitize = (value) => {\n"
        "  const handlers = {\n"
        "    visitClass(node) {\n"
        "      return node;\n"
        "    },\n"
        "  };\n"
        "  return handlers;\n"
        "};\n",
        encoding="utf-8",
    )
    public = {
        "entry_id": "entry-r", "repo_url": "https://example/repo",
        "commit": "e" * 40, "vuln_title": "sandbox escape",
        "vuln_category_l1": "代码注入", "vuln_category_l2": "",
    }
    findings, stats = structural_span_findings(
        public, root,
        {
            "a.ts": [{"start_line": 1, "end_line": 9}],
            "b.ts": [{"start_line": 1, "end_line": 8}],
        },
        knowledge=classify_category("代码注入"),
    )
    assert any(
        item["entry_point"] == {"file": "a.ts", "line": 3}
        and item["critical_operation"] == {"file": "b.ts", "line": 3}
        for item in findings
    ), findings
    assert stats["structural_cross_file_flow"] >= 1


def test_fetch_completion_expands_partial_symbol(tmp_path):
    from vulnagent.benchmark.course_vulngym_localize import (
        build_symbol_outline_with_manifest, fetch_outline_spans,
    )

    root = tmp_path / "repo"
    root.mkdir()
    lines = ["export function handler(req) {"]
    lines += [f"  const value{index} = {index};" for index in range(4)]
    lines += ["  return eval(req.body);", "}"]
    (root / "handler.ts").write_text("\n".join(lines), encoding="utf-8")
    ranked = scan_tree(root, classify_category("代码注入"), ["handler.ts"])
    public = {
        "entry_id": "entry-k", "repo_url": "https://example/repo",
        "commit": "f" * 40, "vuln_title": "code injection",
        "vuln_category_l1": "代码注入", "vuln_category_l2": "",
    }
    _s, _u, outline = build_symbol_outline_with_manifest(
        public, ranked, root)
    excerpt, fetch = fetch_outline_spans(
        root, outline,
        [{"file": "handler.ts", "start_line": 5, "end_line": 5}],
        include_fallback=False,
    )
    assert fetch["completion"]["spans"] >= 1
    assert fetch["completion"]["characters"] > 0
    assert "export function handler" in excerpt


def test_pairing_helpers_are_truth_blind():
    import inspect

    from vulnagent.benchmark.course_vulngym_localize import (
        _completion_spans, _priority_bindings, _reference_chain_pairs,
        fetch_outline_spans, structural_span_findings,
    )

    forbidden = {
        "entry_point", "critical_operation", "truth", "labels", "answers",
        "ground_truth", "entry", "sink",
    }
    for helper in (structural_span_findings, _reference_chain_pairs,
                   _priority_bindings, _completion_spans,
                   fetch_outline_spans):
        parameters = set(inspect.signature(helper).parameters)
        assert not parameters & forbidden, (helper.__name__, parameters)


def test_build_structural_candidates_keep_policy_table_pair(tmp_path):
    from vulnagent.benchmark.course_vulngym_localize import (
        build_structural_candidates, structural_span_findings,
    )

    root = tmp_path / "repo"
    root.mkdir()
    lines = [f"LOG_VALUE_{index} = 'filler {index}'" for index in range(1, 118)]
    lines.append('BUILTINS_DENY_DEFAULT = "eval,exec,compile,open,input,getattr,'
                 'object,type,vars,setattr,delattr,hasattr,dir,memoryview"')
    lines.append("BLOCKED_NAMES = {")
    for name in ("__loader__", "__builtins__", "__globals__", "__spec__",
                 "__name__", "__package__"):
        lines.append(f'    "{name}",')
    lines.append("}")
    lines.append("BLOCKED_ATTRIBUTES = {")
    lines.append('    "__getattribute__",')
    lines.append('    "__getattr__",')
    lines.append('    "__subclasses__",')
    lines.append("}")
    (root / "constants.py").write_text("\n".join(lines), encoding="utf-8")
    outline = {
        "files_selected": [{
            "file": "constants.py",
            "total_lines": len(lines),
            "visible_ranges": [{"start_line": 1, "end_line": len(lines)}],
        }],
    }
    public = {
        "entry_id": "entry-b", "repo_url": "https://example/repo",
        "commit": "b" * 40, "vuln_title": "expression sandbox escape",
        "vuln_category_l1": "代码注入", "vuln_category_l2": "",
    }
    candidates, stats = build_structural_candidates(
        public, root, outline, knowledge=classify_category("代码注入"))
    assert stats["candidate_count"] == len(candidates) >= 1
    assert any(item["entry"]["line"] >= 100 for item in candidates), candidates
    shortlist = stats["shortlist"]
    assert shortlist["by_subtype"].get("binding_priority", 0) >= 1
    assert shortlist["min_score"] == min(item["score"] for item in candidates)
    assert shortlist["min_candidate"]["candidate_id"] in {
        item["candidate_id"] for item in candidates}
    # Candidates carry the enclosing function range, not an invented line.
    for item in candidates:
        assert item["entry_span"]["start_line"] <= item["entry"]["line"]
        assert item["entry"]["line"] <= item["entry_span"]["end_line"]
        assert item["sink_span"]["start_line"] <= item["sink"]["line"]
        assert item["sink"]["line"] <= item["sink_span"]["end_line"]
    findings, _ = structural_span_findings(
        public, root,
        {"constants.py": [{"start_line": 1, "end_line": len(lines)}]},
        knowledge=classify_category("代码注入"),
        max_findings=2_000, binding_limit=48,
    )
    assert any(
        {item["entry_point"]["line"], item["critical_operation"]["line"]}
        == {118, 127}
        for item in findings
    ), findings[:20]


def test_candidate_selection_prompt_shows_function_spans():
    from vulnagent.benchmark.course_vulngym_localize import (
        build_candidate_selection_prompt,
    )

    candidates = [{
        "candidate_id": "C1",
        "entry": {"file": "a.py", "line": 10},
        "sink": {"file": "b.py", "line": 20},
        "entry_span": {"file": "a.py", "start_line": 5, "end_line": 15},
        "sink_span": {"file": "b.py", "start_line": 18, "end_line": 25},
        "signals": ["cross_file_flow", "cross_file"],
        "entry_preview": "def handle(req):",
        "sink_preview": "eval(expr)",
        "score": 12,
    }]
    system, user = build_candidate_selection_prompt(
        {"vuln_title": "expression sandbox escape"}, "", candidates)
    assert "span(" in user
    assert "a.py:10 span(5-15)" in user
    assert "b.py:20 span(18-25)" in user
    assert "never invent" in system


def test_route_registration_resolves_controller_file(tmp_path):
    from vulnagent.benchmark.course_vulngym_localize import (
        build_structural_candidates,
    )

    root = tmp_path / "repo"
    (root / "controllers" / "credentials").mkdir(parents=True)
    (root / "server.ts").write_text(
        "import credentialsRouter from './controllers/credentials'\n"
        "app.use('/api/credentials', credentialsRouter)\n",
        encoding="utf-8")
    (root / "controllers" / "credentials" / "index.ts").write_text(
        "import { readFile } from 'fs'\n"
        "export function getCredential(req: any) {\n"
        "  const path = req.query.path\n"
        "  return readFile(path)\n"
        "}\n"
        "export function deleteCredential(req: any) {\n"
        "  const path = req.query.path\n"
        "  return readFile(path)\n"
        "}\n",
        encoding="utf-8")
    outline = {"files_selected": [
        {"file": "server.ts", "total_lines": 2,
         "visible_ranges": [{"start_line": 1, "end_line": 2}]},
    ]}
    public = {
        "entry_id": "entry-r", "repo_url": "https://example/repo",
        "commit": "r" * 40, "vuln_title": "path traversal",
        "vuln_category_l1": "路径穿越", "vuln_category_l2": "",
    }
    candidates, stats = build_structural_candidates(
        public, root, outline, knowledge=classify_category("路径穿越"),
        include_route_targets=True)
    route = stats["route_resolution"]
    assert "controllers/credentials/index.ts" in route["targets_added"]
    assert route["forms"].get("use") == 1
    assert route["unresolved_count"] == 0
    assert isinstance(candidates, list)


def test_route_dynamic_import_is_recorded_not_skipped(tmp_path):
    from vulnagent.benchmark.course_vulngym_localize import (
        build_structural_candidates,
    )

    root = tmp_path / "repo"
    root.mkdir()
    (root / "server.ts").write_text(
        "const name = process.env.CONTROLLER\n"
        "const controller = require('./' + name)\n"
        "app.use('/x', controller)\n",
        encoding="utf-8")
    outline = {"files_selected": [
        {"file": "server.ts", "total_lines": 3,
         "visible_ranges": [{"start_line": 1, "end_line": 3}]},
    ]}
    public = {
        "entry_id": "entry-d", "repo_url": "https://example/repo",
        "commit": "d" * 40, "vuln_title": "path traversal",
        "vuln_category_l1": "路径穿越", "vuln_category_l2": "",
    }
    _candidates, stats = build_structural_candidates(
        public, root, outline, knowledge=classify_category("路径穿越"),
        include_route_targets=True)
    reasons = {item["reason"] for item in stats["route_resolution"]["unresolved"]}
    assert "dynamic_import" in reasons


def test_import_closure_adds_imported_controller(tmp_path):
    from vulnagent.benchmark.course_vulngym_localize import (
        FileHit, _import_closure,
    )

    root = tmp_path / "repo"
    (root / "controllers").mkdir(parents=True)
    (root / "entry.ts").write_text(
        "import controller from './controllers/c'\n"
        "controller.handle()\n", encoding="utf-8")
    (root / "controllers" / "c.ts").write_text(
        "export default { handle() { return 1 } }\n", encoding="utf-8")
    entry = FileHit("entry.ts", [1], [], 90)
    controller = FileHit("controllers/c.ts", [], [], -5)
    ranked = [entry, controller]
    closed = _import_closure(root, [entry], ranked, limit=4)
    assert [hit.relpath for hit in closed] == ["controllers/c.ts"]


def test_parse_candidate_selection_rejects_unknown_ids():
    from vulnagent.benchmark.course_vulngym_localize import (
        parse_candidate_selection,
    )

    selected, status, issues = parse_candidate_selection(
        '{"selected":[{"id":"C2","reason":"x"},{"id":"C9"}]}', {"C1", "C2"})
    assert status == "ok"
    assert selected == ["C2"]
    assert "selected_id_unknown" in issues
    assert parse_candidate_selection("{}", {"C1"})[1] == "invalid_schema"


def test_callgraph_prefers_entry_callee_over_distant_utility(tmp_path):
    from vulnagent.benchmark.course_vulngym_localize import (
        FileHit, _callgraph_targets,
    )

    root = tmp_path / "repo"
    for directory in ("api", "deep", "impl", "util"):
        (root / directory).mkdir(parents=True)
    (root / "api" / "routes.ts").write_text(
        "router.get('/run', runHandler)\n"
        "runHandler(request)\n", encoding="utf-8")
    (root / "impl" / "runHandler.ts").write_text(
        "export function runHandler(req) { return 1 }\n", encoding="utf-8")
    (root / "util" / "sharedUtility.ts").write_text(
        "export function sharedUtility(x) { return x }\n", encoding="utf-8")
    seeds = [FileHit("api/routes.ts", [1], [1], 50)]
    # Eight distant modules each call the generic utility three times: a util
    # referenced broadly across the repository must not outrank the one callee
    # the entry handler actually names.
    for index in range(8):
        relpath = f"deep/consumer{index}.ts"
        (root / relpath).write_text(
            "sharedUtility(a)\nsharedUtility(b)\nsharedUtility(c)\n",
            encoding="utf-8")
        seeds.append(FileHit(relpath, [], [], 5))
    ranked = seeds + [
        FileHit("util/sharedUtility.ts", [], [], 2),
        FileHit("impl/runHandler.ts", [], [], 1),
    ]
    hits = _callgraph_targets(root, seeds, ranked)
    # The entry callee wins even though the distant utility is referenced far
    # more often: proximity to the entry surface dominates raw call counts.
    assert hits[0].relpath == "impl/runHandler.ts", [h.relpath for h in hits]
    assert "util/sharedUtility.ts" in [h.relpath for h in hits]


def test_registry_map_resolves_node_implementation(tmp_path):
    from vulnagent.benchmark.course_vulngym_localize import (
        FileHit, _registry_targets,
    )

    root = tmp_path / "repo"
    (root / "nodes").mkdir(parents=True)
    (root / "nodes" / "registry.ts").write_text(
        "import { Code } from './Code.node'\n"
        "import { RespondToWebhook } from './RespondToWebhook.node'\n"
        "export const nodeTypes = { code: Code, "
        "respondToWebhook: RespondToWebhook }\n", encoding="utf-8")
    (root / "nodes" / "Code.node.ts").write_text(
        "export class Code { execute() { return 1 } }\n", encoding="utf-8")
    (root / "nodes" / "RespondToWebhook.node.ts").write_text(
        "export class RespondToWebhook { execute() { return 1 } }\n",
        encoding="utf-8")
    seed = FileHit("nodes/registry.ts", [], [], 40)
    ranked = [
        seed,
        FileHit("nodes/RespondToWebhook.node.ts", [], [], -10),
        FileHit("nodes/Code.node.ts", [], [], -20),
    ]
    hits = _registry_targets(root, [seed], ranked)
    assert {hit.relpath for hit in hits} == {
        "nodes/Code.node.ts", "nodes/RespondToWebhook.node.ts"}


def test_hint_targets_use_public_filename_hint(tmp_path):
    from vulnagent.benchmark.course_vulngym_localize import (
        FileHit, _hint_targets,
    )

    root = tmp_path / "repo"
    root.mkdir()
    (root / "expression.ts").write_text("x\n", encoding="utf-8")
    ranked = [
        FileHit("other.ts", [], [], 10),
        FileHit("expression.ts", [], [], -3),
    ]
    hits = _hint_targets(root, ["expression.ts"], ranked)
    assert [hit.relpath for hit in hits] == ["expression.ts"]


def test_outline_signals_default_off_and_record_selection_reason(tmp_path):
    from vulnagent.benchmark.course_vulngym_localize import (
        build_symbol_outline_with_manifest,
    )

    root = tmp_path / "repo"
    (root / "api").mkdir(parents=True)
    (root / "impl").mkdir()
    (root / "api" / "routes.ts").write_text(
        "router.get('/run', runHandler)\n"
        "eval(req.body)\n", encoding="utf-8")
    (root / "impl" / "runHandler.ts").write_text(
        "export function runHandler(req) {\n  return 1\n}\n",
        encoding="utf-8")
    ranked = scan_tree(root, classify_category("代码注入"), [], keep_thin=True)
    public = {
        "project": "demo", "vuln_title": "code injection",
        "vuln_category_l1": "代码注入", "vuln_category_l2": "",
    }
    _s, _u, default = build_symbol_outline_with_manifest(
        public, ranked, root, max_files=1, max_thin_files=1)
    assert default["structural_signals"]["call_closure"] == 0
    assert "impl/runHandler.ts" not in {
        item["file"] for item in default["files_selected"]}

    _s, _u, enabled = build_symbol_outline_with_manifest(
        public, ranked, root, max_files=1, max_thin_files=1,
        include_call_closure=True)
    assert enabled["structural_signals"]["call_closure"] >= 1
    assert enabled["selection_reasons"]["impl/runHandler.ts"] == "call_closure"
    assert "impl/runHandler.ts" in {
        item["file"] for item in enabled["files_selected"]}


if __name__ == "__main__":
    pytest.main([__file__, "-q"])
