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
    _program_facts_for_prompt_files,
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

    assert sink_context["window_selection"] == {
        "strategy": "sink_lines", "anchor_lines": [10],
        "around_lines": 0, "max_excerpt_lines": 3,
    }
    assert source_context["window_selection"]["strategy"] == "source_lines"
    assert source_context["window_selection"]["anchor_lines"] == [7]
    assert fallback_context["window_selection"]["strategy"] == "fallback_center"
    assert fallback_context["window_selection"]["anchor_lines"] == [1]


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


if __name__ == "__main__":
    pytest.main([__file__, "-q"])
