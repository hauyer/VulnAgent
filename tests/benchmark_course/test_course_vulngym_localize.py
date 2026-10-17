"""Unit tests for the autonomous VulnGym localization engine.

The localizer must consume only public advisory fields (never ground-truth
entry_point / critical_operation) and produce candidate (entry, sink) pairs
from a deterministic static pass plus whatever the local model returns.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[2] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from vulnagent.benchmark.course_vulngym_localize import (  # noqa: E402
    classify_category,
    parse_model_locations,
    scan_tree,
    synthesize_findings,
    title_file_hints,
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
