from __future__ import annotations

from pathlib import Path

from vulnagent.benchmark.course_vulngym_localize import (
    FileHit,
    expand_title_token_findings,
)


def test_title_token_same_file_recall(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    source = root / "web_fetch.go"
    lines = ["package tools", ""]
    lines.extend(f"// filler {i}" for i in range(1, 120))
    lines.append("func Execute() {")
    lines.extend(f"// body {i}" for i in range(1, 20))
    lines.append("}")
    lines.extend(f"// deep {i}" for i in range(1, 250))
    lines.append("func fetchWithBrowser() {")
    lines.append("    chromedp.Run(ctx, chromedp.Navigate(targetURL))")
    lines.append("}")
    source.write_text("\n".join(lines) + "\n", encoding="utf-8")

    hit = FileHit(
        relpath="web_fetch.go",
        sink_lines=[len(lines) - 2],
        source_lines=[123],
        score=10,
        hint_tier=True,
        entry_surface=True,
        entry_surface_lines=[123],
    )
    public = {
        "repo_url": "https://github.com/example/repo",
        "commit": "a" * 40,
        "vuln_title": "web_fetch SSRF via chromedp",
        "entry_id": "entry-test",
    }
    findings = expand_title_token_findings(public, [hit], root, limit=40)
    assert findings
    assert any(
        item["entry_point"]["file"] == "web_fetch.go"
        and item["critical_operation"]["file"] == "web_fetch.go"
        and item["critical_operation"]["line"] == len(lines) - 2
        for item in findings
    )
