"""Wave L3: zero-LLM package/entry/sink atlas."""

from __future__ import annotations

from pathlib import Path

from vulnagent.research.repo_atlas import build_repo_atlas


def _monorepo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "apps" / "api").mkdir(parents=True)
    (root / "libs" / "parser").mkdir(parents=True)
    (root / "apps" / "api" / "package.json").write_text("{}", encoding="utf-8")
    (root / "libs" / "parser" / "pyproject.toml").write_text(
        "[project]\nname='parser'\n", encoding="utf-8")
    (root / "apps" / "api" / "server.ts").write_text(
        "import express from 'express';\n"
        "const app = express();\n"
        "app.use(auth);\n"
        "app.get('/users/:id', (req, res) => { res.send(db.query(req.params.id)); });\n",
        encoding="utf-8",
    )
    (root / "libs" / "parser" / "parse.py").write_text(
        "import subprocess\n"
        "def parse(data):\n"
        "    if data.startswith(b'MAG'):\n"
        "        subprocess.run(data, shell=True)\n",
        encoding="utf-8",
    )
    return root


def test_atlas_finds_packages_entries_middleware_and_sinks(tmp_path: Path) -> None:
    atlas = build_repo_atlas(_monorepo(tmp_path), query="parser command")
    assert len(atlas.packages) >= 2
    names = {pkg.name for pkg in atlas.packages}
    assert {"api", "parser"} <= names
    api = next(pkg for pkg in atlas.packages if pkg.name == "api")
    parser = next(pkg for pkg in atlas.packages if pkg.name == "parser")
    assert any("/users/:id" in entry for entry in api.entries)
    assert api.middleware >= 1
    assert parser.sinks.get("command", 0) >= 1
    assert atlas.total_files >= 2


def test_atlas_prompt_is_bounded_and_reports_locked_packages(tmp_path: Path) -> None:
    atlas = build_repo_atlas(_monorepo(tmp_path), query="parser")
    text = atlas.to_prompt(max_chars=500)
    assert len(text) <= 500
    assert "REPO ATLAS" in text
    assert "locked=True" in text
    assert len(atlas.top(2)) == 2


def test_empty_repo_is_reported_not_invented(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    atlas = build_repo_atlas(empty)
    assert len(atlas.packages) == 1
    assert atlas.packages[0].files == 0
    assert atlas.packages[0].entries == []
