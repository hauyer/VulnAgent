"""Unit tests for vulnagent.automation.target_ingest. No network, no docker."""
from __future__ import annotations

import tarfile
from pathlib import Path

from vulnagent.automation.target_ingest import (
    TargetIngestor,
    normalize_source,
    parse_header_functions,
)


def _make_synthetic_project(root: Path) -> None:
    proj = root / "libx-1.0"
    (proj / "include").mkdir(parents=True)
    (proj / "src").mkdir()
    (proj / "include" / "libx.h").write_text(
        "/* public api */\n"
        "#ifndef LIBX_H\n#define LIBX_H\n"
        "typedef struct x_ctx x_ctx;\n"
        "x_ctx *x_open(const uint8_t *data, size_t size);\n"
        "int x_parse(x_ctx *ctx, const uint8_t *buf, size_t len);\n"
        "void x_close(x_ctx *ctx);\n"
        "#endif\n",
        encoding="utf-8",
    )
    (proj / "src" / "libx.c").write_text("int x_parse(void *c, const void *b, int l){(void)c;(void)b;(void)l;return 0;}\n", encoding="utf-8")
    (proj / "CMakeLists.txt").write_text("project(libx C)\n", encoding="utf-8")


def test_normalize_source_github_and_paths():
    kind, ref = normalize_source("https://github.com/owner/libx")
    assert kind == "github"
    assert "codeload.github.com/owner/libx" in ref
    kind, ref = normalize_source("https://github.com/owner/libx/tree/v1.2")
    assert ref.endswith("v1.2")


def test_parse_header_functions_finds_public_api():
    h = Path(__file__).parent / "_tmp_libx.h"
    h.write_text(
        "x_ctx *x_open(const uint8_t *data, size_t size);\n"
        "int x_parse(x_ctx *ctx, const uint8_t *buf, size_t len);\n",
        encoding="utf-8",
    )
    fns = parse_header_functions(h)
    names = {f.name for f in fns}
    assert "x_open" in names
    assert "x_parse" in names
    h.unlink()


def test_ingest_directory_probes_and_registers(tmp_path: Path):
    proj = tmp_path / "libx-1.0"
    _make_synthetic_project(tmp_path)
    out = tmp_path / "out"
    result = TargetIngestor(out).ingest(str(proj))
    spec = result.spec
    assert spec.language == "c"
    assert spec.build_system == "cmake"
    assert any("libx.h" in h for h in spec.header_files)
    names = {e.name for e in spec.entry_functions}
    assert "x_parse" in names
    # Every entry API is registered into the shared CallSite registry.
    assert len(result.registry) == len(spec.entry_functions)
    assert spec.source_snapshot_id.startswith("snap-")
    # public include roots detected (lexbor-style /workspace/src/source would be
    # "source"; here headers live under include/)
    assert "include" in spec.include_roots


def test_ingest_tarball_extracts(tmp_path: Path):
    _make_synthetic_project(tmp_path / "stage")
    proj = tmp_path / "stage" / "libx-1.0"
    tgz = tmp_path / "libx.tar.gz"
    with tarfile.open(tgz, "w:gz") as tf:
        tf.add(proj, arcname="libx-1.0")
    out = tmp_path / "out"
    result = TargetIngestor(out).ingest(str(tgz))
    assert result.spec.build_system == "cmake"
    assert len(result.registry) >= 1


def test_include_root_picks_dominant_header_tree_not_incidental_dirs(tmp_path: Path):
    """e2e bug (b): lexbor-style layout has 250 public headers under
    source/lexbor/** but a handful under benchmarks/ and test/. The include
    root must be the public tree (``source``), not the shallow test/bench dirs."""
    proj = tmp_path / "lexbor"
    (proj / "source" / "lexbor" / "core").mkdir(parents=True)
    (proj / "source" / "lexbor" / "html").mkdir(parents=True)
    for i in range(20):
        (proj / "source" / "lexbor" / "core" / f"core{i}.h").write_text(
            f"void core{i}(void);\n", encoding="utf-8")
    for i in range(10):
        (proj / "source" / "lexbor" / "html" / f"html{i}.h").write_text(
            f"void html{i}(void);\n", encoding="utf-8")
    # incidental shallow dirs with a few headers (the old heuristic picked these)
    (proj / "benchmarks").mkdir()
    (proj / "benchmarks" / "benchmark.h").write_text("void bench(void);\n", encoding="utf-8")
    (proj / "test" / "unit").mkdir(parents=True)
    (proj / "test" / "unit" / "t.h").write_text("void t(void);\n", encoding="utf-8")
    (proj / "CMakeLists.txt").write_text("project(lexbor C)\n", encoding="utf-8")
    out = tmp_path / "out"
    spec = TargetIngestor(out).ingest(str(proj)).spec
    assert "source" in spec.include_roots
    assert "benchmarks" not in spec.include_roots
    assert "test" not in spec.include_roots
    assert "." in spec.include_roots
