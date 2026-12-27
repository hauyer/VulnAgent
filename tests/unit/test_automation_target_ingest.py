"""Unit tests for vulnagent.automation.target_ingest. No network, no docker."""
from __future__ import annotations

import tarfile
from pathlib import Path

from vulnagent.automation.target_ingest import (
    TargetIngestor,
    _derive_target_name,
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


def test_ingest_single_c_translation_unit_discovers_linkable_entry(tmp_path: Path):
    """Headerless, self-contained parser files must enter the formal path."""
    project = tmp_path / "luma"
    project.mkdir()
    (project / "luma_chunk_reader.c").write_text(
        "#include <stddef.h>\n"
        "#include <string.h>\n"
        "static int internal_helper(const unsigned char *p) { return p != 0; }\n"
        "int luma_chunk_parse(const unsigned char *data, size_t size) {\n"
        "  unsigned char out[8] = {0};\n"
        "  if (size > sizeof(out)) return -1;\n"
        "  if (size) memcpy(out, data, size);\n"
        "  return internal_helper(out);\n"
        "}\n",
        encoding="utf-8",
    )

    result = TargetIngestor(tmp_path / "workspace").ingest(str(project))

    assert result.spec.build_system == "unknown"
    assert result.spec.source_files == ("luma_chunk_reader.c",)
    entries = {entry.name: entry for entry in result.spec.entry_functions}
    assert "luma_chunk_parse" in entries
    assert "internal_helper" not in entries
    entry = entries["luma_chunk_parse"]
    assert entry.source_file == "luma_chunk_reader.c"
    assert entry.signature.startswith("int luma_chunk_parse(")
    assert len(result.registry) == 1
    ref = result.registry.all_refs()[0]
    assert ref.file == "luma_chunk_reader.c"
    assert ref.file_hash
    assert "one C translation unit" in " ".join(result.spec.warnings)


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


def test_nested_header_dirs_become_include_roots(tmp_path: Path):
    """e2e problem 2: uavs3d's public header lives at source/decoder/uavs3d.h.
    The bare ``#include "uavs3d.h"`` in the harness must resolve, so the nested
    directory holding it must be an ``-I`` root."""
    proj = tmp_path / "uavs3d"
    (proj / "source" / "decoder").mkdir(parents=True)
    (proj / "source" / "decoder" / "uavs3d.h").write_text(
        "int uavs3d_decode(void);\n", encoding="utf-8")
    (proj / "CMakeLists.txt").write_text("project(uavs3d C)\n", encoding="utf-8")
    out = tmp_path / "out"
    spec = TargetIngestor(out).ingest(str(proj)).spec
    assert "source" in spec.include_roots
    assert "source/decoder" in spec.include_roots


def test_root_and_subdir_headers_become_include_roots(tmp_path: Path):
    """Acceptance: a.h at root and b.h in sub/ -> both dirs covered."""
    proj = tmp_path / "mixed"
    proj.mkdir()
    (proj / "a.h").write_text("void a(void);\n", encoding="utf-8")
    (proj / "sub").mkdir()
    (proj / "sub" / "b.h").write_text("void b(void);\n", encoding="utf-8")
    (proj / "sub" / "b.c").write_text("void b(void) {}\n", encoding="utf-8")
    out = tmp_path / "out"
    spec = TargetIngestor(out).ingest(str(proj)).spec
    assert "." in spec.include_roots
    assert "sub" in spec.include_roots


def test_build_dir_header_copies_are_excluded(tmp_path: Path):
    """Headers inside a cmake build tree must never become -I roots."""
    proj = tmp_path / "libx"
    (proj / "src").mkdir(parents=True)
    (proj / "src" / "good.h").write_text("void good(void);\n", encoding="utf-8")
    (proj / "build" / "cmbuild").mkdir(parents=True)
    (proj / "build" / "cmbuild" / "good.h").write_text("void good(void);\n", encoding="utf-8")
    out = tmp_path / "out"
    spec = TargetIngestor(out).ingest(str(proj)).spec
    assert "src" in spec.include_roots
    assert not any(r.startswith("build") for r in spec.include_roots)


def test_parse_header_functions_handles_kandr_proto_macros(tmp_path: Path):
    """oniguruma-style headers declare the public API as
    ``int onig_new P_((args));``. Without folding P_(( the whole public API
    (pattern compiler, matcher) is invisible to the admission probe, and the
    harness ends up calling internal setup/teardown functions instead.
    Also: ``typedef int (*warn_func)(const char*)`` must not leak the type
    keyword ``int``/``void`` as a fake entry name."""
    h = tmp_path / "oniguruma.h"
    h.write_text(
        "ONIG_EXTERN\n"
        "int onig_new P_((OnigRegex*, const OnigUChar* pattern, const OnigUChar* pattern_end,\n"
        "    int option, void* enc, void* syntax, void* einfo));\n"
        "ONIG_EXTERN\n"
        "int onig_search P_((OnigRegex reg, const OnigUChar* str, const OnigUChar* end,\n"
        "    OnigRegion* region, int option));\n"
        "typedef int (*OnigWarnFunc)(const char* s);\n",
        encoding="utf-8",
    )
    fns = parse_header_functions(h)
    names = {f.name for f in fns}
    assert "onig_new" in names
    assert "onig_search" in names
    # junk from function-pointer typedefs / the P_ macro itself is gone
    assert "int" not in names
    assert "void" not in names
    assert "P_" not in names


def test_autotools_src_layout_gets_src_in_include_roots(tmp_path: Path):
    """Autotools projects frequently keep the public header in src/ rather
    than include/ (oniguruma: src/oniguruma.h). For build_system==autotools,
    src/ must be an -I root even if the dominant-tree threshold would miss it."""
    proj = tmp_path / "onig"
    (proj / "src").mkdir(parents=True)
    (proj / "src" / "oniguruma.h").write_text(
        "int onig_new(void);\n", encoding="utf-8")
    (proj / "configure").write_text("#!/bin/sh\ntrue\n", encoding="utf-8")
    (proj / "Makefile.in").write_text("# placeholder\n", encoding="utf-8")
    # an incidental tree that currently holds MORE headers than src/
    (proj / "test" / "data").mkdir(parents=True)
    for i in range(5):
        (proj / "test" / "data" / f"t{i}.h").write_text("void t(void);\n", encoding="utf-8")
    out = tmp_path / "out"
    spec = TargetIngestor(out).ingest(str(proj)).spec
    assert spec.build_system == "autotools"
    assert "src" in spec.include_roots
    assert "onig_new" in {e.name for e in spec.entry_functions}


def test_static_internal_helpers_are_not_public_entries(tmp_path: Path):
    """Public-API priority: a fuzz harness links against exported symbols only.
    static helpers in the same header must not flood the entry set and crowd
    out the real public symbols."""
    h = tmp_path / "mixed.h"
    h.write_text(
        "int public_parse(const char *s);\n"
        "static int internal_helper(const char *s);\n"
        "static inline void internal_inline(void);\n"
        "void public_free(void *p);\n",
        encoding="utf-8",
    )
    names = {f.name for f in parse_header_functions(h)}
    assert "public_parse" in names
    assert "public_free" in names
    assert "internal_helper" not in names
    assert "internal_inline" not in names


def test_oniguruma_style_src_header_extracts_real_entries(tmp_path: Path):
    """e2e failure: autotools layout keeps the public header in src/*.h. The
    real parse/compile/search entries must be extracted, not just setup/teardown
    helpers such as onig_add_end_call."""
    proj = tmp_path / "onig"
    (proj / "src").mkdir(parents=True)
    (proj / "src" / "oniguruma.h").write_text(
        "ONIG_EXTERN int onig_new P_((OnigRegex*, const OnigUChar*, const OnigUChar*, int, void*, void*, void*));\n"
        "ONIG_EXTERN int onig_compile P_((OnigRegex*, const OnigUChar*, const OnigUChar*));\n"
        "ONIG_EXTERN int onig_search P_((OnigRegex, const OnigUChar*, const OnigUChar*, const OnigUChar*, const OnigUChar*, void*, int));\n"
        "ONIG_EXTERN void onig_free P_((OnigRegex));\n"
        "ONIG_EXTERN int onig_add_end_call P_((void*, void*));\n",
        encoding="utf-8",
    )
    (proj / "configure").write_text("#!/bin/sh\ntrue\n", encoding="utf-8")
    spec = TargetIngestor(tmp_path / "out").ingest(str(proj)).spec
    names = {e.name for e in spec.entry_functions}
    assert "onig_new" in names
    assert "onig_compile" in names
    assert "onig_search" in names
    assert "onig_free" in names
    # setup helper is still registered (harmless), but the real entries win
    assert "onig_add_end_call" in names
    assert "src" in spec.include_roots


def test_target_name_is_repo_name_not_version_stem():
    """Regression: ``Path(source).stem`` on
    ``https://github.com/ccxvii/mujs/tree/1.3.7`` took the last component
    ``1.3.7`` and stripped ``.7`` as an extension, so every artifact was named
    ``1.3``. The name must be the repository name (or the tarball basename with
    the version stripped), never a version fragment."""
    kind, ref = normalize_source("https://github.com/ccxvii/mujs/tree/1.3.7")
    assert _derive_target_name(kind, "https://github.com/ccxvii/mujs/tree/1.3.7", ref) == "mujs"
    # tarball: mujs-1.3.7.tar.gz -> mujs (version suffix stripped)
    assert _derive_target_name("tarball", "x", "/tmp/mujs-1.3.7.tar.gz") == "mujs"
    # plain directory keeps its basename
    assert _derive_target_name("directory", "x", "/opt/mujs") == "mujs"
