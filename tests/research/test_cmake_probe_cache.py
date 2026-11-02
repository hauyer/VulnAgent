from __future__ import annotations

import json
from pathlib import Path

from vulnagent.research.cmake_probe_cache import (
    cmake_config_signature,
    find_legacy_cmake_probe_values,
    parse_cmake_probe_cache,
    read_completed_cmake_cache,
    render_cmake_probe_init,
)


def _build_script(*, cached: bool = False) -> str:
    command = "cmake_with_probe_cache /workspace/cmake_probe_init_build.cmake -G" if cached else "cmake -G"
    return (
        'CFLAGS="-g -O1 -fsanitize=address,undefined"\n'
        'SRC=/workspace/src\nB=/workspace/build/cmbuild\n'
        f'{command} "Unix Makefiles" -S "$SRC" -B "$B" \\\n'
        '  -DBUILD_SHARED_LIBS=OFF \\\n'
        '  -DCMAKE_C_FLAGS="$CFLAGS"\n'
    )


def test_probe_parser_keeps_only_small_feature_values():
    parsed = parse_cmake_probe_cache(
        "HAVE_LIBACL:INTERNAL=1\n"
        "HAVE_BCRYPT_H:INTERNAL=\n"
        "SIZEOF_WCHAR_T:INTERNAL=4\n"
        "ACL_LIBRARY:FILEPATH=/usr/lib/libacl.so\n"
        "HAVE_BAD:INTERNAL=/tmp/value\n"
        "HAVE_LIST:INTERNAL=a;b\n"
    )
    assert parsed == {
        "HAVE_BCRYPT_H": "",
        "HAVE_LIBACL": "1",
        "SIZEOF_WCHAR_T": "4",
    }


def test_probe_parser_accepts_named_cmake_test_results_but_not_neighbors():
    parsed = parse_cmake_probe_cache(
        "//Test MAJOR_IN_MKDEV\n"
        "MAJOR_IN_MKDEV:INTERNAL=\n"
        "//ADVANCED property for variable: SOME_SETTING\n"
        "SOME_SETTING:INTERNAL=1\n"
        "//Result of TRY_COMPILE\n"
        "CUSTOM_COMPILE_TEST:INTERNAL=FALSE\n"
        "ACL_LIBRARY:FILEPATH=/usr/lib/libacl.so\n"
    )
    assert parsed == {
        "CUSTOM_COMPILE_TEST": "FALSE",
        "MAJOR_IN_MKDEV": "",
    }
    rendered = render_cmake_probe_init(
        parsed, allowed_probe_names={"CUSTOM_COMPILE_TEST", "MAJOR_IN_MKDEV"},
    )
    assert 'set(CUSTOM_COMPILE_TEST "FALSE" CACHE INTERNAL' in rendered
    assert 'set(MAJOR_IN_MKDEV "" CACHE INTERNAL' in rendered
    assert "SOME_SETTING" not in rendered


def test_preload_is_safe_and_signature_ignores_cache_injection():
    script = render_cmake_probe_init({"HAVE_LIBACL": "1", "ACL_LIBRARY": "/secret/path"})
    assert 'set(HAVE_LIBACL "1" CACHE INTERNAL' in script
    assert "ACL_LIBRARY" not in script
    assert cmake_config_signature(_build_script(), mode="build") == cmake_config_signature(
        _build_script(cached=True), mode="build",
    )


def test_legacy_cache_import_requires_exact_target_image_and_config(tmp_path):
    artifacts = tmp_path / "artifacts"
    run = artifacts / "research_runs" / "sample" / "runs" / "old"
    workspace = run / "workspace"
    harness = workspace / "harness-v0"
    build = workspace / "build-v0" / "cmbuild"
    (harness).mkdir(parents=True)
    (build / "CMakeFiles").mkdir(parents=True)
    (build / "CMakeFiles" / "cmake.check_cache").write_text("", encoding="utf-8")
    (build / "CMakeFiles" / "Makefile.cmake").write_text("", encoding="utf-8")
    (build / "Makefile").write_text("", encoding="utf-8")
    (harness / "build.sh").write_text(_build_script(), encoding="utf-8")
    (build / "CMakeCache.txt").write_text(
        "HAVE_LIBACL:INTERNAL=1\nACL_LIBRARY:FILEPATH=/usr/lib/libacl.so\n",
        encoding="utf-8",
    )
    (run / "run_identity.json").write_text(json.dumps({
        "target_name": "libarchive",
        "target_tree_hash": "a" * 64,
        "image_digest": "sha256:" + "b" * 64,
        "target_dirty": False,
        "build_config": "harness-v0",
    }), encoding="utf-8")

    values = find_legacy_cmake_probe_values(
        artifacts_root=artifacts, target_name="libarchive",
        target_tree_hash="a" * 64, image_digest="sha256:" + "b" * 64,
        build_script=_build_script(cached=True), mode="build",
    )
    assert values == {"HAVE_LIBACL": "1"}
    assert find_legacy_cmake_probe_values(
        artifacts_root=artifacts, target_name="libarchive",
        target_tree_hash="c" * 64, image_digest="sha256:" + "b" * 64,
        build_script=_build_script(cached=True), mode="build",
    ) is None


def test_incomplete_cmake_configure_does_not_produce_memory(tmp_path):
    cache_path = tmp_path / "cmbuild" / "CMakeCache.txt"
    cache_path.parent.mkdir()
    cache_path.write_text("HAVE_LIBACL:INTERNAL=1\n", encoding="utf-8")
    assert read_completed_cmake_cache(cache_path) is None
