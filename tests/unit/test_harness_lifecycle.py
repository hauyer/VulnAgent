"""Unit tests for vulnagent.automation.harness_lifecycle (W1 official
public-lifecycle mining). No docker, no network, no LLM."""
from __future__ import annotations

from pathlib import Path

from vulnagent.automation.harness_gen import (
    HarnessGenerator,
    _build_cov_sh,
    _build_sh,
    validate_harness,
)
from vulnagent.automation.harness_lifecycle import (
    LIFECYCLE_PROFILES,
    build_lifecycle_harness,
    match_lifecycle_profile,
    mine_lifecycle_evidence,
)
from vulnagent.automation.target_ingest import EntryFunction, TargetSpec


def _mujs_spec() -> TargetSpec:
    entries = tuple(
        EntryFunction(name=n, header="mujs.h", signature=f"{n}(void);", return_type="void*")
        for n in ("js_newstate", "js_freestate", "js_dostring")
    )
    return TargetSpec(
        name="mujs", source_url="https://github.com/ccxvii/mujs/tree/1.3.7",
        workspace=Path("/tmp/ws"), language="c", build_system="make",
        header_files=("mujs.h",), entry_functions=entries,
        source_snapshot_id="snap-mujs", include_roots=("."),
    )


def test_mujs_profile_matches_when_required_public_symbols_present():
    profile = match_lifecycle_profile(_mujs_spec())
    assert profile is not None
    assert profile.profile_id == "mujs"


def test_profile_rejected_when_a_required_symbol_is_missing():
    entries = tuple(
        EntryFunction(name=n, header="mujs.h", signature=f"{n}(void);", return_type="void*")
        for n in ("js_newstate", "js_freestate")  # no js_dostring
    )
    spec = TargetSpec(
        name="mujs", source_url="x", workspace=Path("/tmp/ws"),
        language="c", build_system="make", header_files=("mujs.h",),
        entry_functions=entries, source_snapshot_id="snap", include_roots=("."),
    )
    # the profile must NOT be applied to a snapshot lacking the public entry it calls
    assert match_lifecycle_profile(spec) is None


def test_unrelated_target_gets_no_lifecycle():
    spec = _mujs_spec()
    spec = TargetSpec(
        name="libx", source_url="x", workspace=spec.workspace,
        language=spec.language, build_system=spec.build_system,
        header_files=spec.header_files, entry_functions=spec.entry_functions,
        source_snapshot_id="snap", include_roots=("."),
    )
    assert match_lifecycle_profile(spec) is None


def test_mujs_lifecycle_harness_passes_self_check_and_uses_real_state():
    spec = _mujs_spec()
    profile = match_lifecycle_profile(spec)
    assert profile is not None
    harness = build_lifecycle_harness(spec, profile)
    ok, why = validate_harness(harness, spec)
    assert ok, why
    # the official lifecycle is present: create -> run -> release, never a NULL state
    assert "js_newstate(" in harness
    assert "js_dostring(" in harness
    assert "js_freestate(" in harness
    assert "(js_State *)0" not in harness


def test_lifecycle_generator_labeled_in_artifact():
    art = HarnessGenerator(_mujs_spec(), client=None).generate()
    assert art.generator == "lifecycle:mujs"
    assert art.degraded is False


def test_mine_lifecycle_evidence_finds_official_init_in_source_tree(tmp_path: Path):
    profile = next(p for p in LIFECYCLE_PROFILES if p.profile_id == "mujs")
    (tmp_path / "main.c").write_text(
        '#include "mujs.h"\nint main(void){ js_State *J = js_newstate(NULL, NULL, 0); }\n',
        encoding="utf-8",
    )
    assert mine_lifecycle_evidence(tmp_path, profile) is True


def test_mine_lifecycle_evidence_empty_tree_is_false(tmp_path: Path):
    profile = next(p for p in LIFECYCLE_PROFILES if p.profile_id == "mujs")
    assert mine_lifecycle_evidence(tmp_path, profile) is False


def _cgltf_spec() -> TargetSpec:
    entries = tuple(
        EntryFunction(name=n, header="cgltf.h", signature=f"{n}(void);", return_type="void*")
        for n in ("cgltf_parse", "cgltf_free")
    )
    return TargetSpec(
        name="cgltf", source_url="https://github.com/jkuhlmann/cgltf",
        workspace=Path("/tmp/ws"), language="c", build_system="unknown",
        header_files=("cgltf.h",), entry_functions=entries,
        source_snapshot_id="snap-cgltf", include_roots=("."),
    )


def test_cgltf_profile_matches_and_harness_frees():
    spec = _cgltf_spec()
    profile = match_lifecycle_profile(spec)
    assert profile is not None and profile.profile_id == "cgltf"
    harness = build_lifecycle_harness(spec, profile)
    # parse -> free, legal reject on failure, no NULL handle
    assert "cgltf_parse(" in harness
    assert "cgltf_free(" in harness
    assert "cgltf_result_success" in harness


def test_miniaudio_profile_requires_decoder_symbols():
    entries = tuple(
        EntryFunction(name=n, header="miniaudio.h", signature=f"{n}(void);", return_type="void*")
        for n in ("ma_decoder_init_memory", "ma_decoder_read_pcm_frames", "ma_decoder_uninit")
    )
    spec = TargetSpec(
        name="miniaudio", source_url="https://github.com/mackron/miniaudio",
        workspace=Path("/tmp/ws"), language="c", build_system="cmake",
        header_files=("miniaudio.h",), entry_functions=entries,
        source_snapshot_id="snap-ma", include_roots=("."),
    )
    profile = match_lifecycle_profile(spec)
    assert profile is not None and profile.profile_id == "miniaudio"
    harness = build_lifecycle_harness(spec, profile)
    assert "ma_decoder_init_memory(" in harness
    assert "ma_decoder_uninit(" in harness
    assert "MA_SUCCESS" in harness


def test_stb_image_profile_matches():
    entries = tuple(
        EntryFunction(name=n, header="stb_image.h", signature=f"{n}(void);", return_type="void*")
        for n in ("stbi_load_from_memory", "stbi_image_free")
    )
    spec = TargetSpec(
        name="stb", source_url="https://github.com/nothings/stb",
        workspace=Path("/tmp/ws"), language="c", build_system="unknown",
        header_files=("stb_image.h",), entry_functions=entries,
        source_snapshot_id="snap-stb", include_roots=("."),
    )
    profile = match_lifecycle_profile(spec)
    assert profile is not None and profile.profile_id == "stb_image"
    harness = build_lifecycle_harness(spec, profile)
    assert "stbi_load_from_memory(" in harness
    assert "stbi_image_free(" in harness


def test_parson_profile_matches_and_nul_terminates():
    entries = tuple(
        EntryFunction(name=n, header="parson.h", signature=f"{n}(void);", return_type="void*")
        for n in ("json_parse_string", "json_value_free")
    )
    spec = TargetSpec(
        name="parson", source_url="https://github.com/kgabis/parson",
        workspace=Path("/tmp/ws"), language="c", build_system="unknown",
        header_files=("parson.h",), entry_functions=entries,
        source_snapshot_id="snap-parson", include_roots=("."),
    )
    profile = match_lifecycle_profile(spec)
    assert profile is not None and profile.profile_id == "parson"
    harness = build_lifecycle_harness(spec, profile)
    assert "json_parse_string(" in harness
    assert "json_value_free(" in harness


def _libarchive_spec(name: str = "libarchive") -> TargetSpec:
    symbols = (
        "archive_read_new", "archive_read_free",
        "archive_read_support_filter_none", "archive_read_support_filter_xz",
        "archive_read_support_format_rar5", "archive_read_support_format_7zip",
        "archive_read_support_format_raw", "archive_read_open_memory",
        "archive_read_next_header", "archive_read_data",
    )
    entries = tuple(
        EntryFunction(name=name, header="archive.h", signature=f"int {name}(void);",
                      return_type="int")
        for name in symbols
    )
    return TargetSpec(
        name=name, source_url="local-authorized-source",
        workspace=Path("/tmp/libarchive"), language="c", build_system="cmake",
        header_files=("archive.h", "archive_entry.h"), entry_functions=entries,
        source_snapshot_id="snap-libarchive", include_roots=(".",),
    )


def test_libarchive_profile_targets_only_rar5_7z_and_xz():
    spec = _libarchive_spec()
    profile = match_lifecycle_profile(spec)
    assert profile is not None and profile.profile_id == "libarchive-focused"
    artifact = HarnessGenerator(
        spec,
        focus_symbols=(
            "archive_read_support_format_rar5",
            "archive_read_support_format_7zip",
            "archive_read_support_filter_xz",
        ),
        excluded_symbols=("archive_read_support_format_zip",),
    ).generate()

    ok, why = validate_harness(
        artifact.harness_c, spec,
        required_calls=profile.required_symbols,
        excluded_calls=("archive_read_support_format_zip",),
    )
    assert ok, why
    for api in (
        "archive_read_support_format_rar5",
        "archive_read_support_format_7zip",
        "archive_read_support_filter_xz",
        "archive_read_next_header",
        "archive_read_data",
    ):
        assert f"{api}(" in artifact.harness_c
    assert "archive_read_support_format_zip(" not in artifact.harness_c
    assert "archive_read_match_" not in artifact.harness_c
    assert "(struct archive *)0" not in artifact.harness_c
    assert artifact.generator == "lifecycle:libarchive-focused"
    assert artifact.dict_text == ""
    assert "--target archive_static" in artifact.build_sh
    assert "Libs.private" in artifact.build_sh
    assert "libarchive.a" in artifact.build_sh


def test_directory_admitted_libarchive_snapshot_keeps_focused_build():
    # Admission names a directory target after its last path component, so this
    # snapshot arrives as "src"; the admitted source identity must still select
    # the curated harness, the libarchive cmake target and the snapshot restore.
    base = _libarchive_spec()
    spec = TargetSpec(
        name="src",
        source_url=r"d:\work\research_runs\libarchive-03b4260-static\runs\x\workspace\src",
        workspace=base.workspace, language=base.language,
        build_system=base.build_system, header_files=base.header_files,
        entry_functions=base.entry_functions,
        source_snapshot_id=base.source_snapshot_id,
        include_roots=base.include_roots,
    )
    profile = match_lifecycle_profile(spec)
    assert profile is not None and profile.profile_id == "libarchive-focused"
    for script in (_build_sh(spec), _build_cov_sh(spec)):
        assert 'cmake --build "$B" --target archive_static --parallel 2' in script
        assert "Libs.private" in script
        assert "restoring snapshot gaps from git HEAD" in script
        assert "SCRATCH=/tmp/vulnagent-build" in script
        assert 'cp "$B/CMakeCache.txt" "$OUT/' in script


def test_ingested_libarchive_name_uses_focused_build_for_fuzz_and_coverage():
    # The production ingestor prefixes local project names with vulnagent-.
    spec = _libarchive_spec("vulnagent-libarchive")

    for script in (_build_sh(spec), _build_cov_sh(spec)):
        assert "-DENABLE_TEST=OFF" in script
        assert "-DENABLE_TAR=OFF" in script
        assert "-DENABLE_CPIO=OFF" in script
        assert "-DENABLE_CAT=OFF" in script
        assert "-DENABLE_UNZIP=OFF" in script
        assert 'cmake --build "$B" --target archive_static --parallel 2' in script
        assert 'cmake --build "$B" -j"$(nproc)"' not in script
        assert "Libs.private" in script
        assert 'find "$B" -name libarchive.a' in script


def test_harness_gate_rejects_zip_calls_and_null_reader_handles():
    spec = _libarchive_spec()
    profile = match_lifecycle_profile(spec)
    assert profile is not None
    harness = build_lifecycle_harness(spec, profile)

    with_zip = harness.replace(
        "archive_read_support_format_7zip(a);",
        "archive_read_support_format_7zip(a);\n    archive_read_support_format_zip(a);",
    )
    ok, why = validate_harness(
        with_zip, spec, required_calls=profile.required_symbols,
        excluded_calls=("archive_read_support_format_zip",),
    )
    assert not ok and "excluded target call" in why

    with_null = harness.replace(
        "archive_read_support_format_7zip(a);",
        "archive_read_support_format_7zip((struct archive *)0);",
    )
    ok, why = validate_harness(with_null, spec, required_calls=profile.required_symbols)
    assert not ok and "null archive handle" in why
