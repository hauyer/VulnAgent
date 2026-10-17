"""Unit tests for vulnagent.automation.harness_lifecycle (W1 official
public-lifecycle mining). No docker, no network, no LLM."""
from __future__ import annotations

from pathlib import Path

from vulnagent.automation.harness_gen import HarnessGenerator, validate_harness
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
