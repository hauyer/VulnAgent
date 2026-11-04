"""T3: native campaign spec loading, path containment and source snapshot."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.fuzz import native_spec
from vulnagent.fuzz.native_spec import (
    NATIVE_SPEC_SCHEMA,
    NativeSpecError,
    load_native_campaign_spec,
    snapshot_sources,
)


def _target(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    (target / "harness").mkdir(parents=True)
    (target / "lib.c").write_text("int helper(void){return 0;}\n", encoding="utf-8")
    (target / "harness" / "fuzz_target.c").write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long s){return 0;}\n",
        encoding="utf-8",
    )
    return target


def _raw(**overrides):
    raw = {
        "schema": NATIVE_SPEC_SCHEMA,
        "source_root": ".",
        "source_files": ["lib.c"],
        "include_dirs": [],
        "defines": {"DEMO": "1"},
        "compiler_flags": ["-O0"],
        "harness": {
            "dir": "harness",
            "files": ["fuzz_target.c"],
            "entry": "fuzz_target.c",
            "entry_functions": [
                {
                    "name": "LLVMFuzzerTestOneInput",
                    "signature": "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)",
                    "returns_void": False,
                }
            ],
        },
        "binary_name": "demo_fuzzer.exe",
        "mode": "fixed_runs",
        "runs": 100,
        "seed": 7,
        "workers": 1,
        "format": "demo",
    }
    raw.update(overrides)
    return raw


def _request(target: Path, raw) -> SimpleNamespace:
    return SimpleNamespace(target_path=str(target), metadata={"native_campaign": raw})


def test_valid_spec_loads(tmp_path):
    target = _target(tmp_path)
    spec = load_native_campaign_spec(_request(target, _raw()))
    assert spec.mode == "fixed_runs"
    assert spec.runs == 100
    assert spec.workers == 1
    assert spec.harness.entry.name == "fuzz_target.c"
    assert spec.source_files[0].name == "lib.c"
    assert spec.config_header_path is None


def test_invalid_schema_rejected(tmp_path):
    with pytest.raises(NativeSpecError) as excinfo:
        load_native_campaign_spec(_request(_target(tmp_path), _raw(schema="v0")))
    assert excinfo.value.code == "native_spec_invalid:schema"


def test_corpus_mode_requires_manifest(tmp_path):
    target = _target(tmp_path)
    default = load_native_campaign_spec(_request(target, _raw()))
    assert default.corpus_mode == "existing"
    assert default.corpus_manifest is None

    manifest = tmp_path / "corpus_manifest.json"
    manifest.write_text('{"entries": []}', encoding="utf-8")
    spec = load_native_campaign_spec(
        _request(target, _raw(corpus_manifest=str(manifest), corpus_mode="real_primary"))
    )
    assert spec.corpus_manifest == manifest
    assert spec.corpus_mode == "real_primary"

    with pytest.raises(NativeSpecError) as missing:
        load_native_campaign_spec(_request(target, _raw(corpus_mode="real_primary")))
    assert missing.value.code == "native_spec_invalid:corpus_manifest"

    with pytest.raises(NativeSpecError) as unknown:
        load_native_campaign_spec(_request(target, _raw(corpus_mode="bogus")))
    assert unknown.value.code == "native_spec_invalid:corpus_mode"


def test_missing_native_campaign_rejected(tmp_path):
    request = SimpleNamespace(target_path=str(tmp_path), metadata={})
    with pytest.raises(NativeSpecError) as excinfo:
        load_native_campaign_spec(request)
    assert excinfo.value.code == "native_spec_invalid:native_campaign"


def test_path_escape_rejected(tmp_path):
    target = _target(tmp_path)
    (tmp_path / "outside.c").write_text("int x;\n", encoding="utf-8")
    with pytest.raises(NativeSpecError) as excinfo:
        load_native_campaign_spec(
            _request(target, _raw(source_files=["../outside.c"]))
        )
    assert excinfo.value.code == "native_spec_path_escape"


def test_missing_harness_entries_rejected(tmp_path):
    with pytest.raises(NativeSpecError) as excinfo:
        load_native_campaign_spec(
            _request(
                _target(tmp_path),
                _raw(
                    harness={
                        "dir": "harness",
                        "files": ["fuzz_target.c"],
                        "entry": "fuzz_target.c",
                    }
                ),
            )
        )
    assert excinfo.value.code == "native_spec_invalid:entry_functions"


def test_workers_accept_parallel_counts_but_reject_invalid(tmp_path):
    """F01.1 contract: ``workers >= 1`` (default 8); never falls back to 1."""

    target = _target(tmp_path)
    spec = load_native_campaign_spec(_request(target, _raw(workers=4)))
    assert spec.workers == 4

    for invalid in (0, -1, "4", 3.5, True):
        with pytest.raises(NativeSpecError) as excinfo:
            load_native_campaign_spec(_request(target, _raw(workers=invalid)))
        assert excinfo.value.code == "native_spec_invalid:workers"


def test_fixed_runs_requires_runs(tmp_path):
    with pytest.raises(NativeSpecError) as excinfo:
        load_native_campaign_spec(
            _request(_target(tmp_path), _raw(mode="fixed_runs", runs=None))
        )
    assert excinfo.value.code == "native_spec_invalid:runs"


def test_time_bounded_requires_seconds(tmp_path):
    with pytest.raises(NativeSpecError) as excinfo:
        load_native_campaign_spec(
            _request(
                _target(tmp_path),
                _raw(mode="time_bounded", max_total_time_s=None, runs=None),
            )
        )
    assert excinfo.value.code == "native_spec_invalid:max_total_time_s"


def test_sanitizer_disable_flag_rejected(tmp_path):
    with pytest.raises(NativeSpecError) as excinfo:
        load_native_campaign_spec(
            _request(
                _target(tmp_path),
                _raw(compiler_flags=["-fno-sanitize=address"]),
            )
        )
    assert excinfo.value.code == "native_spec_invalid:compiler_flags"


def test_libarchive_requires_sealed_config_header(tmp_path):
    target = _target(tmp_path)
    (target / "archive_platform.h").write_text("#pragma once\n", encoding="utf-8")
    with pytest.raises(NativeSpecError) as excinfo:
        load_native_campaign_spec(_request(target, _raw()))
    assert excinfo.value.code == "native_spec_invalid:config_header"


def test_sealed_config_header_missing_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(
        native_spec, "SEALED_CONFIG_HEADER_PATH", tmp_path / "missing.h"
    )
    with pytest.raises(NativeSpecError) as excinfo:
        load_native_campaign_spec(
            _request(_target(tmp_path), _raw(config_header="sealed"))
        )
    assert excinfo.value.code == "native_config_missing"


def test_sealed_config_header_tampered_is_refused(tmp_path, monkeypatch):
    header = tmp_path / "tampered.h"
    header.write_text("#define X 1\n", encoding="utf-8")
    monkeypatch.setattr(native_spec, "SEALED_CONFIG_HEADER_PATH", header)
    monkeypatch.setattr(native_spec, "SEALED_CONFIG_HEADER_SHA256", "0" * 64)
    with pytest.raises(NativeSpecError) as excinfo:
        load_native_campaign_spec(
            _request(_target(tmp_path), _raw(config_header="sealed"))
        )
    assert excinfo.value.code == "native_config_hash_mismatch"


def test_prebuilt_binary_requires_existing_exe(tmp_path):
    target = _target(tmp_path)
    with pytest.raises(NativeSpecError) as excinfo:
        load_native_campaign_spec(
            _request(target, _raw(prebuilt_binary=str(tmp_path / "missing.exe")))
        )
    assert excinfo.value.code == "native_spec_invalid:prebuilt_binary"


def test_snapshot_copies_and_is_stable(tmp_path):
    target = _target(tmp_path)
    spec = load_native_campaign_spec(_request(target, _raw(config_header="sealed")))
    run_root = tmp_path / "run"
    first = snapshot_sources(spec, run_root)
    assert (first.source_dir / "lib.c").is_file()
    assert (first.harness_dir / "fuzz_target.c").is_file()
    assert first.config_header is not None and first.config_header.is_file()
    assert (target / "lib.c").read_text(encoding="utf-8") == (
        "int helper(void){return 0;}\n"
    )
    assert first.file_count >= 3

    second = snapshot_sources(spec, run_root)
    assert second.snapshot_id == first.snapshot_id

    (target / "lib.c").write_text("int helper(void){return 1;}\n", encoding="utf-8")
    third_spec = load_native_campaign_spec(_request(target, _raw(config_header="sealed")))
    third = snapshot_sources(third_spec, run_root)
    assert third.snapshot_id != first.snapshot_id
