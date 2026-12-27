"""T6: type_origin, smoke and crash attribution gates for native campaigns."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from vulnagent.fuzz.native_gate import evaluate_native_campaign
from vulnagent.fuzz.native_spec import NATIVE_SPEC_SCHEMA, load_native_campaign_spec, snapshot_sources

ASAN_LOG = "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x0"
SMOKE_OK_LOG = "INITED\n"

CLEAN_HARNESS = """#include <stddef.h>
#include <stdint.h>
int demo_parse(const unsigned char *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    return demo_parse(data, size);
}
"""

CONFUSED_HARNESS = """#include <stddef.h>
#include <stdint.h>
#include "demo.h"
int demo_parse(const unsigned char *data, size_t size);
struct ctx { int x; };
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const struct ctx *c = (const struct ctx *)data;
    demo_parse(data, size);
    return c->x;
}
"""


def _setup(tmp_path: Path, harness: str, *, fixed: bool = False):
    target = tmp_path / "target"
    (target / "harness").mkdir(parents=True)
    (target / "lib.c").write_text("int helper(void){return 0;}\n", encoding="utf-8")
    (target / "harness" / "fuzz_target.c").write_text(harness, encoding="utf-8")
    raw = {
        "schema": NATIVE_SPEC_SCHEMA,
        "source_root": ".",
        "source_files": ["lib.c"],
        "include_dirs": [],
        "defines": {},
        "compiler_flags": [],
        "harness": {
            "dir": "harness",
            "files": ["fuzz_target.c"],
            "entry": "fuzz_target.c",
            "entry_functions": [
                {
                    "name": "demo_parse",
                    "signature": "int demo_parse(const unsigned char *data, size_t size)",
                    "returns_void": False,
                },
                {
                    "name": "LLVMFuzzerTestOneInput",
                    "signature": "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)",
                    "returns_void": False,
                },
            ],
        },
        "binary_name": "demo.exe",
        "mode": "fixed_runs",
        "runs": 10,
        "seed": 1,
        "workers": 1,
        "format": "demo",
        "fixed_sources": [],
    }
    if fixed:
        baseline = tmp_path / "baseline.c"
        baseline.write_text("int helper(void){return 0;}\n", encoding="utf-8")
        raw["fixed_sources"] = [str(baseline)]
        raw["fixed_commit"] = "deadbeef"
    spec = load_native_campaign_spec(
        SimpleNamespace(target_path=str(target), metadata={"native_campaign": raw})
    )
    snapshot = snapshot_sources(spec, tmp_path / "run")
    return spec, snapshot


IDENTITY = {
    "input_sha256": "a" * 64,
    "run_id": "b" * 20,
    "binary_sha256": "c" * 64,
}


def test_type_origin_confused_never_creates_candidate(tmp_path):
    spec, snapshot = _setup(tmp_path, CONFUSED_HARNESS)
    decision = evaluate_native_campaign(
        spec,
        snapshot,
        smoke_log=SMOKE_OK_LOG,
        smoke_exit_code=0,
        executed_units=1,
        crash_log=ASAN_LOG,
        replay_identity=IDENTITY,
    )
    assert decision.validity.type_origin == "confused"
    assert decision.candidates_allowed is False
    assert decision.verdict == "type_origin_confused"
    assert decision.to_metadata()["validity"] == "invalid"


def test_smoke_crash_on_seed_blocks_candidate(tmp_path):
    spec, snapshot = _setup(tmp_path, CLEAN_HARNESS)
    decision = evaluate_native_campaign(
        spec,
        snapshot,
        smoke_log=ASAN_LOG,
        smoke_exit_code=1,
        executed_units=1,
        crash_log=ASAN_LOG,
        replay_identity=IDENTITY,
    )
    assert decision.smoke == "harness_crash_on_seed"
    assert decision.candidates_allowed is False
    assert decision.verdict == "smoke_crash_on_seed"


def test_smoke_unknown_blocks_candidate(tmp_path):
    spec, snapshot = _setup(tmp_path, CLEAN_HARNESS)
    decision = evaluate_native_campaign(
        spec,
        snapshot,
        smoke_log="",
        smoke_exit_code=None,
        executed_units=0,
        crash_log=ASAN_LOG,
        replay_identity=IDENTITY,
    )
    assert decision.smoke == "smoke_unknown"
    assert decision.candidates_allowed is False
    assert decision.verdict == "smoke_unknown"


def test_target_fault_with_identity_allows_candidate(tmp_path):
    spec, snapshot = _setup(tmp_path, CLEAN_HARNESS)
    decision = evaluate_native_campaign(
        spec,
        snapshot,
        smoke_log=SMOKE_OK_LOG,
        smoke_exit_code=0,
        executed_units=1,
        crash_log=ASAN_LOG,
        replay_identity=IDENTITY,
    )
    assert decision.validity.type_origin == "clean"
    assert decision.attribution == "target_fault"
    assert decision.candidates_allowed is True
    assert decision.verdict == "candidate"


def test_no_crash_is_not_labelled_harness_invalid(tmp_path):
    spec, snapshot = _setup(tmp_path, CLEAN_HARNESS)

    decision = evaluate_native_campaign(
        spec,
        snapshot,
        smoke_log=SMOKE_OK_LOG,
        smoke_exit_code=0,
        executed_units=1,
        replay_identity=IDENTITY,
    )
    assert decision.attribution == "no_crash"
    assert decision.candidates_allowed is False
    assert decision.verdict == "no_crash"


def test_missing_replay_identity_blocks_candidate(tmp_path):
    spec, snapshot = _setup(tmp_path, CLEAN_HARNESS)
    decision = evaluate_native_campaign(
        spec,
        snapshot,
        smoke_log=SMOKE_OK_LOG,
        smoke_exit_code=0,
        executed_units=1,
        crash_log=ASAN_LOG,
        replay_identity={"run_id": "b" * 20},
    )
    assert decision.candidates_allowed is False
    assert decision.verdict == "replay_identity_incomplete"


def test_fixed_run_never_claims_repair(tmp_path):
    spec, snapshot = _setup(tmp_path, CLEAN_HARNESS, fixed=True)
    decision = evaluate_native_campaign(
        spec,
        snapshot,
        smoke_log=SMOKE_OK_LOG,
        smoke_exit_code=0,
        executed_units=1,
        crash_log=ASAN_LOG,
        fixed=True,
        replay_identity=IDENTITY,
    )
    assert decision.candidates_allowed is False
    assert decision.verdict == "fixed_still_crashes"

    no_crash = evaluate_native_campaign(
        spec,
        snapshot,
        smoke_log=SMOKE_OK_LOG,
        smoke_exit_code=0,
        executed_units=1,
        fixed=True,
        replay_identity=IDENTITY,
    )
    assert no_crash.candidates_allowed is False
    assert no_crash.verdict == "fixed_no_observed_crash"
