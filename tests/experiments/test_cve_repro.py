"""CVE-repro run-side + verification scripts: unit tests (M2-7)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "experiments" / "research"))

import run_cve_repro as run_side  # noqa: E402
import verify_cve_repro as verify_side  # noqa: E402


class TestTargets:
    def test_builtin_default_matches_yaml(self) -> None:
        targets = run_side.load_targets()
        assert "tinyxml2-character-ref" in targets
        cfg = targets["tinyxml2-character-ref"]
        assert cfg["compiler"].startswith("clang++-18")
        assert "-DTINYXML2_DEBUG" in cfg["compiler"]
        assert cfg["harness"].endswith("fuzz_xml.cpp")

    def test_yaml_file_loads_when_present(self) -> None:
        path = run_side.REPO_ROOT / "configs" / "research" / "repro_targets.yaml"
        if path.is_file():
            targets = run_side.load_targets(path)
            assert "tinyxml2-character-ref" in targets

    def test_isolation_contract_no_answers_in_run_side(self) -> None:
        # The run-side config and script must never contain CVE ids or
        # the expected function name (plan section 8.4.7 isolation).
        path = run_side.REPO_ROOT / "configs" / "research" / "repro_targets.yaml"
        text = path.read_text(encoding="utf-8")
        assert "CVE-" not in text
        assert "GetCharacterRef" not in text
        script = Path(run_side.__file__).read_text(encoding="utf-8")
        assert "CVE-" not in script
        assert "GetCharacterRef" not in script

    def test_run_side_never_contains_answers_in_any_form(self) -> None:
        script = Path(run_side.__file__).read_text(encoding="utf-8")
        for banned in ("cve_id", "expected_function", "trigger_shape", "50615", "50614"):
            assert banned not in script


class TestCrashClassification:
    def test_assertion(self) -> None:
        assert run_side.classify_crash("Assertion `x' failed.") == "assertion"

    def test_asan_overflow(self) -> None:
        assert (
            run_side.classify_crash("AddressSanitizer: heap-buffer-overflow")
            == "asan_overflow"
        )

    def test_unknown(self) -> None:
        assert run_side.classify_crash("nothing here") == "unknown"

    def test_leak_is_class_separately(self) -> None:
        """CWE-404/resource-exhaustion leaks must never read as corruption."""
        assert run_side.classify_crash(
            "ERROR: LeakSanitizer: detected memory leaks"
        ) == "leak"

    def test_uaf_distinguished(self) -> None:
        assert run_side.classify_crash(
            "AddressSanitizer: heap-use-after-free on address 0x1") == "asan_uaf"

    def test_stack_overflow_distinguished(self) -> None:
        assert run_side.classify_crash(
            "AddressSanitizer: stack-buffer-overflow") == "asan_stack_overflow"

    def test_double_free_distinguished(self) -> None:
        assert run_side.classify_crash(
            "AddressSanitizer: attempting double-free") == "double_free"


class TestCrashOrigin:
    def test_target_frame_origin(self) -> None:
        log = (
            "AddressSanitizer: heap-buffer-overflow\n"
            "    #0 0x10 in do_parse parser.c:42:5\n"
            "    #1 0x20 in fuzz_target fuzz_demo.c:10:3\n"
        )
        origin = run_side.crash_origin(
            log, harness_files={"fuzz_demo.c"}, target_files={"parser.c"}
        )
        assert origin == "target"

    def test_harness_frame_origin(self) -> None:
        log = (
            "AddressSanitizer: heap-buffer-overflow\n"
            "    #0 0x10 in LLVMFuzzerTestOneInput fuzz_demo.c:12:3\n"
            "    #1 0x20 in parser parser.c:99\n"
        )
        origin = run_side.crash_origin(
            log, harness_files={"fuzz_demo.c"}, target_files={"parser.c"}
        )
        assert origin == "harness"

    def test_unknown_origin_when_no_symbols(self) -> None:
        origin = run_side.crash_origin(
            "AddressSanitizer: crash\n#0 0x1 in ???\n",
            harness_files={"fuzz_demo.c"}, target_files={"parser.c"},
        )
        assert origin == "unknown"

    def test_leak_allocation_in_target_is_target(self) -> None:
        log = (
            "LeakSanitizer: detected memory leaks\n"
            "    #0 0x10 in malloc\n"
            "    #1 0x20 in make_ctx parser.c:339:7\n"
        )
        origin = run_side.crash_origin(
            log, harness_files={"fuzz_demo.c"}, target_files={"parser.c"}
        )
        assert origin == "target"


class TestStackExtraction:
    def test_assert_frame_first(self) -> None:
        log = (
            "fuzz_vuln: tinyxml2.cpp:524: XMLUtil::GetCharacterRef: "
            "Assertion `mult <= UINT_MAX / 16' failed.\n"
            "#0 0x55 in __sanitizer_print_stack_trace\n"
            "#1 0x66 in fuzzer::PrintStackTrace"
        )
        frames = run_side.extract_stack_frames(log)
        assert any("Assertion" in f for f in frames)
        assert len(frames) >= 3

    def test_no_frames(self) -> None:
        assert run_side.extract_stack_frames("clean output") == []


class TestManifest:
    def test_serialization(self) -> None:
        manifest = run_side.Manifest(target="t", vuln_src="v", fixed_src="f")
        manifest.crashes.append(
            run_side.CrashRecord(
                file="artifacts-crash-x", stack_head=["a"], classified="assertion", size=5
            )
        )
        data = manifest.to_dict()
        assert data["crashes"][0]["classified"] == "assertion"
        assert json.dumps(data)  # serializable


class TestVerify:
    def test_grade_miss_when_no_crashes(self) -> None:
        manifest = {
            "target": "tinyxml2-character-ref",
            "crashes": [],
            "fixed_compare": {"clean": True},
        }
        grade, reasons = verify_side.classify_grade(
            manifest, verify_side.KNOWN_ANSWERS["tinyxml2-character-ref"]
        )
        assert grade == "miss"

    def test_grade_verified(self) -> None:
        answer = verify_side.KNOWN_ANSWERS["tinyxml2-character-ref"]
        manifest = {
            "target": "tinyxml2-character-ref",
            "crashes": [
                {
                    "stack_head": [
                        "tinyxml2.cpp:524: XMLUtil::GetCharacterRef: "
                        "Assertion `mult <= UINT_MAX / 16' failed."
                    ],
                    "classified": "assertion",
                }
            ],
            "fixed_compare": {"clean": True},
        }
        grade, reasons = verify_side.classify_grade(manifest, answer)
        assert grade == "verified"

    def test_grade_partial_when_fixed_not_clean(self) -> None:
        answer = verify_side.KNOWN_ANSWERS["tinyxml2-character-ref"]
        manifest = {
            "target": "tinyxml2-character-ref",
            "crashes": [
                {
                    "stack_head": [
                        "XMLUtil::GetCharacterRef: Assertion `mult <= UINT_MAX / 16' failed."
                    ],
                    "classified": "assertion",
                }
            ],
            "fixed_compare": {"clean": False},
        }
        grade, _ = verify_side.classify_grade(manifest, answer)
        assert grade == "partial"

    def test_missing_manifest_raises(self, tmp_path) -> None:
        with pytest.raises(FileNotFoundError):
            verify_side.read_manifest(tmp_path)
