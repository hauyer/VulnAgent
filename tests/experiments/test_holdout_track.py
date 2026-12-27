"""M3 holdout track + LeakGuard: unit tests (no container required)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "experiments" / "research"))

import leak_audit  # noqa: E402
import run_holdout_track as holdout  # noqa: E402


class TestHoldoutRegistry:
    def test_registry_loads_and_has_no_answers(self) -> None:
        targets = holdout.load_holdout_targets()
        for key in ("cjson-1.7.18", "miniz-3.0.2", "pugixml-1.14"):
            assert key in targets
            cfg = targets[key]
            # build/provenance fields present
            assert cfg["class"] == "source"
            assert cfg["source_urls"]
            assert cfg["compiler"].startswith(("clang-18", "clang++-18"))
            assert cfg["harness"]
            assert cfg["seed_dir"]

    def test_isolation_contract(self) -> None:
        path = holdout.REPO_ROOT / "configs" / "research" / "holdout_targets.yaml"
        text = path.read_text(encoding="utf-8")
        for banned in ("CVE-", "GetCharacterRef", "expected_function",
                       "trigger_shape", "50614", "50615", "vulnerab"):
            assert banned not in text

    def test_run_script_carries_no_answers(self) -> None:
        script = Path(holdout.__file__).read_text(encoding="utf-8")
        for banned in ("CVE-", "expected_function", "50614", "50615"):
            assert banned not in script


class TestUniqueCrashes:
    def test_normalize_strips_addresses(self) -> None:
        a = holdout.normalize_frame(
            "fuzz_vuln: tinyxml2.cpp:524: XMLUtil::GetCharacterRef: "
            "Assertion `mult <= UINT_MAX / 16' failed."
        )
        b = holdout.normalize_frame(
            "#0 0x64b1214fcb75 in __sanitizer_print_stack_trace "
            "(/repo/artifacts/cve_repro/work/fuzz_vuln+0x148b75)"
        )
        assert "0x64b1214fcb75" not in b
        assert "0x148b75" not in b

    def test_same_crash_same_hash(self) -> None:
        stack1 = [
            "XMLUtil::GetCharacterRef: Assertion `mult <= UINT_MAX / 16' failed.",
            "#0 0x64b1214fcb75 in __sanitizer_print_stack_trace",
            "#1 0x64b12145668c in fuzzer::PrintStackTrace",
        ]
        stack2 = [
            "XMLUtil::GetCharacterRef: Assertion `mult <= UINT_MAX / 16' failed.",
            "#0 0xdeadbeef in __sanitizer_print_stack_trace",
            "#1 0xcafebabe in fuzzer::PrintStackTrace",
        ]
        assert holdout.stack_hash(stack1) == holdout.stack_hash(stack2)

    def test_different_crashes_different_hash(self) -> None:
        stack1 = ["func_a: Assertion failed"]
        stack2 = ["func_b: AddressSanitizer: heap-buffer-overflow"]
        assert holdout.stack_hash(stack1) != holdout.stack_hash(stack2)

    def test_stack_hash_stable(self) -> None:
        stack = ["a: b: c", "#0 0x1 in x"]
        assert holdout.stack_hash(stack) == holdout.stack_hash(stack)


class TestLeakAudit:
    def test_cve_pattern_detected(self, tmp_path) -> None:
        (tmp_path / "bad.py").write_text(
            "x = 1  # CVE-2024-50614 was fixed here\n", encoding="utf-8"
        )
        hits = leak_audit.check_cve_pattern(tmp_path / "bad.py",
                                            (tmp_path / "bad.py").read_text(),
                                            allowlist=[])
        assert len(hits) == 1

    def test_cve_allowlisted(self, tmp_path) -> None:
        (tmp_path / "ok.py").write_text(
            "CVE-2024-50614\n", encoding="utf-8"
        )
        hits = leak_audit.check_cve_pattern(tmp_path / "ok.py",
                                            (tmp_path / "ok.py").read_text(),
                                            allowlist=["CVE-2024-50614"])
        assert hits == []

    def test_target_keyword_cooccurrence(self, tmp_path) -> None:
        (tmp_path / "p.json").write_text(
            '{"note": "cjson overflow analysis"}\n', encoding="utf-8"
        )
        hits = leak_audit.check_target_keyword(tmp_path / "p.json",
                                               (tmp_path / "p.json").read_text(),
                                               targets=["cjson"])
        assert len(hits) == 1

    def test_blacklist_keyword(self, tmp_path) -> None:
        (tmp_path / "p.c").write_text("// reachable via GetCharacterRef\n",
                                      encoding="utf-8")
        hits = leak_audit.check_blacklist(tmp_path / "p.c",
                                          (tmp_path / "p.c").read_text(),
                                          blacklist=["GetCharacterRef"])
        assert len(hits) == 1

    def test_audit_clean_tree(self, tmp_path) -> None:
        (tmp_path / "fine.yaml").write_text(
            "key: plain build config\n", encoding="utf-8"
        )
        report = leak_audit.audit(roots=[tmp_path], blacklist=[], allowlist=[],
                                  targets=["cjson", "miniz"])
        assert report["leaks"] == []

    def test_full_scan_clean_on_repo_run_side(self) -> None:
        """The actual run-side tree must pass the audit as we ship it."""
        report = leak_audit.audit(
            roots=[leak_audit.REPO_ROOT / "configs" / "research",
                   leak_audit.REPO_ROOT / "experiments" / "research"],
            blacklist=[], allowlist=[], targets=["cjson", "miniz", "pugixml"],
        )
        assert report["leaks"] == []
