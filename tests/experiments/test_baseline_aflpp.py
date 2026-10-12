"""M3 AFL++ baseline track: unit tests (no container required)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "experiments" / "research"))

import baseline_aflpp as afl  # noqa: E402
import run_holdout_track as holdout  # noqa: E402


class TestFileMain:
    def test_generates_c_source(self, tmp_path) -> None:
        path = afl.write_file_main(tmp_path)
        assert path.is_file()
        text = path.read_text(encoding="utf-8")
        assert "LLVMFuzzerTestOneInput" in text
        assert "int main(int argc, char** argv)" in text
        assert "fopen(argv[1]" in text

    def test_targets_reuse_holdout_registry(self) -> None:
        targets = holdout.load_holdout_targets()
        assert "cjson-1.7.18" in targets
        assert targets["cjson-1.7.18"]["harness"].endswith("fuzz_cjson.c")

    def test_isolation_contract(self) -> None:
        script = Path(afl.__file__).read_text(encoding="utf-8")
        for banned in ("CVE-", "expected_function", "50614", "50615",
                       "GetCharacterRef"):
            assert banned not in script

    def test_afl_env_has_required_overrides(self) -> None:
        # The baseline must tolerate container core_pattern / no-UI quirks.
        env_keys = {"AFL_SKIP_CPUFREQ", "AFL_NO_UI",
                    "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES"}
        src = Path(afl.__file__).read_text(encoding="utf-8")
        for key in env_keys:
            assert key in src
