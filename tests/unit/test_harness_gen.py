"""Harness template generator tests."""

from __future__ import annotations

from vulnagent.research.harness_gen import generate_harness_template


class TestHarnessGen:
    def test_template_contains_target_api(self) -> None:
        src = generate_harness_template(target_api="cJSON_Parse")
        assert "cJSON_Parse" in src
        assert "LLVMFuzzerTestOneInput" in src

    def test_template_includes_header(self) -> None:
        src = generate_harness_template(target_api="cJSON_Parse", include_header="cjson.h")
        assert '#include "cjson.h"' in src
