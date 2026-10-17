"""Harness compiler tests."""

from __future__ import annotations

import pytest

from vulnagent.fuzz.harness_compiler import HarnessCompiler


class TestHarnessCompiler:
    def test_mock_compile_success(self) -> None:
        c = HarnessCompiler(mock=True)
        r = c.compile("int LLVMFuzzerTestOneInput() {}", "/tmp/out", [])
        assert r.success is True
        assert r.binary_path == "/tmp/out"

    def test_mock_compile_failure(self) -> None:
        c = HarnessCompiler(mock=True)
        r = c.compile("int main() {}", "/tmp/out", [])
        assert r.success is False
        assert r.errors

    def test_real_mode_missing_compiler(self) -> None:
        c = HarnessCompiler(mock=False, compiler="/nonexistent/clang")
        r = c.compile("int LLVMFuzzerTestOneInput() {}", "/tmp/out", [])
        assert r.success is False
