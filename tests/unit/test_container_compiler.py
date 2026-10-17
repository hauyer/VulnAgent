"""Container compiler tests."""

from __future__ import annotations

from vulnagent.fuzz.container_compiler import ContainerCompiler


class TestContainerCompiler:
    def test_mock_success(self) -> None:
        c = ContainerCompiler(mock=True)
        r = c.compile("int LLVMFuzzerTestOneInput() {}", ["src.c"])
        assert r.success is True
        assert r.image_id

    def test_mock_failure(self) -> None:
        c = ContainerCompiler(mock=True)
        r = c.compile("int main() {}", ["src.c"])
        assert r.success is False
