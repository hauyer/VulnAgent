"""Containerized harness compiler.

Compiles harness + target in a Docker container with all dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["ContainerCompileResult", "ContainerCompiler"]


@dataclass(frozen=True, slots=True)
class ContainerCompileResult:
    image_id: str
    binary_path: str
    success: bool
    errors: tuple[str, ...]


class ContainerCompiler:
    """Compile harness in a Docker container."""

    def __init__(self, mock: bool = True):
        self.mock = mock

    def compile(self, harness_source: str, target_sources: list[str],
                base_image: str = "ubuntu:22.04") -> ContainerCompileResult:
        """Run compilation inside a container."""
        if self.mock:
            if "LLVMFuzzerTestOneInput" in harness_source:
                return ContainerCompileResult(
                    image_id="img-mock-001", binary_path="/out/fuzz", success=True, errors=(),
                )
            return ContainerCompileResult(
                image_id="", binary_path="", success=False, errors=("missing entry point",),
            )
        # Real implementation would use docker SDK
        raise NotImplementedError("Docker SDK integration required")
