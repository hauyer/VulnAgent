"""Inventory → adapter mounting (section 5.2 / 7.8).

``mount_for_profile`` instantiates only the adapters whose names appear in
the profile-filtered inventory, so the AI never sees redundant or
irrelevant tools. The course track registers none of these adapters (the
research switch stays off by default).
"""

from __future__ import annotations

from typing import Any

from .angr_adapter import AngrAdapter
from .base import ToolAdapter
from .codeql_adapter import CodeQLAdapter
from .coverage_adapter import CoverageAdapter
from .fuzz_adapter import FuzzAdapter
from .frida_adapter import FridaAdapter
from .ghidra_adapter import GhidraAdapter
from .introspector_adapter import IntrospectorAdapter
from .inventory import InventoryLoadResult, TargetProfile
from .memory_adapter import MemoryAdapter
from .runners import CommandRunner, default_runner
from .symbol_adapter import SymbolAdapter
from .triage_adapter import TriageAdapter


class MountError(RuntimeError):
    """Raised when an inventory name has no adapter implementation yet."""


_ADAPTER_FACTORIES: dict[str, Any] = {
    "codeql": CodeQLAdapter,
    "ghidra": GhidraAdapter,
    "libfuzzer": FuzzAdapter,
    "llvm-cov": CoverageAdapter,
    "introspector": IntrospectorAdapter,
    "triage": TriageAdapter,
    "symbol": SymbolAdapter,
    "angr": AngrAdapter,
    "memory": MemoryAdapter,
    "frida": FridaAdapter,
    # aflpp_qemu / aflnet share FuzzAdapter in M1 (sub-actions); nuclei and
    # memory arrive with their own adapters in M2/M3.
    "aflpp_qemu": FuzzAdapter,
    "aflnet": FuzzAdapter,
}


def _instantiate(
    name: str,
    factory: Any,
    *,
    runner: CommandRunner | None,
    workspace_root: str,
) -> ToolAdapter:
    if name == "symbol":
        return SymbolAdapter(workspace_root=workspace_root)
    if name == "triage":
        return TriageAdapter()  # pure parsing; no runner needed
    return factory(runner=runner or default_runner)


def mount_for_profile(
    inventory: Any,
    profile: TargetProfile,
    *,
    runner: CommandRunner | None = None,
    workspace_root: str = "/workspace",
) -> tuple[dict[str, ToolAdapter], InventoryLoadResult]:
    """Mount adapters for the profile-filtered inventory.

    Returns (name->adapter, load_result). Names with no factory raise —
    an inventory row must always have a working implementation.
    """
    result = inventory.for_profile(profile)
    mounted: dict[str, ToolAdapter] = {}
    for entry in result.visible:
        factory = _ADAPTER_FACTORIES.get(entry.name)
        if factory is None:
            raise MountError(
                f"inventory name {entry.name!r} has no adapter factory"
            )
        mounted[entry.name] = _instantiate(
            entry.name,
            factory,
            runner=runner,
            workspace_root=workspace_root,
        )
    return mounted, result
