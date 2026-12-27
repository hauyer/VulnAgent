"""ToolInventory tests: loading, orthogonality and profile filtering."""

from __future__ import annotations

from pathlib import Path

import pytest

from vulnagent.tools.inventory import (
    InventoryError,
    TargetProfile,
    ToolInventory,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]
_INVENTORY_YAML = _REPO_ROOT / "configs" / "tools" / "tool_inventory.yaml"


@pytest.fixture(scope="module")
def inventory() -> ToolInventory:
    return ToolInventory.load_yaml(_INVENTORY_YAML.read_text(encoding="utf-8"))


def test_inventory_loads_and_each_domain_has_one_primary(inventory: ToolInventory) -> None:
    # Loading itself raises on violations; assert the invariant explicitly.
    assert len(inventory) >= 10
    primaries = inventory.primary_by_domain()
    assert primaries["source_static"] == "codeql"
    assert primaries["binary_static"] == "ghidra"
    assert primaries["fuzz"] == "libfuzzer"
    assert primaries["coverage"] == "llvm-cov"


def test_profile_c_source_rebuild(inventory: ToolInventory) -> None:
    profile = TargetProfile(
        target_type="source",
        language="c",
        has_source=True,
        can_rebuild=True,
    )
    result = inventory.for_profile(profile)
    visible = {e.name for e in result.visible}
    assert {"codeql", "libfuzzer", "llvm-cov", "angr", "triage", "symbol"} <= visible
    assert "ghidra" not in visible
    assert "aflpp_qemu" not in visible
    assert "nuclei" not in visible
    assert result.serialized_tokens <= 1500


def test_profile_binary_no_source(inventory: ToolInventory) -> None:
    profile = TargetProfile(
        target_type="binary",
        language="c",
        has_source=False,
        can_rebuild=False,
    )
    result = inventory.for_profile(profile)
    visible = {e.name for e in result.visible}
    assert "ghidra" in visible
    assert "aflpp_qemu" in visible
    assert "codeql" not in visible
    assert "libfuzzer" not in visible


def test_profile_python_web(inventory: ToolInventory) -> None:
    profile = TargetProfile(
        target_type="service",
        language="python",
        has_source=True,
        can_rebuild=True,
        is_network_service=True,
    )
    result = inventory.for_profile(profile)
    visible = {e.name for e in result.visible}
    assert "codeql" in visible          # python listed in codeql languages
    assert "nuclei" in visible          # network service
    assert "libfuzzer" not in visible   # c/cpp only
    assert "ghidra" not in visible      # source profile
    # semgrep is gated on wants_quick_prefilter
    assert "semgrep" not in visible


def test_profile_quick_prefilter_enables_semgrep(inventory: ToolInventory) -> None:
    profile = TargetProfile(
        target_type="source",
        language="c",
        has_source=True,
        can_rebuild=True,
        wants_quick_prefilter=True,
    )
    visible = {e.name for e in inventory.for_profile(profile).visible}
    assert "semgrep" in visible


def test_unknown_domain_rejected() -> None:
    with pytest.raises(InventoryError):
        ToolInventory.load_yaml(
            """
- domain: quantum_compute
  name: qpu
  primary: true
  adapter: x
  aci: {command: q.run, params_schema_version: 1}
  version_pinned: "1"
  sha256: "abc"
"""
        )


def test_domain_without_primary_rejected() -> None:
    with pytest.raises(InventoryError):
        ToolInventory.load_yaml(
            """
- domain: source_static
  name: codeql
  primary: false
  adapter: x
  aci: {command: static.query, params_schema_version: 1}
  version_pinned: "1"
  sha256: "abc"
"""
        )


def test_duplicate_tool_names_rejected() -> None:
    with pytest.raises(InventoryError):
        ToolInventory.load_yaml(
            """
- domain: source_static
  name: codeql
  primary: true
  adapter: x
  aci: {command: static.query, params_schema_version: 1}
  version_pinned: "1"
  sha256: "abc"
- domain: fuzz
  name: codeql
  primary: true
  adapter: y
  aci: {command: fuzz.run, params_schema_version: 1}
  version_pinned: "1"
  sha256: "abc"
"""
        )


def test_unsupported_enable_when_expression_rejected_at_use() -> None:
    inventory = ToolInventory.load_yaml(
        """
- domain: source_static
  name: codeql
  primary: true
  adapter: x
  enable_when: "profile.magic == 42"
  aci: {command: static.query, params_schema_version: 1}
  version_pinned: "1"
  sha256: "abc"
"""
    )
    # Load is lenient; the unsupported predicate fails at profile-mount time.
    with pytest.raises(InventoryError):
        inventory.for_profile(TargetProfile(target_type="source", language="c"))


def test_missing_sha256_rejected() -> None:
    with pytest.raises(Exception):
        ToolInventory.load_yaml(
            """
- domain: source_static
  name: codeql
  primary: true
  adapter: x
  aci: {command: static.query, params_schema_version: 1}
  version_pinned: "1"
"""
        )
