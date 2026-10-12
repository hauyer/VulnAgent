"""Tool adapter layer: orthogonal, deduplicated tool access (section 5).

The research track reaches every third-party tool through one adapter
per capability; the inventory enforces exactly one primary tool per
domain so the AI never sees redundant tools (context economy).
"""

from __future__ import annotations

from .base import ToolAdapter, ToolAvailability, ToolRequest, ToolResult
from .codeql_adapter import CodeQLAdapter
from .coverage_adapter import CoverageAdapter
from .evidence_map import HINTS, evidence_for_hint, register_artifacts
from .feedback import render_feedback
from .fuzz_adapter import FuzzAdapter
from .ghidra_adapter import GhidraAdapter
from .introspector_adapter import IntrospectorAdapter
from .inventory import (
    ALLOWED_DOMAINS,
    InventoryError,
    InventoryLoadResult,
    TargetProfile,
    ToolInventory,
    ToolInventoryEntry,
)
from .mount import MountError, mount_for_profile
from .runners import CommandRunner, bytes_outcome, default_runner
from .symbol_adapter import SymbolAdapter
from .triage_adapter import TriageAdapter

__all__ = [
    "ALLOWED_DOMAINS",
    "CodeQLAdapter",
    "CommandRunner",
    "CoverageAdapter",
    "FuzzAdapter",
    "GhidraAdapter",
    "HINTS",
    "IntrospectorAdapter",
    "InventoryError",
    "InventoryLoadResult",
    "MountError",
    "SymbolAdapter",
    "TargetProfile",
    "ToolAdapter",
    "ToolAvailability",
    "ToolInventory",
    "ToolInventoryEntry",
    "ToolRequest",
    "ToolResult",
    "TriageAdapter",
    "bytes_outcome",
    "default_runner",
    "evidence_for_hint",
    "mount_for_profile",
    "register_artifacts",
    "render_feedback",
]
