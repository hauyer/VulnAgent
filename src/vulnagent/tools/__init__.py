"""Tool adapter layer: orthogonal, deduplicated tool access (section 5).

The research track reaches every third-party tool through one adapter
per capability; the inventory enforces exactly one primary tool per
domain so the AI never sees redundant tools (context economy).
"""

from __future__ import annotations

from .base import ToolAdapter, ToolAvailability, ToolRequest, ToolResult
from .inventory import (
    ALLOWED_DOMAINS,
    InventoryError,
    InventoryLoadResult,
    TargetProfile,
    ToolInventory,
    ToolInventoryEntry,
)

__all__ = [
    "ALLOWED_DOMAINS",
    "InventoryError",
    "InventoryLoadResult",
    "TargetProfile",
    "ToolAdapter",
    "ToolAvailability",
    "ToolInventory",
    "ToolInventoryEntry",
    "ToolRequest",
    "ToolResult",
]
