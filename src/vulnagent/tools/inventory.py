"""ToolInventory: the single source of truth for which tools exist.

Loads ``configs/tools/tool_inventory.yaml`` and enforces the orthogonality
rules of the research plan (section 5.2 / appendix B):

- exactly one ``primary`` tool per domain;
- every entry has a non-empty pinned version + sha256;
- unknown domains are rejected;
- only tools whose ``applies_to`` matches the target profile and whose
  ``enable_when`` predicate holds are visible to the AI at any moment.

The visible tool list is kept small on purpose: the ACI command surface is
≤15 aggregate commands and the serialized inventory ≤1500 tokens.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

from pydantic import BaseModel, Field, model_validator

from ..contracts.common import ContractModel


# Domains the research track currently recognizes. Anything else is a
# typo or an unplanned capability and must be rejected at load time.
ALLOWED_DOMAINS: frozenset[str] = frozenset(
    {
        "source_static",
        "binary_static",
        "symbol",
        "coverage",
        "fuzz",
        "symbolic",
        "dynamic",
        "triage",
        "knowledge",
        "web",
        "harness_synth",
        "sandbox",
        "report",
    }
)


class TargetProfile(ContractModel):
    """Target image produced at intake (section 5.2.2)."""

    target_type: str = Field(default="source")  # source | project | binary | service
    language: str = Field(default="unknown")
    has_source: bool = Field(default=False)
    can_rebuild: bool = Field(default=False)
    is_network_service: bool = Field(default=False)
    is_kernel: bool = Field(default=False)
    arch: str = Field(default="x86_64")
    os: str = Field(default="linux")
    wants_quick_prefilter: bool = Field(default=False)


class _AppliesTo(BaseModel):
    target_type: list[str] = Field(default_factory=list)
    languages: list[str] = Field(default_factory=list)


class _Needs(BaseModel):
    image: str | None = Field(default=None)
    network: bool = Field(default=False)


class _Cost(BaseModel):
    wallclock_s: int = Field(default=600, ge=0)
    tokens_hint: int = Field(default=0, ge=0)


class _Output(BaseModel):
    format: str = Field(default="text")
    max_inline_chars: int = Field(default=4000, ge=0)
    spill: bool = Field(default=True)


class _Aci(BaseModel):
    command: str = Field(min_length=1)
    params_schema_version: int = Field(default=1, ge=1)


class ToolInventoryEntry(BaseModel):
    """One row of ``tool_inventory.yaml``."""

    model_config = {"extra": "forbid"}

    domain: str
    name: str
    primary: bool = Field(default=False)
    adapter: str = Field(min_length=1)
    invoke: str = Field(default="subprocess")  # subprocess | python_lib | kernel_lib | mcp
    applies_to: _AppliesTo = Field(default_factory=_AppliesTo)
    enable_when: str = Field(default="")
    needs: _Needs = Field(default_factory=_Needs)
    cost: _Cost = Field(default_factory=_Cost)
    output: _Output = Field(default_factory=_Output)
    aci: _Aci
    version_pinned: str = Field(min_length=1)
    sha256: str = Field(min_length=1)


class InventoryError(ValueError):
    """Raised when the inventory violates an orthogonality rule."""


@dataclass(frozen=True, slots=True)
class InventoryLoadResult:
    """Loaded entries plus a rendered AI-facing tool list."""

    entries: tuple[ToolInventoryEntry, ...]
    primary_by_domain: dict[str, str]
    visible: tuple[ToolInventoryEntry, ...]
    serialized_tokens: int


def _estimate_tokens(entries: tuple[ToolInventoryEntry, ...]) -> int:
    """Rough token estimate of the serialized visible inventory.

    Uses a conservative byte-based proxy (~4 chars/token for mixed CJK/ASCII).
    The CI assertion target is ≤1500 tokens for a full profile mount.
    """
    text = "\n".join(
        f"{e.domain}:{e.name} {e.aci.command} {e.adapter}" for e in entries
    )
    return max(1, (len(text.encode("utf-8")) + 3) // 4)


def _entry_matches_profile(entry: ToolInventoryEntry, profile: TargetProfile) -> bool:
    """True when the entry's applies_to covers the profile."""
    if entry.applies_to.target_type and profile.target_type not in entry.applies_to.target_type:
        return False
    if entry.applies_to.languages and profile.language not in entry.applies_to.languages:
        return False
    return True


def _enable_when_holds(entry: ToolInventoryEntry, profile: TargetProfile) -> bool:
    """Evaluate the small, side-effect-free enable_when expression language."""
    expr = entry.enable_when.strip()
    if not expr:
        return True
    # Supported predicates mirror the profile fields only.
    predicates: dict[str, bool] = {
        "profile.has_source": profile.has_source,
        "profile.can_rebuild": profile.can_rebuild,
        "profile.is_network_service": profile.is_network_service,
        "profile.is_kernel": profile.is_kernel,
        "profile.wants_quick_prefilter": profile.wants_quick_prefilter,
    }
    for key, value in predicates.items():
        if expr == f"{key} == true":
            return value
        if expr == f"{key} == false":
            return not value
    raise InventoryError(
        f"unsupported enable_when expression {expr!r} for tool {entry.name}"
    )


class ToolInventory:
    """Loads and filters the tool inventory."""

    def __init__(self, entries: list[ToolInventoryEntry]) -> None:
        self._entries = tuple(entries)
        self._validate()

    def _validate(self) -> None:
        counts: dict[str, int] = {}
        seen_names: set[str] = set()
        for entry in self._entries:
            if entry.domain not in ALLOWED_DOMAINS:
                raise InventoryError(
                    f"unknown domain {entry.domain!r}; allowed: "
                    f"{sorted(ALLOWED_DOMAINS)}"
                )
            if entry.name in seen_names:
                raise InventoryError(f"duplicate tool name {entry.name!r}")
            seen_names.add(entry.name)
            counts[entry.domain] = counts.get(entry.domain, 0) + int(entry.primary)

        for domain, primary_count in counts.items():
            if primary_count != 1:
                raise InventoryError(
                    f"domain {domain!r} must have exactly one primary tool, "
                    f"got {primary_count}"
                )

    @classmethod
    def load_yaml(cls, text: str) -> "ToolInventory":
        """Parse and validate a tool_inventory.yaml document."""
        import yaml

        raw = yaml.safe_load(text)
        if not isinstance(raw, list):
            raise InventoryError("tool_inventory.yaml must be a list of entries")
        entries = [ToolInventoryEntry.model_validate(item) for item in raw]
        return cls(entries)

    def primary_by_domain(self) -> dict[str, str]:
        return {
            domain: next(e.name for e in self._entries if e.domain == domain and e.primary)
            for domain in ALLOWED_DOMAINS
            if any(e.domain == domain for e in self._entries)
        }

    def for_profile(self, profile: TargetProfile) -> InventoryLoadResult:
        """Return only the tools visible for this target profile."""
        visible = tuple(
            e
            for e in self._entries
            if _entry_matches_profile(e, profile)
            and _enable_when_holds(e, profile)
        )
        return InventoryLoadResult(
            entries=self._entries,
            primary_by_domain=self.primary_by_domain(),
            visible=visible,
            serialized_tokens=_estimate_tokens(visible),
        )

    def __len__(self) -> int:
        return len(self._entries)
