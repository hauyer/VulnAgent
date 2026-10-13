"""WP2: memory-lifecycle facts from native parse IR (self-built rules)."""

from .lifecycle_facts import (
    LEVEL_OBSERVED,
    LEVEL_PARSED,
    LEVEL_UNKNOWN,
    LifecycleExtractor,
    LifecycleFact,
    LifecycleFactKind,
    lifecycle_chains,
)

__all__ = [
    "LEVEL_OBSERVED",
    "LEVEL_PARSED",
    "LEVEL_UNKNOWN",
    "LifecycleExtractor",
    "LifecycleFact",
    "LifecycleFactKind",
    "lifecycle_chains",
]
