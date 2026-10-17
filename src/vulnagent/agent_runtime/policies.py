"""Safety and routing limits for agent workflows."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RuntimePolicy:
    """Bound every workflow and every repeated route."""

    max_agent_steps: int = 15
    max_route_repeats: int = 2
    max_analysis_retries: int = 1

    # P0-2: visible free text budget applied by the output guard.
    max_visible_text_chars: int = 4000

    # P1-1: context compaction thresholds (graph trace messages).
    context_compaction_threshold: int = 24
    context_keep_recent_messages: int = 8

    # P1-3: bounded fan-out for long-running parallel sub-tasks.
    max_fanout_concurrency: int = 4
    max_fanout_depth: int = 3

    def __post_init__(self) -> None:
        if self.max_agent_steps < 1:
            raise ValueError("max_agent_steps must be positive")
        if self.max_route_repeats < 1:
            raise ValueError("max_route_repeats must be positive")
        if self.max_analysis_retries < 0:
            raise ValueError("max_analysis_retries cannot be negative")
        if self.max_visible_text_chars < 1:
            raise ValueError("max_visible_text_chars must be positive")
        if self.context_compaction_threshold < 1:
            raise ValueError("context_compaction_threshold must be positive")
        if self.context_keep_recent_messages < 1:
            raise ValueError("context_keep_recent_messages must be positive")
        if self.max_fanout_concurrency < 1:
            raise ValueError("max_fanout_concurrency must be positive")
        if self.max_fanout_depth < 1:
            raise ValueError("max_fanout_depth must be positive")
