"""Stage P0-6: container execution policy (roadmap 2026-10-14 P0-6).

The real long-haul script used to ``subprocess`` docker directly and mount the
whole repo read-write. This module defines the policy the backend must enforce:
source snapshots read-only, outputs writable and scoped to the run, and a deny
list of anything that must never be mounted (``.env``, answers/GT, credentials,
user home). It also records CPU/memory/network/pids limits.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["ContainerPolicy", "validate_mounts", "DEFAULT_POLICY"]

#: Path fragments that must never appear in a container mount.
DENIED_FRAGMENTS = (
    ".env", "answers", "/gt", "ground_truth", "credentials",
    ".ssh", ".aws", ".config", "/home", "token", "secret",
)


@dataclass(frozen=True, slots=True)
class ContainerPolicy:
    read_only_sources: tuple[str, ...]
    writable_output: str
    cpu_limit: str = "2"
    memory_limit: str = "4g"
    network_disabled: bool = True
    pids_limit: int = 512


DEFAULT_POLICY = ContainerPolicy(
    read_only_sources=("/snapshot/src",),
    writable_output="/run/output",
)


def validate_mounts(policy: ContainerPolicy, mounts: dict[str, str]) -> list[str]:
    """Return a list of policy violations (denied fragments found in mounts)."""
    violations: list[str] = []
    for host_path, _container_path in mounts.items():
        lower = host_path.lower()
        for frag in DENIED_FRAGMENTS:
            if frag in lower:
                violations.append(f"denied mount '{host_path}' contains '{frag}'")
    return violations
