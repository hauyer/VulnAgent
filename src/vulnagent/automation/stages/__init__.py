"""Stages gradually extracted out of ``DiscoveryAgent._discover`` (site 4.1).

Only stages that are actually called from the production path live here. The
package is intentionally small: one frozen artifact contract, and one module
per extracted stage. A stage module must be importable without importing
``vulnagent.automation.discovery`` (no cycles), and it must not touch
``DiscoveryAgent`` state beyond what is passed in.
"""

from __future__ import annotations

from vulnagent.automation.stages.contracts import StageArtifact

__all__ = ["StageArtifact"]