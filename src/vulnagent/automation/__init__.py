"""Automation package: turn the hand-run longhaul loop into a system loop.

Stages, each callable from the system main loop (never a shell-only manual run):

1. :mod:`vulnagent.automation.target_ingest` -- download an authorized target,
   probe language/build system, list public entry APIs, register them into the
   shared :class:`~vulnagent.research.target_ref.CallSiteRegistry`. No real
   compilation here.
2. :mod:`vulnagent.automation.harness_gen` -- generate a libFuzzer harness plus
   build / coverage / fixed-build shell templates, backed by a local ollama and
   degrading to a generic template harness when the model is unavailable.
3. :mod:`vulnagent.automation.episode_runner` -- run N fuzz episodes inside the
   ``research-base:m1`` network-isolated container, parse libFuzzer logs, and
   feed the rounds into :mod:`vulnagent.research.coverage_plateau`,
   :mod:`vulnagent.research.reachable_gap` and
   :mod:`vulnagent.verification.crash_signature`.
4. Candidate hand-off to :mod:`vulnagent.verification.project_replay` -- reuse
   the formal independent verifier for clean vulnerable/fixed builds. The old
   :mod:`vulnagent.automation.crash_verify` names are deferred compatibility
   interfaces and cannot settle an identity-free crash record.

Hard boundaries: the frozen public contracts (``vulnagent.contracts``) are
imported, never modified; no CVE id is stamped onto run-side artifacts; no
course benchmark set is launched from this package.
"""

from __future__ import annotations

from .target_ingest import (
    EntryFunction,
    TargetIngestResult,
    TargetIngestor,
    TargetSpec,
)
from .harness_gen import HarnessArtifact, HarnessGenerator, OllamaClient
from .episode_runner import (
    ContainerRunner,
    EpisodeReport,
    EpisodeRunner,
    ExecResult,
    RoundResult,
    SubprocessDockerRunner,
    parse_round_log,
)
from .crash_verify import (
    CrashVerification,
    CrashVerifier,
    VerificationReport,
    decide_verdict,
)

__all__ = [
    "EntryFunction",
    "TargetIngestResult",
    "TargetIngestor",
    "TargetSpec",
    "HarnessArtifact",
    "HarnessGenerator",
    "OllamaClient",
    "ContainerRunner",
    "EpisodeReport",
    "EpisodeRunner",
    "ExecResult",
    "RoundResult",
    "SubprocessDockerRunner",
    "parse_round_log",
    "CrashVerification",
    "CrashVerifier",
    "VerificationReport",
    "decide_verdict",
]
