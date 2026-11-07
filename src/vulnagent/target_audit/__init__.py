"""Target-family audit pipeline.

A local, read-only static audit module plus an unattended pipeline for
``discover -> scan -> probe -> verify -> dedup -> bundle``.  Every stage is
fail-closed: a candidate that cannot be backed by evidence is reported as
``unverified`` instead of being promoted to a conclusion.

Public entry points are :func:`scan_repository` for the four pattern
recognisers and :func:`run_pipeline` for the end-to-end pipeline.
"""

from .bundle import build_bundle
from .dedup import dedup_candidates
from .discovery import canonical_targets, discover_targets
from .models import (
    AuditCandidate,
    DedupResult,
    PipelineSummary,
    ProbeBundle,
    ProbeCase,
    RepoScanResult,
    TargetDescriptor,
    VerifyResult,
)
from .pipeline import run_pipeline, run_target_pipeline
from .probe import prepare_probes
from .scanner import scan_repository
from .verify import verify_probes

__all__ = [
    "AuditCandidate",
    "DedupResult",
    "PipelineSummary",
    "ProbeBundle",
    "ProbeCase",
    "RepoScanResult",
    "TargetDescriptor",
    "VerifyResult",
    "build_bundle",
    "canonical_targets",
    "dedup_candidates",
    "discover_targets",
    "prepare_probes",
    "run_pipeline",
    "run_target_pipeline",
    "scan_repository",
    "verify_probes",
]
