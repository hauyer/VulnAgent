"""Stage P1-3: five-layer crash evidence chain (roadmap 2026-10-14 P1-3).

Root-cause must not collapse to "API name -> CWE". A verifiable crash report
separates five layers, each grounded independently:

  1. sanitizer_observation  - what the sanitizer actually reported (type,
                               access address, read/write, stack, exit code).
  2. source_mapping         - the top fault frame mapped to a snapshot file:line.
  3. mechanism              - the hypothesized boundary / lifecycle / length
                               mechanism (labeled hypothesis, not proven).
  4. repro_evidence         - input sha256, environment, reproduction count,
                               stability rate.
  5. severity_rationale     - prerequisites, reachability, impact basis; CWE
                               name alone never upgrades severity.

This is a pure data model; the layers are filled by callers and checked here
for completeness. CVSS vector is optional and never inferred from CWE.
"""

from __future__ import annotations

from dataclasses import dataclass, field

__all__ = ["CrashEvidenceChain", "build_evidence_chain", "chain_completeness"]


@dataclass(frozen=True, slots=True)
class SanitizerObservation:
    sanitizer: str          # address-sanitizer | undefined-behavior | memory-sanitizer
    fault_type: str         # heap-buffer-overflow | use-after-free | stack-buffer-overflow
    access_address: str     # e.g. "0x602000001234"
    access_mode: str       # read | write
    exit_code: int


@dataclass(frozen=True, slots=True)
class SourceMapping:
    file: str
    line: int | None
    symbol: str
    source_hash: str


@dataclass(frozen=True, slots=True)
class Mechanism:
    hypothesis: str         # e.g. "unbounded strcpy length from attacker"
    length_source: str      # e.g. "attacker-controlled string" | "unknown"
    lifecycle_stage: str    # e.g. "after free" | "during write" | "n/a"


@dataclass(frozen=True, slots=True)
class ReproEvidence:
    input_sha256: str
    environment: str
    reproduction_count: int
    crash_rate: float


@dataclass(frozen=True, slots=True)
class SeverityRationale:
    prerequisites: str
    reachability: str
    impact: str
    cvss_vector: str = ""   # never auto-derived from CWE


@dataclass(frozen=True, slots=True)
class CrashEvidenceChain:
    hypothesis_id: str
    sanitizer: SanitizerObservation | None
    source: SourceMapping | None
    mechanism: Mechanism | None
    repro: ReproEvidence | None
    severity: SeverityRationale | None


def build_evidence_chain(
    *,
    hypothesis_id: str,
    sanitizer: SanitizerObservation | None = None,
    source: SourceMapping | None = None,
    mechanism: Mechanism | None = None,
    repro: ReproEvidence | None = None,
    severity: SeverityRationale | None = None,
) -> CrashEvidenceChain:
    return CrashEvidenceChain(
        hypothesis_id=hypothesis_id,
        sanitizer=sanitizer,
        source=source,
        mechanism=mechanism,
        repro=repro,
        severity=severity,
    )


def chain_completeness(chain: CrashEvidenceChain) -> list[str]:
    """Return missing layers (empty = five-layer chain is complete)."""
    missing: list[str] = []
    if chain.sanitizer is None:
        missing.append("sanitizer_observation")
    if chain.source is None:
        missing.append("source_mapping")
    if chain.mechanism is None:
        missing.append("mechanism")
    if chain.repro is None:
        missing.append("repro_evidence")
    if chain.severity is None:
        missing.append("severity_rationale")
    return missing
