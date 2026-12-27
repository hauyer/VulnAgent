"""P1-3: five-layer crash evidence chain tests."""

from __future__ import annotations

from vulnagent.research.crash_evidence_chain import (
    CrashEvidenceChain,
    Mechanism,
    ReproEvidence,
    SanitizerObservation,
    SeverityRationale,
    SourceMapping,
    build_evidence_chain,
    chain_completeness,
)


class TestCrashEvidenceChain:
    def test_complete_chain_has_no_missing_layers(self) -> None:
        chain = build_evidence_chain(
            hypothesis_id="h-1",
            sanitizer=SanitizerObservation("asan", "heap-buffer-overflow", "0x1000", "read", 1),
            source=SourceMapping("parse.c", 42, "parse", "abc123"),
            mechanism=Mechanism("unbounded strcpy", "attacker string", "during write"),
            repro=ReproEvidence("sha256hex", "clang-18/asan", 10, 1.0),
            severity=SeverityRationale("network input", "reachable", "memory read"),
        )
        assert chain_completeness(chain) == []

    def test_missing_layers_listed(self) -> None:
        chain = build_evidence_chain(hypothesis_id="h-2")
        missing = chain_completeness(chain)
        assert len(missing) == 5

    def test_cwe_name_does_not_imply_cvss(self) -> None:
        # Severity rationale must not auto-fill a CVSS vector from a CWE label.
        sev = SeverityRationale("local", "reachable", "limited")
        assert sev.cvss_vector == ""
