"""Structured delegation message with the four required elements (P1-2, layer 3).

Per the evolution guide, orchestrator delegation must hand a sub-agent four
elements — objective / output format / available tools and data sources /
clear boundaries — as a *structured message*, not as per-step prompt
rewriting.  These specs are attached to the runtime request messages.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class DelegationMessage:
    """One delegation contract consumed by a routed agent."""

    objective: str
    output_format: str
    tools_and_sources: tuple[str, ...] = ()
    boundaries: str = ""

    def as_payload(self) -> dict[str, object]:
        """Return the four elements as a JSON-safe trace payload."""
        return {
            "delegation_objective": self.objective,
            "delegation_output_format": self.output_format,
            "delegation_tools_and_sources": list(self.tools_and_sources),
            "delegation_boundaries": self.boundaries,
        }


DELEGATION_SPECS: dict[str, DelegationMessage] = {
    "planner": DelegationMessage(
        objective="Produce a bounded analysis plan (agents + capabilities + stop conditions).",
        output_format="Structured plan message payload (selected_agents, requested_capabilities, stop_conditions).",
        tools_and_sources=("task target metadata",),
        boundaries="Do not execute capabilities; the deterministic supervisor remains route authority.",
    ),
    "source_analysis": DelegationMessage(
        objective="Parse the admitted source project and audit it for candidates.",
        output_format="VulnerabilityCandidate list + Evidence; never a final status.",
        tools_and_sources=("source.parse", "source.audit", "admitted project path"),
        boundaries="Authorized target only; emit candidate status at most; never exploitation.",
    ),
    "code_audit": DelegationMessage(
        objective="Defensively review software-code candidates with bounded context slices.",
        output_format="Structured assessments as auxiliary evidence; verdict authority stays with verification.",
        tools_and_sources=("context slice provider", "existing candidates"),
        boundaries="Defensive review only; no attack payloads; bounded slice windows.",
    ),
    "binary_analysis": DelegationMessage(
        objective="Inspect the binary statically and emit evidence-backed candidates.",
        output_format="VulnerabilityCandidate list + binary Evidence.",
        tools_and_sources=("binary.inspect", "binary.logic", "binary.obfuscation"),
        boundaries="Static inspection only; no execution; no exploitation.",
    ),
    "fuzz": DelegationMessage(
        objective="Run authorized dynamic testing and record crash evidence.",
        output_format="Fuzz evidence (inputs, crashes, coverage); no verdicts.",
        tools_and_sources=("fuzz.execute", "authorized target"),
        boundaries="Explicit authorization required; sandboxed execution only.",
    ),
    "course_task": DelegationMessage(
        objective="Execute one explicitly authorized local course task through its dataset adapter.",
        output_format="CourseTaskExecutionResult + TOOL_RESULT Evidence; no vulnerability status.",
        tools_and_sources=("course task adapter", "local task materials", "official evaluator"),
        boundaries="Honor one-shot history and local-only dependencies; course evaluation never confirms a vulnerability.",
    ),
    "verification": DelegationMessage(
        objective="Independently verify candidates against stored evidence.",
        output_format="VerificationResult with CONFIRMED / REJECTED / UNCERTAIN.",
        tools_and_sources=("verification.verify", "evidence store"),
        boundaries="Final-status writer only; must not run new discovery.",
    ),
    "reviewer": DelegationMessage(
        objective="Second-review high-risk or conflicting verification results.",
        output_format="ReviewResult annotations on existing findings.",
        tools_and_sources=("verification results", "evidence store"),
        boundaries="Do not unilaterally change verification verdicts.",
    ),
    "report": DelegationMessage(
        objective="Generate the structured final report.",
        output_format="ReportResult consuming Task, Findings, VerificationResult and Evidence.",
        tools_and_sources=("report.generate", "context findings/evidence"),
        boundaries="Report only; no new analysis or verdicts.",
    ),
    "code_deobfuscation": DelegationMessage(
        objective="Analyze obfuscated software-code statically and restore readable structure.",
        output_format="Restored structure + observations as evidence; no verdicts.",
        tools_and_sources=("binary.obfuscation", "admitted target"),
        boundaries="Static analysis only; no execution; no exploitation.",
    ),
    "program_restoration": DelegationMessage(
        objective="Restore a structurally parseable program from the admitted target without executing it.",
        output_format="Restored artifact path + validation facts as evidence.",
        tools_and_sources=("admitted target", "restoration capability"),
        boundaries="Authorized target only; never execute restored artifacts.",
    ),
    "llm_vulnerability": DelegationMessage(
        objective="Project the already-authorized vulnerability scan records bound to this Task into candidate findings without re-running or widening the scan.",
        output_format="CANDIDATE VulnerabilityCandidate list + ordinary Evidence; never a verdict.",
        tools_and_sources=("read-only authorized scan record", "existing scan artifacts"),
        boundaries="Read-only scan input; never write Task state, a verification verdict or a report.",
    ),
}


def delegation_spec(route: str) -> DelegationMessage | None:
    """Return the delegation contract for a route name (None when unknown)."""
    return DELEGATION_SPECS.get(str(route).strip().casefold())


__all__ = ["DELEGATION_SPECS", "DelegationMessage", "delegation_spec"]
