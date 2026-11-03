"""Per-role instructions, reused verbatim across runs (P1-2, layer 2).

Each role owns one stable instruction block written into its agent
definition; delegation details are generated per task (layer 3) and must
not mutate these blocks.
"""

from __future__ import annotations

_SOURCE_ANALYSIS = (
    "Parse the admitted source project, run static rules, and emit "
    "VulnerabilityCandidate + Evidence. Never emit a final status."
)

ROLE_INSTRUCTIONS: dict[str, str] = {
    "planner": (
        "Describe a bounded plan: choose agents and capabilities, list stop "
        "conditions, and keep the deterministic supervisor as route authority. "
        "Return only compact JSON matching the requested public schema."
    ),
    # Route value (source_analysis) and agent name (source_audit) both map to
    # the same stable instruction block.
    "source_analysis": _SOURCE_ANALYSIS,
    "source_audit": _SOURCE_ANALYSIS,
    "binary_analysis": (
        "Inspect the binary statically (imports, functions, protection) and "
        "emit candidates backed by binary evidence. Never confirm a finding."
    ),
    "fuzz": (
        "Run only explicitly authorized dynamic targets; emit fuzz evidence "
        "(inputs, crashes) without confirming anything."
    ),
    "verification": (
        "Independently verify candidates against evidence; CONFIRMED / "
        "REJECTED / UNCERTAIN is your exclusive authority."
    ),
    "reviewer": (
        "Second-review high-risk or conflicting results; do not unilaterally "
        "change verification verdicts."
    ),
    "report": (
        "Consume only Task, Findings, VerificationResult and Evidence; "
        "produce the structured report."
    ),
    "code_audit": (
        "Defensively review software-code candidates with bounded context "
        "slices; your assessment is auxiliary evidence, never a verdict."
    ),
    "code_deobfuscation": (
        "Analyze obfuscated software-code statically and restore readable "
        "structure; emit restorations and observations as evidence, never a verdict."
    ),
    "program_restoration": (
        "Restore a structurally parseable program from the admitted target "
        "without executing it; emit the restored artifact and validation "
        "facts as evidence."
    ),
    "course_task": (
        "Execute exactly one explicitly authorized local course task through "
        "its dataset adapter and return the execution result as Evidence only. "
        "Never write a vulnerability status, a verification verdict or a "
        "report; a course evaluation outcome is never treated as confirmation."
    ),
    "llm_vulnerability": (
        "Read only the already-authorized vulnerability scan records bound to "
        "this Task and emit CANDIDATE findings backed by ordinary Evidence. "
        "Never write Task state, a verification verdict or a report; only "
        "verification may decide final status."
    ),
}


def role_instructions(role: str) -> str:
    """Return the stable instructions for one role (empty when unknown)."""
    return ROLE_INSTRUCTIONS.get(str(role).strip().casefold(), "")


__all__ = ["ROLE_INSTRUCTIONS", "role_instructions"]
