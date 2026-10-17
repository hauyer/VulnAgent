"""0day upgrade: orchestrated zero-day research controller and polymorphic
mutation.

This is the main-loop integration point for the 0day capability set. A
zero-day study composes, in order, the deterministic building blocks:

  1. attack-surface enumeration (attack_surface.enumerate_attack_surface);
  2. input-syntax inference (attack_surface.infer_syntax);
  3. patch-diff leads when a fixed reference exists (patch_diff);
  4. deep-path input specs (patch_diff.deep_path_inputs);
  5. per-input observations supplied by a runner (a deterministic stub is
     used for the offline/unit path);
  6. on a crash: classification -> root cause -> exploitability
     (crash_analysis);
  7. evidence-chain collection (artifacts -> references, consumed by the
     existing Evidence adapter; no schema is rebuilt).

:func:`polymorphic_mutation` produces structure-preserving, multi-form
mutations (encoding, nesting, equivalent delimiters) to evade fixed
patterns while keeping the input parseable.

No external model, no weaponization, no public scanning.
"""

from __future__ import annotations

from dataclasses import dataclass, field

__all__ = [
    "ZeroDayStudy",
    "ZeroDayFinding",
    "EvidenceChain",
    "polymorphic_mutation",
]


@dataclass(frozen=True, slots=True)
class EvidenceChain:
    """References to the original artifacts behind one result.

    The references are consumed by the existing Evidence adapter; this
    object does not redefine the Evidence schema.
    """

    target: str
    artifact_refs: tuple[str, ...]
    note: str = "consumed by the Evidence adapter; schema not rebuilt"


@dataclass(frozen=True, slots=True)
class ZeroDayFinding:
    """The outcome of one crashed input in a zero-day study."""

    input_label: str
    kind: str
    mechanism: str
    cwe_id: str
    exploitability: str
    evidence: EvidenceChain


@dataclass(frozen=True, slots=True)
class ZeroDayStudy:
    """A completed zero-day study: ranked surface, leads, and findings."""

    target: str
    ranked_entries: tuple[str, ...]
    syntax: str
    patch_leads: tuple[str, ...]
    findings: tuple[ZeroDayFinding, ...]
    unobserved: tuple[str, ...]
    note: str = (
        "'unobserved' inputs only prevent repeats; they do not prove the "
        "absence of a bug"
    )


# ---------------------------------------------------------------------------
# polymorphic mutation
# ---------------------------------------------------------------------------


def polymorphic_mutation(
    seed: str,
    *,
    syntax,
    forms: int = 3,
) -> tuple[str, ...]:
    """Produce structure-preserving, multi-form mutations.

    Forms (deterministic):
      1. equivalent delimiter swap (, <-> ; when both are accepted);
      2. nesting wrapper (wrap in an accepted pair);
      3. keyword case flip (when the syntax lists a keyword).

    Forms that the inferred syntax cannot support are skipped, so every
    returned mutation stays parseable.
    """
    out: list[str] = []
    delims = set(syntax.delimiters)
    if "," in delims and ";" in delims:
        out.append(seed.replace(",", ";"))
    if syntax.nesting:
        pair = syntax.nesting[0]
        out.append(pair[0] + seed + pair[1])
    if syntax.keywords:
        kw = syntax.keywords[0]
        if kw in seed:
            flipped = kw.swapcase()
            out.append(seed.replace(kw, flipped, 1))
    return tuple(out[:forms])


# ---------------------------------------------------------------------------
# orchestration
# ---------------------------------------------------------------------------


def run_zero_day_study(
    *,
    target: str,
    entries: tuple[str, ...],
    reach_map: dict[str, tuple[str, ...]],
    reachable_map: dict[str, bool],
    accepted_seeds: tuple[str, ...],
    format_tokens: tuple[str, ...] = (),
    fixed_source: str | None = None,
    vulnerable_source: str | None = None,
    capacity: int = 16,
    observations: dict | None = None,
) -> ZeroDayStudy:
    """Run the full deterministic zero-day study.

    ``observations`` maps an input label to a dict observation produced by a
    runner (real or stub): keys crashed/signature/stack_frames/access/
    controllable_offset/artifacts. Inputs without a crash are recorded as
    unobserved (repeat suppression only), not as evidence of absence.
    """
    from vulnagent.research.attack_surface import (
        enumerate_attack_surface,
        infer_syntax,
    )
    from vulnagent.research.crash_analysis import (
        classify_crash,
        attribute_root_cause,
        assess_exploitability,
        NeighborObservation,
    )
    from vulnagent.research.patch_diff import (
        deep_path_inputs,
        diff_sources,
        patch_leads,
    )

    surface = enumerate_attack_surface(
        entries=entries, reach_map=reach_map, reachable_map=reachable_map
    )
    syntax = infer_syntax(
        accepted_seeds=accepted_seeds, tokens=format_tokens
    )
    leads: list[str] = []
    if fixed_source is not None and vulnerable_source is not None:
        diff = diff_sources(vulnerable_source, fixed_source)
        for lead in patch_leads(diff):
            leads.append(f"{lead.function}:{lead.kind}")

    deep = deep_path_inputs(capacity=capacity)
    observations = observations or {}
    findings: list[ZeroDayFinding] = []
    unobserved: list[str] = []
    for label, length in deep:
        obs = observations.get(label)
        if not obs or not obs.get("crashed"):
            unobserved.append(label)
            continue
        signature = obs.get("signature")
        classification = classify_crash(
            stack_frames=tuple(obs.get("stack_frames", ())),
            target_symbols=tuple(entries),
            fault_signature=signature,
            environment_failure=obs.get("environment_failure", False),
        )
        if classification.kind.value != "target_vuln":
            continue
        # P1-B: neighbors are OTHER observations only. The original crash
        # input (this label) must not be allowed to count as its own
        # reproduction -- a single original observation can never prove
        # stability.
        neighbors = tuple(
            NeighborObservation(
                n_label,
                bool(n_obs.get("crashed")),
                n_obs.get("signature"),
            )
            for n_label, n_obs in observations.items()
            if n_label != label
        )
        access = obs.get("access", "unknown")
        root = attribute_root_cause(
            crash_signature=signature, neighbors=neighbors, access=access,
        )
        exploit = assess_exploitability(
            signature=signature, access=obs.get("access", "unknown"),
            target_frame=classification.target_frame,
            controllable_offset=obs.get("controllable_offset", False),
            stable=root.stable,
        )
        chain = EvidenceChain(
            target=target,
            artifact_refs=tuple(obs.get("artifacts", ())),
        )
        findings.append(ZeroDayFinding(
            input_label=label,
            kind=classification.kind.value,
            mechanism=root.mechanism,
            cwe_id=root.cwe_id,
            exploitability=exploit.level.value,
            evidence=chain,
        ))
    return ZeroDayStudy(
        target=target,
        ranked_entries=tuple(e.entry for e in surface.ranked()),
        syntax=syntax.structure,
        patch_leads=tuple(leads),
        findings=tuple(findings),
        unobserved=tuple(unobserved),
    )
