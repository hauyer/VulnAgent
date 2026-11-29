"""Deterministic, evidence-driven independent verifier (P7 / V0.3 capability).

This is the real (non-Mock) replacement for ``MockVerifier``: it decides a
``VulnerabilityCandidate`` only from the ``Evidence`` supplied in the
``VerificationContext`` and never mutates the candidate.

Rules are deterministic and explainable so a course audience can follow exactly
why a candidate was confirmed, rejected, or left uncertain:

* ``CRASH_LOG`` / ``STACK_TRACE`` / ``SANITIZER_OUTPUT`` at/above the runtime
  reliability threshold prove a reachable runtime fault (``CONFIRMED``).
* Static corroboration (two or more independent probative sources at a usable
  location) is **not** sufficient on its own: it may only ``CONFIRM`` when the
  candidate references a *completed execution record* -- a real replay / sealed
  run whose manifest resolves on disk (matching run id, a terminal exit code /
  state, and every recorded artifact hash).  A declared surface -- a
  ``test_surface``, a ``replay_context``/``replay_config`` job hand-off, an
  input recipe, or a PoC path -- is only a *request* to execute; "the path
  points at an existing file" is no longer a surface.  Without runtime proof or
  a validated completed-run record the lead stays ``UNCERTAIN``: static
  agreement can never stand in for execution.  Auxiliary signals (fuzz input,
  coverage, tool result, runtime trace) never count toward confirmation on
  their own.
* A single probative signal is plausible but under-proven -> ``UNCERTAIN``.
* ``MODEL_REASONING_SUMMARY`` is only ever auxiliary; it can never confirm and
  never raises confidence.  A candidate whose root cause rests ONLY on model
  reasoning is ``REJECTED`` (guard: root cause never from model prose).
* Confidence is computed only from the evidence that actually drives the verdict
  (never model reasoning, never low-reliability or auxiliary-only signals).
* Candidates without evidence or with broken required fields are ``REJECTED``
  with the reason preserved (never silently dropped).

S3 layered semantics (strategy ``layered-v1``): every verdict evaluates the
candidate against three explicit layers and records each layer's outcome in
``metadata["layers"]``:

* ``observed_fault``          - a reachable runtime fault artifact exists.
* ``root_cause_supported``    - >=2 independent probative sources + usable location.
* ``security_impact_supported`` - probative taint/data-flow/call-path reaches a
  localized sink (impact alone never confirms).

Guards: memory-fault classes (null deref, OOB, UAF, ...) may only confirm via
``observed_fault`` or ``root_cause_supported``; root cause never originates
from model reasoning; verification downgrades confidence along the chain
observed -> root-cause -> impact -> uncertain and never invents a status.

Only this boundary may emit ``CONFIRMED`` / ``REJECTED`` / ``UNCERTAIN``.
"""

import json
from collections import Counter
from enum import Enum
from pathlib import Path

from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    VerificationContext,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)
from vulnagent.verification.independence import EvidenceIndependenceEvaluator
from vulnagent.verification.severity_assessment import (
    ENTRY_DECLARED,
    ENTRY_DYNAMIC_HIT,
    ENTRY_NONE,
    ENTRY_STATIC_REACHABLE,
    SeverityFacts,
    access_class_from_cwe,
    assess_severity_structured,
)
from vulnagent.verification.dedup import root_cause_key

# Evidence kinds that alone prove a reachable runtime fault.
_STRONG_RUNTIME = frozenset(
    {
        EvidenceType.CRASH_LOG,
        EvidenceType.STACK_TRACE,
        EvidenceType.SANITIZER_OUTPUT,
    }
)

# Probative static signals.  Only these (at/above threshold) may confirm.
_PROBATIVE_SOURCE = frozenset(
    {
        EvidenceType.SOURCE_LOCATION,
        EvidenceType.CODE_SNIPPET,
        EvidenceType.CALL_PATH,
        EvidenceType.DATA_FLOW,
        EvidenceType.TAINT_PATH,
    }
)
_PROBATIVE_BINARY = frozenset(
    {
        EvidenceType.BINARY_ADDRESS,
        EvidenceType.DISASSEMBLY,
        EvidenceType.CFG_PATH,
    }
)
_PROBATIVE = _PROBATIVE_SOURCE | _PROBATIVE_BINARY

# Security-impact evidence kinds: they show entry reachability / flow to a
# dangerous operation; impact alone never confirms.
_IMPACT_KINDS = frozenset(
    {EvidenceType.TAINT_PATH, EvidenceType.DATA_FLOW, EvidenceType.CALL_PATH}
)

# Contextual signals: they may accompany a verdict but never confirm on their own.
_AUXILIARY = frozenset(
    {
        EvidenceType.FUZZ_INPUT,
        EvidenceType.COVERAGE,
        EvidenceType.RUNTIME_TRACE,
        EvidenceType.TOOL_RESULT,
    }
)

# Model reasoning is never proof by itself and never raises confidence.
_MODEL_ONLY = frozenset({EvidenceType.MODEL_REASONING_SUMMARY})

# Reliability thresholds for probative / runtime evidence.
MIN_PROBATIVE_RELIABILITY = 0.5
MIN_RUNTIME_RELIABILITY = 0.5

_REQUIRED_CANDIDATE_FIELDS = ("title", "description", "source_agent")

# Memory-fault classes: confirmation requires observed_fault or
# root_cause_supported (never impact or auxiliary signals alone).
_MEMORY_FAULT_CWES = frozenset(
    {
        "CWE-476",  # NULL pointer dereference
        "CWE-787",  # out-of-bounds write
        "CWE-125",  # out-of-bounds read
        "CWE-416",  # use after free
        "CWE-415",  # double free
        "CWE-761",  # free of pointer not at start
        "CWE-122",  # heap buffer overflow
        "CWE-123",  # write-what-where
        "CWE-690",  # unchecked return to null
        "CWE-119",  # improper restriction of operations
    }
)

_RULE_VERSION = "0.6.0"
_STRATEGY_VERSION = "layered-v1"


class VerificationLayer(str, Enum):
    """S3: the three evidence layers every verdict is graded against."""

    OBSERVED_FAULT = "observed_fault"
    ROOT_CAUSE_SUPPORTED = "root_cause_supported"
    SECURITY_IMPACT_SUPPORTED = "security_impact_supported"


def _location_supported(candidate: VulnerabilityCandidate) -> bool:
    """A location is usable when at least one locator is present."""
    location = candidate.location
    if location is None:
        return False
    return bool(
        location.file_path
        or location.binary_address
        or location.module_name
        or location.function_name
    )


def _memory_fault_class(candidate: VulnerabilityCandidate) -> bool:
    cwe = (candidate.cwe_id or "").upper()
    return cwe in _MEMORY_FAULT_CWES


#: Metadata keys that may name a COMPLETED execution record (an executed replay
#: or verification run).  A pre-execution hand-off token such as
#: ``replay_job_id`` is deliberately absent: a job id issued before the run is
#: not an execution trace.  Every reference is resolved against the on-disk run
#: manifest (matching run id + terminal exit code/state + verified artifacts).
_RUN_REFERENCE_KEYS = (
    "verification_run_id",
    "independent_run_id",
    "replay_run_id",
    "run_id",
)
_SENTINEL_VALUES = frozenset(
    {"", "unknown", "unavailable", "none", "n/a", "false", "no"}
)
#: File name of the per-run manifest written by an execution backend.
_RUN_MANIFEST_NAME = "run_manifest.json"


def _concrete(value: object) -> bool:
    """Reject empty values and the honesty sentinels used elsewhere."""
    if isinstance(value, str):
        return value.strip().lower() not in _SENTINEL_VALUES
    if isinstance(value, (list, tuple, set, dict)):
        return bool(value)
    return bool(value)


def _sha256_file(path: Path) -> str:
    import hashlib

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _surface_specs(
    candidate_metadata: dict | None,
    context_metadata: dict | None,
) -> list[tuple[str, object]]:
    """Return every surface *reference* as ``(name, spec)`` in priority order.

    Each entry is only a candidate reference.  It counts as a surface solely
    when ``EvidenceVerifier._execution_record`` resolves it to a completed run.
    """
    metadata = candidate_metadata or {}
    context_metadata = context_metadata or {}
    specs: list[tuple[str, object]] = []
    # A completed execution record named directly on the candidate / context.
    for source in (metadata, context_metadata):
        for key in _RUN_REFERENCE_KEYS:
            if source.get(key) is not None:
                specs.append(("execution_record", {key: source.get(key)}))
    replay_context = metadata.get("replay_context")
    if replay_context is not None:
        specs.append(("replay_context", replay_context))
    replay_config = context_metadata.get("replay_config")
    if replay_config is not None:
        specs.append(("replay_config", replay_config))
    declared = metadata.get("test_surface")
    if declared is not None:
        specs.append(("test_surface", declared))
    if _concrete(metadata.get("input_recipe")) and _concrete(
        metadata.get("harness_executes")
    ):
        specs.append(
            ("input_recipe+harness", {"harness": metadata.get("harness_executes")})
        )
    if _concrete(metadata.get("poc_path")) and (
        _concrete(metadata.get("image")) or _concrete(metadata.get("command"))
    ):
        specs.append(("sealed_image", {"poc_path": metadata.get("poc_path")}))
    replay = metadata.get("replay")
    if replay is not None:
        specs.append(("sealed_image", replay))
    return specs



def _referenced_evidence(
    candidate: VulnerabilityCandidate,
    context: VerificationContext,
) -> tuple[list[Evidence], list[str]]:
    """Return (resolved, unresolved) evidence ids referenced by the candidate."""
    by_id = {item.evidence_id: item for item in context.evidence}
    resolved: list[Evidence] = []
    unresolved: list[str] = []
    for evidence_id in candidate.evidence_ids:
        item = by_id.get(evidence_id)
        if item is None or item.task_id != candidate.task_id:
            unresolved.append(evidence_id)
        else:
            resolved.append(item)
    return resolved, unresolved


class EvidenceVerifier:
    """Evidence-driven verifier implementing the ``VulnerabilityVerifier`` port."""

    def __init__(
        self,
        *,
        strategy_version: str = _STRATEGY_VERSION,
        artifact_root: str | Path | None = None,
        enforce_artifact_identity: bool = False,
    ) -> None:
        self.strategy_version = strategy_version
        self._independence = EvidenceIndependenceEvaluator()
        # P0-C: when enabled, runtime proof Evidence that claims an
        # artifact_path is checked for real existence before it may CONFIRM.
        # Default off keeps the deterministic rule-based behavior; the formal
        # bootstrap path enables it so a claimed crash log / sanitizer output
        # that does not resolve to a file cannot independently be promoted.
        self._artifact_root = (
            Path(artifact_root) if artifact_root is not None else None
        )
        self._enforce_artifact_identity = enforce_artifact_identity

    # -- R4: a declared surface counts only with a completed execution record --
    def _load_run_manifest(self, run_id: object) -> dict | None:
        """Resolve a COMPLETED execution record by its run id, else ``None``.

        An execution record is the manifest an execution backend writes after a
        real run.  It counts only when the manifest on disk agrees with itself:
        its ``run_id`` matches, it recorded a terminal exit code or run state,
        and every artifact it lists still exists with the recorded SHA-256.  A
        well-formed but dangling reference therefore resolves to ``None`` -- the
        structure of a field is never trusted on its own.
        """
        if self._artifact_root is None or not _concrete(run_id):
            return None
        text = str(run_id).strip()
        if not text or any(sep in text for sep in ("/", "\\", "..")):
            return None
        manifest_path = self._artifact_root / text / _RUN_MANIFEST_NAME
        try:
            if not manifest_path.is_file():
                return None
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(manifest, dict) or manifest.get("run_id") != text:
            return None
        terminal = isinstance(manifest.get("exit_code"), int) or _concrete(
            manifest.get("state")
        )
        if not terminal:
            return None
        entries = manifest.get("evidence")
        if entries is None:
            entries = []
        if not isinstance(entries, list):
            return None
        for entry in entries:
            if not isinstance(entry, dict):
                return None
            artifact = entry.get("artifact_path")
            recorded = entry.get("sha256")
            if not _concrete(artifact) or not _concrete(recorded):
                return None
            path = Path(str(artifact))
            if not path.is_absolute():
                path = self._artifact_root / path
            try:
                if not path.is_file():
                    return None
                digest = _sha256_file(path)
            except OSError:
                return None
            if digest != str(recorded).strip().lower():
                return None
        return manifest

    def _execution_record(self, spec: object) -> str | None:
        """Return the run id when ``spec`` references a completed run, else ``None``.

        Every declared surface (``test_surface``, ``replay_context`` /
        ``replay_config``, an input recipe, a PoC path) is only a *request* to
        execute.  It becomes a surface solely when it names a run that a program
        fact -- the on-disk manifest -- confirms actually executed.
        """
        if not isinstance(spec, dict):
            return None
        for key in _RUN_REFERENCE_KEYS:
            value = spec.get(key)
            if _concrete(value) and self._load_run_manifest(value) is not None:
                return str(value).strip()
        return None

    def _execution_surface(
        self,
        candidate: VulnerabilityCandidate,
        context: VerificationContext,
    ) -> tuple[str, str] | None:
        """Return ``(surface name, run id)`` only for a completed execution.

        Confirmation from static corroboration is only meaningful when a real
        execution already happened.  A declaration that merely points at an
        existing file -- or at a job that never ran -- is not a surface.
        """
        for name, spec in _surface_specs(
            candidate.metadata, context.metadata,
        ):
            run_id = self._execution_record(spec)
            if run_id is not None:
                return name, run_id
        return None

    def _missing_artifacts(self, items: list[Evidence]) -> list[str]:
        """Return descriptions of runtime-proof artifacts that do not exist OR
        whose content has been tampered with.

        A path is treated as relative to ``artifact_root`` when one was
        configured. When ``evidence.data["artifact_sha256"]`` is recorded,
        the on-disk content hash is recomputed and compared -- a mismatch
        (file edited, or path swapped to point at a different file) fails.
        """
        if not self._enforce_artifact_identity:
            return []
        missing: list[str] = []
        for item in items:
            raw = (item.artifact_path or "").strip()
            if not raw:
                continue
            p = Path(raw)
            if not p.is_absolute() and self._artifact_root is not None:
                p = self._artifact_root / raw
            try:
                if not p.is_file():
                    missing.append(f"{item.evidence_type.value}:{raw}")
                    continue
            except OSError:
                missing.append(f"{item.evidence_type.value}:{raw}")
                continue
            # Tamper detection: if the evidence recorded a content hash at
            # creation time, recompute it now.  A mismatch means the file was
            # edited after the evidence was sealed.  Tolerate both a full
            # 64-char digest (automation discovery) and a shorter prefix
            # (replay-generated log evidence).
            recorded_sha = (item.data or {}).get("artifact_sha256")
            if recorded_sha:
                import hashlib
                h = hashlib.sha256()
                with p.open("rb") as fh:
                    for chunk in iter(lambda: fh.read(65536), b""):
                        h.update(chunk)
                on_disk = h.hexdigest()
                recorded_sha = str(recorded_sha).strip()
                if len(recorded_sha) >= len(on_disk):
                    ok = on_disk == recorded_sha
                else:
                    ok = on_disk.startswith(recorded_sha)
                if not ok:
                    missing.append(
                        f"{item.evidence_type.value}:{raw}:content_tampered"
                    )
        return missing

    def _runtime_evidence_problems(self, items: list[Evidence]) -> list[str]:
        """Section 4-D: runtime-proof evidence WITHOUT an artifact_path is no
        longer silently skipped.

        Even when the payload lives inline (no file on disk), the evidence
        must still carry:
          * a non-empty, well-formed ``evidence_id``, and
          * an associated ``run_id`` (in ``evidence.data["run_id"]``) so the
            verdict can be traced back to the independent run that produced
            it.

        Returns a list of human-readable problems (empty when all runtime
        evidence is acceptable).
        """
        if not self._enforce_artifact_identity:
            return []
        problems: list[str] = []
        for item in items:
            if item.evidence_type not in _STRONG_RUNTIME:
                continue
            eid = (item.evidence_id or "").strip()
            if not eid:
                problems.append(
                    f"{item.evidence_type.value}:empty_evidence_id"
                )
                continue
            # Inline (no artifact_path) runtime evidence must carry a run_id.
            if not (item.artifact_path or "").strip():
                run_id = (item.data or {}).get("run_id")
                if not run_id:
                    problems.append(
                        f"{item.evidence_type.value}:{eid}:missing_run_id"
                    )
        return problems

    async def verify(
        self,
        candidate: VulnerabilityCandidate,
        context: VerificationContext,
    ) -> VerificationResult:
        evidence_ids: list[str] = []
        resolved, unresolved = _referenced_evidence(candidate, context)

        # 1. Completeness: a malformed candidate cannot be judged.
        missing_fields = [
            field
            for field in _REQUIRED_CANDIDATE_FIELDS
            if not getattr(candidate, field, None)
        ]
        if missing_fields:
            return self._result(
                candidate,
                status=VulnerabilityStatus.REJECTED,
                confidence=0.1,
                rationale=(
                    "Incomplete candidate rejected before verdict: missing "
                    f"required field(s) {', '.join(missing_fields)}."
                ),
                evidence_ids=[],
                counts=Counter(),
                unresolved=unresolved,
                extra={"stage": "completeness"},
            )

        if not resolved:
            return self._result(
                candidate,
                status=VulnerabilityStatus.REJECTED,
                confidence=0.1,
                rationale=(
                    "No verifiable evidence was attached to this candidate; "
                    "it cannot be independently confirmed."
                ),
                evidence_ids=[],
                counts=Counter(),
                unresolved=unresolved,
                extra={"stage": "evidence_missing"},
            )

        counts = Counter(item.evidence_type.value for item in resolved)
        evidence_ids = [item.evidence_id for item in resolved]

        # 2. Guard: root cause must never rest on model reasoning alone.
        if all(item.evidence_type in _MODEL_ONLY for item in resolved):
            return self._result(
                candidate,
                status=VulnerabilityStatus.REJECTED,
                confidence=0.1,
                rationale=(
                    "Guard: root cause rests only on model reasoning.  Model "
                    "prose cannot independently prove a vulnerability and does "
                    "not raise confidence; awaiting code or runtime evidence."
                ),
                evidence_ids=evidence_ids,
                counts=counts,
                unresolved=unresolved,
                extra={
                    "stage": "guard_model_reasoning",
                    "layers": {
                        VerificationLayer.OBSERVED_FAULT.value: False,
                        VerificationLayer.ROOT_CAUSE_SUPPORTED.value: False,
                        VerificationLayer.SECURITY_IMPACT_SUPPORTED.value: False,
                    },
                },
            )

        # 3. Layer evaluation (S3): runtime proof, probative corroboration and
        #    security-impact signals, each with its own threshold.
        runtime_proof = [
            item
            for item in resolved
            if item.evidence_type in _STRONG_RUNTIME
            and item.reliability >= MIN_RUNTIME_RELIABILITY
        ]
        probative = [
            item
            for item in resolved
            if item.evidence_type in _PROBATIVE
            and item.reliability >= MIN_PROBATIVE_RELIABILITY
        ]
        probative_kinds = _unique_types(probative)
        independent_sources = self._independence.independent_sources(probative)
        independent_count = len(independent_sources)
        location_ok = _location_supported(candidate)
        impact_present = any(item.evidence_type in _IMPACT_KINDS for item in probative)

        layers = {
            VerificationLayer.OBSERVED_FAULT.value: bool(runtime_proof),
            VerificationLayer.ROOT_CAUSE_SUPPORTED.value: (
                independent_count >= 2 and location_ok
            ),
            VerificationLayer.SECURITY_IMPACT_SUPPORTED.value: (
                impact_present and location_ok
            ),
        }

        # 4. Runtime proof (observed fault): strongest layer, confirms.
        #    P0-C: before promoting to CONFIRMED, verify the claimed runtime
        #    artifacts actually resolve to files. A crash log / sanitizer
        #    output that cannot be read independently is not observed -- it
        #    is downgraded to UNCERTAIN rather than silently promoted.
        missing_artifacts = self._missing_artifacts(runtime_proof)
        runtime_problems = self._runtime_evidence_problems(runtime_proof)
        if runtime_proof and (missing_artifacts or runtime_problems):
            all_problems = list(missing_artifacts) + list(runtime_problems)
            return self._result(
                candidate,
                status=VulnerabilityStatus.UNCERTAIN,
                confidence=0.3,
                rationale=(
                    "Runtime proof was claimed via "
                    f"{', '.join(sorted(_unique_types(runtime_proof)))}, but the "
                    "following referenced artifacts could not be resolved on disk "
                    f"or failed identity checks ({', '.join(all_problems)}); "
                    "independent re-observation is required before CONFIRMED."
                ),
                evidence_ids=evidence_ids,
                counts=counts,
                unresolved=unresolved,
                extra={
                    "stage": "runtime_artifact_unresolved",
                    "missing_artifacts": missing_artifacts,
                    "runtime_evidence_problems": runtime_problems,
                    "participating_types": _unique_types(runtime_proof),
                    "layers": layers,
                },
            )
        if runtime_proof:
            return self._result(
                candidate,
                status=VulnerabilityStatus.CONFIRMED,
                confidence=round(
                    min(0.95, 0.5 + _max_reliability(runtime_proof) * 0.5),
                    3,
                ),
                rationale=(
                    "Layer observed_fault: runtime proof evidence "
                    f"({', '.join(sorted(_unique_types(runtime_proof)))}) supplied "
                    "for the candidate demonstrates a reachable fault; the verdict "
                    "is grounded in that runtime artifact."
                ),
                evidence_ids=evidence_ids,
                counts=counts,
                unresolved=unresolved,
                extra={
                    "stage": "runtime_proof",
                    "confirmation_basis": "runtime_proof",
                    "participating_types": _unique_types(runtime_proof),
                    "independent_sources": self._independence.independent_sources(runtime_proof),
                    "layers": layers,
                },
            )

        # 5. Root-cause corroboration (>=2 independent probative sources +
        #    usable location).  Static agreement alone can never confirm: with
        #    no runtime proof (step 4) it additionally requires a COMPLETED
        #    execution record (a run manifest that verifies on disk).  A merely
        #    declared surface is a request to execute, not evidence of it.  This
        #    closes the "confirmed without execution" hole at the verifier
        #    itself, not only at the agent gate.  Guard: memory-fault classes
        #    confirm exactly here (with a record) or via observed_fault, never
        #    via impact/auxiliary alone.
        if independent_count >= 2 and location_ok:
            record = self._execution_surface(candidate, context)
            if record is None:
                return self._result(
                    candidate,
                    status=VulnerabilityStatus.UNCERTAIN,
                    confidence=round(
                        min(0.6, 0.3 + _max_reliability(probative) * 0.5),
                        3,
                    ),
                    rationale=(
                        "Layer root_cause_supported reached "
                        f"{independent_count} independent probative sources "
                        f"({', '.join(sorted(probative_kinds))}) at a usable "
                        "location, but no runtime proof and no completed "
                        "execution record were supplied.  A declared surface "
                        "(test surface, replay job, input recipe or PoC path) "
                        "counts only when the run manifest on disk proves it "
                        "actually executed; a static-only lead cannot be "
                        "CONFIRMED without execution."
                    ),
                    evidence_ids=evidence_ids,
                    counts=counts,
                    unresolved=unresolved,
                    extra={
                        "stage": "static_only_no_execution_surface",
                        "confirmation_basis": None,
                        "surface_grounding": "unresolved",
                        "participating_types": probative_kinds,
                        "independent_sources": independent_sources,
                        "independent_count": independent_count,
                        "layers": layers,
                    },
                )
            surface, run_id = record
            return self._result(
                candidate,
                status=VulnerabilityStatus.CONFIRMED,
                confidence=round(
                    min(0.9, 0.5 + _max_reliability(probative) * 0.4),
                    3,
                ),
                rationale=(
                    "Layer root_cause_supported: multiple probative evidence "
                    f"kinds ({', '.join(sorted(probative_kinds))}) from "
                    f"{independent_count} independent analysis sources at/above the "
                    "reliability threshold agree on a usable candidate location, "
                    f"and the lead references a completed execution record "
                    f"({surface}, run id {run_id}) whose manifest verifies on disk."
                    + (
                        " Security-impact layer additionally supported by "
                        "taint/data-flow/call-path to the localized sink."
                        if layers[VerificationLayer.SECURITY_IMPACT_SUPPORTED.value]
                        else ""
                    )
                ),
                evidence_ids=evidence_ids,
                counts=counts,
                unresolved=unresolved,
                extra={
                    "stage": "static_corroboration",
                    "confirmation_basis": "execution_record",
                    "execution_surface": surface,
                    "execution_run_id": run_id,
                    "participating_types": probative_kinds,
                    "independent_sources": independent_sources,
                    "independent_count": independent_count,
                    "layers": layers,
                },
            )

        # 6. Single independent probative source -> plausible but under-proven.
        if independent_count >= 1:
            reason = (
                "Layer root_cause_supported not satisfied: single independent "
                f"probative source ({', '.join(sorted(probative_kinds))}); "
                "candidate is plausible but under-proven without a second "
                "independent signal or runtime reproduction."
            )
            if not location_ok:
                reason += " The candidate also lacks a usable location."
            return self._result(
                candidate,
                status=VulnerabilityStatus.UNCERTAIN,
                confidence=round(
                    min(0.6, 0.3 + _max_reliability(probative) * 0.5),
                    3,
                ),
                rationale=reason,
                evidence_ids=evidence_ids,
                counts=counts,
                unresolved=unresolved,
                extra={
                    "stage": "under_proven",
                    "participating_types": probative_kinds,
                    "independent_sources": independent_sources,
                    "independent_count": independent_count,
                    "layers": layers,
                },
            )

        # 7. No qualifying probative evidence (only model/auxiliary).
        auxiliary_present = any(item.evidence_type in _AUXILIARY for item in resolved)
        if auxiliary_present:
            return self._result(
                candidate,
                status=VulnerabilityStatus.UNCERTAIN,
                confidence=0.2,
                rationale=(
                    "Only auxiliary/contextual signals were supplied (fuzz input, "
                    "coverage, runtime trace or tool result). Auxiliary signals do "
                    "not confirm a vulnerability without qualifying probative or "
                    "runtime evidence."
                ),
                evidence_ids=evidence_ids,
                counts=counts,
                unresolved=unresolved,
                extra={
                    "stage": "auxiliary_only",
                    "participating_types": [],
                    "layers": layers,
                },
            )

        return self._result(
            candidate,
            status=VulnerabilityStatus.UNCERTAIN,
            confidence=0.2,
            rationale=(
                "No probative evidence at/above the reliability threshold was "
                "found among the attached evidence; verdict left uncertain for "
                "human review."
            ),
            evidence_ids=evidence_ids,
            counts=counts,
            unresolved=unresolved,
            extra={
                "stage": "no_qualifying_evidence",
                "participating_types": [],
                "layers": layers,
            },
        )

    @staticmethod
    def _result(
        candidate: VulnerabilityCandidate,
        *,
        status: VulnerabilityStatus,
        confidence: float,
        rationale: str,
        evidence_ids: list[str],
        counts: Counter,
        unresolved: list[str],
        extra: dict,
    ) -> VerificationResult:
        """Build a structured verdict without mutating the candidate."""
        facts = _severity_facts_from(candidate, extra)
        assessment = assess_severity_structured(facts, cwe_id=candidate.cwe_id)
        metadata = {
            "verifier": "EvidenceVerifier",
            "rule_version": _RULE_VERSION,
            "strategy_version": _STRATEGY_VERSION,
            "evidence_counts": dict(counts),
            "unresolved_evidence_ids": unresolved,
            "confidence_band": _confidence_band(confidence),
            # R7: evidence-based severity + multi-dimensional root-cause identity.
            # Additive only; never alters the verdict status below.
            "severity_assessment": assessment.as_dict(),
            "root_cause_identity": _root_cause_identity_from(candidate),
            **extra,
        }
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id,
            task_id=candidate.task_id,
            status=status,
            confidence=round(confidence, 3),
            rationale=rationale,
            evidence_ids=evidence_ids,
            metadata=metadata,
        )


def _unique_types(items: list[Evidence]) -> list[str]:
    return sorted({item.evidence_type.value for item in items})


def _max_reliability(items: list[Evidence]) -> float:
    return max((item.reliability for item in items), default=0.0)


def _confidence_band(confidence: float) -> str:
    if confidence >= 0.9:
        return "very_high"
    if confidence >= 0.7:
        return "high"
    if confidence >= 0.4:
        return "medium"
    return "low"


# --------------------------------------------------------------------------- #
# R7: structured severity + root-cause identity attached to EVERY verdict.
#
# This is ADDITIVE metadata: it never changes status / confidence / rationale /
# evidence_ids.  The grade is derived from the same three evidence layers the
# verdict already evaluated (observed_fault / root_cause_supported /
# security_impact_supported) -- never from the candidate title or CWE string.
# ReplayBackedVerifier spreads `**base_result.metadata`, so the assessment
# transparently reaches the formal replay-path verdict too.
# --------------------------------------------------------------------------- #
def _severity_facts_from(
    candidate: VulnerabilityCandidate, extra: dict
) -> SeverityFacts:
    layers = extra.get("layers") or {}
    observed = bool(layers.get("observed_fault"))
    root_ok = bool(layers.get("root_cause_supported"))
    impact_layer = bool(layers.get("security_impact_supported"))

    if observed:
        entry_layer = ENTRY_DYNAMIC_HIT
    elif root_ok:
        entry_layer = ENTRY_STATIC_REACHABLE
    elif impact_layer:
        entry_layer = ENTRY_DECLARED
    else:
        entry_layer = ENTRY_NONE

    # Operation primitive: prefer an observed/expected access recorded by the
    # discovery/replay side, then fall back to the CWE family hint.
    meta = candidate.metadata or {}
    access = (
        meta.get("observed_access")
        or meta.get("expected_access")
        or access_class_from_cwe(candidate.cwe_id)
        or ""
    )

    impact = "crash_only" if observed else "unknown"
    # A dynamically observed fault reached the entry through fuzzed input;
    # static-only candidates do NOT get input control assumed.
    input_controlled = bool(observed)
    basis: list[str] = []
    if observed:
        basis.append("observed_fault layer: runtime proof evidence present")
    if root_ok:
        basis.append("root_cause_supported layer: >=2 independent probative sources")
    if impact_layer:
        basis.append("security_impact_supported layer: taint/data-flow/call-path")
    return SeverityFacts(
        entry_layer=entry_layer,
        input_controlled=input_controlled,
        access_class=access,
        impact=impact,
        reachability="unknown",
        basis=tuple(basis),
    )


def _root_cause_identity_from(candidate: VulnerabilityCandidate) -> dict:
    loc = candidate.location
    file_path = (loc.file_path if loc else None) or ""
    function = (loc.function_name if loc else None) or ""
    access = (candidate.metadata or {}).get("observed_access") \
        or (candidate.metadata or {}).get("expected_access") \
        or access_class_from_cwe(candidate.cwe_id)
    project = candidate.target_id
    commit = (candidate.metadata or {}).get("source_commit", "") or ""
    key = root_cause_key(
        project=project,
        commit=commit,
        location_file=file_path,
        location_function=function,
        access_class=access,
        cwe_family=candidate.cwe_id,
    )
    return {
        "project": project,
        "commit": commit,
        "location_file": file_path,
        "location_function": function,
        "access_class": access,
        "cwe_family": candidate.cwe_id,
        "dedup_key": key,
        # The discovery-side crash signature (stack hash) is only the initial
        # bucket; this multi-dimensional key is the independent-root-cause id.
        "initial_bucket": (candidate.metadata or {}).get("root_cause_key", ""),
    }
