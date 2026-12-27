"""Stage ``harness``: harness generation and its immutable snapshot (Batch B).

Extracted from ``DiscoveryAgent._discover`` (station 4.1, Batch B). This module
owns two things and nothing else:

1. **generation** -- ``HarnessGenerator`` behind a client that records every
   text request through the run's model-call ledger. The ledger itself (ids,
   order, dedupe, consumption) is *injected*, never re-implemented here.
2. **build material** -- the immutable ``harness-v0`` snapshot, the promoted
   container view, the version manifest and the writable corpus bootstrap.

The runner-side build and smoke execution stays in ``_discover``: it is
interleaved with the budgeted runner, the preparation/``task_budget`` accounting,
the cmake probe memo and the longhaul checkpoint, and moving it would risk
exactly the budget semantics Batch B must preserve.

Deliberately out of scope: no repair loop, no coverage improvement, no verdict.
``harness`` is ``prepared`` even when the later build fails.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from vulnagent.automation.harness_gen import HarnessGenerator
from vulnagent.automation.stages.snapshot import (
    _materialize_container_harness,
    _write_harness_manifest,
    _write_harness_snapshot,
)
from vulnagent.automation.stages.context import DiscoveryContext
from vulnagent.automation.stages.contracts import (
    ModelLedgerHooks,
    StageArtifact,
    digest_payload,
)
from vulnagent.contracts import Evidence
from vulnagent.llm.observability import sha256_text
from vulnagent.llm.policy import ModelPurpose

__all__ = [
    "HarnessOutcome",
    "prepare_harness",
    "record_harness_stage",
]

STAGE_HARNESS = "harness"


@dataclass(frozen=True, slots=True)
class HarnessOutcome:
    """The generated harness plus every artifact later stages address by path."""

    artifact: Any
    files: dict[str, str]
    harness_versions: dict[int, dict]
    active_version: int
    vdir: Path
    vhashes: dict[str, str]
    focused_libarchive: bool
    focus_symbols: tuple[str, ...]
    excluded_symbols: tuple[str, ...]
    corpus: Path
    model_call_count: int
    model_call_summaries: list[dict[str, object]]
    stage_payload: dict[str, Any]


def _harness_client(
    *,
    client: Any,
    llm: Any,
    spec: Any,
    program_index_evidence: Evidence,
    generate: Callable[..., str],
) -> Any:
    """Adapter that routes HarnessGenerator text requests through ``generate``."""

    class _ObservedHarnessClient:
        """Route HarnessGenerator text requests through the Task gateway."""

        def is_available(self) -> tuple[bool, str]:
            available, reason = client.is_available()
            model_name = str(getattr(llm, "model", "") or "")
            return (
                (True, model_name or reason)
                if available else (False, reason)
            )

        def generate(
            self, prompt: str, model: str = "", *args: object,
            **kwargs: object,
        ) -> str:
            entry_surface = [
                {
                    "name": str(getattr(entry, "name", "")),
                    "signature": str(getattr(entry, "signature", "")),
                    "header": str(getattr(entry, "header", "")),
                }
                for entry in spec.entry_functions
            ]
            return generate(
                prompt,
                purpose=ModelPurpose.HARNESS_GENERATION,
                downstream_consumer="HarnessGenerator.generate",
                source_descriptors=(
                    {
                        "kind": "target_api_surface",
                        "entry_count": len(entry_surface),
                        "entry_surface_sha256": sha256_text(json.dumps(
                            entry_surface, ensure_ascii=False,
                            sort_keys=True,
                        )),
                        "headers": list(spec.header_files[:8]),
                    },
                ),
                source_evidence_ids=(
                    program_index_evidence.evidence_id,
                ),
                max_output_tokens=(
                    int(kwargs["max_tokens"])
                    if isinstance(kwargs.get("max_tokens"), int)
                    else None
                ),
            )

    return _ObservedHarnessClient()


def prepare_harness(
    ctx: DiscoveryContext,
    *,
    spec: Any,
    metadata: dict[str, Any],
    client: Any,
    llm: Any,
    hooks: ModelLedgerHooks,
    program_index_evidence: Evidence,
) -> HarnessOutcome:
    """Generate the harness and freeze it as the immutable ``harness-v0``."""
    workspace = ctx.workspace
    # Model calls are charged by _HarnessModel, at the provider boundary, so
    # all generation paths share the same deadline.
    focus_symbols = tuple(
        str(symbol) for symbol in (metadata.get("focus_symbols") or ())
    )
    excluded_symbols = tuple(
        str(symbol) for symbol in (metadata.get("excluded_symbols") or ())
    )

    model_calls_before = hooks.call_count()
    summary_start = len(hooks.summaries)
    artifact = HarnessGenerator(
        spec,
        client=_harness_client(
            client=client, llm=llm, spec=spec,
            program_index_evidence=program_index_evidence,
            generate=hooks.generate,
        ),
        focus_symbols=focus_symbols,
        excluded_symbols=excluded_symbols,
        allow_model_generation=metadata.get("generate_harness") is True,
    ).generate()
    model_call_count = hooks.call_count() - model_calls_before
    model_call_summaries = list(hooks.summaries[summary_start:])
    focused_libarchive = bool(getattr(artifact, "focused_mode", False))
    files = {
        f"{spec.name}_fuzzer.c": artifact.harness_c,
        "build.sh": artifact.build_sh,
        "build_cov.sh": artifact.build_cov_sh,
        "build_fixed.sh": artifact.build_fixed_sh,
        f"{spec.name}.dict": artifact.dict_text,
    }
    if artifact.entry_candidates:
        files["harness_candidates.json"] = json.dumps(
            list(artifact.entry_candidates), ensure_ascii=False, indent=2,
        )
    # W2: the initial harness is an IMMUTABLE harness-v0 snapshot. Repair and
    # coverage improvement later produce harness-v1/v2/... instead of
    # overwriting bytes an earlier Evidence already hashed. The container-facing
    # workspace/harness/ is a promoted view of the active version; no Evidence
    # references it directly.
    harness_versions: dict[int, dict] = {}
    active_version = 0
    vdir, vhashes = _write_harness_snapshot(workspace, active_version, files)
    harness_versions[active_version] = {
        "dir": str(vdir),
        "harness_sha256": vhashes.get(f"{spec.name}_fuzzer.c", ""),
    }
    _materialize_container_harness(workspace, vdir)
    _write_harness_manifest(workspace, active_version, harness_versions)
    corpus = workspace / "corpus"
    corpus.mkdir(exist_ok=True)
    (corpus / "bootstrap").write_bytes(bytes(64))

    stage_payload = {
        "ok": True,
        "status": "prepared",
        "generator": artifact.generator,
        "degraded": artifact.degraded,
        "reason": artifact.degradation_reason,
        "model_call_count": model_call_count,
        # Filled by ``record_harness_stage``: the refs call has a side effect
        # (evidence), so it must run exactly once, at the historical position.
        "model_call_refs": [],
        "model_call_consumption_evidence_id": None,
        "files": list(files),
        "active_version": active_version,
        "snapshot_dir": str(vdir),
        "low_confidence_entries": [
            {
                "name": item.get("name"),
                "reason": item.get("confidence_reason"),
            }
            for item in artifact.entry_candidates
            if item.get("confidence") == "low"
        ],
    }
    return HarnessOutcome(
        artifact=artifact,
        files=files,
        harness_versions=harness_versions,
        active_version=active_version,
        vdir=vdir,
        vhashes=vhashes,
        focused_libarchive=focused_libarchive,
        focus_symbols=focus_symbols,
        excluded_symbols=excluded_symbols,
        corpus=corpus,
        model_call_count=model_call_count,
        model_call_summaries=model_call_summaries,
        stage_payload=stage_payload,
    )


def record_harness_stage(
    ctx: DiscoveryContext,
    harness: HarnessOutcome,
    *,
    spec: Any,
    hooks: ModelLedgerHooks,
) -> Evidence | None:
    """Book the harness model consumption and record the ``harness`` evidence.

    Evidence binds the IMMUTABLE harness-v0 snapshot path, not the promoted
    ``workspace/harness`` view. The stage payload written by
    :func:`prepare_harness` is updated in place before recording, so the
    consumer id and refs are part of the same object that was hashed.
    """
    refs = hooks.refs(harness.model_call_summaries)
    consumption = hooks.consumption(
        harness.model_call_summaries,
        purpose=ModelPurpose.HARNESS_GENERATION,
        downstream_consumer="HarnessGenerator.generate",
        consumer_status=(
            "accepted" if harness.artifact.generator.startswith("model:")
            else "deterministic_fallback_or_model_not_used"
        ),
        output_sha256=harness.vhashes.get(f"{spec.name}_fuzzer.c"),
        output_artifact=harness.vdir / f"{spec.name}_fuzzer.c",
    )
    payload = harness.stage_payload
    payload["model_call_refs"] = refs
    payload["model_call_consumption_evidence_id"] = (
        consumption.evidence_id if consumption else None
    )
    ctx.publish(
        STAGE_HARNESS, payload,
        path=harness.vdir / f"{spec.name}_fuzzer.c",
        input_digest=digest_payload({
            "spec": str(spec.name),
            "snapshot_dir": harness.vdir.name,
            "model_call_count": harness.model_call_count,
        }),
    )
    return consumption