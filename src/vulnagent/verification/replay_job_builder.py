"""Section 4-A: build an immutable :class:`ReplayJob` from an authorized
ExperimentSpec + discovery run artifacts.

The builder -- NOT the caller -- reads the actual files off disk and computes
every SHA-256 identity hash.  Discovery-side callers (the research loop, the
candidate adapter, closed-loop acceptance scripts) no longer hand-write the
``replay_context`` dict; they hand over the authorized spec + artifact paths
and get back a frozen, hash-bound job they attach to
``candidate.metadata["replay_context"]``.

Fail-closed: a missing input or source file raises at build time instead of
recording an empty/guessed digest that the verifier could not reject.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Iterable

from vulnagent.verification.replay_job import (
    DEFAULT_REPLAY_BUILD_FLAGS,
    ReplayJob,
    new_replay_job_id,
    sha256_hex_prefix,
)

__all__ = ["build_replay_job"]

logger = logging.getLogger(__name__)


def _normalize(paths: Iterable[str]) -> list[str]:
    return [str(Path(p)) for p in paths]


def _experiment_spec_id(experiment_spec: Any) -> str:
    """Best-effort identity of the ExperimentSpec this job derives from.

    Reads the spec's existing attributes only -- the frozen research dataclass
    is never modified to satisfy this builder.
    """
    if experiment_spec is None:
        return ""
    hypothesis_id = str(getattr(experiment_spec, "hypothesis_id", "") or "")
    callsite_id = str(getattr(experiment_spec, "target_callsite_id", "") or "")
    if not hypothesis_id:
        return ""
    return f"{hypothesis_id}@{callsite_id}" if callsite_id else hypothesis_id


def build_replay_job(
    *,
    experiment_spec: Any = None,
    discovery_run_id: str,
    task_id: str,
    vulnerability_id: str,
    target_id: str,
    vuln_sources: Iterable[str],
    fixed_sources: Iterable[str] = (),
    fixed_commit: str = "",
    input_path: str,
    expected_signature: str,
    expected_location: str | None = None,
    expected_access: str = "",
    discovery_log_path: str = "",
    build_flags: str = DEFAULT_REPLAY_BUILD_FLAGS,
    harness_version: int = -1,
    harness_dir: str = "",
    harness_files: Iterable[str] = (),
    legal_inputs: Iterable[str] = (),
    legal_inputs_expected_behavior: Iterable[str] = (),
) -> ReplayJob:
    """Build the immutable, hash-bound replay job for one discovery candidate.

    The builder itself hashes ``input_path`` and every entry of
    ``vuln_sources`` on disk -- callers must NOT pre-compute digests.  A missing
    input/source raises ``FileNotFoundError`` (fail-closed); an empty
    ``expected_signature`` or empty ``vuln_sources`` raises ``ValueError`` (a
    replay without a reproducible target identity is meaningless).
    """
    vuln = _normalize(vuln_sources)
    if not vuln:
        raise ValueError("build_replay_job requires at least one vuln_source")
    if not input_path:
        raise ValueError("build_replay_job requires an input_path")
    if not expected_signature:
        raise ValueError(
            "build_replay_job requires an expected_signature; the independent "
            "run must be able to cross-check the reproduced fault"
        )

    # -- identity hashes, computed here from the real on-disk artifacts ------
    input_sha = sha256_hex_prefix(input_path)
    sources_sha = {src: sha256_hex_prefix(src) for src in vuln}
    fixed = _normalize(fixed_sources)
    # Section 4-D: fixed sources get the same identity binding as the
    # vulnerable sources.  A missing fixed file raises here (fail closed)
    # instead of producing a job whose fixed comparison cannot be trusted.
    fixed_sources_sha = {src: sha256_hex_prefix(src) for src in fixed}

    # -- R1 / P0-A: bind the immutable harness-v{N} snapshot identity. -------
    # The independent replay maps this exact snapshot into its clean workspace;
    # a missing snapshot file raises here (fail closed) instead of recording an
    # empty digest the verifier could not reject.  Legacy callers that do not
    # pass a harness_dir leave harness_version=-1 and the verifier falls back
    # to the old promoted-view binding (see project_replay).
    harness_files_sha: dict[str, str] = {}
    if harness_dir:
        snap_root = Path(harness_dir)
        if not snap_root.is_dir():
            raise FileNotFoundError(
                f"build_replay_job: harness snapshot dir does not exist: {snap_root}")
        for hf in harness_files:
            hf_path = Path(hf)
            harness_files_sha[hf_path.name] = sha256_hex_prefix(hf_path)

    # -- R3 / P0-D: bind every legal regression sample's identity.  A missing
    # sample file raises here (fail closed) instead of recording an empty digest
    # the independent rebuild could not reject.
    legal_inputs_list = list(legal_inputs or ())
    behavior_list = list(legal_inputs_expected_behavior or ())
    legal_identity: list[dict[str, str]] = []
    for idx, li_path in enumerate(legal_inputs_list):
        p = Path(li_path)
        if not p.is_file():
            raise FileNotFoundError(
                f"build_replay_job: legal regression sample missing: {p}")
        behavior = (
            behavior_list[idx] if idx < len(behavior_list)
            else "clean_exit_with_output"
        )
        legal_identity.append({
            "path": str(p),
            "sha256": sha256_hex_prefix(p),
            "expected_behavior": str(behavior),
            "source": "legal_regression",
        })

    job = ReplayJob(
        replay_job_id=new_replay_job_id(),
        discovery_run_id=discovery_run_id,
        task_id=task_id,
        vulnerability_id=vulnerability_id,
        target_id=target_id,
        vuln_sources=vuln,
        vuln_sources_sha256=sources_sha,
        fixed_sources=fixed,
        fixed_commit=fixed_commit,
        input_path=str(Path(input_path)),
        input_sha256=input_sha,
        build_flags=build_flags,
        expected_signature=expected_signature,
        expected_location=expected_location or "",
        discovery_log_path=discovery_log_path,
        fixed_sources_sha256=fixed_sources_sha,
        expected_access=expected_access or "",
        harness_version=harness_version,
        harness_dir=str(Path(harness_dir)) if harness_dir else "",
        harness_files_sha256=harness_files_sha,
        legal_inputs=legal_identity,
    )
    logger.info(
        "built ReplayJob %s for %s run=%s input=%s(%s) sources=%d",
        job.replay_job_id, vulnerability_id, discovery_run_id,
        job.input_path, input_sha, len(vuln),
    )
    return job
