"""Section 4-A: build an immutable :class:`ReplayJob` from an authorized
ExperimentSpec + discovery run artifacts.

For ordinary replay jobs the builder -- NOT the caller -- reads the actual
files off disk and computes every SHA-256 identity hash. Crash-manifest jobs
replace those current measurements with the sealed discovery-time hashes;
missing sealed values remain missing. Discovery-side callers (the research loop, the
candidate adapter, closed-loop acceptance scripts) no longer hand-write the
``replay_context`` dict; they hand over the authorized spec + artifact paths
and get back a frozen, hash-bound job they attach to
``candidate.metadata["replay_context"]``.

Fail-closed: a missing input or source file raises at build time instead of
recording an empty/guessed digest that the verifier could not reject.
"""

from __future__ import annotations

import logging
import re
from dataclasses import replace
from pathlib import Path
from typing import Any, Iterable

from vulnagent.research.crash_identity import (
    CrashIdentity,
    read_crash_manifest,
)
from vulnagent.verification.behavior_regression import (
    LegalSampleSpec,
    sample_to_identity_entry,
)
from vulnagent.verification.replay_job import (
    DEFAULT_REPLAY_BUILD_FLAGS,
    ReplayJob,
    new_replay_job_id,
    sha256_hex_prefix,
)

__all__ = ["build_replay_job", "build_replay_job_from_crash_manifest"]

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


def _minimized_replay_identity(
    *,
    raw_input_sha256: str,
    replay_input_path: str,
    replay_input_sha256: str,
    replay_input_evidence_id: str,
    replay_input_source_sha256: str,
) -> dict[str, str]:
    """Validate and normalize an optional minimized replay sample binding."""
    values = (
        replay_input_path,
        replay_input_sha256,
        replay_input_evidence_id,
        replay_input_source_sha256,
    )
    if not any(values):
        return {}
    if not all(values):
        raise ValueError("minimized replay input requires path, digest, source digest and Evidence ID")
    if re.fullmatch(r"[0-9a-f]{64}", replay_input_sha256) is None:
        raise ValueError("minimized replay input requires a full SHA-256 digest")
    if re.fullmatch(r"[0-9a-f]{64}", replay_input_source_sha256) is None:
        raise ValueError("minimized replay source requires a full SHA-256 digest")
    if not raw_input_sha256 or not replay_input_source_sha256.startswith(raw_input_sha256):
        raise ValueError("minimized replay sample is not bound to the raw crash input")
    path = Path(replay_input_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"minimized replay input is missing: {path}")
    measured = sha256_hex_prefix(path, length=64)
    if measured != replay_input_sha256:
        raise ValueError("minimized replay input digest does not match its file")
    return {
        "replay_input_path": str(path),
        "replay_input_sha256": replay_input_sha256,
        "replay_input_evidence_id": replay_input_evidence_id,
        "replay_input_source_sha256": replay_input_source_sha256,
    }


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
    legal_samples: Iterable[LegalSampleSpec] = (),
    behavior_oracles: Iterable[dict] = (),
    build_id: str = "",
    build_binary_sha256: str = "",
    build_harness_sha256: str = "",
    build_log_sha256: str = "",
    build_command: str = "",
    source_snapshot_id: str = "",
    from_crash_manifest: bool = False,
    replay_input_path: str = "",
    replay_input_sha256: str = "",
    replay_input_evidence_id: str = "",
    replay_input_source_sha256: str = "",
) -> ReplayJob:
    """Build the immutable, hash-bound replay job for one discovery candidate.

    The builder hashes ``input_path`` and every entry of ``vuln_sources`` on
    disk to validate/read ordinary job inputs. The crash-manifest wrapper
    replaces these values with the discovery-time sealed digests. A missing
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
    minimized_identity = _minimized_replay_identity(
        raw_input_sha256=input_sha,
        replay_input_path=replay_input_path,
        replay_input_sha256=replay_input_sha256,
        replay_input_evidence_id=replay_input_evidence_id,
        replay_input_source_sha256=replay_input_source_sha256,
    )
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
    # the independent rebuild could not reject.  Stage C accepts a structured
    # ``BehaviorRegressionSpec`` (per-sample oracle + required flag); the legacy
    # flat ``legal_inputs`` / ``legal_inputs_expected_behavior`` path is kept for
    # backward compatibility and defaults every sample to required.
    structured = [s for s in (legal_samples or ()) if isinstance(s, LegalSampleSpec)]
    legal_identity: list[dict[str, str]] = []
    if structured:
        for spec in structured:
            p = Path(spec.path)
            if not p.is_file():
                raise FileNotFoundError(
                    f"build_replay_job: legal regression sample missing: {p}")
            expected_sha256 = str(spec.sha256 or "").strip().lower()
            if expected_sha256 and re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is None:
                raise ValueError(
                    f"build_replay_job: legal regression sample requires a full SHA-256: {p}")
            measured_sha256 = sha256_hex_prefix(
                p, length=64 if expected_sha256 else 16,
            )
            if expected_sha256 and measured_sha256 != expected_sha256:
                raise ValueError(
                    f"build_replay_job: legal regression sample changed after Task ingestion: {p}")
            legal_identity.append(sample_to_identity_entry(
                spec, sha256=measured_sha256,
            ))
    else:
        legal_inputs_list = list(legal_inputs or ())
        behavior_list = list(legal_inputs_expected_behavior or ())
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
                "required": True,
                "oracle": {},
            })
    behavior_oracles_list = [dict(o) for o in (behavior_oracles or ()) if isinstance(o, dict)]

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
        **minimized_identity,
        fixed_sources_sha256=fixed_sources_sha,
        expected_access=expected_access or "",
        harness_version=harness_version,
        harness_dir=str(Path(harness_dir)) if harness_dir else "",
        harness_files_sha256=harness_files_sha,
        legal_inputs=legal_identity,
        build_id=build_id,
        build_binary_sha256=build_binary_sha256,
        build_harness_sha256=build_harness_sha256,
        build_log_sha256=build_log_sha256,
        build_command=build_command,
        source_snapshot_id=source_snapshot_id,
        from_crash_manifest=from_crash_manifest,
        behavior_oracles=behavior_oracles_list,
    )
    logger.info(
        "built ReplayJob %s for %s run=%s input=%s(%s) sources=%d",
        job.replay_job_id, vulnerability_id, discovery_run_id,
        job.input_path, input_sha, len(vuln),
    )
    return job


def build_replay_job_from_crash_manifest(
    *,
    manifest_path: str | Path,
    workspace: str | Path,
    task_id: str,
    vulnerability_id: str,
    target_id: str,
    vuln_sources: Iterable[str],
    expected_signature: str,
    expected_location: str = "",
    expected_access: str = "",
    fixed_sources: Iterable[str] = (),
    fixed_commit: str = "",
    discovery_run_id: str = "",
    build_flags: str = "",
    legal_samples: Iterable[LegalSampleSpec] = (),
    behavior_oracles: Iterable[dict] = (),
    replay_input_path: str = "",
    replay_input_sha256: str = "",
    replay_input_evidence_id: str = "",
    replay_input_source_sha256: str = "",
) -> ReplayJob:
    """Build the immutable ReplayJob from a CRASH's OWN sealed manifest.

    Stage A: the harness version, harness snapshot directory, build id, input
    hash and discovery-log hash are ALL taken from the crash manifest written at
    discovery time -- the then-ACTIVE ``workspace/harness/`` view is NEVER used to
    infer the replay identity.  This is what stops an early crash from being
    replayed against a later harness.

    The harness snapshot referenced by the manifest must still exist on disk;
    its per-file hashes are re-computed off disk (fail-closed).  A legacy /
    identity-incomplete manifest yields a job with empty harness/build identity
    fields, which the verifier must downgrade to UNCERTAIN (never CONFIRMED).
    """
    identity = read_crash_manifest(manifest_path)
    ws = Path(workspace).resolve()
    if replay_input_path:
        minimized_path = Path(replay_input_path).resolve()
        if not minimized_path.is_relative_to(ws):
            raise ValueError(
                "minimized replay input must stay within the discovery workspace"
            )
        replay_input_path = str(minimized_path)

    # -- harness identity comes from the crash manifest, not active harness ----
    harness_dir = Path(identity.harness_dir) if identity.harness_dir else Path("")
    if not harness_dir.is_absolute():
        harness_dir = (ws / harness_dir).resolve()
    harness_files: list[str] = []
    harness_version = identity.harness_version
    if harness_dir.is_dir():
        for hf in sorted(harness_dir.iterdir()):
            if hf.is_file():
                harness_files.append(str(hf))
    elif identity.harness_dir:
        # The manifest names a snapshot that is gone: record it, but leave the
        # hashes empty so the verifier fails closed (never fabricate a digest).
        logger.warning(
            "crash manifest names harness dir %s that no longer exists", harness_dir,
        )

    # -- input path comes from the manifest's sealed relative path -------------
    input_rel = identity.input_relpath or identity.input_name
    input_path = (ws / input_rel).resolve() if input_rel else None

    job = build_replay_job(
        discovery_run_id=discovery_run_id or identity.run_id,
        task_id=task_id,
        vulnerability_id=vulnerability_id,
        target_id=target_id,
        vuln_sources=vuln_sources,
        fixed_sources=fixed_sources,
        fixed_commit=fixed_commit,
        input_path=str(input_path) if input_path else "",
        expected_signature=expected_signature,
        expected_location=expected_location,
        expected_access=expected_access,
        discovery_log_path=identity.log_relpath,
        harness_version=harness_version,
        harness_dir=str(harness_dir) if harness_dir else "",
        harness_files=harness_files,
        build_id=identity.build_id,
        build_binary_sha256=identity.binary_sha256,
        build_harness_sha256=identity.harness_sha256,
        build_log_sha256=identity.build_log_sha256,
        build_command=identity.build_command,
        source_snapshot_id=identity.source_snapshot_id,
        from_crash_manifest=True,
        legal_samples=legal_samples,
        behavior_oracles=behavior_oracles,
        replay_input_path=replay_input_path,
        replay_input_sha256=replay_input_sha256,
        replay_input_evidence_id=replay_input_evidence_id,
        replay_input_source_sha256=replay_input_source_sha256,
    )
    # Do not promote hashes measured now into discovery-time identity. The
    # manifest is authoritative: an absent value stays absent so ProjectReplay
    # can return an incomplete-identity result, and a drifted input/source is
    # rejected against the original digest before any build or execution.
    recorded_sources = {
        str(Path(path).resolve()): digest
        for path, digest in identity.source_files_sha256.items()
    }
    job = replace(
        job,
        input_sha256=identity.input_sha256,
        # The builder may inspect the current snapshot to prepare the job, but
        # only the crash manifest's per-file hashes establish discovery-time
        # identity. Missing legacy material remains missing and fails closed.
        harness_files_sha256=dict(identity.harness_files_sha256),
        vuln_sources_sha256={
            source: recorded_sources.get(str(Path(source).resolve()), "")
            for source in job.vuln_sources
        },
    )
    # Stage C: the caller's build_flags override the default.  This assignment
    # USED to sit AFTER the early ``return build_replay_job(...)`` above, so it
    # was dead code and the caller's flags never took effect.  Apply it BEFORE
    # returning.
    if build_flags:
        job = replace(job, build_flags=build_flags)
    return job
