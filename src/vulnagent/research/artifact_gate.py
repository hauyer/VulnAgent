"""Artifact gate: LLM-produced harness / seed artifacts are accepted into the
corpus ONLY after execution-side evidence proves they actually work.

Pure decision functions, no I/O. The whole point of this gate is that a
plausible-looking harness or seed from the model is NOT good enough:

  * a harness must build (build log carries an explicit ``BUILD_OK`` marker);
  * a new seed must measurably grow coverage (libFuzzer ``ft`` edge count);
  * either side failing -> rejected, with an honest reason.

Failure honesty rules baked in here:

  * a build that cannot be measured (no ``BUILD_OK``, nonzero exit) is rejected
    with the tail of the real log, never silently waved through;
  * a coverage number that could not be measured (``None``) is rejected with
    ``"coverage_unavailable"`` -- it is NEVER treated as coverage 0, and a
    baseline that could not be measured can never be "beaten".
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["ArtifactGateResult", "gate_harness_build", "gate_seed_value", "gate_combined"]

_LOG_TAIL = 500


@dataclass(frozen=True, slots=True)
class ArtifactGateResult:
    """Outcome of one gate decision.

    Attributes:
        accepted: whether the artifact passes this gate.
        reason: short machine-readable label, e.g. ``"build_ok"``,
            ``"build_failed"``, ``"coverage_grew"``, ``"coverage_unavailable"``.
        detail: arbitrary evidence carried alongside the decision (log tail,
            ft numbers, delta, ...). Never a replacement for real evidence.
    """

    accepted: bool
    reason: str
    detail: dict


def gate_harness_build(*, build_returncode: int, build_log: str) -> ArtifactGateResult:
    """Accept a harness only when it built cleanly AND stamped ``BUILD_OK``.

    Args:
        build_returncode: exit code of the in-container build step.
        build_log: full build log. The explicit ``BUILD_OK`` marker (emitted
            by the harness build script) is required on top of a zero exit: a
            build that exits 0 without the marker is treated as not verified.

    Returns:
        accepted iff ``build_returncode == 0`` and ``"BUILD_OK" in build_log``;
        otherwise rejected with the last 500 chars of the log as evidence.
    """
    if build_returncode == 0 and "BUILD_OK" in build_log:
        return ArtifactGateResult(
            accepted=True,
            reason="build_ok",
            detail={"build_returncode": build_returncode, "log_tail": build_log[-_LOG_TAIL:]},
        )
    return ArtifactGateResult(
        accepted=False,
        reason="build_failed",
        detail={
            "build_returncode": build_returncode,
            "log_tail": build_log[-_LOG_TAIL:] if build_log else "",
        },
    )


def gate_seed_value(
    *,
    baseline_ft: int | None,
    probe_ft: int | None,
    min_delta: int = 1,
) -> ArtifactGateResult:
    """Accept a new seed only when it measurably grows coverage.

    Args:
        baseline_ft: libFuzzer ``ft`` (edge/feature) count before the seed, or
            ``None`` when coverage could not be measured.
        probe_ft: libFuzzer ``ft`` count after feeding the seed, or ``None``
            when coverage could not be measured.
        min_delta: minimum required ``probe_ft - baseline_ft``.

    Returns:
        accepted iff both counts are real integers and ``probe_ft - baseline_ft
        >= min_delta``. Any ``None`` measurement is rejected with
        ``"coverage_unavailable"`` -- never converted to 0, never compared.
    """
    if min_delta < 0:
        raise ValueError("min_delta must be non-negative")
    if baseline_ft is None or probe_ft is None:
        # Honest degradation: we could not measure coverage, so we CANNOT claim
        # the seed helped. Treating None as 0 would fabricate coverage growth.
        return ArtifactGateResult(
            accepted=False,
            reason="coverage_unavailable",
            detail={"baseline_ft": baseline_ft, "probe_ft": probe_ft},
        )
    delta = probe_ft - baseline_ft
    if delta >= min_delta:
        return ArtifactGateResult(
            accepted=True,
            reason="coverage_grew",
            detail={"baseline_ft": baseline_ft, "probe_ft": probe_ft, "delta": delta},
        )
    return ArtifactGateResult(
        accepted=False,
        reason="coverage_flat",
        detail={"baseline_ft": baseline_ft, "probe_ft": probe_ft, "delta": delta},
    )


def gate_combined(
    *,
    build: ArtifactGateResult,
    seed: ArtifactGateResult | None,
) -> ArtifactGateResult:
    """Combine the build gate and the seed-value gate.

    The build gate is mandatory: a harness that does not build can never run a
    seed. When a seed result is supplied it is AND-ed on top; ``None`` means no
    seed was evaluated (e.g. harness-only artifact) and does not by itself
    reject the artifact.

    Returns:
        accepted iff ``build.accepted`` and (``seed`` is None or ``seed.accepted``).
        The reason/detail of the first failing gate is preserved verbatim so the
        report can point at the real blocker.
    """
    if not build.accepted:
        return build
    if seed is not None and not seed.accepted:
        return seed
    detail = {"build": build.reason}
    if seed is not None:
        detail["seed"] = seed.reason
    return ArtifactGateResult(accepted=True, reason="accepted", detail=detail)
