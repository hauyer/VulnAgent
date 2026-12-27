"""Evidence-bound autonomous selection among pre-authorized fuzz directions.

The module contains only the small policy/command pieces used by the existing
Discovery task. It does not start a second campaign or make vulnerability
verdicts. Pilot crashes remain observations and flow into the selected corpus
so the regular episode and independent verification paths can consume them.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import asdict, dataclass
from typing import Callable, Iterable

__all__ = [
    "DIRECTIONS",
    "DirectionProbeObservation",
    "DirectionSelection",
    "build_direction_probe_command",
    "parse_direction_probe",
    "select_direction",
]

DIRECTIONS = ("rar5", "7z", "xz")


@dataclass(frozen=True, slots=True)
class DirectionProbeObservation:
    """Measured pilot result for one direction; missing metrics stay unknown."""

    format: str
    seed_count: int
    status: str
    executed_units: int | None = None
    coverage_edges: int | None = None
    coverage_features: int | None = None
    crash_count: int = 0
    elapsed_seconds: float | None = None
    exit_code: int | None = None
    error: str = ""
    coverage_edges_gain: int | None = None
    coverage_features_gain: int | None = None
    fuzzer_elapsed_seconds: float | None = None
    coverage_features_gain_per_second: float | None = None
    executed_units_per_second: float | None = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class DirectionSelection:
    """Auditable direction choice returned to the formal Discovery path."""

    selected_format: str | None
    source: str
    rationale: str
    eligible_formats: tuple[str, ...]
    model_error: str = ""

    def to_dict(self, observations: Iterable[DirectionProbeObservation] = ()) -> dict[str, object]:
        return {
            "schema": "autonomous-direction-selection/1",
            "selected_format": self.selected_format,
            "selection_source": self.source,
            "rationale": self.rationale,
            "eligible_formats": list(self.eligible_formats),
            "model_error": self.model_error,
            "probe_budget": {"max_total_time_seconds_per_format": 12, "max_runs_per_format": 256},
            "observations": [item.to_dict() for item in observations],
            "verdict_boundary": "pilot signals prioritize research only; they do not confirm or reject a vulnerability",
        }


def build_direction_probe_command(
    binary_name: str,
    fmt: str,
    *,
    runs: int = 256,
    max_total_time_seconds: int = 12,
    max_len: int = 1_048_576,
) -> str:
    """Build a bounded, per-format pilot command under the run workspace."""
    if not re.fullmatch(r"[A-Za-z0-9_.+-]+", binary_name):
        raise ValueError("binary_name must be a simple executable filename")
    if fmt not in DIRECTIONS:
        raise ValueError(f"unsupported direction: {fmt}")
    for value, label in ((runs, "runs"), (max_total_time_seconds, "max_total_time_seconds"), (max_len, "max_len")):
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"{label} must be a positive integer")
    root = f"/workspace/direction_probe/{fmt}"
    binary = shlex.quote(f"/workspace/build/{binary_name}")
    return (
        f"mkdir -p {root}/working {root}/crashes; "
        f"test -x {binary} || {{ echo direction_probe_error=missing_binary >&2; exit 127; }}; "
        f"test -n \"$(find /workspace/seed_corpus/by_format/{fmt} -type f -print -quit 2>/dev/null)\" "
        f"|| {{ echo direction_probe_error=empty_seed_set >&2; exit 3; }}; "
        f"{binary} {root}/working/ /workspace/seed_corpus/by_format/{fmt}/ "
        f"-runs={runs} -max_total_time={max_total_time_seconds} "
        f"-max_len={max_len} -print_final_stats=1 -jobs=1 -workers=1 "
        f"-artifact_prefix={root}/crashes/ > {root}/probe.log 2>&1; "
        "rc=$?; echo direction_probe_exit=$rc; "
        "if [ $rc -eq 0 ] || [ $rc -eq 1 ] || [ $rc -eq 77 ]; then exit 0; fi; exit $rc"
    )


def parse_direction_probe(
    fmt: str,
    *,
    seed_count: int,
    log: str,
    exit_code: int | None,
    crash_count: int = 0,
    elapsed_seconds: float | None = None,
    error: str = "",
) -> DirectionProbeObservation:
    """Extract only explicit libFuzzer/sanitizer observations from a pilot."""
    executed = _last_int(log, r"number_of_executed_units:\s*(\d+)")
    edge_values = [int(v) for v in re.findall(r"\bcov:\s*(\d+)", log)]
    feature_values = [int(v) for v in re.findall(r"\bft:\s*(\d+)", log)]
    edge_gain = max(0, max(edge_values) - edge_values[0]) if len(edge_values) >= 2 else None
    feature_gain = (
        max(0, max(feature_values) - feature_values[0])
        if len(feature_values) >= 2 else None
    )
    fuzzer_elapsed = _last_float(log, r"\btime:\s*(\d+(?:\.\d+)?)s?")
    sanitizer_signal = bool(re.search(
        r"ERROR: AddressSanitizer|runtime error:|UndefinedBehaviorSanitizer",
        log, flags=re.IGNORECASE,
    ))
    observed_crashes = max(max(0, crash_count), 1 if sanitizer_signal else 0)
    if observed_crashes:
        status = "crash_signal"
    elif error or exit_code not in (0, None):
        status = "unavailable"
    elif executed is None and not edge_values and not feature_values:
        status = "unavailable"
    else:
        status = "completed"
    elapsed = max(0.0, float(elapsed_seconds)) if elapsed_seconds is not None else None
    rate_seconds = fuzzer_elapsed if fuzzer_elapsed is not None else elapsed
    features_per_second = (
        feature_gain / rate_seconds
        if feature_gain is not None and rate_seconds is not None and rate_seconds > 0
        else None
    )
    units_per_second = (
        executed / rate_seconds
        if executed is not None and rate_seconds is not None and rate_seconds > 0
        else None
    )
    return DirectionProbeObservation(
        format=fmt,
        seed_count=max(0, int(seed_count)),
        status=status,
        executed_units=executed,
        coverage_edges=max(edge_values) if edge_values else None,
        coverage_features=max(feature_values) if feature_values else None,
        crash_count=observed_crashes,
        elapsed_seconds=elapsed,
        exit_code=exit_code,
        error=error[:500],
        coverage_edges_gain=edge_gain,
        coverage_features_gain=feature_gain,
        fuzzer_elapsed_seconds=fuzzer_elapsed,
        coverage_features_gain_per_second=features_per_second,
        executed_units_per_second=units_per_second,
    )


def select_direction(
    observations: Iterable[DirectionProbeObservation],
    *,
    model_generate: Callable[[str], str] | None = None,
    preferred_order: Iterable[str] = DIRECTIONS,
) -> DirectionSelection:
    """Ask the configured model to rank observed directions, with a safe fallback.

    Model output can select only a direction backed by a completed pilot. If a
    pilot observed a sanitizer crash, the eligible model choices are restricted
    to crash-bearing directions so the signal cannot be deprioritized.
    """
    results = tuple(observations)
    eligible = tuple(
        row for row in results
        if row.format in DIRECTIONS and row.seed_count > 0
        and row.status in {"completed", "crash_signal"}
    )
    crash_rows = tuple(row for row in eligible if row.crash_count > 0)
    choices = crash_rows or eligible
    formats = tuple(row.format for row in choices)
    preferred = tuple(item for item in preferred_order if item in DIRECTIONS)
    if not choices:
        return DirectionSelection(None, "unavailable", "No direction produced usable pilot evidence.", ())

    model_error = ""
    if model_generate is not None and len(choices) > 1:
        prompt = (
            "Select the next defensive archive-parser fuzzing direction from the measured data. "
            "Allowed values are exactly the formats present in eligible_formats. Prefer an "
            "observed sanitizer crash signal first; otherwise prioritize measured coverage-"
            "feature gain per second and gain. Use absolute coverage when gain is unavailable, "
            "then consider execution throughput and seed availability. Do not infer a "
            "vulnerability or invent "
            "unmeasured facts. Return one JSON object only: "
            '{"selected_format":"...","rationale":"brief evidence-based summary"}.\n'
            + json.dumps({
                "eligible_formats": list(formats),
                "observations": [row.to_dict() for row in choices],
                "pre_execution_order": list(preferred),
                "pre_execution_order_role": (
                    "weak tie-break context only; measured crashes and pilot coverage "
                    "signals take precedence"
                ),
            }, ensure_ascii=False, sort_keys=True)
        )
        try:
            raw = model_generate(prompt)
            parsed = _parse_model_json(raw)
            selected = parsed.get("selected_format")
            rationale = parsed.get("rationale")
            if selected in formats and isinstance(rationale, str) and rationale.strip():
                return DirectionSelection(
                    str(selected), "configured_model", rationale.strip()[:300], formats,
                )
            model_error = "model output did not match the eligible structured schema"
        except Exception as exc:  # the research campaign degrades to a deterministic policy
            model_error = f"model selection failed: {type(exc).__name__}"

    order_index = {direction: index for index, direction in enumerate(preferred)}
    selected_row = max(
        choices,
        key=lambda row: (*_fallback_score(row), -order_index.get(row.format, len(preferred))),
    )
    why = _fallback_rationale(selected_row)
    if model_error:
        why = f"Deterministic fallback after {model_error}; {why}"
    return DirectionSelection(
        selected_row.format,
        "deterministic_fallback",
        why,
        formats,
        model_error,
    )


def _last_int(text: str, pattern: str) -> int | None:
    matches = re.findall(pattern, text or "")
    if not matches:
        return None
    try:
        return int(matches[-1])
    except (TypeError, ValueError):
        return None


def _last_float(text: str, pattern: str) -> float | None:
    matches = re.findall(pattern, text or "")
    if not matches:
        return None
    try:
        value = float(matches[-1])
    except (TypeError, ValueError):
        return None
    return value if value >= 0 else None


def _parse_model_json(raw: str) -> dict[str, object]:
    text = str(raw or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.IGNORECASE)
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{[\s\S]*\}", text)
        if match is None:
            raise ValueError("model returned no JSON object")
        payload = json.loads(match.group(0))
    if not isinstance(payload, dict):
        raise ValueError("model selection must be a JSON object")
    return payload


def _fallback_score(
    row: DirectionProbeObservation,
) -> tuple[int, float, int, int, float, int, int]:
    return (
        1 if row.crash_count > 0 else 0,
        (row.coverage_features_gain_per_second
         if row.coverage_features_gain_per_second is not None else -1.0),
        row.coverage_features_gain if row.coverage_features_gain is not None else -1,
        row.coverage_features if row.coverage_features is not None else -1,
        row.executed_units_per_second if row.executed_units_per_second is not None else -1.0,
        row.executed_units if row.executed_units is not None else -1,
        row.seed_count,
    )


def _fallback_rationale(row: DirectionProbeObservation) -> str:
    return (
        f"{row.format} ranked highest by observed pilot signals: "
        f"crash_signals={row.crash_count}, coverage_feature_gain={row.coverage_features_gain}, "
        f"coverage_feature_gain_per_second={row.coverage_features_gain_per_second}, "
        f"coverage_features={row.coverage_features}, "
        f"executed_units_per_second={row.executed_units_per_second}, "
        f"executed_units={row.executed_units}, seeds={row.seed_count}."
    )
