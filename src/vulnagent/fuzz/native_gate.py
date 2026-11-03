"""Discovery-side gate: harness validity, smoke classification, crash attribution.

Native crashes are only promotable when the harness passes the static
``type_origin`` gate, the bootstrap smoke run really executed the input, and
the crash attributes to the target rather than the harness. ``type_origin =
confused`` never produces a candidate, and a fixed run can never assert that a
vulnerability is repaired.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from vulnagent.automation.harness_validity import (
    HARNESS_INVALID,
    HARNESS_VALID,
    HARNESS_VALIDITY_UNKNOWN,
    INPUT_REACH_REACHED,
    INPUT_REACH_UNDETERMINED,
    SMOKE_CRASH_ON_SEED,
    SMOKE_OK,
    TYPE_ORIGIN_CONFUSED,
    HarnessValidity,
    attribute_crash,
    classify_smoke,
    static_harness_validity,
)

from .native_spec import NativeCampaignSpec, SourceSnapshot


@dataclass(frozen=True, slots=True)
class NativeGateDecision:
    validity: HarnessValidity
    smoke: str
    attribution: str
    candidates_allowed: bool
    verdict: str
    reasons: tuple[str, ...]

    def to_metadata(self) -> dict[str, object]:
        state = (
            HARNESS_VALID
            if self.validity.build_valid
            and not self.validity.harness_invalid
            and self.validity.input_reach == INPUT_REACH_REACHED
            and self.validity.type_origin != TYPE_ORIGIN_CONFUSED
            else HARNESS_INVALID
            if self.validity.harness_invalid
            else HARNESS_VALIDITY_UNKNOWN
        )
        return {
            "validity": state,
            "validity_source": "static_gate",
            "type_origin": self.validity.type_origin,
            "build_valid": self.validity.build_valid,
            "preconditions_ok": self.validity.preconditions_ok,
            "input_reached_entry": self.validity.input_reached_entry,
            "input_reach_state": self.validity.input_reach,
            "reasons": list(self.validity.reasons),
            "smoke": self.smoke,
            "attribution": self.attribution,
            "candidates_allowed": self.candidates_allowed,
            "verdict": self.verdict,
            "gate_reasons": list(self.reasons),
        }


def evaluate_native_campaign(
    spec: NativeCampaignSpec,
    snapshot: SourceSnapshot,
    *,
    smoke_log: str = "",
    smoke_exit_code: int | None = None,
    executed_units: int = 0,
    crash_log: str = "",
    fixed: bool = False,
    replay_identity: dict[str, str] | None = None,
) -> NativeGateDecision:
    """Apply the W1/AUD-01 gates to one native campaign result."""

    harness_text = _harness_text(spec, snapshot)
    known_entries = frozenset(item.name for item in spec.harness.entry_functions)
    non_void_entries = frozenset(
        item.name for item in spec.harness.entry_functions if not item.returns_void
    )
    signatures = {
        item.name: item.signature for item in spec.harness.entry_functions
    }
    validity = static_harness_validity(
        harness_text,
        known_entries=known_entries,
        non_void_entries=non_void_entries,
        entry_signatures=signatures,
    )
    smoke = classify_smoke(
        smoke_log, executed_units=executed_units, exit_code=smoke_exit_code
    )
    attribution = (
        attribute_crash(crash_log=crash_log, validity=validity, smoke=smoke)
        if crash_log
        else "no_crash"
    )

    reasons: list[str] = []
    if validity.type_origin == TYPE_ORIGIN_CONFUSED:
        reasons.append("type_origin_confused")
    if validity.harness_invalid:
        reasons.append("harness_invalid")
    if validity.input_reach == INPUT_REACH_UNDETERMINED:
        # Not proven reached is NOT proven invalid; it still blocks promotion.
        reasons.append("input_reach_undetermined")
    if smoke == SMOKE_CRASH_ON_SEED:
        reasons.append("smoke_crash_on_seed")
    elif smoke != SMOKE_OK:
        reasons.append("smoke_not_proven")
    if attribution not in {"target_fault", "no_crash"}:
        reasons.append(f"crash_attributed_{attribution}")
    if fixed:
        reasons.append("fixed_run_does_not_claim_repair")
    if replay_identity is None or not _complete_identity(replay_identity):
        reasons.append("replay_identity_incomplete")

    blocked = (
        validity.type_origin == TYPE_ORIGIN_CONFUSED
        or validity.harness_invalid
        or validity.input_reach != INPUT_REACH_REACHED
        or smoke != SMOKE_OK
        or attribution != "target_fault"
        or fixed
        or replay_identity is None
        or not _complete_identity(replay_identity)
    )
    if validity.type_origin == TYPE_ORIGIN_CONFUSED:
        verdict = "type_origin_confused"
    elif validity.harness_invalid:
        verdict = "harness_invalid"
    elif validity.input_reach != INPUT_REACH_REACHED:
        verdict = "input_reach_undetermined"
    elif smoke == SMOKE_CRASH_ON_SEED:
        verdict = "smoke_crash_on_seed"
    elif smoke != SMOKE_OK:
        verdict = "smoke_unknown"
    elif fixed:
        verdict = (
            "fixed_still_crashes"
            if attribution == "target_fault"
            else "fixed_no_observed_crash"
        )
    elif attribution == "no_crash":
        # A campaign that observed nothing is not an invalid harness; report
        # the absence of a crash instead of mislabelling the gate.
        verdict = "no_crash"
    elif attribution != "target_fault":
        verdict = "harness_invalid"
    elif replay_identity is None or not _complete_identity(replay_identity):
        verdict = "replay_identity_incomplete"
    else:
        verdict = "candidate"

    return NativeGateDecision(
        validity=validity,
        smoke=smoke,
        attribution=attribution,
        candidates_allowed=not blocked,
        verdict=verdict,
        reasons=tuple(reasons),
    )


def _harness_text(spec: NativeCampaignSpec, snapshot: SourceSnapshot) -> str:
    relative = spec.harness.entry.relative_to(spec.harness.directory)
    path = Path(snapshot.harness_dir) / relative
    return path.read_text(encoding="utf-8", errors="replace")


def _complete_identity(identity: dict[str, str]) -> bool:
    required = ("input_sha256", "run_id", "binary_sha256")
    return all(
        isinstance(identity.get(key), str) and identity[key].strip()
        for key in required
    )
