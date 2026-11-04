"""F03.3: ``-use_value_profile`` gate and value-profile-only crash quarantine.

The flag is only emitted when all three conditions hold: the user enabled it
(default off), the target's libFuzzer probe did not reject the flag, and the
campaign corpus replay baseline is on disk (F04.4). Anything else keeps the
argv without the flag.

A crash that only reproduces *with* the flag is not evidence about the
unmodified target: it is quarantined (``value_profile_only_repro=true``) and
never enters the formal crash list or the verification handoff.
"""

from __future__ import annotations

from dataclasses import dataclass

VALUE_PROFILE_FLAG = "-use_value_profile=1"

#: libFuzzer's fatal spelling for an unknown flag.
PROBE_REJECTED_MARKER = "unrecognized"

GATE_DISABLED = "value_profile_disabled"
GATE_PROBE_REJECTED = "value_profile_probe_rejected"
GATE_BASELINE_MISSING = "value_profile_replay_baseline_missing"


@dataclass(frozen=True, slots=True)
class ValueProfileGate:
    """The three opening conditions, evaluated together."""

    enabled: bool
    probe_passed: bool
    replay_baseline_ready: bool

    @property
    def active(self) -> bool:
        return self.enabled and self.probe_passed and self.replay_baseline_ready

    @property
    def reason(self) -> str:
        if self.active:
            return ""
        if not self.enabled:
            return GATE_DISABLED
        if not self.probe_passed:
            return GATE_PROBE_REJECTED
        return GATE_BASELINE_MISSING

    def flags(self) -> tuple[str, ...]:
        return (VALUE_PROFILE_FLAG,) if self.active else ()


def value_profile_gate(
    *, enabled: bool, probe_output: str = "",
    replay_baseline_ready: bool = False,
) -> ValueProfileGate:
    """Evaluate the gate from recorded facts; an unrun probe is not a pass."""
    text = probe_output or ""
    return ValueProfileGate(
        enabled=enabled is True,
        probe_passed=bool(text) and PROBE_REJECTED_MARKER not in text,
        replay_baseline_ready=replay_baseline_ready is True,
    )
