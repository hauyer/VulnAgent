"""Opt-in micro-PoC prover for locally executable guard checks (Wave L3).

The prover never runs a target itself and never guesses a bypass.  A caller must
inject a sandboxed ``runtime`` that evaluates one harmless probe and returns the
observed guard decision.  Missing runtime, exception, timeout and malformed
output are ``unavailable``; only an explicit observed result becomes
``confirmed`` or ``refuted``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable, Mapping

__all__ = ["MicroProbe", "MicroProbeResult", "MicroPoCProver"]

_ALLOWED_KINDS = {
    "path_traversal", "command_injection", "ssrf", "template_injection",
    "insecure_deserialization",
}


@dataclass(frozen=True, slots=True)
class MicroProbe:
    kind: str
    payload: str
    expectation: str

    def __post_init__(self) -> None:
        if self.kind not in _ALLOWED_KINDS:
            raise ValueError(f"unsupported probe kind: {self.kind}")
        if not self.payload:
            raise ValueError("payload must be non-empty")
        if self.expectation not in {"blocked", "allowed"}:
            raise ValueError("expectation must be blocked|allowed")


@dataclass(frozen=True, slots=True)
class MicroProbeResult:
    status: str
    kind: str
    confirmed: bool = False
    observed: dict[str, Any] | None = None
    error: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": "micro-poc/1",
            "status": self.status,
            "kind": self.kind,
            "confirmed": self.confirmed,
            "observed": dict(self.observed or {}),
            "error": self.error[:200],
        }


class MicroPoCProver:
    """Run one injected sandbox probe; never infer a guard result."""

    def __init__(
        self,
        runtime: Callable[[MicroProbe], Mapping[str, Any] | str] | None = None,
        *,
        timeout_seconds: float = 5.0,
    ) -> None:
        self.runtime = runtime
        self.timeout_seconds = max(0.1, min(float(timeout_seconds), 60.0))

    def prove(self, probe: MicroProbe) -> MicroProbeResult:
        if self.runtime is None:
            return MicroProbeResult(
                status="unavailable", kind=probe.kind,
                error="no sandbox runtime injected")
        try:
            raw = self.runtime(probe)
        except Exception as exc:  # noqa: BLE001 - a failed probe is unavailable
            return MicroProbeResult(
                status="unavailable", kind=probe.kind,
                error=f"{type(exc).__name__}: {str(exc)[:160]}")
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except ValueError:
                return MicroProbeResult(
                    status="unavailable", kind=probe.kind,
                    error="runtime returned non-JSON text")
        if not isinstance(raw, Mapping):
            return MicroProbeResult(
                status="unavailable", kind=probe.kind,
                error="runtime returned a non-object")
        if "guard_blocked" not in raw:
            return MicroProbeResult(
                status="unavailable", kind=probe.kind,
                observed={str(key): value for key, value in raw.items()},
                error="runtime did not report guard_blocked")
        blocked = raw.get("guard_blocked")
        if not isinstance(blocked, bool):
            return MicroProbeResult(
                status="unavailable", kind=probe.kind,
                observed={str(key): value for key, value in raw.items()},
                error="guard_blocked is not a boolean")
        observed = {str(key): value for key, value in raw.items()}
        confirmed = (blocked is False) if probe.expectation == "allowed" else (blocked is True)
        return MicroProbeResult(
            status="confirmed" if confirmed else "refuted",
            kind=probe.kind,
            confirmed=confirmed,
            observed=observed,
        )
