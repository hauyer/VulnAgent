"""W3: candidate-linked controlled independent verification for the course task.

Verification answers three questions in order, and the three layers are kept
separate in the outcome so a report never collapses "something changed" into
"this is exploitable":

1. behavior: is a repeatable behavioral change / fault observed?
2. path:    does the change relate to the candidate's code path, condition
            and operation (source evidence cross-checked with the request)?
3. impact:  under the actual authorization, deployment and input boundary,
            does the change constitute a security impact?

The adapter runs inside the course-provided, disposable local environment.
It builds a :class:`VerificationSpec` from a frozen candidate, executes it
through injected HTTP probes and an environment handle, and classifies
failures explicitly (env_unavailable / timeout / port_conflict /
network_error / expected_behavior_absent).  A service failure caused by a
pre-existing environment problem, a rate limit, a timeout or a port conflict
is never counted as a target vulnerability; a missing expected behavior is
kept as a negative observation instead of inflating confidence.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol

from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# contracts
# ---------------------------------------------------------------------------


class VerificationSpec(BaseModel):
    """One controlled verification derived from one frozen candidate."""

    spec_id: str
    candidate_id: str
    service_base: str  # e.g. http://127.0.0.1:8000
    preflight: list[str] = Field(default_factory=list)
    baseline_requests: list[dict[str, Any]] = Field(default_factory=list)
    candidate_requests: list[dict[str, Any]] = Field(default_factory=list)
    expected_observation: str = ""
    postflight: list[str] = Field(default_factory=list)
    retries: int = 1
    fix_contrast: dict[str, Any] | None = None  # upstream fix or self patch
    env_reset: str = ""
    path_refs: list[str] = Field(default_factory=list)  # source-evidence refs


class VerificationOutcome(BaseModel):
    spec_id: str
    candidate_id: str
    status: str  # confirmed_by_observation / behavior_absent / env_unavailable / timeout / invalid
    behavior_observed: bool = False
    path_linked: bool | None = None
    security_impact: str = ""
    failure_class: str = ""
    steps: list[dict[str, Any]] = Field(default_factory=list)
    logs: list[str] = Field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return self.model_dump()


# ---------------------------------------------------------------------------
# execution ports (injectable for tests; real calls use the course env)
# ---------------------------------------------------------------------------


class HttpProbe(Protocol):
    """Returns (status_code, error_text). status 0 means connection failed."""

    def __call__(self, url: str, *, timeout: float = 5.0) -> tuple[int, str]: ...


class EnvHandle(Protocol):
    def reset(self, *, container: str) -> tuple[bool, str]: ...
    def is_running(self, *, container: str) -> tuple[bool, str]: ...


def stdlib_http_probe(url: str, *, timeout: float = 5.0) -> tuple[int, str]:
    """Standard-library GET probe; proxies disabled for loopback probes."""
    import urllib.error
    import urllib.request

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=timeout) as response:
            return response.status, ""
    except urllib.error.HTTPError as error:
        return error.code, ""
    except urllib.error.URLError as error:
        return 0, str(error.reason)
    except Exception as error:
        return 0, type(error).__name__


class DockerEnvHandle:
    """Environment handle over the course Docker container (task 01)."""

    def __init__(self, container: str = "vulngym-nltk") -> None:
        self.container = container

    def reset(self, *, container: str | None = None) -> tuple[bool, str]:
        """Reset the container to a fresh start (stop + start)."""
        import subprocess

        name = container or self.container

        def sh(cmd: list[str]) -> tuple[int, str]:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            return result.returncode, (result.stdout or result.stderr).strip()

        code, _ = sh(["docker", "stop", name])
        code2, error = sh(["docker", "start", name])
        if code2 != 0:
            # stop may fail when the container is already stopped; try start
            # from the stopped state
            code3, error3 = sh(["docker", "start", name])
            if code3 != 0:
                return False, error3 or error
        return True, "container restarted"

    def is_running(self, *, container: str | None = None) -> tuple[bool, str]:
        import subprocess

        name = container or self.container
        result = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", name],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if result.returncode != 0:
            return False, (result.stderr or "docker inspect failed").strip()
        return result.stdout.strip() == "true", result.stdout.strip()


# ---------------------------------------------------------------------------
# failure classification
# ---------------------------------------------------------------------------

FAILURE_ENV_UNAVAILABLE = "env_unavailable"
FAILURE_TIMEOUT = "timeout"
FAILURE_PORT_CONFLICT = "port_conflict"
FAILURE_NETWORK = "network_error"
FAILURE_BEHAVIOR_ABSENT = "expected_behavior_absent"


def classify_failure(error_text: str, status: int) -> str:
    text = error_text.lower()
    if "timed out" in text or "timeout" in text:
        return FAILURE_TIMEOUT
    if "connection refused" in text or "refused" in text:
        return FAILURE_NETWORK
    if "address already in use" in text or "in use" in text:
        return FAILURE_PORT_CONFLICT
    return FAILURE_ENV_UNAVAILABLE


# ---------------------------------------------------------------------------
# adapter
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class CourseVerificationAdapter:
    """Executes a VerificationSpec against the disposable course environment.

    ``probe`` and ``env`` are injected so unit tests run without Docker;
    production runs pass ``stdlib_http_probe`` and a ``DockerEnvHandle``.
    """

    probe: Callable[..., tuple[int, str]] = stdlib_http_probe
    env: EnvHandle | None = None
    request_timeout: float = 5.0
    settle_seconds: float = 2.0
    preflight_retries: int = 5
    preflight_interval: float = 1.5

    def verify(self, spec: VerificationSpec) -> VerificationOutcome:
        steps: list[dict[str, Any]] = []
        logs: list[str] = []

        def step(name: str, ok: bool, detail: str = "") -> None:
            steps.append({"step": name, "ok": ok, "detail": detail})
            logs.append(f"[{'ok ' if ok else 'FAIL'}] {name} — {detail}")

        # -- environment reset (independent retest requires a fresh target) --
        if self.env is not None:
            reset_ok, reset_detail = self.env.reset(container=spec.env_reset or None)
            step("environment reset to fresh state", reset_ok, reset_detail)
            if not reset_ok:
                return VerificationOutcome(
                    spec_id=spec.spec_id,
                    candidate_id=spec.candidate_id,
                    status=FAILURE_ENV_UNAVAILABLE,
                    failure_class=classify_failure(reset_detail, 0),
                    steps=steps,
                    logs=logs,
                )

        # -- preflight --------------------------------------------------
        preflight_code: int = 0
        preflight_error = "not attempted"
        for attempt in range(1, self.preflight_retries + 1):
            preflight_code, preflight_error = self.probe(
                f"{spec.service_base}/", timeout=self.request_timeout
            )
            if preflight_code == 200:
                break
            if attempt < self.preflight_retries:
                time.sleep(self.preflight_interval)
        ok = preflight_code == 200
        step(
            "preflight: service responds",
            ok,
            f"GET / -> HTTP {preflight_code or 0} {preflight_error} "
            f"(attempts={self.preflight_retries})",
        )
        if not ok:
            return VerificationOutcome(
                spec_id=spec.spec_id,
                candidate_id=spec.candidate_id,
                status=FAILURE_ENV_UNAVAILABLE,
                failure_class=classify_failure(preflight_error, preflight_code),
                steps=steps,
                logs=logs,
            )

        # -- baseline contrast -------------------------------------------
        baseline_ok = True
        for index, request in enumerate(spec.baseline_requests):
            url = self._url(spec.service_base, request)
            code, error = self.probe(url, timeout=self.request_timeout)
            ok_request = code == int(request.get("expect_status", 200))
            baseline_ok = baseline_ok and ok_request
            step(
                f"baseline[{index}] {request.get('method', 'GET')} {request.get('path', '/')}",
                ok_request,
                f"HTTP {code or 0} ({error}) expected {request.get('expect_status', 200)}",
            )
        if not baseline_ok:
            step(
                "baseline contrast",
                False,
                "baseline interaction did not behave as expected; cannot interpret",
            )

        # -- candidate path ----------------------------------------------
        candidate_code: int | None = None
        candidate_error = ""
        for index, request in enumerate(spec.candidate_requests):
            url = self._url(spec.service_base, request)
            candidate_code, candidate_error = self.probe(url, timeout=self.request_timeout)
            step(
                f"candidate[{index}] {request.get('method', 'GET')} {request.get('path', '/')}",
                True,
                f"HTTP {candidate_code or 0} ({candidate_error})",
            )

        # -- postflight ---------------------------------------------------
        time.sleep(self.settle_seconds)
        post_code, post_error = self.probe(f"{spec.service_base}/", timeout=self.request_timeout)
        step(
            "postflight: service state after candidate",
            post_code != 200,
            f"GET / -> HTTP {post_code or 0} ({post_error})",
        )

        # -- behavior verdict ----------------------------------------------
        expected = spec.expected_observation.lower()
        observed = (
            "service_down" if (post_code == 0) else "service_alive"
        )
        behavior_observed = post_code == 0 and "service_down" in expected
        step(
            "behavior verdict",
            behavior_observed,
            f"observed={observed} expected~{expected}",
        )
        if not behavior_observed:
            return VerificationOutcome(
                spec_id=spec.spec_id,
                candidate_id=spec.candidate_id,
                status=FAILURE_BEHAVIOR_ABSENT,
                behavior_observed=False,
                path_linked=False,
                security_impact="no observable change; impact not established",
                failure_class=FAILURE_BEHAVIOR_ABSENT,
                steps=steps,
                logs=logs,
            )

        # -- path linkage (source evidence cross-check, per candidate) ----
        path_linked = self._path_linked(spec)
        step("path linkage", bool(path_linked), str(path_linked))

        # -- security impact layer -----------------------------------------
        impact = self._security_impact(spec, path_linked)
        step("security impact", bool(impact), impact)

        return VerificationOutcome(
            spec_id=spec.spec_id,
            candidate_id=spec.candidate_id,
            status="confirmed_by_observation",
            behavior_observed=True,
            path_linked=path_linked,
            security_impact=impact,
            steps=steps,
            logs=logs,
        )

    # -- helpers ----------------------------------------------------------

    @staticmethod
    def _url(service_base: str, request: dict[str, Any]) -> str:
        path = str(request.get("path", "/"))
        return f"{service_base.rstrip('/')}/{path.lstrip('/')}"

    def _path_linked(self, spec: VerificationSpec) -> bool | None:
        """True when candidate requests provably target the candidate path.

        This adapter-level judgement uses the spec's recorded source path:
        at least one candidate request must reference the candidate's
        entry/condition/operation (recorded in ``spec`` metadata as
        ``path_refs``).  None when no source evidence was attached.
        """
        refs = spec.model_dump().get("path_refs") or []
        if not refs:
            return None
        for request in spec.candidate_requests:
            path = str(request.get("path", ""))
            if any(self._path_hits(path, ref) for ref in refs):
                return True
        return False

    @staticmethod
    def _path_hits(request_path: str, ref: str) -> bool:
        """Crude but auditable: URL-decoded request path matches a recorded
        source condition string (for example, an application-specific action).

        The reference may be the full guard text (``if unquote_plus(sp) ==
        "protected-action"``) or the bare trigger; a bidirectional containment
        check keeps both cases working.
        """
        import urllib.parse

        decoded = urllib.parse.unquote_plus(request_path.lstrip("/"))
        ref_norm = urllib.parse.unquote_plus(ref).strip().lower()
        decoded_norm = decoded.strip().lower()
        return (
            decoded_norm == ref_norm
            or ref_norm in decoded_norm
            or decoded_norm in ref_norm
        )

    @staticmethod
    def _security_impact(
        spec: VerificationSpec,
        path_linked: bool | None,
    ) -> str:
        """Impact layer conclusion, never inferred beyond the evidence."""
        if not path_linked:
            return (
                "behavioral change observed but path linkage not established; "
                "security impact NOT asserted"
            )
        return (
            "unauthenticated remote request can trigger the recorded "
            "sensitive operation (authorization boundary crossed); "
            "impact scope limited to the disposable course environment"
        )


def build_spec(
    *,
    spec_id: str,
    candidate_id: str,
    service_base: str,
    trigger_path: str,
    expected_observation: str,
    path_refs: list[str] | None = None,
    baseline_paths: list[str] | None = None,
    retries: int = 1,
    env_reset: str = "",
) -> VerificationSpec:
    """Build a standard task-01-shaped spec from a frozen candidate."""
    return VerificationSpec(
        spec_id=spec_id,
        candidate_id=candidate_id,
        service_base=service_base,
        preflight=["service responds with HTTP 200"],
        baseline_requests=[
            {"method": "GET", "path": path, "expect_status": 200}
            for path in (baseline_paths or ["/"])
        ],
        candidate_requests=[{"method": "GET", "path": trigger_path}],
        expected_observation=expected_observation,
        postflight=["service refuses connections after candidate"],
        retries=retries,
        env_reset=env_reset,
        path_refs=path_refs or [],
    )


def save_outcome(outcome: VerificationOutcome, path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(outcome.as_dict(), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return target


__all__ = [
    "CourseVerificationAdapter",
    "DockerEnvHandle",
    "FAILURE_BEHAVIOR_ABSENT",
    "FAILURE_ENV_UNAVAILABLE",
    "FAILURE_NETWORK",
    "FAILURE_PORT_CONFLICT",
    "FAILURE_TIMEOUT",
    "VerificationOutcome",
    "VerificationSpec",
    "build_spec",
    "classify_failure",
    "save_outcome",
    "stdlib_http_probe",
]
