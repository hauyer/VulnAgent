"""Provider-call telemetry helpers shared by ``discovery`` and its stages.

These were private functions inside ``automation/discovery.py``. The direction
triage stage (``stages/direction_triage.py``) needs the exact same bounded,
body-free projection of a provider attempt, so they live here instead of being
imported back from ``discovery`` (which would create an import cycle).

Nothing here reads a vulnerability, a verdict or the target: it only converts an
adapter's sanitized error/attempt telemetry into a bounded public record.
"""

from __future__ import annotations

import re
from dataclasses import asdict

__all__ = [
    "WRAPPED_PROVIDER_CATEGORY_RE",
    "provider_attempt_trace",
    "provider_backend_fingerprint",
    "provider_request_id",
    "safe_call_error_category",
    "safe_provider_failure_category",
]

WRAPPED_PROVIDER_CATEGORY_RE = re.compile(
    r"^configured model failed: (provider_[A-Za-z0-9_-]{1,64})$"
)


def safe_provider_failure_category(exc: BaseException) -> str:
    """Keep a provider error class/status without storing its response body."""
    category = getattr(exc, "category", None)
    if isinstance(category, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", category):
        return f"provider_{category}"
    if type(exc).__name__ == "LLMProviderError":
        detail = str(exc)
        status = re.fullmatch(
            r"[A-Za-z0-9_-]+ request failed with HTTP ([45][0-9]{2})", detail,
        )
        if status:
            return f"provider_http_{status.group(1)}"
        kind = re.fullmatch(
            r"[A-Za-z0-9_-]+ request failed: ([A-Za-z_][A-Za-z0-9_]*)",
            detail,
        )
        if kind:
            return f"provider_{kind.group(1)}"
        if re.fullmatch(r"[A-Za-z0-9_-]+ returned empty content", detail):
            return "provider_empty_response"
        if re.fullmatch(
            r"[A-Za-z0-9_-]+ returned an invalid chat-completion response",
            detail,
        ):
            return "provider_invalid_response"
    return f"provider_{type(exc).__name__}"


def safe_call_error_category(exc: BaseException) -> str:
    """Unwrap an adapter's sanitized provider category without its raw body."""
    category = getattr(exc, "category", None)
    if isinstance(category, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", category):
        return f"provider_{category}"
    wrapped = (
        WRAPPED_PROVIDER_CATEGORY_RE.fullmatch(str(exc))
        if isinstance(exc, ValueError) else None
    )
    return wrapped.group(1) if wrapped else safe_provider_failure_category(exc)


def provider_attempt_trace(client: object) -> list[dict[str, object]]:
    """Convert adapter attempt telemetry to its bounded public record shape."""
    result: list[dict[str, object]] = []
    for attempt in tuple(getattr(client, "last_provider_attempts", ()) or ()):
        try:
            record = asdict(attempt)
        except TypeError:
            continue
        request_id = record.get("request_id")
        if not isinstance(request_id, str) or not re.fullmatch(
            r"[A-Za-z0-9._:/-]{1,200}", request_id,
        ):
            record["request_id"] = None
        result.append(record)
    return result


def provider_request_id(client: object) -> str | None:
    """Return a safe response or last-attempt correlation ID, if available."""
    response = getattr(client, "last_response", None)
    value = getattr(response, "request_id", None)
    if not isinstance(value, str):
        attempts = tuple(getattr(client, "last_provider_attempts", ()) or ())
        value = getattr(attempts[-1], "request_id", None) if attempts else None
    return (
        value if isinstance(value, str)
        and re.fullmatch(r"[A-Za-z0-9._:/-]{1,200}", value) else None
    )


def provider_backend_fingerprint(client: object) -> str | None:
    """Return a safe backend-config fingerprint, never a model-weight digest."""
    response = getattr(client, "last_response", None)
    value = getattr(response, "provider_fingerprint", None)
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value if re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value) else None