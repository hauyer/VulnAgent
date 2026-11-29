"""Development entry point for the VulnAgent API."""

import os

import uvicorn

from vulnagent.settings import get_settings
from vulnagent.utils.logging import configure_logging

DEFAULT_HOST = "127.0.0.1"
# 8010 deliberately avoids the VulnGym course service that binds 127.0.0.1:8000.
DEFAULT_PORT = 8010


def _resolve_bind() -> tuple[str, int]:
    """Resolve the bind address from explicit environment overrides."""

    host = os.environ.get("VULNAGENT_HOST", DEFAULT_HOST).strip() or DEFAULT_HOST
    raw_port = os.environ.get("VULNAGENT_PORT", str(DEFAULT_PORT)).strip()
    try:
        port = int(raw_port)
    except ValueError as exc:
        raise SystemExit(
            f"VULNAGENT_PORT must be an integer, got {raw_port!r}"
        ) from exc
    if not 1 <= port <= 65535:
        raise SystemExit(f"VULNAGENT_PORT out of range: {port}")
    return host, port


def main() -> None:
    settings = get_settings()
    configure_logging(settings.log_level)
    host, port = _resolve_bind()
    uvicorn.run("vulnagent.api.app:app", host=host, port=port)


if __name__ == "__main__":
    main()
