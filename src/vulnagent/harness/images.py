"""Research image registry (section 7.2 images.py).

Image tags are pinned and sha256-verified; versions are recorded here and
in ToolInventory. M0 delivers the version constants and the verification
placeholder; actual digest pinning happens when the image is first built.
"""

from __future__ import annotations

import subprocess
import threading
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ImageSpec:
    """One pinned research image."""

    name: str
    tag: str
    sha256: str | None = None
    builder: str = "docker"

    @property
    def reference(self) -> str:
        """Docker image reference (``name:tag``)."""
        return f"{self.name}:{self.tag}"


# Default development image; digest replaced after first build.  This is the
# only place the research image tag is written down.
RESEARCH_BASE = ImageSpec(name="research-base", tag="m1")

#: Derived reference used by every "no explicit image" default/fallback.
DEFAULT_RESEARCH_IMAGE = RESEARCH_BASE.reference


class ResearchImageUnavailableError(RuntimeError):
    """The requested research image is not present in the local Docker daemon."""


# Successful availability probes, keyed by ``(image, docker_bin)``.  Failures
# are not cached so that a freshly built image is picked up without restarting.
_IMAGE_AVAILABILITY_CACHE: dict[tuple[str, str], None] = {}
_IMAGE_AVAILABILITY_LOCK = threading.Lock()

_OVERRIDE_HINT = (
    "Install the image, or select an installed image with --image or "
    'target.metadata["image"].'
)


def clear_image_availability_cache() -> None:
    """Drop the process-local availability cache (used by tests)."""
    with _IMAGE_AVAILABILITY_LOCK:
        _IMAGE_AVAILABILITY_CACHE.clear()


def _stderr_tail(value: object, limit: int = 400) -> str:
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace")
    elif isinstance(value, str):
        text = value
    else:
        return ""
    text = text.strip()
    return text[-limit:]


def _unavailable(image: str, detail: str) -> ResearchImageUnavailableError:
    return ResearchImageUnavailableError(
        f"research image {image!r} is not available locally: {detail}. "
        f"{_OVERRIDE_HINT}"
    )


def require_image_available_sync(
    image: str,
    *,
    docker_bin: str = "docker",
    timeout_s: float = 15.0,
) -> None:
    """Raise unless ``docker image inspect <image>`` succeeds (synchronous core).

    Successful probes are cached for the life of the process, so repeated
    calls only hit Docker once.  The lock makes concurrent callers single-flight
    for the same ``(image, docker_bin)`` pair.  Never falls back to another
    image: a missing image is a hard error.
    """
    key = (image, docker_bin)
    with _IMAGE_AVAILABILITY_LOCK:
        if key in _IMAGE_AVAILABILITY_CACHE:
            return
        try:
            completed = subprocess.run(
                [docker_bin, "image", "inspect", image],
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
            )
        except FileNotFoundError as exc:
            raise _unavailable(
                image, f"docker binary {docker_bin!r} was not found"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            tail = _stderr_tail(getattr(exc, "stderr", None))
            detail = f"docker image inspect timed out after {timeout_s}s"
            if tail:
                detail = f"{detail}: {tail}"
            raise _unavailable(image, detail) from exc
        if completed.returncode != 0:
            tail = _stderr_tail(completed.stderr)
            detail = tail or f"docker image inspect exited with {completed.returncode}"
            raise _unavailable(image, detail)
        _IMAGE_AVAILABILITY_CACHE[key] = None


async def require_image_available(
    image: str,
    *,
    docker_bin: str = "docker",
    timeout_s: float = 15.0,
) -> None:
    """Async wrapper around :func:`require_image_available_sync`."""
    import asyncio

    await asyncio.to_thread(
        require_image_available_sync,
        image,
        docker_bin=docker_bin,
        timeout_s=timeout_s,
    )
