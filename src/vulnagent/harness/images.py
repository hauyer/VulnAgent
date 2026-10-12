"""Research image registry (section 7.2 images.py).

Image tags are pinned and sha256-verified; versions are recorded here and
in ToolInventory. M0 delivers the version constants and the verification
placeholder; actual digest pinning happens when the image is first built.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ImageSpec:
    """One pinned research image."""

    name: str
    tag: str
    sha256: str | None = None
    builder: str = "docker"


# Default development image; digest replaced after first build.
RESEARCH_BASE = ImageSpec(name="research-base", tag="m0")
