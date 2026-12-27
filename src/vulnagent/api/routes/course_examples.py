"""Read-only benchmark example catalog for the course workspace.

The catalog is generated from public task metadata and VulnGym run manifests.
This route never reads reference PoCs/patches and never starts a benchmark.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Request

router = APIRouter(prefix="/course-examples", tags=["course-examples"])


def _repository_root(request: Request) -> Path:
    configured = getattr(request.app.state, "repository_root", None)
    if configured is not None:
        return Path(configured)
    return Path(__file__).resolve().parents[4]


@router.get("/overview")
async def get_course_examples_overview(request: Request) -> dict[str, Any]:
    root = _repository_root(request)
    path = root / "artifacts" / "course_examples" / "2026-11-14.json"
    if not path.is_file():
        return {"available": False, "path": "artifacts/course_examples/2026-11-14.json", "groups": []}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"available": False, "path": "artifacts/course_examples/2026-11-14.json", "groups": []}
    if not isinstance(payload, dict):
        return {"available": False, "path": "artifacts/course_examples/2026-11-14.json", "groups": []}
    payload["available"] = True
    payload["path"] = "artifacts/course_examples/2026-11-14.json"
    return payload


__all__ = ["router"]
