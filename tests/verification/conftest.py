"""Shared fixtures for the verification test package."""

from __future__ import annotations

import hashlib
import json

import pytest


@pytest.fixture
def execution_record(tmp_path):
    """Write a COMPLETED run manifest and return a factory for its run id.

    A surface only counts when the run manifest on disk proves a real execution
    (matching run id, a terminal exit code/state, and verified artifact hashes).
    ``tamper=True`` produces a structurally complete manifest whose artifact
    hash no longer matches, so reference validation must reject it.
    """
    counter = {"n": 0}

    def _write(
        *,
        exit_code: int | None = 1,
        state: str | None = "reached",
        run_id: str | None = None,
        identity: str | None = None,
        tamper: bool = False,
    ) -> str:
        counter["n"] += 1
        rid = run_id or f"verify-run-{counter['n']}"
        run_dir = tmp_path / rid
        run_dir.mkdir(parents=True, exist_ok=True)
        artifact = run_dir / "sanitizer.log"
        artifact.write_text(
            "==ERROR: AddressSanitizer: heap-buffer-overflow\n", encoding="utf-8"
        )
        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        if tamper:
            digest = "0" * 64
        manifest = {
            "schema": "sealed-image-verification-run/1",
            "run_id": identity if identity is not None else rid,
            "state": state,
            "exit_code": exit_code,
            "evidence": [{"artifact_path": str(artifact), "sha256": digest}],
        }
        (run_dir / "run_manifest.json").write_text(
            json.dumps(manifest), encoding="utf-8"
        )
        return rid

    return _write
