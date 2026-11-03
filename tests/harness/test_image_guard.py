"""AUD-12 T2: fail-closed research image availability guard (no container)."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from vulnagent.harness.images import (
    ResearchImageUnavailableError,
    clear_image_availability_cache,
    require_image_available,
)

IMAGE = "research-base:test-fixture"


@pytest.fixture(autouse=True)
def _clean_image_cache() -> Iterator[None]:
    clear_image_availability_cache()
    yield
    clear_image_availability_cache()


def _make_fake_docker(tmp_path: Path, *, returncode: int, stderr: str = "") -> str:
    """Write a fake ``docker`` executable that only records its argv."""
    calls = tmp_path / "calls.txt"
    if os.name == "nt":
        path = tmp_path / "fake-docker.cmd"
        lines = ["@echo off", 'echo %*>>"%~dp0calls.txt"']
        if stderr:
            lines.append(f"echo {stderr} 1>&2")
        lines.append(f"exit /b {returncode}")
        path.write_text("\r\n".join(lines) + "\r\n", encoding="ascii")
    else:
        path = tmp_path / "fake-docker"
        lines = ["#!/bin/sh", f'echo "$@" >> "{calls}"']
        if stderr:
            lines.append(f'echo "{stderr}" >&2')
        lines.append(f"exit {returncode}")
        path.write_text("\n".join(lines) + "\n", encoding="ascii")
        path.chmod(0o755)
    return str(path)


def _recorded_calls(tmp_path: Path) -> list[str]:
    calls = tmp_path / "calls.txt"
    if not calls.exists():
        return []
    return [line.strip() for line in calls.read_text(encoding="utf-8").splitlines()]


@pytest.mark.asyncio
async def test_missing_image_raises_actionable_error(tmp_path: Path) -> None:
    docker = _make_fake_docker(tmp_path, returncode=1, stderr="No such image")

    with pytest.raises(ResearchImageUnavailableError) as excinfo:
        await require_image_available(IMAGE, docker_bin=docker)

    message = str(excinfo.value)
    assert IMAGE in message
    assert "No such image" in message
    assert "--image" in message
    assert 'target.metadata["image"]' in message
    assert _recorded_calls(tmp_path) == [f"image inspect {IMAGE}"]


@pytest.mark.asyncio
async def test_available_image_passes_and_never_starts_a_container(tmp_path: Path) -> None:
    docker = _make_fake_docker(tmp_path, returncode=0)

    await require_image_available(IMAGE, docker_bin=docker)

    calls = _recorded_calls(tmp_path)
    assert calls == [f"image inspect {IMAGE}"]
    assert all(" run " not in f" {call} " for call in calls)


@pytest.mark.asyncio
async def test_repeated_calls_hit_the_process_cache(tmp_path: Path) -> None:
    docker = _make_fake_docker(tmp_path, returncode=0)

    await require_image_available(IMAGE, docker_bin=docker)
    await require_image_available(IMAGE, docker_bin=docker)

    assert len(_recorded_calls(tmp_path)) == 1


@pytest.mark.asyncio
async def test_clear_cache_allows_reprobe(tmp_path: Path) -> None:
    docker = _make_fake_docker(tmp_path, returncode=0)

    await require_image_available(IMAGE, docker_bin=docker)
    clear_image_availability_cache()
    await require_image_available(IMAGE, docker_bin=docker)

    assert len(_recorded_calls(tmp_path)) == 2


@pytest.mark.asyncio
async def test_missing_docker_binary_is_fail_closed(tmp_path: Path) -> None:
    with pytest.raises(ResearchImageUnavailableError) as excinfo:
        await require_image_available(IMAGE, docker_bin=str(tmp_path / "absent-docker"))

    assert IMAGE in str(excinfo.value)
    assert "--image" in str(excinfo.value)
