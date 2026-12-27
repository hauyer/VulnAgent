"""Stage-5 hygiene: one digest routine, many public names.

``benchmark``/``research``/``verification`` used to carry private copies of the
same sha256 wrapper.  These tests pin the single implementation *and* the
forwarders, so a future edit cannot silently change what an evidence digest
means.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from vulnagent.utils.digest import sha256_bytes, sha256_file


@pytest.fixture()
def sample(tmp_path: Path) -> Path:
    payload = b"vulnagent-digest-probe\x00\xff" * 4096
    path = tmp_path / "sample.bin"
    path.write_bytes(payload)
    return path


def test_sha256_file_matches_hashlib(sample: Path) -> None:
    expected = hashlib.sha256(sample.read_bytes()).hexdigest()
    assert sha256_file(sample) == expected


def test_streaming_matches_single_shot(sample: Path) -> None:
    assert sha256_file(sample, chunk_size=7) == sha256_file(sample)


def test_sha256_bytes_matches_file(sample: Path) -> None:
    assert sha256_bytes(sample.read_bytes()) == sha256_file(sample)


def test_benchmark_forwarders_delegate_to_the_single_impl(sample: Path) -> None:
    from vulnagent.benchmark import (
        archive_verifier,
        course_autonomous,
        course_cybergym_arvo,
        exploitgym_build,
        official_judge_runner,
        reproducer,
    )
    from vulnagent.research import content_manifest

    expected = sha256_file(sample)
    assert archive_verifier.sha256_file(sample) == expected
    assert course_autonomous.sha256_file(sample) == expected
    assert course_cybergym_arvo.sha256_file(sample) == expected
    assert course_cybergym_arvo.sha256_bytes(sample.read_bytes()) == expected
    assert exploitgym_build._sha256_file(sample) == expected
    assert official_judge_runner._sha256(sample) == expected
    assert reproducer._sha256(sample) == expected
    assert content_manifest.sha256_file(sample) == expected
    assert content_manifest.sha256_file(sample, chunk_size=13) == expected