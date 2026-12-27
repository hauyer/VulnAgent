"""Station 5: the campaign records an immutable image id, or says it cannot.

A mutable tag such as ``n132/arvo:61235-vul`` proves only that the same
reference was used. These tests pin that the digest producer either returns one
well-formed ``sha256:<64 hex>`` or reports ``unavailable`` with the real reason,
and that the certificate audit maps it onto the 64-hex build field without
back-filling historical cases.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.benchmark.course_arvo_campaign import (
    build_image_digest_cmd,
    parse_image_digest,
)

_SHA = "a1b2c3d4" * 8
_AUDIT = Path(__file__).resolve().parents[2] / "scripts" / "audit_case_certificates.py"


def _load_audit_module():
    spec = importlib.util.spec_from_file_location("audit_case_certificates", _AUDIT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_digest_cmd_never_pulls() -> None:
    argv = build_image_digest_cmd("n132/arvo:61235-vul")
    assert argv[:4] == ["docker", "image", "inspect", "--format"]
    assert "pull" not in " ".join(argv)
    assert argv[-1] == "n132/arvo:61235-vul"


def test_parse_image_digest_accepts_one_immutable_id() -> None:
    parsed = parse_image_digest(f"sha256:{_SHA}\n")
    assert parsed == {"status": "available", "digest": f"sha256:{_SHA}", "reason": ""}


@pytest.mark.parametrize(
    ("output", "rc", "needle"),
    [
        ("", 0, "returned no image id"),
        ("n132/arvo:61235-vul", 0, "not an immutable image id"),
        ("sha256:" + "A" * 64, 0, "not an immutable image id"),
        ("sha256:" + _SHA + "\nsha256:" + _SHA, 0, "got 2 lines"),
        ("Error: No such image", 1, "exited 1"),
    ],
)
def test_parse_image_digest_refuses_tag_like_values(
    output: str, rc: int, needle: str,
) -> None:
    parsed = parse_image_digest(output, rc)
    assert parsed["status"] == "unavailable"
    assert parsed["digest"] is None
    assert needle in parsed["reason"]


def test_cert_hash_requires_immutable_digest() -> None:
    audit = _load_audit_module()
    assert audit._cert_hash_from_digest(f"sha256:{_SHA}") == _SHA
    assert audit._cert_hash_from_digest(f"sha256:{_SHA}".upper()) == _SHA
    for bad in (None, "", "n132/arvo:61235-vul", "sha256:1234", 7):
        assert audit._cert_hash_from_digest(bad) == ""


def test_audit_uses_new_digests_and_keeps_legacy_missing(
    tmp_path: Path, monkeypatch,
) -> None:
    audit = _load_audit_module()

    def make_case(name: str, manifest: dict) -> Path:
        case = tmp_path / name
        (case / "evidence" / "run1").mkdir(parents=True)
        (case / "evidence" / "run1" / "manifest.json").write_text(
            json.dumps(manifest), encoding="utf-8")
        return case

    common = {
        "task": "t1", "poc_sha256": "b" * 64, "vul_exit": 1, "fix_exit": 0,
        "root_cause_key": "heap-buffer-overflow@x.c:10", "judge_passed": True,
    }
    modern = make_case("CASE-01", {**common, "image_vul_digest": f"sha256:{_SHA}",
                                   "image_fix_digest": f"sha256:{_SHA}"})
    legacy = make_case("CASE-02", dict(common))
    for case in (modern, legacy):
        (case / "evidence" / "poc.bin").write_bytes(b"AAAA")
        (case / "evidence" / "run1" / "reproduce.log").write_text(
            "AddressSanitizer: heap-buffer-overflow", encoding="utf-8")

    monkeypatch.setattr(audit, "sha256_file", lambda _p: "b" * 64)
    modern_result = audit.audit_case(modern)
    legacy_result = audit.audit_case(legacy)

    assert "vuln_build_sha256" not in modern_result["missing"]
    assert "fix_build_sha256" not in modern_result["missing"]
    assert "vuln_build_sha256" in legacy_result["missing"]
    assert "fix_build_sha256" in legacy_result["missing"]


def test_image_digests_written_to_manifest_and_cache(tmp_path: Path) -> None:
    from vulnagent.benchmark import course_arvo_campaign as campaign

    calls: list[list[str]] = []

    class Runner:
        def run(self, argv, *, timeout=300.0):
            calls.append(list(argv))
            image = argv[-1]
            return 0, f"sha256:{_SHA}"

    case = campaign.ArvoCaseRunner(
        task_id="arvo:61235", out_dir=tmp_path, fuzz_seconds=10,
        command_runner=Runner(), judge_py="judge.py",
        answers_root=str(tmp_path / "answers"),
    )
    first = case._image_digests()
    second = case._image_digests()

    assert first is second, "digest must be collected once per run"
    assert len(calls) == 2, calls
    assert first["complete"] is True
    assert first["vul"]["digest"] == f"sha256:{_SHA}"
    assert first["fix"]["digest"] == f"sha256:{_SHA}"
    dumped = json.loads((tmp_path / "image_digests.json").read_text(encoding="utf-8"))
    assert dumped["complete"] is True
    assert (tmp_path / "image_digest_vul.log").read_text(encoding="utf-8").strip()


def test_image_digests_tolerates_runner_failure(tmp_path: Path) -> None:
    from vulnagent.benchmark import course_arvo_campaign as campaign

    class Runner:
        def run(self, argv, *, timeout=300.0):
            if argv[-1].endswith("-vul"):
                return 1, "Error response from daemon: No such image"
            raise RuntimeError("docker socket missing")

    case = campaign.ArvoCaseRunner(
        task_id="arvo:23619", out_dir=tmp_path / "run", fuzz_seconds=10,
        command_runner=Runner(), judge_py="judge.py",
        answers_root=str(tmp_path / "answers"),
    )
    report = case._image_digests()
    assert report["complete"] is False
    assert report["vul"]["status"] == "unavailable"
    assert "exited 1" in report["vul"]["reason"]
    assert report["fix"]["status"] == "unavailable"
    assert "docker socket missing" in report["fix"]["reason"]
    # No digest means no digest: the mutable tag is still recorded separately.
    assert report["vul"]["digest"] is None
    assert report["vul"]["image"].endswith("-vul")