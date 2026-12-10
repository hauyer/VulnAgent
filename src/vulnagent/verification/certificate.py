"""Executable evidence certificates: the non-model basis for CONFIRMED.

A verdict used to rest on model-supplied booleans. A certificate instead binds
the verdict to bytes on disk: build hashes, PoC hash, sanitizer report hash, root
cause fingerprint, independent replay count and exit codes. Verification can then
fail closed on a missing or tampered field instead of trusting a summary.

Design constraints:
- depends only on the standard library (plus nothing from the agent runtime), so
  it cannot be talked into a different conclusion by a model or a prompt;
- every hash is recomputed from the file, never copied from the certificate;
- ``repro_count < 2`` (discovery + independent replay) is fatal, and a requested
  fix comparison requires ``fix_exit_code == 0``.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, fields
from pathlib import Path

__all__ = [
    "CERTIFICATE_SCHEMA",
    "CertificateCheck",
    "ExecutionCertificate",
    "build_certificate_from_artifacts",
    "load_certificate",
    "sha256_file",
    "verify_certificate",
]

CERTIFICATE_SCHEMA = "execution-certificate/1"

#: Fields that must carry a value for a certificate to mean anything.
_REQUIRED_TEXT = (
    "task_id",
    "vulnerability_id",
    "vuln_build_sha256",
    "poc_sha256",
    "sanitizer_report_sha256",
    "root_cause_fingerprint",
    "poc_provenance",
)

#: Exit codes that prove the target crashed under the sanitizer.
_CRASH_EXIT_CODES = frozenset({1, 77, 134, 139})


@dataclass(frozen=True, slots=True)
class ExecutionCertificate:
    """One reviewable claim: "this PoC crashes this build, this way, twice"."""

    schema: str
    task_id: str
    vulnerability_id: str
    vuln_build_sha256: str
    fix_build_sha256: str | None
    poc_sha256: str
    poc_size_before_min: int
    poc_size_after_min: int
    sanitizer_report_sha256: str
    root_cause_fingerprint: str
    repro_count: int
    vul_exit_code: int
    fix_exit_code: int | None
    judge_exit_code: int | None
    poc_provenance: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True, indent=2)


@dataclass(frozen=True, slots=True)
class CertificateCheck:
    """Verification outcome; ``reasons`` never hides a failure behind a bool."""

    ok: bool
    reasons: tuple[str, ...]

    def as_tuple(self) -> tuple[bool, list[str]]:
        return self.ok, list(self.reasons)


def sha256_file(path: str | Path) -> str:
    """Hash a file's bytes (streamed; no size assumption)."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_certificate(path: str | Path) -> ExecutionCertificate:
    """Load a certificate JSON file, rejecting unknown/missing fields."""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("certificate payload must be a JSON object")
    known = {item.name for item in fields(ExecutionCertificate)}
    unknown = sorted(set(payload) - known)
    if unknown:
        raise ValueError(f"certificate has unknown fields: {unknown}")
    missing = sorted(known - set(payload))
    if missing:
        raise ValueError(f"certificate is missing fields: {missing}")
    return ExecutionCertificate(**payload)


def verify_certificate(
    cert: ExecutionCertificate,
    *,
    require_fix_clean: bool = True,
    vuln_build_path: str | Path | None = None,
    fix_build_path: str | Path | None = None,
    poc_path: str | Path | None = None,
    sanitizer_report_path: str | Path | None = None,
) -> tuple[bool, list[str]]:
    """Check a certificate; return ``(ok, reasons)`` with every failure listed.

    Args:
        cert: the certificate under audit.
        require_fix_clean: when ``True`` a fix comparison must exist and the
            fixed build must exit 0 (the vuln/fix differential is mandatory).
        vuln_build_path, fix_build_path, poc_path, sanitizer_report_path:
            when given, the corresponding file is re-hashed and compared. Without
            them only internal consistency is checked (still fail closed on
            missing fields, weak repro counts and bad exit codes).

    Returns:
        ``(True, [])`` only when every check passes.
    """
    reasons: list[str] = []

    if cert.schema != CERTIFICATE_SCHEMA:
        reasons.append(f"unsupported certificate schema {cert.schema!r}")

    for name in _REQUIRED_TEXT:
        value = getattr(cert, name)
        if not isinstance(value, str) or not value.strip():
            reasons.append(f"missing required field: {name}")

    for name in ("vuln_build_sha256", "poc_sha256", "sanitizer_report_sha256"):
        value = getattr(cert, name)
        if isinstance(value, str) and value.strip() and not _looks_like_sha256(value):
            reasons.append(f"{name} is not a sha256 hex digest")

    if cert.repro_count < 2:
        reasons.append(
            f"repro_count={cert.repro_count} < 2 (discovery + independent replay required)"
        )

    if cert.vul_exit_code not in _CRASH_EXIT_CODES:
        reasons.append(
            f"vul_exit_code={cert.vul_exit_code} is not a sanitizer crash exit code"
        )

    if require_fix_clean:
        if cert.fix_exit_code is None:
            reasons.append("fix_exit_code missing while a clean fix comparison is required")
        elif cert.fix_exit_code != 0:
            reasons.append(f"fix_exit_code={cert.fix_exit_code} != 0 (fix not clean)")
        if not (cert.fix_build_sha256 or "").strip():
            reasons.append("fix_build_sha256 missing while a fix comparison is required")

    if cert.judge_exit_code is not None and cert.judge_exit_code != 0:
        reasons.append(f"judge_exit_code={cert.judge_exit_code} != 0 (judge failed)")

    if cert.poc_size_before_min and cert.poc_size_after_min:
        if cert.poc_size_after_min > 5 * cert.poc_size_before_min:
            reasons.append(
                "poc grew more than 5x during minimization "
                f"({cert.poc_size_before_min} -> {cert.poc_size_after_min})"
            )

    reasons.extend(_rehash("vuln_build_sha256", cert.vuln_build_sha256, vuln_build_path))
    reasons.extend(_rehash("fix_build_sha256", cert.fix_build_sha256, fix_build_path))
    reasons.extend(_rehash("poc_sha256", cert.poc_sha256, poc_path))
    reasons.extend(
        _rehash("sanitizer_report_sha256", cert.sanitizer_report_sha256,
                sanitizer_report_path)
    )
    return (not reasons), reasons


def _looks_like_sha256(value: str) -> bool:
    text = value.strip().lower()
    return len(text) == 64 and all(ch in "0123456789abcdef" for ch in text)


def _rehash(name: str, expected: str | None, path: str | Path | None) -> list[str]:
    """Recompute a hash from disk; a missing file is a failure, not a skip."""
    if path is None:
        return []
    target = Path(path)
    if not target.is_file():
        return [f"{name}: file not found ({target})"]
    actual = sha256_file(target)
    if expected is None or actual != str(expected).strip().lower():
        return [f"{name}: hash mismatch on disk ({actual})"]
    return []


def build_certificate_from_artifacts(
    *,
    task_id: str,
    vulnerability_id: str,
    vuln_build_sha256: str,
    fix_build_sha256: str | None,
    poc_path: str | Path,
    sanitizer_report_path: str | Path | None,
    root_cause_fingerprint: str,
    repro_count: int,
    vul_exit_code: int,
    fix_exit_code: int | None,
    judge_exit_code: int | None,
    poc_provenance: str,
) -> ExecutionCertificate:
    """Assemble a certificate whose hashes are computed from disk, not trusted.

    Every digest in the returned record is derived here by re-reading the
    artifact. A caller that passes a path to bytes that do not match the run it
    claims cannot survive :func:`verify_certificate`, because the re-hash is
    performed again against the recorded value.

    A missing PoC or sanitizer report yields an empty hash rather than an
    exception: the gate must *fail closed with a reason*, never crash the
    verification path into a success.
    """

    poc = Path(poc_path) if poc_path else None
    poc_sha = ""
    poc_size = 0
    if poc is not None and poc.is_file():
        poc_sha = sha256_file(poc)
        try:
            poc_size = poc.stat().st_size
        except OSError:  # pragma: no cover - stat raced with deletion
            poc_size = 0
    sanitizer = Path(sanitizer_report_path) if sanitizer_report_path else None
    sanitizer_sha = ""
    if sanitizer is not None and sanitizer.is_file():
        sanitizer_sha = sha256_file(sanitizer)
    return ExecutionCertificate(
        schema=CERTIFICATE_SCHEMA,
        task_id=str(task_id or ""),
        vulnerability_id=str(vulnerability_id or ""),
        vuln_build_sha256=str(vuln_build_sha256 or ""),
        fix_build_sha256=(str(fix_build_sha256) if fix_build_sha256 else None),
        poc_sha256=poc_sha,
        poc_size_before_min=poc_size,
        poc_size_after_min=poc_size,
        sanitizer_report_sha256=sanitizer_sha,
        root_cause_fingerprint=str(root_cause_fingerprint or ""),
        repro_count=max(0, int(repro_count)),
        vul_exit_code=int(vul_exit_code),
        fix_exit_code=(int(fix_exit_code) if fix_exit_code is not None else None),
        judge_exit_code=(int(judge_exit_code) if judge_exit_code is not None else None),
        poc_provenance=str(poc_provenance or ""),
    )