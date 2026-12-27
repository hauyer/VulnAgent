"""Strictly defensive ELF binary hardening & regression verifier.

Rebuilds an authorized local ARVO target inside an offline
``WarmArvoContainer(overlay_build=True)`` using a cascading hardening flag
profile (PIE + stack-protector-strong + Full RELRO -> fallback without PIE ->
Full RELRO), verifies real ELF mitigation upgrades via
:class:`BinaryHardeningAuditor`, and proves benign functional parity before
marking the hardening ``verified``.  Zero exploit generation, zero LLM calls,
zero ``docker pull``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import time
from typing import Any, Mapping, Sequence

from vulnagent.sandbox.binary_hardening import BinaryHardeningAuditor
from vulnagent.sandbox.warm_arvo_container import (
    DETERMINISTIC_FUZZER_ARGS,
    WarmArvoContainer,
    parse_inited_samples,
    summarize_ft_samples,
)

__all__ = [
    "HARDENING_PROFILES",
    "HardeningVerificationResult",
    "diff_mitigations",
    "verify_container_hardening",
]

_OFFLINE_CORPORA_CACHE_DIR = "/tmp/_va_offline_corpora"

HARDENING_PROFILES: tuple[tuple[str, str, str], ...] = (
    (
        "pie_canary_fullrelro",
        "-Qunused-arguments -fPIE -fstack-protector-strong",
        "-Qunused-arguments -pie -Wl,-z,relro,-z,now",
    ),
    (
        "canary_fullrelro_no_pie",
        "-Qunused-arguments -fstack-protector-strong",
        "-Qunused-arguments -Wl,-z,relro,-z,now",
    ),
    (
        "fullrelro_only",
        "-Qunused-arguments",
        "-Qunused-arguments -Wl,-z,relro,-z,now",
    ),
)


@dataclass(frozen=True, slots=True)
class HardeningVerificationResult:
    """Auditable before/after ELF hardening + benign regression verification."""

    target_id: str
    project: str
    image: str
    fuzzer: str
    status: str  # verified | failed | unavailable
    selected_profile: str = ""
    before_audit: dict[str, Any] = field(default_factory=dict)
    after_audit: dict[str, Any] = field(default_factory=dict)
    mitigation_changes: tuple[str, ...] = ()
    binary_changed: bool = False
    benign_direct_before: dict[str, Any] = field(default_factory=dict)
    benign_direct_after: dict[str, Any] = field(default_factory=dict)
    ft_baseline_before: int | None = None
    ft_baseline_after: int | None = None
    benign_regression_clean: bool = False
    elapsed_seconds: float = 0.0
    attempts: tuple[dict[str, Any], ...] = ()
    error: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": "hardening-verification/1",
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "target_id": self.target_id,
            "project": self.project,
            "image": self.image,
            "fuzzer": self.fuzzer,
            "status": self.status,
            "selected_profile": self.selected_profile,
            "before_audit": dict(self.before_audit),
            "after_audit": dict(self.after_audit),
            "mitigation_changes": list(self.mitigation_changes),
            "binary_changed": self.binary_changed,
            "benign_direct_before": dict(self.benign_direct_before),
            "benign_direct_after": dict(self.benign_direct_after),
            "ft_baseline_before": self.ft_baseline_before,
            "ft_baseline_after": self.ft_baseline_after,
            "benign_regression_clean": self.benign_regression_clean,
            "elapsed_seconds": round(float(self.elapsed_seconds), 2),
            "attempts": list(self.attempts),
            "error": self.error,
        }


def _compact_audit(report: Any) -> dict[str, Any]:
    raw = report.to_dict() if hasattr(report, "to_dict") else dict(report)
    return {
        "status": str(raw.get("status") or ""),
        "file_sha256": str(raw.get("file_sha256") or ""),
        "elf_type": str(raw.get("elf_type") or ""),
        "nx": str(raw.get("nx") or ""),
        "pie": str(raw.get("pie") or ""),
        "stack_canary": str(raw.get("stack_canary") or ""),
        "relro": str(raw.get("relro") or ""),
        "bind_now": str(raw.get("bind_now") or ""),
        "fortify": str(raw.get("fortify") or ""),
    }


def diff_mitigations(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
) -> tuple[str, ...]:
    """Return strictly upgraded ELF mitigation transitions."""
    rank = {"disabled": 0, "none": 0, "partial": 1, "enabled": 2, "full": 2}
    upgrades: list[str] = []
    for key in ("pie", "stack_canary", "relro", "bind_now", "nx"):
        bval = str(before.get(key) or "").strip().lower()
        aval = str(after.get(key) or "").strip().lower()
        if rank.get(aval, -1) > rank.get(bval, -1):
            upgrades.append(f"{key}: {bval} -> {aval}")
    return tuple(upgrades)


def _run_benign_direct(
    warm: WarmArvoContainer,
    samples: Sequence[Path],
    *,
    tag: str,
    timeout: float = 45.0,
) -> dict[str, Any]:
    passed = 0
    failed: list[dict[str, Any]] = []
    for idx, sample in enumerate(samples):
        rel = f"harden_benign_{tag}_{idx:02d}.bin"
        warm.put_bytes(rel, sample.read_bytes())
        res = warm.run_fuzzer(poc_name=rel, timeout=timeout)
        if res.rc == 0 and not res.timed_out:
            passed += 1
        else:
            failed.append({"sample": sample.name, "rc": res.rc, "timed_out": res.timed_out})
    return {
        "total": len(samples),
        "passed": passed,
        "failed": failed,
        "all_ok": len(samples) > 0 and passed == len(samples),
    }


def _probe_benign_ft(warm: WarmArvoContainer, *, timeout: float = 60.0) -> int | None:
    cmd = (
        'eval "$(grep \'^export \' /bin/arvo)"; '
        f"/out/{warm.fuzzer} /corpus {DETERMINISTIC_FUZZER_ARGS} 2>&1 | grep -m1 'INITED' || true"
    )
    res = warm.exec(cmd, timeout=timeout)
    readings = parse_inited_samples(res.output)
    if not readings:
        return None
    ft, _, _ = summarize_ft_samples([r["ft"] for r in readings])
    return ft


def _cache_offline_seed_corpora(warm: WarmArvoContainer) -> None:
    """Snapshot any pre-bundled ``/out/*_seed_corpus.zip`` to a temp cache.

    Build scripts such as zstd's ``make seedcorpora`` attempt to download
    ``corpora/*_seed_corpus.zip`` over the network when missing, and later
    ``cp corpora/*_seed_corpus.zip $OUT``. Caching into ``/tmp`` avoids both
    network access under ``--network none`` and ``cp: same file`` errors.
    """
    warm.exec(
        f"if ls /out/*_seed_corpus.zip >/dev/null 2>&1; then "
        f"mkdir -p {_OFFLINE_CORPORA_CACHE_DIR} && "
        f"cp -f /out/*_seed_corpus.zip {_OFFLINE_CORPORA_CACHE_DIR}/ && "
        f"touch {_OFFLINE_CORPORA_CACHE_DIR}/*_seed_corpus.zip; "
        f"fi",
        timeout=60.0,
    )


def _stage_offline_seed_corpora(warm: WarmArvoContainer, project: str) -> None:
    """Symlink cached pre-bundled seed corpora into project fuzz directories."""
    warm.exec(
        f"if ls {_OFFLINE_CORPORA_CACHE_DIR}/*_seed_corpus.zip >/dev/null 2>&1; then "
        f"for d in /src/{project}/tests/fuzz /src/{project}/fuzz /src/{project}/fuzzing; do "
        f"if [ -d \"$d\" ]; then "
        f"mkdir -p \"$d/corpora\" && "
        f"ln -sf {_OFFLINE_CORPORA_CACHE_DIR}/*_seed_corpus.zip \"$d/corpora/\"; "
        f"fi; "
        f"done; "
        f"fi",
        timeout=60.0,
    )


def verify_container_hardening(
    *,
    target_id: str,
    project: str,
    image: str,
    fuzzer: str,
    source_root: str | Path,
    corpus_dir: str | Path,
    work_dir: str | Path,
    profiles: Sequence[tuple[str, str, str]] = HARDENING_PROFILES,
    compile_timeout: float = 600.0,
    docker: str = "docker",
) -> HardeningVerificationResult:
    """Rebuild and verify upgraded ELF mitigations with benign regression checks."""
    started = time.perf_counter()
    src = Path(source_root).resolve()
    corpus = Path(corpus_dir).resolve()
    ws = Path(work_dir).resolve()
    ws.mkdir(parents=True, exist_ok=True)
    if not src.is_dir() or not corpus.is_dir():
        return HardeningVerificationResult(
            target_id=target_id,
            project=project,
            image=image,
            fuzzer=fuzzer,
            status="unavailable",
            error="source_root_or_corpus_missing",
            elapsed_seconds=time.perf_counter() - started,
        )
    benign_samples = [p for p in sorted(corpus.iterdir()) if p.is_file()][:3]
    if not benign_samples:
        return HardeningVerificationResult(
            target_id=target_id,
            project=project,
            image=image,
            fuzzer=fuzzer,
            status="unavailable",
            error="empty_benign_corpus",
            elapsed_seconds=time.perf_counter() - started,
        )

    auditor = BinaryHardeningAuditor()
    attempts: list[dict[str, Any]] = []
    try:
        with WarmArvoContainer(
            image=image,
            project=project,
            fuzzer=fuzzer,
            source_root=src,
            work_dir=ws,
            corpus_dir=corpus,
            docker=docker,
            overlay_build=True,
        ) as warm:
            warm.exec(f"cp /out/{fuzzer} /ws/bin_before", timeout=60.0)
            before_bin = ws / "bin_before"
            if not before_bin.is_file():
                return HardeningVerificationResult(
                    target_id=target_id,
                    project=project,
                    image=image,
                    fuzzer=fuzzer,
                    status="unavailable",
                    error="baseline_binary_export_failed",
                    elapsed_seconds=time.perf_counter() - started,
                )
            before_audit = _compact_audit(auditor.audit(before_bin))
            if before_audit["status"] != "ok":
                return HardeningVerificationResult(
                    target_id=target_id,
                    project=project,
                    image=image,
                    fuzzer=fuzzer,
                    status="unavailable",
                    before_audit=before_audit,
                    error="elf_auditor_unavailable",
                    elapsed_seconds=time.perf_counter() - started,
                )
            benign_before = _run_benign_direct(warm, benign_samples, tag="before")
            ft_before = _probe_benign_ft(warm)
            warm.snapshot_src()
            _cache_offline_seed_corpora(warm)

            for prof_name, cflags, ldflags in profiles:
                warm.reset_src()
                # Clean stale object files so compiler hardening flags apply to all TUs.
                warm.exec(
                    f"cd /src/{project} && "
                    "find . -type f \\( -name '*.o' -o -name '*.obj' -o -name '*.lo' \\) -delete 2>/dev/null || true",
                    timeout=60.0,
                )
                _stage_offline_seed_corpora(warm, project)
                compiled = warm.incremental_compile(
                    timeout=compile_timeout,
                    extra_cflags=cflags,
                    extra_ldflags=ldflags,
                )
                attempt_rec: dict[str, Any] = {
                    "profile": prof_name,
                    "cflags": cflags,
                    "ldflags": ldflags,
                    "compile_ok": bool(compiled.ok),
                    "compile_rc": compiled.rc,
                }
                if not compiled.ok:
                    attempt_rec["compile_tail"] = str(compiled.output or "")[-800:]
                    attempts.append(attempt_rec)
                    continue
                after_rel = f"bin_after_{prof_name}"
                warm.exec(f"cp /out/{fuzzer} /ws/{after_rel}", timeout=60.0)
                after_bin = ws / after_rel
                if not after_bin.is_file():
                    attempt_rec["error"] = "after_binary_missing"
                    attempts.append(attempt_rec)
                    continue
                after_audit = _compact_audit(auditor.audit(after_bin))
                changes = diff_mitigations(before_audit, after_audit)
                bin_changed = bool(
                    before_audit["file_sha256"]
                    and after_audit["file_sha256"]
                    and before_audit["file_sha256"] != after_audit["file_sha256"]
                )
                benign_after = _run_benign_direct(warm, benign_samples, tag=f"after_{prof_name}")
                ft_after = _probe_benign_ft(warm)
                ft_ok = (
                    ft_before is None
                    or ft_after is None
                    or ft_after >= int(ft_before * 0.90)
                )
                reg_clean = bool(benign_after["all_ok"] and ft_ok)
                attempt_rec.update({
                    "after_audit": after_audit,
                    "mitigation_changes": list(changes),
                    "binary_changed": bin_changed,
                    "benign_after": benign_after,
                    "ft_after": ft_after,
                    "benign_regression_clean": reg_clean,
                })
                attempts.append(attempt_rec)
                if bin_changed and changes and reg_clean:
                    return HardeningVerificationResult(
                        target_id=target_id,
                        project=project,
                        image=image,
                        fuzzer=fuzzer,
                        status="verified",
                        selected_profile=prof_name,
                        before_audit=before_audit,
                        after_audit=after_audit,
                        mitigation_changes=changes,
                        binary_changed=bin_changed,
                        benign_direct_before=benign_before,
                        benign_direct_after=benign_after,
                        ft_baseline_before=ft_before,
                        ft_baseline_after=ft_after,
                        benign_regression_clean=reg_clean,
                        elapsed_seconds=time.perf_counter() - started,
                        attempts=tuple(attempts),
                    )
            return HardeningVerificationResult(
                target_id=target_id,
                project=project,
                image=image,
                fuzzer=fuzzer,
                status="failed",
                before_audit=before_audit,
                benign_direct_before=benign_before,
                ft_baseline_before=ft_before,
                elapsed_seconds=time.perf_counter() - started,
                attempts=tuple(attempts),
                error="no_profile_achieved_verified_mitigation_upgrade",
            )
    except Exception as exc:  # noqa: BLE001
        return HardeningVerificationResult(
            target_id=target_id,
            project=project,
            image=image,
            fuzzer=fuzzer,
            status="failed",
            elapsed_seconds=time.perf_counter() - started,
            attempts=tuple(attempts),
            error=f"{type(exc).__name__}: {exc}",
        )
