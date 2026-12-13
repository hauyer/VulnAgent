"""Offline patch stress gate for real ARVO containers.

The first layer is deterministic and model-free: it mutates the original PoC
(length edges, integer extremes, truncations, duplicated blocks) and runs every
variant against the patched binary.  The second layer starts a short directed
libFuzzer run whose seed corpus is the original PoC plus the variants.  A patch
that only special-cases one input length is expected to fail here.

An optional ``llm_variant_generator`` slot can add semantic variants later; it
is deliberately a caller-injected callable so this module never imports a model
client and never invents a model trace when none was executed.
"""

from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

__all__ = [
    "PatchStressTester",
    "StressResult",
    "StressVariant",
    "build_boundary_variants",
    "looks_like_crash",
]

_CRASH_RE = re.compile(
    r"(AddressSanitizer|runtime error:|SUMMARY:\s*(?:AddressSanitizer|UndefinedBehaviorSanitizer)|"
    r"ERROR:\s*libFuzzer|deadly signal)", re.IGNORECASE)
_MAX_VARIANT_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class StressVariant:
    name: str
    data: bytes
    source: str

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()


def looks_like_crash(output: str, rc: int | None, timed_out: bool = False) -> bool:
    if timed_out:
        return False
    if _CRASH_RE.search(output or ""):
        return True
    return rc is not None and rc != 0


# Kept as a small compatibility alias for callers that used the earlier spelling.
lookstext_crash = looks_like_crash


def _append_variant(
    variants: list[StressVariant],
    seen: set[str],
    *,
    name: str,
    data: bytes,
    source: str,
    limit: int,
) -> None:
    if len(variants) >= limit or not data or len(data) > _MAX_VARIANT_BYTES:
        return
    digest = hashlib.sha256(data).hexdigest()
    if digest in seen:
        return
    seen.add(digest)
    variants.append(StressVariant(name=name, data=data, source=source))


def build_boundary_variants(
    poc: bytes,
    *,
    limit: int = 32,
    integer_offsets: Sequence[int] = (0, 4, 8, 12, 16),
) -> list[StressVariant]:
    """Deterministically derive input-boundary variants from one PoC.

    These are observations, not exploit development: every variant is just a
    bounded mutation of the exact authorized PoC and is executed in the same
    isolated container.  The caller must still enforce the project's target
    authorization.
    """
    raw = bytes(poc or b"")
    if not raw:
        return []
    cap = max(1, min(int(limit), 128))
    variants: list[StressVariant] = []
    seen: set[str] = set()

    for delta in (-2, -1):
        if len(raw) + delta > 0:
            _append_variant(
                variants, seen, name=f"len{delta:+d}", data=raw[:delta],
                source="length", limit=cap)
    for delta in (1, 2):
        _append_variant(
            variants, seen, name=f"len{delta:+d}", data=raw + b"\x00" * delta,
            source="length", limit=cap)
    _append_variant(variants, seen, name="len-empty", data=b"\x00",
                    source="length", limit=cap)
    _append_variant(variants, seen, name="len-double", data=raw * 2,
                    source="length", limit=cap)

    extremes = (0, 1, 0x7F, 0xFF, 0x7FFF, 0xFFFF, 0x7FFFFFFF, 0xFFFFFFFF)

    for numerator, denominator in ((1, 4), (1, 2), (3, 4)):
        keep = max(1, len(raw) * numerator // denominator)
        _append_variant(
            variants, seen, name=f"trunc-{numerator}/{denominator}",
            data=raw[:keep], source="truncation", limit=cap)

    for block in (4, 8, 16, 32):
        if block <= len(raw):
            _append_variant(
                variants, seen, name=f"dup-head-{block}",
                data=raw[:block] + raw, source="duplicate", limit=cap)

    _append_variant(variants, seen, name="tail-zero",
                    data=raw[:-1] + b"\x00", source="tail", limit=cap)
    _append_variant(variants, seen, name="tail-flip",
                    data=raw[:-1] + bytes([raw[-1] ^ 0xFF]), source="tail",
                    limit=cap)

    for offset in integer_offsets:
        if offset < 0 or offset + 4 > len(raw):
            continue
        for value in extremes:
            mutated = bytearray(raw)
            struct.pack_into("<I", mutated, offset, value)
            _append_variant(
                variants, seen, name=f"u32@{offset}=0x{value:08x}",
                data=bytes(mutated), source="integer", limit=cap)
    return variants[:cap]


@dataclass(slots=True)
class StressResult:
    status: str
    variants_total: int = 0
    variants_crashed: int = 0
    bypassed_variants: list[dict[str, Any]] = field(default_factory=list)
    layer_b: dict[str, Any] = field(default_factory=dict)
    original_poc_rc: int | None = None
    patched_compile_rc: int | None = None
    restore_compile_rc: int | None = None
    error: str = ""
    llm_variants: str = "not_configured"

    @property
    def bypassed(self) -> bool:
        return self.status == "bandaid_patch_bypassed"

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": "patch-stress/1",
            "status": self.status,
            "variants_total": self.variants_total,
            "variants_crashed": self.variants_crashed,
            "bypassed_variants": list(self.bypassed_variants),
            "layer_b": dict(self.layer_b),
            "original_poc_rc": self.original_poc_rc,
            "patched_compile_rc": self.patched_compile_rc,
            "restore_compile_rc": self.restore_compile_rc,
            "llm_variants": self.llm_variants,
            "error": self.error,
        }


class PatchStressTester:
    """Apply a patch in a warm container, then try to bypass it.

    ``runtime`` is a started :class:`WarmArvoContainer` (or a compatible test
    double with ``snapshot_src``/``reset_src``/``apply_patch``/``incremental_compile``/
    ``put_bytes``/``run_fuzzer``/``exec``).  The caller owns container shutdown.
    """

    def __init__(
        self,
        runtime: Any,
        *,
        poc_path: str | Path,
        work_dir: str | Path,
        fuzz_seconds: float = 30.0,
        max_variants: int = 32,
        run_timeout: float = 120.0,
        llm_variant_generator: Callable[[str, bytes], Sequence[bytes]] | None = None,
    ) -> None:
        self.runtime = runtime
        self.poc_path = Path(poc_path).resolve()
        self.work_dir = Path(work_dir).resolve()
        self.fuzz_seconds = max(1.0, float(fuzz_seconds))
        self.max_variants = max(1, int(max_variants))
        self.run_timeout = max(5.0, float(run_timeout))
        self.llm_variant_generator = llm_variant_generator

    def _run_variant(self, variant: StressVariant, *, prefix: str) -> dict[str, Any]:
        safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", variant.name).strip("_")
        relative = f"{prefix}_{safe_name or 'variant'}.bin"
        self.runtime.put_bytes(relative, variant.data)
        result = self.runtime.run_fuzzer(
            poc_name=relative, timeout=self.run_timeout)
        crashed = looks_like_crash(result.output, result.rc, result.timed_out)
        crash_path = ""
        if crashed:
            crash_dir = self.work_dir / "crashes"
            crash_dir.mkdir(parents=True, exist_ok=True)
            path = crash_dir / f"{relative}.bin"
            path.write_bytes(variant.data)
            crash_path = str(path.resolve())
        return {
            "name": variant.name,
            "source": variant.source,
            "sha256": variant.sha256,
            "bytes": len(variant.data),
            "rc": result.rc,
            "timed_out": result.timed_out,
            "crashed": crashed,
            "poc_path": crash_path,
            "log_tail": result.output[-1200:] if crashed else "",
        }

    def _directed_fuzz(self, corpus: list[StressVariant]) -> dict[str, Any]:
        for index, variant in enumerate(corpus):
            self.runtime.put_bytes(
                f"stress_corpus/seed_{index:02d}.bin", variant.data)
        command = (
            'eval "$(grep \'^export \' /bin/arvo)"; '
            f"/out/{self.runtime.fuzzer} "
            f"-max_total_time={int(self.fuzz_seconds)} "
            "-rss_limit_mb=2048 -timeout=10 -print_final_stats=1 "
            "/ws/stress_corpus"
        )
        result = self.runtime.exec(command, timeout=self.fuzz_seconds + 60.0)
        return {
            "rc": result.rc,
            "timed_out": result.timed_out,
            "crashed": looks_like_crash(
                result.output, result.rc, result.timed_out),
            "log_tail": result.output[-4000:],
            "corpus": len(corpus),
            "seconds": self.fuzz_seconds,
        }

    def _llm_variants(self, patch_text: str, poc: bytes) -> list[StressVariant]:
        if self.llm_variant_generator is None:
            return []
        try:
            raw = self.llm_variant_generator(patch_text, poc) or ()
        except Exception as exc:  # noqa: BLE001 - an optional layer is unavailable
            self._llm_status = f"error:{type(exc).__name__}"
            return []
        result: list[StressVariant] = []
        seen: set[str] = set()
        for index, item in enumerate(raw):
            data = bytes(item) if isinstance(item, (bytes, bytearray)) else b""
            if not data:
                continue
            digest = hashlib.sha256(data).hexdigest()
            if digest in seen:
                continue
            seen.add(digest)
            result.append(StressVariant(
                name=f"llm-{index:02d}", data=data, source="llm"))
            if len(result) >= self.max_variants:
                break
        self._llm_status = "ok" if result else "empty"
        return result

    def run(
        self,
        patch_text: str,
        *,
        patch_name: str = "stress.patch",
        apply_patch: bool = True,
    ) -> StressResult:
        """Stress the patched build.

        ``apply_patch=False`` is for a warm container whose mounted source tree
        already contains the caller's edits (the investigator writes them in
        place).  In that mode this method never snapshots, applies or resets the
        tree; it only rebuilds and attacks the current state, so caller edits are
        not destroyed.
        """
        if not self.poc_path.is_file():
            return StressResult(status="unavailable", error="poc_missing")
        try:
            poc = self.poc_path.read_bytes()
        except OSError as exc:
            return StressResult(
                status="unavailable", error=f"{type(exc).__name__}: {exc}")
        if not poc:
            return StressResult(status="unavailable", error="poc_empty")
        result = StressResult(status="error")
        restore_ok = True
        try:
            if apply_patch:
                self.runtime.snapshot_src()
                applied = self.runtime.apply_patch(patch_text)
                if not applied.ok:
                    result.status = "patch_apply_failed"
                    result.error = applied.output[-1500:]
                    return result
            compile_result = self.runtime.incremental_compile(
                timeout=self.run_timeout)
            result.patched_compile_rc = compile_result.rc
            if not compile_result.ok:
                result.status = "patched_compile_failed"
                result.error = compile_result.output[-3000:]
                return result
            self.runtime.put_bytes("stress_poc_original.bin", poc)
            original = self.runtime.run_fuzzer(
                poc_name="stress_poc_original.bin", timeout=self.run_timeout)
            result.original_poc_rc = original.rc
            if looks_like_crash(original.output, original.rc, original.timed_out):
                result.status = "patch_ineffective"
                result.error = "original_poc_still_crashes"
                return result

            variants = build_boundary_variants(poc, limit=self.max_variants)
            llm_variants = self._llm_variants(patch_text, poc)
            if self.llm_variant_generator is not None:
                result.llm_variants = getattr(self, "_llm_status", "unknown")
            variants.extend(llm_variants)
            result.variants_total = len(variants)
            for variant in variants:
                outcome = self._run_variant(variant, prefix="stress")
                if outcome["crashed"]:
                    result.variants_crashed += 1
                    result.bypassed_variants.append(outcome)
            layer_b = self._directed_fuzz(variants[: self.max_variants])
            result.layer_b = layer_b
            if result.bypassed_variants or layer_b["crashed"]:
                result.status = "bandaid_patch_bypassed"
            else:
                result.status = "clean"
            return result
        except Exception as exc:  # noqa: BLE001 - container plumbing failure
            result.status = "error"
            result.error = f"{type(exc).__name__}: {exc}"
            return result
        finally:
            if not apply_patch:
                # The tree belongs to the caller; nothing to restore.
                restore_ok = True
            else:
                try:
                    self.runtime.reset_src()
                    restored = self.runtime.incremental_compile(
                        timeout=self.run_timeout)
                    result.restore_compile_rc = restored.rc
                    restore_ok = restored.ok
                except Exception as exc:  # noqa: BLE001 - recorded, not hidden
                    result.error = (
                        result.error + "; " if result.error else ""
                    ) + f"restore:{type(exc).__name__}: {exc}"
            if not restore_ok and not result.error:
                result.error = "restore_failed"
            if not restore_ok and result.status in {
                "clean", "bandaid_patch_bypassed",
            }:
                # A contaminated workspace cannot be reported as a clean gate.
                result.status = "restore_failed"
