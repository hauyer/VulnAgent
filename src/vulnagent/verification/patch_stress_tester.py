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
import json
import posixpath
import re
import struct
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

__all__ = [
    "CLEAN_STRESS_STATUSES",
    "PatchStressTester",
    "StressResult",
    "StressVariant",
    "build_boundary_variants",
    "build_crash_semantic_variants",
    "classify_crash_kind",
    "extract_crash_signature",
    "looks_like_crash",
    "make_overlay_baseline_replayer",
    "patched_code_tokens",
]

#: Statuses that mean the patched build survived every deterministic gate.
#: ``clean_with_preexisting_note`` is only granted after a same-input replay on
#: the pristine baseline proves the Layer-B crash is an unrelated, already
#: present bug (see PatchStressTester v3 differential attribution).
CLEAN_STRESS_STATUSES = frozenset({"clean", "clean_with_preexisting_note"})

_DEDUP_TOKEN_RE = re.compile(r"^\s*DEDUP_TOKEN:\s*(\S+)", re.MULTILINE)
_TEST_UNIT_RE = re.compile(r"Test unit written to\s+(\S+)")
_PATCH_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]{2,}\b")


def extract_crash_signature(log_text: str) -> dict[str, str]:
    """Canonical sanitizer crash signature (shared by loop + stress gate v3).

    Returns ``{error_kind, top_file, top_func, dedup_token, canonical}`` or an
    empty dict when the log carries no attributable sanitizer crash.
    """
    from vulnagent.verification.patch_investigator import parse_asan_stacks

    text = str(log_text or "")
    if not text.strip():
        return {}
    parsed = parse_asan_stacks(text)
    error_kind = str(parsed.get("error_kind") or "").strip().lower()
    if not error_kind:
        asan_err = re.search(
            r"ERROR:\s*(?:AddressSanitizer|UndefinedBehaviorSanitizer|LeakSanitizer):\s*([^\s(]+)",
            text,
        )
        if asan_err:
            error_kind = asan_err.group(1).strip().lower()
    crash_frames = list(parsed.get("crash_frames") or parsed.get("crash_stack") or [])
    top_func = ""
    top_file = ""
    for fr in crash_frames:
        f_file = str(fr.get("file") or "")
        f_func = str(fr.get("function") or "")
        if not f_file or "llvm-project" in f_file or "asan" in f_file.lower():
            continue
        top_func = f_func.strip()
        top_file = posixpath.basename(f_file.replace("\\", "/"))
        break
    if not top_func and crash_frames:
        top_func = str(crash_frames[0].get("function") or "").strip()
        top_file = posixpath.basename(
            str(crash_frames[0].get("file") or "").replace("\\", "/"))
    dedup_match = _DEDUP_TOKEN_RE.search(text)
    dedup_token = dedup_match.group(1).strip() if dedup_match else ""
    if (
        not dedup_token
        or dedup_token.startswith((
            "printf_common", "__interceptor_", "__asan_", "sanitizer_",
            "raise--abort", "abort--", "__assert_fail",
        ))
    ):
        proj_funcs = [
            str(fr.get("function") or "").strip()
            for fr in crash_frames
            if str(fr.get("file") or "")
            and "llvm-project" not in str(fr.get("file") or "")
            and "asan" not in str(fr.get("file") or "").lower()
            and str(fr.get("function") or "").strip()
        ]
        if proj_funcs:
            dedup_token = "--".join(proj_funcs[:3])
    if not error_kind and not top_func and not dedup_token:
        return {}
    canonical = f"{error_kind}|{top_file}:{top_func}|{dedup_token}"
    return {
        "error_kind": error_kind,
        "top_file": top_file,
        "top_func": top_func,
        "dedup_token": dedup_token,
        "canonical": canonical,
    }


def patched_code_tokens(patch_text: str) -> frozenset[str]:
    """Identifiers named by a unified diff (hunk context + changed lines).

    Used only as a conservative "the crash frame sits in code this patch
    touches" check: if the crashing function is named anywhere in the diff we
    refuse to attribute the crash to a preexisting unrelated bug.
    """
    tokens: set[str] = set()
    for line in str(patch_text or "").splitlines():
        if line.startswith(("+++", "---", "diff ", "index ")):
            continue
        if line.startswith("@@"):
            parts = line.split("@@", 2)
            body = parts[2] if len(parts) >= 3 else ""
        elif line.startswith(("+", "-", " ")):
            body = line[1:]
        else:
            continue
        tokens.update(_PATCH_IDENT_RE.findall(body))
    return frozenset(tokens)

_CRASH_RE = re.compile(
    r"(AddressSanitizer|runtime error:|SUMMARY:\s*(?:AddressSanitizer|UndefinedBehaviorSanitizer)|"
    r"ERROR:\s*libFuzzer|deadly signal)", re.IGNORECASE)
_CRASH_KINDS = ("buffer-overflow", "use-after-free", "integer-overflow")
_CRASH_KIND_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("use-after-free", (
        "heap-use-after-free", "stack-use-after-free", "use-after-free")),
    ("integer-overflow", (
        "signed-integer-overflow", "unsigned-integer-overflow",
        "integer-overflow", "shift-exponent", "runtime error:")),
    ("buffer-overflow", (
        "heap-buffer-overflow", "stack-buffer-overflow",
        "global-buffer-overflow", "buffer-overflow",
        "container-overflow")),
)
_MAX_VARIANT_BYTES = 16 * 1024 * 1024


def classify_crash_kind(crash_log: str) -> str:
    """Map a real ASan/UBSan report to one mutation strategy family."""
    text = str(crash_log or "").lower()
    for kind, markers in _CRASH_KIND_PATTERNS:
        if any(marker in text for marker in markers):
            return kind
    return ""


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


def build_crash_semantic_variants(
    poc: bytes,
    *,
    crash_kind: str,
    limit: int = 32,
    integer_offsets: Sequence[int] = (0, 4, 8, 12, 16),
) -> list[StressVariant]:
    """Crash-semantics-aware boundary variants (PatchStressTester v2).

    The base boundary set stays unchanged; when the real sanitizer report says
    what class of defect exists, additional length-field, truncation and block
    mutation variants target the invariants that class depends on.
    """
    raw = bytes(poc or b"")
    if not raw:
        return []
    kind = str(crash_kind or "").strip().lower()
    if kind not in _CRASH_KINDS:
        return []
    cap = max(1, min(int(limit), 128))
    variants: list[StressVariant] = []
    seen: set[str] = set()
    length = len(raw)

    def add_u32(offset: int, value: int, *, label: str = "len32") -> None:
        if offset < 0 or offset + 4 > length:
            return
        if value < 0 or value > 0xFFFFFFFF:
            return
        mutated = bytearray(raw)
        struct.pack_into("<I", mutated, offset, int(value))
        _append_variant(
            variants, seen, name=f"sem-{label}@{offset}=0x{int(value):08x}",
            data=bytes(mutated), source=f"semantic:{kind}", limit=cap)

    def add_u16(offset: int, value: int, *, label: str = "len16") -> None:
        if offset < 0 or offset + 2 > length:
            return
        if value < 0 or value > 0xFFFF:
            return
        mutated = bytearray(raw)
        struct.pack_into("<H", mutated, offset, int(value))
        _append_variant(
            variants, seen, name=f"sem-{label}@{offset}=0x{int(value):04x}",
            data=bytes(mutated), source=f"semantic:{kind}", limit=cap)

    def add_block(name: str, data: bytes) -> None:
        _append_variant(
            variants, seen, name=f"sem-block-{name}", data=data,
            source=f"semantic:{kind}:block", limit=cap)

    half = max(1, length // 2)
    # Deliberately use block sizes/length cuts distinct from the legacy core
    # variants so every semantic slot spends budget on a genuinely new input.
    head_block = raw[: min(6, length)]
    tail_block = raw[-min(6, length):]

    if kind == "buffer-overflow":
        # Declared length fields versus real payload length: 0/1/2/len±1/0xffff.
        for value in (0, 1, 2, length - 1, length + 1, 0xFFFF):
            add_u32(0, value)
        # Stream cuts and repeated/interleaved blocks exercise over-reads; they
        # are placed before secondary offsets so the default 24-variant budget
        # always covers length, truncation and block categories.
        _append_variant(
            variants, seen, name="sem-trunc-third",
            data=raw[: max(1, length // 3)],
            source=f"semantic:{kind}:truncation", limit=cap)
        add_block("repeat-head", head_block + raw)
        add_block("interleave-half", raw[:half] + raw[:half // 2] + raw[half:])
        for value in (0, 1, 0xFFFF):
            add_u16(0, value)
        _append_variant(
            variants, seen, name="sem-trunc-half", data=raw[:half],
            source=f"semantic:{kind}:truncation", limit=cap)
        add_block("repeat-tail", raw + tail_block)
        add_block("swap-halves", raw[half:] + raw[:half])
        for offset in (4, 8, 12):
            for value in (0, 1, length - 1, length + 1, 0xFFFF):
                add_u32(offset, value)
            for value in (0, 1, 0xFFFF):
                add_u16(offset, value)
    elif kind == "use-after-free":
        # Duplicated/interleaved blocks and early cuts provoke double-release
        # and stale-pointer reuse on inputs that the original PoC only reaches
        # once.
        add_block("repeat-head", head_block + raw)
        add_block("repeat-tail", raw + tail_block)
        add_block("repeat-whole", raw + raw[:half])
        add_block("interleave-half", raw[:half] + raw[:half // 2] + raw[half:])
        add_block("swap-halves", raw[half:] + raw[:half])
        _append_variant(
            variants, seen, name="sem-trunc-third",
            data=raw[: max(1, length // 3)],
            source=f"semantic:{kind}:truncation", limit=cap)
        _append_variant(
            variants, seen, name="sem-trunc-cut4",
            data=raw[: max(1, length - 4)],
            source=f"semantic:{kind}:truncation", limit=cap)
        add_u32(0, 0)
        add_u32(0, 1)
        add_u32(0, length + 1)
        add_u32(0, 0xFFFF)
        for offset in (4, 8, 12):
            for value in (0, 1, length + 1, 0xFFFF):
                add_u32(offset, value)
    elif kind == "integer-overflow":
        extremes = (
            0, 1, 2, length - 1, length + 1,
            0x7FFF, 0xFFFF, 0x7FFFFFFF, 0xFFFFFFFF,
        )
        for value in extremes:
            add_u32(0, value)
        _append_variant(
            variants, seen, name="sem-trunc-cut4",
            data=raw[: max(1, length - 4)],
            source=f"semantic:{kind}:truncation", limit=cap)
        add_block("repeat-head", head_block + raw)
        add_block("interleave-half", raw[:half] + raw[:half // 2] + raw[half:])
        for value in (0, 1, 2, length - 1, length + 1, 0xFFFF):
            add_u16(0, value)
        for offset in integer_offsets:
            if offset == 0:
                continue
            for value in (0, 1, 2, length - 1, length + 1,
                          0x7FFF, 0xFFFF, 0x7FFFFFFF, 0xFFFFFFFF):
                add_u32(offset, value)
            for value in (0, 1, length + 1, 0xFFFF):
                add_u16(offset, value)
    return variants[:cap]


def build_boundary_variants(
    poc: bytes,
    *,
    limit: int = 32,
    integer_offsets: Sequence[int] = (0, 4, 8, 12, 16),
    crash_kind: str = "",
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

    semantic_kind = str(crash_kind or "").strip().lower()
    if semantic_kind in _CRASH_KINDS:
        for variant in build_crash_semantic_variants(
                raw, crash_kind=semantic_kind, limit=cap,
                integer_offsets=integer_offsets):
            _append_variant(
                variants, seen, name=variant.name, data=variant.data,
                source=variant.source, limit=cap)

    extremes = (0, 1, 0x7F, 0xFF, 0x7FFF, 0xFFFF, 0x7FFFFFFF, 0xFFFFFFFF)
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
    crash_kind: str = ""
    semantic_variants_total: int = 0
    differential: dict[str, Any] = field(default_factory=dict)
    identity_binding: dict[str, Any] = field(default_factory=dict)

    @property
    def bypassed(self) -> bool:
        return self.status == "bandaid_patch_bypassed"

    @property
    def clean(self) -> bool:
        """True only for a patch that survived Layer A and Layer B."""
        return self.status in CLEAN_STRESS_STATUSES

    def as_dict(self) -> dict[str, Any]:
        payload = {
            "schema": "patch-stress/3",
            "status": self.status,
            "variants_total": self.variants_total,
            "variants_crashed": self.variants_crashed,
            "bypassed_variants": list(self.bypassed_variants),
            "layer_b": dict(self.layer_b),
            "original_poc_rc": self.original_poc_rc,
            "patched_compile_rc": self.patched_compile_rc,
            "restore_compile_rc": self.restore_compile_rc,
            "llm_variants": self.llm_variants,
            "crash_kind": self.crash_kind,
            "semantic_variants_total": self.semantic_variants_total,
            "differential": dict(self.differential),
            "error": self.error,
        }
        if self.identity_binding:
            payload["identity_binding"] = dict(self.identity_binding)
        return payload


def _extract_crash_log_excerpt(output: str, *, max_chars: int = 2800) -> str:
    """Keep sanitizer ERROR header + stack frames + SUMMARY, stripping shadow-byte hex dumps.

    Raw ``output[-1200:]`` typically captured only ASan's 1.6KB shadow-byte legend,
    leaving downstream repair feedback completely blind to the crashing variant's
    stack trace.
    """
    text = str(output or "")
    if not text:
        return ""
    header_m = re.search(
        r"(?:==\d+==ERROR:|ERROR:\s*\w+Sanitizer|runtime error:|Assertion\s+`|"
        r"AddressSanitizer:|UndefinedBehaviorSanitizer:|MemorySanitizer:)",
        text,
    )
    if header_m is None:
        return text[-max_chars:]
    line_start = text.rfind("\n", 0, header_m.start())
    body = text[line_start + 1 if line_start >= 0 else 0 :]
    shadow_m = re.search(r"(?m)^Shadow bytes around\b", body)
    if shadow_m is not None:
        # Preserve any SUMMARY line even if emitted after shadow bytes.
        summary_m = re.search(r"(?m)^SUMMARY:.*$", body[shadow_m.start() :])
        body = body[: shadow_m.start()].rstrip()
        if summary_m is not None:
            body = body + "\n" + summary_m.group(0)
    if len(body) > max_chars:
        body = body[: max_chars - 24].rstrip() + "\n...[crash log truncated]"
    return body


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
        compile_timeout: float | None = None,
        already_compiled: bool = False,
        llm_variant_generator: Callable[[str, bytes], Sequence[bytes]] | None = None,
        crash_kind: str = "",
        crash_log: str = "",
        baseline_replayer: Callable[[bytes, str], tuple[int | None, str, bool] | None] | None = None,
        identity_context: Mapping[str, Any] | None = None,
    ) -> None:
        self.runtime = runtime
        self.poc_path = Path(poc_path).resolve()
        self.work_dir = Path(work_dir).resolve()
        self.fuzz_seconds = max(1.0, float(fuzz_seconds))
        self.max_variants = max(1, int(max_variants))
        self.run_timeout = max(5.0, float(run_timeout))
        self.compile_timeout = (
            max(5.0, float(compile_timeout))
            if compile_timeout is not None
            else self.run_timeout
        )
        self.already_compiled = bool(already_compiled)
        self.llm_variant_generator = llm_variant_generator
        self.baseline_replayer = baseline_replayer
        self.identity_context = dict(identity_context or {})
        self.original_signature = extract_crash_signature(crash_log)
        self._crash_unit: bytes = b""
        detected = classify_crash_kind(crash_log)
        explicit = str(crash_kind or "").strip().lower()
        if explicit in _CRASH_KINDS:
            self.crash_kind = explicit
        elif detected:
            self.crash_kind = detected
        else:
            self.crash_kind = ""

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
            "crash_signature": extract_crash_signature(result.output) if crashed else {},
            "log_tail": _extract_crash_log_excerpt(result.output, max_chars=2800) if crashed else "",
        }

    def _read_runtime_bytes(self, relative: str) -> bytes:
        rel = str(relative or "").replace("\\", "/").strip("/")
        if not rel or ".." in rel.split("/"):
            return b""
        files = getattr(self.runtime, "files", None)
        if isinstance(files, dict):
            for key in (rel, "/ws/" + rel):
                value = files.get(key)
                if isinstance(value, (bytes, bytearray)):
                    return bytes(value)
        work_dir = getattr(self.runtime, "work_dir", None)
        if work_dir is not None:
            path = Path(work_dir) / rel
            try:
                if path.is_file():
                    return path.read_bytes()
            except OSError:
                return b""
        return b""

    def _locate_crash_unit(self, output: str) -> dict[str, Any]:
        match = _TEST_UNIT_RE.search(output or "")
        candidates: list[str] = []
        if match:
            raw = match.group(1).strip().strip("'\"")
            rel = raw[len("/ws/"):] if raw.startswith("/ws/") else raw.lstrip("./")
            candidates.append(rel)
        work_dir = getattr(self.runtime, "work_dir", None)
        if work_dir is not None:
            crash_dir = Path(work_dir) / "stress_crash"
            try:
                if crash_dir.is_dir():
                    found = sorted(p for p in crash_dir.iterdir() if p.is_file())
                    if found:
                        candidates.append(f"stress_crash/{found[0].name}")
            except OSError:
                pass
        for rel in candidates:
            data = self._read_runtime_bytes(rel)
            if data:
                self._crash_unit = data
                return {
                    "crash_unit_path": rel,
                    "crash_unit_sha256": hashlib.sha256(data).hexdigest(),
                    "crash_unit_bytes": len(data),
                }
        return {}

    def _directed_fuzz(self, corpus: list[StressVariant]) -> dict[str, Any]:
        for index, variant in enumerate(corpus):
            self.runtime.put_bytes(
                f"stress_corpus/seed_{index:02d}.bin", variant.data)
        try:
            # A stale artifact from an earlier round must never be attributed
            # to this round's crash.
            self.runtime.exec(
                "mkdir -p /ws/stress_crash && rm -f /ws/stress_crash/*",
                timeout=30.0)
        except Exception:  # noqa: BLE001 - artifact dir is best effort
            pass
        command = (
            'eval "$(grep \'^export \' /bin/arvo)"; '
            f"/out/{self.runtime.fuzzer} "
            f"-max_total_time={int(self.fuzz_seconds)} "
            "-rss_limit_mb=2048 -timeout=10 -print_final_stats=1 "
            "-artifact_prefix=/ws/stress_crash/ "
            "/ws/stress_corpus"
        )
        result = self.runtime.exec(command, timeout=self.fuzz_seconds + 60.0)
        crashed = looks_like_crash(result.output, result.rc, result.timed_out)
        layer_b: dict[str, Any] = {
            "rc": result.rc,
            "timed_out": result.timed_out,
            "crashed": crashed,
            "log_tail": _extract_crash_log_excerpt(result.output, max_chars=4000) if crashed else result.output[-4000:],
            "corpus": len(corpus),
            "seconds": self.fuzz_seconds,
        }
        self._crash_unit = b""
        if crashed:
            layer_b["crash_signature"] = extract_crash_signature(result.output)
            layer_b.update(self._locate_crash_unit(result.output))
        return layer_b

    @staticmethod
    def _signatures_equal(left: dict[str, Any], right: dict[str, Any]) -> bool:
        if not left or not right:
            return False
        canonical = str(left.get("canonical") or "")
        return bool(canonical) and canonical == str(right.get("canonical") or "")

    def _replay_pristine(
        self, crash_unit: bytes, patch_text: str, apply_patch: bool,
    ) -> dict[str, Any]:
        """Run the exact Layer-B crash unit against the pristine baseline."""
        if self.baseline_replayer is not None:
            try:
                outcome = self.baseline_replayer(
                    crash_unit, "stress_replay_crash_unit.bin")
            except Exception as exc:  # noqa: BLE001 - attribution stays strict
                return {
                    "available": False,
                    "reason": f"baseline_replayer_error:{type(exc).__name__}",
                }
            if outcome is None:
                return {"available": False, "reason": "baseline_replayer_unavailable"}
            rc, output, timed_out = outcome
            return {
                "available": True, "rc": rc, "output": str(output or ""),
                "timed_out": bool(timed_out),
            }
        if not apply_patch:
            # The caller owns a tree that already holds its edits; reverting it
            # here would destroy caller state.
            return {"available": False, "reason": "baseline_unavailable_caller_owned_tree"}
        try:
            self.runtime.reset_src()
            compiled = self.runtime.incremental_compile(timeout=self.compile_timeout)
            if not getattr(compiled, "ok", compiled.rc == 0):
                return {
                    "available": False, "reason": "baseline_compile_failed",
                    "baseline_compile_rc": compiled.rc,
                }
            self.runtime.put_bytes("stress_replay_crash_unit.bin", crash_unit)
            replay = self.runtime.run_fuzzer(
                poc_name="stress_replay_crash_unit.bin", timeout=self.run_timeout)
            return {
                "available": True, "rc": replay.rc,
                "output": str(replay.output or ""),
                "timed_out": bool(replay.timed_out),
                "baseline_compile_rc": compiled.rc,
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "available": False,
                "reason": f"baseline_replay_error:{type(exc).__name__}",
            }

    def _deterministic_corpus_run(self, corpus_rel: str) -> dict[str, Any]:
        command = (
            'eval "$(grep \'^export \' /bin/arvo)"; '
            f"/out/{self.runtime.fuzzer} "
            f"-seed=1 -runs=0 -rss_limit_mb=2048 -timeout=10 -print_final_stats=1 "
            f"/ws/{corpus_rel}"
        )
        result = self.runtime.exec(command, timeout=self.fuzz_seconds + 120.0)
        return {
            "rc": result.rc,
            "timed_out": result.timed_out,
            "output": str(result.output or ""),
            "crashed": looks_like_crash(result.output, result.rc, result.timed_out),
        }

    def _pristine_stateful_fuzz_witness(
        self,
        corpus_rel: str,
        target_sig: dict[str, Any],
        patch_text: str,
    ) -> dict[str, Any]:
        """Search for a constructive pristine-baseline witness of a stateful Layer-B crash.

        Soundness invariant: runs strictly on the **pristine unpatched** binary over
        the original-bug-quarantined corpus using up to 3 deterministic seeds.
        Only an exact canonical Sanitizer signature match (`baseline_sig == target_sig`)
        that is strictly distinct from ``original_signature`` and shares ZERO project
        stack frames with ``patched_code_tokens(patch_text)`` qualifies as a witness.
        Any mismatch, non-crash, original-bug recurrence, or patched-frame overlap
        fails closed.
        """
        out: dict[str, Any] = {
            "attempted": False,
            "matched": False,
            "seeds_tried": [],
            "reason": "",
        }
        if not target_sig or not str(target_sig.get("canonical") or ""):
            out["reason"] = "layer_b_signature_unavailable"
            return out
        if self.original_signature and self._signatures_equal(target_sig, self.original_signature):
            out["reason"] = "layer_b_matches_original_signature"
            return out
        tokens = patched_code_tokens(patch_text)
        sig_funcs: set[str] = set()
        if target_sig.get("top_func"):
            sig_funcs.add(str(target_sig["top_func"]))
        dedup = str(target_sig.get("dedup_token") or "")
        for part in dedup.split("--"):
            p = part.strip()
            if p:
                sig_funcs.add(p)
        overlap = sorted(fn for fn in sig_funcs if fn in tokens)
        if overlap:
            out["patched_frame_overlap"] = overlap
            out["reason"] = "layer_b_frame_in_patched_code"
            return out
        per_seed_secs = max(5, min(20, int(self.fuzz_seconds)))
        out["attempted"] = True
        self.work_dir.mkdir(parents=True, exist_ok=True)
        for seed in (1, 2, 3):
            out["seeds_tried"].append(seed)
            cmd = (
                'eval "$(grep \'^export \' /bin/arvo)"; '
                f"/out/{self.runtime.fuzzer} "
                f"-seed={seed} -max_total_time={per_seed_secs} "
                "-rss_limit_mb=2048 -timeout=10 -print_final_stats=1 "
                f"/ws/{corpus_rel}"
            )
            res = self.runtime.exec(cmd, timeout=per_seed_secs + 60.0)
            crashed = looks_like_crash(res.output, res.rc, res.timed_out)
            sig = extract_crash_signature(res.output) if crashed else {}
            if crashed and sig and self._signatures_equal(sig, target_sig):
                log_path = self.work_dir / f"stateful_baseline_fuzz_seed{seed}.log"
                log_path.write_text(str(res.output or ""), encoding="utf-8", errors="replace")
                out["matched"] = True
                out["matched_seed"] = seed
                out["baseline_fuzz_rc"] = res.rc
                out["baseline_fuzz_signature"] = sig
                out["baseline_fuzz_log"] = str(log_path.resolve())
                out["reason"] = "pristine_bounded_fuzz_reproduced_exact_layer_b_signature"
                return out
        out["reason"] = "pristine_bounded_fuzz_did_not_reproduce_layer_b_signature"
        return out

    def _attribute_stateful_corpus(
        self, layer_b: dict[str, Any], patch_text: str,
        corpus: Sequence[StressVariant], *, apply_patch: bool,
    ) -> dict[str, Any]:
        """Corpus-level differential for a crash that only occurs after prior inputs.

        Step 1 already proved the single crash unit does not reproduce on the
        patched build.  Step 2 isolates a corpus subset that does not directly
        trigger the original bug on the pristine baseline, then runs the exact
        same ordered corpus with ``-seed=1 -runs=0`` on baseline and patched.
        """
        differential: dict[str, Any] = {
            "schema": "patch-stress-differential/1",
            "attribution": "stateful_unverified_regression",
            "stateful_corpus_crash": True,
            "original_signature": dict(self.original_signature),
            "layer_b_signature": dict(layer_b.get("crash_signature") or {}),
            "reason": "",
        }
        if not corpus:
            differential["reason"] = "layer_b_corpus_empty"
            return differential
        use_overlay_swap = False
        patched_tar = "/ws/stress_stateful_patched_tree.tar"
        project = str(getattr(self.runtime, "project", "") or "")
        if not apply_patch:
            rt_work_dir = Path(getattr(self.runtime, "work_dir", "") or "")
            snapshot = str(getattr(self.runtime, "_snapshot_name", "") or "")
            if (
                self.baseline_replayer is not None
                and project
                and snapshot
                and (rt_work_dir / snapshot).is_file()
            ):
                use_overlay_swap = True
                differential["baseline_swap_mode"] = "overlay_tar_swap"
            else:
                differential["reason"] = "stateful_baseline_unavailable"
                return differential
        swapped_out = False
        try:
            if use_overlay_swap:
                saved = self.runtime.exec(
                    f"cd /src/{project} && tar --exclude=.git -cf {patched_tar} .",
                    timeout=300.0,
                )
                if not getattr(saved, "ok", getattr(saved, "rc", 1) == 0):
                    differential["reason"] = "patched_tree_backup_failed"
                    return differential
                swapped_out = True
            self.runtime.reset_src()
            compiled = self.runtime.incremental_compile(timeout=self.compile_timeout)
            differential["baseline_compile_rc"] = compiled.rc
            if not getattr(compiled, "ok", compiled.rc == 0):
                differential["reason"] = "baseline_compile_failed"
                return differential
            kept: list[StressVariant] = []
            excluded: list[str] = []
            for index, item in enumerate(corpus):
                self.runtime.put_bytes("stress_state_unit.bin", item.data)
                probe = self.runtime.run_fuzzer(
                    poc_name="stress_state_unit.bin", timeout=self.run_timeout)
                crashed = looks_like_crash(
                    probe.output, probe.rc, probe.timed_out)
                sig = extract_crash_signature(probe.output) if crashed else {}
                if crashed and self._signatures_equal(sig, self.original_signature):
                    excluded.append(item.name)
                    continue
                kept.append(item)
            differential["corpus_total"] = len(corpus)
            differential["corpus_kept"] = len(kept)
            differential["corpus_excluded_for_original_signature"] = excluded
            if not kept:
                differential["reason"] = "empty_corpus_after_original_isolation"
                return differential
            self.runtime.exec(
                "rm -rf /ws/stress_state_corpus && mkdir -p /ws/stress_state_corpus",
                timeout=30.0)
            manifest: list[dict[str, Any]] = []
            for index, item in enumerate(kept):
                rel = f"stress_state_corpus/seed_{index:02d}.bin"
                self.runtime.put_bytes(rel, item.data)
                manifest.append({
                    "file": rel, "name": item.name, "sha256": item.sha256,
                    "bytes": len(item.data),
                })
            # Also include newly discovered Layer-B corpus units (up to 16) that do not
            # themselves trigger ``original_signature`` on the pristine baseline, so
            # stateful multi-input sequences discovered during Layer-B fuzzing are
            # faithfully replayed on both baseline and patched builds.
            kept_shas = {item.sha256 for item in kept}
            if self._crash_unit:
                kept_shas.add(hashlib.sha256(self._crash_unit).hexdigest())
            extra_added = 0
            rt_corpus_dir = Path(getattr(self.runtime, "work_dir", "") or "") / "stress_corpus"
            if rt_corpus_dir.is_dir():
                for extra_file in sorted(rt_corpus_dir.iterdir()):
                    if extra_added >= 16:
                        break
                    if not extra_file.is_file() or extra_file.name.startswith("seed_"):
                        continue
                    try:
                        edata = extra_file.read_bytes()
                    except OSError:
                        continue
                    if not edata or len(edata) > 512 * 1024:
                        continue
                    esha = hashlib.sha256(edata).hexdigest()
                    if esha in kept_shas:
                        continue
                    kept_shas.add(esha)
                    self.runtime.put_bytes("stress_state_unit.bin", edata)
                    eprobe = self.runtime.run_fuzzer(
                        poc_name="stress_state_unit.bin", timeout=self.run_timeout)
                    ecrashed = looks_like_crash(
                        eprobe.output, eprobe.rc, eprobe.timed_out)
                    esig = extract_crash_signature(eprobe.output) if ecrashed else {}
                    if ecrashed and self._signatures_equal(esig, self.original_signature):
                        excluded.append(f"layer_b:{extra_file.name}")
                        continue
                    erel = f"stress_state_corpus/lb_{extra_added:02d}.bin"
                    self.runtime.put_bytes(erel, edata)
                    manifest.append({
                        "file": erel,
                        "name": f"layer_b:{extra_file.name}",
                        "sha256": esha,
                        "bytes": len(edata),
                    })
                    extra_added += 1
            if extra_added:
                differential["layer_b_extra_corpus_added"] = extra_added
            # Also append the exact Layer-B crash unit when it is not already in
            # ``kept`` and does not itself trigger ``original_signature`` on the
            # pristine baseline, so stateful replays actually exercise the unit
            # that triggered the crash in context.
            if self._crash_unit:
                cu_sha = hashlib.sha256(self._crash_unit).hexdigest()
                if all(item.sha256 != cu_sha for item in kept):
                    self.runtime.put_bytes("stress_state_unit.bin", self._crash_unit)
                    cu_probe = self.runtime.run_fuzzer(
                        poc_name="stress_state_unit.bin", timeout=self.run_timeout)
                    cu_crashed = looks_like_crash(
                        cu_probe.output, cu_probe.rc, cu_probe.timed_out)
                    cu_sig = (
                        extract_crash_signature(cu_probe.output) if cu_crashed else {}
                    )
                    if not (cu_crashed and self._signatures_equal(cu_sig, self.original_signature)):
                        cu_rel = "stress_state_corpus/zz_crash_unit.bin"
                        self.runtime.put_bytes(cu_rel, self._crash_unit)
                        manifest.append({
                            "file": cu_rel,
                            "name": "layer_b_crash_unit",
                            "sha256": cu_sha,
                            "bytes": len(self._crash_unit),
                        })
                        differential["crash_unit_appended"] = True
                    else:
                        differential["crash_unit_excluded_for_original_signature"] = True
            baseline_run = self._deterministic_corpus_run("stress_state_corpus")
            self.work_dir.mkdir(parents=True, exist_ok=True)
            baseline_log = self.work_dir / "stateful_baseline_corpus.log"
            baseline_log.write_text(baseline_run["output"], encoding="utf-8", errors="replace")
            differential["baseline_corpus_rc"] = baseline_run["rc"]
            baseline_sig = (
                extract_crash_signature(baseline_run["output"])
                if baseline_run["crashed"] else {})
            differential["baseline_corpus_signature"] = baseline_sig
            # While the pristine unpatched baseline is already compiled on disk,
            # if `-runs=0` did not crash on baseline, probe whether the pristine
            # binary itself hits the exact Layer-B non-original, non-patched-frame
            # signature under deterministic bounded fuzzing on the quarantined corpus.
            pristine_witness: dict[str, Any] = {}
            if not baseline_run["crashed"]:
                pristine_witness = self._pristine_stateful_fuzz_witness(
                    "stress_state_corpus",
                    dict(layer_b.get("crash_signature") or {}),
                    patch_text,
                )
                differential["pristine_fuzz_witness"] = pristine_witness
            if use_overlay_swap:
                reapplied = self.runtime.exec(
                    f"cd /src/{project} && find . -mindepth 1 -maxdepth 1 ! -name .git "
                    f"-exec rm -rf {{}} + && "
                    f"(tar -xf {patched_tar} --overwrite --no-overwrite-dir 2>/dev/null "
                    f"|| tar -xf {patched_tar} --no-overwrite-dir)",
                    timeout=300.0,
                )
            else:
                reapplied = self.runtime.apply_patch(patch_text)
            differential["reapply_ok"] = bool(
                getattr(reapplied, "ok", getattr(reapplied, "rc", 1) == 0))
            if not differential["reapply_ok"]:
                differential["reason"] = "patched_reapply_failed"
                return differential
            swapped_out = False
            recompiled = self.runtime.incremental_compile(timeout=self.compile_timeout)
            differential["patched_recompile_rc"] = recompiled.rc
            if not getattr(recompiled, "ok", recompiled.rc == 0):
                differential["reason"] = "patched_recompile_failed"
                return differential
            patched_run = self._deterministic_corpus_run("stress_state_corpus")
            patched_log = self.work_dir / "stateful_patched_corpus.log"
            patched_log.write_text(patched_run["output"], encoding="utf-8", errors="replace")
            manifest_path = self.work_dir / "stateful_corpus_manifest.json"
            manifest_path.write_text(
                __import__("json").dumps(manifest, ensure_ascii=False, indent=2),
                encoding="utf-8")
            differential["patched_corpus_rc"] = patched_run["rc"]
            differential["patched_corpus_log"] = str(patched_log.resolve())
            differential["baseline_corpus_log"] = str(baseline_log.resolve())
            differential["corpus_manifest"] = str(manifest_path.resolve())
            patched_sig = (
                extract_crash_signature(patched_run["output"])
                if patched_run["crashed"] else {})
            differential["patched_corpus_signature"] = patched_sig
            if not patched_run["crashed"]:
                if pristine_witness.get("matched"):
                    differential["same_as_original_crash"] = False
                    differential["top_func_in_patched_code"] = False
                    differential["stateful_witness_mode"] = (
                        "pristine_bounded_fuzz_signature_match"
                    )
                    differential["attribution"] = "preexisting_stateful_unrelated_bug"
                    differential["reason"] = (
                        "pristine_bounded_fuzz_reproduced_exact_layer_b_signature"
                    )
                    return differential
                if pristine_witness.get("reason") == "layer_b_frame_in_patched_code":
                    differential["top_func_in_patched_code"] = True
                    differential["attribution"] = "bandaid_patch_bypassed"
                    differential["reason"] = "layer_b_frame_in_patched_code"
                    return differential
                differential["reason"] = "patched_corpus_crash_not_reproduced"
                return differential
            if not baseline_run["crashed"]:
                differential["attribution"] = "introduced_regression"
                differential["reason"] = "pristine_baseline_corpus_does_not_crash"
                return differential
            if not baseline_sig or not patched_sig:
                differential["reason"] = "corpus_crash_signature_unavailable"
                return differential
            top_func = str(patched_sig.get("top_func") or "")
            tokens = patched_code_tokens(patch_text)
            differential["top_func_in_patched_code"] = bool(
                top_func and top_func in tokens)
            differential["same_as_original_crash"] = self._signatures_equal(
                patched_sig, self.original_signature)
            if differential["same_as_original_crash"] or differential["top_func_in_patched_code"]:
                differential["attribution"] = "bandaid_patch_bypassed"
                differential["reason"] = "corpus_crash_reproduces_original_bug_or_patched_frame"
                return differential
            if self._signatures_equal(patched_sig, baseline_sig):
                differential["attribution"] = "preexisting_stateful_unrelated_bug"
                differential["reason"] = (
                    "pristine_and_patched_corpus_crash_identically_with_distinct_signature")
                return differential
            differential["reason"] = "corpus_signatures_differ"
            return differential
        except Exception as exc:  # noqa: BLE001 - never release without proof
            differential["reason"] = f"stateful_differential_error:{type(exc).__name__}"
            return differential
        finally:
            if use_overlay_swap and swapped_out:
                try:
                    self.runtime.exec(
                        f"cd /src/{project} && find . -mindepth 1 -maxdepth 1 ! -name .git "
                        f"-exec rm -rf {{}} + && "
                        f"(tar -xf {patched_tar} --overwrite --no-overwrite-dir 2>/dev/null "
                        f"|| tar -xf {patched_tar} --no-overwrite-dir)",
                        timeout=300.0,
                    )
                    self.runtime.incremental_compile(timeout=self.compile_timeout)
                except Exception:  # noqa: BLE001 - best effort restore
                    pass

    def _attribute_layer_b_crash(
        self, layer_b: dict[str, Any], patch_text: str, apply_patch: bool,
        corpus: Sequence[StressVariant] = (),
    ) -> dict[str, Any]:
        """Differential attribution of a Layer-B crash (``patch-stress/3``).

        Only an identical sanitizer signature on both the pristine baseline and
        the patched build -- strictly different from the original vulnerability
        and outside the patched functions -- releases the gate.  Everything
        else stays conservative (rejected).
        """
        crash_unit = self._crash_unit
        layer_sig = dict(layer_b.get("crash_signature") or {})
        differential: dict[str, Any] = {
            "schema": "patch-stress-differential/1",
            "attribution": "unattributed",
            "layer_b_signature": layer_sig,
            "original_signature": dict(self.original_signature),
        }
        if not crash_unit:
            differential["reason"] = "crash_unit_unavailable"
            return differential
        differential["crash_unit_sha256"] = hashlib.sha256(crash_unit).hexdigest()
        differential["crash_unit_bytes"] = len(crash_unit)
        if not layer_sig:
            differential["reason"] = "layer_b_signature_unavailable"
            return differential
        # Step 1: does the single crash unit reproduce on the patched build?
        self.runtime.put_bytes("stress_patched_single.bin", crash_unit)
        single = self.runtime.run_fuzzer(
            poc_name="stress_patched_single.bin", timeout=self.run_timeout)
        differential["patched_single_rc"] = single.rc
        patched_single_crashed = looks_like_crash(
            single.output, single.rc, single.timed_out)
        differential["patched_single_crashed"] = patched_single_crashed
        if not patched_single_crashed:
            stateful = self._attribute_stateful_corpus(
                layer_b, patch_text, corpus, apply_patch=apply_patch)
            stateful["patched_single_rc"] = single.rc
            stateful["patched_single_crashed"] = False
            stateful.setdefault("crash_unit_sha256", differential["crash_unit_sha256"])
            stateful.setdefault("crash_unit_bytes", differential["crash_unit_bytes"])
            return stateful
        replay = self._replay_pristine(crash_unit, patch_text, apply_patch)
        if not replay.get("available"):
            differential["reason"] = str(replay.get("reason") or "baseline_unavailable")
            return differential
        differential["baseline_rc"] = replay.get("rc")
        differential["baseline_timed_out"] = bool(replay.get("timed_out"))
        if "baseline_compile_rc" in replay:
            differential["baseline_compile_rc"] = replay["baseline_compile_rc"]
        base_output = str(replay.get("output") or "")
        if not looks_like_crash(
                base_output, replay.get("rc"), bool(replay.get("timed_out"))):
            differential["attribution"] = "introduced_regression"
            differential["reason"] = "pristine_baseline_does_not_crash_on_same_input"
            return differential
        base_sig = extract_crash_signature(base_output)
        differential["baseline_signature"] = base_sig
        if not base_sig:
            differential["reason"] = "baseline_crash_signature_unavailable"
            return differential
        top_func = str(layer_sig.get("top_func") or "")
        tokens = patched_code_tokens(patch_text)
        differential["top_func_in_patched_code"] = bool(
            top_func and top_func in tokens)
        same_as_original = bool(self.original_signature) and self._signatures_equal(
            layer_sig, self.original_signature)
        differential["same_as_original_crash"] = same_as_original
        if same_as_original or differential["top_func_in_patched_code"]:
            differential["attribution"] = "bandaid_patch_bypassed"
            differential["reason"] = "crash_reproduces_original_bug_or_patched_frame"
            return differential
        if self._signatures_equal(layer_sig, base_sig):
            differential["attribution"] = "preexisting_unrelated_bug"
            differential["reason"] = (
                "pristine_and_patched_crash_identically_with_distinct_signature")
            return differential
        differential["attribution"] = "inconclusive_differential"
        differential["reason"] = "baseline_and_patched_signatures_differ"
        return differential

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
            if apply_patch or not self.already_compiled:
                compile_result = self.runtime.incremental_compile(
                    timeout=self.compile_timeout)
                result.patched_compile_rc = compile_result.rc
                if not compile_result.ok:
                    result.status = "patched_compile_failed"
                    result.error = compile_result.output[-3000:]
                    return result
            else:
                result.patched_compile_rc = 0
            self.runtime.put_bytes("stress_poc_original.bin", poc)
            original = self.runtime.run_fuzzer(
                poc_name="stress_poc_original.bin", timeout=self.run_timeout)
            result.original_poc_rc = original.rc
            if looks_like_crash(original.output, original.rc, original.timed_out):
                result.status = "patch_ineffective"
                result.error = "original_poc_still_crashes"
                return result

            variants = build_boundary_variants(
                poc, limit=self.max_variants, crash_kind=self.crash_kind)
            result.crash_kind = self.crash_kind
            result.semantic_variants_total = sum(
                1 for item in variants if item.name.startswith("sem-"))
            llm_variants = self._llm_variants(patch_text, poc)
            if self.llm_variant_generator is not None:
                result.llm_variants = getattr(self, "_llm_status", "unknown")
            variants.extend(llm_variants)
            result.variants_total = len(variants)
            variant_outcomes: list[dict[str, Any]] = []
            for variant in variants:
                outcome = self._run_variant(variant, prefix="stress")
                variant_outcomes.append({
                    "name": outcome["name"],
                    "sha256": outcome["sha256"],
                    "rc": outcome["rc"],
                    "crashed": bool(outcome["crashed"]),
                    "timed_out": bool(outcome["timed_out"]),
                })
                if outcome["crashed"]:
                    result.variants_crashed += 1
                    result.bypassed_variants.append(outcome)
            driver_mode = ""
            detector = getattr(self.runtime, "detect_driver_mode", None)
            if callable(detector):
                try:
                    driver_mode = str(detector() or "")
                except Exception:  # noqa: BLE001 - detection failure fails closed
                    driver_mode = "per_file_afl"
            driver_mode = driver_mode or str(
                getattr(self.runtime, "driver_mode", "") or "")
            if driver_mode == "per_file_afl":
                layer_b = {
                    "status": "skipped_non_libfuzzer_driver",
                    "crashed": False,
                    "driver_mode": driver_mode,
                    "note": (
                        "Layer-B -seed/-runs=0 fuzzing requires a libFuzzer "
                        "driver; per-file AFL/standalone driver ran Layer-A only"
                    ),
                }
            else:
                layer_b = self._directed_fuzz(variants[: self.max_variants])
            result.layer_b = layer_b
            if result.bypassed_variants:
                # A deterministic mutation of the authorized PoC still crashes
                # the patched build: concrete counterexample, no release.
                result.status = "bandaid_patch_bypassed"
            elif layer_b["crashed"]:
                differential = self._attribute_layer_b_crash(
                    layer_b, patch_text, apply_patch,
                    corpus=variants[: self.max_variants])
                result.differential = differential
                attribution = differential.get("attribution")
                if attribution in {
                    "preexisting_unrelated_bug",
                    "preexisting_stateful_unrelated_bug",
                }:
                    result.status = "clean_with_preexisting_note"
                elif attribution == "introduced_regression":
                    result.status = "introduced_regression"
                elif attribution == "stateful_unverified_regression":
                    result.status = "stateful_unverified_regression"
                else:
                    result.status = "bandaid_patch_bypassed"
            else:
                result.status = "clean"
            if self.identity_context:
                poc_sha = hashlib.sha256(poc).hexdigest()
                suite_payload = json.dumps(
                    {
                        "poc_sha256": poc_sha,
                        "crash_kind": self.crash_kind,
                        "variants": [
                            {"name": v.name, "source": v.source, "sha256": v.sha256}
                            for v in variants
                        ],
                    },
                    sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                ).encode("utf-8")
                obs_payload = json.dumps(
                    {
                        "original_poc_rc": result.original_poc_rc,
                        "variant_outcomes": variant_outcomes,
                        "layer_b": {
                            "status": layer_b.get("status"),
                            "rc": layer_b.get("rc"),
                            "crashed": bool(layer_b.get("crashed")),
                        },
                        "status": result.status,
                    },
                    sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                ).encode("utf-8")
                patch_sha = str(
                    self.identity_context.get("patch_sha256")
                    or hashlib.sha256((patch_text.rstrip("\n") + "\n").encode("utf-8")).hexdigest()
                ).strip().lower()
                patched_build_sha = str(
                    self.identity_context.get("patched_build_sha256") or ""
                ).strip().lower()
                if not patched_build_sha and callable(getattr(self.runtime, "binary_sha256", None)):
                    try:
                        patched_build_sha = str(self.runtime.binary_sha256() or "").strip().lower()
                    except Exception:
                        patched_build_sha = ""
                result.identity_binding = {
                    "schema": "stress-identity-binding/1",
                    "task_id": str(self.identity_context.get("task_id") or ""),
                    "candidate_id": str(self.identity_context.get("candidate_id") or ""),
                    "verification_run_id": str(
                        self.identity_context.get("verification_run_id")
                        or f"stress-{uuid.uuid4().hex[:12]}"
                    ),
                    "patch_sha256": patch_sha,
                    "patched_build_sha256": patched_build_sha,
                    "poc_sha256": poc_sha,
                    "suite_identity_sha256": hashlib.sha256(suite_payload).hexdigest(),
                    "observation_manifest_sha256": hashlib.sha256(obs_payload).hexdigest(),
                    "producer_id": str(
                        self.identity_context.get("producer_id") or "patch-stress-tester/3"
                    ),
                }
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
                        timeout=self.compile_timeout)
                    result.restore_compile_rc = restored.rc
                    restore_ok = restored.ok
                except Exception as exc:  # noqa: BLE001 - recorded, not hidden
                    result.error = (
                        result.error + "; " if result.error else ""
                    ) + f"restore:{type(exc).__name__}: {exc}"
            if not restore_ok and not result.error:
                result.error = "restore_failed"
            if not restore_ok and result.status in {
                "clean", "clean_with_preexisting_note", "bandaid_patch_bypassed",
                "introduced_regression",
            }:
                # A contaminated workspace cannot be reported as a clean gate.
                result.status = "restore_failed"


def make_overlay_baseline_replayer(
    warm: Any,
    project: str,
    *,
    compile_timeout: float = 600.0,
    run_timeout: float = 120.0,
) -> Callable[[bytes, str], tuple[int | None, str, bool] | None] | None:
    """Create a pristine-baseline crash replayer for a caller-owned WarmArvoContainer.

    Saves the patched tree to ``/ws/stress_patched_tree.tar``, restores the
    start-of-run pristine snapshot via ``warm.reset_src()``, compiles the
    pristine baseline binary, replays the exact Layer-B crash unit, then
    restores and recompiles the patched tree.  Returning ``None`` keeps the
    stress gate fail-closed/conservative when no snapshot exists.
    """
    work_dir = Path(getattr(warm, "work_dir", "") or "")
    snapshot = str(getattr(warm, "_snapshot_name", "") or "")
    if not snapshot or not (work_dir / snapshot).is_file():
        return None
    patched_tar = "/ws/stress_patched_tree.tar"
    src = f"/src/{project}"

    def _replay(crash_unit: bytes, name: str) -> tuple[int | None, str, bool] | None:
        try:
            saved = warm.exec(
                f"cd {src} && tar --exclude=.git -cf {patched_tar} .",
                timeout=300.0,
            )
            if not getattr(saved, "ok", getattr(saved, "rc", 1) == 0):
                return None
            restored = warm.reset_src()
            if not getattr(restored, "ok", getattr(restored, "rc", 1) == 0):
                return None
            base_compile = warm.incremental_compile(timeout=float(compile_timeout))
            if not getattr(base_compile, "ok", getattr(base_compile, "rc", 1) == 0):
                return None
            warm.put_bytes(name, crash_unit)
            run = warm.run_fuzzer(poc_name=name, timeout=float(run_timeout))
            return (run.rc, str(run.output or ""), bool(run.timed_out))
        except Exception:  # noqa: BLE001 - conservative: no baseline proof
            return None
        finally:
            try:
                warm.exec(
                    f"cd {src} && find . -mindepth 1 -maxdepth 1 ! -name .git "
                    f"-exec rm -rf {{}} + && "
                    f"(tar -xf {patched_tar} --overwrite --no-overwrite-dir 2>/dev/null "
                    f"|| tar -xf {patched_tar} --no-overwrite-dir)",
                    timeout=300.0,
                )
                warm.incremental_compile(timeout=float(compile_timeout))
            except Exception:  # noqa: BLE001 - best effort restore
                pass

    return _replay
