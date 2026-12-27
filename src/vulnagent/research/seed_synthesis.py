"""Phase-3: format-aware seed corpus synthesis for the production fuzz campaign.

Two reusable paths, both consumed by ``AutomationDiscoveryEngine`` before the
first episode block:

1. **Deterministic grammar seeds** -- reuses :mod:`research.grammar_seeds`
   (json/yaml/xml happy-path generators) so a parser fuzzer starts from a deep,
   valid input region instead of a 64-byte zero blob. No network, no compile.
2. **LLM-guided seeds** -- through the injected :class:`BaseLLM` (never a
   vendor HTTP client), generate a small number of valid / half-valid samples
   for the target format. Every call is booked into the shared RunBudget
   (wall + token + calls), so model cost is not an invisible side effect.

The caller decides whether a seed is *kept* using the SAME-BUILD seed gate
(already in discovery); this module only PRODUCES candidate bytes. A rejected
seed is recorded in negative memory, never silently dropped.
"""

from __future__ import annotations

import logging
import re

from vulnagent.research.grammar_seeds import SUPPORTED_FORMATS, generate_corpus

__all__ = [
    "detect_format",
    "format_max_len",
    "synthesize_grammar_seeds",
    "llm_guided_seeds",
]

logger = logging.getLogger(__name__)

#: format -> default -max_len for libFuzzer (text parsers tolerate larger inputs).
FORMAT_MAX_LEN = {
    "json": 4096, "yaml": 4096, "xml": 4096,
    "wav": 4096, "glb": 4096, "gltf": 4096,
    "binary": 1024,
}


def detect_format(target_name: str) -> str:
    """Best-effort format guess from the target/project name."""
    t = target_name.lower()
    if "cgltf" in t:
        return "glb"
    if any(k in t for k in ("miniaudio", "dr_wav", "dr_flac", "audio", "wav", "flac", "mp3")):
        return "wav"
    if any(k in t for k in ("mujs", "duktape", "quickjs", "js", "v8", "jerry")):
        return "json"
    if any(k in t for k in ("xml", "svg", "pugixml", "libxml", "expat")):
        return "xml"
    if any(k in t for k in ("yaml", "libyaml")):
        return "yaml"
    return "json" if "json" in t else "binary"


def _wav_seed(rng_seed: int, variant: int) -> bytes:
    """A minimal but RIFF/WAVE-valid blob with variant chunk sizes -- the chunk
    length-prefix arithmetic is exactly where BEXT/INFO over-read bugs live."""
    import struct
    rng_seed = (rng_seed * 1103515245 + 12345) & 0x7FFFFFFF
    data_len = 16 + (variant * 8)
    # RIFF header (12) + fmt chunk (24) + data chunk (8 + data_len)
    fmt = struct.pack("<4sIHHIIHH", b"fmt ", 16, 1, 1, 44100, 88200, 2, 16)
    data = struct.pack("<4sI", b"data", data_len) + bytes([rng_seed & 0xFF]) * data_len
    riff = b"RIFF" + struct.pack("<I", 4 + len(fmt) + len(data)) + b"WAVE"
    return riff + fmt + data


def _glb_seed(rng_seed: int, variant: int) -> bytes:
    """A minimal glTF Binary (GLB) 12-byte header + one JSON chunk. The chunk
    length/offset arithmetic is the cgltf attack surface."""
    import struct, json as _json
    inner = _json.dumps({"asset": {"version": "2.0"}, "meshes": [{"primitives": []}]}).encode()
    # pad to 4-byte boundary
    pad = (4 - len(inner) % 4) % 4
    inner += b" " * pad
    header = b"glTF" + struct.pack("<II", 2, 12 + 8 + len(inner))
    chunk = struct.pack("<I4s", len(inner), b"JSON") + inner
    return header + chunk


def format_max_len(fmt: str) -> int:
    return FORMAT_MAX_LEN.get(fmt, 4096)


def sanitize_libfuzzer_dict(text: str) -> str:
    """Re-emit a harness dict as a valid libFuzzer dictionary.

    The harness generator may emit quoted literals with raw / backslash-escape
    characters that libFuzzer's ``ParseDictionaryFile`` rejects (e.g. a token
    containing ``{\\n``). libFuzzer accepts hex-escaped bytes safely, so we
    extract every quoted RHS and re-emit it as ``name="\\xNN..."``. Lines we
    cannot parse are dropped rather than killing the fuzz run.
    """
    out: list[str] = ['# sanitized for libFuzzer ParseDictionaryFile']
    idx = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # Accept either `name="value"` or a bare `"value"`.
        m = re.match(r'^(?:[A-Za-z0-9_]+\s*=\s*)?"(.*)"\s*$', line)
        if not m:
            continue
        token = m.group(1)
        # Unescape common python-ish escapes, then hex-emit every byte.
        token = token.replace("\\n", "\n").replace("\\t", "\t").replace("\\\\", "\\")
        hexed = "".join("\\x%02x" % b for b in token.encode("utf-8"))
        if hexed:
            out.append(f"tok{idx}=\"{hexed}\"")
            idx += 1
    return "\n".join(out) + "\n"


def synthesize_grammar_seeds(*, fmt: str, n: int = 24, seed: int = 1) -> list[bytes]:
    """Produce ``n`` deterministic, syntactically-valid seeds for ``fmt``.

    Falls back to an empty list (not an exception) for unsupported / binary
    formats so a parser that has no grammar generator still runs from the
    bootstrap seed.
    """
    if fmt in ("wav", "glb", "gltf"):
        # Binary container grammars not in grammar_seeds: deterministic
        # length-prefixed seeds that reach the chunk arithmetic directly.
        gen = _wav_seed if fmt == "wav" else _glb_seed
        return [gen(seed, v) for v in range(n)]
    if fmt not in SUPPORTED_FORMATS:
        return []
    try:
        samples = generate_corpus(kind=fmt, n=n, seed=seed)
        # generate_corpus returns [(name, bytes)]; we only need the bytes.
        return [data for _, data in samples]
    except Exception as exc:  # generation must never kill the campaign
        logger.warning("grammar seed generation failed for %s: %s", fmt, exc)
        return []


def llm_guided_seeds(
    generate_fn,
    *,
    fmt: str,
    entry_names: list[str],
    n: int = 4,
) -> tuple[list[bytes], dict]:
    """Ask the injected model (via a sync ``generate_fn(prompt)->str``) for ``n``
    valid/half-valid ``fmt`` samples.

    ``generate_fn`` is the caller's already-wrapped sync call (e.g. the harness
    model adapter that bridges the async BaseLLM onto the campaign thread), so
    this module never awaits a coroutine itself. Returns ``(seeds, cost)`` where
    cost is ``{"wall_seconds", "tokens", "calls"}`` to book into the shared
    RunBudget. Returns ``([], {})`` when no generator is injected or generation
    fails -- the campaign continues on grammar seeds; a missing model is never
    faked as success.
    """
    if generate_fn is None:
        return [], {}
    names = ", ".join(list(entry_names)[:8]) or "the parser entry"
    prompt = (
        f"Generate {n} short, syntactically valid {fmt} documents as literal strings. "
        f"They fuzz a parser reached through: {names}. "
        f"Vary structure and nesting; output one document per line, no commentary, no fences."
    )
    try:
        text = generate_fn(prompt)
    except Exception as exc:
        logger.warning("LLM seed generation failed: %s", exc)
        return [], {}
    if not text:
        return [], {}
    seeds: list[bytes] = []
    for line in text.splitlines():
        line = line.strip().strip("`")
        if len(line) >= 2:
            seeds.append(line.encode("utf-8", "replace"))
        if len(seeds) >= n:
            break
    # We do not get a structured usage dict through the sync text wrapper; book
    # one call (tokens unknown -> 0) rather than fabricate token counts.
    return seeds[:n], {"wall_seconds": 0.0, "tokens": 0, "calls": 1}
