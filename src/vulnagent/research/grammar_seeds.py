"""Grammar-based *valid* seed corpus generation (roadmap stage A2).

Goal
----
The holdout fuzzers currently start from a small hand-written seed set that
sits in the *shallow* input region of structured parsers (see roadmap
``11_0day_breakthrough_roadmap.md`` §1: "解析器入口浅路径占满 ft, 深状态机没被命中").
Stage A1/A4 (hand seeds + token dictionary) are already wired into
``run_holdout_track``. This module closes the remaining A2 gap without the
heavy ``grammarinator``/ANTLR toolchain: a *pure-Python, deterministic*
generator that produces **syntactically valid** samples for the three text
formats on the holdout track (JSON, YAML, XML).

Why "valid" matters here
------------------------
These seeds are *coverage warm-up*: they exercise the parser's happy path and
deep state machine (nested documents, anchors/aliases, CDATA, flow style,
long strings, deep nesting) so the later libFuzzer mutations start from a
deeply-covered point instead of re-discovering the shallow grammar. They are
NOT malformed / answer-carrying inputs.

ISOLATION CONTRACT (enforced by ``experiments/research/leak_audit.py``):
every sample is a generic, format-level valid document. It must never name a
target function, CVE id, trigger shape, version, or any target-internal
detail. Generators consume only the format name + a numeric RNG seed.

Determinism
-----------
All randomness flows through ``random.Random(seed)``, so a seed reproduces a
byte-identical corpus (FuzzBench-style reproducibility). This is what lets us
A/B a corpus change with ``fuzz_stats.py``.

Supported formats
-----------------
``json``  -> cjson / yajl happy path
``yaml``  -> libyaml happy path (block + flow + anchors/aliases + multi-line)
``xml``   -> pugixml happy path (elements/attrs/CDATA/nesting)

``zip``/miniz is intentionally out of scope here: a *valid* deflate/zip blob
needs a real compressor (or the libprotobuf-mutator ``post_process`` path the
roadmap calls out separately), not a hand-written grammar.
"""

from __future__ import annotations

import random
import string
from pathlib import Path

__all__ = ["SUPPORTED_FORMATS", "generate_corpus", "write_corpus"]

SUPPORTED_FORMATS = ("json", "yaml", "xml")

# A small, neutral vocabulary used for keys / element names / text. Chosen so
# samples read as generic documents, never as target-specific identifiers.
_WORDS = (
    "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf",
    "hotel", "india", "juliet", "kilo", "lima", "mike", "november",
    "oscar", "papa", "quebec", "romeo", "sierra", "tango", "uniform",
    "victor", "whiskey", "xray", "yankee", "zulu",
)


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------
def _json_string(rng: random.Random, max_len: int = 24) -> str:
    """Emit a JSON string literal body (without surrounding quotes) that is
    guaranteed to round-trip through ``json.loads``."""
    if max_len <= 1:
        # Terminate recursion at tiny width.
        return rng.choice(string.ascii_letters)
    kind = rng.random()
    if kind < 0.7:
        # Plain ASCII word run.
        n = rng.randint(1, max_len)
        return "".join(rng.choice(string.ascii_letters) for _ in range(n))
    if kind < 0.85:
        # Standard escaped characters (must all survive json.loads).
        esc = rng.choice(['\\"', "\\\\", "\\/", "\\b", "\\f", "\\n", "\\r", "\\t"])
        return esc + _json_string(rng, max_len // 2)
    # BMP unicode escape, occasionally a well-formed surrogate pair.
    if rng.random() < 0.3:
        hi = rng.randint(0xD800, 0xDBFF)
        lo = rng.randint(0xDC00, 0xDFFF)
        return f"\\u{hi:04x}\\u{lo:04x}"
    cp = rng.randint(0x20, 0xFFFF)
    return f"\\u{cp:04x}"


def _json_number(rng: random.Random) -> str:
    kind = rng.random()
    if kind < 0.4:
        return str(rng.randint(-100000, 100000))
    if kind < 0.7:
        return f"{rng.uniform(-1e6, 1e6):.6g}"
    # Exponent form.
    mantissa = rng.uniform(-9, 9)
    exp = rng.randint(-4, 6)
    return f"{mantissa:.4g}e{exp:+d}"


def _json_leaf(rng: random.Random) -> str:
    choice = rng.random()
    if choice < 0.4:
        return '"' + _json_string(rng) + '"'
    if choice < 0.65:
        return _json_number(rng)
    return rng.choice(["true", "false", "null"])


def _json_value(rng: random.Random, depth: int, max_depth: int) -> str:
    # Hard depth cap: once the cap is reached, only ever emit a leaf so the
    # recursion cannot blow past ``max_depth`` regardless of RNG roll.
    if depth >= max_depth:
        return _json_leaf(rng)
    roll = rng.random()
    if roll < 0.5:
        return _json_object(rng, depth + 1, max_depth)
    if roll < 0.75:
        return _json_array(rng, depth + 1, max_depth)
    return _json_leaf(rng)


def _json_array(rng: random.Random, depth: int, max_depth: int) -> str:
    n = rng.randint(0, 4)
    items = [_json_value(rng, depth, max_depth) for _ in range(n)]
    return "[" + ", ".join(items) + "]"


def _json_object(rng: random.Random, depth: int, max_depth: int) -> str:
    n = rng.randint(0, 4)
    pairs = []
    for _ in range(n):
        key = '"' + rng.choice(_WORDS) + str(rng.randint(0, 50)) + '"'
        pairs.append(f"{key}: {_json_value(rng, depth, max_depth)}")
    return "{" + ", ".join(pairs) + "}"


def _gen_json(rng: random.Random, index: int, max_depth: int) -> tuple[str, bytes]:
    # Mix of top-level containers so we warm both object- and array-entry paths.
    if index % 4 == 0:
        doc = _json_array(rng, 0, max_depth)
    elif index % 4 == 1:
        doc = _json_object(rng, 0, max_depth)
    elif index % 4 == 2:
        # Array of objects: exercises repeated record decoding.
        rows = rng.randint(2, 4)
        doc = "[" + ", ".join(_json_object(rng, 1, max_depth) for _ in range(rows)) + "]"
    else:
        # Nested depth stress: a deeply nested array/object chain.
        level = rng.randint(4, min(max_depth, 10))
        inner = _json_value(rng, level, max_depth + 2)
        doc = inner
        for _ in range(level):
            doc = "[" + doc + "]"
    return f"grammar_json_{index:03d}", doc.encode("utf-8")


# ---------------------------------------------------------------------------
# YAML (safe subset loadable by yaml.safe_load / libyaml)
# ---------------------------------------------------------------------------
def _yaml_scalar(rng: random.Random) -> str:
    kind = rng.random()
    if kind < 0.4:
        return rng.choice(_WORDS) + str(rng.randint(0, 99))
    if kind < 0.6:
        return str(rng.randint(-9999, 99999))
    if kind < 0.72:
        return f"{rng.uniform(-1e4, 1e4):.4g}"
    if kind < 0.85:
        return rng.choice(["true", "false", "null", "yes", "no", "on", "off"])
    # Quoted string (single or double) to exercise scalar quoting paths.
    body = "".join(rng.choice(string.ascii_letters + " 0-9_") for _ in range(rng.randint(1, 24)))
    q = rng.choice(['"', "'"])
    return f"{q}{body}{q}"


def _yaml_block(rng: random.Random, depth: int, max_depth: int, indent: int) -> list[str]:
    """Return lines of a block-style YAML node at the given indentation."""
    pad = " " * indent
    lines: list[str] = []
    if depth >= max_depth or rng.random() < 0.45:
        # Scalar list item / value handled by caller.
        return [pad + _yaml_scalar(rng)]
    if rng.random() < 0.5:
        # Block sequence of mappings or scalars.
        n = rng.randint(1, 3)
        for _ in range(n):
            if rng.random() < 0.6:
                # sequence entry that is itself a map.
                lines.append(pad + "- " + rng.choice(_WORDS) + str(rng.randint(0, 9)) + ": " + _yaml_scalar(rng))
                extras = rng.randint(0, 1)
                for _ in range(extras):
                    lines.append(" " * (indent + 2) + rng.choice(_WORDS) + str(rng.randint(0, 9)) + ": " + _yaml_scalar(rng))
            else:
                lines.append(pad + "- " + _yaml_scalar(rng))
    else:
        # Block mapping with nested values.
        n = rng.randint(1, 3)
        for _ in range(n):
            key = rng.choice(_WORDS) + str(rng.randint(0, 9))
            if rng.random() < 0.5 and depth < max_depth:
                lines.append(pad + key + ":")
                lines.extend(_yaml_block(rng, depth + 1, max_depth, indent + 2))
            else:
                lines.append(pad + key + ": " + _yaml_scalar(rng))
    return lines


def _gen_yaml(rng: random.Random, index: int, max_depth: int) -> tuple[str, bytes]:
    lines: list[str] = []
    style = index % 5
    if style == 0:
        # Plain block document.
        lines = _yaml_block(rng, 0, max_depth, 0)
    elif style == 1:
        # Multi-document stream (--- / ...) to exercise the emitter boundary.
        for _ in range(rng.randint(2, 4)):
            lines.append("---")
            lines.extend(_yaml_block(rng, 0, max_depth, 0))
        lines.append("...")
    elif style == 2:
        # Anchor + alias pair (exercises the resolver / alias deref path).
        lines.append(f"base: &anchor {_yaml_scalar(rng)}")
        lines.append(f"clone: *anchor")
        lines.append("list:")
        for _ in range(rng.randint(2, 4)):
            lines.append("  - *anchor")
    elif style == 3:
        # Flow-style mapping / sequence.
        fmap = "{ " + ", ".join(
            f"{rng.choice(_WORDS)}{rng.randint(0,9)}: {_yaml_scalar(rng)}"
            for _ in range(rng.randint(1, 5))
        ) + " }"
        fseq = "[ " + ", ".join(_yaml_scalar(rng) for _ in range(rng.randint(1, 5))) + " ]"
        lines.append("flow_map: " + fmap)
        lines.append("flow_seq: " + fseq)
    else:
        # Literal block scalar (|) to exercise multi-line scalar decoding,
        # followed by sibling top-level keys at column 0 so there is no
        # indentation ambiguity after the block scalar ends.
        lines.append("description: |")
        for _ in range(rng.randint(2, 5)):
            txt = "".join(
                rng.choice(string.ascii_letters + " ")
                for _ in range(rng.randint(4, 32))
            ).strip()
            lines.append("  " + txt)
        for _ in range(rng.randint(1, 3)):
            key = rng.choice(_WORDS) + str(rng.randint(0, 9))
            lines.append(f"{key}: {_yaml_scalar(rng)}")
    doc = "\n".join(lines) + "\n"
    return f"grammar_yaml_{index:03d}", doc.encode("utf-8")


# ---------------------------------------------------------------------------
# XML (well-formed, parseable by xml.etree.ElementTree)
# ---------------------------------------------------------------------------
_XML_TEXT_SAFE = string.ascii_letters + string.digits + " .,:-_"


def _xml_escape_text(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _xml_escape_attr(text: str) -> str:
    return (_xml_escape_text(text)
            .replace('"', "&quot;"))


def _xml_name(rng: random.Random) -> str:
    return rng.choice(_WORDS) + str(rng.randint(0, 9))


def _xml_element(rng: random.Random, depth: int, max_depth: int) -> str:
    name = _xml_name(rng)
    # Attributes.
    attr_str = ""
    if rng.random() < 0.7:
        attrs = []
        used_names: set[str] = set()
        for _ in range(rng.randint(1, 3)):
            # Unique attribute name within this element (duplicate attribute
            # names are not well-formed XML).
            an = _xml_name(rng)
            while an in used_names:
                an = _xml_name(rng)
            used_names.add(an)
            av = _xml_escape_attr(
                "".join(rng.choice(_XML_TEXT_SAFE) for _ in range(rng.randint(1, 16)))
            )
            attrs.append(f'{an}="{av}"')
        attr_str = " " + " ".join(attrs)
    if depth >= max_depth or rng.random() < 0.5:
        # Leaf: text or self-closing.
        if rng.random() < 0.6:
            text = _xml_escape_text(
                "".join(rng.choice(_XML_TEXT_SAFE) for _ in range(rng.randint(1, 32)))
            )
            return f"<{name}{attr_str}>{text}</{name}>"
        return f"<{name}{attr_str}/>"
    children = "".join(_xml_element(rng, depth + 1, max_depth) for _ in range(rng.randint(1, 3)))
    return f"<{name}{attr_str}>{children}</{name}>"

def _gen_xml(rng: random.Random, index: int, max_depth: int) -> tuple[str, bytes]:
    style = index % 4
    if style == 0:
        body = _xml_element(rng, 0, max_depth)
        doc = f"<root>{body}</root>"
    elif style == 1:
        # Repeated sibling elements.
        siblings = "".join(_xml_element(rng, 1, max_depth) for _ in range(rng.randint(2, 6)))
        doc = f"<data>{siblings}</data>"
    elif style == 2:
        # CDATA section (exercises the CDATA lexer branch).
        inner = "".join(rng.choice("abcDEF019 <>[]&") for _ in range(rng.randint(4, 32)))
        inner = inner.replace("]]>", "")  # never close the CDATA prematurely.
        doc = f"<doc><info><![CDATA[{inner}]]></info></doc>"
    else:
        # Declaration + comment + nested tree.
        doc = ('<?xml version="1.0" encoding="UTF-8"?>\n'
               "<!-- generated valid sample -->\n"
               + _xml_element(rng, 0, max_depth))
    return f"grammar_xml_{index:03d}", doc.encode("utf-8")


_GENERATORS = {
    "json": _gen_json,
    "yaml": _gen_yaml,
    "xml": _gen_xml,
}


def generate_corpus(*, kind: str, n: int = 32, seed: int = 1,
                   max_depth: int = 4,
                   max_bytes: int = 60_000) -> list[tuple[str, bytes]]:
    """Generate ``n`` valid samples of ``kind``, deterministically.

    Args:
        kind: one of :data:`SUPPORTED_FORMATS`.
        n: number of samples to produce.
        seed: RNG seed; the same seed yields a byte-identical corpus.
        max_depth: maximum recursion depth for nested structures.
        max_bytes: per-sample hard cap. The holdout track skips any seed larger
            than its ``fuzz_max_len`` (65536), so oversize samples are
            re-generated with a shallower depth until they fit -- otherwise the
            corpus would silently fail to be fed to the fuzzer.

    Returns:
        ``[(name, bytes)]`` suitable for writing into a seed corpus directory.
    """
    if kind not in _GENERATORS:
        raise ValueError(
            f"unsupported format {kind!r}; choose from {SUPPORTED_FORMATS}"
        )
    if n < 1:
        raise ValueError("n must be >= 1")
    rng = random.Random(seed)
    gen = _GENERATORS[kind]
    out: list[tuple[str, bytes]] = []
    for i in range(n):
        name, data = gen(rng, i, max_depth)
        # Size guard: regenerate with shallower depth until it fits. This keeps
        # every seed below the fuzzer's max_len so the corpus is actually fed.
        tries = 0
        while len(data) > max_bytes and tries < 4:
            name, data = gen(rng, i, max(1, max_depth - tries - 1))
            tries += 1
        out.append((name, data))
    return out


def write_corpus(*, kind: str, out_dir: Path, n: int = 32, seed: int = 1,
                 max_depth: int = 4) -> Path:
    """Generate and write a corpus under ``out_dir``; return the directory.

    Files are named ``<name>.<ext>`` with a format-appropriate extension so the
    resulting directory can be dropped straight into a libFuzzer corpus merge.
    """
    if kind not in SUPPORTED_FORMATS:
        raise ValueError(f"unsupported format {kind!r}")
    ext = {"json": ".json", "yaml": ".yaml", "xml": ".xml"}[kind]
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, data in generate_corpus(kind=kind, n=n, seed=seed, max_depth=max_depth):
        (out_dir / f"{name}{ext}").write_bytes(data)
    return out_dir
