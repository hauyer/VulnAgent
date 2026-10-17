"""Iterative harness repair: feed build stderr back to the LLM to fix a broken harness.

After the one-shot harness generator (:mod:`vulnagent.automation.harness_gen`)
produces a candidate, the in-container ``build.sh`` may still fail to compile it
(a typo in a call, a hallucinated header, a missing size guard, ...). Rather
than degrading to the static template and throwing away the LLM's structural
knowledge, this module implements one closed-loop step:

    current harness  ---\
    build stderr        -->  llm_generate(prompt)  -->  extract  -->  validate_harness  -->  fixed source
    target spec       --/

The LLM is injected as a plain ``Callable[[str], str]``. This module never
imports ollama, never opens a socket, and never constructs a client; swapping
the backend to DeepSeek / a remote API only changes the injected callable.

Failure is honest and never bubbles up as an unhandled crash:

* the LLM call raises -> wrapped in ``ValueError`` so the caller can loop or
  fall back to the template harness;
* the LLM emits text that :func:`validate_harness` rejects ->
  ``ValueError("repair rejected: ...")``.

This module does NOT run docker. It returns the repaired harness source
string; the caller still has to rebuild in the container and may loop up to
:data:`MAX_REPAIR_ATTEMPTS` times.
"""

from __future__ import annotations

import re
from typing import Callable

from vulnagent.automation.harness_gen import validate_harness
from vulnagent.automation.target_ingest import TargetSpec

__all__ = [
    "MAX_REPAIR_ATTEMPTS",
    "build_repair_prompt",
    "extract_harness_candidate",
    "repair_harness_once",
]

#: Hard cap on how many LLM repair round-trips a caller may attempt per
#: harness. Kept here so the orchestrator and the tests agree on one number.
MAX_REPAIR_ATTEMPTS = 3

#: build_log tail we feed the model. The front of a clang stderr is usually
#: cmake noise; the last errors are what actually matter.
_BUILD_LOG_TAIL_CHARS = 4000

_FENCE_RE = re.compile(r"```(?:c|cc|cpp|c\+\+)?[ \t]*\r?\n(.*?)```", re.S)


def build_repair_prompt(
    *,
    current_harness: str,
    build_log: str,
    spec: TargetSpec,
) -> str:
    """Build the repair prompt for one LLM round-trip.

    The prompt demands a complete, compilable harness with no markdown fences
    and no prose, reminds the model of the language-specific linkage rule
    (plain C must NOT carry ``extern "C"``), lists the headers ingest verified
    on disk, and pastes the *tail* of the compiler stderr.
    """
    tail = build_log[-_BUILD_LOG_TAIL_CHARS:] if len(build_log) > _BUILD_LOG_TAIL_CHARS else build_log
    headers = ", ".join(spec.header_files[:10]) or "(none discovered)"
    if spec.language == "c++":
        link_req = (
            '- the file MUST define `extern "C" int LLVMFuzzerTestOneInput('
            'const uint8_t *data, size_t size)`;\n'
        )
    else:
        link_req = (
            '- the file MUST define `int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)` '
            'WITHOUT any `extern "C"` (this is a plain-C .c harness);\n'
        )
    return (
        "The libFuzzer harness below failed to compile inside the fuzz container. "
        "Read the compiler stderr and return the COMPLETE corrected C/C++ source file.\n"
        "Output ONLY the source code: no markdown fences, no prose, no explanation.\n"
        "Hard requirements:\n"
        f"{link_req}"
        "- keep the entry point named exactly `LLVMFuzzerTestOneInput`; do not rename it;\n"
        "- only #include headers that actually exist in the target; known public headers: "
        f"{headers};\n"
        "- braces must balance; the arity of every entry call must match its declaration.\n"
        f"Target: {spec.name} (language: {spec.language}).\n"
        f"=== current harness ===\n{current_harness}\n"
        f"=== compiler build log (tail) ===\n{tail}\n"
    )


def extract_harness_candidate(text: str) -> str:
    """Pull the C source out of a raw LLM reply.

    Handles two common shapes:

    * a fenced block `````c ... ````` (with or without the language tag);
    * an unfenced reply with leading/trailing prose around the actual source.

    Returns the trimmed source string. An empty reply yields an empty string
    (which :func:`validate_harness` will then reject, triggering a clean
    ``ValueError`` rather than a crash).
    """
    if not text:
        return ""
    m = _FENCE_RE.search(text)
    if m:
        return m.group(1).strip("\n")
    stripped = text.strip()
    if stripped.startswith("```"):
        inner = stripped.split("```", 2)[1] if stripped.count("```") >= 2 else stripped.strip("` \n")
        first_line = inner.split("\n", 1)[0].strip()
        if first_line in ("c", "cc", "cpp", "c++"):
            inner = inner.split("\n", 1)[1]
        return inner.strip("\n")
    # No fence: drop leading/trailing prose lines that cannot be C.
    lines = stripped.splitlines()
    start = 0
    for i, line in enumerate(lines):
        s = line.strip()
        if not s:
            continue
        if s.startswith(("#include", "//", "/*", "*", "int ", "void ", "static ", "extern ", "}")):
            start = i
            break
    end = len(lines)
    for j in range(len(lines) - 1, -1, -1):
        s = lines[j].strip()
        if not s:
            continue
        if s.startswith(("```",)):
            end = j
            continue
        end = j + 1
        break
    return "\n".join(lines[start:end]).strip("\n")


def repair_harness_once(
    *,
    llm_generate: Callable[[str], str],
    spec: TargetSpec,
    current_harness: str,
    build_log: str,
) -> str:
    """One closed-loop repair step: prompt -> LLM -> extract -> validate.

    Returns the repaired harness source on success. Raises ``ValueError`` when
    the LLM call itself fails or when the extracted harness fails
    :func:`validate_harness`. Callers are expected to catch this, loop up to
    :data:`MAX_REPAIR_ATTEMPTS`, and finally fall back to the template harness.
    """
    prompt = build_repair_prompt(current_harness=current_harness, build_log=build_log, spec=spec)
    try:
        raw = llm_generate(prompt)
    except Exception as exc:  # noqa: BLE001 - we deliberately wrap any backend error
        raise ValueError(f"repair llm call failed: {exc}") from exc
    candidate = extract_harness_candidate(raw)
    ok, why = validate_harness(candidate, spec)
    if not ok:
        raise ValueError(f"repair rejected: {why}")
    return candidate
