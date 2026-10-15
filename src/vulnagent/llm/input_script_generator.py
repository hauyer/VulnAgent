"""LLM input-script generator (AIxCC / ELFuzz style: generate() a corpus).

Instead of asking the LLM to emit raw fuzz bytes, ask it to write a small
Python script that *returns* ``list[bytes]`` — scripts are iterable,
mutatable and can be re-run, which is the standard every AIxCC finalist and
ELFuzz-style seed work actually used.

Safety model (this is the whole point of the MVP):
  * HOST side NEVER ``exec``s the model output. It only does ``ast.parse``
    syntax validation and an import / dangerous-call whitelist.
  * The script is executed ONLY inside the isolated research container
    (``--network none``), by our own trusted runner
    ``experiments/research/run_seed_script.py``, which writes the produced
    bytes into the target's corpus directory.
  * Imports are restricted to pure-compute modules (no os/sys/subprocess/
    socket/open/eval) so even a container run cannot reach the network or
    the filesystem beyond the mounted output dir.

The generator uses the existing async ``BaseLLM.generate_with_usage`` — it
does NOT call a non-existent ``generate_script`` method.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field

__all__ = [
    "InputScript",
    "InputScriptGenerator",
    "ALLOWED_IMPORTS",
    "FORWARDED_CALLS",
    "host_syntax_check",
    "strip_code_fence",
]

#: Pure-compute stdlib modules the generated script may import. Anything else
#: (os/sys/subprocess/socket/shutil/pathlib...) is rejected on the host.
ALLOWED_IMPORTS = frozenset({
    "string", "struct", "random", "math", "json", "base64",
    "itertools", "functools", "hashlib",
})

#: Attribute/call names that are never allowed anywhere in the script.
FORWARDED_CALLS = frozenset({
    "exec", "eval", "open", "compile", "__import__", "input", "exit",
    "system", "popen", "remove", "unlink", "rmdir", "mkdir",
})

_SYSTEM_PROMPT = (
    "You write ONLY a single fenced python code block. The script must define "
    "a top-level function `generate()` returning a list[bytes] of small fuzz "
    "inputs. Do not explain, do not call any I/O, do not import os/sys. Use "
    "only: " + ", ".join(sorted(ALLOWED_IMPORTS)) + "."
)


#: Few-shot template injected into every user prompt. The 7b local model was
#: repeatedly producing unterminated-string / long-concat scripts that the
#: host AST gate rejected 6/6 in the pugixml n=3 paired run (2026-10-15).
#: Pinning the model to a dead-simple one-return body with bare bytes literals
#: is the cheapest fix: no recursion, no helpers, no imports, no string concat.
_FEWSHOT_TEMPLATE = '''SHAPE TO COPY EXACTLY (this is the whole script):

def generate() -> list[bytes]:
    return [
        b"<a></a>",
        b"<a><b></a>",
        b"<a>",
        b'{"a":1}',
        b'{"a":',
    ]

RULES:
- Script MUST start with `def generate() -> list[bytes]:`.
- Body is EXACTLY one `return [b'...', b'...', ...]` statement.
- 5-12 short bytes literals (each < 80 bytes). Mix well-formed and malformed.
- Do NOT define helper functions, do NOT nest, do NOT use if/for/while/try.
- Do NOT import json/os/sys — use bare bytes literals only.
- Do NOT build strings with + or *; list the literals directly.
- Comments at most 2 lines total. Output ONLY the fenced python block.'''


@dataclass(frozen=True, slots=True)
class InputScript:
    """A validated, container-ready input generator script."""

    script_path: str
    target_api: str
    produces_valid_input: bool
    format: str = "json"


def strip_code_fence(text: str) -> str:
    """Extract code from a ```python ... ``` fenced block, tolerant of prose.

    The 7b local model frequently adds a fence plus a one-line preamble. We
    take the first fenced block if present, else treat the whole reply as code.
    """
    if "```" not in text:
        return text.strip()
    # Find the first fenced region.
    start = text.find("```")
    rest = text[start + 3:]
    # Drop an optional language tag line.
    newline = rest.find("\n")
    if newline != -1 and rest[:newline].strip().lower() in {"python", "py"}:
        rest = rest[newline + 1:]
    end = rest.find("```")
    body = rest[:end] if end != -1 else rest
    return body.strip()


def host_syntax_check(script: str) -> tuple[bool, str]:
    """Host-side static validation ONLY. Never exec.

    Returns (ok, reason). Rejects:
      * syntax errors (ast.parse fails);
      * imports outside :data:`ALLOWED_IMPORTS`;
      * any :data:`FORWARDED_CALLS` name (exec/eval/open/subprocess...);
      * a script that does not define ``generate``.
    """
    try:
        tree = ast.parse(script)
    except SyntaxError as exc:
        return False, f"syntax error: {exc.msg} (line {exc.lineno})"

    has_generate = False
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            mods: list[str] = []
            if isinstance(node, ast.Import):
                mods = [a.name.split(".")[0] for a in node.names]
            elif node.module:
                mods = [node.module.split(".")[0]]
            for m in mods:
                if m not in ALLOWED_IMPORTS:
                    return False, f"disallowed import: {m}"
        elif isinstance(node, ast.Name) and node.id in FORWARDED_CALLS:
            return False, f"disallowed call: {node.id}"
        elif isinstance(node, ast.Attribute) and node.attr in FORWARDED_CALLS:
            return False, f"disallowed call: .{node.attr}"
        elif isinstance(node, ast.FunctionDef) and node.name == "generate":
            has_generate = True
    if not has_generate:
        return False, "no top-level generate() function defined"
    return True, "ok"


class InputScriptGenerator:
    """Generate executable Python input generators via the async LLM."""

    def __init__(self, llm=None):
        # llm is an async BaseLLM (or None for the deterministic mock).
        self.llm = llm

    async def generate(
        self,
        hypothesis_desc: str,
        target_api: str,
        *,
        fmt: str = "json",
        max_tokens: int = 2048,
        temperature: float = 0.2,
        feedback_context: str | None = None,
    ) -> tuple[str, dict]:
        """Produce a python script string that defines ``generate() -> list[bytes]``.

        Returns ``(code, meta)`` where meta carries the raw reply length, usage
        and any fence-strip note. Does NOT validate or exec here — call
        :func:`host_syntax_check` before handing the script to the container.

        ``max_tokens`` defaults to 2048: 640 truncated the 7b-generated script
        mid-string-literal (pugixml longhaul ep6 / n=3 paired run 2026-10-15),
        which the host AST gate then rejected as ``unterminated string literal``.

        ``feedback_context`` is an OPTIONAL backward-compatible parameter: when
        given (e.g. coverage-gap summary + multi-generation evolution history
        from ``vulnagent.research.coverage_gaps.EvolutionContext``), it is
        appended to the prompt so the model iterates toward uncovered areas
        instead of cold-starting. When ``None`` the prompt is identical to the
        pre-feedback behavior.
        """
        prompt = (
            f"Target parser/API under fuzz: {target_api}\n"
            f"Hypothesis / edge to probe: {hypothesis_desc}\n"
            f"Input format: {fmt}. Produce 5-12 short {fmt} documents "
            f"that stress boundary conditions (deep nesting, long strings, "
            f"large numbers, escapes, empty containers).\n\n"
            f"{_FEWSHOT_TEMPLATE}\n"
            f"Now write YOUR OWN {fmt} script in the same shape. "
            f"Output ONLY the fenced python block."
        )
        if feedback_context:
            prompt = (
                f"{prompt}\n\nEVOLUTION FEEDBACK FROM PRIOR ROUNDS:\n"
                f"{feedback_context}"
            )
        if self.llm is None:
            return self._mock_script(fmt), {"source": "mock", "usage": {}}

        resp = await self.llm.generate_with_usage(
            prompt,
            system_prompt=_SYSTEM_PROMPT,
            max_tokens=max_tokens,
            temperature=temperature,
        )
        code = strip_code_fence(resp.text)
        meta = {
            "source": "llm",
            "raw_len": len(resp.text),
            "code_len": len(code),
            "usage": {
                "prompt_tokens": resp.usage.prompt_tokens,
                "completion_tokens": resp.usage.completion_tokens,
            },
        }
        return code, meta

    @staticmethod
    def _mock_script(fmt: str) -> str:
        if fmt == "json":
            return (
                "import json\n"
                "def generate():\n"
                "    out=[]\n"
                "    for n in (0,1,16,256):\n"
                "        out.append(json.dumps({'a':'x'*n,'b':[1]*n}).encode())\n"
                "    out.append(b'{}'); out.append(b'[]')\n"
                "    return out\n"
            )
        return "import string\ndef generate():\n    return [b'x'*8, b'']\n"
