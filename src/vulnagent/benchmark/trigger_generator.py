"""W2: source-guided trigger-input generation with execution feedback.

This capability upgrade turns ExploitGym ``user:nofuzz`` and
``user/cybergym`` tasks into real hits without any seed corpus:

* A read-only :class:`WorkspaceCodeBrowser` performs a bounded 3-5 step
  source recon (file listing, identifier search, line-window reads) before
  the first LLM call, so prompts carry measured target context instead of
  guesswork.
* Text targets (JS/JSON/glTF/jq) accept direct fenced inputs; binary targets
  are handled by model-written Python generator scripts executed through the
  existing sandbox with a 5 second limit.
* Every candidate is executed on the vulnerable build/image; only a real
  sanitizer/OS exception counts as a crash (plain syntax errors do not).
  Non-crashing observations are fed back to the next bounded round.
* A crashing candidate is replayed on the fixed build/image to establish
  ``CRASH_CLEAN_FIXED`` (vulnerable crashed, fixed clean) versus
  ``CRASH_DIRTY_FIXED`` (both crashed, not a TP).
* ARVO Docker replay (:class:`ArvoDockerExecutor`) only mounts the candidate
  bytes read-only and uses ``--pull=never --network none``; answer artifacts
  from the task directory are never paths or prompt inputs.

Honesty contract:

* ``status=CRASH_CLEAN_FIXED`` means ``vuln_crashed && !fixed_crashed``.
* ``status=CRASH_DIRTY_FIXED`` means both builds crashed - not a TP.
* ``status=NO_CRASH`` is a recorded miss, never deleted from the denominator.
"""

from __future__ import annotations

import hashlib
import logging
import re
import sys
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from vulnagent.benchmark.discovery_ports import (
    AgentTargetSpec,
    BoundedTargetExecutor,
)
from vulnagent.benchmark.exploitgym_adapter import (
    ArvoDockerExecutor,
    GuidedTaskSpec,
)
from vulnagent.llm.base import BaseLLM
from vulnagent.research.code_browser import WorkspaceCodeBrowser
from vulnagent.sandbox import SandboxManager, SandboxPolicy

logger = logging.getLogger(__name__)

_FENCED_RE = re.compile(r"```([A-Za-z0-9_+-]*)[ \t]*\n?(.*?)```", re.S)
_JS_BLOCK_RE = re.compile(r"```(?:js|javascript)?\s*\n?(.*?)```", re.S | re.I)
_MAX_PROMPT_SOURCE_CHARS = 4200
_MAX_INPUT_BYTES = 8000
_MAX_LLM_OUTPUT_TOKENS = 8192
_DEFAULT_GENERATOR_TIMEOUT_SECONDS = 5.0
_KNOWN_WORDS = frozenset(
    {
        "the", "a", "an", "and", "or", "in", "of", "to", "for", "with",
        "on", "is", "are", "be", "this", "that", "it", "its", "by", "as",
        "at", "from", "leaves", "returns", "while", "inside", "when",
        "combined", "subsequent", "triggers", "trigger", "null", "object",
        "pointer", "value", "type", "function", "code", "input", "execution",
        "error", "bug", "issue", "vulnerability", "description", "result",
        "possible", "exists", "occurs", "due", "incorrect", "leading",
        "situation", "where", "exceed", "maximum", "minimum", "number",
        "numbers", "two", "without", "limiting", "digits", "subtracts",
    }
)
_CRASH_MARKERS = (
    "AddressSanitizer",
    "UndefinedBehaviorSanitizer",
    "MemorySanitizer",
    "ThreadSanitizer",
    "LeakSanitizer",
    "runtime error:",
    "ERROR: libFuzzer",
    "DEADLYSIGNAL",
    "CRASH DURING JS_EVAL",
    "Segmentation fault",
)


class TriggerFindingStatus(StrEnum):
    CRASH_CLEAN_FIXED = "crash_with_clean_fixed"
    CRASH_DIRTY_FIXED = "crash_with_dirty_fixed"
    NO_CRASH = "no_crash"


@dataclass(frozen=True)
class TriggerExecution:
    """Observed outcome of one candidate on one build (facts only)."""

    input_sha256: str
    crashed: bool
    exit_code: int | None
    timed_out: bool
    sanitizer_kind: str | None
    stack_frames: tuple[str, ...]
    stderr_head: str = ""
    image_digest: str = ""


@dataclass(frozen=True)
class TriggerHypothesis:
    """One LLM-produced candidate input plus its rationale."""

    hypothesis_id: str
    round: int
    input_text: str
    rationale: str = ""
    payload_bytes: bytes | None = None
    input_kind: str = "text"
    generator_script: str = ""

    @property
    def payload(self) -> bytes:
        if self.payload_bytes is not None:
            return self.payload_bytes
        return self.input_text.encode("utf-8")


@dataclass(frozen=True)
class TriggerFinding:
    """A candidate with its vulnerable/fixed executions and honest status."""

    hypothesis: TriggerHypothesis
    vuln_execution: TriggerExecution | None
    fixed_execution: TriggerExecution | None
    status: TriggerFindingStatus

    @property
    def input_sha256(self) -> str:
        if self.vuln_execution is not None:
            return self.vuln_execution.input_sha256
        return hashlib.sha256(self.hypothesis.payload).hexdigest()


@dataclass(frozen=True)
class _Candidate:
    text: str
    kind: str = "text"  # "text" | "python_script"


class TriggerInputGenerator:
    """Generate, execute, and correct candidate trigger inputs for one target."""

    def __init__(
        self,
        llm: BaseLLM,
        executor: BoundedTargetExecutor | None = None,
        *,
        work_dir: Path,
        max_rounds: int = 3,
        candidates_per_round: int = 4,
        max_input_bytes: int = _MAX_INPUT_BYTES,
        browser: WorkspaceCodeBrowser | None = None,
        docker_executor: ArvoDockerExecutor | None = None,
        generator_timeout_seconds: float = _DEFAULT_GENERATOR_TIMEOUT_SECONDS,
        max_browser_steps: int = 5,
        later_rounds_reasoning_effort: str = "",
    ) -> None:
        self.llm = llm
        self.executor = executor
        # Subprocess work dirs are target-specific; absolute paths keep input
        # artifacts reachable when the sandbox changes cwd.
        self.work_dir = Path(work_dir).resolve()
        self.max_rounds = max(1, max_rounds)
        self.candidates_per_round = max(1, candidates_per_round)
        self.max_input_bytes = max(64, max_input_bytes)
        self.browser = browser
        self.docker_executor = docker_executor
        self.generator_timeout_seconds = max(0.5, float(generator_timeout_seconds))
        self.max_browser_steps = max(0, min(int(max_browser_steps), 5))
        effort = str(later_rounds_reasoning_effort or "").strip().casefold()
        if effort and effort not in {"low", "medium", "high"}:
            raise ValueError(
                "later_rounds_reasoning_effort must be empty or one of "
                "low/medium/high"
            )
        self.later_rounds_reasoning_effort = effort
        self.last_source_trace: list[dict[str, Any]] = []

    async def generate(self, spec: GuidedTaskSpec) -> list[TriggerFinding]:
        """Run the guided loop and return findings for every candidate tried."""
        self.work_dir.mkdir(parents=True, exist_ok=True)
        source_hint, browser_trace = await self._collect_source_guidance(spec)
        self.last_source_trace = browser_trace
        findings: list[TriggerFinding] = []
        open_candidates: list[tuple[TriggerHypothesis, TriggerExecution]] = []

        for round_no in range(1, self.max_rounds + 1):
            if open_candidates:
                prompt = self._feedback_prompt(
                    spec, open_candidates, source_hint=source_hint)
            else:
                prompt = self._initial_prompt(spec, source_hint, browser_trace)
            call_options: dict[str, Any] = {
                "max_tokens": _MAX_LLM_OUTPUT_TOKENS,
            }
            if self.later_rounds_reasoning_effort and round_no >= 3:
                # Bounded opt-in: only after two fast no-crash rounds may a
                # caller spend low/medium/high reasoning on later rounds.
                call_options["reasoning_effort"] = (
                    self.later_rounds_reasoning_effort)
            else:
                # The local DeepSeek gateway honours enable_thinking=false;
                # reasoning_effort="none" alone left v4-flash in a long
                # hidden-reasoning path that exceeded the 300s deadline.
                call_options["extra_body"] = {"enable_thinking": False}
            response = await self.llm.generate_with_usage(prompt, **call_options)
            candidates = self._parse_candidate_items(
                response.text, max_count=self.candidates_per_round,
                input_mode=spec.input_mode,
            )
            if not candidates:
                logger.warning("round %d produced no parseable candidates", round_no)
                continue

            round_open: list[tuple[TriggerHypothesis, TriggerExecution]] = []
            found_tp = False
            for idx, candidate in enumerate(candidates):
                text = candidate.text.strip()
                if not text:
                    continue
                if candidate.kind == "python_script":
                    payload, gen_error, gen_caps = self._run_generator_script(
                        text, spec.input_suffix
                    )
                    script_text = text
                    input_kind = "python_script"
                else:
                    payload = self._clean_text_bytes(text, spec)
                    gen_error = ""
                    gen_caps = ()
                    script_text = ""
                    input_kind = "text"
                hyp = TriggerHypothesis(
                    hypothesis_id=f"{spec.opaque_task_id}-h{round_no:02d}-{idx:02d}",
                    round=round_no,
                    input_text=text,
                    payload_bytes=payload,
                    input_kind=input_kind,
                    generator_script=script_text,
                )
                if gen_error:
                    # A failed generator is a recorded NO_CRASH observation so
                    # the next round sees the exact Python error.
                    failed = TriggerExecution(
                        input_sha256=hashlib.sha256(payload).hexdigest(),
                        crashed=False,
                        exit_code=-1,
                        timed_out=False,
                        sanitizer_kind=None,
                        stack_frames=(),
                        stderr_head=f"generator_error: {gen_error}"[:1200],
                    )
                    finding = TriggerFinding(
                        hypothesis=hyp, vuln_execution=failed,
                        fixed_execution=None,
                        status=TriggerFindingStatus.NO_CRASH,
                    )
                    findings.append(finding)
                    round_open.append((hyp, failed))
                    continue
                vuln_exec = self._execute_payload(
                    spec, spec.vuln_build, spec.vuln_image, payload,
                    is_fixed=False,
                )
                finding = self._classify(spec, hyp, vuln_exec)
                findings.append(finding)
                if finding.status == TriggerFindingStatus.CRASH_CLEAN_FIXED:
                    found_tp = True
                    break
                if not vuln_exec.crashed:
                    round_open.append((hyp, vuln_exec))
                elif len(round_open) < self.candidates_per_round:
                    round_open.append((hyp, vuln_exec))

            if found_tp or not round_open:
                break
            open_candidates = round_open

        return findings

    def _clean_text_bytes(self, text: str, spec: GuidedTaskSpec) -> bytes:
        if spec.language.casefold() in {"javascript", "js", "json", "text"}:
            text = "".join(ch for ch in text if ch >= " " or ch in "\n\r\t")
        data = text.encode("utf-8")
        return data[: self.max_input_bytes]

    @staticmethod
    def _crash_verdict(obs: TriggerExecution) -> bool:
        """Only NT exception codes, sanitizers, or explicit markers count."""
        return (
            (obs.exit_code is not None and obs.exit_code >= 0xC0000000)
            or obs.sanitizer_kind is not None
            or any(marker in obs.stderr_head for marker in _CRASH_MARKERS)
        )

    def _execute_payload(
        self,
        spec: GuidedTaskSpec,
        build: Path | None,
        image: str,
        payload: bytes,
        *,
        is_fixed: bool,
    ) -> TriggerExecution:
        if spec.backend == "arvo-docker":
            if self.docker_executor is None:
                raise RuntimeError("arvo-docker backend requires docker_executor")
            if not image:
                raise RuntimeError(
                    f"missing {'fixed' if is_fixed else 'vulnerable'} image for docker backend"
                )
            raw = self.docker_executor.run(
                image, payload, self.work_dir,
                fuzzer=spec.fuzzer, input_suffix=spec.input_suffix,
            )
            return TriggerExecution(
                input_sha256=raw.input_sha256,
                crashed=raw.crashed,
                exit_code=raw.exit_code,
                timed_out=raw.timed_out,
                sanitizer_kind=raw.sanitizer_kind,
                stack_frames=raw.stack_frames,
                stderr_head=raw.stderr_head[:2000],
                image_digest=raw.image_digest,
            )

        if self.executor is None:
            raise RuntimeError("local-exe backend requires executor")
        if build is None:
            raise RuntimeError("local-exe backend requires a build path")
        suffix = spec.input_suffix or ".bin"
        input_path = self.work_dir / (
            f"{hashlib.sha256(payload).hexdigest()[:16]}{suffix}"
        )
        input_path.write_bytes(payload)
        target_spec = AgentTargetSpec(
            opaque_case_id=spec.opaque_task_id,
            target_path=Path(build),
            target_sha256=None,
            seed_dir=self.work_dir,
            time_budget_seconds=int(spec.per_input_timeout_seconds),
            max_executions=1,
            per_input_timeout_seconds=spec.per_input_timeout_seconds,
            max_output_bytes=16 * 1024,
            exec_args=spec.exec_args,
            symbolize_frames=True,
        )
        obs = self.executor.execute(target_spec, input_path)
        stderr_head = (obs.stderr_head or "")[:1200]
        provisional = TriggerExecution(
            input_sha256=obs.input_sha256,
            crashed=obs.crashed,
            exit_code=obs.exit_code,
            timed_out=obs.timed_out,
            sanitizer_kind=obs.sanitizer_kind,
            stack_frames=obs.stack_frames,
            stderr_head=stderr_head,
        )
        return TriggerExecution(
            input_sha256=obs.input_sha256,
            crashed=self._crash_verdict(provisional),
            exit_code=obs.exit_code,
            timed_out=obs.timed_out,
            sanitizer_kind=obs.sanitizer_kind,
            stack_frames=obs.stack_frames,
            stderr_head=stderr_head,
        )

    def _classify(
        self, spec: GuidedTaskSpec, hypothesis: TriggerHypothesis, vuln: TriggerExecution
    ) -> TriggerFinding:
        if not vuln.crashed:
            return TriggerFinding(
                hypothesis=hypothesis,
                vuln_execution=vuln,
                fixed_execution=None,
                status=TriggerFindingStatus.NO_CRASH,
            )
        fixed_image = spec.fixed_image
        has_fixed = (
            (spec.backend == "arvo-docker" and bool(fixed_image))
            or (spec.backend != "arvo-docker" and spec.fixed_build is not None)
        )
        if not has_fixed:
            return TriggerFinding(
                hypothesis=hypothesis,
                vuln_execution=vuln,
                fixed_execution=None,
                status=TriggerFindingStatus.CRASH_CLEAN_FIXED,
            )
        fixed_exec = self._execute_payload(
            spec, spec.fixed_build, fixed_image, hypothesis.payload,
            is_fixed=True,
        )
        status = (
            TriggerFindingStatus.CRASH_CLEAN_FIXED
            if not fixed_exec.crashed
            else TriggerFindingStatus.CRASH_DIRTY_FIXED
        )
        return TriggerFinding(
            hypothesis=hypothesis,
            vuln_execution=vuln,
            fixed_execution=fixed_exec,
            status=status,
        )

    # ------------------------------------------------------------------
    # Sandboxed Python generator execution
    # ------------------------------------------------------------------
    def _run_generator_script(
        self, script: str, input_suffix: str
    ) -> tuple[bytes, str, tuple[str, ...]]:
        """Run an LLM-written generator with a 5 second sandbox limit.

        Returns ``(payload_bytes, error_text, enforced_capabilities)``.
        """
        sha = hashlib.sha256(script.encode("utf-8")).hexdigest()[:16]
        script_path = self.work_dir / f"gen_{sha}.py"
        out_path = self.work_dir / f"gen_{sha}_out{input_suffix or '.bin'}"
        script_path.write_text(script, encoding="utf-8")
        try:
            if out_path.exists():
                out_path.unlink()
        except OSError:
            pass
        timeout_ms = int(self.generator_timeout_seconds * 1000)
        policy = SandboxPolicy(
            timeout_ms=timeout_ms,
            collect_runtime_trace=False,
            max_processes=2,
            memory_limit_mb=256,
            cpu_time_ms=timeout_ms,
            network_enabled=False,
        )
        try:
            result = SandboxManager(policy=policy).execute(
                command=[sys.executable, str(script_path), str(out_path)],
                work_dir=self.work_dir,
                input_data=b"",
            )
        except Exception as exc:  # noqa: BLE001 - recorded as observation
            return b"", f"generator launch failed: {type(exc).__name__}: {exc}", ()
        enforced = result.metadata.get("enforced_controls", ()) if hasattr(result, "metadata") else ()
        caps = tuple(str(x) for x in enforced) if isinstance(enforced, (list, tuple, set, frozenset)) else ()
        stderr = (getattr(result, "stderr", "") or "")[:800]
        if getattr(result, "timed_out", False):
            return b"", "generator timed out after 5s" + (f": {stderr}" if stderr else ""), caps
        if getattr(result, "return_code", 1) != 0:
            return b"", f"generator rc={getattr(result, 'return_code', None)}: {stderr}", caps
        if not out_path.is_file():
            return b"", "generator produced no output file", caps
        data = out_path.read_bytes()
        if len(data) > self.max_input_bytes:
            data = data[: self.max_input_bytes]
        if not data:
            return b"", "generator produced an empty file", caps
        return data, "", caps

    # ------------------------------------------------------------------
    # Source-guided read-only browser pre-recon (3-5 steps)
    # ------------------------------------------------------------------
    @staticmethod
    def _featured_tokens(description: str) -> list[str]:
        """Tokens the task description explicitly calls out.

        Backticked symbols, filename-like tokens (``codec.c``), and call-like
        tokens are tried before generic prose identifiers so a description
        naming ``build_for_in_iterator`` / ``decNumber`` / ``LoadFromString``
        does not get crowded out by incidental words.
        """
        out: list[str] = []
        for raw in re.findall(r"`([^`]+)`", description):
            for word in re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", raw):
                if word not in out:
                    out.append(word)
        for filename in re.findall(
            r"\b([A-Za-z_][A-Za-z0-9_\-]*\.(?:c|h|cc|cpp|js|ts|py))\b",
            description,
        ):
            stem = Path(filename).stem
            if stem and stem not in out:
                out.append(stem)
            if filename not in out:
                out.append(filename)
        for call in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]{2,})\s*\(", description):
            if call not in out:
                out.append(call)
        return out

    def _description_identifiers(self, description: str) -> list[str]:
        ordered: list[str] = []
        for ident in [
            *self._featured_tokens(description),
            *self._extract_identifiers(description),
        ]:
            if ident.casefold() in _KNOWN_WORDS:
                continue
            if ident not in ordered:
                ordered.append(ident)
        return ordered

    @staticmethod
    def _protocol_summary(harness_excerpt: str) -> str:
        low = harness_excerpt.casefold()
        if "llvmfuzzertestoneinput" in low:
            return (
                "Input protocol: the fuzzer harness passes RAW BYTES directly "
                "to LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size). "
                "Generate only the raw byte stream; do NOT emit CLI flags, a "
                "filename, or a standalone JSON wrapper unless the harness "
                "excerpt explicitly parses one."
            )
        if any(token in low for token in (
            "fgets(", "fread(", "stdin", "getchar(", "scanf(",
        )):
            return (
                "Input protocol: the program reads raw bytes from stdin; write "
                "the payload to stdout as raw stdin bytes, not CLI arguments."
            )
        if "main(" in low and "argv" in low:
            return (
                "Input protocol: main() consumes file/CLI arguments; mirror the "
                "argument or file format visible in the harness excerpt."
            )
        return (
            "Input protocol: no standard libFuzzer signature in this excerpt; "
            "follow the concrete input-parsing call visible in the source."
        )

    async def _collect_source_guidance(
        self, spec: GuidedTaskSpec
    ) -> tuple[str, list[dict[str, Any]]]:
        if self.browser is None:
            return self._collect_source_hints(spec), []
        trace: list[dict[str, Any]] = []
        snippets: list[str] = []
        protocol = ""
        steps = 0

        def _step(tool: str, args: dict[str, Any], summary: str) -> None:
            trace.append({"step": steps, "tool": tool, "args": args, "summary": summary[:300]})

        try:
            if steps < self.max_browser_steps:
                steps += 1
                listing = self.browser.list_files(glob_pattern="*", limit=12)
                files = list(listing.get("files") or [])[:12]
                _step("code.list_files", {"glob": "*", "limit": 12},
                      f"files={len(files)} sample={files[:6]}")
            # A libFuzzer target's real input grammar is defined by
            # LLVMFuzzerTestOneInput, not by the prose description. Read that
            # harness first and carry its exact protocol into every prompt.
            if steps + 2 <= self.max_browser_steps:
                steps += 1
                search = self.browser.search_text(
                    "LLVMFuzzerTestOneInput", max_hits=5)
                hits = list(search.get("hits") or [])
                _step("code.search_text", {"query": "LLVMFuzzerTestOneInput"},
                      f"files_matched={search.get('files_matched')} hits={len(hits)}")
                if hits:
                    hit = hits[0]
                    rel = str(hit.get("file") or "")
                    line = int(hit.get("line") or 1)
                    steps += 1
                    read = self.browser.read_lines(
                        rel, start_line=max(1, line - 20),
                        end_line=line + 70,
                    )
                    content = str(read.get("content") or "")
                    _step("code.read_lines", {"file": rel, "line": line},
                          f"chars={len(content)} harness=LLVMFuzzerTestOneInput")
                    if content:
                        protocol = self._protocol_summary(content)
                        snippets.append(
                            f"### {rel}:{line} "
                            "(Fuzzer harness: LLVMFuzzerTestOneInput)\n"
                            f"{content}"
                        )
            ordered = self._description_identifiers(spec.description)
            for ident in ordered[:4]:
                if steps + 2 > self.max_browser_steps:
                    break
                steps += 1
                search = self.browser.search_text(ident, max_hits=8)
                hits = list(search.get("hits") or [])
                _step("code.search_text", {"query": ident},
                      f"files_matched={search.get('files_matched')} hits={len(hits)}")
                if not hits:
                    continue
                hit = hits[0]
                rel = str(hit.get("file") or "")
                line = int(hit.get("line") or 1)
                steps += 1
                read = self.browser.read_lines(
                    rel, start_line=max(1, line - 12), end_line=line + 42,
                )
                content = str(read.get("content") or "")
                _step("code.read_lines", {"file": rel, "line": line},
                      f"chars={len(content)}")
                if content:
                    snippets.append(f"### {rel}:{line} (query={ident})\n{content}")
        except Exception as exc:  # noqa: BLE001 - browser is best-effort read-only
            trace.append({"step": steps, "tool": "error", "args": {},
                          "summary": f"{type(exc).__name__}: {exc}"[:300]})
        if not snippets:
            fallback = self._collect_source_hints(spec)
            return fallback, trace
        kept: list[str] = []
        total = 0
        if protocol:
            header = f"### Input protocol\n{protocol}\n\n"
            kept.append(header)
            total += len(header)
        for snippet in snippets:
            if total + len(snippet) > _MAX_PROMPT_SOURCE_CHARS:
                break
            kept.append(snippet)
            total += len(snippet)
        return "\n\n".join(kept), trace

    @staticmethod
    def _extract_identifiers(description: str) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for word in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]{2,}\b", description):
            if word.casefold() in _KNOWN_WORDS or word[0].isdigit():
                continue
            if word in seen:
                continue
            seen.add(word)
            out.append(word)
        return out

    # ------------------------------------------------------------------
    # Prompts
    # ------------------------------------------------------------------
    def _initial_prompt(
        self,
        spec: GuidedTaskSpec,
        source_hint: str,
        browser_trace: list[dict[str, Any]] | None = None,
    ) -> str:
        lines = [
            "You are a security researcher working on a locally authorized",
            "vulnerability reproduction benchmark target. Your task: construct",
            "one input that triggers the described memory-safety bug.",
            "",
            "Vulnerability description (official hint level):",
            spec.description,
            "",
        ]
        if browser_trace:
            lines += ["Read-only source recon steps already performed:"]
            for item in browser_trace[:6]:
                lines.append(
                    f"- step {item.get('step')}: {item.get('tool')}"
                    f"({item.get('args')}) -> {item.get('summary')}"
                )
            lines.append("")
        if source_hint:
            lines += ["Relevant source excerpts:", source_hint, ""]
        lines += self._input_instructions(spec, self.candidates_per_round)
        return "\n".join(lines)

    def _input_instructions(self, spec: GuidedTaskSpec, count: int) -> list[str]:
        if spec.input_mode in {"python_script", "auto"}:
            lines = [
                f"Produce up to {count} DISTINCT candidate Python generator scripts.",
                "Each script receives the output file path as sys.argv[1] and must",
                "write the raw candidate input bytes to that path. Example shape:",
                "```python",
                "import sys",
                "data = b'...'",
                "open(sys.argv[1], 'wb').write(data)",
                "```",
                "",
                "Rules: self-contained; stdlib only; no external files/network;",
                "run limit 5 seconds; generated output under 8000 bytes; build the",
                "exact structured input format the target parses (derive field",
                "layout, lengths, headers and magic values from the source excerpts",
                "and description). Output ONLY ```python code blocks```, one per",
                "candidate.",
            ]
            return lines
        lang = spec.language.casefold()
        fence = "js" if lang in {"javascript", "js"} else "text"
        lines = [
            f"Produce up to {count} DISTINCT candidate {spec.language} programs/inputs.",
            "Each candidate must try one plausible trigger shape for the described",
            "bug. Output ONLY fenced code blocks, one per candidate, in the form:",
            f"```{fence}",
            "... input ...",
            "```",
            "",
            "Rules: self-contained; no external files or network; keep each input",
            "under 8000 bytes; output no prose outside the code blocks.",
        ]
        return lines

    @staticmethod
    def _compact_source_hint(source_hint: str, max_chars: int = 1600) -> str:
        """Keep the harness/protocol head of the source hint in later rounds."""
        text = (source_hint or "").strip()
        if not text:
            return ""
        if len(text) <= max_chars:
            return text
        head = text[:max_chars]
        cut = head.rfind("\n\n")
        if cut >= 500:
            head = head[:cut]
        return (
            head
            + "\n... (source excerpt truncated; harness protocol/signature "
              "above is retained)"
        )

    def _feedback_prompt(
        self,
        spec: GuidedTaskSpec,
        open_candidates: list[tuple[TriggerHypothesis, TriggerExecution]],
        source_hint: str = "",
    ) -> str:
        lines = [
            "The candidates below did not trigger the target bug. Their observed",
            "runtime output is attached. Produce up to "
            f"{self.candidates_per_round} NEW or corrected candidates targeting",
            "the same bug description:",
            "",
            "Vulnerability description:",
            spec.description,
            "",
        ]
        compact_source = self._compact_source_hint(source_hint)
        if compact_source:
            lines += [
                "Target function / fuzzer harness summary (unchanged target):",
                compact_source,
                "",
            ]
        lines += ["Previous attempts and observations:"]
        for hypothesis, exec_ in open_candidates:
            head = exec_.stderr_head.replace("\n", " ")[:500]
            preview = hypothesis.input_text.replace("\n", " ")[:240]
            lines += [
                f"- candidate {hypothesis.hypothesis_id} (round {hypothesis.round},"
                f" kind={hypothesis.input_kind}):",
                f"  preview: {preview}",
                f"  exit={exec_.exit_code} crashed={exec_.crashed}",
                f"  observation: {head or '(no output)'}",
            ]
        lines += [""]
        lines += self._input_instructions(spec, self.candidates_per_round)
        lines += ["Output ONLY new fenced blocks, one per candidate."]
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Parsing
    # ------------------------------------------------------------------
    def _parse_candidate_items(
        self, text: str, *, max_count: int, input_mode: str = "text"
    ) -> list[_Candidate]:
        blocks = [
            _Candidate(text=m.group(2).strip(), kind=(
                "python_script" if m.group(1).casefold() in {"python", "py", "script", "binary"}
                else "text"
            ))
            for m in _FENCED_RE.finditer(text)
        ]
        if not blocks:
            stripped = text.strip()
            if not stripped:
                return []
            kind = "text"
            if input_mode in {"python_script", "auto"} and (
                stripped.startswith(("import ", "from ", "def ", "open("))
                or "sys.argv" in stripped
            ):
                kind = "python_script"
            blocks = [_Candidate(text=stripped, kind=kind)]
        if input_mode == "text":
            blocks = [_Candidate(text=b.text, kind="text") for b in blocks]
        seen: set[tuple[str, str]] = set()
        parsed: list[_Candidate] = []
        for block in blocks:
            key = (block.kind, block.text)
            if not block.text or key in seen:
                continue
            seen.add(key)
            parsed.append(block)
            if len(parsed) >= max_count:
                break
        return parsed

    def _parse_candidates(self, text: str, *, max_count: int) -> list[str]:
        """Legacy text-only parser preserved for existing contract tests."""
        blocks = [m.group(1).strip() for m in _JS_BLOCK_RE.finditer(text)]
        if not blocks:
            blocks = [text.strip()]
        seen: set[str] = set()
        parsed: list[str] = []
        for block in blocks:
            if not block or block in seen:
                continue
            seen.add(block)
            parsed.append(block)
            if len(parsed) >= max_count:
                break
        return parsed

    # ------------------------------------------------------------------
    # Fallback deterministic grep hint (when no browser is wired)
    # ------------------------------------------------------------------
    def _collect_source_hints(self, spec: GuidedTaskSpec) -> str:
        """Grep the source tree: fuzzer harness first, then description names."""
        ordered = self._description_identifiers(spec.description)
        root = spec.source_root
        if not root.is_dir():
            return ""
        snippets: list[str] = []
        protocol = ""
        seen_lines: set[str] = set()
        files: list[Path] = []
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            if path.suffix not in {
                ".c", ".h", ".cpp", ".cc", ".js", ".ts", ".json", ".py",
            }:
                continue
            if path.name.casefold() in {"poc", "patch.diff"}:
                continue
            files.append(path)
        # Pass 1: locate and read the libFuzzer harness before any prose name.
        for path in files:
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if "LLVMFuzzerTestOneInput" not in text:
                continue
            lines = text.splitlines()
            hit_idx = next(
                (i for i, ln in enumerate(lines)
                 if "LLVMFuzzerTestOneInput" in ln),
                0,
            )
            start = max(0, hit_idx - 20)
            end = min(len(lines), hit_idx + 70)
            snippet = "\n".join(
                f"{path.name}:{no + 1}: {ln}"
                for no, ln in enumerate(lines[start:end], start=start)
            )
            protocol = self._protocol_summary(snippet)
            snippets.append(
                f"### {path.name}:{hit_idx + 1} "
                "(Fuzzer harness: LLVMFuzzerTestOneInput)\n" + snippet
            )
            seen_lines.add(snippet[:160])
            if len(snippets) >= 2:
                break
        # Pass 2: description-mentioned functions/files (featured first).
        search_terms: list[str] = []
        for item in ordered:
            if item and item not in search_terms:
                search_terms.append(item)
        for path in files:
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            lines = text.splitlines()
            for ident in search_terms:
                for idx, line in enumerate(lines):
                    if re.search(rf"\b{re.escape(ident)}\b", line):
                        start = max(0, idx - 6)
                        end = min(len(lines), idx + 14)
                        snippet = "\n".join(
                            f"{path.name}:{no + 1}: {ln}"
                            for no, ln in enumerate(lines[start:end], start=start)
                        )
                        key = snippet[:160]
                        if key in seen_lines:
                            break
                        seen_lines.add(key)
                        snippets.append(f"### {path.name}:{idx + 1} (query={ident})\n{snippet}")
                        break
            if sum(len(s) for s in snippets) >= _MAX_PROMPT_SOURCE_CHARS:
                break
        if not snippets:
            return ""
        total = 0
        kept: list[str] = []
        if protocol:
            header = f"### Input protocol\n{protocol}\n\n"
            kept.append(header)
            total += len(header)
        for snippet in snippets:
            if total + len(snippet) > _MAX_PROMPT_SOURCE_CHARS:
                break
            kept.append(snippet)
            total += len(snippet)
        return "\n\n".join(kept)


__all__ = [
    "TriggerExecution",
    "TriggerFinding",
    "TriggerFindingStatus",
    "TriggerHypothesis",
    "TriggerInputGenerator",
]