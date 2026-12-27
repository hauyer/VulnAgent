"""Coverage-stagnation driven structured seed evolution.

Blind mutation saturates: once libFuzzer stops finding new edges, more of the
same mutation budget buys nothing.  This module asks the injected ``BaseLLM``
for a *stdlib-only Python script* that materialises structurally valid, boundary
and malformed samples for the target format, runs that script in a throw-away
sandbox and injects whatever survives validation into the live corpus.

Design boundaries (``AGENTS.md`` §2.2, §12, §16.1):

* the model is reached through ``BaseLLM`` only — no vendor client, no implicit
  provider selection;
* the trigger is budget-aware and bounded, so a stalled campaign cannot burn
  tokens indefinitely (``max_rounds`` defaults to 2 per target);
* generated code never runs inside this process: a separate interpreter, an
  isolated flag set, a minimal environment and a hard timeout;
* nothing here decides a vulnerability state.  It only adds corpus inputs and
  reports causal telemetry (``cov_before`` / ``cov_after`` / ``delta_cov``);
* failures degrade to ``status="failed"`` and the caller keeps fuzzing.

The telemetry row written by :meth:`SeedEvolutionOutcome.event` is the object the
campaign persists under ``seed_evolution_events`` in ``manifest.json``.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence

from vulnagent.llm.base import BaseLLM

#: Imports a generated sample script may never use.  The sandbox already blocks
#: the network and runs with ``-I``, but refusing dangerous imports up front
#: turns a silent hang into an explicit, auditable rejection.
_FORBIDDEN_SCRIPT_TOKENS = (
    "subprocess", "socket", "urllib", "http.client", "requests", "ctypes",
    "multiprocessing", "os.system", "os.popen", "shutil.rmtree", "pty.",
    "__import__(", "eval(", "exec(",
)

_CODE_BLOCK = re.compile(
    r"```(?:python|py)?\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class SeedEvolutionPolicy:
    """Budget and shape limits for one evolution round."""

    min_stagnation_seconds: float = 60.0
    min_remaining_budget_seconds: float = 90.0
    max_rounds: int = 2
    samples_min: int = 12
    samples_max: int = 24
    max_sample_bytes: int = 65536
    script_timeout_seconds: float = 10.0
    max_prompt_tokens: int = 4000

    def __post_init__(self) -> None:
        if self.max_rounds < 0:
            raise ValueError("max_rounds must not be negative")
        if self.samples_min <= 0 or self.samples_max < self.samples_min:
            raise ValueError("invalid sample count window")
        if self.max_sample_bytes <= 0:
            raise ValueError("max_sample_bytes must be positive")


@dataclass(frozen=True, slots=True)
class StagnationState:
    """What the caller measured about the current fuzz progress."""

    cov: int | None
    ft: int | None
    stagnant_seconds: float
    remaining_budget_seconds: float


def should_trigger(
    state: StagnationState,
    *,
    rounds_used: int,
    policy: SeedEvolutionPolicy,
) -> tuple[bool, str]:
    """Decide whether one more evolution round is allowed, with the reason."""

    if rounds_used >= policy.max_rounds:
        return False, "max_rounds_reached"
    if state.stagnant_seconds < policy.min_stagnation_seconds:
        return False, "not_stagnant"
    if state.remaining_budget_seconds < policy.min_remaining_budget_seconds:
        return False, "insufficient_remaining_budget"
    return True, "stagnation_detected"


@dataclass(frozen=True, slots=True)
class SeedEvolutionContext:
    """Read-only facts the model is allowed to see."""

    target_id: str
    fuzzer: str = ""
    sanitizer: str = ""
    harness_excerpt: str = ""
    dict_tokens: tuple[str, ...] = ()
    corpus_header_stats: tuple[dict[str, Any], ...] = ()
    cov: int | None = None
    ft: int | None = None
    stagnant_seconds: float = 0.0
    max_len: int = 65536


@dataclass(frozen=True, slots=True)
class GeneratedSample:
    name: str
    size: int
    sha256: str
    path: Path


@dataclass
class SeedEvolutionOutcome:
    """Result of one evolution round plus the manifest telemetry row."""

    status: str
    reason: str
    round_index: int
    cov_before: int | None = None
    ft_before: int | None = None
    samples_generated: int = 0
    samples_injected: int = 0
    duplicates: int = 0
    script_sha256: str | None = None
    script_error: str | None = None
    model: dict[str, Any] = field(default_factory=dict)
    samples: tuple[GeneratedSample, ...] = ()
    cov_after: int | None = None
    ft_after: int | None = None
    delta_cov: int | None = None

    def record_probe(self, *, cov_after: int | None, ft_after: int | None) -> None:
        """Attach the post-injection probe result (the only causal signal)."""

        self.cov_after = cov_after
        self.ft_after = ft_after
        if (
            isinstance(self.cov_before, int)
            and isinstance(cov_after, int)
        ):
            self.delta_cov = cov_after - self.cov_before
        else:
            self.delta_cov = None

    def event(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "reason": self.reason,
            "round_index": self.round_index,
            "cov_before": self.cov_before,
            "ft_before": self.ft_before,
            "cov_after": self.cov_after,
            "ft_after": self.ft_after,
            "delta_cov": self.delta_cov,
            "samples_generated": self.samples_generated,
            "samples_injected": self.samples_injected,
            "duplicates": self.duplicates,
            "script_sha256": self.script_sha256,
            "script_error": self.script_error,
            "model": dict(self.model),
            "sample_names": [item.name for item in self.samples],
        }


def build_prompt(context: SeedEvolutionContext, policy: SeedEvolutionPolicy) -> str:
    """Render the structured request; no secrets, no host paths."""

    dict_tokens = ", ".join(context.dict_tokens[:60]) or "(none)"
    headers = json.dumps(
        list(context.corpus_header_stats)[:12], ensure_ascii=False, sort_keys=True)
    harness = context.harness_excerpt.strip() or "(harness source unavailable)"
    return (
        "You are generating fuzz seeds for a parser/decoder target.\n"
        f"target: {context.target_id}\n"
        f"fuzzer entry: {context.fuzzer}\n"
        f"sanitizer: {context.sanitizer or 'unknown'}\n"
        f"max input size: {context.max_len} bytes\n"
        f"current coverage: cov={context.cov} ft={context.ft} "
        f"(stalled {context.stagnant_seconds:.0f}s without new edges)\n"
        f"dictionary tokens: {dict_tokens}\n"
        f"existing corpus header statistics: {headers}\n"
        "harness excerpt (100 lines around LLVMFuzzerTestOneInput):\n"
        f"{harness}\n\n"
        "Write ONE self-contained Python 3 script (standard library only, no "
        "network, no subprocesses) that writes "
        f"{policy.samples_min}-{policy.samples_max} distinct binary sample files "
        f"into the directory passed as sys.argv[1]. Each sample must be non-empty, "
        f"at most {policy.max_sample_bytes} bytes, and must exercise a different "
        "structural path: valid headers, boundary lengths (0/1/2/max), truncated "
        "fields, and intentionally malformed variants. Deduplicate by content. "
        "Return the script inside a single ```python fenced block and nothing else."
    )


def extract_python_script(text: str) -> str | None:
    """Pull the first fenced Python block out of a model response."""

    if not isinstance(text, str):
        return None
    match = _CODE_BLOCK.search(text)
    if match is None:
        return None
    script = match.group(1).strip("\n")
    return script or None


def script_is_safe(script: str) -> tuple[bool, str]:
    """Reject obviously unsafe generated code before it is ever executed."""

    lowered = script.lower()
    for token in _FORBIDDEN_SCRIPT_TOKENS:
        if token in lowered:
            return False, f"forbidden_token:{token}"
    if "sys.argv[1]" not in script:
        return False, "missing_output_directory_argument"
    return True, "ok"


def _sandbox_env(sandbox: Path) -> dict[str, str]:
    """Minimal environment: no proxy, no credentials, no user site-packages."""

    return {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONIOENCODING": "utf-8",
        "PYTHONNOUSERSITE": "1",
        "HOME": str(sandbox),
        "TMPDIR": str(sandbox),
    }


def execute_sample_script(
    script: str,
    sandbox: Path,
    *,
    policy: SeedEvolutionPolicy,
    python: str | None = None,
) -> tuple[str, list[Path], str]:
    """Run the generated script in isolation; return ``(status, files, detail)``."""

    sandbox.mkdir(parents=True, exist_ok=True)
    script_path = sandbox / "generate_seeds.py"
    script_path.write_text(script, encoding="utf-8")
    samples_dir = sandbox / "samples"
    samples_dir.mkdir(parents=True, exist_ok=True)
    interpreter = python or sys.executable
    try:
        completed = subprocess.run(
            [interpreter, "-I", "-S", str(script_path), str(samples_dir)],
            cwd=str(sandbox),
            env=_sandbox_env(sandbox),
            timeout=policy.script_timeout_seconds,
            capture_output=True,
            text=True,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "timeout", [], f"script exceeded {policy.script_timeout_seconds}s"
    except OSError as exc:  # interpreter missing / not executable
        return "unavailable", [], f"interpreter error: {exc}"

    detail = (completed.stderr or "").strip()[-800:]
    if completed.returncode != 0:
        return "script_error", [], detail or f"rc={completed.returncode}"

    files = sorted(
        path for path in samples_dir.rglob("*")
        if path.is_file()
    )
    return "ok", files, detail


def _collect_samples(
    files: Iterable[Path],
    *,
    existing_digests: set[str],
    policy: SeedEvolutionPolicy,
) -> tuple[list[tuple[GeneratedSample, bytes]], int]:
    """Filter to non-empty, unique, size-bounded samples."""

    collected: list[tuple[GeneratedSample, bytes]] = []
    seen = set(existing_digests)
    duplicates = 0
    for path in files:
        if len(collected) >= policy.samples_max:
            break
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if not data or len(data) > policy.max_sample_bytes:
            continue
        digest = hashlib.sha256(data).hexdigest()
        if digest in seen:
            duplicates += 1
            continue
        seen.add(digest)
        collected.append((
            GeneratedSample(
                name=path.name, size=len(data), sha256=digest,
                path=path,
            ),
            data,
        ))
    return collected, duplicates


def _usage_record(llm: BaseLLM, response: Any) -> dict[str, Any]:
    """Best-effort, non-fabricating usage/cost record for one call."""

    usage = getattr(response, "usage", None)
    record: dict[str, Any] = {
        "provider": getattr(llm, "provider", None) or type(llm).__name__,
        "model": getattr(llm, "model", None),
        "prompt_tokens": getattr(usage, "prompt_tokens", None) if usage else None,
        "completion_tokens": (
            getattr(usage, "completion_tokens", None) if usage else None),
        "cost_estimate": None,
    }
    pricing = getattr(llm, "pricing", None)
    if usage is not None and pricing is not None:
        try:
            record["cost_estimate"] = pricing.estimate(usage)
        except Exception:  # pragma: no cover - pricing is advisory only
            record["cost_estimate"] = None
    return record


async def _call_model(llm: BaseLLM, prompt: str) -> tuple[str, dict[str, Any]]:
    """Call the injected model through the public BaseLLM surface."""

    response = await llm.generate_with_usage(prompt)
    return getattr(response, "text", "") or "", _usage_record(llm, response)


async def evolve_seeds(
    llm: BaseLLM | None,
    context: SeedEvolutionContext,
    out_dir: Path,
    *,
    state: StagnationState,
    rounds_used: int,
    existing_digests: set[str],
    policy: SeedEvolutionPolicy | None = None,
    python: str | None = None,
) -> SeedEvolutionOutcome:
    """One bounded evolution round: decide, ask, sandbox, validate, report."""

    policy = policy or SeedEvolutionPolicy()
    round_index = rounds_used + 1
    outcome = SeedEvolutionOutcome(
        status="disabled", reason="no_model", round_index=round_index,
        cov_before=state.cov, ft_before=state.ft,
    )
    if llm is None:
        return outcome

    allowed, reason = should_trigger(
        state, rounds_used=rounds_used, policy=policy)
    if not allowed:
        outcome.status = "not_triggered"
        outcome.reason = reason
        return outcome

    prompt = build_prompt(context, policy)
    try:
        text, model_record = await _call_model(llm, prompt)
    except Exception as exc:  # model failure must never break the campaign
        outcome.status = "failed"
        outcome.reason = "model_call_failed"
        outcome.script_error = f"{type(exc).__name__}: {exc}"[:400]
        return outcome
    outcome.model = model_record

    script = extract_python_script(text)
    if script is None:
        outcome.status = "failed"
        outcome.reason = "no_script_in_response"
        return outcome

    outcome.script_sha256 = hashlib.sha256(script.encode("utf-8")).hexdigest()
    safe, why = script_is_safe(script)
    if not safe:
        outcome.status = "failed"
        outcome.reason = "unsafe_script_rejected"
        outcome.script_error = why
        return outcome

    sandbox = out_dir / f"seed_evolution_r{round_index}"
    run_status, files, detail = execute_sample_script(
        script, sandbox, policy=policy, python=python)
    outcome.script_error = detail or None
    if run_status != "ok":
        outcome.status = "failed"
        outcome.reason = run_status
        return outcome

    collected, duplicates = _collect_samples(
        files, existing_digests=existing_digests, policy=policy)
    outcome.duplicates = duplicates
    outcome.samples_generated = sum(1 for _ in files)
    if len(collected) < policy.samples_min:
        outcome.status = "failed"
        outcome.reason = "insufficient_valid_samples"
        return outcome

    injected: list[GeneratedSample] = []
    corpus_dir = out_dir
    corpus_dir.mkdir(parents=True, exist_ok=True)
    for sample, data in collected:
        target_path = corpus_dir / f"evo_r{round_index}_{sample.sha256[:12]}.bin"
        target_path.write_bytes(data)
        injected.append(GeneratedSample(
            name=target_path.name, size=sample.size,
            sha256=sample.sha256, path=target_path,
        ))
    outcome.samples = tuple(injected)
    outcome.samples_injected = len(injected)
    outcome.status = "injected"
    outcome.reason = "coverage_stagnation"
    return outcome


def run_evolution_sync(*args: Any, **kwargs: Any) -> SeedEvolutionOutcome:
    """Synchronous facade for callers that are already outside an event loop."""

    return asyncio.run(evolve_seeds(*args, **kwargs))


def corpus_header_stats(corpus_dir: Path, *, limit: int = 20) -> tuple[dict[str, Any], ...]:
    """Cheap, read-only shape summary of an existing corpus directory."""

    stats: list[dict[str, Any]] = []
    if not corpus_dir.is_dir():
        return ()
    for path in sorted(corpus_dir.glob("*"))[:limit]:
        if not path.is_file():
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        stats.append({
            "name": path.name,
            "size": len(data),
            "magic": data[:4].hex(),
            "sha256_prefix": hashlib.sha256(data).hexdigest()[:12],
        })
    return tuple(stats)


def existing_corpus_digests(corpus_dir: Path) -> set[str]:
    digests: set[str] = set()
    if not corpus_dir.is_dir():
        return digests
    for path in corpus_dir.glob("*"):
        if path.is_file():
            try:
                digests.add(hashlib.sha256(path.read_bytes()).hexdigest())
            except OSError:
                continue
    return digests


def stagnation_from_history(
    coverage_history: Sequence[tuple[float, int | None]],
    *,
    remaining_budget_seconds: float,
) -> StagnationState:
    """Derive stagnation from ``(wall_seconds, cov)`` samples.

    ``stagnant_seconds`` accumulates the wall time of every trailing sample that
    did not raise coverage.  A rising sample resets the counter, so a campaign
    that keeps finding edges never triggers evolution.
    """

    cov: int | None = None
    stalled = 0.0
    for wall_seconds, value in coverage_history:
        if value is None:
            stalled += float(wall_seconds or 0.0)
            continue
        if cov is None or value > cov:
            cov = value
            stalled = 0.0
        else:
            stalled += float(wall_seconds or 0.0)
    return StagnationState(
        cov=cov, ft=None, stagnant_seconds=stalled,
        remaining_budget_seconds=remaining_budget_seconds,
    )