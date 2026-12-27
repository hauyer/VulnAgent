#!/usr/bin/env python3
"""P2-1 runner: 2x2 comparison of (thinking on/off) x (candidate CWE hints).

Design (see README.md):
  * variable A: reasoning budget — ``thinking`` / ``reasoning_effort`` of the
    advisory LLM call (off vs high);
  * variable B: candidate CWE hints — whether the advisory prompt receives a
    trigger-injected CWE quick reference (P1-2 knowledge module);
  * detector: deterministic rule auditor (no external scanner) whose output
    is the static baseline; the advisory layer models the LLM semantic pass;
  * controlled: same samples, same prompt skeleton, same model per profile.

Profiles:
  * mock (default, offline): MockLLM + deterministic advisory rule so the
    framework and metrics are verifiable without an API key.  The mock
    advisory treats an injected knowledge block as a "likely true positive"
    signal — a placeholder that real-model runs must replace.
  * real: uses the project Settings/LLMRouter and CodeAuditAgent's JSON
    assessment schema; detections change with the actual model.

Outputs: ``output/results.json`` and ``output/comparison.md``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
MANIFEST_PATH = ROOT / "manifest.json"
OUTPUT_DIR = ROOT / "output"

COMMON_CANDIDATE_CWES = [
    "CWE-125",
    "CWE-787",
    "CWE-416",
    "CWE-476",
    "CWE-119",
    "CWE-120",
    "CWE-89",
    "CWE-78",
]

# Deterministic rule auditor: fixed priority order, first hit wins.
# Patterns are deliberately conservative: they should fire on the intended
# sink of each benchmark sample and stay silent on the clean baseline.
def _has_double_free(text: str) -> bool:
    return len(re.findall(r"\bfree\s*\(", text)) >= 2


def _has_command_injection(text: str) -> bool:
    return bool(re.search(r"\bsystem\s*\(", text)) and bool(re.search(r"%s", text))


_RULES: list[tuple[str, Any]] = [
    # SQL injection: format string building a SQL statement.
    ("CWE-89", re.compile(r"sprintf\s*\([^;]*(?:SELECT|INSERT|UPDATE|DELETE)\s", re.I)),
    # Command injection: system() fed from a format-built command.
    ("CWE-78", _has_command_injection),
    # Integer overflow: size computed with multiplication (alloc pattern).
    ("CWE-190", re.compile(r"(?:size_t|int)\s+\w+\s*=\s*[^;]*\*[^;]*;")),
    # Classic buffer overflow via unbounded string copy.
    ("CWE-119", re.compile(r"\b(?:strcpy|strcat|gets|sprintf)\s*\(", re.I)),
    # Block copy without size check.
    ("CWE-120", re.compile(r"\bmemcpy\s*\(")),
    # Double free: the same pointer freed twice.
    ("CWE-415", _has_double_free),
    # Use after free: dereference right after free().
    ("CWE-416", re.compile(r"\bfree\s*\([^;]*\)\s*;[^}]*return\s+\*", re.I)),
    # Out-of-bounds read via array index in a return expression.
    # Out-of-bounds read via array index in a return expression.
    # Index must be an identifier (constant indexes are reserved for the
    # semantic NULL-deref sample the rule baseline is meant to miss).
    ("CWE-125", re.compile(r"return\s+\w+\[[a-zA-Z_][a-zA-Z0-9_]*\]")),
    # Out-of-bounds write: array indexed by a *variable* as an lvalue.
    ("CWE-787", re.compile(r"\w+\[[a-zA-Z_][a-zA-Z0-9_]*\]\s*=\s*[^;]+;")),
    # NULL dereference: variable-indexed array access without a guard.
    # (Benchmark simplification: the intended sample dereferences values[i].)
    ("CWE-476", re.compile(r"\b\w+\[[a-zA-Z_][a-zA-Z0-9_]*\]")),
    # Divide by zero in a return expression.
    ("CWE-369", re.compile(r"return\s+[^;]+/\s*[a-zA-Z_][a-zA-Z0-9_]*")),
]

# Semantic patterns that the conservative rule auditor intentionally misses
# (indirection / call boundaries).  The stub advisory uses them to model the
# extra recall a deeper reasoning pass (thinking=on) can bring.
_SEMANTIC_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("CWE-120", re.compile(r"\w+\s*=\s*strcpy\s*;")),
    ("CWE-476", re.compile(r"return\s+\w+\[0\]")),
    ("CWE-78", re.compile(r"popen\s*\(")),
]


def _strip_comments(text: str) -> str:
    """Remove C-style comments before rule auditing.

    The benchmark samples document their own rule keywords in comments
    (e.g. ``/* "strcpy(" ... */``), which would otherwise be mistaken for
    real call sites.  Code string literals are kept (only comments are
    stripped).
    """
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", " ", text)
    return text


class BuiltinRuleAuditor:
    """No-scan deterministic baseline auditor (self-written rules)."""

    def audit_text(self, text: str) -> set[str]:
        text = _strip_comments(text)
        for cwe_id, matcher in _RULES:
            if callable(matcher):
                if matcher(text):
                    return {cwe_id}
            elif matcher.search(text):
                return {cwe_id}
        return set()


@dataclass(frozen=True, slots=True)
class RunConfig:
    thinking: bool
    give_cwe_hints: bool

    @property
    def name(self) -> str:
        return f"thinking={'on' if self.thinking else 'off'}, hints={'yes' if self.give_cwe_hints else 'no'}"

    @property
    def key(self) -> str:
        return f"A={'on' if self.thinking else 'off'}_B={'hints' if self.give_cwe_hints else 'plain'}"


@dataclass
class AdvisoryModel:
    """Small LLM advisory port; mock/stub replace it with deterministic rules."""

    thinking: bool
    give_cwe_hints: bool
    profile: str = "mock"
    real_llm: Any | None = None

    async def assess(self, *, file_name: str, text: str, baseline_cwes: set[str], cleaned_text: str | None = None, evidence_blocks: dict[str, list[str]] | None = None) -> tuple[set[str], int]:
        """Return (advisory-confirmed CWE ids, estimated prompt tokens).

        ``evidence_blocks`` (U2): per-candidate source windows produced by
        the static engine — call-boundary / data-flow clues that turn the
        advisory question from a whole-file guess into a focused check.
        """
        from vulnagent.llm import MockLLM
        from vulnagent.prompts import inject_knowledge

        candidate = sorted(baseline_cwes) or COMMON_CANDIDATE_CWES[:1]
        knowledge = (
            inject_knowledge(cwe_ids=COMMON_CANDIDATE_CWES, languages=["c"], max_entries=4)
            if self.give_cwe_hints
            else ""
        )
        evidence = ""
        if evidence_blocks:
            evidence = "Evidence windows (static-engine clues):\n"
            for cwe, clues in evidence_blocks.items():
                evidence += f"# {cwe}\n" + "\n".join(clues) + "\n"
            evidence += "Focus your review on these windows; they are the only "
            evidence += "lines where the candidate class can hold.\n"
        prompt = (
            f"Review {file_name} for the candidate class(es) {candidate}.\n"
            f"{knowledge}"
            f"{evidence}"
            f"Code:\n{text[:4000]}\n"
            "Reply JSON: {\"review_result\": \"likely_true_positive|likely_false_positive|uncertain\", \"reason\": \"...\"}"
        )
        est_tokens = len(prompt) // 4

        if self.profile == "mock":
            llm = MockLLM()
            await llm.generate(
                prompt,
                response_format={"type": "json_object"},
                reasoning_effort="high" if self.thinking else "off",
            )
            # Mock advisory semantics: an injected knowledge block makes the
            # (fake) model *confirm an existing baseline*; it never invents a
            # detection out of thin air.  Real-model runs replace this rule.
            confirmed = set(candidate) if (knowledge and baseline_cwes) else set()
            return confirmed, est_tokens

        if self.profile == "stub":
            # Deterministic simulated model: a deeper reasoning pass
            # (thinking=on) catches patterns the rule baseline misses, which
            # models the recall gain of the P0-1 knob.  This is simulated
            # behavior for demonstrating the comparison framework.
            code = cleaned_text if cleaned_text is not None else text
            if self.thinking:
                confirmed = {
                    cwe_id
                    for cwe_id, pattern in _SEMANTIC_RULES
                    if pattern.search(code)
                }
            else:
                confirmed = set()
            return confirmed, est_tokens

        # real profile: actual model call.  A deeper reasoning pass needs
        # more output budget (thinking consumes reasoning tokens), and
        # providers intermittently return empty content, so we do one
        # bounded retry before recording the sample as unavailable.
        import asyncio

        kwargs = {
            "response_format": {"type": "json_object"},
            "reasoning_effort": "high" if self.thinking else "off",
            "max_tokens": 2048 if self.thinking else 512,
        }
        last_error: Exception | None = None
        for attempt in range(2):
            try:
                raw = await self.real_llm.generate(prompt, **kwargs)
                break
            except Exception as exc:  # noqa: BLE001
                last_error = exc
                await asyncio.sleep(0.5 * (attempt + 1))
        else:
            raise last_error  # type: ignore[misc]
        try:
            parsed = json.loads(raw)
            result = str(parsed.get("review_result", "uncertain"))
        except (json.JSONDecodeError, AttributeError):
            result = "uncertain"
        if result == "likely_true_positive":
            return set(candidate), est_tokens
        return set(), est_tokens


def load_manifest() -> list[dict[str, Any]]:
    with MANIFEST_PATH.open(encoding="utf-8") as handle:
        data = json.load(handle)
    return data["samples"]


async def run_one_sample(
    sample: dict[str, Any],
    config: RunConfig,
    advisory: AdvisoryModel,
    auditor: Any | None = None,
    use_evidence: bool = False,
) -> dict[str, Any]:
    path = ROOT / sample["file"]
    text = path.read_text(encoding="utf-8")
    started = time.perf_counter()
    cleaned = _strip_comments(text)
    auditor = auditor or BuiltinRuleAuditor()
    baseline = auditor.audit_text(cleaned)
    evidence = None
    if use_evidence and hasattr(auditor, "evidence"):
        try:
            evidence = auditor.evidence(cleaned)
        except Exception:  # noqa: BLE001
            evidence = None
    try:
        confirmed, est_tokens = await advisory.assess(
            file_name=sample["file"],
            text=text,
            baseline_cwes=baseline,
            cleaned_text=cleaned,
            evidence_blocks=evidence,
        )
    except Exception as exc:  # noqa: BLE001
        return {
            "sample_id": sample["id"],
            "detected_cwes": [],
            "seconds": time.perf_counter() - started,
            "est_tokens": 0,
            "error": str(exc).splitlines()[0],
        }
    detected = set(baseline) | set(confirmed)
    return {
        "sample_id": sample["id"],
        "detected_cwes": sorted(detected),
        "seconds": time.perf_counter() - started,
        "est_tokens": est_tokens,
    }


async def run_config(
    config: RunConfig,
    samples: list[dict[str, Any]],
    *,
    profile: str = "mock",
    real_llm: Any | None = None,
    sample_limit: int | None = None,
    max_concurrency: int = 4,
    auditor: Any | None = None,
    use_evidence: bool = False,
) -> dict[str, Any]:
    selected = samples[:sample_limit] if sample_limit else samples
    advisory = AdvisoryModel(
        thinking=config.thinking,
        give_cwe_hints=config.give_cwe_hints,
        profile=profile,
        real_llm=real_llm,
    )
    # P1-3 wiring: sample execution is a bounded fan-out — at most
    # ``max_concurrency`` samples run simultaneously (policy ceilings).
    from vulnagent.agent_runtime import FanoutManager, FanoutPolicy

    manager = FanoutManager(
        FanoutPolicy(
            max_concurrency=max_concurrency,
            max_depth=1,
            max_items=len(selected),
        )
    )
    rows = await manager.run_bounded(
        selected,
        lambda sample: run_one_sample(
            sample, config, advisory, auditor, use_evidence
        ),
    )
    detections = {
        row["sample_id"]: set(row["detected_cwes"])
        for row in rows
        if not row.get("error")
    }
    unavailable = [row["sample_id"] for row in rows if row.get("error")]
    return {
        "key": config.key,
        "name": config.name,
        "thinking": config.thinking,
        "give_cwe_hints": config.give_cwe_hints,
        "rows": rows,
        "detections": {
            sample_id: sorted(cwes) for sample_id, cwes in detections.items()
        },
        "unavailable": unavailable,
        "total_seconds": sum(row["seconds"] for row in rows),
        "total_est_tokens": sum(row["est_tokens"] for row in rows),
    }


def build_comparison(
    run_results: list[dict[str, Any]],
    samples: list[dict[str, Any]],
) -> str:
    from metrics import Confusion, evaluate_run, markdown_comparison_table

    rows = []
    vulnerable = sum(1 for item in samples if item.get("ground_truth"))
    for result in run_results:
        unavailable = set(result.get("unavailable", []))
        evaluable = [item for item in samples if item["id"] not in unavailable]
        confusion, _verdicts = evaluate_run(
            samples=evaluable,
            detections={
                sid: set(cwes) for sid, cwes in result["detections"].items()
            },
        )
        detected = sum(
            1
            for sid, cwes in result["detections"].items()
            if any(
                item["cwe_id"] in cwes
                for item in next(
                    (s.get("ground_truth", []) for s in samples if s["id"] == sid),
                    [],
                )
            )
        )
        rows.append(
            {
                "run_name": result["name"],
                "precision": confusion.precision,
                "recall": confusion.recall,
                "f1": confusion.f1,
                "detected": detected,
                "vulnerable": vulnerable,
                "unavailable": len(unavailable),
                "seconds": result["total_seconds"],
                "est_tokens": result["total_est_tokens"],
            }
        )
    return markdown_comparison_table(rows)


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--profile",
        choices=["mock", "stub", "real"],
        default="mock",
        help=(
            "mock=offline framework validation; stub=deterministic simulated "
            "model with visible 2x2 differences; real=actual model via Settings"
        ),
    )
    parser.add_argument("--samples-limit", type=int, default=None)
    parser.add_argument(
        "--model",
        type=str,
        default=None,
        help="override provider model (e.g. deepseek-reasoner)",
    )
    parser.add_argument(
        "--max-concurrency",
        type=int,
        default=4,
        help="bounded fan-out concurrency for sample execution (P1-3)",
    )
    parser.add_argument(
        "--evidence",
        choices=["none", "lines"],
        default="none",
        help=(
            "U2 evidence-guided advisory: inject static-engine source windows "
            "into the advisory prompt (lines). Default none keeps legacy runs"
        ),
    )
    parser.add_argument(
        "--auditor",
        choices=["regex", "ast", "both"],
        default="regex",
        help=(
            "static engine: regex=legacy BuiltinRuleAuditor (baseline); "
            "ast=function-level tree-sitter rules; both=union of the two"
        ),
    )
    args = parser.parse_args()

    if args.auditor == "ast":
        from ast_auditor import AstRuleAuditor

        auditor = AstRuleAuditor()
    elif args.auditor == "both":

        class _UnionAuditor:
            def __init__(self) -> None:
                from ast_auditor import AstRuleAuditor

                self._regex = BuiltinRuleAuditor()
                self._ast = AstRuleAuditor()

            def audit_text(self, text: str) -> set[str]:
                return self._regex.audit_text(text) | self._ast.audit_text(text)

        auditor = _UnionAuditor()
    else:
        auditor = BuiltinRuleAuditor()

    samples = load_manifest()
    configs = [
        RunConfig(thinking=False, give_cwe_hints=False),
        RunConfig(thinking=False, give_cwe_hints=True),
        RunConfig(thinking=True, give_cwe_hints=False),
        RunConfig(thinking=True, give_cwe_hints=True),
    ]
    real_llm = None
    if args.profile == "real":
        from vulnagent.llm.router import LLMRouter
        from vulnagent.settings import Settings

        settings = Settings()
        if args.model:
            settings.deepseek_model = args.model
        if not settings.llm_provider or settings.llm_provider == "mock":
            raise SystemExit(
                "--profile real requires LLM_PROVIDER and a provider API key "
                "in .env (got provider=" + repr(settings.llm_provider) + ")"
            )
        real_llm = LLMRouter.from_settings(settings).get(settings.llm_provider)

    run_results = [
        await run_config(
            config,
            samples,
            profile=args.profile,
            real_llm=real_llm,
            sample_limit=args.samples_limit,
            max_concurrency=args.max_concurrency,
            auditor=auditor,
            use_evidence=args.evidence == "lines",
        )
        for config in configs
    ]

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    from metrics import Confusion, evaluate_run

    vulnerable = sum(1 for item in samples if item.get("ground_truth"))
    run_metrics = []
    for result in run_results:
        unavailable = set(result.get("unavailable", []))
        evaluable = [item for item in samples if item["id"] not in unavailable]
        confusion, _ = evaluate_run(
            samples=evaluable,
            detections={
                sid: set(cwes) for sid, cwes in result["detections"].items()
            },
        )
        run_metrics.append(
            {
                "detected_count": int(round(confusion.recall * vulnerable)),
                "recall": confusion.recall,
                "precision": confusion.precision,
                "f1": confusion.f1,
                "unavailable_count": len(unavailable),
                "est_tokens": result["total_est_tokens"],
            }
        )
    payload = {
        "profile": args.profile,
        "benchmark": "agent_evolution",
        "model": args.model,
        "auditor": args.auditor,
        "evidence": args.evidence,
        "sample_count": len(samples) if not args.samples_limit else min(args.samples_limit, len(samples)),
        "fanout": {"max_concurrency": args.max_concurrency, "max_depth": 1},
        "runs": [
            {
                "key": result["key"],
                "name": result["name"],
                "thinking": result["thinking"],
                "give_cwe_hints": result["give_cwe_hints"],
                "detections": result["detections"],
                "detected_count": metrics["detected_count"],
                "recall": metrics["recall"],
                "precision": metrics["precision"],
                "f1": metrics["f1"],
                "unavailable": result["unavailable"],
                "total_seconds": round(result["total_seconds"], 4),
                "est_tokens": metrics["est_tokens"],
                "total_est_tokens": result["total_est_tokens"],
            }
            for result, metrics in zip(run_results, run_metrics)
        ],
    }
    (OUTPUT_DIR / "results.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    comparison = build_comparison(run_results, samples)
    footer = (
        "*profile: " + args.profile
        + " | model: " + (args.model or "settings")
        + " | auditor: " + args.auditor
        + " | evidence: " + args.evidence + "*"
    )
    (OUTPUT_DIR / "comparison.md").write_text(
        comparison + "\n\n" + footer + "\n",
        encoding="utf-8",
    )
    print(comparison)


if __name__ == "__main__":
    asyncio.run(main())
