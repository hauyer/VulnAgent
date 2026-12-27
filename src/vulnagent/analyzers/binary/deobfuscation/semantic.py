"""Bounded LLM readability annotations for deterministic recovery output."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from vulnagent.contracts import AnalysisContext, Evidence, Task
from vulnagent.llm.base import BaseLLM
from vulnagent.llm.agent_observability import AgentModelCallObserver
from vulnagent.llm.policy import ModelPurpose


class SemanticRecoveryEnhancer:
    """Ask an injected model for public annotations, never executable rewrites."""

    def __init__(
        self,
        llm: BaseLLM | None,
        *,
        max_functions: int = 8,
        model_observer: AgentModelCallObserver | None = None,
    ) -> None:
        self.llm = llm
        self.max_functions = max_functions
        self.model_observer = model_observer

    async def enhance(self, recovery: dict[str, Any]) -> dict[str, Any]:
        """Compatibility annotation path for isolated/non-formal callers."""
        value, _ = await self._enhance(recovery)
        return value

    async def enhance_for_task(
        self,
        recovery: dict[str, Any],
        *,
        task: Task,
        context: AnalysisContext,
        source_evidence_ids: tuple[str, ...],
    ) -> tuple[dict[str, Any], list[Evidence]]:
        """Use the formal task observer and return its Evidence for aggregation."""
        return await self._enhance(
            recovery,
            task=task,
            context=context,
            source_evidence_ids=source_evidence_ids,
        )

    async def _enhance(
        self,
        recovery: dict[str, Any],
        *,
        task: Task | None = None,
        context: AnalysisContext | None = None,
        source_evidence_ids: tuple[str, ...] = (),
    ) -> tuple[dict[str, Any], list[Evidence]]:
        if self.llm is None:
            return {"used": False, "status": "not_configured", "annotations": []}, []
        recovery_section = recovery.get("instruction_recovery")
        functions = (
            recovery_section.get("functions", [])
            if isinstance(recovery_section, Mapping) else []
        )
        if not isinstance(functions, list):
            functions = []
        excerpts = [
            {"address": item.get("address"), "code": str(item.get("after", ""))[:3000]}
            for item in functions[: self.max_functions]
            if isinstance(item, dict)
        ]
        prompt = json.dumps({
            "task": "annotate restored pseudocode for defensive vulnerability auditing",
            "detected_obfuscation": recovery.get("detected_types", []),
            "functions": excerpts,
            "output_schema": {
                "business_summary": "short string",
                "annotations": [{"address": "string", "purpose": "string", "audit_focus": ["short labels"]}],
                "readability_score": "integer 0..100",
            },
            "constraints": [
                "JSON only",
                "do not invent missing behavior",
                "do not provide exploit code",
                "explain uncertainty in purpose",
                "no chain-of-thought",
            ],
        }, ensure_ascii=False, separators=(",", ":"))
        if self.model_observer is not None:
            if task is None or context is None:
                return {
                    "used": True,
                    "status": "fallback",
                    "error_type": "formal_task_context_unavailable",
                    "annotations": [],
                }, []

            allowed_addresses = {
                str(item.get("address"))
                for item in excerpts
                if item.get("address") is not None
            }

            def parse_output(raw: str) -> tuple[dict[str, Any], str, str]:
                if _contains_prohibited_content(raw):
                    return (
                        _fallback("safety_filtered"),
                        "safety_filtered",
                        "deterministic_fallback",
                    )
                parsed = json.loads(raw)
                if not isinstance(parsed, Mapping):
                    raise ValueError("semantic annotation response is not an object")
                rows = parsed.get("annotations", [])
                if not isinstance(rows, list):
                    raise ValueError("semantic annotations are not a list")
                annotations = []
                for row in rows[:32]:
                    if not isinstance(row, Mapping):
                        continue
                    address = str(row.get("address") or "")[:128]
                    if address not in allowed_addresses:
                        continue
                    focus = row.get("audit_focus", [])
                    annotations.append({
                        "address": address,
                        "purpose": str(row.get("purpose") or "")[:300],
                        "audit_focus": (
                            [str(item)[:80] for item in focus[:8]]
                            if isinstance(focus, list) else []
                        ),
                    })
                if _contains_prohibited_content(
                    json.dumps(annotations, ensure_ascii=False),
                ):
                    return (
                        _fallback("safety_filtered"),
                        "safety_filtered",
                        "deterministic_fallback",
                    )
                raw_score = parsed.get("readability_score", 0)
                try:
                    if isinstance(raw_score, bool):
                        raise ValueError("readability score cannot be boolean")
                    score = max(0, min(100, int(raw_score)))
                except (TypeError, ValueError):
                    score = 0
                value = {
                    "used": True,
                    "status": "accepted",
                    "provider": type(self.llm).__name__,
                    "business_summary": str(
                        parsed.get("business_summary") or ""
                    )[:1_000],
                    "readability_score": score,
                    "annotations": annotations,
                }
                return value, "accepted", "accepted"

            descriptors = tuple({
                "kind": "restored_pseudocode_function",
                "address": str(item.get("address") or "")[:128],
                "pseudocode_sha256": hashlib.sha256(
                    str(item.get("code") or "").encode(
                        "utf-8", errors="replace",
                    ),
                ).hexdigest(),
                "pseudocode_characters": len(str(item.get("code") or "")),
            } for item in excerpts)
            outcome = await self.model_observer.call_and_consume(
                task=task,
                context=context,
                agent_name="code_deobfuscation",
                llm=self.llm,
                purpose=ModelPurpose.BINARY_SEMANTIC_ANNOTATION,
                downstream_consumer="CodeDeobfuscationAgent.semantic_annotation",
                prompt=prompt,
                system_prompt=(
                    "You are a defensive binary-audit annotation assistant. "
                    "Return compact JSON only."
                ),
                max_output_tokens=700,
                temperature=0.0,
                response_format={"type": "json_object"},
                reasoning_effort_override=None,
                source_descriptors=descriptors,
                source_evidence_ids=source_evidence_ids,
                parse_output=parse_output,
                deterministic_fallback=_fallback,
            )
            value = dict(outcome.value)
            value["model_observability_status"] = outcome.status
            if outcome.call_ref is not None:
                value["model_call_ref"] = dict(outcome.call_ref)
            return value, list(outcome.evidence)

        try:
            raw = await self.llm.generate(
                prompt,
                system_prompt="You are a defensive binary-audit annotation assistant. Return compact JSON only.",
                max_tokens=700,
                temperature=0.0,
                response_format={"type": "json_object"},
                thinking={"type": "disabled"},
            )
            parsed = json.loads(raw)
            annotations = parsed.get("annotations", []) if isinstance(parsed, dict) else []
            return {
                "used": True,
                "status": "accepted",
                "provider": type(self.llm).__name__,
                "business_summary": str(parsed.get("business_summary", ""))[:1000],
                "readability_score": max(0, min(100, int(parsed.get("readability_score", 0)))),
                "annotations": [dict(item) for item in annotations[:32] if isinstance(item, dict)],
            }, []
        except Exception as exc:
            return {
                "used": True,
                "status": "fallback",
                "error_type": type(exc).__name__,
                "annotations": [],
            }, []


def _fallback(reason: str) -> dict[str, Any]:
    return {
        "used": True,
        "status": "fallback",
        "error_type": str(reason)[:80],
        "annotations": [],
    }


def _contains_prohibited_content(value: str) -> bool:
    lowered = value.casefold()
    return any(marker in lowered for marker in (
        "exploit", "proof-of-concept", "attack payload", "payload",
        "利用步骤", "攻击载荷", "恶意输入",
    ))
