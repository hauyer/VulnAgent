"""Structured-output guard and visible-text budget (P0-2 / P1-05).

The evolution guide's second conclusion: separate *thinking* from *speaking*.
Discovery agents must emit only schema-structured artifacts
(``VulnerabilityCandidate`` / ``Evidence``), and their visible free text must
stay bounded so long analysis output cannot rot the context window.

Bounding a PREVIEW is not the same as editing the FACT.  Earlier this guard
trimmed ``Evidence.data`` / ``Finding.description`` / message payloads in place,
which silently rewrote the very artifact the report cites.  It now produces a
display projection beside the unchanged artifacts:

* ``findings`` / ``evidence`` / ``messages`` are returned **byte-identical**
  (same objects, same ids, same descriptions, same data, same metadata);
* each long text location yields a :class:`TextPreview` (bounded text, original
  length, truncation flag, sha256 of the ORIGINAL text);
* every cut is still recorded in :attr:`OutputGuard.truncations` for tracing.

A consumer that wants a short string reads the preview; a consumer that needs
the fact reads the artifact and its digest.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from vulnagent.contracts import AgentResult

# Routes whose results are discovery products subject to the structured
# output rule (candidate + evidence only, bounded visible text).
DISCOVERY_ROUTES = frozenset(
    {
        "source_analysis",
        "binary_analysis",
        "fuzz",
        "code_audit",
        "code_deobfuscation",
        "program_restoration",
        "llm_vulnerability",
    }
)

_TRUNCATION_MARK = "…[truncated]"
DEFAULT_PREVIEW_CHARS = 4000


def text_sha256(text: str) -> str:
    """Digest of the ORIGINAL text a preview was derived from."""
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


@dataclass(frozen=True, slots=True)
class TruncationRecord:
    """One visible-text truncation for observability."""

    location: str
    original_chars: int
    truncated_to: int


@dataclass(frozen=True, slots=True)
class TextPreview:
    """Bounded DISPLAY text for one location; never a replacement for the fact."""

    location: str
    text: str
    original_chars: int
    truncated: bool
    content_sha256: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "location": self.location,
            "text": self.text,
            "original_chars": self.original_chars,
            "truncated": self.truncated,
            "content_sha256": self.content_sha256,
        }


@dataclass(slots=True)
class OutputGuard:
    """Build bounded display previews while leaving artifacts untouched."""

    max_text_chars: int = DEFAULT_PREVIEW_CHARS
    truncations: list[TruncationRecord] = field(default_factory=list)
    previews: list[TextPreview] = field(default_factory=list)

    def guard(
        self, result: AgentResult, *, persisted_evidence_ids: frozenset[str] = frozenset(),
    ) -> AgentResult:
        """Collect previews for one result; the returned artifacts are unchanged.

        ``persisted_evidence_ids`` is accepted for call-site compatibility: a
        preview is read-only, so an already-persisted Evidence object is safe to
        preview like any other (it is never modified).
        """
        self.truncations.clear()
        self.previews.clear()
        for message in result.messages:
            self._walk(message.payload, f"message:{message.message_id}/payload")
        for finding in result.findings:
            self._walk(finding.description, f"finding:{finding.vulnerability_id}/description")
            self._walk(finding.metadata, f"finding:{finding.vulnerability_id}/metadata")
        for evidence in result.evidence:
            self._walk(evidence.description, f"evidence:{evidence.evidence_id}/description")
            self._walk(evidence.data, f"evidence:{evidence.evidence_id}/data")
        metadata = dict(result.metadata)
        metadata["visible_previews"] = [item.as_dict() for item in self.previews]
        return result.model_copy(update={"metadata": metadata})

    def previews_by_location(self) -> dict[str, TextPreview]:
        return {item.location: item for item in self.previews}

    def _walk(self, value: Any, location: str) -> None:
        if isinstance(value, str):
            self._preview(value, location)
            return
        if isinstance(value, dict):
            for key, item in value.items():
                self._walk(item, f"{location}/{key}")
            return
        if isinstance(value, (list, tuple)):
            for index, item in enumerate(value):
                self._walk(item, f"{location}[{index}]")

    def _preview(self, text: str, location: str) -> None:
        original = len(text)
        truncated = original > self.max_text_chars
        if truncated:
            self.truncations.append(
                TruncationRecord(
                    location=location,
                    original_chars=original,
                    truncated_to=self.max_text_chars,
                )
            )
        self.previews.append(
            TextPreview(
                location=location,
                text=(
                    f"{text[:self.max_text_chars]}{_TRUNCATION_MARK}"
                    if truncated else text
                ),
                original_chars=original,
                truncated=truncated,
                content_sha256=text_sha256(text),
            )
        )


__all__ = [
    "DISCOVERY_ROUTES",
    "DEFAULT_PREVIEW_CHARS",
    "OutputGuard",
    "TextPreview",
    "TruncationRecord",
    "text_sha256",
]
