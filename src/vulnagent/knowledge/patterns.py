"""Vulnerability pattern-card loader (section 6.5).

Each YAML card encodes the memory-safety "bug shape" — surfaces, code
smells, static seeds, harness template reference, input strategy, expected
faults, triage checklist and falsification hints. Cards are loaded once and
queried by CWE id for hypothesis construction.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from vulnagent.knowledge.cwe import is_cwe_id

_PATTERNS_ROOT = Path(__file__).resolve().parent / "patterns"


class PatternCardError(RuntimeError):
    """A card is missing, malformed or violates the frozen contract."""


@dataclass(frozen=True, slots=True)
class PatternCard:
    cwe: str
    name: str
    languages: tuple[str, ...]
    surfaces: tuple[str, ...]
    code_smells: tuple[str, ...]
    static_seeds: tuple[str, ...]
    harness_template_ref: str
    input_strategy: str
    expected_faults: tuple[str, ...]
    triage_checklist: tuple[str, ...]
    falsification_hints: tuple[str, ...]
    case_refs: tuple[str, ...] = field(default_factory=tuple)


class PatternCardLibrary:
    """Loads all cards under ``knowledge/patterns/`` once and indexes by CWE."""

    def __init__(self, root: Path | None = None) -> None:
        self.root = Path(root or _PATTERNS_ROOT)
        self._cards: dict[str, PatternCard] = {}
        self._load()

    def _load(self) -> None:
        if not self.root.is_dir():
            raise PatternCardError(f"patterns root missing: {self.root}")
        for path in sorted(self.root.glob("*.yaml")):
            card = self._parse(path)
            self._cards[card.cwe] = card

    def _parse(self, path: Path) -> PatternCard:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise PatternCardError(f"{path.name}: not a mapping")
        cwe = raw.get("cwe")
        if not is_cwe_id(str(cwe)):
            raise PatternCardError(f"{path.name}: invalid cwe {cwe!r}")
        try:
            return PatternCard(
                cwe=str(cwe),
                name=str(raw["name"]),
                languages=_as_tuple(raw["languages"]),
                surfaces=_as_tuple(raw["surfaces"]),
                code_smells=_as_tuple(raw["code_smells"]),
                static_seeds=_as_tuple(raw["static_seeds"]),
                harness_template_ref=str(raw["harness_template_ref"]),
                input_strategy=str(raw["input_strategy"]),
                expected_faults=_as_tuple(raw["expected_faults"]),
                triage_checklist=_as_tuple(raw["triage_checklist"]),
                falsification_hints=_as_tuple(raw["falsification_hints"]),
                case_refs=_as_tuple(raw.get("case_refs", [])),
            )
        except KeyError as exc:
            raise PatternCardError(f"{path.name}: missing field {exc.args[0]}") from exc

    def get(self, cwe: str) -> PatternCard | None:
        return self._cards.get(cwe)

    def all(self) -> list[PatternCard]:
        return sorted(self._cards.values(), key=lambda card: card.cwe)

    def for_language(self, language: str) -> list[PatternCard]:
        return [card for card in self.all() if language in card.languages]

    def __len__(self) -> int:
        return len(self._cards)


def _as_tuple(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return tuple(value)
    raise PatternCardError(f"expected string list, got {type(value).__name__}")
