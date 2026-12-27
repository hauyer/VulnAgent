"""Trigger-injected domain knowledge modules (P1-2).

Knowledge (CWE quick reference, dangerous API tables) is *not* glued into
the stable prefix; it is injected only when a task hits the trigger
(candidate CWE list / target language), matching Claude path rules and
OpenHands keyword-triggered skills.
"""

from __future__ import annotations

CWE_REFERENCE: dict[str, str] = {
    "CWE-119": "Improper Restriction of Operations within the Bounds of a Memory Buffer",
    "CWE-120": "Buffer Copy without Checking Size of Input (classic buffer overflow)",
    "CWE-125": "Out-of-bounds Read",
    "CWE-190": "Integer Overflow or Wraparound",
    "CWE-369": "Divide by Zero",
    "CWE-415": "Double Free",
    "CWE-416": "Use After Free",
    "CWE-476": "NULL Pointer Dereference",
    "CWE-78": "Improper Neutralization of Special Elements used in an OS Command (command injection)",
    "CWE-787": "Out-of-bounds Write",
    "CWE-89": "Improper Neutralization of Special Elements used in an SQL Command (SQL injection)",
}

DANGEROUS_API_TABLE: dict[str, tuple[str, ...]] = {
    "c": (
        "strcpy",
        "strcat",
        "sprintf",
        "gets",
        "memcpy",
        "scanf",
        "system",
        "free",
        "realloc",
    ),
    "cpp": (
        "strcpy",
        "strcat",
        "sprintf",
        "memcpy",
        "delete",
        "new",
    ),
    "python": ("eval", "exec", "pickle.loads", "os.system"),
    "java": ("Runtime.exec", "ProcessBuilder", "Statement.execute"),
}


def inject_knowledge(
    *,
    cwe_ids: list[str] | None = None,
    languages: list[str] | None = None,
    max_entries: int = 4,
) -> str:
    """Return a compact knowledge block only for the requested hits (JIT).

    Empty when nothing hits, so untriggered prompts stay byte-identical.
    """
    hits = [
        (cwe, CWE_REFERENCE[cwe])
        for cwe in (cwe_ids or [])
        if cwe in CWE_REFERENCE
    ][:max_entries]
    apis: list[str] = []
    for language in languages or []:
        apis.extend(DANGEROUS_API_TABLE.get(language.strip().casefold(), ()))
    lines: list[str] = []
    if hits:
        lines.append(
            "Candidate CWE quick reference: "
            + "; ".join(f"{cwe}={name}" for cwe, name in hits)
        )
    if apis:
        lines.append(
            "Dangerous APIs to inspect: " + ", ".join(sorted(set(apis)))
        )
    return "\n".join(lines)


__all__ = ["CWE_REFERENCE", "DANGEROUS_API_TABLE", "inject_knowledge"]
