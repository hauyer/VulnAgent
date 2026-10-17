"""W3: build ONE ProgramIndex for the immutable source snapshot, synchronously.

``index_from_ingest_and_map`` folds the ingest-time declared entries (header
public APIs) with a ProgramMap's AST call facts into one identity. The heavy
``ProgramModelProvider`` parser is async and pulls tree-sitter; the research
discovery thread is synchronous and must not block on it. This module provides a
deterministic, dependency-free static scan of the target ``.c`` sources that
produces real call-expression facts (file + line + column + callee) -- i.e.
concrete call sites, NOT header declarations.

Honesty boundary: this is a REGEX static scan, not a full AST parse. It is
labelled ``parser="regex-static"`` on the resulting facts and is meant as the
always-available program-understanding baseline; when the full native parser is
wired in later it can produce the same call_facts shape without changing
consumers. Indirect / ambiguous paths stay unresolved exactly as the rest of
the ProgramIndex machinery requires.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from vulnagent.research.hypothesis_generator import DANGEROUS
from vulnagent.research.program_index import ProgramIndex, index_from_ingest_and_map
from vulnagent.research.program_model import ProgramMap, RepoSnapshot

__all__ = ["build_sync_program_index", "scan_dangerous_call_facts"]


#: ``callee(`` word boundary so ``strcpy_s`` does not match ``strcpy``.
_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")


def scan_dangerous_call_facts(
    source_dir: Path,
    *,
    dangerous: set[str] | None = None,
    max_bytes_per_file: int = 4 * 1024 * 1024,
) -> list[dict]:
    """Scan every ``.c`` file under ``source_dir`` for dangerous calls.

    Returns call facts shaped for ``research.call_site.extract_call_sites``:
    ``{callee, file, line, column, qualified_function, file_hash}``. Each fact is
    a concrete call site with a real file:line -- never a header declaration.
    Files that cannot be read are skipped (and reported as unresolved by the
    registry), never fabricated.
    """
    dangerous = dangerous or DANGEROUS
    facts: list[dict] = []
    root = Path(source_dir)
    if not root.is_dir():
        return facts
    for path in sorted(root.rglob("*.c")):
        # Skip build output / the generated harness if it lands inside the tree.
        if any(part in {"build", "buildtree-fixed", ".git"} for part in path.relative_to(root).parts):
            continue
        try:
            if path.stat().st_size > max_bytes_per_file:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = path.relative_to(root).as_posix()
        try:
            fhash = hashlib.sha256(path.read_bytes()).hexdigest()[:16]
        except OSError:
            fhash = ""
        for lineno, line in enumerate(text.splitlines(), start=1):
            for m in _CALL_RE.finditer(line):
                callee = m.group(1)
                if callee not in dangerous:
                    continue
                facts.append({
                    "callee": callee,
                    "file": rel,
                    "line": lineno,
                    "column": m.start() + 1,
                    "qualified_function": "",
                    "function": "",
                    "file_hash": fhash,
                    "parser": "regex-static",
                })
    return facts


def build_sync_program_index(
    *,
    source_dir: Path,
    ingest_result: object | None,
    source_snapshot_id: str,
) -> ProgramIndex:
    """Assemble the one ProgramIndex for this task's immutable source snapshot.

    Combines:
      * declared public entries from the ingest result (header APIs), and
      * concrete dangerous call sites scanned from the target ``.c`` sources.

    Both live under one ``source_snapshot_id``. The result is persisted and
    consumed by hypotheses, coverage layering and the report.
    """
    facts = scan_dangerous_call_facts(source_dir)
    pm = ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id=source_snapshot_id,
            project_identity=Path(source_dir).name,
            commit="",
            target_dir=str(source_dir),
            files=tuple(sorted({f["file"] for f in facts})),
            parse_errors=(),
            scanned=True,
        ),
        call_facts=tuple(facts),
    )
    return index_from_ingest_and_map(
        ingest_result, pm, source_snapshot_id=source_snapshot_id,
    )
