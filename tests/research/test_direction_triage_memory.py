from __future__ import annotations

from vulnagent.research.direction_triage import PreExecutionDirectionTriage
from vulnagent.research.direction_triage_memory import (
    cache_validated_triage,
    direction_triage_memo_key,
    restore_validated_triage,
)


def _facts(callsite_id: str) -> dict[str, dict[str, object]]:
    return {
        direction: {
            "direction": direction,
            "seed_count": 1 if direction == "rar5" else 0,
            "module_file_count": 1,
            "module_files": [f"libarchive/{direction}.c"],
            "indexed_dangerous_callsite_count": 1,
            "indexed_callsites": [{
                "callsite_id": callsite_id if direction == "rar5" else "",
                "file": f"libarchive/{direction}.c",
                "line": 20,
                "callee": "memcpy",
                "enclosing_function": "parse_header",
                "source_excerpt": "20: memcpy(dst, src, n);",
            }] if direction == "rar5" else [],
        }
        for direction in ("rar5", "7z", "xz")
    }


def test_direction_cache_excludes_run_local_ids_and_rebinds_citations():
    first = _facts("callsite-old")
    next_run = _facts("callsite-new")
    model = {"primary": "deepseek-flash", "effort": "max"}
    first_key = direction_triage_memo_key(
        target_tree_hash="a" * 64, facts=first, model_identity=model,
    )
    next_key = direction_triage_memo_key(
        target_tree_hash="a" * 64, facts=next_run, model_identity=model,
    )
    assert first_key == next_key

    triage = PreExecutionDirectionTriage(
        selected_direction="rar5",
        ranked_directions=(
            {"direction": "rar5", "rationale": "seeded path", "evidence_callsite_ids": ["callsite-old"]},
            {"direction": "7z", "rationale": "no seed", "evidence_callsite_ids": []},
            {"direction": "xz", "rationale": "no seed", "evidence_callsite_ids": []},
        ),
        source="configured_model",
        rationale="Validated from supplied source facts.",
    )
    stored = cache_validated_triage(triage, first)
    restored = restore_validated_triage(stored, next_run)
    assert restored is not None
    assert restored.source == "validated_model_cache"
    assert restored.ranked_directions[0]["evidence_callsite_ids"] == ["callsite-new"]


def test_direction_cache_rejects_ambiguous_semantic_citation():
    facts = _facts("callsite-one")
    facts["rar5"]["indexed_callsites"].append({
        **facts["rar5"]["indexed_callsites"][0], "callsite_id": "callsite-two",
    })
    triage = PreExecutionDirectionTriage(
        selected_direction="rar5",
        ranked_directions=(
            {"direction": "rar5", "rationale": "seeded path", "evidence_callsite_ids": ["callsite-one"]},
            {"direction": "7z", "rationale": "no seed", "evidence_callsite_ids": []},
            {"direction": "xz", "rationale": "no seed", "evidence_callsite_ids": []},
        ),
        source="configured_model", rationale="Valid.",
    )
    stored = cache_validated_triage(triage, facts)
    assert stored is not None
    assert restore_validated_triage(stored, facts) is None


def test_direction_cache_does_not_store_deterministic_fallback():
    fallback = PreExecutionDirectionTriage(
        selected_direction="rar5", ranked_directions=(),
        source="deterministic_fallback", rationale="fallback",
    )
    assert cache_validated_triage(fallback, _facts("callsite")) is None
