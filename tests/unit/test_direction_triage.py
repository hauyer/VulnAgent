from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from vulnagent.research.direction_triage import build_direction_facts, triage_directions


def _facts() -> dict[str, dict[str, object]]:
    return {
        "rar5": {
            "direction": "rar5", "seed_count": 2, "module_file_count": 2,
            "indexed_dangerous_callsite_count": 1,
            "indexed_callsites": [{"callsite_id": "site-rar5"}],
        },
        "7z": {
            "direction": "7z", "seed_count": 4, "module_file_count": 3,
            "indexed_dangerous_callsite_count": 2,
            "indexed_callsites": [{"callsite_id": "site-7z"}],
        },
        "xz": {
            "direction": "xz", "seed_count": 0, "module_file_count": 1,
            "indexed_dangerous_callsite_count": 0,
            "indexed_callsites": [],
        },
    }


def test_build_direction_facts_binds_source_call_sites_and_seed_counts(tmp_path: Path):
    (tmp_path / "archive_read_support_format_rar5.c").write_text(
        "static int rar5(void) {\n  free(ptr);\n  return 0;\n}\n",
        encoding="utf-8",
    )
    (tmp_path / "archive_read_support_format_7zip.c").write_text(
        "static int sevenzip(void) {\n  free(ptr);\n  return 0;\n}\n",
        encoding="utf-8",
    )
    (tmp_path / "archive_read_support_filter_xz.c").write_text(
        "static int xz_filter(void) {\n  free(ptr);\n  return 0;\n}\n",
        encoding="utf-8",
    )
    index = SimpleNamespace(call_sites=(
        SimpleNamespace(
            stable_callsite_id="rar-id", file="archive_read_support_format_rar5.c",
            line=2, callee_name="free", enclosing_function="rar5",
        ),
        SimpleNamespace(
            stable_callsite_id="7z-id", file="archive_read_support_format_7zip.c",
            line=2, callee_name="free", enclosing_function="sevenzip",
        ),
    ))

    facts = build_direction_facts(
        tmp_path, index, {"rar5": 2, "7z": 4, "xz": 1},
    )

    assert facts["rar5"]["seed_count"] == 2
    assert facts["rar5"]["module_files"] == ["archive_read_support_format_rar5.c"]
    assert facts["rar5"]["indexed_callsites"][0]["callsite_id"] == "rar-id"
    assert "free(ptr)" in facts["rar5"]["indexed_callsites"][0]["source_excerpt"]
    assert facts["7z"]["indexed_dangerous_callsite_count"] == 1
    assert facts["xz"]["module_file_count"] == 1


def test_model_triage_uses_two_steps_and_returns_only_grounded_direction_order():
    calls: list[tuple[str, str]] = []

    def model(prompt: str, stage: str) -> str:
        calls.append((stage, prompt))
        if stage == "reasoning":
            return "7z has the most indexed call sites and available seeds; xz has no indexed call site."
        return json.dumps({
            "ranked_directions": [
                {"direction": "7z", "rationale": "Two indexed call sites and four seeds.",
                 "evidence_callsite_ids": ["site-7z"]},
                {"direction": "rar5", "rationale": "One indexed call site and two seeds.",
                 "evidence_callsite_ids": ["site-rar5"]},
                {"direction": "xz", "rationale": "No indexed call site or seed is available.",
                 "evidence_callsite_ids": []},
            ],
        })

    result = triage_directions(_facts(), model_generate=model)

    assert [stage for stage, _ in calls] == ["reasoning", "structuring"]
    assert "7z has the most indexed" in calls[1][1]
    assert result.source == "configured_model"
    assert result.selected_direction == "7z"
    assert [row["direction"] for row in result.ranked_directions] == ["7z", "rar5", "xz"]


def test_invalid_structured_output_gets_one_bounded_repair_attempt():
    calls: list[tuple[str, str]] = []
    valid = json.dumps({
        "ranked_directions": [
            {"direction": "7z", "rationale": "Two sites and four seeds.",
             "evidence_callsite_ids": ["site-7z"]},
            {"direction": "rar5", "rationale": "One site and two seeds.",
             "evidence_callsite_ids": ["site-rar5"]},
            {"direction": "xz", "rationale": "No indexed sites or seeds.",
             "evidence_callsite_ids": []},
        ],
    })

    def model(prompt: str, stage: str) -> str:
        calls.append((stage, prompt))
        if stage == "reasoning":
            return "The supplied facts show seeded call sites for 7z and RAR5."
        if sum(item[0] == "structuring" for item in calls) == 1:
            return "not valid json"
        return valid

    result = triage_directions(_facts(), model_generate=model)

    assert [stage for stage, _ in calls] == [
        "reasoning", "structuring", "structuring",
    ]
    assert "未通过 JSON" in calls[2][1]
    assert result.source == "configured_model"
    assert result.selected_direction == "7z"


def test_invalid_model_evidence_falls_back_and_keeps_selection_bounded():
    result = triage_directions(
        _facts(),
        model_generate=lambda _prompt, stage: (
            "brief analysis" if stage == "reasoning" else json.dumps({
                "ranked_directions": [
                    {"direction": "rar5", "rationale": "unsupported cite", "evidence_callsite_ids": ["not-real"]},
                    {"direction": "7z", "rationale": "seeded", "evidence_callsite_ids": []},
                    {"direction": "xz", "rationale": "none", "evidence_callsite_ids": []},
                ],
            })
        ),
    )

    assert result.source == "deterministic_fallback"
    assert result.selected_direction in {"rar5", "7z"}
    assert "ValueError" in result.model_error
    assert "structuring" in result.model_error


def test_missing_model_is_explicitly_degraded_and_no_seed_means_no_selection():
    facts = _facts()
    for row in facts.values():
        row["seed_count"] = 0

    result = triage_directions(facts, model_generate=None)

    assert result.source == "deterministic_fallback"
    assert result.selected_direction is None
    assert result.model_error == ""
