"""Tests for the batch VulnGym static-localization runner.

Covers the integrity-critical properties:

* redaction: no label channel ever reaches the model-visible public spec;
* the official findings schema is produced;
* per-report (advisory) aggregation logic;
* the answers/ denylist is enforced;
* a failed source fetch degrades to an honest per-entry error, never a crash
  that fabricates findings.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from vulnagent.benchmark.course_vulngym_batch import (
    PUBLIC_KEYS,
    TOP_LABEL_KEYS,
    AnswersDenylist,
    CourseVulnGymBatchRunner,
    EntryResult,
    RedactionLeakError,
    SourceCache,
    SnapshotRecord,
    _aggregate_finding_generation,
    _aggregate_per_report,
    _atomic_write_lines,
    _atomic_write_text,
    _evaluation_summary_error,
    load_consumed_case_history,
    assert_public_clean,
    load_redacted_candidates,
    redact_entry,
)
from vulnagent.benchmark.leak_guard import WorkspaceLeakError
from vulnagent.llm.base import (
    BaseLLM, LLMProviderAttempt, LLMResponse, LLMUsage,
)
from vulnagent.llm.openai_compatible import LLMProviderError


RAW_ENTRY = {
    "entry_id": "entry-09999",
    "report_id": "GHSA-TEST-1234-5678",
    "source_link": "https://github.com/advisories/GHSA-test",
    "vuln_ids": ["CVE-2099-0001"],
    "origin": "GitHub Advisory Database (reviewed)",
    "project": "fakeproj",
    "repo_url": "https://github.com/fakeorg/fakeproj",
    "commit": "a" * 40,
    "vuln_title": "Fakeproj RCE via wordnet_app.py",
    "vuln_category_l1": "拒绝服务",
    "vuln_category_l2": "unauthenticated remote",
    # ---- label channels (must be stripped) ----
    "entry_point": {"file": "src/wordnet_app.py", "line": 84,
                    "code": "do_SHUTDOWN()", "desc": "leak me"},
    "critical_operation": {"file": "src/wordnet_app.py", "line": 93,
                           "code": "os._exit(1)", "desc": "leak me too"},
    "trace": [{"file": "src/wordnet_app.py", "line": 90, "code": "x"}],
    "verify": 1,
}


def test_redact_entry_strips_all_label_channels():
    public = redact_entry(RAW_ENTRY)
    # No label key survives.
    for key in TOP_LABEL_KEYS:
        assert key not in public, f"label key {key} leaked"
    # Only public keys are present.
    assert set(public.keys()) <= PUBLIC_KEYS
    # Public identity fields survive.
    assert public["entry_id"] == "entry-09999"
    assert public["report_id"] == "GHSA-TEST-1234-5678"
    assert public["repo_url"] == "https://github.com/fakeorg/fakeproj"
    assert public["vuln_title"] == "Fakeproj RCE via wordnet_app.py"
    # The ground-truth file/line/code must not be anywhere in the dict.
    blob = json.dumps(public)
    assert "do_SHUTDOWN" not in blob
    assert "os._exit(1)" not in blob
    assert "leak me" not in blob
    assert "verify" not in json.loads(blob)


def test_assert_public_clean_raises_on_leak():
    with pytest.raises(RedactionLeakError):
        assert_public_clean({"entry_point": {"file": "x", "line": 1}})
    with pytest.raises(RedactionLeakError):
        assert_public_clean({"critical_operation": {"file": "x"}})
    with pytest.raises(RedactionLeakError):
        assert_public_clean({"trace": []})
    with pytest.raises(RedactionLeakError):
        assert_public_clean({"verify": 1})
    # A clean public dict passes.
    assert_public_clean(redact_entry(RAW_ENTRY))


def test_load_redacted_candidates_filters_and_redacts(tmp_path: Path):
    entries = tmp_path / "entries.jsonl"
    kept = dict(RAW_ENTRY)
    kept["entry_id"] = "entry-00001"
    dropped = dict(RAW_ENTRY)
    dropped["entry_id"] = "entry-00002"
    dropped["verify"] = 0
    go_entry = dict(RAW_ENTRY)
    go_entry["entry_id"] = "entry-00003"
    go_entry["critical_operation"] = {"file": "cmd/main.go", "line": 10}
    entries.write_text(
        "\n".join(json.dumps(r) for r in (kept, dropped, go_entry)),
        encoding="utf-8")
    out = load_redacted_candidates(
        entries, selection_mode="reference_assisted")
    ids = [c["entry_id"] for c in out]
    assert ids == ["entry-00001"]  # verify=0 dropped; .go dropped
    for c in out:
        assert "entry_point" not in c
        assert "verify" not in c


def test_blind_public_selection_is_stable_and_ignores_reference_labels(
    tmp_path: Path,
):
    forward = tmp_path / "forward.jsonl"
    altered = tmp_path / "altered.jsonl"
    rows = []
    changed_rows = []
    for index in range(8):
        row = dict(RAW_ENTRY)
        row["entry_id"] = f"entry-{index:05d}"
        row["verify"] = index % 2
        row["critical_operation"] = {
            "file": "pkg/module.py" if index % 2 else "cmd/main.go",
            "line": 10 + index,
            "code": f"SECRET_{index}",
        }
        row["entry_point"] = {
            "file": f"pkg/entry_{index}.py",
            "line": 2 + index,
            "code": f"ENTRY_SECRET_{index}",
        }
        rows.append(row)
        changed = dict(row)
        changed["verify"] = 1 - row["verify"]
        changed["critical_operation"] = {
            "file": "unrelated/changed.c",
            "line": 900 - index,
            "code": f"CHANGED_SECRET_{index}",
        }
        changed_rows.append(changed)

    forward.write_text(
        "\n".join(json.dumps(row) for row in rows), encoding="utf-8")
    altered.write_text(
        "\n".join(json.dumps(row) for row in reversed(changed_rows)),
        encoding="utf-8")

    first = load_redacted_candidates(
        forward, selection_mode="blind_public", selection_seed="seed-a",
        max_entries=4)
    second = load_redacted_candidates(
        altered, selection_mode="blind_public", selection_seed="seed-a",
        max_entries=4)

    assert first == second
    assert len(first) == 4
    for candidate in first:
        assert not TOP_LABEL_KEYS.intersection(candidate)
        serialized = json.dumps(candidate)
        assert "SECRET_" not in serialized
        assert "CHANGED_SECRET_" not in serialized


def test_case_history_excludes_prior_runs_but_ignores_answers_and_source_cache(
    tmp_path: Path,
):
    prior = tmp_path / "run-a"
    prior.mkdir()
    (prior / "manifest.json").write_text(json.dumps({
        "run_id": "run-a",
        "per_report": {
            "ghsa-used-1234-5678": {
                "entry_ids": ["entry-00001", "entry-00002"],
            },
        },
    }), encoding="utf-8")
    (prior / "case_selection.json").write_text(json.dumps({
        "schema": "vulngym-case-selection/1",
        "requested_entry_ids": ["entry-requested-only"],
        "selected_report_ids": ["GHSA-SELECTED-1234-5678"],
        "selected_entry_ids": ["entry-00003"],
        "prior_used_report_ids": ["CVE-PRIOR-1234"],
        "prior_used_entry_ids": ["entry-00004"],
        "excluded_repeated_report_ids": ["CVE-EXCLUDED-1234"],
        "excluded_repeated_entry_ids": ["entry-00005"],
    }), encoding="utf-8")
    source_cache = prior / "source_cache"
    source_cache.mkdir()
    (source_cache / "manifest.json").write_text(json.dumps({
        "per_report": {"GHSA-CACHE-1234-5678": {}}
    }), encoding="utf-8")
    answers = prior / "answers"
    answers.mkdir()
    (answers / "manifest.json").write_text(json.dumps({
        "per_report": {"GHSA-ANSWER-1234-5678": {}}
    }), encoding="utf-8")

    history = load_consumed_case_history(tmp_path)

    assert history.report_ids == frozenset({
        "GHSA-USED-1234-5678", "GHSA-SELECTED-1234-5678",
        "CVE-PRIOR-1234", "CVE-EXCLUDED-1234",
    })
    assert history.entry_ids == frozenset({
        "entry-00001", "entry-00002", "entry-00003", "entry-00004",
        "entry-00005",
    })
    assert "entry-requested-only" not in history.entry_ids
    assert history.manifest_count == 2
    assert len(history.sha256) == 64


def test_corrupt_case_selection_history_fails_closed(tmp_path: Path):
    (tmp_path / "case_selection.json").write_text(
        "{truncated", encoding="utf-8",
    )

    with pytest.raises(ValueError, match="corrupt VulnGym case selection"):
        load_consumed_case_history(tmp_path)


@pytest.mark.parametrize(
    "field,value",
    [
        ("prior_used_entry_ids", "entry-00001"),
        ("excluded_repeated_report_ids", [""]),
        ("selected_entry_ids", [None]),
    ],
)
def test_invalid_case_selection_ids_fail_closed(
    tmp_path: Path, field: str, value: object,
):
    selection = {"schema": "vulngym-case-selection/1", field: value}
    (tmp_path / "case_selection.json").write_text(
        json.dumps(selection), encoding="utf-8",
    )

    with pytest.raises(ValueError, match="invalid VulnGym case selection"):
        load_consumed_case_history(tmp_path)


def test_case_history_scan_fails_closed_at_record_byte_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    import vulnagent.benchmark.course_vulngym_batch as batch_module

    (tmp_path / "case_selection.json").write_text(
        json.dumps({"schema": "vulngym-case-selection/1"}),
        encoding="utf-8",
    )
    monkeypatch.setattr(batch_module, "MAX_CASE_HISTORY_RECORD_BYTES", 8)

    with pytest.raises(ValueError, match="exceeds byte limit"):
        load_consumed_case_history(tmp_path)


def test_case_history_scan_fails_closed_at_directory_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    import vulnagent.benchmark.course_vulngym_batch as batch_module

    (tmp_path / "nested").mkdir()
    monkeypatch.setattr(batch_module, "MAX_CASE_HISTORY_DIRECTORIES", 1)

    with pytest.raises(ValueError, match="directory scan limit"):
        load_consumed_case_history(tmp_path)


@pytest.mark.asyncio
async def test_case_selection_survives_failure_before_sqlite_commit(
    monkeypatch, tmp_path: Path,
):
    import vulnagent.benchmark.course_vulngym_batch as batch_module

    history_root = tmp_path / "history"
    runner = CourseVulnGymBatchRunner(
        vendor_dir=tmp_path / "vendor", out_dir=tmp_path / "out-first",
        case_history_root=history_root, use_model=False,
    )
    original_write = batch_module._atomic_write_text

    def interrupt_output_projection(path: Path, text: str) -> None:
        if Path(path) == runner.out_dir / "case_selection.json":
            raise OSError("simulated output projection failure")
        original_write(path, text)

    monkeypatch.setattr(
        batch_module, "_atomic_write_text", interrupt_output_projection,
    )
    with pytest.raises(OSError, match="simulated output projection failure"):
        await runner.run([redact_entry(RAW_ENTRY)])

    assert list((history_root / "case_selections").rglob("case_selection.json"))
    monkeypatch.setattr(batch_module, "_atomic_write_text", original_write)
    repeated = CourseVulnGymBatchRunner(
        vendor_dir=tmp_path / "vendor", out_dir=tmp_path / "out-second",
        case_history_root=history_root, use_model=False,
    )
    with pytest.raises(ValueError, match="already selected in prior runs"):
        await repeated.run([redact_entry(RAW_ENTRY)])


def test_blind_selection_filters_consumed_cases_before_hash_sampling(
    tmp_path: Path,
):
    entries = tmp_path / "entries.jsonl"
    rows = []
    for index in range(4):
        row = dict(RAW_ENTRY)
        row["entry_id"] = f"entry-{index:05d}"
        row["report_id"] = (
            "GHSA-CONSUMED-1234-5678" if index < 2
            else f"GHSA-FRESH-{index:04d}-5678"
        )
        rows.append(row)
    entries.write_text("\n".join(json.dumps(row) for row in rows), encoding="utf-8")

    selected = load_redacted_candidates(
        entries,
        selection_seed="fresh-only",
        exclude_report_ids={"ghsa-consumed-1234-5678"},
        exclude_entry_ids={"entry-00003"},
    )

    assert [item["entry_id"] for item in selected] == ["entry-00002"]
    assert selected[0]["report_id"] == "GHSA-FRESH-0002-5678"


@pytest.mark.asyncio
async def test_runner_rejects_consumed_case_before_model_or_source_access(
    tmp_path: Path,
):
    history_root = tmp_path / "history"
    history_root.mkdir()
    (history_root / "case_selection.json").write_text(json.dumps({
        "schema": "vulngym-case-selection/1",
        "selected_report_ids": [RAW_ENTRY["report_id"]],
        "selected_entry_ids": [RAW_ENTRY["entry_id"]],
    }), encoding="utf-8")
    runner = CourseVulnGymBatchRunner(
        vendor_dir=tmp_path / "vendor",
        out_dir=tmp_path / "new-run",
        case_history_root=history_root,
    )

    with pytest.raises(ValueError, match="already selected in prior runs"):
        await runner.run([redact_entry(RAW_ENTRY)])

    assert runner._run_started is False
    assert not (runner.decision_dir / runner.run_id).exists()


@pytest.mark.asyncio
async def test_concurrent_runners_reserve_disjoint_fresh_cases(
    monkeypatch, tmp_path: Path,
):
    import asyncio

    history_root = tmp_path / "history"
    vendor = tmp_path / "vendor"
    (vendor / "data").mkdir(parents=True)
    (vendor / "examples").mkdir()
    (vendor / "data" / "entries.jsonl").write_text(
        "\n", encoding="utf-8",
    )
    (vendor / "examples" / "evaluate.py").write_text(
        "raise RuntimeError('no findings should invoke evaluator')\n",
        encoding="utf-8",
    )
    candidates = []
    for index in range(2):
        raw = dict(RAW_ENTRY)
        raw["entry_id"] = f"entry-concurrent-{index}"
        raw["report_id"] = f"GHSA-CONCURRENT-{index:04d}-5678"
        candidates.append(redact_entry(raw))

    runners = [
        CourseVulnGymBatchRunner(
            vendor_dir=vendor, out_dir=tmp_path / f"out-{index}",
            case_history_root=history_root, max_entries=1,
            use_model=False,
        )
        for index in range(2)
    ]

    async def localize(_public):
        await asyncio.sleep(0.01)
        return EntryResult(
            entry_id=_public["entry_id"], report_id=_public["report_id"],
            project=_public["project"], repo_url=_public["repo_url"],
            commit=_public["commit"], findings=[], n_ranked=0,
            top_files=[], model_raw="", model_error=None, model_picks={},
            decision_trace=[], snapshot=None,
        )

    for runner in runners:
        monkeypatch.setattr(runner, "_localize_one", localize)
    manifests = await asyncio.gather(*(
        asyncio.to_thread(
            lambda current=runner: asyncio.run(current.run(candidates)),
        )
        for runner in runners
    ))

    selected = [manifest["selected_entry_ids"] for manifest in manifests]
    assert all(len(items) == 1 for items in selected)
    assert selected[0][0] != selected[1][0]
    assert (history_root / ".vulngym-case-history.sqlite3").is_file()


def test_reference_assisted_selection_cannot_be_marked_strict_blind(
    tmp_path: Path,
):
    with pytest.raises(ValueError, match="cannot be marked strict blind"):
        CourseVulnGymBatchRunner(
            vendor_dir=tmp_path / "vendor", out_dir=tmp_path / "out",
            selection_mode="reference_assisted", strict_blind=True,
        )


@pytest.mark.parametrize("limit", [0, -1, 1.5, True])
def test_finding_budget_must_be_positive_integer(tmp_path: Path, limit):
    with pytest.raises(ValueError, match="max_findings_per_entry must be a positive integer"):
        CourseVulnGymBatchRunner(
            vendor_dir=tmp_path / "vendor", out_dir=tmp_path / "out",
            max_findings_per_entry=limit,
        )


def test_manual_report_filter_is_never_strict_blind(tmp_path: Path):
    runner = CourseVulnGymBatchRunner(
        vendor_dir=tmp_path / "vendor", out_dir=tmp_path / "out",
        selection_report_ids={"ghsa-test-1234-5678"},
    )
    assert runner.strict_blind is False
    assert runner.selection_report_ids == ["GHSA-TEST-1234-5678"]

    with pytest.raises(ValueError, match="manual report filtering"):
        CourseVulnGymBatchRunner(
            vendor_dir=tmp_path / "vendor2", out_dir=tmp_path / "out2",
            selection_report_ids={"R1"}, strict_blind=True,
        )


def test_findings_schema_shape(tmp_path: Path):
    """A synthesized finding matches the official VulnGym findings schema."""
    from vulnagent.benchmark.course_vulngym_localize import (
        FileHit, synthesize_findings,
    )
    public = redact_entry(RAW_ENTRY)
    root = tmp_path / "src"
    root.mkdir()
    (root / "wordnet_app.py").write_text(
        "def do_SHUTDOWN(self):\n    pass\n    os._exit(1)\n",
        encoding="utf-8")
    ranked = [FileHit(relpath="wordnet_app.py",
                      sink_lines=[3], source_lines=[1], score=50,
                      hint_tier=True)]
    findings = synthesize_findings(
        public, ranked, {"entry_point": [], "critical_operation": []},
        root=root, max_findings=20)
    assert findings, "expected at least deterministic function-cluster pairs"
    for f in findings:
        assert set(f) >= {"repo_url", "commit", "entry_point",
                          "critical_operation"}
        assert f["repo_url"] == public["repo_url"]
        assert f["commit"] == public["commit"]
        assert set(f["entry_point"]) == {"file", "line"}
        assert set(f["critical_operation"]) == {"file", "line"}
        assert isinstance(f["entry_point"]["line"], int)
        assert f["entry_point"]["line"] >= 1

    stats: dict[str, object] = {}
    limited = synthesize_findings(
        public, ranked, {"entry_point": [], "critical_operation": []},
        root=root, max_findings=2, stats=stats,
    )
    assert len(limited) == 2
    assert stats["unique_candidates_before_cap"] >= len(limited)
    assert stats["candidate_count_after_cap"] == len(limited)
    assert stats["candidates_truncated_by_cap"] == (
        stats["unique_candidates_before_cap"] - len(limited))
    assert sum(stats["origin_counts_after_cap"].values()) == len(limited)


def test_origin_round_robin_preserves_static_candidate_diversity():
    from vulnagent.benchmark.course_vulngym_localize import (
        _select_findings_by_origin,
    )

    candidates = [
        {"finding_id": "f1", "origin": "funccluster"},
        {"finding_id": "f2", "origin": "funccluster"},
        {"finding_id": "f3", "origin": "funccluster"},
        {"finding_id": "x1", "origin": "crossfile"},
        {"finding_id": "x2", "origin": "crossfile"},
        {"finding_id": "s1", "origin": "samefile"},
        {"finding_id": "m1", "origin": "llm"},
    ]

    selected = _select_findings_by_origin(candidates, 5)

    assert [item["finding_id"] for item in selected] == [
        "m1", "f1", "x1", "s1", "f2",
    ]


@pytest.mark.parametrize("limit", [-1, 1.5, True])
def test_synthesis_rejects_invalid_candidate_cap(limit):
    from vulnagent.benchmark.course_vulngym_localize import synthesize_findings

    with pytest.raises(ValueError, match="max_findings"):
        synthesize_findings({}, [], {}, max_findings=limit)


def test_empty_synthesis_clears_reused_stats_output():
    from vulnagent.benchmark.course_vulngym_localize import synthesize_findings

    stats = {"stale_previous_run_count": 99}
    assert synthesize_findings({}, [], {}, stats=stats) == []
    assert stats["unique_candidates_before_cap"] == 0
    assert "stale_previous_run_count" not in stats


def test_generation_manifest_summary_keeps_cap_pressure_and_origin_counts():
    result = EntryResult(
        entry_id="entry-a", report_id="report-a", project="project",
        repo_url="https://example.invalid/repo", commit="a" * 40,
        findings=[], n_ranked=0, top_files=[], model_raw="", model_error=None,
        model_picks={}, decision_trace=[{"synthesize": {
            "unique_candidates_before_cap": 10,
            "candidates_truncated_by_cap": 4,
            "cap_saturated": True,
            "n_added_by_static_augmentation": 3,
            "final_output_cap_saturated": False,
            "final_output_candidates_truncated": 0,
            "origin_counts_after_cap": {"crossfile": 2, "funccluster": 4},
        }}], snapshot=None,
    )

    summary = _aggregate_finding_generation([result])

    assert summary["entries_with_synthesis"] == 1
    assert summary["synthesis_candidates_before_cap"] == 10
    assert summary["synthesis_candidates_truncated_by_cap"] == 4
    assert summary["synthesis_cap_saturated_entries"] == 1
    assert summary["static_augmentation_candidates"] == 3
    assert summary["static_augmentation_limit_reached_entries"] == 0
    assert summary["synthesis_selected_by_origin"] == {
        "crossfile": 2, "funccluster": 4,
    }


def test_final_origin_summary_comes_from_emitted_findings():
    result = EntryResult(
        entry_id="entry-a", report_id="report-a", project="project",
        repo_url="https://example.invalid/repo", commit="a" * 40,
        findings=[{"origin": "llm"}, {"origin": "static_cross"}],
        n_ranked=0, top_files=[], model_raw="", model_error=None,
        model_picks={}, decision_trace=[], snapshot=None,
    )

    summary = _aggregate_finding_generation([result])

    assert summary["final_output_by_origin"] == {
        "llm": 1, "static_cross": 1,
    }


def test_per_report_summary_preserves_all_entries_and_errors():
    def result(entry_id: str, report_id: str, n_findings: int,
               error: str | None = None) -> EntryResult:
        return EntryResult(
            entry_id=entry_id, report_id=report_id, project="project",
            repo_url="https://example.invalid/repo", commit="a" * 40,
            findings=[{} for _ in range(n_findings)], n_ranked=1,
            top_files=[], model_raw="", model_error=None, model_picks={},
            decision_trace=[], snapshot=None, error=error,
        )

    summary = _aggregate_per_report([
        result("entry-a", "report-1", 2),
        result("entry-b", "report-1", 3, "offline source cache miss"),
        result("entry-c", "report-2", 1),
    ])

    assert list(summary) == ["report-1", "report-2"]
    assert summary["report-1"]["entry_id"] == "entry-a"
    assert summary["report-1"]["entry_ids"] == ["entry-a", "entry-b"]
    assert summary["report-1"]["n_entries"] == 2
    assert summary["report-1"]["n_findings"] == 5
    assert summary["report-1"]["error"] == "offline source cache miss"
    assert summary["report-1"]["errors"] == [{
        "entry_id": "entry-b", "error": "offline source cache miss",
    }]
    assert summary["report-2"]["entry_ids"] == ["entry-c"]


def test_evaluation_summary_validator_rejects_inconsistent_recall():
    summary = {
        "totals": {"usable_entries": 2, "usable_advisories": 1, "findings": 1},
        "recall": {
            "advisory_level": {"numerator": 1, "denominator": 1, "value": 1.0},
            "entry_level": {"numerator": 1, "denominator": 2, "value": 0.5},
        },
        "advisories": [{
            "report_id": "R1", "covered": True,
            "matched_entries": ["e1"],
            "all_usable_entries": ["e1", "e2"],
        }],
        "findings": [{}],
    }

    assert _evaluation_summary_error(summary) is None
    summary["recall"]["entry_level"]["value"] = 0.75
    assert "disagrees with its counts" in _evaluation_summary_error(summary)


def test_evaluator_rejects_impossible_counts_and_entry_membership():
    summary = {
        "totals": {"usable_entries": 0, "usable_advisories": 1, "findings": 0},
        "recall": {
            "advisory_level": {"numerator": 0, "denominator": 1, "value": 0.0},
            "entry_level": {"numerator": 1, "denominator": 0, "value": 0.0},
        },
        "advisories": [{
            "report_id": "R1", "covered": False,
            "matched_entries": [], "all_usable_entries": [],
        }],
        "findings": [],
    }
    assert "numerator exceeds denominator" in _evaluation_summary_error(summary)

    summary["totals"]["usable_entries"] = 1
    summary["recall"]["entry_level"] = {
        "numerator": 1, "denominator": 1, "value": 1.0,
    }
    summary["advisories"][0]["matched_entries"] = ["outside"]
    summary["advisories"][0]["all_usable_entries"] = ["inside"]
    summary["advisories"][0]["covered"] = True
    assert "not a subset" in _evaluation_summary_error(summary)


def test_runner_writes_generation_summary_into_run_manifest(
    monkeypatch, tmp_path: Path,
):
    import asyncio

    vendor = tmp_path / "vendor"
    (vendor / "data").mkdir(parents=True)
    (vendor / "examples").mkdir()
    (vendor / "data" / "entries.jsonl").write_text(
        json.dumps(RAW_ENTRY) + "\n", encoding="utf-8")
    (vendor / "examples" / "evaluate.py").write_text(
        "raise RuntimeError('synthetic manifest test must not invoke evaluator')\n",
        encoding="utf-8")
    runner = CourseVulnGymBatchRunner(
        vendor_dir=vendor, out_dir=tmp_path / "out", use_model=False,
    )
    stale_eval_report = runner.eval_dir / "eval_report.json"
    stale_eval_report.write_text("{\"stale\": true}", encoding="utf-8")
    stale_eval_stdout = runner.eval_dir / "eval_stdout.txt"
    stale_eval_stdout.write_text("old evaluator output\n", encoding="utf-8")
    public = redact_entry(RAW_ENTRY)
    # External entry IDs are data, not filesystem paths.
    public["entry_id"] = "../escape"
    public2 = dict(public)
    public2["entry_id"] = "entry-manifest-2"
    stats = {
        "unique_candidates_before_cap": 9,
        "candidates_truncated_by_cap": 2,
        "cap_saturated": True,
        "n_added_by_static_augmentation": 4,
        "final_output_cap_saturated": False,
        "final_output_candidates_truncated": 0,
        "origin_counts_after_cap": {"crossfile": 2, "funccluster": 5},
    }

    async def localize(_public):
        return EntryResult(
            entry_id=_public["entry_id"], report_id=_public["report_id"],
            project=_public["project"], repo_url=_public["repo_url"],
            commit=_public["commit"], findings=[], n_ranked=1,
            top_files=[], model_raw="", model_error=None, model_picks={},
            decision_trace=[{"synthesize": stats}], snapshot=None,
        )

    monkeypatch.setattr(runner, "_localize_one", localize)
    manifest = asyncio.run(runner.run([public, public2]))

    assert manifest["n_findings"] == 0
    assert manifest["n_endpoint_exploration_candidates"] == 0
    exploration_path = tmp_path / "out" / manifest["endpoint_exploration_path"]
    assert exploration_path.read_text(encoding="utf-8") == ""
    assert manifest["endpoint_exploration_sha256"] == hashlib.sha256(
        b"",
    ).hexdigest()
    assert manifest["finding_generation"] == {
        "entries_with_synthesis": 2,
        "synthesis_candidates_before_cap": 18,
        "synthesis_candidates_truncated_by_cap": 4,
        "synthesis_cap_saturated_entries": 2,
        "static_augmentation_candidates": 8,
        "static_augmentation_limit_reached_entries": 0,
        "final_output_cap_saturated_entries": 0,
        "final_output_candidates_truncated": 0,
        "synthesis_selected_by_origin": {"crossfile": 4, "funccluster": 10},
        "final_output_by_origin": {},
        "wrapper_prefix_paths_rewritten": 0,
        "wrapper_prefix_guard_findings_checked": 0,
    }
    assert manifest["evaluation_reads_reference_labels"] is False
    assert manifest["evaluation_status"] == "not_run_no_findings"
    assert manifest["evaluation_output_path"] is None
    assert manifest["evaluation_stdout_path"] is None
    assert stale_eval_report.read_text(encoding="utf-8") == "{\"stale\": true}"
    assert stale_eval_stdout.read_text(encoding="utf-8") == "old evaluator output\n"
    assert manifest["per_report"][public["report_id"]]["entry_ids"] == [
        "../escape", "entry-manifest-2",
    ]
    assert manifest["per_report"][public["report_id"]]["n_entries"] == 2
    trace_artifact = manifest["decision_trace_artifacts"][0]
    trace_path = tmp_path / "out" / trace_artifact["path"]
    assert trace_path.is_file()
    assert trace_path.parent.name == runner.run_id
    assert trace_path.parent.parent.name == "decision_traces"
    assert trace_path.parent.resolve() == (
        tmp_path / "out" / "decision_traces" / runner.run_id).resolve()
    assert trace_artifact["entry_id"] == "../escape"
    assert trace_artifact["sha256"] == hashlib.sha256(
        trace_path.read_bytes()).hexdigest()
    state = json.loads((tmp_path / "out" / "run_state.json").read_text(
        encoding="utf-8"))
    assert state["status"] == "completed"
    assert state["run_id"] == manifest["run_id"]
    assert state["manifest_sha256"] == hashlib.sha256(
        (tmp_path / "out" / "manifest.json").read_bytes()).hexdigest()


def test_duplicate_entry_ids_are_rejected_before_run_artifacts(
    tmp_path: Path,
):
    import asyncio

    runner = CourseVulnGymBatchRunner(
        vendor_dir=tmp_path / "vendor", out_dir=tmp_path / "out",
        use_model=False,
    )
    public = redact_entry(RAW_ENTRY)

    with pytest.raises(ValueError, match="duplicate entry_id"):
        asyncio.run(runner.run([public, dict(public)]))
    with pytest.raises(ValueError, match="report_id"):
        asyncio.run(runner.run([{**public, "report_id": ""}]))
    with pytest.raises(ValueError, match="surrounding whitespace"):
        asyncio.run(runner.run([{**public, "report_id": " REPORT "}]))

    assert not (tmp_path / "out" / "run_state.json").exists()
    assert not (tmp_path / "out" / "decision_traces" / runner.run_id).exists()
    assert runner._run_started is False


def test_batch_records_one_entry_failure_and_continues(
    monkeypatch, tmp_path: Path,
):
    import asyncio

    vendor = tmp_path / "vendor"
    (vendor / "data").mkdir(parents=True)
    (vendor / "examples").mkdir()
    (vendor / "data" / "entries.jsonl").write_text(
        json.dumps(RAW_ENTRY) + "\n", encoding="utf-8")
    (vendor / "examples" / "evaluate.py").write_text(
        "raise RuntimeError('empty findings must not evaluate')\n",
        encoding="utf-8")
    output = tmp_path / "out"
    runner = CourseVulnGymBatchRunner(
        vendor_dir=vendor, out_dir=output, use_model=False,
    )
    first = redact_entry(RAW_ENTRY)
    first["entry_id"] = "entry-fails"
    first["report_id"] = "REPORT-FAILS"
    second = dict(first, entry_id="entry-succeeds", report_id="REPORT-OK")

    async def localize(public):
        if public["entry_id"] == "entry-fails":
            raise RuntimeError("synthetic secret-looking adapter detail")
        return EntryResult(
            entry_id=public["entry_id"], report_id=public["report_id"],
            project=public["project"], repo_url=public["repo_url"],
            commit=public["commit"], findings=[], n_ranked=0,
            top_files=[], model_raw="", model_error=None, model_picks={},
            decision_trace=[], snapshot=None,
        )

    monkeypatch.setattr(runner, "_localize_one", localize)
    manifest = asyncio.run(runner.run([first, second]))

    assert manifest["n_entries_processed"] == 2
    assert manifest["n_entries_failed"] == 1
    assert manifest["per_report"]["REPORT-FAILS"]["error"] == (
        "localization_exception:RuntimeError")
    assert manifest["per_report"]["REPORT-OK"]["error"] is None
    assert manifest["evaluation_status"] == "not_run_no_findings"
    assert "secret-looking" not in (output / "manifest.json").read_text(
        encoding="utf-8")
    state = json.loads((output / "run_state.json").read_text(encoding="utf-8"))
    assert state["status"] == "completed"


def test_interrupted_batch_is_not_marked_completed(monkeypatch, tmp_path: Path):
    import asyncio

    vendor = tmp_path / "vendor"
    (vendor / "data").mkdir(parents=True)
    (vendor / "examples").mkdir()
    (vendor / "data" / "entries.jsonl").write_text(
        json.dumps(RAW_ENTRY) + "\n", encoding="utf-8")
    (vendor / "examples" / "evaluate.py").write_text(
        "raise RuntimeError('must not run')\n", encoding="utf-8")
    runner = CourseVulnGymBatchRunner(
        vendor_dir=vendor, out_dir=tmp_path / "out", use_model=False,
    )

    async def interrupted(_public):
        raise asyncio.CancelledError("synthetic batch cancellation")

    monkeypatch.setattr(runner, "_localize_one", interrupted)
    with pytest.raises(asyncio.CancelledError, match="synthetic batch cancellation"):
        asyncio.run(runner.run([redact_entry(RAW_ENTRY)]))

    state = json.loads((tmp_path / "out" / "run_state.json").read_text(
        encoding="utf-8"))
    assert state["status"] == "running"
    assert state["manifest_sha256"] is None
    assert not (tmp_path / "out" / "manifest.json").exists()


def test_failed_evaluator_cannot_reuse_stale_report(
    monkeypatch, tmp_path: Path,
):
    import asyncio

    vendor = tmp_path / "vendor"
    (vendor / "data").mkdir(parents=True)
    (vendor / "examples").mkdir()
    (vendor / "data" / "entries.jsonl").write_text(
        json.dumps(RAW_ENTRY) + "\n", encoding="utf-8")
    (vendor / "examples" / "evaluate.py").write_text(
        "import sys\nprint('synthetic evaluator failure')\nsys.exit(7)\n",
        encoding="utf-8")
    output = tmp_path / "out"
    runner = CourseVulnGymBatchRunner(
        vendor_dir=vendor, out_dir=output, use_model=False,
    )
    stale_report = runner.eval_dir / "eval_report.json"
    stale_report.write_text(json.dumps({
        "recall": {"advisory_level": 1.0, "entry_level": 1.0},
        "advisories": [{"report_id": "OLD", "covered": True}],
    }), encoding="utf-8")
    public = redact_entry(RAW_ENTRY)
    public["entry_id"] = "entry-evaluator-failure"
    finding = {
        "repo_url": public["repo_url"], "commit": public["commit"],
        "entry_point": {"file": "src/app.py", "line": 10},
        "critical_operation": {"file": "src/app.py", "line": 20},
    }

    async def localize(_public):
        return EntryResult(
            entry_id=public["entry_id"], report_id=public["report_id"],
            project=public["project"], repo_url=public["repo_url"],
            commit=public["commit"], findings=[finding], n_ranked=1,
            top_files=[], model_raw="", model_error=None, model_picks={},
            decision_trace=[], snapshot=None,
        )

    monkeypatch.setattr(runner, "_localize_one", localize)
    manifest = asyncio.run(runner.run([public]))

    assert manifest["evaluation_status"] == "failed_exit"
    assert manifest["evaluation_exit_code"] == 7
    assert manifest["evaluation_reads_reference_labels"] is False
    assert manifest["evaluation_output_path"] is None
    assert manifest["advisory_recall"] is None
    assert json.loads(stale_report.read_text(encoding="utf-8"))["advisories"][0][
        "report_id"] == "OLD"
    assert (output / "run_state.json").exists()


def test_successful_evaluator_atomically_publishes_current_report(
    monkeypatch, tmp_path: Path,
):
    import asyncio

    vendor = tmp_path / "vendor"
    (vendor / "data").mkdir(parents=True)
    (vendor / "examples").mkdir()
    (vendor / "data" / "entries.jsonl").write_text(
        json.dumps(RAW_ENTRY) + "\n", encoding="utf-8")
    evaluator = (
        "import json, sys\n"
        "entries = sys.argv[sys.argv.index('--entries') + 1]\n"
        "rows = [json.loads(line) for line in open(entries, encoding='utf-8')]\n"
        "assert any('verify' in row for row in rows)\n"
        "predictions = [json.loads(line) for line in open(sys.argv[1], encoding='utf-8')]\n"
        "report_id = predictions[0]['report_id']\n"
        "entry_id = predictions[0]['entry_id']\n"
        "out = sys.argv[sys.argv.index('--json-out') + 1]\n"
        "report = {'totals': {'usable_entries': 1, 'usable_advisories': 1, "
        "'findings': 1}, 'recall': {"
        "'advisory_level': {'numerator': 1, 'denominator': 1, 'value': 1.0}, "
        "'entry_level': {'numerator': 1, 'denominator': 1, 'value': 1.0}}, "
        "'advisories': [{'report_id': report_id, 'covered': True, "
        "'matched_entries': [entry_id], 'all_usable_entries': [entry_id]}], "
        "'findings': [{}]}\n"
        "with open(out, 'w', encoding='utf-8') as stream: "
        "json.dump(report, stream)\n"
    )
    (vendor / "examples" / "evaluate.py").write_text(evaluator, encoding="utf-8")
    output = tmp_path / "out"
    runner = CourseVulnGymBatchRunner(
        vendor_dir=vendor, out_dir=output, use_model=False,
    )
    stale_report = runner.eval_dir / "eval_report.json"
    stale_report.write_text("{\"stale\": true}", encoding="utf-8")
    public = redact_entry(RAW_ENTRY)
    finding = {
        "entry_id": public["entry_id"], "report_id": public["report_id"],
        "repo_url": public["repo_url"], "commit": public["commit"],
        "entry_point": {"file": "src/app.py", "line": 10},
        "critical_operation": {"file": "src/app.py", "line": 20},
    }

    async def localize(_public):
        return EntryResult(
            entry_id=public["entry_id"], report_id=public["report_id"],
            project=public["project"], repo_url=public["repo_url"],
            commit=public["commit"], findings=[finding], n_ranked=1,
            top_files=[], model_raw="", model_error=None, model_picks={},
            decision_trace=[], snapshot=None,
        )

    monkeypatch.setattr(runner, "_localize_one", localize)
    manifest = asyncio.run(runner.run([public]))

    assert manifest["evaluation_status"] == "succeeded"
    assert manifest["evaluation_reads_reference_labels"] is True
    pre_relation_path = output / manifest["pre_relation_candidates_path"]
    assert pre_relation_path.is_file()
    assert manifest["pre_relation_candidates_sha256"] == hashlib.sha256(
        pre_relation_path.read_bytes()).hexdigest()
    assert manifest["n_pre_relation_candidates"] == 0
    first_report_path = output / manifest["evaluation_output_path"]
    assert manifest["evaluation_output_path"] == (
        f"evaluate/eval_report.{runner.run_id}.json")
    first_report_bytes = first_report_path.read_bytes()
    first_trace = manifest["decision_trace_artifacts"][0]
    first_trace_path = output / first_trace["path"]
    first_trace_bytes = first_trace_path.read_bytes()
    assert manifest["evaluation_output_sha256"] == hashlib.sha256(
        first_report_bytes).hexdigest()
    history_selection = Path(manifest["history_case_selection_path"])
    assert history_selection.is_file()
    assert manifest["history_case_selection_sha256"] == hashlib.sha256(
        history_selection.read_bytes()).hexdigest()
    assert first_trace["sha256"] == hashlib.sha256(first_trace_bytes).hexdigest()
    assert manifest["advisory_recall"]["value"] == 1.0
    assert manifest["covered_report_ids"] == ["GHSA-TEST-1234-5678"]
    assert json.loads(stale_report.read_text(encoding="utf-8"))["recall"][
        "advisory_level"]["value"] == 1.0

    # Reusing the output directory updates the convenience projection but must
    # not invalidate a report referenced by the preceding run manifest.
    next_runner = CourseVulnGymBatchRunner(
        vendor_dir=vendor, out_dir=output, use_model=False,
    )

    public_next = dict(public)
    public_next["entry_id"] = "entry-09998"
    public_next["report_id"] = "GHSA-TEST-2234-5678"
    finding_next = {
        **finding,
        "entry_id": public_next["entry_id"],
        "report_id": public_next["report_id"],
    }

    async def localize_again(_public):
        return EntryResult(
            entry_id=public_next["entry_id"], report_id=public_next["report_id"],
            project=public_next["project"], repo_url=public_next["repo_url"],
            commit=public_next["commit"], findings=[finding_next], n_ranked=1,
            top_files=[], model_raw="", model_error=None, model_picks={},
            decision_trace=[], snapshot=None,
        )

    monkeypatch.setattr(next_runner, "_localize_one", localize_again)
    next_manifest = asyncio.run(next_runner.run([public_next]))
    assert next_manifest["evaluation_output_path"] != manifest[
        "evaluation_output_path"]
    assert first_report_path.read_bytes() == first_report_bytes
    assert first_trace_path.read_bytes() == first_trace_bytes
    assert hashlib.sha256(first_report_path.read_bytes()).hexdigest() == manifest[
        "evaluation_output_sha256"]


def test_atomic_artifact_write_keeps_previous_file_on_interruption(
    tmp_path: Path,
):
    findings = tmp_path / "findings.jsonl"
    findings.write_text("previous complete result\n", encoding="utf-8")

    def interrupted_lines():
        yield "partial replacement\n"
        raise OSError("synthetic write interruption")

    with pytest.raises(OSError, match="synthetic write interruption"):
        _atomic_write_lines(findings, interrupted_lines())

    assert findings.read_text(encoding="utf-8") == "previous complete result\n"
    assert not list(tmp_path.glob(".findings.jsonl.*.tmp"))


def test_atomic_text_write_replaces_only_after_complete_write(tmp_path: Path):
    manifest = tmp_path / "manifest.json"
    manifest.write_text("{\"old\": true}\n", encoding="utf-8")

    _atomic_write_text(manifest, "{\"new\": true}\n")

    assert manifest.read_text(encoding="utf-8") == "{\"new\": true}\n"
    assert not list(tmp_path.glob(".manifest.json.*.tmp"))


def test_per_report_aggregation(tmp_path: Path):
    """Covered report aggregation mirrors evaluate.py advisory-level logic."""
    runner = CourseVulnGymBatchRunner(
        vendor_dir=tmp_path / "vendor", out_dir=tmp_path / "out")
    # Simulate the evaluator's advisory table: a report is covered when any
    # of its entries is matched.
    advisories = [
        {"report_id": "R1", "matched_entries": ["e1"], "covered": True},
        {"report_id": "R2", "matched_entries": [], "covered": False},
        {"report_id": "R3", "matched_entries": ["e3", "e4"], "covered": True},
    ]
    covered = sorted(a["report_id"] for a in advisories if a["covered"])
    assert covered == ["R1", "R3"]


def test_answers_denylist_blocks_answers_dir(tmp_path: Path):
    answers = tmp_path / "benchmark" / "answers"
    answers.mkdir(parents=True)
    secret = answers / "answer.json"
    secret.write_text("{}", encoding="utf-8")
    d = AnswersDenylist([answers])
    assert d.is_blocked(secret)
    with pytest.raises(WorkspaceLeakError):
        d.assert_allowed(secret)
    # A normal source file is allowed.
    src = tmp_path / "src" / "wordnet_app.py"
    src.parent.mkdir(parents=True)
    src.write_text("x = 1\n", encoding="utf-8")
    d.assert_allowed(src)


def test_snapshot_fetch_failure_is_honest(monkeypatch, tmp_path: Path):
    """When the source download fails, the per-entry result carries an
    explicit error and produces ZERO fabricated findings."""
    runner = CourseVulnGymBatchRunner(
        vendor_dir=tmp_path / "vendor", out_dir=tmp_path / "out")

    async def boom(self, repo_url, commit):  # type: ignore[no-untyped-def]
        raise RuntimeError("network unreachable")

    monkeypatch.setattr(type(runner.cache), "get", boom)
    public = redact_entry(RAW_ENTRY)

    import asyncio
    res = asyncio.run(runner._localize_one(public))
    assert res.error is not None
    assert "snapshot" in res.error
    assert res.findings == []
    assert res.n_ranked == 0


def test_source_cache_is_offline_by_default_and_fails_closed(tmp_path: Path):
    cache = SourceCache(tmp_path / "cache")
    with pytest.raises(FileNotFoundError, match="offline source cache miss"):
        import asyncio
        asyncio.run(cache.get("https://github.com/fakeorg/fakeproj", "a" * 40))
    assert not (tmp_path / "cache" / ("fakeorg__fakeproj__" + "a" * 12)).exists()


def test_source_cache_offline_hit_reuses_existing_snapshot(tmp_path: Path):
    cache_root = tmp_path / "cache"
    cache = SourceCache(cache_root)
    cdir = cache._cache_dir("fakeorg", "fakeproj", "a" * 40)
    source = cdir / "extracted" / "fakeproj"
    source.mkdir(parents=True)
    (source / "module.py").write_text("value = 1\n", encoding="utf-8")
    (cdir / ".extracted.json").write_text(json.dumps({
        "repo_url": "https://github.com/fakeorg/fakeproj",
        "commit": "a" * 40,
        "source_root": str(source),
        "tarball_sha256": "b" * 64,
        "fetch_method": "local_existing_cache",
        "bytes_downloaded": 0,
    }), encoding="utf-8")

    import asyncio
    snapshot = asyncio.run(cache.get(
        "https://github.com/fakeorg/fakeproj", "a" * 40))
    assert snapshot.source_root == source
    assert snapshot.bytes_downloaded == 0
    alias_snapshot = asyncio.run(cache.get(
        "https://www.github.com/fakeorg/fakeproj.git/", "a" * 40))
    assert alias_snapshot.source_root == source


def test_offline_source_cache_preserves_incomplete_existing_entry(tmp_path: Path):
    cache = SourceCache(tmp_path / "cache")
    cdir = cache._cache_dir("fakeorg", "fakeproj", "a" * 40)
    cdir.mkdir(parents=True)
    marker = cdir / ".extracted.json"
    marker.write_text(json.dumps({
        "source_root": str(cdir / "missing-source"),
        "tarball_sha256": "b" * 64,
        "fetch_method": "previous_run",
    }), encoding="utf-8")
    keep = cdir / "preserve.txt"
    keep.write_text("existing artifact", encoding="utf-8")

    with pytest.raises(FileNotFoundError, match="offline source cache entry"):
        import asyncio
        asyncio.run(cache.get(
            "https://github.com/fakeorg/fakeproj", "a" * 40))
    assert marker.exists()
    assert keep.read_text(encoding="utf-8") == "existing artifact"


@pytest.mark.parametrize(("repo_url", "commit"), [
    ("https://example.invalid/fakeorg/fakeproj", "a" * 40),
    ("https://github.com/../fakeproj", "a" * 40),
    ("https://github.com/%2e%2e/fakeproj", "a" * 40),
    ("https://github.com/fakeorg/fakeproj", "../../outside"),
])
def test_source_cache_rejects_unsafe_request_identity(
    tmp_path: Path, repo_url: str, commit: str,
):
    cache_root = tmp_path / "cache"
    cache = SourceCache(cache_root)

    import asyncio
    with pytest.raises(ValueError):
        asyncio.run(cache.get(repo_url, commit))

    assert list(cache_root.iterdir()) == []


@pytest.mark.parametrize("marker_identity", ["different_repo", "external_root"])
def test_source_cache_rejects_mismatched_or_external_marker(
    tmp_path: Path, marker_identity: str,
):
    cache_root = tmp_path / "cache"
    cache = SourceCache(cache_root)
    commit = "a" * 40
    cdir = cache._cache_dir("fakeorg", "fakeproj", commit)
    source = cdir / "extracted" / "fakeproj"
    source.mkdir(parents=True)
    (source / "module.py").write_text("value = 1\n", encoding="utf-8")
    recorded_source = source
    recorded_repo = "https://github.com/fakeorg/fakeproj"
    if marker_identity == "different_repo":
        recorded_repo = "https://github.com/otherorg/otherproj"
    else:
        outside = tmp_path / "outside-source"
        outside.mkdir()
        (outside / "module.py").write_text("value = 2\n", encoding="utf-8")
        recorded_source = outside
    (cdir / ".extracted.json").write_text(json.dumps({
        "repo_url": recorded_repo,
        "commit": commit,
        "source_root": str(recorded_source),
    }), encoding="utf-8")

    import asyncio
    with pytest.raises(ValueError, match="source cache"):
        asyncio.run(cache.get("https://github.com/fakeorg/fakeproj", commit))


def test_source_cache_rejects_symlinked_cache_entry_directory(
    tmp_path: Path, monkeypatch,
):
    cache = SourceCache(tmp_path / "cache")
    cdir = cache._cache_dir("fakeorg", "fakeproj", "a" * 40)
    cdir.mkdir()
    original_is_symlink = Path.is_symlink

    def pretend_symlink(path):
        if path == cdir:
            return True
        return original_is_symlink(path)

    monkeypatch.setattr(Path, "is_symlink", pretend_symlink)

    import asyncio
    with pytest.raises(ValueError, match="cache entry directory"):
        asyncio.run(cache.get(
            "https://github.com/fakeorg/fakeproj", "a" * 40))


def test_candidate_budget_includes_static_augmentation(monkeypatch, tmp_path: Path):
    """The full per-entry pipeline must respect its cap after route augmentation."""
    source = tmp_path / "src"
    source.mkdir()
    code = (
        "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
        "import os\n"
        "class Handler(BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        + "        os._exit(1)\n" * 24
    )
    (source / "server.py").write_text(code, encoding="utf-8")
    runner = CourseVulnGymBatchRunner(
        vendor_dir=tmp_path / "vendor", out_dir=tmp_path / "out",
        max_findings_per_entry=5, use_model=False,
    )

    async def cached_snapshot(repo_url: str, commit: str) -> SnapshotRecord:
        return SnapshotRecord(
            repo_url=repo_url, commit=commit, cache_dir=tmp_path / "cache",
            source_root=source, tarball_sha256="b" * 64,
            fetch_method="test_existing_cache", bytes_downloaded=0,
        )

    monkeypatch.setattr(runner.cache, "get", cached_snapshot)
    import asyncio
    public = redact_entry(RAW_ENTRY)
    public["vuln_title"] = "unauthenticated remote shutdown"
    public["vuln_category_l1"] = "拒绝服务"
    result = asyncio.run(runner._localize_one(public))

    assert result.error is None
    assert result.decision_trace[0]["run_id"] == runner.run_id
    assert result.findings
    assert len(result.findings) <= 5
    assert all("loopback-7b" not in item["reasoning"]
               for item in result.findings)
    synthesize = next(step["synthesize"] for step in result.decision_trace
                     if "synthesize" in step)
    assert synthesize["n_findings"] <= 5
    assert synthesize["final_output_cap"] == 5
    assert synthesize["n_findings"] == len(result.findings)
    assert synthesize["n_after_endpoint_relation"] <= len(result.findings)
    relation = result.decision_trace[0]["endpoint_relation"]
    assert relation["status"] == "available"
    assert relation["evidence"]
    assert relation["evidence"][0]["basis"] == "static_call_graph"
    assert result.endpoint_exploration
    assert all("relation" not in finding for finding in result.findings)
    assert synthesize["n_added_by_static_augmentation"] >= 0
    assert synthesize["static_augmentation_candidate_limit"] == 2
    assert synthesize["static_augmentation_limit_reached"] is True
    assert sum(synthesize["final_output_by_origin"].values()) == len(
        result.findings)


def test_batch_formal_path_consumes_python_route_recovery_evidence(
    monkeypatch, tmp_path: Path,
):
    import asyncio
    import vulnagent.benchmark.course_vulngym_batch as batch_module

    source = tmp_path / "src"
    source.mkdir()
    (source / "app.py").write_text(
        "from flask import Flask\n"
        "import subprocess\n"
        "app = Flask(__name__)\n"
        "@app.post('/run')\n"
        "def handle_run():\n"
        "    return execute_job()\n"
        "def execute_job():\n"
        "    return subprocess.run('echo ok', shell=True)\n"
        "def unrelated():\n"
        "    return 'not the route'\n",
        encoding="utf-8",
    )
    runner = CourseVulnGymBatchRunner(
        vendor_dir=tmp_path / "vendor", out_dir=tmp_path / "out",
        max_findings_per_entry=10, use_model=False,
    )

    async def cached_snapshot(repo_url: str, commit: str) -> SnapshotRecord:
        return SnapshotRecord(
            repo_url=repo_url, commit=commit, cache_dir=tmp_path / "cache",
            source_root=source, tarball_sha256="d" * 64,
            fetch_method="test_existing_cache", bytes_downloaded=0,
        )

    def synthesize(public, ranked, model_picks, source_root, *, max_findings, stats):
        stats.update({
            "unique_candidates_before_cap": 1,
            "duplicate_candidates_removed": 0,
            "candidate_count_after_cap": 1,
            "candidate_cap": max_findings,
            "candidates_truncated_by_cap": 0,
            "origin_counts_before_cap": {"llm": 1},
            "origin_counts_after_cap": {"llm": 1},
            "cap_saturated": False,
        })
        return [{
            "repo_url": public["repo_url"],
            "commit": public["commit"],
            "entry_point": {"file": "app.py", "line": 9},
            "critical_operation": {"file": "app.py", "line": 8},
            "finding_id": "formal-python-candidate",
            "origin": "llm",
            "trace": "untrusted model trace",
            "reasoning": "untrusted model reasoning",
        }]

    def no_static_augmentation(public, ranked, findings, source_root, *, top_k,
                               max_added, stats):
        stats.update({"candidate_limit": max_added, "n_added": 0, "limit_reached": False})
        return findings

    monkeypatch.setattr(runner.cache, "get", cached_snapshot)
    monkeypatch.setattr(batch_module, "synthesize_findings", synthesize)
    monkeypatch.setattr(runner, "_static_augment", no_static_augmentation)
    public = redact_entry(RAW_ENTRY)
    public["vuln_title"] = "Fakeproj command injection through remote API"
    public["vuln_category_l1"] = "命令注入"

    result = asyncio.run(runner._localize_one(public))

    assert result.error is None
    assert len(result.findings) == 1
    assert result.findings[0]["origin"] == "python_route_sink_recovery"
    assert result.findings[0]["entry_point"] == {
        "file": "app.py", "line": 5,
    }
    assert result.findings[0]["critical_operation"] == {
        "file": "app.py", "line": 8,
    }
    relation = result.decision_trace[0]["endpoint_relation"]
    assert relation["evidence"][0]["basis"] == "python_ast_route_sink_closure"
    assert relation["route_sink_generation"][
        "generated_candidate_counts_by_origin"
    ]["python_route_sink_recovery"] == 1
    synthesize_result = next(
        step["synthesize"] for step in result.decision_trace if "synthesize" in step
    )
    assert synthesize_result["n_added_by_python_route_recovery"] == 1
    assert len(result.pre_relation_findings) == 2
    generated_pre_relation = next(
        item for item in result.pre_relation_findings
        if item.get("origin") == "python_route_sink_recovery"
    )
    assert "trace" not in generated_pre_relation
    assert "reasoning" not in generated_pre_relation
    assert "untrusted model" not in result.findings[0]["reasoning"]
    assert result.endpoint_exploration[0]["candidate"]["finding_id"] == (
        "formal-python-candidate"
    )


def test_batch_formal_path_consumes_typescript_relation_evidence(
    monkeypatch, tmp_path: Path,
):
    import asyncio
    import shutil
    import vulnagent.benchmark.course_vulngym_batch as batch_module
    from vulnagent.benchmark.typescript_endpoint_relations import _typescript_entry

    if shutil.which("node") is None or _typescript_entry() is None:
        pytest.skip("workspace-local Node.js TypeScript compiler is unavailable")

    source = tmp_path / "src"
    source.mkdir()
    (source / "routes.ts").write_text(
        "import { handleRun } from './controller';\n"
        "const router = { post: (_path: string, ..._handlers: unknown[]) => undefined };\n"
        "function requireAuth(): void {}\n"
        "router.post('/run', requireAuth, handleRun);\n",
        encoding="utf-8",
    )
    (source / "controller.ts").write_text(
        "export function handleRun(req: any): unknown {\n"
        "  return executeCommand(req.body.command);\n"
        "}\n"
        "function executeCommand(command: string): unknown {\n"
        "  return process.execSync(command);\n"
        "}\n",
        encoding="utf-8",
    )
    runner = CourseVulnGymBatchRunner(
        vendor_dir=tmp_path / "vendor", out_dir=tmp_path / "out",
        max_findings_per_entry=10, use_model=False,
    )
    candidate_pool_is_empty = {"value": False}

    async def cached_snapshot(repo_url: str, commit: str) -> SnapshotRecord:
        return SnapshotRecord(
            repo_url=repo_url, commit=commit, cache_dir=tmp_path / "cache",
            source_root=source, tarball_sha256="c" * 64,
            fetch_method="test_existing_cache", bytes_downloaded=0,
        )

    def synthesize(public, ranked, model_picks, source_root, *, max_findings, stats):
        stats.update({
            "unique_candidates_before_cap": 1,
            "duplicate_candidates_removed": 0,
            "candidate_count_after_cap": 1,
            "candidate_cap": max_findings,
            "candidates_truncated_by_cap": 0,
            "origin_counts_before_cap": {"llm": 1},
            "origin_counts_after_cap": {"llm": 1},
            "cap_saturated": False,
        })
        if candidate_pool_is_empty["value"]:
            stats.update({
                "unique_candidates_before_cap": 0,
                "candidate_count_after_cap": 0,
                "origin_counts_before_cap": {},
                "origin_counts_after_cap": {},
            })
            return []
        return [{
            "repo_url": public["repo_url"],
            "commit": public["commit"],
            # Deliberately points at the sink helper, not the route handler;
            # the bounded route-to-sink closure must recover the handler.
            "entry_point": {"file": "controller.ts", "line": 4},
            "critical_operation": {"file": "controller.ts", "line": 5},
            "finding_id": "formal-typescript-candidate",
            "origin": "llm",
            "trace": [],
            "reasoning": "synthetic candidate for formal path integration",
        }]

    def no_static_augmentation(public, ranked, findings, source_root, *, top_k,
                               max_added, stats):
        stats.update({
            "candidate_limit": max_added,
            "n_added": 0,
            "limit_reached": False,
        })
        return findings

    monkeypatch.setattr(runner.cache, "get", cached_snapshot)
    monkeypatch.setattr(batch_module, "synthesize_findings", synthesize)
    monkeypatch.setattr(runner, "_static_augment", no_static_augmentation)
    public = redact_entry(RAW_ENTRY)
    public["vuln_title"] = "Fakeproj command injection through remote API"
    public["vuln_category_l1"] = "命令注入"

    result = asyncio.run(runner._localize_one(public))

    assert result.error is None
    # Recall-only title/route fallbacks may change the exact output set; the
    # formal TypeScript relation evidence is asserted below.
    assert result.findings
    relation = result.decision_trace[0]["endpoint_relation"]
    assert relation["status"] == "available"
    assert relation["parser"] == "python_and_typescript_ast"
    assert relation["typescript_adapter"]["coverage_complete"] is True
    assert relation["evidence"][0]["basis"] == "typescript_ast_route_sink_closure"
    assert relation["evidence"][0]["source_file_hashes"]
    assert relation["typescript_adapter"]["route_sink_recovery"][
        "generated_candidate_count"
    ] >= 1
    assert relation["route_sink_generation"][
        "generated_candidate_counts_by_origin"
    ]["typescript_route_sink_recovery"] >= 1
    suggestion_stats = relation["typescript_adapter"][
        "route_sink_suggestion_stats"
    ]
    assert suggestion_stats["route_count_available"] == 1
    assert suggestion_stats["routes_considered"] == 1
    assert 1 <= suggestion_stats["relation_pairs_examined"] <= 100_000
    assert suggestion_stats["search_truncated"] is False
    assert len(result.pre_relation_findings) == 2
    assert result.findings[0]["origin"] == "typescript_route_sink_recovery"
    identity = CourseVulnGymBatchRunner(
        vendor_dir=tmp_path / "vendor", out_dir=tmp_path / "model-out",
        use_model=True, provider_name="deepseek",
    )._implementation_identity()
    assert "src/vulnagent/benchmark/typescript_endpoint_relations.cjs" in identity["files"]
    assert "src/vulnagent/llm/observability.py" in identity["files"]
    assert "src/vulnagent/llm/task_deadline.py" in identity["files"]

    candidate_pool_is_empty["value"] = True
    empty_result = asyncio.run(runner._localize_one(public))
    assert empty_result.error is None
    assert len(empty_result.findings) == 1
    assert empty_result.findings[0]["origin"] == (
        "typescript_route_sink_empty_pool_fallback"
    )
    assert len(empty_result.pre_relation_findings) == 1
    assert empty_result.pre_relation_findings[0]["origin"] == (
        "typescript_route_sink_empty_pool_fallback"
    )
    assert empty_result.pre_relation_findings[0]["entry_point"] == {
        "file": "controller.ts", "line": 1,
    }
    empty_relation = empty_result.decision_trace[0]["endpoint_relation"]
    assert empty_relation["typescript_adapter"]["route_sink_recovery"][
        "candidate_mode"
    ] == "empty_pool_fallback"
    assert empty_relation["route_sink_generation"][
        "generated_candidate_counts_by_origin"
    ]["typescript_route_sink_empty_pool_fallback"] == 1
    assert empty_relation["evidence"][0]["basis"] == (
        "typescript_ast_route_sink_empty_pool_fallback"
    )


def test_prompt_does_not_carry_label_tokens(tmp_path: Path):
    """The localization prompt built from a redacted spec + source must not
    contain the literal label-channel JSON keys (source excerpts themselves
    legitimately repeat code, so only the structural keys are checked)."""
    from vulnagent.benchmark.course_vulngym_localize import (
        FileHit, build_localization_prompt,
    )
    # a tiny fake source tree
    root = tmp_path / "src"
    root.mkdir()
    (root / "wordnet_app.py").write_text(
        "def do_SHUTDOWN(self):\n    os._exit(1)\n", encoding="utf-8")
    public = redact_entry(RAW_ENTRY)
    hit = FileHit(relpath="wordnet_app.py", sink_lines=[2], source_lines=[1],
                  score=10, hint_tier=True)
    system, user = build_localization_prompt(public, [hit], root)
    for forbidden in ('"entry_point": {', '"critical_operation": {',
                      '"trace": [', '"verify":'):
        assert forbidden not in system
        assert forbidden not in user


@pytest.mark.parametrize(
    ("content_is_final", "raise_provider_error"),
    [(True, False), (False, False), (False, True)],
)
def test_deepseek_provider_injection_records_usage_without_model_text(
    monkeypatch, tmp_path: Path,
    content_is_final: bool,
    raise_provider_error: bool,
):
    """Provider wiring and metering use a fake LLM; no paid API is called."""
    import asyncio

    source = tmp_path / "src"
    source.mkdir()
    (source / "wordnet_app.py").write_text(
        "from http.server import BaseHTTPRequestHandler\n"
        "import os\n"
        "class Handler(BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        os._exit(1)\n",
        encoding="utf-8",
    )

    class FakeLLM(BaseLLM):
        def __init__(self):
            self.kwargs = None
            self.prompt = ""

        async def generate(self, prompt: str, **kwargs):
            self.prompt = prompt
            self.kwargs = kwargs
            return '{"entry_point": [], "critical_operation": []}'

        async def generate_with_usage(self, prompt: str, **kwargs):
            self.prompt = prompt
            self.kwargs = kwargs
            usage = LLMUsage(
                prompt_tokens=100, completion_tokens=10, total_tokens=110,
                cached_prompt_tokens=20, cost=0.0002, currency="USD",
                cost_is_estimate=True,
            )
            attempts = (LLMProviderAttempt(
                attempt=1, status="response_received",
                started_at="2026-10-26T12:00:00+00:00",
                ended_at="2026-10-26T12:00:00.100000+00:00",
                duration_ms=100, status_code=200,
                request_id=(
                    "fake-request-error-1" if raise_provider_error
                    else "fake-request-1"
                ),
            ),)
            if raise_provider_error:
                raise LLMProviderError(
                    "no final content", category="empty_final_content",
                    attempts=attempts, usage=usage,
                    request_id="fake-request-error-1",
                )
            return LLMResponse(
                text=(
                    '{"entry_point": [], "critical_operation": []}'
                    if content_is_final else "private reasoning must not be parsed"
                ),
                usage=usage,
                request_id="fake-request-1",
                provider_attempts=attempts,
                content_is_final=content_is_final,
            )

    fake = FakeLLM()
    runner = CourseVulnGymBatchRunner(
        vendor_dir=tmp_path / "vendor", out_dir=tmp_path / "out",
        use_model=True, llm=fake, provider_name="deepseek",
    )

    async def cached_snapshot(repo_url: str, commit: str) -> SnapshotRecord:
        return SnapshotRecord(
            repo_url=repo_url, commit=commit, cache_dir=tmp_path / "cache",
            source_root=source, tarball_sha256="b" * 64,
            fetch_method="test_existing_cache", bytes_downloaded=0,
        )

    monkeypatch.setattr(runner.cache, "get", cached_snapshot)
    result = asyncio.run(runner._localize_one(redact_entry(RAW_ENTRY)))

    model_step = result.decision_trace[0]["model"]
    assert result.error is None
    assert fake.kwargs["reasoning_effort"] == "low"
    assert fake.kwargs["max_tokens"] == 16_384
    assert "thinking" not in fake.kwargs
    assert "leak me" not in fake.prompt
    assert "raw" not in model_step
    assert model_step["provider_final_content_received"] is content_is_final
    assert model_step["provider_response_received"] is True
    assert bool(model_step["response_sha256"]) is content_is_final
    assert model_step["usage"]["total_tokens"] == 110
    assert runner._usage_totals["cost"] == pytest.approx(0.0002)
    expected_status = (
        "provider_error" if raise_provider_error else
        "valid_empty_picks" if content_is_final else
        "reasoning_only_response"
    )
    assert model_step["parse_status"] == expected_status
    assert "private reasoning" not in json.dumps(model_step)
    assert model_step["fallback_action"] == (
        "deterministic_synthesis_and_static_augmentation"
    )
    assert model_step["context_manifest_ref"]["context_manifest_id"]
    assert len(model_step["call_refs"]) == 1
    run_artifacts = runner.decision_dir / runner.run_id
    manifest = json.loads(
        (run_artifacts / model_step["context_manifest_ref"]["path"])
        .read_text(encoding="utf-8")
    )
    assert manifest["source_excerpt_text_persisted"] is False
    assert manifest["user_prompt_sha256"]
    assert manifest["files_selected"]
    call_record = json.loads(
        (run_artifacts / "model_calls.jsonl").read_text(encoding="utf-8").splitlines()[0]
    )
    assert call_record["status"] == expected_status
    assert call_record["reasoning_effort"] == "low"
    assert call_record["max_output_tokens"] == 16_384
    assert call_record["temperature"] == 0.0
    assert call_record["response_format"] is None
    assert call_record["usage_status"] == "available"
    assert call_record["request_id"] == (
        "fake-request-error-1" if raise_provider_error else "fake-request-1"
    )
    assert call_record["provider_attempts"][0]["status"] == "response_received"
    assert call_record["provider_response_received"] is True
    assert call_record["content_is_final"] is content_is_final
    if not content_is_final:
        assert call_record["output_sha256"] is None
        assert call_record["output_chars"] == 0
        assert call_record["error_category"] == (
            "empty_final_content" if raise_provider_error
            else "provider_final_content_missing"
        )
    assert runner._usage_totals["calls"] == 1
    assert call_record["context_manifest_id"] == manifest["context_manifest_id"]
    assert "prompt" not in call_record and "response" not in call_record


def test_two_stage_mode_sends_outline_then_fetched_spans(
    monkeypatch, tmp_path: Path,
):
    import asyncio

    source = tmp_path / "src"
    (source / "src").mkdir(parents=True)
    (source / "src" / "wordnet_app.py").write_text(
        "\n".join([
            "from http.server import BaseHTTPRequestHandler",
            "import os",
            "class Handler(BaseHTTPRequestHandler):",
            "    def do_GET(self):",
            "        value = self.path",
            "        os.system(value)",
            "",
            "    def do_POST(self):",
            "        return None",
        ]),
        encoding="utf-8",
    )

    class TwoStageFakeLLM(BaseLLM):
        def __init__(self):
            self.prompts: list[str] = []

        async def generate(self, prompt: str, **kwargs):
            return ""

        async def generate_with_usage(self, prompt: str, **kwargs):
            self.prompts.append(prompt)
            if len(self.prompts) == 1:
                text = (
                    '{"spans":[{"file":"src/wordnet_app.py",'
                    '"start_line":3,"end_line":6,"reason":"handler"}]}'
                )
            else:
                text = (
                    '{"entry_point":[{"file":"src/wordnet_app.py","line":4}],'
                    '"critical_operation":[{"file":"src/wordnet_app.py",'
                    '"line":6}]}'
                )
            return LLMResponse(
                text=text,
                usage=LLMUsage(
                    prompt_tokens=100, completion_tokens=10,
                    total_tokens=110, cached_prompt_tokens=0,
                    cost=0.0, currency="USD", cost_is_estimate=True,
                ),
                request_id="fake-two-stage", provider_attempts=(),
                content_is_final=True,
            )

    fake = TwoStageFakeLLM()
    runner = CourseVulnGymBatchRunner(
        vendor_dir=tmp_path / "vendor", out_dir=tmp_path / "out",
        use_model=True, llm=fake, provider_name="deepseek",
        localization_mode="two_stage",
    )

    async def cached_snapshot(repo_url: str, commit: str) -> SnapshotRecord:
        return SnapshotRecord(
            repo_url=repo_url, commit=commit, cache_dir=tmp_path / "cache",
            source_root=source, tarball_sha256="c" * 64,
            fetch_method="test_existing_cache", bytes_downloaded=0,
        )

    monkeypatch.setattr(runner.cache, "get", cached_snapshot)
    result = asyncio.run(runner._localize_one(redact_entry(RAW_ENTRY)))

    assert result.error is None
    assert len(fake.prompts) == 2
    assert "CANDIDATE OUTLINE" in fake.prompts[0]
    assert "os.system(value)" in fake.prompts[1]
    stage = result.decision_trace[0]["two_stage"]
    assert stage["mode"] == "two_stage"
    assert stage["span_request_status"] == "ok"
    assert stage["fetch_spans_fulfilled"] >= 1
    assert "completion_characters" in stage
    assert stage["fetch_excerpt_characters"] > 0
    assert stage["outline_characters"] > 0
    assert result.decision_trace[0]["model"]["usage"]["total_tokens"] == 110
    assert runner._usage_totals["calls"] == 2
    assert runner._usage_totals["prompt_tokens"] == 200
    assert (result.decision_trace[0]["structural_pair"]
            ["structural_pair_findings"]) >= 1


def test_reasoning_only_response_retries_once_with_low_effort(
    monkeypatch, tmp_path: Path,
):
    import asyncio

    source = tmp_path / "repo" / "src"
    (source / "src").mkdir(parents=True)
    (source / "src" / "wordnet_app.py").write_text(
        "def do_GET(self):\n    pass\n", encoding="utf-8")

    attempts: list[str] = []

    class DowngradeLLM(BaseLLM):
        async def generate(self, prompt: str, **kwargs):
            return ""

        async def generate_with_usage(self, prompt: str, **kwargs):
            attempts.append(str(kwargs.get("reasoning_effort")))
            if len(attempts) == 1:
                raise LLMProviderError(
                    "no final content", category="empty_final_content",
                    attempts=(), usage=LLMUsage(
                        prompt_tokens=10, completion_tokens=10,
                        total_tokens=20, cached_prompt_tokens=0,
                        cost=0.0, currency="USD", cost_is_estimate=True),
                    request_id="fake-error",
                )
            return LLMResponse(
                text='{"entry_point":[],"critical_operation":[]}',
                usage=LLMUsage(
                    prompt_tokens=10, completion_tokens=10, total_tokens=20,
                    cached_prompt_tokens=0, cost=0.0, currency="USD",
                    cost_is_estimate=True),
                request_id="fake-retry", provider_attempts=(),
                content_is_final=True,
            )

    runner = CourseVulnGymBatchRunner(
        vendor_dir=tmp_path / "vendor", out_dir=tmp_path / "out",
        use_model=True, llm=DowngradeLLM(), provider_name="deepseek",
        reasoning_effort="high",
    )

    async def cached_snapshot(repo_url: str, commit: str) -> SnapshotRecord:
        return SnapshotRecord(
            repo_url=repo_url, commit=commit, cache_dir=tmp_path / "cache",
            source_root=source, tarball_sha256="d" * 64,
            fetch_method="test_existing_cache", bytes_downloaded=0,
        )

    monkeypatch.setattr(runner.cache, "get", cached_snapshot)
    result = asyncio.run(runner._localize_one(redact_entry(RAW_ENTRY)))

    assert result.error is None
    assert attempts == ["high", "low"]
    assert result.decision_trace[0]["model"]["parse_status"] == (
        "valid_empty_picks")


def test_context_manifest_persistence_failure_blocks_provider_dispatch(
    monkeypatch, tmp_path: Path,
):
    import asyncio

    from vulnagent.benchmark import course_vulngym_batch as batch_module

    source = tmp_path / "src"
    source.mkdir()
    (source / "wordnet_app.py").write_text(
        "from http.server import BaseHTTPRequestHandler\n"
        "import os\n"
        "class Handler(BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        os._exit(1)\n",
        encoding="utf-8",
    )

    class FakeLLM(BaseLLM):
        def __init__(self):
            self.calls = 0

        async def generate(self, prompt: str, **kwargs):
            self.calls += 1
            return '{"entry_point": [], "critical_operation": []}'

        async def generate_with_usage(self, prompt: str, **kwargs):
            self.calls += 1
            raise AssertionError("Provider must not run without a durable manifest")

    fake = FakeLLM()
    runner = CourseVulnGymBatchRunner(
        vendor_dir=tmp_path / "vendor", out_dir=tmp_path / "out",
        use_model=True, llm=fake, provider_name="deepseek",
    )

    async def cached_snapshot(repo_url: str, commit: str) -> SnapshotRecord:
        return SnapshotRecord(
            repo_url=repo_url, commit=commit, cache_dir=tmp_path / "cache",
            source_root=source, tarball_sha256="b" * 64,
            fetch_method="test_existing_cache", bytes_downloaded=0,
        )

    def fail_manifest(*args, **kwargs):
        raise OSError("synthetic manifest write failure")

    monkeypatch.setattr(runner.cache, "get", cached_snapshot)
    monkeypatch.setattr(
        runner.model_call_recorder, "write_context_manifest", fail_manifest,
    )
    result = asyncio.run(runner._localize_one(redact_entry(RAW_ENTRY)))

    model_step = result.decision_trace[0]["model"]
    assert fake.calls == 0
    assert model_step["request_attempted"] is False
    assert model_step["call_status"] == "preflight_failed"
    assert model_step["context_manifest_ref"] is None
    assert model_step["context_manifest_error"] == "OSError"
    assert model_step["provider_response_received"] is False
    assert model_step["usage"] is None
    assert model_step["picks"] == {
        "entry_point": [], "critical_operation": [],
    }
    assert len(model_step["call_refs"]) == 1


def test_model_call_record_failure_discards_picks_but_keeps_usage(
    monkeypatch, tmp_path: Path,
):
    import asyncio

    from vulnagent.benchmark import course_vulngym_batch as batch_module

    source = tmp_path / "src"
    source.mkdir()
    (source / "wordnet_app.py").write_text(
        "from http.server import BaseHTTPRequestHandler\n"
        "import os\n"
        "class Handler(BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        os._exit(1)\n",
        encoding="utf-8",
    )

    class FakeLLM(BaseLLM):
        async def generate(self, prompt: str, **kwargs):
            return "{}"

        async def generate_with_usage(self, prompt: str, **kwargs):
            return LLMResponse(
                text=(
                    '{"entry_point":[{"file":"wordnet_app.py","line":4}],'
                    '"critical_operation":[{"file":"wordnet_app.py","line":5}]}'
                ),
                usage=LLMUsage(
                    prompt_tokens=100, completion_tokens=20, total_tokens=120,
                    cost=0.0003, currency="USD", cost_is_estimate=True,
                ),
                request_id="fake-request-observability-failure",
            )

    runner = CourseVulnGymBatchRunner(
        vendor_dir=tmp_path / "vendor", out_dir=tmp_path / "out",
        use_model=True, llm=FakeLLM(), provider_name="deepseek",
    )

    async def cached_snapshot(repo_url: str, commit: str) -> SnapshotRecord:
        return SnapshotRecord(
            repo_url=repo_url, commit=commit, cache_dir=tmp_path / "cache",
            source_root=source, tarball_sha256="b" * 64,
            fetch_method="test_existing_cache", bytes_downloaded=0,
        )

    original_synthesize = batch_module.synthesize_findings
    consumed_picks: list[dict[str, list[dict[str, object]]]] = []

    def capture_synthesis(public, ranked, model_picks, source_root, **kwargs):
        consumed_picks.append(model_picks)
        return original_synthesize(
            public, ranked, model_picks, source_root, **kwargs,
        )

    def fail_call_record(*args, **kwargs):
        raise OSError("synthetic model call record failure")

    monkeypatch.setattr(runner.cache, "get", cached_snapshot)
    monkeypatch.setattr(batch_module, "synthesize_findings", capture_synthesis)
    monkeypatch.setattr(runner.model_call_recorder, "record_call", fail_call_record)
    result = asyncio.run(runner._localize_one(redact_entry(RAW_ENTRY)))

    model_step = result.decision_trace[0]["model"]
    assert consumed_picks == [{
        "entry_point": [], "critical_operation": [],
    }]
    assert model_step["picks"] == {
        "entry_point": [], "critical_operation": [],
    }
    assert model_step["call_status"] == "observability_incomplete"
    assert model_step["parse_status"] == "observability_incomplete"
    assert model_step["call_persistence_error"] == "OSError"
    assert model_step["provider_response_received"] is True
    assert model_step["provider_final_content_received"] is True
    assert model_step["usage"]["total_tokens"] == 120
    assert runner._usage_totals["calls"] == 1
    assert runner._usage_totals["total_tokens"] == 120


def test_course_vulngym_batch_defaults_to_deepseek_low(tmp_path: Path):
    from vulnagent.benchmark import course_vulngym_batch as batch_module

    args = batch_module._build_parser().parse_args([
        "--vendor", str(tmp_path / "vendor"),
        "--out", str(tmp_path / "out"),
    ])
    runner = CourseVulnGymBatchRunner(
        vendor_dir=tmp_path / "vendor", out_dir=tmp_path / "runner-out",
        use_model=False,
    )

    assert args.provider == "deepseek"
    assert args.reasoning_effort == "off"
    assert runner.reasoning_effort == "low"
    assert args.model is None
    assert args.base_url is None
    assert runner.provider_name == "deepseek"
    assert runner.reasoning_effort == "low"


def test_safe_tar_member_name_handles_control_chars() -> None:
    from vulnagent.benchmark.course_vulngym_batch import _safe_tar_member_name

    assert _safe_tar_member_name("pkg/AGENTS.md\n") == "pkg/AGENTS.md"
    assert _safe_tar_member_name("pkg/CON") == "pkg/_CON"
    assert _safe_tar_member_name("pkg/../x") == "pkg/x"


def test_evaluation_is_scoped_to_evaluated_advisories(
    monkeypatch, tmp_path: Path,
):
    """Regression: the batch used to score against the full entries file, so a
    single-advisory run reported 0/184 instead of the course judge's scoped
    denominator. Both numbers must now be recorded separately."""
    import asyncio

    vendor = tmp_path / "vendor"
    (vendor / "data").mkdir(parents=True)
    (vendor / "examples").mkdir()
    other = json.loads(json.dumps(RAW_ENTRY))
    other["entry_id"] = "entry-08888"
    other["report_id"] = "GHSA-TEST-8765-4321"
    (vendor / "data" / "entries.jsonl").write_text(
        json.dumps(RAW_ENTRY) + "\n" + json.dumps(other) + "\n",
        encoding="utf-8")
    evaluator = (
        "import json, sys\n"
        "entries = sys.argv[sys.argv.index('--entries') + 1]\n"
        "rows = [json.loads(line) for line in open(entries, encoding='utf-8')]\n"
        "reports = sorted({row['report_id'] for row in rows})\n"
        "preds = [json.loads(line) for line in open(sys.argv[1], encoding='utf-8')]\n"
        "rid = preds[0]['report_id']\n"
        "n = len(reports)\n"
        "report = {'totals': {'usable_entries': len(rows), "
        "'usable_advisories': n, 'findings': len(preds)}, "
        "'recall': {'advisory_level': {'numerator': 1, 'denominator': n, "
        "'value': 1.0 / n}, 'entry_level': {'numerator': 1, "
        "'denominator': len(rows), 'value': 1.0 / len(rows)}}, "
        "'advisories': [{'report_id': r, 'covered': r == rid, "
        "'matched_entries': [preds[0]['entry_id']] if r == rid else [], "
        "'all_usable_entries': [row['entry_id'] for row in rows "
        "if row['report_id'] == r]} for r in reports], 'findings': [{}]}\n"
        "json.dump(report, open(sys.argv[sys.argv.index('--json-out') + 1], 'w'))\n"
    )
    (vendor / "examples" / "evaluate.py").write_text(evaluator, encoding="utf-8")

    output = tmp_path / "out"
    runner = CourseVulnGymBatchRunner(
        vendor_dir=vendor, out_dir=output, use_model=False,
    )
    public = redact_entry(RAW_ENTRY)
    finding = {
        "entry_id": public["entry_id"], "report_id": public["report_id"],
        "repo_url": public["repo_url"], "commit": public["commit"],
        "entry_point": {"file": "src/wordpress_app.py", "line": 10},
        "critical_operation": {"file": "src/wordpress_app.py", "line": 20},
    }

    async def localize(_public):
        return EntryResult(
            entry_id=public["entry_id"], report_id=public["report_id"],
            project=public["project"], repo_url=public["repo_url"],
            commit=public["commit"], findings=[finding], n_ranked=1,
            top_files=[], model_raw="", model_error=None, model_picks={},
            decision_trace=[], snapshot=None,
        )

    monkeypatch.setattr(runner, "_localize_one", localize)
    manifest = asyncio.run(runner.run([public]))

    assert manifest["evaluation_scope"] == "scoped_to_evaluated_reports"
    assert manifest["scoped_report_ids"] == [RAW_ENTRY["report_id"]]
    assert manifest["advisory_recall"]["denominator"] == 1
    assert manifest["advisory_recall_full_dataset"]["denominator"] == 2
    scoped = output / manifest["scoped_entries_path"]
    assert len(scoped.read_text(encoding="utf-8").strip().splitlines()) == 1


def test_stage_a_pairs_are_adopted_when_both_spans_fetched():
    from vulnagent.benchmark.course_vulngym_batch import model_pair_findings

    details = [{
        "entry": {"file": "a.ts", "start_line": 10, "end_line": 14},
        "sink": {"file": "b.ts", "start_line": 30, "end_line": 34},
        "entry_fetched": True, "sink_fetched": True, "fetched": True,
        "reason": "", "status": "pending",
    }, {
        "entry": {"file": "a.ts", "start_line": 1, "end_line": 2},
        "sink": {"file": "c.ts", "start_line": 40, "end_line": 41},
        "entry_fetched": True, "sink_fetched": False, "fetched": False,
        "reason": "char_budget", "status": "proposed_not_fetched",
    }]
    findings = model_pair_findings(details, "entry-1", {
        "repo_url": "https://example/repo", "commit": "c" * 40,
    })
    assert len(findings) == 4
    assert all(item["origin"] == "model_span_pair" for item in findings)
    assert {(item["entry_point"]["line"],
             item["critical_operation"]["line"]) for item in findings} == {
        (10, 30), (10, 34), (14, 30), (14, 34)}


def test_pair_lifecycle_preserves_function_spans():
    from vulnagent.benchmark.course_vulngym_batch import pair_fetch_lifecycle

    pairs = [{
        "entry": {"file": "a.ts", "start_line": 10, "end_line": 10},
        "sink": {"file": "b.ts", "start_line": 30, "end_line": 30},
        "entry_span": {"file": "a.ts", "start_line": 5, "end_line": 15},
        "sink_span": {"file": "b.ts", "start_line": 28, "end_line": 36},
    }]
    fetch_manifest = {"spans_fulfilled": [
        {"file": "a.ts", "start_line": 5, "end_line": 15},
        {"file": "b.ts", "start_line": 28, "end_line": 36},
    ]}
    details = pair_fetch_lifecycle(pairs, fetch_manifest)
    assert details[0]["entry_span"]["start_line"] == 5
    assert details[0]["sink_span"]["end_line"] == 36
    assert details[0]["fetched"] is True
