"""Persistence and duplicate-admission tests for course task reservations."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest

from vulnagent.benchmark.course_task_history import (
    CourseTaskAlreadyConsumed,
    CourseTaskHistory,
)


def test_reservation_persists_and_rejects_second_run(tmp_path):
    database = tmp_path / "history.sqlite3"
    identity = {"task_id": "arvo:44034", "version": "44034"}
    first = CourseTaskHistory(database).reserve(
        dataset="CyberGym", task_key="arvo:44034@44034",
        run_id="run-first", identity=identity,
    )

    assert first["state"] == "consumed_before_execution"
    assert len(first["identity_sha256"]) == 64
    with pytest.raises(CourseTaskAlreadyConsumed, match="arvo:44034"):
        CourseTaskHistory(database).reserve(
            dataset="cybergym", task_key="arvo:44034@44034",
            run_id="run-second", identity=identity,
        )


def test_historical_consumed_seed_is_idempotent_and_blocks_run(tmp_path):
    history = CourseTaskHistory(tmp_path / "history.sqlite3")
    identity = {"task_id": "task-01", "commit": "a" * 40}
    for _ in range(2):
        history.mark_historically_consumed(
            dataset="vulngym", task_key="task-01@nltk",
            run_id="legacy-run", identity=identity,
            source="artifacts/course_exam/01-vulngym/manifest.json",
        )

    with pytest.raises(CourseTaskAlreadyConsumed):
        history.reserve(
            dataset="vulngym", task_key="task-01@nltk",
            run_id="new-run", identity=identity,
        )


def test_concurrent_reservations_allow_only_one_winner(tmp_path):
    database = tmp_path / "history.sqlite3"
    identity = {"project": "demo", "commit": "b" * 40}

    def try_reserve(index: int) -> str:
        try:
            CourseTaskHistory(database).reserve(
                dataset="vulngym", task_key="demo@commit-b",
                run_id=f"run-{index}", identity=identity,
            )
            return "reserved"
        except CourseTaskAlreadyConsumed:
            return "already_consumed"

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(try_reserve, range(8)))

    assert outcomes.count("reserved") == 1
    assert outcomes.count("already_consumed") == 7


def test_invalid_dataset_does_not_create_history_database(tmp_path):
    database = tmp_path / "history.sqlite3"
    with pytest.raises(ValueError, match="dataset key"):
        CourseTaskHistory(database).reserve(
            dataset="../answers", task_key="x", run_id="run-1",
            identity={},
        )
    assert not database.exists()


def test_one_explicit_retest_is_linked_to_original_and_stays_consumed(
    tmp_path,
):
    database = tmp_path / "history.sqlite3"
    history = CourseTaskHistory(database)
    identity = {"repo_url": "https://github.com/nltk/nltk", "commit": "a" * 40}
    original = history.reserve(
        dataset="vulngym", task_key="nltk@commit-a",
        run_id="run-original", identity=identity,
    )

    retest = history.reserve(
        dataset="vulngym", task_key="nltk@commit-a",
        run_id="run-retest", identity=identity,
        retest_authorization="user_authorized_once",
    )
    assert retest["state"] == "retest_consumed_before_execution"
    assert retest["parent_run_id"] == original["run_id"]
    assert retest["identity_sha256"] == original["identity_sha256"]
    assert retest["authorization"] == "user_authorized_once"

    with pytest.raises(CourseTaskAlreadyConsumed, match="already consumed"):
        history.reserve(
            dataset="vulngym", task_key="nltk@commit-a",
            run_id="run-without-auth", identity=identity,
        )
    with pytest.raises(CourseTaskAlreadyConsumed, match="authorized retest"):
        history.reserve(
            dataset="vulngym", task_key="nltk@commit-a",
            run_id="run-retest-second", identity=identity,
            retest_authorization="user_authorized_once",
        )


def test_code_correction_retest_has_separate_one_time_slot_and_parent_chain(
    tmp_path,
):
    history = CourseTaskHistory(tmp_path / "history.sqlite3")
    identity = {"repo_url": "https://github.com/nltk/nltk", "commit": "d" * 40}
    original = history.reserve(
        dataset="vulngym", task_key="nltk@commit-d",
        run_id="run-original", identity=identity,
    )
    earlier_retest = history.reserve(
        dataset="vulngym", task_key="nltk@commit-d",
        run_id="run-integration-retest", identity=identity,
        retest_authorization="user_authorized_once",
    )

    correction = history.reserve(
        dataset="vulngym", task_key="nltk@commit-d",
        run_id="run-code-correction", identity=identity,
        retest_authorization="user_authorized_code_correction_once",
    )

    assert correction["state"] == "retest_consumed_before_execution"
    assert correction["parent_run_id"] == earlier_retest["run_id"]
    assert correction["identity_sha256"] == original["identity_sha256"]
    assert correction["authorization"] == "user_authorized_code_correction_once"
    with pytest.raises(CourseTaskAlreadyConsumed, match="authorized retest slot"):
        history.reserve(
            dataset="vulngym", task_key="nltk@commit-d",
            run_id="run-code-correction-second", identity=identity,
            retest_authorization="user_authorized_code_correction_once",
        )


def test_code_correction_retest_slot_is_limited_to_vulngym(tmp_path):
    with pytest.raises(ValueError, match="limited to VulnGym"):
        CourseTaskHistory(tmp_path / "history.sqlite3").reserve(
            dataset="cybergym", task_key="arvo@44034",
            run_id="run-code-correction", identity={"commit": "e" * 40},
            retest_authorization="user_authorized_code_correction_once",
        )


def test_provider_telemetry_retest_slot_is_limited_to_vulngym(tmp_path):
    with pytest.raises(ValueError, match="limited to VulnGym"):
        CourseTaskHistory(tmp_path / "history.sqlite3").reserve(
            dataset="cybergym", task_key="arvo@44034",
            run_id="run-provider-telemetry", identity={"commit": "e" * 40},
            retest_authorization="user_authorized_provider_telemetry_once",
        )


def test_context_manifest_retest_slot_is_limited_to_vulngym(tmp_path):
    with pytest.raises(ValueError, match="limited to VulnGym"):
        CourseTaskHistory(tmp_path / "history.sqlite3").reserve(
            dataset="cybergym", task_key="arvo@44034",
            run_id="run-context-manifest", identity={"commit": "e" * 40},
            retest_authorization="user_authorized_context_manifest_once",
        )


def test_output_budget_retest_slot_is_limited_to_vulngym(tmp_path):
    with pytest.raises(ValueError, match="limited to VulnGym"):
        CourseTaskHistory(tmp_path / "history.sqlite3").reserve(
            dataset="cybergym", task_key="arvo@44034",
            run_id="run-output-budget", identity={"commit": "e" * 40},
            retest_authorization="user_authorized_output_budget_once",
        )


def test_provider_telemetry_retest_is_one_time_and_chained(tmp_path):
    history = CourseTaskHistory(tmp_path / "history.sqlite3")
    identity = {"repo_url": "https://github.com/example/nltk", "commit": "f" * 40}
    history.reserve(
        dataset="vulngym", task_key="nltk@commit-f",
        run_id="run-original", identity=identity,
    )
    correction = history.reserve(
        dataset="vulngym", task_key="nltk@commit-f",
        run_id="run-code-correction", identity=identity,
        retest_authorization="user_authorized_code_correction_once",
    )
    telemetry = history.reserve(
        dataset="vulngym", task_key="nltk@commit-f",
        run_id="run-provider-telemetry", identity=identity,
        retest_authorization="user_authorized_provider_telemetry_once",
    )

    assert telemetry["state"] == "retest_consumed_before_execution"
    assert telemetry["authorization"] == "user_authorized_provider_telemetry_once"
    assert telemetry["parent_run_id"] == correction["run_id"]
    with pytest.raises(CourseTaskAlreadyConsumed, match="authorized retest slot"):
        history.reserve(
            dataset="vulngym", task_key="nltk@commit-f",
            run_id="run-provider-telemetry-second", identity=identity,
            retest_authorization="user_authorized_provider_telemetry_once",
        )


def test_context_manifest_retest_is_one_time_and_chained(tmp_path):
    history = CourseTaskHistory(tmp_path / "history.sqlite3")
    identity = {"repo_url": "https://github.com/example/nltk", "commit": "f" * 40}
    history.reserve(
        dataset="vulngym", task_key="nltk@commit-f",
        run_id="run-original", identity=identity,
    )
    telemetry = history.reserve(
        dataset="vulngym", task_key="nltk@commit-f",
        run_id="run-provider-telemetry", identity=identity,
        retest_authorization="user_authorized_provider_telemetry_once",
    )
    context = history.reserve(
        dataset="vulngym", task_key="nltk@commit-f",
        run_id="run-context-manifest", identity=identity,
        retest_authorization="user_authorized_context_manifest_once",
    )

    assert context["state"] == "retest_consumed_before_execution"
    assert context["authorization"] == "user_authorized_context_manifest_once"
    assert context["parent_run_id"] == telemetry["run_id"]
    assert context["identity_sha256"] == telemetry["identity_sha256"]
    with pytest.raises(CourseTaskAlreadyConsumed, match="authorized retest slot"):
        history.reserve(
            dataset="vulngym", task_key="nltk@commit-f",
            run_id="run-context-manifest-second", identity=identity,
            retest_authorization="user_authorized_context_manifest_once",
        )


def test_output_budget_retest_is_one_time_and_chained(tmp_path):
    history = CourseTaskHistory(tmp_path / "history.sqlite3")
    identity = {"repo_url": "https://github.com/example/nltk", "commit": "f" * 40}
    history.reserve(
        dataset="vulngym", task_key="nltk@commit-f",
        run_id="run-original", identity=identity,
    )
    prior_retest = history.reserve(
        dataset="vulngym", task_key="nltk@commit-f",
        run_id="run-context-manifest", identity=identity,
        retest_authorization="user_authorized_context_manifest_once",
    )
    output_budget = history.reserve(
        dataset="vulngym", task_key="nltk@commit-f",
        run_id="run-output-budget", identity=identity,
        retest_authorization="user_authorized_output_budget_once",
    )

    assert output_budget["state"] == "retest_consumed_before_execution"
    assert output_budget["authorization"] == "user_authorized_output_budget_once"
    assert output_budget["parent_run_id"] == prior_retest["run_id"]
    assert output_budget["identity_sha256"] == prior_retest["identity_sha256"]
    with pytest.raises(CourseTaskAlreadyConsumed, match="authorized retest slot"):
        history.reserve(
            dataset="vulngym", task_key="nltk@commit-f",
            run_id="run-output-budget-second", identity=identity,
            retest_authorization="user_authorized_output_budget_once",
        )


def test_benchmark_integration_retest_is_one_time_and_chained(tmp_path):
    history = CourseTaskHistory(tmp_path / "history.sqlite3")
    identity = {"repo_url": "https://github.com/example/nltk", "commit": "f" * 40}
    history.reserve(
        dataset="vulngym", task_key="nltk@commit-f",
        run_id="run-original", identity=identity,
    )
    prior_retest = history.reserve(
        dataset="vulngym", task_key="nltk@commit-f",
        run_id="run-output-budget", identity=identity,
        retest_authorization="user_authorized_output_budget_once",
    )
    integration = history.reserve(
        dataset="vulngym", task_key="nltk@commit-f",
        run_id="run-benchmark-integration", identity=identity,
        retest_authorization="user_authorized_benchmark_integration_once",
    )

    assert integration["state"] == "retest_consumed_before_execution"
    assert integration["authorization"] == (
        "user_authorized_benchmark_integration_once"
    )
    assert integration["parent_run_id"] == prior_retest["run_id"]
    assert integration["identity_sha256"] == prior_retest["identity_sha256"]
    with pytest.raises(CourseTaskAlreadyConsumed, match="authorized retest slot"):
        history.reserve(
            dataset="vulngym", task_key="nltk@commit-f",
            run_id="run-benchmark-integration-second", identity=identity,
            retest_authorization="user_authorized_benchmark_integration_once",
        )


def test_retest_requires_exact_consumed_identity(tmp_path):
    history = CourseTaskHistory(tmp_path / "history.sqlite3")
    identity = {"task_id": "task-01", "commit": "a" * 40}
    with pytest.raises(ValueError, match="previously consumed"):
        history.reserve(
            dataset="vulngym", task_key="task-01@nltk",
            run_id="run-retest", identity=identity,
            retest_authorization="user_authorized_once",
        )

    history.reserve(
        dataset="vulngym", task_key="task-01@nltk",
        run_id="run-original", identity=identity,
    )
    with pytest.raises(ValueError, match="identity differs"):
        history.reserve(
            dataset="vulngym", task_key="task-01@nltk",
            run_id="run-retest", identity={**identity, "commit": "b" * 40},
            retest_authorization="user_authorized_once",
        )


def test_concurrent_authorized_retests_allow_only_one_winner(tmp_path):
    database = tmp_path / "history.sqlite3"
    history = CourseTaskHistory(database)
    identity = {"project": "demo", "commit": "c" * 40}
    history.reserve(
        dataset="vulngym", task_key="demo@commit-c",
        run_id="run-original", identity=identity,
    )

    def try_retest(index: int) -> str:
        try:
            CourseTaskHistory(database).reserve(
                dataset="vulngym", task_key="demo@commit-c",
                run_id=f"run-retest-{index}", identity=identity,
                retest_authorization="user_authorized_once",
            )
            return "reserved"
        except CourseTaskAlreadyConsumed:
            return "already_retested"

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(try_retest, range(8)))

    assert outcomes.count("reserved") == 1
    assert outcomes.count("already_retested") == 7


def test_retest_audit_records_source_and_reason(tmp_path):
    database = tmp_path / "history.sqlite3"
    history = CourseTaskHistory(database)
    identity = {"task_id": "arvo:44034", "task_version": "44034"}
    history.reserve(
        dataset="cybergym", task_key="arvo:44034@44034",
        run_id="run-original", identity=identity,
    )

    retest = history.reserve(
        dataset="cybergym", task_key="arvo:44034@44034",
        run_id="run-retry", identity=identity,
        retest_authorization=(
            "user_authorized_course_suite_acceptance_cybergym_retry_once"
        ),
        authorization_source="用户要求完成项目闭环与三基准接入",
        authorization_reason="第一次运行在镜像预检阶段中止",
    )

    assert retest["authorization_source"] == "用户要求完成项目闭环与三基准接入"
    assert retest["authorization_reason"] == "第一次运行在镜像预检阶段中止"

    import sqlite3

    with sqlite3.connect(database) as connection:
        row = connection.execute(
            "SELECT authorization_source, authorization_reason "
            "FROM course_task_retest_audit WHERE retest_run_id = ?",
            ("run-retry",),
        ).fetchone()
    assert row == (
        "用户要求完成项目闭环与三基准接入",
        "第一次运行在镜像预检阶段中止",
    )
