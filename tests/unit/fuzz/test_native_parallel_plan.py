"""F01.1: workers default, argv equivalence at workers=1 and fail-closed parsing.

F01 uses N independent libFuzzer processes (option (a)): the 2026-11-04 probe
records ``"probe": "libarchive 7z parallel scaling (independent processes,
no -jobs)"``. Those figures describe independent-process scaling only; libFuzzer
``-fork`` scaling was never measured and must not inherit them. ``workers == 1``
adds no flag, so the pre-F01 command stays byte-identical.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.fuzz.engines.native_campaign import (
    _campaign_argv,
    _focus_flags,
    _focus_receipt,
    _seed_worker_corpora,
    _worker_commands,
    _worker_seed,
    plan_worker_layout,
)
from vulnagent.fuzz.focus_plan import (
    FOCUS_READY,
    FOCUS_UNAVAILABLE,
    FocusPlan,
)
from vulnagent.fuzz.native_spec import (
    DEFAULT_WORKERS,
    NATIVE_SPEC_SCHEMA,
    NativeSpecError,
    load_native_campaign_spec,
)

BINARY = r"C:\build\demo_fuzzer.exe"


def _target(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    (target / "harness").mkdir(parents=True)
    (target / "lib.c").write_text("int helper(void){return 0;}\n", encoding="utf-8")
    (target / "harness" / "fuzz_target.c").write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long s){return 0;}\n",
        encoding="utf-8",
    )
    return target


def _raw(**overrides):
    raw = {
        "schema": NATIVE_SPEC_SCHEMA,
        "source_root": ".",
        "source_files": ["lib.c"],
        "include_dirs": [],
        "defines": {"DEMO": "1"},
        "compiler_flags": ["-O0"],
        "harness": {
            "dir": "harness",
            "files": ["fuzz_target.c"],
            "entry": "fuzz_target.c",
            "entry_functions": [
                {
                    "name": "LLVMFuzzerTestOneInput",
                    "signature": "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)",
                    "returns_void": False,
                }
            ],
        },
        "binary_name": "demo_fuzzer.exe",
        "mode": "fixed_runs",
        "runs": 100,
        "seed": 7,
        "format": "demo",
    }
    raw.update(overrides)
    return raw


def _request(target: Path, raw) -> SimpleNamespace:
    return SimpleNamespace(target_path=str(target), metadata={"native_campaign": raw})


def _settings() -> SimpleNamespace:
    return SimpleNamespace(native_max_execs=0, native_max_seconds=600)


def _golden_argv(corpus_dir: Path, artifact_dir: Path) -> list[str]:
    """Hand-transcribed pre-F01 single-process command; not derived from code."""

    return [
        BINARY,
        "-runs=100",
        "-seed=7",
        f"-artifact_prefix={artifact_dir.as_posix()}/",
        str(corpus_dir),
    ]


def test_workers_default_one_keeps_current_argv(tmp_path):
    spec = load_native_campaign_spec(
        _request(_target(tmp_path), _raw(workers=1))
    )
    corpus_dir = tmp_path / "corpus"
    artifact_dir = tmp_path / "crashes"

    argv, timeout_s = _campaign_argv(
        BINARY, spec, corpus_dir, artifact_dir, _settings()
    )

    assert argv == _golden_argv(corpus_dir, artifact_dir)
    assert timeout_s == 600.0


def test_default_workers_is_eight(tmp_path):
    spec = load_native_campaign_spec(_request(_target(tmp_path), _raw()))

    assert DEFAULT_WORKERS == 8
    assert spec.workers == DEFAULT_WORKERS

    commands = _worker_commands(
        BINARY, spec, _settings(), plan_worker_layout(spec.workers, tmp_path)
    )
    assert len(commands) == DEFAULT_WORKERS
    assert all("-fork" not in " ".join(argv) for argv, _ in commands)


@pytest.mark.parametrize("workers", [2, 8, 16])
def test_one_process_per_worker_with_isolated_dirs(tmp_path, workers):
    spec = load_native_campaign_spec(
        _request(_target(tmp_path), _raw(workers=workers))
    )
    layout = plan_worker_layout(spec.workers, tmp_path)

    commands = _worker_commands(BINARY, spec, _settings(), layout)

    assert len(commands) == workers
    for index, (argv, timeout_s) in enumerate(commands):
        assert argv == [
            BINARY,
            "-runs=100",
            f"-seed={7 + index}",
            f"-artifact_prefix={(tmp_path / 'crashes' / f'w{index}').as_posix()}/",
            str(tmp_path / "corpus" / f"w{index}"),
        ]
        assert timeout_s == 600.0
    corpora = {argv[-1] for argv, _ in commands}
    artifacts = {argv[-2] for argv, _ in commands}
    assert len(corpora) == workers
    assert len(artifacts) == workers
    assert not any(arg.startswith("-fork") for argv, _ in commands for arg in argv)


def test_worker_corpora_are_seeded_from_base_corpus(tmp_path):
    seed = tmp_path / "corpus" / "seed.bin"
    seed.parent.mkdir(parents=True)
    seed.write_bytes(b"seed")

    layout = plan_worker_layout(2, tmp_path)
    _seed_worker_corpora(layout, tmp_path / "corpus")

    assert [worker.corpus_dir.is_dir() for worker in layout] == [True, True]
    for worker in layout:
        assert (worker.corpus_dir / "seed.bin").read_bytes() == b"seed"


def _seed_values(commands) -> list[int]:
    seeds = []
    for argv, _ in commands:
        seed_args = [arg for arg in argv if arg.startswith("-seed=")]
        assert len(seed_args) == 1, argv
        seeds.append(int(seed_args[0].split("=", 1)[1]))
    return seeds


def test_eight_worker_seeds_are_all_distinct(tmp_path):
    spec = load_native_campaign_spec(
        _request(_target(tmp_path), _raw(workers=8))
    )
    commands = _worker_commands(
        BINARY, spec, _settings(), plan_worker_layout(spec.workers, tmp_path)
    )

    seeds = _seed_values(commands)

    assert len(seeds) == 8
    assert len(set(seeds)) == 8


def test_worker_seed_boundary_does_not_collide_or_overflow(tmp_path):
    base_seed = 2**31 - 2
    spec = load_native_campaign_spec(
        _request(_target(tmp_path), _raw(workers=8, seed=base_seed))
    )
    commands = _worker_commands(
        BINARY, spec, _settings(), plan_worker_layout(spec.workers, tmp_path)
    )

    seeds = _seed_values(commands)

    assert len(set(seeds)) == 8
    assert all(0 <= seed < 2**31 for seed in seeds)
    assert seeds[0] == 2**31 - 2
    assert seeds[1] == 0


@pytest.mark.parametrize(
    ("base_seed", "worker_id"), [(-1, 0), (7, -1), (True, 0), (7.5, 0)]
)
def test_worker_seed_rejects_invalid_inputs(base_seed, worker_id):
    with pytest.raises(ValueError):
        _worker_seed(base_seed, worker_id)


@pytest.mark.parametrize("workers", [0, -1, "4", 3.5, True, None])
def test_invalid_workers_rejected(tmp_path, workers):
    with pytest.raises(NativeSpecError) as excinfo:
        load_native_campaign_spec(
            _request(_target(tmp_path), _raw(workers=workers))
        )

    assert excinfo.value.code == "native_spec_invalid:workers"
    assert "workers must be an integer >= 1" in excinfo.value.detail


@pytest.mark.parametrize("workers", [0, -1, 3.5, True])
def test_worker_layout_rejects_invalid_counts(tmp_path, workers):
    with pytest.raises(ValueError):
        plan_worker_layout(workers, tmp_path)


# ---------------------------------------------------------------------------
# F02.2: declarative focus argv wiring
# ---------------------------------------------------------------------------


def _focus_request(**metadata) -> SimpleNamespace:
    return SimpleNamespace(target_path="", metadata=dict(metadata))


def _plan(
    functions=(),
    *,
    status=FOCUS_READY,
    applied=None,
    rejected=(),
    reason="taint_summary:path_found",
) -> FocusPlan:
    return FocusPlan(
        status=status,
        reason=reason,
        functions=tuple(functions),
        applied=len(functions) if applied is None else applied,
        rejected_function_name=tuple(rejected),
        evidence={"taint_digest": "td-1", "index_digest": "ix-1"},
    )


def _argv_for(spec, corpus_dir, artifact_dir, flags):
    argv, _ = _campaign_argv(
        BINARY, spec, corpus_dir, artifact_dir, _settings(), focus_flags=flags)
    return argv


def test_focus_switch_off_keeps_golden_argv(tmp_path):
    spec = load_native_campaign_spec(
        _request(_target(tmp_path), _raw(workers=1)))
    corpus_dir = tmp_path / "corpus"
    artifact_dir = tmp_path / "crashes"
    request = _focus_request()

    argv = _argv_for(
        spec, corpus_dir, artifact_dir,
        _focus_flags(request, _plan(("copy_into", "run_cmd"))))

    assert argv == _golden_argv(corpus_dir, artifact_dir)
    receipt = _focus_receipt(request, _plan(("copy_into", "run_cmd")))
    assert receipt["status"] == "off"
    assert receipt["reason"] == "focus_disabled"


def test_focus_enabled_without_plan_keeps_golden_argv(tmp_path):
    spec = load_native_campaign_spec(
        _request(_target(tmp_path), _raw(workers=1)))
    corpus_dir = tmp_path / "corpus"
    artifact_dir = tmp_path / "crashes"
    request = _focus_request(focus_enabled=True)

    argv = _argv_for(
        spec, corpus_dir, artifact_dir, _focus_flags(request, None))

    assert argv == _golden_argv(corpus_dir, artifact_dir)
    receipt = _focus_receipt(request, None)
    assert receipt["status"] == FOCUS_UNAVAILABLE
    assert receipt["reason"] == "focus_plan_missing"


def test_focus_unavailable_keeps_golden_argv(tmp_path):
    spec = load_native_campaign_spec(
        _request(_target(tmp_path), _raw(workers=1)))
    corpus_dir = tmp_path / "corpus"
    artifact_dir = tmp_path / "crashes"
    request = _focus_request(focus_enabled=True)
    plan = _plan(status=FOCUS_UNAVAILABLE, reason="taint_summary:no_path")

    argv = _argv_for(spec, corpus_dir, artifact_dir, _focus_flags(request, plan))

    assert argv == _golden_argv(corpus_dir, artifact_dir)
    receipt = _focus_receipt(request, plan)
    assert receipt["status"] == FOCUS_UNAVAILABLE
    assert receipt["reason"] == "taint_summary:no_path"
    assert receipt["applied"] == 0
    assert receipt["functions"] == []


def test_focus_flags_only_when_provided(tmp_path):
    spec = load_native_campaign_spec(
        _request(_target(tmp_path), _raw(workers=1)))
    corpus_dir = tmp_path / "corpus"
    artifact_dir = tmp_path / "crashes"
    request = _focus_request(focus_enabled=True)

    argv = _argv_for(
        spec, corpus_dir, artifact_dir,
        _focus_flags(request, _plan(("copy_into", "run_cmd"))))

    assert argv == [
        BINARY,
        "-runs=100",
        "-seed=7",
        f"-artifact_prefix={artifact_dir.as_posix()}/",
        "-focus_function=copy_into",
        "-focus_function=run_cmd",
        str(corpus_dir),
    ]


def test_focus_flag_order_matches_plan_functions_verbatim(tmp_path):
    spec = load_native_campaign_spec(
        _request(_target(tmp_path), _raw(workers=1)))
    corpus_dir = tmp_path / "corpus"
    artifact_dir = tmp_path / "crashes"
    request = _focus_request(focus_enabled=True)

    # Deliberately unsorted: the engine must not re-sort or de-duplicate.
    plan = _plan(("zeta_fn", "alpha_fn"))
    argv = _argv_for(spec, corpus_dir, artifact_dir, _focus_flags(request, plan))

    flags = [arg for arg in argv if arg.startswith("-focus_function=")]
    assert flags == ["-focus_function=zeta_fn", "-focus_function=alpha_fn"]
    assert flags == list(plan.focus_flags())


def test_invalid_identifiers_never_reach_argv(tmp_path):
    spec = load_native_campaign_spec(
        _request(_target(tmp_path), _raw(workers=1)))
    corpus_dir = tmp_path / "corpus"
    artifact_dir = tmp_path / "crashes"
    request = _focus_request(focus_enabled=True)
    plan = _plan(("safe_copy",), rejected=("bad-name", "if"))

    argv = _argv_for(spec, corpus_dir, artifact_dir, _focus_flags(request, plan))

    assert argv == [
        BINARY,
        "-runs=100",
        "-seed=7",
        f"-artifact_prefix={artifact_dir.as_posix()}/",
        "-focus_function=safe_copy",
        str(corpus_dir),
    ]
    assert not any("bad-name" in arg for arg in argv)
    assert not any(arg == "-focus_function=if" for arg in argv)
    receipt = _focus_receipt(request, plan)
    assert receipt["rejected_function_name"] == ["bad-name", "if"]
    assert receipt["requested"] == 3


def test_budget_exhausted_records_reason_without_blocking(tmp_path):
    spec = load_native_campaign_spec(
        _request(_target(tmp_path), _raw(workers=1)))
    corpus_dir = tmp_path / "corpus"
    artifact_dir = tmp_path / "crashes"
    request = _focus_request(focus_enabled=True)
    plan = _plan(
        status=FOCUS_UNAVAILABLE, reason="taint_summary:budget_exhausted")

    # Not blocked: the campaign keeps the plain argv instead of refusing.
    assert _focus_flags(request, plan) == ()
    argv = _argv_for(spec, corpus_dir, artifact_dir, _focus_flags(request, plan))
    assert argv == _golden_argv(corpus_dir, artifact_dir)

    receipt = _focus_receipt(request, plan)
    assert receipt["reason"] == "taint_summary:budget_exhausted"
    assert receipt["status"] == FOCUS_UNAVAILABLE
    assert receipt["applied"] == 0


def test_focus_receipt_fields_are_stable_and_json_safe(tmp_path):
    import json

    request = _focus_request(focus_enabled=True)
    receipt = _focus_receipt(request, _plan(("copy_into",), rejected=("if",)))

    assert set(receipt) == {
        "status", "reason", "functions", "applied",
        "rejected_function_name", "requested", "degraded",
        "degraded_reason", "taint_digest", "index_digest",
    }
    assert receipt == {
        "status": FOCUS_READY,
        "reason": "taint_summary:path_found",
        "functions": ["copy_into"],
        "applied": 1,
        "rejected_function_name": ["if"],
        "requested": 2,
        "degraded": False,
        "degraded_reason": "",
        "taint_digest": "td-1",
        "index_digest": "ix-1",
    }
    assert json.loads(json.dumps(receipt)) == receipt



def test_no_dict_flag_without_dict_path(tmp_path):
    """F03.1 switch-off: no dict means the argv stays exactly the golden one."""

    spec = load_native_campaign_spec(
        _request(_target(tmp_path), _raw(workers=1))
    )
    argv, _ = _worker_commands(
        BINARY, spec, _settings(), plan_worker_layout(spec.workers, tmp_path)
    )[0]

    assert argv == _golden_argv(tmp_path / "corpus", tmp_path / "crashes")
    assert not any(arg.startswith("-dict") for arg in argv)


def test_watchdog_on_passes_timeout_zero(tmp_path):
    settings = SimpleNamespace(
        native_max_execs=0,
        native_max_seconds=600,
        native_watchdog_stall_seconds=120,
    )
    spec = load_native_campaign_spec(
        _request(_target(tmp_path), _raw(workers=1))
    )
    corpus_dir = tmp_path / "corpus"
    artifact_dir = tmp_path / "crashes"

    argv, _ = _campaign_argv(BINARY, spec, corpus_dir, artifact_dir, settings)

    assert argv == [
        BINARY,
        "-runs=100",
        "-seed=7",
        "-timeout=0",
        f"-artifact_prefix={artifact_dir.as_posix()}/",
        str(corpus_dir),
    ]


def test_watchdog_off_keeps_golden_argv(tmp_path):
    settings = SimpleNamespace(
        native_max_execs=0,
        native_max_seconds=600,
        native_watchdog_stall_seconds=0,
    )
    spec = load_native_campaign_spec(
        _request(_target(tmp_path), _raw(workers=1))
    )
    corpus_dir = tmp_path / "corpus"
    artifact_dir = tmp_path / "crashes"

    argv, _ = _campaign_argv(BINARY, spec, corpus_dir, artifact_dir, settings)

    assert argv == _golden_argv(corpus_dir, artifact_dir)


def test_dict_flag_only_when_path_present(tmp_path):
    """F03.2: ``-dict`` appears iff a verified absolute dict file is declared."""

    dict_file = tmp_path / "demo.dict"
    dict_file.write_text('"DEMO"\n', encoding="utf-8")
    spec = load_native_campaign_spec(
        _request(_target(tmp_path), _raw(workers=1, dict_path=str(dict_file)))
    )
    corpus_dir = tmp_path / "corpus"
    artifact_dir = tmp_path / "crashes"

    argv, _ = _campaign_argv(BINARY, spec, corpus_dir, artifact_dir, _settings())

    assert argv == [
        BINARY,
        "-runs=100",
        "-seed=7",
        f"-dict={dict_file.as_posix()}",
        f"-artifact_prefix={artifact_dir.as_posix()}/",
        str(corpus_dir),
    ]


def test_missing_dict_path_is_refused_by_name(tmp_path):
    """Reverse acceptance: an unreadable dict never silently degrades to no dict."""

    missing = tmp_path / "absent.dict"
    with pytest.raises(NativeSpecError) as raised:
        load_native_campaign_spec(
            _request(_target(tmp_path), _raw(workers=1, dict_path=str(missing)))
        )

    assert raised.value.code == "native_dict_missing"


def test_relative_dict_path_is_refused(tmp_path):
    with pytest.raises(NativeSpecError) as raised:
        load_native_campaign_spec(
            _request(_target(tmp_path), _raw(workers=1, dict_path="demo.dict"))
        )

    assert raised.value.code == "native_spec_invalid:dict_path"
