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
    _seed_worker_corpora,
    _worker_commands,
    _worker_seed,
    plan_worker_layout,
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
