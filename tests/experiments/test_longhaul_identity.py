"""Long-haul run identity / entry-map helper tests (no loop machinery).

These cover the P0-2/P0-4/P0-7 wiring added to the production runner:
full resume fingerprint, harness -> public-API entry map, and the honest
'unavailable' semantics for missing components.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "experiments" / "research"))

from run_longhaul import (  # noqa: E402
    _build_harness_entry_map,
    _compute_run_identity,
    _dir_sha256_16,
    _file_sha256_16,
    _identity_drift,
    _package_evidence,
    _sanitizer_from_build,
)
from vulnagent.research.program_model import ProgramMap, RepoSnapshot, SymbolRef  # noqa: E402
from vulnagent.research.run_identity import build_run_identity  # noqa: E402


def test_file_hash_missing_is_unavailable(tmp_path: Path) -> None:
    assert _file_sha256_16(tmp_path / "nope.c") == "unavailable"


def test_file_hash_is_stable(tmp_path: Path) -> None:
    p = tmp_path / "a.c"
    p.write_text("int main(void) { return 0; }", encoding="utf-8")
    assert _file_sha256_16(p) == _file_sha256_16(p)
    assert len(_file_sha256_16(p)) == 16


def test_dir_hash_missing_is_unavailable(tmp_path: Path) -> None:
    assert _dir_sha256_16(tmp_path / "nope") == "unavailable"


def test_dir_hash_is_stable_and_sensitive(tmp_path: Path) -> None:
    d = tmp_path / "src"
    d.mkdir()
    (d / "a.c").write_text("aaa", encoding="utf-8")
    (d / "b.c").write_text("bbb", encoding="utf-8")
    h1 = _dir_sha256_16(d)
    assert h1 == _dir_sha256_16(d)
    (d / "a.c").write_text("changed", encoding="utf-8")
    assert _dir_sha256_16(d) != h1


def test_sanitizer_parsed_from_compiler() -> None:
    assert _sanitizer_from_build({"compiler": "clang -g -fsanitize=address,undefined"}) == "address,undefined"
    assert _sanitizer_from_build({"compiler": "gcc -O2"}) == "unknown"


def test_compute_run_identity_binds_all_components(tmp_path: Path) -> None:
    src = tmp_path / "src"
    seed = tmp_path / "seeds"
    harness = tmp_path / "fuzz.c"
    src.mkdir()
    seed.mkdir()
    (src / "lib.c").write_text("int parse(void){return 0;}", encoding="utf-8")
    (seed / "s1").write_bytes(b"{}")
    harness.write_text("extern int parse(void);", encoding="utf-8")
    ident = _compute_run_identity(
        {"compiler": "clang -fsanitize=address", "version": "1.0"},
        run_id="run-x", episode_id="ep1",
        src_dir=src, seed_dir=seed, harness_path=harness,
    )
    assert ident.run_id == "run-x"
    assert len(ident.target_hash) == 16
    assert len(ident.harness_hash) == 16
    assert ident.sanitizer == "address"
    assert len(ident.seed_corpus_hash) == 16


def test_identity_drift_detects_each_field() -> None:
    base = build_run_identity(
        run_id="r", episode_id="e", target_hash="t", harness_hash="h",
        build_config="b", sanitizer="s", seed_corpus_hash="c",
    )
    assert _identity_drift(
        {"target_hash": "t", "harness_hash": "h", "build_config": "b",
         "sanitizer": "s", "seed_corpus_hash": "c"}, base,
    ) == []
    assert _identity_drift(
        {"target_hash": "T", "harness_hash": "h", "build_config": "b",
         "sanitizer": "s", "seed_corpus_hash": "c"}, base,
    ) == ["target_hash"]
    assert _identity_drift(
        {"target_hash": "t", "harness_hash": "h", "build_config": "b",
         "sanitizer": "s", "seed_corpus_hash": "C"}, base,
    ) == ["seed_corpus_hash"]


def _pm_with_symbols() -> ProgramMap:
    return ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id="s1", project_identity="cjson",
            commit="abc", target_dir=".", scanned=True,
        ),
        symbols=(
            SymbolRef(name="cJSON_Parse", qualified_name="cJSON_Parse",
                      kind="function", file="cJSON.c", line_start=1,
                      line_end=50, file_hash="h1"),
            SymbolRef(name="cJSON_Print", qualified_name="cJSON_Print",
                      kind="function", file="cJSON.c", line_start=1,
                      line_end=50, file_hash="h2"),
            SymbolRef(name="internal_helper", qualified_name="internal_helper",
                      kind="function", file="cJSON.c", line_start=1,
                      line_end=50, file_hash="h3"),
        ),
        call_graph={"cJSON_Parse": ("internal_helper",)},
    )


def test_entry_map_matches_harness_calls(tmp_path: Path) -> None:
    harness = tmp_path / "fuzz_cjson.c"
    harness.write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char *d, size_t s) {\n"
        "  cJSON_Parse((const char *)d);\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    cfg = {"harness": str(harness), "compiler": "clang"}
    em = _build_harness_entry_map(cfg, _pm_with_symbols())
    assert em is not None
    names = em.entry_names()
    assert "cJSON_Parse" in names
    assert "cJSON_Print" not in names
    assert "internal_helper" not in names


def test_entry_map_none_when_program_map_unscanned(tmp_path: Path) -> None:
    harness = tmp_path / "fuzz.c"
    harness.write_text("cJSON_Parse();", encoding="utf-8")
    pm = ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id="s1", project_identity="cjson", commit="c",
            target_dir=".", scanned=False,
        ),
        symbols=(), call_graph={},
    )
    assert _build_harness_entry_map({"harness": "fuzz.c"}, pm) is None


def test_entry_map_none_when_harness_missing() -> None:
    assert _build_harness_entry_map({"harness": "does/not/exist.c"}, _pm_with_symbols()) is None


def test_resume_identity_missing_file_refuses(tmp_path: Path) -> None:
    from vulnagent.contracts.research import Budget  # noqa: E402
    from vulnagent.research.checkpoint import save_checkpoint  # noqa: E402
    from vulnagent.research.loop import ResearchLoop  # noqa: E402
    from run_longhaul import _validate_resume_identity  # noqa: E402

    loop = ResearchLoop(
        task_id="longhaul-cjson-1.7.18",
        budget=Budget(wallclock_s=60, kernel_actions=3, tokens_total=100),
    )
    save_checkpoint(loop, tmp_path)  # valid checkpoint, but NO run_identity.json

    ident = build_run_identity(
        run_id="r", episode_id="e", target_hash="t", harness_hash="h",
        build_config="b", sanitizer="s", seed_corpus_hash="c",
    )
    with pytest.raises(SystemExit, match="refusing to silently continue"):
        _validate_resume_identity(
            tmp_path, "cjson-1.7.18",
            expected_task_id="longhaul-cjson-1.7.18",
            expected_identity=ident,
        )


def test_resume_identity_drift_refuses(tmp_path: Path) -> None:
    from vulnagent.contracts.research import Budget  # noqa: E402
    from vulnagent.research.checkpoint import save_checkpoint  # noqa: E402
    from vulnagent.research.loop import ResearchLoop  # noqa: E402
    from run_longhaul import _validate_resume_identity  # noqa: E402

    loop = ResearchLoop(
        task_id="longhaul-cjson-1.7.18",
        budget=Budget(wallclock_s=60, kernel_actions=3, tokens_total=100),
    )
    save_checkpoint(loop, tmp_path)
    (tmp_path / "run_identity.json").write_text(
        json.dumps({
            "target_hash": "OLD-TARGET", "harness_hash": "h", "build_config": "b",
            "sanitizer": "s", "seed_corpus_hash": "c",
        }),
        encoding="utf-8",
    )
    ident = build_run_identity(
        run_id="r", episode_id="e", target_hash="NEW-TARGET", harness_hash="h",
        build_config="b", sanitizer="s", seed_corpus_hash="c",
    )
    with pytest.raises(SystemExit, match="target_hash"):
        _validate_resume_identity(
            tmp_path, "cjson-1.7.18",
            expected_task_id="longhaul-cjson-1.7.18",
            expected_identity=ident,
        )


def test_resume_identity_match_accepts(tmp_path: Path) -> None:
    from vulnagent.contracts.research import Budget  # noqa: E402
    from vulnagent.research.checkpoint import save_checkpoint  # noqa: E402
    from vulnagent.research.loop import ResearchLoop  # noqa: E402
    from run_longhaul import _validate_resume_identity  # noqa: E402

    loop = ResearchLoop(
        task_id="longhaul-cjson-1.7.18",
        budget=Budget(wallclock_s=60, kernel_actions=3, tokens_total=100),
    )
    save_checkpoint(loop, tmp_path)
    ident = build_run_identity(
        run_id="r", episode_id="e", target_hash="t", harness_hash="h",
        build_config="b", sanitizer="s", seed_corpus_hash="c",
    )
    (tmp_path / "run_identity.json").write_text(
        json.dumps({
            "target_hash": "t", "harness_hash": "h", "build_config": "b",
            "sanitizer": "s", "seed_corpus_hash": "c",
        }),
        encoding="utf-8",
    )
    # No SystemExit: identity matches, safe to resume.
    _validate_resume_identity(
        tmp_path, "cjson-1.7.18",
        expected_task_id="longhaul-cjson-1.7.18",
        expected_identity=ident,
    )


def test_resume_identity_unavailable_field_refuses(tmp_path: Path) -> None:
    """Fail-closed: an unhashable stored component must refuse the resume."""
    from vulnagent.contracts.research import Budget  # noqa: E402
    from vulnagent.research.checkpoint import save_checkpoint  # noqa: E402
    from vulnagent.research.loop import ResearchLoop  # noqa: E402
    from run_longhaul import _validate_resume_identity  # noqa: E402

    loop = ResearchLoop(
        task_id="longhaul-cjson-1.7.18",
        budget=Budget(wallclock_s=60, kernel_actions=3, tokens_total=100),
    )
    save_checkpoint(loop, tmp_path)
    (tmp_path / "run_identity.json").write_text(
        json.dumps({
            "target_hash": "unavailable", "harness_hash": "h", "build_config": "b",
            "sanitizer": "s", "seed_corpus_hash": "c",
        }),
        encoding="utf-8",
    )
    ident = build_run_identity(
        run_id="r", episode_id="e", target_hash="t", harness_hash="h",
        build_config="b", sanitizer="s", seed_corpus_hash="c",
    )
    with pytest.raises(SystemExit, match="incomplete"):
        _validate_resume_identity(
            tmp_path, "cjson-1.7.18",
            expected_task_id="longhaul-cjson-1.7.18",
            expected_identity=ident,
        )


def test_resume_identity_expected_unavailable_refuses(tmp_path: Path) -> None:
    """Fail-closed: when the CURRENT environment cannot recompute a
    fingerprint, automatic resume is refused (version unknown)."""
    from vulnagent.contracts.research import Budget  # noqa: E402
    from vulnagent.research.checkpoint import save_checkpoint  # noqa: E402
    from vulnagent.research.loop import ResearchLoop  # noqa: E402
    from run_longhaul import _validate_resume_identity  # noqa: E402

    loop = ResearchLoop(
        task_id="longhaul-cjson-1.7.18",
        budget=Budget(wallclock_s=60, kernel_actions=3, tokens_total=100),
    )
    save_checkpoint(loop, tmp_path)
    (tmp_path / "run_identity.json").write_text(
        json.dumps({
            "target_hash": "t", "harness_hash": "h", "build_config": "b",
            "sanitizer": "s", "seed_corpus_hash": "c",
        }),
        encoding="utf-8",
    )
    ident = build_run_identity(
        run_id="r", episode_id="e", target_hash="unavailable", harness_hash="h",
        build_config="b", sanitizer="s", seed_corpus_hash="c",
    )
    with pytest.raises(SystemExit, match="cannot be recomputed"):
        _validate_resume_identity(
            tmp_path, "cjson-1.7.18",
            expected_task_id="longhaul-cjson-1.7.18",
            expected_identity=ident,
        )


def test_save_run_identity_carries_parent_lineage(tmp_path: Path) -> None:
    from run_longhaul import _save_run_identity  # noqa: E402

    ident = build_run_identity(
        run_id="run-new", episode_id="ep1", target_hash="t", harness_hash="h",
        build_config="b", sanitizer="s", seed_corpus_hash="c",
    )
    identity_path = tmp_path / "run_identity.json"
    _save_run_identity(identity_path, ident, parent_run_id="run-old")
    payload = json.loads(identity_path.read_text(encoding="utf-8"))
    assert payload["run_id"] == "run-new"
    assert payload["parent_run_id"] == "run-old"
    assert payload["target_hash"] == "t"


def test_evidence_package_consumes_only_own_run(tmp_path: Path) -> None:
    """门槛4: 连续两个 run 不混入旧输入 / 日志。

    _package_evidence(run_id=...) must consume artifacts ONLY from the
    current run's directory; a sibling run's artifacts and the legacy
    ep-runs layout are never aggregated.
    """
    work = tmp_path / "work"
    old_artifact = (
        work / "runs" / "run-old" / "ep-runs" / "ep1" / "artifacts-old"
    )
    own_artifact = (
        work / "runs" / "run-new" / "ep-runs" / "ep1" / "artifacts-new"
    )
    legacy = work / "ep-runs" / "ep1" / "artifacts-legacy"
    old_artifact.parent.mkdir(parents=True, exist_ok=True)
    own_artifact.parent.mkdir(parents=True, exist_ok=True)
    legacy.parent.mkdir(parents=True, exist_ok=True)
    old_artifact.write_bytes(b"old")
    own_artifact.write_bytes(b"new")
    legacy.write_bytes(b"legacy")

    pkg = _package_evidence(work, run_id="run-new")
    assert pkg["run_id"] == "run-new"
    names = [Path(a).name for a in pkg["artifacts"]]
    assert names == ["artifacts-new"]
    assert "artifacts-old" not in names
    assert "artifacts-legacy" not in names


def test_harness_entry_map_uses_call_expressions_not_text_regex(
    tmp_path: Path,
) -> None:
    """P1-2: 入口由 AST call expression 建立，注释/字符串中的名字不算。"""
    from run_longhaul import _build_harness_entry_map  # noqa: E402

    harness = tmp_path / "fuzz_x.c"
    harness.write_text(
        "// cJSON_Parse is commented out, NOT a call\n"
        'const char *s = "cJSON_Delete";\n'
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) {\n"
        "  cJSON *r = cJSON_Parse((const char *)d);\n"
        "  if (r) cJSON_Delete(r);\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    cfg = {"harness": str(harness), "compiler": "clang-asan"}
    pm = ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id="s", project_identity="t", commit="", target_dir=".",
            scanned=True,
        ),
        symbols=(
            SymbolRef(name="cJSON_Parse", qualified_name="cJSON_Parse",
                      kind="function", file="x.h", line_start=1, line_end=1,
                      file_hash="h"),
            SymbolRef(name="cJSON_Delete", qualified_name="cJSON_Delete",
                      kind="function", file="x.h", line_start=2, line_end=2,
                      file_hash="h"),
        ),
    )
    em = _build_harness_entry_map(cfg, pm)
    assert em is not None
    # cJSON_Parse + cJSON_Delete are real calls; the comment/string mentions
    # are excluded. Both entries carry a located callsite id.
    assert set(em.entry_names()) == {"cJSON_Parse", "cJSON_Delete"}
    assert all(e.callsite_id.startswith("cs-") for e in em.entries)
    assert all(e.line > 0 for e in em.entries)


def _mock_fuzz_zero():
    def fn(target_key: str, seconds: int, ep_workdir: str,
           extra_seeds=None) -> dict:
        return {
            "target": target_key,
            "unique_crashes": 0,
            "fuzz": {"runs": 1, "exit_code": 0},
            "crash_artifacts": 0,
            "guided_seeds": [],
        }
    return fn


def test_resume_real_entry_rejects_harness_drift_keeps_old_identity(tmp_path: Path) -> None:
    """P0-1 acceptance: resume must validate the HISTORICAL identity before
    writing anything new. Changing the harness between runs refuses the
    resume, and the stored identity file is left untouched."""
    import asyncio  # noqa: F401

    from run_longhaul import run_longhaul_episodes  # noqa: E402

    harness = tmp_path / "fuzz_cjson_tmp.c"
    harness.write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char *d, size_t s) {\n"
        "  cJSON_Parse((const char *)d);\n  return 0;\n}\n",
        encoding="utf-8",
    )
    cfg = {
        "version": "9.9.9",
        "harness": str(harness),  # absolute path -> tmp-controlled file
        "seed_dir": "experiments/research/seeds/json",
        "fuzz_max_len": 65536,
        "compiler": "clang -fsanitize=address,undefined",
    }
    ckpt = tmp_path / "ckpt"
    asyncio.run(run_longhaul_episodes(
        target_key="cjson-1.7.18", cfg=cfg,
        total_seconds=30, episode_seconds=10, max_episodes=1,
        work_root=tmp_path / "work", run_fuzz_fn=_mock_fuzz_zero(),
        checkpoint_dir=ckpt,
    ))
    identity_path = ckpt / "run_identity.json"
    assert identity_path.is_file()
    old_identity = identity_path.read_text(encoding="utf-8")

    # Harness content changes between runs -> full fingerprint drifts.
    harness.write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char *d, size_t s) {\n"
        "  (void)d; (void)s;\n  return 0;\n}\n",
        encoding="utf-8",
    )
    with pytest.raises(SystemExit, match="harness_hash"):
        asyncio.run(run_longhaul_episodes(
            target_key="cjson-1.7.18", cfg=cfg,
            total_seconds=30, episode_seconds=10, max_episodes=1,
            work_root=tmp_path / "work", run_fuzz_fn=_mock_fuzz_zero(),
            checkpoint_dir=ckpt, resume=True,
        ))
    # The historical identity was NOT overwritten before validation.
    assert identity_path.read_text(encoding="utf-8") == old_identity
