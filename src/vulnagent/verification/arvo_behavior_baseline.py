"""Clean legal-sample baseline and T0-T3 behavior receipts for ARVO images.

The earlier real-pair run showed two concrete gaps:

* a crashing PoC used as the only "corpus" makes libFuzzer abort before
  ``INITED``, so ``ft_baseline`` was null and every good patch was refused;
* with no functional observation the gate can only see "PoC stopped crashing",
  which a parser-disabling patch also satisfies.

This module fills both without weakening any gate:

1. :func:`select_clean_suite` executes candidate inputs on the *vulnerable*
   build, keeps only samples that exit 0 with no sanitizer report and measures
   a non-null ``ft`` from ``-runs=0`` over those legal samples.
2. :func:`freeze_suite` turns that suite into a predeclared
   :class:`SuiteCommitment` (before any patch exists).
3. :func:`publish_observations` executes the same samples on the patched build
   through :class:`BehaviorProducer` with a declared exit-code oracle, sealing
   inputs/outputs/logs and writing a ``behavior-receipt/2`` bundle.
4. :func:`reader_for` returns the read-only loader the patch gate consumes.

Nothing here decides a fix: the gate still applies its own replay, coverage,
leak and semantic checks, and a missing or mismatched receipt stays
``unavailable``.
"""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import subprocess
import tarfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from vulnagent.verification.behavior_acceptance import SuiteCommitment
from vulnagent.verification.behavior_oracle import classify_oracle_suite_tier
from vulnagent.verification.behavior_producer import (
    BehaviorProducer,
    BehaviorProducerError,
    BehaviorRunResult,
)
from vulnagent.verification.behavior_receipts import ReadOnlyBehaviorReceipts
from vulnagent.verification.behavior_regression import (
    BehaviorRegressionSpec,
    LegalSampleSpec,
)
from vulnagent.sandbox.warm_arvo_container import (
    DETERMINISTIC_FUZZER_ARGS,
    parse_inited_samples,
    summarize_ft_samples,
)
from vulnagent.verification.container_patch_validator import parse_init_stats

__all__ = [
    "ArvoSuite",
    "apply_and_build",
    "SuiteSample",
    "SANITIZER_ERROR_RE",
    "build_config_identity",
    "candidate_files",
    "capture_semantic_profile_on_image",
    "export_asset_tree",
    "freeze_suite",
    "measure_suite_on_image",
    "parse_afl_showmap_profile",
    "parse_libfuzzer_coverage_profile",
    "publish_observations",
    "reader_for",
    "select_clean_suite",
    "select_semantic_clean_suite",
    "sha256_file",
    "warm_semantic_profile_runner",
    "warm_suite_runner",
    "PRODUCER_ID",
]

PRODUCER_ID = "arvo-clean-suite-producer"
REQUIREMENT_VERSION = "arvo-clean-suite/1"
_OBSERVATION_TIMEOUT = 30.0

SANITIZER_ERROR_RE = re.compile(
    r"(ERROR: AddressSanitizer|ERROR: LeakSanitizer|"
    r"ERROR: UndefinedBehaviorSanitizer|runtime error:|SUMMARY: "
    r"(?:Address|Leak|UndefinedBehavior)Sanitizer)")


@dataclass(frozen=True, slots=True)
class SuiteSample:
    """One legal input that already exited cleanly on the vulnerable build."""

    name: str
    path: Path
    sha256: str


@dataclass(frozen=True, slots=True)
class ArvoSuite:
    """Frozen clean suite plus the vulnerable build's measured coverage."""

    root: Path
    samples: tuple[SuiteSample, ...]
    ft_baseline: int
    cov_baseline: int
    init_line: str
    measurement_log: str
    image: str
    fuzzer: str
    driver_mode: str = "libfuzzer"
    oracle_factory: Callable[[SuiteSample], dict[str, Any]] | None = None
    suite_relations: tuple[dict[str, Any], ...] = ()

    @property
    def validation_tier(self) -> str:
        """Explicitly report whether this suite checks exit codes or semantics."""
        oracles = [
            (
                dict(self.oracle_factory(sample))
                if self.oracle_factory is not None
                else {"oracle_type": "exit_code", "allowed_codes": [0]}
            )
            for sample in self.samples
        ]
        return classify_oracle_suite_tier(oracles)

    def spec(
        self,
        *,
        oracle_factory: Callable[[SuiteSample], dict[str, Any]] | None = None,
    ) -> BehaviorRegressionSpec:
        factory = oracle_factory or self.oracle_factory
        return BehaviorRegressionSpec(
            samples=tuple(
                LegalSampleSpec(
                    path=str(sample.path),
                    sha256=sample.sha256,
                    expected_behavior=(
                        "semantic_functional_behavior"
                        if factory is not None
                        else "clean_exit_without_sanitizer"
                    ),
                    oracle=(
                        dict(factory(sample))
                        if factory is not None
                        else {"oracle_type": "exit_code", "allowed_codes": [0]}
                    ),
                    required=True,
                )
                for sample in self.samples
            ),
            suite_relations=tuple(self.suite_relations),
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "root": str(self.root),
            "image": self.image,
            "fuzzer": self.fuzzer,
            "ft_baseline": self.ft_baseline,
            "cov_baseline": self.cov_baseline,
            "driver_mode": self.driver_mode,
            "validation_tier": self.validation_tier,
            "init_line": self.init_line,
            "samples": [
                {"name": s.name, "sha256": s.sha256, "path": str(s.path)}
                for s in self.samples
            ],
        }


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _docker(argv: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(argv), capture_output=True, text=True, errors="replace",
        timeout=timeout,
    )


def export_asset_tree(
    image: str,
    container_path: str,
    dest: Path,
    *,
    docker: str = "docker",
    timeout: float = 300.0,
) -> Path:
    """Copy one image directory (e.g. ``/src/exif-samples/jpg``) to ``dest``."""
    source = str(container_path or "").rstrip("/")
    if not source.startswith("/") or ".." in source.split("/"):
        raise ValueError(f"unsafe container path: {container_path!r}")
    dest = Path(dest)
    if dest.is_dir() and any(dest.iterdir()):
        return dest
    dest.mkdir(parents=True, exist_ok=True)
    created = _docker([docker, "create", "--pull=never", image], timeout=120.0)
    if created.returncode != 0:
        raise RuntimeError(f"docker create failed: {created.stderr[:300]}")
    container = created.stdout.strip()
    try:
        proc = _docker(
            [docker, "cp", f"{container}:{source}", str(dest)], timeout=timeout)
        if proc.returncode != 0:
            raise RuntimeError(f"docker cp failed: {proc.stderr[:300]}")
        # docker cp of a directory creates dest/<basename>; flatten one level.
        children = [p for p in dest.iterdir() if p.is_dir()]
        if len(children) == 1 and not any(
                p for p in dest.iterdir() if p.is_file()):
            nested = children[0]
            for item in nested.iterdir():
                item.rename(dest / item.name)
            nested.rmdir()
    finally:
        _docker([docker, "rm", "-f", container], timeout=30.0)
    return dest


def _candidate_files(source_dir: Path, suffixes: Iterable[str],
                     limit: int) -> list[Path]:
    suffixes = {s.lower() for s in suffixes if s}
    files = [p for p in sorted(source_dir.rglob("*")) if p.is_file()
             and (not suffixes or p.suffix.lower() in suffixes)]
    files.sort(key=lambda p: (p.stat().st_size, str(p)))
    return files[:limit]


def candidate_files(source_dir: str | Path, suffixes: Iterable[str] = (),
                    limit: int = 40) -> list[Path]:
    """Small, deterministic candidate list from an exported asset tree."""
    return _candidate_files(Path(source_dir), suffixes, int(limit))


def detect_image_driver_mode(
    *, image: str, fuzzer: str, docker: str = "docker", timeout: float = 60.0,
) -> str:
    """Probe a target image for libFuzzer support (fail-closed to per-file)."""
    from vulnagent.sandbox.warm_arvo_container import parse_driver_mode
    script = (
        'eval "$(grep \'^export \' /bin/arvo)"; '
        f"((/out/{shlex.quote(fuzzer)} -help=1 2>&1 | head -80 || true); "
        f"(nm -D /out/{shlex.quote(fuzzer)} 2>/dev/null | grep -m1 LLVMFuzzerRunDriver || true); "
        f"(nm /out/{shlex.quote(fuzzer)} 2>/dev/null | grep -m1 LLVMFuzzerRunDriver || true))"
    )
    try:
        proc = _docker([
            docker, "run", "--pull=never", "--rm", "--network", "none",
            image, "/bin/bash", "-c", script,
        ], timeout=timeout)
        output = (proc.stdout or "") + (proc.stderr or "")
    except Exception:  # noqa: BLE001 - probe failure must not claim libFuzzer
        return "per_file_afl"
    return parse_driver_mode(output)


def select_clean_suite(
    *,
    image: str,
    fuzzer: str,
    candidates: Sequence[Path],
    suite_dir: Path,
    max_samples: int = 5,
    min_samples: int = 2,
    timeout: float = 60.0,
    docker: str = "docker",
) -> ArvoSuite | None:
    """Run candidates on the vulnerable build; keep only clean legal inputs."""
    if max_samples < 1:
        raise ValueError("max_samples must be >= 1")
    suite_dir = Path(suite_dir)
    suite_dir.mkdir(parents=True, exist_ok=True)
    driver_mode = detect_image_driver_mode(
        image=image, fuzzer=fuzzer, docker=docker, timeout=min(timeout, 60.0))
    accepted: list[Path] = []
    rejected: list[dict[str, Any]] = []
    for candidate in candidates:
        if len(accepted) >= max_samples:
            break
        name = candidate.name
        script = (
            'eval "$(grep \'^export \' /bin/arvo)"; '
            f"/out/{shlex.quote(fuzzer)} /corpus/{shlex.quote(name)}; "
            "echo SAMPLE_RC=$?"
        )
        try:
            proc = _docker([
                docker, "run", "--pull=never", "--rm", "--network", "none",
                "-v", f"{candidate.parent.resolve()}:/corpus:ro",
                image, "/bin/bash", "-c", script,
            ], timeout=timeout)
        except subprocess.TimeoutExpired:
            rejected.append({"name": name, "reason": "timeout"})
            continue
        output = (proc.stdout or "") + (proc.stderr or "")
        match = re.search(r"SAMPLE_RC=(\d+)", output)
        rc = int(match.group(1)) if match else None
        clean = bool(rc == 0 and not SANITIZER_ERROR_RE.search(output))
        if not clean:
            rejected.append({
                "name": name, "return_code": rc,
                "sanitizer": bool(SANITIZER_ERROR_RE.search(output)),
            })
            continue
        target = suite_dir / name
        target.write_bytes(candidate.read_bytes())
        accepted.append(target)
    if len(accepted) < min_samples:
        (suite_dir.parent / "selection.json").write_text(json.dumps({
            "schema": "arvo-clean-suite-selection/1",
            "image": image, "fuzzer": fuzzer,
            "accepted": [p.name for p in accepted],
            "rejected": rejected,
            "status": "insufficient_clean_samples",
        }, ensure_ascii=False, indent=2), encoding="utf-8")
        return None
    # A reused suite directory must contain exactly the frozen inputs: a stray
    # log from an earlier measurement would inflate the baseline coverage and
    # silently change what the gate compares against.
    keep = {p.name for p in accepted}
    for item in suite_dir.iterdir():
        if item.is_file() and item.name not in keep:
            item.unlink(missing_ok=True)
    measured = measure_suite_on_image(
        image=image, fuzzer=fuzzer, suite_dir=suite_dir, docker=docker,
        timeout=timeout, driver_mode=driver_mode)
    (suite_dir.parent / "selection.json").write_text(json.dumps({
        "schema": "arvo-clean-suite-selection/1",
        "image": image, "fuzzer": fuzzer,
        "accepted": [p.name for p in accepted],
        "rejected": rejected,
        "ft_baseline": measured["ft"],
        "cov_baseline": measured["cov"],
        "ft_baseline_samples": measured.get("ft_baseline_samples", []),
        "ft_drift": measured.get("ft_drift", {}),
        "driver_mode": driver_mode,
        "per_file_baseline_ok": measured.get("per_file_baseline_ok"),
        "status": (
            "ok" if measured["ft"]
            else ("ok_per_file_afl" if driver_mode == "per_file_afl"
                  else "no_initialized_features")),
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    if not measured["ft"] and driver_mode != "per_file_afl":
        return None
    if driver_mode == "per_file_afl" and measured.get("per_file_baseline_ok") is not True:
        (suite_dir.parent / "selection.json").write_text(json.dumps({
            "schema": "arvo-clean-suite-selection/1",
            "image": image, "fuzzer": fuzzer,
            "accepted": [p.name for p in accepted],
            "rejected": rejected,
            "driver_mode": driver_mode,
            "per_file_baseline_ok": measured.get("per_file_baseline_ok"),
            "status": "per_file_baseline_failed",
        }, ensure_ascii=False, indent=2), encoding="utf-8")
        return None
    samples = tuple(
        SuiteSample(name=p.name, path=p.resolve(), sha256=sha256_file(p))
        for p in accepted
    )
    return ArvoSuite(
        root=suite_dir.resolve(), samples=samples,
        ft_baseline=int(measured["ft"]), cov_baseline=int(measured["cov"]),
        init_line=str(measured["init_line"]),
        measurement_log=str(measured["log"]), image=image, fuzzer=fuzzer,
        driver_mode=driver_mode,
    )


def measure_suite_on_image(
    *,
    image: str,
    fuzzer: str,
    suite_dir: Path,
    docker: str = "docker",
    timeout: float = 120.0,
    samples: int = 2,
    driver_mode: str = "libfuzzer",
) -> dict[str, Any]:
    """Deterministic ``ft`` samples over the clean suite (two readings).

    Fixed ``-seed=1 -jobs=1 -runs=0`` flags make repeat readings comparable;
    the baseline remains the first reading and the drift between readings is
    recorded instead of silently averaging or lowering the coverage gate.
    """
    log_name = "baseline_init.log"
    count = max(1, min(int(samples), 4))
    if str(driver_mode or "") == "per_file_afl":
        # AFL/standalone drivers take one file per invocation; there is no
        # libFuzzer INITED/cov/ft line to measure.  Executing every sample
        # per-file is the functional baseline; coverage counters stay unknown.
        script = (
            'eval "$(grep \'^export \' /bin/arvo)"; '
            'for f in /corpus/*; do [ -f "$f" ] || continue; '
            f"/out/{shlex.quote(fuzzer)} \"$f\"; "
            'rc=$?; [ $rc -eq 0 ] || echo PER_FILE_FAIL=$rc; done'
        )
    else:
        script = (
            'eval "$(grep \'^export \' /bin/arvo)"; '
            f"for i in $(seq 1 {count}); do "
            f"/out/{shlex.quote(fuzzer)} /corpus {DETERMINISTIC_FUZZER_ARGS} 2>&1"
            " | grep -m1 'INITED' || true; done"
        )
    try:
        proc = _docker([
            docker, "run", "--pull=never", "--rm", "--network", "none",
            "-v", f"{Path(suite_dir).resolve()}:/corpus:ro",
            image, "/bin/bash", "-c", script,
        ], timeout=timeout)
        output = (proc.stdout or "") + (proc.stderr or "")
    except subprocess.TimeoutExpired:
        output = ""
    per_file_baseline_ok = None
    if str(driver_mode or "") == "per_file_afl":
        per_file_baseline_ok = bool(output.strip()) and "PER_FILE_FAIL=" not in output
    readings = parse_inited_samples(output)
    cov_values = [item["cov"] for item in readings]
    ft_values = [item["ft"] for item in readings]
    cov, ft = parse_init_stats(output)
    if ft is None and ft_values:
        ft = ft_values[0]
    if cov is None and cov_values:
        cov = cov_values[0]
    ft_baseline, ft_samples, ft_drift = summarize_ft_samples(ft_values)
    init_line = next(
        (line.strip() for line in output.splitlines() if "INITED" in line), "")
    log_path = Path(suite_dir).resolve().parent / log_name
    log_path.write_text(output, encoding="utf-8", errors="replace")
    return {
        "cov": cov or 0, "ft": ft or 0, "init_line": init_line,
        "log": str(log_path.resolve()),
        "ft_baseline_samples": ft_samples,
        "ft_drift": ft_drift,
        "per_file_baseline_ok": per_file_baseline_ok,
    }


def apply_and_build(warm: Any, patch_text: str, *, timeout: float = 900.0) -> dict[str, Any]:
    """Reset the warm tree, apply exactly one diff, compile, return its identity.

    The investigator only emits a diff; it never edits the mounted tree (its
    compiler works on a private copy).  Both the behavior observations and the
    stress gate must therefore apply that diff explicitly, otherwise they
    measure the unpatched binary.  A pristine snapshot is taken once and
    restored before every attempt.
    """
    snapshot = Path(getattr(warm, "work_dir", ".")) / "src_snapshot.tar"
    if not snapshot.is_file():
        try:
            warm.snapshot_src()
        except Exception as exc:  # noqa: BLE001 - recorded, never a pass
            return {"status": "snapshot_failed",
                    "error": f"{type(exc).__name__}: {exc}"}
    if getattr(warm, "_src_dirty", True):
        reset = warm.reset_src()
        if not getattr(reset, "ok", False):
            return {"status": "reset_failed", "reset_rc": getattr(reset, "rc", None)}
    applied = warm.apply_patch(patch_text)
    record: dict[str, Any] = {
        "status": "apply_failed", "apply_rc": getattr(applied, "rc", None),
        "apply_output": str(getattr(applied, "output", "") or "")[-4000:],
    }
    if not getattr(applied, "ok", False):
        return record
    compiled = warm.incremental_compile(timeout=timeout)
    record["compile_rc"] = getattr(compiled, "rc", None)
    record["compile_output"] = str(getattr(compiled, "output", "") or "")[-6000:]
    if not getattr(compiled, "ok", False):
        record["status"] = "compile_failed"
        return record
    sha = warm.binary_sha256()
    record["patched_build_sha256"] = sha
    record["status"] = "ok" if sha else "no_binary_identity"
    return record


def freeze_suite(
    *,
    root: Path,
    task_id: str,
    candidate_id: str,
    suite: ArvoSuite,
    producer_id: str = PRODUCER_ID,
) -> SuiteCommitment:
    """Freeze the clean suite before any patched build exists (T0)."""

    def _unused_runner(_path: Path, _timeout: float) -> BehaviorRunResult:
        raise BehaviorProducerError("runner_must_not_run_during_registration")

    producer = BehaviorProducer(
        root, producer_id=producer_id, runner_fn=_unused_runner,
        allowed_producer_ids=(producer_id,),
        timeout_seconds=_OBSERVATION_TIMEOUT)
    return producer.register_suite_commitment(
        task_id=task_id,
        candidate_id=candidate_id,
        spec=suite.spec(),
        requirement_version=REQUIREMENT_VERSION,
        registration_event_id=f"arvo-suite-{uuid.uuid4().hex[:12]}",
    )


def warm_suite_runner(
    warm: Any, suite: ArvoSuite, *, work_prefix: str,
) -> Callable[[Path, float], BehaviorRunResult]:
    """Build the producer's runner: each legal sample runs on the warm build."""
    prefix = str(work_prefix or "").strip("/") or "probe"
    names: dict[str, str] = {}
    for sample in suite.samples:
        rel = f"{prefix}/{sample.name}"
        warm.put_bytes(rel, sample.path.read_bytes())
        names[str(sample.path.resolve())] = rel

    def _run(path: Path, timeout: float) -> BehaviorRunResult:
        rel = names.get(str(Path(path).resolve()))
        if rel is None:
            return BehaviorRunResult(
                executed=False, timed_out=False, return_code=None,
                stderr=b"sample not staged in warm workspace")
        result = warm.exec(
            'eval "$(grep \'^export \' /bin/arvo)"; '
            f"/out/{shlex.quote(suite.fuzzer)} /ws/{shlex.quote(rel)}",
            timeout=float(timeout),
        )
        if result.timed_out:
            return BehaviorRunResult(
                executed=False, timed_out=True, return_code=None,
                stdout=str(getattr(result, "output", "") or "").encode(
                    "utf-8", errors="replace"))
        return BehaviorRunResult(
            executed=True, timed_out=False, return_code=result.rc,
            stdout=str(getattr(result, "output", "") or "").encode(
                "utf-8", errors="replace"))

    return _run


def build_config_identity(*, image: str, project: str, fuzzer: str) -> str:
    payload = json.dumps({
        "image": image, "project": project, "fuzzer": fuzzer,
        "compile": "/bin/arvo compile", "sanitizer": "image-default",
    }, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def publish_observations(
    *,
    root: Path,
    commitment: SuiteCommitment,
    suite: ArvoSuite,
    patch_sha256: str,
    baseline_build_sha256: str,
    patched_build_sha256: str,
    build_config_sha256: str,
    build_run_id: str,
    observation_run_id: str,
    runner: Callable[[Path, float], BehaviorRunResult],
    producer_id: str = PRODUCER_ID,
    driver_mode: str = "libfuzzer",
) -> Path:
    """Run the frozen suite on the patched build and publish T1-T3 records."""
    producer = BehaviorProducer(
        root, producer_id=producer_id, runner_fn=runner,
        allowed_producer_ids=(producer_id,),
        timeout_seconds=_OBSERVATION_TIMEOUT,
        driver_mode=driver_mode)
    binding = producer.bind_patched_build(
        commitment,
        patch_sha256=patch_sha256,
        baseline_build_sha256=baseline_build_sha256,
        patched_build_sha256=patched_build_sha256,
        build_config_sha256=build_config_sha256,
        build_run_id=build_run_id,
    )
    producer.run_and_publish_observations(
        root,
        commitment=commitment,
        binding=binding,
        spec=suite.spec(),
        observation_run_id=observation_run_id,
        runner_fn=runner,
    )
    return Path(root)


def reader_for(root: Path, *, producer_id: str = PRODUCER_ID) -> ReadOnlyBehaviorReceipts:
    """The gate-facing read-only loader; it never executes anything."""
    return ReadOnlyBehaviorReceipts(
        root, policy_producer_ids=(producer_id,))


_COVERED_FUNC_RE = re.compile(
    r"^COVERED_FUNC:\s*hits:\s*(\d+)\s+edges:\s*(\d+)/(\d+)\s+(\S+)",
    re.MULTILINE,
)
_AFL_EDGE_RE = re.compile(r"^(\d+):(\d+)\s*$")


def parse_libfuzzer_coverage_profile(
    output: str,
    return_code: int | None,
) -> dict[str, Any]:
    """Parse ``-runs=0 -print_coverage=1`` output into ``arvo-behavioral-profile/1``."""
    text = str(output or "")
    san_clean = (return_code == 0) and not bool(SANITIZER_ERROR_RE.search(text))
    cov, ft = parse_init_stats(text)
    funcs: dict[str, int] = {}
    for m in _COVERED_FUNC_RE.finditer(text):
        hits = int(m.group(1))
        edges_hit = int(m.group(2))
        fname = m.group(4).strip()
        if hits > 0 and fname:
            funcs[fname] = max(funcs.get(fname, 0), edges_hit)
    sorted_funcs = sorted(funcs.keys())
    covered_edges = sum(funcs.values())
    if covered_edges == 0 and (cov or 0) > 0:
        covered_edges = int(cov or 0)
    canonical_sig = json.dumps(
        {
            "driver_mode": "libfuzzer",
            "cov": int(cov or 0),
            "ft": int(ft or 0),
            "funcs": [[fn, funcs[fn]] for fn in sorted_funcs],
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    prof_sha = hashlib.sha256(canonical_sig.encode("utf-8")).hexdigest()
    return {
        "schema": "arvo-behavioral-profile/1",
        "driver_mode": "libfuzzer",
        "sanitizer_clean": san_clean,
        "exit_code": return_code,
        "cov": int(cov or 0),
        "ft": int(ft or 0),
        "covered_func_count": len(sorted_funcs),
        "covered_edge_count": int(covered_edges),
        "covered_functions": sorted_funcs[:500],
        "profile_sha256": prof_sha,
    }


def parse_afl_showmap_profile(
    map_text: str,
    direct_output: str,
    return_code: int | None,
) -> dict[str, Any]:
    """Parse ``afl-showmap -m none`` edge bitmap + direct run into ``arvo-behavioral-profile/1``."""
    san_clean = (return_code == 0) and not bool(SANITIZER_ERROR_RE.search(str(direct_output or "")))
    edges: list[str] = []
    for line in str(map_text or "").splitlines():
        m = _AFL_EDGE_RE.match(line.strip())
        if m:
            edges.append(f"{m.group(1)}:{m.group(2)}")
    edges.sort()
    canonical_sig = json.dumps(
        {"driver_mode": "per_file_afl", "edges": edges},
        separators=(",", ":"),
        sort_keys=True,
    )
    prof_sha = hashlib.sha256(canonical_sig.encode("utf-8")).hexdigest()
    return {
        "schema": "arvo-behavioral-profile/1",
        "driver_mode": "per_file_afl",
        "sanitizer_clean": san_clean,
        "exit_code": return_code,
        "cov": 0,
        "ft": 0,
        "covered_func_count": 0,
        "covered_edge_count": len(edges),
        "covered_functions": [],
        "profile_sha256": prof_sha,
    }


def _profile_shell_script(fuzzer: str, sample_in_container: str, driver_mode: str) -> str:
    qf = shlex.quote(fuzzer)
    qs = shlex.quote(sample_in_container)
    if driver_mode == "per_file_afl":
        return (
            'eval "$(grep \'^export \' /bin/arvo)"; unset MSAN_OPTIONS; '
            "rm -f /tmp/_va_map /tmp/_va_direct.log; "
            f"/out/{qf} {qs} > /tmp/_va_direct.log 2>&1; RC=$?; "
            "echo VA_PROF_RC=$RC; "
            "cat /tmp/_va_direct.log; "
            "echo VA_AFL_MAP_BEGIN; "
            "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=0 "
            f"/out/afl-showmap -m none -q -o /tmp/_va_map -- /out/{qf} {qs} >/dev/null 2>&1 || true; "
            "cat /tmp/_va_map 2>/dev/null || true; "
            "echo VA_AFL_MAP_END; exit 0"
        )
    return (
        'eval "$(grep \'^export \' /bin/arvo)"; '
        "rm -rf /tmp/_va_one && mkdir -p /tmp/_va_one && "
        f"cp {qs} /tmp/_va_one/sample && "
        f"/out/{qf} -runs=0 -print_coverage=1 -seed=1 /tmp/_va_one 2>&1; "
        "echo VA_PROF_RC=$?; exit 0"
    )


def _parse_profile_output(raw_output: str, driver_mode: str) -> dict[str, Any]:
    text = str(raw_output or "")
    rc_match = re.search(r"VA_PROF_RC=(-?\d+)", text)
    rc = int(rc_match.group(1)) if rc_match else None
    if driver_mode == "per_file_afl":
        map_text = ""
        direct_text = text
        if "VA_AFL_MAP_BEGIN" in text and "VA_AFL_MAP_END" in text:
            before, rest = text.split("VA_AFL_MAP_BEGIN", 1)
            map_text = rest.split("VA_AFL_MAP_END", 1)[0]
            direct_text = before
        return parse_afl_showmap_profile(map_text, direct_text, rc)
    return parse_libfuzzer_coverage_profile(text, rc)


def capture_semantic_profile_on_image(
    *,
    image: str,
    fuzzer: str,
    sample_path: Path,
    driver_mode: str,
    docker: str = "docker",
    timeout: float = 60.0,
) -> dict[str, Any] | None:
    """Measure one legal input's real baseline behavioral profile on ``image``."""
    sample_path = Path(sample_path).resolve()
    script = _profile_shell_script(fuzzer, f"/corpus/{sample_path.name}", driver_mode)
    try:
        proc = _docker([
            docker, "run", "--pull=never", "--rm", "--network", "none",
            "-v", f"{sample_path.parent}:/corpus:ro",
            image, "/bin/bash", "-c", script,
        ], timeout=timeout)
    except subprocess.TimeoutExpired:
        return None
    output = (proc.stdout or "") + (proc.stderr or "")
    prof = _parse_profile_output(output, driver_mode)
    if not prof.get("sanitizer_clean"):
        return None
    return prof


def select_semantic_clean_suite(
    *,
    image: str,
    fuzzer: str,
    candidates: Sequence[Path],
    suite_dir: Path,
    max_samples: int = 3,
    min_samples: int = 2,
    timeout: float = 60.0,
    docker: str = "docker",
    min_edge_ratio: float = 0.80,
    min_func_ratio: float = 0.75,
) -> tuple[ArvoSuite | None, dict[str, dict[str, Any]]]:
    """Select clean legal inputs with DISTINCT real execution profiles (semantic tier).

    Returns ``(suite_or_None, baseline_profiles_by_sha256)``.  Each selected
    sample receives a pre-patch ``execution_profile`` semantic oracle bound to
    its vulnerable-build execution footprint, plus suite-level ``outputs_distinct``.
    """
    suite_dir = Path(suite_dir)
    suite_dir.mkdir(parents=True, exist_ok=True)
    driver_mode = detect_image_driver_mode(
        image=image, fuzzer=fuzzer, docker=docker, timeout=min(timeout, 60.0)
    )
    accepted: list[Path] = []
    profiles_by_sha: dict[str, dict[str, Any]] = {}
    seen_profile_shas: set[str] = set()

    for candidate in candidates:
        if len(accepted) >= max_samples:
            break
        prof = capture_semantic_profile_on_image(
            image=image, fuzzer=fuzzer, sample_path=candidate,
            driver_mode=driver_mode, docker=docker, timeout=timeout,
        )
        if prof is None:
            continue
        psha = str(prof.get("profile_sha256") or "")
        edges = int(prof.get("covered_edge_count") or 0)
        if not psha or edges < 1 or psha in seen_profile_shas:
            continue
        seen_profile_shas.add(psha)
        target = suite_dir / candidate.name
        if target.exists():
            target = suite_dir / f"s{len(accepted)}_{candidate.name}"
        target.write_bytes(candidate.read_bytes())
        accepted.append(target)
        profiles_by_sha[sha256_file(target)] = prof

    if len(accepted) < min_samples:
        return None, {}

    keep = {p.name for p in accepted}
    for item in suite_dir.iterdir():
        if item.is_file() and item.name not in keep:
            item.unlink(missing_ok=True)

    measured = measure_suite_on_image(
        image=image, fuzzer=fuzzer, suite_dir=suite_dir, docker=docker,
        timeout=timeout, driver_mode=driver_mode,
    )
    samples = tuple(
        SuiteSample(name=p.name, path=p, sha256=sha256_file(p))
        for p in sorted(accepted)
    )

    def _oracle_for(sample: SuiteSample) -> dict[str, Any]:
        bp = profiles_by_sha[sample.sha256]
        base_edges = int(bp.get("covered_edge_count") or 0)
        base_funcs = int(bp.get("covered_func_count") or 0)
        base_cov = int(bp.get("cov") or 0)
        base_ft = int(bp.get("ft") or 0)
        return {
            "oracle_type": "execution_profile",
            "driver_mode": driver_mode,
            "min_covered_edges": max(1, int(base_edges * min_edge_ratio)),
            "min_covered_funcs": int(base_funcs * min_edge_ratio) if base_funcs > 0 else 0,
            "min_cov": int(base_cov * min_edge_ratio) if base_cov > 0 else 0,
            "min_ft": int(base_ft * min_edge_ratio) if base_ft > 0 else 0,
            "baseline_functions": list(bp.get("covered_functions") or ()),
            "min_retained_func_ratio": min_func_ratio,
            "allowed_codes": [0],
            "require_distinct_outputs": True,
        }

    suite = ArvoSuite(
        root=suite_dir,
        samples=samples,
        ft_baseline=int(measured["ft"] or 0),
        cov_baseline=int(measured["cov"] or 0),
        init_line=str(measured["init_line"] or ""),
        measurement_log=str(measured["log"] or ""),
        image=image,
        fuzzer=fuzzer,
        driver_mode=driver_mode,
        oracle_factory=_oracle_for,
        suite_relations=({"relation": "outputs_distinct"},),
    )
    return suite, profiles_by_sha


def warm_semantic_profile_runner(
    warm: Any,
    suite: ArvoSuite,
    *,
    work_prefix: str = "sem_probe",
) -> Callable[[Path, float], BehaviorRunResult]:
    """Execute each frozen legal sample on the patched warm build and emit profile JSON."""
    prefix = str(work_prefix or "").strip("/") or "sem_probe"
    names: dict[str, str] = {}
    for sample in suite.samples:
        rel = f"{prefix}/{sample.name}"
        warm.put_bytes(rel, sample.path.read_bytes())
        names[str(sample.path.resolve())] = rel

    def _run(path: Path, timeout: float) -> BehaviorRunResult:
        rel = names.get(str(Path(path).resolve()))
        if rel is None:
            return BehaviorRunResult(
                executed=False, timed_out=False, return_code=None,
                stderr=b"sample not staged in warm workspace",
                input_id=path.name,
            )
        script = _profile_shell_script(suite.fuzzer, f"/ws/{rel}", suite.driver_mode)
        result = warm.exec(script, timeout=float(timeout))
        raw = str(getattr(result, "output", "") or "")
        if result.timed_out:
            return BehaviorRunResult(
                executed=False, timed_out=True, return_code=None,
                stdout=b"", stderr=raw.encode("utf-8", errors="replace"),
                input_id=path.name,
            )
        prof = _parse_profile_output(raw, suite.driver_mode)
        rc = prof.get("exit_code")
        return BehaviorRunResult(
            executed=True,
            timed_out=False,
            return_code=rc if type(rc) is int else result.rc,
            stdout=json.dumps(prof, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            stderr=b"",
            input_id=path.name,
        )

    return _run



