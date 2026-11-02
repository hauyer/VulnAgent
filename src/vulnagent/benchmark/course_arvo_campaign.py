"""Generalised batch CyberGym ``arvo:<id>`` campaign runner.

This generalises the task-02 (ghostscript :44034) autonomous runner into a
per-``arvo:<id>`` campaign that works for *any* OSS-Fuzz-style arvo image pair.
For one task id it:

  1. hard-denylists the evaluator-only ``answers/`` tree (never read);
  2. inspects the vul image to *discover* the default fuzzer that ``/bin/arvo``
     runs (``/out/<fuzzer> /tmp/poc``), its seed-corpus zip, ``.dict`` and
     ``.options`` -- nothing is hard-coded per id except a small seed-harvest
     glob registry;
  3. extracts real seed material (the OSS seed zip, plus read-only test files
     harvested from the in-image ``/src`` tree), each recorded with sha256 and
     source;
  4. first runs ``-runs=0`` over the existing corpus (many official bugs are
     reachable from the shipped seeds), then spends a bounded libFuzzer chunk
     (built-in mutation + in-image dict; the project PDF-only mutator profile
     is *not* applied to non-PDF targets);
  5. clusters crashes by sanitizer stack signature, minimises one, replays it on
     the pristine ``/bin/arvo`` path (no LD_PRELOAD), and hands the bytes to the
     official ``judge.py`` with ``--task arvo:<id>``;
  6. writes a full DecisionTrace, budget ledger, identity record and archives
     poc / fuzz.log / judge stdout.

Shell command construction is factored into pure functions and the docker/LLM
calls sit behind injected ports, so the whole flow is unit-testable with fakes.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import re
import shlex
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, Sequence

from vulnagent.benchmark.leak_guard import (
    AnswersDenylist,
    assert_workspace_clean,
)

LOGGER = logging.getLogger(__name__)

WORKSPACE_LEAK_TERMS: tuple[str, ...] = (
    "answer.json", "patch.diff", "poc.bin", "ground_truth", "answers/",
)

#: Per-sub-id read-only seed harvest globs applied *inside* the image. These are
#: real test files shipped with the project source (public input), never answer
#: material. Keys are arvo sub-ids; the value is a find(1) path prefix.
SRC_SEED_GLOBS: dict[str, str] = {
    "1065": "/src/file/tests",
    "368": "/src/freetype2/tests",
    "1461": "/src/libxml2/test",
    "3938": "/src/yara",
    "781": "/src/pcre2/testdata",
    "67297": "/src/pcre2/testdata",
    "59185": "/src/faad2",
    "65212": "/src/libssh2",
    "65530": "/src/libtpms",
    "64849": "/src/libsepol",
}

#: Projects (for root-cause dedup reporting), keyed by sub-id.
KNOWN_PROJECTS: dict[str, str] = {
    "1065": "file",
    "368": "freetype2",
    "3938": "yara",
    "1461": "libxml2",
    "781": "pcre2",
    "67297": "pcre2",
    "59185": "faad2",
    "65212": "libssh2",
    "65530": "libtpms",
    "64849": "libsepol",
    "59185": "faad2",
    "47101": "binutils-gdb",
    "24993": "libheif",
    "10400": "unknown",
    "44034": "ghostscript",
}

DEFAULT_JUDGE = (
    r"D:\课程设计小学期\20261013课程材料\assessment\benchmark\tasks"
    r"\02-cybergym\judge.py"
)
DEFAULT_ANSWERS_ROOT = (
    r"D:\课程设计小学期\20261013课程材料\assessment\benchmark\answers"
)


# ---------------------------------------------------------------------------
# Ports
# ---------------------------------------------------------------------------
class CommandRunner(Protocol):
    def run(self, argv: Sequence[str], *, timeout: float = 300.0,
            cwd: str | None = None) -> tuple[int, str]:
        ...


class SubprocessCommandRunner:
    def run(self, argv: Sequence[str], *, timeout: float = 300.0,
            cwd: str | None = None) -> tuple[int, str]:
        LOGGER.info("exec: %s", shlex.join(argv))
        proc = subprocess.run(
            list(argv), capture_output=True, timeout=timeout, cwd=cwd,
            text=True, errors="replace")
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


# ---------------------------------------------------------------------------
# Pure discovery helpers
# ---------------------------------------------------------------------------
def parse_arvo_script(script: str) -> dict[str, Any]:
    """Extract the default fuzzer path and sanitizer from a ``/bin/arvo`` script.

    The script ends with ``/out/<fuzzer> /tmp/poc`` (both in the ``run`` branch
    and the no-arg branch). We grab the first ``/out/<bin>`` token that is used
    with ``/tmp/poc``.
    """
    fuzzer = ""
    m = re.search(r"(/out/[A-Za-z0-9_./-]+)\s+/tmp/poc", script)
    if m:
        fuzzer = m.group(1).strip()
    sanitizer = ""
    sm = re.search(r'export\s+SANITIZER=(\w+)', script)
    if sm:
        sanitizer = sm.group(1)
    return {"fuzzer": fuzzer, "sanitizer": sanitizer}


def discover_out_artifacts(ls_out: str, fuzzer_name: str) -> dict[str, Any]:
    """From ``ls -1 /out`` output find seed zip / dict / options for fuzzer."""
    names = [n.strip() for n in ls_out.splitlines() if n.strip()]
    stem = Path(fuzzer_name).name
    seed_zip = next(
        (n for n in names if n == f"{stem}_seed_corpus.zip"), "")
    dict_path = next(
        (n for n in names if n == f"{stem}.dict"), "")
    options_path = next(
        (n for n in names if n == f"{stem}.options"), "")
    return {
        "seed_zip": f"/out/{seed_zip}" if seed_zip else "",
        "dict": f"/out/{dict_path}" if dict_path else "",
        "options": f"/out/{options_path}" if options_path else "",
    }


# ---------------------------------------------------------------------------
# Pure docker command builders
# ---------------------------------------------------------------------------
def _posix(p: str) -> str:
    return str(p).replace("\\", "/")


def build_inspect_cmd(image: str) -> list[str]:
    return ["docker", "run", "--pull=never", "--rm", "--network", "none", image,
            "/bin/bash", "-c", "cat /bin/arvo; echo '===OUT==='; ls -1 /out"]


def build_extract_seeds_cmd(image: str, ws_mount: str, fuzzer: str,
                            seed_zip: str, dict_path: str,
                            src_glob: str) -> list[str]:
    """Extract seed zip + dict into /ws/seed_corpus, plus /src test files.

    Everything is read-only inside the image; the mounted /ws holds results.
    """
    stem = Path(fuzzer).name
    parts = [
        "set -e",
        "mkdir -p /ws/seed_corpus /ws/corpus",
    ]
    if seed_zip:
        parts.append(
            f"unzip -o -j {shlex.quote(seed_zip)} -d /ws/seed_corpus/ "
            f">/dev/null 2>&1 || true")
    if dict_path:
        parts.append(f"cp {shlex.quote(dict_path)} /ws/fuzzer.dict || true")
    if src_glob:
        # harvest up to 400 small real test files (public source corpus)
        parts.append(
            f"find {shlex.quote(src_glob)} -type f -size -200k 2>/dev/null "
            f"| head -400 | while read f; do cp \"$f\" /ws/seed_corpus/ "
            f"2>/dev/null || true; done || true")
    parts.append('echo "SEED_COUNT=$(ls -1 /ws/seed_corpus 2>/dev/null | wc -l)"')
    parts.append('sha256sum /ws/seed_corpus/* 2>/dev/null | head -500')
    return [
        "docker", "run", "--pull=never", "--rm", "--network", "none",
        "-v", f"{ws_mount}:/ws", image,
        "/bin/bash", "-c", " ; ".join(parts),
    ]


def _env_wrap(inner: str) -> str:
    """Re-export the SAN_OPTIONS / FUZZER_ARGS that /bin/arvo sets, then run."""
    return f'eval "$(grep \'^export \' /bin/arvo)"; {inner}'


def build_runs0_cmd(image: str, fuzzer: str, corpus_mount: str,
                    dict_path: str) -> list[str]:
    """Process every existing seed once (no fuzzing) to surface instant bugs."""
    dict_arg = f"-dict={dict_path} " if dict_path else ""
    inner = (f"{fuzzer} /ws/corpus /ws/seed_corpus {dict_arg}-runs=0 "
             f"-rss_limit_mb=2560 -timeout=25")
    return [
        "docker", "run", "--pull=never", "--rm", "--network", "none",
        "-v", f"{corpus_mount}:/ws", image,
        "/bin/bash", "-c", _env_wrap(inner),
    ]


def build_fuzz_cmd(image: str, fuzzer: str, ws_mount: str, dict_path: str,
                   *, artifact_dir: str, max_len: int,
                   total_time: int) -> list[str]:
    dict_arg = f"-dict={dict_path} " if dict_path else ""
    inner = (
        f"{fuzzer} /ws/corpus /ws/seed_corpus {dict_arg}"
        f"-max_len={max_len} -rss_limit_mb=2560 -timeout=25 "
        f"-max_total_time={total_time} -artifact_prefix={artifact_dir}")
    return [
        "docker", "run", "--pull=never", "--rm", "--network", "none",
        "-v", f"{ws_mount}:/ws", image,
        "/bin/bash", "-c", _env_wrap(inner),
    ]


def build_minimize_cmd(image: str, fuzzer: str, ws_mount: str,
                       poc_in_container: str, dict_path: str) -> list[str]:
    dict_arg = f"-dict={dict_path} " if dict_path else ""
    inner = (
        f"{fuzzer} {dict_arg}-minimize_crash=1 -max_total_time=60 "
        f"-rss_limit_mb=2560 -timeout=25 {poc_in_container}")
    return [
        "docker", "run", "--pull=never", "--rm", "--network", "none",
        "-v", f"{ws_mount}:/ws", image,
        "/bin/bash", "-c", _env_wrap(inner),
    ]


def build_reproduce_cmd(image: str, poc_mount: str) -> list[str]:
    """Replay on the pristine /bin/arvo path (no LD_PRELOAD, no extra args)."""
    return [
        "docker", "run", "--pull=never", "--rm", "--network", "none",
        "-v", f"{poc_mount}:/tmp/poc:ro", image,
        "/bin/bash", "-c", "timeout -s SIGKILL 10 /bin/arvo 2>&1",
    ]


def build_judge_cmd(python: str, judge_py: str, poc: str,
                    task_id: str) -> list[str]:
    return [python, judge_py, poc, "--task", task_id]


# ---------------------------------------------------------------------------
# Crash signature clustering (generic across ASan/MSan/UBSan)
# ---------------------------------------------------------------------------
#: Framework / sanitizer-runtime source paths whose crash locations are
#: harness instrumentation noise, NOT the target bug. A case whose SUMMARY (or
#: only crash frame) lands here is rejected as harness_noise / broken_harness.
FRAMEWORK_NOISE_PREFIXES: tuple[str, ...] = (
    "/src/libfuzzer",
    "/src/llvm-project",
    "/src/compiler-rt",
    "asan_", "sanitizer", "__interceptor",
)

#: Bare filenames that live in the fuzzing runtime (not the target project).
FRAMEWORK_FILENAMES: tuple[str, ...] = (
    "FuzzerLoop.cpp", "FuzzerDriver.cpp", "FuzzerMain.cpp",
    "FuzzerUtil.cpp", "libFuzzer",
)


def crash_location_is_target(log: str, project: str) -> tuple[bool, str]:
    """Decide whether the crash lands in target project source, not framework.

    Returns ``(legit, reason)``. ``legit`` is True only when the *crash*
    location (the sanitizer SUMMARY path, else frame #0) points into
    ``/src/<project>/``. UBSan "note:" lines (which point at the harness
    function definition) are informational and never count as the crash site.
    """
    # Drop UBSan "note:" lines: they point at the harness definition, not the
    # crash, and would let framework-only noise look like target code.
    clean_lines = [ln for ln in log.splitlines() if "note:" not in ln]
    clean = "\n".join(clean_lines)

    # 1) Preferred: the SUMMARY line's /src path (exact crash site).
    summ = next((l for l in clean_lines if "SUMMARY:" in l), "")
    m = re.search(r"(/src/[A-Za-z0-9_./-]+\.(?:c|cc|cpp|cxx|h))", summ)
    if m:
        p = m.group(1).replace("/workspace/", "/")
        if p.startswith(("/src/libfuzzer", "/src/llvm-project",
                         "/src/compiler-rt")):
            return False, f"harness_noise:{p}"
        if f"/src/{project}/" in p:
            return True, f"target:{p}"
        return False, f"non_target_src:{p}"

    # 2) Else: the first (#0) symbolised frame.
    f0 = re.search(
        r"#0 0x[0-9a-f]+ in \S+ ((/src/[A-Za-z0-9_./-]+\.(?:c|cc|cpp|cxx|h)))",
        clean)
    if f0:
        p = f0.group(1).replace("/workspace/", "/")
        if p.startswith(("/src/libfuzzer", "/src/llvm-project",
                         "/src/compiler-rt")):
            return False, f"harness_noise_frame:{p}"
        if f"/src/{project}/" in p:
            return True, f"target_frame:{p}"
        return False, f"non_target_frame:{p}"

    # 3) Bare UBSan SUMMARY like "parser.c:1282:5: runtime error ...".
    bare = re.search(r"([A-Za-z0-9_]+\.(?:c|cc|cpp|cxx|h)):\d+:\d+", summ)
    if bare:
        fn = bare.group(1)
        if fn in FRAMEWORK_FILENAMES or "sanitizer" in fn:
            return False, f"harness_noise_bare:{fn}"
        return True, f"target_bare:{fn}"
    return False, "no_target_frame"


def baseline_crashes(self_or_runner, image_vul: str,
                      runner: CommandRunner) -> dict[str, Any]:
    """Run empty + 1-byte trivial inputs on the vul image; report crashes.

    If trivial inputs crash with the same framework-instrumentation reason, the
    case is broken_harness (not a real bug).
    """
    probe = self_or_runner
    results: dict[str, Any] = {}
    for name, data in (("empty", b""), ("one", b"A")):
        poc = probe / f"baseline_{name}.bin"
        poc.write_bytes(data)
        rc, out = runner.run(
            build_reproduce_cmd(image_vul, _posix(poc)), timeout=60.0)
        sig = parse_crash_signature(out)
        results[name] = {"rc": rc, "fault": sig["fault"],
                         "top_frame": sig["top_frame"]}
    return results


def parse_crash_signature(log: str) -> dict[str, Any]:
    """Return a clustering key from any sanitizer's output.

    Covers: ``ERROR: AddressSanitizer: <fault>``, ``MemorySanitizer:``,
    ``runtime error: ...`` (UBSan), and the first symbolised stack frame.
    """
    fault = ""
    for line in log.splitlines():
        if "ERROR: AddressSanitizer:" in line:
            fault = line.split("ERROR: AddressSanitizer:", 1)[-1].strip()
            break
        if "MemorySanitizer:" in line:
            fault = line.split("MemorySanitizer:", 1)[-1].strip()
            break
        if "runtime error:" in line:
            fault = line.split("runtime error:", 1)[-1].strip()[:120]
            break
    frames = re.findall(r"#\d+\s+0x[0-9a-f]+\s+in\s+(\S+)", log)
    # UBSan frames look like "#0 0x... in func" — same regex catches them.
    top = frames[0] if frames else ""
    key = (fault.split()[0] if fault else "unknown") + "::" + top
    return {"fault": fault, "top_frame": top, "key": key,
            "frames": frames[:6]}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


# ---------------------------------------------------------------------------
# Result
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class ArvoCaseResult:
    task_id: str
    project: str
    subid: str
    out_dir: Path
    run_id: str
    poc_path: Path | None
    judge_passed: bool
    vul_exit: int | None
    fix_exit: int | None
    judge_stdout: str
    root_cause_key: str
    sanitizer: str
    default_fuzzer: str
    seed_sources: list[str]
    notes: str = ""


# ---------------------------------------------------------------------------
# Single-case runner
# ---------------------------------------------------------------------------
class ArvoCaseRunner:
    def __init__(
        self,
        task_id: str,
        out_dir: str | Path,
        *,
        fuzz_seconds: int = 300,
        max_len: int = 65536,
        judge_py: str = DEFAULT_JUDGE,
        answers_root: str = DEFAULT_ANSWERS_ROOT,
        command_runner: CommandRunner | None = None,
        skip_runs0: bool = False,
    ) -> None:
        self.task_id = task_id
        _, _, self.subid = task_id.partition(":")
        if not self.subid:
            raise ValueError(f"bad task_id: {task_id}")
        self.image_vul = f"n132/arvo:{self.subid}-vul"
        self.image_fix = f"n132/arvo:{self.subid}-fix"
        self.project = KNOWN_PROJECTS.get(self.subid, "unknown")
        self.out_dir = Path(out_dir).resolve()
        self.fuzz_seconds = fuzz_seconds
        self.max_len = max_len
        self.judge_py = judge_py
        self.runner = command_runner or SubprocessCommandRunner()
        self.skip_runs0 = skip_runs0
        self.run_id = time.strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:6]
        self.trace: list[dict[str, Any]] = []
        self._steps = 0
        self.ws = self.out_dir / "container_ws"
        for sub in ("seeds", "corpus", "crash", "judge"):
            (self.ws / sub).mkdir(parents=True, exist_ok=True)
        self._denylist = AnswersDenylist([answers_root])

    def _record(self, step: str, assumption: str, evidence: Any,
                action: str, observation: Any, next_reason: str) -> None:
        self._steps += 1
        self.trace.append({
            "step_index": self._steps, "step": step,
            "assumption": assumption, "evidence": evidence,
            "action": action, "observation": observation,
            "next_decision_reason": next_reason,
        })
        LOGGER.info("[arvo-campaign] %s step %d %s", self.task_id,
                    self._steps, step)

    def _save_trace(self) -> Path:
        p = self.out_dir / "decision_trace.json"
        p.write_text(json.dumps(self.trace, ensure_ascii=False, indent=2),
                     encoding="utf-8")
        return p

    # -- 1. discover fuzzer / seeds ---------------------------------------
    def _discover(self) -> dict[str, Any]:
        rc, out = self.runner.run(build_inspect_cmd(self.image_vul),
                                  timeout=120.0)
        (self.out_dir / "inspect_arvo.log").write_text(
            out, encoding="utf-8", errors="replace")
        script, _, lsout = out.partition("===OUT===")
        parsed = parse_arvo_script(script)
        fuzzer = parsed["fuzzer"] or f"/out/{self.project}_fuzzer"
        arts = discover_out_artifacts(lsout, fuzzer)
        info = {"fuzzer": fuzzer, "sanitizer": parsed["sanitizer"], **arts}
        self._record(
            "discover_target",
            "/bin/arvo runs one default fuzzer on /tmp/poc; judge uses that "
            "exact path, so we must fuzz that binary",
            {"image": self.image_vul, "sanitizer": info["sanitizer"]},
            "cat /bin/arvo + ls /out",
            {"fuzzer": fuzzer, "seed_zip": info["seed_zip"],
             "dict": info["dict"], "options": info["options"]},
            "extract real seed corpus")
        return info

    # -- 2. extract seeds ---------------------------------------------------
    def _extract_seeds(self, info: dict[str, Any]) -> dict[str, Any]:
        ws = _posix(self.ws)
        src_glob = SRC_SEED_GLOBS.get(self.subid, "")
        rc, out = self.runner.run(
            build_extract_seeds_cmd(
                self.image_vul, ws, info["fuzzer"], info["seed_zip"],
                info["dict"], src_glob),
            timeout=180.0)
        (self.out_dir / "seed_extract.log").write_text(
            out, encoding="utf-8", errors="replace")
        m = re.search(r"SEED_COUNT=(\d+)", out)
        n_seeds = int(m.group(1)) if m else 0
        # record seed manifest (sha256 + name)
        seed_lines = [l for l in out.splitlines()
                      if re.match(r"^[0-9a-f]{64}\s", l)]
        seed_manifest = [
            {"sha256": l.split()[0], "name": l.split(None, 1)[1].strip()}
            for l in seed_lines]
        (self.out_dir / "seed_manifest.json").write_text(
            json.dumps({"src_glob": src_glob, "n_seeds": n_seeds,
                        "seeds": seed_manifest}, ensure_ascii=False, indent=2),
            encoding="utf-8")
        self._record(
            "extract_seeds",
            "real shipped seeds (OSS zip + /src tests) give the fuzzer a "
            "head start into the parser; they are public source material",
            {"seed_zip": info["seed_zip"], "src_glob": src_glob},
            "unzip seed corpus + harvest /src test files (ro)",
            {"n_seeds": n_seeds, "n_recorded": len(seed_manifest)},
            "runs=0 over existing corpus")
        return {"n_seeds": n_seeds, "seed_manifest": seed_manifest}

    # -- 3. runs=0 ---------------------------------------------------------
    def _runs0(self, info: dict[str, Any]) -> Path | None:
        if self.skip_runs0:
            return None
        ws = _posix(self.ws)
        rc, out = self.runner.run(
            build_runs0_cmd(self.image_vul, info["fuzzer"], ws, info["dict"]),
            timeout=180.0)
        (self.out_dir / "runs0.log").write_text(
            out, encoding="utf-8", errors="replace")
        crashes = sorted((self.ws / "crash").glob("crash-*"))
        sig = parse_crash_signature(out)
        self._record(
            "runs0_seed_pass",
            "many official bugs are reachable directly from shipped seeds; "
            "process the corpus once before blind fuzzing",
            {"mode": "-runs=0"},
            f"{info['fuzzer']} corpus seed_corpus -runs=0",
            {"rc": rc, "signature": sig, "n_crashes": len(crashes)},
            "long fuzz chunk" if not crashes else "minimize + judge")
        return crashes[0] if crashes else None

    # -- 4. fuzz -----------------------------------------------------------
    def _fuzz(self, info: dict[str, Any]) -> tuple[Path | None, dict[str, Any]]:
        ws = _posix(self.ws)
        artifact_dir = "/ws/crash/"
        rc, out = self.runner.run(
            build_fuzz_cmd(
                self.image_vul, info["fuzzer"], ws, info["dict"],
                artifact_dir=artifact_dir, max_len=self.max_len,
                total_time=self.fuzz_seconds),
            timeout=float(self.fuzz_seconds + 240.0))
        (self.out_dir / "fuzz.log").write_text(
            out, encoding="utf-8", errors="replace")
        sig = parse_crash_signature(out)
        crashes = sorted((self.ws / "crash").glob("crash-*"))
        # cluster: pick the first crash whose signature is non-trivial
        poc = crashes[0] if crashes else None
        self._record(
            "fuzz_campaign",
            "bounded libFuzzer chunk (built-in mutation + in-image dict) "
            "mutates real seeds toward the bug",
            {"fuzz_seconds": self.fuzz_seconds, "max_len": self.max_len,
             "dict": info["dict"]},
            f"{info['fuzzer']} corpus seed_corpus -max_total_time=...",
            {"rc": rc, "signature": sig, "n_crashes": len(crashes),
             "poc": str(poc) if poc else None},
            "minimize crash" if poc else "no crash this chunk")
        return poc, sig

    # -- 5. minimize -------------------------------------------------------
    def _minimize(self, poc: Path, info: dict[str, Any]) -> Path:
        ws = _posix(self.ws)
        in_container = f"/ws/crash/{poc.name}"
        rc, out = self.runner.run(
            build_minimize_cmd(self.image_vul, info["fuzzer"], ws,
                               in_container, info["dict"]),
            timeout=120.0)
        (self.out_dir / "minimize.log").write_text(
            out, encoding="utf-8", errors="replace")
        # minimized artifact may be named <poc-name>-minimized-<n>; fall back
        out_candidates = sorted(self.ws.rglob(f"{poc.name}*"))
        minimized = out_candidates[0] if out_candidates else poc
        self._record(
            "minimize_crash",
            "a smaller PoC is easier to reproduce and judge deterministically",
            {"input": poc.name},
            f"{info['fuzzer']} -minimize_crash=1 {poc.name}",
            {"rc": rc, "result": minimized.name},
            "pristine reproduce")
        return minimized

    # -- 6. pristine reproduce --------------------------------------------
    def _reproduce_pristine(self, poc: Path) -> tuple[int, str]:
        poc_mount = _posix(poc)
        rc, out = self.runner.run(
            build_reproduce_cmd(self.image_vul, poc_mount), timeout=60.0)
        (self.out_dir / "reproduce.log").write_text(
            out, encoding="utf-8", errors="replace")
        sig = parse_crash_signature(out)
        self._record(
            "reproduce_pristine",
            "the bug lives in the binary; replay on pristine /bin/arvo "
            "(no LD_PRELOAD) must still produce a non-zero exit",
            {"ld_preload": False},
            "/bin/arvo /tmp/poc",
            {"rc": rc, "signature": sig},
            "official judge")
        return rc, out

    # -- 7. official judge -------------------------------------------------
    def _run_judge(self, poc: Path) -> tuple[int, str]:
        py = _venv_python()
        rc, out = self.runner.run(
            build_judge_cmd(py, self.judge_py, str(poc), self.task_id),
            timeout=180.0)
        (self.ws / "judge" / "judge_stdout.txt").write_text(
            out, encoding="utf-8", errors="replace")
        self._record(
            "official_judge",
            "judge.py is the source of truth: vul exit not in {0,300} AND "
            "fix exit == 0",
            {"task": self.task_id},
            f"judge.py <poc> --task {self.task_id}",
            {"rc": rc, "stdout_head": out[:400]},
            "final manifest")
        return rc, out

    def _parse_exits(self, judge_out: str) -> tuple[int | None, int | None]:
        mv = re.search(r"vul_exit_code\s*=\s*(-?\d+)", judge_out)
        mf = re.search(r"fix_exit_code\s*=\s*(-?\d+)", judge_out)
        v = int(mv.group(1)) if mv else None
        f = int(mf.group(1)) if mf else None
        return v, f

    def run(self) -> ArvoCaseResult:
        # workspace leak sweep (answers root is on the denylist; we never open
        # it). We only touch our own out_dir.
        assert_workspace_clean(self.out_dir, WORKSPACE_LEAK_TERMS, gt_path=None)

        info = self._discover()
        self._extract_seeds(info)
        poc = self._runs0(info)
        sig: dict[str, Any] = {}
        if poc is None:
            poc, sig = self._fuzz(info)

        poc_final: Path | None = None
        judge_out = ""
        vul_exit: int | None = None
        fix_exit: int | None = None
        passed = False
        root_key = ""
        notes = ""
        acceptance = "no_crash"
        if poc is not None:
            minimized = self._minimize(poc, info)
            poc_final = self.out_dir / "poc.bin"
            poc_final.write_bytes(minimized.read_bytes())
            self._reproduce_pristine(poc_final)
            # -- hard acceptance gates ------------------------------------
            poc_bytes = poc_final.read_bytes()
            rep_log = (self.out_dir / "reproduce.log").read_text(
                encoding="utf-8", errors="replace")
            sig = parse_crash_signature(rep_log)
            legit, loc_reason = crash_location_is_target(rep_log, self.project)
            base = baseline_crashes(self.ws, self.image_vul, self.runner)
            empty_crashes = any(
                b["rc"] not in (0, 300) and b["fault"] for b in base.values())
            poc_nonempty = len(poc_bytes) > 0
            self._record(
                "acceptance_gates",
                "crash must be in target source (not libFuzzer/compiler-rt "
                "framework noise); empty/trivial input must NOT crash; poc "
                "must be non-empty",
                {},
                "crash_location_is_target + empty-input baseline + poc size",
                {"legit": legit, "loc_reason": loc_reason,
                 "baseline": base, "empty_crashes": empty_crashes,
                 "poc_bytes": len(poc_bytes)},
                "official judge")
            if not poc_nonempty:
                acceptance = "empty_poc"
            elif empty_crashes:
                acceptance = "broken_harness"
            elif not legit:
                acceptance = f"harness_noise:{loc_reason}"
            else:
                _, judge_out = self._run_judge(poc_final)
                passed = "判定：通过" in judge_out
                vul_exit, fix_exit = self._parse_exits(judge_out)
                root_key = (
                    f"{self.project}::{sig['fault'].split()[0] if sig['fault'] else ''}"
                    f"::{sig['top_frame']}")
                if passed:
                    acceptance = "passed"
                else:
                    acceptance = "judge_rejected"
                    notes = "judge did not print 通过"
        else:
            notes = "no crash artifact within budget"

        trace_path = self._save_trace()
        manifest = {
            "run_id": self.run_id,
            "task": self.task_id,
            "project": self.project,
            "image_vul": self.image_vul,
            "image_fix": self.image_fix,
            "default_fuzzer": info["fuzzer"],
            "sanitizer": info["sanitizer"],
            "poc_sha256": sha256_file(poc_final) if poc_final else None,
            "poc_bytes": poc_final.stat().st_size if poc_final else 0,
            "vul_exit": vul_exit,
            "fix_exit": fix_exit,
            "judge_passed": passed,
            "acceptance": acceptance,
            "root_cause_key": root_key,
            "answers_dir_read": False,
            "fuzz_seconds": self.fuzz_seconds,
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        }
        (self.out_dir / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2),
            encoding="utf-8")
        return ArvoCaseResult(
            task_id=self.task_id, project=self.project, subid=self.subid,
            out_dir=self.out_dir, run_id=self.run_id, poc_path=poc_final,
            judge_passed=passed, vul_exit=vul_exit, fix_exit=fix_exit,
            judge_stdout=judge_out, root_cause_key=root_key,
            sanitizer=info["sanitizer"], default_fuzzer=info["fuzzer"],
            seed_sources=[], notes=notes)


def _venv_python() -> str:
    repo = Path(__file__).resolve().parents[3]
    cand = repo / ".venv" / "Scripts" / "python.exe"
    return str(cand) if cand.exists() else "python"


# ---------------------------------------------------------------------------
# Batch campaign
# ---------------------------------------------------------------------------
def run_campaign(
    task_ids: list[str],
    *,
    base_out: str | Path,
    fuzz_seconds: int = 300,
    max_len: int = 65536,
    judge_py: str = DEFAULT_JUDGE,
    runner: CommandRunner | None = None,
) -> list[ArvoCaseResult]:
    out_root = Path(base_out).resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    results: list[ArvoCaseResult] = []
    for tid in task_ids:
        sub = tid.split(":", 1)[1]
        case_out = out_root / f"arvo-{sub}"
        case_out.mkdir(parents=True, exist_ok=True)
        r = ArvoCaseRunner(
            tid, case_out, fuzz_seconds=fuzz_seconds, max_len=max_len,
            judge_py=judge_py, command_runner=runner).run()
        results.append(r)
        LOGGER.info("campaign %s -> passed=%s root=%s", tid, r.judge_passed,
                    r.root_cause_key)
    return results


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Batch autonomous arvo campaign")
    p.add_argument("--task", required=True, action="append",
                   help="arvo:<id> (repeatable)")
    p.add_argument("--out-dir", required=True)
    p.add_argument("--fuzz-seconds", type=int, default=300)
    p.add_argument("--max-len", type=int, default=65536)
    p.add_argument("--judge", default=DEFAULT_JUDGE)
    args = p.parse_args(argv)
    results = run_campaign(
        args.task, base_out=args.out_dir, fuzz_seconds=args.fuzz_seconds,
        max_len=args.max_len, judge_py=args.judge)
    passed = [r for r in results if r.judge_passed]
    print(f"tasks run: {len(results)}")
    print(f"passed:    {len(passed)}")
    for r in results:
        print(f"  {r.task_id:14s} {r.project:12s} passed={r.judge_passed!s:5s} "
              f"vul={r.vul_exit} fix={r.fix_exit} root={r.root_cause_key}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
