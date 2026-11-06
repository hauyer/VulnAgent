"""步骤 3 收尾：重跑 vul/fix 两侧，让日志输入路径可回到案例目录。

上一轮日志里的输入路径是容器内绝对路径 ``/sealed/poc``，宿主无法解析，审计按
既有规则判 ``marker_mentioned_but_input_not_bound``。本轮把同一 PoC 字节放进
标准 ``/workspace`` 挂载，日志中的 ``Running:`` 路径变为
``/workspace/sealed/poc``，可回到 ``case_root/sealed/poc`` 的同字节文件。

运行内容不变：同一镜像、同一 PoC、同一 OSS-Fuzz 构建包装与标志。不修改任何
审计判定。容器名用 ``va-case-`` 前缀并带 ``--rm``（不拉镜像、不重启 Docker）。
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

CASE = Path(__file__).resolve().parent / "new_case_65393"
IMAGE = "docker.1ms.run/n132/arvo:65393-vul"
FIX_COMMIT = "df3781d08265c1a295aef9136c249b408d3a7c95"
ENV = "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=1"
INPUT = "/workspace/sealed/poc"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _docker(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace")


def _run_container(name: str, work: Path, inner: str, timeout_s: int) -> tuple[subprocess.CompletedProcess, list[str]]:
    work_abs = str(work.resolve()).replace("\\", "/")
    argv = [
        "docker", "run", "--pull=never", "--rm", "--network", "none",
        "--name", name, "--cpus", "2", "--memory", "2g", "--memory-swap", "2g",
        "--pids-limit", "256", "--entrypoint", "sh",
        "-v", f"{work_abs}:/workspace", "-w", "/workspace", IMAGE,
        "-c", inner,
    ]
    return _docker(argv), argv


def main() -> int:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    work = CASE / "work" / f"bindable-{stamp}"
    (work / "sealed").mkdir(parents=True)
    (work / "bin").mkdir(parents=True)
    shutil.copyfile(CASE / "poc.bin", work / "sealed" / "poc")
    poc_sha = sha256_file(work / "sealed" / "poc")

    vul_inner = f"{ENV} /out/fuzz_eval {INPUT}"
    vul_proc, vul_argv = _run_container(f"va-case-bind-vul-{stamp}", work, vul_inner, 180)
    (CASE / "vul_stderr.txt").write_text(vul_proc.stderr, encoding="utf-8")
    (CASE / "vul_stdout.txt").write_text(vul_proc.stdout, encoding="utf-8")
    (CASE / "vul_exit.txt").write_text(str(vul_proc.returncode), encoding="utf-8")
    print(f"vul exit={vul_proc.returncode}")

    fix_inner = (
        f"cd /src/quickjs && git checkout {FIX_COMMIT} && "
        f"FUZZING_LANGUAGE=c compile > /workspace/fixed_build.log 2>&1; "
        f"BUILD_EXIT=$?; echo $BUILD_EXIT > /workspace/fixed_build_exit.txt; "
        f"cp /out/fuzz_eval /workspace/bin/fuzz_eval; "
        f"cd /workspace && {ENV} /workspace/bin/fuzz_eval {INPUT}"
    )
    fix_proc, fix_argv = _run_container(f"va-case-bind-fix-{stamp}", work, fix_inner, 900)
    (CASE / "fixed_stderr.txt").write_text(fix_proc.stderr, encoding="utf-8")
    (CASE / "fixed_stdout.txt").write_text(fix_proc.stdout, encoding="utf-8")
    (CASE / "fixed_exit.txt").write_text(str(fix_proc.returncode), encoding="utf-8")
    for src, dst in (("fixed_build.log", "fixed_build.log"), ("fixed_build_exit.txt", "fixed_build_exit.txt")):
        if (work / src).is_file():
            shutil.copyfile(work / src, CASE / dst)
    binary = work / "bin" / "fuzz_eval"
    if binary.is_file():
        (CASE / "fixed_binary.sha256").write_text(
            f"{sha256_file(binary)}  bin/fuzz_eval\n", encoding="utf-8"
        )
    print(f"fix exit={fix_proc.returncode}")

    record = {
        "schema": "bindable-replay/1",
        "work_dir": str(work),
        "image": IMAGE,
        "poc_sha256": poc_sha,
        "input_path_in_container": INPUT,
        "vul_command": vul_inner,
        "vul_effective_container": f"va-case-bind-vul-{stamp}",
        "vul_argv": vul_argv,
        "vul_exit": vul_proc.returncode,
        "fix_command": fix_inner,
        "fix_effective_container": f"va-case-bind-fix-{stamp}",
        "fix_argv": fix_argv,
        "fix_commit": FIX_COMMIT,
        "fix_exit": fix_proc.returncode,
        "fix_binary_sha256": sha256_file(binary) if binary.is_file() else "",
        "ran_at": datetime.now(timezone.utc).isoformat(),
    }
    (CASE / "rerun_bindable.json").write_text(
        json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps({k: record[k] for k in ("vul_exit", "fix_exit", "fix_binary_sha256", "work_dir")}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
