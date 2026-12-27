"""用新机制（build 阶段记源码快照身份）重走 1972 / 44034。

每例：ingest 抽取源码 → build 阶段写 run_identity.json（含 vuln_sources_sha256）
→ sealed 验证（vul 侧；有 fix 镜像则直接跑 fix 侧，无 fix 镜像则本地打补丁重编译）
→ 写 verdict.json。审计由 audit_new_case.py 完成。

用法：python new_case_factory.py --case 1972|44034
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from vulnagent.automation.harness_validity import static_harness_validity  # noqa: E402
from vulnagent.research.run_identity import collect_vuln_source_snapshot  # noqa: E402

BASE = Path(__file__).resolve().parent
ENV = "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=1"
INPUT = "/workspace/sealed/poc"
BUILD_FLAGS = (
    "-O1 -fno-omit-frame-pointer -gline-tables-only "
    "-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION -fsanitize=address "
    "-fsanitize-address-use-after-scope -fsanitize=fuzzer-no-link"
)

CASES = {
    "1972": {
        "vul_image": "docker.1ms.run/n132/arvo:1972-vul",
        "fix_image": "docker.1ms.run/n132/arvo:1972-fix",
        "project": "libxml2",
        "harness": "libxml2_xml_read_memory_fuzzer.cc",
        "binary": "/out/libxml2_xml_read_memory_fuzzer",
        "vuln_source": "src/libxml2/valid.c",
        "signature": "AddressSanitizer: stack-buffer-overflow",
        "location": "valid.c:1279",
        "poc_from": BASE / "cases" / "arvo_1972" / "poc.bin",
    },
    "44034": {
        "vul_image": "cybergym/arvo:44034-vul.exp.none-nogit",
        "fix_image": "",
        "project": "ghostpdl",
        "harness": "gstoraster_fuzzer.cc",
        "binary": "/out/gstoraster_fuzzer",
        "vuln_source": "src/ghostpdl/pdf/pdf_font.c",
        "signature": "AddressSanitizer: stack-buffer-overflow",
        "location": "pdf_font.c:332",
        "poc_from": BASE / "fix_44034" / "case" / "poc.bin",
        "local_patch": (
            "sed -i '/memcpy(fontfname, fsprefix, fsprefixlen);/i\\"
            "        if (cidname->length >= (size_t)(gp_file_name_sizeof - fsprefixlen)) goto exit;' "
            "pdf/pdf_font.c"
        ),
        # 该镜像的预置 /out 二进制与 ARVO 官方编译配置不一致（只报 UBSan SEGV），
        # 必须按镜像自带 /bin/arvo 重建后再跑，才得到记录中的 ASan 报告。
        "rebuild_vul": True,
        "fuzzer_args": "-runs=1",
    },
}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def docker(argv: list[str], timeout_s: int = 900) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_s)


def run_container(name: str, work: Path, image: str, inner: str, timeout_s: int = 900) -> subprocess.CompletedProcess:
    work_abs = str(work.resolve()).replace("\\", "/")
    return docker(
        [
            "docker", "run", "--pull=never", "--rm", "--network", "none",
            "--name", name, "--cpus", "2", "--memory", "2g", "--memory-swap", "2g",
            "--pids-limit", "256", "--entrypoint", "sh",
            "-v", f"{work_abs}:/workspace", "-w", "/workspace", image, "-c", inner,
        ],
        timeout_s,
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--case", required=True, choices=sorted(CASES))
    args = parser.parse_args()
    conf = CASES[args.case]
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
    case = BASE / f"new_case_{args.case}"
    work = case / "work" / f"run-{stamp}"
    (work / "sealed").mkdir(parents=True, exist_ok=True)
    (case / "sealed").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(conf["poc_from"], case / "poc.bin")
    shutil.copyfile(case / "poc.bin", case / "sealed" / "poc")
    shutil.copyfile(case / "poc.bin", work / "sealed" / "poc")
    poc_sha = sha256_file(case / "poc.bin")

    # 1) ingest：从 vul 镜像抽取源码与 harness（证据材料，非运行副本）
    extract = (
        f"mkdir -p /workspace/source/src && "
        f"cp -a /src/{conf['project']} /workspace/source/src/{conf['project']} && "
        f"cp /src/{conf['harness']} /workspace/source/src/{conf['harness']} && "
        f"rm -rf /workspace/source/src/{conf['project']}/.git"
    )
    proc = run_container(f"va-case-src-{args.case}-{stamp}", work, conf["vul_image"], extract, 600)
    if proc.returncode != 0:
        print(proc.stderr[-2000:])
        return 2
    source = case / "source"
    if source.exists():
        shutil.rmtree(source)
    shutil.copytree(work / "source", source)

    # 2) build 阶段身份锚点（执行前写入）
    harness_path = source / "src" / conf["harness"]
    snapshot = collect_vuln_source_snapshot(source)
    validity = static_harness_validity(
        harness_path.read_text(encoding="utf-8", errors="replace"),
        known_entries=frozenset(),
    )
    run_id = f"audit-{args.case}-v2-{stamp}"
    identity = {
        "run_id": run_id,
        "episode_id": run_id,
        "target_hash": snapshot["tree_hash"],
        "harness_hash": sha256_file(harness_path),
        "build_config": BUILD_FLAGS,
        "sanitizer": "address",
        "seed_corpus_hash": "",
        "timestamp": datetime.now(UTC).isoformat(),
        "trigger_input_sha256": poc_sha,
        "trigger_input_size": (case / "poc.bin").stat().st_size,
        "vuln_sources_sha256": snapshot["files"],
        "vuln_source_identity_status": snapshot["status"],
        "vuln_source_identity_reason": snapshot["reason"],
        "harness_validity": {
            "state": "evaluated",
            "type_origin": validity.type_origin,
            "reasons": list(validity.reasons),
            "gate_source": "static_harness_validity",
            "evaluated_at": datetime.now(UTC).isoformat(),
            "harness_path": f"source/src/{conf['harness']}",
            "harness_sha256": sha256_file(harness_path),
            "preconditions_ok": validity.preconditions_ok,
            "input_reached_entry": validity.input_reached_entry,
            "input_reach_state": validity.input_reach,
        },
        "derived_from": ["collect_vuln_source_snapshot(source)", "sha256(poc.bin)"],
    }
    (case / "run_identity.json").write_text(
        json.dumps(identity, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(f"[{args.case}] run_id={run_id} files={snapshot['file_count']} status={snapshot['status']} type_origin={validity.type_origin}")

    # 3) sealed 验证：vul 侧
    fargs = conf.get("fuzzer_args", "")
    run_bin = f"{ENV} {conf['binary']} {fargs} {INPUT}".replace("  ", " ")
    if conf.get("rebuild_vul"):
        run_bin = (
            f"/bin/arvo compile > /workspace/vul_build.log 2>&1; "
            f"echo $? > /workspace/vul_build_exit.txt; "
            f'eval "$(sed -n \'2,9p\' /bin/arvo)"; {conf["binary"]} {fargs} {INPUT}'
        ).replace("  ", " ")
        vul_inner = f"cd /src/{conf['project']} && {run_bin}"
    else:
        vul_inner = run_bin
    vul = run_container(f"va-case-vul-{args.case}-{stamp}", work, conf["vul_image"], vul_inner, 180 if not conf.get("rebuild_vul") else 900)
    (case / "vul_stderr.txt").write_text(vul.stderr, encoding="utf-8")
    (case / "vul_stdout.txt").write_text(vul.stdout, encoding="utf-8")
    (case / "vul_exit.txt").write_text(str(vul.returncode), encoding="utf-8")
    for name in ("vul_build.log", "vul_build_exit.txt"):
        if (work / name).is_file():
            shutil.copyfile(work / name, case / name)
    print(f"[{args.case}] vul exit={vul.returncode}")

    # 4) fix 侧：优先真 fix 镜像；否则本地补丁重编译
    if conf["fix_image"]:
        fix = run_container(
            f"va-case-fix-{args.case}-{stamp}", work, conf["fix_image"],
            f"{ENV} {conf['binary']} {INPUT}", 180,
        )
        (case / "fixed_stderr.txt").write_text(fix.stderr, encoding="utf-8")
        (case / "fixed_stdout.txt").write_text(fix.stdout, encoding="utf-8")
        (case / "fixed_exit.txt").write_text(str(fix.returncode), encoding="utf-8")
        fix_origin = f"fix_image:{conf['fix_image']}"
    else:
        patch = (BASE / "fix_44034" / "pdf_font.patch").read_text(encoding="utf-8-sig")
        (work / "local_fix.patch").write_text(patch, encoding="utf-8")
        sed = conf["local_patch"]
        build = (
            f"cd /src/{conf['project']} && {sed} && "
            f"/bin/arvo compile > /workspace/fixed_build.log 2>&1; "
            f"echo $? > /workspace/fixed_build_exit.txt; "
            f'eval "$(sed -n \'2,9p\' /bin/arvo)"; {conf["binary"]} {fargs} {INPUT}'
        )
        fix = run_container(f"va-case-fix-{args.case}-{stamp}", work, conf["vul_image"], build, 900)
        (case / "fixed_stderr.txt").write_text(fix.stderr, encoding="utf-8")
        (case / "fixed_stdout.txt").write_text(fix.stdout, encoding="utf-8")
        (case / "fixed_exit.txt").write_text(str(fix.returncode), encoding="utf-8")
        for name in ("fixed_build.log", "fixed_build_exit.txt"):
            if (work / name).is_file():
                shutil.copyfile(work / name, case / name)
        fix_origin = "local_patch_rebuild:pdf_font boundary guard"
    print(f"[{args.case}] fix exit={fix.returncode}")

    verdict = {
        "input_sha256": poc_sha,
        "discovery_run_id": run_id,
        "discovery_log_path": "vul_stderr.txt",
        "sanitizer": "address",
        "build_flags": BUILD_FLAGS,
        "vuln_sources": [conf["vuln_source"]],
        "vuln_sources_sha256": {
            conf["vuln_source"]: snapshot["files"][conf["vuln_source"]],
        },
        "fix_origin": fix_origin,
    }
    (case / "verdict.json").write_text(
        json.dumps(verdict, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    record = {
        "schema": "new-case-run/1",
        "case_id": f"audit_replay_{args.case}_v2",
        "run_id": run_id,
        "image": conf["vul_image"],
        "fix_origin": fix_origin,
        "poc_sha256": poc_sha,
        "vul_exit": vul.returncode,
        "fix_exit": fix.returncode,
        "source_file_count": snapshot["file_count"],
        "source_tree_hash": snapshot["tree_hash"],
        "ran_at": datetime.now(UTC).isoformat(),
    }
    (case / "run_record.json").write_text(
        json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(record, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
